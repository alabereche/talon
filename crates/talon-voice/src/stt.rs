//! Pluggable Local Speech-to-Text (STT) Adapter & Browser Web Speech API Ingestion.
//!
//! Security guarantees:
//! - Discovers offline STT binaries (`whisper-cli`, `whisper`, `vosk-transcriber`) directly on
//!   `PATH` without invoking any shell (`sh -c` is NEVER used).
//! - All subprocesses are spawned via `std::process::Command` with strict argument arrays and
//!   validated parameters (rejecting NUL bytes, leading-dash flag injection, and invalid locales).
//! - Temporary WAV segment files are guarded by an RAII cleanup handle and bounded by a timeout.

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::dsp::SpeechSegment;
use crate::intent::{detect_language, json_escape, Language};
use crate::wav::{write_wav_file, WavAudio, WavError};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maximum bytes retained in memory per child pipe (`stdout` / `stderr`);
/// any bytes beyond this cap are still drained to EOF so the child never deadlocks.
const MAX_STT_PIPE_BYTES: usize = 4 * 1024 * 1024;

/// Errors emitted by STT backend discovery, validation, or transcription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SttError {
    /// No local offline STT binary (`whisper-cli`, `whisper`, `vosk-transcriber`) was found.
    NoLocalBackendAvailable,
    /// Invalid or potentially unsafe argument (flag injection, NUL byte, malformed locale).
    InvalidArgument(String),
    /// Required model path was not provided or does not exist.
    MissingModel(String),
    /// Failed to write temporary WAV segment for STT ingestion.
    Wav(WavError),
    /// Subprocess failed to spawn or exited with a non-zero status.
    ProcessFailed {
        binary: String,
        exit_code: Option<i32>,
        stderr: String,
    },
    /// Subprocess exceeded the configured timeout and was terminated.
    Timeout { binary: String, timeout_ms: u64 },
    /// Filesystem or I/O error reading STT output.
    Io(String),
}

impl fmt::Display for SttError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SttError::NoLocalBackendAvailable => write!(
                f,
                "no local offline STT binary found on PATH (checked: whisper-cli, whisper, vosk-transcriber)"
            ),
            SttError::InvalidArgument(msg) => write!(f, "invalid STT argument: {msg}"),
            SttError::MissingModel(msg) => write!(f, "missing STT model: {msg}"),
            SttError::Wav(e) => write!(f, "STT WAV error: {e}"),
            SttError::ProcessFailed {
                binary,
                exit_code,
                stderr,
            } => write!(
                f,
                "STT backend '{binary}' failed (exit={exit_code:?}): {}",
                stderr.trim()
            ),
            SttError::Timeout { binary, timeout_ms } => {
                write!(f, "STT backend '{binary}' timed out after {timeout_ms} ms")
            }
            SttError::Io(msg) => write!(f, "STT I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SttError {}

impl From<WavError> for SttError {
    fn from(err: WavError) -> Self {
        SttError::Wav(err)
    }
}

/// Supported offline and browser STT backend kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SttBackendKind {
    WhisperCli,
    Whisper,
    VoskTranscriber,
    BrowserWebSpeech,
    Custom,
}

impl SttBackendKind {
    /// Canonical executable name or identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            SttBackendKind::WhisperCli => "whisper-cli",
            SttBackendKind::Whisper => "whisper",
            SttBackendKind::VoskTranscriber => "vosk-transcriber",
            SttBackendKind::BrowserWebSpeech => "browser-web-speech",
            SttBackendKind::Custom => "custom",
        }
    }
}

/// Metadata describing an offline STT executable discovered on `PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedSttBackend {
    pub kind: SttBackendKind,
    pub binary_name: String,
    pub path: PathBuf,
}

impl DetectedSttBackend {
    /// Serializes detected backend metadata to compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"kind\":\"{}\",\"binary_name\":\"{}\",\"path\":\"{}\"}}",
            self.kind.as_str(),
            json_escape(&self.binary_name),
            json_escape(&self.path.to_string_lossy())
        )
    }
}

/// Configuration for [`LocalBinaryStt`].
#[derive(Debug, Clone)]
pub struct SttConfig {
    /// Optional preferred backend; when `None`, uses the first discovered binary on `PATH`
    /// in priority order: `whisper-cli`, `whisper`, `vosk-transcriber`.
    pub preferred_backend: Option<SttBackendKind>,
    /// Optional explicit path to a local binary (overrides `PATH` search when set).
    pub explicit_binary_path: Option<PathBuf>,
    /// Model file path (required for `whisper-cli` unless `TALON_WHISPER_MODEL` env var is set)
    /// or model name/directory (`whisper` default `"base"`, `vosk-transcriber` optional `-m`).
    pub model: Option<String>,
    /// Optional default language hint (`"ar"`, `"en"`, `"auto"`).
    pub language_hint: Option<String>,
    /// Hard wall-clock timeout per transcription call in milliseconds (default `30_000` ms).
    pub timeout_ms: u64,
}

impl Default for SttConfig {
    fn default() -> Self {
        Self {
            preferred_backend: None,
            explicit_binary_path: None,
            model: env::var("TALON_WHISPER_MODEL").ok(),
            language_hint: None,
            timeout_ms: 30_000,
        }
    }
}

/// Unified transcription output from either local offline STT or browser Web Speech API.
#[derive(Debug, Clone, PartialEq)]
pub struct TranscriptResult {
    pub text: String,
    pub language: Language,
    pub backend: String,
    pub confidence: Option<f32>,
    pub is_final: bool,
    pub elapsed_ms: u64,
}

impl TranscriptResult {
    /// Serializes this transcript result to compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let conf = match self.confidence {
            Some(c) if c.is_finite() => format!("{c:.3}"),
            _ => "null".to_string(),
        };
        format!(
            "{{\"text\":\"{}\",\"language\":\"{}\",\"backend\":\"{}\",\"confidence\":{},\"is_final\":{},\"elapsed_ms\":{}}}",
            json_escape(&self.text),
            self.language.as_str(),
            json_escape(&self.backend),
            conf,
            if self.is_final { "true" } else { "false" },
            self.elapsed_ms
        )
    }
}

/// Pluggable STT engine interface (implemented by [`LocalBinaryStt`] and custom/test engines).
pub trait SttEngine: Send + Sync {
    /// Human-readable backend identifier.
    fn backend_name(&self) -> &str;

    /// Returns `true` if this backend is currently runnable on this host.
    fn is_available(&self) -> bool;

    /// Transcribes a PCM16 [`WavAudio`] clip into text.
    fn transcribe_wav(
        &self,
        audio: &WavAudio,
        language_hint: Option<&str>,
    ) -> Result<TranscriptResult, SttError>;

    /// Convenience helper to transcribe a VAD-extracted [`SpeechSegment`].
    fn transcribe_segment(
        &self,
        segment: &SpeechSegment,
        sample_rate: u32,
        language_hint: Option<&str>,
    ) -> Result<TranscriptResult, SttError> {
        let wav = WavAudio::new(sample_rate, 1, segment.samples.clone())?;
        self.transcribe_wav(&wav, language_hint)
    }
}

// ---------------------------------------------------------------------------
// PATH Binary Discovery
// ---------------------------------------------------------------------------

/// Searches absolute directories in `PATH` for an executable file named `binary_name`.
pub fn find_binary_on_path(binary_name: &str) -> Option<PathBuf> {
    if binary_name.is_empty()
        || binary_name.contains('/')
        || binary_name.contains('\\')
        || binary_name.contains('\0')
    {
        return None;
    }
    let path_env = env::var_os("PATH")?;

    #[cfg(windows)]
    let exts: Vec<String> = {
        let has_ext = Path::new(binary_name).extension().is_some();
        if has_ext {
            vec![String::new()]
        } else {
            let pathext = env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_string());
            let mut list: Vec<String> = pathext
                .split(';')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s.starts_with('.'))
                .collect();
            if list.is_empty() {
                list.push(".exe".to_string());
            }
            list
        }
    };

    for dir in env::split_paths(&path_env) {
        // Ignore empty or relative PATH entries to avoid CWD binary hijacking.
        if !dir.is_absolute() {
            continue;
        }
        #[cfg(windows)]
        {
            for ext in &exts {
                let candidate = if ext.is_empty() {
                    dir.join(binary_name)
                } else {
                    dir.join(format!("{binary_name}{ext}"))
                };
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
        #[cfg(not(windows))]
        {
            let candidate = dir.join(binary_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Scans `PATH` for all supported offline STT binaries in priority order:
/// 1. `whisper-cli`
/// 2. `whisper`
/// 3. `vosk-transcriber`
pub fn detect_local_backends() -> Vec<DetectedSttBackend> {
    const CANDIDATES: &[(SttBackendKind, &str)] = &[
        (SttBackendKind::WhisperCli, "whisper-cli"),
        (SttBackendKind::Whisper, "whisper"),
        (SttBackendKind::VoskTranscriber, "vosk-transcriber"),
    ];

    let mut found = Vec::new();
    for &(kind, name) in CANDIDATES {
        if let Some(path) = find_binary_on_path(name) {
            found.push(DetectedSttBackend {
                kind,
                binary_name: name.to_string(),
                path,
            });
        }
    }
    found
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

// ---------------------------------------------------------------------------
// Validation & Safe Argument Construction (Zero Shell Injection)
// ---------------------------------------------------------------------------

/// Validates a BCP-47 / ISO language hint (`"ar"`, `"en"`, `"ar-DZ"`, `"auto"`).
///
/// Rejects empty strings, leading dashes (flag injection), whitespace, NUL bytes,
/// and shell metacharacters.
pub fn validate_language_hint(lang: &str) -> Result<&str, SttError> {
    let trimmed = lang.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return Err(SttError::InvalidArgument(format!(
            "language hint length out of bounds: '{lang}'"
        )));
    }
    if trimmed.starts_with('-') {
        return Err(SttError::InvalidArgument(format!(
            "language hint must not start with '-': '{lang}'"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SttError::InvalidArgument(format!(
            "language hint contains disallowed characters: '{lang}'"
        )));
    }
    Ok(trimmed)
}

/// Validates a model name or filesystem path against NUL bytes, newlines, and leading-dash injection.
pub fn validate_model_arg(model: &str) -> Result<&str, SttError> {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return Err(SttError::InvalidArgument("model argument is empty".into()));
    }
    if trimmed.starts_with('-') {
        return Err(SttError::InvalidArgument(format!(
            "model argument must not start with '-': '{model}'"
        )));
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(SttError::InvalidArgument(
            "model argument contains control characters".into(),
        ));
    }
    Ok(trimmed)
}

/// Builds the strict `argv` array for an offline STT binary.
///
/// Arguments are returned as discrete `OsString` entries intended for direct
/// `Command::args(...)` execution — never concatenated into a shell command string.
pub fn build_stt_argv(
    kind: SttBackendKind,
    wav_path: &Path,
    output_dir: &Path,
    model: Option<&str>,
    language_hint: Option<&str>,
) -> Result<Vec<OsString>, SttError> {
    let validated_lang = match language_hint {
        Some(l) if !l.trim().is_empty() => Some(validate_language_hint(l)?),
        _ => None,
    };

    let mut args: Vec<OsString> = Vec::new();
    match kind {
        SttBackendKind::WhisperCli => {
            let model_path = model
                .ok_or_else(|| {
                    SttError::MissingModel(
                        "whisper-cli requires a GGML model path (set SttConfig::model or TALON_WHISPER_MODEL)"
                            .into(),
                    )
                })
                .and_then(validate_model_arg)?;
            args.push(OsString::from("-m"));
            args.push(OsString::from(model_path));
            args.push(OsString::from("-f"));
            args.push(wav_path.as_os_str().to_os_string());
            args.push(OsString::from("--no-timestamps"));
            if let Some(lang) = validated_lang {
                // whisper.cpp accepts ISO-639-1 primary subtag (e.g. "ar" from "ar-DZ") or "auto".
                let short = lang.split(['-', '_']).next().unwrap_or(lang);
                args.push(OsString::from("-l"));
                args.push(OsString::from(short));
            }
        }
        SttBackendKind::Whisper => {
            let model_name = match model {
                Some(m) => validate_model_arg(m)?,
                None => "base",
            };
            args.push(OsString::from("--model"));
            args.push(OsString::from(model_name));
            args.push(OsString::from("--output_format"));
            args.push(OsString::from("txt"));
            args.push(OsString::from("--output_dir"));
            args.push(output_dir.as_os_str().to_os_string());
            if let Some(lang) = validated_lang {
                if !lang.eq_ignore_ascii_case("auto") {
                    let short = lang.split(['-', '_']).next().unwrap_or(lang);
                    args.push(OsString::from("--language"));
                    args.push(OsString::from(short));
                }
            }
            args.push(OsString::from("--"));
            args.push(wav_path.as_os_str().to_os_string());
        }
        SttBackendKind::VoskTranscriber => {
            args.push(OsString::from("-i"));
            args.push(wav_path.as_os_str().to_os_string());
            if let Some(m) = model {
                let valid = validate_model_arg(m)?;
                args.push(OsString::from("-m"));
                args.push(OsString::from(valid));
            } else if let Some(lang) = validated_lang {
                if !lang.eq_ignore_ascii_case("auto") {
                    let short = lang.split(['-', '_']).next().unwrap_or(lang);
                    args.push(OsString::from("-l"));
                    args.push(OsString::from(short));
                }
            }
        }
        SttBackendKind::BrowserWebSpeech | SttBackendKind::Custom => {
            return Err(SttError::InvalidArgument(
                "build_stt_argv only applies to local binary STT backends".into(),
            ));
        }
    }
    Ok(args)
}

// ---------------------------------------------------------------------------
// LocalBinaryStt Adapter
// ---------------------------------------------------------------------------

/// Offline local STT adapter wrapping `whisper-cli`, `whisper`, or `vosk-transcriber`.
#[derive(Debug, Clone)]
pub struct LocalBinaryStt {
    config: SttConfig,
    resolved: Option<DetectedSttBackend>,
}

impl LocalBinaryStt {
    /// Creates a new adapter, automatically discovering available local binaries on `PATH`.
    pub fn new(config: SttConfig) -> Self {
        let resolved = resolve_backend(&config);
        Self { config, resolved }
    }

    /// Creates an auto-detecting local STT adapter with default settings.
    pub fn auto_detect() -> Self {
        Self::new(SttConfig::default())
    }

    /// Returns the resolved local binary, if any exists on this system.
    pub fn detected_backend(&self) -> Option<&DetectedSttBackend> {
        self.resolved.as_ref()
    }

    /// Re-scans `PATH` for local binaries.
    pub fn refresh(&mut self) {
        self.resolved = resolve_backend(&self.config);
    }
}

impl SttEngine for LocalBinaryStt {
    fn backend_name(&self) -> &str {
        self.resolved
            .as_ref()
            .map(|b| b.binary_name.as_str())
            .unwrap_or("none")
    }

    fn is_available(&self) -> bool {
        self.resolved.is_some()
    }

    fn transcribe_wav(
        &self,
        audio: &WavAudio,
        language_hint: Option<&str>,
    ) -> Result<TranscriptResult, SttError> {
        let backend = self
            .resolved
            .as_ref()
            .ok_or(SttError::NoLocalBackendAvailable)?;

        let started = Instant::now();
        let temp_dir = TempDirGuard::create()?;
        let wav_path = temp_dir.path().join("segment.wav");
        write_wav_file(&wav_path, audio)?;

        let effective_lang = language_hint.or(self.config.language_hint.as_deref());
        let argv = build_stt_argv(
            backend.kind,
            &wav_path,
            temp_dir.path(),
            self.config.model.as_deref(),
            effective_lang,
        )?;

        let (stdout, stderr, status_code) = run_command_with_timeout(
            &backend.path,
            &argv,
            Duration::from_millis(self.config.timeout_ms.max(50)),
        )?;

        if status_code != Some(0) {
            return Err(SttError::ProcessFailed {
                binary: backend.binary_name.clone(),
                exit_code: status_code,
                stderr,
            });
        }

        // OpenAI `whisper` writes `<stem>.txt` inside `output_dir`; whisper-cli and
        // vosk-transcriber emit text on stdout. Read capped at MAX_STT_PIPE_BYTES.
        let raw_text = if backend.kind == SttBackendKind::Whisper {
            let txt_path = temp_dir.path().join("segment.txt");
            if txt_path.is_file() {
                let file = fs::File::open(&txt_path).map_err(|e| SttError::Io(e.to_string()))?;
                let bytes = drain_pipe(file, MAX_STT_PIPE_BYTES)
                    .map_err(|e| SttError::Io(e.to_string()))?;
                String::from_utf8_lossy(&bytes).into_owned()
            } else {
                stdout
            }
        } else {
            stdout
        };

        let cleaned = clean_stt_output(&raw_text);
        let language = detect_language(&cleaned);

        Ok(TranscriptResult {
            text: cleaned,
            language,
            backend: backend.binary_name.clone(),
            confidence: None,
            is_final: true,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

fn resolve_backend(config: &SttConfig) -> Option<DetectedSttBackend> {
    if let Some(ref explicit) = config.explicit_binary_path {
        if is_executable_file(explicit) {
            let kind = config.preferred_backend.unwrap_or_else(|| {
                let name = explicit
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if name.contains("vosk") {
                    SttBackendKind::VoskTranscriber
                } else if name == "whisper" || name == "whisper.exe" {
                    SttBackendKind::Whisper
                } else {
                    SttBackendKind::WhisperCli
                }
            });
            return Some(DetectedSttBackend {
                kind,
                binary_name: kind.as_str().to_string(),
                path: explicit.clone(),
            });
        }
        return None;
    }

    let available = detect_local_backends();
    if let Some(pref) = config.preferred_backend {
        available.into_iter().find(|b| b.kind == pref)
    } else {
        available.into_iter().next()
    }
}

fn drain_pipe<R: Read>(mut reader: R, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&buf[..take]);
        }
    }
    Ok(out)
}

#[cfg(unix)]
extern "C" {
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

fn terminate_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        const SIGKILL: i32 = 9;
        let pid = child.id() as i32;
        if pid > 0 {
            unsafe {
                let _ = kill(-pid, SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_command_with_timeout(
    binary: &Path,
    argv: &[OsString],
    timeout: Duration,
) -> Result<(String, String, Option<i32>), SttError> {
    let mut cmd = Command::new(binary);
    cmd.args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let _ = setpgid(0, 0);
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| SttError::Io(format!("failed to spawn '{}': {e}", binary.display())))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || match stdout_pipe {
        Some(pipe) => drain_pipe(pipe, MAX_STT_PIPE_BYTES),
        None => Ok(Vec::new()),
    });
    let stderr_handle = thread::spawn(move || match stderr_pipe {
        Some(pipe) => drain_pipe(pipe, MAX_STT_PIPE_BYTES),
        None => Ok(Vec::new()),
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_child_tree(&mut child);
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(SttError::Timeout {
                        binary: binary.display().to_string(),
                        timeout_ms: timeout.as_millis() as u64,
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                terminate_child_tree(&mut child);
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(SttError::Io(e.to_string()));
            }
        }
    };

    let stdout_bytes = stdout_handle
        .join()
        .map_err(|_| SttError::Io("stdout drain thread panicked".into()))?
        .map_err(|e| SttError::Io(e.to_string()))?;
    let stderr_bytes = stderr_handle
        .join()
        .map_err(|_| SttError::Io("stderr drain thread panicked".into()))?
        .map_err(|e| SttError::Io(e.to_string()))?;
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    Ok((stdout, stderr, status.code()))
}

fn clean_stt_output(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        // Strip bracketed non-speech markers occasionally emitted by whisper (e.g. "[BLANK_AUDIO]")
        .filter(|line| !matches!(*line, "[BLANK_AUDIO]" | "(blank audio)" | "[SILENCE]"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn random_hex_suffix() -> String {
    #[cfg(unix)]
    {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 16];
            if f.read_exact(&mut buf).is_ok() {
                let mut s = String::with_capacity(32);
                for b in buf {
                    use std::fmt::Write;
                    let _ = write!(&mut s, "{b:02x}");
                }
                return s;
            }
        }
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{seq:x}_{nanos:x}")
}

/// RAII temporary working directory cleaned up automatically on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create() -> Result<Self, SttError> {
        let base = env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..32u32 {
            let rand = random_hex_suffix();
            let dir = base.join(format!("talon_voice_stt_{pid}_{rand}_{attempt}"));
            let create_res = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    fs::DirBuilder::new().mode(0o700).create(&dir)
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(&dir)
                }
            };
            match create_res {
                Ok(()) => return Ok(Self { path: dir }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SttError::Io(e.to_string())),
            }
        }
        Err(SttError::Io(
            "failed to create exclusive temporary directory for STT".into(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Direct Browser Web Speech API Ingestion Adapter
// ---------------------------------------------------------------------------

/// Direct speech recognition payload streamed from the Control Center UI's
/// browser Web Speech API (`SpeechRecognition` / `webkitSpeechRecognition`).
#[derive(Debug, Clone, PartialEq)]
pub struct WebSpeechTranscript {
    /// Recognized transcript text (Arabic, English, or mixed).
    pub transcript: String,
    /// Optional BCP-47 locale reported by the browser (e.g., `"ar-DZ"`, `"ar-SA"`, `"en-US"`).
    pub locale: Option<String>,
    /// Optional recognition confidence in `[0.0, 1.0]` reported by `SpeechRecognitionAlternative`.
    pub confidence: Option<f32>,
    /// Whether this is a finalized transcript (`isFinal == true`) or an interim hypothesis.
    pub is_final: bool,
}

impl WebSpeechTranscript {
    /// Creates a finalized Web Speech transcript payload.
    pub fn final_text(
        transcript: impl Into<String>,
        locale: Option<impl Into<String>>,
        confidence: Option<f32>,
    ) -> Self {
        Self {
            transcript: transcript.into(),
            locale: locale.map(Into::into),
            confidence: confidence.map(|c| c.clamp(0.0, 1.0)),
            is_final: true,
        }
    }

    /// Creates an interim (streaming partial) Web Speech transcript payload.
    pub fn interim_text(transcript: impl Into<String>, locale: Option<impl Into<String>>) -> Self {
        Self {
            transcript: transcript.into(),
            locale: locale.map(Into::into),
            confidence: None,
            is_final: false,
        }
    }

    /// Converts this Web Speech payload into a canonical [`TranscriptResult`].
    pub fn into_transcript_result(self) -> TranscriptResult {
        let trimmed = self.transcript.trim().to_string();
        let detected = detect_language(&trimmed);
        let language = if detected == Language::Unknown {
            language_from_bcp47(self.locale.as_deref())
        } else {
            detected
        };
        TranscriptResult {
            text: trimmed,
            language,
            backend: SttBackendKind::BrowserWebSpeech.as_str().to_string(),
            confidence: self.confidence.map(|c| c.clamp(0.0, 1.0)),
            is_final: self.is_final,
            elapsed_ms: 0,
        }
    }
}

fn language_from_bcp47(locale: Option<&str>) -> Language {
    let Some(loc) = locale else {
        return Language::Unknown;
    };
    let lower = loc.trim().to_ascii_lowercase();
    if lower.starts_with("ar") {
        Language::Arabic
    } else if lower.starts_with("en") {
        Language::English
    } else {
        Language::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_builder_constructs_safe_discrete_arguments() {
        let wav = Path::new("/tmp/test_audio.wav");
        let out_dir = Path::new("/tmp/out");

        let wc = build_stt_argv(
            SttBackendKind::WhisperCli,
            wav,
            out_dir,
            Some("/models/ggml-small.bin"),
            Some("ar-DZ"),
        )
        .unwrap();
        let wc_strs: Vec<String> = wc
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            wc_strs,
            vec![
                "-m",
                "/models/ggml-small.bin",
                "-f",
                "/tmp/test_audio.wav",
                "--no-timestamps",
                "-l",
                "ar"
            ]
        );

        let w = build_stt_argv(
            SttBackendKind::Whisper,
            wav,
            out_dir,
            None,
            Some("en-US"),
        )
        .unwrap();
        let w_strs: Vec<String> = w
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            w_strs,
            vec![
                "--model",
                "base",
                "--output_format",
                "txt",
                "--output_dir",
                "/tmp/out",
                "--language",
                "en",
                "--",
                "/tmp/test_audio.wav"
            ]
        );

        let vosk = build_stt_argv(
            SttBackendKind::VoskTranscriber,
            wav,
            out_dir,
            Some("/models/vosk-model-ar"),
            Some("ar"),
        )
        .unwrap();
        let vosk_strs: Vec<String> = vosk
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            vosk_strs,
            vec!["-i", "/tmp/test_audio.wav", "-m", "/models/vosk-model-ar"]
        );
    }

    #[test]
    fn validation_blocks_shell_injection_and_flag_injection() {
        assert!(validate_language_hint("ar; rm -rf /").is_err());
        assert!(validate_language_hint("$(whoami)").is_err());
        assert!(validate_language_hint("--evil-flag").is_err());
        assert!(validate_language_hint("en\0ar").is_err());
        assert!(validate_language_hint("ar-DZ").is_ok());
        assert!(validate_language_hint("auto").is_ok());

        assert!(validate_model_arg("--malicious").is_err());
        assert!(validate_model_arg("model\n--bad").is_err());
        assert!(validate_model_arg("").is_err());
        assert!(validate_model_arg("/opt/models/ggml-medium.bin").is_ok());

        // PATH lookup rejects path traversal names
        assert!(find_binary_on_path("../sh").is_none());
        assert!(find_binary_on_path("/bin/sh").is_none());
    }

    #[test]
    fn web_speech_transcript_ingestion_preserves_language_and_confidence() {
        let ws = WebSpeechTranscript::final_text("افتح المتصفح ثم اكتب rust", Some("ar-DZ"), Some(0.94));
        let res = ws.into_transcript_result();
        assert_eq!(res.backend, "browser-web-speech");
        assert_eq!(res.language, Language::Mixed);
        assert_eq!(res.confidence, Some(0.94));
        assert!(res.is_final);
        let json = res.to_json();
        assert!(json.contains("\"backend\":\"browser-web-speech\""));
        assert!(json.contains("\"is_final\":true"));
    }

    #[test]
    fn local_binary_stt_can_execute_safe_mock_executable_without_shell() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Create a temporary executable script mimicking `vosk-transcriber` echoing Arabic text.
            let dir = TempDirGuard::create().unwrap();
            let script = dir.path().join("vosk-transcriber");
            fs::write(
                &script,
                "#!/bin/sh\nprintf '%s\\n' 'افتح المتصفح ثم اكتب rust lang ثم اضغط Enter'\n",
            )
            .unwrap();
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();

            let cfg = SttConfig {
                preferred_backend: Some(SttBackendKind::VoskTranscriber),
                explicit_binary_path: Some(script),
                model: None,
                language_hint: Some("ar".to_string()),
                timeout_ms: 5_000,
            };
            let stt = LocalBinaryStt::new(cfg);
            assert!(stt.is_available());
            assert_eq!(stt.backend_name(), "vosk-transcriber");

            let wav = WavAudio::mono_16k(vec![0i16; 1600]);
            let res = stt.transcribe_wav(&wav, None).unwrap();
            assert_eq!(res.text, "افتح المتصفح ثم اكتب rust lang ثم اضغط Enter");
            assert_eq!(res.language, Language::Mixed);
            assert_eq!(res.backend, "vosk-transcriber");
        }
    }

    #[test]
    fn local_binary_stt_enforces_subprocess_timeout() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let dir = TempDirGuard::create().unwrap();
            let script = dir.path().join("vosk-transcriber");
            fs::write(&script, "#!/bin/sh\nsleep 3\n").unwrap();
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();

            let cfg = SttConfig {
                preferred_backend: Some(SttBackendKind::VoskTranscriber),
                explicit_binary_path: Some(script),
                model: None,
                language_hint: None,
                timeout_ms: 80,
            };
            let stt = LocalBinaryStt::new(cfg);
            let wav = WavAudio::mono_16k(vec![0i16; 1600]);
            let err = stt.transcribe_wav(&wav, None).unwrap_err();
            assert!(
                matches!(err, SttError::Timeout { .. }),
                "expected SttError::Timeout, got {err:?}"
            );
        }
    }
}
