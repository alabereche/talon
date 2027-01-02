//! # `talon-voice` — The Ears of TALON
//!
//! Pure-Rust, zero-external-dependency Audio DSP, Voice Activity Detection,
//! Spectral Subtraction Noise Gating, Pluggable Offline STT Adapter, and
//! Bilingual Arabic + English Voice-to-MCP Command Compiler.
//!
//! ## Architecture
//! - [`wav`]: RIFF/WAVE PCM16 mono/stereo encoder/decoder, linear resampler, and deterministic
//!   synthetic voiced-formant speech + noise generator.
//! - [`dsp`]: Radix-2 Cooley-Tukey FFT/IFFT, Hann / sqrt-Hann windows, pre-emphasis filter,
//!   multi-feature [`VadEngine`] (RMS dBFS, ZCR, Spectral Flatness Measure, adaptive noise floor,
//!   attack/release hangover), and Overlap-Add Spectral Subtraction (`denoise_pcm`).
//! - [`intent`]: Arabic/English normalizer, highest-priority vocal emergency kill-switch
//!   (`is_emergency_stop`), compound multi-step command splitter (`ثم`, `وبعدها`, `and then`,
//!   `then`), and deterministic MCP `PlannedToolCall` compiler with `DelegateToAgent` fallback.
//! - [`stt`]: Safe PATH discovery and argument-array wrapper for offline STT binaries
//!   (`whisper-cli`, `whisper`, `vosk-transcriber`) plus direct Browser Web Speech API ingestion.

pub mod dsp;
pub mod intent;
pub mod stt;
pub mod wav;

use std::fmt;

pub use dsp::{
    compute_snr_db, de_emphasis, denoise_pcm, denoise_pcm_with_config, dominant_frequency_hz,
    fft_in_place, hann_window, ifft_in_place, power_spectrum, pre_emphasis, real_fft_padded,
    rms_dbfs, rms_energy, spectral_flatness, sqrt_hann_window, zero_crossing_rate, Complex,
    DenoiseConfig, DspError, FrameMetrics, SpeechSegment, VadConfig, VadEngine,
    DEFAULT_PRE_EMPHASIS_COEFF, MAX_FFT_SIZE, MIN_DBFS,
};
pub use intent::{
    compile_voice_command, detect_language, is_emergency_stop, json_escape, normalize_arabic,
    normalize_text, JsonArg, Language, PlannedToolCall, VoiceCommandPlan, VoiceIntent,
};
pub use stt::{
    build_stt_argv, detect_local_backends, find_binary_on_path, validate_language_hint,
    validate_model_arg, DetectedSttBackend, LocalBinaryStt, SttBackendKind, SttConfig, SttEngine,
    SttError, TranscriptResult, WebSpeechTranscript,
};
pub use wav::{
    decode_wav, encode_wav, f32_to_i16, generate_synthetic_speech, i16_to_f32, read_wav_file,
    write_wav_file, DeterministicRng, SyntheticSegment, WavAudio, WavError, MAX_SAMPLE_RATE,
    MAX_WAV_SAMPLES, MIN_SAMPLE_RATE,
};

/// Unified error type returned by [`VoicePipeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceError {
    Wav(WavError),
    Dsp(DspError),
    Stt(SttError),
}

impl fmt::Display for VoiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VoiceError::Wav(e) => write!(f, "WAV error: {e}"),
            VoiceError::Dsp(e) => write!(f, "DSP error: {e}"),
            VoiceError::Stt(e) => write!(f, "STT error: {e}"),
        }
    }
}

impl std::error::Error for VoiceError {}

impl From<WavError> for VoiceError {
    fn from(err: WavError) -> Self {
        VoiceError::Wav(err)
    }
}

impl From<DspError> for VoiceError {
    fn from(err: DspError) -> Self {
        VoiceError::Dsp(err)
    }
}

impl From<SttError> for VoiceError {
    fn from(err: SttError) -> Self {
        VoiceError::Stt(err)
    }
}

/// Configuration for [`VoicePipeline`].
#[derive(Debug, Clone)]
pub struct VoicePipelineConfig {
    /// Target DSP processing sample rate in Hz (default `16_000` Hz).
    pub target_sample_rate: u32,
    /// Apply Overlap-Add Spectral Subtraction before VAD/STT (default `true`).
    pub enable_denoise: bool,
    /// Multi-feature VAD tuning parameters.
    pub vad_config: VadConfig,
    /// Spectral Subtraction Noise Gate parameters.
    pub denoise_config: DenoiseConfig,
    /// Local STT subprocess configuration.
    pub stt_config: SttConfig,
    /// Optional language hint forwarded to the STT backend (e.g., `"ar"`, `"en"`, `"auto"`).
    pub language_hint: Option<String>,
}

impl Default for VoicePipelineConfig {
    fn default() -> Self {
        Self {
            target_sample_rate: 16_000,
            enable_denoise: true,
            vad_config: VadConfig::default(),
            denoise_config: DenoiseConfig::default(),
            stt_config: SttConfig::default(),
            language_hint: None,
        }
    }
}

/// Acoustic and VAD telemetry recorded during audio pipeline processing.
#[derive(Debug, Clone, PartialEq)]
pub struct AudioTelemetry {
    pub input_sample_rate: u32,
    pub processed_sample_rate: u32,
    pub input_duration_ms: u32,
    pub speech_duration_ms: u32,
    pub segment_count: usize,
    pub peak_db: f64,
    pub avg_snr_db: f64,
    pub denoised: bool,
}

impl AudioTelemetry {
    /// Serializes audio telemetry to compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let peak = if self.peak_db.is_finite() {
            self.peak_db
        } else {
            MIN_DBFS
        };
        let snr = if self.avg_snr_db.is_finite() {
            self.avg_snr_db
        } else {
            0.0
        };
        format!(
            "{{\"input_sample_rate\":{},\"processed_sample_rate\":{},\"input_duration_ms\":{},\"speech_duration_ms\":{},\"segment_count\":{},\"peak_db\":{:.2},\"avg_snr_db\":{:.2},\"denoised\":{}}}",
            self.input_sample_rate,
            self.processed_sample_rate,
            self.input_duration_ms,
            self.speech_duration_ms,
            self.segment_count,
            peak,
            snr,
            if self.denoised { "true" } else { "false" }
        )
    }
}

/// Complete output of a [`VoicePipeline`] invocation, ready for MCP tool responses or UI streaming.
#[derive(Debug, Clone, PartialEq)]
pub struct VoicePipelineOutput {
    pub telemetry: Option<AudioTelemetry>,
    pub segments: Vec<SpeechSegment>,
    pub transcript: Option<TranscriptResult>,
    pub plan: Option<VoiceCommandPlan>,
    pub stt_backend: String,
    pub stt_available: bool,
    pub warnings: Vec<String>,
}

impl VoicePipelineOutput {
    /// Returns `true` if the compiled command plan triggered the vocal emergency kill-switch.
    pub fn is_emergency_stop(&self) -> bool {
        self.plan
            .as_ref()
            .map(|p| p.is_emergency_stop)
            .unwrap_or(false)
    }

    /// Serializes the complete pipeline output (metadata, transcript, and compiled MCP plan)
    /// into compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let telemetry_json = match &self.telemetry {
            Some(t) => t.to_json(),
            None => "null".to_string(),
        };

        let mut segments_json = String::from("[");
        for (i, seg) in self.segments.iter().enumerate() {
            if i > 0 {
                segments_json.push(',');
            }
            segments_json.push_str(&seg.to_metadata_json());
        }
        segments_json.push(']');

        let transcript_json = match &self.transcript {
            Some(tr) => tr.to_json(),
            None => "null".to_string(),
        };

        let plan_json = match &self.plan {
            Some(pl) => pl.to_json(),
            None => "null".to_string(),
        };

        let mut warnings_json = String::from("[");
        for (i, w) in self.warnings.iter().enumerate() {
            if i > 0 {
                warnings_json.push(',');
            }
            warnings_json.push('"');
            warnings_json.push_str(&json_escape(w));
            warnings_json.push('"');
        }
        warnings_json.push(']');

        format!(
            "{{\"stt_backend\":\"{}\",\"stt_available\":{},\"is_emergency_stop\":{},\"telemetry\":{},\"segments\":{},\"transcript\":{},\"plan\":{},\"warnings\":{}}}",
            json_escape(&self.stt_backend),
            if self.stt_available { "true" } else { "false" },
            if self.is_emergency_stop() {
                "true"
            } else {
                "false"
            },
            telemetry_json,
            segments_json,
            transcript_json,
            plan_json,
            warnings_json
        )
    }
}

/// End-to-end voice processing pipeline combining:
/// `WAV/PCM16 -> Resample -> Spectral Subtraction Denoise -> Multi-Feature VAD -> STT/WebSpeech -> Bilingual Intent Compiler`.
pub struct VoicePipeline {
    config: VoicePipelineConfig,
    stt_engine: Box<dyn SttEngine>,
}

impl Default for VoicePipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl VoicePipeline {
    /// Creates a `VoicePipeline` with 16 kHz defaults and auto-detected offline STT backend.
    pub fn new() -> Self {
        let config = VoicePipelineConfig::default();
        let stt_engine = Box::new(LocalBinaryStt::new(config.stt_config.clone()));
        Self { config, stt_engine }
    }

    /// Creates a `VoicePipeline` with explicit DSP and STT configurations.
    pub fn with_config(config: VoicePipelineConfig) -> Self {
        let stt_engine = Box::new(LocalBinaryStt::new(config.stt_config.clone()));
        Self { config, stt_engine }
    }

    /// Creates a `VoicePipeline` backed by a custom [`SttEngine`] implementation.
    pub fn with_stt_engine(config: VoicePipelineConfig, stt_engine: Box<dyn SttEngine>) -> Self {
        Self { config, stt_engine }
    }

    /// Returns a reference to the active pipeline configuration.
    pub fn config(&self) -> &VoicePipelineConfig {
        &self.config
    }

    /// Lists all local offline STT binaries discovered on `PATH`.
    pub fn detected_local_stt_backends(&self) -> Vec<DetectedSttBackend> {
        detect_local_backends()
    }

    /// Returns `true` if the attached STT engine is ready for offline transcription.
    pub fn is_stt_available(&self) -> bool {
        self.stt_engine.is_available()
    }

    /// Fast-path vocal emergency kill-switch check on raw spoken text.
    pub fn is_emergency_stop(&self, text: &str) -> bool {
        is_emergency_stop(text)
    }

    /// Fast-path compilation of a text transcript into a bilingual [`VoiceCommandPlan`].
    pub fn compile_transcript(&self, text: &str) -> VoiceCommandPlan {
        compile_voice_command(text)
    }

    /// Ingests a direct transcript from the Control Center's browser Web Speech API
    /// and compiles it into a structured [`VoicePipelineOutput`].
    ///
    /// Even on interim (non-final) hypotheses, an emergency stop phrase immediately
    /// produces a highest-priority `EmergencyStop` plan so automation halts without delay.
    pub fn process_web_speech(&self, input: WebSpeechTranscript) -> VoicePipelineOutput {
        let tr = input.into_transcript_result();
        let plan = if tr.text.is_empty() {
            None
        } else {
            Some(compile_voice_command(&tr.text))
        };

        VoicePipelineOutput {
            telemetry: None,
            segments: Vec::new(),
            transcript: Some(tr),
            plan,
            stt_backend: SttBackendKind::BrowserWebSpeech.as_str().to_string(),
            stt_available: true,
            warnings: Vec::new(),
        }
    }

    /// Decodes mono or stereo PCM16 WAV bytes and runs the full DSP + VAD + STT + Intent pipeline.
    pub fn process_wav_bytes(&self, wav_bytes: &[u8]) -> Result<VoicePipelineOutput, VoiceError> {
        let wav = decode_wav(wav_bytes)?;
        let mono = wav.to_mono_i16();
        self.process_pcm16(&mono, wav.sample_rate)
    }

    /// Runs full DSP (`resample -> denoise -> VAD`) on mono PCM16 audio and, if speech is
    /// detected and a local/custom STT engine is available, transcribes and compiles the
    /// resulting bilingual [`VoiceCommandPlan`].
    pub fn process_pcm16(
        &self,
        pcm16: &[i16],
        sample_rate: u32,
    ) -> Result<VoicePipelineOutput, VoiceError> {
        let (telemetry, segments, target_sr) = self.run_audio_dsp(pcm16, sample_rate)?;
        let stt_available = self.stt_engine.is_available();
        let stt_backend = self.stt_engine.backend_name().to_string();
        let mut warnings = Vec::new();

        if segments.is_empty() {
            return Ok(VoicePipelineOutput {
                telemetry: Some(telemetry),
                segments,
                transcript: None,
                plan: None,
                stt_backend,
                stt_available,
                warnings,
            });
        }

        if !stt_available {
            warnings.push(
                "No local STT binary detected on PATH (whisper-cli/whisper/vosk-transcriber); returning VAD segments only. Use Web Speech API or install whisper-cli for offline transcription."
                    .to_string(),
            );
            return Ok(VoicePipelineOutput {
                telemetry: Some(telemetry),
                segments,
                transcript: None,
                plan: None,
                stt_backend,
                stt_available,
                warnings,
            });
        }

        // Concatenate extracted speech segments separated by 120 ms of silence for coherent STT decoding.
        let pause_samples = ((target_sr as usize) * 120) / 1000;
        let mut combined_pcm = Vec::new();
        for (i, seg) in segments.iter().enumerate() {
            if i > 0 {
                combined_pcm.resize(combined_pcm.len() + pause_samples, 0);
            }
            combined_pcm.extend_from_slice(&seg.samples);
        }

        let speech_wav = WavAudio::new(target_sr, 1, combined_pcm)?;
        let transcript = self
            .stt_engine
            .transcribe_wav(&speech_wav, self.config.language_hint.as_deref())?;
        let plan = if transcript.text.is_empty() {
            None
        } else {
            Some(compile_voice_command(&transcript.text))
        };

        Ok(VoicePipelineOutput {
            telemetry: Some(telemetry),
            segments,
            transcript: Some(transcript),
            plan,
            stt_backend,
            stt_available,
            warnings,
        })
    }

    /// Hybrid browser + DSP path: runs Spectral Subtraction and VAD telemetry on raw PCM16
    /// audio while ingesting the accompanying browser Web Speech API transcript.
    pub fn process_pcm16_with_web_speech(
        &self,
        pcm16: &[i16],
        sample_rate: u32,
        web_speech: WebSpeechTranscript,
    ) -> Result<VoicePipelineOutput, VoiceError> {
        let (telemetry, segments, _target_sr) = self.run_audio_dsp(pcm16, sample_rate)?;
        let tr = web_speech.into_transcript_result();
        let plan = if tr.text.is_empty() {
            None
        } else {
            Some(compile_voice_command(&tr.text))
        };

        Ok(VoicePipelineOutput {
            telemetry: Some(telemetry),
            segments,
            transcript: Some(tr),
            plan,
            stt_backend: SttBackendKind::BrowserWebSpeech.as_str().to_string(),
            stt_available: true,
            warnings: Vec::new(),
        })
    }

    fn run_audio_dsp(
        &self,
        pcm16: &[i16],
        sample_rate: u32,
    ) -> Result<(AudioTelemetry, Vec<SpeechSegment>, u32), VoiceError> {
        if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&sample_rate) {
            return Err(VoiceError::Wav(WavError::InvalidSampleRate(sample_rate)));
        }
        if pcm16.len() > MAX_WAV_SAMPLES {
            return Err(VoiceError::Wav(WavError::InvalidDataLength(format!(
                "PCM sample count {} exceeds maximum allowed {}",
                pcm16.len(),
                MAX_WAV_SAMPLES
            ))));
        }
        let target_sr = if (MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&self.config.target_sample_rate) {
            self.config.target_sample_rate
        } else {
            16_000
        };

        let input_duration_ms =
            ((pcm16.len() as u64) * 1000 / (sample_rate as u64)).min(u32::MAX as u64) as u32;
        let resampled = if sample_rate != target_sr {
            let wav = WavAudio::new(sample_rate, 1, pcm16.to_vec())?;
            wav.resample_mono_i16(target_sr)?
        } else {
            pcm16.to_vec()
        };

        // Run multi-feature VAD on the original audio first so adaptive noise-floor SNR metrics
        // reflect real input conditions, then optionally denoise the signal for STT output.
        let mut vad_cfg = self.config.vad_config.clone();
        vad_cfg.sample_rate = target_sr;
        let mut vad = VadEngine::new(vad_cfg)?;
        let mut segments = vad.detect_segments(&resampled);

        if self.config.enable_denoise && !segments.is_empty() {
            let mut denoise_cfg = self.config.denoise_config.clone();
            denoise_cfg.sample_rate = target_sr;
            let cleaned_full = denoise_pcm_with_config(&resampled, &denoise_cfg);
            // Slice denoised audio back into each detected segment boundary so STT receives
            // clean speech while preserving exact VAD timestamps & input SNR telemetry.
            for seg in &mut segments {
                let start_idx =
                    (((seg.start_ms as u64) * (target_sr as u64)) / 1000) as usize;
                let end_idx = ((((seg.end_ms as u64) * (target_sr as u64)) / 1000) as usize)
                    .min(cleaned_full.len());
                if end_idx > start_idx {
                    seg.samples = cleaned_full[start_idx..end_idx].to_vec();
                }
            }
        }

        let speech_duration_ms: u32 = segments.iter().map(SpeechSegment::duration_ms).sum();
        let peak_db = segments
            .iter()
            .map(|s| s.peak_db)
            .fold(MIN_DBFS, f64::max);
        let avg_snr_db = if segments.is_empty() {
            0.0
        } else {
            segments.iter().map(|s| s.avg_snr_db).sum::<f64>() / (segments.len() as f64)
        };

        let telemetry = AudioTelemetry {
            input_sample_rate: sample_rate,
            processed_sample_rate: target_sr,
            input_duration_ms,
            speech_duration_ms,
            segment_count: segments.len(),
            peak_db,
            avg_snr_db,
            denoised: self.config.enable_denoise,
        };

        Ok((telemetry, segments, target_sr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockStt {
        transcript: String,
    }

    impl SttEngine for MockStt {
        fn backend_name(&self) -> &str {
            "mock-stt"
        }

        fn is_available(&self) -> bool {
            true
        }

        fn transcribe_wav(
            &self,
            audio: &WavAudio,
            _language_hint: Option<&str>,
        ) -> Result<TranscriptResult, SttError> {
            assert!(!audio.samples.is_empty());
            assert_eq!(audio.sample_rate, 16_000);
            assert_eq!(audio.channels, 1);
            Ok(TranscriptResult {
                text: self.transcript.clone(),
                language: detect_language(&self.transcript),
                backend: "mock-stt".to_string(),
                confidence: Some(0.95),
                is_final: true,
                elapsed_ms: 4,
            })
        }
    }

    #[test]
    fn full_wav_to_vad_denoise_stt_bilingual_plan_pipeline() {
        let audio = generate_synthetic_speech(
            16_000,
            &[
                SyntheticSegment::Silence { duration_ms: 300 },
                SyntheticSegment::speech_vowel_a(550, 0.50),
                SyntheticSegment::Silence { duration_ms: 300 },
            ],
            0.025,
            31415,
        )
        .unwrap();
        let wav_bytes = encode_wav(&audio).unwrap();

        let pipeline = VoicePipeline::with_stt_engine(
            VoicePipelineConfig::default(),
            Box::new(MockStt {
                transcript: "افتح المتصفح ثم اكتب rust lang ثم اضغط Enter".to_string(),
            }),
        );

        let output = pipeline.process_wav_bytes(&wav_bytes).unwrap();
        assert!(!output.is_emergency_stop());
        assert_eq!(output.stt_backend, "mock-stt");
        assert!(output.stt_available);
        assert_eq!(output.segments.len(), 1);

        let telemetry = output.telemetry.as_ref().unwrap();
        assert_eq!(telemetry.input_sample_rate, 16_000);
        assert_eq!(telemetry.segment_count, 1);
        assert!(telemetry.denoised);
        assert!(telemetry.avg_snr_db > 8.0);

        let plan = output.plan.as_ref().unwrap();
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].tool, "app_launch");
        assert_eq!(plan.steps[1].tool, "keyboard_type");
        assert_eq!(plan.steps[2].tool, "keyboard_hotkey");

        let json = output.to_json();
        assert!(json.contains("\"stt_backend\":\"mock-stt\""));
        assert!(json.contains("\"app_launch\""));
        assert!(json.contains("\"keyboard_type\""));
        assert!(json.contains("\"keyboard_hotkey\""));
        assert!(json.contains("\"denoised\":true"));
    }

    #[test]
    fn pipeline_handles_stereo_44khz_resampling_and_vocal_emergency_stop() {
        // Generate mono 44.1 kHz speech and interleave into stereo.
        let mono_44k = generate_synthetic_speech(
            44_100,
            &[
                SyntheticSegment::Silence { duration_ms: 250 },
                SyntheticSegment::speech_vowel_i(450, 0.55),
                SyntheticSegment::Silence { duration_ms: 250 },
            ],
            0.01,
            27182,
        )
        .unwrap();
        let mut stereo = Vec::with_capacity(mono_44k.samples.len() * 2);
        for &s in &mono_44k.samples {
            stereo.push(s);
            stereo.push(s);
        }
        let stereo_wav = WavAudio::new(44_100, 2, stereo).unwrap();
        let bytes = stereo_wav.to_wav_bytes().unwrap();

        let pipeline = VoicePipeline::with_stt_engine(
            VoicePipelineConfig::default(),
            Box::new(MockStt {
                transcript: "تَوَقَّف!".to_string(),
            }),
        );

        let out = pipeline.process_wav_bytes(&bytes).unwrap();
        assert!(out.is_emergency_stop());
        assert_eq!(out.telemetry.as_ref().unwrap().input_sample_rate, 44_100);
        assert_eq!(
            out.telemetry.as_ref().unwrap().processed_sample_rate,
            16_000
        );
        let plan = out.plan.as_ref().unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].intent, VoiceIntent::EmergencyStop);
    }

    #[test]
    fn hybrid_pcm_plus_web_speech_and_interim_kill_switch() {
        let pipeline = VoicePipeline::new();

        // Interim browser Web Speech emergency stop triggers immediately!
        let interim = WebSpeechTranscript::interim_text("kill switch", Some("en-US"));
        let out_kill = pipeline.process_web_speech(interim);
        assert!(out_kill.is_emergency_stop());
        assert_eq!(
            out_kill.plan.as_ref().unwrap().steps[0].intent,
            VoiceIntent::EmergencyStop
        );

        // Hybrid DSP + Web Speech path
        let clip = generate_synthetic_speech(
            16_000,
            &[
                SyntheticSegment::Silence { duration_ms: 250 },
                SyntheticSegment::speech_vowel_a(450, 0.50),
                SyntheticSegment::Silence { duration_ms: 250 },
            ],
            0.015,
            555,
        )
        .unwrap();
        let ws = WebSpeechTranscript::final_text("انقر على زر الإرسال", Some("ar-SA"), Some(0.97));
        let out = pipeline
            .process_pcm16_with_web_speech(&clip.samples, 16_000, ws)
            .unwrap();
        assert!(!out.is_emergency_stop());
        assert_eq!(out.segments.len(), 1);
        assert_eq!(
            out.plan.as_ref().unwrap().steps[0].intent,
            VoiceIntent::ClickTarget {
                target: "الإرسال".to_string(),
                double_click: false
            }
        );
    }

    #[test]
    fn pipeline_gracefully_handles_missing_local_stt_and_pure_noise() {
        let mut cfg = VoicePipelineConfig::default();
        cfg.stt_config.explicit_binary_path = Some("/nonexistent/whisper-cli-xyz".into());
        let pipeline = VoicePipeline::with_config(cfg);
        assert!(!pipeline.is_stt_available());

        // Speech clip with no local STT -> extracts VAD segment + warning, does not error.
        let speech_clip = generate_synthetic_speech(
            16_000,
            &[
                SyntheticSegment::Silence { duration_ms: 300 },
                SyntheticSegment::speech_vowel_a(450, 0.48),
                SyntheticSegment::Silence { duration_ms: 300 },
            ],
            0.01,
            888,
        )
        .unwrap();
        let out = pipeline
            .process_pcm16(&speech_clip.samples, 16_000)
            .unwrap();
        assert_eq!(out.segments.len(), 1);
        assert!(out.plan.is_none());
        assert!(!out.warnings.is_empty());

        // Pure noise clip -> 0 segments, 0 warnings, no STT invocation.
        let noise_clip = generate_synthetic_speech(
            16_000,
            &[SyntheticSegment::NoiseBurst {
                duration_ms: 800,
                std_dev: 0.04,
            }],
            0.0,
            999,
        )
        .unwrap();
        let noise_out = pipeline.process_pcm16(&noise_clip.samples, 16_000).unwrap();
        assert!(noise_out.segments.is_empty());
        assert!(noise_out.plan.is_none());
    }

    #[test]
    fn comprehensive_bilingual_30_phrase_matrix() {
        let pipeline = VoicePipeline::new();
        let matrix: &[(&str, &str, bool)] = &[
            // Kill-switches (10)
            ("توقف", "kill_switch", true),
            ("قِف!", "kill_switch", true),
            ("أَوْقِف", "kill_switch", true),
            ("إِلْغَاء", "kill_switch", true),
            ("بس", "kill_switch", true),
            ("stop", "kill_switch", true),
            ("halt", "kill_switch", true),
            ("abort", "kill_switch", true),
            ("cancel now", "kill_switch", true),
            ("kill switch", "kill_switch", true),
            // App launches (6)
            ("افتح المتصفح", "app_launch", false),
            ("افتح الطرفية", "app_launch", false),
            ("افتح الملفات", "app_launch", false),
            ("open firefox", "app_launch", false),
            ("launch terminal", "app_launch", false),
            ("open calculator", "app_launch", false),
            // Clicking & targeting (6)
            ("اضغط على حفظ", "click_element", false),
            ("انقر على زر الإرسال", "click_element", false),
            ("اضغط رقم 5", "click_element", false),
            ("click submit", "click_element", false),
            ("click #12", "click_element", false),
            ("double click file", "click_element", false),
            // Typing (2)
            ("اكتب مرحبا بالعالم", "keyboard_type", false),
            ("type hello world", "keyboard_type", false),
            // Hotkeys & navigation (8)
            ("انسخ", "keyboard_hotkey", false),
            ("الصق", "keyboard_hotkey", false),
            ("احفظ", "keyboard_hotkey", false),
            ("تراجع", "keyboard_hotkey", false),
            ("اغلق النافذة", "keyboard_hotkey", false),
            ("انزل للأسفل", "mouse_scroll", false),
            ("اصعد للأعلى", "mouse_scroll", false),
            ("switch window", "keyboard_hotkey", false),
            // Screen inspection & safety (6)
            ("اقرأ الشاشة", "desktop_inspect", false),
            ("ماذا على الشاشة", "desktop_inspect", false),
            ("خذ لقطة شاشة", "screen_capture", false),
            ("inspect screen", "desktop_inspect", false),
            ("screenshot", "screen_capture", false),
            ("verify audit", "audit_verify", false),
            // Agent delegation (2)
            ("رتب الملفات حسب التاريخ ولخص أهم النتائج", "delegate_to_agent", false),
            ("summarize the open document into three bullet points", "delegate_to_agent", false),
        ];

        assert!(matrix.len() >= 35);
        for &(phrase, expected_tool, expected_stop) in matrix {
            let plan = pipeline.compile_transcript(phrase);
            assert_eq!(
                plan.is_emergency_stop, expected_stop,
                "emergency_stop mismatch on '{phrase}'"
            );
            assert_eq!(plan.steps.len(), 1, "expected 1 step on '{phrase}'");
            assert_eq!(
                plan.steps[0].tool, expected_tool,
                "tool mismatch on '{phrase}': got {:?}",
                plan.steps[0]
            );
        }
    }
}
