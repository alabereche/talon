//! Production-grade pure-Rust Audio DSP engine (zero external dependencies):
//! - Radix-2 Cooley-Tukey in-place Complex FFT & IFFT + power/magnitude spectra
//! - Hann / periodic Hann / sqrt-Hann windows & Pre-emphasis / De-emphasis filters
//! - Multi-feature Voice Activity Detector (`VadEngine`) using RMS dBFS, Zero-Crossing Rate,
//!   Spectral Flatness Measure (SFM), adaptive noise-floor tracking, and attack/release hangover
//! - Overlap-Add Spectral Subtraction Noise Gate (`denoise_pcm`)

use std::f64::consts::PI;
use std::fmt;
use std::ops::{Add, Mul, Sub};

use crate::wav::{f32_to_i16, i16_to_f32, MAX_SAMPLE_RATE, MIN_SAMPLE_RATE};

/// Standard speech pre-emphasis coefficient (`y[n] = x[n] - 0.97 * x[n-1]`).
pub const DEFAULT_PRE_EMPHASIS_COEFF: f32 = 0.97;

/// Minimum dBFS floor used for silent frames to avoid `-inf`.
pub const MIN_DBFS: f64 = -100.0;

/// Maximum permitted FFT length (prevents unbounded allocations on adversarial inputs).
pub const MAX_FFT_SIZE: usize = 65_536;

/// Errors returned by DSP routines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DspError {
    /// FFT buffer length must be a non-zero power of two within [`MAX_FFT_SIZE`].
    InvalidFftSize(usize),
    /// Invalid configuration parameter.
    InvalidConfig(&'static str),
}

impl fmt::Display for DspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DspError::InvalidFftSize(n) => {
                write!(
                    f,
                    "FFT length must be a non-zero power of two <= {MAX_FFT_SIZE}, got {n}"
                )
            }
            DspError::InvalidConfig(msg) => write!(f, "invalid DSP configuration: {msg}"),
        }
    }
}

impl std::error::Error for DspError {}

// ---------------------------------------------------------------------------
// Complex Arithmetic & Radix-2 Cooley-Tukey FFT
// ---------------------------------------------------------------------------

/// Double-precision complex number for accurate spectral transforms.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Complex {
    pub re: f64,
    pub im: f64,
}

impl Complex {
    pub const ZERO: Self = Self { re: 0.0, im: 0.0 };

    #[inline]
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    /// Squared Euclidean magnitude `re^2 + im^2`.
    #[inline]
    pub fn norm_sq(self) -> f64 {
        self.re * self.re + self.im * self.im
    }

    /// Euclidean magnitude `sqrt(re^2 + im^2)`.
    #[inline]
    pub fn norm(self) -> f64 {
        self.re.hypot(self.im)
    }

    /// Complex conjugate `(re, -im)`.
    #[inline]
    pub const fn conj(self) -> Self {
        Self {
            re: self.re,
            im: -self.im,
        }
    }
}

impl Add for Complex {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            re: self.re + rhs.re,
            im: self.im + rhs.im,
        }
    }
}

impl Sub for Complex {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            re: self.re - rhs.re,
            im: self.im - rhs.im,
        }
    }
}

impl Mul for Complex {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self {
            re: self.re * rhs.re - self.im * rhs.im,
            im: self.re * rhs.im + self.im * rhs.re,
        }
    }
}

/// In-place iterative radix-2 decimation-in-time Cooley-Tukey Forward FFT.
///
/// Computes `X[k] = sum_{n=0}^{N-1} x[n] * exp(-2*pi*i*k*n / N)`.
/// Requires `buf.len()` to be a non-zero power of two <= [`MAX_FFT_SIZE`].
pub fn fft_in_place(buf: &mut [Complex]) -> Result<(), DspError> {
    let n = buf.len();
    if n == 0 || !n.is_power_of_two() || n > MAX_FFT_SIZE {
        return Err(DspError::InvalidFftSize(n));
    }
    if n == 1 {
        return Ok(());
    }

    // Bit-reversal permutation.
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }

    // Cooley-Tukey butterfly stages.
    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let angle = -2.0 * PI / (len as f64);
        let w_step = Complex::new(angle.cos(), angle.sin());

        for chunk_start in (0..n).step_by(len) {
            let mut w = Complex::new(1.0, 0.0);
            for k in 0..half {
                let u = buf[chunk_start + k];
                let v = buf[chunk_start + k + half] * w;
                buf[chunk_start + k] = u + v;
                buf[chunk_start + k + half] = u - v;
                w = w * w_step;
            }
        }
        len <<= 1;
    }

    Ok(())
}

/// In-place radix-2 Inverse FFT (`x[n] = (1/N) * sum X[k] * exp(+2*pi*i*k*n / N)`).
pub fn ifft_in_place(buf: &mut [Complex]) -> Result<(), DspError> {
    let n = buf.len();
    if n == 0 || !n.is_power_of_two() || n > MAX_FFT_SIZE {
        return Err(DspError::InvalidFftSize(n));
    }
    for c in buf.iter_mut() {
        *c = c.conj();
    }
    fft_in_place(buf)?;
    let inv_n = 1.0 / (n as f64);
    for c in buf.iter_mut() {
        *c = Complex::new(c.re * inv_n, -c.im * inv_n);
    }
    Ok(())
}

/// Computes the forward FFT of a real-valued slice, zero-padding (or truncating) to `fft_size`.
pub fn real_fft_padded(signal: &[f32], fft_size: usize) -> Result<Vec<Complex>, DspError> {
    if fft_size == 0 || !fft_size.is_power_of_two() || fft_size > MAX_FFT_SIZE {
        return Err(DspError::InvalidFftSize(fft_size));
    }
    let mut buf = vec![Complex::ZERO; fft_size];
    let copy_len = signal.len().min(fft_size);
    for i in 0..copy_len {
        buf[i] = Complex::new(signal[i] as f64, 0.0);
    }
    fft_in_place(&mut buf)?;
    Ok(buf)
}

/// Computes the one-sided power spectrum `|X[k]|^2` for `k = 0..=N/2`.
pub fn power_spectrum(fft_bins: &[Complex]) -> Vec<f64> {
    if fft_bins.is_empty() {
        return Vec::new();
    }
    let half = fft_bins.len() / 2 + 1;
    fft_bins[..half].iter().map(|c| c.norm_sq()).collect()
}

/// Returns `(peak_bin, frequency_hz)` of the strongest non-DC bin in a Hann-windowed FFT.
pub fn dominant_frequency_hz(signal: &[f32], sample_rate: u32) -> Option<(usize, f64)> {
    if signal.len() < 4 || sample_rate == 0 || signal.len() > MAX_FFT_SIZE {
        return None;
    }
    let fft_size = signal.len().checked_next_power_of_two()?;
    if fft_size > MAX_FFT_SIZE {
        return None;
    }
    let win = hann_window(signal.len());
    let windowed: Vec<f32> = signal.iter().zip(win.iter()).map(|(&s, &w)| s * w).collect();
    let bins = real_fft_padded(&windowed, fft_size).ok()?;
    let power = power_spectrum(&bins);
    if power.len() <= 2 {
        return None;
    }
    let mut best_bin = 1usize;
    let mut best_pow = -1.0f64;
    for (k, &p) in power.iter().enumerate().skip(1) {
        if p > best_pow {
            best_pow = p;
            best_bin = k;
        }
    }
    let freq = (best_bin as f64) * (sample_rate as f64) / (fft_size as f64);
    Some((best_bin, freq))
}

// ---------------------------------------------------------------------------
// Windowing & Pre-Emphasis Filters
// ---------------------------------------------------------------------------

/// Symmetric Hann window: `w[n] = 0.5 * (1 - cos(2*pi*n / (N - 1)))`.
pub fn hann_window(len: usize) -> Vec<f32> {
    if len == 0 {
        return Vec::new();
    }
    if len == 1 {
        return vec![1.0];
    }
    let denom = (len - 1) as f64;
    (0..len)
        .map(|n| (0.5 * (1.0 - (2.0 * PI * (n as f64) / denom).cos())) as f32)
        .collect()
}

/// Symmetric sine (`sqrt(Hann)`) window `w[n] = sin(pi * (n + 0.5) / N)`.
///
/// Applying this window on both STFT analysis and synthesis with 50% overlap
/// yields exact unity gain (`w[n]^2 + w[n + N/2]^2 == 1.0`) while smoothly
/// suppressing block-boundary artifacts after spectral modification.
pub fn sqrt_hann_window(len: usize) -> Vec<f64> {
    if len == 0 {
        return Vec::new();
    }
    let denom = len as f64;
    (0..len)
        .map(|n| (PI * ((n as f64) + 0.5) / denom).sin())
        .collect()
}

/// First-order high-pass pre-emphasis filter: `y[n] = x[n] - coeff * x[n - 1]`.
///
/// Use [`DEFAULT_PRE_EMPHASIS_COEFF`] (`0.97`) for standard speech processing.
pub fn pre_emphasis(samples: &[f32], coeff: f32) -> Vec<f32> {
    if samples.is_empty() {
        return Vec::new();
    }
    let c = if coeff.is_finite() {
        coeff.clamp(-0.9999, 0.9999)
    } else {
        0.0
    };
    let mut out = Vec::with_capacity(samples.len());
    out.push(samples[0]);
    for i in 1..samples.len() {
        out.push(samples[i] - c * samples[i - 1]);
    }
    out
}

/// Exact inverse of [`pre_emphasis`]: `y[n] = x[n] + coeff * y[n - 1]` (pole clamped to `|coeff| < 1`).
pub fn de_emphasis(samples: &[f32], coeff: f32) -> Vec<f32> {
    if samples.is_empty() {
        return Vec::new();
    }
    let c = if coeff.is_finite() {
        coeff.clamp(-0.9999, 0.9999)
    } else {
        0.0
    };
    let mut out = Vec::with_capacity(samples.len());
    let mut prev = samples[0];
    out.push(prev);
    for &x in &samples[1..] {
        let y = x + c * prev;
        out.push(y);
        prev = y;
    }
    out
}

// ---------------------------------------------------------------------------
// Per-Frame Acoustic Features
// ---------------------------------------------------------------------------

/// Root-mean-square linear amplitude of a normalized signal slice.
pub fn rms_energy(frame: &[f32]) -> f64 {
    if frame.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = frame.iter().map(|&x| (x as f64) * (x as f64)).sum();
    (sum_sq / (frame.len() as f64)).sqrt()
}

/// RMS energy in dBFS (floored at [`MIN_DBFS`] = `-100.0`).
pub fn rms_dbfs(frame: &[f32]) -> f64 {
    let rms = rms_energy(frame);
    if rms <= 1e-5 {
        MIN_DBFS
    } else {
        (20.0 * rms.log10()).max(MIN_DBFS)
    }
}

/// Zero-Crossing Rate in `[0.0, 1.0]`: fraction of adjacent sample pairs crossing zero.
pub fn zero_crossing_rate(frame: &[f32]) -> f64 {
    if frame.len() < 2 {
        return 0.0;
    }
    let mut crossings = 0usize;
    for pair in frame.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if (a >= 0.0 && b < 0.0) || (a < 0.0 && b >= 0.0) {
            crossings += 1;
        }
    }
    (crossings as f64) / ((frame.len() - 1) as f64)
}

/// Spectral Flatness Measure (Wiener entropy): `geometric_mean(P) / arithmetic_mean(P)` in `[0.0, 1.0]`.
///
/// Tonal voiced speech produces low values (typically `0.01..0.25`), whereas broadband
/// white or fan noise approaches `0.55..0.85`.
pub fn spectral_flatness(power_bins: &[f64]) -> f64 {
    if power_bins.is_empty() {
        return 1.0;
    }
    let n = power_bins.len() as f64;
    let arith_mean: f64 = power_bins.iter().copied().sum::<f64>() / n;
    if arith_mean <= 1e-18 {
        return 1.0;
    }
    let eps = (arith_mean * 1e-12).max(1e-24);
    let log_sum: f64 = power_bins.iter().map(|&p| p.max(eps).ln()).sum();
    let geom_mean = (log_sum / n).exp();
    (geom_mean / arith_mean).clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------
// Multi-Feature Voice Activity Detector (VadEngine)
// ---------------------------------------------------------------------------

/// Tuning parameters for [`VadEngine`].
#[derive(Debug, Clone)]
pub struct VadConfig {
    /// Expected input sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Analysis frame length in milliseconds (default `20` ms = 320 samples @ 16 kHz).
    pub frame_ms: usize,
    /// Frame hop/stride in milliseconds (default `10` ms = 160 samples @ 16 kHz).
    pub hop_ms: usize,
    /// Required RMS energy margin above the adaptive noise floor in dB (default `8.5` dB).
    pub energy_margin_db: f64,
    /// Absolute minimum RMS dBFS to be eligible as speech (default `-45.0` dBFS).
    pub min_speech_db: f64,
    /// Maximum Spectral Flatness Measure for speech frames (default `0.42`).
    /// Broadband fan/hiss noise exceeds this threshold and is rejected.
    pub max_sfm_speech: f64,
    /// Minimum Zero-Crossing Rate for speech frames (default `0.004`).
    pub min_zcr_speech: f64,
    /// Maximum Zero-Crossing Rate for speech frames (default `0.42`).
    pub max_zcr_speech: f64,
    /// Consecutive speech-positive frames required to open a segment (default `4` = 40 ms).
    /// Filters out brief mechanical keyboard clicks and impulse transients.
    pub attack_frames: usize,
    /// Hangover frames kept active after speech drops before closing a segment (default `14` = 140 ms).
    pub release_frames: usize,
    /// Minimum final segment duration in milliseconds (default `80` ms).
    pub min_segment_ms: u32,
    /// Exponential moving-average rate for adaptive noise-floor tracking on non-speech frames.
    pub noise_adapt_rate: f64,
    /// Audio padding prepended before detected speech onset (default `30` ms).
    pub pre_pad_ms: u32,
    /// Audio padding appended after final active speech frame (default `40` ms).
    pub post_pad_ms: u32,
}

impl Default for VadConfig {
    fn default() -> Self {
        Self {
            sample_rate: 16_000,
            frame_ms: 20,
            hop_ms: 10,
            energy_margin_db: 8.5,
            min_speech_db: -45.0,
            max_sfm_speech: 0.42,
            min_zcr_speech: 0.004,
            max_zcr_speech: 0.42,
            attack_frames: 4,
            release_frames: 14,
            min_segment_ms: 80,
            noise_adapt_rate: 0.06,
            pre_pad_ms: 30,
            post_pad_ms: 40,
        }
    }
}

/// Acoustic features computed for each 20 ms analysis frame.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameMetrics {
    pub frame_index: usize,
    pub time_ms: u32,
    pub rms_db: f64,
    pub zcr: f64,
    pub sfm: f64,
    pub noise_floor_db: f64,
    pub snr_db: f64,
    pub is_speech_frame: bool,
}

/// Contiguous voice segment extracted by [`VadEngine`].
#[derive(Debug, Clone, PartialEq)]
pub struct SpeechSegment {
    pub start_ms: u32,
    pub end_ms: u32,
    pub peak_db: f64,
    pub avg_snr_db: f64,
    pub samples: Vec<i16>,
}

impl SpeechSegment {
    /// Duration of this extracted speech segment in milliseconds.
    pub fn duration_ms(&self) -> u32 {
        self.end_ms.saturating_sub(self.start_ms)
    }

    /// Serializes segment metadata (without raw PCM payload) as a JSON object string.
    pub fn to_metadata_json(&self) -> String {
        format!(
            "{{\"start_ms\":{},\"end_ms\":{},\"duration_ms\":{},\"peak_db\":{:.2},\"avg_snr_db\":{:.2},\"sample_count\":{}}}",
            self.start_ms,
            self.end_ms,
            self.duration_ms(),
            finite_or_zero(self.peak_db),
            finite_or_zero(self.avg_snr_db),
            self.samples.len()
        )
    }
}

/// Multi-feature Voice Activity Detector with adaptive noise floor tracking and
/// attack/release hangover state machine.
#[derive(Debug, Clone)]
pub struct VadEngine {
    config: VadConfig,
    noise_floor_db: Option<f64>,
}

impl VadEngine {
    /// Creates a new `VadEngine` with the provided configuration.
    pub fn new(config: VadConfig) -> Result<Self, DspError> {
        if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&config.sample_rate) {
            return Err(DspError::InvalidConfig(
                "sample_rate must be within 8000..=192000 Hz",
            ));
        }
        if config.frame_ms == 0 || config.frame_ms > 1000 || config.hop_ms == 0 || config.hop_ms > 1000
        {
            return Err(DspError::InvalidConfig(
                "frame_ms and hop_ms must be within 1..=1000 ms",
            ));
        }
        Ok(Self {
            config,
            noise_floor_db: None,
        })
    }

    /// Creates a `VadEngine` configured for standard 16 kHz / 20 ms frame / 10 ms hop speech.
    pub fn default_16khz() -> Self {
        Self {
            config: VadConfig::default(),
            noise_floor_db: None,
        }
    }

    /// Resets the adaptive noise-floor state before processing an unrelated clip.
    pub fn reset(&mut self) {
        self.noise_floor_db = None;
    }

    /// Returns the active VAD configuration.
    pub fn config(&self) -> &VadConfig {
        &self.config
    }

    /// Returns the current tracked adaptive noise floor in dBFS (if initialized).
    pub fn current_noise_floor_db(&self) -> Option<f64> {
        self.noise_floor_db
    }

    /// Computes frame-by-frame acoustic features and raw frame speech decisions.
    pub fn analyze_frames(&mut self, samples_f32: &[f32]) -> Vec<FrameMetrics> {
        let frame_len = (((self.config.sample_rate as u64) * (self.config.frame_ms as u64) / 1000)
            as usize)
            .clamp(16, MAX_FFT_SIZE);
        let hop_len = (((self.config.sample_rate as u64) * (self.config.hop_ms as u64) / 1000)
            as usize)
            .max(1);
        if samples_f32.len() < frame_len {
            return Vec::new();
        }

        let fft_size = frame_len
            .checked_next_power_of_two()
            .unwrap_or(MAX_FFT_SIZE)
            .min(MAX_FFT_SIZE);
        let window = hann_window(frame_len);
        let num_frames = (samples_f32.len() - frame_len) / hop_len + 1;

        // Voice frequency band for SFM: 80 Hz .. min(4000 Hz, 0.45 * fs)
        let bin_hz = (self.config.sample_rate as f64) / (fft_size as f64);
        let low_bin = ((80.0 / bin_hz).floor() as usize).max(1);
        let max_voice_hz = 4000.0f64.min((self.config.sample_rate as f64) * 0.45);
        let high_bin = ((max_voice_hz / bin_hz).ceil() as usize).min(fft_size / 2);

        // Precompute raw per-frame features first so noise floor can be robustly bootstrapped.
        struct RawFrame {
            rms_db: f64,
            zcr: f64,
            sfm: f64,
        }
        let mut raw_frames = Vec::with_capacity(num_frames);
        let mut windowed = vec![0.0f32; frame_len];
        let mut fft_buf = vec![Complex::ZERO; fft_size];

        for idx in 0..num_frames {
            let start = idx * hop_len;
            let frame = &samples_f32[start..start + frame_len];
            let rms_db = rms_dbfs(frame);
            let zcr = zero_crossing_rate(frame);

            // Apply Hann window and compute FFT power spectrum.
            for i in 0..frame_len {
                windowed[i] = frame[i] * window[i];
                fft_buf[i] = Complex::new(windowed[i] as f64, 0.0);
            }
            for slot in &mut fft_buf[frame_len..fft_size] {
                *slot = Complex::ZERO;
            }
            let _ = fft_in_place(&mut fft_buf);
            let power = power_spectrum(&fft_buf);

            let sfm_slice = if high_bin > low_bin && high_bin < power.len() {
                &power[low_bin..=high_bin]
            } else if power.len() > 1 {
                &power[1..]
            } else {
                &power[..]
            };
            let sfm = spectral_flatness(sfm_slice);

            raw_frames.push(RawFrame { rms_db, zcr, sfm });
        }

        // Bootstrap noise floor from non-speech frames when available so push-to-talk
        // recordings that start immediately with voiced speech (t = 0 ms) are not mistaken
        // for background noise, while pure stationary fan noise tracks its true RMS level.
        let mut noise_floor = match self.noise_floor_db {
            Some(nf) => nf,
            None => {
                let mut non_speech_rms: Vec<f64> = raw_frames
                    .iter()
                    .filter(|r| {
                        r.sfm > self.config.max_sfm_speech
                            || r.zcr > self.config.max_zcr_speech
                            || r.rms_db < self.config.min_speech_db
                    })
                    .map(|r| r.rms_db)
                    .collect();

                if !non_speech_rms.is_empty() {
                    non_speech_rms.sort_by(|a, b| a.total_cmp(b));
                    let p20_idx =
                        (non_speech_rms.len() / 5).min(non_speech_rms.len().saturating_sub(1));
                    non_speech_rms[p20_idx].clamp(-85.0, -12.0)
                } else {
                    // Every frame in the clip is tonal voiced speech: initialize conservatively.
                    -55.0
                }
            }
        };

        let mut metrics = Vec::with_capacity(num_frames);
        for (idx, rf) in raw_frames.iter().enumerate() {
            let snr_db = rf.rms_db - noise_floor;
            let tonal_ok = rf.sfm <= self.config.max_sfm_speech;
            let zcr_ok = rf.zcr >= self.config.min_zcr_speech && rf.zcr <= self.config.max_zcr_speech;
            let energy_ok =
                rf.rms_db >= self.config.min_speech_db && snr_db >= self.config.energy_margin_db;
            let is_speech = energy_ok && tonal_ok && zcr_ok;

            if !is_speech {
                let rate = if rf.rms_db < noise_floor {
                    (self.config.noise_adapt_rate * 1.5).min(0.25)
                } else if !tonal_ok || !zcr_ok {
                    (self.config.noise_adapt_rate * 2.0).min(0.25)
                } else {
                    self.config.noise_adapt_rate
                };
                noise_floor = ((1.0 - rate) * noise_floor + rate * rf.rms_db).clamp(-90.0, -10.0);
            } else if rf.rms_db < noise_floor {
                noise_floor = (0.98 * noise_floor + 0.02 * rf.rms_db).clamp(-90.0, -10.0);
            }

            let time_ms = (idx as u64)
                .saturating_mul(self.config.hop_ms as u64)
                .min(u32::MAX as u64) as u32;
            metrics.push(FrameMetrics {
                frame_index: idx,
                time_ms,
                rms_db: rf.rms_db,
                zcr: rf.zcr,
                sfm: rf.sfm,
                noise_floor_db: noise_floor,
                snr_db,
                is_speech_frame: is_speech,
            });
        }

        self.noise_floor_db = Some(noise_floor);
        metrics
    }

    /// Runs multi-feature VAD + attack/release hangover state machine over mono PCM16 samples
    /// and returns extracted [`SpeechSegment`]s.
    pub fn detect_segments(&mut self, pcm16: &[i16]) -> Vec<SpeechSegment> {
        self.detect_segments_with_metrics(pcm16).0
    }

    /// Runs VAD and returns both extracted [`SpeechSegment`]s and per-frame [`FrameMetrics`].
    pub fn detect_segments_with_metrics(
        &mut self,
        pcm16: &[i16],
    ) -> (Vec<SpeechSegment>, Vec<FrameMetrics>) {
        if pcm16.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let samples_f32: Vec<f32> = pcm16.iter().map(|&s| i16_to_f32(s)).collect();
        let metrics = self.analyze_frames(&samples_f32);
        if metrics.is_empty() {
            return (Vec::new(), metrics);
        }

        let hop_ms = self.config.hop_ms as u32;
        let frame_ms = self.config.frame_ms as u32;
        let attack_req = self.config.attack_frames.max(1);
        let release_limit = self.config.release_frames.max(1);
        let total_ms = ((pcm16.len() as u64) * 1000 / (self.config.sample_rate as u64))
            .min(u32::MAX as u64) as u32;

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum State {
            Silence,
            Attack,
            Speech,
            Hangover,
        }

        let mut state = State::Silence;
        let mut attack_count = 0usize;
        let mut hangover_count = 0usize;
        let mut candidate_start_frame = 0usize;
        let mut last_active_frame = 0usize;
        let mut raw_spans: Vec<(usize, usize)> = Vec::new();

        for (i, m) in metrics.iter().enumerate() {
            match state {
                State::Silence => {
                    if m.is_speech_frame {
                        candidate_start_frame = i;
                        last_active_frame = i;
                        attack_count = 1;
                        if attack_count >= attack_req {
                            state = State::Speech;
                        } else {
                            state = State::Attack;
                        }
                    }
                }
                State::Attack => {
                    if m.is_speech_frame {
                        last_active_frame = i;
                        attack_count += 1;
                        if attack_count >= attack_req {
                            state = State::Speech;
                        }
                    } else {
                        state = State::Silence;
                        attack_count = 0;
                    }
                }
                State::Speech => {
                    if m.is_speech_frame {
                        last_active_frame = i;
                    } else {
                        hangover_count = 1;
                        if hangover_count >= release_limit {
                            raw_spans.push((candidate_start_frame, last_active_frame));
                            state = State::Silence;
                            hangover_count = 0;
                        } else {
                            state = State::Hangover;
                        }
                    }
                }
                State::Hangover => {
                    if m.is_speech_frame {
                        last_active_frame = i;
                        hangover_count = 0;
                        state = State::Speech;
                    } else {
                        hangover_count += 1;
                        if hangover_count >= release_limit {
                            raw_spans.push((candidate_start_frame, last_active_frame));
                            state = State::Silence;
                            hangover_count = 0;
                        }
                    }
                }
            }
        }

        if state == State::Speech || state == State::Hangover {
            raw_spans.push((candidate_start_frame, last_active_frame));
        }

        let mut segments = Vec::new();
        for (start_f, end_f) in raw_spans {
            let core_start_ms = (start_f as u32).saturating_mul(hop_ms);
            let core_end_ms = (end_f as u32)
                .saturating_mul(hop_ms)
                .saturating_add(frame_ms)
                .min(total_ms);
            let core_dur = core_end_ms.saturating_sub(core_start_ms);
            if core_dur < self.config.min_segment_ms {
                continue;
            }

            let start_ms = core_start_ms.saturating_sub(self.config.pre_pad_ms);
            let end_ms = core_end_ms
                .saturating_add(self.config.post_pad_ms)
                .min(total_ms);

            let start_sample =
                (((start_ms as u64) * (self.config.sample_rate as u64)) / 1000) as usize;
            let end_sample = ((((end_ms as u64) * (self.config.sample_rate as u64)) / 1000)
                as usize)
                .min(pcm16.len());

            if end_sample <= start_sample {
                continue;
            }

            let mut peak_db = MIN_DBFS;
            let mut snr_sum = 0.0f64;
            let mut active_count = 0usize;
            for m in &metrics[start_f..=end_f] {
                if m.rms_db > peak_db {
                    peak_db = m.rms_db;
                }
                if m.is_speech_frame {
                    snr_sum += m.snr_db;
                    active_count += 1;
                }
            }
            let avg_snr_db = if active_count > 0 {
                snr_sum / (active_count as f64)
            } else {
                0.0
            };

            segments.push(SpeechSegment {
                start_ms,
                end_ms,
                peak_db,
                avg_snr_db,
                samples: pcm16[start_sample..end_sample].to_vec(),
            });
        }

        (segments, metrics)
    }
}

// ---------------------------------------------------------------------------
// Spectral Subtraction Noise Gate (STFT Overlap-Add)
// ---------------------------------------------------------------------------

/// Configuration for Berouti-style STFT Spectral Subtraction denoising.
#[derive(Debug, Clone)]
pub struct DenoiseConfig {
    /// Audio sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Power-of-two STFT frame size (default `512` = 32 ms @ 16 kHz, 50% overlap hop = 256).
    pub fft_size: usize,
    /// Over-subtraction factor `alpha` (default `2.0`). Larger values remove more noise.
    pub over_subtraction: f64,
    /// Spectral floor factor `beta` in `(0.0, 1.0)` (default `0.04`). Prevents musical-noise nulls.
    pub spectral_floor: f64,
}

impl Default for DenoiseConfig {
    fn default() -> Self {
        Self {
            sample_rate: 16_000,
            fft_size: 512,
            over_subtraction: 2.0,
            spectral_floor: 0.04,
        }
    }
}

/// Cleans mono PCM16 audio via STFT Spectral Subtraction using non-speech frame noise estimation.
pub fn denoise_pcm(pcm16: &[i16], sample_rate: u32) -> Vec<i16> {
    let cfg = DenoiseConfig {
        sample_rate: if (MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&sample_rate) {
            sample_rate
        } else {
            16_000
        },
        ..DenoiseConfig::default()
    };
    denoise_pcm_with_config(pcm16, &cfg)
}

/// Cleans mono PCM16 audio with explicit [`DenoiseConfig`] parameters.
///
/// Estimates the average noise magnitude spectrum across non-speech frames identified
/// by [`VadEngine`] (falling back to the lowest-energy 20% interior frames if fewer than
/// 2 non-speech frames exist), subtracts `alpha * noise_mag[k]` with floor clamping
/// `beta * noise_mag[k]`, and reconstructs via streaming 50% overlap-add with symmetric
/// `sqrt(Hann)` analysis/synthesis windows using `O(fft_size)` working memory.
pub fn denoise_pcm_with_config(pcm16: &[i16], config: &DenoiseConfig) -> Vec<i16> {
    if pcm16.is_empty() {
        return Vec::new();
    }
    let fft_size = if config.fft_size >= 64
        && config.fft_size <= MAX_FFT_SIZE
        && config.fft_size.is_power_of_two()
    {
        config.fft_size
    } else {
        512
    };
    let hop = fft_size / 2;
    let sr = if (MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&config.sample_rate) {
        config.sample_rate
    } else {
        16_000
    };

    if pcm16.len() < fft_size {
        return pcm16.to_vec();
    }

    // Pad with `hop` zeros on both ends so every original sample receives exact unity COLA overlap.
    let mut padded = vec![0.0f64; pcm16.len() + 2 * hop];
    for (i, &s) in pcm16.iter().enumerate() {
        padded[hop + i] = i16_to_f32(s) as f64;
    }

    let num_frames = (padded.len() - fft_size) / hop + 1;
    let win = sqrt_hann_window(fft_size);

    // Run VAD on the original audio to identify speech vs non-speech regions.
    let vad_cfg = VadConfig {
        sample_rate: sr,
        ..VadConfig::default()
    };
    let mut vad = VadEngine::new(vad_cfg).unwrap_or_else(|_| VadEngine::default_16khz());
    let (segments, _) = vad.detect_segments_with_metrics(pcm16);

    // Pass 1 (streaming): compute noise magnitude profile from non-speech frames + interior energies.
    let mut noise_mag = vec![0.0f64; fft_size];
    let mut noise_frame_count = 0usize;
    let mut interior_energies: Vec<(usize, f64)> = Vec::new();
    let mut buf = vec![Complex::ZERO; fft_size];

    for f_idx in 0..num_frames {
        let start = f_idx * hop;
        let inside_body = start >= hop && (start + fft_size) <= (hop + pcm16.len());
        if !inside_body {
            continue;
        }
        let center_orig_sample = start;
        let center_ms = ((center_orig_sample as u64) * 1000 / (sr as u64)).min(u32::MAX as u64) as u32;
        let in_speech = segments
            .iter()
            .any(|seg| center_ms >= seg.start_ms && center_ms <= seg.end_ms);

        let mut energy = 0.0f64;
        for n in 0..fft_size {
            let x = padded[start + n];
            energy += x * x;
        }
        interior_energies.push((f_idx, energy / (fft_size as f64)));

        if !in_speech {
            for n in 0..fft_size {
                buf[n] = Complex::new(padded[start + n] * win[n], 0.0);
            }
            let _ = fft_in_place(&mut buf);
            for (k, bin) in buf.iter().enumerate() {
                noise_mag[k] += bin.norm();
            }
            noise_frame_count += 1;
        }
    }

    if noise_frame_count >= 2 {
        let inv_cnt = 1.0 / (noise_frame_count as f64);
        for slot in &mut noise_mag {
            *slot *= inv_cnt;
        }
    } else if !interior_energies.is_empty() {
        // Fallback: use the quietest 20% interior frames.
        noise_mag.fill(0.0);
        interior_energies.sort_by(|a, b| a.1.total_cmp(&b.1));
        let take_n = (interior_energies.len() / 5)
            .max(1)
            .min(interior_energies.len());
        let inv_cnt = 1.0 / (take_n as f64);
        for &(f_idx, _) in &interior_energies[..take_n] {
            let start = f_idx * hop;
            for n in 0..fft_size {
                buf[n] = Complex::new(padded[start + n] * win[n], 0.0);
            }
            let _ = fft_in_place(&mut buf);
            for (k, bin) in buf.iter().enumerate() {
                noise_mag[k] += bin.norm() * inv_cnt;
            }
        }
    } else {
        noise_mag.fill(0.0);
    }

    // Pass 2 (streaming): spectral subtraction + synthesis overlap-add using single reusable FFT buffer.
    let alpha = if config.over_subtraction.is_finite() {
        config.over_subtraction.clamp(0.0, 20.0)
    } else {
        2.0
    };
    let beta = if config.spectral_floor.is_finite() {
        config.spectral_floor.clamp(0.0, 1.0)
    } else {
        0.04
    };
    let mut out_padded = vec![0.0f64; padded.len()];

    for f_idx in 0..num_frames {
        let start = f_idx * hop;
        for n in 0..fft_size {
            buf[n] = Complex::new(padded[start + n] * win[n], 0.0);
        }
        let _ = fft_in_place(&mut buf);
        for k in 0..fft_size {
            let mag = buf[k].norm();
            if mag > 1e-12 {
                let clean_mag = (mag - alpha * noise_mag[k]).max(beta * noise_mag[k]);
                let gain = (clean_mag / mag).clamp(0.0, 1.0);
                buf[k] = Complex::new(buf[k].re * gain, buf[k].im * gain);
            }
        }
        let _ = ifft_in_place(&mut buf);
        for n in 0..fft_size {
            out_padded[start + n] += buf[n].re * win[n];
        }
    }

    // Unpad and convert back to PCM16.
    out_padded[hop..hop + pcm16.len()]
        .iter()
        .map(|&s| f32_to_i16(s as f32))
        .collect()
}

/// Computes segmental Signal-to-Noise Ratio in dB between a speech slice and a noise slice.
pub fn compute_snr_db(speech_pcm: &[i16], noise_pcm: &[i16]) -> f64 {
    let speech_f32: Vec<f32> = speech_pcm.iter().map(|&s| i16_to_f32(s)).collect();
    let noise_f32: Vec<f32> = noise_pcm.iter().map(|&s| i16_to_f32(s)).collect();
    let s_rms = rms_energy(&speech_f32).max(1e-9);
    let n_rms = rms_energy(&noise_f32).max(1e-9);
    20.0 * (s_rms / n_rms).log10()
}

#[inline]
fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wav::{generate_synthetic_speech, SyntheticSegment};

    #[test]
    fn fft_sine_peak_bin_accuracy_and_ifft_round_trip() {
        let sample_rate = 16_000u32;
        let fft_size = 1024usize;
        let target_bin = 64usize; // 64 * 16000 / 1024 = 1000.0 Hz exact!
        let freq_hz = (target_bin as f64) * (sample_rate as f64) / (fft_size as f64);

        let signal: Vec<f32> = (0..fft_size)
            .map(|n| (2.0 * PI * freq_hz * (n as f64) / (sample_rate as f64)).sin() as f32)
            .collect();

        let (peak_bin, detected_hz) = dominant_frequency_hz(&signal, sample_rate).unwrap();
        assert_eq!(peak_bin, target_bin);
        assert!((detected_hz - 1000.0).abs() < 1e-6);

        // Verify exact FFT -> IFFT round-trip reconstruction.
        let mut cbuf: Vec<Complex> = signal.iter().map(|&x| Complex::new(x as f64, 0.0)).collect();
        fft_in_place(&mut cbuf).unwrap();
        ifft_in_place(&mut cbuf).unwrap();
        for (i, &orig) in signal.iter().enumerate() {
            assert!((cbuf[i].re - orig as f64).abs() < 1e-6);
            assert!(cbuf[i].im.abs() < 1e-6);
        }
    }

    #[test]
    fn fft_rejects_non_power_of_two() {
        let mut buf = vec![Complex::ZERO; 300];
        assert_eq!(fft_in_place(&mut buf), Err(DspError::InvalidFftSize(300)));
        assert_eq!(fft_in_place(&mut []), Err(DspError::InvalidFftSize(0)));
    }

    #[test]
    fn pre_emphasis_and_de_emphasis_exact_inverse() {
        let input: Vec<f32> = (0..128).map(|i| ((i as f32) * 0.13).sin()).collect();
        let emph = pre_emphasis(&input, DEFAULT_PRE_EMPHASIS_COEFF);
        assert!((emph[0] - input[0]).abs() < 1e-6);
        assert!((emph[10] - (input[10] - 0.97 * input[9])).abs() < 1e-6);
        let recovered = de_emphasis(&emph, DEFAULT_PRE_EMPHASIS_COEFF);
        for (a, b) in input.iter().zip(recovered.iter()) {
            assert!((a - b).abs() < 1e-4);
        }
    }

    #[test]
    fn hann_window_properties_and_spectral_flatness_separation() {
        let w = hann_window(320);
        assert_eq!(w.len(), 320);
        assert!(w[0].abs() < 1e-6);
        assert!(w[319].abs() < 1e-6);
        assert!((w[160] - 1.0).abs() < 1e-3);

        // Compare SFM of pure voiced speech vs broadband white noise.
        let speech = generate_synthetic_speech(
            16_000,
            &[SyntheticSegment::speech_vowel_a(100, 0.5)],
            0.0,
            101,
        )
        .unwrap();
        let noise = generate_synthetic_speech(
            16_000,
            &[SyntheticSegment::NoiseBurst {
                duration_ms: 100,
                std_dev: 0.2,
            }],
            0.0,
            102,
        )
        .unwrap();

        let s_f32 = speech.to_mono_f32();
        let n_f32 = noise.to_mono_f32();
        let s_fft = real_fft_padded(&s_f32[320..640], 512).unwrap();
        let n_fft = real_fft_padded(&n_f32[320..640], 512).unwrap();
        let s_sfm = spectral_flatness(&power_spectrum(&s_fft)[3..128]);
        let n_sfm = spectral_flatness(&power_spectrum(&n_fft)[3..128]);
        assert!(
            s_sfm < 0.20,
            "expected tonal voiced speech SFM < 0.20, got {s_sfm:.4}"
        );
        assert!(
            n_sfm > 0.45,
            "expected white noise SFM > 0.45, got {n_sfm:.4}"
        );
    }

    #[test]
    fn vad_extracts_two_speech_segments_with_accurate_boundaries() {
        // Timeline:
        //   0..350 ms: silence + background room noise
        // 350..900 ms: speech utterance #1 (550 ms)
        // 900..1350 ms: pause (450 ms)
        // 1350..1850 ms: speech utterance #2 (500 ms)
        // 1850..2200 ms: trailing silence
        let clip = generate_synthetic_speech(
            16_000,
            &[
                SyntheticSegment::Silence { duration_ms: 350 },
                SyntheticSegment::speech_vowel_a(550, 0.50),
                SyntheticSegment::Silence { duration_ms: 450 },
                SyntheticSegment::speech_vowel_i(500, 0.45),
                SyntheticSegment::Silence { duration_ms: 350 },
            ],
            0.012,
            777,
        )
        .unwrap();

        let mut vad = VadEngine::default_16khz();
        let segments = vad.detect_segments(&clip.samples);
        assert_eq!(
            segments.len(),
            2,
            "expected 2 speech segments, got {segments:?}"
        );

        let seg1 = &segments[0];
        let seg2 = &segments[1];
        assert!(
            (seg1.start_ms as i32 - 350).abs() <= 80,
            "seg1 start_ms={} expected ~350",
            seg1.start_ms
        );
        assert!(
            (seg1.end_ms as i32 - 900).abs() <= 100,
            "seg1 end_ms={} expected ~900",
            seg1.end_ms
        );
        assert!(seg1.avg_snr_db > 10.0, "seg1 snr={}", seg1.avg_snr_db);

        assert!(
            (seg2.start_ms as i32 - 1350).abs() <= 80,
            "seg2 start_ms={} expected ~1350",
            seg2.start_ms
        );
        assert!(
            (seg2.end_ms as i32 - 1850).abs() <= 100,
            "seg2 end_ms={} expected ~1850",
            seg2.end_ms
        );
        assert!(!seg1.samples.is_empty() && !seg2.samples.is_empty());
    }

    #[test]
    fn vad_rejects_pure_fan_noise_and_keyboard_clicks() {
        // Pure stationary + sudden-spinup broadband fan noise + sharp keyboard clicks.
        let fan_and_clicks = generate_synthetic_speech(
            16_000,
            &[
                SyntheticSegment::NoiseBurst {
                    duration_ms: 400,
                    std_dev: 0.02,
                },
                SyntheticSegment::ImpulseClick {
                    duration_ms: 12,
                    amplitude: 0.85,
                },
                SyntheticSegment::NoiseBurst {
                    duration_ms: 300,
                    std_dev: 0.08, // sudden fan spin-up (+12 dB broadband noise)
                },
                SyntheticSegment::ImpulseClick {
                    duration_ms: 15,
                    amplitude: 0.90,
                },
                SyntheticSegment::NoiseBurst {
                    duration_ms: 400,
                    std_dev: 0.04,
                },
            ],
            0.0,
            9001,
        )
        .unwrap();

        let mut vad = VadEngine::default_16khz();
        let segments = vad.detect_segments(&fan_and_clicks.samples);
        assert!(
            segments.is_empty(),
            "expected fan noise + keyboard clicks to yield 0 speech segments, got {} segments",
            segments.len()
        );
    }

    #[test]
    fn spectral_subtraction_improves_snr_significantly() {
        let clip = generate_synthetic_speech(
            16_000,
            &[
                SyntheticSegment::Silence { duration_ms: 500 },
                SyntheticSegment::speech_vowel_a(700, 0.45),
                SyntheticSegment::Silence { duration_ms: 500 },
            ],
            0.045, // strong background hiss/fan noise (~ -27 dBFS)
            2026,
        )
        .unwrap();

        // Noise region: 100..400 ms; Speech core region: 600..1100 ms.
        let noise_slice_range = 1600..6400;
        let speech_slice_range = 9600..17600;

        let snr_before = compute_snr_db(
            &clip.samples[speech_slice_range.clone()],
            &clip.samples[noise_slice_range.clone()],
        );
        let denoised = denoise_pcm(&clip.samples, clip.sample_rate);
        assert_eq!(denoised.len(), clip.samples.len());

        let snr_after = compute_snr_db(
            &denoised[speech_slice_range.clone()],
            &denoised[noise_slice_range],
        );
        assert!(
            snr_after > snr_before + 6.0,
            "expected spectral subtraction to improve SNR by >6 dB: before={snr_before:.2} dB, after={snr_after:.2} dB"
        );

        // Verify speech energy is preserved (not crushed by over-subtraction).
        let speech_before_f32: Vec<f32> = clip.samples[speech_slice_range.clone()]
            .iter()
            .map(|&s| i16_to_f32(s))
            .collect();
        let speech_after_f32: Vec<f32> = denoised[speech_slice_range]
            .iter()
            .map(|&s| i16_to_f32(s))
            .collect();
        let rms_before = rms_energy(&speech_before_f32);
        let rms_after = rms_energy(&speech_after_f32);
        assert!(
            rms_after > rms_before * 0.40,
            "speech amplitude over-attenuated: before={rms_before:.4}, after={rms_after:.4}"
        );
    }

    #[test]
    fn vad_detects_immediate_push_to_talk_speech_at_t0() {
        // Clip begins immediately inside voiced speech (0 ms leading silence).
        let clip = generate_synthetic_speech(
            16_000,
            &[SyntheticSegment::speech_vowel_a(500, 0.50)],
            0.005,
            4242,
        )
        .unwrap();
        let mut vad = VadEngine::default_16khz();
        let segments = vad.detect_segments(&clip.samples);
        assert_eq!(segments.len(), 1);
        assert!(segments[0].start_ms <= 50);
        assert!(segments[0].end_ms >= 440);
    }
}
