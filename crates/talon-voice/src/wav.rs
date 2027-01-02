//! Zero-dependency RIFF/WAVE PCM16 mono/stereo reader & writer plus a deterministic
//! synthetic speech-like signal generator for DSP and VAD testing.

use std::f32::consts::PI;
use std::fmt;
use std::fs;
use std::path::Path;

/// Errors returned while decoding, encoding, or validating WAV audio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WavError {
    /// Input buffer is too short or truncated mid-chunk.
    UnexpectedEof(&'static str),
    /// Missing RIFF or WAVE magic identifiers.
    InvalidHeader(&'static str),
    /// Unsupported audio format tag (only uncompressed PCM is supported).
    UnsupportedFormat(u16),
    /// Unsupported channel count (only mono=1 and stereo=2 are supported).
    UnsupportedChannels(u16),
    /// Unsupported bit depth (only 16-bit PCM is supported).
    UnsupportedBitsPerSample(u16),
    /// Sample rate must be non-zero.
    InvalidSampleRate(u32),
    /// Missing `fmt ` or `data` chunk.
    MissingChunk(&'static str),
    /// Sample buffer length is incompatible with channel count or RIFF 32-bit size limit.
    InvalidDataLength(String),
    /// Underlying filesystem I/O failure.
    Io(String),
}

impl fmt::Display for WavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WavError::UnexpectedEof(ctx) => write!(f, "unexpected end of WAV data: {ctx}"),
            WavError::InvalidHeader(msg) => write!(f, "invalid WAV header: {msg}"),
            WavError::UnsupportedFormat(tag) => {
                write!(f, "unsupported WAV audio format tag 0x{tag:04X} (expected PCM=1)")
            }
            WavError::UnsupportedChannels(ch) => {
                write!(f, "unsupported WAV channel count {ch} (expected 1 or 2)")
            }
            WavError::UnsupportedBitsPerSample(bits) => {
                write!(f, "unsupported WAV bits per sample {bits} (expected 16)")
            }
            WavError::InvalidSampleRate(sr) => write!(f, "invalid WAV sample rate: {sr}"),
            WavError::MissingChunk(chunk) => write!(f, "missing required WAV '{chunk}' chunk"),
            WavError::InvalidDataLength(msg) => write!(f, "invalid WAV data length: {msg}"),
            WavError::Io(msg) => write!(f, "WAV I/O error: {msg}"),
        }
    }
}

impl std::error::Error for WavError {}

/// Minimum accepted PCM sample rate in Hz (prevents extreme resampling OOM amplification).
pub const MIN_SAMPLE_RATE: u32 = 8_000;
/// Maximum accepted PCM sample rate in Hz.
pub const MAX_SAMPLE_RATE: u32 = 192_000;
/// Maximum decoded/resampled PCM16 sample count (2,000,000 samples = 4 MB PCM; ~125 s @ 16 kHz mono).
pub const MAX_WAV_SAMPLES: usize = 2_000_000;

/// Canonical 16-byte Microsoft `KSDATAFORMAT_SUBTYPE_PCM` GUID (`00000001-0000-0010-8000-00aa00389b71`).
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

#[inline]
fn validate_sample_rate(sample_rate: u32) -> Result<(), WavError> {
    if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&sample_rate) {
        return Err(WavError::InvalidSampleRate(sample_rate));
    }
    Ok(())
}

/// Uncompressed 16-bit signed linear PCM audio (mono or interleaved stereo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavAudio {
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

impl WavAudio {
    /// Creates a validated `WavAudio` container.
    pub fn new(sample_rate: u32, channels: u16, samples: Vec<i16>) -> Result<Self, WavError> {
        validate_sample_rate(sample_rate)?;
        if channels != 1 && channels != 2 {
            return Err(WavError::UnsupportedChannels(channels));
        }
        if samples.len() > MAX_WAV_SAMPLES {
            return Err(WavError::InvalidDataLength(format!(
                "sample count {} exceeds maximum allowed {}",
                samples.len(),
                MAX_WAV_SAMPLES
            )));
        }
        if !samples.len().is_multiple_of(channels as usize) {
            return Err(WavError::InvalidDataLength(format!(
                "sample count {} is not divisible by {} channels",
                samples.len(),
                channels
            )));
        }
        Ok(Self {
            sample_rate,
            channels,
            samples,
        })
    }

    /// Convenience constructor for 16 kHz mono PCM16 audio.
    pub fn mono_16k(samples: Vec<i16>) -> Self {
        Self {
            sample_rate: 16_000,
            channels: 1,
            samples,
        }
    }

    /// Creates mono PCM16 `WavAudio` from normalized floating-point samples in `[-1.0, 1.0]`.
    pub fn from_f32_mono(sample_rate: u32, samples: &[f32]) -> Result<Self, WavError> {
        validate_sample_rate(sample_rate)?;
        if samples.len() > MAX_WAV_SAMPLES {
            return Err(WavError::InvalidDataLength(format!(
                "sample count {} exceeds maximum allowed {}",
                samples.len(),
                MAX_WAV_SAMPLES
            )));
        }
        let pcm: Vec<i16> = samples.iter().map(|&s| f32_to_i16(s)).collect();
        Ok(Self {
            sample_rate,
            channels: 1,
            samples: pcm,
        })
    }

    /// Number of multi-channel sample frames.
    pub fn frame_count(&self) -> usize {
        if self.channels == 0 {
            0
        } else {
            self.samples.len() / self.channels as usize
        }
    }

    /// Duration in milliseconds.
    pub fn duration_ms(&self) -> f64 {
        if self.sample_rate == 0 {
            0.0
        } else {
            (self.frame_count() as f64) * 1000.0 / (self.sample_rate as f64)
        }
    }

    /// Converts mono or interleaved stereo audio to mono PCM16.
    pub fn to_mono_i16(&self) -> Vec<i16> {
        if self.channels <= 1 {
            return self.samples.clone();
        }
        let ch = self.channels as usize;
        self.samples
            .chunks_exact(ch)
            .map(|frame| {
                let sum: i32 = frame.iter().map(|&s| s as i32).sum();
                (sum / ch as i32) as i16
            })
            .collect()
    }

    /// Converts mono or interleaved stereo audio to normalized mono `f32` in `[-1.0, 1.0]`.
    pub fn to_mono_f32(&self) -> Vec<f32> {
        if self.channels <= 1 {
            return self.samples.iter().map(|&s| i16_to_f32(s)).collect();
        }
        let ch = self.channels as usize;
        let inv_ch = 1.0 / (ch as f32);
        self.samples
            .chunks_exact(ch)
            .map(|frame| {
                let sum: f32 = frame.iter().map(|&s| i16_to_f32(s)).sum();
                sum * inv_ch
            })
            .collect()
    }

    /// Resamples mono audio to `target_sample_rate` using linear interpolation.
    pub fn resample_mono_i16(&self, target_sample_rate: u32) -> Result<Vec<i16>, WavError> {
        validate_sample_rate(self.sample_rate)?;
        validate_sample_rate(target_sample_rate)?;
        let mono = self.to_mono_i16();
        if self.sample_rate == target_sample_rate || mono.is_empty() {
            return Ok(mono);
        }
        let ratio = (self.sample_rate as f64) / (target_sample_rate as f64);
        let out_len_f = ((mono.len() as f64) / ratio).round().max(1.0);
        if !out_len_f.is_finite() || out_len_f > (MAX_WAV_SAMPLES as f64) {
            return Err(WavError::InvalidDataLength(format!(
                "resampled length exceeds maximum allowed {} samples",
                MAX_WAV_SAMPLES
            )));
        }
        let out_len = out_len_f as usize;
        let mut out = Vec::with_capacity(out_len);
        let last_idx = mono.len() - 1;
        for i in 0..out_len {
            let src_pos = (i as f64) * ratio;
            let idx0 = (src_pos.floor() as usize).min(last_idx);
            let idx1 = (idx0 + 1).min(last_idx);
            let frac = src_pos - (idx0 as f64);
            let v0 = mono[idx0] as f64;
            let v1 = mono[idx1] as f64;
            let interp = v0 + (v1 - v0) * frac;
            out.push(interp.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16);
        }
        Ok(out)
    }

    /// Encodes this audio buffer to standard RIFF/WAVE PCM16 bytes.
    pub fn to_wav_bytes(&self) -> Result<Vec<u8>, WavError> {
        encode_wav(self)
    }

    /// Decodes a RIFF/WAVE PCM16 buffer into `WavAudio`.
    pub fn from_wav_bytes(bytes: &[u8]) -> Result<Self, WavError> {
        decode_wav(bytes)
    }
}

/// Converts a signed 16-bit PCM sample into normalized `[-1.0, 1.0]` `f32`.
#[inline]
pub fn i16_to_f32(sample: i16) -> f32 {
    (sample as f32) / 32768.0
}

/// Converts a normalized `[-1.0, 1.0]` `f32` sample into signed 16-bit PCM with saturation.
#[inline]
pub fn f32_to_i16(sample: f32) -> i16 {
    if !sample.is_finite() {
        return 0;
    }
    let clamped = sample.clamp(-1.0, 1.0);
    if clamped <= -1.0 {
        i16::MIN
    } else if clamped >= 1.0 {
        i16::MAX
    } else {
        (clamped * 32767.0).round() as i16
    }
}

/// Encodes a `WavAudio` struct as a canonical 44-byte-header RIFF/WAVE PCM16 byte vector.
pub fn encode_wav(audio: &WavAudio) -> Result<Vec<u8>, WavError> {
    validate_sample_rate(audio.sample_rate)?;
    if audio.channels != 1 && audio.channels != 2 {
        return Err(WavError::UnsupportedChannels(audio.channels));
    }
    if audio.samples.len() > MAX_WAV_SAMPLES {
        return Err(WavError::InvalidDataLength(format!(
            "sample count {} exceeds maximum allowed {}",
            audio.samples.len(),
            MAX_WAV_SAMPLES
        )));
    }
    if !audio.samples.len().is_multiple_of(audio.channels as usize) {
        return Err(WavError::InvalidDataLength(format!(
            "sample count {} is not divisible by {} channels",
            audio.samples.len(),
            audio.channels
        )));
    }

    let data_bytes_usize = audio
        .samples
        .len()
        .checked_mul(2)
        .ok_or_else(|| WavError::InvalidDataLength("PCM byte length overflow".into()))?;
    let data_size = u32::try_from(data_bytes_usize)
        .map_err(|_| WavError::InvalidDataLength("PCM data exceeds RIFF 4 GiB limit".into()))?;
    let riff_size = 36u32
        .checked_add(data_size)
        .ok_or_else(|| WavError::InvalidDataLength("RIFF chunk size exceeds u32::MAX".into()))?;

    let bits_per_sample: u16 = 16;
    let block_align: u16 = audio.channels * (bits_per_sample / 8);
    let byte_rate: u32 = audio
        .sample_rate
        .checked_mul(block_align as u32)
        .ok_or_else(|| WavError::InvalidDataLength("byte rate overflow".into()))?;

    let mut out = Vec::with_capacity(44 + data_bytes_usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");

    // `fmt ` subchunk (16 bytes for standard PCM)
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // AudioFormat = 1 (PCM)
    out.extend_from_slice(&audio.channels.to_le_bytes());
    out.extend_from_slice(&audio.sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits_per_sample.to_le_bytes());

    // `data` subchunk
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_size.to_le_bytes());
    for &sample in &audio.samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }

    Ok(out)
}

/// Decodes a RIFF/WAVE PCM16 mono or stereo byte slice.
///
/// Skips non-audio RIFF chunks (`LIST`, `JUNK`, `FACT`, `INFO`, etc.) including odd-length
/// RIFF word-alignment pad bytes, and supports both standard PCM (`format_tag = 1`) and
/// WAVE_FORMAT_EXTENSIBLE (`0xFFFE`) with exact `KSDATAFORMAT_SUBTYPE_PCM` SubFormat GUID.
pub fn decode_wav(bytes: &[u8]) -> Result<WavAudio, WavError> {
    if bytes.len() < 12 {
        return Err(WavError::UnexpectedEof("header shorter than 12 bytes"));
    }
    if &bytes[0..4] != b"RIFF" {
        return Err(WavError::InvalidHeader("missing RIFF signature"));
    }
    if &bytes[8..12] != b"WAVE" {
        return Err(WavError::InvalidHeader("missing WAVE format tag"));
    }

    let mut offset: usize = 12;
    let mut fmt_channels: Option<u16> = None;
    let mut fmt_sample_rate: Option<u32> = None;
    let mut raw_data_slice: Option<&[u8]> = None;

    while let Some(payload_start) = offset.checked_add(8) {
        if payload_start > bytes.len() {
            break;
        }
        let chunk_id = &bytes[offset..offset + 4];
        let chunk_size = read_u32_le(bytes, offset + 4)? as usize;
        let payload_end = payload_start
            .checked_add(chunk_size)
            .ok_or(WavError::UnexpectedEof("chunk size arithmetic overflow"))?;
        if payload_end > bytes.len() {
            return Err(WavError::UnexpectedEof("chunk extends past end of buffer"));
        }
        let payload = &bytes[payload_start..payload_end];

        if chunk_id == b"fmt " {
            if fmt_channels.is_some() {
                return Err(WavError::InvalidHeader("duplicate fmt chunk"));
            }
            if payload.len() < 16 {
                return Err(WavError::InvalidHeader("fmt chunk shorter than 16 bytes"));
            }
            let format_tag = read_u16_le(payload, 0)?;
            let channels = read_u16_le(payload, 2)?;
            let sample_rate = read_u32_le(payload, 4)?;
            let bits_per_sample = read_u16_le(payload, 14)?;

            if format_tag == 0xFFFE {
                // WAVE_FORMAT_EXTENSIBLE: validate full 16-byte KSDATAFORMAT_SUBTYPE_PCM GUID.
                if payload.len() < 40 {
                    return Err(WavError::InvalidHeader(
                        "extensible fmt chunk shorter than 40 bytes",
                    ));
                }
                if &payload[24..40] != KSDATAFORMAT_SUBTYPE_PCM.as_slice() {
                    let sub_tag = read_u16_le(payload, 24)?;
                    return Err(WavError::UnsupportedFormat(sub_tag));
                }
            } else if format_tag != 1 {
                return Err(WavError::UnsupportedFormat(format_tag));
            }
            if channels != 1 && channels != 2 {
                return Err(WavError::UnsupportedChannels(channels));
            }
            validate_sample_rate(sample_rate)?;
            if bits_per_sample != 16 {
                return Err(WavError::UnsupportedBitsPerSample(bits_per_sample));
            }

            fmt_channels = Some(channels);
            fmt_sample_rate = Some(sample_rate);
        } else if chunk_id == b"data" {
            if raw_data_slice.is_some() {
                return Err(WavError::InvalidHeader("duplicate data chunk"));
            }
            raw_data_slice = Some(payload);
        }

        // RIFF chunks are word-aligned (padded by 1 byte if chunk_size is odd).
        let padded = chunk_size
            .checked_add(chunk_size & 1)
            .ok_or(WavError::UnexpectedEof("chunk pad overflow"))?;
        offset = payload_start
            .checked_add(padded)
            .ok_or(WavError::UnexpectedEof("chunk offset overflow"))?;
    }

    let channels = fmt_channels.ok_or(WavError::MissingChunk("fmt "))?;
    let sample_rate = fmt_sample_rate.ok_or(WavError::MissingChunk("fmt "))?;
    let data = raw_data_slice.ok_or(WavError::MissingChunk("data"))?;

    let frame_bytes = (channels as usize) * 2;
    if !data.len().is_multiple_of(frame_bytes) {
        return Err(WavError::InvalidDataLength(format!(
            "data chunk size {} is not a multiple of frame size {}",
            data.len(),
            frame_bytes
        )));
    }
    let sample_count = data.len() / 2;
    if sample_count > MAX_WAV_SAMPLES {
        return Err(WavError::InvalidDataLength(format!(
            "sample count {} exceeds maximum allowed {}",
            sample_count, MAX_WAV_SAMPLES
        )));
    }

    let mut samples = Vec::with_capacity(sample_count);
    for &pair in data.as_chunks::<2>().0 {
        samples.push(i16::from_le_bytes(pair));
    }

    Ok(WavAudio {
        sample_rate,
        channels,
        samples,
    })
}

/// Writes `WavAudio` to disk as a PCM16 WAV file.
pub fn write_wav_file(path: &Path, audio: &WavAudio) -> Result<(), WavError> {
    let bytes = encode_wav(audio)?;
    fs::write(path, bytes).map_err(|e| WavError::Io(e.to_string()))
}

/// Reads and decodes a PCM16 WAV file from disk.
pub fn read_wav_file(path: &Path) -> Result<WavAudio, WavError> {
    let bytes = fs::read(path).map_err(|e| WavError::Io(e.to_string()))?;
    decode_wav(&bytes)
}

#[inline]
fn read_u16_le(buf: &[u8], idx: usize) -> Result<u16, WavError> {
    let slice = buf
        .get(idx..idx + 2)
        .ok_or(WavError::UnexpectedEof("reading u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], idx: usize) -> Result<u32, WavError> {
    let slice = buf
        .get(idx..idx + 4)
        .ok_or(WavError::UnexpectedEof("reading u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG & Synthetic Speech-Like Signal Generator
// ---------------------------------------------------------------------------

/// Deterministic SplitMix64 PRNG with Box-Muller Gaussian sampling (zero deps).
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
    spare_gaussian: Option<f64>,
}

impl DeterministicRng {
    /// Creates a new PRNG with an explicit seed.
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
            spare_gaussian: None,
        }
    }

    /// Returns the next 64-bit pseudo-random integer.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a uniform `f64` strictly in `(0.0, 1.0)`.
    pub fn next_open01(&mut self) -> f64 {
        let bits = self.next_u64() >> 11; // 53 bits of mantissa precision
        ((bits as f64) + 0.5) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Returns a standard normal `N(0, 1)` sample via the Box-Muller transform.
    pub fn next_gaussian(&mut self) -> f64 {
        if let Some(spare) = self.spare_gaussian.take() {
            return spare;
        }
        let u1 = self.next_open01().max(1e-12);
        let u2 = self.next_open01();
        let radius = (-2.0 * u1.ln()).sqrt();
        let theta = 2.0 * std::f64::consts::PI * u2;
        self.spare_gaussian = Some(radius * theta.sin());
        radius * theta.cos()
    }
}

/// Building blocks for deterministic synthetic speech, noise, and impulse test clips.
#[derive(Debug, Clone, PartialEq)]
pub enum SyntheticSegment {
    /// Pure digital silence.
    Silence { duration_ms: u32 },
    /// Realistic voiced speech-like formant harmonic burst with smooth attack/release
    /// envelope and subtle natural pitch glide.
    VoicedFormant {
        duration_ms: u32,
        /// Fundamental pitch frequency in Hz (typical human voice: 100..260 Hz).
        f0_hz: f32,
        /// Peak target linear amplitude in `(0.0, 1.0]`.
        amplitude: f32,
        /// Three vocal tract formant center frequencies `[F1, F2, F3]` in Hz.
        formants_hz: [f32; 3],
    },
    /// Pure sinusoidal calibration tone.
    Tone {
        duration_ms: u32,
        freq_hz: f32,
        amplitude: f32,
    },
    /// Broadband white/fan noise burst (high spectral flatness and high ZCR).
    NoiseBurst {
        duration_ms: u32,
        /// Standard deviation of Gaussian noise in normalized units.
        std_dev: f32,
    },
    /// Sharp transient click simulating a mechanical keyboard tap or desk bump.
    ImpulseClick { duration_ms: u32, amplitude: f32 },
}

impl SyntheticSegment {
    /// Typical neutral vowel `/a/`-like voiced formant preset (`f0 = 140 Hz`, F1=700, F2=1220, F3=2600).
    pub fn speech_vowel_a(duration_ms: u32, amplitude: f32) -> Self {
        Self::VoicedFormant {
            duration_ms,
            f0_hz: 140.0,
            amplitude,
            formants_hz: [700.0, 1220.0, 2600.0],
        }
    }

    /// Higher-pitched vowel `/i/`-like voiced formant preset (`f0 = 195 Hz`, F1=300, F2=2200, F3=3000).
    pub fn speech_vowel_i(duration_ms: u32, amplitude: f32) -> Self {
        Self::VoicedFormant {
            duration_ms,
            f0_hz: 195.0,
            amplitude,
            formants_hz: [300.0, 2200.0, 3000.0],
        }
    }
}

/// Generates a deterministic mono PCM16 `WavAudio` clip from a sequence of
/// [`SyntheticSegment`]s with optional additive background Gaussian noise.
pub fn generate_synthetic_speech(
    sample_rate: u32,
    segments: &[SyntheticSegment],
    background_noise_std: f32,
    seed: u64,
) -> Result<WavAudio, WavError> {
    validate_sample_rate(sample_rate)?;

    let mut total_samples: usize = 0;
    for seg in segments {
        let dur_ms = match *seg {
            SyntheticSegment::Silence { duration_ms }
            | SyntheticSegment::Tone { duration_ms, .. }
            | SyntheticSegment::VoicedFormant { duration_ms, .. }
            | SyntheticSegment::NoiseBurst { duration_ms, .. }
            | SyntheticSegment::ImpulseClick { duration_ms, .. } => duration_ms,
        };
        let n = ms_to_samples(sample_rate, dur_ms);
        total_samples = total_samples
            .checked_add(n.max(usize::from(matches!(seg, SyntheticSegment::ImpulseClick { .. }))))
            .ok_or_else(|| WavError::InvalidDataLength("synthetic clip length overflow".into()))?;
        if total_samples > MAX_WAV_SAMPLES {
            return Err(WavError::InvalidDataLength(format!(
                "synthetic clip exceeds maximum allowed {} samples",
                MAX_WAV_SAMPLES
            )));
        }
    }

    let mut rng = DeterministicRng::new(seed);
    let mut signal: Vec<f32> = Vec::with_capacity(total_samples);
    let sr = sample_rate as f32;

    for seg in segments {
        match *seg {
            SyntheticSegment::Silence { duration_ms } => {
                let n = ms_to_samples(sample_rate, duration_ms);
                signal.resize(signal.len() + n, 0.0);
            }
            SyntheticSegment::Tone {
                duration_ms,
                freq_hz,
                amplitude,
            } => {
                let n = ms_to_samples(sample_rate, duration_ms);
                signal.reserve(n);
                for i in 0..n {
                    let t = (i as f32) / sr;
                    let val = amplitude * (2.0 * PI * freq_hz * t).sin();
                    signal.push(val);
                }
            }
            SyntheticSegment::VoicedFormant {
                duration_ms,
                f0_hz,
                amplitude,
                formants_hz,
            } => {
                let n = ms_to_samples(sample_rate, duration_ms);
                if n == 0 {
                    continue;
                }
                let mut burst = vec![0.0f32; n];
                let nyquist = sr * 0.45;
                let max_harmonics = ((nyquist / f0_hz.max(40.0)) as usize).clamp(1, 32);
                let bandwidths = [90.0f32, 130.0, 190.0];
                let formant_gains = [1.0f32, 0.72, 0.42];

                // Precompute per-harmonic formant weights and random initial phase
                // so the waveform has realistic glottal crest factor (not a harsh impulse train).
                let mut weights = Vec::with_capacity(max_harmonics);
                let mut phases = Vec::with_capacity(max_harmonics);
                for h in 1..=max_harmonics {
                    let freq = (h as f32) * f0_hz;
                    let mut resonance = 0.05f32;
                    for idx in 0..3 {
                        let df = (freq - formants_hz[idx]) / bandwidths[idx];
                        resonance += formant_gains[idx] / (1.0 + df * df);
                    }
                    // Natural glottal spectral tilt (~ -6 dB/octave above 400 Hz)
                    let tilt = 1.0 / (1.0 + (freq / 450.0).powf(1.15));
                    weights.push(resonance * tilt);
                    phases.push((rng.next_open01() as f32) * 2.0 * PI);
                }

                // Integrate gentle prosodic pitch contour (+/- 4% glide + 5 Hz syllabic AM).
                let mut inst_phase = 0.0f32;
                let fade_samples = ms_to_samples(sample_rate, 15).min(n / 4);
                let mut peak = 0.0f32;

                for (i, slot) in burst.iter_mut().enumerate() {
                    let progress = (i as f32) / (n.max(1) as f32);
                    let f0_inst = f0_hz * (1.0 + 0.04 * (PI * progress).sin() - 0.03 * progress);
                    inst_phase += 2.0 * PI * f0_inst / sr;

                    let mut s = 0.0f32;
                    for (h_idx, (&w, &ph0)) in weights.iter().zip(phases.iter()).enumerate() {
                        let h = (h_idx + 1) as f32;
                        s += w * (h * inst_phase + ph0).sin();
                    }

                    // Gentle syllabic modulation (stays well above 0.65 so speech stays continuous)
                    let t = (i as f32) / sr;
                    let syllabic = 0.82 + 0.18 * (2.0 * PI * 4.5 * t).sin();

                    // Raised-cosine fade in/out to avoid artificial boundary clicks
                    let env = if fade_samples > 0 && i < fade_samples {
                        0.5 * (1.0 - (PI * (i as f32) / (fade_samples as f32)).cos())
                    } else if fade_samples > 0 && i >= n - fade_samples {
                        let rem = n - 1 - i;
                        0.5 * (1.0 - (PI * (rem as f32) / (fade_samples as f32)).cos())
                    } else {
                        1.0
                    };

                    let sample = s * syllabic * env;
                    peak = peak.max(sample.abs());
                    *slot = sample;
                }

                let scale = if peak > 1e-6 { amplitude / peak } else { 0.0 };
                signal.reserve(n);
                for s in burst {
                    signal.push(s * scale);
                }
            }
            SyntheticSegment::NoiseBurst {
                duration_ms,
                std_dev,
            } => {
                let n = ms_to_samples(sample_rate, duration_ms);
                signal.reserve(n);
                for _ in 0..n {
                    signal.push((rng.next_gaussian() as f32) * std_dev);
                }
            }
            SyntheticSegment::ImpulseClick {
                duration_ms,
                amplitude,
            } => {
                let n = ms_to_samples(sample_rate, duration_ms).max(1);
                signal.reserve(n);
                for i in 0..n {
                    let decay = (-6.0 * (i as f32) / (n as f32)).exp();
                    let noise = rng.next_gaussian() as f32;
                    signal.push((amplitude * decay * noise).clamp(-1.0, 1.0));
                }
            }
        }
    }

    if background_noise_std > 0.0 {
        for s in &mut signal {
            let n = (rng.next_gaussian() as f32) * background_noise_std;
            *s = (*s + n).clamp(-1.0, 1.0);
        }
    }

    WavAudio::from_f32_mono(sample_rate, &signal)
}

#[inline]
fn ms_to_samples(sample_rate: u32, duration_ms: u32) -> usize {
    ((sample_rate as u64) * (duration_ms as u64) / 1000) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav_mono_round_trip_exact() {
        let samples: Vec<i16> = (-500i16..500i16).map(|x| x.saturating_mul(40)).collect();
        let orig = WavAudio::new(16_000, 1, samples).unwrap();
        let bytes = encode_wav(&orig).unwrap();
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(&bytes[8..12], b"WAVE");
        assert_eq!(bytes.len(), 44 + orig.samples.len() * 2);

        let decoded = decode_wav(&bytes).unwrap();
        assert_eq!(decoded, orig);
        assert!((decoded.duration_ms() - 62.5).abs() < 1e-6);
    }

    #[test]
    fn wav_stereo_round_trip_and_mono_downmix() {
        let interleaved = vec![1000i16, 3000, -2000, -4000, 0, 10000];
        let orig = WavAudio::new(44_100, 2, interleaved).unwrap();
        let bytes = orig.to_wav_bytes().unwrap();
        let decoded = WavAudio::from_wav_bytes(&bytes).unwrap();
        assert_eq!(decoded, orig);
        assert_eq!(decoded.frame_count(), 3);
        assert_eq!(decoded.to_mono_i16(), vec![2000, -3000, 5000]);
    }

    #[test]
    fn wav_decoder_skips_odd_length_junk_metadata_chunk() {
        let orig = WavAudio::mono_16k(vec![123, -456, 789, -1011]);
        let canonical = encode_wav(&orig).unwrap();

        // Splice an odd-sized 5-byte `JUNK` chunk (plus 1 pad byte) between `fmt ` and `data`.
        let mut custom = Vec::new();
        custom.extend_from_slice(&canonical[0..36]); // RIFF + WAVE + fmt (16B)
        custom.extend_from_slice(b"JUNK");
        custom.extend_from_slice(&5u32.to_le_bytes());
        custom.extend_from_slice(b"hello");
        custom.push(0); // RIFF word-alignment pad
        custom.extend_from_slice(&canonical[36..]); // data chunk
        // Update RIFF total chunk size
        let riff_size = (custom.len() - 8) as u32;
        custom[4..8].copy_from_slice(&riff_size.to_le_bytes());

        let decoded = decode_wav(&custom).unwrap();
        assert_eq!(decoded, orig);
    }

    #[test]
    fn wav_rejects_corrupt_and_unsupported_inputs() {
        assert!(matches!(decode_wav(b"NOPE"), Err(WavError::UnexpectedEof(_))));
        assert!(matches!(
            decode_wav(b"NOPE\x00\x00\x00\x00WAVE"),
            Err(WavError::InvalidHeader(_))
        ));

        let mut bad_bits = encode_wav(&WavAudio::mono_16k(vec![0; 4])).unwrap();
        bad_bits[34..36].copy_from_slice(&24u16.to_le_bytes());
        assert!(matches!(
            decode_wav(&bad_bits),
            Err(WavError::UnsupportedBitsPerSample(24))
        ));

        let mut bad_fmt = encode_wav(&WavAudio::mono_16k(vec![0; 4])).unwrap();
        bad_fmt[20..22].copy_from_slice(&3u16.to_le_bytes()); // IEEE float
        assert!(matches!(
            decode_wav(&bad_fmt),
            Err(WavError::UnsupportedFormat(3))
        ));

        // Reject sample_rate = 1 Hz OOM amplification vector!
        let mut oom_sr = encode_wav(&WavAudio::mono_16k(vec![0; 16])).unwrap();
        oom_sr[24..28].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            decode_wav(&oom_sr),
            Err(WavError::InvalidSampleRate(1))
        ));

        // Reject out-of-range high sample rate
        let mut high_sr = encode_wav(&WavAudio::mono_16k(vec![0; 16])).unwrap();
        high_sr[24..28].copy_from_slice(&500_000u32.to_le_bytes());
        assert!(matches!(
            decode_wav(&high_sr),
            Err(WavError::InvalidSampleRate(500_000))
        ));

        // Reject duplicate data chunks
        let valid = encode_wav(&WavAudio::mono_16k(vec![0; 4])).unwrap();
        let mut dup = valid.clone();
        dup.extend_from_slice(&valid[36..]);
        assert!(matches!(
            decode_wav(&dup),
            Err(WavError::InvalidHeader("duplicate data chunk"))
        ));
    }

    #[test]
    fn synthetic_speech_generator_is_deterministic_and_non_empty() {
        let segs = vec![
            SyntheticSegment::Silence { duration_ms: 200 },
            SyntheticSegment::speech_vowel_a(400, 0.5),
            SyntheticSegment::Silence { duration_ms: 200 },
        ];
        let a = generate_synthetic_speech(16_000, &segs, 0.01, 42).unwrap();
        let b = generate_synthetic_speech(16_000, &segs, 0.01, 42).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.samples.len(), 12_800);
        // Speech region should have substantially larger amplitude than silence region.
        let silence_peak = a.samples[0..3200]
            .iter()
            .map(|s| s.unsigned_abs())
            .max()
            .unwrap();
        let speech_peak = a.samples[3200..9600]
            .iter()
            .map(|s| s.unsigned_abs())
            .max()
            .unwrap();
        assert!(speech_peak > silence_peak * 4);
    }
}
