// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RIFF/WAVE PCM parser and zero-float linear resampler to 48 kHz S16_LE stereo.

/// Target hardware output rate in Hz (`virtio-snd-drv` and `hda-drv`).
pub const TARGET_SAMPLE_RATE: u32 = 48_000;
/// Maximum WAV file size accepted by `audio.play_wav` (2 MiB).
pub const MAX_WAV_BYTES: usize = 2 * 1024 * 1024;
/// Maximum single playback duration cap in output frames (15 seconds @ 48 kHz).
pub const MAX_OUT_FRAMES: usize = 48_000 * 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WavError {
    TooLarge,
    InvalidHeader,
    UnsupportedFormat,
    MissingData,
    Empty,
}

impl WavError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "wav_too_large",
            Self::InvalidHeader => "invalid_wav_header",
            Self::UnsupportedFormat => "unsupported_wav_format",
            Self::MissingData => "missing_wav_data",
            Self::Empty => "empty_wav_data",
        }
    }
}

/// Parsed RIFF/WAVE PCM metadata and borrowed raw sample slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WavInfo<'a> {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    pub block_align: u16,
    pub source_frames: usize,
    pub duration_ms: u64,
    pub data: &'a [u8],
}

/// Parses an uncompressed RIFF/WAVE PCM (`format = 1`) file supporting 8-bit unsigned
/// and 16-bit signed LE samples, 1 or 2 channels, `8_000..=48_000 Hz`.
pub fn parse_wav(raw: &[u8]) -> Result<WavInfo<'_>, WavError> {
    if raw.len() > MAX_WAV_BYTES {
        return Err(WavError::TooLarge);
    }
    if raw.len() < 44 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WAVE" {
        return Err(WavError::InvalidHeader);
    }

    let mut fmt: Option<(u16, u16, u32, u16, u16)> = None;
    let mut data_slice: Option<&[u8]> = None;

    let mut pos = 12usize;
    let mut chunks_seen = 0usize;
    while pos + 8 <= raw.len() && chunks_seen < 64 {
        chunks_seen += 1;
        let id = &raw[pos..pos + 4];
        let size =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        pos += 8;
        let Some(end) = pos.checked_add(size) else {
            return Err(WavError::InvalidHeader);
        };
        if end > raw.len() {
            // Allow truncated RIFF chunk sizes only on final `data` chunk if non-empty.
            if id == b"data" && pos < raw.len() {
                data_slice = Some(&raw[pos..]);
                break;
            }
            return Err(WavError::InvalidHeader);
        }
        let body = &raw[pos..end];
        if id == b"fmt " {
            if body.len() < 16 {
                return Err(WavError::InvalidHeader);
            }
            let audio_format = u16::from_le_bytes([body[0], body[1]]);
            let channels = u16::from_le_bytes([body[2], body[3]]);
            let sample_rate = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let block_align = u16::from_le_bytes([body[12], body[13]]);
            let bits_per_sample = u16::from_le_bytes([body[14], body[15]]);
            fmt = Some((
                audio_format,
                channels,
                sample_rate,
                block_align,
                bits_per_sample,
            ));
        } else if id == b"data" {
            data_slice = Some(body);
        }
        // RIFF chunks are word-aligned (padded to even byte boundary).
        pos = end.saturating_add(size & 1);
    }

    let Some((audio_format, channels, sample_rate, block_align, bits_per_sample)) = fmt else {
        return Err(WavError::InvalidHeader);
    };
    if audio_format != 1
        || !(1..=2).contains(&channels)
        || !(8_000..=48_000).contains(&sample_rate)
        || !matches!(bits_per_sample, 8 | 16)
    {
        return Err(WavError::UnsupportedFormat);
    }
    let expected_align = channels * (bits_per_sample / 8);
    let align = if block_align == 0 {
        expected_align
    } else if block_align == expected_align {
        block_align
    } else {
        return Err(WavError::UnsupportedFormat);
    };

    let Some(data) = data_slice else {
        return Err(WavError::MissingData);
    };
    let source_frames = data.len() / usize::from(align);
    if source_frames == 0 {
        return Err(WavError::Empty);
    }
    let duration_ms = ((source_frames as u64).saturating_mul(1000)) / u64::from(sample_rate);
    let usable_bytes = source_frames * usize::from(align);
    Ok(WavInfo {
        sample_rate,
        channels,
        bits_per_sample,
        block_align: align,
        source_frames,
        duration_ms,
        data: &data[..usable_bytes],
    })
}

/// Computes total 48 kHz stereo output frames for `wav`, clamped to [`MAX_OUT_FRAMES`].
pub fn output_frame_count(wav: &WavInfo<'_>) -> usize {
    let scaled = ((wav.source_frames as u64).saturating_mul(u64::from(TARGET_SAMPLE_RATE)))
        .div_ceil(u64::from(wav.sample_rate));
    (scaled as usize).clamp(1, MAX_OUT_FRAMES)
}

#[inline]
fn read_source_stereo(wav: &WavInfo<'_>, frame_idx: usize) -> (i32, i32) {
    let idx = frame_idx.min(wav.source_frames.saturating_sub(1));
    let off = idx * usize::from(wav.block_align);
    match (wav.bits_per_sample, wav.channels) {
        (8, 1) => {
            let s = (i32::from(wav.data[off]) - 128) << 8;
            (s, s)
        }
        (8, 2) => (
            (i32::from(wav.data[off]) - 128) << 8,
            (i32::from(wav.data[off + 1]) - 128) << 8,
        ),
        (16, 1) => {
            let s = i32::from(i16::from_le_bytes([wav.data[off], wav.data[off + 1]]));
            (s, s)
        }
        _ => {
            let l = i32::from(i16::from_le_bytes([wav.data[off], wav.data[off + 1]]));
            let r = i32::from(i16::from_le_bytes([wav.data[off + 2], wav.data[off + 3]]));
            (l, r)
        }
    }
}

/// Resamples a slice of `wav` starting at output frame `start_out_frame` into `out` as
/// little-endian 48 kHz stereo `S16_LE` PCM (`4` bytes per frame).
///
/// Returns `(frames_written, bytes_written)`.
pub fn resample_chunk_to_48k_s16_stereo(
    wav: &WavInfo<'_>,
    start_out_frame: usize,
    total_out_frames: usize,
    out: &mut [u8],
) -> (usize, usize) {
    if start_out_frame >= total_out_frames {
        return (0, 0);
    }
    let avail_frames = out.len() / 4;
    let remaining = total_out_frames - start_out_frame;
    let count = avail_frames.min(remaining);
    if count == 0 {
        return (0, 0);
    }

    let in_rate = u64::from(wav.sample_rate);
    let out_rate = u64::from(TARGET_SAMPLE_RATE);

    if wav.sample_rate == TARGET_SAMPLE_RATE && wav.bits_per_sample == 16 && wav.channels == 2 {
        let src_start = start_out_frame.min(wav.source_frames);
        let fast = count.min(wav.source_frames.saturating_sub(src_start));
        let bytes = fast * 4;
        out[..bytes].copy_from_slice(&wav.data[src_start * 4..src_start * 4 + bytes]);
        if fast < count {
            out[bytes..count * 4].fill(0);
        }
        return (count, count * 4);
    }

    for i in 0..count {
        let out_idx = (start_out_frame + i) as u64;
        // Fixed-point source index with 16-bit fractional interpolation weight.
        let num = out_idx.saturating_mul(in_rate);
        let src_idx = (num / out_rate) as usize;
        let rem = num % out_rate;
        let frac = ((rem << 16) / out_rate) as i32;
        let inv = 65_536 - frac;

        let (l0, r0) = read_source_stereo(wav, src_idx);
        let (l1, r1) = read_source_stereo(wav, src_idx + 1);
        let l =
            ((l0 * inv + l1 * frac) >> 16).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let r =
            ((r0 * inv + r1 * frac) >> 16).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;

        let off = i * 4;
        let lb = l.to_le_bytes();
        let rb = r.to_le_bytes();
        out[off] = lb[0];
        out[off + 1] = lb[1];
        out[off + 2] = rb[0];
        out[off + 3] = rb[1];
    }
    (count, count * 4)
}

/// Computes a normalized peak-amplitude waveform envelope (`0..=100` per bar) across `bars`
/// evenly spaced segments of `wav` for GUI visualization in `/bin/viewer.elf`.
pub fn compute_waveform_bars(wav: &WavInfo<'_>, bars: usize) -> alloc::vec::Vec<u8> {
    let count = bars.clamp(1, 64);
    let mut out = alloc::vec::Vec::with_capacity(count);
    let total = wav.source_frames.max(1);
    for bar in 0..count {
        let start = (bar * total) / count;
        let end = (((bar + 1) * total) / count).max(start + 1).min(total);
        // Sample up to 32 points per bar so large WAVs remain O(1) fast in Ring-3.
        let span = end - start;
        let step = (span / 32).max(1);
        let mut peak = 0u32;
        let mut idx = start;
        while idx < end {
            let (l, r) = read_source_stereo(wav, idx);
            let mag = l.unsigned_abs().max(r.unsigned_abs());
            if mag > peak {
                peak = mag;
            }
            idx = idx.saturating_add(step);
        }
        let pct = ((u64::from(peak) * 100) / 32_768).min(100) as u8;
        out.push(pct);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn build_wav(
        audio_format: u16,
        channels: u16,
        sample_rate: u32,
        bits_per_sample: u16,
        extra_junk: bool,
        pcm: &[u8],
    ) -> Vec<u8> {
        let block_align = channels * (bits_per_sample / 8);
        let byte_rate = sample_rate * u32::from(block_align);
        let mut body = Vec::new();
        body.extend_from_slice(b"WAVE");
        if extra_junk {
            body.extend_from_slice(b"JUNK");
            body.extend_from_slice(&3u32.to_le_bytes());
            body.extend_from_slice(&[1, 2, 3, 0]); // odd size padded to even
        }
        body.extend_from_slice(b"fmt ");
        body.extend_from_slice(&16u32.to_le_bytes());
        body.extend_from_slice(&audio_format.to_le_bytes());
        body.extend_from_slice(&channels.to_le_bytes());
        body.extend_from_slice(&sample_rate.to_le_bytes());
        body.extend_from_slice(&byte_rate.to_le_bytes());
        body.extend_from_slice(&block_align.to_le_bytes());
        body.extend_from_slice(&bits_per_sample.to_le_bytes());
        body.extend_from_slice(b"data");
        body.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
        body.extend_from_slice(pcm);

        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn parses_48k_stereo_16bit_and_passes_through_samples() {
        let mut pcm = Vec::new();
        for i in 0..480i16 {
            pcm.extend_from_slice(&(i * 20).to_le_bytes());
            pcm.extend_from_slice(&(-i * 20).to_le_bytes());
        }
        let raw = build_wav(1, 2, 48_000, 16, true, &pcm);
        let info = parse_wav(&raw).expect("valid 48k stereo wav");
        assert_eq!(info.sample_rate, 48_000);
        assert_eq!(info.channels, 2);
        assert_eq!(info.bits_per_sample, 16);
        assert_eq!(info.source_frames, 480);
        assert_eq!(info.duration_ms, 10);

        let total = output_frame_count(&info);
        assert_eq!(total, 480);
        let mut out = vec![0u8; total * 4];
        let (frames, bytes) = resample_chunk_to_48k_s16_stereo(&info, 0, total, &mut out);
        assert_eq!(frames, 480);
        assert_eq!(bytes, pcm.len());
        assert_eq!(out, pcm);
    }

    #[test]
    fn resamples_24k_8bit_mono_to_48k_16bit_stereo() {
        // 240 frames @ 24 kHz = 10 ms -> 480 frames @ 48 kHz stereo
        let pcm: Vec<u8> = (0..240)
            .map(|i| if i % 2 == 0 { 200 } else { 56 })
            .collect();
        let raw = build_wav(1, 1, 24_000, 8, false, &pcm);
        let info = parse_wav(&raw).expect("valid 24k 8bit mono wav");
        assert_eq!(info.duration_ms, 10);
        let total = output_frame_count(&info);
        assert_eq!(total, 480);

        let mut out = vec![0u8; total * 4];
        let (frames, bytes) = resample_chunk_to_48k_s16_stereo(&info, 0, total, &mut out);
        assert_eq!(frames, 480);
        assert_eq!(bytes, 480 * 4);
        // Frame 0 maps to source 0 (200 -> (200-128)<<8 = 18432), mono duplicated L == R.
        let l0 = i16::from_le_bytes([out[0], out[1]]);
        let r0 = i16::from_le_bytes([out[2], out[3]]);
        assert_eq!(l0, 18_432);
        assert_eq!(r0, 18_432);
        // Frame 1 interpolates halfway between 200 (+18432) and 56 (-18432) -> ~0.
        let l1 = i16::from_le_bytes([out[4], out[5]]);
        assert!(l1.abs() <= 2);
    }

    #[test]
    fn rejects_corrupt_adpcm_and_empty_wav() {
        assert_eq!(parse_wav(b"NOT_RIFF"), Err(WavError::InvalidHeader));
        let adpcm = build_wav(2, 1, 44_100, 16, false, &[0, 0, 0, 0]);
        assert_eq!(parse_wav(&adpcm), Err(WavError::UnsupportedFormat));
        let empty = build_wav(1, 2, 48_000, 16, false, &[]);
        assert_eq!(parse_wav(&empty), Err(WavError::Empty));
    }
}
