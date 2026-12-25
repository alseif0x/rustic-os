// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` 4-channel 48 kHz 16-bit stereo (`S16_LE`) software PCM audio mixer.
//!
//! Feeds mixed stereo frames across the shared VMO transport into `virtio-snd-drv` / `hda-drv`
//! with independent per-channel volume, per-channel mute, master volume/mute, and saturating
//! `i32 -> i16` accumulation (zero wrap-around distortion).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::wav::{WavInfo, output_frame_count, resample_chunk_to_48k_s16_stereo};

/// Number of concurrent software mixer input channels.
pub const MIXER_CHANNELS: usize = 4;
/// Fixed hardware mixer sample rate in Hz (`48 kHz`).
pub const MIXER_SAMPLE_RATE: u32 = 48_000;
/// Output stereo channel count (`2` = Left + Right).
pub const MIXER_STEREO_CHANNELS: u8 = 2;
/// Bytes per stereo `S16_LE` frame (`2 channels * 2 bytes`).
pub const BYTES_PER_FRAME: usize = 4;
/// Maximum queued frames per mixer channel (`16,384` frames = `64 KiB` ≈ `341 ms` @ `48 kHz`).
pub const MAX_CHANNEL_FRAMES: usize = 16_384;
/// Maximum queued PCM bytes per channel.
pub const MAX_CHANNEL_BYTES: usize = MAX_CHANNEL_FRAMES * BYTES_PER_FRAME;
/// Maximum inline PCM bytes accepted in one `RBus` `audio.pcm_write` request (`16 KiB` = `4,096` frames).
pub const MAX_PCM_WRITE_BYTES: usize = 16_384;

/// Summary returned after one multi-channel mix pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MixPassStats {
    pub mixed_frames: usize,
    pub contributing_channels: usize,
    pub clipped_samples: u64,
    pub master_muted: bool,
}

/// Immutable per-channel telemetry snapshot for `audio.mixer_info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSnapshot {
    pub id: u8,
    pub label: String,
    pub volume_pct: u8,
    pub muted: bool,
    pub queued_frames: usize,
    pub frames_written: u64,
}

/// Immutable mixer telemetry snapshot for `audio.mixer_info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixerSnapshot {
    pub sample_rate: u32,
    pub stereo_channels: u8,
    pub master_volume: u8,
    pub master_muted: bool,
    pub active_channels: usize,
    pub mixed_frames: u64,
    pub streams_mixed: u64,
    pub multi_stream_mixes: u64,
    pub clipped_samples: u64,
    pub channels: Vec<ChannelSnapshot>,
}

struct MixerChannel {
    id: u8,
    label: String,
    volume_pct: u8,
    muted: bool,
    pcm: Vec<u8>,
    frames_written: u64,
}

impl MixerChannel {
    fn new(id: u8) -> Self {
        Self {
            id,
            label: format!("ch{id}"),
            volume_pct: 100,
            muted: false,
            pcm: Vec::new(),
            frames_written: 0,
        }
    }

    fn queued_frames(&self) -> usize {
        self.pcm.len() / BYTES_PER_FRAME
    }

    fn snapshot(&self) -> ChannelSnapshot {
        ChannelSnapshot {
            id: self.id,
            label: self.label.clone(),
            volume_pct: self.volume_pct,
            muted: self.muted,
            queued_frames: self.queued_frames(),
            frames_written: self.frames_written,
        }
    }
}

/// Four-channel 48 kHz 16-bit stereo software PCM mixer.
pub struct AudioMixer {
    channels: [MixerChannel; MIXER_CHANNELS],
    master_volume: u8,
    master_muted: bool,
    mixed_frames: u64,
    streams_mixed: u64,
    multi_stream_mixes: u64,
    clipped_samples: u64,
}

impl Default for AudioMixer {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioMixer {
    /// Creates a fresh 4-channel mixer with `80%` master volume and `100%` per-channel gain.
    pub fn new() -> Self {
        Self {
            channels: [
                MixerChannel::new(0),
                MixerChannel::new(1),
                MixerChannel::new(2),
                MixerChannel::new(3),
            ],
            master_volume: 80,
            master_muted: false,
            mixed_frames: 0,
            streams_mixed: 0,
            multi_stream_mixes: 0,
            clipped_samples: 0,
        }
    }

    pub fn master_volume(&self) -> u8 {
        self.master_volume
    }

    pub fn master_muted(&self) -> bool {
        self.master_muted
    }

    pub fn mixed_frames(&self) -> u64 {
        self.mixed_frames
    }

    pub fn streams_mixed(&self) -> u64 {
        self.streams_mixed
    }

    pub fn multi_stream_mixes(&self) -> u64 {
        self.multi_stream_mixes
    }

    pub fn clipped_samples(&self) -> u64 {
        self.clipped_samples
    }

    pub fn set_master_volume(&mut self, level: u8) -> u8 {
        self.master_volume = level.min(100);
        self.master_volume
    }

    pub fn set_master_mute(&mut self, muted: bool) -> bool {
        self.master_muted = muted;
        self.master_muted
    }

    pub fn set_channel_volume(
        &mut self,
        ch: usize,
        level: u8,
        label: Option<&str>,
    ) -> Result<u8, &'static str> {
        let slot = self.channels.get_mut(ch).ok_or("invalid_mixer_channel")?;
        slot.volume_pct = level.min(100);
        if let Some(lbl) = label
            && !lbl.is_empty()
        {
            slot.label = truncate_label(lbl);
        }
        Ok(slot.volume_pct)
    }

    pub fn set_channel_mute(&mut self, ch: usize, muted: bool) -> Result<bool, &'static str> {
        let slot = self.channels.get_mut(ch).ok_or("invalid_mixer_channel")?;
        slot.muted = muted;
        Ok(slot.muted)
    }

    pub fn channel_gain(&self, ch: usize) -> Result<(u8, bool), &'static str> {
        let slot = self.channels.get(ch).ok_or("invalid_mixer_channel")?;
        Ok((slot.volume_pct, slot.muted))
    }

    pub fn set_channel_label(&mut self, ch: usize, label: &str) -> Result<(), &'static str> {
        let slot = self.channels.get_mut(ch).ok_or("invalid_mixer_channel")?;
        if !label.is_empty() {
            slot.label = truncate_label(label);
        }
        Ok(())
    }

    pub fn active_channel_count(&self) -> usize {
        self.channels.iter().filter(|c| !c.pcm.is_empty()).count()
    }

    pub fn queued_max_frames(&self) -> usize {
        self.channels
            .iter()
            .map(MixerChannel::queued_frames)
            .max()
            .unwrap_or(0)
    }

    /// Appends 48 kHz stereo `S16_LE` PCM bytes onto mixer channel `ch`.
    /// Returns the number of stereo frames queued by this call.
    pub fn queue_pcm(
        &mut self,
        ch: usize,
        pcm_s16le_48k_stereo: &[u8],
        label: Option<&str>,
    ) -> Result<usize, &'static str> {
        let slot = self.channels.get_mut(ch).ok_or("invalid_mixer_channel")?;
        if pcm_s16le_48k_stereo.is_empty()
            || !pcm_s16le_48k_stereo.len().is_multiple_of(BYTES_PER_FRAME)
        {
            return Err("invalid_pcm_alignment");
        }
        if pcm_s16le_48k_stereo.len() > MAX_CHANNEL_BYTES {
            return Err("pcm_chunk_too_large");
        }
        if slot.pcm.len().saturating_add(pcm_s16le_48k_stereo.len()) > MAX_CHANNEL_BYTES {
            return Err("mixer_channel_full");
        }
        slot.pcm.extend_from_slice(pcm_s16le_48k_stereo);
        let frames = pcm_s16le_48k_stereo.len() / BYTES_PER_FRAME;
        slot.frames_written = slot.frames_written.saturating_add(frames as u64);
        if let Some(lbl) = label
            && !lbl.is_empty()
        {
            slot.label = truncate_label(lbl);
        }
        Ok(frames)
    }

    /// Mixes all currently queued channels simultaneously into `out` as 48 kHz `S16_LE` stereo PCM,
    /// draining all channel buffers.
    ///
    /// When `apply_master_gain` is `true`, software master volume scaling is applied directly;
    /// when `false`, per-channel gains and master mute are applied here while hardware master
    /// volume scaling is delegated to `virtio-snd-drv`/`hda-drv` (preventing double attenuation).
    pub fn mix_pending_into(&mut self, apply_master_gain: bool, out: &mut Vec<u8>) -> MixPassStats {
        let max_frames = self.queued_max_frames();
        out.clear();
        if max_frames == 0 {
            return MixPassStats {
                mixed_frames: 0,
                contributing_channels: 0,
                clipped_samples: 0,
                master_muted: self.master_muted,
            };
        }

        let contributing = self.active_channel_count();
        let total_bytes = max_frames * BYTES_PER_FRAME;
        out.resize(total_bytes, 0);

        let mut clipped = 0u64;
        if !self.master_muted {
            let master_scale = if apply_master_gain {
                i32::from(self.master_volume)
            } else {
                100
            };
            for frame in 0..max_frames {
                let off = frame * BYTES_PER_FRAME;
                let mut acc_l = 0i32;
                let mut acc_r = 0i32;
                for ch in &self.channels {
                    if ch.muted || ch.volume_pct == 0 || off + BYTES_PER_FRAME > ch.pcm.len() {
                        continue;
                    }
                    let l = i32::from(i16::from_le_bytes([ch.pcm[off], ch.pcm[off + 1]]));
                    let r = i32::from(i16::from_le_bytes([ch.pcm[off + 2], ch.pcm[off + 3]]));
                    let vol = i32::from(ch.volume_pct);
                    acc_l += (l * vol) / 100;
                    acc_r += (r * vol) / 100;
                }
                if master_scale != 100 {
                    acc_l = (acc_l * master_scale) / 100;
                    acc_r = (acc_r * master_scale) / 100;
                }
                let (sl, cl) = clamp_i16(acc_l);
                let (sr, cr) = clamp_i16(acc_r);
                clipped = clipped.saturating_add(u64::from(cl) + u64::from(cr));
                let lb = sl.to_le_bytes();
                let rb = sr.to_le_bytes();
                out[off] = lb[0];
                out[off + 1] = lb[1];
                out[off + 2] = rb[0];
                out[off + 3] = rb[1];
            }
        }

        for ch in &mut self.channels {
            ch.pcm.clear();
        }
        self.mixed_frames = self.mixed_frames.saturating_add(max_frames as u64);
        self.streams_mixed = self.streams_mixed.saturating_add(1);
        if contributing >= 2 {
            self.multi_stream_mixes = self.multi_stream_mixes.saturating_add(1);
        }
        self.clipped_samples = self.clipped_samples.saturating_add(clipped);

        MixPassStats {
            mixed_frames: max_frames,
            contributing_channels: contributing,
            clipped_samples: clipped,
            master_muted: self.master_muted,
        }
    }

    /// Streams `1..=MIXER_CHANNELS` decoded RIFF `.wav` tracks simultaneously through the mixer
    /// in bounded `chunk_bytes`-sized bursts, invoking `emit` with each mixed 48 kHz `S16_LE` stereo
    /// buffer so multi-megabyte `.wav` mixes never require giant allocations.
    pub fn stream_mix_wavs<E, F>(
        &mut self,
        tracks: &[(&str, WavInfo<'_>)],
        chunk_bytes: usize,
        apply_master_gain: bool,
        mut emit: F,
    ) -> Result<MixPassStats, E>
    where
        F: FnMut(&[u8]) -> Result<(), E>,
    {
        if tracks.is_empty() || tracks.len() > MIXER_CHANNELS {
            return Ok(MixPassStats::default());
        }
        let max_chunk_frames = (chunk_bytes / BYTES_PER_FRAME).max(1);
        let mut track_totals = [0usize; MIXER_CHANNELS];
        let mut longest_frames = 0usize;
        for (idx, (label, wav)) in tracks.iter().enumerate() {
            let total = output_frame_count(wav);
            track_totals[idx] = total;
            longest_frames = longest_frames.max(total);
            self.channels[idx].label = truncate_label(label);
        }
        if longest_frames == 0 {
            return Ok(MixPassStats::default());
        }

        let mut scratch = vec![0u8; max_chunk_frames * BYTES_PER_FRAME];
        let mut mixed = vec![0u8; max_chunk_frames * BYTES_PER_FRAME];
        let mut acc_l = vec![0i32; max_chunk_frames];
        let mut acc_r = vec![0i32; max_chunk_frames];

        let mut cursor = 0usize;
        let mut total_clipped = 0u64;
        let master_scale = if apply_master_gain {
            i32::from(self.master_volume)
        } else {
            100
        };

        while cursor < longest_frames {
            let chunk_frames = (longest_frames - cursor).min(max_chunk_frames);
            let chunk_byte_len = chunk_frames * BYTES_PER_FRAME;
            acc_l[..chunk_frames].fill(0);
            acc_r[..chunk_frames].fill(0);

            for (idx, (_, wav)) in tracks.iter().enumerate() {
                let total = track_totals[idx];
                if cursor >= total {
                    continue;
                }
                let (written_frames, _) = resample_chunk_to_48k_s16_stereo(
                    wav,
                    cursor,
                    total,
                    &mut scratch[..chunk_byte_len],
                );
                self.channels[idx].frames_written = self.channels[idx]
                    .frames_written
                    .saturating_add(written_frames as u64);
                let ch = &self.channels[idx];
                if self.master_muted || ch.muted || ch.volume_pct == 0 {
                    continue;
                }
                let vol = i32::from(ch.volume_pct);
                for f in 0..written_frames {
                    let off = f * BYTES_PER_FRAME;
                    let l = i32::from(i16::from_le_bytes([scratch[off], scratch[off + 1]]));
                    let r = i32::from(i16::from_le_bytes([scratch[off + 2], scratch[off + 3]]));
                    acc_l[f] += (l * vol) / 100;
                    acc_r[f] += (r * vol) / 100;
                }
            }

            if self.master_muted {
                mixed[..chunk_byte_len].fill(0);
            } else {
                for f in 0..chunk_frames {
                    let mut l = acc_l[f];
                    let mut r = acc_r[f];
                    if master_scale != 100 {
                        l = (l * master_scale) / 100;
                        r = (r * master_scale) / 100;
                    }
                    let (sl, cl) = clamp_i16(l);
                    let (sr, cr) = clamp_i16(r);
                    total_clipped = total_clipped.saturating_add(u64::from(cl) + u64::from(cr));
                    let off = f * BYTES_PER_FRAME;
                    let lb = sl.to_le_bytes();
                    let rb = sr.to_le_bytes();
                    mixed[off] = lb[0];
                    mixed[off + 1] = lb[1];
                    mixed[off + 2] = rb[0];
                    mixed[off + 3] = rb[1];
                }
            }

            emit(&mixed[..chunk_byte_len])?;
            cursor += chunk_frames;
        }

        self.mixed_frames = self.mixed_frames.saturating_add(longest_frames as u64);
        self.streams_mixed = self.streams_mixed.saturating_add(1);
        if tracks.len() >= 2 {
            self.multi_stream_mixes = self.multi_stream_mixes.saturating_add(1);
        }
        self.clipped_samples = self.clipped_samples.saturating_add(total_clipped);

        Ok(MixPassStats {
            mixed_frames: longest_frames,
            contributing_channels: tracks.len(),
            clipped_samples: total_clipped,
            master_muted: self.master_muted,
        })
    }

    pub fn snapshot(&self) -> MixerSnapshot {
        MixerSnapshot {
            sample_rate: MIXER_SAMPLE_RATE,
            stereo_channels: MIXER_STEREO_CHANNELS,
            master_volume: self.master_volume,
            master_muted: self.master_muted,
            active_channels: self.active_channel_count(),
            mixed_frames: self.mixed_frames,
            streams_mixed: self.streams_mixed,
            multi_stream_mixes: self.multi_stream_mixes,
            clipped_samples: self.clipped_samples,
            channels: self.channels.iter().map(MixerChannel::snapshot).collect(),
        }
    }
}

#[inline]
fn clamp_i16(v: i32) -> (i16, bool) {
    if v > i32::from(i16::MAX) {
        (i16::MAX, true)
    } else if v < i32::from(i16::MIN) {
        (i16::MIN, true)
    } else {
        (v as i16, false)
    }
}

fn truncate_label(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let mut out = String::new();
    for ch in base.chars().take(24) {
        out.push(ch);
    }
    if out.is_empty() {
        String::from("stream")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wav::parse_wav;

    fn frame_bytes(l: i16, r: i16) -> [u8; 4] {
        let lb = l.to_le_bytes();
        let rb = r.to_le_bytes();
        [lb[0], lb[1], rb[0], rb[1]]
    }

    fn constant_pcm(frames: usize, l: i16, r: i16) -> Vec<u8> {
        let f = frame_bytes(l, r);
        let mut out = Vec::with_capacity(frames * 4);
        for _ in 0..frames {
            out.extend_from_slice(&f);
        }
        out
    }

    fn read_frame(buf: &[u8], idx: usize) -> (i16, i16) {
        let off = idx * 4;
        (
            i16::from_le_bytes([buf[off], buf[off + 1]]),
            i16::from_le_bytes([buf[off + 2], buf[off + 3]]),
        )
    }

    fn make_wav_48k_stereo(pcm: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(b"WAVE");
        body.extend_from_slice(b"fmt ");
        body.extend_from_slice(&16u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes()); // PCM
        body.extend_from_slice(&2u16.to_le_bytes()); // stereo
        body.extend_from_slice(&48_000u32.to_le_bytes());
        body.extend_from_slice(&(48_000u32 * 4).to_le_bytes());
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&16u16.to_le_bytes());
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
    fn mixes_four_channels_additively_with_per_channel_gains_and_unequal_lengths() {
        let mut mixer = AudioMixer::new();
        mixer.set_channel_volume(0, 100, Some("bass")).unwrap();
        mixer.set_channel_volume(1, 50, Some("lead")).unwrap();
        mixer.set_channel_volume(2, 25, Some("pad")).unwrap();
        mixer.set_channel_volume(3, 100, Some("muted_fx")).unwrap();
        mixer.set_channel_mute(3, true).unwrap();

        mixer
            .queue_pcm(0, &constant_pcm(4, 4_000, -4_000), None)
            .unwrap();
        mixer
            .queue_pcm(1, &constant_pcm(2, 6_000, -2_000), None)
            .unwrap();
        mixer
            .queue_pcm(2, &constant_pcm(4, 8_000, 4_000), None)
            .unwrap();
        mixer
            .queue_pcm(3, &constant_pcm(4, 20_000, 20_000), None)
            .unwrap();

        assert_eq!(mixer.active_channel_count(), 4);
        let mut out = Vec::new();
        let stats = mixer.mix_pending_into(false, &mut out);
        assert_eq!(stats.mixed_frames, 4);
        assert_eq!(stats.contributing_channels, 4);
        assert_eq!(stats.clipped_samples, 0);
        assert_eq!(mixer.active_channel_count(), 0);
        assert_eq!(mixer.multi_stream_mixes(), 1);

        // Frames 0..2: ch0(4000,-4000) + ch1@50%(3000,-1000) + ch2@25%(2000,1000) + ch3(muted=0)
        assert_eq!(read_frame(&out, 0), (9_000, -4_000));
        assert_eq!(read_frame(&out, 1), (9_000, -4_000));
        // Frames 2..4: ch1 finished -> ch0(4000,-4000) + ch2@25%(2000,1000)
        assert_eq!(read_frame(&out, 2), (6_000, -3_000));
        assert_eq!(read_frame(&out, 3), (6_000, -3_000));
    }

    #[test]
    fn saturates_hot_multi_channel_signals_without_wraparound_and_respects_master_mute() {
        let mut mixer = AudioMixer::new();
        mixer
            .queue_pcm(0, &constant_pcm(2, 25_000, -25_000), Some("hot0"))
            .unwrap();
        mixer
            .queue_pcm(1, &constant_pcm(2, 25_000, -25_000), Some("hot1"))
            .unwrap();
        let mut out = Vec::new();
        let stats = mixer.mix_pending_into(false, &mut out);
        assert_eq!(stats.clipped_samples, 4);
        assert_eq!(read_frame(&out, 0), (i16::MAX, i16::MIN));
        assert_eq!(read_frame(&out, 1), (i16::MAX, i16::MIN));

        // Master mute produces exact digital zero silence while preserving channel volumes.
        mixer.set_master_mute(true);
        mixer
            .queue_pcm(0, &constant_pcm(2, 12_000, -12_000), None)
            .unwrap();
        let muted_stats = mixer.mix_pending_into(true, &mut out);
        assert!(muted_stats.master_muted);
        assert_eq!(read_frame(&out, 0), (0, 0));
        assert_eq!(read_frame(&out, 1), (0, 0));
    }

    #[test]
    fn streams_two_wav_tracks_simultaneously_in_bounded_chunks() {
        let wav_a_bytes = make_wav_48k_stereo(&constant_pcm(64, 5_000, 1_000));
        let wav_b_bytes = make_wav_48k_stereo(&constant_pcm(32, 3_000, -5_000));
        let wav_a = parse_wav(&wav_a_bytes).unwrap();
        let wav_b = parse_wav(&wav_b_bytes).unwrap();

        let mut mixer = AudioMixer::new();
        mixer.set_channel_volume(1, 50, None).unwrap();
        let mut emitted = Vec::new();
        let mut chunks = 0usize;
        let stats = mixer
            .stream_mix_wavs(
                &[("/work/a.wav", wav_a), ("/work/b.wav", wav_b)],
                64, // 16 frames per burst -> 4 chunks
                false,
                |chunk| -> Result<(), ()> {
                    chunks += 1;
                    emitted.extend_from_slice(chunk);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(chunks, 4);
        assert_eq!(stats.mixed_frames, 64);
        assert_eq!(stats.contributing_channels, 2);
        assert_eq!(mixer.multi_stream_mixes(), 1);
        // Frame 0: a(5000,1000) + b@50%(1500,-2500) = (6500, -1500)
        assert_eq!(read_frame(&emitted, 0), (6_500, -1_500));
        // Frame 40: b ended -> only a(5000, 1000)
        assert_eq!(read_frame(&emitted, 40), (5_000, 1_000));
    }

    #[test]
    fn rejects_invalid_channel_and_unaligned_pcm() {
        let mut mixer = AudioMixer::new();
        assert_eq!(
            mixer.queue_pcm(4, &[0, 0, 0, 0], None),
            Err("invalid_mixer_channel")
        );
        assert_eq!(
            mixer.queue_pcm(0, &[1, 2, 3], None),
            Err("invalid_pcm_alignment")
        );
        assert_eq!(mixer.queue_pcm(0, &[], None), Err("invalid_pcm_alignment"));
    }
}
