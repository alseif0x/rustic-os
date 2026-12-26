// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` USB Audio Class 1.0 (`UAC 1.0`: `01:01` AudioControl + `01:02`
//! AudioStreaming Isochronous OUT) descriptor parser, EP0 control builders, PCM S16_LE
//! tone synthesizer, and 64-byte Audio IPC wire codec matching `virtio-snd-drv` / `hda-drv`
//! (`#![forbid(unsafe_code)]`).

use rustic_sdk::abi::runtime;

pub const USB_DESC_CONFIGURATION: u8 = 0x02;
pub const USB_DESC_INTERFACE: u8 = 0x04;
pub const USB_DESC_ENDPOINT: u8 = 0x05;
pub const USB_DESC_CS_INTERFACE: u8 = 0x24;

pub const USB_CLASS_AUDIO: u8 = 0x01;
pub const USB_SUBCLASS_AUDIOCONTROL: u8 = 0x01;
pub const USB_SUBCLASS_AUDIOSTREAMING: u8 = 0x02;

pub const UAC_AC_FEATURE_UNIT: u8 = 0x06;
pub const UAC_AS_FORMAT_TYPE: u8 = 0x02;
pub const UAC_FORMAT_TYPE_I: u8 = 0x01;

pub const UAC_SET_CUR: u8 = 0x01;
pub const UAC_FU_VOLUME_CONTROL: u8 = 0x02;
pub const UAC_EP_SAMPLING_FREQ_CONTROL: u8 = 0x01;

/// Audio driver 64-byte IPC wire opcodes (matching `virtio-snd-drv` & `hda-drv`).
pub const SND_OP_SET_VOLUME: u64 = 1;
pub const SND_OP_INFO: u64 = 2;
pub const SND_OP_PLAY_TONE: u64 = 3;
pub const SND_OP_EXIT: u64 = 4;
pub const SND_OP_ATTACH_VMO: u64 = 5;
pub const SND_OP_PLAY_PCM: u64 = 6;

pub const SND_STATUS_OK: u64 = 0;
pub const SND_STATUS_INVALID: u64 = 1;
pub const SND_STATUS_IO: u64 = 2;

pub const MAX_PCM_VMO_BYTES: usize = 65_536;
pub const MIN_TONE_FREQ_HZ: u32 = 60;
pub const MAX_TONE_FREQ_HZ: u32 = 8_000;
pub const MIN_TONE_DURATION_MS: u32 = 10;
pub const MAX_TONE_DURATION_MS: u32 = 2_000;
pub const DEFAULT_VOLUME_PCT: u8 = 80;

/// Discovered USB Audio Class 1.0 PCM S16_LE playback interface and Isochronous OUT endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uac1Config {
    pub config_value: u8,
    pub control_iface: u8,
    pub feature_unit_id: Option<u8>,
    pub stream_iface: u8,
    pub stream_alt: u8,
    pub iso_out_ep: u8,
    pub iso_out_mps: u16,
    pub iso_interval: u8,
    pub channels: u8,
    pub bit_resolution: u8,
    pub sample_rate: u32,
    pub has_multi_rate: bool,
}

/// Live audio telemetry reported via `SND_OP_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UacAudioInfo {
    pub streams: u32,
    pub output_stream_id: u32,
    pub volume_pct: u8,
    pub sample_rate: u32,
    pub channels: u8,
    pub tones_played: u64,
    pub frames_sent: u64,
}

/// Parses a USB Configuration Descriptor bundle for a UAC 1.0 16-bit PCM playback endpoint.
pub fn parse_uac1_config(cfg: &[u8]) -> Option<Uac1Config> {
    if cfg.len() < 9 || cfg[1] != USB_DESC_CONFIGURATION {
        return None;
    }
    let config_value = cfg[5];
    let total_len = usize::from(u16::from_le_bytes([cfg[2], cfg[3]]))
        .max(9)
        .min(cfg.len());

    let mut control_iface = 0u8;
    let mut in_ac_iface = false;
    let mut in_as_iface = false;
    let mut feature_unit_id: Option<u8> = None;

    let mut cur_iface = 0u8;
    let mut cur_alt = 0u8;
    let mut cur_channels = 2u8;
    let mut cur_bits = 16u8;
    let mut cur_rate = 0u32;
    let mut cur_multi_rate = false;

    let mut best: Option<Uac1Config> = None;

    let mut off = 0usize;
    while off + 2 <= total_len {
        let len = usize::from(cfg[off]);
        if len < 2 || off + len > total_len {
            break;
        }
        let dtype = cfg[off + 1];
        let desc = &cfg[off..off + len];
        match dtype {
            USB_DESC_INTERFACE if len >= 9 => {
                let iface = desc[2];
                let alt = desc[3];
                let class = desc[5];
                let subclass = desc[6];
                in_ac_iface = class == USB_CLASS_AUDIO && subclass == USB_SUBCLASS_AUDIOCONTROL;
                in_as_iface = class == USB_CLASS_AUDIO && subclass == USB_SUBCLASS_AUDIOSTREAMING;
                if in_ac_iface {
                    control_iface = iface;
                }
                if in_as_iface {
                    cur_iface = iface;
                    cur_alt = alt;
                    cur_channels = 2;
                    cur_bits = 16;
                    cur_rate = 0;
                    cur_multi_rate = false;
                }
            }
            USB_DESC_CS_INTERFACE if len >= 4 => {
                let subtype = desc[2];
                if in_ac_iface && subtype == UAC_AC_FEATURE_UNIT && feature_unit_id.is_none() {
                    feature_unit_id = Some(desc[3]);
                } else if in_as_iface
                    && subtype == UAC_AS_FORMAT_TYPE
                    && len >= 11
                    && desc[3] == UAC_FORMAT_TYPE_I
                {
                    let nr_channels = desc[4].clamp(1, 2);
                    let bit_res = desc[6];
                    let sam_freq_type = desc[7];
                    if bit_res == 16 {
                        cur_channels = nr_channels;
                        cur_bits = bit_res;
                        cur_rate = parse_uac1_sample_rate(desc, sam_freq_type);
                        cur_multi_rate = sam_freq_type == 0 || sam_freq_type > 1;
                    }
                }
            }
            USB_DESC_ENDPOINT if len >= 7 && in_as_iface && cur_alt > 0 && cur_rate > 0 => {
                let ep_addr = desc[2];
                let attrs = desc[3] & 0x03;
                let is_out = (ep_addr & 0x80) == 0;
                let is_isoch = attrs == 0x01;
                let ep_num = ep_addr & 0x0F;
                if is_out && is_isoch && ep_num != 0 {
                    let mps = u16::from_le_bytes([desc[4], desc[5]]) & 0x07FF;
                    let interval = desc[6].max(1);
                    let cand = Uac1Config {
                        config_value,
                        control_iface,
                        feature_unit_id,
                        stream_iface: cur_iface,
                        stream_alt: cur_alt,
                        iso_out_ep: ep_num,
                        iso_out_mps: mps.max(64),
                        iso_interval: interval,
                        channels: cur_channels,
                        bit_resolution: cur_bits,
                        sample_rate: cur_rate,
                        has_multi_rate: cur_multi_rate,
                    };
                    // Prefer stereo 48kHz when multiple alternates exist.
                    let better = match best {
                        None => true,
                        Some(prev) => {
                            (cand.channels > prev.channels)
                                || (cand.channels == prev.channels
                                    && cand.sample_rate == 48_000
                                    && prev.sample_rate != 48_000)
                        }
                    };
                    if better {
                        best = Some(cand);
                    }
                }
            }
            _ => {}
        }
        off += len;
    }
    best
}

fn read_u24_le(bytes: &[u8]) -> u32 {
    u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16)
}

fn parse_uac1_sample_rate(desc: &[u8], sam_freq_type: u8) -> u32 {
    if sam_freq_type == 0 {
        // Continuous range: [lower_3B, upper_3B] starting at byte 8.
        if desc.len() < 14 {
            return 0;
        }
        let lo = read_u24_le(&desc[8..11]);
        let hi = read_u24_le(&desc[11..14]);
        if lo <= 48_000 && 48_000 <= hi {
            48_000
        } else if lo <= 44_100 && 44_100 <= hi {
            44_100
        } else {
            hi.clamp(8_000, 48_000)
        }
    } else {
        let mut chosen = 0u32;
        for idx in 0..usize::from(sam_freq_type) {
            let base = 8 + idx * 3;
            if base + 3 > desc.len() {
                break;
            }
            let rate = read_u24_le(&desc[base..base + 3]);
            if rate == 48_000 {
                return 48_000;
            }
            if rate == 44_100 || chosen == 0 {
                chosen = rate;
            }
        }
        chosen
    }
}

/// Builds an 8-byte EP0 setup packet + 3-byte frequency payload for UAC 1.0 `SET_CUR` sample rate.
pub const fn uac1_set_sample_rate_setup(ep_num: u8, sample_rate: u32) -> ([u8; 8], [u8; 3]) {
    let setup = [
        0x22, // Host-to-Device | Class | Endpoint
        UAC_SET_CUR,
        0x00,
        UAC_EP_SAMPLING_FREQ_CONTROL,
        ep_num & 0x0F,
        0x00,
        0x03,
        0x00,
    ];
    let payload = [
        (sample_rate & 0xFF) as u8,
        ((sample_rate >> 8) & 0xFF) as u8,
        ((sample_rate >> 16) & 0xFF) as u8,
    ];
    (setup, payload)
}

/// Converts linear volume percentage (`0..=100`) to UAC 1.0 signed Q8.8 dB (`0x8000` = mute, `0` = 0 dB).
pub const fn uac1_volume_pct_to_db_q8(volume_pct: u8) -> i16 {
    if volume_pct == 0 {
        i16::MIN
    } else if volume_pct >= 100 {
        0
    } else {
        // Linear attenuation approximation from -48 dB (1%) up to 0 dB (100%).
        let atten_pct = 100i32 - (volume_pct as i32);
        -((atten_pct * 48 * 256) / 100) as i16
    }
}

/// Builds an 8-byte EP0 setup packet for UAC 1.0 Feature Unit `SET_CUR` volume on `channel`
/// (`0` = master, `1` = left, `2` = right).
pub const fn uac1_set_volume_setup(control_iface: u8, feature_unit_id: u8, channel: u8) -> [u8; 8] {
    [
        0x21, // Host-to-Device | Class | Interface
        UAC_SET_CUR,
        channel,
        UAC_FU_VOLUME_CONTROL,
        control_iface,
        feature_unit_id,
        0x02,
        0x00,
    ]
}

/// Computes exact bytes per 1ms USB Full-Speed Isochronous packet for S16_LE PCM.
pub const fn uac1_bytes_per_ms(sample_rate: u32, channels: u8) -> usize {
    let ch = if channels <= 1 { 1usize } else { 2usize };
    let frames_per_ms = (sample_rate / 1000) as usize;
    frames_per_ms * ch * 2
}

/// Synthesizes one S16_LE triangle-wave PCM period (zero floating point).
pub fn synthesize_pcm_period(
    freq_hz: u32,
    sample_rate: u32,
    channels: u8,
    volume_pct: u8,
    start_frame: u64,
    frames: usize,
    out: &mut [u8],
) -> usize {
    let ch = usize::from(channels.clamp(1, 2));
    let frame_bytes = ch * 2;
    let max_frames = (out.len() / frame_bytes).min(frames);
    let freq = u64::from(freq_hz.clamp(MIN_TONE_FREQ_HZ, MAX_TONE_FREQ_HZ));
    let rate = u64::from(sample_rate.max(8_000));
    let peak = (i32::from(volume_pct.min(100)) * 20_000) / 100;

    for i in 0..max_frames {
        let frame_idx = start_frame.wrapping_add(i as u64);
        let phase = ((frame_idx.wrapping_mul(freq).wrapping_mul(1024)) / rate) % 1024;
        let tri: i32 = if phase < 256 {
            phase as i32
        } else if phase < 768 {
            512 - phase as i32
        } else {
            phase as i32 - 1024
        };
        let sample = ((tri * peak) / 256).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let bytes = sample.to_le_bytes();
        let off = i * frame_bytes;
        for c in 0..ch {
            out[off + c * 2] = bytes[0];
            out[off + c * 2 + 1] = bytes[1];
        }
    }
    max_frames * frame_bytes
}

/// Scales little-endian S16_LE PCM bytes by `volume_pct` (`0..=100`).
pub fn scale_pcm_s16_volume(src: &[u8], volume_pct: u8, dst: &mut [u8]) {
    let vol = i32::from(volume_pct.min(100));
    let copy_len = src.len().min(dst.len()) & !1;
    let mut i = 0usize;
    while i < copy_len {
        let sample = i16::from_le_bytes([src[i], src[i + 1]]);
        let scaled = ((i32::from(sample) * vol) / 100)
            .clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let le = scaled.to_le_bytes();
        dst[i] = le[0];
        dst[i + 1] = le[1];
        i += 2;
    }
    for byte in &mut dst[copy_len..] {
        *byte = 0;
    }
}

/// Decoded 64-byte Audio IPC request (exact match to `virtio-snd-drv` and `hda-drv`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioRequest {
    Info,
    SetVolume { level: u8 },
    PlayTone { freq_hz: u32, duration_ms: u32 },
    AttachVmo { handle: u64, bytes: u64 },
    PlayPcm { offset: u64, byte_len: u64 },
    Exit,
}

impl AudioRequest {
    pub fn decode(payload: &[u8]) -> Result<Self, u64> {
        let words = runtime::decode(payload).map_err(|_| SND_STATUS_INVALID)?;
        match words[0] {
            SND_OP_INFO => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(SND_STATUS_INVALID);
                }
                Ok(Self::Info)
            }
            SND_OP_SET_VOLUME => {
                if words[2..].iter().any(|&w| w != 0) || words[1] > 100 {
                    return Err(SND_STATUS_INVALID);
                }
                Ok(Self::SetVolume {
                    level: words[1] as u8,
                })
            }
            SND_OP_PLAY_TONE => {
                if words[3..].iter().any(|&w| w != 0) {
                    return Err(SND_STATUS_INVALID);
                }
                let freq = u32::try_from(words[1]).map_err(|_| SND_STATUS_INVALID)?;
                let duration = u32::try_from(words[2]).map_err(|_| SND_STATUS_INVALID)?;
                if !(MIN_TONE_FREQ_HZ..=MAX_TONE_FREQ_HZ).contains(&freq)
                    || !(MIN_TONE_DURATION_MS..=MAX_TONE_DURATION_MS).contains(&duration)
                {
                    return Err(SND_STATUS_INVALID);
                }
                Ok(Self::PlayTone {
                    freq_hz: freq,
                    duration_ms: duration,
                })
            }
            SND_OP_ATTACH_VMO => {
                if words[3..].iter().any(|&w| w != 0)
                    || words[1] == 0
                    || words[2] == 0
                    || words[2] > MAX_PCM_VMO_BYTES as u64
                {
                    return Err(SND_STATUS_INVALID);
                }
                Ok(Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                })
            }
            SND_OP_PLAY_PCM => {
                if words[3..].iter().any(|&w| w != 0)
                    || words[2] == 0
                    || words[2] > MAX_PCM_VMO_BYTES as u64
                    || !words[2].is_multiple_of(4)
                {
                    return Err(SND_STATUS_INVALID);
                }
                Ok(Self::PlayPcm {
                    offset: words[1],
                    byte_len: words[2],
                })
            }
            SND_OP_EXIT => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(SND_STATUS_INVALID);
                }
                Ok(Self::Exit)
            }
            _ => Err(SND_STATUS_INVALID),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioReply {
    pub words: [u64; 8],
}

impl AudioReply {
    pub const fn ok() -> Self {
        Self {
            words: [SND_STATUS_OK, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            words: [status, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn info(info: UacAudioInfo) -> Self {
        Self {
            words: [
                SND_STATUS_OK,
                info.streams as u64,
                info.volume_pct as u64,
                info.tones_played,
                info.sample_rate as u64,
                info.channels as u64,
                info.frames_sent,
                info.output_stream_id as u64,
            ],
        }
    }

    pub const fn volume(level: u8) -> Self {
        Self {
            words: [SND_STATUS_OK, level as u64, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn tone(frames_sent: u64, tones_played: u64) -> Self {
        Self {
            words: [SND_STATUS_OK, frames_sent, tones_played, 0, 0, 0, 0, 0],
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn parses_uac1_stereo_48khz_descriptor_and_volume_rate_controls() {
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&[9, USB_DESC_CONFIGURATION, 0, 0, 2, 1, 0, 0x80, 50]);
        // AudioControl interface 0 + Feature Unit ID 2
        cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 0, 0, 0, 0x01, 0x01, 0x00, 0]);
        cfg.extend_from_slice(&[
            9,
            USB_DESC_CS_INTERFACE,
            UAC_AC_FEATURE_UNIT,
            2,
            1,
            1,
            0x03,
            0,
            0,
        ]);
        // AudioStreaming interface 1 alt 0 (zero-bandwidth)
        cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 1, 0, 0, 0x01, 0x02, 0x00, 0]);
        // AudioStreaming interface 1 alt 1 (16-bit stereo 44.1kHz + 48kHz, Isoch OUT EP 1)
        cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 1, 1, 1, 0x01, 0x02, 0x00, 0]);
        cfg.extend_from_slice(&[
            14,
            USB_DESC_CS_INTERFACE,
            UAC_AS_FORMAT_TYPE,
            UAC_FORMAT_TYPE_I,
            2,  // stereo
            2,  // 2 bytes/subframe
            16, // 16-bit
            2,  // 2 discrete rates
            0x44,
            0xAC,
            0x00, // 44100 Hz
            0x80,
            0xBB,
            0x00, // 48000 Hz
        ]);
        cfg.extend_from_slice(&[9, USB_DESC_ENDPOINT, 0x01, 0x09, 0xC0, 0x00, 1, 0, 0]); // EP 1 OUT Isoch, MPS=192
        let total = (cfg.len() as u16).to_le_bytes();
        cfg[2] = total[0];
        cfg[3] = total[1];

        let parsed = parse_uac1_config(&cfg).expect("UAC 1.0 parsed");
        assert_eq!(parsed.config_value, 1);
        assert_eq!(parsed.control_iface, 0);
        assert_eq!(parsed.feature_unit_id, Some(2));
        assert_eq!(parsed.stream_iface, 1);
        assert_eq!(parsed.stream_alt, 1);
        assert_eq!(parsed.iso_out_ep, 1);
        assert_eq!(parsed.iso_out_mps, 192);
        assert_eq!(parsed.channels, 2);
        assert_eq!(parsed.sample_rate, 48_000);
        assert_eq!(uac1_bytes_per_ms(48_000, 2), 192);

        let (rate_setup, rate_payload) = uac1_set_sample_rate_setup(1, 48_000);
        assert_eq!(rate_setup[0], 0x22);
        assert_eq!(rate_payload, [0x80, 0xBB, 0x00]);
        assert_eq!(uac1_volume_pct_to_db_q8(0), i16::MIN);
        assert_eq!(uac1_volume_pct_to_db_q8(100), 0);
        assert!(uac1_volume_pct_to_db_q8(50) < 0);

        let vol_setup = uac1_set_volume_setup(0, 2, 1);
        assert_eq!(vol_setup, [0x21, 0x01, 0x01, 0x02, 0x00, 0x02, 0x02, 0x00]);
    }
}
