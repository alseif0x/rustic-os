// SPDX-License-Identifier: Apache-2.0
//! Pure Intel High Definition Audio (HDA) register definitions, CORB/RIRB verb
//! encoding, BDL descriptor formatting, S16_LE tone synthesis, and Audio IPC ABI.

use alloc::vec::Vec;
use rustic_sdk::abi::runtime;

/// PCI class/subclass for Intel High Definition Audio (`04:03`).
pub const PCI_CLASS_HDA: u16 = 0x0403;
pub const MAX_PCI_SCAN_INDEX: u64 = 8;

/// HDA Controller Memory-Mapped Register Offsets (Intel HDA Spec Rev 1.0a §3.3).
pub const REG_GCAP: usize = 0x00;
pub const REG_VMIN: usize = 0x02;
pub const REG_VMAJ: usize = 0x03;
pub const REG_GCTL: usize = 0x08;
pub const REG_WAKEEN: usize = 0x0C;
pub const REG_STATESTS: usize = 0x0E;
pub const REG_INTCTL: usize = 0x20;
pub const REG_INTSTS: usize = 0x24;
pub const REG_CORBLBASE: usize = 0x40;
pub const REG_CORBUBASE: usize = 0x44;
pub const REG_CORBWP: usize = 0x48;
pub const REG_CORBRP: usize = 0x4A;
pub const REG_CORBCTL: usize = 0x4C;
pub const REG_CORBSTS: usize = 0x4D;
pub const REG_CORBSIZE: usize = 0x4E;
pub const REG_RIRBLBASE: usize = 0x50;
pub const REG_RIRBUBASE: usize = 0x54;
pub const REG_RIRBWP: usize = 0x58;
pub const REG_RINTCNT: usize = 0x5A;
pub const REG_RIRBCTL: usize = 0x5C;
pub const REG_RIRBSTS: usize = 0x5D;
pub const REG_RIRBSIZE: usize = 0x5E;
pub const REG_ICW: usize = 0x60;
pub const REG_IRR: usize = 0x64;
pub const REG_ICS: usize = 0x68;

/// Stream Descriptor register offsets relative to `osd_base(iss)`.
pub const SD_CTL: usize = 0x00;
pub const SD_STS: usize = 0x03;
pub const SD_LPIB: usize = 0x04;
pub const SD_CBL: usize = 0x08;
pub const SD_LVI: usize = 0x0C;
pub const SD_FMT: usize = 0x12;
pub const SD_BDPL: usize = 0x18;
pub const SD_BDPU: usize = 0x1C;

pub const GCTL_CRST: u32 = 1 << 0;
pub const CORBCTL_RUN: u8 = 1 << 1;
pub const RIRBCTL_DMAEN: u8 = 1 << 1;
pub const CORBRP_RST: u16 = 1 << 15;
pub const RIRBWP_RST: u16 = 1 << 15;
pub const ICS_ICB: u16 = 1 << 0;
pub const ICS_IRV: u16 = 1 << 1;

pub const SDCTL_SRST: u32 = 1 << 0;
pub const SDCTL_RUN: u32 = 1 << 1;
pub const SDCTL_IOCE: u32 = 1 << 2;
pub const SDSTS_BCIS: u8 = 1 << 2;
pub const SDSTS_CLEAR_ALL: u8 = 0x1C;

/// 48 kHz base (`bit 14 = 0`), 1x mult/div, 16-bit (`001 << 4`), stereo (`1` = 2 channels).
pub const HDA_FMT_48K_S16_STEREO: u16 = 0x0011;

/// HDA Verbs (12-bit verb + 8-bit payload).
pub const VERB_GET_PARAMETER: u32 = 0xF00;
pub const PARAM_VENDOR_ID: u32 = 0x00;
pub const PARAM_NODE_COUNT: u32 = 0x04;
pub const VERB_SET_POWER_STATE: u32 = 0x705;

/// DMA layout inside a single 4-page (16 KiB) contiguous `DmaBuffer`:
/// - `0x0000..0x0400`: CORB (256 × 4B)
/// - `0x0800..0x1000`: RIRB (256 × 8B)
/// - `0x1000..0x1080`: BDL (2 × 16B entries)
/// - `0x2000..0x4000`: PCM output buffer (2 × 4096B = 8192B = 2048 stereo S16_LE frames)
pub const HDA_DMA_PAGES: u64 = 4;
pub const CORB_OFFSET: usize = 0x0000;
pub const RIRB_OFFSET: usize = 0x0800;
pub const BDL_OFFSET: usize = 0x1000;
pub const PCM_BUF0_OFFSET: usize = 0x2000;
pub const PCM_BUF1_OFFSET: usize = 0x3000;
pub const PCM_BUF_BYTES: usize = 4096;
pub const PCM_TOTAL_BYTES: usize = PCM_BUF_BYTES * 2;
pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
pub const DEFAULT_CHANNELS: u8 = 2;
pub const DEFAULT_VOLUME_PCT: u8 = 80;
pub const MIN_TONE_FREQ_HZ: u32 = 60;
pub const MAX_TONE_FREQ_HZ: u32 = 8_000;
pub const MIN_TONE_DURATION_MS: u32 = 10;
pub const MAX_TONE_DURATION_MS: u32 = 2_000;

/// Standard Audio IPC wire opcodes (matching `virtio-snd-drv` and `rbus-broker/audio_client.rs`).
pub const SND_OP_SET_VOLUME: u64 = 1;
pub const SND_OP_INFO: u64 = 2;
pub const SND_OP_PLAY_TONE: u64 = 3;
pub const SND_OP_EXIT: u64 = 4;
pub const SND_OP_ATTACH_VMO: u64 = 5;
pub const SND_OP_PLAY_PCM: u64 = 6;
pub const SND_OP_CAPTURE_INFO: u64 = 7;
pub const SND_OP_CAPTURE_START: u64 = 8;
pub const SND_OP_CAPTURE_READ: u64 = 9;
pub const SND_OP_CAPTURE_STOP: u64 = 10;
pub const MAX_PCM_VMO_BYTES: usize = 65_536;
/// Bounded capture PCM ring buffer capacity (16 KiB = 4,096 stereo S16_LE frames).
pub const CAPTURE_RING_BYTES: usize = 16_384;

/// Bit layout of word 1 (`flags_and_stream`) in [`Reply::capture_info`]:
/// - bits `0..32`: `input_stream_id` (`u32`)
/// - bit `32`: `hw_capture_present`
/// - bit `33`: `capturing`
/// - bit `34`: `loopback`
pub const CAPTURE_FLAG_HW_PRESENT: u64 = 1 << 32;
pub const CAPTURE_FLAG_CAPTURING: u64 = 1 << 33;
pub const CAPTURE_FLAG_LOOPBACK: u64 = 1 << 34;

pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_IO: u64 = 2;

/// Parsed HDA Global Capabilities (`GCAP`) fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdaCaps {
    pub oss: u8,
    pub iss: u8,
    pub bss: u8,
    pub nsdo: u8,
    pub ok_64bit: bool,
}

impl HdaCaps {
    pub const fn decode(gcap: u16) -> Self {
        Self {
            oss: ((gcap >> 12) & 0x0F) as u8,
            iss: ((gcap >> 8) & 0x0F) as u8,
            bss: ((gcap >> 3) & 0x1F) as u8,
            nsdo: ((gcap >> 1) & 0x03) as u8,
            ok_64bit: (gcap & 1) != 0,
        }
    }

    /// MMIO offset of the first Output Stream Descriptor (`OSD0`).
    pub const fn first_output_stream_offset(self) -> usize {
        0x80 + (self.iss as usize) * 0x20
    }
}

/// Encodes an Intel HDA 32-bit command verb for `(codec_addr, node_id, verb_12bit, param_8bit)`.
pub const fn encode_verb(cad: u8, nid: u8, verb12: u32, param8: u32) -> u32 {
    ((cad as u32 & 0x0F) << 28)
        | ((nid as u32 & 0x7F) << 20)
        | ((verb12 & 0xFFF) << 8)
        | (param8 & 0xFF)
}

/// Encodes one 16-byte HDA Buffer Descriptor List (BDL) entry.
pub fn encode_bdl_entry(phys_addr: u64, length: u32, ioc: bool) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&phys_addr.to_le_bytes());
    out[8..12].copy_from_slice(&length.to_le_bytes());
    out[12..16].copy_from_slice(&u32::from(ioc).to_le_bytes());
    out
}

/// Synthesizes a 48 kHz stereo S16_LE square/triangle tone scaled by `volume_pct`.
pub fn synthesize_tone_s16_stereo(
    freq_hz: u32,
    sample_rate: u32,
    frames: usize,
    volume_pct: u8,
) -> Vec<u8> {
    let clamped_freq = freq_hz.clamp(MIN_TONE_FREQ_HZ, MAX_TONE_FREQ_HZ);
    let period = (sample_rate / clamped_freq).max(2) as usize;
    let half = period / 2;
    let amp = ((i32::from(volume_pct.min(100)) * 8000) / 100) as i16;
    let mut out = Vec::with_capacity(frames * 4);
    for idx in 0..frames {
        let sample = if (idx % period) < half { amp } else { -amp };
        let le = sample.to_le_bytes();
        out.extend_from_slice(&le);
        out.extend_from_slice(&le);
    }
    out
}

/// Scales little-endian S16_LE PCM bytes by `volume_pct` (`0..=100`) into `dst`,
/// zero-padding any trailing bytes up to `dst.len()`.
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

/// Live audio capture status matching `virtio-snd-drv` wire ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureInfo {
    pub input_stream_id: u32,
    pub hw_capture_present: bool,
    pub capturing: bool,
    pub loopback: bool,
    pub sample_rate: u32,
    pub channels: u8,
    pub frames_captured: u64,
    pub available_bytes: u32,
}

impl CaptureInfo {
    pub const fn pack_flags_and_stream(self) -> u64 {
        (self.input_stream_id as u64)
            | if self.hw_capture_present {
                CAPTURE_FLAG_HW_PRESENT
            } else {
                0
            }
            | if self.capturing {
                CAPTURE_FLAG_CAPTURING
            } else {
                0
            }
            | if self.loopback {
                CAPTURE_FLAG_LOOPBACK
            } else {
                0
            }
    }

    pub const fn from_reply_words(words: [u64; 8]) -> Self {
        Self {
            input_stream_id: (words[1] & 0xFFFF_FFFF) as u32,
            hw_capture_present: (words[1] & CAPTURE_FLAG_HW_PRESENT) != 0,
            capturing: (words[1] & CAPTURE_FLAG_CAPTURING) != 0,
            loopback: (words[1] & CAPTURE_FLAG_LOOPBACK) != 0,
            sample_rate: words[2] as u32,
            channels: words[3] as u8,
            frames_captured: words[4],
            available_bytes: words[5] as u32,
        }
    }
}

/// Bounded FIFO S16_LE PCM capture ring buffer (`CAPTURE_RING_BYTES` = 16 KiB).
pub struct CaptureRing {
    buf: alloc::boxed::Box<[u8]>,
    read_pos: usize,
    len: usize,
}

impl CaptureRing {
    pub fn new() -> Self {
        Self {
            buf: alloc::vec![0u8; CAPTURE_RING_BYTES].into_boxed_slice(),
            read_pos: 0,
            len: 0,
        }
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        let cap = self.buf.len();
        if data.is_empty() || cap == 0 {
            return;
        }
        let slice = if data.len() >= cap {
            self.read_pos = 0;
            self.len = 0;
            &data[data.len() - cap..]
        } else {
            let overflow = (self.len + data.len()).saturating_sub(cap);
            if overflow > 0 {
                self.read_pos = (self.read_pos + overflow) % cap;
                self.len -= overflow;
            }
            data
        };
        let write_pos = (self.read_pos + self.len) % cap;
        let first = (cap - write_pos).min(slice.len());
        self.buf[write_pos..write_pos + first].copy_from_slice(&slice[..first]);
        let rem = slice.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&slice[first..]);
        }
        self.len += slice.len();
    }

    pub fn read_bytes(&mut self, dst: &mut [u8]) -> usize {
        let cap = self.buf.len();
        let to_read = dst.len().min(self.len);
        if to_read == 0 || cap == 0 {
            return 0;
        }
        let first = (cap - self.read_pos).min(to_read);
        dst[..first].copy_from_slice(&self.buf[self.read_pos..self.read_pos + first]);
        let rem = to_read - first;
        if rem > 0 {
            dst[first..to_read].copy_from_slice(&self.buf[..rem]);
        }
        self.read_pos = (self.read_pos + to_read) % cap;
        self.len -= to_read;
        to_read
    }

    pub const fn available_bytes(&self) -> usize {
        self.len
    }

    pub fn clear(&mut self) {
        self.read_pos = 0;
        self.len = 0;
    }
}

impl Default for CaptureRing {
    fn default() -> Self {
        Self::new()
    }
}

/// Decoded 64-byte Audio IPC request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    SetVolume { level_pct: u64 },
    Info,
    PlayTone { freq_hz: u32, duration_ms: u32 },
    AttachVmo { handle: u64, bytes: u64 },
    PlayPcm { offset: u64, byte_len: u64 },
    CaptureInfo,
    CaptureStart { loopback: bool },
    CaptureRead { offset: u64, byte_len: u64 },
    CaptureStop,
    Exit,
}

impl Request {
    pub fn decode(payload: &[u8]) -> Result<Self, u64> {
        let words = runtime::decode(payload).map_err(|_| STATUS_INVALID)?;
        match words[0] {
            SND_OP_SET_VOLUME => Ok(Self::SetVolume {
                level_pct: words[1],
            }),
            SND_OP_INFO => Ok(Self::Info),
            SND_OP_PLAY_TONE => {
                let freq_hz = u32::try_from(words[1]).map_err(|_| STATUS_INVALID)?;
                let duration_ms = u32::try_from(words[2]).map_err(|_| STATUS_INVALID)?;
                Ok(Self::PlayTone {
                    freq_hz,
                    duration_ms,
                })
            }
            SND_OP_ATTACH_VMO => {
                if words[1] == 0 || words[2] == 0 || words[2] > MAX_PCM_VMO_BYTES as u64 {
                    return Err(STATUS_INVALID);
                }
                Ok(Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                })
            }
            SND_OP_PLAY_PCM => {
                if words[2] == 0
                    || words[2] > MAX_PCM_VMO_BYTES as u64
                    || !words[2].is_multiple_of(4)
                {
                    return Err(STATUS_INVALID);
                }
                Ok(Self::PlayPcm {
                    offset: words[1],
                    byte_len: words[2],
                })
            }
            SND_OP_CAPTURE_INFO => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(STATUS_INVALID);
                }
                Ok(Self::CaptureInfo)
            }
            SND_OP_CAPTURE_START => {
                if words[1] > 1 || words[2..].iter().any(|&w| w != 0) {
                    return Err(STATUS_INVALID);
                }
                Ok(Self::CaptureStart {
                    loopback: words[1] != 0,
                })
            }
            SND_OP_CAPTURE_READ => {
                if words[3..].iter().any(|&w| w != 0)
                    || words[2] == 0
                    || words[2] > MAX_PCM_VMO_BYTES as u64
                    || !words[2].is_multiple_of(4)
                {
                    return Err(STATUS_INVALID);
                }
                Ok(Self::CaptureRead {
                    offset: words[1],
                    byte_len: words[2],
                })
            }
            SND_OP_CAPTURE_STOP => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(STATUS_INVALID);
                }
                Ok(Self::CaptureStop)
            }
            SND_OP_EXIT => Ok(Self::Exit),
            _ => Err(STATUS_INVALID),
        }
    }
}

/// Encoded 64-byte Audio IPC reply (identical wire format to `virtio-snd-drv`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub words: [u64; 8],
}

impl Reply {
    pub const fn ok() -> Self {
        Self {
            words: [STATUS_OK, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            words: [status, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn info(
        streams: u32,
        codec_count: u32,
        volume_pct: u8,
        sample_rate: u32,
        channels: u8,
        tones_played: u64,
        codec_vendor_id: u32,
    ) -> Self {
        Self {
            words: [
                STATUS_OK,
                streams as u64,
                codec_count as u64,
                volume_pct as u64,
                sample_rate as u64,
                channels as u64,
                tones_played,
                codec_vendor_id as u64,
            ],
        }
    }

    pub const fn volume(level_pct: u8) -> Self {
        Self {
            words: [STATUS_OK, level_pct as u64, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn tone_played(frames: u64, tones_played: u64) -> Self {
        Self {
            words: [STATUS_OK, frames, tones_played, 0, 0, 0, 0, 0],
        }
    }

    pub const fn capture_info(info: CaptureInfo) -> Self {
        Self {
            words: [
                STATUS_OK,
                info.pack_flags_and_stream(),
                info.sample_rate as u64,
                info.channels as u64,
                info.frames_captured,
                info.available_bytes as u64,
                0,
                0,
            ],
        }
    }

    pub const fn capture_read(bytes_written: u64, frames_captured: u64) -> Self {
        Self {
            words: [STATUS_OK, bytes_written, frames_captured, 0, 0, 0, 0, 0],
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_hda_gcap_verbs_bdl_and_audio_ipc() {
        let caps = HdaCaps::decode(0x4401); // 4 OSS, 4 ISS, 64-bit OK
        assert_eq!(caps.oss, 4);
        assert_eq!(caps.iss, 4);
        assert!(caps.ok_64bit);
        assert_eq!(caps.first_output_stream_offset(), 0x100);

        let verb = encode_verb(0, 0, VERB_GET_PARAMETER, PARAM_VENDOR_ID);
        assert_eq!(verb, 0x000F_0000);

        let bdl = encode_bdl_entry(0x0012_3000, 4096, true);
        assert_eq!(
            u64::from_le_bytes(bdl[0..8].try_into().unwrap()),
            0x0012_3000
        );
        assert_eq!(u32::from_le_bytes(bdl[8..12].try_into().unwrap()), 4096);
        assert_eq!(u32::from_le_bytes(bdl[12..16].try_into().unwrap()), 1);

        let pcm = synthesize_tone_s16_stereo(440, 48_000, 256, 80);
        assert_eq!(pcm.len(), 256 * 4);
        assert!(pcm.iter().any(|&b| b != 0));

        assert_eq!(
            Request::decode(&runtime::encode([SND_OP_CAPTURE_INFO, 0, 0, 0, 0, 0, 0, 0])),
            Ok(Request::CaptureInfo)
        );
        assert_eq!(
            Request::decode(&runtime::encode([
                SND_OP_CAPTURE_START,
                1,
                0,
                0,
                0,
                0,
                0,
                0
            ])),
            Ok(Request::CaptureStart { loopback: true })
        );
        assert_eq!(
            Request::decode(&runtime::encode([
                SND_OP_CAPTURE_READ,
                0,
                4096,
                0,
                0,
                0,
                0,
                0
            ])),
            Ok(Request::CaptureRead {
                offset: 0,
                byte_len: 4096,
            })
        );
        assert_eq!(
            Request::decode(&runtime::encode([SND_OP_CAPTURE_READ, 0, 3, 0, 0, 0, 0, 0])),
            Err(STATUS_INVALID)
        );
        assert_eq!(
            Request::decode(&runtime::encode([SND_OP_CAPTURE_STOP, 0, 0, 0, 0, 0, 0, 0])),
            Ok(Request::CaptureStop)
        );

        let mut ring = CaptureRing::new();
        ring.push_bytes(&pcm);
        assert_eq!(ring.available_bytes(), 1024);
        let mut out = [0u8; 1024];
        assert_eq!(ring.read_bytes(&mut out), 1024);
        assert_eq!(out.as_slice(), pcm.as_slice());

        let cinfo = CaptureInfo {
            input_stream_id: 0,
            hw_capture_present: caps.iss > 0,
            capturing: true,
            loopback: true,
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            frames_captured: 256,
            available_bytes: 0,
        };
        assert_eq!(
            CaptureInfo::from_reply_words(Reply::capture_info(cinfo).words),
            cinfo
        );
    }
}
