// SPDX-License-Identifier: Apache-2.0
//! Pure VirtIO 1.2 §5.14 `virtio-snd` (`0x1af4:0x1059`) PCM control/TX wire codecs,
//! fixed-point S16_LE tone synthesizer, split-virtqueue math, and 64-byte IPC codec.

use alloc::vec::Vec;
use rustic_sdk::abi::runtime;

pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
pub const VIRTIO_SND_DEVICE_ID: u16 = 0x1059;
pub const MAX_PCI_SCAN_INDEX: u64 = 8;

/// VirtIO 1.0 status register bits.
pub const STATUS_RESET: u8 = 0;
pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 128;

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
pub const VIRTIO_F_IOMMU_PLATFORM: u64 = 1 << 33;

/// VirtIO 1.0 PCI Common Configuration register offsets.
pub const COMMON_DEVICE_FEATURE_SELECT: usize = 0x00;
pub const COMMON_DEVICE_FEATURE: usize = 0x04;
pub const COMMON_DRIVER_FEATURE_SELECT: usize = 0x08;
pub const COMMON_DRIVER_FEATURE: usize = 0x0c;
pub const COMMON_NUM_QUEUES: usize = 0x12;
pub const COMMON_DEVICE_STATUS: usize = 0x14;
pub const COMMON_QUEUE_SELECT: usize = 0x16;
pub const COMMON_QUEUE_SIZE: usize = 0x18;
pub const COMMON_QUEUE_ENABLE: usize = 0x1c;
pub const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1e;
pub const COMMON_QUEUE_DESC_LO: usize = 0x20;
pub const COMMON_QUEUE_DESC_HI: usize = 0x24;
pub const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
pub const COMMON_QUEUE_DRIVER_HI: usize = 0x2c;
pub const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
pub const COMMON_QUEUE_DEVICE_HI: usize = 0x34;
pub const COMMON_CFG_MIN_LEN: u32 = 0x38;

/// VirtIO 1.2 §5.14.4 Device Configuration register offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const DEVICE_CFG_JACKS: usize = 0x00;
pub const DEVICE_CFG_STREAMS: usize = 0x04;
pub const DEVICE_CFG_CHMAPS: usize = 0x08;
pub const DEVICE_CFG_MIN_LEN: u32 = 0x0c;

/// Split-virtqueue descriptor & available ring flags.
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// VirtIO Sound virtqueue indices (VirtIO 1.2 §5.14.2).
pub const QUEUE_CONTROL: u16 = 0;
pub const QUEUE_EVENT: u16 = 1;
pub const QUEUE_TX: u16 = 2;
pub const QUEUE_RX: u16 = 3;

/// 2-page (8 KiB) DMA layout for `controlq` and `txq`:
/// - Page 0 (`0x0000`): split virtqueue (size <= 16)
/// - Page 1 (`0x1000..0x2000`): staging buffers
pub const PAGE_BYTES: usize = 4096;
pub const QUEUE_DMA_PAGES: u64 = 2;
pub const QUEUE_SIZE: u16 = 16;

pub const CTRL_REQ_OFFSET: usize = PAGE_BYTES;
pub const CTRL_REQ_MAX: usize = 1024;
pub const CTRL_RESP_OFFSET: usize = PAGE_BYTES + 1024;
pub const CTRL_RESP_MAX: usize = 2048;

pub const TX_HDR_OFFSET: usize = PAGE_BYTES;
pub const TX_HDR_BYTES: usize = 4;
pub const TX_DATA_OFFSET: usize = PAGE_BYTES + 64;
pub const TX_DATA_MAX: usize = 2048;
pub const TX_STATUS_OFFSET: usize = PAGE_BYTES + 3072;
pub const TX_STATUS_BYTES: usize = 8;

pub const RX_HDR_OFFSET: usize = PAGE_BYTES;
pub const RX_HDR_BYTES: usize = 4;
pub const RX_DATA_OFFSET: usize = PAGE_BYTES + 64;
pub const RX_DATA_MAX: usize = 2048;
pub const RX_STATUS_OFFSET: usize = PAGE_BYTES + 3072;
pub const RX_STATUS_BYTES: usize = 8;

/// VirtIO 1.2 §5.14.6.6 PCM request codes and status codes.
pub const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
pub const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
pub const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
pub const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
pub const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
pub const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;

pub const VIRTIO_SND_S_OK: u32 = 0x8000;
pub const VIRTIO_SND_S_BAD_MSG: u32 = 0x8001;
pub const VIRTIO_SND_S_NOT_SUPP: u32 = 0x8002;
pub const VIRTIO_SND_S_IO_ERR: u32 = 0x8003;

/// VirtIO 1.2 §5.14.6.6 directions, formats, and sample rates.
pub const VIRTIO_SND_D_OUTPUT: u8 = 0;
pub const VIRTIO_SND_D_INPUT: u8 = 1;

pub const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
pub const VIRTIO_SND_PCM_RATE_44100: u8 = 6;
pub const VIRTIO_SND_PCM_RATE_48000: u8 = 7;

pub const PCM_INFO_ENTRY_BYTES: usize = 32;
pub const MAX_QUERY_STREAMS: u32 = 16;
pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
pub const DEFAULT_CHANNELS: u8 = 2;
pub const PERIOD_FRAMES: usize = 256;
pub const DEFAULT_VOLUME_PCT: u8 = 80;
pub const MIN_TONE_FREQ_HZ: u32 = 60;
pub const MAX_TONE_FREQ_HZ: u32 = 8_000;
pub const MIN_TONE_DURATION_MS: u32 = 10;
pub const MAX_TONE_DURATION_MS: u32 = 2_000;

/// Audio driver IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
/// `SND_OP_INFO = 2` matches supervisor's `DRIVER_OP_INFO` probe convention.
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

/// Maximum shared PCM transfer VMO size (64 KiB = 16 pages = 16_384 stereo S16 frames).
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
pub const STATUS_TIMEOUT: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
    Bounds,
    Overflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioInfo {
    pub streams: u32,
    pub output_stream_id: u32,
    pub volume_pct: u8,
    pub sample_rate: u32,
    pub channels: u8,
    pub tones_played: u64,
    pub frames_sent: u64,
}

/// Live audio capture stream status returned by `SND_OP_CAPTURE_{INFO,START,STOP}`.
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
    /// Packs `input_stream_id` (bits `0..32`) and status flags (bits `32..=34`).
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

    /// Decodes a [`Reply::capture_info`] 8-word payload back into [`CaptureInfo`].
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
///
/// Overwrites the oldest unread bytes when full so producers never block or allocate
/// unbounded memory.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmStreamInfo {
    pub stream_id: u32,
    pub features: u32,
    pub formats: u64,
    pub rates: u64,
    pub direction: u8,
    pub channels_min: u8,
    pub channels_max: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLayout {
    pub desc_offset: usize,
    pub avail_offset: usize,
    pub used_offset: usize,
    pub size: u16,
}

impl QueueLayout {
    pub const fn for_size(size: u16) -> Option<Self> {
        if size == 0 || size > QUEUE_SIZE || !size.is_power_of_two() {
            return None;
        }
        Some(Self {
            desc_offset: 0,
            avail_offset: 256,
            used_offset: 1024,
            size,
        })
    }

    pub const fn desc_offset(self, index: u16) -> Option<usize> {
        if index >= self.size {
            return None;
        }
        Some(self.desc_offset + (index as usize) * 16)
    }

    pub const fn avail_flags_offset(self) -> usize {
        self.avail_offset
    }

    pub const fn avail_idx_offset(self) -> usize {
        self.avail_offset + 2
    }

    pub const fn avail_ring_offset(self, ring_idx: u16) -> usize {
        self.avail_offset + 4 + ((ring_idx % self.size) as usize) * 2
    }

    pub const fn used_idx_offset(self) -> usize {
        self.used_offset + 2
    }
}

pub const fn select_queue_size(max_queue: u16) -> Option<u16> {
    if max_queue >= 16 {
        Some(16)
    } else if max_queue >= 8 {
        Some(8)
    } else if max_queue >= 4 {
        Some(4)
    } else {
        None
    }
}

pub const fn negotiate_features(_dev_lo: u32, dev_hi: u32) -> Result<(u32, u32), ProtocolError> {
    let v1_hi = (VIRTIO_F_VERSION_1 >> 32) as u32;
    if dev_hi & v1_hi == 0 {
        return Err(ProtocolError::Invalid);
    }
    let iommu_hi = (VIRTIO_F_IOMMU_PLATFORM >> 32) as u32;
    Ok((0, v1_hi | (dev_hi & iommu_hi)))
}

pub fn notify_doorbell_offset(
    cap_offset: u32,
    cap_length: u32,
    multiplier: u32,
    queue_notify_off: u16,
    bar_len: usize,
) -> Result<usize, ProtocolError> {
    let rel = u64::from(queue_notify_off)
        .checked_mul(u64::from(multiplier))
        .ok_or(ProtocolError::Overflow)?;
    let rel_end = rel.checked_add(2).ok_or(ProtocolError::Overflow)?;
    if rel_end > u64::from(cap_length) {
        return Err(ProtocolError::Bounds);
    }
    let bar_offset = u64::from(cap_offset)
        .checked_add(rel)
        .ok_or(ProtocolError::Overflow)?;
    let bar_end = bar_offset.checked_add(2).ok_or(ProtocolError::Overflow)?;
    let off = usize::try_from(bar_offset).map_err(|_| ProtocolError::Overflow)?;
    let end = usize::try_from(bar_end).map_err(|_| ProtocolError::Overflow)?;
    if end > bar_len || !off.is_multiple_of(2) {
        return Err(ProtocolError::Bounds);
    }
    Ok(off)
}

pub fn encode_pcm_info(start_id: u32, count: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_INFO.to_le_bytes());
    out[4..8].copy_from_slice(&start_id.to_le_bytes());
    out[8..12].copy_from_slice(&count.to_le_bytes());
    out[12..16].copy_from_slice(&(PCM_INFO_ENTRY_BYTES as u32).to_le_bytes());
    out
}

pub fn encode_pcm_set_params(
    stream_id: u32,
    buffer_bytes: u32,
    period_bytes: u32,
    channels: u8,
    format: u8,
    rate: u8,
) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_SET_PARAMS.to_le_bytes());
    out[4..8].copy_from_slice(&stream_id.to_le_bytes());
    out[8..12].copy_from_slice(&buffer_bytes.to_le_bytes());
    out[12..16].copy_from_slice(&period_bytes.to_le_bytes());
    out[16..20].copy_from_slice(&0u32.to_le_bytes()); // features
    out[20] = channels;
    out[21] = format;
    out[22] = rate;
    out[23] = 0;
    out
}

pub fn encode_pcm_cmd(code: u32, stream_id: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&code.to_le_bytes());
    out[4..8].copy_from_slice(&stream_id.to_le_bytes());
    out
}

pub fn decode_status_code(resp: &[u8]) -> Result<u32, ProtocolError> {
    if resp.len() < 4 {
        return Err(ProtocolError::Size);
    }
    Ok(u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]))
}

pub fn decode_pcm_info_list(
    resp: &[u8],
    start_id: u32,
    count: u32,
) -> Result<Vec<PcmStreamInfo>, ProtocolError> {
    let status = decode_status_code(resp)?;
    if status != VIRTIO_SND_S_OK {
        return Err(ProtocolError::Invalid);
    }
    let count_usize = count as usize;
    let needed = 4usize
        .checked_add(count_usize.saturating_mul(PCM_INFO_ENTRY_BYTES))
        .ok_or(ProtocolError::Overflow)?;
    if resp.len() < needed {
        return Err(ProtocolError::Size);
    }
    let mut list = Vec::with_capacity(count_usize);
    for idx in 0..count_usize {
        let base = 4 + idx * PCM_INFO_ENTRY_BYTES;
        let features = u32::from_le_bytes([
            resp[base + 4],
            resp[base + 5],
            resp[base + 6],
            resp[base + 7],
        ]);
        let formats = u64::from_le_bytes([
            resp[base + 8],
            resp[base + 9],
            resp[base + 10],
            resp[base + 11],
            resp[base + 12],
            resp[base + 13],
            resp[base + 14],
            resp[base + 15],
        ]);
        let rates = u64::from_le_bytes([
            resp[base + 16],
            resp[base + 17],
            resp[base + 18],
            resp[base + 19],
            resp[base + 20],
            resp[base + 21],
            resp[base + 22],
            resp[base + 23],
        ]);
        list.push(PcmStreamInfo {
            stream_id: start_id + idx as u32,
            features,
            formats,
            rates,
            direction: resp[base + 24],
            channels_min: resp[base + 25],
            channels_max: resp[base + 26],
        });
    }
    Ok(list)
}

/// Selects the best output PCM stream and `(channels, rate_code, sample_rate_hz)`.
pub fn select_output_stream(streams: &[PcmStreamInfo]) -> Option<(u32, u8, u8, u32)> {
    select_stream_by_direction(streams, VIRTIO_SND_D_OUTPUT)
}

/// Selects the best input PCM stream and `(channels, rate_code, sample_rate_hz)`.
pub fn select_input_stream(streams: &[PcmStreamInfo]) -> Option<(u32, u8, u8, u32)> {
    select_stream_by_direction(streams, VIRTIO_SND_D_INPUT)
}

fn select_stream_by_direction(
    streams: &[PcmStreamInfo],
    direction: u8,
) -> Option<(u32, u8, u8, u32)> {
    let stream = streams.iter().find(|s| s.direction == direction)?;
    let channels =
        if stream.channels_min <= DEFAULT_CHANNELS && DEFAULT_CHANNELS <= stream.channels_max {
            DEFAULT_CHANNELS
        } else {
            stream.channels_min.clamp(1, 2)
        };
    let (rate_code, sample_rate) = if stream.rates & (1u64 << VIRTIO_SND_PCM_RATE_48000) != 0 {
        (VIRTIO_SND_PCM_RATE_48000, 48_000)
    } else if stream.rates & (1u64 << VIRTIO_SND_PCM_RATE_44100) != 0 {
        (VIRTIO_SND_PCM_RATE_44100, 44_100)
    } else {
        (VIRTIO_SND_PCM_RATE_48000, 48_000)
    };
    Some((stream.stream_id, channels, rate_code, sample_rate))
}

/// Pure fixed-point triangle-wave PCM S16_LE synthesizer (zero floating point).
///
/// Writes `frames * channels * 2` bytes into `out`, returning the number of bytes written.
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
        // Phase in [0..1024)
        let phase = ((frame_idx.wrapping_mul(freq).wrapping_mul(1024)) / rate) % 1024;
        // Triangle wave in [-256..=256]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Info,
    SetVolume { level: u8 },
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
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(payload).map_err(|_| ProtocolError::Size)?;
        match words[0] {
            SND_OP_INFO => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(ProtocolError::Invalid);
                }
                Ok(Self::Info)
            }
            SND_OP_SET_VOLUME => {
                if words[2..].iter().any(|&w| w != 0) || words[1] > 100 {
                    return Err(ProtocolError::Invalid);
                }
                Ok(Self::SetVolume {
                    level: words[1] as u8,
                })
            }
            SND_OP_PLAY_TONE => {
                if words[3..].iter().any(|&w| w != 0) {
                    return Err(ProtocolError::Invalid);
                }
                let freq = u32::try_from(words[1]).map_err(|_| ProtocolError::Invalid)?;
                let duration = u32::try_from(words[2]).map_err(|_| ProtocolError::Invalid)?;
                if !(MIN_TONE_FREQ_HZ..=MAX_TONE_FREQ_HZ).contains(&freq)
                    || !(MIN_TONE_DURATION_MS..=MAX_TONE_DURATION_MS).contains(&duration)
                {
                    return Err(ProtocolError::Invalid);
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
                    return Err(ProtocolError::Invalid);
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
                    return Err(ProtocolError::Invalid);
                }
                Ok(Self::PlayPcm {
                    offset: words[1],
                    byte_len: words[2],
                })
            }
            SND_OP_CAPTURE_INFO => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(ProtocolError::Invalid);
                }
                Ok(Self::CaptureInfo)
            }
            SND_OP_CAPTURE_START => {
                if words[1] > 1 || words[2..].iter().any(|&w| w != 0) {
                    return Err(ProtocolError::Invalid);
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
                    return Err(ProtocolError::Invalid);
                }
                Ok(Self::CaptureRead {
                    offset: words[1],
                    byte_len: words[2],
                })
            }
            SND_OP_CAPTURE_STOP => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(ProtocolError::Invalid);
                }
                Ok(Self::CaptureStop)
            }
            SND_OP_EXIT => {
                if words[1..].iter().any(|&w| w != 0) {
                    return Err(ProtocolError::Invalid);
                }
                Ok(Self::Exit)
            }
            _ => Err(ProtocolError::Invalid),
        }
    }

    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::Info => [SND_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::SetVolume { level } => [SND_OP_SET_VOLUME, u64::from(level), 0, 0, 0, 0, 0, 0],
            Self::PlayTone {
                freq_hz,
                duration_ms,
            } => [
                SND_OP_PLAY_TONE,
                u64::from(freq_hz),
                u64::from(duration_ms),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::AttachVmo { handle, bytes } => [SND_OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::PlayPcm { offset, byte_len } => {
                [SND_OP_PLAY_PCM, offset, byte_len, 0, 0, 0, 0, 0]
            }
            Self::CaptureInfo => [SND_OP_CAPTURE_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::CaptureStart { loopback } => {
                [SND_OP_CAPTURE_START, u64::from(loopback), 0, 0, 0, 0, 0, 0]
            }
            Self::CaptureRead { offset, byte_len } => {
                [SND_OP_CAPTURE_READ, offset, byte_len, 0, 0, 0, 0, 0]
            }
            Self::CaptureStop => [SND_OP_CAPTURE_STOP, 0, 0, 0, 0, 0, 0, 0],
            Self::Exit => [SND_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }
}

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

    pub const fn info(info: AudioInfo) -> Self {
        Self {
            words: [
                STATUS_OK,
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
            words: [STATUS_OK, level as u64, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn tone(frames_sent: u64, tones_played: u64) -> Self {
        Self {
            words: [STATUS_OK, frames_sent, tones_played, 0, 0, 0, 0, 0],
        }
    }

    /// Encodes `[STATUS_OK, flags_and_stream, sample_rate, channels, frames_captured, available_bytes, 0, 0]`.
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

    /// Encodes `[STATUS_OK, bytes_written, frames_captured_total, 0, 0, 0, 0, 0]`.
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
    use alloc::vec;

    #[test]
    fn encodes_pcm_commands_and_decodes_stream_info() {
        let info_cmd = encode_pcm_info(0, 2);
        assert_eq!(
            u32::from_le_bytes(info_cmd[0..4].try_into().unwrap()),
            0x0100
        );
        assert_eq!(u32::from_le_bytes(info_cmd[8..12].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(info_cmd[12..16].try_into().unwrap()), 32);

        let params = encode_pcm_set_params(
            0,
            4096,
            1024,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        );
        assert_eq!(u32::from_le_bytes(params[0..4].try_into().unwrap()), 0x0101);
        assert_eq!(u32::from_le_bytes(params[8..12].try_into().unwrap()), 4096);
        assert_eq!(u32::from_le_bytes(params[12..16].try_into().unwrap()), 1024);
        assert_eq!(params[20], 2);
        assert_eq!(params[21], VIRTIO_SND_PCM_FMT_S16);
        assert_eq!(params[22], VIRTIO_SND_PCM_RATE_48000);

        let mut resp = vec![0u8; 4 + 2 * PCM_INFO_ENTRY_BYTES];
        resp[0..4].copy_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
        // Stream 0: input
        resp[4 + 24] = VIRTIO_SND_D_INPUT;
        // Stream 1: output stereo 48kHz S16
        let s1 = 4 + PCM_INFO_ENTRY_BYTES;
        resp[s1 + 8..s1 + 16].copy_from_slice(&(1u64 << VIRTIO_SND_PCM_FMT_S16).to_le_bytes());
        resp[s1 + 16..s1 + 24].copy_from_slice(&(1u64 << VIRTIO_SND_PCM_RATE_48000).to_le_bytes());
        resp[s1 + 24] = VIRTIO_SND_D_OUTPUT;
        resp[s1 + 25] = 1;
        resp[s1 + 26] = 2;

        let streams = decode_pcm_info_list(&resp, 0, 2).unwrap();
        assert_eq!(streams.len(), 2);
        assert_eq!(
            select_output_stream(&streams),
            Some((1, 2, VIRTIO_SND_PCM_RATE_48000, 48_000))
        );
        assert_eq!(
            select_input_stream(&streams),
            Some((0, 1, VIRTIO_SND_PCM_RATE_48000, 48_000))
        );
    }

    #[test]
    fn capture_ring_fifo_wrap_overflow_and_capture_ipc_roundtrip() {
        let mut ring = CaptureRing::new();
        assert_eq!(ring.available_bytes(), 0);

        ring.push_bytes(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(ring.available_bytes(), 8);
        let mut out = [0u8; 4];
        assert_eq!(ring.read_bytes(&mut out), 4);
        assert_eq!(out, [1, 2, 3, 4]);
        assert_eq!(ring.available_bytes(), 4);

        // Fill past capacity and verify oldest bytes are dropped cleanly.
        let chunk = vec![0xAAu8; CAPTURE_RING_BYTES - 4];
        ring.push_bytes(&chunk);
        assert_eq!(ring.available_bytes(), CAPTURE_RING_BYTES);
        ring.push_bytes(&[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(ring.available_bytes(), CAPTURE_RING_BYTES);
        assert_eq!(ring.read_bytes(&mut out), 4);
        assert_eq!(out, [0xAA, 0xAA, 0xAA, 0xAA]);

        // Oversized push retains exact newest CAPTURE_RING_BYTES tail.
        let mut huge = vec![0x01u8; CAPTURE_RING_BYTES + 12];
        huge[CAPTURE_RING_BYTES + 8..].copy_from_slice(&[9, 8, 7, 6]);
        ring.push_bytes(&huge);
        assert_eq!(ring.available_bytes(), CAPTURE_RING_BYTES);
        let mut drained = vec![0u8; CAPTURE_RING_BYTES];
        assert_eq!(ring.read_bytes(&mut drained), CAPTURE_RING_BYTES);
        assert_eq!(&drained[CAPTURE_RING_BYTES - 4..], &[9, 8, 7, 6]);
        assert_eq!(ring.available_bytes(), 0);

        ring.push_bytes(&[1, 2, 3, 4]);
        ring.clear();
        assert_eq!(ring.available_bytes(), 0);

        let info = CaptureInfo {
            input_stream_id: 3,
            hw_capture_present: true,
            capturing: true,
            loopback: false,
            sample_rate: 48_000,
            channels: 2,
            frames_captured: 1024,
            available_bytes: 512,
        };
        let reply = Reply::capture_info(info);
        assert_eq!(CaptureInfo::from_reply_words(reply.words), info);

        assert_eq!(
            Request::decode(&Request::CaptureInfo.encode()),
            Ok(Request::CaptureInfo)
        );
        assert_eq!(
            Request::decode(&Request::CaptureStart { loopback: true }.encode()),
            Ok(Request::CaptureStart { loopback: true })
        );
        assert_eq!(
            Request::decode(&Request::CaptureStart { loopback: false }.encode()),
            Ok(Request::CaptureStart { loopback: false })
        );
        assert_eq!(
            Request::decode(&runtime::encode([
                SND_OP_CAPTURE_START,
                2,
                0,
                0,
                0,
                0,
                0,
                0
            ])),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(
            Request::decode(
                &Request::CaptureRead {
                    offset: 16,
                    byte_len: 4096,
                }
                .encode()
            ),
            Ok(Request::CaptureRead {
                offset: 16,
                byte_len: 4096,
            })
        );
        assert_eq!(
            Request::decode(
                &Request::CaptureRead {
                    offset: 0,
                    byte_len: 0,
                }
                .encode()
            ),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(
            Request::decode(
                &Request::CaptureRead {
                    offset: 0,
                    byte_len: 6,
                }
                .encode()
            ),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(
            Request::decode(
                &Request::CaptureRead {
                    offset: 0,
                    byte_len: (MAX_PCM_VMO_BYTES + 4) as u64,
                }
                .encode()
            ),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(
            Request::decode(&Request::CaptureStop.encode()),
            Ok(Request::CaptureStop)
        );
    }

    #[test]
    fn synthesizes_nonzero_pcm_scaled_by_volume_and_validates_ipc_requests() {
        let mut loud = [0u8; PERIOD_FRAMES * 4];
        let mut silent = [0xffu8; PERIOD_FRAMES * 4];
        assert_eq!(
            synthesize_pcm_period(440, 48_000, 2, 80, 0, PERIOD_FRAMES, &mut loud),
            PERIOD_FRAMES * 4
        );
        assert_eq!(
            synthesize_pcm_period(440, 48_000, 2, 0, 0, PERIOD_FRAMES, &mut silent),
            PERIOD_FRAMES * 4
        );
        assert!(loud.iter().any(|&b| b != 0));
        assert!(silent.iter().all(|&b| b == 0));

        assert_eq!(Request::decode(&Request::Info.encode()), Ok(Request::Info));
        assert_eq!(
            Request::decode(&Request::SetVolume { level: 75 }.encode()),
            Ok(Request::SetVolume { level: 75 })
        );
        assert_eq!(
            Request::decode(&Request::SetVolume { level: 101 }.encode()),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(
            Request::decode(
                &Request::PlayTone {
                    freq_hz: 440,
                    duration_ms: 50,
                }
                .encode()
            ),
            Ok(Request::PlayTone {
                freq_hz: 440,
                duration_ms: 50,
            })
        );
        assert_eq!(
            Request::decode(
                &Request::PlayTone {
                    freq_hz: 10,
                    duration_ms: 50,
                }
                .encode()
            ),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(
            Request::decode(
                &Request::AttachVmo {
                    handle: 7,
                    bytes: 65_536,
                }
                .encode()
            ),
            Ok(Request::AttachVmo {
                handle: 7,
                bytes: 65_536,
            })
        );
        assert_eq!(
            Request::decode(
                &Request::PlayPcm {
                    offset: 0,
                    byte_len: 1024,
                }
                .encode()
            ),
            Ok(Request::PlayPcm {
                offset: 0,
                byte_len: 1024,
            })
        );
        assert_eq!(
            Request::decode(
                &Request::PlayPcm {
                    offset: 0,
                    byte_len: 3,
                }
                .encode()
            ),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(negotiate_features(0, 0), Err(ProtocolError::Invalid));
        assert_eq!(negotiate_features(0, 1), Ok((0, 1)));
        assert_eq!(negotiate_features(0, 3), Ok((0, 3)));
        assert_eq!(negotiate_features(0, 0xFF), Ok((0, 3)));
        let src = [0x00, 0x40, 0x00, 0xC0]; // +16384, -16384
        let mut scaled = [0u8; 8];
        scale_pcm_s16_volume(&src, 50, &mut scaled);
        assert_eq!(i16::from_le_bytes([scaled[0], scaled[1]]), 8192);
        assert_eq!(i16::from_le_bytes([scaled[2], scaled[3]]), -8192);
        assert_eq!(&scaled[4..8], &[0, 0, 0, 0]);
    }
}
