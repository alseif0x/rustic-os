// SPDX-License-Identifier: Apache-2.0
//! Pure VirtIO 1.2 §5.7 `virtio-gpu` (`0x1af4:0x1050`) 2D command/response
//! encoders, split-virtqueue layout math, and 64-byte GPU IPC wire codec.

use alloc::vec::Vec;
use rustic_sdk::abi::runtime;

pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
pub const VIRTIO_GPU_DEVICE_ID: u16 = 0x1050;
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

/// Split-virtqueue descriptor & available ring flags.
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// VirtIO GPU `controlq` index.
pub const QUEUE_CONTROL: u16 = 0;

/// 2-page (8 KiB) controlq DMA layout:
/// - Page 0 (`0x0000`): split virtqueue (size 16)
/// - Page 1 (`0x1000..0x1800`): 2 KiB command request staging buffer
/// - Page 1 (`0x1800..0x2000`): 2 KiB command response staging buffer
pub const PAGE_BYTES: usize = 4096;
pub const CTRL_DMA_PAGES: u64 = 2;
pub const QUEUE_SIZE: u16 = 16;
pub const CMD_REQ_OFFSET: usize = PAGE_BYTES;
pub const CMD_REQ_MAX: usize = 2048;
pub const CMD_RESP_OFFSET: usize = PAGE_BYTES + 2048;
pub const CMD_RESP_MAX: usize = 2048;

/// Maximum 2D scanout dimensions backed by contiguous 64-page DMA chunks (`<= 48` chunks = 12 MiB, FullHD+ ready).
pub const MIN_SCANOUT_WIDTH: u32 = 640;
pub const MIN_SCANOUT_HEIGHT: u32 = 480;
pub const MAX_SCANOUT_WIDTH: u32 = 1920;
pub const MAX_SCANOUT_HEIGHT: u32 = 1200;
pub const MAX_BACKING_CHUNKS: usize = 48;
pub const PRIMARY_RESOURCE_ID: u32 = 1;
pub const PRIMARY_SCANOUT_ID: u32 = 0;
pub const DEFAULT_VSYNC_HZ: u32 = 60;

/// VirtIO GPU 2D command and response types (VirtIO 1.2 §5.7.6.7).
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;

pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;

/// VirtIO GPU 2D pixel formats.
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;

pub const CTRL_HDR_BYTES: usize = 24;
pub const MAX_SCANOUTS: usize = 16;
pub const DISPLAY_ONE_BYTES: usize = 24;
pub const DISPLAY_INFO_RESP_BYTES: usize = CTRL_HDR_BYTES + MAX_SCANOUTS * DISPLAY_ONE_BYTES;

/// GPU IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
pub const GPU_OP_ATTACH_VMO: u64 = 1;
pub const GPU_OP_INFO: u64 = 2;
pub const GPU_OP_PRESENT: u64 = 3;
pub const GPU_OP_EXIT: u64 = 4;
pub const GPU_OP_SET_MODE: u64 = 5;
pub const GPU_OP_SUBMIT_3D: u64 = 6;

pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_BOUNDS: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_NO_VMO: u64 = 4;
pub const STATUS_TIMEOUT: u64 = 5;
pub const STATUS_UNSUPPORTED: u64 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
    Bounds,
    Overflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub scanout_count: u32,
    pub virgl_enabled: bool,
    pub vsync_hz: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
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
    } else if max_queue >= 2 {
        Some(2)
    } else {
        None
    }
}

pub const fn negotiate_features(dev_lo: u32, dev_hi: u32) -> Result<(u32, u32), ProtocolError> {
    match negotiate_features_with_virgl(dev_lo, dev_hi) {
        Ok((lo, hi, _)) => Ok((lo, hi)),
        Err(err) => Err(err),
    }
}

/// Negotiates VirtIO 1.0 + optional `VIRTIO_F_IOMMU_PLATFORM` (bit 33) and
/// `VIRTIO_GPU_F_VIRGL` (bit 0) 3D capability.
pub const fn negotiate_features_with_virgl(
    dev_lo: u32,
    dev_hi: u32,
) -> Result<(u32, u32, bool), ProtocolError> {
    let v1_hi = (VIRTIO_F_VERSION_1 >> 32) as u32;
    if dev_hi & v1_hi == 0 {
        return Err(ProtocolError::Invalid);
    }
    let iommu_hi = (VIRTIO_F_IOMMU_PLATFORM >> 32) as u32;
    let drv_hi = v1_hi | (dev_hi & iommu_hi);
    let virgl = (dev_lo & crate::virgl::VIRTIO_GPU_F_VIRGL) != 0;
    let drv_lo = if virgl {
        crate::virgl::VIRTIO_GPU_F_VIRGL
    } else {
        0
    };
    Ok((drv_lo, drv_hi, virgl))
}

/// Validates a requested dynamic display resolution (`640x480`..=`1920x1200`, multiples of 8).
pub const fn validate_mode_dimensions(width: u32, height: u32) -> Result<(u32, u32), u64> {
    if width < MIN_SCANOUT_WIDTH
        || width > MAX_SCANOUT_WIDTH
        || height < MIN_SCANOUT_HEIGHT
        || height > MAX_SCANOUT_HEIGHT
        || !width.is_multiple_of(8)
        || !height.is_multiple_of(8)
    {
        return Err(STATUS_BOUNDS);
    }
    Ok((width, height))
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

fn push_ctrl_hdr(out: &mut Vec<u8>, cmd_type: u32) {
    out.extend_from_slice(&cmd_type.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u64.to_le_bytes()); // fence_id
    out.extend_from_slice(&0u32.to_le_bytes()); // ctx_id
    out.extend_from_slice(&0u32.to_le_bytes()); // ring_idx + padding
}

fn push_rect(out: &mut Vec<u8>, r: Rect) {
    out.extend_from_slice(&r.x.to_le_bytes());
    out.extend_from_slice(&r.y.to_le_bytes());
    out.extend_from_slice(&r.width.to_le_bytes());
    out.extend_from_slice(&r.height.to_le_bytes());
}

pub fn encode_get_display_info() -> Vec<u8> {
    let mut out = Vec::with_capacity(CTRL_HDR_BYTES);
    push_ctrl_hdr(&mut out, VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
    out
}

pub fn encode_resource_create_2d(
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    push_ctrl_hdr(&mut out, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&format.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out
}

pub fn encode_resource_attach_backing(resource_id: u32, entries: &[(u64, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + entries.len() * 16);
    push_ctrl_hdr(&mut out, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING);
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for &(addr, len) in entries {
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out
}

pub fn encode_set_scanout(scanout_id: u32, resource_id: u32, rect: Rect) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    push_ctrl_hdr(&mut out, VIRTIO_GPU_CMD_SET_SCANOUT);
    push_rect(&mut out, rect);
    out.extend_from_slice(&scanout_id.to_le_bytes());
    out.extend_from_slice(&resource_id.to_le_bytes());
    out
}

pub fn encode_transfer_to_host_2d(resource_id: u32, rect: Rect, offset: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(56);
    push_ctrl_hdr(&mut out, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
    push_rect(&mut out, rect);
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

pub fn encode_resource_flush(resource_id: u32, rect: Rect) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    push_ctrl_hdr(&mut out, VIRTIO_GPU_CMD_RESOURCE_FLUSH);
    push_rect(&mut out, rect);
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

pub fn encode_resource_unref(resource_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    push_ctrl_hdr(&mut out, VIRTIO_GPU_CMD_RESOURCE_UNREF);
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

pub fn decode_resp_type(bytes: &[u8]) -> Result<u32, ProtocolError> {
    if bytes.len() < CTRL_HDR_BYTES {
        return Err(ProtocolError::Size);
    }
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Decodes `VIRTIO_GPU_RESP_OK_DISPLAY_INFO`, returning `(width, height, enabled_scanouts)`.
pub fn decode_display_info(bytes: &[u8]) -> Result<(u32, u32, u32), ProtocolError> {
    if bytes.len() < DISPLAY_INFO_RESP_BYTES {
        return Err(ProtocolError::Size);
    }
    if decode_resp_type(bytes)? != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
        return Err(ProtocolError::Invalid);
    }
    let mut first: Option<(u32, u32)> = None;
    let mut enabled_count = 0u32;
    for i in 0..MAX_SCANOUTS {
        let base = CTRL_HDR_BYTES + i * DISPLAY_ONE_BYTES;
        let w = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]);
        let h = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]);
        let enabled = u32::from_le_bytes([
            bytes[base + 16],
            bytes[base + 17],
            bytes[base + 18],
            bytes[base + 19],
        ]);
        if enabled != 0 && w > 0 && h > 0 {
            enabled_count += 1;
            if first.is_none() {
                first = Some((w.min(MAX_SCANOUT_WIDTH), h.min(MAX_SCANOUT_HEIGHT)));
            }
        }
    }
    let (w, h) = first.unwrap_or((640, 480));
    Ok((w, h, enabled_count.max(1)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    AttachVmo {
        handle: u64,
        bytes: u64,
    },
    Info,
    Present {
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        vmo_offset: u64,
    },
    SetMode {
        width: u32,
        height: u32,
    },
    Submit3d {
        ctx_id: u32,
        vmo_offset: u64,
        byte_len: u32,
    },
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::AttachVmo { handle, bytes } => [GPU_OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::Info => [GPU_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::Present {
                x,
                y,
                w,
                h,
                vmo_offset,
            } => [
                GPU_OP_PRESENT,
                u64::from(x),
                u64::from(y),
                u64::from(w),
                u64::from(h),
                vmo_offset,
                0,
                0,
            ],
            Self::SetMode { width, height } => [
                GPU_OP_SET_MODE,
                u64::from(width),
                u64::from(height),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::Submit3d {
                ctx_id,
                vmo_offset,
                byte_len,
            } => [
                GPU_OP_SUBMIT_3D,
                u64::from(ctx_id),
                vmo_offset,
                u64::from(byte_len),
                0,
                0,
                0,
                0,
            ],
            Self::Exit => [GPU_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let (req, trailing) = match words[0] {
            GPU_OP_ATTACH_VMO if words[1] != 0 => (
                Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                },
                3,
            ),
            GPU_OP_INFO => (Self::Info, 1),
            GPU_OP_PRESENT => (
                Self::Present {
                    x: u32::try_from(words[1]).map_err(|_| ProtocolError::Bounds)?,
                    y: u32::try_from(words[2]).map_err(|_| ProtocolError::Bounds)?,
                    w: u32::try_from(words[3]).map_err(|_| ProtocolError::Bounds)?,
                    h: u32::try_from(words[4]).map_err(|_| ProtocolError::Bounds)?,
                    vmo_offset: words[5],
                },
                6,
            ),
            GPU_OP_SET_MODE => (
                Self::SetMode {
                    width: u32::try_from(words[1]).map_err(|_| ProtocolError::Bounds)?,
                    height: u32::try_from(words[2]).map_err(|_| ProtocolError::Bounds)?,
                },
                3,
            ),
            GPU_OP_SUBMIT_3D => (
                Self::Submit3d {
                    ctx_id: u32::try_from(words[1]).map_err(|_| ProtocolError::Bounds)?,
                    vmo_offset: words[2],
                    byte_len: u32::try_from(words[3]).map_err(|_| ProtocolError::Bounds)?,
                },
                4,
            ),
            GPU_OP_EXIT => (Self::Exit, 1),
            _ => return Err(ProtocolError::Invalid),
        };
        if words[trailing..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(req)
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

    pub const fn attached(bytes: u64) -> Self {
        Self {
            words: [STATUS_OK, bytes, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn info(info: DisplayInfo) -> Self {
        let cap_word = (info.virgl_enabled as u64) | ((info.vsync_hz as u64) << 8);
        Self {
            words: [
                STATUS_OK,
                info.width as u64,
                info.height as u64,
                info.stride as u64,
                info.format as u64,
                info.scanout_count as u64,
                cap_word,
                0,
            ],
        }
    }

    pub const fn mode_set(info: DisplayInfo) -> Self {
        Self::info(info)
    }

    pub const fn submitted_3d(count: u64) -> Self {
        Self {
            words: [STATUS_OK, count, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn presented(flushes: u64) -> Self {
        Self {
            words: [STATUS_OK, flushes, 0, 0, 0, 0, 0, 0],
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        Ok(Self { words })
    }
}

/// Resolves and validates a present rectangle against `(fb_w, fb_h)` and VMO slice length.
/// `w == 0 || h == 0` selects the full `(0, 0, fb_w, fb_h)` scanout.
pub fn validate_present_rect(
    fb_w: u32,
    fb_h: u32,
    requested: Rect,
    vmo_offset: u64,
    vmo_bytes: usize,
) -> Result<(Rect, usize), u64> {
    let rect = if requested.width == 0 || requested.height == 0 {
        Rect {
            x: 0,
            y: 0,
            width: fb_w,
            height: fb_h,
        }
    } else {
        requested
    };
    if rect.width == 0
        || rect.height == 0
        || rect.x.checked_add(rect.width).is_none_or(|e| e > fb_w)
        || rect.y.checked_add(rect.height).is_none_or(|e| e > fb_h)
    {
        return Err(STATUS_BOUNDS);
    }
    let off = usize::try_from(vmo_offset).map_err(|_| STATUS_BOUNDS)?;
    let rect_bytes = (rect.width as usize)
        .checked_mul(rect.height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(STATUS_BOUNDS)?;
    let end = off.checked_add(rect_bytes).ok_or(STATUS_BOUNDS)?;
    if end > vmo_bytes {
        return Err(STATUS_BOUNDS);
    }
    Ok((rect, off))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn encodes_virtio_gpu_2d_commands_and_decodes_display_info() {
        assert_eq!(encode_get_display_info().len(), 24);
        let create = encode_resource_create_2d(1, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, 1024, 768);
        assert_eq!(create.len(), 40);
        assert_eq!(
            u32::from_le_bytes(create[0..4].try_into().unwrap()),
            VIRTIO_GPU_CMD_RESOURCE_CREATE_2D
        );
        let attach =
            encode_resource_attach_backing(1, &[(0x1000_0000, 262_144), (0x1004_0000, 262_144)]);
        assert_eq!(attach.len(), 32 + 32);

        let mut resp = vec![0u8; DISPLAY_INFO_RESP_BYTES];
        resp[0..4].copy_from_slice(&VIRTIO_GPU_RESP_OK_DISPLAY_INFO.to_le_bytes());
        // Scanout 0: 1920x1080 FullHD enabled
        resp[24 + 8..24 + 12].copy_from_slice(&1920u32.to_le_bytes());
        resp[24 + 12..24 + 16].copy_from_slice(&1080u32.to_le_bytes());
        resp[24 + 16..24 + 20].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(decode_display_info(&resp), Ok((1920, 1080, 1)));
        // 32 contiguous 64-page (256 KiB) backing chunks for 1920x1080@32bpp fit within CMD_REQ_MAX.
        let fullhd_chunks: Vec<(u64, u32)> = (0..32)
            .map(|i| (0x1000_0000 + i * 262_144, 262_144))
            .collect();
        let fullhd_attach = encode_resource_attach_backing(1, &fullhd_chunks);
        assert!(fullhd_attach.len() <= CMD_REQ_MAX);
        assert!(fullhd_chunks.len() <= MAX_BACKING_CHUNKS);

        // Scanout 0: 1280x800 enabled
        resp[24 + 8..24 + 12].copy_from_slice(&1280u32.to_le_bytes());
        resp[24 + 12..24 + 16].copy_from_slice(&800u32.to_le_bytes());
        resp[24 + 16..24 + 20].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(decode_display_info(&resp), Ok((1280, 800, 1)));

        for req in [
            Request::AttachVmo {
                handle: 5,
                bytes: 65_536,
            },
            Request::Info,
            Request::Present {
                x: 0,
                y: 0,
                w: 64,
                h: 64,
                vmo_offset: 0,
            },
            Request::SetMode {
                width: 1920,
                height: 1080,
            },
            Request::Submit3d {
                ctx_id: 1,
                vmo_offset: 0,
                byte_len: 16,
            },
            Request::Exit,
        ] {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }

        assert_eq!(validate_mode_dimensions(1280, 800), Ok((1280, 800)));
        assert_eq!(validate_mode_dimensions(1920, 1080), Ok((1920, 1080)));
        assert_eq!(validate_mode_dimensions(320, 240), Err(STATUS_BOUNDS));
        assert_eq!(validate_mode_dimensions(1921, 1080), Err(STATUS_BOUNDS));
        assert_eq!(
            negotiate_features_with_virgl(crate::virgl::VIRTIO_GPU_F_VIRGL, 1),
            Ok((crate::virgl::VIRTIO_GPU_F_VIRGL, 1, true))
        );
        assert_eq!(negotiate_features_with_virgl(0, 1), Ok((0, 1, false)));
        assert_eq!(negotiate_features_with_virgl(0, 3), Ok((0, 3, false)));
        assert_eq!(
            negotiate_features_with_virgl(crate::virgl::VIRTIO_GPU_F_VIRGL, 0xFF),
            Ok((crate::virgl::VIRTIO_GPU_F_VIRGL, 3, true))
        );

        let sample_rect = Rect {
            x: 10,
            y: 20,
            width: 64,
            height: 32,
        };
        assert_eq!(
            validate_present_rect(1280, 800, sample_rect, 0, 64 * 32 * 4),
            Ok((sample_rect, 0))
        );
        assert_eq!(
            validate_present_rect(
                1280,
                800,
                Rect {
                    x: 1250,
                    y: 0,
                    width: 64,
                    height: 32
                },
                0,
                64 * 32 * 4
            ),
            Err(STATUS_BOUNDS)
        );
    }
}
