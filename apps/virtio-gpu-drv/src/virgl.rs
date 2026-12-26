// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` VirtIO 1.2 §5.7.6.8 3D (`VirGL`) command encoders, capset decoders,
//! and Gallium `virgl` command-stream framing (`#![forbid(unsafe_code)]`).

use alloc::vec::Vec;

use crate::protocol::{CMD_REQ_MAX, CTRL_HDR_BYTES, ProtocolError, decode_resp_type};

/// VirtIO GPU 3D feature bit (`VIRTIO_GPU_F_VIRGL`, feature word 0 bit 0).
pub const VIRTIO_GPU_F_VIRGL: u32 = 1 << 0;

/// VirtIO 1.2 §5.7.6.7 / §5.7.6.8 3D & capset command opcodes.
pub const VIRTIO_GPU_CMD_GET_CAPSET_INFO: u32 = 0x0108;
pub const VIRTIO_GPU_CMD_GET_CAPSET: u32 = 0x0109;
pub const VIRTIO_GPU_CMD_CTX_CREATE: u32 = 0x0200;
pub const VIRTIO_GPU_CMD_CTX_DESTROY: u32 = 0x0201;
pub const VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
pub const VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
pub const VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
pub const VIRTIO_GPU_CMD_SUBMIT_3D: u32 = 0x0207;

/// VirtIO 1.2 §5.7.6.7 capset response types.
pub const VIRTIO_GPU_RESP_OK_CAPSET_INFO: u32 = 0x1102;
pub const VIRTIO_GPU_RESP_OK_CAPSET: u32 = 0x1103;

/// Standard VirGL capability set identifiers.
pub const VIRTIO_GPU_CAPSET_VIRGL: u32 = 1;
pub const VIRTIO_GPU_CAPSET_VIRGL2: u32 = 2;

/// Maximum 3D VirGL command stream payload fitting inside one controlq staging request.
pub const MAX_SUBMIT_3D_BYTES: usize = CMD_REQ_MAX - CTRL_HDR_BYTES - 8;

/// Common Gallium VirGL command stream opcodes (`virgl_protocol.h`).
pub const VIRGL_CCMD_NOP: u32 = 0;
pub const VIRGL_CCMD_CREATE_OBJECT: u32 = 1;
pub const VIRGL_CCMD_CLEAR: u32 = 16;
pub const VIRGL_CCMD_SET_VIEWPORT_STATE: u32 = 11;
pub const VIRGL_CCMD_CREATE_SUB_CTX: u32 = 34;

/// Decoded response from `VIRTIO_GPU_CMD_GET_CAPSET_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsetInfo {
    pub capset_id: u32,
    pub capset_max_version: u32,
    pub capset_max_size: u32,
}

/// 3D bounding box for `TRANSFER_TO_HOST_3D` / `TRANSFER_FROM_HOST_3D`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Box3d {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

/// Parameters for `VIRTIO_GPU_CMD_RESOURCE_CREATE_3D`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceCreate3d {
    pub resource_id: u32,
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
}

fn push_ctrl_hdr_ctx(out: &mut Vec<u8>, cmd_type: u32, ctx_id: u32) {
    out.extend_from_slice(&cmd_type.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u64.to_le_bytes()); // fence_id
    out.extend_from_slice(&ctx_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // ring_idx + padding
}

/// Encodes `VIRTIO_GPU_CMD_GET_CAPSET_INFO` (32 bytes).
pub fn encode_get_capset_info(capset_index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_GET_CAPSET_INFO, 0);
    out.extend_from_slice(&capset_index.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

/// Decodes `VIRTIO_GPU_RESP_OK_CAPSET_INFO` (40 bytes).
pub fn decode_capset_info(bytes: &[u8]) -> Result<CapsetInfo, ProtocolError> {
    if bytes.len() < 40 {
        return Err(ProtocolError::Size);
    }
    if decode_resp_type(bytes)? != VIRTIO_GPU_RESP_OK_CAPSET_INFO {
        return Err(ProtocolError::Invalid);
    }
    Ok(CapsetInfo {
        capset_id: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
        capset_max_version: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
        capset_max_size: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
    })
}

/// Encodes `VIRTIO_GPU_CMD_CTX_CREATE` (96 bytes: 24B hdr + 4B nlen + 4B context_init + 64B debug_name).
pub fn encode_ctx_create(ctx_id: u32, debug_name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_CTX_CREATE, ctx_id);
    let raw = debug_name.as_bytes();
    let nlen = raw.len().min(64);
    out.extend_from_slice(&(nlen as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // context_init (0 = VirGL default)
    let mut name_buf = [0u8; 64];
    name_buf[..nlen].copy_from_slice(&raw[..nlen]);
    out.extend_from_slice(&name_buf);
    out
}

/// Encodes `VIRTIO_GPU_CMD_CTX_DESTROY` (24 bytes).
pub fn encode_ctx_destroy(ctx_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(CTRL_HDR_BYTES);
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_CTX_DESTROY, ctx_id);
    out
}

/// Encodes `VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE` (32 bytes).
pub fn encode_ctx_attach_resource(ctx_id: u32, resource_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE, ctx_id);
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE` (32 bytes).
pub fn encode_ctx_detach_resource(ctx_id: u32, resource_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE, ctx_id);
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_CREATE_3D` (72 bytes).
pub fn encode_resource_create_3d(spec: ResourceCreate3d) -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_RESOURCE_CREATE_3D, 0);
    out.extend_from_slice(&spec.resource_id.to_le_bytes());
    out.extend_from_slice(&spec.target.to_le_bytes());
    out.extend_from_slice(&spec.format.to_le_bytes());
    out.extend_from_slice(&spec.bind.to_le_bytes());
    out.extend_from_slice(&spec.width.to_le_bytes());
    out.extend_from_slice(&spec.height.to_le_bytes());
    out.extend_from_slice(&spec.depth.to_le_bytes());
    out.extend_from_slice(&spec.array_size.to_le_bytes());
    out.extend_from_slice(&spec.last_level.to_le_bytes());
    out.extend_from_slice(&spec.nr_samples.to_le_bytes());
    out.extend_from_slice(&spec.flags.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // padding
    out
}

/// Encodes `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D` (72 bytes).
pub fn encode_transfer_to_host_3d(
    ctx_id: u32,
    resource_id: u32,
    box3d: Box3d,
    offset: u64,
    level: u32,
    stride: u32,
    layer_stride: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D, ctx_id);
    out.extend_from_slice(&box3d.x.to_le_bytes());
    out.extend_from_slice(&box3d.y.to_le_bytes());
    out.extend_from_slice(&box3d.z.to_le_bytes());
    out.extend_from_slice(&box3d.w.to_le_bytes());
    out.extend_from_slice(&box3d.h.to_le_bytes());
    out.extend_from_slice(&box3d.d.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&level.to_le_bytes());
    out.extend_from_slice(&stride.to_le_bytes());
    out.extend_from_slice(&layer_stride.to_le_bytes());
    out
}

/// Validates and encodes `VIRTIO_GPU_CMD_SUBMIT_3D` (`32 + cmd_stream.len()` bytes).
///
/// VirGL command streams are strictly sequences of little-endian 32-bit words;
/// empty, misaligned, or oversized buffers are rejected cleanly.
pub fn encode_submit_3d(ctx_id: u32, cmd_stream: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if ctx_id == 0 || cmd_stream.is_empty() || !cmd_stream.len().is_multiple_of(4) {
        return Err(ProtocolError::Invalid);
    }
    if cmd_stream.len() > MAX_SUBMIT_3D_BYTES {
        return Err(ProtocolError::Bounds);
    }
    let mut out = Vec::with_capacity(32 + cmd_stream.len());
    push_ctrl_hdr_ctx(&mut out, VIRTIO_GPU_CMD_SUBMIT_3D, ctx_id);
    out.extend_from_slice(&(cmd_stream.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // padding
    out.extend_from_slice(cmd_stream);
    Ok(out)
}

/// Packs one Gallium VirGL command-stream header word (`cmd | (obj << 8) | (dwords << 16)`).
pub const fn virgl_cmd0(cmd: u32, obj: u32, dwords: u32) -> u32 {
    (cmd & 0xFF) | ((obj & 0xFF) << 8) | ((dwords & 0xFFFF) << 16)
}

/// Builds a minimal valid VirGL `NOP` command stream (4 bytes) for capability probing.
pub fn encode_virgl_nop_stream() -> [u8; 4] {
    virgl_cmd0(VIRGL_CCMD_NOP, 0, 0).to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn encodes_virgl_3d_commands_and_validates_submit_3d_bounds() {
        assert_eq!(encode_get_capset_info(0).len(), 32);
        let mut cap_resp = vec![0u8; 40];
        cap_resp[0..4].copy_from_slice(&VIRTIO_GPU_RESP_OK_CAPSET_INFO.to_le_bytes());
        cap_resp[24..28].copy_from_slice(&VIRTIO_GPU_CAPSET_VIRGL2.to_le_bytes());
        cap_resp[28..32].copy_from_slice(&2u32.to_le_bytes());
        cap_resp[32..36].copy_from_slice(&512u32.to_le_bytes());
        assert_eq!(
            decode_capset_info(&cap_resp),
            Ok(CapsetInfo {
                capset_id: VIRTIO_GPU_CAPSET_VIRGL2,
                capset_max_version: 2,
                capset_max_size: 512,
            })
        );

        let ctx = encode_ctx_create(1, "rustic-compositor");
        assert_eq!(ctx.len(), 96);
        assert_eq!(
            u32::from_le_bytes(ctx[0..4].try_into().unwrap()),
            VIRTIO_GPU_CMD_CTX_CREATE
        );
        assert_eq!(u32::from_le_bytes(ctx[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(ctx[24..28].try_into().unwrap()), 17);
        assert_eq!(encode_ctx_destroy(1).len(), 24);
        assert_eq!(encode_ctx_attach_resource(1, 2).len(), 32);
        assert_eq!(encode_ctx_detach_resource(1, 2).len(), 32);

        let r3d = encode_resource_create_3d(ResourceCreate3d {
            resource_id: 2,
            target: 2,
            format: 1,
            bind: 1,
            width: 1280,
            height: 800,
            depth: 1,
            array_size: 1,
            last_level: 0,
            nr_samples: 0,
            flags: 0,
        });
        assert_eq!(r3d.len(), 72);

        let xfer = encode_transfer_to_host_3d(
            1,
            2,
            Box3d {
                x: 0,
                y: 0,
                z: 0,
                w: 64,
                h: 64,
                d: 1,
            },
            0,
            0,
            256,
            0,
        );
        assert_eq!(xfer.len(), 72);

        let nop = encode_virgl_nop_stream();
        let sub = encode_submit_3d(1, &nop).unwrap();
        assert_eq!(sub.len(), 36);
        assert_eq!(
            u32::from_le_bytes(sub[0..4].try_into().unwrap()),
            VIRTIO_GPU_CMD_SUBMIT_3D
        );
        assert_eq!(u32::from_le_bytes(sub[24..28].try_into().unwrap()), 4);

        // Reject invalid ctx_id=0, empty, misaligned, and oversized streams.
        assert_eq!(encode_submit_3d(0, &nop), Err(ProtocolError::Invalid));
        assert_eq!(encode_submit_3d(1, &[]), Err(ProtocolError::Invalid));
        assert_eq!(encode_submit_3d(1, &[1, 2, 3]), Err(ProtocolError::Invalid));
        let huge = vec![0u8; MAX_SUBMIT_3D_BYTES + 4];
        assert_eq!(encode_submit_3d(1, &huge), Err(ProtocolError::Bounds));
    }
}
