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
pub const VIRGL_CCMD_BIND_OBJECT: u32 = 2;
pub const VIRGL_CCMD_DESTROY_OBJECT: u32 = 3;
pub const VIRGL_CCMD_SET_VIEWPORT_STATE: u32 = 4;
pub const VIRGL_CCMD_SET_FRAMEBUFFER_STATE: u32 = 5;
pub const VIRGL_CCMD_SET_VERTEX_BUFFERS: u32 = 6;
pub const VIRGL_CCMD_CLEAR: u32 = 7;
pub const VIRGL_CCMD_DRAW_VBO: u32 = 8;
pub const VIRGL_CCMD_CREATE_SUB_CTX: u32 = 34;

/// Gallium VirGL object types (`enum virgl_object_type`).
pub const VIRGL_OBJECT_NULL: u32 = 0;
pub const VIRGL_OBJECT_BLEND: u32 = 1;
pub const VIRGL_OBJECT_RASTERIZER: u32 = 2;
pub const VIRGL_OBJECT_DSA: u32 = 3;
pub const VIRGL_OBJECT_SHADER: u32 = 4;
pub const VIRGL_OBJECT_VERTEX_ELEMENTS: u32 = 5;
pub const VIRGL_OBJECT_SURFACE: u32 = 8;

/// Gallium clear buffer mask bits (`PIPE_CLEAR_*`).
pub const PIPE_CLEAR_DEPTH: u32 = 1 << 0;
pub const PIPE_CLEAR_STENCIL: u32 = 1 << 1;
pub const PIPE_CLEAR_COLOR0: u32 = 1 << 2;

/// Gallium primitive topology modes (`PIPE_PRIM_*`).
pub const PIPE_PRIM_POINTS: u32 = 0;
pub const PIPE_PRIM_LINES: u32 = 1;
pub const PIPE_PRIM_TRIANGLES: u32 = 4;

/// Gallium shader stages (`PIPE_SHADER_*`).
pub const PIPE_SHADER_VERTEX: u32 = 0;
pub const PIPE_SHADER_FRAGMENT: u32 = 1;

/// Gallium texture target & resource bind flags for 3D render targets.
pub const PIPE_TEXTURE_2D: u32 = 2;
pub const PIPE_BIND_RENDER_TARGET: u32 = 1 << 1;
pub const PIPE_BIND_SAMPLER_VIEW: u32 = 1 << 3;

/// Viewport transform passed to `VIRGL_CCMD_SET_VIEWPORT_STATE`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ViewportState {
    pub scale: [f32; 3],
    pub translate: [f32; 3],
}

impl ViewportState {
    /// Constructs a standard Gallium viewport covering `[0..width, 0..height]`.
    pub const fn from_dims(width: u32, height: u32) -> Self {
        let half_w = (width as f32) * 0.5;
        let half_h = (height as f32) * 0.5;
        Self {
            scale: [half_w, -half_h, 0.5],
            translate: [half_w, half_h, 0.5],
        }
    }
}

/// Parameters for `VIRGL_CCMD_CREATE_OBJECT` (`VIRGL_OBJECT_SURFACE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SurfaceDesc {
    pub handle: u32,
    pub res_handle: u32,
    pub format: u32,
    pub level: u32,
    pub first_layer: u16,
    pub last_layer: u16,
}

/// Vertex buffer binding entry for `VIRGL_CCMD_SET_VERTEX_BUFFERS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VertexBufferDesc {
    pub stride: u32,
    pub offset: u32,
    pub res_handle: u32,
}

/// Draw call descriptor for `VIRGL_CCMD_DRAW_VBO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrawVboDesc {
    pub start: u32,
    pub count: u32,
    pub mode: u32,
    pub indexed: bool,
    pub instance_count: u32,
    pub index_bias: i32,
    pub start_instance: u32,
    pub min_index: u32,
    pub max_index: u32,
}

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
/// empty, misaligned, truncated, or oversized buffers are rejected cleanly.
pub fn encode_submit_3d(ctx_id: u32, cmd_stream: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if ctx_id == 0 {
        return Err(ProtocolError::Invalid);
    }
    validate_virgl_stream(cmd_stream)?;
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

/// Walks a raw little-endian Gallium VirGL command stream, verifying alignment,
/// maximum submit size, and per-command payload dword bounds.
///
/// Returns the number of well-formed commands in `bytes`.
pub fn validate_virgl_stream(bytes: &[u8]) -> Result<usize, ProtocolError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(ProtocolError::Invalid);
    }
    if bytes.len() > MAX_SUBMIT_3D_BYTES {
        return Err(ProtocolError::Bounds);
    }
    let total_words = bytes.len() / 4;
    let mut word_idx = 0usize;
    let mut cmd_count = 0usize;
    while word_idx < total_words {
        let off = word_idx * 4;
        let hdr = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let payload_dwords = (hdr >> 16) as usize;
        let next = word_idx
            .checked_add(1)
            .and_then(|v| v.checked_add(payload_dwords))
            .ok_or(ProtocolError::Invalid)?;
        if next > total_words {
            return Err(ProtocolError::Invalid);
        }
        word_idx = next;
        cmd_count += 1;
    }
    Ok(cmd_count)
}

/// Incremental builder for validated Gallium VirGL 3D little-endian `u32` command streams.
#[derive(Clone, Debug, Default)]
pub struct VirglCmdStream {
    words: Vec<u32>,
    cmd_count: usize,
}

impl VirglCmdStream {
    /// Creates an empty VirGL command stream.
    pub const fn new() -> Self {
        Self {
            words: Vec::new(),
            cmd_count: 0,
        }
    }

    /// Returns the accumulated 32-bit VirGL words.
    pub fn words(&self) -> &[u32] {
        &self.words
    }

    /// Returns the number of commands appended so far.
    pub const fn cmd_count(&self) -> usize {
        self.cmd_count
    }

    /// Returns the serialized stream length in bytes.
    pub fn len_bytes(&self) -> usize {
        self.words.len() * 4
    }

    /// Appends a `VIRGL_CCMD_NOP` command (1 word).
    pub fn nop(&mut self) -> &mut Self {
        self.words.push(virgl_cmd0(VIRGL_CCMD_NOP, 0, 0));
        self.cmd_count += 1;
        self
    }

    /// Appends a `VIRGL_CCMD_CLEAR` command (8 payload dwords).
    pub fn clear(&mut self, buffers: u32, color: [f32; 4], depth: f64, stencil: u32) -> &mut Self {
        let depth_bits = depth.to_bits();
        self.words.push(virgl_cmd0(VIRGL_CCMD_CLEAR, 0, 8));
        self.words.push(buffers);
        self.words.push(color[0].to_bits());
        self.words.push(color[1].to_bits());
        self.words.push(color[2].to_bits());
        self.words.push(color[3].to_bits());
        self.words.push((depth_bits & 0xFFFF_FFFF) as u32);
        self.words.push((depth_bits >> 32) as u32);
        self.words.push(stencil);
        self.cmd_count += 1;
        self
    }

    /// Appends a `VIRGL_CCMD_SET_VIEWPORT_STATE` command (`1 + 6 * viewports.len()` payload dwords).
    pub fn set_viewport_state(
        &mut self,
        start_slot: u32,
        viewports: &[ViewportState],
    ) -> &mut Self {
        if viewports.is_empty() {
            return self;
        }
        let dwords = 1 + (viewports.len() as u32) * 6;
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_SET_VIEWPORT_STATE, 0, dwords));
        self.words.push(start_slot);
        for vp in viewports {
            for s in vp.scale {
                self.words.push(s.to_bits());
            }
            for t in vp.translate {
                self.words.push(t.to_bits());
            }
        }
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_CREATE_OBJECT` (`VIRGL_OBJECT_SURFACE`, 5 payload dwords).
    pub fn create_surface(&mut self, desc: SurfaceDesc) -> &mut Self {
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_CREATE_OBJECT,
            VIRGL_OBJECT_SURFACE,
            5,
        ));
        self.words.push(desc.handle);
        self.words.push(desc.res_handle);
        self.words.push(desc.format);
        self.words.push(desc.level);
        self.words
            .push(u32::from(desc.first_layer) | (u32::from(desc.last_layer) << 16));
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_CREATE_OBJECT` (`VIRGL_OBJECT_BLEND`, 11 payload dwords).
    pub fn create_blend(&mut self, handle: u32, dither: bool, blend_enable: bool) -> &mut Self {
        let s0 = if dither { 1 << 2 } else { 0 };
        let rt0 = (if blend_enable { 1 } else { 0 }) | (0xF << 27); // RGBA colormask
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_BLEND, 11));
        self.words.push(handle);
        self.words.push(s0);
        self.words.push(0); // s1
        self.words.push(rt0);
        for _ in 1..8 {
            self.words.push(0);
        }
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_CREATE_OBJECT` (`VIRGL_OBJECT_RASTERIZER`, 9 payload dwords).
    pub fn create_rasterizer(
        &mut self,
        handle: u32,
        cull_back: bool,
        line_width: f32,
    ) -> &mut Self {
        // s0: depth_clip (bit 1), cull_face = BACK (2 << 4) when cull_back, front_ccw (bit 6).
        let s0 = (1 << 1) | if cull_back { 2 << 4 } else { 0 } | (1 << 6);
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_CREATE_OBJECT,
            VIRGL_OBJECT_RASTERIZER,
            9,
        ));
        self.words.push(handle);
        self.words.push(s0);
        self.words.push(1.0f32.to_bits()); // point_size
        self.words.push(0); // sprite_coord_enable
        self.words.push(0); // s3
        self.words.push(line_width.to_bits());
        self.words.push(0.0f32.to_bits()); // offset_units
        self.words.push(0.0f32.to_bits()); // offset_scale
        self.words.push(0.0f32.to_bits()); // offset_clamp
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_CREATE_OBJECT` (`VIRGL_OBJECT_DSA`, 5 payload dwords).
    pub fn create_dsa(&mut self, handle: u32, depth_enabled: bool, depth_write: bool) -> &mut Self {
        // s0: depth.enabled (bit 0), depth.writemask (bit 1), depth.func = LESS (1 << 2).
        let s0 = u32::from(depth_enabled) | (u32::from(depth_write) << 1) | (1 << 2);
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_DSA, 5));
        self.words.push(handle);
        self.words.push(s0);
        self.words.push(0); // stencil[0]
        self.words.push(0); // stencil[1]
        self.words.push(0.0f32.to_bits()); // alpha_ref
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_CREATE_OBJECT` (`VIRGL_OBJECT_SHADER`) carrying TGSI shader text.
    pub fn create_shader(&mut self, handle: u32, shader_type: u32, tgsi_text: &str) -> &mut Self {
        let raw = tgsi_text.as_bytes();
        let text_len_with_nul = raw.len().saturating_add(1);
        let text_words = text_len_with_nul.div_ceil(4);
        let payload_dwords = 5 + text_words;
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_CREATE_OBJECT,
            VIRGL_OBJECT_SHADER,
            payload_dwords as u32,
        ));
        self.words.push(handle);
        self.words.push(shader_type);
        self.words.push(text_len_with_nul as u32); // offlen (first packet, offset 0)
        self.words.push(text_words as u32); // num_tokens
        self.words.push(0); // num_so_outputs
        for chunk_idx in 0..text_words {
            let base = chunk_idx * 4;
            let b0 = raw.get(base).copied().unwrap_or(0);
            let b1 = raw.get(base + 1).copied().unwrap_or(0);
            let b2 = raw.get(base + 2).copied().unwrap_or(0);
            let b3 = raw.get(base + 3).copied().unwrap_or(0);
            self.words.push(u32::from_le_bytes([b0, b1, b2, b3]));
        }
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_BIND_OBJECT` (1 payload dword).
    pub fn bind_object(&mut self, obj_type: u32, handle: u32) -> &mut Self {
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_BIND_OBJECT, obj_type, 1));
        self.words.push(handle);
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_DESTROY_OBJECT` (1 payload dword).
    pub fn destroy_object(&mut self, obj_type: u32, handle: u32) -> &mut Self {
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_DESTROY_OBJECT, obj_type, 1));
        self.words.push(handle);
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_SET_FRAMEBUFFER_STATE` (`2 + cbuf_handles.len()` payload dwords).
    pub fn set_framebuffer_state(&mut self, zsbuf_handle: u32, cbuf_handles: &[u32]) -> &mut Self {
        let dwords = 2 + cbuf_handles.len() as u32;
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, dwords));
        self.words.push(cbuf_handles.len() as u32);
        self.words.push(zsbuf_handle);
        for &cbuf in cbuf_handles {
            self.words.push(cbuf);
        }
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_SET_VERTEX_BUFFERS` (`3 * buffers.len()` payload dwords).
    pub fn set_vertex_buffers(&mut self, buffers: &[VertexBufferDesc]) -> &mut Self {
        let dwords = (buffers.len() as u32) * 3;
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_SET_VERTEX_BUFFERS, 0, dwords));
        for vb in buffers {
            self.words.push(vb.stride);
            self.words.push(vb.offset);
            self.words.push(vb.res_handle);
        }
        self.cmd_count += 1;
        self
    }

    /// Appends `VIRGL_CCMD_DRAW_VBO` (12 payload dwords).
    pub fn draw_vbo(&mut self, draw: DrawVboDesc) -> &mut Self {
        self.words.push(virgl_cmd0(VIRGL_CCMD_DRAW_VBO, 0, 12));
        self.words.push(draw.start);
        self.words.push(draw.count);
        self.words.push(draw.mode);
        self.words.push(u32::from(draw.indexed));
        self.words.push(draw.instance_count.max(1));
        self.words.push(draw.index_bias as u32);
        self.words.push(draw.start_instance);
        self.words.push(0); // primitive_restart
        self.words.push(0); // restart_index
        self.words.push(draw.min_index);
        self.words.push(draw.max_index);
        self.words.push(0); // cso
        self.cmd_count += 1;
        self
    }

    /// Serializes the command stream into validated little-endian bytes for `SUBMIT_3D`.
    pub fn to_le_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(self.len_bytes());
        for &w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        validate_virgl_stream(&out)?;
        Ok(out)
    }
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
            target: PIPE_TEXTURE_2D,
            format: 1,
            bind: PIPE_BIND_RENDER_TARGET,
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

        // Reject invalid ctx_id=0, empty, misaligned, truncated, and oversized streams.
        assert_eq!(encode_submit_3d(0, &nop), Err(ProtocolError::Invalid));
        assert_eq!(encode_submit_3d(1, &[]), Err(ProtocolError::Invalid));
        assert_eq!(encode_submit_3d(1, &[1, 2, 3]), Err(ProtocolError::Invalid));
        let truncated = virgl_cmd0(VIRGL_CCMD_CLEAR, 0, 8).to_le_bytes();
        assert_eq!(encode_submit_3d(1, &truncated), Err(ProtocolError::Invalid));
        let huge = vec![0u8; MAX_SUBMIT_3D_BYTES + 4];
        assert_eq!(encode_submit_3d(1, &huge), Err(ProtocolError::Bounds));
    }

    #[test]
    fn virgl_cmd_stream_encodes_full_3d_pipeline_and_validates() {
        let mut stream = VirglCmdStream::new();
        stream
            .create_surface(SurfaceDesc {
                handle: 1,
                res_handle: 10,
                format: 1,
                level: 0,
                first_layer: 0,
                last_layer: 0,
            })
            .create_blend(2, true, false)
            .create_rasterizer(3, true, 1.0)
            .create_dsa(4, true, true)
            .create_shader(5, PIPE_SHADER_VERTEX, "VERT\nEND\n")
            .create_shader(6, PIPE_SHADER_FRAGMENT, "FRAG\nEND\n")
            .bind_object(VIRGL_OBJECT_BLEND, 2)
            .bind_object(VIRGL_OBJECT_RASTERIZER, 3)
            .bind_object(VIRGL_OBJECT_DSA, 4)
            .set_framebuffer_state(0, &[1])
            .set_viewport_state(0, &[ViewportState::from_dims(360, 240)])
            .clear(
                PIPE_CLEAR_COLOR0 | PIPE_CLEAR_DEPTH,
                [0.05, 0.08, 0.14, 1.0],
                1.0,
                0,
            )
            .set_vertex_buffers(&[VertexBufferDesc {
                stride: 24,
                offset: 0,
                res_handle: 11,
            }])
            .draw_vbo(DrawVboDesc {
                start: 0,
                count: 36,
                mode: PIPE_PRIM_TRIANGLES,
                indexed: false,
                instance_count: 1,
                index_bias: 0,
                start_instance: 0,
                min_index: 0,
                max_index: 35,
            })
            .destroy_object(VIRGL_OBJECT_SURFACE, 1);

        assert_eq!(stream.cmd_count(), 15);
        let raw = stream.to_le_bytes().unwrap();
        assert_eq!(raw.len(), stream.len_bytes());
        assert_eq!(validate_virgl_stream(&raw), Ok(15));

        // Verify first header is CREATE_OBJECT(SURFACE, 5 dwords).
        assert_eq!(
            stream.words()[0],
            virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, 5)
        );
        // Verify SUBMIT_3D wraps the full pipeline stream cleanly.
        let submit = encode_submit_3d(1, &raw).unwrap();
        assert_eq!(submit.len(), 32 + raw.len());
        assert_eq!(
            u32::from_le_bytes(submit[24..28].try_into().unwrap()) as usize,
            raw.len()
        );
    }
}
