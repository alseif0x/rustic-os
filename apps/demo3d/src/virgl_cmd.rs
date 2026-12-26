// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Gallium VirGL 3D command-stream encoder for `/bin/demo3d.elf`.
//!
//! Emits validated little-endian `u32` VirGL command packets (`CREATE_OBJECT`,
//! `SET_FRAMEBUFFER_STATE`, `SET_VIEWPORT_STATE`, `CLEAR`, `SET_VERTEX_BUFFERS`,
//! `DRAW_VBO`) matching Mesa `virgl_protocol.h`.

use alloc::vec::Vec;

pub const VIRGL_CCMD_NOP: u32 = 0;
pub const VIRGL_CCMD_CREATE_OBJECT: u32 = 1;
pub const VIRGL_CCMD_BIND_OBJECT: u32 = 2;
pub const VIRGL_CCMD_SET_VIEWPORT_STATE: u32 = 4;
pub const VIRGL_CCMD_SET_FRAMEBUFFER_STATE: u32 = 5;
pub const VIRGL_CCMD_SET_VERTEX_BUFFERS: u32 = 6;
pub const VIRGL_CCMD_CLEAR: u32 = 7;
pub const VIRGL_CCMD_DRAW_VBO: u32 = 8;

pub const VIRGL_OBJECT_BLEND: u32 = 1;
pub const VIRGL_OBJECT_RASTERIZER: u32 = 2;
pub const VIRGL_OBJECT_DSA: u32 = 3;
pub const VIRGL_OBJECT_SHADER: u32 = 4;
pub const VIRGL_OBJECT_SURFACE: u32 = 8;

pub const PIPE_CLEAR_DEPTH: u32 = 1 << 0;
pub const PIPE_CLEAR_COLOR0: u32 = 1 << 2;
pub const PIPE_PRIM_TRIANGLES: u32 = 4;
pub const PIPE_SHADER_VERTEX: u32 = 0;
pub const PIPE_SHADER_FRAGMENT: u32 = 1;

/// Packs a Gallium VirGL header word (`cmd | (obj << 8) | (dwords << 16)`).
pub const fn virgl_cmd0(cmd: u32, obj: u32, dwords: u32) -> u32 {
    (cmd & 0xFF) | ((obj & 0xFF) << 8) | ((dwords & 0xFFFF) << 16)
}

/// Validates a little-endian VirGL command stream, returning its command count if well-formed.
pub fn validate_virgl_stream(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) || bytes.len() > 2016 {
        return None;
    }
    let words = bytes.len() / 4;
    let mut idx = 0usize;
    let mut count = 0usize;
    while idx < words {
        let off = idx * 4;
        let hdr = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let dwords = (hdr >> 16) as usize;
        idx = idx.checked_add(1)?.checked_add(dwords)?;
        if idx > words {
            return None;
        }
        count += 1;
    }
    Some(count)
}

/// Builds a complete per-frame Gallium VirGL command stream (state setup, framebuffer,
/// viewport, depth+color clear, vertex buffer bind, and 36-vertex cube `DRAW_VBO`).
pub fn build_cube_frame_stream(width: u32, height: u32, angle_deg: i32) -> Vec<u8> {
    let mut words: Vec<u32> = Vec::with_capacity(96);

    // 1. CREATE_OBJECT(SURFACE) for render target resource 10.
    words.push(virgl_cmd0(
        VIRGL_CCMD_CREATE_OBJECT,
        VIRGL_OBJECT_SURFACE,
        5,
    ));
    words.push(1); // surface handle
    words.push(10); // resource handle
    words.push(1); // PIPE_FORMAT_B8G8R8A8_UNORM
    words.push(0); // mip level 0
    words.push(0); // layer 0..0

    // 2. CREATE_OBJECT(RASTERIZER) with backface culling + depth clip.
    words.push(virgl_cmd0(
        VIRGL_CCMD_CREATE_OBJECT,
        VIRGL_OBJECT_RASTERIZER,
        9,
    ));
    words.push(2); // handle
    words.push((1 << 1) | (2 << 4) | (1 << 6)); // depth_clip | cull_back | front_ccw
    words.push(1.0f32.to_bits());
    words.push(0);
    words.push(0);
    words.push(1.0f32.to_bits());
    words.push(0.0f32.to_bits());
    words.push(0.0f32.to_bits());
    words.push(0.0f32.to_bits());

    // 3. CREATE_OBJECT(DSA) with depth test enabled.
    words.push(virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_DSA, 5));
    words.push(3);
    words.push(1 | (1 << 1) | (1 << 2));
    words.push(0);
    words.push(0);
    words.push(0.0f32.to_bits());

    // 4. BIND_OBJECT(RASTERIZER) & BIND_OBJECT(DSA).
    words.push(virgl_cmd0(
        VIRGL_CCMD_BIND_OBJECT,
        VIRGL_OBJECT_RASTERIZER,
        1,
    ));
    words.push(2);
    words.push(virgl_cmd0(VIRGL_CCMD_BIND_OBJECT, VIRGL_OBJECT_DSA, 1));
    words.push(3);

    // 5. SET_FRAMEBUFFER_STATE (1 color buffer: surface handle 1).
    words.push(virgl_cmd0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, 3));
    words.push(1); // nr_cbufs
    words.push(0); // zsbuf
    words.push(1); // cbuf[0]

    // 6. SET_VIEWPORT_STATE for [0..width, 0..height].
    let half_w = (width.max(1) as f32) * 0.5;
    let half_h = (height.max(1) as f32) * 0.5;
    words.push(virgl_cmd0(VIRGL_CCMD_SET_VIEWPORT_STATE, 0, 7));
    words.push(0); // start_slot
    words.push(half_w.to_bits());
    words.push((-half_h).to_bits());
    words.push(0.5f32.to_bits());
    words.push(half_w.to_bits());
    words.push(half_h.to_bits());
    words.push(0.5f32.to_bits());

    // 7. CLEAR color0 + depth with subtle angle-modulated deep-space hue.
    let norm = angle_deg.rem_euclid(360) as f32 / 360.0;
    let r = 0.04 + norm * 0.02;
    let g = 0.06 + norm * 0.02;
    let b = 0.13 + norm * 0.03;
    let depth_bits = 1.0f64.to_bits();
    words.push(virgl_cmd0(VIRGL_CCMD_CLEAR, 0, 8));
    words.push(PIPE_CLEAR_COLOR0 | PIPE_CLEAR_DEPTH);
    words.push(r.to_bits());
    words.push(g.to_bits());
    words.push(b.to_bits());
    words.push(1.0f32.to_bits());
    words.push((depth_bits & 0xFFFF_FFFF) as u32);
    words.push((depth_bits >> 32) as u32);
    words.push(0);

    // 8. SET_VERTEX_BUFFERS (1 VBO, 24B stride = pos3f + color3f).
    words.push(virgl_cmd0(VIRGL_CCMD_SET_VERTEX_BUFFERS, 0, 3));
    words.push(24);
    words.push(0);
    words.push(11);

    // 9. DRAW_VBO: 6 faces * 2 triangles * 3 vertices = 36 vertices.
    words.push(virgl_cmd0(VIRGL_CCMD_DRAW_VBO, 0, 12));
    words.push(0); // start
    words.push(36); // count
    words.push(PIPE_PRIM_TRIANGLES);
    words.push(0); // indexed = false
    words.push(1); // instance_count
    words.push(0); // index_bias
    words.push(0); // start_instance
    words.push(0); // primitive_restart
    words.push(0); // restart_index
    words.push(0); // min_index
    words.push(35); // max_index
    words.push(0); // cso

    let mut out = Vec::with_capacity(words.len() * 4);
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_gallium_virgl_cube_stream() {
        let bytes = build_cube_frame_stream(360, 240, 32);
        assert!(!bytes.is_empty());
        assert!(bytes.len().is_multiple_of(4));
        assert_eq!(validate_virgl_stream(&bytes), Some(10));
        let bytes2 = build_cube_frame_stream(360, 240, 50);
        assert_eq!(bytes.len(), bytes2.len());
        assert_ne!(bytes, bytes2);
    }
}
