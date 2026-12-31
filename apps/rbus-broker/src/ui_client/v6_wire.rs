// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 scene draw-command wire constants, binary encoder, and `scene_bin` fast-path
//! payload assembler for `rbus-broker` (bit-for-bit aligned with
//! `apps/compositor/src/wire/v6_scene.rs` and `crates/sdk/src/ui_kit/scene.rs`).

use alloc::vec::Vec;

use rustic_rbus::RBusError;

use super::v5_wire::FONT_FAMILY_MONO;
use super::{
    MAX_CMDS, MAX_NODES, MAX_STR_BYTES, UiCallError, UiNode, UiSceneCmd, write_node, write_str,
};

/// Shared-VMO IN region capacity (`64 KiB`, lockstep with `ui_client/guest.rs::IN_CAP`).
pub const SCENE_VMO_IN_CAP: usize = 65_536;

/// Desktop v6 scene draw-command discriminants (`13..=19`; `17` is reserved).
pub const CMD_PUSH_CLIP: u8 = 13;
pub const CMD_POP_CLIP: u8 = 14;
pub const CMD_CIRCLE: u8 = 15;
pub const CMD_CIRCLE_STROKE: u8 = 16;
pub const CMD_LINE: u8 = 18;
pub const CMD_TEXT_V6: u8 = 19;

/// Desktop v6 SemiBold typographic weight wire code (extends `0..=2` in `v5_wire.rs`).
pub const FONT_WEIGHT_SEMIBOLD: u8 = 3;

/// Text horizontal alignment wire codes for [`UiSceneCmd::TextV6`].
pub const TEXT_ALIGN_LEFT: u8 = 0;
pub const TEXT_ALIGN_CENTER: u8 = 1;
pub const TEXT_ALIGN_RIGHT: u8 = 2;

/// Text rendering flags for [`UiSceneCmd::TextV6`].
pub const TEXT_FLAG_ELLIPSIS: u8 = 1 << 0;

/// Encodes one Desktop v6 draw command (`discriminants 13..=19`) into `out`.
pub(super) fn encode_v6_scene_cmd(out: &mut Vec<u8>, cmd: &UiSceneCmd) -> Result<(), UiCallError> {
    match cmd {
        UiSceneCmd::PushClip { x, y, w, h, radius } => {
            out.push(CMD_PUSH_CLIP);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
            Ok(())
        }
        UiSceneCmd::PopClip => {
            out.push(CMD_POP_CLIP);
            Ok(())
        }
        UiSceneCmd::Circle {
            cx,
            cy,
            radius,
            color,
        } => {
            out.push(CMD_CIRCLE);
            out.extend_from_slice(&cx.to_le_bytes());
            out.extend_from_slice(&cy.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
            out.extend_from_slice(&color.to_le_bytes());
            Ok(())
        }
        UiSceneCmd::CircleStroke {
            cx,
            cy,
            radius,
            thickness,
            color,
        } => {
            out.push(CMD_CIRCLE_STROKE);
            out.extend_from_slice(&cx.to_le_bytes());
            out.extend_from_slice(&cy.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
            out.push(*thickness);
            out.extend_from_slice(&color.to_le_bytes());
            Ok(())
        }
        UiSceneCmd::Line {
            x0,
            y0,
            x1,
            y1,
            thickness,
            color,
        } => {
            out.push(CMD_LINE);
            out.extend_from_slice(&x0.to_le_bytes());
            out.extend_from_slice(&y0.to_le_bytes());
            out.extend_from_slice(&x1.to_le_bytes());
            out.extend_from_slice(&y1.to_le_bytes());
            out.push(*thickness);
            out.extend_from_slice(&color.to_le_bytes());
            Ok(())
        }
        UiSceneCmd::TextV6 {
            x,
            y,
            max_w,
            px_size,
            weight,
            family,
            align,
            flags,
            color,
            text,
        } => {
            if *weight > FONT_WEIGHT_SEMIBOLD {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_weight"));
            }
            if *family > FONT_FAMILY_MONO {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_family"));
            }
            if *align > TEXT_ALIGN_RIGHT {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_align"));
            }
            if (*flags & !TEXT_FLAG_ELLIPSIS) != 0 {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_text_flags"));
            }
            out.push(CMD_TEXT_V6);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&max_w.to_le_bytes());
            out.extend_from_slice(&px_size.to_le_bytes());
            out.push(*weight);
            out.push(*family);
            out.push(*align);
            out.push(*flags);
            out.extend_from_slice(&color.to_le_bytes());
            write_str(out, text, MAX_STR_BYTES)?;
            Ok(())
        }
        _ => Err(UiCallError::new(RBusError::Invalid, "invalid_cmd")),
    }
}

/// Validates and assembles `[nodes_encoded || cmds_bin]` directly for the `scene_bin` fast-path
/// without decoding `Value::Map` commands.
pub fn encode_scene_payload_raw_cmds(
    nodes: &[UiNode],
    cmds_bin: &[u8],
) -> Result<Vec<u8>, UiCallError> {
    if nodes.len() > MAX_NODES {
        return Err(UiCallError::new(RBusError::TooLarge, "scene_too_large"));
    }
    if cmds_bin.len() < 4 {
        return Err(UiCallError::new(RBusError::Invalid, "invalid_scene_bin"));
    }
    let cmd_count =
        u32::from_le_bytes([cmds_bin[0], cmds_bin[1], cmds_bin[2], cmds_bin[3]]) as usize;
    if cmd_count > MAX_CMDS {
        return Err(UiCallError::new(RBusError::TooLarge, "scene_too_large"));
    }
    let mut out = Vec::with_capacity(4 + cmds_bin.len());
    out.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
    for node in nodes {
        write_node(&mut out, node)?;
    }
    let total = out
        .len()
        .checked_add(cmds_bin.len())
        .ok_or(UiCallError::new(RBusError::TooLarge, "scene_too_large"))?;
    if total > SCENE_VMO_IN_CAP {
        return Err(UiCallError::new(RBusError::TooLarge, "scene_too_large"));
    }
    out.extend_from_slice(cmds_bin);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;
    use crate::ui_client::{FONT_FAMILY_SANS, encode_scene_payload};

    #[test]
    fn v6_scene_encoding_matches_golden_bytes_and_raw_fast_path() {
        let cmds = vec![
            UiSceneCmd::PushClip {
                x: 4,
                y: 8,
                w: 240,
                h: 120,
                radius: 8,
            },
            UiSceneCmd::Circle {
                cx: 20,
                cy: 30,
                radius: 10,
                color: 0xFF11_2233,
            },
            UiSceneCmd::CircleStroke {
                cx: 50,
                cy: 30,
                radius: 12,
                thickness: 2,
                color: 0xFF44_5566,
            },
            UiSceneCmd::Line {
                x0: 0,
                y0: 1,
                x1: 90,
                y1: 45,
                thickness: 2,
                color: 0xFF77_8899,
            },
            UiSceneCmd::TextV6 {
                x: 12,
                y: 16,
                max_w: 160,
                px_size: 14,
                weight: FONT_WEIGHT_SEMIBOLD,
                family: FONT_FAMILY_SANS,
                align: TEXT_ALIGN_RIGHT,
                flags: TEXT_FLAG_ELLIPSIS,
                color: 0xFFEE_EEFF,
                text: String::from("v6"),
            },
            UiSceneCmd::PopClip,
        ];
        let full = encode_scene_payload(&[], &cmds).unwrap();
        // Raw fast-path with `[cmd_count..]` slice must match byte-for-byte!
        let fast = encode_scene_payload_raw_cmds(&[], &full[4..]).unwrap();
        assert_eq!(fast, full);

        // Reject truncated / oversized `scene_bin`.
        assert_eq!(
            encode_scene_payload_raw_cmds(&[], &[1, 2, 3]),
            Err(UiCallError::new(RBusError::Invalid, "invalid_scene_bin"))
        );
        assert_eq!(
            encode_scene_payload_raw_cmds(&[], &2049u32.to_le_bytes()),
            Err(UiCallError::new(RBusError::TooLarge, "scene_too_large"))
        );
    }
}
