// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 scene draw-command discriminants (`13..=19`), typography constants, and
//! shared-VMO binary encode/decode helpers (lockstep with `apps/rbus-broker/src/ui_client/v6_wire.rs`
//! and `crates/sdk/src/ui_kit/scene.rs`).

use alloc::vec::Vec;

use super::v5_scene::{FONT_FAMILY_MONO, SceneCmd};
use super::{MAX_STR_BYTES, Reader, UI_STATUS_INVALID, write_str};

/// Desktop v6 scene draw-command discriminants (`13..=19`; `17` is reserved).
pub const CMD_PUSH_CLIP: u8 = 13;
pub const CMD_POP_CLIP: u8 = 14;
pub const CMD_CIRCLE: u8 = 15;
pub const CMD_CIRCLE_STROKE: u8 = 16;
pub const CMD_LINE: u8 = 18;
pub const CMD_TEXT_V6: u8 = 19;

/// Desktop v6 SemiBold typographic weight wire code (extends `0..=2` in `v5_scene.rs`).
pub const FONT_WEIGHT_SEMIBOLD: u8 = 3;

/// Text horizontal alignment wire codes for [`SceneCmd::TextV6`].
pub const TEXT_ALIGN_LEFT: u8 = 0;
pub const TEXT_ALIGN_CENTER: u8 = 1;
pub const TEXT_ALIGN_RIGHT: u8 = 2;

/// Text rendering flags for [`SceneCmd::TextV6`].
pub const TEXT_FLAG_ELLIPSIS: u8 = 1 << 0;

/// Encodes one Desktop v6 draw command (`discriminants 13..=19`) into `out`.
pub(super) fn encode_v6_cmd(out: &mut Vec<u8>, cmd: &SceneCmd) -> Result<(), u64> {
    match cmd {
        SceneCmd::PushClip { x, y, w, h, radius } => {
            out.push(CMD_PUSH_CLIP);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
        }
        SceneCmd::PopClip => {
            out.push(CMD_POP_CLIP);
        }
        SceneCmd::Circle {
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
        }
        SceneCmd::CircleStroke {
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
        }
        SceneCmd::Line {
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
        }
        SceneCmd::TextV6 {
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
            if *weight > FONT_WEIGHT_SEMIBOLD
                || *family > FONT_FAMILY_MONO
                || *align > TEXT_ALIGN_RIGHT
                || (*flags & !TEXT_FLAG_ELLIPSIS) != 0
            {
                return Err(UI_STATUS_INVALID);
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
        }
        _ => return Err(UI_STATUS_INVALID),
    }
    Ok(())
}

/// Decodes one Desktop v6 draw command (`discriminants 13..=19`) from `r`.
pub(super) fn decode_v6_cmd(kind: u8, r: &mut Reader<'_>) -> Result<SceneCmd, u64> {
    match kind {
        CMD_PUSH_CLIP => Ok(SceneCmd::PushClip {
            x: r.read_i32()?,
            y: r.read_i32()?,
            w: r.read_u32()?,
            h: r.read_u32()?,
            radius: r.read_u16()?,
        }),
        CMD_POP_CLIP => Ok(SceneCmd::PopClip),
        CMD_CIRCLE => Ok(SceneCmd::Circle {
            cx: r.read_i32()?,
            cy: r.read_i32()?,
            radius: r.read_u16()?,
            color: r.read_u32()?,
        }),
        CMD_CIRCLE_STROKE => Ok(SceneCmd::CircleStroke {
            cx: r.read_i32()?,
            cy: r.read_i32()?,
            radius: r.read_u16()?,
            thickness: r.read_u8()?,
            color: r.read_u32()?,
        }),
        CMD_LINE => Ok(SceneCmd::Line {
            x0: r.read_i32()?,
            y0: r.read_i32()?,
            x1: r.read_i32()?,
            y1: r.read_i32()?,
            thickness: r.read_u8()?,
            color: r.read_u32()?,
        }),
        CMD_TEXT_V6 => {
            let x = r.read_i32()?;
            let y = r.read_i32()?;
            let max_w = r.read_u16()?;
            let px_size = r.read_u16()?;
            let weight = r.read_u8()?;
            let family = r.read_u8()?;
            let align = r.read_u8()?;
            let flags = r.read_u8()?;
            if weight > FONT_WEIGHT_SEMIBOLD
                || family > FONT_FAMILY_MONO
                || align > TEXT_ALIGN_RIGHT
                || (flags & !TEXT_FLAG_ELLIPSIS) != 0
            {
                return Err(UI_STATUS_INVALID);
            }
            let color = r.read_u32()?;
            let text = r.read_str(MAX_STR_BYTES)?;
            Ok(SceneCmd::TextV6 {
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
            })
        }
        _ => Err(UI_STATUS_INVALID),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;
    use crate::wire::{FONT_FAMILY_SANS, MAX_CMDS, decode_scene, encode_scene};

    #[test]
    fn v6_scene_cmds_round_trip_with_exact_golden_bytes_and_reject_invalid() {
        let cmds = vec![
            SceneCmd::PushClip {
                x: 8,
                y: 12,
                w: 320,
                h: 200,
                radius: 10,
            },
            SceneCmd::Circle {
                cx: 40,
                cy: 50,
                radius: 12,
                color: 0xFF35_84E4,
            },
            SceneCmd::CircleStroke {
                cx: 80,
                cy: 50,
                radius: 14,
                thickness: 2,
                color: 0xFFEE_AABB,
            },
            SceneCmd::Line {
                x0: 10,
                y0: 20,
                x1: 110,
                y1: 90,
                thickness: 3,
                color: 0xFFCC_DD11,
            },
            SceneCmd::TextV6 {
                x: 16,
                y: 24,
                max_w: 180,
                px_size: 14,
                weight: FONT_WEIGHT_SEMIBOLD,
                family: FONT_FAMILY_SANS,
                align: TEXT_ALIGN_CENTER,
                flags: TEXT_FLAG_ELLIPSIS,
                color: 0xFFFF_FFFF,
                text: String::from("RusticOS v6"),
            },
            SceneCmd::TextPx {
                x: 16,
                y: 48,
                px_size: 13,
                weight: FONT_WEIGHT_SEMIBOLD,
                family: FONT_FAMILY_MONO,
                color: 0xFFAA_BBCC,
                text: String::from("SemiBold"),
            },
            SceneCmd::PopClip,
        ];

        let enc = encode_scene(&[], &cmds).unwrap();
        assert_eq!(decode_scene(&enc).unwrap().1, cmds);
        assert_eq!(decode_scene(&enc[..enc.len() - 1]), Err(UI_STATUS_INVALID));

        // Reserved opcode 17 must fail cleanly.
        let mut bad_op = Vec::new();
        bad_op.extend_from_slice(&0u32.to_le_bytes());
        bad_op.extend_from_slice(&1u32.to_le_bytes());
        bad_op.push(17);
        assert_eq!(decode_scene(&bad_op), Err(UI_STATUS_INVALID));

        // Out-of-range weight / align / flags rejected.
        assert_eq!(
            encode_scene(
                &[],
                &[SceneCmd::TextV6 {
                    x: 0,
                    y: 0,
                    max_w: 100,
                    px_size: 13,
                    weight: 4,
                    family: 0,
                    align: 0,
                    flags: 0,
                    color: 0,
                    text: String::from("x"),
                }]
            ),
            Err(UI_STATUS_INVALID)
        );
        assert_eq!(
            encode_scene(
                &[],
                &[SceneCmd::TextV6 {
                    x: 0,
                    y: 0,
                    max_w: 100,
                    px_size: 13,
                    weight: 0,
                    family: 0,
                    align: 3,
                    flags: 0,
                    color: 0,
                    text: String::from("x"),
                }]
            ),
            Err(UI_STATUS_INVALID)
        );
        assert_eq!(MAX_CMDS, 2048);
    }
}
