// SPDX-License-Identifier: Apache-2.0
//! M90 v5 extended scene draw commands (`discriminants 7..=12`) and shared-VMO binary
//! encode/decode helpers (lockstep with `apps/rbus-broker/src/ui_client/v5_wire.rs`).

use alloc::string::String;
use alloc::vec::Vec;

use super::v6_scene::{FONT_WEIGHT_SEMIBOLD, decode_v6_cmd, encode_v6_cmd};
use super::{MAX_STR_BYTES, Reader, UI_STATUS_INVALID, write_str};

/// M90 v5 scene draw-command discriminants (`7..=12`, backwards-compatible with `1..=6`).
pub const CMD_ROUNDED_RECT: u8 = 7;
pub const CMD_ROUNDED_BORDER: u8 = 8;
pub const CMD_GRADIENT: u8 = 9;
pub const CMD_SHADOW: u8 = 10;
pub const CMD_ICON: u8 = 11;
pub const CMD_TEXT_PX: u8 = 12;

/// Linear gradient direction wire codes (`0=Vertical, 1=Horizontal, 2=Diagonal`).
pub const GRADIENT_DIR_VERTICAL: u8 = 0;
pub const GRADIENT_DIR_HORIZONTAL: u8 = 1;
pub const GRADIENT_DIR_DIAGONAL: u8 = 2;

/// Drop shadow elevation wire codes (`0=Card, 1=Window, 2=ActiveWindow, 3=Floating`).
pub const SHADOW_ELEV_CARD: u8 = 0;
pub const SHADOW_ELEV_WINDOW: u8 = 1;
pub const SHADOW_ELEV_ACTIVE_WINDOW: u8 = 2;
pub const SHADOW_ELEV_FLOATING: u8 = 3;

/// Typographic weight wire codes (`0=Regular, 1=Medium, 2=Bold`).
pub const FONT_WEIGHT_REGULAR: u8 = 0;
pub const FONT_WEIGHT_MEDIUM: u8 = 1;
pub const FONT_WEIGHT_BOLD: u8 = 2;

/// Font family wire codes (`0=Sans, 1=Mono`).
pub const FONT_FAMILY_SANS: u8 = 0;
pub const FONT_FAMILY_MONO: u8 = 1;

/// One client-supplied draw command carried in `UI_OP_SET_SCENE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SceneCmd {
    FillRect {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        color: u32,
    },
    Border {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        color: u32,
    },
    Text {
        x: i32,
        y: i32,
        color: u32,
        text: String,
    },
    TextScaled {
        x: i32,
        y: i32,
        color: u32,
        scale: u8,
        text: String,
    },
    TextMono {
        x: i32,
        y: i32,
        color: u32,
        text: String,
    },
    Image {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        argb: Vec<u32>,
    },
    RoundedRect {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        color: u32,
    },
    RoundedBorder {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        thickness: u8,
        color: u32,
    },
    Gradient {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        dir: u8,
        c0: u32,
        c1: u32,
    },
    Shadow {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        elevation: u8,
    },
    Icon {
        x: i32,
        y: i32,
        size: u16,
        icon_id: u16,
        color: u32,
    },
    TextPx {
        x: i32,
        y: i32,
        px_size: u16,
        weight: u8,
        family: u8,
        color: u32,
        text: String,
    },
    PushClip {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
    },
    PopClip,
    Circle {
        cx: i32,
        cy: i32,
        radius: u16,
        color: u32,
    },
    CircleStroke {
        cx: i32,
        cy: i32,
        radius: u16,
        thickness: u8,
        color: u32,
    },
    Line {
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        thickness: u8,
        color: u32,
    },
    TextV6 {
        x: i32,
        y: i32,
        max_w: u16,
        px_size: u16,
        weight: u8,
        family: u8,
        align: u8,
        flags: u8,
        color: u32,
        text: String,
    },
}

fn push_rect_r(out: &mut Vec<u8>, tag: u8, x: i32, y: i32, w: u32, h: u32, radius: u16) {
    out.push(tag);
    out.extend_from_slice(&x.to_le_bytes());
    out.extend_from_slice(&y.to_le_bytes());
    out.extend_from_slice(&w.to_le_bytes());
    out.extend_from_slice(&h.to_le_bytes());
    out.extend_from_slice(&radius.to_le_bytes());
}

fn read_rect_r(r: &mut Reader<'_>) -> Result<(i32, i32, u32, u32, u16), u64> {
    Ok((
        r.read_i32()?,
        r.read_i32()?,
        r.read_u32()?,
        r.read_u32()?,
        r.read_u16()?,
    ))
}

/// Encodes one M90 v5 draw command (`discriminants 7..=12`) into `out`.
pub(super) fn encode_v5_cmd(out: &mut Vec<u8>, cmd: &SceneCmd) -> Result<(), u64> {
    match cmd {
        SceneCmd::RoundedRect {
            x,
            y,
            w,
            h,
            radius,
            color,
        } => {
            push_rect_r(out, CMD_ROUNDED_RECT, *x, *y, *w, *h, *radius);
            out.extend_from_slice(&color.to_le_bytes());
        }
        SceneCmd::RoundedBorder {
            x,
            y,
            w,
            h,
            radius,
            thickness,
            color,
        } => {
            push_rect_r(out, CMD_ROUNDED_BORDER, *x, *y, *w, *h, *radius);
            out.push(*thickness);
            out.extend_from_slice(&color.to_le_bytes());
        }
        SceneCmd::Gradient {
            x,
            y,
            w,
            h,
            radius,
            dir,
            c0,
            c1,
        } => {
            if *dir > GRADIENT_DIR_DIAGONAL {
                return Err(UI_STATUS_INVALID);
            }
            push_rect_r(out, CMD_GRADIENT, *x, *y, *w, *h, *radius);
            out.push(*dir);
            out.extend_from_slice(&c0.to_le_bytes());
            out.extend_from_slice(&c1.to_le_bytes());
        }
        SceneCmd::Shadow {
            x,
            y,
            w,
            h,
            radius,
            elevation,
        } => {
            if *elevation > SHADOW_ELEV_FLOATING {
                return Err(UI_STATUS_INVALID);
            }
            push_rect_r(out, CMD_SHADOW, *x, *y, *w, *h, *radius);
            out.push(*elevation);
        }
        SceneCmd::Icon {
            x,
            y,
            size,
            icon_id,
            color,
        } => {
            out.push(CMD_ICON);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&icon_id.to_le_bytes());
            out.extend_from_slice(&color.to_le_bytes());
        }
        SceneCmd::TextPx {
            x,
            y,
            px_size,
            weight,
            family,
            color,
            text,
        } => {
            if *weight > FONT_WEIGHT_SEMIBOLD || *family > FONT_FAMILY_MONO {
                return Err(UI_STATUS_INVALID);
            }
            out.push(CMD_TEXT_PX);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&px_size.to_le_bytes());
            out.push(*weight);
            out.push(*family);
            out.extend_from_slice(&color.to_le_bytes());
            write_str(out, text, MAX_STR_BYTES)?;
        }
        other => encode_v6_cmd(out, other)?,
    }
    Ok(())
}

/// Decodes one M90 v5 draw command (`discriminants 7..=12`) from `r`.
pub(super) fn decode_v5_cmd(kind: u8, r: &mut Reader<'_>) -> Result<SceneCmd, u64> {
    match kind {
        CMD_ROUNDED_RECT => {
            let (x, y, w, h, radius) = read_rect_r(r)?;
            Ok(SceneCmd::RoundedRect {
                x,
                y,
                w,
                h,
                radius,
                color: r.read_u32()?,
            })
        }
        CMD_ROUNDED_BORDER => {
            let (x, y, w, h, radius) = read_rect_r(r)?;
            Ok(SceneCmd::RoundedBorder {
                x,
                y,
                w,
                h,
                radius,
                thickness: r.read_u8()?,
                color: r.read_u32()?,
            })
        }
        CMD_GRADIENT => {
            let (x, y, w, h, radius) = read_rect_r(r)?;
            let dir = r.read_u8()?;
            if dir > GRADIENT_DIR_DIAGONAL {
                return Err(UI_STATUS_INVALID);
            }
            Ok(SceneCmd::Gradient {
                x,
                y,
                w,
                h,
                radius,
                dir,
                c0: r.read_u32()?,
                c1: r.read_u32()?,
            })
        }
        CMD_SHADOW => {
            let (x, y, w, h, radius) = read_rect_r(r)?;
            let elevation = r.read_u8()?;
            if elevation > SHADOW_ELEV_FLOATING {
                return Err(UI_STATUS_INVALID);
            }
            Ok(SceneCmd::Shadow {
                x,
                y,
                w,
                h,
                radius,
                elevation,
            })
        }
        CMD_ICON => Ok(SceneCmd::Icon {
            x: r.read_i32()?,
            y: r.read_i32()?,
            size: r.read_u16()?,
            icon_id: r.read_u16()?,
            color: r.read_u32()?,
        }),
        CMD_TEXT_PX => {
            let (x, y, px_size) = (r.read_i32()?, r.read_i32()?, r.read_u16()?);
            let (weight, family) = (r.read_u8()?, r.read_u8()?);
            if weight > FONT_WEIGHT_SEMIBOLD || family > FONT_FAMILY_MONO {
                return Err(UI_STATUS_INVALID);
            }
            Ok(SceneCmd::TextPx {
                x,
                y,
                px_size,
                weight,
                family,
                color: r.read_u32()?,
                text: r.read_str(MAX_STR_BYTES)?,
            })
        }
        other => decode_v6_cmd(other, r),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::wire::{decode_scene, encode_scene};

    #[test]
    fn v5_scene_cmds_round_trip_and_reject_invalid() {
        let cmds = vec![
            SceneCmd::RoundedRect {
                x: 10,
                y: 20,
                w: 120,
                h: 60,
                radius: 8,
                color: 0xFF1A_2B3C,
            },
            SceneCmd::RoundedBorder {
                x: 12,
                y: 22,
                w: 116,
                h: 56,
                radius: 6,
                thickness: 2,
                color: 0xFF4D_5E6F,
            },
            SceneCmd::Icon {
                x: 16,
                y: 18,
                size: 24,
                icon_id: 1,
                color: 0xFFFF_AA00,
            },
        ];
        let enc = encode_scene(&[], &cmds).unwrap();
        assert_eq!(decode_scene(&enc).unwrap().1, cmds);
        assert_eq!(decode_scene(&enc[..enc.len() - 1]), Err(UI_STATUS_INVALID));
    }
}
