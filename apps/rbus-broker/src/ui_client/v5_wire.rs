// SPDX-License-Identifier: Apache-2.0
//! M90 v5 extended scene draw-command wire constants and binary encoder for `rbus-broker`
//! (must stay bit-for-bit aligned with `apps/compositor/src/wire/v5_scene.rs`).

use alloc::vec::Vec;

use rustic_rbus::RBusError;

use super::v6_wire::{FONT_WEIGHT_SEMIBOLD, encode_v6_scene_cmd};
use super::{MAX_STR_BYTES, UiCallError, UiSceneCmd, write_str};

/// M90 v5 scene draw-command discriminants (`7..=12`, backwards-compatible with `1..=6`).
pub const CMD_ROUNDED_RECT: u8 = 7;
pub const CMD_ROUNDED_BORDER: u8 = 8;
pub const CMD_GRADIENT: u8 = 9;
pub const CMD_SHADOW: u8 = 10;
pub const CMD_ICON: u8 = 11;
pub const CMD_TEXT_PX: u8 = 12;

/// Linear gradient direction wire codes for [`UiSceneCmd::Gradient`].
pub const GRADIENT_DIR_VERTICAL: u8 = 0;
pub const GRADIENT_DIR_HORIZONTAL: u8 = 1;
pub const GRADIENT_DIR_DIAGONAL: u8 = 2;

/// Drop shadow elevation wire codes for [`UiSceneCmd::Shadow`].
pub const SHADOW_ELEV_CARD: u8 = 0;
pub const SHADOW_ELEV_WINDOW: u8 = 1;
pub const SHADOW_ELEV_ACTIVE_WINDOW: u8 = 2;
pub const SHADOW_ELEV_FLOATING: u8 = 3;

/// Typographic weight wire codes for [`UiSceneCmd::TextPx`].
pub const FONT_WEIGHT_REGULAR: u8 = 0;
pub const FONT_WEIGHT_MEDIUM: u8 = 1;
pub const FONT_WEIGHT_BOLD: u8 = 2;

/// Font family wire codes for [`UiSceneCmd::TextPx`].
pub const FONT_FAMILY_SANS: u8 = 0;
pub const FONT_FAMILY_MONO: u8 = 1;

/// Encodes one M90 v5 draw command (`discriminants 7..=12`) into `out`.
pub(super) fn encode_v5_scene_cmd(out: &mut Vec<u8>, cmd: &UiSceneCmd) -> Result<(), UiCallError> {
    match cmd {
        UiSceneCmd::RoundedRect {
            x,
            y,
            w,
            h,
            radius,
            color,
        } => {
            out.push(CMD_ROUNDED_RECT);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
            out.extend_from_slice(&color.to_le_bytes());
            Ok(())
        }
        UiSceneCmd::RoundedBorder {
            x,
            y,
            w,
            h,
            radius,
            thickness,
            color,
        } => {
            out.push(CMD_ROUNDED_BORDER);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
            out.push(*thickness);
            out.extend_from_slice(&color.to_le_bytes());
            Ok(())
        }
        UiSceneCmd::Gradient {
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
                return Err(UiCallError::new(RBusError::Invalid, "invalid_dir"));
            }
            out.push(CMD_GRADIENT);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
            out.push(*dir);
            out.extend_from_slice(&c0.to_le_bytes());
            out.extend_from_slice(&c1.to_le_bytes());
            Ok(())
        }
        UiSceneCmd::Shadow {
            x,
            y,
            w,
            h,
            radius,
            elevation,
        } => {
            if *elevation > SHADOW_ELEV_FLOATING {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_elevation"));
            }
            out.push(CMD_SHADOW);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&radius.to_le_bytes());
            out.push(*elevation);
            Ok(())
        }
        UiSceneCmd::Icon {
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
            Ok(())
        }
        UiSceneCmd::TextPx {
            x,
            y,
            px_size,
            weight,
            family,
            color,
            text,
        } => {
            if *weight > FONT_WEIGHT_SEMIBOLD {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_weight"));
            }
            if *family > FONT_FAMILY_MONO {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_family"));
            }
            out.push(CMD_TEXT_PX);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&px_size.to_le_bytes());
            out.push(*weight);
            out.push(*family);
            out.extend_from_slice(&color.to_le_bytes());
            write_str(out, text, MAX_STR_BYTES)?;
            Ok(())
        }
        other => encode_v6_scene_cmd(out, other),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;
    use crate::ui_client::encode_scene_payload;

    #[test]
    fn v5_scene_encoding_matches_compositor_golden_bytes() {
        let cmds = vec![
            UiSceneCmd::RoundedRect {
                x: 10,
                y: 20,
                w: 120,
                h: 60,
                radius: 8,
                color: 0xFF1A_2B3C,
            },
            UiSceneCmd::RoundedBorder {
                x: 12,
                y: 22,
                w: 116,
                h: 56,
                radius: 6,
                thickness: 2,
                color: 0xFF4D_5E6F,
            },
            UiSceneCmd::Gradient {
                x: 0,
                y: 0,
                w: 200,
                h: 100,
                radius: 12,
                dir: GRADIENT_DIR_DIAGONAL,
                c0: 0xFF10_2030,
                c1: 0xFF40_5060,
            },
            UiSceneCmd::Shadow {
                x: 24,
                y: 32,
                w: 180,
                h: 90,
                radius: 10,
                elevation: SHADOW_ELEV_ACTIVE_WINDOW,
            },
            UiSceneCmd::Icon {
                x: 16,
                y: 18,
                size: 24,
                icon_id: 1,
                color: 0xFFFF_AA00,
            },
            UiSceneCmd::TextPx {
                x: 30,
                y: 40,
                px_size: 18,
                weight: FONT_WEIGHT_BOLD,
                family: FONT_FAMILY_MONO,
                color: 0xFFEE_EEFF,
                text: String::from("Aurora v5"),
            },
        ];

        let encoded = encode_scene_payload(&[], &cmds).unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(&0u32.to_le_bytes()); // 0 nodes
        expected.extend_from_slice(&6u32.to_le_bytes()); // 6 cmds
        // 1. RoundedRect (23 bytes)
        expected.push(CMD_ROUNDED_RECT);
        expected.extend_from_slice(&10i32.to_le_bytes());
        expected.extend_from_slice(&20i32.to_le_bytes());
        expected.extend_from_slice(&120u32.to_le_bytes());
        expected.extend_from_slice(&60u32.to_le_bytes());
        expected.extend_from_slice(&8u16.to_le_bytes());
        expected.extend_from_slice(&0xFF1A_2B3Cu32.to_le_bytes());
        // 2. RoundedBorder (24 bytes)
        expected.push(CMD_ROUNDED_BORDER);
        expected.extend_from_slice(&12i32.to_le_bytes());
        expected.extend_from_slice(&22i32.to_le_bytes());
        expected.extend_from_slice(&116u32.to_le_bytes());
        expected.extend_from_slice(&56u32.to_le_bytes());
        expected.extend_from_slice(&6u16.to_le_bytes());
        expected.push(2);
        expected.extend_from_slice(&0xFF4D_5E6Fu32.to_le_bytes());
        // 3. Gradient (28 bytes)
        expected.push(CMD_GRADIENT);
        expected.extend_from_slice(&0i32.to_le_bytes());
        expected.extend_from_slice(&0i32.to_le_bytes());
        expected.extend_from_slice(&200u32.to_le_bytes());
        expected.extend_from_slice(&100u32.to_le_bytes());
        expected.extend_from_slice(&12u16.to_le_bytes());
        expected.push(GRADIENT_DIR_DIAGONAL);
        expected.extend_from_slice(&0xFF10_2030u32.to_le_bytes());
        expected.extend_from_slice(&0xFF40_5060u32.to_le_bytes());
        // 4. Shadow (20 bytes)
        expected.push(CMD_SHADOW);
        expected.extend_from_slice(&24i32.to_le_bytes());
        expected.extend_from_slice(&32i32.to_le_bytes());
        expected.extend_from_slice(&180u32.to_le_bytes());
        expected.extend_from_slice(&90u32.to_le_bytes());
        expected.extend_from_slice(&10u16.to_le_bytes());
        expected.push(SHADOW_ELEV_ACTIVE_WINDOW);
        // 5. Icon (17 bytes)
        expected.push(CMD_ICON);
        expected.extend_from_slice(&16i32.to_le_bytes());
        expected.extend_from_slice(&18i32.to_le_bytes());
        expected.extend_from_slice(&24u16.to_le_bytes());
        expected.extend_from_slice(&1u16.to_le_bytes());
        expected.extend_from_slice(&0xFFFF_AA00u32.to_le_bytes());
        // 6. TextPx (19 + 9 = 28 bytes)
        expected.push(CMD_TEXT_PX);
        expected.extend_from_slice(&30i32.to_le_bytes());
        expected.extend_from_slice(&40i32.to_le_bytes());
        expected.extend_from_slice(&18u16.to_le_bytes());
        expected.push(FONT_WEIGHT_BOLD);
        expected.push(FONT_FAMILY_MONO);
        expected.extend_from_slice(&0xFFEE_EEFFu32.to_le_bytes());
        expected.extend_from_slice(&9u16.to_le_bytes());
        expected.extend_from_slice(b"Aurora v5");

        assert_eq!(encoded, expected);
    }

    #[test]
    fn v5_scene_encoder_rejects_invalid_enum_codes() {
        assert_eq!(
            encode_scene_payload(
                &[],
                &[UiSceneCmd::Gradient {
                    x: 0,
                    y: 0,
                    w: 10,
                    h: 10,
                    radius: 0,
                    dir: 3,
                    c0: 0,
                    c1: 0,
                }],
            ),
            Err(UiCallError::new(RBusError::Invalid, "invalid_dir"))
        );
        assert_eq!(
            encode_scene_payload(
                &[],
                &[UiSceneCmd::Shadow {
                    x: 0,
                    y: 0,
                    w: 10,
                    h: 10,
                    radius: 4,
                    elevation: 4,
                }],
            ),
            Err(UiCallError::new(RBusError::Invalid, "invalid_elevation"))
        );
        assert!(
            encode_scene_payload(
                &[],
                &[UiSceneCmd::TextPx {
                    x: 0,
                    y: 0,
                    px_size: 13,
                    weight: FONT_WEIGHT_SEMIBOLD,
                    family: 0,
                    color: 0,
                    text: String::from("x"),
                }],
            )
            .is_ok()
        );
        assert_eq!(
            encode_scene_payload(
                &[],
                &[UiSceneCmd::TextPx {
                    x: 0,
                    y: 0,
                    px_size: 13,
                    weight: 4,
                    family: 0,
                    color: 0,
                    text: String::from("x"),
                }],
            ),
            Err(UiCallError::new(RBusError::Invalid, "invalid_weight"))
        );
        assert_eq!(
            encode_scene_payload(
                &[],
                &[UiSceneCmd::TextPx {
                    x: 0,
                    y: 0,
                    px_size: 13,
                    weight: 0,
                    family: 2,
                    color: 0,
                    text: String::from("x"),
                }],
            ),
            Err(UiCallError::new(RBusError::Invalid, "invalid_family"))
        );
    }
}
