// SPDX-License-Identifier: Apache-2.0
//! Converts `rustic_sdk::rbus::Value` scene `(nodes, cmds)` and Desktop v6 binary
//! `scene_bin` payloads into typed `rustic_compositor::wire` structs so host previews
//! exercise the exact Ring-3 compositor wire decoder and rasterizer.

use rustic_compositor::wire::{
    FONT_FAMILY_MONO, FONT_FAMILY_SANS, FONT_WEIGHT_BOLD, FONT_WEIGHT_MEDIUM, FONT_WEIGHT_REGULAR,
    FONT_WEIGHT_SEMIBOLD, GRADIENT_DIR_DIAGONAL, GRADIENT_DIR_HORIZONTAL, GRADIENT_DIR_VERTICAL,
    SHADOW_ELEV_ACTIVE_WINDOW, SHADOW_ELEV_CARD, SHADOW_ELEV_FLOATING, SHADOW_ELEV_WINDOW,
    SceneCmd, TEXT_ALIGN_CENTER, TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, TEXT_FLAG_ELLIPSIS,
    decode_scene,
};
use rustic_sdk::rbus::{CallRequest, Value};
use rustic_sdk::ui_kit::encode_cmds_to_binary;
use rustic_ui::{Rect, Role, SemanticNode};

/// Decoded scene payload ready for compositor `SetScene` wire encoding.
#[derive(Clone, Debug)]
pub struct DecodedScene {
    pub nodes: Vec<SemanticNode>,
    pub cmds: Vec<SceneCmd>,
    pub used_scene_bin: bool,
}

fn u_field(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}

fn s_field(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_owned()
}

fn b_field(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn parse_role(raw: &str) -> Role {
    Role::from_str(raw).unwrap_or_else(|| {
        panic!("compositor wire decoder would reject unknown semantic role: '{raw}'")
    })
}

pub fn convert_nodes(raw_nodes: &[Value]) -> Vec<SemanticNode> {
    let mut out = Vec::with_capacity(raw_nodes.len());
    for n in raw_nodes {
        let bounds = Rect::new(
            u_field(n, "x") as i32,
            u_field(n, "y") as i32,
            u_field(n, "w") as u32,
            u_field(n, "h") as u32,
        );
        let mut node = SemanticNode::new(
            u_field(n, "id") as u32,
            parse_role(&s_field(n, "role")),
            s_field(n, "name"),
            bounds,
        );
        node.text = s_field(n, "text");
        node.value = s_field(n, "value");
        node.href = s_field(n, "href");
        node.focused = b_field(n, "focused");
        if let Some(Value::List(acts)) = n.get("actions") {
            for a in acts {
                if let Some(s) = a.as_str() {
                    node.actions.push(s.to_owned());
                }
            }
        }
        if let Some(Value::List(ch)) = n.get("children") {
            for c in ch {
                if let Some(cid) = c.as_u64() {
                    node.children.push(cid as u32);
                }
            }
        }
        out.push(node);
    }
    out
}

pub fn convert_cmds(raw_cmds: &[Value]) -> Vec<SceneCmd> {
    let mut out = Vec::with_capacity(raw_cmds.len());
    for c in raw_cmds {
        let kind = s_field(c, "kind");
        let cmd = match kind.as_str() {
            "fill_rect" => SceneCmd::FillRect {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                w: u_field(c, "w") as u32,
                h: u_field(c, "h") as u32,
                color: u_field(c, "color") as u32,
            },
            "border" => SceneCmd::Border {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                w: u_field(c, "w") as u32,
                h: u_field(c, "h") as u32,
                color: u_field(c, "color") as u32,
            },
            "text" => SceneCmd::Text {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                color: u_field(c, "color") as u32,
                text: s_field(c, "text"),
            },
            "text_scaled" => SceneCmd::TextScaled {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                color: u_field(c, "color") as u32,
                scale: u_field(c, "scale").clamp(1, 8) as u8,
                text: s_field(c, "text"),
            },
            "text_mono" => SceneCmd::TextMono {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                color: u_field(c, "color") as u32,
                text: s_field(c, "text"),
            },
            "rounded_rect" => SceneCmd::RoundedRect {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                w: u_field(c, "w") as u32,
                h: u_field(c, "h") as u32,
                radius: u_field(c, "radius") as u16,
                color: u_field(c, "color") as u32,
            },
            "rounded_border" => SceneCmd::RoundedBorder {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                w: u_field(c, "w") as u32,
                h: u_field(c, "h") as u32,
                radius: u_field(c, "radius") as u16,
                thickness: u_field(c, "thickness").max(1) as u8,
                color: u_field(c, "color") as u32,
            },
            "gradient" => SceneCmd::Gradient {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                w: u_field(c, "w") as u32,
                h: u_field(c, "h") as u32,
                radius: u_field(c, "radius") as u16,
                dir: match u_field(c, "dir") {
                    1 => GRADIENT_DIR_HORIZONTAL,
                    2 => GRADIENT_DIR_DIAGONAL,
                    _ => GRADIENT_DIR_VERTICAL,
                },
                c0: u_field(c, "c0") as u32,
                c1: u_field(c, "c1") as u32,
            },
            "shadow" => SceneCmd::Shadow {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                w: u_field(c, "w") as u32,
                h: u_field(c, "h") as u32,
                radius: u_field(c, "radius") as u16,
                elevation: match u_field(c, "elevation") {
                    1 => SHADOW_ELEV_WINDOW,
                    2 => SHADOW_ELEV_ACTIVE_WINDOW,
                    3 => SHADOW_ELEV_FLOATING,
                    _ => SHADOW_ELEV_CARD,
                },
            },
            "icon" => SceneCmd::Icon {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                size: u_field(c, "size") as u16,
                icon_id: u_field(c, "icon_id") as u16,
                color: u_field(c, "color") as u32,
            },
            "text_px" => SceneCmd::TextPx {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                px_size: u_field(c, "px_size") as u16,
                weight: parse_weight(c),
                family: parse_family(c),
                color: u_field(c, "color") as u32,
                text: s_field(c, "text"),
            },
            "push_clip" => SceneCmd::PushClip {
                x: u_field(c, "x") as i32,
                y: u_field(c, "y") as i32,
                w: u_field(c, "w") as u32,
                h: u_field(c, "h") as u32,
                radius: u_field(c, "radius") as u16,
            },
            "pop_clip" => SceneCmd::PopClip,
            "circle" => SceneCmd::Circle {
                cx: u_field(c, "cx") as i32,
                cy: u_field(c, "cy") as i32,
                radius: u_field(c, "radius") as u16,
                color: u_field(c, "color") as u32,
            },
            "circle_stroke" => SceneCmd::CircleStroke {
                cx: u_field(c, "cx") as i32,
                cy: u_field(c, "cy") as i32,
                radius: u_field(c, "radius") as u16,
                thickness: u_field(c, "thickness").max(1) as u8,
                color: u_field(c, "color") as u32,
            },
            "line" => SceneCmd::Line {
                x0: u_field(c, "x0") as i32,
                y0: u_field(c, "y0") as i32,
                x1: u_field(c, "x1") as i32,
                y1: u_field(c, "y1") as i32,
                thickness: u_field(c, "thickness").max(1) as u8,
                color: u_field(c, "color") as u32,
            },
            "text_v6" => {
                let mut flags = (u_field(c, "flags") as u8) & TEXT_FLAG_ELLIPSIS;
                if b_field(c, "ellipsis") {
                    flags |= TEXT_FLAG_ELLIPSIS;
                }
                SceneCmd::TextV6 {
                    x: u_field(c, "x") as i32,
                    y: u_field(c, "y") as i32,
                    max_w: u_field(c, "max_w") as u16,
                    px_size: u_field(c, "px_size").max(8) as u16,
                    weight: parse_weight(c),
                    family: parse_family(c),
                    align: parse_align(c),
                    flags,
                    color: u_field(c, "color") as u32,
                    text: s_field(c, "text"),
                }
            }
            _ => continue,
        };
        out.push(cmd);
    }
    out
}

fn parse_weight(c: &Value) -> u8 {
    match c.get("weight") {
        Some(Value::U64(1)) => FONT_WEIGHT_MEDIUM,
        Some(Value::U64(2)) => FONT_WEIGHT_BOLD,
        Some(Value::U64(3)) => FONT_WEIGHT_SEMIBOLD,
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("medium") => FONT_WEIGHT_MEDIUM,
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("bold") => FONT_WEIGHT_BOLD,
        Some(Value::Str(s))
            if s.eq_ignore_ascii_case("semibold") || s.eq_ignore_ascii_case("semi_bold") =>
        {
            FONT_WEIGHT_SEMIBOLD
        }
        _ => FONT_WEIGHT_REGULAR,
    }
}

fn parse_family(c: &Value) -> u8 {
    match c.get("family").or_else(|| c.get("font")) {
        Some(Value::U64(1)) => FONT_FAMILY_MONO,
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("mono") => FONT_FAMILY_MONO,
        _ => FONT_FAMILY_SANS,
    }
}

fn parse_align(c: &Value) -> u8 {
    match c.get("align") {
        Some(Value::U64(1)) => TEXT_ALIGN_CENTER,
        Some(Value::U64(2)) => TEXT_ALIGN_RIGHT,
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("center") => TEXT_ALIGN_CENTER,
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("right") => TEXT_ALIGN_RIGHT,
        _ => TEXT_ALIGN_LEFT,
    }
}

/// Decodes a Desktop v6 binary `scene_bin` buffer (`[cmd_count: u32 LE || cmds...]`) into typed
/// `SceneCmd`s via the exact compositor wire decoder.
pub fn decode_scene_bin(scene_bin: &[u8]) -> Result<Vec<SceneCmd>, u64> {
    let mut payload = Vec::with_capacity(4 + scene_bin.len());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(scene_bin);
    decode_scene(&payload).map(|(_, cmds)| cmds)
}

/// Converts a scene payload that may provide either `scene_bin` or legacy map `cmds`,
/// asserting that `scene_bin` (when provided) decodes cleanly with `> 0` draw commands.
pub fn convert_scene_payload(
    label: &str,
    raw_nodes: &[Value],
    raw_cmds: Option<&[Value]>,
    scene_bin: Option<&[u8]>,
) -> DecodedScene {
    let nodes = convert_nodes(raw_nodes);
    let (cmds, used_scene_bin) = if let Some(bin) = scene_bin {
        let decoded = decode_scene_bin(bin).unwrap_or_else(|err| {
            panic!(
                "scene_bin decode failed for {label}: status={err} (len={})",
                bin.len()
            )
        });
        assert!(
            !decoded.is_empty(),
            "scene_bin for {label} decoded cleanly but produced 0 draw commands"
        );
        (decoded, true)
    } else if let Some(list) = raw_cmds {
        let decoded = convert_cmds(list);
        assert!(
            !decoded.is_empty(),
            "legacy cmds for {label} produced 0 draw commands"
        );
        (decoded, false)
    } else {
        panic!("scene payload for {label} provided neither scene_bin nor cmds");
    };
    assert!(
        !nodes.is_empty(),
        "scene payload for {label} produced 0 semantic nodes"
    );
    DecodedScene {
        nodes,
        cmds,
        used_scene_bin,
    }
}

/// Round-trips `(raw_nodes, raw_cmds)` through `rustic_sdk::ui_kit::encode_cmds_to_binary`
/// and the compositor's binary `decode_scene_bin` decoder (matching the runtime `scene_bin` path
/// used by `desktop-term` and `sysmon`).
pub fn convert_via_scene_bin(label: &str, raw_nodes: &[Value], raw_cmds: &[Value]) -> DecodedScene {
    let bin = encode_cmds_to_binary(raw_cmds);
    let decoded = convert_scene_payload(label, raw_nodes, None, Some(&bin));
    assert!(decoded.used_scene_bin);
    decoded
}

/// Extracts and decodes a `ui.set_scene` [`CallRequest`] supporting both binary `scene_bin`
/// and legacy `cmds` payloads. When `require_binary` is `true`, panics if `scene_bin` is absent.
pub fn decode_set_scene_request(
    label: &str,
    req: &CallRequest,
    require_binary: bool,
) -> DecodedScene {
    let raw_nodes = req
        .arg("nodes")
        .and_then(Value::as_list)
        .unwrap_or_else(|| panic!("ui.set_scene for {label} missing `nodes` list"));
    let scene_bin = match req.arg("scene_bin") {
        Some(Value::Bytes(bytes)) => Some(bytes.as_slice()),
        Some(other) => panic!("ui.set_scene for {label} had non-bytes `scene_bin`: {other:?}"),
        None => None,
    };
    if require_binary {
        assert!(
            scene_bin.is_some(),
            "ui.set_scene for {label} MUST emit binary `scene_bin`"
        );
    }
    let raw_cmds = req.arg("cmds").and_then(Value::as_list);
    convert_scene_payload(label, raw_nodes, raw_cmds, scene_bin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_compositor::wire::encode_scene;
    use rustic_sdk::ui_kit::set_scene_binary_request;

    #[test]
    fn converts_v6_map_cmds_and_decodes_scene_bin() {
        let s = |v: &str| Value::Str(String::from(v));
        let map_cmds = vec![
            Value::Map(vec![
                (String::from("kind"), s("push_clip")),
                (String::from("x"), Value::U64(4)),
                (String::from("y"), Value::U64(8)),
                (String::from("w"), Value::U64(200)),
                (String::from("h"), Value::U64(100)),
                (String::from("radius"), Value::U64(10)),
            ]),
            Value::Map(vec![
                (String::from("kind"), s("circle")),
                (String::from("cx"), Value::U64(30)),
                (String::from("cy"), Value::U64(40)),
                (String::from("radius"), Value::U64(12)),
                (String::from("color"), Value::U64(0xFF35_84E4)),
            ]),
            Value::Map(vec![
                (String::from("kind"), s("circle_stroke")),
                (String::from("cx"), Value::U64(60)),
                (String::from("cy"), Value::U64(40)),
                (String::from("radius"), Value::U64(12)),
                (String::from("thickness"), Value::U64(2)),
                (String::from("color"), Value::U64(0xFFFF_FFFF)),
            ]),
            Value::Map(vec![
                (String::from("kind"), s("line")),
                (String::from("x0"), Value::U64(10)),
                (String::from("y0"), Value::U64(10)),
                (String::from("x1"), Value::U64(90)),
                (String::from("y1"), Value::U64(60)),
                (String::from("thickness"), Value::U64(2)),
                (String::from("color"), Value::U64(0xFFAA_BBCC)),
            ]),
            Value::Map(vec![
                (String::from("kind"), s("text_v6")),
                (String::from("x"), Value::U64(16)),
                (String::from("y"), Value::U64(20)),
                (String::from("max_w"), Value::U64(150)),
                (String::from("px_size"), Value::U64(14)),
                (String::from("weight"), Value::U64(3)),
                (String::from("align"), Value::U64(1)),
                (String::from("flags"), Value::U64(1)),
                (String::from("color"), Value::U64(0xFFFF_FFFF)),
                (String::from("text"), s("Preview v6")),
            ]),
            Value::Map(vec![(String::from("kind"), s("pop_clip"))]),
        ];
        let root_node = vec![Value::Map(vec![
            (String::from("id"), Value::U64(0)),
            (String::from("role"), s("window")),
            (String::from("name"), s("Test")),
            (String::from("x"), Value::U64(0)),
            (String::from("y"), Value::U64(0)),
            (String::from("w"), Value::U64(200)),
            (String::from("h"), Value::U64(100)),
        ])];
        let cmds = convert_cmds(&map_cmds);
        assert_eq!(cmds.len(), 6);
        let full = encode_scene(&[], &cmds).unwrap();
        let decoded = convert_scene_payload("test", &root_node, None, Some(&full[4..]));
        assert!(decoded.used_scene_bin);
        assert_eq!(decoded.cmds, cmds);

        let req = set_scene_binary_request(1, root_node, full[4..].to_vec());
        let from_req = decode_set_scene_request("req_test", &req, true);
        assert!(from_req.used_scene_bin);
        assert_eq!(from_req.cmds, cmds);
    }

    #[test]
    fn sdk_uikit_binary_scene_roundtrips_through_compositor_wire_decoder() {
        use rustic_sdk::ui_kit::{
            AccentKind, FAMILY_SANS, SceneBuilder, TEXT_ALIGN_CENTER, ThemePack, ThemePalette,
            WEIGHT_SEMIBOLD, icon,
        };
        let pal = ThemePalette::for_pack(ThemePack::Obsidian, AccentKind::Azure);
        let mut sb = SceneBuilder::new_binary();
        sb.push_clip(4, 8, 320, 200, 12);
        sb.rounded_rect(8, 12, 300, 48, 10, pal.bg_surface);
        sb.rounded_border(8, 12, 300, 48, 10, 1, pal.border_subtle);
        sb.icon(20, 24, 18, icon::WIFI_4, pal.accent);
        sb.circle(280, 36, 10, pal.accent);
        sb.circle_stroke(280, 36, 10, 2, 0xFFFF_FFFF);
        sb.line(16, 68, 296, 68, 1, pal.border_subtle);
        sb.text_v6(
            48,
            26,
            200,
            14,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_CENTER,
            true,
            pal.text_primary,
            "Wi-Fi Auto-Connect",
        );
        sb.pop_clip();
        let (_nodes, bin) = sb.finish_binary("WireV6Test", 360, 240);
        let decoded =
            decode_scene_bin(&bin).expect("SDK scene_bin must decode cleanly in compositor");
        assert_eq!(decoded.len(), 9);
        assert!(matches!(decoded[0], SceneCmd::PushClip { radius: 12, .. }));
        assert!(matches!(decoded[4], SceneCmd::Circle { radius: 10, .. }));
        assert!(matches!(
            decoded[5],
            SceneCmd::CircleStroke {
                radius: 10,
                thickness: 2,
                ..
            }
        ));
        assert!(matches!(decoded[6], SceneCmd::Line { thickness: 1, .. }));
        assert!(matches!(
            decoded[7],
            SceneCmd::TextV6 {
                weight: 3,
                align: 1,
                flags: 1,
                ..
            }
        ));
        assert!(matches!(decoded[8], SceneCmd::PopClip));
    }
}
