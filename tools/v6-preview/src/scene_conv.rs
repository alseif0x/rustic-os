// SPDX-License-Identifier: Apache-2.0
//! Converts `rustic_sdk::rbus::Value` scene `(nodes, cmds)` lists into typed
//! `rustic_compositor::wire` structs so host previews exercise the exact Ring-3
//! compositor binary decoder and rasterizer.

use rustic_compositor::wire::{
    FONT_FAMILY_MONO, FONT_FAMILY_SANS, FONT_WEIGHT_BOLD, FONT_WEIGHT_MEDIUM, FONT_WEIGHT_REGULAR,
    GRADIENT_DIR_DIAGONAL, GRADIENT_DIR_HORIZONTAL, GRADIENT_DIR_VERTICAL,
    SHADOW_ELEV_ACTIVE_WINDOW, SHADOW_ELEV_CARD, SHADOW_ELEV_FLOATING, SHADOW_ELEV_WINDOW,
    SceneCmd,
};
use rustic_sdk::rbus::Value;
use rustic_ui::{Rect, Role, SemanticNode};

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
    Role::from_str(raw).unwrap_or(match raw {
        "text" | "status" => Role::Label,
        "input" => Role::TextInput,
        "region" | "dialog" | "canvas" => Role::Container,
        "checkbox" => Role::Button,
        _ => Role::Label,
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
                weight: match u_field(c, "weight") {
                    1 => FONT_WEIGHT_MEDIUM,
                    2 => FONT_WEIGHT_BOLD,
                    _ => FONT_WEIGHT_REGULAR,
                },
                family: match u_field(c, "family") {
                    1 => FONT_FAMILY_MONO,
                    _ => FONT_FAMILY_SANS,
                },
                color: u_field(c, "color") as u32,
                text: s_field(c, "text"),
            },
            _ => continue,
        };
        out.push(cmd);
    }
    out
}
