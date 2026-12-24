// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and 2D draw-command renderer for `/bin/launcher.elf` (Spotlight).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    LauncherState, NODE_BTN_CLOSE, NODE_BTN_LAUNCH, NODE_HEADING, NODE_QUERY, NODE_RESULT_BASE,
    NODE_STATUS, NODE_WINDOW,
};

struct Palette {
    bg: u64,
    panel: u64,
    input: u64,
    row_bg: u64,
    row_sel: u64,
    border: u64,
    accent: u64,
    badge_app: u64,
    badge_pkg: u64,
    badge_file: u64,
    text: u64,
    muted: u64,
    btn_text: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF2_F5FA,
            panel: 0xFFE6_EDF7,
            input: 0xFFFF_FFFF,
            row_bg: 0xFFFF_FFFF,
            row_sel: 0xFFDB_EBFE,
            border: 0xFFB8_C7DC,
            accent: 0xFF25_63EB,
            badge_app: 0xFF1D_4ED8,
            badge_pkg: 0xFF04_7857,
            badge_file: 0xFF0F_766E,
            text: 0xFF0F_172A,
            muted: 0xFF47_5569,
            btn_text: 0xFFFF_FFFF,
        }
    } else {
        Palette {
            bg: 0xFF0F_172A,
            panel: 0xFF1E_293B,
            input: 0xFF0A_101C,
            row_bg: 0xFF16_2032,
            row_sel: 0xFF1E_3A5F,
            border: 0xFF33_4155,
            accent: 0xFF25_63EB,
            badge_app: 0xFF25_63EB,
            badge_pkg: 0xFF05_9669,
            badge_file: 0xFF0D_9488,
            text: 0xFFF8_FAFC,
            muted: 0xFF94_A3B8,
            btn_text: 0xFFFF_FFFF,
        }
    }
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::from(value))),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(color)),
    ])
}

fn cmd_text(x: u64, y: u64, text: &str, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("color"), Value::U64(color)),
    ])
}

fn cmd_text_scaled(x: u64, y: u64, text: &str, color: u64, scale: u64) -> Value {
    Value::Map(vec![
        (
            String::from("kind"),
            Value::Str(String::from("text_scaled")),
        ),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("color"), Value::U64(color)),
        (String::from("scale"), Value::U64(scale)),
    ])
}

pub fn build_scene(state: &LauncherState, win_w: u64, win_h: u64) -> (Vec<Value>, Vec<Value>) {
    let pal = palette_for(&state.theme);
    let cw = win_w.saturating_sub(4).max(360);
    let ch = win_h.saturating_sub(28).max(240);

    let mut cmds = Vec::new();
    let mut nodes = Vec::new();
    let mut children = Vec::new();

    cmds.push(cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg));
    cmds.push(cmd_rect("fill_rect", 0, 0, cw, 78, pal.panel));
    cmds.push(cmd_rect("border", 0, 77, cw, 1, pal.border));

    cmds.push(cmd_text_scaled(14, 5, "Spotlight", pal.text, 2));
    cmds.push(cmd_text(
        172,
        15,
        &fit_line("Alt+Space | Apps, Packages & Files", cw.saturating_sub(186)),
        pal.muted,
    ));
    nodes.push(node(
        NODE_HEADING,
        "heading",
        "SpotlightHeading",
        "Spotlight — Apps, Packages & Files",
        "",
        false,
        (14, 4, cw.saturating_sub(28), 32),
        &[],
        &[],
    ));
    children.push(NODE_HEADING);

    // Search bar input + Launch + Esc buttons
    let close_x = cw.saturating_sub(68);
    let launch_x = close_x.saturating_sub(78);
    let query_w = launch_x.saturating_sub(22).max(160);

    cmds.push(cmd_rect("fill_rect", 14, 42, query_w, 28, pal.input));
    cmds.push(cmd_rect("border", 14, 42, query_w, 28, pal.accent));
    let display_q = if state.query.is_empty() {
        String::from("Search apps, installed packages or files...")
    } else {
        fit_line(&state.query, query_w.saturating_sub(16))
    };
    let q_color = if state.query.is_empty() {
        pal.muted
    } else {
        pal.text
    };
    cmds.push(cmd_text(22, 49, &display_q, q_color));
    nodes.push(node(
        NODE_QUERY,
        "text_input",
        "SpotlightQuery",
        "",
        &state.query,
        true,
        (14, 42, query_w, 28),
        &["focus", "set_value", "submit"],
        &[],
    ));
    children.push(NODE_QUERY);

    cmds.push(cmd_rect("fill_rect", launch_x, 42, 70, 28, pal.accent));
    cmds.push(cmd_text(launch_x + 12, 49, "Open", pal.btn_text));
    nodes.push(node(
        NODE_BTN_LAUNCH,
        "button",
        "LaunchTop",
        "Open",
        "",
        false,
        (launch_x, 42, 70, 28),
        &["focus", "click"],
        &[],
    ));
    children.push(NODE_BTN_LAUNCH);

    cmds.push(cmd_rect("fill_rect", close_x, 42, 54, 28, pal.border));
    cmds.push(cmd_text(close_x + 12, 49, "Esc", pal.text));
    nodes.push(node(
        NODE_BTN_CLOSE,
        "button",
        "CloseSpotlight",
        "Esc",
        "",
        false,
        (close_x, 42, 54, 28),
        &["focus", "click"],
        &[],
    ));
    children.push(NODE_BTN_CLOSE);

    // Filtered result rows
    let row_y0 = 86u64;
    let row_h = 28u64;
    let row_stride = 30u64;
    let row_w = cw.saturating_sub(28);
    let max_rows = ((ch.saturating_sub(116)) / row_stride) as usize;

    for (idx, item) in state.results.iter().take(max_rows).enumerate() {
        let ry = row_y0 + (idx as u64) * row_stride;
        let is_sel = idx == state.selected;
        cmds.push(cmd_rect(
            "fill_rect",
            14,
            ry,
            row_w,
            row_h,
            if is_sel { pal.row_sel } else { pal.row_bg },
        ));
        if is_sel {
            cmds.push(cmd_rect("border", 14, ry, row_w, row_h, pal.accent));
        }
        let badge_bg = match item.badge {
            "APP" => pal.badge_app,
            "PKG" => pal.badge_pkg,
            _ => pal.badge_file,
        };
        cmds.push(cmd_rect("fill_rect", 20, ry + 5, 42, 18, badge_bg));
        cmds.push(cmd_text(25, ry + 6, item.badge, pal.btn_text));

        let label_line = format!("{}  -  {}", item.label, item.detail);
        cmds.push(cmd_text(
            70,
            ry + 6,
            &fit_line(&label_line, row_w.saturating_sub(68)),
            pal.text,
        ));
        let nid = NODE_RESULT_BASE + idx as u64;
        nodes.push(node(
            nid,
            "button",
            &format!("Result:{}:{}", item.badge, item.label),
            &label_line,
            "",
            false,
            (14, ry, row_w, row_h),
            &["focus", "click"],
            &[],
        ));
        children.push(nid);
    }

    // Status bar
    let status_y = ch.saturating_sub(24);
    cmds.push(cmd_rect("fill_rect", 0, status_y, cw, 24, pal.panel));
    cmds.push(cmd_text(
        14,
        status_y + 4,
        &fit_line(&state.status_line, cw.saturating_sub(28)),
        pal.muted,
    ));
    nodes.push(node(
        NODE_STATUS,
        "status_bar",
        "SpotlightStatus",
        &state.status_line,
        "",
        false,
        (0, status_y, cw, 24),
        &[],
        &[],
    ));
    children.push(NODE_STATUS);

    let mut all_nodes = Vec::with_capacity(nodes.len() + 1);
    all_nodes.push(node(
        NODE_WINDOW,
        "window",
        "Spotlight",
        "Quick Spotlight Launcher",
        "",
        false,
        (0, 0, cw, ch),
        &[],
        &children,
    ));
    all_nodes.extend(nodes);
    (all_nodes, cmds)
}
