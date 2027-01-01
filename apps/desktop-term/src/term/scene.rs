// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 Ghostty/Omarchy-grade semantic tree, `30dp` top tab strip, `ThemePack`
//! `TerminalPalette` ANSI-16 color mapping, clipped scrollable canvas, and coalesced
//! VT100/256-color/TrueColor display-list encoder for `/bin/desktop-term.elf`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::{
    rbus::{CallRequest, Value},
    ui_kit::{
        FAMILY_MONO, FAMILY_SANS, RADIUS_SM, SceneBuilder, ScrollState, TEXT_ALIGN_LEFT,
        TYPE_CAPTION, TYPE_MONO, TYPE_SMALL, TerminalPalette, ThemePalette, UiRect, WEIGHT_MEDIUM,
        WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, encode_cmds_to_binary, icon,
        set_scene_binary_request, text_width,
    },
};

use crate::vt100::{ANSI_16, Cell, DEFAULT_BG, DEFAULT_FG, Vt100Screen};

use super::tabs::{NODE_TAB_BASE, NODE_TAB_CLOSE_BASE, NODE_TAB_NEW};
use super::{CHAR_WIDTH, PROMPT_NODE_ID, PROMPT_PREFIX, PTY_STRIP_HEIGHT, TermState, selection};

/// Minimal clean `30dp` top tab strip height.
pub(super) const TAB_STRIP_H: u64 = 30;
/// Clean `12dp` inner canvas padding (left/right & top/bottom).
pub(super) const CANVAS_PAD_X: u64 = 12;
pub(super) const CANVAS_PAD_Y: u64 = 12;
/// Top Y coordinate of row 0 in shell mode (`30 + 12 = 42dp`).
pub(super) const CANVAS_TOP_Y: u64 = TAB_STRIP_H + CANVAS_PAD_Y;
/// Top Y coordinate of row 0 in attached PTY mode (`30 + 26 + 6 = 62dp`).
pub(super) const PTY_CANVAS_TOP_Y: u64 = TAB_STRIP_H + (PTY_STRIP_HEIGHT as u64) + 10;
/// Crisp `19dp` visual row pitch paired with `13dp` `JetBrainsMonoNL`.
pub(super) const VISUAL_ROW_H: u64 = 19;

/// Safety cap on draw commands per `scene_bin` frame (eliminates legacy 260-cmd truncation on
/// `2560×1600` colorful multi-span screens while bounding worst-case allocation).
const MAX_SCENE_CMDS: usize = 2048;

struct TermVisuals {
    pal: ThemePalette,
    tp: TerminalPalette,
    prompt_fg: u32,
}

impl TermVisuals {
    fn from_state(state: &TermState) -> Self {
        let pal = state.shell_theme.palette();
        let tp = state.terminal_palette();
        Self {
            prompt_fg: pal.accent,
            pal,
            tp,
        }
    }

    fn map_fg(&self, raw: u32) -> u32 {
        if raw == DEFAULT_FG {
            return self.tp.fg;
        }
        if raw == DEFAULT_BG {
            return self.tp.bg;
        }
        for (i, &c) in ANSI_16.iter().enumerate() {
            if raw == c {
                return self.tp.ansi[i];
            }
        }
        raw
    }

    fn map_bg(&self, raw: u32) -> Option<u32> {
        if raw == DEFAULT_BG {
            return None;
        }
        if raw == DEFAULT_FG {
            return Some(self.tp.fg);
        }
        for (i, &c) in ANSI_16.iter().enumerate() {
            if raw == c {
                return Some(self.tp.ansi[i]);
            }
        }
        Some(raw)
    }
}

/// Returns the visible shell lines currently displayed in the terminal canvas viewport.
pub(super) fn visible_shell_slice(state: &TermState) -> &[String] {
    let visible = state.visible_lines();
    let vis_cap = visual_shell_output_rows(state.client_h);
    if visible.len() > vis_cap && state.scroll_offset == 0 {
        &visible[visible.len() - vis_cap..]
    } else {
        visible
    }
}

fn visual_shell_output_rows(client_h: u32) -> usize {
    let inner_h = u64::from(client_h).saturating_sub(TAB_STRIP_H + CANVAS_PAD_Y * 2);
    let total_rows = (inner_h / VISUAL_ROW_H).max(2) as usize;
    total_rows.saturating_sub(1).max(1)
}

fn semantic_document_node(
    title: &str,
    bounds: (u64, u64, u64, u64),
    children: Vec<Value>,
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(0)),
        (String::from("role"), Value::Str(String::from("document"))),
        (String::from("name"), Value::Str(String::from(title))),
        (String::from("text"), Value::Str(String::new())),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(true)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(vec![
                Value::Str(String::from("focus")),
                Value::Str(String::from("click")),
                Value::Str(String::from("drag")),
                Value::Str(String::from("key")),
                Value::Str(String::from("tab_capture")),
            ]),
        ),
        (String::from("children"), Value::List(children)),
    ])
}

fn semantic_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::new())),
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
                    .map(|a| Value::Str(String::from(*a)))
                    .collect(),
            ),
        ),
        (String::from("children"), Value::List(Vec::new())),
    ])
}

fn draw_mono(sb: &mut SceneBuilder, x: u64, y: u64, weight: u64, color: u32, text: &str) {
    if !text.is_empty() {
        sb.text_px(
            x,
            center_text_y(y, VISUAL_ROW_H, TYPE_MONO),
            TYPE_MONO,
            weight,
            FAMILY_MONO,
            color,
            text,
        );
    }
}

/// Renders the minimal clean `30dp` top tab strip with active tab pill, close `×`, and `+` button.
/// Returns semantic tab nodes to be appended without disturbing `nodes[0..=2]` or trailing prompt.
fn render_tab_strip(
    state: &TermState,
    sb: &mut SceneBuilder,
    vis: &TermVisuals,
    cw: u64,
) -> Vec<Value> {
    let mut tab_nodes = Vec::new();
    sb.fill_rect(0, 0, cw, TAB_STRIP_H, vis.pal.bg_sidebar);
    sb.fill_rect(0, TAB_STRIP_H - 1, cw, 1, vis.pal.border_subtle);

    let metas = state.tab_metas();
    let count = metas.len().max(1) as u64;
    let new_btn_w = 24u64;
    let avail_w = cw.saturating_sub(new_btn_w + 18);
    let tab_w = (avail_w / count).clamp(64, 168);
    let mut cx = 6u64;

    for meta in &metas {
        if cx + 48 > cw.saturating_sub(new_btn_w + 8) {
            break;
        }
        let w = tab_w.min(cw.saturating_sub(cx + new_btn_w + 10));
        let tab_y = 3u64;
        let tab_h = TAB_STRIP_H - 4;
        let label_band_h = tab_h.saturating_sub(3);

        if meta.active {
            sb.rounded_rect(cx, tab_y, w, tab_h + 1, RADIUS_SM, vis.tp.bg);
            sb.rounded_rect(
                cx + 10,
                TAB_STRIP_H.saturating_sub(3),
                w.saturating_sub(20).max(12),
                2,
                1,
                vis.pal.accent,
            );
        } else {
            sb.fill_rect(
                cx + w.saturating_sub(1),
                tab_y + 5,
                1,
                tab_h.saturating_sub(10),
                vis.pal.border_subtle,
            );
        }

        let icon_fg = if meta.active {
            vis.pal.accent
        } else {
            vis.pal.text_muted
        };
        let label_fg = if meta.active {
            vis.pal.text_primary
        } else {
            vis.pal.text_secondary
        };
        let weight = if meta.active {
            WEIGHT_SEMIBOLD
        } else {
            WEIGHT_REGULAR
        };

        sb.icon(
            cx + 8,
            tab_y + label_band_h.saturating_sub(12) / 2,
            12,
            icon::TERMINAL,
            icon_fg,
        );

        let show_close = w >= 72;
        let close_reserve = if show_close { 20u64 } else { 6u64 };
        let label_x = cx + 25;
        let label_w = w.saturating_sub(25 + close_reserve);
        if label_w >= 8 {
            sb.text_v6(
                label_x,
                center_text_y(tab_y, label_band_h, TYPE_SMALL),
                label_w.min(u64::from(u16::MAX)) as u16,
                TYPE_SMALL,
                weight,
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                label_fg,
                &meta.label,
            );
        }

        let tab_name = format!("tab_{}", meta.index);
        let hit_w = if show_close {
            w.saturating_sub(20).max(24)
        } else {
            w
        };
        tab_nodes.push(semantic_node(
            NODE_TAB_BASE + meta.index as u64,
            "button",
            &tab_name,
            &meta.label,
            false,
            (cx, tab_y, hit_w, tab_h),
            &["click"],
        ));

        if show_close {
            let close_x = cx + w.saturating_sub(19);
            let close_y = tab_y + label_band_h.saturating_sub(16) / 2;
            sb.icon(
                close_x + 3,
                tab_y + label_band_h.saturating_sub(10) / 2,
                10,
                icon::CLOSE,
                vis.pal.text_muted,
            );
            let close_name = format!("tab_close_{}", meta.index);
            tab_nodes.push(semantic_node(
                NODE_TAB_CLOSE_BASE + meta.index as u64,
                "button",
                &close_name,
                "Close Tab",
                false,
                (close_x, close_y, 16, 16),
                &["click"],
            ));
        }

        cx = cx.saturating_add(w + 4);
    }

    // Compact `+` new tab button.
    let plus_x = cx.min(cw.saturating_sub(new_btn_w + 6));
    let plus_y = 4u64;
    let plus_h = 22u64;
    sb.rounded_rect(
        plus_x,
        plus_y,
        new_btn_w,
        plus_h,
        RADIUS_SM,
        vis.pal.bg_elevated,
    );
    sb.icon(
        plus_x + new_btn_w.saturating_sub(12) / 2,
        plus_y + plus_h.saturating_sub(12) / 2,
        12,
        icon::PLUS,
        vis.pal.text_secondary,
    );
    tab_nodes.push(semantic_node(
        NODE_TAB_NEW,
        "button",
        "tab_new",
        "New Tab",
        false,
        (plus_x, plus_y, new_btn_w, plus_h),
        &["click"],
    ));

    tab_nodes
}

/// Emits coalesced colored spans (`fill_rect` for non-default backgrounds, `text_px` mono for
/// consecutive runs sharing `(fg, bg, bold, underline)`, plus underline bars) mapped through the
/// active `ThemePack::terminal_palette()`.
fn emit_row_spans(cells: &[Cell], y: u64, vis: &TermVisuals, sb: &mut SceneBuilder) {
    let mut col = 0usize;
    while col < cells.len() && sb.cmd_count() + 3 < MAX_SCENE_CMDS {
        let (fg, bg) = cells[col].resolved_colors();
        let bold = cells[col].bold;
        let underline = cells[col].underline;

        if cells[col].ch == ' ' && bg == DEFAULT_BG && !underline {
            col += 1;
            continue;
        }

        let start = col;
        let mut run = String::new();
        while col < cells.len() {
            let (cfg, cbg) = cells[col].resolved_colors();
            if cfg != fg
                || cbg != bg
                || cells[col].bold != bold
                || cells[col].underline != underline
            {
                break;
            }
            if cells[col].ch == ' ' && bg == DEFAULT_BG && !underline {
                let next_is_space = cells
                    .get(col + 1)
                    .is_none_or(|n| n.ch == ' ' && n.resolved_colors().1 == DEFAULT_BG);
                if next_is_space {
                    break;
                }
            }
            run.push(cells[col].ch);
            col += 1;
        }

        let span_cols = (col - start) as u64;
        if span_cols == 0 {
            continue;
        }
        let x = CANVAS_PAD_X + (start as u64) * u64::from(CHAR_WIDTH);
        let w = span_cols * u64::from(CHAR_WIDTH);
        let resolved_fg = vis.map_fg(fg);
        if let Some(resolved_bg) = vis.map_bg(bg) {
            sb.fill_rect(x, y, w, VISUAL_ROW_H, resolved_bg);
        }
        if !run.trim().is_empty() {
            let wt = if bold { WEIGHT_MEDIUM } else { WEIGHT_REGULAR };
            draw_mono(sb, x, y, wt, resolved_fg, &run);
        }
        if underline {
            sb.fill_rect(x, y + VISUAL_ROW_H - 2, w, 1, resolved_fg);
        }
    }
}

/// Renders one ANSI-styled shell line by feeding it into a 1-row [`Vt100Screen`].
fn emit_styled_line(
    styled: &str,
    max_cols: usize,
    y: u64,
    vis: &TermVisuals,
    sb: &mut SceneBuilder,
) {
    if !styled.contains('\x1b') {
        if let Some(rest) = styled.strip_prefix(PROMPT_PREFIX) {
            if sb.cmd_count() + 2 <= MAX_SCENE_CMDS {
                let prefix_len = PROMPT_PREFIX.chars().count();
                let prefix_fit: String = PROMPT_PREFIX.chars().take(max_cols).collect();
                draw_mono(
                    sb,
                    CANVAS_PAD_X,
                    y,
                    WEIGHT_MEDIUM,
                    vis.prompt_fg,
                    &prefix_fit,
                );
                let rest_cap = max_cols.saturating_sub(prefix_len);
                if !rest.is_empty() && rest_cap > 0 {
                    let rest_fit: String = rest.chars().take(rest_cap).collect();
                    let rx = CANVAS_PAD_X + (prefix_len as u64) * u64::from(CHAR_WIDTH);
                    draw_mono(sb, rx, y, WEIGHT_REGULAR, vis.tp.fg, &rest_fit);
                }
            }
        } else if !styled.is_empty() && sb.cmd_count() < MAX_SCENE_CMDS {
            let fit: String = styled.chars().take(max_cols).collect();
            draw_mono(sb, CANVAS_PAD_X, y, WEIGHT_REGULAR, vis.tp.fg, &fit);
        }
        return;
    }
    let mut row_vt = Vt100Screen::new(max_cols.max(16), 4);
    row_vt.feed_str(styled);
    if let Some(cells) = row_vt.active_grid().first() {
        emit_row_spans(cells, y, vis, sb);
    }
}

pub fn encode_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    if state.active_pty.is_some() {
        return encode_pty_vt_scene(state);
    }
    encode_shell_scene(state)
}

fn encode_pty_vt_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    let vis = TermVisuals::from_state(state);
    let cw = u64::from(state.client_w);
    let ch = u64::from(state.client_h);
    let inner_w = cw
        .saturating_sub(CANVAS_PAD_X * 2)
        .max(u64::from(CHAR_WIDTH));
    let rows = state.vt.rows();
    let cols = state.vt.cols();

    let mut sb = SceneBuilder::new();
    // Canvas background MUST be cmds[0] matching `ThemePack::terminal_palette().bg`.
    sb.fill_rect(0, 0, cw, ch, vis.tp.bg);

    let tab_nodes = render_tab_strip(state, &mut sb, &vis, cw);

    let pty_label = match &state.active_pty {
        Some(p) => format!(
            "PTY #{} · {} · {}x{}{}",
            p.pty_id,
            p.program,
            cols,
            rows,
            if state.vt.alt_screen_active() {
                " [ALT]"
            } else {
                ""
            }
        ),
        None => state.title.clone(),
    };

    // Calm tonal PTY status strip (zero neon borders!).
    let strip_y = TAB_STRIP_H + 4;
    let strip_w = cw.saturating_sub(CANVAS_PAD_X * 2).max(40);
    let strip_h = u64::from(PTY_STRIP_HEIGHT);
    sb.rounded_rect(
        CANVAS_PAD_X,
        strip_y,
        strip_w,
        strip_h,
        RADIUS_SM,
        vis.pal.bg_surface,
    );
    sb.rounded_border(
        CANVAS_PAD_X,
        strip_y,
        strip_w,
        strip_h,
        RADIUS_SM,
        1,
        vis.pal.border_subtle,
    );
    sb.icon(
        CANVAS_PAD_X + 8,
        strip_y + strip_h.saturating_sub(12) / 2,
        12,
        icon::TERMINAL,
        vis.pal.accent,
    );
    sb.text_v6(
        CANVAS_PAD_X + 26,
        center_text_y(strip_y, strip_h, TYPE_CAPTION),
        strip_w.saturating_sub(34).min(u64::from(u16::MAX)) as u16,
        TYPE_CAPTION,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        vis.pal.text_secondary,
        &pty_label,
    );

    let mut nodes = Vec::with_capacity(rows + tab_nodes.len() + 6);
    let mut child_ids = Vec::with_capacity(rows + tab_nodes.len() + 4);
    nodes.push(Value::Null); // placeholder for root document node 0
    child_ids.push(Value::U64(1));
    nodes.push(semantic_node(
        1,
        "heading",
        "banner",
        &pty_label,
        false,
        (CANVAS_PAD_X, strip_y, strip_w, strip_h),
        &[],
    ));

    let vp = UiRect::new(0, PTY_CANVAS_TOP_Y, cw, ch.saturating_sub(PTY_CANVAS_TOP_Y));
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    let grid = state.vt.active_grid();
    for (r, cells) in grid.iter().enumerate() {
        let y = PTY_CANVAS_TOP_Y + (r as u64) * VISUAL_ROW_H;
        let text = state.vt.row_text(r);
        let name = format!("line_{r}");
        let line_w = ((text.chars().count() as u64) * u64::from(CHAR_WIDTH))
            .clamp(u64::from(CHAR_WIDTH), inner_w);
        child_ids.push(Value::U64(2 + r as u64));
        nodes.push(semantic_node(
            2 + r as u64,
            "paragraph",
            &name,
            &text,
            false,
            (CANVAS_PAD_X, y, line_w, VISUAL_ROW_H),
            &[],
        ));
        selection::emit_row_selection_bg(
            state.selection,
            r,
            text.chars().count(),
            y,
            &vis.tp,
            &mut sb,
        );
        emit_row_spans(cells, y, &vis, &mut sb);
    }

    if state.vt.cursor_visible() && sb.cmd_count() + 2 <= MAX_SCENE_CMDS {
        let (cr, cc) = state.vt.cursor();
        let cx = CANVAS_PAD_X + (cc as u64) * u64::from(CHAR_WIDTH);
        let cy = PTY_CANVAS_TOP_Y + (cr as u64) * VISUAL_ROW_H;
        sb.rounded_rect(
            cx,
            cy,
            u64::from(CHAR_WIDTH),
            VISUAL_ROW_H,
            2,
            vis.tp.cursor,
        );
        let under = state.vt.cell(cr, cc).ch;
        if under != ' ' {
            let mut s = String::new();
            s.push(under);
            draw_mono(&mut sb, cx, cy, WEIGHT_REGULAR, vis.tp.bg, &s);
        }
    }

    sb.pop_clip();

    for tn in tab_nodes {
        if let Some(id) = tn.get("id").and_then(Value::as_u64) {
            child_ids.push(Value::U64(id));
        }
        nodes.push(tn);
    }

    let mut cmds = sb.cmds;
    if let Some(menu) = state.context_menu {
        selection::emit_context_menu_overlay(
            menu,
            &vis.pal,
            UiRect::from_size(cw, ch),
            &mut nodes,
            &mut child_ids,
            &mut cmds,
        );
    }
    nodes[0] = semantic_document_node(&state.title, (0, 0, cw, ch), child_ids);
    (nodes, cmds)
}

fn encode_shell_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    let vis = TermVisuals::from_state(state);
    let cw = u64::from(state.client_w);
    let ch = u64::from(state.client_h);
    let inner_w = cw
        .saturating_sub(CANVAS_PAD_X * 2)
        .max(u64::from(CHAR_WIDTH));
    let max_cols = state.max_cols();

    let visible = state.visible_lines();
    let visible_ansi = state.visible_ansi_lines();
    let visual_cap = visual_shell_output_rows(state.client_h);
    let draw_skip = if visible.len() > visual_cap && state.scroll_offset == 0 {
        visible.len() - visual_cap
    } else {
        0
    };

    let mut sb = SceneBuilder::new();
    // Canvas background MUST be cmds[0] matching `ThemePack::terminal_palette().bg`.
    sb.fill_rect(0, 0, cw, ch, vis.tp.bg);

    let tab_nodes = render_tab_strip(state, &mut sb, &vis, cw);

    let mut nodes = Vec::with_capacity(visible.len() + tab_nodes.len() + 8);
    let mut child_ids = Vec::with_capacity(visible.len() + tab_nodes.len() + 6);
    nodes.push(Value::Null); // placeholder for root document node 0
    // Preserve `nodes[1]` id=1 name="banner" for accessibility/test contracts.
    child_ids.push(Value::U64(1));
    nodes.push(semantic_node(
        1,
        "heading",
        "banner",
        &state.title,
        false,
        (0, 0, cw, TAB_STRIP_H),
        &[],
    ));

    let vp = UiRect::new(0, TAB_STRIP_H, cw, ch.saturating_sub(TAB_STRIP_H));
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    for (idx, line) in visible.iter().enumerate() {
        let vis_row = idx.saturating_sub(draw_skip);
        let y = CANVAS_TOP_Y + (vis_row as u64) * VISUAL_ROW_H;
        let line_w = ((line.chars().count() as u64) * u64::from(CHAR_WIDTH))
            .clamp(u64::from(CHAR_WIDTH), inner_w);
        let name = format!("line_{idx}");
        child_ids.push(Value::U64(2 + idx as u64));
        nodes.push(semantic_node(
            2 + idx as u64,
            "paragraph",
            &name,
            line,
            false,
            (CANVAS_PAD_X, y, line_w, VISUAL_ROW_H),
            &[],
        ));

        if idx >= draw_skip && y < ch {
            selection::emit_row_selection_bg(
                state.selection,
                vis_row,
                line.chars().count(),
                y,
                &vis.tp,
                &mut sb,
            );
            let styled = visible_ansi.get(idx).map(String::as_str).unwrap_or(line);
            emit_styled_line(styled, max_cols, y, &vis, &mut sb);
        }
    }

    let drawn_rows = visible.len().saturating_sub(draw_skip);
    let prompt_y = CANVAS_TOP_Y + (drawn_rows as u64) * VISUAL_ROW_H;

    let prompt_text = if let Some(rs) = &state.reverse_search {
        let p = rs.format_prompt();
        selection::emit_row_selection_bg(
            state.selection,
            drawn_rows,
            p.chars().count(),
            prompt_y,
            &vis.tp,
            &mut sb,
        );
        let lead = "(reverse-i-search)'";
        let mid = "': ";
        let hit = rs.matched.as_deref().unwrap_or("");
        let mut x = CANVAS_PAD_X;
        draw_mono(&mut sb, x, prompt_y, WEIGHT_MEDIUM, vis.prompt_fg, lead);
        x += (lead.chars().count() as u64) * u64::from(CHAR_WIDTH);
        draw_mono(&mut sb, x, prompt_y, WEIGHT_MEDIUM, vis.tp.fg, &rs.query);
        x += (rs.query.chars().count() as u64) * u64::from(CHAR_WIDTH);
        // Crisp 2dp vertical beam cursor at end of search query.
        if x + 2 <= cw {
            sb.rounded_rect(x, prompt_y + 1, 2, VISUAL_ROW_H - 2, 1, vis.tp.cursor);
        }
        draw_mono(&mut sb, x + 2, prompt_y, WEIGHT_MEDIUM, vis.prompt_fg, mid);
        x += 2 + (mid.chars().count() as u64) * u64::from(CHAR_WIDTH);
        let rem_cols = ((cw.saturating_sub(x + CANVAS_PAD_X)) / u64::from(CHAR_WIDTH)) as usize;
        if !hit.is_empty() && rem_cols > 0 {
            let hit_fit: String = hit.chars().take(rem_cols).collect();
            draw_mono(&mut sb, x, prompt_y, WEIGHT_REGULAR, vis.tp.fg, &hit_fit);
        }
        p
    } else {
        let p = format!("{PROMPT_PREFIX}{}", state.input_buf);
        selection::emit_row_selection_bg(
            state.selection,
            drawn_rows,
            p.chars().count(),
            prompt_y,
            &vis.tp,
            &mut sb,
        );
        let prefix_cols = PROMPT_PREFIX.chars().count();
        let prefix_fit: String = PROMPT_PREFIX.chars().take(max_cols).collect();
        draw_mono(
            &mut sb,
            CANVAS_PAD_X,
            prompt_y,
            WEIGHT_MEDIUM,
            vis.prompt_fg,
            &prefix_fit,
        );
        let input_x = CANVAS_PAD_X + (prefix_cols as u64) * u64::from(CHAR_WIDTH);
        let avail_input_cols = max_cols.saturating_sub(prefix_cols + 1).max(1);
        let input_chars: Vec<char> = state.input_buf.chars().collect();
        let cursor_col = state.cursor_pos.min(input_chars.len());
        let scroll_x = cursor_col.saturating_sub(avail_input_cols);
        let end_x = (scroll_x + avail_input_cols).min(input_chars.len());
        if scroll_x < end_x {
            let visible_input: String = input_chars[scroll_x..end_x].iter().collect();
            draw_mono(
                &mut sb,
                input_x,
                prompt_y,
                WEIGHT_REGULAR,
                vis.tp.fg,
                &visible_input,
            );
        }
        // Crisp 2dp vertical beam cursor (zero legacy `"_"` character!).
        let cursor_vis_col = cursor_col.saturating_sub(scroll_x).min(avail_input_cols) as u64;
        let cursor_x = input_x + cursor_vis_col * u64::from(CHAR_WIDTH);
        if cursor_x + 2 <= cw {
            sb.rounded_rect(
                cursor_x,
                prompt_y + 1,
                2,
                VISUAL_ROW_H - 2,
                1,
                vis.tp.cursor,
            );
        }
        p
    };

    sb.pop_clip();

    // Calm 4dp floating overlay scrollbar via `ScrollState`.
    let total_lines = state.output_lines.len() + 1;
    let content_h = (total_lines as u64)
        .saturating_mul(VISUAL_ROW_H)
        .saturating_add(CANVAS_PAD_Y * 2);
    let mut scroll = ScrollState::new(vp.w, vp.h);
    scroll.set_metrics(vp.w, content_h, vp.w, vp.h);
    if scroll.can_scroll_y() {
        let cap = state.max_visible_lines();
        let max_row_off = state.output_lines.len().saturating_sub(cap).max(1) as u64;
        let clamped_off = (state.scroll_offset as u64).min(max_row_off);
        let from_top = max_row_off.saturating_sub(clamped_off);
        scroll.offset_y = scroll.max_offset_y().saturating_mul(from_top) / max_row_off;
        scroll.draw_scrollbar(&mut sb, vp, &vis.pal);
    }

    // Append tab strip nodes BEFORE trailing `PROMPT_NODE_ID` so `nodes.last()` stays `PROMPT_NODE_ID`!
    for tn in tab_nodes {
        if let Some(id) = tn.get("id").and_then(Value::as_u64) {
            child_ids.push(Value::U64(id));
        }
        nodes.push(tn);
    }

    let prompt_w = (text_width(&prompt_text, TYPE_MONO, WEIGHT_REGULAR))
        .max((prompt_text.chars().count() as u64) * u64::from(CHAR_WIDTH))
        .clamp(u64::from(CHAR_WIDTH), inner_w);
    child_ids.push(Value::U64(PROMPT_NODE_ID));
    nodes.push(semantic_node(
        PROMPT_NODE_ID,
        "paragraph",
        "prompt",
        &prompt_text,
        false,
        (CANVAS_PAD_X, prompt_y, prompt_w, VISUAL_ROW_H),
        &[],
    ));

    let mut cmds = sb.cmds;
    if let Some(menu) = state.context_menu {
        selection::emit_context_menu_overlay(
            menu,
            &vis.pal,
            UiRect::from_size(cw, ch),
            &mut nodes,
            &mut child_ids,
            &mut cmds,
        );
    }
    nodes[0] = semantic_document_node(&state.title, (0, 0, cw, ch), child_ids);
    (nodes, cmds)
}

/// Encodes the terminal scene into a compact v6 `ui.set_scene` binary `scene_bin` request,
/// eliminating legacy 260-command truncation on tall high-DPI `2560×1600` windows.
pub(super) fn build_scene_binary_request(window_id: u64, state: &TermState) -> CallRequest {
    let (nodes, cmds) = encode_scene(state);
    let bin = encode_cmds_to_binary(&cmds);
    set_scene_binary_request(window_id, nodes, bin)
}

/// Refreshes the terminal's live `ShellThemeSnapshot` from the compositor; returns `true` when
/// the active Theme Pack / Dark-Light mode / Accent actually changed.
pub(super) fn sync_live_theme(state: &mut TermState, bus: &mut impl super::TermBus) -> bool {
    let next = super::query_live_shell_theme(bus);
    if next != state.shell_theme {
        state.set_shell_theme(next);
        true
    } else {
        false
    }
}
