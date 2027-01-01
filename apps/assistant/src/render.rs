// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 calm tonal semantic scene renderer and draw-command builders for
//! RusticOS Copilot (`/bin/assistant.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_LG, SceneBuilder, ScrollState,
    SegmentOption, SegmentedControl, ShellThemeSnapshot, TEXT_ALIGN_LEFT, TYPE_CAPTION,
    TYPE_HEADING, TYPE_SMALL, TextFieldState, ThemePack, ThemePalette, UiRect, WEIGHT_MEDIUM,
    WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, icon, parse_shell_config,
    query_shell_config_request, text_width, text_width_family,
};

use crate::app::{
    AssistantBus, NODE_APPLY_APPROVED, NODE_ASK, NODE_BUDGET_BADGE, NODE_CANCEL, NODE_CLEAR,
    NODE_INSPECT_UI, NODE_MISSION_BADGE, NODE_PROMPT_INPUT, NODE_PROV_ANTHROPIC, NODE_PROV_GEMINI,
    NODE_PROV_OLLAMA, NODE_PROV_OPENAI, NODE_RESUME, NODE_STATUS,
};
use crate::providers::LlmProvider;

const NODE_LINE_BASE: u64 = 100;
/// Generous multi-line cap per chat bubble (replaces legacy 3-line truncation).
pub(crate) const MAX_BUBBLE_LINES: usize = 32;
const BUBBLE_LINE_H: u64 = 16;
const BUBBLE_PAD_Y: u64 = 14;
const BUBBLE_GAP: u64 = 8;
/// Helpful empty-state composer placeholder (never pre-populates debug text).
pub(crate) const PROMPT_PLACEHOLDER: &str = "Ask Copilot anything or pick a quick prompt...";

#[allow(clippy::too_many_arguments)]
fn draw_text(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    px: u16,
    weight: u64,
    family: u64,
    color: u32,
    text: &str,
) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(
            x,
            y,
            mw,
            px,
            weight,
            family,
            TEXT_ALIGN_LEFT,
            true,
            color,
            text,
        );
    }
}

/// Snapshot of Copilot UI state consumed by [`render_copilot_scene`].
pub(crate) struct SceneSnapshot<'a> {
    pub(crate) client_w: u32,
    pub(crate) client_h: u32,
    pub(crate) provider: LlmProvider,
    pub(crate) model: &'a str,
    pub(crate) prompt: &'a str,
    pub(crate) prompt_focused: bool,
    pub(crate) transcript: &'a [String],
    pub(crate) scroll_offset: usize,
    pub(crate) mission_id: u64,
    pub(crate) mission_badge: &'a str,
    pub(crate) budget_summary: &'a str,
    pub(crate) phase_label: &'a str,
    pub(crate) is_active: bool,
    pub(crate) is_paused: bool,
    pub(crate) status_line: &'a str,
    pub(crate) theme: &'a ShellThemeSnapshot,
}

/// Queries `ui.shell_config` (with `ui.theme` and `session.status` fallbacks) for live 5-`ThemePack` sync.
pub(crate) fn sync_copilot_theme(
    bus: &mut impl AssistantBus,
    current: &mut ShellThemeSnapshot,
) -> bool {
    let mut next = ShellThemeSnapshot::default();
    let mut got_theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
    {
        got_theme_from_shell = resp.payload.get("theme").and_then(Value::as_str).is_some()
            || resp
                .payload
                .get("theme_pack")
                .and_then(Value::as_str)
                .is_some();
        next = parse_shell_config(&resp.payload);
    }
    if !got_theme_from_shell
        && let Ok(resp) = bus.call(&ui_req("theme", Vec::new()))
        && resp.status.is_ok()
        && let Some(theme) = resp.payload.get("theme").and_then(Value::as_str)
    {
        next.dark = !theme.eq_ignore_ascii_case("light");
        next.theme_pack = if next.dark {
            if matches!(next.theme_pack, ThemePack::Alabaster) {
                ThemePack::Obsidian
            } else {
                next.theme_pack
            }
        } else {
            ThemePack::Alabaster
        };
        got_theme_from_shell = true;
    }
    if !got_theme_from_shell
        && let Ok(resp) = bus.call(&CallRequest {
            service: String::from("session"),
            action: String::from("status"),
            resource: String::from("service:session"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        })
        && resp.status.is_ok()
        && let Some(theme) = resp.payload.get("theme").and_then(Value::as_str)
    {
        next.dark = !theme.eq_ignore_ascii_case("light");
        next.theme_pack = if next.dark {
            if matches!(next.theme_pack, ThemePack::Alabaster) {
                ThemePack::Obsidian
            } else {
                next.theme_pack
            }
        } else {
            ThemePack::Alabaster
        };
    }
    if next != *current {
        *current = next;
        true
    } else {
        false
    }
}

/// Renders the Desktop v6 calm tonal Copilot semantic tree and compositor draw commands.
#[allow(dead_code)]
pub(crate) fn render_copilot_scene(s: &SceneSnapshot<'_>) -> (Vec<Value>, Vec<Value>) {
    let mut field = TextFieldState::with_text(s.prompt, PROMPT_PLACEHOLDER);
    field.focused = s.prompt_focused;
    let (nodes, cmds, _) = render_copilot_scene_with_field(s, &mut field);
    (nodes, cmds)
}

/// Renders the Copilot scene using a persistent [`TextFieldState`] and returns
/// `(nodes, cmds, max_transcript_scroll_px)`.
pub(crate) fn render_copilot_scene_with_field(
    s: &SceneSnapshot<'_>,
    prompt_field: &mut TextFieldState,
) -> (Vec<Value>, Vec<Value>, u64) {
    let w = u64::from(s.client_w).max(280);
    let h = u64::from(s.client_h).max(220);
    let pal = s.theme.palette();

    let mut sb = SceneBuilder::new();
    // Must remain cmds[0] with `pal.bg_window` for theme-sync tests.
    sb.window_bg(&pal, w, h);

    // 1. Clean top header bar (`y = 0..44`) with Copilot icon, model pill, SegmentedControl providers & Clear.
    render_header(&mut sb, &pal, s, w);

    // 2. Compact CoW Mission, Guard, Cancel, and Resume action strip (`y = 44..78`).
    render_action_strip(&mut sb, &pal, s, w);

    // 3. Compact live budget & turn phase strip (`y = 78..102`).
    render_budget_strip(&mut sb, &pal, s, w);

    // 4. Bottom-anchored prompt composer (`y = h - 72..h`) with persistent v6 TextFieldState + Send button.
    let composer_h = 72u64;
    let composer_y = h.saturating_sub(composer_h).max(140);
    render_bottom_composer(&mut sb, &pal, s, prompt_field, w, h, composer_y);

    // 5. Clipped scrollable multi-line chat transcript (`y = 104..composer_y - 6`) + 4dp scrollbar.
    let chat_y = 104u64;
    let chat_h = composer_y.saturating_sub(chat_y + 6).max(36);
    let max_scroll_px = render_chat_bubbles(&mut sb, &pal, s, w, chat_y, chat_h);

    let (nodes, cmds) = sb.finish("RusticOS Copilot", w, h);
    (nodes, cmds, max_scroll_px)
}

fn render_header(sb: &mut SceneBuilder, pal: &ThemePalette, s: &SceneSnapshot<'_>, w: u64) {
    sb.fill_rect(0, 0, w, 44, pal.bg_window);
    sb.divider(pal, 0, 43, w);

    sb.icon(12, 13, 17, icon::COPILOT, pal.accent);
    draw_text(
        sb,
        35,
        center_text_y(0, 44, TYPE_HEADING),
        64,
        TYPE_HEADING,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        "Copilot",
    );

    let compact = w < 560;
    let clear_w = if compact { 44u64 } else { 52u64 };
    let clear_x = w.saturating_sub(clear_w + 10);

    let seg_w = if compact {
        w.saturating_sub(clear_w + 112).clamp(160, 232)
    } else {
        268u64
    };
    let seg_x = clear_x.saturating_sub(seg_w + 8);

    // Show model badge between title and provider selector when space permits.
    let model_x = 98u64;
    if seg_x > model_x + 76 {
        let max_badge_w = seg_x.saturating_sub(model_x + 12).min(144);
        sb.rounded_rect(model_x, 12, max_badge_w, 20, 10, pal.accent_soft);
        draw_text(
            sb,
            model_x + 8,
            center_text_y(12, 20, TYPE_CAPTION),
            max_badge_w.saturating_sub(16),
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.accent,
            s.model,
        );
    }

    let active_idx = match s.provider {
        LlmProvider::OpenAi => 0,
        LlmProvider::Anthropic => 1,
        LlmProvider::Gemini => 2,
        LlmProvider::Ollama => 3,
    };
    let options = [
        SegmentOption {
            id: NODE_PROV_OPENAI,
            name: "provider_openai",
            label: "OpenAI",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_PROV_ANTHROPIC,
            name: "provider_anthropic",
            label: if compact { "Claude" } else { "Anthropic" },
            icon_id: None,
        },
        SegmentOption {
            id: NODE_PROV_GEMINI,
            name: "provider_gemini",
            label: "Gemini",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_PROV_OLLAMA,
            name: "provider_ollama",
            label: "Ollama",
            icon_id: None,
        },
    ];
    let seg = SegmentedControl {
        options: &options,
        active_idx,
    };
    seg.render(sb, UiRect::new(seg_x, 8, seg_w, 28), pal);

    sb.button(
        NODE_CLEAR,
        "clear_chat",
        "Clear",
        ButtonStyle::Secondary,
        clear_x,
        9,
        clear_w,
        26,
        pal,
    );
}

fn render_action_strip(sb: &mut SceneBuilder, pal: &ThemePalette, s: &SceneSnapshot<'_>, w: u64) {
    let strip_y = 44u64;
    sb.fill_rect(0, strip_y, w, 34, pal.bg_sidebar);
    sb.divider(pal, 0, strip_y + 33, w);

    let compact = w < 520;
    let apply_w = if compact { 96u64 } else { 118u64 };
    let insp_w = if compact { 66u64 } else { 80u64 };
    let cancel_w = if compact { 52u64 } else { 62u64 };
    let resume_w = if compact { 56u64 } else { 66u64 };
    let gap = 6u64;

    let apply_x = 10u64;
    let insp_x = apply_x + apply_w + gap;
    let cancel_x = insp_x + insp_w + gap;
    let resume_x = cancel_x + cancel_w + gap;

    sb.button(
        NODE_APPLY_APPROVED,
        "apply_approved",
        if compact { "Apply" } else { "Apply Approved" },
        ButtonStyle::Success,
        apply_x,
        strip_y + 5,
        apply_w,
        24,
        pal,
    );
    sb.button(
        NODE_INSPECT_UI,
        "inspect_ui",
        if compact { "Inspect" } else { "Inspect UI" },
        ButtonStyle::Secondary,
        insp_x,
        strip_y + 5,
        insp_w,
        24,
        pal,
    );
    sb.button(
        NODE_CANCEL,
        "cancel",
        "Cancel",
        if s.is_active {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Ghost
        },
        cancel_x,
        strip_y + 5,
        cancel_w,
        24,
        pal,
    );
    sb.button(
        NODE_RESUME,
        "resume",
        "Resume",
        if s.is_paused {
            ButtonStyle::Primary
        } else {
            ButtonStyle::Ghost
        },
        resume_x,
        strip_y + 5,
        resume_w,
        24,
        pal,
    );

    let badge_x = resume_x + resume_w + 8;
    if w > badge_x + 56 {
        let badge_w = w.saturating_sub(badge_x + 10);
        let (bg, fg) = if s.mission_id > 0 {
            (pal.success_soft, pal.success)
        } else {
            (pal.info_soft, pal.info)
        };
        sb.rounded_rect(badge_x, strip_y + 6, badge_w, 22, 11, bg);
        draw_text(
            sb,
            badge_x + 8,
            center_text_y(strip_y + 6, 22, TYPE_CAPTION),
            badge_w.saturating_sub(16),
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            fg,
            s.mission_badge,
        );
        sb.push_node(
            NODE_MISSION_BADGE,
            "label",
            "mission_badge",
            s.mission_badge,
            "",
            false,
            (badge_x, strip_y + 6, badge_w, 22),
            &[],
        );
    }
}

fn render_budget_strip(sb: &mut SceneBuilder, pal: &ThemePalette, s: &SceneSnapshot<'_>, w: u64) {
    let bar_y = 78u64;
    sb.fill_rect(0, bar_y, w, 24, pal.bg_surface);
    sb.divider(pal, 0, bar_y + 23, w);

    let phase_w = 96u64;
    let phase_x = w.saturating_sub(phase_w + 10);
    let phase_tone = if s.phase_label == "Error" {
        BadgeTone::Danger
    } else if s.is_paused {
        BadgeTone::Warning
    } else if s.is_active {
        BadgeTone::Accent
    } else {
        BadgeTone::Info
    };
    sb.badge(
        s.phase_label,
        phase_tone,
        phase_x,
        bar_y + 3,
        phase_w,
        18,
        pal,
    );

    let budget_w = phase_x.saturating_sub(20).max(120);
    draw_text(
        sb,
        12,
        center_text_y(bar_y, 24, TYPE_CAPTION),
        budget_w,
        TYPE_CAPTION,
        WEIGHT_MEDIUM,
        FAMILY_MONO,
        pal.text_secondary,
        s.budget_summary,
    );
    sb.push_node(
        NODE_BUDGET_BADGE,
        "label",
        "budget_badge",
        s.budget_summary,
        "",
        false,
        (12, bar_y + 3, budget_w, 18),
        &[],
    );
}

fn render_chat_bubbles(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    s: &SceneSnapshot<'_>,
    w: u64,
    chat_y: u64,
    chat_h: u64,
) -> u64 {
    let vp = UiRect::new(0, chat_y, w, chat_h);
    let pad_x = 12u64;
    let inner_w = w.saturating_sub(pad_x * 2 + 10).max(150);
    let max_bubble_w = ((inner_w * 82) / 100).max(160).min(inner_w);
    let max_text_w = max_bubble_w.saturating_sub(28).max(80);

    if s.transcript.is_empty() {
        sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);
        if chat_h >= 64 {
            let cy = chat_y + chat_h.saturating_sub(42) / 2;
            sb.icon(pad_x + 4, cy + 2, 18, icon::COPILOT, pal.accent);
            draw_text(
                sb,
                pad_x + 30,
                cy + 2,
                inner_w.saturating_sub(34),
                TYPE_HEADING,
                WEIGHT_SEMIBOLD,
                FAMILY_SANS,
                pal.text_primary,
                "RusticOS Copilot",
            );
            draw_text(
                sb,
                pad_x + 30,
                cy + 22,
                inner_w.saturating_sub(34),
                TYPE_SMALL,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "Scoped CoW tools · Human-in-the-loop approvals · Type a prompt below",
            );
        }
        sb.pop_clip();
        return 0;
    }

    struct Bubble<'a> {
        idx: usize,
        raw: &'a str,
        lines: Vec<String>,
        doc_y: u64,
        h: u64,
        family: u64,
    }

    let mut bubbles: Vec<Bubble<'_>> = Vec::with_capacity(s.transcript.len());
    let mut doc_cursor = 6u64;
    for (idx, line) in s.transcript.iter().enumerate() {
        let is_tool = line.starts_with("[Tool]");
        let family = if is_tool { FAMILY_MONO } else { FAMILY_SANS };
        let wrapped = wrap_text_px(line, max_text_w, TYPE_SMALL, family, MAX_BUBBLE_LINES);
        let bh = BUBBLE_PAD_Y + (wrapped.len().max(1) as u64) * BUBBLE_LINE_H;
        bubbles.push(Bubble {
            idx,
            raw: line.as_str(),
            lines: wrapped,
            doc_y: doc_cursor,
            h: bh,
            family,
        });
        doc_cursor = doc_cursor.saturating_add(bh + BUBBLE_GAP);
    }

    let total_content_h = doc_cursor.saturating_add(4);
    let max_scroll_px = total_content_h.saturating_sub(chat_h);
    let from_bottom = (s.scroll_offset as u64).min(max_scroll_px);
    let scroll_y = max_scroll_px.saturating_sub(from_bottom);
    let mut scroll_state = ScrollState {
        offset_y: scroll_y,
        offset_x: 0,
        content_h: total_content_h,
        content_w: vp.w,
        viewport_h: vp.h,
        viewport_w: vp.w,
    };
    scroll_state.clamp();

    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    let view_bottom = scroll_y.saturating_add(chat_h);
    let right_edge = w.saturating_sub(pad_x + if scroll_state.can_scroll_y() { 10 } else { 0 });

    for b in &bubbles {
        let b_bottom = b.doc_y.saturating_add(b.h);
        if b_bottom <= scroll_y || b.doc_y >= view_bottom {
            continue;
        }
        let is_user = b.raw.starts_with("You:");
        let is_tool = b.raw.starts_with("[Tool]");
        let is_error = b.raw.starts_with("Error:");
        let is_warn = b.raw.starts_with("Approval")
            || b.raw.starts_with("Snapshot")
            || b.raw.starts_with("Warning")
            || b.raw.starts_with("[Paused]")
            || b.raw.starts_with("[Resumed]");
        let is_ai =
            b.raw.starts_with("AI:") || b.raw.starts_with("AI [") || b.raw.starts_with("Approved");

        let has_strip = is_ai || is_tool;
        let text_pad_l = if has_strip { 16u64 } else { 12u64 };
        let longest_px = b
            .lines
            .iter()
            .map(|l| text_width_family(l, TYPE_SMALL, WEIGHT_REGULAR, b.family))
            .max()
            .unwrap_or(80);
        let bw = longest_px
            .saturating_add(text_pad_l + 14)
            .clamp(112, max_bubble_w);
        let bx = if is_user {
            right_edge.saturating_sub(bw).max(pad_x)
        } else {
            pad_x
        };

        // Visible clipped screen span inside [chat_y, chat_y + chat_h] without u64 underflow.
        let vis_top_doc = b.doc_y.max(scroll_y);
        let vis_bot_doc = b_bottom.min(view_bottom);
        let vis_y = chat_y.saturating_add(vis_top_doc.saturating_sub(scroll_y));
        let vis_h = vis_bot_doc.saturating_sub(vis_top_doc);
        if vis_h == 0 {
            continue;
        }

        // Calm tonal bubbles with subtle 1px `border_subtle` hairlines (ZERO neon borders!).
        let (bg, fg, strip_col) = if is_user {
            (pal.accent_soft, pal.text_primary, None)
        } else if is_error {
            (pal.danger_soft, pal.danger, None)
        } else if is_tool {
            (pal.bg_elevated, pal.text_primary, Some(pal.success))
        } else if is_warn {
            (pal.warning_soft, pal.warning, None)
        } else if is_ai {
            (pal.bg_surface, pal.text_primary, Some(pal.accent))
        } else {
            (pal.bg_elevated, pal.text_secondary, None)
        };

        sb.rounded_rect(bx, vis_y, bw, vis_h, RADIUS_LG, bg);
        sb.rounded_border(bx, vis_y, bw, vis_h, RADIUS_LG, 1, pal.border_subtle);
        if let Some(scol) = strip_col
            && vis_h >= 12
        {
            sb.rounded_rect(bx + 5, vis_y + 5, 3, vis_h.saturating_sub(10), 2, scol);
        }

        let line_max_w = bw.saturating_sub(text_pad_l + 10);
        for (li, ltxt) in b.lines.iter().enumerate() {
            let line_doc_y = b.doc_y + 7 + (li as u64) * BUBBLE_LINE_H;
            if line_doc_y < scroll_y || line_doc_y + 12 > view_bottom {
                continue;
            }
            let ty = chat_y.saturating_add(line_doc_y.saturating_sub(scroll_y));
            draw_text(
                sb,
                bx + text_pad_l,
                ty,
                line_max_w,
                TYPE_SMALL,
                WEIGHT_REGULAR,
                b.family,
                fg,
                ltxt,
            );
        }

        sb.push_node(
            NODE_LINE_BASE + b.idx as u64,
            "paragraph",
            &format!("line_{}", b.idx),
            b.raw,
            "",
            false,
            (bx, vis_y, bw, vis_h),
            &[],
        );
    }

    sb.pop_clip();
    if scroll_state.can_scroll_y() {
        scroll_state.draw_scrollbar(sb, vp, pal);
    }
    max_scroll_px
}

fn render_bottom_composer(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    s: &SceneSnapshot<'_>,
    prompt_field: &mut TextFieldState,
    w: u64,
    h: u64,
    composer_y: u64,
) {
    sb.fill_rect(
        0,
        composer_y,
        w,
        h.saturating_sub(composer_y),
        pal.bg_surface,
    );
    sb.divider(pal, 0, composer_y, w);

    let input_y = composer_y + 10;
    let input_h = 34u64;
    let send_w = 78u64;
    let input_w = w.saturating_sub(send_w + 30).max(140);
    let send_x = 12 + input_w + 8;

    // Persistent v6 TextFieldState prompt input (`2px` accent focus ring ONLY when focused, `self_caret` automatic).
    if prompt_field.text != s.prompt {
        prompt_field.set_text(s.prompt);
    }
    prompt_field.focused = s.prompt_focused;
    prompt_field.render(
        sb,
        NODE_PROMPT_INPUT,
        "prompt",
        UiRect::new(12, input_y, input_w, input_h),
        pal,
        false,
    );

    // Primary Send button (`NODE_ASK`, `name = "ask"`).
    sb.button(
        NODE_ASK,
        "ask",
        "Send",
        ButtonStyle::Primary,
        send_x,
        input_y,
        send_w,
        input_h,
        pal,
    );

    // Subtle status footer directly underneath composer.
    let status_y = h.saturating_sub(21);
    draw_text(
        sb,
        12,
        status_y,
        w.saturating_sub(24),
        TYPE_CAPTION,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_muted,
        s.status_line,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "status",
        s.status_line,
        "",
        false,
        (12, status_y, w.saturating_sub(24), 16),
        &[],
    );
}

pub(crate) fn wrap_text_px(
    text: &str,
    max_px: u64,
    px: u16,
    family: u64,
    max_lines: usize,
) -> Vec<String> {
    if max_px == 0 || max_lines == 0 {
        return Vec::new();
    }
    let measure = |s: &str| {
        if family == FAMILY_MONO {
            text_width_family(s, px, WEIGHT_REGULAR, FAMILY_MONO)
        } else {
            text_width(s, px, WEIGHT_REGULAR)
        }
    };
    let mut lines: Vec<String> = Vec::new();

    for raw_para in text.split('\n') {
        let mut cur = String::new();
        for word in raw_para.split_whitespace() {
            if cur.is_empty() {
                if measure(word) <= max_px {
                    cur.push_str(word);
                } else {
                    // Break long unspaced tokens (paths/URLs/JSON) cleanly across lines.
                    for ch in word.chars() {
                        let mut cand = cur.clone();
                        cand.push(ch);
                        if !cur.is_empty() && measure(&cand) > max_px {
                            lines.push(core::mem::take(&mut cur));
                            if lines.len() >= max_lines {
                                if let Some(last) = lines.last_mut() {
                                    last.push('\u{2026}');
                                }
                                return lines;
                            }
                        }
                        cur.push(ch);
                    }
                }
            } else {
                let mut candidate = cur.clone();
                candidate.push(' ');
                candidate.push_str(word);
                if measure(&candidate) <= max_px {
                    cur = candidate;
                } else {
                    lines.push(core::mem::take(&mut cur));
                    if lines.len() >= max_lines {
                        if let Some(last) = lines.last_mut() {
                            last.push('\u{2026}');
                        }
                        return lines;
                    }
                    if measure(word) <= max_px {
                        cur.push_str(word);
                    } else {
                        for ch in word.chars() {
                            let mut cand = cur.clone();
                            cand.push(ch);
                            if !cur.is_empty() && measure(&cand) > max_px {
                                lines.push(core::mem::take(&mut cur));
                                if lines.len() >= max_lines {
                                    if let Some(last) = lines.last_mut() {
                                        last.push('\u{2026}');
                                    }
                                    return lines;
                                }
                            }
                            cur.push(ch);
                        }
                    }
                }
            }
        }
        if !cur.is_empty() || raw_para.trim().is_empty() {
            lines.push(cur);
            if lines.len() >= max_lines {
                return lines;
            }
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

pub(crate) fn ui_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustic_sdk::ui_kit::AccentKind;

    #[test]
    fn copilot_scene_anchors_prompt_at_bottom_syncs_theme_and_stays_under_cmd_budget() {
        let transcript = vec![
            String::from("Connected [OpenAI] https://api.test/v1"),
            String::from("You: summarize rusticfs snapshots"),
            String::from("AI: Copy-on-write snapshots are instant and rollback atomically."),
            String::from("[Tool] snap.list -> 2 snapshots"),
        ];
        let theme = ShellThemeSnapshot {
            dark: false,
            accent: AccentKind::Amethyst,
            ..ShellThemeSnapshot::default()
        };
        let (nodes, cmds) = render_copilot_scene(&SceneSnapshot {
            client_w: 680,
            client_h: 460,
            provider: LlmProvider::OpenAi,
            model: "gpt-4o-mini",
            prompt: "hello",
            prompt_focused: true,
            transcript: &transcript,
            scroll_offset: 0,
            mission_id: 1,
            mission_badge: "Mission #1 (1/16)",
            budget_summary: "Turns 1/8 | 2s/120s | ~320/32000 tok",
            phase_label: "Streaming",
            is_active: true,
            is_paused: false,
            status_line: "Ready",
            theme: &theme,
        });

        assert!(cmds.len() < 180, "expected < 180 cmds, got {}", cmds.len());
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_CANCEL))
        );
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_RESUME))
        );
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BUDGET_BADGE))
        );
        let prompt_node = nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_PROMPT_INPUT))
            .expect("prompt input node");
        let ask_node = nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ASK))
            .expect("ask button node");
        let prompt_y = prompt_node.get("y").and_then(Value::as_u64).unwrap();
        let ask_y = ask_node.get("y").and_then(Value::as_u64).unwrap();
        assert!(
            prompt_y >= 380,
            "prompt must be anchored at bottom, got y={prompt_y}"
        );
        assert_eq!(prompt_y, ask_y);
        assert_eq!(
            prompt_node.get("role").and_then(Value::as_str),
            Some("text_input")
        );
        assert_eq!(
            cmds[0].get("color").and_then(Value::as_u64),
            Some(u64::from(theme.palette().bg_window))
        );
    }

    #[test]
    fn copilot_v6_theme_packs_calm_bubbles_clip_and_self_caret() {
        let transcript = vec![
            String::from("You: explain CoW rollback"),
            String::from("AI: RusticFS creates atomic CoW snapshots before writes."),
            String::from("[Tool] snap.list -> 3 snapshots"),
            String::from("Error: sample error bubble"),
        ];
        for pack in ThemePack::ALL {
            let theme = ShellThemeSnapshot {
                dark: pack.is_dark(),
                theme_pack: pack,
                accent: AccentKind::Azure,
                ..ShellThemeSnapshot::default()
            };
            let pal = theme.palette();
            let (nodes, cmds) = render_copilot_scene(&SceneSnapshot {
                client_w: 680,
                client_h: 460,
                provider: LlmProvider::Anthropic,
                model: "claude-sonnet-4",
                prompt: "check snapshots",
                prompt_focused: false,
                transcript: &transcript,
                scroll_offset: 0,
                mission_id: 2,
                mission_badge: "Mission #2",
                budget_summary: "Turns 1/8 | 1s/120s | ~120/32000 tok",
                phase_label: "Idle",
                is_active: false,
                is_paused: false,
                status_line: "Ready",
                theme: &theme,
            });
            assert_eq!(
                cmds[0].get("color").and_then(Value::as_u64),
                Some(u64::from(pal.bg_window)),
                "Copilot bg_window must match ThemePack::{pack:?}"
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_v6"))
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
                    && cmds
                        .iter()
                        .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip"))
            );
            // Zero neon borders on chat bubbles (no accent/danger/success rounded_border when prompt unfocused).
            assert!(
                !cmds.iter().any(|c| {
                    c.get("kind").and_then(Value::as_str) == Some("rounded_border")
                        && c.get("radius").and_then(Value::as_u64) == Some(u64::from(RADIUS_LG))
                        && c.get("color").and_then(Value::as_u64)
                            != Some(u64::from(pal.border_subtle))
                }),
                "Chat bubbles must use calm 1px border_subtle hairlines, zero neon outlines"
            );
            let prompt_node = nodes
                .iter()
                .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_PROMPT_INPUT))
                .expect("prompt input");
            let acts = prompt_node.get("actions").and_then(Value::as_list).unwrap();
            assert!(acts.iter().any(|a| a.as_str() == Some("self_caret")));
            assert!(
                cmds.len() < 180,
                "Copilot cmds exceeded 180: {}",
                cmds.len()
            );
        }
    }
}
