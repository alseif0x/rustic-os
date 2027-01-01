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
pub(crate) fn render_copilot_scene(s: &SceneSnapshot<'_>) -> (Vec<Value>, Vec<Value>) {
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

    // 4. Bottom-anchored prompt composer (`y = h - 72..h`) with v6 TextFieldState + Send button.
    let composer_h = 72u64;
    let composer_y = h.saturating_sub(composer_h).max(140);
    render_bottom_composer(&mut sb, &pal, s, w, h, composer_y);

    // 5. Clipped scrollable chat transcript (`y = 104..composer_y - 6`) with calm tonal bubbles + 4dp scrollbar.
    let chat_y = 104u64;
    let chat_h = composer_y.saturating_sub(chat_y + 6).max(36);
    render_chat_bubbles(&mut sb, &pal, s, w, chat_y, chat_h);

    sb.finish("RusticOS Copilot", w, h)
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
) {
    let vp = UiRect::new(0, chat_y, w, chat_h);
    let pad_x = 12u64;
    let inner_w = w.saturating_sub(pad_x * 2 + 8).max(150);
    let max_bubble_w = ((inner_w * 78) / 100).max(150).min(inner_w);
    let max_text_w = max_bubble_w.saturating_sub(24).max(80);

    struct Bubble<'a> {
        idx: usize,
        raw: &'a str,
        lines: Vec<String>,
        h: u64,
        family: u64,
    }

    let mut bubbles: Vec<Bubble<'_>> = Vec::with_capacity(s.transcript.len());
    for (idx, line) in s.transcript.iter().enumerate() {
        let family = if line.starts_with("[Tool]") {
            FAMILY_MONO
        } else {
            FAMILY_SANS
        };
        let wrapped = wrap_text_px(line, max_text_w, TYPE_SMALL, family, 3);
        let bh = 14 + (wrapped.len() as u64) * 16;
        bubbles.push(Bubble {
            idx,
            raw: line.as_str(),
            lines: wrapped,
            h: bh,
            family,
        });
    }

    let end_idx = bubbles
        .len()
        .saturating_sub(s.scroll_offset.min(bubbles.len().saturating_sub(1)));
    let mut selected_start = end_idx;
    let mut used_h = 0u64;
    let gap = 8u64;
    while selected_start > 0 {
        let cand_h = bubbles[selected_start - 1].h + if used_h > 0 { gap } else { 0 };
        if used_h + cand_h > chat_h && selected_start < end_idx {
            break;
        }
        used_h += cand_h;
        selected_start -= 1;
    }

    let total_content_h: u64 = bubbles
        .iter()
        .map(|b| b.h + gap)
        .sum::<u64>()
        .saturating_add(8);
    let hidden_above_h: u64 = bubbles[..selected_start].iter().map(|b| b.h + gap).sum();
    let mut scroll_state = ScrollState {
        offset_y: hidden_above_h,
        offset_x: 0,
        content_h: total_content_h,
        content_w: vp.w,
        viewport_h: vp.h,
        viewport_w: vp.w,
    };
    scroll_state.clamp();

    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    let mut cur_y = chat_y + 4;
    let chat_bottom = chat_y + chat_h;
    let right_edge = w.saturating_sub(pad_x + if scroll_state.can_scroll_y() { 8 } else { 0 });

    for b in &bubbles[selected_start..end_idx] {
        if cur_y + 20 > chat_bottom {
            break;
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

        let longest_px = b
            .lines
            .iter()
            .map(|l| text_width_family(l, TYPE_SMALL, WEIGHT_REGULAR, b.family))
            .max()
            .unwrap_or(80);
        let bw = longest_px.saturating_add(26).clamp(112, max_bubble_w);
        let bx = if is_user {
            right_edge.saturating_sub(bw).max(pad_x)
        } else {
            pad_x
        };
        let bh = b.h.min(chat_bottom.saturating_sub(cur_y));

        // Calm tonal bubbles with subtle 1px `border_subtle` hairlines (ZERO neon borders!).
        let (bg, fg) = if is_user {
            (pal.accent_soft, pal.text_primary)
        } else if is_error {
            (pal.danger_soft, pal.danger)
        } else if is_tool {
            (pal.success_soft, pal.success)
        } else if is_warn {
            (pal.warning_soft, pal.warning)
        } else if is_ai {
            (pal.bg_surface, pal.text_primary)
        } else {
            (pal.bg_elevated, pal.text_secondary)
        };

        sb.rounded_rect(bx, cur_y, bw, bh, RADIUS_LG, bg);
        sb.rounded_border(bx, cur_y, bw, bh, RADIUS_LG, 1, pal.border_subtle);
        let line_max_w = bw.saturating_sub(24);
        for (li, ltxt) in b.lines.iter().enumerate() {
            let ty = cur_y + 7 + (li as u64) * 16;
            if ty + 14 > cur_y + bh {
                break;
            }
            draw_text(
                sb,
                bx + 12,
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
            (bx, cur_y, bw, bh),
            &[],
        );
        cur_y += bh + gap;
    }

    sb.pop_clip();
    if selected_start > 0 || s.scroll_offset > 0 || scroll_state.can_scroll_y() {
        scroll_state.draw_scrollbar(sb, vp, pal);
    }
}

fn render_bottom_composer(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    s: &SceneSnapshot<'_>,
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

    // Calm v6 TextFieldState prompt input (`2px` accent focus ring ONLY when focused, `self_caret` automatic).
    let mut tf = TextFieldState::with_text(s.prompt, "Ask RusticOS Copilot...");
    tf.focused = s.prompt_focused;
    tf.render(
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

fn wrap_text_px(text: &str, max_px: u64, px: u16, family: u64, max_lines: usize) -> Vec<String> {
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
    let mut lines = Vec::new();
    let mut cur = String::new();

    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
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
                        last.push(' ');
                        last.push_str(word);
                    }
                    return lines;
                }
                cur.push_str(word);
            }
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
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
