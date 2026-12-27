// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 semantic scene renderer and draw-command builders for RusticOS Copilot (`/bin/assistant.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SceneBuilder, ShellThemeSnapshot,
    ThemePalette, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
    parse_shell_config, query_shell_config_request,
};

use crate::app::{
    AssistantBus, NODE_APPLY_APPROVED, NODE_ASK, NODE_BUDGET_BADGE, NODE_CANCEL, NODE_CLEAR,
    NODE_INSPECT_UI, NODE_MISSION_BADGE, NODE_PROMPT_INPUT, NODE_PROV_ANTHROPIC, NODE_PROV_GEMINI,
    NODE_PROV_OLLAMA, NODE_PROV_OPENAI, NODE_RESUME, NODE_STATUS,
};
use crate::providers::LlmProvider;

const NODE_LINE_BASE: u64 = 100;
const CHAR_W: u64 = 7;

/// Snapshot of Copilot UI state consumed by [`render_copilot_scene`].
pub(crate) struct SceneSnapshot<'a> {
    pub(crate) client_w: u32,
    pub(crate) client_h: u32,
    pub(crate) provider: LlmProvider,
    pub(crate) model: &'a str,
    pub(crate) prompt: &'a str,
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

/// Queries `ui.shell_config` (with `session.status` theme fallback) for live Dark/Light/Accent sync.
pub(crate) fn sync_copilot_theme(
    bus: &mut impl AssistantBus,
    current: &mut ShellThemeSnapshot,
) -> bool {
    let mut next = ShellThemeSnapshot::default();
    let mut got_theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
    {
        got_theme_from_shell = resp.payload.get("theme").and_then(Value::as_str).is_some();
        next = parse_shell_config(&resp.payload);
    }
    if !got_theme_from_shell
        && let Ok(resp) = bus.call(&ui_req("theme", Vec::new()))
        && resp.status.is_ok()
        && let Some(theme) = resp.payload.get("theme").and_then(Value::as_str)
    {
        next.dark = !theme.eq_ignore_ascii_case("light");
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
    }
    if next != *current {
        *current = next;
        true
    } else {
        false
    }
}

/// Renders the Aurora Forge v5 Copilot semantic tree and compositor draw commands.
pub(crate) fn render_copilot_scene(s: &SceneSnapshot<'_>) -> (Vec<Value>, Vec<Value>) {
    let w = u64::from(s.client_w).max(280);
    let h = u64::from(s.client_h).max(220);
    let pal = s.theme.palette();

    let mut sb = SceneBuilder::new();
    sb.window_bg(&pal, w, h);

    // 1. Compact top header bar (`y = 0..44`) with Copilot icon, model pill, provider pills & Clear.
    render_header(&mut sb, &pal, s, w);

    // 2. Compact CoW Mission, Guard, Cancel, and Resume action strip (`y = 44..78`).
    render_action_strip(&mut sb, &pal, s, w);

    // 3. Compact live budget & turn phase strip (`y = 78..102`).
    render_budget_strip(&mut sb, &pal, s, w);

    // 4. Bottom-anchored prompt composer (`y = h - 72..h`) with rounded input + copper Send button.
    let composer_h = 72u64;
    let composer_y = h.saturating_sub(composer_h).max(140);
    render_bottom_composer(&mut sb, &pal, s, w, h, composer_y);

    // 5. Scrollable middle chat message area (`y = 104..composer_y - 6`) with rounded chat bubbles.
    let chat_y = 104u64;
    let chat_h = composer_y.saturating_sub(chat_y + 6).max(36);
    render_chat_bubbles(&mut sb, &pal, s, w, chat_y, chat_h);

    sb.finish("RusticOS Copilot", w, h)
}

fn render_header(sb: &mut SceneBuilder, pal: &ThemePalette, s: &SceneSnapshot<'_>, w: u64) {
    sb.fill_rect(0, 0, w, 44, pal.bg_surface);
    sb.divider(pal, 0, 43, w);

    sb.icon(12, 13, 18, icon::COPILOT, pal.accent);
    sb.text_px(
        36,
        13,
        14,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        "Copilot",
    );

    let compact = w < 560;
    let clear_w = if compact { 44u64 } else { 52u64 };
    let oai_w = if compact { 48u64 } else { 58u64 };
    let anth_w = if compact { 60u64 } else { 74u64 };
    let gem_w = if compact { 48u64 } else { 58u64 };
    let oll_w = if compact { 48u64 } else { 58u64 };
    let gap = 5u64;

    let clear_x = w.saturating_sub(clear_w + 10);
    let oll_x = clear_x.saturating_sub(oll_w + gap + 3);
    let gem_x = oll_x.saturating_sub(gem_w + gap);
    let anth_x = gem_x.saturating_sub(anth_w + gap);
    let oai_x = anth_x.saturating_sub(oai_w + gap);

    // Show model pill between title and provider pills when space allows.
    let model_x = 100u64;
    if oai_x > model_x + 76 {
        let max_badge_w = oai_x.saturating_sub(model_x + 12).min(138);
        let model_lbl = truncate_chars(
            s.model,
            (max_badge_w.saturating_sub(14) / 7).max(5) as usize,
        );
        sb.badge(
            &model_lbl,
            BadgeTone::Accent,
            model_x,
            12,
            max_badge_w,
            20,
            pal,
        );
    }

    let p_style = |prov: LlmProvider| {
        if s.provider == prov {
            ButtonStyle::ActivePill
        } else {
            ButtonStyle::Ghost
        }
    };

    sb.button(
        NODE_PROV_OPENAI,
        "provider_openai",
        "OpenAI",
        p_style(LlmProvider::OpenAi),
        oai_x,
        9,
        oai_w,
        26,
        pal,
    );
    sb.button(
        NODE_PROV_ANTHROPIC,
        "provider_anthropic",
        if compact { "Claude" } else { "Anthropic" },
        p_style(LlmProvider::Anthropic),
        anth_x,
        9,
        anth_w,
        26,
        pal,
    );
    sb.button(
        NODE_PROV_GEMINI,
        "provider_gemini",
        "Gemini",
        p_style(LlmProvider::Gemini),
        gem_x,
        9,
        gem_w,
        26,
        pal,
    );
    sb.button(
        NODE_PROV_OLLAMA,
        "provider_ollama",
        "Ollama",
        p_style(LlmProvider::Ollama),
        oll_x,
        9,
        oll_w,
        26,
        pal,
    );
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
        let badge_chars = (badge_w.saturating_sub(14) / CHAR_W).max(8) as usize;
        let badge_clip = truncate_chars(s.mission_badge, badge_chars);
        let tone = if s.mission_id > 0 {
            BadgeTone::Success
        } else {
            BadgeTone::Info
        };
        sb.badge(&badge_clip, tone, badge_x, strip_y + 6, badge_w, 22, pal);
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
    let budget_clip = truncate_chars(s.budget_summary, (budget_w / CHAR_W).max(14) as usize);
    sb.text_px(
        12,
        bar_y + 6,
        11,
        WEIGHT_MEDIUM,
        FAMILY_MONO,
        pal.text_secondary,
        &budget_clip,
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
    let pad_x = 12u64;
    let inner_w = w.saturating_sub(pad_x * 2).max(160);
    let max_bubble_w = ((inner_w * 78) / 100).max(150).min(inner_w);
    let max_chars = (max_bubble_w.saturating_sub(24) / CHAR_W).max(18) as usize;

    // Pre-wrap transcript lines into visual bubble specs so we can lay them out cleanly bottom-up.
    struct Bubble<'a> {
        idx: usize,
        raw: &'a str,
        lines: Vec<String>,
        h: u64,
    }

    let mut bubbles: Vec<Bubble<'_>> = Vec::with_capacity(s.transcript.len());
    for (idx, line) in s.transcript.iter().enumerate() {
        let wrapped = wrap_text(line, max_chars, 3);
        let bh = 12 + (wrapped.len() as u64) * 16;
        bubbles.push(Bubble {
            idx,
            raw: line.as_str(),
            lines: wrapped,
            h: bh,
        });
    }

    let end_idx = bubbles
        .len()
        .saturating_sub(s.scroll_offset.min(bubbles.len().saturating_sub(1)));
    let mut selected_start = end_idx;
    let mut used_h = 0u64;
    let gap = 7u64;
    while selected_start > 0 {
        let cand_h = bubbles[selected_start - 1].h + if used_h > 0 { gap } else { 0 };
        if used_h + cand_h > chat_h && selected_start < end_idx {
            break;
        }
        used_h += cand_h;
        selected_start -= 1;
    }

    let mut cur_y = chat_y + 4;
    let chat_bottom = chat_y + chat_h;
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

        let longest = b
            .lines
            .iter()
            .map(|l| l.chars().count() as u64)
            .max()
            .unwrap_or(10);
        let bw = (longest.saturating_mul(CHAR_W) + 26).clamp(112, max_bubble_w);
        let bx = if is_user {
            w.saturating_sub(pad_x + bw)
        } else {
            pad_x
        };
        let bh = b.h.min(chat_bottom.saturating_sub(cur_y));

        let (bg, border, fg, family) = if is_user {
            (pal.accent_soft, pal.accent, pal.text_primary, FAMILY_SANS)
        } else if is_error {
            (pal.danger_soft, pal.danger, pal.danger, FAMILY_SANS)
        } else if is_tool {
            (pal.success_soft, pal.success, pal.success, FAMILY_MONO)
        } else if is_warn {
            (pal.warning_soft, pal.warning, pal.warning, FAMILY_SANS)
        } else if is_ai {
            (
                pal.bg_surface,
                pal.border_strong,
                pal.text_primary,
                FAMILY_SANS,
            )
        } else {
            (
                pal.bg_elevated,
                pal.border_subtle,
                pal.text_secondary,
                FAMILY_SANS,
            )
        };

        sb.rounded_rect(bx, cur_y, bw, bh, 10, bg);
        sb.rounded_border(bx, cur_y, bw, bh, 10, 1, border);
        for (li, ltxt) in b.lines.iter().enumerate() {
            let ty = cur_y + 6 + (li as u64) * 16;
            if ty + 14 > cur_y + bh {
                break;
            }
            sb.text_px(bx + 12, ty, 12, WEIGHT_REGULAR, family, fg, ltxt);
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

    // Visual scroll indicator on right edge when scrolled or overflowed.
    if selected_start > 0 || s.scroll_offset > 0 {
        let track_x = w.saturating_sub(6);
        sb.rounded_rect(
            track_x,
            chat_y + 4,
            4,
            chat_h.saturating_sub(8),
            2,
            pal.bg_elevated,
        );
        let total = bubbles.len().max(1) as u64;
        let vis = (end_idx.saturating_sub(selected_start)).max(1) as u64;
        let track_h = chat_h.saturating_sub(8);
        let thumb_h = ((track_h * vis) / total).clamp(16, track_h);
        let max_off = bubbles.len().saturating_sub(vis as usize).max(1) as u64;
        let from_top = (max_off.saturating_sub(s.scroll_offset as u64)).min(max_off);
        let thumb_y = chat_y + 4 + ((track_h.saturating_sub(thumb_h)) * from_top) / max_off;
        sb.rounded_rect(track_x, thumb_y, 4, thumb_h, 2, pal.accent);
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

    // Rounded prompt composer input with accent focus ring (`role = "text_input"`).
    sb.rounded_rect(12, input_y, input_w, input_h, 10, pal.bg_input);
    sb.rounded_border(12, input_y, input_w, input_h, 10, 2, pal.accent);
    let max_in_chars = (input_w.saturating_sub(22) / CHAR_W).max(12) as usize;
    let (display, fg) = if s.prompt.is_empty() {
        (String::from("Ask RusticOS Copilot..."), pal.text_muted)
    } else {
        (truncate_chars(s.prompt, max_in_chars), pal.text_primary)
    };
    sb.text_px(
        22,
        center_text_y(input_y, input_h, 13),
        13,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        fg,
        &display,
    );
    sb.push_node(
        NODE_PROMPT_INPUT,
        "text_input",
        "prompt",
        "",
        s.prompt,
        true,
        (12, input_y, input_w, input_h),
        &["focus", "click", "set_value", "submit"],
    );

    // Copper primary Send button (`NODE_ASK`, `name = "ask"`).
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
    let status_clip = truncate_chars(
        s.status_line,
        (w.saturating_sub(24) / CHAR_W).max(16) as usize,
    );
    sb.text_px(
        12,
        status_y,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_muted,
        &status_clip,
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

fn wrap_text(text: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    if max_chars == 0 || max_lines == 0 {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;

    for word in text.split_whitespace() {
        let wlen = word.chars().count();
        if cur_len == 0 {
            if wlen <= max_chars {
                cur.push_str(word);
                cur_len = wlen;
            } else {
                let clipped = truncate_chars(word, max_chars);
                cur.push_str(&clipped);
                cur_len = max_chars;
            }
        } else if cur_len + 1 + wlen <= max_chars {
            cur.push(' ');
            cur.push_str(word);
            cur_len += 1 + wlen;
        } else {
            lines.push(core::mem::take(&mut cur));
            if lines.len() >= max_lines {
                if let Some(last) = lines.last_mut() {
                    *last = truncate_chars(last, max_chars.saturating_sub(3)) + "...";
                }
                return lines;
            }
            let piece = if wlen <= max_chars {
                String::from(word)
            } else {
                truncate_chars(word, max_chars)
            };
            cur_len = piece.chars().count();
            cur = piece;
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return String::from(text);
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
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
}
