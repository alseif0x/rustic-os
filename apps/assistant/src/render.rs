// SPDX-License-Identifier: Apache-2.0
//! Semantic scene renderer and draw-command builders for RusticOS Copilot (`/bin/assistant.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};

use crate::app::{
    NODE_APPLY_APPROVED, NODE_ASK, NODE_INSPECT_UI, NODE_MISSION_BADGE, NODE_PROMPT_INPUT,
    NODE_PROV_ANTHROPIC, NODE_PROV_GEMINI, NODE_PROV_OLLAMA, NODE_PROV_OPENAI, NODE_STATUS,
};
use crate::providers::LlmProvider;

const NODE_LINE_BASE: u64 = 100;

const BG_COLOR: u32 = 0xFF10_1826;
const HEADER_BG: u32 = 0xFF1E_293B;
const INPUT_BG: u32 = 0xFF0B_1220;
const TOOL_BG: u32 = 0xFF12_2624;
const BADGE_BG: u32 = 0xFF14_2A38;
const BORDER_COLOR: u32 = 0xFF33_4155;
const FOCUS_BORDER: u32 = 0xFF38_BDF8;
const TEXT_PRIMARY: u32 = 0xFFF1_F5F9;
const TEXT_MUTED: u32 = 0xFF94_A3B8;
const TEXT_ACCENT: u32 = 0xFF38_BDF8;
const TEXT_TOOL: u32 = 0xFF4A_DE80;
const TEXT_WARN: u32 = 0xFFF5_9E0B;
const ASK_BG: u32 = 0xFF25_63EB;
const APPLY_BG: u32 = 0xFF15_803D;
const INSPECT_BG: u32 = 0xFF47_5569;
const TAB_INACTIVE_BG: u32 = 0xFF33_4155;
const STATUS_BG: u32 = 0xFF09_0F1A;

/// Snapshot of Copilot UI state consumed by [`render_copilot_scene`].
pub(crate) struct SceneSnapshot<'a> {
    pub(crate) client_w: u32,
    pub(crate) client_h: u32,
    pub(crate) provider: LlmProvider,
    pub(crate) prompt: &'a str,
    pub(crate) transcript: &'a [String],
    pub(crate) mission_id: u64,
    pub(crate) mission_badge: &'a str,
    pub(crate) status_line: &'a str,
}

/// Renders the Copilot semantic tree and compositor draw commands.
pub(crate) fn render_copilot_scene(s: &SceneSnapshot<'_>) -> (Vec<Value>, Vec<Value>) {
    let w = u64::from(s.client_w);
    let h = u64::from(s.client_h);
    let mut child_ids = vec![
        Value::U64(NODE_PROV_OPENAI),
        Value::U64(NODE_PROV_ANTHROPIC),
        Value::U64(NODE_PROV_GEMINI),
        Value::U64(NODE_PROV_OLLAMA),
        Value::U64(NODE_PROMPT_INPUT),
        Value::U64(NODE_ASK),
        Value::U64(NODE_APPLY_APPROVED),
        Value::U64(NODE_INSPECT_UI),
        Value::U64(NODE_MISSION_BADGE),
        Value::U64(NODE_STATUS),
    ];

    let p_ollama_x = w.saturating_sub(72);
    let p_gemini_x = w.saturating_sub(142);
    let p_anth_x = w.saturating_sub(232);
    let p_oai_x = w.saturating_sub(302);
    let p_bg = |prov| {
        if s.provider == prov {
            ASK_BG
        } else {
            TAB_INACTIVE_BG
        }
    };

    let mut cmds = vec![
        cmd_rect("fill_rect", 0, 0, w, h, BG_COLOR),
        cmd_rect("fill_rect", 0, 0, w, 34, HEADER_BG),
        cmd_text(10, 9, TEXT_PRIMARY, "RusticOS Copilot"),
        cmd_rect("fill_rect", p_oai_x, 5, 64, 24, p_bg(LlmProvider::OpenAi)),
        cmd_text(p_oai_x + 8, 9, TEXT_PRIMARY, "OpenAI"),
        cmd_rect(
            "fill_rect",
            p_anth_x,
            5,
            84,
            24,
            p_bg(LlmProvider::Anthropic),
        ),
        cmd_text(p_anth_x + 6, 9, TEXT_PRIMARY, "Anthropic"),
        cmd_rect(
            "fill_rect",
            p_gemini_x,
            5,
            64,
            24,
            p_bg(LlmProvider::Gemini),
        ),
        cmd_text(p_gemini_x + 8, 9, TEXT_PRIMARY, "Gemini"),
        cmd_rect(
            "fill_rect",
            p_ollama_x,
            5,
            64,
            24,
            p_bg(LlmProvider::Ollama),
        ),
        cmd_text(p_ollama_x + 8, 9, TEXT_PRIMARY, "Ollama"),
    ];

    let input_y = 42u64;
    let input_w = w.saturating_sub(110).max(160);
    cmds.push(cmd_rect("fill_rect", 10, input_y, input_w, 26, INPUT_BG));
    cmds.push(cmd_rect("border", 10, input_y, input_w, 26, FOCUS_BORDER));
    let max_in_chars = (input_w.saturating_sub(12) / 8).max(12) as usize;
    let prompt_clip: String = s.prompt.chars().take(max_in_chars).collect();
    cmds.push(cmd_text(16, input_y + 5, TEXT_PRIMARY, &prompt_clip));

    let ask_x = 18 + input_w;
    let ask_w = w.saturating_sub(ask_x + 10).max(76);
    cmds.push(cmd_rect("fill_rect", ask_x, input_y, ask_w, 26, ASK_BG));
    cmds.push(cmd_text(ask_x + 12, input_y + 5, TEXT_PRIMARY, "Ask AI"));

    let btn_y = 76u64;
    cmds.push(cmd_rect("fill_rect", 10, btn_y, 132, 24, APPLY_BG));
    cmds.push(cmd_text(18, btn_y + 4, TEXT_PRIMARY, "Apply Approved"));
    cmds.push(cmd_rect("fill_rect", 150, btn_y, 96, 24, INSPECT_BG));
    cmds.push(cmd_text(158, btn_y + 4, TEXT_PRIMARY, "Inspect UI"));

    let badge_x = 254u64;
    let badge_w = w.saturating_sub(badge_x + 10).max(120);
    let badge_chars = (badge_w.saturating_sub(12) / 8).max(12) as usize;
    let badge_clip: String = s.mission_badge.chars().take(badge_chars).collect();
    let badge_border = if s.mission_id > 0 {
        TEXT_TOOL
    } else {
        BORDER_COLOR
    };
    cmds.push(cmd_rect("fill_rect", badge_x, btn_y, badge_w, 24, BADGE_BG));
    cmds.push(cmd_rect(
        "border",
        badge_x,
        btn_y,
        badge_w,
        24,
        badge_border,
    ));
    cmds.push(cmd_text(
        badge_x + 6,
        btn_y + 4,
        if s.mission_id > 0 {
            TEXT_TOOL
        } else {
            TEXT_ACCENT
        },
        &badge_clip,
    ));

    let log_y = 108u64;
    let log_h = h.saturating_sub(log_y + 30);
    cmds.push(cmd_rect(
        "fill_rect",
        10,
        log_y,
        w.saturating_sub(20),
        log_h,
        INPUT_BG,
    ));
    cmds.push(cmd_rect(
        "border",
        10,
        log_y,
        w.saturating_sub(20),
        log_h,
        BORDER_COLOR,
    ));

    let max_line_chars = (w.saturating_sub(36) / 8).max(20) as usize;
    let mut line_nodes = Vec::new();
    for (idx, line) in s.transcript.iter().enumerate() {
        let y = log_y + 6 + (idx as u64) * 21;
        if y + 19 > log_y + log_h {
            break;
        }
        let is_tool = line.starts_with("[Tool]");
        if is_tool {
            cmds.push(cmd_rect(
                "fill_rect",
                14,
                y.saturating_sub(1),
                w.saturating_sub(28),
                19,
                TOOL_BG,
            ));
        }
        let color = if is_tool {
            TEXT_TOOL
        } else if line.starts_with("AI:") || line.starts_with("Approved") {
            TEXT_ACCENT
        } else if line.starts_with("Approval") || line.starts_with("Snapshot") {
            TEXT_WARN
        } else {
            TEXT_PRIMARY
        };
        let clipped: String = line.chars().take(max_line_chars).collect();
        cmds.push(cmd_text(18, y + 1, color, &clipped));

        let nid = NODE_LINE_BASE + idx as u64;
        child_ids.push(Value::U64(nid));
        line_nodes.push(make_node(
            nid,
            "paragraph",
            &format!("line_{idx}"),
            line,
            "",
            false,
            (16, y, w.saturating_sub(32), 19),
            &[],
            Vec::new(),
        ));
    }

    let status_y = h.saturating_sub(24);
    cmds.push(cmd_rect("fill_rect", 0, status_y, w, 24, STATUS_BG));
    cmds.push(cmd_text(10, status_y + 4, TEXT_MUTED, s.status_line));

    let mut nodes = vec![
        make_node(
            0,
            "window",
            "RusticOS Copilot",
            s.status_line,
            "",
            false,
            (0, 0, w, h),
            &[],
            child_ids,
        ),
        make_node(
            NODE_PROV_OPENAI,
            "button",
            "provider_openai",
            "OpenAI",
            "",
            false,
            (p_oai_x, 5, 64, 24),
            &["focus", "click"],
            Vec::new(),
        ),
        make_node(
            NODE_PROV_ANTHROPIC,
            "button",
            "provider_anthropic",
            "Anthropic",
            "",
            false,
            (p_anth_x, 5, 84, 24),
            &["focus", "click"],
            Vec::new(),
        ),
        make_node(
            NODE_PROV_GEMINI,
            "button",
            "provider_gemini",
            "Gemini",
            "",
            false,
            (p_gemini_x, 5, 64, 24),
            &["focus", "click"],
            Vec::new(),
        ),
        make_node(
            NODE_PROV_OLLAMA,
            "button",
            "provider_ollama",
            "Ollama",
            "",
            false,
            (p_ollama_x, 5, 64, 24),
            &["focus", "click"],
            Vec::new(),
        ),
        make_node(
            NODE_PROMPT_INPUT,
            "text_input",
            "prompt",
            "",
            s.prompt,
            true,
            (10, input_y, input_w, 26),
            &["focus", "set_value", "submit"],
            Vec::new(),
        ),
        make_node(
            NODE_ASK,
            "button",
            "ask",
            "Ask AI",
            "",
            false,
            (ask_x, input_y, ask_w, 26),
            &["focus", "click"],
            Vec::new(),
        ),
        make_node(
            NODE_APPLY_APPROVED,
            "button",
            "apply_approved",
            "Apply Approved",
            "",
            false,
            (10, btn_y, 132, 24),
            &["focus", "click"],
            Vec::new(),
        ),
        make_node(
            NODE_INSPECT_UI,
            "button",
            "inspect_ui",
            "Inspect UI",
            "",
            false,
            (150, btn_y, 96, 24),
            &["focus", "click"],
            Vec::new(),
        ),
        make_node(
            NODE_MISSION_BADGE,
            "label",
            "mission_badge",
            s.mission_badge,
            "",
            false,
            (badge_x, btn_y, badge_w, 24),
            &[],
            Vec::new(),
        ),
        make_node(
            NODE_STATUS,
            "label",
            "status",
            s.status_line,
            "",
            false,
            (10, status_y + 4, w.saturating_sub(20), 18),
            &[],
            Vec::new(),
        ),
    ];
    nodes.extend(line_nodes);
    (nodes, cmds)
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

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

#[allow(clippy::too_many_arguments)]
fn make_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: Vec<Value>,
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
        (String::from("children"), Value::List(children)),
    ])
}
