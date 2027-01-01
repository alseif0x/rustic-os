// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 regression tests for `/bin/assistant.elf` (RusticOS Copilot):
//! - Full multi-line (> 3 lines) chat replies & tool outputs in a clipped scrollable transcript
//! - Empty initial prompt with clean placeholder (zero debug M14 text)
//! - Persistent `TextFieldState` preserving caret, selection, and clipboard across frames

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::ShellThemeSnapshot;

use super::{
    AssistantBus, AssistantConfig, AssistantUiState, NODE_ASK, NODE_PROMPT_INPUT, execute,
};
use crate::providers::LlmProvider;
use crate::render::{PROMPT_PLACEHOLDER, SceneSnapshot, render_copilot_scene};

#[test]
fn copilot_v6_renders_multiline_chat_bubbles_beyond_3_lines_with_clip_scroll() {
    let long_reply = String::from(
        "AI: Line one explains RusticFS copy-on-write snapshots in complete detail so nothing gets cut off.\n\
         Line two covers atomic B-tree root pointer swaps on commit with zero partial writes.\n\
         Line three describes bounded capability grants and human-in-the-loop Agent Guard approvals.\n\
         Line four verifies that multi-line responses keep rendering cleanly past the old three-line limit.\n\
         Line five confirms smooth pixel scrolling inside the clipped transcript viewport.\n\
         Line six final marker END_OF_LONG_REPLY.",
    );
    let long_tool = String::from(
        "[Tool] snap.list -> 6 snapshots:\n\
         1. boot-clean\n\
         2. ai-pre-1\n\
         3. ai-pre-2\n\
         4. release-v6\n\
         5. TOOL_TAIL_VISIBLE",
    );
    let transcript = vec![
        String::from("You: Give me a detailed snapshot summary"),
        long_tool,
        long_reply,
    ];
    let theme = ShellThemeSnapshot::default();
    let (_nodes, cmds) = render_copilot_scene(&SceneSnapshot {
        client_w: 960,
        client_h: 720,
        provider: LlmProvider::OpenAi,
        model: "gpt-4o-mini",
        prompt: "",
        prompt_focused: true,
        transcript: &transcript,
        scroll_offset: 0,
        mission_id: 1,
        mission_badge: "Mission #1",
        budget_summary: "Turns 1/8 | 1s/120s | ~200/32000 tok",
        phase_label: "Ready",
        is_active: false,
        is_paused: false,
        status_line: "Ready",
        theme: &theme,
    });

    let drawn_texts: Vec<&str> = cmds
        .iter()
        .filter_map(|c| c.get("text").and_then(Value::as_str))
        .collect();
    assert!(
        drawn_texts.iter().any(|t| t.contains("END_OF_LONG_REPLY")),
        "multi-line AI reply (>3 lines) must not be truncated: {:?}",
        drawn_texts
    );
    assert!(
        drawn_texts.iter().any(|t| t.contains("TOOL_TAIL_VISIBLE")),
        "multi-line tool output (>3 lines) must not be truncated: {:?}",
        drawn_texts
    );
    assert!(
        cmds.iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
            && cmds
                .iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip"))
    );
}

#[test]
fn copilot_v6_initial_prompt_is_empty_and_persistent_text_field_preserves_caret_clipboard() {
    let cfg = AssistantConfig::parse("url=https://api.openai.com/v1/chat/completions").unwrap();
    let mut ui = AssistantUiState::new(680, 460, &cfg, None);
    assert!(
        ui.prompt_field.text.is_empty(),
        "initial prompt must be empty, got {:?}",
        ui.prompt_field.text
    );
    assert_eq!(ui.prompt_field.placeholder, PROMPT_PLACEHOLDER);

    let (init_nodes, _) = ui.render_scene();
    let init_prompt = init_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_PROMPT_INPUT))
        .expect("prompt node");
    assert_eq!(init_prompt.get("value").and_then(Value::as_str), Some(""));
    assert_eq!(
        init_prompt.get("text").and_then(Value::as_str),
        Some(PROMPT_PLACEHOLDER)
    );

    // Interactive execute() test: empty prompt click on real endpoint sends zero requests,
    // and persistent TextFieldState preserves caret across frames (`Left`, insert, copy/cut/paste).
    struct PromptBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        clipboard: String,
        last_prompt_value: String,
        net_calls: usize,
    }
    impl AssistantBus for PromptBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload: Value| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(4))])),
                ("ui", "set_scene") => {
                    assert!(matches!(req.arg("scene_bin"), Some(Value::Bytes(b)) if b.len() >= 4));
                    if let Some(Value::List(nodes)) = req.arg("nodes")
                        && let Some(p) = nodes.iter().find(|n| {
                            n.get("id").and_then(Value::as_u64) == Some(NODE_PROMPT_INPUT)
                        })
                    {
                        self.last_prompt_value =
                            String::from(p.get("value").and_then(Value::as_str).unwrap_or(""));
                    }
                    ok(Value::Null)
                }
                ("ui", "clipboard_set") => {
                    self.clipboard =
                        String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                    ok(Value::Null)
                }
                ("ui", "clipboard_get") => ok(Value::Map(vec![(
                    String::from("text"),
                    Value::Str(self.clipboard.clone()),
                )])),
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front() {
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                ("net", _) => {
                    self.net_calls += 1;
                    Err(RBusError::Denied)
                }
                _ => ok(Value::Null),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = PromptBus {
        events: VecDeque::from(vec![
            // Clicking Send on empty prompt on real OpenAI endpoint sends zero requests.
            (NODE_ASK, "click", ""),
            // Type "hello world", move left 5 chars, insert "Rustic " -> proves persistent caret!
            (NODE_PROMPT_INPUT, "text", "hello world"),
            (NODE_PROMPT_INPUT, "key", "Left"),
            (NODE_PROMPT_INPUT, "key", "Left"),
            (NODE_PROMPT_INPUT, "key", "Left"),
            (NODE_PROMPT_INPUT, "key", "Left"),
            (NODE_PROMPT_INPUT, "key", "Left"),
            (NODE_PROMPT_INPUT, "text", "Rustic "),
            (NODE_PROMPT_INPUT, "select_all", ""),
            (NODE_PROMPT_INPUT, "clipboard_copy", ""),
            (NODE_PROMPT_INPUT, "clipboard_cut", ""),
            (NODE_PROMPT_INPUT, "clipboard_paste", ""),
            (0, "close", ""),
        ]),
        clipboard: String::new(),
        last_prompt_value: String::new(),
        net_calls: 0,
    };
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.prompts_sent, 0);
    assert_eq!(bus.net_calls, 0);
    assert_eq!(bus.clipboard, "hello Rustic world");
    assert_eq!(bus.last_prompt_value, "hello Rustic world");
}

#[test]
fn assistant_syncs_theme_immediately_on_shell_config_changed() {
    struct SyncBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        shell_reads: u32,
    }
    impl AssistantBus for SyncBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload: Value| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(4))])),
                ("ui", "shell_config") => {
                    self.shell_reads += 1;
                    ok(Value::Map(vec![(
                        String::from("theme_pack"),
                        Value::Str(String::from(if self.shell_reads >= 2 {
                            "alabaster"
                        } else {
                            "obsidian"
                        })),
                    )]))
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front() {
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                _ => ok(Value::Null),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = SyncBus {
        events: VecDeque::from([(0, "shell_config_changed", ""), (0, "close", "")]),
        shell_reads: 0,
    };
    let cfg = AssistantConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();
    assert!(
        bus.shell_reads >= 2,
        "shell_config_changed must refresh Assistant theme immediately"
    );
}
