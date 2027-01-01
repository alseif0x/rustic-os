// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 regression tests for `/bin/store.elf`: dynamic visible row counts on compact
//! `480x360` and tall `2560x1600` windows, full scroll reachability, and persistent `TextFieldState`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::{NODE_INPUT_REPO_URL, PkgKind, StoreBus, StoreConfig, StoreItem, StoreState, execute};
use crate::scene::{build_scene_client, visible_package_rows};

struct V6StoreBus {
    events: VecDeque<(u64, &'static str, &'static str)>,
    pkg_count: usize,
    clipboard: String,
    last_nodes: Vec<Value>,
}

impl StoreBus for V6StoreBus {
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
            ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(9))])),
            ("ui", "set_scene") => {
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_nodes = nodes.clone();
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
            ("pkg", "list") => {
                let mut list = Vec::new();
                for i in 0..self.pkg_count {
                    list.push(Value::Map(vec![
                        (String::from("name"), Value::Str(format!("pkg-{i:02}"))),
                        (String::from("version"), Value::Str(String::from("1.0.0"))),
                        (String::from("installed"), Value::Bool(true)),
                        (String::from("size"), Value::U64(1024)),
                    ]));
                }
                ok(Value::Map(vec![(
                    String::from("packages"),
                    Value::List(list),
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
            _ => ok(Value::Map(Vec::new())),
        }
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn store_v6_dynamic_visible_rows_compact_scroll_reachability_and_tall_2560x1600() {
    assert_eq!(visible_package_rows(360, false), 3);
    assert!(
        visible_package_rows(1564, false) >= 20,
        "2560x1600 viewport must show >= 20 rows instead of legacy cap 6 (got {})",
        visible_package_rows(1564, false)
    );

    // 1. Compact 480x360 with 6 packages: previously max_scroll = 6 - 6 = 0 made pkg-03..pkg-05
    //    unreachable! Dynamic visible_rows = 3 makes max_scroll = 3 so pkg-05 is reachable.
    let mut bus = V6StoreBus {
        events: VecDeque::from(vec![
            (0, "resize", "480x360"),
            (0, "scroll", "-1"),
            (0, "scroll", "-1"),
            (0, "scroll", "-1"),
        ]),
        pkg_count: 6,
        clipboard: String::new(),
        last_nodes: Vec::new(),
    };
    let cfg = StoreConfig {
        w: 482,
        h: 396,
        max_idle_polls: 1,
        ..StoreConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert!(
        bus.last_nodes
            .iter()
            .any(|n| n.get("name").and_then(Value::as_str) == Some("PkgAction_pkg-05")),
        "compact 480x360 window must scroll all the way to pkg-05"
    );

    // 2. Tall 2560x1600 viewport with 24 packages fills naturally (> 18 visible rows).
    let mut state = StoreState::new(&StoreConfig::default());
    for i in 0..24 {
        state.items.push(StoreItem {
            name: format!("app-{i:02}"),
            version: String::from("2.0.0"),
            kind: PkgKind::RepoAvailable,
            source: format!("/repo/app-{i:02}.rpkg"),
            size_bytes: 8192,
            launch_exec: None,
        });
    }
    let (tall_nodes, _) = build_scene_client(&state, 2560, 1564);
    let rendered_rows = tall_nodes
        .iter()
        .filter(|n| {
            n.get("name")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("PkgAction_"))
        })
        .count();
    assert_eq!(
        rendered_rows, 24,
        "2560x1600 viewport must render all 24 packages without 6-row void"
    );
}

#[test]
fn store_v6_persistent_text_field_preserves_caret_selection_and_clipboard() {
    let mut bus = V6StoreBus {
        events: VecDeque::from(vec![
            (NODE_INPUT_REPO_URL, "click", ""),
            (NODE_INPUT_REPO_URL, "select_all", ""),
            (NODE_INPUT_REPO_URL, "text", "https://ota.test"),
            // Move caret left 4 chars (before "test"), insert "dev." -> proves caret persists across frames!
            (NODE_INPUT_REPO_URL, "key", "Left"),
            (NODE_INPUT_REPO_URL, "key", "Left"),
            (NODE_INPUT_REPO_URL, "key", "Left"),
            (NODE_INPUT_REPO_URL, "key", "Left"),
            (NODE_INPUT_REPO_URL, "text", "dev."),
            // Select all, copy, cut, paste back via clipboard_get
            (NODE_INPUT_REPO_URL, "select_all", ""),
            (NODE_INPUT_REPO_URL, "clipboard_copy", ""),
            (NODE_INPUT_REPO_URL, "clipboard_cut", ""),
            (NODE_INPUT_REPO_URL, "clipboard_paste", ""),
        ]),
        pkg_count: 1,
        clipboard: String::new(),
        last_nodes: Vec::new(),
    };
    let cfg = StoreConfig {
        max_idle_polls: 1,
        ..StoreConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();

    assert_eq!(bus.clipboard, "https://ota.dev.test");
    let repo_node = bus
        .last_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_INPUT_REPO_URL))
        .expect("repo url node");
    assert_eq!(
        repo_node.get("value").and_then(Value::as_str),
        Some("https://ota.dev.test")
    );
}

#[test]
fn store_handles_open_path_rpkg_and_shell_config_changed() {
    struct HandoffBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        shell_reads: u32,
        last_nodes: Vec<Value>,
    }
    impl StoreBus for HandoffBus {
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
                    let pack = if self.shell_reads >= 2 {
                        "alabaster"
                    } else {
                        "obsidian"
                    };
                    ok(Value::Map(vec![
                        (String::from("theme_pack"), Value::Str(String::from(pack))),
                        (
                            String::from("theme"),
                            Value::Str(String::from(if pack == "alabaster" {
                                "light"
                            } else {
                                "dark"
                            })),
                        ),
                    ]))
                }
                ("ui", "set_scene") => {
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        self.last_nodes = nodes.clone();
                    }
                    ok(Value::Null)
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
                _ => ok(Value::Map(Vec::new())),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = HandoffBus {
        events: VecDeque::from([
            (0, "open_path", "/packages/demo-tool.rpkg"),
            (0, "shell_config_changed", ""),
        ]),
        shell_reads: 0,
        last_nodes: Vec::new(),
    };
    let cfg = StoreConfig {
        max_idle_polls: 1,
        ..StoreConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert!(
        bus.last_nodes
            .iter()
            .any(|n| n.get("name").and_then(Value::as_str) == Some("PkgAction_demo-tool")),
        "open_path must stage the local .rpkg into visible Store items"
    );
    assert!(
        bus.shell_reads >= 2,
        "shell_config_changed must refresh Store theme immediately"
    );
}
