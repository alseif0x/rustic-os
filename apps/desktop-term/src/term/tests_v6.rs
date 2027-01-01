// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 visual and productivity tests for `/bin/desktop-term.elf`:
//! multi-tab lifecycle, `Ctrl+R` reverse-i-search, `Tab` LCP command/path completion,
//! `Ctrl+Shift+C`/`V` clipboard & double/triple-click selection, dynamic PTY resize,
//! expanded POSIX/system commands + pipes + `>`/`>>` redirections, and all 5 `ThemePack`
//! `TerminalPalette` themes with `push_clip`/`pop_clip` and `4dp` floating scrollbar.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{ShellThemeSnapshot, ThemePack},
};

use super::tabs::{MAX_TABS, NODE_TAB_BASE, NODE_TAB_CLOSE_BASE, NODE_TAB_NEW};
use super::*;

type VfsDirListing = (String, Vec<(&'static str, &'static str, u64)>);

struct MockV6TermBus {
    events: VecDeque<(u64, &'static str, String)>,
    scenes: Vec<(Vec<Value>, Vec<Value>)>,
    closed_windows: Vec<u64>,
    clipboard: String,
    vfs_files: Vec<(String, String)>,
    vfs_entries: Vec<VfsDirListing>,
    pty_resizes: Vec<(u64, u64, u64)>,
    pty_closed: Vec<u64>,
    ejected_usb: bool,
    bt_paired: Option<String>,
    audio_volume: u64,
    audio_muted: bool,
    shell_theme_pack: String,
    yielded_frame: bool,
    tick: u64,
}

impl MockV6TermBus {
    fn new() -> Self {
        Self {
            events: VecDeque::new(),
            scenes: Vec::new(),
            closed_windows: Vec::new(),
            clipboard: String::new(),
            vfs_files: vec![(
                String::from("/etc/motd"),
                String::from("cherry\napple\nbanana\napple\ndelta\n"),
            )],
            vfs_entries: vec![
                (
                    String::from("/"),
                    vec![
                        ("bin", "dir", 0),
                        ("etc", "dir", 0),
                        ("work", "dir", 0),
                        ("welcome.txt", "file", 42),
                    ],
                ),
                (
                    String::from("/work"),
                    vec![
                        ("alpha_one.rs", "file", 120),
                        ("alpha_two.rs", "file", 240),
                        ("notes.md", "file", 64),
                        ("sub", "dir", 0),
                    ],
                ),
            ],
            pty_resizes: Vec::new(),
            pty_closed: Vec::new(),
            ejected_usb: false,
            bt_paired: None,
            audio_volume: 65,
            audio_muted: false,
            shell_theme_pack: String::from("obsidian"),
            yielded_frame: false,
            tick: 200,
        }
    }

    fn push_text(&mut self, text: &str) {
        for ch in text.chars() {
            self.events.push_back((0, "key", ch.to_string()));
        }
    }

    fn push_key(&mut self, key: &str) {
        self.events.push_back((0, "key", String::from(key)));
    }

    fn push_shortcut(&mut self, sc: &str) {
        self.events.push_back((0, "shortcut", String::from(sc)));
    }

    fn push_click(&mut self, node_id: u64, arg: &str) {
        self.events.push_back((node_id, "click", String::from(arg)));
    }

    fn push_close(&mut self) {
        self.events.push_back((0, "close", String::new()));
    }

    fn all_scene_texts(&self) -> Vec<String> {
        self.scenes
            .iter()
            .flat_map(|(nodes, _)| {
                nodes
                    .iter()
                    .filter_map(|n| n.get("text").and_then(Value::as_str).map(String::from))
            })
            .collect()
    }

    fn last_prompt_text(&self) -> String {
        self.scenes
            .last()
            .and_then(|(nodes, _)| {
                nodes
                    .iter()
                    .find(|n| n.get("id").and_then(Value::as_u64) == Some(PROMPT_NODE_ID))
                    .and_then(|n| n.get("text").and_then(Value::as_str))
                    .map(String::from)
            })
            .unwrap_or_default()
    }

    fn file_content(&self, path: &str) -> Option<&str> {
        self.vfs_files
            .iter()
            .rev()
            .find(|(p, _)| p == path)
            .map(|(_, c)| c.as_str())
    }
}

impl TermBus for MockV6TermBus {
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
            ("ui", "shell_config") => ok(Value::Map(vec![
                (
                    String::from("theme"),
                    Value::Str(String::from(if self.shell_theme_pack == "alabaster" {
                        "light"
                    } else {
                        "dark"
                    })),
                ),
                (
                    String::from("theme_pack"),
                    Value::Str(self.shell_theme_pack.clone()),
                ),
                (String::from("accent"), Value::Str(String::from("azure"))),
            ])),
            ("ui", "set_scene") => {
                let nodes = match req.arg("nodes") {
                    Some(Value::List(items)) => items.clone(),
                    _ => Vec::new(),
                };
                let cmds = match (req.arg("cmds"), req.arg("scene_bin")) {
                    (Some(Value::List(items)), _) => items.clone(),
                    (_, Some(Value::Bytes(bin))) if !bin.is_empty() => {
                        vec![Value::Bytes(bin.clone())]
                    }
                    _ => Vec::new(),
                };
                self.scenes.push((nodes, cmds));
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            ("ui", "poll_event") => {
                if self.yielded_frame {
                    self.yielded_frame = false;
                    return ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )]));
                }
                if let Some((node_id, action, arg)) = self.events.pop_front() {
                    self.yielded_frame = true;
                    ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(node_id)),
                        (String::from("action"), Value::Str(String::from(action))),
                        (String::from("arg"), Value::Str(arg)),
                    ]))
                } else {
                    ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )]))
                }
            }
            ("ui", "close") => {
                if let Some(id) = req.arg("window_id").and_then(Value::as_u64) {
                    self.closed_windows.push(id);
                }
                ok(Value::Map(vec![(
                    String::from("closed"),
                    Value::Bool(true),
                )]))
            }
            ("ui", "clipboard_set") => {
                self.clipboard =
                    String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            ("ui", "clipboard_get") => ok(Value::Map(vec![(
                String::from("text"),
                Value::Str(self.clipboard.clone()),
            )])),
            ("vfs", "list") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                let items = self
                    .vfs_entries
                    .iter()
                    .find(|(p, _)| p == path)
                    .map(|(_, list)| {
                        list.iter()
                            .map(|(n, k, s)| {
                                Value::Map(vec![
                                    (String::from("name"), Value::Str(String::from(*n))),
                                    (String::from("kind"), Value::Str(String::from(*k))),
                                    (String::from("size"), Value::U64(*s)),
                                ])
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                ok(Value::Map(vec![
                    (String::from("path"), Value::Str(String::from(path))),
                    (String::from("entries"), Value::List(items)),
                ]))
            }
            ("vfs", "stat") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                let is_dir = self.vfs_entries.iter().any(|(p, _)| p == path);
                ok(Value::Map(vec![
                    (String::from("path"), Value::Str(String::from(path))),
                    (
                        String::from("kind"),
                        Value::Str(String::from(if is_dir { "dir" } else { "file" })),
                    ),
                    (String::from("size"), Value::U64(42)),
                ]))
            }
            ("vfs", "statfs") => ok(Value::Map(vec![
                (String::from("total_blocks"), Value::U64(25600)),
                (String::from("free_blocks"), Value::U64(19200)),
                (String::from("block_size"), Value::U64(4096)),
            ])),
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if let Some(content) = self.file_content(path) {
                    ok(Value::Map(vec![
                        (String::from("path"), Value::Str(String::from(path))),
                        (String::from("content"), Value::Str(String::from(content))),
                    ]))
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Str(String::from("not_found")),
                        audit_seq: 1,
                    })
                }
            }
            ("vfs", "write") => {
                let path = String::from(req.arg("path").and_then(Value::as_str).unwrap_or(""));
                let content =
                    String::from(req.arg("content").and_then(Value::as_str).unwrap_or(""));
                self.vfs_files.push((path, content));
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            ("net", "https_get") => ok(Value::Map(vec![
                (String::from("status_code"), Value::U64(200)),
                (
                    String::from("body"),
                    Value::Str(String::from("rustic-v6-ok")),
                ),
                (String::from("bytes"), Value::U64(12)),
            ])),
            ("net", "bt_status") => ok(Value::Map(vec![
                (String::from("enabled"), Value::Bool(true)),
                (String::from("backend"), Value::Str(String::from("hci-usb"))),
                (
                    String::from("controller_addr"),
                    Value::Str(String::from("AA:BB:CC:11:22:33")),
                ),
                (
                    String::from("audio_profile"),
                    Value::Str(String::from("a2dp")),
                ),
                (
                    String::from("paired_addr"),
                    Value::Str(
                        self.bt_paired
                            .clone()
                            .unwrap_or_else(|| String::from("none")),
                    ),
                ),
                (
                    String::from("paired_name"),
                    Value::Str(String::from("RusticPods")),
                ),
            ])),
            ("net", "bt_scan") => ok(Value::Map(vec![
                (String::from("count"), Value::U64(1)),
                (
                    String::from("devices"),
                    Value::List(vec![Value::Map(vec![
                        (
                            String::from("addr"),
                            Value::Str(String::from("DE:AD:BE:EF:00:01")),
                        ),
                        (String::from("name"), Value::Str(String::from("RusticPods"))),
                        (String::from("rssi_dbm"), Value::Str(String::from("-52"))),
                        (String::from("class"), Value::Str(String::from("audio"))),
                    ])]),
                ),
            ])),
            ("net", "bt_pair") => {
                let addr = String::from(req.arg("addr").and_then(Value::as_str).unwrap_or(""));
                self.bt_paired = Some(addr.clone());
                ok(Value::Map(vec![
                    (String::from("paired_addr"), Value::Str(addr)),
                    (
                        String::from("audio_profile"),
                        Value::Str(String::from("a2dp")),
                    ),
                ]))
            }
            ("net", "bt_disconnect") => {
                self.bt_paired = None;
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            ("audio", "info") => ok(Value::Map(vec![
                (String::from("volume"), Value::U64(self.audio_volume)),
                (String::from("muted"), Value::Bool(self.audio_muted)),
                (String::from("sample_rate"), Value::U64(48_000)),
                (String::from("channels"), Value::U64(2)),
                (String::from("streams"), Value::U64(1)),
            ])),
            ("audio", "volume") => {
                if let Some(p) = req.arg("percent").and_then(Value::as_u64) {
                    self.audio_volume = p;
                }
                ok(Value::Map(vec![(
                    String::from("volume"),
                    Value::U64(self.audio_volume),
                )]))
            }
            ("audio", "mute") => {
                self.audio_muted = req.arg("muted").and_then(Value::as_bool).unwrap_or(false);
                ok(Value::Map(vec![(
                    String::from("muted"),
                    Value::Bool(self.audio_muted),
                )]))
            }
            ("audio", "tone") => ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))])),
            ("pkg", "slots") => ok(Value::Map(vec![
                (String::from("active_slot"), Value::Str(String::from("A"))),
                (
                    String::from("slot_a_version"),
                    Value::Str(String::from("6.0.0")),
                ),
                (
                    String::from("slot_b_version"),
                    Value::Str(String::from("5.9.0")),
                ),
            ])),
            ("pkg", "check_update") => ok(Value::Map(vec![
                (String::from("update_available"), Value::Bool(true)),
                (
                    String::from("current_version"),
                    Value::Str(String::from("6.0.0")),
                ),
                (
                    String::from("available_version"),
                    Value::Str(String::from("6.1.0")),
                ),
            ])),
            ("sys", "eject_usb") => {
                self.ejected_usb = true;
                ok(Value::Map(vec![(
                    String::from("ejected"),
                    Value::Bool(true),
                )]))
            }
            ("pty", "open") => ok(Value::Map(vec![
                (String::from("pty_id"), Value::U64(11)),
                (String::from("slave_pid"), Value::U64(88)),
            ])),
            ("pty", "spawn") => ok(Value::Map(vec![
                (String::from("ok"), Value::Bool(true)),
                (String::from("slave_pid"), Value::U64(88)),
            ])),
            ("pty", "resize") => {
                let id = req.arg("pty_id").and_then(Value::as_u64).unwrap_or(0);
                let cols = req.arg("cols").and_then(Value::as_u64).unwrap_or(0);
                let rows = req.arg("rows").and_then(Value::as_u64).unwrap_or(0);
                self.pty_resizes.push((id, cols, rows));
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            ("pty", "read") => ok(Value::Map(vec![
                (String::from("data_b64"), Value::Str(String::new())),
                (String::from("closed"), Value::Bool(false)),
                (String::from("exit_code"), Value::U64(0)),
            ])),
            ("pty", "close") => {
                if let Some(id) = req.arg("pty_id").and_then(Value::as_u64) {
                    self.pty_closed.push(id);
                }
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            _ => Ok(CallResponse {
                status: Err(RBusError::Unsupported),
                new_version: None,
                payload: Value::Str(String::from("unsupported")),
                audit_seq: 1,
            }),
        }
    }

    fn clock_ticks(&self) -> u64 {
        self.tick
    }

    fn sleep_briefly(&mut self) {
        self.tick += 1;
    }
}

#[test]
fn multi_tab_lifecycle_isolation_shortcuts_clicks_and_max_limit() {
    let mut bus = MockV6TermBus::new();
    let mut state = TermState::new(String::from(DEFAULT_TITLE), 720, 440);
    assert_eq!(state.tab_count(), 1);
    assert_eq!(state.active_tab_index(), 0);

    // Tab 0: navigate to /work and type a unique input buffer.
    state.cwd = String::from("/work");
    state.set_input_buf(String::from("tab0-cmd"));

    // Open Tab 1 (inherits cwd=/work, starts with fresh input buffer).
    assert!(state.new_tab());
    assert_eq!(state.tab_count(), 2);
    assert_eq!(state.active_tab_index(), 1);
    assert_eq!(state.cwd, "/work");
    assert_eq!(state.input_buf, "");
    state.cwd = String::from("/etc");
    state.set_input_buf(String::from("tab1-cmd"));

    // Cycle back to Tab 0 and confirm completely isolated cwd + input buffer.
    assert!(state.cycle_tab(false));
    assert_eq!(state.active_tab_index(), 0);
    assert_eq!(state.cwd, "/work");
    assert_eq!(state.input_buf, "tab0-cmd");

    // Cycle forward to Tab 1 and verify its state stayed intact.
    assert!(state.cycle_tab(true));
    assert_eq!(state.active_tab_index(), 1);
    assert_eq!(state.cwd, "/etc");
    assert_eq!(state.input_buf, "tab1-cmd");

    // Opening tabs caps cleanly at MAX_TABS (8).
    for _ in 2..MAX_TABS {
        assert!(state.new_tab());
    }
    assert_eq!(state.tab_count(), MAX_TABS);
    assert!(!state.new_tab(), "must not exceed MAX_TABS");

    // Closing a non-last tab switches cleanly; closing the last tab returns CloseWindow.
    while state.tab_count() > 1 {
        assert_eq!(
            state.close_tab(state.active_tab_index(), &mut bus),
            tabs::TabCloseOutcome::Switched
        );
    }
    assert_eq!(
        state.close_tab(0, &mut bus),
        tabs::TabCloseOutcome::CloseWindow
    );

    // End-to-end event loop test: Ctrl+Shift+T, clickable tab pills, '+' button, 'x' close,
    // `exit` closing only active tab when multiple tabs exist, then Ctrl+Shift+W closing window.
    let mut e2e = MockV6TermBus::new();
    e2e.push_shortcut("ctrl+shift+t"); // now 2 tabs (active=1)
    e2e.push_click(NODE_TAB_NEW, ""); // now 3 tabs (active=2)
    e2e.push_click(NODE_TAB_BASE, ""); // switch to tab 0
    e2e.push_text("exit");
    e2e.push_key("Enter"); // closes tab 0 -> 2 tabs remain (window stays open!)
    e2e.push_click(NODE_TAB_CLOSE_BASE + 1, ""); // closes tab 1 -> 1 tab remains
    e2e.push_shortcut("ctrl+shift+w"); // closes last tab -> exits window cleanly!

    let report = execute(&TermConfig::default(), &mut e2e).unwrap();
    assert_eq!(report.commands_run, 1);
    assert_eq!(e2e.closed_windows, vec![9]);
    // Confirm scenes emitted the 30dp tab strip buttons (`NODE_TAB_BASE`, `NODE_TAB_NEW`).
    assert!(e2e.scenes.iter().any(|(nodes, _)| {
        nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_TAB_BASE + 2))
            && nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_TAB_NEW))
    }));
}

#[test]
fn ctrl_r_reverse_i_search_filters_cycles_cancels_and_executes() {
    let mut bus = MockV6TermBus::new();
    // Seed 3 commands in history.
    for cmd in ["echo alpha-first", "echo beta-mid", "echo alpha-last"] {
        bus.push_text(cmd);
        bus.push_key("Enter");
    }
    // Type unsent draft, enter Ctrl+R, type "alpha", cycle older with Ctrl+R, then Escape cancels!
    bus.push_text("draft-keep");
    bus.push_shortcut("ctrl+r");
    bus.push_text("alpha");
    bus.push_shortcut("ctrl+r");
    bus.push_key("Escape");
    // Enter Ctrl+R again, search "beta", press Enter to execute matched command!
    bus.push_shortcut("ctrl+r");
    bus.push_text("beta");
    bus.push_key("Enter");
    bus.push_close();

    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 4);

    let all_texts = bus.all_scene_texts();
    assert!(
        all_texts
            .iter()
            .any(|t| t == "(reverse-i-search)'alpha': echo alpha-last"),
        "initial reverse-i-search match should find newest matching command"
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t == "(reverse-i-search)'alpha': echo alpha-first"),
        "pressing Ctrl+R again should cycle to older matching command"
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t == &format!("{PROMPT_PREFIX}draft-keep")),
        "Escape must cancel reverse-i-search and restore saved draft input"
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t == "(reverse-i-search)'beta': echo beta-mid"),
        "incremental search should find 'echo beta-mid'"
    );
    // Executed `echo beta-mid` a second time via Ctrl+R Enter.
    let beta_count = bus
        .scenes
        .last()
        .map(|(nodes, _)| {
            nodes
                .iter()
                .filter(|n| n.get("text").and_then(Value::as_str) == Some("beta-mid"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(beta_count, 2);
}

#[test]
fn tab_completion_lcp_commands_and_vfs_paths() {
    let mut bus = MockV6TermBus::new();
    // 1. Ambiguous VFS prefix `/work/alpha` -> LCP completes to `/work/alpha_` first,
    //    second Tab lists both `alpha_one.rs  alpha_two.rs`.
    bus.push_text("cat /work/alpha");
    bus.push_key("Tab");
    bus.push_key("Tab");
    // 2. Clear and test unique directory completion `/work/su` -> `/work/sub/`.
    bus.push_shortcut("ctrl+u");
    bus.push_text("cd /work/su");
    bus.push_key("Tab");
    bus.push_close();

    execute(&TermConfig::default(), &mut bus).unwrap();

    let all_texts = bus.all_scene_texts();
    assert!(
        all_texts
            .iter()
            .any(|t| t == &format!("{PROMPT_PREFIX}cat /work/alpha_")),
        "first Tab must insert longest common prefix '/work/alpha_'"
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("alpha_one.rs") && t.contains("alpha_two.rs")),
        "second Tab on ambiguous LCP must list matching entries"
    );
    assert_eq!(
        bus.last_prompt_text(),
        format!("{PROMPT_PREFIX}cd /work/sub/")
    );
}

#[test]
fn ctrl_shift_copy_paste_double_click_word_and_triple_click_line_selection() {
    let mut bus = MockV6TermBus::new();
    // Row 0 starts at (x=12, y=42): "Ready. Type 'help', ..."
    // Double-click at (18, 48) selects word "Ready.", then Ctrl+Shift+C copies it,
    // then Ctrl+Shift+V pastes it into the live prompt!
    bus.events
        .push_back((0, "double_click", String::from("18,48")));
    bus.push_shortcut("ctrl+shift+c");
    bus.push_shortcut("ctrl+shift+v");
    bus.push_close();

    execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(bus.clipboard, "Ready.");
    assert_eq!(bus.last_prompt_text(), format!("{PROMPT_PREFIX}Ready."));

    // Triple-click selects the entire row 0, then Ctrl+Shift+C copies the full line.
    let mut bus2 = MockV6TermBus::new();
    bus2.events
        .push_back((0, "triple_click", String::from("18,48")));
    bus2.push_shortcut("ctrl+shift+c");
    bus2.push_close();
    execute(&TermConfig::default(), &mut bus2).unwrap();
    assert!(bus2.clipboard.starts_with("Ready. Type 'help'"));
    assert!(bus2.clipboard.ends_with("'edit <path>'."));
}

#[test]
fn expanded_posix_system_commands_pipes_redirections_and_dynamic_pty_resize() {
    let mut bus = MockV6TermBus::new();
    for cmd in [
        "df /",
        "https example.com /v6",
        "bt status",
        "bt scan",
        "bt pair DE:AD:BE:EF:00:01 RusticPods",
        "audio info",
        "audio volume 80",
        "audio mute on",
        "ota status",
        "ota check https://ota.rusticos.dev/v6",
        "eject",
        // Chained pipes + overwrite `>` + append `>>` redirections:
        "cat /etc/motd | sort -u | head -n 2 > /work/sorted.txt",
        "echo tail-line >> /work/sorted.txt",
        "ls / | grep bin",
        // Dynamic PTY resize test:
        "edit /etc/motd",
    ] {
        bus.push_text(cmd);
        bus.push_key("Enter");
    }
    bus.events.push_back((0, "resize", String::from("900x600")));
    bus.push_close();

    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 15);
    assert!(bus.ejected_usb, "eject command must call sys.eject_usb");
    assert_eq!(bus.bt_paired.as_deref(), Some("DE:AD:BE:EF:00:01"));
    assert_eq!(bus.audio_volume, 80);
    assert!(bus.audio_muted);
    assert_eq!(
        bus.file_content("/work/sorted.txt"),
        Some("apple\nbanana\ntail-line\n")
    );
    assert!(
        !bus.pty_resizes.is_empty(),
        "live resize event must send pty.resize with updated grid cols/rows"
    );
    assert!(
        bus.pty_closed.contains(&11),
        "window close must clean up active PTY"
    );

    let all_texts = bus.all_scene_texts();
    assert!(all_texts.iter().any(|t| t.contains("rusticfs")));
    assert!(all_texts.iter().any(|t| t.contains("rustic-v6-ok")));
    assert!(all_texts.iter().any(|t| t.contains("Bluetooth")));
    assert!(all_texts.iter().any(|t| t.contains("RusticPods")));
    assert!(all_texts.iter().any(|t| t.contains("audio volume=80%")));
    assert!(all_texts.iter().any(|t| t.contains("OTA A/B: active=A")));
    assert!(all_texts.iter().any(|t| t.contains("6.1.0")));
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("USB drive safely ejected"))
    );
    assert!(all_texts.iter().any(|t| t == "bin/"));
}

#[test]
fn all_five_theme_packs_use_terminal_palette_clipping_beam_cursor_and_overlay_scrollbar() {
    let mut state = TermState::new(String::from(DEFAULT_TITLE), 720, 420);
    for i in 0..45 {
        state.push_ansi_line(format!("\x1b[32mline-{i}\x1b[0m"));
    }

    for pack in ThemePack::ALL {
        let dark = pack != ThemePack::Alabaster;
        state.set_shell_theme(ShellThemeSnapshot {
            dark,
            theme_pack: pack,
            ..ShellThemeSnapshot::default()
        });
        let (nodes, cmds) = state.encode_scene();
        let tp = pack.terminal_palette();
        // cmds[0] is exact `TerminalPalette::bg` for every pack.
        assert_eq!(
            cmds[0].get("color").and_then(Value::as_u64),
            Some(u64::from(tp.bg)),
            "canvas bg mismatch for {pack:?}"
        );
        // ANSI green (`\x1b[32m`, slot 2) is remapped to `tp.ansi[2]`.
        assert!(
            cmds.iter()
                .any(|c| c.get("color").and_then(Value::as_u64) == Some(u64::from(tp.ansi[2]))),
            "ANSI green must map to TerminalPalette::ansi[2] for {pack:?}"
        );
        // Balanced `push_clip`/`pop_clip` around scrollable canvas.
        let pushes = cmds
            .iter()
            .filter(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
            .count();
        let pops = cmds
            .iter()
            .filter(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip"))
            .count();
        assert!(pushes >= 1 && pushes == pops);
        // Crisp 2dp vertical beam cursor with `tp.cursor` and NO legacy `"_"` text cursor!
        assert!(cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
                && c.get("w").and_then(Value::as_u64) == Some(2)
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(tp.cursor))
        }));
        assert!(
            !cmds
                .iter()
                .any(|c| { c.get("text").and_then(Value::as_str) == Some("_") })
        );
        // 4dp floating overlay scrollbar thumb emitted when content overflows viewport.
        assert!(cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
                && c.get("w").and_then(Value::as_u64) == Some(4)
        }));
        // Accessibility invariants preserved: `nodes[0]=document`, `nodes[1]=banner`, `nodes.last()=PROMPT_NODE_ID`.
        assert_eq!(nodes[0].get("id").and_then(Value::as_u64), Some(0));
        assert_eq!(nodes[1].get("name").and_then(Value::as_str), Some("banner"));
        assert_eq!(
            nodes
                .last()
                .and_then(|n| n.get("id"))
                .and_then(Value::as_u64),
            Some(PROMPT_NODE_ID)
        );
    }
}

#[test]
fn terminal_v6_scene_bin_live_theme_sync_tab_capture_shortcuts_and_uname6() {
    // 1. Node 0 (Role::Document) is focused and declares "key" + "tab_capture", while PROMPT_NODE_ID is unfocused.
    let mut state = TermState::new(String::from("RusticOS Terminal"), 1280, 1400);
    let (nodes, _) = state.encode_scene();
    assert_eq!(nodes[0].get("focused").and_then(Value::as_bool), Some(true));
    let doc_actions = nodes[0]
        .get("actions")
        .and_then(Value::as_list)
        .expect("document actions");
    assert!(doc_actions.iter().any(|a| a.as_str() == Some("key")));
    assert!(
        doc_actions
            .iter()
            .any(|a| a.as_str() == Some("tab_capture"))
    );
    assert_eq!(
        nodes
            .last()
            .and_then(|n| n.get("focused"))
            .and_then(Value::as_bool),
        Some(false),
        "PROMPT_NODE_ID (paragraph) must not steal focus from Node 0 Document"
    );

    // 2. High-res colorful screen exceeds old 260-cmd cap without truncating and encodes to scene_bin!
    for i in 0..65 {
        state.push_line(&format!(
            "\x1b[32mrow-{i:02}\x1b[0m \x1b[33mok\x1b[0m \x1b[31mwarn\x1b[0m \x1b[34merr\x1b[0m \x1b[36minfo\x1b[0m \x1b[35mtag\x1b[0m \x1b[32ma\x1b[0m \x1b[33mb\x1b[0m"
        ));
    }
    let (_, big_cmds) = state.encode_scene();
    assert!(
        big_cmds.len() > 260,
        "tall colorful screen should not truncate at legacy 260-cmd cap, got {}",
        big_cmds.len()
    );
    let bin_req = super::scene::build_scene_binary_request(7, &state);
    let bin = bin_req
        .arg("scene_bin")
        .and_then(Value::as_bytes)
        .expect("scene_bin payload");
    assert!(bin.len() > 16);

    // 3. Live theme sync updates running terminal when shell_config changes on focus_changed.
    let mut bus = MockV6TermBus::new();
    bus.shell_theme_pack = String::from("tokyo-night");
    assert!(super::scene::sync_live_theme(&mut state, &mut bus));
    assert_eq!(state.shell_theme.theme_pack, ThemePack::TokyoNight);
    assert!(!super::scene::sync_live_theme(&mut state, &mut bus));

    // 4. Ctrl+Shift+T / Ctrl+Shift+W / Ctrl+Shift+C (never SIGINT!) / Ctrl+Tab / Ctrl+U / Ctrl+E / uname 6.0.
    let mut e2e = MockV6TermBus::new();
    e2e.push_shortcut("ctrl+shift+t");
    e2e.push_shortcut("ctrl+tab");
    e2e.push_shortcut("ctrl+shift+tab");
    e2e.push_text("hel");
    e2e.push_key("Tab");
    e2e.push_shortcut("ctrl+u");
    e2e.push_text("env");
    e2e.push_key("Enter");
    e2e.push_shortcut("ctrl+shift+c");
    e2e.push_shortcut("ctrl+shift+w");
    e2e.push_close();
    let rep = execute(&TermConfig::default(), &mut e2e).unwrap();
    assert!(rep.commands_run >= 1);
    assert!(
        e2e.scenes.iter().any(|(_, cmds)| {
            cmds.first()
                .and_then(Value::as_bytes)
                .is_some_and(|b| !b.is_empty())
        }),
        "execute must transmit binary scene_bin requests"
    );
    assert!(
        e2e.scenes.iter().any(|(ns, _)| {
            ns.iter()
                .any(|n| n.get("text").and_then(Value::as_str) == Some("OS=RusticOS 6.0"))
        }),
        "env must report OS=RusticOS 6.0"
    );

    // 5. PTY shortcut encoder maps Ctrl+U, Ctrl+E, Ctrl+G cleanly.
    assert_eq!(encode_shortcut_for_pty("ctrl+u"), Some(0x15));
    assert_eq!(encode_shortcut_for_pty("ctrl+e"), Some(0x05));
    assert_eq!(encode_shortcut_for_pty("ctrl+g"), Some(0x07));

    // 6. shell_config_changed immediately refreshes terminal theme pack.
    let mut sync_bus = MockV6TermBus::new();
    sync_bus.shell_theme_pack = String::from("alabaster");
    sync_bus
        .events
        .push_back((0, "shell_config_changed", String::new()));
    sync_bus.push_close();
    execute(&TermConfig::default(), &mut sync_bus).unwrap();
    assert!(
        sync_bus.scenes.len() >= 2,
        "shell_config_changed must immediately push an updated terminal scene"
    );
}
