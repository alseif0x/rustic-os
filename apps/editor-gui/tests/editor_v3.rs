// SPDX-License-Identifier: Apache-2.0
//! M52 Editor v3 True In-Canvas Multi-Line IDE unit & integration tests.

use std::collections::{BTreeMap, VecDeque};

use rustic_editor_gui::app::{
    CODE_X, CanvasMetrics, EditorBus, EditorConfig, NODE_BTN_FIND_CLOSE, NODE_BTN_FIND_NEXT,
    NODE_BTN_NEW_TAB, NODE_BTN_OPEN_GO, NODE_BTN_REDO, NODE_BTN_SAVE, NODE_BTN_SNAP, NODE_BTN_UNDO,
    NODE_CANVAS, NODE_FIND_INPUT, NODE_OPEN_INPUT, NODE_TAB_BASE, NODE_TAB_CLOSE_BASE, ROW_H,
    execute,
};
use rustic_editor_gui::buffer::{Pos, TextBuffer};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

struct MockEditorBus {
    files: BTreeMap<String, (String, u64)>,
    snapped: bool,
    clipboard: String,
    closed: bool,
    last_meta: String,
    last_bracket_hint: String,
    last_selection: String,
    events: VecDeque<(u64, &'static str, &'static str)>,
}

impl MockEditorBus {
    fn single(
        path: &str,
        content: &str,
        version: u64,
        events: Vec<(u64, &'static str, &'static str)>,
    ) -> Self {
        let mut files = BTreeMap::new();
        files.insert(String::from(path), (String::from(content), version));
        Self {
            files,
            snapped: false,
            clipboard: String::new(),
            closed: false,
            last_meta: String::new(),
            last_bracket_hint: String::new(),
            last_selection: String::new(),
            events: VecDeque::from(events),
        }
    }
}

fn ok_resp(payload: Value, new_version: Option<u64>) -> CallResponse {
    CallResponse {
        status: Ok(()),
        new_version,
        payload,
        audit_seq: 1,
    }
}

impl EditorBus for MockEditorBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => Ok(ok_resp(
                Value::Map(vec![(String::from("window_id"), Value::U64(12))]),
                None,
            )),
            ("ui", "set_scene") => {
                if let Some(Value::Bytes(bin)) = req.arg("scene_bin") {
                    assert!(bin.len() >= 4, "scene_bin must carry cmd_count header");
                    let count = u32::from_le_bytes([bin[0], bin[1], bin[2], bin[3]]);
                    assert!(count > 0, "scene_bin must encode at least one draw cmd");
                } else {
                    assert!(matches!(req.arg("cmds"), Some(Value::List(v)) if !v.is_empty()));
                }
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    for n in nodes {
                        match n.get("name").and_then(Value::as_str) {
                            Some("EditorIdeMeta") => {
                                if let Some(txt) = n.get("text").and_then(Value::as_str) {
                                    self.last_meta = String::from(txt);
                                }
                            }
                            Some("CodeCanvas") => {
                                self.last_bracket_hint = String::from(
                                    n.get("text").and_then(Value::as_str).unwrap_or(""),
                                );
                                self.last_selection = String::from(
                                    n.get("value").and_then(Value::as_str).unwrap_or(""),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                Ok(ok_resp(Value::Null, None))
            }
            ("session", "status") => Ok(ok_resp(
                Value::Map(vec![(
                    String::from("theme"),
                    Value::Str(String::from("dark")),
                )]),
                None,
            )),
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if let Some((content, version)) = self.files.get(path) {
                    Ok(ok_resp(
                        Value::Map(vec![
                            (String::from("content"), Value::Str(content.clone())),
                            (String::from("version"), Value::U64(*version)),
                        ]),
                        None,
                    ))
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 1,
                    })
                }
            }
            ("vfs", "write") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap();
                let body = req.arg("content").and_then(Value::as_str).unwrap();
                let entry = self
                    .files
                    .entry(String::from(path))
                    .or_insert_with(|| (String::new(), 0));
                if let Some(exp) = req.expected_version {
                    assert_eq!(exp, entry.1);
                }
                entry.0 = String::from(body);
                entry.1 += 1;
                Ok(ok_resp(
                    Value::Map(vec![(String::from("version"), Value::U64(entry.1))]),
                    Some(entry.1),
                ))
            }
            ("snap", "create") => {
                self.snapped = true;
                Ok(ok_resp(Value::Null, None))
            }
            ("ui", "clipboard_set") => {
                self.clipboard =
                    String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                Ok(ok_resp(Value::Null, None))
            }
            ("ui", "clipboard_get") => Ok(ok_resp(
                Value::Map(vec![(
                    String::from("text"),
                    Value::Str(self.clipboard.clone()),
                )]),
                None,
            )),
            ("ui", "close") => {
                self.closed = true;
                Ok(ok_resp(Value::Null, None))
            }
            ("ui", "poll_event") => {
                if let Some((nid, act, arg)) = self.events.pop_front()
                    && !act.is_empty()
                {
                    Ok(ok_resp(
                        Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]),
                        None,
                    ))
                } else {
                    Ok(ok_resp(
                        Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                        None,
                    ))
                }
            }
            _ => Ok(ok_resp(Value::Null, None)),
        }
    }
    fn sleep_briefly(&mut self) {}
}

#[test]
fn buffer_auto_indent_selection_clipboard_undo_redo_and_brackets() {
    let mut buf = TextBuffer::from_text("fn main() {\n    let x = [1, 2];\n}\n");
    assert_eq!(buf.lines.len(), 3);

    // Matching bracket across lines for `{` at (0, 10) -> `}` at (2, 0)
    buf.set_cursor(Pos::new(0, 10), false);
    assert_eq!(
        buf.find_matching_bracket(),
        Some((Pos::new(0, 10), Pos::new(2, 0)))
    );
    // Matching bracket on same line for `]` at (1, 17)
    buf.set_cursor(Pos::new(1, 18), false); // immediately after `]`
    assert_eq!(
        buf.find_matching_bracket(),
        Some((Pos::new(1, 17), Pos::new(1, 12)))
    );

    // Auto-indent newline after `{` adds +4 spaces
    buf.set_cursor(Pos::new(0, 11), false);
    buf.insert_newline_auto_indent();
    assert_eq!(buf.cursor, Pos::new(1, 4));
    buf.insert_str("let y = 9;");
    assert_eq!(buf.lines[1], "    let y = 9;");

    // Multi-line selection + copy + cut + paste
    buf.set_cursor(Pos::new(1, 4), false);
    buf.move_down(true);
    buf.move_end(true);
    let copied = buf.copy_or_line();
    assert_eq!(copied, "let y = 9;\n    let x = [1, 2];");

    let cut = buf.cut_or_line();
    assert_eq!(cut, copied);
    assert_eq!(buf.lines.len(), 3);

    // Undo restores the cut multi-line block; Redo cuts it again
    assert!(buf.undo());
    assert_eq!(buf.lines.len(), 4);
    assert_eq!(buf.lines[1], "    let y = 9;");
    assert!(buf.redo());
    assert_eq!(buf.lines.len(), 3);
    assert!(buf.undo());

    // Multi-line paste inserts new lines cleanly
    buf.set_cursor(Pos::new(2, 19), false);
    buf.insert_str("\n    let z = 3;");
    assert_eq!(buf.lines[3], "    let z = 3;");

    // UTF-8 backspace & delete joining lines
    buf.set_cursor(Pos::new(3, 0), false);
    buf.backspace();
    assert_eq!(buf.lines[2], "    let x = [1, 2];    let z = 3;");
}

#[test]
fn editor_v3_direct_canvas_typing_selection_undo_redo_and_save() {
    let mut bus = MockEditorBus::single(
        "/work/demo.rs",
        "fn main() {\n}\n",
        1,
        vec![
            (NODE_BTN_SNAP, "click", ""),
            // Move to end of line 1 (`fn main() {`), press Enter -> auto-indented 4 spaces!
            (NODE_CANVAS, "key", "End"),
            (NODE_CANVAS, "key", "Enter"),
            (NODE_CANVAS, "key", "l"),
            (NODE_CANVAS, "key", "e"),
            (NODE_CANVAS, "key", "t"),
            (NODE_CANVAS, "key", " "),
            (NODE_CANVAS, "key", "a"),
            (NODE_CANVAS, "key", ";"),
            // Undo removes `;`, Redo restores `;`
            (0, "shortcut", "ctrl+z"),
            (NODE_BTN_REDO, "click", ""),
            // Select all & copy into compositor clipboard
            (0, "shortcut", "ctrl+a"),
            (0, "clipboard_copy", ""),
            // Clear selection, move from line 2 up to line 0 (`fn main() {`), End -> matches (0,10)-(2,0)
            (NODE_CANVAS, "key", "Escape"),
            (NODE_CANVAS, "key", "Up"),
            (NODE_CANVAS, "key", "Up"),
            (NODE_CANVAS, "key", "End"),
            (NODE_BTN_SAVE, "click", ""),
            (0, "", ""), // flush frame scene before closing
            (0, "close", ""),
        ],
    );
    let cfg = EditorConfig {
        path: String::from("/work/demo.rs"),
        ..EditorConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert!(bus.snapped);
    assert_eq!(bus.files["/work/demo.rs"].1, 2);
    assert_eq!(bus.files["/work/demo.rs"].0, "fn main() {\n    let a;\n}\n");
    assert_eq!(bus.clipboard, "fn main() {\n    let a;\n}");
    assert_eq!(bus.last_bracket_hint, "match:0:10-2:0");
}

#[test]
fn editor_v3_mouse_click_drag_multiline_paste_find_and_tabs() {
    let m = CanvasMetrics::compute(680, 480, false);
    // Click on row 0 col 0, drag to row 1 col 4 -> selects "Alpha\nBeta"
    let click_arg: &'static str = Box::leak(format!("{},{}", CODE_X, m.doc_y + 6).into_boxed_str());
    let drag_arg: &'static str =
        Box::leak(format!("{},{}", CODE_X + 32, m.doc_y + 6 + ROW_H).into_boxed_str());

    let mut bus = MockEditorBus::single(
        "/work/notes.txt",
        "Alpha\nBeta\nGamma\n",
        1,
        vec![
            (NODE_CANVAS, "click", click_arg),
            (NODE_CANVAS, "drag", drag_arg),
            (0, "clipboard_copy", ""),
            (0, "clipboard_paste", "One\nTwo"),
            (NODE_BTN_UNDO, "click", ""),
            (NODE_BTN_REDO, "click", ""),
            (0, "shortcut", "ctrl+f"),
            (NODE_FIND_INPUT, "set_value", "gamma"),
            (NODE_BTN_FIND_NEXT, "click", ""),
            (NODE_BTN_FIND_CLOSE, "click", ""),
            (0, "shortcut", "ctrl+s"),
            // Multi-tab open, edit, save, switch back, close second tab
            (NODE_BTN_NEW_TAB, "click", ""),
            (NODE_OPEN_INPUT, "set_value", "/work/cfg.json"),
            (NODE_BTN_OPEN_GO, "click", ""),
            (0, "shortcut", "ctrl+a"),
            (0, "clipboard_paste", "{\"v\": 3}"),
            (0, "shortcut", "ctrl+s"),
            (NODE_TAB_BASE, "click", ""),
            (NODE_TAB_CLOSE_BASE + 1, "click", ""),
            (0, "shortcut", "ctrl+w"),
        ],
    );
    bus.files.insert(
        String::from("/work/cfg.json"),
        (String::from("{\"v\": 2}\n"), 1),
    );
    let cfg = EditorConfig {
        path: String::from("/work/notes.txt"),
        ..EditorConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(bus.clipboard, "Alpha\nBeta");
    assert_eq!(bus.files["/work/notes.txt"].0, "One\nTwo\nGamma\n");
    assert_eq!(bus.files["/work/cfg.json"].0, "{\"v\": 3}\n");
    assert!(bus.closed);
}

#[test]
fn editor_v5_theme_accent_sync_responsive_resize_and_cmd_budget() {
    use rustic_editor_gui::app::EditorState;
    use rustic_editor_gui::scene::build_scene;
    use rustic_sdk::ui_kit::{AccentKind, ShellThemeSnapshot, ThemePalette};

    let mut state = EditorState::new(String::from("/work/main.rs"));
    let mut dense = String::new();
    for i in 0..64 {
        dense.push_str(&format!(
            "pub fn step_{i}(v: u64) -> Result<usize, String> {{ println!(\"v={{}}\", {i}); /* c */ }}\n"
        ));
    }
    state.tab_mut().buf = TextBuffer::from_text(&dense);
    state.tab_mut().buf.dirty = true;
    state.find_open = true;
    state.find_focused = true;
    state.find_query = String::from("step");

    // Dark + Copper default vs Light + Emerald theme sync
    let (_dark_nodes, dark_cmds) = build_scene(&state, 680, 480);
    assert!(
        dark_cmds
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
    );
    assert!(
        dark_cmds
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("rounded_rect"))
    );
    assert!(
        dark_cmds.len() <= 2048,
        "dark 680x480 cmd count exceeded binary MAX_CMDS (2048): {}",
        dark_cmds.len()
    );

    state.set_shell_theme(ShellThemeSnapshot {
        dark: false,
        accent: AccentKind::Emerald,
        ..ShellThemeSnapshot::default()
    });
    let light_pal = ThemePalette::for_theme(false, AccentKind::Emerald);
    let (light_nodes, light_cmds) = build_scene(&state, 680, 480);
    assert_eq!(
        light_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(light_pal.bg_window))
    );
    assert!(
        light_cmds
            .iter()
            .any(|c| c.get("color").and_then(Value::as_u64) == Some(u64::from(light_pal.accent)))
    );
    // Find input uses role="text_input" with full interactive actions
    let find_node = light_nodes
        .iter()
        .find(|n| n.get("id") == Some(&Value::U64(NODE_FIND_INPUT)))
        .expect("find input node");
    assert_eq!(
        find_node.get("role").and_then(Value::as_str),
        Some("text_input")
    );

    // Responsive resize across 320x240 .. 3840x2160 stays within binary MAX_CMDS (2048)
    // and tall 2560x1600 renders full syntax highlighting + lines without 142-cmd truncation.
    for (cw, ch) in [
        (320u64, 240u64),
        (480, 600),
        (1280, 800),
        (2560, 1600),
        (3840, 2160),
    ] {
        let (nodes, cmds) = build_scene(&state, cw + 2, ch + 35);
        assert_eq!(nodes[0].get("w").and_then(Value::as_u64), Some(cw));
        assert_eq!(nodes[0].get("h").and_then(Value::as_u64), Some(ch));
        assert!(
            cmds.len() <= 2048,
            "cmd count at {cw}x{ch} exceeded binary MAX_CMDS (2048): {}",
            cmds.len()
        );
    }

    // Live execute() loop: ui.shell_config + ui.theme sync + resize event
    struct LiveThemeBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        last_bg: Option<u64>,
        last_root_wh: Option<(u64, u64)>,
        max_cmds: usize,
    }
    impl EditorBus for LiveThemeBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(ok_resp(
                    Value::Map(vec![(String::from("window_id"), Value::U64(7))]),
                    None,
                )),
                ("ui", "shell_config") => Ok(ok_resp(
                    Value::Map(vec![(
                        String::from("accent"),
                        Value::Str(String::from("azure")),
                    )]),
                    None,
                )),
                ("ui", "theme") => Ok(ok_resp(
                    Value::Map(vec![(
                        String::from("theme"),
                        Value::Str(String::from("light")),
                    )]),
                    None,
                )),
                ("ui", "set_scene") => {
                    if let Some(Value::Bytes(bin)) = req.arg("scene_bin")
                        && bin.len() >= 25
                    {
                        let count = u32::from_le_bytes([bin[0], bin[1], bin[2], bin[3]]) as usize;
                        self.max_cmds = self.max_cmds.max(count);
                        // Cmd 0 is CMD_FILL_RECT (tag=1, x:4, y:4, w:4, h:4, color:4 -> bytes 21..25).
                        if bin[4] == 1 {
                            let col = u32::from_le_bytes([bin[21], bin[22], bin[23], bin[24]]);
                            self.last_bg = Some(u64::from(col));
                        }
                    } else if let Some(Value::List(cmds)) = req.arg("cmds") {
                        self.max_cmds = self.max_cmds.max(cmds.len());
                        self.last_bg = cmds
                            .first()
                            .and_then(|c| c.get("color"))
                            .and_then(Value::as_u64);
                    }
                    if let Some(Value::List(nodes)) = req.arg("nodes")
                        && let Some(root) = nodes.first()
                    {
                        self.last_root_wh = Some((
                            root.get("w").and_then(Value::as_u64).unwrap_or(0),
                            root.get("h").and_then(Value::as_u64).unwrap_or(0),
                        ));
                    }
                    Ok(ok_resp(Value::Null, None))
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front()
                        && !act.is_empty()
                    {
                        Ok(ok_resp(
                            Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(nid)),
                                (String::from("action"), Value::Str(String::from(act))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                            None,
                        ))
                    } else {
                        Ok(ok_resp(
                            Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                            None,
                        ))
                    }
                }
                ("vfs", "read") => Ok(ok_resp(
                    Value::Map(vec![
                        (
                            String::from("content"),
                            Value::Str(String::from("fn hi() {}\n")),
                        ),
                        (String::from("version"), Value::U64(1)),
                    ]),
                    None,
                )),
                _ => Ok(ok_resp(Value::Null, None)),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut live_bus = LiveThemeBus {
        events: VecDeque::from(vec![
            (0, "resize", "320x240"),
            (0, "", ""), // flush 320x240 scene
            (0, "resize", "1440x900"),
            (0, "", ""), // flush 1440x900 scene
            (0, "close", ""),
        ]),
        last_bg: None,
        last_root_wh: None,
        max_cmds: 0,
    };
    let cfg = EditorConfig {
        path: String::from("/work/live.rs"),
        ..EditorConfig::default()
    };
    execute(&mut live_bus, &cfg).unwrap();
    let azure_light = ThemePalette::for_theme(false, AccentKind::Azure);
    assert_eq!(live_bus.last_bg, Some(u64::from(azure_light.bg_window)));
    assert_eq!(live_bus.last_root_wh, Some((1440, 900)));
    assert!(live_bus.max_cmds > 0 && live_bus.max_cmds <= 2048);
}

#[test]
fn editor_v6_find_and_open_clipboard_isolation_and_focus_request() {
    use rustic_editor_gui::app::NODE_BTN_FIND;

    struct InspectBus {
        inner: MockEditorBus,
        saw_find_focus_req: bool,
        saw_open_focus_req: bool,
        open_input_focused_after_blur: bool,
        last_find_value: String,
        last_open_value: String,
    }
    impl EditorBus for InspectBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            if req.service == "ui"
                && req.action == "set_scene"
                && let Some(Value::List(nodes)) = req.arg("nodes")
            {
                for n in nodes {
                    let id = n.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let has_freq = n
                        .get("actions")
                        .and_then(Value::as_list)
                        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("focus_request")));
                    if id == NODE_FIND_INPUT {
                        if has_freq {
                            self.saw_find_focus_req = true;
                        }
                        self.last_find_value =
                            String::from(n.get("value").and_then(Value::as_str).unwrap_or(""));
                    } else if id == NODE_OPEN_INPUT {
                        if has_freq {
                            self.saw_open_focus_req = true;
                        }
                        self.last_open_value =
                            String::from(n.get("value").and_then(Value::as_str).unwrap_or(""));
                        if n.get("focused").and_then(Value::as_bool) == Some(true) {
                            self.open_input_focused_after_blur = true;
                        }
                    }
                }
            }
            self.inner.call(req)
        }
        fn sleep_briefly(&mut self) {}
    }

    let orig = "fn alpha() {}\nfn beta() {}\n";
    let mut bus = InspectBus {
        inner: MockEditorBus::single(
            "/work/iso.rs",
            orig,
            1,
            vec![
                // Open Find bar via button -> emits focus_request
                (NODE_BTN_FIND, "click", ""),
                (0, "", ""),
                // Paste into Find bar: must NOT mutate code buffer!
                (0, "clipboard_paste", "alpha"),
                // Select all + copy + cut inside Find bar -> must NOT cut code line!
                (0, "select_all", ""),
                (0, "clipboard_copy", ""),
                (0, "clipboard_cut", ""),
                // Paste back using clipboard_get fallback (empty arg)
                (0, "clipboard_paste", ""),
                (0, "", ""),
                // Open the Open-Tab bar -> emits focus_request, test blur + NODE_OPEN_INPUT click
                (NODE_BTN_NEW_TAB, "click", ""),
                (0, "", ""),
                (0, "window_blur", ""),
                (0, "", ""),
                (NODE_OPEN_INPUT, "click", ""),
                // Paste path fragment into Open bar while focused -> must NOT corrupt code buffer!
                (0, "clipboard_paste", "target.rs"),
                (0, "", ""),
                // Save file to prove source buffer remained untouched!
                (NODE_BTN_SAVE, "click", ""),
                (0, "close", ""),
            ],
        ),
        saw_find_focus_req: false,
        saw_open_focus_req: false,
        open_input_focused_after_blur: false,
        last_find_value: String::new(),
        last_open_value: String::new(),
    };
    let cfg = EditorConfig {
        path: String::from("/work/iso.rs"),
        ..EditorConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();

    assert!(bus.saw_find_focus_req, "Find bar must emit focus_request");
    assert!(bus.saw_open_focus_req, "Open bar must emit focus_request");
    assert!(
        bus.open_input_focused_after_blur,
        "Clicking NODE_OPEN_INPUT after window_blur must restore window_focused=true"
    );
    assert_eq!(bus.last_find_value, "alpha");
    assert_eq!(bus.inner.clipboard, "alpha");
    assert_eq!(bus.last_open_value, "/work/target.rs");
    assert_eq!(
        bus.inner.files["/work/iso.rs"].0, orig,
        "Clipboard paste/cut/copy inside Find/Open bars must NEVER corrupt the code buffer"
    );
}

#[test]
fn editor_v6_tall_2560x1600_scene_bin_no_142_cmd_truncation() {
    use rustic_editor_gui::app::{EditorState, NODE_LINE_ROW_BASE};
    use rustic_editor_gui::scene::{build_scene, build_scene_binary_request};
    use rustic_sdk::ui_kit::ThemePack;

    let mut state = EditorState::new(String::from("/work/large.rs"));
    let mut src = String::new();
    for i in 0..80 {
        src.push_str(&format!(
            "pub fn compute_{i}(x: u64) -> u64 {{ let y = x + {i}; /* comment */ y }}\n"
        ));
    }
    state.tab_mut().buf = TextBuffer::from_text(&src);
    // Place cursor on line 60 (well past legacy 142-cmd budget cutoff!)
    state.tab_mut().buf.set_cursor(Pos::new(60, 4), false);

    let (nodes, cmds) = build_scene(&state, 2562, 1635);
    assert!(
        cmds.len() > 142 && cmds.len() <= 2048,
        "2560x1600 tall syntax-highlighted editor must exceed legacy 142 cap and stay <= 2048 (got {})",
        cmds.len()
    );
    // Verify line 61 semantic row exists and cursor caret is rendered at line 60!
    assert!(
        nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_LINE_ROW_BASE + 60)),
        "2560x1600 viewport must render visible row 60"
    );
    let expected_cursor = ThemePack::Obsidian.terminal_palette().cursor;
    assert!(
        cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("w").and_then(Value::as_u64) == Some(2)
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(expected_cursor))
        }),
        "2560x1600 tall editor must draw the 2px cursor caret even on line 60"
    );
    // Verify binary request encodes scene_bin with matching command count.
    let req = build_scene_binary_request(1, &mut state, 2562, 1635);
    let Some(Value::Bytes(bin)) = req.arg("scene_bin") else {
        panic!("build_scene_binary_request must set scene_bin");
    };
    let encoded_count = u32::from_le_bytes([bin[0], bin[1], bin[2], bin[3]]) as usize;
    assert_eq!(encoded_count, cmds.len());
}

#[test]
fn editor_handles_open_path_handoff_and_shell_config_changed() {
    struct HandoffBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        read_paths: Vec<String>,
        shell_reads: u32,
        last_nodes: Vec<Value>,
    }
    impl EditorBus for HandoffBus {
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
                ("ui", "set_scene") => {
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        self.last_nodes = nodes.clone();
                    }
                    ok(Value::Null)
                }
                ("vfs", "read") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    self.read_paths.push(String::from(path));
                    ok(Value::Map(vec![
                        (String::from("content"), Value::Str(format!("// {path}\n"))),
                        (String::from("version"), Value::U64(1)),
                    ]))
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
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = HandoffBus {
        events: VecDeque::from([
            (0, "open_path", "/work/second.rs"),
            (0, "shell_config_changed", ""),
        ]),
        read_paths: Vec::new(),
        shell_reads: 0,
        last_nodes: Vec::new(),
    };
    let cfg = EditorConfig {
        path: String::from("/work/first.rs"),
        max_idle_polls: 1,
        ..EditorConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert!(
        bus.read_paths.iter().any(|p| p == "/work/second.rs"),
        "open_path must load the target file in editor-gui: {:?}",
        bus.read_paths
    );
    assert!(
        bus.last_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_TAB_BASE + 1)),
        "open_path must open a second tab for /work/second.rs"
    );
    assert!(
        bus.shell_reads >= 2,
        "shell_config_changed must refresh Editor theme immediately"
    );
}
