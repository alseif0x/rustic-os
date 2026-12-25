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
                assert!(matches!(req.arg("cmds"), Some(Value::List(v)) if !v.is_empty()));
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
