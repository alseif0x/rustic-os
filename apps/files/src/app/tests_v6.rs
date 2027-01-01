// SPDX-License-Identifier: Apache-2.0
//! Host unit and flow tests for RusticOS Files Desktop v6 visual & CRUD capabilities.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{AccentKind, ShellThemeSnapshot, ThemePack};

use super::crud::{
    NODE_CRUMB_BASE, NODE_MODAL_CANCEL, NODE_MODAL_CONFIRM, NODE_NEW_FOLDER, NODE_SEARCH_TOGGLE,
    NODE_SORT_CYCLE, NODE_USB_EJECT,
};
use super::*;

struct V6Event {
    node_id: u64,
    action: &'static str,
    arg: String,
}

struct V6MockBus {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
    events: VecDeque<V6Event>,
    scenes: Vec<(Vec<Value>, Vec<Value>)>,
    clipboard: String,
    ejected_usb: usize,
    rename_supported: bool,
    tick: u64,
}

impl V6MockBus {
    fn new() -> Self {
        let mut dirs = BTreeSet::new();
        for d in [
            "/",
            "/home",
            "/home/joe",
            "/home/joe/Documents",
            "/home/joe/Projects",
            "/mnt",
            "/mnt/usb",
            "/work",
        ] {
            dirs.insert(String::from(d));
        }
        let mut files = BTreeMap::new();
        files.insert(
            String::from("/home/joe/Projects/main.rs"),
            b"fn main() {}\n".to_vec(),
        );
        files.insert(
            String::from("/home/joe/Projects/README.md"),
            vec![b'x'; 4_812],
        );
        files.insert(
            String::from("/home/joe/Projects/alpha.txt"),
            b"hello alpha\n".to_vec(),
        );
        files.insert(String::from("/mnt/usb/backup.txt"), b"usb-data".to_vec());
        Self {
            dirs,
            files,
            events: VecDeque::new(),
            scenes: Vec::new(),
            clipboard: String::new(),
            ejected_usb: 0,
            rename_supported: true,
            tick: 100,
        }
    }

    fn push(&mut self, node_id: u64, action: &'static str, arg: &str) {
        self.events.push_back(V6Event {
            node_id,
            action,
            arg: String::from(arg),
        });
    }

    fn dir_entries(&self, path: &str) -> Result<Vec<Value>, RBusError> {
        let norm = normalize_dir_path(path);
        if !self.dirs.contains(&norm) {
            return Err(RBusError::NotFound);
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            format!("{norm}/")
        };
        let mut out = Vec::new();
        for dir in &self.dirs {
            if dir == &norm {
                continue;
            }
            if let Some(rest) = dir.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(Value::Map(vec![
                    (String::from("name"), Value::Str(String::from(rest))),
                    (String::from("kind"), Value::Str(String::from("dir"))),
                    (String::from("size"), Value::U64(0)),
                ]));
            }
        }
        for (fpath, data) in &self.files {
            if let Some(rest) = fpath.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(Value::Map(vec![
                    (String::from("name"), Value::Str(String::from(rest))),
                    (String::from("kind"), Value::Str(String::from("file"))),
                    (String::from("size"), Value::U64(data.len() as u64)),
                ]));
            }
        }
        Ok(out)
    }
}

impl FilesBus for V6MockBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("window_id"), Value::U64(21))]),
                audit_seq: 1,
            }),
            ("ui", "set_scene") => {
                let nodes = match req.arg("nodes") {
                    Some(Value::List(v)) => v.clone(),
                    _ => Vec::new(),
                };
                let cmds = match req.arg("scene_bin") {
                    Some(Value::Bytes(bin)) => decode_scene_bin(bin),
                    _ => match req.arg("cmds") {
                        Some(Value::List(v)) => v.clone(),
                        _ => Vec::new(),
                    },
                };
                self.scenes.push((nodes, cmds));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 2,
                })
            }
            ("ui", "poll_event") => {
                if let Some(ev) = self.events.pop_front() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(ev.node_id)),
                            (String::from("action"), Value::Str(String::from(ev.action))),
                            (String::from("arg"), Value::Str(ev.arg)),
                        ]),
                        audit_seq: 3,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                        audit_seq: 3,
                    })
                }
            }
            ("ui", "close") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                audit_seq: 4,
            }),
            ("ui", "clipboard_set") => {
                self.clipboard =
                    String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 4,
                })
            }
            ("ui", "clipboard_get") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("text"),
                    Value::Str(self.clipboard.clone()),
                )]),
                audit_seq: 4,
            }),
            ("session", "status") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("home"),
                    Value::Str(String::from("/home/joe")),
                )]),
                audit_seq: 5,
            }),
            ("vfs", "list") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                match self.dir_entries(path) {
                    Ok(entries) => Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("path"), Value::Str(String::from(path))),
                            (String::from("entries"), Value::List(entries)),
                        ]),
                        audit_seq: 5,
                    }),
                    Err(e) => Ok(CallResponse {
                        status: Err(e),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 5,
                    }),
                }
            }
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if let Some(bytes) = self.files.get(path).cloned() {
                    let s = String::from_utf8_lossy(&bytes).into_owned();
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![
                            (String::from("content"), Value::Str(s)),
                            (String::from("size"), Value::U64(bytes.len() as u64)),
                        ]),
                        audit_seq: 6,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 6,
                    })
                }
            }
            ("vfs", "write") => {
                let path = String::from(req.arg("path").and_then(Value::as_str).unwrap_or(""));
                let bytes = match req.arg("content") {
                    Some(Value::Str(s)) => s.as_bytes().to_vec(),
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => Vec::new(),
                };
                self.files.insert(path, bytes);
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 6,
                })
            }
            ("vfs", "mkdir") => {
                let path =
                    normalize_dir_path(req.arg("path").and_then(Value::as_str).unwrap_or(""));
                self.dirs.insert(path);
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 6,
                })
            }
            ("vfs", "unlink") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if self.files.remove(path).is_some() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("deleted"), Value::Bool(true))]),
                        audit_seq: 6,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 6,
                    })
                }
            }
            ("vfs", "rmdir") => {
                let path =
                    normalize_dir_path(req.arg("path").and_then(Value::as_str).unwrap_or(""));
                if self.dirs.remove(&path) {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("deleted"), Value::Bool(true))]),
                        audit_seq: 6,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 6,
                    })
                }
            }
            ("vfs", "rename") => {
                if !self.rename_supported {
                    return Ok(CallResponse {
                        status: Err(RBusError::Unsupported),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 6,
                    });
                }
                let src = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let dst = req.arg("dest").and_then(Value::as_str).unwrap_or("");
                if let Some(data) = self.files.remove(src) {
                    self.files.insert(String::from(dst), data);
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                        audit_seq: 6,
                    })
                } else if self.dirs.remove(src) {
                    self.dirs.insert(String::from(dst));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                        audit_seq: 6,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 6,
                    })
                }
            }
            ("snap", "list") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("snapshots"), Value::List(Vec::new()))]),
                audit_seq: 7,
            }),
            ("sys", "eject_usb") => {
                self.ejected_usb += 1;
                self.dirs.remove("/mnt/usb");
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("ejected"), Value::Bool(true))]),
                    audit_seq: 8,
                })
            }
            _ => Err(RBusError::NotFound),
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
fn format_file_size_breadcrumbs_and_associated_apps_work() {
    assert_eq!(format_file_size(0), "0 B");
    assert_eq!(format_file_size(512), "512 B");
    assert_eq!(format_file_size(4_812), "4.7 KiB");
    assert_eq!(format_file_size(1_572_864), "1.5 MiB");

    assert_eq!(
        breadcrumb_segments("/home/joe/Projects"),
        vec![
            (String::from("/"), String::from("/")),
            (String::from("home"), String::from("/home")),
            (String::from("joe"), String::from("/home/joe")),
            (String::from("Projects"), String::from("/home/joe/Projects")),
        ]
    );
    assert_eq!(
        breadcrumb_segments("/"),
        vec![(String::from("/"), String::from("/"))]
    );

    assert_eq!(associated_app_for_path("/work/lib.rs"), Some("editor-gui"));
    assert_eq!(
        associated_app_for_path("/work/README.md"),
        Some("editor-gui")
    );
    assert_eq!(
        associated_app_for_path("/work/Cargo.toml"),
        Some("editor-gui")
    );
    assert_eq!(
        associated_app_for_path("/work/config.json"),
        Some("editor-gui")
    );
    assert_eq!(associated_app_for_path("/work/app.cfg"), Some("editor-gui"));
    assert_eq!(associated_app_for_path("/work/pic.png"), Some("viewer"));
    assert_eq!(associated_app_for_path("/work/img.bmp"), Some("viewer"));
    assert_eq!(associated_app_for_path("/work/frame.ppm"), Some("viewer"));
    assert_eq!(associated_app_for_path("/work/demo.rpkg"), Some("store"));
    assert_eq!(associated_app_for_path("/bin/files.elf"), Some("launch"));
    assert_eq!(associated_app_for_path("/work/blob.unknown"), None);
}

#[test]
fn breadcrumbs_live_search_and_sorting_work_cleanly() {
    let mut bus = V6MockBus::new();
    let mut state = FilesState::new(
        String::from(DEFAULT_TITLE),
        String::from("/home/joe/Projects"),
        820,
        540,
    );
    state.refresh_dir(&mut bus);
    // Default sort: Name Asc (README.md, alpha.txt, main.rs).
    let names: Vec<&str> = state.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["README.md", "alpha.txt", "main.rs"]);

    // Cycle sort: Name Desc -> Size Desc (4812, 13, 12) -> Size Asc -> Type Asc (md, rs, txt).
    state.handle_click(NODE_SORT_CYCLE, &mut bus);
    assert_eq!(state.sort_mode(), (SortField::Name, SortOrder::Desc));
    assert_eq!(state.entries()[0].name, "main.rs");

    state.handle_click(NODE_SORT_CYCLE, &mut bus);
    assert_eq!(state.sort_mode(), (SortField::Size, SortOrder::Desc));
    assert_eq!(state.entries()[0].name, "README.md");

    state.handle_click(NODE_SORT_CYCLE, &mut bus);
    assert_eq!(state.sort_mode(), (SortField::Size, SortOrder::Asc));
    assert_eq!(state.entries()[0].name, "alpha.txt");

    state.handle_click(NODE_SORT_CYCLE, &mut bus);
    assert_eq!(state.sort_mode(), (SortField::Type, SortOrder::Asc));
    let by_ext: Vec<&str> = state.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(by_ext, vec!["README.md", "main.rs", "alpha.txt"]);

    // Live Search (`Ctrl+F` -> type "main" -> filters to 1 item -> Escape clears).
    assert!(state.handle_v6_event(0, "shortcut", "ctrl+f", &mut bus));
    assert!(state.search_active());
    assert!(state.handle_v6_event(0, "text", "MAIN", &mut bus));
    let vis = state.filtered_entry_indices();
    assert_eq!(vis.len(), 1);
    assert_eq!(state.entries()[vis[0]].name, "main.rs");
    assert!(state.handle_v6_event(0, "key", "Escape", &mut bus));
    assert!(!state.search_active());
    assert_eq!(state.filtered_entry_indices().len(), 3);

    // Clicking breadcrumb segment 2 ("joe" -> `/home/joe`) navigates directly!
    assert!(state.handle_click(NODE_CRUMB_BASE + 2, &mut bus));
    assert_eq!(state.cwd(), "/home/joe");
    assert!(
        state
            .entries()
            .iter()
            .any(|e| e.name == "Projects" && e.is_dir)
    );
}

#[test]
fn crud_new_folder_new_file_rename_copy_cut_paste_and_delete_modal_work() {
    let mut bus = V6MockBus::new();
    let mut state = FilesState::new(
        String::from(DEFAULT_TITLE),
        String::from("/home/joe/Projects"),
        820,
        540,
    );
    state.refresh_dir(&mut bus);

    // 1. New Folder (`Ctrl+Shift+N` -> type "notes" -> Enter -> `vfs.mkdir`).
    assert!(state.handle_v6_event(0, "shortcut", "ctrl+shift+n", &mut bus));
    assert!(matches!(
        state.active_modal(),
        Some(ActiveModal::NewFolder(_))
    ));
    assert!(state.handle_v6_event(0, "text", "notes", &mut bus));
    assert!(state.handle_v6_event(0, "key", "Enter", &mut bus));
    assert!(bus.dirs.contains("/home/joe/Projects/notes"));
    assert!(state.active_modal().is_none());

    // 2. New File (`Ctrl+N` -> type "draft.md" -> confirm click -> `vfs.write`).
    assert!(state.handle_v6_event(0, "shortcut", "ctrl+n", &mut bus));
    assert!(state.handle_v6_event(0, "text", "draft.md", &mut bus));
    assert!(state.handle_click(NODE_MODAL_CONFIRM, &mut bus));
    assert!(bus.files.contains_key("/home/joe/Projects/draft.md"));

    // 3. Inline Rename (`F2` -> replace with "final.md" -> Enter -> `vfs.rename`).
    let draft_idx = state
        .entries()
        .iter()
        .position(|e| e.name == "draft.md")
        .expect("draft.md listed");
    state.handle_click(NODE_ENTRY_BASE + draft_idx as u64, &mut bus);
    assert!(state.handle_v6_event(0, "key", "F2", &mut bus));
    assert!(matches!(
        state.active_modal(),
        Some(ActiveModal::Rename { .. })
    ));
    assert!(state.handle_v6_event(0, "text", "final.md", &mut bus));
    assert!(state.handle_v6_event(0, "key", "Enter", &mut bus));
    assert!(!bus.files.contains_key("/home/joe/Projects/draft.md"));
    assert!(bus.files.contains_key("/home/joe/Projects/final.md"));

    // 4. Rename fallback when `vfs.rename` returns `Unsupported` (copy + unlink).
    bus.rename_supported = false;
    let final_idx = state
        .entries()
        .iter()
        .position(|e| e.name == "final.md")
        .expect("final.md listed");
    state.handle_click(NODE_ENTRY_BASE + final_idx as u64, &mut bus);
    assert!(state.handle_v6_event(0, "key", "F2", &mut bus));
    assert!(state.handle_v6_event(0, "text", "renamed.md", &mut bus));
    assert!(state.handle_v6_event(0, "key", "Enter", &mut bus));
    assert!(bus.files.contains_key("/home/joe/Projects/renamed.md"));
    bus.rename_supported = true;

    // 5. Copy (`Ctrl+C`) + navigate into `/work` + Paste (`Ctrl+V`).
    let alpha_idx = state
        .entries()
        .iter()
        .position(|e| e.name == "alpha.txt")
        .unwrap();
    state.handle_click(NODE_ENTRY_BASE + alpha_idx as u64, &mut bus);
    assert!(state.handle_copy(&mut bus));
    assert!(
        state
            .file_clipboard()
            .is_some_and(|c| !c.is_cut && c.name == "alpha.txt")
    );
    state.handle_click(NODE_PLACE_WORK, &mut bus);
    assert_eq!(state.cwd(), "/work");
    assert!(state.handle_v6_event(0, "shortcut", "ctrl+v", &mut bus));
    assert_eq!(
        bus.files.get("/work/alpha.txt").map(Vec::as_slice),
        Some(b"hello alpha\n".as_slice())
    );

    // 6. Cut (`Ctrl+X`) `/work/alpha.txt` -> move to `/home/joe/Documents` via Paste (`Ctrl+V`).
    let work_alpha = state
        .entries()
        .iter()
        .position(|e| e.name == "alpha.txt")
        .unwrap();
    state.handle_click(NODE_ENTRY_BASE + work_alpha as u64, &mut bus);
    assert!(state.handle_v6_event(0, "shortcut", "ctrl+x", &mut bus));
    assert!(state.file_clipboard().is_some_and(|c| c.is_cut));
    state.navigate_to_dir("/home/joe/Documents", &mut bus);
    assert!(state.handle_v6_event(0, "shortcut", "ctrl+v", &mut bus));
    assert!(!bus.files.contains_key("/work/alpha.txt"));
    assert!(bus.files.contains_key("/home/joe/Documents/alpha.txt"));
    assert!(state.file_clipboard().is_none());

    // 7. Delete key opens confirmation ModalDialog: Cancel keeps file, Confirm deletes it!
    let doc_alpha = state
        .entries()
        .iter()
        .position(|e| e.name == "alpha.txt")
        .unwrap();
    state.handle_click(NODE_ENTRY_BASE + doc_alpha as u64, &mut bus);
    assert!(state.handle_v6_event(0, "key", "Delete", &mut bus));
    assert!(matches!(
        state.active_modal(),
        Some(ActiveModal::ConfirmDelete { .. })
    ));
    let (modal_nodes, _) = state.encode_scene();
    assert!(
        modal_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_MODAL_CONFIRM))
    );
    // Cancel leaves file intact.
    assert!(state.handle_click(NODE_MODAL_CANCEL, &mut bus));
    assert!(bus.files.contains_key("/home/joe/Documents/alpha.txt"));
    // Delete again + Confirm removes file.
    assert!(state.handle_v6_event(0, "key", "Delete", &mut bus));
    assert!(state.handle_click(NODE_MODAL_CONFIRM, &mut bus));
    assert!(!bus.files.contains_key("/home/joe/Documents/alpha.txt"));
}

#[test]
fn scroll_clip_overlay_scrollbar_usb_eject_and_all_v6_themes_render_cleanly() {
    let mut bus = V6MockBus::new();
    let mut state = FilesState::new(
        String::from(DEFAULT_TITLE),
        String::from("/mnt/usb"),
        800,
        420,
    );
    state.refresh_dir(&mut bus);
    assert!(state.usb_mounted());

    // USB Safe Eject button appears in sidebar and invokes `sys.eject_usb`.
    let (usb_nodes, _) = state.encode_scene();
    assert!(
        usb_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_USB_EJECT))
    );
    assert!(state.handle_click(NODE_USB_EJECT, &mut bus));
    assert_eq!(bus.ejected_usb, 1);
    assert!(!state.usb_mounted());
    assert_eq!(state.cwd(), "/");

    // Seed 24 files to test ScrollState + push_clip/pop_clip + 4dp scrollbar.
    let many: Vec<DirRow> = (0..24)
        .map(|i| DirRow {
            name: format!("item_{i:02}.rs"),
            is_dir: false,
            size: (i as u64 + 1) * 1024,
        })
        .collect();
    state.seed_preview_fixture(many, None, Vec::new());
    assert!(state.handle_scroll_action("scroll", "-2"));
    assert!(state.list_scroll.offset_y > 0);

    // Every v6 ThemePack renders cleanly with push_clip/pop_clip, text_v6, and <160 cmds.
    for pack in ThemePack::ALL {
        state.set_shell_theme(ShellThemeSnapshot {
            dark: pack.is_dark(),
            theme_pack: pack,
            accent: AccentKind::Azure,
            ..ShellThemeSnapshot::default()
        });
        let (nodes, cmds) = state.encode_scene();
        assert!(!nodes.is_empty());
        assert!(
            cmds.len() < 160,
            "pack {pack:?} exceeded cmd budget: {}",
            cmds.len()
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_v6"))
        );
    }

    // Event loop smoke test for toolbar New Folder + Search toggle.
    bus.push(NODE_NEW_FOLDER, "click", "");
    bus.push(NODE_MODAL_CANCEL, "click", "");
    bus.push(NODE_SEARCH_TOGGLE, "click", "");
    bus.push(0, "close", "");
    let rep = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(rep.events_handled, 4);
}

#[test]
fn files_v6_csd_ctx_delete_modal_folders_focus_request_shortcuts_and_no_accidental_launch() {
    use super::crud::{NODE_MODAL_INPUT, NODE_NEW_FILE, NODE_SEARCH_INPUT, NODE_SNAP_TOGGLE};

    let mut bus = V6MockBus::new();
    let mut state = FilesState::new(String::from(DEFAULT_TITLE), String::from("/work"), 760, 460);
    state.refresh_dir(&mut bus);

    // 1. Both NODE_NEW_FILE and NODE_SNAP_TOGGLE are emitted in the v6 scene, and header buttons
    //    stay clear of the CSD right-side CONTROLS_RESERVE_W (104dp) Forge Capsules region.
    let (nodes, _) = state.encode_scene();
    assert!(
        nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_NEW_FILE)),
        "NODE_NEW_FILE must be emitted in v6 Files toolbar"
    );
    assert!(
        nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_SNAP_TOGGLE)),
        "NODE_SNAP_TOGGLE must be emitted in v6 Files bottom bar"
    );
    let refresh_node = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_REFRESH))
        .expect("refresh node");
    let rx = refresh_node.get("x").and_then(Value::as_u64).unwrap();
    let rw = refresh_node.get("w").and_then(Value::as_u64).unwrap();
    assert!(
        rx + rw <= 760 - rustic_sdk::ui_kit::CONTROLS_RESERVE_W,
        "header buttons must leave CONTROLS_RESERVE_W for CSD Forge Capsules"
    );

    // 2. Context-menu Delete opens ConfirmDelete modal for BOTH files and directories (never unlinks immediately).
    bus.dirs.insert(String::from("/work/temp_dir"));
    bus.files
        .insert(String::from("/work/notes.txt"), b"hello v6\n".to_vec());
    state.refresh_dir(&mut bus);
    let dir_idx = state
        .entries()
        .iter()
        .position(|e| e.name == "temp_dir" && e.is_dir)
        .expect("temp_dir entry");
    assert!(state.handle_context_menu(NODE_ENTRY_BASE + dir_idx as u64, "50,120"));
    assert!(state.handle_click(NODE_CTX_DELETE, &mut bus));
    assert!(
        matches!(
            state.active_modal(),
            Some(ActiveModal::ConfirmDelete { is_dir: true, .. })
        ),
        "context-menu Delete on directory must open ConfirmDelete modal"
    );
    assert!(
        bus.dirs.iter().any(|d| d == "/work/temp_dir"),
        "directory must not be deleted before modal confirmation"
    );
    assert!(state.handle_click(NODE_MODAL_CONFIRM, &mut bus));
    assert!(
        !bus.dirs.iter().any(|d| d == "/work/temp_dir"),
        "confirming ConfirmDelete must remove the directory via rmdir"
    );

    // 3. Ctrl+Shift+N -> NewFolder modal with "focus_request", Ctrl+N -> NewFile with "focus_request",
    //    F2 -> Rename with "focus_request", and Search toggle emits "focus_request".
    assert!(state.handle_v6_event(0, "shortcut", "ctrl+shift+n", &mut bus));
    assert!(matches!(
        state.active_modal(),
        Some(ActiveModal::NewFolder(_))
    ));
    let (m_nodes, _) = state.encode_scene();
    let m_in = m_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_MODAL_INPUT))
        .expect("modal input node");
    assert!(
        m_in.get("actions")
            .and_then(Value::as_list)
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("focus_request"))),
        "NewFolder modal input must emit focus_request"
    );
    assert!(state.handle_click(NODE_MODAL_CANCEL, &mut bus));

    assert!(state.handle_v6_event(0, "shortcut", "ctrl+n", &mut bus));
    assert!(matches!(
        state.active_modal(),
        Some(ActiveModal::NewFile(_))
    ));
    assert!(state.handle_click(NODE_MODAL_CANCEL, &mut bus));

    let file_idx = state
        .entries()
        .iter()
        .position(|e| !e.is_dir)
        .expect("file entry");
    state.handle_click(NODE_ENTRY_BASE + file_idx as u64, &mut bus);
    assert!(state.handle_v6_event(0, "key", "F2", &mut bus));
    assert!(matches!(
        state.active_modal(),
        Some(ActiveModal::Rename { .. })
    ));
    assert!(state.handle_click(NODE_MODAL_CANCEL, &mut bus));

    state.toggle_search();
    let (s_nodes, _) = state.encode_scene();
    let s_in = s_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_SEARCH_INPUT))
        .expect("search input node");
    assert!(
        s_in.get("actions")
            .and_then(Value::as_list)
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("focus_request"))),
        "Search input must emit focus_request on activation"
    );
    state.close_search();

    // 4. Clicking an already-selected file a second time MUST NOT launch it (requires double_click).
    assert!(state.handle_click(NODE_ENTRY_BASE + file_idx as u64, &mut bus));
    assert!(state.handle_click(NODE_ENTRY_BASE + file_idx as u64, &mut bus));
    assert!(
        !state.status().contains("Opening"),
        "repeated single-click on file must not launch it: {}",
        state.status()
    );
}

pub(super) fn decode_scene_bin(bin: &[u8]) -> Vec<Value> {
    if bin.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([bin[0], bin[1], bin[2], bin[3]]) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    let r_u8 = |p: &mut usize| -> Option<u8> {
        let v = *bin.get(*p)?;
        *p += 1;
        Some(v)
    };
    let r_u16 = |p: &mut usize| -> Option<u16> {
        let s = bin.get(*p..*p + 2)?;
        *p += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    };
    let r_u32 = |p: &mut usize| -> Option<u32> {
        let s = bin.get(*p..*p + 4)?;
        *p += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let r_str = |p: &mut usize| -> Option<String> {
        let len = r_u16(p)? as usize;
        let s = core::str::from_utf8(bin.get(*p..*p + len)?).ok()?;
        *p += len;
        Some(String::from(s))
    };
    let kvs = |k: &str, v: &str| (String::from(k), Value::Str(String::from(v)));
    let kvu = |k: &str, v: u64| (String::from(k), Value::U64(v));
    for _ in 0..count {
        let Some(tag) = r_u8(&mut pos) else { break };
        let cmd = match tag {
            1 | 2 => {
                let (Some(x), Some(y), Some(w), Some(h), Some(c)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", if tag == 1 { "fill_rect" } else { "border" }),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("w", u64::from(w)),
                    kvu("h", u64::from(h)),
                    kvu("color", u64::from(c)),
                ])
            }
            3 | 6 => {
                let (Some(x), Some(y), Some(c), Some(t)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_str(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", if tag == 3 { "text" } else { "text_mono" }),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            4 => {
                let (Some(_), Some(_), Some(_), Some(_), Some(len)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                if bin.get(pos..pos + len as usize).is_none() {
                    break;
                }
                pos += len as usize;
                Value::Map(vec![kvs("kind", "image")])
            }
            5 => {
                let (Some(x), Some(y), Some(c), Some(_sc), Some(t)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u8(&mut pos),
                    r_str(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "text_scaled"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            7 | 8 | 13 => {
                let (Some(x), Some(y), Some(w), Some(h), Some(rad)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                ) else {
                    break;
                };
                let mut m = vec![
                    kvs(
                        "kind",
                        match tag {
                            7 => "rounded_rect",
                            8 => "rounded_border",
                            _ => "push_clip",
                        },
                    ),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("w", u64::from(w)),
                    kvu("h", u64::from(h)),
                    kvu("radius", u64::from(rad)),
                ];
                if tag == 8 {
                    let (Some(th), Some(c)) = (r_u8(&mut pos), r_u32(&mut pos)) else {
                        break;
                    };
                    m.push(kvu("thickness", u64::from(th)));
                    m.push(kvu("color", u64::from(c)));
                } else if tag == 7 {
                    let Some(c) = r_u32(&mut pos) else { break };
                    m.push(kvu("color", u64::from(c)));
                }
                Value::Map(m)
            }
            9 => {
                if bin.get(pos..pos + 27).is_none() {
                    break;
                }
                pos += 27;
                Value::Map(vec![kvs("kind", "gradient")])
            }
            10 => {
                if bin.get(pos..pos + 19).is_none() {
                    break;
                }
                pos += 19;
                Value::Map(vec![kvs("kind", "shadow")])
            }
            11 => {
                let (Some(x), Some(y), Some(sz), Some(id), Some(c)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u16(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "icon"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("size", u64::from(sz)),
                    kvu("icon_id", u64::from(id)),
                    kvu("color", u64::from(c)),
                ])
            }
            12 => {
                let (Some(x), Some(y), Some(px), Some(_w), Some(_f), Some(c), Some(t)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u32(&mut pos),
                    r_str(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "text_px"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("px_size", u64::from(px)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            14 => Value::Map(vec![kvs("kind", "pop_clip")]),
            15 | 16 => {
                let skip = if tag == 15 { 14 } else { 15 };
                if bin.get(pos..pos + skip).is_none() {
                    break;
                }
                pos += skip;
                Value::Map(vec![kvs(
                    "kind",
                    if tag == 15 { "circle" } else { "circle_stroke" },
                )])
            }
            18 => {
                if bin.get(pos..pos + 21).is_none() {
                    break;
                }
                pos += 21;
                Value::Map(vec![kvs("kind", "line")])
            }
            19 => {
                let (
                    Some(x),
                    Some(y),
                    Some(max_w),
                    Some(px),
                    Some(_w),
                    Some(_f),
                    Some(_al),
                    Some(_fl),
                    Some(c),
                    Some(t),
                ) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u16(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u32(&mut pos),
                    r_str(&mut pos),
                )
                else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "text_v6"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("max_w", u64::from(max_w)),
                    kvu("px_size", u64::from(px)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            _ => break,
        };
        out.push(cmd);
    }
    out
}

#[test]
fn files_open_path_handoff_and_shell_config_changed_sync() {
    struct HandoffBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        listed_paths: Vec<String>,
        shell_reads: u32,
        saw_scene_bin: bool,
    }
    impl FilesBus for HandoffBus {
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
                    if let Some(Value::Bytes(bin)) = req.arg("scene_bin")
                        && !decode_scene_bin(bin).is_empty()
                    {
                        self.saw_scene_bin = true;
                    }
                    ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
                }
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
                ("vfs", "list") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                    self.listed_paths.push(String::from(path));
                    ok(Value::Map(vec![(
                        String::from("entries"),
                        Value::List(Vec::new()),
                    )]))
                }
                ("snap", "list") => ok(Value::Map(vec![(
                    String::from("snapshots"),
                    Value::List(Vec::new()),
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
                _ => ok(Value::Null),
            }
        }
        fn clock_ticks(&self) -> u64 {
            10
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = HandoffBus {
        events: VecDeque::from([
            (0, "open_path", "/home/joe/Downloads"),
            (0, "shell_config_changed", ""),
            (0, "close", ""),
        ]),
        listed_paths: Vec::new(),
        shell_reads: 0,
        saw_scene_bin: false,
    };
    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert!(bus.saw_scene_bin, "files must send binary scene_bin");
    assert_eq!(report.cwd, "/home/joe/Downloads");
    assert!(
        bus.listed_paths.iter().any(|p| p == "/home/joe/Downloads"),
        "open_path must list the target directory: {:?}",
        bus.listed_paths
    );
    assert!(
        bus.shell_reads >= 2,
        "shell_config_changed must refresh theme immediately"
    );
}
