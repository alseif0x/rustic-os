// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for RusticOS Files.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

use super::*;

#[derive(Clone)]
struct MockFsState {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
}

enum MockStep {
    Event {
        node_id: u64,
        action: &'static str,
        arg: String,
    },
    MutateFile {
        path: String,
        data: Vec<u8>,
    },
}

struct MockFilesBus {
    fs: MockFsState,
    snaps: Vec<(String, u64, MockFsState)>,
    next_snap_id: u64,
    steps: VecDeque<MockStep>,
    scenes: Vec<(Vec<Value>, Vec<Value>)>,
    closed_windows: Vec<u64>,
    opened_files: Vec<String>,
    vfs_read_paths: Vec<String>,
    clipboard: String,
    poll_not_found_after_empty: bool,
    batch_mode: bool,
    yielded_frame: bool,
    shell_config: Option<Value>,
    tick: u64,
}

impl MockFilesBus {
    fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from("/"));
        dirs.insert(String::from("/bin"));
        dirs.insert(String::from("/work"));

        let mut files = BTreeMap::new();
        files.insert(
            String::from("/readme.txt"),
            b"Root readme line 1\n".to_vec(),
        );
        files.insert(
            String::from("/work/welcome.txt"),
            b"Welcome to RusticOS!\nSecond line of text.\n".to_vec(),
        );
        files.insert(
            String::from("/bin/files.elf"),
            vec![0x7f, b'E', b'L', b'F', 0xFF, 0x00, 0x01, 0x02],
        );

        Self {
            fs: MockFsState { dirs, files },
            snaps: Vec::new(),
            next_snap_id: 1,
            steps: VecDeque::new(),
            scenes: Vec::new(),
            closed_windows: Vec::new(),
            opened_files: Vec::new(),
            vfs_read_paths: Vec::new(),
            clipboard: String::new(),
            poll_not_found_after_empty: false,
            batch_mode: false,
            yielded_frame: false,
            shell_config: None,
            tick: 50,
        }
    }

    fn push_click(&mut self, node_id: u64) {
        self.steps.push_back(MockStep::Event {
            node_id,
            action: "click",
            arg: String::new(),
        });
    }

    fn push_resize(&mut self, size: &str) {
        self.steps.push_back(MockStep::Event {
            node_id: 0,
            action: "resize",
            arg: String::from(size),
        });
    }

    fn push_close(&mut self) {
        self.steps.push_back(MockStep::Event {
            node_id: 0,
            action: "close",
            arg: String::new(),
        });
    }

    fn push_mutate(&mut self, path: &str, data: &[u8]) {
        self.steps.push_back(MockStep::MutateFile {
            path: String::from(path),
            data: data.to_vec(),
        });
    }

    fn last_nodes(&self) -> &[Value] {
        self.scenes.last().map_or(&[], |(n, _)| n.as_slice())
    }

    fn find_node_by_name<'a>(nodes: &'a [Value], name: &str) -> Option<&'a Value> {
        nodes
            .iter()
            .find(|n| n.get("name").and_then(Value::as_str) == Some(name))
    }

    fn dir_entries(&self, path: &str) -> Result<Vec<Value>, RBusError> {
        let norm = normalize_dir_path(path);
        if !self.fs.dirs.contains(&norm) {
            return Err(RBusError::NotFound);
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            format!("{norm}/")
        };
        let mut out = Vec::new();
        for dir in &self.fs.dirs {
            if dir == &norm {
                continue;
            }
            if let Some(rest) = dir.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(Value::Map(vec![
                    (String::from("name"), Value::Str(String::from(rest))),
                    (String::from("ino"), Value::U64(1)),
                    (String::from("kind"), Value::Str(String::from("dir"))),
                    (String::from("size"), Value::U64(0)),
                ]));
            }
        }
        for (fpath, data) in &self.fs.files {
            if let Some(rest) = fpath.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(Value::Map(vec![
                    (String::from("name"), Value::Str(String::from(rest))),
                    (String::from("ino"), Value::U64(2)),
                    (String::from("kind"), Value::Str(String::from("file"))),
                    (String::from("size"), Value::U64(data.len() as u64)),
                ]));
            }
        }
        Ok(out)
    }
}

impl FilesBus for MockFilesBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: cfg,
                        audit_seq: 1,
                    })
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "open") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("window_id"), Value::U64(11))]),
                audit_seq: 1,
            }),
            ("ui", "set_scene") => {
                let nodes = match req.arg("nodes") {
                    Some(Value::List(items)) => items.clone(),
                    _ => Vec::new(),
                };
                let cmds = match req.arg("scene_bin") {
                    Some(Value::Bytes(bin)) => super::tests_v6::decode_scene_bin(bin),
                    _ => match req.arg("cmds") {
                        Some(Value::List(items)) => items.clone(),
                        _ => Vec::new(),
                    },
                };
                self.scenes.push((nodes, cmds));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("replaced_chars"), Value::U64(0)),
                        (String::from("blits"), Value::U64(self.scenes.len() as u64)),
                    ]),
                    audit_seq: 2,
                })
            }
            ("ui", "poll_event") => {
                if !self.batch_mode && self.yielded_frame {
                    self.yielded_frame = false;
                    return Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                        audit_seq: 3,
                    });
                }
                while let Some(step) = self.steps.pop_front() {
                    match step {
                        MockStep::MutateFile { path, data } => {
                            self.fs.files.insert(path, data);
                        }
                        MockStep::Event {
                            node_id,
                            action,
                            arg,
                        } => {
                            if !self.batch_mode {
                                self.yielded_frame = true;
                            }
                            return Ok(CallResponse {
                                status: Ok(()),
                                new_version: None,
                                payload: Value::Map(vec![
                                    (String::from("has_event"), Value::Bool(true)),
                                    (String::from("node_id"), Value::U64(node_id)),
                                    (String::from("action"), Value::Str(String::from(action))),
                                    (String::from("arg"), Value::Str(arg)),
                                ]),
                                audit_seq: 3,
                            });
                        }
                    }
                }
                if self.poll_not_found_after_empty {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Str(String::from("window_not_found")),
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
            ("ui", "close") => {
                if let Some(id) = req.arg("window_id").and_then(Value::as_u64) {
                    self.closed_windows.push(id);
                }
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                    audit_seq: 4,
                })
            }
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
            ("vfs", "write") => {
                let path = String::from(req.arg("path").and_then(Value::as_str).unwrap_or(""));
                let bytes = match req.arg("content") {
                    Some(Value::Str(s)) => s.as_bytes().to_vec(),
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => Vec::new(),
                };
                self.fs.files.insert(path, bytes);
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 6,
                })
            }
            ("vfs", "unlink") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if self.fs.files.remove(path).is_some() {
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
                    Err(err) => Ok(CallResponse {
                        status: Err(err),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 5,
                    }),
                }
            }
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.vfs_read_paths.push(String::from(path));
                if let Some(bytes) = self.fs.files.get(path).cloned() {
                    let size = bytes.len() as u64;
                    let content = match String::from_utf8(bytes) {
                        Ok(s) => Value::Str(s),
                        Err(err) => Value::Bytes(err.into_bytes()),
                    };
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![
                            (String::from("path"), Value::Str(String::from(path))),
                            (String::from("content"), content),
                            (String::from("size"), Value::U64(size)),
                            (String::from("version"), Value::U64(1)),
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
            ("vfs", "tar_create") => {
                let archive = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.fs
                    .files
                    .insert(String::from(archive), b"\x1f\x8b\x08mock-tgz".to_vec());
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![
                        (String::from("archive"), Value::Str(String::from(archive))),
                        (String::from("entries"), Value::U64(1)),
                        (String::from("bytes"), Value::U64(11)),
                    ]),
                    audit_seq: 6,
                })
            }
            ("vfs", "tar_extract") => {
                let dest = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                let extracted = join_path(dest, "extracted.txt");
                self.fs.files.insert(extracted, b"restored".to_vec());
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("dest"), Value::Str(String::from(dest))),
                        (String::from("files"), Value::U64(1)),
                        (String::from("dirs"), Value::U64(0)),
                        (String::from("bytes"), Value::U64(8)),
                    ]),
                    audit_seq: 6,
                })
            }
            ("snap", "list") => {
                let items: Vec<Value> = self
                    .snaps
                    .iter()
                    .map(|(name, id, _)| {
                        Value::Map(vec![
                            (String::from("id"), Value::U64(*id)),
                            (String::from("name"), Value::Str(name.clone())),
                            (String::from("generation"), Value::U64(*id)),
                            (String::from("created_tick"), Value::U64(self.tick)),
                        ])
                    })
                    .collect();
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("snapshots"), Value::List(items))]),
                    audit_seq: 7,
                })
            }
            ("snap", "create") => {
                let name = req.arg("name").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() || self.snaps.iter().any(|(n, _, _)| n == name) {
                    return Ok(CallResponse {
                        status: Err(RBusError::Invalid),
                        new_version: None,
                        payload: Value::Str(String::from("snapshot_exists")),
                        audit_seq: 8,
                    });
                }
                let id = self.next_snap_id;
                self.next_snap_id += 1;
                self.snaps.push((String::from(name), id, self.fs.clone()));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("name"), Value::Str(String::from(name))),
                        (String::from("id"), Value::U64(id)),
                        (String::from("generation"), Value::U64(id)),
                    ]),
                    audit_seq: 8,
                })
            }
            ("snap", "rollback") => {
                let name = req.arg("name").and_then(Value::as_str).unwrap_or("");
                if let Some((_, _, saved)) = self.snaps.iter().find(|(n, _, _)| n == name) {
                    self.fs = saved.clone();
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("name"), Value::Str(String::from(name))),
                            (String::from("rolled_back"), Value::Bool(true)),
                        ]),
                        audit_seq: 9,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Str(String::from("snapshot_not_found")),
                        audit_seq: 9,
                    })
                }
            }
            ("sys", "open_file") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.opened_files.push(String::from(path));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("queued"), Value::Bool(true)),
                        (String::from("path"), Value::Str(String::from(path))),
                    ]),
                    audit_seq: 10,
                })
            }
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        self.tick
    }

    fn sleep_briefly(&mut self) {
        self.tick += 3;
    }
}

#[test]
fn parses_configs_and_normalizes_paths() {
    let def = FilesConfig::parse("").unwrap();
    assert_eq!(def, FilesConfig::default());
    assert_eq!(def.path, "/");
    assert_eq!(def.win_w, 620);
    assert_eq!(def.win_h, 440);

    let custom = FilesConfig::parse(
        "title=\"My Files\" path=/work/ win_x=24 win_y=392 win_w=590 win_h=360 max_events=8",
    )
    .unwrap();
    assert_eq!(custom.title, "My Files");
    assert_eq!(custom.path, "/work");
    assert_eq!(custom.win_x, 24);
    assert_eq!(custom.win_y, 392);
    assert_eq!(custom.win_w, 590);
    assert_eq!(custom.win_h, 360);
    assert_eq!(custom.max_events, 8);

    assert!(FilesConfig::parse("win_w=10").is_err());
    assert!(FilesConfig::parse("bogus=1").is_err());
    assert_eq!(join_path("/", "work"), "/work");
    assert_eq!(join_path("/work", "welcome.txt"), "/work/welcome.txt");
    assert_eq!(parent_path("/work/sub"), "/work");
    assert_eq!(parent_path("/work"), "/");
    assert_eq!(parent_path("/"), "/");
}

#[test]
fn browses_directories_previews_text_and_binary_and_handles_up() {
    let mut bus = MockFilesBus::new();
    // Root `/` sorted order: [DIR] bin (100), [DIR] work (101), readme.txt (102).
    // 1. Click `/work` (101)
    bus.push_click(NODE_ENTRY_BASE + 1);
    // 2. Click `welcome.txt` (100 inside `/work`)
    bus.push_click(NODE_ENTRY_BASE);
    // 3. Click `[Up]` (10) -> returns to `/` and clears preview
    bus.push_click(NODE_UP);
    // 4. Click `/bin` (100)
    bus.push_click(NODE_ENTRY_BASE);
    // 5. Click `files.elf` (100 inside `/bin`) -> binary summary
    bus.push_click(NODE_ENTRY_BASE);
    // 6. Close cleanly
    bus.push_close();

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.window_id, 11);
    assert_eq!(report.cwd, "/bin");
    assert_eq!(bus.closed_windows, vec![11]);

    // Initial scene (index 0): `/` sorted dirs first (`bin`, `work`), then `readme.txt`.
    let init_nodes = &bus.scenes[0].0;
    assert_eq!(
        init_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ENTRY_BASE))
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[DIR] bin")
    );
    assert_eq!(
        init_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ENTRY_BASE + 1))
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[DIR] work")
    );
    assert_eq!(
        init_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ENTRY_BASE + 2))
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("readme.txt (19 B)")
    );

    // After clicking `welcome.txt` (scene index 2): preview lines show UTF-8 text.
    let work_preview_nodes = &bus.scenes[2].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(work_preview_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Welcome to RusticOS!")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(work_preview_nodes, "preview_1")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Second line of text.")
    );

    // After clicking `[Up]` (scene index 3): back at `/`, preview cleared.
    let up_nodes = &bus.scenes[3].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(up_nodes, "path")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Path: /")
    );
    assert!(MockFilesBus::find_node_by_name(up_nodes, "preview_0").is_none());

    // Final scene: binary preview for `/bin/files.elf`.
    let bin_nodes = bus.last_nodes();
    assert_eq!(
        MockFilesBus::find_node_by_name(bin_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[binary file: 8 bytes]")
    );
}

#[test]
fn creates_cow_snapshots_rolls_back_mutated_file_and_handles_resize_and_not_found() {
    let mut bus = MockFilesBus::new();
    // Enter `/work`, preview `welcome.txt`, create two snapshots (`gui-snap-1`, `gui-snap-2`).
    bus.push_click(NODE_ENTRY_BASE + 1);
    bus.push_click(NODE_ENTRY_BASE);
    bus.push_click(NODE_SNAP_CREATE);
    // Mutate `/work/welcome.txt` behind the scenes, then click Refresh to see mutated text.
    bus.push_mutate("/work/welcome.txt", b"mutated-m6\n");
    bus.push_click(NODE_REFRESH);
    // Click `+ Snap` again to verify unique naming avoids `gui-snap-1` collision.
    bus.push_click(NODE_SNAP_CREATE);
    // Click `rollback:gui-snap-1` (`NODE_SNAP_BASE + 0`) -> restores original text + preview!
    bus.push_click(NODE_SNAP_BASE);
    // Trigger live resize event.
    bus.push_resize("760x520");
    bus.push_close();

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.window_id, 11);
    assert_eq!(bus.closed_windows, vec![11]);

    // After Refresh (scene index 4): preview saw mutated content.
    let mutated_scene = &bus.scenes[4].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(mutated_scene, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("mutated-m6")
    );

    // After second `+ Snap` (scene index 5): both `gui-snap-1` and `gui-snap-2` exist.
    let two_snaps_scene = &bus.scenes[5].0;
    assert!(MockFilesBus::find_node_by_name(two_snaps_scene, "rollback:gui-snap-1").is_some());
    assert!(MockFilesBus::find_node_by_name(two_snaps_scene, "rollback:gui-snap-2").is_some());

    // After Rollback + Resize (final scene): preview restored & root bounds resized to 760x520.
    let final_nodes = bus.last_nodes();
    assert_eq!(
        MockFilesBus::find_node_by_name(final_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Welcome to RusticOS!")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(final_nodes, "status")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Rolled back to gui-snap-1")
    );
    assert_eq!(final_nodes[0].get("w").and_then(Value::as_u64), Some(760));
    assert_eq!(final_nodes[0].get("h").and_then(Value::as_u64), Some(520));
    assert_eq!(
        bus.fs.files.get("/work/welcome.txt").map(Vec::as_slice),
        Some(b"Welcome to RusticOS!\nSecond line of text.\n".as_slice())
    );

    // Clean exit when compositor reports NotFound on poll_event.
    let mut closed_bus = MockFilesBus::new();
    closed_bus.poll_not_found_after_empty = true;
    let report2 = execute(&FilesConfig::default(), &mut closed_bus).unwrap();
    assert_eq!(report2.events_handled, 0);
    assert_eq!(closed_bus.closed_windows, vec![11]);
}

#[test]
fn right_click_context_menu_duplicates_copies_path_and_deletes_file() {
    let mut bus = MockFilesBus::new();
    // Enter `/work` -> contains `welcome.txt` at NODE_ENTRY_BASE.
    bus.push_click(NODE_ENTRY_BASE + 1);
    // Right-click `welcome.txt` -> click Duplicate -> creates `/work/welcome.txt.copy`.
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE,
        action: "context_menu",
        arg: String::from("40,70"),
    });
    bus.push_click(NODE_CTX_DUPLICATE);
    // Right-click `welcome.txt.copy` (index 1 sorted after `welcome.txt`) -> Copy Path.
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE + 1,
        action: "context_menu",
        arg: String::from("40,92"),
    });
    bus.push_click(NODE_CTX_COPY_PATH);
    // Right-click `welcome.txt.copy` -> Delete opens ConfirmDelete modal -> Confirm deletes file.
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE + 1,
        action: "context_menu",
        arg: String::from("40,92"),
    });
    bus.push_click(NODE_CTX_DELETE);
    bus.push_click(super::crud::NODE_MODAL_CONFIRM);
    // Ctrl+W closes cleanly.
    bus.steps.push_back(MockStep::Event {
        node_id: 0,
        action: "shortcut",
        arg: String::from("ctrl+w"),
    });

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");
    assert_eq!(bus.clipboard, "/work/welcome.txt.copy");
    assert!(bus.fs.files.contains_key("/work/welcome.txt"));
    assert!(!bus.fs.files.contains_key("/work/welcome.txt.copy"));
    assert_eq!(bus.closed_windows, vec![11]);
}

#[test]
fn right_click_context_menu_compresses_and_extracts_tar_gz() {
    let mut bus = MockFilesBus::new();
    // Enter `/work` -> contains `welcome.txt` at NODE_ENTRY_BASE.
    bus.push_click(NODE_ENTRY_BASE + 1);
    // Right-click `welcome.txt` -> Compress (.tar.gz) -> creates `/work/welcome.txt.tar.gz`.
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE,
        action: "context_menu",
        arg: String::from("40,70"),
    });
    bus.push_click(NODE_CTX_ARCHIVE);
    // Right-click `welcome.txt.tar.gz` (index 1 sorted after `welcome.txt`) -> Extract here.
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE + 1,
        action: "context_menu",
        arg: String::from("40,92"),
    });
    bus.push_click(NODE_CTX_ARCHIVE);
    // Close cleanly.
    bus.steps.push_back(MockStep::Event {
        node_id: 0,
        action: "shortcut",
        arg: String::from("ctrl+w"),
    });

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");
    assert!(bus.fs.files.contains_key("/work/welcome.txt.tar.gz"));
    assert!(bus.fs.files.contains_key("/work/extracted.txt"));
}

#[test]
fn syncs_aurora_forge_light_theme_places_sidebar_and_stays_under_cmd_budget() {
    use rustic_sdk::ui_kit::ThemePalette;

    let mut bus = MockFilesBus::new();
    bus.shell_config = Some(Value::Map(vec![
        (String::from("theme"), Value::Str(String::from("light"))),
        (String::from("accent"), Value::Str(String::from("emerald"))),
    ]));
    bus.push_click(NODE_PLACE_WORK);
    bus.push_click(NODE_PLACE_SNAPS);
    bus.push_resize("1280x720");
    bus.push_close();

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");

    let (nodes, cmds) = bus.scenes.last().expect("scene emitted");
    assert!(
        cmds.len() < 160,
        "expected < 160 v5 cmds, got {}",
        cmds.len()
    );
    let light_bg = u64::from(ThemePalette::light().bg_window);
    assert_eq!(
        cmds[0].get("color").and_then(Value::as_u64),
        Some(light_bg),
        "window background must sync to Alabaster Mist Light palette"
    );
    assert!(
        cmds.iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
    );
    assert!(
        cmds.iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("rounded_rect"))
    );
    assert!(MockFilesBus::find_node_by_name(nodes, "place_work").is_some());
    assert!(MockFilesBus::find_node_by_name(nodes, "place_snapshots").is_some());
}

#[test]
fn compat_file_badge_classifies_windows_and_linux_launchers() {
    assert_eq!(
        paths::compat_file_badge("notepad.exe"),
        Some(("[Win]", "Windows App (Wine/Proton)"))
    );
    assert_eq!(
        paths::compat_file_badge("/home/alice/Downloads/SETUP.EXE"),
        Some(("[Win]", "Windows App (Wine/Proton)"))
    );
    assert_eq!(
        paths::compat_file_badge("installer.msi"),
        Some(("[MSI]", "Windows Installer (Wine)"))
    );
    assert_eq!(
        paths::compat_file_badge("/work/Package.Msi"),
        Some(("[MSI]", "Windows Installer (Wine)"))
    );
    assert_eq!(
        paths::compat_file_badge("firefox.desktop"),
        Some(("[Linux]", "Linux Desktop App"))
    );
    assert_eq!(
        paths::compat_file_badge("/home/alice/Desktop/Gimp.Desktop"),
        Some(("[Linux]", "Linux Desktop App"))
    );
    for plain in [
        "",
        "readme.txt",
        "photo.png",
        "doc.pdf",
        "files.elf",
        "setup.exe.txt",
        "installer.msi.bak",
        "firefox.desktop.old",
        ".exe",
        ".msi",
        ".desktop",
        "exe",
    ] {
        assert_eq!(
            paths::compat_file_badge(plain),
            None,
            "unexpected compat badge for {plain}"
        );
        assert_eq!(
            paths::compat_launch_hint(plain),
            None,
            "unexpected compat hint for {plain}"
        );
    }
    assert_eq!(
        paths::compat_launch_hint("app.exe"),
        Some("Launch in isolated Wine/Proton prefix")
    );
    assert_eq!(
        paths::compat_launch_hint("setup.MSI"),
        Some("Launch in isolated Wine/Proton prefix")
    );
    assert_eq!(
        paths::compat_launch_hint("firefox.desktop"),
        Some("Launch in Linux App-Domain")
    );
}

#[test]
fn compat_files_render_badges_hints_and_dispatch_sys_open_file() {
    let mut bus = MockFilesBus::new();
    bus.fs.files.insert(
        String::from("/work/firefox.desktop"),
        b"[Desktop Entry]\nName=Firefox\nExec=firefox\n".to_vec(),
    );
    bus.fs.files.insert(
        String::from("/work/installer.msi"),
        vec![0xD0, 0xCF, 0x11, 0xE0, 0x00, 0x01],
    );
    bus.fs.files.insert(
        String::from("/work/notepad.exe"),
        vec![b'M', b'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00],
    );

    // Enter `/work`. Sorted files:
    // 0: firefox.desktop, 1: installer.msi, 2: notepad.exe, 3: welcome.txt.
    bus.push_click(NODE_ENTRY_BASE + 1);
    // Select `notepad.exe` (preview), then double-click to dispatch `sys.open_file`.
    bus.push_click(NODE_ENTRY_BASE + 2);
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE + 2,
        action: "double_click",
        arg: String::new(),
    });
    // Select `installer.msi` (preview), then click `[Open]` button.
    bus.push_click(NODE_ENTRY_BASE + 1);
    bus.push_click(NODE_OPEN_FILE);
    // Select `firefox.desktop` (preview), then right-click -> Open.
    bus.push_click(NODE_ENTRY_BASE);
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE,
        action: "context_menu",
        arg: String::from("40,70"),
    });
    bus.push_click(NODE_CTX_OPEN);
    bus.push_close();

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");
    assert_eq!(
        bus.opened_files,
        vec![
            String::from("/work/notepad.exe"),
            String::from("/work/installer.msi"),
            String::from("/work/firefox.desktop"),
        ]
    );

    // Scene 1: `/work` listing contains `[Linux]`, `[MSI]`, `[Win]` badges and plain `welcome.txt`.
    let (list_nodes, list_cmds) = &bus.scenes[1];
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "firefox.desktop")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[Linux] firefox.desktop (42 B)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "installer.msi")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[MSI] installer.msi (6 B)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "notepad.exe")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[Win] notepad.exe (8 B)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "welcome.txt")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("welcome.txt (42 B)")
    );
    for badge in ["[Win]", "[MSI]", "[Linux]"] {
        assert!(
            list_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some(badge)),
            "expected badge draw command `{badge}`"
        );
    }

    // Scene 2: `notepad.exe` preview shows `[Win]` header, label, and Wine/Proton hint.
    let exe_nodes = &bus.scenes[2].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(exe_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [Win] /work/notepad.exe")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(exe_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[Win] Windows App (Wine/Proton)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(exe_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Launch in isolated Wine/Proton prefix")
    );

    // Scene 4: `installer.msi` preview shows `[MSI]` header, label, and Wine/Proton hint.
    let msi_nodes = &bus.scenes[4].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(msi_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [MSI] /work/installer.msi")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(msi_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[MSI] Windows Installer (Wine)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(msi_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Launch in isolated Wine/Proton prefix")
    );

    // Scene 6: `firefox.desktop` preview shows `[Linux]` header, label, and Linux App-Domain hint.
    let desktop_nodes = &bus.scenes[6].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(desktop_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [Linux] /work/firefox.desktop")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(desktop_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[Linux] Linux Desktop App")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(desktop_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Launch in Linux App-Domain")
    );
}

#[test]
fn macos_compat_badges_icons_colors_and_hints_classify_app_dmg_and_pkg() {
    use rustic_sdk::ui_kit::icon;

    for valid_app in ["Demo.app", "DEMO.APP", "Demo.app/", "/work/My App.App/"] {
        assert!(
            paths::is_macos_app_bundle(valid_app),
            "expected .app bundle: {valid_app}"
        );
        assert_eq!(
            paths::compat_file_badge(valid_app),
            Some(("[macOS]", "macOS App Bundle (Darling)"))
        );
        assert_eq!(
            paths::compat_launch_hint(valid_app),
            Some("Launch in isolated Darling prefix")
        );
    }

    for valid_dmg in ["App.dmg", "/home/alice/Downloads/MyApp.DMG"] {
        assert!(!paths::is_macos_app_bundle(valid_dmg));
        assert_eq!(
            paths::compat_file_badge(valid_dmg),
            Some(("[DMG]", "macOS Disk Image (Darling)"))
        );
        assert_eq!(
            paths::compat_launch_hint(valid_dmg),
            Some("Mount & run in isolated Darling prefix")
        );
    }

    for valid_pkg in ["Setup.pkg", "/home/alice/Downloads/Installer.Pkg"] {
        assert!(!paths::is_macos_app_bundle(valid_pkg));
        assert_eq!(
            paths::compat_file_badge(valid_pkg),
            Some(("[PKG]", "macOS Installer Package (Darling)"))
        );
        assert_eq!(
            paths::compat_launch_hint(valid_pkg),
            Some("Install in isolated Darling prefix")
        );
    }

    for plain in [
        "",
        ".app",
        ".app/",
        ".dmg",
        ".pkg",
        "foo.app.txt",
        "disk.dmg.bak",
        "setup.pkg.old",
        "app",
        "dmg",
        "pkg",
    ] {
        assert!(
            !paths::is_macos_app_bundle(plain),
            "unexpected .app match: {plain}"
        );
        assert_eq!(
            paths::compat_file_badge(plain),
            None,
            "unexpected compat badge: {plain}"
        );
        assert_eq!(
            paths::compat_launch_hint(plain),
            None,
            "unexpected compat hint: {plain}"
        );
    }

    // `.app` bundle directories use package styling rather than plain folder styling.
    let app_dir = DirRow {
        name: String::from("Demo.app"),
        is_dir: true,
        size: 0,
    };
    assert_eq!(paths::file_badge_color(&app_dir), BADGE_PKG_COLOR);
    assert_eq!(paths::file_icon_id(&app_dir), icon::PACKAGE);

    let app_file = DirRow {
        name: String::from("DemoFile.app"),
        is_dir: false,
        size: 16,
    };
    assert_eq!(paths::file_badge_color(&app_file), BADGE_PKG_COLOR);
    assert_eq!(paths::file_icon_id(&app_file), icon::PACKAGE);

    let dmg_file = DirRow {
        name: String::from("Disk.dmg"),
        is_dir: false,
        size: 32,
    };
    assert_eq!(paths::file_badge_color(&dmg_file), BADGE_PKG_COLOR);
    assert_eq!(paths::file_icon_id(&dmg_file), icon::PACKAGE);

    let pkg_file = DirRow {
        name: String::from("Setup.pkg"),
        is_dir: false,
        size: 64,
    };
    assert_eq!(paths::file_badge_color(&pkg_file), BADGE_PKG_COLOR);
    assert_eq!(paths::file_icon_id(&pkg_file), icon::PACKAGE);

    // Regular directories keep folder icon and color.
    let regular_dir = DirRow {
        name: String::from("subdir"),
        is_dir: true,
        size: 0,
    };
    assert_eq!(paths::file_badge_color(&regular_dir), BADGE_DIR_COLOR);
    assert_eq!(paths::file_icon_id(&regular_dir), icon::FOLDER);
}

#[test]
fn macos_app_dir_dmg_and_pkg_preview_without_dir_read_launch_and_render_badges() {
    let mut bus = MockFilesBus::new();
    bus.fs.dirs.insert(String::from("/work/Demo.app"));
    bus.fs.dirs.insert(String::from("/work/subdir"));
    bus.fs.files.insert(
        String::from("/work/Single.app"),
        vec![0xCF, 0xFA, 0xED, 0xFE],
    );
    bus.fs.files.insert(
        String::from("/work/AppDisk.dmg"),
        vec![b'k', b'o', b'l', b'y', 0, 1],
    );
    bus.fs.files.insert(
        String::from("/work/Setup.pkg"),
        vec![b'x', b'a', b'r', b'!', 0, 1, 2, 3],
    );

    // Enter `/work`. Sorted entries:
    // 0: Demo.app (dir), 1: subdir (dir), 2: AppDisk.dmg, 3: Setup.pkg, 4: Single.app, 5: welcome.txt.
    bus.push_click(NODE_ENTRY_BASE + 1);
    // Single-click regular directory `subdir` -> navigates into `/work/subdir`, then `[Up]` back.
    bus.push_click(NODE_ENTRY_BASE + 1);
    bus.push_click(NODE_UP);
    // Single-click `Demo.app` (dir) -> previews metadata (no `vfs.read`!), double-click launches it!
    bus.push_click(NODE_ENTRY_BASE);
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE,
        action: "double_click",
        arg: String::new(),
    });
    // Right-click `Demo.app` (dir) -> Open also launches via `sys.open_file` instead of navigating.
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE,
        action: "context_menu",
        arg: String::from("40,70"),
    });
    bus.push_click(NODE_CTX_OPEN);
    // Single-click `AppDisk.dmg` (index 2) -> preview, then `[Open]` button.
    bus.push_click(NODE_ENTRY_BASE + 2);
    bus.push_click(NODE_OPEN_FILE);
    // Single-click `Setup.pkg` (index 3) -> preview, then double-click to launch.
    bus.push_click(NODE_ENTRY_BASE + 3);
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE + 3,
        action: "double_click",
        arg: String::new(),
    });
    // Single-click `Single.app` (file, index 4) -> preview, then `[Open]` button.
    bus.push_click(NODE_ENTRY_BASE + 4);
    bus.push_click(NODE_OPEN_FILE);
    bus.push_close();

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");
    assert_eq!(
        bus.opened_files,
        vec![
            String::from("/work/Demo.app"),
            String::from("/work/Demo.app"),
            String::from("/work/AppDisk.dmg"),
            String::from("/work/Setup.pkg"),
            String::from("/work/Single.app"),
        ]
    );
    // Previewing `.app` bundle dirs (and `.dmg`/`.pkg`) must NEVER issue `vfs.read` on them.
    assert!(
        bus.vfs_read_paths.is_empty(),
        "expected no vfs.read calls on macOS bundles/images, saw {:?}",
        bus.vfs_read_paths
    );

    // Scene 1: `/work` listing renders `[macOS]` on Demo.app dir, `[DIR]` on subdir, `[DMG]`, `[PKG]`.
    let (list_nodes, list_cmds) = &bus.scenes[1];
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "Demo.app")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[macOS] Demo.app")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "subdir")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[DIR] subdir")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "AppDisk.dmg")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[DMG] AppDisk.dmg (6 B)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "Setup.pkg")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[PKG] Setup.pkg (8 B)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "Single.app")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[macOS] Single.app (4 B)")
    );
    for badge in ["[macOS]", "[DMG]", "[PKG]"] {
        assert!(
            list_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some(badge)),
            "expected badge draw command `{badge}`"
        );
    }

    // Scene 2: clicking `subdir` entered `/work/subdir`.
    assert_eq!(
        MockFilesBus::find_node_by_name(&bus.scenes[2].0, "path")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Path: /work/subdir")
    );

    // Scene 4: single-clicking `Demo.app` dir stayed in `/work` and previewed bundle metadata.
    let app_dir_nodes = &bus.scenes[4].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(app_dir_nodes, "path")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Path: /work")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(app_dir_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [macOS] /work/Demo.app")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(app_dir_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[macOS] macOS App Bundle (Darling)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(app_dir_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Launch in isolated Darling prefix")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(app_dir_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[macOS App Bundle (Darling): bundle directory]")
    );

    // Scene 8: `AppDisk.dmg` preview shows `[DMG]` badge and mount hint.
    let dmg_nodes = &bus.scenes[8].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(dmg_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [DMG] /work/AppDisk.dmg")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(dmg_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[DMG] macOS Disk Image (Darling)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(dmg_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Mount & run in isolated Darling prefix")
    );

    // Scene 10: `Setup.pkg` preview shows `[PKG]` badge and install hint.
    let pkg_nodes = &bus.scenes[10].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(pkg_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [PKG] /work/Setup.pkg")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(pkg_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[PKG] macOS Installer Package (Darling)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(pkg_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Install in isolated Darling prefix")
    );
}

#[test]
fn android_compat_badges_icons_colors_tones_and_hints_classify_apk_xapk_and_aab() {
    use rustic_sdk::ui_kit::{BadgeTone, icon};

    for valid_apk in ["F-Droid.apk", "/home/alice/Downloads/APP.APK"] {
        assert_eq!(
            paths::compat_file_badge(valid_apk),
            Some(("[APK]", "Android App Package (Waydroid)"))
        );
        assert_eq!(
            paths::compat_launch_hint(valid_apk),
            Some("Install & run in isolated Waydroid profile")
        );
    }
    for valid_xapk in ["SplitGame.xapk", "/work/BUNDLE.XAPK"] {
        assert_eq!(
            paths::compat_file_badge(valid_xapk),
            Some(("[XAPK]", "Android Split Package (Waydroid)"))
        );
        assert_eq!(
            paths::compat_launch_hint(valid_xapk),
            Some("Install split APK in Waydroid profile")
        );
    }
    for valid_aab in ["Release.aab", "/home/alice/Downloads/APP.AAB"] {
        assert_eq!(
            paths::compat_file_badge(valid_aab),
            Some(("[AAB]", "Android App Bundle (Requires bundletool)"))
        );
        assert_eq!(
            paths::compat_launch_hint(valid_aab),
            Some("Convert .aab to .apk with bundletool first")
        );
    }

    for plain in [
        "",
        ".apk",
        ".xapk",
        ".aab",
        "app.apk.txt",
        "split.xapk.bak",
        "release.aab.old",
        "apk",
        "xapk",
        "aab",
    ] {
        assert_eq!(paths::compat_file_badge(plain), None, "reject {plain}");
        assert_eq!(paths::compat_launch_hint(plain), None, "reject {plain}");
    }

    assert_eq!(scene::compat_badge_tone("[APK]"), BadgeTone::Success);
    assert_eq!(scene::compat_badge_width("[APK]"), 44);
    assert_eq!(scene::compat_badge_tone("[XAPK]"), BadgeTone::Info);
    assert_eq!(scene::compat_badge_width("[XAPK]"), 48);
    assert_eq!(scene::compat_badge_tone("[AAB]"), BadgeTone::Warning);
    assert_eq!(scene::compat_badge_width("[AAB]"), 44);

    for name in ["F-Droid.apk", "SplitGame.xapk", "Release.aab"] {
        let row = DirRow {
            name: String::from(name),
            is_dir: false,
            size: 16,
        };
        assert_eq!(paths::file_badge_color(&row), BADGE_PKG_COLOR);
        assert_eq!(paths::file_icon_id(&row), icon::PACKAGE);
    }
}

#[test]
fn android_apk_xapk_and_aab_preview_without_vfs_read_render_badges_and_dispatch_open() {
    let mut bus = MockFilesBus::new();
    bus.fs.files.insert(
        String::from("/work/F-Droid.apk"),
        vec![b'P', b'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00],
    );
    bus.fs.files.insert(
        String::from("/work/Release.aab"),
        vec![b'P', b'K', 0x03, 0x04, 0x01, 0x02],
    );
    bus.fs.files.insert(
        String::from("/work/SplitGame.xapk"),
        vec![b'P', b'K', 0x03, 0x04, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
    );

    // Enter `/work`. Sorted files:
    // 0: F-Droid.apk, 1: Release.aab, 2: SplitGame.xapk, 3: welcome.txt.
    bus.push_click(NODE_ENTRY_BASE + 1);
    // Single-click `F-Droid.apk` (preview), then double-click to dispatch `sys.open_file`.
    bus.push_click(NODE_ENTRY_BASE);
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE,
        action: "double_click",
        arg: String::new(),
    });
    // Single-click `SplitGame.xapk` (preview), then click `[Open]` button.
    bus.push_click(NODE_ENTRY_BASE + 2);
    bus.push_click(NODE_OPEN_FILE);
    // Single-click `Release.aab` (preview), then right-click -> Open.
    bus.push_click(NODE_ENTRY_BASE + 1);
    bus.steps.push_back(MockStep::Event {
        node_id: NODE_ENTRY_BASE + 1,
        action: "context_menu",
        arg: String::from("40,92"),
    });
    bus.push_click(NODE_CTX_OPEN);
    bus.push_close();

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");
    assert_eq!(
        bus.opened_files,
        vec![
            String::from("/work/F-Droid.apk"),
            String::from("/work/SplitGame.xapk"),
            String::from("/work/Release.aab"),
        ]
    );
    // Previewing `.apk`/`.xapk`/`.aab` binary ZIP packages must NEVER call `vfs.read`.
    assert!(
        bus.vfs_read_paths.is_empty(),
        "expected zero vfs.read calls for Android packages, saw {:?}",
        bus.vfs_read_paths
    );

    // Scene 1: `/work` listing renders `[APK]`, `[XAPK]`, `[AAB]` badges.
    let (list_nodes, list_cmds) = &bus.scenes[1];
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "F-Droid.apk")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[APK] F-Droid.apk (8 B)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "Release.aab")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[AAB] Release.aab (6 B)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(list_nodes, "SplitGame.xapk")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[XAPK] SplitGame.xapk (10 B)")
    );
    for badge in ["[APK]", "[XAPK]", "[AAB]"] {
        assert!(
            list_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some(badge)),
            "expected badge draw command `{badge}`"
        );
    }

    // Scene 2: `F-Droid.apk` preview metadata.
    let apk_nodes = &bus.scenes[2].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(apk_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [APK] /work/F-Droid.apk")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(apk_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[APK] Android App Package (Waydroid)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(apk_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Install & run in isolated Waydroid profile")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(apk_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[Android App Package (Waydroid): 8 bytes]")
    );

    // Scene 4: `SplitGame.xapk` preview metadata.
    let xapk_nodes = &bus.scenes[4].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(xapk_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [XAPK] /work/SplitGame.xapk")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(xapk_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[XAPK] Android Split Package (Waydroid)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(xapk_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Install split APK in Waydroid profile")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(xapk_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[Android Split Package (Waydroid): 10 bytes]")
    );

    // Scene 6: `Release.aab` preview metadata.
    let aab_nodes = &bus.scenes[6].0;
    assert_eq!(
        MockFilesBus::find_node_by_name(aab_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [AAB] /work/Release.aab")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(aab_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[AAB] Android App Bundle (Requires bundletool)")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(aab_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Convert .aab to .apk with bundletool first")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(aab_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[Android App Bundle (Requires bundletool): 6 bytes]")
    );
    assert_eq!(
        MockFilesBus::find_node_by_name(aab_nodes, "preview_1")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Convert .aab to .apk with bundletool first")
    );
}
