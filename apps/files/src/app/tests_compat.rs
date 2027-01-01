// SPDX-License-Identifier: Apache-2.0
//! Host unit and UI flow tests for App-Domain compatibility badges, metadata previews,
//! and `sys.open_file` dispatch in RusticOS Files (`.ipa` / `M111`).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

use super::*;

struct CompatMockEvent {
    node_id: u64,
    action: &'static str,
    arg: String,
}

struct CompatMockBus {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
    events: VecDeque<CompatMockEvent>,
    scenes: Vec<(Vec<Value>, Vec<Value>)>,
    opened_files: Vec<String>,
    vfs_stat_paths: Vec<String>,
    vfs_read_paths: Vec<String>,
    batch_mode: bool,
    yielded_frame: bool,
    tick: u64,
}

impl CompatMockBus {
    fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from("/"));
        dirs.insert(String::from("/work"));

        let mut files = BTreeMap::new();
        files.insert(
            String::from("/work/game.ipa.txt"),
            b"Notes about an iOS archive.\n".to_vec(),
        );

        Self {
            dirs,
            files,
            events: VecDeque::new(),
            scenes: Vec::new(),
            opened_files: Vec::new(),
            vfs_stat_paths: Vec::new(),
            vfs_read_paths: Vec::new(),
            batch_mode: false,
            yielded_frame: false,
            tick: 10,
        }
    }

    fn push_click(&mut self, node_id: u64) {
        self.events.push_back(CompatMockEvent {
            node_id,
            action: "click",
            arg: String::new(),
        });
    }

    fn push_context_menu(&mut self, node_id: u64, coords: &str) {
        self.events.push_back(CompatMockEvent {
            node_id,
            action: "context_menu",
            arg: String::from(coords),
        });
    }

    fn push_close(&mut self) {
        self.events.push_back(CompatMockEvent {
            node_id: 0,
            action: "close",
            arg: String::new(),
        });
    }

    fn find_node_by_name<'a>(nodes: &'a [Value], name: &str) -> Option<&'a Value> {
        nodes
            .iter()
            .find(|n| n.get("name").and_then(Value::as_str) == Some(name))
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
                    (String::from("ino"), Value::U64(1)),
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
                    (String::from("ino"), Value::U64(2)),
                    (String::from("kind"), Value::Str(String::from("file"))),
                    (String::from("size"), Value::U64(data.len() as u64)),
                ]));
            }
        }
        Ok(out)
    }
}

impl FilesBus for CompatMockBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") | ("ui", "theme") | ("session", "status") => {
                Err(RBusError::NotFound)
            }
            ("ui", "open") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("window_id"), Value::U64(17))]),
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
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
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
                if let Some(ev) = self.events.pop_front() {
                    if !self.batch_mode {
                        self.yielded_frame = true;
                    }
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
            ("vfs", "stat") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.vfs_stat_paths.push(String::from(path));
                if let Some(bytes) = self.files.get(path) {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("path"), Value::Str(String::from(path))),
                            (String::from("kind"), Value::Str(String::from("file"))),
                            (String::from("size"), Value::U64(bytes.len() as u64)),
                        ]),
                        audit_seq: 6,
                    })
                } else if self.dirs.contains(path) {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("path"), Value::Str(String::from(path))),
                            (String::from("kind"), Value::Str(String::from("dir"))),
                            (String::from("size"), Value::U64(0)),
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
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.vfs_read_paths.push(String::from(path));
                if let Some(bytes) = self.files.get(path).cloned() {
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
                        ]),
                        audit_seq: 7,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 7,
                    })
                }
            }
            ("snap", "list") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("snapshots"), Value::List(Vec::new()))]),
                audit_seq: 8,
            }),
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
                    audit_seq: 9,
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
fn ios_compat_badges_icons_colors_tones_width_and_hints_classify_ipa() {
    use rustic_sdk::ui_kit::{BadgeTone, icon};

    let expected_hint = "Run unencrypted armv7 (touchHLE) or x86-64 sim (Darling)";
    for valid_ipa in [
        "SuperMonkeyBall.ipa",
        "/home/alice/Downloads/GAME.IPA",
        "/work/Retro_v1.2.Ipa",
    ] {
        assert_eq!(
            paths::compat_file_badge(valid_ipa),
            Some(("[IPA]", "iOS App Archive (Experimental)")),
            "badge for {valid_ipa}"
        );
        assert_eq!(
            paths::compat_launch_hint(valid_ipa),
            Some(expected_hint),
            "hint for {valid_ipa}"
        );
    }

    assert!(paths::uses_metadata_compat_preview("[IPA]"));
    assert_eq!(
        paths::compat_preview_action_line("[IPA]", expected_hint),
        "Click [Open] to Run unencrypted armv7 (touchHLE) or x86-64 sim (Darling)"
    );

    for plain in [
        "",
        ".ipa",
        ".IPA",
        "game.ipa.txt",
        "app.ipa.bak",
        "ipa",
        "Game.ipa/",
    ] {
        assert_eq!(paths::compat_file_badge(plain), None, "reject {plain}");
        assert_eq!(paths::compat_launch_hint(plain), None, "reject {plain}");
    }

    assert_eq!(scene::compat_badge_tone("[IPA]"), BadgeTone::Accent);
    assert_eq!(scene::compat_badge_width("[IPA]"), 44);

    let row = DirRow {
        name: String::from("SuperMonkeyBall.ipa"),
        is_dir: false,
        size: 16,
    };
    assert_eq!(paths::file_badge_color(&row), BADGE_PKG_COLOR);
    assert_eq!(paths::file_icon_id(&row), icon::PACKAGE);
}

#[test]
fn ios_ipa_preview_without_vfs_read_renders_badges_and_dispatches_sys_open_file() {
    let mut bus = CompatMockBus::new();
    bus.files.insert(
        String::from("/work/CrashKart.ipa"),
        vec![b'P', b'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0xFF, 0x80, 0x01],
    );
    bus.files.insert(
        String::from("/work/RetroSim.IPA"),
        vec![b'P', b'K', 0x03, 0x04, 0x00, 0xFE, 0xED, 0xFA],
    );

    // Root has only `work` (index 0). Enter `/work`.
    // Sorted `/work` files:
    // 0: CrashKart.ipa (10 B), 1: RetroSim.IPA (8 B), 2: game.ipa.txt.
    bus.push_click(NODE_ENTRY_BASE);
    // Single-click `CrashKart.ipa` (preview via stat), then double-click -> `sys.open_file`.
    bus.push_click(NODE_ENTRY_BASE);
    bus.events.push_back(CompatMockEvent {
        node_id: NODE_ENTRY_BASE,
        action: "double_click",
        arg: String::new(),
    });
    // Single-click `RetroSim.IPA` (preview via stat), then click `[Open]` -> `sys.open_file`.
    bus.push_click(NODE_ENTRY_BASE + 1);
    bus.push_click(NODE_OPEN_FILE);
    // Right-click `CrashKart.ipa` -> context menu `Open` -> `sys.open_file`.
    bus.push_context_menu(NODE_ENTRY_BASE, "44,72");
    bus.push_click(NODE_CTX_OPEN);
    bus.push_close();

    let report = execute(&FilesConfig::default(), &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");
    assert_eq!(
        bus.opened_files,
        vec![
            String::from("/work/CrashKart.ipa"),
            String::from("/work/RetroSim.IPA"),
            String::from("/work/CrashKart.ipa"),
        ]
    );
    // Previewing binary ZIP `.ipa` archives must NEVER issue `vfs.read`.
    assert!(
        bus.vfs_read_paths.is_empty(),
        "expected zero vfs.read calls for .ipa archives, saw {:?}",
        bus.vfs_read_paths
    );
    assert_eq!(
        bus.vfs_stat_paths,
        vec![
            String::from("/work/CrashKart.ipa"),
            String::from("/work/RetroSim.IPA"),
        ]
    );

    // Scene 1: `/work` listing renders `[IPA]` badges on `.ipa`/`.IPA` and none on `game.ipa.txt`.
    let (list_nodes, list_cmds) = &bus.scenes[1];
    assert_eq!(
        CompatMockBus::find_node_by_name(list_nodes, "CrashKart.ipa")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[IPA] CrashKart.ipa (10 B)")
    );
    assert_eq!(
        CompatMockBus::find_node_by_name(list_nodes, "RetroSim.IPA")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[IPA] RetroSim.IPA (8 B)")
    );
    assert_eq!(
        CompatMockBus::find_node_by_name(list_nodes, "game.ipa.txt")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("game.ipa.txt (28 B)")
    );
    assert!(
        list_cmds
            .iter()
            .any(|c| c.get("text").and_then(Value::as_str) == Some("[IPA]")),
        "expected [IPA] badge pill draw command"
    );

    // Scene 2: `CrashKart.ipa` metadata preview nodes.
    let ipa_nodes = &bus.scenes[2].0;
    assert_eq!(
        CompatMockBus::find_node_by_name(ipa_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [IPA] /work/CrashKart.ipa")
    );
    assert_eq!(
        CompatMockBus::find_node_by_name(ipa_nodes, "compat_badge")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[IPA] iOS App Archive (Experimental)")
    );
    assert_eq!(
        CompatMockBus::find_node_by_name(ipa_nodes, "compat_hint")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Run unencrypted armv7 (touchHLE) or x86-64 sim (Darling)")
    );
    assert_eq!(
        CompatMockBus::find_node_by_name(ipa_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[iOS App Archive (Experimental): 10 bytes]")
    );
    assert_eq!(
        CompatMockBus::find_node_by_name(ipa_nodes, "preview_1")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Click [Open] to Run unencrypted armv7 (touchHLE) or x86-64 sim (Darling)")
    );

    // Scene 4: `RetroSim.IPA` metadata preview nodes.
    let upper_nodes = &bus.scenes[4].0;
    assert_eq!(
        CompatMockBus::find_node_by_name(upper_nodes, "preview_title")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("Preview: [IPA] /work/RetroSim.IPA")
    );
    assert_eq!(
        CompatMockBus::find_node_by_name(upper_nodes, "preview_0")
            .and_then(|n| n.get("text").and_then(Value::as_str)),
        Some("[iOS App Archive (Experimental): 8 bytes]")
    );
}

#[test]
fn responsive_split_pane_collapses_preview_below_680_and_expands_on_resize() {
    let mut bus = CompatMockBus::new();
    bus.files.insert(
        String::from("/work/long_report_filename_2026.txt"),
        b"Quarterly engineering summary\nLine two\n".to_vec(),
    );

    // 1. Compact autostart window (600x332 -> client_w = 598 < 680): collapses preview pane.
    let compact_cfg = FilesConfig::parse("win_x=28 win_y=386 win_w=600 win_h=332").unwrap();
    // Click `/work` (index 0), select file (index 1), open context menu, then resize wide & narrow.
    bus.push_click(NODE_ENTRY_BASE);
    bus.push_click(NODE_ENTRY_BASE + 1);
    bus.push_context_menu(NODE_ENTRY_BASE + 1, "200,120");
    bus.events.push_back(CompatMockEvent {
        node_id: 0,
        action: "resize",
        arg: String::from("760x520"),
    });
    bus.events.push_back(CompatMockEvent {
        node_id: 0,
        action: "resize",
        arg: String::from("679x420"),
    });
    bus.push_close();

    execute(&compact_cfg, &mut bus).unwrap();

    // Initial compact scene (no file selected): zero preview draw commands, file list spans full width.
    let (compact_nodes, compact_cmds) = &bus.scenes[0];
    let cw0 = compact_nodes[0].get("w").and_then(Value::as_u64).unwrap();
    let ch0 = compact_nodes[0].get("h").and_then(Value::as_u64).unwrap();
    assert!(cw0 < u64::from(PREVIEW_MIN_CLIENT_W));
    assert!(
        !compact_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("Pre") || t.starts_with("Clic"))
        }),
        "compact Files window (<680) must never render clipped preview text"
    );
    // Entry row uses full main area width (well over half the window).
    let work_row = CompatMockBus::find_node_by_name(compact_nodes, "work").expect("work row");
    let row_w = work_row.get("w").and_then(Value::as_u64).unwrap();
    assert!(
        row_w >= cw0.saturating_sub(210),
        "compact file list row ({row_w}) should span full main area for client_w={cw0}"
    );
    for node in compact_nodes.iter().skip(1) {
        let nx = node.get("x").and_then(Value::as_u64).unwrap();
        let ny = node.get("y").and_then(Value::as_u64).unwrap();
        let nw = node.get("w").and_then(Value::as_u64).unwrap();
        let nh = node.get("h").and_then(Value::as_u64).unwrap();
        assert!(
            nx + nw <= cw0 && ny + nh <= ch0,
            "compact node overflows ({cw0}x{ch0}): {node:?}"
        );
    }

    // Compact scene with selected file exposes inline `[Open]` button inside file list header.
    let (sel_compact_nodes, sel_compact_cmds) = &bus.scenes[2];
    let inline_open = CompatMockBus::find_node_by_name(sel_compact_nodes, "open_file")
        .expect("inline Open button in compact mode");
    let ox = inline_open.get("x").and_then(Value::as_u64).unwrap();
    let ow = inline_open.get("w").and_then(Value::as_u64).unwrap();
    assert!(ox + ow <= cw0);
    assert!(
        !sel_compact_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("Preview:"))
        }),
        "compact mode must not draw right-side preview card"
    );

    // Wide resized scene (760x520 >= 680): context menu cleared on resize, split preview visible!
    let (wide_nodes, wide_cmds) = &bus.scenes[4];
    assert_eq!(wide_nodes[0].get("w").and_then(Value::as_u64), Some(760));
    assert_eq!(wide_nodes[0].get("h").and_then(Value::as_u64), Some(520));
    assert!(
        CompatMockBus::find_node_by_name(wide_nodes, "ctx_open").is_none(),
        "resize must dismiss stale context menu hitboxes"
    );
    assert!(
        wide_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("Preview:"))
        }),
        "wide Files window (>=680) must render split Preview pane"
    );
    assert!(wide_cmds.len() < 160);

    // Resized back below 680 (679x420): collapses preview cleanly again.
    let (narrow_again_nodes, narrow_again_cmds) = &bus.scenes[5];
    assert_eq!(
        narrow_again_nodes[0].get("w").and_then(Value::as_u64),
        Some(679)
    );
    assert!(
        !narrow_again_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("Preview:"))
        }),
        "resizing back to 679px must collapse Preview pane cleanly"
    );
}

#[test]
fn files_double_click_opens_directly_window_blur_dismisses_menu_and_batch_drain_coalesces() {
    let mut bus = CompatMockBus::new();
    bus.files.insert(
        String::from("/work/notes.txt"),
        b"Hello RusticOS\n".to_vec(),
    );
    // Step 1 (frame-stepped): double-click "work" dir (NODE_ENTRY_BASE) -> enters /work,
    // double-click first file ("game.ipa.txt") -> opens directly via sys.open_file,
    // right-click -> context menu opens -> window_blur dismisses context menu.
    bus.events.push_back(CompatMockEvent {
        node_id: NODE_ENTRY_BASE,
        action: "double_click",
        arg: String::new(),
    });
    bus.events.push_back(CompatMockEvent {
        node_id: NODE_ENTRY_BASE,
        action: "double_click",
        arg: String::new(),
    });
    bus.push_context_menu(NODE_ENTRY_BASE, "40,90");
    bus.events.push_back(CompatMockEvent {
        node_id: 0,
        action: "window_blur",
        arg: String::new(),
    });
    bus.push_close();

    let cfg = FilesConfig::parse("path=/").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.cwd, "/work");
    assert_eq!(bus.opened_files, vec![String::from("/work/game.ipa.txt")]);
    // After window_blur, context menu must be dismissed and zero rows declare focused: true.
    let (final_nodes, _) = bus.scenes.last().unwrap();
    assert!(CompatMockBus::find_node_by_name(final_nodes, "ctx_open").is_none());
    assert!(
        final_nodes
            .iter()
            .all(|n| n.get("focused").and_then(Value::as_bool) != Some(true)),
        "Files rows must not declare focused: true"
    );

    // Step 2: batch_mode = true drains multiple queued events before calling set_scene ONCE.
    let mut batch_bus = CompatMockBus::new();
    batch_bus.batch_mode = true;
    batch_bus.events.push_back(CompatMockEvent {
        node_id: 0,
        action: "resize",
        arg: String::from("700x480"),
    });
    batch_bus.events.push_back(CompatMockEvent {
        node_id: 0,
        action: "resize",
        arg: String::from("760x520"),
    });
    batch_bus.events.push_back(CompatMockEvent {
        node_id: NODE_ENTRY_BASE,
        action: "double_click",
        arg: String::new(),
    });
    batch_bus.push_close();
    let cfg_batch = FilesConfig::parse("path=/ max_events=3").unwrap();
    let rep_batch = execute(&cfg_batch, &mut batch_bus).unwrap();
    assert_eq!(rep_batch.events_handled, 3);
    assert_eq!(rep_batch.cwd, "/work");
    // Initial scene + 1 coalesced scene for all 3 batched events!
    assert_eq!(batch_bus.scenes.len(), 2);
}
