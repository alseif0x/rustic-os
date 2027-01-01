// SPDX-License-Identifier: Apache-2.0
//! Canonical Desktop v6 preview fixtures for secondary GUI apps (`17` through `21`):
//! App Store, System Monitor (`scene_bin`), Editor IDE (`scene_bin`), Copilot Assistant
//! (`scene_bin`), and Approvals / Agents (`scene_bin`).

use std::collections::VecDeque;
use std::path::Path;

use rustic_approvals::app::{GuardBus, GuardConfig, execute as execute_approvals};
use rustic_assistant::app::{
    AssistantBus, AssistantConfig, NODE_PROMPT_INPUT, execute as execute_assistant,
};
use rustic_editor_gui::app::{CanvasMetrics, EditorState, EditorTab};
use rustic_editor_gui::buffer::{Pos, TextBuffer};
use rustic_editor_gui::scene::build_scene_binary_request as build_editor_binary_request;
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{ShellThemeSnapshot, TextFieldState};
use rustic_store::app::{
    DEFAULT_LAN_REPO_URL, DEFAULT_PUBLIC_REPO_URL, OtaJobProgress, PkgKind, SlotInfo, StoreItem,
    StoreState, StoreTab,
};
use rustic_store::scene::build_scene as build_store_scene;
use rustic_sysmon::app::{ProcEntry, TelemetrySnapshot, build_scene as build_sysmon_scene};
use rustic_ui::Rect;

use crate::harness::{
    QaStats, ThemeSpec, new_service, open_and_set_decoded_scene, open_and_set_scene, save_shot,
};
use crate::scene_conv::{DecodedScene, convert_via_scene_bin, decode_set_scene_request};

fn sample_store(snap: ShellThemeSnapshot) -> StoreState {
    let repo_url = String::from(DEFAULT_PUBLIC_REPO_URL);
    let upgrade_path = String::from("/packages/rusticos-6.0.1.rpkg");
    let mut repo_url_field = TextFieldState::with_text(&repo_url, DEFAULT_PUBLIC_REPO_URL);
    repo_url_field.focused = false;
    let upgrade_path_field = TextFieldState::with_text(&upgrade_path, "/packages/sys-update.rpkg");
    StoreState {
        theme: snap,
        tab: StoreTab::Apps,
        repo_url: repo_url.clone(),
        repo_url_field,
        repo_ip: String::new(),
        ota_channel: String::from("public"),
        public_repo_url: repo_url,
        lan_repo_url: String::from(DEFAULT_LAN_REPO_URL),
        lan_repo_ip: String::new(),
        auto_check: true,
        auto_confirm: true,
        upgrade_path,
        upgrade_path_field,
        focused_input: 0,
        window_focused: true,
        list_scroll: 0,
        items: vec![
            StoreItem {
                name: String::from("firefox-appdomain"),
                version: String::from("136.0.2"),
                kind: PkgKind::Installed,
                source: String::from("pkg-firefox-136"),
                size_bytes: 94_208_000,
                launch_exec: Some(String::from("/apps/firefox.elf")),
            },
            StoreItem {
                name: String::from("rustic-editor-ide"),
                version: String::from("6.0.0"),
                kind: PkgKind::Installed,
                source: String::from("pkg-editor-6.0"),
                size_bytes: 3_420_160,
                launch_exec: Some(String::from("/bin/editor-gui.elf")),
            },
            StoreItem {
                name: String::from("rustic-copilot"),
                version: String::from("6.0.0"),
                kind: PkgKind::Installed,
                source: String::from("pkg-copilot-6.0"),
                size_bytes: 4_812_800,
                launch_exec: Some(String::from("/bin/assistant.elf")),
            },
            StoreItem {
                name: String::from("rust-toolchain-x86_64"),
                version: String::from("1.92.0"),
                kind: PkgKind::RepoAvailable,
                source: String::from("https://updates.rusticos.org/pkgs/rust-1.92.rpkg"),
                size_bytes: 148_900_000,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("ripgrep-posix"),
                version: String::from("14.1.1"),
                kind: PkgKind::RepoAvailable,
                source: String::from("https://updates.rusticos.org/pkgs/ripgrep-14.rpkg"),
                size_bytes: 2_610_400,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("driver-domain-linux"),
                version: String::from("6.12.14"),
                kind: PkgKind::Installed,
                source: String::from("pkg-dd-linux-6.12"),
                size_bytes: 41_943_040,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("helix-terminal-editor"),
                version: String::from("25.01"),
                kind: PkgKind::RepoAvailable,
                source: String::from("https://updates.rusticos.org/pkgs/helix-25.rpkg"),
                size_bytes: 11_480_000,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("wasmtime-sandbox"),
                version: String::from("29.0.1"),
                kind: PkgKind::Installed,
                source: String::from("pkg-wasmtime-29"),
                size_bytes: 18_720_000,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("git-rusticfs"),
                version: String::from("2.48.1"),
                kind: PkgKind::RepoAvailable,
                source: String::from("https://updates.rusticos.org/pkgs/git-2.48.rpkg"),
                size_bytes: 9_840_000,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("ffmpeg-media"),
                version: String::from("7.1.0"),
                kind: PkgKind::RepoAvailable,
                source: String::from("https://updates.rusticos.org/pkgs/ffmpeg-7.1.rpkg"),
                size_bytes: 26_400_000,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("sqlite3-cli"),
                version: String::from("3.49.0"),
                kind: PkgKind::LocalArchive,
                source: String::from("/packages/sqlite3-3.49.rpkg"),
                size_bytes: 1_940_000,
                launch_exec: None,
            },
            StoreItem {
                name: String::from("wireguard-tunnel"),
                version: String::from("1.0.2026"),
                kind: PkgKind::RepoAvailable,
                source: String::from("https://updates.rusticos.org/pkgs/wireguard.rpkg"),
                size_bytes: 1_240_000,
                launch_exec: None,
            },
        ],
        slots: SlotInfo {
            active_slot: String::from("B"),
            active_version: String::from("6.0.0+v6"),
            pending_slot: String::from("-"),
            rollback_snapshot: String::from("pre-v6-5.3.0"),
            health_confirmed: true,
            upgrade_seq: 14,
            esp_mounted: true,
            boot_active_slot: String::from("B"),
            boot_healthy_slot: String::from("B"),
            boot_pending_slot: String::from("-"),
            reboot_required: false,
            os_version: String::from("6.0.0+v6"),
            available_version: String::from("6.0.0+v6"),
            update_available: false,
        },
        ota_job: OtaJobProgress::default(),
        status_line: String::from("Verified Ed25519 index · 12 packages · Slot B healthy"),
        status_is_error: false,
    }
}

fn sample_sysmon(snap: ShellThemeSnapshot) -> TelemetrySnapshot {
    let mut ts = TelemetrySnapshot {
        theme: String::from(if snap.dark { "dark" } else { "light" }),
        shell_theme: snap,
        is_admin: true,
        uptime_ticks: 482_910,
        free_frames: 2_690_000,
        total_frames: 4_194_304,
        heap_pages: 14_820,
        ipc_channels: 68,
        cpu_usage_pct: 19,
        cpu_cores: 8,
        cpu_core_pcts: vec![24, 18, 22, 15, 29, 14, 16, 12],
        aslr_source: String::from("RDRAND+TSC"),
        smp_migrations: 1_428,
        fb_summary: String::from("2560x1600@60Hz uefi-gop-2x (2x HiDPI)"),
        net_summary: String::from("Wi-Fi HEMMET_AJ 192.168.1.36 (-51 dBm)"),
        audio_summary: String::from("VirtIO-Snd / Intel HDA 48kHz Vol 80%"),
        vault_summary: String::from("ChaCha20-Poly1305 Unlocked (joe)"),
        drivers_summary: String::from("Drivers: 6 Ring-3 isolated domains active"),
        driver_recoveries: 0,
        last_recovery: String::from("none"),
        procs: vec![
            (1, "init", "system", false, 0),
            (2, "supervisor", "system", false, 1),
            (3, "rbus-broker", "system", false, 2),
            (4, "compositor", "display", false, 6),
            (5, "storage-srv", "driver", false, 1),
            (6, "net-srv", "driver", false, 2),
            (7, "audio-srv", "driver", false, 1),
            (8, "input-srv", "driver", false, 1),
            (9, "dd-wifi-ax211", "driver", false, 1),
            (10, "shell", "user", true, 0),
            (11, "settings", "app", true, 1),
            (12, "files", "app", true, 1),
            (13, "desktop-term", "app", true, 1),
            (14, "browser-tab", "app", true, 4),
            (15, "editor-gui", "app", true, 2),
            (16, "assistant", "app", true, 1),
            (17, "approvals", "app", true, 1),
            (18, "store", "app", true, 0),
            (19, "sysmon", "app", true, 1),
        ]
        .into_iter()
        .enumerate()
        .map(|(idx, (pid, name, role, killable, cpu_pct))| ProcEntry {
            pid,
            name: String::from(name),
            role: String::from(role),
            killable,
            cpu_pct,
            stack_top: 0x0000_7FFF_F000_0000 - (idx as u64) * 0x10_0000,
            heap_base: 0x0000_0000_2000_0000 + (idx as u64) * 0x20_0000,
        })
        .collect(),
        selected_pid: 14,
        proc_scroll: 0,
        status_line: String::from("Refresh #2 · 19 Ring-3 processes · 0 driver recoveries"),
        refreshes: 2,
    };
    ts.set_shell_theme(ts.shell_theme.clone());
    ts
}

fn sample_editor_scene(snap: ShellThemeSnapshot, w: u64, h: u64) -> DecodedScene {
    let source = r#"// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 ThemePack & HiDPI compositor pipeline.

use rustic_ui::compositor::{ShellConfig, ThemePack};
use rustic_ui::{Color, Rect, Surface};

pub const DISPLAY_WIDTH: u32 = 2560;
pub const DISPLAY_HEIGHT: u32 = 1600;
pub const DISPLAY_SCALE: u8 = 2;

/// Synchronizes the active ThemePack across shell chrome and client scenes.
pub struct FramePipeline {
    pub config: ShellConfig,
    pub scale_pct: u32,
    pub brightness_pct: u8,
}

impl FramePipeline {
    pub fn new(pack: ThemePack) -> Self {
        let mut config = ShellConfig::default();
        config.theme_pack = pack;
        Self {
            config,
            scale_pct: 200,
            brightness_pct: 82,
        }
    }

    pub fn composite_window(&self, surface: &mut Surface, bounds: Rect) -> usize {
        if bounds.is_empty() || self.brightness_pct < 15 {
            return 0;
        }
        // Apply calm tonal ThemePack palette with analytic 256-level AA.
        let accent = self.config.accent.primary(self.config.theme_pack.is_dark());
        let border = Color::from_argb_u32(accent.to_argb_u32());
        let _ = (surface, border);
        (bounds.w as usize).saturating_mul(bounds.h as usize)
    }

    pub fn active_theme_pack(&self) -> ThemePack {
        self.config.theme_pack
    }
}
"#;
    let mut state = EditorState::new(String::from("/work/crates/ui/src/compositor.rs"));
    state.set_shell_theme(snap);
    state.tabs[0].buf = TextBuffer::from_text(source);
    state.tabs[0].buf.cursor = Pos::new(18, 28);
    state.tabs[0].buf.dirty = true;

    let mut tab2 = EditorTab::new(String::from("/work/apps/compositor/src/scene_v6.rs"));
    tab2.buf =
        TextBuffer::from_text("// Desktop v6 binary scene_bin decoder\npub fn decode() {}\n");
    let mut tab3 = EditorTab::new(String::from("/work/Cargo.toml"));
    tab3.buf = TextBuffer::from_text("[workspace]\nresolver = \"2\"\n");
    state.tabs.push(tab2);
    state.tabs.push(tab3);

    state.find_open = true;
    state.find_focused = true;
    state.window_focused = true;
    state.set_find_query("ThemePack");
    state.find_field.focused = true;
    let metrics = CanvasMetrics::compute(w, h, true);
    state.recompute_find_matches(false, metrics);
    state.status_line = format!(
        "Rust · Ln 19, Col 29 · {} matches for \"ThemePack\" · scene_bin active",
        state.find_matches.len()
    );

    let req = build_editor_binary_request(19, &mut state, w, h);
    decode_set_scene_request("RusticOS Editor IDE", &req, true)
}

struct PreviewAssistantBus {
    spec: ThemeSpec,
    clock: u64,
    events: VecDeque<Option<(u64, &'static str, &'static str)>>,
    streams: VecDeque<VecDeque<&'static str>>,
    active_stream: Option<VecDeque<&'static str>>,
    turns_completed: usize,
    final_scene: Option<CallRequest>,
}

impl PreviewAssistantBus {
    fn new(spec: ThemeSpec) -> Self {
        let mut turn1 = VecDeque::new();
        turn1.push_back(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Checking /work/snapshots.txt via scoped RBus fs_read...\"}}]}\n\n",
        );
        turn1.push_back(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_read_1\",\"function\":{\"name\":\"fs_read\",\"arguments\":\"{\\\"path\\\":\\\"/work/snapshots.txt\\\"}\"}}]}}]}\n\n",
        );
        turn1.push_back("data: [DONE]\n\n");

        let mut turn2 = VecDeque::new();
        turn2.push_back(
            "data: {\"choices\":[{\"delta\":{\"content\":\"RusticFS copy-on-write snapshots protect Desktop v6 updates across four layers:\\n1. Atomic B-tree root swaps ensure zero partial writes during A/B slot upgrades.\\n2. Pre-action snapshots (pre-v6-5.3.0 and ai-pre-1) remain read-only rollback anchors.\\n3. Agent Guard isolates every workspace edit in a scoped CoW branch until human merge.\\n4. Instant rollback from Settings -> Updates restores the verified root in under 50 ms.\\n5. All 4 snapshots in /work/snapshots.txt passed SHA-256 chain integrity verification.\"}}]}\n\n",
        );
        turn2.push_back("data: [DONE]\n\n");

        let mut streams = VecDeque::new();
        streams.push_back(turn1);
        streams.push_back(turn2);

        let mut events = VecDeque::new();
        events.push_back(Some((
            NODE_PROMPT_INPUT,
            "submit",
            "Explain how RusticFS CoW snapshots protect updates and inspect /work/snapshots.txt",
        )));

        Self {
            spec,
            clock: 1_000,
            events,
            streams,
            active_stream: None,
            turns_completed: 0,
            final_scene: None,
        }
    }
}

impl AssistantBus for PreviewAssistantBus {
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
            ("ui", "open") => ok(Value::Map(vec![(
                String::from("window_id"),
                Value::U64(20),
            )])),
            ("ui", "shell_config") => ok(self.spec.shell_config_value()),
            ("ui", "set_scene") => {
                self.final_scene = Some(req.clone());
                ok(Value::Null)
            }
            ("ui", "close") => ok(Value::Null),
            ("ui", "poll_event") => {
                if let Some(Some((nid, act, arg))) = self.events.pop_front() {
                    return ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(nid)),
                        (String::from("action"), Value::Str(String::from(act))),
                        (String::from("arg"), Value::Str(String::from(arg))),
                    ]));
                }
                if self.turns_completed >= 2 && self.active_stream.is_none() {
                    return ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(0)),
                        (String::from("action"), Value::Str(String::from("close"))),
                        (String::from("arg"), Value::Str(String::new())),
                    ]));
                }
                ok(Value::Map(vec![(
                    String::from("has_event"),
                    Value::Bool(false),
                )]))
            }
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if path == "/work/snapshots.txt" {
                    ok(Value::Map(vec![
                        (
                            String::from("content"),
                            Value::Str(String::from(
                                "boot-clean (gen=120)\npre-v6-5.3.0 (gen=142)\nai-pre-1 (gen=148)\nrelease-v6 (gen=155)\n",
                            )),
                        ),
                        (String::from("bytes"), Value::U64(82)),
                    ]))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("net", "https_stream_start") => {
                let Some(chunks) = self.streams.pop_front() else {
                    return Err(RBusError::Unsupported);
                };
                self.active_stream = Some(chunks);
                ok(Value::Map(vec![
                    (String::from("status"), Value::U64(200)),
                    (String::from("headers_ready"), Value::Bool(true)),
                    (String::from("stream_id"), Value::U64(1)),
                    (String::from("proto"), Value::Str(String::from("h2"))),
                ]))
            }
            ("net", "https_stream_poll") => {
                let Some(ref mut chunks) = self.active_stream else {
                    return Err(RBusError::NotFound);
                };
                let chunk = chunks.pop_front().unwrap_or("");
                let done = chunks.is_empty();
                if done {
                    self.active_stream = None;
                    self.turns_completed += 1;
                }
                ok(Value::Map(vec![
                    (String::from("status"), Value::U64(200)),
                    (String::from("headers_ready"), Value::Bool(true)),
                    (String::from("proto"), Value::Str(String::from("h2"))),
                    (String::from("chunk"), Value::Str(String::from(chunk))),
                    (String::from("done"), Value::Bool(done)),
                ]))
            }
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        self.clock
    }

    fn sleep_briefly(&mut self) {
        self.clock += 5;
    }
}

fn capture_assistant_scene(spec: ThemeSpec, w: u64, h: u64) -> DecodedScene {
    let mut bus = PreviewAssistantBus::new(spec);
    let cfg = AssistantConfig::parse(&format!(
        "url=https://api.openai.com/v1/chat/completions win_w={w} win_h={h}"
    ))
    .expect("valid assistant config");
    execute_assistant(&cfg, &mut bus).expect("rustic_assistant::app::execute failed");
    assert_eq!(
        bus.turns_completed, 2,
        "Copilot preview must execute both tool turn and final multi-line answer"
    );
    let req = bus
        .final_scene
        .expect("Copilot must emit final binary ui.set_scene");
    decode_set_scene_request("RusticOS Copilot", &req, true)
}

struct PreviewApprovalsBus {
    spec: ThemeSpec,
    closed: bool,
    last_scene: Option<CallRequest>,
}

impl PreviewApprovalsBus {
    fn new(spec: ThemeSpec) -> Self {
        Self {
            spec,
            closed: false,
            last_scene: None,
        }
    }
}

impl GuardBus for PreviewApprovalsBus {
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
            ("ui", "shell_config") => ok(self.spec.shell_config_value()),
            ("ui", "open") => ok(Value::Map(vec![(
                String::from("window_id"),
                Value::U64(21),
            )])),
            ("ui", "set_scene") => {
                self.last_scene = Some(req.clone());
                ok(Value::Null)
            }
            ("ui", "close") => ok(Value::Null),
            ("ui", "poll_event") => {
                if !self.closed {
                    self.closed = true;
                    ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(0)),
                        (String::from("action"), Value::Str(String::from("close"))),
                        (String::from("arg"), Value::Str(String::new())),
                        (String::from("origin"), Value::Str(String::from("hardware"))),
                        (String::from("synthetic_admin"), Value::Bool(false)),
                    ]))
                } else {
                    ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )]))
                }
            }
            ("agent", "session_list") => {
                let sessions: Vec<Value> = [
                    (1, "claude-code", "external_mcp", "active", 42, Some(1), 4),
                    (
                        2,
                        "copilot-v6",
                        "internal_assistant",
                        "active",
                        18,
                        Some(2),
                        3,
                    ),
                    (3, "codex-worker", "external_mcp", "active", 51, Some(3), 2),
                    (4, "qa-verifier", "external_mcp", "paused", 64, Some(4), 1),
                    (
                        5,
                        "docs-sync",
                        "internal_assistant",
                        "active",
                        72,
                        Some(5),
                        2,
                    ),
                    (6, "release-bot", "external_mcp", "expired", 88, None, 0),
                ]
                .into_iter()
                .map(|(sid, name, kind, st, pid, mid, grants)| {
                    Value::Map(vec![
                        (String::from("session_id"), Value::U64(sid)),
                        (String::from("name"), Value::Str(String::from(name))),
                        (String::from("kind"), Value::Str(String::from(kind))),
                        (String::from("state"), Value::Str(String::from(st))),
                        (String::from("subject_pid"), Value::U64(pid)),
                        (String::from("created_tick"), Value::U64(100)),
                        (String::from("expires_tick"), Value::U64(3_600_100)),
                        (
                            String::from("active_mission_id"),
                            mid.map_or(Value::Null, Value::U64),
                        ),
                        (String::from("active_grants"), Value::U64(grants)),
                        (String::from("stop"), Value::Null),
                    ])
                })
                .collect();
                ok(Value::Map(vec![
                    (String::from("count"), Value::U64(sessions.len() as u64)),
                    (String::from("sessions"), Value::List(sessions)),
                ]))
            }
            ("mission", "list") => {
                let missions: Vec<Value> = [
                    (
                        1,
                        "Desktop v6 HiDPI polish",
                        "/work/crates/ui",
                        "submitted",
                        42,
                        1,
                        8,
                    ),
                    (
                        2,
                        "Fix scene_bin wire codec",
                        "/work/apps/compositor",
                        "submitted",
                        18,
                        2,
                        5,
                    ),
                    (
                        3,
                        "Expand preview harness",
                        "/work/tools/v6-preview",
                        "open",
                        51,
                        3,
                        4,
                    ),
                    (
                        4,
                        "Audit RBus grants",
                        "/work/apps/supervisor",
                        "merged",
                        64,
                        4,
                        6,
                    ),
                    (
                        5,
                        "Alabaster contrast tune",
                        "/work/crates/sdk",
                        "merged",
                        72,
                        5,
                        3,
                    ),
                    (
                        6,
                        "Wifi SSID telemetry sync",
                        "/work/apps/settings",
                        "open",
                        42,
                        1,
                        2,
                    ),
                ]
                .into_iter()
                .map(|(mid, name, scope, st, pid, sid, changes)| {
                    Value::Map(vec![
                        (String::from("mission_id"), Value::U64(mid)),
                        (String::from("name"), Value::Str(String::from(name))),
                        (String::from("scope"), Value::Str(String::from(scope))),
                        (
                            String::from("display_branch"),
                            Value::Str(format!("mission/{mid}")),
                        ),
                        (String::from("subject_pid"), Value::U64(pid)),
                        (String::from("session_id"), Value::U64(sid)),
                        (String::from("state"), Value::Str(String::from(st))),
                        (
                            String::from("review_digest"),
                            Value::Str(format!("a1b2c3d4e5f60000111122223333000{mid}")),
                        ),
                        (String::from("comment"), Value::Str(String::new())),
                        (String::from("steps_used"), Value::U64(4)),
                        (String::from("max_steps"), Value::U64(16)),
                        (String::from("changes"), Value::U64(changes)),
                        (String::from("conflicts"), Value::U64(0)),
                        (
                            String::from("egress_policy"),
                            Value::Str(String::from("deny")),
                        ),
                        (String::from("active_grants"), Value::U64(2)),
                        (
                            String::from("reconcile_status"),
                            Value::Str(String::from("ok")),
                        ),
                        (String::from("undo_available"), Value::Bool(st == "merged")),
                    ])
                })
                .collect();
                ok(Value::Map(vec![
                    (String::from("missions"), Value::List(missions)),
                    (String::from("orphans"), Value::List(Vec::new())),
                ]))
            }
            ("mission", "diff") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(1);
                let (mname, fpath) = if mid == 2 {
                    (
                        "Fix scene_bin wire codec",
                        "/work/apps/compositor/src/service/scene_v6.rs",
                    )
                } else {
                    (
                        "Desktop v6 HiDPI polish",
                        "/work/crates/ui/src/compositor/mission_control.rs",
                    )
                };
                let mut rows = Vec::new();
                for i in 1..=26u64 {
                    let (kind, left, right) = match i {
                        4 => (
                            "chg",
                            "let s = u32::from(self.scale_pct);",
                            "let s = self.chrome_scale_pct();",
                        ),
                        5 => (
                            "chg",
                            "let bounds = expand_bounds(rect, elev);",
                            "let bounds = expand_bounds_scaled(rect, elev, self.display_scale);",
                        ),
                        11 => ("add", "", "draw_window_thumbnail_box4x4(dst, src, clip);"),
                        12 => (
                            "add",
                            "",
                            "draw_thumbnail_title_badge(surface, card, title, pal);",
                        ),
                        19 => ("del", "// legacy 1x unscaled pixel offset", ""),
                        _ => (
                            "same",
                            "    self.render_workspace_strip(clip, s);",
                            "    self.render_workspace_strip(clip, s);",
                        ),
                    };
                    rows.push(Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from(kind))),
                        (
                            String::from("left_no"),
                            Value::U64(if kind == "add" { 0 } else { i }),
                        ),
                        (String::from("left"), Value::Str(String::from(left))),
                        (
                            String::from("right_no"),
                            Value::U64(if kind == "del" { 0 } else { i }),
                        ),
                        (String::from("right"), Value::Str(String::from(right))),
                    ]));
                }
                ok(Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mid)),
                    (
                        String::from("display_branch"),
                        Value::Str(format!("mission/{mid}")),
                    ),
                    (String::from("name"), Value::Str(String::from(mname))),
                    (String::from("state"), Value::Str(String::from("submitted"))),
                    (
                        String::from("review_digest"),
                        Value::Str(format!("a1b2c3d4e5f60000111122223333000{mid}")),
                    ),
                    (String::from("conflicts"), Value::U64(0)),
                    (
                        String::from("files"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("path"), Value::Str(String::from(fpath))),
                            (String::from("kind"), Value::Str(String::from("modified"))),
                            (String::from("conflict"), Value::Bool(false)),
                            (String::from("added_lines"), Value::U64(4)),
                            (String::from("removed_lines"), Value::U64(3)),
                            (String::from("rows"), Value::List(rows)),
                        ])]),
                    ),
                ]))
            }
            ("run", "list") => ok(Value::Map(vec![
                (String::from("count"), Value::U64(1)),
                (
                    String::from("runs"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("run_id"), Value::U64(11)),
                        (String::from("mission_id"), Value::U64(1)),
                        (String::from("kind"), Value::Str(String::from("cargo-test"))),
                        (
                            String::from("entry"),
                            Value::Str(String::from("v6_qa_fixes")),
                        ),
                        (String::from("state"), Value::Str(String::from("completed"))),
                        (String::from("done"), Value::Bool(true)),
                        (String::from("exit_code"), Value::U64(0)),
                        (String::from("output_bytes"), Value::U64(4096)),
                        (String::from("truncated"), Value::Bool(false)),
                    ])]),
                ),
            ])),
            ("approval", "list") => ok(Value::Map(vec![(
                String::from("entries"),
                Value::List(vec![Value::Map(vec![
                    (String::from("id"), Value::U64(1)),
                    (String::from("pid"), Value::U64(42)),
                    (String::from("session_id"), Value::U64(1)),
                    (String::from("state"), Value::Str(String::from("pending"))),
                    (String::from("status"), Value::Str(String::from("pending"))),
                    (String::from("service"), Value::Str(String::from("vfs"))),
                    (String::from("action"), Value::Str(String::from("write"))),
                    (
                        String::from("resource"),
                        Value::Str(String::from(
                            "/work/crates/ui/src/compositor/mission_control.rs",
                        )),
                    ),
                    (
                        String::from("short_code"),
                        Value::Str(String::from("7f3a9c")),
                    ),
                    (
                        String::from("request_digest"),
                        Value::Str(String::from("7692c3ad3540bb80deadbeef12345678")),
                    ),
                    (
                        String::from("preview"),
                        Value::Str(String::from("Apply 2x HiDPI Mission Control thumbnail fix")),
                    ),
                    (String::from("mission_id"), Value::U64(1)),
                    (String::from("expires_tick"), Value::U64(900_000)),
                ])]),
            )])),
            ("agent", "policy_show") => ok(Value::Map(vec![
                (String::from("status"), Value::Str(String::from("loaded"))),
                (String::from("rule_count"), Value::U64(1)),
                (String::from("error_code"), Value::Str(String::new())),
                (String::from("error"), Value::Str(String::new())),
                (String::from("rules"), Value::List(Vec::new())),
            ])),
            ("snap", "list") => ok(Value::Map(vec![(
                String::from("snapshots"),
                Value::List(vec![Value::Map(vec![(
                    String::from("name"),
                    Value::Str(String::from("pre-v6-5.3.0")),
                )])]),
            )])),
            ("audit", "grants") => ok(Value::Map(vec![(
                String::from("grants"),
                Value::List(Vec::new()),
            )])),
            ("audit", "tail") => ok(Value::Map(vec![(
                String::from("entries"),
                Value::List(Vec::new()),
            )])),
            ("net", "list_app_policies") => ok(Value::Map(vec![
                (String::from("total_allowed"), Value::U64(4)),
                (String::from("total_blocked"), Value::U64(1)),
                (String::from("policies"), Value::List(Vec::new())),
            ])),
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        2_000
    }

    fn sleep_briefly(&mut self) {}
}

fn capture_approvals_scene(spec: ThemeSpec, w: u64, h: u64) -> DecodedScene {
    let mut bus = PreviewApprovalsBus::new(spec);
    let cfg = GuardConfig::parse(&format!("win_w={w} win_h={h}")).expect("valid approvals config");
    execute_approvals(&cfg, &mut bus).expect("rustic_approvals::app::execute failed");
    let req = bus
        .last_scene
        .expect("Approvals must emit binary ui.set_scene");
    let decoded = decode_set_scene_request("RusticOS Agents", &req, true);
    assert!(
        decoded
            .nodes
            .iter()
            .any(|n| n.text.eq_ignore_ascii_case("ecosystem")
                || n.name.to_ascii_lowercase().contains("ecosystem")),
        "Approvals scene must expose the Ecosystem tab in top navigation"
    );
    decoded
}

/// Renders canonical views `17` through `21` for one theme pack.
pub fn render_app_views(
    tdir: &Path,
    phys_w: u32,
    phys_h: u32,
    ds: u8,
    spec: ThemeSpec,
    qa: &mut QaStats,
) {
    let snap = spec.snapshot();

    // 17. App Store with dynamic tall-screen rows & search/repo input.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let b = Rect::new(130, 50, 1020, 650);
        let store_st = sample_store(snap.clone());
        let (nodes, cmds) = build_store_scene(&store_st, u64::from(b.w), u64::from(b.h));
        open_and_set_scene(&mut svc, 16, "RusticOS App Store", b, 0, &nodes, &cmds, qa);
        save_shot(&mut svc, &tdir.join("17_app_store.png"), phys_w, phys_h, qa);
    }

    // 18. System Monitor with full dynamic process table via binary `scene_bin`.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let b = Rect::new(130, 50, 1020, 650);
        let sys_st = sample_sysmon(snap.clone());
        let (nodes, cmds) = build_sysmon_scene(&sys_st, u64::from(b.w), u64::from(b.h));
        let decoded = convert_via_scene_bin("RusticOS System Monitor", &nodes, &cmds);
        open_and_set_decoded_scene(&mut svc, 17, "RusticOS System Monitor", b, 0, &decoded, qa);
        save_shot(
            &mut svc,
            &tdir.join("18_system_monitor.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 19. Editor IDE with full `scene_bin` syntax highlighting + Find bar.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let b = Rect::new(110, 48, 1060, 660);
        let decoded = sample_editor_scene(snap, u64::from(b.w), u64::from(b.h));
        open_and_set_decoded_scene(&mut svc, 18, "RusticOS Editor", b, 0, &decoded, qa);
        save_shot(
            &mut svc,
            &tdir.join("19_editor_ide.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 20. Copilot Assistant with multi-line (>3 lines) bubbles + clean empty prompt placeholder.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let b = Rect::new(140, 50, 1000, 650);
        let decoded = capture_assistant_scene(spec, u64::from(b.w), u64::from(b.h));
        open_and_set_decoded_scene(&mut svc, 19, "RusticOS Copilot", b, 0, &decoded, qa);
        save_shot(
            &mut svc,
            &tdir.join("20_copilot_assistant.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 21. Approvals / Agents with dynamic tall-screen rows + Ecosystem tab visible in nav.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let b = Rect::new(100, 48, 1080, 660);
        let decoded = capture_approvals_scene(spec, u64::from(b.w), u64::from(b.h));
        open_and_set_decoded_scene(&mut svc, 21, "Agents", b, 0, &decoded, qa);
        save_shot(
            &mut svc,
            &tdir.join("21_approvals_agents.png"),
            phys_w,
            phys_h,
            qa,
        );
    }
}
