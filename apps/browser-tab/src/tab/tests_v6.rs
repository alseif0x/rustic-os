// SPDX-License-Identifier: Apache-2.0
//! RusticBrowser Desktop v6 unit tests covering `ThemePack` live sync, SDF vector icons,
//! `TextFieldState` omnibox/find editing + clipboard, daily-driver keyboard shortcuts,
//! zoom scaling, `ScrollState` 4dp floating overlay scrollbar, download fallback + Open in Files,
//! Linux App-Domain Firefox handoff, and `build_preview_scene`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    AccentKind, ShellThemeSnapshot, ThemePack, ThemePalette, encode_cmds_to_binary, icon,
};
use rustic_web::WebPage;

use super::v6_actions::sanitize_firefox_handoff_url;
use super::*;

struct V6Event {
    node_id: u64,
    action: String,
    arg: String,
}

struct V6MockBus {
    pages: BTreeMap<String, Value>,
    events: VecDeque<V6Event>,
    shell_config: Option<Value>,
    shell_config_after_polls: Option<(usize, Value)>,
    poll_count: usize,
    clipboard: String,
    session_payload: Value,
    deny_home_write: bool,
    allow_work_write: bool,
    written_files: BTreeMap<String, Vec<u8>>,
    probed_paths: Vec<String>,
    apps_launch_ok: bool,
    apps_launches: Vec<(String, String, String)>,
    sys_launch_ok: bool,
    sys_launches: Vec<(String, String)>,
    notifications: Vec<(String, String)>,
    get_paths: Vec<String>,
    last_scene_nodes: Vec<Value>,
    last_scene_cmds: Vec<Value>,
    closed_windows: Vec<u64>,
    ticks: u64,
}

impl V6MockBus {
    fn new() -> Self {
        Self {
            pages: BTreeMap::new(),
            events: VecDeque::new(),
            shell_config: None,
            shell_config_after_polls: None,
            poll_count: 0,
            clipboard: String::new(),
            session_payload: Value::Map(vec![
                (String::from("home"), Value::Str(String::from("/home/joe"))),
                (String::from("username"), Value::Str(String::from("joe"))),
            ]),
            deny_home_write: false,
            allow_work_write: true,
            written_files: BTreeMap::new(),
            probed_paths: Vec::new(),
            apps_launch_ok: true,
            apps_launches: Vec::new(),
            sys_launch_ok: true,
            sys_launches: Vec::new(),
            notifications: Vec::new(),
            get_paths: Vec::new(),
            last_scene_nodes: Vec::new(),
            last_scene_cmds: Vec::new(),
            closed_windows: Vec::new(),
            ticks: 100,
        }
    }

    fn push(&mut self, node_id: u64, action: &str, arg: &str) {
        self.events.push_back(V6Event {
            node_id,
            action: String::from(action),
            arg: String::from(arg),
        });
    }

    fn has_icon(&self, id: u16) -> bool {
        self.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(id))
        })
    }

    fn find_node_by_id(&self, id: u64) -> Option<&Value> {
        self.last_scene_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(id))
    }
}

impl TabBus for V6MockBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.probed_paths.push(String::from(path));
                Ok(CallResponse {
                    status: Err(RBusError::Denied),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("error"),
                        Value::Str(String::from("no_matching_grant")),
                    )]),
                    audit_seq: 1,
                })
            }
            ("vfs", "mkdir") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(Vec::new()),
                audit_seq: 1,
            }),
            ("vfs", "write") => {
                let path = req
                    .arg("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let allowed = (path.starts_with("/home/") && !self.deny_home_write)
                    || (path.starts_with("/work/") && self.allow_work_write);
                if !allowed {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("no_matching_grant")),
                        )]),
                        audit_seq: 1,
                    });
                }
                let data = match req.arg("content") {
                    Some(Value::Str(s)) => s.as_bytes().to_vec(),
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => Vec::new(),
                };
                self.written_files.insert(path, data);
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(Vec::new()),
                    audit_seq: 1,
                })
            }
            ("session", "status") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: self.session_payload.clone(),
                audit_seq: 1,
            }),
            ("ui", "shell_config") => {
                if let Some((threshold, ref cfg)) = self.shell_config_after_polls
                    && self.poll_count >= threshold
                {
                    return Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: cfg.clone(),
                        audit_seq: 1,
                    });
                }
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
            ("ui", "clipboard_get") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("text"),
                    Value::Str(self.clipboard.clone()),
                )]),
                audit_seq: 1,
            }),
            ("ui", "clipboard_set") => {
                self.clipboard = req
                    .arg("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(Vec::new()),
                    audit_seq: 1,
                })
            }
            ("ui", "notify") => {
                let title = req
                    .arg("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let body = req
                    .arg("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.notifications.push((title, body));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(Vec::new()),
                    audit_seq: 1,
                })
            }
            ("apps", "launch") => {
                let app_id = req
                    .arg("app_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let domain = req
                    .arg("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let url = req
                    .arg("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.apps_launches.push((app_id, domain, url));
                if self.apps_launch_ok {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("queued"), Value::Bool(true))]),
                        audit_seq: 1,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("app_domain_not_ready")),
                        )]),
                        audit_seq: 1,
                    })
                }
            }
            ("sys", "launch_app") => {
                let app = req
                    .arg("app")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let path = req
                    .arg("path")
                    .or_else(|| req.arg("url"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.sys_launches.push((app, path));
                if self.sys_launch_ok {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("queued"), Value::Bool(true))]),
                        audit_seq: 1,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("denied")),
                        )]),
                        audit_seq: 1,
                    })
                }
            }
            ("net", "https_get") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                self.get_paths.push(String::from(path));
                if let Some(body) = self.pages.get(path).cloned() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("status"), Value::U64(200)),
                            (String::from("body"), body),
                        ]),
                        audit_seq: 2,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("status"), Value::U64(404)),
                            (String::from("body"), Value::Str(String::from("not found"))),
                        ]),
                        audit_seq: 2,
                    })
                }
            }
            ("ui", "open") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("window_id"), Value::U64(1))]),
                audit_seq: 3,
            }),
            ("ui", "set_scene") => {
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_scene_nodes = nodes.clone();
                }
                if let Some(Value::Bytes(bin)) = req.arg("scene_bin") {
                    self.last_scene_cmds = decode_scene_bin(bin);
                } else if let Some(Value::List(cmds)) = req.arg("cmds") {
                    self.last_scene_cmds = cmds.clone();
                }
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("replaced_chars"), Value::U64(0)),
                    ]),
                    audit_seq: 4,
                })
            }
            ("ui", "poll_event") => {
                self.poll_count += 1;
                if let Some(ev) = self.events.pop_front() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(ev.node_id)),
                            (String::from("action"), Value::Str(ev.action)),
                            (String::from("arg"), Value::Str(ev.arg)),
                        ]),
                        audit_seq: 5,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(false)),
                            (String::from("node_id"), Value::U64(0)),
                            (String::from("action"), Value::Str(String::new())),
                            (String::from("arg"), Value::Str(String::new())),
                        ]),
                        audit_seq: 5,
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
                    audit_seq: 6,
                })
            }
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        self.ticks
    }

    fn sleep_briefly(&mut self) {
        self.ticks = self.ticks.saturating_add(10);
    }
}

fn assert_clips_balanced(cmds: &[Value]) {
    let mut depth = 0i32;
    for cmd in cmds {
        match cmd.get("kind").and_then(Value::as_str) {
            Some("push_clip") => depth += 1,
            Some("pop_clip") => {
                depth -= 1;
                assert!(depth >= 0, "unmatched pop_clip");
            }
            _ => {}
        }
    }
    assert_eq!(depth, 0, "unbalanced push_clip/pop_clip pair");
}

#[test]
fn v6_all_five_theme_packs_sync_chrome_icons_and_preview_scene() {
    for pack in ThemePack::ALL {
        let snap = ShellThemeSnapshot {
            dark: pack.is_dark(),
            theme_pack: pack,
            accent: AccentKind::Azure,
            ..ShellThemeSnapshot::default()
        };
        let pal = snap.palette();
        let (nodes, cmds) = build_preview_scene(snap.clone(), 1200, 740);
        assert!(!nodes.is_empty());
        assert_clips_balanced(&cmds);

        // Verify calm ThemePack colors in tab strip (`bg_sidebar`), toolbar (`bg_surface`),
        // viewport (`bg_window`), and primary Go pill (`accent`).
        assert!(cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(pal.bg_sidebar))
        }));
        assert!(cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(pal.bg_surface))
        }));
        assert!(cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(pal.bg_window))
        }));
        assert!(cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(pal.accent))
        }));

        // Verify real SDF vector icons (back, forward, refresh, lock, star_filled, download, overview/library, search, plus, close, browser).
        for expected_icon in [
            icon::BACK,
            icon::FORWARD,
            icon::REFRESH,
            icon::LOCK,
            icon::STAR_FILLED,
            icon::DOWNLOAD,
            icon::OVERVIEW,
            icon::SEARCH,
            icon::PLUS,
            icon::CLOSE,
            icon::BROWSER,
        ] {
            assert!(
                cmds.iter().any(|c| {
                    c.get("kind").and_then(Value::as_str) == Some("icon")
                        && c.get("icon_id").and_then(Value::as_u64)
                            == Some(u64::from(expected_icon))
                }),
                "missing SDF icon {expected_icon} for theme {pack:?}"
            );
        }

        // Verify zero replacement glyphs across all drawn preview text.
        for cmd in &cmds {
            if let Some(text) = cmd.get("text").and_then(Value::as_str) {
                assert_eq!(
                    verify_local_text_glyphs(text),
                    0,
                    "unexpected replacement glyph in preview text: {text:?}"
                );
            }
        }

        // Verify NODE_OPEN_FIREFOX semantic node is emitted and scene stays well under wire budgets.
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_OPEN_FIREFOX))
        );
        assert!(cmds.len() < 160, "preview cmds too large: {}", cmds.len());
        let bin = encode_cmds_to_binary(&cmds);
        assert!(
            bin.len() < 16_384,
            "preview binary scene exceeded 16 KiB headroom: {} bytes",
            bin.len()
        );
    }

    // Verify insecure HTTP URL renders LOCK_OPEN icon inside Omnibox.
    let page = WebPage::load(
        "http://example.test/",
        "<html><body><p>hi</p></body></html>",
        600,
        300,
    );
    let (_, http_cmds) = encode_browser_scene_with_theme(
        &page,
        &[String::from("Example")],
        0,
        0,
        "http://example.test/",
        false,
        600,
        360,
        0,
        &ShellThemeSnapshot::default(),
    );
    assert!(http_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("icon")
            && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::LOCK_OPEN))
    }));

    // Verify 4dp floating overlay scrollbar pill via ScrollState::draw_scrollbar on overflowing page.
    let mut tall = String::from("<html><body>");
    for i in 0..40 {
        tall.push_str(&format!("<p>Scrollable line {i}</p>"));
    }
    tall.push_str("</body></html>");
    let tall_page = WebPage::load("https://example.test/tall", &tall, 600, 200);
    let (_, tall_cmds) = encode_browser_scene_with_theme(
        &tall_page,
        &[String::from("Tall")],
        0,
        0,
        "https://example.test/tall",
        false,
        600,
        260,
        0,
        &ShellThemeSnapshot::default(),
    );
    assert_clips_balanced(&tall_cmds);
    assert!(
        tall_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
                && c.get("w").and_then(Value::as_u64) == Some(4)
                && c.get("radius").and_then(Value::as_u64) == Some(2)
        }),
        "expected 4dp floating overlay scrollbar rounded_rect from ScrollState::draw_scrollbar"
    );
}

#[test]
fn v6_live_shell_config_syncs_tokyo_night_and_periodic_theme_updates() {
    let mut bus = V6MockBus::new();
    bus.pages.insert(
        String::from("/page"),
        Value::Str(String::from(
            "<html><head><title>Sync</title></head><body><h1>Hello</h1></body></html>",
        )),
    );
    bus.shell_config = Some(Value::Map(vec![
        (
            String::from("theme_pack"),
            Value::Str(String::from("tokyo-night")),
        ),
        (String::from("accent"), Value::Str(String::from("emerald"))),
    ]));
    // After 20 idle polls, switch live theme to Nord + Copper (picked up at idle poll #24).
    bus.shell_config_after_polls = Some((
        20,
        Value::Map(vec![
            (String::from("theme_pack"), Value::Str(String::from("nord"))),
            (String::from("accent"), Value::Str(String::from("copper"))),
        ]),
    ));

    let cfg = TabConfig::parse(
        "url=https://fixture.rustic.test:8443/page mode=interactive timeout_ticks=300",
    )
    .unwrap();
    execute(&cfg, &mut bus).unwrap();

    let nord_pal = ThemePalette::for_pack(ThemePack::Nord, AccentKind::Copper);
    assert!(
        bus.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(nord_pal.bg_sidebar))
        }),
        "expected periodic idle poll to sync Nord theme pack live"
    );
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
            && c.get("color").and_then(Value::as_u64) == Some(u64::from(nord_pal.accent))
    }));
}

#[test]
fn v6_daily_driver_shortcuts_tabs_history_find_escape_bookmark_and_zoom() {
    let mut bus = V6MockBus::new();
    bus.pages.insert(
        String::from("/a"),
        Value::Str(String::from(
            "<html><head><title>Alpha</title></head><body><h1>Alpha Page</h1><p>Findable needle</p></body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/b"),
        Value::Str(String::from(
            "<html><head><title>Beta</title></head><body><h1>Beta Page</h1><p>Second page</p></body></html>",
        )),
    );

    // 1. Navigate /a -> /b, Alt+Left -> /a, Alt+Right -> /b, F5 reloads /b.
    bus.push(NODE_URL, "submit", "https://fixture.rustic.test:8443/b");
    bus.push(0, "shortcut", "alt+left");
    bus.push(0, "shortcut", "alt+right");
    bus.push(0, "key", "F5");
    // 2. Ctrl+D toggles bookmark on /b (STAR_FILLED), Ctrl+T opens tab 2, Ctrl+Shift+Tab returns to tab 1, Ctrl+Tab back to tab 2, Ctrl+W closes tab 2.
    bus.push(0, "shortcut", "ctrl+d");
    bus.push(0, "shortcut", "ctrl+t");
    bus.push(0, "shortcut", "ctrl+shift+tab");
    bus.push(0, "shortcut", "ctrl+tab");
    bus.push(0, "shortcut", "ctrl+w");
    // 3. Ctrl+F opens Find Bar, Escape closes it cleanly.
    bus.push(0, "shortcut", "ctrl+f");
    bus.push(0, "key", "Escape");
    // 4. Zoom: Ctrl++ twice (120%), Ctrl+- once (110%), verify zoom pill & scaled text_px!
    bus.push(0, "shortcut", "ctrl++");
    bus.push(0, "shortcut", "ctrl+=");
    bus.push(0, "shortcut", "ctrl+-");
    bus.push(0, "close", "");

    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/a mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "https://fixture.rustic.test:8443/b");
    assert_eq!(bus.get_paths, vec!["/a", "/b", "/a", "/b", "/b"]);
    assert!(bus.has_icon(icon::STAR_FILLED));
    assert!(
        bus.find_node_by_id(NODE_FIND_INPUT).is_none(),
        "Escape must close Find Bar"
    );
    // Zoom 110% badge displayed inside Omnibox & scaled text_px emitted for page content.
    assert!(
        bus.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("text_px")
                && c.get("text").and_then(Value::as_str) == Some("110%")
        }),
        "expected 110% zoom badge inside Omnibox"
    );
    assert!(
        bus.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("text_px")
                && c.get("text").and_then(Value::as_str) == Some("Second page")
                && c.get("px_size").and_then(Value::as_u64) == Some(14)
        }),
        "expected zoomed body text_px scaled to 14px at 110%"
    );

    // Verify Zoom clamps cleanly at 75%..=150% and Ctrl+0 resets to 100% (no zoom badge).
    let mut zbus = V6MockBus::new();
    zbus.pages.insert(
        String::from("/z"),
        Value::Str(String::from("<html><body><p>Zoom</p></body></html>")),
    );
    for _ in 0..8 {
        zbus.push(0, "shortcut", "ctrl+-");
    }
    zbus.push(0, "shortcut", "ctrl+0");
    zbus.push(0, "shortcut", "ctrl+w"); // last tab Ctrl+W closes window cleanly!
    let zcfg = TabConfig::parse("url=https://fixture.rustic.test:8443/z mode=interactive").unwrap();
    execute(&zcfg, &mut zbus).unwrap();
    assert_eq!(zbus.closed_windows, vec![1]);
    assert!(!zbus.last_scene_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.ends_with('%'))
    }));
}

#[test]
fn v6_omnibox_textfield_select_all_copy_cut_paste_and_enter_navigation() {
    let mut bus = V6MockBus::new();
    bus.pages.insert(
        String::from("/one"),
        Value::Str(String::from(
            "<html><head><title>One</title></head><body><h1>One</h1></body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/two"),
        Value::Str(String::from(
            "<html><head><title>Two</title></head><body><h1>Two</h1></body></html>",
        )),
    );

    // Ctrl+L focuses & selects all in Omnibox -> Ctrl+C copies full URL -> Ctrl+X cuts ->
    // paste replacement -> Enter submits, then Ctrl+F + text typing + Enter finds "Two"!
    bus.push(0, "shortcut", "ctrl+l");
    bus.push(NODE_URL, "shortcut", "ctrl+c");
    bus.push(NODE_URL, "shortcut", "ctrl+x");
    bus.push(NODE_URL, "paste", "https://fixture.rustic.test:8443/two");
    bus.push(NODE_URL, "key", "Enter");
    bus.push(0, "shortcut", "ctrl+f");
    bus.push(NODE_FIND_INPUT, "text", "Two");
    bus.push(NODE_FIND_INPUT, "key", "Enter");
    bus.push(0, "close", "");

    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/one mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(bus.clipboard, "https://fixture.rustic.test:8443/one");
    assert_eq!(report.final_url, "https://fixture.rustic.test:8443/two");
    assert!(bus.get_paths.iter().any(|p| p == "/two"));
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text")
            && c.get("text").and_then(Value::as_str) == Some("1/1")
    }));
}

#[test]
fn v6_downloads_toast_open_in_files_and_work_fallback_preserve_isolation() {
    // 1. Primary download to `/home/alice/Downloads` resolved from `username`, showing toast + Open in Files.
    let mut bus = V6MockBus::new();
    bus.session_payload = Value::Map(vec![(
        String::from("username"),
        Value::Str(String::from("alice")),
    )]);
    bus.pages.insert(
        String::from("/spec.txt"),
        Value::Str(String::from("RusticOS v6 browser spec")),
    );

    bus.push(NODE_DOWNLOAD, "click", "");
    bus.push(NODE_OPEN_DOWNLOAD_DIR, "click", "");
    bus.push(0, "close", "");

    let cfg = TabConfig::parse(
        "url=https://fixture.rustic.test:8443/spec.txt mode=interactive probe_vfs_denied=1",
    )
    .unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert!(report.vfs_denied_ok);
    assert_eq!(report.downloads_saved, 1);
    assert!(
        bus.written_files
            .contains_key("/home/alice/Downloads/spec.txt")
    );
    assert_eq!(
        bus.sys_launches,
        vec![(String::from("files"), String::from("/home/alice/Downloads"))]
    );

    // 2. When `/home/...` VFS write is denied, cleanly falls back to `/work/downloads/<filename>`
    // without probing `/etc/ssl/ca.der` (probe_vfs_denied=0 here so zero `/etc` reads occur).
    let mut fb_bus = V6MockBus::new();
    fb_bus.deny_home_write = true;
    fb_bus.allow_work_write = true;
    fb_bus.pages.insert(
        String::from("/dl"),
        Value::Str(String::from(
            "<html><head><title>DL</title></head><body><h1>Downloads</h1></body></html>",
        )),
    );
    fb_bus.pages.insert(
        String::from("/bundle.tar"),
        Value::Bytes(vec![0xAA, 0xBB, 0xCC, 0xDD]),
    );
    fb_bus.push(
        NODE_URL,
        "submit",
        "https://fixture.rustic.test:8443/bundle.tar",
    );
    fb_bus.push(0, "close", "");
    let fb_cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/dl mode=interactive").unwrap();
    let fb_rep = execute(&fb_cfg, &mut fb_bus).unwrap();
    assert_eq!(fb_rep.downloads_saved, 1);
    assert_eq!(
        fb_bus.written_files.get("/work/downloads/bundle.tar"),
        Some(&vec![0xAA, 0xBB, 0xCC, 0xDD])
    );
    assert!(
        fb_bus.find_node_by_id(NODE_OPEN_DOWNLOAD_DIR).is_some(),
        "expected Open in Files button in download toast strip"
    );
    assert!(
        !fb_bus
            .probed_paths
            .iter()
            .any(|p| p == VFS_ISOLATION_PROBE_PATH),
        "downloads must never probe /etc/ssl/ca.der"
    );
}

#[test]
fn v6_open_in_firefox_handoff_success_and_graceful_unavailable_fallback() {
    assert_eq!(
        sanitize_firefox_handoff_url("https://youtube.com/watch?v=1"),
        "https://youtube.com/watch?v=1"
    );
    assert_eq!(sanitize_firefox_handoff_url("file:///etc/shadow"), "");
    assert_eq!(sanitize_firefox_handoff_url("about:home"), "");

    // 1. Happy path: clicking NODE_OPEN_FIREFOX calls `apps.launch(firefox, linux, url)`.
    let mut bus = V6MockBus::new();
    bus.pages.insert(
        String::from("/video"),
        Value::Str(String::from(
            "<html><head><title>Video</title></head><body><h1>Watch</h1></body></html>",
        )),
    );
    bus.push(NODE_OPEN_FIREFOX, "click", "");
    bus.push(0, "close", "");
    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/video mode=interactive").unwrap();
    execute(&cfg, &mut bus).unwrap();

    assert_eq!(
        bus.apps_launches,
        vec![(
            String::from("firefox"),
            String::from("linux"),
            String::from("https://fixture.rustic.test:8443/video"),
        )]
    );
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Opening in Firefox"))
    }));

    // 2. Unavailable App-Domain (`NotFound`): honest status toast without lying via `sys.launch_app`,
    //    zero crash, clean dismiss via NODE_TOAST_DISMISS.
    let mut unavail = V6MockBus::new();
    unavail.apps_launch_ok = false;
    unavail.sys_launch_ok = true;
    unavail.pages.insert(
        String::from("/video"),
        Value::Str(String::from("<html><body><h1>Watch</h1></body></html>")),
    );
    unavail.push(NODE_OPEN_FIREFOX, "click", "");
    unavail.push(0, "close", "");
    execute(&cfg, &mut unavail).unwrap();
    assert_eq!(unavail.apps_launches.len(), 1);
    assert_eq!(
        unavail.sys_launches.len(),
        0,
        "NotFound from apps.launch must not fall back to sys.launch_app and lie"
    );
    assert!(
        unavail.last_scene_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Linux App-Domain not installed"))
        }),
        "must show honest App-Domain missing toast"
    );

    let mut dismiss = V6MockBus::new();
    dismiss.apps_launch_ok = false;
    dismiss.pages.insert(
        String::from("/video"),
        Value::Str(String::from("<html><body><h1>Watch</h1></body></html>")),
    );
    dismiss.push(NODE_OPEN_FIREFOX, "click", "");
    dismiss.push(NODE_TOAST_DISMISS, "click", "");
    dismiss.push(0, "close", "");
    execute(&cfg, &mut dismiss).unwrap();
    assert!(
        dismiss.find_node_by_id(NODE_TOAST_DISMISS).is_none(),
        "dismissing toast must remove NODE_TOAST_DISMISS"
    );
}

#[test]
fn v6_self_caret_inline_tab_close_alabaster_pre_and_welcome_bounds() {
    // 1. Alabaster preview scene: soft #ECEFF4 `<pre>` block (not dark navy),
    //    self_caret on NODE_URL, per-tab close inside each tab with gap before [+],
    //    and zero bottom card mid-line clip at preview viewport (998x612).
    let alabaster = ShellThemeSnapshot {
        dark: false,
        theme_pack: ThemePack::Alabaster,
        accent: AccentKind::Azure,
        ..ShellThemeSnapshot::default()
    };
    let (nodes, cmds) = build_preview_scene(alabaster, 998, 612);

    // self_caret advertised on NODE_URL so compositor never draws duplicate caret over TLS lock.
    let url_node = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_URL))
        .expect("NODE_URL missing");
    let url_acts: Vec<&str> = url_node
        .get("actions")
        .and_then(Value::as_list)
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        url_acts.contains(&"self_caret"),
        "NODE_URL must advertise self_caret: {url_acts:?}"
    );

    // Per-tab close buttons live inside each tab pill with a >= 10dp gap before [+].
    let close_0 = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_TAB_CLOSE_BASE))
        .expect("inline tab 0 close node missing");
    let close_2 = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_TAB_CLOSE_BASE + 2))
        .expect("inline tab 2 close node missing");
    let new_tab = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_NEW_TAB))
        .expect("NODE_NEW_TAB missing");
    let c2_right = close_2.get("x").and_then(Value::as_u64).unwrap()
        + close_2.get("w").and_then(Value::as_u64).unwrap();
    let new_x = new_tab.get("x").and_then(Value::as_u64).unwrap();
    assert!(
        new_x >= c2_right + 10,
        "new tab [+] (x={new_x}) must have clean gap from last tab close (right={c2_right})"
    );
    assert!(close_0.get("x").and_then(Value::as_u64).unwrap() > 100);

    // Alabaster `<pre>` renders with soft #ECEFF4 tinted fill (never harsh #182230 navy).
    assert!(
        cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(0xFFEC_EFF4)
        }),
        "Alabaster <pre> must use soft #ECEFF4 tinted surface"
    );
    assert!(
        !cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(0xFF18_2230)
        }),
        "Alabaster <pre> must not fall back to dark navy #182230"
    );

    // Welcome/preview page cards fit cleanly inside 998x612 without clipping bottom card text.
    for cmd in &cmds {
        if matches!(
            cmd.get("kind").and_then(Value::as_str),
            Some("text" | "text_mono" | "text_scaled")
        ) {
            let y = cmd.get("y").and_then(Value::as_u64).unwrap_or(0);
            assert!(
                y + 16 <= 612,
                "welcome page text at y={y} clips past 612px bottom viewport: {cmd:?}"
            );
        }
    }

    // 2. Interactive test: per-tab close button closes the exact clicked tab + Find input advertises self_caret.
    let mut bus = V6MockBus::new();
    bus.pages.insert(
        String::from("/one"),
        Value::Str(String::from(
            "<html><head><title>TabOne</title></head><body><h1>One</h1></body></html>",
        )),
    );
    bus.push(0, "shortcut", "ctrl+t"); // now 2 tabs: [0: /one, 1: about:home], active = 1
    bus.push(NODE_TAB_CLOSE_BASE + 1, "click", ""); // close tab 1 directly via inline ×
    bus.push(0, "shortcut", "ctrl+f"); // open Find bar to check self_caret
    bus.push(0, "close", "");

    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/one mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "https://fixture.rustic.test:8443/one");
    assert!(
        bus.find_node_by_id(NODE_TAB_BASE + 1).is_none(),
        "clicking inline tab close button must close tab 1"
    );
    let find_node = bus
        .find_node_by_id(NODE_FIND_INPUT)
        .expect("NODE_FIND_INPUT missing");
    let find_acts: Vec<&str> = find_node
        .get("actions")
        .and_then(Value::as_list)
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        find_acts.contains(&"self_caret"),
        "NODE_FIND_INPUT must advertise self_caret: {find_acts:?}"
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
                let (Some(x), Some(y), Some(w), Some(h), Some(len)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                let Some(bytes) = bin.get(pos..pos + len as usize) else {
                    break;
                };
                pos += len as usize;
                Value::Map(vec![
                    kvs("kind", "image"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("w", u64::from(w)),
                    kvu("h", u64::from(h)),
                    (String::from("argb"), Value::Bytes(bytes.to_vec())),
                ])
            }
            5 => {
                let (Some(x), Some(y), Some(c), Some(sc), Some(t)) = (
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
                    kvu("scale", u64::from(sc)),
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
fn browser_title_suffix_non_fatal_replaced_instant_open_and_shell_sync() {
    let page_plain = WebPage::load(
        "https://example.org",
        "<html><head><title>Example Docs</title></head><body><p>Hi</p></body></html>",
        640,
        400,
    );
    assert_eq!(
        page_window_title(&page_plain),
        "Example Docs — RusticBrowser"
    );
    let page_already = WebPage::load(
        "about:home",
        "<html><head><title>Welcome — RusticBrowser</title></head><body></body></html>",
        640,
        400,
    );
    assert_eq!(page_window_title(&page_already), "Welcome — RusticBrowser");
    let page_lib = WebPage::load(
        "about:library",
        "<html><head><title>RusticBrowser Library</title></head><body></body></html>",
        640,
        400,
    );
    assert_eq!(page_window_title(&page_lib), "RusticBrowser Library");

    struct LifecycleBus {
        call_order: Vec<(String, String)>,
        events: alloc::collections::VecDeque<(u64, &'static str, &'static str)>,
        shell_reads: u32,
        replaced_on_scene: u64,
    }
    impl TabBus for LifecycleBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.call_order
                .push((req.service.clone(), req.action.clone()));
            let ok = |payload: Value| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(5))])),
                ("ui", "set_scene") => {
                    assert!(
                        matches!(req.arg("scene_bin"), Some(Value::Bytes(b)) if !b.is_empty()),
                        "browser-tab must send binary scene_bin"
                    );
                    ok(Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (
                            String::from("replaced_chars"),
                            Value::U64(self.replaced_on_scene),
                        ),
                    ]))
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
                ("net", "https_get") => ok(Value::Map(vec![
                    (String::from("status"), Value::U64(200)),
                    (
                        String::from("body"),
                        Value::Str(String::from(
                            "<html><head><title>Live Site</title></head><body><h1>Hello</h1></body></html>",
                        )),
                    ),
                ])),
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

    let mut bus = LifecycleBus {
        call_order: Vec::new(),
        events: alloc::collections::VecDeque::from([
            (0, "shell_config_changed", ""),
            (0, "close", ""),
        ]),
        shell_reads: 0,
        replaced_on_scene: 7,
    };
    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/live mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).expect("replaced > 0 must be non-fatal in interactive");
    assert_eq!(report.replaced_chars, 7);
    let open_idx = bus
        .call_order
        .iter()
        .position(|(s, a)| s == "ui" && a == "open")
        .expect("ui.open called");
    let first_scene_idx = bus
        .call_order
        .iter()
        .position(|(s, a)| s == "ui" && a == "set_scene")
        .expect("initial ui.set_scene called");
    let fetch_idx = bus
        .call_order
        .iter()
        .position(|(s, a)| s == "net" && a == "https_get")
        .expect("net.https_get called");
    assert!(
        open_idx < first_scene_idx && first_scene_idx < fetch_idx,
        "interactive browser-tab must open window and paint initial frame BEFORE HTTPS fetch: {:?}",
        bus.call_order
    );
    assert!(
        bus.shell_reads >= 2,
        "shell_config_changed must immediately refresh ShellThemeSnapshot"
    );
}
