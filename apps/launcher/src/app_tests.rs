// SPDX-License-Identifier: Apache-2.0
//! Unit tests for RusticOS Spotlight / Launchpad application (`apps/launcher`).

use super::*;
use alloc::collections::VecDeque;

struct MockLauncherBus {
    events: VecDeque<(&'static str, u64, &'static str)>,
    launched_apps: Vec<String>,
    opened_files: Vec<String>,
    linux_apps_tsv: String,
    apps_list_err: Option<RBusError>,
    apps_launch_err: Option<RBusError>,
    launched_linux_apps: Vec<(String, String, String)>,
    open_flags: u64,
    open_size: (u64, u64),
    last_cmds_len: usize,
    last_cmds: Vec<Value>,
    last_nodes: Vec<Value>,
    scene_pushes: usize,
    closes: usize,
}

impl MockLauncherBus {
    fn with_events(events: impl Into<VecDeque<(&'static str, u64, &'static str)>>) -> Self {
        Self {
            events: events.into(),
            launched_apps: Vec::new(),
            opened_files: Vec::new(),
            linux_apps_tsv: String::new(),
            apps_list_err: None,
            apps_launch_err: None,
            launched_linux_apps: Vec::new(),
            open_flags: 0,
            open_size: (0, 0),
            last_cmds_len: 0,
            last_cmds: Vec::new(),
            last_nodes: Vec::new(),
            scene_pushes: 0,
            closes: 0,
        }
    }
}

impl LauncherBus for MockLauncherBus {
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
            ("ui", "shell_config") => Err(RBusError::NotFound),
            ("session", "status") => ok(Value::Map(vec![
                (String::from("theme"), Value::Str(String::from("dark"))),
                (String::from("home"), Value::Str(String::from("/home/joe"))),
            ])),
            ("vfs", "list") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let entries = if path == "/home/joe" {
                    vec![Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from("file"))),
                        (String::from("name"), Value::Str(String::from("photo.jpg"))),
                    ])]
                } else if path == "/apps" {
                    vec![
                        Value::Map(vec![
                            (String::from("kind"), Value::Str(String::from("file"))),
                            (
                                String::from("name"),
                                Value::Str(String::from("c11-gui-demo.app")),
                            ),
                        ]),
                        Value::Map(vec![
                            (String::from("kind"), Value::Str(String::from("file"))),
                            (
                                String::from("name"),
                                Value::Str(String::from("c11-gui-demo.elf")),
                            ),
                        ]),
                    ]
                } else if path == "/opt" {
                    vec![Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from("file"))),
                        (String::from("name"), Value::Str(String::from("synth.wasm"))),
                    ])]
                } else {
                    Vec::new()
                };
                ok(Value::Map(vec![(
                    String::from("entries"),
                    Value::List(entries),
                )]))
            }
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if path == "/apps/c11-gui-demo.app" {
                    ok(Value::Map(vec![(
                        String::from("content"),
                        Value::Str(String::from(
                            "name=C11 Native Studio\nexec=/apps/c11-gui-demo.elf\ndesc=Freestanding C11 RGBA Studio\nkeywords=c11 studio graphics\n",
                        )),
                    )]))
                } else {
                    ok(Value::Map(Vec::new()))
                }
            }
            ("ui", "open") => {
                self.open_flags = req.arg("flags").and_then(Value::as_u64).unwrap_or(0);
                self.open_size = (
                    req.arg("w").and_then(Value::as_u64).unwrap_or(0),
                    req.arg("h").and_then(Value::as_u64).unwrap_or(0),
                );
                ok(Value::Map(vec![(String::from("window_id"), Value::U64(9))]))
            }
            ("ui", "set_scene") => {
                self.scene_pushes += 1;
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_nodes = nodes.clone();
                }
                if let Some(Value::List(cmds)) = req.arg("cmds") {
                    self.last_cmds_len = cmds.len();
                    self.last_cmds = cmds.clone();
                    assert!(cmds.len() < 160, "launcher cmds bloated: {}", cmds.len());
                }
                ok(Value::Map(Vec::new()))
            }
            ("ui", "close") => {
                self.closes += 1;
                ok(Value::Map(Vec::new()))
            }
            ("ui", "poll_event") => {
                if let Some((action, node_id, arg)) = self.events.pop_front() {
                    ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("action"), Value::Str(String::from(action))),
                        (String::from("node_id"), Value::U64(node_id)),
                        (String::from("arg"), Value::Str(String::from(arg))),
                    ]))
                } else {
                    ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )]))
                }
            }
            ("sys", "launch_app") => {
                if let Some(app) = req.arg("app").and_then(Value::as_str) {
                    self.launched_apps.push(String::from(app));
                }
                ok(Value::Map(vec![(
                    String::from("queued"),
                    Value::Bool(true),
                )]))
            }
            ("apps", "list") => {
                if let Some(err) = self.apps_list_err {
                    return Err(err);
                }
                let count = self
                    .linux_apps_tsv
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count() as u64;
                ok(Value::Map(vec![
                    (String::from("count"), Value::U64(count)),
                    (
                        String::from("apps"),
                        Value::Str(self.linux_apps_tsv.clone()),
                    ),
                    (String::from("procs"), Value::Str(String::new())),
                ]))
            }
            ("apps", "launch") => {
                if let Some(err) = self.apps_launch_err {
                    return Ok(CallResponse {
                        status: Err(err),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 1,
                    });
                }
                let app_id = req.arg("app_id").and_then(Value::as_str).unwrap_or("");
                let url = req.arg("url").and_then(Value::as_str).unwrap_or("");
                let domain = req.arg("domain").and_then(Value::as_str).unwrap_or("linux");
                self.launched_linux_apps.push((
                    String::from(app_id),
                    String::from(url),
                    String::from(domain),
                ));
                ok(Value::Map(vec![
                    (String::from("ok"), Value::Bool(true)),
                    (String::from("queued"), Value::Bool(true)),
                    (String::from("request_id"), Value::U64(1)),
                    (String::from("app_id"), Value::Str(String::from(app_id))),
                    (String::from("domain"), Value::Str(String::from(domain))),
                ]))
            }
            ("sys", "open_file") => {
                if let Some(path) = req.arg("path").and_then(Value::as_str) {
                    self.opened_files.push(String::from(path));
                }
                ok(Value::Map(vec![(
                    String::from("queued"),
                    Value::Bool(true),
                )]))
            }
            _ => ok(Value::Map(Vec::new())),
        }
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn spotlight_filters_and_launches_matching_app_on_enter() {
    let mut bus = MockLauncherBus::with_events([
        ("resize", 0, "640x440"),
        ("set_value", NODE_QUERY, "sysm"),
        ("submit", NODE_QUERY, "sysm"),
    ]);
    execute(&mut bus, &LauncherConfig::default()).unwrap();
    assert_eq!(bus.launched_apps, vec![String::from("sysmon")]);
    assert_eq!(
        bus.open_flags,
        WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY | WIN_FLAG_CENTERED
    );
    assert_eq!(bus.open_size, (700, 480));
    assert!(bus.last_cmds_len > 0 && bus.last_cmds_len < 160);
}

#[test]
fn launchpad_grid_lists_all_apps_filters_categories_paginates_and_uses_honest_browser_name() {
    let mut bus = MockLauncherBus::with_events([
        ("click", NODE_CAT_BASE + 1, ""),
        ("click", NODE_CAT_BASE + 3, ""),
        ("click", NODE_CAT_BASE, ""),
        ("click", NODE_PAGE_NEXT, ""),
        ("click", NODE_RESULT_BASE, ""),
    ]);
    execute(&mut bus, &LauncherConfig::default()).unwrap();
    assert!(
        !bus.launched_apps.is_empty() || !bus.opened_files.is_empty(),
        "clicking tile on page 2 must launch the app"
    );
    assert!(bus.last_cmds_len > 0 && bus.last_cmds_len < 160);

    let mut bus_native = MockLauncherBus::with_events([("click", NODE_BTN_CLOSE, "")]);
    execute(&mut bus_native, &LauncherConfig::default()).unwrap();
    assert!(bus_native.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "RusticBrowser")
    }));
    assert!(!bus_native.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "Firefox")
    }));

    let mut bus_ff = MockLauncherBus::with_events([("click", NODE_BTN_CLOSE, "")]);
    bus_ff.linux_apps_tsv =
        String::from("firefox\tFirefox Web Browser\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n");
    execute(&mut bus_ff, &LauncherConfig::default()).unwrap();
    assert!(bus_ff.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "Firefox")
    }));
}

#[test]
fn spotlight_finds_and_opens_user_file() {
    let mut bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "photo"),
        ("click", NODE_RESULT_BASE, ""),
    ]);
    execute(&mut bus, &LauncherConfig::default()).unwrap();
    assert_eq!(bus.opened_files, vec![String::from("/home/joe/photo.jpg")]);
}

#[test]
fn spotlight_discovers_installed_rpkg_manifest_and_raw_binaries() {
    let mut bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "c11"),
        ("submit", NODE_QUERY, "c11"),
    ]);
    execute(&mut bus, &LauncherConfig::default()).unwrap();
    assert_eq!(
        bus.opened_files,
        vec![String::from("/apps/c11-gui-demo.elf")]
    );

    let mut bus_wasm = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "synth"),
        ("submit", NODE_QUERY, "synth"),
    ]);
    execute(&mut bus_wasm, &LauncherConfig::default()).unwrap();
    assert_eq!(bus_wasm.opened_files, vec![String::from("/opt/synth.wasm")]);
}

#[test]
fn spotlight_finds_and_launches_install_gui_and_demo3d() {
    let mut bus_install = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "install"),
        ("submit", NODE_QUERY, "install"),
    ]);
    execute(&mut bus_install, &LauncherConfig::default()).unwrap();
    assert_eq!(bus_install.launched_apps, vec![String::from("install-gui")]);

    let mut bus_3d = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "3d"),
        ("submit", NODE_QUERY, "3d"),
    ]);
    execute(&mut bus_3d, &LauncherConfig::default()).unwrap();
    assert_eq!(bus_3d.launched_apps, vec![String::from("demo3d")]);
}

#[test]
fn spotlight_firefox_default_and_lite_browser_fallback_search() {
    let mut bus_ff = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "firefox"),
        ("submit", NODE_QUERY, "firefox"),
    ]);
    execute(&mut bus_ff, &LauncherConfig::default()).unwrap();
    assert_eq!(bus_ff.launched_apps, vec![String::from("browser")]);

    let mut bus_br = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "browser"),
        ("submit", NODE_QUERY, "browser"),
    ]);
    execute(&mut bus_br, &LauncherConfig::default()).unwrap();
    assert_eq!(bus_br.launched_apps, vec![String::from("browser")]);

    let mut bus_lite = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "lite"),
        ("submit", NODE_QUERY, "lite"),
    ]);
    bus_lite.linux_apps_tsv =
        String::from("firefox\tFirefox Web Browser\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n");
    execute(&mut bus_lite, &LauncherConfig::default()).unwrap();
    assert_eq!(
        bus_lite.launched_apps,
        vec![String::from("browser-fallback")]
    );
    assert!(bus_lite.last_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("icon")
            && c.get("icon_id").and_then(Value::as_u64)
                == Some(u64::from(rustic_sdk::ui_kit::icon::BROWSER))
    }));
}

#[test]
fn spotlight_discovers_linux_apps_dedupes_firefox_and_launches() {
    let tsv = "firefox\tFirefox Web Browser\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n\
               gimp\tGNU Image Manipulation\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
               notepad\tNotepad\tnotepad.exe\twindows\tnotepad\tUtility\n";
    let mut bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "gimp"),
        ("submit", NODE_QUERY, "gimp"),
    ]);
    bus.linux_apps_tsv = String::from(tsv);
    execute(&mut bus, &LauncherConfig::default()).unwrap();
    assert_eq!(
        bus.launched_linux_apps,
        vec![(String::from("gimp"), String::new(), String::from("linux"))]
    );
    assert!(bus.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "[Linux]")
    }));

    let parsed = parse_linux_apps_tsv(tsv);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "gimp");

    let mut legacy_bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "firefox"),
        ("submit", NODE_QUERY, "firefox"),
    ]);
    legacy_bus.apps_list_err = Some(RBusError::Denied);
    execute(&mut legacy_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(legacy_bus.launched_apps, vec![String::from("browser")]);
}

#[test]
fn spotlight_opens_url_in_firefox_and_falls_back_on_error() {
    let mut bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "https://example.com"),
        ("submit", NODE_QUERY, "https://example.com"),
    ]);
    bus.linux_apps_tsv =
        String::from("firefox\tFirefox Web Browser\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n");
    execute(&mut bus, &LauncherConfig::default()).unwrap();
    assert_eq!(
        bus.launched_linux_apps,
        vec![(
            String::from("firefox"),
            String::from("https://example.com"),
            String::from("linux"),
        )]
    );
    assert!(bus.launched_apps.is_empty());
    assert!(bus.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Open URL in Firefox"))
    }));

    let mut fb_bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "http://rustic.local/docs"),
        ("submit", NODE_QUERY, "http://rustic.local/docs"),
    ]);
    fb_bus.apps_launch_err = Some(RBusError::NotFound);
    execute(&mut fb_bus, &LauncherConfig::default()).unwrap();
    assert!(fb_bus.launched_linux_apps.is_empty());
    assert_eq!(fb_bus.launched_apps, vec![String::from("browser")]);
    assert!(fb_bus.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Open URL in Browser"))
    }));
}

#[test]
fn spotlight_discovers_windows_apps_renders_win_badge_and_launches() {
    let tsv = "firefox\tFirefox Web Browser\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n\
               gimp\tGNU Image Manipulation\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
               notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
               putty\tPuTTY SSH\tputty.exe\twindows\tputty\tNetwork\n\
               other\tOther OS\t/bin/other\tplan9\tother\tUtility\n";
    let parsed = parse_guest_apps_tsv(tsv);
    assert_eq!(parsed.len(), 3);
    assert!(parsed.iter().any(|a| a.id == "gimp" && a.domain == "linux"));
    assert!(
        parsed
            .iter()
            .any(|a| a.id == "notepadpp" && a.domain == "windows")
    );
    assert!(
        parsed
            .iter()
            .any(|a| a.id == "putty" && a.domain == "windows")
    );

    let mut bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "notepadpp"),
        ("submit", NODE_QUERY, "notepadpp"),
    ]);
    bus.linux_apps_tsv = String::from(tsv);
    execute(&mut bus, &LauncherConfig::default()).unwrap();
    assert_eq!(
        bus.launched_linux_apps,
        vec![(
            String::from("notepadpp"),
            String::new(),
            String::from("windows"),
        )]
    );
    assert!(bus.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "[Win]")
    }));

    let mut wine_bus = MockLauncherBus::with_events([
        ("set_value", NODE_QUERY, "wine"),
        ("submit", NODE_QUERY, "wine"),
    ]);
    wine_bus.linux_apps_tsv = String::from(tsv);
    execute(&mut wine_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(wine_bus.launched_linux_apps.len(), 1);
    assert_eq!(wine_bus.launched_linux_apps[0].2, "windows");
}

#[test]
fn spotlight_dismisses_on_window_blur_scrolls_pages_and_keeps_single_query_focus() {
    let mut blur_bus = MockLauncherBus::with_events([("window_blur", 0, "")]);
    execute(&mut blur_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(blur_bus.closes, 1);
    assert!(blur_bus.launched_apps.is_empty());

    let mut bus = MockLauncherBus::with_events([
        ("click", NODE_CAT_BASE + 1, ""),
        ("click", NODE_CAT_BASE, ""),
        ("scroll", 0, "-1"),
    ]);
    let cfg = LauncherConfig {
        max_idle_polls: 1,
        ..LauncherConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(bus.scene_pushes, 2);
    let focused_ids: Vec<u64> = bus
        .last_nodes
        .iter()
        .filter(|n| n.get("focused").and_then(Value::as_bool) == Some(true))
        .filter_map(|n| n.get("id").and_then(Value::as_u64))
        .collect();
    assert_eq!(
        focused_ids,
        vec![NODE_QUERY],
        "only SpotlightQuery may declare focused: true"
    );
    assert!(bus.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.starts_with("2/"))
    }));
}
