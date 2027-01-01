// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 tests for RusticOS Launcher (Walker/Spotlight redesign, fuzzy search,
//! inline calculator, quick system commands, TextFieldState editing, and clipped scroll).

use super::*;
use alloc::collections::VecDeque;
use rustic_sdk::ui_kit::{AccentKind, ThemePack};

struct V6MockBus {
    events: VecDeque<(&'static str, u64, &'static str)>,
    clipboard: String,
    clipboard_sets: Vec<String>,
    launched_apps: Vec<String>,
    opened_files: Vec<String>,
    locked_sessions: usize,
    power_actions: Vec<String>,
    theme_packs_set: Vec<String>,
    backlight_levels: Vec<u64>,
    screenshots: usize,
    reject_settings_colon: bool,
    extra_files: Vec<String>,
    resized_sizes: Vec<(u64, u64)>,
    last_nodes: Vec<Value>,
    last_cmds: Vec<Value>,
    shell_config_reads: usize,
    scenes_pushed: usize,
}

impl V6MockBus {
    fn new(events: impl Into<VecDeque<(&'static str, u64, &'static str)>>) -> Self {
        Self {
            events: events.into(),
            clipboard: String::from("1280 * 2"),
            clipboard_sets: Vec::new(),
            launched_apps: Vec::new(),
            opened_files: Vec::new(),
            locked_sessions: 0,
            power_actions: Vec::new(),
            theme_packs_set: Vec::new(),
            backlight_levels: Vec::new(),
            screenshots: 0,
            reject_settings_colon: false,
            extra_files: Vec::new(),
            resized_sizes: Vec::new(),
            last_nodes: Vec::new(),
            last_cmds: Vec::new(),
            shell_config_reads: 0,
            scenes_pushed: 0,
        }
    }
}

impl LauncherBus for V6MockBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let ok = |payload: Value| {
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        };
        let err = |e: RBusError| {
            Ok(CallResponse {
                status: Err(e),
                new_version: None,
                payload: Value::Null,
                audit_seq: 1,
            })
        };
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => {
                self.shell_config_reads += 1;
                ok(Value::Map(vec![
                    (
                        String::from("theme_pack"),
                        Value::Str(String::from("obsidian")),
                    ),
                    (String::from("accent"), Value::Str(String::from("azure"))),
                ]))
            }
            ("ui", "set_shell_config") => {
                if let Some(tp) = req.arg("theme_pack").and_then(Value::as_str) {
                    self.theme_packs_set.push(String::from(tp));
                }
                ok(Value::Map(Vec::new()))
            }
            ("ui", "open") => ok(Value::Map(vec![(
                String::from("window_id"),
                Value::U64(42),
            )])),
            ("ui", "resize") => {
                let w = req.arg("w").and_then(Value::as_u64).unwrap_or(0);
                let h = req.arg("h").and_then(Value::as_u64).unwrap_or(0);
                self.resized_sizes.push((w, h));
                ok(Value::Map(vec![
                    (String::from("w"), Value::U64(w)),
                    (String::from("h"), Value::U64(h)),
                ]))
            }
            ("ui", "set_scene") => {
                self.scenes_pushed += 1;
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_nodes = nodes.clone();
                }
                if let Some(Value::List(cmds)) = req.arg("cmds") {
                    assert!(cmds.len() < 160, "launcher v6 cmds bloated: {}", cmds.len());
                    self.last_cmds = cmds.clone();
                }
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
            ("ui", "clipboard_get") => ok(Value::Map(vec![(
                String::from("text"),
                Value::Str(self.clipboard.clone()),
            )])),
            ("ui", "clipboard_set") => {
                let txt = req.arg("text").and_then(Value::as_str).unwrap_or("");
                self.clipboard = String::from(txt);
                self.clipboard_sets.push(String::from(txt));
                ok(Value::Map(vec![(
                    String::from("bytes"),
                    Value::U64(txt.len() as u64),
                )]))
            }
            ("ui", "screenshot") => {
                self.screenshots += 1;
                ok(Value::Map(vec![(
                    String::from("path"),
                    Value::Str(String::from("/home/joe/Pictures/screenshot-1.png")),
                )]))
            }
            ("session", "status") => ok(Value::Map(vec![
                (String::from("theme"), Value::Str(String::from("dark"))),
                (String::from("home"), Value::Str(String::from("/home/joe"))),
            ])),
            ("session", "lock") => {
                self.locked_sessions += 1;
                ok(Value::Map(Vec::new()))
            }
            ("sys", "power") => {
                if let Some(a) = req.arg("action").and_then(Value::as_str) {
                    self.power_actions.push(String::from(a));
                }
                ok(Value::Map(vec![(
                    String::from("accepted"),
                    Value::Bool(true),
                )]))
            }
            ("sys", "backlight") => {
                if let Some(lvl) = req.arg("level").and_then(Value::as_u64) {
                    self.backlight_levels.push(lvl);
                }
                ok(Value::Map(vec![(
                    String::from("accepted"),
                    Value::Bool(true),
                )]))
            }
            ("sys", "launch_app") => {
                let app = req.arg("app").and_then(Value::as_str).unwrap_or("");
                if self.reject_settings_colon && app.starts_with("settings:") {
                    return err(RBusError::Invalid);
                }
                self.launched_apps.push(String::from(app));
                ok(Value::Map(vec![(
                    String::from("queued"),
                    Value::Bool(true),
                )]))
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
            ("vfs", "list") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let mut entries = Vec::new();
                if path == "/home/joe" {
                    for name in ["roadmap.md", "notes_v6.txt"] {
                        entries.push(Value::Map(vec![
                            (String::from("kind"), Value::Str(String::from("file"))),
                            (String::from("name"), Value::Str(String::from(name))),
                        ]));
                    }
                } else if path == "/work" {
                    for name in &self.extra_files {
                        entries.push(Value::Map(vec![
                            (String::from("kind"), Value::Str(String::from("file"))),
                            (String::from("name"), Value::Str(name.clone())),
                        ]));
                    }
                }
                ok(Value::Map(vec![(
                    String::from("entries"),
                    Value::List(entries),
                )]))
            }
            _ => ok(Value::Map(Vec::new())),
        }
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn fuzzy_search_ranks_subsequence_abbreviations_and_files() {
    for (query, expected_app) in [
        ("set", "settings"),
        ("trm", "terminal"),
        ("brw", "browser"),
        ("fls", "files"),
    ] {
        let mut bus = V6MockBus::new([
            ("set_value", NODE_QUERY, query),
            ("key", NODE_QUERY, "Enter"),
        ]);
        execute(&mut bus, &LauncherConfig::default()).unwrap();
        assert_eq!(
            bus.launched_apps,
            vec![String::from(expected_app)],
            "fuzzy query `{query}` must rank `{expected_app}` first"
        );
    }

    // Fuzzy subsequence matching across /home files ("rmd" -> roadmap.md).
    let mut file_bus = V6MockBus::new([
        ("set_value", NODE_QUERY, "rmd"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    execute(&mut file_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(
        file_bus.opened_files,
        vec![String::from("/home/joe/roadmap.md")]
    );
}

#[test]
fn inline_calculator_evaluates_expressions_and_copies_to_clipboard_on_enter() {
    for (expr, expected) in [
        ("= 1280 * 2", "2560"),
        ("1280*2", "2560"),
        ("= (100 + 25) / 5", "25"),
        ("= 2^10", "1024"),
        ("= 0xff + 1", "256"),
    ] {
        let mut bus = V6MockBus::new([
            ("set_value", NODE_QUERY, expr),
            ("key", NODE_QUERY, "Enter"),
        ]);
        let cfg = LauncherConfig {
            max_idle_polls: 1,
            ..LauncherConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(
            bus.clipboard_sets,
            vec![String::from(expected)],
            "calculator expr `{expr}` must copy `{expected}` via ui.clipboard_set"
        );
        let expected_card = format!("= {expected}");
        assert!(
            bus.last_cmds.iter().any(|c| {
                c.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t == expected_card)
            }),
            "expected calc card `{expected_card}` in scene"
        );
        let expected_status = format!("Copied {expected}");
        assert!(
            bus.last_cmds.iter().any(|c| {
                c.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t == expected_status)
            }),
            "expected status `{expected_status}` after Enter"
        );
    }
}

#[test]
fn quick_system_commands_execute_over_rbus() {
    // lock -> session.lock
    let mut lock_bus = V6MockBus::new([
        ("set_value", NODE_QUERY, "lock"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    execute(&mut lock_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(lock_bus.locked_sessions, 1);

    // reboot -> sys.power(reboot)
    let mut reboot_bus = V6MockBus::new([
        ("set_value", NODE_QUERY, "reboot"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    execute(&mut reboot_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(reboot_bus.power_actions, vec![String::from("reboot")]);

    // poweroff & shutdown -> sys.power(poweroff)
    for kw in ["poweroff", "shutdown"] {
        let mut pwr_bus =
            V6MockBus::new([("set_value", NODE_QUERY, kw), ("key", NODE_QUERY, "Enter")]);
        execute(&mut pwr_bus, &LauncherConfig::default()).unwrap();
        assert_eq!(pwr_bus.power_actions, vec![String::from("poweroff")]);
    }

    // theme <pack> -> ui.set_shell_config(theme_pack=...)
    for (q, expected) in [
        ("theme obsidian", "obsidian"),
        ("theme alabaster", "alabaster"),
        ("theme tokyo-night", "tokyo-night"),
        ("theme catppuccin", "catppuccin"),
        ("theme nord", "nord"),
    ] {
        let mut th_bus =
            V6MockBus::new([("set_value", NODE_QUERY, q), ("key", NODE_QUERY, "Enter")]);
        execute(&mut th_bus, &LauncherConfig::default()).unwrap();
        assert_eq!(th_bus.theme_packs_set, vec![String::from(expected)]);
    }

    // brightness 70 -> sys.backlight(70); brightness 10 -> clamped to hardware floor 15.
    let mut br70 = V6MockBus::new([
        ("set_value", NODE_QUERY, "brightness 70"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    execute(&mut br70, &LauncherConfig::default()).unwrap();
    assert_eq!(br70.backlight_levels, vec![70]);

    let mut br10 = V6MockBus::new([
        ("set_value", NODE_QUERY, "brightness 10"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    execute(&mut br10, &LauncherConfig::default()).unwrap();
    assert_eq!(br10.backlight_levels, vec![15]);

    // screenshot -> ui.screenshot
    let mut shot_bus = V6MockBus::new([
        ("set_value", NODE_QUERY, "screenshot"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    execute(&mut shot_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(shot_bus.screenshots, 1);

    // wifi, bluetooth, updates deep-links + broker fallback when `settings:<tab>` is rejected.
    for (q, expected_deep, expected_fallback) in [
        ("wifi", "settings:wifi", "settings"),
        ("bluetooth", "settings:bluetooth", "settings"),
        ("updates", "settings:updates", "store"),
    ] {
        let mut deep_bus =
            V6MockBus::new([("set_value", NODE_QUERY, q), ("key", NODE_QUERY, "Enter")]);
        execute(&mut deep_bus, &LauncherConfig::default()).unwrap();
        assert_eq!(deep_bus.launched_apps, vec![String::from(expected_deep)]);

        let mut fb_bus =
            V6MockBus::new([("set_value", NODE_QUERY, q), ("key", NODE_QUERY, "Enter")]);
        fb_bus.reject_settings_colon = true;
        execute(&mut fb_bus, &LauncherConfig::default()).unwrap();
        assert_eq!(fb_bus.launched_apps, vec![String::from(expected_fallback)]);
    }
}

#[test]
fn query_textfield_supports_typing_clipboard_caret_and_never_draws_fake_pipe() {
    let mut bus = V6MockBus::new([
        ("text", NODE_QUERY, "="),
        ("key", NODE_QUERY, "Ctrl+V"), // pastes "1280 * 2" -> "=1280 * 2"
        ("key", NODE_QUERY, "Ctrl+A"),
        ("key", NODE_QUERY, "Ctrl+C"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    let cfg = LauncherConfig {
        max_idle_polls: 1,
        ..LauncherConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(
        bus.clipboard_sets,
        vec![String::from("=1280 * 2"), String::from("2560")]
    );
    // Zero fake '|' caret characters in rendered text commands!
    for cmd in &bus.last_cmds {
        if let Some(txt) = cmd.get("text").and_then(Value::as_str) {
            assert!(
                !txt.contains('|'),
                "v6 SearchEntry must never render fake '|' caret: {txt}"
            );
        }
    }
}

#[test]
fn v6_scene_uses_borderless_grid_tiles_clipped_scrollable_list_and_all_theme_packs() {
    let mut bus = V6MockBus::new([
        ("set_value", NODE_QUERY, "doc_"),
        ("key", NODE_QUERY, "Tab"),
        ("key", NODE_QUERY, "Down"),
        ("key", NODE_QUERY, "Down"),
        ("key", NODE_QUERY, "Down"),
        ("key", NODE_QUERY, "Down"),
        ("key", NODE_QUERY, "Down"),
        ("key", NODE_QUERY, "Down"),
        ("scroll", 0, "-1"),
    ]);
    for i in 1..=14 {
        bus.extra_files.push(format!("doc_{i:02}.md"));
    }
    let cfg = LauncherConfig {
        max_idle_polls: 1,
        ..LauncherConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();

    // List mode uses push_clip/pop_clip, text_v6, Enter hint on active row, and scrollbar when > viewport.
    assert!(
        bus.last_cmds
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip")),
        "search list must clip rows via push_clip"
    );
    assert!(
        bus.last_cmds
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip")),
        "search list must close clip via pop_clip"
    );
    assert!(
        bus.last_cmds
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_v6")),
        "launcher v6 must emit text_v6 commands"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "Enter")
        }),
        "selected list row must display subtle Enter hint"
    );

    // Grid mode across all 5 ThemePacks: ONLY 2 rounded_border commands total (outer window + search bar),
    // proving ZERO wireframe borders around tiles or category pills!
    let mut state = LauncherState::default();
    crate::query::rebuild_results(&mut bus, &mut state);
    for pack in ThemePack::ALL {
        state.shell_theme = ShellThemeSnapshot {
            dark: pack.is_dark(),
            theme_pack: pack,
            accent: AccentKind::Azure,
            ..ShellThemeSnapshot::default()
        };
        let (_nodes, cmds) = crate::scene::build_scene(&state, 700, 480);
        let border_cmds = cmds
            .iter()
            .filter(|c| c.get("kind").and_then(Value::as_str) == Some("rounded_border"))
            .count();
        assert_eq!(
            border_cmds, 2,
            "grid mode for {pack:?} must only border the outer window and search entry (0 tile wireframes), got {border_cmds}"
        );
    }
}

#[test]
fn spotlight_shrinks_modal_height_dedups_browser_fallback_and_captures_grid_tab_arrows() {
    // 1. Single-result calc query shrinks modal height via ui.resize instead of leaving 320dp void.
    let mut shrink_bus = V6MockBus::new([("set_value", NODE_QUERY, "= 1280 * 2")]);
    let cfg = LauncherConfig {
        max_idle_polls: 1,
        ..LauncherConfig::default()
    };
    execute(&mut shrink_bus, &cfg).unwrap();
    assert_eq!(
        shrink_bus.resized_sizes,
        vec![(700, crate::scene::MIN_MODAL_H)],
        "single-result Spotlight query must shrink modal window height"
    );
    let root_h = shrink_bus.last_nodes[0]
        .get("h")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        root_h,
        crate::scene::MIN_MODAL_H,
        "rendered scene height must match shrunk modal height"
    );
    // Clearing back to grid mode restores full modal height.
    let mut st = LauncherState::default();
    crate::query::rebuild_results(&mut shrink_bus, &mut st);
    assert_eq!(crate::scene::desired_modal_height(&st, 480), 480);

    // 2. Duplicate browser-fallback is omitted in search when Firefox is unavailable.
    let mut dedup_bus = V6MockBus::new([("set_value", NODE_QUERY, "browser")]);
    execute(&mut dedup_bus, &cfg).unwrap();
    let browser_result_nodes: Vec<&str> = dedup_bus
        .last_nodes
        .iter()
        .filter_map(|n| n.get("name").and_then(Value::as_str))
        .filter(|name| name.starts_with("Result:APP:") && name.contains("Browser"))
        .collect();
    assert_eq!(
        browser_result_nodes,
        vec!["Result:APP:RusticBrowser"],
        "browser-fallback must not duplicate RusticBrowser when Firefox is unavailable"
    );

    // 3. NODE_QUERY advertises tab_capture and App Grid navigates with Right/Tab/Left/Enter.
    let query_node = dedup_bus
        .last_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_QUERY))
        .expect("query node missing");
    let query_acts: Vec<&str> = query_node
        .get("actions")
        .and_then(Value::as_list)
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        query_acts.contains(&"tab_capture"),
        "SpotlightQuery must advertise tab_capture so compositor forwards Tab: {query_acts:?}"
    );

    // Grid navigation: index 0 (Terminal) -> Right (1: Browser) -> Tab (2: Files) -> Left (1: Browser) -> Enter.
    let mut nav_bus = V6MockBus::new([
        ("key", NODE_QUERY, "Right"),
        ("key", NODE_QUERY, "Tab"),
        ("key", NODE_QUERY, "Left"),
        ("key", NODE_QUERY, "Enter"),
    ]);
    execute(&mut nav_bus, &LauncherConfig::default()).unwrap();
    assert_eq!(nav_bus.launched_apps, vec![String::from("browser")]);
}

#[test]
fn launcher_syncs_theme_immediately_on_shell_config_changed() {
    let mut bus = V6MockBus::new([("shell_config_changed", 0, "")]);
    let cfg = LauncherConfig {
        max_idle_polls: 1,
        ..LauncherConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert!(
        bus.shell_config_reads >= 2 && bus.scenes_pushed >= 2,
        "shell_config_changed must immediately re-read shell_config and redraw launcher"
    );
}
