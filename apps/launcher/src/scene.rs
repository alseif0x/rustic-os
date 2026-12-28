// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Spotlight command palette renderer for `/bin/launcher.elf`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        BadgeTone, ButtonStyle, FAMILY_SANS, SHADOW_FLOATING, SceneBuilder, WEIGHT_BOLD,
        WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
    },
};

use crate::app::{
    LauncherState, NODE_BTN_CLOSE, NODE_BTN_LAUNCH, NODE_HEADING, NODE_QUERY, NODE_RESULT_BASE,
    NODE_STATUS, ResultTarget, SearchResult,
};

fn fit_line(text: &str, max_px: u64, px_size: u16) -> String {
    let char_w = ((u64::from(px_size) * 58) / 100).max(6);
    let max_chars = (max_px / char_w) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn result_icon(item: &SearchResult) -> u16 {
    match &item.target {
        ResultTarget::App(id) => match id.as_str() {
            "terminal" => icon::TERMINAL,
            "browser" | "browser-fallback" => icon::BROWSER,
            "files" => icon::FILES,
            "editor" => icon::EDITOR,
            "sysmon" => icon::SYSMON,
            "settings" => icon::SETTINGS,
            "store" => icon::STORE,
            "ai" => icon::COPILOT,
            "guard" => icon::SHIELD_CHECK,
            "hwdiag" => icon::HWDIAG,
            "inspector" => icon::INSPECTOR,
            "install-gui" => icon::INSTALLER,
            "demo3d" => icon::BOLT,
            _ => icon::HEX_LOGO,
        },
        ResultTarget::LinuxApp(id)
        | ResultTarget::WindowsApp(id)
        | ResultTarget::MacOsApp(id)
        | ResultTarget::AndroidApp(id)
        | ResultTarget::IosApp(id) => {
            if id.contains("term") || id.contains("putty") {
                icon::TERMINAL
            } else if id.contains("code") || id.contains("ide") {
                icon::CODE
            } else if id.contains("browser") || id.contains("chrom") || id.contains("fennec") {
                icon::BROWSER
            } else if id.contains("edit") || id.contains("vim") || id.contains("notepad") {
                icon::EDITOR
            } else {
                icon::PACKAGE
            }
        }
        ResultTarget::OpenUrl(_) => icon::BROWSER,
        ResultTarget::File(path) => {
            if item.badge == "PKG" {
                icon::PACKAGE
            } else if path.ends_with(".rs")
                || path.ends_with(".c")
                || path.ends_with(".py")
                || path.ends_with(".html")
                || path.ends_with(".js")
            {
                icon::CODE
            } else {
                icon::FILE
            }
        }
    }
}

fn result_shortcut_or_badge(item: &SearchResult) -> (&'static str, BadgeTone) {
    match &item.target {
        ResultTarget::App(id) => match id.as_str() {
            "terminal" => ("Ctrl+Alt+T", BadgeTone::Neutral),
            "browser" => ("Super+B", BadgeTone::Neutral),
            "browser-fallback" => ("LITE", BadgeTone::Neutral),
            "files" => ("Super+E", BadgeTone::Neutral),
            "settings" => ("Super+I", BadgeTone::Neutral),
            "store" => ("Super+S", BadgeTone::Neutral),
            "ai" => ("Super+A", BadgeTone::Accent),
            _ => ("APP", BadgeTone::Accent),
        },
        ResultTarget::LinuxApp(_) => ("[Linux]", BadgeTone::Info),
        ResultTarget::WindowsApp(_) => ("[Win]", BadgeTone::Warning),
        ResultTarget::MacOsApp(_) => ("[MAC]", BadgeTone::Accent),
        ResultTarget::AndroidApp(_) => ("[AND]", BadgeTone::Success),
        ResultTarget::IosApp(_) => ("[iOS]", BadgeTone::Accent),
        ResultTarget::OpenUrl(_) => ("URL", BadgeTone::Accent),
        ResultTarget::File(_) => match item.badge {
            "PKG" => ("PKG", BadgeTone::Success),
            "IDX" => ("IDX", BadgeTone::Info),
            _ => ("FILE", BadgeTone::Neutral),
        },
    }
}

pub fn build_scene(state: &LauncherState, win_w: u64, win_h: u64) -> (Vec<Value>, Vec<Value>) {
    // Frameless overlay exposes full `(win_w, win_h)` client coordinates.
    let cw = win_w.max(440);
    let ch = win_h.max(300);
    let pal = state.shell_theme.palette();

    let mut sb = SceneBuilder::new();

    // Floating rounded Spotlight surface with drop shadow & accent focus border.
    sb.shadow(0, 0, cw, ch, 16, SHADOW_FLOATING);
    sb.rounded_rect(0, 0, cw, ch, 16, pal.bg_surface);
    sb.rounded_border(0, 0, cw, ch, 16, 2, pal.accent);

    // Compact top eyebrow header (no duplicate window titlebar).
    sb.icon(16, 12, 16, icon::HEX_LOGO, pal.accent);
    sb.text_px(
        38,
        13,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        "Spotlight",
    );
    let hint = "Super+Space · Ctrl+K";
    let hint_w = (hint.len() as u64) * 7;
    sb.text_px(
        cw.saturating_sub(hint_w + 18),
        14,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_muted,
        hint,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "SpotlightHeading",
        "Spotlight — Apps, Packages & Files",
        "",
        false,
        (16, 10, cw.saturating_sub(32), 20),
        &[],
    );

    // Rounded search bar with `icon::SEARCH` + Open + Esc pills.
    let bar_y = 36u64;
    let bar_h = 38u64;
    let close_w = 54u64;
    let launch_w = 68u64;
    let close_x = cw.saturating_sub(close_w + 16);
    let launch_x = close_x.saturating_sub(launch_w + 8);
    let query_x = 16u64;
    let query_w = launch_x.saturating_sub(query_x + 8).max(180);

    sb.rounded_rect(query_x, bar_y, query_w, bar_h, 10, pal.bg_input);
    sb.rounded_border(query_x, bar_y, query_w, bar_h, 10, 2, pal.accent);
    sb.icon(query_x + 12, bar_y + 11, 16, icon::SEARCH, pal.accent);

    let (display_q, q_col) = if state.query.is_empty() {
        (
            fit_line(
                "Search apps, installed packages, or files...",
                query_w.saturating_sub(44),
                14,
            ),
            pal.text_muted,
        )
    } else {
        let mut with_caret = state.query.clone();
        with_caret.push('|');
        (
            fit_line(&with_caret, query_w.saturating_sub(44), 14),
            pal.text_primary,
        )
    };
    sb.text_px(
        query_x + 36,
        center_text_y(bar_y, bar_h, 14),
        14,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        q_col,
        &display_q,
    );
    sb.push_node(
        NODE_QUERY,
        "text_input",
        "SpotlightQuery",
        "",
        &state.query,
        true,
        (query_x, bar_y, query_w, bar_h),
        &["focus", "click", "set_value", "submit"],
    );

    sb.button(
        NODE_BTN_LAUNCH,
        "LaunchTop",
        "Open",
        ButtonStyle::Primary,
        launch_x,
        bar_y,
        launch_w,
        bar_h,
        &pal,
    );
    sb.button(
        NODE_BTN_CLOSE,
        "CloseSpotlight",
        "Esc",
        ButtonStyle::Ghost,
        close_x,
        bar_y,
        close_w,
        bar_h,
        &pal,
    );

    sb.divider(&pal, 16, 82, cw.saturating_sub(32));

    // Rounded result rows with per-app vector icons and right shortcut badges.
    let status_h = 30u64;
    let status_y = ch.saturating_sub(status_h);
    let row_y0 = 90u64;
    let row_h = 34u64;
    let row_stride = 36u64;
    let row_x = 16u64;
    let row_w = cw.saturating_sub(32);
    let max_rows = (status_y.saturating_sub(row_y0 + 6) / row_stride) as usize;

    for (idx, item) in state.results.iter().take(max_rows).enumerate() {
        let ry = row_y0 + (idx as u64) * row_stride;
        let is_sel = idx == state.selected;
        if is_sel {
            sb.rounded_rect(row_x, ry, row_w, row_h, 10, pal.accent_soft);
            sb.rounded_border(row_x, ry, row_w, row_h, 10, 1, pal.accent);
        } else if idx % 2 == 1 {
            sb.rounded_rect(row_x, ry, row_w, row_h, 10, pal.bg_row_alt);
        }

        let ico = result_icon(item);
        let icon_fg = if is_sel {
            pal.accent
        } else {
            pal.text_secondary
        };
        sb.icon(row_x + 10, ry + 8, 18, ico, icon_fg);

        let (right_lbl, right_tone) = result_shortcut_or_badge(item);
        let badge_w = ((right_lbl.len() as u64) * 8 + 18).clamp(46, 100);
        let badge_x = row_x + row_w.saturating_sub(badge_w + 8);
        sb.badge(right_lbl, right_tone, badge_x, ry + 7, badge_w, 20, &pal);

        let text_max = badge_x.saturating_sub(row_x + 44);
        let label_line = format!("{}  ·  {}", item.label, item.detail);
        let shown = fit_line(&label_line, text_max, 13);
        sb.text_px(
            row_x + 36,
            center_text_y(ry, row_h, 13),
            13,
            if is_sel { WEIGHT_BOLD } else { WEIGHT_MEDIUM },
            FAMILY_SANS,
            if is_sel {
                pal.text_primary
            } else {
                pal.text_secondary
            },
            &shown,
        );

        let nid = NODE_RESULT_BASE + idx as u64;
        sb.push_node(
            nid,
            "button",
            &format!("Result:{}:{}", item.badge, item.label),
            &label_line,
            "",
            is_sel,
            (row_x, ry, row_w, row_h),
            &["focus", "click"],
        );
    }

    // Compact footer status bar.
    sb.divider(&pal, 16, status_y, cw.saturating_sub(32));
    let status_fit = fit_line(&state.status_line, cw.saturating_sub(32), 11);
    sb.text_px(
        16,
        center_text_y(status_y, status_h, 11),
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &status_fit,
    );
    sb.push_node(
        NODE_STATUS,
        "status_bar",
        "SpotlightStatus",
        &state.status_line,
        "",
        false,
        (16, status_y, cw.saturating_sub(32), status_h),
        &[],
    );

    sb.finish("Spotlight", cw, ch)
}

#[cfg(test)]
mod tests {
    use alloc::{collections::VecDeque, string::String, vec, vec::Vec};
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

    use crate::app::{LauncherBus, LauncherConfig, NODE_QUERY, execute, parse_guest_apps_tsv};

    struct MockMacLauncherBus {
        events: VecDeque<(&'static str, u64, &'static str)>,
        apps_tsv: String,
        launched: Vec<(String, String)>,
        last_nodes: Vec<Value>,
        last_cmds: Vec<Value>,
    }

    impl MockMacLauncherBus {
        fn new(tsv: &str, events: impl Into<VecDeque<(&'static str, u64, &'static str)>>) -> Self {
            Self {
                events: events.into(),
                apps_tsv: String::from(tsv),
                launched: Vec::new(),
                last_nodes: Vec::new(),
                last_cmds: Vec::new(),
            }
        }
    }

    impl LauncherBus for MockMacLauncherBus {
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
                ("ui", "open") => ok(Value::Map(vec![(
                    String::from("window_id"),
                    Value::U64(11),
                )])),
                ("ui", "set_scene") => {
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        self.last_nodes = nodes.clone();
                    }
                    if let Some(Value::List(cmds)) = req.arg("cmds") {
                        assert!(cmds.len() < 160, "launcher cmds bloated: {}", cmds.len());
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
                ("apps", "list") => {
                    let count = self
                        .apps_tsv
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count() as u64;
                    ok(Value::Map(vec![
                        (String::from("count"), Value::U64(count)),
                        (String::from("apps"), Value::Str(self.apps_tsv.clone())),
                        (String::from("procs"), Value::Str(String::new())),
                    ]))
                }
                ("apps", "launch") => {
                    let app_id = req.arg("app_id").and_then(Value::as_str).unwrap_or("");
                    let domain = req.arg("domain").and_then(Value::as_str).unwrap_or("linux");
                    self.launched
                        .push((String::from(app_id), String::from(domain)));
                    ok(Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("queued"), Value::Bool(true)),
                        (String::from("request_id"), Value::U64(1)),
                        (String::from("app_id"), Value::Str(String::from(app_id))),
                        (String::from("domain"), Value::Str(String::from(domain))),
                    ]))
                }
                _ => ok(Value::Map(Vec::new())),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn spotlight_discovers_macos_apps_by_name_and_keywords_and_launches() {
        let tsv = "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                   notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                   demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                   machcli\tMach CLI\t/var/apps/mac/machcli/bin/machcli\tmacos\tmachcli\t\n\
                   demotool\tDuplicate Demo\t/dup\tmacos\tdup\tUtility\n\
                   other\tOther OS\t/bin/other\tplan9\tother\tUtility\n";

        let parsed = parse_guest_apps_tsv(tsv);
        assert_eq!(parsed.len(), 4);
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "demotool" && a.domain == "macos")
        );
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "machcli" && a.domain == "macos")
        );

        // Match by name -> renders [MAC] badge pill + Result:MAC:Demo Tool and launches domain="macos".
        let mut by_name = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "demotool"),
                ("submit", NODE_QUERY, "demotool"),
            ],
        );
        execute(&mut by_name, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_name.launched,
            vec![(String::from("demotool"), String::from("macos"))]
        );
        assert!(by_name.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "[MAC]")
        }));
        assert!(
            by_name
                .last_nodes
                .iter()
                .any(|n| { n.get("name").and_then(Value::as_str) == Some("Result:MAC:Demo Tool") })
        );

        // Empty categories formats detail as "macOS App (<id>)".
        let mut by_empty_cat = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "machcli"),
                ("submit", NODE_QUERY, "machcli"),
            ],
        );
        execute(&mut by_empty_cat, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_empty_cat.launched,
            vec![(String::from("machcli"), String::from("macos"))]
        );
        assert!(by_empty_cat.last_nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("macOS App (machcli)"))
        }));

        // Match by domain keywords: "darling", "macos", "darwin", and "mac".
        for kw in ["darling", "macos", "darwin", "mac"] {
            let mut kw_bus = MockMacLauncherBus::new(
                tsv,
                [("set_value", NODE_QUERY, kw), ("submit", NODE_QUERY, kw)],
            );
            execute(&mut kw_bus, &LauncherConfig::default()).unwrap();
            assert_eq!(
                kw_bus.launched.len(),
                1,
                "keyword `{kw}` should match a macOS app"
            );
            assert_eq!(kw_bus.launched[0].1, "macos");
        }
    }

    #[test]
    fn spotlight_discovers_android_apps_by_name_and_keywords_and_launches() {
        let tsv = "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                   notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                   demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                   org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tStore\n\
                   org.mozilla.fennec_fdroid\tFennec Browser\t/usr/bin/waydroid\tandroid\tfen\t\n\
                   org.fdroid.fdroid\tDuplicate F-Droid\t/dup\tandroid\tdup\tStore\n\
                   other\tOther OS\t/bin/other\tplan9\tother\tUtility\n";

        let parsed = parse_guest_apps_tsv(tsv);
        assert_eq!(parsed.len(), 5);
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "org.fdroid.fdroid" && a.domain == "android")
        );
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "org.mozilla.fennec_fdroid" && a.domain == "android")
        );

        // Match by name -> renders [AND] badge pill + Result:AND:F-Droid and launches domain="android".
        let mut by_name = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "F-Droid"),
                ("submit", NODE_QUERY, "F-Droid"),
            ],
        );
        execute(&mut by_name, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_name.launched,
            vec![(String::from("org.fdroid.fdroid"), String::from("android"))]
        );
        assert!(by_name.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "[AND]")
        }));
        assert!(
            by_name
                .last_nodes
                .iter()
                .any(|n| n.get("name").and_then(Value::as_str) == Some("Result:AND:F-Droid"))
        );

        // Empty categories formats detail as "Android App (<id>)".
        let mut by_empty_cat = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "fennec"),
                ("submit", NODE_QUERY, "fennec"),
            ],
        );
        execute(&mut by_empty_cat, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_empty_cat.launched,
            vec![(
                String::from("org.mozilla.fennec_fdroid"),
                String::from("android"),
            )]
        );
        assert!(by_empty_cat.last_nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Android App (org.mozilla.fennec_fdroid)"))
        }));

        // Match by domain keywords: "android", "waydroid", "apk", and "xapk".
        for kw in ["android", "waydroid", "apk", "xapk"] {
            let mut kw_bus = MockMacLauncherBus::new(
                tsv,
                [("set_value", NODE_QUERY, kw), ("submit", NODE_QUERY, kw)],
            );
            execute(&mut kw_bus, &LauncherConfig::default()).unwrap();
            assert_eq!(
                kw_bus.launched.len(),
                1,
                "keyword `{kw}` should match an Android app"
            );
            assert_eq!(kw_bus.launched[0].1, "android");
        }
    }

    #[test]
    fn spotlight_discovers_ios_apps_by_name_and_keywords_and_launches() {
        let tsv = "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                   notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                   demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                   org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tStore\n\
                   monkeyball\tSuper Monkey Ball\t/usr/bin/touchhle\tios\tmonkeyball\tGame\n\
                   com.example.sim\tSim Lab\t/usr/bin/darling\tios\tsimlab\t\n\
                   monkeyball\tDuplicate Monkey Ball\t/dup\tios\tdup\tGame\n\
                   other\tOther OS\t/bin/other\tplan9\tother\tUtility\n";

        let parsed = parse_guest_apps_tsv(tsv);
        assert_eq!(parsed.len(), 6);
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "monkeyball" && a.domain == "ios")
        );
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "com.example.sim" && a.domain == "ios")
        );

        // Match by name -> renders [iOS] badge pill + Result:IOS:Super Monkey Ball and launches domain="ios".
        let mut by_name = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "Monkey Ball"),
                ("submit", NODE_QUERY, "Monkey Ball"),
            ],
        );
        execute(&mut by_name, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_name.launched,
            vec![(String::from("monkeyball"), String::from("ios"))]
        );
        assert!(by_name.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "[iOS]")
        }));
        assert!(by_name.last_nodes.iter().any(|n| {
            n.get("name").and_then(Value::as_str) == Some("Result:IOS:Super Monkey Ball")
        }));

        // Empty categories formats detail as "iOS App (<id>)".
        let mut by_empty_cat = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "Sim Lab"),
                ("submit", NODE_QUERY, "Sim Lab"),
            ],
        );
        execute(&mut by_empty_cat, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_empty_cat.launched,
            vec![(String::from("com.example.sim"), String::from("ios"))]
        );
        assert!(by_empty_cat.last_nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("iOS App (com.example.sim)"))
        }));

        // Match by domain keywords: "ios", "ipa", and "touchhle".
        for kw in ["ios", "ipa", "touchhle"] {
            let mut kw_bus = MockMacLauncherBus::new(
                tsv,
                [("set_value", NODE_QUERY, kw), ("submit", NODE_QUERY, kw)],
            );
            execute(&mut kw_bus, &LauncherConfig::default()).unwrap();
            assert_eq!(
                kw_bus.launched.len(),
                1,
                "keyword `{kw}` should match an iOS app"
            );
            assert_eq!(kw_bus.launched[0].1, "ios");
        }
    }
}
