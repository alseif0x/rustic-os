// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/launcher.elf` (Spotlight).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{
        ShellThemeSnapshot, WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS, WIN_FLAG_OVERLAY,
        open_window_request, parse_shell_config, query_shell_config_request,
    },
};

use crate::scene::build_scene;

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_QUERY: u64 = 2;
pub const NODE_BTN_LAUNCH: u64 = 3;
pub const NODE_BTN_CLOSE: u64 = 4;
pub const NODE_STATUS: u64 = 5;
pub const NODE_RESULT_BASE: u64 = 20;
pub const MAX_VISIBLE_RESULTS: usize = 8;

#[derive(Clone, Copy, Debug)]
struct BuiltinApp {
    id: &'static str,
    title: &'static str,
    keywords: &'static str,
}

const BUILTIN_APPS: &[BuiltinApp] = &[
    BuiltinApp {
        id: "terminal",
        title: "Terminal",
        keywords: "terminal shell console cli bash",
    },
    BuiltinApp {
        id: "browser",
        title: "Firefox",
        keywords: "firefox mozilla browser web internet https html",
    },
    BuiltinApp {
        id: "browser-fallback",
        title: "Lite Browser (Offline)",
        keywords: "lite browser fallback offline builtin",
    },
    BuiltinApp {
        id: "files",
        title: "Files",
        keywords: "files manager explorer snapshots folders",
    },
    BuiltinApp {
        id: "editor",
        title: "Editor",
        keywords: "editor notes text code notepad",
    },
    BuiltinApp {
        id: "sysmon",
        title: "System Monitor",
        keywords: "sysmon system monitor cpu ram memory processes",
    },
    BuiltinApp {
        id: "settings",
        title: "Settings",
        keywords: "settings config theme keymap audio network users",
    },
    BuiltinApp {
        id: "store",
        title: "App Store",
        keywords: "store packages apps update install",
    },
    BuiltinApp {
        id: "ai",
        title: "AI Assistant",
        keywords: "ai assistant llm chat agent",
    },
    BuiltinApp {
        id: "guard",
        title: "Agents",
        keywords: "agents guard security approvals audit permissions missions runs",
    },
    BuiltinApp {
        id: "hwdiag",
        title: "Hardware Diagnostics",
        keywords: "hwdiag hardware cpu cpuid diagnostics selftest usb",
    },
    BuiltinApp {
        id: "inspector",
        title: "RBus Inspector",
        keywords: "inspector rbus grants audit events tree workflows",
    },
    BuiltinApp {
        id: "install-gui",
        title: "Install RusticOS",
        keywords: "install installer setup dualboot disk live",
    },
    BuiltinApp {
        id: "demo3d",
        title: "3D Demo",
        keywords: "demo3d 3d gpu virgl cube graphics",
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LauncherConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub scope: String,
    pub max_idle_polls: u64,
}

impl Default for LauncherConfig {
    fn default() -> Self {
        Self {
            x: 340,
            y: 120,
            w: 600,
            h: 420,
            scope: String::from("/work"),
            max_idle_polls: 0,
        }
    }
}

impl LauncherConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k == "scope" && v.starts_with('/') && !v.contains("..") {
                    cfg.scope = String::from(v);
                } else if let Ok(n) = v.parse::<u64>() {
                    match k {
                        "win_x" => cfg.x = n,
                        "win_y" => cfg.y = n,
                        "win_w" => cfg.w = n.clamp(440, 1200),
                        "win_h" => cfg.h = n.clamp(300, 800),
                        "max_polls" => cfg.max_idle_polls = n,
                        _ => {}
                    }
                }
            }
        }
        cfg
    }
}

pub trait LauncherBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResultTarget {
    App(String),
    File(String),
    LinuxApp(String),
    WindowsApp(String),
    MacOsApp(String),
    AndroidApp(String),
    IosApp(String),
    OpenUrl(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResult {
    pub badge: &'static str,
    pub label: String,
    pub detail: String,
    pub target: ResultTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    pub exec: String,
    pub desc: String,
    pub keywords: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxDesktopApp {
    pub id: String,
    pub name: String,
    pub exec: String,
    pub domain: String,
    pub icon: String,
    pub categories: String,
}

#[derive(Clone, Debug)]
pub struct LauncherState {
    pub theme: String,
    pub shell_theme: ShellThemeSnapshot,
    pub query: String,
    pub scope: String,
    pub user_home: String,
    pub installed_apps: Vec<InstalledApp>,
    pub linux_apps: Vec<LinuxDesktopApp>,
    pub cached_files: Vec<String>,
    pub results: Vec<SearchResult>,
    pub selected: usize,
    pub status_line: String,
}

impl LauncherState {
    fn new(scope: String) -> Self {
        Self {
            theme: String::from("dark"),
            shell_theme: ShellThemeSnapshot::default(),
            query: String::new(),
            scope,
            user_home: String::from("/home/rustic"),
            installed_apps: Vec::new(),
            linux_apps: Vec::new(),
            cached_files: Vec::new(),
            results: Vec::new(),
            selected: 0,
            status_line: String::from(
                "Type to search apps, packages & files · Enter: Launch · Esc: Close",
            ),
        }
    }
}

fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn collect_dir_files(bus: &mut impl LauncherBus, dir: &str, out: &mut Vec<String>) {
    let Ok(resp) = bus.call(&rbus_req(
        "vfs",
        "list",
        dir,
        vec![(String::from("path"), Value::Str(String::from(dir)))],
    )) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    let Some(Value::List(entries)) = resp.payload.get("entries") else {
        return;
    };
    for item in entries {
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        if kind != "file" || name.is_empty() || name.starts_with('.') {
            continue;
        }
        let full = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", dir.trim_end_matches('/'))
        };
        if !out.iter().any(|p| p == &full) {
            out.push(full);
        }
    }
}

fn pretty_app_name(stem: &str) -> String {
    let mut out = String::new();
    for word in stem.split(['-', '_']) {
        if word.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for ch in chars {
                out.push(ch);
            }
        }
    }
    if out.is_empty() {
        String::from(stem)
    } else {
        out
    }
}

/// Parses a key=value `.app` desktop entry installed under `/apps` or `/opt`.
pub fn parse_app_manifest(raw: &str, fallback_stem: &str) -> Option<InstalledApp> {
    let mut name = String::new();
    let mut exec = String::new();
    let mut desc = String::new();
    let mut keywords = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim();
            match k.trim() {
                "name" if !val.is_empty() => name = String::from(val),
                "exec" if !val.is_empty() => exec = String::from(val),
                "desc" | "description" if !val.is_empty() => desc = String::from(val),
                "keywords" if !val.is_empty() => keywords = String::from(val),
                _ => {}
            }
        }
    }
    let allowed_exec = (exec.starts_with("/apps/") || exec.starts_with("/opt/"))
        && !exec.contains("..")
        && (exec.ends_with(".elf") || exec.ends_with(".wasm"));
    if !allowed_exec {
        return None;
    }
    if name.is_empty() {
        name = pretty_app_name(fallback_stem);
    }
    if desc.is_empty() {
        desc = exec.clone();
    }
    if !keywords.is_empty() {
        keywords.push(' ');
    }
    keywords.push_str(fallback_stem);
    keywords.push(' ');
    keywords.push_str(&exec);
    Some(InstalledApp {
        name,
        exec,
        desc,
        keywords,
    })
}

fn discover_installed_apps(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let mut app_files = Vec::new();
    collect_dir_files(bus, "/apps", &mut app_files);
    collect_dir_files(bus, "/opt", &mut app_files);
    app_files.sort();

    let mut discovered: Vec<InstalledApp> = Vec::new();
    // 1. Parse explicit `.app` metadata manifests first.
    for path in &app_files {
        let Some(stem) = path.rsplit('/').next().and_then(|f| f.strip_suffix(".app")) else {
            continue;
        };
        let Ok(resp) = bus.call(&rbus_req(
            "vfs",
            "read",
            path,
            vec![(String::from("path"), Value::Str(path.clone()))],
        )) else {
            continue;
        };
        if resp.status.is_err() {
            continue;
        }
        let Some(content) = resp.payload.get("content").and_then(Value::as_str) else {
            continue;
        };
        if let Some(app) = parse_app_manifest(content, stem)
            && !discovered.iter().any(|existing| existing.exec == app.exec)
        {
            discovered.push(app);
        }
    }

    // 2. Auto-discover standalone `.elf` and `.wasm` binaries installed in `/apps` or `/opt`.
    for path in &app_files {
        let fname = path.rsplit('/').next().unwrap_or("");
        let (stem, kind_lbl) = if let Some(s) = fname.strip_suffix(".elf") {
            (s, "Native ELF App")
        } else if let Some(s) = fname.strip_suffix(".wasm") {
            (s, "WASM Sandbox App")
        } else {
            continue;
        };
        if discovered.iter().any(|existing| existing.exec == *path) {
            continue;
        }
        discovered.push(InstalledApp {
            name: pretty_app_name(stem),
            exec: path.clone(),
            desc: format!("{kind_lbl} ({path})"),
            keywords: format!("{stem} {fname} {path} package rpkg installed"),
        });
    }

    discovered.sort_by(|a, b| a.name.cmp(&b.name));
    state.installed_apps = discovered;
}

/// Parses `apps.list` TSV (`id\tname\texec\tdomain\ticon\tcategories`) into discovered Linux,
/// Windows, macOS, Android, and iOS App-Domain applications, skipping unsupported domains and
/// duplicate Linux `"firefox"`.
pub fn parse_guest_apps_tsv(tsv: &str) -> Vec<LinuxDesktopApp> {
    let mut apps: Vec<LinuxDesktopApp> = Vec::new();
    for line in tsv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            continue;
        }
        let id = cols[0].trim();
        let name = cols[1].trim();
        let exec = cols[2].trim();
        let raw_domain = cols[3].trim();
        let domain = if raw_domain.eq_ignore_ascii_case("linux") {
            "linux"
        } else if raw_domain.eq_ignore_ascii_case("windows") {
            "windows"
        } else if raw_domain.eq_ignore_ascii_case("macos") {
            "macos"
        } else if raw_domain.eq_ignore_ascii_case("android") {
            "android"
        } else if raw_domain.eq_ignore_ascii_case("ios") {
            "ios"
        } else {
            continue;
        };
        if id.is_empty()
            || name.is_empty()
            || (domain == "linux" && id.eq_ignore_ascii_case("firefox"))
            || apps
                .iter()
                .any(|a| a.domain == domain && a.id.eq_ignore_ascii_case(id))
        {
            continue;
        }
        let icon = cols.get(4).map_or("", |s| s.trim());
        let categories = cols.get(5).map_or("", |s| s.trim());
        apps.push(LinuxDesktopApp {
            id: String::from(id),
            name: String::from(name),
            exec: String::from(exec),
            domain: String::from(domain),
            icon: String::from(icon),
            categories: String::from(categories),
        });
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    apps
}

/// Parses `apps.list` TSV returning only discovered Linux `.desktop` applications.
pub fn parse_linux_apps_tsv(tsv: &str) -> Vec<LinuxDesktopApp> {
    parse_guest_apps_tsv(tsv)
        .into_iter()
        .filter(|a| a.domain == "linux")
        .collect()
}

fn discover_linux_apps(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "list",
        "service:apps",
        vec![(String::from("domain"), Value::Str(String::from("all")))],
    )) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    if let Some(tsv) = resp.payload.get("apps").and_then(Value::as_str) {
        state.linux_apps = parse_guest_apps_tsv(tsv);
    }
}

fn is_launchable_url(q: &str) -> bool {
    let has_scheme = (q.len() > 7 && q[..7].eq_ignore_ascii_case("http://"))
        || (q.len() > 8 && q[..8].eq_ignore_ascii_case("https://"));
    has_scheme && q.len() <= 512 && !q.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn sync_shell_theme(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let mut snap = ShellThemeSnapshot::default();
    let mut theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        snap = parse_shell_config(&resp.payload);
        if resp.payload.get("theme").and_then(Value::as_str).is_some() {
            theme_from_shell = true;
        }
        if let Some(layout) = resp.payload.get("layout").and_then(Value::as_str) {
            snap.layout_mode = String::from(layout);
        }
        if let Some(topbar) = resp.payload.get("topbar").and_then(Value::as_str) {
            snap.top_bar_mode = String::from(topbar);
        }
        if let Some(ctrl) = resp.payload.get("controls").and_then(Value::as_str) {
            snap.controls_side = String::from(ctrl);
        }
    }
    if !theme_from_shell {
        if let Ok(resp) = bus.call(&rbus_req("ui", "theme", "service:ui", Vec::new()))
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            state.theme = String::from(t);
            snap.dark = !t.eq_ignore_ascii_case("light");
        } else {
            snap.dark = !state.theme.eq_ignore_ascii_case("light");
        }
    } else {
        state.theme = String::from(if snap.dark { "dark" } else { "light" });
    }
    state.shell_theme = snap;
}

fn init_session_and_files(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        if let Some(t) = resp.payload.get("theme").and_then(Value::as_str) {
            state.theme = String::from(t);
        }
        if let Some(h) = resp.payload.get("home").and_then(Value::as_str)
            && h.starts_with('/')
        {
            state.user_home = String::from(h);
        }
    }
    sync_shell_theme(bus, state);
    discover_installed_apps(bus, state);
    discover_linux_apps(bus, state);
    let mut files = Vec::new();
    collect_dir_files(bus, &state.user_home, &mut files);
    let dl_dir = format!("{}/Downloads", state.user_home.trim_end_matches('/'));
    collect_dir_files(bus, &dl_dir, &mut files);
    if state.scope != state.user_home {
        collect_dir_files(bus, &state.scope, &mut files);
    }
    files.sort();
    state.cached_files = files;
}

fn rebuild_results(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let q = state.query.trim();
    let mut results = Vec::new();

    if is_launchable_url(q) {
        results.push(SearchResult {
            badge: "URL",
            label: String::from("Open URL in Firefox"),
            detail: String::from(q),
            target: ResultTarget::OpenUrl(String::from(q)),
        });
    }

    let mut primary = Vec::new();
    let mut secondary = Vec::new();

    // 1. Installed `.rpkg` applications discovered under `/apps` and `/opt` (high visibility).
    for app in &state.installed_apps {
        let primary_match = q.is_empty() || contains_ascii_ci(&app.name, q);
        let secondary_match = !primary_match
            && (contains_ascii_ci(&app.desc, q) || contains_ascii_ci(&app.keywords, q));
        if primary_match || secondary_match {
            let item = SearchResult {
                badge: "PKG",
                label: app.name.clone(),
                detail: app.desc.clone(),
                target: ResultTarget::File(app.exec.clone()),
            };
            if primary_match {
                primary.push(item);
            } else {
                secondary.push(item);
            }
        }
    }

    // 2. Built-in first-party desktop applications.
    for app in BUILTIN_APPS {
        let primary_match =
            q.is_empty() || contains_ascii_ci(app.title, q) || contains_ascii_ci(app.id, q);
        let secondary_match = !primary_match && contains_ascii_ci(app.keywords, q);
        if primary_match || secondary_match {
            let item = SearchResult {
                badge: "APP",
                label: String::from(app.title),
                detail: format!("Launch {}", app.title),
                target: ResultTarget::App(String::from(app.id)),
            };
            if primary_match {
                primary.push(item);
            } else {
                secondary.push(item);
            }
        }
    }

    // 3. Discovered Linux, Windows, macOS, Android & iOS App-Domain applications (`apps.list`).
    for app in &state.linux_apps {
        let dom = app.domain.as_str();
        let primary_match =
            q.is_empty() || contains_ascii_ci(&app.name, q) || contains_ascii_ci(&app.id, q);
        let domain_kw_match = if dom.eq_ignore_ascii_case("windows") {
            contains_ascii_ci("windows", q) || contains_ascii_ci("wine", q)
        } else if dom.eq_ignore_ascii_case("macos") {
            contains_ascii_ci("macos", q)
                || contains_ascii_ci("mac", q)
                || contains_ascii_ci("darling", q)
                || contains_ascii_ci("darwin", q)
        } else if dom.eq_ignore_ascii_case("android") {
            contains_ascii_ci("android", q)
                || contains_ascii_ci("waydroid", q)
                || contains_ascii_ci("apk", q)
                || contains_ascii_ci("xapk", q)
        } else if dom.eq_ignore_ascii_case("ios") {
            contains_ascii_ci("ios", q)
                || contains_ascii_ci("ipa", q)
                || contains_ascii_ci("touchhle", q)
        } else {
            contains_ascii_ci("linux", q)
        };
        let secondary_match = !primary_match
            && (contains_ascii_ci(&app.categories, q)
                || contains_ascii_ci(&app.exec, q)
                || domain_kw_match);
        if primary_match || secondary_match {
            let (lbl, badge, target) = if dom.eq_ignore_ascii_case("windows") {
                (
                    "Windows App",
                    "WIN",
                    ResultTarget::WindowsApp(app.id.clone()),
                )
            } else if dom.eq_ignore_ascii_case("macos") {
                ("macOS App", "MAC", ResultTarget::MacOsApp(app.id.clone()))
            } else if dom.eq_ignore_ascii_case("android") {
                (
                    "Android App",
                    "AND",
                    ResultTarget::AndroidApp(app.id.clone()),
                )
            } else if dom.eq_ignore_ascii_case("ios") {
                ("iOS App", "IOS", ResultTarget::IosApp(app.id.clone()))
            } else {
                ("Linux App", "LINUX", ResultTarget::LinuxApp(app.id.clone()))
            };
            let detail = if app.categories.is_empty() {
                format!("{lbl} ({})", app.id)
            } else {
                format!("{} ({})", app.categories, app.id)
            };
            let item = SearchResult {
                badge,
                label: app.name.clone(),
                detail,
                target,
            };
            if primary_match {
                primary.push(item);
            } else {
                secondary.push(item);
            }
        }
    }

    results.extend(primary);
    results.extend(secondary);

    // Match cached filenames in user home, Downloads, and active scope.
    for path in &state.cached_files {
        if results.len() >= MAX_VISIBLE_RESULTS {
            break;
        }
        if q.is_empty() || contains_ascii_ci(path, q) {
            let name = path.rsplit('/').next().unwrap_or(path);
            results.push(SearchResult {
                badge: "FILE",
                label: String::from(name),
                detail: path.clone(),
                target: ResultTarget::File(path.clone()),
            });
        }
    }

    // Query semantic content index when a search term is typed.
    if q.len() >= 2 && results.len() < MAX_VISIBLE_RESULTS {
        let req = rbus_req(
            "index",
            "search",
            &state.scope,
            vec![
                (String::from("path"), Value::Str(state.scope.clone())),
                (String::from("query"), Value::Str(String::from(q))),
                (String::from("limit"), Value::U64(4)),
            ],
        );
        if let Ok(resp) = bus.call(&req)
            && resp.status.is_ok()
            && let Some(Value::List(hits)) = resp.payload.get("hits")
        {
            for hit in hits {
                if results.len() >= MAX_VISIBLE_RESULTS {
                    break;
                }
                let Some(path) = hit.get("path").and_then(Value::as_str) else {
                    continue;
                };
                if results
                    .iter()
                    .any(|r| matches!(&r.target, ResultTarget::File(p) if p == path))
                {
                    continue;
                }
                let name = path.rsplit('/').next().unwrap_or(path);
                results.push(SearchResult {
                    badge: "IDX",
                    label: String::from(name),
                    detail: String::from(path),
                    target: ResultTarget::File(String::from(path)),
                });
            }
        }
    }

    results.truncate(MAX_VISIBLE_RESULTS);
    state.results = results;
    if state.selected >= state.results.len() {
        state.selected = 0;
    }
    state.status_line = if state.results.is_empty() {
        format!("No matches for '{q}' · Esc to close")
    } else {
        format!(
            "{} result(s) · Enter or click to launch",
            state.results.len()
        )
    };
}

fn activate_result(bus: &mut impl LauncherBus, target: &ResultTarget) -> bool {
    match target {
        ResultTarget::App(app_id) => {
            let req = rbus_req(
                "sys",
                "launch_app",
                "service:sys",
                vec![(String::from("app"), Value::Str(app_id.clone()))],
            );
            matches!(bus.call(&req), Ok(resp) if resp.status.is_ok())
        }
        ResultTarget::File(path) => {
            let req = rbus_req(
                "sys",
                "open_file",
                "service:sys",
                vec![(String::from("path"), Value::Str(path.clone()))],
            );
            matches!(bus.call(&req), Ok(resp) if resp.status.is_ok())
        }
        ResultTarget::LinuxApp(app_id)
        | ResultTarget::WindowsApp(app_id)
        | ResultTarget::MacOsApp(app_id)
        | ResultTarget::AndroidApp(app_id)
        | ResultTarget::IosApp(app_id) => {
            let domain = match target {
                ResultTarget::WindowsApp(_) => "windows",
                ResultTarget::MacOsApp(_) => "macos",
                ResultTarget::AndroidApp(_) => "android",
                ResultTarget::IosApp(_) => "ios",
                _ => "linux",
            };
            let req = rbus_req(
                "apps",
                "launch",
                "service:apps",
                vec![
                    (String::from("app_id"), Value::Str(app_id.clone())),
                    (String::from("domain"), Value::Str(String::from(domain))),
                ],
            );
            matches!(bus.call(&req), Ok(resp) if resp.status.is_ok())
        }
        ResultTarget::OpenUrl(url) => {
            let launch_req = rbus_req(
                "apps",
                "launch",
                "service:apps",
                vec![
                    (String::from("app_id"), Value::Str(String::from("firefox"))),
                    (String::from("url"), Value::Str(url.clone())),
                    (String::from("domain"), Value::Str(String::from("linux"))),
                ],
            );
            if matches!(bus.call(&launch_req), Ok(resp) if resp.status.is_ok()) {
                return true;
            }
            let fallback_req = rbus_req(
                "sys",
                "launch_app",
                "service:sys",
                vec![(String::from("app"), Value::Str(String::from("browser")))],
            );
            matches!(bus.call(&fallback_req), Ok(resp) if resp.status.is_ok())
        }
    }
}

fn push_scene(
    bus: &mut impl LauncherBus,
    window_id: u64,
    state: &LauncherState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(state, w, h);
    let resp = bus
        .call(&rbus_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                (String::from("window_id"), Value::U64(window_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(cmds)),
            ],
        ))
        .map_err(|_| "set_scene_ipc")?;
    if resp.status.is_err() {
        return Err("set_scene_err");
    }
    Ok(())
}

pub fn execute(bus: &mut impl LauncherBus, cfg: &LauncherConfig) -> Result<(), &'static str> {
    let mut state = LauncherState::new(cfg.scope.clone());
    init_session_and_files(bus, &mut state);
    rebuild_results(bus, &mut state);

    let open = bus
        .call(&open_window_request(
            "Spotlight",
            cfg.x,
            cfg.y,
            cfg.w,
            cfg.h,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY | WIN_FLAG_CENTERED,
        ))
        .map_err(|_| "ui_open_ipc")?;
    if open.status.is_err() {
        return Err("ui_open_err");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or("missing_window_id")?;

    let mut w = cfg.w;
    let mut h = cfg.h;
    push_scene(bus, window_id, &state, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let poll = bus
            .call(&rbus_req(
                "ui",
                "poll_event",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ))
            .map_err(|_| "poll_ipc")?;
        if poll.status.is_err() {
            break;
        }
        let has_event = poll
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            idle_polls = idle_polls.saturating_add(1);
            if cfg.max_idle_polls > 0 && idle_polls >= cfg.max_idle_polls {
                let _ = bus.call(&rbus_req(
                    "ui",
                    "close",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ));
                break;
            }
            bus.sleep_briefly();
            continue;
        }
        idle_polls = 0;

        let action = poll
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let node_id = poll
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let arg = poll
            .payload
            .get("arg")
            .and_then(Value::as_str)
            .unwrap_or("");

        if action == "close"
            || (action == "key" && arg == "Escape")
            || (action == "click" && node_id == NODE_BTN_CLOSE)
        {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }

        let mut should_close = false;
        let mut dirty = false;

        match action {
            "resize" => {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    w = nw.clamp(440, 1200);
                    h = nh.clamp(300, 800);
                    dirty = true;
                }
            }
            "set_value" if node_id == NODE_QUERY => {
                state.query = String::from(arg);
                state.selected = 0;
                rebuild_results(bus, &mut state);
                dirty = true;
            }
            "submit" if node_id == NODE_QUERY => {
                if !arg.is_empty() && arg != state.query {
                    state.query = String::from(arg);
                    rebuild_results(bus, &mut state);
                }
                if let Some(item) = state.results.get(state.selected) {
                    let target = item.target.clone();
                    should_close = activate_result(bus, &target);
                    if !should_close {
                        state.status_line = String::from("Launch denied or unavailable");
                        dirty = true;
                    }
                }
            }
            "click" if node_id == NODE_BTN_LAUNCH => {
                if let Some(item) = state.results.get(state.selected) {
                    let target = item.target.clone();
                    should_close = activate_result(bus, &target);
                    if !should_close {
                        state.status_line = String::from("Launch denied or unavailable");
                        dirty = true;
                    }
                }
            }
            "click" if node_id >= NODE_RESULT_BASE => {
                let idx = (node_id - NODE_RESULT_BASE) as usize;
                if let Some(item) = state.results.get(idx) {
                    let target = item.target.clone();
                    should_close = activate_result(bus, &target);
                    if !should_close {
                        state.status_line = String::from("Launch denied or unavailable");
                        dirty = true;
                    }
                }
            }
            "key" => match arg {
                "Down" if !state.results.is_empty() => {
                    state.selected = (state.selected + 1) % state.results.len();
                    dirty = true;
                }
                "Up" if !state.results.is_empty() => {
                    state.selected = if state.selected == 0 {
                        state.results.len() - 1
                    } else {
                        state.selected - 1
                    };
                    dirty = true;
                }
                "Enter" => {
                    if let Some(item) = state.results.get(state.selected) {
                        let target = item.target.clone();
                        should_close = activate_result(bus, &target);
                    }
                }
                _ => {}
            },
            _ => {}
        }

        if should_close {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }
        if dirty {
            push_scene(bus, window_id, &state, w, h)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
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
                    if let Some(Value::List(cmds)) = req.arg("cmds") {
                        self.last_cmds_len = cmds.len();
                        self.last_cmds = cmds.clone();
                        assert!(cmds.len() < 160, "launcher cmds bloated: {}", cmds.len());
                    }
                    ok(Value::Map(Vec::new()))
                }
                ("ui", "close") => ok(Value::Map(Vec::new())),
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
        assert_eq!(bus.open_size, (600, 420));
        assert!(bus.last_cmds_len > 0 && bus.last_cmds_len < 160);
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
        // Searching "firefox" selects builtin "browser" (Firefox).
        let mut bus_ff = MockLauncherBus::with_events([
            ("set_value", NODE_QUERY, "firefox"),
            ("submit", NODE_QUERY, "firefox"),
        ]);
        execute(&mut bus_ff, &LauncherConfig::default()).unwrap();
        assert_eq!(bus_ff.launched_apps, vec![String::from("browser")]);

        // Searching "browser" puts Firefox ("browser") first and Lite Browser second.
        let mut bus_br = MockLauncherBus::with_events([
            ("set_value", NODE_QUERY, "browser"),
            ("submit", NODE_QUERY, "browser"),
        ]);
        execute(&mut bus_br, &LauncherConfig::default()).unwrap();
        assert_eq!(bus_br.launched_apps, vec![String::from("browser")]);

        // Searching "lite" selects builtin "browser-fallback" and renders icon::BROWSER.
        let mut bus_lite = MockLauncherBus::with_events([
            ("set_value", NODE_QUERY, "lite"),
            ("submit", NODE_QUERY, "lite"),
        ]);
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

        // Verify duplicate "firefox" and non-Linux ("windows") entries are skipped.
        let parsed = parse_linux_apps_tsv(tsv);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "gimp");

        // Legacy mock returning Denied/NotFound on apps.list must not break Spotlight.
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

        // When apps.launch fails, fall back cleanly to sys.launch_app("browser").
        let mut fb_bus = MockLauncherBus::with_events([
            ("set_value", NODE_QUERY, "http://rustic.local/docs"),
            ("submit", NODE_QUERY, "http://rustic.local/docs"),
        ]);
        fb_bus.apps_launch_err = Some(RBusError::NotFound);
        execute(&mut fb_bus, &LauncherConfig::default()).unwrap();
        assert!(fb_bus.launched_linux_apps.is_empty());
        assert_eq!(fb_bus.launched_apps, vec![String::from("browser")]);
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

        // Searching "wine" discovers Windows apps via domain keyword and dispatches domain="windows".
        let mut wine_bus = MockLauncherBus::with_events([
            ("set_value", NODE_QUERY, "wine"),
            ("submit", NODE_QUERY, "wine"),
        ]);
        wine_bus.linux_apps_tsv = String::from(tsv);
        execute(&mut wine_bus, &LauncherConfig::default()).unwrap();
        assert_eq!(wine_bus.launched_linux_apps.len(), 1);
        assert_eq!(wine_bus.launched_linux_apps[0].2, "windows");
    }
}
