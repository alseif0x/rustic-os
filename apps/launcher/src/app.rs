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

use crate::query::{
    collect_dir_files, discover_installed_apps, discover_linux_apps, rebuild_results,
};
pub use crate::query::{parse_app_manifest, parse_guest_apps_tsv, parse_linux_apps_tsv};
use crate::scene::build_scene;

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_QUERY: u64 = 2;
pub const NODE_BTN_LAUNCH: u64 = 3;
pub const NODE_BTN_CLOSE: u64 = 4;
pub const NODE_STATUS: u64 = 5;
pub const NODE_CAT_BASE: u64 = 10;
pub const NODE_PAGE_PREV: u64 = 14;
pub const NODE_PAGE_NEXT: u64 = 15;
pub const NODE_RESULT_BASE: u64 = 20;
pub const MAX_VISIBLE_RESULTS: usize = 8;
pub const GRID_COLS: usize = 4;
pub const GRID_ROWS: usize = 3;
pub const GRID_PAGE_SIZE: usize = GRID_COLS * GRID_ROWS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppCategory {
    All,
    System,
    Tools,
    External,
}

impl AppCategory {
    pub const ALL: [Self; 4] = [Self::All, Self::System, Self::Tools, Self::External];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::System => "System",
            Self::Tools => "Tools",
            Self::External => "External",
        }
    }

    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::All),
            1 => Some(Self::System),
            2 => Some(Self::Tools),
            3 => Some(Self::External),
            _ => None,
        }
    }
}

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
            x: 290,
            y: 90,
            w: 700,
            h: 480,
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
    pub query_focused: bool,
    pub refocus_query: bool,
    pub category: AppCategory,
    pub page: usize,
    pub firefox_available: bool,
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
            query_focused: true,
            refocus_query: false,
            category: AppCategory::All,
            page: 0,
            firefox_available: false,
            scope,
            user_home: String::from("/home/rustic"),
            installed_apps: Vec::new(),
            linux_apps: Vec::new(),
            cached_files: Vec::new(),
            results: Vec::new(),
            selected: 0,
            status_line: String::from(
                "Browse all apps or type to search · Enter: Launch · Esc: Close",
            ),
        }
    }

    pub fn is_grid_mode(&self) -> bool {
        self.query.trim().is_empty()
    }

    pub fn total_pages(&self) -> usize {
        if self.results.is_empty() {
            1
        } else {
            self.results.len().div_ceil(GRID_PAGE_SIZE)
        }
    }

    pub fn clamp_selection_and_page(&mut self) {
        if self.results.is_empty() {
            self.selected = 0;
            self.page = 0;
            return;
        }
        if self.selected >= self.results.len() {
            self.selected = 0;
        }
        if self.is_grid_mode() {
            let max_page = self.total_pages().saturating_sub(1);
            if self.page > max_page {
                self.page = max_page;
            }
        } else {
            self.page = 0;
        }
    }
}

pub(crate) fn rbus_req(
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
        let mut handled_any = false;
        let mut dirty = false;
        let mut should_close = false;
        let mut flush_before_close = false;
        let mut closed_externally = false;

        for _ in 0..16 {
            let poll = bus
                .call(&rbus_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ))
                .map_err(|_| "poll_ipc")?;
            if poll.status.is_err() {
                closed_externally = true;
                break;
            }
            let has_event = poll
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                break;
            }
            handled_any = true;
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
                || action == "window_blur"
                || (action == "key" && arg == "Escape")
                || (action == "click" && node_id == NODE_BTN_CLOSE)
            {
                should_close = true;
                break;
            }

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
                "focus_changed" => {
                    let focused_node = arg.trim().parse::<u64>().unwrap_or(0);
                    let next_focus = focused_node == NODE_QUERY;
                    if state.query_focused != next_focus {
                        state.query_focused = next_focus;
                        dirty = true;
                    }
                }
                "focus" | "click" if node_id == NODE_QUERY => {
                    if !state.query_focused {
                        state.query_focused = true;
                        dirty = true;
                    }
                }
                "set_value" if node_id == NODE_QUERY => {
                    state.query = String::from(arg);
                    state.query_focused = true;
                    state.selected = 0;
                    state.page = 0;
                    rebuild_results(bus, &mut state);
                    dirty = true;
                }
                "submit" if node_id == NODE_QUERY => {
                    if !arg.is_empty() && arg != state.query {
                        state.query = String::from(arg);
                        state.selected = 0;
                        state.page = 0;
                        rebuild_results(bus, &mut state);
                        dirty = true;
                    }
                    if let Some(item) = state.results.get(state.selected) {
                        let target = item.target.clone();
                        should_close = activate_result(bus, &target);
                        if should_close {
                            flush_before_close = dirty;
                            break;
                        }
                        state.status_line = String::from("Launch denied or unavailable");
                        dirty = true;
                    }
                }
                "click" if node_id == NODE_BTN_LAUNCH => {
                    if let Some(item) = state.results.get(state.selected) {
                        let target = item.target.clone();
                        should_close = activate_result(bus, &target);
                        if should_close {
                            flush_before_close = dirty;
                            break;
                        }
                        state.status_line = String::from("Launch denied or unavailable");
                        dirty = true;
                    }
                }
                "click" if (NODE_CAT_BASE..NODE_CAT_BASE + 4).contains(&node_id) => {
                    if let Some(cat) = AppCategory::from_index((node_id - NODE_CAT_BASE) as usize)
                        && state.category != cat
                    {
                        state.category = cat;
                        state.selected = 0;
                        state.page = 0;
                        rebuild_results(bus, &mut state);
                    }
                    state.query_focused = true;
                    state.refocus_query = true;
                    dirty = true;
                }
                "click" if node_id == NODE_PAGE_PREV => {
                    if state.page > 0 {
                        state.page -= 1;
                        state.selected = state.page * GRID_PAGE_SIZE;
                    }
                    state.query_focused = true;
                    state.refocus_query = true;
                    dirty = true;
                }
                "click" if node_id == NODE_PAGE_NEXT => {
                    if state.page + 1 < state.total_pages() {
                        state.page += 1;
                        state.selected = state.page * GRID_PAGE_SIZE;
                    }
                    state.query_focused = true;
                    state.refocus_query = true;
                    dirty = true;
                }
                "click" if node_id >= NODE_RESULT_BASE => {
                    let slot = (node_id - NODE_RESULT_BASE) as usize;
                    let idx = if state.is_grid_mode() {
                        state.page * GRID_PAGE_SIZE + slot
                    } else {
                        slot
                    };
                    if let Some(item) = state.results.get(idx) {
                        let target = item.target.clone();
                        should_close = activate_result(bus, &target);
                        if should_close {
                            flush_before_close = dirty;
                            break;
                        }
                        state.status_line = String::from("Launch denied or unavailable");
                        dirty = true;
                    }
                }
                "scroll" => {
                    let delta = arg.trim().parse::<i64>().unwrap_or(0);
                    if state.is_grid_mode() {
                        if delta < 0 && state.page + 1 < state.total_pages() {
                            state.page += 1;
                            state.selected = state.page * GRID_PAGE_SIZE;
                            dirty = true;
                        } else if delta > 0 && state.page > 0 {
                            state.page -= 1;
                            state.selected = state.page * GRID_PAGE_SIZE;
                            dirty = true;
                        }
                    } else if !state.results.is_empty() {
                        let next = if delta < 0 {
                            (state.selected + 1).min(state.results.len() - 1)
                        } else if delta > 0 {
                            state.selected.saturating_sub(1)
                        } else {
                            state.selected
                        };
                        if next != state.selected {
                            state.selected = next;
                            dirty = true;
                        }
                    }
                }
                "key" => match arg {
                    "Right" if state.is_grid_mode() && !state.results.is_empty() => {
                        state.selected = (state.selected + 1) % state.results.len();
                        state.page = state.selected / GRID_PAGE_SIZE;
                        dirty = true;
                    }
                    "Left" if state.is_grid_mode() && !state.results.is_empty() => {
                        state.selected = if state.selected == 0 {
                            state.results.len() - 1
                        } else {
                            state.selected - 1
                        };
                        state.page = state.selected / GRID_PAGE_SIZE;
                        dirty = true;
                    }
                    "Down" if !state.results.is_empty() => {
                        if state.is_grid_mode() {
                            state.selected =
                                (state.selected + GRID_COLS).min(state.results.len() - 1);
                            state.page = state.selected / GRID_PAGE_SIZE;
                        } else {
                            state.selected = (state.selected + 1) % state.results.len();
                        }
                        dirty = true;
                    }
                    "Up" if !state.results.is_empty() => {
                        if state.is_grid_mode() {
                            state.selected = state.selected.saturating_sub(GRID_COLS);
                            state.page = state.selected / GRID_PAGE_SIZE;
                        } else {
                            state.selected = if state.selected == 0 {
                                state.results.len() - 1
                            } else {
                                state.selected - 1
                            };
                        }
                        dirty = true;
                    }
                    "PageDown" if state.is_grid_mode() && state.page + 1 < state.total_pages() => {
                        state.page += 1;
                        state.selected = state.page * GRID_PAGE_SIZE;
                        dirty = true;
                    }
                    "PageUp" if state.is_grid_mode() && state.page > 0 => {
                        state.page -= 1;
                        state.selected = state.page * GRID_PAGE_SIZE;
                        dirty = true;
                    }
                    "Enter" => {
                        if let Some(item) = state.results.get(state.selected) {
                            let target = item.target.clone();
                            should_close = activate_result(bus, &target);
                            if should_close {
                                flush_before_close = dirty;
                                break;
                            }
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        if closed_externally {
            break;
        }
        if should_close {
            if flush_before_close {
                push_scene(bus, window_id, &state, w, h)?;
            }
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
            state.refocus_query = false;
        }
        if handled_any {
            continue;
        }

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
        // Without Firefox App-Domain bundle, empty query shows visual All-Apps Grid with RusticBrowser
        // and paginates across > 12 apps. Clicking Next + first tile on page 2 launches that app.
        let mut bus = MockLauncherBus::with_events([
            ("click", NODE_CAT_BASE + 1, ""), // System
            ("click", NODE_CAT_BASE + 3, ""), // External (/apps/c11-gui-demo.elf & /opt/synth.wasm)
            ("click", NODE_CAT_BASE, ""),     // All
            ("click", NODE_PAGE_NEXT, ""),    // Page 2
            ("click", NODE_RESULT_BASE, ""),  // First app on Page 2
        ]);
        execute(&mut bus, &LauncherConfig::default()).unwrap();
        assert!(
            !bus.launched_apps.is_empty() || !bus.opened_files.is_empty(),
            "clicking tile on page 2 must launch the app"
        );
        assert!(bus.last_cmds_len > 0 && bus.last_cmds_len < 160);

        // Verify honest browser label when Firefox App-Domain is absent vs present.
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
        bus_ff.linux_apps_tsv = String::from(
            "firefox\tFirefox Web Browser\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n",
        );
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
        bus.linux_apps_tsv = String::from(
            "firefox\tFirefox Web Browser\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n",
        );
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

        // Without Firefox App-Domain, label honestly says "Open URL in Browser" and falls back cleanly.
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

    #[test]
    fn spotlight_dismisses_on_window_blur_scrolls_pages_and_keeps_single_query_focus() {
        // Clicking outside Spotlight (`window_blur`) dismisses it cleanly.
        let mut blur_bus = MockLauncherBus::with_events([("window_blur", 0, "")]);
        execute(&mut blur_bus, &LauncherConfig::default()).unwrap();
        assert_eq!(blur_bus.closes, 1);
        assert!(blur_bus.launched_apps.is_empty());

        // Clicking a category pill + scrolling + focus stays solely on NODE_QUERY (no duplicate focused nodes).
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
        // Initial push + 1 batched push for all 3 queued events!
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
        // Verify scroll advanced to page 2 (rendered in pager indicator "2/").
        assert!(bus.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("2/"))
        }));
    }
}
