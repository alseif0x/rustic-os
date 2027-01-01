// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/launcher.elf` (Spotlight v6).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{
        ScrollState, ShellThemeSnapshot, TextFieldOutcome, TextFieldState, WIN_FLAG_CENTERED,
        WIN_FLAG_FRAMELESS, WIN_FLAG_OVERLAY, open_window_request, parse_shell_config,
        query_shell_config_request,
    },
};

use crate::commands::{SystemCommand, execute_system_command};
use crate::query::{
    collect_dir_files, discover_installed_apps, discover_linux_apps, rebuild_results,
};
pub use crate::query::{parse_app_manifest, parse_guest_apps_tsv, parse_linux_apps_tsv};
use crate::scene::{
    LIST_ROW_H, LIST_ROW_STRIDE, MIN_MODAL_H, build_scene_mut, desired_modal_height,
    list_viewport_rect,
};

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

pub(crate) const SEARCH_PLACEHOLDER: &str = "Search apps, files, = calc, or system commands...";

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
    CalcCopy(String),
    Command(SystemCommand),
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
    pub query_field: TextFieldState,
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
    pub list_scroll: ScrollState,
    pub status_line: String,
}

impl Default for LauncherState {
    fn default() -> Self {
        Self::new(String::from("/work"))
    }
}

impl LauncherState {
    pub fn new(scope: String) -> Self {
        let mut query_field = TextFieldState::new(SEARCH_PLACEHOLDER);
        query_field.focused = true;
        query_field.max_len = 512;
        Self {
            theme: String::from("dark"),
            shell_theme: ShellThemeSnapshot::default(),
            query: String::new(),
            query_field,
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
            list_scroll: ScrollState::new(668, 368),
            status_line: String::from("Browse apps or type to search · Enter: Launch · Esc: Close"),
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
            self.list_scroll.offset_y = 0;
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

    pub(crate) fn sync_query_from_field(&mut self) {
        self.query = self.query_field.text.clone();
        self.query_focused = self.query_field.focused;
    }

    pub(crate) fn set_query_text(&mut self, text: &str) {
        self.query_field.set_text(text);
        self.query = self.query_field.text.clone();
    }

    pub(crate) fn set_query_focus(&mut self, focused: bool) {
        self.query_focused = focused;
        self.query_field.focused = focused;
        if !focused {
            self.query_field.anchor = None;
        }
    }

    pub(crate) fn sync_list_scroll_metrics(&mut self, w: u64, h: u64) {
        let vp = list_viewport_rect(w.max(440), h.max(300));
        let content_h = if self.results.is_empty() {
            0
        } else {
            (self.results.len() as u64)
                .saturating_mul(LIST_ROW_STRIDE)
                .saturating_sub(LIST_ROW_STRIDE.saturating_sub(LIST_ROW_H))
        };
        self.list_scroll.set_metrics(vp.w, content_h, vp.w, vp.h);
    }

    pub(crate) fn scroll_selected_into_view(&mut self, w: u64, h: u64) {
        self.sync_list_scroll_metrics(w, h);
        if !self.is_grid_mode() && !self.results.is_empty() {
            let item_y = (self.selected as u64).saturating_mul(LIST_ROW_STRIDE);
            self.list_scroll.scroll_into_view(item_y, LIST_ROW_H);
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

fn clipboard_get(bus: &mut impl LauncherBus) -> Option<String> {
    let resp = bus
        .call(&rbus_req("ui", "clipboard_get", "service:ui", Vec::new()))
        .ok()?;
    if resp.status.is_err() {
        return None;
    }
    resp.payload
        .get("text")
        .and_then(Value::as_str)
        .map(String::from)
}

fn clipboard_set(bus: &mut impl LauncherBus, text: &str) -> bool {
    matches!(
        bus.call(&rbus_req(
            "ui",
            "clipboard_set",
            "service:ui",
            vec![(String::from("text"), Value::Str(String::from(text)))],
        )),
        Ok(resp) if resp.status.is_ok()
    )
}

fn dispatch_query_field(
    state: &mut LauncherState,
    action: &str,
    arg: &str,
    bus: &mut impl LauncherBus,
) -> TextFieldOutcome {
    let needs_clip = matches!(action, "paste" | "clipboard_paste")
        || (matches!(action, "key" | "key_down" | "shortcut")
            && arg.to_ascii_lowercase().ends_with("ctrl+v"));
    let pre_clip = if (needs_clip && arg.is_empty())
        || (needs_clip && action != "paste" && action != "clipboard_paste")
    {
        clipboard_get(bus)
    } else {
        None
    };
    let mut copied: Option<String> = None;
    let out = state.query_field.handle_action(
        action,
        arg,
        || pre_clip.clone(),
        |s| copied = Some(String::from(s)),
    );
    if let Some(c) = copied {
        let _ = clipboard_set(bus, &c);
    }
    state.sync_query_from_field();
    out
}

fn sync_shell_theme(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let mut snap = ShellThemeSnapshot::default();
    let mut theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        snap = parse_shell_config(&resp.payload);
        if resp.payload.get("theme").and_then(Value::as_str).is_some()
            || resp
                .payload
                .get("theme_pack")
                .and_then(Value::as_str)
                .is_some()
        {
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

enum ActivateResult {
    Close { flush: bool },
    KeepOpen,
}

fn activate_result(
    bus: &mut impl LauncherBus,
    state: &mut LauncherState,
    target: &ResultTarget,
    dirty_before: bool,
) -> ActivateResult {
    match target {
        ResultTarget::CalcCopy(val) => {
            if clipboard_set(bus, val) {
                state.status_line = format!("Copied {val}");
            } else {
                state.status_line = format!("= {val} (clipboard unavailable)");
            }
            ActivateResult::KeepOpen
        }
        ResultTarget::Command(cmd) => {
            let outcome = execute_system_command(bus, state, cmd);
            state.status_line = outcome.status;
            if outcome.keep_open {
                ActivateResult::KeepOpen
            } else {
                ActivateResult::Close { flush: true }
            }
        }
        ResultTarget::App(app_id) => {
            let req = rbus_req(
                "sys",
                "launch_app",
                "service:sys",
                vec![(String::from("app"), Value::Str(app_id.clone()))],
            );
            if matches!(bus.call(&req), Ok(resp) if resp.status.is_ok()) {
                ActivateResult::Close {
                    flush: dirty_before,
                }
            } else {
                state.status_line = String::from("Launch denied or unavailable");
                ActivateResult::KeepOpen
            }
        }
        ResultTarget::File(path) => {
            let req = rbus_req(
                "sys",
                "open_file",
                "service:sys",
                vec![(String::from("path"), Value::Str(path.clone()))],
            );
            if matches!(bus.call(&req), Ok(resp) if resp.status.is_ok()) {
                ActivateResult::Close {
                    flush: dirty_before,
                }
            } else {
                state.status_line = String::from("Launch denied or unavailable");
                ActivateResult::KeepOpen
            }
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
            if matches!(bus.call(&req), Ok(resp) if resp.status.is_ok()) {
                ActivateResult::Close {
                    flush: dirty_before,
                }
            } else {
                state.status_line = String::from("Launch denied or unavailable");
                ActivateResult::KeepOpen
            }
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
                return ActivateResult::Close {
                    flush: dirty_before,
                };
            }
            let fallback_req = rbus_req(
                "sys",
                "launch_app",
                "service:sys",
                vec![(String::from("app"), Value::Str(String::from("browser")))],
            );
            if matches!(bus.call(&fallback_req), Ok(resp) if resp.status.is_ok()) {
                ActivateResult::Close {
                    flush: dirty_before,
                }
            } else {
                state.status_line = String::from("Launch denied or unavailable");
                ActivateResult::KeepOpen
            }
        }
    }
}

fn sync_modal_height(
    bus: &mut impl LauncherBus,
    window_id: u64,
    state: &mut LauncherState,
    w: u64,
    max_h: u64,
    h: &mut u64,
) {
    let target_h = desired_modal_height(state, max_h);
    if target_h == *h {
        return;
    }
    if let Ok(resp) = bus.call(&rbus_req(
        "ui",
        "resize",
        "service:ui",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("w"), Value::U64(w)),
            (String::from("h"), Value::U64(target_h)),
        ],
    )) && resp.status.is_ok()
    {
        *h = resp
            .payload
            .get("h")
            .and_then(Value::as_u64)
            .unwrap_or(target_h)
            .clamp(MIN_MODAL_H, max_h.max(MIN_MODAL_H));
    } else {
        *h = target_h;
    }
    state.sync_list_scroll_metrics(w, *h);
}

fn push_scene(
    bus: &mut impl LauncherBus,
    window_id: u64,
    state: &mut LauncherState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene_mut(state, w, h);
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

fn move_selection_next(state: &mut LauncherState, w: u64, h: u64) -> bool {
    if state.results.is_empty() {
        return false;
    }
    state.selected = (state.selected + 1) % state.results.len();
    if state.is_grid_mode() {
        state.page = state.selected / GRID_PAGE_SIZE;
    } else {
        state.scroll_selected_into_view(w, h);
    }
    true
}

fn move_selection_prev(state: &mut LauncherState, w: u64, h: u64) -> bool {
    if state.results.is_empty() {
        return false;
    }
    state.selected = if state.selected == 0 {
        state.results.len() - 1
    } else {
        state.selected - 1
    };
    if state.is_grid_mode() {
        state.page = state.selected / GRID_PAGE_SIZE;
    } else {
        state.scroll_selected_into_view(w, h);
    }
    true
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
    let mut max_h = cfg.h;
    let mut h = desired_modal_height(&state, max_h);
    state.sync_list_scroll_metrics(w, h);
    push_scene(bus, window_id, &mut state, w, h)?;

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
                || (matches!(action, "key" | "key_down") && arg == "Escape")
                || (action == "click" && node_id == NODE_BTN_CLOSE)
            {
                should_close = true;
                break;
            }

            match action {
                "shell_config_changed" => {
                    sync_shell_theme(bus, &mut state);
                    dirty = true;
                }
                "resize" => {
                    if let Some((rw, rh)) = arg.split_once('x')
                        && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                    {
                        let next_w = nw.clamp(440, 1200);
                        let next_h = nh.clamp(MIN_MODAL_H, 800);
                        if next_w != w || next_h != h {
                            w = next_w;
                            if next_h >= 300 {
                                max_h = next_h;
                            }
                            h = next_h;
                            state.sync_list_scroll_metrics(w, h);
                            dirty = true;
                        }
                    }
                }
                "focus_changed" => {
                    let focused_node = arg.trim().parse::<u64>().unwrap_or(0);
                    let next_focus = focused_node == NODE_QUERY;
                    if state.query_focused != next_focus {
                        state.set_query_focus(next_focus);
                        dirty = true;
                    }
                }
                "focus" if node_id == NODE_QUERY => {
                    if !state.query_focused {
                        state.set_query_focus(true);
                        dirty = true;
                    }
                }
                "click" | "double_click" | "triple_click" | "drag" if node_id == NODE_QUERY => {
                    let out = dispatch_query_field(&mut state, action, arg, bus);
                    if out.needs_redraw() {
                        dirty = true;
                    }
                }
                "set_value" if node_id == NODE_QUERY => {
                    state.set_query_text(arg);
                    state.set_query_focus(true);
                    state.selected = 0;
                    state.page = 0;
                    rebuild_results(bus, &mut state);
                    state.sync_list_scroll_metrics(w, h);
                    dirty = true;
                }
                "text" | "paste" | "clipboard_paste" | "copy" | "clipboard_copy" | "cut"
                | "clipboard_cut" | "select_all" | "shortcut"
                    if node_id == NODE_QUERY || state.query_focused =>
                {
                    let prev_query = state.query.clone();
                    let out = dispatch_query_field(&mut state, action, arg, bus);
                    if out == TextFieldOutcome::Submitted {
                        if let Some(item) = state.results.get(state.selected) {
                            let target = item.target.clone();
                            match activate_result(bus, &mut state, &target, dirty) {
                                ActivateResult::Close { flush } => {
                                    should_close = true;
                                    flush_before_close = flush;
                                    break;
                                }
                                ActivateResult::KeepOpen => dirty = true,
                            }
                        }
                    } else if out.needs_redraw() {
                        if state.query != prev_query {
                            state.selected = 0;
                            state.page = 0;
                            rebuild_results(bus, &mut state);
                            state.sync_list_scroll_metrics(w, h);
                        }
                        dirty = true;
                    }
                }
                "submit" if node_id == NODE_QUERY => {
                    if !arg.is_empty() && arg != state.query {
                        state.set_query_text(arg);
                        state.selected = 0;
                        state.page = 0;
                        rebuild_results(bus, &mut state);
                        state.sync_list_scroll_metrics(w, h);
                        dirty = true;
                    }
                    if let Some(item) = state.results.get(state.selected) {
                        let target = item.target.clone();
                        match activate_result(bus, &mut state, &target, dirty) {
                            ActivateResult::Close { flush } => {
                                should_close = true;
                                flush_before_close = flush;
                                break;
                            }
                            ActivateResult::KeepOpen => dirty = true,
                        }
                    }
                }
                "click" if node_id == NODE_BTN_LAUNCH => {
                    if let Some(item) = state.results.get(state.selected) {
                        let target = item.target.clone();
                        match activate_result(bus, &mut state, &target, dirty) {
                            ActivateResult::Close { flush } => {
                                should_close = true;
                                flush_before_close = flush;
                                break;
                            }
                            ActivateResult::KeepOpen => dirty = true,
                        }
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
                    state.set_query_focus(true);
                    state.refocus_query = true;
                    dirty = true;
                }
                "click" if node_id == NODE_PAGE_PREV => {
                    if state.page > 0 {
                        state.page -= 1;
                        state.selected = state.page * GRID_PAGE_SIZE;
                    }
                    state.set_query_focus(true);
                    state.refocus_query = true;
                    dirty = true;
                }
                "click" if node_id == NODE_PAGE_NEXT => {
                    if state.page + 1 < state.total_pages() {
                        state.page += 1;
                        state.selected = state.page * GRID_PAGE_SIZE;
                    }
                    state.set_query_focus(true);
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
                        state.selected = idx;
                        let target = item.target.clone();
                        match activate_result(bus, &mut state, &target, dirty) {
                            ActivateResult::Close { flush } => {
                                should_close = true;
                                flush_before_close = flush;
                                break;
                            }
                            ActivateResult::KeepOpen => dirty = true,
                        }
                    }
                }
                "scroll" | "scroll_up" | "scroll_down" | "page_up" | "page_down" => {
                    if state.is_grid_mode() {
                        let delta = match action {
                            "scroll_down" | "page_down" => -1,
                            "scroll_up" | "page_up" => 1,
                            _ => arg.trim().parse::<i64>().unwrap_or(0),
                        };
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
                        state.sync_list_scroll_metrics(w, h);
                        if state.list_scroll.can_scroll_y() {
                            if state
                                .list_scroll
                                .handle_scroll_action(action, arg, LIST_ROW_STRIDE)
                            {
                                dirty = true;
                            }
                        } else {
                            let delta = arg.trim().parse::<i64>().unwrap_or(0);
                            let next = if delta < 0 || action == "scroll_down" {
                                (state.selected + 1).min(state.results.len() - 1)
                            } else if delta > 0 || action == "scroll_up" {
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
                }
                "key" | "key_down" => match arg {
                    "Tab" => {
                        if move_selection_next(&mut state, w, h) {
                            dirty = true;
                        }
                    }
                    "Shift+Tab" | "shift+tab" | "BackTab" => {
                        if move_selection_prev(&mut state, w, h) {
                            dirty = true;
                        }
                    }
                    "Right" if state.is_grid_mode() && !state.results.is_empty() => {
                        if move_selection_next(&mut state, w, h) {
                            dirty = true;
                        }
                    }
                    "Left" if state.is_grid_mode() && !state.results.is_empty() => {
                        if move_selection_prev(&mut state, w, h) {
                            dirty = true;
                        }
                    }
                    "Down" if !state.results.is_empty() => {
                        if state.is_grid_mode() {
                            state.selected =
                                (state.selected + GRID_COLS).min(state.results.len() - 1);
                            state.page = state.selected / GRID_PAGE_SIZE;
                        } else {
                            state.selected = (state.selected + 1) % state.results.len();
                            state.scroll_selected_into_view(w, h);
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
                            state.scroll_selected_into_view(w, h);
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
                    "PageDown" if !state.is_grid_mode() => {
                        state.sync_list_scroll_metrics(w, h);
                        if state
                            .list_scroll
                            .handle_scroll_action("page_down", "", LIST_ROW_STRIDE)
                        {
                            dirty = true;
                        }
                    }
                    "PageUp" if !state.is_grid_mode() => {
                        state.sync_list_scroll_metrics(w, h);
                        if state
                            .list_scroll
                            .handle_scroll_action("page_up", "", LIST_ROW_STRIDE)
                        {
                            dirty = true;
                        }
                    }
                    "Enter" | "Return" => {
                        if let Some(item) = state.results.get(state.selected) {
                            let target = item.target.clone();
                            match activate_result(bus, &mut state, &target, dirty) {
                                ActivateResult::Close { flush } => {
                                    should_close = true;
                                    flush_before_close = flush;
                                    break;
                                }
                                ActivateResult::KeepOpen => dirty = true,
                            }
                        }
                    }
                    other => {
                        let prev_query = state.query.clone();
                        let out = dispatch_query_field(&mut state, action, other, bus);
                        if out.needs_redraw() {
                            if state.query != prev_query {
                                state.selected = 0;
                                state.page = 0;
                                rebuild_results(bus, &mut state);
                                state.sync_list_scroll_metrics(w, h);
                            }
                            dirty = true;
                        }
                    }
                },
                _ => {}
            }
        }

        if closed_externally {
            break;
        }
        if should_close {
            if flush_before_close {
                sync_modal_height(bus, window_id, &mut state, w, max_h, &mut h);
                push_scene(bus, window_id, &mut state, w, h)?;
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
            sync_modal_height(bus, window_id, &mut state, w, max_h, &mut h);
            push_scene(bus, window_id, &mut state, w, h)?;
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
#[path = "app_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests_v6.rs"]
mod tests_v6;
