// SPDX-License-Identifier: Apache-2.0
//! RusticBrowser Desktop v6 keyboard shortcuts, zoom controls, `TextFieldState` editing/clipboard
//! integration, download toast actions, and Linux App-Domain Firefox handoff.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};
use rustic_sdk::ui_kit::{TextFieldOutcome, TextFieldState};

use super::network::{BrowserWindow, LoadedDocument, TabSession, close_tab_window};
use super::profile::{
    download_url_to_home, is_about_url, notify_toast, record_download_entry,
    render_about_page_themed, resolve_downloads_dir,
};
use super::v6_chrome::{FIND_TEXT_X, OMNIBOX_TEXT_X};
use super::{MAX_TABS, NODE_FIND_INPUT, NODE_URL, TabBus, TabConfig};
use rustic_sdk::ui_kit::{TYPE_SMALL, WEIGHT_REGULAR};
use rustic_web::WebPage;

/// Minimum supported page zoom percentage (`Ctrl+-`).
pub const MIN_ZOOM_PCT: u16 = 75;
/// Default page zoom percentage (`Ctrl+0`).
pub const DEFAULT_ZOOM_PCT: u16 = 100;
/// Maximum supported page zoom percentage (`Ctrl++` / `Ctrl+=`).
pub const MAX_ZOOM_PCT: u16 = 150;
/// Step size in percentage points per zoom action.
pub const ZOOM_STEP_PCT: u16 = 10;

/// Visual tone for inline browser status/download toast strips.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ToastKind {
    Info,
    Success,
    Warning,
}

/// Inline status/download banner rendered cleanly at the bottom of the browser viewport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BrowserToast {
    pub(super) kind: ToastKind,
    pub(super) message: String,
    pub(super) open_dir: Option<String>,
}

impl BrowserToast {
    pub(super) fn info(msg: impl Into<String>) -> Self {
        Self {
            kind: ToastKind::Info,
            message: msg.into(),
            open_dir: None,
        }
    }

    pub(super) fn warning(msg: impl Into<String>) -> Self {
        Self {
            kind: ToastKind::Warning,
            message: msg.into(),
            open_dir: None,
        }
    }

    pub(super) fn download_saved(dest: &str, bytes: usize) -> Self {
        let filename = dest
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("download");
        let dir = parent_directory(dest);
        Self {
            kind: ToastKind::Success,
            message: format!("Downloaded {filename} ({bytes} B) to {dir}"),
            open_dir: Some(dir),
        }
    }
}

/// Normalized daily-driver browser shortcuts handled identically across `"shortcut"` and `"key"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BrowserShortcut {
    NewTab,
    CloseTab,
    FocusOmnibox,
    Reload,
    OpenFind,
    Escape,
    Back,
    Forward,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    ToggleBookmark,
    NextTab,
    PrevTab,
}

/// Parses a compositor `"shortcut"`, `"key"`, or `"key_down"` event into a [`BrowserShortcut`].
pub(super) fn parse_shortcut(action: &str, raw_arg: &str) -> Option<BrowserShortcut> {
    if !matches!(action, "shortcut" | "key" | "key_down") {
        return None;
    }
    let key = raw_arg.trim();
    if key.is_empty() {
        return None;
    }
    if key.eq_ignore_ascii_case("ctrl+t") {
        Some(BrowserShortcut::NewTab)
    } else if key.eq_ignore_ascii_case("ctrl+w") {
        Some(BrowserShortcut::CloseTab)
    } else if key.eq_ignore_ascii_case("ctrl+l") {
        Some(BrowserShortcut::FocusOmnibox)
    } else if key.eq_ignore_ascii_case("ctrl+r")
        || key.eq_ignore_ascii_case("ctrl+shift+r")
        || key.eq_ignore_ascii_case("f5")
    {
        Some(BrowserShortcut::Reload)
    } else if key.eq_ignore_ascii_case("ctrl+f") {
        Some(BrowserShortcut::OpenFind)
    } else if key.eq_ignore_ascii_case("escape") || key.eq_ignore_ascii_case("esc") {
        Some(BrowserShortcut::Escape)
    } else if key.eq_ignore_ascii_case("alt+left") || key.eq_ignore_ascii_case("alt+arrowleft") {
        Some(BrowserShortcut::Back)
    } else if key.eq_ignore_ascii_case("alt+right") || key.eq_ignore_ascii_case("alt+arrowright") {
        Some(BrowserShortcut::Forward)
    } else if key.eq_ignore_ascii_case("ctrl++")
        || key.eq_ignore_ascii_case("ctrl+=")
        || key.eq_ignore_ascii_case("ctrl+plus")
        || key.eq_ignore_ascii_case("ctrl+equal")
        || key.eq_ignore_ascii_case("ctrl+shift+=")
        || key.eq_ignore_ascii_case("ctrl+shift++")
    {
        Some(BrowserShortcut::ZoomIn)
    } else if key.eq_ignore_ascii_case("ctrl+-")
        || key.eq_ignore_ascii_case("ctrl+_")
        || key.eq_ignore_ascii_case("ctrl+shift+-")
        || key.eq_ignore_ascii_case("ctrl+minus")
    {
        Some(BrowserShortcut::ZoomOut)
    } else if key.eq_ignore_ascii_case("ctrl+0") {
        Some(BrowserShortcut::ZoomReset)
    } else if key.eq_ignore_ascii_case("ctrl+d") {
        Some(BrowserShortcut::ToggleBookmark)
    } else if key.eq_ignore_ascii_case("ctrl+tab") || key.eq_ignore_ascii_case("ctrl+pagedown") {
        Some(BrowserShortcut::NextTab)
    } else if key.eq_ignore_ascii_case("ctrl+shift+tab")
        || key.eq_ignore_ascii_case("shift+ctrl+tab")
        || key.eq_ignore_ascii_case("ctrl+pageup")
    {
        Some(BrowserShortcut::PrevTab)
    } else {
        None
    }
}

/// Returns the parent directory of `path`, falling back to `"/home/rustic/Downloads"`.
pub(super) fn parent_directory(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) => String::from("/"),
        Some((dir, _)) if !dir.is_empty() => String::from(dir),
        _ => String::from("/home/rustic/Downloads"),
    }
}

/// Reads the shared desktop clipboard text via `ui.clipboard_get`.
pub(super) fn rbus_clipboard_get(bus: &mut impl TabBus) -> Option<String> {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("clipboard_get"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).ok()?;
    if resp.status.is_err() {
        return None;
    }
    resp.payload
        .get("text")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Writes `text` to the shared desktop clipboard via `ui.clipboard_set`.
pub(super) fn rbus_clipboard_set(bus: &mut impl TabBus, text: &str) {
    let _ = bus.call(&CallRequest {
        service: String::from("ui"),
        action: String::from("clipboard_set"),
        resource: String::from("service:ui"),
        args: vec![(String::from("text"), Value::Str(String::from(text)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

/// Sanitizes the active browser URL into a safe App-Domain Firefox handoff URL.
pub(super) fn sanitize_firefox_handoff_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return String::new();
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return String::from(trimmed);
    }
    if let Some(path) = trimmed.strip_prefix("file://")
        && path.starts_with("/home/")
        && !path.contains("..")
        && !path.contains('\\')
    {
        return String::from(path);
    }
    String::new()
}

/// Builds the canonical `apps.launch` RBus request for Linux App-Domain Firefox handoff.
pub(super) fn build_firefox_handoff_request(url: &str) -> CallRequest {
    let safe_url = sanitize_firefox_handoff_url(url);
    CallRequest {
        service: String::from("apps"),
        action: String::from("launch"),
        resource: String::from("service:apps"),
        args: vec![
            (String::from("app_id"), Value::Str(String::from("firefox"))),
            (String::from("domain"), Value::Str(String::from("linux"))),
            (String::from("url"), Value::Str(safe_url)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Invokes the Linux App-Domain Firefox handoff for the active tab URL, falling back to
/// `sys.launch_app("firefox")` and surfacing clear status feedback without crashing.
pub(super) fn handoff_current_tab_to_firefox(
    browser: &mut BrowserWindow,
    bus: &mut impl TabBus,
) -> bool {
    let target_url = {
        let cur = browser.current();
        let edited = cur.url_field.text.trim();
        if edited.starts_with("https://") || edited.starts_with("http://") {
            String::from(edited)
        } else {
            String::from(cur.page.base_url())
        }
    };
    const APP_DOMAIN_MISSING_MSG: &str =
        "Linux App-Domain not installed — install via Store or OTA";
    let req = build_firefox_handoff_request(&target_url);
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            browser.toast = Some(BrowserToast::info("Opening in Firefox..."));
            notify_toast("RusticBrowser", "Opening in Firefox...", bus);
            return true;
        }
        Ok(resp) if resp.status == Err(RBusError::NotFound) => {
            browser.toast = Some(BrowserToast::warning(APP_DOMAIN_MISSING_MSG));
            notify_toast("RusticBrowser", APP_DOMAIN_MISSING_MSG, bus);
            return true;
        }
        Err(RBusError::NotFound) => {
            browser.toast = Some(BrowserToast::warning(APP_DOMAIN_MISSING_MSG));
            notify_toast("RusticBrowser", APP_DOMAIN_MISSING_MSG, bus);
            return true;
        }
        _ => {}
    }

    // Secondary path via `sys.launch_app` only when `service:apps` is unavailable/denied.
    let mut fallback_args = vec![(String::from("app"), Value::Str(String::from("firefox")))];
    let safe_url = sanitize_firefox_handoff_url(&target_url);
    if !safe_url.is_empty() {
        fallback_args.push((String::from("url"), Value::Str(safe_url)));
    }
    let fallback_req = CallRequest {
        service: String::from("sys"),
        action: String::from("launch_app"),
        resource: String::from("service:sys"),
        args: fallback_args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if matches!(bus.call(&fallback_req), Ok(resp) if resp.status.is_ok()) {
        browser.toast = Some(BrowserToast::info("Opening in Firefox..."));
        notify_toast("RusticBrowser", "Opening in Firefox...", bus);
        return true;
    }

    browser.toast = Some(BrowserToast::warning(APP_DOMAIN_MISSING_MSG));
    true
}

/// Launches RusticOS Files on the user's Downloads directory via `sys.launch_app`.
pub(super) fn open_downloads_in_files(browser: &mut BrowserWindow, bus: &mut impl TabBus) -> bool {
    let dir = browser
        .toast
        .as_ref()
        .and_then(|t| t.open_dir.clone())
        .or_else(|| browser.last_download_path.as_deref().map(parent_directory))
        .unwrap_or_else(|| resolve_downloads_dir(bus));
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("launch_app"),
        resource: String::from("service:sys"),
        args: vec![
            (String::from("app"), Value::Str(String::from("files"))),
            (String::from("path"), Value::Str(dir.clone())),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if matches!(bus.call(&req), Ok(resp) if resp.status.is_ok()) {
        browser.toast = Some(BrowserToast::info(format!("Opened {dir} in Files")));
    } else {
        browser.toast = Some(BrowserToast::warning(format!(
            "Saved in {dir} (open Files from Dock)"
        )));
    }
    true
}

/// Navigates the active tab to `target` using browser profile state and clears transient toasts
/// when entering `about:downloads`.
pub(super) fn navigate_active_tab(
    browser: &mut BrowserWindow,
    target: &str,
    record_history: bool,
    config: &TabConfig,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
) -> bool {
    let bms = browser.bookmarks.clone();
    let hist = browser.recent_history.clone();
    let home = browser.home_dir.clone();
    let pal = browser.theme.palette();
    let mut dls = core::mem::take(&mut browser.downloads);
    let mut storage = core::mem::take(&mut browser.origin_storage);
    let prev_dl_count = *downloads_saved;
    let ok = browser.current_mut().try_navigate_url(
        target,
        record_history,
        config.ip.as_deref(),
        &mut storage,
        bus,
        downloads_saved,
        &bms,
        &hist,
        &mut dls,
        home.as_deref(),
        &pal,
    );
    browser.origin_storage = storage;
    let newly_saved = if *downloads_saved > prev_dl_count {
        dls.first().map(|e| (e.saved_path.clone(), e.bytes))
    } else {
        None
    };
    browser.downloads = dls;
    if let Some((dest, bytes)) = newly_saved {
        browser.last_download_path = Some(dest.clone());
        browser.toast = Some(BrowserToast::download_saved(&dest, bytes));
    } else if ok && target.trim() == "about:downloads" {
        browser.toast = None;
    }
    ok
}

/// Navigates backward one entry in the active tab's history stack.
pub(super) fn navigate_back(
    browser: &mut BrowserWindow,
    config: &TabConfig,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
) -> bool {
    let Some(prev_url) = browser.current_mut().history_back.pop() else {
        return false;
    };
    let cur_url = String::from(browser.current().page.base_url());
    if navigate_active_tab(browser, &prev_url, false, config, bus, downloads_saved) {
        browser.current_mut().push_forward(&cur_url);
        true
    } else {
        browser.current_mut().history_back.push(prev_url);
        false
    }
}

/// Navigates forward one entry in the active tab's forward stack.
pub(super) fn navigate_forward(
    browser: &mut BrowserWindow,
    config: &TabConfig,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
) -> bool {
    let Some(next_url) = browser.current_mut().history_forward.pop() else {
        return false;
    };
    let cur_url = String::from(browser.current().page.base_url());
    if navigate_active_tab(browser, &next_url, false, config, bus, downloads_saved) {
        browser.current_mut().push_history(&cur_url);
        true
    } else {
        browser.current_mut().history_forward.push(next_url);
        false
    }
}

/// Reloads the active tab's current URL and refreshes live shell theme config.
pub(super) fn reload_active_tab(
    browser: &mut BrowserWindow,
    config: &TabConfig,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
) -> bool {
    browser.sync_theme(bus);
    let current = String::from(browser.current().page.base_url());
    navigate_active_tab(browser, &current, false, config, bus, downloads_saved)
}

/// Triggers download of the current URL (or opens `about:downloads` when already on an `about:` page).
pub(super) fn trigger_toolbar_download(
    browser: &mut BrowserWindow,
    config: &TabConfig,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
) -> bool {
    let target = {
        let cur = browser.current();
        let trimmed = cur.url_field.text.trim();
        if trimmed.is_empty() {
            String::from(cur.page.base_url())
        } else {
            String::from(trimmed)
        }
    };
    if is_about_url(&target) {
        return navigate_active_tab(
            browser,
            "about:downloads",
            true,
            config,
            bus,
            downloads_saved,
        );
    }
    match download_url_to_home(&target, "", config.ip.as_deref(), bus) {
        Ok((dest, len)) => {
            *downloads_saved = downloads_saved.saturating_add(1);
            let home = browser.home_dir.clone();
            record_download_entry(
                &mut browser.downloads,
                &target,
                &dest,
                len,
                "Saved",
                home.as_deref(),
                bus,
            );
            browser.last_download_path = Some(dest.clone());
            browser.toast = Some(BrowserToast::download_saved(&dest, len));
            true
        }
        Err(reason) => {
            browser.toast = Some(BrowserToast::warning(format!("Download failed: {reason}")));
            true
        }
    }
}

/// Outcome of dispatching a global browser shortcut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShortcutResult {
    Redraw,
    NoChange,
    CloseWindow,
}

/// Executes a normalized [`BrowserShortcut`] against `browser`.
pub(super) fn dispatch_browser_shortcut(
    shortcut: BrowserShortcut,
    window_id: u64,
    browser: &mut BrowserWindow,
    config: &TabConfig,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
) -> ShortcutResult {
    match shortcut {
        BrowserShortcut::NewTab => {
            if browser.tabs.len() < MAX_TABS {
                let cw = browser.current().client_w;
                let ch = browser.current().client_h;
                let ph = browser.current().page_h();
                let pal = browser.theme.palette();
                let html = render_about_page_themed(
                    "about:home",
                    &browser.bookmarks,
                    &browser.recent_history,
                    &browser.downloads,
                    browser.home_dir.as_deref(),
                    &pal,
                );
                let page = WebPage::load("about:home", &html, cw, ph);
                let mut session = TabSession::new(
                    LoadedDocument {
                        page,
                        html,
                        cached_stylesheets: Vec::new(),
                        cached_scripts: Vec::new(),
                        cached_images: Vec::new(),
                    },
                    cw,
                    ch,
                );
                session.url_field.focused = true;
                session.url_field.select_all();
                browser.tabs.push(session);
                browser.active = browser.tabs.len() - 1;
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::CloseTab => {
            if browser.tabs.len() > 1 {
                browser.tabs.remove(browser.active);
                if browser.active >= browser.tabs.len() {
                    browser.active = browser.tabs.len() - 1;
                }
                ShortcutResult::Redraw
            } else {
                close_tab_window(window_id, bus);
                ShortcutResult::CloseWindow
            }
        }
        BrowserShortcut::FocusOmnibox => {
            let cur = browser.current_mut();
            cur.url_field.focused = true;
            cur.url_field.select_all();
            cur.find_field.focused = false;
            ShortcutResult::Redraw
        }
        BrowserShortcut::Reload => {
            if reload_active_tab(browser, config, bus, downloads_saved) {
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::OpenFind => {
            let cur = browser.current_mut();
            cur.find_open = true;
            cur.find_field.focused = true;
            cur.find_field.select_all();
            cur.url_field.focused = false;
            ShortcutResult::Redraw
        }
        BrowserShortcut::Escape => {
            if browser.current().find_open {
                let cur = browser.current_mut();
                cur.find_open = false;
                cur.find_field.focused = false;
                ShortcutResult::Redraw
            } else if browser.toast.is_some() {
                browser.toast = None;
                ShortcutResult::Redraw
            } else if browser.current().url_field.focused {
                let cur = browser.current_mut();
                let base = String::from(cur.page.base_url());
                cur.url_field.set_text(&base);
                cur.url_field.focused = false;
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::Back => {
            if navigate_back(browser, config, bus, downloads_saved) {
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::Forward => {
            if navigate_forward(browser, config, bus, downloads_saved) {
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::ZoomIn => {
            let cur = browser.current_mut();
            let next = cur.zoom_pct.saturating_add(ZOOM_STEP_PCT).min(MAX_ZOOM_PCT);
            if next != cur.zoom_pct {
                cur.zoom_pct = next;
                cur.clamp_scroll();
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::ZoomOut => {
            let cur = browser.current_mut();
            let next = cur.zoom_pct.saturating_sub(ZOOM_STEP_PCT).max(MIN_ZOOM_PCT);
            if next != cur.zoom_pct {
                cur.zoom_pct = next;
                cur.clamp_scroll();
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::ZoomReset => {
            let cur = browser.current_mut();
            if cur.zoom_pct != DEFAULT_ZOOM_PCT {
                cur.zoom_pct = DEFAULT_ZOOM_PCT;
                cur.clamp_scroll();
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::ToggleBookmark => {
            browser.toggle_bookmark(bus);
            ShortcutResult::Redraw
        }
        BrowserShortcut::NextTab => {
            if browser.tabs.len() > 1 {
                browser.active = (browser.active + 1) % browser.tabs.len();
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
        BrowserShortcut::PrevTab => {
            if browser.tabs.len() > 1 {
                browser.active = if browser.active == 0 {
                    browser.tabs.len() - 1
                } else {
                    browser.active - 1
                };
                ShortcutResult::Redraw
            } else {
                ShortcutResult::NoChange
            }
        }
    }
}

/// Dispatches text-editing, pointer-selection, and clipboard events to the active `TextFieldState`
/// (`NODE_URL` omnibox or `NODE_FIND_INPUT` find bar). Returns `Some(redraw)` if consumed.
pub(super) fn try_handle_text_field_event(
    node_id: u64,
    action: &str,
    arg: &str,
    browser: &mut BrowserWindow,
    config: &TabConfig,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
) -> Option<bool> {
    let target_is_url = node_id == NODE_URL
        || (node_id == 0
            && browser.current().url_field.focused
            && !browser.current().find_field.focused);
    let target_is_find = node_id == NODE_FIND_INPUT
        || (node_id == 0 && browser.current().find_open && browser.current().find_field.focused);

    if !target_is_url && !target_is_find {
        return None;
    }

    let is_text_action = matches!(
        action,
        "text"
            | "key"
            | "key_down"
            | "shortcut"
            | "paste"
            | "clipboard_paste"
            | "copy"
            | "clipboard_copy"
            | "cut"
            | "clipboard_cut"
            | "select_all"
            | "blur"
            | "focus_changed"
            | "double_click"
            | "triple_click"
            | "drag"
    );
    if !is_text_action {
        return None;
    }

    let outcome = if target_is_url {
        let cur = browser.current_mut();
        dispatch_field_action(&mut cur.url_field, action, arg, OMNIBOX_TEXT_X, bus)
    } else {
        let cur = browser.current_mut();
        dispatch_field_action(&mut cur.find_field, action, arg, FIND_TEXT_X, bus)
    };

    match outcome {
        TextFieldOutcome::Ignored => None,
        TextFieldOutcome::FocusChanged(_) => Some(true),
        TextFieldOutcome::Changed => {
            if target_is_find {
                let cur = browser.current_mut();
                cur.find_index = 0;
                cur.scroll_to_active_match();
            }
            Some(true)
        }
        TextFieldOutcome::Submitted => {
            if target_is_url {
                let target = browser.current().url_field.text.clone();
                let ok = navigate_active_tab(browser, &target, true, config, bus, downloads_saved);
                if ok {
                    browser.record_visit(&target, bus);
                }
                Some(ok)
            } else {
                let cur = browser.current_mut();
                cur.find_open = true;
                cur.find_field.focused = true;
                cur.find_index = cur.find_index.saturating_add(1);
                cur.scroll_to_active_match();
                Some(true)
            }
        }
    }
}

/// Parses optional pointer coordinates `"x,y"` (with optional `",shift"`) from click/drag args.
pub(super) fn parse_pointer_x_arg(arg: &str) -> Option<(u64, bool)> {
    let mut parts = arg.split(',');
    let x = parts.next()?.trim().parse::<u64>().ok()?;
    let _y = parts.next()?.trim().parse::<u64>().ok()?;
    let shift = parts
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("shift"));
    Some((x, shift))
}

/// Focuses and positions a `TextFieldState` caret from a `"click"` event on its node.
pub(super) fn focus_field_on_click(field: &mut TextFieldState, arg: &str, text_x: u64) {
    if let Some((raw_x, shift)) = parse_pointer_x_arg(arg) {
        let rel_x = raw_x.saturating_sub(text_x);
        field.click_at(rel_x, TYPE_SMALL, WEIGHT_REGULAR, shift);
    } else {
        field.focused = true;
    }
}

fn dispatch_field_action(
    field: &mut TextFieldState,
    action: &str,
    arg: &str,
    text_x: u64,
    bus: &mut impl TabBus,
) -> TextFieldOutcome {
    if matches!(action, "double_click" | "drag")
        && let Some((raw_x, _)) = parse_pointer_x_arg(arg)
    {
        let rel_x = raw_x.saturating_sub(text_x);
        if action == "double_click" {
            field.double_click_at(rel_x, TYPE_SMALL, WEIGHT_REGULAR);
        } else {
            field.drag_to(rel_x, TYPE_SMALL, WEIGHT_REGULAR);
        }
        return TextFieldOutcome::Changed;
    }
    let mut pasted_clip: Option<String> = None;
    let mut copied_out: Option<String> = None;
    let needs_get = matches!(action, "paste" | "clipboard_paste")
        || (matches!(action, "shortcut" | "key" | "key_down")
            && arg.eq_ignore_ascii_case("ctrl+v"));
    if (needs_get && arg.is_empty())
        || (needs_get && !matches!(action, "paste" | "clipboard_paste"))
    {
        pasted_clip = rbus_clipboard_get(bus);
    }
    let outcome = field.handle_action(
        action,
        arg,
        || pasted_clip.take(),
        |s| {
            copied_out = Some(String::from(s));
        },
    );
    if let Some(text) = copied_out {
        rbus_clipboard_set(bus, &text);
    }
    outcome
}
