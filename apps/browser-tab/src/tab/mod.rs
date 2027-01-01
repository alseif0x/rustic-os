// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Stage 1 isolated browser tab state machine, `RBus` scene
//! publisher, local Unicode glyph integrity verifier, and interactive event loop.

mod network;
mod profile;
mod quickjs;
mod scene;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v6;
mod v6_actions;
mod v6_chrome;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ui::{Rect, v5_client_rect};
use rustic_web::{ClickOutcome, HttpMethod, WebPage, parse_url};

use network::*;
use profile::*;
use quickjs::{OriginStorageStore, dispatch_quickjs_click};
use scene::page_window_title;
pub use scene::{
    encode_browser_scene, encode_browser_scene_with_theme, encode_page_scene,
    encode_page_scene_with_toolbar, normalize_role, verify_local_text_glyphs,
};
use v6_actions::{
    BrowserToast, ShortcutResult, dispatch_browser_shortcut, focus_field_on_click,
    handoff_current_tab_to_firefox, navigate_active_tab, navigate_back, navigate_forward,
    open_downloads_in_files, parse_shortcut, rbus_clipboard_set, reload_active_tab,
    trigger_toolbar_download, try_handle_text_field_event,
};
pub use v6_actions::{DEFAULT_ZOOM_PCT, MAX_ZOOM_PCT, MIN_ZOOM_PCT, ZOOM_STEP_PCT};
use v6_chrome::{FIND_TEXT_X, OMNIBOX_TEXT_X};
pub use v6_chrome::{TOAST_BAR_HEIGHT, build_preview_scene};

/// Default window bounds for browser tab windows.
pub const DEFAULT_WIN_X: u64 = 40;
pub const DEFAULT_WIN_Y: u64 = 32;
pub const DEFAULT_WIN_W: u64 = 520;
pub const DEFAULT_WIN_H: u64 = 360;

/// Default maximum interactive UI events processed before clean tab exit.
pub const DEFAULT_MAX_EVENTS: usize = 16;
/// Hard ceiling on interactive events per tab run.
pub const MAX_ALLOWED_EVENTS: usize = 64;
/// Default interactive poll timeout in kernel ticks.
pub const DEFAULT_TIMEOUT_TICKS: u64 = 2500;
/// Maximum raw ARGB image payload serialized inline in one `ui.set_scene` call
/// (leaving ample headroom under `RBusClient`'s 32 KiB call-input VMO slice).
pub(super) const MAX_INLINE_IMAGE_BYTES: usize = 24_576;
/// Minimum valid browser window dimension in pixels.
pub(super) const MIN_WIN_DIM: u64 = 48;
/// Height in pixels of the top multi-tab strip (`y = 0..28`).
pub const TAB_BAR_HEIGHT: u32 = 28;
/// Height in pixels of the navigation toolbar (`y = 28..64`).
pub const TOOLBAR_HEIGHT: u32 = 36;
/// Total browser chrome height (`TAB_BAR_HEIGHT + TOOLBAR_HEIGHT = 64`).
pub const CHROME_HEIGHT: u32 = TAB_BAR_HEIGHT + TOOLBAR_HEIGHT;
/// Height in pixels of the optional in-page Find Bar (`y = 56..84`).
pub const FIND_BAR_HEIGHT: u32 = 28;
/// Maximum simultaneous tabs held inside one isolated browser window.
pub const MAX_TABS: usize = 4;
/// Fixed semantic node IDs for the browser chrome (disjoint from DOM IDs).
pub const NODE_BACK: u64 = 9001;
pub const NODE_RELOAD: u64 = 9002;
pub const NODE_URL: u64 = 9003;
pub const NODE_GO: u64 = 9004;
pub const NODE_NEW_TAB: u64 = 9005;
pub const NODE_CLOSE_TAB: u64 = 9006;
pub const NODE_BOOKMARK: u64 = 9007;
pub const NODE_DOWNLOAD: u64 = 9008;
pub const NODE_LIBRARY: u64 = 9009;
pub const NODE_FORWARD: u64 = 9010;
pub const NODE_FIND_TOGGLE: u64 = 9011;
pub const NODE_FIND_INPUT: u64 = 9012;
pub const NODE_FIND_NEXT: u64 = 9013;
pub const NODE_FIND_CLOSE: u64 = 9014;
pub const NODE_OPEN_FIREFOX: u64 = 9015;
pub const NODE_OPEN_DOWNLOAD_DIR: u64 = 9016;
pub const NODE_TOAST_DISMISS: u64 = 9017;
pub const NODE_TAB_BASE: u64 = 9100;
pub const NODE_TAB_CLOSE_BASE: u64 = 9200;

pub(super) const MAX_HISTORY_BACK: usize = 32;

/// Sensitive VFS path probed when `probe_vfs_denied=1` to verify tab isolation.
pub const VFS_ISOLATION_PROBE_PATH: &str = "/etc/ssl/ca.der";

/// Execution mode of the browser tab process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabMode {
    Once,
    Interactive,
}

/// Parsed space-separated `key=value` tab invocation configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabConfig {
    pub url: String,
    pub ip: Option<String>,
    pub mode: TabMode,
    pub probe_vfs_denied: bool,
    pub user_click_id: Option<String>,
    pub expect_tls_err: Option<String>,
    pub max_events: usize,
    pub timeout_ticks: u64,
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
}

impl TabConfig {
    /// Parses space-separated `key=value` configuration tokens from the argument VMO.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut url: Option<String> = None;
        let mut ip: Option<String> = None;
        let mut mode = TabMode::Once;
        let mut probe_vfs_denied = false;
        let mut user_click_id: Option<String> = None;
        let mut expect_tls_err: Option<String> = None;
        let mut max_events = DEFAULT_MAX_EVENTS;
        let mut timeout_ticks = DEFAULT_TIMEOUT_TICKS;
        let mut win_x = DEFAULT_WIN_X;
        let mut win_y = DEFAULT_WIN_Y;
        let mut win_w = DEFAULT_WIN_W;
        let mut win_h = DEFAULT_WIN_H;

        for token in raw.split_ascii_whitespace() {
            let Some((key, value)) = token.split_once('=') else {
                return Err("malformed_arg");
            };
            if value.is_empty() {
                return Err("empty_arg_value");
            }
            match key {
                "url" => {
                    if !is_about_url(value) && !is_file_url(value) {
                        let parsed = parse_url(value).map_err(|_| "invalid_url")?;
                        if parsed.scheme != "https" {
                            return Err("unsupported_scheme");
                        }
                    }
                    url = Some(String::from(value));
                }
                "ip" => {
                    if value.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                        return Err("invalid_ip");
                    }
                    ip = Some(String::from(value));
                }
                "mode" => match value {
                    "once" => mode = TabMode::Once,
                    "interactive" => mode = TabMode::Interactive,
                    _ => return Err("invalid_mode"),
                },
                "probe_vfs_denied" => match value {
                    "1" | "true" => probe_vfs_denied = true,
                    "0" | "false" => probe_vfs_denied = false,
                    _ => return Err("invalid_probe_vfs_denied"),
                },
                "user_click_id" => {
                    user_click_id = Some(String::from(value));
                }
                "expect_tls_err" => {
                    expect_tls_err = Some(String::from(value));
                }
                "max_events" => {
                    let parsed = value.parse::<usize>().map_err(|_| "invalid_max_events")?;
                    if parsed > MAX_ALLOWED_EVENTS {
                        return Err("invalid_max_events");
                    }
                    max_events = parsed;
                }
                "timeout_ticks" => {
                    timeout_ticks = value.parse::<u64>().map_err(|_| "invalid_timeout_ticks")?;
                }
                "win_x" => {
                    win_x = value.parse::<u64>().map_err(|_| "invalid_win_x")?;
                }
                "win_y" => {
                    win_y = value.parse::<u64>().map_err(|_| "invalid_win_y")?;
                }
                "win_w" => {
                    let parsed = value.parse::<u64>().map_err(|_| "invalid_win_w")?;
                    if parsed < MIN_WIN_DIM {
                        return Err("invalid_win_w");
                    }
                    win_w = parsed;
                }
                "win_h" => {
                    let parsed = value.parse::<u64>().map_err(|_| "invalid_win_h")?;
                    if parsed < MIN_WIN_DIM {
                        return Err("invalid_win_h");
                    }
                    win_h = parsed;
                }
                _ => return Err("unknown_arg"),
            }
        }

        Ok(Self {
            url: url.ok_or("missing_url")?,
            ip,
            mode,
            probe_vfs_denied,
            user_click_id,
            expect_tls_err,
            max_events,
            timeout_ticks,
            win_x,
            win_y,
            win_w,
            win_h,
        })
    }
}

/// Abstract `RBus` transport and timer interface consumed by [`execute`].
pub trait TabBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Structured success summary produced by [`execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabReport {
    pub window_id: u64,
    pub vfs_denied_ok: bool,
    pub user_click_ok: bool,
    pub tls_rejected: Option<String>,
    pub images_loaded: usize,
    pub events_handled: usize,
    pub downloads_saved: usize,
    pub replaced_chars: u64,
    pub final_url: String,
    pub js_engine: String,
}

impl TabReport {
    pub fn format_line(&self) -> String {
        if let Some(ref reason) = self.tls_rejected {
            format!(
                "BROWSER_TAB ok tls_rejected={} vfs_denied={} url={}\r\n",
                reason,
                u8::from(self.vfs_denied_ok),
                self.final_url
            )
        } else if self.downloads_saved > 0 {
            format!(
                "BROWSER_TAB ok window_id={} vfs_denied={} user_click_ok={} images={} events={} downloads={} replaced={} js={} url={}\r\n",
                self.window_id,
                u8::from(self.vfs_denied_ok),
                u8::from(self.user_click_ok),
                self.images_loaded,
                self.events_handled,
                self.downloads_saved,
                self.replaced_chars,
                self.js_engine,
                self.final_url
            )
        } else {
            format!(
                "BROWSER_TAB ok window_id={} vfs_denied={} user_click_ok={} images={} events={} replaced={} js={} url={}\r\n",
                self.window_id,
                u8::from(self.vfs_denied_ok),
                u8::from(self.user_click_ok),
                self.images_loaded,
                self.events_handled,
                self.replaced_chars,
                self.js_engine,
                self.final_url
            )
        }
    }
}

/// Structured error report produced by [`execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl TabFailure {
    pub fn format_line(&self) -> String {
        format!(
            "BROWSER_TAB err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

/// Runs the isolated browser tab lifecycle over `bus`.
pub fn execute(config: &TabConfig, bus: &mut impl TabBus) -> Result<TabReport, TabFailure> {
    let mut vfs_denied_ok = false;
    if config.probe_vfs_denied {
        probe_vfs_isolation(bus)?;
        vfs_denied_ok = true;
    }

    // W5 negative TLS verification: verify exact rejection, open NO window, exit 0 cleanly.
    if let Some(ref expected_err) = config.expect_tls_err {
        return match fetch_https_raw(
            &config.url,
            config.ip.as_deref(),
            HttpMethod::Get,
            None,
            bus,
        ) {
            Ok((status, _)) => Err(TabFailure {
                stage: "tls_expect",
                reason: format!("unexpected_https_success_status_{status}"),
                exit_code: 3,
            }),
            Err((RBusError::Denied, actual)) if actual == *expected_err => Ok(TabReport {
                window_id: 0,
                vfs_denied_ok,
                user_click_ok: false,
                tls_rejected: Some(actual),
                images_loaded: 0,
                events_handled: 0,
                downloads_saved: 0,
                replaced_chars: 0,
                final_url: config.url.clone(),
                js_engine: String::from("none"),
            }),
            Err((_, actual)) => Err(TabFailure {
                stage: "tls_expect",
                reason: format!("expected_{expected_err}_got_{actual}"),
                exit_code: 3,
            }),
        };
    }

    let win_rect = Rect::new(
        i32::try_from(config.win_x).unwrap_or(0),
        i32::try_from(config.win_y).unwrap_or(0),
        u32::try_from(config.win_w).unwrap_or(DEFAULT_WIN_W as u32),
        u32::try_from(config.win_h).unwrap_or(DEFAULT_WIN_H as u32),
    );
    let client_rect = v5_client_rect(win_rect, 0, 100);
    let client_w = client_rect.w.max(64);
    let client_h = client_rect.h.max(64);
    let page_h = client_h.saturating_sub(CHROME_HEIGHT).max(32);
    let strict_font_check = config.mode == TabMode::Once;

    let (window_id, mut browser, mut replaced_chars) = if config.mode == TabMode::Interactive {
        // Open the window and paint an immediate loading frame BEFORE any profile `fs.read`
        // or remote HTTPS fetch so the user sees the browser immediately and avoids any
        // Supervisor `ReclaimAndLaunch` race.
        let wid = open_tab_window("RusticBrowser", config, bus)?;
        let loading_html = format!(
            "<html><head><title>RusticBrowser</title></head><body><p>Loading {}...</p></body></html>",
            config.url
        );
        let loading_page = WebPage::load(&config.url, &loading_html, client_w, page_h);
        let loading_doc = LoadedDocument {
            page: loading_page,
            html: loading_html,
            cached_stylesheets: Vec::new(),
            cached_scripts: Vec::new(),
            cached_images: Vec::new(),
        };
        let mut browser = BrowserWindow::new(
            TabSession::new(loading_doc, client_w, client_h),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            OriginStorageStore::default(),
        );
        if let Err(err) = push_scene(wid, &browser, false, bus) {
            close_tab_window(wid, bus);
            return Err(err);
        }

        let home_dir = if !config.probe_vfs_denied {
            resolve_user_home(bus)
        } else {
            None
        };
        let persisted_bookmarks = home_dir
            .as_deref()
            .map(|h| load_profile_list(h, "bookmarks.txt", bus))
            .unwrap_or_default();
        let persisted_history = home_dir
            .as_deref()
            .map(|h| load_profile_list(h, "history.txt", bus))
            .unwrap_or_default();
        let persisted_downloads = home_dir
            .as_deref()
            .map(|h| load_downloads_log(h, bus))
            .unwrap_or_default();
        browser.bookmarks = persisted_bookmarks;
        browser.recent_history = persisted_history;
        browser.downloads = persisted_downloads;
        browser.home_dir = home_dir;
        let _ = browser.sync_theme(bus);

        let initial_doc = if is_about_url(&config.url) {
            let pal = browser.theme.palette();
            let html = render_about_page_themed(
                &config.url,
                &browser.bookmarks,
                &browser.recent_history,
                &browser.downloads,
                browser.home_dir.as_deref(),
                &pal,
            );
            let page = WebPage::load(&config.url, &html, client_w, page_h);
            LoadedDocument {
                page,
                html,
                cached_stylesheets: Vec::new(),
                cached_scripts: Vec::new(),
                cached_images: Vec::new(),
            }
        } else {
            let fetch_res = fetch_html_document(
                &config.url,
                config.ip.as_deref(),
                HttpMethod::Get,
                None,
                bus,
            )
            .and_then(|initial_html| {
                load_page_with_assets(
                    &config.url,
                    initial_html,
                    client_w,
                    page_h,
                    config.ip.as_deref(),
                    &mut browser.origin_storage,
                    bus,
                )
            });
            match fetch_res {
                Ok(doc) => doc,
                Err(err) => {
                    close_tab_window(wid, bus);
                    return Err(err);
                }
            }
        };
        browser.current_mut().install_document(initial_doc, false);
        if !is_about_url(&config.url) {
            browser.record_visit(&config.url, bus);
        }
        let replaced = match push_scene(wid, &browser, false, bus) {
            Ok(r) => r,
            Err(err) => {
                close_tab_window(wid, bus);
                return Err(err);
            }
        };
        (wid, browser, replaced)
    } else {
        let mut origin_storage = OriginStorageStore::default();
        let initial_doc = if is_about_url(&config.url) {
            let html = render_about_page(&config.url, &[], &[], &[], None);
            let page = WebPage::load(&config.url, &html, client_w, page_h);
            LoadedDocument {
                page,
                html,
                cached_stylesheets: Vec::new(),
                cached_scripts: Vec::new(),
                cached_images: Vec::new(),
            }
        } else {
            let initial_html = fetch_html_document(
                &config.url,
                config.ip.as_deref(),
                HttpMethod::Get,
                None,
                bus,
            )?;
            load_page_with_assets(
                &config.url,
                initial_html,
                client_w,
                page_h,
                config.ip.as_deref(),
                &mut origin_storage,
                bus,
            )?
        };
        let mut browser = BrowserWindow::new(
            TabSession::new(initial_doc, client_w, client_h),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            origin_storage,
        );
        if browser.sync_theme(bus) {
            browser.refresh_about_tabs_for_theme();
        }
        let title = page_window_title(&browser.current().page);
        let wid = open_tab_window(&title, config, bus)?;
        let replaced = match push_scene(wid, &browser, strict_font_check, bus) {
            Ok(r) => r,
            Err(err) => {
                close_tab_window(wid, bus);
                return Err(err);
            }
        };
        (wid, browser, replaced)
    };

    let mut downloads_saved = 0usize;
    let mut user_click_ok = false;
    if let Some(ref dom_id) = config.user_click_id {
        let Some(target_id) = browser.current().page.dom().get_element_by_id(dom_id) else {
            close_tab_window(window_id, bus);
            return Err(TabFailure {
                stage: "user_click",
                reason: format!("dom_id_not_found_{dom_id}"),
                exit_code: 7,
            });
        };
        let handled_by_qjs = {
            let mut storage = core::mem::take(&mut browser.origin_storage);
            let handled = dispatch_quickjs_click(
                &mut browser.current_mut().page,
                target_id,
                config.ip.as_deref(),
                &mut storage,
                bus,
            );
            browser.origin_storage = storage;
            handled
        };
        let outcome = if handled_by_qjs {
            Ok(ClickOutcome::DomUpdated)
        } else {
            let cur = browser.current_mut();
            let mut bridge = TabFetchBridge {
                base_url: String::from(cur.page.base_url()),
                ip: config.ip.clone(),
                bus,
            };
            cur.page
                .click_with_fetcher(target_id, Some(&mut bridge))
                .map_err(|_| TabFailure {
                    stage: "user_click",
                    reason: String::from("click_failed"),
                    exit_code: 7,
                })
        };
        let outcome = match outcome {
            Ok(o) => o,
            Err(err) => {
                close_tab_window(window_id, bus);
                return Err(err);
            }
        };
        let bms = browser.bookmarks.clone();
        let hist = browser.recent_history.clone();
        let home = browser.home_dir.clone();
        let pal = browser.theme.palette();
        let mut dls = core::mem::take(&mut browser.downloads);
        let mut storage = core::mem::take(&mut browser.origin_storage);
        let prev_dl = downloads_saved;
        let click_apply = apply_click_outcome(
            outcome,
            browser.current_mut(),
            config.ip.as_deref(),
            &mut storage,
            bus,
            &mut downloads_saved,
            &bms,
            &hist,
            &mut dls,
            home.as_deref(),
            &pal,
        );
        browser.origin_storage = storage;
        let newly_saved = if downloads_saved > prev_dl {
            dls.first().map(|e| (e.saved_path.clone(), e.bytes))
        } else {
            None
        };
        browser.downloads = dls;
        if let Some((dest, bytes)) = newly_saved {
            browser.last_download_path = Some(dest.clone());
            browser.toast = Some(BrowserToast::download_saved(&dest, bytes));
        }
        if let Err(err) = click_apply {
            close_tab_window(window_id, bus);
            return Err(err);
        }
        replaced_chars = match push_scene(window_id, &browser, strict_font_check, bus) {
            Ok(r) => r,
            Err(err) => {
                close_tab_window(window_id, bus);
                return Err(err);
            }
        };
        user_click_ok = true;
    }

    let mut events_handled = 0usize;
    if config.mode == TabMode::Interactive {
        let loop_start_ticks = bus.clock_ticks();
        let deadline = (config.timeout_ticks > 0)
            .then(|| loop_start_ticks.saturating_add(config.timeout_ticks));
        let mut closed_cleanly = false;
        let mut pending_redraw = false;
        let mut idle_polls = 0u32;

        while config.max_events == 0 || events_handled < config.max_events {
            let mut poll_args = vec![(String::from("window_id"), Value::U64(window_id))];
            if !pending_redraw
                && browser.current().page.pending_timer_count() == 0
                && (config.timeout_ticks == 0 || config.timeout_ticks >= 50)
            {
                poll_args.push((String::from("wait_ticks"), Value::U64(5)));
            }
            let poll_req = CallRequest {
                service: String::from("ui"),
                action: String::from("poll_event"),
                resource: String::from("service:ui"),
                args: poll_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let poll_resp = match bus.call(&poll_req) {
                Ok(resp) => resp,
                Err(_) => break,
            };
            if let Err(err) = poll_resp.status {
                if err == RBusError::NotFound {
                    closed_cleanly = true;
                    break;
                }
                close_tab_window(window_id, bus);
                return Err(TabFailure {
                    stage: "poll_event",
                    reason: String::from(call_error_detail(&poll_resp, err)),
                    exit_code: 8,
                });
            }

            let has_event = poll_resp
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                idle_polls = idle_polls.saturating_add(1);
                if idle_polls >= 24 {
                    idle_polls = 0;
                    if browser.sync_theme(bus) {
                        browser.refresh_about_tabs_for_theme();
                        pending_redraw = true;
                    }
                }
                let elapsed_ms = bus
                    .clock_ticks()
                    .saturating_sub(loop_start_ticks)
                    .saturating_mul(10);
                if browser.current().page.pending_timer_count() > 0
                    && browser.current_mut().page.tick_timers(elapsed_ms) > 0
                {
                    pending_redraw = true;
                }
                if pending_redraw {
                    replaced_chars = match push_scene(window_id, &browser, false, bus) {
                        Ok(r) => r,
                        Err(err) => {
                            close_tab_window(window_id, bus);
                            return Err(err);
                        }
                    };
                    pending_redraw = false;
                }
                if deadline.is_some_and(|limit| bus.clock_ticks() >= limit) {
                    break;
                }
                bus.sleep_briefly();
                continue;
            }

            idle_polls = 0;
            events_handled += 1;
            let node_id = poll_resp
                .payload
                .get("node_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let action = poll_resp
                .payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("");
            let arg = poll_resp
                .payload
                .get("arg")
                .and_then(Value::as_str)
                .unwrap_or("");

            let redraw = if action == "close" {
                close_tab_window(window_id, bus);
                closed_cleanly = true;
                break;
            } else if action == "shell_config_changed" {
                let _ = browser.sync_theme(bus);
                browser.refresh_about_tabs_for_theme();
                true
            } else if action == "resize" {
                if let Some((new_w, new_h)) = parse_size_arg(arg) {
                    browser.resize_all(new_w, new_h);
                    true
                } else {
                    false
                }
            } else if action == "scroll" {
                if let Ok(delta) = arg.trim().parse::<i32>() {
                    // Positive wheel delta scrolls up (decreases scroll_y); negative scrolls down.
                    browser.current_mut().scroll_by(delta.saturating_mul(-32))
                } else {
                    false
                }
            } else if action == "key" && matches!(arg, "PageUp" | "PageDown") {
                let cur = browser.current_mut();
                let step = (cur.page_h() as i32 / 2).max(64);
                cur.scroll_by(if arg == "PageUp" { -step } else { step })
            } else if let Some(shortcut) = parse_shortcut(action, arg) {
                match dispatch_browser_shortcut(
                    shortcut,
                    window_id,
                    &mut browser,
                    config,
                    bus,
                    &mut downloads_saved,
                ) {
                    ShortcutResult::Redraw => true,
                    ShortcutResult::NoChange => false,
                    ShortcutResult::CloseWindow => {
                        closed_cleanly = true;
                        break;
                    }
                }
            } else if let Some(field_redraw) = try_handle_text_field_event(
                node_id,
                action,
                arg,
                &mut browser,
                config,
                bus,
                &mut downloads_saved,
            ) {
                field_redraw
            } else {
                match action {
                    "clipboard_copy" => {
                        if node_id != NODE_URL {
                            let url = String::from(browser.current().page.base_url());
                            rbus_clipboard_set(bus, &url);
                        }
                        false
                    }
                    "focus" => {
                        let cur = browser.current_mut();
                        if node_id == NODE_URL {
                            cur.url_field.focused = true;
                            cur.find_field.focused = false;
                        } else if node_id == NODE_FIND_INPUT {
                            cur.find_open = true;
                            cur.find_field.focused = true;
                            cur.url_field.focused = false;
                        } else {
                            cur.url_field.focused = false;
                            cur.find_field.focused = false;
                            let _ = cur.page.focus_node(node_id as usize);
                        }
                        true
                    }
                    "set_value" => {
                        let cur = browser.current_mut();
                        if node_id == NODE_URL {
                            cur.url_field.set_text(arg);
                            cur.url_field.focused = true;
                            cur.find_field.focused = false;
                            true
                        } else if node_id == NODE_FIND_INPUT {
                            cur.find_open = true;
                            cur.find_field.focused = true;
                            cur.url_field.focused = false;
                            cur.find_field.set_text(arg);
                            cur.find_index = 0;
                            cur.scroll_to_active_match();
                            true
                        } else {
                            cur.url_field.focused = false;
                            cur.find_field.focused = false;
                            cur.page.set_value(node_id as usize, arg).is_ok()
                        }
                    }
                    "click" => match node_id {
                        id if (NODE_TAB_BASE..NODE_TAB_BASE + MAX_TABS as u64).contains(&id) => {
                            let idx = (id - NODE_TAB_BASE) as usize;
                            if idx < browser.tabs.len() && idx != browser.active {
                                browser.active = idx;
                                true
                            } else {
                                false
                            }
                        }
                        id if (NODE_TAB_CLOSE_BASE..NODE_TAB_CLOSE_BASE + MAX_TABS as u64)
                            .contains(&id) =>
                        {
                            let idx = (id - NODE_TAB_CLOSE_BASE) as usize;
                            if browser.tabs.len() > 1 && idx < browser.tabs.len() {
                                browser.tabs.remove(idx);
                                if browser.active > idx || browser.active >= browser.tabs.len() {
                                    browser.active = browser
                                        .active
                                        .saturating_sub(1)
                                        .min(browser.tabs.len() - 1);
                                }
                                true
                            } else {
                                false
                            }
                        }
                        NODE_NEW_TAB => {
                            if browser.tabs.len() < MAX_TABS {
                                let target_url = if !arg.trim().is_empty() {
                                    String::from(arg.trim())
                                } else {
                                    String::from(browser.current().page.base_url())
                                };
                                let cw = browser.current().client_w;
                                let ch = browser.current().client_h;
                                let ph = browser.current().page_h();
                                let pal = browser.theme.palette();
                                let doc_opt = if is_about_url(&target_url) {
                                    let html = render_about_page_themed(
                                        &target_url,
                                        &browser.bookmarks,
                                        &browser.recent_history,
                                        &browser.downloads,
                                        browser.home_dir.as_deref(),
                                        &pal,
                                    );
                                    let page = WebPage::load(&target_url, &html, cw, ph);
                                    Some(LoadedDocument {
                                        page,
                                        html,
                                        cached_stylesheets: Vec::new(),
                                        cached_scripts: Vec::new(),
                                        cached_images: Vec::new(),
                                    })
                                } else {
                                    fetch_html_document(
                                        &target_url,
                                        config.ip.as_deref(),
                                        HttpMethod::Get,
                                        None,
                                        bus,
                                    )
                                    .ok()
                                    .and_then(|html| {
                                        load_page_with_assets(
                                            &target_url,
                                            html,
                                            cw,
                                            ph,
                                            config.ip.as_deref(),
                                            &mut browser.origin_storage,
                                            bus,
                                        )
                                        .ok()
                                    })
                                };
                                if let Some(doc) = doc_opt {
                                    browser.tabs.push(TabSession::new(doc, cw, ch));
                                    browser.active = browser.tabs.len() - 1;
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        }
                        NODE_CLOSE_TAB => {
                            if browser.tabs.len() > 1 {
                                browser.tabs.remove(browser.active);
                                if browser.active >= browser.tabs.len() {
                                    browser.active = browser.tabs.len() - 1;
                                }
                                true
                            } else {
                                false
                            }
                        }
                        NODE_BOOKMARK => {
                            browser.toggle_bookmark(bus);
                            true
                        }
                        NODE_LIBRARY => navigate_active_tab(
                            &mut browser,
                            "about:home",
                            true,
                            config,
                            bus,
                            &mut downloads_saved,
                        ),
                        NODE_DOWNLOAD => trigger_toolbar_download(
                            &mut browser,
                            config,
                            bus,
                            &mut downloads_saved,
                        ),
                        NODE_OPEN_FIREFOX => handoff_current_tab_to_firefox(&mut browser, bus),
                        NODE_OPEN_DOWNLOAD_DIR => open_downloads_in_files(&mut browser, bus),
                        NODE_TOAST_DISMISS => {
                            browser.toast = None;
                            true
                        }
                        NODE_FIND_TOGGLE => {
                            let cur = browser.current_mut();
                            cur.find_open = !cur.find_open;
                            cur.find_field.focused = cur.find_open;
                            cur.url_field.focused = false;
                            if cur.find_open {
                                cur.scroll_to_active_match();
                            }
                            true
                        }
                        NODE_FIND_INPUT => {
                            let cur = browser.current_mut();
                            cur.find_open = true;
                            focus_field_on_click(&mut cur.find_field, arg, FIND_TEXT_X);
                            cur.url_field.focused = false;
                            true
                        }
                        NODE_FIND_NEXT => {
                            let cur = browser.current_mut();
                            if cur.find_open && !cur.find_field.text.trim().is_empty() {
                                cur.find_index = cur.find_index.saturating_add(1);
                                cur.scroll_to_active_match();
                                true
                            } else {
                                false
                            }
                        }
                        NODE_FIND_CLOSE => {
                            let cur = browser.current_mut();
                            cur.find_open = false;
                            cur.find_field.focused = false;
                            true
                        }
                        NODE_BACK => navigate_back(&mut browser, config, bus, &mut downloads_saved),
                        NODE_FORWARD => {
                            navigate_forward(&mut browser, config, bus, &mut downloads_saved)
                        }
                        NODE_RELOAD => {
                            reload_active_tab(&mut browser, config, bus, &mut downloads_saved)
                        }
                        NODE_URL => {
                            let cur = browser.current_mut();
                            focus_field_on_click(&mut cur.url_field, arg, OMNIBOX_TEXT_X);
                            cur.find_field.focused = false;
                            true
                        }
                        NODE_GO => {
                            let target = browser.current().url_field.text.clone();
                            let ok = navigate_active_tab(
                                &mut browser,
                                &target,
                                true,
                                config,
                                bus,
                                &mut downloads_saved,
                            );
                            if ok {
                                browser.record_visit(&target, bus);
                            }
                            ok
                        }
                        _ => {
                            let bms = browser.bookmarks.clone();
                            let hist = browser.recent_history.clone();
                            let home = browser.home_dir.clone();
                            let pal = browser.theme.palette();
                            let mut dls = core::mem::take(&mut browser.downloads);
                            let mut storage = core::mem::take(&mut browser.origin_storage);
                            let prev_dl = downloads_saved;
                            let cur = browser.current_mut();
                            cur.url_field.focused = false;
                            let click_res = if dispatch_quickjs_click(
                                &mut cur.page,
                                node_id as usize,
                                config.ip.as_deref(),
                                &mut storage,
                                bus,
                            ) {
                                Ok(ClickOutcome::DomUpdated)
                            } else {
                                let mut bridge = TabFetchBridge {
                                    base_url: String::from(cur.page.base_url()),
                                    ip: config.ip.clone(),
                                    bus,
                                };
                                cur.page
                                    .click_with_fetcher(node_id as usize, Some(&mut bridge))
                            };
                            if let Ok(outcome) = click_res {
                                let navigated_url = match &outcome {
                                    ClickOutcome::Navigate(u) if u.starts_with("https://") => {
                                        Some(u.clone())
                                    }
                                    _ => None,
                                };
                                if let Err(err) = apply_click_outcome(
                                    outcome,
                                    cur,
                                    config.ip.as_deref(),
                                    &mut storage,
                                    bus,
                                    &mut downloads_saved,
                                    &bms,
                                    &hist,
                                    &mut dls,
                                    home.as_deref(),
                                    &pal,
                                ) {
                                    browser.origin_storage = storage;
                                    browser.downloads = dls;
                                    close_tab_window(window_id, bus);
                                    return Err(err);
                                }
                                browser.origin_storage = storage;
                                let newly_saved = if downloads_saved > prev_dl {
                                    dls.first().map(|e| (e.saved_path.clone(), e.bytes))
                                } else {
                                    None
                                };
                                browser.downloads = dls;
                                if let Some((dest, bytes)) = newly_saved {
                                    browser.last_download_path = Some(dest.clone());
                                    browser.toast =
                                        Some(BrowserToast::download_saved(&dest, bytes));
                                }
                                if let Some(u) = navigated_url {
                                    browser.record_visit(&u, bus);
                                }
                                true
                            } else {
                                browser.origin_storage = storage;
                                browser.downloads = dls;
                                false
                            }
                        }
                    },
                    "submit" => {
                        if node_id == NODE_FIND_INPUT {
                            let cur = browser.current_mut();
                            if !arg.is_empty() {
                                cur.find_field.set_text(arg);
                            }
                            cur.find_open = true;
                            cur.find_field.focused = true;
                            cur.find_index = cur.find_index.saturating_add(1);
                            cur.scroll_to_active_match();
                            true
                        } else if node_id == NODE_URL {
                            if !arg.trim().is_empty() {
                                browser.current_mut().url_field.set_text(arg.trim());
                            }
                            let target = browser.current().url_field.text.clone();
                            let ok = navigate_active_tab(
                                &mut browser,
                                &target,
                                true,
                                config,
                                bus,
                                &mut downloads_saved,
                            );
                            if ok {
                                browser.record_visit(&target, bus);
                            }
                            ok
                        } else {
                            let mut storage = core::mem::take(&mut browser.origin_storage);
                            let cur = browser.current_mut();
                            cur.url_field.focused = false;
                            let ok = if let Ok(sub) = cur.page.submit_form(node_id as usize) {
                                match dispatch_submission(
                                    &sub,
                                    cur.client_w,
                                    cur.page_h(),
                                    config.ip.as_deref(),
                                    &mut storage,
                                    bus,
                                ) {
                                    Ok(doc) => {
                                        cur.install_document(doc, true);
                                        true
                                    }
                                    Err(err) => {
                                        browser.origin_storage = storage;
                                        close_tab_window(window_id, bus);
                                        return Err(err);
                                    }
                                }
                            } else {
                                false
                            };
                            browser.origin_storage = storage;
                            ok
                        }
                    }
                    _ => false,
                }
            };

            if redraw {
                if matches!(action, "set_value" | "scroll") {
                    pending_redraw = true;
                } else {
                    replaced_chars = match push_scene(window_id, &browser, false, bus) {
                        Ok(r) => r,
                        Err(err) => {
                            close_tab_window(window_id, bus);
                            return Err(err);
                        }
                    };
                    pending_redraw = false;
                }
            }
        }

        if !closed_cleanly {
            close_tab_window(window_id, bus);
        }
    }

    Ok(TabReport {
        window_id,
        vfs_denied_ok,
        user_click_ok,
        tls_rejected: None,
        images_loaded: browser.total_images(),
        events_handled,
        downloads_saved,
        replaced_chars,
        final_url: browser.current().page.base_url().to_string(),
        js_engine: String::from(browser.current().page.js_engine_name()),
    })
}
