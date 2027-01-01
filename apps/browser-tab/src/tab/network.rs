// SPDX-License-Identifier: Apache-2.0
//! Isolated HTTPS/asset fetching, multi-tab session state, and compositor window RPCs.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, TextFieldState, ThemePalette, parse_shell_config,
    query_shell_config_request,
};
use rustic_web::{
    ClickOutcome, FormSubmission, HttpMethod, JsFetchHandler, WebPage, parse_url, resolve_url,
};

use super::profile::*;
use super::quickjs::{OriginStorageStore, run_page_scripts};
use super::scene::{
    encode_browser_scene_v6, find_text_matches, page_window_title, scale_i32, scale_u32,
};
use super::v6_actions::{BrowserToast, DEFAULT_ZOOM_PCT};
use super::*;

/// Hard memory bound on a single streamed HTTPS GET page (2 MiB).
const MAX_STREAM_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum `net.https_stream_poll` iterations per streamed page fetch.
const MAX_STREAM_POLLS: usize = 512;
/// Maximum consecutive empty `net.https_stream_poll` responses before timing out.
const MAX_STREAM_EMPTY_POLLS: usize = 120;

pub(super) fn call_error_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    if let Some(s) = resp.payload.as_str().filter(|s| !s.is_empty()) {
        return s;
    }
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
}

pub(super) fn probe_vfs_isolation(bus: &mut impl TabBus) -> Result<(), TabFailure> {
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: String::from(VFS_ISOLATION_PROBE_PATH),
        args: vec![(
            String::from("path"),
            Value::Str(String::from(VFS_ISOLATION_PROBE_PATH)),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    match bus.call(&req) {
        Err(RBusError::Denied) => Ok(()),
        Ok(resp) => match resp.status {
            Err(RBusError::Denied) => Ok(()),
            Ok(()) => Err(TabFailure {
                stage: "probe_vfs",
                reason: String::from("vfs_unexpectedly_allowed"),
                exit_code: 2,
            }),
            Err(other) => Err(TabFailure {
                stage: "probe_vfs",
                reason: String::from(call_error_detail(&resp, other)),
                exit_code: 2,
            }),
        },
        Err(other) => Err(TabFailure {
            stage: "probe_vfs",
            reason: String::from(other.as_str()),
            exit_code: 2,
        }),
    }
}

pub(super) fn fetch_https_raw(
    url: &str,
    ip: Option<&str>,
    method: HttpMethod,
    post_body: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<(u64, Vec<u8>), (RBusError, String)> {
    let parsed = parse_url(url).map_err(|_| (RBusError::Invalid, String::from("invalid_url")))?;
    if parsed.scheme != "https" {
        return Err((RBusError::Invalid, String::from("unsupported_scheme")));
    }

    let host_unb = String::from(parsed.host_unbracketed());
    let host_is_ip_literal = host_unb.contains(':')
        || (host_unb.split('.').count() == 4
            && host_unb.split('.').all(|p| p.parse::<u8>().is_ok()));
    let effective_ip = ip.filter(|_| !host_is_ip_literal);
    let mut args = vec![
        (String::from("host"), Value::Str(host_unb.clone())),
        (String::from("port"), Value::U64(u64::from(parsed.port))),
        (
            String::from("path"),
            Value::Str(parsed.path_and_query.clone()),
        ),
    ];
    let action = match method {
        HttpMethod::Get => "https_get",
        HttpMethod::Post => {
            let body = post_body.unwrap_or("");
            args.push((String::from("body"), Value::Str(String::from(body))));
            "https_post"
        }
    };
    if let Some(pinned_ip) = effective_ip {
        args.push((String::from("ip"), Value::Str(String::from(pinned_ip))));
    }

    let req = CallRequest {
        service: String::from("net"),
        action: String::from(action),
        resource: String::from("service:net"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };

    let resp = match bus.call(&req) {
        Ok(resp) => resp,
        Err(RBusError::TooLarge) if method == HttpMethod::Get => {
            return fetch_https_stream_get(
                &host_unb,
                parsed.port,
                &parsed.path_and_query,
                effective_ip,
                bus,
            );
        }
        Err(err) => return Err((err, String::from(err.as_str()))),
    };
    if let Err(err) = resp.status {
        if err == RBusError::TooLarge && method == HttpMethod::Get {
            return fetch_https_stream_get(
                &host_unb,
                parsed.port,
                &parsed.path_and_query,
                effective_ip,
                bus,
            );
        }
        return Err((err, String::from(call_error_detail(&resp, err))));
    }

    let status = resp
        .payload
        .get("status")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let bytes = match resp.payload.get("body") {
        Some(Value::Str(s)) => s.as_bytes().to_vec(),
        Some(Value::Bytes(b)) => b.clone(),
        _ => Vec::new(),
    };
    Ok((status, bytes))
}

fn fetch_https_stream_get(
    host: &str,
    port: u16,
    path: &str,
    ip: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<(u64, Vec<u8>), (RBusError, String)> {
    let mut start_args = vec![
        (String::from("method"), Value::Str(String::from("GET"))),
        (String::from("host"), Value::Str(String::from(host))),
        (String::from("port"), Value::U64(u64::from(port))),
        (String::from("path"), Value::Str(String::from(path))),
    ];
    if let Some(pinned_ip) = ip {
        start_args.push((String::from("ip"), Value::Str(String::from(pinned_ip))));
    }
    let start_req = CallRequest {
        service: String::from("net"),
        action: String::from("https_stream_start"),
        resource: String::from("service:net"),
        args: start_args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let start_resp = bus
        .call(&start_req)
        .map_err(|err| (err, String::from(err.as_str())))?;
    if let Err(err) = start_resp.status {
        return Err((err, String::from(call_error_detail(&start_resp, err))));
    }
    let Some(stream_id) = start_resp
        .payload
        .get("stream_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
    else {
        return Err((RBusError::Io, String::from("missing_stream_id")));
    };
    let mut status = start_resp
        .payload
        .get("status")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut body = Vec::new();
    let mut empty_polls = 0usize;

    for _ in 0..MAX_STREAM_POLLS {
        let poll_req = CallRequest {
            service: String::from("net"),
            action: String::from("https_stream_poll"),
            resource: String::from("service:net"),
            args: vec![(String::from("stream_id"), Value::U64(stream_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = bus
            .call(&poll_req)
            .map_err(|err| (err, String::from(err.as_str())))?;
        if let Err(err) = resp.status {
            return Err((err, String::from(call_error_detail(&resp, err))));
        }
        let poll_status = resp
            .payload
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if poll_status != 0 {
            status = poll_status;
        }
        let chunk: &[u8] = match resp.payload.get("chunk") {
            Some(Value::Str(s)) => s.as_bytes(),
            Some(Value::Bytes(b)) => b.as_slice(),
            _ => b"",
        };
        if !chunk.is_empty() {
            empty_polls = 0;
            if body.len().saturating_add(chunk.len()) > MAX_STREAM_PAGE_BYTES {
                return Err((RBusError::TooLarge, String::from("stream_page_too_large")));
            }
            body.extend_from_slice(chunk);
        } else {
            empty_polls += 1;
        }
        if resp
            .payload
            .get("done")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Ok((status, body));
        }
        if empty_polls >= MAX_STREAM_EMPTY_POLLS {
            return Err((RBusError::Io, String::from("stream_timeout")));
        }
        if chunk.is_empty() {
            bus.sleep_briefly();
        }
    }
    Err((RBusError::Io, String::from("stream_incomplete")))
}

pub(super) fn is_file_url(url: &str) -> bool {
    file_url_path(url).is_some()
}

pub(super) fn file_url_path(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    let path = trimmed.strip_prefix("file://")?;
    if !path.starts_with('/')
        || path.len() < 2
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || path.contains("..")
    {
        return None;
    }
    Some(path)
}

pub(super) fn fetch_vfs_file_bytes(
    path: &str,
    bus: &mut impl TabBus,
) -> Result<Vec<u8>, (RBusError, String)> {
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: String::from(path),
        args: vec![(String::from("path"), Value::Str(String::from(path)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus
        .call(&req)
        .map_err(|err| (err, String::from(err.as_str())))?;
    if let Err(err) = resp.status {
        return Err((err, String::from(call_error_detail(&resp, err))));
    }
    let bytes = match resp.payload.get("content") {
        Some(Value::Str(s)) => s.as_bytes().to_vec(),
        Some(Value::Bytes(b)) => b.clone(),
        _ => Vec::new(),
    };
    Ok(bytes)
}

pub(super) fn fetch_url_bytes(
    url: &str,
    ip: Option<&str>,
    method: HttpMethod,
    post_body: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<(u64, Vec<u8>), (RBusError, String)> {
    if let Some(path) = file_url_path(url) {
        let bytes = fetch_vfs_file_bytes(path, bus)?;
        return Ok((200, bytes));
    }
    fetch_https_raw(url, ip, method, post_body, bus)
}

pub(super) fn fetch_html_document(
    url: &str,
    ip: Option<&str>,
    method: HttpMethod,
    post_body: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<String, TabFailure> {
    let (status, bytes) =
        fetch_url_bytes(url, ip, method, post_body, bus).map_err(|(_, reason)| TabFailure {
            stage: "fetch",
            reason,
            exit_code: 3,
        })?;
    if !(200..300).contains(&status) {
        return Err(TabFailure {
            stage: "fetch",
            reason: format!("http_{status}"),
            exit_code: 3,
        });
    }
    String::from_utf8(bytes).map_err(|_| TabFailure {
        stage: "fetch",
        reason: String::from("invalid_utf8_html"),
        exit_code: 3,
    })
}

pub(super) struct TabFetchBridge<'a, B: TabBus> {
    pub(super) base_url: String,
    pub(super) ip: Option<String>,
    pub(super) bus: &'a mut B,
}

impl<B: TabBus> JsFetchHandler for TabFetchBridge<'_, B> {
    fn fetch(&mut self, url: &str) -> Result<(u16, String), String> {
        let resolved = resolve_url(&self.base_url, url.trim());
        let (status, bytes) = fetch_https_raw(
            &resolved,
            self.ip.as_deref(),
            HttpMethod::Get,
            None,
            self.bus,
        )
        .map_err(|(_, reason)| reason)?;
        let text = String::from_utf8(bytes).map_err(|_| String::from("invalid_utf8"))?;
        Ok((u16::try_from(status).unwrap_or(500), text))
    }
}

pub(super) struct LoadedDocument {
    pub(super) page: WebPage,
    pub(super) html: String,
    pub(super) cached_stylesheets: Vec<String>,
    pub(super) cached_scripts: Vec<String>,
    pub(super) cached_images: Vec<(String, Vec<u8>)>,
}

pub(super) fn load_page_with_assets(
    url: &str,
    html: String,
    client_w: u32,
    page_h: u32,
    ip: Option<&str>,
    storage: &mut OriginStorageStore,
    bus: &mut impl TabBus,
) -> Result<LoadedDocument, TabFailure> {
    let mut page = WebPage::load_deferred_scripts(url, &html, client_w, page_h);
    let mut cached_stylesheets = Vec::new();
    for css_url in page.stylesheet_urls().into_iter().take(8) {
        if let Ok((status, bytes)) = fetch_url_bytes(&css_url, ip, HttpMethod::Get, None, bus)
            && (200..300).contains(&status)
            && let Ok(css_text) = String::from_utf8(bytes)
        {
            page.add_stylesheet(&css_text);
            cached_stylesheets.push(css_text);
        }
    }
    let cached_scripts = run_page_scripts(&mut page, ip, storage, bus);
    let mut cached_images = Vec::new();

    for raw_src in page.image_sources() {
        let resolved = resolve_url(page.base_url(), &raw_src);
        let (status, bytes) =
            fetch_url_bytes(&resolved, ip, HttpMethod::Get, None, bus).map_err(|(_, reason)| {
                TabFailure {
                    stage: "image",
                    reason,
                    exit_code: 4,
                }
            })?;
        if !(200..300).contains(&status) {
            return Err(TabFailure {
                stage: "image",
                reason: format!("image_http_{status}"),
                exit_code: 4,
            });
        }
        page.attach_image(&resolved, &bytes)
            .map_err(|_| TabFailure {
                stage: "image",
                reason: String::from("image_decode_failed"),
                exit_code: 4,
            })?;
        cached_images.push((resolved, bytes));
    }

    let visible_text = page.extract_text();
    let local_replaced = verify_local_text_glyphs(&visible_text);
    if local_replaced > 0 {
        return Err(TabFailure {
            stage: "font",
            reason: format!("local_replaced_glyphs_{local_replaced}"),
            exit_code: 5,
        });
    }

    Ok(LoadedDocument {
        page,
        html,
        cached_stylesheets,
        cached_scripts,
        cached_images,
    })
}

pub(super) fn open_tab_window(
    title: &str,
    config: &TabConfig,
    bus: &mut impl TabBus,
) -> Result<u64, TabFailure> {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from(title))),
            (String::from("x"), Value::U64(config.win_x)),
            (String::from("y"), Value::U64(config.win_y)),
            (String::from("w"), Value::U64(config.win_w)),
            (String::from("h"), Value::U64(config.win_h)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(|err| TabFailure {
        stage: "ui_open",
        reason: String::from(err.as_str()),
        exit_code: 6,
    })?;
    if let Err(err) = resp.status {
        return Err(TabFailure {
            stage: "ui_open",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 6,
        });
    }
    resp.payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| TabFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 6,
        })
}

pub(super) struct TabSession {
    pub(super) page: WebPage,
    pub(super) current_html: String,
    pub(super) cached_stylesheets: Vec<String>,
    pub(super) cached_scripts: Vec<String>,
    pub(super) cached_images: Vec<(String, Vec<u8>)>,
    pub(super) history_back: Vec<String>,
    pub(super) history_forward: Vec<String>,
    pub(super) url_field: TextFieldState,
    pub(super) find_open: bool,
    pub(super) find_field: TextFieldState,
    pub(super) find_index: usize,
    pub(super) zoom_pct: u16,
    pub(super) client_w: u32,
    pub(super) client_h: u32,
    pub(super) scroll_y: i32,
    pub(super) total_images: usize,
}

impl TabSession {
    pub(super) fn new(doc: LoadedDocument, client_w: u32, client_h: u32) -> Self {
        let url_field =
            TextFieldState::with_text(doc.page.base_url(), "Search or enter HTTPS address...");
        let total_images = doc.cached_images.len();
        Self {
            page: doc.page,
            current_html: doc.html,
            cached_stylesheets: doc.cached_stylesheets,
            cached_scripts: doc.cached_scripts,
            cached_images: doc.cached_images,
            history_back: Vec::new(),
            history_forward: Vec::new(),
            url_field,
            find_open: false,
            find_field: TextFieldState::new("Find in page..."),
            find_index: 0,
            zoom_pct: DEFAULT_ZOOM_PCT,
            client_w,
            client_h,
            scroll_y: 0,
            total_images,
        }
    }

    pub(super) fn top_chrome(&self) -> u32 {
        CHROME_HEIGHT + if self.find_open { FIND_BAR_HEIGHT } else { 0 }
    }

    pub(super) fn max_scroll_y(&self) -> i32 {
        let scaled_h = scale_u32(self.page.layout().content_height, self.zoom_pct) as i32;
        scaled_h.saturating_sub(self.page_h() as i32).max(0)
    }

    pub(super) fn clamp_scroll(&mut self) {
        self.scroll_y = self.scroll_y.clamp(0, self.max_scroll_y());
    }

    pub(super) fn scroll_to_active_match(&mut self) {
        if !self.find_open || self.find_field.text.trim().is_empty() {
            return;
        }
        let matches = find_text_matches(&self.page, &self.find_field.text);
        if matches.is_empty() {
            return;
        }
        let (_, my, _, _) = matches[self.find_index % matches.len()];
        let scaled_y = scale_i32(my, self.zoom_pct);
        let vh = self.page_h() as i32;
        let max_scroll = self.max_scroll_y();
        let desired = scaled_y.saturating_sub(vh / 3).clamp(0, max_scroll);
        self.scroll_y = desired;
    }

    pub(super) fn scroll_by(&mut self, dy: i32) -> bool {
        let max_scroll = self.max_scroll_y();
        let next = self.scroll_y.saturating_add(dy).clamp(0, max_scroll);
        if next != self.scroll_y {
            self.scroll_y = next;
            true
        } else {
            false
        }
    }

    pub(super) fn page_h(&self) -> u32 {
        self.client_h.saturating_sub(self.top_chrome()).max(32)
    }

    pub(super) fn push_history(&mut self, url: &str) {
        if url.is_empty() {
            return;
        }
        if self.history_back.len() >= MAX_HISTORY_BACK {
            self.history_back.remove(0);
        }
        self.history_back.push(String::from(url));
    }

    pub(super) fn push_forward(&mut self, url: &str) {
        if url.is_empty() {
            return;
        }
        if self.history_forward.len() >= MAX_HISTORY_BACK {
            self.history_forward.remove(0);
        }
        self.history_forward.push(String::from(url));
    }

    pub(super) fn install_document(&mut self, doc: LoadedDocument, record_history: bool) {
        if record_history {
            let prev = String::from(self.page.base_url());
            self.push_history(&prev);
            self.history_forward.clear();
        }
        self.total_images = self.total_images.saturating_add(doc.cached_images.len());
        self.url_field.set_text(doc.page.base_url());
        self.url_field.focused = false;
        self.find_field.focused = false;
        self.find_index = 0;
        self.scroll_y = 0;
        self.page = doc.page;
        self.current_html = doc.html;
        self.cached_stylesheets = doc.cached_stylesheets;
        self.cached_scripts = doc.cached_scripts;
        self.cached_images = doc.cached_images;
    }

    pub(super) fn resize(&mut self, new_w: u32, new_h: u32) {
        self.client_w = new_w.max(64);
        self.client_h = new_h.max(64);
        let prev_focused = self.page.focused_node();
        let mut resized = WebPage::load_deferred_scripts(
            self.page.base_url(),
            &self.current_html,
            self.client_w,
            self.page_h(),
        );
        for css in &self.cached_stylesheets {
            resized.add_stylesheet(css);
        }
        for script in &self.cached_scripts {
            resized.exec_script_source(script, None);
        }
        resized.exec_inline_scripts(None);
        for (src, bytes) in &self.cached_images {
            let _ = resized.attach_image(src, bytes);
        }
        if let Some(fid) = prev_focused {
            let _ = resized.focus_node(fid);
        }
        self.page = resized;
        self.clamp_scroll();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_navigate_url(
        &mut self,
        raw_url: &str,
        record_history: bool,
        ip: Option<&str>,
        storage: &mut OriginStorageStore,
        bus: &mut impl TabBus,
        downloads_saved: &mut usize,
        bookmarks: &[String],
        recent_history: &[String],
        downloads: &mut Vec<DownloadEntry>,
        home_dir: Option<&str>,
        pal: &ThemePalette,
    ) -> bool {
        let target = raw_url.trim();
        if is_about_url(target) {
            let html = render_about_page_themed(
                target,
                bookmarks,
                recent_history,
                downloads,
                home_dir,
                pal,
            );
            let page = WebPage::load(target, &html, self.client_w, self.page_h());
            self.install_document(
                LoadedDocument {
                    page,
                    html,
                    cached_stylesheets: Vec::new(),
                    cached_scripts: Vec::new(),
                    cached_images: Vec::new(),
                },
                record_history,
            );
            return true;
        }
        if !is_file_url(target) {
            let Ok(parsed) = parse_url(target) else {
                return false;
            };
            if parsed.scheme != "https" {
                return false;
            }
            if is_downloadable_url(target) {
                match download_url_to_home(target, "", ip, bus) {
                    Ok((dest, len)) => {
                        *downloads_saved = downloads_saved.saturating_add(1);
                        record_download_entry(
                            downloads, target, &dest, len, "Saved", home_dir, bus,
                        );
                        self.url_field.set_text(self.page.base_url());
                        self.url_field.focused = false;
                        return true;
                    }
                    Err(_) => return false,
                }
            }
        }
        let Ok(html) = fetch_html_document(target, ip, HttpMethod::Get, None, bus) else {
            return false;
        };
        let Ok(doc) =
            load_page_with_assets(target, html, self.client_w, self.page_h(), ip, storage, bus)
        else {
            return false;
        };
        self.install_document(doc, record_history);
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DownloadEntry {
    pub(super) filename: String,
    pub(super) url: String,
    pub(super) saved_path: String,
    pub(super) bytes: usize,
    pub(super) status: String,
}

pub(super) struct BrowserWindow {
    pub(super) tabs: Vec<TabSession>,
    pub(super) active: usize,
    pub(super) bookmarks: Vec<String>,
    pub(super) recent_history: Vec<String>,
    pub(super) downloads: Vec<DownloadEntry>,
    pub(super) home_dir: Option<String>,
    pub(super) origin_storage: OriginStorageStore,
    pub(super) theme: ShellThemeSnapshot,
    pub(super) last_download_path: Option<String>,
    pub(super) toast: Option<BrowserToast>,
}

impl BrowserWindow {
    pub(super) fn new(
        first: TabSession,
        bookmarks: Vec<String>,
        recent_history: Vec<String>,
        downloads: Vec<DownloadEntry>,
        home_dir: Option<String>,
        origin_storage: OriginStorageStore,
    ) -> Self {
        let last_download_path = downloads.first().map(|d| d.saved_path.clone());
        Self {
            tabs: vec![first],
            active: 0,
            bookmarks,
            recent_history,
            downloads,
            home_dir,
            origin_storage,
            theme: ShellThemeSnapshot::default(),
            last_download_path,
            toast: None,
        }
    }

    pub(super) fn sync_theme(&mut self, bus: &mut impl TabBus) -> bool {
        let mut next = ShellThemeSnapshot::default();
        let mut got_theme_from_shell = false;
        if let Ok(resp) = bus.call(&query_shell_config_request())
            && resp.status.is_ok()
        {
            got_theme_from_shell = resp.payload.get("theme").and_then(Value::as_str).is_some()
                || resp
                    .payload
                    .get("theme_pack")
                    .and_then(Value::as_str)
                    .is_some();
            next = parse_shell_config(&resp.payload);
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("theme"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !t.eq_ignore_ascii_case("light");
            got_theme_from_shell = true;
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&CallRequest {
                service: String::from("session"),
                action: String::from("status"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !t.eq_ignore_ascii_case("light");
        }
        if next != self.theme {
            self.theme = next;
            true
        } else {
            false
        }
    }

    pub(super) fn is_current_bookmarked(&self) -> bool {
        let cur_url = self.current().page.base_url();
        self.bookmarks.iter().any(|u| u == cur_url)
    }

    pub(super) fn refresh_about_tabs_for_theme(&mut self) {
        let pal = self.theme.palette();
        for tab in &mut self.tabs {
            let url = String::from(tab.page.base_url());
            if is_about_url(&url) {
                let html = render_about_page_themed(
                    &url,
                    &self.bookmarks,
                    &self.recent_history,
                    &self.downloads,
                    self.home_dir.as_deref(),
                    &pal,
                );
                let page = WebPage::load(&url, &html, tab.client_w, tab.page_h());
                tab.page = page;
                tab.current_html = html;
            }
        }
    }

    pub(super) fn current(&self) -> &TabSession {
        &self.tabs[self.active]
    }

    pub(super) fn current_mut(&mut self) -> &mut TabSession {
        &mut self.tabs[self.active]
    }

    pub(super) fn tab_titles(&self) -> Vec<String> {
        self.tabs
            .iter()
            .map(|t| page_window_title(&t.page))
            .collect()
    }

    pub(super) fn resize_all(&mut self, new_w: u32, new_h: u32) {
        for tab in &mut self.tabs {
            tab.resize(new_w, new_h);
        }
    }

    pub(super) fn toggle_bookmark(&mut self, bus: &mut impl TabBus) {
        let url = String::from(self.current().page.base_url());
        if is_about_url(&url) {
            return;
        }
        if let Some(pos) = self.bookmarks.iter().position(|u| u == &url) {
            self.bookmarks.remove(pos);
        } else if self.bookmarks.len() < 32 {
            self.bookmarks.push(url);
        }
        if let Some(ref home) = self.home_dir {
            save_profile_list(home, "bookmarks.txt", &self.bookmarks, bus);
        }
    }

    pub(super) fn record_visit(&mut self, url: &str, bus: &mut impl TabBus) {
        let u = url.trim();
        if u.is_empty() || !u.starts_with("https://") {
            return;
        }
        self.recent_history.retain(|item| item != u);
        self.recent_history.insert(0, String::from(u));
        self.recent_history.truncate(32);
        if let Some(ref home) = self.home_dir {
            save_profile_list(home, "history.txt", &self.recent_history, bus);
        }
    }

    pub(super) fn total_images(&self) -> usize {
        self.tabs
            .iter()
            .map(|t| t.total_images)
            .fold(0usize, usize::saturating_add)
    }
}

pub(super) fn parse_size_arg(arg: &str) -> Option<(u32, u32)> {
    let (w_str, h_str) = arg.trim().split_once('x')?;
    let w = w_str.parse::<u32>().ok()?;
    let h = h_str.parse::<u32>().ok()?;
    if w < 32 || h < 32 {
        return None;
    }
    Some((w, h))
}

pub(super) fn push_scene(
    window_id: u64,
    browser: &BrowserWindow,
    bus: &mut impl TabBus,
) -> Result<u64, TabFailure> {
    let session = browser.current();
    let titles = browser.tab_titles();
    let pal = browser.theme.palette();
    let (nodes, cmds) = encode_browser_scene_v6(
        &session.page,
        &titles,
        browser.active,
        browser.bookmarks.len(),
        browser.is_current_bookmarked(),
        !session.history_back.is_empty(),
        !session.history_forward.is_empty(),
        &session.url_field,
        session.find_open,
        &session.find_field,
        session.find_index,
        session.zoom_pct,
        browser.downloads.len(),
        browser.toast.as_ref(),
        session.client_w,
        session.client_h,
        session.scroll_y,
        &pal,
    );
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(|err| TabFailure {
        stage: "ui_scene",
        reason: String::from(err.as_str()),
        exit_code: 6,
    })?;
    if let Err(err) = resp.status {
        return Err(TabFailure {
            stage: "ui_scene",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 6,
        });
    }
    let replaced = resp
        .payload
        .get("replaced_chars")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if replaced > 0 {
        return Err(TabFailure {
            stage: "font",
            reason: format!("compositor_replaced_chars_{replaced}"),
            exit_code: 5,
        });
    }
    Ok(replaced)
}

pub(super) fn close_tab_window(window_id: u64, bus: &mut impl TabBus) {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("close"),
        resource: String::from("service:ui"),
        args: vec![(String::from("window_id"), Value::U64(window_id))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = bus.call(&req);
}

pub(super) fn dispatch_submission(
    sub: &FormSubmission,
    client_w: u32,
    page_h: u32,
    ip: Option<&str>,
    storage: &mut OriginStorageStore,
    bus: &mut impl TabBus,
) -> Result<LoadedDocument, TabFailure> {
    let post_body = match sub.method {
        HttpMethod::Get => None,
        HttpMethod::Post => {
            let text = core::str::from_utf8(&sub.body).map_err(|_| TabFailure {
                stage: "submit",
                reason: String::from("non_utf8_form_body"),
                exit_code: 7,
            })?;
            Some(text)
        }
    };
    let html = fetch_html_document(&sub.url, ip, sub.method, post_body, bus)?;
    load_page_with_assets(&sub.url, html, client_w, page_h, ip, storage, bus)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_click_outcome(
    outcome: ClickOutcome,
    session: &mut TabSession,
    ip: Option<&str>,
    storage: &mut OriginStorageStore,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
    bookmarks: &[String],
    recent_history: &[String],
    downloads: &mut Vec<DownloadEntry>,
    home_dir: Option<&str>,
    pal: &ThemePalette,
) -> Result<bool, TabFailure> {
    match outcome {
        ClickOutcome::None | ClickOutcome::DomUpdated => Ok(true),
        ClickOutcome::Download {
            url,
            suggested_name,
        } => {
            if let Ok((dest, len)) = download_url_to_home(&url, &suggested_name, ip, bus) {
                *downloads_saved = downloads_saved.saturating_add(1);
                record_download_entry(downloads, &url, &dest, len, "Saved", home_dir, bus);
            }
            Ok(true)
        }
        ClickOutcome::Navigate(next_url) => {
            if is_about_url(&next_url) {
                let html = render_about_page_themed(
                    &next_url,
                    bookmarks,
                    recent_history,
                    downloads,
                    home_dir,
                    pal,
                );
                let page = WebPage::load(&next_url, &html, session.client_w, session.page_h());
                session.install_document(
                    LoadedDocument {
                        page,
                        html,
                        cached_stylesheets: Vec::new(),
                        cached_scripts: Vec::new(),
                        cached_images: Vec::new(),
                    },
                    true,
                );
                return Ok(true);
            }
            if is_downloadable_url(&next_url) {
                if let Ok((dest, len)) = download_url_to_home(&next_url, "", ip, bus) {
                    *downloads_saved = downloads_saved.saturating_add(1);
                    record_download_entry(downloads, &next_url, &dest, len, "Saved", home_dir, bus);
                }
                return Ok(true);
            }
            let html = fetch_html_document(&next_url, ip, HttpMethod::Get, None, bus)?;
            let doc = load_page_with_assets(
                &next_url,
                html,
                session.client_w,
                session.page_h(),
                ip,
                storage,
                bus,
            )?;
            session.install_document(doc, true);
            Ok(true)
        }
        ClickOutcome::Submit(sub) => {
            let doc =
                dispatch_submission(&sub, session.client_w, session.page_h(), ip, storage, bus)?;
            session.install_document(doc, true);
            Ok(true)
        }
    }
}
