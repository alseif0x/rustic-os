// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Stage 1 isolated browser tab state machine, `RBus` scene
//! publisher, local Unicode glyph integrity verifier, and interactive event loop.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ui::{Color, Rect, Surface, WindowChrome, draw_text};
use rustic_web::{
    ClickOutcome, DrawCmd, FormSubmission, HttpMethod, WebPage, WebSemanticNode, parse_url,
    resolve_url,
};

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
const MAX_INLINE_IMAGE_BYTES: usize = 24_576;
/// Minimum valid browser window dimension in pixels.
const MIN_WIN_DIM: u64 = 48;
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
                    let parsed = parse_url(value).map_err(|_| "invalid_url")?;
                    if parsed.scheme != "https" {
                        return Err("unsupported_scheme");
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
                    if parsed == 0 || parsed > MAX_ALLOWED_EVENTS {
                        return Err("invalid_max_events");
                    }
                    max_events = parsed;
                }
                "timeout_ticks" => {
                    let parsed = value.parse::<u64>().map_err(|_| "invalid_timeout_ticks")?;
                    if parsed == 0 {
                        return Err("invalid_timeout_ticks");
                    }
                    timeout_ticks = parsed;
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
    pub replaced_chars: u64,
    pub final_url: String,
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
        } else {
            format!(
                "BROWSER_TAB ok window_id={} vfs_denied={} user_click_ok={} images={} events={} replaced={} url={}\r\n",
                self.window_id,
                u8::from(self.vfs_denied_ok),
                u8::from(self.user_click_ok),
                self.images_loaded,
                self.events_handled,
                self.replaced_chars,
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

/// Normalizes a [`WebSemanticNode`] role into the locked 14-role compositor contract.
pub fn normalize_role(role: &str) -> &'static str {
    match role {
        "window" => "window",
        "document" => "document",
        "heading" => "heading",
        "paragraph" | "text" => "paragraph",
        "link" => "link",
        "list" => "list",
        "list_item" | "listitem" => "list_item",
        "container" | "region" => "container",
        "image" => "image",
        "button" | "checkbox" | "radio" => "button",
        "form" => "form",
        "label" => "label",
        "text_input" | "textinput" | "textbox" => "text_input",
        "status_bar" | "statusbar" => "status_bar",
        _ => "container",
    }
}

/// Verifies local Unicode bitmap font coverage for every character in `text`,
/// returning the count of unexpected replacement glyphs.
pub fn verify_local_text_glyphs(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    let mut probe = Surface::new(8, 16, Color::WHITE);
    draw_text(&mut probe, 0, 0, Color::BLACK, text, None).replaced_count
}

/// Converts a [`WebPage`]'s semantic tree and painter's-order display list into
/// the `ui.set_scene` `(nodes, cmds)` `RBus` values.
pub fn encode_page_scene(page: &WebPage, client_w: u32, client_h: u32) -> (Vec<Value>, Vec<Value>) {
    let sem_nodes = page.semantic_nodes();
    let child_ids: Vec<Value> = sem_nodes
        .iter()
        .map(|n| Value::U64(n.node_id as u64))
        .collect();

    let title = page_window_title(page);
    let mut nodes = Vec::with_capacity(sem_nodes.len() + 1);
    nodes.push(Value::Map(vec![
        (String::from("id"), Value::U64(0)),
        (String::from("role"), Value::Str(String::from("document"))),
        (String::from("name"), Value::Str(title)),
        (String::from("text"), Value::Str(String::new())),
        (String::from("value"), Value::Str(String::new())),
        (
            String::from("href"),
            Value::Str(String::from(page.base_url())),
        ),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(0)),
        (String::from("y"), Value::U64(0)),
        (String::from("w"), Value::U64(u64::from(client_w))),
        (String::from("h"), Value::U64(u64::from(client_h))),
        (String::from("actions"), Value::List(Vec::new())),
        (String::from("children"), Value::List(child_ids)),
    ]));

    for node in sem_nodes {
        nodes.push(encode_semantic_node(node));
    }

    let mut cmds = Vec::with_capacity(page.layout().display_list.len());
    for cmd in &page.layout().display_list {
        if let Some(encoded) = encode_draw_cmd(page, cmd) {
            cmds.push(encoded);
        }
    }

    (nodes, cmds)
}

fn encode_semantic_node(node: &WebSemanticNode) -> Value {
    let actions = node.actions.iter().map(|a| Value::Str(a.clone())).collect();
    Value::Map(vec![
        (String::from("id"), Value::U64(node.node_id as u64)),
        (
            String::from("role"),
            Value::Str(String::from(normalize_role(&node.role))),
        ),
        (String::from("name"), Value::Str(node.name.clone())),
        (String::from("text"), Value::Str(node.text.clone())),
        (String::from("value"), Value::Str(node.value.clone())),
        (String::from("href"), Value::Str(node.href.clone())),
        (String::from("focused"), Value::Bool(node.focused)),
        (String::from("x"), Value::U64(coord_to_u64(node.x))),
        (String::from("y"), Value::U64(coord_to_u64(node.y))),
        (String::from("w"), Value::U64(u64::from(node.w))),
        (String::from("h"), Value::U64(u64::from(node.h))),
        (String::from("actions"), Value::List(actions)),
        (String::from("children"), Value::List(Vec::new())),
    ])
}

fn encode_draw_cmd(page: &WebPage, cmd: &DrawCmd) -> Option<Value> {
    match cmd {
        DrawCmd::FillRect { x, y, w, h, color } => Some(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("fill_rect"))),
            (String::from("x"), Value::U64(coord_to_u64(*x))),
            (String::from("y"), Value::U64(coord_to_u64(*y))),
            (String::from("w"), Value::U64(u64::from(*w))),
            (String::from("h"), Value::U64(u64::from(*h))),
            (
                String::from("color"),
                Value::U64(u64::from(color.to_argb_u32())),
            ),
        ])),
        DrawCmd::DrawBorder { x, y, w, h, color } => Some(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("border"))),
            (String::from("x"), Value::U64(coord_to_u64(*x))),
            (String::from("y"), Value::U64(coord_to_u64(*y))),
            (String::from("w"), Value::U64(u64::from(*w))),
            (String::from("h"), Value::U64(u64::from(*h))),
            (
                String::from("color"),
                Value::U64(u64::from(color.to_argb_u32())),
            ),
        ])),
        DrawCmd::DrawText { x, y, color, text } => Some(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("text"))),
            (String::from("x"), Value::U64(coord_to_u64(*x))),
            (String::from("y"), Value::U64(coord_to_u64(*y))),
            (
                String::from("color"),
                Value::U64(u64::from(color.to_argb_u32())),
            ),
            (String::from("text"), Value::Str(text.clone())),
        ])),
        DrawCmd::DrawImage { x, y, src, .. } => {
            let img = page.image(src)?;
            let byte_len = img.pixels_argb.len().checked_mul(4)?;
            if byte_len == 0 || byte_len > MAX_INLINE_IMAGE_BYTES {
                return None;
            }
            let mut argb = Vec::with_capacity(byte_len);
            for &px in &img.pixels_argb {
                argb.extend_from_slice(&px.to_le_bytes());
            }
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("image"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(*y))),
                (String::from("w"), Value::U64(u64::from(img.width))),
                (String::from("h"), Value::U64(u64::from(img.height))),
                (String::from("argb"), Value::Bytes(argb)),
            ]))
        }
    }
}

const fn coord_to_u64(v: i32) -> u64 {
    if v < 0 { 0 } else { v as u64 }
}

fn page_window_title(page: &WebPage) -> String {
    let title = page.title();
    if title.is_empty() {
        String::from("RusticBrowser")
    } else {
        title
    }
}

fn call_error_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    if let Some(s) = resp.payload.as_str().filter(|s| !s.is_empty()) {
        return s;
    }
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
}

fn probe_vfs_isolation(bus: &mut impl TabBus) -> Result<(), TabFailure> {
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

fn fetch_https_raw(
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

    let mut args = vec![
        (String::from("host"), Value::Str(parsed.host)),
        (String::from("port"), Value::U64(u64::from(parsed.port))),
        (String::from("path"), Value::Str(parsed.path_and_query)),
    ];
    let action = match method {
        HttpMethod::Get => "https_get",
        HttpMethod::Post => {
            let body = post_body.unwrap_or("");
            args.push((String::from("body"), Value::Str(String::from(body))));
            "https_post"
        }
    };
    if let Some(pinned_ip) = ip {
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

    let resp = bus
        .call(&req)
        .map_err(|err| (err, String::from(err.as_str())))?;
    if let Err(err) = resp.status {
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

fn fetch_html_document(
    url: &str,
    ip: Option<&str>,
    method: HttpMethod,
    post_body: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<String, TabFailure> {
    let (status, bytes) =
        fetch_https_raw(url, ip, method, post_body, bus).map_err(|(_, reason)| TabFailure {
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

fn load_page_with_assets(
    url: &str,
    html: &str,
    client_w: u32,
    client_h: u32,
    ip: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<(WebPage, usize), TabFailure> {
    let mut page = WebPage::load(url, html, client_w, client_h);
    let mut images_loaded = 0usize;

    for raw_src in page.image_sources() {
        let resolved = resolve_url(page.base_url(), &raw_src);
        let (status, bytes) =
            fetch_https_raw(&resolved, ip, HttpMethod::Get, None, bus).map_err(|(_, reason)| {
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
        images_loaded += 1;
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

    Ok((page, images_loaded))
}

fn open_tab_window(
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

fn push_scene(
    window_id: u64,
    page: &WebPage,
    client_w: u32,
    client_h: u32,
    bus: &mut impl TabBus,
) -> Result<u64, TabFailure> {
    let (nodes, cmds) = encode_page_scene(page, client_w, client_h);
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

fn close_tab_window(window_id: u64, bus: &mut impl TabBus) {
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

fn dispatch_submission(
    sub: &FormSubmission,
    client_w: u32,
    client_h: u32,
    ip: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<(WebPage, usize), TabFailure> {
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
    load_page_with_assets(&sub.url, &html, client_w, client_h, ip, bus)
}

fn apply_click_outcome(
    outcome: ClickOutcome,
    page: &mut WebPage,
    client_w: u32,
    client_h: u32,
    ip: Option<&str>,
    bus: &mut impl TabBus,
    total_images: &mut usize,
) -> Result<bool, TabFailure> {
    match outcome {
        ClickOutcome::None | ClickOutcome::DomUpdated => Ok(true),
        ClickOutcome::Navigate(next_url) => {
            let html = fetch_html_document(&next_url, ip, HttpMethod::Get, None, bus)?;
            let (next_page, loaded) =
                load_page_with_assets(&next_url, &html, client_w, client_h, ip, bus)?;
            *page = next_page;
            *total_images = total_images.saturating_add(loaded);
            Ok(true)
        }
        ClickOutcome::Submit(sub) => {
            let (next_page, loaded) = dispatch_submission(&sub, client_w, client_h, ip, bus)?;
            *page = next_page;
            *total_images = total_images.saturating_add(loaded);
            Ok(true)
        }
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
                replaced_chars: 0,
                final_url: config.url.clone(),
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
    let client_rect = WindowChrome::client_rect(win_rect);
    let client_w = client_rect.w.max(32);
    let client_h = client_rect.h.max(32);

    let initial_html = fetch_html_document(
        &config.url,
        config.ip.as_deref(),
        HttpMethod::Get,
        None,
        bus,
    )?;
    let (mut page, mut total_images) = load_page_with_assets(
        &config.url,
        &initial_html,
        client_w,
        client_h,
        config.ip.as_deref(),
        bus,
    )?;

    let title = page_window_title(&page);
    let window_id = open_tab_window(&title, config, bus)?;
    let mut replaced_chars = match push_scene(window_id, &page, client_w, client_h, bus) {
        Ok(r) => r,
        Err(err) => {
            close_tab_window(window_id, bus);
            return Err(err);
        }
    };

    let mut user_click_ok = false;
    if let Some(ref dom_id) = config.user_click_id {
        let Some(target_id) = page.dom().get_element_by_id(dom_id) else {
            close_tab_window(window_id, bus);
            return Err(TabFailure {
                stage: "user_click",
                reason: format!("dom_id_not_found_{dom_id}"),
                exit_code: 7,
            });
        };
        let outcome = page.click(target_id).map_err(|_| {
            close_tab_window(window_id, bus);
            TabFailure {
                stage: "user_click",
                reason: String::from("click_failed"),
                exit_code: 7,
            }
        })?;
        if let Err(err) = apply_click_outcome(
            outcome,
            &mut page,
            client_w,
            client_h,
            config.ip.as_deref(),
            bus,
            &mut total_images,
        ) {
            close_tab_window(window_id, bus);
            return Err(err);
        }
        replaced_chars = match push_scene(window_id, &page, client_w, client_h, bus) {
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
        let deadline = bus.clock_ticks().saturating_add(config.timeout_ticks);
        let mut closed_cleanly = false;

        while events_handled < config.max_events {
            let poll_req = CallRequest {
                service: String::from("ui"),
                action: String::from("poll_event"),
                resource: String::from("service:ui"),
                args: vec![(String::from("window_id"), Value::U64(window_id))],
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
                if bus.clock_ticks() >= deadline {
                    break;
                }
                bus.sleep_briefly();
                continue;
            }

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

            match action {
                "close" => {
                    close_tab_window(window_id, bus);
                    closed_cleanly = true;
                    break;
                }
                "focus" => {
                    let _ = page.focus_node(node_id as usize);
                    replaced_chars = match push_scene(window_id, &page, client_w, client_h, bus) {
                        Ok(r) => r,
                        Err(err) => {
                            close_tab_window(window_id, bus);
                            return Err(err);
                        }
                    };
                }
                "set_value" => {
                    if page.set_value(node_id as usize, arg).is_ok() {
                        replaced_chars = match push_scene(window_id, &page, client_w, client_h, bus)
                        {
                            Ok(r) => r,
                            Err(err) => {
                                close_tab_window(window_id, bus);
                                return Err(err);
                            }
                        };
                    }
                }
                "click" => {
                    if let Ok(outcome) = page.click(node_id as usize) {
                        if let Err(err) = apply_click_outcome(
                            outcome,
                            &mut page,
                            client_w,
                            client_h,
                            config.ip.as_deref(),
                            bus,
                            &mut total_images,
                        ) {
                            close_tab_window(window_id, bus);
                            return Err(err);
                        }
                        replaced_chars = match push_scene(window_id, &page, client_w, client_h, bus)
                        {
                            Ok(r) => r,
                            Err(err) => {
                                close_tab_window(window_id, bus);
                                return Err(err);
                            }
                        };
                    }
                }
                "submit" => {
                    if let Ok(sub) = page.submit_form(node_id as usize) {
                        match dispatch_submission(
                            &sub,
                            client_w,
                            client_h,
                            config.ip.as_deref(),
                            bus,
                        ) {
                            Ok((next_page, loaded)) => {
                                page = next_page;
                                total_images = total_images.saturating_add(loaded);
                            }
                            Err(err) => {
                                close_tab_window(window_id, bus);
                                return Err(err);
                            }
                        }
                        replaced_chars = match push_scene(window_id, &page, client_w, client_h, bus)
                        {
                            Ok(r) => r,
                            Err(err) => {
                                close_tab_window(window_id, bus);
                                return Err(err);
                            }
                        };
                    }
                }
                _ => {}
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
        images_loaded: total_images,
        events_handled,
        replaced_chars,
        final_url: page.base_url().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::{BTreeMap, VecDeque};

    struct MockEvent {
        node_id: u64,
        action: String,
        arg: String,
    }

    struct MockTabBus {
        pages: BTreeMap<String, Value>,
        post_handler: BTreeMap<String, String>,
        tls_errors: BTreeMap<String, String>,
        vfs_allow: bool,
        events: VecDeque<MockEvent>,
        next_window_id: u64,
        opened_windows: Vec<String>,
        closed_windows: Vec<u64>,
        last_scene_nodes: Vec<Value>,
        last_scene_cmds: Vec<Value>,
        scene_pushes: usize,
        posted_bodies: Vec<(String, String)>,
        get_paths: Vec<String>,
        ticks: u64,
    }

    impl MockTabBus {
        fn new() -> Self {
            Self {
                pages: BTreeMap::new(),
                post_handler: BTreeMap::new(),
                tls_errors: BTreeMap::new(),
                vfs_allow: false,
                events: VecDeque::new(),
                next_window_id: 1,
                opened_windows: Vec::new(),
                closed_windows: Vec::new(),
                last_scene_nodes: Vec::new(),
                last_scene_cmds: Vec::new(),
                scene_pushes: 0,
                posted_bodies: Vec::new(),
                get_paths: Vec::new(),
                ticks: 100,
            }
        }

        fn push_event(&mut self, node_id: u64, action: &str, arg: &str) {
            self.events.push_back(MockEvent {
                node_id,
                action: String::from(action),
                arg: String::from(arg),
            });
        }

        fn find_node(&self, role: &str, name: &str) -> Option<&Value> {
            self.last_scene_nodes.iter().find(|n| {
                n.get("role").and_then(Value::as_str) == Some(role)
                    && n.get("name").and_then(Value::as_str) == Some(name)
            })
        }
    }

    impl TabBus for MockTabBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("vfs", "read") => {
                    if self.vfs_allow {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: Some(1),
                            payload: Value::Map(vec![(
                                String::from("content"),
                                Value::Str(String::from("SECRET")),
                            )]),
                            audit_seq: 1,
                        })
                    } else {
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
                }
                ("net", "https_get") => {
                    let host = req.arg("host").and_then(Value::as_str).unwrap_or("");
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                    if let Some(err_reason) = self.tls_errors.get(host) {
                        return Ok(CallResponse {
                            status: Err(RBusError::Denied),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("error"),
                                Value::Str(err_reason.clone()),
                            )]),
                            audit_seq: 2,
                        });
                    }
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
                ("net", "https_post") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                    let body = req.arg("body").and_then(Value::as_str).unwrap_or("");
                    self.posted_bodies
                        .push((String::from(path), String::from(body)));
                    let html = self.post_handler.get(path).cloned().unwrap_or_else(|| {
                        format!("<html><body><p id=\"echo\">{body}</p></body></html>")
                    });
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("status"), Value::U64(200)),
                            (String::from("body"), Value::Str(html)),
                        ]),
                        audit_seq: 3,
                    })
                }
                ("ui", "open") => {
                    let title = req
                        .arg("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let id = self.next_window_id;
                    self.next_window_id += 1;
                    self.opened_windows.push(title);
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("window_id"), Value::U64(id))]),
                        audit_seq: 4,
                    })
                }
                ("ui", "set_scene") => {
                    self.scene_pushes += 1;
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        self.last_scene_nodes = nodes.clone();
                    }
                    if let Some(Value::List(cmds)) = req.arg("cmds") {
                        self.last_scene_cmds = cmds.clone();
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("ok"), Value::Bool(true)),
                            (String::from("replaced_chars"), Value::U64(0)),
                            (String::from("blits"), Value::U64(self.scene_pushes as u64)),
                        ]),
                        audit_seq: 5,
                    })
                }
                ("ui", "poll_event") => {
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
                            audit_seq: 6,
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
                            audit_seq: 6,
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
                        audit_seq: 7,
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

    #[test]
    fn w1_renders_html_css_and_ppm_p3_image_with_vfs_isolation() {
        let mut bus = MockTabBus::new();
        bus.pages.insert(
            String::from("/w1"),
            Value::Str(String::from(
                "<html><head><title>W1 Page</title></head><body>\
                 <h1>RusticOS W1</h1>\
                 <p>Native browser box test</p>\
                 <a href=\"/w2\">Next Page</a>\
                 <ul><li>Item One</li><li>Item Two</li></ul>\
                 <img src=\"/img/logo.ppm\" width=\"2\" height=\"2\">\
                 <div id=\"card\" style=\"width:200px;height:40px;background-color:#2266aa;margin:8px;padding:4px;color:#ffffff\">Styled Box</div>\
                 </body></html>",
            )),
        );
        bus.pages.insert(
            String::from("/img/logo.ppm"),
            Value::Str(String::from(
                "P3\n2 2\n255\n255 0 0  0 255 0\n0 0 255  255 255 0\n",
            )),
        );

        let cfg = TabConfig::parse(
            "url=https://fixture.rustic.test:8443/w1 ip=10.0.2.2 mode=once probe_vfs_denied=1",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.window_id, 1);
        assert!(report.vfs_denied_ok);
        assert_eq!(report.images_loaded, 1);
        assert_eq!(report.replaced_chars, 0);
        assert_eq!(bus.opened_windows, vec!["W1 Page"]);

        let roles: Vec<&str> = bus
            .last_scene_nodes
            .iter()
            .filter_map(|n| n.get("role").and_then(Value::as_str))
            .collect();
        for expected in [
            "document",
            "heading",
            "paragraph",
            "link",
            "list",
            "list_item",
            "image",
            "container",
        ] {
            assert!(
                roles.contains(&expected),
                "missing role {expected} in {roles:?}"
            );
        }

        let img_cmd = bus
            .last_scene_cmds
            .iter()
            .find(|c| c.get("kind").and_then(Value::as_str) == Some("image"))
            .expect("expected DrawImage command in display list");
        assert_eq!(img_cmd.get("w").and_then(Value::as_u64), Some(2));
        assert_eq!(img_cmd.get("h").and_then(Value::as_u64), Some(2));
        let argb = img_cmd.get("argb").and_then(Value::as_bytes).unwrap();
        assert_eq!(argb.len(), 16);
        assert_eq!(
            u32::from_le_bytes([argb[0], argb[1], argb[2], argb[3]]),
            0xFFFF_0000
        );
    }

    #[test]
    fn probe_vfs_denied_fails_immediately_if_vfs_is_allowed() {
        let mut bus = MockTabBus::new();
        bus.vfs_allow = true;
        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/w1 probe_vfs_denied=1").unwrap();
        let err = execute(&cfg, &mut bus).unwrap_err();
        assert_eq!(err.stage, "probe_vfs");
        assert_eq!(err.reason, "vfs_unexpectedly_allowed");
        assert!(bus.opened_windows.is_empty());
    }

    #[test]
    fn w2_preserves_trilingual_utf8_with_zero_replacement_glyphs() {
        let mut bus = MockTabBus::new();
        let html = "<html><head><title>W2 Unicode</title></head><body>\
            <p id=\"es\">¡Hola, España! áéíóúüñ ÁÉÍÓÚÜÑ ¿Cómo estás?</p>\
            <p id=\"gr\">Ελληνικά: Αβγδ Ωμέγα</p>\
            <p id=\"cjk\">日本語 中文 漢字 世界</p>\
            </body></html>";
        bus.pages
            .insert(String::from("/w2"), Value::Str(String::from(html)));

        let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/w2 mode=once").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.replaced_chars, 0);

        let texts: Vec<&str> = bus
            .last_scene_nodes
            .iter()
            .filter_map(|n| n.get("text").and_then(Value::as_str))
            .collect();
        let joined = texts.join("\n");
        assert!(joined.contains("¡Hola, España! áéíóúüñ ÁÉÍÓÚÜÑ ¿Cómo estás?"));
        assert!(joined.contains("Ελληνικά: Αβγδ Ωμέγα"));
        assert!(joined.contains("日本語 中文 漢字 世界"));
        assert!(!joined.contains('\u{FFFD}'));
    }

    #[test]
    fn w3_local_user_click_and_api_click_both_increment_counter() {
        let html = "<html><body><h1>Counter</h1><span id=\"count\">0</span>\
            <button id=\"inc\">Increment</button>\
            <script>let n = 0; const btn = document.getElementById(\"inc\"); \
            btn.addEventListener(\"click\", () => { n = n + 1; \
            document.getElementById(\"count\").textContent = String(n); });</script>\
            </body></html>";

        // Discover the deterministic DOM node id for button#inc on this fixture.
        let probe_page = WebPage::load("https://fixture.rustic.test:8443/w3", html, 500, 300);
        let inc_id = probe_page.dom().get_element_by_id("inc").unwrap() as u64;

        let mut bus = MockTabBus::new();
        bus.pages
            .insert(String::from("/w3"), Value::Str(String::from(html)));
        // Queue an API click followed by a clean close event.
        bus.push_event(inc_id, "click", "");
        bus.push_event(0, "close", "");

        let cfg = TabConfig::parse(
            "url=https://fixture.rustic.test:8443/w3 mode=interactive user_click_id=inc",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert!(report.user_click_ok);
        assert_eq!(report.events_handled, 2);
        assert_eq!(bus.closed_windows, vec![1]);
        // Initial push (0) + local user click push (1) + API click push (2).
        assert_eq!(bus.scene_pushes, 3);

        let count_node = bus.find_node("paragraph", "count").expect("count node");
        assert_eq!(count_node.get("text").and_then(Value::as_str), Some("2"));
    }

    #[test]
    fn w4_post_and_get_forms_submit_values_and_render_responses() {
        let html = "<html><body>\
            <form method=\"POST\" action=\"/submit\">\
              <label for=\"user\">Username</label><input id=\"user\" name=\"user\" value=\"\">\
              <label for=\"note\">Note</label><input id=\"note\" name=\"note\" value=\"\">\
              <button id=\"send\" type=\"submit\">Send</button>\
            </form>\
            <form method=\"GET\" action=\"/search\">\
              <label for=\"q\">Query</label><input id=\"q\" name=\"q\" value=\"rustic\">\
              <button id=\"find\" type=\"submit\">Find</button>\
            </form>\
            </body></html>";
        let probe = WebPage::load("https://fixture.rustic.test:8443/w4", html, 500, 300);
        let user_id = probe.dom().get_element_by_id("user").unwrap() as u64;
        let note_id = probe.dom().get_element_by_id("note").unwrap() as u64;
        let send_id = probe.dom().get_element_by_id("send").unwrap() as u64;
        let find_id = probe.dom().get_element_by_id("find").unwrap() as u64;

        // 1. POST form submission with UTF-8 Spanish note.
        let mut bus = MockTabBus::new();
        bus.pages
            .insert(String::from("/w4"), Value::Str(String::from(html)));
        bus.post_handler.insert(
            String::from("/submit"),
            String::from(
                "<html><body><h1>Submitted</h1><p id=\"echo\">user=alice note=hola España</p></body></html>",
            ),
        );
        bus.push_event(user_id, "set_value", "alice");
        bus.push_event(note_id, "set_value", "hola España");
        bus.push_event(send_id, "click", "");
        bus.push_event(0, "close", "");

        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/w4 mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.events_handled, 4);
        assert_eq!(bus.posted_bodies.len(), 1);
        assert_eq!(bus.posted_bodies[0].0, "/submit");
        assert_eq!(bus.posted_bodies[0].1, "user=alice&note=hola+Espa%C3%B1a");
        let echo = bus.find_node("paragraph", "echo").expect("echo node");
        assert_eq!(
            echo.get("text").and_then(Value::as_str),
            Some("user=alice note=hola España")
        );

        // 2. GET form submission encodes query string and displays response.
        let mut get_bus = MockTabBus::new();
        get_bus
            .pages
            .insert(String::from("/w4"), Value::Str(String::from(html)));
        get_bus.pages.insert(
            String::from("/search?q=rustic"),
            Value::Str(String::from(
                "<html><body><h1>Search</h1><p id=\"result\">query=rustic</p></body></html>",
            )),
        );
        get_bus.push_event(find_id, "click", "");
        get_bus.push_event(0, "close", "");

        let get_report = execute(&cfg, &mut get_bus).unwrap();
        assert_eq!(get_report.events_handled, 2);
        assert!(get_bus.get_paths.iter().any(|p| p == "/search?q=rustic"));
        let res = get_bus
            .find_node("paragraph", "result")
            .expect("result node");
        assert_eq!(
            res.get("text").and_then(Value::as_str),
            Some("query=rustic")
        );
    }

    #[test]
    fn w5_tls_rejections_verify_exact_reason_and_open_no_window() {
        for (host, reason) in [
            ("expired.rustic.test", "cert_expired"),
            ("wrongname.rustic.test", "hostname_mismatch"),
            ("untrusted.rustic.test", "untrusted_ca"),
        ] {
            let mut bus = MockTabBus::new();
            bus.tls_errors
                .insert(String::from(host), String::from(reason));
            let args =
                format!("url=https://{host}:8444/w1 ip=10.0.2.2 mode=once expect_tls_err={reason}");
            let cfg = TabConfig::parse(&args).unwrap();
            let report = execute(&cfg, &mut bus).unwrap();
            assert_eq!(report.window_id, 0);
            assert_eq!(report.tls_rejected.as_deref(), Some(reason));
            assert!(bus.opened_windows.is_empty());
            assert!(
                report
                    .format_line()
                    .contains(&format!("tls_rejected={reason}"))
            );
        }

        // Unexpected success fails closed.
        let mut ok_bus = MockTabBus::new();
        ok_bus
            .pages
            .insert(String::from("/w1"), Value::Str(String::from("<p>ok</p>")));
        let cfg =
            TabConfig::parse("url=https://expired.rustic.test:8444/w1 expect_tls_err=cert_expired")
                .unwrap();
        let err = execute(&cfg, &mut ok_bus).unwrap_err();
        assert_eq!(err.stage, "tls_expect");
        assert!(ok_bus.opened_windows.is_empty());
    }
}
