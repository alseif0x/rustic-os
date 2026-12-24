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
    ClickOutcome, DrawCmd, FormSubmission, HttpMethod, JsFetchHandler, WebPage, WebSemanticNode,
    parse_url, resolve_url,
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
/// Height in pixels of the top multi-tab strip (`y = 0..24`).
pub const TAB_BAR_HEIGHT: u32 = 24;
/// Height in pixels of the navigation toolbar (`y = 24..56`).
pub const TOOLBAR_HEIGHT: u32 = 32;
/// Total browser chrome height (`TAB_BAR_HEIGHT + TOOLBAR_HEIGHT = 56`).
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
pub const NODE_TAB_BASE: u64 = 9100;

fn is_about_url(url: &str) -> bool {
    matches!(
        url.trim(),
        "about:home" | "about:bookmarks" | "about:history" | "about:downloads"
    )
}

/// Maximum URL entries retained in the back-navigation history stack.
const MAX_HISTORY_BACK: usize = 32;
/// Toolbar palette (ARGB8888).
const TOOLBAR_BG_COLOR: u32 = 0xFFE2_E8F0;
const TOOLBAR_BORDER_COLOR: u32 = 0xFF94_A3B8;
const TOOLBAR_BTN_BG_COLOR: u32 = 0xFFCB_D5E1;
const TOOLBAR_BTN_BORDER_COLOR: u32 = 0xFF64_748B;
const TOOLBAR_GO_BG_COLOR: u32 = 0xFF25_63EB;
const TOOLBAR_GO_BORDER_COLOR: u32 = 0xFF1D_4ED8;
const TOOLBAR_INPUT_BG_COLOR: u32 = 0xFFFF_FFFF;
const TOOLBAR_INPUT_FOCUS_BORDER: u32 = 0xFF25_63EB;
const TOOLBAR_TEXT_COLOR: u32 = 0xFF0F_172A;
const TOOLBAR_GO_TEXT_COLOR: u32 = 0xFFFF_FFFF;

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
                    if !is_about_url(value) {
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
                "BROWSER_TAB ok window_id={} vfs_denied={} user_click_ok={} images={} events={} downloads={} replaced={} url={}\r\n",
                self.window_id,
                u8::from(self.vfs_denied_ok),
                u8::from(self.user_click_ok),
                self.images_loaded,
                self.events_handled,
                self.downloads_saved,
                self.replaced_chars,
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
/// the `ui.set_scene` `(nodes, cmds)` `RBus` values, including the top tab bar and toolbar.
pub fn encode_page_scene(page: &WebPage, client_w: u32, client_h: u32) -> (Vec<Value>, Vec<Value>) {
    let title = page_window_title(page);
    let tab_titles = [title];
    encode_browser_scene(
        page,
        &tab_titles,
        0,
        0,
        page.base_url(),
        false,
        client_w,
        client_h,
        0,
    )
}

/// Converts a [`WebPage`] plus editable toolbar URL state into `ui.set_scene` `(nodes, cmds)`.
pub fn encode_page_scene_with_toolbar(
    page: &WebPage,
    url_input: &str,
    url_focused: bool,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
) -> (Vec<Value>, Vec<Value>) {
    let title = page_window_title(page);
    let tab_titles = [title];
    encode_browser_scene(
        page,
        &tab_titles,
        0,
        0,
        url_input,
        url_focused,
        client_w,
        client_h,
        scroll_y,
    )
}

/// Computes case-insensitive match bounding boxes `(x, y, w, h)` in page coordinates
/// across all `DrawText` and `DrawTextScaled` commands in `page`.
fn find_text_matches(page: &WebPage, query: &str) -> Vec<(i32, i32, u32, u32)> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let needle_chars = needle.chars().count().max(1) as u32;
    let mut matches = Vec::new();
    for cmd in &page.layout().display_list {
        let (tx, ty, scale, text) = match cmd {
            DrawCmd::DrawText { x, y, text, .. } => (*x, *y, 1u32, text.as_str()),
            DrawCmd::DrawTextScaled {
                x, y, scale, text, ..
            } => (*x, *y, u32::from((*scale).clamp(1, 3)), text.as_str()),
            _ => continue,
        };
        let hay = text.to_lowercase();
        let mut search_from = 0usize;
        while let Some(pos) = hay[search_from..].find(&needle) {
            let byte_idx = search_from + pos;
            let char_col = hay[..byte_idx].chars().count() as u32;
            let mx = tx.saturating_add((char_col.saturating_mul(8).saturating_mul(scale)) as i32);
            let mw = needle_chars.saturating_mul(8).saturating_mul(scale);
            let mh = 16u32.saturating_mul(scale);
            matches.push((mx, ty, mw, mh));
            if matches.len() >= 128 {
                return matches;
            }
            search_from = byte_idx + needle.len().max(1);
        }
    }
    matches
}

/// Converts active tab page, multi-tab strip, bookmarks count, and toolbar into `ui.set_scene`.
#[allow(clippy::too_many_arguments)]
pub fn encode_browser_scene(
    page: &WebPage,
    tab_titles: &[String],
    active_tab: usize,
    bookmark_count: usize,
    url_input: &str,
    url_focused: bool,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
) -> (Vec<Value>, Vec<Value>) {
    encode_browser_scene_v6(
        page,
        tab_titles,
        active_tab,
        bookmark_count,
        url_input,
        url_focused,
        false,
        false,
        "",
        0,
        client_w,
        client_h,
        scroll_y,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_browser_scene_v6(
    page: &WebPage,
    tab_titles: &[String],
    active_tab: usize,
    bookmark_count: usize,
    url_input: &str,
    url_focused: bool,
    find_open: bool,
    find_focused: bool,
    find_query: &str,
    find_index: usize,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
) -> (Vec<Value>, Vec<Value>) {
    let top_chrome = CHROME_HEIGHT + if find_open { FIND_BAR_HEIGHT } else { 0 };
    let sem_nodes = page.semantic_nodes();
    let mut child_ids = Vec::with_capacity(sem_nodes.len() + tab_titles.len() + 14);
    for idx in 0..tab_titles.len() {
        child_ids.push(Value::U64(NODE_TAB_BASE + idx as u64));
    }
    child_ids.push(Value::U64(NODE_NEW_TAB));
    child_ids.push(Value::U64(NODE_CLOSE_TAB));
    child_ids.push(Value::U64(NODE_BOOKMARK));
    child_ids.push(Value::U64(NODE_DOWNLOAD));
    child_ids.push(Value::U64(NODE_LIBRARY));
    child_ids.push(Value::U64(NODE_FIND_TOGGLE));
    child_ids.push(Value::U64(NODE_BACK));
    child_ids.push(Value::U64(NODE_FORWARD));
    child_ids.push(Value::U64(NODE_RELOAD));
    child_ids.push(Value::U64(NODE_URL));
    child_ids.push(Value::U64(NODE_GO));
    if find_open {
        child_ids.push(Value::U64(NODE_FIND_INPUT));
        child_ids.push(Value::U64(NODE_FIND_NEXT));
        child_ids.push(Value::U64(NODE_FIND_CLOSE));
    }
    for n in sem_nodes {
        child_ids.push(Value::U64(n.node_id as u64));
    }

    let tb_y = u64::from(TAB_BAR_HEIGHT);
    let url_w = client_w.saturating_sub(148).max(60);
    let go_x = client_w.saturating_sub(44) as i32;
    let go_x_u64 = coord_to_u64(go_x);

    let title = page_window_title(page);
    let mut nodes = Vec::with_capacity(sem_nodes.len() + tab_titles.len() + 15);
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

    // Tab strip semantic nodes (`y = 2..22`).
    let has_other_focus = url_focused || find_focused || page.focused_node().is_some();
    let ctrl_reserve = 188u32;
    let avail_tab_w = client_w.saturating_sub(ctrl_reserve).max(48);
    let pill_w = (avail_tab_w / (tab_titles.len().max(1) as u32)).clamp(44, 140);
    let mut tab_x = 4u64;
    for (idx, ttitle) in tab_titles.iter().enumerate() {
        let label = sanitize_and_truncate(ttitle, ((pill_w.saturating_sub(8)) / 8).max(3) as usize);
        let name = format!("tab_{}", idx + 1);
        nodes.push(toolbar_node(
            NODE_TAB_BASE + idx as u64,
            "button",
            &name,
            &label,
            "",
            idx == active_tab && !has_other_focus,
            (tab_x, 2, u64::from(pill_w), 20),
            &["focus", "click"],
        ));
        tab_x += u64::from(pill_w) + 4;
    }
    let new_tab_x = tab_x.min(u64::from(client_w.saturating_sub(184)));
    let close_tab_x = new_tab_x + 26;
    let bookmark_x = close_tab_x + 26;
    let download_x = bookmark_x + 36;
    let library_x = download_x + 32;
    let find_btn_x = library_x + 36;
    let bm_label = if bookmark_count > 0 {
        format!("*{bookmark_count}")
    } else {
        String::from("*")
    };
    nodes.push(toolbar_node(
        NODE_NEW_TAB,
        "button",
        "new_tab",
        "+",
        "",
        false,
        (new_tab_x, 2, 22, 20),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_CLOSE_TAB,
        "button",
        "close_tab",
        "x",
        "",
        false,
        (close_tab_x, 2, 22, 20),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_BOOKMARK,
        "button",
        "bookmark",
        &bm_label,
        "",
        false,
        (bookmark_x, 2, 32, 20),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_DOWNLOAD,
        "button",
        "download",
        "DL",
        "",
        false,
        (download_x, 2, 28, 20),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_LIBRARY,
        "button",
        "library",
        "Lib",
        "",
        false,
        (library_x, 2, 32, 20),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_FIND_TOGGLE,
        "button",
        "find",
        "F",
        "",
        false,
        (find_btn_x, 2, 24, 20),
        &["focus", "click"],
    ));

    // Navigation toolbar semantic nodes (`y = 28..52`).
    nodes.push(toolbar_node(
        NODE_BACK,
        "button",
        "back",
        "<",
        "",
        false,
        (4, tb_y + 4, 28, 24),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_FORWARD,
        "button",
        "forward",
        ">",
        "",
        false,
        (36, tb_y + 4, 28, 24),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_RELOAD,
        "button",
        "reload",
        "R",
        "",
        false,
        (68, tb_y + 4, 28, 24),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_URL,
        "text_input",
        "url",
        "",
        url_input,
        url_focused,
        (100, tb_y + 4, u64::from(url_w), 24),
        &["focus", "click", "set_value", "submit"],
    ));
    nodes.push(toolbar_node(
        NODE_GO,
        "button",
        "go",
        "Go",
        "",
        false,
        (go_x_u64, tb_y + 4, 40, 24),
        &["focus", "click"],
    ));

    let matches = if find_open {
        find_text_matches(page, find_query)
    } else {
        Vec::new()
    };
    let active_match = if matches.is_empty() {
        0
    } else {
        find_index % matches.len()
    };

    let count_lbl = if matches.is_empty() {
        String::from("0/0")
    } else {
        format!("{}/{}", active_match + 1, matches.len())
    };

    if find_open {
        let fb_y = u64::from(CHROME_HEIGHT);
        let find_w = client_w.saturating_sub(196).max(80);
        let next_x = 52u64 + u64::from(find_w) + 60;
        let close_x = next_x + 48;
        nodes.push(toolbar_node(
            NODE_FIND_INPUT,
            "text_input",
            "find_query",
            &count_lbl,
            find_query,
            find_focused,
            (52, fb_y + 3, u64::from(find_w), 22),
            &["focus", "click", "set_value", "submit"],
        ));
        nodes.push(toolbar_node(
            NODE_FIND_NEXT,
            "button",
            "find_next",
            "Next",
            "",
            false,
            (next_x, fb_y + 3, 44, 22),
            &["focus", "click"],
        ));
        nodes.push(toolbar_node(
            NODE_FIND_CLOSE,
            "button",
            "find_close",
            "X",
            "",
            false,
            (close_x, fb_y + 3, 24, 22),
            &["focus", "click"],
        ));
    }

    let y_offset = (top_chrome as i32).saturating_sub(scroll_y);
    for node in sem_nodes {
        if let Some(encoded) =
            encode_semantic_node(node, y_offset, top_chrome, !url_focused && !find_focused)
        {
            nodes.push(encoded);
        }
    }

    let mut cmds = Vec::with_capacity(
        page.layout().display_list.len() + matches.len() + tab_titles.len() * 3 + 36,
    );
    // Paint page background/box commands first, inject Find highlights right before text commands!
    let mut emitted_highlights = false;
    for cmd in &page.layout().display_list {
        if !emitted_highlights
            && !matches.is_empty()
            && matches!(
                cmd,
                DrawCmd::DrawText { .. } | DrawCmd::DrawTextScaled { .. }
            )
        {
            emitted_highlights = true;
            for (idx, &(mx, my, mw, mh)) in matches.iter().enumerate() {
                let y0 = my.saturating_add(y_offset);
                let y1 = y0.saturating_add(mh as i32);
                if y1 <= top_chrome as i32 {
                    continue;
                }
                let cy0 = y0.max(top_chrome as i32);
                let ch = y1.saturating_sub(cy0).max(0) as u64;
                let hl_color = if idx == active_match {
                    0xFFFB_923C
                } else {
                    0xFFFE_F08A
                };
                cmds.push(cmd_rect(
                    "fill_rect",
                    coord_to_u64(mx),
                    coord_to_u64(cy0),
                    u64::from(mw),
                    ch,
                    hl_color,
                ));
            }
        }
        if let Some(encoded) = encode_draw_cmd(page, cmd, y_offset, top_chrome) {
            cmds.push(encoded);
        }
    }

    // Crisp right-edge visual scrollbar track & thumb whenever page exceeds viewport height.
    let page_h = client_h.saturating_sub(top_chrome).max(32);
    let content_h = page.layout().content_height;
    if content_h > page_h && client_w > 16 {
        let track_x = u64::from(client_w.saturating_sub(8));
        let track_y = u64::from(top_chrome);
        let track_h = u64::from(page_h);
        cmds.push(cmd_rect(
            "fill_rect",
            track_x,
            track_y,
            8,
            track_h,
            0xFFE2_E8F0,
        ));
        let max_scroll = content_h.saturating_sub(page_h).max(1);
        let thumb_h = ((track_h * u64::from(page_h)) / u64::from(content_h))
            .max(20)
            .min(track_h);
        let scroll_clamped = (scroll_y.max(0) as u32).min(max_scroll);
        let thumb_y = track_y
            + ((track_h.saturating_sub(thumb_h)) * u64::from(scroll_clamped))
                / u64::from(max_scroll);
        cmds.push(cmd_rect(
            "fill_rect",
            track_x + 1,
            thumb_y,
            6,
            thumb_h,
            0xFF64_748B,
        ));
    }

    // Paint the 24px multi-tab strip (`y = 0..24`).
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        0,
        u64::from(client_w),
        tb_y,
        0xFFCB_D5E1,
    ));
    let mut draw_tx = 4u64;
    for (idx, ttitle) in tab_titles.iter().enumerate() {
        let is_active = idx == active_tab;
        let bg = if is_active {
            TOOLBAR_INPUT_BG_COLOR
        } else {
            TOOLBAR_BG_COLOR
        };
        let border = if is_active {
            TOOLBAR_GO_BG_COLOR
        } else {
            TOOLBAR_BORDER_COLOR
        };
        let label = sanitize_and_truncate(ttitle, ((pill_w.saturating_sub(8)) / 8).max(3) as usize);
        cmds.push(cmd_rect("fill_rect", draw_tx, 2, u64::from(pill_w), 20, bg));
        cmds.push(cmd_rect(
            "border",
            draw_tx,
            2,
            u64::from(pill_w),
            20,
            border,
        ));
        if !label.is_empty() {
            cmds.push(cmd_text(draw_tx + 4, 4, TOOLBAR_TEXT_COLOR, &label));
        }
        draw_tx += u64::from(pill_w) + 4;
    }
    // [+] New tab, [x] Close tab, [*] Bookmark, [DL], [Lib], [F] Find controls
    cmds.push(cmd_rect(
        "fill_rect",
        new_tab_x,
        2,
        22,
        20,
        TOOLBAR_BTN_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        new_tab_x,
        2,
        22,
        20,
        TOOLBAR_BTN_BORDER_COLOR,
    ));
    cmds.push(cmd_text(new_tab_x + 7, 4, TOOLBAR_TEXT_COLOR, "+"));
    cmds.push(cmd_rect(
        "fill_rect",
        close_tab_x,
        2,
        22,
        20,
        TOOLBAR_BTN_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        close_tab_x,
        2,
        22,
        20,
        TOOLBAR_BTN_BORDER_COLOR,
    ));
    cmds.push(cmd_text(close_tab_x + 7, 4, TOOLBAR_TEXT_COLOR, "x"));
    cmds.push(cmd_rect(
        "fill_rect",
        bookmark_x,
        2,
        32,
        20,
        if bookmark_count > 0 {
            0xFFFE_F08A
        } else {
            TOOLBAR_BTN_BG_COLOR
        },
    ));
    cmds.push(cmd_rect(
        "border",
        bookmark_x,
        2,
        32,
        20,
        TOOLBAR_BTN_BORDER_COLOR,
    ));
    cmds.push(cmd_text(bookmark_x + 4, 4, TOOLBAR_TEXT_COLOR, &bm_label));
    cmds.push(cmd_rect("fill_rect", download_x, 2, 28, 20, 0xFFD1_FAE5));
    cmds.push(cmd_rect("border", download_x, 2, 28, 20, 0xFF05_9669));
    cmds.push(cmd_text(download_x + 6, 4, 0xFF06_5F46, "DL"));
    cmds.push(cmd_rect("fill_rect", library_x, 2, 32, 20, 0xFFDB_EAFE));
    cmds.push(cmd_rect("border", library_x, 2, 32, 20, 0xFF25_63EB));
    cmds.push(cmd_text(library_x + 4, 4, 0xFF1E_3A8A, "Lib"));
    cmds.push(cmd_rect(
        "fill_rect",
        find_btn_x,
        2,
        24,
        20,
        if find_open {
            0xFFFE_F08A
        } else {
            TOOLBAR_BTN_BG_COLOR
        },
    ));
    cmds.push(cmd_rect(
        "border",
        find_btn_x,
        2,
        24,
        20,
        TOOLBAR_BTN_BORDER_COLOR,
    ));
    cmds.push(cmd_text(find_btn_x + 8, 4, TOOLBAR_TEXT_COLOR, "F"));

    // Paint the 32px toolbar chrome (`y = 24..56`) on top so it remains crisp across resizes.
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        tb_y,
        u64::from(client_w),
        u64::from(TOOLBAR_HEIGHT),
        TOOLBAR_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        u64::from(CHROME_HEIGHT.saturating_sub(1)),
        u64::from(client_w),
        1,
        TOOLBAR_BORDER_COLOR,
    ));
    // [<] Back button
    cmds.push(cmd_rect(
        "fill_rect",
        4,
        tb_y + 4,
        28,
        24,
        TOOLBAR_BTN_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        4,
        tb_y + 4,
        28,
        24,
        TOOLBAR_BTN_BORDER_COLOR,
    ));
    cmds.push(cmd_text(14, tb_y + 8, TOOLBAR_TEXT_COLOR, "<"));
    // [>] Forward button
    cmds.push(cmd_rect(
        "fill_rect",
        36,
        tb_y + 4,
        28,
        24,
        TOOLBAR_BTN_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        36,
        tb_y + 4,
        28,
        24,
        TOOLBAR_BTN_BORDER_COLOR,
    ));
    cmds.push(cmd_text(46, tb_y + 8, TOOLBAR_TEXT_COLOR, ">"));
    // [R] Reload button
    cmds.push(cmd_rect(
        "fill_rect",
        68,
        tb_y + 4,
        28,
        24,
        TOOLBAR_BTN_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        68,
        tb_y + 4,
        28,
        24,
        TOOLBAR_BTN_BORDER_COLOR,
    ));
    cmds.push(cmd_text(78, tb_y + 8, TOOLBAR_TEXT_COLOR, "R"));
    // URL text input bar
    cmds.push(cmd_rect(
        "fill_rect",
        100,
        tb_y + 4,
        u64::from(url_w),
        24,
        TOOLBAR_INPUT_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        100,
        tb_y + 4,
        u64::from(url_w),
        24,
        if url_focused {
            TOOLBAR_INPUT_FOCUS_BORDER
        } else {
            TOOLBAR_BORDER_COLOR
        },
    ));
    let max_url_chars = (url_w.saturating_sub(12) / 8).max(4) as usize;
    let url_draw = sanitize_and_truncate(url_input, max_url_chars);
    if !url_draw.is_empty() {
        cmds.push(cmd_text(106, tb_y + 8, TOOLBAR_TEXT_COLOR, &url_draw));
    }
    // [Go] button
    cmds.push(cmd_rect(
        "fill_rect",
        go_x_u64,
        tb_y + 4,
        40,
        24,
        TOOLBAR_GO_BG_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        go_x_u64,
        tb_y + 4,
        40,
        24,
        TOOLBAR_GO_BORDER_COLOR,
    ));
    cmds.push(cmd_text(
        go_x_u64 + 12,
        tb_y + 8,
        TOOLBAR_GO_TEXT_COLOR,
        "Go",
    ));

    // Optional 28px interactive Find Bar (`y = 56..84`) when Ctrl+F or [F] is active.
    if find_open {
        let fb_y = u64::from(CHROME_HEIGHT);
        let find_w = client_w.saturating_sub(196).max(80);
        let count_x = 52u64 + u64::from(find_w) + 8;
        let next_x = 52u64 + u64::from(find_w) + 60;
        let close_x = next_x + 48;
        cmds.push(cmd_rect(
            "fill_rect",
            0,
            fb_y,
            u64::from(client_w),
            u64::from(FIND_BAR_HEIGHT),
            0xFFF1_F5F9,
        ));
        cmds.push(cmd_rect(
            "fill_rect",
            0,
            fb_y + u64::from(FIND_BAR_HEIGHT - 1),
            u64::from(client_w),
            1,
            TOOLBAR_BORDER_COLOR,
        ));
        cmds.push(cmd_text(6, fb_y + 6, TOOLBAR_TEXT_COLOR, "Find:"));
        cmds.push(cmd_rect(
            "fill_rect",
            52,
            fb_y + 3,
            u64::from(find_w),
            22,
            TOOLBAR_INPUT_BG_COLOR,
        ));
        cmds.push(cmd_rect(
            "border",
            52,
            fb_y + 3,
            u64::from(find_w),
            22,
            if find_focused {
                TOOLBAR_INPUT_FOCUS_BORDER
            } else {
                TOOLBAR_BORDER_COLOR
            },
        ));
        let max_q = (find_w.saturating_sub(10) / 8).max(4) as usize;
        let q_draw = sanitize_and_truncate(find_query, max_q);
        if !q_draw.is_empty() {
            cmds.push(cmd_text(58, fb_y + 6, TOOLBAR_TEXT_COLOR, &q_draw));
        }
        cmds.push(cmd_text(count_x, fb_y + 6, 0xFF33_4155, &count_lbl));
        cmds.push(cmd_rect(
            "fill_rect",
            next_x,
            fb_y + 3,
            44,
            22,
            TOOLBAR_BTN_BG_COLOR,
        ));
        cmds.push(cmd_rect(
            "border",
            next_x,
            fb_y + 3,
            44,
            22,
            TOOLBAR_BTN_BORDER_COLOR,
        ));
        cmds.push(cmd_text(next_x + 6, fb_y + 6, TOOLBAR_TEXT_COLOR, "Next"));
        cmds.push(cmd_rect("fill_rect", close_x, fb_y + 3, 24, 22, 0xFFFEE2E2));
        cmds.push(cmd_rect("border", close_x, fb_y + 3, 24, 22, 0xFFDC_2626));
        cmds.push(cmd_text(close_x + 8, fb_y + 6, 0xFF99_1B1B, "X"));
    }

    (nodes, cmds)
}

#[allow(clippy::too_many_arguments)]
fn toolbar_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::from(value))),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (String::from("children"), Value::List(Vec::new())),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

fn sanitize_and_truncate(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn encode_semantic_node(
    node: &WebSemanticNode,
    y_offset: i32,
    top_chrome: u32,
    allow_focus: bool,
) -> Option<Value> {
    let raw_y = node.y.saturating_add(y_offset);
    let raw_bot = raw_y.saturating_add(node.h as i32);
    let chrome_i32 = top_chrome as i32;
    if raw_bot <= chrome_i32 {
        return None;
    }
    let clipped_y = raw_y.max(chrome_i32);
    let clipped_h = raw_bot.saturating_sub(clipped_y).max(0) as u64;
    let actions = node.actions.iter().map(|a| Value::Str(a.clone())).collect();
    Some(Value::Map(vec![
        (String::from("id"), Value::U64(node.node_id as u64)),
        (
            String::from("role"),
            Value::Str(String::from(normalize_role(&node.role))),
        ),
        (String::from("name"), Value::Str(node.name.clone())),
        (String::from("text"), Value::Str(node.text.clone())),
        (String::from("value"), Value::Str(node.value.clone())),
        (String::from("href"), Value::Str(node.href.clone())),
        (
            String::from("focused"),
            Value::Bool(allow_focus && node.focused),
        ),
        (String::from("x"), Value::U64(coord_to_u64(node.x))),
        (String::from("y"), Value::U64(coord_to_u64(clipped_y))),
        (String::from("w"), Value::U64(u64::from(node.w))),
        (String::from("h"), Value::U64(clipped_h)),
        (String::from("actions"), Value::List(actions)),
        (String::from("children"), Value::List(Vec::new())),
    ]))
}

fn encode_draw_cmd(page: &WebPage, cmd: &DrawCmd, y_offset: i32, top_chrome: u32) -> Option<Value> {
    let chrome_i32 = top_chrome as i32;
    match cmd {
        DrawCmd::FillRect { x, y, w, h, color } => {
            let y0 = y.saturating_add(y_offset);
            let y1 = y0.saturating_add(*h as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let cy0 = y0.max(chrome_i32);
            let ch = y1.saturating_sub(cy0).max(0) as u64;
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("fill_rect"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(*w))),
                (String::from("h"), Value::U64(ch)),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
            ]))
        }
        DrawCmd::DrawBorder { x, y, w, h, color } => {
            let y0 = y.saturating_add(y_offset);
            let y1 = y0.saturating_add(*h as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let cy0 = y0.max(chrome_i32);
            let ch = y1.saturating_sub(cy0).max(0) as u64;
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("border"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(*w))),
                (String::from("h"), Value::U64(ch)),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
            ]))
        }
        DrawCmd::DrawText { x, y, color, text } => {
            let y0 = y.saturating_add(y_offset);
            if y0.saturating_add(16) <= chrome_i32 {
                return None;
            }
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("text"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(y0))),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
                (String::from("text"), Value::Str(text.clone())),
            ]))
        }
        DrawCmd::DrawTextScaled {
            x,
            y,
            color,
            scale,
            text,
        } => {
            let eff_scale = (*scale).clamp(1, 3);
            let y0 = y.saturating_add(y_offset);
            if y0.saturating_add(16 * i32::from(eff_scale)) <= chrome_i32 {
                return None;
            }
            Some(Value::Map(vec![
                (
                    String::from("kind"),
                    Value::Str(String::from("text_scaled")),
                ),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(y0))),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
                (String::from("scale"), Value::U64(u64::from(eff_scale))),
                (String::from("text"), Value::Str(text.clone())),
            ]))
        }
        DrawCmd::DrawImage { x, y, src, .. } => {
            let img = page.image(src)?;
            let (out_w, out_h, argb) = fit_image_to_inline_budget(img)?;
            let y0 = y.saturating_add(y_offset);
            let y1 = y0.saturating_add(out_h as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let (cy0, ch, cropped_argb) = if y0 < chrome_i32 {
                let skip_rows = (chrome_i32 - y0) as usize;
                let rem_rows = (out_h as usize).saturating_sub(skip_rows);
                if rem_rows == 0 {
                    return None;
                }
                let byte_off = skip_rows.saturating_mul(out_w as usize).saturating_mul(4);
                (chrome_i32, rem_rows as u64, argb[byte_off..].to_vec())
            } else {
                (y0, u64::from(out_h), argb)
            };
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("image"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(out_w))),
                (String::from("h"), Value::U64(ch)),
                (String::from("argb"), Value::Bytes(cropped_argb)),
            ]))
        }
    }
}

/// Scales large decoded images proportionally to fit strictly inside `MAX_INLINE_IMAGE_BYTES`
/// so real-world Progressive JPEG and PNG photos render smoothly instead of being dropped.
fn fit_image_to_inline_budget(img: &rustic_web::DecodedImage) -> Option<(u32, u32, Vec<u8>)> {
    if img.width == 0 || img.height == 0 || img.pixels_argb.is_empty() {
        return None;
    }
    let max_pixels = MAX_INLINE_IMAGE_BYTES / 4;
    let total = (img.width as usize).checked_mul(img.height as usize)?;
    if total <= max_pixels {
        let mut argb = Vec::with_capacity(total * 4);
        for &px in &img.pixels_argb {
            argb.extend_from_slice(&px.to_le_bytes());
        }
        return Some((img.width, img.height, argb));
    }

    // Integer shrink preserving aspect ratio until `dst_w * dst_h <= max_pixels`.
    let mut dst_w = img.width;
    let mut dst_h = img.height;
    while (dst_w as usize).saturating_mul(dst_h as usize) > max_pixels && (dst_w > 1 || dst_h > 1) {
        dst_w = ((u64::from(dst_w) * 9) / 10).max(1) as u32;
        dst_h = ((u64::from(dst_h) * 9) / 10).max(1) as u32;
    }
    let mut argb = Vec::with_capacity((dst_w as usize) * (dst_h as usize) * 4);
    let sw = img.width as usize;
    let sh = img.height as usize;
    for dy in 0..dst_h as usize {
        let sy = (dy * sh / dst_h as usize).min(sh - 1);
        for dx in 0..dst_w as usize {
            let sx = (dx * sw / dst_w as usize).min(sw - 1);
            let px = img.pixels_argb[sy * sw + sx];
            argb.extend_from_slice(&px.to_le_bytes());
        }
    }
    Some((dst_w, dst_h, argb))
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
        (
            String::from("host"),
            Value::Str(String::from(parsed.host_unbracketed())),
        ),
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

struct TabFetchBridge<'a, B: TabBus> {
    base_url: String,
    ip: Option<String>,
    bus: &'a mut B,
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

struct LoadedDocument {
    page: WebPage,
    html: String,
    cached_stylesheets: Vec<String>,
    cached_images: Vec<(String, Vec<u8>)>,
}

fn load_page_with_assets(
    url: &str,
    html: String,
    client_w: u32,
    page_h: u32,
    ip: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<LoadedDocument, TabFailure> {
    let mut bridge = TabFetchBridge {
        base_url: String::from(url),
        ip: ip.map(String::from),
        bus,
    };
    let mut page = WebPage::load_with_fetcher(url, &html, client_w, page_h, Some(&mut bridge));
    let mut cached_stylesheets = Vec::new();
    for css_url in page.stylesheet_urls().into_iter().take(8) {
        if let Ok((status, bytes)) = fetch_https_raw(&css_url, ip, HttpMethod::Get, None, bus)
            && (200..300).contains(&status)
            && let Ok(css_text) = String::from_utf8(bytes)
        {
            page.add_stylesheet(&css_text);
            cached_stylesheets.push(css_text);
        }
    }
    let mut cached_images = Vec::new();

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
        cached_images,
    })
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

struct TabSession {
    page: WebPage,
    current_html: String,
    cached_stylesheets: Vec<String>,
    cached_images: Vec<(String, Vec<u8>)>,
    history_back: Vec<String>,
    history_forward: Vec<String>,
    url_input: String,
    url_focused: bool,
    find_open: bool,
    find_focused: bool,
    find_query: String,
    find_index: usize,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
    total_images: usize,
}

impl TabSession {
    fn new(doc: LoadedDocument, client_w: u32, client_h: u32) -> Self {
        let url_input = String::from(doc.page.base_url());
        let total_images = doc.cached_images.len();
        Self {
            page: doc.page,
            current_html: doc.html,
            cached_stylesheets: doc.cached_stylesheets,
            cached_images: doc.cached_images,
            history_back: Vec::new(),
            history_forward: Vec::new(),
            url_input,
            url_focused: false,
            find_open: false,
            find_focused: false,
            find_query: String::new(),
            find_index: 0,
            client_w,
            client_h,
            scroll_y: 0,
            total_images,
        }
    }

    fn top_chrome(&self) -> u32 {
        CHROME_HEIGHT + if self.find_open { FIND_BAR_HEIGHT } else { 0 }
    }

    fn scroll_to_active_match(&mut self) {
        if !self.find_open || self.find_query.trim().is_empty() {
            return;
        }
        let matches = find_text_matches(&self.page, &self.find_query);
        if matches.is_empty() {
            return;
        }
        let (_, my, _, _) = matches[self.find_index % matches.len()];
        let vh = self.page_h() as i32;
        let max_scroll = (self.page.layout().content_height as i32)
            .saturating_sub(vh)
            .max(0);
        let desired = my.saturating_sub(vh / 3).clamp(0, max_scroll);
        self.scroll_y = desired;
    }

    fn scroll_by(&mut self, dy: i32) -> bool {
        let content_h = self.page.layout().content_height as i32;
        let max_scroll = content_h.saturating_sub(self.page_h() as i32).max(0);
        let next = self.scroll_y.saturating_add(dy).clamp(0, max_scroll);
        if next != self.scroll_y {
            self.scroll_y = next;
            true
        } else {
            false
        }
    }

    fn page_h(&self) -> u32 {
        self.client_h.saturating_sub(self.top_chrome()).max(32)
    }

    fn push_history(&mut self, url: &str) {
        if url.is_empty() {
            return;
        }
        if self.history_back.len() >= MAX_HISTORY_BACK {
            self.history_back.remove(0);
        }
        self.history_back.push(String::from(url));
    }

    fn push_forward(&mut self, url: &str) {
        if url.is_empty() {
            return;
        }
        if self.history_forward.len() >= MAX_HISTORY_BACK {
            self.history_forward.remove(0);
        }
        self.history_forward.push(String::from(url));
    }

    fn install_document(&mut self, doc: LoadedDocument, record_history: bool) {
        if record_history {
            let prev = String::from(self.page.base_url());
            self.push_history(&prev);
            self.history_forward.clear();
        }
        self.total_images = self.total_images.saturating_add(doc.cached_images.len());
        self.url_input = String::from(doc.page.base_url());
        self.url_focused = false;
        self.find_focused = false;
        self.find_index = 0;
        self.scroll_y = 0;
        self.page = doc.page;
        self.current_html = doc.html;
        self.cached_stylesheets = doc.cached_stylesheets;
        self.cached_images = doc.cached_images;
    }

    fn resize(&mut self, new_w: u32, new_h: u32) {
        self.client_w = new_w.max(64);
        self.client_h = new_h.max(64);
        let prev_focused = self.page.focused_node();
        let mut resized = WebPage::load(
            self.page.base_url(),
            &self.current_html,
            self.client_w,
            self.page_h(),
        );
        for css in &self.cached_stylesheets {
            resized.add_stylesheet(css);
        }
        for (src, bytes) in &self.cached_images {
            let _ = resized.attach_image(src, bytes);
        }
        if let Some(fid) = prev_focused {
            let _ = resized.focus_node(fid);
        }
        self.page = resized;
    }

    #[allow(clippy::too_many_arguments)]
    fn try_navigate_url(
        &mut self,
        raw_url: &str,
        record_history: bool,
        ip: Option<&str>,
        bus: &mut impl TabBus,
        downloads_saved: &mut usize,
        bookmarks: &[String],
        recent_history: &[String],
        downloads: &mut Vec<DownloadEntry>,
        home_dir: Option<&str>,
    ) -> bool {
        let target = raw_url.trim();
        if is_about_url(target) {
            let html = render_about_page(target, bookmarks, recent_history, downloads, home_dir);
            let page = WebPage::load(target, &html, self.client_w, self.page_h());
            self.install_document(
                LoadedDocument {
                    page,
                    html,
                    cached_stylesheets: Vec::new(),
                    cached_images: Vec::new(),
                },
                record_history,
            );
            return true;
        }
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
                    record_download_entry(downloads, target, &dest, len, "Saved", home_dir, bus);
                    self.url_input = String::from(self.page.base_url());
                    self.url_focused = false;
                    return true;
                }
                Err(_) => return false,
            }
        }
        let Ok(html) = fetch_html_document(target, ip, HttpMethod::Get, None, bus) else {
            return false;
        };
        let Ok(doc) = load_page_with_assets(target, html, self.client_w, self.page_h(), ip, bus)
        else {
            return false;
        };
        self.install_document(doc, record_history);
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DownloadEntry {
    filename: String,
    url: String,
    saved_path: String,
    bytes: usize,
    status: String,
}

struct BrowserWindow {
    tabs: Vec<TabSession>,
    active: usize,
    bookmarks: Vec<String>,
    recent_history: Vec<String>,
    downloads: Vec<DownloadEntry>,
    home_dir: Option<String>,
}

impl BrowserWindow {
    fn new(
        first: TabSession,
        bookmarks: Vec<String>,
        recent_history: Vec<String>,
        downloads: Vec<DownloadEntry>,
        home_dir: Option<String>,
    ) -> Self {
        Self {
            tabs: vec![first],
            active: 0,
            bookmarks,
            recent_history,
            downloads,
            home_dir,
        }
    }

    fn current(&self) -> &TabSession {
        &self.tabs[self.active]
    }

    fn current_mut(&mut self) -> &mut TabSession {
        &mut self.tabs[self.active]
    }

    fn tab_titles(&self) -> Vec<String> {
        self.tabs
            .iter()
            .map(|t| page_window_title(&t.page))
            .collect()
    }

    fn resize_all(&mut self, new_w: u32, new_h: u32) {
        for tab in &mut self.tabs {
            tab.resize(new_w, new_h);
        }
    }

    fn toggle_bookmark(&mut self, bus: &mut impl TabBus) {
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

    fn record_visit(&mut self, url: &str, bus: &mut impl TabBus) {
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

    fn total_images(&self) -> usize {
        self.tabs
            .iter()
            .map(|t| t.total_images)
            .fold(0usize, usize::saturating_add)
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_about_page(
    about_url: &str,
    bookmarks: &[String],
    recent_history: &[String],
    downloads: &[DownloadEntry],
    home_dir: Option<&str>,
) -> String {
    let dl_path = match home_dir {
        Some(h) => format!("{}/Downloads", h.trim_end_matches('/')),
        None => String::from("/home/rustic/Downloads"),
    };
    let page_title = if about_url == "about:downloads" {
        "RusticBrowser Downloads"
    } else {
        "RusticBrowser Library"
    };
    let mut html = format!(
        "<!DOCTYPE html><html><head><title>{page_title}</title></head><body>\
         <h1>RusticBrowser v7</h1>\
         <p>Isolated Ring-3 Web Engine (Dual-Stack IPv4/IPv6 TLS 1.3, Gzip, External CSS, Forms, Tables, Find &amp; Downloads)</p>\
         <p><a id=\"nav_home\" href=\"about:home\">Library</a> | \
         <a id=\"nav_downloads\" href=\"about:downloads\">Downloads ({})</a></p>",
        downloads.len()
    );
    if about_url == "about:downloads" {
        html.push_str(&format!(
            "<h2>Download Manager ({})</h2>\
             <table><thead><tr><th>File</th><th>Size</th><th>Status</th><th>Path</th></tr></thead><tbody>",
            downloads.len()
        ));
        if downloads.is_empty() {
            html.push_str(
                "<tr><td>(none)</td><td>0 B</td><td>Idle</td><td>Click [DL] on any HTTPS page</td></tr>",
            );
        } else {
            for dl in downloads.iter().take(16) {
                html.push_str(&format!(
                    "<tr><td>{}</td><td>{} B</td><td>{}</td><td>{}</td></tr>",
                    html_escape(&dl.filename),
                    dl.bytes,
                    html_escape(&dl.status),
                    html_escape(&dl.saved_path)
                ));
            }
        }
        html.push_str("</tbody></table>");
    } else {
        if about_url != "about:history" {
            html.push_str(&format!("<h2>Bookmarks ({})</h2><ul>", bookmarks.len()));
            if bookmarks.is_empty() {
                html.push_str("<li>No saved bookmarks yet. Click [*] on any HTTPS page.</li>");
            } else {
                for (idx, bm) in bookmarks.iter().enumerate() {
                    let esc = html_escape(bm);
                    html.push_str(&format!(
                        "<li><a id=\"bm_{idx}\" aria-label=\"bm_{idx}\" href=\"{esc}\">{esc}</a></li>"
                    ));
                }
            }
            html.push_str("</ul>");
        }
        if about_url != "about:bookmarks" {
            html.push_str(&format!(
                "<h2>Recent History ({})</h2><ul>",
                recent_history.len()
            ));
            if recent_history.is_empty() {
                html.push_str("<li>No recent HTTPS visits yet.</li>");
            } else {
                for (idx, hist) in recent_history.iter().take(12).enumerate() {
                    let esc = html_escape(hist);
                    html.push_str(&format!(
                        "<li><a id=\"hist_{idx}\" aria-label=\"hist_{idx}\" href=\"{esc}\">{esc}</a></li>"
                    ));
                }
            }
            html.push_str("</ul>");
        }
    }
    html.push_str(&format!(
        "<p>Downloads folder: {}</p></body></html>",
        html_escape(&dl_path)
    ));
    html
}

fn load_downloads_log(home: &str, bus: &mut impl TabBus) -> Vec<DownloadEntry> {
    let path = format!("{home}/.browser/downloads.txt");
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: path.clone(),
        args: vec![(String::from("path"), Value::Str(path))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = bus.call(&req) else {
        return Vec::new();
    };
    if resp.status.is_err() {
        return Vec::new();
    }
    let text = match resp.payload.get("content") {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in text.lines().take(32) {
        let mut parts = line.splitn(5, '|');
        let (Some(filename), Some(bytes_s), Some(status), Some(saved_path), Some(url)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if let Ok(bytes) = bytes_s.parse::<usize>() {
            out.push(DownloadEntry {
                filename: String::from(filename),
                url: String::from(url),
                saved_path: String::from(saved_path),
                bytes,
                status: String::from(status),
            });
        }
    }
    out
}

fn save_downloads_log(home: &str, items: &[DownloadEntry], bus: &mut impl TabBus) {
    let dir = format!("{home}/.browser");
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("mkdir"),
        resource: dir.clone(),
        args: vec![(String::from("path"), Value::Str(dir.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    let path = format!("{dir}/downloads.txt");
    let mut body = String::new();
    for dl in items.iter().take(32) {
        body.push_str(&format!(
            "{}|{}|{}|{}|{}\n",
            dl.filename, dl.bytes, dl.status, dl.saved_path, dl.url
        ));
    }
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: path.clone(),
        args: vec![
            (String::from("path"), Value::Str(path)),
            (String::from("content"), Value::Str(body)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn record_download_entry(
    downloads: &mut Vec<DownloadEntry>,
    url: &str,
    dest: &str,
    bytes: usize,
    status: &str,
    home_dir: Option<&str>,
    bus: &mut impl TabBus,
) {
    let filename = dest
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download");
    downloads.insert(
        0,
        DownloadEntry {
            filename: String::from(filename),
            url: String::from(url),
            saved_path: String::from(dest),
            bytes,
            status: String::from(status),
        },
    );
    downloads.truncate(32);
    if let Some(home) = home_dir {
        save_downloads_log(home, downloads, bus);
    }
}

fn resolve_user_home(bus: &mut impl TabBus) -> Option<String> {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if let Ok(resp) = bus.call(&req)
        && resp.status.is_ok()
        && let Some(home) = resp.payload.get("home").and_then(Value::as_str)
        && home.starts_with("/home/")
    {
        return Some(String::from(home.trim_end_matches('/')));
    }
    None
}

fn load_profile_list(home: &str, filename: &str, bus: &mut impl TabBus) -> Vec<String> {
    let path = format!("{home}/.browser/{filename}");
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: path.clone(),
        args: vec![(String::from("path"), Value::Str(path))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = bus.call(&req) else {
        return Vec::new();
    };
    if resp.status.is_err() {
        return Vec::new();
    }
    let text = match resp.payload.get("content") {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => return Vec::new(),
    };
    text.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("https://"))
        .take(32)
        .map(String::from)
        .collect()
}

fn save_profile_list(home: &str, filename: &str, items: &[String], bus: &mut impl TabBus) {
    let dir = format!("{home}/.browser");
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("mkdir"),
        resource: dir.clone(),
        args: vec![(String::from("path"), Value::Str(dir.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    let path = format!("{dir}/{filename}");
    let mut body = String::new();
    for item in items.iter().take(32) {
        body.push_str(item);
        body.push('\n');
    }
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: path.clone(),
        args: vec![
            (String::from("path"), Value::Str(path)),
            (String::from("content"), Value::Str(body)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn parse_size_arg(arg: &str) -> Option<(u32, u32)> {
    let (w_str, h_str) = arg.trim().split_once('x')?;
    let w = w_str.parse::<u32>().ok()?;
    let h = h_str.parse::<u32>().ok()?;
    if w < 32 || h < 32 {
        return None;
    }
    Some((w, h))
}

fn push_scene(
    window_id: u64,
    browser: &BrowserWindow,
    bus: &mut impl TabBus,
) -> Result<u64, TabFailure> {
    let session = browser.current();
    let titles = browser.tab_titles();
    let (nodes, cmds) = encode_browser_scene_v6(
        &session.page,
        &titles,
        browser.active,
        browser.bookmarks.len(),
        &session.url_input,
        session.url_focused,
        session.find_open,
        session.find_focused,
        &session.find_query,
        session.find_index,
        session.client_w,
        session.client_h,
        session.scroll_y,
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

fn sanitize_download_filename(url: &str, suggested: &str) -> String {
    let raw_candidate = if !suggested.trim().is_empty() {
        suggested.trim()
    } else {
        let without_frag = url.split('#').next().unwrap_or(url);
        let without_query = without_frag.split('?').next().unwrap_or(without_frag);
        let after_scheme = without_query
            .split_once("://")
            .map_or(without_query, |(_, rest)| rest);
        match after_scheme.find('/') {
            Some(slash) => after_scheme[slash..].rsplit('/').next().unwrap_or(""),
            None => "",
        }
    };
    let leaf = raw_candidate.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = leaf
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    let trimmed = clean.trim_start_matches('.');
    if trimmed.is_empty() {
        String::from("download.html")
    } else {
        String::from(trimmed)
    }
}

fn is_downloadable_url(url: &str) -> bool {
    let without_frag = url.split('#').next().unwrap_or(url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let last = without_query.rsplit('/').next().unwrap_or("");
    let Some((_, ext)) = last.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rpkg"
            | "txt"
            | "json"
            | "bin"
            | "wasm"
            | "csv"
            | "md"
            | "tar"
            | "gz"
            | "zip"
            | "pdf"
            | "cfg"
            | "log"
            | "wav"
    )
}

fn notify_toast(title: &str, body: &str, bus: &mut impl TabBus) {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("notify"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from(title))),
            (String::from("body"), Value::Str(String::from(body))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = bus.call(&req);
}

fn resolve_downloads_dir(bus: &mut impl TabBus) -> String {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if let Ok(resp) = bus.call(&req)
        && resp.status.is_ok()
        && let Some(home) = resp.payload.get("home").and_then(Value::as_str)
        && home.starts_with("/home/")
    {
        return format!("{}/Downloads", home.trim_end_matches('/'));
    }
    String::from("/home/rustic/Downloads")
}

fn download_url_to_home(
    url: &str,
    suggested_name: &str,
    ip: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<(String, usize), String> {
    let (status, bytes) =
        fetch_https_raw(url, ip, HttpMethod::Get, None, bus).map_err(|(_, r)| r)?;
    if !(200..300).contains(&status) {
        let msg = format!("http_{status}");
        notify_toast("Download Failed", &msg, bus);
        return Err(msg);
    }

    let dl_dir = resolve_downloads_dir(bus);
    let filename = sanitize_download_filename(url, suggested_name);
    let dest = format!("{dl_dir}/{filename}");

    let mkdir_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("mkdir"),
        resource: dl_dir.clone(),
        args: vec![(String::from("path"), Value::Str(dl_dir.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = bus.call(&mkdir_req);

    let len = bytes.len();
    let content_val = match String::from_utf8(bytes) {
        Ok(s) => Value::Str(s),
        Err(err) => Value::Bytes(err.into_bytes()),
    };
    let write_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: dest.clone(),
        args: vec![
            (String::from("path"), Value::Str(dest.clone())),
            (String::from("content"), content_val),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&write_req).map_err(|e| String::from(e.as_str()))?;
    if let Err(err) = resp.status {
        let reason = String::from(call_error_detail(&resp, err));
        notify_toast("Download Failed", &reason, bus);
        return Err(reason);
    }

    let summary = format!("{dest} ({len} B)");
    notify_toast("Download Complete", &summary, bus);
    Ok((dest, len))
}

fn dispatch_submission(
    sub: &FormSubmission,
    client_w: u32,
    page_h: u32,
    ip: Option<&str>,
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
    load_page_with_assets(&sub.url, html, client_w, page_h, ip, bus)
}

#[allow(clippy::too_many_arguments)]
fn apply_click_outcome(
    outcome: ClickOutcome,
    session: &mut TabSession,
    ip: Option<&str>,
    bus: &mut impl TabBus,
    downloads_saved: &mut usize,
    bookmarks: &[String],
    recent_history: &[String],
    downloads: &mut Vec<DownloadEntry>,
    home_dir: Option<&str>,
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
                let html =
                    render_about_page(&next_url, bookmarks, recent_history, downloads, home_dir);
                let page = WebPage::load(&next_url, &html, session.client_w, session.page_h());
                session.install_document(
                    LoadedDocument {
                        page,
                        html,
                        cached_stylesheets: Vec::new(),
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
                bus,
            )?;
            session.install_document(doc, true);
            Ok(true)
        }
        ClickOutcome::Submit(sub) => {
            let doc = dispatch_submission(&sub, session.client_w, session.page_h(), ip, bus)?;
            session.install_document(doc, true);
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
                downloads_saved: 0,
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
    let client_w = client_rect.w.max(64);
    let client_h = client_rect.h.max(64);
    let page_h = client_h.saturating_sub(CHROME_HEIGHT).max(32);

    let home_dir = if config.mode == TabMode::Interactive && !config.probe_vfs_denied {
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

    let initial_doc = if is_about_url(&config.url) {
        let html = render_about_page(
            &config.url,
            &persisted_bookmarks,
            &persisted_history,
            &persisted_downloads,
            home_dir.as_deref(),
        );
        let page = WebPage::load(&config.url, &html, client_w, page_h);
        LoadedDocument {
            page,
            html,
            cached_stylesheets: Vec::new(),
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
            bus,
        )?
    };
    let mut browser = BrowserWindow::new(
        TabSession::new(initial_doc, client_w, client_h),
        persisted_bookmarks,
        persisted_history,
        persisted_downloads,
        home_dir,
    );
    if !is_about_url(&config.url) {
        browser.record_visit(&config.url, bus);
    }

    let title = page_window_title(&browser.current().page);
    let window_id = open_tab_window(&title, config, bus)?;
    let mut replaced_chars = match push_scene(window_id, &browser, bus) {
        Ok(r) => r,
        Err(err) => {
            close_tab_window(window_id, bus);
            return Err(err);
        }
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
        let outcome = {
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
        let mut dls = core::mem::take(&mut browser.downloads);
        let click_apply = apply_click_outcome(
            outcome,
            browser.current_mut(),
            config.ip.as_deref(),
            bus,
            &mut downloads_saved,
            &bms,
            &hist,
            &mut dls,
            home.as_deref(),
        );
        browser.downloads = dls;
        if let Err(err) = click_apply {
            close_tab_window(window_id, bus);
            return Err(err);
        }
        replaced_chars = match push_scene(window_id, &browser, bus) {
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
        let deadline = (config.timeout_ticks > 0)
            .then(|| bus.clock_ticks().saturating_add(config.timeout_ticks));
        let mut closed_cleanly = false;
        let mut pending_redraw = false;

        while config.max_events == 0 || events_handled < config.max_events {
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
                if pending_redraw {
                    replaced_chars = match push_scene(window_id, &browser, bus) {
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

            let redraw = match action {
                "close" => {
                    close_tab_window(window_id, bus);
                    closed_cleanly = true;
                    break;
                }
                "resize" => {
                    if let Some((new_w, new_h)) = parse_size_arg(arg) {
                        browser.resize_all(new_w, new_h);
                        true
                    } else {
                        false
                    }
                }
                "scroll" => {
                    if let Ok(delta) = arg.trim().parse::<i32>() {
                        // Positive wheel delta scrolls up (decreases scroll_y); negative scrolls down.
                        browser.current_mut().scroll_by(delta.saturating_mul(-32))
                    } else {
                        false
                    }
                }
                "key" if matches!(arg, "PageUp" | "PageDown") => {
                    let cur = browser.current_mut();
                    let step = (cur.page_h() as i32 / 2).max(64);
                    cur.scroll_by(if arg == "PageUp" { -step } else { step })
                }
                "clipboard_copy" => {
                    if node_id != NODE_URL {
                        let url = String::from(browser.current().page.base_url());
                        let _ = bus.call(&CallRequest {
                            service: String::from("ui"),
                            action: String::from("clipboard_set"),
                            resource: String::from("service:ui"),
                            args: vec![(String::from("text"), Value::Str(url))],
                            expected_version: None,
                            idempotency_key: None,
                            confirmed: false,
                        });
                    }
                    false
                }
                "shortcut" if arg == "ctrl+r" => {
                    let bms = browser.bookmarks.clone();
                    let hist = browser.recent_history.clone();
                    let home = browser.home_dir.clone();
                    let mut dls = core::mem::take(&mut browser.downloads);
                    let cur = browser.current_mut();
                    let current = String::from(cur.page.base_url());
                    let ok = cur.try_navigate_url(
                        &current,
                        false,
                        config.ip.as_deref(),
                        bus,
                        &mut downloads_saved,
                        &bms,
                        &hist,
                        &mut dls,
                        home.as_deref(),
                    );
                    browser.downloads = dls;
                    ok
                }
                "shortcut" if arg == "ctrl+w" => {
                    if browser.tabs.len() > 1 {
                        browser.tabs.remove(browser.active);
                        if browser.active >= browser.tabs.len() {
                            browser.active = browser.tabs.len() - 1;
                        }
                        true
                    } else {
                        close_tab_window(window_id, bus);
                        closed_cleanly = true;
                        break;
                    }
                }
                "shortcut" if arg == "ctrl+f" => {
                    let cur = browser.current_mut();
                    cur.find_open = true;
                    cur.find_focused = true;
                    cur.url_focused = false;
                    true
                }
                "shortcut" if arg == "ctrl+l" => {
                    let cur = browser.current_mut();
                    cur.url_focused = true;
                    cur.find_focused = false;
                    true
                }
                "shortcut" if arg == "ctrl+t" => {
                    if browser.tabs.len() < MAX_TABS {
                        let cw = browser.current().client_w;
                        let ch = browser.current().client_h;
                        let ph = browser.current().page_h();
                        let html = render_about_page(
                            "about:home",
                            &browser.bookmarks,
                            &browser.recent_history,
                            &browser.downloads,
                            browser.home_dir.as_deref(),
                        );
                        let page = WebPage::load("about:home", &html, cw, ph);
                        let mut session = TabSession::new(
                            LoadedDocument {
                                page,
                                html,
                                cached_stylesheets: Vec::new(),
                                cached_images: Vec::new(),
                            },
                            cw,
                            ch,
                        );
                        session.url_focused = true;
                        browser.tabs.push(session);
                        browser.active = browser.tabs.len() - 1;
                        true
                    } else {
                        false
                    }
                }
                "focus" => {
                    let cur = browser.current_mut();
                    if node_id == NODE_URL {
                        cur.url_focused = true;
                        cur.find_focused = false;
                    } else if node_id == NODE_FIND_INPUT {
                        cur.find_open = true;
                        cur.find_focused = true;
                        cur.url_focused = false;
                    } else {
                        cur.url_focused = false;
                        cur.find_focused = false;
                        let _ = cur.page.focus_node(node_id as usize);
                    }
                    true
                }
                "set_value" => {
                    let cur = browser.current_mut();
                    if node_id == NODE_URL {
                        cur.url_input = String::from(arg);
                        cur.url_focused = true;
                        cur.find_focused = false;
                        true
                    } else if node_id == NODE_FIND_INPUT {
                        cur.find_open = true;
                        cur.find_focused = true;
                        cur.url_focused = false;
                        cur.find_query = String::from(arg);
                        cur.find_index = 0;
                        cur.scroll_to_active_match();
                        true
                    } else {
                        cur.url_focused = false;
                        cur.find_focused = false;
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
                            let doc_opt = if is_about_url(&target_url) {
                                let html = render_about_page(
                                    &target_url,
                                    &browser.bookmarks,
                                    &browser.recent_history,
                                    &browser.downloads,
                                    browser.home_dir.as_deref(),
                                );
                                let page = WebPage::load(&target_url, &html, cw, ph);
                                Some(LoadedDocument {
                                    page,
                                    html,
                                    cached_stylesheets: Vec::new(),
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
                    NODE_LIBRARY => {
                        let bms = browser.bookmarks.clone();
                        let hist = browser.recent_history.clone();
                        let home = browser.home_dir.clone();
                        let mut dls = core::mem::take(&mut browser.downloads);
                        let ok = browser.current_mut().try_navigate_url(
                            "about:home",
                            true,
                            config.ip.as_deref(),
                            bus,
                            &mut downloads_saved,
                            &bms,
                            &hist,
                            &mut dls,
                            home.as_deref(),
                        );
                        browser.downloads = dls;
                        ok
                    }
                    NODE_DOWNLOAD => {
                        let target = {
                            let cur = browser.current();
                            let trimmed = cur.url_input.trim();
                            if trimmed.is_empty() {
                                String::from(cur.page.base_url())
                            } else {
                                String::from(trimmed)
                            }
                        };
                        if is_about_url(&target) {
                            let bms = browser.bookmarks.clone();
                            let hist = browser.recent_history.clone();
                            let home = browser.home_dir.clone();
                            let mut dls = core::mem::take(&mut browser.downloads);
                            let ok = browser.current_mut().try_navigate_url(
                                "about:downloads",
                                true,
                                config.ip.as_deref(),
                                bus,
                                &mut downloads_saved,
                                &bms,
                                &hist,
                                &mut dls,
                                home.as_deref(),
                            );
                            browser.downloads = dls;
                            ok
                        } else if let Ok((dest, len)) =
                            download_url_to_home(&target, "", config.ip.as_deref(), bus)
                        {
                            downloads_saved = downloads_saved.saturating_add(1);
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
                            true
                        } else {
                            false
                        }
                    }
                    NODE_FIND_TOGGLE => {
                        let cur = browser.current_mut();
                        cur.find_open = !cur.find_open;
                        cur.find_focused = cur.find_open;
                        cur.url_focused = false;
                        if cur.find_open {
                            cur.scroll_to_active_match();
                        }
                        true
                    }
                    NODE_FIND_INPUT => {
                        let cur = browser.current_mut();
                        cur.find_open = true;
                        cur.find_focused = true;
                        cur.url_focused = false;
                        true
                    }
                    NODE_FIND_NEXT => {
                        let cur = browser.current_mut();
                        if cur.find_open && !cur.find_query.trim().is_empty() {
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
                        cur.find_focused = false;
                        true
                    }
                    NODE_BACK => {
                        let bms = browser.bookmarks.clone();
                        let hist = browser.recent_history.clone();
                        let home = browser.home_dir.clone();
                        let mut dls = core::mem::take(&mut browser.downloads);
                        let cur = browser.current_mut();
                        let ok = if let Some(prev_url) = cur.history_back.pop() {
                            let cur_url = String::from(cur.page.base_url());
                            if cur.try_navigate_url(
                                &prev_url,
                                false,
                                config.ip.as_deref(),
                                bus,
                                &mut downloads_saved,
                                &bms,
                                &hist,
                                &mut dls,
                                home.as_deref(),
                            ) {
                                cur.push_forward(&cur_url);
                                true
                            } else {
                                cur.history_back.push(prev_url);
                                false
                            }
                        } else {
                            false
                        };
                        browser.downloads = dls;
                        ok
                    }
                    NODE_FORWARD => {
                        let bms = browser.bookmarks.clone();
                        let hist = browser.recent_history.clone();
                        let home = browser.home_dir.clone();
                        let mut dls = core::mem::take(&mut browser.downloads);
                        let cur = browser.current_mut();
                        let ok = if let Some(next_url) = cur.history_forward.pop() {
                            let cur_url = String::from(cur.page.base_url());
                            if cur.try_navigate_url(
                                &next_url,
                                false,
                                config.ip.as_deref(),
                                bus,
                                &mut downloads_saved,
                                &bms,
                                &hist,
                                &mut dls,
                                home.as_deref(),
                            ) {
                                cur.push_history(&cur_url);
                                true
                            } else {
                                cur.history_forward.push(next_url);
                                false
                            }
                        } else {
                            false
                        };
                        browser.downloads = dls;
                        ok
                    }
                    NODE_RELOAD => {
                        let bms = browser.bookmarks.clone();
                        let hist = browser.recent_history.clone();
                        let home = browser.home_dir.clone();
                        let mut dls = core::mem::take(&mut browser.downloads);
                        let cur = browser.current_mut();
                        let current = String::from(cur.page.base_url());
                        let ok = cur.try_navigate_url(
                            &current,
                            false,
                            config.ip.as_deref(),
                            bus,
                            &mut downloads_saved,
                            &bms,
                            &hist,
                            &mut dls,
                            home.as_deref(),
                        );
                        browser.downloads = dls;
                        ok
                    }
                    NODE_URL => {
                        let cur = browser.current_mut();
                        cur.url_focused = true;
                        cur.find_focused = false;
                        true
                    }
                    NODE_GO => {
                        let bms = browser.bookmarks.clone();
                        let hist = browser.recent_history.clone();
                        let home = browser.home_dir.clone();
                        let mut dls = core::mem::take(&mut browser.downloads);
                        let target = browser.current().url_input.clone();
                        let ok = browser.current_mut().try_navigate_url(
                            &target,
                            true,
                            config.ip.as_deref(),
                            bus,
                            &mut downloads_saved,
                            &bms,
                            &hist,
                            &mut dls,
                            home.as_deref(),
                        );
                        browser.downloads = dls;
                        if ok {
                            browser.record_visit(&target, bus);
                        }
                        ok
                    }
                    _ => {
                        let bms = browser.bookmarks.clone();
                        let hist = browser.recent_history.clone();
                        let home = browser.home_dir.clone();
                        let mut dls = core::mem::take(&mut browser.downloads);
                        let cur = browser.current_mut();
                        cur.url_focused = false;
                        let click_res = {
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
                                bus,
                                &mut downloads_saved,
                                &bms,
                                &hist,
                                &mut dls,
                                home.as_deref(),
                            ) {
                                browser.downloads = dls;
                                close_tab_window(window_id, bus);
                                return Err(err);
                            }
                            browser.downloads = dls;
                            if let Some(u) = navigated_url {
                                browser.record_visit(&u, bus);
                            }
                            true
                        } else {
                            browser.downloads = dls;
                            false
                        }
                    }
                },
                "submit" => {
                    if node_id == NODE_FIND_INPUT {
                        let cur = browser.current_mut();
                        if !arg.is_empty() {
                            cur.find_query = String::from(arg);
                        }
                        cur.find_open = true;
                        cur.find_focused = true;
                        cur.find_index = cur.find_index.saturating_add(1);
                        cur.scroll_to_active_match();
                        true
                    } else if node_id == NODE_URL {
                        let bms = browser.bookmarks.clone();
                        let hist = browser.recent_history.clone();
                        let home = browser.home_dir.clone();
                        let mut dls = core::mem::take(&mut browser.downloads);
                        let cur = browser.current_mut();
                        if !arg.trim().is_empty() {
                            cur.url_input = String::from(arg.trim());
                        }
                        let target = cur.url_input.clone();
                        let ok = cur.try_navigate_url(
                            &target,
                            true,
                            config.ip.as_deref(),
                            bus,
                            &mut downloads_saved,
                            &bms,
                            &hist,
                            &mut dls,
                            home.as_deref(),
                        );
                        browser.downloads = dls;
                        if ok {
                            browser.record_visit(&target, bus);
                        }
                        ok
                    } else {
                        let cur = browser.current_mut();
                        cur.url_focused = false;
                        if let Ok(sub) = cur.page.submit_form(node_id as usize) {
                            match dispatch_submission(
                                &sub,
                                cur.client_w,
                                cur.page_h(),
                                config.ip.as_deref(),
                                bus,
                            ) {
                                Ok(doc) => {
                                    cur.install_document(doc, true);
                                    true
                                }
                                Err(err) => {
                                    close_tab_window(window_id, bus);
                                    return Err(err);
                                }
                            }
                        } else {
                            false
                        }
                    }
                }
                _ => false,
            };

            if redraw {
                if matches!(action, "set_value" | "scroll") {
                    pending_redraw = true;
                } else {
                    replaced_chars = match push_scene(window_id, &browser, bus) {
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
        written_files: BTreeMap<String, Vec<u8>>,
        notifications: Vec<(String, String)>,
        session_home: Option<String>,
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
                written_files: BTreeMap::new(),
                notifications: Vec::new(),
                session_home: Some(String::from("/home/joe")),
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
                ("vfs", "mkdir") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(Vec::new()),
                    audit_seq: 1,
                }),
                ("vfs", "write") => {
                    let path = req
                        .arg("path")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !path.starts_with("/home/") {
                        return Ok(CallResponse {
                            status: Err(RBusError::Denied),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("error"),
                                Value::Str(String::from("no_matching_grant")),
                            )]),
                            audit_seq: 1,
                        });
                    }
                    let data = match req.arg("content") {
                        Some(Value::Str(s)) => s.as_bytes().to_vec(),
                        Some(Value::Bytes(b)) => b.clone(),
                        _ => Vec::new(),
                    };
                    self.written_files.insert(path, data);
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(Vec::new()),
                        audit_seq: 1,
                    })
                }
                ("session", "status") => {
                    let home = self
                        .session_home
                        .clone()
                        .unwrap_or_else(|| String::from("/home/rustic"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("home"), Value::Str(home))]),
                        audit_seq: 1,
                    })
                }
                ("ui", "notify") => {
                    let title = req
                        .arg("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let body = req
                        .arg("body")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    self.notifications.push((title, body));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(Vec::new()),
                        audit_seq: 1,
                    })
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

    #[test]
    fn m6_toolbar_supports_url_go_submit_reload_back_and_safe_invalid_url() {
        let mut bus = MockTabBus::new();
        bus.pages.insert(
            String::from("/w1"),
            Value::Str(String::from(
                "<html><head><title>W1 Fixture</title></head><body><h1>RusticOS W1</h1></body></html>",
            )),
        );
        bus.pages.insert(
            String::from("/w2"),
            Value::Str(String::from(
                "<html><head><title>W2 Unicode</title></head><body><h1>Unicode W2</h1></body></html>",
            )),
        );
        bus.pages.insert(
            String::from("/w3"),
            Value::Str(String::from(
                "<html><head><title>W3 Page</title></head><body><h1>Page Three</h1></body></html>",
            )),
        );

        // 1. Edit URL bar and click [Go] -> navigate to /w2.
        bus.push_event(NODE_URL, "set_value", "https://fixture.rustic.test:8443/w2");
        bus.push_event(NODE_GO, "click", "");
        // 2. Invalid/non-HTTPS URL in address bar -> safely ignored without crashing tab.
        bus.push_event(NODE_URL, "set_value", "http://insecure.example/bad");
        bus.push_event(NODE_GO, "click", "");
        // 3. Reload [R] -> reloads /w2 cleanly.
        bus.push_event(NODE_RELOAD, "click", "");
        // 4. Submit URL bar directly -> navigates to /w3.
        bus.push_event(NODE_URL, "submit", "https://fixture.rustic.test:8443/w3");
        // 5. Click [<] Back twice -> /w2, then /w1.
        bus.push_event(NODE_BACK, "click", "");
        bus.push_event(NODE_BACK, "click", "");
        // 6. Close cleanly.
        bus.push_event(0, "close", "");

        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/w1 mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.final_url, "https://fixture.rustic.test:8443/w1");
        assert_eq!(bus.closed_windows, vec![1]);
        assert_eq!(
            bus.get_paths,
            vec!["/w1", "/w2", "/w2", "/w3", "/w2", "/w1"]
        );

        // Verify toolbar nodes exist with fixed IDs and page heading is shifted by +TOOLBAR_HEIGHT.
        assert!(
            bus.last_scene_nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BACK))
        );
        assert!(
            bus.last_scene_nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_RELOAD))
        );
        let url_node = bus
            .last_scene_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_URL))
            .expect("url bar node");
        assert_eq!(
            url_node.get("value").and_then(Value::as_str),
            Some("https://fixture.rustic.test:8443/w1")
        );
        assert!(
            bus.last_scene_nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_GO))
        );
        let h1 = bus
            .find_node("heading", "RusticOS W1")
            .expect("W1 heading node");
        assert!(
            h1.get("y").and_then(Value::as_u64).unwrap_or(0) >= u64::from(TOOLBAR_HEIGHT),
            "page heading y must be offset below toolbar"
        );
    }

    #[test]
    fn m6_live_resize_relayouts_page_and_preserves_cached_images() {
        let mut bus = MockTabBus::new();
        bus.pages.insert(
            String::from("/w1"),
            Value::Str(String::from(
                "<html><head><title>W1 Resize</title></head><body>\
                 <h1>Resize Test</h1>\
                 <img src=\"/img/logo.ppm\" width=\"2\" height=\"2\">\
                 </body></html>",
            )),
        );
        bus.pages.insert(
            String::from("/img/logo.ppm"),
            Value::Str(String::from(
                "P3\n2 2\n255\n255 0 0  0 255 0\n0 0 255  255 255 0\n",
            )),
        );
        bus.push_event(0, "resize", "720x500");
        bus.push_event(0, "close", "");

        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/w1 mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.images_loaded, 1);
        assert_eq!(report.events_handled, 2);
        // Resize must reuse cached images without refetching over the network.
        assert_eq!(bus.get_paths, vec!["/w1", "/img/logo.ppm"]);

        assert_eq!(
            bus.last_scene_nodes[0].get("w").and_then(Value::as_u64),
            Some(720)
        );
        assert_eq!(
            bus.last_scene_nodes[0].get("h").and_then(Value::as_u64),
            Some(500)
        );
        let url_node = bus
            .last_scene_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_URL))
            .expect("url node");
        assert_eq!(url_node.get("w").and_then(Value::as_u64), Some(572));
        let go_node = bus
            .last_scene_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_GO))
            .expect("go node");
        assert_eq!(go_node.get("x").and_then(Value::as_u64), Some(676));

        let img_cmd = bus
            .last_scene_cmds
            .iter()
            .find(|c| c.get("kind").and_then(Value::as_str) == Some("image"))
            .expect("cached DrawImage command preserved after resize");
        assert!(img_cmd.get("y").and_then(Value::as_u64).unwrap_or(0) >= u64::from(CHROME_HEIGHT));
    }

    #[test]
    fn m17_multi_tab_bookmarks_svg_flexbox_and_js_fetch_work_end_to_end() {
        let mut bus = MockTabBus::new();
        let m17_html = r##"<html><head><title>M17 App</title><style>
            .row { display: flex; flex-direction: row; gap: 8px; }
            .card { width: 100px; height: 40px; }
        </style></head><body>
            <div class="row">
                <div class="card"><svg aria-label="Badge" width="16" height="16"><rect x="0" y="0" width="16" height="16" fill="#0080ff"/></svg></div>
                <div class="card"><p id="api_out">waiting</p></div>
            </div>
            <button id="load_api">Fetch API</button>
            <script>
                document.querySelector("#load_api").addEventListener("click", function() {
                    fetch("/api/info").then(r => r.json()).then(d => {
                        let el = document.createElement("span");
                        el.id = "fetched";
                        el.textContent = d.os + ":" + d.items.filter(x => x > 1).join(",");
                        document.querySelector("#api_out").appendChild(el);
                    });
                });
            </script>
        </body></html>"##;
        let tab2_html =
            "<html><head><title>Tab Two</title></head><body><h1>Second Tab</h1></body></html>";

        let probe = WebPage::load("https://fixture.rustic.test:8443/m17", m17_html, 500, 300);
        let btn_id = probe.dom().get_element_by_id("load_api").unwrap() as u64;

        bus.pages
            .insert(String::from("/m17"), Value::Str(String::from(m17_html)));
        bus.pages
            .insert(String::from("/tab2"), Value::Str(String::from(tab2_html)));
        bus.pages.insert(
            String::from("/api/info"),
            Value::Str(String::from(r#"{"os":"RusticOS","items":[1,2,3]}"#)),
        );

        // 1. Trigger JS fetch("/api/info") via button click.
        bus.push_event(btn_id, "click", "");
        // 2. Bookmark current URL, open new tab at /tab2, switch back to tab 1, then close tab 2.
        bus.push_event(NODE_BOOKMARK, "click", "");
        bus.push_event(
            NODE_NEW_TAB,
            "click",
            "https://fixture.rustic.test:8443/tab2",
        );
        bus.push_event(NODE_TAB_BASE, "click", "");
        bus.push_event(0, "close", "");

        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/m17 mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.final_url, "https://fixture.rustic.test:8443/m17");
        assert!(bus.get_paths.iter().any(|p| p == "/api/info"));
        assert!(bus.get_paths.iter().any(|p| p == "/tab2"));

        // Verify fetched dynamic DOM content, inline SVG DrawImage, bookmark indicator, and 2 tabs.
        let fetched = bus
            .find_node("paragraph", "fetched")
            .expect("fetched span node");
        assert_eq!(
            fetched.get("text").and_then(Value::as_str),
            Some("RusticOS:2,3")
        );
        let bm = bus.find_node("button", "bookmark").expect("bookmark btn");
        assert_eq!(bm.get("text").and_then(Value::as_str), Some("*1"));
        assert!(bus.find_node("button", "tab_2").is_some());
        assert!(
            bus.last_scene_cmds
                .iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("image"))
        );
    }

    #[test]
    fn m25_browser_downloads_save_to_user_home_and_keep_etc_denied() {
        assert_eq!(
            sanitize_download_filename("https://example.test/files/hello.txt?v=1", ""),
            "hello.txt"
        );
        assert_eq!(
            sanitize_download_filename("https://example.test/x", "../../etc/passwd"),
            "passwd"
        );
        assert!(is_downloadable_url("https://example.test/pkg/app.rpkg"));
        assert!(!is_downloadable_url("https://example.test/index.html"));

        let mut bus = MockTabBus::new();
        let page_html = "<html><head><title>Downloads</title></head><body>\
            <a id=\"dl_link\" href=\"/files/report.txt\" download=\"safe-report.txt\">Download Report</a>\
            </body></html>";
        let probe = WebPage::load("https://fixture.rustic.test:8443/dl", page_html, 500, 300);
        let dl_link_id = probe.dom().get_element_by_id("dl_link").unwrap() as u64;

        bus.pages
            .insert(String::from("/dl"), Value::Str(String::from(page_html)));
        bus.pages.insert(
            String::from("/files/report.txt"),
            Value::Str(String::from("RusticOS M25 Downloaded Report")),
        );
        bus.pages.insert(
            String::from("/pkg/demo.rpkg"),
            Value::Bytes(vec![0x52, 0x50, 0x4b, 0x47, 0x01, 0x02]),
        );

        // 1. Click <a download="safe-report.txt"> -> saves to /home/joe/Downloads/safe-report.txt
        bus.push_event(dl_link_id, "click", "");
        // 2. Navigate URL bar to .rpkg -> downloads binary payload via Value::Bytes
        bus.push_event(
            NODE_URL,
            "submit",
            "https://fixture.rustic.test:8443/pkg/demo.rpkg",
        );
        // 3. Click [DL] toolbar button -> saves current page
        bus.push_event(NODE_DOWNLOAD, "click", "");
        bus.push_event(0, "close", "");

        let cfg = TabConfig::parse(
            "url=https://fixture.rustic.test:8443/dl mode=interactive probe_vfs_denied=1",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert!(report.vfs_denied_ok, "/etc/ssl/ca.der must remain denied");
        assert_eq!(report.downloads_saved, 3);
        assert!(report.format_line().contains("downloads=3"));
        assert_eq!(
            bus.written_files.get("/home/joe/Downloads/safe-report.txt"),
            Some(&b"RusticOS M25 Downloaded Report".to_vec())
        );
        assert_eq!(
            bus.written_files.get("/home/joe/Downloads/demo.rpkg"),
            Some(&vec![0x52, 0x50, 0x4b, 0x47, 0x01, 0x02])
        );
        assert!(bus.written_files.contains_key("/home/joe/Downloads/dl"));
        assert_eq!(bus.notifications.len(), 3);
        assert_eq!(bus.notifications[0].0, "Download Complete");
    }

    #[test]
    fn m31_about_library_persistent_bookmarks_history_and_large_image_downscale() {
        // 1. Large 320x240 image smoothly downscales to fit within MAX_INLINE_IMAGE_BYTES.
        let big = rustic_web::DecodedImage {
            width: 320,
            height: 240,
            pixels_argb: vec![0xFF12_3456; 320 * 240],
        };
        let (dw, dh, argb) = fit_image_to_inline_budget(&big).expect("downscaled image");
        assert!(dw < 320 && dh < 240 && dw > 60 && dh > 40);
        assert!(argb.len() <= MAX_INLINE_IMAGE_BYTES);
        assert_eq!(argb.len(), (dw as usize) * (dh as usize) * 4);

        // 2. Interactive browser persists bookmarks & history in /home/joe/.browser/
        // and renders clickable links on `about:home` via [Lib].
        let mut bus = MockTabBus::new();
        bus.pages.insert(
            String::from("/news"),
            Value::Str(String::from(
                "<html><head><title>News</title></head><body><h1>Rustic News</h1></body></html>",
            )),
        );
        bus.push_event(NODE_BOOKMARK, "click", "");
        bus.push_event(NODE_LIBRARY, "click", "");
        bus.push_event(0, "close", "");

        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/news mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.final_url, "about:home");
        assert_eq!(
            bus.written_files.get("/home/joe/.browser/bookmarks.txt"),
            Some(&b"https://fixture.rustic.test:8443/news\n".to_vec())
        );
        assert_eq!(
            bus.written_files.get("/home/joe/.browser/history.txt"),
            Some(&b"https://fixture.rustic.test:8443/news\n".to_vec())
        );
        let news_links = bus
            .last_scene_nodes
            .iter()
            .filter(|n| {
                n.get("role").and_then(Value::as_str) == Some("link")
                    && n.get("name").and_then(Value::as_str)
                        == Some("https://fixture.rustic.test:8443/news")
            })
            .count();
        assert_eq!(news_links, 2); // 1 in Bookmarks, 1 in Recent History!
        assert!(bus.find_node("button", "library").is_some());
    }

    #[test]
    fn m37_downloads_manager_scrollbar_and_scroll_clipping() {
        let mut bus = MockTabBus::new();
        let mut tall_body = String::from(
            "<html><head><title>Tall Page</title></head><body>\
             <button id=\"top_btn\">Top Button</button>",
        );
        for i in 0..30 {
            tall_body.push_str(&format!("<p>Paragraph line number {i} for scroll test</p>"));
        }
        tall_body.push_str("</body></html>");
        bus.pages
            .insert(String::from("/tall"), Value::Str(tall_body));

        // 1. Scroll down via negative wheel delta, verify scrollbar thumb moves and top node clips out.
        bus.push_event(0, "scroll", "-4");
        // 2. Click [DL] on HTTPS page -> saves file & writes persistent downloads.txt log.
        bus.push_event(NODE_DOWNLOAD, "click", "");
        // 3. Click [Lib] -> about:home, then click [DL] on about:home -> opens about:downloads!
        bus.push_event(NODE_LIBRARY, "click", "");
        bus.push_event(NODE_DOWNLOAD, "click", "");
        bus.push_event(0, "close", "");

        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/tall mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.downloads_saved, 1);
        assert_eq!(report.final_url, "about:downloads");

        // Verify persistent downloads log was written to /home/joe/.browser/downloads.txt.
        let dl_log = bus
            .written_files
            .get("/home/joe/.browser/downloads.txt")
            .expect("downloads.txt persisted");
        let dl_log_str = core::str::from_utf8(dl_log).unwrap();
        assert!(dl_log_str.contains("tall|"), "dl_log={dl_log_str}");
        assert!(dl_log_str.contains("|Saved|/home/joe/Downloads/tall|"));

        // Verify `about:downloads` rendered the downloaded filename & status in the table.
        let drawn_texts: Vec<&str> = bus
            .last_scene_cmds
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect();
        let joined = drawn_texts.join(" ");
        let compact = drawn_texts.join("");
        assert!(joined.contains("Download Manager (1)"), "joined={joined}");
        assert!(joined.contains("Saved"), "joined={joined}");
        assert!(
            compact.contains("/home/joe/Downloads/tall"),
            "compact={compact}"
        );

        // Verify visual scrollbar track/thumb & top-clipping directly on encode_browser_scene.
        let tall_html = bus.pages.get("/tall").unwrap().as_str().unwrap();
        let page = WebPage::load("https://fixture.rustic.test:8443/tall", tall_html, 500, 200);
        let (_, cmds_top) = encode_browser_scene(
            &page,
            &[String::from("Tall")],
            0,
            0,
            "https://fixture.rustic.test:8443/tall",
            false,
            500,
            256,
            0,
        );
        let (nodes_scrolled, cmds_scrolled) = encode_browser_scene(
            &page,
            &[String::from("Tall")],
            0,
            0,
            "https://fixture.rustic.test:8443/tall",
            false,
            500,
            256,
            160,
        );
        let thumb_y = |cmds: &[Value]| -> u64 {
            cmds.iter()
                .find(|c| {
                    c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                        && c.get("color").and_then(Value::as_u64) == Some(0xFF64_748B)
                })
                .and_then(|c| c.get("y").and_then(Value::as_u64))
                .expect("scrollbar thumb")
        };
        assert!(
            thumb_y(&cmds_scrolled) > thumb_y(&cmds_top),
            "scrollbar thumb must move down when scrolled"
        );
        // Every page semantic node (id < NODE_BACK) must sit at y >= CHROME_HEIGHT after scrolling.
        for n in &nodes_scrolled {
            let id = n.get("id").and_then(Value::as_u64).unwrap_or(0);
            if id > 0 && id < NODE_BACK {
                let y = n.get("y").and_then(Value::as_u64).unwrap_or(0);
                assert!(
                    y >= u64::from(CHROME_HEIGHT),
                    "scrolled page node {id} leaked into chrome at y={y}"
                );
            }
        }

        // Regression: focusing a page <input> or URL bar must yield exclusive semantic focus
        // (active tab pill must NOT steal `focused=true` ahead of inputs).
        let mut form_page = WebPage::load(
            "https://fixture.rustic.test:8443/f",
            "<html><body><input id=\"u\" name=\"u\" value=\"\"></body></html>",
            500,
            200,
        );
        let inp_id = form_page.dom().get_element_by_id("u").unwrap();
        assert!(form_page.focus_node(inp_id));
        let (focused_nodes, _) = encode_browser_scene(
            &form_page,
            &[String::from("Form")],
            0,
            0,
            "https://fixture.rustic.test:8443/f",
            false,
            500,
            256,
            0,
        );
        let focused_ids: Vec<u64> = focused_nodes
            .iter()
            .filter(|n| n.get("focused").and_then(Value::as_bool) == Some(true))
            .filter_map(|n| n.get("id").and_then(Value::as_u64))
            .collect();
        assert_eq!(focused_ids, vec![inp_id as u64]);
    }

    #[test]
    fn m39_external_css_forward_history_ctrl_t_l_and_in_page_find() {
        let mut bus = MockTabBus::new();
        bus.pages.insert(
            String::from("/p1"),
            Value::Str(String::from(
                "<html><head><title>Page One</title>\
                 <link rel=\"stylesheet\" href=\"/style.css\"></head><body>\
                 <h1>Web v6 Heading</h1>\
                 <div class=\"card\"><p>First needle rustic</p><p>Second needle rustic</p></div>\
                 </body></html>",
            )),
        );
        bus.pages.insert(
            String::from("/style.css"),
            Value::Str(String::from(
                ".card { background-color: #dbeafe; } h1 { color: #b91c1c; }",
            )),
        );
        bus.pages.insert(
            String::from("/p2"),
            Value::Str(String::from(
                "<html><head><title>Page Two</title></head><body><h1>Second</h1></body></html>",
            )),
        );

        // 1. Navigate /p1 -> /p2, Back [<] -> /p1, Forward [>] -> /p2, Back [<] -> /p1.
        bus.push_event(NODE_URL, "submit", "https://fixture.rustic.test:8443/p2");
        bus.push_event(NODE_BACK, "click", "");
        bus.push_event(NODE_FORWARD, "click", "");
        bus.push_event(NODE_BACK, "click", "");
        // 2. Ctrl+F opens Find Bar, search "rustic" -> 2 matches highlighted, click Next -> 2/2.
        bus.push_event(0, "shortcut", "ctrl+f");
        bus.push_event(NODE_FIND_INPUT, "set_value", "rustic");
        bus.push_event(NODE_FIND_NEXT, "click", "");
        // 3. Ctrl+T opens a new tab at about:home with URL bar focused, then Ctrl+W closes it back to /p1.
        bus.push_event(0, "shortcut", "ctrl+t");
        bus.push_event(0, "shortcut", "ctrl+w");
        bus.push_event(0, "close", "");

        let cfg =
            TabConfig::parse("url=https://fixture.rustic.test:8443/p1 mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.final_url, "https://fixture.rustic.test:8443/p1");
        assert!(bus.get_paths.iter().any(|p| p == "/style.css"));

        // Verify external CSS applied (.card bg #dbeafe), 2x scaled h1 text_scaled emitted,
        // Find bar shows "2/2" and orange active highlight rect (0xFFFB_923C)!
        let has_card_bg = bus.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(0xFFDB_EAFE)
        });
        assert!(has_card_bg, "external CSS .card background missing");
        let has_scaled_h1 = bus.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("text_scaled")
                && c.get("scale").and_then(Value::as_u64) == Some(2)
                && c.get("color").and_then(Value::as_u64) == Some(0xFFB9_1C1C)
        });
        assert!(has_scaled_h1, "2x scaled h1 text_scaled command missing");
        let has_active_find_hl = bus.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                && c.get("color").and_then(Value::as_u64) == Some(0xFFFB_923C)
        });
        assert!(has_active_find_hl, "active find match highlight missing");
        let has_count_2_of_2 = bus.last_scene_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("text")
                && c.get("text").and_then(Value::as_str) == Some("2/2")
        });
        assert!(has_count_2_of_2, "find bar match counter '2/2' missing");
    }

    #[test]
    fn m43_browser_v7_navigates_bracketed_ipv6_url_and_relative_links() {
        let mut bus = MockTabBus::new();
        bus.pages.insert(
            String::from("/v6"),
            Value::Str(String::from(
                "<html><head><title>IPv6 Home</title></head>\
                 <body><h1>IPv6 Native</h1><a id=\"next\" href=\"/v6/sub\">Next</a></body></html>",
            )),
        );
        bus.pages.insert(
            String::from("/v6/sub"),
            Value::Str(String::from(
                "<html><head><title>IPv6 Sub</title></head><body><h1>Sub OK</h1></body></html>",
            )),
        );
        bus.push_event(NODE_URL, "submit", "https://[fec0::2]:8443/v6/sub");
        bus.push_event(0, "close", "");

        let cfg = TabConfig::parse("url=https://[fec0::2]:8443/v6 mode=interactive").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.final_url, "https://[fec0::2]:8443/v6/sub");
        assert!(bus.get_paths.iter().any(|p| p == "/v6"));
        assert!(bus.get_paths.iter().any(|p| p == "/v6/sub"));
    }
}
