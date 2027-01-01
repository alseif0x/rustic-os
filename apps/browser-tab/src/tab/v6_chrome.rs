// SPDX-License-Identifier: Apache-2.0
//! RusticBrowser Desktop v6 calm tonal chrome renderer (tab strip, SDF-vector navigation bar,
//! `TextFieldState`-backed omnibox & find bar, download/status toast strip, and `tools/v6-preview`
//! scene builder).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    FAMILY_SANS, RADIUS_MD, RADIUS_SM, SceneBuilder, ShellThemeSnapshot, TEXT_ALIGN_LEFT,
    TYPE_CAPTION, TYPE_SMALL, TextFieldState, ThemePalette, WEIGHT_MEDIUM, WEIGHT_REGULAR,
    center_text_y, char_index_at_x, icon, prefix_width, text_width,
};
use rustic_web::WebPage;

use super::scene::encode_browser_scene_v6;
use super::v6_actions::{BrowserToast, DEFAULT_ZOOM_PCT, ToastKind};
use super::{
    CHROME_HEIGHT, FIND_BAR_HEIGHT, NODE_BACK, NODE_BOOKMARK, NODE_CLOSE_TAB, NODE_DOWNLOAD,
    NODE_FIND_CLOSE, NODE_FIND_INPUT, NODE_FIND_NEXT, NODE_FIND_TOGGLE, NODE_FORWARD, NODE_GO,
    NODE_LIBRARY, NODE_NEW_TAB, NODE_OPEN_DOWNLOAD_DIR, NODE_OPEN_FIREFOX, NODE_RELOAD,
    NODE_TAB_BASE, NODE_TAB_CLOSE_BASE, NODE_TOAST_DISMISS, NODE_URL, TAB_BAR_HEIGHT,
    TOOLBAR_HEIGHT,
};

/// Height in logical `dp` of the optional bottom download/status toast strip.
pub const TOAST_BAR_HEIGHT: u32 = 30;
/// Left X coordinate where Omnibox text begins (after the security lock icon inside `NODE_URL`).
pub(super) const OMNIBOX_TEXT_X: u64 = 128;
/// Left X coordinate where Find Bar query text begins (after the search icon inside `NODE_FIND_INPUT`).
pub(super) const FIND_TEXT_X: u64 = 74;

/// Borrowed inputs describing the active browser chrome frame for Desktop v6 rendering.
pub(super) struct BrowserChromeView<'a> {
    pub(super) tab_titles: &'a [String],
    pub(super) active_tab: usize,
    pub(super) bookmark_count: usize,
    pub(super) is_bookmarked: bool,
    pub(super) can_go_back: bool,
    pub(super) can_go_forward: bool,
    pub(super) url_field: &'a TextFieldState,
    pub(super) find_open: bool,
    pub(super) find_field: &'a TextFieldState,
    pub(super) find_count_label: &'a str,
    pub(super) zoom_pct: u16,
    pub(super) downloads_count: usize,
    pub(super) is_library_page: bool,
    pub(super) toast: Option<&'a BrowserToast>,
    pub(super) client_w: u32,
    pub(super) client_h: u32,
    pub(super) has_page_focus: bool,
    pub(super) pal: &'a ThemePalette,
}

/// Precomputed horizontal geometry for tab strip & navigation toolbar semantic nodes and draw calls.
pub(super) struct ChromeLayout {
    pub(super) pill_w: u32,
    pub(super) inline_tab_close: bool,
    pub(super) new_tab_x: u64,
    pub(super) close_tab_x: u64,
    pub(super) bookmark_x: u64,
    pub(super) download_x: u64,
    pub(super) library_x: u64,
    pub(super) find_btn_x: u64,
    pub(super) firefox_x: u64,
    pub(super) firefox_w: u64,
    pub(super) firefox_show_label: bool,
    pub(super) url_w: u32,
    pub(super) go_x: u64,
    pub(super) nav_y: u64,
    pub(super) nav_h: u64,
}

impl ChromeLayout {
    pub(super) fn compute(client_w: u32, tab_count: usize) -> Self {
        let cw = u64::from(client_w);
        let firefox_show_label = client_w >= 420;
        let firefox_w: u64 = if firefox_show_label { 68 } else { 24 };
        let firefox_x = cw.saturating_sub(firefox_w + 6);
        let find_btn_x = firefox_x.saturating_sub(24 + 8);
        let library_x = find_btn_x.saturating_sub(24 + 4);
        let download_x = library_x.saturating_sub(24 + 4);
        let bookmark_x = download_x.saturating_sub(26 + 4);

        let right_edge = bookmark_x.saturating_sub(8);
        let new_tab_reserve = 10 + 22 + 4;
        let avail_for_tabs = right_edge.saturating_sub(6 + new_tab_reserve).max(24);
        let n = tab_count.max(1) as u64;
        let gaps = n.saturating_sub(1).saturating_mul(4);
        let pill_w = (avail_for_tabs.saturating_sub(gaps) / n).clamp(24, 184) as u32;
        let inline_tab_close = pill_w >= 48;

        let tabs_end = 6 + n.saturating_mul(u64::from(pill_w) + 4).saturating_sub(4);
        let (new_tab_x, close_tab_x) = if inline_tab_close {
            let max_new_x = right_edge.saturating_sub(24);
            let nx = tabs_end.saturating_add(10).min(max_new_x);
            (nx, nx)
        } else {
            let max_new_x = right_edge.saturating_sub(50);
            let nx = tabs_end.saturating_add(8).min(max_new_x);
            (nx, nx.saturating_add(28))
        };

        // Preserve exact M6 resize contract: url_w = client_w - 148, go_x = client_w - 44.
        let url_w = client_w.saturating_sub(148).max(60);
        let go_x = u64::from(client_w.saturating_sub(44));

        Self {
            pill_w,
            inline_tab_close,
            new_tab_x,
            close_tab_x,
            bookmark_x,
            download_x,
            library_x,
            find_btn_x,
            firefox_x,
            firefox_w,
            firefox_show_label,
            url_w,
            go_x,
            nav_y: u64::from(TAB_BAR_HEIGHT) + 5,
            nav_h: 26,
        }
    }
}

/// Appends semantic node IDs for browser chrome controls into `child_ids`.
pub(super) fn push_chrome_child_ids(
    view: &BrowserChromeView<'_>,
    layout: &ChromeLayout,
    child_ids: &mut Vec<Value>,
) {
    for idx in 0..view.tab_titles.len() {
        child_ids.push(Value::U64(NODE_TAB_BASE + idx as u64));
        if layout.inline_tab_close {
            child_ids.push(Value::U64(NODE_TAB_CLOSE_BASE + idx as u64));
        }
    }
    child_ids.push(Value::U64(NODE_NEW_TAB));
    if !layout.inline_tab_close {
        child_ids.push(Value::U64(NODE_CLOSE_TAB));
    }
    child_ids.push(Value::U64(NODE_BOOKMARK));
    child_ids.push(Value::U64(NODE_DOWNLOAD));
    child_ids.push(Value::U64(NODE_LIBRARY));
    child_ids.push(Value::U64(NODE_FIND_TOGGLE));
    child_ids.push(Value::U64(NODE_OPEN_FIREFOX));
    child_ids.push(Value::U64(NODE_BACK));
    child_ids.push(Value::U64(NODE_FORWARD));
    child_ids.push(Value::U64(NODE_RELOAD));
    child_ids.push(Value::U64(NODE_URL));
    child_ids.push(Value::U64(NODE_GO));
    if view.find_open {
        child_ids.push(Value::U64(NODE_FIND_INPUT));
        child_ids.push(Value::U64(NODE_FIND_NEXT));
        child_ids.push(Value::U64(NODE_FIND_CLOSE));
    }
    if let Some(toast) = view.toast {
        if toast.open_dir.is_some() {
            child_ids.push(Value::U64(NODE_OPEN_DOWNLOAD_DIR));
        }
        child_ids.push(Value::U64(NODE_TOAST_DISMISS));
    }
}

/// Appends all semantic accessibility nodes for tab strip, toolbar, find bar, and toast strip.
pub(super) fn push_chrome_nodes(
    view: &BrowserChromeView<'_>,
    layout: &ChromeLayout,
    nodes: &mut Vec<Value>,
) {
    let has_other_focus = view.url_field.focused || view.find_field.focused || view.has_page_focus;
    let mut tab_x = 6u64;
    for (idx, ttitle) in view.tab_titles.iter().enumerate() {
        let pw = u64::from(layout.pill_w);
        let close_reserve = if layout.inline_tab_close { 20u64 } else { 0 };
        let label_reserve = if layout.inline_tab_close {
            42u32
        } else {
            24u32
        };
        let label = sanitize_and_truncate(
            ttitle,
            ((layout.pill_w.saturating_sub(label_reserve)) / 7).max(3) as usize,
        );
        let name = format!("tab_{}", idx + 1);
        nodes.push(chrome_node(
            NODE_TAB_BASE + idx as u64,
            "button",
            &name,
            &label,
            "",
            idx == view.active_tab && !has_other_focus,
            (tab_x, 3, pw.saturating_sub(close_reserve), 22),
            &["focus", "click"],
        ));
        if layout.inline_tab_close {
            let close_name = format!("close_tab_{}", idx + 1);
            nodes.push(chrome_node(
                NODE_TAB_CLOSE_BASE + idx as u64,
                "button",
                &close_name,
                "x",
                "",
                false,
                (tab_x + pw.saturating_sub(19), 3, 18, 22),
                &["focus", "click"],
            ));
        }
        tab_x += pw + 4;
    }

    let bm_label = if view.bookmark_count > 0 {
        format!("*{}", view.bookmark_count)
    } else {
        String::from("*")
    };
    nodes.push(chrome_node(
        NODE_NEW_TAB,
        "button",
        "new_tab",
        "+",
        "",
        false,
        (layout.new_tab_x, 3, 22, 22),
        &["focus", "click"],
    ));
    if !layout.inline_tab_close {
        nodes.push(chrome_node(
            NODE_CLOSE_TAB,
            "button",
            "close_tab",
            "x",
            "",
            false,
            (layout.close_tab_x, 3, 22, 22),
            &["focus", "click"],
        ));
    }
    nodes.push(chrome_node(
        NODE_BOOKMARK,
        "button",
        "bookmark",
        &bm_label,
        "",
        false,
        (layout.bookmark_x, 3, 26, 22),
        &["focus", "click"],
    ));
    nodes.push(chrome_node(
        NODE_DOWNLOAD,
        "button",
        "download",
        "DL",
        "",
        false,
        (layout.download_x, 3, 24, 22),
        &["focus", "click"],
    ));
    nodes.push(chrome_node(
        NODE_LIBRARY,
        "button",
        "library",
        "Lib",
        "",
        false,
        (layout.library_x, 3, 24, 22),
        &["focus", "click"],
    ));
    nodes.push(chrome_node(
        NODE_FIND_TOGGLE,
        "button",
        "find",
        "F",
        "",
        false,
        (layout.find_btn_x, 3, 24, 22),
        &["focus", "click"],
    ));
    nodes.push(chrome_node(
        NODE_OPEN_FIREFOX,
        "button",
        "open_firefox",
        "Firefox",
        "",
        false,
        (layout.firefox_x, 3, layout.firefox_w, 22),
        &["focus", "click"],
    ));

    // Navigation toolbar semantic nodes (`y = TAB_BAR_HEIGHT + 5`, `h = 26`).
    nodes.push(chrome_node(
        NODE_BACK,
        "button",
        "back",
        "<",
        "",
        false,
        (4, layout.nav_y, 28, layout.nav_h),
        &["focus", "click"],
    ));
    nodes.push(chrome_node(
        NODE_FORWARD,
        "button",
        "forward",
        ">",
        "",
        false,
        (36, layout.nav_y, 28, layout.nav_h),
        &["focus", "click"],
    ));
    nodes.push(chrome_node(
        NODE_RELOAD,
        "button",
        "reload",
        "R",
        "",
        false,
        (68, layout.nav_y, 28, layout.nav_h),
        &["focus", "click"],
    ));
    nodes.push(chrome_node(
        NODE_URL,
        "text_input",
        "url",
        "",
        &view.url_field.text,
        view.url_field.focused,
        (100, layout.nav_y, u64::from(layout.url_w), layout.nav_h),
        &[
            "focus",
            "click",
            "drag",
            "double_click",
            "triple_click",
            "set_value",
            "submit",
            "text",
            "key",
            "paste",
            "copy",
            "clipboard_copy",
            "cut",
            "clipboard_cut",
            "select_all",
            "self_caret",
        ],
    ));
    nodes.push(chrome_node(
        NODE_GO,
        "button",
        "go",
        "Go",
        "",
        false,
        (layout.go_x, layout.nav_y, 40, layout.nav_h),
        &["focus", "click"],
    ));

    if view.find_open {
        let fb_y = u64::from(CHROME_HEIGHT);
        let find_w = view.client_w.saturating_sub(196).max(80);
        let next_x = 52u64 + u64::from(find_w) + 60;
        let close_x = next_x + 48;
        nodes.push(chrome_node(
            NODE_FIND_INPUT,
            "text_input",
            "find_query",
            view.find_count_label,
            &view.find_field.text,
            view.find_field.focused,
            (52, fb_y + 3, u64::from(find_w), 22),
            &[
                "focus",
                "click",
                "drag",
                "double_click",
                "triple_click",
                "set_value",
                "submit",
                "text",
                "key",
                "paste",
                "copy",
                "clipboard_copy",
                "cut",
                "clipboard_cut",
                "select_all",
                "self_caret",
            ],
        ));
        nodes.push(chrome_node(
            NODE_FIND_NEXT,
            "button",
            "find_next",
            "Next",
            "",
            false,
            (next_x, fb_y + 3, 44, 22),
            &["focus", "click"],
        ));
        nodes.push(chrome_node(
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

    if let Some(toast) = view.toast {
        let ty = u64::from(view.client_h.saturating_sub(TOAST_BAR_HEIGHT));
        let dismiss_x = u64::from(view.client_w).saturating_sub(28);
        if toast.open_dir.is_some() {
            let open_w = 104u64;
            let open_x = dismiss_x.saturating_sub(open_w + 6);
            nodes.push(chrome_node(
                NODE_OPEN_DOWNLOAD_DIR,
                "button",
                "open_downloads",
                "Open in Files",
                "",
                false,
                (open_x, ty + 4, open_w, 22),
                &["focus", "click"],
            ));
        }
        nodes.push(chrome_node(
            NODE_TOAST_DISMISS,
            "button",
            "dismiss_toast",
            "Close",
            "",
            false,
            (dismiss_x, ty + 4, 22, 22),
            &["focus", "click"],
        ));
    }
}

/// Renders the complete Desktop v6 browser chrome into `sb` (tab strip, navigation toolbar,
/// optional find bar, and optional bottom download/status toast strip).
pub(super) fn draw_chrome_v6(
    view: &BrowserChromeView<'_>,
    layout: &ChromeLayout,
    sb: &mut SceneBuilder,
) {
    render_tab_strip_v6(view, layout, sb);
    render_toolbar_v6(view, layout, sb);
    if view.find_open {
        render_find_bar_v6(view, sb);
    }
    if let Some(toast) = view.toast {
        render_toast_bar_v6(view, toast, sb);
    }
}

fn render_tab_strip_v6(view: &BrowserChromeView<'_>, layout: &ChromeLayout, sb: &mut SceneBuilder) {
    let pal = view.pal;
    let cw = u64::from(view.client_w);
    let tb_y = u64::from(TAB_BAR_HEIGHT);

    // Calm tonal tab strip background + hairline separator.
    sb.fill_rect(0, 0, cw, tb_y, pal.bg_sidebar);
    sb.fill_rect(0, tb_y.saturating_sub(1), cw, 1, pal.border_subtle);

    let mut draw_tx = 6u64;
    let pw = u64::from(layout.pill_w);
    for (idx, ttitle) in view.tab_titles.iter().enumerate() {
        let is_active = idx == view.active_tab;
        if is_active {
            sb.rounded_rect(draw_tx, 3, pw, 22, RADIUS_MD, pal.bg_surface);
            sb.rounded_border(draw_tx, 3, pw, 22, RADIUS_MD, 1, pal.border_subtle);
            // Subtle bottom accent indicator bar on the active tab pill (zero neon glow).
            if pw >= 28 {
                sb.rounded_rect(draw_tx + 10, 23, pw.saturating_sub(20), 2, 1, pal.accent);
            }
        } else {
            sb.rounded_rect(draw_tx, 3, pw, 22, RADIUS_MD, pal.bg_row_alt);
        }
        let icon_color = if is_active {
            pal.accent
        } else {
            pal.text_muted
        };
        let text_x = if pw >= 84 {
            sb.icon(draw_tx + 7, 8, 12, icon::BROWSER, icon_color);
            draw_tx + 23
        } else {
            draw_tx + 7
        };
        let right_reserve = if layout.inline_tab_close { 21u64 } else { 6u64 };
        let text_max_w = draw_tx
            .saturating_add(pw)
            .saturating_sub(text_x + right_reserve)
            .min(u64::from(u16::MAX)) as u16;
        let clean = sanitize_control_chars(ttitle);
        if !clean.is_empty() && text_max_w >= 14 {
            sb.text_v6(
                text_x,
                center_text_y(3, 22, TYPE_SMALL),
                text_max_w,
                TYPE_SMALL,
                if is_active {
                    WEIGHT_MEDIUM
                } else {
                    WEIGHT_REGULAR
                },
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                if is_active {
                    pal.text_primary
                } else {
                    pal.text_secondary
                },
                &clean,
            );
        }
        if layout.inline_tab_close {
            let close_fg = if view.tab_titles.len() > 1 {
                if is_active {
                    pal.text_secondary
                } else {
                    pal.text_muted
                }
            } else {
                pal.border_subtle
            };
            sb.icon(draw_tx + pw - 16, 8, 12, icon::CLOSE, close_fg);
        }
        draw_tx += pw + 4;
    }

    // New tab [+] pill cleanly separated from tab close buttons to avoid misclicks.
    draw_pill_icon_btn(sb, layout.new_tab_x, 3, 22, 22, icon::PLUS, true, pal);
    if !layout.inline_tab_close {
        draw_ghost_icon_btn(
            sb,
            layout.close_tab_x,
            3,
            22,
            22,
            icon::CLOSE,
            false,
            view.tab_titles.len() > 1,
            pal,
        );
    }

    // Right-aligned SDF utility buttons: Bookmark star, Download, Library, Find.
    let bm_icon = if view.is_bookmarked {
        icon::STAR_FILLED
    } else {
        icon::STAR
    };
    let bm_color = if view.is_bookmarked || view.bookmark_count > 0 {
        pal.warning
    } else {
        pal.text_secondary
    };
    draw_tinted_icon_btn(
        sb,
        layout.bookmark_x,
        3,
        26,
        22,
        bm_icon,
        view.is_bookmarked,
        bm_color,
        pal,
    );
    draw_tinted_icon_btn(
        sb,
        layout.download_x,
        3,
        24,
        22,
        icon::DOWNLOAD,
        false,
        if view.downloads_count > 0 {
            pal.accent
        } else {
            pal.text_secondary
        },
        pal,
    );
    draw_ghost_icon_btn(
        sb,
        layout.library_x,
        3,
        24,
        22,
        icon::OVERVIEW,
        view.is_library_page,
        true,
        pal,
    );
    draw_ghost_icon_btn(
        sb,
        layout.find_btn_x,
        3,
        24,
        22,
        icon::SEARCH,
        view.find_open,
        true,
        pal,
    );

    // Subtle 1px vertical hairline before the Firefox external handoff pill.
    if layout.firefox_x > 4 {
        sb.fill_rect(layout.firefox_x - 4, 6, 1, 16, pal.border_subtle);
    }
    sb.rounded_rect(
        layout.firefox_x,
        3,
        layout.firefox_w,
        22,
        11,
        pal.bg_elevated,
    );
    sb.rounded_border(
        layout.firefox_x,
        3,
        layout.firefox_w,
        22,
        11,
        1,
        pal.border_subtle,
    );
    if layout.firefox_show_label {
        sb.icon(layout.firefox_x + 7, 8, 12, icon::BROWSER, pal.accent);
        sb.text_px(
            layout.firefox_x + 22,
            center_text_y(3, 22, TYPE_CAPTION),
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            "Firefox",
        );
    } else {
        sb.icon(layout.firefox_x + 6, 8, 12, icon::BROWSER, pal.accent);
    }
}

fn render_toolbar_v6(view: &BrowserChromeView<'_>, layout: &ChromeLayout, sb: &mut SceneBuilder) {
    let pal = view.pal;
    let cw = u64::from(view.client_w);
    let tb_y = u64::from(TAB_BAR_HEIGHT);

    // Navigation toolbar surface + crisp bottom hairline divider.
    sb.fill_rect(0, tb_y, cw, u64::from(TOOLBAR_HEIGHT), pal.bg_surface);
    sb.fill_rect(
        0,
        u64::from(CHROME_HEIGHT.saturating_sub(1)),
        cw,
        1,
        pal.border_subtle,
    );

    // Vector navigation controls: Back, Forward, Reload (hoverable tonal pill targets).
    draw_pill_icon_btn(
        sb,
        4,
        layout.nav_y,
        28,
        layout.nav_h,
        icon::BACK,
        view.can_go_back,
        pal,
    );
    draw_pill_icon_btn(
        sb,
        36,
        layout.nav_y,
        28,
        layout.nav_h,
        icon::FORWARD,
        view.can_go_forward,
        pal,
    );
    draw_pill_icon_btn(
        sb,
        68,
        layout.nav_y,
        28,
        layout.nav_h,
        icon::REFRESH,
        true,
        pal,
    );

    // Calm rounded pill Omnibox (`NODE_URL`) backed by `TextFieldState`.
    let url_w = u64::from(layout.url_w);
    let pill_r = (layout.nav_h / 2).min(13) as u16;
    sb.rounded_rect(100, layout.nav_y, url_w, layout.nav_h, pill_r, pal.bg_input);
    sb.rounded_border(
        100,
        layout.nav_y,
        url_w,
        layout.nav_h,
        pill_r,
        if view.url_field.focused { 2 } else { 1 },
        if view.url_field.focused {
            pal.accent
        } else {
            pal.border_subtle
        },
    );

    // Leading TLS / scheme security vector icon.
    let trimmed_url = view.url_field.text.trim();
    let (sec_icon, sec_color) = if trimmed_url.starts_with("https://") {
        (icon::LOCK, pal.success)
    } else if trimmed_url.starts_with("about:") || trimmed_url.starts_with("file://") {
        (icon::SHIELD, pal.text_muted)
    } else {
        (icon::LOCK_OPEN, pal.warning)
    };
    sb.icon(109, layout.nav_y + 6, 14, sec_icon, sec_color);

    // Optional compact zoom pill inside the right edge of the Omnibox when zoom != 100%.
    let show_zoom_pill = view.zoom_pct != DEFAULT_ZOOM_PCT && url_w >= 148;
    let right_pad: u64 = if show_zoom_pill { 48 } else { 10 };
    if show_zoom_pill {
        let z_lbl = format!("{}%", view.zoom_pct);
        let zw = 40u64;
        let zx = 100 + url_w.saturating_sub(zw + 4);
        sb.rounded_rect(
            zx,
            layout.nav_y + 4,
            zw,
            layout.nav_h - 8,
            9,
            pal.bg_elevated,
        );
        let tw = text_width(&z_lbl, TYPE_CAPTION, WEIGHT_MEDIUM);
        let tx = zx + zw.saturating_sub(tw) / 2;
        sb.text_px(
            tx.max(zx + 3),
            center_text_y(layout.nav_y + 4, layout.nav_h - 8, TYPE_CAPTION),
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.accent,
            &z_lbl,
        );
    }

    let inner_w = (100 + url_w).saturating_sub(OMNIBOX_TEXT_X + right_pad);
    draw_text_field_viewport(
        sb,
        view.url_field,
        OMNIBOX_TEXT_X,
        layout.nav_y,
        inner_w,
        layout.nav_h,
        TYPE_SMALL,
        pal,
    );

    // Accent primary [Go] pill button (`NODE_GO`).
    sb.rounded_rect(
        layout.go_x,
        layout.nav_y,
        40,
        layout.nav_h,
        pill_r,
        pal.accent,
    );
    let go_tw = text_width("Go", TYPE_SMALL, WEIGHT_MEDIUM);
    let go_tx = layout.go_x + 40u64.saturating_sub(go_tw) / 2;
    sb.text_px(
        go_tx.max(layout.go_x + 6),
        center_text_y(layout.nav_y, layout.nav_h, TYPE_SMALL),
        TYPE_SMALL,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_on_accent,
        "Go",
    );
}

fn render_find_bar_v6(view: &BrowserChromeView<'_>, sb: &mut SceneBuilder) {
    let pal = view.pal;
    let cw = u64::from(view.client_w);
    let fb_y = u64::from(CHROME_HEIGHT);
    let find_w = u64::from(view.client_w.saturating_sub(196).max(80));
    let count_x = 52 + find_w + 8;
    let next_x = 52 + find_w + 60;
    let close_x = next_x + 48;

    sb.fill_rect(0, fb_y, cw, u64::from(FIND_BAR_HEIGHT), pal.bg_elevated);
    sb.fill_rect(
        0,
        fb_y + u64::from(FIND_BAR_HEIGHT.saturating_sub(1)),
        cw,
        1,
        pal.border_subtle,
    );
    sb.text_px(
        10,
        center_text_y(fb_y, u64::from(FIND_BAR_HEIGHT), TYPE_SMALL),
        TYPE_SMALL,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_secondary,
        "Find",
    );

    sb.rounded_rect(52, fb_y + 3, find_w, 22, RADIUS_SM, pal.bg_input);
    sb.rounded_border(
        52,
        fb_y + 3,
        find_w,
        22,
        RADIUS_SM,
        if view.find_field.focused { 2 } else { 1 },
        if view.find_field.focused {
            pal.accent
        } else {
            pal.border_subtle
        },
    );
    sb.icon(58, fb_y + 8, 12, icon::SEARCH, pal.text_muted);

    let inner_w = (52 + find_w).saturating_sub(FIND_TEXT_X + 6);
    draw_text_field_viewport(
        sb,
        view.find_field,
        FIND_TEXT_X,
        fb_y + 3,
        inner_w,
        22,
        TYPE_SMALL,
        pal,
    );

    // Emit match counter using legacy `kind: "text"` to preserve M39 test contract (`"2/2"`).
    sb.cmds.push(Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(count_x)),
        (String::from("y"), Value::U64(fb_y + 6)),
        (
            String::from("color"),
            Value::U64(u64::from(pal.text_secondary)),
        ),
        (
            String::from("text"),
            Value::Str(String::from(view.find_count_label)),
        ),
    ]));

    // Next match pill button (`NODE_FIND_NEXT`).
    sb.rounded_rect(next_x, fb_y + 3, 44, 22, RADIUS_SM, pal.bg_surface);
    sb.rounded_border(next_x, fb_y + 3, 44, 22, RADIUS_SM, 1, pal.border_subtle);
    let next_tw = text_width("Next", TYPE_CAPTION, WEIGHT_MEDIUM);
    sb.text_px(
        next_x + 44u64.saturating_sub(next_tw) / 2,
        center_text_y(fb_y + 3, 22, TYPE_CAPTION),
        TYPE_CAPTION,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_primary,
        "Next",
    );

    // Close find bar icon button (`NODE_FIND_CLOSE`).
    draw_ghost_icon_btn(sb, close_x, fb_y + 3, 24, 22, icon::CLOSE, false, true, pal);
}

fn render_toast_bar_v6(view: &BrowserChromeView<'_>, toast: &BrowserToast, sb: &mut SceneBuilder) {
    let pal = view.pal;
    let cw = u64::from(view.client_w);
    let ty = u64::from(view.client_h.saturating_sub(TOAST_BAR_HEIGHT));
    let th = u64::from(TOAST_BAR_HEIGHT);

    sb.fill_rect(0, ty, cw, th, pal.bg_elevated);
    sb.fill_rect(0, ty, cw, 1, pal.border_subtle);

    let (lead_icon, lead_color) = match toast.kind {
        ToastKind::Success => (icon::CHECK_CIRCLE, pal.success),
        ToastKind::Warning => (icon::WARNING, pal.warning),
        ToastKind::Info => (icon::INFO, pal.info),
    };
    sb.icon(
        10,
        ty + th.saturating_sub(14) / 2,
        14,
        lead_icon,
        lead_color,
    );

    let dismiss_x = cw.saturating_sub(28);
    let msg_right = if toast.open_dir.is_some() {
        let open_w = 104u64;
        let open_x = dismiss_x.saturating_sub(open_w + 6);
        sb.rounded_rect(open_x, ty + 4, open_w, 22, RADIUS_SM, pal.bg_surface);
        sb.rounded_border(open_x, ty + 4, open_w, 22, RADIUS_SM, 1, pal.border_subtle);
        sb.icon(open_x + 8, ty + 9, 12, icon::FOLDER, pal.accent);
        sb.text_px(
            open_x + 24,
            center_text_y(ty + 4, 22, TYPE_CAPTION),
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            "Open in Files",
        );
        open_x.saturating_sub(8)
    } else {
        dismiss_x.saturating_sub(8)
    };

    let msg_max_w = msg_right.saturating_sub(30).min(u64::from(u16::MAX)) as u16;
    if msg_max_w >= 24 && !toast.message.is_empty() {
        sb.text_v6(
            30,
            center_text_y(ty, th, TYPE_SMALL),
            msg_max_w,
            TYPE_SMALL,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            &toast.message,
        );
    }

    draw_ghost_icon_btn(sb, dismiss_x, ty + 4, 22, 22, icon::CLOSE, false, true, pal);
}

/// Renders a clipped, horizontally scrollable `TextFieldState` viewport (selection highlight pill,
/// crisp Inter text/placeholder, and 2dp vertical accent caret bar when focused).
#[allow(clippy::too_many_arguments)]
fn draw_text_field_viewport(
    sb: &mut SceneBuilder,
    field: &TextFieldState,
    text_x: u64,
    box_y: u64,
    inner_w: u64,
    box_h: u64,
    px: u16,
    pal: &ThemePalette,
) {
    if inner_w < 8 || box_h < 4 {
        return;
    }
    let visual = field.display_text();
    let visual_chars = visual.chars().count();
    let caret = field.caret.min(visual_chars);
    let caret_px = prefix_width(&visual, caret, px, WEIGHT_REGULAR, FAMILY_SANS);
    let total_w = text_width(&visual, px, WEIGHT_REGULAR);

    let mut scroll_x = field.scroll_x;
    if total_w <= inner_w {
        scroll_x = 0;
    } else {
        if caret_px < scroll_x {
            scroll_x = caret_px;
        } else if inner_w > 4 && caret_px > scroll_x.saturating_add(inner_w - 4) {
            scroll_x = caret_px.saturating_sub(inner_w - 4);
        }
        let max_scroll = total_w.saturating_sub(inner_w.saturating_sub(4));
        scroll_x = scroll_x.min(max_scroll);
    }

    sb.push_clip(text_x, box_y + 1, inner_w, box_h.saturating_sub(2), 0);

    // Active selection highlight pill behind text.
    if field.focused
        && let Some((lo, hi)) = field.selection_range()
    {
        let sel_x0 = prefix_width(&visual, lo, px, WEIGHT_REGULAR, FAMILY_SANS);
        let sel_x1 = prefix_width(&visual, hi, px, WEIGHT_REGULAR, FAMILY_SANS);
        if sel_x1 > scroll_x {
            let vis_l = sel_x0.saturating_sub(scroll_x).min(inner_w);
            let vis_r = sel_x1.saturating_sub(scroll_x).min(inner_w);
            if vis_r > vis_l {
                let sel_h = (u64::from(px) + 4).min(box_h.saturating_sub(4));
                let sel_y = box_y + box_h.saturating_sub(sel_h) / 2;
                sb.rounded_rect(
                    text_x.saturating_add(vis_l),
                    sel_y,
                    vis_r - vis_l,
                    sel_h,
                    3,
                    pal.accent_soft,
                );
            }
        }
    }

    let ty = center_text_y(box_y, box_h, px);
    if visual.is_empty() {
        if !field.placeholder.is_empty() {
            sb.text_px(
                text_x,
                ty,
                px,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &field.placeholder,
            );
        }
    } else {
        let mut start_char = char_index_at_x(&visual, scroll_x, px, WEIGHT_REGULAR);
        let mut start_px = prefix_width(&visual, start_char, px, WEIGHT_REGULAR, FAMILY_SANS);
        while start_char > 0 && start_px > scroll_x {
            start_char -= 1;
            start_px = prefix_width(&visual, start_char, px, WEIGHT_REGULAR, FAMILY_SANS);
        }
        let mut rem = scroll_x.saturating_sub(start_px);
        while rem > text_x && start_char < visual_chars {
            start_char += 1;
            start_px = prefix_width(&visual, start_char, px, WEIGHT_REGULAR, FAMILY_SANS);
            rem = scroll_x.saturating_sub(start_px);
        }
        let byte_off = char_index_to_byte(&visual, start_char);
        let draw_x = text_x.saturating_sub(rem);
        if byte_off < visual.len() {
            sb.text_px(
                draw_x,
                ty,
                px,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_primary,
                &visual[byte_off..],
            );
        }
    }

    // Crisp 2dp vertical accent caret bar (never fake '|').
    if field.focused {
        let caret_rel = caret_px
            .saturating_sub(scroll_x)
            .min(inner_w.saturating_sub(2));
        let caret_draw_x = text_x.saturating_add(caret_rel);
        let caret_h = (u64::from(px) + 4).min(box_h.saturating_sub(6));
        let caret_y = box_y + box_h.saturating_sub(caret_h) / 2;
        sb.fill_rect(caret_draw_x, caret_y, 2, caret_h, pal.accent);
    }

    sb.pop_clip();
}

#[allow(clippy::too_many_arguments)]
fn draw_pill_icon_btn(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
    icon_id: u16,
    enabled: bool,
    pal: &ThemePalette,
) {
    let fill = if enabled {
        pal.bg_elevated
    } else {
        pal.bg_row_alt
    };
    let fg = if enabled {
        pal.text_primary
    } else {
        pal.text_muted
    };
    sb.rounded_rect(x, y, w, h, RADIUS_MD, fill);
    let sz = (h.min(w).saturating_sub(8)).clamp(12, 16) as u16;
    let ix = x + w.saturating_sub(u64::from(sz)) / 2;
    let iy = y + h.saturating_sub(u64::from(sz)) / 2;
    sb.icon(ix, iy, sz, icon_id, fg);
}

#[allow(clippy::too_many_arguments)]
fn draw_ghost_icon_btn(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
    icon_id: u16,
    active: bool,
    enabled: bool,
    pal: &ThemePalette,
) {
    let fg = if active {
        pal.accent
    } else if enabled {
        pal.text_primary
    } else {
        pal.text_muted
    };
    if active {
        sb.rounded_rect(x, y, w, h, RADIUS_SM, pal.accent_soft);
    }
    let sz = (h.min(w).saturating_sub(8)).clamp(12, 16) as u16;
    let ix = x + w.saturating_sub(u64::from(sz)) / 2;
    let iy = y + h.saturating_sub(u64::from(sz)) / 2;
    sb.icon(ix, iy, sz, icon_id, fg);
}

#[allow(clippy::too_many_arguments)]
fn draw_tinted_icon_btn(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
    icon_id: u16,
    active: bool,
    icon_color: u32,
    pal: &ThemePalette,
) {
    if active {
        sb.rounded_rect(x, y, w, h, RADIUS_SM, pal.bg_elevated);
    }
    let sz = (h.min(w).saturating_sub(8)).clamp(12, 15) as u16;
    let ix = x + w.saturating_sub(u64::from(sz)) / 2;
    let iy = y + h.saturating_sub(u64::from(sz)) / 2;
    sb.icon(ix, iy, sz, icon_id, icon_color);
}

#[allow(clippy::too_many_arguments)]
fn chrome_node(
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

fn char_index_to_byte(s: &str, char_idx: usize) -> usize {
    if char_idx == 0 {
        return 0;
    }
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_i, _)| byte_i)
}

fn sanitize_control_chars(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

pub(super) fn sanitize_and_truncate(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Formats an ARGB8888 palette color as a CSS `#RRGGBB` hex string.
pub(super) fn css_hex(argb: u32) -> String {
    format!("#{:06x}", argb & 0x00FF_FFFF)
}

/// Builds a realistic, theme-synced RusticBrowser Desktop v6 `(nodes, cmds)` preview scene
/// suitable for host `2560x1600` rendering in `tools/v6-preview`.
pub fn build_preview_scene(snap: ShellThemeSnapshot, w: u32, h: u32) -> (Vec<Value>, Vec<Value>) {
    let pal = snap.palette();
    let client_w = w.max(320);
    let client_h = h.max(240);
    let page_h = client_h.saturating_sub(CHROME_HEIGHT).max(64);
    let bg = css_hex(pal.bg_window);
    let surface = css_hex(pal.bg_surface);
    let text = css_hex(pal.text_primary);
    let muted = css_hex(pal.text_secondary);
    let accent = css_hex(pal.accent);
    let border = css_hex(pal.border_subtle);
    let pre_bg = if pal.dark {
        css_hex(pal.bg_elevated)
    } else {
        String::from("#eceff4")
    };

    let sample_html = format!(
        "<!DOCTYPE html><html><head><title>RusticOS Docs</title><style>\
         html, body {{ background-color: {bg}; color: {text}; margin: 0; padding: 12px 16px; }}\
         h1 {{ color: {text}; margin: 0 0 4px 0; }}\
         h2 {{ color: {accent}; margin: 0 0 4px 0; }}\
         p {{ color: {muted}; margin: 3px 0; }}\
         .card {{ background-color: {surface}; border: 1px solid {border}; padding: 8px 12px; margin: 6px 0; }}\
         pre {{ background-color: {pre_bg}; color: {text}; border: 1px solid {border}; padding: 6px 10px; margin: 4px 0; }}\
         a {{ color: {accent}; }}\
         </style></head><body>\
         <h1>RusticOS Desktop v6</h1>\
         <p>Isolated Ring-3 process-per-tab web engine with live ThemePack sync, TLS 1.3, HTTP/2, QuickJS, and Linux Firefox handoff.</p>\
         <div class=\"card\">\
           <h2>Calm Craft Architecture</h2>\
           <p>Every browser tab runs inside strict ADR-0002 RBus capability grants with zero direct filesystem or kernel socket authority.</p>\
           <p><a href=\"https://rusticos.dev/docs/security\">Read Security Model</a> | <a href=\"https://rusticos.dev/releases/v6\">Release Notes</a></p>\
         </div>\
         <div class=\"card\">\
           <h2>Keyboard Shortcuts</h2>\
           <p>Ctrl+T New Tab · Ctrl+W Close · Ctrl+L Omnibox · Ctrl+F Find · Ctrl+D Bookmark · Alt+Left/Right History · Ctrl+Plus/Minus Zoom</p>\
           <pre>rustic-browser --url https://rusticos.dev/docs/v6</pre>\
         </div>\
         <div class=\"card\">\
           <h2>Linux App-Domain Handoff</h2>\
           <p>Click Firefox in the top strip to hand off heavy web applications directly to the isolated Wayland App-Domain VM.</p>\
         </div>\
         <div class=\"card\">\
           <h2>Downloads &amp; Profile Library</h2>\
           <p>Saved files land in /home/joe/Downloads with 1-click Open in Files integration and persistent bookmarks/history.</p>\
         </div>\
         </body></html>"
    );

    let url = "https://rusticos.dev/docs/v6";
    let page = WebPage::load(url, &sample_html, client_w, page_h);
    let tabs = vec![
        String::from("RusticOS Docs"),
        String::from("Release Notes"),
        String::from("Library"),
    ];
    let url_field = TextFieldState::with_text(url, "Search or enter HTTPS address...");
    let find_field = TextFieldState::new("Find in page...");
    encode_browser_scene_v6(
        &page,
        &tabs,
        0,
        3,
        true,
        true,
        false,
        &url_field,
        false,
        &find_field,
        0,
        DEFAULT_ZOOM_PCT,
        1,
        None,
        client_w,
        client_h,
        0,
        &pal,
    )
}
