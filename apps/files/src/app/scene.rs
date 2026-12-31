// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 semantic scene builder and 2D draw-command encoder for RusticOS Files.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{RBusError, Value};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SHADOW_FLOATING, SceneBuilder, ThemePalette,
    WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
};

use super::paths::{
    compat_file_badge, compat_launch_hint, file_badge_color, file_icon_id, is_macos_app_bundle,
    is_tar_gz_path, truncate_chars,
};
use super::*;

const NODE_COMPAT_BADGE: u64 = 250;
const NODE_COMPAT_HINT: u64 = 251;

pub(super) fn compat_badge_tone(badge: &str) -> BadgeTone {
    match badge {
        "[Win]" | "[DMG]" | "[XAPK]" => BadgeTone::Info,
        "[MSI]" | "[PKG]" | "[AAB]" => BadgeTone::Warning,
        "[Linux]" | "[APK]" => BadgeTone::Success,
        "[macOS]" | "[IPA]" => BadgeTone::Accent,
        _ => BadgeTone::Neutral,
    }
}

pub(super) fn compat_badge_width(badge: &str) -> u64 {
    match badge {
        "[macOS]" => 54,
        "[Linux]" => 52,
        "[XAPK]" => 48,
        _ => 44,
    }
}

impl FilesState {
    /// Encodes the Aurora Forge v5 file manager semantic tree and draw commands for `ui.set_scene`.
    pub fn encode_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let pal = self.theme.palette();
        let cw = u64::from(self.client_w);
        let ch = u64::from(self.client_h);
        let sidebar_w = u64::from(self.sidebar_width());
        let (split_y, left_w, right_x, right_w) = self.split_metrics();

        let main_x = sidebar_w + 10;
        let main_w = cw.saturating_sub(sidebar_w + 20).max(120);
        let tb_h = u64::from(TOOLBAR_HEIGHT);
        let pane_y = tb_h + 10;
        let pane_h = u64::from(split_y).saturating_sub(pane_y).max(48);
        let bottom_y = u64::from(split_y) + 10;
        let bottom_h = ch.saturating_sub(bottom_y + 10).max(52);

        let max_vis = self.max_visible_entries();
        let dir_scroll = self
            .dir_scroll
            .min(self.entries.len().saturating_sub(max_vis));
        let visible_entries = self.entries.len().saturating_sub(dir_scroll).min(max_vis);
        let visible_preview = self.preview_lines.len().min(MAX_PREVIEW_LINES);
        let snaps = self.visible_snapshots();

        let mut sb = SceneBuilder::new();
        sb.window_bg(&pal, cw, ch);

        // Translucent-feel Places sidebar (164px wide on desktop/split panes).
        self.render_sidebar(&mut sb, &pal, sidebar_w, ch, snaps.len());

        // Top rounded toolbar with Up, Refresh, + Snap copper pill, and breadcrumb path bar.
        self.render_toolbar(&mut sb, &pal, sidebar_w, cw, tb_h);

        // Center-left rounded file list card with vector file icons and subtle alternating rows.
        let show_inline_open = right_w == 0 && self.preview_path.is_some();
        self.render_file_list(
            &mut sb,
            &pal,
            main_x,
            pane_y,
            u64::from(left_w),
            pane_h,
            dir_scroll,
            visible_entries,
            max_vis,
            show_inline_open,
        );

        // Right elevated preview card (collapsed below `PREVIEW_MIN_CLIENT_W` so compact windows
        // give 100% width to the File List with zero clipped preview text).
        if right_w > 0 {
            self.render_preview_pane(
                &mut sb,
                &pal,
                u64::from(right_x),
                pane_y,
                u64::from(right_w),
                pane_h,
                visible_preview,
            );
        } else {
            self.emit_collapsed_preview_nodes(&mut sb, visible_preview);
        }

        // Bottom RusticFS CoW snapshot status strip.
        self.render_cow_strip(&mut sb, &pal, main_x, bottom_y, main_w, bottom_h, snaps);

        // Optional floating right-click context menu.
        if let Some(menu) = self.context_menu {
            self.render_context_menu(&mut sb, &pal, menu);
        }

        sb.finish(&self.title, cw, ch)
    }

    fn render_sidebar(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        sidebar_w: u64,
        ch: u64,
        snap_count: usize,
    ) {
        if sidebar_w == 0 {
            // Preserve Places semantic buttons in ultra-narrow windows.
            sb.push_node(
                NODE_HOME,
                "button",
                "home",
                "Home",
                "",
                false,
                (0, 0, 1, 1),
                &["focus", "click"],
            );
            sb.push_node(
                NODE_USB,
                "button",
                "usb",
                "USB",
                "",
                false,
                (0, 0, 1, 1),
                &["focus", "click"],
            );
            return;
        }
        sb.sidebar(pal, sidebar_w, ch);
        let item_w = sidebar_w.saturating_sub(20);
        sb.text_px(
            14,
            15,
            11,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_muted,
            "PLACES",
        );

        let home_active = self.cwd == "/" || self.cwd.starts_with("/home");
        let work_active = self.cwd == "/work" || self.cwd.starts_with("/work/");
        let usb_active = self.cwd.starts_with("/mnt/usb");

        sb.sidebar_item(
            NODE_HOME,
            "home",
            icon::FOLDER,
            "Home",
            home_active,
            10,
            38,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_PLACE_WORK,
            "place_work",
            icon::FOLDER,
            "/work",
            work_active,
            10,
            76,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_USB,
            "usb",
            icon::USB,
            "USB",
            usb_active,
            10,
            114,
            item_w,
            32,
            pal,
        );

        sb.divider(pal, 14, 158, sidebar_w.saturating_sub(28));
        sb.text_px(
            14,
            170,
            11,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_muted,
            "RUSTICFS",
        );
        let snap_label = if sidebar_w >= 150 {
            "CoW Snapshots"
        } else {
            "Snapshots"
        };
        sb.sidebar_item(
            NODE_PLACE_SNAPS,
            "place_snapshots",
            icon::SNAPSHOT,
            snap_label,
            false,
            10,
            192,
            item_w,
            32,
            pal,
        );
        if ch >= 264 {
            let count_lbl = format!("{snap_count} snaps");
            sb.badge(
                &count_lbl,
                if snap_count > 0 {
                    BadgeTone::Success
                } else {
                    BadgeTone::Neutral
                },
                14,
                232,
                74,
                20,
                pal,
            );
        }
    }

    fn render_toolbar(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        sidebar_w: u64,
        cw: u64,
        tb_h: u64,
    ) {
        let area_w = cw.saturating_sub(sidebar_w);
        sb.fill_rect(sidebar_w, 0, area_w, tb_h, pal.bg_surface);
        sb.divider(pal, sidebar_w, tb_h.saturating_sub(1), area_w);

        let mut cx = sidebar_w + 10;
        let btn_y = 8u64;
        let btn_h = 28u64;

        sb.button(
            NODE_UP,
            "up",
            "Up",
            ButtonStyle::Secondary,
            cx,
            btn_y,
            46,
            btn_h,
            pal,
        );
        cx += 52;
        sb.button(
            NODE_REFRESH,
            "refresh",
            "Refresh",
            ButtonStyle::Secondary,
            cx,
            btn_y,
            66,
            btn_h,
            pal,
        );
        cx += 72;
        sb.button(
            NODE_SNAP_CREATE,
            "snap_create",
            "+ Snap",
            ButtonStyle::Primary,
            cx,
            btn_y,
            72,
            btn_h,
            pal,
        );
        cx += 80;

        let path_w = cw.saturating_sub(cx + 10).max(48);
        let path_text = format!("Path: {}", self.cwd);
        sb.rounded_rect(cx, btn_y, path_w, btn_h, 8, pal.bg_input);
        sb.rounded_border(cx, btn_y, path_w, btn_h, 8, 1, pal.border_subtle);
        sb.icon(cx + 8, btn_y + 7, 14, icon::FOLDER, pal.accent);
        let crumb_chars = (path_w.saturating_sub(32) / u64::from(CHAR_WIDTH)).max(4) as usize;
        let crumb_draw = truncate_chars(&self.cwd, crumb_chars);
        sb.text_px(
            cx + 26,
            center_text_y(btn_y, btn_h, 12),
            12,
            WEIGHT_MEDIUM,
            FAMILY_MONO,
            pal.text_primary,
            &crumb_draw,
        );
        sb.push_node(
            NODE_PATH,
            "heading",
            "path",
            &path_text,
            "",
            false,
            (cx, btn_y, path_w, btn_h),
            &[],
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn render_file_list(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        dir_scroll: usize,
        visible_entries: usize,
        max_vis: usize,
        show_inline_open: bool,
    ) {
        sb.card(pal, x, y, w, h, 10);
        let hdr_reserve = if show_inline_open { 114u64 } else { 72u64 };
        let hdr_text = truncate_chars(
            "Contents",
            (w.saturating_sub(hdr_reserve) / u64::from(CHAR_WIDTH)).max(6) as usize,
        );
        sb.text_px(
            x + 12,
            y + 9,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &hdr_text,
        );
        if show_inline_open {
            if w >= 240 {
                let count_lbl = format!("{}", self.entries.len());
                sb.badge(
                    &count_lbl,
                    BadgeTone::Neutral,
                    x + w.saturating_sub(102),
                    y + 6,
                    32,
                    18,
                    pal,
                );
            }
            sb.button(
                NODE_OPEN_FILE,
                "open_file",
                "Open",
                ButtonStyle::Primary,
                x + w.saturating_sub(62),
                y + 5,
                54,
                20,
                pal,
            );
        } else if w >= 180 {
            let count_lbl = format!("{}", self.entries.len());
            sb.badge(
                &count_lbl,
                BadgeTone::Neutral,
                x + w.saturating_sub(42),
                y + 6,
                32,
                18,
                pal,
            );
        }
        sb.divider(pal, x + 1, y + 30, w.saturating_sub(2));

        let has_scrollbar = self.entries.len() > max_vis;
        let row_w = if has_scrollbar {
            w.saturating_sub(24).max(40)
        } else {
            w.saturating_sub(14).max(40)
        };
        let row_x = x + 7;
        let row_max_chars = (row_w.saturating_sub(34) / u64::from(CHAR_WIDTH)).max(6) as usize;

        if self.entries.is_empty() {
            let empty_dir = truncate_chars("(empty directory)", row_max_chars);
            sb.text_px(
                x + 14,
                y + 42,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &empty_dir,
            );
        } else {
            for (slot, entry) in self
                .entries
                .iter()
                .skip(dir_scroll)
                .take(visible_entries)
                .enumerate()
            {
                let idx = dir_scroll + slot;
                let row_y = y + 35 + (slot as u64) * u64::from(ROW_STRIDE);
                let row_h = u64::from(ROW_HEIGHT);
                if row_y + row_h > y + h.saturating_sub(4) {
                    break;
                }
                let is_plain_dir = entry.is_dir && !is_macos_app_bundle(&entry.name);
                let compat = if is_plain_dir {
                    None
                } else {
                    compat_file_badge(&entry.name)
                };
                let label = if is_plain_dir {
                    format!("[DIR] {}", entry.name)
                } else if entry.is_dir {
                    if let Some((badge, _)) = compat {
                        format!("{badge} {}", entry.name)
                    } else {
                        format!("[DIR] {}", entry.name)
                    }
                } else if let Some((badge, _)) = compat {
                    format!("{badge} {} ({} B)", entry.name, entry.size)
                } else {
                    format!("{} ({} B)", entry.name, entry.size)
                };
                let full_path = join_path(&self.cwd, &entry.name);
                let selected = self.preview_path.as_deref() == Some(full_path.as_str());

                if selected {
                    sb.rounded_rect(row_x, row_y, row_w, row_h, 6, pal.accent_soft);
                    sb.rounded_border(row_x, row_y, row_w, row_h, 6, 1, pal.accent);
                } else if slot % 2 == 1 {
                    sb.rounded_rect(row_x, row_y, row_w, row_h, 6, pal.bg_row_alt);
                }

                let icon_color = icon_tint(entry, pal);
                sb.icon(row_x + 8, row_y + 5, 14, file_icon_id(entry), icon_color);
                let fg = if selected {
                    pal.text_primary
                } else if is_plain_dir {
                    pal.accent
                } else {
                    pal.text_primary
                };
                let pill_badge = compat.and_then(|(badge, _)| {
                    let bw = compat_badge_width(badge);
                    (row_w >= bw + 88).then_some((badge, bw))
                });
                let text_max_chars = if let Some((_, bw)) = pill_badge {
                    (row_w.saturating_sub(34 + bw + 6) / u64::from(CHAR_WIDTH)).max(6) as usize
                } else {
                    row_max_chars
                };
                let display_name = if is_plain_dir {
                    format!("{}/", entry.name)
                } else if entry.is_dir {
                    if pill_badge.is_some() {
                        entry.name.clone()
                    } else if let Some((badge, _)) = compat {
                        format!("{badge} {}", entry.name)
                    } else {
                        format!("{}/", entry.name)
                    }
                } else if pill_badge.is_some() {
                    format!("{} ({} B)", entry.name, entry.size)
                } else if let Some((badge, _)) = compat {
                    format!("{badge} {} ({} B)", entry.name, entry.size)
                } else {
                    format!("{} ({} B)", entry.name, entry.size)
                };
                let drawn = truncate_chars(&display_name, text_max_chars);
                let weight = if entry.is_dir || selected {
                    WEIGHT_MEDIUM
                } else {
                    WEIGHT_REGULAR
                };
                sb.text_px(
                    row_x + 28,
                    center_text_y(row_y, row_h, 12),
                    12,
                    weight,
                    FAMILY_SANS,
                    fg,
                    &drawn,
                );
                if let Some((badge, bw)) = pill_badge {
                    sb.badge(
                        badge,
                        compat_badge_tone(badge),
                        row_x + row_w.saturating_sub(bw + 4),
                        row_y + 3,
                        bw,
                        18,
                        pal,
                    );
                }

                let actions: &[&str] = if entry.is_dir {
                    &["focus", "click"]
                } else {
                    &["focus", "click", "drag_file"]
                };
                sb.push_node(
                    NODE_ENTRY_BASE + idx as u64,
                    "button",
                    &entry.name,
                    &label,
                    "",
                    selected,
                    (row_x, row_y, row_w, row_h),
                    actions,
                );
                if !entry.is_dir {
                    set_last_node_href(sb, full_path);
                }
            }
        }

        if has_scrollbar && h > 44 {
            let track_x = x + w.saturating_sub(11);
            let track_y = y + 36;
            let track_h = h.saturating_sub(42);
            sb.rounded_rect(track_x, track_y, 6, track_h, 3, pal.bg_elevated);
            let max_scroll = self.entries.len().saturating_sub(max_vis).max(1) as u64;
            let thumb_h = ((track_h * (max_vis as u64)) / (self.entries.len() as u64))
                .max(18)
                .min(track_h);
            let thumb_y =
                track_y + ((track_h.saturating_sub(thumb_h)) * (dir_scroll as u64)) / max_scroll;
            sb.rounded_rect(track_x, thumb_y, 6, thumb_h, 3, pal.accent);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_preview_pane(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        visible_preview: usize,
    ) {
        sb.card(pal, x, y, w, h, 10);
        sb.divider(pal, x + 1, y + 30, w.saturating_sub(2));

        let compat = self.preview_path.as_deref().and_then(compat_file_badge);
        let compat_hint = self.preview_path.as_deref().and_then(compat_launch_hint);
        let preview_heading = match (&self.preview_path, compat) {
            (Some(path), Some((badge, _))) => format!("Preview: {badge} {path}"),
            (Some(path), None) => format!("Preview: {path}"),
            (None, _) => String::from("Preview: (select a file)"),
        };
        let header_pill = compat.and_then(|(badge, _)| {
            let bw = compat_badge_width(badge);
            (w >= 210).then_some((badge, bw))
        });
        let inner_w = w.saturating_sub(20).max(40);
        let reserved_right = if self.preview_path.is_some() {
            62 + header_pill.map_or(0, |(_, bw)| bw + 6)
        } else {
            0
        };
        let heading_w = inner_w.saturating_sub(reserved_right).max(40);
        let preview_max_chars = (inner_w / u64::from(CHAR_WIDTH)).max(6) as usize;
        let heading_max_chars = (heading_w / u64::from(CHAR_WIDTH)).max(6) as usize;

        let heading_draw = truncate_chars(&preview_heading, heading_max_chars);
        sb.text_px(
            x + 10,
            y + 9,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            if self.preview_path.is_some() {
                pal.accent
            } else {
                pal.text_secondary
            },
            &heading_draw,
        );
        sb.push_node(
            NODE_PREVIEW_TITLE,
            "heading",
            "preview_title",
            &preview_heading,
            "",
            false,
            (x + 10, y + 6, heading_w, u64::from(LINE_HEIGHT)),
            &[],
        );

        if self.preview_path.is_some() {
            let open_x = x + w.saturating_sub(62);
            if let Some((badge, bw)) = header_pill {
                sb.badge(
                    badge,
                    compat_badge_tone(badge),
                    open_x.saturating_sub(bw + 6),
                    y + 6,
                    bw,
                    18,
                    pal,
                );
            }
            sb.button(
                NODE_OPEN_FILE,
                "open_file",
                "Open",
                ButtonStyle::Primary,
                open_x,
                y + 4,
                54,
                22,
                pal,
            );
        }

        let bottom_limit = y + h.saturating_sub(6);
        let mut body_y = y + 38;
        if let Some((badge, kind_label)) = compat {
            let badge_line = format!("{badge} {kind_label}");
            let badge_draw = truncate_chars(&badge_line, preview_max_chars);
            sb.push_node(
                NODE_COMPAT_BADGE,
                "label",
                "compat_badge",
                &badge_line,
                "",
                false,
                (x + 10, body_y, inner_w, u64::from(LINE_HEIGHT)),
                &[],
            );
            if body_y + u64::from(LINE_HEIGHT) <= bottom_limit {
                sb.text_px(
                    x + 10,
                    body_y,
                    12,
                    WEIGHT_MEDIUM,
                    FAMILY_SANS,
                    pal.accent,
                    &badge_draw,
                );
            }
            body_y += u64::from(LINE_HEIGHT);
            if let Some(hint) = compat_hint {
                let hint_draw = truncate_chars(hint, preview_max_chars);
                sb.push_node(
                    NODE_COMPAT_HINT,
                    "label",
                    "compat_hint",
                    hint,
                    "",
                    false,
                    (x + 10, body_y, inner_w, u64::from(LINE_HEIGHT)),
                    &[],
                );
                if body_y + u64::from(LINE_HEIGHT) <= bottom_limit {
                    sb.text_px(
                        x + 10,
                        body_y,
                        12,
                        WEIGHT_REGULAR,
                        FAMILY_SANS,
                        pal.text_secondary,
                        &hint_draw,
                    );
                }
                body_y += u64::from(LINE_HEIGHT);
            }
        }

        if self.preview_lines.is_empty() && compat.is_none() {
            let hint = truncate_chars("Click a file to preview.", preview_max_chars);
            sb.text_px(
                x + 12,
                y + 42,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &hint,
            );
        } else {
            for (idx, line) in self.preview_lines.iter().take(visible_preview).enumerate() {
                let line_y = body_y + (idx as u64) * u64::from(LINE_HEIGHT);
                let name = format!("preview_{idx}");
                sb.push_node(
                    NODE_PREVIEW_BASE + idx as u64,
                    "paragraph",
                    &name,
                    line,
                    "",
                    false,
                    (x + 10, line_y, inner_w, u64::from(LINE_HEIGHT)),
                    &[],
                );
                if line_y + u64::from(LINE_HEIGHT) <= bottom_limit && !line.is_empty() {
                    let drawn = truncate_chars(line, preview_max_chars);
                    sb.text_px(
                        x + 10,
                        line_y,
                        12,
                        WEIGHT_REGULAR,
                        FAMILY_MONO,
                        pal.text_primary,
                        &drawn,
                    );
                }
            }
        }
    }

    /// Preserves non-visual semantic preview metadata nodes when the right Preview pane is
    /// collapsed on compact windows (`client_w < PREVIEW_MIN_CLIENT_W`) without emitting any
    /// clipped preview draw commands.
    fn emit_collapsed_preview_nodes(&self, sb: &mut SceneBuilder, visible_preview: usize) {
        let Some(path) = self.preview_path.as_deref() else {
            return;
        };
        let compat = compat_file_badge(path);
        let compat_hint = compat_launch_hint(path);
        let preview_heading = match compat {
            Some((badge, _)) => format!("Preview: {badge} {path}"),
            None => format!("Preview: {path}"),
        };
        sb.push_node(
            NODE_PREVIEW_TITLE,
            "heading",
            "preview_title",
            &preview_heading,
            "",
            false,
            (0, 0, 1, 1),
            &[],
        );
        if let Some((badge, kind_label)) = compat {
            let badge_line = format!("{badge} {kind_label}");
            sb.push_node(
                NODE_COMPAT_BADGE,
                "label",
                "compat_badge",
                &badge_line,
                "",
                false,
                (0, 0, 1, 1),
                &[],
            );
            if let Some(hint) = compat_hint {
                sb.push_node(
                    NODE_COMPAT_HINT,
                    "label",
                    "compat_hint",
                    hint,
                    "",
                    false,
                    (0, 0, 1, 1),
                    &[],
                );
            }
        }
        for (idx, line) in self.preview_lines.iter().take(visible_preview).enumerate() {
            let name = format!("preview_{idx}");
            sb.push_node(
                NODE_PREVIEW_BASE + idx as u64,
                "paragraph",
                &name,
                line,
                "",
                false,
                (0, 0, 1, 1),
                &[],
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_cow_strip(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        snaps: &[SnapRow],
    ) {
        sb.card(pal, x, y, w, h, 10);
        let status_y = y + 8;
        let status_w = w.saturating_sub(36).max(60);
        sb.icon(x + 10, status_y + 1, 14, icon::SNAPSHOT, pal.accent);
        let status_draw = truncate_chars(
            &self.status,
            (status_w / u64::from(CHAR_WIDTH)).max(8) as usize,
        );
        let status_color = if self.status.contains("error") || self.status.contains("Cannot") {
            pal.danger
        } else {
            pal.success
        };
        sb.text_px(
            x + 30,
            status_y + 1,
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            status_color,
            &status_draw,
        );
        sb.push_node(
            NODE_STATUS,
            "label",
            "status",
            &self.status,
            "",
            false,
            (x + 10, status_y, status_w, u64::from(LINE_HEIGHT)),
            &[],
        );

        if snaps.is_empty() {
            let hint = truncate_chars(
                "No CoW snapshots yet. Click '+ Snap' to create one.",
                (w.saturating_sub(24) / u64::from(CHAR_WIDTH)).max(8) as usize,
            );
            sb.text_px(
                x + 12,
                status_y + 26,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &hint,
            );
        } else {
            let cols = if w >= 520 { 4 } else { 2 };
            let gap = 8u64;
            let btn_w = (w.saturating_sub(20 + gap * (cols - 1)) / cols).max(76);
            for (idx, snap) in snaps.iter().enumerate() {
                let col = (idx as u64) % cols;
                let row = (idx as u64) / cols;
                let bx = x + 10 + col * (btn_w + gap);
                let by = status_y + 24 + row * 28;
                if by + 24 > y + h {
                    break;
                }
                let name = format!("rollback:{}", snap.name);
                let label = format!("Rollback: {}", snap.name);
                let drawn = truncate_chars(
                    &label,
                    (btn_w.saturating_sub(14) / u64::from(CHAR_WIDTH)).max(6) as usize,
                );
                sb.button(
                    NODE_SNAP_BASE + idx as u64,
                    &name,
                    &drawn,
                    ButtonStyle::Secondary,
                    bx,
                    by,
                    btn_w,
                    24,
                    pal,
                );
                // Preserve full semantic button label for tests/accessibility.
                set_last_node_text(sb, label);
            }
        }
    }

    fn render_context_menu(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        menu: FilesContextMenu,
    ) {
        let is_archive = self
            .entries
            .get(menu.entry_idx)
            .is_some_and(|e| !e.is_dir && is_tar_gz_path(&e.name));
        let (arch_name, arch_label) = if is_archive {
            ("ctx_extract", "Extract here")
        } else {
            ("ctx_compress", "Compress (.tar.gz)")
        };
        sb.shadow(menu.x, menu.y, CTX_MENU_W, CTX_MENU_H, 10, SHADOW_FLOATING);
        sb.rounded_rect(menu.x, menu.y, CTX_MENU_W, CTX_MENU_H, 10, pal.bg_elevated);
        sb.rounded_border(
            menu.x,
            menu.y,
            CTX_MENU_W,
            CTX_MENU_H,
            10,
            1,
            pal.border_strong,
        );
        let items: [(u64, &str, &str, ButtonStyle); 5] = [
            (NODE_CTX_OPEN, "ctx_open", "Open", ButtonStyle::Primary),
            (
                NODE_CTX_COPY_PATH,
                "ctx_copy_path",
                "Copy Path",
                ButtonStyle::Secondary,
            ),
            (
                NODE_CTX_DUPLICATE,
                "ctx_duplicate",
                "Duplicate",
                ButtonStyle::Secondary,
            ),
            (
                NODE_CTX_ARCHIVE,
                arch_name,
                arch_label,
                ButtonStyle::Warning,
            ),
            (NODE_CTX_DELETE, "ctx_delete", "Delete", ButtonStyle::Danger),
        ];
        for (slot, (id, name, label, style)) in items.into_iter().enumerate() {
            let by = menu.y + 4 + (slot as u64) * 24;
            sb.button(
                id,
                name,
                label,
                style,
                menu.x + 4,
                by,
                CTX_MENU_W - 8,
                22,
                pal,
            );
        }
    }
}

fn icon_tint(entry: &DirRow, pal: &ThemePalette) -> u32 {
    if entry.is_dir && !is_macos_app_bundle(&entry.name) {
        pal.accent
    } else if pal.dark {
        file_badge_color(entry)
    } else {
        match file_icon_id(entry) {
            icon::CODE => pal.info,
            icon::PACKAGE => pal.warning,
            icon::VIEWER => pal.accent,
            _ => pal.text_secondary,
        }
    }
}

fn set_last_node_href(sb: &mut SceneBuilder, href: String) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "href" {
                *v = Value::Str(href);
                return;
            }
        }
    }
}

fn set_last_node_text(sb: &mut SceneBuilder, text: String) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "text" {
                *v = Value::Str(text);
                return;
            }
        }
    }
}

pub(super) fn push_files_scene(
    window_id: u64,
    state: &FilesState,
    bus: &mut impl FilesBus,
) -> Result<ScenePushOutcome, FilesFailure> {
    let (nodes, cmds) = state.encode_scene();
    let req = ui_request(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
    let resp = bus.call(&req).map_err(|err| FilesFailure {
        stage: "ui_scene",
        reason: String::from(err.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        if err == RBusError::NotFound {
            return Ok(ScenePushOutcome::WindowClosed);
        }
        return Err(FilesFailure {
            stage: "ui_scene",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 3,
        });
    }
    Ok(ScenePushOutcome::Ok)
}
