// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 calm tonal semantic tree and 2D draw-command renderer for `/bin/store.elf`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_LG, RADIUS_MD, RADIUS_SM,
    SceneBuilder, ScrollState, TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, TYPE_BODY, TYPE_CAPTION,
    TYPE_HEADING, TYPE_SMALL, TextFieldState, ThemePalette, UiRect, WEIGHT_MEDIUM, WEIGHT_REGULAR,
    WEIGHT_SEMIBOLD, center_text_y, draw_switch, icon,
};

use crate::app::{
    MAX_VISIBLE_ROWS, NODE_BTN_APPLY_UPGRADE, NODE_BTN_CANCEL_OTA, NODE_BTN_CHANNEL_TOGGLE,
    NODE_BTN_CHECK_OTA, NODE_BTN_CONFIRM_HEALTH, NODE_BTN_REBOOT_NOW, NODE_BTN_REFRESH,
    NODE_BTN_ROLLBACK_SLOT, NODE_BTN_SYS_UPGRADE, NODE_BTN_TAB_APPS, NODE_BTN_TAB_INSTALLED,
    NODE_BTN_TAB_REPOS, NODE_BTN_TAB_SYSTEM, NODE_HEADING, NODE_INPUT_REPO_URL,
    NODE_INPUT_UPGRADE_PATH, NODE_ROW_ACTION_BASE, NODE_ROW_LAUNCH_BASE, NODE_STATUS, PkgKind,
    StoreState, StoreTab,
};

const SIDEBAR_WIDE: u64 = 176;
const SIDEBAR_COMPACT: u64 = 136;
const HEADER_H: u64 = 42;
const PKG_ROW_H: u64 = 40;
const PKG_ROW_GAP: u64 = 6;
const PKG_ROW_STRIDE: u64 = PKG_ROW_H + PKG_ROW_GAP;

/// Computes the dynamic visible package row count for a given client height so compact
/// windows scroll to every package and tall `2560x1600` windows fill naturally.
pub fn visible_package_rows(client_h: u64, installed_only: bool) -> usize {
    let ch = client_h.max(360);
    let list_y = if installed_only { 50 } else { 114 };
    let list_h = ch.saturating_sub(list_y + 34).max(120);
    let vp_h = list_h.saturating_sub(34);
    let fits = (vp_h / PKG_ROW_STRIDE) as usize;
    fits.clamp(1, MAX_VISIBLE_ROWS)
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    px: u16,
    weight: u64,
    family: u64,
    color: u32,
    text: &str,
) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(
            x,
            y,
            mw,
            px,
            weight,
            family,
            TEXT_ALIGN_LEFT,
            true,
            color,
            text,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_persistent_text_input(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    field: &mut TextFieldState,
    id: u64,
    name: &str,
    synced_value: &str,
    focused: bool,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) {
    if field.text != synced_value {
        field.set_text(synced_value);
    }
    field.focused = focused;
    field.render(sb, id, name, UiRect::new(x, y, w, h), pal, false);
}

#[allow(clippy::too_many_arguments)]
fn draw_sidebar_nav_row(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    id: u64,
    name: &str,
    icon_id: u16,
    label: &str,
    active: bool,
    rect: UiRect,
) {
    if active {
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.accent_soft);
    }
    let icon_col = if active {
        pal.accent
    } else {
        pal.text_secondary
    };
    let text_col = if active {
        pal.text_primary
    } else {
        pal.text_secondary
    };
    let weight = if active {
        WEIGHT_SEMIBOLD
    } else {
        WEIGHT_REGULAR
    };
    sb.icon(
        rect.x + 10,
        rect.y + rect.h.saturating_sub(15) / 2,
        15,
        icon_id,
        icon_col,
    );
    let tx = rect.x + 32;
    let tw = rect.right().saturating_sub(tx + 8);
    draw_text(
        sb,
        tx,
        center_text_y(rect.y, rect.h, TYPE_SMALL),
        tw,
        TYPE_SMALL,
        weight,
        FAMILY_SANS,
        text_col,
        label,
    );
    sb.push_node(
        id,
        "button",
        name,
        label,
        if active { "selected" } else { "" },
        false,
        rect.as_tuple(),
        &["click"],
    );
}

fn draw_channel_switch_pill(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    is_lan: bool,
    channel: &str,
    rect: UiRect,
) {
    sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.bg_elevated);
    sb.rounded_border(
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        RADIUS_MD,
        1,
        pal.border_subtle,
    );
    let sx = rect.right().saturating_sub(48);
    let sy = rect.y + rect.h.saturating_sub(24) / 2;
    draw_switch(sb, sx, sy, is_lan, false, pal);
    let lbl = if is_lan { "LAN Dev" } else { "Public" };
    let lbl_w = sx.saturating_sub(rect.x + 12);
    if lbl_w >= 24 {
        sb.text_v6(
            rect.x + 8,
            center_text_y(rect.y, rect.h, TYPE_CAPTION),
            lbl_w.min(u64::from(u16::MAX)) as u16,
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            TEXT_ALIGN_RIGHT,
            true,
            if is_lan {
                pal.warning
            } else {
                pal.text_secondary
            },
            lbl,
        );
    }
    sb.push_node(
        NODE_BTN_CHANNEL_TOGGLE,
        "button",
        "ChannelToggle",
        lbl,
        channel,
        false,
        rect.as_tuple(),
        &["click"],
    );
}

fn set_last_node_value(sb: &mut SceneBuilder, val: String) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "value" {
                *v = Value::Str(val);
                return;
            }
        }
    }
}

pub const STORE_CHROME_W: u64 = 2;
pub const STORE_CHROME_H: u64 = 36;

/// Builds the App Store scene from outer window dimensions `(outer_w, outer_h)`, subtracting
/// window chrome `(2, 36)` once.
pub fn build_scene(state: &StoreState, outer_w: u64, outer_h: u64) -> (Vec<Value>, Vec<Value>) {
    build_scene_client(
        state,
        outer_w.saturating_sub(STORE_CHROME_W),
        outer_h.saturating_sub(STORE_CHROME_H),
    )
}

/// Builds the App Store scene directly from client-area dimensions `(client_w, client_h)`
/// without subtracting window chrome a second time.
pub fn build_scene_client(
    state: &StoreState,
    client_w: u64,
    client_h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let mut repo_field = state.repo_url_field.clone();
    let mut upgrade_field = state.upgrade_path_field.clone();
    build_scene_client_with_fields(
        state,
        &mut repo_field,
        &mut upgrade_field,
        client_w,
        client_h,
    )
}

/// Builds the App Store scene while updating persistent [`TextFieldState`] scroll/hit metrics in place.
pub fn build_scene_client_mut(
    state: &mut StoreState,
    client_w: u64,
    client_h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let mut repo_field = core::mem::take(&mut state.repo_url_field);
    let mut upgrade_field = core::mem::take(&mut state.upgrade_path_field);
    let out = build_scene_client_with_fields(
        state,
        &mut repo_field,
        &mut upgrade_field,
        client_w,
        client_h,
    );
    state.repo_url_field = repo_field;
    state.upgrade_path_field = upgrade_field;
    out
}

fn build_scene_client_with_fields(
    state: &StoreState,
    repo_field: &mut TextFieldState,
    upgrade_field: &mut TextFieldState,
    client_w: u64,
    client_h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let cw = client_w.max(480);
    let ch = client_h.max(360);
    let pal = state.theme.palette();
    let sidebar_w = if cw >= 640 {
        SIDEBAR_WIDE
    } else {
        SIDEBAR_COMPACT
    };
    let main_x = sidebar_w + 12;
    let card_w = cw.saturating_sub(sidebar_w + 24);

    let mut sb = SceneBuilder::new();
    // Must remain cmds[0] with `pal.bg_window` for theme-sync tests.
    sb.window_bg(&pal, cw, ch);

    // 1. Calm SplitView left category sidebar (`bg_sidebar`, 1px divider, zero neon borders).
    render_sidebar(&mut sb, &pal, state, sidebar_w, ch);

    // 2. Clean 42dp unified top header bar.
    let area_w = cw.saturating_sub(sidebar_w);
    sb.fill_rect(sidebar_w, 0, area_w, HEADER_H, pal.bg_window);
    sb.divider(&pal, sidebar_w, HEADER_H.saturating_sub(1), area_w);

    let title_str = match state.tab {
        StoreTab::Apps => "Apps & Discover",
        StoreTab::Installed => "Installed Apps",
        StoreTab::SystemAb => "System A/B & OTA",
        StoreTab::Repos => "Signed Repositories",
    };
    let refresh_w = 82u64;
    let refresh_x = cw.saturating_sub(refresh_w + 12);
    let heading_w = refresh_x.saturating_sub(main_x + 10).max(80);
    draw_text(
        &mut sb,
        main_x,
        center_text_y(0, HEADER_H, TYPE_HEADING),
        heading_w,
        TYPE_HEADING,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        title_str,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "StoreHeading",
        "RusticOS App Store",
        "",
        false,
        (main_x, 8, heading_w, 26),
        &[],
    );
    sb.button(
        NODE_BTN_REFRESH,
        "RefreshStore",
        "Refresh",
        ButtonStyle::Secondary,
        refresh_x,
        7,
        refresh_w,
        28,
        &pal,
    );

    match state.tab {
        StoreTab::Apps => {
            render_packages_tab(&mut sb, &pal, state, repo_field, main_x, card_w, ch, false)
        }
        StoreTab::Installed => {
            render_packages_tab(&mut sb, &pal, state, repo_field, main_x, card_w, ch, true)
        }
        StoreTab::SystemAb => {
            render_system_ab_tab(&mut sb, &pal, state, upgrade_field, main_x, card_w)
        }
        StoreTab::Repos => render_repos_tab(&mut sb, &pal, state, repo_field, main_x, card_w),
    }

    // 3. Calm bottom status bar inside main column.
    let status_y = ch.saturating_sub(24);
    sb.divider(&pal, sidebar_w, status_y.saturating_sub(3), area_w);
    draw_text(
        &mut sb,
        main_x,
        status_y + 2,
        card_w,
        TYPE_SMALL,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        if state.status_is_error {
            pal.danger
        } else {
            pal.text_muted
        },
        &state.status_line,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "StoreStatus",
        &state.status_line,
        "",
        false,
        (main_x, status_y, card_w, 20),
        &[],
    );

    sb.finish("RusticOS App Store", cw, ch)
}

fn render_sidebar(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &StoreState,
    sidebar_w: u64,
    ch: u64,
) {
    sb.sidebar(pal, sidebar_w, ch);
    sb.divider(pal, 0, HEADER_H.saturating_sub(1), sidebar_w);
    sb.icon(
        14,
        center_text_y(0, HEADER_H, 16),
        16,
        icon::STORE,
        pal.accent,
    );
    draw_text(
        sb,
        36,
        center_text_y(0, HEADER_H, TYPE_HEADING),
        sidebar_w.saturating_sub(44),
        TYPE_HEADING,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        "App Store",
    );

    let item_x = 8u64;
    let item_w = sidebar_w.saturating_sub(17);
    let nav_items = [
        (
            NODE_BTN_TAB_APPS,
            "TabApps",
            icon::STORE,
            "Apps",
            StoreTab::Apps,
        ),
        (
            NODE_BTN_TAB_INSTALLED,
            "TabInstalled",
            icon::CHECK_CIRCLE,
            "Installed",
            StoreTab::Installed,
        ),
        (
            NODE_BTN_TAB_SYSTEM,
            "TabSystem",
            icon::SHIELD_CHECK,
            "System A/B",
            StoreTab::SystemAb,
        ),
        (
            NODE_BTN_TAB_REPOS,
            "TabRepos",
            icon::DOWNLOAD,
            "Repos",
            StoreTab::Repos,
        ),
    ];

    let mut cy = HEADER_H + 10;
    for (id, name, ico, label, tab) in nav_items {
        draw_sidebar_nav_row(
            sb,
            pal,
            id,
            name,
            ico,
            label,
            state.tab == tab,
            UiRect::new(item_x, cy, item_w, 30),
        );
        cy += 34;
    }

    if ch >= 290 {
        let foot_y = ch.saturating_sub(74);
        sb.divider(pal, 12, foot_y, sidebar_w.saturating_sub(25));
        let slot_label = format!("Slot {}", state.slots.active_slot);
        sb.badge(&slot_label, BadgeTone::Accent, 12, foot_y + 10, 58, 20, pal);
        let health_tone = if state.slots.health_confirmed {
            BadgeTone::Success
        } else {
            BadgeTone::Warning
        };
        let health_label = if state.slots.health_confirmed {
            "Verified"
        } else {
            "Pending"
        };
        if sidebar_w >= 160 {
            sb.badge(health_label, health_tone, 76, foot_y + 10, 74, 20, pal);
        } else {
            sb.badge(health_label, health_tone, 12, foot_y + 34, 72, 20, pal);
        }
        let ver_str = format!("OS v{}", state.slots.os_version.trim_start_matches('v'));
        let ver_y = if sidebar_w >= 160 {
            foot_y + 40
        } else {
            foot_y + 58
        };
        draw_text(
            sb,
            12,
            ver_y,
            sidebar_w.saturating_sub(24),
            TYPE_CAPTION,
            WEIGHT_REGULAR,
            FAMILY_MONO,
            pal.text_muted,
            &ver_str,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_packages_tab(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &StoreState,
    repo_field: &mut TextFieldState,
    main_x: u64,
    card_w: u64,
    ch: u64,
    installed_only: bool,
) {
    let list_y = if !installed_only {
        // Calm signed HTTPS repository bar card.
        sb.card(pal, main_x, 50, card_w, 56, RADIUS_LG);
        draw_text(
            sb,
            main_x + 12,
            56,
            card_w.saturating_sub(24),
            TYPE_CAPTION,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_muted,
            "Ed25519 Signed Repository Index",
        );
        draw_persistent_text_input(
            sb,
            pal,
            repo_field,
            NODE_INPUT_REPO_URL,
            "RepoUrlInput",
            &state.repo_url,
            state.window_focused && state.focused_input == NODE_INPUT_REPO_URL,
            main_x + 12,
            74,
            card_w.saturating_sub(24),
            26,
        );
        114u64
    } else {
        50u64
    };

    let all_filtered: Vec<(usize, &_)> = state
        .items
        .iter()
        .enumerate()
        .filter(|(_, it)| !installed_only || it.kind == PkgKind::Installed)
        .collect();
    let total_matching = all_filtered.len();
    let visible_rows = visible_package_rows(ch, installed_only);
    let max_scroll = total_matching.saturating_sub(visible_rows);
    let scroll = state.list_scroll.min(max_scroll);
    let filtered: Vec<(usize, &_)> = all_filtered
        .into_iter()
        .skip(scroll)
        .take(visible_rows)
        .collect();

    let list_h = ch.saturating_sub(list_y + 34).max(120);
    sb.card(pal, main_x, list_y, card_w, list_h, RADIUS_LG);
    let hdr = if installed_only {
        format!("Installed Packages ({total_matching})")
    } else {
        format!("Packages ({}) — Ed25519 + CoW Atomic", state.items.len())
    };
    draw_text(
        sb,
        main_x + 12,
        list_y + 9,
        card_w.saturating_sub(24),
        TYPE_SMALL,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_secondary,
        &hdr,
    );
    sb.divider(pal, main_x + 1, list_y + 30, card_w.saturating_sub(2));

    let vp = UiRect::new(
        main_x + 1,
        list_y + 32,
        card_w.saturating_sub(2),
        list_h.saturating_sub(34),
    );
    if vp.is_empty() {
        return;
    }

    let mut scroll_state = ScrollState {
        offset_y: (scroll as u64).saturating_mul(PKG_ROW_STRIDE),
        offset_x: 0,
        content_h: (total_matching as u64).saturating_mul(PKG_ROW_STRIDE),
        content_w: vp.w,
        viewport_h: vp.h,
        viewport_w: vp.w,
    };
    scroll_state.clamp();

    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    if filtered.is_empty() {
        let empty_msg = if installed_only {
            "No installed packages yet. Switch to Apps to install packages."
        } else {
            "No signed packages found yet. Click Refresh or place .rpkg in /packages."
        };
        draw_text(
            sb,
            vp.x + 13,
            vp.y + 12,
            vp.w.saturating_sub(26),
            TYPE_SMALL,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            empty_msg,
        );
        sb.pop_clip();
        return;
    }

    let sb_gutter = if scroll_state.can_scroll_y() {
        8u64
    } else {
        0u64
    };
    let rx = vp.x + 9;
    let rw = vp.w.saturating_sub(18 + sb_gutter).max(120);

    for (slot, (orig_idx, item)) in filtered.into_iter().enumerate() {
        let ry = vp.y + 6 + (slot as u64) * PKG_ROW_STRIDE;
        if ry + PKG_ROW_H > vp.bottom() {
            break;
        }
        sb.rounded_rect(rx, ry, rw, PKG_ROW_H, RADIUS_MD, pal.bg_elevated);
        sb.rounded_border(rx, ry, rw, PKG_ROW_H, RADIUS_MD, 1, pal.border_subtle);

        let (pkg_icon, pkg_icon_col, badge_lbl, badge_tone, btn_lbl, btn_style) = match item.kind {
            PkgKind::Installed => (
                icon::CHECK_CIRCLE,
                pal.success,
                "Installed",
                BadgeTone::Success,
                "Rollback",
                ButtonStyle::Warning,
            ),
            PkgKind::RepoAvailable => (
                icon::DOWNLOAD,
                pal.accent,
                "Verified",
                BadgeTone::Info,
                "Install",
                ButtonStyle::Primary,
            ),
            PkgKind::LocalArchive => (
                icon::PACKAGE,
                pal.accent,
                "Local",
                BadgeTone::Accent,
                "Install",
                ButtonStyle::Primary,
            ),
        };
        sb.icon(
            rx + 10,
            ry + PKG_ROW_H.saturating_sub(16) / 2,
            16,
            pkg_icon,
            pkg_icon_col,
        );

        let has_launch = item.kind == PkgKind::Installed && item.launch_exec.is_some();
        let action_w = 82u64;
        let launch_w = 70u64;
        let badge_w = 66u64;
        let right_reserved = action_w + badge_w + 24 + if has_launch { launch_w + 6 } else { 0 };
        let size_str = if item.size_bytes >= 1024 {
            format!(" ({} KiB)", item.size_bytes.div_ceil(1024))
        } else if item.size_bytes > 0 {
            format!(" ({} B)", item.size_bytes)
        } else {
            String::new()
        };
        let title = format!("{} v{}{size_str}", item.name, item.version);
        let text_w = rw.saturating_sub(right_reserved + 34).max(40);
        draw_text(
            sb,
            rx + 34,
            center_text_y(ry, PKG_ROW_H, TYPE_BODY),
            text_w,
            TYPE_BODY,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            &title,
        );

        let bx = rx + rw.saturating_sub(action_w + 6);
        let badge_x = if has_launch {
            bx.saturating_sub(launch_w + badge_w + 14)
        } else {
            bx.saturating_sub(badge_w + 8)
        };
        if rw > right_reserved + 72 {
            sb.badge(badge_lbl, badge_tone, badge_x, ry + 10, badge_w, 20, pal);
        }

        if let Some(ref exec_path) = item.launch_exec
            && item.kind == PkgKind::Installed
        {
            let lx = bx.saturating_sub(launch_w + 6);
            sb.button(
                NODE_ROW_LAUNCH_BASE + orig_idx as u64,
                &format!("PkgLaunch_{}", item.name),
                "Launch",
                ButtonStyle::Success,
                lx,
                ry + 7,
                launch_w,
                26,
                pal,
            );
            set_last_node_value(sb, exec_path.clone());
        }

        sb.button(
            NODE_ROW_ACTION_BASE + orig_idx as u64,
            &format!("PkgAction_{}", item.name),
            btn_lbl,
            btn_style,
            bx,
            ry + 7,
            action_w,
            26,
            pal,
        );
        set_last_node_value(sb, item.source.clone());
    }

    sb.pop_clip();
    scroll_state.draw_scrollbar(sb, vp, pal);
}

fn render_system_ab_tab(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &StoreState,
    upgrade_field: &mut TextFieldState,
    main_x: u64,
    card_w: u64,
) {
    // Card 1: Atomic A/B System Slots & ESP Boot Partition (y=50..176).
    sb.card(pal, main_x, 50, card_w, 126, RADIUS_LG);
    let inner_w = card_w.saturating_sub(24);
    draw_text(
        sb,
        main_x + 12,
        58,
        inner_w.saturating_sub(148),
        TYPE_BODY,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        "Atomic A/B System Slots",
    );
    let slot_pill = format!("Slot {}", state.slots.active_slot);
    sb.badge(
        &slot_pill,
        BadgeTone::Accent,
        main_x + card_w.saturating_sub(148),
        56,
        62,
        20,
        pal,
    );
    sb.badge(
        if state.slots.health_confirmed {
            "Verified"
        } else {
            "Pending"
        },
        if state.slots.health_confirmed {
            BadgeTone::Success
        } else {
            BadgeTone::Warning
        },
        main_x + card_w.saturating_sub(80),
        56,
        68,
        20,
        pal,
    );

    let health_str = if state.slots.health_confirmed {
        "HEALTHY (confirmed)"
    } else {
        "PENDING HEALTH CONFIRMATION"
    };
    let slot_line = format!(
        "Active Slot: {} | OS: {} | Pending: {}",
        state.slots.active_slot, state.slots.active_version, state.slots.pending_slot
    );
    draw_text(
        sb,
        main_x + 12,
        82,
        inner_w,
        TYPE_SMALL,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_primary,
        &slot_line,
    );
    let health_line = format!("Health: {} (seq={})", health_str, state.slots.upgrade_seq);
    draw_text(
        sb,
        main_x + 12,
        99,
        inner_w,
        TYPE_SMALL,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        if state.slots.health_confirmed {
            pal.success
        } else {
            pal.warning
        },
        &health_line,
    );
    let esp_line = if state.slots.esp_mounted {
        "ESP Boot Partition: Mounted (/boot/esp)"
    } else {
        "ESP Boot Partition: Not mounted (Live RAM)"
    };
    draw_text(
        sb,
        main_x + 12,
        116,
        inner_w,
        TYPE_SMALL,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        if state.slots.esp_mounted {
            pal.success
        } else {
            pal.text_muted
        },
        esp_line,
    );

    let boot_active = if state.slots.boot_active_slot.is_empty() {
        state.slots.active_slot.as_str()
    } else {
        state.slots.boot_active_slot.as_str()
    };
    let boot_healthy = if state.slots.boot_healthy_slot.is_empty() {
        boot_active
    } else {
        state.slots.boot_healthy_slot.as_str()
    };
    let os_raw = if state.slots.os_version.is_empty() {
        state.slots.active_version.as_str()
    } else {
        state.slots.os_version.as_str()
    };
    let os_label = if os_raw.starts_with('v') {
        String::from(os_raw)
    } else {
        format!("v{os_raw}")
    };
    let boot_line = if state.slots.update_available && !state.slots.available_version.is_empty() {
        format!(
            "Boot Slot: {boot_active} (Healthy: {boot_healthy}) | OS: {os_label} | OTA: v{}",
            state.slots.available_version
        )
    } else {
        format!("Boot Slot: {boot_active} (Healthy: {boot_healthy}) | OS: {os_label}")
    };
    draw_text(
        sb,
        main_x + 12,
        133,
        inner_w,
        TYPE_SMALL,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_primary,
        &boot_line,
    );
    let snap_line = format!("Rollback CoW Snapshot: {}", state.slots.rollback_snapshot);
    draw_text(
        sb,
        main_x + 12,
        150,
        inner_w,
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        FAMILY_MONO,
        pal.text_muted,
        &snap_line,
    );

    // Card 2: Signed System Update & HTTPS OTA Controls (y=180..336).
    sb.card(pal, main_x, 180, card_w, 156, RADIUS_LG);
    let ch_btn_w = 124u64;
    let ch_btn_x = main_x + card_w.saturating_sub(ch_btn_w + 12);
    let is_lan = state.ota_channel == "lan";
    draw_text(
        sb,
        main_x + 12,
        191,
        inner_w.saturating_sub(ch_btn_w + 8),
        TYPE_SMALL,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        "System Update & HTTPS OTA",
    );
    draw_channel_switch_pill(
        sb,
        pal,
        is_lan,
        &state.ota_channel,
        UiRect::new(ch_btn_x, 185, ch_btn_w, 26),
    );

    draw_persistent_text_input(
        sb,
        pal,
        upgrade_field,
        NODE_INPUT_UPGRADE_PATH,
        "UpgradePathInput",
        &state.upgrade_path,
        state.window_focused && state.focused_input == NODE_INPUT_UPGRADE_PATH,
        main_x + 12,
        215,
        inner_w,
        26,
    );

    // Row 1: Local A/B Upgrade, Confirm Healthy, Rollback Slot (proportional, zero overlap).
    let gap = 8u64;
    let avail1 = inner_w.saturating_sub(gap * 2);
    let w1 = (avail1 * 38 / 100).max(90);
    let w2 = (avail1 * 32 / 100).max(80);
    let w3 = avail1.saturating_sub(w1 + w2).max(76);
    sb.button(
        NODE_BTN_APPLY_UPGRADE,
        "ApplyUpgrade",
        "Apply A/B",
        ButtonStyle::Primary,
        main_x + 12,
        246,
        w1,
        28,
        pal,
    );
    sb.button(
        NODE_BTN_CONFIRM_HEALTH,
        "ConfirmHealth",
        "Confirm OK",
        ButtonStyle::Success,
        main_x + 12 + w1 + gap,
        246,
        w2,
        28,
        pal,
    );
    sb.button(
        NODE_BTN_ROLLBACK_SLOT,
        "RollbackSlot",
        "Rollback",
        ButtonStyle::Danger,
        main_x + 12 + w1 + gap + w2 + gap,
        246,
        w3,
        28,
        pal,
    );

    // Row 2: Active OTA progress bar + Cancel button, OR Check / Install (+ Reboot Now).
    let show_reboot = !state.ota_job.active
        && (state.slots.reboot_required
            || matches!(state.slots.boot_pending_slot.as_str(), "A" | "B")
            || matches!(state.slots.pending_slot.as_str(), "A" | "B"));
    if state.ota_job.active {
        let cancel_w = 92u64;
        let bar_w = inner_w.saturating_sub(cancel_w + gap).max(120);
        let prog_label = state.ota_job.format_progress_label();
        draw_text(
            sb,
            main_x + 12,
            281,
            bar_w,
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            &prog_label,
        );
        sb.progress_bar(state.ota_job.bar_percent(), main_x + 12, 298, bar_w, 6, pal);
        sb.button(
            NODE_BTN_CANCEL_OTA,
            "CancelOta",
            "Cancel",
            ButtonStyle::Danger,
            main_x + 12 + bar_w + gap,
            280,
            cancel_w,
            28,
            pal,
        );
    } else if show_reboot {
        let avail2 = inner_w.saturating_sub(gap * 2);
        let ota_w1 = (avail2 * 30 / 100).max(86);
        let ota_w2 = (avail2 * 38 / 100).max(108);
        let ota_w3 = avail2.saturating_sub(ota_w1 + ota_w2).max(86);
        sb.button(
            NODE_BTN_CHECK_OTA,
            "CheckOta",
            "Check OTA",
            ButtonStyle::Secondary,
            main_x + 12,
            280,
            ota_w1,
            28,
            pal,
        );
        sb.button(
            NODE_BTN_SYS_UPGRADE,
            "InstallOta",
            "Install Update",
            ButtonStyle::Secondary,
            main_x + 12 + ota_w1 + gap,
            280,
            ota_w2,
            28,
            pal,
        );
        sb.button(
            NODE_BTN_REBOOT_NOW,
            "RebootNow",
            "Reboot Now",
            ButtonStyle::Primary,
            main_x + 12 + ota_w1 + gap + ota_w2 + gap,
            280,
            ota_w3,
            28,
            pal,
        );
    } else {
        let ota_w1 = ((inner_w.saturating_sub(gap)) / 2).clamp(96, 132);
        let ota_w2 = ((inner_w.saturating_sub(gap)) / 2).clamp(112, 148);
        sb.button(
            NODE_BTN_CHECK_OTA,
            "CheckOta",
            "Check OTA",
            ButtonStyle::Secondary,
            main_x + 12,
            280,
            ota_w1,
            28,
            pal,
        );
        sb.button(
            NODE_BTN_SYS_UPGRADE,
            "InstallOta",
            "Install Update",
            ButtonStyle::Primary,
            main_x + 12 + ota_w1 + gap,
            280,
            ota_w2,
            28,
            pal,
        );
    }
    let ota_hint = if state.ota_job.active {
        if !state.ota_job.pkg_name.is_empty() && !state.ota_job.target_version.is_empty() {
            format!(
                "Updating {} v{} in background — click Cancel to abort",
                state.ota_job.pkg_name, state.ota_job.target_version
            )
        } else {
            String::from("Background OTA update in progress — click Cancel to abort")
        }
    } else if show_reboot {
        format!(
            "Update staged (pending slot {}) — click Reboot Now to activate",
            if matches!(state.slots.boot_pending_slot.as_str(), "A" | "B") {
                state.slots.boot_pending_slot.as_str()
            } else {
                state.slots.active_slot.as_str()
            }
        )
    } else if state.slots.update_available && !state.slots.available_version.is_empty() {
        format!("Update ready: v{}", state.slots.available_version)
    } else if is_lan && !state.repo_ip.is_empty() {
        format!("LAN: {} ({})", state.repo_url, state.repo_ip)
    } else {
        format!("Repo: {}", state.repo_url)
    };
    draw_text(
        sb,
        main_x + 12,
        316,
        inner_w,
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        if state.ota_job.active {
            pal.accent
        } else if show_reboot {
            pal.warning
        } else {
            pal.text_muted
        },
        &ota_hint,
    );
}

fn render_repos_tab(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &StoreState,
    repo_field: &mut TextFieldState,
    main_x: u64,
    card_w: u64,
) {
    sb.card(pal, main_x, 50, card_w, 194, RADIUS_LG);
    let inner_w = card_w.saturating_sub(24);
    draw_text(
        sb,
        main_x + 12,
        60,
        inner_w.saturating_sub(80),
        TYPE_BODY,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        "Signed HTTPS Repository Source",
    );
    sb.badge(
        "Verified",
        BadgeTone::Success,
        main_x + card_w.saturating_sub(82),
        58,
        70,
        20,
        pal,
    );
    draw_text(
        sb,
        main_x + 12,
        82,
        inner_w,
        TYPE_SMALL,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        "All package indexes & .rpkg payloads require Ed25519 trust verification.",
    );
    draw_persistent_text_input(
        sb,
        pal,
        repo_field,
        NODE_INPUT_REPO_URL,
        "RepoUrlInput",
        &state.repo_url,
        state.window_focused && state.focused_input == NODE_INPUT_REPO_URL,
        main_x + 12,
        106,
        inner_w,
        30,
    );
    sb.divider(pal, main_x + 12, 144, inner_w);

    // SwitchRow-style channel toggle row.
    let is_lan = state.ota_channel == "lan";
    let sw_rect = UiRect::new(main_x + 12, 152, inner_w, 40);
    sb.rounded_rect(
        sw_rect.x,
        sw_rect.y,
        sw_rect.w,
        sw_rect.h,
        RADIUS_SM,
        pal.bg_elevated,
    );
    sb.rounded_border(
        sw_rect.x,
        sw_rect.y,
        sw_rect.w,
        sw_rect.h,
        RADIUS_SM,
        1,
        pal.border_subtle,
    );
    draw_text(
        sb,
        sw_rect.x + 10,
        sw_rect.y + 5,
        sw_rect.w.saturating_sub(72),
        TYPE_SMALL,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_primary,
        if is_lan {
            "LAN Dev Channel"
        } else {
            "Public Release Channel"
        },
    );
    draw_text(
        sb,
        sw_rect.x + 10,
        sw_rect.y + 22,
        sw_rect.w.saturating_sub(72),
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        if is_lan {
            "Local signed OTA server (:8443)"
        } else {
            "Official Ed25519 signed GitHub releases"
        },
    );
    draw_switch(
        sb,
        sw_rect.right().saturating_sub(54),
        sw_rect.y + 8,
        is_lan,
        false,
        pal,
    );
    sb.push_node(
        NODE_BTN_CHANNEL_TOGGLE,
        "button",
        "ChannelToggle",
        if is_lan {
            "Channel: LAN Dev"
        } else {
            "Channel: Public"
        },
        &state.ota_channel,
        false,
        sw_rect.as_tuple(),
        &["click"],
    );

    sb.button(
        NODE_BTN_CHECK_OTA,
        "CheckOta",
        "Verify & Check OTA",
        ButtonStyle::Primary,
        main_x + 12,
        202,
        164,
        30,
        pal,
    );
}
