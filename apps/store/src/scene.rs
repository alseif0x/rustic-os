// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 semantic tree and 2D draw-command renderer for `/bin/store.elf`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
    WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
};

use crate::app::{
    DEFAULT_PUBLIC_REPO_URL, MAX_VISIBLE_ROWS, NODE_BTN_APPLY_UPGRADE, NODE_BTN_CANCEL_OTA,
    NODE_BTN_CHANNEL_TOGGLE, NODE_BTN_CHECK_OTA, NODE_BTN_CONFIRM_HEALTH, NODE_BTN_REBOOT_NOW,
    NODE_BTN_REFRESH, NODE_BTN_ROLLBACK_SLOT, NODE_BTN_SYS_UPGRADE, NODE_BTN_TAB_APPS,
    NODE_BTN_TAB_INSTALLED, NODE_BTN_TAB_REPOS, NODE_BTN_TAB_SYSTEM, NODE_HEADING,
    NODE_INPUT_REPO_URL, NODE_INPUT_UPGRADE_PATH, NODE_ROW_ACTION_BASE, NODE_ROW_LAUNCH_BASE,
    NODE_STATUS, PkgKind, StoreState, StoreTab,
};

const SIDEBAR_WIDE: u64 = 168;
const SIDEBAR_COMPACT: u64 = 132;

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 7) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
fn draw_text_input(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    id: u64,
    name: &str,
    value: &str,
    placeholder: &str,
    focused: bool,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) {
    sb.rounded_rect(x, y, w, h, 8, pal.bg_input);
    let (border, thick) = if focused {
        (pal.accent, 2)
    } else {
        (pal.border_subtle, 1)
    };
    sb.rounded_border(x, y, w, h, 8, thick, border);
    let shown = if value.is_empty() {
        fit_line(placeholder, w.saturating_sub(20))
    } else {
        fit_line(value, w.saturating_sub(20))
    };
    let fg = if value.is_empty() {
        pal.text_muted
    } else {
        pal.text_primary
    };
    sb.text_px(
        x + 10,
        center_text_y(y, h, 12),
        12,
        WEIGHT_REGULAR,
        FAMILY_MONO,
        fg,
        &shown,
    );
    sb.push_node(
        id,
        "text_input",
        name,
        "",
        value,
        focused,
        (x, y, w, h),
        &["focus", "click", "set_value", "submit"],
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
/// Aurora Forge v5 window chrome `(2, 36)` once.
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
    let cw = client_w.max(480);
    let ch = client_h.max(360);
    let pal = state.theme.palette();
    let sidebar_w = if cw >= 560 {
        SIDEBAR_WIDE
    } else {
        SIDEBAR_COMPACT
    };
    let main_x = sidebar_w + 12;
    let card_w = cw.saturating_sub(sidebar_w + 24);

    let mut sb = SceneBuilder::new();
    sb.window_bg(&pal, cw, ch);

    // Translucent-feel 168px Aurora Forge left sidebar.
    render_sidebar(&mut sb, &pal, state, sidebar_w, ch);

    // Top main header strip (Title + Refresh button).
    let area_w = cw.saturating_sub(sidebar_w);
    sb.fill_rect(sidebar_w, 0, area_w, 42, pal.bg_surface);
    sb.divider(&pal, sidebar_w, 41, area_w);

    let title_str = match state.tab {
        StoreTab::Apps => "Discover Packages",
        StoreTab::Installed => "Installed Apps",
        StoreTab::SystemAb => "System A/B & OTA",
        StoreTab::Repos => "Signed Repositories",
    };
    let refresh_w = 82u64;
    let refresh_x = cw.saturating_sub(refresh_w + 12);
    let heading_w = refresh_x.saturating_sub(main_x + 10).max(80);
    sb.text_px(
        main_x,
        12,
        15,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(title_str, heading_w),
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
        StoreTab::Apps => render_packages_tab(&mut sb, &pal, state, main_x, card_w, ch, false),
        StoreTab::Installed => render_packages_tab(&mut sb, &pal, state, main_x, card_w, ch, true),
        StoreTab::SystemAb => render_system_ab_tab(&mut sb, &pal, state, main_x, card_w),
        StoreTab::Repos => render_repos_tab(&mut sb, &pal, state, main_x, card_w),
    }

    // Bottom status bar inside main column.
    let status_y = ch.saturating_sub(24);
    sb.text_px(
        main_x,
        status_y + 2,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        if state.status_is_error {
            pal.danger
        } else {
            pal.text_secondary
        },
        &fit_line(&state.status_line, card_w),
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
    sb.icon(14, 13, 18, icon::STORE, pal.accent);
    sb.text_px(
        38,
        13,
        14,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        "App Store",
    );

    let item_w = sidebar_w.saturating_sub(20);
    sb.sidebar_item(
        NODE_BTN_TAB_APPS,
        "TabApps",
        icon::STORE,
        "Discover",
        state.tab == StoreTab::Apps,
        10,
        48,
        item_w,
        32,
        pal,
    );
    sb.sidebar_item(
        NODE_BTN_TAB_INSTALLED,
        "TabInstalled",
        icon::PACKAGE,
        "Installed",
        state.tab == StoreTab::Installed,
        10,
        86,
        item_w,
        32,
        pal,
    );
    sb.sidebar_item(
        NODE_BTN_TAB_SYSTEM,
        "TabSystem",
        icon::SHIELD_CHECK,
        "System A/B",
        state.tab == StoreTab::SystemAb,
        10,
        124,
        item_w,
        32,
        pal,
    );
    sb.sidebar_item(
        NODE_BTN_TAB_REPOS,
        "TabRepos",
        icon::REFRESH,
        "Repos",
        state.tab == StoreTab::Repos,
        10,
        162,
        item_w,
        32,
        pal,
    );

    if ch >= 290 {
        let foot_y = ch.saturating_sub(74);
        sb.divider(pal, 14, foot_y, sidebar_w.saturating_sub(28));
        let slot_label = format!("Slot {}", state.slots.active_slot);
        sb.badge(&slot_label, BadgeTone::Accent, 14, foot_y + 12, 62, 20, pal);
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
            sb.badge(health_label, health_tone, 82, foot_y + 12, 72, 20, pal);
        } else {
            sb.badge(health_label, health_tone, 14, foot_y + 38, 74, 20, pal);
        }
        let ver_str = format!("OS v{}", state.slots.os_version.trim_start_matches('v'));
        sb.text_px(
            14,
            foot_y + 42,
            11,
            WEIGHT_REGULAR,
            FAMILY_MONO,
            pal.text_muted,
            &fit_line(&ver_str, sidebar_w.saturating_sub(24)),
        );
    }
}

fn render_packages_tab(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &StoreState,
    main_x: u64,
    card_w: u64,
    ch: u64,
    installed_only: bool,
) {
    let list_y = if !installed_only {
        // Compact signed HTTPS repo URL bar card.
        sb.card(pal, main_x, 50, card_w, 52, 10);
        sb.text_px(
            main_x + 12,
            56,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_muted,
            "Ed25519 Signed Repository Index",
        );
        draw_text_input(
            sb,
            pal,
            NODE_INPUT_REPO_URL,
            "RepoUrlInput",
            &state.repo_url,
            DEFAULT_PUBLIC_REPO_URL,
            state.focused_input == NODE_INPUT_REPO_URL,
            main_x + 12,
            72,
            card_w.saturating_sub(24),
            24,
        );
        110u64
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
    let max_scroll = total_matching.saturating_sub(MAX_VISIBLE_ROWS);
    let scroll = state.list_scroll.min(max_scroll);
    let filtered: Vec<(usize, &_)> = all_filtered
        .into_iter()
        .skip(scroll)
        .take(MAX_VISIBLE_ROWS)
        .collect();

    let list_h = ch.saturating_sub(list_y + 32).max(120);
    sb.card(pal, main_x, list_y, card_w, list_h, 10);
    let hdr = if installed_only {
        format!("Installed Packages ({total_matching})")
    } else {
        format!("Packages ({}) — Ed25519 + CoW Atomic", state.items.len())
    };
    sb.text_px(
        main_x + 12,
        list_y + 9,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&hdr, card_w.saturating_sub(24)),
    );
    sb.divider(pal, main_x + 1, list_y + 30, card_w.saturating_sub(2));

    if filtered.is_empty() {
        let empty_msg = if installed_only {
            "No installed packages yet. Switch to Discover to install apps."
        } else {
            "No signed packages found yet. Click Refresh or place .rpkg in /packages."
        };
        sb.text_px(
            main_x + 14,
            list_y + 44,
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(empty_msg, card_w.saturating_sub(28)),
        );
        return;
    }

    for (slot, (orig_idx, item)) in filtered.into_iter().enumerate() {
        let ry = list_y + 38 + (slot as u64) * 42;
        if ry + 36 > list_y + list_h {
            break;
        }
        let rx = main_x + 10;
        let rw = card_w.saturating_sub(20);
        sb.rounded_rect(rx, ry, rw, 36, 8, pal.bg_elevated);
        sb.icon(rx + 10, ry + 10, 16, icon::PACKAGE, pal.accent);

        let (badge_lbl, badge_tone, btn_lbl, btn_style) = match item.kind {
            PkgKind::Installed => (
                "Installed",
                BadgeTone::Success,
                "Rollback",
                ButtonStyle::Warning,
            ),
            PkgKind::RepoAvailable => {
                ("Verified", BadgeTone::Info, "Install", ButtonStyle::Primary)
            }
            PkgKind::LocalArchive => ("Local", BadgeTone::Accent, "Install", ButtonStyle::Primary),
        };
        let has_launch = item.kind == PkgKind::Installed && item.launch_exec.is_some();
        let action_w = 84u64;
        let launch_w = 72u64;
        let badge_w = 66u64;
        let right_reserved = action_w + badge_w + 26 + if has_launch { launch_w + 8 } else { 0 };
        let size_str = if item.size_bytes >= 1024 {
            format!(" ({} KiB)", item.size_bytes.div_ceil(1024))
        } else if item.size_bytes > 0 {
            format!(" ({} B)", item.size_bytes)
        } else {
            String::new()
        };
        let title = format!("{} v{}{size_str}", item.name, item.version);
        sb.text_px(
            rx + 32,
            center_text_y(ry, 36, 13),
            13,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&title, rw.saturating_sub(right_reserved + 34)),
        );

        let bx = rx + rw.saturating_sub(action_w + 6);
        let badge_x = if has_launch {
            bx.saturating_sub(launch_w + badge_w + 14)
        } else {
            bx.saturating_sub(badge_w + 8)
        };
        if rw > right_reserved + 80 {
            sb.badge(badge_lbl, badge_tone, badge_x, ry + 8, badge_w, 20, pal);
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
                ry + 5,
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
            ry + 5,
            action_w,
            26,
            pal,
        );
        set_last_node_value(sb, item.source.clone());
    }
}

fn render_system_ab_tab(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &StoreState,
    main_x: u64,
    card_w: u64,
) {
    // Card 1: Atomic A/B System Slots & ESP Boot Partition (y=50..176).
    sb.card(pal, main_x, 50, card_w, 126, 10);
    let inner_w = card_w.saturating_sub(24);
    sb.text_px(
        main_x + 12,
        58,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("Atomic A/B System Slots", inner_w.saturating_sub(148)),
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
    sb.text_px(
        main_x + 12,
        82,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(
            &format!(
                "Active Slot: {} | OS: {} | Pending: {}",
                state.slots.active_slot, state.slots.active_version, state.slots.pending_slot
            ),
            inner_w,
        ),
    );
    sb.text_px(
        main_x + 12,
        99,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        if state.slots.health_confirmed {
            pal.success
        } else {
            pal.warning
        },
        &fit_line(
            &format!("Health: {} (seq={})", health_str, state.slots.upgrade_seq),
            inner_w,
        ),
    );
    let esp_line = if state.slots.esp_mounted {
        "ESP Boot Partition: Mounted (/boot/esp)"
    } else {
        "ESP Boot Partition: Not mounted (Live RAM)"
    };
    sb.text_px(
        main_x + 12,
        116,
        12,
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
    sb.text_px(
        main_x + 12,
        133,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_primary,
        &boot_line,
    );
    sb.text_px(
        main_x + 12,
        150,
        11,
        WEIGHT_REGULAR,
        FAMILY_MONO,
        pal.text_muted,
        &fit_line(
            &format!("Rollback CoW Snapshot: {}", state.slots.rollback_snapshot),
            inner_w,
        ),
    );

    // Card 2: Signed System Update & HTTPS OTA Controls (y=180..338).
    sb.card(pal, main_x, 180, card_w, 158, 10);
    let ch_btn_w = 112u64;
    let ch_btn_x = main_x + card_w.saturating_sub(ch_btn_w + 12);
    let is_lan = state.ota_channel == "lan";
    sb.text_px(
        main_x + 12,
        190,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(
            "System Update & HTTPS OTA",
            inner_w.saturating_sub(ch_btn_w + 8),
        ),
    );
    sb.button(
        NODE_BTN_CHANNEL_TOGGLE,
        "ChannelToggle",
        if is_lan { "LAN Dev" } else { "Public" },
        if is_lan {
            ButtonStyle::Warning
        } else {
            ButtonStyle::Secondary
        },
        ch_btn_x,
        186,
        ch_btn_w,
        22,
        pal,
    );
    set_last_node_value(sb, state.ota_channel.clone());

    draw_text_input(
        sb,
        pal,
        NODE_INPUT_UPGRADE_PATH,
        "UpgradePathInput",
        &state.upgrade_path,
        "/packages/sys-update.rpkg",
        state.focused_input == NODE_INPUT_UPGRADE_PATH,
        main_x + 12,
        214,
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
        sb.text_px(
            main_x + 12,
            282,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&prog_label, bar_w),
        );
        sb.progress_bar(
            state.ota_job.bar_percent(),
            main_x + 12,
            298,
            bar_w,
            10,
            pal,
        );
        sb.button(
            NODE_BTN_CANCEL_OTA,
            "CancelOta",
            "Cancel",
            ButtonStyle::Danger,
            main_x + 12 + bar_w + gap,
            282,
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
            282,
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
            282,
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
            282,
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
            282,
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
            282,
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
    sb.text_px(
        main_x + 12,
        320,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        if state.ota_job.active {
            pal.accent
        } else if show_reboot {
            pal.warning
        } else {
            pal.text_muted
        },
        &fit_line(&ota_hint, inner_w),
    );
}

fn render_repos_tab(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &StoreState,
    main_x: u64,
    card_w: u64,
) {
    sb.card(pal, main_x, 50, card_w, 168, 10);
    let inner_w = card_w.saturating_sub(24);
    sb.text_px(
        main_x + 12,
        60,
        13,
        WEIGHT_BOLD,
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
    sb.text_px(
        main_x + 12,
        84,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        "All package indexes & .rpkg payloads require Ed25519 trust verification.",
    );
    draw_text_input(
        sb,
        pal,
        NODE_INPUT_REPO_URL,
        "RepoUrlInput",
        &state.repo_url,
        DEFAULT_PUBLIC_REPO_URL,
        state.focused_input == NODE_INPUT_REPO_URL,
        main_x + 12,
        110,
        inner_w,
        28,
    );
    sb.button(
        NODE_BTN_CHECK_OTA,
        "CheckOta",
        "Verify & Check OTA",
        ButtonStyle::Primary,
        main_x + 12,
        152,
        164,
        30,
        pal,
    );
    let is_lan = state.ota_channel == "lan";
    sb.button(
        NODE_BTN_CHANNEL_TOGGLE,
        "ChannelToggle",
        if is_lan {
            "Channel: LAN Dev"
        } else {
            "Channel: Public"
        },
        if is_lan {
            ButtonStyle::Warning
        } else {
            ButtonStyle::Secondary
        },
        main_x + 184,
        152,
        148,
        30,
        pal,
    );
    set_last_node_value(sb, state.ota_channel.clone());
}
