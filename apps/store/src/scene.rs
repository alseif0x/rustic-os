// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and 2D draw-command renderer for `/bin/store.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    MAX_VISIBLE_ROWS, NODE_BTN_APPLY_UPGRADE, NODE_BTN_CHECK_OTA, NODE_BTN_CONFIRM_HEALTH,
    NODE_BTN_REFRESH, NODE_BTN_ROLLBACK_SLOT, NODE_BTN_SYS_UPGRADE, NODE_BTN_TAB_APPS,
    NODE_BTN_TAB_SYSTEM, NODE_HEADING, NODE_INPUT_REPO_URL, NODE_INPUT_UPGRADE_PATH,
    NODE_ROW_ACTION_BASE, NODE_ROW_LAUNCH_BASE, NODE_STATUS, NODE_WINDOW, PkgKind, StoreState,
    StoreTab,
};

struct Palette {
    bg: u64,
    card: u64,
    row: u64,
    border: u64,
    accent: u64,
    active: u64,
    warn: u64,
    danger: u64,
    input: u64,
    text: u64,
    muted: u64,
    btn_text: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF2_F5FA,
            card: 0xFFFF_FFFF,
            row: 0xFFF7_FAFD,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            active: 0xFF1F_8A5B,
            warn: 0xFFA6_6A1E,
            danger: 0xFFC5_3030,
            input: 0xFFFF_FFFF,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            btn_text: 0xFFFF_FFFF,
        }
    } else {
        Palette {
            bg: 0xFF0E_1622,
            card: 0xFF16_2232,
            row: 0xFF1C_2A3E,
            border: 0xFF2E_4663,
            accent: 0xFF2D_74C4,
            active: 0xFF24_8256,
            warn: 0xFFA6_6A1E,
            danger: 0xFFB8_3B4A,
            input: 0xFF0A_1018,
            text: 0xFFEA_F2FB,
            muted: 0xFF8F_A8C4,
            btn_text: 0xFFFF_FFFF,
        }
    }
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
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
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(color)),
    ])
}

fn cmd_text(x: u64, y: u64, color: u64, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

fn cmd_text_scaled(x: u64, y: u64, color: u64, scale: u64, text: &str) -> Value {
    Value::Map(vec![
        (
            String::from("kind"),
            Value::Str(String::from("text_scaled")),
        ),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("scale"), Value::U64(scale)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

pub fn build_scene(state: &StoreState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(600);
    let ch = h.saturating_sub(28).max(400);
    let pal = palette_for(&state.theme);
    let pad = 16u64;
    let card_w = cw.saturating_sub(pad * 2);

    let mut nodes = Vec::new();
    let mut children = Vec::new();
    let mut cmds = vec![cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg)];

    // Top bar: 2x AA Scaled Title + Tabs + Refresh
    cmds.push(cmd_rect("fill_rect", 0, 0, cw, 46, pal.card));
    cmds.push(cmd_rect("fill_rect", 0, 45, cw, 1, pal.border));
    cmds.push(cmd_text_scaled(pad, 7, pal.text, 2, "App Store"));
    children.push(NODE_HEADING);
    nodes.push(node(
        NODE_HEADING,
        "heading",
        "StoreHeading",
        "RusticOS App Store",
        "",
        false,
        (pad, 6, 160, 32),
        &[],
        &[],
    ));

    let tab_apps_col = if state.tab == StoreTab::Apps {
        pal.active
    } else {
        pal.accent
    };
    let tab_sys_col = if state.tab == StoreTab::SystemAb {
        pal.active
    } else {
        pal.accent
    };

    children.push(NODE_BTN_TAB_APPS);
    nodes.push(node(
        NODE_BTN_TAB_APPS,
        "button",
        "TabApps",
        "Apps & Repo",
        "",
        false,
        (196, 8, 126, 28),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", 196, 8, 126, 28, tab_apps_col));
    cmds.push(cmd_rect("border", 196, 8, 126, 28, pal.border));
    cmds.push(cmd_text(210, 14, pal.btn_text, "Apps & Repo"));

    children.push(NODE_BTN_TAB_SYSTEM);
    nodes.push(node(
        NODE_BTN_TAB_SYSTEM,
        "button",
        "TabSystem",
        "System A/B",
        "",
        false,
        (330, 8, 118, 28),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", 330, 8, 118, 28, tab_sys_col));
    cmds.push(cmd_rect("border", 330, 8, 118, 28, pal.border));
    cmds.push(cmd_text(344, 14, pal.btn_text, "System A/B"));

    let refresh_x = cw.saturating_sub(114);
    children.push(NODE_BTN_REFRESH);
    nodes.push(node(
        NODE_BTN_REFRESH,
        "button",
        "RefreshStore",
        "Refresh",
        "",
        false,
        (refresh_x, 8, 98, 28),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", refresh_x, 8, 98, 28, pal.accent));
    cmds.push(cmd_rect("border", refresh_x, 8, 98, 28, pal.border));
    cmds.push(cmd_text(refresh_x + 18, 14, pal.btn_text, "Refresh"));

    match state.tab {
        StoreTab::Apps => {
            // Signed HTTPS Repo bar
            cmds.push(cmd_rect("fill_rect", pad, 56, card_w, 64, pal.card));
            cmds.push(cmd_rect("border", pad, 56, card_w, 64, pal.border));
            cmds.push(cmd_text(
                pad + 12,
                64,
                pal.muted,
                "Signed Ed25519 HTTPS Repository Index (or local /packages/*.rpkg):",
            ));
            let repo_in_w = card_w.saturating_sub(24);
            let repo_focused = state.focused_input == NODE_INPUT_REPO_URL;
            children.push(NODE_INPUT_REPO_URL);
            nodes.push(node(
                NODE_INPUT_REPO_URL,
                "text_input",
                "RepoUrlInput",
                "",
                &state.repo_url,
                repo_focused,
                (pad + 12, 84, repo_in_w, 26),
                &["focus", "set_value", "submit"],
                &[],
            ));
            cmds.push(cmd_rect(
                "fill_rect",
                pad + 12,
                84,
                repo_in_w,
                26,
                pal.input,
            ));
            cmds.push(cmd_rect(
                "border",
                pad + 12,
                84,
                repo_in_w,
                26,
                if repo_focused { pal.accent } else { pal.border },
            ));
            cmds.push(cmd_text(
                pad + 20,
                90,
                pal.text,
                &fit_line(&state.repo_url, repo_in_w.saturating_sub(16)),
            ));

            // Package list card
            let list_y = 132u64;
            let list_h = ch.saturating_sub(list_y + 42).max(160);
            cmds.push(cmd_rect("fill_rect", pad, list_y, card_w, list_h, pal.card));
            cmds.push(cmd_rect("border", pad, list_y, card_w, list_h, pal.border));
            cmds.push(cmd_text(
                pad + 12,
                list_y + 10,
                pal.text,
                &format!(
                    "Packages ({}) — Ed25519 Verified + CoW Atomic Rollback",
                    state.items.len()
                ),
            ));
            cmds.push(cmd_rect(
                "fill_rect",
                pad,
                list_y + 30,
                card_w,
                1,
                pal.border,
            ));

            if state.items.is_empty() {
                cmds.push(cmd_text(
                    pad + 14,
                    list_y + 46,
                    pal.muted,
                    "No signed packages found yet. Click Refresh or place .rpkg in /packages.",
                ));
            } else {
                for (idx, item) in state.items.iter().take(MAX_VISIBLE_ROWS).enumerate() {
                    let ry = list_y + 38 + (idx as u64) * 38;
                    if ry + 34 > list_y + list_h {
                        break;
                    }
                    let rw = card_w.saturating_sub(24);
                    cmds.push(cmd_rect("fill_rect", pad + 12, ry, rw, 32, pal.row));
                    cmds.push(cmd_rect("border", pad + 12, ry, rw, 32, pal.border));

                    let (tag, btn_label, btn_col) = match item.kind {
                        PkgKind::Installed => ("Installed", "Rollback", pal.warn),
                        PkgKind::RepoAvailable => ("HTTPS Repo", "Install", pal.active),
                        PkgKind::LocalArchive => ("Local .rpkg", "Install", pal.active),
                    };
                    let size_suffix = if item.size_bytes >= 1024 {
                        format!("  ({} KiB)", item.size_bytes.div_ceil(1024))
                    } else if item.size_bytes > 0 {
                        format!("  ({} B)", item.size_bytes)
                    } else {
                        String::new()
                    };
                    let has_launch = item.kind == PkgKind::Installed && item.launch_exec.is_some();
                    let reserved_right = if has_launch { 206 } else { 126 };
                    let info = format!("{} v{}  [{}]{size_suffix}", item.name, item.version, tag);
                    cmds.push(cmd_text(
                        pad + 20,
                        ry + 8,
                        pal.text,
                        &fit_line(&info, rw.saturating_sub(reserved_right)),
                    ));

                    let bx = pad + 12 + rw.saturating_sub(104);
                    if let Some(ref exec_path) = item.launch_exec
                        && item.kind == PkgKind::Installed
                    {
                        let lx = bx.saturating_sub(86);
                        let launch_id = NODE_ROW_LAUNCH_BASE + idx as u64;
                        children.push(launch_id);
                        nodes.push(node(
                            launch_id,
                            "button",
                            &format!("PkgLaunch_{}", item.name),
                            "Launch",
                            exec_path,
                            false,
                            (lx, ry + 3, 80, 26),
                            &["focus", "click"],
                            &[],
                        ));
                        cmds.push(cmd_rect("fill_rect", lx, ry + 3, 80, 26, pal.active));
                        cmds.push(cmd_rect("border", lx, ry + 3, 80, 26, pal.border));
                        cmds.push(cmd_text(lx + 16, ry + 8, pal.btn_text, "Launch"));
                    }

                    let btn_id = NODE_ROW_ACTION_BASE + idx as u64;
                    children.push(btn_id);
                    nodes.push(node(
                        btn_id,
                        "button",
                        &format!("PkgAction_{}", item.name),
                        btn_label,
                        &item.source,
                        false,
                        (bx, ry + 3, 98, 26),
                        &["focus", "click"],
                        &[],
                    ));
                    cmds.push(cmd_rect("fill_rect", bx, ry + 3, 98, 26, btn_col));
                    cmds.push(cmd_rect("border", bx, ry + 3, 98, 26, pal.border));
                    cmds.push(cmd_text(bx + 14, ry + 8, pal.btn_text, btn_label));
                }
            }
        }
        StoreTab::SystemAb => {
            // A/B System Slots & ESP Boot Partition card (y=54..194)
            cmds.push(cmd_rect("fill_rect", pad, 54, card_w, 140, pal.card));
            cmds.push(cmd_rect("border", pad, 54, card_w, 140, pal.border));
            cmds.push(cmd_text(
                pad + 14,
                62,
                pal.text,
                "Atomic A/B System Slots (RusticFS CoW + Ed25519 Verified)",
            ));
            let health_str = if state.slots.health_confirmed {
                "HEALTHY (confirmed)"
            } else {
                "PENDING HEALTH CONFIRMATION"
            };
            cmds.push(cmd_text(
                pad + 14,
                82,
                pal.text,
                &fit_line(
                    &format!(
                        "Active Slot: {}   |   OS Version: {}   |   Pending: {}",
                        state.slots.active_slot,
                        state.slots.active_version,
                        state.slots.pending_slot
                    ),
                    card_w.saturating_sub(28),
                ),
            ));
            cmds.push(cmd_text(
                pad + 14,
                102,
                if state.slots.health_confirmed {
                    pal.active
                } else {
                    pal.warn
                },
                &fit_line(
                    &format!(
                        "Health Status: {}   (upgrade_seq={})",
                        health_str, state.slots.upgrade_seq
                    ),
                    card_w.saturating_sub(28),
                ),
            ));
            let esp_line = if state.slots.esp_mounted {
                "ESP Boot Partition: Mounted (/boot/esp)"
            } else {
                "ESP Boot Partition: Not mounted (Live RAM)"
            };
            cmds.push(cmd_text(
                pad + 14,
                122,
                if state.slots.esp_mounted {
                    pal.active
                } else {
                    pal.muted
                },
                &fit_line(esp_line, card_w.saturating_sub(28)),
            ));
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
            let boot_line = if state.slots.update_available
                && !state.slots.available_version.is_empty()
            {
                format!(
                    "Boot Slot: {boot_active} (Healthy: {boot_healthy}) | OS: {os_label} | OTA: v{}",
                    state.slots.available_version
                )
            } else {
                format!("Boot Slot: {boot_active} (Healthy: {boot_healthy}) | OS: {os_label}")
            };
            cmds.push(cmd_text(
                pad + 14,
                142,
                pal.text,
                &fit_line(&boot_line, card_w.saturating_sub(28)),
            ));
            cmds.push(cmd_text(
                pad + 14,
                162,
                pal.muted,
                &fit_line(
                    &format!("Rollback CoW Snapshot: {}", state.slots.rollback_snapshot),
                    card_w.saturating_sub(28),
                ),
            ));

            // Upgrade & OTA Controls Card (y=204..360)
            cmds.push(cmd_rect("fill_rect", pad, 204, card_w, 156, pal.card));
            cmds.push(cmd_rect("border", pad, 204, card_w, 156, pal.border));
            cmds.push(cmd_text(
                pad + 14,
                212,
                pal.text,
                "Apply Signed System Update (.rpkg local or HTTPS OTA):",
            ));
            let up_in_w = card_w.saturating_sub(28);
            let up_focused = state.focused_input == NODE_INPUT_UPGRADE_PATH;
            children.push(NODE_INPUT_UPGRADE_PATH);
            nodes.push(node(
                NODE_INPUT_UPGRADE_PATH,
                "text_input",
                "UpgradePathInput",
                "",
                &state.upgrade_path,
                up_focused,
                (pad + 14, 234, up_in_w, 26),
                &["focus", "set_value", "submit"],
                &[],
            ));
            cmds.push(cmd_rect("fill_rect", pad + 14, 234, up_in_w, 26, pal.input));
            cmds.push(cmd_rect(
                "border",
                pad + 14,
                234,
                up_in_w,
                26,
                if up_focused { pal.accent } else { pal.border },
            ));
            cmds.push(cmd_text(
                pad + 22,
                240,
                pal.text,
                &fit_line(&state.upgrade_path, up_in_w.saturating_sub(16)),
            ));

            // Row 1: Local A/B Upgrade, Confirm Health, Rollback Slot (y=272..302)
            children.push(NODE_BTN_APPLY_UPGRADE);
            nodes.push(node(
                NODE_BTN_APPLY_UPGRADE,
                "button",
                "ApplyUpgrade",
                "Apply A/B Upgrade",
                "",
                false,
                (pad + 14, 272, 174, 30),
                &["focus", "click"],
                &[],
            ));
            cmds.push(cmd_rect("fill_rect", pad + 14, 272, 174, 30, pal.active));
            cmds.push(cmd_rect("border", pad + 14, 272, 174, 30, pal.border));
            cmds.push(cmd_text(pad + 32, 279, pal.btn_text, "Apply A/B Upgrade"));

            children.push(NODE_BTN_CONFIRM_HEALTH);
            nodes.push(node(
                NODE_BTN_CONFIRM_HEALTH,
                "button",
                "ConfirmHealth",
                "Confirm Healthy",
                "",
                false,
                (pad + 198, 272, 152, 30),
                &["focus", "click"],
                &[],
            ));
            cmds.push(cmd_rect("fill_rect", pad + 198, 272, 152, 30, pal.accent));
            cmds.push(cmd_rect("border", pad + 198, 272, 152, 30, pal.border));
            cmds.push(cmd_text(pad + 214, 279, pal.btn_text, "Confirm Healthy"));

            children.push(NODE_BTN_ROLLBACK_SLOT);
            nodes.push(node(
                NODE_BTN_ROLLBACK_SLOT,
                "button",
                "RollbackSlot",
                "Rollback Slot",
                "",
                false,
                (pad + 360, 272, 142, 30),
                &["focus", "click"],
                &[],
            ));
            cmds.push(cmd_rect("fill_rect", pad + 360, 272, 142, 30, pal.danger));
            cmds.push(cmd_rect("border", pad + 360, 272, 142, 30, pal.border));
            cmds.push(cmd_text(pad + 378, 279, pal.btn_text, "Rollback Slot"));

            // Row 2: HTTPS OTA Check & Install (y=314..344)
            children.push(NODE_BTN_CHECK_OTA);
            nodes.push(node(
                NODE_BTN_CHECK_OTA,
                "button",
                "CheckOta",
                "Check OTA",
                "",
                false,
                (pad + 14, 314, 136, 30),
                &["focus", "click"],
                &[],
            ));
            cmds.push(cmd_rect("fill_rect", pad + 14, 314, 136, 30, pal.accent));
            cmds.push(cmd_rect("border", pad + 14, 314, 136, 30, pal.border));
            cmds.push(cmd_text(pad + 46, 321, pal.btn_text, "Check OTA"));

            children.push(NODE_BTN_SYS_UPGRADE);
            nodes.push(node(
                NODE_BTN_SYS_UPGRADE,
                "button",
                "InstallOta",
                "Install OTA",
                "",
                false,
                (pad + 162, 314, 144, 30),
                &["focus", "click"],
                &[],
            ));
            cmds.push(cmd_rect(
                "fill_rect",
                pad + 162,
                314,
                144,
                30,
                if state.slots.update_available {
                    pal.active
                } else {
                    pal.warn
                },
            ));
            cmds.push(cmd_rect("border", pad + 162, 314, 144, 30, pal.border));
            cmds.push(cmd_text(pad + 190, 321, pal.btn_text, "Install OTA"));

            let ota_hint =
                if state.slots.update_available && !state.slots.available_version.is_empty() {
                    format!("Update ready: v{}", state.slots.available_version)
                } else {
                    format!("Repo: {}", state.repo_url)
                };
            cmds.push(cmd_text(
                pad + 318,
                321,
                pal.muted,
                &fit_line(&ota_hint, card_w.saturating_sub(332)),
            ));
        }
    }

    // Bottom status bar
    let status_y = ch.saturating_sub(28);
    children.push(NODE_STATUS);
    nodes.push(node(
        NODE_STATUS,
        "label",
        "StoreStatus",
        &state.status_line,
        "",
        false,
        (pad, status_y, card_w, 20),
        &[],
        &[],
    ));
    cmds.push(cmd_text(
        pad,
        status_y,
        if state.status_is_error {
            pal.danger
        } else {
            pal.muted
        },
        &fit_line(&state.status_line, card_w),
    ));

    let mut all_nodes = Vec::with_capacity(nodes.len() + 1);
    all_nodes.push(node(
        NODE_WINDOW,
        "window",
        "RusticOS App Store",
        "",
        "",
        false,
        (0, 0, cw, ch),
        &[],
        &children,
    ));
    all_nodes.extend(nodes);
    (all_nodes, cmds)
}
