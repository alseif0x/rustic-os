// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 layout shell, 200px stepper sidebar, and scene helpers for the
//! 7-step RusticOS Installer GUI.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD, WEIGHT_MEDIUM,
        WEIGHT_REGULAR, center_text_y, icon,
    },
};

use crate::{
    app::{
        NODE_BTN_BACK, NODE_BTN_NEXT, NODE_BTN_TRY_LIVE, NODE_HEADING, NODE_STATUS, WizardState,
    },
    i18n::{step_labels, tr},
    scene_network::render_step_network,
    scene_steps::{
        render_step_disk_account, render_step_hardware_apps, render_step_keyboard_theme,
        render_step_language, render_step_summary_install, render_step_timezone,
    },
};

pub(crate) const NODE_LIVE_BANNER: u64 = 3;

pub(crate) fn fit_line(text: &str, max_px: u64, px_size: u16) -> String {
    let char_w = ((u64::from(px_size) * 58) / 100).max(6);
    let max_chars = (max_px / char_w) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_input(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    id: u64,
    name: &str,
    display_val: &str,
    raw_val: &str,
    is_placeholder: bool,
    focused: bool,
    bounds: (u64, u64, u64, u64),
) {
    let (x, y, w, h) = bounds;
    sb.rounded_rect(x, y, w, h, 8, pal.bg_input);
    let (border, thick) = if focused {
        (pal.accent, 2)
    } else {
        (pal.border_subtle, 1)
    };
    sb.rounded_border(x, y, w, h, 8, thick, border);
    let fg = if is_placeholder {
        pal.text_muted
    } else {
        pal.text_primary
    };
    let shown = fit_line(display_val, w.saturating_sub(20), 13);
    sb.text_px(
        x + 10,
        center_text_y(y, h, 13),
        13,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        fg,
        &shown,
    );
    sb.push_node(
        id,
        "text_input",
        name,
        "",
        raw_val,
        focused,
        bounds,
        &["focus", "click", "set_value", "submit"],
    );
}

/// Builds `(nodes, draw_cmds)` for the current wizard step and window dimensions.
pub fn build_scene(state: &WizardState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(700);
    let ch = h.saturating_sub(28).max(460);
    let sidebar_w = 200u64;
    let main_x = sidebar_w + 18;
    let main_w = cw.saturating_sub(main_x + 18);
    let lang = state.lang;
    let dark = !state.theme.eq_ignore_ascii_case("light");
    let pal = ThemePalette::for_theme(dark, state.shell_theme.accent);

    let mut sb = SceneBuilder::new();
    sb.window_bg(&pal, cw, ch);

    // Translucent-feel 200px left stepper sidebar with vector icons & check badges.
    sb.sidebar(&pal, sidebar_w, ch);
    sb.icon(16, 16, 20, icon::INSTALLER, pal.accent);
    sb.text_px(
        42,
        16,
        14,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        "RusticOS Setup",
    );
    sb.text_px(
        42,
        35,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        tr(lang, "Asistente UEFI", "UEFI Installer"),
    );
    sb.divider(&pal, 14, 56, sidebar_w.saturating_sub(28));

    let labels = step_labels(lang);
    for (idx, raw_label) in labels.iter().enumerate() {
        let sy = 68 + (idx as u64) * 42;
        let is_cur = idx == state.step;
        let is_done = idx < state.step || state.install_state == "done";

        if is_cur {
            sb.rounded_rect(10, sy, sidebar_w - 20, 34, 9, pal.accent_soft);
            sb.rounded_border(10, sy, sidebar_w - 20, 34, 9, 1, pal.accent);
        }

        // Circular step badge (22x22): check icon when done, solid accent when active.
        let bx = 18u64;
        let by = sy + 6;
        if is_done && !is_cur {
            sb.rounded_rect(bx, by, 22, 22, 11, pal.success_soft);
            sb.rounded_border(bx, by, 22, 22, 11, 1, pal.success);
            sb.icon(bx + 5, by + 5, 12, icon::CHECK, pal.success);
        } else if is_cur {
            sb.rounded_rect(bx, by, 22, 22, 11, pal.accent);
            sb.text_px(
                bx + 7,
                center_text_y(by, 22, 11),
                11,
                WEIGHT_BOLD,
                FAMILY_SANS,
                pal.text_on_accent,
                &format!("{}", idx + 1),
            );
        } else {
            sb.rounded_rect(bx, by, 22, 22, 11, pal.bg_elevated);
            sb.rounded_border(bx, by, 22, 22, 11, 1, pal.border_subtle);
            sb.text_px(
                bx + 7,
                center_text_y(by, 22, 11),
                11,
                WEIGHT_MEDIUM,
                FAMILY_SANS,
                pal.text_muted,
                &format!("{}", idx + 1),
            );
        }

        // Strip leading "N. " since the circular badge already displays the step number.
        let clean_lbl = raw_label
            .split_once(". ")
            .map_or(*raw_label, |(_, rest)| rest);
        let lbl_fit = fit_line(clean_lbl, sidebar_w.saturating_sub(56), 12);
        let fg = if is_cur {
            pal.text_primary
        } else if is_done {
            pal.text_secondary
        } else {
            pal.text_muted
        };
        sb.text_px(
            48,
            center_text_y(sy, 34, 12),
            12,
            if is_cur { WEIGHT_BOLD } else { WEIGHT_MEDIUM },
            FAMILY_SANS,
            fg,
            &lbl_fit,
        );
    }

    // Step header.
    let step_title = labels[state.step.min(6)];
    sb.text_px(
        main_x,
        14,
        18,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        step_title,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "StepHeading",
        step_title,
        "",
        false,
        (main_x, 12, main_w, 26),
        &[],
    );

    // Step body.
    match state.step {
        0 => render_step_language(&mut sb, &pal, state, main_x, main_w),
        1 => render_step_keyboard_theme(&mut sb, &pal, state, main_x, main_w),
        2 => render_step_timezone(&mut sb, &pal, state, main_x, main_w),
        3 => render_step_network(&mut sb, &pal, state, main_x, main_w),
        4 => render_step_hardware_apps(&mut sb, &pal, state, main_x, main_w),
        5 => render_step_disk_account(&mut sb, &pal, state, main_x, main_w),
        _ => render_step_summary_install(&mut sb, &pal, state, main_x, main_w),
    }

    // Footer status line + action buttons (strictly below y=366 even at 700x460).
    let footer_y = ch.saturating_sub(50);
    let status_y = footer_y.saturating_sub(28);
    sb.divider(&pal, main_x, footer_y.saturating_sub(8), main_w);
    let status_fit = fit_line(&state.status_line, main_w, 12);
    sb.text_px(
        main_x,
        status_y,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &status_fit,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "StatusLine",
        &state.status_line,
        "",
        false,
        (main_x, status_y, main_w, 18),
        &[],
    );

    let running = state.install_state == "running";
    if !running && state.install_state != "done" {
        sb.button(
            NODE_BTN_TRY_LIVE,
            "TryLive",
            tr(lang, "Probar Live", "Try Live"),
            ButtonStyle::Ghost,
            main_x,
            footer_y,
            126,
            34,
            &pal,
        );
    }

    if state.step > 0 && !running && state.install_state != "done" {
        sb.button(
            NODE_BTN_BACK,
            "Back",
            tr(lang, "< Atras", "< Back"),
            ButtonStyle::Secondary,
            cw.saturating_sub(268),
            footer_y,
            114,
            34,
            &pal,
        );
    }
    if state.step < 6 && !running {
        sb.button(
            NODE_BTN_NEXT,
            "Next",
            tr(lang, "Siguiente >", "Next >"),
            ButtonStyle::Primary,
            cw.saturating_sub(144),
            footer_y,
            126,
            34,
            &pal,
        );
    }

    sb.finish("RusticOS Installer", cw, ch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::NODE_WINDOW;
    use crate::i18n::{Lang, live_mode_banner};

    fn node_bounds(n: &Value) -> (u64, u64, u64, u64) {
        (
            n.get("x").and_then(Value::as_u64).unwrap_or(0),
            n.get("y").and_then(Value::as_u64).unwrap_or(0),
            n.get("w").and_then(Value::as_u64).unwrap_or(0),
            n.get("h").and_then(Value::as_u64).unwrap_or(0),
        )
    }

    fn rects_overlap(a: (u64, u64, u64, u64), b: (u64, u64, u64, u64)) -> bool {
        let ax2 = a.0 + a.2;
        let ay2 = a.1 + a.3;
        let bx2 = b.0 + b.2;
        let by2 = b.1 + b.3;
        a.0 < bx2 && b.0 < ax2 && a.1 < by2 && b.1 < ay2
    }

    #[test]
    fn step0_live_mode_banner_is_bilingual_and_non_overlapping_across_sizes() {
        for (w, h) in [(860u64, 560u64), (700, 460)] {
            for lang in [Lang::Es, Lang::En] {
                let state = WizardState {
                    step: 0,
                    lang,
                    ..WizardState::default()
                };
                let (nodes, cmds) = build_scene(&state, w, h);

                assert!(
                    cmds.len() < 160,
                    "step 0 cmds should stay concise (<160), got {}",
                    cmds.len()
                );

                // Every child semantic node on Step 0 must be pairwise disjoint (zero overlap).
                let children: Vec<&Value> = nodes
                    .iter()
                    .filter(|n| n.get("id").and_then(Value::as_u64) != Some(NODE_WINDOW))
                    .collect();
                for i in 0..children.len() {
                    let bi = node_bounds(children[i]);
                    for j in (i + 1)..children.len() {
                        let bj = node_bounds(children[j]);
                        assert!(
                            !rects_overlap(bi, bj),
                            "nodes {:?} ({bi:?}) and {:?} ({bj:?}) overlap at {w}x{h} ({lang:?})",
                            children[i].get("name"),
                            children[j].get("name"),
                        );
                    }
                }

                // Live Mode banner text must appear untruncated in draw commands and semantic tree.
                let (title, line1, line2) = live_mode_banner(lang);
                let text_cmds: Vec<&str> = cmds
                    .iter()
                    .filter(|c| {
                        matches!(
                            c.get("kind").and_then(Value::as_str),
                            Some("text" | "text_px" | "text_mono")
                        )
                    })
                    .filter_map(|c| c.get("text").and_then(Value::as_str))
                    .collect();
                assert!(
                    text_cmds.contains(&title),
                    "missing Live Mode title '{title}' at {w}x{h}"
                );
                assert!(
                    text_cmds.contains(&line1),
                    "missing Live Mode line1 '{line1}' at {w}x{h}"
                );
                assert!(
                    text_cmds.contains(&line2),
                    "missing Live Mode line2 '{line2}' at {w}x{h}"
                );

                let banner_node = children
                    .iter()
                    .find(|n| n.get("name").and_then(Value::as_str) == Some("LiveModeBanner"))
                    .expect("LiveModeBanner node must exist on Step 0");
                let banner_text = banner_node
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                assert!(banner_text.contains("Install RusticOS"));
                match lang {
                    Lang::Es => assert!(banner_text.contains("Probar Live")),
                    Lang::En => assert!(banner_text.contains("Try Live")),
                }

                // Hardware card (lowest Step 0 card, y=274..364) must stay strictly above StatusLine.
                let status_node = children
                    .iter()
                    .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_STATUS))
                    .expect("StatusLine node must exist");
                let status_y = node_bounds(status_node).1;
                assert!(
                    366 < status_y,
                    "Step 0 cards (bottom=364) must stay strictly above StatusLine (y={status_y}) at {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn all_seven_steps_render_concisely_in_dark_and_light_modes() {
        for theme in ["dark", "light"] {
            for step in 0..7 {
                let state = WizardState {
                    step,
                    theme: String::from(theme),
                    ..WizardState::default()
                };
                let (nodes, cmds) = build_scene(&state, 860, 560);
                assert!(!nodes.is_empty());
                assert!(
                    cmds.len() < 160,
                    "step {step} ({theme}) emitted {} cmds >= 160",
                    cmds.len()
                );
            }
        }
    }

    #[test]
    fn step4_wifi_ethernet_and_offline_tabs_never_overlap_across_sizes() {
        use crate::app::{InstallerWifiAp, NetTab};
        for (w, h) in [(860u64, 560u64), (700, 460)] {
            for lang in [Lang::Es, Lang::En] {
                for (tab, with_aps, static_mode) in [
                    (NetTab::Wifi, false, false),
                    (NetTab::Wifi, true, false),
                    (NetTab::Ethernet, false, false),
                    (NetTab::Ethernet, false, true),
                    (NetTab::Offline, false, false),
                ] {
                    let mut state = WizardState {
                        step: 3,
                        lang,
                        net_tab: tab,
                        net_mode: String::from(if static_mode { "static" } else { "dhcp" }),
                        wifi_dd_agent_ready: true,
                        wifi_connected: with_aps,
                        wifi_ssid: if with_aps {
                            String::from("Casa-5G")
                        } else {
                            String::new()
                        },
                        ..WizardState::default()
                    };
                    if with_aps {
                        state.wifi_aps = alloc::vec![
                            InstallerWifiAp {
                                ssid: String::from("Casa-5G"),
                                bssid: String::from("aa:bb:cc:dd:ee:01"),
                                channel: 36,
                                rssi_dbm: String::from("-48"),
                                security: String::from("WPA3-SAE"),
                            },
                            InstallerWifiAp {
                                ssid: String::from("Movistar_2G"),
                                bssid: String::from("aa:bb:cc:dd:ee:02"),
                                channel: 6,
                                rssi_dbm: String::from("-62"),
                                security: String::from("WPA2-PSK"),
                            },
                            InstallerWifiAp {
                                ssid: String::from("Invitados"),
                                bssid: String::from("aa:bb:cc:dd:ee:03"),
                                channel: 11,
                                rssi_dbm: String::from("-75"),
                                security: String::from("Open"),
                            },
                        ];
                    }
                    let (nodes, cmds) = build_scene(&state, w, h);
                    assert!(
                        cmds.len() < 160,
                        "step 4 ({tab:?}, aps={with_aps}, static={static_mode}) cmds={} >= 160",
                        cmds.len()
                    );
                    let children: Vec<&Value> = nodes
                        .iter()
                        .filter(|n| n.get("id").and_then(Value::as_u64) != Some(NODE_WINDOW))
                        .collect();
                    for i in 0..children.len() {
                        let bi = node_bounds(children[i]);
                        for j in (i + 1)..children.len() {
                            let bj = node_bounds(children[j]);
                            assert!(
                                !rects_overlap(bi, bj),
                                "Step 4 nodes {:?} ({bi:?}) and {:?} ({bj:?}) overlap at {w}x{h} ({tab:?}, static={static_mode})",
                                children[i].get("name"),
                                children[j].get("name"),
                            );
                        }
                    }
                }
            }
        }
    }
}
