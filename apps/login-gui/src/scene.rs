// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 calm frosted Login & Lock Screen renderer for `/bin/login-gui.elf`.
//!
//! Full-screen atmospheric gradient matched to the active [`ThemePack`], crisp `60dp` Display
//! NTP-synced clock, centered frosted `360dp` card (`radius=16dp`, subtle `1px` hairline, zero
//! neon borders), `TextFieldState` inputs with real `'•'` bullets + Eye/EyeOff reveal toggle,
//! full-width `40dp` primary CTA, and discrete bottom status & power pills.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    time::unix_secs_to_utc,
    ui_kit::{
        FAMILY_SANS, RADIUS_MD, RADIUS_XL, SHADOW_FLOATING, SceneBuilder, TEXT_ALIGN_CENTER,
        TEXT_ALIGN_LEFT, TYPE_BODY, TYPE_CAPTION, TYPE_SMALL, ThemePack, ThemePalette, UiRect,
        WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, icon,
        text_width,
    },
};

use crate::{
    app::{
        LoginMode, LoginState, NODE_BTN_KEYMAP, NODE_BTN_PASS_REVEAL, NODE_BTN_POWER_CANCEL,
        NODE_BTN_POWER_CONFIRM, NODE_BTN_POWEROFF, NODE_BTN_REBOOT, NODE_BTN_SIGN_IN, NODE_HEADING,
        NODE_INPUT_PASS, NODE_INPUT_USER, NODE_STATUS, NODE_STATUS_PILL,
    },
    view::{LoginViewState, PowerConfirmAction},
};

fn tr<'a>(es: bool, spanish: &'a str, english: &'a str) -> &'a str {
    if es { spanish } else { english }
}

fn timezone_offset_secs(tz: &str) -> i64 {
    match tz {
        "Europe/Madrid" => 60 * 60,
        "America/New_York" => -5 * 3600,
        "America/Mexico_City" => -6 * 3600,
        "America/Buenos_Aires" => -3 * 3600,
        "Asia/Tokyo" => 9 * 3600,
        _ => 0,
    }
}

pub(crate) fn format_clock_and_date(state: &LoginState, es: bool) -> (String, String) {
    if state.wall_secs == 0 {
        return (
            String::from("00:00"),
            format!("RusticOS · {} · {}", state.hostname, state.timezone),
        );
    }
    let tz_secs = state
        .tz_offset_min
        .map(|mins| mins.saturating_mul(60))
        .unwrap_or_else(|| timezone_offset_secs(&state.timezone));
    let shifted = (state.wall_secs as i64)
        .saturating_add(state.ntp_offset_secs)
        .saturating_add(tz_secs)
        .max(0) as u64;
    let dt = unix_secs_to_utc(shifted);
    let days_since_epoch = shifted / 86_400;
    // 1970-01-01 was Thursday (index 4 where 0 = Sunday).
    let dow = ((days_since_epoch + 4) % 7) as usize;
    let weekday = if es {
        ["Dom", "Lun", "Mar", "Mié", "Jue", "Vie", "Sáb"][dow]
    } else {
        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][dow]
    };
    let month_idx = dt.month.saturating_sub(1).min(11) as usize;
    let month = if es {
        [
            "Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic",
        ][month_idx]
    } else {
        [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ][month_idx]
    };
    let clock = format!("{:02}:{:02}", dt.hour, dt.minute);
    let date = if es {
        format!("{weekday}, {} {month} · {}", dt.day, state.hostname)
    } else {
        format!("{weekday}, {month} {} · {}", dt.day, state.hostname)
    };
    (clock, date)
}

/// Curated atmospheric background gradient stops matched to the active [`ThemePack`].
const fn backdrop_gradient_for_pack(pack: ThemePack, dark: bool) -> (u32, u32) {
    if !dark {
        return (0xFFEE_F1F6, 0xFFFA_FAFB);
    }
    match pack {
        ThemePack::Obsidian => (0xFF0C_0E14, 0xFF1A_1D27),
        ThemePack::Alabaster => (0xFF0C_0E14, 0xFF1A_1D27),
        ThemePack::TokyoNight => (0xFF11_131F, 0xFF21_263B),
        ThemePack::CatppuccinMocha => (0xFF11_111B, 0xFF24_2438),
        ThemePack::Nord => (0xFF1E_232D, 0xFF2E_3440),
    }
}

const fn frosted_color(argb: u32, alpha: u32) -> u32 {
    (argb & 0x00FF_FFFF) | (alpha << 24)
}

const fn wifi_icon_for_view(ui: &LoginViewState) -> u16 {
    if !ui.wifi_connected {
        icon::WIFI_0
    } else if ui.wifi_rssi_dbm >= -55 {
        icon::WIFI_4
    } else if ui.wifi_rssi_dbm >= -67 {
        icon::WIFI_3
    } else if ui.wifi_rssi_dbm >= -76 {
        icon::WIFI_2
    } else {
        icon::WIFI_1
    }
}

const fn battery_icon_for_view(ui: &LoginViewState) -> u16 {
    if ui.battery_charging {
        icon::BATTERY_CHARGING
    } else if ui.battery_pct >= 88 {
        icon::BATTERY_100
    } else if ui.battery_pct >= 63 {
        icon::BATTERY_75
    } else if ui.battery_pct >= 38 {
        icon::BATTERY_50
    } else if ui.battery_pct >= 15 {
        icon::BATTERY_25
    } else {
        icon::BATTERY_0
    }
}

fn append_node_actions(sb: &mut SceneBuilder, target_id: u64, extra: &[&str]) {
    for node in sb.nodes.iter_mut() {
        let Some(Value::Map(entries)) = Some(node) else {
            continue;
        };
        let is_target = entries
            .iter()
            .any(|(k, v)| k == "id" && v.as_u64() == Some(target_id));
        if !is_target {
            continue;
        }
        for (k, v) in entries.iter_mut() {
            if k == "actions"
                && let Value::List(acts) = v
            {
                for &act in extra {
                    if !acts.iter().any(|a| a.as_str() == Some(act)) {
                        acts.push(Value::Str(String::from(act)));
                    }
                }
                break;
            }
        }
        break;
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_v6_text(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    px: u16,
    weight: u64,
    align: u8,
    color: u32,
    text: &str,
) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(x, y, mw, px, weight, FAMILY_SANS, align, true, color, text);
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_telemetry_pill(
    sb: &mut SceneBuilder,
    ui: &LoginViewState,
    es: bool,
    pill_y: u64,
    pill_h: u64,
    max_w: u64,
    pill_bg: u32,
    pal: &ThemePalette,
) {
    if !ui.has_telemetry_pill() || max_w < 72 {
        return;
    }
    let mut parts_w = 14u64;
    let wifi_label = if ui.wifi_known {
        let lbl = if ui.wifi_connected && !ui.wifi_ssid.is_empty() {
            ui.wifi_ssid.clone()
        } else if ui.wifi_connected {
            String::from("Wi-Fi")
        } else {
            String::from(tr(es, "Sin Wi-Fi", "Offline"))
        };
        let lw = text_width(&lbl, TYPE_CAPTION, WEIGHT_MEDIUM).min(112);
        parts_w += 20 + lw + 10;
        Some((lbl, lw))
    } else {
        None
    };

    let bat_label = if ui.battery_present {
        let lbl = format!("{}%", ui.battery_pct);
        let lw = text_width(&lbl, TYPE_CAPTION, WEIGHT_MEDIUM);
        if wifi_label.is_some() {
            parts_w += 8;
        }
        parts_w += 20 + lw + 8;
        Some((lbl, lw))
    } else {
        None
    };

    let pill_w = parts_w.clamp(72, max_w);
    let px = 20u64;
    let r = (pill_h / 2) as u16;
    sb.rounded_rect(px, pill_y, pill_w, pill_h, r, pill_bg);
    sb.rounded_border(px, pill_y, pill_w, pill_h, r, 1, pal.border_subtle);

    let mut cur_x = px + 12;
    let mut node_desc = String::new();
    if let Some((ref wlbl, wlw)) = wifi_label {
        let wico = wifi_icon_for_view(ui);
        let wcol = if ui.wifi_connected {
            pal.text_primary
        } else {
            pal.text_muted
        };
        sb.icon(
            cur_x,
            pill_y + pill_h.saturating_sub(14) / 2,
            14,
            wico,
            wcol,
        );
        cur_x += 20;
        let avail = px.saturating_add(pill_w).saturating_sub(cur_x + 8);
        let draw_w = wlw.min(avail);
        draw_v6_text(
            sb,
            cur_x,
            center_text_y(pill_y, pill_h, TYPE_CAPTION),
            draw_w,
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            TEXT_ALIGN_LEFT,
            wcol,
            wlbl,
        );
        cur_x += draw_w + 10;
        node_desc.push_str(wlbl);
    }

    if let Some((ref blbl, blw)) = bat_label {
        if wifi_label.is_some() && cur_x + 36 <= px + pill_w {
            sb.fill_rect(
                cur_x,
                pill_y + 10,
                1,
                pill_h.saturating_sub(20),
                pal.border_subtle,
            );
            cur_x += 9;
        }
        if cur_x + 28 <= px + pill_w {
            let bico = battery_icon_for_view(ui);
            let bcol = if ui.battery_charging {
                pal.success
            } else if ui.battery_pct <= 15 {
                pal.danger
            } else {
                pal.text_primary
            };
            sb.icon(
                cur_x,
                pill_y + pill_h.saturating_sub(14) / 2,
                14,
                bico,
                bcol,
            );
            cur_x += 20;
            let avail = px.saturating_add(pill_w).saturating_sub(cur_x + 8);
            draw_v6_text(
                sb,
                cur_x,
                center_text_y(pill_y, pill_h, TYPE_CAPTION),
                blw.min(avail),
                TYPE_CAPTION,
                WEIGHT_MEDIUM,
                TEXT_ALIGN_LEFT,
                pal.text_secondary,
                blbl,
            );
            if !node_desc.is_empty() {
                node_desc.push_str(" · ");
            }
            node_desc.push_str(blbl);
        }
    }

    sb.push_node(
        NODE_STATUS_PILL,
        "status_bar",
        "LoginHardwareStatus",
        &node_desc,
        "",
        false,
        (px, pill_y, pill_w, pill_h),
        &[],
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_power_confirm_bar(
    sb: &mut SceneBuilder,
    pending: PowerConfirmAction,
    es: bool,
    cw: u64,
    pill_y: u64,
    pill_bg: u32,
    pal: &ThemePalette,
) {
    let prompt = match pending {
        PowerConfirmAction::Reboot => tr(es, "¿Reiniciar ahora?", "Reboot now?"),
        PowerConfirmAction::PowerOff => tr(es, "¿Apagar ahora?", "Power off now?"),
    };
    let confirm_lbl = tr(es, "Confirmar", "Confirm");
    let cancel_lbl = tr(es, "Cancelar", "Cancel");

    let prompt_w = text_width(prompt, TYPE_SMALL, WEIGHT_MEDIUM);
    let conf_w = (text_width(confirm_lbl, TYPE_CAPTION, WEIGHT_SEMIBOLD) + 20).clamp(62, 92);
    let canc_w = (text_width(cancel_lbl, TYPE_CAPTION, WEIGHT_MEDIUM) + 18).clamp(54, 84);
    let bar_h = 36u64;
    let bar_w = (14 + prompt_w + 12 + conf_w + 8 + canc_w + 10).min(cw.saturating_sub(32));
    let bar_x = cw.saturating_sub(bar_w + 20);
    let bar_y = pill_y.saturating_sub(bar_h + 10);

    sb.shadow(bar_x, bar_y, bar_w, bar_h, 12, SHADOW_FLOATING);
    sb.rounded_rect(bar_x, bar_y, bar_w, bar_h, 12, pill_bg);
    sb.rounded_border(bar_x, bar_y, bar_w, bar_h, 12, 1, pal.border_subtle);

    let canc_x = bar_x + bar_w.saturating_sub(canc_w + 6);
    let conf_x = canc_x.saturating_sub(conf_w + 6);
    let text_max = conf_x.saturating_sub(bar_x + 16);
    draw_v6_text(
        sb,
        bar_x + 12,
        center_text_y(bar_y, bar_h, TYPE_SMALL),
        text_max,
        TYPE_SMALL,
        WEIGHT_MEDIUM,
        TEXT_ALIGN_LEFT,
        pal.text_primary,
        prompt,
    );

    let btn_h = 26u64;
    let btn_y = bar_y + (bar_h - btn_h) / 2;
    let conf_bg = match pending {
        PowerConfirmAction::PowerOff => pal.danger,
        PowerConfirmAction::Reboot => pal.accent,
    };
    sb.rounded_rect(conf_x, btn_y, conf_w, btn_h, 8, conf_bg);
    draw_v6_text(
        sb,
        conf_x + 4,
        center_text_y(btn_y, btn_h, TYPE_CAPTION),
        conf_w.saturating_sub(8),
        TYPE_CAPTION,
        WEIGHT_SEMIBOLD,
        TEXT_ALIGN_CENTER,
        pal.text_on_accent,
        confirm_lbl,
    );
    sb.push_node(
        NODE_BTN_POWER_CONFIRM,
        "button",
        "LoginPowerConfirm",
        confirm_lbl,
        pending.as_rbus_action(),
        false,
        (conf_x, btn_y, conf_w, btn_h),
        &["click"],
    );

    sb.rounded_rect(canc_x, btn_y, canc_w, btn_h, 8, pal.bg_elevated);
    draw_v6_text(
        sb,
        canc_x + 4,
        center_text_y(btn_y, btn_h, TYPE_CAPTION),
        canc_w.saturating_sub(8),
        TYPE_CAPTION,
        WEIGHT_MEDIUM,
        TEXT_ALIGN_CENTER,
        pal.text_secondary,
        cancel_lbl,
    );
    sb.push_node(
        NODE_BTN_POWER_CANCEL,
        "button",
        "LoginPowerCancel",
        cancel_lbl,
        "",
        false,
        (canc_x, btn_y, canc_w, btn_h),
        &["click"],
    );
}

fn blend_argb_50(c0: u32, c1: u32) -> u32 {
    let a = (((c0 >> 24) & 0xFF) + ((c1 >> 24) & 0xFF)) / 2;
    let r = (((c0 >> 16) & 0xFF) + ((c1 >> 16) & 0xFF)) / 2;
    let g = (((c0 >> 8) & 0xFF) + ((c1 >> 8) & 0xFF)) / 2;
    let b = ((c0 & 0xFF) + (c1 & 0xFF)) / 2;
    (a << 24) | (r << 16) | (g << 8) | b
}

/// Renders the full Desktop v6 Login / Lock Screen using interactive [`LoginViewState`].
pub fn build_scene_with_ui(
    state: &LoginState,
    ui: &mut LoginViewState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let cw = w.max(460);
    let ch = h.max(320);
    let pal = state.shell_theme.palette();
    let es = state.lang == "es";

    ui.sync_from_state(state);

    let mut sb = SceneBuilder::new();

    // 1. Full-screen calm atmospheric solid/banded backdrop matching active ThemePack.
    //    Avoids full-screen per-pixel diagonal gradients so keystroke repaints stay <5 ms
    //    even at 2560x1600.
    let (bg_c0, bg_c1) = backdrop_gradient_for_pack(state.shell_theme.theme_pack, pal.dark);
    sb.fill_rect(0, 0, cw, ch, bg_c0);
    let lower_h = (ch / 3).max(1);
    let mid_h = (ch / 4).max(1);
    sb.fill_rect(
        0,
        ch.saturating_sub(lower_h + mid_h),
        cw,
        mid_h,
        blend_argb_50(bg_c0, bg_c1),
    );
    sb.fill_rect(0, ch.saturating_sub(lower_h), cw, lower_h, bg_c1);

    let card_bg = pal.bg_surface;
    let pill_bg = frosted_color(pal.bg_surface, if pal.dark { 0xE6 } else { 0xF5 });

    // 2. Responsive geometry: crisp 60dp Display clock + date above centered 360dp frosted card.
    let card_w = 360u64.min(cw.saturating_sub(40));
    let ultra_compact = ch < 420;
    let compact = ch < 560;
    let pill_h = if ultra_compact { 30u64 } else { 36u64 };
    let pill_margin_b = if ultra_compact { 8u64 } else { 18u64 };
    let pill_y = ch.saturating_sub(pill_h + pill_margin_b);

    let card_h = if ultra_compact {
        196u64
    } else if compact {
        246u64
    } else {
        318u64
    };
    let clock_px: u16 = if ultra_compact {
        24
    } else if compact {
        36
    } else {
        60
    };
    let header_block_h = if ultra_compact {
        42u64
    } else if compact {
        60u64
    } else {
        98u64
    };
    let gap_clock_card = if ultra_compact {
        6u64
    } else if compact {
        12u64
    } else {
        20u64
    };
    let status_gap = if ultra_compact { 6u64 } else { 12u64 };
    let status_h = if ultra_compact { 18u64 } else { 20u64 };
    let content_h = header_block_h + gap_clock_card + card_h + status_gap + status_h;
    let top_y = pill_y.saturating_sub(content_h + 6) / 2 + 2;

    let (clock_str, date_str) = format_clock_and_date(state, es);
    draw_v6_text(
        &mut sb,
        16,
        top_y,
        cw.saturating_sub(32),
        clock_px,
        WEIGHT_REGULAR,
        TEXT_ALIGN_CENTER,
        pal.text_primary,
        &clock_str,
    );

    let date_px: u16 = if ultra_compact { 12 } else { 14 };
    let date_y = top_y + u64::from(clock_px) + if ultra_compact { 2 } else { 6 };
    draw_v6_text(
        &mut sb,
        24,
        date_y,
        cw.saturating_sub(48),
        date_px,
        WEIGHT_MEDIUM,
        TEXT_ALIGN_CENTER,
        pal.text_secondary,
        &date_str,
    );

    // 3. Centered frosted 360dp Login Card (`radius=16dp`, subtle 1px hairline, ShadowFloating).
    let card_x = cw.saturating_sub(card_w) / 2;
    let card_y = top_y + header_block_h + gap_clock_card;
    sb.shadow(card_x, card_y, card_w, card_h, RADIUS_XL, SHADOW_FLOATING);
    sb.rounded_rect(card_x, card_y, card_w, card_h, RADIUS_XL, card_bg);
    sb.rounded_border(
        card_x,
        card_y,
        card_w,
        card_h,
        RADIUS_XL,
        1,
        pal.border_subtle,
    );

    // Clean circular user avatar (`icon::LOGIN` inside calm tinted circle — ZERO neon ring!).
    let av_r: u16 = if ultra_compact {
        15
    } else if compact {
        21
    } else {
        28
    };
    let av_sz = u64::from(av_r) * 2;
    let av_cx = card_x + card_w / 2;
    let av_y = card_y
        + if ultra_compact {
            8
        } else if compact {
            14
        } else {
            22
        };
    let av_cy = av_y + u64::from(av_r);
    sb.circle(av_cx, av_cy, av_r, pal.accent_soft);
    let av_icon: u16 = if ultra_compact {
        15
    } else if compact {
        20
    } else {
        26
    };
    sb.icon(
        av_cx.saturating_sub(u64::from(av_icon) / 2),
        av_cy.saturating_sub(u64::from(av_icon) / 2),
        av_icon,
        icon::LOGIN,
        pal.accent,
    );

    // Username / mode heading inside card.
    let heading_y = av_y
        + av_sz
        + if ultra_compact {
            4
        } else if compact {
            8
        } else {
            12
        };
    let heading_h = if ultra_compact { 18u64 } else { 22u64 };
    let heading_px: u16 = if ultra_compact { 13 } else { 15 };
    let heading_label = if state.initial_setup {
        format!(
            "{} · {}",
            state.username,
            tr(es, "Configurar Admin", "Initial Admin Setup")
        )
    } else {
        match state.mode {
            LoginMode::Login => format!(
                "{} · {}",
                state.username,
                tr(es, "Iniciar sesión", "Sign in")
            ),
            LoginMode::Lock => format!(
                "{} · {}",
                state.username,
                tr(es, "Sesión bloqueada", "Session Locked")
            ),
        }
    };
    draw_v6_text(
        &mut sb,
        card_x + 18,
        heading_y,
        card_w.saturating_sub(36),
        heading_px,
        WEIGHT_SEMIBOLD,
        TEXT_ALIGN_CENTER,
        pal.text_primary,
        &heading_label,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "LoginHeading",
        &heading_label,
        "",
        false,
        (card_x + 18, heading_y, card_w.saturating_sub(36), heading_h),
        &[],
    );

    // 4. Username & Password TextFieldState inputs.
    let field_x = card_x + 28;
    let field_w = card_w.saturating_sub(56);
    let user_y = heading_y + heading_h + if compact { 6 } else { 10 };
    let field_h = if ultra_compact {
        30u64
    } else if compact {
        32u64
    } else {
        38u64
    };
    let user_editable = state.mode == LoginMode::Login || state.initial_setup;

    if user_editable {
        ui.user_field.render(
            &mut sb,
            NODE_INPUT_USER,
            "LoginUser",
            UiRect::new(field_x, user_y, field_w, field_h),
            &pal,
            false,
        );
        append_node_actions(&mut sb, NODE_INPUT_USER, &["text", "key", "triple_click"]);
        if state.refocus && state.focused_input == NODE_INPUT_USER {
            append_node_actions(&mut sb, NODE_INPUT_USER, &["focus_request"]);
        }
    } else {
        // Calm read-only username surface in Lock mode (no editable caret, preserves NODE_INPUT_USER).
        sb.rounded_rect(
            field_x,
            user_y,
            field_w,
            field_h,
            RADIUS_MD,
            pal.bg_elevated,
        );
        sb.rounded_border(
            field_x,
            user_y,
            field_w,
            field_h,
            RADIUS_MD,
            1,
            pal.border_subtle,
        );
        draw_v6_text(
            &mut sb,
            field_x + 12,
            center_text_y(user_y, field_h, TYPE_BODY),
            field_w.saturating_sub(24),
            TYPE_BODY,
            WEIGHT_MEDIUM,
            TEXT_ALIGN_LEFT,
            pal.text_secondary,
            &state.username,
        );
        sb.push_node(
            NODE_INPUT_USER,
            "text_input",
            "LoginUser",
            &state.username,
            &state.username,
            false,
            (field_x, user_y, field_w, field_h),
            &["disabled"],
        );
    }

    // Password field backed by TextFieldState::password: real '•' bullets, 2dp vertical caret,
    // plus Eye / EyeOff reveal toggle button right inside the field!
    let pass_y = user_y
        + field_h
        + if ultra_compact {
            8
        } else if compact {
            10
        } else {
            12
        };
    ui.pass_field.render_with_reveal_toggle(
        &mut sb,
        NODE_INPUT_PASS,
        Some(NODE_BTN_PASS_REVEAL),
        "LoginPass",
        UiRect::new(field_x, pass_y, field_w, field_h),
        &pal,
        false,
    );
    append_node_actions(&mut sb, NODE_INPUT_PASS, &["text", "key", "triple_click"]);
    if state.refocus && state.focused_input == NODE_INPUT_PASS {
        append_node_actions(&mut sb, NODE_INPUT_PASS, &["focus_request"]);
    }

    // 5. Full-width clean primary Sign In / Unlock CTA (40dp high, accent fill, ZERO neon outline!).
    let btn_y = pass_y
        + field_h
        + if ultra_compact {
            8
        } else if compact {
            12
        } else {
            16
        };
    let btn_h = if ultra_compact {
        30u64
    } else if compact {
        34u64
    } else {
        40u64
    };
    let sign_label = if state.initial_setup {
        tr(es, "Crear y entrar", "Set Password & Sign In")
    } else {
        match state.mode {
            LoginMode::Login => tr(es, "Entrar", "Sign In"),
            LoginMode::Lock => tr(es, "Desbloquear", "Unlock"),
        }
    };
    sb.rounded_rect(field_x, btn_y, field_w, btn_h, RADIUS_MD, pal.accent);
    draw_v6_text(
        &mut sb,
        field_x + 8,
        center_text_y(btn_y, btn_h, TYPE_BODY),
        field_w.saturating_sub(16),
        TYPE_BODY,
        WEIGHT_SEMIBOLD,
        TEXT_ALIGN_CENTER,
        pal.text_on_accent,
        sign_label,
    );
    sb.push_node(
        NODE_BTN_SIGN_IN,
        "button",
        "SignInBtn",
        sign_label,
        "",
        false,
        (field_x, btn_y, field_w, btn_h),
        &["click"],
    );

    // 6. Status / error feedback neatly below the frosted card.
    let status_y = card_y + card_h + status_gap;
    let status_w = cw.saturating_sub(64).min(540);
    let status_x = cw.saturating_sub(status_w) / 2;
    let status_col = if state.error_flash {
        pal.danger
    } else {
        pal.text_secondary
    };
    draw_v6_text(
        &mut sb,
        status_x,
        status_y,
        status_w,
        if ultra_compact {
            TYPE_CAPTION
        } else {
            TYPE_BODY
        },
        if state.error_flash {
            WEIGHT_SEMIBOLD
        } else {
            WEIGHT_REGULAR
        },
        TEXT_ALIGN_CENTER,
        status_col,
        &state.status_line,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "LoginStatus",
        &state.status_line,
        "",
        false,
        (status_x, status_y, status_w, status_h),
        &[],
    );

    // 7. Discrete bottom-left hardware pill (Wi-Fi / Battery) and bottom-right action pills.
    let pill_r = (pill_h / 2) as u16;
    let power_x = cw.saturating_sub(pill_h + 20);
    let reboot_x = power_x.saturating_sub(pill_h + 8);
    let km_w = 66u64;
    let km_x = reboot_x.saturating_sub(km_w + 8);

    let telemetry_max_w = km_x.saturating_sub(32);
    emit_telemetry_pill(
        &mut sb,
        ui,
        es,
        pill_y,
        pill_h,
        telemetry_max_w,
        pill_bg,
        &pal,
    );

    // Keymap pill (icon::KEYBOARD + US/ES)
    let km_code = if state.keymap.eq_ignore_ascii_case("es") {
        "ES"
    } else {
        "US"
    };
    sb.rounded_rect(km_x, pill_y, km_w, pill_h, pill_r, pill_bg);
    sb.rounded_border(km_x, pill_y, km_w, pill_h, pill_r, 1, pal.border_subtle);
    let pill_ico_y = pill_y + pill_h.saturating_sub(16) / 2;
    sb.icon(km_x + 12, pill_ico_y, 16, icon::KEYBOARD, pal.text_primary);
    draw_v6_text(
        &mut sb,
        km_x + 32,
        center_text_y(pill_y, pill_h, TYPE_SMALL),
        26,
        TYPE_SMALL,
        WEIGHT_BOLD,
        TEXT_ALIGN_LEFT,
        pal.text_primary,
        km_code,
    );
    sb.push_node(
        NODE_BTN_KEYMAP,
        "button",
        "LoginKeymap",
        km_code,
        km_code,
        false,
        (km_x, pill_y, km_w, pill_h),
        &["focus", "click"],
    );

    // Circular Reboot pill (`icon::REBOOT`)
    let reboot_armed = ui.pending_power_confirm == Some(PowerConfirmAction::Reboot);
    let reboot_bg = if reboot_armed {
        pal.accent_soft
    } else {
        pill_bg
    };
    sb.rounded_rect(reboot_x, pill_y, pill_h, pill_h, pill_r, reboot_bg);
    sb.rounded_border(
        reboot_x,
        pill_y,
        pill_h,
        pill_h,
        pill_r,
        1,
        pal.border_subtle,
    );
    let circ_ico_off = pill_h.saturating_sub(16) / 2;
    sb.icon(
        reboot_x + circ_ico_off,
        pill_ico_y,
        16,
        icon::REBOOT,
        if reboot_armed {
            pal.accent
        } else {
            pal.text_primary
        },
    );
    sb.push_node(
        NODE_BTN_REBOOT,
        "button",
        "LoginReboot",
        tr(es, "Reiniciar", "Reboot"),
        "",
        false,
        (reboot_x, pill_y, pill_h, pill_h),
        &["focus", "click"],
    );

    // Circular Power Off pill (`icon::POWER`, calm danger tint + hairline border — zero neon!)
    let power_armed = ui.pending_power_confirm == Some(PowerConfirmAction::PowerOff);
    sb.rounded_rect(
        power_x,
        pill_y,
        pill_h,
        pill_h,
        pill_r,
        if power_armed {
            pal.danger
        } else {
            pal.danger_soft
        },
    );
    sb.rounded_border(
        power_x,
        pill_y,
        pill_h,
        pill_h,
        pill_r,
        1,
        pal.border_subtle,
    );
    sb.icon(
        power_x + circ_ico_off,
        pill_ico_y,
        16,
        icon::POWER,
        if power_armed {
            pal.text_on_accent
        } else {
            pal.danger
        },
    );
    sb.push_node(
        NODE_BTN_POWEROFF,
        "button",
        "LoginPowerOff",
        tr(es, "Apagar", "Power Off"),
        "",
        false,
        (power_x, pill_y, pill_h, pill_h),
        &["focus", "click"],
    );

    if let Some(pending) = ui.pending_power_confirm {
        emit_power_confirm_bar(&mut sb, pending, es, cw, pill_y, pill_bg, &pal);
    }

    sb.finish("RusticOS Login", cw, ch)
}

/// Immutable scene builder preserved for `rustic-v6-preview` and external callers.
pub fn build_scene(state: &LoginState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let mut ui = LoginViewState::from_login_state(state);
    build_scene_with_ui(state, &mut ui, w, h)
}
