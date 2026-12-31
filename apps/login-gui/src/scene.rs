// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 semantic tree and fullscreen 2D renderer for `/bin/login-gui.elf`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    time::unix_secs_to_utc,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, GRADIENT_DIAGONAL, SHADOW_FLOATING, SceneBuilder, ThemePalette,
        WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
    },
};

use crate::app::{
    LoginMode, LoginState, NODE_BTN_KEYMAP, NODE_BTN_POWEROFF, NODE_BTN_REBOOT, NODE_BTN_SIGN_IN,
    NODE_HEADING, NODE_INPUT_PASS, NODE_INPUT_USER, NODE_STATUS,
};

fn tr<'a>(es: bool, spanish: &'a str, english: &'a str) -> &'a str {
    if es { spanish } else { english }
}

fn fit_line(text: &str, max_px: u64, px_size: u16) -> String {
    let char_w = ((u64::from(px_size) * 58) / 100).max(6);
    let max_chars = (max_px / char_w) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn approx_text_w(text: &str, px_size: u16) -> u64 {
    rustic_sdk::ui_kit::text_width(text, px_size, rustic_sdk::ui_kit::WEIGHT_MEDIUM)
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
        ["Dom", "Lun", "Mar", "Mie", "Jue", "Vie", "Sab"][dow]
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

#[allow(clippy::too_many_arguments)]
fn draw_input_box(
    sb: &mut SceneBuilder,
    id: u64,
    name: &str,
    value: &str,
    display_text: &str,
    is_placeholder: bool,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    pal: &ThemePalette,
) {
    let (x, y, w, h) = bounds;
    sb.rounded_rect(x, y, w, h, 10, pal.bg_input);
    let (border, thick) = if focused {
        (pal.accent, 2)
    } else {
        (pal.border_subtle, 1)
    };
    sb.rounded_border(x, y, w, h, 10, thick, border);
    let fg = if is_placeholder {
        pal.text_muted
    } else {
        pal.text_primary
    };
    let shown = fit_line(display_text, w.saturating_sub(24), 13);
    sb.text_px(
        x + 12,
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
        display_text,
        value,
        focused,
        bounds,
        &["focus", "click", "set_value", "submit"],
    );
}

pub fn build_scene(state: &LoginState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    // Fullscreen frameless window uses full `(w, h)` client coordinates.
    let cw = w.max(460);
    let ch = h.max(320);
    let pal = state.shell_theme.palette();
    let es = state.lang == "es";

    let mut sb = SceneBuilder::new();

    // Rich deep diagonal Aurora Forge backdrop.
    let (bg_c0, bg_c1, glass_bg, glass_rim, pill_bg) = if pal.dark {
        (
            0xFF0A_0E19,
            0xFF1E_1929,
            0xE616_1B26,
            0xFF33_3E54,
            0xD91A_202E,
        )
    } else {
        (
            0xFFD8_E4F2,
            0xFFF3_ECE7,
            0xEBFF_FFFF,
            0xFFC6_D1E1,
            0xE6FF_FFFF,
        )
    };
    sb.gradient(0, 0, cw, ch, 0, GRADIENT_DIAGONAL, bg_c0, bg_c1);
    // Subtle top Aurora accent ribbon.
    sb.fill_rect(0, 0, cw, 3, pal.accent);

    // Responsive vertical geometry: giant 56px clock + date above centered 360x310 frosted card.
    let card_w = 360u64.min(cw.saturating_sub(40));
    let compact = ch < 540;
    let card_h = if compact { 244u64 } else { 310u64 };
    let clock_px: u16 = if compact { 32 } else { 56 };
    let header_block_h = if compact { 56u64 } else { 96u64 };
    let total_h = header_block_h + 18 + card_h;
    let top_y = ch.saturating_sub(total_h + 52) / 2 + 12;

    let (clock_str, date_str) = format_clock_and_date(state, es);
    let clock_w = approx_text_w(&clock_str, clock_px);
    let clock_x = cw.saturating_sub(clock_w) / 2;
    let clock_fg = if pal.dark { 0xFFF8_FAFC } else { 0xFF0F_172A };
    sb.text_px(
        clock_x,
        top_y,
        clock_px,
        WEIGHT_BOLD,
        FAMILY_SANS,
        clock_fg,
        &clock_str,
    );

    let date_fit = fit_line(&date_str, cw.saturating_sub(48), 14);
    let date_w = approx_text_w(&date_fit, 14);
    let date_x = cw.saturating_sub(date_w) / 2;
    let date_y = top_y + u64::from(clock_px) + 8;
    sb.text_px(
        date_x,
        date_y,
        14,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_secondary,
        &date_fit,
    );

    // Centered frosted glass authentication card (360x310).
    let card_x = cw.saturating_sub(card_w) / 2;
    let card_y = top_y + header_block_h + 18;
    sb.shadow(card_x, card_y, card_w, card_h, 18, SHADOW_FLOATING);
    sb.rounded_rect(card_x, card_y, card_w, card_h, 18, glass_bg);
    sb.rounded_border(card_x, card_y, card_w, card_h, 18, 1, glass_rim);

    // Circular vector avatar emblem (`icon::LOGIN`).
    let av_sz = if compact { 44u64 } else { 56u64 };
    let av_x = card_x + (card_w.saturating_sub(av_sz)) / 2;
    let av_y = card_y + if compact { 14 } else { 22 };
    sb.rounded_rect(
        av_x,
        av_y,
        av_sz,
        av_sz,
        (av_sz / 2) as u16,
        pal.accent_soft,
    );
    sb.rounded_border(av_x, av_y, av_sz, av_sz, (av_sz / 2) as u16, 1, pal.accent);
    let av_icon: u16 = if compact { 22 } else { 28 };
    sb.icon(
        av_x + (av_sz - u64::from(av_icon)) / 2,
        av_y + (av_sz - u64::from(av_icon)) / 2,
        av_icon,
        icon::LOGIN,
        pal.accent,
    );

    // Username / mode heading inside card.
    let heading_y = av_y + av_sz + if compact { 8 } else { 12 };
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
                tr(es, "Iniciar sesion", "Sign In")
            ),
            LoginMode::Lock => format!("{} · {}", state.username, tr(es, "Bloqueado", "Locked")),
        }
    };
    let head_fit = fit_line(&heading_label, card_w.saturating_sub(36), 16);
    let head_w = approx_text_w(&head_fit, 16);
    sb.text_px(
        card_x + card_w.saturating_sub(head_w) / 2,
        heading_y,
        16,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &head_fit,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "LoginHeading",
        &heading_label,
        "",
        false,
        (card_x + 18, heading_y, card_w.saturating_sub(36), 22),
        &[],
    );

    let field_x = card_x + 28;
    let field_w = card_w.saturating_sub(56);
    let user_y = heading_y + if compact { 26 } else { 32 };
    let field_h = if compact { 32u64 } else { 36u64 };

    // Username field (editable in Login mode, read-only visual chip in Lock mode).
    let user_placeholder = tr(es, "Usuario", "Username");
    let user_disp = if state.username.is_empty() {
        String::from(user_placeholder)
    } else {
        state.username.clone()
    };
    draw_input_box(
        &mut sb,
        NODE_INPUT_USER,
        "LoginUser",
        &state.username,
        &user_disp,
        state.username.is_empty(),
        (state.mode == LoginMode::Login || state.initial_setup)
            && state.focused_input == NODE_INPUT_USER,
        (field_x, user_y, field_w, field_h),
        &pal,
    );

    // Masked password field with accent focus ring.
    let pass_y = user_y + field_h + if compact { 10 } else { 12 };
    let pass_placeholder = if state.initial_setup {
        tr(
            es,
            "Crea contrasena de admin...",
            "Create admin password...",
        )
    } else {
        tr(es, "Introduce tu contrasena...", "Enter your password...")
    };
    let masked = if state.password.is_empty() {
        String::from(pass_placeholder)
    } else {
        let mut s = "*".repeat(state.password.chars().count().min(32));
        if state.focused_input == NODE_INPUT_PASS {
            s.push('|');
        }
        s
    };
    draw_input_box(
        &mut sb,
        NODE_INPUT_PASS,
        "LoginPass",
        &state.password,
        &masked,
        state.password.is_empty(),
        state.focused_input == NODE_INPUT_PASS,
        (field_x, pass_y, field_w, field_h),
        &pal,
    );

    // Copper Primary Sign In / Unlock button.
    let btn_y = pass_y + field_h + if compact { 12 } else { 16 };
    let btn_h = if compact { 34u64 } else { 38u64 };
    let sign_label = if state.initial_setup {
        tr(es, "Crear y entrar", "Set Password & Sign In")
    } else {
        match state.mode {
            LoginMode::Login => tr(es, "Entrar", "Sign In"),
            LoginMode::Lock => tr(es, "Desbloquear", "Unlock"),
        }
    };
    sb.button(
        NODE_BTN_SIGN_IN,
        "SignInBtn",
        sign_label,
        ButtonStyle::Primary,
        field_x,
        btn_y,
        field_w,
        btn_h,
        &pal,
    );

    // Status / error line neatly below the glass card.
    let status_y = card_y + card_h + 12;
    let status_w = cw.saturating_sub(64).min(540);
    let status_x = cw.saturating_sub(status_w) / 2;
    let status_col = if state.error_flash {
        pal.danger
    } else {
        pal.text_secondary
    };
    let status_fit = fit_line(&state.status_line, status_w, 13);
    let status_tw = approx_text_w(&status_fit, 13);
    sb.text_px(
        cw.saturating_sub(status_tw) / 2,
        status_y,
        13,
        if state.error_flash {
            WEIGHT_BOLD
        } else {
            WEIGHT_REGULAR
        },
        FAMILY_SANS,
        status_col,
        &status_fit,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "LoginStatus",
        &state.status_line,
        "",
        false,
        (status_x, status_y, status_w, 20),
        &[],
    );

    // Bottom-right circular icon action pills: Keymap (US/ES), Reboot, Power Off.
    let pill_h = 38u64;
    let pill_y = ch.saturating_sub(pill_h + 20);
    let power_x = cw.saturating_sub(38 + 24);
    let reboot_x = power_x.saturating_sub(38 + 10);
    let km_w = 68u64;
    let km_x = reboot_x.saturating_sub(km_w + 10);

    // Keymap pill (icon::KEYBOARD + US/ES)
    let km_code = if state.keymap.eq_ignore_ascii_case("es") {
        "ES"
    } else {
        "US"
    };
    sb.rounded_rect(km_x, pill_y, km_w, pill_h, 19, pill_bg);
    sb.rounded_border(km_x, pill_y, km_w, pill_h, 19, 1, glass_rim);
    sb.icon(km_x + 12, pill_y + 11, 16, icon::KEYBOARD, pal.text_primary);
    sb.text_px(
        km_x + 34,
        center_text_y(pill_y, pill_h, 12),
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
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
    sb.rounded_rect(reboot_x, pill_y, 38, pill_h, 19, pill_bg);
    sb.rounded_border(reboot_x, pill_y, 38, pill_h, 19, 1, glass_rim);
    sb.icon(
        reboot_x + 11,
        pill_y + 11,
        16,
        icon::REBOOT,
        pal.text_primary,
    );
    sb.push_node(
        NODE_BTN_REBOOT,
        "button",
        "LoginReboot",
        tr(es, "Reiniciar", "Reboot"),
        "",
        false,
        (reboot_x, pill_y, 38, pill_h),
        &["focus", "click"],
    );

    // Circular Power Off pill (`icon::POWER`, danger tone)
    sb.rounded_rect(power_x, pill_y, 38, pill_h, 19, pal.danger_soft);
    sb.rounded_border(power_x, pill_y, 38, pill_h, 19, 1, pal.danger);
    sb.icon(power_x + 11, pill_y + 11, 16, icon::POWER, pal.danger);
    sb.push_node(
        NODE_BTN_POWEROFF,
        "button",
        "LoginPowerOff",
        tr(es, "Apagar", "Power Off"),
        "",
        false,
        (power_x, pill_y, 38, pill_h),
        &["focus", "click"],
    );

    sb.finish("RusticOS Login", cw, ch)
}
