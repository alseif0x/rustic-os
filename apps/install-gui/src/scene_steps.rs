// SPDX-License-Identifier: Apache-2.0
//! Per-step Aurora Forge v5 card renderers for the 7-step RusticOS Installer GUI.

use alloc::{format, string::String};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD, WEIGHT_MEDIUM,
    WEIGHT_REGULAR,
};

use crate::{
    app::{
        NODE_BTN_AI_CONFIRM, NODE_BTN_AI_OFF, NODE_BTN_AI_RO, NODE_BTN_APP_AI,
        NODE_BTN_APP_BROWSER, NODE_BTN_APP_TOOLS, NODE_BTN_APP_WASM, NODE_BTN_AUDIO_TEST,
        NODE_BTN_DISK_BASE, NODE_BTN_INSTALL, NODE_BTN_KEYMAP_ES, NODE_BTN_KEYMAP_US,
        NODE_BTN_LANG_EN, NODE_BTN_LANG_ES, NODE_BTN_MODE_DUALBOOT, NODE_BTN_MODE_ERASE,
        NODE_BTN_NET_OFFLINE, NODE_BTN_NET_PUBLIC, NODE_BTN_NET_STATIC_MODE, NODE_BTN_NET_TEST,
        NODE_BTN_POWEROFF, NODE_BTN_PROFILE_FULL, NODE_BTN_PROFILE_MIN, NODE_BTN_REBOOT,
        NODE_BTN_THEME_DARK, NODE_BTN_THEME_LIGHT, NODE_BTN_TZ_BASE, NODE_INPUT_HOST,
        NODE_INPUT_KEYTEST, NODE_INPUT_NET_DNS, NODE_INPUT_NET_GW, NODE_INPUT_NET_IP,
        NODE_INPUT_NET_MASK, NODE_INPUT_USER, NODE_INPUT_VAULT, WizardState, disk_display_name,
        has_driver_domain_touchpad, is_vmd_driver_domain_disk,
    },
    i18n::{Lang, TIMEZONES, live_mode_banner, tr},
    scene::{NODE_LIVE_BANNER, draw_input, fit_line},
};

const fn vmd_driver_domain_info(lang: Lang) -> &'static str {
    tr(
        lang,
        "SSD detectado vía Intel VMD Driver-Domain (sin tocar la BIOS)",
        "SSD detected via Intel VMD Driver-Domain (no BIOS change needed)",
    )
}

const fn touchpad_driver_domain_status(lang: Lang) -> &'static str {
    tr(
        lang,
        "Touchpad: Driver-Domain activo",
        "Touchpad: Driver-Domain active",
    )
}

fn choice_style(active: bool) -> ButtonStyle {
    if active {
        ButtonStyle::ActivePill
    } else {
        ButtonStyle::Secondary
    }
}

pub(crate) fn render_step_language(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);

    // Card 1: Welcome & Language selection (y = 48..168).
    sb.card(pal, x, 48, w, 120, 12);
    sb.text_px(
        x + 14,
        58,
        14,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Bienvenido al instalador de RusticOS",
            "Welcome to the RusticOS Installer",
        ),
    );
    sb.text_px(
        x + 14,
        80,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            tr(
                lang,
                "Elige tu idioma. Podras configurar teclado, red,",
                "Choose your language to configure keyboard, network,",
            ),
            inner_w,
            12,
        ),
    );
    sb.text_px(
        x + 14,
        98,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            tr(
                lang,
                "zona horaria, drivers, apps, disco GPT y /vault.",
                "timezone, drivers, apps, GPT disk, and /vault.",
            ),
            inner_w,
            12,
        ),
    );
    sb.button(
        NODE_BTN_LANG_ES,
        "LangEs",
        "Espanol (ES)",
        choice_style(lang == Lang::Es),
        x + 14,
        124,
        166,
        32,
        pal,
    );
    sb.button(
        NODE_BTN_LANG_EN,
        "LangEn",
        "English (EN)",
        choice_style(lang == Lang::En),
        x + 192,
        124,
        166,
        32,
        pal,
    );

    // Card 2: Bilingual Live RAM Mode info banner (y = 178..264).
    let (live_title, live_line1, live_line2) = live_mode_banner(lang);
    sb.card(pal, x, 178, w, 86, 12);
    sb.rounded_rect(x, 178, 4, 86, 2, pal.success);
    sb.push_node(
        NODE_LIVE_BANNER,
        "label",
        "LiveModeBanner",
        &format!("{live_title} — {live_line1} {live_line2}"),
        "",
        false,
        (x, 178, w, 86),
        &[],
    );
    sb.text_px(
        x + 14,
        188,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        live_title,
    );
    sb.text_px(
        x + 14,
        212,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        live_line1,
    );
    sb.text_px(
        x + 14,
        234,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        live_line2,
    );

    // Card 3: Detected hardware summary (y = 274..364, strictly above StatusLine at 378+).
    sb.card(pal, x, 274, w, 90, 12);
    sb.text_px(
        x + 14,
        286,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Hardware detectado en este PC:",
            "Detected hardware on this PC:",
        ),
    );
    sb.badge(
        &format!(
            "{} {}",
            state.disks.len(),
            if state.disks.len() == 1 {
                tr(lang, "disco", "disk")
            } else {
                tr(lang, "discos", "disks")
            }
        ),
        if state.disks.is_empty() {
            BadgeTone::Warning
        } else {
            BadgeTone::Success
        },
        x + w.saturating_sub(94),
        282,
        80,
        22,
        pal,
    );
    let has_vmd_dd = state.disks.iter().any(is_vmd_driver_domain_disk);
    let (hw_line1, hw_line1_color) = if state.disks.is_empty() && state.vmd_active {
        (
            String::from(tr(
                lang,
                "SSD oculto por Intel VMD: desactiva VMD en la BIOS (si usas Windows, preparalo antes).",
                "SSD hidden by Intel VMD: disable VMD in the BIOS (prepare Windows first if installed).",
            )),
            pal.text_secondary,
        )
    } else if has_vmd_dd {
        (String::from(vmd_driver_domain_info(lang)), pal.success)
    } else {
        (
            format!(
                "{}: {} | {}: {}",
                tr(lang, "Discos", "Disks"),
                state.disks.len(),
                tr(lang, "Pantalla", "Display"),
                state.display_info
            ),
            pal.text_secondary,
        )
    };
    sb.text_px(
        x + 14,
        312,
        12,
        if has_vmd_dd {
            WEIGHT_MEDIUM
        } else {
            WEIGHT_REGULAR
        },
        FAMILY_SANS,
        hw_line1_color,
        &fit_line(&hw_line1, inner_w, 12),
    );
    let dd_touchpad = has_driver_domain_touchpad(state);
    let hw_line2 = if dd_touchpad {
        format!(
            "{}: {} | Audio: {} | {}",
            tr(lang, "Red", "Net"),
            state.net_drv,
            state.audio_drv,
            touchpad_driver_domain_status(lang),
        )
    } else {
        format!(
            "{}: {} | Audio: {} | Input: {}{}",
            tr(lang, "Red", "Net"),
            state.net_drv,
            state.audio_drv,
            state.input_drv,
            if state.touchpad_err == 0 {
                String::new()
            } else {
                format!(" (touchpad: E{})", state.touchpad_err)
            }
        )
    };
    sb.text_px(
        x + 14,
        334,
        12,
        if dd_touchpad {
            WEIGHT_MEDIUM
        } else {
            WEIGHT_REGULAR
        },
        FAMILY_SANS,
        if dd_touchpad {
            pal.success
        } else {
            pal.text_muted
        },
        &fit_line(&hw_line2, inner_w, 12),
    );
}

pub(crate) fn render_step_keyboard_theme(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);

    sb.card(pal, x, 50, w, 170, 12);
    sb.text_px(
        x + 14,
        62,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Distribucion de teclado (se aplica en vivo):",
            "Keyboard layout (applied live):",
        ),
    );
    sb.button(
        NODE_BTN_KEYMAP_ES,
        "KeymapEs",
        "Espanol (ISO-ES)",
        choice_style(state.keymap == "es"),
        x + 14,
        90,
        176,
        32,
        pal,
    );
    sb.button(
        NODE_BTN_KEYMAP_US,
        "KeymapUs",
        "English (US ANSI)",
        choice_style(state.keymap == "us"),
        x + 202,
        90,
        180,
        32,
        pal,
    );
    sb.text_px(
        x + 14,
        136,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        tr(
            lang,
            "Prueba tu teclado aqui (n, acentos, simbolos):",
            "Test your keyboard here:",
        ),
    );
    let shown = if state.key_test.is_empty() {
        tr(lang, "Escribe aqui para probar...", "Type here to test...")
    } else {
        &state.key_test
    };
    draw_input(
        sb,
        pal,
        NODE_INPUT_KEYTEST,
        "KeyTestInput",
        shown,
        &state.key_test,
        state.key_test.is_empty(),
        true,
        (x + 14, 162, inner_w, 34),
    );

    sb.card(pal, x, 232, w, 114, 12);
    sb.text_px(
        x + 14,
        246,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Tema visual del escritorio (se aplica en vivo):",
            "Desktop visual theme (applied live):",
        ),
    );
    sb.button(
        NODE_BTN_THEME_DARK,
        "ThemeDark",
        tr(lang, "Oscuro (Dark)", "Dark Theme"),
        choice_style(state.theme == "dark"),
        x + 14,
        280,
        176,
        34,
        pal,
    );
    sb.button(
        NODE_BTN_THEME_LIGHT,
        "ThemeLight",
        tr(lang, "Claro (Light)", "Light Theme"),
        choice_style(state.theme == "light"),
        x + 202,
        280,
        176,
        34,
        pal,
    );
}

pub(crate) fn render_step_timezone(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);
    let col_w = (inner_w.saturating_sub(12)) / 2;

    sb.card(pal, x, 50, w, 286, 12);
    sb.text_px(
        x + 14,
        64,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Selecciona tu zona horaria (persistida en /etc/timezone):",
            "Select your timezone (saved to /etc/timezone):",
        ),
    );
    for (idx, tz) in TIMEZONES.iter().enumerate() {
        let col_idx = (idx % 2) as u64;
        let row_idx = (idx / 2) as u64;
        let bx = x + 14 + col_idx * (col_w + 12);
        let by = 98 + row_idx * 46;
        sb.button(
            NODE_BTN_TZ_BASE + idx as u64,
            tz.id,
            tz.label,
            choice_style(state.tz_index == idx),
            bx,
            by,
            col_w,
            34,
            pal,
        );
    }
    let cur = TIMEZONES[state.tz_index.min(TIMEZONES.len() - 1)];
    sb.text_px(
        x + 14,
        252,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_secondary,
        &format!(
            "{}: {} (offset={} min)",
            tr(lang, "Seleccionada", "Selected"),
            cur.id,
            cur.offset_min
        ),
    );
}

pub(crate) fn render_step_network(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);

    sb.card(pal, x, 50, w, 124, 12);
    sb.text_px(
        x + 14,
        62,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(lang, "Estado de red detectado:", "Detected network status:"),
    );
    sb.text_px(
        x + 14,
        88,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&state.net_status, inner_w, 12),
    );
    sb.button(
        NODE_BTN_NET_TEST,
        "TestNet",
        tr(lang, "Comprobar Red / DHCP", "Test Network / DHCP"),
        ButtonStyle::Secondary,
        x + 14,
        120,
        214,
        32,
        pal,
    );

    sb.card(pal, x, 186, w, 192, 12);
    sb.text_px(
        x + 14,
        198,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Politica de Internet y direccionamiento IPv4:",
            "Internet policy & IPv4 addressing:",
        ),
    );
    let btn_w = (inner_w.saturating_sub(12)) / 2;
    sb.button(
        NODE_BTN_NET_PUBLIC,
        "NetPublic",
        tr(lang, "DHCP + HTTPS Publico", "DHCP + Public HTTPS"),
        choice_style(state.net_profile == "public_dhcp"),
        x + 14,
        226,
        btn_w,
        32,
        pal,
    );
    sb.button(
        NODE_BTN_NET_OFFLINE,
        "NetOffline",
        tr(lang, "Offline / Default-Deny", "Offline / Default-Deny"),
        choice_style(state.net_profile == "offline"),
        x + 14 + btn_w + 12,
        226,
        btn_w,
        32,
        pal,
    );
    let mode_label = if state.net_mode == "static" {
        tr(
            lang,
            "IPv4: Estatica (Clic -> DHCP)",
            "IPv4: Static (Click -> DHCP)",
        )
    } else {
        tr(
            lang,
            "IPv4: DHCP Auto (Clic -> Estatica)",
            "IPv4: Auto DHCP (Click -> Static)",
        )
    };
    sb.button(
        NODE_BTN_NET_STATIC_MODE,
        "NetStaticToggle",
        mode_label,
        choice_style(state.net_mode == "static"),
        x + 14,
        268,
        inner_w.min(310),
        30,
        pal,
    );
    if state.net_mode == "static" {
        sb.text_px(
            x + 14,
            306,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_muted,
            "IPv4 / Mask / Gateway / DNS:",
        );
        let col_w = (inner_w.saturating_sub(24)) / 4;
        for (idx, (nid, name, val)) in [
            (NODE_INPUT_NET_IP, "NetWizardIp", state.static_ip.as_str()),
            (
                NODE_INPUT_NET_MASK,
                "NetWizardMask",
                state.static_netmask.as_str(),
            ),
            (
                NODE_INPUT_NET_GW,
                "NetWizardGw",
                state.static_gateway.as_str(),
            ),
            (
                NODE_INPUT_NET_DNS,
                "NetWizardDns",
                state.static_dns.as_str(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let ix = x + 14 + (idx as u64) * (col_w + 8);
            draw_input(
                sb,
                pal,
                nid,
                name,
                val,
                val,
                val.is_empty(),
                state.focused_input == nid,
                (ix, 326, col_w, 30),
            );
        }
    } else {
        sb.text_px(
            x + 14,
            318,
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                tr(
                    lang,
                    "DHCP + HTTPS carga Root CAs publicas y valida TLS 1.3 con CMOS RTC.",
                    "Public HTTPS loads public Root CAs and validates TLS 1.3 via CMOS RTC.",
                ),
                inner_w,
                12,
            ),
        );
    }
}

pub(crate) fn render_step_hardware_apps(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);

    sb.card(pal, x, 48, w, 104, 12);
    sb.text_px(
        x + 14,
        58,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(
            &format!(
                "{}: {} | Audio: {}",
                tr(lang, "Red", "Net"),
                state.net_drv,
                state.audio_drv
            ),
            inner_w,
            13,
        ),
    );
    sb.text_px(
        x + 14,
        80,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            &format!(
                "Input: {} | {}: {}",
                state.input_drv,
                tr(lang, "Pantalla", "Display"),
                state.display_info
            ),
            inner_w,
            12,
        ),
    );
    sb.button(
        NODE_BTN_AUDIO_TEST,
        "TestAudio",
        tr(lang, "Probar Sonido", "Test Audio"),
        ButtonStyle::Secondary,
        x + 14,
        108,
        164,
        30,
        pal,
    );

    sb.card(pal, x, 162, w, 126, 12);
    sb.text_px(
        x + 14,
        172,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(lang, "Aplicaciones a instalar:", "Applications to install:"),
    );
    sb.button(
        NODE_BTN_PROFILE_FULL,
        "ProfileFull",
        tr(lang, "Perfil Completo", "Full Suite"),
        choice_style(state.profile == "full"),
        x + 14,
        198,
        160,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_PROFILE_MIN,
        "ProfileMin",
        tr(lang, "Perfil Minimo", "Minimal"),
        choice_style(state.profile == "minimal"),
        x + 184,
        198,
        148,
        30,
        pal,
    );

    let toggle_lbl = |flag: bool, lbl: &str| {
        if flag {
            format!("[x] {lbl}")
        } else {
            format!("[ ] {lbl}")
        }
    };
    let tw = (inner_w.saturating_sub(24)) / 4;
    sb.button(
        NODE_BTN_APP_BROWSER,
        "ToggleBrowser",
        &toggle_lbl(state.app_browser, tr(lang, "Navegador", "Browser")),
        choice_style(state.app_browser),
        x + 14,
        242,
        tw,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_APP_AI,
        "ToggleAi",
        &toggle_lbl(state.app_ai, "IA Copilot"),
        choice_style(state.app_ai),
        x + 14 + (tw + 8),
        242,
        tw,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_APP_WASM,
        "ToggleWasm",
        &toggle_lbl(state.app_wasm, "Wasm/WASI"),
        choice_style(state.app_wasm),
        x + 14 + 2 * (tw + 8),
        242,
        tw,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_APP_TOOLS,
        "ToggleTools",
        &toggle_lbl(state.app_tools, tr(lang, "Herramientas", "Tools")),
        choice_style(state.app_tools),
        x + 14 + 3 * (tw + 8),
        242,
        tw,
        30,
        pal,
    );

    sb.card(pal, x, 298, w, 78, 12);
    sb.text_px(
        x + 14,
        308,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Politica de autonomia IA por defecto (ADR-0002):",
            "Default AI autonomy policy (ADR-0002):",
        ),
    );
    let aw = (inner_w.saturating_sub(16)) / 3;
    sb.button(
        NODE_BTN_AI_CONFIRM,
        "AiConfirm",
        tr(lang, "Confirmar escrituras", "Confirm Writes"),
        choice_style(state.ai_policy == "confirm"),
        x + 14,
        334,
        aw,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_AI_RO,
        "AiReadOnly",
        tr(lang, "Solo lectura", "Read-Only"),
        choice_style(state.ai_policy == "readonly"),
        x + 14 + aw + 8,
        334,
        aw,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_AI_OFF,
        "AiOff",
        tr(lang, "Desactivada", "Disabled"),
        choice_style(state.ai_policy == "off"),
        x + 14 + 2 * (aw + 8),
        334,
        aw,
        30,
        pal,
    );
}

pub(crate) fn render_step_disk_account(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);

    // Card 1: Target Disk + Dual-Boot vs Erase (y = 46..210).
    sb.card(pal, x, 46, w, 164, 12);
    sb.text_px(
        x + 14,
        56,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Selecciona el disco y modo de instalacion (UEFI GPT):",
            "Select target disk & install mode (UEFI GPT):",
        ),
    );
    if state.disks.is_empty() {
        sb.text_px(
            x + 14,
            92,
            13,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.danger,
            if state.vmd_active {
                tr(
                    lang,
                    "SSD oculto por Intel VMD. Desactiva VMD en la BIOS.",
                    "SSD hidden by Intel VMD. Disable VMD in the BIOS setup.",
                )
            } else {
                tr(
                    lang,
                    "No se detectaron discos duros libres (SATA/NVMe/VirtIO).",
                    "No free hard disks detected (SATA/NVMe/VirtIO).",
                )
            },
        );
    } else {
        let cols = state.disks.len().clamp(1, 3) as u64;
        let disk_w = (inner_w.saturating_sub((cols - 1) * 8)) / cols;
        for (idx, disk) in state.disks.iter().take(3).enumerate() {
            let bx = x + 14 + (idx as u64) * (disk_w + 8);
            let drv_label = if is_vmd_driver_domain_disk(disk) {
                String::from("Intel VMD Driver-Domain")
            } else {
                disk.driver.to_ascii_uppercase()
            };
            let label = if disk.has_gpt && disk.part_count > 0 {
                format!("{} {}M [{}]", drv_label, disk.mib, disk.os_label)
            } else {
                format!("{} ({} MiB)", drv_label, disk.mib)
            };
            let fit = fit_line(&label, disk_w.saturating_sub(14), 12);
            sb.button(
                NODE_BTN_DISK_BASE + idx as u64,
                &format!("Disk_{}", disk.driver),
                &fit,
                choice_style(state.selected_disk == idx),
                bx,
                82,
                disk_w,
                32,
                pal,
            );
        }

        let sel = &state.disks[state.selected_disk.min(state.disks.len() - 1)];
        let dual_ok = sel.supports_dualboot();
        let dual_style = if state.install_mode == "dualboot" && dual_ok {
            ButtonStyle::Success
        } else if dual_ok {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Ghost
        };
        let erase_style = if state.install_mode != "dualboot" {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Secondary
        };
        let mode_w = (inner_w.saturating_sub(10)) / 2;
        sb.button(
            NODE_BTN_MODE_DUALBOOT,
            "ModeDualBoot",
            tr(
                lang,
                "Dual-Boot (Conservar SO)",
                "Dual-Boot (Keep Existing OS)",
            ),
            dual_style,
            x + 14,
            122,
            mode_w,
            28,
            pal,
        );
        sb.button(
            NODE_BTN_MODE_ERASE,
            "ModeErase",
            tr(lang, "Borrar disco completo", "Erase Full Disk"),
            erase_style,
            x + 14 + mode_w + 10,
            122,
            mode_w,
            28,
            pal,
        );

        let info_line = if sel.has_gpt && sel.part_count > 0 {
            format!(
                "{}: {} ({} parts, ESP={}, {} MiB {})",
                tr(lang, "Detectado", "Detected"),
                sel.os_label,
                sel.part_count,
                if sel.has_esp { "OK" } else { "new" },
                sel.free_mib,
                tr(lang, "libres", "free")
            )
        } else {
            String::from(tr(
                lang,
                "Disco vacio / sin tabla GPT previa (listo para GPT limpio)",
                "Blank disk / no prior GPT table (ready for clean UEFI GPT)",
            ))
        };
        sb.text_px(
            x + 14,
            156,
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&info_line, inner_w, 12),
        );

        let plan_line = if state.install_mode == "dualboot" && dual_ok {
            let root_mib = if sel.has_esp {
                sel.free_mib.min(256)
            } else {
                sel.free_mib.saturating_sub(64).min(256)
            };
            format!(
                "Dual-Boot: {} + /EFI/RusticOS + [{} MiB RusticFS]",
                sel.os_label, root_mib
            )
        } else {
            let root_mib = sel.mib.saturating_sub(66).min(256);
            format!(
                "GPT: [Part 1: 64 MiB FAT32 EFI A/B] + [Part 2: {} MiB RusticFS CoW]",
                root_mib
            )
        };
        sb.text_px(
            x + 14,
            174,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(&plan_line, inner_w, 11),
        );
        if state.disks.iter().any(is_vmd_driver_domain_disk) {
            sb.text_px(
                x + 14,
                191,
                11,
                WEIGHT_MEDIUM,
                FAMILY_SANS,
                pal.success,
                &fit_line(vmd_driver_domain_info(lang), inner_w, 11),
            );
        }
    }

    // Card 2: Hostname, user account, and /vault passphrase (y = 218..374).
    sb.card(pal, x, 218, w, 156, 12);
    sb.text_px(
        x + 14,
        228,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(
            tr(
                lang,
                "Equipo, usuario y cifrado /vault (ChaCha20-Poly1305):",
                "Hostname, user account & /vault encryption (ChaCha20):",
            ),
            inner_w,
            13,
        ),
    );
    let in_x = x + 168;
    let in_w = w.saturating_sub(184).clamp(180, 320);

    sb.text_px(
        x + 14,
        258,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_secondary,
        tr(lang, "Equipo (hostname):", "Hostname:"),
    );
    draw_input(
        sb,
        pal,
        NODE_INPUT_HOST,
        "HostnameInput",
        &state.hostname,
        &state.hostname,
        state.hostname.is_empty(),
        state.focused_input == NODE_INPUT_HOST,
        (in_x, 250, in_w, 28),
    );

    sb.text_px(
        x + 14,
        294,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_secondary,
        tr(lang, "Usuario:", "Username:"),
    );
    draw_input(
        sb,
        pal,
        NODE_INPUT_USER,
        "UsernameInput",
        &state.username,
        &state.username,
        state.username.is_empty(),
        state.focused_input == NODE_INPUT_USER,
        (in_x, 286, in_w, 28),
    );

    sb.text_px(
        x + 14,
        330,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_secondary,
        tr(lang, "Clave login/vault:", "Login & /vault:"),
    );
    let masked = if state.vault_pass.is_empty() {
        String::from(tr(
            lang,
            "(obligatorio: clave admin/vault)",
            "(required: admin & /vault password)",
        ))
    } else {
        "*".repeat(state.vault_pass.len().min(24))
    };
    draw_input(
        sb,
        pal,
        NODE_INPUT_VAULT,
        "VaultPassInput",
        &masked,
        &state.vault_pass,
        state.vault_pass.is_empty(),
        state.focused_input == NODE_INPUT_VAULT,
        (in_x, 322, in_w, 28),
    );
}

pub(crate) fn render_step_summary_install(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);
    let tz = TIMEZONES[state.tz_index.min(TIMEZONES.len() - 1)];
    let disk_desc = state
        .disks
        .get(state.selected_disk)
        .map(|d| format!("{} ({} MiB)", disk_display_name(d, lang), d.mib))
        .unwrap_or_else(|| String::from("auto"));

    sb.card(pal, x, 48, w, 166, 12);
    sb.text_px(
        x + 14,
        60,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(lang, "Resumen de la instalacion:", "Installation summary:"),
    );
    sb.text_px(
        x + 14,
        86,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            &format!(
                "Idioma/Lang: {} | Teclado/Key: {} | Tema: {}",
                state.lang.code(),
                state.keymap,
                state.theme
            ),
            inner_w,
            12,
        ),
    );
    sb.text_px(
        x + 14,
        108,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            &format!("Zona/TZ: {} | Red/Net: {}", tz.id, state.net_profile),
            inner_w,
            12,
        ),
    );
    let mode_desc = if state.install_mode == "dualboot" {
        tr(
            lang,
            "Dual-Boot (conservar SO existente)",
            "Dual-Boot (preserve existing OS)",
        )
    } else {
        tr(lang, "Borrar disco (GPT limpio)", "Erase Disk (clean GPT)")
    };
    sb.text_px(
        x + 14,
        130,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            &format!("Disco: {disk_desc} | Modo: {mode_desc}"),
            inner_w,
            12,
        ),
    );
    sb.text_px(
        x + 14,
        152,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            &format!(
                "Equipo: {} | Usuario: {} | /vault: {}",
                state.hostname,
                state.username,
                if state.vault_pass.is_empty() {
                    "off"
                } else {
                    "ChaCha20"
                }
            ),
            inner_w,
            12,
        ),
    );
    sb.text_px(
        x + 14,
        174,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(
            &format!("Apps: {} | IA: {}", state.apps_summary(), state.ai_policy),
            inner_w,
            12,
        ),
    );

    // Action & progress card (y = 226..372).
    sb.card(pal, x, 226, w, 146, 12);
    let bar_x = x + 14;
    let bar_w = inner_w;
    sb.text_px(
        bar_x,
        240,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &format!(
            "{}: {}% ({})",
            tr(lang, "Progreso", "Progress"),
            state.install_percent,
            state.install_state
        ),
    );
    sb.progress_bar(
        state.install_percent.min(100) as u8,
        bar_x,
        266,
        bar_w,
        14,
        pal,
    );
    sb.text_px(
        bar_x,
        290,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&state.install_message, bar_w, 12),
    );

    if state.install_state == "idle" || state.install_state == "failed" {
        let (btn_lbl, btn_style, btn_w) = if state.install_mode == "dualboot" {
            (
                tr(
                    lang,
                    "Instalar Dual-Boot (Seguro)",
                    "Install Dual-Boot (Safe)",
                ),
                ButtonStyle::Primary,
                258,
            )
        } else {
            (
                tr(lang, "Borrar disco e Instalar", "Erase Disk & Install"),
                ButtonStyle::Danger,
                236,
            )
        };
        sb.button(
            NODE_BTN_INSTALL,
            "InstallNow",
            btn_lbl,
            btn_style,
            bar_x,
            322,
            btn_w,
            36,
            pal,
        );
    } else if state.install_state == "done" {
        sb.button(
            NODE_BTN_REBOOT,
            "RebootNow",
            tr(lang, "Reiniciar ahora", "Reboot Now"),
            ButtonStyle::Primary,
            bar_x,
            322,
            180,
            36,
            pal,
        );
        sb.button(
            NODE_BTN_POWEROFF,
            "PowerOffNow",
            tr(lang, "Apagar equipo", "Power Off"),
            ButtonStyle::Secondary,
            bar_x + 194,
            322,
            170,
            36,
            pal,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::parse_hw_summary;
    use crate::scene::build_scene;
    use alloc::vec::Vec;
    use rustic_sdk::rbus::Value;

    fn extract_texts(cmds: &[Value]) -> Vec<&str> {
        cmds.iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect()
    }

    #[test]
    fn vmd_driver_domain_shows_success_copy_and_hides_bios_warning() {
        for (lang, expected_info) in [
            (
                Lang::Es,
                "SSD detectado vía Intel VMD Driver-Domain (sin tocar la BIOS)",
            ),
            (
                Lang::En,
                "SSD detected via Intel VMD Driver-Domain (no BIOS change needed)",
            ),
        ] {
            let mut state = WizardState {
                lang,
                ..WizardState::default()
            };
            parse_hw_summary(
                "live=1\ndisks=driver-vm:1048576:512\ndisk_gpt=driver-vm:1:1:3:256000:Windows\nvmd=1\n",
                &mut state,
            );

            // Step 0 (Hardware card): shows VMD Driver-Domain info, NOT BIOS warning.
            state.step = 0;
            let (_, cmds0) = build_scene(&state, 860, 560);
            let texts0 = extract_texts(&cmds0);
            assert!(
                texts0.contains(&expected_info),
                "step 0 missing VMD info for {lang:?}"
            );
            assert!(
                !texts0
                    .iter()
                    .any(|t| t.contains("desactiva VMD") || t.contains("disable VMD")),
                "step 0 should not show BIOS VMD warning when driver-vm disk is present"
            );

            // Step 5 (Disk selection): labels disk as Intel VMD Driver-Domain + shows info line.
            state.step = 5;
            let (_, cmds5) = build_scene(&state, 860, 560);
            let texts5 = extract_texts(&cmds5);
            assert!(
                texts5.contains(&expected_info),
                "step 5 missing VMD info for {lang:?}"
            );
            assert!(
                texts5
                    .iter()
                    .any(|t| t.contains("Intel VMD Driver-Domain") && t.contains("512M")),
                "step 5 disk button missing Intel VMD Driver-Domain label"
            );

            // Step 6 (Summary): displays friendly disk name.
            state.step = 6;
            let (_, cmds6) = build_scene(&state, 860, 560);
            let texts6 = extract_texts(&cmds6);
            assert!(
                texts6
                    .iter()
                    .any(|t| t.contains("NVMe / RAID (Intel VMD Driver-Domain)")),
                "step 6 summary missing friendly VMD disk label"
            );
        }
    }

    #[test]
    fn vmd_bios_warning_still_shown_when_no_disks_detected() {
        let mut state = WizardState {
            lang: Lang::En,
            ..WizardState::default()
        };
        parse_hw_summary("live=1\ndisks=\nvmd=1\n", &mut state);

        state.step = 0;
        let (_, cmds0) = build_scene(&state, 860, 560);
        let texts0 = extract_texts(&cmds0);
        assert!(texts0.iter().any(|t| t.contains("disable VMD in the BIOS")));
        assert!(!texts0.iter().any(|t| t.contains("no BIOS change needed")));

        state.step = 5;
        let (_, cmds5) = build_scene(&state, 860, 560);
        let texts5 = extract_texts(&cmds5);
        assert!(texts5.iter().any(|t| t.contains("Disable VMD in the BIOS")));
        assert!(!texts5.iter().any(|t| t.contains("no BIOS change needed")));
    }

    #[test]
    fn touchpad_driver_domain_shows_active_copy_and_hides_raw_error() {
        for (lang, expected_status) in [
            (Lang::Es, "Touchpad: Driver-Domain activo"),
            (Lang::En, "Touchpad: Driver-Domain active"),
        ] {
            let mut state = WizardState {
                lang,
                step: 0,
                ..WizardState::default()
            };
            parse_hw_summary(
                "live=1\ndisks=nvme:524288:256\nnet_drv=driver-vm-srv\naudio_drv=driver-vm-srv\ninput_drv=xhci-drv,driver-vm-srv\ntouchpad_err=6\n",
                &mut state,
            );
            assert!(has_driver_domain_touchpad(&state));
            let (_, cmds) = build_scene(&state, 860, 560);
            let texts = extract_texts(&cmds);
            assert!(
                texts.iter().any(|t| t.contains(expected_status)),
                "step 0 missing '{expected_status}' for {lang:?}: {texts:?}"
            );
            assert!(
                !texts
                    .iter()
                    .any(|t| t.contains("touchpad: E") || t.contains("E6")),
                "step 0 must hide raw touchpad_err when Driver-Domain touchpad is active"
            );
        }

        // Without driver-vm fallback, raw touchpad error code remains visible.
        let mut fallback = WizardState {
            lang: Lang::En,
            step: 0,
            ..WizardState::default()
        };
        parse_hw_summary(
            "live=1\ndisks=nvme:524288:256\ninput_drv=xhci-drv\ntouchpad_err=6\n",
            &mut fallback,
        );
        assert!(!has_driver_domain_touchpad(&fallback));
        let (_, cmds) = build_scene(&fallback, 860, 560);
        let texts = extract_texts(&cmds);
        assert!(texts.iter().any(|t| t.contains("(touchpad: E6)")));
        assert!(!texts.iter().any(|t| t.contains("Touchpad: Driver-Domain")));
    }
}
