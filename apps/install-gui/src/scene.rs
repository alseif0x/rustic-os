// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and 2D draw-command renderer for the 7-step RusticOS Installer GUI.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::{
    app::{
        NODE_BTN_AI_CONFIRM, NODE_BTN_AI_OFF, NODE_BTN_AI_RO, NODE_BTN_APP_AI,
        NODE_BTN_APP_BROWSER, NODE_BTN_APP_TOOLS, NODE_BTN_APP_WASM, NODE_BTN_AUDIO_TEST,
        NODE_BTN_BACK, NODE_BTN_DISK_BASE, NODE_BTN_INSTALL, NODE_BTN_KEYMAP_ES,
        NODE_BTN_KEYMAP_US, NODE_BTN_LANG_EN, NODE_BTN_LANG_ES, NODE_BTN_MODE_DUALBOOT,
        NODE_BTN_MODE_ERASE, NODE_BTN_NET_OFFLINE, NODE_BTN_NET_PUBLIC, NODE_BTN_NET_STATIC_MODE,
        NODE_BTN_NET_TEST, NODE_BTN_NEXT, NODE_BTN_POWEROFF, NODE_BTN_PROFILE_FULL,
        NODE_BTN_PROFILE_MIN, NODE_BTN_REBOOT, NODE_BTN_THEME_DARK, NODE_BTN_THEME_LIGHT,
        NODE_BTN_TRY_LIVE, NODE_BTN_TZ_BASE, NODE_HEADING, NODE_INPUT_HOST, NODE_INPUT_KEYTEST,
        NODE_INPUT_NET_DNS, NODE_INPUT_NET_GW, NODE_INPUT_NET_IP, NODE_INPUT_NET_MASK,
        NODE_INPUT_USER, NODE_INPUT_VAULT, NODE_STATUS, NODE_WINDOW, WizardState,
    },
    i18n::{TIMEZONES, live_mode_banner, step_labels, tr},
};

const NODE_LIVE_BANNER: u64 = 3;

struct Palette {
    bg: u64,
    sidebar: u64,
    card: u64,
    border: u64,
    accent: u64,
    active: u64,
    danger: u64,
    input: u64,
    text: u64,
    muted: u64,
    btn_text: u64,
    bar_bg: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF3_F6FA,
            sidebar: 0xFFE5_ECF5,
            card: 0xFFFF_FFFF,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            active: 0xFF1F_8A5B,
            danger: 0xFFC5_3030,
            input: 0xFFF8_FAFC,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            btn_text: 0xFFFF_FFFF,
            bar_bg: 0xFFD2_DFEE,
        }
    } else {
        Palette {
            bg: 0xFF0F_1722,
            sidebar: 0xFF13_1E2D,
            card: 0xFF18_2536,
            border: 0xFF2E_4663,
            accent: 0xFF2D_74C4,
            active: 0xFF24_8256,
            danger: 0xFFB8_3B4A,
            input: 0xFF0C_121B,
            text: 0xFFEA_F2FB,
            muted: 0xFF8F_A8C4,
            btn_text: 0xFFFF_FFFF,
            bar_bg: 0xFF22_3347,
        }
    }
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

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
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

struct SceneBuilder {
    nodes: Vec<Value>,
    child_ids: Vec<u64>,
    cmds: Vec<Value>,
    pal: Palette,
}

impl SceneBuilder {
    fn new(theme: &str) -> Self {
        Self {
            nodes: Vec::new(),
            child_ids: Vec::new(),
            cmds: Vec::new(),
            pal: palette_for(theme),
        }
    }

    fn add_button(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        bounds: (u64, u64, u64, u64),
        bg_color: u64,
    ) {
        self.child_ids.push(id);
        self.nodes.push(node(
            id,
            "button",
            name,
            label,
            "",
            false,
            bounds,
            &["focus", "click"],
            &[],
        ));
        self.cmds.push(cmd_rect(
            "fill_rect",
            bounds.0,
            bounds.1,
            bounds.2,
            bounds.3,
            bg_color,
        ));
        self.cmds.push(cmd_rect(
            "border",
            bounds.0,
            bounds.1,
            bounds.2,
            bounds.3,
            self.pal.border,
        ));
        self.cmds.push(cmd_text(
            bounds.0 + 10,
            bounds.1 + 7,
            self.pal.btn_text,
            label,
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn add_input(
        &mut self,
        id: u64,
        name: &str,
        display_val: &str,
        raw_val: &str,
        focused: bool,
        bounds: (u64, u64, u64, u64),
    ) {
        self.child_ids.push(id);
        self.nodes.push(node(
            id,
            "text_input",
            name,
            "",
            raw_val,
            focused,
            bounds,
            &["focus", "set_value", "submit"],
            &[],
        ));
        self.cmds.push(cmd_rect(
            "fill_rect",
            bounds.0,
            bounds.1,
            bounds.2,
            bounds.3,
            self.pal.input,
        ));
        let border_col = if focused {
            self.pal.accent
        } else {
            self.pal.border
        };
        self.cmds.push(cmd_rect(
            "border", bounds.0, bounds.1, bounds.2, bounds.3, border_col,
        ));
        self.cmds.push(cmd_text(
            bounds.0 + 8,
            bounds.1 + 7,
            self.pal.text,
            display_val,
        ));
    }

    fn card(&mut self, x: u64, y: u64, w: u64, h: u64) {
        self.cmds
            .push(cmd_rect("fill_rect", x, y, w, h, self.pal.card));
        self.cmds
            .push(cmd_rect("border", x, y, w, h, self.pal.border));
    }
}

/// Builds `(nodes, draw_cmds)` for the current wizard step and window dimensions.
pub fn build_scene(state: &WizardState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(740);
    let ch = h.saturating_sub(28).max(460);
    let sidebar_w = 216u64;
    let main_x = sidebar_w + 16;
    let main_w = cw.saturating_sub(main_x + 16);
    let lang = state.lang;

    let mut sb = SceneBuilder::new(&state.theme);
    sb.cmds.push(cmd_rect("fill_rect", 0, 0, cw, ch, sb.pal.bg));

    // Left sidebar with 7-step progress indicator.
    sb.cmds
        .push(cmd_rect("fill_rect", 0, 0, sidebar_w, ch, sb.pal.sidebar));
    sb.cmds.push(cmd_rect(
        "fill_rect",
        sidebar_w - 1,
        0,
        1,
        ch,
        sb.pal.border,
    ));
    sb.cmds
        .push(cmd_text(14, 16, sb.pal.accent, "RusticOS Setup"));
    sb.cmds.push(cmd_text(
        14,
        36,
        sb.pal.muted,
        tr(lang, "Asistente UEFI", "UEFI Installer"),
    ));

    let labels = step_labels(lang);
    for (idx, label) in labels.iter().enumerate() {
        let sy = 70 + (idx as u64) * 38;
        let is_cur = idx == state.step;
        let is_done = idx < state.step || state.install_state == "done";
        if is_cur {
            sb.cmds.push(cmd_rect(
                "fill_rect",
                8,
                sy - 4,
                sidebar_w - 16,
                28,
                sb.pal.accent,
            ));
        }
        let prefix = if is_done && !is_cur { "[ok] " } else { "" };
        let col = if is_cur {
            sb.pal.btn_text
        } else if is_done {
            sb.pal.active
        } else {
            sb.pal.muted
        };
        sb.cmds
            .push(cmd_text(14, sy + 2, col, &format!("{prefix}{label}")));
    }

    // Header + status labels.
    let step_title = labels[state.step.min(6)];
    sb.child_ids.push(NODE_HEADING);
    sb.nodes.push(node(
        NODE_HEADING,
        "heading",
        "StepHeading",
        step_title,
        "",
        false,
        (main_x, 16, main_w, 24),
        &[],
        &[],
    ));
    sb.cmds.push(cmd_text(main_x, 18, sb.pal.text, step_title));

    match state.step {
        0 => render_step_language(&mut sb, state, main_x, main_w),
        1 => render_step_keyboard_theme(&mut sb, state, main_x, main_w),
        2 => render_step_timezone(&mut sb, state, main_x, main_w),
        3 => render_step_network(&mut sb, state, main_x, main_w),
        4 => render_step_hardware_apps(&mut sb, state, main_x, main_w),
        5 => render_step_disk_account(&mut sb, state, main_x, main_w),
        _ => render_step_summary_install(&mut sb, state, main_x, main_w),
    }

    // Footer status line + navigation buttons.
    let footer_y = ch.saturating_sub(54);
    sb.cmds.push(cmd_rect(
        "fill_rect",
        main_x,
        footer_y - 10,
        main_w,
        1,
        sb.pal.border,
    ));
    sb.child_ids.push(NODE_STATUS);
    sb.nodes.push(node(
        NODE_STATUS,
        "label",
        "StatusLine",
        &state.status_line,
        "",
        false,
        (main_x, footer_y - 28, main_w, 18),
        &[],
        &[],
    ));
    let status_fit = fit_line(&state.status_line, main_w);
    sb.cmds
        .push(cmd_text(main_x, footer_y - 28, sb.pal.muted, &status_fit));

    let running = state.install_state == "running";
    if !running && state.install_state != "done" {
        sb.add_button(
            NODE_BTN_TRY_LIVE,
            "TryLive",
            tr(lang, "Probar Live", "Try Live"),
            (main_x, footer_y, 132, 32),
            sb.pal.card,
        );
        // Re-draw text in readable foreground on neutral card button.
        sb.cmds.push(cmd_text(
            main_x + 10,
            footer_y + 7,
            sb.pal.text,
            tr(lang, "Probar Live", "Try Live"),
        ));
    }

    if state.step > 0 && !running && state.install_state != "done" {
        sb.add_button(
            NODE_BTN_BACK,
            "Back",
            tr(lang, "< Atras", "< Back"),
            (cw.saturating_sub(268), footer_y, 114, 32),
            sb.pal.accent,
        );
    }
    if state.step < 6 && !running {
        sb.add_button(
            NODE_BTN_NEXT,
            "Next",
            tr(lang, "Siguiente >", "Next >"),
            (cw.saturating_sub(144), footer_y, 128, 32),
            sb.pal.active,
        );
    }

    let mut all_nodes = Vec::with_capacity(sb.nodes.len() + 1);
    all_nodes.push(node(
        NODE_WINDOW,
        "window",
        "RusticOS Installer",
        "",
        "",
        false,
        (0, 0, cw, ch),
        &[],
        &sb.child_ids,
    ));
    all_nodes.extend(sb.nodes);
    (all_nodes, sb.cmds)
}

fn render_step_language(sb: &mut SceneBuilder, state: &WizardState, x: u64, w: u64) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);

    // Card 1: Welcome & Language selection (y = 48..168).
    sb.card(x, 48, w, 120);
    sb.cmds.push(cmd_text(
        x + 14,
        58,
        sb.pal.text,
        tr(
            lang,
            "Bienvenido al instalador de RusticOS",
            "Welcome to the RusticOS Installer",
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        80,
        sb.pal.muted,
        &fit_line(
            tr(
                lang,
                "Elige tu idioma. Podras configurar teclado, red,",
                "Choose your language to configure keyboard, network,",
            ),
            inner_w,
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        100,
        sb.pal.muted,
        &fit_line(
            tr(
                lang,
                "zona horaria, drivers, apps, disco GPT y /vault.",
                "timezone, drivers, apps, GPT disk, and /vault.",
            ),
            inner_w,
        ),
    ));

    let es_col = if lang == crate::i18n::Lang::Es {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    let en_col = if lang == crate::i18n::Lang::En {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    sb.add_button(
        NODE_BTN_LANG_ES,
        "LangEs",
        "Espanol (ES)",
        (x + 14, 124, 170, 30),
        es_col,
    );
    sb.add_button(
        NODE_BTN_LANG_EN,
        "LangEn",
        "English (EN)",
        (x + 198, 124, 170, 30),
        en_col,
    );

    // Card 2: Live RAM Mode info banner (y = 178..264).
    let (live_title, live_line1, live_line2) = live_mode_banner(lang);
    sb.card(x, 178, w, 86);
    sb.cmds
        .push(cmd_rect("fill_rect", x, 178, 4, 86, sb.pal.active));
    sb.child_ids.push(NODE_LIVE_BANNER);
    sb.nodes.push(node(
        NODE_LIVE_BANNER,
        "label",
        "LiveModeBanner",
        &format!("{live_title} — {live_line1} {live_line2}"),
        "",
        false,
        (x, 178, w, 86),
        &[],
        &[],
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        189,
        sb.pal.text,
        &fit_line(live_title, inner_w),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        213,
        sb.pal.muted,
        &fit_line(live_line1, inner_w),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        235,
        sb.pal.muted,
        &fit_line(live_line2, inner_w),
    ));

    // Card 3: Detected hardware summary (y = 274..366, clear above StatusLine at 378+ even at 700x460).
    sb.card(x, 274, w, 92);
    sb.cmds.push(cmd_text(
        x + 14,
        286,
        sb.pal.text,
        tr(
            lang,
            "Hardware detectado en este PC:",
            "Detected hardware on this PC:",
        ),
    ));
    let disk_count = state.disks.len();
    sb.cmds.push(cmd_text(
        x + 14,
        312,
        sb.pal.muted,
        &fit_line(
            &format!(
                "{}: {} | {}: {}",
                tr(lang, "Discos", "Disks"),
                disk_count,
                tr(lang, "Pantalla", "Display"),
                state.display_info
            ),
            inner_w,
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        336,
        sb.pal.muted,
        &fit_line(
            &format!(
                "{}: {} | Audio: {} | Input: {}",
                tr(lang, "Red", "Net"),
                state.net_drv,
                state.audio_drv,
                state.input_drv
            ),
            inner_w,
        ),
    ));
}

fn render_step_keyboard_theme(sb: &mut SceneBuilder, state: &WizardState, x: u64, w: u64) {
    let lang = state.lang;
    sb.card(x, 54, w, 166);
    sb.cmds.push(cmd_text(
        x + 14,
        68,
        sb.pal.text,
        tr(
            lang,
            "Distribucion de teclado (se aplica en vivo):",
            "Keyboard layout (applied live):",
        ),
    ));
    let es_col = if state.keymap == "es" {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    let us_col = if state.keymap == "us" {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    sb.add_button(
        NODE_BTN_KEYMAP_ES,
        "KeymapEs",
        "Espanol (ISO-ES)",
        (x + 14, 96, 176, 32),
        es_col,
    );
    sb.add_button(
        NODE_BTN_KEYMAP_US,
        "KeymapUs",
        "English (US ANSI)",
        (x + 204, 96, 184, 32),
        us_col,
    );
    sb.cmds.push(cmd_text(
        x + 14,
        142,
        sb.pal.muted,
        tr(
            lang,
            "Prueba tu teclado aqui (n, acentos, simbolos):",
            "Test your keyboard here:",
        ),
    ));
    let shown = if state.key_test.is_empty() {
        tr(lang, "Escribe aqui para probar...", "Type here to test...")
    } else {
        &state.key_test
    };
    sb.add_input(
        NODE_INPUT_KEYTEST,
        "KeyTestInput",
        shown,
        &state.key_test,
        true,
        (x + 14, 168, w.saturating_sub(28), 32),
    );

    sb.card(x, 236, w, 112);
    sb.cmds.push(cmd_text(
        x + 14,
        250,
        sb.pal.text,
        tr(
            lang,
            "Tema visual del escritorio (se aplica en vivo):",
            "Desktop visual theme (applied live):",
        ),
    ));
    let dark_col = if state.theme == "dark" {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    let light_col = if state.theme == "light" {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    sb.add_button(
        NODE_BTN_THEME_DARK,
        "ThemeDark",
        tr(lang, "Oscuro (Dark)", "Dark Theme"),
        (x + 14, 282, 176, 32),
        dark_col,
    );
    sb.add_button(
        NODE_BTN_THEME_LIGHT,
        "ThemeLight",
        tr(lang, "Claro (Light)", "Light Theme"),
        (x + 204, 282, 176, 32),
        light_col,
    );
}

fn render_step_timezone(sb: &mut SceneBuilder, state: &WizardState, x: u64, w: u64) {
    let lang = state.lang;
    sb.card(x, 54, w, 300);
    sb.cmds.push(cmd_text(
        x + 14,
        68,
        sb.pal.text,
        tr(
            lang,
            "Selecciona tu zona horaria (persistida en /etc/timezone):",
            "Select your timezone (saved to /etc/timezone):",
        ),
    ));
    for (idx, tz) in TIMEZONES.iter().enumerate() {
        let col_idx = (idx % 2) as u64;
        let row_idx = (idx / 2) as u64;
        let bx = x + 14 + col_idx * 274;
        let by = 104 + row_idx * 48;
        let bg = if state.tz_index == idx {
            sb.pal.active
        } else {
            sb.pal.accent
        };
        sb.add_button(
            NODE_BTN_TZ_BASE + idx as u64,
            tz.id,
            tz.label,
            (bx, by, 260, 34),
            bg,
        );
    }
    let cur = TIMEZONES[state.tz_index.min(TIMEZONES.len() - 1)];
    sb.cmds.push(cmd_text(
        x + 14,
        266,
        sb.pal.muted,
        &format!(
            "{}: {} (offset={} min)",
            tr(lang, "Seleccionada", "Selected"),
            cur.id,
            cur.offset_min
        ),
    ));
}

fn render_step_network(sb: &mut SceneBuilder, state: &WizardState, x: u64, w: u64) {
    let lang = state.lang;
    sb.card(x, 54, w, 134);
    sb.cmds.push(cmd_text(
        x + 14,
        68,
        sb.pal.text,
        tr(lang, "Estado de red detectado:", "Detected network status:"),
    ));
    sb.cmds
        .push(cmd_text(x + 14, 96, sb.pal.muted, &state.net_status));
    sb.add_button(
        NODE_BTN_NET_TEST,
        "TestNet",
        tr(lang, "Comprobar Red / DHCP", "Test Network / DHCP"),
        (x + 14, 132, 220, 32),
        sb.pal.accent,
    );

    sb.card(x, 204, w, 204);
    sb.cmds.push(cmd_text(
        x + 14,
        216,
        sb.pal.text,
        tr(
            lang,
            "Politica de Internet y direccionamiento IPv4:",
            "Internet policy & IPv4 addressing:",
        ),
    ));
    let pub_col = if state.net_profile == "public_dhcp" {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    let off_col = if state.net_profile == "offline" {
        sb.pal.active
    } else {
        sb.pal.accent
    };
    sb.add_button(
        NODE_BTN_NET_PUBLIC,
        "NetPublic",
        tr(lang, "DHCP + HTTPS Publico", "DHCP + Public HTTPS"),
        (x + 14, 242, 240, 30),
        pub_col,
    );
    sb.add_button(
        NODE_BTN_NET_OFFLINE,
        "NetOffline",
        tr(lang, "Offline / Default-Deny", "Offline / Default-Deny"),
        (x + 268, 242, 240, 30),
        off_col,
    );
    let mode_col = if state.net_mode == "static" {
        sb.pal.active
    } else {
        sb.pal.accent
    };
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
    sb.add_button(
        NODE_BTN_NET_STATIC_MODE,
        "NetStaticToggle",
        mode_label,
        (x + 14, 282, 310, 28),
        mode_col,
    );
    if state.net_mode == "static" {
        sb.cmds.push(cmd_text(
            x + 14,
            318,
            sb.pal.muted,
            "IPv4 / Mask / Gateway / DNS:",
        ));
        let col_w = (w.saturating_sub(52)) / 4;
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
            sb.add_input(
                nid,
                name,
                val,
                val,
                state.focused_input == nid,
                (ix, 340, col_w, 28),
            );
        }
    } else {
        sb.cmds.push(cmd_text(
            x + 14,
            326,
            sb.pal.muted,
            tr(
                lang,
                "DHCP + HTTPS carga Root CAs publicas y valida TLS 1.3 con CMOS RTC.",
                "Public HTTPS loads public Root CAs and validates TLS 1.3 via CMOS RTC.",
            ),
        ));
    }
}

fn render_step_hardware_apps(sb: &mut SceneBuilder, state: &WizardState, x: u64, w: u64) {
    let lang = state.lang;
    sb.card(x, 54, w, 108);
    sb.cmds.push(cmd_text(
        x + 14,
        64,
        sb.pal.text,
        &format!(
            "{}: {} | Audio: {}",
            tr(lang, "Red", "Net"),
            state.net_drv,
            state.audio_drv
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        86,
        sb.pal.muted,
        &format!(
            "Input: {} | {}: {}",
            state.input_drv,
            tr(lang, "Pantalla", "Display"),
            state.display_info
        ),
    ));
    sb.add_button(
        NODE_BTN_AUDIO_TEST,
        "TestAudio",
        tr(lang, "Probar Sonido", "Test Audio"),
        (x + 14, 118, 168, 30),
        sb.pal.accent,
    );

    sb.card(x, 174, w, 132);
    sb.cmds.push(cmd_text(
        x + 14,
        186,
        sb.pal.text,
        tr(lang, "Aplicaciones a instalar:", "Applications to install:"),
    ));
    sb.add_button(
        NODE_BTN_PROFILE_FULL,
        "ProfileFull",
        tr(lang, "Perfil Completo", "Full Suite"),
        (x + 14, 212, 164, 28),
        if state.profile == "full" {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );
    sb.add_button(
        NODE_BTN_PROFILE_MIN,
        "ProfileMin",
        tr(lang, "Perfil Minimo", "Minimal"),
        (x + 188, 212, 148, 28),
        if state.profile == "minimal" {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );

    let toggle = |flag: bool, lbl: &str| {
        if flag {
            format!("[x] {lbl}")
        } else {
            format!("[ ] {lbl}")
        }
    };
    sb.add_button(
        NODE_BTN_APP_BROWSER,
        "ToggleBrowser",
        &toggle(state.app_browser, tr(lang, "Navegador", "Browser")),
        (x + 14, 254, 132, 30),
        if state.app_browser {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );
    sb.add_button(
        NODE_BTN_APP_AI,
        "ToggleAi",
        &toggle(state.app_ai, "IA Copilot"),
        (x + 154, 254, 132, 30),
        if state.app_ai {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );
    sb.add_button(
        NODE_BTN_APP_WASM,
        "ToggleWasm",
        &toggle(state.app_wasm, "Wasm/WASI"),
        (x + 294, 254, 132, 30),
        if state.app_wasm {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );
    sb.add_button(
        NODE_BTN_APP_TOOLS,
        "ToggleTools",
        &toggle(state.app_tools, tr(lang, "Herramientas", "Tools")),
        (x + 434, 254, 154, 30),
        if state.app_tools {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );

    sb.card(x, 318, w, 78);
    sb.cmds.push(cmd_text(
        x + 14,
        328,
        sb.pal.text,
        tr(
            lang,
            "Politica de autonomia IA por defecto (ADR-0002):",
            "Default AI autonomy policy (ADR-0002):",
        ),
    ));
    sb.add_button(
        NODE_BTN_AI_CONFIRM,
        "AiConfirm",
        tr(lang, "Confirmar escrituras", "Confirm Writes"),
        (x + 14, 354, 196, 30),
        if state.ai_policy == "confirm" {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );
    sb.add_button(
        NODE_BTN_AI_RO,
        "AiReadOnly",
        tr(lang, "Solo lectura", "Read-Only"),
        (x + 220, 354, 150, 30),
        if state.ai_policy == "readonly" {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );
    sb.add_button(
        NODE_BTN_AI_OFF,
        "AiOff",
        tr(lang, "Desactivada", "Disabled"),
        (x + 380, 354, 140, 30),
        if state.ai_policy == "off" {
            sb.pal.active
        } else {
            sb.pal.accent
        },
    );
}

fn render_step_disk_account(sb: &mut SceneBuilder, state: &WizardState, x: u64, w: u64) {
    let lang = state.lang;
    sb.card(x, 50, w, 166);
    sb.cmds.push(cmd_text(
        x + 14,
        60,
        sb.pal.text,
        tr(
            lang,
            "Selecciona el disco y modo de instalacion (UEFI GPT):",
            "Select target disk & install mode (UEFI GPT):",
        ),
    ));
    if state.disks.is_empty() {
        sb.cmds.push(cmd_text(
            x + 14,
            96,
            sb.pal.danger,
            tr(
                lang,
                "No se detectaron discos duros libres (SATA/NVMe/VirtIO).",
                "No free hard disks detected (SATA/NVMe/VirtIO).",
            ),
        ));
    } else {
        for (idx, disk) in state.disks.iter().take(3).enumerate() {
            let bx = x + 14 + (idx as u64) * 190;
            let bg = if state.selected_disk == idx {
                sb.pal.active
            } else {
                sb.pal.accent
            };
            let label = if disk.has_gpt && disk.part_count > 0 {
                format!(
                    "{} {}M [{}]",
                    disk.driver.to_ascii_uppercase(),
                    disk.mib,
                    disk.os_label
                )
            } else {
                format!("{} ({} MiB)", disk.driver.to_ascii_uppercase(), disk.mib)
            };
            let fit = fit_line(&label, 164);
            sb.add_button(
                NODE_BTN_DISK_BASE + idx as u64,
                &format!("Disk_{}", disk.driver),
                &fit,
                (bx, 84, 180, 32),
                bg,
            );
        }

        let sel = &state.disks[state.selected_disk.min(state.disks.len() - 1)];
        let dual_ok = sel.supports_dualboot();
        let dual_col = if state.install_mode == "dualboot" && dual_ok {
            sb.pal.active
        } else if dual_ok {
            sb.pal.accent
        } else {
            sb.pal.bar_bg
        };
        let erase_col = if state.install_mode != "dualboot" {
            sb.pal.danger
        } else {
            sb.pal.accent
        };
        sb.add_button(
            NODE_BTN_MODE_DUALBOOT,
            "ModeDualBoot",
            tr(
                lang,
                "Dual-Boot (Conservar SO)",
                "Dual-Boot (Keep Existing OS)",
            ),
            (x + 14, 124, 276, 28),
            dual_col,
        );
        sb.add_button(
            NODE_BTN_MODE_ERASE,
            "ModeErase",
            tr(lang, "Borrar disco completo", "Erase Full Disk"),
            (x + 300, 124, 240, 28),
            erase_col,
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
        let info_fit = fit_line(&info_line, w.saturating_sub(28));
        sb.cmds.push(cmd_text(x + 14, 160, sb.pal.text, &info_fit));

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
        let plan_fit = fit_line(&plan_line, w.saturating_sub(28));
        sb.cmds.push(cmd_text(x + 14, 184, sb.pal.muted, &plan_fit));
    }

    sb.card(x, 224, w, 192);
    sb.cmds.push(cmd_text(
        x + 14,
        234,
        sb.pal.text,
        tr(
            lang,
            "Nombre del equipo, usuario y cifrado /vault (ChaCha20-Poly1305):",
            "Hostname, user account, and /vault encryption (ChaCha20-Poly1305):",
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        264,
        sb.pal.muted,
        tr(lang, "Equipo (hostname):", "Hostname:"),
    ));
    sb.add_input(
        NODE_INPUT_HOST,
        "HostnameInput",
        &state.hostname,
        &state.hostname,
        state.focused_input == NODE_INPUT_HOST,
        (x + 186, 258, 260, 28),
    );
    sb.cmds.push(cmd_text(
        x + 14,
        302,
        sb.pal.muted,
        tr(lang, "Usuario:", "Username:"),
    ));
    sb.add_input(
        NODE_INPUT_USER,
        "UsernameInput",
        &state.username,
        &state.username,
        state.focused_input == NODE_INPUT_USER,
        (x + 186, 296, 260, 28),
    );
    sb.cmds.push(cmd_text(
        x + 14,
        340,
        sb.pal.muted,
        tr(lang, "Clave login/vault:", "Login & /vault:"),
    ));
    let masked = if state.vault_pass.is_empty() {
        String::from(tr(lang, "(vacio = auto-login)", "(empty = auto-login)"))
    } else {
        "*".repeat(state.vault_pass.len().min(24))
    };
    sb.add_input(
        NODE_INPUT_VAULT,
        "VaultPassInput",
        &masked,
        &state.vault_pass,
        state.focused_input == NODE_INPUT_VAULT,
        (x + 186, 334, 260, 28),
    );
    sb.cmds.push(cmd_text(
        x + 14,
        376,
        sb.pal.muted,
        tr(
            lang,
            "Protege login y /vault (HKDF+ChaCha20; nunca texto claro).",
            "Protects login & /vault (HKDF+ChaCha20; never plaintext).",
        ),
    ));
}

fn render_step_summary_install(sb: &mut SceneBuilder, state: &WizardState, x: u64, w: u64) {
    let lang = state.lang;
    let tz = TIMEZONES[state.tz_index.min(TIMEZONES.len() - 1)];
    let disk_desc = state
        .disks
        .get(state.selected_disk)
        .map(|d| format!("{} ({} MiB)", d.driver.to_ascii_uppercase(), d.mib))
        .unwrap_or_else(|| String::from("auto"));

    sb.card(x, 54, w, 174);
    sb.cmds.push(cmd_text(
        x + 14,
        68,
        sb.pal.text,
        tr(lang, "Resumen de la instalacion:", "Installation summary:"),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        96,
        sb.pal.muted,
        &format!(
            "Idioma/Lang: {} | Teclado/Key: {} | Tema: {}",
            state.lang.code(),
            state.keymap,
            state.theme
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        120,
        sb.pal.muted,
        &format!("Zona/TZ: {} | Red/Net: {}", tz.id, state.net_profile),
    ));
    let mode_desc = if state.install_mode == "dualboot" {
        tr(
            lang,
            "Dual-Boot (conservar SO existente)",
            "Dual-Boot (preserve existing OS)",
        )
    } else {
        tr(lang, "Borrar disco (GPT limpio)", "Erase Disk (clean GPT)")
    };
    sb.cmds.push(cmd_text(
        x + 14,
        144,
        sb.pal.muted,
        &fit_line(
            &format!("Disco: {} | Modo: {}", disk_desc, mode_desc),
            w.saturating_sub(28),
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        168,
        sb.pal.muted,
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
            w.saturating_sub(28),
        ),
    ));
    sb.cmds.push(cmd_text(
        x + 14,
        192,
        sb.pal.muted,
        &fit_line(
            &format!("Apps: {} | IA: {}", state.apps_summary(), state.ai_policy),
            w.saturating_sub(28),
        ),
    ));

    // Action / progress card.
    sb.card(x, 242, w, 146);
    let bar_x = x + 14;
    let bar_w = w.saturating_sub(28);
    let fill_w = (bar_w * state.install_percent.min(100)) / 100;
    sb.cmds.push(cmd_text(
        bar_x,
        254,
        sb.pal.text,
        &format!(
            "{}: {}% ({})",
            tr(lang, "Progreso", "Progress"),
            state.install_percent,
            state.install_state
        ),
    ));
    sb.cmds
        .push(cmd_rect("fill_rect", bar_x, 280, bar_w, 22, sb.pal.bar_bg));
    if fill_w > 0 {
        sb.cmds
            .push(cmd_rect("fill_rect", bar_x, 280, fill_w, 22, sb.pal.active));
    }
    sb.cmds
        .push(cmd_rect("border", bar_x, 280, bar_w, 22, sb.pal.border));
    let msg_fit = fit_line(&state.install_message, bar_w);
    sb.cmds.push(cmd_text(bar_x, 310, sb.pal.muted, &msg_fit));

    if state.install_state == "idle" || state.install_state == "failed" {
        let (btn_lbl, btn_col, btn_w) = if state.install_mode == "dualboot" {
            (
                tr(
                    lang,
                    "Instalar Dual-Boot (Seguro)",
                    "Install Dual-Boot (Safe)",
                ),
                sb.pal.active,
                258,
            )
        } else {
            (
                tr(lang, "Borrar disco e Instalar", "Erase Disk & Install"),
                sb.pal.danger,
                236,
            )
        };
        sb.add_button(
            NODE_BTN_INSTALL,
            "InstallNow",
            btn_lbl,
            (bar_x, 342, btn_w, 34),
            btn_col,
        );
    } else if state.install_state == "done" {
        sb.add_button(
            NODE_BTN_REBOOT,
            "RebootNow",
            tr(lang, "Reiniciar ahora", "Reboot Now"),
            (bar_x, 342, 180, 34),
            sb.pal.active,
        );
        sb.add_button(
            NODE_BTN_POWEROFF,
            "PowerOffNow",
            tr(lang, "Apagar equipo", "Power Off"),
            (bar_x + 194, 342, 170, 34),
            sb.pal.accent,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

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
                    .filter(|c| c.get("kind").and_then(Value::as_str) == Some("text"))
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

                // Hardware card (lowest Step 0 card, y=274..366) must stay strictly above StatusLine.
                let status_node = children
                    .iter()
                    .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_STATUS))
                    .expect("StatusLine node must exist");
                let status_y = node_bounds(status_node).1;
                assert!(
                    366 < status_y,
                    "Step 0 cards (bottom=366) must stay strictly above StatusLine (y={status_y}) at {w}x{h}"
                );
            }
        }
    }
}
