// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and 2D draw-command renderer for `/bin/login-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    LoginMode, LoginState, NODE_BTN_POWEROFF, NODE_BTN_REBOOT, NODE_BTN_SIGN_IN, NODE_HEADING,
    NODE_INPUT_PASS, NODE_INPUT_USER, NODE_STATUS, NODE_WINDOW,
};

struct Palette {
    bg: u64,
    card: u64,
    border: u64,
    accent: u64,
    active: u64,
    danger: u64,
    input: u64,
    text: u64,
    muted: u64,
    btn_text: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF0_F4FA,
            card: 0xFFFF_FFFF,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            active: 0xFF1F_8A5B,
            danger: 0xFFC5_3030,
            input: 0xFFF8_FAFC,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            btn_text: 0xFFFF_FFFF,
        }
    } else {
        Palette {
            bg: 0xFF0E_1622,
            card: 0xFF17_2334,
            border: 0xFF2E_4663,
            accent: 0xFF2D_74C4,
            active: 0xFF24_8256,
            danger: 0xFFB8_3B4A,
            input: 0xFF0B_111A,
            text: 0xFFEA_F2FB,
            muted: 0xFF8F_A8C4,
            btn_text: 0xFFFF_FFFF,
        }
    }
}

fn tr<'a>(es: bool, spanish: &'a str, english: &'a str) -> &'a str {
    if es { spanish } else { english }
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

pub fn build_scene(state: &LoginState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(460);
    let ch = h.saturating_sub(28).max(300);
    let pal = palette_for(&state.theme);
    let es = state.lang == "es";

    let mut cmds = vec![cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg)];

    // Top banner card
    let card_x = 24u64;
    let card_w = cw.saturating_sub(48);
    cmds.push(cmd_rect("fill_rect", card_x, 18, card_w, 66, pal.card));
    cmds.push(cmd_rect("border", card_x, 18, card_w, 66, pal.border));

    let heading = match state.mode {
        LoginMode::Login => tr(es, "Iniciar sesion en RusticOS", "Sign in to RusticOS"),
        LoginMode::Lock => tr(
            es,
            "Pantalla bloqueada — RusticOS",
            "Screen Locked — RusticOS",
        ),
    };
    cmds.push(cmd_text(card_x + 16, 30, pal.text, heading));
    let sub = format!(
        "{}: {} | {}: {}",
        tr(es, "Equipo", "Host"),
        state.hostname,
        tr(es, "Zona", "TZ"),
        state.timezone
    );
    cmds.push(cmd_text(
        card_x + 16,
        54,
        pal.muted,
        &fit_line(&sub, card_w.saturating_sub(32)),
    ));

    // Credentials card
    cmds.push(cmd_rect("fill_rect", card_x, 98, card_w, 162, pal.card));
    cmds.push(cmd_rect("border", card_x, 98, card_w, 162, pal.border));

    let input_x = card_x + 136;
    let input_w = card_w.saturating_sub(152);
    cmds.push(cmd_text(
        card_x + 16,
        122,
        pal.muted,
        tr(es, "Usuario:", "Username:"),
    ));
    cmds.push(cmd_rect("fill_rect", input_x, 114, input_w, 30, pal.input));
    cmds.push(cmd_rect(
        "border",
        input_x,
        114,
        input_w,
        30,
        if state.focused_input == NODE_INPUT_USER {
            pal.accent
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(
        input_x + 8,
        122,
        pal.text,
        &fit_line(&state.username, input_w.saturating_sub(16)),
    ));

    cmds.push(cmd_text(
        card_x + 16,
        166,
        pal.muted,
        tr(es, "Contrasena:", "Password:"),
    ));
    cmds.push(cmd_rect("fill_rect", input_x, 158, input_w, 30, pal.input));
    cmds.push(cmd_rect(
        "border",
        input_x,
        158,
        input_w,
        30,
        if state.focused_input == NODE_INPUT_PASS {
            pal.accent
        } else {
            pal.border
        },
    ));
    let masked = if state.password.is_empty() {
        String::from(tr(
            es,
            "Introduce tu contrasena...",
            "Enter your password...",
        ))
    } else {
        "*".repeat(state.password.len().min(32))
    };
    cmds.push(cmd_text(
        input_x + 8,
        166,
        if state.password.is_empty() {
            pal.muted
        } else {
            pal.text
        },
        &fit_line(&masked, input_w.saturating_sub(16)),
    ));

    let sign_label = match state.mode {
        LoginMode::Login => tr(es, "Entrar", "Sign In"),
        LoginMode::Lock => tr(es, "Desbloquear", "Unlock"),
    };
    cmds.push(cmd_rect("fill_rect", input_x, 206, 156, 34, pal.active));
    cmds.push(cmd_rect("border", input_x, 206, 156, 34, pal.border));
    cmds.push(cmd_text(input_x + 14, 215, pal.btn_text, sign_label));

    // Error / status line
    let status_col = if state.error_flash {
        pal.danger
    } else {
        pal.muted
    };
    cmds.push(cmd_text(
        card_x,
        272,
        status_col,
        &fit_line(&state.status_line, card_w),
    ));

    // Bottom power controls (Reboot / Power Off)
    let btn_y = ch.saturating_sub(44);
    cmds.push(cmd_rect("fill_rect", card_x, btn_y, 130, 30, pal.accent));
    cmds.push(cmd_rect("border", card_x, btn_y, 130, 30, pal.border));
    cmds.push(cmd_text(
        card_x + 12,
        btn_y + 7,
        pal.btn_text,
        tr(es, "Reiniciar", "Reboot"),
    ));

    cmds.push(cmd_rect(
        "fill_rect",
        card_x + 142,
        btn_y,
        130,
        30,
        pal.danger,
    ));
    cmds.push(cmd_rect("border", card_x + 142, btn_y, 130, 30, pal.border));
    cmds.push(cmd_text(
        card_x + 154,
        btn_y + 7,
        pal.btn_text,
        tr(es, "Apagar", "Power Off"),
    ));

    let nodes = vec![
        node(
            NODE_WINDOW,
            "window",
            "RusticOS Login",
            "",
            "",
            false,
            (0, 0, cw, ch),
            &[],
            &[
                NODE_HEADING,
                NODE_INPUT_USER,
                NODE_INPUT_PASS,
                NODE_BTN_SIGN_IN,
                NODE_STATUS,
                NODE_BTN_REBOOT,
                NODE_BTN_POWEROFF,
            ],
        ),
        node(
            NODE_HEADING,
            "heading",
            "LoginHeading",
            heading,
            "",
            false,
            (card_x + 16, 30, card_w.saturating_sub(32), 24),
            &[],
            &[],
        ),
        node(
            NODE_INPUT_USER,
            "text_input",
            "LoginUser",
            &state.username,
            &state.username,
            state.focused_input == NODE_INPUT_USER,
            (input_x, 114, input_w, 30),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_INPUT_PASS,
            "text_input",
            "LoginPass",
            &masked,
            &state.password,
            state.focused_input == NODE_INPUT_PASS,
            (input_x, 158, input_w, 30),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_SIGN_IN,
            "button",
            "SignInBtn",
            sign_label,
            "",
            false,
            (input_x, 206, 156, 34),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_STATUS,
            "label",
            "LoginStatus",
            &state.status_line,
            "",
            false,
            (card_x, 272, card_w, 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_REBOOT,
            "button",
            "LoginReboot",
            tr(es, "Reiniciar", "Reboot"),
            "",
            false,
            (card_x, btn_y, 130, 30),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_POWEROFF,
            "button",
            "LoginPowerOff",
            tr(es, "Apagar", "Power Off"),
            "",
            false,
            (card_x + 142, btn_y, 130, 30),
            &["focus", "click"],
            &[],
        ),
    ];

    (nodes, cmds)
}
