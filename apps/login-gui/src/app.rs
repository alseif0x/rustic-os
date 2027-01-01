// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/login-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{
        ShellThemeSnapshot, TextFieldOutcome, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN,
        encode_cmds_to_binary, open_window_request, parse_shell_config, query_shell_config_request,
        set_scene_binary_request,
    },
};

use crate::scene::build_scene_with_ui;
use crate::view::{LoginViewState, PowerConfirmAction, dispatch_text_field};

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_INPUT_USER: u64 = 2;
pub const NODE_INPUT_PASS: u64 = 3;
pub const NODE_BTN_SIGN_IN: u64 = 4;
pub const NODE_STATUS: u64 = 5;
pub const NODE_BTN_REBOOT: u64 = 6;
pub const NODE_BTN_POWEROFF: u64 = 7;
pub const NODE_BTN_KEYMAP: u64 = 8;
pub const NODE_BTN_PASS_REVEAL: u64 = 9;
pub const NODE_STATUS_PILL: u64 = 10;
pub const NODE_BTN_POWER_CONFIRM: u64 = 11;
pub const NODE_BTN_POWER_CANCEL: u64 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginMode {
    Login,
    Lock,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub mode: LoginMode,
    pub max_idle_polls: u64,
}

impl Default for LoginConfig {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            w: 1280,
            h: 800,
            mode: LoginMode::Login,
            max_idle_polls: 0,
        }
    }
}

impl LoginConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k == "mode" {
                    cfg.mode = if v == "lock" {
                        LoginMode::Lock
                    } else {
                        LoginMode::Login
                    };
                } else if let Ok(n) = v.parse::<u64>() {
                    match k {
                        "win_x" => cfg.x = n,
                        "win_y" => cfg.y = n,
                        "win_w" => cfg.w = n.clamp(460, 3840),
                        "win_h" => cfg.h = n.clamp(320, 2160),
                        "max_polls" => cfg.max_idle_polls = n,
                        _ => {}
                    }
                }
            }
        }
        cfg
    }
}

pub trait LoginBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
    fn wall_secs(&self) -> u64 {
        0
    }
}

#[derive(Clone, Debug)]
pub struct LoginState {
    pub mode: LoginMode,
    pub lang: String,
    pub theme: String,
    pub keymap: String,
    pub shell_theme: ShellThemeSnapshot,
    pub wall_secs: u64,
    pub ntp_offset_secs: i64,
    pub ntp_synced: bool,
    pub tz_offset_min: Option<i64>,
    pub hostname: String,
    pub timezone: String,
    pub username: String,
    pub password: String,
    pub focused_input: u64,
    pub status_line: String,
    pub error_flash: bool,
    pub initial_setup: bool,
    pub authenticated: bool,
    /// Pull keyboard focus back to `focused_input` on the next redraw (after a failed sign-in).
    pub refocus: bool,
}

impl LoginState {
    fn new(mode: LoginMode) -> Self {
        Self {
            mode,
            lang: String::from("en"),
            theme: String::from("dark"),
            keymap: String::from("us"),
            refocus: false,
            shell_theme: ShellThemeSnapshot::default(),
            wall_secs: 0,
            ntp_offset_secs: 0,
            ntp_synced: false,
            tz_offset_min: None,
            hostname: String::from("rustic-os"),
            timezone: String::from("UTC"),
            username: String::from("user"),
            password: String::new(),
            focused_input: NODE_INPUT_PASS,
            status_line: String::from("Enter password to unlock session and /vault"),
            error_flash: false,
            initial_setup: false,
            authenticated: false,
        }
    }
}

pub(crate) fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn query_display_bounds(bus: &mut impl LoginBus, cfg: &LoginConfig) -> (u64, u64) {
    if let Ok(resp) = bus.call(&rbus_req("ui", "info", "service:ui", Vec::new()))
        && resp.status.is_ok()
    {
        let fw = resp
            .payload
            .get("width")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let fh = resp
            .payload
            .get("height")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if fw >= 640 && fh >= 480 {
            return (fw.min(3840), fh.min(2160));
        }
    }
    (cfg.w.clamp(460, 3840), cfg.h.clamp(320, 2160))
}

fn open_window(bus: &mut impl LoginBus, w: u64, h: u64, title: &str) -> Result<u64, &'static str> {
    let req = open_window_request(title, 0, 0, w, h, WIN_FLAG_FULLSCREEN | WIN_FLAG_FRAMELESS);
    let open = bus.call(&req).map_err(|_| "open_failed")?;
    if open.status.is_err() {
        return Err("open_rejected");
    }
    open.payload
        .get("window_id")
        .and_then(Value::as_u64)
        .ok_or("missing_window_id")
}

fn push_scene(
    bus: &mut impl LoginBus,
    window_id: u64,
    state: &LoginState,
    ui: &mut LoginViewState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene_with_ui(state, ui, w, h);
    let bin = encode_cmds_to_binary(&cmds);
    let resp = bus
        .call(&set_scene_binary_request(window_id, nodes, bin))
        .map_err(|_| "set_scene_failed")?;
    if resp.status.is_err() {
        return Err("set_scene_rejected");
    }
    Ok(())
}

fn sync_shell_appearance(bus: &mut impl LoginBus, state: &mut LoginState) {
    let mut snap = ShellThemeSnapshot::default();
    let mut theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        snap = parse_shell_config(&resp.payload);
        if resp.payload.get("theme").and_then(Value::as_str).is_some()
            || resp
                .payload
                .get("theme_pack")
                .and_then(Value::as_str)
                .is_some()
        {
            theme_from_shell = true;
        }
        if let Some(layout) = resp.payload.get("layout").and_then(Value::as_str) {
            snap.layout_mode = String::from(layout);
        }
        if let Some(topbar) = resp.payload.get("topbar").and_then(Value::as_str) {
            snap.top_bar_mode = String::from(topbar);
        }
        if let Some(ctrl) = resp.payload.get("controls").and_then(Value::as_str) {
            snap.controls_side = String::from(ctrl);
        }
    }
    if !theme_from_shell {
        if let Ok(resp) = bus.call(&rbus_req("ui", "theme", "service:ui", Vec::new()))
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            state.theme = String::from(t);
            snap.dark = !t.eq_ignore_ascii_case("light");
        } else {
            snap.dark = !state.theme.eq_ignore_ascii_case("light");
        }
    } else {
        state.theme = String::from(if snap.dark { "dark" } else { "light" });
    }
    state.shell_theme = snap;

    if let Ok(resp) = bus.call(&rbus_req("ui", "keymap", "service:ui", Vec::new()))
        && resp.status.is_ok()
        && let Some(km) = resp.payload.get("keymap").and_then(Value::as_str)
        && !km.is_empty()
    {
        state.keymap = String::from(km);
    } else {
        state.keymap = String::from(if state.lang == "es" { "es" } else { "us" });
    }
}

fn refresh_session_meta(bus: &mut impl LoginBus, state: &mut LoginState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        if let Some(u) = resp.payload.get("user").and_then(Value::as_str)
            && !u.is_empty()
        {
            state.username = String::from(u);
        }
        if let Some(t) = resp.payload.get("theme").and_then(Value::as_str) {
            state.theme = String::from(t);
        }
        if let Some(l) = resp.payload.get("lang").and_then(Value::as_str) {
            state.lang = String::from(l);
        }
        if let Some(h) = resp.payload.get("hostname").and_then(Value::as_str) {
            state.hostname = String::from(h);
        }
        if let Some(tz) = resp.payload.get("timezone").and_then(Value::as_str) {
            state.timezone = String::from(tz);
        }
        if let Some(mins) = resp
            .payload
            .get("tz_offset_min")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<i64>().ok())
        {
            state.tz_offset_min = Some(mins.clamp(-720, 840));
        }
        if let Some(synced) = resp.payload.get("ntp_synced").and_then(Value::as_bool) {
            state.ntp_synced = synced;
        }
        if let Some(off) = resp
            .payload
            .get("ntp_offset_secs")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<i64>().ok())
        {
            state.ntp_offset_secs = off;
        }
        if let Some(configured) = resp
            .payload
            .get("shadow_configured")
            .and_then(Value::as_bool)
        {
            state.initial_setup = !configured;
        } else if let Some(hp) = resp.payload.get("has_password").and_then(Value::as_bool) {
            state.initial_setup = !hp;
        }
    }
    sync_shell_appearance(bus, state);
    state.wall_secs = bus.wall_secs();
    state.status_line = if state.initial_setup {
        if state.lang == "es" {
            String::from("Configuración inicial: crea una contraseña de administrador")
        } else {
            String::from("Initial Admin Setup: create an administrator password")
        }
    } else if state.lang == "es" {
        String::from("Introduce tu contraseña para acceder y desbloquear /vault")
    } else {
        String::from("Enter password to sign in and unlock /vault")
    };
}

fn toggle_keymap(bus: &mut impl LoginBus, state: &mut LoginState) {
    let next = if state.keymap.eq_ignore_ascii_case("es") {
        "us"
    } else {
        "es"
    };
    let _ = bus.call(&rbus_req(
        "ui",
        "keymap",
        "service:ui",
        vec![(String::from("layout"), Value::Str(String::from(next)))],
    ));
    state.keymap = String::from(next);
    state.error_flash = false;
    state.status_line = if state.lang == "es" {
        format!("Teclado cambiado a {}", next.to_ascii_uppercase())
    } else {
        format!("Keyboard layout: {}", next.to_ascii_uppercase())
    };
}

fn attempt_login(bus: &mut impl LoginBus, state: &mut LoginState) {
    if state.password.trim().is_empty() {
        state.authenticated = false;
        state.error_flash = true;
        state.password.clear();
        state.focused_input = NODE_INPUT_PASS;
        state.refocus = true;
        state.status_line = if state.lang == "es" {
            String::from("Contraseña requerida. No se permite acceso vacío.")
        } else {
            String::from("Password required. Empty login is not allowed.")
        };
        return;
    }

    if state.initial_setup {
        let setup_resp = bus.call(&rbus_req(
            "session",
            "set_password",
            "service:session",
            vec![
                (String::from("username"), Value::Str(state.username.clone())),
                (
                    String::from("new_password"),
                    Value::Str(state.password.clone()),
                ),
            ],
        ));
        match setup_resp {
            Ok(r) if r.status.is_ok() => {
                state.initial_setup = false;
            }
            _ => {
                state.authenticated = false;
                state.error_flash = true;
                state.password.clear();
                state.focused_input = NODE_INPUT_PASS;
                state.refocus = true;
                state.status_line = if state.lang == "es" {
                    String::from("No se pudo crear la contraseña inicial de admin.")
                } else {
                    String::from("Failed to initialize administrator password.")
                };
                return;
            }
        }
    }

    let resp = bus.call(&rbus_req(
        "session",
        "login",
        "service:session",
        vec![
            (String::from("username"), Value::Str(state.username.clone())),
            (String::from("password"), Value::Str(state.password.clone())),
        ],
    ));
    match resp {
        Ok(r) if r.status.is_ok() => {
            state.authenticated = true;
            state.error_flash = false;
            state.password.clear();
            let vault_ok = r
                .payload
                .get("vault_unlocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            state.status_line = if state.lang == "es" {
                format!(
                    "Bienvenido, {}{}",
                    state.username,
                    if vault_ok { " (/vault listo)" } else { "" }
                )
            } else {
                format!(
                    "Welcome, {}{}",
                    state.username,
                    if vault_ok { " (/vault unlocked)" } else { "" }
                )
            };
        }
        _ => {
            state.authenticated = false;
            state.error_flash = true;
            state.password.clear();
            state.focused_input = NODE_INPUT_PASS;
            state.refocus = true;
            state.status_line = if state.lang == "es" {
                String::from("Credenciales incorrectas. Inténtalo de nuevo.")
            } else {
                String::from("Invalid credentials. Please try again.")
            };
        }
    }
}

fn execute_power_action(
    bus: &mut impl LoginBus,
    state: &mut LoginState,
    ui: &mut LoginViewState,
    action: PowerConfirmAction,
) {
    ui.pending_power_confirm = None;
    let _ = bus.call(&rbus_req(
        "sys",
        "power",
        "service:sys",
        vec![(
            String::from("action"),
            Value::Str(String::from(action.as_rbus_action())),
        )],
    ));
    state.error_flash = false;
    state.status_line = match action {
        PowerConfirmAction::Reboot => {
            if state.lang == "es" {
                String::from("Reiniciando...")
            } else {
                String::from("Rebooting...")
            }
        }
        PowerConfirmAction::PowerOff => {
            if state.lang == "es" {
                String::from("Apagando...")
            } else {
                String::from("Powering off...")
            }
        }
    };
}

/// Executes the interactive Display Manager / Lock Screen loop.
pub fn execute(bus: &mut impl LoginBus, cfg: &LoginConfig) -> Result<(), &'static str> {
    let mut state = LoginState::new(cfg.mode);
    refresh_session_meta(bus, &mut state);
    let mut ui = LoginViewState::from_login_state(&state);
    ui.refresh_telemetry(bus);

    let title = match cfg.mode {
        LoginMode::Login => "RusticOS Login",
        LoginMode::Lock => "RusticOS Lock Screen",
    };
    let (mut w, mut h) = query_display_bounds(bus, cfg);
    let mut window_id = open_window(bus, w, h, title)?;
    push_scene(bus, window_id, &state, &mut ui, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut dismissed_unauth = false;
        for poll_idx in 0..16 {
            let mut poll_args = vec![(String::from("window_id"), Value::U64(window_id))];
            if poll_idx == 0 && cfg.max_idle_polls == 0 {
                poll_args.push((String::from("wait_ticks"), Value::U64(10)));
            }
            let poll = bus
                .call(&rbus_req("ui", "poll_event", "service:ui", poll_args))
                .map_err(|_| "poll_failed")?;
            if poll.status.is_err() {
                // Window closed externally (e.g. logout/reboot teardown by supervisor):
                // exit cleanly rather than triggering a respawn loop.
                return Ok(());
            }
            let has_event = poll
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                break;
            }
            handled_any = true;
            idle_polls = 0;

            let node_id = poll
                .payload
                .get("node_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let action = poll
                .payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("");
            let arg = poll
                .payload
                .get("arg")
                .and_then(Value::as_str)
                .unwrap_or("");

            if action == "close" {
                if !state.authenticated {
                    dismissed_unauth = true;
                }
                break;
            }
            if action == "resize" {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    w = nw.clamp(460, 3840);
                    h = nh.clamp(320, 2160);
                }
                continue;
            }

            let user_editable = state.mode == LoginMode::Login || state.initial_setup;

            match (node_id, action) {
                (_, "shell_config_changed") => {
                    sync_shell_appearance(bus, &mut state);
                }
                (_, "window_blur") => {
                    state.focused_input = 0;
                    ui.user_field.focused = false;
                    ui.pass_field.focused = false;
                    ui.pending_power_confirm = None;
                }
                (_, "focus_changed") => {
                    let fid = arg.trim().parse::<u64>().unwrap_or(0);
                    state.focused_input = if fid == NODE_INPUT_PASS {
                        NODE_INPUT_PASS
                    } else if fid == NODE_INPUT_USER && user_editable {
                        NODE_INPUT_USER
                    } else {
                        0
                    };
                    ui.sync_from_state(&state);
                }
                (_, "key" | "key_down") if arg == "Escape" => {
                    if ui.pending_power_confirm.take().is_some() {
                        state.error_flash = false;
                        state.status_line = if state.lang == "es" {
                            String::from("Acción de energía cancelada.")
                        } else {
                            String::from("Power action cancelled.")
                        };
                    }
                }
                (_, "key" | "key_down") if arg == "Tab" || arg == "Shift+Tab" => {
                    ui.pending_power_confirm = None;
                    if user_editable {
                        state.focused_input = if state.focused_input == NODE_INPUT_USER {
                            NODE_INPUT_PASS
                        } else {
                            NODE_INPUT_USER
                        };
                        state.refocus = true;
                        ui.sync_from_state(&state);
                    }
                }
                (NODE_BTN_PASS_REVEAL, "click") => {
                    ui.pending_power_confirm = None;
                    ui.toggle_password_reveal();
                    state.focused_input = NODE_INPUT_PASS;
                    state.refocus = true;
                    ui.sync_from_state(&state);
                }
                (NODE_INPUT_USER, act)
                    if user_editable
                        && matches!(
                            act,
                            "focus"
                                | "click"
                                | "double_click"
                                | "triple_click"
                                | "drag"
                                | "set_value"
                                | "text"
                                | "key"
                                | "key_down"
                                | "paste"
                                | "clipboard_paste"
                                | "copy"
                                | "clipboard_copy"
                                | "cut"
                                | "clipboard_cut"
                                | "select_all"
                                | "shortcut"
                        ) =>
                {
                    ui.pending_power_confirm = None;
                    ui.user_field.focused = true;
                    ui.pass_field.focused = false;
                    let out = dispatch_text_field(&mut ui.user_field, act, arg, bus);
                    ui.sync_to_state(&mut state);
                    if out == TextFieldOutcome::Submitted {
                        state.focused_input = NODE_INPUT_PASS;
                        state.refocus = true;
                        ui.sync_from_state(&state);
                    }
                }
                (NODE_INPUT_USER, "submit") => {
                    ui.pending_power_confirm = None;
                    state.focused_input = NODE_INPUT_PASS;
                    state.refocus = true;
                    ui.sync_from_state(&state);
                }
                (NODE_INPUT_PASS, act)
                    if matches!(
                        act,
                        "focus"
                            | "click"
                            | "double_click"
                            | "triple_click"
                            | "drag"
                            | "set_value"
                            | "text"
                            | "key"
                            | "key_down"
                            | "paste"
                            | "clipboard_paste"
                            | "copy"
                            | "clipboard_copy"
                            | "cut"
                            | "clipboard_cut"
                            | "select_all"
                            | "shortcut"
                    ) =>
                {
                    ui.pending_power_confirm = None;
                    ui.pass_field.focused = true;
                    ui.user_field.focused = false;
                    let prev_pass = ui.pass_field.text.clone();
                    let out = dispatch_text_field(&mut ui.pass_field, act, arg, bus);
                    ui.sync_to_state(&mut state);
                    if state.password != prev_pass {
                        state.error_flash = false;
                    }
                    if out == TextFieldOutcome::Submitted {
                        attempt_login(bus, &mut state);
                        ui.sync_from_state(&state);
                        if state.authenticated {
                            break;
                        }
                    }
                }
                (0, act)
                    if matches!(
                        act,
                        "text"
                            | "key"
                            | "key_down"
                            | "paste"
                            | "clipboard_paste"
                            | "copy"
                            | "clipboard_copy"
                            | "cut"
                            | "clipboard_cut"
                            | "select_all"
                            | "shortcut"
                    ) =>
                {
                    ui.pending_power_confirm = None;
                    if state.focused_input == NODE_INPUT_USER && user_editable {
                        let out = dispatch_text_field(&mut ui.user_field, act, arg, bus);
                        ui.sync_to_state(&mut state);
                        if out == TextFieldOutcome::Submitted {
                            state.focused_input = NODE_INPUT_PASS;
                            ui.sync_from_state(&state);
                        }
                    } else if state.focused_input == NODE_INPUT_PASS {
                        let prev_pass = ui.pass_field.text.clone();
                        let out = dispatch_text_field(&mut ui.pass_field, act, arg, bus);
                        ui.sync_to_state(&mut state);
                        if state.password != prev_pass {
                            state.error_flash = false;
                        }
                        if out == TextFieldOutcome::Submitted {
                            attempt_login(bus, &mut state);
                            ui.sync_from_state(&state);
                            if state.authenticated {
                                break;
                            }
                        }
                    }
                }
                (NODE_INPUT_PASS, "submit") | (NODE_BTN_SIGN_IN, "click") => {
                    ui.pending_power_confirm = None;
                    attempt_login(bus, &mut state);
                    ui.sync_from_state(&state);
                    if state.authenticated {
                        break;
                    }
                }
                (NODE_BTN_KEYMAP, "click") => {
                    ui.pending_power_confirm = None;
                    toggle_keymap(bus, &mut state);
                }
                (NODE_BTN_REBOOT, "click") => {
                    if arg.eq_ignore_ascii_case("confirm")
                        || ui.pending_power_confirm == Some(PowerConfirmAction::Reboot)
                    {
                        execute_power_action(bus, &mut state, &mut ui, PowerConfirmAction::Reboot);
                    } else {
                        ui.pending_power_confirm = Some(PowerConfirmAction::Reboot);
                        state.error_flash = false;
                        state.status_line = if state.lang == "es" {
                            String::from("Pulsa Reiniciar de nuevo o Confirmar para reiniciar.")
                        } else {
                            String::from("Click Reboot again or Confirm to restart.")
                        };
                    }
                }
                (NODE_BTN_POWEROFF, "click") => {
                    if arg.eq_ignore_ascii_case("confirm")
                        || ui.pending_power_confirm == Some(PowerConfirmAction::PowerOff)
                    {
                        execute_power_action(
                            bus,
                            &mut state,
                            &mut ui,
                            PowerConfirmAction::PowerOff,
                        );
                    } else {
                        ui.pending_power_confirm = Some(PowerConfirmAction::PowerOff);
                        state.error_flash = false;
                        state.status_line = if state.lang == "es" {
                            String::from("Pulsa Apagar de nuevo o Confirmar para apagar.")
                        } else {
                            String::from("Click Power Off again or Confirm to shut down.")
                        };
                    }
                }
                (NODE_BTN_POWER_CONFIRM, "click") => {
                    if let Some(pending) = ui.pending_power_confirm {
                        execute_power_action(bus, &mut state, &mut ui, pending);
                    }
                }
                (NODE_BTN_POWER_CANCEL, "click") => {
                    ui.pending_power_confirm = None;
                    state.error_flash = false;
                    state.status_line = if state.lang == "es" {
                        String::from("Acción de energía cancelada.")
                    } else {
                        String::from("Power action cancelled.")
                    };
                }
                _ => {}
            }
        }

        if state.authenticated {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            return Ok(());
        }

        // Prevent lock-screen bypass: if the user clicked [X] without authenticating, reopen!
        if dismissed_unauth {
            match open_window(bus, w, h, title) {
                Ok(new_id) => {
                    window_id = new_id;
                    state.error_flash = true;
                    state.status_line = if state.lang == "es" {
                        String::from("Autenticación requerida para acceder al sistema.")
                    } else {
                        String::from("Authentication required to unlock desktop.")
                    };
                    push_scene(bus, window_id, &state, &mut ui, w, h)?;
                    continue;
                }
                Err(_) => return Ok(()),
            }
        }

        let now = bus.wall_secs();
        let mut clock_changed = now > 0 && (now / 60) != (state.wall_secs / 60);
        if clock_changed {
            state.wall_secs = now;
        }
        // Pre-login Wi-Fi + NTP sync completes asynchronously a few seconds after login-gui
        // launches; poll `session.status` gently until `ntp_synced` settles so the displayed
        // clock snaps to exact wall time without waiting for a login.
        if !state.ntp_synced
            && idle_polls > 0
            && idle_polls.is_multiple_of(60)
            && let Ok(resp) = bus.call(&rbus_req(
                "session",
                "status",
                "service:session",
                Vec::new(),
            ))
            && resp.status.is_ok()
        {
            let prev_off = state.ntp_offset_secs;
            let prev_tz = state.tz_offset_min;
            if let Some(mins) = resp
                .payload
                .get("tz_offset_min")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
            {
                state.tz_offset_min = Some(mins.clamp(-720, 840));
            }
            if let Some(synced) = resp.payload.get("ntp_synced").and_then(Value::as_bool) {
                state.ntp_synced = synced;
            }
            if let Some(off) = resp
                .payload
                .get("ntp_offset_secs")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
            {
                state.ntp_offset_secs = off;
            }
            if state.ntp_offset_secs != prev_off || state.tz_offset_min != prev_tz {
                state.wall_secs = now;
                clock_changed = true;
            }
        }

        let refocusing = core::mem::take(&mut state.refocus);
        if refocusing {
            // Release focus once for legacy compositors, then push the target with
            // explicit `focus_request` so the compositor immediately restores input focus.
            let target = core::mem::take(&mut state.focused_input);
            push_scene(bus, window_id, &state, &mut ui, w, h)?;
            state.focused_input = target;
            state.refocus = true;
        }
        if handled_any || clock_changed || refocusing {
            push_scene(bus, window_id, &state, &mut ui, w, h)?;
            state.refocus = false;
            continue;
        }

        idle_polls += 1;
        if cfg.max_idle_polls > 0 && idle_polls >= cfg.max_idle_polls {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }
        bus.sleep_briefly();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockLoginBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        opens: u64,
        last_open_flags: u64,
        last_open_size: (u64, u64),
        last_cmd_count: usize,
        closes: u64,
        keymap: String,
        attempts: Vec<(String, String)>,
        shell_config_not_found: bool,
    }

    fn ok_resp(payload: Value) -> CallResponse {
        CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 1,
        }
    }

    fn err_resp(err: RBusError) -> CallResponse {
        CallResponse {
            status: Err(err),
            new_version: None,
            payload: Value::Null,
            audit_seq: 1,
        }
    }

    impl LoginBus for MockLoginBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "info") => Ok(ok_resp(Value::Map(vec![
                    (String::from("width"), Value::U64(1440)),
                    (String::from("height"), Value::U64(900)),
                ]))),
                ("ui", "shell_config") => {
                    if self.shell_config_not_found {
                        Err(RBusError::NotFound)
                    } else {
                        Ok(ok_resp(Value::Map(vec![
                            (String::from("accent"), Value::Str(String::from("ember"))),
                            (String::from("wallpaper"), Value::Str(String::from("ember"))),
                        ])))
                    }
                }
                ("ui", "keymap") => {
                    if let Some(l) = req.arg("layout").and_then(Value::as_str) {
                        self.keymap = String::from(l);
                    }
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("keymap"),
                        Value::Str(self.keymap.clone()),
                    )])))
                }
                ("ui", "open") => {
                    self.opens += 1;
                    self.last_open_flags = req.arg("flags").and_then(Value::as_u64).unwrap_or(0);
                    self.last_open_size = (
                        req.arg("w").and_then(Value::as_u64).unwrap_or(0),
                        req.arg("h").and_then(Value::as_u64).unwrap_or(0),
                    );
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("window_id"),
                        Value::U64(self.opens),
                    )])))
                }
                ("ui", "set_scene") => {
                    let cmd_count = match req.arg("scene_bin") {
                        Some(Value::Bytes(bin)) if bin.len() >= 4 => {
                            u32::from_le_bytes([bin[0], bin[1], bin[2], bin[3]]) as usize
                        }
                        _ => panic!("expected binary scene_bin payload"),
                    };
                    assert!(cmd_count > 0);
                    assert!(
                        cmd_count < 160,
                        "login-gui cmds should stay concise, got {cmd_count}"
                    );
                    self.last_cmd_count = cmd_count;
                    Ok(ok_resp(Value::Null))
                }
                ("ui", "close") => {
                    self.closes += 1;
                    Ok(ok_resp(Value::Null))
                }
                ("session", "status") => Ok(ok_resp(Value::Map(vec![
                    (String::from("user"), Value::Str(String::from("joe"))),
                    (String::from("theme"), Value::Str(String::from("light"))),
                    (String::from("lang"), Value::Str(String::from("es"))),
                    (
                        String::from("hostname"),
                        Value::Str(String::from("mi-rustic")),
                    ),
                    (
                        String::from("timezone"),
                        Value::Str(String::from("Europe/Madrid")),
                    ),
                ]))),
                ("session", "login") => {
                    let u = req.arg("username").and_then(Value::as_str).unwrap_or("");
                    let p = req.arg("password").and_then(Value::as_str).unwrap_or("");
                    self.attempts.push((String::from(u), String::from(p)));
                    if u == "joe" && p == "MiClave2026" {
                        Ok(ok_resp(Value::Map(vec![
                            (String::from("authenticated"), Value::Bool(true)),
                            (String::from("vault_unlocked"), Value::Bool(true)),
                        ])))
                    } else {
                        Ok(err_resp(RBusError::Denied))
                    }
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front() {
                        Ok(ok_resp(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ])))
                    } else {
                        Ok(ok_resp(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )])))
                    }
                }
                _ => Ok(ok_resp(Value::Null)),
            }
        }
        fn sleep_briefly(&mut self) {}
        fn wall_secs(&self) -> u64 {
            1_798_325_073 // 2026-12-26T22:44:33Z
        }
    }

    #[test]
    fn login_rejects_bypass_and_bad_password_then_authenticates_cleanly() {
        let mut bus = MockLoginBus {
            events: VecDeque::from(vec![
                (0, "close", ""), // Attempt to dismiss lock screen -> must reopen!
                (NODE_BTN_KEYMAP, "click", ""),
                (NODE_INPUT_PASS, "set_value", "wrong"),
                (NODE_INPUT_PASS, "submit", ""),
                (NODE_INPUT_PASS, "set_value", "MiClave2026"),
                (NODE_BTN_SIGN_IN, "click", ""),
            ]),
            opens: 0,
            last_open_flags: 0,
            last_open_size: (0, 0),
            last_cmd_count: 0,
            closes: 0,
            keymap: String::from("es"),
            attempts: Vec::new(),
            shell_config_not_found: true,
        };
        let cfg = LoginConfig {
            mode: LoginMode::Lock,
            max_idle_polls: 4,
            ..LoginConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(
            bus.opens, 2,
            "dismissing unauthenticated must reopen window"
        );
        assert_eq!(
            bus.last_open_flags,
            WIN_FLAG_FULLSCREEN | WIN_FLAG_FRAMELESS
        );
        assert_eq!(bus.last_open_size, (1440, 900));
        assert_eq!(bus.keymap, "us");
        assert_eq!(bus.closes, 1, "must close cleanly once authenticated");
        assert_eq!(
            bus.attempts,
            vec![
                (String::from("joe"), String::from("wrong")),
                (String::from("joe"), String::from("MiClave2026")),
            ]
        );
    }

    #[test]
    fn initial_admin_setup_rejects_blank_password_then_sets_password_and_logs_in() {
        struct SetupBus {
            events: VecDeque<(u64, &'static str, &'static str)>,
            shadow_pass: Option<String>,
            set_password_calls: Vec<(String, String)>,
            login_calls: Vec<(String, String)>,
            saw_setup_heading: bool,
            closes: u64,
        }

        impl LoginBus for SetupBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                match (req.service.as_str(), req.action.as_str()) {
                    ("ui", "info") => Ok(ok_resp(Value::Map(vec![
                        (String::from("width"), Value::U64(1280)),
                        (String::from("height"), Value::U64(800)),
                    ]))),
                    ("ui", "open") => Ok(ok_resp(Value::Map(vec![(
                        String::from("window_id"),
                        Value::U64(1),
                    )]))),
                    ("ui", "set_scene") => {
                        if let Some(Value::List(nodes)) = req.arg("nodes") {
                            for n in nodes {
                                if n.get("name").and_then(Value::as_str) == Some("LoginHeading")
                                    && let Some(text) = n.get("text").and_then(Value::as_str)
                                    && text.contains("Initial Admin Setup")
                                {
                                    self.saw_setup_heading = true;
                                }
                            }
                        }
                        Ok(ok_resp(Value::Null))
                    }
                    ("ui", "close") => {
                        self.closes += 1;
                        Ok(ok_resp(Value::Null))
                    }
                    ("session", "status") => Ok(ok_resp(Value::Map(vec![
                        (String::from("user"), Value::Str(String::from("joe"))),
                        (String::from("lang"), Value::Str(String::from("en"))),
                        (
                            String::from("has_password"),
                            Value::Bool(self.shadow_pass.is_some()),
                        ),
                        (
                            String::from("shadow_configured"),
                            Value::Bool(self.shadow_pass.is_some()),
                        ),
                    ]))),
                    ("session", "set_password") => {
                        let u = req.arg("username").and_then(Value::as_str).unwrap_or("");
                        let p = req
                            .arg("new_password")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        self.set_password_calls
                            .push((String::from(u), String::from(p)));
                        if p.trim().is_empty() {
                            Ok(err_resp(RBusError::Invalid))
                        } else {
                            self.shadow_pass = Some(String::from(p));
                            Ok(ok_resp(Value::Map(vec![(
                                String::from("updated"),
                                Value::Bool(true),
                            )])))
                        }
                    }
                    ("session", "login") => {
                        let u = req.arg("username").and_then(Value::as_str).unwrap_or("");
                        let p = req.arg("password").and_then(Value::as_str).unwrap_or("");
                        self.login_calls.push((String::from(u), String::from(p)));
                        if self.shadow_pass.as_deref() == Some(p) && !p.is_empty() {
                            Ok(ok_resp(Value::Map(vec![(
                                String::from("authenticated"),
                                Value::Bool(true),
                            )])))
                        } else {
                            Ok(err_resp(RBusError::Denied))
                        }
                    }
                    ("ui", "poll_event") => {
                        if let Some((nid, act, arg)) = self.events.pop_front() {
                            Ok(ok_resp(Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(nid)),
                                (String::from("action"), Value::Str(String::from(act))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ])))
                        } else {
                            Ok(ok_resp(Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )])))
                        }
                    }
                    _ => Ok(ok_resp(Value::Null)),
                }
            }
            fn sleep_briefly(&mut self) {}
        }

        let mut bus = SetupBus {
            events: VecDeque::from(vec![
                (NODE_BTN_SIGN_IN, "click", ""), // Blank password rejected locally!
                (NODE_INPUT_PASS, "set_value", "   "), // Whitespace-only password rejected locally!
                (NODE_INPUT_PASS, "submit", ""),
                (NODE_INPUT_PASS, "set_value", "FreshAdmin2026!"),
                (NODE_BTN_SIGN_IN, "click", ""),
            ]),
            shadow_pass: None,
            set_password_calls: Vec::new(),
            login_calls: Vec::new(),
            saw_setup_heading: false,
            closes: 0,
        };
        let cfg = LoginConfig {
            mode: LoginMode::Login,
            max_idle_polls: 4,
            ..LoginConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert!(bus.saw_setup_heading);
        assert_eq!(
            bus.set_password_calls,
            vec![(String::from("joe"), String::from("FreshAdmin2026!"))]
        );
        assert_eq!(
            bus.login_calls,
            vec![(String::from("joe"), String::from("FreshAdmin2026!"))]
        );
        assert_eq!(bus.closes, 1);
    }

    #[test]
    fn external_window_close_exits_cleanly_without_respawn_and_blur_clears_focus() {
        struct ExternalCloseBus {
            opens: u64,
            polls: u64,
            last_nodes: Vec<Value>,
        }
        impl LoginBus for ExternalCloseBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                match (req.service.as_str(), req.action.as_str()) {
                    ("ui", "info") => Ok(ok_resp(Value::Map(vec![
                        (String::from("width"), Value::U64(1280)),
                        (String::from("height"), Value::U64(800)),
                    ]))),
                    ("ui", "open") => {
                        self.opens += 1;
                        Ok(ok_resp(Value::Map(vec![(
                            String::from("window_id"),
                            Value::U64(self.opens),
                        )])))
                    }
                    ("ui", "set_scene") => {
                        if let Some(Value::List(nodes)) = req.arg("nodes") {
                            self.last_nodes = nodes.clone();
                        }
                        Ok(ok_resp(Value::Null))
                    }
                    ("ui", "poll_event") => {
                        self.polls += 1;
                        if self.polls == 1 {
                            Ok(ok_resp(Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(0)),
                                (
                                    String::from("action"),
                                    Value::Str(String::from("window_blur")),
                                ),
                                (String::from("arg"), Value::Str(String::new())),
                            ])))
                        } else if self.polls == 2 {
                            Ok(ok_resp(Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )])))
                        } else {
                            // Supervisor closed the window -> compositor returns NotFound.
                            Ok(CallResponse {
                                status: Err(RBusError::NotFound),
                                new_version: None,
                                payload: Value::Null,
                                audit_seq: 1,
                            })
                        }
                    }
                    _ => Ok(ok_resp(Value::Null)),
                }
            }
            fn sleep_briefly(&mut self) {}
        }

        let mut bus = ExternalCloseBus {
            opens: 0,
            polls: 0,
            last_nodes: Vec::new(),
        };
        let cfg = LoginConfig {
            mode: LoginMode::Login,
            max_idle_polls: 4,
            ..LoginConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(
            bus.opens, 1,
            "external window closure must exit cleanly instead of respawning"
        );
        // After window_blur, zero nodes should declare focused: true.
        assert!(
            bus.last_nodes
                .iter()
                .all(|n| n.get("focused").and_then(Value::as_bool) != Some(true)),
            "window_blur must clear stale focus rings"
        );
    }

    #[test]
    fn login_clock_applies_ntp_offset_and_tz_offset_from_session_status() {
        // Simulated CMOS RTC 1h ahead of UTC (14:30 UTC stored as 15:30) with Europe/Madrid (+60m)
        // and NTP offset -3600s -> must display exact 15:30 local (NOT 16:30!).
        struct NtpStatusBus;
        impl LoginBus for NtpStatusBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                if req.service == "session" && req.action == "status" {
                    return Ok(ok_resp(Value::Map(vec![
                        (String::from("user"), Value::Str(String::from("joe"))),
                        (String::from("has_password"), Value::Bool(true)),
                        (String::from("shadow_configured"), Value::Bool(true)),
                        (String::from("theme"), Value::Str(String::from("dark"))),
                        (String::from("lang"), Value::Str(String::from("es"))),
                        (
                            String::from("hostname"),
                            Value::Str(String::from("rustic-pc")),
                        ),
                        (
                            String::from("timezone"),
                            Value::Str(String::from("Europe/Madrid")),
                        ),
                        (
                            String::from("tz_offset_min"),
                            Value::Str(String::from("60")),
                        ),
                        (String::from("ntp_synced"), Value::Bool(true)),
                        (
                            String::from("ntp_offset_secs"),
                            Value::Str(String::from("-3600")),
                        ),
                    ])));
                }
                Ok(ok_resp(Value::Null))
            }
            fn sleep_briefly(&mut self) {}
            fn wall_secs(&self) -> u64 {
                1_798_731_000
            }
        }
        let mut bus = NtpStatusBus;
        let mut state = LoginState::new(LoginMode::Login);
        refresh_session_meta(&mut bus, &mut state);
        assert!(state.ntp_synced);
        assert_eq!(state.ntp_offset_secs, -3600);
        assert_eq!(state.tz_offset_min, Some(60));
        // 2026-12-31 15:30:00 UTC in RTC + (-3600 NTP) + (+3600 Madrid) = 15:30 (not 16:30!).
        let (clock_synced, _) = crate::scene::format_clock_and_date(&state, true);
        assert_eq!(clock_synced, "15:30");
        state.ntp_offset_secs = 0;
        let (clock_unsynced, _) = crate::scene::format_clock_and_date(&state, true);
        assert_eq!(clock_unsynced, "16:30");
    }
}

#[cfg(test)]
#[path = "tests_v6.rs"]
mod tests_v6;
