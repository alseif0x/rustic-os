// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/login-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::scene::build_scene;

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_INPUT_USER: u64 = 2;
pub const NODE_INPUT_PASS: u64 = 3;
pub const NODE_BTN_SIGN_IN: u64 = 4;
pub const NODE_STATUS: u64 = 5;
pub const NODE_BTN_REBOOT: u64 = 6;
pub const NODE_BTN_POWEROFF: u64 = 7;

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
            x: 370,
            y: 200,
            w: 540,
            h: 380,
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
                        "win_w" => cfg.w = n.clamp(460, 900),
                        "win_h" => cfg.h = n.clamp(320, 640),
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
}

#[derive(Clone, Debug)]
pub struct LoginState {
    pub mode: LoginMode,
    pub lang: String,
    pub theme: String,
    pub hostname: String,
    pub timezone: String,
    pub username: String,
    pub password: String,
    pub focused_input: u64,
    pub status_line: String,
    pub error_flash: bool,
    pub authenticated: bool,
}

impl LoginState {
    fn new(mode: LoginMode) -> Self {
        Self {
            mode,
            lang: String::from("en"),
            theme: String::from("dark"),
            hostname: String::from("rustic-os"),
            timezone: String::from("UTC"),
            username: String::from("user"),
            password: String::new(),
            focused_input: NODE_INPUT_PASS,
            status_line: String::from("Enter password to unlock session and /vault"),
            error_flash: false,
            authenticated: false,
        }
    }
}

fn rbus_req(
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

fn open_window(
    bus: &mut impl LoginBus,
    cfg: &LoginConfig,
    title: &str,
) -> Result<u64, &'static str> {
    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (String::from("title"), Value::Str(String::from(title))),
                (String::from("x"), Value::U64(cfg.x)),
                (String::from("y"), Value::U64(cfg.y)),
                (String::from("w"), Value::U64(cfg.w)),
                (String::from("h"), Value::U64(cfg.h)),
            ],
        ))
        .map_err(|_| "open_failed")?;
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
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(state, w, h);
    let resp = bus
        .call(&rbus_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                (String::from("window_id"), Value::U64(window_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(cmds)),
            ],
        ))
        .map_err(|_| "set_scene_failed")?;
    if resp.status.is_err() {
        return Err("set_scene_rejected");
    }
    Ok(())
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
    }
    state.status_line = if state.lang == "es" {
        String::from("Introduce tu contrasena para acceder y desbloquear /vault")
    } else {
        String::from("Enter password to sign in and unlock /vault")
    };
}

fn attempt_login(bus: &mut impl LoginBus, state: &mut LoginState) {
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
            state.status_line = if state.lang == "es" {
                String::from("Credenciales incorrectas. Intentalo de nuevo.")
            } else {
                String::from("Invalid credentials. Please try again.")
            };
        }
    }
}

/// Executes the interactive Display Manager / Lock Screen loop.
pub fn execute(bus: &mut impl LoginBus, cfg: &LoginConfig) -> Result<(), &'static str> {
    let mut state = LoginState::new(cfg.mode);
    refresh_session_meta(bus, &mut state);

    let title = match cfg.mode {
        LoginMode::Login => "RusticOS Login",
        LoginMode::Lock => "RusticOS Lock Screen",
    };
    let mut window_id = open_window(bus, cfg, title)?;
    let mut w = cfg.w;
    let mut h = cfg.h;
    push_scene(bus, window_id, &state, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut dismissed_unauth = false;
        for _ in 0..32 {
            let poll = bus
                .call(&rbus_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ))
                .map_err(|_| "poll_failed")?;
            if poll.status.is_err() {
                dismissed_unauth = !state.authenticated;
                break;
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
                    w = nw.clamp(460, 900);
                    h = nh.clamp(320, 640);
                }
                continue;
            }

            match (node_id, action) {
                (NODE_INPUT_USER, "focus" | "click") if state.mode == LoginMode::Login => {
                    state.focused_input = NODE_INPUT_USER;
                }
                (NODE_INPUT_USER, "set_value") if state.mode == LoginMode::Login => {
                    state.focused_input = NODE_INPUT_USER;
                    state.username = String::from(arg);
                }
                (NODE_INPUT_USER, "submit") => {
                    state.focused_input = NODE_INPUT_PASS;
                }
                (NODE_INPUT_PASS, "focus" | "click") => {
                    state.focused_input = NODE_INPUT_PASS;
                }
                (NODE_INPUT_PASS, "set_value") => {
                    state.focused_input = NODE_INPUT_PASS;
                    state.password = String::from(arg);
                    state.error_flash = false;
                }
                (NODE_INPUT_PASS, "submit") | (NODE_BTN_SIGN_IN, "click") => {
                    attempt_login(bus, &mut state);
                    if state.authenticated {
                        break;
                    }
                }
                (NODE_BTN_REBOOT, "click") => {
                    let _ = bus.call(&rbus_req(
                        "sys",
                        "power",
                        "service:sys",
                        vec![(String::from("action"), Value::Str(String::from("reboot")))],
                    ));
                    state.status_line = String::from("Rebooting...");
                }
                (NODE_BTN_POWEROFF, "click") => {
                    let _ = bus.call(&rbus_req(
                        "sys",
                        "power",
                        "service:sys",
                        vec![(String::from("action"), Value::Str(String::from("poweroff")))],
                    ));
                    state.status_line = String::from("Powering off...");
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
            match open_window(bus, cfg, title) {
                Ok(new_id) => {
                    window_id = new_id;
                    state.error_flash = true;
                    state.status_line = if state.lang == "es" {
                        String::from("Autenticacion requerida para acceder al sistema.")
                    } else {
                        String::from("Authentication required to unlock desktop.")
                    };
                    push_scene(bus, window_id, &state, w, h)?;
                    continue;
                }
                Err(_) => return Ok(()),
            }
        }

        if handled_any {
            push_scene(bus, window_id, &state, w, h)?;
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
        closes: u64,
        attempts: Vec<(String, String)>,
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
                ("ui", "open") => {
                    self.opens += 1;
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("window_id"),
                        Value::U64(self.opens),
                    )])))
                }
                ("ui", "set_scene") => {
                    assert!(matches!(req.arg("cmds"), Some(Value::List(v)) if !v.is_empty()));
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
    }

    #[test]
    fn login_rejects_bypass_and_bad_password_then_authenticates_cleanly() {
        let mut bus = MockLoginBus {
            events: VecDeque::from(vec![
                (0, "close", ""), // Attempt to dismiss lock screen -> must reopen!
                (NODE_INPUT_PASS, "set_value", "wrong"),
                (NODE_INPUT_PASS, "submit", ""),
                (NODE_INPUT_PASS, "set_value", "MiClave2026"),
                (NODE_BTN_SIGN_IN, "click", ""),
            ]),
            opens: 0,
            closes: 0,
            attempts: Vec::new(),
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
        assert_eq!(bus.closes, 1, "must close cleanly once authenticated");
        assert_eq!(
            bus.attempts,
            vec![
                (String::from("joe"), String::from("wrong")),
                (String::from("joe"), String::from("MiClave2026")),
            ]
        );
    }
}
