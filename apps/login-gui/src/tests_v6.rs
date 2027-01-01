// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 tests for RusticOS Login & Lock Screen (`apps/login-gui`):
//! ThemePack atmospheric gradients, 60dp Display clock, TextFieldState inputs with `'•'` bullets,
//! password copy refusal & Eye/EyeOff reveal toggle, Wi-Fi/Battery telemetry pill, and power confirm.

use super::*;
use alloc::collections::VecDeque;
use rustic_sdk::ui_kit::{AccentKind, ThemePack, icon};

struct V6LoginBus {
    events: VecDeque<(u64, &'static str, &'static str)>,
    clipboard: String,
    clipboard_sets: Vec<String>,
    power_actions: Vec<String>,
    login_attempts: Vec<(String, String)>,
    theme_pack: &'static str,
    wifi_available: bool,
    power_info_available: bool,
    last_nodes: Vec<Value>,
    last_cmds: Vec<Value>,
}

impl V6LoginBus {
    fn new(events: impl Into<VecDeque<(u64, &'static str, &'static str)>>) -> Self {
        Self {
            events: events.into(),
            clipboard: String::from("PastedSecret!"),
            clipboard_sets: Vec::new(),
            power_actions: Vec::new(),
            login_attempts: Vec::new(),
            theme_pack: "tokyo-night",
            wifi_available: true,
            power_info_available: true,
            last_nodes: Vec::new(),
            last_cmds: Vec::new(),
        }
    }
}

fn v6_ok(payload: Value) -> CallResponse {
    CallResponse {
        status: Ok(()),
        new_version: None,
        payload,
        audit_seq: 1,
    }
}

fn v6_err(err: RBusError) -> CallResponse {
    CallResponse {
        status: Err(err),
        new_version: None,
        payload: Value::Null,
        audit_seq: 1,
    }
}

impl LoginBus for V6LoginBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "info") => Ok(v6_ok(Value::Map(vec![
                (String::from("width"), Value::U64(1280)),
                (String::from("height"), Value::U64(800)),
            ]))),
            ("ui", "shell_config") => Ok(v6_ok(Value::Map(vec![
                (
                    String::from("theme_pack"),
                    Value::Str(String::from(self.theme_pack)),
                ),
                (String::from("accent"), Value::Str(String::from("azure"))),
            ]))),
            ("ui", "keymap") => Ok(v6_ok(Value::Map(vec![(
                String::from("keymap"),
                Value::Str(String::from("us")),
            )]))),
            ("ui", "open") => Ok(v6_ok(Value::Map(vec![(
                String::from("window_id"),
                Value::U64(1),
            )]))),
            ("ui", "set_scene") => {
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_nodes = nodes.clone();
                }
                if let Some(Value::List(cmds)) = req.arg("cmds") {
                    assert!(
                        cmds.len() < 160,
                        "login-gui v6 cmds bloated: {}",
                        cmds.len()
                    );
                    self.last_cmds = cmds.clone();
                }
                Ok(v6_ok(Value::Null))
            }
            ("ui", "clipboard_get") => Ok(v6_ok(Value::Map(vec![(
                String::from("text"),
                Value::Str(self.clipboard.clone()),
            )]))),
            ("ui", "clipboard_set") => {
                let txt = req.arg("text").and_then(Value::as_str).unwrap_or("");
                self.clipboard = String::from(txt);
                self.clipboard_sets.push(String::from(txt));
                Ok(v6_ok(Value::Map(vec![(
                    String::from("bytes"),
                    Value::U64(txt.len() as u64),
                )])))
            }
            ("net", "wifi_status") => {
                if self.wifi_available {
                    Ok(v6_ok(Value::Map(vec![
                        (String::from("connected"), Value::Bool(true)),
                        (String::from("ssid"), Value::Str(String::from("HEMMET_AJ"))),
                        (String::from("rssi_dbm"), Value::Str(String::from("-51"))),
                    ])))
                } else {
                    Err(RBusError::Denied)
                }
            }
            ("sys", "power_info") => {
                if self.power_info_available {
                    Ok(v6_ok(Value::Map(vec![
                        (String::from("battery_present"), Value::Bool(true)),
                        (String::from("battery_pct"), Value::U64(84)),
                        (String::from("charging"), Value::Bool(true)),
                        (String::from("ac_online"), Value::Bool(true)),
                    ])))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("sys", "power") => {
                if let Some(a) = req.arg("action").and_then(Value::as_str) {
                    self.power_actions.push(String::from(a));
                }
                Ok(v6_ok(Value::Map(vec![(
                    String::from("accepted"),
                    Value::Bool(true),
                )])))
            }
            ("session", "status") => Ok(v6_ok(Value::Map(vec![
                (String::from("user"), Value::Str(String::from("joe"))),
                (String::from("theme"), Value::Str(String::from("dark"))),
                (String::from("lang"), Value::Str(String::from("en"))),
                (
                    String::from("hostname"),
                    Value::Str(String::from("rustic-v6")),
                ),
                (String::from("timezone"), Value::Str(String::from("UTC"))),
                (String::from("shadow_configured"), Value::Bool(true)),
            ]))),
            ("session", "login") => {
                let u = req.arg("username").and_then(Value::as_str).unwrap_or("");
                let p = req.arg("password").and_then(Value::as_str).unwrap_or("");
                self.login_attempts.push((String::from(u), String::from(p)));
                if u == "alice" && p == "PastedSecret!" {
                    Ok(v6_ok(Value::Map(vec![
                        (String::from("authenticated"), Value::Bool(true)),
                        (String::from("vault_unlocked"), Value::Bool(true)),
                    ])))
                } else {
                    Ok(v6_err(RBusError::Denied))
                }
            }
            ("ui", "poll_event") => {
                if let Some((nid, act, arg)) = self.events.pop_front() {
                    Ok(v6_ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(nid)),
                        (String::from("action"), Value::Str(String::from(act))),
                        (String::from("arg"), Value::Str(String::from(arg))),
                    ])))
                } else {
                    Ok(v6_ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )])))
                }
            }
            _ => Ok(v6_ok(Value::Null)),
        }
    }

    fn sleep_briefly(&mut self) {}

    fn wall_secs(&self) -> u64 {
        1_767_224_700
    }
}

#[test]
fn password_field_uses_real_bullets_refuses_hidden_copy_and_toggles_eye_reveal() {
    // 1. Type password, attempt Ctrl+A + Ctrl+C while hidden -> MUST refuse copy and render '•' bullets.
    let mut bus = V6LoginBus::new([
        (NODE_INPUT_PASS, "text", "s3cr3t"),
        (NODE_INPUT_PASS, "key", "Ctrl+A"),
        (NODE_INPUT_PASS, "key", "Ctrl+C"),
    ]);
    let cfg = LoginConfig {
        mode: LoginMode::Login,
        max_idle_polls: 1,
        ..LoginConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert!(
        bus.clipboard_sets.is_empty(),
        "hidden password field must refuse Ctrl+C clipboard copy"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "••••••")
        }),
        "password field must render crisp '•' bullets (never '*')"
    );
    for cmd in &bus.last_cmds {
        if let Some(txt) = cmd.get("text").and_then(Value::as_str) {
            assert!(
                !txt.contains('*') && !txt.contains('|'),
                "v6 login must never emit '*' password masks or fake '|' carets: {txt}"
            );
        }
    }
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::EYE))
        }),
        "hidden password field must show Eye reveal icon"
    );

    // 2. Click NODE_BTN_PASS_REVEAL -> switches to EyeOff and reveals plaintext.
    let mut rev_bus = V6LoginBus::new([
        (NODE_INPUT_PASS, "text", "s3cr3t"),
        (NODE_BTN_PASS_REVEAL, "click", ""),
    ]);
    execute(&mut rev_bus, &cfg).unwrap();
    assert!(
        rev_bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::EYE_OFF))
        }),
        "revealed password field must show EyeOff icon"
    );
    assert!(
        rev_bus.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "s3cr3t")
        }),
        "revealed password field must display plaintext"
    );
}

#[test]
fn tab_navigation_clipboard_paste_and_submit_authenticate_cleanly() {
    let mut bus = V6LoginBus::new([
        (0, "key", "Tab"),    // focus moves from Pass -> User
        (0, "key", "Ctrl+A"), // select "joe"
        (0, "text", "alice"), // replace with "alice"
        (0, "key", "Tab"),    // focus moves from User -> Pass
        (0, "key", "Ctrl+V"), // pastes "PastedSecret!"
        (0, "key", "Enter"),  // submits login
    ]);
    let cfg = LoginConfig {
        mode: LoginMode::Login,
        max_idle_polls: 2,
        ..LoginConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(
        bus.login_attempts,
        vec![(String::from("alice"), String::from("PastedSecret!"))]
    );
}

#[test]
fn telemetry_pill_renders_wifi_and_battery_and_degrades_gracefully_when_denied() {
    let mut bus = V6LoginBus::new([]);
    let cfg = LoginConfig {
        mode: LoginMode::Login,
        max_idle_polls: 1,
        ..LoginConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert!(
        bus.last_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_STATUS_PILL)),
        "expected Wi-Fi / Battery telemetry pill node when telemetry is available"
    );
    assert!(bus.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "HEMMET_AJ")
    }));
    assert!(bus.last_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "84%")
    }));

    // When net.wifi_status and sys.power_info fail, login still renders cleanly with zero errors.
    let mut no_hw = V6LoginBus::new([]);
    no_hw.wifi_available = false;
    no_hw.power_info_available = false;
    execute(&mut no_hw, &cfg).unwrap();
    assert!(
        !no_hw
            .last_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_STATUS_PILL))
    );
}

#[test]
fn power_buttons_require_confirm_step_and_cancel_cleanly_on_escape() {
    // Click Reboot once -> arms confirm, does NOT execute sys.power; Escape cancels.
    let mut cancel_bus = V6LoginBus::new([(NODE_BTN_REBOOT, "click", ""), (0, "key", "Escape")]);
    let cfg = LoginConfig {
        mode: LoginMode::Login,
        max_idle_polls: 1,
        ..LoginConfig::default()
    };
    execute(&mut cancel_bus, &cfg).unwrap();
    assert!(cancel_bus.power_actions.is_empty());

    // Click PowerOff once -> shows Confirm button -> click Confirm -> triggers sys.power("poweroff").
    let mut confirm_bus = V6LoginBus::new([
        (NODE_BTN_POWEROFF, "click", ""),
        (NODE_BTN_POWER_CONFIRM, "click", ""),
    ]);
    execute(&mut confirm_bus, &cfg).unwrap();
    assert_eq!(confirm_bus.power_actions, vec![String::from("poweroff")]);

    // Double-click Reboot -> triggers sys.power("reboot").
    let mut dbl_bus = V6LoginBus::new([
        (NODE_BTN_REBOOT, "click", ""),
        (NODE_BTN_REBOOT, "click", ""),
    ]);
    execute(&mut dbl_bus, &cfg).unwrap();
    assert_eq!(dbl_bus.power_actions, vec![String::from("reboot")]);
}

#[test]
fn all_theme_packs_render_60dp_clock_calm_card_and_non_overlapping_nodes() {
    for pack in ThemePack::ALL {
        let mut state = LoginState::new(LoginMode::Login);
        state.shell_theme = ShellThemeSnapshot {
            dark: pack.is_dark(),
            theme_pack: pack,
            accent: AccentKind::Azure,
            ..ShellThemeSnapshot::default()
        };
        state.wall_secs = 1_767_224_700;
        state.username = String::from("joe");
        state.password = String::from("hunter2");

        for &(w, h) in &[(1280u64, 800u64), (1920, 1080), (460, 320)] {
            let (nodes, cmds) = crate::scene::build_scene(&state, w, h);
            assert!(
                cmds.len() < 160,
                "login scene ({pack:?} {w}x{h}) emitted {} cmds >= 160",
                cmds.len()
            );
            if h >= 560 {
                assert!(
                    cmds.iter().any(|c| {
                        c.get("kind").and_then(Value::as_str) == Some("text_v6")
                            && c.get("px_size").and_then(Value::as_u64) == Some(60)
                    }),
                    "expected crisp 60dp Display clock for {pack:?} at {w}x{h}"
                );
            }
            // Verify zero overlapping semantic nodes and strict bounds containment.
            let cw = nodes[0].get("w").and_then(Value::as_u64).unwrap();
            let ch = nodes[0].get("h").and_then(Value::as_u64).unwrap();
            let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
                .iter()
                .skip(1)
                .map(|n| {
                    (
                        n.get("id").and_then(Value::as_u64).unwrap(),
                        n.get("x").and_then(Value::as_u64).unwrap(),
                        n.get("y").and_then(Value::as_u64).unwrap(),
                        n.get("w").and_then(Value::as_u64).unwrap(),
                        n.get("h").and_then(Value::as_u64).unwrap(),
                    )
                })
                .collect();
            for &(id, x, y, nw, nh) in &rects {
                assert!(
                    x + nw <= cw && y + nh <= ch,
                    "login node {id} ({x},{y},{nw},{nh}) overflows ({cw}x{ch})"
                );
            }
            for i in 0..rects.len() {
                for j in (i + 1)..rects.len() {
                    let (ia, ax, ay, aw, ah) = rects[i];
                    let (ib, bx, by, bw, bh) = rects[j];
                    assert!(
                        !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                        "login nodes {ia} and {ib} overlap for {pack:?} at {w}x{h}"
                    );
                }
            }
        }
    }
}

#[test]
fn multi_char_hidden_password_self_caret_eye_refocus_and_spanish_diacritics() {
    // 1. Multi-character hidden password typing via sequential "text"/"key" events never wipes
    //    or leaks plaintext into `node.value`, and authenticates on Enter.
    let mut pass_bus = V6LoginBus::new([
        (NODE_INPUT_USER, "set_value", "alice"),
        (NODE_INPUT_PASS, "text", "P"),
        (NODE_INPUT_PASS, "text", "a"),
        (NODE_INPUT_PASS, "text", "s"),
        (NODE_INPUT_PASS, "text", "t"),
        (NODE_INPUT_PASS, "text", "e"),
        (NODE_INPUT_PASS, "text", "d"),
        (NODE_INPUT_PASS, "text", "S"),
        (NODE_INPUT_PASS, "text", "e"),
        (NODE_INPUT_PASS, "text", "c"),
        (NODE_INPUT_PASS, "text", "r"),
        (NODE_INPUT_PASS, "text", "e"),
        (NODE_INPUT_PASS, "text", "t"),
        (NODE_INPUT_PASS, "text", "X"),
        (NODE_INPUT_PASS, "key", "Backspace"),
        (NODE_INPUT_PASS, "text", "!"),
        (NODE_INPUT_PASS, "key", "Enter"),
    ]);
    let cfg = LoginConfig {
        mode: LoginMode::Login,
        max_idle_polls: 1,
        ..LoginConfig::default()
    };
    execute(&mut pass_bus, &cfg).unwrap();
    assert_eq!(
        pass_bus.login_attempts,
        vec![(String::from("alice"), String::from("PastedSecret!"))]
    );

    // 2. Clicking Eye toggle reveals password AND requests focus back to NODE_INPUT_PASS.
    let mut eye_bus = V6LoginBus::new([
        (NODE_INPUT_PASS, "text", "s3cr3t"),
        (NODE_BTN_PASS_REVEAL, "click", ""),
    ]);
    execute(&mut eye_bus, &cfg).unwrap();
    let pass_node = eye_bus
        .last_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_INPUT_PASS))
        .expect("NODE_INPUT_PASS missing");
    assert_eq!(
        pass_node.get("focused").and_then(Value::as_bool),
        Some(true)
    );
    let pass_acts: Vec<&str> = pass_node
        .get("actions")
        .and_then(Value::as_list)
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in ["self_caret", "password", "text", "key", "focus_request"] {
        assert!(
            pass_acts.contains(&expected),
            "NODE_INPUT_PASS must advertise {expected}: {pass_acts:?}"
        );
    }

    // 3. Hidden password never leaks plaintext in node.value.
    let mut hidden_bus = V6LoginBus::new([(NODE_INPUT_PASS, "text", "hidden99")]);
    execute(&mut hidden_bus, &cfg).unwrap();
    let hidden_node = hidden_bus
        .last_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_INPUT_PASS))
        .expect("NODE_INPUT_PASS missing");
    assert_eq!(
        hidden_node.get("value").and_then(Value::as_str),
        Some(""),
        "hidden password node.value must remain empty"
    );

    // 4. Spanish UI strings carry proper diacritics (sesión, contraseña, Mié, Sáb, ¿Reiniciar...).
    let mut es_state = LoginState::new(LoginMode::Login);
    es_state.lang = String::from("es");
    es_state.username = String::from("joe");
    // 2026-12-26 (Saturday) -> "Sáb", 2026-12-30 (Wednesday) -> "Mié"
    es_state.wall_secs = 1_798_286_400; // 2026-12-26 12:00:00 UTC (Saturday)
    let (_, sat_date) = crate::scene::format_clock_and_date(&es_state, true);
    assert!(sat_date.starts_with("Sáb,"), "expected Sáb, got {sat_date}");
    es_state.wall_secs = 1_798_632_000; // 2026-12-30 12:00:00 UTC (Wednesday)
    let (_, wed_date) = crate::scene::format_clock_and_date(&es_state, true);
    assert!(wed_date.starts_with("Mié,"), "expected Mié, got {wed_date}");

    let (es_nodes, es_cmds) = crate::scene::build_scene(&es_state, 1280, 800);
    assert!(es_nodes.iter().any(|n| {
        n.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Iniciar sesión"))
    }));
    assert!(es_cmds.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Introduce tu contraseña"))
    }));

    es_state.mode = LoginMode::Lock;
    let (lock_nodes, _) = crate::scene::build_scene(&es_state, 1280, 800);
    assert!(lock_nodes.iter().any(|n| {
        n.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Sesión bloqueada"))
    }));
}
