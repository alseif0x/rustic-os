// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 interactive view state (`TextFieldState` inputs, password reveal toggle,
//! best-effort Wi-Fi / Battery telemetry, and power action confirmation) for `/bin/login-gui.elf`.

#![forbid(unsafe_code)]

use alloc::{string::String, vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{TextFieldOutcome, TextFieldState},
};

use crate::app::{LoginBus, LoginMode, LoginState, NODE_INPUT_PASS, NODE_INPUT_USER, rbus_req};

/// Pending interactive confirmation for destructive power buttons on the Login / Lock screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerConfirmAction {
    Reboot,
    PowerOff,
}

impl PowerConfirmAction {
    pub const fn as_rbus_action(self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::PowerOff => "poweroff",
        }
    }
}

/// Interactive Desktop v6 UI state paired with [`LoginState`] (keeping [`LoginState`]
/// struct-literal backwards compatible with `rustic-v6-preview` and external callers).
#[derive(Clone, Debug)]
pub struct LoginViewState {
    pub user_field: TextFieldState,
    pub pass_field: TextFieldState,
    pub wifi_known: bool,
    pub wifi_connected: bool,
    pub wifi_ssid: String,
    pub wifi_rssi_dbm: i64,
    pub battery_present: bool,
    pub battery_pct: u8,
    pub battery_charging: bool,
    pub ac_online: bool,
    pub pending_power_confirm: Option<PowerConfirmAction>,
}

impl LoginViewState {
    /// Initializes interactive v6 fields synchronized with `state`.
    pub fn from_login_state(state: &LoginState) -> Self {
        let es = state.lang == "es";
        let user_ph = if es { "Usuario" } else { "Username" };
        let pass_ph = password_placeholder(state);

        let mut user_field = TextFieldState::with_text(&state.username, user_ph);
        user_field.max_len = 64;
        user_field.focused = (state.mode == LoginMode::Login || state.initial_setup)
            && state.focused_input == NODE_INPUT_USER;

        let mut pass_field = TextFieldState::password(pass_ph);
        pass_field.max_len = 128;
        if !state.password.is_empty() {
            pass_field.set_text(&state.password);
        }
        pass_field.focused = state.focused_input == NODE_INPUT_PASS;

        Self {
            user_field,
            pass_field,
            wifi_known: false,
            wifi_connected: false,
            wifi_ssid: String::new(),
            wifi_rssi_dbm: 0,
            battery_present: false,
            battery_pct: 100,
            battery_charging: false,
            ac_online: true,
            pending_power_confirm: None,
        }
    }

    /// Synchronizes placeholders, focus flags, and text changes from `LoginState`.
    pub fn sync_from_state(&mut self, state: &LoginState) {
        let es = state.lang == "es";
        self.user_field.placeholder = String::from(if es { "Usuario" } else { "Username" });
        self.pass_field.placeholder = String::from(password_placeholder(state));

        if self.user_field.text != state.username {
            self.user_field.set_text(&state.username);
        }
        if self.pass_field.text != state.password {
            self.pass_field.set_text(&state.password);
        }

        let user_editable = state.mode == LoginMode::Login || state.initial_setup;
        self.user_field.focused = user_editable && state.focused_input == NODE_INPUT_USER;
        self.pass_field.focused = state.focused_input == NODE_INPUT_PASS;
        if !self.user_field.focused {
            self.user_field.anchor = None;
        }
        if !self.pass_field.focused {
            self.pass_field.anchor = None;
        }
    }

    /// Copies edited field text and focus back into `LoginState`.
    pub fn sync_to_state(&self, state: &mut LoginState) {
        state.username = self.user_field.text.clone();
        state.password = self.pass_field.text.clone();
        state.focused_input = if self.pass_field.focused {
            NODE_INPUT_PASS
        } else if self.user_field.focused && (state.mode == LoginMode::Login || state.initial_setup)
        {
            NODE_INPUT_USER
        } else {
            0
        };
    }

    /// Toggles `Eye`/`EyeOff` password visibility cleanly.
    pub fn toggle_password_reveal(&mut self) {
        self.pass_field.reveal_password = !self.pass_field.reveal_password;
    }

    /// Queries `net.wifi_status` and `sys.power_info` best-effort; ignores denied/missing services.
    pub fn refresh_telemetry(&mut self, bus: &mut impl LoginBus) {
        if let Ok(resp) = bus.call(&rbus_req("net", "wifi_status", "service:net", vec![]))
            && resp.status.is_ok()
            && resp.payload.as_map().is_some()
        {
            let connected = resp
                .payload
                .get("connected")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let ssid = resp
                .payload
                .get("ssid")
                .and_then(Value::as_str)
                .unwrap_or("");
            let rssi = resp
                .payload
                .get("rssi_dbm")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(-60);
            self.wifi_known = true;
            self.wifi_connected = connected;
            self.wifi_ssid = String::from(ssid);
            self.wifi_rssi_dbm = rssi;
        }

        if let Ok(resp) = bus.call(&rbus_req("sys", "power_info", "service:sys", vec![]))
            && resp.status.is_ok()
            && resp.payload.as_map().is_some()
        {
            if let Some(present) = resp.payload.get("battery_present").and_then(Value::as_bool) {
                self.battery_present = present;
            }
            if let Some(pct) = resp.payload.get("battery_pct").and_then(Value::as_u64) {
                self.battery_pct = pct.min(100) as u8;
            }
            if let Some(ch) = resp.payload.get("charging").and_then(Value::as_bool) {
                self.battery_charging = ch;
            }
            if let Some(ac) = resp.payload.get("ac_online").and_then(Value::as_bool) {
                self.ac_online = ac;
            }
        }
    }

    /// Returns `true` when at least one hardware status badge (Wi-Fi or Battery) is available.
    pub const fn has_telemetry_pill(&self) -> bool {
        self.wifi_known || self.battery_present
    }
}

pub(crate) fn password_placeholder(state: &LoginState) -> &'static str {
    let es = state.lang == "es";
    if state.initial_setup {
        if es {
            "Crea contraseña de admin..."
        } else {
            "Create admin password..."
        }
    } else if es {
        "Introduce tu contraseña..."
    } else {
        "Enter your password..."
    }
}

fn clipboard_get(bus: &mut impl LoginBus) -> Option<String> {
    let resp = bus
        .call(&rbus_req("ui", "clipboard_get", "service:ui", vec![]))
        .ok()?;
    if resp.status.is_err() {
        return None;
    }
    resp.payload
        .get("text")
        .and_then(Value::as_str)
        .map(String::from)
}

fn clipboard_set(bus: &mut impl LoginBus, text: &str) {
    let _ = bus.call(&rbus_req(
        "ui",
        "clipboard_set",
        "service:ui",
        vec![(String::from("text"), Value::Str(String::from(text)))],
    ));
}

/// Dispatches a compositor UI event into `field` with real `ui.clipboard_get`/`ui.clipboard_set`
/// integration (`TextFieldState` automatically refuses copy/cut on hidden password fields).
pub(crate) fn dispatch_text_field(
    field: &mut TextFieldState,
    action: &str,
    arg: &str,
    bus: &mut impl LoginBus,
) -> TextFieldOutcome {
    let needs_clip = matches!(action, "paste" | "clipboard_paste")
        || (matches!(action, "key" | "key_down" | "shortcut")
            && arg.to_ascii_lowercase().ends_with("ctrl+v"));
    let pre_clip = if (needs_clip && arg.is_empty())
        || (needs_clip && action != "paste" && action != "clipboard_paste")
    {
        clipboard_get(bus)
    } else {
        None
    };
    let mut copied: Option<String> = None;
    let out = field.handle_action(
        action,
        arg,
        || pre_clip.clone(),
        |s| copied = Some(String::from(s)),
    );
    if let Some(c) = copied {
        clipboard_set(bus, &c);
    }
    out
}
