// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for the 7-step RusticOS Installer GUI.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{WIN_FLAG_CENTERED, open_window_request},
};

pub use crate::install_state::{
    DetectedDisk, InstallerWifiAp, NetTab, WizardConfig, WizardState, disk_display_name,
    has_driver_domain_touchpad, is_vmd_driver_domain_disk, parse_hw_summary, probe_hardware,
};
use crate::{
    i18n::{Lang, TIMEZONES, tr},
    install_state::{
        connect_wifi_network, disconnect_wifi_network, refresh_net_status, scan_wifi_networks,
        sync_shell_theme,
    },
    scene::build_scene,
};

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_STATUS: u64 = 2;
pub const NODE_BTN_BACK: u64 = 10;
pub const NODE_BTN_NEXT: u64 = 11;
pub const NODE_BTN_TRY_LIVE: u64 = 12;

pub const NODE_BTN_LANG_ES: u64 = 20;
pub const NODE_BTN_LANG_EN: u64 = 21;

pub const NODE_BTN_KEYMAP_ES: u64 = 30;
pub const NODE_BTN_KEYMAP_US: u64 = 31;
pub const NODE_INPUT_KEYTEST: u64 = 32;
pub const NODE_BTN_THEME_DARK: u64 = 33;
pub const NODE_BTN_THEME_LIGHT: u64 = 34;

pub const NODE_BTN_TZ_BASE: u64 = 40;

pub const NODE_BTN_NET_PUBLIC: u64 = 50;
pub const NODE_BTN_NET_OFFLINE: u64 = 51;
pub const NODE_BTN_NET_TEST: u64 = 52;
pub const NODE_BTN_NET_STATIC_MODE: u64 = 53;
pub const NODE_INPUT_NET_IP: u64 = 54;
pub const NODE_INPUT_NET_MASK: u64 = 55;
pub const NODE_INPUT_NET_GW: u64 = 56;
pub const NODE_INPUT_NET_DNS: u64 = 57;

pub const NODE_BTN_AUDIO_TEST: u64 = 60;
pub const NODE_BTN_PROFILE_FULL: u64 = 61;
pub const NODE_BTN_PROFILE_MIN: u64 = 62;
pub const NODE_BTN_APP_BROWSER: u64 = 63;
pub const NODE_BTN_APP_AI: u64 = 64;
pub const NODE_BTN_APP_WASM: u64 = 65;
pub const NODE_BTN_APP_TOOLS: u64 = 66;
pub const NODE_BTN_AI_CONFIRM: u64 = 67;
pub const NODE_BTN_AI_RO: u64 = 68;
pub const NODE_BTN_AI_OFF: u64 = 69;

pub const NODE_BTN_DISK_BASE: u64 = 70;
pub const NODE_INPUT_HOST: u64 = 74;
pub const NODE_INPUT_USER: u64 = 75;
pub const NODE_INPUT_VAULT: u64 = 76;
pub const NODE_BTN_MODE_ERASE: u64 = 77;
pub const NODE_BTN_MODE_DUALBOOT: u64 = 78;

pub const NODE_BTN_INSTALL: u64 = 80;
pub const NODE_BTN_REBOOT: u64 = 81;
pub const NODE_BTN_POWEROFF: u64 = 82;

pub const NODE_BTN_NET_TAB_WIFI: u64 = 90;
pub const NODE_BTN_WIFI_SCAN: u64 = 92;
pub const NODE_BTN_WIFI_DISCONNECT: u64 = 93;
pub const NODE_INPUT_WIFI_SSID: u64 = 94;
pub const NODE_INPUT_WIFI_PASS: u64 = 95;
pub const NODE_BTN_WIFI_CONNECT: u64 = 96;
pub const NODE_WIFI_ROW_BASE: u64 = 100;
pub const MAX_VISIBLE_WIFI_APS: usize = 3;

pub trait WizardBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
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

fn push_scene(
    bus: &mut impl WizardBus,
    window_id: u64,
    state: &WizardState,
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

/// Runs the interactive graphical RusticOS Installer wizard event loop.
pub fn execute(bus: &mut impl WizardBus, cfg: &WizardConfig) -> Result<(), &'static str> {
    let open = bus
        .call(&open_window_request(
            "RusticOS Installer",
            cfg.x,
            cfg.y,
            cfg.w,
            cfg.h,
            WIN_FLAG_CENTERED,
        ))
        .map_err(|_| "open_failed")?;
    if open.status.is_err() {
        return Err("open_rejected");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .ok_or("missing_window_id")?;

    let mut w = cfg.w;
    let mut h = cfg.h;
    let mut state = WizardState::default();
    probe_hardware(bus, &mut state);
    sync_shell_theme(bus, &mut state);
    // Default live keymap to match initial Spanish selection if user hasn't changed it.
    let _ = bus.call(&rbus_req(
        "ui",
        "keymap",
        "service:ui",
        vec![(String::from("layout"), Value::Str(state.keymap.clone()))],
    ));
    push_scene(bus, window_id, &state, w, h)?;

    let mut idle_polls = 0u64;
    let mut status_poll_div = 0u64;
    loop {
        let mut handled_any = false;
        let mut should_close = false;
        // Drain all queued UI events in one batch before pushing a single scene redraw so rapid
        // keyboard typing and mouse clicks stay crisp with zero accumulated blit lag.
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

            if action == "close" || (node_id == NODE_BTN_TRY_LIVE && action == "click") {
                should_close = true;
                break;
            }

            let step_before = state.step;
            handle_event(bus, &mut state, node_id, action, arg, &mut w, &mut h);
            if state.step != step_before {
                break;
            }
        }

        if should_close {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }

        if handled_any {
            push_scene(bus, window_id, &state, w, h)?;
            continue;
        }

        idle_polls += 1;
        if cfg.max_idle_polls == 0
            && state.step == 3
            && state.net_tab == NetTab::Wifi
            && (!state.wifi_dd_agent_ready || (state.wifi_aps.is_empty() && idle_polls <= 360))
            && idle_polls.is_multiple_of(60)
        {
            if state.wifi_dd_agent_ready {
                scan_wifi_networks(bus, &mut state);
            } else {
                refresh_net_status(bus, &mut state);
            }
            push_scene(bus, window_id, &state, w, h)?;
        }
        if state.install_state == "running" {
            status_poll_div += 1;
            if status_poll_div.is_multiple_of(3)
                && let Ok(st) = bus.call(&rbus_req(
                    "sys",
                    "install_status",
                    "service:sys",
                    Vec::new(),
                ))
                && st.status.is_ok()
            {
                let new_state = st
                    .payload
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("running");
                let new_pct = st
                    .payload
                    .get("percent")
                    .and_then(Value::as_u64)
                    .unwrap_or(state.install_percent);
                let new_msg = st
                    .payload
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if new_state != state.install_state
                    || new_pct != state.install_percent
                    || new_msg != state.install_message
                {
                    state.install_state = String::from(new_state);
                    state.install_percent = new_pct;
                    state.install_message = String::from(new_msg);
                    state.status_line = String::from(new_msg);
                    push_scene(bus, window_id, &state, w, h)?;
                }
            }
        }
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

fn handle_event(
    bus: &mut impl WizardBus,
    state: &mut WizardState,
    node_id: u64,
    action: &str,
    arg: &str,
    w: &mut u64,
    h: &mut u64,
) {
    if action == "resize" {
        if let Some((rw, rh)) = arg.split_once('x')
            && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
        {
            *w = nw.clamp(700, 1920);
            *h = nh.clamp(460, 1200);
        }
        return;
    }

    match (node_id, action) {
        (NODE_BTN_BACK, "click") if state.step > 0 && state.install_state != "running" => {
            state.step -= 1;
            if state.step == 3 {
                refresh_net_status(bus, state);
            }
        }
        (NODE_BTN_NEXT, "click") if state.step < 6 && state.install_state != "running" => {
            if state.step == 5 && state.vault_pass.trim().is_empty() {
                state.focused_input = NODE_INPUT_VAULT;
                state.status_line = String::from(tr(
                    state.lang,
                    "Contrasena obligatoria: introduce una clave de admin y /vault",
                    "Password required: enter an admin & /vault password to continue",
                ));
            } else {
                state.step += 1;
                if state.step == 3 {
                    refresh_net_status(bus, state);
                    if state.net_tab == NetTab::Wifi
                        && state.wifi_dd_agent_ready
                        && state.wifi_aps.is_empty()
                    {
                        scan_wifi_networks(bus, state);
                    }
                }
            }
        }
        (NODE_BTN_LANG_ES, "click") => {
            state.lang = Lang::Es;
            state.keymap = String::from("es");
            state.tz_index = 1; // Europe/Madrid
            let ok = bus
                .call(&rbus_req(
                    "ui",
                    "keymap",
                    "service:ui",
                    vec![(String::from("layout"), Value::Str(String::from("es")))],
                ))
                .is_ok_and(|r| r.status.is_ok());
            state.status_line = String::from(if ok {
                "Idioma: Espanol (teclado ES aplicado)"
            } else {
                "Idioma: Espanol (pendiente aplicar teclado ES)"
            });
        }
        (NODE_BTN_LANG_EN, "click") => {
            state.lang = Lang::En;
            state.keymap = String::from("us");
            state.tz_index = 0; // UTC
            let ok = bus
                .call(&rbus_req(
                    "ui",
                    "keymap",
                    "service:ui",
                    vec![(String::from("layout"), Value::Str(String::from("us")))],
                ))
                .is_ok_and(|r| r.status.is_ok());
            state.status_line = String::from(if ok {
                "Language: English (US layout applied)"
            } else {
                "Language: English (US layout pending)"
            });
        }
        (NODE_BTN_KEYMAP_ES, "click") => {
            state.keymap = String::from("es");
            let ok = bus
                .call(&rbus_req(
                    "ui",
                    "keymap",
                    "service:ui",
                    vec![(String::from("layout"), Value::Str(String::from("es")))],
                ))
                .is_ok_and(|r| r.status.is_ok());
            state.status_line = String::from(if ok {
                "Keymap: ES ISO-ES"
            } else {
                "Keymap: ES (error al aplicar)"
            });
        }
        (NODE_BTN_KEYMAP_US, "click") => {
            state.keymap = String::from("us");
            let ok = bus
                .call(&rbus_req(
                    "ui",
                    "keymap",
                    "service:ui",
                    vec![(String::from("layout"), Value::Str(String::from("us")))],
                ))
                .is_ok_and(|r| r.status.is_ok());
            state.status_line = String::from(if ok {
                "Keymap: US ANSI"
            } else {
                "Keymap: US (apply failed)"
            });
        }
        (NODE_INPUT_KEYTEST, "set_value") => {
            state.key_test = String::from(arg);
        }
        (NODE_BTN_THEME_DARK, "click") => {
            state.theme = String::from("dark");
            state.shell_theme.dark = true;
            let _ = bus.call(&rbus_req(
                "ui",
                "theme",
                "service:ui",
                vec![(String::from("mode"), Value::Str(String::from("dark")))],
            ));
            state.status_line = String::from("Theme: Dark");
        }
        (NODE_BTN_THEME_LIGHT, "click") => {
            state.theme = String::from("light");
            state.shell_theme.dark = false;
            let _ = bus.call(&rbus_req(
                "ui",
                "theme",
                "service:ui",
                vec![(String::from("mode"), Value::Str(String::from("light")))],
            ));
            state.status_line = String::from("Theme: Light");
        }
        (id, "click")
            if (NODE_BTN_TZ_BASE..NODE_BTN_TZ_BASE + TIMEZONES.len() as u64).contains(&id) =>
        {
            let idx = (id - NODE_BTN_TZ_BASE) as usize;
            state.tz_index = idx;
            state.status_line = format!("Timezone: {}", TIMEZONES[idx].id);
        }
        (NODE_BTN_NET_TAB_WIFI, "click") => {
            state.net_tab = NetTab::Wifi;
            state.net_profile = String::from("public_dhcp");
            state.focused_input = NODE_INPUT_WIFI_SSID;
            refresh_net_status(bus, state);
            if state.wifi_dd_agent_ready && state.wifi_aps.is_empty() {
                scan_wifi_networks(bus, state);
            } else {
                state.status_line = state.net_status.clone();
            }
        }
        (NODE_BTN_NET_PUBLIC, "click") => {
            state.net_tab = NetTab::Ethernet;
            state.net_profile = String::from("public_dhcp");
            refresh_net_status(bus, state);
            state.status_line = state.net_status.clone();
        }
        (NODE_BTN_NET_OFFLINE, "click") => {
            state.net_tab = NetTab::Offline;
            state.net_profile = String::from("offline");
            state.status_line = String::from(tr(
                state.lang,
                "Instalacion sin conexion seleccionada",
                "Offline installation selected",
            ));
        }
        (NODE_BTN_WIFI_SCAN, "click") => {
            state.net_tab = NetTab::Wifi;
            state.net_profile = String::from("public_dhcp");
            scan_wifi_networks(bus, state);
        }
        (NODE_BTN_WIFI_DISCONNECT, "click") => {
            disconnect_wifi_network(bus, state);
        }
        (NODE_INPUT_WIFI_SSID, "focus" | "click") => {
            state.focused_input = NODE_INPUT_WIFI_SSID;
        }
        (NODE_INPUT_WIFI_SSID, "set_value") => {
            state.focused_input = NODE_INPUT_WIFI_SSID;
            state.wifi_ssid_input = String::from(arg);
        }
        (NODE_INPUT_WIFI_SSID, "submit") => {
            state.focused_input = NODE_INPUT_WIFI_PASS;
        }
        (NODE_INPUT_WIFI_PASS, "focus" | "click") => {
            state.focused_input = NODE_INPUT_WIFI_PASS;
        }
        (NODE_INPUT_WIFI_PASS, "set_value") => {
            state.focused_input = NODE_INPUT_WIFI_PASS;
            state.wifi_pass_input = String::from(arg);
        }
        (NODE_INPUT_WIFI_PASS, "submit") | (NODE_BTN_WIFI_CONNECT, "click") => {
            connect_wifi_network(bus, state);
        }
        (id, "click")
            if (NODE_WIFI_ROW_BASE..NODE_WIFI_ROW_BASE + MAX_VISIBLE_WIFI_APS as u64)
                .contains(&id) =>
        {
            let idx = (id - NODE_WIFI_ROW_BASE) as usize;
            if let Some(ap) = state.wifi_aps.get(idx) {
                state.wifi_ssid_input = ap.ssid.clone();
                state.focused_input = NODE_INPUT_WIFI_PASS;
                state.status_line = format!(
                    "{}: '{}' ({}, {} dBm)",
                    tr(state.lang, "Red seleccionada", "Selected network"),
                    ap.ssid,
                    ap.security,
                    ap.rssi_dbm
                );
            }
        }
        (NODE_BTN_NET_TEST, "click") => {
            let _ = bus.call(&rbus_req("net", "dhcp", "service:net", Vec::new()));
            refresh_net_status(bus, state);
            state.status_line = state.net_status.clone();
        }
        (NODE_BTN_NET_STATIC_MODE, "click") => {
            state.net_mode = if state.net_mode == "static" {
                String::from("dhcp")
            } else {
                String::from("static")
            };
            state.status_line = String::from(if state.net_mode == "static" {
                tr(
                    state.lang,
                    "Modo IPv4: Estática + DNS personalizado",
                    "IPv4 mode: Static + Custom DNS",
                )
            } else {
                tr(
                    state.lang,
                    "Modo IPv4: DHCP automático",
                    "IPv4 mode: Automatic DHCP",
                )
            });
        }
        (NODE_INPUT_NET_IP, "focus" | "click") => state.focused_input = NODE_INPUT_NET_IP,
        (NODE_INPUT_NET_IP, "set_value") => {
            state.focused_input = NODE_INPUT_NET_IP;
            state.static_ip = String::from(arg);
        }
        (NODE_INPUT_NET_IP, "submit") => state.focused_input = NODE_INPUT_NET_MASK,
        (NODE_INPUT_NET_MASK, "focus" | "click") => state.focused_input = NODE_INPUT_NET_MASK,
        (NODE_INPUT_NET_MASK, "set_value") => {
            state.focused_input = NODE_INPUT_NET_MASK;
            state.static_netmask = String::from(arg);
        }
        (NODE_INPUT_NET_MASK, "submit") => state.focused_input = NODE_INPUT_NET_GW,
        (NODE_INPUT_NET_GW, "focus" | "click") => state.focused_input = NODE_INPUT_NET_GW,
        (NODE_INPUT_NET_GW, "set_value") => {
            state.focused_input = NODE_INPUT_NET_GW;
            state.static_gateway = String::from(arg);
        }
        (NODE_INPUT_NET_GW, "submit") => state.focused_input = NODE_INPUT_NET_DNS,
        (NODE_INPUT_NET_DNS, "focus" | "click") => state.focused_input = NODE_INPUT_NET_DNS,
        (NODE_INPUT_NET_DNS, "set_value") => {
            state.focused_input = NODE_INPUT_NET_DNS;
            state.static_dns = String::from(arg);
        }
        (NODE_BTN_AUDIO_TEST, "click") => {
            let res = bus.call(&rbus_req(
                "audio",
                "tone",
                "service:audio",
                vec![
                    (String::from("freq_hz"), Value::U64(523)),
                    (String::from("duration_ms"), Value::U64(120)),
                ],
            ));
            state.status_line = if res.is_ok_and(|r| r.status.is_ok()) {
                String::from(tr(
                    state.lang,
                    "Tono de prueba reproducido (523 Hz)",
                    "Audio test tone played (523 Hz)",
                ))
            } else {
                String::from(tr(
                    state.lang,
                    "Dispositivo de audio no disponible",
                    "Audio device unavailable",
                ))
            };
        }
        (NODE_BTN_PROFILE_FULL, "click") => {
            state.profile = String::from("full");
            state.app_browser = true;
            state.app_ai = true;
            state.app_wasm = true;
            state.app_tools = true;
        }
        (NODE_BTN_PROFILE_MIN, "click") => {
            state.profile = String::from("minimal");
            state.app_browser = false;
            state.app_ai = false;
            state.app_wasm = false;
            state.app_tools = false;
        }
        (NODE_BTN_APP_BROWSER, "click") => {
            state.app_browser = !state.app_browser;
            state.sync_profile_label();
        }
        (NODE_BTN_APP_AI, "click") => {
            state.app_ai = !state.app_ai;
            state.sync_profile_label();
        }
        (NODE_BTN_APP_WASM, "click") => {
            state.app_wasm = !state.app_wasm;
            state.sync_profile_label();
        }
        (NODE_BTN_APP_TOOLS, "click") => {
            state.app_tools = !state.app_tools;
            state.sync_profile_label();
        }
        (NODE_BTN_AI_CONFIRM, "click") => state.ai_policy = String::from("confirm"),
        (NODE_BTN_AI_RO, "click") => state.ai_policy = String::from("readonly"),
        (NODE_BTN_AI_OFF, "click") => state.ai_policy = String::from("off"),
        (id, "click") if (NODE_BTN_DISK_BASE..NODE_BTN_DISK_BASE + 3).contains(&id) => {
            let idx = (id - NODE_BTN_DISK_BASE) as usize;
            if idx < state.disks.len() {
                state.selected_disk = idx;
                state.sync_default_install_mode();
                let d = &state.disks[idx];
                let dname = disk_display_name(d, state.lang);
                state.status_line = if d.supports_dualboot() {
                    format!(
                        "Disk: {} ({} MiB, {}, {} MiB free -> Dual-Boot ready)",
                        dname, d.mib, d.os_label, d.free_mib
                    )
                } else {
                    format!("Disk: {} ({} MiB)", dname, d.mib)
                };
            }
        }
        (NODE_BTN_MODE_DUALBOOT, "click") => {
            if state
                .disks
                .get(state.selected_disk)
                .is_some_and(DetectedDisk::supports_dualboot)
            {
                state.install_mode = String::from("dualboot");
                state.status_line = String::from(tr(
                    state.lang,
                    "Modo Dual-Boot: conserva particiones existentes e instala en espacio libre",
                    "Dual-Boot mode: preserves existing partitions & installs in free space",
                ));
            } else {
                state.install_mode = String::from("erase");
                state.status_line = String::from(tr(
                    state.lang,
                    "Dual-Boot requiere GPT previo con >= 64 MiB libres sin asignar",
                    "Dual-Boot requires an existing GPT table with >= 64 MiB unallocated space",
                ));
            }
        }
        (NODE_BTN_MODE_ERASE, "click") => {
            state.install_mode = String::from("erase");
            state.status_line = String::from(tr(
                state.lang,
                "Modo Borrar Disco: creara una tabla GPT nueva en el disco seleccionado",
                "Erase Disk mode: creates a fresh UEFI GPT layout on the selected disk",
            ));
        }
        (NODE_INPUT_HOST, "focus") => state.focused_input = NODE_INPUT_HOST,
        (NODE_INPUT_HOST, "set_value") => {
            state.focused_input = NODE_INPUT_HOST;
            state.hostname = String::from(arg);
        }
        (NODE_INPUT_USER, "focus") => state.focused_input = NODE_INPUT_USER,
        (NODE_INPUT_USER, "set_value") => {
            state.focused_input = NODE_INPUT_USER;
            state.username = String::from(arg);
        }
        (NODE_INPUT_VAULT, "focus") => state.focused_input = NODE_INPUT_VAULT,
        (NODE_INPUT_VAULT, "set_value") => {
            state.focused_input = NODE_INPUT_VAULT;
            state.vault_pass = String::from(arg);
        }
        (NODE_BTN_INSTALL, "click")
            if state.install_state == "idle" || state.install_state == "failed" =>
        {
            if state.vault_pass.trim().is_empty() {
                state.step = 5;
                state.focused_input = NODE_INPUT_VAULT;
                state.status_line = String::from(tr(
                    state.lang,
                    "Contrasena obligatoria: introduce una clave de admin y /vault",
                    "Password required: enter an admin & /vault password to continue",
                ));
                return;
            }
            let plan_text = state.build_install_plan().encode();
            match bus.call(&rbus_req(
                "sys",
                "install_start",
                "service:sys",
                vec![(String::from("plan"), Value::Str(plan_text))],
            )) {
                Ok(resp) if resp.status.is_ok() => {
                    state.install_state = String::from("running");
                    state.install_percent = 5;
                    state.install_message = String::from(tr(
                        state.lang,
                        "Instalando RusticOS en disco destino...",
                        "Installing RusticOS to target disk...",
                    ));
                    state.status_line = state.install_message.clone();
                }
                _ => {
                    state.install_state = String::from("failed");
                    state.status_line = String::from(tr(
                        state.lang,
                        "No se pudo iniciar la instalacion",
                        "Failed to start installation",
                    ));
                }
            }
        }
        (NODE_BTN_REBOOT, "click") => {
            let _ = bus.call(&rbus_req(
                "sys",
                "power",
                "service:sys",
                vec![(String::from("action"), Value::Str(String::from("reboot")))],
            ));
            state.status_line = String::from(tr(state.lang, "Reiniciando...", "Rebooting..."));
        }
        (NODE_BTN_POWEROFF, "click") => {
            let _ = bus.call(&rbus_req(
                "sys",
                "power",
                "service:sys",
                vec![(String::from("action"), Value::Str(String::from("poweroff")))],
            ));
            state.status_line = String::from(tr(state.lang, "Apagando...", "Powering off..."));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use rustic_installer::install::InstallPlan;

    struct MockWizardBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        queued_plan: Option<String>,
        power_requested: Option<String>,
        keymap_calls: Vec<String>,
        theme_calls: Vec<String>,
        status_polls: u64,
        net_dhcp_acquired: bool,
        wifi_agent_ready: bool,
        wifi_connected: bool,
        wifi_connected_ssid: String,
        dhcp_calls: u64,
    }

    impl MockWizardBus {
        fn new(events: Vec<(u64, &'static str, &'static str)>) -> Self {
            Self {
                events: events.into(),
                queued_plan: None,
                power_requested: None,
                keymap_calls: Vec::new(),
                theme_calls: Vec::new(),
                status_polls: 0,
                net_dhcp_acquired: true,
                wifi_agent_ready: true,
                wifi_connected: false,
                wifi_connected_ssid: String::new(),
                dhcp_calls: 0,
            }
        }
    }

    fn ok_resp(payload: Value) -> CallResponse {
        CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 1,
        }
    }

    impl WizardBus for MockWizardBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(ok_resp(Value::Map(vec![(
                    String::from("window_id"),
                    Value::U64(1),
                )]))),
                ("ui", "set_scene") => {
                    assert!(
                        matches!(req.arg("cmds"), Some(Value::List(v)) if !v.is_empty()),
                        "set_scene must pass non-empty `cmds` list"
                    );
                    Ok(ok_resp(Value::Null))
                }
                ("ui", "close") => Ok(ok_resp(Value::Null)),
                ("ui", "info") => Ok(ok_resp(Value::Map(vec![
                    (String::from("width"), Value::U64(1280)),
                    (String::from("height"), Value::U64(800)),
                    (String::from("gop"), Value::Bool(true)),
                ]))),
                ("ui", "keymap") => {
                    if let Some(l) = req.arg("layout").and_then(Value::as_str) {
                        self.keymap_calls.push(String::from(l));
                    }
                    Ok(ok_resp(Value::Null))
                }
                ("ui", "theme") => {
                    if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                        self.theme_calls.push(String::from(m));
                    }
                    Ok(ok_resp(Value::Null))
                }
                ("net", "info") => Ok(ok_resp(Value::Map(vec![
                    (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                    (
                        String::from("gateway"),
                        Value::Str(String::from("10.0.2.2")),
                    ),
                    (String::from("dns"), Value::Str(String::from("10.0.2.3"))),
                    (String::from("dhcp"), Value::Bool(self.net_dhcp_acquired)),
                ]))),
                ("net", "dhcp") => {
                    self.dhcp_calls += 1;
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("dhcp"),
                        Value::Bool(self.net_dhcp_acquired),
                    )])))
                }
                ("net", "wifi_status") => Ok(ok_resp(Value::Map(vec![
                    (String::from("vm_running"), Value::Bool(true)),
                    (
                        String::from("dd_agent_ready"),
                        Value::Bool(self.wifi_agent_ready),
                    ),
                    (
                        String::from("pci_device"),
                        Value::Str(String::from("Intel CNVi AX211 (8086:51f0)")),
                    ),
                    (String::from("connected"), Value::Bool(self.wifi_connected)),
                    (
                        String::from("ssid"),
                        Value::Str(self.wifi_connected_ssid.clone()),
                    ),
                    (
                        String::from("security"),
                        Value::Str(String::from("WPA3-SAE")),
                    ),
                    (String::from("rssi_dbm"), Value::Str(String::from("-49"))),
                ]))),
                ("net", "wifi_scan") => Ok(ok_resp(Value::Map(vec![(
                    String::from("networks"),
                    Value::List(vec![
                        Value::Map(vec![
                            (String::from("ssid"), Value::Str(String::from("Casa-5G"))),
                            (
                                String::from("bssid"),
                                Value::Str(String::from("aa:bb:cc:dd:ee:01")),
                            ),
                            (String::from("channel"), Value::U64(36)),
                            (String::from("rssi_dbm"), Value::Str(String::from("-49"))),
                            (
                                String::from("security"),
                                Value::Str(String::from("WPA3-SAE")),
                            ),
                        ]),
                        Value::Map(vec![
                            (String::from("ssid"), Value::Str(String::from("Oficina"))),
                            (
                                String::from("bssid"),
                                Value::Str(String::from("aa:bb:cc:dd:ee:02")),
                            ),
                            (String::from("channel"), Value::U64(6)),
                            (String::from("rssi_dbm"), Value::Str(String::from("-61"))),
                            (
                                String::from("security"),
                                Value::Str(String::from("WPA2-PSK")),
                            ),
                        ]),
                    ]),
                )]))),
                ("net", "wifi_connect") => {
                    let ssid = req.arg("ssid").and_then(Value::as_str).unwrap_or("");
                    let pass = req.arg("passphrase").and_then(Value::as_str).unwrap_or("");
                    if ssid.is_empty() || (!pass.is_empty() && pass.len() < 8) {
                        return Err(RBusError::Invalid);
                    }
                    self.wifi_connected = true;
                    self.wifi_connected_ssid = String::from(ssid);
                    self.net_dhcp_acquired = true;
                    Ok(ok_resp(Value::Null))
                }
                ("net", "wifi_disconnect") => {
                    self.wifi_connected = false;
                    self.wifi_connected_ssid.clear();
                    self.net_dhcp_acquired = false;
                    Ok(ok_resp(Value::Null))
                }
                ("audio", "tone") => Ok(ok_resp(Value::Null)),
                ("sys", "hw_info") => Ok(ok_resp(Value::Map(vec![
                    (
                        String::from("hw_summary"),
                        Value::Str(String::from(
                            "live=1\ndisks=ahci:524288:256,nvme:786432:384\nnet_drv=virtio-net-drv\naudio_drv=virtio-snd-drv\ninput_drv=virtio-input-drv\n",
                        )),
                    ),
                    (
                        String::from("install_state"),
                        Value::Str(String::from("idle")),
                    ),
                    (String::from("install_percent"), Value::U64(0)),
                    (
                        String::from("install_message"),
                        Value::Str(String::from("Ready")),
                    ),
                ]))),
                ("sys", "install_start") => {
                    self.queued_plan = req.arg("plan").and_then(Value::as_str).map(String::from);
                    Ok(ok_resp(Value::Null))
                }
                ("sys", "install_status") => {
                    self.status_polls += 1;
                    Ok(ok_resp(Value::Map(vec![
                        (String::from("state"), Value::Str(String::from("done"))),
                        (String::from("percent"), Value::U64(100)),
                        (String::from("message"), Value::Str(String::from("Done!"))),
                    ])))
                }
                ("sys", "power") => {
                    self.power_requested =
                        req.arg("action").and_then(Value::as_str).map(String::from);
                    Ok(ok_resp(Value::Null))
                }
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.pop_front() {
                        Ok(ok_resp(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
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
    fn full_seven_step_wizard_produces_exact_install_plan_and_power_action() {
        let mut bus = MockWizardBus::new(vec![
            (NODE_BTN_LANG_ES, "click", ""),
            (NODE_BTN_NEXT, "click", ""), // -> step 1 (keyboard/theme)
            (NODE_BTN_THEME_LIGHT, "click", ""),
            (NODE_BTN_NEXT, "click", ""),        // -> step 2 (timezone)
            (NODE_BTN_TZ_BASE + 1, "click", ""), // Europe/Madrid
            (NODE_BTN_NEXT, "click", ""),        // -> step 3 (network)
            (NODE_BTN_NET_PUBLIC, "click", ""),
            (NODE_BTN_NEXT, "click", ""), // -> step 4 (drivers/apps/AI)
            (NODE_BTN_AUDIO_TEST, "click", ""),
            (NODE_BTN_APP_WASM, "click", ""), // disable wasm-run
            (NODE_BTN_AI_RO, "click", ""),
            (NODE_BTN_NEXT, "click", ""), // -> step 5 (disk/account/vault)
            (NODE_BTN_DISK_BASE + 1, "click", ""), // choose NVMe (2nd disk)
            (NODE_INPUT_HOST, "set_value", "mi-pc-rustic"),
            (NODE_INPUT_USER, "set_value", "joe"),
            (NODE_INPUT_VAULT, "set_value", "secreto-123"),
            (NODE_BTN_NEXT, "click", ""), // -> step 6 (summary/install)
            (NODE_BTN_INSTALL, "click", ""),
        ]);
        let cfg = WizardConfig {
            max_idle_polls: 4,
            ..WizardConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();

        let plan_raw = bus.queued_plan.expect("install_start must be called");
        let plan = InstallPlan::parse(&plan_raw);
        assert_eq!(plan.disk_driver, "nvme");
        assert_eq!(plan.lang, "es");
        assert_eq!(plan.keymap, "es");
        assert_eq!(plan.theme, "light");
        assert_eq!(plan.timezone, "Europe/Madrid");
        assert_eq!(plan.tz_offset_min, 60);
        assert_eq!(plan.net_profile, "public_dhcp");
        assert_eq!(plan.hostname, "mi-pc-rustic");
        assert_eq!(plan.username, "joe");
        assert_eq!(plan.profile, "custom");
        assert_eq!(plan.ai_policy, "readonly");
        assert_eq!(plan.vault_passphrase, "secreto-123");
        assert!(!plan.should_install_bin("wasm-run.elf"));
        assert!(plan.should_install_bin("browser-tab.elf"));
        assert!(bus.keymap_calls.contains(&String::from("es")));
        assert!(bus.theme_calls.contains(&String::from("light")));
        assert!(bus.status_polls >= 1);
        assert_eq!(plan.install_mode, "erase");
    }

    #[test]
    fn vmd_flag_is_parsed_and_defaults_to_absent() {
        let mut state = WizardState::default();
        parse_hw_summary("live=1\ndisks=\nvmd=1\ntouchpad_err=5\n", &mut state);
        assert!(state.vmd_active && state.disks.is_empty());
        assert_eq!(state.touchpad_err, 5);
        parse_hw_summary("live=1\ndisks=\nvmd=0\n", &mut state);
        assert!(!state.vmd_active);
    }

    #[test]
    fn dualboot_gpt_detection_auto_selects_and_toggles_install_mode() {
        let mut state = WizardState::default();
        parse_hw_summary(
            "live=1\n\
             disks=ahci:786432:384,nvme:524288:256\n\
             disk_gpt=ahci:1:1:2:190:Windows,nvme:0:0:0:256:Blank\n\
             net_drv=virtio-net-drv\n",
            &mut state,
        );
        assert_eq!(state.disks.len(), 2);
        assert!(state.disks[0].supports_dualboot());
        assert!(!state.disks[1].supports_dualboot());
        assert_eq!(state.install_mode, "dualboot");
        assert_eq!(state.build_install_plan().install_mode, "dualboot");

        // Switching to the blank NVMe disk falls back cleanly to erase mode.
        let mut bus = MockWizardBus::new(Vec::new());
        let (mut w, mut h) = (860, 560);
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_DISK_BASE + 1,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.install_mode, "erase");
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_MODE_DUALBOOT,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.install_mode, "erase");

        // Switching back to the Windows AHCI disk re-enables Dual-Boot cleanly.
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_DISK_BASE,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.install_mode, "dualboot");
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_MODE_ERASE,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.install_mode, "erase");
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_MODE_DUALBOOT,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.install_mode, "dualboot");
        let (nodes, cmds) = build_scene(&state, 860, 560);
        assert!(!nodes.is_empty() && !cmds.is_empty());
    }

    #[test]
    fn account_step_requires_non_empty_password_before_proceeding_to_install() {
        let mut bus = MockWizardBus::new(Vec::new());
        let mut state = WizardState {
            step: 5,
            lang: Lang::En,
            ..WizardState::default()
        };
        let (mut w, mut h) = (860, 560);

        // Blank password blocks Next from Step 5 -> Step 6.
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_NEXT,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.step, 5);
        assert_eq!(state.focused_input, NODE_INPUT_VAULT);
        assert!(state.status_line.contains("Password required"));

        // Whitespace-only password also blocks Next and direct Install.
        handle_event(
            &mut bus,
            &mut state,
            NODE_INPUT_VAULT,
            "set_value",
            "   ",
            &mut w,
            &mut h,
        );
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_NEXT,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.step, 5);
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_INSTALL,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert!(bus.queued_plan.is_none());
        assert_eq!(state.step, 5);

        // Non-empty password unlocks Step 6 and permits install_start.
        handle_event(
            &mut bus,
            &mut state,
            NODE_INPUT_VAULT,
            "set_value",
            "secret123",
            &mut w,
            &mut h,
        );
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_NEXT,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.step, 6);
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_INSTALL,
            "click",
            "",
            &mut w,
            &mut h,
        );
        let plan = InstallPlan::parse(bus.queued_plan.as_deref().expect("install plan queued"));
        assert_eq!(plan.vault_passphrase, "secret123");
    }

    #[test]
    fn vmd_driver_domain_disk_is_parsed_and_selected() {
        let mut state = WizardState::default();
        parse_hw_summary(
            "live=1\n\
             disks=driver-vm:1048576:512\n\
             disk_gpt=driver-vm:1:1:3:256000:Windows\n\
             vmd=1\n",
            &mut state,
        );
        assert!(state.vmd_active);
        assert_eq!(state.disks.len(), 1);
        assert_eq!(state.selected_disk, 0);
        let disk = &state.disks[0];
        assert!(is_vmd_driver_domain_disk(disk));
        assert_eq!(disk.sectors, 1_048_576);
        assert_eq!(disk.mib, 512);
        assert!(disk.has_gpt && disk.has_esp);
        assert_eq!(disk.part_count, 3);
        assert_eq!(disk.free_mib, 256_000);
        assert_eq!(disk.os_label, "Windows");
        assert_eq!(
            disk_display_name(disk, Lang::Es),
            "NVMe / RAID (Intel VMD Driver-Domain)"
        );
        assert_eq!(
            disk_display_name(disk, Lang::En),
            "NVMe / RAID (Intel VMD Driver-Domain)"
        );
        assert_eq!(state.install_mode, "dualboot");
        let plan = state.build_install_plan();
        assert_eq!(plan.disk_driver, "driver-vm");
        assert_eq!(plan.install_mode, "dualboot");
    }

    #[test]
    fn step4_honest_dhcp_fallback_and_wifi_scan_connect_disconnect_flow() {
        let mut bus = MockWizardBus::new(Vec::new());
        bus.net_dhcp_acquired = false;
        let mut state = WizardState {
            step: 3,
            lang: Lang::Es,
            net_drv: String::from("driver-vm-srv"),
            ..WizardState::default()
        };
        let (mut w, mut h) = (860, 560);

        // With dhcp=false and 10.0.2.15 internal fallback, installer must NEVER claim "Online".
        refresh_net_status(&mut bus, &mut state);
        assert!(!state.net_online);
        assert!(!state.net_status.contains("Online"));
        assert!(!state.net_status.contains("10.0.2.15"));
        assert!(state.net_status.contains("Sin conexion"));

        // Scan Wi-Fi -> select row 0 ("Casa-5G") -> type passphrase -> Connect -> clears password & triggers DHCP.
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_WIFI_SCAN,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.wifi_aps.len(), 2);
        handle_event(
            &mut bus,
            &mut state,
            NODE_WIFI_ROW_BASE,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.wifi_ssid_input, "Casa-5G");
        assert_eq!(state.focused_input, NODE_INPUT_WIFI_PASS);
        handle_event(
            &mut bus,
            &mut state,
            NODE_INPUT_WIFI_PASS,
            "set_value",
            "mi-clave-wifi",
            &mut w,
            &mut h,
        );
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_WIFI_CONNECT,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert!(state.wifi_connected && state.net_online);
        assert_eq!(state.wifi_ssid, "Casa-5G");
        assert!(state.wifi_pass_input.is_empty());
        assert_eq!(bus.dhcp_calls, 1);
        assert!(state.net_status.contains("Wi-Fi: Casa-5G"));

        // Disconnect clears online status honestly; Offline tab sets net_profile="offline".
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_WIFI_DISCONNECT,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert!(!state.wifi_connected && !state.net_online);
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_NET_OFFLINE,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.net_tab, NetTab::Offline);
        assert_eq!(state.net_profile, "offline");
        handle_event(
            &mut bus,
            &mut state,
            NODE_BTN_NET_TAB_WIFI,
            "click",
            "",
            &mut w,
            &mut h,
        );
        assert_eq!(state.net_tab, NetTab::Wifi);
        assert_eq!(state.net_profile, "public_dhcp");
    }
}
