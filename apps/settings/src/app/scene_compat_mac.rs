// SPDX-License-Identifier: Apache-2.0
//! macOS App-Domain (Darling) Compatibility tab state, RBus actions, renderer, and tests (`M107`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        BadgeTone, ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
        WEIGHT_REGULAR, center_text_y,
    },
};

use super::scene::{choice_style, fit_line};
use super::scene_compat::{
    CompatState, draw_pager, draw_windows_card, read_bool, read_str, read_u64, refresh_compat,
    resp_err_detail,
};
use super::scene_compat_ios as ios;
use super::scene_compat_mobile as mobile;
use super::{SettingsBus, SettingsState, rbus_req};

pub const NODE_BTN_COMPAT_VIEW_WIN: u64 = 180;
pub const NODE_BTN_COMPAT_VIEW_MAC: u64 = 181;
pub const NODE_BTN_COMPAT_MAC_TOGGLE: u64 = 182;
pub const NODE_BTN_COMPAT_MAC_PFX_PREV: u64 = 183;
pub const NODE_BTN_COMPAT_MAC_PFX_NEXT: u64 = 184;
pub const NODE_BTN_COMPAT_MAC_PFX_RESET_BASE: u64 = 185;

pub const MAX_VISIBLE_MAC_PREFIXES: usize = 3;

/// Active Card 2 domain view in Settings -> Compat.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompatPrefixDomain {
    #[default]
    Windows,
    MacOs,
    Android,
    Ios,
}

pub(super) fn normalize_compat_domain(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim) {
        Some(d) if d.eq_ignore_ascii_case("windows") => "windows",
        Some(d) if d.eq_ignore_ascii_case("macos") => "macos",
        Some(d) if d.eq_ignore_ascii_case("android") => "android",
        Some(d) if d.eq_ignore_ascii_case("ios") => "ios",
        _ => "linux",
    }
}

pub(super) fn compat_domain_short(domain: &str) -> &'static str {
    match domain {
        "windows" => "Win",
        "macos" => "Mac",
        "android" => "And",
        "ios" => "iOS",
        _ => "Linux",
    }
}

pub(super) fn compat_domain_badge(domain: &str) -> (&'static str, BadgeTone) {
    match domain {
        "windows" => ("[Win]", BadgeTone::Warning),
        "macos" => ("[MAC]", BadgeTone::Accent),
        "android" => ("[AND]", BadgeTone::Success),
        "ios" => ("[iOS]", BadgeTone::Accent),
        _ => ("[Linux]", BadgeTone::Info),
    }
}

/// Isolated macOS/Darling prefix (`DPREFIX`) row parsed from `apps.mac_prefixes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacPrefixRow {
    pub prefix: String,
    pub runtime: String,
    pub gui: bool,
    pub app_count: u64,
    pub status: String,
}

/// Settings -> Compat state slice for the macOS App-Domain (Darling).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacCompatState {
    pub active_domain: CompatPrefixDomain,
    pub macos_running: bool,
    pub macos_enabled: bool,
    pub mac_bundle_present: bool,
    pub mac_runtime: String,
    pub mac_gui_ready: bool,
    pub mac_prefix_count: u64,
    pub prefixes: Vec<MacPrefixRow>,
    pub prefix_page: usize,
}

impl MacCompatState {
    pub fn prefix_total_pages(&self) -> usize {
        self.prefixes
            .len()
            .div_ceil(MAX_VISIBLE_MAC_PREFIXES)
            .max(1)
    }

    pub fn clamp_pages(&mut self) {
        self.prefix_page = self
            .prefix_page
            .min(self.prefix_total_pages().saturating_sub(1));
    }

    pub fn step_prefix_page(&mut self, forward: bool) {
        if forward {
            self.prefix_page = self.prefix_page.saturating_add(1);
        } else {
            self.prefix_page = self.prefix_page.saturating_sub(1);
        }
        self.clamp_pages();
    }
}

/// Parses `apps.mac_prefixes` TSV (`prefix\truntime\tgui\tapp_count\tstatus`).
pub fn parse_mac_prefixes_tsv(tsv: &str) -> Vec<MacPrefixRow> {
    let mut rows = Vec::new();
    for raw in tsv.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let Some(prefix) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let runtime = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("darling");
        let gui = cols
            .next()
            .is_some_and(|v| matches!(v.trim(), "1" | "true"));
        let app_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let status = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ready");
        rows.push(MacPrefixRow {
            prefix: String::from(prefix),
            runtime: String::from(runtime),
            gui,
            app_count,
            status: String::from(status),
        });
    }
    rows
}

pub(super) fn apply_mac_status_payload(mac: &mut MacCompatState, payload: &Value) {
    read_bool(payload, "macos_running", &mut mac.macos_running);
    read_bool(payload, "macos_enabled", &mut mac.macos_enabled);
    read_bool(payload, "mac_bundle_present", &mut mac.mac_bundle_present);
    read_str(payload, "mac_runtime", &mut mac.mac_runtime, true);
    read_bool(payload, "mac_gui_ready", &mut mac.mac_gui_ready);
    read_u64(
        payload,
        "mac_prefix_count",
        &mut mac.mac_prefix_count,
        false,
    );
}

pub(super) fn apply_ext_status_payload(c: &mut CompatState, payload: &Value) {
    apply_mac_status_payload(&mut c.mac, payload);
    mobile::apply_android_status_payload(&mut c.android, payload);
    ios::apply_ios_status_payload(&mut c.ios, payload);
}

pub(super) fn refresh_ext_domains(bus: &mut impl SettingsBus, c: &mut CompatState) {
    refresh_mac_prefixes(bus, &mut c.mac);
    mobile::refresh_android_profiles(bus, &mut c.android);
    ios::refresh_ios_prefixes(bus, &mut c.ios);
}

pub(super) fn refresh_mac_prefixes(bus: &mut impl SettingsBus, mac: &mut MacCompatState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "mac_prefixes",
        "service:apps",
        Vec::new(),
    )) && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        read_str(&resp.payload, "mac_runtime", &mut mac.mac_runtime, true);
        read_bool(&resp.payload, "mac_gui_ready", &mut mac.mac_gui_ready);
        read_bool(
            &resp.payload,
            "mac_bundle_present",
            &mut mac.mac_bundle_present,
        );
        read_bool(&resp.payload, "macos_running", &mut mac.macos_running);
        if let Some(tsv) = resp.payload.get("prefixes").and_then(Value::as_str) {
            mac.prefixes = parse_mac_prefixes_tsv(tsv);
        }
        mac.mac_prefix_count = resp
            .payload
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(mac.prefixes.len() as u64);
        mac.clamp_pages();
    }
}

fn set_macos_enabled(bus: &mut impl SettingsBus, state: &mut SettingsState, next: bool) {
    let args = vec![(String::from("macos_enabled"), Value::Bool(next))];
    match bus.call(&rbus_req("apps", "set_config", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            refresh_compat(bus, state);
            state.compat.mac.macos_enabled = next;
            state.status_line = format!(
                "macOS App-Domain {} & saved",
                if next { "enabled" } else { "disabled" }
            );
        }
        Ok(resp) => {
            state.status_line = format!(
                "macOS domain update rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = String::from("macOS domain IPC error"),
    }
}

fn reset_mac_prefix(bus: &mut impl SettingsBus, state: &mut SettingsState, visible_idx: usize) {
    let abs_idx = state.compat.mac.prefix_page * MAX_VISIBLE_MAC_PREFIXES + visible_idx;
    let Some(prefix) = state
        .compat
        .mac
        .prefixes
        .get(abs_idx)
        .map(|p| p.prefix.clone())
    else {
        return;
    };
    let args = vec![(String::from("prefix"), Value::Str(prefix.clone()))];
    match bus.call(&rbus_req("apps", "mac_reset_prefix", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            let req_id = resp
                .payload
                .get("request_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            state.status_line = format!("Queued macOS prefix reset for '{prefix}' (req #{req_id})");
        }
        Ok(resp) => {
            state.status_line = format!(
                "macOS prefix reset rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = String::from("macOS prefix reset IPC error"),
    }
}

pub(super) fn handle_mac_click(
    node_id: u64,
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
) -> bool {
    match node_id {
        NODE_BTN_COMPAT_VIEW_WIN => {
            state.compat.mac.active_domain = CompatPrefixDomain::Windows;
            state.status_line = String::from("Viewing Windows (Wine) prefixes");
        }
        NODE_BTN_COMPAT_VIEW_MAC => {
            state.compat.mac.active_domain = CompatPrefixDomain::MacOs;
            state.status_line = String::from("Viewing macOS (Darling) prefixes");
        }
        NODE_BTN_COMPAT_MAC_TOGGLE => {
            let next = !state.compat.mac.macos_enabled;
            set_macos_enabled(bus, state, next);
        }
        NODE_BTN_COMPAT_MAC_PFX_PREV | NODE_BTN_COMPAT_MAC_PFX_NEXT => {
            state
                .compat
                .mac
                .step_prefix_page(node_id == NODE_BTN_COMPAT_MAC_PFX_NEXT);
            state.status_line = format!(
                "macOS prefixes page {}/{}",
                state.compat.mac.prefix_page + 1,
                state.compat.mac.prefix_total_pages()
            );
        }
        id if (NODE_BTN_COMPAT_MAC_PFX_RESET_BASE
            ..NODE_BTN_COMPAT_MAC_PFX_RESET_BASE + MAX_VISIBLE_MAC_PREFIXES as u64)
            .contains(&id) =>
        {
            reset_mac_prefix(
                bus,
                state,
                (id - NODE_BTN_COMPAT_MAC_PFX_RESET_BASE) as usize,
            );
        }
        _ => {
            return mobile::handle_android_click(node_id, bus, state)
                || ios::handle_ios_click(node_id, bus, state);
        }
    }
    true
}

pub(super) const fn domain_header_width(inner_w: u64, show_pager: bool) -> u64 {
    if show_pager {
        inner_w.saturating_sub(325)
    } else {
        inner_w.saturating_sub(203)
    }
}

pub(super) fn draw_domain_switcher(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    active: CompatPrefixDomain,
    inner_x: u64,
    inner_w: u64,
    y: u64,
    show_pager: bool,
) {
    let right_pad = if show_pager { 122u64 } else { 0u64 };
    let (win_w, mac_w, and_w, ios_w) = (42u64, 50u64, 58u64, 38u64);
    let ios_x = inner_x + inner_w.saturating_sub(right_pad + ios_w);
    let and_x = ios_x.saturating_sub(and_w + 3);
    let mac_x = and_x.saturating_sub(mac_w + 3);
    let win_x = mac_x.saturating_sub(win_w + 3);
    sb.button(
        NODE_BTN_COMPAT_VIEW_WIN,
        "CompatViewWin",
        "Wine",
        choice_style(active == CompatPrefixDomain::Windows),
        win_x,
        y,
        win_w,
        20,
        pal,
    );
    sb.button(
        NODE_BTN_COMPAT_VIEW_MAC,
        "CompatViewMac",
        "macOS",
        choice_style(active == CompatPrefixDomain::MacOs),
        mac_x,
        y,
        mac_w,
        20,
        pal,
    );
    sb.button(
        mobile::NODE_BTN_COMPAT_VIEW_ANDROID,
        "CompatViewAndroid",
        "Android",
        choice_style(active == CompatPrefixDomain::Android),
        and_x,
        y,
        and_w,
        20,
        pal,
    );
    sb.button(
        ios::NODE_BTN_COMPAT_VIEW_IOS,
        "CompatViewIos",
        "iOS",
        choice_style(active == CompatPrefixDomain::Ios),
        ios_x,
        y,
        ios_w,
        20,
        pal,
    );
}

pub(super) fn draw_compat_domain_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    c: &CompatState,
    x: u64,
    cw: u64,
    card_y: u64,
) {
    match c.mac.active_domain {
        CompatPrefixDomain::Windows => draw_windows_card(sb, pal, c, x, cw, card_y),
        CompatPrefixDomain::MacOs => draw_macos_card(sb, pal, &c.mac, x, cw, card_y),
        CompatPrefixDomain::Android => mobile::draw_android_card(sb, pal, c, x, cw, card_y),
        CompatPrefixDomain::Ios => ios::draw_ios_card(sb, pal, c, x, cw, card_y),
    }
}

fn draw_macos_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    m: &MacCompatState,
    x: u64,
    cw: u64,
    card_y: u64,
) {
    let (inner_x, inner_w) = (x + 12, cw.saturating_sub(24));
    sb.card(pal, x, card_y, cw, 138, 10);

    let pfx_total = m.mac_prefix_count.max(m.prefixes.len() as u64);
    let pfx_pages = m.prefix_total_pages();
    let pfx_page = m.prefix_page.min(pfx_pages.saturating_sub(1));
    let show_pager = m.prefixes.len() > MAX_VISIBLE_MAC_PREFIXES;
    let vm_st = if m.macos_running {
        "RUNNING"
    } else {
        "STANDBY"
    };
    let hdr = if show_pager {
        format!(
            "macOS App-Domain (Darling): {vm_st} | Prefixes: {pfx_total} ({}/{pfx_pages})",
            pfx_page + 1
        )
    } else {
        format!("macOS App-Domain (Darling): {vm_st} | Prefixes: {pfx_total}")
    };
    let hdr_w = domain_header_width(inner_w, show_pager);
    let hdr_fg = if m.macos_running {
        pal.success
    } else {
        pal.text_muted
    };
    sb.text_px(
        inner_x,
        card_y + 6,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        hdr_fg,
        &fit_line(&hdr, hdr_w),
    );
    draw_domain_switcher(
        sb,
        pal,
        m.active_domain,
        inner_x,
        inner_w,
        card_y + 4,
        show_pager,
    );
    if show_pager {
        draw_pager(
            sb,
            pal,
            (NODE_BTN_COMPAT_MAC_PFX_PREV, NODE_BTN_COMPAT_MAC_PFX_NEXT),
            ("CompatMacPfxPrev", "CompatMacPfxNext"),
            pfx_page,
            pfx_pages,
            inner_x,
            inner_w,
            card_y + 4,
        );
    }

    let row_y0 = card_y + 26;
    let rt_lbl = if m.mac_runtime.is_empty() {
        String::from("No Darling")
    } else {
        fit_line(&m.mac_runtime, 88)
    };
    let rt_tone = if m.mac_runtime.is_empty() {
        BadgeTone::Neutral
    } else {
        BadgeTone::Info
    };
    let gui_tone = if m.mac_gui_ready {
        BadgeTone::Success
    } else {
        BadgeTone::Neutral
    };
    let pkg_tone = if m.mac_bundle_present {
        BadgeTone::Info
    } else {
        BadgeTone::Warning
    };
    for (lbl, tone, dx, bw) in [
        (rt_lbl.as_str(), rt_tone, 0u64, 102u64),
        (
            if m.mac_gui_ready {
                "GUI: ON"
            } else {
                "GUI: OFF"
            },
            gui_tone,
            108,
            84,
        ),
        (
            if m.mac_bundle_present {
                "MacPkg"
            } else {
                "No Pkg"
            },
            pkg_tone,
            198,
            68,
        ),
    ] {
        sb.badge(lbl, tone, inner_x + dx, row_y0 + 2, bw, 20, pal);
    }
    let mac_st = if m.macos_enabled {
        ButtonStyle::Success
    } else {
        ButtonStyle::Warning
    };
    let mac_lbl = if m.macos_enabled {
        "macOS: ON"
    } else {
        "macOS: OFF"
    };
    sb.button(
        NODE_BTN_COMPAT_MAC_TOGGLE,
        "CompatMacToggle",
        mac_lbl,
        mac_st,
        inner_x + inner_w.saturating_sub(120),
        row_y0,
        120,
        24,
        pal,
    );

    if m.prefixes.is_empty() {
        for (idx, line) in [
            "No Darling prefixes yet (via 'macos <app>').",
            "x86-64 Mach-O/.app/.dmg/.pkg (DPREFIX).",
            "arm64/Metal unsupported.",
        ]
        .into_iter()
        .enumerate()
        {
            sb.text_px(
                inner_x,
                card_y + 58 + (idx as u64) * 20,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &fit_line(line, inner_w),
            );
        }
        return;
    }

    let (reset_w, info_w) = (64u64, inner_w.saturating_sub(72));
    let reset_x = inner_x + info_w + 8;
    for (idx, pfx) in m
        .prefixes
        .iter()
        .skip(pfx_page * MAX_VISIBLE_MAC_PREFIXES)
        .take(MAX_VISIBLE_MAC_PREFIXES)
        .enumerate()
    {
        let row_y = card_y + 56 + (idx as u64) * 26;
        let bg = if idx % 2 == 1 {
            pal.bg_row_alt
        } else {
            pal.bg_elevated
        };
        sb.rounded_rect(inner_x, row_y, info_w, 22, 6, bg);
        let line = format!(
            "/var/apps/mac/{} | {} | GUI:{} | {} app",
            pfx.prefix,
            pfx.runtime,
            if pfx.gui { "ON" } else { "OFF" },
            pfx.app_count
        );
        sb.text_px(
            inner_x + 8,
            center_text_y(row_y, 22, 11),
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&line, info_w.saturating_sub(16)),
        );
        sb.button(
            NODE_BTN_COMPAT_MAC_PFX_RESET_BASE + idx as u64,
            &format!("CompatMacPfxReset{idx}"),
            "Reset",
            ButtonStyle::Warning,
            reset_x,
            row_y,
            reset_w,
            22,
            pal,
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

    use super::*;
    use crate::app::{
        NODE_BTN_CLOSE, NODE_BTN_COMPAT_APP_LAUNCH_BASE, NODE_TAB_COMPAT, NODE_WINDOW,
        SettingsConfig, SettingsTab, build_scene, execute, refresh_state,
    };

    fn kb(k: &str, v: bool) -> (String, Value) {
        (String::from(k), Value::Bool(v))
    }
    fn ks(k: &str, v: &str) -> (String, Value) {
        (String::from(k), Value::Str(String::from(v)))
    }
    fn ku(k: &str, v: u64) -> (String, Value) {
        (String::from(k), Value::U64(v))
    }

    struct MockMacCompatBus {
        macos_running: bool,
        macos_enabled: bool,
        mac_bundle_present: bool,
        mac_runtime: String,
        mac_gui_ready: bool,
        mac_prefixes_tsv: String,
        apps_tsv: String,
        set_config_calls: Vec<(String, String)>,
        mac_reset_calls: Vec<String>,
        launch_calls: Vec<(String, String)>,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl Default for MockMacCompatBus {
        fn default() -> Self {
            Self {
                macos_running: true,
                macos_enabled: true,
                mac_bundle_present: true,
                mac_runtime: String::from("darling"),
                mac_gui_ready: true,
                mac_prefixes_tsv: String::from(
                    "homebrew\tdarling\t1\t2\tready\n\
                     demotool\tdarling\t1\t1\tready\n\
                     cli-kit\tdarling\t0\t3\tready\n\
                     mach-lab\tdarling\t0\t1\tready\n",
                ),
                apps_tsv: String::from(
                    "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                     notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                     demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                     machcli\tMach CLI\t/var/apps/mac/machcli/bin/machcli\tmacos\tmachcli\tTools\n",
                ),
                set_config_calls: Vec::new(),
                mac_reset_calls: Vec::new(),
                launch_calls: Vec::new(),
                events: Vec::new(),
                closed: false,
            }
        }
    }

    impl SettingsBus for MockMacCompatBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            let cnt = |s: &str| s.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => ok(Value::Map(vec![ku("window_id", 7)])),
                ("ui", "close") => {
                    self.closed = true;
                    ok(Value::Null)
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        ok(Value::Map(vec![
                            kb("has_event", true),
                            ku("node_id", nid),
                            ks("action", act),
                            ks("arg", arg),
                        ]))
                    } else {
                        ok(Value::Map(vec![kb("has_event", false)]))
                    }
                }
                ("apps", "status") => ok(Value::Map(vec![
                    kb("linux_running", true),
                    kb("windows_running", false),
                    kb("macos_running", self.macos_running),
                    kb("macos_enabled", self.macos_enabled),
                    kb("mac_bundle_present", self.mac_bundle_present),
                    ks("mac_runtime", &self.mac_runtime),
                    kb("mac_gui_ready", self.mac_gui_ready),
                    ku("mac_prefix_count", cnt(&self.mac_prefixes_tsv)),
                    ku("installed_count", cnt(&self.apps_tsv)),
                    ku("running_count", 1),
                    kb("linux_enabled", true),
                    kb("windows_enabled", false),
                    ku("ram_mib", 1024),
                ])),
                ("apps", "mac_prefixes") => ok(Value::Map(vec![
                    ku("count", cnt(&self.mac_prefixes_tsv)),
                    ks("prefixes", &self.mac_prefixes_tsv),
                    ks("mac_runtime", &self.mac_runtime),
                    kb("mac_gui_ready", self.mac_gui_ready),
                    kb("mac_bundle_present", self.mac_bundle_present),
                    kb("macos_running", self.macos_running),
                ])),
                ("apps", "list") => ok(Value::Map(vec![
                    ku("count", cnt(&self.apps_tsv)),
                    ks("apps", &self.apps_tsv),
                    ks("procs", ""),
                ])),
                ("apps", "set_config") => {
                    if let Some(en) = req.arg("macos_enabled").and_then(Value::as_bool) {
                        self.macos_enabled = en;
                        self.set_config_calls
                            .push((String::from("macos_enabled"), format!("{en}")));
                    }
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("macos_enabled", self.macos_enabled),
                    ]))
                }
                ("apps", "mac_reset_prefix") => {
                    let pfx = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.mac_reset_calls.push(String::from(pfx));
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("queued", true),
                        ku("request_id", self.mac_reset_calls.len() as u64),
                        ks("prefix", pfx),
                    ]))
                }
                ("apps", "launch") => {
                    let app_id = req.arg("app_id").and_then(Value::as_str).unwrap_or("");
                    let domain = req.arg("domain").and_then(Value::as_str).unwrap_or("linux");
                    self.launch_calls
                        .push((String::from(app_id), String::from(domain)));
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("queued", true),
                        ku("request_id", self.launch_calls.len() as u64),
                        ks("app_id", app_id),
                        ks("domain", domain),
                    ]))
                }
                _ => ok(Value::Null),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    fn assert_scene_geometry_clean(state: &SettingsState, w: u64, h: u64) {
        let (nodes, cmds) = build_scene(state, w, h);
        assert!(
            cmds.len() < 160,
            "Compat macOS ({w}x{h}) cmds={} >= 160",
            cmds.len()
        );
        let win = nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_WINDOW))
            .expect("window node");
        let (win_w, win_h) = (
            win.get("w").and_then(Value::as_u64).unwrap(),
            win.get("h").and_then(Value::as_u64).unwrap(),
        );
        let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
            .iter()
            .filter_map(|n| {
                let id = n.get("id").and_then(Value::as_u64)?;
                (id != NODE_WINDOW).then(|| {
                    (
                        id,
                        n.get("x").and_then(Value::as_u64).unwrap(),
                        n.get("y").and_then(Value::as_u64).unwrap(),
                        n.get("w").and_then(Value::as_u64).unwrap(),
                        n.get("h").and_then(Value::as_u64).unwrap(),
                    )
                })
            })
            .collect();
        for &(id, x, y, nw, nh) in &rects {
            assert!(
                x + nw <= win_w && y + nh <= win_h,
                "node {id} ({x},{y},{nw},{nh}) exceeds ({win_w}x{win_h})"
            );
        }
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                let ((ia, ax, ay, aw, ah), (ib, bx, by, bw, bh)) = (rects[i], rects[j]);
                assert!(
                    !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                    "nodes {ia} and {ib} overlap at {w}x{h}"
                );
            }
        }
        let texts: Vec<(u64, u64, u64, &str)> = cmds
            .iter()
            .filter(|c| {
                matches!(
                    c.get("kind").and_then(Value::as_str),
                    Some("text" | "text_px" | "text_mono")
                )
            })
            .map(|c| {
                let s = c.get("text").and_then(Value::as_str).unwrap();
                (
                    c.get("x").and_then(Value::as_u64).unwrap(),
                    c.get("y").and_then(Value::as_u64).unwrap(),
                    (s.chars().count() as u64) * 8,
                    s,
                )
            })
            .collect();
        for i in 0..texts.len() {
            let (ax, ay, aw, a_str) = texts[i];
            assert!(ay + 16 <= win_h, "text '{a_str}' overflows {win_h}");
            for &(bx, by, bw, b_str) in texts.iter().skip(i + 1) {
                assert!(
                    !(ax < bx + bw && bx < ax + aw && ay < by + 16 && by < ay + 16),
                    "text '{a_str}' overlaps '{b_str}' at {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn compat_mac_hydrates_status_prefixes_and_macos_apps() {
        let mut bus = MockMacCompatBus::default();
        let mut state = SettingsState::default();
        refresh_state(&mut bus, &mut state);

        let m = &state.compat.mac;
        assert_eq!(m.active_domain, CompatPrefixDomain::Windows);
        assert!(m.macos_running && m.macos_enabled && m.mac_bundle_present && m.mac_gui_ready);
        assert_eq!(m.mac_runtime, "darling");
        assert_eq!(m.mac_prefix_count, 4);
        assert_eq!(m.prefixes.len(), 4);
        assert_eq!(m.prefixes[0].prefix, "homebrew");
        assert_eq!(m.prefixes[0].runtime, "darling");
        assert!(m.prefixes[0].gui);
        assert_eq!(m.prefixes[0].app_count, 2);
        assert_eq!(m.prefixes[2].prefix, "cli-kit");
        assert!(!m.prefixes[2].gui);

        assert_eq!(state.compat.apps.len(), 4);
        assert_eq!(state.compat.apps[0].domain, "linux");
        assert_eq!(state.compat.apps[1].domain, "windows");
        assert_eq!(state.compat.apps[2].domain, "macos");
        assert_eq!(state.compat.apps[2].id, "demotool");
        assert_eq!(state.compat.apps[3].domain, "macos");
    }

    #[test]
    fn compat_mac_domain_switch_toggle_pagination_reset_and_launch() {
        let mut bus = MockMacCompatBus {
            events: vec![
                (NODE_TAB_COMPAT, "click", ""),
                (NODE_BTN_COMPAT_VIEW_MAC, "click", ""),
                (NODE_BTN_COMPAT_MAC_TOGGLE, "click", ""),
                (NODE_BTN_COMPAT_MAC_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_MAC_PFX_NEXT, "click", ""),
                (NODE_BTN_COMPAT_MAC_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_MAC_PFX_PREV, "click", ""),
                (NODE_BTN_COMPAT_VIEW_WIN, "click", ""),
                (NODE_BTN_COMPAT_APP_LAUNCH_BASE + 2, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            ..MockMacCompatBus::default()
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();

        assert!(bus.closed && !bus.macos_enabled);
        assert_eq!(
            bus.set_config_calls,
            vec![(String::from("macos_enabled"), String::from("false"))]
        );
        assert_eq!(
            bus.mac_reset_calls,
            vec![String::from("homebrew"), String::from("mach-lab")]
        );
        assert_eq!(
            bus.launch_calls,
            vec![(String::from("demotool"), String::from("macos"))]
        );
    }

    #[test]
    fn compat_mac_view_renders_zero_overlap_and_empty_scope_across_sizes() {
        let mut bus = MockMacCompatBus::default();
        let mut state = SettingsState {
            active_tab: SettingsTab::Compat,
            ..SettingsState::default()
        };
        refresh_compat(&mut bus, &mut state);
        state.compat.mac.active_domain = CompatPrefixDomain::MacOs;

        for theme in ["dark", "light"] {
            state.theme = String::from(theme);
            for (w, h) in [(800, 588), (600, 548), (560, 460)] {
                assert_scene_geometry_clean(&state, w, h);
            }
        }

        let (nodes, cmds) = build_scene(&state, 800, 588);
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_COMPAT_VIEW_MAC))
        );
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_COMPAT_MAC_TOGGLE))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("[MAC]"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("GUI: ON"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("MacPkg"))
        );

        // Empty macOS prefix state renders honest scope note without overlap.
        state.compat.mac.prefixes.clear();
        state.compat.mac.mac_prefix_count = 0;
        state.compat.mac.mac_runtime.clear();
        state.compat.mac.mac_gui_ready = false;
        state.compat.mac.mac_bundle_present = false;
        state.compat.mac.macos_running = false;
        for (w, h) in [(800, 588), (600, 548), (560, 460)] {
            assert_scene_geometry_clean(&state, w, h);
        }
        let (_, empty_cmds) = build_scene(&state, 560, 460);
        assert!(empty_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("No Darling prefixes yet"))
        }));
        assert!(empty_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("arm64/Metal unsupported"))
        }));
        assert!(
            empty_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("No Darling"))
        );
    }
}
