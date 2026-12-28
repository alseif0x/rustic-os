// SPDX-License-Identifier: Apache-2.0
//! Experimental iOS App-Domain (`touchHLE` + Darling Simulator) Compatibility tab state,
//! RBus actions, renderer, and tests (`M111`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        BadgeTone, ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
        WEIGHT_REGULAR, center_text_y,
    },
};

use super::scene::fit_line;
use super::scene_compat::{
    CompatState, draw_pager, read_bool, read_str, read_u64, refresh_compat, resp_err_detail,
};
use super::scene_compat_mac::{CompatPrefixDomain, domain_header_width, draw_domain_switcher};
use super::{SettingsBus, SettingsState, rbus_req};

pub const NODE_BTN_COMPAT_VIEW_IOS: u64 = 200;
pub const NODE_BTN_COMPAT_IOS_TOGGLE: u64 = 201;
pub const NODE_BTN_COMPAT_IOS_PFX_PREV: u64 = 202;
pub const NODE_BTN_COMPAT_IOS_PFX_NEXT: u64 = 203;
pub const NODE_BTN_COMPAT_IOS_PFX_RESET_BASE: u64 = 204;

pub const MAX_VISIBLE_IOS_PREFIXES: usize = 3;

/// Isolated iOS (`touchHLE` / Darling Simulator) prefix row parsed from `apps.ios_prefixes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IosPrefixRow {
    pub prefix: String,
    pub runtime: String,
    pub arch: String,
    pub app_count: u64,
    pub status: String,
}

/// Settings -> Compat state slice for the experimental iOS App-Domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosCompatState {
    pub ios_running: bool,
    pub ios_enabled: bool,
    pub ios_bundle_present: bool,
    pub ios_runtime: String,
    pub ios_touchhle_ready: bool,
    pub ios_sim_darling_ready: bool,
    pub ios_prefix_count: u64,
    pub prefixes: Vec<IosPrefixRow>,
    pub prefix_page: usize,
}

impl IosCompatState {
    pub fn prefix_total_pages(&self) -> usize {
        self.prefixes
            .len()
            .div_ceil(MAX_VISIBLE_IOS_PREFIXES)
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

/// Parses `apps.ios_prefixes` TSV (`prefix\truntime\tarch\tapp_count\tstatus`).
pub fn parse_ios_prefixes_tsv(tsv: &str) -> Vec<IosPrefixRow> {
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
            .unwrap_or("touchhle");
        let arch = cols.next().map_or("", str::trim);
        let app_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let status = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ready");
        rows.push(IosPrefixRow {
            prefix: String::from(prefix),
            runtime: String::from(runtime),
            arch: String::from(arch),
            app_count,
            status: String::from(status),
        });
    }
    rows
}

pub(super) fn apply_ios_status_payload(ios: &mut IosCompatState, payload: &Value) {
    read_bool(payload, "ios_running", &mut ios.ios_running);
    read_bool(payload, "ios_enabled", &mut ios.ios_enabled);
    read_bool(payload, "ios_bundle_present", &mut ios.ios_bundle_present);
    read_str(payload, "ios_runtime", &mut ios.ios_runtime, true);
    read_bool(payload, "ios_touchhle_ready", &mut ios.ios_touchhle_ready);
    read_bool(
        payload,
        "ios_sim_darling_ready",
        &mut ios.ios_sim_darling_ready,
    );
    read_u64(
        payload,
        "ios_prefix_count",
        &mut ios.ios_prefix_count,
        false,
    );
}

pub(super) fn refresh_ios_prefixes(bus: &mut impl SettingsBus, ios: &mut IosCompatState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "ios_prefixes",
        "service:apps",
        Vec::new(),
    )) && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        read_str(&resp.payload, "ios_runtime", &mut ios.ios_runtime, true);
        read_bool(
            &resp.payload,
            "ios_touchhle_ready",
            &mut ios.ios_touchhle_ready,
        );
        read_bool(
            &resp.payload,
            "ios_sim_darling_ready",
            &mut ios.ios_sim_darling_ready,
        );
        read_bool(
            &resp.payload,
            "ios_bundle_present",
            &mut ios.ios_bundle_present,
        );
        read_bool(&resp.payload, "ios_running", &mut ios.ios_running);
        if let Some(tsv) = resp.payload.get("prefixes").and_then(Value::as_str) {
            ios.prefixes = parse_ios_prefixes_tsv(tsv);
        }
        ios.ios_prefix_count = resp
            .payload
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(ios.prefixes.len() as u64);
        ios.clamp_pages();
    }
}

fn set_ios_enabled(bus: &mut impl SettingsBus, state: &mut SettingsState, next: bool) {
    let args = vec![(String::from("ios_enabled"), Value::Bool(next))];
    match bus.call(&rbus_req("apps", "set_config", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            refresh_compat(bus, state);
            state.compat.ios.ios_enabled = next;
            state.status_line = format!(
                "iOS App-Domain {} & saved",
                if next { "enabled" } else { "disabled" }
            );
        }
        Ok(resp) => {
            state.status_line = format!(
                "iOS domain update rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = String::from("iOS domain IPC error"),
    }
}

fn reset_ios_prefix(bus: &mut impl SettingsBus, state: &mut SettingsState, visible_idx: usize) {
    let abs_idx = state.compat.ios.prefix_page * MAX_VISIBLE_IOS_PREFIXES + visible_idx;
    let Some(prefix) = state
        .compat
        .ios
        .prefixes
        .get(abs_idx)
        .map(|p| p.prefix.clone())
    else {
        return;
    };
    let args = vec![(String::from("prefix"), Value::Str(prefix.clone()))];
    match bus.call(&rbus_req("apps", "ios_reset_prefix", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            let req_id = resp
                .payload
                .get("request_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            state.status_line = format!("Queued iOS prefix reset for '{prefix}' (req #{req_id})");
        }
        Ok(resp) => {
            state.status_line = format!(
                "iOS prefix reset rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = String::from("iOS prefix reset IPC error"),
    }
}

pub(super) fn handle_ios_click(
    node_id: u64,
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
) -> bool {
    match node_id {
        NODE_BTN_COMPAT_VIEW_IOS => {
            state.compat.mac.active_domain = CompatPrefixDomain::Ios;
            state.status_line = String::from("Viewing iOS (touchHLE / Darling Sim) prefixes");
        }
        NODE_BTN_COMPAT_IOS_TOGGLE => {
            let next = !state.compat.ios.ios_enabled;
            set_ios_enabled(bus, state, next);
        }
        NODE_BTN_COMPAT_IOS_PFX_PREV | NODE_BTN_COMPAT_IOS_PFX_NEXT => {
            state
                .compat
                .ios
                .step_prefix_page(node_id == NODE_BTN_COMPAT_IOS_PFX_NEXT);
            state.status_line = format!(
                "iOS prefixes page {}/{}",
                state.compat.ios.prefix_page + 1,
                state.compat.ios.prefix_total_pages()
            );
        }
        id if (NODE_BTN_COMPAT_IOS_PFX_RESET_BASE
            ..NODE_BTN_COMPAT_IOS_PFX_RESET_BASE + MAX_VISIBLE_IOS_PREFIXES as u64)
            .contains(&id) =>
        {
            reset_ios_prefix(
                bus,
                state,
                (id - NODE_BTN_COMPAT_IOS_PFX_RESET_BASE) as usize,
            );
        }
        _ => return false,
    }
    true
}

pub(super) fn draw_ios_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    c: &CompatState,
    x: u64,
    cw: u64,
    card_y: u64,
) {
    let i = &c.ios;
    let (inner_x, inner_w) = (x + 12, cw.saturating_sub(24));
    sb.card(pal, x, card_y, cw, 138, 10);

    let pfx_total = i.ios_prefix_count.max(i.prefixes.len() as u64);
    let pfx_pages = i.prefix_total_pages();
    let pfx_page = i.prefix_page.min(pfx_pages.saturating_sub(1));
    let show_pager = i.prefixes.len() > MAX_VISIBLE_IOS_PREFIXES;
    let vm_st = if i.ios_running { "RUNNING" } else { "STANDBY" };
    let hdr = if show_pager {
        format!(
            "iOS (Exp): {vm_st} | Prefixes: {pfx_total} ({}/{pfx_pages})",
            pfx_page + 1
        )
    } else {
        format!("iOS (Exp): {vm_st} | Prefixes: {pfx_total}")
    };
    let hdr_w = domain_header_width(inner_w, show_pager);
    let hdr_fg = if i.ios_running {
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
        c.mac.active_domain,
        inner_x,
        inner_w,
        card_y + 4,
        show_pager,
    );
    if show_pager {
        draw_pager(
            sb,
            pal,
            (NODE_BTN_COMPAT_IOS_PFX_PREV, NODE_BTN_COMPAT_IOS_PFX_NEXT),
            ("CompatIosPfxPrev", "CompatIosPfxNext"),
            pfx_page,
            pfx_pages,
            inner_x,
            inner_w,
            card_y + 4,
        );
    }

    let row_y0 = card_y + 26;
    let th_tone = if i.ios_touchhle_ready {
        BadgeTone::Success
    } else {
        BadgeTone::Neutral
    };
    let sim_tone = if i.ios_sim_darling_ready {
        BadgeTone::Success
    } else {
        BadgeTone::Neutral
    };
    let (pkg_lbl, pkg_tone) = if i.ios_bundle_present {
        ("IosPkg", BadgeTone::Info)
    } else {
        ("No Pkg", BadgeTone::Warning)
    };
    for (lbl, tone, dx, bw) in [
        ("touchHLE", th_tone, 0u64, 82u64),
        ("Sim:x64", sim_tone, 88, 74),
        (pkg_lbl, pkg_tone, 168, 66),
    ] {
        sb.badge(lbl, tone, inner_x + dx, row_y0 + 2, bw, 20, pal);
    }

    let toggle_w = 100u64;
    let ios_st = if i.ios_enabled {
        ButtonStyle::Success
    } else {
        ButtonStyle::Warning
    };
    let ios_lbl = if i.ios_enabled { "iOS: ON" } else { "iOS: OFF" };
    sb.button(
        NODE_BTN_COMPAT_IOS_TOGGLE,
        "CompatIosToggle",
        ios_lbl,
        ios_st,
        inner_x + inner_w.saturating_sub(toggle_w),
        row_y0,
        toggle_w,
        24,
        pal,
    );

    if i.prefixes.is_empty() {
        for (idx, line) in [
            "Experimental: armv7 .ipa (touchHLE) & x86_64 sim",
            "(Darling); FairPlay DRM & ARM64 UIKit/Metal",
            "unsupported. Use 'ios <app.ipa>' to create one.",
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
    for (idx, pfx) in i
        .prefixes
        .iter()
        .skip(pfx_page * MAX_VISIBLE_IOS_PREFIXES)
        .take(MAX_VISIBLE_IOS_PREFIXES)
        .enumerate()
    {
        let row_y = card_y + 56 + (idx as u64) * 26;
        let bg = if idx % 2 == 1 {
            pal.bg_row_alt
        } else {
            pal.bg_elevated
        };
        sb.rounded_rect(inner_x, row_y, info_w, 22, 6, bg);
        let arch = if pfx.arch.is_empty() {
            "none"
        } else {
            pfx.arch.as_str()
        };
        let line = format!(
            "/var/apps/ios/{} | {} | {} | {} app",
            pfx.prefix, pfx.runtime, arch, pfx.app_count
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
            NODE_BTN_COMPAT_IOS_PFX_RESET_BASE + idx as u64,
            &format!("CompatIosPfxReset{idx}"),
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
        NODE_BTN_CLOSE, NODE_BTN_COMPAT_APP_LAUNCH_BASE, NODE_BTN_COMPAT_APP_NEXT,
        NODE_BTN_COMPAT_VIEW_ANDROID, NODE_BTN_COMPAT_VIEW_MAC, NODE_BTN_COMPAT_VIEW_WIN,
        NODE_TAB_COMPAT, NODE_WINDOW, SettingsConfig, SettingsTab, build_scene, execute,
        refresh_state,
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

    struct MockIosCompatBus {
        ios_running: bool,
        ios_enabled: bool,
        ios_bundle_present: bool,
        ios_runtime: String,
        ios_touchhle_ready: bool,
        ios_sim_darling_ready: bool,
        ios_prefixes_tsv: String,
        apps_tsv: String,
        set_config_calls: Vec<(String, String)>,
        ios_reset_calls: Vec<String>,
        launch_calls: Vec<(String, String)>,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl Default for MockIosCompatBus {
        fn default() -> Self {
            Self {
                ios_running: true,
                ios_enabled: true,
                ios_bundle_present: true,
                ios_runtime: String::from("touchhle+darling"),
                ios_touchhle_ready: true,
                ios_sim_darling_ready: true,
                ios_prefixes_tsv: String::from(
                    "monkeyball\ttouchhle\tarmv7\t1\tready\n\
                     com.example.sim\tdarling\tx86_64-sim\t2\tready\n\
                     crashbandicoot\ttouchhle\tarmv7\t1\tready\n\
                     sim-workbench\tdarling\tx86_64-sim\t3\tready\n",
                ),
                apps_tsv: String::from(
                    "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                     notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                     demotool\tDemo Tool\t/var/apps/mac/demotool/DemoTool.app\tmacos\tdemotool\tUtility\n\
                     org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tStore\n\
                     monkeyball\tSuper Monkey Ball\t/usr/bin/touchhle\tios\tmonkeyball\tGame\n",
                ),
                set_config_calls: Vec::new(),
                ios_reset_calls: Vec::new(),
                launch_calls: Vec::new(),
                events: Vec::new(),
                closed: false,
            }
        }
    }

    impl SettingsBus for MockIosCompatBus {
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
                ("ui", "open") => ok(Value::Map(vec![ku("window_id", 9)])),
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
                    kb("macos_running", false),
                    kb("android_running", false),
                    kb("ios_running", self.ios_running),
                    kb("ios_enabled", self.ios_enabled),
                    kb("ios_bundle_present", self.ios_bundle_present),
                    ks("ios_runtime", &self.ios_runtime),
                    kb("ios_touchhle_ready", self.ios_touchhle_ready),
                    kb("ios_sim_darling_ready", self.ios_sim_darling_ready),
                    ku("ios_prefix_count", cnt(&self.ios_prefixes_tsv)),
                    ku("installed_count", cnt(&self.apps_tsv)),
                    ku("running_count", 2),
                    kb("linux_enabled", true),
                    kb("windows_enabled", false),
                    kb("macos_enabled", false),
                    kb("android_enabled", false),
                    ku("ram_mib", 1024),
                ])),
                ("apps", "ios_prefixes") => ok(Value::Map(vec![
                    ku("count", cnt(&self.ios_prefixes_tsv)),
                    ks("prefixes", &self.ios_prefixes_tsv),
                    ks("ios_runtime", &self.ios_runtime),
                    kb("ios_touchhle_ready", self.ios_touchhle_ready),
                    kb("ios_sim_darling_ready", self.ios_sim_darling_ready),
                    kb("ios_bundle_present", self.ios_bundle_present),
                    kb("ios_running", self.ios_running),
                ])),
                ("apps", "list") => ok(Value::Map(vec![
                    ku("count", cnt(&self.apps_tsv)),
                    ks("apps", &self.apps_tsv),
                    ks("procs", ""),
                ])),
                ("apps", "set_config") => {
                    if let Some(en) = req.arg("ios_enabled").and_then(Value::as_bool) {
                        self.ios_enabled = en;
                        self.set_config_calls
                            .push((String::from("ios_enabled"), format!("{en}")));
                    }
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("ios_enabled", self.ios_enabled),
                    ]))
                }
                ("apps", "ios_reset_prefix") => {
                    let pfx = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.ios_reset_calls.push(String::from(pfx));
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("queued", true),
                        ku("request_id", self.ios_reset_calls.len() as u64),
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
            "Compat iOS ({w}x{h}) cmds={} >= 160",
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
    fn compat_ios_hydrates_status_prefixes_and_ios_apps() {
        let mut bus = MockIosCompatBus::default();
        let mut state = SettingsState::default();
        refresh_state(&mut bus, &mut state);

        assert_eq!(state.compat.mac.active_domain, CompatPrefixDomain::Windows);
        let i = &state.compat.ios;
        assert!(
            i.ios_running
                && i.ios_enabled
                && i.ios_bundle_present
                && i.ios_touchhle_ready
                && i.ios_sim_darling_ready
        );
        assert_eq!(i.ios_runtime, "touchhle+darling");
        assert_eq!(i.ios_prefix_count, 4);
        assert_eq!(i.prefixes.len(), 4);
        assert_eq!(i.prefixes[0].prefix, "monkeyball");
        assert_eq!(i.prefixes[0].runtime, "touchhle");
        assert_eq!(i.prefixes[0].arch, "armv7");
        assert_eq!(i.prefixes[0].app_count, 1);
        assert_eq!(i.prefixes[1].prefix, "com.example.sim");
        assert_eq!(i.prefixes[1].runtime, "darling");
        assert_eq!(i.prefixes[1].arch, "x86_64-sim");

        assert_eq!(state.compat.apps.len(), 5);
        assert_eq!(state.compat.apps[4].domain, "ios");
        assert_eq!(state.compat.apps[4].id, "monkeyball");
    }

    #[test]
    fn compat_ios_domain_switch_toggle_pagination_reset_and_launch() {
        let mut bus = MockIosCompatBus {
            events: vec![
                (NODE_TAB_COMPAT, "click", ""),
                (NODE_BTN_COMPAT_VIEW_IOS, "click", ""),
                (NODE_BTN_COMPAT_IOS_TOGGLE, "click", ""),
                (NODE_BTN_COMPAT_IOS_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_IOS_PFX_NEXT, "click", ""),
                (NODE_BTN_COMPAT_IOS_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_IOS_PFX_PREV, "click", ""),
                // Full 4-way domain switching round-trip: iOS -> macOS -> Android -> Wine -> iOS.
                (NODE_BTN_COMPAT_VIEW_MAC, "click", ""),
                (NODE_BTN_COMPAT_VIEW_ANDROID, "click", ""),
                (NODE_BTN_COMPAT_VIEW_WIN, "click", ""),
                (NODE_BTN_COMPAT_VIEW_IOS, "click", ""),
                // Advance Card 3 to page 2 (index 4 is monkeyball [iOS], visible idx 1) & launch.
                (NODE_BTN_COMPAT_APP_NEXT, "click", ""),
                (NODE_BTN_COMPAT_APP_LAUNCH_BASE + 1, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            ..MockIosCompatBus::default()
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();

        assert!(bus.closed && !bus.ios_enabled);
        assert_eq!(
            bus.set_config_calls,
            vec![(String::from("ios_enabled"), String::from("false"))]
        );
        assert_eq!(
            bus.ios_reset_calls,
            vec![String::from("monkeyball"), String::from("sim-workbench")]
        );
        assert_eq!(
            bus.launch_calls,
            vec![(String::from("monkeyball"), String::from("ios"))]
        );
    }

    #[test]
    fn compat_ios_view_renders_zero_overlap_and_empty_scope_across_sizes() {
        let mut bus = MockIosCompatBus::default();
        let mut state = SettingsState {
            active_tab: SettingsTab::Compat,
            ..SettingsState::default()
        };
        refresh_compat(&mut bus, &mut state);
        state.compat.mac.active_domain = CompatPrefixDomain::Ios;

        // Dual-pager state (4 iOS prefixes + 5 discovered apps) across themes & sizes.
        for theme in ["dark", "light"] {
            state.theme = String::from(theme);
            for (w, h) in [(800, 588), (600, 548), (560, 460)] {
                assert_scene_geometry_clean(&state, w, h);
            }
        }

        // Verify iOS badges, 4th switcher pill, toggle, and [iOS] Card 3 badge (on page 2).
        state.compat.app_page = 1;
        let (nodes, cmds) = build_scene(&state, 800, 588);
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_COMPAT_VIEW_IOS))
        );
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_COMPAT_IOS_TOGGLE))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("[iOS]"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("touchHLE"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("Sim:x64"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("IosPkg"))
        );

        // Empty/disabled iOS state renders honest scope note without overlap across all sizes.
        state.compat.ios.prefixes.clear();
        state.compat.ios.ios_prefix_count = 0;
        state.compat.ios.ios_runtime.clear();
        state.compat.ios.ios_touchhle_ready = false;
        state.compat.ios.ios_sim_darling_ready = false;
        state.compat.ios.ios_bundle_present = false;
        state.compat.ios.ios_running = false;
        state.compat.ios.ios_enabled = false;
        for theme in ["dark", "light"] {
            state.theme = String::from(theme);
            for (w, h) in [(800, 588), (600, 548), (560, 460)] {
                assert_scene_geometry_clean(&state, w, h);
            }
        }
        let (_, empty_cmds) = build_scene(&state, 560, 460);
        assert!(empty_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Experimental: armv7 .ipa (touchHLE)"))
        }));
        assert!(empty_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("FairPlay DRM & ARM64 UIKit/Metal"))
        }));
        assert!(empty_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("unsupported"))
        }));
        assert!(
            empty_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("No Pkg"))
        );
    }
}
