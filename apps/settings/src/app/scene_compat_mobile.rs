// SPDX-License-Identifier: Apache-2.0
//! Android App-Domain (Waydroid) Compatibility tab state, RBus actions, renderer, and tests
//! (`M109`).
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

pub const NODE_BTN_COMPAT_VIEW_ANDROID: u64 = 190;
pub const NODE_BTN_COMPAT_AND_TOGGLE: u64 = 191;
pub const NODE_BTN_COMPAT_AND_PFX_PREV: u64 = 192;
pub const NODE_BTN_COMPAT_AND_PFX_NEXT: u64 = 193;
pub const NODE_BTN_COMPAT_AND_PFX_RESET_BASE: u64 = 194;

pub const MAX_VISIBLE_ANDROID_PROFILES: usize = 3;

/// Isolated Android/Waydroid profile row parsed from `apps.android_profiles`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidProfileRow {
    pub profile: String,
    pub runtime: String,
    pub abi: String,
    pub app_count: u64,
    pub status: String,
}

/// Settings -> Compat state slice for the Android App-Domain (Waydroid).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidCompatState {
    pub android_running: bool,
    pub android_enabled: bool,
    pub android_bundle_present: bool,
    pub android_runtime: String,
    pub android_abi: String,
    pub android_binder_ready: bool,
    pub android_profile_count: u64,
    pub profiles: Vec<AndroidProfileRow>,
    pub profile_page: usize,
}

impl AndroidCompatState {
    pub fn profile_total_pages(&self) -> usize {
        self.profiles
            .len()
            .div_ceil(MAX_VISIBLE_ANDROID_PROFILES)
            .max(1)
    }

    pub fn clamp_pages(&mut self) {
        self.profile_page = self
            .profile_page
            .min(self.profile_total_pages().saturating_sub(1));
    }

    pub fn step_profile_page(&mut self, forward: bool) {
        if forward {
            self.profile_page = self.profile_page.saturating_add(1);
        } else {
            self.profile_page = self.profile_page.saturating_sub(1);
        }
        self.clamp_pages();
    }
}

/// Parses `apps.android_profiles` TSV (`profile\truntime\tabi\tapp_count\tstatus`).
pub fn parse_android_profiles_tsv(tsv: &str) -> Vec<AndroidProfileRow> {
    let mut rows = Vec::new();
    for raw in tsv.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let Some(profile) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let runtime = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("waydroid");
        let abi = cols.next().map_or("", str::trim);
        let app_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let status = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ready");
        rows.push(AndroidProfileRow {
            profile: String::from(profile),
            runtime: String::from(runtime),
            abi: String::from(abi),
            app_count,
            status: String::from(status),
        });
    }
    rows
}

pub(super) fn apply_android_status_payload(android: &mut AndroidCompatState, payload: &Value) {
    read_bool(payload, "android_running", &mut android.android_running);
    read_bool(payload, "android_enabled", &mut android.android_enabled);
    read_bool(
        payload,
        "android_bundle_present",
        &mut android.android_bundle_present,
    );
    read_str(
        payload,
        "android_runtime",
        &mut android.android_runtime,
        true,
    );
    read_str(payload, "android_abi", &mut android.android_abi, true);
    read_bool(
        payload,
        "android_binder_ready",
        &mut android.android_binder_ready,
    );
    read_u64(
        payload,
        "android_profile_count",
        &mut android.android_profile_count,
        false,
    );
}

pub(super) fn refresh_android_profiles(
    bus: &mut impl SettingsBus,
    android: &mut AndroidCompatState,
) {
    if let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "android_profiles",
        "service:apps",
        Vec::new(),
    )) && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        read_str(
            &resp.payload,
            "android_runtime",
            &mut android.android_runtime,
            true,
        );
        read_str(&resp.payload, "android_abi", &mut android.android_abi, true);
        read_bool(
            &resp.payload,
            "android_binder_ready",
            &mut android.android_binder_ready,
        );
        read_bool(
            &resp.payload,
            "android_bundle_present",
            &mut android.android_bundle_present,
        );
        read_bool(
            &resp.payload,
            "android_running",
            &mut android.android_running,
        );
        if let Some(tsv) = resp.payload.get("profiles").and_then(Value::as_str) {
            android.profiles = parse_android_profiles_tsv(tsv);
        }
        android.android_profile_count = resp
            .payload
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(android.profiles.len() as u64);
        android.clamp_pages();
    }
}

fn set_android_enabled(bus: &mut impl SettingsBus, state: &mut SettingsState, next: bool) {
    let args = vec![(String::from("android_enabled"), Value::Bool(next))];
    match bus.call(&rbus_req("apps", "set_config", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            refresh_compat(bus, state);
            state.compat.android.android_enabled = next;
            state.status_line = format!(
                "Android App-Domain {} & saved",
                if next { "enabled" } else { "disabled" }
            );
        }
        Ok(resp) => {
            state.status_line = format!(
                "Android domain update rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = String::from("Android domain IPC error"),
    }
}

fn reset_android_profile(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    visible_idx: usize,
) {
    let abs_idx = state.compat.android.profile_page * MAX_VISIBLE_ANDROID_PROFILES + visible_idx;
    let Some(profile) = state
        .compat
        .android
        .profiles
        .get(abs_idx)
        .map(|p| p.profile.clone())
    else {
        return;
    };
    let args = vec![(String::from("prefix"), Value::Str(profile.clone()))];
    match bus.call(&rbus_req(
        "apps",
        "android_reset_prefix",
        "service:apps",
        args,
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let req_id = resp
                .payload
                .get("request_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            state.status_line =
                format!("Queued Android profile reset for '{profile}' (req #{req_id})");
        }
        Ok(resp) => {
            state.status_line = format!(
                "Android profile reset rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = String::from("Android profile reset IPC error"),
    }
}

pub(super) fn handle_android_click(
    node_id: u64,
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
) -> bool {
    match node_id {
        NODE_BTN_COMPAT_VIEW_ANDROID => {
            state.compat.mac.active_domain = CompatPrefixDomain::Android;
            state.status_line = String::from("Viewing Android (Waydroid) profiles");
        }
        NODE_BTN_COMPAT_AND_TOGGLE => {
            let next = !state.compat.android.android_enabled;
            set_android_enabled(bus, state, next);
        }
        NODE_BTN_COMPAT_AND_PFX_PREV | NODE_BTN_COMPAT_AND_PFX_NEXT => {
            state
                .compat
                .android
                .step_profile_page(node_id == NODE_BTN_COMPAT_AND_PFX_NEXT);
            state.status_line = format!(
                "Android profiles page {}/{}",
                state.compat.android.profile_page + 1,
                state.compat.android.profile_total_pages()
            );
        }
        id if (NODE_BTN_COMPAT_AND_PFX_RESET_BASE
            ..NODE_BTN_COMPAT_AND_PFX_RESET_BASE + MAX_VISIBLE_ANDROID_PROFILES as u64)
            .contains(&id) =>
        {
            reset_android_profile(
                bus,
                state,
                (id - NODE_BTN_COMPAT_AND_PFX_RESET_BASE) as usize,
            );
        }
        _ => return false,
    }
    true
}

pub(super) fn draw_android_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    c: &CompatState,
    x: u64,
    cw: u64,
    card_y: u64,
) {
    let a = &c.android;
    let (inner_x, inner_w) = (x + 12, cw.saturating_sub(24));
    sb.card(pal, x, card_y, cw, 138, 10);

    let pfx_total = a.android_profile_count.max(a.profiles.len() as u64);
    let pfx_pages = a.profile_total_pages();
    let pfx_page = a.profile_page.min(pfx_pages.saturating_sub(1));
    let show_pager = a.profiles.len() > MAX_VISIBLE_ANDROID_PROFILES;
    let vm_st = if a.android_running {
        "RUNNING"
    } else {
        "STANDBY"
    };
    let hdr = if show_pager {
        format!(
            "Android (Waydroid): {vm_st} | Profiles: {pfx_total} ({}/{pfx_pages})",
            pfx_page + 1
        )
    } else {
        format!("Android (Waydroid): {vm_st} | Profiles: {pfx_total}")
    };
    let hdr_w = domain_header_width(inner_w, show_pager);
    let hdr_fg = if a.android_running {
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
            (NODE_BTN_COMPAT_AND_PFX_PREV, NODE_BTN_COMPAT_AND_PFX_NEXT),
            ("CompatAndPfxPrev", "CompatAndPfxNext"),
            pfx_page,
            pfx_pages,
            inner_x,
            inner_w,
            card_y + 4,
        );
    }

    let row_y0 = card_y + 26;
    let wide = inner_w >= 480;
    let rt_lbl = if a.android_runtime.is_empty() {
        String::from("No Waydroid")
    } else if wide {
        fit_line(&a.android_runtime, 88)
    } else {
        fit_line(&a.android_runtime, 72)
    };
    let rt_tone = if a.android_runtime.is_empty() {
        BadgeTone::Neutral
    } else {
        BadgeTone::Info
    };
    let abi_lbl = if a.android_abi.is_empty() {
        String::from("No ABI")
    } else if wide {
        fit_line(&a.android_abi, 96)
    } else if a.android_abi == "x86_64+arm64" {
        String::from("x64+arm")
    } else {
        fit_line(&a.android_abi, 56)
    };
    let abi_tone = if a.android_abi.is_empty() {
        BadgeTone::Neutral
    } else {
        BadgeTone::Accent
    };
    let bnd_lbl = if wide {
        if a.android_binder_ready {
            "Binder: ON"
        } else {
            "Binder: OFF"
        }
    } else if a.android_binder_ready {
        "Bnd:ON"
    } else {
        "Bnd:OFF"
    };
    let bnd_tone = if a.android_binder_ready {
        BadgeTone::Success
    } else {
        BadgeTone::Neutral
    };
    let pkg_lbl = if a.android_bundle_present {
        "AndPkg"
    } else {
        "No Pkg"
    };
    let pkg_tone = if a.android_bundle_present {
        BadgeTone::Info
    } else {
        BadgeTone::Warning
    };

    let badges = if wide {
        [
            (rt_lbl.as_str(), rt_tone, 0u64, 96u64),
            (abi_lbl.as_str(), abi_tone, 102, 106),
            (bnd_lbl, bnd_tone, 214, 94),
            (pkg_lbl, pkg_tone, 314, 64),
        ]
    } else {
        [
            (rt_lbl.as_str(), rt_tone, 0u64, 90u64),
            (abi_lbl.as_str(), abi_tone, 94, 62),
            (bnd_lbl, bnd_tone, 160, 62),
            (pkg_lbl, pkg_tone, 226, 58),
        ]
    };
    for (lbl, tone, dx, bw) in badges {
        sb.badge(lbl, tone, inner_x + dx, row_y0 + 2, bw, 20, pal);
    }

    let toggle_w = if wide { 116u64 } else { 104u64 };
    let and_st = if a.android_enabled {
        ButtonStyle::Success
    } else {
        ButtonStyle::Warning
    };
    let and_lbl = if a.android_enabled {
        "Android: ON"
    } else {
        "Android: OFF"
    };
    sb.button(
        NODE_BTN_COMPAT_AND_TOGGLE,
        "CompatAndToggle",
        and_lbl,
        and_st,
        inner_x + inner_w.saturating_sub(toggle_w),
        row_y0,
        toggle_w,
        24,
        pal,
    );

    if a.profiles.is_empty() {
        for (idx, line) in [
            "No Android profiles yet (.apk/.xapk via Waydroid;",
            "F-Droid/FOSS; no GMS/Widevine L1).",
            "Use 'android <app.apk|pkg.id>' to install/run.",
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
    for (idx, pfx) in a
        .profiles
        .iter()
        .skip(pfx_page * MAX_VISIBLE_ANDROID_PROFILES)
        .take(MAX_VISIBLE_ANDROID_PROFILES)
        .enumerate()
    {
        let row_y = card_y + 56 + (idx as u64) * 26;
        let bg = if idx % 2 == 1 {
            pal.bg_row_alt
        } else {
            pal.bg_elevated
        };
        sb.rounded_rect(inner_x, row_y, info_w, 22, 6, bg);
        let abi = if pfx.abi.is_empty() {
            "none"
        } else {
            pfx.abi.as_str()
        };
        let line = format!(
            "/var/apps/android/{} | {} | {} | {} app",
            pfx.profile, pfx.runtime, abi, pfx.app_count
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
            NODE_BTN_COMPAT_AND_PFX_RESET_BASE + idx as u64,
            &format!("CompatAndPfxReset{idx}"),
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
        NODE_BTN_CLOSE, NODE_BTN_COMPAT_APP_LAUNCH_BASE, NODE_BTN_COMPAT_VIEW_MAC,
        NODE_BTN_COMPAT_VIEW_WIN, NODE_TAB_COMPAT, NODE_WINDOW, SettingsConfig, SettingsTab,
        build_scene, execute, refresh_state,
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

    struct MockAndroidCompatBus {
        android_running: bool,
        android_enabled: bool,
        android_bundle_present: bool,
        android_runtime: String,
        android_abi: String,
        android_binder_ready: bool,
        android_profiles_tsv: String,
        apps_tsv: String,
        set_config_calls: Vec<(String, String)>,
        android_reset_calls: Vec<String>,
        launch_calls: Vec<(String, String)>,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl Default for MockAndroidCompatBus {
        fn default() -> Self {
            Self {
                android_running: true,
                android_enabled: true,
                android_bundle_present: true,
                android_runtime: String::from("waydroid"),
                android_abi: String::from("x86_64+arm64"),
                android_binder_ready: true,
                android_profiles_tsv: String::from(
                    "default\twaydroid\tx86_64\t2\tready\n\
                     org.fdroid.fdroid\twaydroid\tx86_64+arm64\t3\tready\n\
                     org.mozilla.fennec_fdroid\twaydroid\tx86_64\t1\tready\n\
                     work-sandbox\twaydroid\tx86_64+arm64\t4\tready\n",
                ),
                apps_tsv: String::from(
                    "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                     notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                     demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                     org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tStore\n",
                ),
                set_config_calls: Vec::new(),
                android_reset_calls: Vec::new(),
                launch_calls: Vec::new(),
                events: Vec::new(),
                closed: false,
            }
        }
    }

    impl SettingsBus for MockAndroidCompatBus {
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
                ("ui", "open") => ok(Value::Map(vec![ku("window_id", 8)])),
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
                    kb("android_running", self.android_running),
                    kb("android_enabled", self.android_enabled),
                    kb("android_bundle_present", self.android_bundle_present),
                    ks("android_runtime", &self.android_runtime),
                    ks("android_abi", &self.android_abi),
                    kb("android_binder_ready", self.android_binder_ready),
                    ku("android_profile_count", cnt(&self.android_profiles_tsv)),
                    ku("installed_count", cnt(&self.apps_tsv)),
                    ku("running_count", 2),
                    kb("linux_enabled", true),
                    kb("windows_enabled", false),
                    kb("macos_enabled", false),
                    ku("ram_mib", 1024),
                ])),
                ("apps", "android_profiles") => ok(Value::Map(vec![
                    ku("count", cnt(&self.android_profiles_tsv)),
                    ks("profiles", &self.android_profiles_tsv),
                    ks("android_runtime", &self.android_runtime),
                    ks("android_abi", &self.android_abi),
                    kb("android_binder_ready", self.android_binder_ready),
                    kb("android_bundle_present", self.android_bundle_present),
                    kb("android_running", self.android_running),
                ])),
                ("apps", "list") => ok(Value::Map(vec![
                    ku("count", cnt(&self.apps_tsv)),
                    ks("apps", &self.apps_tsv),
                    ks("procs", ""),
                ])),
                ("apps", "set_config") => {
                    if let Some(en) = req.arg("android_enabled").and_then(Value::as_bool) {
                        self.android_enabled = en;
                        self.set_config_calls
                            .push((String::from("android_enabled"), format!("{en}")));
                    }
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("android_enabled", self.android_enabled),
                    ]))
                }
                ("apps", "android_reset_prefix") => {
                    let pfx = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.android_reset_calls.push(String::from(pfx));
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("queued", true),
                        ku("request_id", self.android_reset_calls.len() as u64),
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
            "Compat Android ({w}x{h}) cmds={} >= 160",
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
    fn compat_android_hydrates_status_profiles_and_android_apps() {
        let mut bus = MockAndroidCompatBus::default();
        let mut state = SettingsState::default();
        refresh_state(&mut bus, &mut state);

        assert_eq!(state.compat.mac.active_domain, CompatPrefixDomain::Windows);
        let a = &state.compat.android;
        assert!(
            a.android_running
                && a.android_enabled
                && a.android_bundle_present
                && a.android_binder_ready
        );
        assert_eq!(a.android_runtime, "waydroid");
        assert_eq!(a.android_abi, "x86_64+arm64");
        assert_eq!(a.android_profile_count, 4);
        assert_eq!(a.profiles.len(), 4);
        assert_eq!(a.profiles[0].profile, "default");
        assert_eq!(a.profiles[0].runtime, "waydroid");
        assert_eq!(a.profiles[0].abi, "x86_64");
        assert_eq!(a.profiles[0].app_count, 2);
        assert_eq!(a.profiles[1].profile, "org.fdroid.fdroid");
        assert_eq!(a.profiles[1].abi, "x86_64+arm64");

        assert_eq!(state.compat.apps.len(), 4);
        assert_eq!(state.compat.apps[3].domain, "android");
        assert_eq!(state.compat.apps[3].id, "org.fdroid.fdroid");
    }

    #[test]
    fn compat_android_domain_switch_toggle_pagination_reset_and_launch() {
        let mut bus = MockAndroidCompatBus {
            events: vec![
                (NODE_TAB_COMPAT, "click", ""),
                (NODE_BTN_COMPAT_VIEW_ANDROID, "click", ""),
                (NODE_BTN_COMPAT_AND_TOGGLE, "click", ""),
                (NODE_BTN_COMPAT_AND_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_AND_PFX_NEXT, "click", ""),
                (NODE_BTN_COMPAT_AND_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_AND_PFX_PREV, "click", ""),
                (NODE_BTN_COMPAT_VIEW_MAC, "click", ""),
                (NODE_BTN_COMPAT_VIEW_WIN, "click", ""),
                (NODE_BTN_COMPAT_VIEW_ANDROID, "click", ""),
                // Advance Card 3 to page 2 (index 3 is org.fdroid.fdroid) and launch it.
                (crate::app::NODE_BTN_COMPAT_APP_NEXT, "click", ""),
                (NODE_BTN_COMPAT_APP_LAUNCH_BASE, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            ..MockAndroidCompatBus::default()
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();

        assert!(bus.closed && !bus.android_enabled);
        assert_eq!(
            bus.set_config_calls,
            vec![(String::from("android_enabled"), String::from("false"))]
        );
        assert_eq!(
            bus.android_reset_calls,
            vec![String::from("default"), String::from("work-sandbox")]
        );
        assert_eq!(
            bus.launch_calls,
            vec![(String::from("org.fdroid.fdroid"), String::from("android"))]
        );
    }

    #[test]
    fn compat_android_view_renders_zero_overlap_and_empty_scope_across_sizes() {
        let mut bus = MockAndroidCompatBus::default();
        let mut state = SettingsState {
            active_tab: SettingsTab::Compat,
            ..SettingsState::default()
        };
        refresh_compat(&mut bus, &mut state);
        state.compat.mac.active_domain = CompatPrefixDomain::Android;

        // Dual-pager state (4 Android profiles + 4 discovered apps) across themes & sizes.
        for theme in ["dark", "light"] {
            state.theme = String::from(theme);
            for (w, h) in [(800, 588), (600, 548), (560, 460)] {
                assert_scene_geometry_clean(&state, w, h);
            }
        }

        // Verify Android badges, switcher pill, toggle, and [AND] Card 3 badge (on page 2).
        state.compat.app_page = 1;
        let (nodes, cmds) = build_scene(&state, 800, 588);
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_COMPAT_VIEW_ANDROID))
        );
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_COMPAT_AND_TOGGLE))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("[AND]"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("waydroid"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("x86_64+arm64"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("Binder: ON"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("AndPkg"))
        );

        // Disabled/empty Android state renders honest scope note without overlap across all sizes.
        state.compat.android.profiles.clear();
        state.compat.android.android_profile_count = 0;
        state.compat.android.android_runtime.clear();
        state.compat.android.android_abi.clear();
        state.compat.android.android_binder_ready = false;
        state.compat.android.android_bundle_present = false;
        state.compat.android.android_running = false;
        state.compat.android.android_enabled = false;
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
                .is_some_and(|t| t.contains("No Android profiles yet"))
        }));
        assert!(empty_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("no GMS/Widevine L1"))
        }));
        assert!(
            empty_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("No Waydroid"))
        );
        assert!(
            empty_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("No ABI"))
        );
        assert!(
            empty_cmds
                .iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("No Pkg"))
        );
    }
}
