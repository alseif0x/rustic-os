// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Hardware & Drivers tab (M100 Unified Driver-Domain Manager)
//! for RusticOS Settings.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{BadgeTone, ButtonStyle, FAMILY_SANS, WEIGHT_BOLD, WEIGHT_REGULAR, center_text_y},
};

use super::scene::{begin_settings_shell, choice_style, finish_settings_shell, fit_line};
use super::{SettingsBus, SettingsState, rbus_req};

pub const NODE_TAB_HARDWARE: u64 = 130;
pub const NODE_BTN_HW_MODE_CONSOLIDATED: u64 = 131;
pub const NODE_BTN_HW_MODE_STRICT: u64 = 132;
pub const NODE_BTN_HW_RESTART: u64 = 133;
pub const NODE_BTN_HW_REFRESH: u64 = 134;
pub const NODE_BTN_HW_FB_NET: u64 = 135;
pub const NODE_BTN_HW_FB_STORAGE: u64 = 136;
pub const NODE_BTN_HW_FB_AUDIO: u64 = 137;
pub const NODE_BTN_HW_FB_INPUT: u64 = 138;
pub const NODE_BTN_HW_PCI_PREV: u64 = 139;
pub const NODE_BTN_HW_PCI_NEXT: u64 = 140;
pub const NODE_HW_BIOS_NOTICE: u64 = 141;
pub const MAX_VISIBLE_PCI_ROWS: usize = 4;

const DEFAULT_BIOS_GUIDANCE: &str = "BIOS Notice: Enable Intel VT-x & EPT (Virtualization) in UEFI/BIOS for Driver-Domain isolation.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciInventoryRow {
    pub bdf: String,
    pub vid_did: String,
    pub class_name: String,
    pub owner: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareDomainState {
    pub loaded: bool,
    pub config_path: String,
    pub mode: String,
    pub effective_mode: String,
    pub strict_mode_eligible: bool,
    pub total_ram_mib: u64,
    pub net_fallback: String,
    pub storage_fallback: String,
    pub audio_fallback: String,
    pub input_fallback: String,
    pub overrides: String,
    pub vm_running: bool,
    pub dd_agent_ready: bool,
    pub dd_kernel_ver: String,
    pub backend: String,
    pub vtx_supported: bool,
    pub ept_supported: bool,
    pub vtd_enabled: bool,
    pub driver_domain_pkg: bool,
    pub restart_count: u64,
    pub bios_guidance: String,
    pub net_pci: String,
    pub net_kind: String,
    pub storage_pci: String,
    pub storage_sectors: u64,
    pub storage_model: String,
    pub audio_pci: String,
    pub audio_streams: u64,
    pub input_pci: String,
    pub input_devices: u64,
    pub device_count: u64,
    pub devices: Vec<PciInventoryRow>,
    pub pci_page: usize,
    pub reboot_required: bool,
}

impl Default for HardwareDomainState {
    fn default() -> Self {
        Self {
            loaded: false,
            config_path: String::from("/etc/sys/driver-domains.cfg"),
            mode: String::from("consolidated"),
            effective_mode: String::from("consolidated"),
            strict_mode_eligible: false,
            total_ram_mib: 0,
            net_fallback: String::from("auto"),
            storage_fallback: String::from("auto"),
            audio_fallback: String::from("auto"),
            input_fallback: String::from("auto"),
            overrides: String::new(),
            vm_running: false,
            dd_agent_ready: false,
            dd_kernel_ver: String::new(),
            backend: String::from("standby"),
            vtx_supported: false,
            ept_supported: false,
            vtd_enabled: false,
            driver_domain_pkg: false,
            restart_count: 0,
            bios_guidance: String::new(),
            net_pci: String::from("none"),
            net_kind: String::from("none"),
            storage_pci: String::from("none"),
            storage_sectors: 0,
            storage_model: String::new(),
            audio_pci: String::from("none"),
            audio_streams: 0,
            input_pci: String::from("none"),
            input_devices: 0,
            device_count: 0,
            devices: Vec::new(),
            pci_page: 0,
            reboot_required: false,
        }
    }
}

impl HardwareDomainState {
    pub fn show_bios_notice(&self) -> bool {
        !self.vtx_supported || !self.ept_supported || !self.bios_guidance.is_empty()
    }

    pub fn bios_notice_text(&self) -> &str {
        if self.bios_guidance.is_empty() {
            DEFAULT_BIOS_GUIDANCE
        } else {
            self.bios_guidance.as_str()
        }
    }

    pub fn total_pages(&self) -> usize {
        self.devices.len().div_ceil(MAX_VISIBLE_PCI_ROWS).max(1)
    }

    pub fn clamp_page(&mut self) {
        let max_page = self.total_pages().saturating_sub(1);
        if self.pci_page > max_page {
            self.pci_page = max_page;
        }
    }

    pub fn prev_page(&mut self) {
        self.pci_page = self.pci_page.saturating_sub(1);
        self.clamp_page();
    }

    pub fn next_page(&mut self) {
        let max_page = self.total_pages().saturating_sub(1);
        if self.pci_page < max_page {
            self.pci_page += 1;
        }
    }
}

pub fn parse_pci_inventory(raw: &str) -> Vec<PciInventoryRow> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(5, '|');
        let bdf = parts.next().unwrap_or("").trim();
        if bdf.is_empty() {
            continue;
        }
        let vid_did = parts.next().unwrap_or("").trim();
        let class_name = parts.next().unwrap_or("").trim();
        let owner = parts.next().unwrap_or("unclaimed").trim();
        let detail = parts.next().unwrap_or("").trim();
        rows.push(PciInventoryRow {
            bdf: String::from(bdf),
            vid_did: String::from(vid_did),
            class_name: String::from(class_name),
            owner: if owner.is_empty() {
                String::from("unclaimed")
            } else {
                String::from(owner)
            },
            detail: String::from(detail),
        });
    }
    rows
}

fn str_or(payload: &Value, key: &str, default: &str) -> String {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| String::from(default))
}

pub(super) fn apply_hardware_payload(state: &mut SettingsState, payload: &Value) {
    if payload.as_map().is_none() {
        return;
    }
    let hw = &mut state.hardware;
    hw.loaded = true;
    if let Some(s) = payload.get("config_path").and_then(Value::as_str)
        && !s.is_empty()
    {
        hw.config_path = String::from(s);
    }
    if let Some(s) = payload.get("mode").and_then(Value::as_str)
        && !s.is_empty()
    {
        hw.mode = String::from(s);
    }
    if let Some(s) = payload.get("effective_mode").and_then(Value::as_str)
        && !s.is_empty()
    {
        hw.effective_mode = String::from(s);
    }
    if let Some(b) = payload.get("strict_mode_eligible").and_then(Value::as_bool) {
        hw.strict_mode_eligible = b;
    }
    if let Some(v) = payload.get("total_ram_mib").and_then(Value::as_u64) {
        hw.total_ram_mib = v;
    }
    if let Some(s) = payload.get("net_fallback").and_then(Value::as_str)
        && !s.is_empty()
    {
        hw.net_fallback = String::from(s);
    }
    if let Some(s) = payload.get("storage_fallback").and_then(Value::as_str)
        && !s.is_empty()
    {
        hw.storage_fallback = String::from(s);
    }
    if let Some(s) = payload.get("audio_fallback").and_then(Value::as_str)
        && !s.is_empty()
    {
        hw.audio_fallback = String::from(s);
    }
    if let Some(s) = payload.get("input_fallback").and_then(Value::as_str)
        && !s.is_empty()
    {
        hw.input_fallback = String::from(s);
    }
    if let Some(s) = payload.get("overrides").and_then(Value::as_str) {
        hw.overrides = String::from(s);
    }
    if let Some(b) = payload.get("vm_running").and_then(Value::as_bool) {
        hw.vm_running = b;
    }
    if let Some(b) = payload.get("dd_agent_ready").and_then(Value::as_bool) {
        hw.dd_agent_ready = b;
    }
    if let Some(s) = payload.get("dd_kernel_ver").and_then(Value::as_str) {
        hw.dd_kernel_ver = String::from(s);
    }
    if payload.get("backend").and_then(Value::as_str).is_some() {
        hw.backend = str_or(payload, "backend", "standby");
    }
    if let Some(b) = payload.get("vtx_supported").and_then(Value::as_bool) {
        hw.vtx_supported = b;
    }
    if let Some(b) = payload.get("ept_supported").and_then(Value::as_bool) {
        hw.ept_supported = b;
    }
    if let Some(b) = payload.get("vtd_enabled").and_then(Value::as_bool) {
        hw.vtd_enabled = b;
    }
    if let Some(b) = payload.get("driver_domain_pkg").and_then(Value::as_bool) {
        hw.driver_domain_pkg = b;
    }
    if let Some(v) = payload.get("restart_count").and_then(Value::as_u64) {
        hw.restart_count = v;
    }
    if let Some(s) = payload.get("bios_guidance").and_then(Value::as_str) {
        hw.bios_guidance = String::from(s);
    }
    if payload.get("net_pci").and_then(Value::as_str).is_some() {
        hw.net_pci = str_or(payload, "net_pci", "none");
    }
    if payload.get("net_kind").and_then(Value::as_str).is_some() {
        hw.net_kind = str_or(payload, "net_kind", "none");
    }
    if payload.get("storage_pci").and_then(Value::as_str).is_some() {
        hw.storage_pci = str_or(payload, "storage_pci", "none");
    }
    if let Some(v) = payload.get("storage_sectors").and_then(Value::as_u64) {
        hw.storage_sectors = v;
    }
    if let Some(s) = payload.get("storage_model").and_then(Value::as_str) {
        hw.storage_model = String::from(s);
    }
    if payload.get("audio_pci").and_then(Value::as_str).is_some() {
        hw.audio_pci = str_or(payload, "audio_pci", "none");
    }
    if let Some(v) = payload.get("audio_streams").and_then(Value::as_u64) {
        hw.audio_streams = v;
    }
    if payload.get("input_pci").and_then(Value::as_str).is_some() {
        hw.input_pci = str_or(payload, "input_pci", "none");
    }
    if let Some(v) = payload.get("input_devices").and_then(Value::as_u64) {
        hw.input_devices = v;
    }
    if let Some(raw) = payload.get("devices").and_then(Value::as_str) {
        hw.devices = parse_pci_inventory(raw);
    }
    if let Some(v) = payload.get("device_count").and_then(Value::as_u64) {
        hw.device_count = v;
    } else if payload.get("devices").is_some() {
        hw.device_count = hw.devices.len() as u64;
    }
    if let Some(b) = payload.get("reboot_required").and_then(Value::as_bool) {
        hw.reboot_required = b;
    }
    hw.clamp_page();
}

pub fn refresh_hardware(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "sys",
        "driver_domains",
        "service:sys",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        apply_hardware_payload(state, &resp.payload);
    }
}

fn fallback_pill_meta(policy: &str) -> (&'static str, ButtonStyle) {
    match policy {
        "always" => ("Always", ButtonStyle::Warning),
        "off" => ("Off", ButtonStyle::Ghost),
        _ => ("Auto", ButtonStyle::ActivePill),
    }
}

fn owner_badge_meta(owner: &str) -> (&'static str, BadgeTone) {
    match owner {
        "driver-domain" => ("Driver-Domain", BadgeTone::Accent),
        "native" => ("Native", BadgeTone::Success),
        "bridge" => ("Bridge", BadgeTone::Neutral),
        _ => ("Unclaimed", BadgeTone::Warning),
    }
}

pub(super) fn build_hardware_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Hardware & Drivers");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    let hw = &state.hardware;

    // Card 1: Driver-Domain Engine & Isolation Mode.
    let show_bios = hw.show_bios_notice();
    let card1_y = 32u64;
    let card1_h = if show_bios { 126u64 } else { 94u64 };
    sb.card(&pal, x, card1_y, cw, card1_h, 10);

    let vm_line = format!(
        "Driver-Domain VM: {} ({}) | Restarts: {}",
        if hw.vm_running { "RUNNING" } else { "STANDBY" },
        hw.backend,
        hw.restart_count,
    );
    sb.text_px(
        inner_x,
        card1_y + 5,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        if hw.vm_running {
            pal.success
        } else {
            pal.text_muted
        },
        &fit_line(&vm_line, inner_w),
    );

    // VT-x / EPT / VT-d / .rpkg badges + Agent/Kernel summary.
    let badge_y = card1_y + 23;
    sb.badge(
        "VT-x",
        if hw.vtx_supported {
            BadgeTone::Success
        } else {
            BadgeTone::Warning
        },
        inner_x,
        badge_y,
        52,
        18,
        &pal,
    );
    sb.badge(
        "EPT",
        if hw.ept_supported {
            BadgeTone::Success
        } else {
            BadgeTone::Warning
        },
        inner_x + 58,
        badge_y,
        46,
        18,
        &pal,
    );
    sb.badge(
        "VT-d",
        if hw.vtd_enabled {
            BadgeTone::Success
        } else {
            BadgeTone::Neutral
        },
        inner_x + 110,
        badge_y,
        52,
        18,
        &pal,
    );
    sb.badge(
        ".rpkg",
        if hw.driver_domain_pkg {
            BadgeTone::Info
        } else {
            BadgeTone::Neutral
        },
        inner_x + 168,
        badge_y,
        52,
        18,
        &pal,
    );
    let agent_info = if hw.dd_kernel_ver.is_empty() {
        format!(
            "Agent: {}",
            if hw.dd_agent_ready {
                "READY"
            } else {
                "STANDBY"
            }
        )
    } else {
        format!(
            "Agent: {} ({})",
            if hw.dd_agent_ready {
                "READY"
            } else {
                "STANDBY"
            },
            hw.dd_kernel_ver
        )
    };
    let agent_x = inner_x + 228;
    let agent_w = inner_w.saturating_sub(228);
    sb.text_px(
        agent_x,
        center_text_y(badge_y, 18, 11),
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        if hw.dd_agent_ready {
            pal.success
        } else {
            pal.text_secondary
        },
        &fit_line(&agent_info, agent_w),
    );

    // Isolation mode & RAM eligibility summary.
    let elig = if hw.strict_mode_eligible {
        ">=8 GiB RAM: Strict OK"
    } else {
        "<8 GiB RAM: Consolidated only"
    };
    let mode_line = format!(
        "Mode: {} | Effective: {} | RAM: {} MiB ({elig})",
        hw.mode, hw.effective_mode, hw.total_ram_mib
    );
    sb.text_px(
        inner_x,
        card1_y + 45,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&mode_line, inner_w),
    );

    // Mode selector pills + FLR Restart VM + Refresh.
    let btn_y = card1_y + 63;
    let is_strict = hw.mode.eq_ignore_ascii_case("strict");
    let (cons_lbl, strict_lbl, restart_lbl, w_cons, w_strict, w_restart, w_refresh) =
        if inner_w >= 540 {
            let wc = 196u64;
            let ws = 160u64;
            let wr = 120u64;
            let wf = inner_w.saturating_sub(wc + ws + wr + 18).max(64);
            (
                "Consolidated (hw-domain)",
                "Strict Multi-Domain",
                "FLR Restart VM",
                wc,
                ws,
                wr,
                wf,
            )
        } else {
            let wf = 72u64;
            let wr = 104u64;
            let rem = inner_w.saturating_sub(wf + wr + 18);
            let wc = rem / 2;
            let ws = rem.saturating_sub(wc);
            (
                "Consolidated",
                "Strict (>=8G)",
                "FLR Restart",
                wc,
                ws,
                wr,
                wf,
            )
        };
    sb.button(
        NODE_BTN_HW_MODE_CONSOLIDATED,
        "HwModeConsolidated",
        cons_lbl,
        choice_style(!is_strict),
        inner_x,
        btn_y,
        w_cons,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_HW_MODE_STRICT,
        "HwModeStrict",
        strict_lbl,
        choice_style(is_strict),
        inner_x + w_cons + 6,
        btn_y,
        w_strict,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_HW_RESTART,
        "HwRestartVm",
        restart_lbl,
        if hw.vm_running {
            ButtonStyle::Warning
        } else {
            ButtonStyle::Secondary
        },
        inner_x + w_cons + w_strict + 12,
        btn_y,
        w_restart,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_HW_REFRESH,
        "HwRefresh",
        "Refresh",
        ButtonStyle::Secondary,
        inner_x + w_cons + w_strict + w_restart + 18,
        btn_y,
        w_refresh,
        24,
        &pal,
    );

    // High-visibility amber BIOS Virtualization Notice when VT-x/EPT missing or guidance present.
    if show_bios {
        let notice_y = card1_y + 93;
        let notice_h = 26u64;
        let notice_text = hw.bios_notice_text();
        sb.rounded_rect(inner_x, notice_y, inner_w, notice_h, 6, pal.warning_soft);
        sb.rounded_border(inner_x, notice_y, inner_w, notice_h, 6, 1, pal.warning);
        sb.text_px(
            inner_x + 8,
            center_text_y(notice_y, notice_h, 11),
            11,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.warning,
            &fit_line(notice_text, inner_w.saturating_sub(16)),
        );
        sb.push_node(
            NODE_HW_BIOS_NOTICE,
            "label",
            "HwBiosNotice",
            notice_text,
            "",
            false,
            (inner_x, notice_y, inner_w, notice_h),
            &[],
        );
    }

    // Card 2: Subsystem Fallback Policy (/etc/sys/driver-domains.cfg).
    let card2_y = card1_y + card1_h + 6;
    let card2_h = 126u64;
    sb.card(&pal, x, card2_y, cw, card2_h, 10);
    let fb_hdr = format!("Subsystem Fallback Policy ({})", hw.config_path);
    sb.text_px(
        inner_x,
        card2_y + 6,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&fb_hdr, inner_w),
    );

    let storage_detail = if !hw.storage_model.is_empty() && hw.storage_sectors > 0 {
        format!("{} ({} sect)", hw.storage_model, hw.storage_sectors)
    } else if !hw.storage_model.is_empty() {
        hw.storage_model.clone()
    } else if hw.storage_sectors > 0 {
        format!("{} sectors", hw.storage_sectors)
    } else {
        String::from("standby")
    };
    let subsys_rows: [(u64, &str, String, &str); 4] = [
        (
            NODE_BTN_HW_FB_NET,
            "HwFallbackNet",
            format!("Net | PCI: {} ({})", hw.net_pci, hw.net_kind),
            hw.net_fallback.as_str(),
        ),
        (
            NODE_BTN_HW_FB_STORAGE,
            "HwFallbackStorage",
            format!("Storage (VMD) | {} — {}", hw.storage_pci, storage_detail),
            hw.storage_fallback.as_str(),
        ),
        (
            NODE_BTN_HW_FB_AUDIO,
            "HwFallbackAudio",
            format!(
                "Audio (SOF/HDA) | {} (streams: {})",
                hw.audio_pci, hw.audio_streams
            ),
            hw.audio_fallback.as_str(),
        ),
        (
            NODE_BTN_HW_FB_INPUT,
            "HwFallbackInput",
            format!(
                "Touchpad (I2C) | {} (devs: {})",
                hw.input_pci, hw.input_devices
            ),
            hw.input_fallback.as_str(),
        ),
    ];
    let pill_w = 84u64;
    let info_w = inner_w.saturating_sub(pill_w + 8);
    let pill_x = inner_x + info_w + 8;
    for (idx, (btn_id, btn_name, summary, policy)) in subsys_rows.into_iter().enumerate() {
        let row_y = card2_y + 26 + (idx as u64) * 24;
        let row_bg = if idx % 2 == 1 {
            pal.bg_row_alt
        } else {
            pal.bg_elevated
        };
        sb.rounded_rect(inner_x, row_y, info_w, 22, 6, row_bg);
        sb.text_px(
            inner_x + 8,
            center_text_y(row_y, 22, 11),
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&summary, info_w.saturating_sub(16)),
        );
        let (pill_lbl, pill_style) = fallback_pill_meta(policy);
        sb.button(
            btn_id, btn_name, pill_lbl, pill_style, pill_x, row_y, pill_w, 22, &pal,
        );
    }

    // Card 3: PCIe Hardware Inventory (Native vs Driver-Domain).
    let card3_y = card2_y + card2_h + 6;
    let has_overrides = !hw.overrides.is_empty();
    let card3_h = if has_overrides { 148u64 } else { 130u64 };
    sb.card(&pal, x, card3_y, cw, card3_h, 10);

    let total_devs = hw.device_count.max(hw.devices.len() as u64);
    let total_pages = hw.total_pages();
    let page = hw.pci_page.min(total_pages.saturating_sub(1));
    let show_pager = hw.devices.len() > MAX_VISIBLE_PCI_ROWS;
    let pci_hdr = if show_pager {
        format!(
            "PCIe Hardware Inventory ({total_devs} devices, page {}/{})",
            page + 1,
            total_pages
        )
    } else {
        format!("PCIe Hardware Inventory ({total_devs} devices)")
    };
    let hdr_max_w = if show_pager {
        inner_w.saturating_sub(126)
    } else {
        inner_w
    };
    sb.text_px(
        inner_x,
        card3_y + 8,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&pci_hdr, hdr_max_w),
    );
    if show_pager {
        let prev_x = inner_x + inner_w.saturating_sub(118);
        let next_x = inner_x + inner_w.saturating_sub(56);
        sb.button(
            NODE_BTN_HW_PCI_PREV,
            "HwPciPrev",
            "Prev",
            if page > 0 {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            prev_x,
            card3_y + 5,
            56,
            20,
            &pal,
        );
        sb.button(
            NODE_BTN_HW_PCI_NEXT,
            "HwPciNext",
            "Next",
            if page + 1 < total_pages {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            next_x,
            card3_y + 5,
            56,
            20,
            &pal,
        );
    }

    let start = page * MAX_VISIBLE_PCI_ROWS;
    if hw.devices.is_empty() {
        sb.text_px(
            inner_x,
            card3_y + 38,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                "No PCIe devices reported yet (click Refresh to query sys.driver_domains).",
                inner_w,
            ),
        );
    } else {
        let badge_w = 112u64;
        let badge_x = inner_x + inner_w.saturating_sub(badge_w + 4);
        let row_text_w = inner_w.saturating_sub(badge_w + 20);
        for (idx, row) in hw
            .devices
            .iter()
            .skip(start)
            .take(MAX_VISIBLE_PCI_ROWS)
            .enumerate()
        {
            let row_y = card3_y + 30 + (idx as u64) * 24;
            let row_bg = if idx % 2 == 1 {
                pal.bg_row_alt
            } else {
                pal.bg_elevated
            };
            sb.rounded_rect(inner_x, row_y, inner_w, 22, 6, row_bg);
            let detail = if row.detail.is_empty() {
                row.vid_did.as_str()
            } else {
                row.detail.as_str()
            };
            let line = format!("{} | {} | {}", row.bdf, row.class_name, detail);
            sb.text_px(
                inner_x + 8,
                center_text_y(row_y, 22, 11),
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_primary,
                &fit_line(&line, row_text_w),
            );
            let (owner_lbl, owner_tone) = owner_badge_meta(&row.owner);
            sb.badge(owner_lbl, owner_tone, badge_x, row_y + 2, badge_w, 18, &pal);
        }
    }

    if has_overrides {
        let ov_line = format!("Overrides: {}", hw.overrides);
        sb.text_px(
            inner_x,
            card3_y + 128,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(&ov_line, inner_w),
        );
    }

    finish_settings_shell(sb, &pal, &lay, state)
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

    use super::*;
    use crate::app::{
        NODE_BTN_CLOSE, NODE_WINDOW, SettingsConfig, SettingsTab, build_scene, execute,
    };

    struct MockHardwareBus {
        mode: String,
        effective_mode: String,
        strict_eligible: bool,
        total_ram_mib: u64,
        net_fallback: String,
        storage_fallback: String,
        audio_fallback: String,
        input_fallback: String,
        overrides: String,
        vm_running: bool,
        dd_agent_ready: bool,
        dd_kernel_ver: String,
        backend: String,
        vtx_supported: bool,
        ept_supported: bool,
        vtd_enabled: bool,
        driver_domain_pkg: bool,
        restart_count: u64,
        bios_guidance: String,
        devices: String,
        device_count: u64,
        reboot_required_on_change: bool,
        policy_calls: Vec<(String, String)>,
        restart_calls: u64,
        driver_domains_calls: u64,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl Default for MockHardwareBus {
        fn default() -> Self {
            let devices = String::from(
                "00:00.0|8086:a700|Host Bridge|bridge|Intel Raptor Lake Host\n\
                 00:0e.0|8086:a77f|RAID/VMD|driver-domain|Intel VMD NVMe Controller\n\
                 00:14.3|8086:51f1|Wi-Fi|driver-domain|Intel AX211 Wi-Fi 6E\n\
                 00:15.0|8086:51e8|I2C HID|driver-domain|LPSS I2C Touchpad\n\
                 00:1f.3|8086:51ca|Audio|driver-domain|Intel SOF/HDA Audio\n\
                 02:00.0|144d:a80a|NVMe|native|Samsung 980 PRO",
            );
            Self {
                mode: String::from("consolidated"),
                effective_mode: String::from("consolidated"),
                strict_eligible: true,
                total_ram_mib: 16384,
                net_fallback: String::from("auto"),
                storage_fallback: String::from("auto"),
                audio_fallback: String::from("auto"),
                input_fallback: String::from("auto"),
                overrides: String::new(),
                vm_running: true,
                dd_agent_ready: true,
                dd_kernel_ver: String::from("6.12.24-rusticos"),
                backend: String::from("vtx-driver-vm"),
                vtx_supported: true,
                ept_supported: true,
                vtd_enabled: true,
                driver_domain_pkg: true,
                restart_count: 1,
                bios_guidance: String::new(),
                devices,
                device_count: 6,
                reboot_required_on_change: true,
                policy_calls: Vec::new(),
                restart_calls: 0,
                driver_domains_calls: 0,
                events: Vec::new(),
                closed: false,
            }
        }
    }

    impl MockHardwareBus {
        fn driver_domains_payload(&self, include_policy_meta: bool) -> Value {
            let mut fields = vec![
                (
                    String::from("config_path"),
                    Value::Str(String::from("/etc/sys/driver-domains.cfg")),
                ),
                (String::from("mode"), Value::Str(self.mode.clone())),
                (
                    String::from("effective_mode"),
                    Value::Str(self.effective_mode.clone()),
                ),
                (
                    String::from("strict_mode_eligible"),
                    Value::Bool(self.strict_eligible),
                ),
                (
                    String::from("total_ram_mib"),
                    Value::U64(self.total_ram_mib),
                ),
                (
                    String::from("net_fallback"),
                    Value::Str(self.net_fallback.clone()),
                ),
                (
                    String::from("storage_fallback"),
                    Value::Str(self.storage_fallback.clone()),
                ),
                (
                    String::from("audio_fallback"),
                    Value::Str(self.audio_fallback.clone()),
                ),
                (
                    String::from("input_fallback"),
                    Value::Str(self.input_fallback.clone()),
                ),
                (
                    String::from("overrides"),
                    Value::Str(self.overrides.clone()),
                ),
                (String::from("vm_running"), Value::Bool(self.vm_running)),
                (
                    String::from("dd_agent_ready"),
                    Value::Bool(self.dd_agent_ready),
                ),
                (
                    String::from("dd_kernel_ver"),
                    Value::Str(self.dd_kernel_ver.clone()),
                ),
                (String::from("backend"), Value::Str(self.backend.clone())),
                (
                    String::from("vtx_supported"),
                    Value::Bool(self.vtx_supported),
                ),
                (
                    String::from("ept_supported"),
                    Value::Bool(self.ept_supported),
                ),
                (String::from("vtd_enabled"), Value::Bool(self.vtd_enabled)),
                (
                    String::from("driver_domain_pkg"),
                    Value::Bool(self.driver_domain_pkg),
                ),
                (
                    String::from("restart_count"),
                    Value::U64(self.restart_count),
                ),
                (
                    String::from("bios_guidance"),
                    Value::Str(self.bios_guidance.clone()),
                ),
                (String::from("net_pci"), Value::Str(String::from("00:14.3"))),
                (String::from("net_kind"), Value::Str(String::from("wifi"))),
                (
                    String::from("storage_pci"),
                    Value::Str(String::from("00:0e.0")),
                ),
                (String::from("storage_sectors"), Value::U64(2_097_152)),
                (
                    String::from("storage_model"),
                    Value::Str(String::from("VMD-NVMe")),
                ),
                (
                    String::from("audio_pci"),
                    Value::Str(String::from("00:1f.3")),
                ),
                (String::from("audio_streams"), Value::U64(2)),
                (
                    String::from("input_pci"),
                    Value::Str(String::from("00:15.0")),
                ),
                (String::from("input_devices"), Value::U64(1)),
                (String::from("device_count"), Value::U64(self.device_count)),
                (String::from("devices"), Value::Str(self.devices.clone())),
            ];
            if include_policy_meta {
                fields.push((String::from("ok"), Value::Bool(true)));
                fields.push((
                    String::from("reboot_required"),
                    Value::Bool(self.reboot_required_on_change),
                ));
            }
            Value::Map(fields)
        }
    }

    impl SettingsBus for MockHardwareBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(9))]),
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ])
                    } else {
                        Value::Map(vec![(String::from("has_event"), Value::Bool(false))])
                    }
                }
                ("ui", "close") => {
                    self.closed = true;
                    Value::Null
                }
                ("sys", "driver_domains") => {
                    self.driver_domains_calls += 1;
                    self.driver_domains_payload(false)
                }
                ("sys", "set_driver_domain_policy") => {
                    if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                        self.policy_calls
                            .push((String::from("mode"), String::from(m)));
                        self.mode = String::from(m);
                        self.effective_mode = if m == "strict" && self.strict_eligible {
                            String::from("strict")
                        } else {
                            String::from("consolidated")
                        };
                    }
                    if let Some(v) = req.arg("net_fallback").and_then(Value::as_str) {
                        self.policy_calls
                            .push((String::from("net_fallback"), String::from(v)));
                        self.net_fallback = String::from(v);
                    }
                    if let Some(v) = req.arg("storage_fallback").and_then(Value::as_str) {
                        self.policy_calls
                            .push((String::from("storage_fallback"), String::from(v)));
                        self.storage_fallback = String::from(v);
                    }
                    if let Some(v) = req.arg("audio_fallback").and_then(Value::as_str) {
                        self.policy_calls
                            .push((String::from("audio_fallback"), String::from(v)));
                        self.audio_fallback = String::from(v);
                    }
                    if let Some(v) = req.arg("input_fallback").and_then(Value::as_str) {
                        self.policy_calls
                            .push((String::from("input_fallback"), String::from(v)));
                        self.input_fallback = String::from(v);
                    }
                    self.driver_domains_payload(true)
                }
                ("net", "wifi_restart") => {
                    self.restart_calls += 1;
                    self.restart_count += 1;
                    Value::Map(vec![
                        (String::from("flr_performed"), Value::Bool(true)),
                        (
                            String::from("restart_count"),
                            Value::U64(self.restart_count),
                        ),
                    ])
                }
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }

        fn sleep_briefly(&mut self) {}
    }

    fn assert_scene_clean(state: &SettingsState, w: u64, h: u64) {
        let (nodes, cmds) = build_scene(state, w, h);
        assert!(
            cmds.len() < 160,
            "Hardware scene ({w}x{h}) emitted {} cmds >= 160",
            cmds.len()
        );
        let win = nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_WINDOW))
            .expect("window node");
        let win_w = win.get("w").and_then(Value::as_u64).unwrap();
        let win_h = win.get("h").and_then(Value::as_u64).unwrap();
        let mut rects = Vec::new();
        for n in &nodes {
            let id = n.get("id").and_then(Value::as_u64).unwrap();
            if id == NODE_WINDOW {
                continue;
            }
            let x = n.get("x").and_then(Value::as_u64).unwrap();
            let y = n.get("y").and_then(Value::as_u64).unwrap();
            let nw = n.get("w").and_then(Value::as_u64).unwrap();
            let nh = n.get("h").and_then(Value::as_u64).unwrap();
            assert!(
                x + nw <= win_w && y + nh <= win_h,
                "node {id} ({x},{y},{nw},{nh}) exceeds ({win_w}x{win_h})"
            );
            rects.push((id, x, y, nw, nh));
        }
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                let (ia, ax, ay, aw, ah) = rects[i];
                let (ib, bx, by, bw, bh) = rects[j];
                let overlap = ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
                assert!(
                    !overlap,
                    "nodes {ia} ({ax},{ay},{aw},{ah}) and {ib} ({bx},{by},{bw},{bh}) overlap at {w}x{h}"
                );
            }
        }
        let text_boxes: Vec<(u64, u64, u64, &str)> = cmds
            .iter()
            .filter(|c| {
                matches!(
                    c.get("kind").and_then(Value::as_str),
                    Some("text" | "text_px" | "text_mono")
                )
            })
            .map(|c| {
                let x = c.get("x").and_then(Value::as_u64).unwrap();
                let y = c.get("y").and_then(Value::as_u64).unwrap();
                let s = c.get("text").and_then(Value::as_str).unwrap();
                let tw = (s.chars().count() as u64) * 8;
                (x, y, tw, s)
            })
            .collect();
        for i in 0..text_boxes.len() {
            let (ax, ay, aw, a_str) = text_boxes[i];
            assert!(
                ay + 16 <= win_h,
                "text '{a_str}' at y={ay} overflows height {win_h}"
            );
            for &(bx, by, bw, b_str) in text_boxes.iter().skip(i + 1) {
                let overlap = ax < bx + bw && bx < ax + aw && ay < by + 16 && by < ay + 16;
                assert!(
                    !overlap,
                    "text '{a_str}' ({ax},{ay},w={aw}) overlaps '{b_str}' ({bx},{by},w={bw}) at {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn hardware_hydration_populates_all_fields_and_tab_switch_works() {
        let mut bus = MockHardwareBus::default();
        let mut state = SettingsState::default();
        refresh_hardware(&mut bus, &mut state);
        assert!(state.hardware.loaded);
        assert_eq!(state.hardware.mode, "consolidated");
        assert_eq!(state.hardware.effective_mode, "consolidated");
        assert!(state.hardware.strict_mode_eligible);
        assert_eq!(state.hardware.total_ram_mib, 16384);
        assert!(state.hardware.vm_running);
        assert!(state.hardware.dd_agent_ready);
        assert_eq!(state.hardware.dd_kernel_ver, "6.12.24-rusticos");
        assert_eq!(state.hardware.net_pci, "00:14.3");
        assert_eq!(state.hardware.storage_sectors, 2_097_152);
        assert_eq!(state.hardware.audio_streams, 2);
        assert_eq!(state.hardware.input_devices, 1);
        assert_eq!(state.hardware.device_count, 6);
        assert_eq!(state.hardware.devices.len(), 6);
        assert_eq!(state.hardware.devices[1].owner, "driver-domain");
        assert_eq!(state.hardware.devices[5].owner, "native");

        bus.events = vec![
            (NODE_TAB_HARDWARE, "click", ""),
            (NODE_BTN_HW_REFRESH, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ];
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        // 1 initial refresh_state + 1 tab switch + 1 Refresh button + 1 explicit call above = 4.
        assert!(bus.driver_domains_calls >= 4);
        assert!(bus.closed);
    }

    #[test]
    fn hardware_mode_toggle_fallback_cycle_and_flr_restart_end_to_end() {
        let mut bus = MockHardwareBus {
            events: vec![
                (NODE_TAB_HARDWARE, "click", ""),
                (NODE_BTN_HW_MODE_STRICT, "click", ""),
                (NODE_BTN_HW_MODE_CONSOLIDATED, "click", ""),
                (NODE_BTN_HW_FB_NET, "click", ""),
                (NODE_BTN_HW_FB_NET, "click", ""),
                (NODE_BTN_HW_FB_NET, "click", ""),
                (NODE_BTN_HW_FB_STORAGE, "click", ""),
                (NODE_BTN_HW_FB_AUDIO, "click", ""),
                (NODE_BTN_HW_FB_INPUT, "click", ""),
                (NODE_BTN_HW_RESTART, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            ..MockHardwareBus::default()
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(bus.mode, "consolidated");
        assert_eq!(bus.net_fallback, "auto");
        assert_eq!(bus.storage_fallback, "always");
        assert_eq!(bus.audio_fallback, "always");
        assert_eq!(bus.input_fallback, "always");
        assert_eq!(bus.restart_calls, 1);
        assert_eq!(bus.restart_count, 2);
        assert_eq!(
            bus.policy_calls,
            vec![
                (String::from("mode"), String::from("strict")),
                (String::from("mode"), String::from("consolidated")),
                (String::from("net_fallback"), String::from("always")),
                (String::from("net_fallback"), String::from("off")),
                (String::from("net_fallback"), String::from("auto")),
                (String::from("storage_fallback"), String::from("always")),
                (String::from("audio_fallback"), String::from("always")),
                (String::from("input_fallback"), String::from("always")),
            ]
        );
        assert!(bus.closed);

        // Verify reboot_required surfaces in status_line for mode and fallback changes.
        let mut state = SettingsState {
            active_tab: SettingsTab::Hardware,
            ..SettingsState::default()
        };
        refresh_hardware(&mut bus, &mut state);
        crate::app::actions::set_hw_mode(&mut bus, &mut state, "strict");
        assert!(state.hardware.reboot_required);
        assert!(state.status_line.contains("reboot required"));
        crate::app::actions::cycle_hw_fallback(&mut bus, &mut state, "net");
        assert!(state.status_line.contains("always"));
        assert!(state.status_line.contains("reboot required"));
        crate::app::actions::hw_restart_vm(&mut bus, &mut state);
        assert!(state.status_line.contains("FLR: OK"));
        assert_eq!(state.hardware.restart_count, 3);
    }

    #[test]
    fn hardware_bios_notice_renders_only_when_virtualization_missing_or_guidance_present() {
        let mut bus = MockHardwareBus::default();
        let mut state = SettingsState {
            active_tab: SettingsTab::Hardware,
            ..SettingsState::default()
        };
        refresh_hardware(&mut bus, &mut state);
        assert!(!state.hardware.show_bios_notice());
        let (nodes_ok, _) = build_scene(&state, 800, 588);
        assert!(
            !nodes_ok
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_HW_BIOS_NOTICE)),
            "BIOS notice should be hidden when VT-x + EPT enabled and bios_guidance empty"
        );

        // When VT-x is disabled with explicit BIOS guidance, banner renders verbatim.
        state.hardware.vtx_supported = false;
        state.hardware.bios_guidance =
            String::from("Enable Intel VT-x in BIOS Setup -> Advanced -> Virtualization");
        assert!(state.hardware.show_bios_notice());
        let (nodes_warn, cmds_warn) = build_scene(&state, 800, 588);
        let notice_node = nodes_warn
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_HW_BIOS_NOTICE))
            .expect("NODE_HW_BIOS_NOTICE must render when VT-x is off");
        assert_eq!(
            notice_node.get("text").and_then(Value::as_str),
            Some("Enable Intel VT-x in BIOS Setup -> Advanced -> Virtualization")
        );
        assert!(cmds_warn.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Enable Intel VT-x"))
        }));

        // When EPT is off and bios_guidance is empty, default fallback message renders.
        state.hardware.vtx_supported = true;
        state.hardware.ept_supported = false;
        state.hardware.bios_guidance.clear();
        let (nodes_fallback, _) = build_scene(&state, 800, 588);
        let fb_node = nodes_fallback
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_HW_BIOS_NOTICE))
            .expect("fallback BIOS notice when EPT is off");
        assert!(
            fb_node
                .get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Intel VT-x & EPT"))
        );
    }

    #[test]
    fn hardware_pcie_inventory_pagination_and_responsive_non_overlapping_layout() {
        let mut bus = MockHardwareBus {
            vtx_supported: false,
            bios_guidance: String::from("Enable Intel Virtualization Technology in UEFI BIOS."),
            overrides: String::from("00:14.3=domain,02:00.0=native"),
            ..MockHardwareBus::default()
        };
        let mut state = SettingsState {
            active_tab: SettingsTab::Hardware,
            ..SettingsState::default()
        };
        refresh_hardware(&mut bus, &mut state);
        assert_eq!(state.hardware.total_pages(), 2);
        assert_eq!(state.hardware.pci_page, 0);

        // Page 1 shows first 4 devices and Prev/Next buttons.
        let (nodes_p1, cmds_p1) = build_scene(&state, 800, 588);
        assert!(
            nodes_p1
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_HW_PCI_PREV))
        );
        assert!(
            nodes_p1
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_HW_PCI_NEXT))
        );
        assert!(cmds_p1.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("00:14.3"))
        }));
        assert!(!cmds_p1.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("02:00.0 | NVMe"))
        }));

        // Advance to Page 2 via Next, then back via Prev.
        assert!(crate::app::actions::handle_hardware_click(
            NODE_BTN_HW_PCI_NEXT,
            &mut bus,
            &mut state
        ));
        assert_eq!(state.hardware.pci_page, 1);
        let (_, cmds_p2) = build_scene(&state, 800, 588);
        assert!(cmds_p2.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("02:00.0 | NVMe"))
        }));
        assert!(crate::app::actions::handle_hardware_click(
            NODE_BTN_HW_PCI_PREV,
            &mut bus,
            &mut state
        ));
        assert_eq!(state.hardware.pci_page, 0);

        // Verify zero overlaps, in-bounds, and <160 cmds across Dark/Light and 800x588 / 600x548.
        for theme in ["dark", "light"] {
            state.theme = String::from(theme);
            for (w, h) in [(800, 588), (600, 548)] {
                assert_scene_clean(&state, w, h);
            }
        }

        // With <=4 devices, pagination buttons are omitted.
        state.hardware.devices.truncate(3);
        state.hardware.device_count = 3;
        state.hardware.clamp_page();
        let (nodes_small, _) = build_scene(&state, 800, 588);
        assert!(
            !nodes_small
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_HW_PCI_NEXT))
        );
    }
}
