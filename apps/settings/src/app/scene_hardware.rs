// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Hardware & Drivers tab (M100 Unified Driver-Domain Manager)
//! for RusticOS Settings.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{BadgeTone, ButtonStyle, FAMILY_SANS, WEIGHT_BOLD, WEIGHT_REGULAR, center_text_y},
};

use super::scene::{choice_style, fit_line};
use super::scene_v6::{
    begin_v6_shell, clamped_scroll, clip_viewport_nodes, finish_v6_shell, scrolled_item_y,
};
use super::wifi_flow::tab_index;
use super::{SettingsBus, SettingsState, SettingsTab, rbus_req};

/// Virtual scrollable content height of the Hardware & Drivers tab.
pub(super) const HARDWARE_CONTENT_H: u64 = 424;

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
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "Hardware & Drivers", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    let hw = &state.hardware;
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::Hardware)],
        HARDWARE_CONTENT_H,
        vp,
    );
    let off = scroll.offset_y;

    let vp_nodes_start = sb.nodes.len();
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    // Card 1: Driver-Domain Engine & Isolation Mode.
    let show_bios = hw.show_bios_notice();
    let card1_virt_y = 2u64;
    let card1_h = if show_bios { 126u64 } else { 94u64 };
    if let Some(card1_y) = scrolled_item_y(card1_virt_y, card1_h, off, vp) {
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
    }

    // Card 2: Subsystem Fallback Policy (/etc/sys/driver-domains.cfg).
    let card2_virt_y = card1_virt_y + card1_h + 6;
    let card2_h = 126u64;
    if let Some(card2_y) = scrolled_item_y(card2_virt_y, card2_h, off, vp) {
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
                format!(
                    "Net | {} ({}) | MMIO={} L2 {}/{} VM={}",
                    hw.net_pci,
                    hw.net_kind,
                    state.wifi_mmio_exits,
                    state.wifi_l2_tx,
                    state.wifi_l2_rx,
                    state.wifi_vmresume
                ),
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
    }

    // Card 3: PCIe Hardware Inventory (Native vs Driver-Domain).
    let card3_virt_y = card2_virt_y + card2_h + 6;
    let has_overrides = !hw.overrides.is_empty();
    let card3_h = if has_overrides { 148u64 } else { 130u64 };
    if let Some(card3_y) = scrolled_item_y(card3_virt_y, card3_h, off, vp) {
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
    }

    sb.pop_clip();
    clip_viewport_nodes(&mut sb, vp, vp_nodes_start);
    scroll.draw_scrollbar(&mut sb, vp, &pal);

    finish_v6_shell(sb, &pal, &lay, state)
}

#[cfg(test)]
#[path = "scene_hardware_tests.rs"]
mod tests;
