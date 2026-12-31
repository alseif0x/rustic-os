// SPDX-License-Identifier: Apache-2.0
//! Driver-Domain isolation policy codec (`/etc/sys/driver-domains.cfg`), PCIe hardware
//! ownership classifier, and first-party `sys.driver_domains` / `sys.set_driver_domain_policy`
//! `RBus` handlers (`M100`).
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};
use rustic_sdk::vfs::VfsError;

use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, wifi_ops::WifiDomainState};

/// Canonical persisted Driver-Domain policy path on `RusticFS`.
pub const DRIVER_DOMAINS_CONFIG_PATH: &str = "/etc/sys/driver-domains.cfg";
/// Minimum host RAM (`8 GiB`) required for Strict multi-domain isolation mode.
pub const STRICT_MODE_MIN_RAM_MIB: u64 = 8192;
/// Maximum per-BDF PCIe device overrides persisted in `/etc/sys/driver-domains.cfg`.
pub const MAX_DEVICE_OVERRIDES: usize = 16;
/// Maximum PCIe devices serialized in `sys.driver_domains` (`devices` payload).
pub const MAX_CLASSIFIED_PCI_DEVICES: usize = 64;
/// Maximum serialized UTF-8 byte length for the `devices` table in `sys.driver_domains`.
pub const MAX_CLASSIFIED_PCI_BYTES: usize = 8 * 1024;
/// Exact BIOS/UEFI remediation notice surfaced whenever VT-x or EPT is unavailable.
pub const BIOS_VIRTUALIZATION_GUIDANCE: &str = "Enable Intel VT-x / AMD-V and VT-d / IOMMU in UEFI/BIOS Setup (Security or Advanced -> Virtualization) to activate Driver-Domains.";

/// Driver-Domain VM isolation architecture mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DriverDomainMode {
    #[default]
    Consolidated,
    Strict,
}

impl DriverDomainMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Consolidated => "consolidated",
            Self::Strict => "strict",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "consolidated" => Some(Self::Consolidated),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }
}

/// Per-subsystem Driver-Domain fallback policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SubsystemFallbackPolicy {
    #[default]
    Auto,
    Always,
    Off,
}

impl SubsystemFallbackPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Explicit per-device PCIe ownership override persisted in `/etc/sys/driver-domains.cfg`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceOverrideOwner {
    Native,
    Domain,
}

impl DeviceOverrideOwner {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Domain => "domain",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "native" => Some(Self::Native),
            "domain" => Some(Self::Domain),
            _ => None,
        }
    }
}

/// Single persisted `override=BB:DD.F=(native|domain)` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciDeviceOverride {
    pub bdf: String,
    pub owner: DeviceOverrideOwner,
}

/// Parsed representation of `/etc/sys/driver-domains.cfg`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverDomainPolicy {
    pub mode: DriverDomainMode,
    pub net_fallback: SubsystemFallbackPolicy,
    pub storage_fallback: SubsystemFallbackPolicy,
    pub audio_fallback: SubsystemFallbackPolicy,
    pub input_fallback: SubsystemFallbackPolicy,
    pub overrides: Vec<PciDeviceOverride>,
}

impl DriverDomainPolicy {
    /// Parses plain-text UTF-8 `key=value` lines into a [`DriverDomainPolicy`].
    /// Unknown keys, comments, and invalid entries are safely ignored.
    pub fn parse(text: &str) -> Self {
        let mut policy = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            match key {
                "version" => {}
                "mode" => {
                    if let Some(mode) = DriverDomainMode::parse(val) {
                        policy.mode = mode;
                    }
                }
                "net_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.net_fallback = fb;
                    }
                }
                "storage_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.storage_fallback = fb;
                    }
                }
                "audio_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.audio_fallback = fb;
                    }
                }
                "input_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.input_fallback = fb;
                    }
                }
                "override" => {
                    if let Some((raw_bdf, raw_owner)) = val.split_once('=')
                        && let Some(bdf) = normalize_pci_bdf(raw_bdf)
                        && let Some(owner) = DeviceOverrideOwner::parse(raw_owner)
                    {
                        if let Some(existing) = policy.overrides.iter_mut().find(|o| o.bdf == bdf) {
                            existing.owner = owner;
                        } else if policy.overrides.len() < MAX_DEVICE_OVERRIDES {
                            policy.overrides.push(PciDeviceOverride { bdf, owner });
                        }
                    }
                }
                _ => {}
            }
        }
        policy
    }

    /// Parses raw bytes as UTF-8, falling back cleanly to defaults on corrupt UTF-8.
    pub fn parse_bytes(bytes: &[u8]) -> Self {
        match core::str::from_utf8(bytes) {
            Ok(text) => Self::parse(text),
            Err(_) => Self::default(),
        }
    }

    /// Serializes this policy into the canonical `/etc/sys/driver-domains.cfg` wire format.
    pub fn serialize(&self) -> String {
        let mut out = format!(
            "version=1\n\
             mode={}\n\
             net_fallback={}\n\
             storage_fallback={}\n\
             audio_fallback={}\n\
             input_fallback={}\n",
            self.mode.as_str(),
            self.net_fallback.as_str(),
            self.storage_fallback.as_str(),
            self.audio_fallback.as_str(),
            self.input_fallback.as_str(),
        );
        for ov in &self.overrides {
            out.push_str(&format!("override={}={}\n", ov.bdf, ov.owner.as_str()));
        }
        out
    }

    /// Formats persisted overrides as a compact comma-separated string (`00:14.3=domain,...`).
    pub fn format_overrides(&self) -> String {
        let mut out = String::new();
        for (idx, ov) in self.overrides.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&format!("{}={}", ov.bdf, ov.owner.as_str()));
        }
        out
    }
}

/// Broker-owned Driver-Domain policy state synchronized with `/etc/sys/driver-domains.cfg`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DriverDomainPolicyState {
    pub policy: DriverDomainPolicy,
}

impl DriverDomainPolicyState {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Validates and normalizes a strict PCIe `BB:DD.F` address (`BB`/`DD` 2-char hex, `F` in `0..=7`).
pub(crate) fn normalize_pci_bdf(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let b = trimmed.as_bytes();
    if b.len() != 7 {
        return None;
    }
    if !b[0].is_ascii_hexdigit()
        || !b[1].is_ascii_hexdigit()
        || b[2] != b':'
        || !b[3].is_ascii_hexdigit()
        || !b[4].is_ascii_hexdigit()
        || b[5] != b'.'
        || !matches!(b[6], b'0'..=b'7')
    {
        return None;
    }
    let mut out = String::with_capacity(7);
    for &ch in b {
        out.push((ch as char).to_ascii_lowercase());
    }
    Some(out)
}

fn opt_param(name: &str, kind: ParamType, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required: false,
        description: String::from(description),
    }
}

/// Appends M100 `driver_domains` and `set_driver_domain_policy` actions to `sys`.
pub(crate) fn register_driver_domain_actions(actions: &mut Vec<ActionDesc>) {
    actions.push(ActionDesc {
        name: String::from("driver_domains"),
        description: String::from(
            "Read Driver-Domain isolation policy, VM telemetry, and classified PCIe inventory",
        ),
        required_action: ActionMask::READ,
        params: Vec::new(),
    });
    actions.push(ActionDesc {
        name: String::from("set_driver_domain_policy"),
        description: String::from(
            "Persist /etc/sys/driver-domains.cfg isolation mode, subsystem fallbacks, and PCIe overrides",
        ),
        required_action: ActionMask::ADMIN,
        params: vec![
            opt_param("mode", ParamType::Str, "consolidated|strict"),
            opt_param("net_fallback", ParamType::Str, "auto|always|off"),
            opt_param("storage_fallback", ParamType::Str, "auto|always|off"),
            opt_param("audio_fallback", ParamType::Str, "auto|always|off"),
            opt_param("input_fallback", ParamType::Str, "auto|always|off"),
            opt_param(
                "override_bdf",
                ParamType::Str,
                "Target PCIe BDF (BB:DD.F, F in 0..=7)",
            ),
            opt_param(
                "override_owner",
                ParamType::Str,
                "native|domain|auto (auto removes override)",
            ),
            opt_param(
                "clear_overrides",
                ParamType::Bool,
                "Remove all persisted per-device overrides",
            ),
        ],
    });
}

fn parse_ram_token_mib(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(val) = trimmed.strip_prefix("ram_mib=") {
        let digits: &str = val.split(|c: char| !c.is_ascii_digit()).next()?;
        return digits.parse::<u64>().ok();
    }
    if let Some(val) = trimmed.strip_prefix("ram=") {
        let v = val.trim();
        let lower = v.to_ascii_lowercase();
        if let Some(num) = lower
            .strip_suffix("mib")
            .or_else(|| lower.strip_suffix("mb"))
        {
            return num.trim().parse::<u64>().ok();
        }
        if let Some(num) = lower
            .strip_suffix("gib")
            .or_else(|| lower.strip_suffix("gb"))
        {
            return num
                .trim()
                .parse::<u64>()
                .ok()
                .map(|g| g.saturating_mul(1024));
        }
        return v.parse::<u64>().ok();
    }
    None
}

fn parse_ram_mib_from_hw_summary(hw_summary: &str) -> Option<u64> {
    for line in hw_summary.lines() {
        if let Some(mib) = parse_ram_token_mib(line) {
            return Some(mib);
        }
        for tok in line.split_whitespace() {
            if let Some(mib) = parse_ram_token_mib(tok) {
                return Some(mib);
            }
        }
    }
    None
}

fn derive_total_ram_mib(telemetry_total_frames: u64, hw_summary: &str) -> u64 {
    let from_frames = telemetry_total_frames.saturating_mul(4) / 1024;
    if from_frames > 0 {
        return from_frames;
    }
    parse_ram_mib_from_hw_summary(hw_summary).unwrap_or(0)
}

fn extract_bdf_from_descriptor(desc: &str) -> Option<String> {
    let trimmed = desc.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    if let Some(at_idx) = trimmed.find('@') {
        let rest = &trimmed[at_idx + 1..];
        if rest.len() >= 7
            && let Some(bdf) = normalize_pci_bdf(&rest[..7])
        {
            return Some(bdf);
        }
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    for start in 0..=bytes.len() - 7 {
        if start > 0 && (bytes[start - 1].is_ascii_hexdigit() || bytes[start - 1] == b':') {
            continue;
        }
        if start + 7 < bytes.len()
            && (bytes[start + 7].is_ascii_hexdigit() || bytes[start + 7] == b':')
        {
            continue;
        }
        if let Some(bdf) = normalize_pci_bdf(&trimmed[start..start + 7]) {
            return Some(bdf);
        }
    }
    None
}

struct ParsedPciLine<'a> {
    bdf: String,
    vid_did: String,
    vendor_id: Option<u16>,
    device_id: Option<u16>,
    class_str: String,
    class: Option<u8>,
    subclass: Option<u8>,
    bracket_desc: &'a str,
}

fn sanitize_pipe_field(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let safe = match ch {
            '|' | '\n' | '\r' => ' ',
            other => other,
        };
        if out.len() + safe.len_utf8() > max_bytes {
            break;
        }
        out.push(safe);
    }
    String::from(out.trim())
}

fn parse_vid_did(tok: &str) -> Option<(String, u16, u16)> {
    let (v_s, d_s) = tok.split_once(':')?;
    if v_s.len() != 4 || d_s.len() != 4 {
        return None;
    }
    let vid = u16::from_str_radix(v_s, 16).ok()?;
    let did = u16::from_str_radix(d_s, 16).ok()?;
    Some((format!("{vid:04x}:{did:04x}"), vid, did))
}

fn parse_class_token(tok: &str) -> Option<(String, u8, u8)> {
    let val = tok.strip_prefix("class=")?;
    let mut parts = val.split(':');
    let c_s = parts.next()?;
    let s_s = parts.next()?;
    let p_s = parts.next();
    let class = u8::from_str_radix(c_s, 16).ok()?;
    let subclass = u8::from_str_radix(s_s, 16).ok()?;
    let formatted = if let Some(p) = p_s
        && let Ok(prog_if) = u8::from_str_radix(p, 16)
    {
        format!("{class:02x}:{subclass:02x}:{prog_if:02x}")
    } else {
        format!("{class:02x}:{subclass:02x}")
    };
    Some((formatted, class, subclass))
}

fn parse_pci_line(line: &str) -> Option<ParsedPciLine<'_>> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens = trimmed.split_whitespace();
    let first = tokens.next()?;
    let bdf = normalize_pci_bdf(first).unwrap_or_else(|| sanitize_pipe_field(first, 16));
    let mut vid_did = String::from("0000:0000");
    let mut vendor_id = None;
    let mut device_id = None;
    let mut class_str = String::from("00:00:00");
    let mut class = None;
    let mut subclass = None;
    for tok in tokens {
        if vendor_id.is_none()
            && let Some((vd, v, d)) = parse_vid_did(tok)
        {
            vid_did = vd;
            vendor_id = Some(v);
            device_id = Some(d);
            continue;
        }
        if class.is_none()
            && let Some((cs, c, s)) = parse_class_token(tok)
        {
            class_str = cs;
            class = Some(c);
            subclass = Some(s);
        }
    }
    let bracket_desc = if let Some(open) = trimmed.find('[')
        && let Some(rel_close) = trimmed[open + 1..].find(']')
    {
        trimmed[open + 1..open + 1 + rel_close].trim()
    } else {
        ""
    };
    Some(ParsedPciLine {
        bdf,
        vid_did,
        vendor_id,
        device_id,
        class_str,
        class,
        subclass,
        bracket_desc,
    })
}

fn is_usb_controller_line(parsed: &ParsedPciLine<'_>, raw_line: &str) -> bool {
    if parsed.class == Some(0x0C) && parsed.subclass == Some(0x03) {
        return true;
    }
    let lower = raw_line.to_ascii_lowercase();
    lower.contains("0c:03") || lower.contains("xhci") || lower.contains("usb")
}

fn is_usb_controller_bdf(pci_text: &str, target_bdf: &str) -> bool {
    for raw_line in pci_text.lines() {
        if let Some(parsed) = parse_pci_line(raw_line)
            && parsed.bdf == target_bdf
            && is_usb_controller_line(&parsed, raw_line)
        {
            return true;
        }
    }
    false
}

/// Mirrors native RusticOS Ethernet PCIe IDs (`virtio-net-drv`, `e1000e-drv`, `rtl8169-drv`).
const fn is_native_ethernet_vid_did(vendor_id: u16, device_id: u16) -> bool {
    matches!(
        (vendor_id, device_id),
        (0x1AF4, 0x1000 | 0x1041)
            | (
                0x8086,
                0x10D3
                    | 0x100E
                    | 0x10EA
                    | 0x1502
                    | 0x1503
                    | 0x153A
                    | 0x153B
                    | 0x1559
                    | 0x155A
                    | 0x15A0..=0x15A3
                    | 0x156F
                    | 0x1570
                    | 0x15B7..=0x15B9
                    | 0x15BB..=0x15BE
                    | 0x15D6..=0x15D8
                    | 0x15E3
                    | 0x0D4C..=0x0D55
                    | 0x15F9..=0x15FD
                    | 0x1A1C..=0x1A1F
                    | 0x550A..=0x550F
                    | 0x15F2
                    | 0x15F3
                    | 0x15F7
                    | 0x15F8
                    | 0x3100
                    | 0x125B
                    | 0x125C
                    | 0x125D
                    | 0x5502
                    | 0x5503,
            )
            | (
                0x10EC,
                0x8125 | 0x3000 | 0x8126 | 0x8168 | 0x8169 | 0x8161 | 0x8162 | 0x8136 | 0x8139,
            )
    )
}

struct NativeHwSummaryHints {
    has_e1000e: bool,
    has_rtl8169: bool,
    has_hda: bool,
    has_i2c_hid: bool,
}

impl NativeHwSummaryHints {
    fn from_summary(hw_summary: &str) -> Self {
        let mut hints = Self {
            has_e1000e: false,
            has_rtl8169: false,
            has_hda: false,
            has_i2c_hid: false,
        };
        for line in hw_summary.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("net_drv=") {
                if v.contains("e1000e") {
                    hints.has_e1000e = true;
                }
                if v.contains("rtl8169") {
                    hints.has_rtl8169 = true;
                }
            } else if let Some(v) = line.strip_prefix("audio_drv=") {
                if v.contains("hda") {
                    hints.has_hda = true;
                }
            } else if let Some(v) = line.strip_prefix("input_drv=")
                && v.contains("i2c-hid")
            {
                hints.has_i2c_hid = true;
            }
        }
        hints
    }
}

fn is_native_pci_device(parsed: &ParsedPciLine<'_>, hints: &NativeHwSummaryHints) -> bool {
    if parsed.vendor_id == Some(0x1AF4) {
        return true;
    }
    match (parsed.class, parsed.subclass) {
        (Some(0x03), _) => true,                           // Display / GOP
        (Some(0x0C), Some(0x03)) => true,                  // USB xHCI / EHCI / OHCI / UHCI
        (Some(0x01), Some(0x06 | 0x08)) => true,           // AHCI / NVMe
        (Some(0x04), Some(0x03)) => true,                  // Standard HDA audio
        (Some(0x04), Some(0x01)) if hints.has_hda => true, // Native HDA matching hw_summary
        (Some(0x0C), Some(0x80)) if hints.has_i2c_hid && parsed.vendor_id == Some(0x8086) => true,
        (Some(0x02), Some(0x00)) => {
            if let (Some(vid), Some(did)) = (parsed.vendor_id, parsed.device_id)
                && is_native_ethernet_vid_did(vid, did)
            {
                return true;
            }
            (hints.has_e1000e && parsed.vendor_id == Some(0x8086))
                || (hints.has_rtl8169 && parsed.vendor_id == Some(0x10EC))
        }
        _ => false,
    }
}

fn classify_pci_devices(pci_text: &str, wifi: &WifiDomainState, hw_summary: &str) -> (u64, String) {
    let domain_bindings = [
        (
            extract_bdf_from_descriptor(&wifi.pci_device),
            wifi.pci_device.as_str(),
        ),
        (
            extract_bdf_from_descriptor(&wifi.storage_pci),
            wifi.storage_pci.as_str(),
        ),
        (
            extract_bdf_from_descriptor(&wifi.audio_pci),
            wifi.audio_pci.as_str(),
        ),
        (
            extract_bdf_from_descriptor(&wifi.input_pci),
            wifi.input_pci.as_str(),
        ),
    ];
    let hints = NativeHwSummaryHints::from_summary(hw_summary);

    let mut rows = String::new();
    let mut count = 0u64;
    for raw_line in pci_text.lines() {
        if count as usize >= MAX_CLASSIFIED_PCI_DEVICES {
            break;
        }
        let Some(parsed) = parse_pci_line(raw_line) else {
            continue;
        };
        let matched_domain = domain_bindings.iter().find_map(|(bdf_opt, desc)| {
            bdf_opt
                .as_deref()
                .filter(|&b| b == parsed.bdf)
                .map(|_| *desc)
        });
        let (owner, raw_detail) = if let Some(desc) = matched_domain {
            ("driver-domain", desc)
        } else if parsed.class == Some(0x06) {
            ("bridge", parsed.bracket_desc)
        } else if is_native_pci_device(&parsed, &hints) {
            ("native", parsed.bracket_desc)
        } else {
            ("unclaimed", parsed.bracket_desc)
        };
        let detail = if raw_detail.is_empty() {
            String::from("PCIe Device")
        } else {
            sanitize_pipe_field(raw_detail, 96)
        };
        let row = format!(
            "{}|{}|{}|{}|{}",
            parsed.bdf, parsed.vid_did, parsed.class_str, owner, detail
        );
        let extra_len = row.len() + usize::from(!rows.is_empty());
        if rows.len().saturating_add(extra_len) > MAX_CLASSIFIED_PCI_BYTES {
            break;
        }
        if !rows.is_empty() {
            rows.push('\n');
        }
        rows.push_str(&row);
        count = count.saturating_add(1);
    }
    (count, rows)
}

fn optional_strict_str<'a>(
    req: &'a CallRequest,
    key: &str,
    err_detail: &'static str,
) -> Result<Option<&'a str>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.as_str())),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, err_detail)),
    }
}

fn optional_strict_bool(
    req: &CallRequest,
    key: &str,
    err_detail: &'static str,
) -> Result<Option<bool>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, err_detail)),
    }
}

fn kv_str(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}

fn kv_bool(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}

fn kv_u64(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn sync_driver_domain_policy_from_fs(&mut self) {
        match self.fs.read_file(DRIVER_DOMAINS_CONFIG_PATH) {
            Ok(bytes) => {
                self.driver_domains.policy = DriverDomainPolicy::parse_bytes(&bytes);
            }
            Err(VfsError::NotFound) => {
                self.driver_domains.policy = DriverDomainPolicy::default();
            }
            Err(_) => {}
        }
    }

    fn refresh_live_driver_vm_status(&mut self) {
        if let Some(vm) = self.driver_vm.as_mut()
            && let Ok(live) = vm.live_status()
        {
            self.wifi.vm_running = live.vm_running;
            self.wifi.dd_agent_ready = live.dd_agent_ready;
            self.wifi.restart_count = live.restart_count;
            self.wifi.l2_bridged_tx = live.l2_bridged_tx;
            self.wifi.l2_bridged_rx = live.l2_bridged_rx;
            self.wifi.vmresume_count = live.vmresume_count;
            if live.guest_exits > 0 {
                self.wifi.guest_exits = live.guest_exits;
            }
            if live.virtio_mmio_exits > 0 {
                self.wifi.virtio_mmio_exits = live.virtio_mmio_exits;
            }
            if let Some(log) = live.guest_log
                && !log.is_empty()
            {
                self.wifi.guest_log = log;
            }
            if let Some(kver) = live.dd_kernel_ver
                && !kver.is_empty()
            {
                self.wifi.dd_kernel_ver = kver;
            }
        }
    }

    fn build_driver_domains_entries(&self) -> Vec<(String, Value)> {
        let policy = &self.driver_domains.policy;
        let total_ram_mib =
            derive_total_ram_mib(self.sys.telemetry_total_frames, &self.sys.hw_summary);
        let strict_mode_eligible = total_ram_mib >= STRICT_MODE_MIN_RAM_MIB;
        let effective_mode = if policy.mode == DriverDomainMode::Strict && strict_mode_eligible {
            "strict"
        } else {
            "consolidated"
        };
        let bios_guidance = if !self.wifi.vtx_supported || !self.wifi.ept_supported {
            BIOS_VIRTUALIZATION_GUIDANCE
        } else {
            ""
        };
        let (device_count, devices) =
            classify_pci_devices(&self.diag.pci_text, &self.wifi, &self.sys.hw_summary);

        vec![
            kv_str("config_path", DRIVER_DOMAINS_CONFIG_PATH),
            kv_str("mode", policy.mode.as_str()),
            kv_str("effective_mode", effective_mode),
            kv_bool("strict_mode_eligible", strict_mode_eligible),
            kv_u64("total_ram_mib", total_ram_mib),
            kv_str("net_fallback", policy.net_fallback.as_str()),
            kv_str("storage_fallback", policy.storage_fallback.as_str()),
            kv_str("audio_fallback", policy.audio_fallback.as_str()),
            kv_str("input_fallback", policy.input_fallback.as_str()),
            (
                String::from("overrides"),
                Value::Str(policy.format_overrides()),
            ),
            kv_bool("vm_running", self.wifi.vm_running),
            kv_bool("dd_agent_ready", self.wifi.dd_agent_ready),
            kv_str("dd_kernel_ver", &self.wifi.dd_kernel_ver),
            kv_str("backend", &self.wifi.backend),
            kv_bool("vtx_supported", self.wifi.vtx_supported),
            kv_bool("ept_supported", self.wifi.ept_supported),
            kv_bool("vtd_enabled", self.wifi.vtd_enabled),
            kv_bool("driver_domain_pkg", self.wifi.driver_domain_pkg),
            kv_u64("restart_count", self.wifi.restart_count),
            kv_str("bios_guidance", bios_guidance),
            kv_str("net_pci", &self.wifi.pci_device),
            kv_str("net_kind", &self.wifi.net_kind),
            kv_str("storage_pci", &self.wifi.storage_pci),
            kv_u64("storage_sectors", self.wifi.storage_sectors),
            kv_str("storage_model", &self.wifi.storage_model),
            kv_str("audio_pci", &self.wifi.audio_pci),
            kv_u64("audio_streams", self.wifi.audio_streams),
            kv_str("input_pci", &self.wifi.input_pci),
            kv_u64("input_devices", self.wifi.input_devices),
            kv_u64("device_count", device_count),
            (String::from("devices"), Value::Str(devices)),
        ]
    }

    pub(crate) fn exec_sys_driver_domains(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.sync_driver_domain_policy_from_fs();
        self.refresh_live_driver_vm_status();
        let payload = Value::Map(self.build_driver_domains_entries());
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_driver_domain_policy(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.sync_driver_domain_policy_from_fs();
        self.refresh_live_driver_vm_status();

        let mode_arg = optional_strict_str(req, "mode", "invalid_driver_domain_mode")?;
        let net_fb_arg = optional_strict_str(req, "net_fallback", "invalid_fallback_policy")?;
        let storage_fb_arg =
            optional_strict_str(req, "storage_fallback", "invalid_fallback_policy")?;
        let audio_fb_arg = optional_strict_str(req, "audio_fallback", "invalid_fallback_policy")?;
        let input_fb_arg = optional_strict_str(req, "input_fallback", "invalid_fallback_policy")?;
        let override_bdf_arg = optional_strict_str(req, "override_bdf", "invalid_pci_bdf")?;
        let override_owner_arg =
            optional_strict_str(req, "override_owner", "invalid_override_owner")?;
        let clear_overrides =
            optional_strict_bool(req, "clear_overrides", "invalid_clear_overrides")?
                .unwrap_or(false);

        let before = self.driver_domains.policy.clone();
        let mut next = before.clone();

        if let Some(raw) = mode_arg {
            next.mode = DriverDomainMode::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_driver_domain_mode")
            })?;
        }
        if let Some(raw) = net_fb_arg {
            next.net_fallback = SubsystemFallbackPolicy::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_fallback_policy")
            })?;
        }
        if let Some(raw) = storage_fb_arg {
            next.storage_fallback = SubsystemFallbackPolicy::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_fallback_policy")
            })?;
        }
        if let Some(raw) = audio_fb_arg {
            next.audio_fallback = SubsystemFallbackPolicy::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_fallback_policy")
            })?;
        }
        if let Some(raw) = input_fb_arg {
            next.input_fallback = SubsystemFallbackPolicy::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_fallback_policy")
            })?;
        }

        if clear_overrides {
            next.overrides.clear();
        }

        if let Some(raw_bdf) = override_bdf_arg {
            let bdf = normalize_pci_bdf(raw_bdf)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_pci_bdf"))?;
            let owner_raw = override_owner_arg
                .ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "missing_override_owner")
                })?
                .trim();
            match owner_raw {
                "auto" => {
                    next.overrides.retain(|o| o.bdf != bdf);
                }
                "native" | "domain" => {
                    if owner_raw == "domain" && is_usb_controller_bdf(&self.diag.pci_text, &bdf) {
                        return Err(ExecFailure::with_detail(
                            RBusError::Denied,
                            "usb_xhci_override_forbidden",
                        ));
                    }
                    let owner = if owner_raw == "domain" {
                        DeviceOverrideOwner::Domain
                    } else {
                        DeviceOverrideOwner::Native
                    };
                    if let Some(existing) = next.overrides.iter_mut().find(|o| o.bdf == bdf) {
                        existing.owner = owner;
                    } else if next.overrides.len() < MAX_DEVICE_OVERRIDES {
                        next.overrides.push(PciDeviceOverride { bdf, owner });
                    } else {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "override_limit_exceeded",
                        ));
                    }
                }
                _ => {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_override_owner",
                    ));
                }
            }
        } else if override_owner_arg.is_some() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_override_bdf",
            ));
        }

        let changed = next != before;
        let serialized = next.serialize();
        for dir in ["/etc", "/etc/sys"] {
            match self.fs.mkdir(dir) {
                Ok(_) | Err(VfsError::AlreadyExists) => {}
                Err(err) => return Err(ExecFailure::from_vfs(err)),
            }
        }
        self.fs
            .write_file(DRIVER_DOMAINS_CONFIG_PATH, serialized.as_bytes(), false)
            .map_err(ExecFailure::from_vfs)?;
        self.driver_domains.policy = next;

        let mut entries = self.build_driver_domains_entries();
        entries.push((String::from("ok"), Value::Bool(true)));
        entries.push((
            String::from("reboot_required"),
            Value::Bool(self.wifi.vm_running && changed),
        ));
        Ok((None, Value::Map(entries), String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(1, BOOT_GEN),
        is_admin: true,
    };
    const SETTINGS_ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(20, BOOT_GEN),
        is_admin: false,
    };
    const READER: CallerContext = CallerContext {
        subject: SubjectId::new(21, BOOT_GEN),
        is_admin: false,
    };
    const UNTRUSTED: CallerContext = CallerContext {
        subject: SubjectId::new(99, BOOT_GEN),
        is_admin: false,
    };

    fn sys_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("sys"),
            action: String::from(action),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn grant_sys(engine: &mut BrokerEngine<MockFs>, subject: SubjectId, actions: ActionMask) {
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject,
                    scope: ResourceScope::Service(String::from("sys")),
                    actions,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
    }

    #[test]
    fn policy_codec_round_trips_and_handles_corrupt_or_unknown_input() {
        let mut policy = DriverDomainPolicy {
            mode: DriverDomainMode::Strict,
            net_fallback: SubsystemFallbackPolicy::Always,
            storage_fallback: SubsystemFallbackPolicy::Off,
            audio_fallback: SubsystemFallbackPolicy::Auto,
            input_fallback: SubsystemFallbackPolicy::Always,
            overrides: vec![
                PciDeviceOverride {
                    bdf: String::from("00:14.3"),
                    owner: DeviceOverrideOwner::Domain,
                },
                PciDeviceOverride {
                    bdf: String::from("00:1f.3"),
                    owner: DeviceOverrideOwner::Native,
                },
            ],
        };
        let encoded = policy.serialize();
        assert_eq!(
            encoded,
            "version=1\n\
             mode=strict\n\
             net_fallback=always\n\
             storage_fallback=off\n\
             audio_fallback=auto\n\
             input_fallback=always\n\
             override=00:14.3=domain\n\
             override=00:1f.3=native\n"
        );
        assert_eq!(DriverDomainPolicy::parse(&encoded), policy);

        // Corrupt UTF-8 falls back cleanly to defaults.
        assert_eq!(
            DriverDomainPolicy::parse_bytes(&[0xFF, 0xFE, 0x00]),
            DriverDomainPolicy::default()
        );

        // Unknown keys, comments, bad BDFs (function > 7 or malformed), and duplicate BDFs handled safely.
        let noisy = "\
            # comment line\n\
            version=1\n\
            future_key=ignored\n\
            mode=bogus\n\
            net_fallback=off\n\
            override=00:1F.3=domain\n\
            override=00:1f.3=native\n\
            override=00:14.8=domain\n\
            override=zz:00.0=domain\n\
            override=00:14.3=invalid\n";
        let parsed = DriverDomainPolicy::parse(noisy);
        assert_eq!(parsed.mode, DriverDomainMode::Consolidated);
        assert_eq!(parsed.net_fallback, SubsystemFallbackPolicy::Off);
        assert_eq!(parsed.overrides.len(), 1);
        assert_eq!(parsed.overrides[0].bdf, "00:1f.3");
        assert_eq!(parsed.overrides[0].owner, DeviceOverrideOwner::Native);

        // Hard cap at 16 overrides.
        let mut many = String::from("version=1\n");
        for i in 0..24u8 {
            many.push_str(&format!("override=00:{i:02x}.0=domain\n"));
        }
        let capped = DriverDomainPolicy::parse(&many);
        assert_eq!(capped.overrides.len(), MAX_DEVICE_OVERRIDES);

        policy.overrides.clear();
        assert_eq!(policy.format_overrides(), "");
    }

    #[test]
    fn driver_domains_reports_all_contract_keys_ram_eligibility_bios_guidance_and_pci_owners() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_sys(&mut engine, READER.subject, ActionMask::READ);
        grant_sys(
            &mut engine,
            SETTINGS_ADMIN.subject,
            ActionMask::READ | ActionMask::ADMIN,
        );

        // Untrusted caller is denied; READER can read but cannot mutate policy.
        assert_eq!(
            engine
                .handle_call(UNTRUSTED, &sys_req("driver_domains", Vec::new()), 2)
                .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            engine
                .handle_call(
                    READER,
                    &sys_req("set_driver_domain_policy", vec![kv_str("mode", "strict")]),
                    3,
                )
                .status,
            Err(RBusError::Denied)
        );

        // Default state with no VT-x/EPT reports BIOS guidance and consolidated mode.
        let initial = engine.handle_call(READER, &sys_req("driver_domains", Vec::new()), 4);
        assert_eq!(initial.status, Ok(()));
        assert_eq!(
            initial.payload.get("config_path").and_then(Value::as_str),
            Some(DRIVER_DOMAINS_CONFIG_PATH)
        );
        assert_eq!(
            initial.payload.get("mode").and_then(Value::as_str),
            Some("consolidated")
        );
        assert_eq!(
            initial
                .payload
                .get("effective_mode")
                .and_then(Value::as_str),
            Some("consolidated")
        );
        assert_eq!(
            initial
                .payload
                .get("strict_mode_eligible")
                .and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            initial.payload.get("bios_guidance").and_then(Value::as_str),
            Some(BIOS_VIRTUALIZATION_GUIDANCE)
        );

        // Populate live PCIe inventory, hw_summary (4 GiB RAM -> strict ineligible), and Driver-Domain state.
        engine.diag.pci_text = String::from(
            "00:00.0 8086:4621 class=06:00:00 [Host Bridge] bar0=none@0x0(0) free\n\
             00:02.0 8086:46a6 class=03:00:00 [VGA Display Controller] bar0=mem64@0x6000000000(16M) free\n\
             00:0e.0 8086:467f class=01:04:00 [RAID Controller] bar0=mem64@0x6002000000(32M) claimed\n\
             00:14.0 8086:51ed class=0c:03:30 [USB Controller] bar0=mem64@0x6001100000(64K) claimed\n\
             00:14.3 8086:51f0 class=02:80:00 [Network Controller] bar0=mem64@0x6001114000(16K) claimed\n\
             00:15.0 8086:51e8 class=0c:80:00 [Serial Bus Controller] bar0=mem64@0x4017000000(4K) free\n\
             00:1f.3 8086:51c8 class=04:01:00 [Audio Device] bar0=mem64@0x6001110000(16K) claimed\n\
             01:00.0 10ec:8168 class=02:00:00 [Ethernet Controller] bar0=mem64@0x80000000(4K) claimed\n\
             02:00.0 144d:a80a class=01:08:02 [NVMe Controller] bar0=mem64@0x80100000(16K) claimed\n\
             03:00.0 1af4:1041 class=02:00:00 [VirtIO Network] bar0=mem64@0xfe000000(4K) claimed\n\
             04:00.0 1969:e091 class=02:00:00 [Ethernet Controller] bar0=mem64@0x80200000(64K) free\n",
        );
        engine.sys.hw_summary = String::from("live=1\nram=4096MiB\nnet_drv=rtl8169-drv\n");
        engine.wifi.vtx_supported = true;
        engine.wifi.ept_supported = true;
        engine.wifi.vtd_enabled = true;
        engine.wifi.vm_running = true;
        engine.wifi.dd_agent_ready = true;
        engine.wifi.dd_kernel_ver = String::from("6.12.20-rustic-dd");
        engine.wifi.backend = String::from("vtd-bzimage:iwlwifi");
        engine.wifi.driver_domain_pkg = true;
        engine.wifi.restart_count = 2;
        engine.wifi.pci_device = String::from("Intel CNVi AX211 (8086:51f0 @00:14.3)");
        engine.wifi.net_kind = String::from("wifi");
        engine.wifi.storage_pci = String::from("Intel VMD Alder Lake (8086:467f @00:0e.0)");
        engine.wifi.storage_sectors = 1_000_000;
        engine.wifi.storage_model = String::from("Samsung NVMe");
        engine.wifi.audio_pci = String::from("Intel SOF Alder Lake Audio (8086:51c8 @00:1f.3)");
        engine.wifi.audio_streams = 2;
        engine.wifi.input_pci = String::from("none");
        engine.wifi.input_devices = 0;

        // Setting strict mode on 4 GiB host persists mode=strict, keeps effective_mode=consolidated,
        // and flags reboot_required=true because VM is running and policy changed.
        let set_strict = engine.handle_call(
            SETTINGS_ADMIN,
            &sys_req("set_driver_domain_policy", vec![kv_str("mode", "strict")]),
            5,
        );
        assert_eq!(set_strict.status, Ok(()));
        assert_eq!(set_strict.payload.get("ok"), Some(&Value::Bool(true)));
        assert_eq!(
            set_strict.payload.get("reboot_required"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            set_strict.payload.get("mode").and_then(Value::as_str),
            Some("strict")
        );
        assert_eq!(
            set_strict
                .payload
                .get("effective_mode")
                .and_then(Value::as_str),
            Some("consolidated")
        );
        assert_eq!(
            set_strict.payload.get("strict_mode_eligible"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            set_strict.payload.get("total_ram_mib"),
            Some(&Value::U64(4096))
        );
        assert_eq!(
            set_strict
                .payload
                .get("bios_guidance")
                .and_then(Value::as_str),
            Some("")
        );

        // No-op re-apply reports reboot_required=false.
        let noop = engine.handle_call(
            SETTINGS_ADMIN,
            &sys_req("set_driver_domain_policy", vec![kv_str("mode", "strict")]),
            6,
        );
        assert_eq!(noop.status, Ok(()));
        assert_eq!(
            noop.payload.get("reboot_required"),
            Some(&Value::Bool(false))
        );

        // Upgrade host RAM via telemetry_total_frames (16 GiB = 4_194_304 frames) -> strict eligible!
        engine.sys.telemetry_total_frames = 4_194_304;
        let query = engine.handle_call(READER, &sys_req("driver_domains", Vec::new()), 7);
        assert_eq!(query.status, Ok(()));
        assert_eq!(
            query.payload.get("total_ram_mib"),
            Some(&Value::U64(16_384))
        );
        assert_eq!(
            query.payload.get("strict_mode_eligible"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            query.payload.get("effective_mode").and_then(Value::as_str),
            Some("strict")
        );
        assert_eq!(query.payload.get("device_count"), Some(&Value::U64(11)));
        let rows: Vec<&str> = query
            .payload
            .get("devices")
            .and_then(Value::as_str)
            .unwrap()
            .lines()
            .collect();
        assert_eq!(rows.len(), 11);
        assert!(rows[0].starts_with("00:00.0|8086:4621|06:00:00|bridge|"));
        assert!(rows[1].starts_with("00:02.0|8086:46a6|03:00:00|native|"));
        assert!(rows[2].starts_with("00:0e.0|8086:467f|01:04:00|driver-domain|"));
        assert!(rows[3].starts_with("00:14.0|8086:51ed|0c:03:30|native|"));
        assert!(rows[4].starts_with("00:14.3|8086:51f0|02:80:00|driver-domain|"));
        assert!(rows[5].starts_with("00:15.0|8086:51e8|0c:80:00|unclaimed|"));
        assert!(rows[6].starts_with("00:1f.3|8086:51c8|04:01:00|driver-domain|"));
        assert!(rows[7].starts_with("01:00.0|10ec:8168|02:00:00|native|"));
        assert!(rows[8].starts_with("02:00.0|144d:a80a|01:08:02|native|"));
        assert!(rows[9].starts_with("03:00.0|1af4:1041|02:00:00|native|"));
        assert!(rows[10].starts_with("04:00.0|1969:e091|02:00:00|unclaimed|"));

        // Verify ALL 31 locked wire contract keys exist in `sys.driver_domains`.
        for key in [
            "config_path",
            "mode",
            "effective_mode",
            "strict_mode_eligible",
            "total_ram_mib",
            "net_fallback",
            "storage_fallback",
            "audio_fallback",
            "input_fallback",
            "overrides",
            "vm_running",
            "dd_agent_ready",
            "dd_kernel_ver",
            "backend",
            "vtx_supported",
            "ept_supported",
            "vtd_enabled",
            "driver_domain_pkg",
            "restart_count",
            "bios_guidance",
            "net_pci",
            "net_kind",
            "storage_pci",
            "storage_sectors",
            "storage_model",
            "audio_pci",
            "audio_streams",
            "input_pci",
            "input_devices",
            "device_count",
            "devices",
        ] {
            assert!(query.payload.get(key).is_some(), "missing key `{key}`");
        }
    }

    #[test]
    fn set_policy_validates_strictly_persists_cfg_and_forbids_usb_xhci_domain_override() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_sys(
            &mut engine,
            SETTINGS_ADMIN.subject,
            ActionMask::READ | ActionMask::ADMIN,
        );
        engine.diag.pci_text = String::from(
            "00:14.0 8086:51ed class=0c:03:30 [USB Controller] bar0=mem64@0x6001100000(64K) claimed\n\
             00:14.3 8086:51f0 class=02:80:00 [Network Controller] bar0=mem64@0x6001114000(16K) free\n",
        );

        // HARD SAFETY INVARIANT: Assigning USB xHCI to a driver-domain is strictly Denied.
        let usb_denied = engine.handle_call(
            SETTINGS_ADMIN,
            &sys_req(
                "set_driver_domain_policy",
                vec![
                    kv_str("override_bdf", "00:14.0"),
                    kv_str("override_owner", "domain"),
                ],
            ),
            2,
        );
        assert_eq!(usb_denied.status, Err(RBusError::Denied));
        assert_eq!(
            usb_denied.payload.get("error").and_then(Value::as_str),
            Some("usb_xhci_override_forbidden")
        );

        // Invalid values rejected with Invalid without writing config.
        for bad_args in [
            vec![kv_str("mode", "ultra")],
            vec![kv_str("net_fallback", "maybe")],
            vec![kv_str("override_bdf", "00:14.8")],
            vec![kv_str("override_bdf", "00:14.3")],
            vec![
                kv_str("override_bdf", "00:14.3"),
                kv_str("override_owner", "gpu"),
            ],
            vec![kv_str("override_owner", "domain")],
            vec![kv_u64("mode", 1)],
            vec![kv_str("clear_overrides", "yes")],
        ] {
            assert_eq!(
                engine
                    .handle_call(
                        SETTINGS_ADMIN,
                        &sys_req("set_driver_domain_policy", bad_args),
                        3,
                    )
                    .status,
                Err(RBusError::Invalid)
            );
        }

        // Valid policy mutation + per-device override persists `/etc/sys/driver-domains.cfg`.
        let saved = engine.handle_call(
            SETTINGS_ADMIN,
            &sys_req(
                "set_driver_domain_policy",
                vec![
                    kv_str("net_fallback", "always"),
                    kv_str("storage_fallback", "off"),
                    kv_str("audio_fallback", "off"),
                    kv_str("input_fallback", "always"),
                    kv_str("override_bdf", "00:14.3"),
                    kv_str("override_owner", "domain"),
                ],
            ),
            4,
        );
        assert_eq!(saved.status, Ok(()));
        assert_eq!(
            saved.payload.get("overrides").and_then(Value::as_str),
            Some("00:14.3=domain")
        );
        let raw_cfg = engine.fs.read_file(DRIVER_DOMAINS_CONFIG_PATH).unwrap();
        let cfg_text = core::str::from_utf8(&raw_cfg).unwrap();
        assert!(cfg_text.contains("version=1\n"));
        assert!(cfg_text.contains("net_fallback=always\n"));
        assert!(cfg_text.contains("storage_fallback=off\n"));
        assert!(cfg_text.contains("audio_fallback=off\n"));
        assert!(cfg_text.contains("input_fallback=always\n"));
        assert!(cfg_text.contains("override=00:14.3=domain\n"));

        // `override_owner=auto` removes existing override for that BDF.
        let removed = engine.handle_call(
            SETTINGS_ADMIN,
            &sys_req(
                "set_driver_domain_policy",
                vec![
                    kv_str("override_bdf", "00:14.3"),
                    kv_str("override_owner", "auto"),
                ],
            ),
            5,
        );
        assert_eq!(removed.status, Ok(()));
        assert_eq!(
            removed.payload.get("overrides").and_then(Value::as_str),
            Some("")
        );

        // Add an override then clear all via `clear_overrides=true`.
        let readded = engine.handle_call(
            SETTINGS_ADMIN,
            &sys_req(
                "set_driver_domain_policy",
                vec![
                    kv_str("override_bdf", "00:14.3"),
                    kv_str("override_owner", "native"),
                ],
            ),
            6,
        );
        assert_eq!(readded.status, Ok(()));
        assert_eq!(
            readded.payload.get("overrides").and_then(Value::as_str),
            Some("00:14.3=native")
        );
        let cleared = engine.handle_call(
            SETTINGS_ADMIN,
            &sys_req(
                "set_driver_domain_policy",
                vec![kv_bool("clear_overrides", true)],
            ),
            7,
        );
        assert_eq!(cleared.status, Ok(()));
        assert_eq!(
            cleared.payload.get("overrides").and_then(Value::as_str),
            Some("")
        );

        // Pre-existing corrupt file on disk falls back cleanly to defaults on `sys.driver_domains`.
        engine
            .fs
            .seed_file(DRIVER_DOMAINS_CONFIG_PATH, &[0xFF, 0xFE, 0x00]);
        let fallback =
            engine.handle_call(SETTINGS_ADMIN, &sys_req("driver_domains", Vec::new()), 8);
        assert_eq!(fallback.status, Ok(()));
        assert_eq!(
            fallback.payload.get("mode").and_then(Value::as_str),
            Some("consolidated")
        );
        assert_eq!(
            fallback.payload.get("net_fallback").and_then(Value::as_str),
            Some("auto")
        );
    }
}
