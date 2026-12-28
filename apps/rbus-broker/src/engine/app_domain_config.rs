// SPDX-License-Identifier: Apache-2.0
//! App-Domain configuration model, schema descriptors, validation helpers, and TSV parsers
//! for the first-party `apps` (`service:apps`) RBus domain service.
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, ServiceDesc, Value,
};

use super::{ExecFailure, ExecSuccess};

/// Canonical persisted App-Domain configuration path on `RusticFS`.
pub const APP_DOMAINS_CONFIG_PATH: &str = "/etc/sys/app-domains.cfg";
/// Maximum queued host -> App-Domain commands held for `app-vm-srv` / `supervisor` polling.
pub const MAX_PENDING_COMMANDS: usize = 16;
/// Maximum byte length of an `app_id` identifier.
pub const MAX_APP_ID_BYTES: usize = 64;
/// Maximum byte length of a launch `url` parameter.
pub const MAX_URL_BYTES: usize = 512;
/// Maximum byte length of a launch `args` parameter.
pub const MAX_ARGS_BYTES: usize = 512;
/// Maximum UTF-8 clipboard sync payload size (64 KiB, matching `APP-CTRL v1`).
pub const MAX_CLIPBOARD_BYTES: usize = 65_536;
/// Maximum discovered `.desktop` apps retained in the broker catalog.
pub const MAX_CATALOG_APPS: usize = 128;
/// Maximum live guest processes retained in the broker telemetry table.
pub const MAX_GUEST_PROCS: usize = 64;
/// Minimum configurable App-Domain VM memory in MiB.
pub const MIN_RAM_MIB: u64 = 256;
/// Maximum configurable App-Domain VM memory in MiB.
pub const MAX_RAM_MIB: u64 = 4096;
/// Default App-Domain VM memory in MiB.
pub const DEFAULT_RAM_MIB: u64 = 1024;

pub(super) const APPS_RESOURCE: &str = "service:apps";

/// Preferred default browser routing mode persisted in `/etc/sys/app-domains.cfg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DefaultBrowser {
    #[default]
    Auto,
    Firefox,
    BrowserTab,
}

impl DefaultBrowser {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Firefox => "firefox",
            Self::BrowserTab => "browser-tab",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "auto" => Some(Self::Auto),
            "firefox" => Some(Self::Firefox),
            "browser-tab" => Some(Self::BrowserTab),
            _ => None,
        }
    }
}

/// Persisted App-Domain configuration (`/etc/sys/app-domains.cfg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDomainConfig {
    pub default_browser: DefaultBrowser,
    pub linux_enabled: bool,
    pub windows_enabled: bool,
    pub ram_mib: u64,
}

impl Default for AppDomainConfig {
    fn default() -> Self {
        Self {
            default_browser: DefaultBrowser::Auto,
            linux_enabled: true,
            windows_enabled: false,
            ram_mib: DEFAULT_RAM_MIB,
        }
    }
}

impl AppDomainConfig {
    /// Parses plain-text UTF-8 `key=value` lines into an [`AppDomainConfig`].
    pub fn parse(text: &str) -> Self {
        let mut cfg = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let (key, val) = (raw_key.trim(), raw_val.trim());
            match key {
                "default_browser" => {
                    if let Some(browser) = DefaultBrowser::parse(val) {
                        cfg.default_browser = browser;
                    }
                }
                "linux_enabled" => {
                    if let Some(flag) = parse_bool_flag(val) {
                        cfg.linux_enabled = flag;
                    }
                }
                "windows_enabled" => {
                    if let Some(flag) = parse_bool_flag(val) {
                        cfg.windows_enabled = flag;
                    }
                }
                "ram_mib" => {
                    if let Ok(mib) = val.parse::<u64>() {
                        cfg.ram_mib = mib.clamp(MIN_RAM_MIB, MAX_RAM_MIB);
                    }
                }
                _ => {}
            }
        }
        cfg
    }

    /// Parses raw bytes as UTF-8, falling back cleanly to defaults on corrupt UTF-8.
    pub fn parse_bytes(bytes: &[u8]) -> Self {
        core::str::from_utf8(bytes).map_or_else(|_| Self::default(), Self::parse)
    }

    /// Serializes this configuration into canonical `/etc/sys/app-domains.cfg` format.
    pub fn serialize(&self) -> String {
        format!(
            "version=1\ndefault_browser={}\nlinux_enabled={}\nwindows_enabled={}\nram_mib={}\n",
            self.default_browser.as_str(),
            u8::from(self.linux_enabled),
            u8::from(self.windows_enabled),
            self.ram_mib.clamp(MIN_RAM_MIB, MAX_RAM_MIB),
        )
    }
}

/// Discovered guest desktop application entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestAppEntry {
    pub id: String,
    pub name: String,
    pub exec: String,
    pub domain: String,
    pub icon: String,
    pub categories: String,
}

/// Live guest process entry reported by `app-vm-srv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestProcEntry {
    pub pid: u64,
    pub app_id: String,
    pub domain: String,
    pub state: String,
}

/// Queued host-to-guest command drained by `app-vm-srv` via `apps.set_state`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingAppCommand {
    Launch {
        request_id: u64,
        app_id: String,
        url: String,
        args: String,
        domain: String,
        prefix: String,
    },
    Stop {
        request_id: u64,
        pid: u64,
        force: bool,
    },
    Clipboard {
        request_id: u64,
        direction: String,
        text: String,
    },
    ResetPrefix {
        request_id: u64,
        prefix: String,
    },
    ResetMacPrefix {
        request_id: u64,
        prefix: String,
    },
    ResetAndroidProfile {
        request_id: u64,
        profile: String,
    },
    ResetIosPrefix {
        request_id: u64,
        prefix: String,
    },
}

impl PendingAppCommand {
    pub(super) fn to_value(&self) -> Value {
        match self {
            Self::Launch {
                request_id,
                app_id,
                url,
                args,
                domain,
                prefix,
            } => Value::Map(vec![
                ks("kind", "launch"),
                ku("request_id", *request_id),
                ks("app_id", app_id),
                ks("url", url),
                ks("args", args),
                ks("domain", domain),
                ks("prefix", prefix),
            ]),
            Self::Stop {
                request_id,
                pid,
                force,
            } => Value::Map(vec![
                ks("kind", "stop"),
                ku("request_id", *request_id),
                ku("pid", *pid),
                kb("force", *force),
            ]),
            Self::Clipboard {
                request_id,
                direction,
                text,
            } => Value::Map(vec![
                ks("kind", "clipboard"),
                ku("request_id", *request_id),
                ks("direction", direction),
                ks("text", text),
            ]),
            Self::ResetPrefix { .. }
            | Self::ResetMacPrefix { .. }
            | Self::ResetAndroidProfile { .. }
            | Self::ResetIosPrefix { .. } => super::app_domain_ios::reset_cmd_to_value(self),
        }
    }
}

/// Broker-owned App-Domain configuration, live VM telemetry, catalog, and command queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppDomainState {
    pub config: AppDomainConfig,
    pub linux_running: bool,
    pub windows_running: bool,
    pub vm_pid: u64,
    pub distro: String,
    pub kernel_ver: String,
    pub wayland_ready: bool,
    pub firefox_available: bool,
    pub wine_available: bool,
    pub home_mounted: bool,
    pub bundle_present: bool,
    pub apps: Vec<GuestAppEntry>,
    pub procs: Vec<GuestProcEntry>,
    pub clipboard_text: String,
    pub clipboard_direction: String,
    pub clipboard_seq: u64,
    pub pending: Vec<PendingAppCommand>,
    pub next_request_id: u64,
    pub wine: super::app_domain_wine::WineDomainMeta,
    pub mac: super::app_domain_mac::MacDomainMeta,
    pub android: super::app_domain_android::AndroidDomainMeta,
    pub ios: super::app_domain_ios::IosDomainMeta,
}

impl AppDomainState {
    pub(crate) fn new() -> Self {
        Self {
            config: AppDomainConfig::default(),
            linux_running: false,
            windows_running: false,
            vm_pid: 0,
            distro: String::new(),
            kernel_ver: String::new(),
            wayland_ready: false,
            firefox_available: false,
            wine_available: false,
            home_mounted: false,
            bundle_present: false,
            apps: Vec::new(),
            procs: Vec::new(),
            clipboard_text: String::new(),
            clipboard_direction: String::from("host_to_guest"),
            clipboard_seq: 0,
            pending: Vec::new(),
            next_request_id: 1,
            wine: super::app_domain_wine::WineDomainMeta::default(),
            mac: super::app_domain_mac::MacDomainMeta::default(),
            android: super::app_domain_android::AndroidDomainMeta::default(),
            ios: super::app_domain_ios::IosDomainMeta::default(),
        }
    }

    pub(crate) fn effective_browser(&self) -> &'static str {
        match self.config.default_browser {
            DefaultBrowser::BrowserTab => "browser-tab",
            DefaultBrowser::Auto | DefaultBrowser::Firefox => {
                if self.linux_running && self.firefox_available {
                    "firefox"
                } else {
                    "browser-tab"
                }
            }
        }
    }

    pub(crate) fn running_proc_count(&self) -> u64 {
        self.procs.iter().filter(|p| p.state == "running").count() as u64
    }

    pub(super) fn alloc_request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        id
    }
}

pub(super) fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

pub(super) fn ks(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}

pub(super) fn kb(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}

pub(super) fn ku(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}

pub(super) fn invalid(detail: &'static str) -> ExecFailure {
    ExecFailure::with_detail(RBusError::Invalid, detail)
}

pub(super) fn full(detail: &'static str) -> ExecFailure {
    ExecFailure::with_detail(RBusError::Full, detail)
}

pub(super) fn ok_apps(payload: Value) -> Result<ExecSuccess, ExecFailure> {
    Ok((None, payload, String::from(APPS_RESOURCE)))
}

fn act(n: &str, d: &str, m: ActionMask, ps: &[(&str, ParamType, bool, &str)]) -> ActionDesc {
    ActionDesc {
        name: String::from(n),
        description: String::from(d),
        required_action: m,
        params: ps
            .iter()
            .map(|&(pn, kind, required, pd)| ParamDesc {
                name: String::from(pn),
                kind,
                required,
                description: String::from(pd),
            })
            .collect(),
    }
}

/// Builds the first-party `"apps"` RBus service schema descriptor.
pub(super) fn apps_service_desc() -> ServiceDesc {
    use ActionMask as M;
    use ParamType::{Bool, Str, U64};
    let none: &[(&str, ParamType, bool, &str)] = &[];
    ServiceDesc {
        name: String::from("apps"),
        version: String::from("0.1.0"),
        description: String::from(
            "Isolated Linux/Windows App-Domain VM status, catalog, launch, clipboard, and config",
        ),
        actions: vec![
            act(
                "status",
                "Query App-Domain VM telemetry and config",
                M::READ,
                none,
            ),
            act(
                "list",
                "List discovered guest apps and live procs as TSV",
                M::READ,
                &[("domain", Str, false, "linux|windows|all (default all)")],
            ),
            act(
                "launch",
                "Validate and queue an App-Domain app launch request",
                M::WRITE,
                &[
                    ("app_id", Str, true, "App ID (alphanumeric/._-, max 64B)"),
                    ("url", Str, false, "http://, https://, about:, or /home/"),
                    ("args", Str, false, "Validated CLI args (no shell chars)"),
                    ("domain", Str, false, "linux (default) or windows"),
                ],
            ),
            act(
                "stop",
                "Queue stop/kill for a tracked guest application PID",
                M::WRITE,
                &[
                    ("pid", U64, true, "Tracked running guest PID"),
                    ("force", Bool, false, "Use SIGKILL instead of SIGTERM"),
                ],
            ),
            act(
                "clipboard",
                "Sync bounded UTF-8 clipboard text (max 64 KiB)",
                M::WRITE,
                &[
                    ("text", Str, true, "UTF-8 clipboard text (<= 65536 bytes)"),
                    ("direction", Str, false, "host_to_guest|guest_to_host"),
                ],
            ),
            act(
                "set_config",
                "Admin: persist /etc/sys/app-domains.cfg policy",
                M::ADMIN,
                &[
                    ("default_browser", Str, false, "auto|firefox|browser-tab"),
                    ("linux_enabled", Bool, false, "Enable Linux App-Domain"),
                    ("windows_enabled", Bool, false, "Enable Windows App-Domain"),
                    ("ram_mib", U64, false, "VM RAM MiB (clamped 256..=4096)"),
                ],
            ),
            act(
                "set_state",
                "Admin: push VM telemetry/catalog and drain command queue",
                M::ADMIN,
                &[
                    ("linux_running", Bool, false, "Linux VM running flag"),
                    ("windows_running", Bool, false, "Windows VM running flag"),
                    ("vm_pid", U64, false, "Host VMM PID"),
                    ("distro", Str, false, "Guest Linux distro name"),
                    ("kernel_ver", Str, false, "Guest kernel version"),
                    ("wayland_ready", Bool, false, "Wayland bridge ready"),
                    ("firefox_available", Bool, false, "Firefox binary present"),
                    ("wine_available", Bool, false, "Wine binary present"),
                    ("home_mounted", Bool, false, "virtio-fs /home mounted"),
                    ("bundle_present", Bool, false, "Offline bundle present"),
                    ("apps_tsv", Str, false, "Discovered desktop apps TSV"),
                    ("procs_tsv", Str, false, "Live guest processes TSV"),
                    ("clipboard_text", Str, false, "Guest clipboard text"),
                ],
            ),
        ],
    }
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

pub(super) fn opt_bool(req: &CallRequest, key: &str) -> Result<Option<bool>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid("invalid_bool_arg")),
    }
}

pub(super) fn opt_u64(req: &CallRequest, key: &str) -> Result<Option<u64>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(v)) => Ok(Some(*v)),
        Some(_) => Err(invalid("invalid_u64_arg")),
    }
}

pub(super) fn opt_str<'a>(req: &'a CallRequest, key: &str) -> Result<Option<&'a str>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(invalid("invalid_str_arg")),
    }
}

pub(super) fn sanitize_tsv_cell(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if matches!(ch, '\t' | '\r' | '\n') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    String::from(out.trim())
}

/// Validates an App-Domain `app_id`: non-empty, `<= 64` bytes, ASCII alphanumeric/`._-`, no `..`.
pub(crate) fn validate_app_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_APP_ID_BYTES
        && !raw.contains("..")
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates an optional App-Domain launch URL (`http://`, `https://`, `about:`, or safe `/home/`).
pub(crate) fn validate_launch_url(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    if raw.len() > MAX_URL_BYTES || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    raw.starts_with("http://")
        || raw.starts_with("https://")
        || raw.starts_with("about:")
        || (raw.starts_with("/home/") && !raw.contains("..") && !raw.contains('\\'))
}

/// Validates optional CLI launch arguments (no control chars or shell metacharacters).
pub(crate) fn validate_launch_args(raw: &str) -> bool {
    raw.len() <= MAX_ARGS_BYTES
        && !raw.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b';' | b'|' | b'&' | b'`' | b'$' | b'<' | b'>' | b'(' | b')'
                )
        })
}

pub(super) fn parse_apps_tsv(tsv: &str) -> Vec<GuestAppEntry> {
    let mut apps = Vec::new();
    for line in tsv.lines() {
        if apps.len() >= MAX_CATALOG_APPS || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 {
            continue;
        }
        let id = sanitize_tsv_cell(cols[0], MAX_APP_ID_BYTES);
        let name = sanitize_tsv_cell(cols[1], 128);
        let exec = sanitize_tsv_cell(cols[2], 256);
        if !validate_app_id(&id) || name.is_empty() || exec.is_empty() {
            continue;
        }
        let (domain, icon, categories) = if cols.len() >= 6 {
            let dom = super::app_domain_mac::normalize_tsv_domain(cols[3]);
            (
                String::from(dom),
                sanitize_tsv_cell(cols[4], 128),
                sanitize_tsv_cell(cols[5], 128),
            )
        } else {
            (
                String::from("linux"),
                cols.get(3)
                    .map_or_else(String::new, |s| sanitize_tsv_cell(s, 128)),
                cols.get(4)
                    .map_or_else(String::new, |s| sanitize_tsv_cell(s, 128)),
            )
        };
        apps.push(GuestAppEntry {
            id,
            name,
            exec,
            domain,
            icon,
            categories,
        });
    }
    apps
}

pub(super) fn parse_procs_tsv(tsv: &str) -> Vec<GuestProcEntry> {
    let mut procs = Vec::new();
    for line in tsv.lines() {
        if procs.len() >= MAX_GUEST_PROCS || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 {
            continue;
        }
        let Ok(pid) = cols[0].trim().parse::<u64>() else {
            continue;
        };
        let app_id = sanitize_tsv_cell(cols[1], MAX_APP_ID_BYTES);
        if pid <= 1 || !validate_app_id(&app_id) {
            continue;
        }
        let (domain, raw_state) = if cols.len() >= 4
            && matches!(
                cols[2].trim(),
                "linux" | "windows" | "macos" | "android" | "ios"
            ) {
            (cols[2].trim(), cols[3].trim())
        } else {
            ("linux", cols[2].trim())
        };
        let state = if raw_state == "exited" {
            "exited"
        } else {
            "running"
        };
        procs.push(GuestProcEntry {
            pid,
            app_id,
            domain: String::from(domain),
            state: String::from(state),
        });
    }
    procs
}
