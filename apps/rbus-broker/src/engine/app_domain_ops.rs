// SPDX-License-Identifier: Apache-2.0
//! First-party `apps` (`service:apps`) RBus domain service and `/etc/sys/app-domains.cfg`
//! persistence for RusticOS Linux/Windows App-Domain VMs (`M101`).
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, ServiceDesc, Value,
};
use rustic_sdk::vfs::VfsError;

use super::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error, require_str_arg,
};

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

const APPS_RESOURCE: &str = "service:apps";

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
}

impl PendingAppCommand {
    fn to_value(&self) -> Value {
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
            Self::ResetPrefix { request_id, prefix } => {
                super::app_domain_wine::reset_prefix_cmd_value(*request_id, prefix)
            }
            Self::ResetMacPrefix { request_id, prefix } => {
                super::app_domain_mac::reset_mac_prefix_cmd_value(*request_id, prefix)
            }
            Self::ResetAndroidProfile {
                request_id,
                profile,
            } => super::app_domain_android::reset_android_profile_cmd_value(*request_id, profile),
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

fn kv(k: &str, v: Value) -> (String, Value) {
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

fn opt_u64(req: &CallRequest, key: &str) -> Result<Option<u64>, ExecFailure> {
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

fn parse_apps_tsv(tsv: &str) -> Vec<GuestAppEntry> {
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

fn parse_procs_tsv(tsv: &str) -> Vec<GuestProcEntry> {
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
            && matches!(cols[2].trim(), "linux" | "windows" | "macos" | "android")
        {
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

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_app_domain_action(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        match req.action.as_str() {
            "status" => self.exec_apps_status(),
            "list" => self.exec_apps_list(req),
            "launch" => self.exec_apps_launch(req),
            "stop" => self.exec_apps_stop(req),
            "clipboard" => self.exec_apps_clipboard(req),
            "set_config" => self.exec_apps_set_config(req),
            "set_state" => self.exec_apps_set_state(req),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        }
    }

    fn load_app_domain_config(&mut self) {
        if let Ok(bytes) = self.fs.read_file(APP_DOMAINS_CONFIG_PATH) {
            self.app_domain.config = AppDomainConfig::parse_bytes(&bytes);
            super::app_domain_android::load_config_ext(&mut self.app_domain, &bytes);
        }
    }

    fn ensure_sys_config_dir(&mut self) -> Result<(), ExecFailure> {
        for dir in ["/etc", "/etc/sys"] {
            match self.fs.mkdir(dir) {
                Ok(_) | Err(VfsError::AlreadyExists) => {}
                Err(err) => {
                    return Err(ExecFailure::with_detail(map_vfs_error(err), "mkdir_failed"));
                }
            }
        }
        Ok(())
    }

    fn exec_apps_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.load_app_domain_config();
        let st = &self.app_domain;
        let mut fields = vec![
            kb("linux_running", st.linux_running),
            kb("windows_running", st.windows_running),
            ku("vm_pid", st.vm_pid),
            ks("distro", &st.distro),
            ks("kernel_ver", &st.kernel_ver),
            kb("wayland_ready", st.wayland_ready),
            kb("firefox_available", st.firefox_available),
            kb("wine_available", st.wine_available),
            kb("home_mounted", st.home_mounted),
            kb("bundle_present", st.bundle_present),
            ks("default_browser", st.config.default_browser.as_str()),
            ks("effective_browser", st.effective_browser()),
            ku("installed_count", st.apps.len() as u64),
            ku("running_count", st.running_proc_count()),
            ks("config_path", APP_DOMAINS_CONFIG_PATH),
            kb("linux_enabled", st.config.linux_enabled),
            kb("windows_enabled", st.config.windows_enabled),
            ku("ram_mib", st.config.ram_mib),
            ku("pending_count", st.pending.len() as u64),
        ];
        super::app_domain_android::append_all_ext_status(&mut fields, st);
        ok_apps(Value::Map(fields))
    }

    fn exec_apps_list(&self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let domain = super::app_domain_android::parse_list_domain(opt_str(req, "domain")?)?;

        let mut apps_tsv = String::new();
        let mut app_count = 0u64;
        for a in &self.app_domain.apps {
            if domain == "all" || a.domain == domain {
                apps_tsv.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\n",
                    a.id, a.name, a.exec, a.domain, a.icon, a.categories
                ));
                app_count += 1;
            }
        }

        let mut procs_tsv = String::new();
        let mut proc_count = 0u64;
        for p in &self.app_domain.procs {
            if domain == "all" || p.domain == domain {
                procs_tsv.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    p.pid, p.app_id, p.domain, p.state
                ));
                proc_count += 1;
            }
        }

        ok_apps(Value::Map(vec![
            ks("domain", domain),
            ku("count", app_count),
            ks("apps", &apps_tsv),
            ku("proc_count", proc_count),
            ks("procs", &procs_tsv),
        ]))
    }

    fn exec_apps_launch(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let app_id = require_str_arg(req, "app_id")?;
        if !validate_app_id(app_id) {
            return Err(invalid("invalid_app_id"));
        }
        let domain = super::app_domain_android::parse_launch_domain(opt_str(req, "domain")?)?;
        let url = opt_str(req, "url")?.unwrap_or("");
        if !validate_launch_url(url) {
            return Err(invalid("invalid_url"));
        }
        let args = opt_str(req, "args")?.unwrap_or("");
        if !validate_launch_args(args) {
            return Err(invalid("invalid_args"));
        }
        let prefix = super::app_domain_android::parse_opt_launch_prefix(domain, req)?;
        if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
            return Err(full("launch_queue_full"));
        }

        let request_id = self.app_domain.alloc_request_id();
        self.app_domain.pending.push(PendingAppCommand::Launch {
            request_id,
            app_id: String::from(app_id),
            url: String::from(url),
            args: String::from(args),
            domain: String::from(domain),
            prefix: prefix.clone(),
        });
        ok_apps(Value::Map(vec![
            kb("ok", true),
            kb("queued", true),
            ku("request_id", request_id),
            ks("app_id", app_id),
            ks("domain", domain),
            ks("prefix", &prefix),
        ]))
    }

    fn exec_apps_stop(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let pid = match req.arg("pid") {
            Some(Value::U64(p)) if *p >= 2 && *p <= u64::from(u32::MAX) => *p,
            _ => return Err(invalid("invalid_pid")),
        };
        let force = opt_bool(req, "force")?.unwrap_or(false);
        let tracked = self
            .app_domain
            .procs
            .iter()
            .any(|p| p.pid == pid && p.state == "running");
        if !tracked {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "untracked_guest_pid",
            ));
        }
        if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
            return Err(full("command_queue_full"));
        }

        let request_id = self.app_domain.alloc_request_id();
        self.app_domain.pending.push(PendingAppCommand::Stop {
            request_id,
            pid,
            force,
        });
        ok_apps(Value::Map(vec![
            kb("ok", true),
            kb("queued", true),
            ku("request_id", request_id),
            ku("pid", pid),
            kb("force", force),
        ]))
    }

    fn exec_apps_clipboard(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let Some(Value::Str(text)) = req.arg("text") else {
            return Err(invalid("missing_clipboard_text"));
        };
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err(invalid("clipboard_too_large"));
        }
        let direction = match opt_str(req, "direction")? {
            None | Some("") | Some("host_to_guest") => "host_to_guest",
            Some("guest_to_host") => "guest_to_host",
            Some(_) => return Err(invalid("invalid_direction")),
        };

        self.app_domain.clipboard_text = text.clone();
        self.app_domain.clipboard_direction = String::from(direction);
        self.app_domain.clipboard_seq = self.app_domain.clipboard_seq.saturating_add(1);
        let seq = self.app_domain.clipboard_seq;

        if direction == "host_to_guest" {
            let mut coalesced = false;
            for cmd in &mut self.app_domain.pending {
                if let PendingAppCommand::Clipboard {
                    direction: d,
                    text: t,
                    ..
                } = cmd
                {
                    *d = String::from(direction);
                    *t = text.clone();
                    coalesced = true;
                    break;
                }
            }
            if !coalesced {
                if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
                    return Err(full("command_queue_full"));
                }
                let request_id = self.app_domain.alloc_request_id();
                self.app_domain.pending.push(PendingAppCommand::Clipboard {
                    request_id,
                    direction: String::from(direction),
                    text: text.clone(),
                });
            }
        }
        ok_apps(Value::Map(vec![
            kb("ok", true),
            ku("bytes", text.len() as u64),
            ks("direction", direction),
            ku("seq", seq),
        ]))
    }

    fn exec_apps_set_config(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        self.load_app_domain_config();
        let mut next = self.app_domain.config.clone();

        if let Some(raw_browser) = opt_str(req, "default_browser")? {
            next.default_browser = DefaultBrowser::parse(raw_browser)
                .ok_or_else(|| invalid("invalid_default_browser"))?;
        }
        if let Some(en) = opt_bool(req, "linux_enabled")? {
            next.linux_enabled = en;
        }
        if let Some(en) = opt_bool(req, "windows_enabled")? {
            next.windows_enabled = en;
        }
        if let Some(ram) = opt_u64(req, "ram_mib")? {
            next.ram_mib = ram.clamp(MIN_RAM_MIB, MAX_RAM_MIB);
        }

        let (mac_en, android_en) =
            super::app_domain_android::next_ext_enabled(&self.app_domain, req)?;

        self.ensure_sys_config_dir()?;
        let serialized =
            super::app_domain_android::append_serialized_ext(next.serialize(), mac_en, android_en);
        self.fs
            .write_file(APP_DOMAINS_CONFIG_PATH, serialized.as_bytes(), false)
            .map_err(ExecFailure::from_vfs)?;
        self.app_domain.config = next.clone();
        self.app_domain.mac.macos_enabled = mac_en;
        self.app_domain.android.android_enabled = android_en;

        ok_apps(Value::Map(vec![
            kb("ok", true),
            ks("config_path", APP_DOMAINS_CONFIG_PATH),
            ks("default_browser", next.default_browser.as_str()),
            kb("linux_enabled", next.linux_enabled),
            kb("windows_enabled", next.windows_enabled),
            kb("macos_enabled", mac_en),
            kb("android_enabled", android_en),
            ku("ram_mib", next.ram_mib),
        ]))
    }

    fn exec_apps_set_state(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        if let Some(v) = opt_bool(req, "linux_running")? {
            self.app_domain.linux_running = v;
        }
        if let Some(v) = opt_bool(req, "windows_running")? {
            self.app_domain.windows_running = v;
        }
        if let Some(v) = opt_u64(req, "vm_pid")? {
            self.app_domain.vm_pid = v;
        }
        if let Some(v) = opt_str(req, "distro")? {
            self.app_domain.distro = sanitize_tsv_cell(v, 64);
        }
        if let Some(v) = opt_str(req, "kernel_ver")? {
            self.app_domain.kernel_ver = sanitize_tsv_cell(v, 128);
        }
        if let Some(v) = opt_bool(req, "wayland_ready")? {
            self.app_domain.wayland_ready = v;
        }
        if let Some(v) = opt_bool(req, "firefox_available")? {
            self.app_domain.firefox_available = v;
        }
        if let Some(v) = opt_bool(req, "wine_available")? {
            self.app_domain.wine_available = v;
        }
        if let Some(v) = opt_bool(req, "home_mounted")? {
            self.app_domain.home_mounted = v;
        }
        if let Some(v) = opt_bool(req, "bundle_present")? {
            self.app_domain.bundle_present = v;
        }
        if let Some(tsv) = opt_str(req, "apps_tsv")? {
            self.app_domain.apps = parse_apps_tsv(tsv);
        }
        if let Some(tsv) = opt_str(req, "procs_tsv")? {
            self.app_domain.procs = parse_procs_tsv(tsv);
        }
        if let Some(clip) = opt_str(req, "clipboard_text")? {
            if clip.len() > MAX_CLIPBOARD_BYTES {
                return Err(invalid("clipboard_too_large"));
            }
            self.app_domain.clipboard_text = String::from(clip);
            self.app_domain.clipboard_direction = String::from("guest_to_host");
            self.app_domain.clipboard_seq = self.app_domain.clipboard_seq.saturating_add(1);
        }
        super::app_domain_android::apply_set_state_ext(&mut self.app_domain, req)?;

        let drained: Vec<Value> = self
            .app_domain
            .pending
            .drain(..)
            .map(|cmd| cmd.to_value())
            .collect();
        let pending_count = drained.len() as u64;

        ok_apps(Value::Map(vec![
            kb("ok", true),
            ku("installed_count", self.app_domain.apps.len() as u64),
            ku("running_count", self.app_domain.running_proc_count()),
            ku("pending_count", pending_count),
            kv("pending_commands", Value::List(drained)),
            ks("clipboard_text", &self.app_domain.clipboard_text),
            ku("clipboard_seq", self.app_domain.clipboard_seq),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }

    const ADMIN: CallerContext = ctx(1, true);
    const READER: CallerContext = ctx(41, false);
    const WRITER: CallerContext = ctx(42, false);
    const DELEGATED_ADMIN: CallerContext = ctx(43, false);
    const UNGRANTED: CallerContext = ctx(44, false);

    fn call(
        engine: &mut BrokerEngine<MockFs>,
        caller: CallerContext,
        action: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> CallResponse {
        let req = CallRequest {
            service: String::from("apps"),
            action: String::from(action),
            resource: String::from(APPS_RESOURCE),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        engine.handle_call(caller, &req, tick)
    }

    fn grant_apps(
        engine: &mut BrokerEngine<MockFs>,
        subject: SubjectId,
        actions: ActionMask,
        tick: u64,
    ) {
        let payload = GrantIssuePayload {
            subject,
            scope: ResourceScope::Service(String::from("apps")),
            actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(10_000),
            snapshot_name: None,
        };
        engine.handle_grant_issue(ADMIN, payload, tick).unwrap();
    }

    #[test]
    fn apps_status_defaults_and_config_persistence_roundtrip() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let st = call(&mut engine, ADMIN, "status", vec![], 1);
        assert_eq!(st.status, Ok(()));
        assert_eq!(st.payload.get("linux_running"), Some(&Value::Bool(false)));
        assert_eq!(st.payload.get("windows_running"), Some(&Value::Bool(false)));
        assert_eq!(st.payload.get("vm_pid"), Some(&Value::U64(0)));
        assert_eq!(
            st.payload.get("default_browser").and_then(Value::as_str),
            Some("auto")
        );
        assert_eq!(
            st.payload.get("effective_browser").and_then(Value::as_str),
            Some("browser-tab")
        );
        assert_eq!(
            st.payload.get("config_path").and_then(Value::as_str),
            Some(APP_DOMAINS_CONFIG_PATH)
        );
        assert_eq!(st.payload.get("ram_mib"), Some(&Value::U64(1024)));

        // Clamp ram_mib below 256 -> 256, above 4096 -> 4096.
        let low = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![
                ks("default_browser", "firefox"),
                kb("linux_enabled", true),
                kb("windows_enabled", true),
                ku("ram_mib", 64),
            ],
            2,
        );
        assert_eq!(low.status, Ok(()));
        assert_eq!(low.payload.get("ram_mib"), Some(&Value::U64(256)));

        let high = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![ku("ram_mib", 16384)],
            3,
        );
        assert_eq!(high.status, Ok(()));
        assert_eq!(high.payload.get("ram_mib"), Some(&Value::U64(4096)));

        let persisted = engine
            .fs()
            .files
            .get(APP_DOMAINS_CONFIG_PATH)
            .unwrap()
            .clone();
        let text = core::str::from_utf8(&persisted).unwrap();
        assert!(text.contains("default_browser=firefox\n"));
        assert!(text.contains("windows_enabled=1\n"));
        assert!(text.contains("ram_mib=4096\n"));

        // Fresh broker reloads persisted config.
        let mut fs2 = MockFs::new();
        fs2.seed_file(APP_DOMAINS_CONFIG_PATH, &persisted);
        let mut engine2 = BrokerEngine::new(fs2);
        let st2 = call(&mut engine2, ADMIN, "status", vec![], 1);
        assert_eq!(
            st2.payload.get("default_browser").and_then(Value::as_str),
            Some("firefox")
        );
        assert_eq!(st2.payload.get("windows_enabled"), Some(&Value::Bool(true)));
        assert_eq!(st2.payload.get("ram_mib"), Some(&Value::U64(4096)));

        let bad = call(
            &mut engine2,
            ADMIN,
            "set_config",
            vec![ks("default_browser", "chrome")],
            2,
        );
        assert_eq!(bad.status, Err(RBusError::Invalid));

        // Corrupt UTF-8 falls back cleanly to defaults.
        let mut fs3 = MockFs::new();
        fs3.seed_file(APP_DOMAINS_CONFIG_PATH, &[0xFF, 0xFE, 0xFD]);
        let mut engine3 = BrokerEngine::new(fs3);
        let st3 = call(&mut engine3, ADMIN, "status", vec![], 1);
        assert_eq!(
            st3.payload.get("default_browser").and_then(Value::as_str),
            Some("auto")
        );
        assert_eq!(st3.payload.get("ram_mib"), Some(&Value::U64(1024)));
    }

    #[test]
    fn apps_launch_validation_injection_rejection_and_queue_cap() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let long_id = "a".repeat(65);
        for bad_id in ["../etc/passwd", "firefox;id", "app space", "a/b", &long_id] {
            let r = call(&mut engine, ADMIN, "launch", vec![ks("app_id", bad_id)], 1);
            assert_eq!(r.status, Err(RBusError::Invalid), "reject id `{bad_id}`");
        }
        for bad_url in [
            "javascript:alert(1)",
            "file:///etc/shadow",
            "/etc/passwd",
            "/home/joe/../../etc/shadow",
            "https://example.com/\nevil",
        ] {
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "firefox"), ks("url", bad_url)],
                2,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject url `{bad_url}`");
        }
        for bad_args in ["--url foo;rm -rf /", "$(whoami)", "a | b", "a `id`"] {
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "firefox"), ks("args", bad_args)],
                3,
            );
            assert_eq!(
                r.status,
                Err(RBusError::Invalid),
                "reject args `{bad_args}`"
            );
        }
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "ff"), ks("domain", "bsd")],
                4
            )
            .status,
            Err(RBusError::Invalid)
        );

        for i in 1..=MAX_PENDING_COMMANDS {
            let url = match i % 4 {
                0 => "https://rusticos.dev/docs?a=1&b=2",
                1 => "http://localhost:8080/",
                2 => "about:blank",
                _ => "/home/joe/notes.html",
            };
            let dom = if i == 16 { "windows" } else { "linux" };
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![
                    ks("app_id", &format!("app-{i}")),
                    ks("url", url),
                    ks("args", "--new-window"),
                    ks("domain", dom),
                ],
                10 + i as u64,
            );
            assert_eq!(r.status, Ok(()));
            assert_eq!(r.payload.get("queued"), Some(&Value::Bool(true)));
            assert_eq!(r.payload.get("request_id"), Some(&Value::U64(i as u64)));
        }
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "overflow")],
                30
            )
            .status,
            Err(RBusError::Full)
        );
    }

    #[test]
    fn apps_set_state_list_stop_and_command_queue_drain() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let apps_tsv = "firefox\tMozilla Firefox\t/usr/bin/firefox\tlinux\tfirefox\tNetwork;\n\
                        notepad\tNotepad\tC:\\notepad.exe\twindows\tnotepad\tUtility;\n";
        let procs_tsv =
            "105\tfirefox\tlinux\trunning\n210\tnotepad\twindows\trunning\n300\told\texited\t0\n";

        let push = call(
            &mut engine,
            ADMIN,
            "set_state",
            vec![
                kb("linux_running", true),
                kb("windows_running", true),
                ku("vm_pid", 77),
                ks("distro", "alpine"),
                ks("kernel_ver", "6.12.24-app"),
                kb("wayland_ready", true),
                kb("firefox_available", true),
                kb("wine_available", true),
                kb("home_mounted", true),
                kb("bundle_present", true),
                ks("apps_tsv", apps_tsv),
                ks("procs_tsv", procs_tsv),
            ],
            1,
        );
        assert_eq!(push.status, Ok(()));
        assert_eq!(push.payload.get("installed_count"), Some(&Value::U64(2)));
        assert_eq!(push.payload.get("running_count"), Some(&Value::U64(2)));

        let st = call(&mut engine, ADMIN, "status", vec![], 2);
        assert_eq!(
            st.payload.get("effective_browser").and_then(Value::as_str),
            Some("firefox")
        );
        assert_eq!(st.payload.get("vm_pid"), Some(&Value::U64(77)));

        let _ = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![ks("default_browser", "browser-tab")],
            3,
        );
        let st_bt = call(&mut engine, ADMIN, "status", vec![], 4);
        assert_eq!(
            st_bt
                .payload
                .get("effective_browser")
                .and_then(Value::as_str),
            Some("browser-tab")
        );

        let list_all = call(&mut engine, ADMIN, "list", vec![], 5);
        assert_eq!(list_all.payload.get("count"), Some(&Value::U64(2)));
        let list_win = call(&mut engine, ADMIN, "list", vec![ks("domain", "windows")], 6);
        assert_eq!(list_win.payload.get("count"), Some(&Value::U64(1)));
        assert!(
            list_win
                .payload
                .get("apps")
                .and_then(Value::as_str)
                .unwrap()
                .contains("notepad\t")
        );
        assert_eq!(
            list_win.payload.get("procs").and_then(Value::as_str),
            Some("210\tnotepad\twindows\trunning\n")
        );

        // Stop rejects PID 1, untracked PID 999, and exited PID 300.
        assert_eq!(
            call(&mut engine, ADMIN, "stop", vec![ku("pid", 1)], 7).status,
            Err(RBusError::Invalid)
        );
        assert_eq!(
            call(&mut engine, ADMIN, "stop", vec![ku("pid", 999)], 8).status,
            Err(RBusError::NotFound)
        );
        assert_eq!(
            call(&mut engine, ADMIN, "stop", vec![ku("pid", 300)], 9).status,
            Err(RBusError::NotFound)
        );

        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "firefox"), ks("url", "https://rusticos.dev")],
                10
            )
            .status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "stop",
                vec![ku("pid", 105), kb("force", true)],
                11
            )
            .status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "clipboard",
                vec![ks("text", "copied text")],
                12
            )
            .status,
            Ok(())
        );

        let drain1 = call(&mut engine, ADMIN, "set_state", vec![], 13);
        assert_eq!(drain1.payload.get("pending_count"), Some(&Value::U64(3)));
        let Some(Value::List(cmds)) = drain1.payload.get("pending_commands") else {
            panic!("expected pending_commands list");
        };
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].get("kind").and_then(Value::as_str), Some("launch"));
        assert_eq!(cmds[1].get("kind").and_then(Value::as_str), Some("stop"));
        assert_eq!(cmds[1].get("force"), Some(&Value::Bool(true)));
        assert_eq!(
            cmds[2].get("kind").and_then(Value::as_str),
            Some("clipboard")
        );
        assert_eq!(
            cmds[2].get("text").and_then(Value::as_str),
            Some("copied text")
        );

        let drain2 = call(&mut engine, ADMIN, "set_state", vec![], 14);
        assert_eq!(drain2.payload.get("pending_count"), Some(&Value::U64(0)));
    }

    #[test]
    fn apps_clipboard_bounded_64kib_and_coalescing() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let ok_max = call(
            &mut engine,
            ADMIN,
            "clipboard",
            vec![ks("text", &"x".repeat(MAX_CLIPBOARD_BYTES))],
            1,
        );
        assert_eq!(ok_max.status, Ok(()));
        assert_eq!(
            ok_max.payload.get("bytes"),
            Some(&Value::U64(MAX_CLIPBOARD_BYTES as u64))
        );

        let too_big = call(
            &mut engine,
            ADMIN,
            "clipboard",
            vec![ks("text", &"x".repeat(MAX_CLIPBOARD_BYTES + 1))],
            2,
        );
        assert_eq!(too_big.status, Err(RBusError::Invalid));

        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "clipboard",
                vec![ks("text", "latest")],
                3
            )
            .status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "clipboard",
                vec![ks("text", "hi"), ks("direction", "sideways")],
                4
            )
            .status,
            Err(RBusError::Invalid)
        );
        let drained = call(&mut engine, ADMIN, "set_state", vec![], 5);
        assert_eq!(drained.payload.get("pending_count"), Some(&Value::U64(1)));
        assert_eq!(
            drained
                .payload
                .get("clipboard_text")
                .and_then(Value::as_str),
            Some("latest")
        );
    }

    #[test]
    fn apps_rbac_enforces_read_write_and_admin_boundaries() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_apps(&mut engine, READER.subject, ActionMask::READ, 1);
        grant_apps(
            &mut engine,
            WRITER.subject,
            ActionMask::READ | ActionMask::WRITE,
            2,
        );
        grant_apps(
            &mut engine,
            DELEGATED_ADMIN.subject,
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            3,
        );

        let st = |eng: &mut BrokerEngine<MockFs>, c, a, args, t| call(eng, c, a, args, t).status;
        let ff = || vec![ks("app_id", "firefox")];
        assert_eq!(
            st(&mut engine, UNGRANTED, "status", vec![], 4),
            Err(RBusError::Denied)
        );
        assert_eq!(st(&mut engine, READER, "status", vec![], 5), Ok(()));
        assert_eq!(st(&mut engine, READER, "list", vec![], 6), Ok(()));
        assert_eq!(
            st(&mut engine, READER, "launch", ff(), 7),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, READER, "clipboard", vec![ks("text", "hi")], 8),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, READER, "set_config", vec![], 9),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, READER, "set_state", vec![], 10),
            Err(RBusError::Denied)
        );
        assert_eq!(st(&mut engine, WRITER, "launch", ff(), 11), Ok(()));
        assert_eq!(
            st(
                &mut engine,
                WRITER,
                "clipboard",
                vec![ks("text", "hello")],
                12
            ),
            Ok(())
        );
        assert_eq!(
            st(&mut engine, WRITER, "set_config", vec![], 13),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, WRITER, "set_state", vec![], 14),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(
                &mut engine,
                DELEGATED_ADMIN,
                "set_config",
                vec![ku("ram_mib", 2048)],
                15
            ),
            Ok(())
        );
        assert_eq!(
            st(&mut engine, DELEGATED_ADMIN, "set_state", vec![], 16),
            Ok(())
        );
    }
}
