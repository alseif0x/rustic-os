// SPDX-License-Identifier: Apache-2.0
//! Non-blocking tick-driven background OTA state machine (`pkg.ota_start`, `pkg.ota_poll`,
//! `pkg.ota_cancel`) for `rbus-broker`.
//!
//! Each `step_ota_async` invocation performs at most one bounded downstream poll or
//! stage transition so `sshd`, `compositor`, `settings`, `desktop-term`, and `store`
//! stay responsive during multi-megabyte `.rpkg` OTA downloads.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::HttpMethod;
use rustic_pkg::{Package, PkgFs, RepoEntry, SlotId, validate_pkg_name};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};
use rustic_sdk::vfs::FileKind;

use super::net_ops::{TargetIp, parse_target_ip, perform_dual_stack_https};
use super::ota_ops::{
    DEFAULT_OTA_INDEX_PATH, DEFAULT_OTA_PKG_NAME, DEFAULT_OTA_PORT, MAX_EMPTY_STREAM_POLLS,
    MAX_OTA_DOWNLOAD_BYTES, optional_port_arg, validate_package_kernel,
};
use super::pkg_ops::{BrokerPkgFs, map_pkg_error};
use super::*;

/// Lifecycle state of the broker's single background OTA job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum OtaJobState {
    #[default]
    Idle,
    Downloading,
    Verifying,
    Installing,
    Done,
    Failed,
    Cancelled,
}

impl OtaJobState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Downloading => "downloading",
            Self::Verifying => "verifying",
            Self::Installing => "installing",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn is_running(self) -> bool {
        matches!(self, Self::Downloading | Self::Verifying | Self::Installing)
    }

    pub const fn is_done(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }
}

#[derive(Clone, Debug)]
enum OtaDownloadMode {
    Streaming {
        stream_id: u64,
        http_status: u16,
        headers_ready: bool,
        empty_polls: usize,
    },
    FallbackFetch {
        host: String,
        ip: Option<TargetIp>,
        port: u16,
        path: String,
    },
}

#[derive(Clone, Debug, Default)]
enum OtaSource {
    #[default]
    None,
    LocalPath(String),
    Https {
        entry: RepoEntry,
        mode: OtaDownloadMode,
    },
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OtaSlotSnapshot {
    pub(crate) active_slot: String,
    pub(crate) boot_active_slot: String,
    pub(crate) boot_pending_slot: String,
    pub(crate) os_version: String,
}

/// Snapshot of the active or most recent background OTA job owned by [`BrokerEngine`].
#[derive(Clone, Debug, Default)]
pub(crate) struct OtaAsyncState {
    next_job_id: u64,
    pub(crate) job_id: u64,
    pub(crate) state: OtaJobState,
    pub(crate) pkg_name: String,
    pub(crate) target_version: String,
    pub(crate) downloaded_bytes: u64,
    pub(crate) total_bytes: u64,
    pub(crate) error: String,
    pub(crate) esp_flashed: bool,
    pub(crate) reboot_required: bool,
    pub(crate) slots: OtaSlotSnapshot,
    pub(crate) kernel_sha256: String,
    canonical_resource: String,
    trusted: Vec<[u8; 32]>,
    allow_ai: bool,
    source: OtaSource,
    buffer: Vec<u8>,
}

impl OtaAsyncState {
    pub(crate) fn new() -> Self {
        Self {
            next_job_id: 1,
            ..Self::default()
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.state.is_running()
    }

    fn alloc_job_id(&mut self) -> u64 {
        let id = self.next_job_id.max(1);
        self.next_job_id = id.wrapping_add(1).max(1);
        id
    }

    fn clear_transient(&mut self) {
        // Rebind to empty vectors so backing heap pages (up to 64 MiB) are freed immediately.
        self.buffer = Vec::new();
        self.trusted = Vec::new();
        self.source = OtaSource::None;
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_job(
        &mut self,
        state: OtaJobState,
        pkg_name: String,
        target_version: String,
        downloaded_bytes: u64,
        total_bytes: u64,
        slots: OtaSlotSnapshot,
        canonical_resource: String,
        trusted: Vec<[u8; 32]>,
        allow_ai: bool,
        source: OtaSource,
    ) {
        self.clear_transient();
        self.job_id = self.alloc_job_id();
        self.state = state;
        self.pkg_name = pkg_name;
        self.target_version = target_version;
        self.downloaded_bytes = downloaded_bytes;
        self.total_bytes = total_bytes;
        self.error.clear();
        self.esp_flashed = false;
        self.reboot_required = false;
        self.slots = slots;
        self.kernel_sha256.clear();
        self.canonical_resource = canonical_resource;
        self.trusted = trusted;
        self.allow_ai = allow_ai;
        self.source = source;
    }

    fn finish_aborted(&mut self, state: OtaJobState, detail: &str) {
        self.clear_transient();
        self.state = state;
        self.error = String::from(detail);
        self.esp_flashed = false;
        self.reboot_required = false;
        self.kernel_sha256.clear();
    }

    fn fail(&mut self, detail: &str) {
        self.finish_aborted(OtaJobState::Failed, detail);
    }

    fn cancel(&mut self) {
        self.finish_aborted(OtaJobState::Cancelled, "cancelled");
    }

    fn percent(&self) -> u64 {
        match self.state {
            OtaJobState::Idle | OtaJobState::Failed | OtaJobState::Cancelled => 0,
            OtaJobState::Downloading => self
                .downloaded_bytes
                .saturating_mul(100)
                .checked_div(self.total_bytes)
                .unwrap_or(0)
                .min(95),
            OtaJobState::Verifying => 97,
            OtaJobState::Installing => 99,
            OtaJobState::Done => 100,
        }
    }
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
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

/// Appends the non-blocking background OTA actions (`ota_start`, `ota_poll`, `ota_cancel`)
/// to the `pkg` service schema.
pub(super) fn register_ota_async_actions(actions: &mut Vec<ActionDesc>) {
    use ParamType::{Bool, Str, U64};
    actions.push(act(
        "ota_start",
        "Start a non-blocking background OTA download, verification, and A/B + ESP upgrade job",
        ActionMask::ADMIN,
        &[
            (
                "path",
                Str,
                false,
                "Optional local .rpkg path (omit for HTTPS repository)",
            ),
            (
                "host",
                Str,
                false,
                "OTA repository HTTPS hostname (when path is omitted)",
            ),
            (
                "port",
                U64,
                false,
                "OTA repository HTTPS port (default 443)",
            ),
            (
                "index_path",
                Str,
                false,
                "Signed index URL path (default /repo/index.sig)",
            ),
            ("ip", Str, false, "Optional IPv4/IPv6 override"),
            (
                "pubkey_path",
                Str,
                false,
                "Trusted Ed25519 pubkey file (default /etc/pkg/trusted.pub)",
            ),
            (
                "pkg_name",
                Str,
                false,
                "Target system package name (default sys-update)",
            ),
            (
                "allow_ai",
                Bool,
                false,
                "Explicit admin opt-in for AI components on Clean Edition (default false)",
            ),
        ],
    ));
    actions.push(act(
        "ota_poll",
        "Advance at most one bounded background OTA step and return live job progress and slot state",
        ActionMask::READ,
        &[],
    ));
    actions.push(act(
        "ota_cancel",
        "Abort an in-flight background OTA download or verification job cleanly",
        ActionMask::ADMIN,
        &[],
    ));
}

fn parse_allow_ai_arg(req: &CallRequest) -> Result<bool, ExecFailure> {
    match req.arg("allow_ai") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(v)) => Ok(*v),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_allow_ai",
        )),
    }
}

fn str_field(payload: &Value, key: &str, default: &str) -> String {
    String::from(payload.get(key).and_then(Value::as_str).unwrap_or(default))
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Returns `true` when a background OTA job is in `downloading`, `verifying`, or `installing`.
    pub fn has_active_ota_job(&self) -> bool {
        self.ota_async.is_active()
    }

    fn snapshot_current_slot_fields(&mut self) -> OtaSlotSnapshot {
        let slots = self.load_system_slots().unwrap_or_default();
        let boot_meta = self.load_boot_slot_meta();
        let os_version = self.read_os_version(&slots);
        OtaSlotSnapshot {
            active_slot: String::from(slots.active_slot.as_str()),
            boot_active_slot: String::from(boot_meta.active_slot.as_str()),
            boot_pending_slot: String::from(boot_meta.pending_slot.map_or("-", SlotId::as_str)),
            os_version,
        }
    }

    fn ota_status_payload(&mut self) -> Value {
        let slots = if self.ota_async.state == OtaJobState::Idle {
            self.snapshot_current_slot_fields()
        } else {
            self.ota_async.slots.clone()
        };
        let ota = &self.ota_async;
        Value::Map(vec![
            kv("job_id", Value::U64(ota.job_id)),
            kv("state", Value::Str(String::from(ota.state.as_str()))),
            kv("running", Value::Bool(ota.state.is_running())),
            kv("done", Value::Bool(ota.state.is_done())),
            kv("pkg_name", Value::Str(ota.pkg_name.clone())),
            kv("target_version", Value::Str(ota.target_version.clone())),
            kv("downloaded_bytes", Value::U64(ota.downloaded_bytes)),
            kv("total_bytes", Value::U64(ota.total_bytes)),
            kv("percent", Value::U64(ota.percent())),
            kv("error", Value::Str(ota.error.clone())),
            kv("esp_flashed", Value::Bool(ota.esp_flashed)),
            kv("reboot_required", Value::Bool(ota.reboot_required)),
            kv("active_slot", Value::Str(slots.active_slot)),
            kv("boot_active_slot", Value::Str(slots.boot_active_slot)),
            kv("boot_pending_slot", Value::Str(slots.boot_pending_slot)),
            kv("os_version", Value::Str(slots.os_version)),
            kv("kernel_sha256", Value::Str(ota.kernel_sha256.clone())),
        ])
    }

    /// Advances an active background OTA job by at most ONE bounded step.
    ///
    /// Returns `true` when bytes were received, a stage transition occurred, or the job
    /// finished/failed; returns `false` when idle or when a streaming poll returned an empty
    /// chunk while waiting for network packets.
    pub fn step_ota_async(&mut self, tick: u64) -> bool {
        match self.ota_async.state {
            OtaJobState::Idle
            | OtaJobState::Done
            | OtaJobState::Failed
            | OtaJobState::Cancelled => false,
            OtaJobState::Downloading => self.step_ota_downloading(),
            OtaJobState::Verifying => self.step_ota_verifying(),
            OtaJobState::Installing => self.step_ota_installing(tick),
        }
    }

    fn step_ota_downloading(&mut self) -> bool {
        let mode = match &self.ota_async.source {
            OtaSource::Https { mode, .. } => mode.clone(),
            _ => {
                self.ota_async.fail("invalid_ota_state");
                return true;
            }
        };
        let Some(net) = self.net.as_deref_mut() else {
            self.ota_async.fail("net_unavailable");
            return true;
        };

        match mode {
            OtaDownloadMode::FallbackFetch {
                host,
                ip,
                port,
                path,
            } => {
                let (resp, _) = match perform_dual_stack_https(
                    net,
                    HttpMethod::Get,
                    &host,
                    ip,
                    port,
                    &path,
                    &[],
                ) {
                    Ok(ok) => ok,
                    Err(err) => {
                        self.ota_async.fail(err.detail);
                        return true;
                    }
                };
                if !(200..300).contains(&resp.status) {
                    self.ota_async.fail("pkg_http_error");
                } else if resp.body.len() > MAX_OTA_DOWNLOAD_BYTES {
                    self.ota_async.fail("pkg_too_large");
                } else {
                    self.ota_async.downloaded_bytes = resp.body.len() as u64;
                    if self.ota_async.total_bytes == 0 {
                        self.ota_async.total_bytes = self.ota_async.downloaded_bytes;
                    }
                    self.ota_async.buffer = resp.body;
                    self.ota_async.state = OtaJobState::Verifying;
                }
                true
            }
            OtaDownloadMode::Streaming {
                stream_id,
                mut http_status,
                mut headers_ready,
                mut empty_polls,
            } => {
                let chunk = match net.https_stream_poll(stream_id) {
                    Ok(c) => c,
                    Err(err) => {
                        self.ota_async.fail(err.detail);
                        return true;
                    }
                };
                if !headers_ready && (chunk.headers_ready || chunk.status != 0) {
                    headers_ready = true;
                    http_status = chunk.status;
                    if !(200..300).contains(&http_status) {
                        self.ota_async.fail("pkg_http_error");
                        return true;
                    }
                }
                let got_bytes = if !chunk.data.is_empty() {
                    empty_polls = 0;
                    let new_len = self.ota_async.buffer.len().checked_add(chunk.data.len());
                    if new_len.is_none_or(|n| n > MAX_OTA_DOWNLOAD_BYTES) {
                        self.ota_async.fail("pkg_too_large");
                        return true;
                    }
                    if self.ota_async.buffer.is_empty() && self.ota_async.total_bytes > 0 {
                        let reserve = usize::try_from(self.ota_async.total_bytes)
                            .unwrap_or(0)
                            .min(MAX_OTA_DOWNLOAD_BYTES);
                        self.ota_async.buffer.reserve(reserve);
                    }
                    self.ota_async.buffer.extend_from_slice(&chunk.data);
                    self.ota_async.downloaded_bytes = self.ota_async.buffer.len() as u64;
                    true
                } else if !chunk.done {
                    empty_polls += 1;
                    if empty_polls >= MAX_EMPTY_STREAM_POLLS {
                        self.ota_async.fail("stream_timeout");
                        return true;
                    }
                    false
                } else {
                    false
                };

                if let OtaSource::Https {
                    mode:
                        OtaDownloadMode::Streaming {
                            http_status: st,
                            headers_ready: hr,
                            empty_polls: ep,
                            ..
                        },
                    ..
                } = &mut self.ota_async.source
                {
                    (*st, *hr, *ep) = (http_status, headers_ready, empty_polls);
                }

                if chunk.done {
                    if !headers_ready || !(200..300).contains(&http_status) {
                        self.ota_async.fail("pkg_http_error");
                    } else {
                        self.ota_async.state = OtaJobState::Verifying;
                    }
                    return true;
                }
                got_bytes
            }
        }
    }

    fn step_ota_verifying(&mut self) -> bool {
        if let OtaSource::LocalPath(ref pkg_path) = self.ota_async.source
            && self.ota_async.buffer.is_empty()
        {
            let path_owned = pkg_path.clone();
            let bytes = match self.fs.read_file(&path_owned) {
                Ok(b) => b,
                Err(_) => {
                    self.ota_async.fail("package_not_found");
                    return true;
                }
            };
            if bytes.len() > MAX_OTA_DOWNLOAD_BYTES {
                self.ota_async.fail("pkg_too_large");
                return true;
            }
            self.ota_async.downloaded_bytes = bytes.len() as u64;
            self.ota_async.total_bytes = bytes.len() as u64;
            self.ota_async.buffer = bytes;
        }

        if let OtaSource::Https { ref entry, .. } = self.ota_async.source
            && let Err(err) = entry
                .verify_bytes(&self.ota_async.buffer)
                .map_err(map_pkg_error)
        {
            self.ota_async.fail(err.detail);
            return true;
        }

        let verified =
            match Package::decode_and_verify(&self.ota_async.buffer, &self.ota_async.trusted)
                .map_err(map_pkg_error)
            {
                Ok(v) => v,
                Err(err) => {
                    self.ota_async.fail(err.detail);
                    return true;
                }
            };

        if let OtaSource::Https { ref entry, .. } = self.ota_async.source {
            if verified.name != entry.name || verified.version != entry.version {
                self.ota_async.fail("pkg_manifest_mismatch");
                return true;
            }
        } else {
            self.ota_async.pkg_name = verified.name.clone();
            self.ota_async.target_version = verified.version.clone();
        }

        let allow_ai = self.ota_async.allow_ai;
        if let Err(err) =
            crate::edition::check_pkg_allowed_by_edition(&mut self.fs, &verified, allow_ai)
        {
            self.ota_async.fail(err.detail);
            return true;
        }

        if let Err(err) = validate_package_kernel(&verified) {
            self.ota_async.fail(err.detail);
            return true;
        }

        self.ota_async.state = OtaJobState::Installing;
        true
    }

    fn step_ota_installing(&mut self, tick: u64) -> bool {
        let is_https = matches!(self.ota_async.source, OtaSource::Https { .. });
        let pkg_bytes = core::mem::take(&mut self.ota_async.buffer);
        let trusted = core::mem::take(&mut self.ota_async.trusted);
        let allow_ai = self.ota_async.allow_ai;
        let canonical_resource = self.ota_async.canonical_resource.clone();
        self.ota_async.source = OtaSource::None;

        if is_https && pkg_bytes.len() <= 1024 * 1024 {
            let mut pkg_fs = BrokerPkgFs(&mut self.fs);
            let _ = pkg_fs.mkdir("/packages");
            if let Err(err) = pkg_fs
                .write_file(&canonical_resource, &pkg_bytes, false)
                .map_err(map_pkg_error)
            {
                self.ota_async.fail(err.detail);
                return true;
            }
        }

        match self.apply_verified_system_upgrade(
            pkg_bytes,
            &trusted,
            allow_ai,
            tick,
            canonical_resource,
        ) {
            Ok((_, payload, _)) => {
                self.ota_async.clear_transient();
                self.ota_async.esp_flashed = payload
                    .get("esp_flashed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.ota_async.reboot_required = payload
                    .get("reboot_required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.ota_async.slots = OtaSlotSnapshot {
                    active_slot: str_field(&payload, "active_slot", ""),
                    boot_active_slot: str_field(&payload, "boot_active_slot", ""),
                    boot_pending_slot: str_field(&payload, "boot_pending_slot", "-"),
                    os_version: str_field(&payload, "os_version", ""),
                };
                self.ota_async.kernel_sha256 = str_field(&payload, "kernel_sha256", "");
                self.ota_async.error.clear();
                self.ota_async.state = OtaJobState::Done;
                true
            }
            Err(err) => {
                self.ota_async.fail(err.detail);
                true
            }
        }
    }

    fn begin_https_download_mode(
        &mut self,
        host: &str,
        ip: Option<TargetIp>,
        port: u16,
        entry_path: &str,
    ) -> Result<OtaDownloadMode, ExecFailure> {
        let bare_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let is_ipv6_target = matches!(ip, Some(TargetIp::V6(_)))
            || (ip.is_none() && rustic_net::parse_ipv6_literal(bare_host).is_some());
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;

        let fallback = || OtaDownloadMode::FallbackFetch {
            host: String::from(host),
            ip,
            port,
            path: String::from(entry_path),
        };
        if is_ipv6_target {
            return Ok(fallback());
        }
        let v4_ip = match ip {
            Some(TargetIp::V4(ip4)) => Some(ip4),
            _ => None,
        };
        match net.https_stream_start(
            HttpMethod::Get,
            bare_host,
            v4_ip,
            port,
            entry_path,
            "Accept: application/octet-stream\r\n",
            &[],
        ) {
            Ok(started) => {
                let headers_ready = started.headers_ready || started.status != 0;
                if headers_ready && !(200..300).contains(&started.status) {
                    return Err(ExecFailure::with_detail(
                        RBusError::NotFound,
                        "pkg_http_error",
                    ));
                }
                Ok(OtaDownloadMode::Streaming {
                    stream_id: started.stream_id,
                    http_status: started.status,
                    headers_ready,
                    empty_polls: 0,
                })
            }
            Err(err)
                if err.detail == "https_stream_unsupported"
                    || err.rbus_error == RBusError::Unsupported
                    || (err.detail == "dns_nxdomain" && ip.is_none()) =>
            {
                Ok(fallback())
            }
            Err(err) => Err(ExecFailure::from_net(err)),
        }
    }

    pub(super) fn exec_pkg_ota_start(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if self.ota_async.is_active() {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "ota_in_progress",
            ));
        }

        let allow_ai = parse_allow_ai_arg(req)?;
        let trusted = self.load_pkg_trusted_pubkeys(req)?;

        if let Some(raw_path) = optional_str_arg(req, "path")? {
            let pkg_path = normalize_workspace_path(raw_path)
                .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
            let st = self
                .fs
                .stat(&pkg_path)
                .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "package_not_found"))?;
            if st.kind != FileKind::File {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "package_not_found",
                ));
            }
            if st.size > MAX_OTA_DOWNLOAD_BYTES as u64 {
                return Err(ExecFailure::with_detail(
                    RBusError::TooLarge,
                    "pkg_too_large",
                ));
            }
            let initial_name = String::from(optional_str_arg(req, "pkg_name")?.unwrap_or(""));
            let slots = self.snapshot_current_slot_fields();
            self.ota_async.begin_job(
                OtaJobState::Verifying,
                initial_name,
                String::new(),
                st.size,
                st.size,
                slots,
                pkg_path.clone(),
                trusted,
                allow_ai,
                OtaSource::LocalPath(pkg_path.clone()),
            );
            let payload = self.ota_status_payload();
            return Ok((None, payload, pkg_path));
        }

        let Some(host) = optional_str_arg(req, "host")? else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_path_or_host",
            ));
        };
        let port = optional_port_arg(req, "port", DEFAULT_OTA_PORT)?;
        let index_path = optional_str_arg(req, "index_path")?.unwrap_or(DEFAULT_OTA_INDEX_PATH);
        let pkg_name = optional_str_arg(req, "pkg_name")?.unwrap_or(DEFAULT_OTA_PKG_NAME);
        validate_pkg_name(pkg_name).map_err(map_pkg_error)?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };

        let index =
            self.fetch_signed_repo_index(caller, host, port, index_path, ip, &trusted, tick)?;
        let entry = index
            .find(pkg_name)
            .cloned()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "pkg_not_in_repo"))?;
        if entry.size_bytes > MAX_OTA_DOWNLOAD_BYTES as u64 {
            return Err(ExecFailure::with_detail(
                RBusError::TooLarge,
                "pkg_too_large",
            ));
        }

        let forced_ip = ip.map(TargetIp::to_canonical_string);
        self.check_app_egress(
            caller,
            "https",
            host,
            port,
            ActionMask::READ,
            forced_ip.as_deref(),
            tick,
        )?;
        let mode = self.begin_https_download_mode(host, ip, port, &entry.path)?;

        let slots = self.snapshot_current_slot_fields();
        let audit_resource = format!("https://{host}:{port}{}", entry.path);
        let dest_path = format!("/packages/{pkg_name}.rpkg");
        let (name, version, total) = (entry.name.clone(), entry.version.clone(), entry.size_bytes);
        self.ota_async.begin_job(
            OtaJobState::Downloading,
            name,
            version,
            0,
            total,
            slots,
            dest_path,
            trusted,
            allow_ai,
            OtaSource::Https { entry, mode },
        );

        let payload = self.ota_status_payload();
        Ok((None, payload, audit_resource))
    }

    pub(super) fn exec_pkg_ota_poll(&mut self, tick: u64) -> Result<ExecSuccess, ExecFailure> {
        if self.has_active_ota_job() {
            let _ = self.step_ota_async(tick);
        }
        let payload = self.ota_status_payload();
        Ok((None, payload, String::from("service:pkg")))
    }

    pub(super) fn exec_pkg_ota_cancel(&mut self) -> Result<ExecSuccess, ExecFailure> {
        match self.ota_async.state {
            OtaJobState::Installing => Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "ota_commit_in_progress",
            )),
            OtaJobState::Downloading | OtaJobState::Verifying => {
                self.ota_async.cancel();
                let payload = self.ota_status_payload();
                Ok((None, payload, String::from("service:pkg")))
            }
            OtaJobState::Idle
            | OtaJobState::Done
            | OtaJobState::Failed
            | OtaJobState::Cancelled => {
                let payload = self.ota_status_payload();
                Ok((None, payload, String::from("service:pkg")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;
    use crate::engine::ota_ops::ESP_MOUNT_PATH;
    use crate::engine::tests_core::{ADMIN, AGENT};
    use crate::net_client::{
        HttpsResult, HttpsStreamChunkResult, HttpsStreamStartResult, NetBackend, NetCallError,
    };
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use rustic_net::Protocol;
    use rustic_pkg::{BOOT_AB_META_PATH, BootSlotMeta, PkgFile, RepoIndex};
    use rustic_rbus::{AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope};

    const ESP_SLOT_B_KERNEL: &str = "/boot/esp/boot/slot-b/kernel.elf";
    const ESP_LIMINE_ROOT: &str = "/boot/esp/limine.conf";

    struct AsyncOtaMockNet {
        files: BTreeMap<String, Vec<u8>>,
        chunk_size: usize,
        support_streaming: bool,
        inject_empty_poll_once: bool,
        force_poll_http_status: Option<u16>,
        active_streams: BTreeMap<u64, (Vec<u8>, usize, bool)>,
        next_stream_id: u64,
    }

    impl AsyncOtaMockNet {
        fn new(chunk_size: usize, support_streaming: bool) -> Self {
            Self {
                files: BTreeMap::new(),
                chunk_size,
                support_streaming,
                inject_empty_poll_once: false,
                force_poll_http_status: None,
                active_streams: BTreeMap::new(),
                next_stream_id: 1,
            }
        }
    }

    impl NetBackend for AsyncOtaMockNet {
        fn set_trust(&mut self, ca: &[u8], now: u64) -> Result<(u64, u64), NetCallError> {
            Ok((ca.len() as u64, now))
        }
        fn allow_egress(
            &mut self,
            _: Option<&str>,
            _: Protocol,
            _: u16,
            _: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            Ok(1)
        }
        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            Ok(())
        }
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Ok([10, 0, 2, 2])
        }
        fn https_request(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            path: &str,
            _: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            let (status, body) = self
                .files
                .get(path)
                .map_or((404, Vec::new()), |b| (200, b.clone()));
            Ok(HttpsResult {
                status,
                body,
                is_h2: false,
                reused: false,
            })
        }
        fn https_stream_start(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            path: &str,
            _: &str,
            _: &[u8],
        ) -> Result<HttpsStreamStartResult, NetCallError> {
            if !self.support_streaming {
                return Err(NetCallError::new(
                    RBusError::Unsupported,
                    "https_stream_unsupported",
                ));
            }
            let Some(bytes) = self.files.get(path).cloned() else {
                return Ok(HttpsStreamStartResult {
                    status: 404,
                    stream_id: 0,
                    is_h2: false,
                    headers_ready: true,
                });
            };
            let id = self.next_stream_id;
            self.next_stream_id += 1;
            let defer = self.force_poll_http_status.is_some();
            self.active_streams
                .insert(id, (bytes, 0, self.inject_empty_poll_once));
            Ok(HttpsStreamStartResult {
                status: if defer { 0 } else { 200 },
                stream_id: id,
                is_h2: false,
                headers_ready: !defer,
            })
        }
        fn https_stream_poll(
            &mut self,
            stream_id: u64,
        ) -> Result<HttpsStreamChunkResult, NetCallError> {
            if let Some(status) = self.force_poll_http_status {
                self.active_streams.remove(&stream_id);
                return Ok(HttpsStreamChunkResult {
                    status,
                    headers_ready: true,
                    is_h2: false,
                    data: Vec::new(),
                    done: true,
                });
            }
            let Some((buf, pos, empty_once)) = self.active_streams.get_mut(&stream_id) else {
                return Err(NetCallError::new(RBusError::Invalid, "unknown_stream"));
            };
            if *empty_once && *pos > 0 {
                *empty_once = false;
                return Ok(HttpsStreamChunkResult {
                    status: 200,
                    headers_ready: true,
                    is_h2: false,
                    data: Vec::new(),
                    done: false,
                });
            }
            let end = (*pos + self.chunk_size).min(buf.len());
            let data = buf[*pos..end].to_vec();
            *pos = end;
            let done = *pos >= buf.len();
            if done {
                self.active_streams.remove(&stream_id);
            }
            Ok(HttpsStreamChunkResult {
                status: 200,
                headers_ready: true,
                is_h2: false,
                data,
                done,
            })
        }
    }

    fn synthetic_elf64(size: usize, fill: u8) -> Vec<u8> {
        let mut elf = vec![fill; size.max(64)];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4..7].copy_from_slice(&[2, 1, 1]);
        elf
    }

    fn hex_sha256(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in rustic_crypto::sha256(bytes) {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        out
    }

    fn call(
        e: &mut BrokerEngine<MockFs>,
        caller: CallerContext,
        svc: &str,
        act_name: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> CallResponse {
        e.handle_call(
            caller,
            &CallRequest {
                service: String::from(svc),
                action: String::from(act_name),
                resource: format!("service:{svc}"),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            tick,
        )
    }

    fn kvs(k: &str, v: &str) -> (String, Value) {
        kv(k, Value::Str(String::from(v)))
    }
    fn gs<'a>(r: &'a CallResponse, k: &str) -> Option<&'a str> {
        r.payload.get(k).and_then(Value::as_str)
    }
    fn gb(r: &CallResponse, k: &str) -> Option<bool> {
        r.payload.get(k).and_then(Value::as_bool)
    }
    fn gu(r: &CallResponse, k: &str) -> Option<u64> {
        r.payload.get(k).and_then(Value::as_u64)
    }

    fn build_ota_fixture(
        seed: &[u8; 32],
        version: &str,
        kernel_size: usize,
    ) -> (Package, Vec<u8>, Vec<u8>, RepoIndex) {
        let kernel = synthetic_elf64(kernel_size, 0x5A);
        let pkg = Package::create_signed(
            seed,
            "sys-update",
            version,
            vec![
                PkgFile {
                    path: String::from("/etc/rustic-version"),
                    executable: false,
                    bytes: format!("{version}\n").into_bytes(),
                },
                PkgFile {
                    path: String::from("/boot/kernel.elf"),
                    executable: false,
                    bytes: kernel.clone(),
                },
            ],
        )
        .unwrap();
        let pkg_bytes = pkg.encode();
        let repo = RepoIndex::create_signed(
            seed,
            "stable",
            vec![RepoEntry {
                name: String::from("sys-update"),
                version: String::from(version),
                path: String::from("/repo/sys-update.rpkg"),
                sha256: rustic_crypto::sha256(&pkg_bytes),
                size_bytes: pkg_bytes.len() as u64,
            }],
        )
        .unwrap();
        (pkg, pkg_bytes, kernel, repo)
    }

    fn seed_esp_fs(pubkey: &[u8; 32]) -> MockFs {
        let limine = "timeout: 2\ndefault_entry: 1\n\n\
            /RusticOS Slot A\n    protocol: limine\n    path: boot():/boot/slot-a/kernel.elf\n    cmdline: mode=desktop\n\n\
            /RusticOS Slot B\n    protocol: limine\n    path: boot():/boot/slot-b/kernel.elf\n    cmdline: mode=desktop\n";
        let mut fs = MockFs::new();
        fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, pubkey);
        fs.seed_file("/etc/rustic-version", b"4.1.0\n");
        fs.seed_file(ESP_LIMINE_ROOT, limine.as_bytes());
        fs
    }

    fn https_args() -> Vec<(String, Value)> {
        vec![
            kvs("host", "ota.rustic.local"),
            kv("port", Value::U64(8443)),
            kvs("ip", "10.0.2.2"),
        ]
    }

    fn drain_ota(engine: &mut BrokerEngine<MockFs>, start_tick: u64) {
        for t in start_tick..start_tick + 24 {
            if !engine.has_active_ota_job() {
                break;
            }
            let _ = engine.step_ota_async(t);
        }
    }

    fn make_engine(
        seed: &[u8; 32],
        version: &str,
        kernel_size: usize,
        chunks: usize,
        streaming: bool,
    ) -> (BrokerEngine<MockFs>, Vec<u8>, Vec<u8>, RepoIndex) {
        let (pkg, pkg_bytes, kernel, repo) = build_ota_fixture(seed, version, kernel_size);
        let mut net = AsyncOtaMockNet::new(pkg_bytes.len().div_ceil(chunks.max(1)), streaming);
        net.files
            .insert(String::from("/repo/index.sig"), repo.encode());
        net.files
            .insert(String::from("/repo/sys-update.rpkg"), pkg_bytes.clone());
        let mut e = BrokerEngine::new(seed_esp_fs(&pkg.signer_pubkey));
        e.attach_net(Box::new(net));
        (e, pkg_bytes, kernel, repo)
    }

    fn assert_job(r: &CallResponse, state: &str, running: bool, done: bool, pct: u64) {
        assert_eq!(r.status, Ok(()));
        assert_eq!(gs(r, "state"), Some(state));
        assert_eq!(gb(r, "running"), Some(running));
        assert_eq!(gb(r, "done"), Some(done));
        assert_eq!(gu(r, "percent"), Some(pct));
    }

    #[test]
    fn ota_async_streams_chunks_interleaves_ipc_and_flashes_esp() {
        let (pkg, pkg_bytes, kernel, repo) = build_ota_fixture(&[0x41u8; 32], "4.2.0", 256 * 1024);
        let expected_sha = hex_sha256(&kernel);
        let mut net = AsyncOtaMockNet::new(pkg_bytes.len().div_ceil(4), true);
        net.inject_empty_poll_once = true;
        net.files
            .insert(String::from("/repo/index.sig"), repo.encode());
        net.files
            .insert(String::from("/repo/sys-update.rpkg"), pkg_bytes.clone());
        let mut e = BrokerEngine::new(seed_esp_fs(&pkg.signer_pubkey));
        e.attach_net(Box::new(net));

        let idle = call(&mut e, ADMIN, "pkg", "ota_poll", vec![], 1);
        assert_job(&idle, "idle", false, false, 0);
        assert!(gu(&idle, "job_id") == Some(0) && gs(&idle, "active_slot") == Some("A"));
        assert!(!e.has_active_ota_job());

        let start = call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 2);
        assert_job(&start, "downloading", true, false, 0);
        assert_eq!(gu(&start, "job_id"), Some(1));
        assert_eq!(gu(&start, "downloaded_bytes"), Some(0));
        assert_eq!(gu(&start, "total_bytes"), Some(pkg_bytes.len() as u64));
        assert!(e.has_active_ota_job());

        // Chunk 1 progresses; empty non-done poll returns false so server.rs yields cleanly.
        assert!(e.step_ota_async(3) && !e.step_ota_async(4) && e.has_active_ota_job());

        // Interleaved IPC (`sys.hw_info` & `pkg.slots`) succeeds immediately mid-download!
        assert_eq!(
            call(&mut e, ADMIN, "sys", "hw_info", vec![], 5).status,
            Ok(())
        );
        let mid_slots = call(&mut e, ADMIN, "pkg", "slots", vec![], 6);
        assert!(mid_slots.status == Ok(()) && gs(&mid_slots, "active_slot") == Some("A"));

        // Chunk 2 -> 50%, Chunk 3 + 4 -> Verifying (97%) -> Installing (99%) -> Done (100%).
        let half = call(&mut e, ADMIN, "pkg", "ota_poll", vec![], 7);
        assert_job(&half, "downloading", true, false, 50);

        assert!(e.step_ota_async(8));
        assert_job(
            &call(&mut e, ADMIN, "pkg", "ota_poll", vec![], 9),
            "verifying",
            true,
            false,
            97,
        );
        assert_job(
            &call(&mut e, ADMIN, "pkg", "ota_poll", vec![], 10),
            "installing",
            true,
            false,
            99,
        );

        let done = call(&mut e, ADMIN, "pkg", "ota_poll", vec![], 11);
        assert_job(&done, "done", false, true, 100);
        assert!(
            gb(&done, "esp_flashed") == Some(true) && gb(&done, "reboot_required") == Some(true)
        );
        assert!(
            gs(&done, "active_slot") == Some("B") && gs(&done, "boot_active_slot") == Some("B")
        );
        assert!(
            gs(&done, "boot_pending_slot") == Some("B") && gs(&done, "os_version") == Some("4.2.0")
        );
        assert_eq!(gs(&done, "kernel_sha256"), Some(expected_sha.as_str()));
        assert!(!e.has_active_ota_job() && e.ota_async.buffer.capacity() == 0);
        assert_eq!(e.fs.read_file(ESP_SLOT_B_KERNEL).unwrap(), kernel);
        let limine = String::from_utf8(e.fs.read_file(ESP_LIMINE_ROOT).unwrap()).unwrap();
        assert!(limine.contains("default_entry: 2") && limine.contains("cmdline: mode=desktop"));
        let meta = BootSlotMeta::decode(&e.fs.read_file(BOOT_AB_META_PATH).unwrap()).unwrap();
        assert!(meta.active_slot == SlotId::B && e.fs.stat(ESP_MOUNT_PATH).is_ok());
    }

    #[test]
    fn ota_async_rejects_concurrent_start_and_refuses_cancel_during_installing() {
        let (mut e, _, _, _) = make_engine(&[0x42u8; 32], "4.2.1", 64 * 1024, 2, true);
        assert_eq!(
            call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 1).status,
            Ok(())
        );

        // Concurrent start rejected in Downloading, Verifying, and Installing.
        for (tick, expect_state) in [
            (2, OtaJobState::Downloading),
            (5, OtaJobState::Verifying),
            (7, OtaJobState::Installing),
        ] {
            if expect_state == OtaJobState::Verifying {
                assert!(e.step_ota_async(3) && e.step_ota_async(4));
            } else if expect_state == OtaJobState::Installing {
                assert!(e.step_ota_async(6));
            }
            assert_eq!(e.ota_async.state, expect_state);
            let dup = call(&mut e, ADMIN, "pkg", "ota_start", https_args(), tick);
            assert!(
                dup.status == Err(RBusError::Conflict)
                    && gs(&dup, "error") == Some("ota_in_progress")
            );
        }

        let cancel_inst = call(&mut e, ADMIN, "pkg", "ota_cancel", vec![], 8);
        assert!(
            cancel_inst.status == Err(RBusError::Conflict)
                && gs(&cancel_inst, "error") == Some("ota_commit_in_progress")
        );

        assert!(e.step_ota_async(9));
        let cancel_done = call(&mut e, ADMIN, "pkg", "ota_cancel", vec![], 10);
        assert!(cancel_done.status == Ok(()) && gs(&cancel_done, "state") == Some("done"));
    }

    #[test]
    fn ota_async_cancel_aborts_mid_download_frees_buffer_and_allows_restart() {
        let (mut e, _, _, _) = make_engine(&[0x43u8; 32], "4.2.2", 128 * 1024, 4, true);
        assert_eq!(
            call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 1).status,
            Ok(())
        );
        assert!(e.step_ota_async(2));
        assert!(e.ota_async.downloaded_bytes > 0 && e.ota_async.buffer.capacity() > 0);

        let c = call(&mut e, ADMIN, "pkg", "ota_cancel", vec![], 3);
        assert_job(&c, "cancelled", false, true, 0);
        assert_eq!(gs(&c, "error"), Some("cancelled"));
        assert!(!e.has_active_ota_job() && e.ota_async.buffer.capacity() == 0);
        assert!(e.fs.read_file(ESP_SLOT_B_KERNEL).is_err());

        let r = call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 4);
        assert!(r.status == Ok(()) && gu(&r, "job_id") == Some(2));
        drain_ota(&mut e, 5);
        assert_eq!(e.ota_async.state, OtaJobState::Done);
        assert!(e.ota_async.slots.active_slot == "B" && e.fs.read_file(ESP_SLOT_B_KERNEL).is_ok());
    }

    #[test]
    fn ota_async_corrupt_digest_untrusted_signer_and_http_error_fail_cleanly() {
        let (trusted_seed, rogue_seed) = ([0x44u8; 32], [0x99u8; 32]);
        let (pkg, pkg_bytes, _, repo) = build_ota_fixture(&trusted_seed, "4.3.0", 64 * 1024);

        // (a) Corrupt body bytes fail SHA-256 verification without touching slots or ESP.
        let mut corrupt = pkg_bytes.clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        let mut net = AsyncOtaMockNet::new(corrupt.len().div_ceil(2), true);
        net.files
            .insert(String::from("/repo/index.sig"), repo.encode());
        net.files
            .insert(String::from("/repo/sys-update.rpkg"), corrupt);

        let mut e = BrokerEngine::new(seed_esp_fs(&pkg.signer_pubkey));
        e.attach_net(Box::new(net));
        assert_eq!(
            call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 1).status,
            Ok(())
        );
        drain_ota(&mut e, 2);
        let failed = call(&mut e, ADMIN, "pkg", "ota_poll", vec![], 10);
        assert_job(&failed, "failed", false, true, 0);
        assert_eq!(gs(&failed, "error"), Some("digest_mismatch"));
        assert!(e.ota_async.buffer.capacity() == 0 && e.fs.read_file(ESP_SLOT_B_KERNEL).is_err());
        assert_eq!(
            e.load_system_slots().ok().map(|s| s.active_slot),
            Some(SlotId::A)
        );

        // (b) Untrusted signer with valid repo SHA-256 fails Ed25519 check cleanly.
        let rogue_pkg = Package::create_signed(
            &rogue_seed,
            "sys-update",
            "4.3.1",
            vec![PkgFile {
                path: String::from("/etc/rustic-version"),
                executable: false,
                bytes: b"4.3.1\n".to_vec(),
            }],
        )
        .unwrap();
        let rogue_bytes = rogue_pkg.encode();
        let rogue_repo = RepoIndex::create_signed(
            &trusted_seed,
            "stable",
            vec![RepoEntry {
                name: String::from("sys-update"),
                version: String::from("4.3.1"),
                path: String::from("/repo/sys-update.rpkg"),
                sha256: rustic_crypto::sha256(&rogue_bytes),
                size_bytes: rogue_bytes.len() as u64,
            }],
        )
        .unwrap();
        let mut net2 = AsyncOtaMockNet::new(rogue_bytes.len(), true);
        net2.files
            .insert(String::from("/repo/index.sig"), rogue_repo.encode());
        net2.files
            .insert(String::from("/repo/sys-update.rpkg"), rogue_bytes);
        e.attach_net(Box::new(net2));
        assert_eq!(
            call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 12).status,
            Ok(())
        );
        drain_ota(&mut e, 13);
        assert!(
            e.ota_async.state == OtaJobState::Failed && e.ota_async.error == "untrusted_signer"
        );
        assert!(
            e.ota_async.buffer.capacity() == 0
                && e.load_system_slots().ok().map(|s| s.active_slot) == Some(SlotId::A)
        );

        // (c) Deferred HTTP 500 during stream polling fails cleanly.
        let mut net3 = AsyncOtaMockNet::new(1024, true);
        net3.force_poll_http_status = Some(500);
        net3.files
            .insert(String::from("/repo/index.sig"), repo.encode());
        net3.files
            .insert(String::from("/repo/sys-update.rpkg"), pkg_bytes);
        e.attach_net(Box::new(net3));
        assert_eq!(
            call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 21).status,
            Ok(())
        );
        assert!(e.step_ota_async(22));
        assert!(e.ota_async.state == OtaJobState::Failed && e.ota_async.error == "pkg_http_error");
        assert_eq!(
            e.load_system_slots().ok().map(|s| s.active_slot),
            Some(SlotId::A)
        );
    }

    #[test]
    fn ota_async_poll_never_spams_disk_audit_log() {
        let (mut e, _, _, _) = make_engine(&[0x45u8; 32], "4.4.0", 64 * 1024, 3, true);
        let audit_len = |eng: &mut BrokerEngine<MockFs>| {
            (
                eng.audit_log().entries().len(),
                eng.fs.read_file(AUDIT_LOG_PATH).unwrap_or_default().len(),
            )
        };

        let before_idle = audit_len(&mut e);
        let idle = call(&mut e, ADMIN, "pkg", "ota_poll", vec![], 1);
        assert!(idle.status == Ok(()) && idle.audit_seq == 0 && audit_len(&mut e) == before_idle);

        let start = call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 2);
        assert!(start.status == Ok(()) && start.audit_seq > 0);
        let after_start = audit_len(&mut e);

        for tick in 3..30 {
            let poll = call(&mut e, ADMIN, "pkg", "ota_poll", vec![], tick);
            assert!(
                poll.status == Ok(()) && poll.audit_seq == 0 && audit_len(&mut e) == after_start
            );
            if gb(&poll, "done") == Some(true) {
                assert_eq!(gs(&poll, "state"), Some("done"));
                return;
            }
        }
        panic!("ota_poll loop did not reach done");
    }

    #[test]
    fn ota_async_enforces_admin_grants_and_supports_fallback_and_local_path() {
        let (mut e, pkg_bytes, _, _) = make_engine(&[0x46u8; 32], "4.5.0", 32 * 1024, 1, false);
        e.fs.seed_file("/packages/local-update.rpkg", &pkg_bytes);

        // No grants -> all three denied.
        for (act_name, args, t) in [
            ("ota_start", https_args(), 1),
            ("ota_poll", vec![], 2),
            ("ota_cancel", vec![], 3),
        ] {
            assert_eq!(
                call(&mut e, AGENT, "pkg", act_name, args, t).status,
                Err(RBusError::Denied)
            );
        }

        // pkg:READ allows ota_poll, while ota_start and ota_cancel remain DENIED.
        e.handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("pkg").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            4,
        )
        .unwrap();
        assert_eq!(
            call(&mut e, AGENT, "pkg", "ota_poll", vec![], 5).status,
            Ok(())
        );
        assert_eq!(
            call(&mut e, AGENT, "pkg", "ota_start", https_args(), 6).status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            call(&mut e, AGENT, "pkg", "ota_cancel", vec![], 7).status,
            Err(RBusError::Denied)
        );

        // Fallback HTTPS fetch (https_stream_unsupported) succeeds cleanly.
        let fb = call(&mut e, ADMIN, "pkg", "ota_start", https_args(), 8);
        assert_job(&fb, "downloading", true, false, 0);
        drain_ota(&mut e, 9);
        assert!(
            e.ota_async.state == OtaJobState::Done && e.ota_async.slots.boot_active_slot == "B"
        );

        // Local path OTA stages directly into Verifying and completes cleanly to Slot A.
        let local = call(
            &mut e,
            ADMIN,
            "pkg",
            "ota_start",
            vec![kvs("path", "/packages/local-update.rpkg")],
            20,
        );
        assert_job(&local, "verifying", true, false, 97);
        assert!(e.step_ota_async(21) && e.ota_async.state == OtaJobState::Installing);
        assert!(e.step_ota_async(22) && e.ota_async.state == OtaJobState::Done);
        assert!(e.ota_async.pkg_name == "sys-update" && e.ota_async.target_version == "4.5.0");
        assert_eq!(e.ota_async.slots.active_slot, "A");
    }
}
