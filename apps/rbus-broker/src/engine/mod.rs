// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `RBus` broker engine: first-party service schemas, `ADR-0002`
//! capability enforcement, optimistic file versioning, bounded idempotency cache,
//! and append-only audit logging persisted to `/var/audit.log`.

pub(crate) mod app_domain_android;
pub(crate) mod app_domain_config;
pub(crate) mod app_domain_ios;
pub(crate) mod app_domain_mac;
pub(crate) mod app_domain_ops;
pub(crate) mod app_domain_wine;
mod audio_approval_ops;
mod audio_capture_ops;
mod bt_ops;
pub(crate) mod call_requirements;
mod clients;
pub(crate) mod diag_ops;
mod dispatch_routes;
pub(crate) mod driver_domain_ops;
#[cfg(feature = "ai-local")]
mod local_ai_ops;
mod net_autoconfig;
mod net_ops;
mod net_policy;
mod net_stream_ntp;
mod ota_async;
mod ota_ops;
mod pkg_ops;
mod pkg_v2_ops;
mod schema;
mod ssh_ops;
mod ui_a11y_ops;
mod ui_ops;
mod ui_scene_bin;
mod ui_shell_ops;
mod ui_surface_ops;
mod vfs_ops;
mod wifi_async;
mod wifi_ops;
pub(crate) mod wifi_system_store;

#[cfg(test)]
pub(crate) mod mock_fs;
#[cfg(test)]
mod tests_agent_sessions;
#[cfg(test)]
mod tests_auth_signing;
#[cfg(test)]
mod tests_authority;
#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_delegation;
#[cfg(test)]
mod tests_egress_audit;
#[cfg(test)]
mod tests_exact_approvals;
#[cfg(test)]
mod tests_mcp_pairing;
#[cfg(test)]
mod tests_missions;
#[cfg(test)]
mod tests_net;
#[cfg(test)]
mod tests_runs;
#[cfg(test)]
mod tests_security_approvals;
#[cfg(test)]
mod tests_security_review;
#[cfg(test)]
mod tests_security_round3;
#[cfg(test)]
mod tests_ui;
#[cfg(test)]
mod tests_v6_lifecycle;
#[cfg(test)]
mod tests_wifi_async;

pub(crate) use call_requirements::sandbox_scope_arg;
pub use schema::default_schema_registry;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_pkg::PkgManager;
use rustic_rbus::{
    AuditLog, AuditMeta, AuditOutcome, AuthorityTable, CallRequest, CallResponse, GrantId,
    GrantIssuePayload, RBusError, ResourceScope, SchemaRegistry, SubjectId, Value,
    encode_grant_records, encode_service_list, normalize_workspace_path,
};
#[cfg(test)]
use rustic_sdk::vfs::DiffKind;
use rustic_sdk::vfs::{
    BranchId, BranchInfo, BranchStatus, Change, DiffEntry, DirEntry, FileKind, MergeOutcome,
    SnapshotInfo, Stat, VfsError,
};

use self::call_requirements::CallAuthorization;
use self::dispatch_routes::{diff_kind_str, file_kind_str, format_scope, should_skip_idle_audit};
use crate::app_firewall::AppFirewall;
use crate::audio_client::{AudioBackend, AudioCallError};
use crate::audit_chain::AuditChain;
use crate::driver_vm_client::DriverVmBackend;
use crate::dynamic_services::{CallDispatch, DeferredReplyTarget, DynamicServiceRegistry};
use crate::index::WorkspaceIndex;
use crate::js_ops::JsJobQueue;
#[cfg(feature = "llm-bridge")]
use crate::llm_client::LlmBackend;
use crate::mission::{MissionRegistry, ReconcileTrigger};
use crate::mixer::AudioMixer;
use crate::net_client::{NetBackend, NetCallError};
use crate::power_ops::PowerTelemetry;
use crate::pty::PtyManager;
use crate::sys_ops::SysState;
use crate::ui_client::{UiBackend, UiCallError};
use crate::workflow::WorkflowManager;

/// Monotonic kernel boot generation assigned to all live subjects in this boot.
pub const BOOT_GEN: u64 = 1;
/// Directory created on `RusticFS` to hold the append-only JSONL audit log.
pub const AUDIT_LOG_DIR: &str = "/var";
/// On-disk JSONL audit trail path persisted on `RusticFS`.
pub const AUDIT_LOG_PATH: &str = "/var/audit.log";
/// Rotated previous segment of `/var/audit.log`.
pub const AUDIT_LOG_ROTATED_PATH: &str = "/var/audit.log.1";
/// Byte cap on `/var/audit.log` before rotating to `/var/audit.log.1` (256 KiB).
pub const AUDIT_LOG_MAX_BYTES: usize = crate::audit_chain::DEFAULT_ROTATE_MAX_BYTES;
/// Initial cooldown (2 s) after a passive backend telemetry timeout before re-querying.
pub(crate) const TELEMETRY_BACKOFF_BASE_TICKS: u64 = 200;
/// Maximum cooldown (15 s) on consecutive passive backend telemetry timeouts.
pub(crate) const TELEMETRY_BACKOFF_MAX_TICKS: u64 = 1_500;

/// Exponential backoff tracker for passive telemetry reads (`wifi_status`, `bt_status`, `net.info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TelemetryBackoff {
    backoff_until_tick: u64,
    consecutive_timeouts: u32,
}

impl TelemetryBackoff {
    pub(crate) const fn new() -> Self {
        Self {
            backoff_until_tick: 0,
            consecutive_timeouts: 0,
        }
    }

    pub(crate) fn in_backoff(&self, now_tick: u64) -> bool {
        now_tick < self.backoff_until_tick
    }

    pub(crate) fn record_success(&mut self) {
        self.backoff_until_tick = 0;
        self.consecutive_timeouts = 0;
    }

    pub(crate) fn record_timeout(&mut self, now_tick: u64) {
        let shift = self.consecutive_timeouts.min(3);
        let delay = (TELEMETRY_BACKOFF_BASE_TICKS << shift).min(TELEMETRY_BACKOFF_MAX_TICKS);
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
        self.backoff_until_tick = now_tick.saturating_add(delay);
    }
}
/// Maximum cached `(SubjectId, idempotency_key)` responses retained in memory.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 256;
/// Maximum pending/recent human-in-the-loop approval tickets retained in memory.
pub const MAX_APPROVAL_ENTRIES: usize = 64;
/// Maximum live pending approval tickets a single subject may hold.
pub const MAX_PENDING_APPROVALS_PER_SUBJECT: usize = 8;
/// Largest encoded call a ticket keeps. Clients using the SDK cannot send more; the wire
/// itself allows larger ones, which are refused instead of queued.
pub const MAX_TICKET_CALL_BYTES: usize = 32_768;
/// Default monotonic tick lifetime of a queued pending approval ticket.
pub const DEFAULT_APPROVAL_TTL_TICKS: u64 = 30_000;
/// Default entry count returned by `audit.tail` when `limit` is omitted.
pub const DEFAULT_AUDIT_TAIL_LIMIT: usize = 20;
/// Upper bound on entries returned by a single `audit.tail` or `AuditTail` call.
pub const MAX_AUDIT_TAIL_LIMIT: usize = 256;
/// Default path to the trusted Ed25519 package-signing public key(s) on `RusticFS`.
pub const DEFAULT_PKG_PUBKEY_PATH: &str = "/etc/pkg/trusted.pub";
/// Default path to the DER-encoded TLS root CA trust anchor on `RusticFS`.
pub const DEFAULT_SSL_CA_PATH: &str = "/etc/ssl/ca.der";
/// Default path to the UTC Unix epoch timestamp file used for X.509 validity checks.
pub const DEFAULT_SSL_EPOCH_PATH: &str = "/etc/ssl/epoch.txt";
/// Default host DNS resolver IPv4 address under QEMU user-mode networking.
pub const DEFAULT_DNS_SERVER_IP: [u8; 4] = [10, 0, 2, 2];

/// Kernel-authenticated caller identity bound to an IPC client slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerContext {
    pub subject: SubjectId,
    pub is_admin: bool,
}

/// Abstract VFS/snapshot backend used by [`BrokerEngine`] (backed by `VfsClient` in
/// Ring-3 and mocked in host unit tests).
pub trait BrokerFs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError>;
    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError>;
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError>;
    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError>;
    fn unlink(&mut self, path: &str) -> Result<(), VfsError>;
    fn rmdir(&mut self, _path: &str) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn rename(&mut self, _old: &str, _new: &str) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn sync_path(&mut self, _path: &str) -> Result<(), VfsError> {
        Ok(())
    }
    fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError>;
    fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError>;
    fn snap_diff(
        &mut self,
        path: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError>;
    fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError>;
    fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError>;
    fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError>;
    fn vault_lock(&mut self) -> Result<u64, VfsError>;
    fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError>;

    fn branch_create(&mut self, _scope: &str) -> Result<BranchInfo, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_list(&mut self) -> Result<Vec<BranchInfo>, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_info(&mut self, _branch_id: BranchId) -> Result<BranchStatus, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_changes(&mut self, _branch_id: BranchId) -> Result<Vec<Change>, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_seal(&mut self, _branch_id: BranchId) -> Result<u64, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_unseal(&mut self, _branch_id: BranchId) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_merge(
        &mut self,
        _branch_id: BranchId,
        _expected_generation: u64,
    ) -> Result<MergeOutcome, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_refresh(&mut self, _branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_undo(&mut self, _branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn branch_drop(&mut self, _branch_id: BranchId) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
}

/// Maps a [`VfsError`] returned by `vfs-srv` into a stable [`RBusError`].
pub const fn map_vfs_error(err: VfsError) -> RBusError {
    match err {
        VfsError::NotFound | VfsError::SnapshotNotFound => RBusError::NotFound,
        VfsError::Denied | VfsError::ReadOnly => RBusError::Denied,
        VfsError::InvalidPath
        | VfsError::InvalidName
        | VfsError::InvalidArg
        | VfsError::NotDirectory
        | VfsError::IsDirectory
        | VfsError::NotEmpty
        | VfsError::CrossMount
        | VfsError::AlreadyExists
        | VfsError::SnapshotExists
        | VfsError::Loop => RBusError::Invalid,
        VfsError::NoSpace | VfsError::QuotaExceeded | VfsError::Busy => RBusError::Full,
        VfsError::Unsupported => RBusError::Unsupported,
        VfsError::Io | VfsError::Corrupt | VfsError::Checksum | VfsError::BadHandle => {
            RBusError::Io
        }
    }
}

pub(super) struct IdempotencyEntry {
    pub(super) subject: SubjectId,
    pub(super) session_id: Option<rustic_agent::AgentSessionId>,
    pub(super) key: u64,
    pub(super) call_hash: [u8; 32],
    pub(super) response: CallResponse,
}

pub(crate) struct ApprovalRecord {
    pub(crate) exact: rustic_agent::ExactApprovalRecord,
    /// Canonical encoded call bytes bound to this ticket. May hold secrets:
    /// never listed or audited, and wiped as soon as the ticket finishes.
    pub(crate) call: Vec<u8>,
    /// Complete canonicalized request kept for single-shot direct execution on approval.
    pub(crate) stored_request: Option<CallRequest>,
    /// The grants that asked for this confirmation. Worth nothing under any other.
    pub(crate) grants: Vec<GrantId>,
    pub(crate) orig_idempotency_key: Option<u64>,
    pub(crate) net_host: Option<String>,
    /// Exact canonical resource target pinned for `for_mission` matching.
    pub(crate) pinned_resource: String,
    /// Concrete validated grant/egress mutation for `approval.request` tickets.
    pub(crate) permission_spec: Option<crate::permission_ops::PermissionGrantSpec>,
}

impl ApprovalRecord {
    /// `true` while the ticket can still be decided or used.
    pub(crate) fn is_live(&self, tick: u64) -> bool {
        self.exact.is_live(tick)
    }

    pub(crate) const fn subject(&self) -> SubjectId {
        self.exact.subject
    }

    pub(crate) const fn session_id(&self) -> Option<rustic_agent::AgentSessionId> {
        self.exact.session_id
    }

    /// Wipes sensitive call bytes, stored request payload, and pending permission spec.
    pub(crate) fn drop_secret_payload(&mut self) {
        self.call = Vec::new();
        self.stored_request = None;
        self.permission_spec = None;
    }

    /// Marks the ticket `PreconditionFailed` and drops its stored request payload.
    pub(crate) fn mark_precondition_failed(&mut self, tick: u64, detail: Option<&str>) {
        self.exact.mark_precondition_failed(tick, detail);
        self.drop_secret_payload();
    }

    /// Marks the ticket `Expired` at `tick` and drops its stored request payload.
    pub(crate) fn expire(&mut self, tick: u64) {
        self.exact.expire(tick);
        self.drop_secret_payload();
    }

    /// Marks the ticket `Closed` and drops its stored request payload.
    pub(crate) fn close(&mut self) {
        self.exact.close();
        self.drop_secret_payload();
    }
}

/// Core `RBus` broker state machine owning schemas, authority grants, optimistic
/// file versions, bounded idempotency cache, human approval queue, and append-only audit persistence.
pub struct BrokerEngine<F: BrokerFs> {
    pub(crate) fs: F,
    pub(crate) schema: SchemaRegistry,
    pub(crate) dynamic_services: DynamicServiceRegistry,
    pub(crate) authority: AuthorityTable,
    pub(super) audit: AuditLog,
    pub(crate) audit_chain: AuditChain,
    pub(super) idempotency: Vec<IdempotencyEntry>,
    pub(crate) approvals: Vec<ApprovalRecord>,
    pub(crate) next_approval_id: u64,
    /// PIDs of connected administrator clients; their windows are off limits to other clients.
    pub(super) admin_pids: BTreeSet<u64>,
    pub(super) audit_dir_ready: bool,
    pub(super) audit_log_bytes: usize,
    pub(super) audit_log_max_bytes: usize,
    pub(crate) driver_vm_telemetry_backoff: TelemetryBackoff,
    pub(crate) net_info_backoff: TelemetryBackoff,
    pub(crate) cached_net_info: Option<(crate::net_client::NetInfo, crate::net_client::Ipv6Info)>,
    pub(super) pkg_manager: PkgManager,
    pub(super) net: Option<Box<dyn NetBackend>>,
    pub(crate) ui: Option<Box<dyn UiBackend>>,
    pub(super) audio: Option<Box<dyn AudioBackend>>,
    pub(super) mixer: AudioMixer,
    #[cfg(feature = "llm-bridge")]
    pub(crate) llm: Option<Box<dyn LlmBackend>>,
    pub(crate) driver_vm: Option<Box<dyn DriverVmBackend>>,
    pub(crate) index: WorkspaceIndex,
    pub(crate) workflows: WorkflowManager,
    pub(crate) session_locked: bool,
    pub(crate) active_user: String,
    pub(crate) theme: String,
    pub(crate) keymap: String,
    pub(crate) audio_volume: u64,
    pub(crate) net_profile: String,
    pub(crate) doh_server: String,
    pub(crate) ntp_synced: bool,
    pub(crate) ntp_offset_secs: i64,
    pub(crate) ntp_unix_secs: u64,
    pub(crate) app_firewall: AppFirewall,
    pub(crate) sys: SysState,
    pub(crate) diag: diag_ops::DiagState,
    pub(crate) driver_domains: driver_domain_ops::DriverDomainPolicyState,
    pub(crate) power: PowerTelemetry,
    pub(crate) tpm: crate::tpm_ops::TpmTelemetry,
    pub(crate) pty: PtyManager,
    pub(crate) js: JsJobQueue,
    pub(crate) missions: MissionRegistry,
    pub(crate) runs: rustic_agent::RunTable,
    pub(crate) agent_sessions: rustic_agent::SessionTable,
    pub(crate) agent_policy: crate::agent_session_ops::AgentPolicyState,
    pub(crate) pending_pairing: Option<crate::agent_pairing_ops::PendingPairing>,
    pub(crate) last_tick: u64,
    pub(crate) net_stream_owners: BTreeMap<u64, SubjectId>,
    pub(crate) wifi: wifi_ops::WifiDomainState,
    pub(crate) wifi_async: wifi_async::WifiAsyncState,
    pub(crate) ota_async: ota_async::OtaAsyncState,
    pub(crate) bt: bt_ops::BtDomainState,
    #[cfg(feature = "ai-local")]
    pub(crate) ai_stats: local_ai_ops::LocalAiStats,
    pub(crate) ssh: ssh_ops::SshState,
    pub(crate) app_domain: app_domain_ops::AppDomainState,
    pub(crate) shell_telemetry: crate::ui_client::UiShellTelemetry,
    pub(crate) context_log: rustic_agent::ContextDeltaLog,
    pub(crate) trust_center: crate::trust_center_ops::TrustCenterState,
    pub(crate) contracts: crate::contract_schema::ContractRuntimeState,
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Creates a new broker engine over `fs`, publishing first-party schemas and
    /// best-effort ensuring `/var` exists for `/var/audit.log` persistence.
    pub fn new(mut fs: F) -> Self {
        let audit_dir_ready = matches!(
            fs.mkdir(AUDIT_LOG_DIR),
            Ok(_) | Err(VfsError::AlreadyExists)
        );
        let audit_log_bytes = fs
            .stat(AUDIT_LOG_PATH)
            .ok()
            .and_then(|s| usize::try_from(s.size).ok())
            .unwrap_or(0);
        let (audit_chain, resume_audit_seq) = AuditChain::load_from_fs(&mut fs);
        let mut audit = AuditLog::new();
        if resume_audit_seq > 0 {
            audit.resume_after(resume_audit_seq);
        }
        let mut missions = MissionRegistry::new();
        let _ = missions.load_and_reconcile(&mut fs, ReconcileTrigger::Boot, 0);
        let mut engine = Self {
            fs,
            schema: default_schema_registry(),
            dynamic_services: DynamicServiceRegistry::new(),
            authority: AuthorityTable::new(),
            audit,
            audit_chain,
            idempotency: Vec::new(),
            approvals: Vec::new(),
            next_approval_id: 1,
            admin_pids: BTreeSet::new(),
            audit_dir_ready,
            audit_log_bytes,
            audit_log_max_bytes: AUDIT_LOG_MAX_BYTES,
            driver_vm_telemetry_backoff: TelemetryBackoff::new(),
            net_info_backoff: TelemetryBackoff::new(),
            cached_net_info: None,
            pkg_manager: PkgManager::new(),
            net: None,
            ui: None,
            audio: None,
            mixer: AudioMixer::new(),
            #[cfg(feature = "llm-bridge")]
            llm: None,
            driver_vm: None,
            index: WorkspaceIndex::new(),
            workflows: WorkflowManager::new(),
            session_locked: false,
            active_user: String::new(),
            theme: String::from("dark"),
            keymap: String::from("us"),
            audio_volume: 80,
            net_profile: String::from("offline"),
            doh_server: String::new(),
            ntp_synced: false,
            ntp_offset_secs: 0,
            ntp_unix_secs: 0,
            app_firewall: AppFirewall::new(),
            sys: SysState::new(),
            diag: diag_ops::DiagState::new(),
            driver_domains: driver_domain_ops::DriverDomainPolicyState::new(),
            power: PowerTelemetry::new(),
            tpm: crate::tpm_ops::TpmTelemetry::new(),
            pty: PtyManager::new(),
            js: JsJobQueue::new(),
            missions,
            runs: rustic_agent::RunTable::new(),
            agent_sessions: rustic_agent::SessionTable::new(),
            agent_policy: crate::agent_session_ops::AgentPolicyState::Missing,
            pending_pairing: None,
            last_tick: 0,
            net_stream_owners: BTreeMap::new(),
            wifi: wifi_ops::WifiDomainState::new(),
            wifi_async: wifi_async::WifiAsyncState::new(),
            ota_async: ota_async::OtaAsyncState::new(),
            bt: bt_ops::BtDomainState::new(),
            #[cfg(feature = "ai-local")]
            ai_stats: local_ai_ops::LocalAiStats::new(),
            ssh: ssh_ops::SshState::new(),
            app_domain: app_domain_ops::AppDomainState::new(),
            shell_telemetry: crate::ui_client::UiShellTelemetry::default(),
            context_log: rustic_agent::ContextDeltaLog::new(
                BOOT_GEN,
                crate::context_ops::derive_context_boot_salt(BOOT_GEN, resume_audit_seq),
            ),
            trust_center: crate::trust_center_ops::TrustCenterState::new(),
            contracts: crate::contract_schema::ContractRuntimeState::new(),
        };
        engine.load_wifi_profiles_from_fs();
        engine
    }

    /// Borrows the underlying filesystem backend (primarily for host tests).
    pub fn fs(&self) -> &F {
        &self.fs
    }

    /// Borrows the live [`DynamicServiceRegistry`].
    pub fn dynamic_services(&self) -> &DynamicServiceRegistry {
        &self.dynamic_services
    }

    /// Mutably borrows the live [`DynamicServiceRegistry`] (for timeout/endpoint tuning).
    pub fn dynamic_services_mut(&mut self) -> &mut DynamicServiceRegistry {
        &mut self.dynamic_services
    }

    /// Returns `true` when `name` is a built-in static broker service that dynamic
    /// Ring-3 services are forbidden from shadowing.
    pub fn has_static_service(&self, name: &str) -> bool {
        self.schema.contains(name) || name == "broker"
    }

    /// Returns `true` if no network backend is attached (host tests / offline mode).
    #[cfg(test)]
    pub fn net_is_none(&self) -> bool {
        self.net.is_none()
    }

    /// Configures the byte cap for `/var/audit.log` rotation (primarily for unit tests).
    pub fn set_audit_log_max_bytes(&mut self, max_bytes: usize) {
        self.audit_log_max_bytes = max_bytes.max(256);
    }

    /// Borrows the in-memory append-only [`AuditLog`].
    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    /// Borrows the live [`AuthorityTable`].
    pub fn authority(&self) -> &AuthorityTable {
        &self.authority
    }

    /// Encodes the list of registered static and live dynamic service names for `RBusOp::List`.
    pub fn handle_list(&self) -> Result<(Vec<u8>, u64), RBusError> {
        let mut services = self.schema.list_services();
        services.extend(self.dynamic_services.list_names());
        let count = services.len() as u64;
        let encoded = encode_service_list(&services)?;
        Ok((encoded, count))
    }

    /// Encodes the full [`ServiceDesc`] for static or live dynamic `service` (`RBusOp::Describe`).
    pub fn handle_describe(&self, service: &str) -> Result<Vec<u8>, RBusError> {
        let desc = self
            .schema
            .describe(service)
            .or_else(|| self.dynamic_services.describe(service))
            .ok_or(RBusError::NotFound)?;
        desc.encode()
    }

    /// Issues a new scoped grant (`RBusOp::GrantIssue`), automatically taking a
    /// `RusticFS` snapshot on `"/"` when `payload.snapshot_name` is set.
    pub fn handle_grant_issue(
        &mut self,
        caller: CallerContext,
        payload: GrantIssuePayload,
        tick: u64,
    ) -> Result<(GrantId, u64), (RBusError, u64)> {
        self.last_tick = tick;
        self.sweep_expired_agent_sessions(tick);
        let scope_label = format_scope(&payload.scope);
        if !caller.is_admin {
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "grant_issue",
                &scope_label,
                AuditOutcome::Denied,
                "admin_required",
            );
            return Err((RBusError::Denied, seq));
        }
        if payload.subject.pid == 0 || payload.actions.is_empty() || !payload.scope.is_valid() {
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "grant_issue",
                &scope_label,
                AuditOutcome::Error,
                "invalid_grant_payload",
            );
            return Err((RBusError::Invalid, seq));
        }
        if let Err((err, detail)) =
            self.validate_grant_for_agent_session(payload.subject, payload.expires_tick, tick)
        {
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "grant_issue",
                &scope_label,
                AuditOutcome::from_error(err),
                detail,
            );
            return Err((err, seq));
        }

        let has_snapshot = payload.snapshot_name.is_some();
        if let Some(ref snap_name) = payload.snapshot_name {
            self.audit_chain.flush_anchor(&mut self.fs);
            if let Err(vfs_err) = self.fs.snap_create("/", snap_name) {
                let err = map_vfs_error(vfs_err);
                let seq = self.record_audit(
                    tick,
                    caller.subject,
                    None,
                    "authority",
                    "grant_issue",
                    &scope_label,
                    AuditOutcome::Error,
                    "snapshot_create_failed",
                );
                return Err((err, seq));
            }
        }

        let grant_id = self.authority.issue_grant(
            payload.subject,
            payload.scope,
            payload.actions,
            payload.autonomy,
            payload.confirmation,
            tick,
            payload.expires_tick,
            payload.snapshot_name,
        );
        let detail = format!("subject_pid={}", payload.subject.pid);
        let seq = self.record_audit(
            tick,
            caller.subject,
            Some(grant_id),
            "authority",
            "grant_issue",
            &scope_label,
            AuditOutcome::Allowed,
            &detail,
        );
        if has_snapshot {
            self.audit_chain.flush_anchor(&mut self.fs);
        }
        Ok((grant_id, seq))
    }

    /// Revokes a single grant by [`GrantId`] (`RBusOp::GrantRevoke`, admin only).
    pub fn handle_grant_revoke(
        &mut self,
        caller: CallerContext,
        id: GrantId,
        tick: u64,
    ) -> Result<u64, (RBusError, u64)> {
        let resource = format!("grant:{}", id.raw());
        if !caller.is_admin {
            let seq = self.record_audit(
                tick,
                caller.subject,
                Some(id),
                "authority",
                "grant_revoke",
                &resource,
                AuditOutcome::Denied,
                "admin_required",
            );
            return Err((RBusError::Denied, seq));
        }
        match self.revoke_grant(id, tick) {
            Ok(()) => {
                let seq = self.record_audit(
                    tick,
                    caller.subject,
                    Some(id),
                    "authority",
                    "grant_revoke",
                    &resource,
                    AuditOutcome::Allowed,
                    "revoked",
                );
                Ok(seq)
            }
            Err(err) => {
                let seq = self.record_audit(
                    tick,
                    caller.subject,
                    Some(id),
                    "authority",
                    "grant_revoke",
                    &resource,
                    AuditOutcome::from_error(err),
                    err.as_str(),
                );
                Err((err, seq))
            }
        }
    }

    /// Revokes all live grants for `subject` (`RBusOp::RevokeSubject`, admin only).
    pub fn handle_revoke_subject(
        &mut self,
        caller: CallerContext,
        subject: SubjectId,
        tick: u64,
    ) -> Result<(u64, u64), (RBusError, u64)> {
        let resource = format!("pid:{}", subject.pid);
        if !caller.is_admin {
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "revoke_subject",
                &resource,
                AuditOutcome::Denied,
                "admin_required",
            );
            return Err((RBusError::Denied, seq));
        }
        let revoked_count = self.authority.revoke_subject(subject, tick) as u64;
        self.end_unfinished_work_of(subject);
        self.contracts.living_objects.revoke_subject_offers(subject);
        let detail = format!("revoked={revoked_count}");
        let seq = self.record_audit(
            tick,
            caller.subject,
            None,
            "authority",
            "revoke_subject",
            &resource,
            AuditOutcome::Allowed,
            &detail,
        );
        Ok((revoked_count, seq))
    }

    /// Encodes all recorded grants for `RBusOp::GrantList` (admin only).
    pub fn handle_grant_list(&self, caller: CallerContext) -> Result<(Vec<u8>, u64), RBusError> {
        if !caller.is_admin {
            return Err(RBusError::Denied);
        }
        let grants = self.authority.list_grants();
        let encoded = encode_grant_records(grants)?;
        Ok((encoded, grants.len() as u64))
    }

    /// Encodes up to `max_entries` recent audit records for `RBusOp::AuditTail` (admin only).
    pub fn handle_audit_tail(
        &self,
        caller: CallerContext,
        max_entries: usize,
    ) -> Result<(Vec<u8>, u64), RBusError> {
        if !caller.is_admin {
            return Err(RBusError::Denied);
        }
        let limit = max_entries.min(MAX_AUDIT_TAIL_LIMIT);
        let tail = self.audit.tail(limit);
        let encoded = self.audit.encode_tail(limit)?;
        Ok((encoded, tail.len() as u64))
    }

    /// Routes a typed `RBus` call to either a synchronous built-in service or an
    /// authorized Ring-3 dynamic service forward queue.
    pub fn handle_call_or_forward(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
        reply_target: Option<DeferredReplyTarget>,
    ) -> CallDispatch {
        self.last_tick = tick;
        self.sweep_expired_agent_sessions(tick);
        if self.schema.contains(&req.service) {
            return CallDispatch::Immediate(self.handle_call(caller, req, tick));
        }
        if self.dynamic_services.contains(&req.service) {
            return self.begin_dynamic_call(caller, req, tick, reply_target);
        }
        CallDispatch::Immediate(self.handle_call(caller, req, tick))
    }

    /// Evaluates a typed `RBus` service call with full `ADR-0002` authority checks,
    /// idempotency replay, optimistic concurrency validation, and audit recording.
    pub fn handle_call(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
        self.last_tick = tick;
        self.sweep_expired_agent_sessions(tick);
        let Some(action_desc) = self.schema.find_action(&req.service, &req.action) else {
            let audit_seq = self.record_audit(
                tick,
                caller.subject,
                None,
                &req.service,
                &req.action,
                &req.resource,
                AuditOutcome::Error,
                "unknown_service_or_action",
            );
            return CallResponse {
                status: Err(RBusError::NotFound),
                new_version: None,
                payload: Value::Null,
                audit_seq,
            };
        };
        let base_required_action = action_desc.required_action;
        let required_action = if req.service == "session"
            && req.action == "set_password"
            && self.is_shadow_uninitialized()
        {
            rustic_rbus::ActionMask::WRITE
        } else {
            base_required_action
        };

        // Enforce ADR-0002 authority BEFORE idempotency replay or filesystem access, and
        // check idempotency replay BEFORE consuming an approved single-use ticket.
        let call_hash = req
            .idempotency_key
            .and_then(|_| crate::approval_exec::canonical_call_hash(req));
        let CallAuthorization {
            grant_id,
            consumed_approval_id,
            idempotent_replay,
            resource_label,
            raw_path,
        } = match self.authorize_call(caller, req, required_action, call_hash, tick) {
            Ok(authorized) => authorized,
            Err(refused) => return refused,
        };

        if let Some(cached) = idempotent_replay {
            let _ = self.record_audit(
                tick,
                caller.subject,
                grant_id,
                &req.service,
                &req.action,
                &resource_label,
                AuditOutcome::Allowed,
                "idempotent_replay",
            );
            return cached;
        }

        let outcome = if consumed_approval_id.is_some()
            && req.service == "mission"
            && req.action == "merge"
        {
            self.exec_mission_merge_inner(caller, req, tick, true)
        } else {
            self.dispatch_call_action(caller, req, &raw_path, tick)
        };

        match outcome {
            Ok((new_version, payload, canonical_resource)) => {
                // Skip audit persistence on high-frequency non-security UI render/poll/telemetry
                // calls and empty idle polls so interactive GUI apps and supervisor never flood
                // RusticFS with CoW commits while snapshots are open. Denied, revoked,
                // confirmation-required, error, approval-executed, and all security-relevant
                // operations are always persisted to both `/var/audit.log` and the SHA-256 chain.
                let skip_idle_audit = should_skip_idle_audit(consumed_approval_id, req, &payload);
                let audit_detail = match consumed_approval_id {
                    Some(id) => format!("approved_id={id}"),
                    None => String::from("ok"),
                };
                let audit_seq = if skip_idle_audit {
                    0
                } else {
                    self.record_audit(
                        tick,
                        caller.subject,
                        grant_id,
                        &req.service,
                        &req.action,
                        &canonical_resource,
                        AuditOutcome::Allowed,
                        &audit_detail,
                    )
                };
                if let Some(aid) = consumed_approval_id {
                    self.mark_approval_executed_audit(aid, audit_seq);
                }
                let resp = CallResponse {
                    status: Ok(()),
                    new_version,
                    payload,
                    audit_seq,
                };
                if let (Some(key), Some(hash)) = (req.idempotency_key, call_hash) {
                    self.store_idempotency(caller.subject, key, hash, resp.clone());
                }
                resp
            }
            Err(failure) => {
                let audit_seq = self.record_audit(
                    tick,
                    caller.subject,
                    grant_id,
                    &req.service,
                    &req.action,
                    &resource_label,
                    AuditOutcome::from_error(failure.error),
                    failure.detail,
                );
                if let Some(aid) = consumed_approval_id {
                    self.mark_approval_executed_audit(aid, audit_seq);
                }
                CallResponse {
                    status: Err(failure.error),
                    new_version: failure.new_version,
                    payload: failure.payload,
                    audit_seq,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_audit(
        &mut self,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        service: &str,
        action: &str,
        resource: &str,
        outcome: AuditOutcome,
        detail: &str,
    ) -> u64 {
        self.record_audit_with_meta(
            tick,
            subject,
            grant_id,
            service,
            action,
            resource,
            outcome,
            detail,
            AuditMeta::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_audit_with_meta(
        &mut self,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        service: &str,
        action: &str,
        resource: &str,
        outcome: AuditOutcome,
        detail: &str,
        meta: AuditMeta,
    ) -> u64 {
        let seq = self.audit.record_with_meta(
            tick, subject, grant_id, service, action, resource, outcome, detail, meta,
        );
        if let Some(entry) = self.audit.entries().last().cloned() {
            let mut line = entry.to_json_line();
            line.push('\n');
            self.persist_audit_line(line.as_bytes());
            self.audit_chain.append_entry(&mut self.fs, &entry);
        }
        seq
    }

    fn rotate_audit_log(&mut self) {
        let _ = self.fs.unlink(AUDIT_LOG_ROTATED_PATH);
        let renamed = self
            .fs
            .rename(AUDIT_LOG_PATH, AUDIT_LOG_ROTATED_PATH)
            .is_ok();
        if !renamed {
            if let Ok(old_bytes) = self.fs.read_file(AUDIT_LOG_PATH) {
                let _ = self
                    .fs
                    .write_file(AUDIT_LOG_ROTATED_PATH, &old_bytes, false);
            }
            let _ = self.fs.unlink(AUDIT_LOG_PATH);
        }
        self.audit_log_bytes = 0;
    }

    pub(super) fn persist_audit_line(&mut self, line: &[u8]) {
        if !self.audit_dir_ready {
            self.audit_dir_ready = matches!(
                self.fs.mkdir(AUDIT_LOG_DIR),
                Ok(_) | Err(VfsError::AlreadyExists)
            );
        }
        if self.audit_log_bytes > 0
            && self.audit_log_bytes.saturating_add(line.len()) > self.audit_log_max_bytes
        {
            self.rotate_audit_log();
        }
        let written = if self.fs.write_file(AUDIT_LOG_PATH, line, true).is_ok() {
            true
        } else if matches!(
            self.fs.mkdir(AUDIT_LOG_DIR),
            Ok(_) | Err(VfsError::AlreadyExists)
        ) {
            self.audit_dir_ready = true;
            self.fs.write_file(AUDIT_LOG_PATH, line, true).is_ok()
        } else {
            false
        };
        if written {
            self.audit_log_bytes = self.audit_log_bytes.saturating_add(line.len());
        }
    }
}

pub(crate) type ExecSuccess = (Option<u64>, Value, String);

pub(crate) struct ExecFailure {
    pub(crate) error: RBusError,
    pub(crate) detail: &'static str,
    pub(crate) new_version: Option<u64>,
    pub(crate) payload: Value,
}

impl ExecFailure {
    pub(crate) fn simple(error: RBusError, detail: &'static str) -> Self {
        Self {
            error,
            detail,
            new_version: None,
            payload: Value::Null,
        }
    }

    pub(crate) fn with_detail(error: RBusError, detail: &'static str) -> Self {
        Self {
            error,
            detail,
            new_version: None,
            payload: Value::Map(vec![(
                String::from("error"),
                Value::Str(String::from(detail)),
            )]),
        }
    }

    pub(super) fn from_net(err: NetCallError) -> Self {
        Self::with_detail(err.rbus_error, err.detail)
    }

    pub(crate) fn from_ui(err: UiCallError) -> Self {
        Self::with_detail(err.rbus_error, err.detail)
    }

    pub(super) fn from_audio(err: AudioCallError) -> Self {
        Self::with_detail(err.rbus_error, err.detail)
    }

    pub(super) fn from_vfs(err: VfsError) -> Self {
        Self::from_err(map_vfs_error(err))
    }

    pub(crate) fn from_err(error: RBusError) -> Self {
        Self::simple(error, error.as_str())
    }
}

pub(crate) fn require_str_arg<'a>(req: &'a CallRequest, key: &str) -> Result<&'a str, ExecFailure> {
    match req.arg(key) {
        Some(Value::Str(s)) if !s.is_empty() => Ok(s.as_str()),
        _ => Err(ExecFailure::simple(RBusError::Invalid, "missing_argument")),
    }
}

pub(crate) fn optional_str_arg<'a>(
    req: &'a CallRequest,
    key: &str,
) -> Result<Option<&'a str>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        _ => Err(ExecFailure::simple(RBusError::Invalid, "invalid_argument")),
    }
}
