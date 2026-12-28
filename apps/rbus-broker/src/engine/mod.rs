// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `RBus` broker engine: first-party service schemas, `ADR-0002`
//! capability enforcement, optimistic file versioning, bounded idempotency cache,
//! and append-only audit logging persisted to `/var/audit.log`.

pub(crate) mod app_domain_android;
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
pub(crate) mod driver_domain_ops;
mod local_ai_ops;
mod net_ops;
mod net_policy;
mod ota_ops;
mod pkg_ops;
mod schema;
mod ssh_ops;
mod ui_a11y_ops;
mod ui_ops;
mod ui_shell_ops;
mod vfs_ops;
mod wifi_ops;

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

pub(crate) use call_requirements::sandbox_scope_arg;
pub use schema::default_schema_registry;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::HttpMethod;
use rustic_pkg::PkgManager;
use rustic_rbus::{
    AuditLog, AuditOutcome, AuthorityTable, CallRequest, CallResponse, GrantId, GrantIssuePayload,
    RBusError, ResourceScope, SchemaRegistry, SubjectId, Value, encode_grant_records,
    encode_service_list, normalize_workspace_path,
};
use rustic_sdk::vfs::{
    BranchId, BranchInfo, BranchStatus, Change, DiffEntry, DiffKind, DirEntry, FileKind,
    MergeOutcome, SnapshotInfo, Stat, VfsError,
};

use self::call_requirements::CallAuthorization;
use crate::app_firewall::AppFirewall;
use crate::audio_client::{AudioBackend, AudioCallError};
use crate::audit_chain::AuditChain;
use crate::driver_vm_client::DriverVmBackend;
use crate::index::WorkspaceIndex;
use crate::js_ops::JsJobQueue;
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

struct IdempotencyEntry {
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
    pub(crate) authority: AuthorityTable,
    pub(super) audit: AuditLog,
    pub(crate) audit_chain: AuditChain,
    idempotency: Vec<IdempotencyEntry>,
    pub(crate) approvals: Vec<ApprovalRecord>,
    pub(crate) next_approval_id: u64,
    /// PIDs of connected administrator clients; their windows are off limits to other clients.
    pub(super) admin_pids: BTreeSet<u64>,
    pub(super) audit_dir_ready: bool,
    pub(super) pkg_manager: PkgManager,
    pub(super) net: Option<Box<dyn NetBackend>>,
    pub(crate) ui: Option<Box<dyn UiBackend>>,
    pub(super) audio: Option<Box<dyn AudioBackend>>,
    pub(super) mixer: AudioMixer,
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
    pub(crate) bt: bt_ops::BtDomainState,
    pub(crate) ai_stats: local_ai_ops::LocalAiStats,
    pub(crate) ssh: ssh_ops::SshState,
    pub(crate) app_domain: app_domain_ops::AppDomainState,
    pub(crate) shell_telemetry: crate::ui_client::UiShellTelemetry,
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Creates a new broker engine over `fs`, publishing first-party schemas and
    /// best-effort ensuring `/var` exists for `/var/audit.log` persistence.
    pub fn new(mut fs: F) -> Self {
        let audit_dir_ready = matches!(
            fs.mkdir(AUDIT_LOG_DIR),
            Ok(_) | Err(VfsError::AlreadyExists)
        );
        let (audit_chain, resume_audit_seq) = AuditChain::load_from_fs(&mut fs);
        let mut audit = AuditLog::new();
        if resume_audit_seq > 0 {
            audit.resume_after(resume_audit_seq);
        }
        let mut missions = MissionRegistry::new();
        let _ = missions.load_and_reconcile(&mut fs, ReconcileTrigger::Boot, 0);
        Self {
            fs,
            schema: default_schema_registry(),
            authority: AuthorityTable::new(),
            audit,
            audit_chain,
            idempotency: Vec::new(),
            approvals: Vec::new(),
            next_approval_id: 1,
            admin_pids: BTreeSet::new(),
            audit_dir_ready,
            pkg_manager: PkgManager::new(),
            net: None,
            ui: None,
            audio: None,
            mixer: AudioMixer::new(),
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
            bt: bt_ops::BtDomainState::new(),
            ai_stats: local_ai_ops::LocalAiStats::new(),
            ssh: ssh_ops::SshState::new(),
            app_domain: app_domain_ops::AppDomainState::new(),
            shell_telemetry: crate::ui_client::UiShellTelemetry::default(),
        }
    }

    /// Attaches (or replaces) the isolated Ring-3 `virtio-vsock` local LLM bridge backend.
    pub fn attach_llm(&mut self, backend: Box<dyn LlmBackend>) {
        self.llm = Some(backend);
    }

    /// Records an administrative `broker.attach_llm` attempt in the audit log.
    pub fn record_llm_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_llm",
            "service:llm",
            outcome,
            detail,
        )
    }

    /// Attaches (or replaces) the isolated Ring-3 `net-srv` backend.
    pub fn attach_net(&mut self, backend: Box<dyn NetBackend>) {
        self.net = Some(backend);
    }

    /// Attaches (or replaces) the isolated Ring-3 `compositor` backend.
    pub fn attach_ui(&mut self, backend: Box<dyn UiBackend>) {
        self.ui = Some(backend);
    }

    /// Attaches (or replaces) the isolated Ring-3 `virtio-snd-drv` backend.
    pub fn attach_audio(&mut self, backend: Box<dyn AudioBackend>) {
        self.audio = Some(backend);
    }

    /// Records an administrative `broker.attach_net` attempt in the audit log.
    pub fn record_net_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_net",
            "service:net",
            outcome,
            detail,
        )
    }

    /// Records an administrative `broker.attach_ui` attempt in the audit log.
    pub fn record_ui_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_ui",
            "service:ui",
            outcome,
            detail,
        )
    }

    /// Records an administrative `broker.attach_audio` attempt in the audit log.
    pub fn record_audio_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_audio",
            "service:audio",
            outcome,
            detail,
        )
    }

    /// Borrows the underlying filesystem backend (primarily for host tests).
    pub fn fs(&self) -> &F {
        &self.fs
    }

    /// Returns `true` if no network backend is attached (host tests / offline mode).
    #[cfg(test)]
    pub fn net_is_none(&self) -> bool {
        self.net.is_none()
    }

    /// Borrows the in-memory append-only [`AuditLog`].
    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    /// Borrows the live [`AuthorityTable`].
    pub fn authority(&self) -> &AuthorityTable {
        &self.authority
    }

    /// Encodes the list of registered service names for `RBusOp::List`.
    pub fn handle_list(&self) -> Result<(Vec<u8>, u64), RBusError> {
        let services = self.schema.list_services();
        let count = services.len() as u64;
        let encoded = encode_service_list(&services)?;
        Ok((encoded, count))
    }

    /// Encodes the full [`ServiceDesc`] for `service` (`RBusOp::Describe`).
    pub fn handle_describe(&self, service: &str) -> Result<Vec<u8>, RBusError> {
        let desc = self.schema.describe(service).ok_or(RBusError::NotFound)?;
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
                let skip_idle_audit = consumed_approval_id.is_none()
                    && match (req.service.as_str(), req.action.as_str()) {
                        ("approval", "wait") | ("mission", "wait") | ("agent", "pair_poll") => {
                            payload.get("resolved").and_then(Value::as_bool) != Some(true)
                        }
                        ("agent", "grants") => true,
                        ("ui", "poll_launch") => {
                            payload.get("has_launch").and_then(Value::as_bool) == Some(false)
                        }
                        ("ui", "trusted_prompt_poll") => {
                            payload.get("has_decision").and_then(Value::as_bool) != Some(true)
                        }
                        ("pty", "read") => match payload.get("data") {
                            Some(Value::Bytes(b)) => b.is_empty(),
                            _ => true,
                        },
                        ("js", "poll_spawn") => {
                            payload.get("job_id").and_then(Value::as_u64).unwrap_or(0) == 0
                        }
                        ("js", "poll_result") => {
                            payload.get("ready").and_then(Value::as_bool) != Some(true)
                        }
                        ("run", "append_output") => true,
                        ("run", "poll_spawn") => {
                            payload.get("run_id").and_then(Value::as_u64).unwrap_or(0) == 0
                        }
                        ("run", "poll_kills") => match payload.get("kills") {
                            Some(Value::List(items)) => items.is_empty(),
                            _ => true,
                        },
                        ("run", "wait") => {
                            payload.get("done").and_then(Value::as_bool) != Some(true)
                        }
                        ("net", "https_stream_poll") => {
                            payload
                                .get("chunk")
                                .and_then(Value::as_str)
                                .is_none_or(str::is_empty)
                                && payload.get("done").and_then(Value::as_bool) != Some(true)
                        }
                        ("net", "tcp_accept") => {
                            payload.get("conn_id").and_then(Value::as_u64).unwrap_or(0) == 0
                        }
                        ("net", "tcp_io") => {
                            payload.get("rx_len").and_then(Value::as_u64).unwrap_or(0) == 0
                                && payload
                                    .get("tx_accepted")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(0)
                                    == 0
                                && payload
                                    .get("state_code")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(3)
                                    == 0
                        }
                        ("ssh", "poll_control") => payload
                            .get("action")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .is_empty(),
                        ("sys", "poll_control") => {
                            payload.get("has_install").and_then(Value::as_bool) == Some(false)
                                && payload
                                    .get("power_action")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .is_empty()
                                && payload
                                    .get("power_mode")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .is_empty()
                                && payload
                                    .get("session_event")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .is_empty()
                                && payload
                                    .get("open_path")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .is_empty()
                                && payload.get("eject_usb").and_then(Value::as_bool) != Some(true)
                                && payload.get("kill_pid").and_then(Value::as_u64).unwrap_or(0) == 0
                                && payload
                                    .get("pty_spawn_id")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(0)
                                    == 0
                        }
                        ("sys", "install_status")
                        | ("sys", "telemetry")
                        | ("sys", "set_telemetry")
                        | ("sys", "power_info")
                        | ("sys", "set_power_info")
                        | ("sys", "tpm_info")
                        | ("sys", "set_tpm_info")
                        | ("sys", "set_diag")
                        | ("ssh", "set_runtime")
                        | ("ui", "set_scene")
                        | ("ui", "present_surface")
                        | ("ui", "present_surface_rect")
                        | ("ui", "poll_event")
                        | ("ui", "set_telemetry")
                        | ("ui", "windows")
                        | ("ui", "tree")
                        | ("ui", "shell_config")
                        | ("ui", "cursor")
                        | ("ui", "info")
                        | ("ui", "a11y_status")
                        | ("ui", "status_bar")
                        | ("session", "status") => true,
                        _ => false,
                    };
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

    /// Dispatches an authorized service call to its concrete handler.
    pub(crate) fn dispatch_call_action(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        raw_path: &str,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => self.exec_vfs_read(caller, raw_path, req),
            ("vfs", "write") => self.exec_vfs_write(caller, raw_path, req, tick),
            ("vfs", "list") => self.exec_vfs_list(caller, raw_path, req),
            ("vfs", "stat") => self.exec_vfs_stat(caller, raw_path, req),
            ("vfs", "mkdir") => self.exec_vfs_mkdir(caller, raw_path, req, tick),
            ("vfs", "unlink") => self.exec_vfs_unlink(caller, raw_path, req, tick),
            ("vfs", "rmdir") => self.exec_vfs_rmdir(caller, raw_path, req, tick),
            ("vfs", "rename") => self.exec_vfs_rename(caller, raw_path, req, tick),
            ("vfs", "vault_unlock") => self.exec_vfs_vault_unlock(req),
            ("vfs", "vault_lock") => self.exec_vfs_vault_lock(),
            ("vfs", "vault_status") => self.exec_vfs_vault_status(),
            ("vfs", "tar_create") => self.exec_vfs_tar_create(caller, raw_path, req, tick),
            ("vfs", "tar_extract") => self.exec_vfs_tar_extract(caller, raw_path, req, tick),
            ("vfs", "tar_list") => self.exec_vfs_tar_list(caller, raw_path, req),
            ("snap", "create") => self.exec_snap_create(raw_path, req),
            ("snap", "list") => self.exec_snap_list(raw_path),
            ("snap", "diff") => self.exec_snap_diff(raw_path, req),
            ("snap", "rollback") => self.exec_snap_rollback(caller, raw_path, req, tick),
            ("snap", "delete") => self.exec_snap_delete(raw_path, req),
            ("audit", "tail") => self.exec_audit_tail(req),
            ("audit", "grants") => self.exec_audit_grants(caller),
            ("audit", "revoke_pid") => self.exec_audit_revoke_pid(caller, req, tick),
            ("audit", "verify") => self.exec_audit_verify(),
            ("pkg", "install") => self.exec_pkg_install(req, tick),
            ("pkg", "rollback") => self.exec_pkg_rollback(caller, req, tick),
            ("pkg", "list") => self.exec_pkg_list(),
            ("pkg", "repo_list") => self.exec_pkg_repo_list(caller, req, tick),
            ("pkg", "fetch") => self.exec_pkg_fetch(caller, req, tick),
            ("pkg", "slots") => self.exec_pkg_slots(),
            ("pkg", "upgrade") => self.exec_pkg_upgrade(req, tick),
            ("pkg", "health_confirm") => self.exec_pkg_health_confirm(),
            ("pkg", "slot_rollback") => self.exec_pkg_slot_rollback(),
            ("pkg", "check_update") => self.exec_pkg_check_update(caller, req, tick),
            ("pkg", "sys_upgrade") => self.exec_pkg_sys_upgrade(caller, req, tick),
            ("net", "info") => self.exec_net_info(),
            ("net", "load_trust") => self.exec_net_load_trust(req),
            ("net", "allow_egress") => self.exec_net_allow_egress(req),
            ("net", "clear_egress") => self.exec_net_clear_egress(),
            ("net", "list_egress") => self.exec_net_list_egress(),
            ("net", "set_profile") => self.exec_net_set_profile(req),
            ("net", "set_static") => self.exec_net_set_static(req),
            ("net", "dhcp") => self.exec_net_dhcp(),
            ("net", "dns") => self.exec_net_dns(caller, req, tick),
            ("net", "https_get") => self.exec_net_https(caller, HttpMethod::Get, req, tick),
            ("net", "https_post") => self.exec_net_https(caller, HttpMethod::Post, req, tick),
            ("net", "ntp") => self.exec_net_ntp(caller, req, tick),
            ("net", "dns_aaaa") => self.exec_net_dns_aaaa(caller, req, tick),
            ("net", "ws_send") => self.exec_net_ws_send(caller, req, tick),
            ("net", "ping6") => self.exec_net_ping6(caller, req, tick),
            ("net", "https6") => self.exec_net_https6(caller, req, tick),
            ("net", "set_app_policy") => self.exec_net_set_app_policy(caller, req, tick),
            ("net", "list_app_policies") => self.exec_net_list_app_policies(),
            ("net", "set_doh") => self.exec_net_set_doh(req),
            ("net", "stats") => self.exec_net_stats(),
            ("net", "https_stream_start") => self.exec_net_https_stream_start(caller, req, tick),
            ("net", "https_stream_poll") => self.exec_net_https_stream_poll(caller, req),
            ("net", "wifi_status") => self.exec_net_wifi_status(),
            ("net", "wifi_scan") => self.exec_net_wifi_scan(),
            ("net", "wifi_connect") => self.exec_net_wifi_connect(req),
            ("net", "wifi_disconnect") => self.exec_net_wifi_disconnect(),
            ("net", "wifi_restart") => self.exec_net_wifi_restart(),
            ("net", "set_wifi_domain") => self.exec_net_set_wifi_domain(req),
            ("net", "bt_status") => self.exec_net_bt_status(),
            ("net", "bt_scan") => self.exec_net_bt_scan(),
            ("net", "bt_pair") => self.exec_net_bt_pair(req),
            ("net", "bt_disconnect") => self.exec_net_bt_disconnect(req),
            ("net", "set_bt_domain") => self.exec_net_set_bt_domain(req),
            ("net", "tcp_listen" | "tcp_unlisten" | "tcp_accept" | "tcp_io" | "tcp_close") => {
                self.exec_net_tcp_server(caller, req)
            }
            ("ssh", _) => self.exec_ssh_action(caller, req),
            ("ui", "info") => self.exec_ui_info(),
            ("ui", "windows") => self.exec_ui_windows(),
            ("ui", "open") => self.exec_ui_open(caller, req),
            ("ui", "activate") => self.exec_ui_activate(req),
            ("ui", "close") => self.exec_ui_close(caller, req),
            ("ui", "set_scene") => self.exec_ui_set_scene(caller, req),
            ("ui", "tree") => self.exec_ui_tree(req),
            ("ui", "action") => self.exec_ui_action(caller, req),
            ("ui", "poll_event") => self.exec_ui_poll_event(caller, req),
            ("ui", "capture") => self.exec_ui_capture(caller, req),
            ("ui", "cursor") => self.exec_ui_cursor(),
            ("ui", "resize") => self.exec_ui_resize(req),
            ("ui", "poll_launch") => self.exec_ui_poll_launch(caller),
            ("ui", "clipboard_set") => self.exec_ui_clipboard_set(req),
            ("ui", "clipboard_get") => self.exec_ui_clipboard_get(),
            ("ui", "present_surface") => self.exec_ui_present_surface(caller, req),
            ("ui", "present_surface_rect") => self.exec_ui_present_surface_rect(caller, req),
            ("ui", "keymap") => self.exec_ui_keymap(req),
            ("ui", "theme") => self.exec_ui_theme(req),
            ("ui", "notify") => self.exec_ui_notify(caller, req),
            ("ui", "status_bar") => self.exec_ui_status_bar(req),
            ("ui", "screenshot") => self.exec_ui_screenshot(req),
            ("ui", "set_display_mode") => self.exec_ui_set_display_mode(req),
            ("ui", "a11y_status") => self.exec_ui_a11y_status(),
            ("ui", "a11y_config") => self.exec_ui_a11y_config(req),
            ("ui", "a11y_log") => self.exec_ui_a11y_log(req),
            ("ui", "focus_next") => self.exec_ui_focus_next(req),
            ("ui", "monitors") => self.exec_ui_monitors(req),
            ("ui", "set_scale") => self.exec_ui_set_scale(req),
            ("ui", "shell_config") => self.exec_ui_shell_config(),
            ("ui", "set_shell_config") => self.exec_ui_set_shell_config(req),
            ("ui", "set_telemetry") => self.exec_ui_set_telemetry(req),
            ("ui", "shell_overlay") => self.exec_ui_shell_overlay(req),
            ("ui", "tiling") => self.exec_ui_tiling(req),
            ("ui", "trusted_prompt_show") => self.exec_ui_trusted_prompt_show(caller, req),
            ("ui", "trusted_prompt_poll") => self.exec_ui_trusted_prompt_poll(caller),
            ("ui", "trusted_prompt_dismiss") => self.exec_ui_trusted_prompt_dismiss(caller, req),
            ("keyring", "set") => self.exec_keyring_set(caller, req),
            ("keyring", "get") => self.exec_keyring_get(caller, req),
            ("keyring", "list") => self.exec_keyring_list(req),
            ("keyring", "delete") => self.exec_keyring_delete(caller, req),
            ("session", "status") => self.exec_session_status(),
            ("session", "lock") => self.exec_session_lock(),
            ("session", "unlock") => self.exec_session_unlock(req),
            ("session", "login") => self.exec_session_login(req),
            ("session", "logout") => self.exec_session_logout(),
            ("session", "set_password") => self.exec_session_set_password(req, tick),
            ("session", "users") => self.exec_session_users(),
            ("session", "create_user") => self.exec_session_create_user(req, tick),
            ("session", "delete_user") => self.exec_session_delete_user(req),
            ("session", "verify_admin") => self.exec_session_verify_admin(req),
            ("session", "verify_user") => self.exec_session_verify_user(req),
            ("session", "get_profile") => self.exec_session_get_profile(),
            ("session", "set_profile") => self.exec_session_set_profile(req),
            ("sys", "hw_info") => self.exec_sys_hw_info(),
            ("sys", "install_start") => self.exec_sys_install_start(req),
            ("sys", "install_status") => self.exec_sys_install_status(),
            ("sys", "power") => self.exec_sys_power(req),
            ("sys", "set_hw") => self.exec_sys_set_hw(caller, req),
            ("sys", "poll_control") => self.exec_sys_poll_control(caller),
            ("sys", "set_progress") => self.exec_sys_set_progress(caller, req),
            ("sys", "open_file") => self.exec_sys_open_file(caller, req),
            ("sys", "launch_app") => self.exec_sys_launch_app(req),
            ("sys", "set_timezone") => self.exec_sys_set_timezone(req),
            ("sys", "eject_usb") => self.exec_sys_eject_usb(),
            ("sys", "set_usb_status") => self.exec_sys_set_usb_status(caller, req),
            ("sys", "telemetry") => self.exec_sys_telemetry(),
            ("sys", "set_telemetry") => self.exec_sys_set_telemetry(caller, req),
            ("sys", "kill_app") => self.exec_sys_kill_app(req),
            ("sys", "restart_driver") => self.exec_sys_restart_driver(req),
            ("sys", "power_info") => self.exec_sys_power_info(),
            ("sys", "set_power_info") => self.exec_sys_set_power_info(caller, req),
            ("sys", "power_mode") => self.exec_sys_power_mode(req),
            ("sys", "power_sleep") => self.exec_sys_power_sleep(req),
            ("sys", "tpm_info") => self.exec_sys_tpm_info(),
            ("sys", "set_tpm_info") => self.exec_sys_set_tpm_info(caller, req),
            ("sys", "tpm_seal_check") => self.exec_sys_tpm_seal_check(req),
            ("sys", "dmesg") => self.exec_sys_dmesg(req),
            ("sys", "lspci") => self.exec_sys_lspci(),
            ("sys", "set_diag") => self.exec_sys_set_diag(caller, req),
            ("sys", "driver_domains") => self.exec_sys_driver_domains(),
            ("sys", "set_driver_domain_policy") => self.exec_sys_set_driver_domain_policy(req),
            ("audio", "info") => self.exec_audio_info(),
            ("audio", "volume") => self.exec_audio_volume(req),
            ("audio", "mute") => self.exec_audio_mute(req),
            ("audio", "channel_volume") => self.exec_audio_channel_volume(req),
            ("audio", "mixer_info") => self.exec_audio_mixer_info(),
            ("audio", "pcm_write") => self.exec_audio_pcm_write(req),
            ("audio", "mixer_flush") => self.exec_audio_mixer_flush(),
            ("audio", "tone") => self.exec_audio_tone(req),
            ("audio", "play_wav") => self.exec_audio_play_wav(caller, req, tick),
            ("audio", "mix_wav") => self.exec_audio_mix_wav(caller, req, tick),
            ("audio", "wav_info") => self.exec_audio_wav_info(caller, req, tick),
            ("audio", "capture_info") => self.exec_audio_capture_info(),
            ("audio", "capture_start") => self.exec_audio_capture_start(req),
            ("audio", "capture_read") => self.exec_audio_capture_read(req),
            ("audio", "capture_stop") => self.exec_audio_capture_stop(),
            ("pty", "open") => self.exec_pty_open(caller, req),
            ("pty", "bind_slave") => self.exec_pty_bind_slave(caller, req),
            ("pty", "spawn") => self.exec_pty_spawn(caller, req),
            ("pty", "write") => self.exec_pty_write(caller, req),
            ("pty", "read") => self.exec_pty_read(caller, req),
            ("pty", "resize") => self.exec_pty_resize(caller, req),
            ("pty", "close") => self.exec_pty_close(caller, req),
            ("pty", "info") => self.exec_pty_info(caller, req),
            ("js", "set_worker_available") => self.exec_js_set_worker_available(caller, req),
            ("js", "poll_spawn") => self.exec_js_poll_spawn(caller),
            ("js", "submit_job") => self.exec_js_submit_job(caller, req),
            ("js", "poll_result") => self.exec_js_poll_result(caller, req),
            ("js", "bind_worker") => self.exec_js_bind_worker(caller, req),
            ("js", "claim_job") => self.exec_js_claim_job(caller, req),
            ("js", "complete_job") => self.exec_js_complete_job(caller, req),
            ("approval", "list") => self.exec_approval_list(caller, tick),
            ("approval", "show") => self.exec_approval_show(caller, req, tick),
            ("approval", "approve") => self.exec_approval_approve(caller, req, tick),
            ("approval", "deny") => self.exec_approval_deny(caller, req, tick),
            ("approval", "decide") => self.exec_approval_decide_exact(caller, req, tick),
            ("approval", "execute") => self.exec_approval_execute(caller, req, tick),
            ("approval", "wait") => self.exec_approval_wait(caller, req, tick),
            ("approval", "request") => self.exec_approval_request(caller, req, tick),
            ("index", "rebuild") => self.exec_index_rebuild(raw_path),
            ("index", "search") => self.exec_index_search(raw_path, req),
            ("index", "stats") => self.exec_index_stats(),
            ("llm", "info") => self.exec_llm_info(),
            ("llm", "complete") => self.exec_llm_complete(req),
            ("ai", "info") => self.exec_ai_info(),
            ("ai", "infer") => self.exec_ai_infer(req),
            ("ai", "plan_mission") => self.exec_ai_plan_mission(req),
            ("workflow", "add_rule") => self.exec_workflow_add_rule(caller, raw_path, req),
            ("workflow", "del_rule") => self.exec_workflow_del_rule(caller, req),
            ("workflow", "list") => self.exec_workflow_list(caller),
            ("workflow", "events") => self.exec_workflow_events(caller),
            ("workflow", "run_plan") => self.exec_workflow_run_plan(caller, raw_path, req, tick),
            ("workflow", "define") => self.exec_workflow_define(caller, req, tick),
            ("workflow", "defs") => self.exec_workflow_defs(caller),
            ("workflow", "run") => self.exec_workflow_run(caller, req, tick),
            ("workflow", "runs") => self.exec_workflow_runs(caller),
            ("mission", "open" | "create") => self.exec_mission_open(caller, req, tick),
            ("mission", "status") => self.exec_mission_status(caller, req),
            ("mission", "list") => self.exec_mission_list(caller),
            ("mission", "step") => self.exec_mission_step(caller, req, tick),
            ("mission", "diff") => self.exec_mission_diff(caller, req),
            ("mission", "submit") => self.exec_mission_submit(caller, req, tick),
            ("mission", "request_changes") => self.exec_mission_request_changes(caller, req, tick),
            ("mission", "merge") => self.exec_mission_merge(caller, req, tick),
            ("mission", "refresh") => self.exec_mission_refresh(caller, req, tick),
            ("mission", "undo") => self.exec_mission_undo(caller, req, tick, false),
            ("mission", "rollback") => self.exec_mission_undo(caller, req, tick, true),
            ("mission", "discard" | "abandon") => self.exec_mission_discard(caller, req, tick),
            ("mission", "suspend") => self.exec_mission_suspend(caller, req, tick),
            ("mission", "resume") => self.exec_mission_resume(caller, req, tick),
            ("mission", "reconcile") => self.exec_mission_reconcile(caller, tick),
            ("mission", "wait") => self.exec_mission_wait(caller, req),
            ("agent", "session_open") => self.exec_agent_session_open(caller, req, tick),
            ("agent", "session_info") => self.exec_agent_session_info(caller, req, tick),
            ("agent", "session_list") => self.exec_agent_session_list(caller, tick),
            ("agent", "session_stop") => self.exec_agent_session_stop(caller, req, tick),
            ("agent", "session_confirm_run_stopped") => {
                self.exec_agent_confirm_run_stopped(caller, req, tick)
            }
            ("agent", "policy_show") => self.exec_agent_policy_show(caller),
            ("agent", "policy_reload") => self.exec_agent_policy_reload(caller),
            ("agent", "grants") => self.exec_agent_grants(caller, tick),
            ("agent", "pair_request") => self.exec_agent_pair_request(caller, req, tick),
            ("agent", "pair_poll") => self.exec_agent_pair_poll(caller, req, tick),
            ("agent", "pair_cancel") => self.exec_agent_pair_cancel(caller, req),
            ("run", _) => self.exec_run_action(caller, req, tick),
            ("apps", "wine_prefixes") => self.exec_apps_wine_prefixes(),
            ("apps", "wine_reset_prefix") => self.exec_apps_wine_reset_prefix(req),
            ("apps", "mac_prefixes") => self.exec_apps_mac_prefixes(),
            ("apps", "mac_reset_prefix") => self.exec_apps_mac_reset_prefix(req),
            ("apps", "android_profiles") => self.exec_apps_android_profiles(),
            ("apps", "android_reset_prefix") => self.exec_apps_android_reset_prefix(req),
            ("apps", "ios_prefixes") => self.exec_apps_ios_prefixes(),
            ("apps", "ios_reset_prefix") => self.exec_apps_ios_reset_prefix(req),
            ("apps", _) => self.exec_app_domain_action(caller, req),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        }
    }

    pub(super) fn lookup_idempotency(
        &self,
        subject: SubjectId,
        key: u64,
        call_hash: [u8; 32],
    ) -> Option<CallResponse> {
        let session_id = self.active_agent_session_id(subject);
        self.idempotency
            .iter()
            .rev()
            .find(|entry| {
                entry.subject == subject
                    && entry.session_id == session_id
                    && entry.key == key
                    && entry.call_hash == call_hash
            })
            .map(|entry| entry.response.clone())
    }

    pub(crate) fn store_idempotency(
        &mut self,
        subject: SubjectId,
        key: u64,
        call_hash: [u8; 32],
        response: CallResponse,
    ) {
        let session_id = self.active_agent_session_id(subject);
        if let Some(existing) = self.idempotency.iter_mut().find(|entry| {
            entry.subject == subject
                && entry.session_id == session_id
                && entry.key == key
                && entry.call_hash == call_hash
        }) {
            existing.response = response;
            return;
        }
        if self.idempotency.len() >= MAX_IDEMPOTENCY_ENTRIES {
            self.idempotency.remove(0);
        }
        self.idempotency.push(IdempotencyEntry {
            subject,
            session_id,
            key,
            call_hash,
            response,
        });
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
        let seq = self.audit.record(
            tick, subject, grant_id, service, action, resource, outcome, detail,
        );
        if let Some(entry) = self.audit.entries().last().cloned() {
            let mut line = entry.to_json_line();
            line.push('\n');
            self.persist_audit_line(line.as_bytes());
            self.audit_chain.append_entry(&mut self.fs, &entry);
        }
        seq
    }

    pub(super) fn persist_audit_line(&mut self, line: &[u8]) {
        if !self.audit_dir_ready {
            self.audit_dir_ready = matches!(
                self.fs.mkdir(AUDIT_LOG_DIR),
                Ok(_) | Err(VfsError::AlreadyExists)
            );
        }
        if self.fs.write_file(AUDIT_LOG_PATH, line, true).is_err()
            && matches!(
                self.fs.mkdir(AUDIT_LOG_DIR),
                Ok(_) | Err(VfsError::AlreadyExists)
            )
        {
            self.audit_dir_ready = true;
            let _ = self.fs.write_file(AUDIT_LOG_PATH, line, true);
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

const fn file_kind_str(kind: FileKind) -> &'static str {
    match kind {
        FileKind::File => "file",
        FileKind::Directory => "dir",
        FileKind::Symlink => "symlink",
    }
}

const fn diff_kind_str(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => "added",
        DiffKind::Removed => "removed",
        DiffKind::Modified => "modified",
    }
}

pub(super) fn format_scope(scope: &ResourceScope) -> String {
    match scope {
        ResourceScope::Workspace(path) => path.clone(),
        ResourceScope::Service(name) => format!("service:{name}"),
        ResourceScope::Process(pid) => format!("pid:{pid}"),
        ResourceScope::Global => String::from("*"),
    }
}
