// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `RBus` broker engine: first-party service schemas, `ADR-0002`
//! capability enforcement, optimistic file versioning, bounded idempotency cache,
//! and append-only audit logging persisted to `/var/audit.log`.

mod audio_approval_ops;
mod audio_capture_ops;
mod bt_ops;
pub(crate) mod diag_ops;
mod local_ai_ops;
mod net_ops;
mod ota_ops;
mod pkg_ops;
mod schema;
mod ssh_ops;
mod ui_a11y_ops;
mod ui_ops;
mod vfs_ops;
mod wifi_ops;

#[cfg(test)]
pub(crate) mod mock_fs;
#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_net;
#[cfg(test)]
mod tests_ui;

pub use schema::default_schema_registry;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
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
use rustic_sdk::vfs::{DiffEntry, DiffKind, DirEntry, FileKind, SnapshotInfo, Stat, VfsError};

use crate::app_firewall::AppFirewall;
use crate::audio_client::{AudioBackend, AudioCallError};
use crate::branch::BranchManager;
use crate::index::WorkspaceIndex;
use crate::js_ops::JsJobQueue;
use crate::llm_client::LlmBackend;
use crate::mission::MissionManager;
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
    pub(super) key: u64,
    pub(super) response: CallResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Consumed,
}

impl ApprovalState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Consumed => "consumed",
        }
    }
}

pub(super) struct ApprovalRecord {
    pub(super) id: u64,
    pub(super) subject: SubjectId,
    pub(super) service: String,
    pub(super) action: String,
    pub(super) resource: String,
    pub(super) state: ApprovalState,
    pub(super) created_tick: u64,
    pub(super) expires_tick: u64,
}

/// Core `RBus` broker state machine owning schemas, authority grants, optimistic
/// file versions, bounded idempotency cache, human approval queue, and append-only audit persistence.
pub struct BrokerEngine<F: BrokerFs> {
    pub(crate) fs: F,
    pub(super) schema: SchemaRegistry,
    pub(crate) authority: AuthorityTable,
    pub(super) audit: AuditLog,
    pub(crate) versions: BTreeMap<String, u64>,
    idempotency: Vec<IdempotencyEntry>,
    pub(super) approvals: Vec<ApprovalRecord>,
    pub(super) next_approval_id: u64,
    pub(super) audit_dir_ready: bool,
    pub(super) pkg_manager: PkgManager,
    pub(super) net: Option<Box<dyn NetBackend>>,
    pub(crate) ui: Option<Box<dyn UiBackend>>,
    pub(super) audio: Option<Box<dyn AudioBackend>>,
    pub(super) mixer: AudioMixer,
    pub(crate) llm: Option<Box<dyn LlmBackend>>,
    pub(crate) branches: BranchManager,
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
    pub(crate) power: PowerTelemetry,
    pub(crate) tpm: crate::tpm_ops::TpmTelemetry,
    pub(crate) pty: PtyManager,
    pub(crate) js: JsJobQueue,
    pub(crate) missions: MissionManager,
    pub(crate) net_stream_owners: BTreeMap<u64, SubjectId>,
    pub(crate) wifi: wifi_ops::WifiDomainState,
    pub(crate) bt: bt_ops::BtDomainState,
    pub(crate) ai_stats: local_ai_ops::LocalAiStats,
    pub(crate) ssh: ssh_ops::SshState,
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
        Self {
            fs,
            schema: default_schema_registry(),
            authority: AuthorityTable::new(),
            audit: AuditLog::new(),
            versions: BTreeMap::new(),
            idempotency: Vec::new(),
            approvals: Vec::new(),
            next_approval_id: 1,
            audit_dir_ready,
            pkg_manager: PkgManager::new(),
            net: None,
            ui: None,
            audio: None,
            mixer: AudioMixer::new(),
            llm: None,
            branches: BranchManager::new(),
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
            power: PowerTelemetry::new(),
            tpm: crate::tpm_ops::TpmTelemetry::new(),
            pty: PtyManager::new(),
            js: JsJobQueue::new(),
            missions: MissionManager::new(),
            net_stream_owners: BTreeMap::new(),
            wifi: wifi_ops::WifiDomainState::new(),
            bt: bt_ops::BtDomainState::new(),
            ai_stats: local_ai_ops::LocalAiStats::new(),
            ssh: ssh_ops::SshState::new(),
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

        if let Some(ref snap_name) = payload.snapshot_name
            && let Err(vfs_err) = self.fs.snap_create("/", snap_name)
        {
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
        match self.authority.revoke_grant(id, tick) {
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

    /// Records a `RegisterClient` attempt in the structured audit log.
    pub fn record_client_registration(
        &mut self,
        caller: CallerContext,
        target_pid: u64,
        target_is_admin: bool,
        allowed: bool,
        tick: u64,
    ) -> u64 {
        let resource = format!("pid:{target_pid}");
        let (outcome, detail) = if allowed {
            (
                AuditOutcome::Allowed,
                if target_is_admin {
                    "registered_admin"
                } else {
                    "registered_client"
                },
            )
        } else {
            (AuditOutcome::Denied, "admin_required")
        };
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "register_client",
            &resource,
            outcome,
            detail,
        )
    }

    /// Evaluates a typed `RBus` service call with full `ADR-0002` authority checks,
    /// idempotency replay, optimistic concurrency validation, and audit recording.
    pub fn handle_call(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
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
        let required_action = action_desc.required_action;

        let (scope, resource_label, raw_path) = match resolve_scope(caller, req) {
            Ok(resolved) => resolved,
            Err(err) => {
                let audit_seq = self.record_audit(
                    tick,
                    caller.subject,
                    None,
                    &req.service,
                    &req.action,
                    &req.resource,
                    AuditOutcome::from_error(err),
                    err.as_str(),
                );
                return CallResponse {
                    status: Err(err),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq,
                };
            }
        };

        // Enforce ADR-0002 authority BEFORE idempotency replay or filesystem access.
        // If a human operator previously approved a single-use ticket for this exact
        // `(subject, service, action, resource)` tuple, authorize with `confirmed = true`
        // (still enforcing live non-revoked, non-expired grant validity) and consume it.
        let mut consumed_approval_id: Option<u64> = None;
        let grant_id = if caller.is_admin {
            None
        } else {
            let preapproved_idx = self.find_approved_ticket(
                caller.subject,
                &req.service,
                &req.action,
                &resource_label,
                tick,
            );
            let effective_confirmed = req.confirmed || preapproved_idx.is_some();
            match self.authority.authorize(
                caller.subject,
                &scope,
                required_action,
                tick,
                effective_confirmed,
            ) {
                Ok(gid) => {
                    if let Some(idx) = preapproved_idx {
                        self.approvals[idx].state = ApprovalState::Consumed;
                        consumed_approval_id = Some(self.approvals[idx].id);
                    }
                    Some(gid)
                }
                Err(RBusError::ConfirmationRequired) => {
                    let approval_id = self.enqueue_pending_approval(
                        caller.subject,
                        &req.service,
                        &req.action,
                        &resource_label,
                        tick,
                    );
                    let detail = format!("approval_id={approval_id}");
                    let audit_seq = self.record_audit(
                        tick,
                        caller.subject,
                        None,
                        &req.service,
                        &req.action,
                        &resource_label,
                        AuditOutcome::from_error(RBusError::ConfirmationRequired),
                        &detail,
                    );
                    return CallResponse {
                        status: Err(RBusError::ConfirmationRequired),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("approval_id"), Value::U64(approval_id)),
                            (String::from("state"), Value::Str(String::from("pending"))),
                        ]),
                        audit_seq,
                    };
                }
                Err(err) => {
                    let audit_seq = self.record_audit(
                        tick,
                        caller.subject,
                        None,
                        &req.service,
                        &req.action,
                        &resource_label,
                        AuditOutcome::from_error(err),
                        err.as_str(),
                    );
                    return CallResponse {
                        status: Err(err),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq,
                    };
                }
            }
        };

        if let Some(key) = req.idempotency_key
            && let Some(cached) = self.lookup_idempotency(caller.subject, key)
        {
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

        let outcome = match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => self.exec_vfs_read(&raw_path),
            ("vfs", "write") => self.exec_vfs_write(&raw_path, req, tick),
            ("vfs", "list") => self.exec_vfs_list(&raw_path),
            ("vfs", "stat") => self.exec_vfs_stat(&raw_path),
            ("vfs", "mkdir") => self.exec_vfs_mkdir(&raw_path),
            ("vfs", "unlink") => self.exec_vfs_unlink(&raw_path),
            ("vfs", "rmdir") => self.exec_vfs_rmdir(&raw_path),
            ("vfs", "rename") => self.exec_vfs_rename(caller, &raw_path, req, tick),
            ("vfs", "vault_unlock") => self.exec_vfs_vault_unlock(req),
            ("vfs", "vault_lock") => self.exec_vfs_vault_lock(),
            ("vfs", "vault_status") => self.exec_vfs_vault_status(),
            ("vfs", "tar_create") => self.exec_vfs_tar_create(caller, &raw_path, req, tick),
            ("vfs", "tar_extract") => self.exec_vfs_tar_extract(caller, &raw_path, req, tick),
            ("vfs", "tar_list") => self.exec_vfs_tar_list(&raw_path),
            ("snap", "create") => self.exec_snap_create(&raw_path, req),
            ("snap", "list") => self.exec_snap_list(&raw_path),
            ("snap", "diff") => self.exec_snap_diff(&raw_path, req),
            ("snap", "rollback") => self.exec_snap_rollback(&raw_path, req),
            ("snap", "delete") => self.exec_snap_delete(&raw_path, req),
            ("audit", "tail") => self.exec_audit_tail(req),
            ("audit", "grants") => self.exec_audit_grants(caller),
            ("audit", "revoke_pid") => self.exec_audit_revoke_pid(caller, req, tick),
            ("pkg", "install") => self.exec_pkg_install(req, tick),
            ("pkg", "rollback") => self.exec_pkg_rollback(req),
            ("pkg", "list") => self.exec_pkg_list(),
            ("pkg", "repo_list") => self.exec_pkg_repo_list(req),
            ("pkg", "fetch") => self.exec_pkg_fetch(req),
            ("pkg", "slots") => self.exec_pkg_slots(),
            ("pkg", "upgrade") => self.exec_pkg_upgrade(req, tick),
            ("pkg", "health_confirm") => self.exec_pkg_health_confirm(),
            ("pkg", "slot_rollback") => self.exec_pkg_slot_rollback(),
            ("pkg", "check_update") => self.exec_pkg_check_update(req),
            ("pkg", "sys_upgrade") => self.exec_pkg_sys_upgrade(req, tick),
            ("net", "info") => self.exec_net_info(),
            ("net", "load_trust") => self.exec_net_load_trust(req),
            ("net", "allow_egress") => self.exec_net_allow_egress(req),
            ("net", "clear_egress") => self.exec_net_clear_egress(),
            ("net", "list_egress") => self.exec_net_list_egress(),
            ("net", "set_profile") => self.exec_net_set_profile(req),
            ("net", "set_static") => self.exec_net_set_static(req),
            ("net", "dhcp") => self.exec_net_dhcp(),
            ("net", "dns") => self.exec_net_dns(caller, req),
            ("net", "https_get") => self.exec_net_https(caller, HttpMethod::Get, req),
            ("net", "https_post") => self.exec_net_https(caller, HttpMethod::Post, req),
            ("net", "ntp") => self.exec_net_ntp(req),
            ("net", "dns_aaaa") => self.exec_net_dns_aaaa(caller, req),
            ("net", "ws_send") => self.exec_net_ws_send(caller, req),
            ("net", "ping6") => self.exec_net_ping6(caller, req),
            ("net", "https6") => self.exec_net_https6(caller, req),
            ("net", "set_app_policy") => self.exec_net_set_app_policy(caller, req),
            ("net", "list_app_policies") => self.exec_net_list_app_policies(),
            ("net", "set_doh") => self.exec_net_set_doh(req),
            ("net", "stats") => self.exec_net_stats(),
            ("net", "https_stream_start") => self.exec_net_https_stream_start(caller, req),
            ("net", "https_stream_poll") => self.exec_net_https_stream_poll(caller, req),
            ("net", "wifi_status") => self.exec_net_wifi_status(),
            ("net", "wifi_scan") => self.exec_net_wifi_scan(),
            ("net", "wifi_connect") => self.exec_net_wifi_connect(req),
            ("net", "wifi_disconnect") => self.exec_net_wifi_disconnect(),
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
            ("ui", "action") => self.exec_ui_action(req),
            ("ui", "poll_event") => self.exec_ui_poll_event(caller, req),
            ("ui", "capture") => self.exec_ui_capture(req),
            ("ui", "cursor") => self.exec_ui_cursor(),
            ("ui", "resize") => self.exec_ui_resize(req),
            ("ui", "poll_launch") => self.exec_ui_poll_launch(caller),
            ("ui", "clipboard_set") => self.exec_ui_clipboard_set(req),
            ("ui", "clipboard_get") => self.exec_ui_clipboard_get(),
            ("ui", "present_surface") => self.exec_ui_present_surface(caller, req),
            ("ui", "keymap") => self.exec_ui_keymap(req),
            ("ui", "theme") => self.exec_ui_theme(req),
            ("ui", "notify") => self.exec_ui_notify(req),
            ("ui", "status_bar") => self.exec_ui_status_bar(req),
            ("ui", "screenshot") => self.exec_ui_screenshot(caller, req, tick),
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
            ("keyring", "set") => self.exec_keyring_set(req),
            ("keyring", "get") => self.exec_keyring_get(req),
            ("keyring", "list") => self.exec_keyring_list(req),
            ("keyring", "delete") => self.exec_keyring_delete(req),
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
            ("session", "get_profile") => self.exec_session_get_profile(),
            ("session", "set_profile") => self.exec_session_set_profile(req),
            ("sys", "hw_info") => self.exec_sys_hw_info(),
            ("sys", "install_start") => self.exec_sys_install_start(req),
            ("sys", "install_status") => self.exec_sys_install_status(),
            ("sys", "power") => self.exec_sys_power(req),
            ("sys", "set_hw") => self.exec_sys_set_hw(caller, req),
            ("sys", "poll_control") => self.exec_sys_poll_control(caller),
            ("sys", "set_progress") => self.exec_sys_set_progress(caller, req),
            ("sys", "open_file") => self.exec_sys_open_file(req),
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
            ("pty", "spawn") => self.exec_pty_spawn(caller, req),
            ("pty", "write") => self.exec_pty_write(caller, req),
            ("pty", "read") => self.exec_pty_read(caller, req),
            ("pty", "resize") => self.exec_pty_resize(caller, req),
            ("pty", "close") => self.exec_pty_close(caller, req),
            ("pty", "info") => self.exec_pty_info(req),
            ("js", "set_worker_available") => self.exec_js_set_worker_available(caller, req),
            ("js", "poll_spawn") => self.exec_js_poll_spawn(caller),
            ("js", "submit_job") => self.exec_js_submit_job(caller, req),
            ("js", "poll_result") => self.exec_js_poll_result(caller, req),
            ("js", "claim_job") => self.exec_js_claim_job(req),
            ("js", "complete_job") => self.exec_js_complete_job(req),
            ("approval", "list") => self.exec_approval_list(caller, tick),
            ("approval", "approve") => self.exec_approval_decide(caller, req, true, tick),
            ("approval", "deny") => self.exec_approval_decide(caller, req, false, tick),
            ("branch", "create") => self.exec_branch_create(caller, &raw_path, req, tick),
            ("branch", "list") => self.exec_branch_list(),
            ("branch", "read") => self.exec_branch_read(caller, &raw_path, req),
            ("branch", "write") => self.exec_branch_write(caller, &raw_path, req),
            ("branch", "delete") => self.exec_branch_delete(caller, &raw_path, req),
            ("branch", "diff") => self.exec_branch_diff(req),
            ("branch", "merge") => self.exec_branch_merge(caller, req, tick),
            ("branch", "discard") => self.exec_branch_discard(caller, req),
            ("index", "rebuild") => self.exec_index_rebuild(&raw_path),
            ("index", "search") => self.exec_index_search(&raw_path, req),
            ("index", "stats") => self.exec_index_stats(),
            ("llm", "info") => self.exec_llm_info(),
            ("llm", "complete") => self.exec_llm_complete(req),
            ("ai", "info") => self.exec_ai_info(),
            ("ai", "infer") => self.exec_ai_infer(req),
            ("ai", "plan_mission") => self.exec_ai_plan_mission(req),
            ("workflow", "add_rule") => self.exec_workflow_add_rule(caller, &raw_path, req),
            ("workflow", "del_rule") => self.exec_workflow_del_rule(caller, req),
            ("workflow", "list") => self.exec_workflow_list(),
            ("workflow", "events") => self.exec_workflow_events(),
            ("workflow", "run_plan") => self.exec_workflow_run_plan(caller, &raw_path, req, tick),
            ("workflow", "define") => self.exec_workflow_define(caller, req, tick),
            ("workflow", "defs") => self.exec_workflow_defs(),
            ("workflow", "run") => self.exec_workflow_run(caller, req, tick),
            ("workflow", "runs") => self.exec_workflow_runs(),
            ("mission", "create") => self.exec_mission_create(caller, req, tick),
            ("mission", "list") => self.exec_mission_list(),
            ("mission", "step") => self.exec_mission_step(caller, req, tick),
            ("mission", "diff") => self.exec_mission_diff(req),
            ("mission", "merge") => self.exec_mission_merge(caller, req, tick),
            ("mission", "rollback") => self.exec_mission_rollback(caller, req, tick),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        };

        match outcome {
            Ok((new_version, payload, canonical_resource)) => {
                // Skip audit persistence on empty idle high-frequency polls (`ui.poll_launch`,
                // `ui.poll_event`, `sys.poll_control`, `sys.install_status`) so interactive GUI
                // apps and supervisor never flood `/var/audit.log` with CoW commits while idle.
                let skip_idle_audit = match (req.service.as_str(), req.action.as_str()) {
                    ("ui", "poll_launch") => {
                        payload.get("has_launch").and_then(Value::as_bool) == Some(false)
                    }
                    ("ui", "poll_event") => {
                        payload.get("has_event").and_then(Value::as_bool) == Some(false)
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
                let resp = CallResponse {
                    status: Ok(()),
                    new_version,
                    payload,
                    audit_seq,
                };
                if let Some(key) = req.idempotency_key {
                    self.store_idempotency(caller.subject, key, resp.clone());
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
                CallResponse {
                    status: Err(failure.error),
                    new_version: failure.new_version,
                    payload: failure.payload,
                    audit_seq,
                }
            }
        }
    }

    pub(super) fn lookup_idempotency(&self, subject: SubjectId, key: u64) -> Option<CallResponse> {
        self.idempotency
            .iter()
            .rev()
            .find(|entry| entry.subject == subject && entry.key == key)
            .map(|entry| entry.response.clone())
    }

    pub(super) fn store_idempotency(
        &mut self,
        subject: SubjectId,
        key: u64,
        response: CallResponse,
    ) {
        if let Some(existing) = self
            .idempotency
            .iter_mut()
            .find(|entry| entry.subject == subject && entry.key == key)
        {
            existing.response = response;
            return;
        }
        if self.idempotency.len() >= MAX_IDEMPOTENCY_ENTRIES {
            self.idempotency.remove(0);
        }
        self.idempotency.push(IdempotencyEntry {
            subject,
            key,
            response,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_audit(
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
        if let Some(entry) = self.audit.entries().last() {
            let mut line = entry.to_json_line();
            line.push('\n');
            self.persist_audit_line(line.as_bytes());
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

pub(super) fn resolve_scope(
    caller: CallerContext,
    req: &CallRequest,
) -> Result<(ResourceScope, String, String), RBusError> {
    match req.service.as_str() {
        "vfs" => {
            if matches!(
                req.action.as_str(),
                "vault_unlock" | "vault_lock" | "vault_status"
            ) {
                return Ok((
                    ResourceScope::Workspace(String::from("/vault")),
                    String::from("/vault"),
                    String::from("/vault"),
                ));
            }
            let raw = extract_path(req, false, caller.is_admin)?;
            Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
        }
        "snap" => {
            let raw = extract_path(req, true, caller.is_admin)?;
            Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
        }
        "audit" => Ok((
            ResourceScope::Service(String::from("audit")),
            String::from("audit"),
            String::new(),
        )),
        "net" => match req.action.as_str() {
            "tcp_listen" | "tcp_unlisten" | "tcp_accept" | "tcp_io" | "tcp_close" => Ok((
                ResourceScope::Service(String::from("net_listen")),
                String::from("service:net_listen"),
                String::new(),
            )),
            _ => Ok((
                ResourceScope::Service(String::from("net")),
                String::from("service:net"),
                String::new(),
            )),
        },
        "audio" => match req.action.as_str() {
            "capture_info" | "capture_start" | "capture_read" | "capture_stop" => Ok((
                ResourceScope::Service(String::from("audio_capture")),
                String::from("service:audio_capture"),
                String::new(),
            )),
            _ => Ok((
                ResourceScope::Service(String::from("audio")),
                String::from("service:audio"),
                String::new(),
            )),
        },
        "branch" => match req.action.as_str() {
            "merge" => Ok((
                ResourceScope::Service(String::from("branch")),
                String::from("service:branch"),
                String::new(),
            )),
            "read" | "write" | "delete" => {
                let raw = extract_path(req, false, caller.is_admin)?;
                Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
            }
            "create" => {
                let scope = match req.arg("scope") {
                    Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                    _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                        req.resource.clone()
                    }
                    _ => String::from("/work"),
                };
                Ok((
                    ResourceScope::Workspace(scope.clone()),
                    scope.clone(),
                    scope,
                ))
            }
            _ => {
                let scope = if !req.resource.is_empty() && req.resource.starts_with('/') {
                    req.resource.clone()
                } else {
                    String::from("/work")
                };
                Ok((
                    ResourceScope::Workspace(scope.clone()),
                    scope.clone(),
                    scope,
                ))
            }
        },
        "index" => {
            let scope = match req.arg("path") {
                Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                    req.resource.clone()
                }
                _ => String::from("/work"),
            };
            Ok((
                ResourceScope::Workspace(scope.clone()),
                scope.clone(),
                scope,
            ))
        }
        "workflow" => match req.action.as_str() {
            "add_rule" => {
                let raw = extract_path(req, false, caller.is_admin)?;
                Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
            }
            _ => {
                let scope = match req.arg("path") {
                    Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                    _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                        req.resource.clone()
                    }
                    _ => String::from("/work"),
                };
                Ok((
                    ResourceScope::Workspace(scope.clone()),
                    scope.clone(),
                    scope,
                ))
            }
        },
        svc @ ("pkg" | "ui" | "pty" | "js" | "mission" | "approval" | "llm" | "ai" | "keyring"
        | "session" | "sys" | "ssh") => Ok((
            ResourceScope::Service(String::from(svc)),
            format!("service:{svc}"),
            String::new(),
        )),
        _ => Err(RBusError::NotFound),
    }
}

pub(super) fn extract_path(
    req: &CallRequest,
    default_root: bool,
    is_admin: bool,
) -> Result<String, RBusError> {
    let path_arg = match req.arg("path") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => Some(s.as_str()),
        _ => return Err(RBusError::Invalid),
    };
    if let Some(p) = path_arg {
        if !req.resource.is_empty() && req.resource != p {
            return Err(if is_admin {
                RBusError::Invalid
            } else {
                RBusError::Denied
            });
        }
        if p.is_empty() {
            return Err(RBusError::Invalid);
        }
        return Ok(String::from(p));
    }
    if !req.resource.is_empty() {
        return Ok(req.resource.clone());
    }
    if default_root {
        Ok(String::from("/"))
    } else {
        Err(RBusError::Invalid)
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
