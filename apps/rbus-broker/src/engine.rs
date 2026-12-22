// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `RBus` broker engine: first-party service schemas, `ADR-0002`
//! capability enforcement, optimistic file versioning, bounded idempotency cache,
//! and append-only audit logging persisted to `/var/audit.log`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, AuditLog, AuditOutcome, AuthorityTable, CallRequest, CallResponse,
    GrantId, GrantIssuePayload, ParamDesc, ParamType, RBusError, ResourceScope, SchemaRegistry,
    ServiceDesc, SubjectId, Value, encode_grant_records, encode_service_list,
    normalize_workspace_path,
};
use rustic_sdk::vfs::{DiffEntry, DiffKind, DirEntry, FileKind, SnapshotInfo, Stat, VfsError};

/// Monotonic kernel boot generation assigned to all live subjects in this boot.
pub const BOOT_GEN: u64 = 1;
/// Directory created on `RusticFS` to hold the append-only JSONL audit log.
pub const AUDIT_LOG_DIR: &str = "/var";
/// On-disk JSONL audit trail path persisted on `RusticFS`.
pub const AUDIT_LOG_PATH: &str = "/var/audit.log";
/// Maximum cached `(SubjectId, idempotency_key)` responses retained in memory.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 256;
/// Default entry count returned by `audit.tail` when `limit` is omitted.
pub const DEFAULT_AUDIT_TAIL_LIMIT: usize = 20;
/// Upper bound on entries returned by a single `audit.tail` or `AuditTail` call.
pub const MAX_AUDIT_TAIL_LIMIT: usize = 256;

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
        | VfsError::SnapshotExists => RBusError::Invalid,
        VfsError::NoSpace | VfsError::QuotaExceeded | VfsError::Busy => RBusError::Full,
        VfsError::Unsupported => RBusError::Unsupported,
        VfsError::Io | VfsError::Corrupt | VfsError::Checksum | VfsError::BadHandle => {
            RBusError::Io
        }
    }
}

/// Builds the default first-party [`SchemaRegistry`] (`vfs`, `snap`, `audit`).
pub fn default_schema_registry() -> SchemaRegistry {
    let mut registry = SchemaRegistry::new();

    registry.register(ServiceDesc {
        name: String::from("vfs"),
        version: String::from("0.1.0"),
        description: String::from("Capability-scoped RusticFS and VFS file operations"),
        actions: vec![
            ActionDesc {
                name: String::from("read"),
                description: String::from("Read UTF-8 file contents and optimistic version"),
                required_action: ActionMask::READ,
                params: vec![param("path", ParamType::Str, true, "Absolute file path")],
            },
            ActionDesc {
                name: String::from("write"),
                description: String::from(
                    "Write file contents with optional expected_version and idempotency_key",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("path", ParamType::Str, true, "Absolute file path"),
                    param("content", ParamType::Str, true, "File content to write"),
                    param(
                        "expected_version",
                        ParamType::U64,
                        false,
                        "Optimistic concurrency version precondition",
                    ),
                    param(
                        "idempotency_key",
                        ParamType::U64,
                        false,
                        "Client-supplied idempotency key for safe retries",
                    ),
                    param(
                        "append",
                        ParamType::Bool,
                        false,
                        "Append to existing file instead of truncating",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from("List entries in a directory"),
                required_action: ActionMask::READ,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    true,
                    "Absolute directory path",
                )],
            },
            ActionDesc {
                name: String::from("stat"),
                description: String::from("Query file or directory metadata"),
                required_action: ActionMask::READ,
                params: vec![param("path", ParamType::Str, true, "Absolute path")],
            },
            ActionDesc {
                name: String::from("mkdir"),
                description: String::from("Create a directory"),
                required_action: ActionMask::CREATE,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    true,
                    "Absolute directory path",
                )],
            },
            ActionDesc {
                name: String::from("unlink"),
                description: String::from("Delete a regular file"),
                required_action: ActionMask::DELETE,
                params: vec![param("path", ParamType::Str, true, "Absolute file path")],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("snap"),
        version: String::from("0.1.0"),
        description: String::from("RusticFS copy-on-write snapshot management"),
        actions: vec![
            ActionDesc {
                name: String::from("create"),
                description: String::from("Create an O(1) copy-on-write snapshot"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    param("name", ParamType::Str, true, "Snapshot name"),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from("List snapshots on a filesystem mount"),
                required_action: ActionMask::READ,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    false,
                    "Mount or workspace path (defaults to '/')",
                )],
            },
            ActionDesc {
                name: String::from("diff"),
                description: String::from("Compute structural diff between two snapshots or live"),
                required_action: ActionMask::READ,
                params: vec![
                    param(
                        "from",
                        ParamType::Str,
                        false,
                        "Base snapshot name (omit for live tree)",
                    ),
                    param(
                        "to",
                        ParamType::Str,
                        false,
                        "Target snapshot name (omit for live tree)",
                    ),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("rollback"),
                description: String::from("Roll back the filesystem mount to a named snapshot"),
                required_action: ActionMask::ROLLBACK,
                params: vec![
                    param("name", ParamType::Str, true, "Snapshot name to restore"),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("delete"),
                description: String::from("Delete a named snapshot"),
                required_action: ActionMask::DELETE,
                params: vec![
                    param("name", ParamType::Str, true, "Snapshot name to delete"),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("audit"),
        version: String::from("0.1.0"),
        description: String::from("Append-only structured RBus audit log"),
        actions: vec![ActionDesc {
            name: String::from("tail"),
            description: String::from("Read recent structured audit log entries"),
            required_action: ActionMask::AUDIT_READ,
            params: vec![param(
                "limit",
                ParamType::U64,
                false,
                "Maximum number of recent entries to return",
            )],
        }],
    });

    registry
}

fn param(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

struct IdempotencyEntry {
    subject: SubjectId,
    key: u64,
    response: CallResponse,
}

/// Core `RBus` broker state machine owning schemas, authority grants, optimistic
/// file versions, bounded idempotency cache, and append-only audit persistence.
pub struct BrokerEngine<F: BrokerFs> {
    fs: F,
    schema: SchemaRegistry,
    authority: AuthorityTable,
    audit: AuditLog,
    versions: BTreeMap<String, u64>,
    idempotency: Vec<IdempotencyEntry>,
    audit_dir_ready: bool,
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
            audit_dir_ready,
        }
    }

    /// Borrows the underlying filesystem backend (primarily for host tests).
    pub fn fs(&self) -> &F {
        &self.fs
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
        let grant_id = if caller.is_admin {
            None
        } else {
            match self.authority.authorize(
                caller.subject,
                &scope,
                required_action,
                tick,
                req.confirmed,
            ) {
                Ok(gid) => Some(gid),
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
            ("vfs", "write") => self.exec_vfs_write(&raw_path, req),
            ("vfs", "list") => self.exec_vfs_list(&raw_path),
            ("vfs", "stat") => self.exec_vfs_stat(&raw_path),
            ("vfs", "mkdir") => self.exec_vfs_mkdir(&raw_path),
            ("vfs", "unlink") => self.exec_vfs_unlink(&raw_path),
            ("snap", "create") => self.exec_snap_create(&raw_path, req),
            ("snap", "list") => self.exec_snap_list(&raw_path),
            ("snap", "diff") => self.exec_snap_diff(&raw_path, req),
            ("snap", "rollback") => self.exec_snap_rollback(&raw_path, req),
            ("snap", "delete") => self.exec_snap_delete(&raw_path, req),
            ("audit", "tail") => self.exec_audit_tail(req),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        };

        match outcome {
            Ok((new_version, payload, canonical_resource)) => {
                let audit_seq = self.record_audit(
                    tick,
                    caller.subject,
                    grant_id,
                    &req.service,
                    &req.action,
                    &canonical_resource,
                    AuditOutcome::Allowed,
                    "ok",
                );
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

    fn exec_vfs_read(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let bytes = self
            .fs
            .read_file(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let version = *self.versions.entry(norm.clone()).or_insert(1);
        let size = bytes.len() as u64;
        let content = match String::from_utf8(bytes) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("content"), content),
            (String::from("size"), Value::U64(size)),
            (String::from("version"), Value::U64(version)),
        ]);
        Ok((Some(version), payload, norm))
    }

    fn exec_vfs_write(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let data = match req.arg("content") {
            Some(Value::Str(s)) => s.as_bytes(),
            Some(Value::Bytes(b)) => b.as_slice(),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "missing_content")),
        };
        let append = match req.arg("append") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_append")),
        };

        let current_version = if let Some(&ver) = self.versions.get(&norm) {
            ver
        } else {
            match self.fs.stat(&norm) {
                Ok(st) if st.kind == FileKind::File => {
                    self.versions.insert(norm.clone(), 1);
                    1
                }
                Ok(_) => return Err(ExecFailure::simple(RBusError::Invalid, "is_directory")),
                Err(VfsError::NotFound) => 0,
                Err(err) => return Err(ExecFailure::from_err(map_vfs_error(err))),
            }
        };

        if let Some(expected) = req.expected_version
            && expected != current_version
        {
            return Err(ExecFailure {
                error: RBusError::Conflict,
                detail: "expected_version_mismatch",
                new_version: Some(current_version),
                payload: Value::Map(vec![
                    (String::from("current_version"), Value::U64(current_version)),
                    (String::from("expected_version"), Value::U64(expected)),
                ]),
            });
        }

        self.fs
            .write_file(&norm, data, append)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let new_version = current_version.saturating_add(1);
        self.versions.insert(norm.clone(), new_version);

        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("bytes_written"), Value::U64(data.len() as u64)),
            (String::from("version"), Value::U64(new_version)),
        ]);
        Ok((Some(new_version), payload, norm))
    }

    fn exec_vfs_list(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let entries = self
            .fs
            .readdir(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let items = entries
            .into_iter()
            .map(|entry| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(entry.name)),
                    (String::from("ino"), Value::U64(entry.ino)),
                    (
                        String::from("kind"),
                        Value::Str(String::from(file_kind_str(entry.kind))),
                    ),
                    (String::from("size"), Value::U64(entry.size)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("entries"), Value::List(items)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_vfs_stat(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let st = self
            .fs
            .stat(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let file_version = if st.kind == FileKind::File {
            Some(*self.versions.entry(norm.clone()).or_insert(1))
        } else {
            None
        };
        let mut fields = vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("ino"), Value::U64(st.ino)),
            (
                String::from("kind"),
                Value::Str(String::from(file_kind_str(st.kind))),
            ),
            (String::from("size"), Value::U64(st.size)),
            (String::from("blocks"), Value::U64(st.blocks)),
            (String::from("mode"), Value::U64(u64::from(st.mode))),
            (String::from("links"), Value::U64(u64::from(st.links))),
            (String::from("generation"), Value::U64(st.generation)),
        ];
        if let Some(ver) = file_version {
            fields.push((String::from("version"), Value::U64(ver)));
        }
        Ok((file_version, Value::Map(fields), norm))
    }

    fn exec_vfs_mkdir(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let ino = self
            .fs
            .mkdir(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("ino"), Value::U64(ino)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_vfs_unlink(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        self.fs
            .unlink(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        self.versions.remove(&norm);
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("unlinked"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_snap_create(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let name = require_str_arg(req, "name")?;
        let (id, generation) = self
            .fs
            .snap_create(&norm, name)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("id"), Value::U64(id)),
            (String::from("generation"), Value::U64(generation)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_snap_list(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let snaps = self
            .fs
            .snap_list(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let items = snaps
            .into_iter()
            .map(|snap| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(snap.id)),
                    (String::from("name"), Value::Str(snap.name)),
                    (String::from("generation"), Value::U64(snap.generation)),
                    (String::from("created_tick"), Value::U64(snap.created_tick)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("snapshots"), Value::List(items))]);
        Ok((None, payload, norm))
    }

    fn exec_snap_diff(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let from = optional_str_arg(req, "from")?;
        let to = optional_str_arg(req, "to")?;
        let diffs = self
            .fs
            .snap_diff(&norm, from, to)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let items = diffs
            .into_iter()
            .map(|entry| {
                Value::Map(vec![
                    (String::from("path"), Value::Str(entry.path)),
                    (String::from("ino"), Value::U64(entry.ino)),
                    (
                        String::from("kind"),
                        Value::Str(String::from(diff_kind_str(entry.kind))),
                    ),
                    (
                        String::from("file_kind"),
                        Value::Str(String::from(file_kind_str(entry.file_kind))),
                    ),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("entries"), Value::List(items))]);
        Ok((None, payload, norm))
    }

    fn exec_snap_rollback(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let name = require_str_arg(req, "name")?;
        self.fs
            .snap_rollback(&norm, name)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        self.versions.clear();
        self.idempotency.clear();
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("rolled_back"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_snap_delete(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let name = require_str_arg(req, "name")?;
        self.fs
            .snap_delete(&norm, name)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("deleted"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_audit_tail(&self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let limit = match req.arg("limit") {
            None | Some(Value::Null) => DEFAULT_AUDIT_TAIL_LIMIT,
            Some(Value::U64(n)) => usize::try_from(*n)
                .unwrap_or(MAX_AUDIT_TAIL_LIMIT)
                .min(MAX_AUDIT_TAIL_LIMIT),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_limit")),
        };
        let items = self
            .audit
            .tail(limit)
            .iter()
            .map(|entry| {
                Value::Map(vec![
                    (String::from("seq"), Value::U64(entry.seq)),
                    (String::from("tick"), Value::U64(entry.tick)),
                    (String::from("boot_gen"), Value::U64(entry.subject.boot_gen)),
                    (String::from("pid"), Value::U64(entry.subject.pid)),
                    (
                        String::from("grant_id"),
                        match entry.grant_id {
                            Some(id) => Value::U64(id.raw()),
                            None => Value::Null,
                        },
                    ),
                    (String::from("service"), Value::Str(entry.service.clone())),
                    (String::from("action"), Value::Str(entry.action.clone())),
                    (String::from("resource"), Value::Str(entry.resource.clone())),
                    (
                        String::from("outcome"),
                        Value::Str(String::from(entry.outcome.as_str())),
                    ),
                    (String::from("detail"), Value::Str(entry.detail.clone())),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("entries"), Value::List(items))]);
        Ok((None, payload, String::from("audit")))
    }

    fn lookup_idempotency(&self, subject: SubjectId, key: u64) -> Option<CallResponse> {
        self.idempotency
            .iter()
            .rev()
            .find(|entry| entry.subject == subject && entry.key == key)
            .map(|entry| entry.response.clone())
    }

    fn store_idempotency(&mut self, subject: SubjectId, key: u64, response: CallResponse) {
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
    fn record_audit(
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

    fn persist_audit_line(&mut self, line: &[u8]) {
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

type ExecSuccess = (Option<u64>, Value, String);

struct ExecFailure {
    error: RBusError,
    detail: &'static str,
    new_version: Option<u64>,
    payload: Value,
}

impl ExecFailure {
    fn simple(error: RBusError, detail: &'static str) -> Self {
        Self {
            error,
            detail,
            new_version: None,
            payload: Value::Null,
        }
    }

    fn from_err(error: RBusError) -> Self {
        Self::simple(error, error.as_str())
    }
}

fn resolve_scope(
    caller: CallerContext,
    req: &CallRequest,
) -> Result<(ResourceScope, String, String), RBusError> {
    match req.service.as_str() {
        "vfs" => {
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
        _ => Err(RBusError::NotFound),
    }
}

fn extract_path(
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

fn require_str_arg<'a>(req: &'a CallRequest, key: &str) -> Result<&'a str, ExecFailure> {
    match req.arg(key) {
        Some(Value::Str(s)) if !s.is_empty() => Ok(s.as_str()),
        _ => Err(ExecFailure::simple(RBusError::Invalid, "missing_argument")),
    }
}

fn optional_str_arg<'a>(req: &'a CallRequest, key: &str) -> Result<Option<&'a str>, ExecFailure> {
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
    }
}

const fn diff_kind_str(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => "added",
        DiffKind::Removed => "removed",
        DiffKind::Modified => "modified",
    }
}

fn format_scope(scope: &ResourceScope) -> String {
    match scope {
        ResourceScope::Workspace(path) => path.clone(),
        ResourceScope::Service(name) => format!("service:{name}"),
        ResourceScope::Process(pid) => format!("pid:{pid}"),
        ResourceScope::Global => String::from("*"),
    }
}

#[cfg(test)]
pub(crate) mod mock_fs {
    use super::*;
    use alloc::collections::BTreeSet;

    #[derive(Clone)]
    pub(crate) struct MockSnapshot {
        pub(crate) info: SnapshotInfo,
        pub(crate) files: BTreeMap<String, Vec<u8>>,
    }

    #[derive(Clone, Default)]
    pub(crate) struct MockFs {
        pub(crate) files: BTreeMap<String, Vec<u8>>,
        pub(crate) dirs: BTreeSet<String>,
        pub(crate) snapshots: BTreeMap<String, MockSnapshot>,
        next_ino: u64,
        next_snap_id: u64,
    }

    impl MockFs {
        pub(crate) fn new() -> Self {
            let mut dirs = BTreeSet::new();
            dirs.insert(String::from("/"));
            Self {
                files: BTreeMap::new(),
                dirs,
                snapshots: BTreeMap::new(),
                next_ino: 2,
                next_snap_id: 1,
            }
        }

        pub(crate) fn seed_file(&mut self, path: &str, data: &[u8]) {
            let norm = normalize_workspace_path(path).unwrap();
            let mut cur = String::new();
            let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
            for part in &parts[..parts.len().saturating_sub(1)] {
                cur.push('/');
                cur.push_str(part);
                self.dirs.insert(cur.clone());
            }
            self.files.insert(norm, data.to_vec());
        }
    }

    impl BrokerFs for MockFs {
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            if self.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            self.files.get(path).cloned().ok_or(VfsError::NotFound)
        }

        fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            if self.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            let parent = match path.rfind('/') {
                Some(0) | None => "/",
                Some(idx) => &path[..idx],
            };
            if !self.dirs.contains(parent) {
                return Err(VfsError::NotFound);
            }
            if append {
                self.files
                    .entry(String::from(path))
                    .or_default()
                    .extend_from_slice(data);
            } else {
                self.files.insert(String::from(path), data.to_vec());
            }
            Ok(())
        }

        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            if !self.dirs.contains(path) {
                return Err(if self.files.contains_key(path) {
                    VfsError::NotDirectory
                } else {
                    VfsError::NotFound
                });
            }
            let prefix = if path == "/" {
                String::from("/")
            } else {
                format!("{path}/")
            };
            let mut out = Vec::new();
            for dir in &self.dirs {
                if let Some(rest) = dir.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    out.push(DirEntry {
                        name: String::from(rest),
                        ino: 10,
                        kind: FileKind::Directory,
                        size: 0,
                    });
                }
            }
            for (file, bytes) in &self.files {
                if let Some(rest) = file.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    out.push(DirEntry {
                        name: String::from(rest),
                        ino: 20,
                        kind: FileKind::File,
                        size: bytes.len() as u64,
                    });
                }
            }
            Ok(out)
        }

        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            if self.dirs.contains(path) {
                return Ok(Stat {
                    ino: 1,
                    kind: FileKind::Directory,
                    size: 0,
                    blocks: 0,
                    mode: 0o755,
                    links: 2,
                    generation: 1,
                    created_tick: 1,
                    modified_tick: 1,
                });
            }
            let data = self.files.get(path).ok_or(VfsError::NotFound)?;
            Ok(Stat {
                ino: 2,
                kind: FileKind::File,
                size: data.len() as u64,
                blocks: (data.len() as u64).div_ceil(4096),
                mode: 0o644,
                links: 1,
                generation: 1,
                created_tick: 1,
                modified_tick: 1,
            })
        }

        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            if self.dirs.contains(path) || self.files.contains_key(path) {
                return Err(VfsError::AlreadyExists);
            }
            let parent = match path.rfind('/') {
                Some(0) | None => "/",
                Some(idx) => &path[..idx],
            };
            if !self.dirs.contains(parent) {
                return Err(VfsError::NotFound);
            }
            self.dirs.insert(String::from(path));
            let ino = self.next_ino;
            self.next_ino += 1;
            Ok(ino)
        }

        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            if self.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            self.files.remove(path).ok_or(VfsError::NotFound)?;
            Ok(())
        }

        fn snap_create(&mut self, _path: &str, name: &str) -> Result<(u64, u64), VfsError> {
            if name.is_empty() || name.contains('/') {
                return Err(VfsError::InvalidName);
            }
            if self.snapshots.contains_key(name) {
                return Err(VfsError::SnapshotExists);
            }
            let id = self.next_snap_id;
            self.next_snap_id += 1;
            let info = SnapshotInfo {
                id,
                name: String::from(name),
                root_tree_block: id,
                generation: id,
                created_tick: id * 10,
            };
            self.snapshots.insert(
                String::from(name),
                MockSnapshot {
                    info,
                    files: self.files.clone(),
                },
            );
            Ok((id, id))
        }

        fn snap_list(&mut self, _path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Ok(self
                .snapshots
                .values()
                .map(|snap| snap.info.clone())
                .collect())
        }

        fn snap_diff(
            &mut self,
            _path: &str,
            from: Option<&str>,
            to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            let left = match from {
                Some(name) => {
                    &self
                        .snapshots
                        .get(name)
                        .ok_or(VfsError::SnapshotNotFound)?
                        .files
                }
                None => &self.files,
            };
            let right = match to {
                Some(name) => {
                    &self
                        .snapshots
                        .get(name)
                        .ok_or(VfsError::SnapshotNotFound)?
                        .files
                }
                None => &self.files,
            };
            let mut diffs = Vec::new();
            for (path, data) in right {
                match left.get(path) {
                    None => diffs.push(DiffEntry {
                        path: path.clone(),
                        ino: 2,
                        kind: DiffKind::Added,
                        file_kind: FileKind::File,
                    }),
                    Some(prev) if prev != data => diffs.push(DiffEntry {
                        path: path.clone(),
                        ino: 2,
                        kind: DiffKind::Modified,
                        file_kind: FileKind::File,
                    }),
                    Some(_) => {}
                }
            }
            for path in left.keys() {
                if !right.contains_key(path) {
                    diffs.push(DiffEntry {
                        path: path.clone(),
                        ino: 2,
                        kind: DiffKind::Removed,
                        file_kind: FileKind::File,
                    });
                }
            }
            Ok(diffs)
        }

        fn snap_rollback(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
            let files = self
                .snapshots
                .get(name)
                .ok_or(VfsError::SnapshotNotFound)?
                .files
                .clone();
            self.files = files;
            Ok(())
        }

        fn snap_delete(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
            self.snapshots
                .remove(name)
                .ok_or(VfsError::SnapshotNotFound)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock_fs::MockFs;
    use super::*;
    use rustic_rbus::{AutonomyMode, ConfirmationPolicy};

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 7),
        is_admin: false,
    };

    fn seeded_engine() -> BrokerEngine<MockFs> {
        let mut fs = MockFs::new();
        fs.seed_file("/work/alpha/doc.txt", b"initial alpha content\n");
        fs.seed_file("/work/beta/secret.txt", b"top secret beta\n");
        BrokerEngine::new(fs)
    }

    fn vfs_read_req(path: &str) -> CallRequest {
        CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from(path),
            args: vec![(String::from("path"), Value::Str(String::from(path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn vfs_write_req(
        path: &str,
        content: &str,
        expected_version: Option<u64>,
        idempotency_key: Option<u64>,
    ) -> CallRequest {
        CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from(path),
            args: vec![
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("content"), Value::Str(String::from(content))),
            ],
            expected_version,
            idempotency_key,
            confirmed: false,
        }
    }

    #[test]
    fn default_schema_exposes_all_first_party_services_and_actions() {
        let reg = default_schema_registry();
        assert_eq!(reg.list_services(), vec!["vfs", "snap", "audit"]);

        let vfs = reg.describe("vfs").unwrap();
        let vfs_actions: Vec<&str> = vfs.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            vfs_actions,
            vec!["read", "write", "list", "stat", "mkdir", "unlink"]
        );

        let snap = reg.describe("snap").unwrap();
        let snap_actions: Vec<&str> = snap.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            snap_actions,
            vec!["create", "list", "diff", "rollback", "delete"]
        );

        let audit = reg.describe("audit").unwrap();
        assert_eq!(audit.actions.len(), 1);
        assert_eq!(audit.actions[0].name, "tail");
        assert_eq!(audit.actions[0].required_action, ActionMask::AUDIT_READ);
    }

    #[test]
    fn enforces_scoped_grants_path_traversal_denial_and_admin_isolation() {
        let mut engine = seeded_engine();

        // Non-admin cannot issue/revoke/list grants or tail raw audit control op.
        let grant_payload = GrantIssuePayload {
            subject: AGENT.subject,
            scope: ResourceScope::workspace("/work/alpha").unwrap(),
            actions: ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(60_000),
            snapshot_name: Some(String::from("agent-base")),
        };
        assert_eq!(
            engine
                .handle_grant_issue(AGENT, grant_payload.clone(), 10)
                .unwrap_err()
                .0,
            RBusError::Denied
        );
        assert_eq!(
            engine
                .handle_grant_revoke(AGENT, GrantId(1), 11)
                .unwrap_err()
                .0,
            RBusError::Denied
        );
        assert_eq!(
            engine
                .handle_revoke_subject(AGENT, AGENT.subject, 12)
                .unwrap_err()
                .0,
            RBusError::Denied
        );
        assert_eq!(engine.handle_grant_list(AGENT), Err(RBusError::Denied));
        assert_eq!(engine.handle_audit_tail(AGENT, 10), Err(RBusError::Denied));

        // Admin issues grant with automatic pre-grant snapshot `agent-base`.
        let (gid, _) = engine
            .handle_grant_issue(ADMIN, grant_payload, 20)
            .expect("admin grant issue");
        assert_eq!(gid, GrantId(1));
        assert!(engine.fs().snapshots.contains_key("agent-base"));

        // Agent reads authorized file -> version 1.
        let read_ok = engine.handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 21);
        assert_eq!(read_ok.status, Ok(()));
        assert_eq!(read_ok.new_version, Some(1));
        assert_eq!(
            read_ok.payload.get("content").and_then(Value::as_str),
            Some("initial alpha content\n")
        );
        assert_eq!(
            read_ok.payload.get("version").and_then(Value::as_u64),
            Some(1)
        );

        // Agent denied outside grant scope AND on path traversal.
        let denied_beta = engine.handle_call(AGENT, &vfs_read_req("/work/beta/secret.txt"), 22);
        assert_eq!(denied_beta.status, Err(RBusError::Denied));
        assert!(denied_beta.audit_seq > read_ok.audit_seq);

        let denied_traversal =
            engine.handle_call(AGENT, &vfs_read_req("/work/alpha/../beta/secret.txt"), 23);
        assert_eq!(denied_traversal.status, Err(RBusError::Denied));

        // Agent denied for ungranted actions (`DELETE`, `ROLLBACK`).
        let unlink_req = CallRequest {
            service: String::from("vfs"),
            action: String::from("unlink"),
            resource: String::from("/work/alpha/doc.txt"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/alpha/doc.txt")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &unlink_req, 24).status,
            Err(RBusError::Denied)
        );

        let rollback_req = CallRequest {
            service: String::from("snap"),
            action: String::from("rollback"),
            resource: String::from("/work/alpha"),
            args: vec![(String::from("name"), Value::Str(String::from("agent-base")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &rollback_req, 25).status,
            Err(RBusError::Denied)
        );
    }

    #[test]
    fn optimistic_concurrency_idempotency_and_human_override_work_together() {
        let mut engine = seeded_engine();
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(60_000),
                    snapshot_name: None,
                },
                10,
            )
            .unwrap();

        let r1 = engine.handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 11);
        assert_eq!(r1.new_version, Some(1));

        // Agent write v1 -> v2 with idempotency key 42.
        let w_req = vfs_write_req("/work/alpha/doc.txt", "agent edit 1\n", Some(1), Some(42));
        let w1 = engine.handle_call(AGENT, &w_req, 12);
        assert_eq!(w1.status, Ok(()));
        assert_eq!(w1.new_version, Some(2));
        assert_eq!(
            engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
            b"agent edit 1\n"
        );

        // Idempotent retry of the exact same write returns prior CallResponse with no conflict.
        let w1_retry = engine.handle_call(AGENT, &w_req, 13);
        assert_eq!(w1_retry, w1);

        // Human concurrent edit bumps v2 -> v3.
        let human_write = vfs_write_req("/work/alpha/doc.txt", "human override", None, None);
        let h1 = engine.handle_call(ADMIN, &human_write, 14);
        assert_eq!(h1.status, Ok(()));
        assert_eq!(h1.new_version, Some(3));

        // Stale agent write expecting v2 fails with Conflict and preserves human content!
        let stale_req = vfs_write_req(
            "/work/alpha/doc.txt",
            "stale overwrite\n",
            Some(2),
            Some(99),
        );
        let conflict = engine.handle_call(AGENT, &stale_req, 15);
        assert_eq!(conflict.status, Err(RBusError::Conflict));
        assert_eq!(conflict.new_version, Some(3));
        assert_eq!(
            conflict
                .payload
                .get("current_version")
                .and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(
            conflict
                .payload
                .get("expected_version")
                .and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
            b"human override"
        );

        // Verify persisted JSONL audit log recorded conflict and allowed events.
        let persisted = engine.fs().files.get(AUDIT_LOG_PATH).unwrap();
        let persisted_text = core::str::from_utf8(persisted).unwrap();
        assert!(persisted_text.contains("\"outcome\":\"conflict\""));
        assert!(persisted_text.contains("\"outcome\":\"allowed\""));
    }

    #[test]
    fn instant_revocation_expiry_and_confirmation_enforcement() {
        let mut engine = seeded_engine();
        let (gid, _) = engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::Required,
                    expires_tick: Some(100),
                    snapshot_name: None,
                },
                10,
            )
            .unwrap();

        // Confirmation required blocks unconfirmed calls, permits confirmed calls.
        let mut req = vfs_write_req("/work/alpha/doc.txt", "confirmed\n", Some(1), Some(7));
        assert_eq!(
            engine.handle_call(AGENT, &req, 20).status,
            Err(RBusError::ConfirmationRequired)
        );
        req.confirmed = true;
        assert_eq!(engine.handle_call(AGENT, &req, 21).status, Ok(()));

        // Expiry at tick >= 100 blocks call.
        assert_eq!(
            engine.handle_call(AGENT, &req, 100).status,
            Err(RBusError::Expired)
        );

        // Revocation blocks even earlier ticks and blocks idempotency replay!
        let (count, _) = engine
            .handle_revoke_subject(ADMIN, AGENT.subject, 30)
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            engine.handle_call(AGENT, &req, 31).status,
            Err(RBusError::Revoked)
        );

        // Single-grant revocation also works cleanly.
        let (gid2, _) = engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                32,
            )
            .unwrap();
        assert_ne!(gid, gid2);
        assert_eq!(
            engine
                .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 33)
                .status,
            Ok(())
        );
        engine.handle_grant_revoke(ADMIN, gid2, 34).unwrap();
        assert_eq!(
            engine
                .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 35)
                .status,
            Err(RBusError::Revoked)
        );
    }

    #[test]
    fn vfs_snap_and_audit_actions_execute_and_rollback_resets_versions() {
        let mut engine = seeded_engine();

        // Admin mkdir, list, stat, snap.create, write, diff, rollback, unlink, audit.tail.
        let mkdir_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("mkdir"),
                resource: String::from("/work/alpha/sub"),
                args: vec![(
                    String::from("path"),
                    Value::Str(String::from("/work/alpha/sub")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            10,
        );
        assert_eq!(mkdir_resp.status, Ok(()));

        let snap_create = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("snap"),
                action: String::from("create"),
                resource: String::from("/"),
                args: vec![(String::from("name"), Value::Str(String::from("base")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            11,
        );
        assert_eq!(snap_create.status, Ok(()));

        let w = engine.handle_call(
            ADMIN,
            &vfs_write_req("/work/alpha/doc.txt", "changed\n", None, None),
            12,
        );
        assert_eq!(w.new_version, Some(2));

        let diff = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("snap"),
                action: String::from("diff"),
                resource: String::new(),
                args: vec![(String::from("from"), Value::Str(String::from("base")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            13,
        );
        assert_eq!(diff.status, Ok(()));
        let entries = diff
            .payload
            .get("entries")
            .and_then(Value::as_list)
            .unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.get("path").and_then(Value::as_str) == Some("/work/alpha/doc.txt"))
        );

        let rb = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("snap"),
                action: String::from("rollback"),
                resource: String::new(),
                args: vec![(String::from("name"), Value::Str(String::from("base")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            14,
        );
        assert_eq!(rb.status, Ok(()));

        // After rollback, doc.txt content is restored and version resets to 1.
        let after_rb = engine.handle_call(ADMIN, &vfs_read_req("/work/alpha/doc.txt"), 15);
        assert_eq!(after_rb.new_version, Some(1));
        assert_eq!(
            after_rb.payload.get("content").and_then(Value::as_str),
            Some("initial alpha content\n")
        );

        let audit = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("audit"),
                action: String::from("tail"),
                resource: String::new(),
                args: vec![(String::from("limit"), Value::U64(5))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            16,
        );
        assert_eq!(audit.status, Ok(()));
        assert_eq!(
            audit
                .payload
                .get("entries")
                .and_then(Value::as_list)
                .unwrap()
                .len(),
            5
        );
    }
}
