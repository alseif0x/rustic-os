// SPDX-License-Identifier: Apache-2.0
//! `vfs.*`, `snap.*`, `audit.*`, and encrypted `/vault` `BrokerEngine` handlers.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use rustic_rbus::{
    ActionMask, AuditOutcome, CallRequest, RBusError, ResourceScope, SubjectId, Value,
    normalize_workspace_path,
};
use rustic_sdk::vfs::{FileKind, VfsError};

use super::*;

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_vfs_read(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let bytes = self
            .fs
            .read_file(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let version = *self.versions.entry(norm.clone()).or_insert(1);
        let size = bytes.len() as u64;
        let content = if bytes.len() <= rustic_rbus::WIRE_MAX_STRING_BYTES {
            match String::from_utf8(bytes) {
                Ok(text) => Value::Str(text),
                Err(err) => Value::Bytes(err.into_bytes()),
            }
        } else {
            Value::Bytes(bytes)
        };
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("content"), content),
            (String::from("size"), Value::U64(size)),
            (String::from("version"), Value::U64(version)),
        ]);
        Ok((Some(version), payload, norm))
    }

    pub(super) fn exec_vfs_write(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
        tick: u64,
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
        let written_len = data.len() as u64;
        let written_copy = data.to_vec();
        self.on_live_file_written(&norm, &written_copy, append, tick);

        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("bytes_written"), Value::U64(written_len)),
            (String::from("version"), Value::U64(new_version)),
        ]);
        Ok((Some(new_version), payload, norm))
    }

    pub(super) fn exec_vfs_list(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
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

    pub(super) fn exec_vfs_stat(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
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

    pub(super) fn exec_vfs_mkdir(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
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

    pub(super) fn exec_vfs_unlink(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        self.fs
            .unlink(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        self.versions.remove(&norm);
        self.index.remove(&norm);
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("unlinked"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    pub(super) fn exec_vfs_rmdir(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        self.fs
            .rmdir(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("removed"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    pub(super) fn exec_vfs_rename(
        &mut self,
        caller: CallerContext,
        raw_path: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let old_norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let raw_dest = require_str_arg(req, "dest")?;
        let new_norm = normalize_workspace_path(raw_dest).map_err(ExecFailure::from_err)?;
        if !caller.is_admin {
            let dest_scope = ResourceScope::Workspace(new_norm.clone());
            self.authority
                .authorize(
                    caller.subject,
                    &dest_scope,
                    ActionMask::CREATE | ActionMask::WRITE,
                    tick,
                    req.confirmed,
                )
                .map_err(ExecFailure::from_err)?;
        }
        self.fs
            .rename(&old_norm, &new_norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        if let Some(ver) = self.versions.remove(&old_norm) {
            self.versions.insert(new_norm.clone(), ver);
        }
        self.index.remove(&old_norm);
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(old_norm.clone())),
            (String::from("dest"), Value::Str(new_norm)),
            (String::from("renamed"), Value::Bool(true)),
        ]);
        Ok((None, payload, old_norm))
    }

    pub(super) fn exec_snap_create(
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

    pub(super) fn exec_snap_list(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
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

    pub(super) fn exec_snap_diff(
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

    pub(super) fn exec_snap_rollback(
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
        self.index.clear();
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("rolled_back"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    pub(super) fn exec_snap_delete(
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

    pub(super) fn exec_audit_tail(&self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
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

    pub(super) fn exec_audit_grants(
        &self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let items = self
            .authority
            .list_grants()
            .iter()
            .map(|g| {
                let scope_str = match &g.scope {
                    ResourceScope::Workspace(p) => p.clone(),
                    ResourceScope::Service(s) => format!("service:{s}"),
                    ResourceScope::Process(p) => format!("pid:{p}"),
                    ResourceScope::Global => String::from("global"),
                };
                Value::Map(vec![
                    (String::from("id"), Value::U64(g.id.raw())),
                    (String::from("pid"), Value::U64(g.subject.pid)),
                    (String::from("boot_gen"), Value::U64(g.subject.boot_gen)),
                    (String::from("scope"), Value::Str(scope_str)),
                    (
                        String::from("actions"),
                        Value::U64(u64::from(g.actions.bits())),
                    ),
                    (String::from("revoked"), Value::Bool(g.revoked)),
                    (
                        String::from("expires_tick"),
                        g.expires_tick.map_or(Value::Null, Value::U64),
                    ),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("grants"), Value::List(items))]);
        Ok((None, payload, String::from("audit")))
    }

    pub(super) fn exec_audit_revoke_pid(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let pid = req
            .arg("pid")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_pid"))?;
        let subject = SubjectId::new(BOOT_GEN, pid);
        let revoked_count = self.authority.revoke_subject(subject, tick);
        let _ = self.record_audit(
            tick,
            caller.subject,
            None,
            "audit",
            "revoke_pid",
            &format!("pid:{pid}"),
            AuditOutcome::Allowed,
            &format!("revoked={revoked_count}"),
        );
        let payload = Value::Map(vec![
            (String::from("pid"), Value::U64(pid)),
            (
                String::from("revoked_count"),
                Value::U64(revoked_count as u64),
            ),
        ]);
        Ok((None, payload, format!("pid:{pid}")))
    }

    pub(super) fn exec_vfs_vault_unlock(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let passphrase = require_str_arg(req, "passphrase")?;
        let (created, blocks) = self
            .fs
            .vault_unlock(passphrase)
            .map_err(ExecFailure::from_vfs)?;
        let payload = Value::Map(vec![
            (String::from("unlocked"), Value::Bool(true)),
            (String::from("created"), Value::Bool(created)),
            (String::from("blocks"), Value::U64(blocks)),
            (String::from("mount"), Value::Str(String::from("/vault"))),
        ]);
        Ok((None, payload, String::from("/vault")))
    }

    pub(super) fn exec_vfs_vault_lock(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let bytes = self.fs.vault_lock().map_err(ExecFailure::from_vfs)?;
        let payload = Value::Map(vec![
            (String::from("unlocked"), Value::Bool(false)),
            (String::from("persisted_bytes"), Value::U64(bytes)),
            (String::from("mount"), Value::Str(String::from("/vault"))),
        ]);
        Ok((None, payload, String::from("/vault")))
    }

    pub(super) fn exec_vfs_vault_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let (unlocked, exists, blocks) = self.fs.vault_status().map_err(ExecFailure::from_vfs)?;
        let payload = Value::Map(vec![
            (String::from("unlocked"), Value::Bool(unlocked)),
            (String::from("exists"), Value::Bool(exists)),
            (String::from("blocks"), Value::U64(blocks)),
            (String::from("mount"), Value::Str(String::from("/vault"))),
        ]);
        Ok((None, payload, String::from("/vault")))
    }
}
