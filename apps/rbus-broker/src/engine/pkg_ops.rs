// SPDX-License-Identifier: Apache-2.0
//! Signed Ed25519 `pkg.*` installation, remote repository sync, and A/B slot handlers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::HttpMethod;
use rustic_pkg::{
    InstallReceipt, Package, PkgError, PkgFs, RECEIPT_DIR, RepoIndex, SLOTS_META_PATH, SystemSlots,
};
use rustic_rbus::{CallRequest, RBusError, Value};
use rustic_sdk::vfs::VfsError;

use super::net_ops::{TargetIp, parse_target_ip, perform_dual_stack_https, require_port_arg};
use super::*;

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_pkg_install(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_pkg_path = require_str_arg(req, "path")?;
        let pkg_path = normalize_workspace_path(raw_pkg_path)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let pubkey_raw = optional_str_arg(req, "pubkey_path")?.unwrap_or(DEFAULT_PKG_PUBKEY_PATH);
        let pubkey_path = normalize_workspace_path(pubkey_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;

        let pubkey_bytes = self.fs.read_file(&pubkey_path).map_err(|err| {
            ExecFailure::with_detail(map_vfs_error(err), "missing_trusted_pubkey")
        })?;
        if pubkey_bytes.is_empty() || !pubkey_bytes.len().is_multiple_of(32) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_trusted_pubkey",
            ));
        }
        let mut trusted_pubkeys = Vec::with_capacity(pubkey_bytes.len() / 32);
        for chunk in pubkey_bytes.as_chunks::<32>().0 {
            trusted_pubkeys.push(*chunk);
        }

        let pkg_bytes = self
            .fs
            .read_file(&pkg_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "package_not_found"))?;

        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        let receipt = self
            .pkg_manager
            .install_and_activate(&mut pkg_fs, &pkg_bytes, &trusted_pubkeys, tick)
            .map_err(map_pkg_error)?;

        self.versions.clear();

        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(receipt.name)),
            (String::from("version"), Value::Str(receipt.version)),
            (String::from("snapshot"), Value::Str(receipt.snapshot_name)),
            (
                String::from("files_installed"),
                Value::U64(receipt.files.len() as u64),
            ),
        ]);
        Ok((None, payload, pkg_path))
    }

    pub(super) fn exec_pkg_rollback(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let snapshot = match req.arg("snapshot").or_else(|| req.arg("name")) {
            Some(Value::Str(s)) if !s.is_empty() => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_snapshot",
                ));
            }
        };
        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        self.pkg_manager
            .rollback_package(&mut pkg_fs, snapshot)
            .map_err(map_pkg_error)?;
        self.versions.clear();
        self.idempotency.clear();
        self.index.clear();

        let payload = Value::Map(vec![
            (String::from("snapshot"), Value::Str(String::from(snapshot))),
            (String::from("rolled_back"), Value::Bool(true)),
        ]);
        Ok((None, payload, String::from(snapshot)))
    }

    pub(super) fn exec_pkg_list(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut entries = match self.fs.readdir(RECEIPT_DIR) {
            Ok(list) => list,
            Err(VfsError::NotFound) => Vec::new(),
            Err(err) => {
                return Err(ExecFailure::with_detail(
                    map_vfs_error(err),
                    "receipt_dir_error",
                ));
            }
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let mut packages = Vec::new();
        for entry in entries {
            if entry.kind != FileKind::File || !entry.name.ends_with(".meta") {
                continue;
            }
            let receipt_path = format!("{RECEIPT_DIR}/{}", entry.name);
            let Ok(bytes) = self.fs.read_file(&receipt_path) else {
                continue;
            };
            let Ok(receipt) = InstallReceipt::decode_meta(&bytes) else {
                continue;
            };
            let file_count = receipt.files.len() as u64;
            let file_vals: Vec<Value> = receipt.files.into_iter().map(Value::Str).collect();
            packages.push(Value::Map(vec![
                (String::from("name"), Value::Str(receipt.name)),
                (String::from("version"), Value::Str(receipt.version)),
                (String::from("snapshot"), Value::Str(receipt.snapshot_name)),
                (String::from("files"), Value::List(file_vals)),
                (String::from("files_installed"), Value::U64(file_count)),
            ]));
        }

        let payload = Value::Map(vec![(String::from("packages"), Value::List(packages))]);
        Ok((None, payload, String::from(RECEIPT_DIR)))
    }

    pub(super) fn load_pkg_trusted_pubkeys(
        &mut self,
        req: &CallRequest,
    ) -> Result<Vec<[u8; 32]>, ExecFailure> {
        let pubkey_raw = optional_str_arg(req, "pubkey_path")?.unwrap_or(DEFAULT_PKG_PUBKEY_PATH);
        let pubkey_path = normalize_workspace_path(pubkey_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let pubkey_bytes = self.fs.read_file(&pubkey_path).map_err(|err| {
            ExecFailure::with_detail(map_vfs_error(err), "missing_trusted_pubkey")
        })?;
        if pubkey_bytes.is_empty() || !pubkey_bytes.len().is_multiple_of(32) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_trusted_pubkey",
            ));
        }
        Ok(pubkey_bytes.as_chunks::<32>().0.to_vec())
    }

    pub(super) fn fetch_signed_repo_index(
        &mut self,
        host: &str,
        port: u16,
        path: &str,
        ip: Option<TargetIp>,
        trusted: &[[u8; 32]],
    ) -> Result<RepoIndex, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (resp, _) = perform_dual_stack_https(net, HttpMethod::Get, host, ip, port, path, &[])
            .map_err(ExecFailure::from_net)?;
        if !(200..300).contains(&resp.status) {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "repo_http_error",
            ));
        }
        RepoIndex::decode_and_verify(&resp.body, trusted).map_err(map_pkg_error)
    }

    pub(super) fn exec_pkg_repo_list(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let index = self.fetch_signed_repo_index(host, port, path, ip, &trusted)?;
        let entries: Vec<Value> = index
            .entries
            .iter()
            .map(|e| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(e.name.clone())),
                    (String::from("version"), Value::Str(e.version.clone())),
                    (String::from("path"), Value::Str(e.path.clone())),
                    (String::from("size"), Value::U64(e.size_bytes)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("channel"), Value::Str(index.channel)),
            (String::from("entries"), Value::List(entries)),
        ]);
        Ok((None, payload, format!("https://{host}:{port}{path}")))
    }

    pub(super) fn exec_pkg_fetch(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let index_path = require_str_arg(req, "index_path")?;
        let pkg_name = require_str_arg(req, "name")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let default_dest = format!("/packages/{pkg_name}.rpkg");
        let dest_raw = optional_str_arg(req, "dest")?.unwrap_or(&default_dest);
        let dest_path = normalize_workspace_path(dest_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;

        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let index = self.fetch_signed_repo_index(host, port, index_path, ip, &trusted)?;
        let entry = index
            .find(pkg_name)
            .cloned()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "pkg_not_in_repo"))?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (resp, _) =
            perform_dual_stack_https(net, HttpMethod::Get, host, ip, port, &entry.path, &[])
                .map_err(ExecFailure::from_net)?;
        if !(200..300).contains(&resp.status) {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pkg_http_error",
            ));
        }
        entry.verify_bytes(&resp.body).map_err(map_pkg_error)?;
        let verified = Package::decode_and_verify(&resp.body, &trusted).map_err(map_pkg_error)?;
        if verified.name != entry.name || verified.version != entry.version {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "pkg_manifest_mismatch",
            ));
        }

        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        let _ = pkg_fs.mkdir("/packages");
        pkg_fs
            .write_file(&dest_path, &resp.body, false)
            .map_err(map_pkg_error)?;
        self.versions.clear();

        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(verified.name)),
            (String::from("version"), Value::Str(verified.version)),
            (String::from("dest"), Value::Str(dest_path.clone())),
            (String::from("bytes"), Value::U64(resp.body.len() as u64)),
        ]);
        Ok((None, payload, dest_path))
    }

    pub(super) fn format_slots_payload(slots: &SystemSlots) -> Value {
        Value::Map(vec![
            (
                String::from("active_slot"),
                Value::Str(String::from(slots.active_slot.as_str())),
            ),
            (
                String::from("active_version"),
                Value::Str(slots.active_version.clone()),
            ),
            (
                String::from("pending_slot"),
                Value::Str(
                    slots
                        .pending_slot
                        .map(|s| String::from(s.as_str()))
                        .unwrap_or_else(|| String::from("-")),
                ),
            ),
            (
                String::from("rollback_snapshot"),
                Value::Str(
                    slots
                        .rollback_snapshot
                        .clone()
                        .unwrap_or_else(|| String::from("-")),
                ),
            ),
            (
                String::from("health_confirmed"),
                Value::Bool(slots.health_confirmed),
            ),
            (String::from("upgrade_seq"), Value::U64(slots.upgrade_seq)),
        ])
    }

    pub(super) fn load_system_slots(&mut self) -> Result<SystemSlots, ExecFailure> {
        match self.fs.read_file(SLOTS_META_PATH) {
            Ok(bytes) => SystemSlots::decode(&bytes).map_err(map_pkg_error),
            Err(VfsError::NotFound) => Ok(SystemSlots::default()),
            Err(err) => Err(ExecFailure::with_detail(
                map_vfs_error(err),
                "slots_read_failed",
            )),
        }
    }

    pub(super) fn exec_pkg_slots(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let slots = self.load_system_slots()?;
        Ok((
            None,
            Self::format_slots_payload(&slots),
            String::from("service:pkg"),
        ))
    }

    pub(super) fn exec_pkg_upgrade(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_pkg_path = require_str_arg(req, "path")?;
        let pkg_path = normalize_workspace_path(raw_pkg_path)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let pkg_bytes = self
            .fs
            .read_file(&pkg_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "package_not_found"))?;

        let mut slots = self.load_system_slots()?;
        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        let _receipt = slots
            .stage_and_activate_upgrade(
                &mut pkg_fs,
                &mut self.pkg_manager,
                &pkg_bytes,
                &trusted,
                tick,
            )
            .map_err(map_pkg_error)?;
        self.versions.clear();
        Ok((None, Self::format_slots_payload(&slots), pkg_path))
    }

    pub(super) fn exec_pkg_health_confirm(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut slots = self.load_system_slots()?;
        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        slots.confirm_health(&mut pkg_fs).map_err(map_pkg_error)?;
        self.versions.clear();
        Ok((
            None,
            Self::format_slots_payload(&slots),
            String::from("service:pkg"),
        ))
    }

    pub(super) fn exec_pkg_slot_rollback(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut slots = self.load_system_slots()?;
        let rolled = {
            let mut pkg_fs = BrokerPkgFs(&mut self.fs);
            slots
                .rollback_slot(&mut pkg_fs, &self.pkg_manager)
                .map_err(map_pkg_error)?
        };
        let restored = self.load_system_slots()?;
        self.versions.clear();
        self.idempotency.clear();
        self.index.clear();
        let payload = Value::Map(vec![
            (String::from("rolled_snapshot"), Value::Str(rolled.clone())),
            (
                String::from("active_slot"),
                Value::Str(String::from(restored.active_slot.as_str())),
            ),
            (
                String::from("active_version"),
                Value::Str(restored.active_version.clone()),
            ),
            (
                String::from("health_confirmed"),
                Value::Bool(restored.health_confirmed),
            ),
        ]);
        Ok((None, payload, rolled))
    }
}

struct BrokerPkgFs<'a, F: BrokerFs>(&'a mut F);

impl<F: BrokerFs> PkgFs for BrokerPkgFs<'_, F> {
    fn mkdir(&mut self, path: &str) -> Result<(), PkgError> {
        match self.0.mkdir(path) {
            Ok(_) | Err(VfsError::AlreadyExists) => Ok(()),
            Err(_) => Err(PkgError::FsError),
        }
    }

    fn write_file(&mut self, path: &str, data: &[u8], _executable: bool) -> Result<(), PkgError> {
        self.0
            .write_file(path, data, false)
            .map_err(|_| PkgError::FsError)
    }

    fn read_file(&self, _path: &str) -> Result<Vec<u8>, PkgError> {
        Err(PkgError::FsError)
    }

    fn unlink(&mut self, path: &str) -> Result<(), PkgError> {
        self.0.unlink(path).map_err(|_| PkgError::FsError)
    }

    fn snap_create(&mut self, name: &str) -> Result<(), PkgError> {
        self.0
            .snap_create("/", name)
            .map(|_| ())
            .map_err(|_| PkgError::FsError)
    }

    fn snap_rollback(&mut self, name: &str) -> Result<(), PkgError> {
        self.0
            .snap_rollback("/", name)
            .map_err(|_| PkgError::FsError)
    }

    fn snap_delete(&mut self, name: &str) -> Result<(), PkgError> {
        self.0.snap_delete("/", name).map_err(|_| PkgError::FsError)
    }
}

fn map_pkg_error(err: PkgError) -> ExecFailure {
    match err {
        PkgError::InvalidSignature => {
            ExecFailure::with_detail(RBusError::Denied, "invalid_signature")
        }
        PkgError::UntrustedSigner => {
            ExecFailure::with_detail(RBusError::Denied, "untrusted_signer")
        }
        PkgError::DigestMismatch => ExecFailure::with_detail(RBusError::Denied, "digest_mismatch"),
        PkgError::InvalidPath => ExecFailure::with_detail(RBusError::Invalid, "invalid_path"),
        PkgError::InvalidName => ExecFailure::with_detail(RBusError::Invalid, "invalid_name"),
        PkgError::InvalidFormat | PkgError::UnsupportedVersion => {
            ExecFailure::with_detail(RBusError::Invalid, "invalid_format")
        }
        PkgError::TooLarge => ExecFailure::with_detail(RBusError::TooLarge, "too_large"),
        PkgError::FsError | PkgError::RollbackFailed | PkgError::Crypto(_) => {
            ExecFailure::with_detail(RBusError::Io, "install_failed")
        }
    }
}
