// SPDX-License-Identifier: Apache-2.0
//! Signed Ed25519 `pkg.*` installation, remote repository sync, and A/B slot handlers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::HttpMethod;
use rustic_pkg::{
    AnyPackage, InstallReceipt, Package, PkgError, PkgFs, RECEIPT_DIR, RepoIndex, SLOTS_META_PATH,
    SystemSlots,
};
use rustic_rbus::{ActionMask, CallRequest, RBusError, Value};
use rustic_sdk::vfs::VfsError;

use super::net_ops::{TargetIp, parse_target_ip, perform_dual_stack_https, require_port_arg};
use super::ota_ops::fetch_https_bytes_streaming;
use super::*;

/// Explicit opt-in marker on VFS required to permit previously-published development signing keys.
pub const ALLOW_DEV_PKG_KEYS_PATH: &str = "/etc/pkg/allow-dev-keys";

/// Ed25519 public keys derived from previously-published repository development test seeds.
/// Real installations MUST refuse these keys by default unless [`ALLOW_DEV_PKG_KEYS_PATH`] exists.
pub(crate) const KNOWN_DEV_PKG_PUBKEYS: [[u8; 32]; 3] = [
    // Legacy `net_runner.py` dev fixture seed (`11223344...0e0f001`).
    [
        0xb6, 0xc8, 0xa6, 0x74, 0x47, 0x1c, 0x01, 0x33, 0xba, 0xc1, 0x89, 0xa7, 0xd4, 0xd8, 0x2a,
        0xf4, 0x62, 0xc6, 0x80, 0x5c, 0xc3, 0x7f, 0x7e, 0x8c, 0xd9, 0xd4, 0x55, 0xd2, 0x5b, 0x3c,
        0x23, 0x43,
    ],
    // Legacy `ota_server.py` default dev seed (`"89" * 32`).
    [
        0xa1, 0x1d, 0xbe, 0x28, 0xd6, 0xb2, 0xc2, 0xd8, 0x0c, 0x4f, 0x6c, 0xb2, 0xb0, 0xbc, 0xa6,
        0x7b, 0xaa, 0x2f, 0x8c, 0x9c, 0xeb, 0x81, 0xc0, 0xc9, 0x4a, 0xc4, 0x7e, 0x3c, 0xf0, 0x69,
        0x70, 0x35,
    ],
    // Legacy `build_rcc_rpkg.py` default dev seed (`"73" * 32`).
    [
        0xfe, 0xc1, 0x42, 0x86, 0x73, 0xf6, 0xaf, 0xe8, 0x92, 0x64, 0xb3, 0x80, 0x73, 0x44, 0xae,
        0x8b, 0x26, 0x9d, 0x12, 0x5a, 0x50, 0x38, 0x55, 0x20, 0x26, 0x87, 0xdb, 0x5a, 0x71, 0x28,
        0x57, 0x9f,
    ],
];

fn is_known_dev_pkg_pubkey(pubkey: &[u8; 32]) -> bool {
    KNOWN_DEV_PKG_PUBKEYS.iter().any(|dev| dev == pubkey)
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_pkg_install(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_pkg_path = require_str_arg(req, "path")?;
        let pkg_path = normalize_workspace_path(raw_pkg_path)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let trusted_pubkeys = self.load_pkg_trusted_pubkeys(req)?;

        let pkg_bytes = self
            .fs
            .read_file(&pkg_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "package_not_found"))?;

        let allow_ai = match req.arg("allow_ai") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(v)) => *v,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_allow_ai",
                ));
            }
        };
        match AnyPackage::decode_and_verify(&pkg_bytes, &trusted_pubkeys).map_err(map_pkg_error)? {
            AnyPackage::V1(verified) => {
                crate::edition::check_pkg_allowed_by_edition(&mut self.fs, &verified, allow_ai)?;
                self.audit_chain.flush_anchor(&mut self.fs);
                let mut pkg_fs = BrokerPkgFs(&mut self.fs);
                let receipt = self
                    .pkg_manager
                    .install_and_activate(&mut pkg_fs, &pkg_bytes, &trusted_pubkeys, tick)
                    .map_err(map_pkg_error)?;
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
            AnyPackage::V2(_) => self.exec_pkg_install_v2(
                req,
                &pkg_bytes,
                &trusted_pubkeys,
                allow_ai,
                pkg_path,
                tick,
            ),
        }
    }

    pub(super) fn exec_pkg_rollback(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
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
        self.audit_chain.flush_anchor(&mut self.fs);
        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        self.pkg_manager
            .rollback_package(&mut pkg_fs, snapshot)
            .map_err(map_pkg_error)?;
        self.audit_chain.invalidate_anchor_cache();
        self.idempotency.clear();
        self.index.clear();
        let _ = self.reconcile_audit_after_rollback(snapshot, caller.subject, tick);
        let _ = self.missions.load_and_reconcile(
            &mut self.fs,
            crate::mission::ReconcileTrigger::SnapRollback,
            tick,
        );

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
        let pubkeys = pubkey_bytes.as_chunks::<32>().0.to_vec();
        if pubkeys.iter().any(is_known_dev_pkg_pubkey) {
            let allow_dev = matches!(
                self.fs.stat(ALLOW_DEV_PKG_KEYS_PATH),
                Ok(st) if st.kind == FileKind::File
            );
            if !allow_dev {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "dev_signing_key_rejected",
                ));
            }
        }
        Ok(pubkeys)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn fetch_signed_repo_index(
        &mut self,
        caller: CallerContext,
        host: &str,
        port: u16,
        path: &str,
        ip: Option<TargetIp>,
        trusted: &[[u8; 32]],
        tick: u64,
    ) -> Result<RepoIndex, ExecFailure> {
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
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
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
        let index = self.fetch_signed_repo_index(caller, host, port, path, ip, &trusted, tick)?;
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

    pub(super) fn exec_pkg_fetch(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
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
        let index =
            self.fetch_signed_repo_index(caller, host, port, index_path, ip, &trusted, tick)?;
        let entry = index
            .find(pkg_name)
            .cloned()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "pkg_not_in_repo"))?;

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
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let body =
            fetch_https_bytes_streaming(net, host, ip, port, &entry.path, Some(entry.size_bytes))?;
        entry.verify_bytes(&body).map_err(map_pkg_error)?;
        let verified = Package::decode_and_verify(&body, &trusted).map_err(map_pkg_error)?;
        if verified.name != entry.name || verified.version != entry.version {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "pkg_manifest_mismatch",
            ));
        }

        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        let _ = pkg_fs.mkdir("/packages");
        pkg_fs
            .write_file(&dest_path, &body, false)
            .map_err(map_pkg_error)?;

        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(verified.name)),
            (String::from("version"), Value::Str(verified.version)),
            (String::from("dest"), Value::Str(dest_path.clone())),
            (String::from("bytes"), Value::U64(body.len() as u64)),
        ]);
        Ok((None, payload, dest_path))
    }

    pub(super) fn format_slots_payload(&mut self, slots: &SystemSlots) -> Value {
        self.format_slots_payload_enriched(slots)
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
        let payload = self.format_slots_payload(&slots);
        Ok((None, payload, String::from("service:pkg")))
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

        let allow_ai = match req.arg("allow_ai") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(v)) => *v,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_allow_ai",
                ));
            }
        };
        self.apply_verified_system_upgrade(pkg_bytes, &trusted, allow_ai, tick, pkg_path)
    }

    pub(super) fn exec_pkg_health_confirm(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut slots = self.load_system_slots()?;
        {
            let mut pkg_fs = BrokerPkgFs(&mut self.fs);
            slots.confirm_health(&mut pkg_fs).map_err(map_pkg_error)?;
        }
        self.confirm_esp_health()?;
        let payload = self.format_slots_payload(&slots);
        Ok((None, payload, String::from("service:pkg")))
    }

    pub(super) fn exec_pkg_slot_rollback(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut slots = self.load_system_slots()?;
        let pre_boot_meta = self.load_boot_slot_meta();
        let rolled = {
            let mut pkg_fs = BrokerPkgFs(&mut self.fs);
            slots
                .rollback_slot(&mut pkg_fs, &self.pkg_manager)
                .map_err(map_pkg_error)?
        };
        let restored = self.load_system_slots()?;
        self.rollback_esp_slot(pre_boot_meta, restored.active_slot)?;
        self.idempotency.clear();
        self.index.clear();
        let _ = self.missions.load_and_reconcile(
            &mut self.fs,
            crate::mission::ReconcileTrigger::SnapRollback,
            0,
        );
        let mut fields = vec![(String::from("rolled_snapshot"), Value::Str(rolled.clone()))];
        fields.extend(self.format_slots_entries(&restored));
        Ok((None, Value::Map(fields), rolled))
    }
}

pub(super) struct BrokerPkgFs<'a, F: BrokerFs>(pub(super) &'a mut F);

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

    fn read_file_mut(&mut self, path: &str) -> Result<Vec<u8>, PkgError> {
        self.0.read_file(path).map_err(|_| PkgError::FsError)
    }

    fn list_dir(&mut self, path: &str) -> Result<Vec<String>, PkgError> {
        match self.0.readdir(path) {
            Ok(entries) => Ok(entries
                .into_iter()
                .filter(|e| e.kind == FileKind::File)
                .map(|e| e.name)
                .collect()),
            Err(VfsError::NotFound) => Ok(Vec::new()),
            Err(_) => Err(PkgError::FsError),
        }
    }

    fn unlink(&mut self, path: &str) -> Result<(), PkgError> {
        self.0.unlink(path).map_err(|_| PkgError::FsError)
    }

    fn snap_create(&mut self, name: &str) -> Result<(), PkgError> {
        self.0
            .snap_create("/", name)
            .map(|_| ())
            .map_err(|err| match err {
                VfsError::AlreadyExists => PkgError::SnapshotExists,
                _ => PkgError::FsError,
            })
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

pub(super) fn map_pkg_error(err: PkgError) -> ExecFailure {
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
        PkgError::DependencyMissing => {
            ExecFailure::with_detail(RBusError::Invalid, "dependency_missing")
        }
        PkgError::DependencyInUse => {
            ExecFailure::with_detail(RBusError::Conflict, "dependency_in_use")
        }
        PkgError::IncompatibleAbi => {
            ExecFailure::with_detail(RBusError::Invalid, "incompatible_abi")
        }
        PkgError::IncompatibleArch => {
            ExecFailure::with_detail(RBusError::Invalid, "incompatible_arch")
        }
        PkgError::SourceMismatch => ExecFailure::with_detail(RBusError::Denied, "source_mismatch"),
        PkgError::InvalidDna => ExecFailure::with_detail(RBusError::Invalid, "invalid_dna"),
        PkgError::NotInstalled => ExecFailure::with_detail(RBusError::NotFound, "not_installed"),
        PkgError::CleanEditionAiBlocked => {
            ExecFailure::with_detail(RBusError::Denied, "clean_edition_ai_blocked")
        }
        PkgError::FsError
        | PkgError::SnapshotExists
        | PkgError::RollbackFailed
        | PkgError::Crypto(_) => ExecFailure::with_detail(RBusError::Io, "install_failed"),
    }
}
