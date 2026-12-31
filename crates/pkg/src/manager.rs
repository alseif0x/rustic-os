// SPDX-License-Identifier: Apache-2.0
//! Atomic RusticOS package manager backed by O(1) `RusticFS` CoW snapshots, supporting
//! both `.rpkg` v1 (`RUSTPKG1`) and `.rpkg` v2 (`RUSTPKG2`) with dependency refcount GC.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::dna::{
    ApplicationDna, DataClass, DistributionChannel, UpgradeReport, decode_dna_bytes, encode_dna,
    is_user_data_reserved_path,
};
use crate::error::PkgError;
use crate::format::{Package, validate_pkg_name, validate_pkg_path, validate_pkg_version};
use crate::v2::{
    ActivationPlan, FileClass, HostActivationContext, PackageV2, PermissionDiff,
    compute_diff_and_report, find_missing_dependencies, validate_activation,
    validate_source_identity,
};

/// Directory where installed package receipts (`/var/pkg/<name>.meta`) and cached DNA
/// descriptors (`/var/pkg/<name>.dna`) are stored.
pub const RECEIPT_DIR: &str = "/var/pkg";

/// Filesystem and CoW snapshot abstraction consumed by [`PkgManager`].
pub trait PkgFs {
    /// Creates directory `path`; implementations should treat an already-existing
    /// directory as idempotent `Ok(())`.
    fn mkdir(&mut self, path: &str) -> Result<(), PkgError>;

    /// Atomically creates or replaces file `path` with `data` and `executable` flag.
    fn write_file(&mut self, path: &str, data: &[u8], executable: bool) -> Result<(), PkgError>;

    /// Reads the complete byte contents of file `path`.
    fn read_file(&self, path: &str) -> Result<Vec<u8>, PkgError>;

    /// Reads the complete byte contents of file `path` with mutable access.
    ///
    /// Filesystem clients whose IPC transport requires `&mut self` (e.g. `BrokerFs`) override this.
    fn read_file_mut(&mut self, path: &str) -> Result<Vec<u8>, PkgError> {
        self.read_file(path)
    }

    /// Lists direct child entry names inside directory `path`.
    ///
    /// Implementations should return an empty list when `path` does not exist yet.
    fn list_dir(&mut self, _path: &str) -> Result<Vec<String>, PkgError> {
        Ok(Vec::new())
    }

    /// Removes file `path`.
    fn unlink(&mut self, path: &str) -> Result<(), PkgError>;

    /// Creates an O(1) copy-on-write snapshot named `name`.
    fn snap_create(&mut self, name: &str) -> Result<(), PkgError>;

    /// Rolls the entire filesystem back to the state captured in snapshot `name`.
    fn snap_rollback(&mut self, name: &str) -> Result<(), PkgError>;

    /// Deletes snapshot `name`.
    fn snap_delete(&mut self, name: &str) -> Result<(), PkgError>;
}

/// Persistent installation receipt stored at `/var/pkg/<name>.meta`.
///
/// Backward-compatible with v1 `.meta` receipts: all optional v2 fields default cleanly when
/// absent and are omitted when serializing a v1 receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReceipt {
    /// Installed package name.
    pub name: String,
    /// Installed package version string.
    pub version: String,
    /// Verified signer Ed25519 public key.
    pub signer_pubkey: [u8; 32],
    /// Verified SHA-256 digest of the canonical file table.
    pub payload_sha256: [u8; 32],
    /// Pre-install snapshot name (`pkg-pre-<name>-<seq>`) for O(1) rollback.
    pub snapshot_name: String,
    /// Monotonic kernel/system tick when installation occurred.
    pub installed_tick: u64,
    /// Absolute paths of all `PackageOwned` files installed by this package.
    pub files: Vec<String>,
    /// Archive format version (`1` for `RUSTPKG1`, `2` for `RUSTPKG2`).
    pub format_version: u32,
    /// Distribution channel for v2 packages.
    pub channel: Option<DistributionChannel>,
    /// Pinned source identity for v2 packages.
    pub source_identity: Option<String>,
    /// Verified SHA-256 digest of the canonical embedded DNA for v2 packages.
    pub dna_sha256: Option<[u8; 32]>,
    /// Declared dependency package names for refcount tracking.
    pub dependencies: Vec<String>,
    /// Absolute paths of `Cache` files installed by this package.
    pub cache_files: Vec<String>,
    /// Declared `UserData` directories strictly preserved across upgrades and removal.
    pub user_data_dirs: Vec<String>,
    /// Whether this package was auto-installed as a dependency (eligible for orphan GC).
    pub auto_installed: bool,
}

impl InstallReceipt {
    /// Serializes this receipt into deterministic line-oriented UTF-8 metadata.
    pub fn encode_meta(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str("name=");
        out.push_str(&self.name);
        out.push('\n');
        out.push_str("version=");
        out.push_str(&self.version);
        out.push('\n');
        out.push_str("signer=");
        push_hex(&mut out, &self.signer_pubkey);
        out.push('\n');
        out.push_str("sha256=");
        push_hex(&mut out, &self.payload_sha256);
        out.push('\n');
        out.push_str("snapshot=");
        out.push_str(&self.snapshot_name);
        out.push('\n');
        let _ = writeln!(out, "tick={}", self.installed_tick);
        for file in &self.files {
            out.push_str("file=");
            out.push_str(file);
            out.push('\n');
        }
        if self.format_version != 1 {
            let _ = writeln!(out, "format_version={}", self.format_version);
        }
        if let Some(ch) = self.channel {
            let _ = writeln!(out, "channel={}", ch.as_str());
        }
        if let Some(ref src) = self.source_identity {
            let _ = writeln!(out, "source_identity={src}");
        }
        if let Some(ref dna_sha) = self.dna_sha256 {
            out.push_str("dna_sha256=");
            push_hex(&mut out, dna_sha);
            out.push('\n');
        }
        for dep in &self.dependencies {
            let _ = writeln!(out, "dep={dep}");
        }
        for cache_file in &self.cache_files {
            let _ = writeln!(out, "cache_file={cache_file}");
        }
        for user_dir in &self.user_data_dirs {
            let _ = writeln!(out, "user_data_dir={user_dir}");
        }
        if self.auto_installed {
            out.push_str("auto_installed=1\n");
        }
        out.into_bytes()
    }

    /// Parses a v1 or v2 receipt previously serialized with [`Self::encode_meta`].
    pub fn decode_meta(bytes: &[u8]) -> Result<Self, PkgError> {
        let text = core::str::from_utf8(bytes).map_err(|_| PkgError::InvalidFormat)?;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut signer_pubkey: Option<[u8; 32]> = None;
        let mut payload_sha256: Option<[u8; 32]> = None;
        let mut snapshot_name: Option<String> = None;
        let mut installed_tick: Option<u64> = None;
        let mut files = Vec::new();
        let mut format_version: u32 = 1;
        let mut channel: Option<DistributionChannel> = None;
        let mut source_identity: Option<String> = None;
        let mut dna_sha256: Option<[u8; 32]> = None;
        let mut dependencies = Vec::new();
        let mut cache_files = Vec::new();
        let mut user_data_dirs = Vec::new();
        let mut auto_installed = false;

        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(PkgError::InvalidFormat)?;
            match key {
                "name" => {
                    validate_pkg_name(value)?;
                    name = Some(value.to_string());
                }
                "version" => {
                    validate_pkg_version(value)?;
                    version = Some(value.to_string());
                }
                "signer" => {
                    signer_pubkey = Some(decode_hex_32(value)?);
                }
                "sha256" => {
                    payload_sha256 = Some(decode_hex_32(value)?);
                }
                "snapshot" => {
                    validate_snapshot_name(value)?;
                    snapshot_name = Some(value.to_string());
                }
                "tick" => {
                    installed_tick =
                        Some(value.parse::<u64>().map_err(|_| PkgError::InvalidFormat)?);
                }
                "file" => {
                    validate_pkg_path(value)?;
                    files.push(value.to_string());
                }
                "format_version" => {
                    let parsed = value.parse::<u32>().map_err(|_| PkgError::InvalidFormat)?;
                    if !matches!(parsed, 1 | 2) {
                        return Err(PkgError::UnsupportedVersion);
                    }
                    format_version = parsed;
                }
                "channel" => {
                    channel =
                        Some(DistributionChannel::parse(value).ok_or(PkgError::InvalidFormat)?);
                }
                "source_identity" => {
                    validate_source_identity(value)?;
                    source_identity = Some(value.to_string());
                }
                "dna_sha256" => {
                    dna_sha256 = Some(decode_hex_32(value)?);
                }
                "dep" => {
                    validate_pkg_name(value)?;
                    dependencies.push(value.to_string());
                }
                "cache_file" => {
                    validate_pkg_path(value)?;
                    cache_files.push(value.to_string());
                }
                "user_data_dir" => {
                    validate_pkg_path(value)?;
                    user_data_dirs.push(value.to_string());
                }
                "auto_installed" => {
                    auto_installed = match value {
                        "1" => true,
                        "0" => false,
                        _ => return Err(PkgError::InvalidFormat),
                    };
                }
                _ => return Err(PkgError::InvalidFormat),
            }
        }

        Ok(Self {
            name: name.ok_or(PkgError::InvalidFormat)?,
            version: version.ok_or(PkgError::InvalidFormat)?,
            signer_pubkey: signer_pubkey.ok_or(PkgError::InvalidFormat)?,
            payload_sha256: payload_sha256.ok_or(PkgError::InvalidFormat)?,
            snapshot_name: snapshot_name.ok_or(PkgError::InvalidFormat)?,
            installed_tick: installed_tick.ok_or(PkgError::InvalidFormat)?,
            files,
            format_version,
            channel,
            source_identity,
            dna_sha256,
            dependencies,
            cache_files,
            user_data_dirs,
            auto_installed,
        })
    }
}

/// Result returned by [`PkgManager::remove_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveReceipt {
    pub name: String,
    pub version: String,
    pub snapshot_name: String,
    pub removed_files: Vec<String>,
    pub removed_cache_files: Vec<String>,
    pub preserved_user_data_dirs: Vec<String>,
    pub gc_removed_dependencies: Vec<String>,
    pub forced: bool,
}

/// Complete installed package inspection view returned by [`PkgManager::inspect_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageInspection {
    pub receipt: InstallReceipt,
    pub dna: Option<ApplicationDna>,
    pub dependents: Vec<String>,
    pub dependency_refcount: usize,
}

/// Read-only upgrade preview returned by [`PkgManager::preview_upgrade_diff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeDiffPreview {
    pub package_name: String,
    pub installed_version: Option<String>,
    pub candidate_version: String,
    pub candidate_channel: DistributionChannel,
    pub candidate_source_identity: String,
    pub activation_ok: bool,
    pub activation_error: Option<PkgError>,
    pub permission_diff: PermissionDiff,
    pub upgrade_report: Option<UpgradeReport>,
    pub missing_dependencies: Vec<String>,
}

/// Atomic package installer, dependency-refcount uninstaller, and CoW rollback manager.
#[derive(Clone, Debug)]
pub struct PkgManager {
    next_seq: u64,
}

impl Default for PkgManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PkgManager {
    /// Creates a new `PkgManager` starting snapshot sequence numbers at `1`.
    pub const fn new() -> Self {
        Self { next_seq: 1 }
    }

    /// Verifies a `RUSTPKG1` archive against `trusted_pubkeys`, captures an O(1)
    /// `pkg-pre-<name>-<seq>` CoW snapshot, installs all files, and writes `/var/pkg/<name>.meta`.
    pub fn install_and_activate<F: PkgFs>(
        &mut self,
        fs: &mut F,
        pkg_bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        tick: u64,
    ) -> Result<InstallReceipt, PkgError> {
        let pkg = Package::decode_and_verify(pkg_bytes, trusted_pubkeys)?;

        let snapshot_name = self.create_pre_op_snapshot(fs, &format!("pkg-pre-{}-", pkg.name))?;

        match apply_package(fs, &pkg, &snapshot_name, tick) {
            Ok(receipt) => Ok(receipt),
            Err(install_err) => {
                if fs.snap_rollback(&snapshot_name).is_err() {
                    return Err(PkgError::RollbackFailed);
                }
                Err(install_err)
            }
        }
    }

    /// Verifies a `RUSTPKG2` archive (signature, digests, DNA, arch/ABI/source/dependencies)
    /// strictly BEFORE touching disk, captures an O(1) pre-install CoW snapshot, writes files,
    /// DNA, and v2 receipt, and rolls back automatically on any filesystem error.
    pub fn install_v2_and_activate<F: PkgFs>(
        &mut self,
        fs: &mut F,
        pkg_bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        host: &HostActivationContext,
        auto_installed: bool,
        tick: u64,
    ) -> Result<(InstallReceipt, ActivationPlan), PkgError> {
        let pkg = PackageV2::decode_and_verify(pkg_bytes, trusted_pubkeys)?;
        let installed = self.list_receipts(fs)?;
        let prev_dna = self.load_installed_dna(fs, &pkg.name, &installed);
        let plan = validate_activation(&pkg, host, &installed, prev_dna.as_ref())?;

        let snapshot_name = self.create_pre_op_snapshot(fs, &format!("pkg-pre-{}-", pkg.name))?;

        match apply_package_v2(fs, &pkg, &snapshot_name, auto_installed, tick) {
            Ok(receipt) => Ok((receipt, plan)),
            Err(install_err) => {
                if fs.snap_rollback(&snapshot_name).is_err() {
                    return Err(PkgError::RollbackFailed);
                }
                Err(install_err)
            }
        }
    }

    /// Removes installed package `name` with dependency refcount enforcement, O(1) pre-remove
    /// CoW snapshot, strict `/home` & `/var/data` preservation, and orphan `auto_installed` GC.
    pub fn remove_package<F: PkgFs>(
        &mut self,
        fs: &mut F,
        name: &str,
        force: bool,
        purge_cache: bool,
    ) -> Result<RemoveReceipt, PkgError> {
        validate_pkg_name(name)?;
        let all_receipts = self.list_receipts(fs)?;
        let Some(target) = all_receipts.iter().find(|r| r.name == name).cloned() else {
            return Err(PkgError::NotInstalled);
        };

        let dependents = compute_dependents(name, &all_receipts);
        if !dependents.is_empty() && !force {
            return Err(PkgError::DependencyInUse);
        }

        let snapshot_name = self.create_pre_op_snapshot(fs, &format!("pkg-pre-rm-{name}-"))?;

        match apply_removal(
            fs,
            &target,
            &all_receipts,
            &snapshot_name,
            force,
            purge_cache,
        ) {
            Ok(receipt) => Ok(receipt),
            Err(remove_err) => {
                if fs.snap_rollback(&snapshot_name).is_err() {
                    return Err(PkgError::RollbackFailed);
                }
                Err(remove_err)
            }
        }
    }

    /// Inspects an installed package's receipt, verified DNA (if v2), and live dependents.
    pub fn inspect_package<F: PkgFs>(
        &self,
        fs: &mut F,
        name: &str,
    ) -> Result<PackageInspection, PkgError> {
        validate_pkg_name(name)?;
        let all_receipts = self.list_receipts(fs)?;
        let Some(receipt) = all_receipts.iter().find(|r| r.name == name).cloned() else {
            return Err(PkgError::NotInstalled);
        };
        let dna = self.load_installed_dna(fs, name, &all_receipts);
        let dependents = compute_dependents(name, &all_receipts);
        let dependency_refcount = dependents.len();
        Ok(PackageInspection {
            receipt,
            dna,
            dependents,
            dependency_refcount,
        })
    }

    /// Read-only preview of installing or upgrading a signed `RUSTPKG2` archive.
    pub fn preview_upgrade_diff<F: PkgFs>(
        &self,
        fs: &mut F,
        pkg_bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        host: &HostActivationContext,
    ) -> Result<UpgradeDiffPreview, PkgError> {
        let pkg = PackageV2::decode_and_verify(pkg_bytes, trusted_pubkeys)?;
        let installed = self.list_receipts(fs)?;
        let existing = installed.iter().find(|r| r.name == pkg.name);
        let prev_dna = self.load_installed_dna(fs, &pkg.name, &installed);
        let missing_dependencies = find_missing_dependencies(&pkg.dna, &installed);
        let (permission_diff, upgrade_report) = compute_diff_and_report(&pkg, prev_dna.as_ref());

        let (activation_ok, activation_error) =
            match validate_activation(&pkg, host, &installed, prev_dna.as_ref()) {
                Ok(_) => (true, None),
                Err(err) => (false, Some(err)),
            };

        Ok(UpgradeDiffPreview {
            package_name: pkg.name,
            installed_version: existing.map(|r| r.version.clone()),
            candidate_version: pkg.version,
            candidate_channel: pkg.channel,
            candidate_source_identity: pkg.source_identity,
            activation_ok,
            activation_error,
            permission_diff,
            upgrade_report,
            missing_dependencies,
        })
    }

    /// Returns the number of installed packages currently depending on `name`.
    pub fn dependency_refcount<F: PkgFs>(&self, fs: &mut F, name: &str) -> Result<usize, PkgError> {
        validate_pkg_name(name)?;
        let all_receipts = self.list_receipts(fs)?;
        Ok(compute_dependents(name, &all_receipts).len())
    }

    /// Lists and parses all installed receipts under `/var/pkg/*.meta` in sorted order.
    pub fn list_receipts<F: PkgFs>(&self, fs: &mut F) -> Result<Vec<InstallReceipt>, PkgError> {
        let mut names = fs.list_dir(RECEIPT_DIR)?;
        names.sort();
        let mut receipts = Vec::new();
        for entry in names {
            if !entry.ends_with(".meta") {
                continue;
            }
            let path = format!("{RECEIPT_DIR}/{entry}");
            if let Ok(bytes) = fs.read_file_mut(&path)
                && let Ok(receipt) = InstallReceipt::decode_meta(&bytes)
            {
                receipts.push(receipt);
            }
        }
        Ok(receipts)
    }

    /// Rolls the filesystem back to `snapshot_name` directly via `RusticFS` O(1)
    /// snapshot rollback without involving any AI or external service.
    pub fn rollback_package<F: PkgFs>(
        &self,
        fs: &mut F,
        snapshot_name: &str,
    ) -> Result<(), PkgError> {
        validate_snapshot_name(snapshot_name)?;
        fs.snap_rollback(snapshot_name)
    }

    /// Reads and parses `/var/pkg/<package_name>.meta`.
    pub fn read_receipt<F: PkgFs>(
        &self,
        fs: &F,
        package_name: &str,
    ) -> Result<InstallReceipt, PkgError> {
        validate_pkg_name(package_name)?;
        let path = format!("{RECEIPT_DIR}/{package_name}.meta");
        let bytes = fs.read_file(&path)?;
        InstallReceipt::decode_meta(&bytes)
    }

    fn create_pre_op_snapshot<F: PkgFs>(
        &mut self,
        fs: &mut F,
        prefix: &str,
    ) -> Result<String, PkgError> {
        // After a reboot, `next_seq` resets to 1 in RAM while previous `pkg-pre-*` CoW
        // snapshots still exist on disk. Seed past any persisted receipt sequence first,
        // and advance past orphan snapshots if `snap_create` reports `SnapshotExists`.
        if let Ok(receipts) = self.list_receipts(fs) {
            let mut max_seen = 0u64;
            for r in &receipts {
                if let Some(tail) = r.snapshot_name.rsplit('-').next()
                    && let Ok(parsed) = tail.parse::<u64>()
                {
                    max_seen = max_seen.max(parsed);
                }
            }
            if max_seen >= self.next_seq {
                self.next_seq = max_seen.saturating_add(1);
            }
        }
        const MAX_SNAPSHOT_ATTEMPTS: usize = 64;
        for _ in 0..MAX_SNAPSHOT_ATTEMPTS {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            let snapshot_name = format!("{prefix}{seq}");
            match fs.snap_create(&snapshot_name) {
                Ok(()) => return Ok(snapshot_name),
                Err(PkgError::SnapshotExists) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(PkgError::SnapshotExists)
    }

    fn load_installed_dna<F: PkgFs>(
        &self,
        fs: &mut F,
        name: &str,
        installed: &[InstallReceipt],
    ) -> Option<ApplicationDna> {
        let receipt = installed.iter().find(|r| r.name == name)?;
        let expected_sha = receipt.dna_sha256?;
        let dna_path = format!("{RECEIPT_DIR}/{name}.dna");
        let raw = fs.read_file_mut(&dna_path).ok()?;
        let actual: [u8; 32] = Sha256::digest(&raw).into();
        if actual != expected_sha {
            return None;
        }
        decode_dna_bytes(&raw).ok()
    }
}

fn compute_dependents(target: &str, receipts: &[InstallReceipt]) -> Vec<String> {
    let mut dependents: Vec<String> = receipts
        .iter()
        .filter(|r| r.name != target && r.dependencies.iter().any(|d| d == target))
        .map(|r| r.name.clone())
        .collect();
    dependents.sort();
    dependents
}

fn apply_package<F: PkgFs>(
    fs: &mut F,
    pkg: &Package,
    snapshot_name: &str,
    tick: u64,
) -> Result<InstallReceipt, PkgError> {
    let mut installed_paths = Vec::with_capacity(pkg.files.len());
    for file in &pkg.files {
        ensure_parent_dirs(fs, &file.path)?;
        fs.write_file(&file.path, &file.bytes, file.executable)?;
        installed_paths.push(file.path.clone());
    }

    let receipt = InstallReceipt {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        signer_pubkey: pkg.signer_pubkey,
        payload_sha256: pkg.payload_sha256,
        snapshot_name: snapshot_name.to_string(),
        installed_tick: tick,
        files: installed_paths,
        format_version: 1,
        channel: None,
        source_identity: None,
        dna_sha256: None,
        dependencies: Vec::new(),
        cache_files: Vec::new(),
        user_data_dirs: Vec::new(),
        auto_installed: false,
    };

    let receipt_path = format!("{RECEIPT_DIR}/{}.meta", pkg.name);
    ensure_parent_dirs(fs, &receipt_path)?;
    fs.write_file(&receipt_path, &receipt.encode_meta(), false)?;

    Ok(receipt)
}

fn apply_package_v2<F: PkgFs>(
    fs: &mut F,
    pkg: &PackageV2,
    snapshot_name: &str,
    auto_installed: bool,
    tick: u64,
) -> Result<InstallReceipt, PkgError> {
    let mut pkg_owned_paths = Vec::new();
    let mut cache_paths = Vec::new();
    for file in &pkg.files {
        ensure_parent_dirs(fs, &file.path)?;
        fs.write_file(&file.path, &file.bytes, file.executable)?;
        match file.file_class {
            FileClass::PackageOwned => pkg_owned_paths.push(file.path.clone()),
            FileClass::Cache => cache_paths.push(file.path.clone()),
        }
    }

    let dependencies: Vec<String> = pkg
        .dna
        .dependencies
        .iter()
        .map(|d| d.name.clone())
        .collect();
    let user_data_dirs: Vec<String> = pkg
        .dna
        .data_paths
        .iter()
        .filter(|dp| dp.class == DataClass::UserData)
        .map(|dp| dp.path.clone())
        .collect();

    let receipt = InstallReceipt {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        signer_pubkey: pkg.signer_pubkey,
        payload_sha256: pkg.payload_sha256,
        snapshot_name: snapshot_name.to_string(),
        installed_tick: tick,
        files: pkg_owned_paths,
        format_version: 2,
        channel: Some(pkg.channel),
        source_identity: Some(pkg.source_identity.clone()),
        dna_sha256: Some(pkg.dna_sha256),
        dependencies,
        cache_files: cache_paths,
        user_data_dirs,
        auto_installed,
    };

    let dna_path = format!("{RECEIPT_DIR}/{}.dna", pkg.name);
    ensure_parent_dirs(fs, &dna_path)?;
    let dna_bytes = encode_dna(&pkg.dna).into_bytes();
    fs.write_file(&dna_path, &dna_bytes, false)?;

    let receipt_path = format!("{RECEIPT_DIR}/{}.meta", pkg.name);
    ensure_parent_dirs(fs, &receipt_path)?;
    fs.write_file(&receipt_path, &receipt.encode_meta(), false)?;

    Ok(receipt)
}

fn apply_removal<F: PkgFs>(
    fs: &mut F,
    target: &InstallReceipt,
    all_receipts: &[InstallReceipt],
    snapshot_name: &str,
    force: bool,
    purge_cache: bool,
) -> Result<RemoveReceipt, PkgError> {
    let mut removed_files = Vec::new();
    let mut removed_cache_files = Vec::new();
    let mut preserved_dirs: BTreeSet<String> = BTreeSet::new();
    let mut gc_removed_dependencies = Vec::new();

    unlink_receipt_files(
        fs,
        target,
        purge_cache,
        &mut removed_files,
        &mut removed_cache_files,
        &mut preserved_dirs,
    )?;

    let mut remaining: Vec<InstallReceipt> = all_receipts
        .iter()
        .filter(|r| r.name != target.name)
        .cloned()
        .collect();
    let mut candidate_deps: BTreeSet<String> = target.dependencies.iter().cloned().collect();

    // Iteratively GC orphaned auto-installed dependencies whose refcount reached 0.
    loop {
        let mut next_orphan: Option<usize> = None;
        for (idx, rec) in remaining.iter().enumerate() {
            if rec.auto_installed
                && candidate_deps.contains(&rec.name)
                && compute_dependents(&rec.name, &remaining).is_empty()
            {
                next_orphan = Some(idx);
                break;
            }
        }
        let Some(idx) = next_orphan else {
            break;
        };
        let orphan = remaining.remove(idx);
        unlink_receipt_files(
            fs,
            &orphan,
            purge_cache,
            &mut removed_files,
            &mut removed_cache_files,
            &mut preserved_dirs,
        )?;
        for dep in &orphan.dependencies {
            candidate_deps.insert(dep.clone());
        }
        gc_removed_dependencies.push(orphan.name);
    }

    Ok(RemoveReceipt {
        name: target.name.clone(),
        version: target.version.clone(),
        snapshot_name: snapshot_name.to_string(),
        removed_files,
        removed_cache_files,
        preserved_user_data_dirs: preserved_dirs.into_iter().collect(),
        gc_removed_dependencies,
        forced: force,
    })
}

fn is_protected_user_path(path: &str, user_data_dirs: &[String]) -> bool {
    is_user_data_reserved_path(path)
        || path == "/vault"
        || path.starts_with("/vault/")
        || user_data_dirs.iter().any(|u| {
            path == u.as_str()
                || path
                    .strip_prefix(u.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

fn unlink_receipt_files<F: PkgFs>(
    fs: &mut F,
    receipt: &InstallReceipt,
    purge_cache: bool,
    removed_files: &mut Vec<String>,
    removed_cache_files: &mut Vec<String>,
    preserved_dirs: &mut BTreeSet<String>,
) -> Result<(), PkgError> {
    for ud in &receipt.user_data_dirs {
        preserved_dirs.insert(ud.clone());
    }
    for path in &receipt.files {
        if is_protected_user_path(path, &receipt.user_data_dirs) {
            continue;
        }
        fs.unlink(path)?;
        removed_files.push(path.clone());
    }
    if purge_cache {
        for cpath in &receipt.cache_files {
            if is_protected_user_path(cpath, &receipt.user_data_dirs) {
                continue;
            }
            if fs.unlink(cpath).is_ok() {
                removed_cache_files.push(cpath.clone());
                removed_files.push(cpath.clone());
            }
        }
    }
    let meta_path = format!("{RECEIPT_DIR}/{}.meta", receipt.name);
    fs.unlink(&meta_path)?;
    if receipt.dna_sha256.is_some() {
        let dna_path = format!("{RECEIPT_DIR}/{}.dna", receipt.name);
        let _ = fs.unlink(&dna_path);
    }
    Ok(())
}

fn ensure_parent_dirs<F: PkgFs>(fs: &mut F, abs_path: &str) -> Result<(), PkgError> {
    let rest = abs_path.strip_prefix('/').ok_or(PkgError::InvalidPath)?;
    let mut parts = rest.split('/').peekable();
    let mut current = String::new();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        current.push('/');
        current.push_str(part);
        fs.mkdir(&current)?;
    }
    Ok(())
}

fn validate_snapshot_name(name: &str) -> Result<(), PkgError> {
    if name.is_empty() || name.len() > 128 {
        return Err(PkgError::InvalidName);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PkgError::InvalidName);
    }
    Ok(())
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], PkgError> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return Err(PkgError::InvalidFormat);
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, PkgError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PkgError::InvalidFormat),
    }
}
