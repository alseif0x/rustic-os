// SPDX-License-Identifier: Apache-2.0
//! Refcounted shared runtime storage, orphan garbage collection, atomic host/app snapshots &
//! rollback, host OS upgrades preserving user-data digests and permissions, offline open-format
//! data export, and storage/launch metrics for `#341`.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::runtimes::manifest::{AbiSpec, RuntimeManifest, ServicingStatus};
use crate::runtimes::resolver::{
    AppRuntimeRequirement, DownloadPreview, HostRuntimeEnv, ResolutionError, RuntimeResolver,
    UnavailableDiagnosis, UnavailableReason, build_diagnosis,
};
use crate::runtimes::{
    AppRuntimeSandbox, MAX_APP_USER_FILES, OfflineExportPath, OfflineExportReceipt, RuntimeError,
    RuntimeVersion, SandboxBuildInput, VERSIONED_RUNTIMES_SCHEMA, VersionRange,
    validate_relative_user_path,
};

/// Shared read-only runtime image stored once and reference-counted across installed apps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRuntime {
    pub manifest: RuntimeManifest,
    pub install_size_bytes: u64,
    pub refcount: u32,
    pub pinned_by: BTreeSet<String>,
}

/// Installed application binding, sandbox isolation envelope, and per-app user data store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledAppState {
    pub app_id: String,
    pub app_version: RuntimeVersion,
    pub requirement: AppRuntimeRequirement,
    pub bound_runtime: (String, RuntimeVersion),
    pub bound_dependencies: Vec<(String, RuntimeVersion)>,
    pub sandbox: AppRuntimeSandbox,
    pub user_data: BTreeMap<String, Vec<u8>>,
    pub app_binary_bytes: u64,
}

impl InstalledAppState {
    /// Computes the deterministic SHA-256 digest of every user-authored file belonging to this
    /// application.
    pub fn user_data_sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"RUSTIC-APP-USER-DATA-V1\0");
        hasher.update((self.app_id.len() as u32).to_le_bytes());
        hasher.update(self.app_id.as_bytes());
        hasher.update((self.user_data.len() as u32).to_le_bytes());
        for (path, bytes) in &self.user_data {
            hasher.update((path.len() as u32).to_le_bytes());
            hasher.update(path.as_bytes());
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        hasher.finalize().into()
    }

    /// Returns total user-data byte size owned exclusively by this application.
    pub fn user_data_bytes(&self) -> u64 {
        self.user_data
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(v.len() as u64))
    }

    /// Returns all unique `(runtime_id, version)` keys referenced by this application.
    pub fn all_runtime_refs(&self) -> Vec<(String, RuntimeVersion)> {
        let mut refs = BTreeSet::new();
        refs.insert(self.bound_runtime.clone());
        for dep in &self.bound_dependencies {
            refs.insert(dep.clone());
        }
        refs.into_iter().collect()
    }
}

/// Atomic copy-on-write snapshot capturing host OS version, supported ABIs, installed apps,
/// per-app user data, and refcounted shared runtimes for O(1) rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreSnapshot {
    pub snapshot_id: String,
    pub host_os_version: RuntimeVersion,
    pub host_supported_abis: Vec<AbiSpec>,
    pub apps: BTreeMap<String, InstalledAppState>,
    pub runtimes: BTreeMap<(String, RuntimeVersion), StoredRuntime>,
    pub reason: String,
}

/// Verified receipt returned whenever an installed application launches successfully.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppLaunchReceipt {
    pub app_id: String,
    pub runtime_id: String,
    pub runtime_version: RuntimeVersion,
    pub host_os_version: RuntimeVersion,
    pub sandbox: AppRuntimeSandbox,
    pub user_data_sha256: [u8; 32],
    pub launch_latency_us: u64,
    pub tested_support_window: VersionRange,
    pub eos_diagnosis: Option<UnavailableDiagnosis>,
}

/// Report returned by [`RuntimeStore::gc_unreferenced_runtimes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcReport {
    pub removed_runtimes: Vec<(String, RuntimeVersion)>,
    pub retained_runtimes: Vec<(String, RuntimeVersion, u32)>,
    pub reclaimed_bytes: u64,
    pub surviving_apps_intact: bool,
}

/// Verification report returned by [`RuntimeStore::upgrade_host_os`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostUpgradeReport {
    pub previous_os_version: RuntimeVersion,
    pub new_os_version: RuntimeVersion,
    pub snapshot_id: String,
    pub preserved_apps: Vec<String>,
    pub all_user_data_digests_preserved: bool,
    pub all_permissions_preserved: bool,
}

/// Audit report returned by [`RuntimeStore::simulate_failed_migration_and_rollback`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationRollbackReport {
    pub app_id: String,
    pub snapshot_id: String,
    pub attempted_version: RuntimeVersion,
    pub restored_version: RuntimeVersion,
    pub failure_reason: String,
    pub rolled_back: bool,
    pub pre_migration_sha256: [u8; 32],
    pub post_rollback_sha256: [u8; 32],
    pub data_byte_identical: bool,
}

/// Storage cost, launch latency, GC cleanup, and tested support window metrics report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeMetricsReport {
    pub shared_storage_bytes: u64,
    pub unique_app_storage_bytes: u64,
    pub reclaimed_bytes_after_gc: u64,
    pub launch_latency_us: u64,
    pub tested_support_window: String,
    pub installed_runtime_count: usize,
    pub installed_app_count: usize,
    pub total_refcount: u32,
}

/// Refcounted shared runtime store with rollback snapshots, safe orphan GC, host upgrades,
/// offline export, and launch/storage metrics.
#[derive(Clone, Debug)]
pub struct RuntimeStore {
    host: HostRuntimeEnv,
    runtimes: BTreeMap<(String, RuntimeVersion), StoredRuntime>,
    apps: BTreeMap<String, InstalledAppState>,
    snapshots: BTreeMap<String, StoreSnapshot>,
    snapshot_seq: u64,
    total_reclaimed_bytes: u64,
    last_launch_latency_us: u64,
}

impl RuntimeStore {
    /// Creates an empty [`RuntimeStore`] bound to `host`.
    pub fn new(host: HostRuntimeEnv) -> Self {
        Self {
            host,
            runtimes: BTreeMap::new(),
            apps: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            snapshot_seq: 0,
            total_reclaimed_bytes: 0,
            last_launch_latency_us: 0,
        }
    }

    /// Returns the active [`HostRuntimeEnv`].
    pub fn host(&self) -> &HostRuntimeEnv {
        &self.host
    }

    /// Returns a mutable reference to [`HostRuntimeEnv`] for policy updates.
    pub fn host_mut(&mut self) -> &mut HostRuntimeEnv {
        &mut self.host
    }

    /// Looks up an installed application by `app_id`.
    pub fn app(&self, app_id: &str) -> Option<&InstalledAppState> {
        self.apps.get(app_id)
    }

    /// Looks up a stored shared runtime by `(runtime_id, version)`.
    pub fn runtime(&self, runtime_id: &str, version: RuntimeVersion) -> Option<&StoredRuntime> {
        self.runtimes.get(&(runtime_id.to_string(), version))
    }

    /// Returns the sorted set of currently stored shared runtime `(id, version)` keys.
    pub fn installed_runtime_keys(&self) -> BTreeSet<(String, RuntimeVersion)> {
        self.runtimes.keys().cloned().collect()
    }

    /// Previews downloads, storage delta, servicing status, and restrictions before installation.
    pub fn preview_app_install(
        &self,
        resolver: &RuntimeResolver,
        req: &AppRuntimeRequirement,
    ) -> Result<DownloadPreview, ResolutionError> {
        let installed = self.installed_runtime_keys();
        resolver.preview_download(req, &self.host, &installed)
    }

    /// Resolves, snapshots, installs shared runtimes (counting shared bytes once), increments
    /// refcounts, and activates `req` inside an isolated [`AppRuntimeSandbox`].
    pub fn install_app(
        &mut self,
        resolver: &RuntimeResolver,
        mut req: AppRuntimeRequirement,
        app_binary_bytes: u64,
    ) -> Result<InstalledAppState, ResolutionError> {
        if let Some(existing) = self.apps.get(&req.app_id)
            && req.current_installed_runtime.is_none()
            && existing.bound_runtime.0 == req.runtime_id
        {
            req.current_installed_runtime = Some(existing.bound_runtime.1);
        }

        let installed_keys = self.installed_runtime_keys();
        let resolved = resolver.resolve(&req, &self.host, &installed_keys)?;
        let _snap = self.create_snapshot(&format!("pre-install-{}", req.app_id));

        let preserved_user_data = if let Some(prev) = self.apps.remove(&req.app_id) {
            self.release_app_refs(&prev);
            prev.user_data
        } else {
            BTreeMap::new()
        };

        let bound_key = (
            resolved.manifest.runtime_id.clone(),
            resolved.manifest.version,
        );
        let mut dep_keys = Vec::new();
        let mut all_manifests: Vec<&RuntimeManifest> = vec![&resolved.manifest];
        for dep in &resolved.resolved_dependencies {
            dep_keys.push((dep.runtime_id.clone(), dep.version));
            all_manifests.push(dep);
        }

        let mut unique_keys = BTreeSet::new();
        for m in all_manifests {
            let key = (m.runtime_id.clone(), m.version);
            if !unique_keys.insert(key.clone()) {
                continue;
            }
            let entry = self
                .runtimes
                .entry(key.clone())
                .or_insert_with(|| StoredRuntime {
                    manifest: m.clone(),
                    install_size_bytes: m.install_size_bytes,
                    refcount: 0,
                    pinned_by: BTreeSet::new(),
                });
            entry.refcount = entry.refcount.saturating_add(1);
            if resolved.pinned && key == bound_key {
                entry.pinned_by.insert(req.app_id.clone());
            }
        }

        req.current_installed_runtime = Some(resolved.manifest.version);
        let state = InstalledAppState {
            app_id: req.app_id.clone(),
            app_version: req.app_version,
            requirement: req,
            bound_runtime: bound_key,
            bound_dependencies: dep_keys,
            sandbox: resolved.sandbox,
            user_data: preserved_user_data,
            app_binary_bytes,
        };
        self.apps.insert(state.app_id.clone(), state.clone());
        Ok(state)
    }

    /// Writes user data strictly inside `app_id`'s isolated data directory and returns the new
    /// per-app SHA-256 digest.
    pub fn write_app_user_data(
        &mut self,
        app_id: &str,
        relative_path: &str,
        data: Vec<u8>,
    ) -> Result<[u8; 32], RuntimeError> {
        validate_relative_user_path(relative_path)?;
        let app = self.apps.get_mut(app_id).ok_or(RuntimeError::AppNotFound)?;
        if !app.user_data.contains_key(relative_path) && app.user_data.len() >= MAX_APP_USER_FILES {
            return Err(RuntimeError::InvalidPath);
        }
        app.user_data.insert(relative_path.to_string(), data);
        Ok(app.user_data_sha256())
    }

    /// Reads an application's isolated user-data file by relative path.
    pub fn read_app_user_data(
        &self,
        app_id: &str,
        relative_path: &str,
    ) -> Result<&[u8], RuntimeError> {
        validate_relative_user_path(relative_path)?;
        let app = self.apps.get(app_id).ok_or(RuntimeError::AppNotFound)?;
        app.user_data
            .get(relative_path)
            .map(Vec::as_slice)
            .ok_or(RuntimeError::InvalidPath)
    }

    /// Returns the live SHA-256 digest over all user data belonging to `app_id`.
    pub fn app_user_data_digest(&self, app_id: &str) -> Result<[u8; 32], RuntimeError> {
        let app = self.apps.get(app_id).ok_or(RuntimeError::AppNotFound)?;
        Ok(app.user_data_sha256())
    }

    /// Starts an installed application against its bound shared runtime after re-verifying
    /// provenance, servicing status, host arch/ABI compatibility, refcounts, and sandbox
    /// isolation.
    pub fn start_app(
        &mut self,
        app_id: &str,
        resolver: &RuntimeResolver,
        measured_latency_us: Option<u64>,
    ) -> Result<AppLaunchReceipt, ResolutionError> {
        let app = self
            .apps
            .get(app_id)
            .ok_or(ResolutionError::InvalidManifest(RuntimeError::AppNotFound))?
            .clone();

        let stored = self.verify_bound_runtime_refs(&app)?;

        // Consult live verified catalog if updated (e.g., post-install revocation or EOS).
        let effective_manifest = resolver
            .get_manifest(&app.bound_runtime.0, app.bound_runtime.1)
            .cloned()
            .unwrap_or_else(|| stored.manifest.clone());

        effective_manifest.verify_provenance(&self.host.trusted_pubkeys, None)?;
        effective_manifest.verify_compatibility_evidence(app.requirement.required_evidence)?;
        let eos_diagnosis = self.verify_host_and_servicing(&app, &effective_manifest)?;

        let sandbox = AppRuntimeSandbox::build(SandboxBuildInput {
            app_id: &app.app_id,
            runtime_id: &effective_manifest.runtime_id,
            runtime_version: effective_manifest.version,
            servicing_status: effective_manifest.servicing_status,
            eos_policy: &effective_manifest.eos_policy,
            requested_permissions: &app.requirement.requested_permissions,
            granted_permissions: &app.requirement.granted_permissions,
            requested_devices: &app.requirement.requested_devices,
            requires_network: app.requirement.requires_network,
            user_data_dir: &app.requirement.user_data_dir,
            export_root: &self.host.offline_export_root,
        })?;

        let launch_latency_us = measured_latency_us.unwrap_or_else(|| {
            let dep_overhead = (app.bound_dependencies.len() as u64).saturating_mul(25);
            let image_mib = effective_manifest.install_size_bytes / (1024 * 1024);
            120u64
                .saturating_add(dep_overhead)
                .saturating_add(image_mib.saturating_mul(8))
        });
        self.last_launch_latency_us = launch_latency_us;

        if let Some(live_app) = self.apps.get_mut(app_id) {
            live_app.sandbox = sandbox.clone();
        }
        if let Some(live_rt) = self.runtimes.get_mut(&app.bound_runtime) {
            live_rt.manifest = effective_manifest.clone();
        }

        Ok(AppLaunchReceipt {
            app_id: app.app_id.clone(),
            runtime_id: effective_manifest.runtime_id,
            runtime_version: effective_manifest.version,
            host_os_version: self.host.host_os_version,
            sandbox,
            user_data_sha256: app.user_data_sha256(),
            launch_latency_us,
            tested_support_window: effective_manifest.supported_app_versions,
            eos_diagnosis,
        })
    }

    fn verify_bound_runtime_refs(
        &self,
        app: &InstalledAppState,
    ) -> Result<StoredRuntime, ResolutionError> {
        let Some(stored) = self.runtimes.get(&app.bound_runtime) else {
            return Err(launch_unavailable(
                &app.requirement,
                &self.host,
                UnavailableReason::UnavailableRuntime,
                format!(
                    "Bound runtime {}@{} is missing from store.",
                    app.bound_runtime.0, app.bound_runtime.1
                ),
            ));
        };
        if stored.refcount == 0 {
            return Err(ResolutionError::InvalidManifest(
                RuntimeError::RuntimeNotFound,
            ));
        }
        for dep_key in &app.bound_dependencies {
            let Some(dep_rt) = self.runtimes.get(dep_key) else {
                let missing = format!("{}@{}", dep_key.0, dep_key.1);
                let diag = build_diagnosis(
                    &app.requirement,
                    &self.host,
                    UnavailableReason::UnavailableRuntime,
                    format!("Bound runtime dependency {missing} is missing from store."),
                    vec![String::from("Export application user data offline")],
                );
                return Err(ResolutionError::DependencyMissing {
                    missing_dep: missing,
                    diagnosis: Box::new(diag),
                });
            };
            if dep_rt.refcount == 0 {
                return Err(ResolutionError::InvalidManifest(
                    RuntimeError::RuntimeNotFound,
                ));
            }
        }
        Ok(stored.clone())
    }

    fn verify_host_and_servicing(
        &self,
        app: &InstalledAppState,
        m: &RuntimeManifest,
    ) -> Result<Option<UnavailableDiagnosis>, ResolutionError> {
        if m.servicing_status.is_revoked() {
            return Err(launch_unavailable(
                &app.requirement,
                &self.host,
                UnavailableReason::RevokedRelease,
                format!(
                    "Runtime {}@{} was revoked; use offline export only.",
                    m.runtime_id, m.version
                ),
            ));
        }
        if m.arch != self.host.host_arch {
            return Err(launch_unavailable(
                &app.requirement,
                &self.host,
                UnavailableReason::IncompatibleArchitecture,
                format!(
                    "Runtime {}@{} targets {}, incompatible with {}.",
                    m.runtime_id, m.version, m.arch, self.host.host_arch
                ),
            ));
        }
        if !self.host.supports_abi(m.abi) {
            return Err(launch_unavailable(
                &app.requirement,
                &self.host,
                UnavailableReason::IncompatibleAbi,
                format!(
                    "Host OS {} does not support {} required by {}@{}.",
                    self.host.host_os_version, m.abi, m.runtime_id, m.version
                ),
            ));
        }
        if m.servicing_status == ServicingStatus::EndOfSupportObsolete {
            let diag = build_diagnosis(
                &app.requirement,
                &self.host,
                UnavailableReason::ObsoleteRuntimeRestricted,
                format!(
                    "Running {}@{} under end-of-support restrictions.",
                    m.runtime_id, m.version
                ),
                vec![String::from("Export application user data offline")],
            );
            if self.host.block_obsolete_launch {
                return Err(ResolutionError::Unavailable(Box::new(diag)));
            }
            return Ok(Some(diag));
        }
        Ok(None)
    }

    /// Exports an application's user data to an open format (`rustic-open-archive-v1+json`)
    /// directly from storage WITHOUT executing its runtime (`runtime_executed == false`).
    pub fn export_app_data_offline(
        &self,
        app_id: &str,
        export_path: &OfflineExportPath,
    ) -> Result<OfflineExportReceipt, RuntimeError> {
        let app = self.apps.get(app_id).ok_or(RuntimeError::AppNotFound)?;
        export_raw_user_data_offline(app_id, export_path, &app.user_data)
    }

    /// Removes `app_id`, decrements shared runtime refcounts without touching surviving apps,
    /// and returns any newly orphaned (`refcount == 0`) runtime keys ready for GC.
    pub fn remove_app(
        &mut self,
        app_id: &str,
    ) -> Result<Vec<(String, RuntimeVersion)>, RuntimeError> {
        if !self.apps.contains_key(app_id) {
            return Err(RuntimeError::AppNotFound);
        }
        let _snap = self.create_snapshot(&format!("pre-remove-{app_id}"));
        let removed = self.apps.remove(app_id).ok_or(RuntimeError::AppNotFound)?;
        let orphans = self.release_app_refs(&removed);
        Ok(orphans)
    }

    /// Safely garbage-collects ONLY unreferenced runtimes (`refcount == 0`), guaranteeing every
    /// surviving app retains all of its bound runtimes and dependencies intact.
    pub fn gc_unreferenced_runtimes(&mut self) -> GcReport {
        let mut live_refs: BTreeSet<(String, RuntimeVersion)> = BTreeSet::new();
        for app in self.apps.values() {
            for key in app.all_runtime_refs() {
                live_refs.insert(key);
            }
        }

        let to_remove: Vec<(String, RuntimeVersion)> = self
            .runtimes
            .iter()
            .filter(|(key, rt)| rt.refcount == 0 && !live_refs.contains(*key))
            .map(|(key, _)| key.clone())
            .collect();

        let mut reclaimed_bytes: u64 = 0;
        for key in &to_remove {
            if let Some(rt) = self.runtimes.remove(key) {
                reclaimed_bytes = reclaimed_bytes.saturating_add(rt.install_size_bytes);
            }
        }
        self.total_reclaimed_bytes = self.total_reclaimed_bytes.saturating_add(reclaimed_bytes);

        let retained_runtimes: Vec<(String, RuntimeVersion, u32)> = self
            .runtimes
            .iter()
            .map(|((id, ver), rt)| (id.clone(), *ver, rt.refcount))
            .collect();

        let surviving_apps_intact = self.apps.values().all(|app| {
            app.all_runtime_refs()
                .iter()
                .all(|key| self.runtimes.get(key).is_some_and(|rt| rt.refcount >= 1))
        });

        GcReport {
            removed_runtimes: to_remove,
            retained_runtimes,
            reclaimed_bytes,
            surviving_apps_intact,
        }
    }

    /// Captures a deterministic snapshot of host, apps, user data, and shared runtimes.
    pub fn create_snapshot(&mut self, reason: &str) -> String {
        self.snapshot_seq = self.snapshot_seq.saturating_add(1);
        let snapshot_id = format!("rt-snap-{:04}", self.snapshot_seq);
        let snap = StoreSnapshot {
            snapshot_id: snapshot_id.clone(),
            host_os_version: self.host.host_os_version,
            host_supported_abis: self.host.supported_abis.clone(),
            apps: self.apps.clone(),
            runtimes: self.runtimes.clone(),
            reason: reason.to_string(),
        };
        self.snapshots.insert(snapshot_id.clone(), snap);
        snapshot_id
    }

    /// Rolls host OS metadata, installed apps, user data, and shared runtimes atomically back to
    /// `snapshot_id`.
    pub fn rollback_to_previous_host_or_app(
        &mut self,
        snapshot_id: &str,
    ) -> Result<(), RuntimeError> {
        let snap = self
            .snapshots
            .get(snapshot_id)
            .ok_or(RuntimeError::SnapshotNotFound)?
            .clone();
        self.host.host_os_version = snap.host_os_version;
        self.host.supported_abis = snap.host_supported_abis;
        self.apps = snap.apps;
        self.runtimes = snap.runtimes;
        Ok(())
    }

    /// Upgrades the host OS version and supported ABIs while preserving every installed
    /// application's SHA-256 user-data digest and independent `ADR-0002` permissions.
    pub fn upgrade_host_os(
        &mut self,
        new_os_version: RuntimeVersion,
        new_supported_abis: Vec<AbiSpec>,
    ) -> Result<HostUpgradeReport, RuntimeError> {
        if new_os_version < self.host.host_os_version {
            return Err(RuntimeError::HostDowngradeForbidden);
        }

        let previous_os_version = self.host.host_os_version;
        let pre_digests: BTreeMap<String, [u8; 32]> = self
            .apps
            .iter()
            .map(|(id, app)| (id.clone(), app.user_data_sha256()))
            .collect();
        let pre_perms: BTreeMap<String, _> = self
            .apps
            .iter()
            .map(|(id, app)| (id.clone(), app.sandbox.effective_permissions.clone()))
            .collect();

        let snapshot_id = self.create_snapshot(&format!(
            "host-upgrade-{previous_os_version}-to-{new_os_version}"
        ));
        self.host.host_os_version = new_os_version;
        self.host.supported_abis = new_supported_abis;

        let preserved_apps: Vec<String> = self.apps.keys().cloned().collect();
        let all_user_data_digests_preserved = pre_digests.iter().all(|(id, expected)| {
            self.apps
                .get(id)
                .is_some_and(|a| a.user_data_sha256() == *expected)
        });
        let all_permissions_preserved = pre_perms.iter().all(|(id, expected)| {
            self.apps
                .get(id)
                .is_some_and(|a| a.sandbox.effective_permissions == *expected)
        });

        Ok(HostUpgradeReport {
            previous_os_version,
            new_os_version,
            snapshot_id,
            preserved_apps,
            all_user_data_digests_preserved,
            all_permissions_preserved,
        })
    }

    /// Simulates a failed mid-flight application migration that mutates app version and data,
    /// then automatically rolls back to the pre-migration snapshot and proves byte-identical
    /// restoration of original user data.
    pub fn simulate_failed_migration_and_rollback(
        &mut self,
        app_id: &str,
        target_version: RuntimeVersion,
        partial_mutation_path: &str,
        partial_mutation_bytes: Vec<u8>,
        failure_reason: &str,
    ) -> Result<MigrationRollbackReport, RuntimeError> {
        validate_relative_user_path(partial_mutation_path)?;
        let pre_app = self.apps.get(app_id).ok_or(RuntimeError::AppNotFound)?;
        let pre_migration_sha256 = pre_app.user_data_sha256();
        let snapshot_id = self.create_snapshot(&format!("pre-migration-{app_id}-{target_version}"));

        // Simulate partial in-flight mutation before failure triggers rollback.
        if let Some(app) = self.apps.get_mut(app_id) {
            app.app_version = target_version;
            app.user_data
                .insert(partial_mutation_path.to_string(), partial_mutation_bytes);
        }

        // Roll back atomically to pre-migration snapshot.
        self.rollback_to_previous_host_or_app(&snapshot_id)?;
        let restored = self.apps.get(app_id).ok_or(RuntimeError::AppNotFound)?;
        let post_rollback_sha256 = restored.user_data_sha256();

        Ok(MigrationRollbackReport {
            app_id: app_id.to_string(),
            snapshot_id,
            attempted_version: target_version,
            restored_version: restored.app_version,
            failure_reason: failure_reason.to_string(),
            rolled_back: true,
            pre_migration_sha256,
            post_rollback_sha256,
            data_byte_identical: pre_migration_sha256 == post_rollback_sha256,
        })
    }

    /// Computes storage cost (shared runtimes counted once), unique app storage, GC reclaimed
    /// bytes, launch latency, and tested support windows.
    pub fn metrics_report(&self) -> RuntimeMetricsReport {
        let shared_storage_bytes = self
            .runtimes
            .values()
            .fold(0u64, |acc, rt| acc.saturating_add(rt.install_size_bytes));
        let unique_app_storage_bytes = self.apps.values().fold(0u64, |acc, app| {
            acc.saturating_add(app.app_binary_bytes)
                .saturating_add(app.user_data_bytes())
        });
        let total_refcount = self
            .runtimes
            .values()
            .fold(0u32, |acc, rt| acc.saturating_add(rt.refcount));

        let windows: Vec<String> = self
            .runtimes
            .values()
            .map(|rt| rt.manifest.tested_support_window_label())
            .collect();
        let tested_support_window = if windows.is_empty() {
            String::from("none")
        } else {
            windows.join("; ")
        };

        RuntimeMetricsReport {
            shared_storage_bytes,
            unique_app_storage_bytes,
            reclaimed_bytes_after_gc: self.total_reclaimed_bytes,
            launch_latency_us: self.last_launch_latency_us,
            tested_support_window,
            installed_runtime_count: self.runtimes.len(),
            installed_app_count: self.apps.len(),
            total_refcount,
        }
    }

    fn release_app_refs(&mut self, app: &InstalledAppState) -> Vec<(String, RuntimeVersion)> {
        let mut orphans = Vec::new();
        for key in app.all_runtime_refs() {
            if let Some(rt) = self.runtimes.get_mut(&key) {
                rt.refcount = rt.refcount.saturating_sub(1);
                rt.pinned_by.remove(&app.app_id);
                if rt.refcount == 0 {
                    orphans.push(key);
                }
            }
        }
        orphans
    }
}

fn launch_unavailable(
    req: &AppRuntimeRequirement,
    host: &HostRuntimeEnv,
    reason: UnavailableReason,
    summary: String,
) -> ResolutionError {
    ResolutionError::Unavailable(Box::new(build_diagnosis(
        req,
        host,
        reason,
        summary,
        vec![String::from(
            "Export application user data offline without launching runtime",
        )],
    )))
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

/// Exports raw user-data files for `app_id` into an open-format bundle
/// (`rustic-open-archive-v1+json`) without executing any runtime — usable even when the app's
/// runtime is unavailable, incompatible for this architecture, revoked, or launcher-only.
pub fn export_raw_user_data_offline(
    app_id: &str,
    export_path: &OfflineExportPath,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<OfflineExportReceipt, RuntimeError> {
    if export_path.executes_runtime || export_path.app_id != app_id {
        return Err(RuntimeError::OfflineExportViolation);
    }
    for path in files.keys() {
        validate_relative_user_path(path)?;
    }
    let exported_files = files.clone();
    let total_bytes = exported_files
        .values()
        .fold(0u64, |acc, v| acc.saturating_add(v.len() as u64));
    let file_count = exported_files.len();

    let mut bundle = String::new();
    let _ = writeln!(bundle, "{{");
    let _ = writeln!(bundle, "  \"schema\": \"{VERSIONED_RUNTIMES_SCHEMA}\",");
    let _ = writeln!(
        bundle,
        "  \"open_format\": \"{}\",",
        export_path.open_format
    );
    let _ = writeln!(bundle, "  \"app_id\": \"{app_id}\",");
    let _ = writeln!(bundle, "  \"runtime_executed\": false,");
    let _ = writeln!(
        bundle,
        "  \"source_user_data_dir\": \"{}\",",
        export_path.source_user_data_dir
    );
    let _ = writeln!(bundle, "  \"files\": [");
    for (idx, (path, bytes)) in exported_files.iter().enumerate() {
        let file_sha: [u8; 32] = Sha256::digest(bytes).into();
        let comma = if idx + 1 < file_count { "," } else { "" };
        let _ = write!(
            bundle,
            "    {{\"path\": \"{path}\", \"bytes\": {}, \"sha256\": \"",
            bytes.len()
        );
        push_hex(&mut bundle, &file_sha);
        let _ = write!(bundle, "\", \"hex\": \"");
        push_hex(&mut bundle, bytes);
        let _ = writeln!(bundle, "\"}}{comma}");
    }
    let _ = writeln!(bundle, "  ]");
    let _ = writeln!(bundle, "}}");

    let open_bundle_bytes = bundle.into_bytes();
    let bundle_sha256: [u8; 32] = Sha256::digest(&open_bundle_bytes).into();

    Ok(OfflineExportReceipt {
        export_path: export_path.clone(),
        exported_files,
        open_bundle_bytes,
        bundle_sha256,
        runtime_executed: false,
        file_count,
        total_bytes,
    })
}
