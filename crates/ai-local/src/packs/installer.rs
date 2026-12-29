// SPDX-License-Identifier: Apache-2.0
//! Offline Intelligence Pack installer, atomic staged upgrades, rollback,
//! shared-dependency retention, selective removal, and cache cleanup (`#319`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::sha256;

use super::manifest::{
    PackDependency, PackInstallSource, PackManifest, PreflightReport, StorageAccounting,
};
use super::{PackError, PackVersion, RuntimeVersion};

/// Default warm runtime cache overhead created per active pack (4 KiB).
const PACK_WARM_CACHE_BYTES: u64 = 4_096;

/// Opaque handle identifying an in-flight staged pack transfer or upgrade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StagingId(pub u64);

/// Store-level policy and host constraints for offline pack verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreConfig {
    pub runtime_version: RuntimeVersion,
    pub available_ram_bytes: u64,
    pub network_enabled: bool,
    pub trusted_pubkeys: Vec<[u8; 32]>,
}

/// Active installed pack state owned by [`OfflinePackStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledPackRecord {
    pub manifest: PackManifest,
    pub source: PackInstallSource,
    pub payload: Vec<u8>,
    /// Measured private resident RAM currently allocated for this pack.
    pub resident_ram_bytes: u64,
    /// Warm cache bytes owned by this pack.
    pub cache_bytes: u64,
    pub install_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstalledSharedDep {
    dep: PackDependency,
    payload: Vec<u8>,
    holders: BTreeSet<String>,
    /// Resident RAM currently held for this shared dependency (0 once orphaned).
    loaded_ram_bytes: u64,
}

#[derive(Clone, Debug)]
struct StagedInstall {
    manifest: PackManifest,
    source: PackInstallSource,
    expected_bytes: u64,
    buffer: Vec<u8>,
    new_dep_payloads: BTreeMap<String, (PackDependency, Vec<u8>)>,
}

/// Progress snapshot returned after staging a transfer chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedTransferProgress {
    pub staging_id: StagingId,
    pub pack_id: String,
    pub received_bytes: u64,
    pub expected_bytes: u64,
    pub complete: bool,
}

/// Audit summary produced by [`OfflinePackStore::abort_and_rollback`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackReport {
    pub staging_id: StagingId,
    pub pack_id: String,
    pub discarded_bytes: u64,
    pub active_version_preserved: Option<PackVersion>,
}

/// Measured removal outcome returned by [`OfflinePackStore::remove_pack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalReport {
    pub pack_id: String,
    pub removed_version: PackVersion,
    pub released_ram_bytes: u64,
    pub retained_shared_deps: Vec<String>,
    pub orphaned_shared_deps: Vec<String>,
    pub reclaimed_storage_bytes: u64,
    pub active_loaded_ram_bytes_after: u64,
}

/// Result of explicit cache and orphaned shared-dependency cleanup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheCleanupReport {
    pub reclaimed_cache_bytes: u64,
    pub reclaimed_orphan_dep_bytes: u64,
    pub total_reclaimed_bytes: u64,
    pub removed_orphan_deps: Vec<String>,
}

/// Pure `#![no_std]` Offline Intelligence Pack store managing verified installs,
/// shared dependencies, atomic staged upgrades/rollback, selective removal, and caches.
#[derive(Clone, Debug)]
pub struct OfflinePackStore {
    config: StoreConfig,
    active_packs: BTreeMap<String, InstalledPackRecord>,
    shared_deps: BTreeMap<String, InstalledSharedDep>,
    staged: BTreeMap<StagingId, StagedInstall>,
    next_staging_id: u64,
    install_revision: u64,
    external_requests: u64,
    orphan_cache_bytes: u64,
}

impl OfflinePackStore {
    /// Creates an empty store with zero installed packs and zero network requests.
    pub fn new(config: StoreConfig) -> Self {
        Self {
            config,
            active_packs: BTreeMap::new(),
            shared_deps: BTreeMap::new(),
            staged: BTreeMap::new(),
            next_staging_id: 1,
            install_revision: 0,
            external_requests: 0,
            orphan_cache_bytes: 0,
        }
    }

    pub const fn config(&self) -> &StoreConfig {
        &self.config
    }

    pub fn set_network_enabled(&mut self, enabled: bool) {
        self.config.network_enabled = enabled;
    }

    pub fn set_available_ram_bytes(&mut self, available_ram_bytes: u64) {
        self.config.available_ram_bytes = available_ram_bytes;
    }

    /// Total external network requests ever issued by this store (always `0` offline).
    pub const fn external_requests(&self) -> u64 {
        self.external_requests
    }

    pub fn installed_pack_count(&self) -> usize {
        self.active_packs.len()
    }

    pub fn active_pack(&self, pack_id: &str) -> Option<&InstalledPackRecord> {
        self.active_packs.get(pack_id)
    }

    pub fn installed_packs(&self) -> Vec<&InstalledPackRecord> {
        self.active_packs.values().collect()
    }

    pub fn shared_dep_installed(&self, dep_id: &str) -> bool {
        self.shared_deps.contains_key(dep_id)
    }

    pub fn shared_dep_holders(&self, dep_id: &str) -> Option<Vec<String>> {
        self.shared_deps
            .get(dep_id)
            .map(|entry| entry.holders.iter().cloned().collect())
    }

    /// Measured total resident RAM currently held by active packs and active shared deps.
    pub fn active_loaded_ram_bytes(&self) -> u64 {
        let pack_ram: u64 = self
            .active_packs
            .values()
            .map(|record| record.resident_ram_bytes)
            .sum();
        let dep_ram: u64 = self
            .shared_deps
            .values()
            .map(|dep| dep.loaded_ram_bytes)
            .sum();
        pack_ram.saturating_add(dep_ram)
    }

    /// Computes exact current storage and RAM accounting, counting shared dependencies once.
    pub fn storage_accounting(&self) -> StorageAccounting {
        let installed_unique_bytes: u64 = self
            .active_packs
            .values()
            .map(|r| r.manifest.installed_bytes)
            .sum();
        let shared_dependency_bytes: u64 = self
            .shared_deps
            .values()
            .map(|d| d.dep.installed_bytes)
            .sum();
        let active_cache_bytes: u64 = self.active_packs.values().map(|r| r.cache_bytes).sum();
        let cache_bytes = active_cache_bytes.saturating_add(self.orphan_cache_bytes);
        let min_ram_bytes: u64 = self
            .active_packs
            .values()
            .map(|r| r.manifest.min_ram_bytes)
            .sum::<u64>()
            .saturating_add(
                self.shared_deps
                    .values()
                    .filter(|d| !d.holders.is_empty())
                    .map(|d| d.dep.ram_bytes)
                    .sum::<u64>(),
            );
        let observed_ram_bytes = self.active_loaded_ram_bytes();
        let shared_deps_reused_count = self
            .shared_deps
            .values()
            .filter(|d| d.holders.len() > 1)
            .count();

        StorageAccounting {
            download_bytes: 0,
            installed_unique_bytes,
            shared_dependency_bytes,
            cache_bytes,
            total_footprint_bytes: installed_unique_bytes
                .saturating_add(shared_dependency_bytes)
                .saturating_add(cache_bytes),
            min_ram_bytes,
            observed_ram_bytes,
            shared_deps_reused_count,
        }
    }

    /// Evaluates storage footprint, shared dependency reuse, RAM requirements, signature,
    /// runtime compatibility, and offline policy strictly BEFORE download or activation.
    pub fn preflight_install(
        &self,
        manifest: &PackManifest,
        source: &PackInstallSource,
        license_accepted: bool,
    ) -> PreflightReport {
        let mut reused_shared_deps = Vec::new();
        let mut new_shared_deps = Vec::new();
        let mut incremental_download = manifest.download_bytes;
        let mut additional_shared_storage = 0u64;
        let mut additional_shared_ram = 0u64;

        for dep in &manifest.shared_dependencies {
            match self.shared_deps.get(&dep.dep_id) {
                Some(existing) if existing.dep.sha256 == dep.sha256 => {
                    reused_shared_deps.push(dep.dep_id.clone());
                    if existing.holders.is_empty() {
                        additional_shared_ram = additional_shared_ram.saturating_add(dep.ram_bytes);
                    }
                }
                _ => {
                    new_shared_deps.push(dep.dep_id.clone());
                    incremental_download = incremental_download.saturating_add(dep.download_bytes);
                    additional_shared_storage =
                        additional_shared_storage.saturating_add(dep.installed_bytes);
                    additional_shared_ram = additional_shared_ram.saturating_add(dep.ram_bytes);
                }
            }
        }

        let upgrade_from = self
            .active_packs
            .get(&manifest.pack_id)
            .map(|existing| existing.manifest.version);
        let prior_unique_bytes = self
            .active_packs
            .get(&manifest.pack_id)
            .map_or(0, |r| r.manifest.installed_bytes);
        let prior_min_ram = self
            .active_packs
            .get(&manifest.pack_id)
            .map_or(0, |r| r.manifest.min_ram_bytes);
        let prior_observed_ram = self
            .active_packs
            .get(&manifest.pack_id)
            .map_or(0, |r| r.resident_ram_bytes);
        let prior_cache_bytes = self
            .active_packs
            .get(&manifest.pack_id)
            .map_or(0, |r| r.cache_bytes);

        let base = self.storage_accounting();
        let installed_unique_bytes = base
            .installed_unique_bytes
            .saturating_sub(prior_unique_bytes)
            .saturating_add(manifest.installed_bytes);
        let shared_dependency_bytes = base
            .shared_dependency_bytes
            .saturating_add(additional_shared_storage);
        let cache_bytes = base
            .cache_bytes
            .saturating_sub(prior_cache_bytes)
            .saturating_add(PACK_WARM_CACHE_BYTES);
        let projected_min_ram = base
            .min_ram_bytes
            .saturating_sub(prior_min_ram)
            .saturating_add(manifest.min_ram_bytes)
            .saturating_add(additional_shared_ram);
        let projected_observed_ram = base
            .observed_ram_bytes
            .saturating_sub(prior_observed_ram)
            .saturating_add(manifest.observed_ram_bytes)
            .saturating_add(additional_shared_ram);

        let accounting = StorageAccounting {
            download_bytes: incremental_download,
            installed_unique_bytes,
            shared_dependency_bytes,
            cache_bytes,
            total_footprint_bytes: installed_unique_bytes
                .saturating_add(shared_dependency_bytes)
                .saturating_add(cache_bytes),
            min_ram_bytes: projected_min_ram,
            observed_ram_bytes: projected_observed_ram,
            shared_deps_reused_count: reused_shared_deps.len(),
        };

        let network_allowed = !source.requires_network() || self.config.network_enabled;
        let structure_check = manifest.validate_structure();
        let signature_check = manifest.verify_signature(&self.config.trusted_pubkeys);
        let signature_valid = signature_check.is_ok();
        let runtime_compatible = self
            .config
            .runtime_version
            .satisfies(manifest.required_runtime_version);
        let ram_sufficient = projected_observed_ram <= self.config.available_ram_bytes;
        let cpu_supported = manifest.cpu_supported;

        let refusal_reason = if !network_allowed {
            Some(PackError::OfflinePackUnavailableNoCloudFallback {
                pack_id: manifest.pack_id.clone(),
                external_requests: self.external_requests,
                reason: String::from("network acquisition disabled while offline"),
            })
        } else if let Err(err) = structure_check {
            Some(err)
        } else if let Err(err) = signature_check {
            Some(err)
        } else if !cpu_supported {
            Some(PackError::CpuUnsupported {
                pack_id: manifest.pack_id.clone(),
            })
        } else if !runtime_compatible {
            Some(PackError::IncompatibleRuntime {
                required: manifest.required_runtime_version,
                actual: self.config.runtime_version,
            })
        } else if !ram_sufficient {
            Some(PackError::InsufficientRam {
                required_bytes: projected_observed_ram,
                available_bytes: self.config.available_ram_bytes,
            })
        } else if !license_accepted {
            Some(PackError::LicenseNotAccepted {
                pack_id: manifest.pack_id.clone(),
                license: manifest.redistribution_license.clone(),
            })
        } else {
            None
        };

        PreflightReport {
            pack_id: manifest.pack_id.clone(),
            version: manifest.version,
            capability: manifest.capability,
            source_kind: source.as_str(),
            accounting,
            reused_shared_deps,
            new_shared_deps,
            upgrade_from,
            signature_valid,
            runtime_compatible,
            ram_sufficient,
            cpu_supported,
            license_accepted,
            network_allowed,
            can_activate: refusal_reason.is_none(),
            refusal_reason,
            external_requests: self.external_requests,
        }
    }

    /// Starts an isolated staged install or upgrade without modifying any active pack.
    pub fn begin_staged_install(
        &mut self,
        manifest: PackManifest,
        source: PackInstallSource,
        shared_dep_payloads: Vec<(String, Vec<u8>)>,
        license_accepted: bool,
    ) -> Result<StagingId, PackError> {
        let preflight = self.preflight_install(&manifest, &source, license_accepted);
        if let Some(reason) = preflight.refusal_reason {
            return Err(reason);
        }

        let mut supplied: BTreeMap<String, Vec<u8>> = shared_dep_payloads.into_iter().collect();
        let mut new_dep_payloads = BTreeMap::new();

        for dep in &manifest.shared_dependencies {
            if let Some(existing) = self.shared_deps.get(&dep.dep_id)
                && existing.dep.sha256 == dep.sha256
            {
                continue;
            }
            let bytes = supplied.remove(&dep.dep_id).ok_or_else(|| {
                PackError::MissingDependencyPayload {
                    dep_id: dep.dep_id.clone(),
                }
            })?;
            if sha256(&bytes) != dep.sha256 {
                return Err(PackError::DependencyDigestMismatch {
                    dep_id: dep.dep_id.clone(),
                });
            }
            new_dep_payloads.insert(dep.dep_id.clone(), (dep.clone(), bytes));
        }

        let id = StagingId(self.next_staging_id);
        self.next_staging_id = self.next_staging_id.saturating_add(1);
        let expected_bytes = manifest.download_bytes;
        self.staged.insert(
            id,
            StagedInstall {
                manifest,
                source,
                expected_bytes,
                buffer: Vec::new(),
                new_dep_payloads,
            },
        );
        Ok(id)
    }

    /// Appends a verified chunk to an active staging session.
    pub fn stage_chunk(
        &mut self,
        staging_id: StagingId,
        chunk: &[u8],
    ) -> Result<StagedTransferProgress, PackError> {
        let entry = self
            .staged
            .get_mut(&staging_id)
            .ok_or(PackError::StagingNotFound(staging_id))?;
        let new_len = (entry.buffer.len() as u64).saturating_add(chunk.len() as u64);
        if new_len > entry.expected_bytes {
            return Err(PackError::TransferOverflow {
                expected_bytes: entry.expected_bytes,
                received_bytes: new_len,
            });
        }
        entry.buffer.extend_from_slice(chunk);
        Ok(StagedTransferProgress {
            staging_id,
            pack_id: entry.manifest.pack_id.clone(),
            received_bytes: new_len,
            expected_bytes: entry.expected_bytes,
            complete: new_len == entry.expected_bytes,
        })
    }

    /// Atomically verifies completeness, Ed25519 signature, SHA-256 weight digest, and RAM
    /// constraints, then promotes the staged pack to active. On ANY failure, any prior active
    /// version of the same pack remains completely intact.
    pub fn commit_staged(
        &mut self,
        staging_id: StagingId,
    ) -> Result<InstalledPackRecord, PackError> {
        let staged = self
            .staged
            .get(&staging_id)
            .ok_or(PackError::StagingNotFound(staging_id))?;

        let received_bytes = staged.buffer.len() as u64;
        if received_bytes != staged.expected_bytes {
            return Err(PackError::InterruptedTransfer {
                expected_bytes: staged.expected_bytes,
                received_bytes,
            });
        }

        staged
            .manifest
            .verify_signature(&self.config.trusted_pubkeys)?;
        staged.manifest.verify_weights_digest(&staged.buffer)?;

        let preflight = self.preflight_install(&staged.manifest, &staged.source, true);
        if let Some(reason) = preflight.refusal_reason {
            return Err(reason);
        }

        // All verification succeeded: perform atomic state promotion.
        let staged = self
            .staged
            .remove(&staging_id)
            .ok_or(PackError::StagingNotFound(staging_id))?;
        let pack_id = staged.manifest.pack_id.clone();

        // Detach old shared dependency references if upgrading an existing pack.
        let new_dep_ids: BTreeSet<String> = staged
            .manifest
            .shared_dependencies
            .iter()
            .map(|d| d.dep_id.clone())
            .collect();
        if let Some(previous) = self.active_packs.get(&pack_id) {
            for old_dep in &previous.manifest.shared_dependencies {
                if !new_dep_ids.contains(&old_dep.dep_id)
                    && let Some(shared) = self.shared_deps.get_mut(&old_dep.dep_id)
                {
                    shared.holders.remove(&pack_id);
                    if shared.holders.is_empty() {
                        shared.loaded_ram_bytes = 0;
                    }
                }
            }
        }

        // Install any newly supplied shared dependencies and attach pack holder.
        for (dep_id, (dep, payload)) in staged.new_dep_payloads {
            let mut holders = BTreeSet::new();
            holders.insert(pack_id.clone());
            self.shared_deps.insert(
                dep_id,
                InstalledSharedDep {
                    loaded_ram_bytes: dep.ram_bytes,
                    dep,
                    payload,
                    holders,
                },
            );
        }
        for dep in &staged.manifest.shared_dependencies {
            if let Some(shared) = self.shared_deps.get_mut(&dep.dep_id) {
                shared.holders.insert(pack_id.clone());
                shared.loaded_ram_bytes = shared.dep.ram_bytes;
            }
        }

        if staged.source.requires_network() {
            self.external_requests = self.external_requests.saturating_add(1);
        }

        self.install_revision = self.install_revision.saturating_add(1);
        let record = InstalledPackRecord {
            resident_ram_bytes: staged.manifest.observed_ram_bytes,
            cache_bytes: PACK_WARM_CACHE_BYTES,
            manifest: staged.manifest,
            source: staged.source,
            payload: staged.buffer,
            install_revision: self.install_revision,
        };
        self.active_packs.insert(pack_id, record.clone());
        Ok(record)
    }

    /// Aborts an interrupted transfer or upgrade, discarding staged bytes while preserving
    /// any prior active version untouched.
    pub fn abort_and_rollback(
        &mut self,
        staging_id: StagingId,
    ) -> Result<RollbackReport, PackError> {
        let staged = self
            .staged
            .remove(&staging_id)
            .ok_or(PackError::StagingNotFound(staging_id))?;
        let active_version_preserved = self
            .active_packs
            .get(&staged.manifest.pack_id)
            .map(|r| r.manifest.version);
        Ok(RollbackReport {
            staging_id,
            pack_id: staged.manifest.pack_id,
            discarded_bytes: staged.buffer.len() as u64,
            active_version_preserved,
        })
    }

    /// Convenience helper for atomic single-buffer installation with automatic rollback on error.
    pub fn install_from_bundle(
        &mut self,
        manifest: PackManifest,
        source: PackInstallSource,
        payload: &[u8],
        shared_dep_payloads: Vec<(String, Vec<u8>)>,
        license_accepted: bool,
    ) -> Result<InstalledPackRecord, PackError> {
        let sid =
            self.begin_staged_install(manifest, source, shared_dep_payloads, license_accepted)?;
        if let Err(err) = self.stage_chunk(sid, payload) {
            let _ = self.abort_and_rollback(sid);
            return Err(err);
        }
        match self.commit_staged(sid) {
            Ok(record) => Ok(record),
            Err(err) => {
                let _ = self.abort_and_rollback(sid);
                Err(err)
            }
        }
    }

    /// Selectively removes an installed pack, releasing its private RAM and storage while
    /// retaining every shared dependency still required by sibling installed capabilities.
    pub fn remove_pack(&mut self, pack_id: &str) -> Result<RemovalReport, PackError> {
        let record = self
            .active_packs
            .remove(pack_id)
            .ok_or_else(|| PackError::PackNotInstalled(String::from(pack_id)))?;

        let mut released_ram_bytes = record.resident_ram_bytes;
        let mut retained_shared_deps = Vec::new();
        let mut orphaned_shared_deps = Vec::new();

        // Warm cache remains trackable for explicit cache cleanup.
        self.orphan_cache_bytes = self.orphan_cache_bytes.saturating_add(record.cache_bytes);

        for dep in &record.manifest.shared_dependencies {
            if let Some(shared) = self.shared_deps.get_mut(&dep.dep_id) {
                shared.holders.remove(pack_id);
                if shared.holders.is_empty() {
                    released_ram_bytes = released_ram_bytes.saturating_add(shared.loaded_ram_bytes);
                    shared.loaded_ram_bytes = 0;
                    orphaned_shared_deps.push(dep.dep_id.clone());
                } else {
                    retained_shared_deps.push(dep.dep_id.clone());
                }
            }
        }

        Ok(RemovalReport {
            pack_id: record.manifest.pack_id,
            removed_version: record.manifest.version,
            released_ram_bytes,
            retained_shared_deps,
            orphaned_shared_deps,
            reclaimed_storage_bytes: record.manifest.installed_bytes,
            active_loaded_ram_bytes_after: self.active_loaded_ram_bytes(),
        })
    }

    /// Explicitly cleans warm/orphaned caches and reclaims unreferenced shared dependency storage.
    pub fn cleanup_caches(&mut self) -> CacheCleanupReport {
        let mut reclaimed_cache_bytes = self.orphan_cache_bytes;
        self.orphan_cache_bytes = 0;

        for record in self.active_packs.values_mut() {
            reclaimed_cache_bytes = reclaimed_cache_bytes.saturating_add(record.cache_bytes);
            record.cache_bytes = 0;
        }

        let mut removed_orphan_deps = Vec::new();
        let mut reclaimed_orphan_dep_bytes = 0u64;

        let orphan_ids: Vec<String> = self
            .shared_deps
            .iter()
            .filter(|(_, entry)| entry.holders.is_empty())
            .map(|(id, _)| id.clone())
            .collect();

        for dep_id in orphan_ids {
            if let Some(removed) = self.shared_deps.remove(&dep_id) {
                reclaimed_orphan_dep_bytes =
                    reclaimed_orphan_dep_bytes.saturating_add(removed.dep.installed_bytes);
                removed_orphan_deps.push(dep_id);
            }
        }

        CacheCleanupReport {
            reclaimed_cache_bytes,
            reclaimed_orphan_dep_bytes,
            total_reclaimed_bytes: reclaimed_cache_bytes.saturating_add(reclaimed_orphan_dep_bytes),
            removed_orphan_deps,
        }
    }

    /// Verifies that all shared dependencies required by `pack_id` are present and digest-intact.
    pub(crate) fn verify_installed_dependencies(&self, pack_id: &str) -> Result<usize, PackError> {
        let record = self
            .active_packs
            .get(pack_id)
            .ok_or_else(|| PackError::PackNotInstalled(String::from(pack_id)))?;
        for dep in &record.manifest.shared_dependencies {
            let shared = self.shared_deps.get(&dep.dep_id).ok_or_else(|| {
                PackError::MissingDependencyPayload {
                    dep_id: dep.dep_id.clone(),
                }
            })?;
            if sha256(&shared.payload) != dep.sha256 {
                return Err(PackError::DependencyDigestMismatch {
                    dep_id: dep.dep_id.clone(),
                });
            }
        }
        Ok(record.manifest.shared_dependencies.len())
    }

    /// Helper explaining why an uninstalled pack is unavailable offline with zero cloud fallback.
    pub(crate) fn offline_missing_error(&self, pack_id: &str) -> PackError {
        let mode = if self.config.network_enabled {
            "pack not installed locally and automatic cloud substitution is forbidden"
        } else {
            "pack not installed locally while offline"
        };
        PackError::OfflinePackUnavailableNoCloudFallback {
            pack_id: String::from(pack_id),
            external_requests: self.external_requests,
            reason: format!("{mode}; install a signed offline pack before invoking `{pack_id}`"),
        }
    }
}
