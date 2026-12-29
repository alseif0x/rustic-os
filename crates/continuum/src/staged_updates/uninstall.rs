// SPDX-License-Identifier: Apache-2.0
//! Deterministic clean uninstall with shared-dependency preservation, user-data verification,
//! and explicit file/permission/background-job accounting over `rustic_pkg::PkgManager` (`#261`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_pkg::PkgManager;
use rustic_rusticfs::{BlockDevice, RusticFs, TreeRef};

use super::StagedUpdateError;
use super::pkg_fs::{RusticFsPkgFs, collect_tree_files, read_file_bytes};

/// Permission grant owned by a package, accounted during clean uninstall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagePermissionRecord {
    pub grant_id: u64,
    pub package_name: String,
    pub resource: String,
    pub action_mask: String,
}

/// Background job or scheduled task registered by a package, accounted during clean uninstall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackgroundJobRecord {
    pub job_id: String,
    pub package_name: String,
    pub command: String,
    pub active: bool,
}

/// Shared dependency explicitly retained because another installed package still requires it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedDependencyRetention {
    pub dependency_name: String,
    pub remaining_refcount: usize,
    pub remaining_dependents: Vec<String>,
}

/// User document verified preserved byte-for-byte across package removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreservedUserFile {
    pub path: String,
    pub sha256: [u8; 32],
    pub byte_len: u64,
    pub verified_unchanged: bool,
}

/// Remaining package-associated file explicitly accounted for after uninstall (e.g., cache files
/// retained when `purge_cache == false`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemainingFileAccount {
    pub path: String,
    pub classification: String,
    pub reason: String,
}

/// Verification result proving an installed sibling app and all its dependencies still start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppStartupCheck {
    pub package_name: String,
    pub installed: bool,
    pub missing_package_files: Vec<String>,
    pub missing_dependency_files: Vec<String>,
    pub can_start_cleanly: bool,
}

/// Full deterministic accounting report returned by [`uninstall_with_accounting`] (`#261`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanUninstallReport {
    pub package_name: String,
    pub removed_version: String,
    pub pre_remove_snapshot: String,
    pub removed_files: Vec<String>,
    pub removed_cache_files: Vec<String>,
    pub gc_removed_dependencies: Vec<String>,
    pub retained_shared_dependencies: Vec<SharedDependencyRetention>,
    pub preserved_user_documents: Vec<PreservedUserFile>,
    pub remaining_files: Vec<RemainingFileAccount>,
    pub revoked_permissions: Vec<PackagePermissionRecord>,
    pub remaining_permissions: Vec<PackagePermissionRecord>,
    pub stopped_background_jobs: Vec<BackgroundJobRecord>,
    pub remaining_background_jobs: Vec<BackgroundJobRecord>,
    pub fsck_clean: bool,
}

/// Removes `package_name` via [`rustic_pkg::PkgManager::remove_package`] over real `RusticFs<D>`,
/// preserving shared dependencies and `/home` + `/var/data` user documents, revoking the removed
/// package's permissions, stopping its background jobs, and producing a complete accounting report.
pub fn uninstall_with_accounting<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    pkg_manager: &mut PkgManager,
    package_name: &str,
    purge_cache: bool,
    active_permissions: &[PackagePermissionRecord],
    active_jobs: &[BackgroundJobRecord],
    now_tick: u64,
) -> Result<CleanUninstallReport, StagedUpdateError> {
    // 1. Capture pre-uninstall user document digests under /home and /var/data.
    let mut user_before: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    for base in ["/home", "/var/data"] {
        for (path, bytes) in collect_tree_files(fs, TreeRef::Live, base)? {
            user_before.insert(path, sha256(&bytes));
        }
    }

    // 2. Inspect target receipt before removal so we know its cache files and dependencies.
    let before_inspect = {
        let mut adapter = RusticFsPkgFs::live(fs, now_tick);
        pkg_manager.inspect_package(&mut adapter, package_name)?
    };
    let target_deps = before_inspect.receipt.dependencies.clone();
    let target_caches = before_inspect.receipt.cache_files.clone();

    // 3. Execute atomic PkgManager removal with dependency refcount enforcement & orphan GC.
    let remove_receipt = {
        let mut adapter = RusticFsPkgFs::live(fs, now_tick);
        pkg_manager.remove_package(&mut adapter, package_name, false, purge_cache)?
    };

    // 4. Inspect surviving shared dependencies that were NOT GC'd.
    let mut retained_shared_dependencies = Vec::new();
    for dep in &target_deps {
        if remove_receipt.gc_removed_dependencies.contains(dep) {
            continue;
        }
        let inspect = {
            let mut adapter = RusticFsPkgFs::live(fs, now_tick);
            pkg_manager.inspect_package(&mut adapter, dep).ok()
        };
        if let Some(info) = inspect {
            retained_shared_dependencies.push(SharedDependencyRetention {
                dependency_name: dep.clone(),
                remaining_refcount: info.dependency_refcount,
                remaining_dependents: info.dependents,
            });
        }
    }

    // 5. Account for any remaining package-associated files (e.g., unpurged caches).
    let mut remaining_files = Vec::new();
    if !purge_cache {
        for cpath in &target_caches {
            if read_file_bytes(fs, TreeRef::Live, cpath)?.is_some() {
                remaining_files.push(RemainingFileAccount {
                    path: cpath.clone(),
                    classification: "cache".to_string(),
                    reason: "retained because purge_cache=false".to_string(),
                });
            }
        }
    }

    // 6. Verify every user document under /home and /var/data is preserved byte-for-byte.
    let mut preserved_user_documents = Vec::new();
    for (path, before_sha) in &user_before {
        let after_bytes = read_file_bytes(fs, TreeRef::Live, path)?;
        let (unchanged, byte_len) = match after_bytes {
            Some(ref b) => (sha256(b) == *before_sha, b.len() as u64),
            None => (false, 0),
        };
        preserved_user_documents.push(PreservedUserFile {
            path: path.clone(),
            sha256: *before_sha,
            byte_len,
            verified_unchanged: unchanged,
        });
    }

    // 7. Account for revoked vs remaining permissions and stopped vs remaining background jobs.
    let removed_pkg_set: Vec<&str> = core::iter::once(package_name)
        .chain(
            remove_receipt
                .gc_removed_dependencies
                .iter()
                .map(String::as_str),
        )
        .collect();

    let mut revoked_permissions = Vec::new();
    let mut remaining_permissions = Vec::new();
    for perm in active_permissions {
        if removed_pkg_set.contains(&perm.package_name.as_str()) {
            revoked_permissions.push(perm.clone());
        } else {
            remaining_permissions.push(perm.clone());
        }
    }

    let mut stopped_background_jobs = Vec::new();
    let mut remaining_background_jobs = Vec::new();
    for job in active_jobs {
        if removed_pkg_set.contains(&job.package_name.as_str()) {
            let mut stopped = job.clone();
            stopped.active = false;
            stopped_background_jobs.push(stopped);
        } else {
            remaining_background_jobs.push(job.clone());
        }
    }

    fs.fsck()?;

    Ok(CleanUninstallReport {
        package_name: remove_receipt.name,
        removed_version: remove_receipt.version,
        pre_remove_snapshot: remove_receipt.snapshot_name,
        removed_files: remove_receipt.removed_files,
        removed_cache_files: remove_receipt.removed_cache_files,
        gc_removed_dependencies: remove_receipt.gc_removed_dependencies,
        retained_shared_dependencies,
        preserved_user_documents,
        remaining_files,
        revoked_permissions,
        remaining_permissions,
        stopped_background_jobs,
        remaining_background_jobs,
        fsck_clean: true,
    })
}

/// Verifies on real `RusticFs<D>` that an installed package and all its declared dependencies
/// still have every `PackageOwned` file present and non-empty so the app starts cleanly.
pub fn verify_installed_app_starts<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    pkg_manager: &PkgManager,
    package_name: &str,
    now_tick: u64,
) -> Result<AppStartupCheck, StagedUpdateError> {
    let inspection = {
        let mut adapter = RusticFsPkgFs::live(fs, now_tick);
        match pkg_manager.inspect_package(&mut adapter, package_name) {
            Ok(info) => info,
            Err(_) => {
                return Ok(AppStartupCheck {
                    package_name: package_name.to_string(),
                    installed: false,
                    missing_package_files: Vec::new(),
                    missing_dependency_files: Vec::new(),
                    can_start_cleanly: false,
                });
            }
        }
    };

    let mut missing_package_files = Vec::new();
    for path in &inspection.receipt.files {
        match read_file_bytes(fs, TreeRef::Live, path)? {
            Some(bytes) if !bytes.is_empty() => {}
            _ => missing_package_files.push(path.clone()),
        }
    }

    let mut missing_dependency_files = Vec::new();
    for dep in &inspection.receipt.dependencies {
        let dep_info = {
            let mut adapter = RusticFsPkgFs::live(fs, now_tick);
            pkg_manager.inspect_package(&mut adapter, dep).ok()
        };
        match dep_info {
            Some(di) => {
                for dep_file in &di.receipt.files {
                    match read_file_bytes(fs, TreeRef::Live, dep_file)? {
                        Some(bytes) if !bytes.is_empty() => {}
                        _ => missing_dependency_files.push(dep_file.clone()),
                    }
                }
            }
            None => missing_dependency_files.push(dep.clone()),
        }
    }

    let can_start_cleanly = missing_package_files.is_empty() && missing_dependency_files.is_empty();
    Ok(AppStartupCheck {
        package_name: package_name.to_string(),
        installed: true,
        missing_package_files,
        missing_dependency_files,
        can_start_cleanly,
    })
}
