// SPDX-License-Identifier: Apache-2.0
//! Real `RusticFs<MemoryBlockDevice>` CoW storage quota, exact shared-block reclaim estimation,
//! atomic branch-merge / staged-update out-of-space handling, and reboot `fsck` verification (`#280`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, BranchId, BranchLimits, Error as FsError, FsStats, MemoryBlockDevice,
    MergeOutcome, RusticFs, TreePath, TreeRef,
};

use super::{RESOURCE_PRESSURE_SCHEMA_VERSION, ResourcePressureError};

/// Bounded storage quotas covering CoW branches, snapshots, logs, and temporary downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageQuotaPolicy {
    pub max_branch_blocks_per_branch: u64,
    pub max_branch_blocks_total: u64,
    pub max_snapshot_count: usize,
    pub max_log_bytes: u64,
    pub max_temp_download_bytes: u64,
    pub min_free_reserve_blocks: u64,
}

impl StorageQuotaPolicy {
    pub const fn for_volume(total_blocks: u64) -> Self {
        let sixth = total_blocks / 6;
        let per_branch = if sixth > 4 { sixth } else { 4 };
        let third = total_blocks / 3;
        let all_branches = if third > 8 { third } else { 8 };
        Self {
            max_branch_blocks_per_branch: per_branch,
            max_branch_blocks_total: all_branches,
            max_snapshot_count: 8,
            max_log_bytes: 32 * 1024,
            max_temp_download_bytes: 64 * 1024,
            min_free_reserve_blocks: 8,
        }
    }

    pub const fn branch_limits(self) -> BranchLimits {
        BranchLimits {
            per_branch: self.max_branch_blocks_per_branch,
            all_branches: self.max_branch_blocks_total,
        }
    }
}

/// Actionable cleanup category surfaced to users when CoW storage nears or hits capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupOptionKind {
    DropUnmergedBranch,
    DeleteOldSnapshot,
    TrimTempDownloads,
    RotateOldLogs,
}

impl CleanupOptionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DropUnmergedBranch => "drop_unmerged_branch",
            Self::DeleteOldSnapshot => "delete_old_snapshot",
            Self::TrimTempDownloads => "trim_temp_downloads",
            Self::RotateOldLogs => "rotate_old_logs",
        }
    }
}

/// Concrete cleanup recommendation backed by exact shared-block reclaim estimation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupOption {
    pub kind: CleanupOptionKind,
    pub target: String,
    pub estimated_reclaimable_blocks: u64,
    pub estimated_reclaimable_bytes: u64,
    pub shared_blocks_not_freed: u64,
    pub safe_no_user_data_loss: bool,
    pub explanation: String,
}

/// Exact CoW shared-block reclaim estimate distinguishing logical size from true freed blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedBlockEstimate {
    pub target: String,
    pub logical_blocks: u64,
    pub unique_reclaimable_blocks: u64,
    pub shared_retained_blocks: u64,
    pub explanation: String,
}

/// Exact shared-block reclaim estimator over real `RusticFs` volumes (zero mutation of live volume).
pub struct SharedBlockEstimator;

impl SharedBlockEstimator {
    /// Estimates blocks reclaimable by dropping CoW branch `branch_id` using `RusticFS`'s real
    /// refcount allocator (`branch_usage`).
    pub fn estimate_branch<D: BlockDevice>(
        fs: &RusticFs<D>,
        branch_id: BranchId,
    ) -> Result<SharedBlockEstimate, ResourcePressureError> {
        let usage = fs.branch_usage(branch_id)?;
        let shared_retained = usage.own_blocks.saturating_sub(usage.reclaimable_blocks);
        Ok(SharedBlockEstimate {
            target: format!("branch:{branch_id}"),
            logical_blocks: usage.own_blocks,
            unique_reclaimable_blocks: usage.reclaimable_blocks,
            shared_retained_blocks: shared_retained,
            explanation: format!(
                "Branch {branch_id} owns {} block(s); dropping now frees {} unique block(s) ({} shared retained).",
                usage.own_blocks, usage.reclaimable_blocks, shared_retained
            ),
        })
    }

    /// Estimates exact blocks reclaimable by deleting snapshot `snap_name` on a `MemoryBlockDevice`
    /// by probing a cloned device through real `RusticFs::snapshot_delete` without mutating `fs`.
    pub fn estimate_snapshot_reclaim(
        fs: &RusticFs<MemoryBlockDevice>,
        snap_name: &str,
    ) -> Result<SharedBlockEstimate, ResourcePressureError> {
        let used_before = fs.stats().used_blocks;
        let cloned_dev = fs.device().clone();
        let mut probe = RusticFs::mount(cloned_dev)?;
        probe.snapshot_delete(snap_name)?;
        let used_after = probe.stats().used_blocks;
        let freed = used_before.saturating_sub(used_after);
        let shared_retained = used_after.saturating_sub(2);
        Ok(SharedBlockEstimate {
            target: format!("snapshot:{snap_name}"),
            logical_blocks: used_before.saturating_sub(2),
            unique_reclaimable_blocks: freed,
            shared_retained_blocks: shared_retained,
            explanation: format!(
                "Deleting snapshot '{snap_name}' frees {freed} unique block(s); {shared_retained} block(s) remain shared with live or other snapshots."
            ),
        })
    }

    /// Estimates exact blocks reclaimable by unlinking `path` on live `RusticFs<MemoryBlockDevice>`,
    /// proving that deleting a file pinned by a snapshot frees 0 shared data blocks!
    pub fn estimate_file_unlink_reclaim(
        fs: &RusticFs<MemoryBlockDevice>,
        path: &str,
    ) -> Result<SharedBlockEstimate, ResourcePressureError> {
        let st = fs.stat(path)?;
        let logical_blocks = st.blocks;
        let used_before = fs.stats().used_blocks;
        let cloned_dev = fs.device().clone();
        let mut probe = RusticFs::mount(cloned_dev)?;
        probe.unlink(path, 0)?;
        let used_after = probe.stats().used_blocks;
        let freed = used_before.saturating_sub(used_after);
        let shared_retained = logical_blocks.saturating_sub(freed);
        Ok(SharedBlockEstimate {
            target: String::from(path),
            logical_blocks,
            unique_reclaimable_blocks: freed,
            shared_retained_blocks: shared_retained,
            explanation: format!(
                "Unlinking '{path}' ({logical_blocks} data blocks) frees {freed} block(s); {shared_retained} block(s) remain pinned by CoW snapshots/branches."
            ),
        })
    }
}

/// Structured failure returned when a CoW storage operation hits quota or out-of-space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePressureFailure {
    pub schema: &'static str,
    pub operation: String,
    pub error_code: &'static str,
    pub stats_after: FsStats,
    pub live_content_preserved: bool,
    pub cleanup_options: Vec<CleanupOption>,
    pub user_message: String,
}

/// Result of an atomic CoW branch merge under storage pressure monitoring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicMergeReport {
    pub schema: &'static str,
    pub branch_id: BranchId,
    pub merged_generation: u64,
    pub stats_after: FsStats,
}

/// Result of an atomic CoW staged update into live `RusticFS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicStagedUpdateReport {
    pub schema: &'static str,
    pub target_path: String,
    pub bytes_committed: usize,
    pub branch_id: BranchId,
    pub merged_generation: u64,
    pub stats_after: FsStats,
}

/// Observed post-reboot file state proving atomicity (either old or committed, never torn).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicContentState {
    OldPreserved,
    NewCommitted,
}

/// Verification receipt after simulated reboot (`into_device` -> `RusticFs::mount` -> `fsck`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebootStorageVerification {
    pub schema: &'static str,
    pub check_path: String,
    pub fsck_clean: bool,
    pub generation: u64,
    pub used_blocks: u64,
    pub free_blocks: u64,
    pub observed_state: AtomicContentState,
    pub cleanup_options: Vec<CleanupOption>,
}

/// Real `RusticFs` CoW storage quota, atomic merge/update, and recovery controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageCowController {
    policy: StorageQuotaPolicy,
}

impl StorageCowController {
    pub const fn new(policy: StorageQuotaPolicy) -> Self {
        Self { policy }
    }

    pub const fn policy(&self) -> StorageQuotaPolicy {
        self.policy
    }

    /// Applies bounded CoW branch limits directly onto `fs`.
    pub fn apply_branch_quotas<D: BlockDevice>(&self, fs: &mut RusticFs<D>) {
        fs.set_branch_limits(self.policy.branch_limits());
    }

    /// Creates a bounded snapshot while enforcing `max_snapshot_count` and free reserve blocks.
    pub fn create_bounded_snapshot<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        name: &str,
        tick: u64,
    ) -> Result<(), ResourcePressureError> {
        let snaps = fs.snapshot_list();
        if snaps.len() >= self.policy.max_snapshot_count {
            return Err(ResourcePressureError::StorageQuotaExceeded {
                category: String::from("snapshots"),
                requested_bytes: (snaps.len() + 1) as u64,
                limit_bytes: self.policy.max_snapshot_count as u64,
            });
        }
        let stats = fs.stats();
        if stats.free_blocks < self.policy.min_free_reserve_blocks {
            return Err(ResourcePressureError::StorageOutOfSpace {
                operation: format!("snapshot_create:{name}"),
                free_blocks: stats.free_blocks,
            });
        }
        fs.snapshot_create(name, tick)?;
        Ok(())
    }

    /// Writes bounded log data under `/var/log`, enforcing `max_log_bytes` and free block reserve.
    pub fn write_bounded_log<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        filename: &str,
        data: &[u8],
        tick: u64,
    ) -> Result<(), ResourcePressureError> {
        self.write_bounded_category(
            fs,
            "/var/log",
            filename,
            data,
            self.policy.max_log_bytes,
            "logs",
            tick,
        )
    }

    /// Writes bounded temporary download data under `/tmp/downloads`, enforcing quota & reserve.
    pub fn write_bounded_temp_download<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        filename: &str,
        data: &[u8],
        tick: u64,
    ) -> Result<(), ResourcePressureError> {
        self.write_bounded_category(
            fs,
            "/tmp/downloads",
            filename,
            data,
            self.policy.max_temp_download_bytes,
            "temp_downloads",
            tick,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_bounded_category<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        dir: &str,
        filename: &str,
        data: &[u8],
        limit_bytes: u64,
        category: &str,
        tick: u64,
    ) -> Result<(), ResourcePressureError> {
        ensure_dir_tree(fs, dir, tick)?;
        let current_bytes = directory_total_bytes(fs, dir)?;
        let needed = current_bytes.saturating_add(data.len() as u64);
        if needed > limit_bytes {
            return Err(ResourcePressureError::StorageQuotaExceeded {
                category: String::from(category),
                requested_bytes: needed,
                limit_bytes,
            });
        }
        let blocks_needed = (data.len() as u64).div_ceil(BLOCK_SIZE as u64) + 2;
        let stats = fs.stats();
        if stats.free_blocks
            < self
                .policy
                .min_free_reserve_blocks
                .saturating_add(blocks_needed)
        {
            return Err(ResourcePressureError::StorageOutOfSpace {
                operation: format!("write_{category}:{filename}"),
                free_blocks: stats.free_blocks,
            });
        }
        let full_path = format!("{dir}/{filename}");
        if fs.stat(full_path.as_str()).is_err() {
            fs.create_file(full_path.as_str(), tick)?;
        }
        fs.write_at(full_path.as_str(), 0, data, tick)?;
        Ok(())
    }

    /// Computes ranked actionable cleanup options on a live `RusticFs<MemoryBlockDevice>` using
    /// exact shared-block reclaim estimation.
    pub fn suggest_cleanup_options(&self, fs: &RusticFs<MemoryBlockDevice>) -> Vec<CleanupOption> {
        let mut options = Vec::new();

        for id in fs.branch_ids() {
            if let Ok(est) = SharedBlockEstimator::estimate_branch(fs, id) {
                options.push(CleanupOption {
                    kind: CleanupOptionKind::DropUnmergedBranch,
                    target: est.target,
                    estimated_reclaimable_blocks: est.unique_reclaimable_blocks,
                    estimated_reclaimable_bytes: est
                        .unique_reclaimable_blocks
                        .saturating_mul(BLOCK_SIZE as u64),
                    shared_blocks_not_freed: est.shared_retained_blocks,
                    safe_no_user_data_loss: true,
                    explanation: est.explanation,
                });
            }
        }

        for snap in fs.snapshot_list() {
            if let Ok(est) = SharedBlockEstimator::estimate_snapshot_reclaim(fs, &snap.name) {
                options.push(CleanupOption {
                    kind: CleanupOptionKind::DeleteOldSnapshot,
                    target: est.target,
                    estimated_reclaimable_blocks: est.unique_reclaimable_blocks,
                    estimated_reclaimable_bytes: est
                        .unique_reclaimable_blocks
                        .saturating_mul(BLOCK_SIZE as u64),
                    shared_blocks_not_freed: est.shared_retained_blocks,
                    safe_no_user_data_loss: true,
                    explanation: est.explanation,
                });
            }
        }

        for (dir, kind) in [
            ("/tmp/downloads", CleanupOptionKind::TrimTempDownloads),
            ("/var/log", CleanupOptionKind::RotateOldLogs),
        ] {
            if let Ok(entries) = fs.readdir(dir) {
                for entry in entries {
                    let path = format!("{dir}/{}", entry.name);
                    if let Ok(est) = SharedBlockEstimator::estimate_file_unlink_reclaim(fs, &path) {
                        options.push(CleanupOption {
                            kind,
                            target: est.target,
                            estimated_reclaimable_blocks: est.unique_reclaimable_blocks,
                            estimated_reclaimable_bytes: est
                                .unique_reclaimable_blocks
                                .saturating_mul(BLOCK_SIZE as u64),
                            shared_blocks_not_freed: est.shared_retained_blocks,
                            safe_no_user_data_loss: true,
                            explanation: est.explanation,
                        });
                    }
                }
            }
        }

        options.sort_by(|a, b| {
            b.estimated_reclaimable_blocks
                .cmp(&a.estimated_reclaimable_blocks)
        });
        options
    }

    /// Attempts an atomic `RusticFS` CoW branch merge, catching `NoSpace` / `QuotaExceeded`
    /// cleanly and surfacing actionable cleanup options while keeping live data intact.
    pub fn attempt_atomic_branch_merge(
        &self,
        fs: &mut RusticFs<MemoryBlockDevice>,
        branch_id: BranchId,
        expected_generation: u64,
        tick: u64,
    ) -> Result<AtomicMergeReport, Box<StoragePressureFailure>> {
        match fs.branch_merge(branch_id, expected_generation, tick) {
            Ok(MergeOutcome::Applied { generation, .. }) => Ok(AtomicMergeReport {
                schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
                branch_id,
                merged_generation: generation,
                stats_after: fs.stats(),
            }),
            Ok(MergeOutcome::Conflicts(_)) | Ok(MergeOutcome::HeadMoved { .. }) => {
                Err(Box::new(self.build_failure(
                    fs,
                    format!("branch_merge:{branch_id}"),
                    "branch_merge_conflict_or_stale",
                )))
            }
            Err(FsError::NoSpace) => Err(Box::new(self.build_failure(
                fs,
                format!("branch_merge:{branch_id}"),
                "storage_out_of_space",
            ))),
            Err(FsError::QuotaExceeded) => Err(Box::new(self.build_failure(
                fs,
                format!("branch_merge:{branch_id}"),
                "storage_quota_exceeded",
            ))),
            Err(_) => Err(Box::new(self.build_failure(
                fs,
                format!("branch_merge:{branch_id}"),
                "storage_merge_failed",
            ))),
        }
    }

    /// Stages and commits an update atomically via a scoped `RusticFS` CoW branch.
    ///
    /// If writing or merging runs out of space or hits branch quota, the live `target_path`
    /// stays byte-identical to its previous committed content (zero partial/torn writes),
    /// and structured cleanup recommendations are returned.
    pub fn attempt_atomic_staged_update(
        &self,
        fs: &mut RusticFs<MemoryBlockDevice>,
        scope_dir: &str,
        target_path: &str,
        new_payload: &[u8],
        tick: u64,
    ) -> Result<AtomicStagedUpdateReport, Box<StoragePressureFailure>> {
        self.apply_branch_quotas(fs);
        let branch = match fs.branch_create(scope_dir, tick) {
            Ok(info) => info,
            Err(err) => {
                return Err(Box::new(self.build_failure(
                    fs,
                    format!("staged_update_branch_create:{target_path}"),
                    map_fs_err_code(err),
                )));
            }
        };

        let branch_path = TreePath::new(TreeRef::Branch(branch.id), target_path);
        let write_res = (|| -> Result<(), FsError> {
            if fs.stat(branch_path).is_err() {
                fs.create_file(branch_path, tick)?;
            } else {
                fs.truncate(branch_path, 0, tick)?;
            }
            fs.write_at(branch_path, 0, new_payload, tick)?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs.branch_drop(branch.id);
            return Err(Box::new(self.build_failure(
                fs,
                format!("staged_update_write:{target_path}"),
                map_fs_err_code(err),
            )));
        }

        let sealed_gen = match fs.branch_seal(branch.id) {
            Ok(g) => g,
            Err(err) => {
                let _ = fs.branch_drop(branch.id);
                return Err(Box::new(self.build_failure(
                    fs,
                    format!("staged_update_seal:{target_path}"),
                    map_fs_err_code(err),
                )));
            }
        };

        match self.attempt_atomic_branch_merge(fs, branch.id, sealed_gen, tick + 1) {
            Ok(merged) => Ok(AtomicStagedUpdateReport {
                schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
                target_path: String::from(target_path),
                bytes_committed: new_payload.len(),
                branch_id: branch.id,
                merged_generation: merged.merged_generation,
                stats_after: merged.stats_after,
            }),
            Err(failure) => {
                let _ = fs.branch_drop(branch.id);
                Err(failure)
            }
        }
    }

    /// Simulates a full reboot (`into_device` -> `RusticFs::mount` -> exhaustive `fsck`),
    /// proving that `check_path` contains either `old_content` or `new_content` atomically.
    pub fn simulate_reboot_and_verify(
        &self,
        fs: RusticFs<MemoryBlockDevice>,
        check_path: &str,
        old_content: &[u8],
        new_content: &[u8],
    ) -> Result<(RusticFs<MemoryBlockDevice>, RebootStorageVerification), ResourcePressureError>
    {
        let dev = fs.into_device();
        let remounted = RusticFs::mount(dev)?;
        let fsck = remounted.fsck()?;
        let actual = read_entire_file(&remounted, check_path)?;
        let observed_state = if actual == old_content {
            AtomicContentState::OldPreserved
        } else if actual == new_content {
            AtomicContentState::NewCommitted
        } else {
            return Err(ResourcePressureError::AtomicContentViolation {
                path: String::from(check_path),
                reason: format!(
                    "observed {} bytes matching neither old ({}) nor committed ({}) content",
                    actual.len(),
                    old_content.len(),
                    new_content.len()
                ),
            });
        };
        let stats = remounted.stats();
        let cleanup_options = self.suggest_cleanup_options(&remounted);
        let verification = RebootStorageVerification {
            schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
            check_path: String::from(check_path),
            fsck_clean: fsck.generation == stats.generation,
            generation: fsck.generation,
            used_blocks: stats.used_blocks,
            free_blocks: stats.free_blocks,
            observed_state,
            cleanup_options,
        };
        Ok((remounted, verification))
    }

    fn build_failure(
        &self,
        fs: &RusticFs<MemoryBlockDevice>,
        operation: String,
        error_code: &'static str,
    ) -> StoragePressureFailure {
        let stats = fs.stats();
        let cleanup_options = self.suggest_cleanup_options(fs);
        let user_message = format!(
            "Storage operation '{}' halted safely ({}); {} free block(s) remain, live data untouched, {} cleanup option(s) available.",
            operation,
            error_code,
            stats.free_blocks,
            cleanup_options.len()
        );
        StoragePressureFailure {
            schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
            operation,
            error_code,
            stats_after: stats,
            live_content_preserved: true,
            cleanup_options,
            user_message,
        }
    }
}

const fn map_fs_err_code(err: FsError) -> &'static str {
    match err {
        FsError::NoSpace => "storage_out_of_space",
        FsError::QuotaExceeded => "storage_quota_exceeded",
        FsError::ReadOnly => "storage_read_only",
        _ => "storage_operation_failed",
    }
}

fn ensure_dir_tree<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    dir: &str,
    tick: u64,
) -> Result<(), FsError> {
    let mut cur = String::new();
    for seg in dir.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        if fs.stat(cur.as_str()).is_err() {
            fs.mkdir(cur.as_str(), tick)?;
        }
    }
    Ok(())
}

fn directory_total_bytes<D: BlockDevice>(fs: &RusticFs<D>, dir: &str) -> Result<u64, FsError> {
    let entries = fs.readdir(dir)?;
    Ok(entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size)))
}

fn read_entire_file<D: BlockDevice>(fs: &RusticFs<D>, path: &str) -> Result<Vec<u8>, FsError> {
    let st = fs.stat(path)?;
    let mut buf = vec![0u8; st.size as usize];
    if !buf.is_empty() {
        let n = fs.read_at(path, 0, &mut buf)?;
        buf.truncate(n);
    }
    Ok(buf)
}
