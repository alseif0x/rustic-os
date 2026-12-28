// SPDX-License-Identifier: Apache-2.0
//! Isolated Multi-Branch Multiverse Trials & Selective Merge (`#302`).
//!
//! Operates directly on real `RusticFS` writable CoW workspace branches (`ADR-0005`), enabling
//! concurrent isolated trials (`trial_a`, `trial_b`, ...) while keeping the live original editable,
//! comparing trials side-by-side, enforcing zero external dispatches inside trials, requiring fresh
//! combined verification for multi-file selective merges, and reclaiming abandoned/terminated
//! branches without compromising live workspace integrity.

mod compare;
mod merge;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::{contains_sensitive_marker, is_hard_excluded_path};
use rustic_agent::intent::is_coarse_tier_token;
use rustic_agent::mission::path_within_scope;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, BranchId, Error as FsError, FileKind, MAX_BRANCHES, RusticFs,
    TreePath, TreeRef,
};

pub use compare::{
    ChangeCategory, MultiverseInventory, TrialComparisonRow, TrialFileCell, TrialMeasurement,
    TrialSummary,
};
pub use merge::{SelectiveMergeOutcome, SelectiveMergeRequest, compute_combined_check_digest};

use compare::build_multiverse_inventory;
use merge::{execute_selective_merge, file_snapshot, map_fs_err, write_file_full};

/// Stable schema identifier for Multiverse manifests, inventories, and discard reports.
pub const MULTIVERSE_SCHEMA_VERSION: &str = "continuum-multiverse-v1";

/// Maximum label bytes for a trial branch.
pub const MAX_TRIAL_LABEL_LEN: usize = 64;

/// Maximum concurrent active trials managed by one [`MultiverseManager`] (bounded below
/// `RusticFS` `MAX_BRANCHES = 64` to preserve headroom for selective-merge staging branches).
pub const DEFAULT_MAX_ACTIVE_TRIALS: usize = 32;

/// Maximum directory entries walked when recording `base_revisions` for a trial manifest.
const MAX_BASE_REVISION_ENTRIES: usize = 4_096;

/// Supported trial execution boundaries (`#302`).
///
/// Live hardware/physical mutation (`UnsupportedPhysical`) and arbitrary running-kernel/process
/// cloning are strictly refused fail-closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrialKind {
    /// Isolated `RusticFS` writable CoW filesystem branch over a workspace folder.
    FilesystemTrial,
    /// Disposable isolated guest/sandbox paired with a `RusticFS` CoW workspace branch and
    /// virtual-only permitted devices (zero live hardware mutation, zero cloned grants/handles).
    DisposableGuest,
    /// Physical or live hardware mutation — ALWAYS refused fail-closed.
    UnsupportedPhysical,
}

impl TrialKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FilesystemTrial => "filesystem_trial",
            Self::DisposableGuest => "disposable_guest",
            Self::UnsupportedPhysical => "unsupported_physical",
        }
    }
}

/// Lifecycle state of an isolated Multiverse trial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrialState {
    Active,
    Discarded,
    Terminated { reason: String },
}

/// Versioned manifest pinning one isolated Multiverse CoW trial branch (`#302`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialBranchManifest {
    pub schema_version: String,
    pub trial_id: u64,
    pub label: String,
    pub branch_id: BranchId,
    pub scope: String,
    pub trial_kind: TrialKind,
    pub base_revisions: Vec<(String, u64)>,
    pub lifetime_ticks: u64,
    pub created_tick: u64,
    pub resource_quota_bytes: u64,
    pub permitted_devices: Vec<String>,
    pub exportable_paths: Vec<String>,
    pub state: TrialState,
}

/// Input parameters for [`MultiverseManager::fork_trial`].
///
/// Explicitly models forbidden cloning attempts (`clone_running_process`, `cloned_grant_ids`,
/// `cloned_handle_ids`, `cloned_external_effects`) so callers/tests can verify fail-closed
/// enforcement directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewTrialRequest {
    pub label: String,
    pub scope: String,
    pub trial_kind: TrialKind,
    pub lifetime_ticks: u64,
    pub resource_quota_bytes: u64,
    pub permitted_devices: Vec<String>,
    pub exportable_paths: Vec<String>,
    /// Must be `false` — arbitrary running-kernel/process cloning is forbidden.
    pub clone_running_process: bool,
    /// Must be empty — active `ADR-0002` grants are never cloned into trials.
    pub cloned_grant_ids: Vec<u64>,
    /// Must be empty — live kernel/IPC handles are never cloned into trials.
    pub cloned_handle_ids: Vec<u64>,
    /// Must be empty — external effects are never cloned into trials.
    pub cloned_external_effects: Vec<String>,
}

impl NewTrialRequest {
    /// Creates a clean filesystem CoW trial request with zero cloned grants, handles, or effects.
    pub fn filesystem(
        label: impl Into<String>,
        scope: impl Into<String>,
        lifetime_ticks: u64,
        resource_quota_bytes: u64,
    ) -> Self {
        Self {
            label: label.into(),
            scope: scope.into(),
            trial_kind: TrialKind::FilesystemTrial,
            lifetime_ticks,
            resource_quota_bytes,
            permitted_devices: Vec::new(),
            exportable_paths: Vec::new(),
            clone_running_process: false,
            cloned_grant_ids: Vec::new(),
            cloned_handle_ids: Vec::new(),
            cloned_external_effects: Vec::new(),
        }
    }
}

/// Outbound/external action attempted inside an isolated trial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalActionRequest {
    pub action_kind: String,
    pub destination: String,
    pub summary: String,
}

/// Result of [`MultiverseManager::attempt_external_action_in_trial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExternalActionOutcome {
    /// Strictly blocked inside isolated trial; zero external dispatches executed.
    BlockedInTrial {
        trial_id: u64,
        action_kind: String,
        destination: String,
        reason: String,
    },
}

/// An external side effect that ALREADY completed across an external boundary (and therefore
/// CANNOT be reversed simply by discarding a local `RusticFS` CoW branch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedExternalEffect {
    pub effect_id: String,
    pub destination: String,
    pub summary: String,
    pub completed_tick: u64,
}

/// Explicit report returned by [`MultiverseManager::discard_trial`] and
/// [`MultiverseManager::terminate_trial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscardReport {
    pub schema_version: String,
    pub trial_id: u64,
    pub branch_id: BranchId,
    pub reclaimed_branch: bool,
    pub reclaimed_blocks: u64,
    pub unreversed_external_effects: Vec<CompletedExternalEffect>,
    pub honest_warning: Option<String>,
}

/// Fail-closed validation, isolation, quota, and selective-merge errors for `#302`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MultiverseError {
    InvalidManifest,
    InvalidScope,
    CoarseTierForbidden,
    ExcludedPathForbidden,
    PathOutsideScope,
    PathNotExportable,
    UnsupportedPhysicalTrial,
    RunningProcessCloneForbidden,
    PhysicalDeviceForbidden,
    SecretsOrGrantsExcluded,
    DuplicateTrialLabel,
    TrialNotFound,
    TrialNotActive,
    TrialExpired,
    ScopeMismatch,
    InvalidSelection,
    PathUnchangedInTrial,
    CombinedVerificationRequired,
    CombinedVerificationMismatch,
    AuthorityRevoked,
    QuotaExceeded,
    StagingHeadMoved,
    Filesystem(FsError),
}

impl MultiverseError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidManifest => "multiverse_invalid_manifest",
            Self::InvalidScope => "multiverse_invalid_scope",
            Self::CoarseTierForbidden => "multiverse_coarse_tier_forbidden",
            Self::ExcludedPathForbidden => "multiverse_excluded_path_forbidden",
            Self::PathOutsideScope => "multiverse_path_outside_scope",
            Self::PathNotExportable => "multiverse_path_not_exportable",
            Self::UnsupportedPhysicalTrial => "multiverse_unsupported_physical_trial",
            Self::RunningProcessCloneForbidden => "multiverse_running_process_clone_forbidden",
            Self::PhysicalDeviceForbidden => "multiverse_physical_device_forbidden",
            Self::SecretsOrGrantsExcluded => "multiverse_secrets_or_grants_excluded",
            Self::DuplicateTrialLabel => "multiverse_duplicate_trial_label",
            Self::TrialNotFound => "multiverse_trial_not_found",
            Self::TrialNotActive => "multiverse_trial_not_active",
            Self::TrialExpired => "multiverse_trial_expired",
            Self::ScopeMismatch => "multiverse_scope_mismatch",
            Self::InvalidSelection => "multiverse_invalid_selection",
            Self::PathUnchangedInTrial => "multiverse_path_unchanged_in_trial",
            Self::CombinedVerificationRequired => "multiverse_combined_verification_required",
            Self::CombinedVerificationMismatch => "multiverse_combined_verification_mismatch",
            Self::AuthorityRevoked => "multiverse_authority_revoked",
            Self::QuotaExceeded => "multiverse_quota_exceeded",
            Self::StagingHeadMoved => "multiverse_staging_head_moved",
            Self::Filesystem(_) => "multiverse_filesystem_error",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TrialEntry {
    pub manifest: TrialBranchManifest,
    pub measurements: Vec<TrialMeasurement>,
    pub blocked_external_attempts: Vec<ExternalActionRequest>,
    pub completed_external_effects: Vec<CompletedExternalEffect>,
}

/// Coordinates isolated `RusticFS` CoW trial branches, side-by-side comparison, selective merge,
/// external-effect blocking, quota enforcement, and branch reclamation (`#302`).
#[derive(Clone, Debug)]
pub struct MultiverseManager {
    next_trial_id: u64,
    max_active_trials: usize,
    trials: Vec<TrialEntry>,
    external_dispatch_counter: u64,
}

impl Default for MultiverseManager {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ACTIVE_TRIALS)
    }
}

impl MultiverseManager {
    /// Creates a new [`MultiverseManager`] capped at `max_active_trials` (clamped to `MAX_BRANCHES`).
    pub fn new(max_active_trials: usize) -> Self {
        let cap = max_active_trials.clamp(1, MAX_BRANCHES);
        Self {
            next_trial_id: 1,
            max_active_trials: cap,
            trials: Vec::new(),
            external_dispatch_counter: 0,
        }
    }

    /// Always stays `0`: isolated trials NEVER execute external dispatches.
    pub const fn external_dispatch_count(&self) -> u64 {
        self.external_dispatch_counter
    }

    /// Returns the number of currently active trial branches tracked by this manager.
    pub fn active_trial_count(&self) -> usize {
        self.trials
            .iter()
            .filter(|t| t.manifest.state == TrialState::Active)
            .count()
    }

    /// Returns the manifest for `trial_id`, if present.
    pub fn manifest(&self, trial_id: u64) -> Option<&TrialBranchManifest> {
        self.get_entry(trial_id).map(|e| &e.manifest)
    }

    pub(crate) fn get_entry(&self, trial_id: u64) -> Option<&TrialEntry> {
        self.trials.iter().find(|e| e.manifest.trial_id == trial_id)
    }

    fn get_entry_mut(&mut self, trial_id: u64) -> Option<&mut TrialEntry> {
        self.trials
            .iter_mut()
            .find(|e| e.manifest.trial_id == trial_id)
    }

    /// Forks an isolated `RusticFS` CoW workspace branch while keeping the live workspace
    /// concurrently editable.
    ///
    /// Strictly rejects:
    /// - `TrialKind::UnsupportedPhysical` (live hardware mutation)
    /// - `clone_running_process == true` (arbitrary running-kernel/process cloning)
    /// - Physical/raw hardware devices in `permitted_devices`
    /// - Credentials, `/vault/...`, `/etc/shadow`, `/etc/keyring`, active grants, live handles,
    ///   or external effects
    /// - Coarse tier tokens (`ADR-0002`)
    /// - Active trial or `RusticFS` branch quota exhaustion (`MultiverseError::QuotaExceeded`)
    pub fn fork_trial<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        req: NewTrialRequest,
        now_tick: u64,
    ) -> Result<TrialBranchManifest, MultiverseError> {
        if req.trial_kind == TrialKind::UnsupportedPhysical {
            return Err(MultiverseError::UnsupportedPhysicalTrial);
        }
        if req.clone_running_process {
            return Err(MultiverseError::RunningProcessCloneForbidden);
        }
        if !req.cloned_grant_ids.is_empty()
            || !req.cloned_handle_ids.is_empty()
            || !req.cloned_external_effects.is_empty()
        {
            return Err(MultiverseError::SecretsOrGrantsExcluded);
        }
        if req.lifetime_ticks == 0 || req.resource_quota_bytes == 0 {
            return Err(MultiverseError::InvalidManifest);
        }

        let label = validate_trial_label(&req.label)?;
        if self
            .trials
            .iter()
            .any(|t| t.manifest.state == TrialState::Active && t.manifest.label == label)
        {
            return Err(MultiverseError::DuplicateTrialLabel);
        }

        let norm_scope = validate_trial_scope(&req.scope)?;
        let permitted_devices = validate_permitted_devices(&req.permitted_devices, req.trial_kind)?;
        let exportable_paths = validate_exportable_paths(&req.exportable_paths, &norm_scope)?;

        if self.active_trial_count() >= self.max_active_trials {
            return Err(MultiverseError::QuotaExceeded);
        }

        // Fork the real RusticFS CoW branch (shares 100% of blocks with Live until written).
        let branch_info = fs
            .branch_create(&norm_scope, now_tick)
            .map_err(map_fs_err)?;
        let base_revisions =
            capture_base_revisions(fs, TreeRef::BranchBase(branch_info.id), &norm_scope)?;

        let trial_id = self.next_trial_id;
        self.next_trial_id = self.next_trial_id.saturating_add(1);

        let manifest = TrialBranchManifest {
            schema_version: MULTIVERSE_SCHEMA_VERSION.to_string(),
            trial_id,
            label,
            branch_id: branch_info.id,
            scope: norm_scope,
            trial_kind: req.trial_kind,
            base_revisions,
            lifetime_ticks: req.lifetime_ticks,
            created_tick: now_tick,
            resource_quota_bytes: req.resource_quota_bytes,
            permitted_devices,
            exportable_paths,
            state: TrialState::Active,
        };

        self.trials.push(TrialEntry {
            manifest: manifest.clone(),
            measurements: Vec::new(),
            blocked_external_attempts: Vec::new(),
            completed_external_effects: Vec::new(),
        });

        Ok(manifest)
    }

    /// Writes a file inside an isolated trial branch, enforcing scope confinement, `/vault` &
    /// credential exclusions, lifetime, per-trial `resource_quota_bytes`, and `RusticFS` branch
    /// limits without touching the live workspace.
    pub fn write_trial_file<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        trial_id: u64,
        raw_path: &str,
        data: &[u8],
        now_tick: u64,
    ) -> Result<(), MultiverseError> {
        let entry = self
            .get_entry(trial_id)
            .ok_or(MultiverseError::TrialNotFound)?;
        let manifest = &entry.manifest;
        if manifest.state != TrialState::Active {
            return Err(MultiverseError::TrialNotActive);
        }
        if now_tick
            >= manifest
                .created_tick
                .saturating_add(manifest.lifetime_ticks)
        {
            return Err(MultiverseError::TrialExpired);
        }
        let norm_path =
            normalize_workspace_path(raw_path).map_err(|_| MultiverseError::InvalidScope)?;
        if is_hard_excluded_path(&norm_path).is_some() {
            return Err(MultiverseError::ExcludedPathForbidden);
        }
        if !path_within_scope(&norm_path, &manifest.scope) {
            return Err(MultiverseError::PathOutsideScope);
        }

        // Enforce per-trial byte quota conservatively BEFORE writing.
        let usage = fs
            .branch_usage(manifest.branch_id)
            .map_err(MultiverseError::Filesystem)?;
        let current_bytes = usage.own_blocks.saturating_mul(BLOCK_SIZE as u64);
        let needed_blocks = (data.len() as u64).div_ceil(BLOCK_SIZE as u64);
        let projected_bytes =
            current_bytes.saturating_add(needed_blocks.saturating_mul(BLOCK_SIZE as u64));
        if projected_bytes > manifest.resource_quota_bytes {
            return Err(MultiverseError::QuotaExceeded);
        }

        write_file_full(
            fs,
            TreeRef::Branch(manifest.branch_id),
            &manifest.scope,
            &norm_path,
            data,
            now_tick,
        )
    }

    /// Deletes a file inside an isolated trial branch without touching the live workspace.
    pub fn delete_trial_file<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        trial_id: u64,
        raw_path: &str,
        now_tick: u64,
    ) -> Result<(), MultiverseError> {
        let entry = self
            .get_entry(trial_id)
            .ok_or(MultiverseError::TrialNotFound)?;
        let manifest = &entry.manifest;
        if manifest.state != TrialState::Active {
            return Err(MultiverseError::TrialNotActive);
        }
        if now_tick
            >= manifest
                .created_tick
                .saturating_add(manifest.lifetime_ticks)
        {
            return Err(MultiverseError::TrialExpired);
        }
        let norm_path =
            normalize_workspace_path(raw_path).map_err(|_| MultiverseError::InvalidScope)?;
        if is_hard_excluded_path(&norm_path).is_some() {
            return Err(MultiverseError::ExcludedPathForbidden);
        }
        if !path_within_scope(&norm_path, &manifest.scope) {
            return Err(MultiverseError::PathOutsideScope);
        }
        fs.unlink(
            TreePath::new(TreeRef::Branch(manifest.branch_id), &norm_path),
            now_tick,
        )
        .map_err(map_fs_err)
    }

    /// Reads full bytes of a file inside an isolated trial branch.
    pub fn read_trial_file<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        trial_id: u64,
        raw_path: &str,
    ) -> Result<Option<Vec<u8>>, MultiverseError> {
        let entry = self
            .get_entry(trial_id)
            .ok_or(MultiverseError::TrialNotFound)?;
        let norm_path =
            normalize_workspace_path(raw_path).map_err(|_| MultiverseError::InvalidScope)?;
        if is_hard_excluded_path(&norm_path).is_some() {
            return Err(MultiverseError::ExcludedPathForbidden);
        }
        if !path_within_scope(&norm_path, &entry.manifest.scope) {
            return Err(MultiverseError::PathOutsideScope);
        }
        Ok(
            file_snapshot(fs, TreeRef::Branch(entry.manifest.branch_id), &norm_path)?
                .map(|s| s.bytes),
        )
    }

    /// Attaches a measured verification/benchmark outcome to an active trial for side-by-side comparison.
    pub fn record_trial_measurement(
        &mut self,
        trial_id: u64,
        measurement: TrialMeasurement,
    ) -> Result<(), MultiverseError> {
        let entry = self
            .get_entry_mut(trial_id)
            .ok_or(MultiverseError::TrialNotFound)?;
        if entry.manifest.state != TrialState::Active {
            return Err(MultiverseError::TrialNotActive);
        }
        entry.measurements.push(measurement);
        Ok(())
    }

    /// Builds a side-by-side [`MultiverseInventory`] comparing files, settings, dependencies,
    /// service changes, and measured outcomes across `trial_ids` and the live base.
    pub fn compare_trials<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        trial_ids: &[u64],
    ) -> Result<MultiverseInventory, MultiverseError> {
        build_multiverse_inventory(self, fs, trial_ids)
    }

    /// Revalidates selected files against the current live base, requires fresh combined
    /// verification when merging `> 1` files, and atomically promotes non-conflicting selections
    /// via real `RusticFS` 3-way merge while preserving unrelated live edits.
    pub fn promote_selected_files<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        req: &SelectiveMergeRequest,
        now_tick: u64,
    ) -> Result<SelectiveMergeOutcome, MultiverseError> {
        execute_selective_merge(self, fs, req, now_tick)
    }

    /// External effect guard: blocks any outbound/external action attempted inside an isolated
    /// trial, returning [`ExternalActionOutcome::BlockedInTrial`] with zero external dispatches.
    pub fn attempt_external_action_in_trial(
        &mut self,
        trial_id: u64,
        action: ExternalActionRequest,
        _now_tick: u64,
    ) -> Result<ExternalActionOutcome, MultiverseError> {
        let entry = self
            .get_entry_mut(trial_id)
            .ok_or(MultiverseError::TrialNotFound)?;
        if entry.manifest.state != TrialState::Active {
            return Err(MultiverseError::TrialNotActive);
        }
        entry.blocked_external_attempts.push(action.clone());
        Ok(ExternalActionOutcome::BlockedInTrial {
            trial_id,
            action_kind: action.action_kind,
            destination: action.destination,
            reason: "external side effects are strictly blocked inside isolated Multiverse trials"
                .to_string(),
        })
    }

    /// Records an external side effect that ALREADY completed outside trial isolation so
    /// [`Self::discard_trial`] and [`Self::terminate_trial`] honestly report that discarding a
    /// CoW branch CANNOT reverse it.
    pub fn record_completed_external_effect(
        &mut self,
        trial_id: u64,
        effect: CompletedExternalEffect,
    ) -> Result<(), MultiverseError> {
        let entry = self
            .get_entry_mut(trial_id)
            .ok_or(MultiverseError::TrialNotFound)?;
        entry.completed_external_effects.push(effect);
        Ok(())
    }

    /// Discards a trial branch, reclaiming its `RusticFS` CoW blocks while leaving the live
    /// workspace intact and explicitly reporting any `unreversed_external_effects` that discarding
    /// a local branch CANNOT undo.
    pub fn discard_trial<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        trial_id: u64,
        _now_tick: u64,
    ) -> Result<DiscardReport, MultiverseError> {
        self.reclaim_trial_internal(fs, trial_id, TrialState::Discarded)
    }

    /// Terminates an active trial mid-test (e.g., operator abort, crash, or timeout), immediately
    /// reclaiming its `RusticFS` CoW branch and preserving live desktop/workspace integrity.
    pub fn terminate_trial<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        trial_id: u64,
        reason: &str,
        _now_tick: u64,
    ) -> Result<DiscardReport, MultiverseError> {
        let clean_reason = if reason.trim().is_empty() {
            "terminated mid-test".to_string()
        } else {
            reason.trim().to_string()
        };
        self.reclaim_trial_internal(
            fs,
            trial_id,
            TrialState::Terminated {
                reason: clean_reason,
            },
        )
    }

    /// Reclaims every expired or abandoned trial branch whose lifetime has elapsed at `now_tick`,
    /// freeing `RusticFS` branch slots and CoW blocks while preserving live state.
    pub fn reclaim_expired_trials<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        now_tick: u64,
    ) -> Result<Vec<DiscardReport>, MultiverseError> {
        let expired_ids: Vec<u64> = self
            .trials
            .iter()
            .filter(|t| {
                t.manifest.state == TrialState::Active
                    && now_tick
                        >= t.manifest
                            .created_tick
                            .saturating_add(t.manifest.lifetime_ticks)
            })
            .map(|t| t.manifest.trial_id)
            .collect();

        let mut reports = Vec::with_capacity(expired_ids.len());
        for tid in expired_ids {
            reports.push(self.terminate_trial(fs, tid, "trial lifetime expired", now_tick)?);
        }
        Ok(reports)
    }

    fn reclaim_trial_internal<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        trial_id: u64,
        target_state: TrialState,
    ) -> Result<DiscardReport, MultiverseError> {
        let idx = self
            .trials
            .iter()
            .position(|e| e.manifest.trial_id == trial_id)
            .ok_or(MultiverseError::TrialNotFound)?;
        let branch_id = self.trials[idx].manifest.branch_id;

        let (reclaimed_branch, reclaimed_blocks) = match fs.branch_usage(branch_id) {
            Ok(usage) => {
                fs.branch_drop(branch_id).map_err(map_fs_err)?;
                (true, usage.reclaimable_blocks)
            }
            Err(FsError::NotFound) => (false, 0),
            Err(err) => return Err(map_fs_err(err)),
        };

        self.trials[idx].manifest.state = target_state;
        let unreversed = self.trials[idx].completed_external_effects.clone();
        let honest_warning = if unreversed.is_empty() {
            None
        } else {
            Some(format!(
                "discarded local CoW branch {}; {} already-completed external effect(s) CANNOT be reversed by branch discard",
                branch_id,
                unreversed.len()
            ))
        };

        Ok(DiscardReport {
            schema_version: MULTIVERSE_SCHEMA_VERSION.to_string(),
            trial_id,
            branch_id,
            reclaimed_branch,
            reclaimed_blocks,
            unreversed_external_effects: unreversed,
            honest_warning,
        })
    }
}

fn validate_trial_label(raw: &str) -> Result<String, MultiverseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TRIAL_LABEL_LEN {
        return Err(MultiverseError::InvalidManifest);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(MultiverseError::CoarseTierForbidden);
    }
    if contains_sensitive_marker(trimmed, &[]) {
        return Err(MultiverseError::SecretsOrGrantsExcluded);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(MultiverseError::InvalidManifest);
    }
    Ok(trimmed.to_string())
}

fn validate_trial_scope(raw: &str) -> Result<String, MultiverseError> {
    if raw.trim().is_empty() {
        return Err(MultiverseError::InvalidScope);
    }
    if is_coarse_tier_token(raw.trim()) {
        return Err(MultiverseError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(raw).map_err(|_| MultiverseError::InvalidScope)?;
    if norm == "/" {
        return Err(MultiverseError::InvalidScope);
    }
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        if is_coarse_tier_token(seg) {
            return Err(MultiverseError::CoarseTierForbidden);
        }
    }
    if is_hard_excluded_path(&norm).is_some() {
        return Err(MultiverseError::ExcludedPathForbidden);
    }
    if contains_sensitive_marker(&norm, &[]) {
        return Err(MultiverseError::SecretsOrGrantsExcluded);
    }
    Ok(norm)
}

fn validate_permitted_devices(
    devices: &[String],
    trial_kind: TrialKind,
) -> Result<Vec<String>, MultiverseError> {
    if trial_kind == TrialKind::FilesystemTrial && !devices.is_empty() {
        return Err(MultiverseError::PhysicalDeviceForbidden);
    }
    let mut out = Vec::with_capacity(devices.len());
    for raw in devices {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(MultiverseError::InvalidManifest);
        }
        if is_coarse_tier_token(trimmed) {
            return Err(MultiverseError::CoarseTierForbidden);
        }
        let lower = trimmed.to_ascii_lowercase();
        let is_forbidden_hw = lower.starts_with("physical:")
            || lower.starts_with("host-hw:")
            || lower.starts_with("raw:")
            || lower.starts_with("/dev/input")
            || lower.starts_with("/dev/hidraw")
            || lower.starts_with("/dev/nvme")
            || lower.starts_with("/dev/pci")
            || lower.starts_with("/dev/usb")
            || lower.starts_with("/dev/mem")
            || lower.starts_with("/dev/kmem")
            || lower.contains("passthrough");
        if is_forbidden_hw {
            return Err(MultiverseError::PhysicalDeviceForbidden);
        }
        if !out.iter().any(|d| d == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn validate_exportable_paths(
    paths: &[String],
    norm_scope: &str,
) -> Result<Vec<String>, MultiverseError> {
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        if is_coarse_tier_token(raw.trim()) {
            return Err(MultiverseError::CoarseTierForbidden);
        }
        let norm = normalize_workspace_path(raw).map_err(|_| MultiverseError::InvalidScope)?;
        if is_hard_excluded_path(&norm).is_some() {
            return Err(MultiverseError::ExcludedPathForbidden);
        }
        if contains_sensitive_marker(&norm, &[]) {
            return Err(MultiverseError::SecretsOrGrantsExcluded);
        }
        if !path_within_scope(&norm, norm_scope) {
            return Err(MultiverseError::PathOutsideScope);
        }
        if !out.iter().any(|p| p == &norm) {
            out.push(norm);
        }
    }
    out.sort();
    Ok(out)
}

fn capture_base_revisions<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    norm_scope: &str,
) -> Result<Vec<(String, u64)>, MultiverseError> {
    let mut out = Vec::new();
    let mut stack = vec![norm_scope.to_string()];
    let mut seen = 0usize;

    while let Some(dir) = stack.pop() {
        let entries = fs
            .readdir(TreePath::new(tree, &dir))
            .map_err(MultiverseError::Filesystem)?;
        for entry in entries {
            seen = seen.saturating_add(1);
            if seen > MAX_BASE_REVISION_ENTRIES {
                return Err(MultiverseError::QuotaExceeded);
            }
            let full = if dir == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{dir}/{}", entry.name)
            };
            if is_hard_excluded_path(&full).is_some() || contains_sensitive_marker(&full, &[]) {
                continue;
            }
            match entry.kind {
                FileKind::Directory => stack.push(full),
                FileKind::File => {
                    let st = fs
                        .stat(TreePath::new(tree, &full))
                        .map_err(MultiverseError::Filesystem)?;
                    out.push((full, st.generation));
                }
                FileKind::Symlink => {}
            }
        }
    }

    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}
