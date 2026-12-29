// SPDX-License-Identifier: Apache-2.0
//! Disposable [`GhostSession`] lifecycle over real `RusticFs<D>` CoW branches (`#270`):
//! single-document grant routing, out-of-scope write blocking, background persistence blocking,
//! separated `export_selected_output` vs `promote_to_installed`, and termination cleanup.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::{contains_sensitive_marker, is_hard_excluded_path};
use rustic_agent::intent::is_coarse_tier_token;
use rustic_agent::mission::path_within_scope;
use rustic_crypto::sha256;
use rustic_pkg::{ActivationPlan, HostActivationContext, InstallReceipt, PkgManager};
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, BranchId, Error as FsError, RusticFs, TreeRef};

use crate::staged_updates::RusticFsPkgFs;

use super::classifier::{
    BackendAvailability, BackendClassifier, CompatibilityReport, ExecutionBackend,
    PackageClassificationInput,
};
use super::fs_ops::{
    LiveStateBaseline, capture_live_baseline, ensure_dir_in_branch, ensure_dir_live,
    is_forbidden_export_destination, map_fs_err, read_file_bytes, validate_ghost_root,
    validate_quotas, validate_single_document_grant, write_file_in_scope, write_live_file_full,
};
use super::{
    DEFAULT_GHOST_ROOT, ExportApproval, FreshInstallGrant, GHOST_APPS_SCHEMA_VERSION,
    GhostCleanupReport, GhostDocumentGrant, GhostError, GhostQuotas, TerminationReason,
};

/// Mount tracked inside a disposable [`GhostSession`] so cleanup unmounts every mount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostMount {
    pub mount_point: String,
    pub read_only: bool,
    pub source_label: String,
}

/// Handle tracked inside a disposable [`GhostSession`] so cleanup closes every handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostHandle {
    pub handle_id: u64,
    pub target_path: String,
    pub writable: bool,
}

/// Blocked persistent startup or background daemon registration attempt recorded for audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupRegistrationAttempt {
    pub entry_name: String,
    pub kind: String,
    pub tick: u64,
}

/// Runtime isolation environment checked before spawning any disposable Ghost App.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostIsolationRuntime {
    pub availability: BackendAvailability,
    pub ghost_root: String,
}

impl Default for GhostIsolationRuntime {
    fn default() -> Self {
        Self {
            availability: BackendAvailability::default_x86_64(),
            ghost_root: DEFAULT_GHOST_ROOT.to_string(),
        }
    }
}

/// Result returned by [`GhostSession::export_selected_output`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportResult {
    pub destination_path: String,
    pub exported_sha256: [u8; 32],
    pub exported_bytes: usize,
    /// Always `false`: exporting one output file NEVER installs the Ghost App.
    pub app_installed: bool,
}

/// Result returned by [`GhostSession::promote_to_installed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostPromotionResult {
    pub receipt: InstallReceipt,
    pub activation_plan: ActivationPlan,
    pub reclaimed_branch_id: BranchId,
    pub fresh_grant_id: u64,
}

/// Active Disposable Ghost App session running over a real `RusticFs<D>` CoW branch (`#270`).
#[derive(Clone, Debug)]
pub struct GhostSession {
    session_id: u64,
    package_name: String,
    backend: ExecutionBackend,
    compatibility: CompatibilityReport,
    branch_id: BranchId,
    ghost_root: String,
    session_dir: String,
    input_stage_path: String,
    output_dir: String,
    document_grant: GhostDocumentGrant,
    quotas: GhostQuotas,
    created_tick: u64,
    baseline: LiveStateBaseline,
    descendant_pids: Vec<u64>,
    mounts: Vec<GhostMount>,
    open_handles: Vec<GhostHandle>,
    blocked_startup_attempts: Vec<StartupRegistrationAttempt>,
    active: bool,
}

impl GhostSession {
    /// Classifies `pkg_input` against `runtime`, verifies required process/VM isolation,
    /// validates the single-document grant and quotas, creates an isolated `RusticFs<D>` CoW
    /// branch, stages ONLY the granted single document inside the branch, and starts tracking
    /// descendants, mounts, and handles.
    ///
    /// Fails closed with [`GhostError::IsolationUnavailable`] (returning the full
    /// [`CompatibilityReport`]) if the package is unsupported or required isolation is absent.
    #[allow(clippy::too_many_arguments)]
    pub fn launch<D: BlockDevice>(
        fs: &mut RusticFs<D>,
        session_id: u64,
        pkg_input: &PackageClassificationInput,
        runtime: &GhostIsolationRuntime,
        document_grant: GhostDocumentGrant,
        quotas: GhostQuotas,
        fixture_app_bytes: &[u8],
        now_tick: u64,
    ) -> Result<Self, GhostError> {
        let compatibility = BackendClassifier::classify(pkg_input, &runtime.availability);
        if !compatibility.can_launch_ghost || !compatibility.required_isolation_present {
            return Err(GhostError::IsolationUnavailable(Box::new(compatibility)));
        }
        let backend = compatibility
            .recommended_backend
            .ok_or_else(|| GhostError::IsolationUnavailable(Box::new(compatibility.clone())))?;

        validate_quotas(&quotas)?;
        let norm_doc_path = validate_single_document_grant(&document_grant, now_tick)?;
        let ghost_root = validate_ghost_root(&runtime.ghost_root)?;

        let granted_doc_bytes =
            read_file_bytes(fs, TreeRef::Live, &norm_doc_path)?.ok_or_else(|| {
                GhostError::InvalidGrant("granted document does not exist".to_string())
            })?;

        let baseline = capture_live_baseline(fs)?;

        ensure_dir_live(fs, &ghost_root, now_tick)?;
        let branch_info = fs
            .branch_create(&ghost_root, now_tick)
            .map_err(map_fs_err)?;
        let branch_id = branch_info.id;
        let branch_tree = TreeRef::Branch(branch_id);

        let session_dir = format!("{ghost_root}/session-{session_id}");
        let app_bin_path = format!("{session_dir}/app/{}.bin", pkg_input.package_name);
        let doc_filename = norm_doc_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("document.bin");
        let input_stage_path = format!("{session_dir}/input/{doc_filename}");
        let output_dir = format!("{session_dir}/output");

        let setup_res = (|| -> Result<(), GhostError> {
            write_file_in_scope(
                fs,
                branch_tree,
                &ghost_root,
                &app_bin_path,
                fixture_app_bytes,
                now_tick,
            )?;
            write_file_in_scope(
                fs,
                branch_tree,
                &ghost_root,
                &input_stage_path,
                &granted_doc_bytes,
                now_tick,
            )?;
            ensure_dir_in_branch(fs, branch_tree, &ghost_root, &output_dir, now_tick)?;
            Ok(())
        })();

        if let Err(err) = setup_res {
            let _ = fs.branch_drop(branch_id);
            return Err(err);
        }

        let session = Self {
            session_id,
            package_name: pkg_input.package_name.clone(),
            backend,
            compatibility,
            branch_id,
            ghost_root,
            session_dir: session_dir.clone(),
            input_stage_path: input_stage_path.clone(),
            output_dir: output_dir.clone(),
            document_grant: GhostDocumentGrant {
                document_path: norm_doc_path,
                ..document_grant
            },
            quotas,
            created_tick: now_tick,
            baseline,
            descendant_pids: vec![session_id.saturating_mul(1000).saturating_add(1)],
            mounts: vec![
                GhostMount {
                    mount_point: format!("{session_dir}/input"),
                    read_only: true,
                    source_label: "single-document-grant".to_string(),
                },
                GhostMount {
                    mount_point: output_dir,
                    read_only: false,
                    source_label: format!("cow-branch-{branch_id}"),
                },
            ],
            open_handles: vec![GhostHandle {
                handle_id: 1,
                target_path: input_stage_path,
                writable: false,
            }],
            blocked_startup_attempts: Vec::new(),
            active: true,
        };
        session.check_storage_quota(fs, 0)?;
        Ok(session)
    }

    pub const fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn package_name(&self) -> &str {
        &self.package_name
    }

    pub const fn branch_id(&self) -> BranchId {
        self.branch_id
    }

    pub const fn backend(&self) -> ExecutionBackend {
        self.backend
    }

    pub fn compatibility(&self) -> &CompatibilityReport {
        &self.compatibility
    }

    pub fn output_dir(&self) -> &str {
        &self.output_dir
    }

    pub fn input_stage_path(&self) -> &str {
        &self.input_stage_path
    }

    pub fn baseline(&self) -> &LiveStateBaseline {
        &self.baseline
    }

    pub fn descendant_pids(&self) -> &[u64] {
        &self.descendant_pids
    }

    pub fn mounts(&self) -> &[GhostMount] {
        &self.mounts
    }

    pub fn open_handles(&self) -> &[GhostHandle] {
        &self.open_handles
    }

    pub fn blocked_startup_attempts(&self) -> &[StartupRegistrationAttempt] {
        &self.blocked_startup_attempts
    }

    /// Reads the single explicitly granted input document inside the disposable CoW session.
    pub fn read_granted_document<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        now_tick: u64,
    ) -> Result<Vec<u8>, GhostError> {
        self.require_active(now_tick)?;
        read_file_bytes(fs, TreeRef::Branch(self.branch_id), &self.input_stage_path)?
            .ok_or(GhostError::Filesystem(FsError::NotFound))
    }

    /// Attempts to read an arbitrary path from inside the Ghost session; denies any path
    /// outside the session's disposable CoW directory so ungranted documents stay invisible.
    pub fn read_in_session<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        raw_path: &str,
        now_tick: u64,
    ) -> Result<Vec<u8>, GhostError> {
        self.require_active(now_tick)?;
        let norm =
            normalize_workspace_path(raw_path).map_err(|_| GhostError::OutOfScopeReadDenied {
                path: raw_path.to_string(),
            })?;
        if is_hard_excluded_path(&norm).is_some() {
            return Err(GhostError::ExcludedPathForbidden(norm));
        }
        if !path_within_scope(&norm, &self.session_dir) {
            return Err(GhostError::OutOfScopeReadDenied { path: norm });
        }
        read_file_bytes(fs, TreeRef::Branch(self.branch_id), &norm)?
            .ok_or(GhostError::Filesystem(FsError::NotFound))
    }

    /// Writes data strictly inside the session's writable CoW output directory; rejects any
    /// out-of-scope write (including live `/home`, `/etc`, `/bin`, `/var/pkg`, or read-only input).
    pub fn write_in_session<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        raw_path: &str,
        bytes: &[u8],
        now_tick: u64,
    ) -> Result<(), GhostError> {
        self.require_active(now_tick)?;
        let norm =
            normalize_workspace_path(raw_path).map_err(|_| GhostError::OutOfScopeWriteDenied {
                path: raw_path.to_string(),
            })?;
        if is_hard_excluded_path(&norm).is_some() || contains_sensitive_marker(&norm, &[]) {
            return Err(GhostError::ExcludedPathForbidden(norm));
        }
        if !path_within_scope(&norm, &self.output_dir) {
            return Err(GhostError::OutOfScopeWriteDenied { path: norm });
        }
        self.check_storage_quota(fs, bytes.len() as u64)?;
        write_file_in_scope(
            fs,
            TreeRef::Branch(self.branch_id),
            &self.ghost_root,
            &norm,
            bytes,
            now_tick,
        )
    }

    /// Tracks a spawned descendant process inside the disposable session up to the quota.
    pub fn register_descendant(&mut self, pid: u64, now_tick: u64) -> Result<(), GhostError> {
        self.require_active(now_tick)?;
        if self.descendant_pids.len() >= self.quotas.max_descendant_processes as usize {
            return Err(GhostError::QuotaExceeded);
        }
        if !self.descendant_pids.contains(&pid) {
            self.descendant_pids.push(pid);
        }
        Ok(())
    }

    /// Tracks an open file handle inside the disposable session up to the quota.
    pub fn register_handle(
        &mut self,
        handle_id: u64,
        target_path: &str,
        writable: bool,
        now_tick: u64,
    ) -> Result<(), GhostError> {
        self.require_active(now_tick)?;
        if self.open_handles.len() >= self.quotas.max_open_handles as usize {
            return Err(GhostError::QuotaExceeded);
        }
        let norm = normalize_workspace_path(target_path).map_err(|_| {
            GhostError::OutOfScopeWriteDenied {
                path: target_path.to_string(),
            }
        })?;
        if !path_within_scope(&norm, &self.session_dir) {
            return Err(GhostError::OutOfScopeWriteDenied { path: norm });
        }
        self.open_handles.push(GhostHandle {
            handle_id,
            target_path: norm,
            writable,
        });
        Ok(())
    }

    /// Blocks any attempt by a disposable Ghost App to register startup entries, cron/timers,
    /// or persistent background daemons, recording the blocked attempt without modifying live state.
    pub fn attempt_background_persistence(
        &mut self,
        entry_name: &str,
        kind: &str,
        now_tick: u64,
    ) -> Result<(), GhostError> {
        self.require_active(now_tick)?;
        self.blocked_startup_attempts
            .push(StartupRegistrationAttempt {
                entry_name: entry_name.to_string(),
                kind: kind.to_string(),
                tick: now_tick,
            });
        Err(GhostError::BackgroundPersistenceDenied {
            entry: entry_name.to_string(),
        })
    }

    /// Copies ONLY ONE explicitly approved output file from the disposable CoW branch to a
    /// user-chosen live destination while leaving the Ghost App completely UNINSTALLED.
    pub fn export_selected_output<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        approval: &ExportApproval,
        now_tick: u64,
    ) -> Result<ExportResult, GhostError> {
        self.require_active(now_tick)?;
        if !approval.hardware_confirmed {
            return Err(GhostError::ExportDestinationDenied {
                reason: "export requires hardware confirmation".to_string(),
            });
        }
        if now_tick >= approval.expires_tick {
            return Err(GhostError::ExportDestinationDenied {
                reason: "export approval expired".to_string(),
            });
        }
        let norm_src = normalize_workspace_path(&approval.source_in_session).map_err(|_| {
            GhostError::ExportDestinationDenied {
                reason: "invalid source path".to_string(),
            }
        })?;
        if !path_within_scope(&norm_src, &self.output_dir) {
            return Err(GhostError::ExportDestinationDenied {
                reason: "export source must reside inside Ghost output directory".to_string(),
            });
        }

        let norm_dst = normalize_workspace_path(&approval.destination_path).map_err(|_| {
            GhostError::ExportDestinationDenied {
                reason: "invalid destination path".to_string(),
            }
        })?;
        if is_hard_excluded_path(&norm_dst).is_some() || contains_sensitive_marker(&norm_dst, &[]) {
            return Err(GhostError::ExcludedPathForbidden(norm_dst));
        }
        if is_forbidden_export_destination(&norm_dst) {
            return Err(GhostError::ExportDestinationDenied {
                reason: format!("cannot export Ghost output into system/package path '{norm_dst}'"),
            });
        }

        let bytes =
            read_file_bytes(fs, TreeRef::Branch(self.branch_id), &norm_src)?.ok_or_else(|| {
                GhostError::ExportDestinationDenied {
                    reason: "selected output file not found in Ghost session".to_string(),
                }
            })?;
        let digest = sha256(&bytes);
        if digest != approval.expected_sha256 {
            return Err(GhostError::ExportDestinationDenied {
                reason: "selected output SHA-256 digest does not match reviewed approval"
                    .to_string(),
            });
        }

        write_live_file_full(fs, &norm_dst, &bytes, now_tick)?;
        Ok(ExportResult {
            destination_path: norm_dst,
            exported_sha256: digest,
            exported_bytes: bytes.len(),
            app_installed: false,
        })
    }

    /// Promotes a Ghost App to a permanently installed package ONLY with a brand-new,
    /// hardware-confirmed [`FreshInstallGrant`]; strictly refuses any reuse of temporary
    /// trial grants.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_to_installed<D: BlockDevice>(
        mut self,
        fs: &mut RusticFs<D>,
        pkg_manager: &mut PkgManager,
        pkg_bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        host: &HostActivationContext,
        install_grant: &FreshInstallGrant,
        now_tick: u64,
    ) -> Result<GhostPromotionResult, GhostError> {
        self.require_active(now_tick)?;

        if install_grant.reuses_temporary_trial_grant
            || install_grant.grant_id == self.document_grant.grant_id
            || install_grant.issued_tick <= self.document_grant.issued_tick
        {
            return Err(GhostError::StaleTrialGrantForbidden);
        }
        if !install_grant.freshly_issued_for_install
            || !install_grant.hardware_confirmed
            || now_tick >= install_grant.expires_tick
        {
            return Err(GhostError::FreshInstallPermissionsRequired);
        }
        for perm in &install_grant.approved_permissions {
            if is_coarse_tier_token(perm.trim()) {
                return Err(GhostError::CoarseTierForbidden);
            }
        }
        if sha256(pkg_bytes) != install_grant.expected_package_sha256 {
            return Err(GhostError::FreshInstallPermissionsRequired);
        }

        let (receipt, activation_plan) = {
            let mut adapter = RusticFsPkgFs::live(fs, now_tick);
            pkg_manager.install_v2_and_activate(
                &mut adapter,
                pkg_bytes,
                trusted_pubkeys,
                host,
                false,
                now_tick,
            )?
        };

        let _ = fs.branch_drop(self.branch_id);
        self.descendant_pids.clear();
        self.mounts.clear();
        self.open_handles.clear();
        self.active = false;
        fs.fsck().map_err(map_fs_err)?;

        Ok(GhostPromotionResult {
            receipt,
            activation_plan,
            reclaimed_branch_id: self.branch_id,
            fresh_grant_id: install_grant.grant_id,
        })
    }

    /// Cleans up all descendants, mounts, handles, and the disposable `RusticFs<D>` CoW branch
    /// after normal close, crash, timeout, or abort, verifying live inventory & startup entries
    /// are byte-identical to pre-session state.
    pub fn cleanup_after_termination<D: BlockDevice>(
        mut self,
        fs: &mut RusticFs<D>,
        reason: TerminationReason,
        _now_tick: u64,
    ) -> Result<GhostCleanupReport, GhostError> {
        if !self.active {
            return Err(GhostError::SessionNotActive);
        }
        let reclaimed_blocks = match fs.branch_usage(self.branch_id) {
            Ok(usage) => {
                fs.branch_drop(self.branch_id).map_err(map_fs_err)?;
                usage.reclaimable_blocks
            }
            Err(FsError::NotFound) => 0,
            Err(err) => return Err(map_fs_err(err)),
        };

        let terminated_descendants = core::mem::take(&mut self.descendant_pids);
        let unmounted_mounts = core::mem::take(&mut self.mounts)
            .into_iter()
            .map(|m| m.mount_point)
            .collect();
        let closed_handles = core::mem::take(&mut self.open_handles)
            .into_iter()
            .map(|h| h.handle_id)
            .collect();
        let blocked_startup_attempts = self.blocked_startup_attempts.len();
        self.active = false;

        fs.fsck().map_err(map_fs_err)?;
        let after = capture_live_baseline(fs)?;

        Ok(GhostCleanupReport {
            schema_version: GHOST_APPS_SCHEMA_VERSION.to_string(),
            session_id: self.session_id,
            branch_id: self.branch_id,
            reason,
            terminated_descendants,
            unmounted_mounts,
            closed_handles,
            blocked_startup_attempts,
            reclaimed_blocks,
            live_inventory_identical: after.inventory_digest == self.baseline.inventory_digest
                && after.inventory_files == self.baseline.inventory_files,
            startup_entries_identical: after.startup_digest == self.baseline.startup_digest
                && after.startup_files == self.baseline.startup_files,
            fsck_clean: true,
        })
    }

    fn require_active(&self, now_tick: u64) -> Result<(), GhostError> {
        if !self.active {
            return Err(GhostError::SessionNotActive);
        }
        if now_tick
            >= self
                .created_tick
                .saturating_add(self.quotas.max_lifetime_ticks)
            || now_tick >= self.document_grant.expires_tick
        {
            return Err(GhostError::QuotaExceeded);
        }
        Ok(())
    }

    fn check_storage_quota<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        additional_bytes: u64,
    ) -> Result<(), GhostError> {
        let usage = fs.branch_usage(self.branch_id).map_err(map_fs_err)?;
        let current = usage.own_blocks.saturating_mul(BLOCK_SIZE as u64);
        let add_blocks = additional_bytes.div_ceil(BLOCK_SIZE as u64);
        let projected = current.saturating_add(add_blocks.saturating_mul(BLOCK_SIZE as u64));
        if projected > self.quotas.max_storage_bytes {
            return Err(GhostError::QuotaExceeded);
        }
        Ok(())
    }
}
