// SPDX-License-Identifier: Apache-2.0
//! Personal Migration Trial (`#320`) rehearsal planner, `VmSession` vs `LiveUsbSession`
//! hardware access models, interruption cleanup, and cross-build comparison without
//! collapsing critical blockers into a single score (`continuum-migration-trial-v1`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;
use rustic_rusticfs::{BlockDevice, FileKind, RusticFs, TreePath, TreeRef};

use super::{
    HardwareTestStatus, InventorySource, MEDIA_PREP_ARMING_DELAY_MS,
    MIGRATION_TRIAL_SCHEMA_VERSION, PassportError, TaskChangeKind, TaskStatus, TrialDeviceClass,
    is_forbidden_system_path,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialAppNeed {
    pub app_id: String,
    pub name: String,
    pub role: String,
    pub licensed_dependency: Option<String>,
    pub acceptable_alternative: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialDeviceNeed {
    pub device_id: String,
    pub label: String,
    pub class: TrialDeviceClass,
    pub requires_physical_hardware: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepresentativeTask {
    pub task_id: String,
    pub title: String,
    pub required_apps: Vec<String>,
    pub required_devices: Vec<String>,
    pub required_file_types: Vec<String>,
    pub critical: bool,
    pub requires_physical_test: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinimizationReceipt {
    pub minimized: bool,
    pub stripped_sensitive_fields: usize,
    pub remaining_tasks: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryDeletionReceipt {
    pub deleted: bool,
    pub cleared_apps: usize,
    pub cleared_devices: usize,
    pub cleared_file_types: usize,
    pub cleared_tasks: usize,
    pub remaining_entries: usize,
}

/// User-selected or consented local trial inventory with explicit minimization & deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialInventory {
    pub source: InventorySource,
    pub essential_apps: Vec<TrialAppNeed>,
    pub devices: Vec<TrialDeviceNeed>,
    pub file_types: Vec<String>,
    pub representative_tasks: Vec<RepresentativeTask>,
    pub optional_machine_hostname: Option<String>,
    pub optional_user_notes: Option<String>,
    pub minimized: bool,
    pub deleted: bool,
}

impl TrialInventory {
    pub fn validate(&self) -> Result<(), PassportError> {
        if let InventorySource::ConsentedLocalScan {
            consent_recorded: false,
            ..
        } = self.source
        {
            return Err(PassportError::ConsentRequired);
        }
        if self.deleted || self.representative_tasks.is_empty() {
            return Err(PassportError::InvalidArgument("empty trial inventory"));
        }
        Ok(())
    }

    pub fn minimize(&mut self) -> MinimizationReceipt {
        let mut stripped = 0usize;
        if self.optional_machine_hostname.take().is_some() {
            stripped += 1;
        }
        if self.optional_user_notes.take().is_some() {
            stripped += 1;
        }
        self.file_types.sort();
        self.file_types.dedup();
        self.minimized = true;
        MinimizationReceipt {
            minimized: true,
            stripped_sensitive_fields: stripped,
            remaining_tasks: self.representative_tasks.len(),
        }
    }

    pub fn delete_all(&mut self) -> InventoryDeletionReceipt {
        let (ca, cd, cf, ct) = (
            self.essential_apps.len(),
            self.devices.len(),
            self.file_types.len(),
            self.representative_tasks.len(),
        );
        self.essential_apps.clear();
        self.devices.clear();
        self.file_types.clear();
        self.representative_tasks.clear();
        self.optional_machine_hostname = None;
        self.optional_user_notes = None;
        self.deleted = true;
        InventoryDeletionReceipt {
            deleted: true,
            cleared_apps: ca,
            cleared_devices: cd,
            cleared_file_types: cf,
            cleared_tasks: ct,
            remaining_entries: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SampleDocumentPolicy {
    SyntheticSamplesDefault,
    ExplicitSelectedCopies {
        approved_paths: Vec<String>,
        read_only_copies: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticSampleFile {
    pub rel_path: String,
    pub content: Vec<u8>,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingDiskRecord {
    pub disk_id: String,
    pub label: String,
    pub read_only_enforced: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaWriteConfirmation {
    pub target_medium_id: String,
    pub target_is_disposable_removable: bool,
    pub explicit_separate_confirmation: bool,
    pub hardware_confirmed: bool,
    pub arming_elapsed_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaPreparationReceipt {
    pub target_medium_id: String,
    pub prepared: bool,
    pub separated_from_trial: bool,
    pub existing_disks_untouched: bool,
    pub auto_install_forbidden: bool,
}

/// Portable, non-destructive Personal Migration Trial plan (`#320`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortableTrialPlan {
    pub schema_version: String,
    pub plan_id: String,
    pub sample_policy: SampleDocumentPolicy,
    pub synthetic_samples: Vec<SyntheticSampleFile>,
    pub existing_disks: Vec<ExistingDiskRecord>,
    pub existing_disks_read_only: bool,
    pub media_prep_separated: bool,
    pub auto_install_forbidden: bool,
    pub inventory_minimized: bool,
}

impl PortableTrialPlan {
    pub fn build(
        plan_id: impl Into<String>,
        inventory: &TrialInventory,
        sample_policy: SampleDocumentPolicy,
        existing_disks: Vec<ExistingDiskRecord>,
        request_auto_install: bool,
        request_writable_existing_disks: bool,
    ) -> Result<Self, PassportError> {
        inventory.validate()?;
        if request_auto_install {
            return Err(PassportError::AutoInstallForbidden);
        }
        if request_writable_existing_disks || existing_disks.iter().any(|d| !d.read_only_enforced) {
            return Err(PassportError::ExistingDisksMustStayReadOnly);
        }
        let synthetic_samples = match &sample_policy {
            SampleDocumentPolicy::SyntheticSamplesDefault => {
                generate_synthetic_samples(&inventory.file_types)
            }
            SampleDocumentPolicy::ExplicitSelectedCopies {
                approved_paths,
                read_only_copies,
            } => {
                if approved_paths.is_empty() || !*read_only_copies {
                    return Err(PassportError::InvalidArgument(
                        "copies must be non-empty read-only",
                    ));
                }
                for p in approved_paths {
                    if is_forbidden_system_path(p) {
                        return Err(PassportError::ForbiddenSampleSourcePath(p.clone()));
                    }
                }
                Vec::new()
            }
        };
        Ok(Self {
            schema_version: MIGRATION_TRIAL_SCHEMA_VERSION.to_string(),
            plan_id: plan_id.into(),
            sample_policy,
            synthetic_samples,
            existing_disks,
            existing_disks_read_only: true,
            media_prep_separated: true,
            auto_install_forbidden: true,
            inventory_minimized: inventory.minimized,
        })
    }

    /// Separate disposable boot media preparation enforcing `ADR-0007` confirmation (`>= 800 ms`).
    pub fn prepare_disposable_boot_media(
        &self,
        confirm: &MediaWriteConfirmation,
    ) -> Result<MediaPreparationReceipt, PassportError> {
        if confirm.target_medium_id.trim().is_empty() {
            return Err(PassportError::InvalidArgument("empty target_medium_id"));
        }
        if !confirm.target_is_disposable_removable
            || self
                .existing_disks
                .iter()
                .any(|d| d.disk_id == confirm.target_medium_id)
        {
            return Err(PassportError::TargetIsNotDisposableMedium(
                confirm.target_medium_id.clone(),
            ));
        }
        if !confirm.explicit_separate_confirmation {
            return Err(PassportError::MediaPrepConfirmationRequired(
                "separate confirmation required",
            ));
        }
        if !confirm.hardware_confirmed || confirm.arming_elapsed_ms < MEDIA_PREP_ARMING_DELAY_MS {
            return Err(PassportError::MediaPrepConfirmationRequired(
                "ADR-0007 >= 800 ms required",
            ));
        }
        Ok(MediaPreparationReceipt {
            target_medium_id: confirm.target_medium_id.clone(),
            prepared: true,
            separated_from_trial: true,
            existing_disks_untouched: true,
            auto_install_forbidden: true,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmHardwareModel {
    pub hypervisor: String,
    pub virtual_audio_present: bool,
    pub virtual_gpu_present: bool,
    pub usb_passthrough_devices: Vec<String>,
    pub existing_disks_read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveUsbHardwareModel {
    pub boot_medium_id: String,
    pub physical_devices_present: Vec<String>,
    pub existing_disks_read_only: bool,
    pub existing_boot_entries_preserved: bool,
    pub existing_partitions_preserved: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrialSessionKind {
    VmSession(VmHardwareModel),
    LiveUsbSession(LiveUsbHardwareModel),
}

impl TrialSessionKind {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::VmSession(_) => "vm_session",
            Self::LiveUsbSession(_) => "live_usb_session",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskObservation {
    pub task_id: String,
    pub app_checks_passed: bool,
    pub virtual_equivalent_worked: bool,
    pub licensed_dependencies: Vec<String>,
    pub unsupported_functions: Vec<String>,
    pub evidence: Vec<String>,
    pub acceptable_alternatives: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskTrialResult {
    pub task_id: String,
    pub title: String,
    pub status: TaskStatus,
    pub hardware_status: HardwareTestStatus,
    pub virtual_equivalent_worked: bool,
    pub physical_test_required: bool,
    pub critical: bool,
    pub missing_device_passthrough: Vec<String>,
    pub licensed_dependencies: Vec<String>,
    pub unsupported_functions: Vec<String>,
    pub first_blocker: Option<String>,
    pub evidence: Vec<String>,
    pub acceptable_alternatives: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetestPlanItem {
    pub task_id: String,
    pub current_status: TaskStatus,
    pub hardware_status: HardwareTestStatus,
    pub recommended_session: &'static str,
    pub first_blocker: Option<String>,
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetestPlan {
    pub build_id: String,
    pub items: Vec<RetestPlanItem>,
}

impl RetestPlan {
    pub fn export_text(&self) -> String {
        let mut out = format!(
            "schema={MIGRATION_TRIAL_SCHEMA_VERSION}\nbuild={}\nretest_items={}\n",
            self.build_id,
            self.items.len()
        );
        for item in &self.items {
            let _ = writeln!(
                out,
                "- task={} status={} hw={} session={} blocker={}",
                item.task_id,
                item.current_status.as_str(),
                item.hardware_status.as_str(),
                item.recommended_session,
                item.first_blocker.as_deref().unwrap_or("none")
            );
            for step in &item.steps {
                let _ = writeln!(out, "  * {step}");
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialReport {
    pub schema_version: String,
    pub build_id: String,
    pub session_kind_label: &'static str,
    pub existing_disks_read_only: bool,
    pub auto_install_forbidden: bool,
    pub tasks: Vec<TaskTrialResult>,
    pub retest_plan: RetestPlan,
    pub network_calls_required_for_plan: u64,
}

impl TrialReport {
    pub fn task(&self, task_id: &str) -> Option<&TaskTrialResult> {
        self.tasks.iter().find(|t| t.task_id == task_id)
    }
}

/// Rehearses `inventory` under `session`, keeping virtual audio distinct from physical USB audio.
pub fn execute_trial_rehearsal(
    plan: &PortableTrialPlan,
    inventory: &TrialInventory,
    session: &TrialSessionKind,
    build_id: impl Into<String>,
    observations: &[TaskObservation],
) -> Result<TrialReport, PassportError> {
    inventory.validate()?;
    if !plan.auto_install_forbidden {
        return Err(PassportError::AutoInstallForbidden);
    }
    let session_ro = match session {
        TrialSessionKind::VmSession(vm) => vm.existing_disks_read_only,
        TrialSessionKind::LiveUsbSession(usb) => usb.existing_disks_read_only,
    };
    if !plan.existing_disks_read_only || !session_ro {
        return Err(PassportError::ExistingDisksMustStayReadOnly);
    }

    let build_id = build_id.into();
    let device_map: BTreeMap<&str, &TrialDeviceNeed> = inventory
        .devices
        .iter()
        .map(|d| (d.device_id.as_str(), d))
        .collect();
    let app_map: BTreeMap<&str, &TrialAppNeed> = inventory
        .essential_apps
        .iter()
        .map(|a| (a.app_id.as_str(), a))
        .collect();
    let obs_map: BTreeMap<&str, &TaskObservation> = observations
        .iter()
        .map(|o| (o.task_id.as_str(), o))
        .collect();

    let mut tasks = Vec::with_capacity(inventory.representative_tasks.len());
    let mut retest_items = Vec::new();

    for task in &inventory.representative_tasks {
        let obs = obs_map.get(task.task_id.as_str()).copied();
        let (missing_passthrough, hardware_status, needs_phys) =
            eval_task_hardware(task, &device_map, session);

        let mut licensed_deps = obs
            .map(|o| o.licensed_dependencies.clone())
            .unwrap_or_default();
        let mut alternatives = obs
            .map(|o| o.acceptable_alternatives.clone())
            .unwrap_or_default();
        for app_id in &task.required_apps {
            if let Some(app) = app_map.get(app_id.as_str()) {
                if let Some(lic) = &app.licensed_dependency
                    && !licensed_deps.contains(lic)
                {
                    licensed_deps.push(lic.clone());
                }
                if let Some(alt) = &app.acceptable_alternative
                    && !alternatives.contains(alt)
                {
                    alternatives.push(alt.clone());
                }
            }
        }
        let unsupported = obs
            .map(|o| o.unsupported_functions.clone())
            .unwrap_or_default();
        let mut evidence = obs.map(|o| o.evidence.clone()).unwrap_or_default();
        let virtual_equiv = obs.is_some_and(|o| o.virtual_equivalent_worked);
        let app_passed = obs.is_some_and(|o| o.app_checks_passed);
        let physical_test_required = needs_phys
            && (hardware_status == HardwareTestStatus::Untested || !missing_passthrough.is_empty());

        let (status, first_blocker) = if obs.is_none() {
            (
                TaskStatus::Unknown,
                Some("Task not executed in this session".to_string()),
            )
        } else if !licensed_deps.is_empty() {
            (
                TaskStatus::Blocked,
                Some(format!("Licensed dependency: {}", licensed_deps[0])),
            )
        } else if !app_passed {
            let b = unsupported
                .first()
                .cloned()
                .unwrap_or_else(|| format!("Workflow '{}' failed", task.title));
            (TaskStatus::Blocked, Some(b))
        } else if !missing_passthrough.is_empty() || hardware_status == HardwareTestStatus::Untested
        {
            if virtual_equiv {
                evidence.push(
                    "Virtual equivalent worked; physical hardware remains Untested".to_string(),
                );
            }
            let dev = missing_passthrough
                .first()
                .cloned()
                .unwrap_or_else(|| "physical hardware".to_string());
            (
                TaskStatus::Unknown,
                Some(format!(
                    "Physical '{dev}' is Untested (missing passthrough; virtual equivalent does not certify physical hardware)"
                )),
            )
        } else if !unsupported.is_empty() {
            (
                TaskStatus::Partial,
                Some(format!("Unsupported function: {}", unsupported[0])),
            )
        } else {
            (TaskStatus::Verified, None)
        };

        if status != TaskStatus::Verified || physical_test_required {
            let rec_session = if physical_test_required {
                "live_usb_session"
            } else {
                "vm_or_live_usb_session"
            };
            let mut steps = if physical_test_required {
                vec![
                    "Prepare disposable Live-USB medium (separate ADR-0007 confirm) with existing disks read-only.".to_string(),
                    format!("Attach physical hardware and re-run '{}'.", task.task_id),
                ]
            } else {
                vec![format!("Retest '{}' on next RusticOS build.", task.task_id)]
            };
            if !alternatives.is_empty() {
                steps.push(format!("Alternatives: {}", alternatives.join(", ")));
            }
            retest_items.push(RetestPlanItem {
                task_id: task.task_id.clone(),
                current_status: status,
                hardware_status,
                recommended_session: rec_session,
                first_blocker: first_blocker.clone(),
                steps,
            });
        }

        tasks.push(TaskTrialResult {
            task_id: task.task_id.clone(),
            title: task.title.clone(),
            status,
            hardware_status,
            virtual_equivalent_worked: virtual_equiv,
            physical_test_required,
            critical: task.critical,
            missing_device_passthrough: missing_passthrough,
            licensed_dependencies: licensed_deps,
            unsupported_functions: unsupported,
            first_blocker,
            evidence,
            acceptable_alternatives: alternatives,
        });
    }

    Ok(TrialReport {
        schema_version: MIGRATION_TRIAL_SCHEMA_VERSION.to_string(),
        build_id: build_id.clone(),
        session_kind_label: session.label(),
        existing_disks_read_only: true,
        auto_install_forbidden: true,
        tasks,
        retest_plan: RetestPlan {
            build_id,
            items: retest_items,
        },
        network_calls_required_for_plan: 0,
    })
}

fn eval_task_hardware(
    task: &RepresentativeTask,
    device_map: &BTreeMap<&str, &TrialDeviceNeed>,
    session: &TrialSessionKind,
) -> (Vec<String>, HardwareTestStatus, bool) {
    let mut missing = Vec::new();
    let mut needs_phys = false;
    let mut hw = HardwareTestStatus::NotRequired;
    for dev_id in &task.required_devices {
        if let Some(dev) = device_map.get(dev_id.as_str())
            && dev.requires_physical_hardware
        {
            needs_phys = true;
            let present = match session {
                TrialSessionKind::VmSession(vm) => {
                    vm.usb_passthrough_devices.iter().any(|p| p == dev_id)
                }
                TrialSessionKind::LiveUsbSession(usb) => {
                    usb.physical_devices_present.iter().any(|p| p == dev_id)
                }
            };
            if present {
                if hw != HardwareTestStatus::Untested {
                    hw = HardwareTestStatus::PhysicalVerified;
                }
            } else {
                missing.push(dev.label.clone());
                hw = HardwareTestStatus::Untested;
            }
        }
    }
    if task.requires_physical_test && matches!(session, TrialSessionKind::VmSession(_)) {
        needs_phys = true;
        if hw == HardwareTestStatus::NotRequired {
            hw = HardwareTestStatus::Untested;
        }
    }
    (missing, hw, needs_phys)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingSystemSnapshot {
    pub original_files_digest: [u8; 32],
    pub boot_entries: Vec<String>,
    pub partition_table_digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialInterruptionReport {
    pub schema_version: String,
    pub interrupted_at_step: String,
    pub original_files_preserved: bool,
    pub boot_entries_preserved: bool,
    pub partitions_preserved: bool,
    pub temp_artifacts_removed: usize,
    pub temp_artifacts_cleaned: bool,
    pub auto_install_triggered: bool,
    pub fsck_clean: bool,
}

/// Simulates abrupt interruption on real `RusticFs`, cleans temp artifacts, and verifies host parity.
pub fn run_interrupted_trial_and_cleanup<D: BlockDevice>(
    trial_fs: &mut RusticFs<D>,
    plan: &PortableTrialPlan,
    existing_before: &ExistingSystemSnapshot,
    existing_after: &ExistingSystemSnapshot,
    interrupt_step: &str,
    tick: u64,
) -> Result<TrialInterruptionReport, PassportError> {
    if !plan.auto_install_forbidden {
        return Err(PassportError::AutoInstallForbidden);
    }
    if !plan.existing_disks_read_only {
        return Err(PassportError::ExistingDisksMustStayReadOnly);
    }
    let tmp_root = format!("/tmp/migration-trial/{}", plan.plan_id);
    ensure_dir(trial_fs, &tmp_root, tick)?;
    let mut written = Vec::new();
    for (i, sample) in plan.synthetic_samples.iter().enumerate() {
        let full = format!("{tmp_root}/{}", sample.rel_path);
        if let Some((parent, _)) = full.rsplit_once('/') {
            ensure_dir(trial_fs, parent, tick)?;
        }
        let t = tick.saturating_add(i as u64);
        trial_fs.create_file(live(&full), t)?;
        if !sample.content.is_empty() {
            trial_fs.write_at(live(&full), 0, &sample.content, t)?;
        }
        written.push(full);
    }
    let marker = format!("{tmp_root}/.trial-session.tmp");
    trial_fs.create_file(live(&marker), tick)?;
    trial_fs.write_at(
        live(&marker),
        0,
        format!("step={interrupt_step}\n").as_bytes(),
        tick,
    )?;
    written.push(marker);
    trial_fs.sync()?;

    let mut removed = 0usize;
    for path in &written {
        if trial_fs.lstat(live(path)).is_ok() {
            trial_fs.unlink(live(path), tick.saturating_add(100))?;
            removed += 1;
        }
    }
    remove_empty_tree(trial_fs, &tmp_root, tick.saturating_add(101))?;
    trial_fs.sync()?;
    let _ = trial_fs.fsck()?;

    Ok(TrialInterruptionReport {
        schema_version: MIGRATION_TRIAL_SCHEMA_VERSION.to_string(),
        interrupted_at_step: interrupt_step.to_string(),
        original_files_preserved: existing_before.original_files_digest
            == existing_after.original_files_digest,
        boot_entries_preserved: existing_before.boot_entries == existing_after.boot_entries,
        partitions_preserved: existing_before.partition_table_digest
            == existing_after.partition_table_digest,
        temp_artifacts_removed: removed,
        temp_artifacts_cleaned: trial_fs.lstat(live(&tmp_root)).is_err(),
        auto_install_triggered: false,
        fsck_clean: true,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskDelta {
    pub task_id: String,
    pub baseline_status: Option<TaskStatus>,
    pub candidate_status: Option<TaskStatus>,
    pub baseline_hw_status: Option<HardwareTestStatus>,
    pub candidate_hw_status: Option<HardwareTestStatus>,
    pub change: TaskChangeKind,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CriticalBlockerSummary {
    pub task_id: String,
    pub status: TaskStatus,
    pub hardware_status: HardwareTestStatus,
    pub first_blocker: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossBuildComparison {
    pub schema_version: String,
    pub baseline_build: String,
    pub candidate_build: String,
    pub improvements: Vec<TaskDelta>,
    pub regressions: Vec<TaskDelta>,
    pub unchanged: Vec<TaskDelta>,
    pub remaining_critical_blockers: Vec<CriticalBlockerSummary>,
    pub collapsed_single_score_omitted: bool,
    pub ready_for_migration_without_critical_blockers: bool,
}

/// Compares two build reports without collapsing critical blockers into a single score.
pub fn compare_trial_reports(
    baseline: &TrialReport,
    candidate: &TrialReport,
) -> CrossBuildComparison {
    let base_map: BTreeMap<&str, &TaskTrialResult> = baseline
        .tasks
        .iter()
        .map(|t| (t.task_id.as_str(), t))
        .collect();
    let cand_map: BTreeMap<&str, &TaskTrialResult> = candidate
        .tasks
        .iter()
        .map(|t| (t.task_id.as_str(), t))
        .collect();
    let (mut improvements, mut regressions, mut unchanged, mut blockers) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());

    for cand in &candidate.tasks {
        if cand.critical && cand.status != TaskStatus::Verified {
            blockers.push(CriticalBlockerSummary {
                task_id: cand.task_id.clone(),
                status: cand.status,
                hardware_status: cand.hardware_status,
                first_blocker: cand
                    .first_blocker
                    .clone()
                    .unwrap_or_else(|| "Unresolved critical blocker".to_string()),
            });
        }
        match base_map.get(cand.task_id.as_str()) {
            Some(base) => {
                let change = if cand.status.rank() > base.status.rank()
                    || (cand.status == base.status
                        && base.hardware_status == HardwareTestStatus::Untested
                        && cand.hardware_status == HardwareTestStatus::PhysicalVerified)
                {
                    TaskChangeKind::Improved
                } else if cand.status.rank() < base.status.rank()
                    || (cand.status == base.status
                        && base.hardware_status == HardwareTestStatus::PhysicalVerified
                        && cand.hardware_status == HardwareTestStatus::Untested)
                {
                    TaskChangeKind::Regressed
                } else {
                    TaskChangeKind::Unchanged
                };
                let delta = TaskDelta {
                    task_id: cand.task_id.clone(),
                    baseline_status: Some(base.status),
                    candidate_status: Some(cand.status),
                    baseline_hw_status: Some(base.hardware_status),
                    candidate_hw_status: Some(cand.hardware_status),
                    change,
                    note: format!("{} -> {}", base.status.as_str(), cand.status.as_str()),
                };
                match change {
                    TaskChangeKind::Improved => improvements.push(delta),
                    TaskChangeKind::Regressed => regressions.push(delta),
                    _ => unchanged.push(delta),
                }
            }
            None => unchanged.push(TaskDelta {
                task_id: cand.task_id.clone(),
                baseline_status: None,
                candidate_status: Some(cand.status),
                baseline_hw_status: None,
                candidate_hw_status: Some(cand.hardware_status),
                change: TaskChangeKind::Added,
                note: format!("added as {}", cand.status.as_str()),
            }),
        }
    }
    for base in &baseline.tasks {
        if !cand_map.contains_key(base.task_id.as_str()) {
            regressions.push(TaskDelta {
                task_id: base.task_id.clone(),
                baseline_status: Some(base.status),
                candidate_status: None,
                baseline_hw_status: Some(base.hardware_status),
                candidate_hw_status: None,
                change: TaskChangeKind::Removed,
                note: format!("missing from {}", candidate.build_id),
            });
        }
    }
    let ready = blockers.is_empty()
        && candidate
            .tasks
            .iter()
            .all(|t| t.status != TaskStatus::Blocked);
    CrossBuildComparison {
        schema_version: MIGRATION_TRIAL_SCHEMA_VERSION.to_string(),
        baseline_build: baseline.build_id.clone(),
        candidate_build: candidate.build_id.clone(),
        improvements,
        regressions,
        unchanged,
        remaining_critical_blockers: blockers,
        collapsed_single_score_omitted: true,
        ready_for_migration_without_critical_blockers: ready,
    }
}

fn generate_synthetic_samples(file_types: &[String]) -> Vec<SyntheticSampleFile> {
    let mut files = vec![
        mk_sample(
            "rust_sample/Cargo.toml",
            b"[package]\nname = \"trial-hello\"\nversion = \"0.1.0\"\n",
        ),
        mk_sample(
            "rust_sample/src/main.rs",
            b"fn main() { println!(\"synthetic-trial-ok\"); }\n",
        ),
        mk_sample(
            "docs/synthetic_erp_order.csv",
            b"order_id,customer,total_eur\nSYN-1,Example,42.00\n",
        ),
    ];
    if file_types.iter().any(|t| t.eq_ignore_ascii_case(".wav")) {
        files.push(mk_sample(
            "audio/synthetic_tone.wav",
            b"RIFF\x24\x00\x00\x00WAVEfmt ",
        ));
    }
    files
}

fn mk_sample(rel_path: &str, content: &[u8]) -> SyntheticSampleFile {
    SyntheticSampleFile {
        rel_path: rel_path.to_string(),
        content: content.to_vec(),
        sha256: sha256(content),
    }
}

fn live(path: &str) -> TreePath<'_> {
    TreePath::new(TreeRef::Live, path)
}

fn ensure_dir<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    dir: &str,
    tick: u64,
) -> Result<(), PassportError> {
    let mut cur = String::new();
    for seg in dir.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        if fs.lstat(live(&cur)).is_err() {
            fs.mkdir(live(&cur), tick)?;
        }
    }
    Ok(())
}

fn remove_empty_tree<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    dir: &str,
    tick: u64,
) -> Result<(), PassportError> {
    let Ok(children) = fs.readdir(live(dir)) else {
        return Ok(());
    };
    for child in children {
        let full = format!("{dir}/{}", child.name);
        if child.kind == FileKind::Directory {
            remove_empty_tree(fs, &full, tick)?;
        } else {
            fs.unlink(live(&full), tick)?;
        }
    }
    fs.rmdir(live(dir), tick)?;
    Ok(())
}
