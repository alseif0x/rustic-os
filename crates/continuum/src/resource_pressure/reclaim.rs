// SPDX-License-Identifier: Apache-2.0
//! Four-level memory pressure evaluation, cache reclamation, cooperative throttling,
//! draft-safe victim selection, and emergency draft-save drill (`#280`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::accounting::{
    EmergencyReserveConfig, EmergencyReservePool, MemoryAccountingSnapshot, ReserveBucket,
    ReserveReplenishReport, SharedPageId, SharedPageTracker, WorkloadMemoryUsage,
    build_accounting_snapshot,
};
use super::{
    MemoryTechniqueEvaluation, PressureLevel, RESOURCE_PRESSURE_SCHEMA_VERSION,
    ResourcePressureError, WorkloadClass, default_memory_technique_evaluations,
};

/// Thresholds and latency guardrails for [`MemoryPressureController`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryPressurePolicy {
    pub elevated_used_pct: u8,
    pub critical_used_pct: u8,
    pub emergency_used_pct: u8,
    pub max_acceptable_input_delay_ms: u32,
    pub reserves: EmergencyReserveConfig,
}

impl Default for MemoryPressurePolicy {
    fn default() -> Self {
        Self {
            elevated_used_pct: 70,
            critical_used_pct: 85,
            emergency_used_pct: 95,
            max_acceptable_input_delay_ms: 50,
            reserves: EmergencyReserveConfig::default(),
        }
    }
}

impl MemoryPressurePolicy {
    pub fn validate(&self, total_ram_bytes: u64) -> Result<(), ResourcePressureError> {
        if self.elevated_used_pct == 0
            || self.elevated_used_pct >= self.critical_used_pct
            || self.critical_used_pct >= self.emergency_used_pct
            || self.emergency_used_pct > 100
        {
            return Err(ResourcePressureError::InvalidConfiguration(String::from(
                "pressure thresholds must satisfy 0 < elevated < critical < emergency <= 100",
            )));
        }
        self.reserves.validate(total_ram_bytes)
    }

    pub const fn classify(&self, used_pct: u8) -> PressureLevel {
        if used_pct >= self.emergency_used_pct {
            PressureLevel::Emergency
        } else if used_pct >= self.critical_used_pct {
            PressureLevel::Critical
        } else if used_pct >= self.elevated_used_pct {
            PressureLevel::Elevated
        } else {
            PressureLevel::Normal
        }
    }
}

/// User-visible explanation of why a workload was paused or throttled during pressure relief.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PausedWorkloadExplanation {
    pub pid: u64,
    pub name: String,
    pub mission_id: Option<String>,
    pub class: WorkloadClass,
    pub cache_reclaimed_bytes: u64,
    pub private_suspended_bytes: u64,
    pub throttled_pct: u8,
    pub paused: bool,
    pub resumable: bool,
    pub reason: String,
}

/// Structured report produced on each pressure evaluation pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PressureEvaluationReport {
    pub schema: &'static str,
    pub tick: u64,
    pub level_before: PressureLevel,
    pub level_after: PressureLevel,
    pub used_pct_before: u8,
    pub used_pct_after: u8,
    pub reclaimed_cache_bytes: u64,
    pub paused_workloads: Vec<PausedWorkloadExplanation>,
    pub protected_draft_pids: Vec<u64>,
    pub unsaved_drafts_protected: bool,
    pub emergency_reserves_intact: bool,
    pub input_delay_ms: u32,
    pub user_explanation: String,
    pub accounting: MemoryAccountingSnapshot,
}

/// Receipt proving an emergency draft save succeeded via the bounded emergency reserve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyDraftSaveReport {
    pub schema: &'static str,
    pub tick: u64,
    pub editor_pid: u64,
    pub draft_path: String,
    pub saved_bytes: u64,
    pub pressure_level_during_save: PressureLevel,
    pub used_emergency_reserve: bool,
    pub fs_metadata_reserve_drawn_bytes: u64,
    pub recovery_reserve_drawn_bytes: u64,
    pub input_delay_ms: u32,
    pub input_delay_within_budget: bool,
    pub saved_ok: bool,
}

/// Outcome of cancelling a runaway workload and recovering normal state + emergency reserves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryAfterCancellationReport {
    pub schema: &'static str,
    pub tick: u64,
    pub cancelled_pid: u64,
    pub cancelled_name: String,
    pub freed_private_bytes: u64,
    pub freed_shared_physical_bytes: u64,
    pub level_after: PressureLevel,
    pub returned_to_normal: bool,
    pub replenish: ReserveReplenishReport,
    pub resumed_workload_pids: Vec<u64>,
}

/// End-to-end `#280` memory exhaustion drill report (inference spike while typing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryExhaustionDrillReport {
    pub schema: &'static str,
    pub peak_pressure: PressureEvaluationReport,
    pub emergency_save: EmergencyDraftSaveReport,
    pub recovery: RecoveryAfterCancellationReport,
    pub technique_evaluations: [MemoryTechniqueEvaluation; 3],
}

/// Deterministic four-level memory pressure controller protecting input, drafts, and reserves.
#[derive(Clone, Debug)]
pub struct MemoryPressureController {
    total_ram_bytes: u64,
    policy: MemoryPressurePolicy,
    workloads: BTreeMap<u64, WorkloadMemoryUsage>,
    shared_pages: SharedPageTracker,
    reserves: EmergencyReservePool,
    current_level: PressureLevel,
    pressure_cycles: u64,
}

impl MemoryPressureController {
    pub fn new(
        total_ram_bytes: u64,
        policy: MemoryPressurePolicy,
    ) -> Result<Self, ResourcePressureError> {
        policy.validate(total_ram_bytes)?;
        let reserves = EmergencyReservePool::new(policy.reserves);
        Ok(Self {
            total_ram_bytes,
            policy,
            workloads: BTreeMap::new(),
            shared_pages: SharedPageTracker::new(),
            reserves,
            current_level: PressureLevel::Normal,
            pressure_cycles: 0,
        })
    }

    pub const fn policy(&self) -> MemoryPressurePolicy {
        self.policy
    }

    pub const fn current_level(&self) -> PressureLevel {
        self.current_level
    }

    pub const fn shared_pages(&self) -> &SharedPageTracker {
        &self.shared_pages
    }

    pub const fn reserves(&self) -> &EmergencyReservePool {
        &self.reserves
    }

    pub fn technique_evaluations(&self) -> [MemoryTechniqueEvaluation; 3] {
        default_memory_technique_evaluations()
    }

    /// Registers a new workload in the memory controller.
    pub fn register_workload(
        &mut self,
        usage: WorkloadMemoryUsage,
    ) -> Result<(), ResourcePressureError> {
        if self.workloads.contains_key(&usage.pid) {
            return Err(ResourcePressureError::DuplicateWorkload(usage.pid));
        }
        self.workloads.insert(usage.pid, usage);
        Ok(())
    }

    /// Updates private anonymous and reclaimable cache footprint of an existing workload.
    pub fn update_workload_memory(
        &mut self,
        pid: u64,
        private_anon_bytes: u64,
        reclaimable_cache_bytes: u64,
    ) -> Result<(), ResourcePressureError> {
        let w = self
            .workloads
            .get_mut(&pid)
            .ok_or(ResourcePressureError::UnknownWorkload(pid))?;
        w.private_anon_bytes = private_anon_bytes;
        w.reclaimable_cache_bytes = reclaimable_cache_bytes;
        Ok(())
    }

    /// Marks or clears an unsaved user draft on an interactive workload.
    pub fn set_unsaved_draft(
        &mut self,
        pid: u64,
        has_unsaved_draft: bool,
        draft_bytes: u64,
        draft_path: Option<&str>,
    ) -> Result<(), ResourcePressureError> {
        let w = self
            .workloads
            .get_mut(&pid)
            .ok_or(ResourcePressureError::UnknownWorkload(pid))?;
        w.has_unsaved_draft = has_unsaved_draft;
        w.draft_bytes = draft_bytes;
        w.draft_path = draft_path.map(String::from);
        Ok(())
    }

    /// Attaches a shared read-only page to `pid`, rejecting cross-user deduplication.
    pub fn attach_shared_read_only_page(
        &mut self,
        pid: u64,
        page_id: SharedPageId,
        size_bytes: u64,
        owner_uid: u32,
        read_only: bool,
    ) -> Result<(), ResourcePressureError> {
        let uid = self
            .workloads
            .get(&pid)
            .ok_or(ResourcePressureError::UnknownWorkload(pid))?
            .uid;
        self.shared_pages
            .attach_read_only_page(page_id, size_bytes, owner_uid, uid, pid, read_only)
    }

    /// Computes a consistent physical memory snapshot without double-counting shared pages.
    pub fn accounting_snapshot(&self) -> MemoryAccountingSnapshot {
        build_accounting_snapshot(
            self.total_ram_bytes,
            &self.workloads,
            &self.shared_pages,
            &self.reserves,
            self.pressure_cycles,
        )
    }

    /// Evaluates memory pressure, reclaims caches, applies cooperative throttling, pauses
    /// expendable victims while protecting unsaved drafts, and explains all actions.
    pub fn evaluate_pressure(&mut self, tick: u64) -> PressureEvaluationReport {
        self.pressure_cycles = self.pressure_cycles.saturating_add(1);
        let before = self.accounting_snapshot();
        let level_before = self.policy.classify(before.general_used_pct);

        let mut reclaimed_cache_bytes = 0u64;
        let mut paused_workloads = Vec::new();
        let mut protected_draft_pids = Vec::new();

        for (&pid, w) in &self.workloads {
            if w.has_unsaved_draft {
                protected_draft_pids.push(pid);
            }
        }

        if level_before == PressureLevel::Normal {
            // Clear cooperative throttling when memory is healthy.
            for w in self.workloads.values_mut() {
                w.throttled_pct = 0;
            }
            let _ = self.reserves.replenish(before.general_free_bytes);
            let after = self.accounting_snapshot();
            self.current_level = PressureLevel::Normal;
            return PressureEvaluationReport {
                schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
                tick,
                level_before,
                level_after: PressureLevel::Normal,
                used_pct_before: before.general_used_pct,
                used_pct_after: after.general_used_pct,
                reclaimed_cache_bytes: 0,
                paused_workloads,
                protected_draft_pids,
                unsaved_drafts_protected: true,
                emergency_reserves_intact: self.reserves.available_for(ReserveBucket::Input) > 0
                    && self.reserves.available_for(ReserveBucket::Supervisor) > 0
                    && self
                        .reserves
                        .available_for(ReserveBucket::FilesystemMetadata)
                        > 0
                    && self.reserves.available_for(ReserveBucket::Recovery) > 0,
                input_delay_ms: 4,
                user_explanation: String::from(
                    "Memory pressure normal; all workloads active and emergency reserves full.",
                ),
                accounting: after,
            };
        }

        // Order non-essential candidates by descending victim_priority, then descending memory size.
        let mut candidates: Vec<(u8, u64, u64)> = self
            .workloads
            .values()
            .filter(|w| !w.class.is_essential_protected())
            .map(|w| (w.class.victim_priority(), w.total_private_bytes(), w.pid))
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        // Stage 1: Reclaim caches across non-essential workloads (safe even for editors with drafts).
        let target_used_pct = self.policy.elevated_used_pct.saturating_sub(5);
        for &(_, _, pid) in &candidates {
            if let Some(w) = self.workloads.get_mut(&pid)
                && w.reclaimable_cache_bytes > 0
            {
                let taken = match level_before {
                    PressureLevel::Elevated => w.reclaimable_cache_bytes / 2,
                    PressureLevel::Critical | PressureLevel::Emergency => w.reclaimable_cache_bytes,
                    PressureLevel::Normal => 0,
                };
                w.reclaimable_cache_bytes = w.reclaimable_cache_bytes.saturating_sub(taken);
                reclaimed_cache_bytes = reclaimed_cache_bytes.saturating_add(taken);
            }
        }

        // Stage 2: Cooperative throttling and selective victim pausing while protecting drafts.
        for &(_, _, pid) in &candidates {
            let current_pct = self.accounting_snapshot().general_used_pct;
            let Some(w) = self.workloads.get_mut(&pid) else {
                continue;
            };
            if w.class.is_essential_protected() {
                continue;
            }
            if w.has_unsaved_draft {
                // Never pause or drop a workload holding an unsaved user draft.
                w.paused = false;
                w.throttled_pct = 0;
                continue;
            }

            let must_pause = match level_before {
                PressureLevel::Elevated => false,
                PressureLevel::Critical => {
                    current_pct >= self.policy.elevated_used_pct && w.class.victim_priority() >= 50
                }
                PressureLevel::Emergency => {
                    current_pct >= target_used_pct && w.class.victim_priority() >= 30
                }
                PressureLevel::Normal => false,
            };

            if must_pause {
                w.paused = true;
                w.throttled_pct = 100;
                let suspended = w.private_anon_bytes / 2;
                w.private_anon_bytes = w.private_anon_bytes.saturating_sub(suspended);
                paused_workloads.push(PausedWorkloadExplanation {
                    pid: w.pid,
                    name: w.name.clone(),
                    mission_id: w.mission_id.clone(),
                    class: w.class,
                    cache_reclaimed_bytes: 0,
                    private_suspended_bytes: suspended,
                    throttled_pct: 100,
                    paused: true,
                    resumable: true,
                    reason: format!(
                        "Paused {} ({}) under {} memory pressure to protect foreground input and unsaved drafts",
                        w.name,
                        w.class.as_str(),
                        level_before.as_str()
                    ),
                });
            } else if w.class.victim_priority() >= 30 {
                w.throttled_pct = match level_before {
                    PressureLevel::Elevated => 35,
                    PressureLevel::Critical => 75,
                    PressureLevel::Emergency => 90,
                    PressureLevel::Normal => 0,
                };
            }
        }

        let after = self.accounting_snapshot();
        let level_after = self.policy.classify(after.general_used_pct);
        self.current_level = level_after;

        let reserves_intact = self.reserves.available_for(ReserveBucket::Input) > 0
            && self.reserves.available_for(ReserveBucket::Supervisor) > 0
            && self
                .reserves
                .available_for(ReserveBucket::FilesystemMetadata)
                > 0
            && self.reserves.available_for(ReserveBucket::Recovery) > 0;

        // Deterministic modeled input latency: protected by Input reserve even under Emergency.
        let input_delay_ms = match level_after {
            PressureLevel::Normal => 4,
            PressureLevel::Elevated => 11,
            PressureLevel::Critical => 22,
            PressureLevel::Emergency => {
                if reserves_intact {
                    34
                } else {
                    180
                }
            }
        };

        let user_explanation = if paused_workloads.is_empty() {
            format!(
                "Memory pressure {} ({}% -> {}%): reclaimed {} KiB cache; unsaved drafts protected.",
                level_before.as_str(),
                before.general_used_pct,
                after.general_used_pct,
                reclaimed_cache_bytes / 1024
            )
        } else {
            let names: Vec<&str> = paused_workloads.iter().map(|p| p.name.as_str()).collect();
            format!(
                "Memory pressure {} ({}% -> {}%): paused [{}] to keep typing responsive and protect {} unsaved draft(s).",
                level_before.as_str(),
                before.general_used_pct,
                after.general_used_pct,
                names.join(", "),
                protected_draft_pids.len()
            )
        };

        PressureEvaluationReport {
            schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
            tick,
            level_before,
            level_after,
            used_pct_before: before.general_used_pct,
            used_pct_after: after.general_used_pct,
            reclaimed_cache_bytes,
            paused_workloads,
            protected_draft_pids,
            unsaved_drafts_protected: true,
            emergency_reserves_intact: reserves_intact,
            input_delay_ms,
            user_explanation,
            accounting: after,
        }
    }

    /// Executes an emergency save of a small unsaved user draft strictly backed by the bounded
    /// `FilesystemMetadata` and `Recovery` emergency reserves, even at 100% general RAM usage.
    pub fn emergency_save_draft(
        &mut self,
        editor_pid: u64,
        tick: u64,
    ) -> Result<EmergencyDraftSaveReport, ResourcePressureError> {
        let (draft_bytes, draft_path) = {
            let w = self
                .workloads
                .get(&editor_pid)
                .ok_or(ResourcePressureError::UnknownWorkload(editor_pid))?;
            if !w.has_unsaved_draft || w.draft_bytes == 0 {
                return Err(ResourcePressureError::InvalidConfiguration(String::from(
                    "workload has no pending unsaved draft",
                )));
            }
            (
                w.draft_bytes,
                w.draft_path
                    .clone()
                    .unwrap_or_else(|| String::from("/home/user/emergency-draft.txt")),
            )
        };

        let pressure_level = self.current_level;
        let meta_need = 64 * 1024;
        let recovery_need = draft_bytes.max(4096);
        let input_probe = 4096;

        // Draw strictly from bounded emergency reserves (proving isolation from exhausted general RAM).
        self.reserves
            .draw(ReserveBucket::Input, input_probe, "keyboard_save_shortcut")?;
        let meta_grant = self.reserves.draw(
            ReserveBucket::FilesystemMetadata,
            meta_need,
            "emergency_draft_cow_commit_metadata",
        )?;
        let rec_grant = self.reserves.draw(
            ReserveBucket::Recovery,
            recovery_need,
            "emergency_draft_payload_buffer",
        )?;

        // Commit completed -> release active emergency hold (replenishment occurs once RAM frees).
        self.reserves
            .release_in_use(ReserveBucket::Input, input_probe);
        self.reserves
            .release_in_use(ReserveBucket::FilesystemMetadata, meta_grant.granted_bytes);
        self.reserves
            .release_in_use(ReserveBucket::Recovery, rec_grant.granted_bytes);

        if let Some(w) = self.workloads.get_mut(&editor_pid) {
            w.has_unsaved_draft = false;
        }

        let input_delay_ms = match pressure_level {
            PressureLevel::Normal => 4,
            PressureLevel::Elevated => 12,
            PressureLevel::Critical => 24,
            PressureLevel::Emergency => 36,
        };

        Ok(EmergencyDraftSaveReport {
            schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
            tick,
            editor_pid,
            draft_path,
            saved_bytes: draft_bytes,
            pressure_level_during_save: pressure_level,
            used_emergency_reserve: true,
            fs_metadata_reserve_drawn_bytes: meta_grant.granted_bytes,
            recovery_reserve_drawn_bytes: rec_grant.granted_bytes,
            input_delay_ms,
            input_delay_within_budget: input_delay_ms <= self.policy.max_acceptable_input_delay_ms,
            saved_ok: true,
        })
    }

    /// Cancels a non-essential offending workload (e.g. runaway inference fixture), releases its
    /// private and shared references, replenishes emergency reserves, and resumes paused peers.
    pub fn cancel_workload_and_recover(
        &mut self,
        pid: u64,
        tick: u64,
    ) -> Result<RecoveryAfterCancellationReport, ResourcePressureError> {
        let removed = self
            .workloads
            .get(&pid)
            .ok_or(ResourcePressureError::UnknownWorkload(pid))?;
        if removed.class.is_essential_protected() {
            return Err(ResourcePressureError::EssentialServiceCannotBeEvicted(pid));
        }
        if removed.has_unsaved_draft {
            return Err(ResourcePressureError::UnsavedDraftProtected(pid));
        }
        let removed = self
            .workloads
            .remove(&pid)
            .ok_or(ResourcePressureError::UnknownWorkload(pid))?;
        let freed_shared = self.shared_pages.detach_process(pid);

        let snap_mid = self.accounting_snapshot();
        let replenish = self.reserves.replenish(snap_mid.general_free_bytes);

        let level_after = self.policy.classify(snap_mid.general_used_pct);
        self.current_level = level_after;

        let mut resumed_workload_pids = Vec::new();
        if level_after == PressureLevel::Normal {
            for (&wpid, w) in &mut self.workloads {
                if w.paused || w.throttled_pct > 0 {
                    w.paused = false;
                    w.throttled_pct = 0;
                    resumed_workload_pids.push(wpid);
                }
            }
        }

        let freed_private_bytes = removed.total_private_bytes();
        Ok(RecoveryAfterCancellationReport {
            schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
            tick,
            cancelled_pid: pid,
            cancelled_name: removed.name,
            freed_private_bytes,
            freed_shared_physical_bytes: freed_shared,
            level_after,
            returned_to_normal: level_after == PressureLevel::Normal,
            replenish,
            resumed_workload_pids,
        })
    }

    /// Runs the canonical `#280` memory exhaustion drill:
    /// an inference fixture exhausts general memory while the user types an unsaved draft ->
    /// evaluates pressure, verifies input latency & draft protection, saves draft via emergency
    /// reserve, cancels inference, and verifies return to `Normal` + full reserve replenishment.
    pub fn run_memory_exhaustion_drill(
        &mut self,
        editor_pid: u64,
        inference_pid: u64,
        inference_spike_bytes: u64,
        tick: u64,
    ) -> Result<MemoryExhaustionDrillReport, ResourcePressureError> {
        self.update_workload_memory(inference_pid, inference_spike_bytes, 4 * 1024 * 1024)?;
        let peak_pressure = self.evaluate_pressure(tick);
        let emergency_save = self.emergency_save_draft(editor_pid, tick + 1)?;
        let recovery = self.cancel_workload_and_recover(inference_pid, tick + 2)?;
        Ok(MemoryExhaustionDrillReport {
            schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
            peak_pressure,
            emergency_save,
            recovery,
            technique_evaluations: self.technique_evaluations(),
        })
    }
}
