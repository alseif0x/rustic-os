// SPDX-License-Identifier: Apache-2.0
//! Per-process, per-mission, shared-page accounting and bounded emergency reserve pools (`#280`).
//!
//! Guarantees that shared read-only pages are never double-counted across processes, missions,
//! or repeated pressure cycles, and that cross-user page deduplication remains disabled.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::{RESOURCE_PRESSURE_SCHEMA_VERSION, ResourcePressureError, WorkloadClass};

/// Unique identifier for a shared physical page or read-only mapping extent.
pub type SharedPageId = u64;

/// Tracked read-only shared page entry with explicit security domain (`owner_uid`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedPageEntry {
    pub page_id: SharedPageId,
    pub size_bytes: u64,
    pub read_only: bool,
    /// `0` denotes signed immutable system text/rodata; non-zero denotes a concrete user domain.
    pub owner_uid: u32,
    pub holders: BTreeSet<u64>,
}

/// Exact physical shared-page tracker proving shared pages are never double-counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedPageTracker {
    pages: BTreeMap<SharedPageId, SharedPageEntry>,
    /// Always `false`: cross-user private/writable page deduplication is strictly disabled.
    cross_user_dedup_enabled: bool,
}

impl SharedPageTracker {
    pub const fn new() -> Self {
        Self {
            pages: BTreeMap::new(),
            cross_user_dedup_enabled: false,
        }
    }

    pub const fn cross_user_dedup_enabled(&self) -> bool {
        self.cross_user_dedup_enabled
    }

    /// Attaches `pid` (running under `requester_uid`) to a shared read-only page.
    ///
    /// - Re-attaching the same `(page_id, pid)` across repeated pressure cycles is idempotent.
    /// - Rejects non-read-only sharing or cross-user sharing between distinct non-root users
    ///   because `cross_user_dedup_enabled == false`.
    pub fn attach_read_only_page(
        &mut self,
        page_id: SharedPageId,
        size_bytes: u64,
        owner_uid: u32,
        requester_uid: u32,
        pid: u64,
        read_only: bool,
    ) -> Result<(), ResourcePressureError> {
        if size_bytes == 0 {
            return Err(ResourcePressureError::InvalidConfiguration(String::from(
                "shared page size_bytes must be > 0",
            )));
        }
        if !read_only {
            return Err(ResourcePressureError::CrossUserDedupForbidden {
                page_id,
                owner_uid,
                requester_uid,
            });
        }
        if let Some(existing) = self.pages.get_mut(&page_id) {
            if existing.size_bytes != size_bytes {
                return Err(ResourcePressureError::InvalidConfiguration(String::from(
                    "shared page size mismatch for existing page_id",
                )));
            }
            if existing.owner_uid != 0 && existing.owner_uid != requester_uid {
                return Err(ResourcePressureError::CrossUserDedupForbidden {
                    page_id,
                    owner_uid: existing.owner_uid,
                    requester_uid,
                });
            }
            existing.holders.insert(pid);
            return Ok(());
        }
        if owner_uid != 0 && owner_uid != requester_uid {
            return Err(ResourcePressureError::CrossUserDedupForbidden {
                page_id,
                owner_uid,
                requester_uid,
            });
        }
        let mut holders = BTreeSet::new();
        holders.insert(pid);
        self.pages.insert(
            page_id,
            SharedPageEntry {
                page_id,
                size_bytes,
                read_only: true,
                owner_uid,
                holders,
            },
        );
        Ok(())
    }

    /// Detaches `pid` from every shared page, automatically reclaiming entries with zero holders.
    pub fn detach_process(&mut self, pid: u64) -> u64 {
        let mut freed_physical = 0u64;
        let mut empty_ids = Vec::new();
        for (&page_id, entry) in &mut self.pages {
            if entry.holders.remove(&pid) && entry.holders.is_empty() {
                freed_physical = freed_physical.saturating_add(entry.size_bytes);
                empty_ids.push(page_id);
            }
        }
        for page_id in empty_ids {
            self.pages.remove(&page_id);
        }
        freed_physical
    }

    /// Exact physical bytes occupied by all shared pages (each unique page counted once).
    pub fn physical_shared_bytes(&self) -> u64 {
        self.pages.values().fold(0u64, |acc, entry| {
            if entry.holders.is_empty() {
                acc
            } else {
                acc.saturating_add(entry.size_bytes)
            }
        })
    }

    /// Naive logical sum across all holders (for demonstrating double-counting avoided).
    pub fn logical_shared_references_bytes(&self) -> u64 {
        self.pages.values().fold(0u64, |acc, entry| {
            acc.saturating_add(entry.size_bytes.saturating_mul(entry.holders.len() as u64))
        })
    }

    /// Total bytes of shared pages mapped by `pid` (RSS shared view).
    pub fn process_shared_mapped_bytes(&self, pid: u64) -> u64 {
        self.pages.values().fold(0u64, |acc, entry| {
            if entry.holders.contains(&pid) {
                acc.saturating_add(entry.size_bytes)
            } else {
                acc
            }
        })
    }

    /// Proportional Set Size (PSS) share of shared pages attributed to `pid`.
    pub fn process_shared_pss_bytes(&self, pid: u64) -> u64 {
        self.pages.values().fold(0u64, |acc, entry| {
            if entry.holders.contains(&pid) {
                let n = entry.holders.len().max(1) as u64;
                acc.saturating_add(entry.size_bytes / n)
            } else {
                acc
            }
        })
    }

    /// Unique physical shared bytes referenced by any process in `pids` (counted once per page).
    pub fn group_physical_shared_bytes(&self, pids: &BTreeSet<u64>) -> u64 {
        self.pages.values().fold(0u64, |acc, entry| {
            if entry.holders.iter().any(|h| pids.contains(h)) {
                acc.saturating_add(entry.size_bytes)
            } else {
                acc
            }
        })
    }

    pub fn unique_page_count(&self) -> usize {
        self.pages.len()
    }
}

/// Memory footprint and protection attributes of one tracked process/workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadMemoryUsage {
    pub pid: u64,
    pub name: String,
    pub uid: u32,
    pub mission_id: Option<String>,
    pub class: WorkloadClass,
    pub private_anon_bytes: u64,
    pub reclaimable_cache_bytes: u64,
    pub has_unsaved_draft: bool,
    pub draft_bytes: u64,
    pub draft_path: Option<String>,
    pub paused: bool,
    pub throttled_pct: u8,
}

impl WorkloadMemoryUsage {
    pub fn new(pid: u64, name: &str, uid: u32, class: WorkloadClass) -> Self {
        Self {
            pid,
            name: String::from(name),
            uid,
            mission_id: None,
            class,
            private_anon_bytes: 0,
            reclaimable_cache_bytes: 0,
            has_unsaved_draft: false,
            draft_bytes: 0,
            draft_path: None,
            paused: false,
            throttled_pct: 0,
        }
    }

    pub const fn total_private_bytes(&self) -> u64 {
        self.private_anon_bytes
            .saturating_add(self.reclaimable_cache_bytes)
    }
}

/// Four mandatory emergency reserve categories protected from general workload exhaustion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReserveBucket {
    Input,
    Supervisor,
    FilesystemMetadata,
    Recovery,
}

impl ReserveBucket {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Supervisor => "supervisor",
            Self::FilesystemMetadata => "filesystem_metadata",
            Self::Recovery => "recovery",
        }
    }

    pub const ALL: [Self; 4] = [
        Self::Input,
        Self::Supervisor,
        Self::FilesystemMetadata,
        Self::Recovery,
    ];
}

/// Configured bounded reserve sizes (in bytes) for each essential bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmergencyReserveConfig {
    pub input_bytes: u64,
    pub supervisor_bytes: u64,
    pub fs_metadata_bytes: u64,
    pub recovery_bytes: u64,
}

impl EmergencyReserveConfig {
    pub const fn total_bytes(self) -> u64 {
        self.input_bytes
            .saturating_add(self.supervisor_bytes)
            .saturating_add(self.fs_metadata_bytes)
            .saturating_add(self.recovery_bytes)
    }

    pub const fn capacity_for(self, bucket: ReserveBucket) -> u64 {
        match bucket {
            ReserveBucket::Input => self.input_bytes,
            ReserveBucket::Supervisor => self.supervisor_bytes,
            ReserveBucket::FilesystemMetadata => self.fs_metadata_bytes,
            ReserveBucket::Recovery => self.recovery_bytes,
        }
    }

    pub fn validate(self, total_ram_bytes: u64) -> Result<(), ResourcePressureError> {
        if self.input_bytes == 0
            || self.supervisor_bytes == 0
            || self.fs_metadata_bytes == 0
            || self.recovery_bytes == 0
        {
            return Err(ResourcePressureError::InvalidConfiguration(String::from(
                "all four emergency reserve buckets must be > 0",
            )));
        }
        let total = self.total_bytes();
        if total >= total_ram_bytes {
            return Err(ResourcePressureError::InvalidConfiguration(String::from(
                "emergency reserve must be strictly smaller than total RAM",
            )));
        }
        Ok(())
    }
}

impl Default for EmergencyReserveConfig {
    fn default() -> Self {
        Self {
            input_bytes: 4 * 1024 * 1024,
            supervisor_bytes: 8 * 1024 * 1024,
            fs_metadata_bytes: 8 * 1024 * 1024,
            recovery_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BucketState {
    capacity_bytes: u64,
    available_bytes: u64,
    in_use_bytes: u64,
    peak_in_use_bytes: u64,
    draws_total: u64,
}

/// Grant receipt returned when drawing from the bounded emergency reserve pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveGrant {
    pub bucket: ReserveBucket,
    pub granted_bytes: u64,
    pub remaining_bucket_bytes: u64,
    pub reason: String,
}

/// Outcome of replenishing emergency reserves after a pressure cycle subsides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveReplenishReport {
    pub replenish_cycle: u64,
    pub bytes_restored: u64,
    pub total_available_bytes: u64,
    pub total_capacity_bytes: u64,
    pub fully_replenished: bool,
}

/// Bounded emergency capacity pool for input, supervisor, filesystem metadata, and recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyReservePool {
    config: EmergencyReserveConfig,
    buckets: BTreeMap<ReserveBucket, BucketState>,
    replenish_cycles: u64,
}

impl EmergencyReservePool {
    pub fn new(config: EmergencyReserveConfig) -> Self {
        let mut buckets = BTreeMap::new();
        for bucket in ReserveBucket::ALL {
            let cap = config.capacity_for(bucket);
            buckets.insert(
                bucket,
                BucketState {
                    capacity_bytes: cap,
                    available_bytes: cap,
                    in_use_bytes: 0,
                    peak_in_use_bytes: 0,
                    draws_total: 0,
                },
            );
        }
        Self {
            config,
            buckets,
            replenish_cycles: 0,
        }
    }

    pub const fn config(&self) -> EmergencyReserveConfig {
        self.config
    }

    pub const fn total_capacity_bytes(&self) -> u64 {
        self.config.total_bytes()
    }

    pub fn total_available_bytes(&self) -> u64 {
        self.buckets
            .values()
            .fold(0u64, |acc, s| acc.saturating_add(s.available_bytes))
    }

    pub fn total_in_use_bytes(&self) -> u64 {
        self.buckets
            .values()
            .fold(0u64, |acc, s| acc.saturating_add(s.in_use_bytes))
    }

    pub fn available_for(&self, bucket: ReserveBucket) -> u64 {
        self.buckets
            .get(&bucket)
            .map_or(0, |state| state.available_bytes)
    }

    pub fn in_use_for(&self, bucket: ReserveBucket) -> u64 {
        self.buckets
            .get(&bucket)
            .map_or(0, |state| state.in_use_bytes)
    }

    pub fn is_fully_replenished(&self) -> bool {
        self.buckets
            .values()
            .all(|s| s.available_bytes == s.capacity_bytes && s.in_use_bytes == 0)
    }

    pub const fn replenish_cycles(&self) -> u64 {
        self.replenish_cycles
    }

    /// Draws `bytes` strictly from `bucket` for an authorized essential/recovery operation.
    pub fn draw(
        &mut self,
        bucket: ReserveBucket,
        bytes: u64,
        reason: &str,
    ) -> Result<ReserveGrant, ResourcePressureError> {
        let state = self.buckets.get_mut(&bucket).ok_or_else(|| {
            ResourcePressureError::InvalidConfiguration(String::from("missing reserve bucket"))
        })?;
        if bytes > state.available_bytes {
            return Err(ResourcePressureError::InsufficientEmergencyReserve {
                bucket,
                requested_bytes: bytes,
                available_bytes: state.available_bytes,
            });
        }
        state.available_bytes = state.available_bytes.saturating_sub(bytes);
        state.in_use_bytes = state.in_use_bytes.saturating_add(bytes);
        state.peak_in_use_bytes = state.peak_in_use_bytes.max(state.in_use_bytes);
        state.draws_total = state.draws_total.saturating_add(1);
        Ok(ReserveGrant {
            bucket,
            granted_bytes: bytes,
            remaining_bucket_bytes: state.available_bytes,
            reason: String::from(reason),
        })
    }

    /// Releases previously drawn bytes back from active emergency use (marking them ready to
    /// replenish into the reserve pool on the next replenishment pass or immediately if free).
    pub fn release_in_use(&mut self, bucket: ReserveBucket, bytes: u64) {
        if let Some(state) = self.buckets.get_mut(&bucket) {
            let released = bytes.min(state.in_use_bytes);
            state.in_use_bytes = state.in_use_bytes.saturating_sub(released);
        }
    }

    /// Replenishes depleted reserve buckets up to their bounded capacity using available free RAM.
    pub fn replenish(&mut self, available_free_ram_bytes: u64) -> ReserveReplenishReport {
        let mut budget = available_free_ram_bytes;
        let mut restored = 0u64;
        for bucket in ReserveBucket::ALL {
            if let Some(state) = self.buckets.get_mut(&bucket) {
                let target_avail = state.capacity_bytes.saturating_sub(state.in_use_bytes);
                let deficit = target_avail.saturating_sub(state.available_bytes);
                let add = deficit.min(budget);
                state.available_bytes = state.available_bytes.saturating_add(add);
                budget = budget.saturating_sub(add);
                restored = restored.saturating_add(add);
            }
        }
        self.replenish_cycles = self.replenish_cycles.saturating_add(1);
        ReserveReplenishReport {
            replenish_cycle: self.replenish_cycles,
            bytes_restored: restored,
            total_available_bytes: self.total_available_bytes(),
            total_capacity_bytes: self.total_capacity_bytes(),
            fully_replenished: self.is_fully_replenished(),
        }
    }
}

/// Per-process memory accounting view distinguishing private, cache, mapped-shared, and PSS bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessMemorySummary {
    pub pid: u64,
    pub name: String,
    pub mission_id: Option<String>,
    pub class: WorkloadClass,
    pub private_anon_bytes: u64,
    pub reclaimable_cache_bytes: u64,
    pub shared_mapped_bytes: u64,
    pub shared_pss_bytes: u64,
    pub has_unsaved_draft: bool,
    pub paused: bool,
    pub throttled_pct: u8,
}

/// Complete physical memory accounting snapshot with zero double-counting of shared pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryAccountingSnapshot {
    pub schema: &'static str,
    pub total_ram_bytes: u64,
    pub emergency_reserve_capacity_bytes: u64,
    pub emergency_reserve_available_bytes: u64,
    pub emergency_reserve_in_use_bytes: u64,
    pub general_pool_capacity_bytes: u64,
    pub private_anon_bytes: u64,
    pub reclaimable_cache_bytes: u64,
    pub shared_physical_bytes: u64,
    pub shared_logical_sum_bytes: u64,
    pub double_count_avoided_bytes: u64,
    pub total_physical_used_bytes: u64,
    pub general_free_bytes: u64,
    pub general_used_pct: u8,
    pub cross_user_dedup_enabled: bool,
    pub per_process: BTreeMap<u64, ProcessMemorySummary>,
    pub per_mission_physical_bytes: BTreeMap<String, u64>,
    pub pressure_cycles_completed: u64,
}

/// Builds an exact physical memory snapshot from current workloads, shared pages, and reserves.
pub(crate) fn build_accounting_snapshot(
    total_ram_bytes: u64,
    workloads: &BTreeMap<u64, WorkloadMemoryUsage>,
    shared_pages: &SharedPageTracker,
    reserves: &EmergencyReservePool,
    pressure_cycles_completed: u64,
) -> MemoryAccountingSnapshot {
    let mut private_anon_bytes = 0u64;
    let mut reclaimable_cache_bytes = 0u64;
    let mut per_process = BTreeMap::new();
    let mut mission_pids: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    let mut mission_private: BTreeMap<String, u64> = BTreeMap::new();

    for (&pid, w) in workloads {
        private_anon_bytes = private_anon_bytes.saturating_add(w.private_anon_bytes);
        reclaimable_cache_bytes = reclaimable_cache_bytes.saturating_add(w.reclaimable_cache_bytes);
        let shared_mapped = shared_pages.process_shared_mapped_bytes(pid);
        let shared_pss = shared_pages.process_shared_pss_bytes(pid);
        per_process.insert(
            pid,
            ProcessMemorySummary {
                pid,
                name: w.name.clone(),
                mission_id: w.mission_id.clone(),
                class: w.class,
                private_anon_bytes: w.private_anon_bytes,
                reclaimable_cache_bytes: w.reclaimable_cache_bytes,
                shared_mapped_bytes: shared_mapped,
                shared_pss_bytes: shared_pss,
                has_unsaved_draft: w.has_unsaved_draft,
                paused: w.paused,
                throttled_pct: w.throttled_pct,
            },
        );
        if let Some(mid) = &w.mission_id {
            mission_pids.entry(mid.clone()).or_default().insert(pid);
            let entry = mission_private.entry(mid.clone()).or_insert(0);
            *entry = entry.saturating_add(w.total_private_bytes());
        }
    }

    let mut per_mission_physical_bytes = BTreeMap::new();
    for (mid, pids) in &mission_pids {
        let priv_b = mission_private.get(mid).copied().unwrap_or(0);
        let shared_b = shared_pages.group_physical_shared_bytes(pids);
        per_mission_physical_bytes.insert(mid.clone(), priv_b.saturating_add(shared_b));
    }

    let shared_physical_bytes = shared_pages.physical_shared_bytes();
    let shared_logical_sum_bytes = shared_pages.logical_shared_references_bytes();
    let double_count_avoided_bytes = shared_logical_sum_bytes.saturating_sub(shared_physical_bytes);

    let reserve_cap = reserves.total_capacity_bytes();
    let reserve_avail = reserves.total_available_bytes();
    let reserve_in_use = reserves.total_in_use_bytes();
    let general_pool_capacity_bytes = total_ram_bytes.saturating_sub(reserve_cap);

    let workload_physical = private_anon_bytes
        .saturating_add(reclaimable_cache_bytes)
        .saturating_add(shared_physical_bytes);
    let total_physical_used_bytes = workload_physical.saturating_add(reserve_in_use);
    let general_free_bytes = general_pool_capacity_bytes.saturating_sub(workload_physical);
    let general_used_pct = if general_pool_capacity_bytes == 0 {
        100
    } else {
        let pct = workload_physical
            .saturating_mul(100)
            .checked_div(general_pool_capacity_bytes)
            .unwrap_or(100);
        pct.min(100) as u8
    };

    MemoryAccountingSnapshot {
        schema: RESOURCE_PRESSURE_SCHEMA_VERSION,
        total_ram_bytes,
        emergency_reserve_capacity_bytes: reserve_cap,
        emergency_reserve_available_bytes: reserve_avail,
        emergency_reserve_in_use_bytes: reserve_in_use,
        general_pool_capacity_bytes,
        private_anon_bytes,
        reclaimable_cache_bytes,
        shared_physical_bytes,
        shared_logical_sum_bytes,
        double_count_avoided_bytes,
        total_physical_used_bytes,
        general_free_bytes,
        general_used_pct,
        cross_user_dedup_enabled: shared_pages.cross_user_dedup_enabled(),
        per_process,
        per_mission_physical_bytes,
        pressure_cycles_completed,
    }
}
