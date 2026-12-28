// SPDX-License-Identifier: Apache-2.0
//! Side-by-side `MultiverseInventory` comparison across isolated CoW trials and the live base
//! (`#302`), classifying files, settings, dependencies, service changes, and measured outcomes.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::is_hard_excluded_path;
use rustic_agent::mission::path_within_scope;
use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, BranchId, ChangeKind, FileKind, RusticFs, TreeRef};

use super::merge::{file_snapshot, is_path_exportable};
use super::{MULTIVERSE_SCHEMA_VERSION, MultiverseError, MultiverseManager, TrialKind, TrialState};

/// Domain category assigned to each compared workspace path in [`MultiverseInventory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChangeCategory {
    File,
    Setting,
    Dependency,
    Service,
}

impl ChangeCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Setting => "setting",
            Self::Dependency => "dependency",
            Self::Service => "service",
        }
    }

    /// Deterministically classifies a normalized workspace path into its inventory category.
    pub fn classify(norm_path: &str) -> Self {
        let lower = norm_path.to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(&lower);
        if file_name == "deps.toml"
            || file_name == "cargo.toml"
            || file_name == "cargo.lock"
            || file_name == "package.json"
            || file_name == "requirements.txt"
            || lower.contains("/deps/")
        {
            return Self::Dependency;
        }
        if lower.contains("/services/")
            || lower.starts_with("/etc/services")
            || file_name.ends_with(".service")
        {
            return Self::Service;
        }
        if lower.contains("/config/")
            || lower.starts_with("/etc/")
            || file_name.ends_with(".toml")
            || file_name.ends_with(".conf")
            || file_name.ends_with(".cfg")
            || file_name.ends_with(".ini")
            || file_name.ends_with(".json")
            || file_name.ends_with(".yaml")
            || file_name.ends_with(".yml")
        {
            return Self::Setting;
        }
        Self::File
    }
}

/// Measured verification or benchmark outcome recorded for one isolated trial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialMeasurement {
    pub check_name: String,
    pub passed: bool,
    pub metric_label: String,
    pub metric_value: u64,
    pub detail: String,
    pub recorded_tick: u64,
}

/// Per-trial summary row included in [`MultiverseInventory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialSummary {
    pub trial_id: u64,
    pub label: String,
    pub branch_id: BranchId,
    pub state: TrialState,
    pub trial_kind: TrialKind,
    pub own_bytes: u64,
    pub reclaimable_bytes: u64,
    pub changed_files: usize,
    pub setting_changes: usize,
    pub dependency_changes: usize,
    pub service_changes: usize,
    pub blocked_external_attempts: usize,
    pub outcomes: Vec<TrialMeasurement>,
}

/// One trial's state for a single compared path in [`TrialComparisonRow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialFileCell {
    pub trial_id: u64,
    pub label: String,
    pub change_kind: Option<ChangeKind>,
    pub digest: Option<[u8; 32]>,
    pub size: Option<u64>,
    pub conflicts_with_live: bool,
    pub exportable: bool,
}

/// Side-by-side comparison row for one path across the live base and all requested trials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialComparisonRow {
    pub path: String,
    pub category: ChangeCategory,
    pub live_digest: Option<[u8; 32]>,
    pub live_size: Option<u64>,
    pub live_changed_since_base: bool,
    pub per_trial: Vec<TrialFileCell>,
}

/// Structured side-by-side comparison across trials and live workspace (`#302`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiverseInventory {
    pub schema_version: String,
    pub scope: String,
    pub trials: Vec<TrialSummary>,
    pub rows: Vec<TrialComparisonRow>,
}

impl MultiverseInventory {
    /// Looks up a single path row in the inventory.
    pub fn row(&self, path: &str) -> Option<&TrialComparisonRow> {
        self.rows.iter().find(|r| r.path == path)
    }

    /// Renders a plain-language, secret-free side-by-side summary table.
    pub fn render_summary(&self) -> String {
        let mut out = format!(
            "schema={} scope={} trials={} compared_paths={}\n",
            self.schema_version,
            self.scope,
            self.trials.len(),
            self.rows.len()
        );
        for t in &self.trials {
            out.push_str(&format!(
                "trial={} label={} branch={} kind={} files={} settings={} deps={} services={} own_bytes={} blocked_ext={} outcomes={}\n",
                t.trial_id,
                t.label,
                t.branch_id,
                t.trial_kind.as_str(),
                t.changed_files,
                t.setting_changes,
                t.dependency_changes,
                t.service_changes,
                t.own_bytes,
                t.blocked_external_attempts,
                t.outcomes.len()
            ));
        }
        for row in &self.rows {
            out.push_str(&format!(
                "path={} cat={} live_changed={}",
                row.path,
                row.category.as_str(),
                row.live_changed_since_base
            ));
            for cell in &row.per_trial {
                let kind_str = match cell.change_kind {
                    Some(ChangeKind::Added) => "added",
                    Some(ChangeKind::Removed) => "removed",
                    Some(ChangeKind::Modified) => "modified",
                    Some(ChangeKind::Moved { .. }) => "moved",
                    None => "unchanged",
                };
                out.push_str(&format!(
                    " | {}:{} conflict={} exportable={}",
                    cell.label, kind_str, cell.conflicts_with_live, cell.exportable
                ));
            }
            out.push('\n');
        }
        out
    }
}

/// Builds a side-by-side [`MultiverseInventory`] comparing the requested active `trial_ids`
/// against each other and against the current live workspace on `fs`.
pub(crate) fn build_multiverse_inventory<D: BlockDevice>(
    manager: &MultiverseManager,
    fs: &RusticFs<D>,
    trial_ids: &[u64],
) -> Result<MultiverseInventory, MultiverseError> {
    if trial_ids.is_empty() {
        return Err(MultiverseError::InvalidSelection);
    }

    let mut entries = Vec::with_capacity(trial_ids.len());
    let mut common_scope: Option<String> = None;
    for &tid in trial_ids {
        let entry = manager
            .get_entry(tid)
            .ok_or(MultiverseError::TrialNotFound)?;
        if entry.manifest.state != TrialState::Active {
            return Err(MultiverseError::TrialNotActive);
        }
        if let Some(ref scope) = common_scope {
            if scope != &entry.manifest.scope {
                return Err(MultiverseError::ScopeMismatch);
            }
        } else {
            common_scope = Some(entry.manifest.scope.clone());
        }
        entries.push(entry);
    }
    let scope = common_scope.unwrap_or_default();

    let mut all_paths = BTreeSet::<String>::new();
    let mut trial_change_maps: Vec<BTreeMap<String, ChangeKind>> =
        Vec::with_capacity(entries.len());
    let mut summaries = Vec::with_capacity(entries.len());

    for entry in &entries {
        let branch_id = entry.manifest.branch_id;
        let changes = fs
            .branch_changes(branch_id)
            .map_err(MultiverseError::Filesystem)?;
        let usage = fs
            .branch_usage(branch_id)
            .map_err(MultiverseError::Filesystem)?;

        let mut map = BTreeMap::new();
        let mut changed_files = 0usize;
        let mut setting_changes = 0usize;
        let mut dependency_changes = 0usize;
        let mut service_changes = 0usize;

        for ch in &changes {
            if ch.file_kind != FileKind::File {
                continue;
            }
            if is_hard_excluded_path(&ch.path).is_some() || !path_within_scope(&ch.path, &scope) {
                continue;
            }
            all_paths.insert(ch.path.clone());
            map.insert(ch.path.clone(), ch.kind);
            match ChangeCategory::classify(&ch.path) {
                ChangeCategory::File => changed_files += 1,
                ChangeCategory::Setting => setting_changes += 1,
                ChangeCategory::Dependency => dependency_changes += 1,
                ChangeCategory::Service => service_changes += 1,
            }
        }

        // Also surface files modified concurrently on Live since this trial forked.
        for (base_path, base_gen) in &entry.manifest.base_revisions {
            if is_hard_excluded_path(base_path).is_some() {
                continue;
            }
            let live_snap = file_snapshot(fs, TreeRef::Live, base_path)?;
            let live_gen = live_snap.as_ref().map_or(0, |s| s.generation);
            if live_gen != *base_gen {
                all_paths.insert(base_path.clone());
            }
        }

        trial_change_maps.push(map);
        summaries.push(TrialSummary {
            trial_id: entry.manifest.trial_id,
            label: entry.manifest.label.clone(),
            branch_id,
            state: entry.manifest.state.clone(),
            trial_kind: entry.manifest.trial_kind,
            own_bytes: usage.own_blocks.saturating_mul(BLOCK_SIZE as u64),
            reclaimable_bytes: usage.reclaimable_blocks.saturating_mul(BLOCK_SIZE as u64),
            changed_files,
            setting_changes,
            dependency_changes,
            service_changes,
            blocked_external_attempts: entry.blocked_external_attempts.len(),
            outcomes: entry.measurements.clone(),
        });
    }

    let mut rows = Vec::with_capacity(all_paths.len());
    for path in all_paths {
        let live_snap = file_snapshot(fs, TreeRef::Live, &path)?;
        let live_digest = live_snap.as_ref().map(|s| s.sha256);
        let live_size = live_snap.as_ref().map(|s| s.size);

        let mut live_changed_since_base = false;
        let mut per_trial = Vec::with_capacity(entries.len());

        for (entry, change_map) in entries.iter().zip(trial_change_maps.iter()) {
            let branch_id = entry.manifest.branch_id;
            let base_snap = file_snapshot(fs, TreeRef::BranchBase(branch_id), &path)?;
            let trial_snap = file_snapshot(fs, TreeRef::Branch(branch_id), &path)?;
            let base_digest = base_snap.as_ref().map(|s| s.sha256);
            let trial_digest = trial_snap.as_ref().map(|s| s.sha256);

            let live_diverged = live_digest != base_digest;
            if live_diverged {
                live_changed_since_base = true;
            }
            let trial_changed = trial_digest != base_digest;
            let conflicts_with_live = trial_changed && live_diverged && live_digest != trial_digest;

            per_trial.push(TrialFileCell {
                trial_id: entry.manifest.trial_id,
                label: entry.manifest.label.clone(),
                change_kind: change_map.get(&path).copied(),
                digest: trial_digest,
                size: trial_snap.as_ref().map(|s| s.size),
                conflicts_with_live,
                exportable: is_path_exportable(&entry.manifest, &path),
            });
        }

        rows.push(TrialComparisonRow {
            category: ChangeCategory::classify(&path),
            path,
            live_digest,
            live_size,
            live_changed_since_base,
            per_trial,
        });
    }

    Ok(MultiverseInventory {
        schema_version: MULTIVERSE_SCHEMA_VERSION.to_string(),
        scope,
        trials: summaries,
        rows,
    })
}
