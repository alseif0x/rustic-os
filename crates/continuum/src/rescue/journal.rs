// SPDX-License-Identifier: Apache-2.0
//! Bounded serializable [`RescueJournal`] surviving interrupted rescue operations and USB
//! restarts, enabling safe retry or clean rollback (`#282`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rusticfs::{BlockDevice, RusticFs};

use super::repair_plan::{RescueInterruptPoint, RescueRepairPlan};
use super::repair_plan::{RescueOperationKind, RescueOperationPayload, execute_rescue_plan};
use super::{RESCUE_SCHEMA_VERSION, RescueError, RescueSession};

/// Maximum entries retained in a bounded [`RescueJournal`].
pub const MAX_RESCUE_JOURNAL_ENTRIES: usize = 64;

/// Lifecycle phase of a rescue operation recorded in [`RescueJournal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RescueJournalPhase {
    Prepared,
    SnapshotCreated,
    Applying,
    Verifying,
    Committed,
    RolledBack,
    Interrupted,
}

impl RescueJournalPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::SnapshotCreated => "snapshot_created",
            Self::Applying => "applying",
            Self::Verifying => "verifying",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::Interrupted => "interrupted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "prepared" => Some(Self::Prepared),
            "snapshot_created" => Some(Self::SnapshotCreated),
            "applying" => Some(Self::Applying),
            "verifying" => Some(Self::Verifying),
            "committed" => Some(Self::Committed),
            "rolled_back" => Some(Self::RolledBack),
            "interrupted" => Some(Self::Interrupted),
            _ => None,
        }
    }

    pub const fn is_incomplete(self) -> bool {
        matches!(
            self,
            Self::Prepared
                | Self::SnapshotCreated
                | Self::Applying
                | Self::Verifying
                | Self::Interrupted
        )
    }
}

/// Single bounded journal record persisted to rescue media across USB restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueJournalEntry {
    pub op_id: u64,
    pub disk_id: String,
    pub operation: RescueOperationKind,
    pub phase: RescueJournalPhase,
    pub snapshot_name: String,
    pub tick: u64,
    pub detail: String,
}

/// Bounded append-only rescue journal surviving interrupted repairs and USB restarts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RescueJournal {
    entries: Vec<RescueJournalEntry>,
    next_op_id: u64,
}

impl RescueJournal {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_op_id: 1,
        }
    }

    pub fn entries(&self) -> &[RescueJournalEntry] {
        &self.entries
    }

    pub fn allocate_op_id(&mut self) -> u64 {
        let id = self.next_op_id.max(1);
        self.next_op_id = id.saturating_add(1);
        id
    }

    pub fn record(&mut self, entry: RescueJournalEntry) {
        if self.entries.len() >= MAX_RESCUE_JOURNAL_ENTRIES {
            self.entries.remove(0);
        }
        if entry.op_id >= self.next_op_id {
            self.next_op_id = entry.op_id.saturating_add(1);
        }
        self.entries.push(entry);
    }

    /// Returns the most recent incomplete operation requiring reconciliation after USB restart.
    pub fn pending_incomplete(&self) -> Option<&RescueJournalEntry> {
        let last = self.entries.last()?;
        if last.phase.is_incomplete() {
            Some(last)
        } else {
            None
        }
    }

    /// Deterministic plain-text encoding suitable for writing to a rescue USB partition.
    pub fn encode(&self) -> String {
        let mut out = format!(
            "format={RESCUE_SCHEMA_VERSION}-journal\nnext_op_id={}\n",
            self.next_op_id
        );
        for e in &self.entries {
            let safe_detail = e.detail.replace(['\n', '\r', '|'], " ");
            let _ = writeln!(
                out,
                "entry={}|{}|{}|{}|{}|{}|{}",
                e.op_id,
                e.disk_id,
                e.operation.as_str(),
                e.phase.as_str(),
                e.snapshot_name,
                e.tick,
                safe_detail
            );
        }
        out
    }

    /// Parses a persisted journal back after a simulated or real USB rescue restart.
    pub fn decode(raw: &str) -> Result<Self, RescueError> {
        let mut journal = Self::new();
        let mut saw_format = false;
        let expected_format = format!("{RESCUE_SCHEMA_VERSION}-journal");

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(fmt) = trimmed.strip_prefix("format=") {
                if fmt != expected_format {
                    return Err(RescueError::InvalidJournalFormat);
                }
                saw_format = true;
            } else if let Some(next_s) = trimmed.strip_prefix("next_op_id=") {
                journal.next_op_id = next_s
                    .parse::<u64>()
                    .map_err(|_| RescueError::InvalidJournalFormat)?;
            } else if let Some(rest) = trimmed.strip_prefix("entry=") {
                let parts: Vec<&str> = rest.splitn(7, '|').collect();
                if parts.len() != 7 {
                    return Err(RescueError::InvalidJournalFormat);
                }
                let op_id = parts[0]
                    .parse::<u64>()
                    .map_err(|_| RescueError::InvalidJournalFormat)?;
                let operation = RescueOperationKind::parse(parts[2])
                    .ok_or(RescueError::InvalidJournalFormat)?;
                let phase =
                    RescueJournalPhase::parse(parts[3]).ok_or(RescueError::InvalidJournalFormat)?;
                let tick = parts[5]
                    .parse::<u64>()
                    .map_err(|_| RescueError::InvalidJournalFormat)?;
                journal.record(RescueJournalEntry {
                    op_id,
                    disk_id: parts[1].to_string(),
                    operation,
                    phase,
                    snapshot_name: parts[4].to_string(),
                    tick,
                    detail: parts[6].to_string(),
                });
            } else {
                return Err(RescueError::InvalidJournalFormat);
            }
        }

        if !saw_format {
            return Err(RescueError::InvalidJournalFormat);
        }
        Ok(journal)
    }
}

/// Explicit recovery decision chosen after a USB restart discovers an interrupted rescue write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RescueRecoveryAction {
    /// Roll back to the pre-operation `RusticFS` snapshot and return to read-only mode.
    RollbackToSnapshot,
    /// Roll back first to clean baseline, then safely re-execute the exact previewed plan.
    RetryOperation,
}

/// Receipt proving clean recovery across an interrupted repair + USB restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueUsbRestartRecovery {
    pub recovered_op_id: u64,
    pub action: RescueRecoveryAction,
    pub snapshot_name: String,
    pub rolled_back_cleanly: bool,
    pub retried_and_committed: bool,
    pub fsck_clean: bool,
    pub unrelated_boot_entries_preserved: bool,
}

/// Reconciles an interrupted rescue operation after a simulated USB restart using the persisted
/// journal text. Supports both clean rollback and safe retry!
#[allow(clippy::too_many_arguments)]
pub fn reconcile_after_usb_restart<D: BlockDevice>(
    session: &mut RescueSession,
    persisted_journal_text: &str,
    fs: &mut RusticFs<D>,
    action: RescueRecoveryAction,
    retry_plan: Option<(&RescueRepairPlan, &RescueOperationPayload)>,
    now_tick: u64,
) -> Result<RescueUsbRestartRecovery, RescueError> {
    session.journal = RescueJournal::decode(persisted_journal_text)?;
    let pending = session
        .journal
        .pending_incomplete()
        .cloned()
        .ok_or(RescueError::NoInterruptedOperation)?;

    // Always restore the clean pre-operation snapshot first so partial writes are eliminated.
    fs.snapshot_rollback(&pending.snapshot_name, now_tick)?;
    fs.fsck()?;

    session.journal.record(RescueJournalEntry {
        op_id: pending.op_id,
        disk_id: pending.disk_id.clone(),
        operation: pending.operation,
        phase: RescueJournalPhase::RolledBack,
        snapshot_name: pending.snapshot_name.clone(),
        tick: now_tick,
        detail: "rolled back interrupted rescue operation cleanly after USB restart".to_string(),
    });

    let mut retried_and_committed = false;
    let mut unrelated_boot_entries_preserved = true;

    if action == RescueRecoveryAction::RetryOperation {
        let (plan, payload) = retry_plan.ok_or(RescueError::ExplicitTargetRequired)?;
        let receipt = execute_rescue_plan(
            session,
            fs,
            plan,
            payload,
            RescueInterruptPoint::None,
            now_tick.saturating_add(1),
        )?;
        retried_and_committed = receipt.committed;
        unrelated_boot_entries_preserved = receipt.unrelated_boot_entries_preserved;
    } else {
        session.return_to_read_only();
    }

    fs.fsck()?;
    Ok(RescueUsbRestartRecovery {
        recovered_op_id: pending.op_id,
        action,
        snapshot_name: pending.snapshot_name,
        rolled_back_cleanly: true,
        retried_and_committed,
        fsck_clean: true,
        unrelated_boot_entries_preserved,
    })
}
