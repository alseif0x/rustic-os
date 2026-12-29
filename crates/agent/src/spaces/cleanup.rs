// SPDX-License-Identifier: Apache-2.0
//! Deterministic Disposable Guest / Private Reboot Cleanup & Honest Audit Preservation (`#267`).
//!
//! Logical OS cleanup deterministically purges guest storage roots, profiles, secret handles,
//! recent files, search indexes, agent memory, notifications, clipboard items, grants, and
//! pending transfers after an abrupt kill/reboot while honestly preserving and enumerating
//! append-only system `AuditEntry v2` security records.

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::AuditEntry;

use super::{
    FORENSIC_ERASURE_CLAIMED, NETWORK_ANONYMITY_CLAIMED, SPACES_SCHEMA,
    SYSTEM_AUDIT_RECORDS_PRESERVED, SpaceId, SpaceTemplate,
};

/// Explicit non-overclaim disclaimer attached to every disposable cleanup report.
pub const HONEST_CLEANUP_LIMITATION_NOTICE: &str = "Logical OS cleanup purged disposable storage roots, profiles, secret handles, recent files, search indexes, agent memory, notifications, and transient clipboard/grants. Append-only system AuditEntry v2 security records remain preserved by design; physical flash/SSD wear-leveling forensic erasure and network anonymity are NOT claimed.";

/// Summary of an unavoidable system `AuditEntry v2` record that survives disposable cleanup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreservedAuditRecord {
    pub seq: u64,
    pub space_id: u32,
    pub service: String,
    pub action: String,
    pub outcome: String,
    pub reason: &'static str,
}

/// Deterministic cleanup accounting for one purged or deleted space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposableCleanupEntry {
    pub space_id: SpaceId,
    pub space_name: String,
    pub template: SpaceTemplate,
    pub purged_storage_root: String,
    pub purged_storage_files: usize,
    pub purged_app_profiles: usize,
    pub purged_secret_handles: usize,
    pub purged_recent_files: usize,
    pub purged_search_docs: usize,
    pub purged_agent_memory_items: usize,
    pub purged_notifications: usize,
    pub purged_clipboard_items: usize,
    pub revoked_grants: usize,
    pub cancelled_transfers: usize,
    pub aborted_work_items: usize,
}

/// Honest report produced by [`super::SpaceRegistry::reconcile_disposable_guest_after_reboot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposableCleanupReport {
    pub schema_version: &'static str,
    pub reboot_tick: u64,
    pub cleaned_spaces: Vec<DisposableCleanupEntry>,
    pub preserved_system_audit_entries: Vec<PreservedAuditRecord>,
    pub suspended_persistent_work_items: usize,
    pub revoked_persistent_grants: usize,
    pub forensic_erasure_claimed: bool,
    pub network_anonymity_claimed: bool,
    pub system_audit_records_preserved: bool,
    pub honest_limitation_notice: &'static str,
}

impl DisposableCleanupReport {
    pub(crate) fn new(
        reboot_tick: u64,
        cleaned_spaces: Vec<DisposableCleanupEntry>,
        preserved_system_audit_entries: Vec<PreservedAuditRecord>,
        suspended_persistent_work_items: usize,
        revoked_persistent_grants: usize,
    ) -> Self {
        Self {
            schema_version: SPACES_SCHEMA,
            reboot_tick,
            cleaned_spaces,
            preserved_system_audit_entries,
            suspended_persistent_work_items,
            revoked_persistent_grants,
            forensic_erasure_claimed: FORENSIC_ERASURE_CLAIMED,
            network_anonymity_claimed: NETWORK_ANONYMITY_CLAIMED,
            system_audit_records_preserved: SYSTEM_AUDIT_RECORDS_PRESERVED,
            honest_limitation_notice: HONEST_CLEANUP_LIMITATION_NOTICE,
        }
    }
}

/// Collects all system `AuditEntry v2` records tagged with any of `purged_space_ids`.
pub(crate) fn collect_preserved_audit_records(
    audit_entries: &[AuditEntry],
    purged_space_ids: &[u32],
) -> Vec<PreservedAuditRecord> {
    let mut preserved = Vec::new();
    for entry in audit_entries {
        if entry.space_id != 0 && purged_space_ids.contains(&entry.space_id) {
            preserved.push(PreservedAuditRecord {
                seq: entry.seq,
                space_id: entry.space_id,
                service: entry.service.clone(),
                action: entry.action.clone(),
                outcome: String::from(entry.outcome.as_str()),
                reason: "append_only_system_security_audit_v2",
            });
        }
    }
    preserved
}

/// Overwrites all bytes in `buf` with zeroes and clears it using safe Rust (`#![forbid(unsafe_code)]`).
pub(crate) fn wipe_bytes(buf: &mut Vec<u8>) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    buf.clear();
}

/// Overwrites the underlying UTF-8 bytes of a [`String`] by replacing with zeroes before clearing.
pub(crate) fn wipe_string(s: &mut String) {
    let mut bytes = core::mem::take(s).into_bytes();
    wipe_bytes(&mut bytes);
}
