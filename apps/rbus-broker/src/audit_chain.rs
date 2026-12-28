// SPDX-License-Identifier: Apache-2.0
//! Tamper-evident SHA-256 hash-chained audit trail (`/var/log/rbus-audit.log`),
//! size-capped rotation (`/var/log/rbus-audit.1.log`), reboot-continuous
//! sequence/head resumption, monotonic rollback detection on `snap.rollback`,
//! and full-chain `audit.verify`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;
use rustic_rbus::{AuditEntry, AuditOutcome, GrantId, SubjectId, Value};
use rustic_sdk::vfs::VfsError;

use crate::engine::{AUDIT_LOG_DIR, BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};

/// Directory on `RusticFS` containing the SHA-256 chained audit trail.
pub const AUDIT_CHAIN_DIR: &str = "/var/log";
/// Active SHA-256 hash-chained audit log file.
pub const AUDIT_CHAIN_PATH: &str = "/var/log/rbus-audit.log";
/// Rotated previous segment of the SHA-256 hash-chained audit log.
pub const AUDIT_CHAIN_ROTATED_PATH: &str = "/var/log/rbus-audit.1.log";
/// Compact monotonic chain tip watermark anchor persisted alongside the log.
pub const AUDIT_ANCHOR_PATH: &str = "/var/log/rbus-audit.anchor";
/// Canonical 64-hex-zero genesis `prev_hash` for sequence 1.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Default byte cap on `/var/log/rbus-audit.log` before rotating to `.1.log` (256 KiB).
pub const DEFAULT_ROTATE_MAX_BYTES: usize = 256 * 1024;
/// Number of chained audit entries between periodic `/var/log/rbus-audit.anchor` flushes.
pub const ANCHOR_FLUSH_INTERVAL: u64 = 32;
/// Service name of broker-emitted audit rollback discontinuity events.
pub const ROLLBACK_SERVICE: &str = "audit";
/// Action name of broker-emitted audit rollback discontinuity events.
pub const ROLLBACK_ACTION: &str = "rollback_detected";

/// Parsed single line from `/var/log/rbus-audit.log` (or `.1.log`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainedAuditRecord {
    pub entry: AuditEntry,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Result returned by `audit.verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditVerifyReport {
    pub ok: bool,
    pub entries_checked: u64,
    pub tip_seq: u64,
    pub tip_hash: String,
    pub rollback_events: u64,
    pub tampered_seq: Option<u64>,
    pub error: Option<String>,
}

/// Monotonic SHA-256 hash chain state owned by [`BrokerEngine`].
#[derive(Clone, Debug)]
pub struct AuditChain {
    dir_ready: bool,
    tip_seq: u64,
    tip_hash: String,
    anchor_seq: u64,
    anchor_hash: String,
    active_bytes: usize,
    max_file_bytes: usize,
    rotated_first_seq: Option<u64>,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    /// Creates an empty chain anchored at [`GENESIS_HASH`].
    pub fn new() -> Self {
        Self {
            dir_ready: false,
            tip_seq: 0,
            tip_hash: String::from(GENESIS_HASH),
            anchor_seq: 0,
            anchor_hash: String::new(),
            active_bytes: 0,
            max_file_bytes: DEFAULT_ROTATE_MAX_BYTES,
            rotated_first_seq: None,
        }
    }

    /// Configures the active log rotation threshold in bytes (primarily for unit tests).
    pub fn set_max_file_bytes(&mut self, max_bytes: usize) {
        self.max_file_bytes = max_bytes.max(256);
    }

    /// Returns the live chain tip sequence number (`0` before the first entry).
    pub const fn tip_seq(&self) -> u64 {
        self.tip_seq
    }

    /// Returns the live chain tip SHA-256 hex digest.
    pub fn tip_hash(&self) -> &str {
        &self.tip_hash
    }

    /// Resumes sequence numbering and chain head from existing persisted files on broker startup.
    ///
    /// Returns `(chain, resume_after_seq)` so the caller can advance `AuditLog::resume_after`.
    pub fn load_from_fs<F: BrokerFs>(fs: &mut F) -> (Self, u64) {
        let dir_ready = ensure_chain_dirs(fs);
        let mut chain = Self {
            dir_ready,
            tip_seq: 0,
            tip_hash: String::from(GENESIS_HASH),
            anchor_seq: 0,
            anchor_hash: String::new(),
            active_bytes: 0,
            max_file_bytes: DEFAULT_ROTATE_MAX_BYTES,
            rotated_first_seq: None,
        };

        let rotated_bytes = fs.read_file(AUDIT_CHAIN_ROTATED_PATH).ok();
        let active_bytes_vec = fs.read_file(AUDIT_CHAIN_PATH).ok();

        if let Some(ref rot) = rotated_bytes
            && let Some(first_seq) = first_line_seq(rot)
        {
            chain.rotated_first_seq = Some(first_seq);
        }

        let mut disk_seq = 0u64;
        let mut disk_hash = String::from(GENESIS_HASH);
        if let Some(ref rot) = rotated_bytes
            && let Some((seq, hash)) = last_valid_tip(rot)
        {
            disk_seq = seq;
            disk_hash = hash;
        }
        if let Some(ref act) = active_bytes_vec {
            chain.active_bytes = act.len();
            if let Some((seq, hash)) = last_valid_tip(act) {
                disk_seq = seq;
                disk_hash = hash;
            }
        }

        let mut resume_seq = disk_seq;
        chain.tip_seq = disk_seq;
        chain.tip_hash = disk_hash;

        // Preserve offline watermark detection: if `/var/log/rbus-audit.anchor` is ahead
        // of the persisted log, keep the anchor's watermark so `audit.verify` reports
        // truncation/rollback and never reuses sequence numbers.
        let parsed_anchor = fs
            .read_file(AUDIT_ANCHOR_PATH)
            .ok()
            .and_then(|raw| parse_anchor(&raw));
        match parsed_anchor {
            Some((anchor_seq, anchor_hash)) => {
                chain.anchor_seq = anchor_seq;
                chain.anchor_hash = anchor_hash.clone();
                if anchor_seq > chain.tip_seq
                    || (anchor_seq == chain.tip_seq && anchor_hash != chain.tip_hash)
                {
                    resume_seq = resume_seq.max(anchor_seq);
                    chain.tip_seq = anchor_seq;
                    chain.tip_hash = anchor_hash;
                } else if chain.tip_seq > anchor_seq && chain.verify(fs).ok {
                    // Log legitimately advanced beyond the periodic anchor before shutdown;
                    // bring the anchor up to date once verified intact.
                    chain.flush_anchor(fs);
                }
            }
            None if chain.tip_seq > 0 => {
                chain.flush_anchor(fs);
            }
            None => {}
        }

        (chain, resume_seq)
    }

    /// Persists `/var/log/rbus-audit.anchor` when the live chain tip has advanced beyond
    /// the last flushed anchor watermark.
    pub fn flush_anchor<F: BrokerFs>(&mut self, fs: &mut F) {
        if self.tip_seq == 0
            || (self.anchor_seq == self.tip_seq && self.anchor_hash == self.tip_hash)
        {
            return;
        }
        if !self.dir_ready {
            self.dir_ready = ensure_chain_dirs(fs);
        }
        let anchor = format_anchor(self.tip_seq, &self.tip_hash);
        if fs
            .write_file(AUDIT_ANCHOR_PATH, anchor.as_bytes(), false)
            .is_ok()
        {
            self.anchor_seq = self.tip_seq;
            self.anchor_hash = self.tip_hash.clone();
        }
    }

    /// Marks the cached on-disk anchor stale (used after a filesystem snapshot rollback so the
    /// next checkpoint flush always writes the post-rollback watermark).
    pub fn invalidate_anchor_cache(&mut self) {
        self.anchor_seq = 0;
        self.anchor_hash.clear();
    }

    /// Appends `entry` into the SHA-256 hash chain, rotating `/var/log/rbus-audit.log` to
    /// `/var/log/rbus-audit.1.log` when exceeding `max_file_bytes`, and flushes the anchor
    /// periodically or on security checkpoints.
    pub fn append_entry<F: BrokerFs>(&mut self, fs: &mut F, entry: &AuditEntry) {
        if !self.dir_ready {
            self.dir_ready = ensure_chain_dirs(fs);
        }
        let prev_hash = self.tip_hash.clone();
        let entry_hash = compute_entry_hash(&prev_hash, entry);
        let mut line = format_chained_line(entry, &prev_hash, &entry_hash);
        line.push('\n');
        let line_bytes = line.as_bytes();

        let rotated = if self.active_bytes > 0
            && self.active_bytes.saturating_add(line_bytes.len()) > self.max_file_bytes
        {
            self.rotate_active(fs);
            true
        } else {
            false
        };

        let write_ok = if fs.write_file(AUDIT_CHAIN_PATH, line_bytes, true).is_ok() {
            true
        } else if ensure_chain_dirs(fs) {
            self.dir_ready = true;
            fs.write_file(AUDIT_CHAIN_PATH, line_bytes, true).is_ok()
        } else {
            false
        };

        if write_ok {
            self.active_bytes = self.active_bytes.saturating_add(line_bytes.len());
            self.tip_seq = entry.seq;
            self.tip_hash = entry_hash;
            if rotated
                || entry.seq.is_multiple_of(ANCHOR_FLUSH_INTERVAL)
                || is_anchor_checkpoint_event(entry)
            {
                self.flush_anchor(fs);
            }
        }
    }

    fn rotate_active<F: BrokerFs>(&mut self, fs: &mut F) {
        let old_first_seq = fs
            .read_file(AUDIT_CHAIN_PATH)
            .ok()
            .and_then(|raw| first_line_seq(&raw));
        let _ = fs.unlink(AUDIT_CHAIN_ROTATED_PATH);
        let renamed = fs
            .rename(AUDIT_CHAIN_PATH, AUDIT_CHAIN_ROTATED_PATH)
            .is_ok();
        if !renamed {
            if let Ok(old_bytes) = fs.read_file(AUDIT_CHAIN_PATH) {
                let _ = fs.write_file(AUDIT_CHAIN_ROTATED_PATH, &old_bytes, false);
            }
            let _ = fs.unlink(AUDIT_CHAIN_PATH);
        }
        self.active_bytes = 0;
        self.rotated_first_seq = old_first_seq;
    }

    /// Compares the broker's monotonic in-memory chain tip against persisted disk state
    /// right after a filesystem snapshot rollback.
    ///
    /// Returns `Some((expected_seq, expected_hash, disk_seq, disk_hash))` if the on-disk
    /// audit log was rewound or cleared, re-anchoring `self` to the surviving on-disk tip
    /// so the caller can immediately append a chained `audit.rollback_detected` event.
    pub fn detect_and_reanchor_rollback<F: BrokerFs>(
        &mut self,
        fs: &mut F,
    ) -> Option<(u64, String, u64, String)> {
        if self.tip_seq == 0 {
            return None;
        }
        let expected_seq = self.tip_seq;
        let expected_hash = self.tip_hash.clone();

        let rotated = fs.read_file(AUDIT_CHAIN_ROTATED_PATH).ok();
        let active = fs.read_file(AUDIT_CHAIN_PATH).ok();

        let mut disk_seq = 0u64;
        let mut disk_hash = String::from(GENESIS_HASH);
        let mut disk_rotated_first = None;
        if let Some(ref rot) = rotated {
            disk_rotated_first = first_line_seq(rot);
            if let Some((seq, hash)) = last_valid_tip(rot) {
                disk_seq = seq;
                disk_hash = hash;
            }
        }
        let mut disk_active_bytes = 0usize;
        if let Some(ref act) = active {
            disk_active_bytes = act.len();
            if let Some((seq, hash)) = last_valid_tip(act) {
                disk_seq = seq;
                disk_hash = hash;
            }
        }

        if disk_seq == expected_seq && disk_hash == expected_hash {
            return None;
        }

        self.dir_ready = ensure_chain_dirs(fs);
        self.tip_seq = disk_seq;
        self.tip_hash = disk_hash.clone();
        self.anchor_seq = 0;
        self.anchor_hash.clear();
        self.active_bytes = disk_active_bytes;
        self.rotated_first_seq = disk_rotated_first;
        Some((expected_seq, expected_hash, disk_seq, disk_hash))
    }

    /// Verifies the complete SHA-256 hash chain across `/var/log/rbus-audit.1.log`
    /// and `/var/log/rbus-audit.log`, checking every byte, link, sequence continuity,
    /// rollback markers, on-disk anchor, and live broker watermark.
    pub fn verify<F: BrokerFs>(&self, fs: &mut F) -> AuditVerifyReport {
        let rotated_res = read_optional_file(fs, AUDIT_CHAIN_ROTATED_PATH);
        let active_res = read_optional_file(fs, AUDIT_CHAIN_PATH);
        let anchor_res = read_optional_file(fs, AUDIT_ANCHOR_PATH);

        let rotated_bytes = match rotated_res {
            Ok(opt) => opt,
            Err(_) => {
                return fail_report(0, 0, GENESIS_HASH, 0, Some(1), "rotated_log_io_error");
            }
        };
        let active_bytes = match active_res {
            Ok(opt) => opt,
            Err(_) => {
                return fail_report(0, 0, GENESIS_HASH, 0, Some(1), "audit_log_io_error");
            }
        };
        let anchor_bytes = match anchor_res {
            Ok(opt) => opt,
            Err(_) => {
                return fail_report(0, 0, GENESIS_HASH, 0, Some(1), "anchor_io_error");
            }
        };

        let parsed_anchor = match anchor_bytes {
            None => None,
            Some(ref raw) => match parse_anchor(raw) {
                Some(pair) => Some(pair),
                None => {
                    return fail_report(0, 0, GENESIS_HASH, 0, Some(1), "corrupt_anchor");
                }
            },
        };

        let has_rotated = rotated_bytes.as_ref().is_some_and(|b| !b.is_empty());
        let has_active = active_bytes.as_ref().is_some_and(|b| !b.is_empty());

        if !has_rotated && !has_active {
            if self.tip_seq > 0 || parsed_anchor.as_ref().is_some_and(|(s, _)| *s > 0) {
                return fail_report(
                    0,
                    0,
                    GENESIS_HASH,
                    0,
                    Some(1),
                    "audit_log_missing_or_truncated",
                );
            }
            return AuditVerifyReport {
                ok: true,
                entries_checked: 0,
                tip_seq: 0,
                tip_hash: String::from(GENESIS_HASH),
                rollback_events: 0,
                tampered_seq: None,
                error: None,
            };
        }

        let mut segments: Vec<(&[u8], bool)> = Vec::new();
        if let Some(ref rot) = rotated_bytes
            && !rot.is_empty()
        {
            segments.push((rot.as_slice(), true));
        }
        if let Some(ref act) = active_bytes
            && !act.is_empty()
        {
            segments.push((act.as_slice(), false));
        }

        let mut entries_checked = 0u64;
        let mut first_seq: Option<u64> = None;
        let mut prev_seq = 0u64;
        let mut prev_hash = String::from(GENESIS_HASH);
        let mut rollback_events = 0u64;
        let mut anchor_matched_hash: Option<String> = None;

        for (seg_bytes, is_rotated) in segments {
            let Ok(text) = core::str::from_utf8(seg_bytes) else {
                return fail_report(
                    entries_checked,
                    prev_seq,
                    &prev_hash,
                    rollback_events,
                    Some(prev_seq.saturating_add(1)),
                    "invalid_utf8",
                );
            };
            if !text.ends_with('\n') {
                return fail_report(
                    entries_checked,
                    prev_seq,
                    &prev_hash,
                    rollback_events,
                    Some(prev_seq.saturating_add(1)),
                    "truncated_trailing_line",
                );
            }
            let raw_lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
            for raw_line in raw_lines {
                if raw_line.is_empty() {
                    return fail_report(
                        entries_checked,
                        prev_seq,
                        &prev_hash,
                        rollback_events,
                        Some(prev_seq.saturating_add(1)),
                        "empty_line",
                    );
                }
                let record = match parse_and_verify_line(raw_line) {
                    Ok(rec) => rec,
                    Err((maybe_seq, reason)) => {
                        return fail_report(
                            entries_checked,
                            prev_seq,
                            &prev_hash,
                            rollback_events,
                            Some(maybe_seq.unwrap_or_else(|| prev_seq.saturating_add(1))),
                            reason,
                        );
                    }
                };
                let is_rollback = is_rollback_event(&record.entry);
                if entries_checked == 0 {
                    if is_rotated {
                        if let Some(expected_start) = self.rotated_first_seq
                            && record.entry.seq != expected_start
                        {
                            return fail_report(
                                entries_checked,
                                prev_seq,
                                &prev_hash,
                                rollback_events,
                                Some(expected_start),
                                "rotated_prefix_mismatch",
                            );
                        }
                        if record.entry.seq == 1 && record.prev_hash != GENESIS_HASH {
                            return fail_report(
                                entries_checked,
                                prev_seq,
                                &prev_hash,
                                rollback_events,
                                Some(1),
                                "genesis_hash_mismatch",
                            );
                        }
                    } else if is_rollback {
                        if record.prev_hash != GENESIS_HASH
                            || record.entry.seq == 0
                            || !rollback_detail_matches_disk_seq(&record.entry.detail, 0)
                        {
                            return fail_report(
                                entries_checked,
                                prev_seq,
                                &prev_hash,
                                rollback_events,
                                Some(record.entry.seq.max(1)),
                                "invalid_rollback_anchor",
                            );
                        }
                    } else if record.entry.seq != 1 || record.prev_hash != GENESIS_HASH {
                        return fail_report(
                            entries_checked,
                            prev_seq,
                            &prev_hash,
                            rollback_events,
                            Some(1),
                            "genesis_mismatch",
                        );
                    }
                } else {
                    if record.prev_hash != prev_hash {
                        return fail_report(
                            entries_checked,
                            prev_seq,
                            &prev_hash,
                            rollback_events,
                            Some(record.entry.seq),
                            "prev_hash_mismatch",
                        );
                    }
                    if is_rollback {
                        if record.entry.seq <= prev_seq
                            || !rollback_detail_matches_disk_seq(&record.entry.detail, prev_seq)
                        {
                            return fail_report(
                                entries_checked,
                                prev_seq,
                                &prev_hash,
                                rollback_events,
                                Some(record.entry.seq),
                                "invalid_rollback_event",
                            );
                        }
                    } else if record.entry.seq != prev_seq.saturating_add(1) {
                        return fail_report(
                            entries_checked,
                            prev_seq,
                            &prev_hash,
                            rollback_events,
                            Some(prev_seq.saturating_add(1)),
                            "sequence_discontinuity",
                        );
                    }
                }
                if first_seq.is_none() {
                    first_seq = Some(record.entry.seq);
                }
                if let Some((anchor_seq, _)) = parsed_anchor.as_ref()
                    && record.entry.seq == *anchor_seq
                {
                    anchor_matched_hash = Some(record.entry_hash.clone());
                }
                if is_rollback {
                    rollback_events = rollback_events.saturating_add(1);
                }
                prev_seq = record.entry.seq;
                prev_hash = record.entry_hash;
                entries_checked = entries_checked.saturating_add(1);
            }
        }

        if let Some((anchor_seq, anchor_hash)) = parsed_anchor {
            if anchor_seq > prev_seq {
                return fail_report(
                    entries_checked,
                    prev_seq,
                    &prev_hash,
                    rollback_events,
                    Some(prev_seq.saturating_add(1)),
                    "anchor_mismatch",
                );
            }
            if anchor_seq == prev_seq {
                if anchor_hash != prev_hash {
                    return fail_report(
                        entries_checked,
                        prev_seq,
                        &prev_hash,
                        rollback_events,
                        Some(prev_seq),
                        "anchor_mismatch",
                    );
                }
            } else if first_seq.is_some_and(|first| anchor_seq >= first) {
                if anchor_matched_hash.as_deref() != Some(anchor_hash.as_str()) {
                    return fail_report(
                        entries_checked,
                        prev_seq,
                        &prev_hash,
                        rollback_events,
                        Some(anchor_seq),
                        "anchor_mismatch",
                    );
                }
            } else {
                return fail_report(
                    entries_checked,
                    prev_seq,
                    &prev_hash,
                    rollback_events,
                    Some(anchor_seq.max(1)),
                    "anchor_mismatch",
                );
            }
        }

        if self.tip_seq > 0 && (self.tip_seq != prev_seq || self.tip_hash != prev_hash) {
            return fail_report(
                entries_checked,
                prev_seq,
                &prev_hash,
                rollback_events,
                Some(prev_seq.min(self.tip_seq).saturating_add(1)),
                "watermark_mismatch",
            );
        }

        AuditVerifyReport {
            ok: true,
            entries_checked,
            tip_seq: prev_seq,
            tip_hash: prev_hash,
            rollback_events,
            tampered_seq: None,
            error: None,
        }
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Checks for audit log rewind after a snapshot rollback and, if detected,
    /// appends a chained `audit.rollback_detected` discontinuity event.
    pub(crate) fn reconcile_audit_after_rollback(
        &mut self,
        snap_name: &str,
        subject: SubjectId,
        tick: u64,
    ) -> bool {
        let Some((expected_seq, expected_hash, disk_seq, disk_hash)) =
            self.audit_chain.detect_and_reanchor_rollback(&mut self.fs)
        else {
            return false;
        };
        self.audit.resume_after(expected_seq);
        let detail = format!(
            "expected_seq={expected_seq} expected_hash={expected_hash} disk_seq={disk_seq} disk_hash={disk_hash}"
        );
        let resource = format!("snapshot:{snap_name}");
        let _ = self.record_audit(
            tick,
            subject,
            None,
            ROLLBACK_SERVICE,
            ROLLBACK_ACTION,
            &resource,
            AuditOutcome::Conflict,
            &detail,
        );
        true
    }

    /// Executes `audit.verify`: cryptographically verifies `/var/log/rbus-audit.log`
    /// (and rotated `.1.log`) and returns structured integrity & rollback telemetry.
    pub(crate) fn exec_audit_verify(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let report = self.audit_chain.verify(&mut self.fs);
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(report.ok)),
            (
                String::from("entries_checked"),
                Value::U64(report.entries_checked),
            ),
            (String::from("tip_seq"), Value::U64(report.tip_seq)),
            (String::from("tip_hash"), Value::Str(report.tip_hash)),
            (
                String::from("rollback_events"),
                Value::U64(report.rollback_events),
            ),
            (
                String::from("tampered_seq"),
                report.tampered_seq.map_or(Value::Null, Value::U64),
            ),
            (
                String::from("error"),
                report.error.map_or(Value::Null, Value::Str),
            ),
        ]);
        Ok((None, payload, String::from("audit")))
    }

    /// Test helper configuring the active chained audit log rotation byte ceiling.
    #[cfg(test)]
    pub(crate) fn set_audit_rotate_max_bytes(&mut self, max_bytes: usize) {
        self.audit_chain.set_max_file_bytes(max_bytes);
    }
}

fn ensure_chain_dirs<F: BrokerFs>(fs: &mut F) -> bool {
    let var_ok = matches!(
        fs.mkdir(AUDIT_LOG_DIR),
        Ok(_) | Err(VfsError::AlreadyExists)
    );
    let log_ok = matches!(
        fs.mkdir(AUDIT_CHAIN_DIR),
        Ok(_) | Err(VfsError::AlreadyExists)
    );
    var_ok && log_ok
}

fn read_optional_file<F: BrokerFs>(fs: &mut F, path: &str) -> Result<Option<Vec<u8>>, VfsError> {
    match fs.read_file(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(VfsError::NotFound) => Ok(None),
        Err(err) => Err(err),
    }
}

fn fail_report(
    entries_checked: u64,
    tip_seq: u64,
    tip_hash: &str,
    rollback_events: u64,
    tampered_seq: Option<u64>,
    error: &str,
) -> AuditVerifyReport {
    AuditVerifyReport {
        ok: false,
        entries_checked,
        tip_seq,
        tip_hash: String::from(tip_hash),
        rollback_events,
        tampered_seq,
        error: Some(String::from(error)),
    }
}

fn is_rollback_event(entry: &AuditEntry) -> bool {
    entry.service == ROLLBACK_SERVICE && entry.action == ROLLBACK_ACTION
}

fn is_anchor_checkpoint_event(entry: &AuditEntry) -> bool {
    matches!(
        (entry.service.as_str(), entry.action.as_str()),
        ("snap", "create" | "rollback")
            | ("pkg", "rollback")
            | (
                "agent",
                "session_stop"
                    | "session_expire"
                    | "session_disconnect"
                    | "stop_all"
                    | "stop_all_enforced",
            )
            | ("net", "isolate" | "isolate_restore")
            | ("sys", "private_mode")
            | ("audit", "verify" | "rollback_detected")
    )
}

fn rollback_detail_matches_disk_seq(detail: &str, expected_disk_seq: u64) -> bool {
    let needle = format!("disk_seq={expected_disk_seq}");
    detail.split_whitespace().any(|tok| tok == needle)
        && detail
            .split_whitespace()
            .any(|tok| tok.starts_with("expected_seq="))
}

fn format_anchor(seq: u64, hash: &str) -> String {
    format!("seq={seq} hash={hash}\n")
}

fn parse_anchor(raw: &[u8]) -> Option<(u64, String)> {
    let text = core::str::from_utf8(raw).ok()?.trim();
    let mut seq = None;
    let mut hash = None;
    for tok in text.split_whitespace() {
        if let Some(v) = tok.strip_prefix("seq=") {
            seq = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("hash=")
            && is_valid_sha256_hex(v)
        {
            hash = Some(String::from(v));
        }
    }
    Some((seq?, hash?))
}

fn first_line_seq(raw: &[u8]) -> Option<u64> {
    let text = core::str::from_utf8(raw).ok()?;
    let first = text.lines().next()?;
    parse_chained_line_raw(first).ok().map(|r| r.entry.seq)
}

fn last_valid_tip(raw: &[u8]) -> Option<(u64, String)> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut last = None;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Ok(rec) = parse_and_verify_line(line) {
            last = Some((rec.entry.seq, rec.entry_hash));
        }
    }
    last
}

/// Computes `sha256(prev_hash || "|" || canonical_fields_json)` as lowercase 64-char hex.
pub fn compute_entry_hash(prev_hash: &str, entry: &AuditEntry) -> String {
    let canonical = format_canonical_fields(entry);
    let mut preimage = Vec::with_capacity(prev_hash.len() + 1 + canonical.len());
    preimage.extend_from_slice(prev_hash.as_bytes());
    preimage.push(b'|');
    preimage.extend_from_slice(canonical.as_bytes());
    hex_lower(&sha256(&preimage))
}

/// Formats one canonical chained audit JSONL line (without trailing `\n`).
pub fn format_chained_line(entry: &AuditEntry, prev_hash: &str, entry_hash: &str) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"seq\":{},\"tick\":{},\"prev_hash\":",
        entry.seq, entry.tick
    );
    write_json_string(&mut out, prev_hash);
    let _ = write!(
        out,
        ",\"boot_gen\":{},\"pid\":{},\"grant_id\":",
        entry.subject.boot_gen, entry.subject.pid
    );
    match entry.grant_id {
        Some(id) => {
            let _ = write!(out, "{}", id.raw());
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"service\":");
    write_json_string(&mut out, &entry.service);
    out.push_str(",\"action\":");
    write_json_string(&mut out, &entry.action);
    out.push_str(",\"resource\":");
    write_json_string(&mut out, &entry.resource);
    out.push_str(",\"outcome\":");
    write_json_string(&mut out, entry.outcome.as_str());
    out.push_str(",\"detail\":");
    write_json_string(&mut out, &entry.detail);
    append_v2_chain_fields(&mut out, entry);
    out.push_str(",\"entry_hash\":");
    write_json_string(&mut out, entry_hash);
    out.push('}');
    out
}

fn format_canonical_fields(entry: &AuditEntry) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"seq\":{},\"tick\":{},\"boot_gen\":{},\"pid\":{},\"grant_id\":",
        entry.seq, entry.tick, entry.subject.boot_gen, entry.subject.pid
    );
    match entry.grant_id {
        Some(id) => {
            let _ = write!(out, "{}", id.raw());
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"service\":");
    write_json_string(&mut out, &entry.service);
    out.push_str(",\"action\":");
    write_json_string(&mut out, &entry.action);
    out.push_str(",\"resource\":");
    write_json_string(&mut out, &entry.resource);
    out.push_str(",\"outcome\":");
    write_json_string(&mut out, entry.outcome.as_str());
    out.push_str(",\"detail\":");
    write_json_string(&mut out, &entry.detail);
    append_v2_chain_fields(&mut out, entry);
    out.push('}');
    out
}

fn append_v2_chain_fields(out: &mut String, entry: &AuditEntry) {
    if entry.correlation_id != 0 {
        let _ = write!(out, ",\"correlation_id\":{}", entry.correlation_id);
    }
    if let Some(origin) = entry.delegated_origin {
        let _ = write!(
            out,
            ",\"delegated_origin\":{{\"boot_gen\":{},\"pid\":{}}}",
            origin.boot_gen, origin.pid
        );
    }
    if !entry.resource_class.is_empty() {
        out.push_str(",\"resource_class\":");
        write_json_string(out, &entry.resource_class);
    }
    if entry.byte_count != 0 {
        let _ = write!(out, ",\"byte_count\":{}", entry.byte_count);
    }
    if entry.space_id != 0 {
        let _ = write!(out, ",\"space_id\":{}", entry.space_id);
    }
    if entry.dropped_since_last != 0 {
        let _ = write!(out, ",\"dropped_since_last\":{}", entry.dropped_since_last);
    }
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_outcome_str(s: &str) -> Option<AuditOutcome> {
    match s {
        "allowed" => Some(AuditOutcome::Allowed),
        "denied" => Some(AuditOutcome::Denied),
        "revoked" => Some(AuditOutcome::Revoked),
        "expired" => Some(AuditOutcome::Expired),
        "conflict" => Some(AuditOutcome::Conflict),
        "confirmation_required" => Some(AuditOutcome::ConfirmationRequired),
        "error" => Some(AuditOutcome::Error),
        _ => None,
    }
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct LineCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> LineCursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn expect_lit(&mut self, lit: &str) -> Result<(), &'static str> {
        let want = lit.as_bytes();
        let end = self.pos.checked_add(want.len()).ok_or("malformed_line")?;
        if self.bytes.get(self.pos..end) != Some(want) {
            return Err("malformed_line");
        }
        self.pos = end;
        Ok(())
    }

    fn try_consume_lit(&mut self, lit: &str) -> bool {
        let want = lit.as_bytes();
        let Some(end) = self.pos.checked_add(want.len()) else {
            return false;
        };
        if self.bytes.get(self.pos..end) == Some(want) {
            self.pos = end;
            true
        } else {
            false
        }
    }

    fn read_u64(&mut self) -> Result<u64, &'static str> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err("malformed_number");
        }
        let s =
            core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "malformed_number")?;
        if s.len() > 1 && s.starts_with('0') {
            return Err("malformed_number");
        }
        s.parse::<u64>().map_err(|_| "malformed_number")
    }

    fn read_opt_u64(&mut self) -> Result<Option<u64>, &'static str> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
            self.pos += 4;
            Ok(None)
        } else {
            self.read_u64().map(Some)
        }
    }

    fn read_json_string(&mut self) -> Result<String, &'static str> {
        self.expect_lit("\"")?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or("malformed_string")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or("malformed_string")?;
                        let hex_str = core::str::from_utf8(hex).map_err(|_| "malformed_string")?;
                        let code =
                            u32::from_str_radix(hex_str, 16).map_err(|_| "malformed_string")?;
                        let ch = char::from_u32(code).ok_or("malformed_string")?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => return Err("malformed_string"),
                }
            } else if b < 0x20 {
                return Err("malformed_string");
            } else {
                let tail = core::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "malformed_string")?;
                let ch = tail.chars().next().ok_or("malformed_string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("malformed_string")
    }

    fn finish(&self) -> Result<(), &'static str> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err("trailing_bytes")
        }
    }
}

fn parse_chained_line_raw(
    raw_line: &str,
) -> Result<ChainedAuditRecord, (Option<u64>, &'static str)> {
    let mut cur = LineCursor::new(raw_line);
    cur.expect_lit("{\"seq\":").map_err(|e| (None, e))?;
    let seq = cur.read_u64().map_err(|e| (None, e))?;
    let fail = |e: &'static str| (Some(seq), e);
    cur.expect_lit(",\"tick\":").map_err(fail)?;
    let tick = cur.read_u64().map_err(fail)?;
    cur.expect_lit(",\"prev_hash\":").map_err(fail)?;
    let prev_hash = cur.read_json_string().map_err(fail)?;
    cur.expect_lit(",\"boot_gen\":").map_err(fail)?;
    let boot_gen = cur.read_u64().map_err(fail)?;
    cur.expect_lit(",\"pid\":").map_err(fail)?;
    let pid = cur.read_u64().map_err(fail)?;
    cur.expect_lit(",\"grant_id\":").map_err(fail)?;
    let grant_id = cur.read_opt_u64().map_err(fail)?.map(GrantId);
    cur.expect_lit(",\"service\":").map_err(fail)?;
    let service = cur.read_json_string().map_err(fail)?;
    cur.expect_lit(",\"action\":").map_err(fail)?;
    let action = cur.read_json_string().map_err(fail)?;
    cur.expect_lit(",\"resource\":").map_err(fail)?;
    let resource = cur.read_json_string().map_err(fail)?;
    cur.expect_lit(",\"outcome\":").map_err(fail)?;
    let outcome_raw = cur.read_json_string().map_err(fail)?;
    let outcome = parse_outcome_str(&outcome_raw).ok_or_else(|| fail("invalid_outcome"))?;
    cur.expect_lit(",\"detail\":").map_err(fail)?;
    let detail = cur.read_json_string().map_err(fail)?;
    let correlation_id = if cur.try_consume_lit(",\"correlation_id\":") {
        cur.read_u64().map_err(fail)?
    } else {
        0
    };
    let delegated_origin = if cur.try_consume_lit(",\"delegated_origin\":{\"boot_gen\":") {
        let origin_bg = cur.read_u64().map_err(fail)?;
        cur.expect_lit(",\"pid\":").map_err(fail)?;
        let origin_pid = cur.read_u64().map_err(fail)?;
        cur.expect_lit("}").map_err(fail)?;
        Some(SubjectId::new(origin_bg, origin_pid))
    } else {
        None
    };
    let resource_class = if cur.try_consume_lit(",\"resource_class\":") {
        cur.read_json_string().map_err(fail)?
    } else {
        String::new()
    };
    let byte_count = if cur.try_consume_lit(",\"byte_count\":") {
        cur.read_u64().map_err(fail)?
    } else {
        0
    };
    let space_id = if cur.try_consume_lit(",\"space_id\":") {
        let raw = cur.read_u64().map_err(fail)?;
        u32::try_from(raw).map_err(|_| fail("malformed_number"))?
    } else {
        0
    };
    let dropped_since_last = if cur.try_consume_lit(",\"dropped_since_last\":") {
        cur.read_u64().map_err(fail)?
    } else {
        0
    };
    cur.expect_lit(",\"entry_hash\":").map_err(fail)?;
    let entry_hash = cur.read_json_string().map_err(fail)?;
    cur.expect_lit("}").map_err(fail)?;
    cur.finish().map_err(fail)?;

    Ok(ChainedAuditRecord {
        entry: AuditEntry {
            seq,
            tick,
            subject: SubjectId::new(boot_gen, pid),
            grant_id,
            service,
            action,
            resource,
            outcome,
            detail,
            correlation_id,
            delegated_origin,
            resource_class,
            byte_count,
            space_id,
            dropped_since_last,
        },
        prev_hash,
        entry_hash,
    })
}

/// Strictly parses one chained audit line and verifies both exact canonical encoding and SHA-256 hash.
pub fn parse_and_verify_line(
    raw_line: &str,
) -> Result<ChainedAuditRecord, (Option<u64>, &'static str)> {
    let record = parse_chained_line_raw(raw_line)?;
    let seq = record.entry.seq;
    if !is_valid_sha256_hex(&record.prev_hash) {
        return Err((Some(seq), "invalid_prev_hash"));
    }
    if !is_valid_sha256_hex(&record.entry_hash) {
        return Err((Some(seq), "invalid_entry_hash"));
    }
    let canonical = format_chained_line(&record.entry, &record.prev_hash, &record.entry_hash);
    if canonical != raw_line {
        return Err((Some(seq), "non_canonical_line"));
    }
    let expected = compute_entry_hash(&record.prev_hash, &record.entry);
    if expected != record.entry_hash {
        return Err((Some(seq), "entry_hash_mismatch"));
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;
    use rustic_rbus::AuditMeta;

    #[test]
    fn audit_chain_verifies_mixed_v1_and_v2_lines_and_detects_v2_tampering() {
        let mut fs = MockFs::new();
        let mut chain = AuditChain::new();

        // Record 1: legacy v1 line (all v2 fields default -> omitted from JSON and hash preimage).
        let e1 = AuditEntry::new(
            1,
            10,
            SubjectId::new(1, 5),
            Some(GrantId(1)),
            "vfs",
            "read",
            "/work/a.txt",
            AuditOutcome::Allowed,
            "ok",
        );
        chain.append_entry(&mut fs, &e1);
        let log_v1 = core::str::from_utf8(fs.files.get(AUDIT_CHAIN_PATH).unwrap()).unwrap();
        assert!(!log_v1.contains("correlation_id"));
        assert!(!log_v1.contains("resource_class"));

        // Record 2: full v2 line with all 6 additive observability fields populated.
        let e2 = AuditEntry::with_meta(
            2,
            11,
            SubjectId::new(1, 9),
            Some(GrantId(2)),
            "kv",
            "get",
            "service:kv",
            AuditOutcome::Allowed,
            "forwarded_ok",
            AuditMeta {
                correlation_id: 42,
                delegated_origin: Some(SubjectId::new(1, 3)),
                resource_class: String::from("dynamic_forward"),
                byte_count: 512,
                space_id: 7,
                dropped_since_last: 2,
            },
        );
        chain.append_entry(&mut fs, &e2);

        // Record 3: another legacy v1 line following v2.
        let e3 = AuditEntry::new(
            3,
            12,
            SubjectId::new(1, 5),
            None,
            "audit",
            "verify",
            "audit",
            AuditOutcome::Allowed,
            "ok",
        );
        chain.append_entry(&mut fs, &e3);

        // Full chain verifies cleanly, and survives reload from disk!
        let rep = chain.verify(&mut fs);
        assert!(rep.ok, "expected valid mixed chain: {rep:?}");
        assert_eq!(rep.entries_checked, 3);
        assert_eq!(rep.tip_seq, 3);

        let (reloaded, resume_seq) = AuditChain::load_from_fs(&mut fs);
        assert_eq!(resume_seq, 3);
        assert!(reloaded.verify(&mut fs).ok);

        // Tamper a v2 field (`correlation_id:42` -> `correlation_id:43`): SHA-256 MUST fail!
        let mut tampered_fs = fs.clone();
        let raw = tampered_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let modified = text.replacen("\"correlation_id\":42", "\"correlation_id\":43", 1);
        *raw = modified.into_bytes();
        let bad = reloaded.verify(&mut tampered_fs);
        assert!(!bad.ok);
        assert_eq!(bad.tampered_seq, Some(2));
        assert_eq!(bad.error.as_deref(), Some("entry_hash_mismatch"));

        // Injecting non-canonical default v2 field (`"correlation_id":0`) MUST fail!
        let mut non_canon_fs = fs;
        let raw = non_canon_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let injected = text.replacen(
            "\"detail\":\"ok\",\"entry_hash\"",
            "\"detail\":\"ok\",\"correlation_id\":0,\"entry_hash\"",
            1,
        );
        *raw = injected.into_bytes();
        let bad_canon = reloaded.verify(&mut non_canon_fs);
        assert!(!bad_canon.ok);
        assert_eq!(bad_canon.tampered_seq, Some(1));
        assert_eq!(bad_canon.error.as_deref(), Some("non_canonical_line"));
    }
}
