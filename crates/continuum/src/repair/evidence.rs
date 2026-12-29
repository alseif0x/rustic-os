// SPDX-License-Identifier: Apache-2.0
//! Read-only scoped [`EvidenceCollector`] with secret redaction and time-ordered recent-change
//! timelines for `#258` Verified Trial Repair.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::continuum_privacy::{is_hard_excluded_path, redact_continuum_text};
use rustic_agent::hex_encode_digest;
use rustic_agent::intent::is_coarse_tier_token;
use rustic_agent::mission::path_within_scope;
use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef};

use super::{
    MAX_EVIDENCE_LOG_ENTRIES, MAX_RECENT_CHANGE_ENTRIES, REPAIR_SCHEMA_VERSION, RepairError,
};

/// Severity level for a component diagnostic log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Raw log record emitted by a service or subsystem prior to scoped collection and redaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentLogEntry {
    pub tick: u64,
    pub component: String,
    pub level: LogLevel,
    pub message: String,
}

/// Time-ordered record of a recent change scoped to a component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeTimelineEntry {
    pub tick: u64,
    pub component: String,
    pub path: String,
    pub revision_id: String,
    pub summary: String,
}

/// Strict read-only scope controlling what [`EvidenceCollector`] may inspect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceScope {
    pub component: String,
    pub allowed_paths: Vec<String>,
    pub max_log_entries: usize,
    pub max_change_entries: usize,
    pub extra_secret_markers: Vec<String>,
}

impl EvidenceScope {
    pub fn new(
        component: impl Into<String>,
        allowed_paths: Vec<String>,
    ) -> Result<Self, RepairError> {
        let component = component.into();
        let trimmed = component.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(RepairError::InvalidComponent);
        }
        if is_coarse_tier_token(trimmed) {
            return Err(RepairError::CoarseTierForbidden);
        }

        let mut normalized = Vec::with_capacity(allowed_paths.len());
        for raw in allowed_paths {
            if is_coarse_tier_token(&raw) {
                return Err(RepairError::CoarseTierForbidden);
            }
            let norm = normalize_workspace_path(&raw).map_err(|_| RepairError::InvalidScope)?;
            if norm == "/" {
                return Err(RepairError::InvalidScope);
            }
            if is_hard_excluded_path(&norm).is_some() {
                return Err(RepairError::ForbiddenPath(norm));
            }
            if !normalized.iter().any(|p| p == &norm) {
                normalized.push(norm);
            }
        }
        if normalized.is_empty() {
            return Err(RepairError::InvalidScope);
        }

        Ok(Self {
            component: trimmed.to_string(),
            allowed_paths: normalized,
            max_log_entries: MAX_EVIDENCE_LOG_ENTRIES,
            max_change_entries: MAX_RECENT_CHANGE_ENTRIES,
            extra_secret_markers: Vec::new(),
        })
    }

    pub fn with_extra_marker(mut self, marker: impl Into<String>) -> Self {
        let m = marker.into();
        if !m.is_empty() && !self.extra_secret_markers.iter().any(|x| x == &m) {
            self.extra_secret_markers.push(m);
        }
        self
    }

    pub fn path_allowed(&self, raw_path: &str) -> bool {
        let Ok(norm) = normalize_workspace_path(raw_path) else {
            return false;
        };
        if is_hard_excluded_path(&norm).is_some() {
            return false;
        }
        self.allowed_paths
            .iter()
            .any(|allowed| path_within_scope(&norm, allowed))
    }
}

/// Redacted, read-only diagnostic evidence snapshot scoped to one affected component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBundle {
    pub schema_version: String,
    pub component: String,
    pub read_only_collected: bool,
    pub scoped_logs: Vec<ComponentLogEntry>,
    pub recent_changes: Vec<ChangeTimelineEntry>,
    pub inspected_configs: BTreeMap<String, String>,
    pub inspected_revisions: BTreeMap<String, u64>,
    pub omitted_out_of_scope_logs: usize,
    pub omitted_out_of_scope_changes: usize,
    pub redaction_count: usize,
    pub evidence_digest: [u8; 32],
}

/// Strictly read-only scoped evidence collector (`#258`).
///
/// Takes only immutable `&RusticFs<D>` references so evidence collection can NEVER mutate live
/// filesystem state.
#[derive(Clone, Debug)]
pub struct EvidenceCollector {
    scope: EvidenceScope,
}

impl EvidenceCollector {
    pub fn new(scope: EvidenceScope) -> Self {
        Self { scope }
    }

    pub fn scope(&self) -> &EvidenceScope {
        &self.scope
    }

    /// Collects redacted logs, time-ordered recent changes, and scoped config files strictly for
    /// `self.scope.component` without modifying `fs`.
    pub fn collect<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        raw_logs: &[ComponentLogEntry],
        raw_changes: &[ChangeTimelineEntry],
        config_paths: &[&str],
    ) -> Result<EvidenceBundle, RepairError> {
        let mut redaction_count = 0usize;
        let mut omitted_out_of_scope_logs = 0usize;
        let mut scoped_logs = Vec::new();

        for entry in raw_logs {
            if entry.component != self.scope.component {
                omitted_out_of_scope_logs = omitted_out_of_scope_logs.saturating_add(1);
                continue;
            }
            let (msg, count) = redact_repair_text(&entry.message, &self.scope.extra_secret_markers);
            redaction_count = redaction_count.saturating_add(count);
            scoped_logs.push(ComponentLogEntry {
                tick: entry.tick,
                component: entry.component.clone(),
                level: entry.level,
                message: msg,
            });
        }
        scoped_logs.sort_by_key(|e| e.tick);
        if scoped_logs.len() > self.scope.max_log_entries {
            let drain_n = scoped_logs.len() - self.scope.max_log_entries;
            scoped_logs.drain(..drain_n);
        }

        let mut omitted_out_of_scope_changes = 0usize;
        let mut recent_changes = Vec::new();
        for ch in raw_changes {
            if ch.component != self.scope.component || !self.scope.path_allowed(&ch.path) {
                omitted_out_of_scope_changes = omitted_out_of_scope_changes.saturating_add(1);
                continue;
            }
            let norm_path =
                normalize_workspace_path(&ch.path).map_err(|_| RepairError::InvalidScope)?;
            let (summary, c1) = redact_repair_text(&ch.summary, &self.scope.extra_secret_markers);
            let (rev, c2) = redact_repair_text(&ch.revision_id, &self.scope.extra_secret_markers);
            redaction_count = redaction_count.saturating_add(c1).saturating_add(c2);
            recent_changes.push(ChangeTimelineEntry {
                tick: ch.tick,
                component: ch.component.clone(),
                path: norm_path,
                revision_id: rev,
                summary,
            });
        }
        recent_changes.sort_by_key(|c| c.tick);
        if recent_changes.len() > self.scope.max_change_entries {
            let drain_n = recent_changes.len() - self.scope.max_change_entries;
            recent_changes.drain(..drain_n);
        }

        let mut inspected_configs = BTreeMap::new();
        let mut inspected_revisions = BTreeMap::new();
        for raw_path in config_paths {
            let norm = normalize_workspace_path(raw_path).map_err(|_| RepairError::InvalidScope)?;
            if is_hard_excluded_path(&norm).is_some() {
                return Err(RepairError::ForbiddenPath(norm));
            }
            if !self.scope.path_allowed(&norm) {
                return Err(RepairError::ForbiddenPath(norm));
            }
            match fs.stat(TreePath::new(TreeRef::Live, &norm)) {
                Ok(st) if st.kind == FileKind::File => {
                    let len = usize::try_from(st.size.min(65_536)).unwrap_or(65_536);
                    let mut buf = vec![0u8; len];
                    if len > 0 {
                        let n = fs.read_at(TreePath::new(TreeRef::Live, &norm), 0, &mut buf)?;
                        buf.truncate(n);
                    }
                    let raw_text = String::from_utf8_lossy(&buf);
                    let (redacted, count) =
                        redact_repair_text(&raw_text, &self.scope.extra_secret_markers);
                    redaction_count = redaction_count.saturating_add(count);
                    inspected_configs.insert(norm.clone(), redacted);
                    inspected_revisions.insert(norm, st.generation);
                }
                Ok(_) | Err(FsError::NotFound) => {}
                Err(err) => return Err(RepairError::Filesystem(err)),
            }
        }

        let evidence_digest = compute_evidence_digest(
            &self.scope.component,
            &scoped_logs,
            &recent_changes,
            &inspected_configs,
            &inspected_revisions,
        );

        Ok(EvidenceBundle {
            schema_version: REPAIR_SCHEMA_VERSION.to_string(),
            component: self.scope.component.clone(),
            read_only_collected: true,
            scoped_logs,
            recent_changes,
            inspected_configs,
            inspected_revisions,
            omitted_out_of_scope_logs,
            omitted_out_of_scope_changes,
            redaction_count,
            evidence_digest,
        })
    }
}

/// Redacts PEM private keys, `PRIVATE_KEY=`/`API_KEY=`/`RUSTIC_SECRET=` assignments, `sk-`,
/// `ghp_`, `Bearer `, `password=`, `token=`, `/vault`, `/etc/shadow`, `/etc/keyring`, protected
/// prompt tokens, and caller-configured markers.
///
/// Returns `(redacted_text, replacement_count)`.
pub fn redact_repair_text(input: &str, extra_markers: &[String]) -> (String, usize) {
    let (without_pem, mut count) = strip_pem_private_keys(input);
    let (without_kv_keys, kv_count) = redact_key_assignments(&without_pem);
    count = count.saturating_add(kv_count);

    let after_continuum = redact_continuum_text(&without_kv_keys, extra_markers);
    if after_continuum != without_kv_keys {
        count = count.saturating_add(count_redaction_markers(&after_continuum));
    }
    (after_continuum, count)
}

fn strip_pem_private_keys(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut count = 0usize;
    while let Some(start) = find_pem_private_begin(rest) {
        out.push_str(&rest[..start]);
        out.push_str("[REDACTED:private_key]");
        count = count.saturating_add(1);
        let after_begin = &rest[start..];
        if let Some(end_tag) = after_begin.find("PRIVATE KEY-----") {
            let search_from = &after_begin[end_tag + "PRIVATE KEY-----".len()..];
            if let Some(close_idx) = search_from.find("-----END ") {
                let tail = &search_from[close_idx..];
                if let Some(tail_end) = tail.find("PRIVATE KEY-----") {
                    rest = &tail[tail_end + "PRIVATE KEY-----".len()..];
                    continue;
                }
            }
            // Truncated PEM private key: redact through end of line/payload.
            rest = "";
            break;
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    (out, count)
}

fn find_pem_private_begin(text: &str) -> Option<usize> {
    let mut idx = 0usize;
    while let Some(rel) = text[idx..].find("-----BEGIN ") {
        let abs = idx + rel;
        let line_end = text[abs..]
            .find('\n')
            .map_or(text.len(), |nl| abs.saturating_add(nl));
        let header_line = &text[abs..line_end];
        if header_line.contains("PRIVATE KEY-----") {
            return Some(abs);
        }
        idx = abs + "-----BEGIN ".len();
    }
    None
}

fn redact_key_assignments(input: &str) -> (String, usize) {
    const PREFIXES: [&str; 6] = [
        "private_key=",
        "api_key=",
        "secret_key=",
        "rustic_secret=",
        "aws_secret_access_key=",
        "ssh_host_ed25519_key=",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut count = 0usize;
    while i < bytes.len() {
        let rest = &input[i..];
        let mut matched = None;
        for pfx in PREFIXES {
            if rest.len() >= pfx.len()
                && rest.is_char_boundary(pfx.len())
                && rest[..pfx.len()].eq_ignore_ascii_case(pfx)
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            {
                matched = Some(pfx);
                break;
            }
        }
        if let Some(pfx) = matched {
            out.push_str(pfx);
            out.push_str("[REDACTED]");
            count = count.saturating_add(1);
            let mut tail_len = 0usize;
            for ch in input[i + pfx.len()..].chars() {
                if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | ')' | ']' | '}') {
                    break;
                }
                tail_len += ch.len_utf8();
            }
            i += pfx.len() + tail_len;
            continue;
        }
        let ch = rest.chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, count)
}

fn count_redaction_markers(text: &str) -> usize {
    let mut n = 0usize;
    let mut rest = text;
    while let Some(idx) = rest.find("[REDACTED") {
        n = n.saturating_add(1);
        rest = &rest[idx + "[REDACTED".len()..];
    }
    n
}

fn compute_evidence_digest(
    component: &str,
    logs: &[ComponentLogEntry],
    changes: &[ChangeTimelineEntry],
    configs: &BTreeMap<String, String>,
    revisions: &BTreeMap<String, u64>,
) -> [u8; 32] {
    let mut buf = String::new();
    let _ = writeln!(buf, "{REPAIR_SCHEMA_VERSION}:evidence:{component}");
    for log in logs {
        let _ = writeln!(buf, "L:{}:{}:{}", log.tick, log.level.as_str(), log.message);
    }
    for ch in changes {
        let _ = writeln!(
            buf,
            "C:{}:{}:{}:{}",
            ch.tick, ch.path, ch.revision_id, ch.summary
        );
    }
    for (path, content) in configs {
        let rev = revisions.get(path).copied().unwrap_or(0);
        let h = hex_encode_digest(&sha256(content.as_bytes()));
        let _ = writeln!(buf, "F:{path}:{rev}:{h}");
    }
    sha256(buf.as_bytes())
}

/// Renders a concise, human-readable timeline summary from an [`EvidenceBundle`].
pub fn format_evidence_summary(bundle: &EvidenceBundle) -> String {
    let mut out = format!(
        "component={} logs={} changes={} configs={} redactions={} digest={}\n",
        bundle.component,
        bundle.scoped_logs.len(),
        bundle.recent_changes.len(),
        bundle.inspected_configs.len(),
        bundle.redaction_count,
        hex_encode_digest(&bundle.evidence_digest),
    );
    for ch in &bundle.recent_changes {
        let _ = writeln!(
            out,
            "  [t={}] {} ({}) {}",
            ch.tick, ch.path, ch.revision_id, ch.summary
        );
    }
    out
}
