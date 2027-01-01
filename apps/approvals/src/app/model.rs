// SPDX-License-Identifier: Apache-2.0
//! Data models and `RBus` payload parsers for the Aurora Forge **Agents** app
//! (`/bin/approvals.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

/// Active right-pane tab in the Agents app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AgentsTab {
    Changes,
    Runs,
    Permissions,
    History,
    Objectives,
    Ecosystem,
}

/// Active sub-view for the bottom security panel inside the `Permissions` tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PermSubview {
    Grants,
    Policy,
    Firewall,
    TrustCenter,
}

/// Agent session entry returned by `agent.session_list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AgentSessionItem {
    pub(super) id: u64,
    pub(super) name: String,
    pub(super) kind: String,
    pub(super) state: String,
    pub(super) subject_pid: u64,
    pub(super) created_tick: u64,
    pub(super) expires_tick: u64,
    pub(super) active_mission_id: Option<u64>,
    pub(super) active_run_ids: Vec<u64>,
    pub(super) active_grants: u64,
    pub(super) allowed_scopes: Vec<String>,
    pub(super) client_name: String,
    pub(super) stop_stage: Option<String>,
    pub(super) stop_pending_runs: Vec<u64>,
    pub(super) stop_access_revoked: bool,
    pub(super) stop_missions_suspended: bool,
}

impl AgentSessionItem {
    pub(super) fn from_value(v: &Value) -> Option<Self> {
        let id = v.get("session_id").and_then(Value::as_u64)?;
        if id == 0 {
            return None;
        }
        let name = String::from(v.get("name").and_then(Value::as_str).unwrap_or("agent"));
        let kind = String::from(v.get("kind").and_then(Value::as_str).unwrap_or("custom"));
        let state = String::from(v.get("state").and_then(Value::as_str).unwrap_or("active"));
        let subject_pid = v.get("subject_pid").and_then(Value::as_u64).unwrap_or(0);
        let created_tick = v.get("created_tick").and_then(Value::as_u64).unwrap_or(0);
        let expires_tick = v.get("expires_tick").and_then(Value::as_u64).unwrap_or(0);
        let active_mission_id = v
            .get("active_mission_id")
            .and_then(Value::as_u64)
            .filter(|&m| m > 0);
        let active_run_ids = v
            .get("active_run_ids")
            .and_then(Value::as_list)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_u64)
                    .filter(|&r| r > 0)
                    .collect()
            })
            .unwrap_or_default();
        let active_grants = v.get("active_grants").and_then(Value::as_u64).unwrap_or(0);
        let allowed_scopes = v
            .get("allowed_scopes")
            .and_then(Value::as_list)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let client_name = v
            .get("pairing")
            .and_then(|p| p.get("client_name"))
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();

        let (stop_stage, stop_pending_runs, stop_access_revoked, stop_missions_suspended) =
            if let Some(stop) = v.get("stop")
                && !matches!(stop, Value::Null)
            {
                let stage = stop.get("stage").and_then(Value::as_str).map(String::from);
                let pending = stop
                    .get("pending_run_ids")
                    .and_then(Value::as_list)
                    .map(|l| l.iter().filter_map(Value::as_u64).collect())
                    .unwrap_or_default();
                let revoked = stop
                    .get("access_revoked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let suspended = stop
                    .get("missions_suspended")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                (stage, pending, revoked, suspended)
            } else {
                (None, Vec::new(), false, false)
            };

        Some(Self {
            id,
            name,
            kind,
            state,
            subject_pid,
            created_tick,
            expires_tick,
            active_mission_id,
            active_run_ids,
            active_grants,
            allowed_scopes,
            client_name,
            stop_stage,
            stop_pending_runs,
            stop_access_revoked,
            stop_missions_suspended,
        })
    }

    pub(super) fn kind_label(&self) -> &'static str {
        match self.kind.as_str() {
            "external_mcp" | "mcp" => "MCP",
            "internal_assistant" | "assistant" => "Assistant",
            _ => "Custom",
        }
    }

    pub(super) fn effective_state(&self, paused_locally: bool) -> &'static str {
        match self.state.as_str() {
            "stopping" => "Stopping",
            "stopped" => "Stopped",
            "expired" => "Expired",
            "paused" => "Paused",
            _ if paused_locally => "Paused",
            _ => "Active",
        }
    }

    pub(super) fn stop_stage_display(&self) -> Option<&'static str> {
        let raw = self.stop_stage.as_deref()?;
        Some(format_stop_stage(raw))
    }

    pub(super) fn ttl_label(&self, now_tick: u64) -> String {
        if self.state == "stopped" {
            return String::from("Ended");
        }
        if self.state == "expired" || (self.expires_tick > 0 && now_tick >= self.expires_tick) {
            return String::from("Expired");
        }
        if self.expires_tick == 0 {
            return String::from("TTL --");
        }
        let rem = self.expires_tick.saturating_sub(now_tick);
        if rem >= 3_600_000 {
            let secs = rem / 1000;
            format!("TTL {}h{:02}m", secs / 3600, (secs % 3600) / 60)
        } else if rem >= 60_000 {
            let secs = rem / 1000;
            format!("TTL {}m{:02}s", secs / 60, secs % 60)
        } else if rem >= 1_000 {
            format!("TTL {}s", rem / 1000)
        } else {
            format!("TTL {rem}t")
        }
    }
}

/// Converts a broker snake_case staged-stop stage into its canonical PascalCase label.
pub(super) fn format_stop_stage(raw: &str) -> &'static str {
    match raw {
        "revoking_access" | "RevokingAccess" => "RevokingAccess",
        "terminating_runs" | "TerminatingRuns" => "TerminatingRuns",
        "stopped" | "Stopped" => "Stopped",
        _ => "Stopping",
    }
}

/// Persistent CoW mission record returned by `mission.list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MissionItem {
    pub(super) id: u64,
    pub(super) title: String,
    pub(super) scope: String,
    pub(super) display_branch: String,
    pub(super) subject_pid: u64,
    pub(super) session_id: Option<u64>,
    pub(super) state: String,
    pub(super) review_digest: String,
    pub(super) comment: String,
    pub(super) steps_used: u64,
    pub(super) max_steps: u64,
    pub(super) changes: u64,
    pub(super) conflicts: u64,
    pub(super) egress_policy: String,
    pub(super) active_grants: u64,
    pub(super) reconcile_status: String,
    pub(super) reconcile_note: String,
    pub(super) undo_available: bool,
}

impl MissionItem {
    pub(super) fn state_label(&self) -> &'static str {
        match self.state.as_str() {
            "open" => "Open",
            "submitted" => "Submitted",
            "merged" => "Merged",
            "undone" => "Undone",
            "suspended" => "Suspended",
            "discarded" | "abandoned" => "Abandoned",
            _ => "Unknown",
        }
    }

    pub(super) fn short_digest(&self) -> &str {
        if self.review_digest.len() > 12 {
            &self.review_digest[..12]
        } else {
            &self.review_digest
        }
    }
}

/// Orphan RusticFS branch detected during reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OrphanBranchItem {
    pub(super) branch_id: u64,
    pub(super) scope: String,
    pub(super) state: String,
}

/// Isolated mission run record returned by `run.list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RunItem {
    pub(super) id: u64,
    pub(super) mission_id: u64,
    pub(super) kind: String,
    pub(super) entry: String,
    pub(super) state: String,
    pub(super) done: bool,
    pub(super) exit_code: Option<u64>,
    pub(super) output_bytes: u64,
    pub(super) truncated: bool,
    pub(super) error_detail: String,
    pub(super) timeout_s: u64,
}

impl RunItem {
    pub(super) fn from_value(v: &Value) -> Option<Self> {
        let id = v.get("run_id").and_then(Value::as_u64)?;
        if id == 0 {
            return None;
        }
        let state = String::from(v.get("state").and_then(Value::as_str).unwrap_or("queued"));
        let done = v
            .get("done")
            .and_then(Value::as_bool)
            .unwrap_or(!matches!(state.as_str(), "queued" | "running"));
        Some(Self {
            id,
            mission_id: v.get("mission_id").and_then(Value::as_u64).unwrap_or(0),
            kind: String::from(v.get("kind").and_then(Value::as_str).unwrap_or("js")),
            entry: String::from(v.get("entry").and_then(Value::as_str).unwrap_or("?")),
            state,
            done,
            exit_code: v.get("exit_code").and_then(Value::as_u64),
            output_bytes: v.get("output_bytes").and_then(Value::as_u64).unwrap_or(0),
            truncated: v.get("truncated").and_then(Value::as_bool).unwrap_or(false),
            error_detail: String::from(v.get("error_detail").and_then(Value::as_str).unwrap_or("")),
            timeout_s: v.get("timeout_s").and_then(Value::as_u64).unwrap_or(30),
        })
    }

    pub(super) fn kind_label(&self) -> &'static str {
        match self.kind.as_str() {
            "js" => "JS",
            "wasm" => "WASM",
            "elf" => "ELF",
            _ => "RUN",
        }
    }

    pub(super) fn state_label(&self) -> &'static str {
        match self.state.as_str() {
            "queued" => "Queued",
            "running" => "Running",
            "completed" => "Completed",
            "failed" => "Failed",
            "timed_out" => "TimedOut",
            "cancelled" => "Cancelled",
            "killed" => "Killed",
            _ => "Unknown",
        }
    }

    pub(super) fn is_active(&self) -> bool {
        !self.done && matches!(self.state.as_str(), "queued" | "running")
    }
}

/// Captured stdout/stderr console viewer model for a selected isolated run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RunOutputView {
    pub(super) run_id: u64,
    pub(super) lines: Vec<String>,
    pub(super) output_bytes: u64,
    pub(super) truncated: bool,
    pub(super) scroll_offset: usize,
}

impl RunOutputView {
    pub(super) fn from_payload(run_id: u64, payload: &Value) -> Self {
        let raw = payload.get("output").and_then(Value::as_str).unwrap_or("");
        let output_bytes = payload
            .get("output_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(raw.len() as u64);
        let truncated = payload
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let lines = if raw.is_empty() {
            Vec::new()
        } else {
            raw.lines().map(String::from).collect()
        };
        Self {
            run_id,
            lines,
            output_bytes,
            truncated,
            scroll_offset: 0,
        }
    }

    pub(super) fn scroll_by(&mut self, delta: isize, visible_lines: usize) {
        let max_off = self.lines.len().saturating_sub(visible_lines.max(1));
        let next = (self.scroll_offset as isize + delta).clamp(0, max_off as isize);
        self.scroll_offset = next as usize;
    }
}

/// Chunk size requested per `approval.show` page.
pub(super) const APPROVAL_SHOW_CHUNK_BYTES: u64 = 8_192;

/// Hard in-memory cap on accumulated approval payload content (256 KiB).
pub(super) const MAX_APPROVAL_CONTENT_BYTES: usize = 256 * 1024;

/// Result of appending one paginated `approval.show` chunk onto an [`ApprovalItem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AppendChunkOutcome {
    Complete,
    MoreAvailable,
    CapReached,
    Stalled,
    DigestMismatch,
}

fn clamp_utf8_bytes(raw: &str, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (String::from(raw), false);
    }
    let mut end = 0usize;
    for (idx, ch) in raw.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    (String::from(&raw[..end]), true)
}

/// Exact-content approval ticket returned by `approval.list` / `approval.show`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ApprovalItem {
    pub(super) id: u64,
    pub(super) pid: u64,
    pub(super) session_id: Option<u64>,
    pub(super) state: String,
    pub(super) status: String,
    pub(super) service: String,
    pub(super) action: String,
    pub(super) resource: String,
    pub(super) short_code: String,
    pub(super) request_digest: String,
    pub(super) preview: String,
    pub(super) full_content: String,
    pub(super) content_bytes: u64,
    pub(super) loaded_bytes: u64,
    pub(super) next_offset: u64,
    pub(super) truncated: bool,
    pub(super) detail_loaded: bool,
    pub(super) agent_reason: Option<String>,
    pub(super) agent_reason_untrusted: bool,
    pub(super) precondition_summary: String,
    pub(super) mission_id: Option<u64>,
    pub(super) expires_tick: u64,
}

impl ApprovalItem {
    pub(super) fn from_value(entry: &Value) -> Option<Self> {
        let id = entry.get("id").and_then(Value::as_u64)?;
        if id == 0 {
            return None;
        }
        let state = String::from(
            entry
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
        );
        let status = String::from(
            entry
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or(state.as_str()),
        );
        let agent_reason = entry
            .get("agent_reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let agent_reason_untrusted = entry
            .get("agent_reason_untrusted")
            .and_then(Value::as_bool)
            .unwrap_or(agent_reason.is_some());
        let precondition_summary = entry
            .get("precondition")
            .filter(|v| !matches!(v, Value::Null))
            .and_then(|pre| {
                pre.get("summary")
                    .and_then(Value::as_str)
                    .or_else(|| pre.get("kind").and_then(Value::as_str))
            })
            .map(String::from)
            .unwrap_or_default();

        let preview = String::from(entry.get("preview").and_then(Value::as_str).unwrap_or(""));
        let show_chunk = entry
            .get("full_content")
            .and_then(Value::as_str)
            .or_else(|| entry.get("content_preview").and_then(Value::as_str));
        let detail_loaded = show_chunk.is_some()
            || entry.get("content_bytes").is_some()
            || entry.get("truncated").is_some()
            || entry.get("next_offset").is_some();
        let raw_full = match show_chunk {
            Some(s) => s,
            None => preview.as_str(),
        };
        let (full_content, exceeded_cap) = clamp_utf8_bytes(raw_full, MAX_APPROVAL_CONTENT_BYTES);
        let loaded_bytes = if detail_loaded {
            full_content.len() as u64
        } else {
            0
        };
        let content_bytes = entry
            .get("content_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(if detail_loaded {
                raw_full.len() as u64
            } else {
                preview.len() as u64
            });
        let next_offset = if exceeded_cap {
            full_content.len() as u64
        } else {
            entry
                .get("next_offset")
                .and_then(Value::as_u64)
                .unwrap_or(loaded_bytes)
        };
        let truncated = exceeded_cap
            || entry
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || (detail_loaded && content_bytes > next_offset);

        Some(Self {
            id,
            pid: entry.get("pid").and_then(Value::as_u64).unwrap_or(0),
            session_id: entry
                .get("session_id")
                .and_then(Value::as_u64)
                .filter(|&s| s > 0),
            state,
            status,
            service: String::from(entry.get("service").and_then(Value::as_str).unwrap_or("?")),
            action: String::from(entry.get("action").and_then(Value::as_str).unwrap_or("?")),
            resource: String::from(entry.get("resource").and_then(Value::as_str).unwrap_or("?")),
            short_code: String::from(
                entry
                    .get("short_code")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            ),
            request_digest: String::from(
                entry
                    .get("request_digest")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            ),
            preview,
            full_content,
            content_bytes,
            loaded_bytes,
            next_offset,
            truncated,
            detail_loaded,
            agent_reason,
            agent_reason_untrusted,
            precondition_summary,
            mission_id: entry
                .get("mission_id")
                .and_then(Value::as_u64)
                .filter(|&m| m > 0),
            expires_tick: entry
                .get("expires_tick")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        })
    }

    pub(super) fn is_pending(&self) -> bool {
        self.state == "pending"
    }

    /// Returns `true` when this ticket mutates live workspace files (not isolated inside a
    /// mission branch) and therefore MUST use single-use exact-content `Approve Once` (Rule 3).
    pub(super) fn disallows_for_mission(&self) -> bool {
        self.service == "vfs"
            && matches!(
                self.action.as_str(),
                "write" | "mkdir" | "unlink" | "rmdir" | "rename" | "tar_create" | "tar_extract"
            )
            && !self.resource.starts_with("/missions/")
    }

    pub(super) fn reached_inspection_cap(&self) -> bool {
        self.full_content.len() >= MAX_APPROVAL_CONTENT_BYTES
    }

    /// Appends one paginated `approval.show` chunk onto `self.full_content` while enforcing
    /// the hard `MAX_APPROVAL_CONTENT_BYTES` memory ceiling and fail-closed truncation tracking.
    pub(super) fn append_show_chunk(
        &mut self,
        req_offset: u64,
        payload: &Value,
    ) -> AppendChunkOutcome {
        if let Some(dig) = payload.get("request_digest").and_then(Value::as_str)
            && !dig.is_empty()
            && !self.request_digest.is_empty()
            && dig != self.request_digest
        {
            return AppendChunkOutcome::DigestMismatch;
        }
        if let Some(st) = payload.get("state").and_then(Value::as_str) {
            self.state = String::from(st);
        }
        if let Some(status) = payload.get("status").and_then(Value::as_str) {
            self.status = String::from(status);
        }
        if let Some(exp) = payload.get("expires_tick").and_then(Value::as_u64) {
            self.expires_tick = exp;
        }
        if self.short_code.is_empty()
            && let Some(code) = payload.get("short_code").and_then(Value::as_str)
        {
            self.short_code = String::from(code);
        }

        let chunk = payload
            .get("full_content")
            .and_then(Value::as_str)
            .or_else(|| payload.get("content_preview").and_then(Value::as_str))
            .unwrap_or("");
        let remaining_cap = MAX_APPROVAL_CONTENT_BYTES.saturating_sub(self.full_content.len());
        if chunk.len() > remaining_cap {
            let (safe_chunk, _) = clamp_utf8_bytes(chunk, remaining_cap);
            let appended = safe_chunk.len() as u64;
            self.full_content.push_str(&safe_chunk);
            self.loaded_bytes = self.full_content.len() as u64;
            self.next_offset = req_offset.saturating_add(appended);
            let resp_total = payload
                .get("content_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(self.content_bytes);
            self.content_bytes = self.content_bytes.max(resp_total).max(self.loaded_bytes);
            self.truncated = true;
            self.detail_loaded = true;
            return AppendChunkOutcome::CapReached;
        }

        self.full_content.push_str(chunk);
        self.loaded_bytes = self.full_content.len() as u64;
        let resp_total = payload
            .get("content_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(self.content_bytes);
        self.content_bytes = self.content_bytes.max(resp_total).max(self.loaded_bytes);
        let next_offset = payload
            .get("next_offset")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| req_offset.saturating_add(chunk.len() as u64));
        let resp_truncated = payload.get("truncated").and_then(Value::as_bool);
        let still_truncated = resp_truncated.unwrap_or(next_offset < self.content_bytes)
            || next_offset < self.content_bytes;
        self.detail_loaded = true;

        if still_truncated && chunk.is_empty() && next_offset <= req_offset {
            self.truncated = true;
            return AppendChunkOutcome::Stalled;
        }
        self.next_offset = next_offset;
        self.truncated = still_truncated;
        if !still_truncated {
            AppendChunkOutcome::Complete
        } else if self.reached_inspection_cap() {
            AppendChunkOutcome::CapReached
        } else {
            AppendChunkOutcome::MoreAvailable
        }
    }

    pub(super) fn inspectable_content(&self) -> &str {
        if !self.full_content.is_empty() {
            &self.full_content
        } else {
            &self.preview
        }
    }

    pub(super) fn short_digest(&self) -> &str {
        if self.request_digest.len() > 12 {
            &self.request_digest[..12]
        } else {
            &self.request_digest
        }
    }
}

/// Parsed concrete rule from `/etc/agents/policy` (`agent.policy_show`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PolicyRuleItem {
    pub(super) label: String,
    pub(super) agent: String,
    pub(super) kind: String,
    pub(super) scope: String,
    pub(super) actions: String,
    pub(super) confirmation: String,
    pub(super) max_ttl_ms: u64,
}

/// Cached `/etc/agents/policy` status returned by `agent.policy_show`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PolicyStatus {
    pub(super) status: String,
    pub(super) rule_count: u64,
    pub(super) error_code: String,
    pub(super) error: String,
    pub(super) rules: Vec<PolicyRuleItem>,
}

impl Default for PolicyStatus {
    fn default() -> Self {
        Self {
            status: String::from("unknown"),
            rule_count: 0,
            error_code: String::new(),
            error: String::new(),
            rules: Vec::new(),
        }
    }
}

/// App Firewall egress rule row returned by `net.list_app_policies`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AppFirewallRow {
    pub(super) target: String,
    pub(super) kind: String,
    pub(super) policy: String,
    pub(super) host: String,
    pub(super) port: u64,
    pub(super) allowed: u64,
    pub(super) blocked: u64,
}

/// Active per-PID capability grants summary returned by `audit.grants`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SubjectGrants {
    pub(super) pid: u64,
    pub(super) grant_count: usize,
    pub(super) scopes: String,
}

/// Single forensic audit log line returned by `audit.tail`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AuditRow {
    pub(super) seq: u64,
    pub(super) pid: u64,
    pub(super) outcome: String,
    pub(super) service: String,
    pub(super) action: String,
    pub(super) resource: String,
}

/// Latest cryptographic verification result from `audit.verify`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(super) enum AuditVerifyStatus {
    #[default]
    Unchecked,
    Verified {
        entries_checked: u64,
        tip_seq: u64,
        tip_hash: String,
    },
    Tampered {
        entries_checked: u64,
        rollback_events: u64,
        tampered_seq: Option<u64>,
        error: String,
    },
}
