// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and semantic scene renderer for the graphical
//! Agent Guard control panel (`/bin/approvals.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ui::{Rect, WindowChrome};

const DEFAULT_WIN_X: u64 = 180;
const DEFAULT_WIN_Y: u64 = 72;
const DEFAULT_WIN_W: u64 = 600;
const DEFAULT_WIN_H: u64 = 430;

const NODE_REFRESH: u64 = 1;
const NODE_TAB_APPROVALS: u64 = 2;
const NODE_TAB_AUDIT: u64 = 3;
const NODE_TAB_FIREWALL: u64 = 4;
const NODE_DIFF_LABEL: u64 = 50;
const NODE_STATUS_LABEL: u64 = 51;
const NODE_APPROVE_BASE: u64 = 100;
const NODE_DENY_BASE: u64 = 200;
const NODE_DIFF_BASE: u64 = 300;
const NODE_ROLLBACK_BASE: u64 = 400;
const NODE_BR_DIFF_BASE: u64 = 500;
const NODE_BR_MERGE_BASE: u64 = 600;
const NODE_BR_DISCARD_BASE: u64 = 700;
const NODE_REVOKE_BASE: u64 = 800;
const NODE_FW_ALLOW_BASE: u64 = 900;
const NODE_FW_DENY_BASE: u64 = 950;
const MAX_VISIBLE_ROWS: usize = 3;
const MAX_VISIBLE_BRANCHES: usize = 3;
const MAX_VISIBLE_SNAPS: usize = 3;
const MAX_VISIBLE_SUBJECTS: usize = 4;
const MAX_VISIBLE_AUDIT: usize = 7;
const MAX_VISIBLE_FW: usize = 8;

const TAB_INACTIVE_BG: u32 = 0xFF33_4155;
const WARN_TEXT: u32 = 0xFFF5_9E0B;
const DENIED_TEXT: u32 = 0xFFF8_7171;
const ALLOWED_TEXT: u32 = 0xFF4A_DE80;

const BG_COLOR: u32 = 0xFF14_1923;
const HEADER_BG: u32 = 0xFF1F_2937;
const ROW_BG: u32 = 0xFF1C_2433;
const BORDER_COLOR: u32 = 0xFF37_4151;
const TEXT_PRIMARY: u32 = 0xFFF3_F4F6;
const TEXT_MUTED: u32 = 0xFF9C_A3AF;
const APPROVE_BG: u32 = 0xFF15_803D;
const DENY_BG: u32 = 0xFFB9_1C1C;
const REFRESH_BG: u32 = 0xFF25_63EB;
const STATUS_BG: u32 = 0xFF0F_172A;

/// Abstract `RBus` backend consumed by [`execute`].
pub trait GuardBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Invocation parameters for `/bin/approvals.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardConfig {
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl GuardConfig {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut cfg = Self {
            win_x: DEFAULT_WIN_X,
            win_y: DEFAULT_WIN_Y,
            win_w: DEFAULT_WIN_W,
            win_h: DEFAULT_WIN_H,
            max_events: 0,
        };
        for tok in raw.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                return Err("malformed_arg");
            };
            match k {
                "win_x" => cfg.win_x = v.parse().map_err(|_| "invalid_win_x")?,
                "win_y" => cfg.win_y = v.parse().map_err(|_| "invalid_win_y")?,
                "win_w" => cfg.win_w = v.parse().map_err(|_| "invalid_win_w")?,
                "win_h" => cfg.win_h = v.parse().map_err(|_| "invalid_win_h")?,
                "max_events" => cfg.max_events = v.parse().map_err(|_| "invalid_max_events")?,
                _ => return Err("unknown_arg"),
            }
        }
        Ok(cfg)
    }
}

/// Summary emitted when `/bin/approvals.elf` exits cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardReport {
    pub window_id: u64,
    pub decisions: usize,
    pub events_handled: usize,
}

impl GuardReport {
    pub fn format_line(&self) -> String {
        format!(
            "AGENT_GUARD ok window_id={} decisions={} events={}\r\n",
            self.window_id, self.decisions, self.events_handled
        )
    }
}

/// Failure report emitted when `/bin/approvals.elf` cannot start or loses IPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl GuardFailure {
    pub fn format_line(&self) -> String {
        format!(
            "AGENT_GUARD err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ApprovalItem {
    id: u64,
    pid: u64,
    state: String,
    service: String,
    action: String,
    resource: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BranchItem {
    name: String,
    owner_pid: u64,
    changes: u64,
    conflicts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardTab {
    Approvals,
    Audit,
    Firewall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AppFirewallRow {
    target: String,
    kind: String,
    policy: String,
    host: String,
    port: u64,
    allowed: u64,
    blocked: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SubjectGrants {
    pid: u64,
    grant_count: usize,
    scopes: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuditRow {
    seq: u64,
    pid: u64,
    outcome: String,
    service: String,
    action: String,
    resource: String,
}

struct GuardState {
    client_w: u32,
    client_h: u32,
    tab: GuardTab,
    items: Vec<ApprovalItem>,
    branches: Vec<BranchItem>,
    snapshots: Vec<String>,
    subjects: Vec<SubjectGrants>,
    audit_rows: Vec<AuditRow>,
    fw_rows: Vec<AppFirewallRow>,
    fw_total_allowed: u64,
    fw_total_blocked: u64,
    diff_summary: String,
    status_line: String,
    decisions: usize,
}

impl GuardState {
    fn new(client_w: u32, client_h: u32) -> Self {
        Self {
            client_w,
            client_h,
            tab: GuardTab::Approvals,
            items: Vec::new(),
            branches: Vec::new(),
            snapshots: Vec::new(),
            subjects: Vec::new(),
            audit_rows: Vec::new(),
            fw_rows: Vec::new(),
            fw_total_allowed: 0,
            fw_total_blocked: 0,
            diff_summary: String::from(
                "Select [Diff] on any branch or snapshot to inspect changes",
            ),
            status_line: String::from("Monitoring ADR-0002 approvals & CoW branches"),
            decisions: 0,
        }
    }

    fn refresh(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("approval"),
            action: String::from("list"),
            resource: String::from("service:approval"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            self.status_line = String::from("error: approval service unavailable");
            return;
        };
        if resp.status.is_err() {
            self.status_line = String::from("error: approval list denied");
            return;
        }
        let mut parsed = Vec::new();
        if let Some(entries) = resp.payload.get("entries").and_then(Value::as_list) {
            for entry in entries {
                let id = entry.get("id").and_then(Value::as_u64).unwrap_or(0);
                let pid = entry.get("pid").and_then(Value::as_u64).unwrap_or(0);
                let state = entry
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let service = entry.get("service").and_then(Value::as_str).unwrap_or("?");
                let action = entry.get("action").and_then(Value::as_str).unwrap_or("?");
                let resource = entry.get("resource").and_then(Value::as_str).unwrap_or("?");
                if id > 0 {
                    parsed.push(ApprovalItem {
                        id,
                        pid,
                        state: String::from(state),
                        service: String::from(service),
                        action: String::from(action),
                        resource: String::from(resource),
                    });
                }
            }
        }
        let pending_count = parsed.iter().filter(|i| i.state == "pending").count();
        self.items = parsed;
        self.refresh_branches(bus);
        self.refresh_snapshots(bus);
        self.refresh_audit_and_grants(bus);
        self.refresh_app_firewall(bus);
        self.status_line = match self.tab {
            GuardTab::Approvals => format!(
                "{pending_count} pending, {} branches, {} snapshots",
                self.branches.len(),
                self.snapshots.len()
            ),
            GuardTab::Audit => format!(
                "{} active PIDs, {} audit entries",
                self.subjects.len(),
                self.audit_rows.len()
            ),
            GuardTab::Firewall => format!(
                "App Firewall: {} profiles, {} allowed, {} blocked",
                self.fw_rows.len(),
                self.fw_total_allowed,
                self.fw_total_blocked
            ),
        };
    }

    fn refresh_app_firewall(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("net"),
            action: String::from("list_app_policies"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        self.fw_total_allowed = resp
            .payload
            .get("total_allowed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.fw_total_blocked = resp
            .payload
            .get("total_blocked")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut rows = Vec::new();
        if let Some(list) = resp.payload.get("policies").and_then(Value::as_list) {
            for item in list.iter().take(MAX_VISIBLE_FW) {
                let target = item.get("target").and_then(Value::as_str).unwrap_or("?");
                let kind = item.get("kind").and_then(Value::as_str).unwrap_or("role");
                let policy = item.get("policy").and_then(Value::as_str).unwrap_or("deny");
                let host = item.get("host").and_then(Value::as_str).unwrap_or("");
                let port = item.get("port").and_then(Value::as_u64).unwrap_or(0);
                let allowed = item.get("allowed").and_then(Value::as_u64).unwrap_or(0);
                let blocked = item.get("blocked").and_then(Value::as_u64).unwrap_or(0);
                rows.push(AppFirewallRow {
                    target: String::from(target),
                    kind: String::from(kind),
                    policy: String::from(policy),
                    host: String::from(host),
                    port,
                    allowed,
                    blocked,
                });
            }
        }
        self.fw_rows = rows;
    }

    fn set_app_firewall_policy(&mut self, target: &str, policy: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("net"),
            action: String::from("set_app_policy"),
            resource: String::from("service:net"),
            args: vec![
                (String::from("target"), Value::Str(String::from(target))),
                (String::from("policy"), Value::Str(String::from(policy))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh(bus);
                self.status_line = format!("Firewall: {target} -> {policy}");
            }
            _ => {
                self.status_line = format!("Failed to update firewall for {target}");
            }
        }
    }

    fn refresh_audit_and_grants(&mut self, bus: &mut impl GuardBus) {
        let grants_req = CallRequest {
            service: String::from("audit"),
            action: String::from("grants"),
            resource: String::from("audit"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&grants_req)
            && resp.status.is_ok()
            && let Some(list) = resp.payload.get("grants").and_then(Value::as_list)
        {
            let mut grouped: Vec<(u64, usize, Vec<String>)> = Vec::new();
            for item in list {
                if item.get("revoked").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                let pid = item.get("pid").and_then(Value::as_u64).unwrap_or(0);
                if pid == 0 {
                    continue;
                }
                let scope = item.get("scope").and_then(Value::as_str).unwrap_or("?");
                if let Some(entry) = grouped.iter_mut().find(|(p, _, _)| *p == pid) {
                    entry.1 += 1;
                    if !entry.2.iter().any(|s| s == scope) && entry.2.len() < 3 {
                        entry.2.push(String::from(scope));
                    }
                } else {
                    grouped.push((pid, 1, vec![String::from(scope)]));
                }
            }
            grouped.sort_by_key(|a| core::cmp::Reverse(a.0));
            self.subjects = grouped
                .into_iter()
                .take(MAX_VISIBLE_SUBJECTS)
                .map(|(pid, grant_count, scopes)| SubjectGrants {
                    pid,
                    grant_count,
                    scopes: scopes.join(", "),
                })
                .collect();
        }

        let tail_req = CallRequest {
            service: String::from("audit"),
            action: String::from("tail"),
            resource: String::from("audit"),
            args: vec![(String::from("limit"), Value::U64(12))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&tail_req)
            && resp.status.is_ok()
            && let Some(entries) = resp.payload.get("entries").and_then(Value::as_list)
        {
            let mut rows = Vec::new();
            for entry in entries.iter().rev().take(MAX_VISIBLE_AUDIT) {
                let seq = entry.get("seq").and_then(Value::as_u64).unwrap_or(0);
                let pid = entry.get("pid").and_then(Value::as_u64).unwrap_or(0);
                let outcome = entry.get("outcome").and_then(Value::as_str).unwrap_or("?");
                let service = entry.get("service").and_then(Value::as_str).unwrap_or("?");
                let action = entry.get("action").and_then(Value::as_str).unwrap_or("?");
                let resource = entry.get("resource").and_then(Value::as_str).unwrap_or("?");
                rows.push(AuditRow {
                    seq,
                    pid,
                    outcome: String::from(outcome),
                    service: String::from(service),
                    action: String::from(action),
                    resource: String::from(resource),
                });
            }
            self.audit_rows = rows;
        }
    }

    fn revoke_pid(&mut self, pid: u64, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("audit"),
            action: String::from("revoke_pid"),
            resource: String::from("audit"),
            args: vec![(String::from("pid"), Value::U64(pid))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let revoked = resp
                    .payload
                    .get("revoked_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.decisions += 1;
                self.refresh(bus);
                self.status_line = format!("Revoked {revoked} grants for PID {pid}");
            }
            _ => {
                self.status_line = format!("Failed to revoke PID {pid}");
            }
        }
    }

    fn refresh_branches(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("branch"),
            action: String::from("list"),
            resource: String::from("/work"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let mut open = Vec::new();
        if let Some(list) = resp.payload.get("branches").and_then(Value::as_list) {
            for item in list {
                let state = item.get("state").and_then(Value::as_str).unwrap_or("");
                if state != "open" {
                    continue;
                }
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                open.push(BranchItem {
                    name: String::from(name),
                    owner_pid: item.get("owner_pid").and_then(Value::as_u64).unwrap_or(0),
                    changes: item.get("changes").and_then(Value::as_u64).unwrap_or(0),
                    conflicts: item.get("conflicts").and_then(Value::as_u64).unwrap_or(0),
                });
                if open.len() >= MAX_VISIBLE_BRANCHES {
                    break;
                }
            }
        }
        self.branches = open;
    }

    fn inspect_branch_diff(&mut self, branch: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("branch"),
            action: String::from("diff"),
            resource: String::from("/work"),
            args: vec![(String::from("branch"), Value::Str(String::from(branch)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let conflicts = resp
                    .payload
                    .get("conflicts")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let mut parts = Vec::new();
                if let Some(entries) = resp.payload.get("entries").and_then(Value::as_list) {
                    for entry in entries.iter().take(4) {
                        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("chg");
                        let path = entry.get("path").and_then(Value::as_str).unwrap_or("?");
                        let conf = entry
                            .get("conflict")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if conf {
                            parts.push(format!("{kind}!{path}"));
                        } else {
                            parts.push(format!("{kind} {path}"));
                        }
                    }
                }
                if parts.is_empty() {
                    self.diff_summary = format!("branch {branch}: clean (0 changes)");
                } else {
                    self.diff_summary = format!(
                        "branch {branch} (conflicts={conflicts}): {}",
                        parts.join(", ")
                    );
                }
                self.status_line = format!("Inspected branch {branch} (conflicts={conflicts})");
            }
            _ => {
                self.diff_summary = format!("branch {branch}: diff failed");
            }
        }
    }

    fn merge_branch(&mut self, branch: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("branch"),
            action: String::from("merge"),
            resource: String::from("service:branch"),
            args: vec![(String::from("branch"), Value::Str(String::from(branch)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let applied = resp
                    .payload
                    .get("applied")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.decisions += 1;
                self.refresh(bus);
                self.diff_summary = format!("Merged branch {branch} ({applied} files applied)");
                self.status_line = format!("Merged branch {branch}");
            }
            Ok(resp) if resp.status == Err(RBusError::Conflict) => {
                self.diff_summary = format!("Merge blocked: branch {branch} has live conflict");
                self.status_line = format!("Conflict on branch {branch}");
            }
            _ => {
                self.status_line = format!("Failed to merge branch {branch}");
            }
        }
    }

    fn discard_branch(&mut self, branch: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("branch"),
            action: String::from("discard"),
            resource: String::from("/work"),
            args: vec![(String::from("branch"), Value::Str(String::from(branch)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh(bus);
                self.diff_summary = format!("Discarded branch {branch} (live /work untouched)");
                self.status_line = format!("Discarded branch {branch}");
            }
            _ => {
                self.status_line = format!("Failed to discard branch {branch}");
            }
        }
    }

    fn refresh_snapshots(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("list"),
            resource: String::from("/work"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let mut snaps = Vec::new();
        if let Some(list) = resp.payload.get("snapshots").and_then(Value::as_list) {
            for item in list.iter().rev().take(MAX_VISIBLE_SNAPS) {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    snaps.push(String::from(name));
                }
            }
        }
        self.snapshots = snaps;
    }

    fn inspect_diff(&mut self, snap: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("diff"),
            resource: String::from("/work"),
            args: vec![(String::from("from"), Value::Str(String::from(snap)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let mut parts = Vec::new();
                if let Some(entries) = resp.payload.get("entries").and_then(Value::as_list) {
                    for entry in entries.iter().take(4) {
                        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("chg");
                        let path = entry.get("path").and_then(Value::as_str).unwrap_or("?");
                        parts.push(format!("{kind} {path}"));
                    }
                }
                if parts.is_empty() {
                    self.diff_summary = format!("diff {snap}: clean (no changes)");
                } else {
                    self.diff_summary = format!("diff {snap}: {}", parts.join(", "));
                }
                self.status_line = format!("Inspected diff against {snap}");
            }
            _ => {
                self.diff_summary = format!("diff {snap}: failed");
            }
        }
    }

    fn rollback_snapshot(&mut self, snap: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("rollback"),
            resource: String::from("/work"),
            args: vec![(String::from("name"), Value::Str(String::from(snap)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh_snapshots(bus);
                self.diff_summary = format!("Rolled back workspace to {snap}");
                self.status_line = format!("Rolled back to {snap}");
            }
            _ => {
                self.status_line = format!("Failed to rollback {snap}");
            }
        }
    }

    fn decide(&mut self, id: u64, approve: bool, bus: &mut impl GuardBus) {
        let verb = if approve { "approve" } else { "deny" };
        let req = CallRequest {
            service: String::from("approval"),
            action: String::from(verb),
            resource: String::from("service:approval"),
            args: vec![(String::from("id"), Value::U64(id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh(bus);
                self.status_line = format!(
                    "Ticket #{id} {}",
                    if approve { "approved" } else { "denied" }
                );
            }
            _ => {
                self.status_line = format!("Failed to {verb} ticket #{id}");
            }
        }
    }

    fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let w = u64::from(self.client_w);
        let h = u64::from(self.client_h);
        let tab_app_x = w.saturating_sub(384);
        let tab_aud_x = w.saturating_sub(292);
        let tab_fw_x = w.saturating_sub(180);
        let refresh_x = w.saturating_sub(82);
        let mut child_ids = vec![
            Value::U64(NODE_TAB_APPROVALS),
            Value::U64(NODE_TAB_AUDIT),
            Value::U64(NODE_TAB_FIREWALL),
            Value::U64(NODE_REFRESH),
            Value::U64(NODE_DIFF_LABEL),
            Value::U64(NODE_STATUS_LABEL),
        ];
        let mut nodes = Vec::new();
        let tab_app_bg = if self.tab == GuardTab::Approvals {
            REFRESH_BG
        } else {
            TAB_INACTIVE_BG
        };
        let tab_aud_bg = if self.tab == GuardTab::Audit {
            REFRESH_BG
        } else {
            TAB_INACTIVE_BG
        };
        let tab_fw_bg = if self.tab == GuardTab::Firewall {
            REFRESH_BG
        } else {
            TAB_INACTIVE_BG
        };
        let mut cmds = vec![
            cmd_rect("fill_rect", 0, 0, w, h, BG_COLOR),
            cmd_rect("fill_rect", 0, 0, w, 34, HEADER_BG),
            cmd_text(10, 9, TEXT_PRIMARY, "Agent Guard"),
            cmd_rect("fill_rect", tab_app_x, 5, 86, 24, tab_app_bg),
            cmd_text(tab_app_x + 7, 9, TEXT_PRIMARY, "Approvals"),
            cmd_rect("fill_rect", tab_aud_x, 5, 106, 24, tab_aud_bg),
            cmd_text(tab_aud_x + 6, 9, TEXT_PRIMARY, "Audit/Grants"),
            cmd_rect("fill_rect", tab_fw_x, 5, 92, 24, tab_fw_bg),
            cmd_text(tab_fw_x + 14, 9, TEXT_PRIMARY, "Firewall"),
            cmd_rect("fill_rect", refresh_x, 5, 72, 24, REFRESH_BG),
            cmd_text(refresh_x + 8, 9, TEXT_PRIMARY, "Refresh"),
        ];

        let mut row_nodes = Vec::new();
        let diff_y;

        if self.tab == GuardTab::Firewall {
            diff_y = 38;
            let hdr = format!(
                "Per-App Network Egress Firewall (allowed={}, blocked={})",
                self.fw_total_allowed, self.fw_total_blocked
            );
            cmds.push(cmd_rect("fill_rect", 0, 38, w, 24, HEADER_BG));
            cmds.push(cmd_text(10, 42, TEXT_PRIMARY, &hdr));
            if self.fw_rows.is_empty() {
                cmds.push(cmd_text(
                    14,
                    72,
                    TEXT_MUTED,
                    "No per-app network egress policies configured.",
                ));
            } else {
                for (idx, row) in self.fw_rows.iter().take(MAX_VISIBLE_FW).enumerate() {
                    let y = 68 + (idx as u64) * 34;
                    if y + 30 > h.saturating_sub(28) {
                        break;
                    }
                    cmds.push(cmd_rect(
                        "fill_rect",
                        8,
                        y,
                        w.saturating_sub(16),
                        28,
                        ROW_BG,
                    ));
                    cmds.push(cmd_rect(
                        "border",
                        8,
                        y,
                        w.saturating_sub(16),
                        28,
                        BORDER_COLOR,
                    ));
                    let pol_col = if row.policy == "deny" {
                        DENIED_TEXT
                    } else if row.policy == "allow_host" {
                        WARN_TEXT
                    } else {
                        ALLOWED_TEXT
                    };
                    let host_part = if !row.host.is_empty() {
                        if row.port > 0 {
                            format!("({}:{})", row.host, row.port)
                        } else {
                            format!("({})", row.host)
                        }
                    } else {
                        String::new()
                    };
                    let label = format!(
                        "[{}] {:<10} {:<10}{} ok={} blk={}",
                        row.kind, row.target, row.policy, host_part, row.allowed, row.blocked
                    );
                    let max_chars = ((w.saturating_sub(164)) / 8).max(12) as usize;
                    let clipped: String = label.chars().take(max_chars).collect();
                    cmds.push(cmd_text(14, y + 6, pol_col, &clipped));

                    let allow_id = NODE_FW_ALLOW_BASE + idx as u64;
                    let deny_id = NODE_FW_DENY_BASE + idx as u64;
                    let allow_x = w.saturating_sub(148);
                    let deny_x = w.saturating_sub(74);
                    cmds.push(cmd_rect("fill_rect", allow_x, y + 4, 68, 20, APPROVE_BG));
                    cmds.push(cmd_text(allow_x + 12, y + 6, TEXT_PRIMARY, "Allow"));
                    cmds.push(cmd_rect("fill_rect", deny_x, y + 4, 60, 20, DENY_BG));
                    cmds.push(cmd_text(deny_x + 12, y + 6, TEXT_PRIMARY, "Deny"));
                    child_ids.push(Value::U64(allow_id));
                    child_ids.push(Value::U64(deny_id));
                    row_nodes.push(make_node(
                        allow_id,
                        "button",
                        &format!("fw_allow_{}", row.target),
                        "Allow",
                        (allow_x, y + 4, 68, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                    row_nodes.push(make_node(
                        deny_id,
                        "button",
                        &format!("fw_deny_{}", row.target),
                        "Deny",
                        (deny_x, y + 4, 60, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                }
            }
        } else if self.tab == GuardTab::Audit {
            cmds.push(cmd_rect("fill_rect", 0, 38, w, 22, HEADER_BG));
            cmds.push(cmd_text(
                10,
                41,
                TEXT_PRIMARY,
                "Active Ring-3 Capabilities (1-Click Revoke)",
            ));
            if self.subjects.is_empty() {
                cmds.push(cmd_text(
                    14,
                    68,
                    TEXT_MUTED,
                    "No active non-admin capability grants.",
                ));
            } else {
                for (idx, sub) in self.subjects.iter().take(MAX_VISIBLE_SUBJECTS).enumerate() {
                    let y = 64 + (idx as u64) * 28;
                    cmds.push(cmd_rect(
                        "fill_rect",
                        8,
                        y,
                        w.saturating_sub(16),
                        24,
                        ROW_BG,
                    ));
                    cmds.push(cmd_rect(
                        "border",
                        8,
                        y,
                        w.saturating_sub(16),
                        24,
                        BORDER_COLOR,
                    ));
                    let summary = format!(
                        "PID {:<3} ({} grants): {}",
                        sub.pid, sub.grant_count, sub.scopes
                    );
                    let max_chars = ((w.saturating_sub(106)) / 8).max(12) as usize;
                    let clipped: String = summary.chars().take(max_chars).collect();
                    cmds.push(cmd_text(14, y + 4, TEXT_PRIMARY, &clipped));

                    let rev_id = NODE_REVOKE_BASE + idx as u64;
                    let rev_x = w.saturating_sub(84);
                    cmds.push(cmd_rect("fill_rect", rev_x, y + 2, 70, 20, DENY_BG));
                    cmds.push(cmd_text(rev_x + 11, y + 4, TEXT_PRIMARY, "Revoke"));
                    child_ids.push(Value::U64(rev_id));
                    row_nodes.push(make_node(
                        rev_id,
                        "button",
                        &format!("revoke_pid_{}", sub.pid),
                        "Revoke",
                        (rev_x, y + 2, 70, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                }
            }

            let audit_y = 184u64;
            diff_y = audit_y;
            cmds.push(cmd_rect("fill_rect", 0, audit_y, w, 22, HEADER_BG));
            cmds.push(cmd_text(
                10,
                audit_y + 3,
                TEXT_PRIMARY,
                "Live Forensic Audit Log (/var/audit.log)",
            ));
            if self.audit_rows.is_empty() {
                cmds.push(cmd_text(
                    14,
                    audit_y + 28,
                    TEXT_MUTED,
                    "No RBus audit entries recorded yet.",
                ));
            } else {
                for (idx, row) in self.audit_rows.iter().take(MAX_VISIBLE_AUDIT).enumerate() {
                    let y = audit_y + 26 + (idx as u64) * 22;
                    if y + 18 > h.saturating_sub(26) {
                        break;
                    }
                    let color = match row.outcome.as_str() {
                        "denied" | "revoked" => DENIED_TEXT,
                        "confirmation_required" | "expired" => WARN_TEXT,
                        "allowed" => ALLOWED_TEXT,
                        _ => TEXT_MUTED,
                    };
                    let line = format!(
                        "#{} [{}] pid={} {}.{} {}",
                        row.seq, row.outcome, row.pid, row.service, row.action, row.resource
                    );
                    let max_chars = ((w.saturating_sub(20)) / 8).max(16) as usize;
                    let clipped: String = line.chars().take(max_chars).collect();
                    cmds.push(cmd_text(12, y, color, &clipped));
                }
            }
        } else {
            let branch_section_y = 136u64;
            let snap_section_y = h.saturating_sub(148).max(branch_section_y + 106);

            if self.items.is_empty() {
                cmds.push(cmd_text(
                    14,
                    52,
                    TEXT_MUTED,
                    "No pending or recorded agent approval tickets.",
                ));
            } else {
                for (idx, item) in self.items.iter().take(MAX_VISIBLE_ROWS).enumerate() {
                    let y = 42 + (idx as u64) * 30;
                    if y + 26 > branch_section_y.saturating_sub(6) {
                        break;
                    }
                    cmds.push(cmd_rect(
                        "fill_rect",
                        8,
                        y,
                        w.saturating_sub(16),
                        28,
                        ROW_BG,
                    ));
                    cmds.push(cmd_rect(
                        "border",
                        8,
                        y,
                        w.saturating_sub(16),
                        28,
                        BORDER_COLOR,
                    ));
                    let summary = format!(
                        "#{} [{}] pid={} {}.{} {}",
                        item.id, item.state, item.pid, item.service, item.action, item.resource
                    );
                    let max_chars = ((w.saturating_sub(176)) / 8).max(12) as usize;
                    let clipped: String = summary.chars().take(max_chars).collect();
                    cmds.push(cmd_text(14, y + 6, TEXT_PRIMARY, &clipped));

                    if item.state == "pending" {
                        let approve_id = NODE_APPROVE_BASE + idx as u64;
                        let deny_id = NODE_DENY_BASE + idx as u64;
                        let app_x = w.saturating_sub(152);
                        let den_x = w.saturating_sub(74);
                        cmds.push(cmd_rect("fill_rect", app_x, y + 3, 72, 22, APPROVE_BG));
                        cmds.push(cmd_text(app_x + 8, y + 6, TEXT_PRIMARY, "Approve"));
                        cmds.push(cmd_rect("fill_rect", den_x, y + 3, 60, 22, DENY_BG));
                        cmds.push(cmd_text(den_x + 12, y + 6, TEXT_PRIMARY, "Deny"));

                        child_ids.push(Value::U64(approve_id));
                        child_ids.push(Value::U64(deny_id));
                        row_nodes.push(make_node(
                            approve_id,
                            "button",
                            &format!("approve_{}", item.id),
                            "Approve",
                            (app_x, y + 3, 72, 22),
                            &["focus", "click"],
                            Vec::new(),
                        ));
                        row_nodes.push(make_node(
                            deny_id,
                            "button",
                            &format!("deny_{}", item.id),
                            "Deny",
                            (den_x, y + 3, 60, 22),
                            &["focus", "click"],
                            Vec::new(),
                        ));
                    }
                }
            }

            // Ephemeral CoW Sandbox Branches (1-Click Diff, Merge & Discard)
            cmds.push(cmd_rect("fill_rect", 0, branch_section_y, w, 22, HEADER_BG));
            cmds.push(cmd_text(
                10,
                branch_section_y + 3,
                TEXT_PRIMARY,
                "CoW Sandbox Branches (Diff / Merge / Discard)",
            ));
            if self.branches.is_empty() {
                cmds.push(cmd_text(
                    14,
                    branch_section_y + 28,
                    TEXT_MUTED,
                    "No open agent sandbox branches.",
                ));
            } else {
                for (idx, br) in self.branches.iter().take(MAX_VISIBLE_BRANCHES).enumerate() {
                    let y = branch_section_y + 26 + (idx as u64) * 26;
                    if y + 22 > snap_section_y.saturating_sub(4) {
                        break;
                    }
                    cmds.push(cmd_rect(
                        "fill_rect",
                        8,
                        y,
                        w.saturating_sub(16),
                        22,
                        ROW_BG,
                    ));
                    let label = format!("{} ({} chg, {} conf)", br.name, br.changes, br.conflicts);
                    let max_ch = (w.saturating_sub(232) / 8).max(10) as usize;
                    let clip: String = label.chars().take(max_ch).collect();
                    cmds.push(cmd_text(14, y + 3, TEXT_PRIMARY, &clip));

                    let diff_id = NODE_BR_DIFF_BASE + idx as u64;
                    let merge_id = NODE_BR_MERGE_BASE + idx as u64;
                    let disc_id = NODE_BR_DISCARD_BASE + idx as u64;
                    let diff_x = w.saturating_sub(212);
                    let merge_x = w.saturating_sub(152);
                    let disc_x = w.saturating_sub(84);
                    cmds.push(cmd_rect("fill_rect", diff_x, y + 1, 54, 20, REFRESH_BG));
                    cmds.push(cmd_text(diff_x + 10, y + 3, TEXT_PRIMARY, "Diff"));
                    cmds.push(cmd_rect("fill_rect", merge_x, y + 1, 62, 20, APPROVE_BG));
                    cmds.push(cmd_text(merge_x + 10, y + 3, TEXT_PRIMARY, "Merge"));
                    cmds.push(cmd_rect("fill_rect", disc_x, y + 1, 72, 20, DENY_BG));
                    cmds.push(cmd_text(disc_x + 8, y + 3, TEXT_PRIMARY, "Discard"));

                    child_ids.push(Value::U64(diff_id));
                    child_ids.push(Value::U64(merge_id));
                    child_ids.push(Value::U64(disc_id));
                    row_nodes.push(make_node(
                        diff_id,
                        "button",
                        &format!("br_diff_{}", br.name),
                        "Diff",
                        (diff_x, y + 1, 54, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                    row_nodes.push(make_node(
                        merge_id,
                        "button",
                        &format!("br_merge_{}", br.name),
                        "Merge",
                        (merge_x, y + 1, 62, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                    row_nodes.push(make_node(
                        disc_id,
                        "button",
                        &format!("br_discard_{}", br.name),
                        "Discard",
                        (disc_x, y + 1, 72, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                }
            }

            // Workspace CoW Snapshots & Visual Diff panel
            cmds.push(cmd_rect("fill_rect", 0, snap_section_y, w, 24, HEADER_BG));
            cmds.push(cmd_text(
                10,
                snap_section_y + 4,
                TEXT_PRIMARY,
                "CoW Snapshots (1-Click Diff & Rollback)",
            ));
            diff_y = snap_section_y + 28;
            let max_diff_chars = (w.saturating_sub(24) / 8).max(16) as usize;
            let diff_clip: String = self.diff_summary.chars().take(max_diff_chars).collect();
            cmds.push(cmd_text(12, diff_y, TEXT_MUTED, &diff_clip));

            for (idx, snap) in self.snapshots.iter().take(MAX_VISIBLE_SNAPS).enumerate() {
                let y = diff_y + 22 + (idx as u64) * 26;
                if y + 22 > h.saturating_sub(26) {
                    break;
                }
                cmds.push(cmd_rect(
                    "fill_rect",
                    8,
                    y,
                    w.saturating_sub(16),
                    22,
                    ROW_BG,
                ));
                cmds.push(cmd_text(14, y + 3, TEXT_PRIMARY, snap));

                let diff_btn_id = NODE_DIFF_BASE + idx as u64;
                let rb_btn_id = NODE_ROLLBACK_BASE + idx as u64;
                let diff_x = w.saturating_sub(156);
                let rb_x = w.saturating_sub(92);
                cmds.push(cmd_rect("fill_rect", diff_x, y + 1, 56, 20, REFRESH_BG));
                cmds.push(cmd_text(diff_x + 12, y + 3, TEXT_PRIMARY, "Diff"));
                cmds.push(cmd_rect("fill_rect", rb_x, y + 1, 80, 20, DENY_BG));
                cmds.push(cmd_text(rb_x + 8, y + 3, TEXT_PRIMARY, "Rollback"));

                child_ids.push(Value::U64(diff_btn_id));
                child_ids.push(Value::U64(rb_btn_id));
                row_nodes.push(make_node(
                    diff_btn_id,
                    "button",
                    &format!("diff_{snap}"),
                    "Diff",
                    (diff_x, y + 1, 56, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
                row_nodes.push(make_node(
                    rb_btn_id,
                    "button",
                    &format!("rollback_{snap}"),
                    "Rollback",
                    (rb_x, y + 1, 80, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
            }
        }

        let status_y = h.saturating_sub(24);
        cmds.push(cmd_rect("fill_rect", 0, status_y, w, 24, STATUS_BG));
        cmds.push(cmd_text(10, status_y + 4, TEXT_MUTED, &self.status_line));

        nodes.push(make_node(
            0,
            "window",
            "Agent Guard",
            &self.status_line,
            (0, 0, w, h),
            &[],
            child_ids,
        ));
        nodes.push(make_node(
            NODE_TAB_APPROVALS,
            "button",
            "tab_approvals",
            "Approvals",
            (tab_app_x, 5, 86, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_TAB_AUDIT,
            "button",
            "tab_audit",
            "Audit/Grants",
            (tab_aud_x, 5, 106, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_TAB_FIREWALL,
            "button",
            "tab_firewall",
            "Firewall",
            (tab_fw_x, 5, 92, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_REFRESH,
            "button",
            "refresh",
            "Refresh",
            (refresh_x, 5, 72, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_DIFF_LABEL,
            "label",
            "diff_summary",
            &self.diff_summary,
            (12, diff_y, w.saturating_sub(24), 18),
            &[],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_STATUS_LABEL,
            "label",
            "status",
            &self.status_line,
            (10, status_y + 4, w.saturating_sub(20), 18),
            &[],
            Vec::new(),
        ));
        nodes.extend(row_nodes);
        (nodes, cmds)
    }
}

/// Runs the Agent Guard GUI event loop over `bus`.
pub fn execute(config: &GuardConfig, bus: &mut impl GuardBus) -> Result<GuardReport, GuardFailure> {
    let win_rect = Rect::new(
        i32::try_from(config.win_x).unwrap_or(0),
        i32::try_from(config.win_y).unwrap_or(0),
        u32::try_from(config.win_w).unwrap_or(DEFAULT_WIN_W as u32),
        u32::try_from(config.win_h).unwrap_or(DEFAULT_WIN_H as u32),
    );
    let client = WindowChrome::client_rect(win_rect);

    let open_req = ui_req(
        "open",
        vec![
            (
                String::from("title"),
                Value::Str(String::from("Agent Guard")),
            ),
            (String::from("x"), Value::U64(config.win_x)),
            (String::from("y"), Value::U64(config.win_y)),
            (String::from("w"), Value::U64(config.win_w)),
            (String::from("h"), Value::U64(config.win_h)),
        ],
    );
    let open_resp = bus.call(&open_req).map_err(|e| GuardFailure {
        stage: "ui_open",
        reason: String::from(e.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = open_resp.status {
        return Err(GuardFailure {
            stage: "ui_open",
            reason: String::from(err.as_str()),
            exit_code: 2,
        });
    }
    let window_id = open_resp
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| GuardFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 2,
        })?;

    let mut state = GuardState::new(client.w.max(120), client.h.max(80));
    state.refresh(bus);
    push_scene(window_id, &state, bus)?;

    let mut events_handled = 0usize;
    let mut idle_polls = 0usize;
    loop {
        if config.max_events > 0 && events_handled >= config.max_events {
            close_window(window_id, bus);
            break;
        }
        let poll_req = ui_req(
            "poll_event",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let Ok(poll_resp) = bus.call(&poll_req) else {
            break;
        };
        if poll_resp.status.is_err() {
            close_window(window_id, bus);
            break;
        }
        let has_event = poll_resp
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            idle_polls += 1;
            if idle_polls.is_multiple_of(15) {
                let prev_items = state.items.clone();
                let prev_branches = state.branches.clone();
                let prev_snaps = state.snapshots.clone();
                let prev_subjects = state.subjects.clone();
                let prev_audit = state.audit_rows.clone();
                let prev_fw = state.fw_rows.clone();
                state.refresh(bus);
                if (state.items != prev_items
                    || state.branches != prev_branches
                    || state.snapshots != prev_snaps
                    || state.subjects != prev_subjects
                    || state.audit_rows != prev_audit
                    || state.fw_rows != prev_fw)
                    && push_scene(window_id, &state, bus).is_err()
                {
                    break;
                }
            }
            bus.sleep_briefly();
            continue;
        }

        events_handled += 1;
        let node_id = poll_resp
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let action = poll_resp
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let arg = poll_resp
            .payload
            .get("arg")
            .and_then(Value::as_str)
            .unwrap_or("");

        match action {
            "close" => {
                close_window(window_id, bus);
                break;
            }
            "resize" => {
                if let Some((w_s, h_s)) = arg.trim().split_once('x')
                    && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                {
                    state.client_w = nw.max(120);
                    state.client_h = nh.max(80);
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            "click" => {
                if node_id == NODE_TAB_APPROVALS {
                    state.tab = GuardTab::Approvals;
                    state.refresh(bus);
                } else if node_id == NODE_TAB_AUDIT {
                    state.tab = GuardTab::Audit;
                    state.refresh(bus);
                } else if node_id == NODE_TAB_FIREWALL {
                    state.tab = GuardTab::Firewall;
                    state.refresh(bus);
                } else if node_id == NODE_REFRESH {
                    state.refresh(bus);
                } else if (NODE_FW_ALLOW_BASE..NODE_FW_ALLOW_BASE + MAX_VISIBLE_FW as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_FW_ALLOW_BASE) as usize;
                    if let Some(target) = state.fw_rows.get(idx).map(|r| r.target.clone()) {
                        state.set_app_firewall_policy(&target, "allow_web", bus);
                    }
                } else if (NODE_FW_DENY_BASE..NODE_FW_DENY_BASE + MAX_VISIBLE_FW as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_FW_DENY_BASE) as usize;
                    if let Some(target) = state.fw_rows.get(idx).map(|r| r.target.clone()) {
                        state.set_app_firewall_policy(&target, "deny", bus);
                    }
                } else if (NODE_REVOKE_BASE..NODE_REVOKE_BASE + MAX_VISIBLE_SUBJECTS as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_REVOKE_BASE) as usize;
                    if let Some(pid) = state.subjects.get(idx).map(|s| s.pid) {
                        state.revoke_pid(pid, bus);
                    }
                } else if (NODE_APPROVE_BASE..NODE_APPROVE_BASE + MAX_VISIBLE_ROWS as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_APPROVE_BASE) as usize;
                    if let Some(id) = state.items.get(idx).map(|i| i.id) {
                        state.decide(id, true, bus);
                    }
                } else if (NODE_DENY_BASE..NODE_DENY_BASE + MAX_VISIBLE_ROWS as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_DENY_BASE) as usize;
                    if let Some(id) = state.items.get(idx).map(|i| i.id) {
                        state.decide(id, false, bus);
                    }
                } else if (NODE_DIFF_BASE..NODE_DIFF_BASE + MAX_VISIBLE_SNAPS as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_DIFF_BASE) as usize;
                    if let Some(snap) = state.snapshots.get(idx).cloned() {
                        state.inspect_diff(&snap, bus);
                    }
                } else if (NODE_ROLLBACK_BASE..NODE_ROLLBACK_BASE + MAX_VISIBLE_SNAPS as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_ROLLBACK_BASE) as usize;
                    if let Some(snap) = state.snapshots.get(idx).cloned() {
                        state.rollback_snapshot(&snap, bus);
                    }
                } else if (NODE_BR_DIFF_BASE..NODE_BR_DIFF_BASE + MAX_VISIBLE_BRANCHES as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_BR_DIFF_BASE) as usize;
                    if let Some(name) = state.branches.get(idx).map(|b| b.name.clone()) {
                        state.inspect_branch_diff(&name, bus);
                    }
                } else if (NODE_BR_MERGE_BASE..NODE_BR_MERGE_BASE + MAX_VISIBLE_BRANCHES as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_BR_MERGE_BASE) as usize;
                    if let Some(name) = state.branches.get(idx).map(|b| b.name.clone()) {
                        state.merge_branch(&name, bus);
                    }
                } else if (NODE_BR_DISCARD_BASE..NODE_BR_DISCARD_BASE + MAX_VISIBLE_BRANCHES as u64)
                    .contains(&node_id)
                {
                    let idx = (node_id - NODE_BR_DISCARD_BASE) as usize;
                    if let Some(name) = state.branches.get(idx).map(|b| b.name.clone()) {
                        state.discard_branch(&name, bus);
                    }
                }
                let _ = push_scene(window_id, &state, bus);
            }
            _ => {}
        }
    }

    Ok(GuardReport {
        window_id,
        decisions: state.decisions,
        events_handled,
    })
}

fn push_scene(
    window_id: u64,
    state: &GuardState,
    bus: &mut impl GuardBus,
) -> Result<(), GuardFailure> {
    let (nodes, cmds) = state.render_scene();
    let req = ui_req(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
    let resp = bus.call(&req).map_err(|e| GuardFailure {
        stage: "ui_scene",
        reason: String::from(e.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        return Err(GuardFailure {
            stage: "ui_scene",
            reason: String::from(err.as_str()),
            exit_code: 3,
        });
    }
    Ok(())
}

fn close_window(window_id: u64, bus: &mut impl GuardBus) {
    let _ = bus.call(&ui_req(
        "close",
        vec![(String::from("window_id"), Value::U64(window_id))],
    ));
}

fn ui_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

fn make_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: Vec<Value>,
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (String::from("children"), Value::List(children)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockGuardBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        state: &'static str,
        decided: Vec<(u64, &'static str)>,
    }

    impl GuardBus for MockGuardBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(7))]),
                    audit_seq: 1,
                }),
                ("ui", "set_scene") | ("ui", "close") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 2,
                }),
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.pop_front() {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(node_id)),
                                (String::from("action"), Value::Str(String::from(action))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                            audit_seq: 3,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )]),
                            audit_seq: 3,
                        })
                    }
                }
                ("approval", "list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("entries"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(1)),
                            (String::from("pid"), Value::U64(6)),
                            (String::from("state"), Value::Str(String::from(self.state))),
                            (String::from("service"), Value::Str(String::from("vfs"))),
                            (String::from("action"), Value::Str(String::from("write"))),
                            (
                                String::from("resource"),
                                Value::Str(String::from("/work/doc.txt")),
                            ),
                        ])]),
                    )]),
                    audit_seq: 4,
                }),
                ("approval", "approve") => {
                    let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                    self.state = "approved";
                    self.decided.push((id, "approve"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("state"),
                            Value::Str(String::from("approved")),
                        )]),
                        audit_seq: 5,
                    })
                }
                ("snap", "list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("snapshots"),
                        Value::List(vec![Value::Map(vec![(
                            String::from("name"),
                            Value::Str(String::from("ai-pre-1")),
                        )])]),
                    )]),
                    audit_seq: 6,
                }),
                ("snap", "diff") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("entries"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("kind"), Value::Str(String::from("modified"))),
                            (
                                String::from("path"),
                                Value::Str(String::from("/work/doc.txt")),
                            ),
                        ])]),
                    )]),
                    audit_seq: 7,
                }),
                ("snap", "rollback") => {
                    self.decided.push((99, "rollback"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("rolled_back"), Value::Bool(true))]),
                        audit_seq: 8,
                    })
                }
                ("audit", "grants") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("grants"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(1)),
                            (String::from("pid"), Value::U64(42)),
                            (String::from("scope"), Value::Str(String::from("/work"))),
                            (String::from("revoked"), Value::Bool(false)),
                        ])]),
                    )]),
                    audit_seq: 9,
                }),
                ("audit", "tail") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("entries"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("seq"), Value::U64(10)),
                            (String::from("pid"), Value::U64(42)),
                            (String::from("outcome"), Value::Str(String::from("denied"))),
                            (String::from("service"), Value::Str(String::from("vfs"))),
                            (String::from("action"), Value::Str(String::from("read"))),
                            (String::from("resource"), Value::Str(String::from("/etc"))),
                        ])]),
                    )]),
                    audit_seq: 10,
                }),
                ("audit", "revoke_pid") => {
                    let pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
                    self.decided.push((pid, "revoke_pid"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("pid"), Value::U64(pid)),
                            (String::from("revoked_count"), Value::U64(1)),
                        ]),
                        audit_seq: 11,
                    })
                }
                ("net", "list_app_policies") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("total_allowed"), Value::U64(3)),
                        (String::from("total_blocked"), Value::U64(1)),
                        (
                            String::from("policies"),
                            Value::List(vec![
                                Value::Map(vec![
                                    (String::from("target"), Value::Str(String::from("browser"))),
                                    (String::from("kind"), Value::Str(String::from("role"))),
                                    (String::from("role"), Value::Str(String::from("browser"))),
                                    (
                                        String::from("policy"),
                                        Value::Str(String::from("allow_web")),
                                    ),
                                    (String::from("host"), Value::Str(String::new())),
                                    (String::from("port"), Value::U64(0)),
                                    (String::from("allowed"), Value::U64(3)),
                                    (String::from("blocked"), Value::U64(0)),
                                ]),
                                Value::Map(vec![
                                    (String::from("target"), Value::Str(String::from("mcp"))),
                                    (String::from("kind"), Value::Str(String::from("role"))),
                                    (String::from("role"), Value::Str(String::from("mcp"))),
                                    (String::from("policy"), Value::Str(String::from("deny"))),
                                    (String::from("host"), Value::Str(String::new())),
                                    (String::from("port"), Value::U64(0)),
                                    (String::from("allowed"), Value::U64(0)),
                                    (String::from("blocked"), Value::U64(1)),
                                ]),
                            ]),
                        ),
                    ]),
                    audit_seq: 12,
                }),
                ("net", "set_app_policy") => {
                    let pol = req.arg("policy").and_then(Value::as_str).unwrap_or("deny");
                    self.decided
                        .push((if pol == "allow_web" { 1 } else { 0 }, "fw_policy"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                        audit_seq: 13,
                    })
                }
                _ => Err(RBusError::NotFound),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn guard_app_lists_approves_ticket_and_exits_on_close() {
        let mut bus = MockGuardBus {
            events: VecDeque::from([
                (NODE_APPROVE_BASE, "click", ""),
                (NODE_DIFF_BASE, "click", ""),
                (NODE_ROLLBACK_BASE, "click", ""),
                (0, "close", ""),
            ]),
            state: "pending",
            decided: Vec::new(),
        };
        let cfg = GuardConfig::parse("").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.window_id, 7);
        assert_eq!(report.decisions, 2);
        assert_eq!(bus.decided, vec![(1, "approve"), (99, "rollback")]);
    }

    #[test]
    fn guard_app_audit_tab_lists_grants_and_revokes_pid() {
        let mut bus = MockGuardBus {
            events: VecDeque::from([
                (NODE_TAB_AUDIT, "click", ""),
                (NODE_REVOKE_BASE, "click", ""),
                (0, "close", ""),
            ]),
            state: "pending",
            decided: Vec::new(),
        };
        let cfg = GuardConfig::parse("").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.decisions, 1);
        assert_eq!(bus.decided, vec![(42, "revoke_pid")]);
    }

    #[test]
    fn guard_app_firewall_tab_lists_and_toggles_per_app_policies() {
        let mut bus = MockGuardBus {
            events: VecDeque::from([
                (NODE_TAB_FIREWALL, "click", ""),
                (NODE_FW_DENY_BASE, "click", ""),
                (NODE_FW_ALLOW_BASE + 1, "click", ""),
                (0, "close", ""),
            ]),
            state: "pending",
            decided: Vec::new(),
        };
        let cfg = GuardConfig::parse("").unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.decisions, 2);
        assert_eq!(bus.decided, vec![(0, "fw_policy"), (1, "fw_policy")]);
    }
}
