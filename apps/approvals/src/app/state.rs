// SPDX-License-Identifier: Apache-2.0
//! Live `RBus` state queries and administrative actions for Agent Guard (`/bin/approvals.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};
use rustic_sdk::ui_kit::{ShellThemeSnapshot, parse_shell_config, query_shell_config_request};

use super::diff::{ActiveDiffView, MissionItem};
use super::{
    GuardBus, MAX_VISIBLE_AUDIT, MAX_VISIBLE_BRANCHES, MAX_VISIBLE_FW, MAX_VISIBLE_MISSIONS,
    MAX_VISIBLE_SNAPS, MAX_VISIBLE_SUBJECTS,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ApprovalItem {
    pub(super) id: u64,
    pub(super) pid: u64,
    pub(super) state: String,
    pub(super) service: String,
    pub(super) action: String,
    pub(super) resource: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BranchItem {
    pub(super) name: String,
    pub(super) owner_pid: u64,
    pub(super) changes: u64,
    pub(super) conflicts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GuardTab {
    Approvals,
    Missions,
    Audit,
    Firewall,
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SubjectGrants {
    pub(super) pid: u64,
    pub(super) grant_count: usize,
    pub(super) scopes: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AuditRow {
    pub(super) seq: u64,
    pub(super) pid: u64,
    pub(super) outcome: String,
    pub(super) service: String,
    pub(super) action: String,
    pub(super) resource: String,
}

pub(super) struct GuardState {
    pub(super) client_w: u32,
    pub(super) client_h: u32,
    pub(super) tab: GuardTab,
    pub(super) items: Vec<ApprovalItem>,
    pub(super) approval_offset: usize,
    pub(super) branches: Vec<BranchItem>,
    pub(super) missions: Vec<MissionItem>,
    pub(super) active_diff: Option<ActiveDiffView>,
    pub(super) snapshots: Vec<String>,
    pub(super) subjects: Vec<SubjectGrants>,
    pub(super) audit_rows: Vec<AuditRow>,
    pub(super) fw_rows: Vec<AppFirewallRow>,
    pub(super) fw_total_allowed: u64,
    pub(super) fw_total_blocked: u64,
    pub(super) diff_summary: String,
    pub(super) status_line: String,
    pub(super) decisions: usize,
    pub(super) theme: ShellThemeSnapshot,
}

impl GuardState {
    pub(super) fn new(client_w: u32, client_h: u32) -> Self {
        Self {
            client_w,
            client_h,
            tab: GuardTab::Approvals,
            items: Vec::new(),
            approval_offset: 0,
            branches: Vec::new(),
            missions: Vec::new(),
            active_diff: None,
            snapshots: Vec::new(),
            subjects: Vec::new(),
            audit_rows: Vec::new(),
            fw_rows: Vec::new(),
            fw_total_allowed: 0,
            fw_total_blocked: 0,
            diff_summary: String::from(
                "Select [Diff] on any branch or snapshot to inspect changes",
            ),
            status_line: String::from("Monitoring ADR-0002 approvals & CoW missions"),
            decisions: 0,
            theme: ShellThemeSnapshot::default(),
        }
    }

    pub(super) fn sync_theme(&mut self, bus: &mut impl GuardBus) -> bool {
        let mut next = ShellThemeSnapshot::default();
        let mut got_theme_from_shell = false;
        if let Ok(resp) = bus.call(&query_shell_config_request())
            && resp.status.is_ok()
        {
            got_theme_from_shell = resp.payload.get("theme").and_then(Value::as_str).is_some();
            next = parse_shell_config(&resp.payload);
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("theme"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !t.eq_ignore_ascii_case("light");
            got_theme_from_shell = true;
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&CallRequest {
                service: String::from("session"),
                action: String::from("status"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !t.eq_ignore_ascii_case("light");
        }
        if next != self.theme {
            self.theme = next;
            true
        } else {
            false
        }
    }

    pub(super) fn refresh(&mut self, bus: &mut impl GuardBus) {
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
        // Always prioritize pending tickets (oldest first) ahead of closed/decided history
        // (newest first) so completed tickets can never hide new approval requests.
        parsed.sort_by(|a, b| {
            let a_pending = a.state == "pending";
            let b_pending = b.state == "pending";
            match (a_pending, b_pending) {
                (true, false) => core::cmp::Ordering::Less,
                (false, true) => core::cmp::Ordering::Greater,
                (true, true) => a.id.cmp(&b.id),
                (false, false) => b.id.cmp(&a.id),
            }
        });
        let pending_count = parsed.iter().filter(|i| i.state == "pending").count();
        self.items = parsed;
        if self.items.is_empty() {
            self.approval_offset = 0;
        } else if self.approval_offset >= self.items.len() {
            self.approval_offset = self.items.len() - 1;
        }
        self.refresh_branches(bus);
        self.refresh_missions(bus);
        self.refresh_snapshots(bus);
        self.refresh_audit_and_grants(bus);
        self.refresh_app_firewall(bus);
        self.status_line = match self.tab {
            GuardTab::Approvals => format!(
                "{pending_count} pending, {} branches, {} snapshots",
                self.branches.len(),
                self.snapshots.len()
            ),
            GuardTab::Missions => {
                let open_m = self.missions.iter().filter(|m| m.state == "open").count();
                format!(
                    "CoW Missions: {} total ({open_m} open) | Side-by-Side Diff ready",
                    self.missions.len()
                )
            }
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

    pub(super) fn refresh_missions(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("list"),
            resource: String::from("service:mission"),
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
        let mut parsed = Vec::new();
        if let Some(list) = resp.payload.get("missions").and_then(Value::as_list) {
            for item in list.iter().rev().take(MAX_VISIBLE_MISSIONS) {
                let id = item.get("mission_id").and_then(Value::as_u64).unwrap_or(0);
                if id == 0 {
                    continue;
                }
                parsed.push(MissionItem {
                    id,
                    title: String::from(item.get("title").and_then(Value::as_str).unwrap_or("?")),
                    display_branch: String::from(
                        item.get("display_branch")
                            .and_then(Value::as_str)
                            .unwrap_or("mission/?"),
                    ),
                    subject_pid: item.get("subject_pid").and_then(Value::as_u64).unwrap_or(0),
                    state: String::from(
                        item.get("state").and_then(Value::as_str).unwrap_or("open"),
                    ),
                    steps_used: item.get("steps_used").and_then(Value::as_u64).unwrap_or(0),
                    max_steps: item.get("max_steps").and_then(Value::as_u64).unwrap_or(0),
                    changes: item.get("changes").and_then(Value::as_u64).unwrap_or(0),
                    conflicts: item.get("conflicts").and_then(Value::as_u64).unwrap_or(0),
                    egress_policy: String::from(
                        item.get("egress_policy")
                            .and_then(Value::as_str)
                            .unwrap_or("deny"),
                    ),
                    active_grants: item
                        .get("active_grants")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                });
            }
        }
        self.missions = parsed;
    }

    pub(super) fn inspect_mission_diff(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("diff"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let view = ActiveDiffView::parse_payload(&resp.payload);
                self.diff_summary = view.summary_text();
                self.status_line = format!(
                    "Side-by-side diff for {} ({} files, {} conflicts)",
                    view.display_branch,
                    view.files.len(),
                    view.conflicts
                );
                self.active_diff = Some(view);
                self.tab = GuardTab::Missions;
            }
            _ => {
                self.status_line = format!("Failed to inspect diff for mission #{mission_id}");
            }
        }
    }

    pub(super) fn merge_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("merge"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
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
                let revoked = resp
                    .payload
                    .get("revoked_grants")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.decisions += 1;
                if let Some(ref mut d) = self.active_diff
                    && d.mission_id == mission_id
                {
                    d.state = String::from("merged");
                }
                self.refresh(bus);
                self.diff_summary = format!(
                    "Merged mission/{mission_id} ({applied} files, {revoked} grants revoked)"
                );
                self.status_line = format!("Merged mission #{mission_id} ({applied} files)");
            }
            Ok(resp) if resp.status == Err(RBusError::Conflict) => {
                self.diff_summary =
                    format!("Merge blocked: mission/{mission_id} has live conflict");
                self.status_line = format!("Conflict on mission #{mission_id}");
            }
            _ => {
                self.status_line = format!("Failed to merge mission #{mission_id}");
            }
        }
    }

    pub(super) fn rollback_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("rollback"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let mode = resp
                    .payload
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("rolled_back");
                self.decisions += 1;
                if let Some(ref mut d) = self.active_diff
                    && d.mission_id == mission_id
                {
                    d.state = String::from("rolled_back");
                }
                self.refresh(bus);
                self.diff_summary = format!("Rolled back mission/{mission_id} ({mode})");
                self.status_line = format!("Rolled back mission #{mission_id} ({mode})");
            }
            _ => {
                self.status_line = format!("Failed to rollback mission #{mission_id}");
            }
        }
    }

    pub(super) fn step_approval_offset(&mut self, delta: isize) {
        if self.items.is_empty() {
            self.approval_offset = 0;
            return;
        }
        let max_off = self.items.len().saturating_sub(1) as isize;
        let next = (self.approval_offset as isize + delta).clamp(0, max_off);
        self.approval_offset = next as usize;
    }

    pub(super) fn step_diff_file(&mut self, delta: isize) {
        let Some(ref mut diff) = self.active_diff else {
            return;
        };
        if diff.files.is_empty() {
            return;
        }
        let len = diff.files.len() as isize;
        let next = (diff.selected_file as isize + delta).rem_euclid(len) as usize;
        diff.selected_file = next;
        self.diff_summary = diff.summary_text();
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
                rows.push(AppFirewallRow {
                    target: String::from(item.get("target").and_then(Value::as_str).unwrap_or("?")),
                    kind: String::from(item.get("kind").and_then(Value::as_str).unwrap_or("role")),
                    policy: String::from(
                        item.get("policy").and_then(Value::as_str).unwrap_or("deny"),
                    ),
                    host: String::from(item.get("host").and_then(Value::as_str).unwrap_or("")),
                    port: item.get("port").and_then(Value::as_u64).unwrap_or(0),
                    allowed: item.get("allowed").and_then(Value::as_u64).unwrap_or(0),
                    blocked: item.get("blocked").and_then(Value::as_u64).unwrap_or(0),
                });
            }
        }
        self.fw_rows = rows;
    }

    pub(super) fn set_app_firewall_policy(
        &mut self,
        target: &str,
        policy: &str,
        bus: &mut impl GuardBus,
    ) {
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
                rows.push(AuditRow {
                    seq: entry.get("seq").and_then(Value::as_u64).unwrap_or(0),
                    pid: entry.get("pid").and_then(Value::as_u64).unwrap_or(0),
                    outcome: String::from(
                        entry.get("outcome").and_then(Value::as_str).unwrap_or("?"),
                    ),
                    service: String::from(
                        entry.get("service").and_then(Value::as_str).unwrap_or("?"),
                    ),
                    action: String::from(
                        entry.get("action").and_then(Value::as_str).unwrap_or("?"),
                    ),
                    resource: String::from(
                        entry.get("resource").and_then(Value::as_str).unwrap_or("?"),
                    ),
                });
            }
            self.audit_rows = rows;
        }
    }

    pub(super) fn revoke_pid(&mut self, pid: u64, bus: &mut impl GuardBus) {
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

    pub(super) fn inspect_branch_diff(&mut self, branch: &str, bus: &mut impl GuardBus) {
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

        // Best-effort preload side-by-side diff for the Missions tab as well.
        let sbs_req = CallRequest {
            service: String::from("mission"),
            action: String::from("diff"),
            resource: String::from("service:mission"),
            args: vec![(String::from("branch"), Value::Str(String::from(branch)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&sbs_req)
            && resp.status.is_ok()
        {
            self.active_diff = Some(ActiveDiffView::parse_payload(&resp.payload));
        }
    }

    pub(super) fn merge_branch(&mut self, branch: &str, bus: &mut impl GuardBus) {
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

    pub(super) fn discard_branch(&mut self, branch: &str, bus: &mut impl GuardBus) {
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

    pub(super) fn inspect_diff(&mut self, snap: &str, bus: &mut impl GuardBus) {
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

    pub(super) fn rollback_snapshot(&mut self, snap: &str, bus: &mut impl GuardBus) {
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

    pub(super) fn decide(&mut self, id: u64, approve: bool, bus: &mut impl GuardBus) {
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
                self.approval_offset = 0;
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
}
