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
const NODE_DIFF_LABEL: u64 = 50;
const NODE_STATUS_LABEL: u64 = 51;
const NODE_APPROVE_BASE: u64 = 100;
const NODE_DENY_BASE: u64 = 200;
const NODE_DIFF_BASE: u64 = 300;
const NODE_ROLLBACK_BASE: u64 = 400;
const NODE_BR_DIFF_BASE: u64 = 500;
const NODE_BR_MERGE_BASE: u64 = 600;
const NODE_BR_DISCARD_BASE: u64 = 700;
const MAX_VISIBLE_ROWS: usize = 3;
const MAX_VISIBLE_BRANCHES: usize = 3;
const MAX_VISIBLE_SNAPS: usize = 3;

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

struct GuardState {
    client_w: u32,
    client_h: u32,
    items: Vec<ApprovalItem>,
    branches: Vec<BranchItem>,
    snapshots: Vec<String>,
    diff_summary: String,
    status_line: String,
    decisions: usize,
}

impl GuardState {
    fn new(client_w: u32, client_h: u32) -> Self {
        Self {
            client_w,
            client_h,
            items: Vec::new(),
            branches: Vec::new(),
            snapshots: Vec::new(),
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
        self.status_line = format!(
            "{pending_count} pending, {} branches, {} snapshots",
            self.branches.len(),
            self.snapshots.len()
        );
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
        let mut child_ids = vec![
            Value::U64(NODE_REFRESH),
            Value::U64(NODE_DIFF_LABEL),
            Value::U64(NODE_STATUS_LABEL),
        ];
        let mut nodes = Vec::new();
        let mut cmds = vec![
            cmd_rect("fill_rect", 0, 0, w, h, BG_COLOR),
            cmd_rect("fill_rect", 0, 0, w, 34, HEADER_BG),
            cmd_text(10, 9, TEXT_PRIMARY, "Agent Guard - Approvals & Snapshots"),
            cmd_rect("fill_rect", w.saturating_sub(86), 5, 76, 24, REFRESH_BG),
            cmd_text(w.saturating_sub(76), 9, TEXT_PRIMARY, "Refresh"),
        ];

        let refresh_x = w.saturating_sub(86);
        let mut row_nodes = Vec::new();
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
        let diff_y = snap_section_y + 28;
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
            NODE_REFRESH,
            "button",
            "refresh",
            "Refresh",
            (refresh_x, 5, 76, 24),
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
                state.refresh(bus);
                if (state.items != prev_items
                    || state.branches != prev_branches
                    || state.snapshots != prev_snaps)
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
                if node_id == NODE_REFRESH {
                    state.refresh(bus);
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
}
