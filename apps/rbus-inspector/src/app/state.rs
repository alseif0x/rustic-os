// SPDX-License-Identifier: Apache-2.0
//! Live `RBus` state polling, Aurora Forge theme sync, filtering, and administrative actions
//! for `/bin/rbus-inspector.elf`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{ActionMask, CallRequest, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, parse_shell_config, query_shell_config_request, query_theme_request,
};

use super::InspectorBus;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InspectorTab {
    Subjects,
    Events,
    Services,
    Trees,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SubjectSummary {
    pub pid: u64,
    pub active_grants: usize,
    pub scopes: String,
    pub actions_mask: String,
    pub ttl_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MissionSummary {
    pub id: u64,
    pub title: String,
    pub branch: String,
    pub state: String,
    pub steps_used: u64,
    pub max_steps: u64,
    pub changes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EventRow {
    pub source: &'static str,
    pub seq: u64,
    pub ok: bool,
    pub pending: bool,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WorkflowDefRow {
    pub name: String,
    pub scope: String,
    pub step_count: u64,
    pub run_count: u64,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FwRow {
    pub target: String,
    pub policy: String,
    pub host: String,
    pub allowed: u64,
    pub blocked: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WindowRow {
    pub id: u64,
    pub owner_pid: u64,
    pub title: String,
    pub w: u64,
    pub h: u64,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct UiNodeRow {
    pub id: u64,
    pub role: String,
    pub name: String,
    pub text: String,
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetInspectSummary {
    pub target_kind: String,
    pub target_id: String,
    pub read_only: bool,
    pub offline_capable: bool,
    pub causation_asserted: bool,
    pub redacted: bool,
    pub open_holders_count: u64,
    pub direct_evidence_count: usize,
    pub timing_proximity_count: usize,
}

/// Builds a strictly read-only `sys.inspect_target` `RBus` request (`#266`, `#296`).
pub(crate) fn inspect_target_request(kind: &str, id: &str) -> CallRequest {
    rbus_req(
        "sys",
        "inspect_target",
        "service:sys",
        vec![
            (String::from("target_kind"), Value::Str(String::from(kind))),
            (String::from("target_id"), Value::Str(String::from(id))),
        ],
    )
}

pub(super) struct InspectorState {
    pub client_w: u32,
    pub client_h: u32,
    pub own_window_id: u64,
    pub tab: InspectorTab,
    pub theme: ShellThemeSnapshot,
    pub filter_query: String,
    pub filter_focused: bool,
    pub subjects: Vec<SubjectSummary>,
    pub missions: Vec<MissionSummary>,
    pub events: Vec<EventRow>,
    pub services: Vec<String>,
    pub workflows: Vec<WorkflowDefRow>,
    pub fw_rows: Vec<FwRow>,
    pub fw_allowed: u64,
    pub fw_blocked: u64,
    pub windows: Vec<WindowRow>,
    pub selected_window: Option<u64>,
    pub tree_nodes: Vec<UiNodeRow>,
    pub last_inspect: Option<TargetInspectSummary>,
    pub status_line: String,
    pub actions_performed: usize,
}

impl InspectorState {
    pub(super) fn new(client_w: u32, client_h: u32, own_window_id: u64) -> Self {
        Self {
            client_w,
            client_h,
            own_window_id,
            tab: InspectorTab::Subjects,
            theme: ShellThemeSnapshot::default(),
            filter_query: String::new(),
            filter_focused: false,
            subjects: Vec::new(),
            missions: Vec::new(),
            events: Vec::new(),
            services: Vec::new(),
            workflows: Vec::new(),
            fw_rows: Vec::new(),
            fw_allowed: 0,
            fw_blocked: 0,
            windows: Vec::new(),
            selected_window: None,
            tree_nodes: Vec::new(),
            last_inspect: None,
            status_line: String::from("Live RBus Inspector ready"),
            actions_performed: 0,
        }
    }

    pub(super) fn sync_theme(&mut self, bus: &mut impl InspectorBus) -> bool {
        let mut next = ShellThemeSnapshot::default();
        let mut got_theme = false;
        if let Ok(resp) = bus.call(&query_shell_config_request())
            && resp.status.is_ok()
        {
            got_theme = resp.payload.get("theme").and_then(Value::as_str).is_some();
            next = parse_shell_config(&resp.payload);
        }
        if !got_theme
            && let Ok(resp) = bus.call(&query_theme_request())
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !t.eq_ignore_ascii_case("light");
            got_theme = true;
        }
        if !got_theme
            && let Ok(resp) = bus.call(&rbus_req(
                "session",
                "status",
                "service:session",
                Vec::new(),
            ))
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

    pub(super) fn fingerprint(&self) -> (usize, usize, usize, usize, usize, usize, Option<u64>) {
        (
            self.subjects.len(),
            self.missions.len(),
            self.events.len(),
            self.services.len(),
            self.workflows.len(),
            self.windows.len(),
            self.selected_window,
        )
    }

    pub(super) fn matches_filter(&self, haystack: &str) -> bool {
        let needle = self.filter_query.trim();
        if needle.is_empty() {
            return true;
        }
        contains_ascii_ci(haystack, needle)
    }

    pub(super) fn filtered_subjects(&self) -> Vec<&SubjectSummary> {
        if self.filter_query.trim().is_empty() {
            return self.subjects.iter().collect();
        }
        self.subjects
            .iter()
            .filter(|s| {
                let pid_str = format!("pid {} {}", s.pid, s.ttl_label);
                self.matches_filter(&pid_str)
                    || self.matches_filter(&s.scopes)
                    || self.matches_filter(&s.actions_mask)
            })
            .collect()
    }

    pub(super) fn filtered_missions(&self) -> Vec<&MissionSummary> {
        if self.filter_query.trim().is_empty() {
            return self.missions.iter().collect();
        }
        self.missions
            .iter()
            .filter(|m| {
                self.matches_filter(&m.title)
                    || self.matches_filter(&m.branch)
                    || self.matches_filter(&m.state)
            })
            .collect()
    }

    pub(super) fn filtered_events(&self) -> Vec<&EventRow> {
        if self.filter_query.trim().is_empty() {
            return self.events.iter().collect();
        }
        self.events
            .iter()
            .filter(|e| {
                let status = if e.pending {
                    "pending"
                } else if e.ok {
                    "ok"
                } else {
                    "denied"
                };
                self.matches_filter(e.source)
                    || self.matches_filter(&e.summary)
                    || self.matches_filter(status)
            })
            .collect()
    }

    pub(super) fn filtered_services(&self) -> Vec<&String> {
        if self.filter_query.trim().is_empty() {
            return self.services.iter().collect();
        }
        self.services
            .iter()
            .filter(|svc| self.matches_filter(svc))
            .collect()
    }

    pub(super) fn filtered_workflows(&self) -> Vec<&WorkflowDefRow> {
        if self.filter_query.trim().is_empty() {
            return self.workflows.iter().collect();
        }
        self.workflows
            .iter()
            .filter(|w| {
                self.matches_filter(&w.name)
                    || self.matches_filter(&w.scope)
                    || self.matches_filter(&w.description)
            })
            .collect()
    }

    pub(super) fn filtered_fw_rows(&self) -> Vec<&FwRow> {
        if self.filter_query.trim().is_empty() {
            return self.fw_rows.iter().collect();
        }
        self.fw_rows
            .iter()
            .filter(|r| {
                self.matches_filter(&r.target)
                    || self.matches_filter(&r.policy)
                    || self.matches_filter(&r.host)
            })
            .collect()
    }

    pub(super) fn filtered_tree_nodes(&self) -> Vec<&UiNodeRow> {
        if self.filter_query.trim().is_empty() {
            return self.tree_nodes.iter().collect();
        }
        self.tree_nodes
            .iter()
            .filter(|n| {
                self.matches_filter(&n.role)
                    || self.matches_filter(&n.name)
                    || self.matches_filter(&n.text)
            })
            .collect()
    }

    pub(super) fn summary_banner(&self) -> String {
        format!(
            "RBus: {} services | {} active subjects | {} missions | {} offline workflows | {} windows",
            self.services.len(),
            self.subjects.len(),
            self.missions.len(),
            self.workflows.len(),
            self.windows.len(),
        )
    }

    pub(super) fn refresh(&mut self, bus: &mut impl InspectorBus) {
        self.poll_services(bus);
        self.poll_subjects(bus);
        self.poll_missions(bus);
        self.poll_workflows(bus);
        self.poll_firewall(bus);
        self.poll_events(bus);
        self.poll_windows_and_tree(bus);
    }

    fn poll_services(&mut self, bus: &mut impl InspectorBus) {
        if let Ok(mut list) = bus.list_services() {
            list.sort();
            self.services = list;
        }
    }

    fn poll_subjects(&mut self, bus: &mut impl InspectorBus) {
        let req = rbus_req("audit", "grants", "audit", Vec::new());
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let Some(Value::List(grants)) = resp.payload.get("grants") else {
            self.subjects.clear();
            return;
        };
        struct GroupedSubject {
            pid: u64,
            grants: usize,
            scopes: Vec<String>,
            mask: u64,
            expires: Option<u64>,
        }
        let now_tick = bus.clock_ticks();
        let mut grouped: Vec<GroupedSubject> = Vec::new();
        for g in grants {
            let revoked = g.get("revoked").and_then(Value::as_bool).unwrap_or(false);
            if revoked {
                continue;
            }
            let pid = g.get("pid").and_then(Value::as_u64).unwrap_or(0);
            if pid == 0 {
                continue;
            }
            let scope = g.get("scope").and_then(Value::as_str).unwrap_or("?");
            let actions = g.get("actions").and_then(Value::as_u64).unwrap_or(0);
            let exp = g.get("expires_tick").and_then(Value::as_u64);
            if let Some(slot) = grouped.iter_mut().find(|s| s.pid == pid) {
                slot.grants += 1;
                if !slot.scopes.iter().any(|s| s == scope) && slot.scopes.len() < 4 {
                    slot.scopes.push(String::from(scope));
                }
                slot.mask |= actions;
                if let Some(e) = exp {
                    slot.expires = Some(slot.expires.map_or(e, |cur| cur.min(e)));
                }
            } else {
                grouped.push(GroupedSubject {
                    pid,
                    grants: 1,
                    scopes: vec![String::from(scope)],
                    mask: actions,
                    expires: exp,
                });
            }
        }
        grouped.sort_by_key(|s| s.pid);
        self.subjects = grouped
            .into_iter()
            .map(|s| {
                let ttl_label = match s.expires {
                    None => String::from("ttl=inf"),
                    Some(e) if e <= now_tick => String::from("ttl=expired"),
                    Some(e) => format!("ttl=+{}t", e.saturating_sub(now_tick)),
                };
                SubjectSummary {
                    pid: s.pid,
                    active_grants: s.grants,
                    scopes: s.scopes.join(","),
                    actions_mask: format_action_mask(s.mask),
                    ttl_label,
                }
            })
            .collect();
    }

    fn poll_missions(&mut self, bus: &mut impl InspectorBus) {
        let req = rbus_req("mission", "list", "service:mission", Vec::new());
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let Some(Value::List(items)) = resp.payload.get("missions") else {
            self.missions.clear();
            return;
        };
        self.missions = items
            .iter()
            .rev()
            .map(|m| MissionSummary {
                id: m
                    .get("mission_id")
                    .or_else(|| m.get("id"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                title: String::from(m.get("title").and_then(Value::as_str).unwrap_or("?")),
                branch: String::from(
                    m.get("display_branch")
                        .and_then(Value::as_str)
                        .unwrap_or("?"),
                ),
                state: String::from(m.get("state").and_then(Value::as_str).unwrap_or("?")),
                steps_used: m.get("steps_used").and_then(Value::as_u64).unwrap_or(0),
                max_steps: m.get("max_steps").and_then(Value::as_u64).unwrap_or(0),
                changes: m.get("changes").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect();
    }

    fn poll_workflows(&mut self, bus: &mut impl InspectorBus) {
        let req = rbus_req("workflow", "defs", "/work", Vec::new());
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let Some(Value::List(items)) = resp.payload.get("workflows") else {
            self.workflows.clear();
            return;
        };
        self.workflows = items
            .iter()
            .map(|w| WorkflowDefRow {
                name: String::from(w.get("name").and_then(Value::as_str).unwrap_or("?")),
                scope: String::from(w.get("scope").and_then(Value::as_str).unwrap_or("/work")),
                step_count: w.get("step_count").and_then(Value::as_u64).unwrap_or(0),
                run_count: w.get("run_count").and_then(Value::as_u64).unwrap_or(0),
                description: String::from(
                    w.get("description").and_then(Value::as_str).unwrap_or(""),
                ),
            })
            .collect();
    }

    fn poll_firewall(&mut self, bus: &mut impl InspectorBus) {
        let req = rbus_req("net", "list_app_policies", "service:net", Vec::new());
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        self.fw_allowed = resp
            .payload
            .get("total_allowed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.fw_blocked = resp
            .payload
            .get("total_blocked")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let Some(Value::List(items)) = resp.payload.get("policies") else {
            self.fw_rows.clear();
            return;
        };
        self.fw_rows = items
            .iter()
            .map(|p| FwRow {
                target: String::from(p.get("target").and_then(Value::as_str).unwrap_or("?")),
                policy: String::from(p.get("policy").and_then(Value::as_str).unwrap_or("?")),
                host: String::from(
                    p.get("host")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("*"),
                ),
                allowed: p.get("allowed").and_then(Value::as_u64).unwrap_or(0),
                blocked: p.get("blocked").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect();
    }

    fn poll_events(&mut self, bus: &mut impl InspectorBus) {
        let mut combined = Vec::new();
        // 1. Offline workflow runs (most prominent first)
        let runs_req = rbus_req("workflow", "runs", "/work", Vec::new());
        if let Ok(resp) = bus.call(&runs_req)
            && resp.status.is_ok()
            && let Some(Value::List(runs)) = resp.payload.get("runs")
        {
            for r in runs.iter().rev().take(4) {
                let id = r.get("run_id").and_then(Value::as_u64).unwrap_or(0);
                let name = r.get("name").and_then(Value::as_str).unwrap_or("?");
                let status = r.get("status").and_then(Value::as_str).unwrap_or("?");
                let mid = r.get("mission_id").and_then(Value::as_u64).unwrap_or(0);
                let steps = r.get("steps_executed").and_then(Value::as_u64).unwrap_or(0);
                let changes = r.get("changes").and_then(Value::as_u64).unwrap_or(0);
                combined.push(EventRow {
                    source: "WF-RUN",
                    seq: id,
                    ok: status == "ok",
                    pending: status == "pending" || status == "running",
                    summary: format!(
                        "{name} status={status} mission=#{mid} steps={steps} changes={changes} offline=1"
                    ),
                });
            }
        }
        // 2. Workflow trigger & plan events
        let ev_req = rbus_req("workflow", "events", "/work", Vec::new());
        if let Ok(resp) = bus.call(&ev_req)
            && resp.status.is_ok()
            && let Some(Value::List(evts)) = resp.payload.get("events")
        {
            for e in evts.iter().rev().take(4) {
                let seq = e.get("seq").and_then(Value::as_u64).unwrap_or(0);
                let kind = e.get("kind").and_then(Value::as_str).unwrap_or("?");
                let rule = e.get("rule").and_then(Value::as_str).unwrap_or("?");
                let detail = e.get("detail").and_then(Value::as_str).unwrap_or("");
                combined.push(EventRow {
                    source: "EVENT",
                    seq,
                    ok: kind != "workflow_fail",
                    pending: kind.contains("pending") || kind.contains("queued"),
                    summary: format!("[{kind}] {rule} {detail}"),
                });
            }
        }
        // 3. Append-only RBus audit stream
        let audit_req = rbus_req(
            "audit",
            "tail",
            "audit",
            vec![(String::from("limit"), Value::U64(10))],
        );
        if let Ok(resp) = bus.call(&audit_req)
            && resp.status.is_ok()
            && let Some(Value::List(entries)) = resp.payload.get("entries")
        {
            for a in entries.iter().rev().take(8) {
                let seq = a.get("seq").and_then(Value::as_u64).unwrap_or(0);
                let pid = a.get("pid").and_then(Value::as_u64).unwrap_or(0);
                let svc = a.get("service").and_then(Value::as_str).unwrap_or("?");
                let act = a.get("action").and_then(Value::as_str).unwrap_or("?");
                let res = a.get("resource").and_then(Value::as_str).unwrap_or("?");
                let outcome = a.get("outcome").and_then(Value::as_str).unwrap_or("?");
                combined.push(EventRow {
                    source: "AUDIT",
                    seq,
                    ok: outcome == "allowed",
                    pending: outcome == "pending" || outcome == "confirm_required",
                    summary: format!("pid={pid} {svc}.{act} {res} -> {outcome}"),
                });
            }
        }
        self.events = combined;
    }

    fn poll_windows_and_tree(&mut self, bus: &mut impl InspectorBus) {
        let req = rbus_req("ui", "windows", "service:ui", Vec::new());
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let Some(Value::List(wins)) = resp.payload.get("windows") else {
            self.windows.clear();
            self.tree_nodes.clear();
            return;
        };
        self.windows = wins
            .iter()
            .map(|w| WindowRow {
                id: w.get("id").and_then(Value::as_u64).unwrap_or(0),
                owner_pid: w.get("owner_pid").and_then(Value::as_u64).unwrap_or(0),
                title: String::from(w.get("title").and_then(Value::as_str).unwrap_or("?")),
                w: w.get("w").and_then(Value::as_u64).unwrap_or(0),
                h: w.get("h").and_then(Value::as_u64).unwrap_or(0),
                active: w.get("active").and_then(Value::as_bool).unwrap_or(false),
            })
            .collect();

        // Keep selected window if it still exists; otherwise prefer a sibling window over self.
        let keep = self
            .selected_window
            .filter(|wid| self.windows.iter().any(|w| w.id == *wid));
        self.selected_window = keep
            .or_else(|| {
                self.windows
                    .iter()
                    .find(|w| w.id != self.own_window_id)
                    .map(|w| w.id)
            })
            .or_else(|| self.windows.first().map(|w| w.id));

        if let Some(wid) = self.selected_window {
            self.fetch_ui_tree(wid, bus);
        } else {
            self.tree_nodes.clear();
        }
    }

    pub(super) fn select_window(&mut self, window_id: u64, bus: &mut impl InspectorBus) {
        self.selected_window = Some(window_id);
        self.fetch_ui_tree(window_id, bus);
        self.actions_performed += 1;
        self.status_line = format!(
            "Inspecting semantic UI tree of window #{window_id} ({} nodes)",
            self.tree_nodes.len()
        );
    }

    fn fetch_ui_tree(&mut self, window_id: u64, bus: &mut impl InspectorBus) {
        let req = rbus_req(
            "ui",
            "tree",
            "service:ui",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            self.tree_nodes.clear();
            return;
        }
        let Some(Value::List(nodes)) = resp.payload.get("nodes") else {
            self.tree_nodes.clear();
            return;
        };
        self.tree_nodes = nodes
            .iter()
            .map(|n| UiNodeRow {
                id: n.get("id").and_then(Value::as_u64).unwrap_or(0),
                role: String::from(n.get("role").and_then(Value::as_str).unwrap_or("?")),
                name: String::from(n.get("name").and_then(Value::as_str).unwrap_or("")),
                text: String::from(n.get("text").and_then(Value::as_str).unwrap_or("")),
                x: n.get("x").and_then(Value::as_u64).unwrap_or(0),
                y: n.get("y").and_then(Value::as_u64).unwrap_or(0),
                w: n.get("w").and_then(Value::as_u64).unwrap_or(0),
                h: n.get("h").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect();
    }

    pub(super) fn revoke_pid(&mut self, pid: u64, bus: &mut impl InspectorBus) {
        let req = rbus_req(
            "audit",
            "revoke_pid",
            "audit",
            vec![(String::from("pid"), Value::U64(pid))],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let count = resp
                    .payload
                    .get("revoked_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.actions_performed += 1;
                self.status_line = format!("Revoked {count} active grant(s) for PID {pid}");
                self.refresh(bus);
            }
            Ok(resp) => {
                let err = resp
                    .status
                    .err()
                    .map_or("err", rustic_sdk::rbus::RBusError::as_str);
                self.status_line = format!("Revoke PID {pid} failed: {err}");
            }
            Err(err) => {
                self.status_line = format!("Revoke PID {pid} IPC error: {}", err.as_str());
            }
        }
    }

    pub(super) fn run_workflow_offline(&mut self, name: &str, bus: &mut impl InspectorBus) {
        let req = rbus_req(
            "workflow",
            "run",
            "/work",
            vec![(String::from("name"), Value::Str(String::from(name)))],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let mid = resp
                    .payload
                    .get("mission_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let steps = resp
                    .payload
                    .get("steps_executed")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let changes = resp
                    .payload
                    .get("changes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.actions_performed += 1;
                self.status_line = format!(
                    "Offline workflow '{name}' ok: mission #{mid} ({steps} steps, {changes} changes)"
                );
                self.refresh(bus);
            }
            Ok(resp) => {
                let detail = resp
                    .payload
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or("failed");
                self.status_line = format!("Offline workflow '{name}' failed: {detail}");
                self.refresh(bus);
            }
            Err(err) => {
                self.status_line = format!("Offline workflow '{name}' error: {}", err.as_str());
            }
        }
    }

    /// Invokes read-only `sys.inspect_target` without mutating broker/system state (`#266`, `#296`).
    pub(super) fn inspect_target(
        &mut self,
        kind: &str,
        id: &str,
        bus: &mut impl InspectorBus,
    ) -> bool {
        let req = inspect_target_request(kind, id);
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let read_only = resp
                    .payload
                    .get("read_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let offline_capable = resp
                    .payload
                    .get("offline_capable")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let causation_asserted = resp
                    .payload
                    .get("causation_asserted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let redacted = resp
                    .payload
                    .get("redacted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let holders = resp
                    .payload
                    .get("open_holders_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let direct_cnt = resp
                    .payload
                    .get("direct_evidence")
                    .and_then(Value::as_list)
                    .map_or(0, <[Value]>::len);
                let prox_cnt = resp
                    .payload
                    .get("timing_proximity_events")
                    .and_then(Value::as_list)
                    .map_or(0, <[Value]>::len);
                self.last_inspect = Some(TargetInspectSummary {
                    target_kind: String::from(kind),
                    target_id: String::from(id),
                    read_only,
                    offline_capable,
                    causation_asserted,
                    redacted,
                    open_holders_count: holders,
                    direct_evidence_count: direct_cnt,
                    timing_proximity_count: prox_cnt,
                });
                let red_tag = if redacted { " [redacted]" } else { "" };
                self.status_line = format!(
                    "Inspect {kind}:{id} [read-only{red_tag}]: {direct_cnt} direct, {holders} holder(s), {prox_cnt} timing-only"
                );
                true
            }
            Ok(resp) => {
                let err = resp
                    .status
                    .err()
                    .map_or("err", rustic_sdk::rbus::RBusError::as_str);
                self.status_line = format!("Inspect {kind}:{id} failed: {err}");
                true
            }
            Err(err) => {
                self.status_line = format!("Inspect {kind}:{id} error: {}", err.as_str());
                true
            }
        }
    }

    /// Handles `Super+?` / `I` read-only target inspection shortcuts when the filter box is unfocused.
    pub(super) fn handle_inspect_shortcut(
        &mut self,
        key: &str,
        bus: &mut impl InspectorBus,
    ) -> bool {
        if !matches!(key, "Super+?" | "Super+/" | "I" | "i") {
            return false;
        }
        let q = self.filter_query.trim();
        let (kind, id) = if q.starts_with("/mnt/") {
            ("volume", String::from(q))
        } else if q.starts_with('/') {
            ("path", String::from(q))
        } else if let Ok(pid) = q.parse::<u64>()
            && pid > 0
        {
            ("pid", format!("{pid}"))
        } else if self.tab == InspectorTab::Services
            && let Some(svc) = self.filtered_services().first()
        {
            ("service", (*svc).clone())
        } else if let Some(subj) = self.filtered_subjects().first() {
            ("pid", format!("{}", subj.pid))
        } else if let Some(wid) = self.selected_window
            && let Some(win) = self.windows.iter().find(|w| w.id == wid)
        {
            ("pid", format!("{}", win.owner_pid))
        } else {
            ("service", String::from("sys"))
        };
        self.inspect_target(kind, &id, bus)
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn format_action_mask(bits: u64) -> String {
    let mask = ActionMask::from_bits(bits as u32).unwrap_or(ActionMask::NONE);
    let mut parts = Vec::new();
    if mask.contains(ActionMask::READ) {
        parts.push("R");
    }
    if mask.contains(ActionMask::WRITE) {
        parts.push("W");
    }
    if mask.contains(ActionMask::CREATE) {
        parts.push("C");
    }
    if mask.contains(ActionMask::DELETE) {
        parts.push("D");
    }
    if mask.contains(ActionMask::SNAPSHOT) {
        parts.push("S");
    }
    if mask.contains(ActionMask::ROLLBACK) {
        parts.push("RB");
    }
    if mask.contains(ActionMask::EXEC) {
        parts.push("X");
    }
    if mask.contains(ActionMask::AUDIT_READ) {
        parts.push("AU");
    }
    if mask.contains(ActionMask::ADMIN) {
        parts.push("A");
    }
    if parts.is_empty() && mask.contains(ActionMask::DISCOVER) {
        parts.push("DISC");
    }
    if parts.is_empty() {
        String::from("-")
    } else {
        parts.join("|")
    }
}
