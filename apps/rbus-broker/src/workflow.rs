// SPDX-License-Identifier: Apache-2.0
//! Declarative event triggers, bounded multi-step branch plans, and reusable
//! deterministic offline Rustic Workflows (`workflow` service, M19 + M63).
//!
//! Workflows execute 100% offline with zero AI / zero network inside isolated M61 CoW
//! Mission Sandboxes (`mission/<id>`), never bypassing `ADR-0002` human merge review,
//! and can also be invoked as verified deterministic tools by AI agents.

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{RBusError, SubjectId, Value, normalize_workspace_path};

use crate::mission::{path_within_scope, validate_identifier_name};

/// Maximum declarative trigger rules active concurrently.
pub const MAX_WORKFLOW_RULES: usize = 16;
/// Maximum reusable named deterministic workflow definitions retained.
pub const MAX_WORKFLOW_DEFS: usize = 16;
/// Maximum deterministic workflow run history entries retained.
pub const MAX_WORKFLOW_RUNS: usize = 32;
/// Maximum recent trigger/plan events retained in the broker ring.
pub const MAX_WORKFLOW_EVENTS: usize = 64;
/// Hard ceiling on steps executed in a single `workflow.run_plan` or `workflow.run` call.
pub const MAX_PLAN_STEPS: usize = 16;

/// Declarative action executed when a watched path prefix is modified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerAction {
    /// Record an audit/workflow event only.
    Log,
    /// Automatically stage a summary note inside `target_branch` (never touching live `/work`).
    StageSummary,
}

impl TriggerAction {
    pub fn parse(raw: &str) -> Result<Self, RBusError> {
        match raw {
            "log" => Ok(Self::Log),
            "stage" | "stage_summary" => Ok(Self::StageSummary),
            _ => Err(RBusError::Invalid),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::StageSummary => "stage",
        }
    }
}

/// Registered event trigger rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggerRule {
    pub name: String,
    pub path_prefix: String,
    pub action: TriggerAction,
    pub target_branch: Option<String>,
    pub owner: SubjectId,
    /// Rules of an administrator observe without a workspace grant of their own.
    pub owner_is_admin: bool,
    pub trigger_count: u64,
}

/// Recorded trigger or plan execution event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowEvent {
    pub seq: u64,
    pub owner: SubjectId,
    pub kind: &'static str,
    pub rule_name: String,
    pub path: String,
    pub detail: String,
    pub tick: u64,
}

/// Reusable deterministic offline workflow definition (M63).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowDef {
    pub name: String,
    pub description: String,
    pub scope: String,
    pub steps: Vec<PlanStep>,
    pub owner: SubjectId,
    pub created_tick: u64,
    pub run_count: u64,
}

/// Immutable history record of one executed offline deterministic workflow run (M63).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowRunRecord {
    pub run_id: u64,
    pub owner: SubjectId,
    pub name: String,
    pub mission_id: u64,
    pub branch: String,
    pub status: String,
    pub steps_executed: u64,
    pub changes: u64,
    pub detail: String,
    pub tick: u64,
}

/// One typed deterministic step inside a bounded workflow plan or reusable definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanStep {
    IndexSearch { query: String },
    BranchRead { path: String },
    BranchWrite { path: String, content: String },
    BranchDelete { path: String },
    AssertContains { path: String, needle: String },
    SnapCreate { name: String },
    BranchDiff,
}

/// Parses and validates a list of structured `RBus` `Value::Map` plan steps under `max_steps`.
pub fn parse_plan_steps(raw_steps: &[Value], max_steps: usize) -> Result<Vec<PlanStep>, RBusError> {
    let budget = max_steps.clamp(1, MAX_PLAN_STEPS);
    if raw_steps.is_empty() || raw_steps.len() > budget {
        return Err(RBusError::Invalid);
    }
    let mut parsed = Vec::with_capacity(raw_steps.len());
    for item in raw_steps {
        let op = item
            .get("op")
            .and_then(Value::as_str)
            .ok_or(RBusError::Invalid)?;
        match op {
            "index.search" | "search" => {
                let query = item
                    .get("query")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or(RBusError::Invalid)?;
                parsed.push(PlanStep::IndexSearch {
                    query: String::from(query),
                });
            }
            "branch.read" | "read" => {
                let raw = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let path = normalize_workspace_path(raw).map_err(|_| RBusError::Invalid)?;
                parsed.push(PlanStep::BranchRead { path });
            }
            "branch.write" | "write" => {
                let raw = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let path = normalize_workspace_path(raw).map_err(|_| RBusError::Invalid)?;
                let content = item
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                parsed.push(PlanStep::BranchWrite {
                    path,
                    content: String::from(content),
                });
            }
            "branch.delete" | "delete" => {
                let raw = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let path = normalize_workspace_path(raw).map_err(|_| RBusError::Invalid)?;
                parsed.push(PlanStep::BranchDelete { path });
            }
            "assert_contains" | "assert" => {
                let raw = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let path = normalize_workspace_path(raw).map_err(|_| RBusError::Invalid)?;
                let needle = item
                    .get("needle")
                    .or_else(|| item.get("contains"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(RBusError::Invalid)?;
                parsed.push(PlanStep::AssertContains {
                    path,
                    needle: String::from(needle),
                });
            }
            "snap.create" | "snapshot" => {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                validate_identifier_name(name)?;
                parsed.push(PlanStep::SnapCreate {
                    name: String::from(name),
                });
            }
            "branch.diff" | "diff" => parsed.push(PlanStep::BranchDiff),
            _ => return Err(RBusError::Invalid),
        }
    }
    Ok(parsed)
}

/// Bounded workflow rule, reusable definition, run history, and event manager owned by `BrokerEngine`.
#[derive(Default)]
pub struct WorkflowManager {
    rules: Vec<TriggerRule>,
    defs: Vec<WorkflowDef>,
    runs: Vec<WorkflowRunRecord>,
    events: Vec<WorkflowEvent>,
    next_event_seq: u64,
    next_run_id: u64,
}

impl WorkflowManager {
    pub const fn new() -> Self {
        Self {
            rules: Vec::new(),
            defs: Vec::new(),
            runs: Vec::new(),
            events: Vec::new(),
            next_event_seq: 1,
            next_run_id: 1,
        }
    }

    pub fn add_rule(
        &mut self,
        name: &str,
        path_prefix: &str,
        action: TriggerAction,
        target_branch: Option<&str>,
        owner: SubjectId,
        owner_is_admin: bool,
    ) -> Result<&TriggerRule, RBusError> {
        validate_identifier_name(name)?;
        let prefix = normalize_workspace_path(path_prefix).map_err(|_| RBusError::Invalid)?;
        if prefix == "/vault"
            || prefix.starts_with("/vault/")
            || prefix == "/missions"
            || prefix.starts_with("/missions/")
        {
            return Err(RBusError::Denied);
        }
        let branch = match target_branch {
            Some(b) if !b.is_empty() => {
                validate_identifier_name(b)?;
                Some(String::from(b))
            }
            _ => None,
        };
        if matches!(action, TriggerAction::StageSummary) && branch.is_none() {
            return Err(RBusError::Invalid);
        }
        if self.rules.iter().any(|r| r.name == name) {
            return Err(RBusError::Conflict);
        }
        if self.rules.len() >= MAX_WORKFLOW_RULES {
            return Err(RBusError::Full);
        }
        self.rules.push(TriggerRule {
            name: String::from(name),
            path_prefix: prefix,
            action,
            target_branch: branch,
            owner,
            owner_is_admin,
            trigger_count: 0,
        });
        Ok(self.rules.last().expect("just pushed"))
    }

    pub fn delete_rule(
        &mut self,
        name: &str,
        caller: SubjectId,
        is_admin: bool,
    ) -> Result<(), RBusError> {
        let idx = self
            .rules
            .iter()
            .position(|r| r.name == name)
            .ok_or(RBusError::NotFound)?;
        if !is_admin && self.rules[idx].owner != caller {
            return Err(RBusError::Denied);
        }
        self.rules.remove(idx);
        Ok(())
    }

    /// Drops the rules and definitions of a subject that is gone.
    pub fn forget_owner(&mut self, owner: SubjectId) {
        self.rules.retain(|rule| rule.owner != owner);
        self.defs.retain(|def| def.owner != owner);
    }

    /// Registers or replaces a reusable deterministic offline workflow definition.
    pub fn define_workflow(
        &mut self,
        name: &str,
        description: &str,
        scope_prefix: &str,
        steps: Vec<PlanStep>,
        owner: SubjectId,
        tick: u64,
    ) -> Result<&WorkflowDef, RBusError> {
        validate_identifier_name(name)?;
        let scope = normalize_workspace_path(scope_prefix).map_err(|_| RBusError::Invalid)?;
        if scope == "/vault"
            || scope.starts_with("/vault/")
            || scope == "/missions"
            || scope.starts_with("/missions/")
        {
            return Err(RBusError::Denied);
        }
        if steps.is_empty() || steps.len() > MAX_PLAN_STEPS {
            return Err(RBusError::Invalid);
        }
        if let Some(pos) = self.defs.iter().position(|d| d.name == name) {
            self.defs.remove(pos);
        } else if self.defs.len() >= MAX_WORKFLOW_DEFS {
            return Err(RBusError::Full);
        }
        let desc: String = description
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect();
        self.defs.push(WorkflowDef {
            name: String::from(name),
            description: desc,
            scope,
            steps,
            owner,
            created_tick: tick,
            run_count: 0,
        });
        Ok(self.defs.last().expect("just pushed"))
    }

    pub fn get_def(&self, name: &str) -> Option<&WorkflowDef> {
        self.defs.iter().find(|d| d.name == name)
    }

    pub fn bump_def_runs(&mut self, name: &str) {
        if let Some(d) = self.defs.iter_mut().find(|d| d.name == name) {
            d.run_count = d.run_count.saturating_add(1);
        }
    }

    pub fn defs(&self) -> &[WorkflowDef] {
        &self.defs
    }

    pub fn runs(&self) -> &[WorkflowRunRecord] {
        &self.runs
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_run(
        &mut self,
        owner: SubjectId,
        name: &str,
        mission_id: u64,
        branch: &str,
        status: &str,
        steps_executed: u64,
        changes: u64,
        detail: &str,
        tick: u64,
    ) -> u64 {
        if self.runs.len() >= MAX_WORKFLOW_RUNS {
            self.runs.remove(0);
        }
        let run_id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1);
        self.runs.push(WorkflowRunRecord {
            run_id,
            owner,
            name: String::from(name),
            mission_id,
            branch: String::from(branch),
            status: String::from(status),
            steps_executed,
            changes,
            detail: String::from(detail),
            tick,
        });
        run_id
    }

    pub fn rules(&self) -> &[TriggerRule] {
        &self.rules
    }

    pub fn events(&self) -> &[WorkflowEvent] {
        &self.events
    }

    /// Evaluates all rules matching `written_path`, records trigger events, and returns the
    /// matched rules for follow-up staging. `may_observe` decides whether a rule's owner is
    /// still entitled to learn about writes under the rule's prefix.
    pub fn on_file_written(
        &mut self,
        written_path: &str,
        bytes: usize,
        tick: u64,
        may_observe: impl Fn(&TriggerRule) -> bool,
    ) -> Vec<TriggerRule> {
        let mut matched = Vec::new();
        for rule in &mut self.rules {
            if path_within_scope(written_path, &rule.path_prefix) && may_observe(rule) {
                rule.trigger_count = rule.trigger_count.saturating_add(1);
                matched.push(rule.clone());
            }
        }
        for rule in &matched {
            let action = rule.action;
            let detail = match &rule.target_branch {
                Some(br) => {
                    alloc::format!("action={} branch={} bytes={bytes}", action.as_str(), br)
                }
                None => alloc::format!("action={} bytes={bytes}", action.as_str()),
            };
            self.push_event(
                rule.owner,
                "trigger",
                &rule.name,
                written_path,
                &detail,
                tick,
            );
        }
        matched
    }

    /// Appends a bounded workflow/plan event.
    pub fn push_event(
        &mut self,
        owner: SubjectId,
        kind: &'static str,
        rule_name: &str,
        path: &str,
        detail: &str,
        tick: u64,
    ) {
        if self.events.len() >= MAX_WORKFLOW_EVENTS {
            self.events.remove(0);
        }
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push(WorkflowEvent {
            seq,
            owner,
            kind,
            rule_name: String::from(rule_name),
            path: String::from(path),
            detail: String::from(detail),
            tick,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const ADMIN: SubjectId = SubjectId::new(1, 2);

    #[test]
    fn trigger_rules_match_prefix_reject_vault_and_parse_bounded_plans() {
        let mut mgr = WorkflowManager::new();
        assert_eq!(
            mgr.add_rule("bad", "/vault", TriggerAction::Log, None, ADMIN, true)
                .unwrap_err(),
            RBusError::Denied
        );
        mgr.add_rule(
            "inbox-watch",
            "/work/inbox",
            TriggerAction::StageSummary,
            Some("review-1"),
            ADMIN,
            true,
        )
        .unwrap();

        assert!(
            mgr.on_file_written("/work/other.txt", 10, 5, |_| true)
                .is_empty()
        );
        let matched = mgr.on_file_written("/work/inbox/note.txt", 42, 6, |_| true);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].name, "inbox-watch");
        assert_eq!(mgr.rules()[0].trigger_count, 1);
        assert_eq!(mgr.events().len(), 1);

        let steps = parse_plan_steps(
            &[
                Value::Map(vec![
                    (String::from("op"), Value::Str(String::from("search"))),
                    (String::from("query"), Value::Str(String::from("rust"))),
                ]),
                Value::Map(vec![
                    (String::from("op"), Value::Str(String::from("write"))),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/out.md")),
                    ),
                    (String::from("content"), Value::Str(String::from("summary"))),
                ]),
                Value::Map(vec![
                    (String::from("op"), Value::Str(String::from("assert"))),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/out.md")),
                    ),
                    (String::from("needle"), Value::Str(String::from("summary"))),
                ]),
                Value::Map(vec![
                    (String::from("op"), Value::Str(String::from("snapshot"))),
                    (String::from("name"), Value::Str(String::from("wf-chk-1"))),
                ]),
                Value::Map(vec![(String::from("op"), Value::Str(String::from("diff")))]),
            ],
            8,
        )
        .unwrap();
        assert_eq!(steps.len(), 5);
        assert!(parse_plan_steps(&[], 8).is_err());

        let def = mgr
            .define_workflow("daily-audit", "Offline check", "/work", steps, ADMIN, 9)
            .unwrap();
        assert_eq!(def.name, "daily-audit");
        assert_eq!(def.steps.len(), 5);
    }
}
