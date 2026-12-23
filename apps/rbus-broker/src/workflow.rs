// SPDX-License-Identifier: Apache-2.0
//! Declarative event triggers and bounded multi-step workflow plans (`workflow` service).
//!
//! Enables AI-native automation rules ("when a file lands under `/work/inbox`, stage a
//! review task in a CoW branch") and bounded multi-step tool chains executed strictly
//! inside an isolated sandbox branch without bypassing `ADR-0002` human merge approval.

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{RBusError, SubjectId, Value, normalize_workspace_path};

use crate::branch::{path_within_scope, validate_branch_name};

/// Maximum declarative trigger rules active concurrently.
pub const MAX_WORKFLOW_RULES: usize = 16;
/// Maximum recent trigger/plan events retained in the broker ring.
pub const MAX_WORKFLOW_EVENTS: usize = 64;
/// Hard ceiling on steps executed in a single `workflow.run_plan` call.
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
    pub trigger_count: u64,
}

/// Recorded trigger or plan execution event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowEvent {
    pub seq: u64,
    pub kind: &'static str,
    pub rule_name: String,
    pub path: String,
    pub detail: String,
    pub tick: u64,
}

/// One typed step inside a bounded `workflow.run_plan` execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanStep {
    IndexSearch { query: String },
    BranchRead { path: String },
    BranchWrite { path: String, content: String },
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
            "branch.diff" | "diff" => parsed.push(PlanStep::BranchDiff),
            _ => return Err(RBusError::Invalid),
        }
    }
    Ok(parsed)
}

/// Bounded workflow rule & event manager owned by `BrokerEngine`.
#[derive(Default)]
pub struct WorkflowManager {
    rules: Vec<TriggerRule>,
    events: Vec<WorkflowEvent>,
    next_event_seq: u64,
}

impl WorkflowManager {
    pub const fn new() -> Self {
        Self {
            rules: Vec::new(),
            events: Vec::new(),
            next_event_seq: 1,
        }
    }

    pub fn add_rule(
        &mut self,
        name: &str,
        path_prefix: &str,
        action: TriggerAction,
        target_branch: Option<&str>,
        owner: SubjectId,
    ) -> Result<&TriggerRule, RBusError> {
        validate_branch_name(name)?;
        let prefix = normalize_workspace_path(path_prefix).map_err(|_| RBusError::Invalid)?;
        if prefix == "/vault" || prefix.starts_with("/vault/") {
            return Err(RBusError::Denied);
        }
        let branch = match target_branch {
            Some(b) if !b.is_empty() => {
                validate_branch_name(b)?;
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

    pub fn rules(&self) -> &[TriggerRule] {
        &self.rules
    }

    pub fn events(&self) -> &[WorkflowEvent] {
        &self.events
    }

    /// Evaluates all rules matching `written_path`, records trigger events, and
    /// returns matched rules `(rule_name, action, target_branch, owner)` for follow-up staging.
    pub fn on_file_written(
        &mut self,
        written_path: &str,
        bytes: usize,
        tick: u64,
    ) -> Vec<(String, TriggerAction, Option<String>, SubjectId)> {
        let mut matched = Vec::new();
        for rule in &mut self.rules {
            if path_within_scope(written_path, &rule.path_prefix) {
                rule.trigger_count = rule.trigger_count.saturating_add(1);
                matched.push((
                    rule.name.clone(),
                    rule.action,
                    rule.target_branch.clone(),
                    rule.owner,
                ));
            }
        }
        for (rule_name, action, target_branch, _) in &matched {
            let detail = match target_branch {
                Some(br) => {
                    alloc::format!("action={} branch={} bytes={bytes}", action.as_str(), br)
                }
                None => alloc::format!("action={} bytes={bytes}", action.as_str()),
            };
            self.push_event("trigger", rule_name, written_path, &detail, tick);
        }
        matched
    }

    /// Appends a bounded workflow/plan event.
    pub fn push_event(
        &mut self,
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
        let mut wf = WorkflowManager::new();
        assert_eq!(
            wf.add_rule("bad", "/vault", TriggerAction::Log, None, ADMIN),
            Err(RBusError::Denied)
        );
        wf.add_rule(
            "inbox-watch",
            "/work/inbox",
            TriggerAction::StageSummary,
            Some("inbox-auto"),
            ADMIN,
        )
        .unwrap();

        assert!(wf.on_file_written("/work/other.txt", 10, 50).is_empty());
        let fired = wf.on_file_written("/work/inbox/report.txt", 42, 60);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].0, "inbox-watch");
        assert_eq!(wf.events().len(), 1);
        assert_eq!(wf.rules()[0].trigger_count, 1);

        let steps = vec![
            Value::Map(vec![
                (String::from("op"), Value::Str(String::from("index.search"))),
                (String::from("query"), Value::Str(String::from("report"))),
            ]),
            Value::Map(vec![
                (String::from("op"), Value::Str(String::from("branch.write"))),
                (
                    String::from("path"),
                    Value::Str(String::from("/work/summary.txt")),
                ),
                (String::from("content"), Value::Str(String::from("done\n"))),
            ]),
            Value::Map(vec![(
                String::from("op"),
                Value::Str(String::from("branch.diff")),
            )]),
        ];
        assert_eq!(parse_plan_steps(&steps, 2), Err(RBusError::Invalid));
        let parsed = parse_plan_steps(&steps, 4).unwrap();
        assert_eq!(parsed.len(), 3);
    }
}
