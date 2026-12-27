// SPDX-License-Identifier: Apache-2.0
//! First-party `workflow` `RBus` schema and deterministic offline Rustic Workflows engine (M63).
//!
//! Runs reusable multi-step declarative workflows **100% offline with zero AI and zero network**,
//! automatically binding each run to an M61 CoW Mission Sandbox (`mission/<id>`) so every
//! mutation can be inspected side-by-side in Agent Guard or merged atomically in 1 click.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value,
};

use crate::branch::path_within_scope;
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
    optional_str_arg, require_str_arg, sandbox_scope_arg,
};
use crate::index::is_indexable_path;
use crate::mission::{CreateMissionParams, MissionEgressPolicy, sanitize_mission_title};
use crate::workflow::{MAX_PLAN_STEPS, PlanStep, parse_plan_steps};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers the full `workflow` service schema (M19 triggers/plans + M63 offline workflows).
pub(crate) fn register_workflow_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("workflow"),
        version: String::from("0.2.0"),
        description: String::from(
            "Declarative workspace triggers, bounded branch plans, and deterministic offline Rustic Workflows",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("add_rule"),
                description: String::from("Register a declarative file-write trigger rule"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("name", ParamType::Str, true, "Rule name"),
                    p("path", ParamType::Str, true, "Watched path prefix"),
                    p("action", ParamType::Str, true, "Trigger action: log or stage"),
                    p("branch", ParamType::Str, false, "Target branch for stage action"),
                ],
            },
            ActionDesc {
                name: String::from("del_rule"),
                description: String::from("Delete a workflow trigger rule"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![p("name", ParamType::Str, true, "Rule name")],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from("List registered workflow trigger rules"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("events"),
                description: String::from("List recent triggered workflow and plan events"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("run_plan"),
                description: String::from(
                    "Execute a bounded multi-step tool chain inside an isolated sandbox branch",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("name", ParamType::Str, true, "Plan run name"),
                    p("branch", ParamType::Str, true, "Target sandbox branch"),
                    p("steps", ParamType::Str, true, "JSON array of ordered plan steps"),
                    p("max_steps", ParamType::U64, false, "Step budget (1..=16)"),
                ],
            },
            ActionDesc {
                name: String::from("define"),
                description: String::from(
                    "Register a reusable deterministic offline Rustic Workflow definition",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("name", ParamType::Str, true, "Workflow identifier"),
                    p("steps", ParamType::Str, true, "JSON array of deterministic steps"),
                    p("description", ParamType::Str, false, "Human-readable description"),
                    p("scope", ParamType::Str, false, "Workspace scope prefix (default /work)"),
                ],
            },
            ActionDesc {
                name: String::from("defs"),
                description: String::from(
                    "List registered reusable deterministic offline workflow definitions",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("run"),
                description: String::from(
                    "Execute a named deterministic offline workflow inside an isolated CoW Mission Sandbox (zero AI / zero net)",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![p(
                    "name",
                    ParamType::Str,
                    true,
                    "Registered workflow definition name",
                )],
            },
            ActionDesc {
                name: String::from("runs"),
                description: String::from(
                    "List recent deterministic offline workflow execution records",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
        ],
    });
}

/// Snapshot prefixes reserved for broker-internal CoW bookkeeping.
pub(crate) fn is_reserved_snapshot_name(name: &str) -> bool {
    name.starts_with('~') || name.starts_with("mission-base-") || name.starts_with("br-base-")
}

/// Decodes and parses `steps` from a `workflow.define` or `workflow.run_plan` call.
pub(crate) fn parse_request_plan_steps(
    req: &CallRequest,
    max_steps: usize,
) -> Result<Vec<PlanStep>, ExecFailure> {
    let owned_steps: Vec<Value>;
    let raw_steps: &[Value] = match req.arg("steps") {
        Some(Value::List(list)) => list.as_slice(),
        Some(Value::Str(json_str)) => {
            owned_steps = decode_json_steps(json_str).map_err(ExecFailure::from_err)?;
            owned_steps.as_slice()
        }
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_steps",
            ));
        }
    };
    parse_plan_steps(raw_steps, max_steps).map_err(ExecFailure::from_err)
}

fn decode_json_steps(raw: &str) -> Result<Vec<Value>, RBusError> {
    let json = rustic_rbus::parse_json(raw).map_err(|_| RBusError::ParseError)?;
    let arr = json.as_array().ok_or(RBusError::Invalid)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let rustic_rbus::JsonValue::Object(fields) = item else {
            return Err(RBusError::Invalid);
        };
        let mut pairs = Vec::with_capacity(fields.len());
        for (k, v) in fields {
            let val = match v {
                rustic_rbus::JsonValue::Str(s) => Value::Str(s.clone()),
                rustic_rbus::JsonValue::Bool(b) => Value::Bool(*b),
                rustic_rbus::JsonValue::Int(n) if *n >= 0 => Value::U64(*n as u64),
                rustic_rbus::JsonValue::Null => Value::Null,
                _ => return Err(RBusError::Invalid),
            };
            pairs.push((k.clone(), val));
        }
        out.push(Value::Map(pairs));
    }
    Ok(out)
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Executes one deterministic [`PlanStep`] inside `branch_name` strictly bounded by `scope`.
    pub(crate) fn run_single_workflow_step(
        &mut self,
        caller: CallerContext,
        branch_name: &str,
        scope: &str,
        step_num: u64,
        step: &PlanStep,
    ) -> Result<Value, ExecFailure> {
        match step {
            PlanStep::IndexSearch { query } => {
                if self.index.stats().docs == 0 && is_indexable_path(scope) {
                    let _ = self.rebuild_index_under(scope);
                }
                let hits = self.index.search(query, scope, 8);
                Ok(Value::Map(vec![
                    (String::from("step"), Value::U64(step_num)),
                    (String::from("op"), Value::Str(String::from("index.search"))),
                    (String::from("hits"), Value::U64(hits.len() as u64)),
                ]))
            }
            PlanStep::BranchRead { path } => {
                if !path_within_scope(path, scope) {
                    return Err(ExecFailure::from_err(RBusError::Denied));
                }
                let bytes = match self
                    .branches
                    .read_overlay(branch_name, caller.subject, caller.is_admin, path)
                    .map_err(ExecFailure::from_err)?
                {
                    Some(Some(b)) => b.len() as u64,
                    Some(None) => return Err(ExecFailure::from_err(RBusError::NotFound)),
                    None => self
                        .fs
                        .read_file(path)
                        .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?
                        .len() as u64,
                };
                Ok(Value::Map(vec![
                    (String::from("step"), Value::U64(step_num)),
                    (String::from("op"), Value::Str(String::from("branch.read"))),
                    (String::from("path"), Value::Str(path.clone())),
                    (String::from("bytes"), Value::U64(bytes)),
                ]))
            }
            PlanStep::BranchWrite { path, content } => {
                if !path_within_scope(path, scope) {
                    return Err(ExecFailure::from_err(RBusError::Denied));
                }
                let live_ver = self.live_file_version(path);
                let count = self
                    .branches
                    .stage_write(
                        branch_name,
                        caller.subject,
                        caller.is_admin,
                        path,
                        content.as_bytes().to_vec(),
                        live_ver,
                    )
                    .map_err(ExecFailure::from_err)?;
                Ok(Value::Map(vec![
                    (String::from("step"), Value::U64(step_num)),
                    (String::from("op"), Value::Str(String::from("branch.write"))),
                    (String::from("path"), Value::Str(path.clone())),
                    (String::from("staged_count"), Value::U64(count as u64)),
                ]))
            }
            PlanStep::BranchDelete { path } => {
                if !path_within_scope(path, scope) {
                    return Err(ExecFailure::from_err(RBusError::Denied));
                }
                let live_ver = self.live_file_version(path);
                let count = self
                    .branches
                    .stage_delete(branch_name, caller.subject, caller.is_admin, path, live_ver)
                    .map_err(ExecFailure::from_err)?;
                Ok(Value::Map(vec![
                    (String::from("step"), Value::U64(step_num)),
                    (
                        String::from("op"),
                        Value::Str(String::from("branch.delete")),
                    ),
                    (String::from("path"), Value::Str(path.clone())),
                    (String::from("staged_count"), Value::U64(count as u64)),
                ]))
            }
            PlanStep::AssertContains { path, needle } => {
                if !path_within_scope(path, scope) {
                    return Err(ExecFailure::from_err(RBusError::Denied));
                }
                let raw_bytes = match self
                    .branches
                    .read_overlay(branch_name, caller.subject, caller.is_admin, path)
                    .map_err(ExecFailure::from_err)?
                {
                    Some(Some(b)) => b.to_vec(),
                    Some(None) => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "assertion_failed",
                        ));
                    }
                    None => self.fs.read_file(path).map_err(|_| {
                        ExecFailure::with_detail(RBusError::Invalid, "assertion_failed")
                    })?,
                };
                let text = String::from_utf8_lossy(&raw_bytes);
                if !text.contains(needle.as_str()) {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "assertion_failed",
                    ));
                }
                Ok(Value::Map(vec![
                    (String::from("step"), Value::U64(step_num)),
                    (
                        String::from("op"),
                        Value::Str(String::from("assert_contains")),
                    ),
                    (String::from("path"), Value::Str(path.clone())),
                    (String::from("matched"), Value::Bool(true)),
                ]))
            }
            PlanStep::SnapCreate { name } => {
                if !caller.is_admin && is_reserved_snapshot_name(name) {
                    return Err(ExecFailure::with_detail(
                        RBusError::Denied,
                        "reserved_snapshot_name",
                    ));
                }
                self.fs
                    .snap_create("/", name)
                    .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
                Ok(Value::Map(vec![
                    (String::from("step"), Value::U64(step_num)),
                    (String::from("op"), Value::Str(String::from("snap.create"))),
                    (String::from("snapshot"), Value::Str(name.clone())),
                ]))
            }
            PlanStep::BranchDiff => {
                let changes = self
                    .branches
                    .get(branch_name)
                    .map_or(0, |b| b.staged.len() as u64);
                Ok(Value::Map(vec![
                    (String::from("step"), Value::U64(step_num)),
                    (String::from("op"), Value::Str(String::from("branch.diff"))),
                    (String::from("changes"), Value::U64(changes)),
                ]))
            }
        }
    }

    pub(crate) fn exec_workflow_define(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let desc =
            optional_str_arg(req, "description")?.unwrap_or("Deterministic offline workflow");
        let scope = sandbox_scope_arg(req)?;
        let steps = parse_request_plan_steps(req, MAX_PLAN_STEPS)?;
        let step_count = steps.len() as u64;
        self.workflows
            .define_workflow(name, desc, &scope, steps, caller.subject, tick)
            .map_err(ExecFailure::from_err)?;
        self.workflows.push_event(
            caller.subject,
            "define",
            name,
            &scope,
            &format!("offline_steps={step_count}"),
            tick,
        );
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("scope"), Value::Str(scope.clone())),
            (String::from("step_count"), Value::U64(step_count)),
        ]);
        Ok((None, payload, scope))
    }

    pub(crate) fn exec_workflow_defs(
        &self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .workflows
            .defs()
            .iter()
            .filter(|d| caller.is_admin || d.owner == caller.subject)
            .map(|d| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(d.name.clone())),
                    (
                        String::from("description"),
                        Value::Str(d.description.clone()),
                    ),
                    (String::from("scope"), Value::Str(d.scope.clone())),
                    (String::from("step_count"), Value::U64(d.steps.len() as u64)),
                    (String::from("run_count"), Value::U64(d.run_count)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("workflows"), Value::List(items))]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_workflow_run(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let (scope, steps) = {
            let def = self.workflows.get_def(name).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "workflow_not_found")
            })?;
            (def.scope.clone(), def.steps.clone())
        };

        // Allocate a dedicated M61 CoW Mission Sandbox for this offline workflow run!
        let mission_id = self.missions.alloc_id();
        let branch_name = format!("mission-{mission_id}");
        let display_branch = format!("mission/{mission_id}");
        let base_snapshot = format!("mission-base-{mission_id}");
        let title = sanitize_mission_title(&format!("wf:{name}"))
            .unwrap_or_else(|_| String::from("workflow"));

        self.fs
            .snap_create("/", &base_snapshot)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        if let Err(err) = self.branches.create(
            &branch_name,
            caller.subject,
            self.max_open_branches(caller.subject),
            &scope,
            base_snapshot.clone(),
            tick,
        ) {
            let _ = self.fs.snap_delete("/", &base_snapshot);
            return Err(ExecFailure::from_err(err));
        }

        let max_steps = (steps.len() as u64).max(1);
        if let Err(err) = self.missions.insert(CreateMissionParams {
            id: mission_id,
            title,
            branch_name: branch_name.clone(),
            display_branch: display_branch.clone(),
            subject: caller.subject,
            scope: scope.clone(),
            base_snapshot: base_snapshot.clone(),
            grant_ids: Vec::new(),
            egress_policy: MissionEgressPolicy::Deny,
            egress_applied: false,
            max_steps,
            created_tick: tick,
            expires_tick: None,
        }) {
            let _ = self.branches.discard(&branch_name, caller.subject, true);
            let _ = self.fs.snap_delete("/", &base_snapshot);
            return Err(ExecFailure::from_err(err));
        }

        let mut trace = Vec::with_capacity(steps.len());
        let mut executed = 0u64;
        for (idx, step) in steps.iter().enumerate() {
            match self.run_single_workflow_step(
                caller,
                &branch_name,
                &scope,
                (idx + 1) as u64,
                step,
            ) {
                Ok(entry) => {
                    executed += 1;
                    let _ = self
                        .missions
                        .record_step(mission_id, format!("wf:{name}#{}", idx + 1));
                    trace.push(entry);
                }
                Err(fail) => {
                    let _ = self.branches.discard(&branch_name, caller.subject, true);
                    if let Some(m) = self.missions.get_mut(mission_id) {
                        m.state = crate::mission::MissionState::RolledBack;
                    }
                    let _ = self.workflows.record_run(
                        caller.subject,
                        name,
                        mission_id,
                        &display_branch,
                        "failed",
                        executed,
                        0,
                        fail.detail,
                        tick,
                    );
                    self.workflows.push_event(
                        caller.subject,
                        "workflow_fail",
                        name,
                        &scope,
                        &format!("step={} err={}", idx + 1, fail.detail),
                        tick,
                    );
                    return Err(fail);
                }
            }
        }

        let changes = self
            .branches
            .get(&branch_name)
            .map_or(0, |b| b.staged.len() as u64);
        self.workflows.bump_def_runs(name);
        let run_id = self.workflows.record_run(
            caller.subject,
            name,
            mission_id,
            &display_branch,
            "ok",
            executed,
            changes,
            &format!("offline mission={mission_id} changes={changes}"),
            tick,
        );
        self.workflows.push_event(
            caller.subject,
            "workflow_run",
            name,
            &scope,
            &format!("run={run_id} mission={mission_id} steps={executed} changes={changes}"),
            tick,
        );

        let payload = Value::Map(vec![
            (String::from("run_id"), Value::U64(run_id)),
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("mission_id"), Value::U64(mission_id)),
            (String::from("branch"), Value::Str(branch_name)),
            (String::from("display_branch"), Value::Str(display_branch)),
            (String::from("status"), Value::Str(String::from("ok"))),
            (String::from("offline"), Value::Bool(true)),
            (String::from("steps_executed"), Value::U64(executed)),
            (String::from("changes"), Value::U64(changes)),
            (String::from("trace"), Value::List(trace)),
        ]);
        Ok((None, payload, scope))
    }

    pub(crate) fn exec_workflow_runs(
        &self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .workflows
            .runs()
            .iter()
            .filter(|r| caller.is_admin || r.owner == caller.subject)
            .map(|r| {
                Value::Map(vec![
                    (String::from("run_id"), Value::U64(r.run_id)),
                    (String::from("name"), Value::Str(r.name.clone())),
                    (String::from("mission_id"), Value::U64(r.mission_id)),
                    (String::from("branch"), Value::Str(r.branch.clone())),
                    (String::from("status"), Value::Str(r.status.clone())),
                    (String::from("steps_executed"), Value::U64(r.steps_executed)),
                    (String::from("changes"), Value::U64(r.changes)),
                    (String::from("detail"), Value::Str(r.detail.clone())),
                    (String::from("tick"), Value::U64(r.tick)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("runs"), Value::List(items))]);
        Ok((None, payload, String::from("/work")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_rbus::SubjectId;

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };

    fn wf_call(action: &str, args: Vec<(&str, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("workflow"),
            action: String::from(action),
            resource: String::from("/work"),
            args: args
                .into_iter()
                .map(|(k, v)| (String::from(k), v))
                .collect(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn offline_workflow_defines_runs_asserts_into_cow_mission_without_network() {
        let mut fs = MockFs::new();
        fs.seed_file("/work/src.rs", b"pub const VERSION: &str = \"2.0\";\n");
        let mut engine = BrokerEngine::new(fs);
        assert!(engine.net_is_none());

        let steps_json = r#"[
            {"op":"assert_contains","path":"/work/src.rs","needle":"VERSION"},
            {"op":"write","path":"/work/release_note.md","content":"Verified v2.0 offline\n"},
            {"op":"assert_contains","path":"/work/release_note.md","needle":"Verified v2.0"},
            {"op":"diff"}
        ]"#;
        let def_resp = engine.handle_call(
            ADMIN,
            &wf_call(
                "define",
                vec![
                    ("name", Value::Str(String::from("verify-release"))),
                    (
                        "description",
                        Value::Str(String::from("Offline v2.0 verification")),
                    ),
                    ("scope", Value::Str(String::from("/work"))),
                    ("steps", Value::Str(String::from(steps_json))),
                ],
            ),
            10,
        );
        assert_eq!(def_resp.status, Ok(()));

        let run_resp = engine.handle_call(
            ADMIN,
            &wf_call(
                "run",
                vec![("name", Value::Str(String::from("verify-release")))],
            ),
            11,
        );
        assert_eq!(run_resp.status, Ok(()));
        assert_eq!(
            run_resp.payload.get("offline").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            run_resp.payload.get("mission_id").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            run_resp.payload.get("changes").and_then(Value::as_u64),
            Some(1)
        );
        // Live workspace untouched until human merges CoW Mission #1!
        assert!(!engine.fs().files.contains_key("/work/release_note.md"));

        // Failing assertion aborts and rolls back mission cleanly!
        let bad_steps =
            r#"[{"op":"assert_contains","path":"/work/src.rs","needle":"MISSING_TOKEN"}]"#;
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &wf_call(
                        "define",
                        vec![
                            ("name", Value::Str(String::from("bad-check"))),
                            ("steps", Value::Str(String::from(bad_steps))),
                        ],
                    ),
                    12,
                )
                .status,
            Ok(())
        );
        let fail_run = engine.handle_call(
            ADMIN,
            &wf_call("run", vec![("name", Value::Str(String::from("bad-check")))]),
            13,
        );
        assert_eq!(fail_run.status, Err(RBusError::Invalid));
        assert_eq!(
            fail_run.payload.get("error").and_then(Value::as_str),
            Some("assertion_failed")
        );
    }
}
