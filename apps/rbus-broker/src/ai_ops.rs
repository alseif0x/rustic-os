// SPDX-License-Identifier: Apache-2.0
//! M19 AI-Native `RBus` service implementations:
//! - `index`: live workspace full-text/relevance index strictly excluding `/vault`
//! - `llm`: zero-TCP local host LLM bridge over `virtio-vsock-drv`
//! - `workflow`: declarative path-prefix event triggers & bounded multi-step mission plans

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, ResourceScope,
    SchemaRegistry, ServiceDesc, Value, normalize_workspace_path,
};
use rustic_sdk::vfs::FileKind;

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};
use crate::index::{MAX_DOC_BYTES, MAX_INDEXED_DOCS, is_indexable_path};
use crate::mission::{
    MAX_MISSION_STEPS, MissionEgressPolicy, map_mission_error, mission_vfs_path,
    validate_identifier_name, validate_mission_scope,
};
use crate::mission_ops::{OpenMissionSpec, ensure_branch_parent_dirs};
use crate::workflow::{MAX_PLAN_STEPS, TriggerAction};
use crate::workflow_ops::parse_request_plan_steps;

const MAX_WALK_DEPTH: usize = 6;
const MAX_WALK_DIRS: usize = 64;

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

fn refuse_reserved_mission_alias(name: &str) -> Result<(), ExecFailure> {
    if name.starts_with("mission-") || name.starts_with("mission/") {
        return Err(ExecFailure::with_detail(
            RBusError::Denied,
            "reserved_branch_name",
        ));
    }
    Ok(())
}

/// Registers first-party M19 services (`index`, `llm`) in `registry`.
///
/// The legacy ephemeral `branch` service is retired; all sandboxed staging lives under
/// persistent `mission.*` backed by RusticFS branches and `/var/agents/missions`.
pub(crate) fn register_m19_schemas(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("index"),
        version: String::from("0.1.0"),
        description: String::from(
            "Live workspace full-text relevance indexer strictly excluding /vault",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("rebuild"),
                description: String::from("Walk and index UTF-8 workspace files under path"),
                required_action: ActionMask::READ,
                params: vec![p(
                    "path",
                    ParamType::Str,
                    false,
                    "Workspace root (default /work)",
                )],
            },
            ActionDesc {
                name: String::from("search"),
                description: String::from("Search indexed workspace files scoped by path prefix"),
                required_action: ActionMask::READ,
                params: vec![
                    p("query", ParamType::Str, true, "Search query terms"),
                    p(
                        "path",
                        ParamType::Str,
                        false,
                        "Scope prefix (default /work)",
                    ),
                    p(
                        "limit",
                        ParamType::U64,
                        false,
                        "Maximum ranked hits (default 8)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("stats"),
                description: String::from("Query indexed document/term counts and vault exclusion"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
        ],
    });

    #[cfg(feature = "llm-bridge")]
    registry.register(ServiceDesc {
        name: String::from("llm"),
        version: String::from("0.1.0"),
        description: String::from(
            "Zero-TCP local host LLM inference bridge over isolated Ring-3 virtio-vsock",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("info"),
                description: String::from("Query local virtio-vsock LLM bridge transport status"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("complete"),
                description: String::from(
                    "Send one OpenAI-compatible JSON completion request over local virtio-vsock",
                ),
                required_action: ActionMask::WRITE,
                params: vec![p(
                    "body",
                    ParamType::Str,
                    true,
                    "Single-line JSON completion payload",
                )],
            },
        ],
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Hook called after `vfs.write` commits: updates the live search index and
    /// evaluates declarative workflow triggers (staging automated notes in persistent missions).
    pub(crate) fn on_live_file_written(
        &mut self,
        norm_path: &str,
        written_bytes: &[u8],
        appended: bool,
        tick: u64,
    ) {
        if is_indexable_path(norm_path) && !self.trust_center.suppress_optional_index() {
            if appended {
                if let Ok(full) = self.fs.read_file(norm_path) {
                    self.index.upsert(norm_path, &full);
                }
            } else {
                self.index.upsert(norm_path, written_bytes);
            }
        }

        // A rule outlives the call that created it, so its owner must still hold live rights
        // (`READ` for logging, `READ | SNAPSHOT` when staging into a persistent CoW mission).
        let authority = &self.authority;
        let fired = self
            .workflows
            .on_file_written(norm_path, written_bytes.len(), tick, |rule| {
                let prefix = ResourceScope::Workspace(rule.path_prefix.clone());
                let needed = match rule.action {
                    TriggerAction::Log => ActionMask::READ,
                    TriggerAction::StageSummary => ActionMask::READ | ActionMask::SNAPSHOT,
                };
                rule.owner_is_admin
                    || authority
                        .authorize(rule.owner, &prefix, needed, tick, false)
                        .is_ok()
            });
        for rule in fired {
            let rule_name = rule.name;
            let owner = rule.owner;
            if matches!(rule.action, TriggerAction::StageSummary)
                && let Some(branch_name) = rule.target_branch
            {
                let owner_sid = self.active_agent_session_id(owner);
                let target = if let Some(m) = self.missions.find_open_by_name_and_scope(
                    &branch_name,
                    owner,
                    owner_sid,
                    &rule.path_prefix,
                ) {
                    Some((m.id, m.branch_id))
                } else {
                    self.open_persistent_mission(
                        OpenMissionSpec {
                            name: branch_name.clone(),
                            owner,
                            session_id: owner_sid,
                            scope: rule.path_prefix.clone(),
                            max_steps: MAX_MISSION_STEPS,
                            expires_tick: None,
                            egress_policy: MissionEgressPolicy::Deny,
                            apply_fw: false,
                            mint_grants: false,
                            grant_write: false,
                            comment: format!("trigger:{rule_name}"),
                        },
                        tick,
                    )
                    .ok()
                    .map(|m| (m.id, m.branch_id))
                };
                if let Some((mission_id, branch_id)) = target {
                    let dir = rule.path_prefix.trim_end_matches('/');
                    let summary_path = format!("{dir}/.wf-{rule_name}.txt");
                    let summary_body = format!(
                        "rule={rule_name} path={norm_path} bytes={} tick={tick}\n",
                        written_bytes.len()
                    );
                    if let Ok(bp) = mission_vfs_path(branch_id, &rule.path_prefix, &summary_path) {
                        ensure_branch_parent_dirs(&mut self.fs, &bp);
                        if self
                            .fs
                            .write_file(&bp, summary_body.as_bytes(), false)
                            .is_ok()
                        {
                            if let Some(m) = self.missions.get_mut(mission_id) {
                                m.record_step(format!("trigger:{rule_name}"), tick);
                            }
                            let _ = self.persist_mission_record(mission_id);
                        }
                    }
                }
            }
        }
    }

    /// Recursively walks `root_path` on `RusticFS` and populates [`WorkspaceIndex`],
    /// strictly skipping `/vault`, binaries, and non-UTF-8 files.
    pub(crate) fn rebuild_index_under(&mut self, root_path: &str) -> (usize, usize) {
        let Ok(norm_root) = normalize_workspace_path(root_path) else {
            return (0, 0);
        };
        if !is_indexable_path(&norm_root) {
            return (0, 0);
        }
        let mut stack = vec![(norm_root, 0usize)];
        let mut dirs_visited = 0usize;
        let mut files_indexed = 0usize;
        let mut files_skipped = 0usize;

        while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_WALK_DEPTH || dirs_visited >= MAX_WALK_DIRS {
                break;
            }
            if !is_indexable_path(&dir) {
                continue;
            }
            dirs_visited += 1;
            let Ok(entries) = self.fs.readdir(&dir) else {
                continue;
            };
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let child = if dir == "/" {
                    format!("/{}", entry.name)
                } else {
                    format!("{dir}/{}", entry.name)
                };
                if !is_indexable_path(&child) {
                    files_skipped += 1;
                    continue;
                }
                match entry.kind {
                    FileKind::Directory => {
                        if depth < MAX_WALK_DEPTH {
                            stack.push((child, depth + 1));
                        }
                    }
                    FileKind::File => {
                        if entry.size as usize > MAX_DOC_BYTES || files_indexed >= MAX_INDEXED_DOCS
                        {
                            files_skipped += 1;
                            continue;
                        }
                        if let Ok(bytes) = self.fs.read_file(&child) {
                            if self.index.upsert(&child, &bytes) {
                                files_indexed += 1;
                            } else {
                                files_skipped += 1;
                            }
                        } else {
                            files_skipped += 1;
                        }
                    }
                    FileKind::Symlink => {
                        files_skipped += 1;
                    }
                }
            }
        }
        (files_indexed, files_skipped)
    }

    pub(crate) fn exec_index_rebuild(
        &mut self,
        raw_path: &str,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        if !is_indexable_path(&norm) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "path_excluded_from_index",
            ));
        }
        if norm == "/" || norm == "/work" {
            self.index.clear();
        }
        let (indexed, skipped) = self.rebuild_index_under(&norm);
        let stats = self.index.stats();
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("indexed"), Value::U64(indexed as u64)),
            (String::from("skipped"), Value::U64(skipped as u64)),
            (String::from("docs"), Value::U64(stats.docs as u64)),
            (String::from("terms"), Value::U64(stats.terms as u64)),
            (String::from("excluded_vault"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_index_search(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let query = require_str_arg(req, "query")?;
        let limit = match req.arg("limit") {
            None | Some(Value::Null) => 8usize,
            Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(8),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_limit")),
        };
        if self.index.stats().docs == 0 && is_indexable_path(&norm) {
            let _ = self.rebuild_index_under(&norm);
        }
        let hits = self.index.search(query, &norm, limit);
        let items: Vec<Value> = hits
            .into_iter()
            .map(|h| {
                Value::Map(vec![
                    (String::from("path"), Value::Str(h.path)),
                    (String::from("score"), Value::U64(h.score)),
                    (String::from("line"), Value::U64(h.line)),
                    (String::from("snippet"), Value::Str(h.snippet)),
                    (String::from("bytes"), Value::U64(h.bytes as u64)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("query"), Value::Str(String::from(query))),
            (String::from("scope"), Value::Str(norm.clone())),
            (String::from("hits"), Value::List(items)),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_index_stats(&self) -> Result<ExecSuccess, ExecFailure> {
        let stats = self.index.stats();
        let payload = Value::Map(vec![
            (String::from("docs"), Value::U64(stats.docs as u64)),
            (String::from("terms"), Value::U64(stats.terms as u64)),
            (String::from("revisions"), Value::U64(stats.revisions)),
            (
                String::from("excluded_vault"),
                Value::Bool(stats.excluded_vault),
            ),
        ]);
        Ok((None, payload, String::from("/work")))
    }

    #[cfg(feature = "llm-bridge")]
    pub(crate) fn exec_llm_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let Some(llm) = self.llm.as_mut() else {
            let payload = Value::Map(vec![
                (String::from("attached"), Value::Bool(false)),
                (String::from("connected"), Value::Bool(false)),
                (String::from("transport"), Value::Str(String::from("none"))),
            ]);
            return Ok((None, payload, String::from("service:llm")));
        };
        let info = llm
            .info()
            .map_err(|err| ExecFailure::with_detail(err.rbus_error, err.detail))?;
        let payload = Value::Map(vec![
            (String::from("attached"), Value::Bool(true)),
            (String::from("connected"), Value::Bool(info.connected)),
            (
                String::from("transport"),
                Value::Str(String::from(info.transport_name())),
            ),
            (String::from("guest_cid"), Value::U64(info.guest_cid)),
            (String::from("max_chunk"), Value::U64(info.max_chunk)),
        ]);
        Ok((None, payload, String::from("service:llm")))
    }

    #[cfg(feature = "llm-bridge")]
    pub(crate) fn exec_llm_complete(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let body = require_str_arg(req, "body")?;
        let Some(llm) = self.llm.as_mut() else {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "llm_bridge_unavailable",
            ));
        };
        let response_body = llm
            .complete(body)
            .map_err(|err| ExecFailure::with_detail(err.rbus_error, err.detail))?;
        let payload = Value::Map(vec![
            (String::from("status"), Value::U64(200)),
            (String::from("transport"), Value::Str(String::from("vsock"))),
            (String::from("body"), Value::Str(response_body)),
        ]);
        Ok((None, payload, String::from("service:llm")))
    }

    pub(crate) fn exec_workflow_add_rule(
        &mut self,
        caller: CallerContext,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let action_str = require_str_arg(req, "action")?;
        let action = TriggerAction::parse(action_str).map_err(ExecFailure::from_err)?;
        let target_branch = optional_str_arg(req, "branch")?;
        refuse_reserved_mission_alias(target_branch.unwrap_or_default())?;
        let rule = self
            .workflows
            .add_rule(
                name,
                raw_path,
                action,
                target_branch,
                caller.subject,
                caller.is_admin,
            )
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(rule.name.clone())),
            (String::from("path"), Value::Str(rule.path_prefix.clone())),
            (
                String::from("action"),
                Value::Str(String::from(rule.action.as_str())),
            ),
            (
                String::from("branch"),
                Value::Str(rule.target_branch.clone().unwrap_or_default()),
            ),
        ]);
        Ok((None, payload, rule.path_prefix.clone()))
    }

    pub(crate) fn exec_workflow_del_rule(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        self.workflows
            .delete_rule(name, caller.subject, caller.is_admin)
            .map_err(ExecFailure::from_err)?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("deleted"), Value::Bool(true)),
        ]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_workflow_list(
        &self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .workflows
            .rules()
            .iter()
            .filter(|r| caller.is_admin || r.owner == caller.subject)
            .map(|r| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(r.name.clone())),
                    (String::from("path"), Value::Str(r.path_prefix.clone())),
                    (
                        String::from("action"),
                        Value::Str(String::from(r.action.as_str())),
                    ),
                    (
                        String::from("branch"),
                        Value::Str(r.target_branch.clone().unwrap_or_default()),
                    ),
                    (String::from("triggers"), Value::U64(r.trigger_count)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("rules"), Value::List(items))]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_workflow_events(
        &self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .workflows
            .events()
            .iter()
            .filter(|e| caller.is_admin || e.owner == caller.subject)
            .map(|e| {
                Value::Map(vec![
                    (String::from("seq"), Value::U64(e.seq)),
                    (String::from("kind"), Value::Str(String::from(e.kind))),
                    (String::from("rule"), Value::Str(e.rule_name.clone())),
                    (String::from("path"), Value::Str(e.path.clone())),
                    (String::from("detail"), Value::Str(e.detail.clone())),
                    (String::from("tick"), Value::U64(e.tick)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("events"), Value::List(items))]);
        Ok((None, payload, String::from("/work")))
    }

    pub(crate) fn exec_workflow_run_plan(
        &mut self,
        caller: CallerContext,
        raw_scope: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let plan_name = require_str_arg(req, "name")?;
        let branch_name = require_str_arg(req, "branch")?;
        validate_identifier_name(branch_name).map_err(ExecFailure::from_err)?;
        refuse_reserved_mission_alias(branch_name)?;
        let scope = validate_mission_scope(raw_scope)
            .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
        let max_steps = match req.arg("max_steps") {
            None | Some(Value::Null) => MAX_PLAN_STEPS,
            Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(MAX_PLAN_STEPS),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_max_steps")),
        };
        let steps = parse_request_plan_steps(req, max_steps)?;

        // Reuse an open persistent mission for `(branch_name, caller, session, scope)` or open a fresh one.
        let caller_sid = self.active_agent_session_id(caller.subject);
        let (mission_id, branch_id) = if let Some(m) = self.missions.find_open_by_name_and_scope(
            branch_name,
            caller.subject,
            caller_sid,
            &scope,
        ) {
            (m.id, m.branch_id)
        } else {
            let rec = self.open_persistent_mission(
                OpenMissionSpec {
                    name: String::from(branch_name),
                    owner: caller.subject,
                    session_id: caller_sid,
                    scope: scope.clone(),
                    max_steps: MAX_MISSION_STEPS,
                    expires_tick: None,
                    egress_policy: MissionEgressPolicy::Deny,
                    apply_fw: false,
                    mint_grants: false,
                    grant_write: false,
                    comment: format!("plan:{plan_name}"),
                },
                tick,
            )?;
            (rec.id, rec.branch_id)
        };

        let mut trace = Vec::with_capacity(steps.len());
        for (idx, step) in steps.iter().enumerate() {
            let entry =
                self.run_single_workflow_step(caller, branch_id, &scope, (idx + 1) as u64, step)?;
            if let Some(m) = self.missions.get_mut(mission_id) {
                m.record_step(format!("plan:{plan_name}#{}", idx + 1), tick);
            }
            trace.push(entry);
        }
        let _ = self.persist_mission_record(mission_id);

        let staged_changes = self
            .fs
            .branch_changes(branch_id)
            .map_or(0, |c| c.len() as u64);
        self.workflows.push_event(
            caller.subject,
            "plan",
            plan_name,
            &scope,
            &format!(
                "mission={mission_id} branch={branch_name} steps={} changes={staged_changes}",
                steps.len()
            ),
            tick,
        );

        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(plan_name))),
            (String::from("mission_id"), Value::U64(mission_id)),
            (String::from("branch_id"), Value::U64(branch_id)),
            (
                String::from("branch"),
                Value::Str(String::from(branch_name)),
            ),
            (
                String::from("steps_executed"),
                Value::U64(steps.len() as u64),
            ),
            (String::from("changes"), Value::U64(staged_changes)),
            (String::from("trace"), Value::List(trace)),
        ]);
        Ok((None, payload, scope))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "llm-bridge")]
    use alloc::boxed::Box;
    use rustic_rbus::{
        ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    #[cfg(feature = "llm-bridge")]
    use crate::llm_client::{LlmBackend, LlmBridgeInfo, LlmCallError};

    #[cfg(feature = "llm-bridge")]
    struct MockLlm;
    #[cfg(feature = "llm-bridge")]
    impl LlmBackend for MockLlm {
        fn info(&mut self) -> Result<LlmBridgeInfo, LlmCallError> {
            Ok(LlmBridgeInfo {
                transport: 2,
                guest_cid: 0,
                max_chunk: 4096,
                connected: true,
            })
        }

        fn complete(&mut self, request_json: &str) -> Result<String, LlmCallError> {
            Ok(format!(
                "{{\"reply\":\"vsock-echo\",\"len\":{}}}",
                request_json.len()
            ))
        }
    }

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 33),
        is_admin: false,
    };

    #[test]
    fn m19_mission_index_llm_and_workflow_enforce_isolation_and_conflicts() {
        let mut fs = MockFs::new();
        fs.mkdir("/work").unwrap();
        fs.mkdir("/work/inbox").unwrap();
        fs.mkdir("/vault").unwrap();
        fs.write_file("/work/welcome.txt", b"RusticOS CoW baseline\n", false)
            .unwrap();
        fs.write_file("/vault/secret.txt", b"vaultsecretphrase999\n", false)
            .unwrap();

        let mut engine = BrokerEngine::new(fs);
        #[cfg(feature = "llm-bridge")]
        engine.attach_llm(Box::new(MockLlm));

        // Grant agent READ|SNAPSHOT on /work and service:mission, and READ|WRITE on service:llm.
        for (scope, actions) in [
            (
                ResourceScope::Workspace(String::from("/work")),
                ActionMask::READ | ActionMask::SNAPSHOT,
            ),
            (
                ResourceScope::Service(String::from("mission")),
                ActionMask::READ | ActionMask::SNAPSHOT,
            ),
            (
                ResourceScope::Service(String::from("llm")),
                ActionMask::READ | ActionMask::WRITE,
            ),
        ] {
            engine
                .handle_grant_issue(
                    ADMIN,
                    GrantIssuePayload {
                        subject: AGENT.subject,
                        scope,
                        actions,
                        autonomy: AutonomyMode::Delegated,
                        confirmation: ConfirmationPolicy::None,
                        expires_tick: None,
                        snapshot_name: None,
                    },
                    10,
                )
                .unwrap();
        }

        // 1. Live index rebuild + search excludes /vault strictly.
        let reb = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("index"),
                action: String::from("rebuild"),
                resource: String::from("/"),
                args: vec![(String::from("path"), Value::Str(String::from("/")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            12,
        );
        assert_eq!(reb.status, Ok(()));
        let vault_search = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("index"),
                action: String::from("search"),
                resource: String::from("/"),
                args: vec![
                    (
                        String::from("query"),
                        Value::Str(String::from("vaultsecretphrase999")),
                    ),
                    (String::from("path"), Value::Str(String::from("/"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            13,
        );
        assert_eq!(
            vault_search
                .payload
                .get("hits")
                .and_then(Value::as_list)
                .unwrap()
                .len(),
            0
        );

        // 2. Agent stages edit in isolated persistent CoW mission; live /work remains untouched;
        //    non-admin agent cannot merge.
        let m_open = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("mission"),
                action: String::from("open"),
                resource: String::from("/work"),
                args: vec![
                    (String::from("name"), Value::Str(String::from("ai-draft"))),
                    (String::from("scope"), Value::Str(String::from("/work"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            14,
        );
        assert_eq!(m_open.status, Ok(()));
        let mission_id = m_open
            .payload
            .get("mission_id")
            .and_then(Value::as_u64)
            .unwrap();
        let m_write = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("mission"),
                action: String::from("step"),
                resource: String::from("/work/welcome.txt"),
                args: vec![
                    (String::from("mission_id"), Value::U64(mission_id)),
                    (String::from("op"), Value::Str(String::from("write"))),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/welcome.txt")),
                    ),
                    (
                        String::from("content"),
                        Value::Str(String::from("Merged M19 nebula note\n")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            15,
        );
        assert_eq!(m_write.status, Ok(()));
        assert_eq!(
            engine
                .fs()
                .files
                .get("/work/welcome.txt")
                .unwrap()
                .as_slice(),
            b"RusticOS CoW baseline\n"
        );
        // Non-admin agent cannot merge directly!
        let agent_merge = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("mission"),
                action: String::from("merge"),
                resource: String::from("service:mission"),
                args: vec![(String::from("name"), Value::Str(String::from("ai-draft")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            16,
        );
        assert_eq!(agent_merge.status, Err(RBusError::Denied));

        // Admin submits then merges atomically and live index immediately discovers "nebula".
        let admin_submit = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("mission"),
                action: String::from("submit"),
                resource: String::from("service:mission"),
                args: vec![(String::from("name"), Value::Str(String::from("ai-draft")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            17,
        );
        assert_eq!(admin_submit.status, Ok(()));
        let digest = String::from(
            admin_submit
                .payload
                .get("review_digest")
                .and_then(Value::as_str)
                .unwrap(),
        );
        let admin_merge = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("mission"),
                action: String::from("merge"),
                resource: String::from("service:mission"),
                args: vec![
                    (String::from("name"), Value::Str(String::from("ai-draft"))),
                    (String::from("expected_review_digest"), Value::Str(digest)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            17,
        );
        assert_eq!(admin_merge.status, Ok(()));
        let hit = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("index"),
                action: String::from("search"),
                resource: String::from("/work"),
                args: vec![
                    (String::from("query"), Value::Str(String::from("nebula"))),
                    (String::from("path"), Value::Str(String::from("/work"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            18,
        );
        assert_eq!(
            hit.payload
                .get("hits")
                .and_then(Value::as_list)
                .unwrap()
                .len(),
            1
        );

        // 3. Zero-TCP vsock LLM bridge works for authorized agent when `llm-bridge` is enabled,
        //    and returns NotFound when compiled out in Clean Edition.
        let llm_resp = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("llm"),
                action: String::from("complete"),
                resource: String::from("service:llm"),
                args: vec![(
                    String::from("body"),
                    Value::Str(String::from("{\"prompt\":\"hello\"}")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            19,
        );
        #[cfg(feature = "llm-bridge")]
        {
            assert_eq!(llm_resp.status, Ok(()));
            assert!(
                llm_resp
                    .payload
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap()
                    .contains("vsock-echo")
            );
        }
        #[cfg(not(feature = "llm-bridge"))]
        assert_eq!(llm_resp.status, Err(RBusError::NotFound));

        // 4. Workflow trigger rule fires on /work/inbox writes and stages into a persistent mission.
        let add_rule = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("workflow"),
                action: String::from("add_rule"),
                resource: String::from("/work/inbox"),
                args: vec![
                    (
                        String::from("name"),
                        Value::Str(String::from("inbox-watch")),
                    ),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/inbox")),
                    ),
                    (String::from("action"), Value::Str(String::from("stage"))),
                    (
                        String::from("branch"),
                        Value::Str(String::from("inbox-auto")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            20,
        );
        assert_eq!(add_rule.status, Ok(()));
        let write_inbox = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("write"),
                resource: String::from("/work/inbox/note.txt"),
                args: vec![
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/inbox/note.txt")),
                    ),
                    (
                        String::from("content"),
                        Value::Str(String::from("incoming item\n")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            21,
        );
        assert_eq!(write_inbox.status, Ok(()));
        assert!(engine.missions.find_by_name("inbox-auto", None).is_some());
        assert!(!engine.fs().files.contains_key("/work/.wf-inbox-watch.txt"));
        assert!(
            !engine
                .fs()
                .files
                .contains_key("/work/inbox/.wf-inbox-watch.txt")
        );
    }
}
