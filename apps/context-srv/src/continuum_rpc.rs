// SPDX-License-Identifier: Apache-2.0
//! Dynamic `M112` `RBus` RPC handlers for Continuum `#358` (Desktop Objective View) and
//! `#253` (Opt-in Task Resume & Offline Project Switcher) inside `service:context-engine`.

mod schema;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_agent::{CallerAuthView, hex_encode_digest};
use rustic_continuum::fixture5::{DEFAULT_SEED, DEFAULT_WORKSPACE_SCOPE, FIXTURE5_SPACE_ID};
use rustic_continuum::impact::TraversalLimits;
use rustic_continuum::objective_ui::{
    ContinuumCliCommand, LiveFixtureSession, OBJECTIVE_UI_SCHEMA_VERSION, ObjectiveUiError,
    ObjectiveWorkspace, RebuildPreviewModel, WorkspaceViewMode, render_continuum_cli_command,
};
use rustic_continuum::promotion::{PromotionAuthority, PromotionOutcome};
use rustic_continuum::task_resume::{ProjectSwitcher, benchmark_resume_vs_reopen};
use rustic_rbus::{CallRequest, CallResponse, RBusError, Value};

pub use schema::continuum_action_descs;

use schema::{
    RpcErr, RpcResult, UNAVAIL, bv, default_restore_env, enc_obj, enc_preview, map, map_res,
    map_ui, opt_bool, opt_str, parse_hex32, req_str, res_out, sl, sv, uv,
};

/// Stateful Continuum `#358` + `#253` RPC runtime hosted inside `ContextServer`.
pub struct ContinuumRpcRuntime {
    pub workspace: ObjectiveWorkspace,
    pub switcher: ProjectSwitcher,
    session: Option<LiveFixtureSession>,
    seed: u64,
    next_plan_id: u64,
    next_approval_id: u64,
}

impl Clone for ContinuumRpcRuntime {
    fn clone(&self) -> Self {
        Self {
            workspace: self.workspace.clone(),
            switcher: self.switcher.clone(),
            session: None,
            seed: self.seed,
            next_plan_id: self.next_plan_id,
            next_approval_id: self.next_approval_id,
        }
    }
}

impl fmt::Debug for ContinuumRpcRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContinuumRpcRuntime")
            .field("seed", &self.seed)
            .field("initialized", &self.session.is_some())
            .finish()
    }
}

impl Default for ContinuumRpcRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ContinuumRpcRuntime {
    pub fn new() -> Self {
        Self {
            workspace: ObjectiveWorkspace::new(FIXTURE5_SPACE_ID),
            switcher: ProjectSwitcher::new(),
            session: None,
            seed: DEFAULT_SEED,
            next_plan_id: 1,
            next_approval_id: 1,
        }
    }

    /// Writes a live file into the active fixture workspace (for drift verification tests).
    pub fn write_live_fixture_file(
        &mut self,
        rel_path: &str,
        bytes: &[u8],
        tick: u64,
    ) -> Result<(), RBusError> {
        self.ensure_init().map_err(|_| RBusError::Io)?;
        self.session
            .as_mut()
            .ok_or(RBusError::Unavailable)?
            .write_live_file(rel_path, bytes, tick)
            .map_err(|_| RBusError::Io)
    }

    /// Dispatches one of the 8 `continuum_*` actions, returning `None` for unrelated actions.
    pub fn handle_action(
        &mut self,
        action: &str,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> Option<CallResponse> {
        let res = match action {
            "continuum_list" => self.exec_list(req, caller),
            "continuum_inspect" => self.exec_inspect(req, caller),
            "continuum_impact" => self.exec_impact(req, caller),
            "continuum_preview" => self.exec_preview(req, caller, tick),
            "continuum_compare" => self.exec_compare(caller),
            "continuum_discard" => self.exec_discard(caller),
            "continuum_apply" => self.exec_apply(req, caller, tick),
            "continuum_resume" => self.exec_resume(req, caller, tick),
            _ => return None,
        };
        Some(match res {
            Ok(payload) => CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 0,
            },
            Err((err, code)) => CallResponse {
                status: Err(err),
                new_version: None,
                payload: map(&[("error", sv(code))]),
                audit_seq: 0,
            },
        })
    }

    fn ensure_init(&mut self) -> Result<(), RpcErr> {
        if self.session.is_some() {
            return Ok(());
        }
        let sess = LiveFixtureSession::new(self.seed)
            .map_err(|_| (RBusError::Io, "continuum_init_failed"))?;
        sess.seed_default_ui(&mut self.workspace, &mut self.switcher);
        self.session = Some(sess);
        Ok(())
    }

    fn cli(
        &mut self,
        cmd: &ContinuumCliCommand,
        caller: &CallerAuthView,
        pv: Option<&RebuildPreviewModel>,
    ) -> String {
        let plan = self
            .session
            .as_ref()
            .and_then(|s| s.controller.active_plan());
        render_continuum_cli_command(cmd, &mut self.workspace, caller, plan, pv)
    }

    fn exec_list(&mut self, req: &CallRequest, caller: &CallerAuthView) -> RpcResult {
        self.ensure_init()?;
        if let Some(m) = opt_str(req, "view_mode") {
            let vm = match m {
                "process" => WorkspaceViewMode::Process,
                "objective" => WorkspaceViewMode::Objective,
                _ => return Err((RBusError::Invalid, "invalid_view_mode")),
            };
            self.workspace.set_view_mode(vm);
        }
        let inc = opt_bool(req, "include_redacted").unwrap_or(true);
        let objs: Vec<Value> = self
            .workspace
            .list_objectives(caller, inc)
            .iter()
            .map(enc_obj)
            .collect();
        let procs: Vec<Value> = self
            .workspace
            .list_processes(caller)
            .iter()
            .map(|p| {
                map(&[
                    ("pid", uv(p.pid)),
                    ("name", sv(&p.name)),
                    ("state", sv(&p.state)),
                    ("scope", sv(&p.scope)),
                ])
            })
            .collect();
        let cards: Vec<Value> = self
            .switcher
            .list_cards(caller)
            .iter()
            .map(|c| {
                map(&[
                    ("project_id", sv(&c.project_id)),
                    ("title", sv(&c.title)),
                    ("scope", sv(&c.scope)),
                    ("last_activity", sv(&c.last_activity)),
                    ("locked", bv(c.locked)),
                    ("dismissed", bv(c.dismissed)),
                    ("checkpoint_count", uv(c.checkpoint_count as u64)),
                    ("changes_since_leaving", sl(&c.changes_since_leaving)),
                    ("stale_evidence_flags", sl(&c.stale_evidence_flags)),
                    ("blockers", sl(&c.blockers)),
                ])
            })
            .collect();
        let cli = self.cli(&ContinuumCliCommand::List, caller, None);
        Ok(map(&[
            ("schema_version", sv(OBJECTIVE_UI_SCHEMA_VERSION)),
            ("view_mode", sv(self.workspace.view_mode.as_str())),
            ("space_id", sv(&caller.space_id)),
            ("objective_count", uv(objs.len() as u64)),
            ("objectives", Value::List(objs)),
            ("process_count", uv(procs.len() as u64)),
            ("processes", Value::List(procs)),
            ("resume_card_count", uv(cards.len() as u64)),
            ("resume_cards", Value::List(cards)),
            ("rendered_cli", sv(&cli)),
        ]))
    }

    fn exec_inspect(&mut self, req: &CallRequest, caller: &CallerAuthView) -> RpcResult {
        self.ensure_init()?;
        let oid = opt_str(req, "objective_id").unwrap_or("intent_001");
        let obj = self
            .workspace
            .inspect_objective(oid, caller)
            .map_err(map_ui)?;
        let q = opt_str(req, "query").unwrap_or("");
        let tl: Vec<Value> = self
            .workspace
            .search_timeline(opt_str(req, "project_id"), q, caller, true)
            .iter()
            .map(|t| {
                map(&[
                    ("index", uv(t.index as u64)),
                    ("entry_id", sv(&t.entry_id)),
                    ("seq", uv(t.seq)),
                    ("actor", sv(&t.actor)),
                    ("action_kind", sv(&t.action_kind)),
                    ("evidence_label", sv(t.evidence_label.tag())),
                    ("affected_paths", sl(&t.affected_paths)),
                    ("explanation", sv(&t.explanation)),
                    ("redacted", bv(t.redacted)),
                ])
            })
            .collect();
        let cli = self.cli(
            &ContinuumCliCommand::Inspect {
                objective_id: oid.into(),
            },
            caller,
            None,
        );
        Ok(map(&[
            ("objective", enc_obj(&obj)),
            ("timeline_count", uv(tl.len() as u64)),
            ("timeline", Value::List(tl)),
            ("rendered_cli", sv(&cli)),
        ]))
    }

    fn exec_impact(&mut self, req: &CallRequest, caller: &CallerAuthView) -> RpcResult {
        self.ensure_init()?;
        let target = req_str(req, "target_op_id")?;
        let scope = opt_str(req, "scope").unwrap_or(DEFAULT_WORKSPACE_SCOPE);
        let pid = self.next_plan_id;
        self.next_plan_id += 1;
        let sess = self.session.as_ref().ok_or(UNAVAIL)?;
        let plan = sess
            .graph
            .plan_recovery(pid, &[target], caller, &TraversalLimits::new(scope))
            .map_err(|e| map_ui(ObjectiveUiError::Impact(e)))?;
        let rows: Vec<Value> = self
            .workspace
            .dependency_rows(&plan, caller)
            .iter()
            .map(|r| {
                map(&[
                    ("index", uv(r.index as u64)),
                    ("op_id", sv(&r.op_id)),
                    ("classification", sv(r.classification.as_str())),
                    ("evidence_label", sv(r.evidence_label.tag())),
                    ("paths", sl(&r.paths)),
                    ("explanation", sv(&r.explanation)),
                    ("redacted", bv(r.redacted)),
                ])
            })
            .collect();
        let cmd = ContinuumCliCommand::Impact {
            target_op_id: target.into(),
        };
        let cli =
            render_continuum_cli_command(&cmd, &mut self.workspace, caller, Some(&plan), None);
        Ok(map(&[
            ("plan_id", uv(plan.plan_id)),
            ("plan_digest", sv(&hex_encode_digest(&plan.plan_digest))),
            ("complete", bv(plan.complete)),
            ("truncated", bv(plan.truncated)),
            ("auto_promotable", bv(plan.auto_promotable)),
            ("live_writes", uv(0)),
            ("dependency_count", uv(rows.len() as u64)),
            ("dependencies", Value::List(rows)),
            ("rendered_cli", sv(&cli)),
        ]))
    }

    fn exec_preview(&mut self, req: &CallRequest, caller: &CallerAuthView, tick: u64) -> RpcResult {
        self.ensure_init()?;
        let target = req_str(req, "target_op_id")?;
        let scope = opt_str(req, "scope").unwrap_or(DEFAULT_WORKSPACE_SCOPE);
        let pid = self.next_plan_id;
        self.next_plan_id += 1;
        let sess = self.session.as_mut().ok_or(UNAVAIL)?;
        let pv = sess
            .preview_target(pid, target, caller, scope, tick.max(1_000))
            .map_err(map_ui)?
            .clone();
        let cli = self.cli(
            &ContinuumCliCommand::Preview {
                target_op_id: target.into(),
            },
            caller,
            Some(&pv),
        );
        Ok(enc_preview(&pv, &cli))
    }

    fn exec_compare(&mut self, caller: &CallerAuthView) -> RpcResult {
        self.ensure_init()?;
        let sess = self.session.as_mut().ok_or(UNAVAIL)?;
        let drifted = sess.check_drift().map_err(map_ui)?;
        let pv = sess
            .controller
            .active_preview()
            .ok_or((RBusError::NotFound, "no_active_preview"))?
            .clone();
        let cli = self.cli(&ContinuumCliCommand::Compare, caller, Some(&pv));
        Ok(map(&[
            ("plan_id", uv(pv.plan_id)),
            ("phase", sv(pv.phase.as_str())),
            ("stale", bv(drifted || pv.stale)),
            ("stale_reason", sv(pv.stale_reason.as_deref().unwrap_or(""))),
            ("live_smoke_passed", bv(pv.live_test_result.passed)),
            (
                "candidate_smoke_passed",
                bv(pv.candidate_test_result.passed),
            ),
            ("live_writes", uv(pv.live_writes_during_preview)),
            (
                "approval_digest",
                sv(&hex_encode_digest(&pv.approval_digest)),
            ),
            ("rendered_cli", sv(&cli)),
        ]))
    }

    fn exec_discard(&mut self, caller: &CallerAuthView) -> RpcResult {
        self.ensure_init()?;
        let sess = self.session.as_mut().ok_or(UNAVAIL)?;
        let bid = sess.discard().map_err(map_ui)?;
        let pv = sess.controller.active_preview().cloned();
        let cli = self.cli(&ContinuumCliCommand::Discard, caller, pv.as_ref());
        Ok(map(&[
            ("discarded", bv(true)),
            ("branch_id", uv(bid)),
            ("phase", sv("discarded")),
            ("live_writes", uv(0)),
            ("rendered_cli", sv(&cli)),
        ]))
    }

    fn exec_apply(&mut self, req: &CallRequest, caller: &CallerAuthView, tick: u64) -> RpcResult {
        self.ensure_init()?;
        if !req.confirmed {
            return Err((RBusError::Denied, "hardware_confirmation_required"));
        }
        let dig = parse_hex32(req_str(req, "approval_digest")?)
            .ok_or((RBusError::Invalid, "invalid_approval_digest"))?;
        let key = req_str(req, "idempotency_key")?;
        let aid = self.next_approval_id;
        self.next_approval_id += 1;
        let auth = PromotionAuthority::hardware_confirmed(caller.clone());
        let sess = self.session.as_mut().ok_or(UNAVAIL)?;
        let now = tick.max(2_000);
        let out = sess
            .apply(&auth, dig, aid, 1, key, now, now + 10_000)
            .map_err(map_ui)?;
        let smoke_ok = sess.live_smoke_passed().unwrap_or(false);
        let pv = sess.controller.active_preview().cloned();
        let cli = self.cli(&ContinuumCliCommand::Apply, caller, pv.as_ref());
        match out {
            PromotionOutcome::Committed {
                tx_id,
                correction_op_id,
                merge_generation,
                revertible_paths,
                replayed_idempotently,
                ..
            } => Ok(map(&[
                ("applied", bv(true)),
                ("phase", sv("applied")),
                ("tx_id", uv(tx_id)),
                ("correction_op_id", uv(correction_op_id)),
                ("merge_generation", uv(merge_generation)),
                ("replayed_idempotently", bv(replayed_idempotently)),
                ("revertible_paths", sl(&revertible_paths)),
                ("live_smoke_passed", bv(smoke_ok)),
                ("rendered_cli", sv(&cli)),
            ])),
            _ => Err((RBusError::Conflict, "promotion_not_committed")),
        }
    }

    fn exec_resume(&mut self, req: &CallRequest, caller: &CallerAuthView, tick: u64) -> RpcResult {
        self.ensure_init()?;
        let mode = opt_str(req, "mode").unwrap_or("list");
        let proj = opt_str(req, "project_id").unwrap_or("proj_fixture5");
        let tgt = opt_str(req, "target");
        match mode {
            "list" => Ok(res_out(
                "list",
                &[(
                    "card_count",
                    uv(self.switcher.list_cards(caller).len() as u64),
                )],
            )),
            "review" => {
                let r = self
                    .switcher
                    .review_project(proj, caller)
                    .map_err(map_res)?;
                Ok(res_out(
                    "review",
                    &[
                        ("project_id", sv(&r.project_id)),
                        ("last_activity", sv(&r.last_activity)),
                        ("locked", bv(r.locked)),
                        ("document_paths", sl(&r.document_paths)),
                        ("inert_terminal_count", uv(r.inert_terminal_count as u64)),
                    ],
                ))
            }
            "resume" | "benchmark" => self.exec_resume_staged(mode, proj, caller),
            "dismiss" => {
                self.switcher
                    .dismiss_project(proj, caller)
                    .map_err(map_res)?;
                Ok(res_out(
                    "dismiss",
                    &[("project_id", sv(proj)), ("dismissed", bv(true))],
                ))
            }
            "opt_out_app" => {
                let r = self
                    .switcher
                    .opt_out_app(tgt.unwrap_or("rustic-editor"))
                    .map_err(map_res)?;
                Ok(res_out(
                    "opt_out_app",
                    &[
                        ("target", sv(&r.target)),
                        ("deleted_checkpoints", uv(r.deleted_checkpoints as u64)),
                        ("excluded_future_capture", bv(true)),
                    ],
                ))
            }
            "opt_out_project" => {
                let r = self
                    .switcher
                    .opt_out_project(tgt.unwrap_or(proj))
                    .map_err(map_res)?;
                Ok(res_out(
                    "opt_out_project",
                    &[
                        ("target", sv(&r.target)),
                        ("deleted_checkpoints", uv(r.deleted_checkpoints as u64)),
                        ("excluded_future_capture", bv(true)),
                    ],
                ))
            }
            "handoff" => {
                let h = opt_bool(req, "human_requested").unwrap_or(false);
                let pkt = self
                    .switcher
                    .request_scoped_handoff(
                        proj,
                        tgt.unwrap_or("worker_review"),
                        &[],
                        caller,
                        h,
                        tick,
                    )
                    .map_err(map_res)?;
                Ok(res_out(
                    "handoff",
                    &[
                        ("project_id", sv(&pkt.project_id)),
                        ("target_worker", sv(&pkt.target_worker)),
                        ("summary", sv(&pkt.summary)),
                        ("requires_fresh_authorization", bv(true)),
                    ],
                ))
            }
            "pause_objective" => {
                let o = self
                    .workspace
                    .pause(tgt.unwrap_or("intent_001"), "paused via rpc", caller)
                    .map_err(map_ui)?;
                Ok(map(&[
                    ("mode", sv("pause_objective")),
                    ("objective_id", sv(&o.objective_id)),
                    ("status", sv(o.status.as_str())),
                ]))
            }
            "stop_objective" => {
                let r = self
                    .workspace
                    .stop(tgt.unwrap_or("intent_001"), "stopped via rpc", caller)
                    .map_err(map_ui)?;
                Ok(map(&[
                    ("mode", sv("stop_objective")),
                    ("objective_id", sv(&r.stopped_objective_id)),
                    ("revoked_worker_leases", uv(r.revoked_worker_leases as u64)),
                    ("explanation", sv(&r.explanation)),
                ]))
            }
            _ => Err((RBusError::Invalid, "invalid_resume_mode")),
        }
    }

    fn exec_resume_staged(&mut self, mode: &str, proj: &str, caller: &CallerAuthView) -> RpcResult {
        let env = default_restore_env();
        let plan = self
            .session
            .as_ref()
            .ok_or(UNAVAIL)?
            .plan_task_restore(&self.switcher, proj, caller, &env)
            .map_err(map_res)?;
        let b = benchmark_resume_vs_reopen(proj, &plan);
        if mode == "benchmark" {
            return Ok(res_out(
                "benchmark",
                &[
                    ("project_id", sv(&b.project_id)),
                    ("reopen_apps_only_ms", uv(b.reopen_apps_only_ms)),
                    ("task_resume_ms", uv(b.task_resume_ms)),
                    ("time_saved_ms", uv(b.time_saved_ms)),
                    ("speedup_pct", uv(b.speedup_pct)),
                ],
            ));
        }
        let ex = self
            .switcher
            .execute_staged_restore(&plan)
            .map_err(map_res)?;
        Ok(res_out(
            "resume",
            &[
                ("project_id", sv(&ex.project_id)),
                ("partial_restore", bv(ex.partial_restore)),
                ("opened_windows", uv(ex.newly_opened_windows.len() as u64)),
                (
                    "skipped_duplicate_windows",
                    uv(ex.skipped_duplicate_windows.len() as u64),
                ),
                ("restored_docs", uv(ex.newly_restored_docs.len() as u64)),
                ("conflict_count", uv(ex.conflict_previews.len() as u64)),
                (
                    "all_windows_keyboard_reachable",
                    bv(plan.all_windows_keyboard_reachable),
                ),
                (
                    "inert_terminal_lines",
                    uv(ex.inert_terminal_lines_displayed as u64),
                ),
                ("time_saved_ms", uv(b.time_saved_ms)),
            ],
        ))
    }
}
