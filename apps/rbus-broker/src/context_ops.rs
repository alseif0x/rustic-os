// SPDX-License-Identifier: Apache-2.0
//! First-party `context` `RBus` service handlers (`context.snapshot`, `context.changes_since`)
//! and in-memory commit-point instrumentation (`ADR-0002`, `ADR-0005`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{
    ContextEventKind, FILE_CONTEXT_KINDS_MASK, MAX_DELTA_PAGE_LIMIT, MAX_SNAPSHOT_ENTRIES,
    SnapshotObject, compute_object_ref, is_vault_context_path, path_within_scope,
};
use rustic_rbus::{CallRequest, RBusError, Value, normalize_workspace_path};
use rustic_sdk::vfs::Change;

use crate::context_schema::{
    collect_snapshot_files, encode_changes_outcome, encode_snapshot, file_ctx_event,
    merge_change_ctx_event, mission_ctx_event, parse_kinds_mask, parse_u64_opt, receipt_ctx_event,
};
pub(crate) use crate::context_schema::{
    derive_context_boot_salt, extract_context_scope, register_context_schema,
};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, require_str_arg,
};
use crate::mission::MissionRecord;

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn record_context_file_write(
        &mut self,
        actor_pid: u64,
        path: &str,
        created: bool,
        version: u64,
        bytes: u64,
        tick: u64,
    ) {
        if self.trust_center.suppress_context_deltas() {
            return;
        }
        let kind = if created {
            ContextEventKind::FileCreate
        } else {
            ContextEventKind::FileEdit
        };
        let sum = format!("{} bytes={bytes} v={version}", kind.as_str());
        self.context_log.record(file_ctx_event(
            tick, kind, path, None, version, actor_pid, sum,
        ));
    }

    pub(crate) fn record_context_file_move(
        &mut self,
        actor_pid: u64,
        old_path: &str,
        new_path: &str,
        version: u64,
        tick: u64,
    ) {
        if self.trust_center.suppress_context_deltas() {
            return;
        }
        let sum = format!("file_move v={version}");
        self.context_log.record(file_ctx_event(
            tick,
            ContextEventKind::FileMove,
            new_path,
            Some(old_path),
            version,
            actor_pid,
            sum,
        ));
    }

    pub(crate) fn record_context_file_delete(
        &mut self,
        actor_pid: u64,
        path: &str,
        version: u64,
        tick: u64,
    ) {
        if self.trust_center.suppress_context_deltas() {
            return;
        }
        let sum = format!("file_delete prev_v={version}");
        self.context_log.record(file_ctx_event(
            tick,
            ContextEventKind::FileDelete,
            path,
            None,
            version,
            actor_pid,
            sum,
        ));
    }

    pub(crate) fn record_context_mission_status(
        &mut self,
        mission: &MissionRecord,
        state_label: &str,
        actor_pid: u64,
        version: u64,
        tick: u64,
    ) {
        if self.trust_center.suppress_context_deltas() {
            return;
        }
        self.context_log.record(mission_ctx_event(
            mission,
            state_label,
            actor_pid,
            version,
            tick,
        ));
    }

    pub(crate) fn record_context_merge_changes(
        &mut self,
        actor_pid: u64,
        mission_id: u64,
        changes: &[Change],
        tick: u64,
    ) {
        if self.trust_center.suppress_context_deltas() {
            return;
        }
        for chg in changes {
            self.context_log
                .record(merge_change_ctx_event(actor_pid, mission_id, chg, tick));
        }
    }

    pub(crate) fn record_context_test_receipt(&mut self, run_id: u64, tick: u64) {
        if self.trust_center.suppress_context_deltas() {
            return;
        }
        if let Some(rec) = self.runs.get(run_id).cloned() {
            self.context_log.record(receipt_ctx_event(&rec, tick));
        }
    }

    pub(crate) fn exec_context_snapshot(
        &mut self,
        caller: CallerContext,
        raw_scope: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm_scope = normalize_workspace_path(raw_scope).map_err(ExecFailure::from_err)?;
        if is_vault_context_path(&norm_scope) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "vault_context_forbidden",
            ));
        }
        let kinds_mask = parse_kinds_mask(req)?;
        let limit =
            parse_u64_opt(req, "limit", MAX_SNAPSHOT_ENTRIES)?.clamp(1, MAX_SNAPSHOT_ENTRIES);
        let offset = parse_u64_opt(req, "offset", 0)?;

        let mut objects = Vec::new();
        if (kinds_mask & FILE_CONTEXT_KINDS_MASK) != 0 {
            collect_snapshot_files(&mut self.fs, &norm_scope, &mut objects);
        }
        if (kinds_mask & ContextEventKind::MissionStatus.bit()) != 0 {
            for m in self.missions.all() {
                if self.caller_owns_mission(caller, m) && path_within_scope(&m.scope, &norm_scope) {
                    objects.push(SnapshotObject {
                        object_ref: compute_object_ref(&format!("mission:{}", m.id)),
                        kind: String::from("mission"),
                        path: m.scope.clone(),
                        version: m.steps_used,
                        size: 0,
                        summary: format!("mission:{} state={}", m.id, m.state.as_str()),
                    });
                }
            }
        }
        if (kinds_mask & ContextEventKind::TestReceipt.bit()) != 0 {
            let sid = self.active_agent_session_id(caller.subject);
            for r in self
                .runs
                .list_for_caller(None, caller.subject, sid, caller.is_admin)
            {
                if r.state.is_terminal() && path_within_scope(&r.mission_scope, &norm_scope) {
                    objects.push(SnapshotObject {
                        object_ref: compute_object_ref(&format!("receipt:run:{}", r.id)),
                        kind: String::from("test_receipt"),
                        path: r.mission_scope.clone(),
                        version: r.id,
                        size: r.output.len() as u64,
                        summary: format!("run:{} state={}", r.id, r.state.as_str()),
                    });
                }
            }
        }
        let snap = self.context_log.snapshot_scope_page(
            caller.subject.pid,
            &norm_scope,
            kinds_mask,
            &objects,
            offset,
            limit,
        );
        Ok((None, encode_snapshot(snap), norm_scope))
    }

    pub(crate) fn exec_context_changes_since(
        &mut self,
        caller: CallerContext,
        raw_scope: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm_scope = normalize_workspace_path(raw_scope).map_err(ExecFailure::from_err)?;
        if is_vault_context_path(&norm_scope) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "vault_context_forbidden",
            ));
        }
        let cursor = require_str_arg(req, "cursor")?;
        let kinds_mask = parse_kinds_mask(req)?;
        let limit =
            parse_u64_opt(req, "limit", MAX_DELTA_PAGE_LIMIT)?.clamp(1, MAX_DELTA_PAGE_LIMIT);
        let coalesce = match req.arg("coalesce") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_coalesce",
                ));
            }
        };
        let outcome = self.context_log.changes_since(
            caller.subject.pid,
            cursor,
            &norm_scope,
            kinds_mask,
            limit,
            coalesce,
        );
        Ok((
            None,
            encode_changes_outcome(&norm_scope, kinds_mask, coalesce, outcome),
            norm_scope,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context_schema::kv;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use alloc::vec;
    use rustic_rbus::{
        ActionMask, AutonomyMode, CallResponse, ConfirmationPolicy, GrantId, GrantIssuePayload,
        ResourceScope, SubjectId,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 41),
        is_admin: false,
    };
    fn s(v: &str) -> Value {
        Value::Str(String::from(v))
    }

    fn call(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        target: (&str, &str, &str),
        args: Vec<(String, Value)>,
        exp: Option<u64>,
        tick: u64,
    ) -> CallResponse {
        let (svc, act, res) = target;
        let r = CallRequest {
            service: String::from(svc),
            action: String::from(act),
            resource: String::from(res),
            args,
            expected_version: exp,
            idempotency_key: None,
            confirmed: false,
        };
        eng.handle_call(who, &r, tick)
    }

    fn grant(eng: &mut BrokerEngine<MockFs>, scope: ResourceScope, actions: ActionMask) -> GrantId {
        let p = GrantIssuePayload {
            subject: AGENT.subject,
            scope,
            actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(50_000),
            snapshot_name: None,
        };
        eng.handle_grant_issue(ADMIN, p, 1).unwrap().0
    }

    fn snap(eng: &mut BrokerEngine<MockFs>, who: CallerContext, p: &str, t: u64) -> CallResponse {
        call(
            eng,
            who,
            ("context", "snapshot", p),
            vec![kv("path", s(p))],
            None,
            t,
        )
    }

    fn delta(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        p: &str,
        cur: &str,
        t: u64,
    ) -> CallResponse {
        let a = vec![kv("path", s(p)), kv("cursor", s(cur))];
        call(eng, who, ("context", "changes_since", p), a, None, t)
    }

    fn write(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        p: &str,
        body: &str,
        exp: Option<u64>,
        t: u64,
    ) -> CallResponse {
        let a = vec![kv("path", s(p)), kv("content", s(body))];
        call(eng, who, ("vfs", "write", p), a, exp, t)
    }

    #[test]
    fn broker_context_deltas_enforce_scope_vault_revocation_and_stale_edit() {
        let mut fs = MockFs::new();
        fs.seed_file("/work/app/main.rs", b"fn main() {}\n");
        fs.seed_file("/work/other/private.txt", b"other\n");
        fs.mkdir("/vault").unwrap();
        let mut eng = BrokerEngine::new(fs);

        let ws = ResourceScope::workspace("/work/app").unwrap();
        let ws_g = grant(
            &mut eng,
            ws,
            ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
        );
        let ms = ResourceScope::service("mission").unwrap();
        grant(&mut eng, ms, ActionMask::READ | ActionMask::SNAPSHOT);
        let rs = ResourceScope::service("run").unwrap();
        grant(&mut eng, rs, ActionMask::READ | ActionMask::EXEC);

        assert_eq!(
            snap(&mut eng, AGENT, "/vault", 5).status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            snap(&mut eng, ADMIN, "/vault", 5).status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            snap(&mut eng, AGENT, "/work/other", 6).status,
            Err(RBusError::Denied)
        );

        let sn = snap(&mut eng, AGENT, "/work/app", 10);
        assert_eq!(sn.status, Ok(()));
        assert_eq!(sn.payload.get("count").and_then(Value::as_u64), Some(1));
        let cur = String::from(sn.payload.get("cursor").and_then(Value::as_str).unwrap());

        assert_eq!(
            write(&mut eng, ADMIN, "/work/app/main.rs", "human\n", None, 12).status,
            Ok(())
        );
        assert_eq!(
            write(&mut eng, ADMIN, "/vault/secret.txt", "secret", None, 13).status,
            Ok(())
        );
        assert_eq!(
            write(&mut eng, ADMIN, "/work/other/private.txt", "o2", None, 14).status,
            Ok(())
        );

        let ma = vec![kv("name", s("ci")), kv("scope", s("/work/app"))];
        let m_r = call(
            &mut eng,
            AGENT,
            ("mission", "open", "/work/app"),
            ma,
            None,
            15,
        );
        let mid = m_r
            .payload
            .get("mission_id")
            .and_then(Value::as_u64)
            .unwrap();
        let ra = vec![
            kv("mission_id", Value::U64(mid)),
            kv("kind", s("js")),
            kv("entry", s("main.rs")),
        ];
        let r_r = call(
            &mut eng,
            AGENT,
            ("run", "start", "service:run"),
            ra,
            None,
            16,
        );
        let rid = r_r.payload.get("run_id").and_then(Value::as_u64).unwrap();
        let rc = vec![
            kv("run_id", Value::U64(rid)),
            kv("state", s("completed")),
            kv("exit_code", Value::U64(0)),
        ];
        assert_eq!(
            call(
                &mut eng,
                ADMIN,
                ("run", "complete", "service:run"),
                rc,
                None,
                17
            )
            .status,
            Ok(())
        );

        let stale = write(&mut eng, AGENT, "/work/app/main.rs", "stale", Some(1), 18);
        assert_eq!(stale.status, Err(RBusError::Conflict));
        assert_eq!(eng.fs().files.get("/work/app/main.rs").unwrap(), b"human\n");

        let dl = delta(&mut eng, AGENT, "/work/app", &cur, 19);
        assert_eq!(dl.status, Ok(()));
        let evs = dl.payload.get("events").and_then(Value::as_list).unwrap();
        assert_eq!(evs.len(), 3);
        for ev in evs {
            let p = ev.get("path").and_then(Value::as_str).unwrap();
            assert!(!p.contains("/vault") && !p.contains("/work/other"));
        }
        let ver = evs[0].get("version").and_then(Value::as_u64).unwrap();
        assert_eq!(
            evs[0].get("kind").and_then(Value::as_str),
            Some("file_edit")
        );
        assert_eq!(ver, 2);
        assert_eq!(
            evs[2].get("kind").and_then(Value::as_str),
            Some("test_receipt")
        );
        assert_eq!(
            evs[2].get("diagnostics_ref").and_then(Value::as_str),
            Some("run:1")
        );

        let ok = write(
            &mut eng,
            AGENT,
            "/work/app/main.rs",
            "converged\n",
            Some(ver),
            20,
        );
        assert_eq!((ok.status, ok.new_version), (Ok(()), Some(3)));

        let bad = delta(&mut eng, AGENT, "/work/app", "ctxv1.deadbeef.0000", 21);
        assert_eq!(
            bad.payload.get("resync_required").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            bad.payload.get("reason").and_then(Value::as_str),
            Some("cursor_malformed")
        );

        let next_cur = String::from(
            dl.payload
                .get("next_cursor")
                .and_then(Value::as_str)
                .unwrap(),
        );
        eng.handle_grant_revoke(ADMIN, ws_g, 22).unwrap();
        let rev = delta(&mut eng, AGENT, "/work/app", &next_cur, 23);
        assert_eq!(
            (rev.status, rev.payload),
            (Err(RBusError::Revoked), Value::Null)
        );
    }
}
