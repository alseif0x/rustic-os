// SPDX-License-Identifier: Apache-2.0
//! Wave 1 / M117 Trust Center & Privacy Radar broker operations (`#321`, `#265`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{AgentSessionState, RunState, ms_to_ticks};
use rustic_rbus::{AuditMeta, AuditOutcome, CallRequest, RBusError, SubjectId, Value};

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
};
pub use crate::trust_center_schema::{
    NetworkIsolationScope, NetworkIsolationState, PrivateModeState,
};
pub(crate) use crate::trust_center_schema::{
    TrustCenterState, agent_stop_all_action_desc, net_isolation_action_descs,
    register_sys_trust_actions,
};
use crate::trust_center_schema::{
    classify_resource_class, encode_isolate_active_payload, encode_isolate_inactive_payload,
    encode_isolate_restore_payload, encode_privacy_radar_payload, encode_private_mode_payload,
    encode_radar_event, encode_stop_all_payload, in_flight_run_effect, in_flight_stream_effect,
    is_local_destination, parse_net_isolate_args, parse_privacy_radar_args,
    parse_private_mode_args, sanitize_policy_token, sv,
};

pub const MIN_NET_ISOLATION_TTL_MS: u64 = 1_000;
pub const MAX_NET_ISOLATION_TTL_MS: u64 = 86_400_000;
pub const DEFAULT_PRIVACY_RADAR_LIMIT: usize = 32;
pub const MAX_PRIVACY_RADAR_LIMIT: usize = 64;

impl<F: BrokerFs> BrokerEngine<F> {
    /// Records dropped privacy-radar telemetry events for honest `dropped_since_last` reporting.
    pub fn record_privacy_radar_dropped(&mut self, count: u64) {
        let cur = self.trust_center.radar_dropped_pending;
        self.trust_center.radar_dropped_pending = cur.saturating_add(count);
    }

    pub(crate) fn on_session_lock_trust_center(&mut self) {
        if self.trust_center.private_mode.enabled {
            self.index.clear();
            self.context_log.invalidate_for_rollback();
        }
        self.trust_center.on_session_lock();
        self.contracts.reset_on_lock();
    }

    pub(crate) fn is_agent_subject(&self, subject: SubjectId) -> bool {
        self.agent_sessions.live_for_subject(subject).is_some()
            || self
                .agent_sessions
                .all()
                .iter()
                .any(|s| s.subject == subject)
            || self.runs.active_run_for_pid(subject.pid).is_some()
    }

    /// Enforces active timed network isolation (auto-expiring once `tick >= expires_tick`).
    pub(crate) fn check_network_isolation(
        &mut self,
        caller: CallerContext,
        host: &str,
        forced_ip: Option<&str>,
        tick: u64,
    ) -> Result<(), ExecFailure> {
        let _ = self.trust_center.expire_isolation_if_due(tick);
        let Some(ref iso) = self.trust_center.net_isolation else {
            return Ok(());
        };
        let covered = match iso.scope {
            NetworkIsolationScope::All => true,
            NetworkIsolationScope::Agents => {
                !caller.is_admin && self.is_agent_subject(caller.subject)
            }
            NetworkIsolationScope::NonLocal => !is_local_destination(host, forced_ip),
        };
        if covered {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "network_isolated",
            ));
        }
        Ok(())
    }

    pub(crate) fn exec_agent_stop_all(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let reason = optional_str_arg(req, "reason")?.unwrap_or("emergency_stop_all");
        self.audit_chain.flush_anchor(&mut self.fs);

        let live: Vec<(u64, SubjectId, Vec<u64>)> = self
            .agent_sessions
            .all()
            .iter()
            .filter(|s| s.state.is_live())
            .map(|s| (s.id, s.subject, s.active_run_ids.clone()))
            .collect();
        let mut subjects: BTreeSet<SubjectId> = self
            .agent_sessions
            .all()
            .iter()
            .map(|s| s.subject)
            .collect();
        let mut stopped_ids = Vec::with_capacity(live.len());
        let (mut stopping, mut revoked, mut suspended, mut cancelled_runs) = (0, 0, 0, 0);
        let mut handled: BTreeSet<u64> = BTreeSet::new();
        let mut effects: Vec<Value> = Vec::new();

        for (sid, subject, mut sruns) in live {
            subjects.insert(subject);
            for rid in self.runs.active_run_ids_for_session(sid) {
                if !sruns.contains(&rid) {
                    sruns.push(rid);
                }
            }
            for &rid in &sruns {
                handled.insert(rid);
                match self.runs.get(rid).cloned() {
                    Some(rec) if rec.state == RunState::Running => {
                        cancelled_runs += 1;
                        if let Some(wp) = rec.worker_pid {
                            let ws = SubjectId::new(rec.owner.boot_gen, wp);
                            revoked += self.authority.revoke_subject(ws, tick) as u64;
                        }
                        effects.push(in_flight_run_effect(
                            rec.id,
                            Some(sid),
                            rec.mission_id,
                            rec.worker_pid,
                            &rec.entry,
                        ));
                    }
                    Some(rec) if rec.state == RunState::Queued => cancelled_runs += 1,
                    Some(_) => {}
                    None => {
                        effects.push(in_flight_run_effect(rid, Some(sid), 0, None, "untracked"))
                    }
                }
            }
            let _ = self.agent_sessions.begin_stop(sid, &sruns, tick);
            revoked += self.authority.revoke_subject(subject, tick) as u64;
            self.app_firewall.clear_session_egress(sid);
            self.workflows.forget_owner(subject);
            for rid in self.runs.request_kill_for_session(sid, tick) {
                let _ = self.agent_sessions.confirm_run_stopped(sid, rid, tick);
                self.agent_sessions.finish_run(sid, rid);
            }
            suspended += self.suspend_session_missions(sid, reason, tick);
            if let Ok(u) = self.agent_sessions.record_stop_fenced(sid, tick)
                && u.state == AgentSessionState::Stopping
            {
                stopping += 1;
            }
            stopped_ids.push(sid);
        }

        let orphans: Vec<(u64, SubjectId, RunState, u64, Option<u64>, String)> = self
            .runs
            .list_for_caller(None, caller.subject, None, true)
            .into_iter()
            .filter(|r| r.state.is_active() && !handled.contains(&r.id))
            .filter(|r| !self.admin_pids.contains(&r.owner.pid))
            .map(|r| {
                (
                    r.id,
                    r.owner,
                    r.state,
                    r.mission_id,
                    r.worker_pid,
                    r.entry.clone(),
                )
            })
            .collect();
        for (rid, owner, st, mid, wp, entry) in orphans {
            subjects.insert(owner);
            let _ = self
                .runs
                .request_cancel(rid, caller.subject, None, true, tick);
            cancelled_runs += 1;
            if let Some(pid) = wp {
                let ws = SubjectId::new(owner.boot_gen, pid);
                revoked += self.authority.revoke_subject(ws, tick) as u64;
            }
            if st == RunState::Running {
                effects.push(in_flight_run_effect(rid, None, mid, wp, &entry));
            }
        }
        for subj in &subjects {
            revoked += self.authority.revoke_subject(*subj, tick) as u64;
        }
        let mut cancelled_approvals = 0u64;
        for rec in &mut self.approvals {
            if rec.exact.status.is_active() {
                rec.close();
                cancelled_approvals += 1;
            }
        }
        if let Some(pending) = self.pending_pairing.take()
            && let Some(ui) = self.ui.as_deref_mut()
        {
            let _ = ui.trusted_prompt_dismiss(pending.prompt_id);
        }
        let streams: Vec<(u64, SubjectId)> = self
            .net_stream_owners
            .iter()
            .filter(|(_, s)| subjects.contains(s))
            .map(|(&id, &s)| (id, s))
            .collect();
        for (sid, subj) in streams {
            self.net_stream_owners.remove(&sid);
            effects.push(in_flight_stream_effect(sid, subj.pid));
        }

        self.trust_center.stop_all_count = self.trust_center.stop_all_count.saturating_add(1);
        self.trust_center.last_stop_all_tick = Some(tick);
        let _ = self.contracts.cancel_all_active(reason, tick);
        let tok = sanitize_policy_token(reason);
        let detail = format!(
            "priority=high reason={tok} stopped={} revoked={} approvals={} runs={} effects={}",
            stopped_ids.len(),
            revoked,
            cancelled_approvals,
            cancelled_runs,
            effects.len()
        );
        let meta = AuditMeta {
            resource_class: String::from("agent"),
            ..AuditMeta::default()
        };
        let _ = self.record_audit_with_meta(
            tick,
            caller.subject,
            None,
            "agent",
            "stop_all_enforced",
            "service:agent",
            AuditOutcome::Allowed,
            &detail,
            meta,
        );
        self.audit_chain.flush_anchor(&mut self.fs);

        let payload = encode_stop_all_payload(
            stopped_ids,
            stopping,
            revoked,
            cancelled_approvals,
            cancelled_runs,
            suspended,
            reason,
            effects,
        );
        Ok((None, payload, String::from("service:agent")))
    }

    pub(crate) fn exec_net_isolate(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let (scope, ttl_ms, reason) = parse_net_isolate_args(req)?;
        let expires_tick = tick.saturating_add(ms_to_ticks(ttl_ms));
        let streams = match scope {
            NetworkIsolationScope::All => {
                let n = self.net_stream_owners.len() as u64;
                self.net_stream_owners.clear();
                n
            }
            NetworkIsolationScope::Agents => {
                let ids: Vec<u64> = self
                    .net_stream_owners
                    .iter()
                    .filter(|(_, s)| self.is_agent_subject(**s))
                    .map(|(&id, _)| id)
                    .collect();
                for id in &ids {
                    self.net_stream_owners.remove(id);
                }
                ids.len() as u64
            }
            NetworkIsolationScope::NonLocal => 0,
        };
        let iso = NetworkIsolationState {
            scope,
            started_tick: tick,
            expires_tick,
            ttl_ms,
            reason: String::from(reason),
        };
        let payload = encode_isolate_active_payload(&iso, tick, Some(streams));
        self.trust_center.net_isolation = Some(iso);
        Ok((None, payload, String::from("service:net")))
    }

    pub(crate) fn exec_net_isolate_restore(
        &mut self,
        caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let prev = self.trust_center.net_isolation.take();
        let was_active = prev.as_ref().is_some_and(|p| tick < p.expires_tick);
        let prev_scope = prev.map_or(Value::Null, |p| sv(p.scope.as_str()));
        let payload = encode_isolate_restore_payload(was_active, prev_scope, tick);
        Ok((None, payload, String::from("service:net")))
    }

    pub(crate) fn exec_net_isolate_status(
        &mut self,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let auto_expired = self.trust_center.expire_isolation_if_due(tick);
        let payload = match &self.trust_center.net_isolation {
            Some(iso) => encode_isolate_active_payload(iso, tick, None),
            None => encode_isolate_inactive_payload(auto_expired),
        };
        Ok((None, payload, String::from("service:net")))
    }

    pub(crate) fn exec_sys_private_mode(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let args = parse_private_mode_args(req)?;
        let (en, idx, ctx) = (
            args.enabled,
            args.suppress_optional_index,
            args.suppress_context_deltas,
        );
        if en.is_some() || idx.is_some() || ctx.is_some() {
            if !caller.is_admin {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "admin_required",
                ));
            }
            let pm = &mut self.trust_center.private_mode;
            if let Some(v) = en {
                pm.enabled = v;
                pm.suppress_optional_index = idx.unwrap_or(v);
                pm.suppress_context_deltas = ctx.unwrap_or(v);
            } else {
                if let Some(v) = idx {
                    pm.suppress_optional_index = v;
                }
                if let Some(v) = ctx {
                    pm.suppress_context_deltas = v;
                }
            }
            pm.updated_tick = tick;
        }
        let payload = encode_private_mode_payload(
            &self.trust_center.private_mode,
            self.audit_chain.tip_seq(),
        );
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_privacy_radar(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        _tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let q = parse_privacy_radar_args(req)?;
        let (class_filter, pid_filter, outcome_filter, limit) =
            (q.class_filter, q.pid_filter, q.outcome_filter, q.limit);

        let entries = self.audit.entries();
        let prev = self.trust_center.radar_last_seen_seq;
        let evict_drops = entries
            .first()
            .filter(|f| prev > 0 && f.seq > prev.saturating_add(1))
            .map_or(0, |f| f.seq.saturating_sub(prev.saturating_add(1)));
        let meta_drops: u64 = entries
            .iter()
            .filter(|e| e.seq > prev)
            .map(|e| e.dropped_since_last)
            .fold(0u64, u64::saturating_add);
        let dropped = core::mem::take(&mut self.trust_center.radar_dropped_pending)
            .saturating_add(evict_drops)
            .saturating_add(meta_drops);
        self.trust_center.radar_last_seen_seq = self.audit.last_seq();

        let mut events = Vec::new();
        for entry in entries.iter().rev() {
            if (!caller.is_admin && entry.subject != caller.subject)
                || pid_filter.is_some_and(|p| entry.subject.pid != p)
                || outcome_filter.is_some_and(|o| entry.outcome.as_str() != o)
            {
                continue;
            }
            let rclass = classify_resource_class(entry);
            if class_filter.is_some_and(|w| rclass != w) {
                continue;
            }
            events.push(encode_radar_event(entry, rclass));
            if events.len() >= limit {
                break;
            }
        }
        events.reverse();

        let payload = encode_privacy_radar_payload(
            events,
            limit,
            dropped,
            self.audio.is_some(),
            self.net.is_some(),
            self.trust_center.private_mode.enabled,
            self.trust_center.net_isolation.is_some(),
        );
        Ok((None, payload, String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use crate::net_client::{HttpsResult, NetBackend, NetCallError};
    use crate::trust_center_schema::{LOCK_RESET_POLICY, kv};
    use alloc::boxed::Box;
    use rustic_agent::AGENT_POLICY_PATH;
    use rustic_net::{HttpMethod, Protocol};
    use rustic_rbus::{
        ActionMask, AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload,
        ResourceScope,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }
    const ADM: CallerContext = ctx(2, true);
    const AG_A: CallerContext = ctx(31, false);
    const AG_B: CallerContext = ctx(32, false);
    const WRK: CallerContext = ctx(65, false);
    const APP: CallerContext = ctx(40, false);

    const POLICY: &str = "format = rustic-agent-policy-v1\n\
[rule w]\nagent = coder\nkind = external_mcp\nscope = /work/app\nactions = read, write, create, snapshot\nconfirmation = none\nmax_ttl_ms = 60000\n\
[rule g]\nagent = coder\nkind = external_mcp\nscope = /work/guarded\nactions = read, write\nconfirmation = required\nmax_ttl_ms = 60000\n\
[rule m]\nagent = coder\nkind = external_mcp\nscope = service:mission\nactions = read, snapshot\nconfirmation = none\nmax_ttl_ms = 60000\n\
[rule r]\nagent = coder\nkind = external_mcp\nscope = service:run\nactions = read, write, exec\nconfirmation = none\nmax_ttl_ms = 60000\n";

    struct H(BrokerEngine<MockFs>);
    impl H {
        fn go(
            &mut self,
            w: CallerContext,
            s: &str,
            a: &str,
            r: &str,
            args: &[(&str, Value)],
            t: u64,
        ) -> CallResponse {
            let req = CallRequest {
                service: String::from(s),
                action: String::from(a),
                resource: String::from(r),
                args: args.iter().map(|(k, v)| kv(k, v.clone())).collect(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            self.0.handle_call(w, &req, t)
        }
        fn svc(
            &mut self,
            w: CallerContext,
            s: &str,
            a: &str,
            args: &[(&str, Value)],
            t: u64,
        ) -> CallResponse {
            self.go(w, s, a, &format!("service:{s}"), args, t)
        }
    }

    fn u64_f(r: &CallResponse, k: &str) -> Option<u64> {
        r.payload.get(k).and_then(Value::as_u64)
    }
    fn bool_f(r: &CallResponse, k: &str) -> Option<bool> {
        r.payload.get(k).and_then(Value::as_bool)
    }
    fn str_f<'a>(r: &'a CallResponse, k: &str) -> Option<&'a str> {
        r.payload.get(k).and_then(Value::as_str)
    }

    struct StubNet;
    impl NetBackend for StubNet {
        fn set_trust(&mut self, _: &[u8], now: u64) -> Result<(u64, u64), NetCallError> {
            Ok((16, now))
        }
        fn allow_egress(
            &mut self,
            _: Option<&str>,
            _: Protocol,
            _: u16,
            _: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            Ok(1)
        }
        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            Ok(())
        }
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Ok([93, 184, 216, 34])
        }
        fn https_request(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            _: &str,
            _: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            Ok(HttpsResult {
                status: 200,
                body: b"ok".to_vec(),
                is_h2: false,
                reused: false,
            })
        }
    }

    #[test]
    fn stop_all_revokes_agents_cancels_approvals_reports_in_flight_worker_and_blocks_dispatch() {
        let mut fs = MockFs::new();
        fs.seed_file(AGENT_POLICY_PATH, POLICY.as_bytes());
        fs.seed_file("/work/app/main.js", b"console.log(1);\n");
        fs.seed_file("/work/guarded/cfg.txt", b"v1\n");
        let mut h = H(BrokerEngine::new(fs));
        h.0.note_admin_client(ADM.subject.pid);

        for pid in [AG_A.subject.pid, AG_B.subject.pid] {
            let a = [
                ("name", sv("coder")),
                ("kind", sv("external_mcp")),
                ("subject_pid", Value::U64(pid)),
                ("ttl_ms", Value::U64(60_000)),
            ];
            assert_eq!(h.svc(ADM, "agent", "session_open", &a, 10).status, Ok(()));
        }
        let w = [
            ("path", sv("/work/guarded/cfg.txt")),
            ("content", sv("v2\n")),
        ];
        assert_eq!(
            h.go(AG_B, "vfs", "write", "/work/guarded/cfg.txt", &w, 11)
                .status,
            Err(RBusError::ConfirmationRequired)
        );

        let ma = [("name", sv("fix")), ("scope", sv("/work/app"))];
        let mid = u64_f(
            &h.go(AG_A, "mission", "open", "/work/app", &ma, 12),
            "mission_id",
        )
        .unwrap();
        let ra = [
            ("mission_id", Value::U64(mid)),
            ("kind", sv("js")),
            ("entry", sv("main.js")),
        ];
        let rid = u64_f(&h.svc(AG_A, "run", "start", &ra, 13), "run_id").unwrap();
        let ba = [
            ("run_id", Value::U64(rid)),
            ("pid", Value::U64(WRK.subject.pid)),
        ];
        assert_eq!(h.svc(ADM, "run", "bind_worker", &ba, 14).status, Ok(()));
        assert_eq!(
            h.svc(AG_A, "agent", "stop_all", &[], 15).status,
            Err(RBusError::Denied)
        );

        let stop = h.svc(ADM, "agent", "stop_all", &[("reason", sv("panic"))], 16);
        assert_eq!(stop.status, Ok(()));
        assert_eq!(u64_f(&stop, "stopped_sessions"), Some(2));
        assert!(u64_f(&stop, "revoked_grants").unwrap_or(0) >= 8);
        assert_eq!(u64_f(&stop, "cancelled_approvals"), Some(1));
        assert_eq!(u64_f(&stop, "cancelled_runs"), Some(1));
        assert_eq!(bool_f(&stop, "no_new_dispatch_enforced"), Some(true));
        assert_eq!(bool_f(&stop, "waited_for_llm"), Some(false));
        let eff = stop
            .payload
            .get("outstanding_external_effects")
            .and_then(Value::as_list)
            .unwrap();
        assert_eq!(eff.len(), 1);
        assert_eq!(
            eff[0].get("status").and_then(Value::as_str),
            Some("unknown_requires_reconciliation")
        );

        let rd = [("path", sv("/work/app/main.js"))];
        let r1 = h.go(AG_A, "vfs", "read", "/work/app/main.js", &rd, 17);
        let r2 = h.go(AG_B, "vfs", "read", "/work/app/main.js", &rd, 18);
        let r3 = h.svc(WRK, "run", "append_output", &[("data", sv("x"))], 19);
        assert_eq!(
            (r1.status, r2.status, r3.status),
            (
                Err(RBusError::Revoked),
                Err(RBusError::Revoked),
                Err(RBusError::Revoked)
            )
        );
    }

    #[test]
    fn net_isolation_blocks_https_dns_auto_expires_and_restores_locally() {
        let mut h = H(BrokerEngine::new(MockFs::new()));
        h.0.attach_net(Box::new(StubNet));

        let bad = [("scope", sv("all")), ("ttl_ms", Value::U64(500))];
        assert_eq!(
            h.svc(ADM, "net", "isolate", &bad, 100).status,
            Err(RBusError::Invalid)
        );
        let good = [("scope", sv("all")), ("ttl_ms", Value::U64(1_000))];
        let iso = h.svc(ADM, "net", "isolate", &good, 100);
        assert_eq!(
            (iso.status, u64_f(&iso, "expires_tick")),
            (Ok(()), Some(200))
        );
        assert!(
            !iso.payload
                .get("uncovered_interfaces")
                .and_then(Value::as_list)
                .unwrap()
                .is_empty()
        );

        let https = [
            ("host", sv("example.com")),
            ("port", Value::U64(443)),
            ("path", sv("/")),
        ];
        let dns = [("host", sv("example.com"))];
        let b1 = h.svc(ADM, "net", "https_get", &https, 150);
        assert_eq!(
            (b1.status, str_f(&b1, "error")),
            (Err(RBusError::Denied), Some("network_isolated"))
        );
        let b2 = h.svc(ADM, "net", "dns", &dns, 151);
        assert_eq!(
            (b2.status, str_f(&b2, "error")),
            (Err(RBusError::Denied), Some("network_isolated"))
        );

        let st = h.svc(ADM, "net", "isolate_status", &[], 200);
        assert_eq!(
            (bool_f(&st, "active"), bool_f(&st, "auto_expired")),
            (Some(false), Some(true))
        );
        assert_eq!(h.svc(ADM, "net", "dns", &dns, 201).status, Ok(()));

        let nl = [("scope", sv("non_local")), ("ttl_ms", Value::U64(900_000))];
        assert_eq!(h.svc(ADM, "net", "isolate", &nl, 210).status, Ok(()));
        let loc = [
            ("host", sv("127.0.0.1")),
            ("port", Value::U64(8443)),
            ("path", sv("/")),
        ];
        assert_eq!(h.svc(ADM, "net", "https_get", &loc, 211).status, Ok(()));
        assert_eq!(
            h.svc(ADM, "net", "https_get", &https, 212).status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            bool_f(&h.svc(ADM, "net", "isolate_restore", &[], 213), "restored"),
            Some(true)
        );
        assert_eq!(h.svc(ADM, "net", "https_get", &https, 214).status, Ok(()));
    }

    #[test]
    fn private_mode_suppresses_context_deltas_keeps_audit_intact_and_resets_on_lock() {
        let mut fs = MockFs::new();
        fs.seed_file("/work/doc.txt", b"hello\n");
        let mut h = H(BrokerEngine::new(fs));
        let grant = GrantIssuePayload {
            subject: APP.subject,
            scope: ResourceScope::service("sys").unwrap(),
            actions: ActionMask::READ,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(5000),
            snapshot_name: None,
        };
        h.0.handle_grant_issue(ADM, grant, 1).unwrap();

        let q = h.svc(APP, "sys", "private_mode", &[], 2);
        assert_eq!(
            (q.status, bool_f(&q, "retain_required_audit")),
            (Ok(()), Some(true))
        );
        let en = [("enabled", Value::Bool(true))];
        assert_eq!(
            h.svc(APP, "sys", "private_mode", &en, 3).status,
            Err(RBusError::Denied)
        );

        let sn = h.go(
            ADM,
            "context",
            "snapshot",
            "/work",
            &[("path", sv("/work"))],
            4,
        );
        let cur = String::from(str_f(&sn, "cursor").unwrap());
        let on = h.svc(ADM, "sys", "private_mode", &en, 5);
        assert_eq!(str_f(&on, "lock_reset_policy"), Some(LOCK_RESET_POLICY));

        let tip0 = h.0.audit_chain.tip_seq();
        let wr = [("path", sv("/work/doc.txt")), ("content", sv("p\n"))];
        assert_eq!(
            h.go(ADM, "vfs", "write", "/work/doc.txt", &wr, 6).status,
            Ok(())
        );
        assert!(h.0.audit_chain.tip_seq() > tip0 && h.0.index.stats().docs == 0);
        let dl = h.go(
            ADM,
            "context",
            "changes_since",
            "/work",
            &[("path", sv("/work")), ("cursor", sv(&cur))],
            7,
        );
        assert_eq!(u64_f(&dl, "count"), Some(0));

        assert_eq!(h.svc(ADM, "session", "lock", &[], 8).status, Ok(()));
        let post = h.svc(ADM, "sys", "private_mode", &[], 9);
        assert_eq!(
            (
                bool_f(&post, "enabled"),
                u64_f(&post, "ephemeral_view_epoch")
            ),
            (Some(false), Some(1))
        );
        assert_eq!(
            bool_f(&h.go(ADM, "audit", "verify", "audit", &[], 10), "ok"),
            Some(true)
        );
    }

    #[test]
    fn privacy_radar_redacts_vault_reports_drops_and_never_claims_all_clear() {
        let mut fs = MockFs::new();
        fs.mkdir("/vault").unwrap();
        let mut h = H(BrokerEngine::new(fs));
        let vw = [
            ("path", sv("/vault/passwords.txt")),
            ("content", sv("super_secret_pw_123")),
        ];
        assert_eq!(
            h.go(ADM, "vfs", "write", "/vault/passwords.txt", &vw, 10)
                .status,
            Ok(())
        );
        h.0.record_privacy_radar_dropped(3);

        let r = h.svc(
            ADM,
            "sys",
            "privacy_radar",
            &[("resource_class", sv("files")), ("limit", Value::U64(100))],
            11,
        );
        assert_eq!(
            (
                r.status,
                u64_f(&r, "limit"),
                u64_f(&r, "dropped_since_last")
            ),
            (Ok(()), Some(MAX_PRIVACY_RADAR_LIMIT as u64), Some(3))
        );
        assert_eq!(bool_f(&r, "all_clear_allowed"), Some(false));
        assert_eq!(
            r.payload
                .get("coverage_gaps")
                .unwrap()
                .get("camera")
                .and_then(Value::as_str),
            Some("unavailable_no_driver")
        );
        let evs = r.payload.get("events").and_then(Value::as_list).unwrap();
        assert!(!evs.is_empty());
        for ev in evs {
            let t = ev.get("target_summary").and_then(Value::as_str).unwrap();
            let pr = ev.get("policy_reason").and_then(Value::as_str).unwrap();
            assert!(
                !t.contains("passwords.txt")
                    && !t.contains("super_secret_pw_123")
                    && !pr.contains("super_secret_pw_123")
            );
            assert_eq!(
                ev.get("observed_vs_inferred").and_then(Value::as_str),
                Some("observed_fact")
            );
        }
    }
}
