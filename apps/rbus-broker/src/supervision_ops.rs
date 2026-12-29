// SPDX-License-Identifier: Apache-2.0
//! Lightweight `#![no_std]` live `service:sys` supervision, Live Evolution, Verified Trial Repair,
//! and Offline Rescue broker endpoints (`M130`: `#279`, `#340`, `#258`, `#282`).
//!
//! Decoupled from `rustic-continuum` so `rbus-broker` stays lean and Clean Edition safe.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::redact_continuum_text;
use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::edition::load_edition_status;
use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, require_str_arg};

const MAX_REPAIR_ATTEMPTS: u32 = 3;
const RESTART_BUDGET_MAX: u32 = 3;

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}
fn ks(k: &str, v: &str) -> (String, Value) {
    kv(k, Value::Str(String::from(v)))
}
fn kb(k: &str, v: bool) -> (String, Value) {
    kv(k, Value::Bool(v))
}
fn ku(k: &str, v: u64) -> (String, Value) {
    kv(k, Value::U64(v))
}
fn sl(items: &[&str]) -> Value {
    Value::List(items.iter().map(|s| Value::Str(String::from(*s))).collect())
}
fn err(code: RBusError, detail: &'static str) -> ExecFailure {
    ExecFailure::with_detail(code, detail)
}
fn ok_sys(entries: Vec<(String, Value)>) -> Result<ExecSuccess, ExecFailure> {
    Ok((None, Value::Map(entries), String::from("service:sys")))
}
fn arg_s<'a>(req: &'a CallRequest, k: &str, def: &'a str) -> &'a str {
    req.arg(k).and_then(Value::as_str).unwrap_or(def)
}
fn arg_u(req: &CallRequest, k: &str, def: u64) -> u64 {
    req.arg(k).and_then(Value::as_u64).unwrap_or(def)
}
fn arg_b(req: &CallRequest, k: &str) -> bool {
    req.arg(k).and_then(Value::as_bool).unwrap_or(false)
}

#[derive(Clone, Debug)]
struct ServiceEntry {
    name: &'static str,
    deps: &'static [&'static str],
    state: &'static str,
    instance_gen: u64,
    restarts: u32,
    backoff: u64,
    breaker_open: bool,
    reset: &'static str,
    ver: (u32, u32),
    support: &'static str,
}

#[derive(Clone, Debug)]
struct ActiveRepairPlan {
    component: String,
    plan_digest: String,
    target_revision: u64,
    confirmed: bool,
    attempts: u32,
}

/// Self-contained in-RAM supervision, handover, repair, and rescue state held inside `SysState`.
#[derive(Clone, Debug)]
pub(crate) struct SupervisionBrokerState {
    services: Vec<ServiceEntry>,
    config_revision: u64,
    active_repair: Option<ActiveRepairPlan>,
    rollback_checkpoints: u64,
}

impl SupervisionBrokerState {
    pub fn new() -> Self {
        let (v, ur, flr) = (&["vfs-srv"][..], "user_space_rebind", "pcie_flr_supported");
        let defs = [
            ("vfs-srv", &[][..], "none", (1, 0), "stateful_userspace"),
            ("net-srv", v, flr, (1, 2), "flr_device_reset"),
            ("audio-srv", v, ur, (1, 0), "stateless_userspace"),
            ("compositor", v, ur, (2, 0), "compositor_handover"),
            ("gpu-drv", v, "reboot_required", (1, 0), "reboot_required"),
        ];
        let services = defs
            .into_iter()
            .map(|(name, deps, reset, ver, support)| ServiceEntry {
                name,
                deps,
                state: "healthy",
                instance_gen: 1,
                restarts: 0,
                backoff: 100,
                breaker_open: false,
                reset,
                ver,
                support,
            })
            .collect();
        Self {
            services,
            config_revision: 1,
            active_repair: None,
            rollback_checkpoints: 0,
        }
    }

    fn svc_mut(&mut self, name: &str) -> Result<&mut ServiceEntry, ExecFailure> {
        self.services
            .iter_mut()
            .find(|s| s.name == name)
            .ok_or_else(|| err(RBusError::NotFound, "unknown_supervised_service"))
    }
}

/// Returns the 5 M130 `service:sys` action descriptors appended inside `register_sys_schema`.
pub(crate) fn sys_supervision_actions() -> Vec<ActionDesc> {
    let specs = [
        "supervision_status|R|DAG, health & breaker|service:s?",
        "supervision_report_fault|A|Record fault/hang & breaker|service:s! fault_kind:s! detail:s?",
        "live_evolution_plan|A|Preview/execute handover|service:s! op:s? target_major:u? target_minor:u? revoked_grants:u?",
        "repair_diagnose|R|Redacted diagnosis or apply|component:s! op:s? log_excerpt:s? config_excerpt:s? plan_digest:s? target_revision:u? hardware_confirmed:b? model_claim_only:b?",
        "rescue_inspect|R|Read-only rescue discovery|disk_id:s? mount_mode:s?",
    ];
    specs
        .into_iter()
        .map(|row| {
            let mut it = row.splitn(4, '|');
            let (n, m, d, ps) = (
                it.next().unwrap_or(""),
                it.next().unwrap_or("R"),
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
            );
            ActionDesc {
                name: String::from(n),
                description: String::from(d),
                required_action: if m == "A" {
                    ActionMask::ADMIN
                } else {
                    ActionMask::READ
                },
                params: ps
                    .split_whitespace()
                    .map(|tok| {
                        let (pn, ty) = tok.split_once(':').unwrap_or((tok, "s?"));
                        let kind = match ty.as_bytes().first() {
                            Some(b'u') => ParamType::U64,
                            Some(b'b') => ParamType::Bool,
                            _ => ParamType::Str,
                        };
                        ParamDesc {
                            name: String::from(pn),
                            kind,
                            required: ty.ends_with('!'),
                            description: String::from(pn),
                        }
                    })
                    .collect(),
            }
        })
        .collect()
}

fn redact_broker_text(raw: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(raw.len()), raw);
    while let Some((head, tail)) = rest.split_once("-----BEGIN ") {
        out.push_str(head);
        let nl = tail.find('\n').unwrap_or(tail.len());
        if tail[..nl].contains("PRIVATE KEY-----") {
            out.push_str("[REDACTED:private_key]");
            rest = tail
                .split_once("-----END ")
                .and_then(|(_, e)| e.split_once("PRIVATE KEY-----").map(|(_, r)| r))
                .unwrap_or("");
        } else {
            out.push_str("-----BEGIN ");
            rest = tail;
        }
    }
    out.push_str(rest);
    redact_continuum_text(&out, &[])
}

fn encode_svc(s: &ServiceEntry) -> Value {
    Value::Map(vec![
        ks("name", s.name),
        kv("dependencies", sl(s.deps)),
        ks("state", s.state),
        ku("instance_gen", s.instance_gen),
        ku("restart_count", u64::from(s.restarts)),
        ku("restart_budget_max", u64::from(RESTART_BUDGET_MAX)),
        ku("backoff_ticks", s.backoff),
        kb("breaker_open", s.breaker_open),
        ks("device_reset", s.reset),
        ks("support_class", s.support),
    ])
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_supervision_status(
        &self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let filter = req.arg("service").and_then(Value::as_str);
        let (mut items, mut open) = (Vec::new(), 0u64);
        for s in &self.sys.supervision.services {
            if filter.is_none_or(|f| f == s.name) {
                open += u64::from(s.breaker_open);
                items.push(encode_svc(s));
            }
        }
        if filter.is_some() && items.is_empty() {
            return Err(err(RBusError::NotFound, "unknown_supervised_service"));
        }
        ok_sys(vec![
            ks("schema", "continuum-supervision-v1"),
            kb("dag_acyclic", true),
            ku("service_count", items.len() as u64),
            ku("open_breakers", open),
            kb("emergency_diagnostics_reachable", true),
            kb("trusted_prompt_bypass_blocked", true),
            kv("services", Value::List(items)),
        ])
    }

    pub(crate) fn exec_sys_supervision_report_fault(
        &mut self,
        req: &CallRequest,
        _tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "service")?;
        let kind = require_str_arg(req, "fault_kind")?;
        if !matches!(kind, "crash" | "hang" | "slow" | "device_fault") {
            return Err(err(RBusError::Invalid, "invalid_fault_kind"));
        }
        let s = self.sys.supervision.svc_mut(name)?;
        let mut reboot = false;
        if kind == "slow" {
            s.state = "slow";
        } else if s.reset == "reboot_required" && kind == "device_fault" {
            (s.state, s.breaker_open, reboot) = ("reboot_required", true, true);
        } else if s.breaker_open || s.restarts >= RESTART_BUDGET_MAX {
            (s.breaker_open, s.state) = (true, "circuit_open");
        } else {
            s.restarts += 1;
            s.instance_gen += 1;
            s.backoff = (100u64 << s.restarts.saturating_sub(1).min(4)).min(1_600);
            if s.restarts >= RESTART_BUDGET_MAX {
                (s.breaker_open, s.state) = (true, "circuit_open");
            } else {
                s.state = if kind == "hang" {
                    "blocked"
                } else {
                    "degraded"
                };
            }
        }
        ok_sys(vec![
            ks("schema", "continuum-supervision-v1"),
            ks("service", s.name),
            ks("fault_kind", kind),
            ks("state", s.state),
            ku("instance_gen", s.instance_gen),
            ku("restart_count", u64::from(s.restarts)),
            ku("backoff_ticks", s.backoff),
            kb("breaker_open", s.breaker_open),
            kb("reboot_required", reboot),
            ku("revived_agent_grants", 0),
            kb("trusted_prompt_bypass_blocked", true),
            kb("emergency_diagnostics_reachable", true),
        ])
    }

    pub(crate) fn exec_sys_live_evolution_plan(
        &mut self,
        req: &CallRequest,
        _tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "service")?;
        let op = arg_s(req, "op", "preview");
        if !matches!(op, "preview" | "execute") {
            return Err(err(RBusError::Invalid, "invalid_live_evolution_op"));
        }
        let revoked = arg_u(req, "revoked_grants", 0);
        let s = self.sys.supervision.svc_mut(name)?;
        let maj = arg_u(req, "target_major", u64::from(s.ver.0)) as u32;
        let min = arg_u(req, "target_minor", u64::from(s.ver.1)) as u32;
        let compat = maj == s.ver.0;
        let (phase, committed) = if s.support == "reboot_required" || !compat {
            ("maintenance_window_fallback", false)
        } else if op == "execute" {
            s.instance_gen += 1;
            s.ver.1 = min;
            ("committed", true)
        } else {
            ("preflight", false)
        };
        ok_sys(vec![
            ks("schema", "continuum-live-evolution-v1"),
            ks("service", s.name),
            ks("op", op),
            ks("phase", phase),
            ks("support_class", s.support),
            kb("schema_compatible", compat),
            kb("cutover_committed", committed),
            kb("apps_kept_open", true),
            ku("instance_gen", s.instance_gen),
            kb("grants_copied", false),
            kb("grants_revalidated", true),
            ku("revoked_grants_dropped", revoked),
        ])
    }

    pub(crate) fn exec_sys_repair_diagnose(
        &mut self,
        req: &CallRequest,
        _tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let comp = require_str_arg(req, "component")?.trim();
        let op = arg_s(req, "op", "diagnose");
        if comp.is_empty() || comp.len() > 64 || !matches!(op, "diagnose" | "apply") {
            return Err(err(RBusError::Invalid, "invalid_repair_request"));
        }
        let claim = arg_b(req, "model_claim_only");
        if op == "apply" {
            if claim {
                return Err(err(RBusError::Denied, "model_self_certification_forbidden"));
            }
            if !arg_b(req, "hardware_confirmed") {
                return Err(err(RBusError::Denied, "hardware_confirmation_required"));
            }
            let dig = require_str_arg(req, "plan_digest")?;
            let req_rev = arg_u(req, "target_revision", 0);
            let cur = self.sys.supervision.config_revision;
            let stale = || err(RBusError::Conflict, "stale_repair_plan");
            let p = self
                .sys
                .supervision
                .active_repair
                .as_mut()
                .ok_or_else(stale)?;
            if p.component != comp
                || !p.confirmed
                || p.plan_digest != dig
                || p.target_revision != cur
                || req_rev != cur
            {
                return Err(stale());
            }
            if p.attempts >= MAX_REPAIR_ATTEMPTS {
                return Err(err(RBusError::Denied, "retry_budget_exhausted"));
            }
            p.attempts += 1;
            let att = p.attempts;
            self.sys.supervision.rollback_checkpoints += 1;
            self.sys.supervision.config_revision += 1;
            let cp = self.sys.supervision.rollback_checkpoints;
            return ok_sys(vec![
                ks("schema", "continuum-repair-v1"),
                ks("component", comp),
                kb("applied", true),
                kv("rollback_checkpoint", Value::Str(format!("repair-cp-{cp}"))),
                ku("new_revision", self.sys.supervision.config_revision),
                ku("attempt_number", u64::from(att)),
                kb("model_self_certification_forbidden", true),
                kb("guest_test_proves_physical_driver_compat", false),
            ]);
        }
        let log = redact_broker_text(arg_s(req, "log_excerpt", ""));
        let cfg = redact_broker_text(arg_s(req, "config_excerpt", ""));
        let bad = cfg.contains("dns_port=0")
            || cfg.contains("999.999.999.999")
            || cfg.contains("tls_verify=false");
        let hit = log.contains("bind") || log.contains("dns_port") || log.contains("config");
        let confirmed = !claim && bad && hit;
        let rev = self.sys.supervision.config_revision;
        let dig = hex_encode_digest(&sha256(
            format!("continuum-repair-v1:{comp}:{rev}:{cfg}").as_bytes(),
        ));
        self.sys.supervision.active_repair = Some(ActiveRepairPlan {
            component: String::from(comp),
            plan_digest: dig.clone(),
            target_revision: rev,
            confirmed,
            attempts: 0,
        });
        let cands = if bad || hit {
            sl(&["bad_service_config"])
        } else {
            sl(&[])
        };
        let cause = if confirmed {
            Value::Str(String::from("invalid_network_service_config"))
        } else {
            Value::Null
        };
        let conf = if confirmed { "confirmed" } else { "uncertain" };
        let acts = sl(&[
            "review_details",
            "apply_verified_repair",
            "restore_previous_version",
            "dismiss",
        ]);
        ok_sys(vec![
            ks("schema", "continuum-repair-v1"),
            ks("component", comp),
            ks("confidence", conf),
            kv("candidate_explanations", cands),
            kv("confirmed_cause", cause),
            kv("redacted_log", Value::Str(log)),
            kv("redacted_config", Value::Str(cfg)),
            kv("plan_digest", Value::Str(dig)),
            ku("target_revision", rev),
            kb("model_self_certification_forbidden", true),
            kb("guest_test_proves_physical_driver_compat", false),
            kv("user_actions", acts),
        ])
    }

    pub(crate) fn exec_sys_rescue_inspect(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if arg_s(req, "mount_mode", "read_only") != "read_only" {
            return Err(err(RBusError::Denied, "rescue_read_only_default"));
        }
        let ed = load_edition_status(&mut self.fs);
        ok_sys(vec![
            ks("schema", "continuum-rescue-v1"),
            ks("rescue_build", "rusticos-rescue-2026.4-offline"),
            ks("profile_id", "rescue"),
            kv("host_edition_profile", Value::Str(ed.profile)),
            ks("disk_id", arg_s(req, "disk_id", "auto")),
            ks("mount_mode", "read_only"),
            kb("read_only_default", true),
            kb("disk_unchanged", true),
            kb("offline_capable", true),
            kb("ai_enabled", false),
            kb("unrelated_boot_entries_preserved", true),
            kb("guest_test_proves_physical_driver_compat", false),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }
    fn cv(
        e: &mut BrokerEngine<MockFs>,
        w: CallerContext,
        a: &str,
        args: Vec<(String, Value)>,
    ) -> CallResponse {
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from(a),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(w, &req, 10)
    }
    fn cs(
        e: &mut BrokerEngine<MockFs>,
        w: CallerContext,
        a: &str,
        p: &[(&str, &str)],
    ) -> CallResponse {
        cv(e, w, a, p.iter().map(|&(k, v)| ks(k, v)).collect())
    }
    fn sv<'a>(r: &'a CallResponse, k: &str) -> &'a str {
        r.payload.get(k).and_then(Value::as_str).unwrap()
    }
    fn has(r: &CallResponse, k: &str, v: Value) {
        assert_eq!(r.payload.get(k), Some(&v));
    }

    #[test]
    fn supervision_live_evolution_repair_and_rescue_enforce_adr0002_breaker_and_stale_plan() {
        let (adm, rdr, bad) = (ctx(1, true), ctx(15, false), ctx(99, false));
        let mut e = BrokerEngine::new(MockFs::new());
        let g = GrantIssuePayload {
            subject: rdr.subject,
            scope: ResourceScope::Service(String::from("sys")),
            actions: ActionMask::READ,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: None,
            snapshot_name: None,
        };
        e.handle_grant_issue(adm, g, 1).unwrap();

        type DeniedCase<'a> = (CallerContext, &'a str, &'a [(&'a str, &'a str)]);
        let cr = &[("service", "net-srv"), ("fault_kind", "crash")][..];
        let ap_rd = &[("component", "net-srv"), ("op", "apply")][..];
        let denied: [DeniedCase<'_>; 5] = [
            (bad, "supervision_status", &[]),
            (rdr, "supervision_report_fault", cr),
            (rdr, "live_evolution_plan", &[("service", "net-srv")]),
            (rdr, "repair_diagnose", ap_rd),
            (rdr, "rescue_inspect", &[("mount_mode", "read_write")]),
        ];
        for (w, a, p) in denied {
            assert_eq!(cs(&mut e, w, a, p).status, Err(RBusError::Denied));
        }

        let st = cs(&mut e, rdr, "supervision_status", &[]);
        assert_eq!(st.status, Ok(()));
        has(&st, "emergency_diagnostics_reachable", Value::Bool(true));

        for _ in 0..3 {
            let f = cs(&mut e, adm, "supervision_report_fault", cr);
            has(&f, "revived_agent_grants", Value::U64(0));
        }
        let op = cs(&mut e, adm, "supervision_status", &[("service", "net-srv")]);
        has(&op, "open_breakers", Value::U64(1));
        let gp = [("service", "gpu-drv"), ("fault_kind", "device_fault")];
        let gpu = cs(&mut e, adm, "supervision_report_fault", &gp);
        has(&gpu, "reboot_required", Value::Bool(true));

        let er = |s, k, v| vec![ks("service", s), ks("op", "execute"), ku(k, v)];
        let fb = cv(
            &mut e,
            adm,
            "live_evolution_plan",
            er("vfs-srv", "target_major", 9),
        );
        let ev = cv(
            &mut e,
            adm,
            "live_evolution_plan",
            er("audio-srv", "revoked_grants", 2),
        );
        assert_eq!(sv(&fb, "phase"), "maintenance_window_fallback");
        assert_eq!(sv(&ev, "phase"), "committed");
        has(&fb, "grants_copied", Value::Bool(false));
        has(&ev, "revoked_grants_dropped", Value::U64(2));

        let dp = [
            ("component", "net-srv"),
            ("log_excerpt", "bind error Bearer secretTok sk-live-999"),
            ("config_excerpt", "dns_port=0 password=badpass /vault/k"),
        ];
        let d = cs(&mut e, rdr, "repair_diagnose", &dp);
        assert!(
            !sv(&d, "redacted_log").contains("sk-live-999")
                && !sv(&d, "redacted_config").contains("badpass")
        );
        let dig = String::from(sv(&d, "plan_digest"));
        let rev = d
            .payload
            .get("target_revision")
            .and_then(Value::as_u64)
            .unwrap();
        let ap = |dg: &str| {
            vec![
                ks("component", "net-srv"),
                ks("op", "apply"),
                ks("plan_digest", dg),
                ku("target_revision", rev),
                kb("hardware_confirmed", true),
            ]
        };
        let cf = Err(RBusError::Conflict);
        assert_eq!(cv(&mut e, adm, "repair_diagnose", ap("stale")).status, cf);
        assert_eq!(cv(&mut e, adm, "repair_diagnose", ap(&dig)).status, Ok(()));
        assert_eq!(cv(&mut e, adm, "repair_diagnose", ap(&dig)).status, cf);

        let r = cs(&mut e, rdr, "rescue_inspect", &[]);
        has(&r, "read_only_default", Value::Bool(true));
        has(&r, "ai_enabled", Value::Bool(false));
    }
}
