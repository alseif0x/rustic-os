// SPDX-License-Identifier: Apache-2.0
//! Lightweight `#![no_std]` live `service:sys` Adaptive Core, Memory/Storage Pressure,
//! and Computational Currency Reservation broker actions (`M131`: `#280`, `#268`, `#301`).
//!
//! Decoupled from `rustic-continuum` so `rbus-broker` stays lean and Clean Edition safe.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::edition::load_edition_status;
use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, require_str_arg};

const HYSTERESIS_TICKS: u64 = 30;
const RESERVE_KIB: u64 = 16_384;

fn ks(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}
fn kb(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}
fn ku(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}
fn err(c: RBusError, d: &'static str) -> ExecFailure {
    ExecFailure::with_detail(c, d)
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
fn arg_b(req: &CallRequest, k: &str, def: bool) -> bool {
    req.arg(k).and_then(Value::as_bool).unwrap_or(def)
}
fn in_list(list: &str, name: &str) -> bool {
    list.split(' ').any(|x| x == name)
}

#[derive(Clone, Debug)]
struct PoolEntry {
    cap: u64,
    reserved: u64,
    settled: u64,
    enforcement: String,
    currency: String,
}

#[derive(Clone, Debug)]
struct ReservationEntry {
    pool_key: String,
    amount: u64,
    active: bool,
    release_count: u32,
}

impl PoolEntry {
    const fn avail(&self) -> u64 {
        self.cap
            .saturating_sub(self.reserved.saturating_add(self.settled))
    }
}

/// Self-contained in-RAM Adaptive Core, Pressure, and Currency Ledger state inside `SysState`.
#[derive(Clone, Debug, Default)]
pub(crate) struct ResourcePolicyBrokerState {
    active_profile: String,
    active_trigger: String,
    manual_pinned: bool,
    last_profile_tick: u64,
    pressure_level: String,
    used_pct: u64,
    reserve_avail_kib: u64,
    replenish_cycles: u64,
    paused: Vec<String>,
    pools: BTreeMap<String, PoolEntry>,
    reservations: BTreeMap<u64, ReservationEntry>,
    idem_keys: BTreeMap<String, u64>,
    next_res_id: u64,
}

impl ResourcePolicyBrokerState {
    pub fn new() -> Self {
        Self {
            active_profile: String::from("balanced"),
            active_trigger: String::from("boot_default"),
            pressure_level: String::from("normal"),
            used_pct: 25,
            reserve_avail_kib: RESERVE_KIB,
            next_res_id: 1,
            ..Self::default()
        }
    }
}

/// Returns the 5 M131 `service:sys` action descriptors appended inside `register_sys_schema`.
pub(crate) fn sys_resource_policy_actions() -> Vec<ActionDesc> {
    let specs = [
        "resource_status|R|Memory reserve, Adaptive Core profile, paused workloads & ledger summary|",
        "resource_profile_set|A|Switch/pin Adaptive Core profile with hysteresis & override|profile:s! trigger:s? manual_override:b? clear_override:b?",
        "resource_pressure_eval|A|Evaluate pressure, protect drafts/reserves & report victims|used_pct:u! storage_free_pct:u? workload:s? has_unsaved_draft:b? recover_cancel:b?",
        "resource_budget_reserve|A|Atomic currency reservation with cap safety & hard-limit refusal|scope:s! resource:s! amount:u! cap:u? hard_required:b? enforcement:s? currency:s? idempotency_key:s?",
        "resource_budget_reconcile|A|Idempotent single-release cancel or delayed settlement|reservation_id:u! op:s! actual_used:u?",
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
            let params = ps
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
                .collect();
            ActionDesc {
                name: String::from(n),
                description: String::from(d),
                required_action: if m == "A" {
                    ActionMask::ADMIN
                } else {
                    ActionMask::READ
                },
                params,
            }
        })
        .collect()
}

fn classify_alert(committed: u64, cap: u64) -> &'static str {
    match committed.saturating_mul(100).checked_div(cap) {
        None | Some(100..) => "limit_100_pct",
        Some(90..=99) => "warn_90_pct",
        Some(75..=89) => "warn_75_pct",
        _ => "normal",
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_resource_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ed = load_edition_status(&mut self.fs);
        let rp = &self.sys.resource_policy;
        let active = rp.reservations.values().filter(|r| r.active).count() as u64;
        let res = rp.pools.values().map(|p| p.reserved).sum();
        let set = rp.pools.values().map(|p| p.settled).sum();
        let paused = Value::List(rp.paused.iter().map(|w| Value::Str(w.clone())).collect());
        ok_sys(vec![
            ks("schema", "continuum-resource-policy-v1"),
            ks("edition_profile", &ed.profile),
            kb("ai_enabled", ed.ai_local_enabled || ed.llm_bridge_enabled),
            ks("active_profile", &rp.active_profile),
            ks("active_trigger", &rp.active_trigger),
            kb("manual_override", rp.manual_pinned),
            ks("pressure_level", &rp.pressure_level),
            ku("memory_used_pct", rp.used_pct),
            ku("emergency_reserve_available_kib", rp.reserve_avail_kib),
            ku("reserve_replenish_cycles", rp.replenish_cycles),
            kb("unsaved_drafts_protected", true),
            kb("essential_services_protected", true),
            kb("cross_user_dedup_enabled", false),
            kb("no_physical_power_or_ssd_precision_without_telemetry", true),
            (String::from("paused_workloads"), paused),
            ku("active_reservations", active),
            ku("total_reserved_units", res),
            ku("total_settled_units", set),
        ])
    }

    pub(crate) fn exec_sys_resource_profile_set(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let profile = require_str_arg(req, "profile")?.trim();
        let valid = "balanced focus quiet battery_saver performance gaming studio overnight emergency_conserve";
        if !in_list(valid, profile) {
            return Err(err(RBusError::Invalid, "invalid_adaptive_profile"));
        }
        let trigger = arg_s(req, "trigger", "manual_user");
        let manual = arg_b(req, "manual_override", false);
        let rp = &mut self.sys.resource_policy;
        let prev = rp.active_profile.clone();
        if arg_b(req, "clear_override", false) {
            rp.manual_pinned = false;
        }
        let dwell = rp.last_profile_tick > 0
            && tick.saturating_sub(rp.last_profile_tick) < HYSTERESIS_TICKS;
        let (switched, blocked) = if !manual && rp.manual_pinned {
            (false, "manual_override_pinned")
        } else if !manual && prev != profile && dwell {
            (false, "hysteresis_dwell_active")
        } else {
            (rp.active_profile, rp.active_trigger) = (String::from(profile), String::from(trigger));
            if manual {
                rp.manual_pinned = true;
            }
            rp.last_profile_tick = tick.max(1);
            (true, "none")
        };
        ok_sys(vec![
            ks("schema", "continuum-resource-policy-v1"),
            ks("previous_profile", &prev),
            ks("active_profile", &rp.active_profile),
            ks("active_trigger", &rp.active_trigger),
            kb("switched", switched),
            ks("blocked_reason", blocked),
            kb("manual_override", rp.manual_pinned),
            ku("hysteresis_dwell_ticks", HYSTERESIS_TICKS),
        ])
    }

    pub(crate) fn exec_sys_resource_pressure_eval(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let used_pct = arg_u(req, "used_pct", 0);
        if used_pct > 100 {
            return Err(err(RBusError::Invalid, "invalid_used_pct"));
        }
        let storage_free = arg_u(req, "storage_free_pct", 50).min(100);
        let wl = arg_s(req, "workload", "local-inference").trim();
        let (draft, recover) = (
            arg_b(req, "has_unsaved_draft", false),
            arg_b(req, "recover_cancel", false),
        );
        let rp = &mut self.sys.resource_policy;
        let level = match used_pct {
            _ if recover => "normal",
            0..=69 => "normal",
            70..=84 => "elevated",
            85..=94 => "critical",
            _ => "emergency",
        };
        rp.pressure_level = String::from(level);
        rp.used_pct = if recover { used_pct.min(40) } else { used_pct };

        let mut victim_paused = false;
        let high = matches!(level, "critical" | "emergency");
        let explanation = if recover {
            rp.paused.clear();
            rp.reserve_avail_kib = RESERVE_KIB;
            rp.replenish_cycles = rp.replenish_cycles.saturating_add(1);
            String::from("Cancelled workload; returned to normal and replenished reserves.")
        } else if high && draft {
            if level == "emergency" {
                rp.reserve_avail_kib = RESERVE_KIB.saturating_sub(256);
            }
            format!("Protected unsaved draft in '{wl}' under {level} pressure.")
        } else if high && !wl.is_empty() && !wl.starts_with("essential:") {
            if !rp.paused.iter().any(|w| w == wl) {
                rp.paused.push(String::from(wl));
            }
            victim_paused = true;
            format!("Paused '{wl}' under {level} pressure to protect typing and drafts.")
        } else {
            format!("Pressure {level}: caches reclaimed and essential services protected.")
        };
        let paused = Value::List(rp.paused.iter().map(|w| Value::Str(w.clone())).collect());
        ok_sys(vec![
            ks("schema", "continuum-resource-pressure-v1"),
            ks("pressure_level", &rp.pressure_level),
            ku("used_pct", rp.used_pct),
            kb("storage_pressure_active", storage_free < 10),
            kb("unsaved_drafts_protected", true),
            kb("emergency_reserve_intact", rp.reserve_avail_kib > 0),
            ku("emergency_reserve_available_kib", rp.reserve_avail_kib),
            ku("reserve_replenish_cycles", rp.replenish_cycles),
            kb("victim_paused", victim_paused),
            kb("cross_user_dedup_enabled", false),
            (String::from("paused_workloads"), paused),
            ks("explanation", &explanation),
        ])
    }

    pub(crate) fn exec_sys_resource_budget_reserve(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let scope = require_str_arg(req, "scope")?.trim();
        let res = require_str_arg(req, "resource")?.trim();
        let amount = arg_u(req, "amount", 0);
        let valid = "cpu_ms ram_bytes vram_bytes network_bytes storage_bytes ssd_write_bytes process_count runtime_secs power_watts energy_mj provider_fee_minor";
        if scope.is_empty() || scope.len() > 64 || !in_list(valid, res) || amount == 0 {
            return Err(err(RBusError::Invalid, "invalid_budget_request"));
        }
        let def_enf = match res {
            "power_watts" | "energy_mj" => "unavailable",
            "ssd_write_bytes" => "estimated",
            _ => "enforceable",
        };
        let enf = arg_s(req, "enforcement", def_enf);
        if !matches!(enf, "enforceable" | "estimated" | "unavailable") {
            return Err(err(RBusError::Invalid, "invalid_limit_enforcement"));
        }
        let hard = arg_b(req, "hard_required", true);
        if hard && enf != "enforceable" {
            return Err(err(RBusError::Unsupported, "hard_limit_unenforceable"));
        }
        let cap_arg = req.arg("cap").and_then(Value::as_u64);
        if scope.starts_with("essential:") && cap_arg == Some(0) {
            return Err(err(RBusError::Denied, "essential_starvation_blocked"));
        }
        let (cur, idem) = (
            arg_s(req, "currency", "EUR"),
            req.arg("idempotency_key").and_then(Value::as_str),
        );
        let (rp, pkey) = (&mut self.sys.resource_policy, format!("{scope}|{res}"));
        let ikey = idem.map(|ik| format!("{pkey}|{ik}"));
        let (id, dedup) = if let Some(ref k) = ikey
            && let Some(&existing) = rp.idem_keys.get(k)
        {
            (existing, true)
        } else {
            let pool = rp.pools.entry(pkey.clone()).or_insert_with(|| PoolEntry {
                cap: cap_arg.unwrap_or(amount),
                reserved: 0,
                settled: 0,
                enforcement: String::from(enf),
                currency: String::from(cur),
            });
            if let Some(c) = cap_arg
                && c < pool.cap
                && c >= pool.reserved.saturating_add(pool.settled)
            {
                pool.cap = c;
            }
            if hard && pool.enforcement != "enforceable" {
                return Err(err(RBusError::Unsupported, "hard_limit_unenforceable"));
            }
            if !scope.starts_with("essential:") && amount > pool.avail() {
                return Err(err(RBusError::Conflict, "budget_cap_exceeded"));
            }
            pool.reserved = pool.reserved.saturating_add(amount);
            let nid = rp.next_res_id;
            rp.next_res_id = nid.saturating_add(1);
            rp.reservations.insert(
                nid,
                ReservationEntry {
                    pool_key: pkey.clone(),
                    amount,
                    active: true,
                    release_count: 0,
                },
            );
            if let Some(k) = ikey {
                rp.idem_keys.insert(k, nid);
            }
            (nid, false)
        };

        let pool = rp
            .pools
            .get(&pkey)
            .ok_or_else(|| err(RBusError::NotFound, "unknown_pool"))?;
        let alert = classify_alert(pool.reserved.saturating_add(pool.settled), pool.cap);
        ok_sys(vec![
            ks("schema", "continuum-currency-v1"),
            ku("reservation_id", id),
            ks("scope", scope),
            ks("resource", res),
            ks("enforcement", &pool.enforcement),
            ks("currency", &pool.currency),
            ku("reserved_amount", amount),
            ku("total_reserved", pool.reserved),
            ku("available", pool.avail()),
            ku("cap", pool.cap),
            ks("alert_level", alert),
            kb("deduplicated_retry", dedup),
            kb("no_physical_power_or_ssd_precision_without_telemetry", true),
        ])
    }

    pub(crate) fn exec_sys_resource_budget_reconcile(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let res_id = req
            .arg("reservation_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| err(RBusError::Invalid, "missing_reservation_id"))?;
        let op = require_str_arg(req, "op")?.trim();
        if !matches!(op, "cancel" | "settle") {
            return Err(err(RBusError::Invalid, "invalid_reconcile_op"));
        }
        let rp = &mut self.sys.resource_policy;
        let rec = rp
            .reservations
            .get_mut(&res_id)
            .ok_or_else(|| err(RBusError::NotFound, "unknown_reservation"))?;
        let pkey = rec.pool_key.clone();
        let (act, rel, ovr, alr, cnt) = if !rec.active {
            (0, 0, 0, true, rec.release_count)
        } else {
            let resv = rec.amount;
            rec.active = false;
            rec.release_count = rec.release_count.saturating_add(1);
            let act = if op == "cancel" {
                0
            } else {
                arg_u(req, "actual_used", resv)
            };
            if let Some(p) = rp.pools.get_mut(&pkey) {
                p.reserved = p.reserved.saturating_sub(resv);
                p.settled = p.settled.saturating_add(act);
            }
            (
                act,
                resv.saturating_sub(act),
                act.saturating_sub(resv),
                false,
                rec.release_count,
            )
        };
        let avail = rp.pools.get(&pkey).map_or(0, PoolEntry::avail);
        ok_sys(vec![
            ks("schema", "continuum-currency-v1"),
            ku("reservation_id", res_id),
            ks("op", op),
            ku("actual_used", act),
            ku("released_amount", rel),
            ku("overrun_amount", ovr),
            kb("already_released", alr),
            ku("release_count", u64::from(cnt)),
            ku("available", avail),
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
    fn run(
        e: &mut BrokerEngine<MockFs>,
        w: CallerContext,
        a: &str,
        t: u64,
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
        e.handle_call(w, &req, t)
    }
    fn b(r: &CallResponse, k: &str) -> bool {
        r.payload.get(k).and_then(Value::as_bool).unwrap()
    }
    fn u(r: &CallResponse, k: &str) -> u64 {
        r.payload.get(k).and_then(Value::as_u64).unwrap()
    }
    fn bres(sc: &str, res: &str, amt: u64, cap: u64) -> Vec<(String, Value)> {
        vec![
            ks("scope", sc),
            ks("resource", res),
            ku("amount", amt),
            ku("cap", cap),
        ]
    }

    #[test]
    fn resource_policy_enforces_adr0002_clean_edition_cap_race_and_hard_limit_refusal() {
        let (adm, rdr, bad) = (ctx(1, true), ctx(25, false), ctx(99, false));
        let mut e = BrokerEngine::new(MockFs::new());
        e.handle_grant_issue(
            adm,
            GrantIssuePayload {
                subject: rdr.subject,
                scope: ResourceScope::Service(String::from("sys")),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            1,
        )
        .unwrap();
        let (ap, ae, ar, ac) = (
            "resource_profile_set",
            "resource_pressure_eval",
            "resource_budget_reserve",
            "resource_budget_reconcile",
        );
        for (w, a, args) in [
            (bad, "resource_status", vec![]),
            (rdr, ap, vec![ks("profile", "focus")]),
            (rdr, ae, vec![ku("used_pct", 96)]),
            (rdr, ar, bres("m1", "cpu_ms", 10, 100)),
            (rdr, ac, vec![ku("reservation_id", 1), ks("op", "cancel")]),
        ] {
            assert_eq!(run(&mut e, w, a, 3, args).status, Err(RBusError::Denied));
        }
        let st = run(&mut e, rdr, "resource_status", 4, vec![]);
        let np = "no_physical_power_or_ssd_precision_without_telemetry";
        assert!(st.status.is_ok() && b(&st, "unsaved_drafts_protected") && b(&st, np));
        assert!(!b(&st, "cross_user_dedup_enabled"));

        let p1 = run(&mut e, adm, ap, 10, vec![ks("profile", "focus")]);
        let p2 = run(&mut e, adm, ap, 15, vec![ks("profile", "performance")]);
        let q = vec![ks("profile", "quiet"), kb("manual_override", true)];
        let p3 = run(&mut e, adm, ap, 16, q);
        assert!(b(&p1, "switched") && !b(&p2, "switched") && b(&p3, "manual_override"));

        let mut da = vec![ku("used_pct", 97), ks("workload", "editor")];
        da.push(kb("has_unsaved_draft", true));
        let va = vec![ku("used_pct", 97), ks("workload", "local-llm")];
        let ra = vec![ku("used_pct", 25), kb("recover_cancel", true)];
        let rd = run(&mut e, adm, ae, 20, da);
        let rv = run(&mut e, adm, ae, 21, va);
        let rr = run(&mut e, adm, ae, 22, ra);
        assert!(!b(&rd, "victim_paused") && b(&rv, "victim_paused"));
        let lv = rr.payload.get("pressure_level").and_then(Value::as_str);
        assert_eq!(lv, Some("normal"));

        let mut un = bres("m:n", "power_watts", 100, 100);
        un.extend([kb("hard_required", true), ks("enforcement", "unavailable")]);
        let ur = run(&mut e, adm, ar, 30, un);
        assert_eq!(ur.status, Err(RBusError::Unsupported));

        let mut b1 = bres("m:n", "provider_fee_minor", 150, 200);
        b1.extend([ks("currency", "EUR"), ks("idempotency_key", "k1")]);
        let r1 = run(&mut e, adm, ar, 31, b1);
        let b2 = bres("m:n", "provider_fee_minor", 80, 200);
        let r2 = run(&mut e, adm, ar, 32, b2);
        assert_eq!((r1.status, r2.status), (Ok(()), Err(RBusError::Conflict)));
        let al = r1.payload.get("alert_level").and_then(Value::as_str);
        assert_eq!(al, Some("warn_75_pct"));
        let id = u(&r1, "reservation_id");
        let mk = || vec![ku("reservation_id", id), ks("op", "cancel")];
        let c1 = run(&mut e, adm, ac, 33, mk());
        let c2 = run(&mut e, adm, ac, 34, mk());
        assert_eq!(
            (u(&c1, "released_amount"), u(&c2, "released_amount")),
            (150, 0)
        );
        assert!(b(&c2, "already_released") && u(&c2, "available") == 200);
    }
}
