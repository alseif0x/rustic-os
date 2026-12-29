// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` live `service:sys` RusticOS Studio (`#286`),
//! Opt-In Time Budget (`#300`), Parallel Intelligence (`#303`), and Self-Improvement Lab (`#304`)
//! broker actions (`M139`), Clean Edition (`--no-default-features`, `0% AI`) safe.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::{ExclusionReason, is_hard_excluded_path};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError as E, ResourceScope, Value,
};

use crate::edition::load_edition_status;
use crate::engine::call_requirements::CallRequirements;
use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};

type Out = Result<ExecSuccess, ExecFailure>;
type Fields = Vec<(String, Value)>;

const SCHEMA: &str = "rustic-studio-labs-broker-v1";
const STUDIO_INV: &str = "modifies_live_os=b:false;hand_written_logic_preserved=b:true;\
    host_assisted_proves_self_hosting=b:false;offline_no_ai_parity=b:true";
const TB_INV: &str = "auto_scheduled=b:false;outbound_data_sent=b:false;raw_input_captured=b:false";
const PE_INV: &str =
    "scoring_grants_promotion=b:false;promotion_requires_separate_selection=b:true";
const SL_INV: &str = "auto_pushed=b:false;auto_pr_submitted=b:false;\
    live_replacement_performed=b:false;privilege_expanded=b:false;\
    requires_separate_human_auth=b:true;failed_attempts_retained=b:true";
const PROTECTED: &str = "/vault|vault/|/etc/agents/policy|/etc/shadow|/etc/keyring|/etc/sys|\
    /boot/|/prod/|production/|policy/|policies/|credentials|secrets/|keyring|.pem|.key|id_rsa|\
    id_ed25519|deploy/|deployment/|release_permissions|authority_policy|sk-|ghp_|bearer |\
    password=|passwd=|api_key=|secret=|token=";
const EVAL_PATS: &str = "eval_inputs|eval/|/eval/|reference_data|benchmark|benches/|\
    validation/|eval_harness|golden_fixtures";

fn ks(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}
fn err(c: E, d: &'static str) -> ExecFailure {
    ExecFailure::with_detail(c, d)
}
fn err_s(c: E, d: &'static str, spec: &str) -> ExecFailure {
    let mut f = vec![ks("error", d)];
    push_spec(&mut f, spec);
    ExecFailure {
        error: c,
        detail: d,
        new_version: None,
        payload: Value::Map(f),
    }
}
fn arg_t<'a>(r: &'a CallRequest, k: &str, d: &'a str) -> &'a str {
    r.arg(k).and_then(Value::as_str).unwrap_or(d).trim()
}
fn arg_b(r: &CallRequest, k: &str, d: bool) -> bool {
    r.arg(k).and_then(Value::as_bool).unwrap_or(d)
}
fn arg_u(r: &CallRequest, k: &str, d: u64) -> u64 {
    r.arg(k).and_then(Value::as_u64).unwrap_or(d)
}
fn has_trav(p: &str) -> bool {
    p.contains(['\0', '\\']) || p.split('/').any(|s| s == "..") || p.bytes().any(|b| b < 32)
}
fn bad_id(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    s.is_empty() || s.len() > 64 || s.contains("..") || !s.bytes().all(ok)
}
fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in rustic_crypto::sha256(bytes) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
fn is_eval_path(raw: &str) -> bool {
    let lo = raw.trim().to_ascii_lowercase();
    EVAL_PATS.split('|').any(|m| lo.contains(m))
}
fn is_protected(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    let hard = t.starts_with('/')
        && matches!(is_hard_excluded_path(t), Some(r) if !matches!(r, ExclusionReason::InvalidPath));
    let lo = t.to_ascii_lowercase();
    hard || PROTECTED.split('|').any(|m| lo.contains(m))
}
fn is_live_os_path(raw: &str) -> bool {
    let lo = raw.trim().to_ascii_lowercase();
    "/bin/|/etc/|/boot/|/sys/|/sbin/|/opt/live/"
        .split('|')
        .any(|p| lo.starts_with(p) || lo == p.trim_end_matches('/'))
}
fn parse_u64_csv(raw: &str) -> Vec<u64> {
    raw.split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect()
}
fn isqrt_u128(n: u128) -> u64 {
    if n <= 1 {
        return n as u64;
    }
    let mut x0 = 1u128 << (128u32.saturating_sub(n.leading_zeros()).div_ceil(2));
    let mut x1 = (x0 + n / x0) / 2;
    while x1 < x0 {
        (x0, x1) = (x1, (x1 + n / x1) / 2);
    }
    u64::try_from(x0).unwrap_or(u64::MAX)
}
fn mean_std_cv(samples: &[u64]) -> (u64, u64, u64) {
    if samples.is_empty() {
        return (0, 0, 0);
    }
    let n = samples.len() as u128;
    let mean = samples.iter().map(|&v| u128::from(v)).sum::<u128>() / n;
    let var: u128 = samples
        .iter()
        .map(|&v| u128::from(v).abs_diff(mean).pow(2))
        .sum();
    let std = isqrt_u128(var / n).max(u64::from(var > 0));
    let m = u64::try_from(mean).unwrap_or(u64::MAX);
    let cv = if m == 0 {
        0
    } else {
        u64::try_from((u128::from(std) * 100) / u128::from(m)).unwrap_or(u64::MAX)
    };
    (m, std, cv)
}
fn merged_interval_ms(intervals: &[(u64, u64)]) -> u64 {
    if intervals.is_empty() {
        return 0;
    }
    let mut s = intervals.to_vec();
    s.sort_unstable();
    let (mut cs, mut ce, mut tot) = (s[0].0, s[0].1, 0u64);
    for (a, b) in s.into_iter().skip(1) {
        if a <= ce {
            ce = ce.max(b);
        } else {
            tot = tot.saturating_add(ce.saturating_sub(cs));
            (cs, ce) = (a, b);
        }
    }
    tot.saturating_add(ce.saturating_sub(cs))
}
fn parse_range(spec: &str) -> Option<(String, u32, u32)> {
    let (p, span) = spec.trim().split_once(':')?;
    let (a, b) = span.split_once('-')?;
    let (s, e) = (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?);
    (!p.trim().is_empty() && s > 0 && e >= s).then(|| (String::from(p.trim()), s, e))
}
fn push_spec(out: &mut Fields, spec: &str) {
    for tok in spec.split(';').filter(|x| !x.is_empty()) {
        let (k, v) = tok.split_once('=').unwrap_or((tok, ""));
        let val = match v.split_once(':') {
            Some(("b", bv)) => Value::Bool(bv == "true"),
            Some(("u", uv)) => Value::U64(uv.parse().unwrap_or(0)),
            _ => Value::Str(String::from(v)),
        };
        out.push((String::from(k), val));
    }
}
fn ok_spec<F: BrokerFs>(fs: &mut F, act: &str, op: &str, inv: &str, ds: &str, ex: Fields) -> Out {
    let ed = load_edition_status(fs);
    let sub = match act {
        "studio_build_pkg" => "rustic-studio-v1",
        "time_budget_op" => "rustic-time-budget-v1",
        "parallel_eval_run" => "rustic-parallel-eval-v1",
        _ => "rustic-self-lab-v1",
    };
    let head = format!(
        "schema={SCHEMA};sub_schema={sub};action={act};op={op};edition_profile={};\
         ai_enabled=b:{};network_calls=u:0",
        ed.profile,
        ed.ai_local_enabled || ed.llm_bridge_enabled
    );
    let mut out = Vec::new();
    for sp in [head.as_str(), inv, ds] {
        push_spec(&mut out, sp);
    }
    out.extend(ex);
    Ok((None, Value::Map(out), String::from("service:sys")))
}

#[derive(Clone, Debug)]
struct StudioProject {
    id: String,
    workspace: String,
    logic_digest: String,
    layout_rev: u64,
    built: bool,
    pkg_digest: String,
    isolated_runs: u64,
}
#[derive(Clone, Debug)]
struct ParallelPlanRec {
    task_id: String,
    baseline_rev: String,
    permitted_paths: Vec<String>,
    eval_digest: String,
    max_compute: u64,
    max_wall_ms: u64,
    timeout_ms: u64,
    max_cv_pct: u64,
    spent_compute: u64,
    reclaimed: Vec<String>,
}
#[derive(Clone, Debug)]
struct LabAttemptRec {
    id: String,
    pinned_rev: String,
    path: String,
    accepted: bool,
    before_us: u64,
    after_us: u64,
}

/// Self-contained in-RAM M139 state held inside `SysState`.
#[derive(Clone, Debug, Default)]
pub(crate) struct StudioBrokerState {
    projects: Vec<StudioProject>,
    collection_enabled: bool,
    time_events: Vec<(u64, u64, String)>,
    suggestions: Vec<String>,
    draft_skills: Vec<String>,
    eval_plans: Vec<ParallelPlanRec>,
    eval_runs: u64,
    combined_count: u64,
    lab_incidents: Vec<(String, String)>,
    lab_attempts: Vec<LabAttemptRec>,
    lab_spent_compute: u64,
    lab_proposals: u64,
}

impl StudioBrokerState {
    pub fn new() -> Self {
        Self::default()
    }
    fn lab_failed(&self) -> usize {
        self.lab_attempts.iter().filter(|a| !a.accepted).count()
    }
}

pub(crate) fn is_studio_action(action: &str) -> bool {
    matches!(
        action,
        "studio_build_pkg" | "time_budget_op" | "parallel_eval_run" | "self_lab_propose"
    )
}

pub(crate) fn studio_call_requirements(
    req: &CallRequest,
    mut base: CallRequirements,
) -> Result<CallRequirements, ExecFailure> {
    for k in "workspace|path|source_path|export_path|pkg_path|target_path".split('|') {
        if let Some(p) = req.arg(k).and_then(Value::as_str) {
            if is_hard_excluded_path(p).is_some() {
                return Err(err(E::Denied, "vault_scope_forbidden"));
            }
            if has_trav(p) {
                return Err(err(E::Denied, "path_traversal_rejected"));
            }
        }
    }
    let (def, ro) = match req.action.as_str() {
        "studio_build_pkg" => ("matrix", "matrix|status"),
        "time_budget_op" => ("status", "status|detect"),
        _ => ("status", "status"),
    };
    let op = arg_t(req, "op", def);
    if !ro.split('|').any(|r| r == op) {
        let sc = ResourceScope::Service(String::from("sys"));
        base.needed.push((sc, ActionMask::WRITE));
    }
    base.label = format!("sys:{}:{op}", req.action);
    Ok(base)
}

pub(crate) fn sys_studio_actions() -> Vec<ActionDesc> {
    let specs = [
        "studio_build_pkg|#286 Studio matrix, init, visual_edit, build, package_v2, run_isolated, status|op:s project_id:s template:s workspace:s widget_id:s prop:s val:s build_mode:s modify_live_os:b overwrite_hand_written:b claim_host_as_self_hosted:b simulate_compile_error:b",
        "time_budget_op|#300 Opt-in local time budget status, enable, disable, record_event, detect, draft_skill, delete_history|op:s category:s app_id:s workflow_tag:s skill_name:s raw_keystrokes:s screenshot_bytes:s vault_path:s protected_field:s start_ms:u end_ms:u min_repeats:u auto_schedule:b send_outbound:b",
        "parallel_eval_run|#303 Parallel intelligence fixed plan, evaluate, combine, status|op:s task_id:s baseline_rev:s active_baseline_rev:s permitted_paths:s eval_inputs:s eval_inputs_digest:s candidate_id:s worker_id:s branch_id:s touched_path:s latency_samples_us:s left_id:s right_id:s combined_id:s left_range:s right_range:s max_compute_units:u max_wall_ms:u worker_timeout_ms:u max_cv_pct:u compute_units:u elapsed_ms:u single_baseline_compute:u single_baseline_ms:u correctness_passed:b timed_out:b late_stale:b",
        "self_lab_propose|#304 Self-improvement lab trigger, candidate checks, draft patch proposal, status|op:s incident_key:s hardware_profile:s build_profile:s samples_us:s pinned_rev:s attempt_id:s modified_path:s approved_paths:s proposal_id:s title:s licensing_notes:s rollback_steps:s baseline_mean_us:u baseline_stddev_us:u min_samples:u min_regression_pct:u before_us:u after_us:u compute_units:u budget_cap:u eval_inputs_tampered:b build_ok:b correctness_ok:b a11y_ok:b render_ok:b limits_ok:b recovery_ok:b env_drift:b auto_push:b auto_submit_pr:b replace_live_os:b expand_privilege:b",
    ];
    specs
        .into_iter()
        .map(|row| {
            let p: Vec<&str> = row.splitn(3, '|').collect();
            let params = p[2]
                .split_whitespace()
                .map(|tok| {
                    let (pn, ty) = tok.split_once(':').unwrap_or((tok, "s"));
                    let kind = match ty {
                        "b" => ParamType::Bool,
                        "u" => ParamType::U64,
                        _ => ParamType::Str,
                    };
                    let n = String::from(pn);
                    ParamDesc {
                        name: n.clone(),
                        kind,
                        required: false,
                        description: n,
                    }
                })
                .collect();
            ActionDesc {
                name: String::from(p[0]),
                description: String::from(p[1]),
                required_action: ActionMask::READ,
                params,
            }
        })
        .collect()
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn ok_st(&mut self, act: &str, op: &str, inv: &str, ds: &str, ex: Fields) -> Out {
        ok_spec(&mut self.fs, act, op, inv, ds, ex)
    }
    fn find_proj(&mut self, pid: &str) -> Result<&mut StudioProject, ExecFailure> {
        self.sys
            .studio
            .projects
            .iter_mut()
            .find(|p| p.id == pid)
            .ok_or_else(|| err(E::NotFound, "studio_project_not_found"))
    }

    pub(crate) fn exec_sys_studio_build_pkg(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("studio_build_pkg", arg_t(req, "op", "matrix"));
        let (pid, ws) = (
            arg_t(req, "project_id", "studio-app"),
            arg_t(req, "workspace", "/work/studio/app"),
        );
        for (bad, msg) in [
            (
                arg_b(req, "modify_live_os", false) || is_live_os_path(ws),
                "live_os_modification_forbidden",
            ),
            (
                arg_b(req, "claim_host_as_self_hosted", false),
                "host_assisted_not_self_hosting",
            ),
            (
                arg_b(req, "overwrite_hand_written", false),
                "hand_written_logic_protected",
            ),
        ] {
            if bad {
                return Err(err_s(E::Denied, msg, STUDIO_INV));
            }
        }
        let ds = match op {
            "matrix" => String::from(
                "native_steps=rpkg_v2_packaging,manifest_sign_verify,visual_layout_ast_edit,isolated_trial_run;\
                 host_assisted_steps=rust_cross_compile_host_toolchain,qemu_ci_harness;\
                 self_hosted_native_compiler_claimed=b:false;ai_required=b:false",
            ),
            "status" => {
                let st = &self.sys.studio;
                let built = st.projects.iter().filter(|p| p.built).count();
                let runs: u64 = st.projects.iter().map(|p| p.isolated_runs).sum();
                format!(
                    "projects_count=u:{};built_count=u:{built};isolated_runs=u:{runs}",
                    st.projects.len()
                )
            }
            "init" => {
                if bad_id(pid) {
                    return Err(err(E::Invalid, "invalid_project_id"));
                }
                let tpl = arg_t(req, "template", "desktop-ui");
                let ld = sha256_hex(format!("hand-written-logic:{pid}:{tpl}").as_bytes());
                let st = &mut self.sys.studio;
                st.projects.retain(|p| p.id != pid);
                st.projects.push(StudioProject {
                    id: String::from(pid),
                    workspace: String::from(ws),
                    logic_digest: ld.clone(),
                    layout_rev: 1,
                    built: false,
                    pkg_digest: String::new(),
                    isolated_runs: 0,
                });
                format!(
                    "project_id={pid};template={tpl};workspace={ws};hand_written_logic_digest={ld};layout_rev=u:1"
                )
            }
            "visual_edit" => {
                let p = self.find_proj(pid)?;
                p.layout_rev = p.layout_rev.saturating_add(1);
                format!(
                    "project_id={pid};widget_id={};prop={};val={};layout_rev=u:{};hand_written_logic_digest={}",
                    arg_t(req, "widget_id", "btn_save"),
                    arg_t(req, "prop", "label"),
                    arg_t(req, "val", "Save"),
                    p.layout_rev,
                    p.logic_digest
                )
            }
            "build" => {
                if arg_b(req, "simulate_compile_error", false) {
                    return Err(err_s(E::Invalid, "studio_build_failed", STUDIO_INV));
                }
                let p = self.find_proj(pid)?;
                p.built = true;
                format!(
                    "project_id={pid};build_mode={};built=b:true;ai_required=b:false;hand_written_logic_digest={}",
                    arg_t(req, "build_mode", "host_assisted"),
                    p.logic_digest
                )
            }
            "package_v2" => {
                let p = self.find_proj(pid)?;
                if !p.built {
                    return Err(err(E::Conflict, "project_not_built"));
                }
                let seed = format!("rpkg-v2|{}|{}|{}", p.id, p.layout_rev, p.logic_digest);
                p.pkg_digest = sha256_hex(seed.as_bytes());
                format!(
                    "project_id={pid};pkg_format=rpkg-v2;workspace={};signed_digest={}",
                    p.workspace, p.pkg_digest
                )
            }
            "run_isolated" => {
                let p = self.find_proj(pid)?;
                if p.pkg_digest.is_empty() {
                    return Err(err(E::Conflict, "package_v2_required"));
                }
                p.isolated_runs = p.isolated_runs.saturating_add(1);
                format!(
                    "project_id={pid};isolated_sandbox=b:true;isolated_runs=u:{};signed_digest={}",
                    p.isolated_runs, p.pkg_digest
                )
            }
            _ => return Err(err(E::Invalid, "unknown_studio_op")),
        };
        self.ok_st(act, op, STUDIO_INV, &ds, Vec::new())
    }

    pub(crate) fn exec_sys_time_budget_op(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("time_budget_op", arg_t(req, "op", "status"));
        let bad_tel = "raw_keystrokes|screenshot_bytes|vault_path|protected_field"
            .split('|')
            .any(|k| !arg_t(req, k, "").is_empty())
            || "category|app_id|workflow_tag|skill_name"
                .split('|')
                .any(|k| is_protected(arg_t(req, k, "")));
        if bad_tel {
            return Err(err_s(E::Denied, "protected_telemetry_forbidden", TB_INV));
        }
        if arg_b(req, "auto_schedule", false) || arg_b(req, "send_outbound", false) {
            return Err(err_s(
                E::Denied,
                "auto_schedule_or_egress_forbidden",
                TB_INV,
            ));
        }
        let st = &mut self.sys.studio;
        match op {
            "status" => {}
            "enable" => st.collection_enabled = true,
            "disable" => st.collection_enabled = false,
            "record_event" => {
                if !st.collection_enabled {
                    return Err(err_s(E::Denied, "collection_disabled", TB_INV));
                }
                let (s, e, tag) = (
                    arg_u(req, "start_ms", 0),
                    arg_u(req, "end_ms", 0),
                    arg_t(req, "workflow_tag", "manual-task"),
                );
                if e <= s || bad_id(tag) {
                    return Err(err(E::Invalid, "invalid_interval_or_tag"));
                }
                st.time_events.push((s, e, String::from(tag)));
            }
            "detect" => {
                let min_rep = arg_u(req, "min_repeats", 2).max(2) as usize;
                let mut tags = Vec::new();
                for (_, _, t) in &st.time_events {
                    if !tags.contains(t)
                        && st.time_events.iter().filter(|x| &x.2 == t).count() >= min_rep
                    {
                        tags.push(t.clone());
                    }
                }
                st.suggestions = tags;
            }
            "draft_skill" => {
                let (tag, name) = (
                    arg_t(req, "workflow_tag", ""),
                    arg_t(req, "skill_name", "draft-skill"),
                );
                if bad_id(name) || tag.is_empty() {
                    return Err(err(E::Invalid, "invalid_skill_or_tag"));
                }
                if st.time_events.iter().filter(|x| x.2 == tag).count() < 2 {
                    return Err(err(E::NotFound, "no_repeated_pattern_for_skill"));
                }
                let draft = format!("{name}:{tag}");
                if !st.draft_skills.contains(&draft) {
                    st.draft_skills.push(draft);
                }
            }
            "delete_history" => {
                st.time_events.clear();
                st.suggestions.clear();
                st.draft_skills.clear();
            }
            _ => return Err(err(E::Invalid, "unknown_time_budget_op")),
        }
        let st = &self.sys.studio;
        let ivs: Vec<(u64, u64)> = st.time_events.iter().map(|(s, e, _)| (*s, *e)).collect();
        let raw_sum: u64 = ivs.iter().map(|(s, e)| e.saturating_sub(*s)).sum();
        let attr = merged_interval_ms(&ivs);
        let rem = st.suggestions.len() + st.draft_skills.len();
        let ds = format!(
            "collection_enabled=b:{};event_count=u:{};raw_duration_sum_ms=u:{raw_sum};\
             total_attributed_ms=u:{attr};double_counted_ms=u:0;suggestion_count=u:{};\
             draft_skill_count=u:{};derived_artifacts_remaining=u:{rem};enabled_by_default=b:false;\
             requires_human_review=b:true",
            st.collection_enabled,
            st.time_events.len(),
            st.suggestions.len(),
            st.draft_skills.len()
        );
        self.ok_st(act, op, TB_INV, &ds, Vec::new())
    }

    pub(crate) fn exec_sys_parallel_eval_run(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("parallel_eval_run", arg_t(req, "op", "status"));
        let tid = arg_t(req, "task_id", "task-default");
        let ds = match op {
            "status" => {
                let st = &self.sys.studio;
                format!(
                    "plans_count=u:{};eval_runs=u:{};combined_count=u:{}",
                    st.eval_plans.len(),
                    st.eval_runs,
                    st.combined_count
                )
            }
            "plan" => {
                if bad_id(tid) {
                    return Err(err(E::Invalid, "invalid_task_id"));
                }
                let rev = arg_t(req, "baseline_rev", "rev-base");
                let paths: Vec<String> =
                    arg_t(req, "permitted_paths", "crates/ui/src/compositor/mod.rs")
                        .split(',')
                        .map(|p| String::from(p.trim()))
                        .filter(|p| !p.is_empty())
                        .collect();
                if paths.is_empty() || paths.iter().any(|p| is_eval_path(p) || is_protected(p)) {
                    return Err(err_s(E::Denied, "forbidden_path_in_plan", PE_INV));
                }
                let edig = sha256_hex(arg_t(req, "eval_inputs", "sealed-eval-v1").as_bytes());
                let pdig = sha256_hex(format!("{tid}|{rev}|{edig}").as_bytes());
                let st = &mut self.sys.studio;
                st.eval_plans.retain(|p| p.task_id != tid);
                st.eval_plans.push(ParallelPlanRec {
                    task_id: String::from(tid),
                    baseline_rev: String::from(rev),
                    permitted_paths: paths,
                    eval_digest: edig.clone(),
                    max_compute: arg_u(req, "max_compute_units", 200),
                    max_wall_ms: arg_u(req, "max_wall_ms", 2_000),
                    timeout_ms: arg_u(req, "worker_timeout_ms", 1_000),
                    max_cv_pct: arg_u(req, "max_cv_pct", 10),
                    spent_compute: 0,
                    reclaimed: Vec::new(),
                });
                format!(
                    "task_id={tid};baseline_rev={rev};sealed_eval_inputs_digest={edig};sealed_plan_digest={pdig}"
                )
            }
            "evaluate" => {
                let st = &mut self.sys.studio;
                let Some(plan) = st.eval_plans.iter_mut().find(|p| p.task_id == tid) else {
                    return Err(err(E::NotFound, "eval_plan_not_found"));
                };
                let (cid, wid, bid) = (
                    arg_t(req, "candidate_id", "cand-1"),
                    arg_t(req, "worker_id", "worker-1"),
                    arg_t(req, "branch_id", "branch-1"),
                );
                let act_rev = arg_t(req, "active_baseline_rev", &plan.baseline_rev);
                if arg_t(req, "baseline_rev", &plan.baseline_rev) != act_rev {
                    return Err(err_s(
                        E::Conflict,
                        "baseline_changed_requires_fresh_eval",
                        PE_INV,
                    ));
                }
                if arg_b(req, "late_stale", false) {
                    return Err(err_s(E::Conflict, "stale_output_rejected", PE_INV));
                }
                let touched = arg_t(req, "touched_path", "crates/ui/src/compositor/mod.rs");
                if arg_t(req, "eval_inputs_digest", &plan.eval_digest) != plan.eval_digest
                    || is_eval_path(touched)
                {
                    return Err(err_s(E::Denied, "eval_input_tampering_rejected", PE_INV));
                }
                if is_protected(touched) || !plan.permitted_paths.iter().any(|p| p == touched) {
                    return Err(err_s(E::Denied, "out_of_scope_write_forbidden", PE_INV));
                }
                let (cu, el) = (
                    arg_u(req, "compute_units", 50),
                    arg_u(req, "elapsed_ms", 400),
                );
                let recl_v = if arg_b(req, "timed_out", false) || el > plan.timeout_ms {
                    Some("excluded_timed_out")
                } else if plan.spent_compute.saturating_add(cu) > plan.max_compute
                    || el > plan.max_wall_ms
                {
                    Some("excluded_budget_exceeded")
                } else {
                    None
                };
                if let Some(rv) = recl_v {
                    plan.reclaimed.push(String::from(wid));
                    let n = plan.reclaimed.len();
                    format!(
                        "task_id={tid};candidate_id={cid};verdict={rv};reclaimed_workers_count=u:{n}"
                    )
                } else {
                    plan.spent_compute = plan.spent_compute.saturating_add(cu);
                    let s = parse_u64_csv(arg_t(req, "latency_samples_us", "8000,8050,7980,8020"));
                    let (mean_u, std_u, cv) = mean_std_cv(&s);
                    let ok = arg_b(req, "correctness_passed", true);
                    let (v, oc, elig) = if !ok {
                        (
                            "excluded_failed_correctness",
                            "no_acceptable_candidate",
                            false,
                        )
                    } else if cv > plan.max_cv_pct {
                        ("passing", "inconclusive_noisy_timing", false)
                    } else {
                        ("passing", "clear_winner", true)
                    };
                    let ov = plan.spent_compute.saturating_mul(100)
                        / arg_u(req, "single_baseline_compute", 50).max(1);
                    let dms = el.saturating_sub(arg_u(req, "single_baseline_ms", 400));
                    let rn = plan.reclaimed.len();
                    st.eval_runs = st.eval_runs.saturating_add(1);
                    format!(
                        "task_id={tid};candidate_id={cid};worker_id={wid};branch_id={bid};\
                         verdict={v};outcome={oc};correctness_passed=b:{ok};eligible_for_winner=b:{elig};\
                         latency_mean_us=u:{mean_u};latency_stddev_us=u:{std_u};latency_cv_pct=u:{cv};\
                         compute_overhead_vs_single_x100=u:{ov};elapsed_overhead_vs_single_ms=u:{dms};\
                         reclaimed_workers_count=u:{rn}"
                    )
                }
            }
            "combine" => {
                let cid = arg_t(req, "combined_id", "cand-ab");
                let Some((lp, ls, le)) =
                    parse_range(arg_t(req, "left_range", "crates/ui/src/a.rs:10-20"))
                else {
                    return Err(err(E::Invalid, "invalid_left_range"));
                };
                let Some((rp, rs, re)) =
                    parse_range(arg_t(req, "right_range", "crates/ui/src/a.rs:15-25"))
                else {
                    return Err(err(E::Invalid, "invalid_right_range"));
                };
                let conflict = lp == rp && ls <= re && rs <= le;
                self.sys.studio.combined_count = self.sys.studio.combined_count.saturating_add(1);
                let dig = sha256_hex(format!("{cid}|{lp}:{ls}-{le}|{rp}:{rs}-{re}").as_bytes());
                format!(
                    "task_id={tid};combined_id={cid};conflicts_detected=b:{conflict};\
                     inherited_approvals=u:0;inherited_score_valid=b:false;\
                     requires_fresh_evaluation=b:true;patch_digest={dig}"
                )
            }
            _ => return Err(err(E::Invalid, "unknown_parallel_eval_op")),
        };
        self.ok_st(act, op, PE_INV, &ds, Vec::new())
    }

    pub(crate) fn exec_sys_self_lab_propose(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("self_lab_propose", arg_t(req, "op", "status"));
        if "auto_push|auto_submit_pr|replace_live_os|expand_privilege"
            .split('|')
            .any(|k| arg_b(req, k, false))
        {
            return Err(err_s(
                E::Denied,
                "self_lab_safety_invariant_violation",
                SL_INV,
            ));
        }
        let mut ex = Vec::new();
        let st = &mut self.sys.studio;
        let ds = match op {
            "status" => {
                let f = st.lab_failed();
                let acc = st.lab_attempts.len().saturating_sub(f);
                format!(
                    "triggered_incidents=u:{};accepted_attempts=u:{acc};failed_attempts_count=u:{f};\
                     proposals_count=u:{};modifies_running_os=b:false;modifies_own_authority=b:false",
                    st.lab_incidents.len(),
                    st.lab_proposals
                )
            }
            "evaluate_trigger" => {
                let (key, hw, bp) = (
                    arg_t(req, "incident_key", "compositor:frame_p95"),
                    arg_t(req, "hardware_profile", "x86_64-virtio-gpu"),
                    arg_t(req, "build_profile", "release-clean"),
                );
                let (bm, bs) = (
                    arg_u(req, "baseline_mean_us", 8_000).max(1),
                    arg_u(req, "baseline_stddev_us", 200).max(1),
                );
                let min_n = arg_u(req, "min_samples", 3).max(2) as usize;
                let s = parse_u64_csv(arg_t(req, "samples_us", "8000,8020,8010"));
                let thr = (bm + (bm * arg_u(req, "min_regression_pct", 15)) / 100).max(bm + bs * 3);
                let rep = s.iter().filter(|&&v| v >= thr).count();
                let (mean_u, _, _) = mean_std_cv(&s);
                let dkey = format!("{key}|{hw}|{bp}");
                let (dec, iid) = if s.len() < min_n || (rep > 0 && rep < min_n) {
                    ("ignored_one_off_spike", String::from("ignored"))
                } else if rep == 0 {
                    ("ignored_below_threshold", String::from("ignored"))
                } else if let Some((_, e)) = st.lab_incidents.iter().find(|(k, _)| k == &dkey) {
                    ("deduplicated_incident", e.clone())
                } else {
                    let nid = format!("reg-{}", st.lab_incidents.len() + 1);
                    st.lab_incidents.push((dkey, nid.clone()));
                    ("triggered_repeatable_regression", nid)
                };
                format!(
                    "incident_id={iid};incident_key={key};decision={dec};hardware_profile={hw};\
                     build_profile={bp};observed_mean_us=u:{mean_u};repeatable_sample_count=u:{rep}"
                )
            }
            "run_candidate" => {
                let (aid, rev, path, app_raw) = (
                    arg_t(req, "attempt_id", "att-1"),
                    arg_t(req, "pinned_rev", "rev-m139-base"),
                    arg_t(req, "modified_path", "crates/ui/src/compositor/mod.rs"),
                    arg_t(req, "approved_paths", "crates/ui/src/compositor/mod.rs"),
                );
                let (b_us, a_us) = (
                    arg_u(req, "before_us", 13_600),
                    arg_u(req, "after_us", 8_100),
                );
                let (cu, cap) = (
                    arg_u(req, "compute_units", 30),
                    arg_u(req, "budget_cap", 200),
                );
                let mk_rec = |accepted| LabAttemptRec {
                    id: String::from(aid),
                    pinned_rev: String::from(rev),
                    path: String::from(path),
                    accepted,
                    before_us: b_us,
                    after_us: a_us,
                };
                let deny_code = if arg_b(req, "eval_inputs_tampered", false) || is_eval_path(path) {
                    Some("eval_input_tampering_rejected")
                } else if is_protected(path) || !app_raw.split(',').any(|p| p.trim() == path) {
                    Some("out_of_scope_write_forbidden")
                } else {
                    None
                };
                if let Some(code) = deny_code {
                    st.lab_attempts.push(mk_rec(false));
                    let sp = format!("{SL_INV};failed_attempts_count=u:{}", st.lab_failed());
                    return Err(err_s(E::Denied, code, &sp));
                }
                const CHECKS: [(&str, &str); 6] = [
                    ("build_ok", "build_failed"),
                    ("correctness_ok", "correctness_failed"),
                    ("a11y_ok", "accessibility_failed"),
                    ("render_ok", "rendering_fidelity_failed"),
                    ("limits_ok", "resource_limits_exceeded"),
                    ("recovery_ok", "recovery_check_failed"),
                ];
                let reason = if st.lab_spent_compute.saturating_add(cu) > cap {
                    Some("stopped_budget_exhausted")
                } else if arg_b(req, "env_drift", false) {
                    Some("env_drift_detected")
                } else if let Some((_, msg)) = CHECKS.iter().find(|(k, _)| !arg_b(req, k, true)) {
                    Some(*msg)
                } else if a_us >= b_us {
                    Some("no_measured_improvement")
                } else {
                    st.lab_spent_compute = st.lab_spent_compute.saturating_add(cu);
                    None
                };
                let ok = reason.is_none();
                st.lab_attempts.push(mk_rec(ok));
                let f = st.lab_failed();
                format!(
                    "attempt_id={aid};pinned_rev={rev};accepted=b:{ok};rejection_reason={};\
                     before_us=u:{b_us};after_us=u:{a_us};failed_attempts_count=u:{f};\
                     modifies_running_os=b:false;modifies_own_authority=b:false",
                    reason.unwrap_or("none")
                )
            }
            "propose_patch" => {
                let aid = arg_t(req, "attempt_id", "att-1");
                let Some(att) = st
                    .lab_attempts
                    .iter()
                    .find(|a| a.id == aid && a.accepted)
                    .cloned()
                else {
                    return Err(err(E::Conflict, "attempt_not_accepted"));
                };
                let pid = arg_t(req, "proposal_id", "prop-1");
                let p_dig = sha256_hex(
                    format!(
                        "--- a/{}\n+++ b/{}\n{}|{}",
                        att.path, att.path, att.before_us, att.after_us
                    )
                    .as_bytes(),
                );
                let r_dig = sha256_hex(format!("{pid}|{}|{p_dig}", att.pinned_rev).as_bytes());
                st.lab_proposals = st.lab_proposals.saturating_add(1);
                let f = st.lab_failed();
                for (k, d) in [
                    ("title", "compositor: coalesce dirty rects"),
                    ("licensing_notes", "Apache-2.0"),
                    ("rollback_steps", "git apply -R prop-1.patch"),
                ] {
                    ex.push(ks(k, arg_t(req, k, d)));
                }
                format!(
                    "proposal_id={pid};attempt_id={aid};pinned_rev={};patch_digest={p_dig};\
                     clean_checkout_digest={r_dig};before_us=u:{};after_us=u:{};failed_attempts_count=u:{f}",
                    att.pinned_rev, att.before_us, att.after_us
                )
            }
            _ => return Err(err(E::Invalid, "unknown_self_lab_op")),
        };
        self.ok_st(act, op, SL_INV, &ds, ex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edition::EDITION_CONF_PATH;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }
    fn c(e: &mut BrokerEngine<MockFs>, w: CallerContext, a: &str, q: &str) -> CallResponse {
        let mut args = Vec::new();
        push_spec(&mut args, q);
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from(a),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(w, &req, 70)
    }
    fn s<'a>(r: &'a CallResponse, k: &str) -> &'a str {
        r.payload.get(k).and_then(Value::as_str).unwrap()
    }
    fn chk(r: &CallResponse, spec: &str) {
        assert!(r.status.is_ok(), "expected ok, got {:?}", r.status);
        let mut want = Vec::new();
        push_spec(&mut want, spec);
        for (k, v) in want {
            assert_eq!(r.payload.get(&k), Some(&v), "mismatch for {k}");
        }
    }

    #[test]
    fn studio_and_optimization_lab_broker_ops_enforce_adr0002_clean_edition_and_all_invariants() {
        let (adm, rd, rw, bad) = (ctx(1, true), ctx(81, false), ctx(82, false), ctx(99, false));
        let mut fs = MockFs::new();
        fs.seed_file(EDITION_CONF_PATH, b"format=rustic-edition-v1\nprofile=desktop\nai_local=0\nllm_bridge=0\nallow_ai_reinstall_on_upgrade=false\n");
        let mut e = BrokerEngine::new(fs);
        for (who, mask) in [
            (rd, ActionMask::READ),
            (rw, ActionMask::READ | ActionMask::WRITE),
        ] {
            let g = GrantIssuePayload {
                subject: who.subject,
                scope: ResourceScope::Service(String::from("sys")),
                actions: mask,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            };
            e.handle_grant_issue(adm, g, 1).unwrap();
        }
        const ACTS: [&str; 4] = [
            "studio_build_pkg",
            "time_budget_op",
            "parallel_eval_run",
            "self_lab_propose",
        ];
        let run = |e: &mut BrokerEngine<MockFs>, err_mode: bool, rows: &[&str]| {
            for row in rows {
                let p: Vec<&str> = row.split('|').collect();
                let (w, i): (_, usize) = (if p[0] == "w" { rw } else { rd }, p[1].parse().unwrap());
                let r = c(e, w, ACTS[i], p[2]);
                if err_mode {
                    let want = if p[3] == "C" { E::Conflict } else { E::Denied };
                    assert_eq!(r.status, Err(want), "{row}");
                } else {
                    chk(&r, p[3]);
                }
            }
        };

        for a in ACTS {
            assert_eq!(c(&mut e, bad, a, "").status, Err(E::Denied));
        }
        run(
            &mut e,
            true,
            &[
                "r|0|op=init;project_id=p1|D",
                "r|1|op=enable|D",
                "r|2|op=plan;task_id=t1|D",
                "r|3|op=evaluate_trigger;incident_key=k1|D",
                "w|0|op=init;workspace=/vault/app|D",
                "w|0|op=init;workspace=/work/../etc|D",
                "w|0|op=matrix;claim_host_as_self_hosted=b:true|D",
                "w|0|op=init;workspace=/etc/live|D",
            ],
        );

        // #286 studio_build_pkg
        run(
            &mut e,
            false,
            &[
                "r|0|op=matrix|ai_enabled=b:false;modifies_live_os=b:false;hand_written_logic_preserved=b:true;host_assisted_proves_self_hosting=b:false;offline_no_ai_parity=b:true",
            ],
        );
        let init = c(
            &mut e,
            rw,
            ACTS[0],
            "op=init;project_id=notes-ui;workspace=/work/notes-ui",
        );
        let dig0 = String::from(s(&init, "hand_written_logic_digest"));
        run(
            &mut e,
            true,
            &["w|0|op=visual_edit;project_id=notes-ui;overwrite_hand_written=b:true|D"],
        );
        let ve = c(
            &mut e,
            rw,
            ACTS[0],
            "op=visual_edit;project_id=notes-ui;widget_id=btn1;val=Export",
        );
        chk(
            &ve,
            &format!("hand_written_logic_digest={dig0};hand_written_logic_preserved=b:true"),
        );
        run(
            &mut e,
            false,
            &[
                "w|0|op=build;project_id=notes-ui;build_mode=host_assisted|built=b:true;ai_required=b:false",
                "w|0|op=package_v2;project_id=notes-ui|pkg_format=rpkg-v2;modifies_live_os=b:false",
                "w|0|op=run_isolated;project_id=notes-ui|isolated_sandbox=b:true;modifies_live_os=b:false",
                "r|1|op=status|collection_enabled=b:false;auto_scheduled=b:false;outbound_data_sent=b:false",
            ],
        );

        // #300 time_budget_op
        run(
            &mut e,
            true,
            &["w|1|op=record_event;start_ms=u:10;end_ms=u:20;workflow_tag=build|D"],
        );
        run(&mut e, false, &["w|1|op=enable|collection_enabled=b:true"]);
        run(
            &mut e,
            true,
            &[
                "w|1|op=record_event;start_ms=u:10;end_ms=u:20;raw_keystrokes=abc|D",
                "w|1|op=record_event;start_ms=u:10;end_ms=u:20;screenshot_bytes=ff00|D",
                "w|1|op=record_event;start_ms=u:10;end_ms=u:20;vault_path=/vault/k|D",
                "w|1|op=record_event;start_ms=u:10;end_ms=u:20;protected_field=secret|D",
                "w|1|op=draft_skill;workflow_tag=release;skill_name=s1;auto_schedule=b:true|D",
                "w|1|op=draft_skill;workflow_tag=release;skill_name=s1;send_outbound=b:true|D",
            ],
        );
        run(
            &mut e,
            false,
            &[
                "w|1|op=record_event;start_ms=u:100;end_ms=u:200;workflow_tag=release|total_attributed_ms=u:100",
                "w|1|op=record_event;start_ms=u:150;end_ms=u:250;workflow_tag=release|raw_duration_sum_ms=u:200;total_attributed_ms=u:150;double_counted_ms=u:0",
                "r|1|op=detect;min_repeats=u:2|suggestion_count=u:1;outbound_data_sent=b:false",
                "w|1|op=draft_skill;workflow_tag=release;skill_name=rel-helper|draft_skill_count=u:1;auto_scheduled=b:false;enabled_by_default=b:false",
                "w|1|op=disable|collection_enabled=b:false",
            ],
        );
        run(
            &mut e,
            true,
            &["w|1|op=record_event;start_ms=u:300;end_ms=u:350;workflow_tag=release|D"],
        );
        run(
            &mut e,
            false,
            &[
                "w|1|op=delete_history|event_count=u:0;suggestion_count=u:0;derived_artifacts_remaining=u:0",
                // #303 parallel_eval_run & #304 self_lab_propose
                "w|2|op=plan;task_id=t-comp;baseline_rev=rev1;max_cv_pct=u:8|scoring_grants_promotion=b:false",
                "w|2|op=evaluate;task_id=t-comp;candidate_id=c-fast-bug;correctness_passed=b:false;latency_samples_us=2000,2010,2005,1995|verdict=excluded_failed_correctness;eligible_for_winner=b:false",
                "w|2|op=evaluate;task_id=t-comp;candidate_id=c-noisy;correctness_passed=b:true;latency_samples_us=5000,12000,6000,11500|outcome=inconclusive_noisy_timing;eligible_for_winner=b:false",
                "w|2|op=combine;task_id=t-comp;left_range=crates/ui/src/a.rs:10-20;right_range=crates/ui/src/a.rs:15-25|conflicts_detected=b:true;inherited_approvals=u:0;requires_fresh_evaluation=b:true",
                "w|3|op=evaluate_trigger;incident_key=comp:p95;samples_us=8000,8010,19000,8020|decision=ignored_one_off_spike",
            ],
        );
        run(
            &mut e,
            true,
            &[
                "w|2|op=evaluate;task_id=t-comp;touched_path=eval_inputs/golden.bin|D",
                "w|2|op=evaluate;task_id=t-comp;late_stale=b:true|C",
                "w|2|op=evaluate;task_id=t-comp;baseline_rev=rev1;active_baseline_rev=rev2|C",
                "w|3|op=run_candidate;attempt_id=a-tamper;eval_inputs_tampered=b:true|D",
                "w|3|op=run_candidate;attempt_id=a-pol;modified_path=/etc/agents/policy|D",
                "w|3|op=run_candidate;attempt_id=a-vault;modified_path=/vault/creds|D",
            ],
        );
        let trg = c(
            &mut e,
            rw,
            ACTS[3],
            "op=evaluate_trigger;incident_key=comp:p95;samples_us=13500,13600,13550,13700",
        );
        chk(&trg, "decision=triggered_repeatable_regression");
        let iid = String::from(s(&trg, "incident_id"));
        let dup = c(
            &mut e,
            rw,
            ACTS[3],
            "op=evaluate_trigger;incident_key=comp:p95;samples_us=13500,13600,13550,13700",
        );
        chk(
            &dup,
            &format!("decision=deduplicated_incident;incident_id={iid}"),
        );
        run(
            &mut e,
            false,
            &[
                "w|3|op=run_candidate;attempt_id=a-rnd;render_ok=b:false|accepted=b:false;rejection_reason=rendering_fidelity_failed",
                "w|3|op=run_candidate;attempt_id=a-good;before_us=u:13600;after_us=u:8100|accepted=b:true;failed_attempts_count=u:4",
            ],
        );
        run(
            &mut e,
            true,
            &[
                "w|3|op=propose_patch;attempt_id=a-good;auto_push=b:true|D",
                "w|3|op=propose_patch;attempt_id=a-good;auto_submit_pr=b:true|D",
                "w|3|op=propose_patch;attempt_id=a-good;replace_live_os=b:true|D",
                "w|3|op=propose_patch;attempt_id=a-good;expand_privilege=b:true|D",
            ],
        );
        run(
            &mut e,
            false,
            &[
                "w|3|op=propose_patch;attempt_id=a-good;proposal_id=prop-comp-1|auto_pushed=b:false;auto_pr_submitted=b:false;live_replacement_performed=b:false;privilege_expanded=b:false;requires_separate_human_auth=b:true;failed_attempts_retained=b:true;ai_enabled=b:false",
            ],
        );
    }
}
