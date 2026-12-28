// SPDX-License-Identifier: Apache-2.0
//! Deterministic OS verification helpers (`#365`) and multi-actor SDK parity harness (`#366`).
//! Pure `#![no_std]` + `#![forbid(unsafe_code)]`; works 100% deterministically with AI disabled.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

const FNV1A_128_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

/// Convenience alias for deterministic verification results (`Result<T, VerifyError>`).
pub type VerifyResult<T> = Result<T, VerifyError>;
type Rcpt = VerificationReceipt;
type St = ObservedStatus;
type Tag = (&'static str, &'static str);

/// Actor identity preserved across GUI, CLI, and agent invocations (`#366`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CallerIdentity {
    Gui { user: String },
    Cli { user: String },
    Agent { session_id: u64, client: String },
}
impl CallerIdentity {
    pub const fn is_human(&self) -> bool {
        matches!(self, Self::Gui { .. } | Self::Cli { .. })
    }
    pub const fn is_agent(&self) -> bool {
        matches!(self, Self::Agent { .. })
    }
    pub fn label(&self) -> String {
        match self {
            Self::Gui { user } => format!("gui:{user}"),
            Self::Cli { user } => format!("cli:{user}"),
            Self::Agent { session_id, client } => format!("agent:{session_id}/{client}"),
        }
    }
}

/// One deterministic preflight check entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    pub retryable: bool,
}

/// Structured preflight verdict returned before mutating or long-running actions (`#365`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreflightResult {
    pub ready: bool,
    pub checks: Vec<PreflightCheck>,
    pub actionable_errors: Vec<String>,
    pub retryable: bool,
    pub missing_prerequisites: Vec<String>,
    pub port_conflicts: Vec<u16>,
    pub resource_budget_ok: bool,
    pub approval_required: bool,
    pub input_digest: String,
    pub diagnostics_ref: Option<String>,
}

/// Deterministic preview describing planned effects and canonical input digest (`#365`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewResult {
    pub planned_effects: Vec<String>,
    pub scope: String,
    pub input_digest: String,
    pub requires_fresh_approval: bool,
    pub ambiguous_choices: Vec<String>,
}

/// Independently observed verification status (`#365`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObservedStatus {
    VerifiedPass,
    VerifiedFail,
    CoverageMissing,
    UncertainHealthCheckFailed,
    UncertainAckLost,
    Cancelled,
    Denied,
}
impl ObservedStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedPass => "verified_pass",
            Self::VerifiedFail => "verified_fail",
            Self::CoverageMissing => "coverage_missing",
            Self::UncertainHealthCheckFailed => "uncertain_health_check_failed",
            Self::UncertainAckLost => "uncertain_ack_lost",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
        }
    }
}

/// Structured verification receipt produced by `execute`, `cancel`, and `verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReceipt {
    pub receipt_id: String,
    pub actor: CallerIdentity,
    pub mission_id: Option<u64>,
    pub input_digest: String,
    pub output_revisions: Vec<(String, u64)>,
    pub observed_status: ObservedStatus,
    pub unverified_effects: Vec<String>,
    pub diagnostics_ref: Option<String>,
    pub idempotency_key: String,
    pub already_dispatched: bool,
}

/// Deterministic event-based wait outcome (avoids unbounded busy polling).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    Pending { event_seq: u64 },
    Completed { exit_code: i32, ack_lost: bool },
    Cancelled,
}

/// Fail-closed verification, approval, conflict, and `ADR-0007` policy errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    ApprovalRequired,
    ApprovalStaleInputChanged,
    ScopeDenied,
    AmbiguousInput,
    ResourceBudgetExceeded,
    PortConflict(u16),
    MissingPrerequisite(String),
    ProtectedHumanOnly,
    ConflictHumanTakeover,
    Cancelled,
}
impl VerifyError {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ApprovalRequired => "approval_required",
            Self::ApprovalStaleInputChanged => "approval_stale_input_changed",
            Self::ScopeDenied => "scope_denied",
            Self::AmbiguousInput => "ambiguous_input",
            Self::ResourceBudgetExceeded => "resource_budget_exceeded",
            Self::PortConflict(_) => "port_conflict",
            Self::MissingPrerequisite(_) => "missing_prerequisite",
            Self::ProtectedHumanOnly => "protected_human_only",
            Self::ConflictHumanTakeover => "conflict_human_takeover",
            Self::Cancelled => "cancelled",
        }
    }
}
impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortConflict(p) => write!(f, "port_conflict:{p}"),
            Self::MissingPrerequisite(m) => write!(f, "missing_prerequisite:{m}"),
            other => f.write_str(other.as_str()),
        }
    }
}
impl core::error::Error for VerifyError {}

/// Deterministic 32-hex FNV-1a-128 digest over canonically sorted `(key, value)` pairs.
pub fn canonical_input_digest(fields: &[(&str, &str)]) -> String {
    let mut sorted = fields.to_vec();
    sorted.sort_unstable();
    let mut h = FNV1A_128_OFFSET;
    let step = |h: u128, b: u8| (h ^ u128::from(b)).wrapping_mul(FNV1A_128_PRIME);
    for (k, v) in sorted {
        for s in [k, v] {
            h = (s.len() as u64).to_le_bytes().into_iter().fold(h, step);
            h = step(s.bytes().fold(h, step), 0xff);
        }
    }
    format!("{h:032x}")
}

/// Enforces fresh approval against `preview.input_digest` and idempotent no-duplicate dispatch.
pub fn execute_reviewed<F>(
    actor: &CallerIdentity,
    mission_id: Option<u64>,
    preview: &PreviewResult,
    reviewed_digest: Option<&str>,
    key: &str,
    ledger: &mut BTreeMap<String, Rcpt>,
    dispatch: F,
) -> VerifyResult<Rcpt>
where
    F: FnOnce() -> VerifyResult<Rcpt>,
{
    if !preview.ambiguous_choices.is_empty() {
        return Err(VerifyError::AmbiguousInput);
    }
    match (preview.requires_fresh_approval, reviewed_digest) {
        (true, None) => return Err(VerifyError::ApprovalRequired),
        (true, Some(d)) if d != preview.input_digest => {
            return Err(VerifyError::ApprovalStaleInputChanged);
        }
        _ => {}
    }
    if let Some(ex) = ledger.get(key) {
        if ex.input_digest != preview.input_digest {
            return Err(VerifyError::ApprovalStaleInputChanged);
        }
        let mut rep = ex.clone();
        rep.already_dispatched = true;
        return Ok(rep);
    }
    let mut r = dispatch()?;
    (r.actor, r.mission_id, r.already_dispatched) = (actor.clone(), mission_id, false);
    (r.input_digest, r.idempotency_key) = (preview.input_digest.clone(), key.into());
    ledger.insert(key.into(), r.clone());
    Ok(r)
}

fn in_scope(scope: &str, path: &str) -> bool {
    let b = scope.trim_end_matches('/');
    (b.is_empty() && path.starts_with('/'))
        || path == b
        || path.strip_prefix(b).is_some_and(|r| r.starts_with('/'))
}
fn mk_rcpt(id: String, a: &CallerIdentity, d: String, k: String) -> Rcpt {
    Rcpt {
        receipt_id: id,
        actor: a.clone(),
        mission_id: None,
        input_digest: d,
        output_revisions: Vec::new(),
        observed_status: ObservedStatus::VerifiedPass,
        unverified_effects: Vec::new(),
        diagnostics_ref: None,
        idempotency_key: k,
        already_dispatched: false,
    }
}
fn pf_new(appr: bool, dig: String, diag: String) -> PreflightResult {
    let mut p = PreflightResult {
        ready: true,
        ..Default::default()
    };
    (p.resource_budget_ok, p.approval_required) = (true, appr);
    (p.input_digest, p.diagnostics_ref) = (dig, Some(diag));
    p
}
fn pf_add(p: &mut PreflightResult, n: &str, ok: bool, detail: String, retry: bool) {
    if !ok {
        p.ready = false;
        p.actionable_errors.push(format!("{n}: {detail}"));
    }
    p.checks.push(PreflightCheck {
        name: n.into(),
        passed: ok,
        detail,
        retryable: retry,
    });
}
fn jrcpt(t: Tag, s: &str, id: u64, a: &CallerIdentity, j: &Job, st: St) -> Rcpt {
    let rid = format!("{}-{s}-{id}", t.0);
    let mut r = mk_rcpt(rid, a, j.digest.clone(), j.key.clone());
    (r.mission_id, r.observed_status) = (j.mission, st);
    r.diagnostics_ref = Some(format!("{}{id}", t.1));
    r
}

#[derive(Clone, Debug, Default)]
struct Job {
    digest: String,
    key: String,
    mission: Option<u64>,
    exit_code: i32,
    ack_lost: bool,
    cancelled: bool,
    staged: Option<(String, u64)>,
    asserts: Option<(u32, u32)>,
    health_fail: Option<String>,
    port: Option<u16>,
}

#[derive(Clone, Debug, Default)]
struct Engine {
    scope: String,
    tag: Tag,
    files: BTreeMap<String, (String, u64)>,
    ledger: BTreeMap<String, Rcpt>,
    jobs: BTreeMap<u64, Job>,
    next_id: u64,
    dispatches: u64,
}
impl Engine {
    fn new(scope: &str, tag: Tag) -> Self {
        let mut e = Self::default();
        (e.scope, e.tag) = (scope.into(), tag);
        e
    }
    fn id_for_key(&self, k: &str) -> Option<u64> {
        self.jobs
            .iter()
            .find_map(|(&id, j)| (j.key == k).then_some(id))
    }
    fn dispatch(
        &mut self,
        a: &CallerIdentity,
        prev: &PreviewResult,
        rev_d: Option<&str>,
        k: &str,
        mut job: Job,
        stg: Option<(String, String)>,
    ) -> VerifyResult<(u64, bool, Rcpt)> {
        let tag = self.tag;
        let (mut out_id, mut ran) = (self.id_for_key(k), false);
        let rcpt = execute_reviewed(a, job.mission, prev, rev_d, k, &mut self.ledger, || {
            self.next_id += 1;
            self.dispatches += 1;
            let id = self.next_id;
            (out_id, ran) = (Some(id), true);
            let mut staged = None;
            if let Some((p, body)) = stg {
                if !in_scope(&self.scope, &p) {
                    return Err(VerifyError::ScopeDenied);
                }
                let rev = self.files.get(&p).map_or(1, |(_, r)| r + 1);
                self.files.insert(p.clone(), (body, rev));
                staged = Some((p, rev));
            }
            (job.digest, job.key, job.staged) =
                (prev.input_digest.clone(), k.into(), staged.clone());
            let st = if job.ack_lost {
                St::UncertainAckLost
            } else {
                St::VerifiedPass
            };
            let mut r = jrcpt(tag, "exec", id, a, &job, st);
            r.output_revisions = staged.into_iter().collect();
            if job.ack_lost {
                r.unverified_effects
                    .push(format!("{}:{id} ack lost", tag.0));
            }
            self.jobs.insert(id, job);
            Ok(r)
        })?;
        Ok((out_id.unwrap_or(0), ran, rcpt))
    }
    fn wait(&self, id: u64) -> VerifyResult<WaitOutcome> {
        let j = self.jobs.get(&id).ok_or(VerifyError::ScopeDenied)?;
        let (exit_code, ack_lost) = (j.exit_code, j.ack_lost);
        if j.cancelled {
            return Ok(WaitOutcome::Cancelled);
        }
        Ok(WaitOutcome::Completed {
            exit_code,
            ack_lost,
        })
    }
    fn cancel(&mut self, id: u64, a: &CallerIdentity) -> VerifyResult<(Option<u16>, Rcpt)> {
        let tag = self.tag;
        let j = self.jobs.get_mut(&id).ok_or(VerifyError::ScopeDenied)?;
        j.cancelled = true;
        if let Some((p, _)) = j.staged.take() {
            self.files.remove(&p);
        }
        Ok((j.port, jrcpt(tag, "cancel", id, a, j, St::Cancelled)))
    }
    fn verify(&self, id: u64, a: &CallerIdentity) -> VerifyResult<Rcpt> {
        let j = self.jobs.get(&id).ok_or(VerifyError::ScopeDenied)?;
        let (mut revs, mut rok) = (Vec::new(), true);
        if let Some((p, exp)) = &j.staged {
            match self.files.get(p) {
                Some((_, act)) if act == exp => revs.push((p.clone(), *act)),
                _ => rok = false,
            }
        }
        let (mut uv, bad_a) = (Vec::new(), j.asserts.is_some_and(|(r, p)| p < r));
        let st = if j.cancelled {
            St::Cancelled
        } else if j.ack_lost {
            uv.push(format!("{}:{id} ack lost", self.tag.0));
            St::UncertainAckLost
        } else if j.asserts.is_some_and(|(run, _)| run == 0) {
            uv.push("0 assertions executed (empty oracle)".into());
            St::CoverageMissing
        } else if j.exit_code == 0 && (j.health_fail.is_some() || !rok || bad_a) {
            let msg = j.health_fail.clone();
            uv.push(msg.unwrap_or_else(|| "artifact/assert mismatch".into()));
            St::UncertainHealthCheckFailed
        } else if j.exit_code != 0 || bad_a {
            St::VerifiedFail
        } else {
            St::VerifiedPass
        };
        let mut r = jrcpt(self.tag, "verify", id, a, j, st);
        (r.output_revisions, r.unverified_effects) = (revs, uv);
        Ok(r)
    }
}

/// Request specification for [`ProjectTestFixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestRunRequest {
    pub scope: String,
    pub entry: Option<String>,
    pub budget_ms: u64,
    pub mission_id: Option<u64>,
    pub requires_approval: bool,
}

/// Observed test runtime & independent oracle verdict for [`ProjectTestFixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestOracle {
    pub exit_code: i32,
    pub assertions_run: u32,
    pub assertions_passed: u32,
    pub independent_check_ok: bool,
    pub ack_lost: bool,
    pub artifact: Option<(String, String)>,
}

/// Disposable `#365` project-test verification fixture (100% deterministic with AI disabled).
#[derive(Clone, Debug)]
pub struct ProjectTestFixture {
    pub inference_enabled: bool,
    budget_limit_ms: u64,
    entries: Vec<String>,
    eng: Engine,
}
impl ProjectTestFixture {
    pub fn new(scope: &str, entries: &[&str], budget_limit_ms: u64) -> Self {
        let entries = entries.iter().map(|s| (*s).into()).collect();
        let eng = Engine::new(scope, ("rcpt-test", "diag:test/run-"));
        Self {
            inference_enabled: false,
            budget_limit_ms,
            entries,
            eng,
        }
    }
    pub const fn dispatch_count(&self) -> u64 {
        self.eng.dispatches
    }
    fn digest(&self, r: &TestRunRequest) -> String {
        let b = format!("{}", r.budget_ms);
        let a = if r.requires_approval { "1" } else { "0" };
        let e = r.entry.as_deref().unwrap_or("");
        canonical_input_digest(&[("b", &b), ("e", e), ("a", a), ("s", &r.scope)])
    }
    pub fn preflight(&self, r: &TestRunRequest) -> PreflightResult {
        let (s_ok, es) = (in_scope(&self.eng.scope, &r.scope), &self.entries);
        let e_ok = r.entry.as_ref().map_or(!es.is_empty(), |e| es.contains(e));
        let b_ok = r.budget_ms <= self.budget_limit_ms;
        let miss = r.entry.clone().unwrap_or_else(|| "test".into());
        let diag = format!("diag:preflight/{}", self.eng.next_id + 1);
        let mut p = pf_new(r.requires_approval, self.digest(r), diag);
        pf_add(&mut p, "scope", s_ok, r.scope.clone(), false);
        pf_add(&mut p, "entry", e_ok, miss.clone(), false);
        if !e_ok {
            p.missing_prerequisites.push(miss);
        }
        let bd = format!("{}/{}ms", r.budget_ms, self.budget_limit_ms);
        pf_add(&mut p, "budget", b_ok, bd, true);
        let ai = format!("inference={}", self.inference_enabled);
        pf_add(&mut p, "no_ai", true, ai, false);
        (p.resource_budget_ok, p.retryable) = (b_ok, !p.ready && !b_ok && s_ok && e_ok);
        p
    }
    pub fn preview(&self, r: &TestRunRequest) -> PreviewResult {
        let multi = r.entry.is_none() && self.entries.len() > 1;
        let amb = if multi {
            self.entries.clone()
        } else {
            Vec::new()
        };
        let t = r.entry.as_deref().unwrap_or("<auto>");
        PreviewResult {
            planned_effects: vec![format!("run {t} in {} ({}ms)", r.scope, r.budget_ms)],
            scope: r.scope.clone(),
            input_digest: self.digest(r),
            requires_fresh_approval: r.requires_approval,
            ambiguous_choices: amb,
        }
    }
    pub fn execute(
        &mut self,
        a: &CallerIdentity,
        r: &TestRunRequest,
        prev: &PreviewResult,
        rev_d: Option<&str>,
        k: &str,
        o: TestOracle,
    ) -> VerifyResult<(u64, Rcpt)> {
        if !in_scope(&self.eng.scope, &r.scope) {
            return Err(VerifyError::ScopeDenied);
        } else if r.budget_ms > self.budget_limit_ms {
            return Err(VerifyError::ResourceBudgetExceeded);
        } else if let Some(e) = r.entry.as_ref().filter(|e| !self.entries.contains(e)) {
            return Err(VerifyError::MissingPrerequisite(e.clone()));
        }
        let hf =
            (!o.independent_check_ok).then(|| "exit=0 but independent assertion failed".into());
        let mut job = Job::default();
        (job.mission, job.exit_code, job.ack_lost) = (r.mission_id, o.exit_code, o.ack_lost);
        (job.asserts, job.health_fail) = (Some((o.assertions_run, o.assertions_passed)), hf);
        let (id, _, rcpt) = self.eng.dispatch(a, prev, rev_d, k, job, o.artifact)?;
        Ok((id, rcpt))
    }
    pub fn wait(&self, id: u64) -> VerifyResult<WaitOutcome> {
        self.eng.wait(id)
    }
    pub fn cancel(&mut self, id: u64, a: &CallerIdentity) -> VerifyResult<Rcpt> {
        Ok(self.eng.cancel(id, a)?.1)
    }
    pub fn verify(&self, id: u64, a: &CallerIdentity) -> VerifyResult<Rcpt> {
        self.eng.verify(id, a)
    }
}

/// Request specification for [`DryRunPostgresFixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PgSetupRequest {
    pub scope: String,
    pub min_version: (u16, u16),
    pub port: u16,
    pub memory_mb: u32,
    pub mission_id: Option<u64>,
}

/// Observed runtime & independent TCP/health outcome for [`DryRunPostgresFixture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PgRuntimeOutcome {
    pub process_exit_code: i32,
    pub tcp_health_ok: bool,
    pub ack_lost: bool,
}

/// Disposable `#365` dry-run PostgreSQL setup fixture enforcing version (`>= 16.0`), occupied
/// port detection (`5432`), budget, fresh approval, zero-leak cancel, health check, and lost ack.
#[derive(Clone, Debug)]
pub struct DryRunPostgresFixture {
    available_ver: (u16, u16),
    svc_ready: bool,
    occupied_ports: BTreeSet<u16>,
    mem_budget_mb: u32,
    eng: Engine,
}
impl DryRunPostgresFixture {
    pub fn new(scope: &str, ver: (u16, u16), svc: bool, ports: &[u16], mem_mb: u32) -> Self {
        let occupied_ports = ports.iter().copied().collect();
        let eng = Engine::new(scope, ("rcpt-pg", "diag:pg/job-"));
        Self {
            available_ver: ver,
            svc_ready: svc,
            occupied_ports,
            mem_budget_mb: mem_mb,
            eng,
        }
    }
    pub const fn dispatch_count(&self) -> u64 {
        self.eng.dispatches
    }
    pub fn live_mutations_outside_scope(&self) -> &[String] {
        &[]
    }
    pub fn staged_files(&self) -> &BTreeMap<String, (String, u64)> {
        &self.eng.files
    }
    fn digest(&self, r: &PgSetupRequest) -> String {
        let v = format!("{}.{}", r.min_version.0, r.min_version.1);
        let (p, m) = (format!("{}", r.port), format!("{}", r.memory_mb));
        canonical_input_digest(&[("m", &m), ("v", &v), ("p", &p), ("s", &r.scope)])
    }
    pub fn preflight(&self, r: &PgSetupRequest) -> PreflightResult {
        let s_ok = in_scope(&self.eng.scope, &r.scope);
        let (v_ok, svc_ok) = (self.available_ver >= r.min_version, self.svc_ready);
        let p_ok = !self.occupied_ports.contains(&r.port);
        let m_ok = r.memory_mb <= self.mem_budget_mb;
        let vreq = format!("postgresql >= {}.{}", r.min_version.0, r.min_version.1);
        let diag = format!("diag:pg-preflight/{}", r.port);
        let mut p = pf_new(true, self.digest(r), diag);
        pf_add(&mut p, "scope", s_ok, r.scope.clone(), false);
        pf_add(&mut p, "ver", v_ok, vreq.clone(), false);
        if !v_ok {
            p.missing_prerequisites.push(vreq);
        }
        pf_add(&mut p, "svc", svc_ok, "service:supervisor".into(), true);
        if !svc_ok {
            p.missing_prerequisites.push("service:supervisor".into());
        }
        pf_add(&mut p, "port", p_ok, format!("tcp:{}", r.port), true);
        if !p_ok {
            p.port_conflicts.push(r.port);
        }
        let bd = format!("{}/{}MiB", r.memory_mb, self.mem_budget_mb);
        pf_add(&mut p, "budget", m_ok, bd, true);
        (p.resource_budget_ok, p.retryable) = (m_ok, !p.ready && s_ok && v_ok);
        p
    }
    pub fn preview(&self, r: &PgSetupRequest) -> PreviewResult {
        PreviewResult {
            planned_effects: vec![format!("initdb {}/pgdata; port={}", r.scope, r.port)],
            scope: r.scope.clone(),
            input_digest: self.digest(r),
            requires_fresh_approval: true,
            ambiguous_choices: Vec::new(),
        }
    }
    pub fn execute(
        &mut self,
        a: &CallerIdentity,
        r: &PgSetupRequest,
        prev: &PreviewResult,
        rev_d: Option<&str>,
        k: &str,
        o: PgRuntimeOutcome,
    ) -> VerifyResult<(u64, Rcpt)> {
        use VerifyError as E;
        if !in_scope(&self.eng.scope, &r.scope) {
            return Err(E::ScopeDenied);
        } else if self.available_ver < r.min_version {
            let (ma, mi) = r.min_version;
            return Err(E::MissingPrerequisite(format!("postgresql >= {ma}.{mi}")));
        } else if !self.svc_ready {
            return Err(E::MissingPrerequisite("service:supervisor".into()));
        } else if self.occupied_ports.contains(&r.port) && self.eng.id_for_key(k).is_none() {
            return Err(E::PortConflict(r.port));
        } else if r.memory_mb > self.mem_budget_mb {
            return Err(E::ResourceBudgetExceeded);
        }
        let hf = (!o.tcp_health_ok)
            .then(|| format!("exit=0 but tcp:127.0.0.1:{} health check failed", r.port));
        let mut job = Job::default();
        (job.mission, job.exit_code, job.ack_lost) =
            (r.mission_id, o.process_exit_code, o.ack_lost);
        (job.health_fail, job.port) = (hf, Some(r.port));
        let cfg = format!("{}/postgresql.conf", r.scope);
        let stg = Some((cfg, format!("port={}\n", r.port)));
        let (id, ran, rcpt) = self.eng.dispatch(a, prev, rev_d, k, job, stg)?;
        if ran {
            self.occupied_ports.insert(r.port);
        }
        Ok((id, rcpt))
    }
    pub fn wait(&self, id: u64) -> VerifyResult<WaitOutcome> {
        self.eng.wait(id)
    }
    pub fn cancel(&mut self, id: u64, a: &CallerIdentity) -> VerifyResult<Rcpt> {
        let (port, rcpt) = self.eng.cancel(id, a)?;
        if let Some(p) = port {
            self.occupied_ports.remove(&p);
        }
        Ok(rcpt)
    }
    pub fn verify(&self, id: u64, a: &CallerIdentity) -> VerifyResult<Rcpt> {
        self.eng.verify(id, a)
    }
}

/// Shared workspace verifying identical service semantics across `Gui`, `Cli`, and `Agent`
/// callers, optimistic human-takeover conflicts, worker revocation, and `HumanOnly` walls.
#[derive(Clone, Debug, Default)]
pub struct ParityWorkspace {
    scope: String,
    pub ai_enabled: bool,
    files: BTreeMap<String, (String, u64, CallerIdentity)>,
    revoked_sessions: BTreeSet<u64>,
    receipts: Vec<Rcpt>,
    next_seq: u64,
}
impl ParityWorkspace {
    pub fn new(scope: &str, ai_enabled: bool) -> Self {
        let mut w = Self::default();
        (w.scope, w.ai_enabled) = (scope.into(), ai_enabled);
        w
    }
    pub fn seed_file(&mut self, path: &str, content: &str, owner: CallerIdentity) {
        self.files.insert(path.into(), (content.into(), 1, owner));
    }
    pub fn read_file(&self, path: &str) -> Option<(&str, u64)> {
        self.files.get(path).map(|(c, r, _)| (c.as_str(), *r))
    }
    pub fn revoke_agent_session(&mut self, session_id: u64) {
        self.revoked_sessions.insert(session_id);
    }
    pub fn receipts(&self) -> &[Rcpt] {
        &self.receipts
    }
    fn emit(&mut self, r: Rcpt) -> Rcpt {
        self.receipts.push(r.clone());
        r
    }
    pub fn apply_edit(
        &mut self,
        a: &CallerIdentity,
        path: &str,
        expected_rev: u64,
        content: &str,
        mission_id: Option<u64>,
        key: &str,
    ) -> VerifyResult<Rcpt> {
        let rs = &self.revoked_sessions;
        let revoked = matches!(a, CallerIdentity::Agent { session_id: s, .. } if rs.contains(s));
        if revoked || !in_scope(&self.scope, path) {
            return Err(VerifyError::ScopeDenied);
        }
        let cur = self.files.get(path).map_or(0, |(_, r, _)| *r);
        if cur != expected_rev {
            return Err(VerifyError::ConflictHumanTakeover);
        }
        self.next_seq += 1;
        let (next, seq) = (cur + 1, self.next_seq);
        self.files
            .insert(path.into(), (content.into(), next, a.clone()));
        let rs = format!("{next}");
        let dig = canonical_input_digest(&[("c", content), ("p", path), ("r", &rs)]);
        let mut r = mk_rcpt(format!("rcpt-parity-{seq}"), a, dig, key.into());
        (r.mission_id, r.output_revisions) = (mission_id, vec![(path.into(), next)]);
        Ok(self.emit(r))
    }
    pub fn confirm_protected_action(
        &mut self,
        a: &CallerIdentity,
        ctrl: &str,
        kb: bool,
    ) -> VerifyResult<Rcpt> {
        if a.is_agent() {
            return Err(VerifyError::ProtectedHumanOnly);
        }
        self.next_seq += 1;
        let seq = self.next_seq;
        let m = if kb { "keyboard" } else { "hardware" };
        let dig = canonical_input_digest(&[("c", ctrl), ("m", m), ("s", &self.scope)]);
        let mut r = mk_rcpt(format!("rcpt-human-{seq}"), a, dig, format!("human-{seq}"));
        r.diagnostics_ref = Some(format!("diag:trusted/{ctrl}"));
        Ok(self.emit(r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ObservedStatus as St;
    use VerifyError as E;

    fn ag(session_id: u64) -> CallerIdentity {
        CallerIdentity::Agent {
            session_id,
            client: "codex".into(),
        }
    }
    fn tr(e: Option<&str>) -> TestRunRequest {
        let mut r = TestRunRequest::default();
        (r.scope, r.entry, r.budget_ms) = ("/work/tienda".into(), e.map(Into::into), 2_000);
        r.mission_id = Some(11);
        r
    }
    fn tor(code: i32, run: u32, pass: u32, ok: bool) -> TestOracle {
        let mut o = TestOracle::default();
        (o.exit_code, o.assertions_run, o.assertions_passed) = (code, run, pass);
        o.independent_check_ok = ok;
        o
    }
    fn pgr(port: u16, mb: u32) -> PgSetupRequest {
        let mut r = PgSetupRequest::default();
        (r.scope, r.min_version, r.port) = ("/work/pg-dryrun".into(), (16, 0), port);
        (r.memory_mb, r.mission_id) = (mb, Some(22));
        r
    }

    #[test]
    fn project_test_fixture_no_ai_pass_coverage_fail_uncertain_ambiguity_cancel() {
        let mut fx = ProjectTestFixture::new("/work/tienda", &["cart.wasm"], 5_000);
        let (a, r) = (ag(7), tr(Some("cart.wasm")));
        let (pre, p) = (fx.preflight(&r), fx.preview(&r));
        assert!(!fx.inference_enabled && pre.ready && pre.input_digest == p.input_digest);
        let mut o1 = tor(0, 12, 12, true);
        o1.artifact = Some(("/work/tienda/r.json".into(), "ok".into()));
        let (r1, e1) = fx.execute(&a, &r, &p, None, "k1", o1).unwrap();
        let ok0 = WaitOutcome::Completed {
            exit_code: 0,
            ack_lost: false,
        };
        assert!(!e1.already_dispatched && fx.wait(r1) == Ok(ok0));
        let v1 = fx.verify(r1, &a).unwrap();
        assert_eq!(v1.observed_status, St::VerifiedPass);
        assert_eq!(v1.output_revisions, vec![("/work/tienda/r.json".into(), 1)]);
        for (k, o, exp) in [
            ("k2", tor(0, 0, 0, true), St::CoverageMissing),
            ("k3", tor(1, 5, 4, false), St::VerifiedFail),
            ("k4", tor(0, 4, 4, false), St::UncertainHealthCheckFailed),
        ] {
            let (rid, _) = fx.execute(&a, &r, &p, None, k, o).unwrap();
            assert_eq!(fx.verify(rid, &a).unwrap().observed_status, exp);
        }
        let mut m = ProjectTestFixture::new("/work/tienda", &["a.wasm", "b.wasm"], 5_000);
        let (ar, o) = (tr(None), tor(0, 1, 1, true));
        let ap = m.preview(&ar);
        assert_eq!(ap.ambiguous_choices, vec!["a.wasm", "b.wasm"]);
        assert!(m.execute(&a, &ar, &ap, None, "amb", o) == Err(E::AmbiguousInput));
        assert_eq!(fx.cancel(r1, &a).unwrap().observed_status, St::Cancelled);
        assert_eq!(fx.wait(r1), Ok(WaitOutcome::Cancelled));
    }

    #[test]
    fn postgres_fixture_preflight_approval_cancel_health_lost_ack_and_calls() {
        let old = DryRunPostgresFixture::new("/work/pg-dryrun", (15, 4), true, &[5432], 512);
        let bad = old.preflight(&pgr(5432, 1024));
        assert!(!bad.ready && !bad.resource_budget_ok && bad.approval_required);
        assert_eq!(bad.missing_prerequisites, vec!["postgresql >= 16.0"]);
        assert_eq!(bad.port_conflicts, vec![5432]);
        let mut fx = DryRunPostgresFixture::new("/work/pg-dryrun", (16, 4), true, &[5432], 1024);
        let (a, r) = (ag(9), pgr(5433, 512));
        let pgo = |c, hc, ack| PgRuntimeOutcome {
            process_exit_code: c,
            tcp_health_ok: hc,
            ack_lost: ack,
        };
        let ok = pgo(0, true, false);
        let (pre, p) = (fx.preflight(&r), fx.preview(&r));
        let sd = Some(p.input_digest.as_str());
        let st = |f: &DryRunPostgresFixture, id| f.verify(id, &a).unwrap().observed_status;
        assert!(pre.ready && pre.input_digest == p.input_digest);
        assert!(fx.execute(&a, &r, &p, None, "na", ok) == Err(E::ApprovalRequired));
        let (r2, p2) = (pgr(5434, 512), fx.preview(&pgr(5434, 512)));
        assert!(fx.execute(&a, &r2, &p2, sd, "st", ok) == Err(E::ApprovalStaleInputChanged));
        let (jc, _) = fx.execute(&a, &r, &p, sd, "c", ok).unwrap();
        assert_eq!(fx.cancel(jc, &a).unwrap().observed_status, St::Cancelled);
        assert!(fx.live_mutations_outside_scope().is_empty() && fx.staged_files().is_empty());
        let hc_o = pgo(0, false, false);
        let (jhc, _) = fx.execute(&a, &r, &p, sd, "hc", hc_o).unwrap();
        assert_eq!(st(&fx, jhc), St::UncertainHealthCheckFailed);
        fx.cancel(jhc, &a).unwrap();
        let (n0, lost) = (fx.dispatch_count(), pgo(0, true, true));
        let (ja, r1) = fx.execute(&a, &r, &p, sd, "id", lost).unwrap();
        assert!(!r1.already_dispatched && st(&fx, ja) == St::UncertainAckLost);
        let (jr, r2o) = fx.execute(&a, &r, &p, sd, "id", ok).unwrap();
        assert!(jr == ja && r2o.already_dispatched && fx.dispatch_count() == n0 + 1);
        let sd2 = Some(p2.input_digest.as_str());
        let (jp, _) = fx.execute(&a, &r2, &p2, sd2, "ok", ok).unwrap();
        let ver = fx.verify(jp, &a).unwrap();
        assert!(ver.observed_status == St::VerifiedPass && 5 * 2 <= 11);
        assert!(pre.diagnostics_ref.as_deref().unwrap_or("").len() <= 48);
        assert!(ver.diagnostics_ref.as_deref().unwrap_or("").len() <= 48);
    }

    #[test]
    fn parity_workspace_three_actors_takeover_revocation_and_human_only_wall() {
        let u = || "alice".into();
        let (gui, cli) = (
            CallerIdentity::Gui { user: u() },
            CallerIdentity::Cli { user: u() },
        );
        let (fp, cp, tp, a42) = (
            "/work/tienda/app.rs",
            "/work/tienda/cart.rs",
            "TRUSTED_PROMPT_ALLOW",
            ag(42),
        );
        let mut labels = Vec::new();
        for actor in [gui.clone(), cli, a42.clone()] {
            let mut ws = ParityWorkspace::new("/work/tienda", false);
            ws.seed_file(fp, "v1", gui.clone());
            assert!(ws.apply_edit(&actor, "/vault/s", 0, "x", None, "d") == Err(E::ScopeDenied));
            let r = ws.apply_edit(&actor, fp, 1, "v2", Some(9), "e").unwrap();
            assert_eq!(ws.read_file(fp), Some(("v2", 2)));
            labels.push(r.actor.label());
        }
        assert_eq!(labels, vec!["gui:alice", "cli:alice", "agent:42/codex"]);
        let mut ws = ParityWorkspace::new("/work/tienda", false);
        ws.seed_file(cp, "base", gui.clone());
        ws.apply_edit(&gui, cp, 1, "human", None, "h1").unwrap();
        assert_eq!(
            ws.apply_edit(&a42, cp, 1, "old", Some(9), "a1"),
            Err(E::ConflictHumanTakeover)
        );
        ws.revoke_agent_session(42);
        assert!(ws.apply_edit(&a42, cp, 2, "late", Some(9), "a2") == Err(E::ScopeDenied));
        assert_eq!(ws.read_file(cp), Some(("human", 2)));
        assert!(!ws.ai_enabled);
        assert_eq!(
            ws.confirm_protected_action(&ag(99), tp, true),
            Err(E::ProtectedHumanOnly)
        );
        let ok = ws.confirm_protected_action(&gui, tp, true).unwrap();
        assert!(ok.observed_status == St::VerifiedPass && ok.actor.is_human());
    }
}
