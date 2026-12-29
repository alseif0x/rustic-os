// SPDX-License-Identifier: Apache-2.0
//! Shell CLI parity for RusticOS Continuum (`#358` Desktop Objective View & `#253` Task Resume)
//! over `service:context-engine` and `service:agent` (`ShellRBus`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{intent_cmds::validate_scope, m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const MAX_TEXT: usize = 256;
const MAX_IDENT: usize = 64;
const USAGE: &str =
    "usage: continuum [list|inspect|impact|preview|compare|discard|apply|resume|handoff] ...";

/// Appends the `continuum` command summary to shell `help` output.
pub(crate) fn write_continuum_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  continuum [list|inspect|impact|preview|compare|discard|apply|resume|handoff]  Continuum recovery & task resume\n",
    );
}

#[derive(Default)]
struct Args(Vec<(String, Value)>);
impl Args {
    fn s(&mut self, k: &str, v: &str) {
        self.0.push((String::from(k), Value::Str(String::from(v))));
    }
    fn u(&mut self, k: &str, v: u64) {
        self.0.push((String::from(k), Value::U64(v)));
    }
    fn b(&mut self, k: &str, v: bool) {
        self.0.push((String::from(k), Value::Bool(v)));
    }
}

fn call_svc(
    rbus: &mut impl ShellRBus,
    svc: &str,
    action: &str,
    args: &Args,
    confirmed: bool,
    label: &str,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from(svc),
        action: String::from(action),
        resource: format!("service:{svc}"),
        args: args.0.clone(),
        expected_version: None,
        idempotency_key: None,
        confirmed,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(err) => Err(format!("{label}: {}", call_error_detail(&resp, err))),
    }
}

fn chk_text<'a>(raw: &'a str, max: usize, fld: &str) -> Result<&'a str, String> {
    let ok =
        !raw.trim().is_empty() && raw.len() <= max && !raw.bytes().any(|b| b < 0x20 || b == 0x7f);
    ok.then_some(raw)
        .ok_or_else(|| format!("continuum: invalid {fld}"))
}

fn chk_u64(raw: &str, min: u64, fld: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|&n| n >= min)
        .ok_or_else(|| format!("continuum: invalid {fld} '{raw}'"))
}

fn chk_hex64(raw: &str) -> Result<&str, String> {
    let ok = raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then_some(raw)
        .ok_or_else(|| String::from("continuum: --digest must be 64 hex chars"))
}

struct Cli<'a> {
    pos: Vec<&'a str>,
    opts: Vec<(&'a str, &'a str)>,
    flags: Vec<&'a str>,
}
impl<'a> Cli<'a> {
    fn parse(rest: &'a [String], vals: &str, bools: &str, u: &str) -> Result<Self, String> {
        let has = |csv: &str, k: &str| !csv.is_empty() && csv.split(',').any(|x| x == k);
        let (mut pos, mut opts, mut flags, mut i) = (Vec::new(), Vec::new(), Vec::new(), 0);
        while i < rest.len() {
            if let Some(k) = rest[i].strip_prefix("--") {
                if has(vals, k) {
                    i += 1;
                    opts.push((k, rest.get(i).ok_or_else(|| String::from(u))?.as_str()));
                } else if has(bools, k) && !flags.contains(&k) {
                    flags.push(k);
                } else {
                    return Err(String::from(u));
                }
            } else {
                pos.push(rest[i].as_str());
            }
            i += 1;
        }
        Ok(Self { pos, opts, flags })
    }
    fn one(&self, name: &str, u: &str) -> Result<Option<&'a str>, String> {
        let mut found = None;
        for &(k, v) in &self.opts {
            if k == name {
                if found.is_some() {
                    return Err(String::from(u));
                }
                found = Some(v);
            }
        }
        Ok(found)
    }
    fn has(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }
}

fn gs<'a>(v: &'a Value, k: &str, d: &'a str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or(d)
}
fn gu(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}
fn gb(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn emit_cli_or(resp: &Value, fallback: &str, out: &mut Vec<u8>) {
    let txt = resp
        .get("rendered_cli")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    out.extend_from_slice(txt.as_bytes());
    if !txt.ends_with('\n') {
        out.push(b'\n');
    }
}

fn push_opt_space(cli: &Cli<'_>, a: &mut Args, u: &str) -> Result<(), String> {
    if let Some(sp) = cli.one("space", u)? {
        a.s("space_id", chk_text(sp, MAX_IDENT, "space_id")?);
    }
    Ok(())
}

fn call_ctx(
    rbus: &mut impl ShellRBus,
    act: &str,
    a: &Args,
    conf: bool,
    lbl: &str,
) -> Result<Value, String> {
    call_svc(rbus, "context-engine", act, a, conf, lbl)
}

fn cmd_list(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    const U: &str = "usage: continuum list [--space <id>] [--mode objective|process]";
    let cli = Cli::parse(rest, "space,mode", "", U)?;
    if !cli.pos.is_empty() {
        return Err(String::from(U));
    }
    let mut a = Args::default();
    push_opt_space(&cli, &mut a, U)?;
    if let Some(m) = cli.one("mode", U)? {
        if !matches!(m, "objective" | "process") {
            return Err(String::from(U));
        }
        a.s("view_mode", m);
    }
    let r = call_ctx(rbus, "continuum_list", &a, false, "continuum list")?;
    let fb = format!(
        "continuum list mode={} space={} count={}",
        gs(&r, "view_mode", "objective"),
        gs(&r, "space_id", "-"),
        gu(&r, "objective_count")
    );
    emit_cli_or(&r, &fb, out);
    Ok(())
}

fn cmd_inspect(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    const U: &str =
        "usage: continuum inspect [objective_id] [--project <id>] [--query <text>] [--space <id>]";
    let cli = Cli::parse(rest, "project,query,space", "", U)?;
    if cli.pos.len() > 1 {
        return Err(String::from(U));
    }
    let mut a = Args::default();
    if let Some(&id) = cli.pos.first() {
        a.s("objective_id", chk_text(id, MAX_IDENT, "objective_id")?);
    }
    if let Some(p) = cli.one("project", U)? {
        a.s("project_id", chk_text(p, MAX_IDENT, "project_id")?);
    }
    if let Some(q) = cli.one("query", U)? {
        a.s("query", chk_text(q, MAX_TEXT, "query")?);
    }
    push_opt_space(&cli, &mut a, U)?;
    let r = call_ctx(rbus, "continuum_inspect", &a, false, "continuum inspect")?;
    emit_cli_or(
        &r,
        &format!(
            "continuum inspect timeline_count={}",
            gu(&r, "timeline_count")
        ),
        out,
    );
    Ok(())
}

fn cmd_target_op(
    action: &str,
    sub: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let u = format!("usage: continuum {sub} <op_id> [--scope <path>] [--space <id>]");
    let cli = Cli::parse(rest, "scope,space", "", &u)?;
    if cli.pos.len() != 1 {
        return Err(u);
    }
    let mut a = Args::default();
    a.s(
        "target_op_id",
        chk_text(cli.pos[0], MAX_IDENT, "target_op_id")?,
    );
    if let Some(sc) = cli.one("scope", &u)? {
        a.s("scope", validate_scope(sc)?);
    }
    push_opt_space(&cli, &mut a, &u)?;
    let r = call_ctx(rbus, action, &a, false, &format!("continuum {sub}"))?;
    let fb = format!(
        "continuum {sub} plan={} live_writes={} approval_digest={}",
        gu(&r, "plan_id"),
        gu(&r, "live_writes"),
        gs(&r, "approval_digest", "-")
    );
    emit_cli_or(&r, &fb, out);
    Ok(())
}

fn cmd_compare_or_discard(
    action: &str,
    sub: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let u = format!("usage: continuum {sub} [plan_id] [--space <id>]");
    let cli = Cli::parse(rest, "space", "", &u)?;
    if cli.pos.len() > 1 {
        return Err(u);
    }
    let mut a = Args::default();
    if let Some(&pid) = cli.pos.first() {
        a.u("plan_id", chk_u64(pid, 1, "plan_id")?);
    }
    push_opt_space(&cli, &mut a, &u)?;
    let r = call_ctx(rbus, action, &a, false, &format!("continuum {sub}"))?;
    let fb = format!(
        "continuum {sub} phase={} stale={} live_writes={}",
        gs(&r, "phase", "-"),
        gb(&r, "stale"),
        gu(&r, "live_writes")
    );
    emit_cli_or(&r, &fb, out);
    Ok(())
}

fn cmd_apply(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    const U: &str = "usage: continuum apply --digest <64-hex> --key <idempotency_key> [--plan <id>] [--confirm] [--space <id>]";
    let cli = Cli::parse(rest, "digest,key,plan,space", "confirm", U)?;
    if !cli.pos.is_empty() {
        return Err(String::from(U));
    }
    let dig = cli.one("digest", U)?.ok_or_else(|| String::from(U))?;
    let key = cli.one("key", U)?.ok_or_else(|| String::from(U))?;
    let mut a = Args::default();
    a.s("approval_digest", chk_hex64(dig)?);
    a.s(
        "idempotency_key",
        chk_text(key, MAX_IDENT, "idempotency_key")?,
    );
    if let Some(pid) = cli.one("plan", U)? {
        a.u("plan_id", chk_u64(pid, 1, "plan_id")?);
    }
    push_opt_space(&cli, &mut a, U)?;
    let r = call_ctx(
        rbus,
        "continuum_apply",
        &a,
        cli.has("confirm"),
        "continuum apply",
    )?;
    let fb = format!(
        "continuum apply applied={} tx={} correction_op={} live_smoke={}",
        gb(&r, "applied"),
        gu(&r, "tx_id"),
        gu(&r, "correction_op_id"),
        gb(&r, "live_smoke_passed")
    );
    emit_cli_or(&r, &fb, out);
    Ok(())
}

fn cmd_resume(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    const U: &str = "usage: continuum resume [list|review|apply|dismiss|opt-out-app|opt-out-project|handoff|benchmark|pause|stop] [project_id] [--target <id>] [--human-requested] [--space <id>]";
    let cli = Cli::parse(rest, "target,space", "human-requested", U)?;
    if cli.pos.len() > 2 {
        return Err(String::from(U));
    }
    let raw_mode = cli.pos.first().copied().unwrap_or("list");
    let rpc_mode = match raw_mode {
        "list" => "list",
        "review" => "review",
        "apply" | "resume" => "resume",
        "dismiss" => "dismiss",
        "opt-out-app" => "opt_out_app",
        "opt-out-project" => "opt_out_project",
        "handoff" => "handoff",
        "benchmark" => "benchmark",
        "pause" => "pause_objective",
        "stop" => "stop_objective",
        _ => return Err(String::from(U)),
    };
    let mut a = Args::default();
    a.s("mode", rpc_mode);
    if let Some(&pid) = cli.pos.get(1) {
        a.s("project_id", chk_text(pid, MAX_IDENT, "project_id")?);
    }
    if let Some(t) = cli.one("target", U)? {
        a.s("target", chk_text(t, MAX_IDENT, "target")?);
    }
    if cli.has("human-requested") {
        a.b("human_requested", true);
    }
    push_opt_space(&cli, &mut a, U)?;
    let r = call_ctx(rbus, "continuum_resume", &a, false, "continuum resume")?;
    let line = format!(
        "continuum resume mode={} project={} revived_grants={} restarted_agents={} shell_replayed={}\n",
        gs(&r, "mode", rpc_mode),
        gs(&r, "project_id", "-"),
        gu(&r, "revived_grants"),
        gu(&r, "restarted_agent_processes"),
        gu(&r, "executed_commands_on_restore")
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_handoff(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    const U: &str =
        "usage: continuum handoff <intent_id> <new_worker> [--mission <id>] [--reason <text>]";
    let cli = Cli::parse(rest, "mission,reason", "", U)?;
    if cli.pos.len() != 2 {
        return Err(String::from(U));
    }
    let mut a = Args::default();
    a.u("intent_id", chk_u64(cli.pos[0], 1, "intent_id")?);
    a.s("new_worker", chk_text(cli.pos[1], MAX_IDENT, "new_worker")?);
    if let Some(m) = cli.one("mission", U)? {
        a.u("new_mission_id", chk_u64(m, 1, "new_mission_id")?);
    }
    if let Some(reason) = cli.one("reason", U)? {
        a.s("reason", chk_text(reason, MAX_TEXT, "reason")?);
    }
    let r = call_svc(
        rbus,
        "agent",
        "intent_handoff",
        &a,
        false,
        "continuum handoff",
    )?;
    let line = format!(
        "continuum handoff intent={} worker={} state={} attempt={} revived_grants=0\n",
        gu(&r, "intent_id"),
        gs(&r, "active_worker", cli.pos[1]),
        gs(&r, "state", "running"),
        gu(&r, "attempt_id")
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Executes `continuum [list|inspect|impact|preview|compare|discard|apply|resume|handoff] ...`.
pub(crate) fn cmd_continuum(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    match args.first().map(String::as_str) {
        None | Some("list") => cmd_list(args.get(1..).unwrap_or(&[]), rbus, out),
        Some("inspect") => cmd_inspect(&args[1..], rbus, out),
        Some("impact") => cmd_target_op("continuum_impact", "impact", &args[1..], rbus, out),
        Some("preview") => cmd_target_op("continuum_preview", "preview", &args[1..], rbus, out),
        Some("compare") => {
            cmd_compare_or_discard("continuum_compare", "compare", &args[1..], rbus, out)
        }
        Some("discard") => {
            cmd_compare_or_discard("continuum_discard", "discard", &args[1..], rbus, out)
        }
        Some("apply") => cmd_apply(&args[1..], rbus, out),
        Some("resume") => cmd_resume(&args[1..], rbus, out),
        Some("handoff") => cmd_handoff(&args[1..], rbus, out),
        Some(_) => Err(String::from(USAGE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    #[derive(Default)]
    struct MockBus {
        offline: bool,
        calls: Vec<CallRequest>,
        fail_next: Option<&'static str>,
    }
    fn vs(s: &str) -> Value {
        Value::Str(String::from(s))
    }
    fn map(items: &[(&str, Value)]) -> Value {
        Value::Map(
            items
                .iter()
                .map(|(k, v)| (String::from(*k), v.clone()))
                .collect(),
        )
    }
    impl ShellRBus for MockBus {
        fn available(&self) -> bool {
            !self.offline
        }
        fn mcp_pid(&self) -> u64 {
            1
        }
        fn clock_ticks(&self) -> u64 {
            1000
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![String::from("context-engine")])
        }
        fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
            Err(RBusError::Unsupported)
        }
        fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push(req.clone());
            if let Some(code) = self.fail_next.take() {
                return Ok(CallResponse {
                    status: Err(RBusError::Denied),
                    new_version: None,
                    payload: map(&[("error", vs(code))]),
                    audit_seq: 1,
                });
            }
            let cli = |s| map(&[("rendered_cli", vs(s))]);
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("context-engine", "continuum_list") => {
                    cli("continuum list mode=objective count=1 [OBSERVED]\n")
                }
                ("context-engine", "continuum_inspect") => {
                    cli("continuum inspect [OBSERVED] intent_001\n")
                }
                ("context-engine", "continuum_impact") => {
                    cli("continuum impact target=op_001 live_writes=0\n")
                }
                ("context-engine", "continuum_preview") => {
                    cli("continuum preview target=op_001 live_writes=0 candidate_smoke=true\n")
                }
                ("context-engine", "continuum_compare") => {
                    cli("continuum compare plan=1 stale=false live_writes=0\n")
                }
                ("context-engine", "continuum_discard") => {
                    cli("continuum discard phase=discarded live_writes=0\n")
                }
                ("context-engine", "continuum_apply") => map(&[
                    ("applied", Value::Bool(true)),
                    ("tx_id", Value::U64(1)),
                    ("correction_op_id", Value::U64(1000)),
                    ("live_smoke_passed", Value::Bool(true)),
                ]),
                ("context-engine", "continuum_resume") => map(&[
                    (
                        "mode",
                        vs(gs(&Value::Map(req.args.clone()), "mode", "list")),
                    ),
                    ("project_id", vs("proj_fixture5")),
                    ("revived_grants", Value::U64(0)),
                    ("restarted_agent_processes", Value::U64(0)),
                    ("executed_commands_on_restore", Value::U64(0)),
                ]),
                ("agent", "intent_handoff") => map(&[
                    ("intent_id", Value::U64(1)),
                    ("active_worker", vs("worker_2")),
                    ("state", vs("running")),
                    ("attempt_id", Value::U64(3)),
                ]),
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    fn run(bus: &mut MockBus, line: &str) -> Result<String, String> {
        let parsed = crate::parser::parse(line).unwrap();
        let argv = parsed.map_or_else(Vec::new, |c| c.stages[0].argv.clone());
        let mut out = Vec::new();
        cmd_continuum(&argv, bus, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn continuum_all_subcommands_dispatch_and_render_parity() {
        let mut bus = MockBus::default();
        for (cmd, needle) in [
            ("", "[OBSERVED]"),
            ("list --mode process --space s1", "continuum list"),
            ("inspect intent_001 --query deps.toml", "intent_001"),
            ("impact op_001 --scope /workspace", "live_writes=0"),
            ("preview op_001 --scope /workspace", "candidate_smoke=true"),
            ("compare 1", "stale=false"),
            ("discard 1", "phase=discarded"),
        ] {
            assert!(run(&mut bus, cmd).unwrap().contains(needle), "cmd={cmd}");
        }
        let cmd_a = format!("apply --digest {} --key k1 --confirm", "a".repeat(64));
        let ap = run(&mut bus, &cmd_a).unwrap();
        assert!(ap.contains("applied=true") && ap.contains("live_smoke=true"));
        assert!(bus.calls.last().unwrap().confirmed);

        let res = run(&mut bus, "resume apply proj_fixture5").unwrap();
        assert!(res.contains("mode=resume") && res.contains("revived_grants=0"));
        assert!(res.contains("shell_replayed=0"));
        let cmd_rh = "resume handoff proj_fixture5 --target w2 --human-requested";
        assert!(run(&mut bus, cmd_rh).unwrap().contains("mode=handoff"));
        let last = bus.calls.last().unwrap();
        assert_eq!(last.arg("human_requested"), Some(&Value::Bool(true)));

        let cmd_ho = r#"handoff 1 worker_2 --mission 9 --reason "authorized swap""#;
        let ho = run(&mut bus, cmd_ho).unwrap();
        assert!(ho.contains("intent=1") && ho.contains("worker=worker_2"));
        assert!(ho.contains("revived_grants=0"));
        assert_eq!(bus.calls.last().unwrap().service, "agent");

        let mut help = Vec::new();
        write_continuum_help_line(&mut help);
        let htxt = String::from_utf8(help).unwrap();
        assert!(htxt.contains("continuum [list|inspect|impact"));
    }

    #[test]
    fn continuum_rejects_vault_bad_digests_zero_ids_and_offline_bus() {
        let mut bus = MockBus::default();
        let a_ok = "a".repeat(64);
        let bad_cases = [
            "unknown",
            "list --mode admin",
            "impact",
            "impact op_001 --scope /vault/secrets",
            "preview op_001 --scope /work/../etc",
            "compare 0",
            "discard abc",
            "apply --digest short --key k1",
            &format!("apply --digest {a_ok}"),
            "resume bogus_mode",
            "handoff 0 w2",
            "handoff 1 w2 --mission 0",
        ];
        for bad in bad_cases {
            assert!(run(&mut bus, bad).is_err(), "expected err for `{bad}`");
        }
        assert!(bus.calls.is_empty());
        bus.fail_next = Some("hardware_confirmation_required");
        let cmd = format!("apply --digest {} --key k2", "b".repeat(64));
        assert!(
            run(&mut bus, &cmd)
                .unwrap_err()
                .contains("hardware_confirmation_required")
        );
        bus.offline = true;
        assert!(run(&mut bus, "list").unwrap_err().contains("rbus"));
    }
}
