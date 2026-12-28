// SPDX-License-Identifier: Apache-2.0
//! M120 shell CLI for Continuum Persistent Intent (`#352`) and Predicate-Verified
//! Continuation (`#312`) over `RBus` (`service:agent`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const MAX_TEXT: usize = 256;
const MAX_IDENT: usize = 64;
const MAX_LIST: usize = 16;
const MAX_RETRIES: u64 = 1_000;
const EVENTS: [&str; 6] = [
    "build_complete",
    "device_connected",
    "reply_received",
    "connection_ready",
    "memory_below",
    "time_window",
];
const POLICIES: [&str; 3] = ["notify_only", "resume_when_authorized", "cancel"];
const INTENT_USAGE: &str = "usage: intent [list|inspect <id>|create <objective> ...|pause <id> [reason]|resume <id> ...|cancel <id> [reason]|handoff <id> <new_worker> ...|wait <id> <step> <event> <target> --deadline <tick> ...|event <id> <event> <target> ...|complete <id> --receipt <receipt_id>]";

/// Appends the `intent` command summary to shell `help` output.
pub(crate) fn write_intent_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  intent [list|inspect|create|pause|resume|cancel|handoff|wait|event|complete]  Manage persistent intents & wait checkpoints\n",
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
    fn get(&self, k: &str) -> Option<&Value> {
        self.0.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v)
    }
}

fn call_agent(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: &Args,
    label: &str,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from("agent"),
        action: String::from(action),
        resource: String::from("service:agent"),
        args: args.0.clone(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(err) => Err(format!("{label}: {}", call_error_detail(&resp, err))),
    }
}

fn val_text(v: Option<&Value>, fb: &str) -> String {
    match v {
        Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
        Some(Value::U64(n)) => format!("{n}"),
        Some(Value::Bool(b)) => String::from(if *b { "true" } else { "false" }),
        Some(Value::List(items)) if !items.is_empty() => {
            let mut buf = String::new();
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    buf.push(',');
                }
                let _ = write!(buf, "{}", val_text(Some(it), "?"));
            }
            buf
        }
        _ => String::from(fb),
    }
}

fn render_tpl(r: &Value, fb_args: Option<&Args>, tpl: &str, out: &mut Vec<u8>) {
    let mut rest = tpl;
    while let Some(open) = rest.find('{') {
        out.extend_from_slice(&rest.as_bytes()[..open]);
        rest = &rest[open + 1..];
        let Some(close) = rest.find('}') else {
            out.push(b'{');
            break;
        };
        let (key, fb) = rest[..close]
            .split_once('|')
            .unwrap_or((&rest[..close], ""));
        let val = r
            .get(key)
            .filter(|v| !matches!(v, Value::Null) && !matches!(v, Value::Str(s) if s.is_empty()))
            .or_else(|| fb_args.and_then(|a| a.get(key)));
        out.extend_from_slice(val_text(val, fb).as_bytes());
        rest = &rest[close + 1..];
    }
    out.extend_from_slice(rest.as_bytes());
}

fn call_render(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: &Args,
    label: &str,
    tpl: &str,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let resp = call_agent(rbus, action, args, label)?;
    render_tpl(&resp, Some(args), tpl, out);
    Ok(())
}

fn chk_text<'a>(raw: &'a str, max: usize, fld: &str) -> Result<&'a str, String> {
    let ok =
        !raw.trim().is_empty() && raw.len() <= max && !raw.bytes().any(|b| b < 0x20 || b == 0x7f);
    ok.then_some(raw)
        .ok_or_else(|| format!("intent: invalid {fld}"))
}
fn num_u64(raw: &str, min: u64, fld: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|&v| v >= min)
        .ok_or_else(|| format!("intent: invalid {fld} '{raw}'"))
}
fn chk_enum<'a>(raw: &'a str, allowed: &[&str], kind: &str) -> Result<&'a str, String> {
    allowed
        .contains(&raw)
        .then_some(raw)
        .ok_or_else(|| format!("intent: unknown {kind} '{raw}'"))
}

pub(crate) fn is_vault_scope(raw: &str) -> bool {
    if raw.eq_ignore_ascii_case("service:vault") {
        return true;
    }
    let Some(tail) = raw.strip_prefix('/') else {
        return false;
    };
    let s: Vec<&str> = tail.split('/').filter(|p| !p.is_empty()).collect();
    let eq = |i: usize, w: &str| s.get(i).is_some_and(|p| p.eq_ignore_ascii_case(w));
    eq(0, "vault")
        || (eq(0, "var") && eq(1, "vault.rfsenc"))
        || (eq(0, "missions") && eq(2, "vault"))
}

pub(crate) fn validate_scope(raw: &str) -> Result<&str, String> {
    chk_text(raw, MAX_TEXT, "scope")?;
    let bad = raw.bytes().any(|b| b.is_ascii_whitespace())
        || raw.contains("..")
        || raw.contains('\\')
        || raw.contains('*')
        || raw == "/";
    if bad {
        return Err(format!("intent: invalid scope '{raw}'"));
    }
    if is_vault_scope(raw) {
        return Err(format!("intent: forbidden /vault scope '{raw}'"));
    }
    if let Some(svc) = raw.strip_prefix("service:") {
        let valid = !svc.is_empty()
            && svc.len() <= 48
            && svc
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
        return valid
            .then_some(raw)
            .ok_or_else(|| format!("intent: invalid scope '{raw}'"));
    }
    raw.starts_with('/')
        .then_some(raw)
        .ok_or_else(|| format!("intent: invalid scope '{raw}'"))
}

fn chk_target<'a>(raw: &'a str, fld: &str) -> Result<&'a str, String> {
    chk_text(raw, MAX_TEXT, fld)?;
    (!is_vault_scope(raw))
        .then_some(raw)
        .ok_or_else(|| format!("intent: forbidden /vault target '{raw}'"))
}

struct Cli<'a> {
    pos: Vec<&'a str>,
    opts: Vec<(&'a str, &'a str)>,
    flags: Vec<&'a str>,
}
impl<'a> Cli<'a> {
    fn parse(rest: &'a [String], vals: &str, bools: &str, u: &str) -> Result<Self, String> {
        let has_key = |csv: &str, k: &str| !csv.is_empty() && csv.split(',').any(|x| x == k);
        let (mut pos, mut opts, mut flags, mut i) = (Vec::new(), Vec::new(), Vec::new(), 0);
        while i < rest.len() {
            if let Some(name) = rest[i].strip_prefix("--") {
                if has_key(vals, name) {
                    i += 1;
                    opts.push((name, rest.get(i).ok_or_else(|| String::from(u))?.as_str()));
                } else if has_key(bools, name) && !flags.contains(&name) {
                    flags.push(name);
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
    fn push_str(&self, a: &mut Args, f: &str, k: &str, m: usize, u: &str) -> Result<(), String> {
        if let Some(raw) = self.one(f, u)? {
            a.s(k, chk_text(raw, m, k)?);
        }
        Ok(())
    }
    fn push_u64(&self, a: &mut Args, opt: &str, k: &str, min: u64, u: &str) -> Result<(), String> {
        if let Some(raw) = self.one(opt, u)? {
            a.u(k, num_u64(raw, min, k)?);
        }
        Ok(())
    }
    fn all(&self, name: &str) -> Vec<&'a str> {
        self.opts
            .iter()
            .filter_map(|&(k, v)| (k == name).then_some(v))
            .collect()
    }
    fn has(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }
}

fn cmd_list(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: intent [list]"));
    }
    const ROW_TPL: &str = "  id={intent_id|0} state={state|?} v={state_version|0} owner={owner|-} worker={active_worker|-} waiting={waiting_step|-} objective={objective|-}\n";
    let resp = call_agent(rbus, "intent_inspect", &Args::default(), "intent list")?;
    let (mut rows, mut n) = (Vec::new(), 0u64);
    match resp.get("intents") {
        Some(Value::List(items)) => {
            for it in items {
                if let Some(s) = it.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    rows.extend_from_slice(format!("  {s}\n").as_bytes());
                } else if it.as_map().is_some() {
                    render_tpl(it, None, ROW_TPL, &mut rows);
                } else {
                    continue;
                }
                n += 1;
            }
        }
        Some(Value::Str(text)) => {
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let c: Vec<&str> = line.split('\t').collect();
                let row = if c.len() > 1 {
                    let (id, st) = (c[0].trim(), c[1].trim());
                    let ow = c.get(2).map_or("-", |v| v.trim());
                    let ob = c.get(3).map_or("-", |v| v.trim());
                    format!("  id={id} state={st} owner={ow} objective={ob}\n")
                } else {
                    format!("  {line}\n")
                };
                rows.extend_from_slice(row.as_bytes());
                n += 1;
            }
        }
        _ => {}
    }
    if n == 0 {
        rows.extend_from_slice(b"  (none)\n");
    }
    let cnt = resp.get("count").and_then(Value::as_u64).unwrap_or(0);
    out.extend_from_slice(format!("intents ({}):\n", cnt.max(n)).as_bytes());
    out.extend_from_slice(&rows);
    Ok(())
}

fn cmd_inspect(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: intent inspect <id>"));
    }
    const TPL: &str = "intent {intent_id} [{state|?}] v={state_version|0}\n  owner={owner|-} objective={objective|-}\n  scopes={scopes|-}\n  linked_missions=[{linked_missions}] attempts={attempt_count|0} active_worker={active_worker|-} active_leases={active_leases|0}\n  receipt_ids=[{receipt_ids}] blockers=[{blockers}]\n  waiting_step={waiting_step|-} idle_wakeups={idle_wakeups|0} model_calls_during_wait={model_calls_during_wait|0}\n  last_wake_explanation={last_wake_explanation|-}\n";
    let mut args = Args::default();
    args.u("intent_id", num_u64(&rest[0], 1, "intent_id")?);
    call_render(rbus, "intent_inspect", &args, "intent inspect", TPL, out)
}

fn cmd_create(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    const U: &str = "usage: intent create <objective> [--scope <path>] [--time-ms <ms>] [--budget <minor>] [--check <desc>] [--key <idempotency_key>]";
    const TPL: &str = "intent {intent_id|0} created state={state|planned} v={state_version|0} owner={owner|-} deduplicated={deduplicated|false} scopes={scopes|-} objective={objective|-}\n";
    let cli = Cli::parse(rest, "scope,time-ms,budget,check,key,owner", "", U)?;
    if cli.pos.len() != 1 {
        return Err(String::from(U));
    }
    let (mut scopes, mut checks, mut args) = (Vec::new(), Vec::new(), Args::default());
    args.s("objective", chk_text(cli.pos[0], MAX_TEXT, "objective")?);
    cli.push_str(&mut args, "owner", "owner", MAX_IDENT, U)?;
    for raw in cli.all("scope") {
        for part in raw.split(',') {
            if scopes.len() >= MAX_LIST {
                return Err(format!("intent: too many scopes (max {MAX_LIST})"));
            }
            scopes.push(validate_scope(part)?);
        }
    }
    if !scopes.is_empty() {
        args.s("scopes", &scopes.join(","));
    }
    cli.push_u64(&mut args, "time-ms", "time_limit_ms", 1, U)?;
    cli.push_u64(&mut args, "budget", "spend_ceiling_minor", 0, U)?;
    for raw in cli.all("check") {
        if checks.len() >= MAX_LIST {
            return Err(format!("intent: too many checks (max {MAX_LIST})"));
        }
        checks.push(chk_text(raw, MAX_TEXT, "success_check")?);
    }
    if !checks.is_empty() {
        args.s("success_checks", &checks.join(","));
    }
    cli.push_u64(&mut args, "key", "idempotency_key", 1, U)?;
    call_render(rbus, "intent_create", &args, "intent create", TPL, out)
}

fn cmd_pause_or_cancel(
    action: &str,
    sub: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.is_empty() || rest.get(1).is_some_and(|t| t.starts_with("--")) {
        return Err(format!("usage: intent {sub} <id> [reason]"));
    }
    const TPL: &str = "intent {intent_id} state={state|?} released_leases={released_leases|0} v={state_version|0}\n";
    let mut args = Args::default();
    args.u("intent_id", num_u64(&rest[0], 1, "intent_id")?);
    if rest.len() > 1 {
        let reason = rest[1..].join(" ");
        args.s("reason", chk_text(&reason, MAX_TEXT, "reason")?);
    }
    call_render(rbus, action, &args, &format!("intent {sub}"), TPL, out)
}

fn cmd_resume(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    const U: &str = "usage: intent resume <id> [--worker <name>] [--rev <rev>]";
    const TPL: &str = "intent {intent_id} state={state|running} attempt_id={attempt_id|0} worker={worker_actor|-} v={state_version|0}\n";
    let cli = Cli::parse(rest, "worker,rev", "", U)?;
    if cli.pos.len() != 1 {
        return Err(String::from(U));
    }
    let mut args = Args::default();
    args.u("intent_id", num_u64(cli.pos[0], 1, "intent_id")?);
    cli.push_str(&mut args, "worker", "worker_actor", MAX_IDENT, U)?;
    cli.push_str(&mut args, "rev", "expected_revision", MAX_IDENT, U)?;
    call_render(rbus, "intent_resume", &args, "intent resume", TPL, out)
}

fn cmd_handoff(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    const U: &str = "usage: intent handoff <id> <new_worker> [--mission <id>] [--reason <text>]";
    const TPL: &str = "intent {intent_id} state={state|running} attempt_id={attempt_id|0} active_worker={active_worker|-} linked_missions=[{linked_missions}] v={state_version|0}\n";
    let cli = Cli::parse(rest, "mission,reason", "", U)?;
    if cli.pos.len() != 2 {
        return Err(String::from(U));
    }
    let mut args = Args::default();
    args.u("intent_id", num_u64(cli.pos[0], 1, "intent_id")?);
    args.s("new_worker", chk_text(cli.pos[1], MAX_IDENT, "new_worker")?);
    cli.push_u64(&mut args, "mission", "new_mission_id", 1, U)?;
    cli.push_str(&mut args, "reason", "reason", MAX_TEXT, U)?;
    call_render(rbus, "intent_handoff", &args, "intent handoff", TPL, out)
}

fn cmd_wait(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    const U: &str = "usage: intent wait <id> <step> <event> <target> --deadline <tick> [--rev <rev>] [--retries <n>] [--policy notify_only|resume_when_authorized|cancel] [--independent]";
    const TPL: &str = "intent {intent_id} state={state|waiting} checkpoint_id={checkpoint_id|0} step={blocked_step|-} event={expected_event|-} target={predicate_target|-} policy={resume_policy|resume_when_authorized} model_calls_during_wait={model_calls_during_wait|0}\n";
    let cli = Cli::parse(rest, "deadline,rev,retries,policy", "independent", U)?;
    if cli.pos.len() != 4 {
        return Err(String::from(U));
    }
    let mut args = Args::default();
    args.u("intent_id", num_u64(cli.pos[0], 1, "intent_id")?);
    args.s(
        "blocked_step",
        chk_text(cli.pos[1], MAX_TEXT, "blocked_step")?,
    );
    args.s(
        "expected_event",
        chk_enum(cli.pos[2], &EVENTS, "event kind")?,
    );
    args.s(
        "predicate_target",
        chk_target(cli.pos[3], "predicate_target")?,
    );
    let dl = cli.one("deadline", U)?.ok_or_else(|| String::from(U))?;
    args.u("deadline_tick", num_u64(dl, 1, "deadline_tick")?);
    cli.push_str(&mut args, "rev", "expected_revision", MAX_IDENT, U)?;
    if let Some(raw) = cli.one("retries", U)? {
        let n = num_u64(raw, 0, "retry_limit")?;
        if n > MAX_RETRIES {
            return Err(format!("intent: retry_limit {n} exceeds max {MAX_RETRIES}"));
        }
        args.u("retry_limit", n);
    }
    if let Some(raw) = cli.one("policy", U)? {
        args.s("resume_policy", chk_enum(raw, &POLICIES, "resume policy")?);
    }
    if cli.has("independent") {
        args.b("allow_independent_steps", true);
    }
    call_render(rbus, "intent_wait", &args, "intent wait", TPL, out)
}

fn cmd_event(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    const U: &str = "usage: intent event <id> <event> <target> [--rev <rev>] [--event-id <id>] [--denied] [--over-budget]";
    const TPL: &str = "intent {intent_id} state={state|?} resumed={resumed|false} deduplicated={deduplicated|false} resume_count={resume_count|0} model_calls_during_wait={model_calls_during_wait|0} explanation={explanation|-}\n";
    let cli = Cli::parse(rest, "rev,event-id,payload", "denied,over-budget", U)?;
    if cli.pos.len() != 3 {
        return Err(String::from(U));
    }
    let mut args = Args::default();
    args.u("intent_id", num_u64(cli.pos[0], 1, "intent_id")?);
    args.s("event_kind", chk_enum(cli.pos[1], &EVENTS, "event kind")?);
    args.s("event_target", chk_target(cli.pos[2], "event_target")?);
    cli.push_str(&mut args, "payload", "verified_payload", MAX_TEXT, U)?;
    cli.push_str(&mut args, "rev", "current_revision", MAX_IDENT, U)?;
    if cli.has("denied") {
        args.b("permission_valid", false);
    }
    if cli.has("over-budget") {
        args.b("cost_within_budget", false);
    }
    cli.push_str(&mut args, "event-id", "event_id", MAX_IDENT, U)?;
    call_render(rbus, "intent_event", &args, "intent event", TPL, out)
}

fn cmd_complete(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    const U: &str = "usage: intent complete <id> --receipt <receipt_id>";
    const TPL: &str =
        "intent {intent_id} state={state|completed} receipt_id={receipt_id} v={state_version|0}\n";
    let cli = Cli::parse(rest, "receipt", "", U)?;
    if cli.pos.len() != 1 {
        return Err(String::from(U));
    }
    let mut args = Args::default();
    args.u("intent_id", num_u64(cli.pos[0], 1, "intent_id")?);
    let rid = cli.one("receipt", U)?.ok_or_else(|| String::from(U))?;
    args.u("receipt_id", num_u64(rid, 1, "receipt_id")?);
    call_render(rbus, "intent_complete", &args, "intent complete", TPL, out)
}

/// Executes `intent [list|inspect|create|pause|resume|cancel|handoff|wait|event|complete] ...`.
pub(crate) fn cmd_intent(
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
        Some("create") => cmd_create(&args[1..], rbus, out),
        Some("pause") => cmd_pause_or_cancel("intent_pause", "pause", &args[1..], rbus, out),
        Some("resume") => cmd_resume(&args[1..], rbus, out),
        Some("cancel") => cmd_pause_or_cancel("intent_cancel", "cancel", &args[1..], rbus, out),
        Some("handoff") => cmd_handoff(&args[1..], rbus, out),
        Some("wait") => cmd_wait(&args[1..], rbus, out),
        Some("event") => cmd_event(&args[1..], rbus, out),
        Some("complete") => cmd_complete(&args[1..], rbus, out),
        Some(_) => Err(String::from(INTENT_USAGE)),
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

    const BAD_CASES: &str = concat!(
        "unknown;list extra;inspect;inspect 0;inspect abc;inspect 1 2;create;",
        "create obj --scope /vault;create obj --scope /vault/keys;",
        "create obj --scope //vault/secret;create obj --scope /missions/3/vault/keys;",
        "create obj --scope /var/vault.rfsenc;create obj --scope service:vault;",
        "create obj --scope /;create obj --scope /work/*;create obj --scope /work/../etc;",
        "create obj --scope relative/path;create obj --time-ms 0;create obj --budget abc;",
        "create obj --key 0;create obj --unknown x;pause;pause 0;pause 1 --flag;cancel 0;",
        "resume 0;resume 1 --worker a --worker b;handoff 0 w;handoff 1;",
        "handoff 1 w --mission 0;wait 0 s build_complete t --deadline 10;",
        "wait 1 s bogus_event t --deadline 10;wait 1 s build_complete /vault/k --deadline 10;",
        "wait 1 s build_complete t;wait 1 s build_complete t --deadline 0;",
        "wait 1 s build_complete t --deadline 10 --policy auto;",
        "wait 1 s build_complete t --deadline 10 --retries 1001;event 0 build_complete t;",
        "event 1 bogus_event t;event 1 build_complete /vault/x;",
        "event 1 build_complete t --denied --denied;complete 0 --receipt 1;",
        "complete 1 --receipt 0;complete 1"
    );

    const LIFECYCLE_CASES: &str = "\
pause 1 waiting on review => intent 1 state=suspended released_leases=2 v=3
resume 1 --worker builder-2 --rev rev-42 => intent 1 state=running attempt_id=2 worker=builder-2 v=4
handoff 1 verifier-3 --mission 9 --reason \"switch worker\" => intent 1 state=running attempt_id=3 active_worker=verifier-3 linked_missions=[9] v=5
wait 1 flash_device device_connected usb:serial-123 --deadline 5000 --rev abc123 --retries 3 --policy resume_when_authorized --independent => intent 1 state=waiting checkpoint_id=11 step=flash_device event=device_connected target=usb:serial-123 policy=resume_when_authorized model_calls_during_wait=0
event 1 device_connected usb:serial-123 --rev abc123 --event-id ev-9 --denied --over-budget => intent 1 state=running resumed=true deduplicated=false resume_count=1 model_calls_during_wait=0 explanation=predicate matched target
complete 1 --receipt 55 => intent 1 state=completed receipt_id=55 v=6
cancel 1 operator stop => intent 1 state=cancelled released_leases=2 v=3";

    fn vs(v: &str) -> Value {
        Value::Str(String::from(v))
    }
    fn parse_map(spec: &str) -> Value {
        let mut out = Vec::new();
        for (k, raw) in spec.split(';').filter_map(|e| e.split_once('=')) {
            let val = if let Some(v) = raw.strip_prefix("u:") {
                Value::U64(v.parse().unwrap())
            } else if let Some(v) = raw.strip_prefix("b:") {
                Value::Bool(v == "true")
            } else if let Some(v) = raw.strip_prefix("ls:") {
                Value::List(v.split(',').filter(|s| !s.is_empty()).map(vs).collect())
            } else if let Some(v) = raw.strip_prefix("lu:") {
                Value::List(
                    v.split(',')
                        .filter(|s| !s.is_empty())
                        .map(|n| Value::U64(n.parse().unwrap()))
                        .collect(),
                )
            } else {
                vs(raw)
            };
            out.push((String::from(k), val));
        }
        Value::Map(out)
    }
    fn mk_resp(status: Result<(), RBusError>, payload: Value) -> Result<CallResponse, RBusError> {
        Ok(CallResponse {
            status,
            new_version: None,
            payload,
            audit_seq: 1,
        })
    }

    #[derive(Default)]
    struct MockIntentBus {
        offline: bool,
        calls: Vec<CallRequest>,
        list_mode: u8,
        dedup_create: bool,
        fail_next: Option<&'static str>,
    }
    impl ShellRBus for MockIntentBus {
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
            Ok(vec![String::from("agent")])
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
            assert_eq!(
                (req.service.as_str(), req.resource.as_str()),
                ("agent", "service:agent")
            );
            self.calls.push(req.clone());
            if let Some(code) = self.fail_next.take() {
                return mk_resp(Err(RBusError::Denied), parse_map(&format!("error={code}")));
            }
            let u = |k| req.arg(k).and_then(Value::as_u64).unwrap_or(0);
            let s = |k, d| req.arg(k).and_then(Value::as_str).unwrap_or(d);
            let id = u("intent_id");
            let spec = match req.action.as_str() {
                "intent_create" => format!(
                    "intent_id=u:1;state=planned;state_version=u:1;owner={};objective={};scopes={};deduplicated=b:{}",
                    s("owner", "alice"),
                    s("objective", ""),
                    s("scopes", ""),
                    self.dedup_create,
                ),
                "intent_inspect" if id > 0 => format!(
                    "intent_id=u:{id};state=waiting;state_version=u:4;owner=alice;objective=Flash board;scopes=ls:/work/fw;linked_missions=lu:7,9;attempt_count=u:2;active_worker=builder-2;blockers=ls:usb_disconnected;receipt_ids=lu:55;active_leases=u:1;waiting_step=flash_firmware;idle_wakeups=u:1;model_calls_during_wait=u:0;last_wake_explanation=device usb:123 verified"
                ),
                "intent_inspect" if self.list_mode == 1 => {
                    String::from("count=u:1;intents=2\tsuspended\tbob\tRebuild docs\n")
                }
                "intent_inspect" if self.list_mode == 2 => String::from("count=u:0;intents=ls:"),
                "intent_inspect" => {
                    let r = parse_map(
                        "intent_id=u:1;state=running;state_version=u:2;owner=alice;active_worker=worker-1;objective=Ship release",
                    );
                    let m = vec![
                        (String::from("count"), Value::U64(1)),
                        (String::from("intents"), Value::List(vec![r])),
                    ];
                    return mk_resp(Ok(()), Value::Map(m));
                }
                "intent_pause" => format!(
                    "intent_id=u:{id};state=suspended;released_leases=u:2;state_version=u:3"
                ),
                "intent_cancel" => format!(
                    "intent_id=u:{id};state=cancelled;released_leases=u:2;state_version=u:3"
                ),
                "intent_resume" => format!(
                    "intent_id=u:{id};state=running;attempt_id=u:2;worker_actor={};state_version=u:4",
                    s("worker_actor", "default")
                ),
                "intent_handoff" => format!(
                    "intent_id=u:{id};state=running;attempt_id=u:3;active_worker={};linked_missions=lu:{};state_version=u:5",
                    s("new_worker", "?"),
                    u("new_mission_id").max(9)
                ),
                "intent_wait" => format!(
                    "intent_id=u:{id};state=waiting;checkpoint_id=u:11;blocked_step={};expected_event={};predicate_target={};resume_policy={};model_calls_during_wait=u:0",
                    s("blocked_step", ""),
                    s("expected_event", ""),
                    s("predicate_target", ""),
                    s("resume_policy", "resume_when_authorized"),
                ),
                "intent_event" => format!(
                    "intent_id=u:{id};state=running;resumed=b:true;deduplicated=b:false;resume_count=u:1;explanation=predicate matched target;model_calls_during_wait=u:0"
                ),
                "intent_complete" => format!(
                    "intent_id=u:{id};state=completed;receipt_id=u:{};state_version=u:6",
                    u("receipt_id")
                ),
                _ => String::new(),
            };
            mk_resp(Ok(()), parse_map(&spec))
        }
    }

    fn run(bus: &mut MockIntentBus, line: &str) -> Result<String, String> {
        let parsed = crate::parser::parse(line).unwrap();
        let argv = parsed.map_or_else(Vec::new, |c| c.stages[0].argv.clone());
        let mut out = Vec::new();
        cmd_intent(&argv, bus, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn intent_create_inspect_list_and_help_match_contract() {
        let mut bus = MockIntentBus::default();
        let created = run(&mut bus, r#"create "Ship release" --scope /work/app --scope /work/docs --time-ms 60000 --budget 250 --check "cargo test" --key 77 --owner alice"#).unwrap();
        assert_eq!(
            created,
            "intent 1 created state=planned v=1 owner=alice deduplicated=false scopes=/work/app,/work/docs objective=Ship release\n"
        );
        let req = bus.calls.last().unwrap();
        assert_eq!(req.action, "intent_create");
        let want_args = [
            ("scopes", vs("/work/app,/work/docs")),
            ("time_limit_ms", Value::U64(60000)),
            ("spend_ceiling_minor", Value::U64(250)),
            ("success_checks", vs("cargo test")),
            ("idempotency_key", Value::U64(77)),
        ];
        for (k, v) in want_args {
            assert_eq!(req.arg(k), Some(&v));
        }
        bus.dedup_create = true;
        let dup = run(&mut bus, r#"create "Ship release" --key 77"#).unwrap();
        assert!(dup.contains("deduplicated=true"));
        let ls0 = run(&mut bus, "").unwrap();
        assert_eq!(
            ls0,
            "intents (1):\n  id=1 state=running v=2 owner=alice worker=worker-1 waiting=- objective=Ship release\n"
        );
        assert_eq!(run(&mut bus, "list").unwrap(), ls0);
        bus.list_mode = 1;
        let ls1 = run(&mut bus, "list").unwrap();
        assert!(ls1.contains("id=2 state=suspended owner=bob objective=Rebuild docs"));
        bus.list_mode = 2;
        assert!(run(&mut bus, "list").unwrap().contains("(none)"));
        let want_inspect = "intent 1 [waiting] v=4\n  owner=alice objective=Flash board\n  scopes=/work/fw\n  linked_missions=[7,9] attempts=2 active_worker=builder-2 active_leases=1\n  receipt_ids=[55] blockers=[usb_disconnected]\n  waiting_step=flash_firmware idle_wakeups=1 model_calls_during_wait=0\n  last_wake_explanation=device usb:123 verified\n";
        assert_eq!(run(&mut bus, "inspect 1").unwrap(), want_inspect);
        let mut help = Vec::new();
        write_intent_help_line(&mut help);
        let help_txt = String::from_utf8(help).unwrap();
        assert!(help_txt.contains("intent [list|inspect|create"));
    }

    #[test]
    fn intent_lifecycle_wait_and_event_subcommands_match_contract() {
        let mut bus = MockIntentBus::default();
        for line in LIFECYCLE_CASES.lines() {
            let (cmd, want) = line.split_once(" => ").unwrap();
            assert_eq!(run(&mut bus, cmd).unwrap(), format!("{want}\n"), "`{cmd}`");
        }
        let arg_checks = [
            (0, "reason", vs("waiting on review")),
            (1, "expected_revision", vs("rev-42")),
            (2, "new_mission_id", Value::U64(9)),
            (3, "allow_independent_steps", Value::Bool(true)),
            (4, "permission_valid", Value::Bool(false)),
            (4, "cost_within_budget", Value::Bool(false)),
        ];
        for (idx, k, v) in arg_checks {
            assert_eq!(bus.calls[idx].arg(k), Some(&v));
        }
        for ev in EVENTS {
            assert!(run(&mut bus, &format!("wait 1 s {ev} tgt --deadline 10")).is_ok());
        }
        for pol in POLICIES {
            let cmd = format!("wait 1 s time_window w --deadline 10 --policy {pol}");
            assert!(run(&mut bus, &cmd).is_ok());
        }
    }

    #[test]
    fn intent_rejects_invalid_inputs_vault_scopes_zero_ids_and_unknown_enums() {
        let mut bus = MockIntentBus::default();
        let long_text = format!("create {}", "x".repeat(MAX_TEXT + 1));
        let long_ident = format!("resume 1 --worker {}", "w".repeat(MAX_IDENT + 1));
        for bad in BAD_CASES
            .split(';')
            .chain([long_text.as_str(), long_ident.as_str()])
        {
            assert!(run(&mut bus, bad).is_err(), "expected error for `{bad}`");
        }
        for raw in ["", "   ", "bad\x07obj", "bad\nobj", "bad\x7fobj"] {
            let argv = [String::from("create"), String::from(raw)];
            assert!(cmd_intent(&argv, &mut bus, &mut Vec::new()).is_err());
        }
        assert!(bus.calls.is_empty());
        bus.fail_next = Some("missing_verified_receipt");
        let err = run(&mut bus, "complete 1 --receipt 9").unwrap_err();
        assert!(err.contains("missing_verified_receipt"));
        bus.offline = true;
        assert!(run(&mut bus, "list").unwrap_err().contains("rbus"));
    }
}
