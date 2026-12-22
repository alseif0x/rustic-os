// SPDX-License-Identifier: Apache-2.0
//! First-class `RBus` & `ADR-0002` shell commands (`rbus`, `grant`, `grants`,
//! `revoke`, `audit`), pure and host unit-tested over [`ShellRBus`].

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{
    ActionMask, AuditEntry, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy,
    DEFAULT_BOOT_GEN, GrantId, GrantIssuePayload, GrantRecord, ParamType, RBusError, ResourceScope,
    ServiceDesc, SubjectId, Value,
};

use crate::fs_cmds::resolve_path;

/// Default number of audit entries shown by `audit` when no explicit limit is given.
pub const DEFAULT_AUDIT_LIMIT: usize = 20;
/// Maximum number of audit entries requested by a single `audit [limit]` command.
pub const MAX_AUDIT_LIMIT: usize = 256;

/// Abstract `RBus` backend consumed by shell commands (implemented by `RBusClient`
/// on guest and by deterministic mocks in host unit tests).
pub trait ShellRBus {
    fn available(&self) -> bool;
    fn mcp_pid(&self) -> u64;
    fn clock_ticks(&self) -> u64;
    fn list(&mut self) -> Result<Vec<String>, RBusError>;
    fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError>;
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn grant_issue(&mut self, payload: &GrantIssuePayload) -> Result<GrantId, RBusError>;
    fn grant_revoke(&mut self, id: GrantId) -> Result<(), RBusError>;
    fn revoke_subject(&mut self, subject: SubjectId) -> Result<u64, RBusError>;
    fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError>;
    fn audit_tail(&mut self, max_entries: usize) -> Result<Vec<AuditEntry>, RBusError>;
}

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("error: rbus service unavailable"))
    }
}

/// Parses a comma-separated list of action names into an [`ActionMask`].
pub fn parse_action_mask(raw: &str) -> Result<ActionMask, String> {
    if raw.is_empty() {
        return Err(String::from("grant: actions list must not be empty"));
    }
    let mut mask = ActionMask::NONE;
    for part in raw.split(',') {
        let token = part.trim();
        let bit = match token {
            "discover" => ActionMask::DISCOVER,
            "read" => ActionMask::READ,
            "write" => ActionMask::WRITE,
            "create" => ActionMask::CREATE,
            "delete" => ActionMask::DELETE,
            "snapshot" | "snap" => ActionMask::SNAPSHOT,
            "rollback" => ActionMask::ROLLBACK,
            "exec" => ActionMask::EXEC,
            "audit" | "audit_read" => ActionMask::AUDIT_READ,
            "admin" => ActionMask::ADMIN,
            "all" => ActionMask::ALL,
            _ => return Err(format!("grant: unknown action '{token}'")),
        };
        mask |= bit;
    }
    if mask.is_empty() {
        return Err(String::from("grant: actions list must not be empty"));
    }
    Ok(mask)
}

/// Formats an [`ActionMask`] as a compact comma-separated list of action names.
pub fn format_action_mask(mask: ActionMask) -> String {
    if mask == ActionMask::ALL {
        return String::from("all");
    }
    if mask.is_empty() {
        return String::from("none");
    }
    let names = [
        (ActionMask::DISCOVER, "discover"),
        (ActionMask::READ, "read"),
        (ActionMask::WRITE, "write"),
        (ActionMask::CREATE, "create"),
        (ActionMask::DELETE, "delete"),
        (ActionMask::SNAPSHOT, "snapshot"),
        (ActionMask::ROLLBACK, "rollback"),
        (ActionMask::EXEC, "exec"),
        (ActionMask::AUDIT_READ, "audit"),
        (ActionMask::ADMIN, "admin"),
    ];
    let mut out = String::new();
    for (bit, label) in names {
        if mask.contains(bit) {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(label);
        }
    }
    out
}

fn format_scope(scope: &ResourceScope) -> String {
    match scope {
        ResourceScope::Workspace(path) => path.clone(),
        ResourceScope::Service(name) => format!("service:{name}"),
        ResourceScope::Process(pid) => format!("pid:{pid}"),
        ResourceScope::Global => String::from("global"),
    }
}

const fn param_type_name(kind: ParamType) -> &'static str {
    match kind {
        ParamType::Str => "str",
        ParamType::U64 => "u64",
        ParamType::Bool => "bool",
        ParamType::Bytes => "bytes",
    }
}

/// Executes `rbus <list|describe|read|write> ...`.
pub fn cmd_rbus(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from("usage: rbus <list|describe|read|write> ..."));
    };
    let rest = &args[1..];
    match sub {
        "list" => {
            if !rest.is_empty() {
                return Err(String::from("usage: rbus list"));
            }
            let services = rbus.list().map_err(|e| format!("rbus list: {e}"))?;
            let mut text = String::new();
            if services.is_empty() {
                let _ = writeln!(text, "(no services)");
            } else {
                for name in services {
                    let _ = writeln!(text, "{name}");
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "describe" => {
            if rest.len() != 1 {
                return Err(String::from("usage: rbus describe <service>"));
            }
            let desc = rbus
                .describe(&rest[0])
                .map_err(|e| format!("rbus describe: {}: {e}", rest[0]))?;
            let mut text = String::new();
            let _ = writeln!(
                text,
                "service {} v{}: {}",
                desc.name, desc.version, desc.description
            );
            for action in &desc.actions {
                let _ = writeln!(
                    text,
                    "  {}.{} [{}] - {}",
                    desc.name,
                    action.name,
                    format_action_mask(action.required_action),
                    action.description
                );
                for param in &action.params {
                    let req_tag = if param.required {
                        "required"
                    } else {
                        "optional"
                    };
                    let _ = writeln!(
                        text,
                        "    - {}: {} ({req_tag}) {}",
                        param.name,
                        param_type_name(param.kind),
                        param.description
                    );
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "read" => {
            if rest.len() != 1 {
                return Err(String::from("usage: rbus read <path>"));
            }
            let target =
                resolve_path(cwd, &rest[0]).map_err(|e| format!("rbus read: {}: {e}", rest[0]))?;
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("read"),
                resource: target.clone(),
                args: vec![(String::from("path"), Value::Str(target.clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("rbus read: {target}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("rbus read: {target}: {err}"));
            }
            let version = resp
                .new_version
                .or_else(|| resp.payload.get("version").and_then(Value::as_u64))
                .unwrap_or(0);
            let header = format!("version={version}\n");
            out.extend_from_slice(header.as_bytes());
            match resp.payload.get("content") {
                Some(Value::Str(s)) => {
                    out.extend_from_slice(s.as_bytes());
                    if !s.ends_with('\n') {
                        out.push(b'\n');
                    }
                }
                Some(Value::Bytes(b)) => {
                    out.extend_from_slice(b);
                    if !b.ends_with(b"\n") {
                        out.push(b'\n');
                    }
                }
                _ => {}
            }
            Ok(())
        }
        "write" => {
            if rest.len() < 2 {
                return Err(String::from("usage: rbus write <path> <text>"));
            }
            let target =
                resolve_path(cwd, &rest[0]).map_err(|e| format!("rbus write: {}: {e}", rest[0]))?;
            let content = rest[1..].join(" ");
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("write"),
                resource: target.clone(),
                args: vec![
                    (String::from("path"), Value::Str(target.clone())),
                    (String::from("content"), Value::Str(content)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("rbus write: {target}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("rbus write: {target}: {err}"));
            }
            let new_version = resp
                .new_version
                .or_else(|| resp.payload.get("version").and_then(Value::as_u64))
                .unwrap_or(0);
            let line = format!(
                "wrote {target} new_version={new_version} audit_seq={}\n",
                resp.audit_seq
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(format!(
            "rbus: unknown subcommand '{sub}' (use list|describe|read|write)"
        )),
    }
}

/// Executes `grant <pid|mcp> <scope> <comma_actions> [ttl=<ticks>] [snap=<name>] [confirm=required|none]`.
pub fn cmd_grant(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.len() < 3 {
        return Err(String::from(
            "usage: grant <pid|mcp> <workspace_path> <comma_actions> [ttl=<ticks>] [snap=<name>]",
        ));
    }

    let pid = if args[0] == "mcp" {
        let mcp_pid = rbus.mcp_pid();
        if mcp_pid == 0 {
            return Err(String::from("grant: mcp-adapter is not running"));
        }
        mcp_pid
    } else {
        let raw_pid = args[0].strip_prefix("pid:").unwrap_or(args[0].as_str());
        raw_pid
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| format!("grant: invalid subject '{}'", args[0]))?
    };
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, pid);

    let scope = if args[1] == "global" {
        ResourceScope::Global
    } else if let Some(svc) = args[1].strip_prefix("service:") {
        ResourceScope::service(svc).map_err(|e| format!("grant: invalid service scope: {e}"))?
    } else {
        let resolved =
            resolve_path(cwd, &args[1]).map_err(|e| format!("grant: {}: {e}", args[1]))?;
        ResourceScope::workspace(&resolved).map_err(|e| format!("grant: {resolved}: {e}"))?
    };

    let actions = parse_action_mask(&args[2])?;
    let mut ttl_ticks: Option<u64> = None;
    let mut snapshot_name: Option<String> = None;
    let mut confirmation = ConfirmationPolicy::None;
    let mut autonomy = AutonomyMode::Delegated;

    for opt in &args[3..] {
        let Some((key, value)) = opt.split_once('=') else {
            return Err(format!(
                "grant: invalid option '{opt}' (expected key=value)"
            ));
        };
        match key {
            "ttl" => {
                let parsed = value
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("grant: invalid ttl '{value}'"))?;
                ttl_ticks = Some(parsed);
            }
            "snap" => {
                if value.is_empty() {
                    return Err(String::from("grant: snapshot name must not be empty"));
                }
                snapshot_name = Some(String::from(value));
            }
            "confirm" => match value {
                "none" => confirmation = ConfirmationPolicy::None,
                "required" => confirmation = ConfirmationPolicy::Required,
                _ => {
                    return Err(format!(
                        "grant: invalid confirm policy '{value}' (use none|required)"
                    ));
                }
            },
            "autonomy" => match value {
                "manual" => autonomy = AutonomyMode::Manual,
                "delegated" => autonomy = AutonomyMode::Delegated,
                _ => {
                    return Err(format!(
                        "grant: invalid autonomy '{value}' (use manual|delegated)"
                    ));
                }
            },
            _ => return Err(format!("grant: unknown option '{key}'")),
        }
    }

    let expires_tick = ttl_ticks.map(|ttl| rbus.clock_ticks().saturating_add(ttl));
    let payload = GrantIssuePayload {
        subject,
        scope: scope.clone(),
        actions,
        autonomy,
        confirmation,
        expires_tick,
        snapshot_name: snapshot_name.clone(),
    };

    let grant_id = rbus
        .grant_issue(&payload)
        .map_err(|e| format!("grant: failed to issue grant: {e}"))?;

    let mut line = format!(
        "grant {} issued subject=pid:{} scope={} actions={}",
        grant_id.raw(),
        pid,
        format_scope(&scope),
        format_action_mask(actions)
    );
    if let Some(ttl) = ttl_ticks {
        let _ = write!(line, " ttl={ttl}");
    }
    if let Some(ref snap) = snapshot_name {
        let _ = write!(line, " snap={snap}");
    }
    line.push('\n');
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Executes `grants` to display all active, expired, and revoked capability grants.
pub fn cmd_grants(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if !args.is_empty() {
        return Err(String::from("usage: grants"));
    }
    let grants = rbus.grant_list().map_err(|e| format!("grants: {e}"))?;
    let mut text = String::new();
    if grants.is_empty() {
        let _ = writeln!(text, "(no grants)");
    } else {
        let now = rbus.clock_ticks();
        let _ = writeln!(text, "ID   PID   STATUS   ACTIONS          SCOPE");
        for grant in grants {
            let status = if grant.revoked {
                "revoked"
            } else if grant.expires_tick.is_some_and(|exp| now >= exp) {
                "expired"
            } else {
                "active"
            };
            let actions = format_action_mask(grant.actions);
            let scope = format_scope(&grant.scope);
            let _ = write!(
                text,
                "{:<4} {:<5} {:<8} {:<16} {}",
                grant.id.raw(),
                grant.subject.pid,
                status,
                actions,
                scope
            );
            if let Some(exp) = grant.expires_tick {
                let _ = write!(text, " exp={exp}");
            }
            if let Some(ref snap) = grant.snapshot_name {
                let _ = write!(text, " snap={snap}");
            }
            text.push('\n');
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Executes `revoke <mcp|grant_id>` for O(1) instant subject or grant revocation.
pub fn cmd_revoke(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.len() != 1 {
        return Err(String::from("usage: revoke <mcp|grant_id>"));
    }
    let line = if args[0] == "mcp" {
        let mcp_pid = rbus.mcp_pid();
        if mcp_pid == 0 {
            return Err(String::from("revoke: mcp-adapter is not running"));
        }
        let count = rbus
            .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, mcp_pid))
            .map_err(|e| format!("revoke: {e}"))?;
        format!("revoked subject mcp (pid={mcp_pid}, grants={count})\n")
    } else {
        let id = args[0]
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| format!("revoke: invalid grant id '{}'", args[0]))?;
        rbus.grant_revoke(GrantId(id))
            .map_err(|e| format!("revoke: grant {id}: {e}"))?;
        format!("revoked grant {id}\n")
    };
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Executes `audit [limit]` to display recent structured `RBus` audit entries.
pub fn cmd_audit(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.len() > 1 {
        return Err(String::from("usage: audit [limit]"));
    }
    let limit = match args.first() {
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|&n| (1..=MAX_AUDIT_LIMIT).contains(&n))
            .ok_or_else(|| format!("audit: invalid limit '{raw}' (1..={MAX_AUDIT_LIMIT})"))?,
        None => DEFAULT_AUDIT_LIMIT,
    };
    let entries = rbus.audit_tail(limit).map_err(|e| format!("audit: {e}"))?;
    let mut text = String::new();
    if entries.is_empty() {
        let _ = writeln!(text, "(no audit entries)");
    } else {
        for entry in entries {
            let _ = write!(
                text,
                "#{} tick={} pid={} grant=",
                entry.seq, entry.tick, entry.subject.pid
            );
            match entry.grant_id {
                Some(id) => {
                    let _ = write!(text, "{}", id.raw());
                }
                None => text.push('-'),
            }
            let _ = write!(
                text,
                " {}.{} {} outcome={}",
                entry.service,
                entry.action,
                entry.resource,
                entry.outcome.as_str()
            );
            if !entry.detail.is_empty() {
                let _ = write!(text, " {}", entry.detail);
            }
            text.push('\n');
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Executes `approvals` to list queued human-in-the-loop confirmation tickets.
pub fn cmd_approvals(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if !args.is_empty() {
        return Err(String::from("usage: approvals"));
    }
    let req = CallRequest {
        service: String::from("approval"),
        action: String::from("list"),
        resource: String::from("service:approval"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("approvals: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("approvals: {err}"));
    }
    let mut text = String::new();
    let entries = resp
        .payload
        .get("entries")
        .and_then(Value::as_list)
        .unwrap_or(&[]);
    if entries.is_empty() {
        let _ = writeln!(text, "(no approvals)");
    } else {
        let _ = writeln!(text, "ID   PID   STATE     CALL             RESOURCE");
        for item in entries {
            let id = item.get("id").and_then(Value::as_u64).unwrap_or(0);
            let pid = item.get("pid").and_then(Value::as_u64).unwrap_or(0);
            let state = item.get("state").and_then(Value::as_str).unwrap_or("?");
            let svc = item.get("service").and_then(Value::as_str).unwrap_or("?");
            let act = item.get("action").and_then(Value::as_str).unwrap_or("?");
            let res = item.get("resource").and_then(Value::as_str).unwrap_or("?");
            let call = format!("{svc}.{act}");
            let _ = writeln!(text, "{id:<4} {pid:<5} {state:<9} {call:<16} {res}");
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Executes `approve <id>` or `deny <id>` for a queued human confirmation ticket.
pub fn cmd_approval_decide(
    approve: bool,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let verb = if approve { "approve" } else { "deny" };
    if args.len() != 1 {
        return Err(format!("usage: {verb} <approval_id>"));
    }
    let id = args[0]
        .parse::<u64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| format!("{verb}: invalid approval id '{}'", args[0]))?;
    let req = CallRequest {
        service: String::from("approval"),
        action: String::from(verb),
        resource: String::from("service:approval"),
        args: vec![(String::from("id"), Value::U64(id))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{verb}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("{verb}: {err}"));
    }
    let state = resp
        .payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or(verb);
    let line = format!("approval {id} {state}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use rustic_sdk::rbus::{ActionDesc, AuditOutcome, ParamDesc};

    struct MockRBus {
        available: bool,
        mcp_pid: u64,
        clock: u64,
        grants: Vec<GrantRecord>,
        last_issued: Option<GrantIssuePayload>,
        last_call: Option<CallRequest>,
        revoked_subjects: Vec<SubjectId>,
        revoked_grants: Vec<GrantId>,
        audit: Vec<AuditEntry>,
    }

    impl MockRBus {
        fn new() -> Self {
            Self {
                available: true,
                mcp_pid: 6,
                clock: 1000,
                grants: Vec::new(),
                last_issued: None,
                last_call: None,
                revoked_subjects: Vec::new(),
                revoked_grants: Vec::new(),
                audit: vec![
                    AuditEntry {
                        seq: 1,
                        tick: 1005,
                        subject: SubjectId::new(DEFAULT_BOOT_GEN, 6),
                        grant_id: Some(GrantId(1)),
                        service: String::from("vfs"),
                        action: String::from("read"),
                        resource: String::from("/work/alpha/doc.txt"),
                        outcome: AuditOutcome::Allowed,
                        detail: String::from("v1"),
                    },
                    AuditEntry {
                        seq: 2,
                        tick: 1010,
                        subject: SubjectId::new(DEFAULT_BOOT_GEN, 6),
                        grant_id: None,
                        service: String::from("vfs"),
                        action: String::from("read"),
                        resource: String::from("/work/beta/secret.txt"),
                        outcome: AuditOutcome::Denied,
                        detail: String::from("out of scope"),
                    },
                ],
            }
        }
    }

    impl ShellRBus for MockRBus {
        fn available(&self) -> bool {
            self.available
        }

        fn mcp_pid(&self) -> u64 {
            self.mcp_pid
        }

        fn clock_ticks(&self) -> u64 {
            self.clock
        }

        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![
                String::from("vfs"),
                String::from("snap"),
                String::from("audit"),
            ])
        }

        fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
            if service != "vfs" {
                return Err(RBusError::NotFound);
            }
            Ok(ServiceDesc {
                name: String::from("vfs"),
                version: String::from("1.0"),
                description: String::from("RusticFS VFS service"),
                actions: vec![ActionDesc {
                    name: String::from("read"),
                    description: String::from("Read file"),
                    required_action: ActionMask::READ,
                    params: vec![ParamDesc {
                        name: String::from("path"),
                        kind: ParamType::Str,
                        required: true,
                        description: String::from("Absolute path"),
                    }],
                }],
            })
        }

        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.last_call = Some(req.clone());
            match (req.service.as_str(), req.action.as_str()) {
                ("vfs", "read") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(2),
                    payload: Value::Map(vec![
                        (
                            String::from("content"),
                            Value::Str(String::from("agent edit 1\n")),
                        ),
                        (String::from("version"), Value::U64(2)),
                    ]),
                    audit_seq: 3,
                }),
                ("vfs", "write") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(3),
                    payload: Value::Map(vec![
                        (String::from("bytes_written"), Value::U64(14)),
                        (String::from("version"), Value::U64(3)),
                    ]),
                    audit_seq: 4,
                }),
                ("approval", "list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("entries"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(1)),
                            (String::from("pid"), Value::U64(6)),
                            (String::from("state"), Value::Str(String::from("pending"))),
                            (String::from("service"), Value::Str(String::from("vfs"))),
                            (String::from("action"), Value::Str(String::from("write"))),
                            (
                                String::from("resource"),
                                Value::Str(String::from("/work/alpha/doc.txt")),
                            ),
                        ])]),
                    )]),
                    audit_seq: 5,
                }),
                ("approval", "approve") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("id"), Value::U64(1)),
                        (String::from("state"), Value::Str(String::from("approved"))),
                    ]),
                    audit_seq: 6,
                }),
                ("approval", "deny") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("id"), Value::U64(2)),
                        (String::from("state"), Value::Str(String::from("denied"))),
                    ]),
                    audit_seq: 7,
                }),
                _ => Err(RBusError::NotFound),
            }
        }

        fn grant_issue(&mut self, payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            let id = GrantId((self.grants.len() + 1) as u64);
            self.last_issued = Some(payload.clone());
            self.grants.push(GrantRecord {
                id,
                subject: payload.subject,
                scope: payload.scope.clone(),
                actions: payload.actions,
                autonomy: payload.autonomy,
                confirmation: payload.confirmation,
                issued_tick: self.clock,
                expires_tick: payload.expires_tick,
                generation: id.raw(),
                revoked: false,
                revoked_tick: None,
                snapshot_name: payload.snapshot_name.clone(),
            });
            Ok(id)
        }

        fn grant_revoke(&mut self, id: GrantId) -> Result<(), RBusError> {
            self.revoked_grants.push(id);
            let grant = self
                .grants
                .iter_mut()
                .find(|g| g.id == id)
                .ok_or(RBusError::NotFound)?;
            grant.revoked = true;
            grant.revoked_tick = Some(self.clock);
            Ok(())
        }

        fn revoke_subject(&mut self, subject: SubjectId) -> Result<u64, RBusError> {
            self.revoked_subjects.push(subject);
            let mut count = 0u64;
            for grant in &mut self.grants {
                if grant.subject == subject && !grant.revoked {
                    grant.revoked = true;
                    grant.revoked_tick = Some(self.clock);
                    count += 1;
                }
            }
            Ok(count)
        }

        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(self.grants.clone())
        }

        fn audit_tail(&mut self, max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            let start = self.audit.len().saturating_sub(max_entries);
            Ok(self.audit[start..].to_vec())
        }
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn executes_rbus_discovery_read_write_grant_revoke_and_audit() {
        let mut rbus = MockRBus::new();

        let mut out = Vec::new();
        cmd_rbus("/", &[s("list")], &mut rbus, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "vfs\nsnap\naudit\n");

        let mut out = Vec::new();
        cmd_rbus("/", &[s("describe"), s("vfs")], &mut rbus, &mut out).unwrap();
        let desc_text = String::from_utf8(out).unwrap();
        assert!(desc_text.contains("service vfs v1.0"));
        assert!(desc_text.contains("vfs.read [read]"));
        assert!(desc_text.contains("path: str (required)"));

        let mut out = Vec::new();
        cmd_rbus(
            "/",
            &[s("read"), s("/work/alpha/doc.txt")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "version=2\nagent edit 1\n");

        let mut out = Vec::new();
        cmd_rbus(
            "/",
            &[s("write"), s("/work/alpha/doc.txt"), s("human override")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        let write_out = String::from_utf8(out).unwrap();
        assert!(write_out.contains("new_version=3"));
        assert_eq!(
            rbus.last_call
                .as_ref()
                .and_then(|c| c.arg("content"))
                .and_then(Value::as_str),
            Some("human override")
        );

        let mut out = Vec::new();
        cmd_grant(
            "/",
            &[
                s("mcp"),
                s("/work/alpha"),
                s("read,write,snapshot"),
                s("ttl=60000"),
                s("snap=agent-base"),
            ],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        let grant_out = String::from_utf8(out).unwrap();
        assert!(grant_out.contains("grant 1 issued"));
        let issued = rbus.last_issued.as_ref().unwrap();
        assert_eq!(issued.subject, SubjectId::new(DEFAULT_BOOT_GEN, 6));
        assert_eq!(
            issued.scope,
            ResourceScope::Workspace(String::from("/work/alpha"))
        );
        assert_eq!(
            issued.actions,
            ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT
        );
        assert_eq!(issued.expires_tick, Some(61_000));
        assert_eq!(issued.snapshot_name.as_deref(), Some("agent-base"));

        let mut out = Vec::new();
        cmd_grants(&[], &mut rbus, &mut out).unwrap();
        let grants_out = String::from_utf8(out).unwrap();
        assert!(grants_out.contains("active"));
        assert!(grants_out.contains("/work/alpha"));
        assert!(grants_out.contains("snap=agent-base"));

        let mut out = Vec::new();
        cmd_revoke(&[s("mcp")], &mut rbus, &mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("revoked subject mcp")
        );
        assert_eq!(
            rbus.revoked_subjects,
            vec![SubjectId::new(DEFAULT_BOOT_GEN, 6)]
        );

        let mut out = Vec::new();
        cmd_grants(&[], &mut rbus, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("revoked"));

        let mut out = Vec::new();
        cmd_audit(&[s("20")], &mut rbus, &mut out).unwrap();
        let audit_out = String::from_utf8(out).unwrap();
        assert!(
            audit_out.contains(
                "#1 tick=1005 pid=6 grant=1 vfs.read /work/alpha/doc.txt outcome=allowed"
            )
        );
        assert!(
            audit_out.contains(
                "#2 tick=1010 pid=6 grant=- vfs.read /work/beta/secret.txt outcome=denied"
            )
        );
    }

    #[test]
    fn rejects_invalid_grant_revoke_audit_and_unavailable_rbus() {
        let mut rbus = MockRBus::new();
        let mut out = Vec::new();

        assert!(
            cmd_grant(
                "/",
                &[s("mcp"), s("/work"), s("bogus")],
                &mut rbus,
                &mut out
            )
            .is_err()
        );
        assert!(
            cmd_grant(
                "/",
                &[s("mcp"), s("/work"), s("read"), s("ttl=0")],
                &mut rbus,
                &mut out
            )
            .is_err()
        );
        assert!(cmd_revoke(&[s("0")], &mut rbus, &mut out).is_err());
        assert!(cmd_audit(&[s("0")], &mut rbus, &mut out).is_err());

        rbus.mcp_pid = 0;
        assert!(cmd_grant("/", &[s("mcp"), s("/work"), s("read")], &mut rbus, &mut out).is_err());
        assert!(cmd_revoke(&[s("mcp")], &mut rbus, &mut out).is_err());

        rbus.available = false;
        assert!(cmd_rbus("/", &[s("list")], &mut rbus, &mut out).is_err());
    }

    #[test]
    fn executes_approvals_approve_and_deny_commands() {
        let mut rbus = MockRBus::new();

        let mut out = Vec::new();
        cmd_approvals(&[], &mut rbus, &mut out).unwrap();
        let list_out = String::from_utf8(out).unwrap();
        assert!(list_out.contains("pending"));
        assert!(list_out.contains("vfs.write"));
        assert!(list_out.contains("/work/alpha/doc.txt"));

        let mut out = Vec::new();
        cmd_approval_decide(true, &[s("1")], &mut rbus, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "approval 1 approved\n");

        let mut out = Vec::new();
        cmd_approval_decide(false, &[s("2")], &mut rbus, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "approval 2 denied\n");

        assert!(cmd_approval_decide(true, &[s("0")], &mut rbus, &mut Vec::new()).is_err());
        assert!(cmd_approvals(&[s("extra")], &mut rbus, &mut Vec::new()).is_err());
    }
}
