// SPDX-License-Identifier: Apache-2.0
//! First-party `context` `RBus` service schema registration, scope validation,
//! and wire payload encoders (`ADR-0002`, `ADR-0005`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    ALL_CONTEXT_KINDS_MASK, CONTEXT_DELTA_SCHEMA_VERSION, ChangesSinceOutcome, ContextEvent,
    ContextEventKind, ContextSnapshot, NewContextEvent, RunRecord, SnapshotObject,
    is_vault_context_path,
};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value, normalize_workspace_path,
};
use rustic_sdk::vfs::{Change, ChangeKind, FileKind};

use crate::engine::{BrokerFs, ExecFailure, optional_str_arg};
use crate::mission::MissionRecord;

const MAX_SNAP_WALK_DEPTH: usize = 16;
const MAX_SNAP_WALK_DIRS: usize = 512;
const MAX_SNAP_COLLECT_FILES: usize = 2048;

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

pub(crate) fn kv(key: &str, val: Value) -> (String, Value) {
    (String::from(key), val)
}

/// Registers the first-party `context` service (`context.snapshot`, `context.changes_since`).
pub(crate) fn register_context_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("context"),
        version: String::from("0.1.0"),
        description: String::from(
            "Scoped revision-based context snapshots and incremental deltas with opaque cursors",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("snapshot"),
                description: String::from(
                    "Capture a scoped metadata-only snapshot and pinned opaque delta cursor",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    p(
                        "path",
                        ParamType::Str,
                        false,
                        "Authorized workspace scope (default /work)",
                    ),
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Alias for path specifying workspace scope",
                    ),
                    p(
                        "kinds",
                        ParamType::Str,
                        false,
                        "Optional comma-separated event kinds filter",
                    ),
                    p(
                        "limit",
                        ParamType::U64,
                        false,
                        "Max snapshot entries returned (<= 256)",
                    ),
                    p(
                        "offset",
                        ParamType::U64,
                        false,
                        "Zero-based pagination offset (default 0)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("changes_since"),
                description: String::from(
                    "Fetch bounded scoped change deltas strictly after an opaque cursor",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    p(
                        "cursor",
                        ParamType::Str,
                        true,
                        "Opaque cursor from snapshot or prior delta",
                    ),
                    p(
                        "path",
                        ParamType::Str,
                        false,
                        "Authorized workspace scope matching cursor",
                    ),
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Alias for path specifying workspace scope",
                    ),
                    p(
                        "kinds",
                        ParamType::Str,
                        false,
                        "Optional comma-separated event kinds filter",
                    ),
                    p(
                        "limit",
                        ParamType::U64,
                        false,
                        "Max delta events per page (<= 64)",
                    ),
                    p(
                        "coalesce",
                        ParamType::Bool,
                        false,
                        "Collapse repeated file_edit events (default true)",
                    ),
                ],
            },
        ],
    });
}

/// Derives a non-zero per-boot cursor MAC salt without writing to disk (`ADR-0005`).
pub(crate) fn derive_context_boot_salt(boot_gen: u64, resume_audit_seq: u64) -> u64 {
    let mut seed = [0u8; 32];
    seed[0..16].copy_from_slice(b"rustic-ctx-salt1");
    seed[16..24].copy_from_slice(&boot_gen.to_be_bytes());
    seed[24..32].copy_from_slice(&resume_audit_seq.to_be_bytes());
    let digest = rustic_crypto::sha256(&seed);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes)
}

/// Extracts and validates the workspace scope for `context.*` calls, denying `/vault`.
pub(crate) fn extract_context_scope(
    req: &CallRequest,
    is_admin: bool,
) -> Result<String, RBusError> {
    let path_arg = match req.arg("path") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) if !s.is_empty() => Some(normalize_workspace_path(s)?),
        _ => return Err(RBusError::Invalid),
    };
    let scope_arg = match req.arg("scope") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) if !s.is_empty() => Some(normalize_workspace_path(s)?),
        _ => return Err(RBusError::Invalid),
    };
    let explicit = match (path_arg, scope_arg) {
        (Some(a), Some(b)) if a != b => return Err(RBusError::Invalid),
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let resolved = if let Some(norm) = explicit {
        if req.resource.starts_with('/') {
            let res_norm = normalize_workspace_path(&req.resource)?;
            if res_norm != norm {
                return Err(if is_admin {
                    RBusError::Invalid
                } else {
                    RBusError::Denied
                });
            }
        }
        norm
    } else if req.resource.starts_with('/') {
        normalize_workspace_path(&req.resource)?
    } else {
        String::from("/work")
    };
    if is_vault_context_path(&resolved) {
        return Err(RBusError::Denied);
    }
    Ok(resolved)
}

pub(crate) fn parse_kinds_mask(req: &CallRequest) -> Result<u32, ExecFailure> {
    match optional_str_arg(req, "kinds")? {
        None => Ok(ALL_CONTEXT_KINDS_MASK),
        Some(raw) => ContextEventKind::parse_filter_mask(raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_context_kinds")),
    }
}

pub(crate) fn parse_u64_opt(
    req: &CallRequest,
    key: &str,
    default: usize,
) -> Result<usize, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::U64(n)) => Ok(usize::try_from(*n).unwrap_or(usize::MAX)),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_argument",
        )),
    }
}

pub(crate) fn encode_snapshot(snap: ContextSnapshot) -> Value {
    let items: Vec<Value> = snap
        .items
        .into_iter()
        .map(|o| {
            Value::Map(vec![
                kv("object_ref", Value::Str(o.object_ref)),
                kv("kind", Value::Str(o.kind)),
                kv("path", Value::Str(o.path)),
                kv("version", Value::U64(o.version)),
                kv("size", Value::U64(o.size)),
                kv("summary", Value::Str(o.summary)),
            ])
        })
        .collect();
    let count = items.len() as u64;
    Value::Map(vec![
        kv("schema_version", Value::U64(u64::from(snap.schema_version))),
        kv("scope", Value::Str(snap.scope)),
        kv("kinds_mask", Value::U64(u64::from(snap.kinds_mask))),
        kv("cursor", Value::Str(snap.cursor)),
        kv("items", Value::List(items)),
        kv("count", Value::U64(count)),
        kv("total_in_scope", Value::U64(snap.total_in_scope as u64)),
        kv("truncated", Value::Bool(snap.truncated)),
        kv(
            "next_offset",
            snap.next_offset
                .map_or(Value::Null, |n| Value::U64(n as u64)),
        ),
    ])
}

pub(crate) fn encode_changes_outcome(
    norm_scope: &str,
    kinds_mask: u32,
    coalesce: bool,
    outcome: ChangesSinceOutcome,
) -> Value {
    match outcome {
        ChangesSinceOutcome::Delta(page) => {
            let events: Vec<Value> = page.events.into_iter().map(encode_event).collect();
            let count = events.len() as u64;
            Value::Map(vec![
                kv(
                    "schema_version",
                    Value::U64(u64::from(CONTEXT_DELTA_SCHEMA_VERSION)),
                ),
                kv("scope", Value::Str(String::from(norm_scope))),
                kv("kinds_mask", Value::U64(u64::from(kinds_mask))),
                kv("resync_required", Value::Bool(false)),
                kv("next_cursor", Value::Str(page.next_cursor)),
                kv("has_more", Value::Bool(page.has_more)),
                kv("coalesced", Value::Bool(coalesce)),
                kv("coalesced_count", Value::U64(page.coalesced_count as u64)),
                kv("count", Value::U64(count)),
                kv("events", Value::List(events)),
            ])
        }
        ChangesSinceOutcome::ResyncRequired { reason, hint } => Value::Map(vec![
            kv(
                "schema_version",
                Value::U64(u64::from(CONTEXT_DELTA_SCHEMA_VERSION)),
            ),
            kv("scope", Value::Str(String::from(norm_scope))),
            kv("resync_required", Value::Bool(true)),
            kv("reason", Value::Str(String::from(reason.as_str()))),
            kv("hint", Value::Str(String::from(hint))),
            kv("next_cursor", Value::Null),
            kv("has_more", Value::Bool(false)),
            kv("count", Value::U64(0)),
            kv("events", Value::List(Vec::new())),
        ]),
    }
}

fn encode_event(ev: ContextEvent) -> Value {
    let diag = ev.receipt_id.clone();
    Value::Map(vec![
        kv("seq", Value::U64(ev.seq)),
        kv("tick", Value::U64(ev.tick)),
        kv("kind", Value::Str(String::from(ev.kind.as_str()))),
        kv("object_ref", Value::Str(ev.object_ref)),
        kv("path", Value::Str(ev.path)),
        kv("old_path", ev.old_path.map_or(Value::Null, Value::Str)),
        kv("version", Value::U64(ev.version)),
        kv("actor_pid", Value::U64(ev.actor_pid)),
        kv("mission_id", ev.mission_id.map_or(Value::Null, Value::U64)),
        kv("receipt_id", ev.receipt_id.map_or(Value::Null, Value::Str)),
        kv("diagnostics_ref", diag.map_or(Value::Null, Value::Str)),
        kv("summary", Value::Str(ev.summary)),
    ])
}

pub(crate) fn file_ctx_event(
    tick: u64,
    kind: ContextEventKind,
    path: &str,
    old_path: Option<&str>,
    version: u64,
    actor_pid: u64,
    summary: String,
) -> NewContextEvent {
    NewContextEvent {
        tick,
        kind,
        path: String::from(path),
        old_path: old_path.map(String::from),
        version,
        actor_pid,
        mission_id: None,
        receipt_id: None,
        summary,
    }
}

pub(crate) fn mission_ctx_event(
    mission: &MissionRecord,
    state_label: &str,
    actor_pid: u64,
    version: u64,
    tick: u64,
) -> NewContextEvent {
    NewContextEvent {
        tick,
        kind: ContextEventKind::MissionStatus,
        path: mission.scope.clone(),
        old_path: None,
        version,
        actor_pid,
        mission_id: Some(mission.id),
        receipt_id: None,
        summary: format!(
            "mission:{} state={state_label} name={}",
            mission.id, mission.name
        ),
    }
}

pub(crate) fn merge_change_ctx_event(
    actor_pid: u64,
    mission_id: u64,
    chg: &Change,
    tick: u64,
) -> NewContextEvent {
    let (kind, old_path) = match chg.kind {
        ChangeKind::Added => (ContextEventKind::FileCreate, None),
        ChangeKind::Modified => (ContextEventKind::FileEdit, None),
        ChangeKind::Removed => (ContextEventKind::FileDelete, None),
        ChangeKind::Moved { .. } => (ContextEventKind::FileMove, chg.old_path.clone()),
    };
    let ver = chg
        .new
        .map(|v| v.generation)
        .or_else(|| chg.old.map(|v| v.generation))
        .unwrap_or(1);
    NewContextEvent {
        tick,
        kind,
        path: chg.path.clone(),
        old_path,
        version: ver,
        actor_pid,
        mission_id: Some(mission_id),
        receipt_id: None,
        summary: format!("mission:{mission_id} {} v={ver}", kind.as_str()),
    }
}

pub(crate) fn receipt_ctx_event(rec: &RunRecord, tick: u64) -> NewContextEvent {
    let exit = rec
        .exit_code
        .map_or_else(|| String::from("none"), |c| format!("{c}"));
    NewContextEvent {
        tick,
        kind: ContextEventKind::TestReceipt,
        path: rec.mission_scope.clone(),
        old_path: None,
        version: rec.id,
        actor_pid: rec.owner.pid,
        mission_id: Some(rec.mission_id),
        receipt_id: Some(format!("run:{}", rec.id)),
        summary: format!(
            "run:{} state={} exit={exit} entry={}",
            rec.id,
            rec.state.as_str(),
            rec.entry
        ),
    }
}

pub(crate) fn collect_snapshot_files<F: BrokerFs>(
    fs: &mut F,
    scope: &str,
    out: &mut Vec<SnapshotObject>,
) {
    if let Ok(st) = fs.stat(scope)
        && st.kind == FileKind::File
    {
        let sum = format!("file bytes={}", st.size);
        out.push(SnapshotObject::file(scope, st.generation, st.size, &sum));
        return;
    }
    let mut stack = vec![(String::from(scope), 0usize)];
    let (mut dirs, mut files) = (0usize, 0usize);
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_SNAP_WALK_DEPTH || dirs >= MAX_SNAP_WALK_DIRS || skip_path(&dir) {
            continue;
        }
        dirs += 1;
        let Ok(entries) = fs.readdir(&dir) else {
            continue;
        };
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let child = if dir == "/" {
                format!("/{}", e.name)
            } else {
                format!("{dir}/{}", e.name)
            };
            if skip_path(&child) {
                continue;
            }
            match e.kind {
                FileKind::Directory if depth < MAX_SNAP_WALK_DEPTH => {
                    stack.push((child, depth + 1));
                }
                FileKind::File if files < MAX_SNAP_COLLECT_FILES => {
                    let ver = fs.stat(&child).map_or(1, |s| s.generation);
                    let sum = format!("file bytes={}", e.size);
                    out.push(SnapshotObject::file(&child, ver, e.size, &sum));
                    files += 1;
                }
                _ => {}
            }
        }
    }
}

fn skip_path(path: &str) -> bool {
    is_vault_context_path(path) || path == "/missions" || path.starts_with("/missions/")
}
