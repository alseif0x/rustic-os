// SPDX-License-Identifier: Apache-2.0
//! Typed `RBus` descriptors, response encoders, and error mappers for [`super::ContinuumRpcRuntime`].

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::hex_encode_digest;
use rustic_continuum::objective_ui::{
    AffectedItemExplanation, EvidenceLabel, ObjectiveSummary, ObjectiveUiError, RebuildPreviewModel,
};
use rustic_continuum::task_resume::{
    AppResumeCapabilities, MonitorBounds, RestoreEnvironment, TASK_RESUME_SCHEMA_VERSION,
    TaskResumeError, WindowRect,
};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

pub(super) type RpcErr = (RBusError, &'static str);
pub(super) type RpcResult = Result<Value, RpcErr>;
pub(super) const UNAVAIL: RpcErr = (RBusError::Unavailable, "session_unavailable");

const ACTION_SPECS: &[(&str, &str, bool, &str)] = &[
    (
        "continuum_list",
        "List objectives, processes, and task-resume cards",
        false,
        "space_id:s,view_mode:s,include_redacted:b",
    ),
    (
        "continuum_inspect",
        "Inspect objective and searchable timeline",
        false,
        "objective_id:s,project_id:s,query:s,space_id:s",
    ),
    (
        "continuum_impact",
        "Compute conservative impact plan (0 live writes)",
        false,
        "target_op_id:s!,scope:s,space_id:s",
    ),
    (
        "continuum_preview",
        "Run isolated CoW What-If preview (0 live writes)",
        false,
        "target_op_id:s!,scope:s,space_id:s",
    ),
    (
        "continuum_compare",
        "Compare live workspace vs open preview and detect drift",
        false,
        "plan_id:u,space_id:s",
    ),
    (
        "continuum_discard",
        "Discard active What-If CoW branch (0 live writes)",
        true,
        "plan_id:u,space_id:s",
    ),
    (
        "continuum_apply",
        "Apply hardware-confirmed exact-digest What-If candidate",
        true,
        "approval_digest:s!,idempotency_key:s!,plan_id:u,space_id:s",
    ),
    (
        "continuum_resume",
        "Manage opt-in Task Resume & Offline Project Switcher",
        true,
        "mode:s,project_id:s,target:s,human_requested:b,space_id:s",
    ),
];

/// Returns the 8 typed `RBus` action descriptors for Continuum `#358` & `#253`.
pub fn continuum_action_descs() -> Vec<ActionDesc> {
    ACTION_SPECS
        .iter()
        .map(|&(name, desc, is_write, csv)| ActionDesc {
            name: String::from(name),
            description: String::from(desc),
            required_action: if is_write {
                ActionMask::WRITE
            } else {
                ActionMask::READ
            },
            params: csv.split(',').filter_map(parse_param).collect(),
        })
        .collect()
}

fn parse_param(tok: &str) -> Option<ParamDesc> {
    let (name, spec) = tok.split_once(':')?;
    let required = spec.ends_with('!');
    let kind = match spec.trim_end_matches('!') {
        "u" => ParamType::U64,
        "b" => ParamType::Bool,
        _ => ParamType::Str,
    };
    Some(ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(name),
    })
}

pub(super) fn default_restore_env() -> RestoreEnvironment {
    RestoreEnvironment {
        installed_adapters: BTreeMap::from([(
            "rustic-editor".into(),
            AppResumeCapabilities::full_editor("rustic-editor", "1.0.0"),
        )]),
        monitors: vec![MonitorBounds {
            monitor_id: "eDP-1".into(),
            rect: WindowRect::new(0, 0, 1280, 720),
            is_primary: true,
        }],
        newer_draft_ticks: BTreeMap::new(),
    }
}

pub(super) fn res_out(mode: &str, extra: &[(&str, Value)]) -> Value {
    let mut out = vec![
        (
            String::from("schema_version"),
            sv(TASK_RESUME_SCHEMA_VERSION),
        ),
        (String::from("mode"), sv(mode)),
        (String::from("revived_grants"), uv(0)),
        (String::from("restarted_agent_processes"), uv(0)),
        (String::from("executed_commands_on_restore"), uv(0)),
    ];
    for (k, v) in extra {
        out.push((String::from(*k), v.clone()));
    }
    Value::Map(out)
}

pub(super) fn enc_obj(o: &ObjectiveSummary) -> Value {
    let ev = if o.redacted {
        EvidenceLabel::Unavailable.tag()
    } else {
        EvidenceLabel::Observed.tag()
    };
    map(&[
        ("objective_id", sv(&o.objective_id)),
        ("space_id", sv(&o.space_id)),
        ("project_id", sv(&o.project_id)),
        ("title", sv(&o.title)),
        ("owner", sv(&o.owner)),
        ("status", sv(o.status.as_str())),
        ("workers", sl(&o.workers)),
        ("blockers", sl(&o.blockers)),
        ("attempt_count", uv(o.attempts.len() as u64)),
        ("evidence_label", sv(ev)),
        ("redacted", bv(o.redacted)),
    ])
}

pub(super) fn enc_items(items: &[AffectedItemExplanation]) -> Value {
    Value::List(
        items
            .iter()
            .map(|it| {
                map(&[
                    ("item_id", sv(&it.item_id)),
                    ("category", sv(&it.category)),
                    ("evidence_label", sv(it.evidence_label.tag())),
                    ("paths", sl(&it.paths)),
                    ("explanation", sv(&it.explanation)),
                ])
            })
            .collect(),
    )
}

pub(super) fn enc_preview(pv: &RebuildPreviewModel, cli: &str) -> Value {
    map(&[
        ("plan_id", uv(pv.plan_id)),
        ("plan_digest", sv(&hex_encode_digest(&pv.plan_digest))),
        (
            "approval_digest",
            sv(&hex_encode_digest(&pv.approval_digest)),
        ),
        ("branch_id", uv(pv.branch_id)),
        ("phase", sv(pv.phase.as_str())),
        ("selected_operation", sv(&pv.selected_operation)),
        ("live_writes", uv(pv.live_writes_during_preview)),
        ("auto_promotable", bv(pv.auto_promotable)),
        ("stale", bv(pv.stale)),
        ("live_smoke_passed", bv(pv.live_test_result.passed)),
        (
            "candidate_smoke_passed",
            bv(pv.candidate_test_result.passed),
        ),
        ("preserved_count", uv(pv.preserved_work.len() as u64)),
        ("regenerated_count", uv(pv.regenerated_outputs.len() as u64)),
        ("conflict_count", uv(pv.conflicts.len() as u64)),
        (
            "irreversible_count",
            uv(pv.irreversible_effects.len() as u64),
        ),
        ("cleanup_blocks", uv(pv.cleanup_cost.own_blocks)),
        ("cleanup_bytes", uv(pv.cleanup_cost.reclaimable_bytes)),
        ("preserved_work", enc_items(&pv.preserved_work)),
        ("regenerated_outputs", enc_items(&pv.regenerated_outputs)),
        ("conflicts", enc_items(&pv.conflicts)),
        ("irreversible_effects", enc_items(&pv.irreversible_effects)),
        ("rendered_cli", sv(cli)),
    ])
}

pub(super) fn map_ui(err: ObjectiveUiError) -> RpcErr {
    match err {
        ObjectiveUiError::ObjectiveNotFound | ObjectiveUiError::NoActivePreview => {
            (RBusError::NotFound, "not_found")
        }
        ObjectiveUiError::Unauthorized | ObjectiveUiError::CoarseTierForbidden => {
            (RBusError::Denied, "unauthorized")
        }
        ObjectiveUiError::HardwareConfirmationRequired => {
            (RBusError::Denied, "hardware_confirmation_required")
        }
        ObjectiveUiError::ReauthorizationRequired => {
            (RBusError::Denied, "reauthorization_required")
        }
        ObjectiveUiError::ApprovalDigestMismatch => {
            (RBusError::Invalid, "approval_digest_mismatch")
        }
        ObjectiveUiError::ComparisonStaleNeedsFreshReview(_) => {
            (RBusError::Conflict, "comparison_stale_needs_fresh_review")
        }
        _ => (RBusError::Invalid, "continuum_error"),
    }
}

pub(super) fn map_res(err: TaskResumeError) -> RpcErr {
    match err {
        TaskResumeError::ProjectNotFound => (RBusError::NotFound, "project_not_found"),
        TaskResumeError::ProjectLocked => (RBusError::Conflict, "project_locked"),
        TaskResumeError::ExplicitHumanRequestRequired => {
            (RBusError::Denied, "explicit_human_request_required")
        }
        TaskResumeError::ScopeUnauthorized | TaskResumeError::ExcludedOrSecretPath => {
            (RBusError::Denied, "scope_unauthorized")
        }
        _ => (RBusError::Invalid, "task_resume_error"),
    }
}

pub(super) fn parse_hex32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let (mut out, b) = ([0u8; 32], raw.as_bytes());
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    for i in 0..32 {
        out[i] = (nib(b[i * 2])? << 4) | nib(b[i * 2 + 1])?;
    }
    Some(out)
}

pub(super) fn map(items: &[(&str, Value)]) -> Value {
    Value::Map(
        items
            .iter()
            .map(|(k, v)| (String::from(*k), v.clone()))
            .collect(),
    )
}
pub(super) fn sv(s: &str) -> Value {
    Value::Str(String::from(s))
}
pub(super) fn uv(n: u64) -> Value {
    Value::U64(n)
}
pub(super) fn bv(v: bool) -> Value {
    Value::Bool(v)
}
pub(super) fn sl(items: &[String]) -> Value {
    Value::List(items.iter().map(|s| Value::Str(s.clone())).collect())
}
pub(super) fn opt_str<'a>(req: &'a CallRequest, k: &str) -> Option<&'a str> {
    req.arg(k).and_then(Value::as_str)
}
pub(super) fn req_str<'a>(req: &'a CallRequest, k: &str) -> Result<&'a str, RpcErr> {
    opt_str(req, k).ok_or((RBusError::Invalid, "missing_required_field"))
}
pub(super) fn opt_bool(req: &CallRequest, k: &str) -> Option<bool> {
    req.arg(k).and_then(Value::as_bool)
}
