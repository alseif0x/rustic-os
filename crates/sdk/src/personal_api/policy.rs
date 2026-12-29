// SPDX-License-Identifier: Apache-2.0
//! Public-vs-private surface gating, typed parameter validation, and strict payload bounds
//! for [`crate::personal_api`].

use alloc::format;
use alloc::string::String;

use rustic_rbus::{ActionDesc, ActionMask, ParamType, Value};

use super::types::{MAX_PERSONAL_PAYLOAD_BYTES, PersonalApiError, TypedParamMap};

/// Surface classification for `(service, action)` pairs on the Personal API boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SurfaceDisposition {
    /// Explicitly permitted personal user-space surface.
    AllowedPersonal,
    /// Private administrative or privileged OS surface; refused with `AdminSurfacePrivate`.
    AdminPrivate,
    /// Protected human approval or merge surface (`ADR-0007`); refused with `ApprovalRequired`.
    ProtectedApproval,
    /// Unrecognized service or action not part of the personal surface contract.
    UnsupportedSurface,
}

/// Classifies `(service, action)` against the explicit Personal API surface gate.
///
/// Preserves administrative privacy by denying raw system/package/snapshot/audit/policy
/// management actions and preserving `ADR-0007` hardware-confirmed approval boundaries.
pub fn classify_surface(service: &str, action: &str) -> SurfaceDisposition {
    match service {
        // Entirely private administrative services.
        "sys" | "policy" | "keyring" => SurfaceDisposition::AdminPrivate,

        // Hardware-confirmed approval surface (ADR-0007): never programmatically callable.
        "approval" => SurfaceDisposition::ProtectedApproval,

        "vfs" => match action {
            "read" | "write" | "list" | "stat" | "mkdir" | "unlink" | "rmdir" | "rename"
            | "tar_create" | "tar_extract" | "tar_list" => SurfaceDisposition::AllowedPersonal,
            "vault_unlock" | "vault_lock" | "vault_status" => SurfaceDisposition::AdminPrivate,
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "mission" => match action {
            "open" | "status" | "diff" | "submit" | "wait" | "refresh" | "abandon" => {
                SurfaceDisposition::AllowedPersonal
            }
            "merge" | "undo" | "approve" | "reject" | "request_changes" | "resume" => {
                SurfaceDisposition::ProtectedApproval
            }
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "notes" => match action {
            "list" | "read" | "write" | "search" | "export" | "migrate_preview" => {
                SurfaceDisposition::AllowedPersonal
            }
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "jobs" => match action {
            "start" | "poll" | "cancel" | "status" => SurfaceDisposition::AllowedPersonal,
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "pkg" => match action {
            "list" | "inspect" | "upgrade_diff" => SurfaceDisposition::AllowedPersonal,
            "install" | "remove" | "rollback" | "fetch" | "upgrade" | "health_confirm"
            | "slot_rollback" | "ota_stage" | "ota_apply" | "ota_rollback" => {
                SurfaceDisposition::AdminPrivate
            }
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "snap" => match action {
            "list" | "diff" | "create" => SurfaceDisposition::AllowedPersonal,
            "rollback" | "delete" => SurfaceDisposition::AdminPrivate,
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "audit" => match action {
            "clear" | "grants" | "revoke_pid" | "truncate" | "delete" => {
                SurfaceDisposition::AdminPrivate
            }
            "tail" | "verify" => SurfaceDisposition::AllowedPersonal,
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "agent" => match action {
            "session_info" | "grants" => SurfaceDisposition::AllowedPersonal,
            "session_open" | "session_stop" | "pair" | "policy_reload" => {
                SurfaceDisposition::AdminPrivate
            }
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "ui" => match action {
            "info" | "windows" | "tree" | "action" | "clipboard_get" | "clipboard_set"
            | "notify" => SurfaceDisposition::AllowedPersonal,
            "poll_launch" | "set_display_mode" | "status_bar" | "screenshot"
            | "set_shell_config" | "prompt_show" | "prompt_decide" => {
                SurfaceDisposition::AdminPrivate
            }
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "net" => match action {
            "info" | "list_egress" | "stats" => SurfaceDisposition::AllowedPersonal,
            "allow_egress" | "clear_egress" | "set_profile" | "set_static" | "dhcp"
            | "load_trust" | "set_app_policy" | "set_doh" => SurfaceDisposition::AdminPrivate,
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "context-engine" => match action {
            "continuum_list" | "continuum_inspect" | "continuum_impact" | "continuum_preview"
            | "continuum_compare" => SurfaceDisposition::AllowedPersonal,
            "continuum_apply" | "continuum_discard" | "continuum_resume" => {
                SurfaceDisposition::ProtectedApproval
            }
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "run" => match action {
            "start" | "status" | "wait" | "cancel" => SurfaceDisposition::AllowedPersonal,
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        "workflow" => match action {
            "list" | "run" | "status" | "cancel" => SurfaceDisposition::AllowedPersonal,
            _ => SurfaceDisposition::UnsupportedSurface,
        },

        _ => SurfaceDisposition::UnsupportedSurface,
    }
}

/// Returns `true` strictly when `(service, action)` is an allowed public Personal API action.
pub fn is_allowed_personal_action(service: &str, action: &str) -> bool {
    classify_surface(service, action) == SurfaceDisposition::AllowedPersonal
}

/// Enforces the public-vs-private Personal API surface gate before any bus invocation.
pub fn enforce_surface_gate(
    service: &str,
    action: &str,
    required_mask: Option<ActionMask>,
) -> Result<(), PersonalApiError> {
    if let Some(mask) = required_mask
        && (mask.contains(ActionMask::ADMIN) || mask.contains(ActionMask::ROLLBACK))
    {
        return Err(PersonalApiError::AdminSurfacePrivate {
            service: String::from(service),
            action: String::from(action),
            hint: format!(
                "'{service}.{action}' requires privileged ADMIN/ROLLBACK authority and is private to OS administration."
            ),
        });
    }

    match classify_surface(service, action) {
        SurfaceDisposition::AllowedPersonal => Ok(()),
        SurfaceDisposition::AdminPrivate => Err(PersonalApiError::AdminSurfacePrivate {
            service: String::from(service),
            action: String::from(action),
            hint: format!(
                "'{service}.{action}' is a private administrative surface; run it via the local OS owner console or admin policy path."
            ),
        }),
        SurfaceDisposition::ProtectedApproval => Err(PersonalApiError::ApprovalRequired {
            service: String::from(service),
            action: String::from(action),
            hint: format!(
                "'{service}.{action}' requires ADR-0007 hardware-confirmed human approval in Aurora Forge or compositor Trusted System Prompt."
            ),
        }),
        SurfaceDisposition::UnsupportedSurface => Err(PersonalApiError::SchemaUnsupported {
            service: String::from(service),
            action: String::from(action),
            hint: format!(
                "Action '{service}.{action}' is not exposed by rustic-personal-api-v1; call discover_actions to inspect supported actions."
            ),
        }),
    }
}

/// Computes the deterministic serialized byte footprint of a [`TypedParamMap`].
pub fn estimate_payload_bytes(params: &TypedParamMap) -> usize {
    let mut total = 4usize;
    for (key, value) in params.entries() {
        total = total.saturating_add(4).saturating_add(key.len());
        total = total.saturating_add(value_footprint_bytes(value));
    }
    total
}

fn value_footprint_bytes(value: &Value) -> usize {
    match value {
        Value::Null => 1,
        Value::Bool(_) => 2,
        Value::U64(_) => 9,
        Value::Str(s) => 5usize.saturating_add(s.len()),
        Value::Bytes(b) => 5usize.saturating_add(b.len()),
        Value::List(items) => items.iter().fold(5usize, |acc, item| {
            acc.saturating_add(value_footprint_bytes(item))
        }),
        Value::Map(entries) => entries.iter().fold(5usize, |acc, (k, v)| {
            acc.saturating_add(4)
                .saturating_add(k.len())
                .saturating_add(value_footprint_bytes(v))
        }),
    }
}

/// Validates parameter presence, exact [`ParamType`] matching, absence of unknown fields,
/// and the strict `MAX_PERSONAL_PAYLOAD_BYTES` (16 KiB) payload budget.
pub fn validate_typed_params(
    desc: &ActionDesc,
    params: &TypedParamMap,
) -> Result<(), PersonalApiError> {
    let payload_bytes = estimate_payload_bytes(params);
    if payload_bytes > MAX_PERSONAL_PAYLOAD_BYTES {
        return Err(PersonalApiError::PayloadTooLarge {
            actual_bytes: payload_bytes,
            max_bytes: MAX_PERSONAL_PAYLOAD_BYTES,
        });
    }

    for required in &desc.params {
        match params.get(&required.name) {
            Some(val) => {
                if !value_matches_param_type(val, required.kind) {
                    return Err(PersonalApiError::InvalidParameter {
                        field: required.name.clone(),
                        detail: format!(
                            "parameter '{}' expected type {:?}",
                            required.name, required.kind
                        ),
                    });
                }
            }
            None if required.required => {
                return Err(PersonalApiError::InvalidParameter {
                    field: required.name.clone(),
                    detail: format!("missing required parameter '{}'", required.name),
                });
            }
            None => {}
        }
    }

    for (key, _) in params.entries() {
        if !desc.params.iter().any(|p| p.name == *key) {
            return Err(PersonalApiError::InvalidParameter {
                field: key.clone(),
                detail: format!(
                    "undeclared parameter '{}' rejected by action '{}'",
                    key, desc.name
                ),
            });
        }
    }

    Ok(())
}

const fn value_matches_param_type(val: &Value, expected: ParamType) -> bool {
    matches!(
        (val, expected),
        (Value::Str(_), ParamType::Str)
            | (Value::U64(_), ParamType::U64)
            | (Value::Bool(_), ParamType::Bool)
            | (Value::Bytes(_), ParamType::Bytes)
    )
}
