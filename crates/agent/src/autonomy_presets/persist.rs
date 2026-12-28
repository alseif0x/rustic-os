// SPDX-License-Identifier: Apache-2.0
//! Deterministic zero-`serde` text persistence for [`AutonomyState`].
//!
//! Persists presets, active preset ID, supply-chain fingerprint, and declined
//! recommendations across reboots while strictly failing closed on coarse tier keywords,
//! invalid scopes, `/vault`, unbounded TTLs, or malformed records. Ephemeral queued jobs
//! are never persisted and reload always starts in `AutonomyMode::Manual` (`ADR-0002`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use rustic_rbus::{ActionMask, AutonomyMode};

use crate::policy::{PolicyScope, format_action_mask};
use crate::session::AgentKind;

use super::{
    AUTONOMY_PRESET_SCHEMA_VERSION, AUTONOMY_STATE_SCHEMA_VERSION, AutonomyPreset, AutonomyRule,
    AutonomyState, DeclinedRecommendation, EffectKind, MAX_DECLINED_RECOMMENDATIONS,
    MAX_PRESET_ID_LEN, MAX_STATE_BYTES, MAX_STORED_PRESETS, PresetError, QueuedJobQueue,
    RuleConfirmation, SupplyChainFingerprint, TargetKind, compile_preset_to_policy,
    validate_identifier,
};

fn escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_text(raw: &str, line: usize) -> Result<String, PresetError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return Err(PresetError::ParseError { line }),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_action_mask_csv(val: &str, line: usize) -> Result<ActionMask, PresetError> {
    let mut mask = ActionMask::NONE;
    for tok in val.split(',').map(str::trim) {
        if tok.is_empty() {
            return Err(PresetError::ParseError { line });
        }
        let bit = match tok {
            "discover" => ActionMask::DISCOVER,
            "read" => ActionMask::READ,
            "write" => ActionMask::WRITE,
            "create" => ActionMask::CREATE,
            "delete" => ActionMask::DELETE,
            "snapshot" => ActionMask::SNAPSHOT,
            "rollback" => ActionMask::ROLLBACK,
            "exec" => ActionMask::EXEC,
            "audit_read" => ActionMask::AUDIT_READ,
            "admin" => ActionMask::ADMIN,
            "low" | "medium" | "high" | "total" | "all" | "*" => {
                return Err(PresetError::CoarseTierForbidden);
            }
            _ => return Err(PresetError::ParseError { line }),
        };
        mask |= bit;
    }
    if mask.is_empty() {
        return Err(PresetError::EmptyActions);
    }
    Ok(mask)
}

/// Serializes persistent autonomy state (presets, active preset ID, supply-chain fingerprint,
/// and declined recommendations) into deterministic `rustic-autonomy-state-v1` text.
/// Ephemeral queued jobs are intentionally omitted so reboot never revives queued work.
pub fn serialize_autonomy_state(state: &AutonomyState) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "format={AUTONOMY_STATE_SCHEMA_VERSION}");
    let _ = writeln!(out, "preset_schema={AUTONOMY_PRESET_SCHEMA_VERSION}");
    let _ = writeln!(
        out,
        "active_preset_id={}",
        state.active_preset_id.as_deref().unwrap_or("none")
    );
    let _ = writeln!(
        out,
        "provider_id={}",
        escape_text(&state.fingerprint.provider_id)
    );
    let _ = writeln!(
        out,
        "provider_version={}",
        escape_text(&state.fingerprint.provider_version)
    );
    let _ = writeln!(
        out,
        "tool_digest={}",
        escape_text(&state.fingerprint.tool_digest)
    );
    let _ = writeln!(
        out,
        "skill_digest={}",
        escape_text(&state.fingerprint.skill_digest)
    );

    for preset in &state.presets {
        let _ = writeln!(out, "\n[preset {}]", preset.preset_id);
        let _ = writeln!(out, "schema_version={}", preset.schema_version);
        let _ = writeln!(out, "title={}", escape_text(&preset.title));
        let _ = writeln!(out, "description={}", escape_text(&preset.description));
        let _ = writeln!(out, "revision={}", preset.revision);
        let _ = writeln!(out, "created_tick={}", preset.created_tick);
        let _ = writeln!(out, "expires_tick={}", preset.expires_tick);
        for rule in &preset.rules {
            let _ = writeln!(out, "[rule {}]", rule.rule_id);
            let _ = writeln!(out, "actor={}", rule.actor.as_deref().unwrap_or("*"));
            let _ = writeln!(
                out,
                "actor_kind={}",
                rule.actor_kind.map_or("*", AgentKind::as_str)
            );
            let _ = writeln!(out, "scope={}", rule.resource_scope.as_display());
            let _ = writeln!(out, "target_kind={}", rule.target_kind.as_str());
            let _ = writeln!(out, "actions={}", format_action_mask(rule.actions));
            let _ = writeln!(
                out,
                "destination={}",
                rule.destination.as_deref().unwrap_or("none")
            );
            let _ = writeln!(out, "effect_kind={}", rule.effect_kind.as_str());
            let _ = writeln!(out, "max_ttl_ms={}", rule.max_ttl_ms);
            let _ = writeln!(out, "confirmation={}", rule.confirmation.as_str());
        }
    }

    for declined in &state.declined_recommendations {
        let _ = writeln!(out, "\n[declined {}]", declined.recommendation_id);
        let _ = writeln!(out, "declined_tick={}", declined.declined_tick);
        let _ = writeln!(out, "reason={}", escape_text(&declined.reason));
    }
    out
}

enum ParseSection {
    Header,
    Preset(AutonomyPreset),
    Rule(AutonomyPreset, RuleDraft),
    Declined(DeclinedRecommendation),
}

struct RuleDraft {
    rule_id: String,
    actor: Option<String>,
    actor_kind: Option<AgentKind>,
    scope: Option<PolicyScope>,
    target_kind: Option<TargetKind>,
    actions: Option<ActionMask>,
    destination: Option<String>,
    effect_kind: Option<EffectKind>,
    max_ttl_ms: Option<u64>,
    confirmation: Option<RuleConfirmation>,
}

impl RuleDraft {
    fn new(rule_id: String) -> Self {
        Self {
            rule_id,
            actor: None,
            actor_kind: None,
            scope: None,
            target_kind: None,
            actions: None,
            destination: None,
            effect_kind: None,
            max_ttl_ms: None,
            confirmation: None,
        }
    }

    fn finish(self, line: usize) -> Result<AutonomyRule, PresetError> {
        Ok(AutonomyRule {
            rule_id: self.rule_id,
            actor: self.actor,
            actor_kind: self.actor_kind,
            resource_scope: self.scope.ok_or(PresetError::ParseError { line })?,
            target_kind: self.target_kind.ok_or(PresetError::ParseError { line })?,
            actions: self.actions.ok_or(PresetError::ParseError { line })?,
            destination: self.destination,
            effect_kind: self.effect_kind.ok_or(PresetError::ParseError { line })?,
            max_ttl_ms: self.max_ttl_ms.ok_or(PresetError::ParseError { line })?,
            confirmation: self.confirmation.ok_or(PresetError::ParseError { line })?,
        })
    }
}

fn finish_section(
    section: ParseSection,
    presets: &mut Vec<AutonomyPreset>,
    declined: &mut Vec<DeclinedRecommendation>,
    line: usize,
) -> Result<(), PresetError> {
    match section {
        ParseSection::Header => Ok(()),
        ParseSection::Preset(preset) => {
            compile_preset_to_policy(&preset)?;
            if presets.len() >= MAX_STORED_PRESETS {
                return Err(PresetError::TooManyPresets);
            }
            presets.push(preset);
            Ok(())
        }
        ParseSection::Rule(mut preset, draft) => {
            preset.rules.push(draft.finish(line)?);
            compile_preset_to_policy(&preset)?;
            if presets.len() >= MAX_STORED_PRESETS {
                return Err(PresetError::TooManyPresets);
            }
            presets.push(preset);
            Ok(())
        }
        ParseSection::Declined(rec) => {
            validate_identifier(&rec.recommendation_id, MAX_PRESET_ID_LEN)?;
            if declined.len() >= MAX_DECLINED_RECOMMENDATIONS {
                return Err(PresetError::TooManyDeclines);
            }
            declined.push(rec);
            Ok(())
        }
    }
}

/// Parses `rustic-autonomy-state-v1` text with strict fail-closed validation.
/// Always boots into `AutonomyMode::Manual` with an empty [`QueuedJobQueue`] per `ADR-0002`.
pub fn parse_autonomy_state(raw: &str) -> Result<AutonomyState, PresetError> {
    if raw.len() > MAX_STATE_BYTES {
        return Err(PresetError::StateTooLarge);
    }
    let mut seen_format = false;
    let mut active_preset_id: Option<String> = None;
    let mut fingerprint = SupplyChainFingerprint::default();
    let mut presets: Vec<AutonomyPreset> = Vec::new();
    let mut declined: Vec<DeclinedRecommendation> = Vec::new();
    let mut section = ParseSection::Header;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Some(id) = inner.strip_prefix("rule ") {
                let rule_id = String::from(id.trim());
                section = match section {
                    ParseSection::Preset(preset) => {
                        ParseSection::Rule(preset, RuleDraft::new(rule_id))
                    }
                    ParseSection::Rule(mut preset, prev_draft) => {
                        preset.rules.push(prev_draft.finish(line_no)?);
                        ParseSection::Rule(preset, RuleDraft::new(rule_id))
                    }
                    _ => return Err(PresetError::ParseError { line: line_no }),
                };
            } else if let Some(id) = inner.strip_prefix("preset ") {
                finish_section(section, &mut presets, &mut declined, line_no)?;
                section = ParseSection::Preset(AutonomyPreset {
                    schema_version: String::from(AUTONOMY_PRESET_SCHEMA_VERSION),
                    preset_id: String::from(id.trim()),
                    title: String::new(),
                    description: String::new(),
                    revision: 1,
                    created_tick: 0,
                    expires_tick: 0,
                    rules: Vec::new(),
                });
            } else if let Some(id) = inner.strip_prefix("declined ") {
                finish_section(section, &mut presets, &mut declined, line_no)?;
                section = ParseSection::Declined(DeclinedRecommendation {
                    recommendation_id: String::from(id.trim()),
                    declined_tick: 0,
                    reason: String::new(),
                });
            } else {
                return Err(PresetError::ParseError { line: line_no });
            }
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            return Err(PresetError::ParseError { line: line_no });
        };
        let key = k.trim();
        let val = v.trim();
        if matches!(
            key,
            "tier" | "level" | "trust" | "trust_level" | "permission_level"
        ) {
            return Err(PresetError::CoarseTierForbidden);
        }

        match &mut section {
            ParseSection::Header => match key {
                "format" => {
                    if val != AUTONOMY_STATE_SCHEMA_VERSION {
                        return Err(PresetError::BadSchemaVersion);
                    }
                    seen_format = true;
                }
                "preset_schema" => {
                    if val != AUTONOMY_PRESET_SCHEMA_VERSION {
                        return Err(PresetError::BadSchemaVersion);
                    }
                }
                "active_preset_id" => {
                    active_preset_id = (val != "none").then(|| String::from(val));
                }
                "provider_id" => fingerprint.provider_id = unescape_text(val, line_no)?,
                "provider_version" => fingerprint.provider_version = unescape_text(val, line_no)?,
                "tool_digest" => fingerprint.tool_digest = unescape_text(val, line_no)?,
                "skill_digest" => fingerprint.skill_digest = unescape_text(val, line_no)?,
                _ => return Err(PresetError::ParseError { line: line_no }),
            },
            ParseSection::Preset(preset) => match key {
                "schema_version" => preset.schema_version = String::from(val),
                "title" => preset.title = unescape_text(val, line_no)?,
                "description" => preset.description = unescape_text(val, line_no)?,
                "revision" => {
                    preset.revision = val
                        .parse::<u64>()
                        .map_err(|_| PresetError::ParseError { line: line_no })?;
                }
                "created_tick" => {
                    preset.created_tick = val
                        .parse::<u64>()
                        .map_err(|_| PresetError::ParseError { line: line_no })?;
                }
                "expires_tick" => {
                    preset.expires_tick = val
                        .parse::<u64>()
                        .map_err(|_| PresetError::ParseError { line: line_no })?;
                }
                _ => return Err(PresetError::ParseError { line: line_no }),
            },
            ParseSection::Rule(_, draft) => match key {
                "actor" => draft.actor = (val != "*").then(|| String::from(val)),
                "actor_kind" => {
                    draft.actor_kind = if val == "*" {
                        None
                    } else {
                        Some(
                            AgentKind::parse(val)
                                .ok_or(PresetError::ParseError { line: line_no })?,
                        )
                    };
                }
                "scope" => {
                    draft.scope = Some(if let Some(svc) = val.strip_prefix("service:") {
                        PolicyScope::Service(String::from(svc))
                    } else {
                        PolicyScope::Workspace(String::from(val))
                    });
                }
                "target_kind" => {
                    draft.target_kind = Some(
                        TargetKind::parse(val).ok_or(PresetError::ParseError { line: line_no })?,
                    );
                }
                "actions" => draft.actions = Some(parse_action_mask_csv(val, line_no)?),
                "destination" => draft.destination = (val != "none").then(|| String::from(val)),
                "effect_kind" => {
                    draft.effect_kind = Some(
                        EffectKind::parse(val).ok_or(PresetError::ParseError { line: line_no })?,
                    );
                }
                "max_ttl_ms" => {
                    draft.max_ttl_ms =
                        Some(val.parse::<u64>().map_err(|_| PresetError::InvalidTtl)?);
                }
                "confirmation" => {
                    draft.confirmation = Some(
                        RuleConfirmation::parse(val)
                            .ok_or(PresetError::ParseError { line: line_no })?,
                    );
                }
                _ => return Err(PresetError::ParseError { line: line_no }),
            },
            ParseSection::Declined(rec) => match key {
                "declined_tick" => {
                    rec.declined_tick = val
                        .parse::<u64>()
                        .map_err(|_| PresetError::ParseError { line: line_no })?;
                }
                "reason" => rec.reason = unescape_text(val, line_no)?,
                _ => return Err(PresetError::ParseError { line: line_no }),
            },
        }
    }

    finish_section(section, &mut presets, &mut declined, raw.lines().count())?;
    if !seen_format {
        return Err(PresetError::BadSchemaVersion);
    }
    if let Some(ref active) = active_preset_id
        && !presets.iter().any(|p| p.preset_id == *active)
    {
        return Err(PresetError::PresetNotFound);
    }

    Ok(AutonomyState {
        mode: AutonomyMode::Manual,
        active_preset_id,
        presets,
        declined_recommendations: declined,
        fingerprint,
        queue: QueuedJobQueue::new(),
        last_revoked_tick: None,
    })
}
