// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Rules-Only Persistence Codec for [`super::automation::AutomationEngine`]
//! (`#249` WP5, `rustic-automation-v1`, strictly `revived_grants == 0`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use super::automation::{
    AUTOMATION_SCHEMA, AutomationEngine, AutomationEventSource, AutomationRebootReport,
    AutomationResourceLimits, AutomationRule, AutomationSchedule, ConfirmationRequirement,
    MissedSchedulePolicy, PilotWorkflowKind,
};
use super::{MultiAgentError, decode_escaped, encode_escaped};

/// Persists ONLY automation rule definitions — strictly ZERO live grants (`ADR-0002`).
pub fn serialize_automation_rules(engine: &AutomationEngine) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "schema={AUTOMATION_SCHEMA}\ngrants_persisted=0");
    for rule in engine.rules.values() {
        let sched_str = match &rule.schedule {
            None => String::from("none"),
            Some(s) => format!(
                "{},{},{},{},{},{}",
                s.interval_ticks,
                s.next_run_tick,
                s.timezone_offset_minutes,
                s.missed_policy.as_str(),
                s.run_while_locked,
                s.allow_offline
            ),
        };
        let _ = writeln!(
            out,
            "rule|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            rule.rule_id,
            encode_escaped(&rule.owner),
            encode_escaped(&rule.name),
            rule.event_source.as_str(),
            encode_escaped(&rule.path_filter_prefix),
            encode_escaped(rule.filename_contains.as_deref().unwrap_or("")),
            encode_escaped(&rule.workflow.encode()),
            encode_escaped(&rule.scope),
            rule.confirmation_policy.as_str(),
            encode_escaped(&sched_str),
            rule.expires_tick,
            rule.limits.max_queue_depth,
            rule.limits.debounce_window_ticks,
            rule.limits.max_retries,
            rule.limits.max_runs_per_window,
            rule.limits.window_ticks,
            rule.dry_run,
            rule.paused,
        );
    }
    out
}

/// Restores persisted automation rules after reboot with strictly ZERO revived grants.
pub fn restore_automation_after_reboot(
    serialized: &str,
) -> Result<(AutomationEngine, AutomationRebootReport), MultiAgentError> {
    let mut lines = serialized.lines().filter(|l| !l.trim().is_empty());
    let first = lines.next().ok_or(MultiAgentError::ParseError)?;
    if first != format!("schema={AUTOMATION_SCHEMA}") {
        return Err(MultiAgentError::InvalidSchemaVersion);
    }
    let grant_hdr = lines.next().ok_or(MultiAgentError::ParseError)?;
    if grant_hdr != "grants_persisted=0" {
        return Err(MultiAgentError::ParseError);
    }
    let mut engine = AutomationEngine::default();
    let mut unauthorized_rule_ids = Vec::new();
    for line in lines {
        let Some(rest) = line.strip_prefix("rule|") else {
            return Err(MultiAgentError::ParseError);
        };
        let rule = parse_automation_rule(rest)?;
        unauthorized_rule_ids.push(rule.rule_id);
        engine.rules.insert(rule.rule_id, rule);
    }

    let report = AutomationRebootReport {
        restored_rules: engine.rules.len(),
        revived_grants: 0,
        unauthorized_rule_ids,
    };
    Ok((engine, report))
}

fn parse_automation_rule(rest: &str) -> Result<AutomationRule, MultiAgentError> {
    let p: Vec<&str> = rest.split('|').collect();
    if p.len() != 18 {
        return Err(MultiAgentError::ParseError);
    }
    let rule_id: u64 = p[0].parse().map_err(|_| MultiAgentError::ParseError)?;
    let owner = decode_escaped(p[1])?;
    let name = decode_escaped(p[2])?;
    let event_source = AutomationEventSource::parse(p[3]).ok_or(MultiAgentError::ParseError)?;
    let path_filter_prefix = decode_escaped(p[4])?;
    let fn_raw = decode_escaped(p[5])?;
    let filename_contains = (!fn_raw.is_empty()).then_some(fn_raw);
    let workflow = PilotWorkflowKind::parse(&decode_escaped(p[6])?)?;
    let scope = decode_escaped(p[7])?;
    let confirmation_policy =
        ConfirmationRequirement::parse(p[8]).ok_or(MultiAgentError::ParseError)?;
    let sched_raw = decode_escaped(p[9])?;
    let schedule = if sched_raw == "none" {
        None
    } else {
        let sp: Vec<&str> = sched_raw.split(',').collect();
        if sp.len() != 6 {
            return Err(MultiAgentError::ParseError);
        }
        Some(AutomationSchedule {
            interval_ticks: sp[0].parse().map_err(|_| MultiAgentError::ParseError)?,
            next_run_tick: sp[1].parse().map_err(|_| MultiAgentError::ParseError)?,
            timezone_offset_minutes: sp[2].parse().map_err(|_| MultiAgentError::ParseError)?,
            missed_policy: MissedSchedulePolicy::parse(sp[3]).ok_or(MultiAgentError::ParseError)?,
            run_while_locked: sp[4] == "true",
            allow_offline: sp[5] == "true",
        })
    };
    let expires_tick: u64 = p[10].parse().map_err(|_| MultiAgentError::ParseError)?;
    let limits = AutomationResourceLimits {
        max_queue_depth: p[11].parse().map_err(|_| MultiAgentError::ParseError)?,
        debounce_window_ticks: p[12].parse().map_err(|_| MultiAgentError::ParseError)?,
        max_retries: p[13].parse().map_err(|_| MultiAgentError::ParseError)?,
        max_runs_per_window: p[14].parse().map_err(|_| MultiAgentError::ParseError)?,
        window_ticks: p[15].parse().map_err(|_| MultiAgentError::ParseError)?,
    };
    Ok(AutomationRule {
        schema_version: String::from(AUTOMATION_SCHEMA),
        rule_id,
        owner,
        name,
        event_source,
        path_filter_prefix,
        filename_contains,
        workflow,
        scope,
        confirmation_policy,
        schedule,
        expires_tick,
        limits,
        dry_run: p[16] == "true",
        paused: p[17] == "true",
        created_tick: 0,
    })
}
