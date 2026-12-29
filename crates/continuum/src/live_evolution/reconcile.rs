// SPDX-License-Identifier: Apache-2.0
//! `ADR-0002` grant revalidation and post-power-loss single-authority reconciliation (`#340`).

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_agent::is_coarse_tier_token;

use super::state_schema::HandoverJournalRecord;
use super::{LIVE_EVOLUTION_SCHEMA_VERSION, LiveEvolutionError};

/// Active `ADR-0002` grant record evaluated by [`GrantRevalidator`] during handover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceGrantRecord {
    pub grant_id: u64,
    pub subject: String,
    pub scope: String,
    pub action: String,
    pub expires_tick: u64,
    pub revoked: bool,
}

/// Decision returned by [`GrantRevalidator::revalidate`] for each grant during handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantRevalidationDecision {
    ValidRevalidated,
    DroppedRevoked,
    DroppedExpired,
    DroppedScopeInvalid,
    DroppedCoarseTier,
}

/// Explicit authority revalidation boundary required on EVERY handover (`ADR-0002`).
///
/// Handover MUST revalidate grants against current policy rather than copying incumbent grants.
pub trait GrantRevalidator {
    fn revalidate(
        &self,
        grant: &ServiceGrantRecord,
        candidate_version: &str,
        now_tick: u64,
    ) -> GrantRevalidationDecision;
}

/// Standard fail-closed policy revalidator dropping revoked, expired, out-of-scope, and
/// coarse-tier grants (`ADR-0002`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyGrantRevalidator {
    pub revoked_grant_ids: BTreeSet<u64>,
    pub allowed_scopes: Option<BTreeSet<String>>,
}

impl GrantRevalidator for PolicyGrantRevalidator {
    fn revalidate(
        &self,
        grant: &ServiceGrantRecord,
        _candidate_version: &str,
        now_tick: u64,
    ) -> GrantRevalidationDecision {
        if grant.revoked || self.revoked_grant_ids.contains(&grant.grant_id) {
            return GrantRevalidationDecision::DroppedRevoked;
        }
        if now_tick >= grant.expires_tick {
            return GrantRevalidationDecision::DroppedExpired;
        }
        if is_coarse_tier_token(&grant.action) || grant.action.trim().is_empty() {
            return GrantRevalidationDecision::DroppedCoarseTier;
        }
        if grant.scope.trim().is_empty() {
            return GrantRevalidationDecision::DroppedScopeInvalid;
        }
        if let Some(allowed) = &self.allowed_scopes
            && !allowed.contains(&grant.scope)
        {
            return GrantRevalidationDecision::DroppedScopeInvalid;
        }
        GrantRevalidationDecision::ValidRevalidated
    }
}

/// Observed instance record present on boot/recovery during power-loss reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedInstance {
    pub instance_id: u64,
    pub handle_gen: u64,
    pub alive: bool,
}

/// Result returned by [`reconcile_handover_after_power_loss`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerLossReconcileReport {
    pub schema_version: String,
    pub handover_id: u64,
    pub service_name: String,
    pub authoritative_instance_id: u64,
    pub active_authoritative_instances: usize,
    pub fenced_instance_ids: Vec<u64>,
    pub fenced_handle_gen: u64,
    pub commit_marker_observed: bool,
    pub split_brain_prevented: bool,
    pub revived_grants: usize,
    pub preserved_committed_operation_ids: Vec<String>,
}

/// Reconciles an interrupted handover after simulated or real power loss, guaranteeing
/// **exactly one authoritative service instance** (never split-brain, never zero) and
/// fencing all non-authoritative instances with a fresh monotonic `handle_gen`.
pub fn reconcile_handover_after_power_loss(
    journal: &HandoverJournalRecord,
    observed_instances: &[ObservedInstance],
) -> Result<PowerLossReconcileReport, LiveEvolutionError> {
    journal.verify_integrity()?;

    let authoritative_instance_id = if journal.commit_marker_written {
        journal.candidate_instance_id
    } else {
        journal.incumbent_instance_id
    };

    let mut fenced_set = BTreeSet::new();
    let non_auth_from_journal = if journal.commit_marker_written {
        journal.incumbent_instance_id
    } else {
        journal.candidate_instance_id
    };
    fenced_set.insert(non_auth_from_journal);
    for inst in observed_instances {
        if inst.instance_id != authoritative_instance_id {
            fenced_set.insert(inst.instance_id);
        }
    }

    let max_observed_gen = observed_instances
        .iter()
        .map(|i| i.handle_gen)
        .max()
        .unwrap_or(0);
    let fenced_handle_gen = journal
        .incumbent_handle_gen
        .max(journal.candidate_handle_gen)
        .max(max_observed_gen)
        .saturating_add(1);

    Ok(PowerLossReconcileReport {
        schema_version: LIVE_EVOLUTION_SCHEMA_VERSION.to_string(),
        handover_id: journal.handover_id,
        service_name: journal.service_name.clone(),
        authoritative_instance_id,
        active_authoritative_instances: 1,
        fenced_instance_ids: fenced_set.into_iter().collect(),
        fenced_handle_gen,
        commit_marker_observed: journal.commit_marker_written,
        split_brain_prevented: true,
        revived_grants: 0,
        preserved_committed_operation_ids: journal.committed_operation_ids.clone(),
    })
}
