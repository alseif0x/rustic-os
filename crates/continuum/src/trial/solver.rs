// SPDX-License-Identifier: Apache-2.0
//! Deterministic dependency graph solver and canonical [`ChangePlan`] builder/digesting (`#257`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::Write as _;

use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_pkg::compare_versions;

use super::{
    AffectedService, ChangeKind, ChangePlan, EvidenceDomain, PackageProvenance, PlannedAction,
    PredictedMetric, PredictionBasis, RestartRequirement, RestartScope, RollbackCoverage,
    TRIAL_SCHEMA_VERSION, TrialError,
};

/// Version window requirement on a dependency package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyConstraint {
    pub name: String,
    pub min_version: String,
    pub max_version: Option<String>,
}

/// Node in a candidate dependency graph solved deterministically prior to staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyNode {
    pub name: String,
    pub version: String,
    pub requires: Vec<DependencyConstraint>,
}

/// Deterministic topological installation/upgrade order returned by [`solve_dependency_graph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyResolution {
    /// Packages in deterministic topological dependency-first order.
    pub ordered_packages: Vec<String>,
    /// Dependencies already satisfied by `installed_versions`.
    pub already_satisfied: Vec<String>,
    /// Packages from `nodes` that must be installed or upgraded.
    pub to_apply: Vec<String>,
}

/// Solves a dependency graph deterministically using lexicographically-ordered Kahn's algorithm.
///
/// Guarantees:
/// - Identical input graphs ALWAYS produce identical `ordered_packages`.
/// - Missing dependencies fail closed with [`TrialError::MissingDependency`].
/// - Version window violations fail closed with [`TrialError::VersionConflict`].
/// - Cycles fail closed with [`TrialError::DependencyCycle`].
pub fn solve_dependency_graph(
    nodes: &[DependencyNode],
    installed_versions: &BTreeMap<String, String>,
) -> Result<DependencyResolution, TrialError> {
    let mut by_name: BTreeMap<&str, &DependencyNode> = BTreeMap::new();
    for node in nodes {
        if node.name.trim().is_empty() || node.version.trim().is_empty() {
            return Err(TrialError::InvalidPlan(
                "dependency node name and version must be non-empty".to_string(),
            ));
        }
        if by_name.insert(node.name.as_str(), node).is_some() {
            return Err(TrialError::VersionConflict(format!(
                "duplicate candidate package '{}'",
                node.name
            )));
        }
    }

    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut already_satisfied = BTreeSet::new();

    for &name in by_name.keys() {
        in_degree.insert(name, 0);
        dependents.insert(name, Vec::new());
    }

    for node in nodes {
        for req in &node.requires {
            if req.name == node.name {
                return Err(TrialError::DependencyCycle(alloc::vec![node.name.clone()]));
            }
            if let Some(candidate) = by_name.get(req.name.as_str()) {
                check_version_window(&req.name, &candidate.version, req)?;
                if let Some(deg) = in_degree.get_mut(node.name.as_str()) {
                    *deg = deg.saturating_add(1);
                }
                if let Some(list) = dependents.get_mut(req.name.as_str()) {
                    list.push(node.name.as_str());
                }
            } else if let Some(inst_ver) = installed_versions.get(&req.name) {
                check_version_window(&req.name, inst_ver, req)?;
                already_satisfied.insert(req.name.clone());
            } else {
                return Err(TrialError::MissingDependency(format!(
                    "{} requires {} (>={})",
                    node.name, req.name, req.min_version
                )));
            }
        }
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&name, &deg)| (deg == 0).then_some(name))
        .collect();
    let mut ordered = Vec::with_capacity(by_name.len());

    while let Some(next) = ready.pop_first() {
        ordered.push(next.to_string());
        if let Some(children) = dependents.get(next) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if ordered.len() != by_name.len() {
        let cycle_members: Vec<String> = in_degree
            .into_iter()
            .filter(|&(_, deg)| deg > 0)
            .map(|(name, _)| name.to_string())
            .collect();
        return Err(TrialError::DependencyCycle(cycle_members));
    }

    let to_apply = ordered
        .iter()
        .filter(|name| {
            let candidate_ver = &by_name[name.as_str()].version;
            installed_versions.get(name.as_str()) != Some(candidate_ver)
        })
        .cloned()
        .collect();

    Ok(DependencyResolution {
        ordered_packages: ordered,
        already_satisfied: already_satisfied.into_iter().collect(),
        to_apply,
    })
}

fn check_version_window(
    dep_name: &str,
    actual_version: &str,
    req: &DependencyConstraint,
) -> Result<(), TrialError> {
    if compare_versions(actual_version, &req.min_version) == Ordering::Less {
        return Err(TrialError::VersionConflict(format!(
            "{dep_name} version {actual_version} < required {}",
            req.min_version
        )));
    }
    if let Some(ref max_v) = req.max_version
        && compare_versions(actual_version, max_v) == Ordering::Greater
    {
        return Err(TrialError::VersionConflict(format!(
            "{dep_name} version {actual_version} > max {}",
            max_v
        )));
    }
    Ok(())
}

/// Fluent builder constructing a digest-pinned [`ChangePlan`] with explicit epistemic tags.
#[derive(Clone, Debug)]
pub struct ChangePlanBuilder {
    plan_id: u64,
    kind: ChangeKind,
    target_name: String,
    scope: String,
    provenance: Option<PackageProvenance>,
    dependencies: Vec<DependencyNode>,
    affected_services: Vec<AffectedService>,
    disk_estimate_bytes: PredictedMetric<i64>,
    memory_estimate_kib: PredictedMetric<u64>,
    restart_requirement: RestartRequirement,
    rollback_coverage: RollbackCoverage,
    rollback_basis: PredictionBasis,
    evidence_domain: EvidenceDomain,
    requires_system_escalation: bool,
    actions: Vec<PlannedAction>,
}

impl ChangePlanBuilder {
    /// Starts a new [`ChangePlan`] with conservative default `Unknown` resource metrics until
    /// concrete estimates or measurements are supplied.
    pub fn new(
        plan_id: u64,
        kind: ChangeKind,
        target_name: impl Into<String>,
        scope: impl Into<String>,
        domain: EvidenceDomain,
    ) -> Self {
        Self {
            plan_id,
            kind,
            target_name: target_name.into(),
            scope: scope.into(),
            provenance: None,
            dependencies: Vec::new(),
            affected_services: Vec::new(),
            disk_estimate_bytes: PredictedMetric::unknown(
                domain,
                "disk delta not yet estimated prior to CoW trial",
            ),
            memory_estimate_kib: PredictedMetric::unknown(
                domain,
                "runtime memory impact unmeasured prior to execution",
            ),
            restart_requirement: RestartRequirement {
                required: false,
                scope: RestartScope::None,
                basis: PredictionBasis::Estimated,
                domain,
                reason: "default non-system scoped change".to_string(),
            },
            rollback_coverage: RollbackCoverage::FullCow,
            rollback_basis: PredictionBasis::Estimated,
            evidence_domain: domain,
            requires_system_escalation: false,
            actions: Vec::new(),
        }
    }

    pub fn with_provenance(mut self, provenance: PackageProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    pub fn with_dependencies(mut self, dependencies: Vec<DependencyNode>) -> Self {
        self.dependencies = dependencies;
        self
    }

    pub fn with_affected_services(mut self, services: Vec<AffectedService>) -> Self {
        self.affected_services = services;
        self
    }

    pub fn with_disk_estimate(mut self, estimate: PredictedMetric<i64>) -> Self {
        self.disk_estimate_bytes = estimate;
        self
    }

    pub fn with_memory_estimate(mut self, estimate: PredictedMetric<u64>) -> Self {
        self.memory_estimate_kib = estimate;
        self
    }

    pub fn with_restart(mut self, restart: RestartRequirement) -> Self {
        self.restart_requirement = restart;
        self
    }

    pub fn with_rollback(mut self, coverage: RollbackCoverage, basis: PredictionBasis) -> Self {
        self.rollback_coverage = coverage;
        self.rollback_basis = basis;
        self
    }

    pub fn require_system_escalation(mut self, required: bool) -> Self {
        self.requires_system_escalation = required;
        self
    }

    pub fn add_action(mut self, action: PlannedAction) -> Self {
        self.actions.push(action);
        self
    }

    /// Solves the dependency graph deterministically and seals the canonical [`ChangePlan::plan_digest`].
    pub fn build(
        self,
        installed_versions: &BTreeMap<String, String>,
    ) -> Result<ChangePlan, TrialError> {
        if self.plan_id == 0 || self.target_name.trim().is_empty() {
            return Err(TrialError::InvalidPlan(
                "plan_id must be > 0 and target_name must be non-empty".to_string(),
            ));
        }
        if self.actions.is_empty() {
            return Err(TrialError::InvalidPlan(
                "ChangePlan must contain at least one PlannedAction".to_string(),
            ));
        }
        let resolution = solve_dependency_graph(&self.dependencies, installed_versions)?;
        let mut plan = ChangePlan {
            schema_version: TRIAL_SCHEMA_VERSION.to_string(),
            plan_id: self.plan_id,
            kind: self.kind,
            target_name: self.target_name,
            scope: self.scope,
            provenance: self.provenance,
            dependencies: self.dependencies,
            resolved_order: resolution.ordered_packages,
            affected_services: self.affected_services,
            disk_estimate_bytes: self.disk_estimate_bytes,
            memory_estimate_kib: self.memory_estimate_kib,
            restart_requirement: self.restart_requirement,
            rollback_coverage: self.rollback_coverage,
            rollback_basis: self.rollback_basis,
            evidence_domain: self.evidence_domain,
            requires_system_escalation: self.requires_system_escalation,
            actions: self.actions,
            plan_digest: [0u8; 32],
        };
        plan.plan_digest = compute_change_plan_digest(&plan);
        Ok(plan)
    }
}

/// Computes a deterministic canonical SHA-256 digest over every meaningful field of `plan`.
pub fn compute_change_plan_digest(plan: &ChangePlan) -> [u8; 32] {
    let mut buf = String::new();
    let _ = writeln!(buf, "schema={}", plan.schema_version);
    let _ = writeln!(buf, "plan_id={}", plan.plan_id);
    let _ = writeln!(buf, "kind={}", plan.kind.as_str());
    let _ = writeln!(buf, "target={}", plan.target_name);
    let _ = writeln!(buf, "scope={}", plan.scope);
    let _ = writeln!(buf, "domain={}", plan.evidence_domain.as_str());
    let _ = writeln!(buf, "sys_esc={}", plan.requires_system_escalation);
    let _ = writeln!(
        buf,
        "rollback={}:{}",
        plan.rollback_coverage.as_str(),
        plan.rollback_basis.as_str()
    );
    let _ = writeln!(
        buf,
        "restart={}:{}:{}:{}",
        plan.restart_requirement.required,
        plan.restart_requirement.scope.as_str(),
        plan.restart_requirement.basis.as_str(),
        plan.restart_requirement.domain.as_str()
    );
    if let Some(ref prov) = plan.provenance {
        let _ = writeln!(
            buf,
            "prov={}:{}:{}",
            hex_encode_digest(&prov.signer_pubkey),
            prov.channel.as_str(),
            prov.source_identity
        );
    }
    for name in &plan.resolved_order {
        let _ = writeln!(buf, "dep_order={name}");
    }
    for svc in &plan.affected_services {
        let _ = writeln!(
            buf,
            "svc={}:{}:{}:{}",
            svc.name,
            svc.impact.as_str(),
            svc.basis.as_str(),
            svc.domain.as_str()
        );
    }
    let _ = writeln!(
        buf,
        "disk={:?}:{}:{}",
        plan.disk_estimate_bytes.value,
        plan.disk_estimate_bytes.basis.as_str(),
        plan.disk_estimate_bytes.domain.as_str()
    );
    let _ = writeln!(
        buf,
        "mem={:?}:{}:{}",
        plan.memory_estimate_kib.value,
        plan.memory_estimate_kib.basis.as_str(),
        plan.memory_estimate_kib.domain.as_str()
    );
    for (idx, action) in plan.actions.iter().enumerate() {
        match action {
            PlannedAction::WriteFile {
                path,
                bytes,
                executable,
            } => {
                let _ = writeln!(
                    buf,
                    "act[{idx}]=write:{path}:{executable}:{}",
                    hex_encode_digest(&sha256(bytes))
                );
            }
            PlannedAction::DeleteFile { path } => {
                let _ = writeln!(buf, "act[{idx}]=delete:{path}");
            }
            PlannedAction::ConfigEdit { path, key, value } => {
                let _ = writeln!(buf, "act[{idx}]=config:{path}:{key}={value}");
            }
            PlannedAction::InstallPackageV2 { pkg_bytes, .. } => {
                let _ = writeln!(
                    buf,
                    "act[{idx}]=pkgv2:{}",
                    hex_encode_digest(&sha256(pkg_bytes))
                );
            }
            PlannedAction::RemovePackageFiles {
                package_name,
                paths,
            } => {
                let _ = writeln!(buf, "act[{idx}]=rm:{package_name}:{}", paths.join(","));
            }
            PlannedAction::LoadModelArtifact {
                manifest_path,
                manifest_bytes,
                weights_path,
                weights_bytes,
                estimated_ram_kib,
            } => {
                let _ = writeln!(
                    buf,
                    "act[{idx}]=model:{manifest_path}:{}:{weights_path}:{}:{estimated_ram_kib}",
                    hex_encode_digest(&sha256(manifest_bytes)),
                    hex_encode_digest(&sha256(weights_bytes))
                );
            }
        }
    }
    sha256(buf.as_bytes())
}
