// SPDX-License-Identifier: Apache-2.0
//! Portable Skills (`#250` §3): `System`/`User`/`Project` catalogs, explicit collision
//! resolution blocking silent project shadowing, separate install/trust/execution grants,
//! declarative steps, dependency cycle & version compatibility checks, permission-expansion
//! pause on update, document-preserving rollback, and multi-executor portability.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::{MCP_ECOSYSTEM_SCHEMA, McpEcosystemError, sha256_hex, valid_token};

/// Catalog tier for a [`SkillManifest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SkillCatalog {
    System,
    User,
    Project,
}

impl SkillCatalog {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

/// Collision policy when registering or resolving duplicate `skill_id` across catalogs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CollisionPolicy {
    RejectSilentShadow,
    PinExplicitCatalog(SkillCatalog),
}

/// Lifecycle state of an installed skill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SkillStatus {
    Active,
    PausedForPermissionReview,
}

impl SkillStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PausedForPermissionReview => "paused_for_permission_review",
        }
    }
}

/// Distinct executor driving a portable skill (2 planner fixtures + 1 manual stepper).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SkillExecutorKind {
    PlannerFixtureA,
    PlannerFixtureB,
    ManualStepper,
}

impl SkillExecutorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlannerFixtureA => "planner_fixture_a",
            Self::PlannerFixtureB => "planner_fixture_b",
            Self::ManualStepper => "manual_stepper",
        }
    }
}

/// Caller attribution recorded on every skill execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerAttribution {
    pub executor: SkillExecutorKind,
    pub actor_id: String,
    pub manual_mode: bool,
}

/// Declarative step inside a [`SkillManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillStep {
    pub step_id: String,
    pub action: String,
    pub target_resource: String,
    pub required_scope: String,
    pub expected_effect: String,
}

/// Versioned declarative portable skill manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillManifest {
    pub schema_version: String,
    pub skill_id: String,
    pub version: (u16, u16),
    pub catalog: SkillCatalog,
    pub min_runtime_version: (u16, u16),
    pub max_runtime_version: Option<(u16, u16)>,
    pub dependencies: Vec<String>,
    pub required_scopes: Vec<String>,
    pub required_effects: Vec<String>,
    pub steps: Vec<SkillStep>,
}

/// Strictly separated install, trust, and execution grants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SkillGrantSet {
    pub install_granted: bool,
    pub trust_granted: bool,
    pub execution_granted: bool,
    pub granted_scopes: Vec<String>,
    pub granted_effects: Vec<String>,
}

/// Result of updating a skill manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillUpdateOutcome {
    pub skill_id: String,
    pub previous_version: (u16, u16),
    pub new_version: (u16, u16),
    pub status: SkillStatus,
    pub expanded_scopes: Vec<String>,
    pub expanded_effects: Vec<String>,
}

/// Result of rolling back a skill to its previous manifest version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillRollbackReport {
    pub skill_id: String,
    pub restored_version: (u16, u16),
    pub status: SkillStatus,
    pub user_documents_preserved: bool,
    pub user_document_digest: String,
}

/// Deterministic report produced by running a portable skill under any executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillExecutionReport {
    pub schema_version: String,
    pub skill_id: String,
    pub skill_version: (u16, u16),
    pub catalog: SkillCatalog,
    pub attribution: CallerAttribution,
    pub authorized_effects: Vec<String>,
    pub effects_digest: String,
}

#[derive(Clone, Debug)]
struct InstalledSkill {
    current: SkillManifest,
    history: Vec<SkillManifest>,
    grants: SkillGrantSet,
    status: SkillStatus,
}

/// Pure `#![no_std]` portable skill registry (`#250` §3).
#[derive(Clone, Debug)]
pub struct SkillRegistry {
    runtime_version: (u16, u16),
    entries: BTreeMap<(SkillCatalog, String), InstalledSkill>,
    pinned_catalog: BTreeMap<String, SkillCatalog>,
    user_documents: BTreeMap<String, String>,
}

impl Default for SkillRegistry {
    fn default() -> Self {
        Self::new((1, 0))
    }
}

impl SkillRegistry {
    pub fn new(runtime_version: (u16, u16)) -> Self {
        Self {
            runtime_version,
            entries: BTreeMap::new(),
            pinned_catalog: BTreeMap::new(),
            user_documents: BTreeMap::new(),
        }
    }

    pub fn seed_user_document(&mut self, path: &str, content: &str) {
        self.user_documents
            .insert(String::from(path), String::from(content));
    }

    pub fn user_document(&self, path: &str) -> Option<&str> {
        self.user_documents.get(path).map(String::as_str)
    }

    fn user_documents_digest(&self) -> String {
        let mut buf = String::new();
        for (k, v) in &self.user_documents {
            buf.push_str(k);
            buf.push('=');
            buf.push_str(v);
            buf.push('\n');
        }
        sha256_hex(buf.as_bytes())
    }

    fn validate_manifest(&self, m: &SkillManifest) -> Result<(), McpEcosystemError> {
        if m.schema_version != MCP_ECOSYSTEM_SCHEMA
            || !valid_token(&m.skill_id)
            || m.steps.is_empty()
        {
            return Err(McpEcosystemError::InvalidInput);
        }
        if self.runtime_version < m.min_runtime_version {
            return Err(McpEcosystemError::IncompatibleSkillVersion);
        }
        if let Some(max_v) = m.max_runtime_version
            && self.runtime_version > max_v
        {
            return Err(McpEcosystemError::IncompatibleSkillVersion);
        }
        for s in &m.steps {
            if !valid_token(&s.step_id)
                || !valid_token(&s.action)
                || !valid_token(&s.target_resource)
                || !valid_token(&s.required_scope)
            {
                return Err(McpEcosystemError::InvalidInput);
            }
        }
        Ok(())
    }

    fn check_dependency_cycles(&self, candidate: &SkillManifest) -> Result<(), McpEcosystemError> {
        // Build directed dependency adjacency by skill_id including candidate.
        let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for ((_, id), entry) in &self.entries {
            adj.entry(id.clone())
                .or_default()
                .extend(entry.current.dependencies.iter().cloned());
        }
        adj.insert(candidate.skill_id.clone(), candidate.dependencies.clone());

        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let nodes: Vec<String> = adj.keys().cloned().collect();
        for node in nodes {
            if !visited.contains(&node)
                && Self::dfs_has_cycle(&node, &adj, &mut visiting, &mut visited)
            {
                return Err(McpEcosystemError::DependencyCycleDetected);
            }
        }
        Ok(())
    }

    fn dfs_has_cycle(
        node: &str,
        adj: &BTreeMap<String, Vec<String>>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if !visiting.insert(String::from(node)) {
            return true;
        }
        if let Some(deps) = adj.get(node) {
            for dep in deps {
                if visiting.contains(dep) {
                    return true;
                }
                if !visited.contains(dep) && Self::dfs_has_cycle(dep, adj, visiting, visited) {
                    return true;
                }
            }
        }
        visiting.remove(node);
        visited.insert(String::from(node));
        false
    }

    /// Installs a skill manifest after verifying install grant, runtime version compatibility,
    /// acyclicity, and collision defense (blocking silent `Project` shadowing).
    pub fn install_skill(
        &mut self,
        manifest: SkillManifest,
        grants: SkillGrantSet,
        collision: CollisionPolicy,
    ) -> Result<(), McpEcosystemError> {
        if !grants.install_granted {
            return Err(McpEcosystemError::InstallGrantRequired);
        }
        self.validate_manifest(&manifest)?;
        let key = (manifest.catalog, manifest.skill_id.clone());
        if self.entries.contains_key(&key) {
            return Err(McpEcosystemError::DuplicateSkill);
        }
        // Prevent silent Project catalog shadowing of System or User skills.
        let higher_exists = self
            .entries
            .keys()
            .any(|(cat, id)| id == &manifest.skill_id && *cat < manifest.catalog);
        if manifest.catalog == SkillCatalog::Project && higher_exists {
            match collision {
                CollisionPolicy::RejectSilentShadow => {
                    return Err(McpEcosystemError::SilentProjectShadowBlocked);
                }
                CollisionPolicy::PinExplicitCatalog(pinned) => {
                    self.pinned_catalog
                        .insert(manifest.skill_id.clone(), pinned);
                }
            }
        } else if let CollisionPolicy::PinExplicitCatalog(pinned) = collision {
            self.pinned_catalog
                .insert(manifest.skill_id.clone(), pinned);
        }

        self.check_dependency_cycles(&manifest)?;
        self.entries.insert(
            key,
            InstalledSkill {
                current: manifest,
                history: Vec::new(),
                grants,
                status: SkillStatus::Active,
            },
        );
        Ok(())
    }

    /// Explicitly sets trust and execution grants separately from installation.
    pub fn set_grants(
        &mut self,
        catalog: SkillCatalog,
        skill_id: &str,
        grants: SkillGrantSet,
    ) -> Result<(), McpEcosystemError> {
        let entry = self
            .entries
            .get_mut(&(catalog, String::from(skill_id)))
            .ok_or(McpEcosystemError::SkillNotFound)?;
        entry.grants = grants;
        Ok(())
    }

    /// Resolves `skill_id` honoring explicit catalog pinning and preventing silent project shadowing.
    pub fn resolve_catalog(&self, skill_id: &str) -> Result<SkillCatalog, McpEcosystemError> {
        if let Some(&pinned) = self.pinned_catalog.get(skill_id)
            && self.entries.contains_key(&(pinned, String::from(skill_id)))
        {
            return Ok(pinned);
        }
        for cat in [
            SkillCatalog::System,
            SkillCatalog::User,
            SkillCatalog::Project,
        ] {
            if self.entries.contains_key(&(cat, String::from(skill_id))) {
                return Ok(cat);
            }
        }
        Err(McpEcosystemError::SkillNotFound)
    }

    /// Updates an installed skill; automatically pauses execution if scopes or effects expand!
    pub fn update_skill(
        &mut self,
        updated: SkillManifest,
    ) -> Result<SkillUpdateOutcome, McpEcosystemError> {
        self.validate_manifest(&updated)?;
        self.check_dependency_cycles(&updated)?;
        let key = (updated.catalog, updated.skill_id.clone());
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or(McpEcosystemError::SkillNotFound)?;
        let prev = entry.current.clone();
        let expanded_scopes: Vec<String> = updated
            .required_scopes
            .iter()
            .filter(|s| !prev.required_scopes.iter().any(|p| p == *s))
            .cloned()
            .collect();
        let expanded_effects: Vec<String> = updated
            .required_effects
            .iter()
            .filter(|e| !prev.required_effects.iter().any(|p| p == *e))
            .cloned()
            .collect();
        let status = if !expanded_scopes.is_empty() || !expanded_effects.is_empty() {
            SkillStatus::PausedForPermissionReview
        } else {
            SkillStatus::Active
        };
        entry.history.push(prev.clone());
        entry.current = updated.clone();
        entry.status = status;
        Ok(SkillUpdateOutcome {
            skill_id: updated.skill_id,
            previous_version: prev.version,
            new_version: updated.version,
            status,
            expanded_scopes,
            expanded_effects,
        })
    }

    /// Rolls back a skill to its previous version while leaving all user documents untouched.
    pub fn rollback_skill(
        &mut self,
        catalog: SkillCatalog,
        skill_id: &str,
    ) -> Result<SkillRollbackReport, McpEcosystemError> {
        let before_docs = self.user_documents_digest();
        let entry = self
            .entries
            .get_mut(&(catalog, String::from(skill_id)))
            .ok_or(McpEcosystemError::SkillNotFound)?;
        let prev = entry
            .history
            .pop()
            .ok_or(McpEcosystemError::NoPriorSkillVersion)?;
        let restored_version = prev.version;
        entry.current = prev;
        entry.status = SkillStatus::Active;
        let after_docs = self.user_documents_digest();
        Ok(SkillRollbackReport {
            skill_id: String::from(skill_id),
            restored_version,
            status: SkillStatus::Active,
            user_documents_preserved: before_docs == after_docs,
            user_document_digest: after_docs,
        })
    }

    /// Executes 1 unchanged skill across any executor (Planner A, Planner B, Manual Stepper),
    /// yielding identical authorized effects & accurate caller attribution.
    pub fn execute_skill(
        &self,
        skill_id: &str,
        explicit_catalog: Option<SkillCatalog>,
        attribution: CallerAttribution,
    ) -> Result<SkillExecutionReport, McpEcosystemError> {
        if !valid_token(&attribution.actor_id) {
            return Err(McpEcosystemError::InvalidInput);
        }
        let catalog = match explicit_catalog {
            Some(c) => c,
            None => self.resolve_catalog(skill_id)?,
        };
        let entry = self
            .entries
            .get(&(catalog, String::from(skill_id)))
            .ok_or(McpEcosystemError::SkillNotFound)?;
        if entry.status == SkillStatus::PausedForPermissionReview {
            return Err(McpEcosystemError::UpdatePausedPermissionExpansion);
        }
        if !entry.grants.install_granted {
            return Err(McpEcosystemError::InstallGrantRequired);
        }
        if !entry.grants.trust_granted {
            return Err(McpEcosystemError::TrustGrantRequired);
        }
        if !entry.grants.execution_granted {
            return Err(McpEcosystemError::ExecutionGrantRequired);
        }
        for req_scope in &entry.current.required_scopes {
            if !entry.grants.granted_scopes.iter().any(|s| s == req_scope) {
                return Err(McpEcosystemError::SkillScopeUnauthorized);
            }
        }
        for req_eff in &entry.current.required_effects {
            if !entry.grants.granted_effects.iter().any(|e| e == req_eff) {
                return Err(McpEcosystemError::SkillScopeUnauthorized);
            }
        }
        let mut effects = Vec::new();
        for step in &entry.current.steps {
            if !entry
                .grants
                .granted_scopes
                .iter()
                .any(|s| s == &step.required_scope)
            {
                return Err(McpEcosystemError::SkillScopeUnauthorized);
            }
            effects.push(format!(
                "{}:{}@{}->{}",
                step.step_id, step.action, step.target_resource, step.expected_effect
            ));
        }
        let digest = sha256_hex(effects.join("\n").as_bytes());
        Ok(SkillExecutionReport {
            schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
            skill_id: entry.current.skill_id.clone(),
            skill_version: entry.current.version,
            catalog,
            attribution,
            authorized_effects: effects,
            effects_digest: digest,
        })
    }

    pub fn skill_count(&self) -> usize {
        self.entries.len()
    }

    /// Creates a registry seeded with the deterministic `pilot-doc-check` portable skill fixture.
    pub fn with_pilot_fixture() -> Self {
        let mut reg = Self::new((1, 0));
        reg.seed_user_document("/work/user/notes.md", "human-authored-notes");
        let (m, g) = Self::pilot_manifest_and_grants((1, 0), SkillCatalog::User, false);
        let _ = reg.install_skill(m, g, CollisionPolicy::RejectSilentShadow);
        reg
    }

    /// Builds the deterministic `pilot-doc-check` manifest and baseline grants.
    pub fn pilot_manifest_and_grants(
        version: (u16, u16),
        catalog: SkillCatalog,
        expanded: bool,
    ) -> (SkillManifest, SkillGrantSet) {
        let mut scopes = alloc::vec![String::from("/work/repo")];
        let mut effects = alloc::vec![String::from("read_spec")];
        if expanded {
            scopes.push(String::from("/work/finance"));
            effects.push(String::from("net_egress"));
        }
        let manifest = SkillManifest {
            schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
            skill_id: String::from("pilot-doc-check"),
            version,
            catalog,
            min_runtime_version: (1, 0),
            max_runtime_version: Some((2, 0)),
            dependencies: Vec::new(),
            required_scopes: scopes,
            required_effects: effects,
            steps: alloc::vec![SkillStep {
                step_id: String::from("s1"),
                action: String::from("read_spec"),
                target_resource: String::from("/work/repo/spec.md"),
                required_scope: String::from("/work/repo"),
                expected_effect: String::from("deterministic spec check"),
            }],
        };
        let grants = SkillGrantSet {
            install_granted: true,
            trust_granted: true,
            execution_granted: true,
            granted_scopes: alloc::vec![String::from("/work/repo")],
            granted_effects: alloc::vec![String::from("read_spec")],
        };
        (manifest, grants)
    }
}
