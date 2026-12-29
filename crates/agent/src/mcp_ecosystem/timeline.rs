// SPDX-License-Identifier: Apache-2.0
//! Visual History & Teach/Replay (`#250` §4 & §6): effect reversibility classification,
//! workspace recovery preserving later user edits, honest reporting of unaffected irreversible
//! external sends, idempotent recovery with zero duplicate external effects, and explicit
//! opt-in semantic recording with manual alternatives.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::continuum_privacy::is_hard_excluded_path;

use super::{
    MCP_ECOSYSTEM_SCHEMA, McpEcosystemError, SkillCatalog, SkillManifest, SkillStep, valid_token,
};

/// Reversibility taxonomy for every mission timeline effect (`#250` §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EffectReversibility {
    Reversible,
    Compensable,
    Irreversible,
    Unknown,
}

impl EffectReversibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reversible => "reversible",
            Self::Compensable => "compensable",
            Self::Irreversible => "irreversible",
            Self::Unknown => "unknown",
        }
    }
}

/// Honest status of a simulated external send during mission recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExternalSendStatus {
    UnaffectedIrreversible,
    LocalDraftRestoredOnly,
}

impl ExternalSendStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnaffectedIrreversible => "unaffected_irreversible",
            Self::LocalDraftRestoredOnly => "local_draft_restored_only",
        }
    }
}

/// Recorded event in [`MissionTimeline`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineEvent {
    pub event_id: u64,
    pub mission_id: u64,
    pub tick: u64,
    pub actor: String,
    pub is_user_edit: bool,
    pub action: String,
    pub target_path: String,
    pub reversibility: EffectReversibility,
    pub before_content: Option<String>,
    pub after_content: Option<String>,
    pub external_send_id: Option<String>,
    pub summary: String,
}

/// Recorded simulated external transmission that recovery cannot recall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalSendRecord {
    pub send_id: String,
    pub mission_id: u64,
    pub local_draft_path: String,
    pub recipient: String,
    pub status: ExternalSendStatus,
    pub dispatch_count: u32,
    pub honesty_notice: String,
}

/// Result returned by [`MissionTimeline::recover_mission`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub schema_version: String,
    pub mission_id: u64,
    pub recovery_key: String,
    pub already_recovered: bool,
    pub restored_files: Vec<String>,
    pub preserved_later_user_edits: Vec<String>,
    pub unaffected_external_sends: Vec<ExternalSendRecord>,
    pub labeled_as_recalled_email: bool,
    pub duplicate_external_effects: u32,
}

/// Pure `#![no_std]` mission timeline and safe recovery engine (`#250` §4).
#[derive(Clone, Debug, Default)]
pub struct MissionTimeline {
    files: BTreeMap<String, String>,
    events: Vec<TimelineEvent>,
    external_sends: Vec<ExternalSendRecord>,
    completed_recoveries: BTreeMap<String, RecoveryOutcome>,
    next_event_id: u64,
}

impl MissionTimeline {
    pub fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            events: Vec::new(),
            external_sends: Vec::new(),
            completed_recoveries: BTreeMap::new(),
            next_event_id: 1,
        }
    }

    pub fn seed_file(&mut self, path: &str, content: &str) {
        self.files.insert(String::from(path), String::from(content));
    }

    pub fn file_content(&self, path: &str) -> Option<&str> {
        self.files.get(path).map(String::as_str)
    }

    pub fn events(&self) -> &[TimelineEvent] {
        &self.events
    }

    /// Records a reversible local workspace file edit (by an agent mission or by the user).
    #[allow(clippy::too_many_arguments)]
    pub fn record_file_edit(
        &mut self,
        mission_id: u64,
        tick: u64,
        actor: &str,
        is_user_edit: bool,
        target_path: &str,
        new_content: &str,
        summary: &str,
    ) -> u64 {
        let before = self.files.get(target_path).cloned();
        self.files
            .insert(String::from(target_path), String::from(new_content));
        let id = self.next_event_id.max(1);
        self.next_event_id = id.saturating_add(1);
        self.events.push(TimelineEvent {
            event_id: id,
            mission_id,
            tick,
            actor: String::from(actor),
            is_user_edit,
            action: String::from("file_edit"),
            target_path: String::from(target_path),
            reversibility: EffectReversibility::Reversible,
            before_content: before,
            after_content: Some(String::from(new_content)),
            external_send_id: None,
            summary: String::from(summary),
        });
        id
    }

    /// Records a compensable or unknown non-file action in the timeline.
    #[allow(clippy::too_many_arguments)]
    pub fn record_classified_effect(
        &mut self,
        mission_id: u64,
        tick: u64,
        actor: &str,
        action: &str,
        target_path: &str,
        reversibility: EffectReversibility,
        summary: &str,
    ) -> u64 {
        let id = self.next_event_id.max(1);
        self.next_event_id = id.saturating_add(1);
        self.events.push(TimelineEvent {
            event_id: id,
            mission_id,
            tick,
            actor: String::from(actor),
            is_user_edit: false,
            action: String::from(action),
            target_path: String::from(target_path),
            reversibility,
            before_content: None,
            after_content: None,
            external_send_id: None,
            summary: String::from(summary),
        });
        id
    }

    /// Records an irreversible simulated external send (e.g., email sent from a local draft).
    pub fn record_external_send(
        &mut self,
        mission_id: u64,
        tick: u64,
        actor: &str,
        send_id: &str,
        local_draft_path: &str,
        recipient: &str,
    ) -> u64 {
        let id = self.next_event_id.max(1);
        self.next_event_id = id.saturating_add(1);
        let notice = format!(
            "External send {send_id} to {recipient} is irreversible and unaffected by local recovery; restoring {local_draft_path} does not recall the sent message."
        );
        self.external_sends.push(ExternalSendRecord {
            send_id: String::from(send_id),
            mission_id,
            local_draft_path: String::from(local_draft_path),
            recipient: String::from(recipient),
            status: ExternalSendStatus::UnaffectedIrreversible,
            dispatch_count: 1,
            honesty_notice: notice.clone(),
        });
        self.events.push(TimelineEvent {
            event_id: id,
            mission_id,
            tick,
            actor: String::from(actor),
            is_user_edit: false,
            action: String::from("external_send"),
            target_path: String::from(local_draft_path),
            reversibility: EffectReversibility::Irreversible,
            before_content: None,
            after_content: None,
            external_send_id: Some(String::from(send_id)),
            summary: notice,
        });
        id
    }

    /// Recovers reversible edits for `mission_id` while:
    /// 1. Preserving any file where a later user edit occurred after the agent's edit.
    /// 2. Reporting simulated external sends honestly as `UnaffectedIrreversible` (never
    ///    claiming a recalled email).
    /// 3. Guaranteeing idempotency (`already_recovered = true`, `duplicate_external_effects = 0`)
    ///    on repeated recovery requests.
    pub fn recover_mission(
        &mut self,
        mission_id: u64,
        recovery_key: &str,
    ) -> Result<RecoveryOutcome, McpEcosystemError> {
        if !valid_token(recovery_key) {
            return Err(McpEcosystemError::InvalidInput);
        }
        if let Some(prev) = self.completed_recoveries.get(recovery_key) {
            let mut replay = prev.clone();
            replay.already_recovered = true;
            replay.duplicate_external_effects = 0;
            return Ok(replay);
        }

        let mission_edits: Vec<TimelineEvent> = self
            .events
            .iter()
            .filter(|e| {
                e.mission_id == mission_id
                    && !e.is_user_edit
                    && e.reversibility == EffectReversibility::Reversible
                    && e.action == "file_edit"
            })
            .cloned()
            .collect();
        if mission_edits.is_empty()
            && !self
                .external_sends
                .iter()
                .any(|s| s.mission_id == mission_id)
        {
            return Err(McpEcosystemError::TimelineEventNotFound);
        }

        let mut handled_paths = BTreeSet::new();
        let mut restored_files = Vec::new();
        let mut preserved_later_user_edits = Vec::new();

        for edit in &mission_edits {
            if !handled_paths.insert(edit.target_path.clone()) {
                continue;
            }
            let later_user_edit_exists = self.events.iter().any(|ev| {
                ev.target_path == edit.target_path && ev.is_user_edit && ev.event_id > edit.event_id
            });
            if later_user_edit_exists {
                preserved_later_user_edits.push(edit.target_path.clone());
                continue;
            }
            if let Some(before) = &edit.before_content {
                self.files.insert(edit.target_path.clone(), before.clone());
                restored_files.push(edit.target_path.clone());
            }
        }

        // External sends are NEVER re-dispatched and NEVER labeled as recalled.
        let unaffected: Vec<ExternalSendRecord> = self
            .external_sends
            .iter()
            .filter(|s| s.mission_id == mission_id)
            .cloned()
            .collect();

        let outcome = RecoveryOutcome {
            schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
            mission_id,
            recovery_key: String::from(recovery_key),
            already_recovered: false,
            restored_files,
            preserved_later_user_edits,
            unaffected_external_sends: unaffected,
            labeled_as_recalled_email: false,
            duplicate_external_effects: 0,
        };
        self.completed_recoveries
            .insert(String::from(recovery_key), outcome.clone());
        Ok(outcome)
    }

    pub fn external_send_dispatch_count(&self, send_id: &str) -> u32 {
        self.external_sends
            .iter()
            .find(|s| s.send_id == send_id)
            .map_or(0, |s| s.dispatch_count)
    }
}

/// Recorded teach/replay step carrying an explicit explanation and manual alternative (`#250` §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedSemanticStep {
    pub step_id: String,
    pub action: String,
    pub target_resource: String,
    pub required_scope: String,
    pub explanation: String,
    pub manual_alternative: String,
    pub reversibility: EffectReversibility,
}

/// Explicit opt-in semantic recorder for Teach/Replay workflows (`#250` §6).
#[derive(Clone, Debug, Default)]
pub struct SemanticRecorder {
    recording_enabled: bool,
    authorized_scope: String,
    steps: Vec<RecordedSemanticStep>,
}

impl SemanticRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn is_recording(&self) -> bool {
        self.recording_enabled
    }

    /// Explicitly opts into semantic recording for a concrete scope.
    pub fn start_recording(
        &mut self,
        scope: &str,
        explicit_user_opt_in: bool,
    ) -> Result<(), McpEcosystemError> {
        if !explicit_user_opt_in {
            return Err(McpEcosystemError::RecorderOptInRequired);
        }
        if !valid_token(scope) {
            return Err(McpEcosystemError::InvalidInput);
        }
        if is_hard_excluded_path(scope).is_some() {
            return Err(McpEcosystemError::ProtectedSurfaceExcluded);
        }
        self.recording_enabled = true;
        self.authorized_scope = String::from(scope);
        self.steps.clear();
        Ok(())
    }

    pub fn stop_recording(&mut self) {
        self.recording_enabled = false;
    }

    /// Records a semantic step with mandatory explanation and non-AI manual alternative.
    pub fn record_step(&mut self, step: RecordedSemanticStep) -> Result<(), McpEcosystemError> {
        if !self.recording_enabled {
            return Err(McpEcosystemError::RecorderOptInRequired);
        }
        if !valid_token(&step.step_id)
            || !valid_token(&step.action)
            || !valid_token(&step.target_resource)
            || !valid_token(&step.explanation)
            || !valid_token(&step.manual_alternative)
        {
            return Err(McpEcosystemError::InvalidInput);
        }
        if is_hard_excluded_path(&step.target_resource).is_some()
            || step.target_resource.contains("TRUSTED_PROMPT")
            || step.target_resource.contains("LOGIN_AUTH")
        {
            return Err(McpEcosystemError::ProtectedSurfaceExcluded);
        }
        self.steps.push(step);
        Ok(())
    }

    pub fn steps(&self) -> &[RecordedSemanticStep] {
        &self.steps
    }

    /// Compiles recorded steps into a reviewable portable `SkillManifest` draft (never auto-run).
    pub fn export_skill_draft(
        &self,
        skill_id: &str,
        version: (u16, u16),
    ) -> Result<SkillManifest, McpEcosystemError> {
        if !valid_token(skill_id) || self.steps.is_empty() {
            return Err(McpEcosystemError::InvalidInput);
        }
        let mut scopes = Vec::new();
        let mut effects = Vec::new();
        let mut steps = Vec::new();
        for s in &self.steps {
            if !scopes.iter().any(|x| x == &s.required_scope) {
                scopes.push(s.required_scope.clone());
            }
            if !effects.iter().any(|x| x == &s.action) {
                effects.push(s.action.clone());
            }
            steps.push(SkillStep {
                step_id: s.step_id.clone(),
                action: s.action.clone(),
                target_resource: s.target_resource.clone(),
                required_scope: s.required_scope.clone(),
                expected_effect: format!("{} (manual: {})", s.explanation, s.manual_alternative),
            });
        }
        Ok(SkillManifest {
            schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
            skill_id: String::from(skill_id),
            version,
            catalog: SkillCatalog::User,
            min_runtime_version: (1, 0),
            max_runtime_version: None,
            dependencies: vec![],
            required_scopes: scopes,
            required_effects: effects,
            steps,
        })
    }
}
