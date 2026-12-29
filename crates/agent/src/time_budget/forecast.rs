// SPDX-License-Identifier: Apache-2.0
//! Honest Savings Forecaster, Editable Draft Skill Proposals, Offline Dry-Run Preview,
//! and Post-Opt-In Forecast-vs-Measured Calibration (`#300`).
//!
//! Strictly separates suggestion review and draft skill generation from scheduling, network
//! transmission, and `ADR-0002` authority grants (`scheduled_jobs == 0`, `outbound_bytes == 0`,
//! `grants_created == 0`, `activated == false`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::time_budget::detector::DetectedPattern;
use crate::time_budget::{
    ObservationError, SemanticEventCategory, TIME_BUDGET_SCHEMA, contains_protected_content_marker,
    is_valid_tb_ident, is_valid_tb_text,
};

/// Explicit provenance label separating pre-activation estimates from measured outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ForecastLabel {
    /// Pre-activation projection explicitly labeled as a reproducible estimate, never a guarantee.
    Estimate,
    /// Post-opt-in observed result measured after explicit user activation.
    Measured,
}

impl ForecastLabel {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Estimate => "estimate",
            Self::Measured => "measured",
        }
    }
}

/// Transparent overhead parameters subtracted when computing net potential time savings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForecastCostModel {
    pub period_label: String,
    pub expected_runs_per_period: u32,
    pub automation_coverage_pct: u8,
    pub setup_cost_ms: u64,
    pub supervision_ms_per_run: u64,
    pub error_correction_ms_per_run: u64,
}

/// Reproducible net savings estimate subtracting setup, supervision, and error-correction costs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavingsForecast {
    pub schema_version: String,
    pub pattern_fingerprint: String,
    /// Structural invariant: pre-activation forecasts are ALWAYS `ForecastLabel::Estimate`.
    pub label: ForecastLabel,
    pub period_label: String,
    pub sample_count: usize,
    pub confidence_pct: u8,
    pub gross_saved_ms: u64,
    pub setup_ms: u64,
    pub supervision_ms: u64,
    pub error_correction_ms: u64,
    /// Net savings: `gross_saved_ms - setup_ms - supervision_ms - error_correction_ms`.
    pub net_savings_ms: i64,
    pub recommended: bool,
    pub assumptions: Vec<String>,
    /// Structural invariant: reviewing a forecast NEVER schedules jobs, sends bytes, or grants authority.
    pub scheduled_jobs: u64,
    pub outbound_bytes: u64,
    pub grants_created: u64,
}

/// Editable step inside a [`DraftSkillProposal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposedWorkflowStep {
    pub step_index: usize,
    pub category: SemanticEventCategory,
    pub label: String,
    pub target_template: String,
    pub requires_human_confirmation: bool,
}

/// Parameterizable variable input exposed by a [`DraftSkillProposal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariableInputSpec {
    pub name: String,
    pub description: String,
    pub required: bool,
    pub default_value: Option<String>,
}

/// Editable draft automation skill generated locally from a detected pattern.
///
/// Generating or inspecting a draft NEVER activates, schedules, sends data, or creates grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftSkillProposal {
    pub schema_version: String,
    pub draft_id: String,
    pub source_pattern_fingerprint: String,
    pub title: String,
    pub steps: Vec<ProposedWorkflowStep>,
    pub variable_inputs: Vec<VariableInputSpec>,
    pub forecast: SavingsForecast,
    /// Advisory preview of grants the user would later review separately if activating.
    pub required_adr0002_grants_preview: Vec<String>,
    pub activated: bool,
    pub scheduled_jobs: u64,
    pub outbound_bytes: u64,
    pub grants_created: u64,
}

/// One simulated step emitted by [`DraftSkillProposal::dry_run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DryRunStepPreview {
    pub step_index: usize,
    pub category: SemanticEventCategory,
    pub rendered_action: String,
    pub simulated_only: bool,
}

/// Offline preview output from [`DraftSkillProposal::dry_run`] with zero side effects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DryRunPreview {
    pub draft_id: String,
    pub step_previews: Vec<DryRunStepPreview>,
    pub resolved_variables: BTreeMap<String, String>,
    pub scheduled_jobs: u64,
    pub outbound_bytes: u64,
    pub grants_created: u64,
    pub side_effects_executed: u64,
}

impl DraftSkillProposal {
    /// Renders an offline dry-run preview by resolving variable inputs without scheduling jobs,
    /// sending network traffic, mutating files, or creating `ADR-0002` grants.
    pub fn dry_run(
        &self,
        provided_inputs: &BTreeMap<String, String>,
    ) -> Result<DryRunPreview, ObservationError> {
        let mut resolved_variables = BTreeMap::new();
        for spec in &self.variable_inputs {
            let value = match provided_inputs.get(&spec.name) {
                Some(v) => v.clone(),
                None => match &spec.default_value {
                    Some(def) => def.clone(),
                    None if spec.required => {
                        return Err(ObservationError::MissingVariableInput(spec.name.clone()));
                    }
                    None => String::new(),
                },
            };
            if let Some(reason) = contains_protected_content_marker(&value) {
                return Err(ObservationError::ProtectedContentRejected(reason));
            }
            resolved_variables.insert(spec.name.clone(), value);
        }

        let mut step_previews = Vec::with_capacity(self.steps.len());
        for step in &self.steps {
            let mut rendered = step.target_template.clone();
            for (k, v) in &resolved_variables {
                let placeholder = format!("${{{k}}}");
                rendered = rendered.replace(&placeholder, v);
            }
            if let Some(reason) = contains_protected_content_marker(&rendered) {
                return Err(ObservationError::ProtectedContentRejected(reason));
            }
            step_previews.push(DryRunStepPreview {
                step_index: step.step_index,
                category: step.category,
                rendered_action: format!(
                    "[dry-run] {}: {} -> {}",
                    step.category.as_str(),
                    step.label,
                    rendered
                ),
                simulated_only: true,
            });
        }

        Ok(DryRunPreview {
            draft_id: self.draft_id.clone(),
            step_previews,
            resolved_variables,
            scheduled_jobs: 0,
            outbound_bytes: 0,
            grants_created: 0,
            side_effects_executed: 0,
        })
    }
}

/// Measured post-opt-in outcome used to calibrate an initial [`SavingsForecast`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasuredOutcome {
    pub pattern_fingerprint: String,
    pub runs_observed: u32,
    pub measured_gross_saved_ms: u64,
    pub measured_setup_ms: u64,
    pub measured_supervision_ms: u64,
    pub measured_error_correction_ms: u64,
}

/// Calibration report comparing an initial [`ForecastLabel::Estimate`] against measured results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForecastCalibrationReport {
    pub schema_version: String,
    pub pattern_fingerprint: String,
    pub label: ForecastLabel,
    pub forecast_net_savings_ms: i64,
    pub measured_net_savings_ms: i64,
    pub delta_ms: i64,
    pub overestimated: bool,
    pub accuracy_pct: u8,
    pub summary: String,
}

/// Honest net-savings forecaster and draft-skill proposal generator.
pub struct SavingsForecaster;

impl SavingsForecaster {
    /// Computes an explicit [`ForecastLabel::Estimate`] subtracting setup, supervision, and
    /// error-correction costs from gross potential active-effort savings.
    pub fn forecast_pattern(
        pattern: &DetectedPattern,
        cost_model: &ForecastCostModel,
    ) -> Result<SavingsForecast, ObservationError> {
        if cost_model.automation_coverage_pct > 100 {
            return Err(ObservationError::InvalidConfiguration(
                "automation_coverage_pct must be within 0..=100",
            ));
        }
        if !is_valid_tb_text(&cost_model.period_label) {
            return Err(ObservationError::InvalidIdentifier("period_label"));
        }

        let runs = u64::from(cost_model.expected_runs_per_period);
        let gross_active_total = pattern.mean_active_per_occurrence_ms.saturating_mul(runs);
        let gross_saved_ms =
            gross_active_total.saturating_mul(u64::from(cost_model.automation_coverage_pct)) / 100;
        let setup_ms = cost_model.setup_cost_ms;
        let supervision_ms = cost_model.supervision_ms_per_run.saturating_mul(runs);
        let error_correction_ms = cost_model.error_correction_ms_per_run.saturating_mul(runs);

        let gross_i = i64::try_from(gross_saved_ms).unwrap_or(i64::MAX);
        let overhead_i = i64::try_from(
            setup_ms
                .saturating_add(supervision_ms)
                .saturating_add(error_correction_ms),
        )
        .unwrap_or(i64::MAX);
        let net_savings_ms = gross_i.saturating_sub(overhead_i);

        let mut assumptions = pattern.assumptions.clone();
        assumptions.push(format!(
            "Forecast is labeled Estimate for period '{}' ({} run(s) at {}% automation coverage).",
            cost_model.period_label,
            cost_model.expected_runs_per_period,
            cost_model.automation_coverage_pct
        ));
        assumptions.push(format!(
            "Subtracts setup ({setup_ms} ms), human supervision ({supervision_ms} ms), and error correction ({error_correction_ms} ms)."
        ));

        Ok(SavingsForecast {
            schema_version: String::from(TIME_BUDGET_SCHEMA),
            pattern_fingerprint: pattern.fingerprint.clone(),
            label: ForecastLabel::Estimate,
            period_label: cost_model.period_label.clone(),
            sample_count: pattern.sample_count,
            confidence_pct: pattern.confidence_pct,
            gross_saved_ms,
            setup_ms,
            supervision_ms,
            error_correction_ms,
            net_savings_ms,
            recommended: net_savings_ms > 0 && pattern.confidence_pct >= 60,
            assumptions,
            scheduled_jobs: 0,
            outbound_bytes: 0,
            grants_created: 0,
        })
    }

    /// Generates an inactive, editable [`DraftSkillProposal`] with variable inputs and an
    /// advisory `ADR-0002` grant preview — never scheduling, transmitting, or granting authority.
    pub fn generate_draft_skill(
        pattern: &DetectedPattern,
        forecast: SavingsForecast,
        title: &str,
    ) -> Result<DraftSkillProposal, ObservationError> {
        if !is_valid_tb_text(title) {
            return Err(ObservationError::InvalidIdentifier("title"));
        }
        if pattern.steps.is_empty() {
            return Err(ObservationError::WorkflowEmpty);
        }
        if forecast.pattern_fingerprint != pattern.fingerprint {
            return Err(ObservationError::PatternMismatch);
        }

        let steps = pattern
            .steps
            .iter()
            .enumerate()
            .map(|(idx, cat)| {
                let (label, target_template) = default_step_template(*cat);
                ProposedWorkflowStep {
                    step_index: idx + 1,
                    category: *cat,
                    label: label.to_string(),
                    target_template: target_template.to_string(),
                    requires_human_confirmation: true,
                }
            })
            .collect();

        let variable_inputs = vec![
            VariableInputSpec {
                name: String::from("source_dir"),
                description: String::from("Local source directory containing input files"),
                required: true,
                default_value: Some(String::from("/home/user/Downloads")),
            },
            VariableInputSpec {
                name: String::from("dest_folder"),
                description: String::from("Destination project folder for filed outputs"),
                required: true,
                default_value: Some(format!("/home/user/work/{}", pattern.project_id)),
            },
            VariableInputSpec {
                name: String::from("naming_prefix"),
                description: String::from("Prefix applied when renaming processed files"),
                required: false,
                default_value: Some(String::from("2026-W")),
            },
        ];

        let required_adr0002_grants_preview = vec![
            format!(
                "advisory:read:/home/user/Downloads (app={})",
                pattern.app_id
            ),
            format!(
                "advisory:write:/home/user/work/{} (requires separate explicit ADR-0002 grant)",
                pattern.project_id
            ),
        ];

        Ok(DraftSkillProposal {
            schema_version: String::from(TIME_BUDGET_SCHEMA),
            draft_id: format!("draft_{}", pattern.fingerprint),
            source_pattern_fingerprint: pattern.fingerprint.clone(),
            title: title.to_string(),
            steps,
            variable_inputs,
            forecast,
            required_adr0002_grants_preview,
            activated: false,
            scheduled_jobs: 0,
            outbound_bytes: 0,
            grants_created: 0,
        })
    }

    /// Lets the user edit proposed workflow steps and variable inputs while preserving
    /// strict non-activation and protected-content boundaries.
    pub fn edit_proposed_workflow(
        draft: &mut DraftSkillProposal,
        updated_steps: Vec<ProposedWorkflowStep>,
        updated_variables: Vec<VariableInputSpec>,
    ) -> Result<(), ObservationError> {
        if updated_steps.is_empty() {
            return Err(ObservationError::WorkflowEmpty);
        }
        for step in &updated_steps {
            if !is_valid_tb_text(&step.label) || !is_valid_tb_text(&step.target_template) {
                return Err(ObservationError::InvalidIdentifier("step"));
            }
            if let Some(reason) = contains_protected_content_marker(&step.target_template) {
                return Err(ObservationError::ProtectedContentRejected(reason));
            }
        }
        for var in &updated_variables {
            if !is_valid_tb_ident(&var.name) || !is_valid_tb_text(&var.description) {
                return Err(ObservationError::InvalidIdentifier("variable_input"));
            }
            if let Some(ref def) = var.default_value
                && let Some(reason) = contains_protected_content_marker(def)
            {
                return Err(ObservationError::ProtectedContentRejected(reason));
            }
        }

        draft.steps = updated_steps;
        draft.variable_inputs = updated_variables;
        draft.activated = false;
        draft.scheduled_jobs = 0;
        draft.outbound_bytes = 0;
        draft.grants_created = 0;
        Ok(())
    }

    /// Calibrates a pre-activation [`SavingsForecast`] against post-opt-in [`MeasuredOutcome`].
    pub fn compare_forecast_vs_measured(
        forecast: &SavingsForecast,
        measured: &MeasuredOutcome,
    ) -> Result<ForecastCalibrationReport, ObservationError> {
        if forecast.pattern_fingerprint != measured.pattern_fingerprint {
            return Err(ObservationError::PatternMismatch);
        }

        let gross_i = i64::try_from(measured.measured_gross_saved_ms).unwrap_or(i64::MAX);
        let overhead_i = i64::try_from(
            measured
                .measured_setup_ms
                .saturating_add(measured.measured_supervision_ms)
                .saturating_add(measured.measured_error_correction_ms),
        )
        .unwrap_or(i64::MAX);
        let measured_net_savings_ms = gross_i.saturating_sub(overhead_i);
        let delta_ms = measured_net_savings_ms.saturating_sub(forecast.net_savings_ms);
        let overestimated = measured_net_savings_ms < forecast.net_savings_ms;

        let denom = forecast
            .net_savings_ms
            .unsigned_abs()
            .max(measured_net_savings_ms.unsigned_abs());
        let abs_err = delta_ms.unsigned_abs();
        let accuracy_pct = match abs_err.saturating_mul(100).checked_div(denom) {
            None => 100,
            Some(err_pct) => 100u64.saturating_sub(err_pct).min(100) as u8,
        };

        let summary = format!(
            "Forecast {} ms vs measured {} ms (delta {:+} ms across {} run(s), accuracy {}%).",
            forecast.net_savings_ms,
            measured_net_savings_ms,
            delta_ms,
            measured.runs_observed,
            accuracy_pct
        );

        Ok(ForecastCalibrationReport {
            schema_version: String::from(TIME_BUDGET_SCHEMA),
            pattern_fingerprint: forecast.pattern_fingerprint.clone(),
            label: ForecastLabel::Measured,
            forecast_net_savings_ms: forecast.net_savings_ms,
            measured_net_savings_ms,
            delta_ms,
            overestimated,
            accuracy_pct,
            summary,
        })
    }
}

fn default_step_template(category: SemanticEventCategory) -> (&'static str, &'static str) {
    match category {
        SemanticEventCategory::Download => ("Collect downloaded artifact", "${source_dir}/latest"),
        SemanticEventCategory::Rename => (
            "Apply standardized filename prefix",
            "${source_dir}/${naming_prefix}_item",
        ),
        SemanticEventCategory::FileIntoFolder => (
            "Move processed file into destination folder",
            "${dest_folder}/${naming_prefix}_item",
        ),
        SemanticEventCategory::ExportReport => (
            "Export formatted summary report",
            "${dest_folder}/${naming_prefix}_report",
        ),
        SemanticEventCategory::FormatTable => (
            "Normalize table columns and headings",
            "${dest_folder}/${naming_prefix}_table",
        ),
        SemanticEventCategory::ConvertDocument => (
            "Convert document to open format",
            "${dest_folder}/${naming_prefix}_converted",
        ),
        SemanticEventCategory::ArchiveBatch => (
            "Archive completed batch locally",
            "${dest_folder}/${naming_prefix}_archive",
        ),
    }
}
