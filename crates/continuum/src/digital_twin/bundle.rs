// SPDX-License-Identifier: Apache-2.0
//! Deterministic reproducible bundles (`rustic-digital-twin-bundle-v1`), automatic
//! component-change prediction invalidation, and complete snapshot lifecycle deletion (`#339`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::repro::{
    BaselineDiffEntry, ChangeEvaluationReport, ConfigMismatch, ServiceRegressionReport,
};
use super::snapshot::{DigitalTwinSnapshot, ExportPreview, ResidualIdentificationRisk};
use super::{
    ComponentKind, DIGITAL_TWIN_BUNDLE_SCHEMA, DigitalTwinError, TwinFinding, is_valid_identifier,
    sanitize_canonical_line, sha256_hex,
};

/// Freshness state of a digital twin prediction or derived bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PredictionValidity {
    /// Baseline components referenced by this prediction still match the host snapshot.
    Valid,
    /// At least one relevant host component changed; prediction is refused as fresh evidence.
    Invalidated {
        changed_component: String,
        component_kind: ComponentKind,
        previous_value: String,
        current_value: String,
        reason: String,
    },
}

impl PredictionValidity {
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    pub const fn is_invalidated(&self) -> bool {
        matches!(self, Self::Invalidated { .. })
    }
}

/// Deterministic command/step embedded in a [`ReproBundle`] so any verifier can rerun it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RerunInstruction {
    pub step_index: u32,
    pub command: String,
    pub expected_artifact: String,
}

/// Deterministic, sanitized, reproducible diagnostic bundle (`rustic-digital-twin-bundle-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproBundle {
    pub schema: String,
    pub bundle_id: String,
    pub snapshot_id: String,
    pub prediction_id: String,
    pub build_id: String,
    pub fixture_versions: Vec<(String, String)>,
    pub sanitized_snapshot_digest: String,
    pub bundle_digest_hex: String,
    pub findings: Vec<TwinFinding>,
    pub config_mismatches: Vec<ConfigMismatch>,
    pub rerun_instructions: Vec<RerunInstruction>,
    pub residual_identification_risk: ResidualIdentificationRisk,
    pub synthetic_data_used: bool,
    pub validity: PredictionValidity,
}

impl ReproBundle {
    /// Deterministic canonical text rendering of the bundle (suitable for hashing & export).
    pub fn to_canonical_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("schema={}\n", self.schema));
        out.push_str(&format!("bundle_id={}\n", self.bundle_id));
        out.push_str(&format!("snapshot_id={}\n", self.snapshot_id));
        out.push_str(&format!("prediction_id={}\n", self.prediction_id));
        out.push_str(&format!("build_id={}\n", self.build_id));
        out.push_str(&format!(
            "sanitized_snapshot_digest={}\n",
            self.sanitized_snapshot_digest
        ));
        out.push_str(&format!(
            "synthetic_data_used={}\n",
            self.synthetic_data_used
        ));
        match &self.validity {
            PredictionValidity::Valid => out.push_str("validity=valid\n"),
            PredictionValidity::Invalidated {
                changed_component,
                component_kind,
                previous_value,
                current_value,
                reason,
            } => out.push_str(&format!(
                "validity=invalidated|kind={component_kind}|component={changed_component}|prev={previous_value}|cur={current_value}|reason={}\n",
                sanitize_canonical_line(reason)
            )),
        }
        out.push_str(&format!(
            "residual_risk.level={}\nresidual_risk.summary={}\n",
            self.residual_identification_risk.level,
            sanitize_canonical_line(&self.residual_identification_risk.summary)
        ));
        for (k, v) in &self.fixture_versions {
            out.push_str(&format!("fixture_version={k}@{v}\n"));
        }
        for f in &self.findings {
            out.push_str(&format!(
                "finding={}|class={}|category={}|guest_cannot_validate={}|source={}|summary={}\n",
                f.finding_id,
                f.class,
                f.category,
                f.guest_cannot_validate,
                f.evidence_source,
                sanitize_canonical_line(&f.summary)
            ));
        }
        for m in &self.config_mismatches {
            out.push_str(&format!(
                "mismatch={}|class={}|known_good={}|regressed={}|source={}\n",
                m.field, m.finding_class, m.known_good, m.regressed, m.evidence_source
            ));
        }
        for step in &self.rerun_instructions {
            out.push_str(&format!(
                "rerun[{}]={}|expected={}\n",
                step.step_index,
                sanitize_canonical_line(&step.command),
                sanitize_canonical_line(&step.expected_artifact)
            ));
        }
        out
    }

    pub fn recompute_digest(&mut self) {
        self.bundle_digest_hex = sha256_hex(self.to_canonical_text().as_bytes());
    }
}

/// Stored prediction record tracked by [`DigitalTwinStore`] for invalidation and deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPrediction {
    pub prediction_id: String,
    pub snapshot_id: String,
    pub relevant_components: Vec<(ComponentKind, String, String)>,
    pub findings: Vec<TwinFinding>,
    pub diffs: Vec<BaselineDiffEntry>,
    pub mismatches: Vec<ConfigMismatch>,
    pub validity: PredictionValidity,
}

/// Report returned when checking component drift against stored predictions & bundles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidationReport {
    pub snapshot_id: String,
    pub changed_components: Vec<String>,
    pub invalidated_prediction_ids: Vec<String>,
    pub invalidated_bundle_ids: Vec<String>,
    pub remaining_valid_predictions: usize,
}

/// Report proving complete cleanup of a snapshot and every derived artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletionReport {
    pub snapshot_id: String,
    pub deleted_snapshot: bool,
    pub deleted_previews: usize,
    pub deleted_predictions: usize,
    pub deleted_diffs: usize,
    pub deleted_bundles: usize,
    pub remaining_derived_artifacts: usize,
}

/// Lifecycle owner for sanitized digital twin snapshots, previews, diffs, predictions,
/// and reproducible bundles.
#[derive(Clone, Debug, Default)]
pub struct DigitalTwinStore {
    snapshots: BTreeMap<String, DigitalTwinSnapshot>,
    previews: BTreeMap<String, Vec<ExportPreview>>,
    predictions: BTreeMap<String, StoredPrediction>,
    cached_diffs: BTreeMap<String, Vec<BaselineDiffEntry>>,
    bundles: BTreeMap<String, ReproBundle>,
}

impl DigitalTwinStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a newly sanitized snapshot.
    pub fn insert_snapshot(
        &mut self,
        snapshot: DigitalTwinSnapshot,
    ) -> Result<(), DigitalTwinError> {
        if !is_valid_identifier(&snapshot.snapshot_id) {
            return Err(DigitalTwinError::InvalidSnapshotId);
        }
        if self.snapshots.contains_key(&snapshot.snapshot_id) {
            return Err(DigitalTwinError::DuplicateSnapshotId(snapshot.snapshot_id));
        }
        self.snapshots
            .insert(snapshot.snapshot_id.clone(), snapshot);
        Ok(())
    }

    pub fn get_snapshot(&self, snapshot_id: &str) -> Option<&DigitalTwinSnapshot> {
        self.snapshots.get(snapshot_id)
    }

    pub fn get_prediction(&self, prediction_id: &str) -> Option<&StoredPrediction> {
        self.predictions.get(prediction_id)
    }

    pub fn get_bundle(&self, bundle_id: &str) -> Option<&ReproBundle> {
        self.bundles.get(bundle_id)
    }

    /// Generates and caches a local [`ExportPreview`] tied to `snapshot_id`.
    pub fn generate_export_preview(
        &mut self,
        snapshot_id: &str,
    ) -> Result<ExportPreview, DigitalTwinError> {
        let snapshot = self
            .snapshots
            .get(snapshot_id)
            .ok_or_else(|| DigitalTwinError::SnapshotNotFound(String::from(snapshot_id)))?;
        let preview = snapshot.build_export_preview();
        self.previews
            .entry(String::from(snapshot_id))
            .or_default()
            .push(preview.clone());
        Ok(preview)
    }

    /// Stores a change-evaluation prediction and its cached diffs under its snapshot lifecycle.
    pub fn record_change_evaluation(
        &mut self,
        report: &ChangeEvaluationReport,
    ) -> Result<(), DigitalTwinError> {
        if !self.snapshots.contains_key(&report.snapshot_id) {
            return Err(DigitalTwinError::SnapshotNotFound(
                report.snapshot_id.clone(),
            ));
        }
        self.cached_diffs
            .entry(report.snapshot_id.clone())
            .or_default()
            .extend(report.baseline_diffs.clone());
        self.predictions.insert(
            report.prediction_id.clone(),
            StoredPrediction {
                prediction_id: report.prediction_id.clone(),
                snapshot_id: report.snapshot_id.clone(),
                relevant_components: report.relevant_components.clone(),
                findings: report.findings.clone(),
                diffs: report.baseline_diffs.clone(),
                mismatches: Vec::new(),
                validity: PredictionValidity::Valid,
            },
        );
        Ok(())
    }

    /// Stores a service-regression prediction under its snapshot lifecycle.
    pub fn record_service_regression(
        &mut self,
        report: &ServiceRegressionReport,
    ) -> Result<(), DigitalTwinError> {
        if !self.snapshots.contains_key(&report.snapshot_id) {
            return Err(DigitalTwinError::SnapshotNotFound(
                report.snapshot_id.clone(),
            ));
        }
        self.predictions.insert(
            report.prediction_id.clone(),
            StoredPrediction {
                prediction_id: report.prediction_id.clone(),
                snapshot_id: report.snapshot_id.clone(),
                relevant_components: report.relevant_components.clone(),
                findings: report.findings.clone(),
                diffs: Vec::new(),
                mismatches: report.mismatches.clone(),
                validity: PredictionValidity::Valid,
            },
        );
        Ok(())
    }

    /// Builds and stores a deterministic [`ReproBundle`] from a fresh prediction.
    ///
    /// Refuses to package an invalidated prediction as fresh evidence.
    pub fn build_repro_bundle(
        &mut self,
        bundle_id: &str,
        prediction_id: &str,
        fixture_versions: Vec<(String, String)>,
        rerun_instructions: Vec<RerunInstruction>,
    ) -> Result<ReproBundle, DigitalTwinError> {
        if !is_valid_identifier(bundle_id) {
            return Err(DigitalTwinError::InvalidBundleId);
        }
        if self.bundles.contains_key(bundle_id) {
            return Err(DigitalTwinError::DuplicateBundleId(String::from(bundle_id)));
        }
        let prediction = self.require_fresh_prediction(prediction_id)?.clone();
        let snapshot = self
            .snapshots
            .get(&prediction.snapshot_id)
            .ok_or_else(|| DigitalTwinError::SnapshotNotFound(prediction.snapshot_id.clone()))?;

        let mut bundle = ReproBundle {
            schema: String::from(DIGITAL_TWIN_BUNDLE_SCHEMA),
            bundle_id: String::from(bundle_id),
            snapshot_id: snapshot.snapshot_id.clone(),
            prediction_id: prediction.prediction_id.clone(),
            build_id: snapshot.build_id.clone(),
            fixture_versions,
            sanitized_snapshot_digest: snapshot.canonical_digest_hex.clone(),
            bundle_digest_hex: String::new(),
            findings: prediction.findings.clone(),
            config_mismatches: prediction.mismatches.clone(),
            rerun_instructions,
            residual_identification_risk: snapshot.residual_identification_risk.clone(),
            synthetic_data_used: snapshot.synthetic_data_used,
            validity: PredictionValidity::Valid,
        };
        bundle.recompute_digest();
        self.bundles.insert(String::from(bundle_id), bundle.clone());
        Ok(bundle)
    }

    /// Refuses invalidated predictions as fresh evidence until rerun.
    pub fn require_fresh_prediction(
        &self,
        prediction_id: &str,
    ) -> Result<&StoredPrediction, DigitalTwinError> {
        let pred = self
            .predictions
            .get(prediction_id)
            .ok_or_else(|| DigitalTwinError::PredictionNotFound(String::from(prediction_id)))?;
        if let PredictionValidity::Invalidated {
            changed_component, ..
        } = &pred.validity
        {
            return Err(DigitalTwinError::PredictionInvalidated {
                prediction_id: pred.prediction_id.clone(),
                changed_component: changed_component.clone(),
            });
        }
        Ok(pred)
    }

    /// Refuses invalidated bundles as fresh evidence until rerun.
    pub fn require_fresh_bundle(&self, bundle_id: &str) -> Result<&ReproBundle, DigitalTwinError> {
        let bundle = self
            .bundles
            .get(bundle_id)
            .ok_or_else(|| DigitalTwinError::BundleNotFound(String::from(bundle_id)))?;
        if let PredictionValidity::Invalidated {
            changed_component, ..
        } = &bundle.validity
        {
            return Err(DigitalTwinError::PredictionInvalidated {
                prediction_id: bundle.prediction_id.clone(),
                changed_component: changed_component.clone(),
            });
        }
        Ok(bundle)
    }

    /// Compares `updated_snapshot` against stored predictions/bundles for `snapshot_id`
    /// and automatically invalidates every prediction whose tracked component changed.
    pub fn invalidate_if_component_changed(
        &mut self,
        snapshot_id: &str,
        updated_snapshot: &DigitalTwinSnapshot,
    ) -> Result<InvalidationReport, DigitalTwinError> {
        if !self.snapshots.contains_key(snapshot_id) {
            return Err(DigitalTwinError::SnapshotNotFound(String::from(
                snapshot_id,
            )));
        }
        let updated_fp = updated_snapshot.component_fingerprint();
        let mut changed_components = Vec::new();
        let mut invalidated_prediction_ids = Vec::new();
        let mut invalidated_bundle_ids = Vec::new();

        for pred in self.predictions.values_mut() {
            if pred.snapshot_id != snapshot_id || pred.validity.is_invalidated() {
                continue;
            }
            for (kind, name, prev_val) in &pred.relevant_components {
                let current_val = updated_fp
                    .get(&(*kind, name.clone()))
                    .cloned()
                    .unwrap_or_else(|| String::from("<removed>"));
                if &current_val != prev_val {
                    let changed_component = format!("{kind}:{name}");
                    if !changed_components.contains(&changed_component) {
                        changed_components.push(changed_component.clone());
                    }
                    pred.validity = PredictionValidity::Invalidated {
                        changed_component: changed_component.clone(),
                        component_kind: *kind,
                        previous_value: prev_val.clone(),
                        current_value: current_val,
                        reason: format!(
                            "Host baseline component `{changed_component}` changed; prior prediction is stale until rerun."
                        ),
                    };
                    invalidated_prediction_ids.push(pred.prediction_id.clone());
                    break;
                }
            }
        }

        // Propagate invalidation to every bundle derived from an invalidated prediction.
        for bundle in self.bundles.values_mut() {
            if bundle.snapshot_id != snapshot_id || bundle.validity.is_invalidated() {
                continue;
            }
            if let Some(pred) = self.predictions.get(&bundle.prediction_id)
                && pred.validity.is_invalidated()
            {
                bundle.validity = pred.validity.clone();
                bundle.recompute_digest();
                invalidated_bundle_ids.push(bundle.bundle_id.clone());
            }
        }

        // Persist updated baseline snapshot in store.
        self.snapshots
            .insert(String::from(snapshot_id), updated_snapshot.clone());

        let remaining_valid_predictions = self
            .predictions
            .values()
            .filter(|p| p.snapshot_id == snapshot_id && p.validity.is_valid())
            .count();

        Ok(InvalidationReport {
            snapshot_id: String::from(snapshot_id),
            changed_components,
            invalidated_prediction_ids,
            invalidated_bundle_ids,
            remaining_valid_predictions,
        })
    }

    /// Permanently deletes `snapshot_id` AND all derived previews, diffs, predictions,
    /// and reproducible bundles (`remaining_derived_artifacts == 0`).
    pub fn delete_snapshot(
        &mut self,
        snapshot_id: &str,
    ) -> Result<DeletionReport, DigitalTwinError> {
        let deleted_snapshot = self.snapshots.remove(snapshot_id).is_some();
        if !deleted_snapshot {
            return Err(DigitalTwinError::SnapshotNotFound(String::from(
                snapshot_id,
            )));
        }
        let deleted_previews = self
            .previews
            .remove(snapshot_id)
            .map(|v| v.len())
            .unwrap_or(0);
        let deleted_diffs = self
            .cached_diffs
            .remove(snapshot_id)
            .map(|v| v.len())
            .unwrap_or(0);

        let pred_keys: Vec<String> = self
            .predictions
            .iter()
            .filter(|(_, p)| p.snapshot_id == snapshot_id)
            .map(|(k, _)| k.clone())
            .collect();
        let deleted_predictions = pred_keys.len();
        for k in pred_keys {
            self.predictions.remove(&k);
        }

        let bundle_keys: Vec<String> = self
            .bundles
            .iter()
            .filter(|(_, b)| b.snapshot_id == snapshot_id)
            .map(|(k, _)| k.clone())
            .collect();
        let deleted_bundles = bundle_keys.len();
        for k in bundle_keys {
            self.bundles.remove(&k);
        }

        let remaining_derived_artifacts = self.derived_artifact_count(snapshot_id);
        Ok(DeletionReport {
            snapshot_id: String::from(snapshot_id),
            deleted_snapshot,
            deleted_previews,
            deleted_predictions,
            deleted_diffs,
            deleted_bundles,
            remaining_derived_artifacts,
        })
    }

    /// Counts any remaining previews, diffs, predictions, or bundles linked to `snapshot_id`.
    pub fn derived_artifact_count(&self, snapshot_id: &str) -> usize {
        let previews = self.previews.get(snapshot_id).map(Vec::len).unwrap_or(0);
        let diffs = self
            .cached_diffs
            .get(snapshot_id)
            .map(Vec::len)
            .unwrap_or(0);
        let preds = self
            .predictions
            .values()
            .filter(|p| p.snapshot_id == snapshot_id)
            .count();
        let bundles = self
            .bundles
            .values()
            .filter(|b| b.snapshot_id == snapshot_id)
            .count();
        previews + diffs + preds + bundles
    }
}
