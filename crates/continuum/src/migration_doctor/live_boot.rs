// SPDX-License-Identifier: Apache-2.0
//! Prioritized Live-Boot Checklist, Accessible Local Report, Optional Redacted Export,
//! and Live-Boot Observation Comparator (`#274`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::sha256;

use super::inventory::OfflineHardwareInventory;
use super::matcher::{
    AppCompatibilityRow, AppExecutionPath, ComponentMatchResult, EvidenceStatus,
    OfflineEvidenceManifest,
};
use super::{
    COMPAT_DOCTOR_SCHEMA_VERSION, DoctorError, EvidenceEnvironmentKind, HardwareComponentKind,
    RuntimeSafetyCounters, contains_pii_or_private_path, count_planted_markers, hex_encode,
};

/// Priority tier for a live-boot verification checklist item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChecklistPriority {
    Critical = 1,
    High = 2,
    Medium = 3,
    Low = 4,
}

impl ChecklistPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Actionable live-boot test step generated from compatibility unknowns, stale items, and risks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveBootChecklistItem {
    pub item_id: String,
    pub priority: ChecklistPriority,
    pub target_id: String,
    pub target_label: String,
    pub predicted_status: EvidenceStatus,
    pub check_action: String,
    pub expected_signal: String,
    pub fallback_guidance: String,
}

/// Aggregated status counts across all evaluated hardware components and applications.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct StatusSummaryCounts {
    pub verified: usize,
    pub partial: usize,
    pub experimental: usize,
    pub known_incompatible: usize,
    pub unknown: usize,
    pub stale: usize,
}

impl StatusSummaryCounts {
    pub(crate) fn record(&mut self, status: EvidenceStatus) {
        match status {
            EvidenceStatus::Verified => self.verified += 1,
            EvidenceStatus::Partial => self.partial += 1,
            EvidenceStatus::Experimental => self.experimental += 1,
            EvidenceStatus::KnownIncompatible => self.known_incompatible += 1,
            EvidenceStatus::Unknown => self.unknown += 1,
            EvidenceStatus::Stale => self.stale += 1,
        }
    }
}

/// Complete offline Compatibility Doctor report (`continuum-compat-doctor-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibilityReport {
    pub schema_version: String,
    pub manifest_id: String,
    pub target_rusticos_build: String,
    pub environment: EvidenceEnvironmentKind,
    pub machine_model_family: String,
    pub component_results: Vec<ComponentMatchResult>,
    pub app_matrix: Vec<AppCompatibilityRow>,
    pub live_boot_checklist: Vec<LiveBootChecklistItem>,
    pub summary_counts: StatusSummaryCounts,
    pub accessible_summary_lines: Vec<String>,
    pub safety: RuntimeSafetyCounters,
    pub report_sha256: [u8; 32],
}

/// Optional redacted report export produced strictly on deliberate user request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedDoctorExport {
    pub schema_version: String,
    pub report_sha256: [u8; 32],
    pub export_sha256: [u8; 32],
    pub canonical_text: String,
    pub pii_stripped: bool,
    pub planted_markers_leaked: usize,
    pub auto_uploads: u32,
    pub network_calls: u32,
    pub disk_writes: u32,
}

pub(crate) fn build_live_boot_checklist(
    components: &[ComponentMatchResult],
    apps: &[AppCompatibilityRow],
) -> Vec<LiveBootChecklistItem> {
    let mut items = Vec::new();
    for comp in components {
        let priority = match comp.status {
            EvidenceStatus::KnownIncompatible => ChecklistPriority::Critical,
            EvidenceStatus::Unknown | EvidenceStatus::Stale if comp.kind.is_boot_critical() => {
                ChecklistPriority::Critical
            }
            EvidenceStatus::Unknown | EvidenceStatus::Stale | EvidenceStatus::Experimental => {
                ChecklistPriority::High
            }
            EvidenceStatus::Partial => ChecklistPriority::Medium,
            EvidenceStatus::Verified => ChecklistPriority::Low,
        };
        items.push(LiveBootChecklistItem {
            item_id: format!("hw:{}", comp.component_key),
            priority,
            target_id: comp.component_key.clone(),
            target_label: format!("{} ({})", comp.label, comp.kind.as_str()),
            predicted_status: comp.status,
            check_action: format!(
                "Boot RusticOS live media and exercise {} ({}) without modifying host disks.",
                comp.kind.as_str(),
                comp.label
            ),
            expected_signal: format!(
                "Device {}:{}@{} initializes cleanly with expected capabilities.",
                comp.identity.vendor_id, comp.identity.device_id, comp.identity.revision
            ),
            fallback_guidance: match comp.status {
                EvidenceStatus::KnownIncompatible => String::from(
                    "Keep existing OS intact; do not install until a verified driver or quirk exists.",
                ),
                EvidenceStatus::Stale => String::from(
                    "Re-verify after firmware/OS build change and record live-boot observation.",
                ),
                EvidenceStatus::Unknown => String::from(
                    "Test thoroughly in live boot before migrating; export redacted observation.",
                ),
                _ => String::from("Confirm expected functionality before committing installation."),
            },
        });
    }

    for app in apps {
        let priority = match app.effective_status {
            EvidenceStatus::KnownIncompatible
            | EvidenceStatus::Unknown
            | EvidenceStatus::Stale
            | EvidenceStatus::Experimental => ChecklistPriority::High,
            EvidenceStatus::Partial => ChecklistPriority::Medium,
            EvidenceStatus::Verified => ChecklistPriority::Low,
        };
        items.push(LiveBootChecklistItem {
            item_id: format!("app:{}", app.app_id),
            priority,
            target_id: app.app_id.clone(),
            target_label: format!("{} {}", app.display_name, app.requested_version),
            predicted_status: app.effective_status,
            check_action: format!(
                "Validate {} ({}) launch plus required GPU, plugin, audio, and peripheral flows.",
                app.display_name, app.requested_version
            ),
            expected_signal: match app.recommended_path {
                Some(p) => format!("Recommended path `{}` meets workflow needs.", p.as_str()),
                None => String::from(
                    "Determine viable Native, Web, Linux Guest, Windows-compatible, or Alternative path.",
                ),
            },
            fallback_guidance: String::from(
                "Inspect path matrix capability gaps before retiring existing workstation.",
            ),
        });
    }

    items.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.item_id.cmp(&b.item_id))
    });
    items
}

pub(crate) fn build_accessible_summary(
    inv: &OfflineHardwareInventory,
    manifest: &OfflineEvidenceManifest,
    components: &[ComponentMatchResult],
    apps: &[AppCompatibilityRow],
    checklist: &[LiveBootChecklistItem],
    counts: &StatusSummaryCounts,
) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "RusticOS Compatibility Doctor ({COMPAT_DOCTOR_SCHEMA_VERSION}) - Offline Read-Only Report"
    ));
    lines.push(format!(
        "Target Build: {} | Environment: {} | Manifest: {} | Model Family: {}",
        inv.target_rusticos_build,
        inv.environment.as_str(),
        manifest.manifest_id,
        inv.machine_model_family
    ));
    lines.push(String::from(
        "Safety Guarantees: pii_stripped=true network_calls=0 disk_writes=0 auto_uploads=0 vm_cannot_certify_physical=true ai_enabled=false",
    ));
    lines.push(format!(
        "Summary: Verified={} Partial={} Experimental={} Incompatible={} Unknown={} Stale={}",
        counts.verified,
        counts.partial,
        counts.experimental,
        counts.known_incompatible,
        counts.unknown,
        counts.stale
    ));
    for c in components {
        lines.push(format!(
            "HW {} {} ({}) - {}",
            c.status.badge(),
            c.kind.as_str(),
            c.label,
            c.explanation
        ));
    }
    for a in apps {
        let rec = a
            .recommended_path
            .map(AppExecutionPath::as_str)
            .unwrap_or("none");
        lines.push(format!(
            "APP {} {} {} (recommended_path={rec})",
            a.effective_status.badge(),
            a.display_name,
            a.requested_version,
        ));
    }
    lines.push(format!(
        "Live-Boot Checklist Items: {} (ordered critical -> low)",
        checklist.len()
    ));
    lines
}

pub(crate) fn render_canonical_report(report: &CompatibilityReport) -> String {
    let mut out = String::new();
    out.push_str("schema=");
    out.push_str(&report.schema_version);
    out.push_str("\nmanifest_id=");
    out.push_str(&report.manifest_id);
    out.push_str("\ntarget_rusticos_build=");
    out.push_str(&report.target_rusticos_build);
    out.push_str("\nenvironment=");
    out.push_str(report.environment.as_str());
    out.push_str("\nmodel_family=");
    out.push_str(&report.machine_model_family);
    out.push('\n');
    for c in &report.component_results {
        out.push_str("hw_result=");
        out.push_str(&c.component_key);
        out.push('|');
        out.push_str(c.status.as_str());
        out.push('|');
        out.push_str(&c.identity.canonical_key());
        if let Some(ref rid) = c.matched_record_id {
            out.push_str("|record=");
            out.push_str(rid);
        }
        out.push('\n');
    }
    for a in &report.app_matrix {
        out.push_str("app_result=");
        out.push_str(&a.app_id);
        out.push('|');
        out.push_str(&a.requested_version);
        out.push('|');
        out.push_str(a.effective_status.as_str());
        for p in &a.paths {
            out.push_str(&format!(
                " [{}:{}/{}/gpu={}/plugins={}/audio={}/periph={}]",
                p.path.as_str(),
                p.launch_status.as_str(),
                p.overall_status.as_str(),
                p.gpu_acceleration.as_str(),
                p.plugins.as_str(),
                p.low_latency_audio.as_str(),
                p.peripherals.as_str(),
            ));
        }
        out.push('\n');
    }
    for item in &report.live_boot_checklist {
        out.push_str(&format!(
            "checklist={}|{}|{}\n",
            item.priority.as_str(),
            item.item_id,
            item.predicted_status.as_str()
        ));
    }
    out
}

/// Produces an optional redacted export of [`CompatibilityReport`] strictly when explicitly
/// requested by the user (`user_requested == true`).
pub fn export_redacted_report(
    report: &CompatibilityReport,
    user_requested: bool,
    planted_markers: &[String],
) -> Result<RedactedDoctorExport, DoctorError> {
    if !user_requested {
        return Err(DoctorError::ConsentRequired);
    }
    let mut canonical_text = render_canonical_report(report);
    canonical_text.push_str("report_sha256=");
    canonical_text.push_str(&hex_encode(&report.report_sha256));
    canonical_text.push('\n');

    if count_planted_markers(&canonical_text, planted_markers) > 0 {
        return Err(DoctorError::SecretMarkerDetected {
            field: String::from("redacted_doctor_export"),
        });
    }
    if contains_pii_or_private_path(&canonical_text) {
        return Err(DoctorError::PiiLeakDetected {
            field: String::from("redacted_doctor_export"),
        });
    }

    let export_sha256 = sha256(canonical_text.as_bytes());
    Ok(RedactedDoctorExport {
        schema_version: COMPAT_DOCTOR_SCHEMA_VERSION.to_string(),
        report_sha256: report.report_sha256,
        export_sha256,
        canonical_text,
        pii_stripped: true,
        planted_markers_leaked: 0,
        auto_uploads: 0,
        network_calls: 0,
        disk_writes: 0,
    })
}

/// Target category for a live-boot observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObservationTargetKind {
    Hardware(HardwareComponentKind),
    Application,
}

/// Concrete outcome observed during a real live-boot test session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LiveBootObservedOutcome {
    Works,
    WorksPartially,
    Fails,
    NotTested,
}

/// Single observation recorded during a live-boot session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveBootObservation {
    pub target_id: String,
    pub kind: ObservationTargetKind,
    pub observed_os_build: String,
    pub observed_firmware_version: Option<String>,
    pub outcome: LiveBootObservedOutcome,
    pub notes: String,
}

/// Accuracy classification comparing a Compatibility Doctor prediction to live-boot reality.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PredictionAccuracyKind {
    TruePositive,
    TrueNegative,
    FalsePositive,
    FalseNegative,
    UnknownResolved,
    Unobserved,
}

/// Per-target diff row produced by [`compare_live_boot_observations`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveBootComparisonDiff {
    pub target_id: String,
    pub predicted_status: EvidenceStatus,
    pub observed_outcome: LiveBootObservedOutcome,
    pub classification: PredictionAccuracyKind,
    pub detail: String,
}

/// Exact coverage metrics for `Unknown` and `Stale` items tested during live boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownCoverage {
    /// Total targets predicted `Unknown` or `Stale`.
    pub unknown_targets: usize,
    /// Number of those `Unknown`/`Stale` targets actually exercised in live boot.
    pub resolved_unknowns: usize,
    /// Exact coverage in basis points (`0..=10_000`; `10_000` == 100.00%).
    pub coverage_bps: u32,
    /// Share of the entire inventory that was `Unknown`/`Stale`, in basis points (`0..=10_000`).
    pub unknown_share_bps: u32,
}

impl UnknownCoverage {
    /// Coverage ratio in `[0.0, 1.0]` (`resolved_unknowns / unknown_targets`, `1.0` if zero unknowns).
    pub fn ratio(&self) -> f64 {
        if self.unknown_targets == 0 {
            1.0
        } else {
            (self.resolved_unknowns as f64) / (self.unknown_targets as f64)
        }
    }
}

/// Aggregated live-boot comparison report computing exact `false_positives`, `false_negatives`,
/// and `unknown_coverage`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveBootComparisonReport {
    pub schema_version: String,
    pub report_sha256: [u8; 32],
    pub total_targets: usize,
    pub tested_targets: usize,
    pub true_positives: usize,
    pub true_negatives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub unknown_coverage: UnknownCoverage,
    pub diffs: Vec<LiveBootComparisonDiff>,
}

/// Compares a [`CompatibilityReport`] against real [`LiveBootObservation`] records, computing
/// exact `false_positives`, `false_negatives`, and `unknown_coverage`.
pub fn compare_live_boot_observations(
    report: &CompatibilityReport,
    observations: &[LiveBootObservation],
) -> LiveBootComparisonReport {
    let mut obs_map: BTreeMap<&str, &LiveBootObservation> = BTreeMap::new();
    for obs in observations {
        obs_map.insert(obs.target_id.as_str(), obs);
    }

    let mut targets: Vec<(String, EvidenceStatus)> = Vec::new();
    for c in &report.component_results {
        targets.push((c.component_key.clone(), c.status));
    }
    for a in &report.app_matrix {
        targets.push((a.app_id.clone(), a.effective_status));
    }

    let total_targets = targets.len();
    let mut tested_targets = 0usize;
    let mut true_positives = 0usize;
    let mut true_negatives = 0usize;
    let mut false_positives = 0usize;
    let mut false_negatives = 0usize;
    let mut unknown_targets = 0usize;
    let mut resolved_unknowns = 0usize;
    let mut diffs = Vec::with_capacity(total_targets);

    for (target_id, predicted) in targets {
        if matches!(predicted, EvidenceStatus::Unknown | EvidenceStatus::Stale) {
            unknown_targets += 1;
        }
        let obs_outcome = obs_map
            .get(target_id.as_str())
            .map(|o| o.outcome)
            .unwrap_or(LiveBootObservedOutcome::NotTested);

        if obs_outcome == LiveBootObservedOutcome::NotTested {
            diffs.push(LiveBootComparisonDiff {
                target_id,
                predicted_status: predicted,
                observed_outcome: obs_outcome,
                classification: PredictionAccuracyKind::Unobserved,
                detail: String::from("Not exercised during live-boot session."),
            });
            continue;
        }

        tested_targets += 1;
        let (classification, detail) = match (predicted, obs_outcome) {
            (EvidenceStatus::Verified, LiveBootObservedOutcome::Works) => {
                true_positives += 1;
                (
                    PredictionAccuracyKind::TruePositive,
                    "Predicted Verified and worked in live boot.",
                )
            }
            (EvidenceStatus::Verified, LiveBootObservedOutcome::WorksPartially) => {
                false_positives += 1;
                (
                    PredictionAccuracyKind::FalsePositive,
                    "Predicted Verified, but live boot only worked partially.",
                )
            }
            (EvidenceStatus::Verified, LiveBootObservedOutcome::Fails) => {
                false_positives += 1;
                (
                    PredictionAccuracyKind::FalsePositive,
                    "Predicted Verified, but failed in live boot.",
                )
            }
            (
                EvidenceStatus::Partial | EvidenceStatus::Experimental,
                LiveBootObservedOutcome::Works | LiveBootObservedOutcome::WorksPartially,
            ) => {
                true_positives += 1;
                (
                    PredictionAccuracyKind::TruePositive,
                    "Predicted Partial/Experimental and functioned in live boot.",
                )
            }
            (
                EvidenceStatus::Partial | EvidenceStatus::Experimental,
                LiveBootObservedOutcome::Fails,
            ) => {
                false_positives += 1;
                (
                    PredictionAccuracyKind::FalsePositive,
                    "Predicted Partial/Experimental, but failed in live boot.",
                )
            }
            (EvidenceStatus::KnownIncompatible, LiveBootObservedOutcome::Fails) => {
                true_negatives += 1;
                (
                    PredictionAccuracyKind::TrueNegative,
                    "Predicted KnownIncompatible and confirmed failing in live boot.",
                )
            }
            (
                EvidenceStatus::KnownIncompatible,
                LiveBootObservedOutcome::Works | LiveBootObservedOutcome::WorksPartially,
            ) => {
                false_negatives += 1;
                (
                    PredictionAccuracyKind::FalseNegative,
                    "Predicted KnownIncompatible, but worked in live boot.",
                )
            }
            (
                EvidenceStatus::Unknown | EvidenceStatus::Stale,
                LiveBootObservedOutcome::Works
                | LiveBootObservedOutcome::WorksPartially
                | LiveBootObservedOutcome::Fails,
            ) => {
                resolved_unknowns += 1;
                (
                    PredictionAccuracyKind::UnknownResolved,
                    "Unknown/Stale prediction resolved by live-boot observation.",
                )
            }
            (_, LiveBootObservedOutcome::NotTested) => {
                (PredictionAccuracyKind::Unobserved, "Not tested.")
            }
        };

        diffs.push(LiveBootComparisonDiff {
            target_id,
            predicted_status: predicted,
            observed_outcome: obs_outcome,
            classification,
            detail: String::from(detail),
        });
    }

    let coverage_bps = if unknown_targets == 0 {
        10_000
    } else {
        ((resolved_unknowns as u64 * 10_000) / (unknown_targets as u64)) as u32
    };
    let unknown_share_bps = if total_targets == 0 {
        0
    } else {
        ((unknown_targets as u64 * 10_000) / (total_targets as u64)) as u32
    };

    LiveBootComparisonReport {
        schema_version: COMPAT_DOCTOR_SCHEMA_VERSION.to_string(),
        report_sha256: report.report_sha256,
        total_targets,
        tested_targets,
        true_positives,
        true_negatives,
        false_positives,
        false_negatives,
        unknown_coverage: UnknownCoverage {
            unknown_targets,
            resolved_unknowns,
            coverage_bps,
            unknown_share_bps,
        },
        diffs,
    }
}
