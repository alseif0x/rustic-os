// SPDX-License-Identifier: Apache-2.0
//! Exact Hardware & Application Path Matrix Evidence Matcher (`#274`).
//!
//! Architectural invariants:
//! - Exact `(vendor_id, device_id, revision, firmware_version, os_build)` matching (plus
//!   subsystem IDs when specified by an evidence record).
//! - Changing firmware version, app version, or RusticOS build marks prior evidence `Stale`.
//! - A similar/near model or VM/emulated result NEVER certifies physical hardware
//!   (`vm_cannot_certify_physical == true`).
//! - Application path matrix separates `Native`, `Web`, `LinuxGuest`, `WindowsCompatible`,
//!   and `Alternative`, and explicitly separates launch success from GPU acceleration, plugins,
//!   low-latency audio, and peripheral support.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::sha256;

use super::inventory::{OfflineHardwareInventory, SanitizedAppEntry, SanitizedHardwareComponent};
use super::live_boot::{
    build_accessible_summary, build_live_boot_checklist, render_canonical_report,
};
use super::{
    COMPAT_DOCTOR_SCHEMA_VERSION, DoctorError, EvidenceEnvironmentKind, HardwareComponentKind,
    HardwareIdentifier, RuntimeSafetyCounters, normalize_id_token, normalize_version_token,
};

pub use super::live_boot::{
    ChecklistPriority, CompatibilityReport, LiveBootChecklistItem, LiveBootComparisonDiff,
    LiveBootComparisonReport, LiveBootObservation, LiveBootObservedOutcome, ObservationTargetKind,
    PredictionAccuracyKind, RedactedDoctorExport, StatusSummaryCounts, UnknownCoverage,
    compare_live_boot_observations, export_redacted_report,
};

/// Six-state evidence classification required by `#274`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceStatus {
    Verified,
    Partial,
    Experimental,
    KnownIncompatible,
    Unknown,
    Stale,
}

impl EvidenceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Partial => "partial",
            Self::Experimental => "experimental",
            Self::KnownIncompatible => "known_incompatible",
            Self::Unknown => "unknown",
            Self::Stale => "stale",
        }
    }

    pub const fn badge(self) -> &'static str {
        match self {
            Self::Verified => "[VERIFIED]",
            Self::Partial => "[PARTIAL]",
            Self::Experimental => "[EXPERIMENTAL]",
            Self::KnownIncompatible => "[INCOMPATIBLE]",
            Self::Unknown => "[UNKNOWN]",
            Self::Stale => "[STALE]",
        }
    }

    /// Conservative severity ordering when multiple exact records match the same device.
    const fn conservative_rank(self) -> u8 {
        match self {
            Self::KnownIncompatible => 5,
            Self::Partial => 4,
            Self::Experimental => 3,
            Self::Stale => 2,
            Self::Unknown => 1,
            Self::Verified => 0,
        }
    }
}

/// Explanation of why prior evidence became `Stale`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StaleReason {
    FirmwareVersionChanged { recorded: String, observed: String },
    OsBuildChanged { recorded: String, observed: String },
    AppVersionChanged { recorded: String, observed: String },
}

/// Explicit explanation of why a candidate record did NOT certify the device/app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NonCertifyingReason {
    VmEvidenceCannotCertifyPhysical {
        record_id: String,
        record_environment: EvidenceEnvironmentKind,
    },
    SimilarModelNotExact {
        record_id: String,
        vendor_id: String,
        evidence_device_id: String,
        observed_device_id: String,
        evidence_revision: String,
        observed_revision: String,
    },
}

/// Curated offline evidence record for one exact hardware identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareEvidenceRecord {
    pub record_id: String,
    pub kind: HardwareComponentKind,
    pub identity: HardwareIdentifier,
    pub environment: EvidenceEnvironmentKind,
    pub model_family_hint: Option<String>,
    pub status: EvidenceStatus,
    pub verified_capabilities: Vec<String>,
    pub limitations: Vec<String>,
    pub summary: String,
    pub evidence_date: String,
    pub test_count: u32,
}

/// Five application execution paths separated by `#274`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppExecutionPath {
    Native,
    Web,
    LinuxGuest,
    WindowsCompatible,
    Alternative,
}

impl AppExecutionPath {
    pub const ALL: [Self; 5] = [
        Self::Native,
        Self::Web,
        Self::LinuxGuest,
        Self::WindowsCompatible,
        Self::Alternative,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Web => "web",
            Self::LinuxGuest => "linux_guest",
            Self::WindowsCompatible => "windows_compatible",
            Self::Alternative => "alternative",
        }
    }
}

/// Fine-grained capability dimension status separated from launch success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapabilitySupport {
    Verified,
    Partial,
    Experimental,
    Unsupported,
    Unknown,
    Stale,
    NotRequired,
}

impl CapabilitySupport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Partial => "partial",
            Self::Experimental => "experimental",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
            Self::Stale => "stale",
            Self::NotRequired => "not_required",
        }
    }
}

/// Curated offline evidence record for one application on one execution path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEvidenceRecord {
    pub record_id: String,
    pub app_id: String,
    pub app_version: String,
    pub os_build: String,
    pub path: AppExecutionPath,
    pub alternative_app_name: Option<String>,
    pub environment: EvidenceEnvironmentKind,
    pub launch_status: EvidenceStatus,
    pub gpu_acceleration: CapabilitySupport,
    pub plugins: CapabilitySupport,
    pub low_latency_audio: CapabilitySupport,
    pub peripherals: CapabilitySupport,
    pub supported_peripherals: Vec<String>,
    pub notes: String,
}

/// Versioned offline curated evidence manifest consumed locally with zero network calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineEvidenceManifest {
    pub schema_version: String,
    pub manifest_id: String,
    pub target_os_build: String,
    pub published_date: String,
    pub hardware_records: Vec<HardwareEvidenceRecord>,
    pub app_records: Vec<AppEvidenceRecord>,
}

/// Result of matching one sanitized hardware component against [`OfflineEvidenceManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentMatchResult {
    pub component_key: String,
    pub kind: HardwareComponentKind,
    pub label: String,
    pub identity: HardwareIdentifier,
    pub status: EvidenceStatus,
    pub matched_record_id: Option<String>,
    pub prior_status_before_stale: Option<EvidenceStatus>,
    pub stale_reasons: Vec<StaleReason>,
    pub non_certifying_reasons: Vec<NonCertifyingReason>,
    pub verified_capabilities: Vec<String>,
    pub limitations: Vec<String>,
    pub explanation: String,
}

/// Evaluation of one execution path for one requested application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPathEvaluation {
    pub path: AppExecutionPath,
    pub alternative_app_name: Option<String>,
    pub overall_status: EvidenceStatus,
    pub launch_status: EvidenceStatus,
    pub gpu_acceleration: CapabilitySupport,
    pub plugins: CapabilitySupport,
    pub low_latency_audio: CapabilitySupport,
    pub peripherals: CapabilitySupport,
    pub matched_record_id: Option<String>,
    pub stale_reasons: Vec<StaleReason>,
    pub non_certifying_reasons: Vec<NonCertifyingReason>,
    pub capability_gaps: Vec<String>,
}

/// Full 5-path compatibility matrix row for one application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppCompatibilityRow {
    pub app_id: String,
    pub display_name: String,
    pub requested_version: String,
    pub paths: Vec<AppPathEvaluation>,
    pub recommended_path: Option<AppExecutionPath>,
    pub effective_status: EvidenceStatus,
}

/// Evaluates an [`OfflineHardwareInventory`] against an [`OfflineEvidenceManifest`] offline.
pub fn evaluate_compatibility(
    inventory: &OfflineHardwareInventory,
    manifest: &OfflineEvidenceManifest,
) -> Result<CompatibilityReport, DoctorError> {
    if inventory.schema_version != COMPAT_DOCTOR_SCHEMA_VERSION {
        return Err(DoctorError::InvalidSchemaVersion(
            inventory.schema_version.clone(),
        ));
    }
    if manifest.schema_version != COMPAT_DOCTOR_SCHEMA_VERSION {
        return Err(DoctorError::InvalidSchemaVersion(
            manifest.schema_version.clone(),
        ));
    }

    let mut summary_counts = StatusSummaryCounts::default();
    let mut component_results = Vec::with_capacity(inventory.components.len());
    for comp in &inventory.components {
        let res = match_component(comp, inventory.environment, &manifest.hardware_records);
        summary_counts.record(res.status);
        component_results.push(res);
    }

    let mut app_matrix = Vec::with_capacity(inventory.apps.len());
    for app in &inventory.apps {
        let row = match_app(
            app,
            &inventory.target_rusticos_build,
            inventory.environment,
            &manifest.app_records,
        );
        summary_counts.record(row.effective_status);
        app_matrix.push(row);
    }

    let live_boot_checklist = build_live_boot_checklist(&component_results, &app_matrix);
    let accessible_summary_lines = build_accessible_summary(
        inventory,
        manifest,
        &component_results,
        &app_matrix,
        &live_boot_checklist,
        &summary_counts,
    );

    let mut report = CompatibilityReport {
        schema_version: COMPAT_DOCTOR_SCHEMA_VERSION.to_string(),
        manifest_id: manifest.manifest_id.clone(),
        target_rusticos_build: inventory.target_rusticos_build.clone(),
        environment: inventory.environment,
        machine_model_family: inventory.machine_model_family.clone(),
        component_results,
        app_matrix,
        live_boot_checklist,
        summary_counts,
        accessible_summary_lines,
        safety: RuntimeSafetyCounters::offline_readonly_default(),
        report_sha256: [0u8; 32],
    };

    let canonical = render_canonical_report(&report);
    report.report_sha256 = sha256(canonical.as_bytes());
    Ok(report)
}

fn match_component(
    comp: &SanitizedHardwareComponent,
    inv_env: EvidenceEnvironmentKind,
    records: &[HardwareEvidenceRecord],
) -> ComponentMatchResult {
    let mut exact_matches: Vec<&HardwareEvidenceRecord> = Vec::new();
    let mut stale_matches: Vec<(&HardwareEvidenceRecord, Vec<StaleReason>)> = Vec::new();
    let mut non_certifying: Vec<NonCertifyingReason> = Vec::new();

    for rec in records {
        if rec.kind != comp.kind {
            continue;
        }
        if rec.identity.hardware_silicon_matches(&comp.identity) {
            if !rec.environment.can_certify_target(inv_env) {
                non_certifying.push(NonCertifyingReason::VmEvidenceCannotCertifyPhysical {
                    record_id: rec.record_id.clone(),
                    record_environment: rec.environment,
                });
                continue;
            }
            if rec.identity.exact_evidence_matches(&comp.identity) {
                exact_matches.push(rec);
            } else {
                let a = rec.identity.normalized();
                let b = comp.identity.normalized();
                let mut reasons = Vec::new();
                if a.firmware_version != b.firmware_version {
                    reasons.push(StaleReason::FirmwareVersionChanged {
                        recorded: a.firmware_version,
                        observed: b.firmware_version,
                    });
                }
                if a.os_build != b.os_build {
                    reasons.push(StaleReason::OsBuildChanged {
                        recorded: a.os_build,
                        observed: b.os_build,
                    });
                }
                stale_matches.push((rec, reasons));
            }
        } else if rec.identity.is_near_model_of(&comp.identity) {
            let a = rec.identity.normalized();
            let b = comp.identity.normalized();
            non_certifying.push(NonCertifyingReason::SimilarModelNotExact {
                record_id: rec.record_id.clone(),
                vendor_id: b.vendor_id,
                evidence_device_id: a.device_id,
                observed_device_id: b.device_id,
                evidence_revision: a.revision,
                observed_revision: b.revision,
            });
        }
    }

    if !exact_matches.is_empty() {
        exact_matches.sort_by(|a, b| {
            b.status
                .conservative_rank()
                .cmp(&a.status.conservative_rank())
                .then_with(|| a.record_id.cmp(&b.record_id))
        });
        let best = exact_matches[0];
        return ComponentMatchResult {
            component_key: comp.component_key.clone(),
            kind: comp.kind,
            label: comp.label.clone(),
            identity: comp.identity.clone(),
            status: best.status,
            matched_record_id: Some(best.record_id.clone()),
            prior_status_before_stale: None,
            stale_reasons: Vec::new(),
            non_certifying_reasons: non_certifying,
            verified_capabilities: best.verified_capabilities.clone(),
            limitations: best.limitations.clone(),
            explanation: best.summary.clone(),
        };
    }

    if !stale_matches.is_empty() {
        stale_matches.sort_by(|a, b| {
            a.1.len()
                .cmp(&b.1.len())
                .then_with(|| a.0.record_id.cmp(&b.0.record_id))
        });
        let (rec, reasons) = stale_matches.remove(0);
        return ComponentMatchResult {
            component_key: comp.component_key.clone(),
            kind: comp.kind,
            label: comp.label.clone(),
            identity: comp.identity.clone(),
            status: EvidenceStatus::Stale,
            matched_record_id: Some(rec.record_id.clone()),
            prior_status_before_stale: Some(rec.status),
            stale_reasons: reasons,
            non_certifying_reasons: non_certifying,
            verified_capabilities: Vec::new(),
            limitations: rec.limitations.clone(),
            explanation: format!(
                "Prior {} record {} is stale due to firmware or RusticOS build change; verify in live boot.",
                rec.status.as_str(),
                rec.record_id
            ),
        };
    }

    let explanation = if non_certifying.iter().any(|r| {
        matches!(
            r,
            NonCertifyingReason::VmEvidenceCannotCertifyPhysical { .. }
        )
    }) {
        String::from(
            "Only VM/emulated evidence exists; virtualized results never certify physical hardware.",
        )
    } else if non_certifying
        .iter()
        .any(|r| matches!(r, NonCertifyingReason::SimilarModelNotExact { .. }))
    {
        String::from(
            "Only similar/near-model evidence exists; exact vendor/device/revision match is required.",
        )
    } else {
        String::from("No exact offline evidence record found; verify in live boot.")
    };

    ComponentMatchResult {
        component_key: comp.component_key.clone(),
        kind: comp.kind,
        label: comp.label.clone(),
        identity: comp.identity.clone(),
        status: EvidenceStatus::Unknown,
        matched_record_id: None,
        prior_status_before_stale: None,
        stale_reasons: Vec::new(),
        non_certifying_reasons: non_certifying,
        verified_capabilities: Vec::new(),
        limitations: Vec::new(),
        explanation,
    }
}

fn match_app(
    app: &SanitizedAppEntry,
    os_build: &str,
    inv_env: EvidenceEnvironmentKind,
    records: &[AppEvidenceRecord],
) -> AppCompatibilityRow {
    let norm_app = normalize_id_token(&app.app_id);
    let norm_ver = normalize_version_token(&app.version);
    let norm_os = normalize_version_token(os_build);

    let mut path_evals = Vec::with_capacity(AppExecutionPath::ALL.len());
    for path in AppExecutionPath::ALL {
        let mut exact: Vec<&AppEvidenceRecord> = Vec::new();
        let mut stale: Vec<(&AppEvidenceRecord, Vec<StaleReason>)> = Vec::new();
        let mut non_cert: Vec<NonCertifyingReason> = Vec::new();

        for rec in records {
            if normalize_id_token(&rec.app_id) != norm_app || rec.path != path {
                continue;
            }
            if !rec.environment.can_certify_target(inv_env) {
                non_cert.push(NonCertifyingReason::VmEvidenceCannotCertifyPhysical {
                    record_id: rec.record_id.clone(),
                    record_environment: rec.environment,
                });
                continue;
            }
            let rec_ver = normalize_version_token(&rec.app_version);
            let rec_os = normalize_version_token(&rec.os_build);
            if rec_ver == norm_ver && rec_os == norm_os {
                exact.push(rec);
            } else {
                let mut reasons = Vec::new();
                if rec_ver != norm_ver {
                    reasons.push(StaleReason::AppVersionChanged {
                        recorded: rec_ver,
                        observed: norm_ver.clone(),
                    });
                }
                if rec_os != norm_os {
                    reasons.push(StaleReason::OsBuildChanged {
                        recorded: rec_os,
                        observed: norm_os.clone(),
                    });
                }
                stale.push((rec, reasons));
            }
        }

        if !exact.is_empty() {
            exact.sort_by(|a, b| {
                b.launch_status
                    .conservative_rank()
                    .cmp(&a.launch_status.conservative_rank())
                    .then_with(|| a.record_id.cmp(&b.record_id))
            });
            path_evals.push(build_exact_app_path_eval(app, exact[0], non_cert));
        } else if !stale.is_empty() {
            stale.sort_by(|a, b| {
                a.1.len()
                    .cmp(&b.1.len())
                    .then_with(|| a.0.record_id.cmp(&b.0.record_id))
            });
            let (rec, reasons) = stale.remove(0);
            path_evals.push(uniform_app_path_eval(
                app,
                path,
                rec.alternative_app_name.clone(),
                EvidenceStatus::Stale,
                CapabilitySupport::Stale,
                Some(rec.record_id.clone()),
                reasons,
                non_cert,
                alloc::vec![String::from(
                    "Prior app evidence is stale after app version or RusticOS build change."
                )],
            ));
        } else {
            path_evals.push(uniform_app_path_eval(
                app,
                path,
                None,
                EvidenceStatus::Unknown,
                CapabilitySupport::Unknown,
                None,
                Vec::new(),
                non_cert,
                Vec::new(),
            ));
        }
    }

    let (recommended_path, effective_status) = pick_best_app_path(&path_evals);
    AppCompatibilityRow {
        app_id: app.app_id.clone(),
        display_name: app.display_name.clone(),
        requested_version: app.version.clone(),
        paths: path_evals,
        recommended_path,
        effective_status,
    }
}

#[allow(clippy::too_many_arguments)]
fn uniform_app_path_eval(
    app: &SanitizedAppEntry,
    path: AppExecutionPath,
    alternative_app_name: Option<String>,
    status: EvidenceStatus,
    cap: CapabilitySupport,
    matched_record_id: Option<String>,
    stale_reasons: Vec<StaleReason>,
    non_certifying_reasons: Vec<NonCertifyingReason>,
    capability_gaps: Vec<String>,
) -> AppPathEvaluation {
    let pick = |needed: bool| {
        if needed {
            cap
        } else {
            CapabilitySupport::NotRequired
        }
    };
    AppPathEvaluation {
        path,
        alternative_app_name,
        overall_status: status,
        launch_status: status,
        gpu_acceleration: pick(app.needs_gpu_acceleration),
        plugins: pick(app.needs_plugins),
        low_latency_audio: pick(app.needs_low_latency_audio),
        peripherals: pick(!app.needs_peripherals.is_empty()),
        matched_record_id,
        stale_reasons,
        non_certifying_reasons,
        capability_gaps,
    }
}

fn build_exact_app_path_eval(
    app: &SanitizedAppEntry,
    rec: &AppEvidenceRecord,
    non_cert: Vec<NonCertifyingReason>,
) -> AppPathEvaluation {
    let gpu = if app.needs_gpu_acceleration {
        rec.gpu_acceleration
    } else {
        CapabilitySupport::NotRequired
    };
    let plugins = if app.needs_plugins {
        rec.plugins
    } else {
        CapabilitySupport::NotRequired
    };
    let audio = if app.needs_low_latency_audio {
        rec.low_latency_audio
    } else {
        CapabilitySupport::NotRequired
    };
    let peripherals = if app.needs_peripherals.is_empty() {
        CapabilitySupport::NotRequired
    } else if app.needs_peripherals.iter().all(|need| {
        rec.supported_peripherals
            .iter()
            .any(|sup| sup.eq_ignore_ascii_case(need))
    }) {
        rec.peripherals
    } else if rec.peripherals == CapabilitySupport::Verified {
        CapabilitySupport::Partial
    } else {
        rec.peripherals
    };

    let mut overall = rec.launch_status;
    let mut gaps = Vec::new();
    for (dim, cap) in [
        ("gpu_acceleration", gpu),
        ("plugins", plugins),
        ("low_latency_audio", audio),
        ("peripherals", peripherals),
    ] {
        match cap {
            CapabilitySupport::Verified | CapabilitySupport::NotRequired => {}
            CapabilitySupport::Partial => {
                gaps.push(format!("{dim}: partial support"));
                if overall == EvidenceStatus::Verified {
                    overall = EvidenceStatus::Partial;
                }
            }
            CapabilitySupport::Experimental => {
                gaps.push(format!("{dim}: experimental support"));
                if matches!(overall, EvidenceStatus::Verified | EvidenceStatus::Partial) {
                    overall = EvidenceStatus::Experimental;
                }
            }
            CapabilitySupport::Unsupported => {
                gaps.push(format!(
                    "{dim}: unsupported despite launch {}",
                    rec.launch_status.as_str()
                ));
                if matches!(
                    overall,
                    EvidenceStatus::Verified | EvidenceStatus::Experimental
                ) {
                    overall = EvidenceStatus::Partial;
                }
            }
            CapabilitySupport::Unknown => {
                gaps.push(format!("{dim}: unverified"));
                if overall == EvidenceStatus::Verified {
                    overall = EvidenceStatus::Partial;
                }
            }
            CapabilitySupport::Stale => {
                gaps.push(format!("{dim}: stale evidence"));
                if overall == EvidenceStatus::Verified {
                    overall = EvidenceStatus::Stale;
                }
            }
        }
    }

    AppPathEvaluation {
        path: rec.path,
        alternative_app_name: rec.alternative_app_name.clone(),
        overall_status: overall,
        launch_status: rec.launch_status,
        gpu_acceleration: gpu,
        plugins,
        low_latency_audio: audio,
        peripherals,
        matched_record_id: Some(rec.record_id.clone()),
        stale_reasons: Vec::new(),
        non_certifying_reasons: non_cert,
        capability_gaps: gaps,
    }
}

fn pick_best_app_path(paths: &[AppPathEvaluation]) -> (Option<AppExecutionPath>, EvidenceStatus) {
    let score = |status: EvidenceStatus| -> u8 {
        match status {
            EvidenceStatus::Verified => 5,
            EvidenceStatus::Partial => 4,
            EvidenceStatus::Experimental => 3,
            EvidenceStatus::Stale => 2,
            EvidenceStatus::Unknown => 1,
            EvidenceStatus::KnownIncompatible => 0,
        }
    };

    let mut best_usable: Option<&AppPathEvaluation> = None;
    for eval in paths {
        if matches!(
            eval.overall_status,
            EvidenceStatus::Verified | EvidenceStatus::Partial | EvidenceStatus::Experimental
        ) && best_usable.is_none_or(|cur| score(eval.overall_status) > score(cur.overall_status))
        {
            best_usable = Some(eval);
        }
    }
    if let Some(best) = best_usable {
        return (Some(best.path), best.overall_status);
    }
    if paths
        .iter()
        .any(|p| p.overall_status == EvidenceStatus::Stale)
    {
        return (None, EvidenceStatus::Stale);
    }
    if paths
        .iter()
        .any(|p| p.overall_status == EvidenceStatus::KnownIncompatible)
    {
        return (None, EvidenceStatus::KnownIncompatible);
    }
    (None, EvidenceStatus::Unknown)
}
