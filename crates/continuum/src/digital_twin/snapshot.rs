// SPDX-License-Identifier: Apache-2.0
//! Timestamped allowlisted host snapshots (`rustic-digital-twin-snapshot-v1`),
//! fail-closed sanitization (`SnapshotSanitizer`), local [`ExportPreview`], and
//! mandatory [`ResidualIdentificationRisk`] disclosures (`#339`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_agent::continuum_privacy::{
    ExclusionReason, contains_sensitive_marker, is_hard_excluded_path,
};

use super::{
    ComponentKind, DIGITAL_TWIN_SNAPSHOT_SCHEMA, DigitalTwinError, EvidenceSource,
    MAX_SANITIZED_FIELD_LEN, MAX_SNAPSHOT_ENTRIES, UncertaintyNote, is_valid_identifier,
    sanitize_canonical_line, sha256_hex,
};

const ALLOWLISTED_PREFIXES: &str =
    "sys.|gpu.|display.|net.profile|service.|pkg.|power.|locale.|audio.profile";
const CREDENTIAL_TOKENS: &str = "sk-|ghp_|gho_|github_pat_|glpat-|akia|bearer |basic |\
    password=|passwd=|passphrase=|api_key=|apikey=|secret=|token=|private_key|\
    begin private key|begin rsa private key|begin openssh private key|\
    ssh-rsa |ssh-ed25519 |.pem|.key|id_rsa|id_ed25519|authorization:|cookie:";
const HARDWARE_ID_TOKENS: &str = "serial=|serial:|sn=|sn:|uuid=|uuid:|mac=|mac:|\
    machine-id=|machine_id=|machine-id:|machine_id:|smbios=|smbios:|asset_tag=|\
    board_serial=|hostname=|bssid=|imei=";
const PERSONAL_PATH_MARKERS: &str =
    "/home/|/users/|c:\\users\\|c:/users/|/root/|~/|/var/mail/|/mnt/user/";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceClassEntry {
    pub pci_class_code: String,
    pub vendor_class: String,
    pub device_role: String,
    pub driver_bound: String,
    pub evidence_source: EvidenceSource,
    pub uncertainty: UncertaintyNote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareConstraintEntry {
    pub constraint_key: String,
    pub value: String,
    pub enforced_by: String,
    pub evidence_source: EvidenceSource,
    pub uncertainty: UncertaintyNote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverVersionEntry {
    pub driver_name: String,
    pub version: String,
    pub domain: String,
    pub evidence_source: EvidenceSource,
    pub uncertainty: UncertaintyNote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageGraphEntry {
    pub package_name: String,
    pub version: String,
    pub dependencies: Vec<String>,
    pub evidence_source: EvidenceSource,
    pub uncertainty: UncertaintyNote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowlistedSettingEntry {
    pub key: String,
    pub value: String,
    pub evidence_source: EvidenceSource,
    pub uncertainty: UncertaintyNote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceMeasurementEntry {
    pub metric: String,
    pub value: u64,
    pub unit: String,
    pub evidence_source: EvidenceSource,
    pub uncertainty: UncertaintyNote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceHealthEntry {
    pub service_name: String,
    pub status: String,
    pub restart_count: u64,
    pub last_error_code: Option<String>,
    pub evidence_source: EvidenceSource,
    pub uncertainty: UncertaintyNote,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RedactionReason {
    CredentialPattern,
    HardwareUniqueId,
    PersonalUserPath,
    VaultOrSecretPath,
    RawUserDocument,
    DiagnosticLogLine,
    UnallowlistedSettingKey,
}

impl RedactionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CredentialPattern => "credential_pattern",
            Self::HardwareUniqueId => "hardware_unique_id",
            Self::PersonalUserPath => "personal_user_path",
            Self::VaultOrSecretPath => "vault_or_secret_path",
            Self::RawUserDocument => "raw_user_document",
            Self::DiagnosticLogLine => "diagnostic_log_line",
            Self::UnallowlistedSettingKey => "unallowlisted_setting_key",
        }
    }
}

impl fmt::Display for RedactionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionRecord {
    pub field_path: String,
    pub reason: RedactionReason,
    pub substituted_with_synthetic: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidualIdentificationRisk {
    pub level: String,
    pub summary: String,
    pub contributing_factors: Vec<String>,
    pub mitigation_guidance: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawHostInput {
    pub snapshot_id: String,
    pub timestamp_unix_s: u64,
    pub build_id: String,
    pub device_classes: Vec<DeviceClassEntry>,
    pub firmware_constraints: Vec<FirmwareConstraintEntry>,
    pub driver_versions: Vec<DriverVersionEntry>,
    pub package_graph: Vec<PackageGraphEntry>,
    pub candidate_settings: Vec<AllowlistedSettingEntry>,
    pub resource_measurements: Vec<ResourceMeasurementEntry>,
    pub service_health: Vec<ServiceHealthEntry>,
    pub raw_diagnostic_logs: Vec<String>,
    pub raw_user_documents: Vec<(String, String)>,
    pub machine_identifiers: Vec<(String, String)>,
}

impl RawHostInput {
    pub fn new(snapshot_id: &str, timestamp_unix_s: u64, build_id: &str) -> Self {
        Self {
            snapshot_id: String::from(snapshot_id),
            timestamp_unix_s,
            build_id: String::from(build_id),
            device_classes: Vec::new(),
            firmware_constraints: Vec::new(),
            driver_versions: Vec::new(),
            package_graph: Vec::new(),
            candidate_settings: Vec::new(),
            resource_measurements: Vec::new(),
            service_health: Vec::new(),
            raw_diagnostic_logs: Vec::new(),
            raw_user_documents: Vec::new(),
            machine_identifiers: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigitalTwinSnapshot {
    pub schema: String,
    pub snapshot_id: String,
    pub timestamp_unix_s: u64,
    pub build_id: String,
    pub device_classes: Vec<DeviceClassEntry>,
    pub firmware_constraints: Vec<FirmwareConstraintEntry>,
    pub driver_versions: Vec<DriverVersionEntry>,
    pub package_graph: Vec<PackageGraphEntry>,
    pub allowlisted_settings: Vec<AllowlistedSettingEntry>,
    pub resource_measurements: Vec<ResourceMeasurementEntry>,
    pub service_health: Vec<ServiceHealthEntry>,
    pub synthetic_data_used: bool,
    pub redactions: Vec<RedactionRecord>,
    pub residual_identification_risk: ResidualIdentificationRisk,
    pub canonical_digest_hex: String,
}

fn push_line(out: &mut String, line: String) {
    out.push_str(&line);
    out.push('\n');
}

impl DigitalTwinSnapshot {
    /// Deterministic canonical serialization used for hashing and local export preview.
    pub fn to_canonical_text(&self) -> String {
        let r = &self.residual_identification_risk;
        let mut out = format!(
            "schema={}\nsnapshot_id={}\ntimestamp_unix_s={}\nbuild_id={}\nsynthetic_data_used={}\n\
             residual_risk.level={}\nresidual_risk.summary={}\nresidual_risk.mitigation={}\n",
            self.schema,
            self.snapshot_id,
            self.timestamp_unix_s,
            self.build_id,
            self.synthetic_data_used,
            r.level,
            sanitize_canonical_line(&r.summary),
            sanitize_canonical_line(&r.mitigation_guidance),
        );
        for f in &r.contributing_factors {
            push_line(&mut out, format!("residual_risk.factor={f}"));
        }
        for d in &self.device_classes {
            let u = sanitize_canonical_line(&d.uncertainty.detail);
            push_line(
                &mut out,
                format!(
                    "device_class={}|{}|{}|{}|src={}|host_unobs={}|unc={u}",
                    d.pci_class_code,
                    d.vendor_class,
                    d.device_role,
                    d.driver_bound,
                    d.evidence_source,
                    d.uncertainty.host_only_unobserved
                ),
            );
        }
        for fw in &self.firmware_constraints {
            let u = sanitize_canonical_line(&fw.uncertainty.detail);
            push_line(
                &mut out,
                format!(
                    "firmware_constraint={}|{}|{}|src={}|host_unobs={}|unc={u}",
                    fw.constraint_key,
                    fw.value,
                    fw.enforced_by,
                    fw.evidence_source,
                    fw.uncertainty.host_only_unobserved
                ),
            );
        }
        for dr in &self.driver_versions {
            let u = sanitize_canonical_line(&dr.uncertainty.detail);
            push_line(
                &mut out,
                format!(
                    "driver_version={}|{}|{}|src={}|unc={u}",
                    dr.driver_name, dr.version, dr.domain, dr.evidence_source
                ),
            );
        }
        for pkg in &self.package_graph {
            let u = sanitize_canonical_line(&pkg.uncertainty.detail);
            push_line(
                &mut out,
                format!(
                    "package={}|{}|deps=[{}]|src={}|unc={u}",
                    pkg.package_name,
                    pkg.version,
                    pkg.dependencies.join(","),
                    pkg.evidence_source
                ),
            );
        }
        for st in &self.allowlisted_settings {
            let u = sanitize_canonical_line(&st.uncertainty.detail);
            push_line(
                &mut out,
                format!(
                    "setting={}={}|src={}|unc={u}",
                    st.key, st.value, st.evidence_source
                ),
            );
        }
        for rm in &self.resource_measurements {
            let u = sanitize_canonical_line(&rm.uncertainty.detail);
            push_line(
                &mut out,
                format!(
                    "resource={}={}{}|src={}|unc={u}",
                    rm.metric, rm.value, rm.unit, rm.evidence_source
                ),
            );
        }
        for svc in &self.service_health {
            let (err_c, u) = (
                svc.last_error_code.as_deref().unwrap_or("none"),
                sanitize_canonical_line(&svc.uncertainty.detail),
            );
            push_line(
                &mut out,
                format!(
                    "service_health={}|{}|restarts={}|err={err_c}|src={}|unc={u}",
                    svc.service_name, svc.status, svc.restart_count, svc.evidence_source
                ),
            );
        }
        push_line(
            &mut out,
            format!("redactions_applied={}", self.redactions.len()),
        );
        for rec in &self.redactions {
            push_line(
                &mut out,
                format!(
                    "redaction={}|reason={}|synthetic={}",
                    rec.field_path, rec.reason, rec.substituted_with_synthetic
                ),
            );
        }
        out
    }

    pub fn recompute_digest(&mut self) {
        self.canonical_digest_hex = sha256_hex(self.to_canonical_text().as_bytes());
    }

    pub fn component_fingerprint(&self) -> BTreeMap<(ComponentKind, String), String> {
        let mut m = BTreeMap::new();
        for dr in &self.driver_versions {
            m.insert(
                (ComponentKind::DriverVersion, dr.driver_name.clone()),
                dr.version.clone(),
            );
        }
        for fw in &self.firmware_constraints {
            m.insert(
                (ComponentKind::FirmwareConstraint, fw.constraint_key.clone()),
                fw.value.clone(),
            );
        }
        for pkg in &self.package_graph {
            m.insert(
                (ComponentKind::PackageVersion, pkg.package_name.clone()),
                pkg.version.clone(),
            );
        }
        for dev in &self.device_classes {
            m.insert(
                (ComponentKind::DeviceClass, dev.device_role.clone()),
                format!("{}:{}", dev.pci_class_code, dev.vendor_class),
            );
        }
        for st in &self.allowlisted_settings {
            m.insert(
                (ComponentKind::AllowlistedSetting, st.key.clone()),
                st.value.clone(),
            );
        }
        for svc in &self.service_health {
            m.insert(
                (ComponentKind::ServiceHealth, svc.service_name.clone()),
                format!("{}:{}", svc.status, svc.restart_count),
            );
        }
        m
    }

    pub fn build_export_preview(&self) -> ExportPreview {
        let secs = "build_id|device_classes|firmware_constraints|driver_versions|package_graph|\
            allowlisted_settings|resource_measurements|service_health|residual_identification_risk";
        ExportPreview {
            schema: self.schema.clone(),
            snapshot_id: self.snapshot_id.clone(),
            sanitized_payload_preview: self.to_canonical_text(),
            included_sections: secs.split('|').map(String::from).collect(),
            omitted_and_redacted_count: self.redactions.len(),
            redaction_records: self.redactions.clone(),
            synthetic_data_used: self.synthetic_data_used,
            residual_identification_risk: self.residual_identification_risk.clone(),
            snapshot_digest_hex: self.canonical_digest_hex.clone(),
            requires_local_review_before_export: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportPreview {
    pub schema: String,
    pub snapshot_id: String,
    pub sanitized_payload_preview: String,
    pub included_sections: Vec<String>,
    pub omitted_and_redacted_count: usize,
    pub redaction_records: Vec<RedactionRecord>,
    pub synthetic_data_used: bool,
    pub residual_identification_risk: ResidualIdentificationRisk,
    pub snapshot_digest_hex: String,
    pub requires_local_review_before_export: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSanitizer {
    pub substitute_synthetic_fixtures: bool,
}

impl Default for SnapshotSanitizer {
    fn default() -> Self {
        Self::strict()
    }
}

struct CleanCtx<'a> {
    substitute: bool,
    redactions: &'a mut Vec<RedactionRecord>,
    synthetic_used: bool,
}

impl CleanCtx<'_> {
    fn clean(&mut self, path: String, raw: &str, placeholder: &str) -> String {
        if let Some(reason) = detect_sensitive_reason(raw) {
            self.synthetic_used |= self.substitute;
            self.redactions.push(RedactionRecord {
                field_path: path,
                reason,
                substituted_with_synthetic: self.substitute,
            });
            return String::from(if self.substitute {
                placeholder
            } else {
                "[REDACTED]"
            });
        }
        let cleaned = sanitize_canonical_line(raw.trim());
        if cleaned.len() > MAX_SANITIZED_FIELD_LEN {
            cleaned.chars().take(MAX_SANITIZED_FIELD_LEN).collect()
        } else {
            cleaned
        }
    }

    fn note(&mut self, path: String, note: &UncertaintyNote) -> UncertaintyNote {
        let prev = self.synthetic_used;
        self.synthetic_used = note.synthetic_substituted;
        let detail = self.clean(path, &note.detail, "Sanitized synthetic placeholder.");
        let sub = self.synthetic_used;
        self.synthetic_used = prev || sub;
        UncertaintyNote {
            detail,
            host_only_unobserved: note.host_only_unobserved,
            synthetic_substituted: sub,
        }
    }
}

impl SnapshotSanitizer {
    pub const fn strict() -> Self {
        Self {
            substitute_synthetic_fixtures: true,
        }
    }

    /// Converts raw host inputs into a strictly allowlisted [`DigitalTwinSnapshot`].
    pub fn sanitize(&self, input: &RawHostInput) -> Result<DigitalTwinSnapshot, DigitalTwinError> {
        if !is_valid_identifier(&input.snapshot_id) {
            return Err(DigitalTwinError::InvalidSnapshotId);
        }
        if input.build_id.trim().is_empty() {
            return Err(DigitalTwinError::EmptyBuildId);
        }
        for (section, len) in [
            ("device_classes", input.device_classes.len()),
            ("firmware_constraints", input.firmware_constraints.len()),
            ("driver_versions", input.driver_versions.len()),
            ("package_graph", input.package_graph.len()),
            ("candidate_settings", input.candidate_settings.len()),
            ("resource_measurements", input.resource_measurements.len()),
            ("service_health", input.service_health.len()),
        ] {
            if len > MAX_SNAPSHOT_ENTRIES {
                return Err(DigitalTwinError::EntryLimitExceeded {
                    section,
                    limit: MAX_SNAPSHOT_ENTRIES,
                });
            }
        }

        let mut redactions = Vec::new();
        let mut synthetic_data_used = false;
        let sub_flag = self.substitute_synthetic_fixtures;
        for (label, count, reason, sub) in [
            (
                "raw_diagnostic_logs",
                input.raw_diagnostic_logs.len(),
                RedactionReason::DiagnosticLogLine,
                false,
            ),
            (
                "raw_user_documents",
                input.raw_user_documents.len(),
                RedactionReason::RawUserDocument,
                sub_flag,
            ),
            (
                "machine_identifiers",
                input.machine_identifiers.len(),
                RedactionReason::HardwareUniqueId,
                sub_flag,
            ),
        ] {
            for idx in 0..count {
                synthetic_data_used |= sub;
                redactions.push(RedactionRecord {
                    field_path: format!("{label}[{idx}]"),
                    reason,
                    substituted_with_synthetic: sub,
                });
            }
        }

        let mut c = CleanCtx {
            substitute: sub_flag,
            redactions: &mut redactions,
            synthetic_used: synthetic_data_used,
        };
        let build_id = c.clean(
            String::from("build_id"),
            &input.build_id,
            "[SYNTHETIC_BUILD_ID]",
        );
        let mut device_classes = Vec::with_capacity(input.device_classes.len());
        for (i, d) in input.device_classes.iter().enumerate() {
            let prev = c.synthetic_used;
            c.synthetic_used = d.uncertainty.synthetic_substituted;
            let entry = DeviceClassEntry {
                pci_class_code: c.clean(format!("dev[{i}].pci"), &d.pci_class_code, "0x000000"),
                vendor_class: c.clean(
                    format!("dev[{i}].vendor"),
                    &d.vendor_class,
                    "generic:device-class",
                ),
                device_role: c.clean(format!("dev[{i}].role"), &d.device_role, "generic_role"),
                driver_bound: c.clean(format!("dev[{i}].drv"), &d.driver_bound, "generic-drv"),
                uncertainty: c.note(format!("dev[{i}].unc"), &d.uncertainty),
                evidence_source: if c.synthetic_used {
                    EvidenceSource::SyntheticSubstitution
                } else {
                    d.evidence_source
                },
            };
            c.synthetic_used |= prev;
            device_classes.push(entry);
        }
        let mut firmware_constraints = Vec::with_capacity(input.firmware_constraints.len());
        for (i, fw) in input.firmware_constraints.iter().enumerate() {
            let prev = c.synthetic_used;
            c.synthetic_used = fw.uncertainty.synthetic_substituted;
            let entry = FirmwareConstraintEntry {
                constraint_key: c.clean(
                    format!("fw[{i}].key"),
                    &fw.constraint_key,
                    "fw.synthetic_constraint",
                ),
                value: c.clean(format!("fw[{i}].val"), &fw.value, "[SYNTHETIC_FW_VALUE]"),
                enforced_by: c.clean(format!("fw[{i}].by"), &fw.enforced_by, "firmware"),
                uncertainty: c.note(format!("fw[{i}].unc"), &fw.uncertainty),
                evidence_source: if c.synthetic_used {
                    EvidenceSource::SyntheticSubstitution
                } else {
                    fw.evidence_source
                },
            };
            c.synthetic_used |= prev;
            firmware_constraints.push(entry);
        }
        let driver_versions: Vec<_> = input
            .driver_versions
            .iter()
            .enumerate()
            .map(|(i, dr)| DriverVersionEntry {
                driver_name: c.clean(format!("drv[{i}].name"), &dr.driver_name, "generic-driver"),
                version: c.clean(format!("drv[{i}].ver"), &dr.version, "0.0.0-synthetic"),
                domain: c.clean(format!("drv[{i}].dom"), &dr.domain, "ring3-driver"),
                evidence_source: dr.evidence_source,
                uncertainty: c.note(format!("drv[{i}].unc"), &dr.uncertainty),
            })
            .collect();
        let package_graph: Vec<_> = input
            .package_graph
            .iter()
            .enumerate()
            .map(|(i, pkg)| PackageGraphEntry {
                package_name: c.clean(format!("pkg[{i}].name"), &pkg.package_name, "synthetic-pkg"),
                version: c.clean(format!("pkg[{i}].ver"), &pkg.version, "0.0.0"),
                dependencies: pkg
                    .dependencies
                    .iter()
                    .enumerate()
                    .map(|(j, dep)| c.clean(format!("pkg[{i}].dep[{j}]"), dep, "synthetic-dep"))
                    .collect(),
                evidence_source: pkg.evidence_source,
                uncertainty: c.note(format!("pkg[{i}].unc"), &pkg.uncertainty),
            })
            .collect();

        let mut allowlisted_settings = Vec::new();
        for (i, st) in input.candidate_settings.iter().enumerate() {
            if !is_allowlisted_setting_key(&st.key) {
                c.redactions.push(RedactionRecord {
                    field_path: format!("candidate_settings[{i}]"),
                    reason: RedactionReason::UnallowlistedSettingKey,
                    substituted_with_synthetic: false,
                });
                continue;
            }
            if let Some(reason) = detect_sensitive_reason(&st.key) {
                c.redactions.push(RedactionRecord {
                    field_path: format!("candidate_settings[{i}].key"),
                    reason,
                    substituted_with_synthetic: false,
                });
                continue;
            }
            let prev = c.synthetic_used;
            c.synthetic_used = st.uncertainty.synthetic_substituted;
            let value = c.clean(
                format!("setting[{}]", st.key),
                &st.value,
                "[SYNTHETIC_SETTING]",
            );
            let uncertainty = c.note(format!("setting[{}].unc", st.key), &st.uncertainty);
            let evidence_source = if c.synthetic_used {
                EvidenceSource::SyntheticSubstitution
            } else {
                st.evidence_source
            };
            c.synthetic_used |= prev;
            allowlisted_settings.push(AllowlistedSettingEntry {
                key: st.key.clone(),
                value,
                evidence_source,
                uncertainty,
            });
        }
        let resource_measurements: Vec<_> = input
            .resource_measurements
            .iter()
            .enumerate()
            .map(|(i, rm)| ResourceMeasurementEntry {
                metric: c.clean(format!("res[{i}].metric"), &rm.metric, "synthetic_metric"),
                value: rm.value,
                unit: c.clean(format!("res[{i}].unit"), &rm.unit, "units"),
                evidence_source: rm.evidence_source,
                uncertainty: c.note(format!("res[{i}].unc"), &rm.uncertainty),
            })
            .collect();
        let service_health: Vec<_> = input
            .service_health
            .iter()
            .enumerate()
            .map(|(i, svc)| ServiceHealthEntry {
                service_name: c.clean(format!("svc[{i}].name"), &svc.service_name, "synthetic-svc"),
                status: c.clean(format!("svc[{i}].status"), &svc.status, "unknown"),
                restart_count: svc.restart_count,
                last_error_code: svc
                    .last_error_code
                    .as_ref()
                    .map(|e| c.clean(format!("svc[{i}].err"), e, "[SYNTHETIC_ERR]")),
                evidence_source: svc.evidence_source,
                uncertainty: c.note(format!("svc[{i}].unc"), &svc.uncertainty),
            })
            .collect();

        let synth_final = c.synthetic_used;
        let residual_identification_risk = compute_residual_risk(
            device_classes.len(),
            firmware_constraints.len(),
            package_graph.len(),
            driver_versions.len(),
        );
        let mut snap = DigitalTwinSnapshot {
            schema: String::from(DIGITAL_TWIN_SNAPSHOT_SCHEMA),
            snapshot_id: input.snapshot_id.clone(),
            timestamp_unix_s: input.timestamp_unix_s,
            build_id,
            device_classes,
            firmware_constraints,
            driver_versions,
            package_graph,
            allowlisted_settings,
            resource_measurements,
            service_health,
            synthetic_data_used: synth_final,
            redactions,
            residual_identification_risk,
            canonical_digest_hex: String::new(),
        };
        snap.recompute_digest();
        Ok(snap)
    }
}

pub fn is_allowlisted_setting_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    ALLOWLISTED_PREFIXES
        .split('|')
        .any(|p| lower.starts_with(p))
}

pub fn detect_sensitive_reason(raw: &str) -> Option<RedactionReason> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('/')
        && let Some(r) = is_hard_excluded_path(&lower)
        && !matches!(r, ExclusionReason::InvalidPath)
    {
        return Some(RedactionReason::VaultOrSecretPath);
    }
    if lower.contains("/vault") || lower.contains("/etc/shadow") || lower.contains("/etc/keyring") {
        return Some(RedactionReason::VaultOrSecretPath);
    }
    if contains_sensitive_marker(trimmed, &[])
        || CREDENTIAL_TOKENS.split('|').any(|t| lower.contains(t))
    {
        return Some(RedactionReason::CredentialPattern);
    }
    if PERSONAL_PATH_MARKERS.split('|').any(|m| lower.contains(m)) {
        return Some(RedactionReason::PersonalUserPath);
    }
    if HARDWARE_ID_TOKENS.split('|').any(|t| lower.contains(t))
        || contains_mac(&lower)
        || contains_uuid(&lower)
        || contains_hex_machine_id(&lower)
    {
        return Some(RedactionReason::HardwareUniqueId);
    }
    None
}

fn contains_mac(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 17
        && (0..=b.len() - 17).any(|i| {
            let sep = b[i + 2];
            (sep == b':' || sep == b'-')
                && [0, 1, 3, 4, 6, 7, 9, 10, 12, 13, 15, 16]
                    .into_iter()
                    .all(|o| b[i + o].is_ascii_hexdigit())
                && [2, 5, 8, 11, 14].into_iter().all(|o| b[i + o] == sep)
        })
}

fn contains_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 36
        && (0..=b.len() - 36).any(|i| {
            let sl = &b[i..i + 36];
            sl[8] == b'-'
                && sl[13] == b'-'
                && sl[18] == b'-'
                && sl[23] == b'-'
                && sl
                    .iter()
                    .enumerate()
                    .all(|(k, &c)| matches!(k, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
        })
}

fn contains_hex_machine_id(s: &str) -> bool {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == ':'))
        .any(|t| {
            !t.starts_with("sha256:") && t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

fn compute_residual_risk(
    dev: usize,
    fw: usize,
    pkg: usize,
    drv: usize,
) -> ResidualIdentificationRisk {
    let factors = [
        (dev, "device_class_tuple"),
        (fw, "firmware_constraint_profile"),
        (pkg, "installed_package_graph"),
        (drv, "driver_version_set"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, l)| format!("{l}({n})"))
    .collect();
    let score = dev + fw + pkg + drv;
    let level = if score >= 12 {
        "elevated"
    } else if score >= 5 {
        "moderate"
    } else {
        "low"
    };
    ResidualIdentificationRisk {
        level: String::from(level),
        summary: String::from(
            "Direct PII, credentials, serials, MACs, SMBIOS UUIDs, personal paths, /vault paths, \
             raw logs, and user documents are stripped; however, rare combinations of hardware \
             device classes, firmware constraints, driver versions, and installed package sets \
             can still partially fingerprint an uncommon machine configuration.",
        ),
        contributing_factors: factors,
        mitigation_guidance: String::from(
            "Inspect ExportPreview locally before sharing externally; prune non-essential \
             packages or share only minimal clean-fixture diffs if configuration uniqueness is sensitive.",
        ),
    }
}

pub fn audit_leaked_markers(serialized: &str, planted_markers: &[&str]) -> usize {
    let lower = serialized.to_ascii_lowercase();
    planted_markers
        .iter()
        .filter(|m| !m.is_empty() && lower.contains(&m.to_ascii_lowercase()))
        .count()
}
