// SPDX-License-Identifier: Apache-2.0
//! Offline Hardware & Optional Application Inventory Collection (`#274`).
//!
//! Covers all 9 required hardware subsystems (`Cpu`, `Memory`, `Firmware`,
//! `StorageController`, `Graphics`, `Network`, `Bluetooth`, `Audio`, `Input`) plus optional
//! application versions while strictly stripping serial numbers, account names, hostnames,
//! private document paths, credentials, and planted secret markers (`pii_stripped == true`,
//! `network_calls == 0`, `disk_writes == 0`, `auto_uploads == 0`).

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::sha256;

use super::{
    COMPAT_DOCTOR_SCHEMA_VERSION, DoctorError, EvidenceEnvironmentKind, HardwareComponentKind,
    HardwareIdentifier, MAX_INVENTORY_APPS, MAX_INVENTORY_COMPONENTS, RuntimeSafetyCounters,
    contains_pii_or_private_path, count_planted_markers, normalize_id_token,
    normalize_version_token, sanitize_and_redact_text,
};

/// Raw hardware component snapshot collected from a host OS or live-boot probe before stripping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawHardwareComponent {
    pub kind: HardwareComponentKind,
    pub label: String,
    pub vendor_id: String,
    pub device_id: String,
    pub revision: String,
    pub subsystem_vendor_id: Option<String>,
    pub subsystem_device_id: Option<String>,
    pub firmware_version: String,
    pub driver_hint: Option<String>,
    pub features: Vec<String>,
    pub bus_path: Option<String>,
    /// Sensitive identifier — ALWAYS stripped during offline inventory normalization.
    pub serial_number: Option<String>,
    /// Optional raw vendor/probe note — ALWAYS scrubbed of PII, paths, and secret markers.
    pub raw_notes: Option<String>,
}

/// Raw optional application inventory entry before PII and path stripping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawAppEntry {
    pub app_id: String,
    pub display_name: String,
    pub version: String,
    pub needs_gpu_acceleration: bool,
    pub needs_plugins: bool,
    pub needs_low_latency_audio: bool,
    pub needs_peripherals: Vec<String>,
    /// Sensitive local install path — ALWAYS stripped.
    pub install_path: Option<String>,
    /// Sensitive user profile path — ALWAYS stripped.
    pub user_profile_path: Option<String>,
}

/// Raw machine inventory snapshot (Windows `dxdiag`/WMI, Linux `lspci`/`dmidecode`, or RusticOS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawMachineInventory {
    pub source_os: String,
    pub target_rusticos_build: String,
    pub environment: EvidenceEnvironmentKind,
    pub machine_model_family: String,
    /// Sensitive user account name — ALWAYS stripped.
    pub account_name: Option<String>,
    /// Sensitive machine hostname — ALWAYS stripped.
    pub hostname: Option<String>,
    /// Sensitive chassis/board serial number — ALWAYS stripped.
    pub machine_serial: Option<String>,
    /// Sensitive private document paths — ALWAYS stripped.
    pub private_document_paths: Vec<String>,
    pub components: Vec<RawHardwareComponent>,
    pub apps: Vec<RawAppEntry>,
}

/// Sanitized hardware component containing exact hardware IDs and zero PII/serials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedHardwareComponent {
    pub component_key: String,
    pub kind: HardwareComponentKind,
    pub label: String,
    pub identity: HardwareIdentifier,
    pub driver_hint: Option<String>,
    pub features: Vec<String>,
    pub bus_path: Option<String>,
}

/// Sanitized optional application inventory entry with zero private or user-profile paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedAppEntry {
    pub app_id: String,
    pub display_name: String,
    pub version: String,
    pub needs_gpu_acceleration: bool,
    pub needs_plugins: bool,
    pub needs_low_latency_audio: bool,
    pub needs_peripherals: Vec<String>,
}

/// Accounting of every stripped PII field and inline redaction performed during collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RedactionAudit {
    pub stripped_serial_count: usize,
    pub stripped_account_count: usize,
    pub stripped_hostname_count: usize,
    pub stripped_private_path_count: usize,
    pub stripped_raw_notes_count: usize,
    pub redacted_inline_tokens: usize,
    pub planted_markers_leaked: usize,
}

/// Versioned offline hardware & application inventory ready for deterministic local matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineHardwareInventory {
    pub schema_version: String,
    pub source_os: String,
    pub target_rusticos_build: String,
    pub environment: EvidenceEnvironmentKind,
    pub machine_model_family: String,
    pub components: Vec<SanitizedHardwareComponent>,
    pub apps: Vec<SanitizedAppEntry>,
    pub covered_subsystems: Vec<HardwareComponentKind>,
    pub missing_subsystems: Vec<HardwareComponentKind>,
    pub redaction_audit: RedactionAudit,
    pub safety: RuntimeSafetyCounters,
    pub inventory_sha256: [u8; 32],
}

impl OfflineHardwareInventory {
    /// Deterministic canonical text serialization of the sanitized inventory (contains zero PII).
    pub fn canonical_text(&self) -> String {
        let mut out = String::new();
        out.push_str("schema=");
        out.push_str(&self.schema_version);
        out.push_str("\nsource_os=");
        out.push_str(&self.source_os);
        out.push_str("\ntarget_rusticos_build=");
        out.push_str(&self.target_rusticos_build);
        out.push_str("\nenvironment=");
        out.push_str(self.environment.as_str());
        out.push_str("\nmodel_family=");
        out.push_str(&self.machine_model_family);
        out.push('\n');
        for comp in &self.components {
            out.push_str("component=");
            out.push_str(comp.kind.as_str());
            out.push('|');
            out.push_str(&comp.identity.canonical_key());
            out.push('|');
            out.push_str(&comp.label);
            if let Some(ref drv) = comp.driver_hint {
                out.push_str("|driver=");
                out.push_str(drv);
            }
            if let Some(ref bus) = comp.bus_path {
                out.push_str("|bus=");
                out.push_str(bus);
            }
            if !comp.features.is_empty() {
                out.push_str("|features=");
                out.push_str(&comp.features.join(","));
            }
            out.push('\n');
        }
        for app in &self.apps {
            out.push_str("app=");
            out.push_str(&app.app_id);
            out.push('|');
            out.push_str(&app.version);
            out.push('|');
            out.push_str(&app.display_name);
            out.push_str("|gpu=");
            out.push_str(if app.needs_gpu_acceleration { "1" } else { "0" });
            out.push_str("|plugins=");
            out.push_str(if app.needs_plugins { "1" } else { "0" });
            out.push_str("|low_latency_audio=");
            out.push_str(if app.needs_low_latency_audio {
                "1"
            } else {
                "0"
            });
            if !app.needs_peripherals.is_empty() {
                out.push_str("|peripherals=");
                out.push_str(&app.needs_peripherals.join(","));
            }
            out.push('\n');
        }
        out
    }
}

/// Collects and normalizes a [`RawMachineInventory`] offline, strictly stripping all serial
/// numbers, account names, hostnames, private document paths, and planted secret markers.
///
/// Guarantees: `pii_stripped == true`, `network_calls == 0`, `disk_writes == 0`,
/// `auto_uploads == 0`, `planted_markers_leaked == 0`.
pub fn collect_offline_inventory(
    raw: &RawMachineInventory,
    planted_markers: &[String],
) -> Result<OfflineHardwareInventory, DoctorError> {
    if raw.source_os.trim().is_empty() {
        return Err(DoctorError::EmptyRequiredField("source_os"));
    }
    if raw.target_rusticos_build.trim().is_empty() {
        return Err(DoctorError::EmptyRequiredField("target_rusticos_build"));
    }
    if raw.machine_model_family.trim().is_empty() {
        return Err(DoctorError::EmptyRequiredField("machine_model_family"));
    }
    if raw.components.is_empty() {
        return Err(DoctorError::EmptyRequiredField("components"));
    }
    if raw.components.len() > MAX_INVENTORY_COMPONENTS {
        return Err(DoctorError::LimitExceeded {
            field: "components",
            max: MAX_INVENTORY_COMPONENTS,
        });
    }
    if raw.apps.len() > MAX_INVENTORY_APPS {
        return Err(DoctorError::LimitExceeded {
            field: "apps",
            max: MAX_INVENTORY_APPS,
        });
    }

    let mut audit = RedactionAudit::default();
    let mut dynamic_markers: Vec<String> = planted_markers.to_vec();

    if let Some(ref acct) = raw.account_name
        && !acct.trim().is_empty()
    {
        audit.stripped_account_count += 1;
        dynamic_markers.push(acct.trim().to_string());
    }
    if let Some(ref host) = raw.hostname
        && !host.trim().is_empty()
    {
        audit.stripped_hostname_count += 1;
        dynamic_markers.push(host.trim().to_string());
    }
    if let Some(ref serial) = raw.machine_serial
        && !serial.trim().is_empty()
    {
        audit.stripped_serial_count += 1;
        dynamic_markers.push(serial.trim().to_string());
    }
    for path in &raw.private_document_paths {
        if !path.trim().is_empty() {
            audit.stripped_private_path_count += 1;
            dynamic_markers.push(path.trim().to_string());
        }
    }

    // Collect component serials first so even cross-field leaks inside labels/features are scrubbed.
    for comp in &raw.components {
        if let Some(ref s) = comp.serial_number
            && !s.trim().is_empty()
        {
            audit.stripped_serial_count += 1;
            dynamic_markers.push(s.trim().to_string());
        }
        if let Some(ref note) = comp.raw_notes
            && !note.trim().is_empty()
        {
            audit.stripped_raw_notes_count += 1;
        }
    }
    for app in &raw.apps {
        if let Some(ref p) = app.install_path
            && !p.trim().is_empty()
        {
            audit.stripped_private_path_count += 1;
            dynamic_markers.push(p.trim().to_string());
        }
        if let Some(ref p) = app.user_profile_path
            && !p.trim().is_empty()
        {
            audit.stripped_private_path_count += 1;
            dynamic_markers.push(p.trim().to_string());
        }
    }

    let (source_os, r0) = sanitize_and_redact_text(&raw.source_os, &dynamic_markers);
    let (target_rusticos_build, r1) =
        sanitize_and_redact_text(&raw.target_rusticos_build, &dynamic_markers);
    let (machine_model_family, r2) =
        sanitize_and_redact_text(&raw.machine_model_family, &dynamic_markers);
    audit.redacted_inline_tokens += r0 + r1 + r2;

    let norm_os_build = normalize_version_token(&target_rusticos_build);
    let mut components = Vec::with_capacity(raw.components.len());
    let mut covered_set = BTreeSet::new();

    for (idx, comp) in raw.components.iter().enumerate() {
        let mut identity = HardwareIdentifier::new(
            &comp.vendor_id,
            &comp.device_id,
            &comp.revision,
            &comp.firmware_version,
            &norm_os_build,
        );
        if let (Some(sv), Some(sd)) = (&comp.subsystem_vendor_id, &comp.subsystem_device_id) {
            identity = identity.with_subsystem(sv, sd);
        }
        identity.validate()?;

        let (label, rl) = sanitize_and_redact_text(&comp.label, &dynamic_markers);
        audit.redacted_inline_tokens += rl;
        if label.trim().is_empty() {
            return Err(DoctorError::EmptyRequiredField("component.label"));
        }

        let driver_hint = comp.driver_hint.as_deref().and_then(|d| {
            let (s, hits) = sanitize_and_redact_text(d, &dynamic_markers);
            audit.redacted_inline_tokens += hits;
            if s.is_empty() { None } else { Some(s) }
        });

        let bus_path = comp.bus_path.as_deref().and_then(|b| {
            let (s, hits) = sanitize_and_redact_text(b, &dynamic_markers);
            audit.redacted_inline_tokens += hits;
            if s.is_empty() { None } else { Some(s) }
        });

        let mut feature_set = BTreeSet::new();
        for feat in &comp.features {
            let (clean, hits) = sanitize_and_redact_text(feat, &dynamic_markers);
            audit.redacted_inline_tokens += hits;
            if !clean.is_empty() {
                feature_set.insert(clean);
            }
        }

        covered_set.insert(comp.kind);
        let mut component_key = String::new();
        component_key.push_str(comp.kind.as_str());
        component_key.push(':');
        component_key.push_str(&identity.vendor_id);
        component_key.push(':');
        component_key.push_str(&identity.device_id);
        component_key.push('@');
        component_key.push_str(&identity.revision);
        // Disambiguate identical dual-device entries deterministically without leaking serials.
        if components
            .iter()
            .any(|c: &SanitizedHardwareComponent| c.component_key == component_key)
        {
            component_key.push('#');
            component_key.push_str(&idx.to_string());
        }

        components.push(SanitizedHardwareComponent {
            component_key,
            kind: comp.kind,
            label,
            identity,
            driver_hint,
            features: feature_set.into_iter().collect(),
            bus_path,
        });
    }

    let mut apps = Vec::with_capacity(raw.apps.len());
    let mut seen_app_ids = BTreeSet::new();
    for app in &raw.apps {
        let norm_id = normalize_id_token(&app.app_id);
        if norm_id.is_empty() {
            return Err(DoctorError::EmptyRequiredField("app.app_id"));
        }
        if !seen_app_ids.insert(norm_id.clone()) {
            return Err(DoctorError::DuplicateEntry(norm_id));
        }
        let version = normalize_version_token(&app.version);
        if version.is_empty() {
            return Err(DoctorError::EmptyRequiredField("app.version"));
        }
        let (display_name, rd) = sanitize_and_redact_text(&app.display_name, &dynamic_markers);
        audit.redacted_inline_tokens += rd;
        if display_name.is_empty() {
            return Err(DoctorError::EmptyRequiredField("app.display_name"));
        }
        let mut peripherals = BTreeSet::new();
        for p in &app.needs_peripherals {
            let (clean, hits) = sanitize_and_redact_text(p, &dynamic_markers);
            audit.redacted_inline_tokens += hits;
            if !clean.is_empty() {
                peripherals.insert(clean);
            }
        }
        apps.push(SanitizedAppEntry {
            app_id: norm_id,
            display_name,
            version,
            needs_gpu_acceleration: app.needs_gpu_acceleration,
            needs_plugins: app.needs_plugins,
            needs_low_latency_audio: app.needs_low_latency_audio,
            needs_peripherals: peripherals.into_iter().collect(),
        });
    }

    let covered_subsystems: Vec<HardwareComponentKind> = covered_set.iter().copied().collect();
    let missing_subsystems: Vec<HardwareComponentKind> = HardwareComponentKind::ALL
        .iter()
        .copied()
        .filter(|k| !covered_set.contains(k))
        .collect();

    let mut inventory = OfflineHardwareInventory {
        schema_version: COMPAT_DOCTOR_SCHEMA_VERSION.to_string(),
        source_os,
        target_rusticos_build: norm_os_build,
        environment: raw.environment,
        machine_model_family,
        components,
        apps,
        covered_subsystems,
        missing_subsystems,
        redaction_audit: audit,
        safety: RuntimeSafetyCounters::offline_readonly_default(),
        inventory_sha256: [0u8; 32],
    };

    let canonical = inventory.canonical_text();
    let leaked_markers = count_planted_markers(&canonical, &dynamic_markers);
    inventory.redaction_audit.planted_markers_leaked = leaked_markers;
    if leaked_markers > 0 {
        return Err(DoctorError::SecretMarkerDetected {
            field: String::from("offline_inventory"),
        });
    }
    if contains_pii_or_private_path(&canonical) {
        return Err(DoctorError::PiiLeakDetected {
            field: String::from("offline_inventory"),
        });
    }

    inventory.inventory_sha256 = sha256(canonical.as_bytes());
    Ok(inventory)
}
