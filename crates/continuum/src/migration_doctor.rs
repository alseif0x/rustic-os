// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Compatibility Doctor (`#274`) & Community Intelligence Signed
//! Declarative Hardware-Fix Recipes (`#275`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition):
//! - **0% AI & 100% offline-capable:** Zero LLM/AI dependencies, zero network calls
//!   (`network_calls == 0`), zero automatic uploads (`auto_uploads == 0`), zero disk writes
//!   during inspection (`disk_writes == 0`), and zero `RusticFS` on-disk layout changes.
//! - **Strict PII & secret stripping:** Offline hardware/app inventories and local community
//!   submission previews deterministically strip serial numbers, account names, hostnames,
//!   credentials, raw logs, private document paths, and planted secret markers
//!   (`pii_stripped == true`, `planted_markers_leaked == 0`).
//! - **Honest exact evidence matching:** Matches strictly on
//!   `(vendor_id, device_id, revision, firmware_version, os_build)` (plus subsystem IDs when
//!   specified). Changing firmware, app version, or RusticOS build marks prior evidence `Stale`.
//!   Similar models or VM/emulated results NEVER certify physical hardware
//!   (`vm_cannot_certify_physical == true`).
//! - **Zero executable scripts & explicit per-submission consent:** Community hardware fixes
//!   carry ONLY allowlisted bounded declarative operations, Ed25519 signatures via
//!   `rustic_crypto`, separated publisher vs. independent verifier provenance, mandatory
//!   per-submission human consent (`consent_required == true`), zero automatic installation,
//!   and isolated reproduction with health-check rollback.

pub mod inventory;
mod live_boot;
pub mod matcher;
mod recipe_sandbox;
pub mod recipes;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_agent::redact_continuum_text;

pub use inventory::{
    OfflineHardwareInventory, RawAppEntry, RawHardwareComponent, RawMachineInventory,
    RedactionAudit, SanitizedAppEntry, SanitizedHardwareComponent, collect_offline_inventory,
};
pub use matcher::{
    AppCompatibilityRow, AppEvidenceRecord, AppExecutionPath, AppPathEvaluation, CapabilitySupport,
    ChecklistPriority, CompatibilityReport, ComponentMatchResult, EvidenceStatus,
    HardwareEvidenceRecord, LiveBootChecklistItem, LiveBootComparisonDiff,
    LiveBootComparisonReport, LiveBootObservation, LiveBootObservedOutcome, NonCertifyingReason,
    ObservationTargetKind, OfflineEvidenceManifest, PredictionAccuracyKind, RedactedDoctorExport,
    StaleReason, StatusSummaryCounts, UnknownCoverage, compare_live_boot_observations,
    evaluate_compatibility, export_redacted_report,
};
pub use recipes::{
    DeclarativeFixOperation, DeclarativeRollbackStep, EnvironmentAttribution, HardwareFixRecipe,
    IndependentVerificationRecord, IsolatedHardwareFixture, IsolationTrialOutcome,
    OfflineRecipeBundle, PciResetMethod, PerSubmissionConsent, RawCommunitySubmissionDraft,
    RawDeclarativeOperation, RecipeAttachment, RecipeCheckSpec, RecipeEligibility,
    RecipeLifecycleState, RecipeNegativeTest, RecipePrerequisite, RecipeProvenance,
    SanitizedSubmissionPreview, build_offline_submission_bundle, canonical_recipe_payload,
    evaluate_recipe_eligibility, parse_raw_declarative_operation, preview_sanitized_submission,
    record_independent_verification, reproduce_recipe_in_isolation, sign_independent_verification,
    sign_recipe, transition_recipe_lifecycle, validate_attachment_declarative_only,
    validate_recipe, verify_independent_verification, verify_recipe_signature,
};

/// Stable versioned schema identifier for `#274` Compatibility Doctor inventories & reports.
pub const COMPAT_DOCTOR_SCHEMA_VERSION: &str = "continuum-compat-doctor-v1";

/// Stable versioned schema identifier for `#275` Community Intelligence hardware-fix recipes.
pub const COMMUNITY_RECIPE_SCHEMA_VERSION: &str = "continuum-community-recipe-v1";

/// Minimum `ADR-0007` human confirmation hold time (ms) before deliberate submission consent.
pub const CONSENT_ARMING_DELAY_MS: u64 = 800;

/// Maximum hardware components permitted per [`OfflineHardwareInventory`].
pub const MAX_INVENTORY_COMPONENTS: usize = 128;

/// Maximum application entries permitted per [`OfflineHardwareInventory`].
pub const MAX_INVENTORY_APPS: usize = 128;

/// Maximum declarative operations permitted in one [`HardwareFixRecipe`].
pub const MAX_RECIPE_OPERATIONS: usize = 32;

/// Maximum prerequisites permitted in one [`HardwareFixRecipe`].
pub const MAX_RECIPE_PREREQUISITES: usize = 32;

/// Maximum expected checks or negative tests permitted in one [`HardwareFixRecipe`].
pub const MAX_RECIPE_TESTS: usize = 32;

/// Maximum independent verification records attached to one [`HardwareFixRecipe`].
pub const MAX_RECIPE_VERIFICATIONS: usize = 64;

/// Maximum byte size allowed for a single non-executable text attachment.
pub const MAX_ATTACHMENT_BYTES: usize = 16_384;

/// Hardware subsystem category tracked by Compatibility Doctor (`#274`) and Fix Recipes (`#275`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardwareComponentKind {
    Cpu,
    Memory,
    Firmware,
    StorageController,
    Graphics,
    Network,
    Bluetooth,
    Audio,
    Input,
}

impl HardwareComponentKind {
    /// Complete ordered list of all 9 hardware subsystems required by `#274`.
    pub const ALL: [Self; 9] = [
        Self::Cpu,
        Self::Memory,
        Self::Firmware,
        Self::StorageController,
        Self::Graphics,
        Self::Network,
        Self::Bluetooth,
        Self::Audio,
        Self::Input,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Firmware => "firmware",
            Self::StorageController => "storage_controller",
            Self::Graphics => "graphics",
            Self::Network => "network",
            Self::Bluetooth => "bluetooth",
            Self::Audio => "audio",
            Self::Input => "input",
        }
    }

    /// Returns `true` for subsystems whose failure blocks boot or core desktop usability.
    pub const fn is_boot_critical(self) -> bool {
        matches!(
            self,
            Self::Cpu
                | Self::Memory
                | Self::Firmware
                | Self::StorageController
                | Self::Graphics
                | Self::Input
        )
    }
}

/// Execution environment where hardware inventory or test evidence was gathered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceEnvironmentKind {
    PhysicalHardware,
    VirtualMachine,
    Emulated,
}

impl EvidenceEnvironmentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PhysicalHardware => "physical_hardware",
            Self::VirtualMachine => "virtual_machine",
            Self::Emulated => "emulated",
        }
    }

    /// Returns `true` strictly for physical bare-metal hardware.
    pub const fn is_physical(self) -> bool {
        matches!(self, Self::PhysicalHardware)
    }

    /// Enforces `vm_cannot_certify_physical == true`: a VM or emulated evidence record
    /// can NEVER certify a physical bare-metal machine.
    pub const fn can_certify_target(self, target: Self) -> bool {
        match target {
            Self::PhysicalHardware => matches!(self, Self::PhysicalHardware),
            Self::VirtualMachine => matches!(self, Self::VirtualMachine),
            Self::Emulated => matches!(self, Self::Emulated),
        }
    }
}

/// Exact hardware identity tuple enforced by `#274` evidence matching and `#275` fix recipes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardwareIdentifier {
    pub vendor_id: String,
    pub device_id: String,
    pub revision: String,
    pub subsystem_vendor_id: Option<String>,
    pub subsystem_device_id: Option<String>,
    pub firmware_version: String,
    pub os_build: String,
}

impl HardwareIdentifier {
    /// Constructs a normalized [`HardwareIdentifier`] without subsystem IDs.
    pub fn new(
        vendor_id: impl Into<String>,
        device_id: impl Into<String>,
        revision: impl Into<String>,
        firmware_version: impl Into<String>,
        os_build: impl Into<String>,
    ) -> Self {
        Self {
            vendor_id: normalize_id_token(&vendor_id.into()),
            device_id: normalize_id_token(&device_id.into()),
            revision: normalize_id_token(&revision.into()),
            subsystem_vendor_id: None,
            subsystem_device_id: None,
            firmware_version: normalize_version_token(&firmware_version.into()),
            os_build: normalize_version_token(&os_build.into()),
        }
    }

    /// Attaches normalized PCI/USB subsystem vendor and device identifiers.
    pub fn with_subsystem(
        mut self,
        subsystem_vendor_id: impl Into<String>,
        subsystem_device_id: impl Into<String>,
    ) -> Self {
        let sv = normalize_id_token(&subsystem_vendor_id.into());
        let sd = normalize_id_token(&subsystem_device_id.into());
        self.subsystem_vendor_id = if sv.is_empty() { None } else { Some(sv) };
        self.subsystem_device_id = if sd.is_empty() { None } else { Some(sd) };
        self
    }

    /// Returns a canonical normalized copy.
    pub fn normalized(&self) -> Self {
        Self {
            vendor_id: normalize_id_token(&self.vendor_id),
            device_id: normalize_id_token(&self.device_id),
            revision: normalize_id_token(&self.revision),
            subsystem_vendor_id: self
                .subsystem_vendor_id
                .as_deref()
                .map(normalize_id_token)
                .filter(|s| !s.is_empty()),
            subsystem_device_id: self
                .subsystem_device_id
                .as_deref()
                .map(normalize_id_token)
                .filter(|s| !s.is_empty()),
            firmware_version: normalize_version_token(&self.firmware_version),
            os_build: normalize_version_token(&self.os_build),
        }
    }

    /// Validates required non-empty identifier fields.
    pub fn validate(&self) -> Result<(), DoctorError> {
        if self.vendor_id.trim().is_empty() {
            return Err(DoctorError::EmptyRequiredField("vendor_id"));
        }
        if self.device_id.trim().is_empty() {
            return Err(DoctorError::EmptyRequiredField("device_id"));
        }
        if self.revision.trim().is_empty() {
            return Err(DoctorError::EmptyRequiredField("revision"));
        }
        if self.firmware_version.trim().is_empty() {
            return Err(DoctorError::EmptyRequiredField("firmware_version"));
        }
        if self.os_build.trim().is_empty() {
            return Err(DoctorError::EmptyRequiredField("os_build"));
        }
        Ok(())
    }

    /// Returns `true` when silicon/board IDs `(vendor_id, device_id, revision, subsystem)` match
    /// `observed`. If `self` specifies subsystem IDs, `observed` MUST match them exactly.
    pub fn hardware_silicon_matches(&self, observed: &Self) -> bool {
        let a = self.normalized();
        let b = observed.normalized();
        if a.vendor_id != b.vendor_id || a.device_id != b.device_id || a.revision != b.revision {
            return false;
        }
        if let Some(ref sv) = a.subsystem_vendor_id
            && b.subsystem_vendor_id.as_deref() != Some(sv.as_str())
        {
            return false;
        }
        if let Some(ref sd) = a.subsystem_device_id
            && b.subsystem_device_id.as_deref() != Some(sd.as_str())
        {
            return false;
        }
        true
    }

    /// Returns `true` only when every exact hardware, firmware, and OS build field matches.
    pub fn exact_evidence_matches(&self, observed: &Self) -> bool {
        let a = self.normalized();
        let b = observed.normalized();
        a.hardware_silicon_matches(&b)
            && a.firmware_version == b.firmware_version
            && a.os_build == b.os_build
    }

    /// Returns `true` when `self` and `observed` share the same vendor (near/similar model)
    /// without matching exact silicon/revision/subsystem IDs.
    pub fn is_near_model_of(&self, observed: &Self) -> bool {
        let a = self.normalized();
        let b = observed.normalized();
        a.vendor_id == b.vendor_id && !a.hardware_silicon_matches(&b)
    }

    /// Stable human- and machine-readable tuple key.
    pub fn canonical_key(&self) -> String {
        let n = self.normalized();
        let mut out = String::new();
        out.push_str(&n.vendor_id);
        out.push(':');
        out.push_str(&n.device_id);
        out.push('@');
        out.push_str(&n.revision);
        if let (Some(sv), Some(sd)) = (&n.subsystem_vendor_id, &n.subsystem_device_id) {
            out.push('[');
            out.push_str(sv);
            out.push(':');
            out.push_str(sd);
            out.push(']');
        }
        out.push_str("#fw=");
        out.push_str(&n.firmware_version);
        out.push_str("#os=");
        out.push_str(&n.os_build);
        out
    }
}

/// Explicit Clean Edition, privacy, offline, and consent invariant counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeSafetyCounters {
    pub pii_stripped: bool,
    pub network_calls: u32,
    pub disk_writes: u32,
    pub auto_uploads: u32,
    pub ai_enabled: bool,
    pub offline_capable: bool,
    pub vm_cannot_certify_physical: bool,
    pub consent_required: bool,
}

impl RuntimeSafetyCounters {
    /// Default strict read-only offline safety profile.
    pub const fn offline_readonly_default() -> Self {
        Self {
            pii_stripped: true,
            network_calls: 0,
            disk_writes: 0,
            auto_uploads: 0,
            ai_enabled: false,
            offline_capable: true,
            vm_cannot_certify_physical: true,
            consent_required: true,
        }
    }
}

/// Fail-closed errors returned by Compatibility Doctor (`#274`) and Community Recipes (`#275`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DoctorError {
    InvalidSchemaVersion(String),
    EmptyRequiredField(&'static str),
    InvalidIdentifier {
        field: &'static str,
        detail: String,
    },
    LimitExceeded {
        field: &'static str,
        max: usize,
    },
    PiiLeakDetected {
        field: String,
    },
    SecretMarkerDetected {
        field: String,
    },
    ExecutableAttachmentRejected {
        detail: String,
    },
    DisallowedOperation {
        detail: String,
    },
    InvalidSignature {
        signer: String,
    },
    UnknownSignerKey {
        signer: String,
    },
    SelfVerificationForbidden {
        publisher_id: String,
    },
    InvalidLifecycleTransition {
        from: &'static str,
        to: &'static str,
        reason: String,
    },
    ConsentRequired,
    AutoInstallForbidden,
    RecipeNotEligible {
        recipe_id: String,
        reason: String,
    },
    RollbackPreconditionFailed {
        recipe_id: String,
        detail: String,
    },
    DuplicateEntry(String),
}

impl DoctorError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidSchemaVersion(_) => "doctor_invalid_schema_version",
            Self::EmptyRequiredField(_) => "doctor_empty_required_field",
            Self::InvalidIdentifier { .. } => "doctor_invalid_identifier",
            Self::LimitExceeded { .. } => "doctor_limit_exceeded",
            Self::PiiLeakDetected { .. } => "doctor_pii_leak_detected",
            Self::SecretMarkerDetected { .. } => "doctor_secret_marker_detected",
            Self::ExecutableAttachmentRejected { .. } => "recipe_executable_attachment_rejected",
            Self::DisallowedOperation { .. } => "recipe_disallowed_operation",
            Self::InvalidSignature { .. } => "recipe_invalid_signature",
            Self::UnknownSignerKey { .. } => "recipe_unknown_signer_key",
            Self::SelfVerificationForbidden { .. } => "recipe_self_verification_forbidden",
            Self::InvalidLifecycleTransition { .. } => "recipe_invalid_lifecycle_transition",
            Self::ConsentRequired => "doctor_consent_required",
            Self::AutoInstallForbidden => "recipe_auto_install_forbidden",
            Self::RecipeNotEligible { .. } => "recipe_not_eligible",
            Self::RollbackPreconditionFailed { .. } => "recipe_rollback_precondition_failed",
            Self::DuplicateEntry(_) => "doctor_duplicate_entry",
        }
    }
}

/// Normalizes a hardware ID token (`0x8086` -> `8086`, trimmed lowercase ASCII).
pub(crate) fn normalize_id_token(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix("0x")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return rest.to_string();
    }
    trimmed
}

/// Normalizes firmware / OS / app version tokens (trimmed, control chars stripped).
pub(crate) fn normalize_version_token(raw: &str) -> String {
    raw.trim().chars().filter(|c| !c.is_control()).collect()
}

/// Encodes raw bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Case-insensitive ASCII substring search.
pub(crate) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let nlen = needle.len();
    if nlen == 0 || haystack.len() < nlen {
        return false;
    }
    for i in 0..=(haystack.len() - nlen) {
        if haystack.is_char_boundary(i)
            && haystack.is_char_boundary(i + nlen)
            && haystack[i..i + nlen].eq_ignore_ascii_case(needle)
        {
            return true;
        }
    }
    false
}

/// Counts occurrences of caller-planted secret markers (case-insensitive) inside `text`.
pub fn count_planted_markers(text: &str, planted_markers: &[String]) -> usize {
    let mut count = 0usize;
    for marker in planted_markers {
        if !marker.is_empty() && contains_ascii_ci(text, marker) {
            count += 1;
        }
    }
    count
}

/// Replaces all occurrences of `needle` (case-insensitive ASCII) with `replacement`.
fn replace_ascii_ci(input: &str, needle: &str, replacement: &str) -> (String, usize) {
    if needle.is_empty() || input.len() < needle.len() {
        return (input.to_string(), 0);
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut hits = 0usize;
    let nlen = needle.len();
    while i < input.len() {
        if i + nlen <= input.len()
            && input.is_char_boundary(i)
            && input.is_char_boundary(i + nlen)
            && input[i..i + nlen].eq_ignore_ascii_case(needle)
        {
            out.push_str(replacement);
            i += nlen;
            hits += 1;
        } else {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    (out, hits)
}

/// Redacts private paths, serial numbers, account names, emails, credentials, and planted markers.
///
/// Returns `(sanitized_text, inline_redactions_count)`.
pub fn sanitize_and_redact_text(raw: &str, planted_markers: &[String]) -> (String, usize) {
    let mut text = redact_continuum_text(raw, planted_markers);
    let mut redactions = usize::from(text != raw);

    // Strip any remaining case-insensitive planted markers explicitly.
    for marker in planted_markers {
        if !marker.is_empty() {
            let (next, hits) = replace_ascii_ci(&text, marker, "[REDACTED_MARKER]");
            if hits > 0 {
                redactions += hits;
                text = next;
            }
        }
    }

    // Token-level scrubbing for private paths, serial assignments, credentials, accounts, emails.
    let mut rebuilt = Vec::new();
    for raw_tok in text.split_whitespace() {
        let lower = raw_tok.to_ascii_lowercase();
        if is_private_path_token(&lower) {
            rebuilt.push(String::from("[REDACTED_PATH]"));
            redactions += 1;
        } else if is_serial_assignment_token(&lower) {
            rebuilt.push(String::from("[REDACTED_SERIAL]"));
            redactions += 1;
        } else if is_account_or_email_token(raw_tok, &lower) {
            rebuilt.push(String::from("[REDACTED_ACCOUNT]"));
            redactions += 1;
        } else if is_credential_token(&lower) {
            rebuilt.push(String::from("[REDACTED_CREDENTIAL]"));
            redactions += 1;
        } else {
            let clean: String = raw_tok.chars().filter(|c| !c.is_control()).collect();
            rebuilt.push(clean);
        }
    }
    (rebuilt.join(" "), redactions)
}

/// Returns `true` if `text` still contains unredacted private paths, serial assignments,
/// emails/account strings, or credential markers.
pub fn contains_pii_or_private_path(text: &str) -> bool {
    for tok in text.split_whitespace() {
        let lower = tok.to_ascii_lowercase();
        if is_private_path_token(&lower)
            || is_serial_assignment_token(&lower)
            || is_account_or_email_token(tok, &lower)
            || is_credential_token(&lower)
        {
            return true;
        }
    }
    false
}

fn is_private_path_token(lower: &str) -> bool {
    let trimmed =
        lower.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'));
    trimmed.starts_with("/home/")
        || trimmed.starts_with("/users/")
        || trimmed.starts_with("/vault/")
        || trimmed == "/vault"
        || trimmed.starts_with("/etc/shadow")
        || trimmed.starts_with("/etc/keyring")
        || trimmed.starts_with("c:\\users\\")
        || trimmed.starts_with("c:/users/")
        || trimmed.starts_with("d:\\users\\")
        || trimmed.contains("\\documents\\")
        || trimmed.contains("/documents/")
        || trimmed.contains("/desktop/")
        || trimmed.contains("\\desktop\\")
}

fn is_serial_assignment_token(lower: &str) -> bool {
    let trimmed = lower.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
    trimmed.starts_with("serial=")
        || trimmed.starts_with("serial:")
        || trimmed.starts_with("serial_number=")
        || trimmed.starts_with("serial_number:")
        || trimmed.starts_with("s/n:")
        || trimmed.starts_with("s/n=")
        || trimmed.starts_with("sn=")
        || trimmed.starts_with("sn:")
        || trimmed.starts_with("uuid=")
}

fn is_account_or_email_token(raw_tok: &str, lower: &str) -> bool {
    let trimmed =
        lower.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '<' | '>'));
    if trimmed.starts_with("user=")
        || trimmed.starts_with("username=")
        || trimmed.starts_with("account=")
        || trimmed.starts_with("account:")
        || trimmed.starts_with("owner=")
    {
        return true;
    }
    // Windows DOMAIN\user pattern (avoiding paths starting with drive letter like c:\).
    if let Some((dom, usr)) = raw_tok.split_once('\\')
        && !dom.is_empty()
        && !dom.ends_with(':')
        && !usr.is_empty()
        && !usr.contains('\\')
        && dom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && usr
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return true;
    }
    // Email address pattern (excluding hardware canonical keys like vendor:dev@rev#fw=...).
    if let Some((local, domain)) = trimmed.split_once('@')
        && !local.is_empty()
        && !local.contains(':')
        && domain.contains('.')
        && !domain.contains('#')
        && !domain.starts_with('[')
    {
        return true;
    }
    false
}

fn is_credential_token(lower: &str) -> bool {
    let trimmed = lower.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
    trimmed.starts_with("password=")
        || trimmed.starts_with("password:")
        || trimmed.starts_with("passphrase=")
        || trimmed.starts_with("token=")
        || trimmed.starts_with("api_key=")
        || trimmed.starts_with("apikey=")
        || trimmed.starts_with("secret=")
        || trimmed.starts_with("bearer:")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("akia")
        || trimmed.contains("private_key")
}
