// SPDX-License-Identifier: Apache-2.0
//! Community Intelligence Signed Declarative Hardware-Fix Recipes (`#275`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition):
//! - **Zero executable scripts or attachments:** Only allowlisted bounded declarative
//!   operations (`DriverPolicyOverride`, `QuirksKeyValue`, `PciResetQuirk`,
//!   `AudioCodecPinQuirk`, `PowerManagementQuirk`) are accepted. Executable attachments,
//!   binary headers, shebangs, and arbitrary shell syntax fail closed with
//!   [`DoctorError::ExecutableAttachmentRejected`].
//! - **Cryptographic provenance & separated verification:** Recipes and independent
//!   reproductions are Ed25519-signed and SHA-256-hashed via `rustic_crypto`. Publisher
//!   identity is strictly separated from independent verifiers (self-verification is forbidden).
//! - **Lifecycle governance:** `Submitted`, `Reviewed`, `Reproduced`, `Disputed`, `Superseded`,
//!   and terminal `Withdrawn`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::curve25519::{ed25519_public_from_seed, ed25519_sign, ed25519_verify};
use rustic_crypto::sha256;

use super::{
    COMMUNITY_RECIPE_SCHEMA_VERSION, DoctorError, EvidenceEnvironmentKind, HardwareComponentKind,
    HardwareIdentifier, MAX_RECIPE_OPERATIONS, MAX_RECIPE_PREREQUISITES, MAX_RECIPE_TESTS,
    MAX_RECIPE_VERIFICATIONS, contains_ascii_ci, hex_encode, normalize_id_token,
};

pub use super::recipe_sandbox::{
    EnvironmentAttribution, IsolatedHardwareFixture, IsolationTrialOutcome, OfflineRecipeBundle,
    PerSubmissionConsent, RawCommunitySubmissionDraft, RecipeAttachment, RecipeEligibility,
    SanitizedSubmissionPreview, build_offline_submission_bundle, evaluate_recipe_eligibility,
    preview_sanitized_submission, reproduce_recipe_in_isolation,
    validate_attachment_declarative_only,
};

const RECIPE_SIGNING_DOMAIN: &[u8] = b"rusticos-community-recipe-v1\n";
const VERIFY_SIGNING_DOMAIN: &[u8] = b"rusticos-community-verify-v1\n";

const FORBIDDEN_SHELL_PATTERNS: &[&str] = &[
    "#!/",
    "$(",
    "`",
    "&&",
    "||",
    ";",
    "|",
    "/bin/sh",
    "/bin/bash",
    "sh -c",
    "bash -c",
    "powershell",
    "cmd.exe",
    "curl ",
    "wget ",
    "eval ",
    "exec ",
    "chmod +x",
    "rm -rf",
];

/// Bounded PCI reset methods permitted in [`DeclarativeFixOperation::PciResetQuirk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PciResetMethod {
    Flr,
    PmReset,
    BusReset,
    NoD3Cold,
}

impl PciResetMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flr => "flr",
            Self::PmReset => "pm_reset",
            Self::BusReset => "bus_reset",
            Self::NoD3Cold => "no_d3cold",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DoctorError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "flr" => Ok(Self::Flr),
            "pm_reset" => Ok(Self::PmReset),
            "bus_reset" => Ok(Self::BusReset),
            "no_d3cold" => Ok(Self::NoD3Cold),
            other => Err(DoctorError::DisallowedOperation {
                detail: format!("unsupported PCI reset method `{other}`"),
            }),
        }
    }
}

/// Strictly allowlisted bounded declarative hardware-fix operations (`#275`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeclarativeFixOperation {
    DriverPolicyOverride {
        driver_name: String,
        parameter: String,
        value: String,
    },
    QuirksKeyValue {
        subsystem: HardwareComponentKind,
        key: String,
        value: String,
    },
    PciResetQuirk {
        vendor_id: String,
        device_id: String,
        reset_method: PciResetMethod,
    },
    AudioCodecPinQuirk {
        codec_id: String,
        pin_nid: u16,
        config_default: u32,
    },
    PowerManagementQuirk {
        subsystem: HardwareComponentKind,
        disable_runtime_pm: bool,
        max_cstate: Option<u8>,
    },
}

impl DeclarativeFixOperation {
    /// Deterministic state key affected by this declarative operation.
    pub fn state_key(&self) -> String {
        match self {
            Self::DriverPolicyOverride {
                driver_name,
                parameter,
                ..
            } => format!("driver.{driver_name}.{parameter}"),
            Self::QuirksKeyValue { subsystem, key, .. } => {
                format!("quirk.{}.{key}", subsystem.as_str())
            }
            Self::PciResetQuirk {
                vendor_id,
                device_id,
                ..
            } => format!(
                "pci_reset.{}.{}",
                normalize_id_token(vendor_id),
                normalize_id_token(device_id)
            ),
            Self::AudioCodecPinQuirk {
                codec_id, pin_nid, ..
            } => format!("audio_pin.{codec_id}.{pin_nid:#04x}"),
            Self::PowerManagementQuirk { subsystem, .. } => format!("pm.{}", subsystem.as_str()),
        }
    }

    /// Deterministic state value written by this declarative operation.
    pub fn state_value(&self) -> String {
        match self {
            Self::DriverPolicyOverride { value, .. } | Self::QuirksKeyValue { value, .. } => {
                value.clone()
            }
            Self::PciResetQuirk { reset_method, .. } => reset_method.as_str().to_string(),
            Self::AudioCodecPinQuirk { config_default, .. } => format!("{config_default:#010x}"),
            Self::PowerManagementQuirk {
                disable_runtime_pm,
                max_cstate,
                ..
            } => match max_cstate {
                Some(c) => format!("disable_runtime_pm={disable_runtime_pm},max_cstate={c}"),
                None => format!("disable_runtime_pm={disable_runtime_pm}"),
            },
        }
    }

    fn canonical_line(&self) -> String {
        match self {
            Self::DriverPolicyOverride {
                driver_name,
                parameter,
                value,
            } => format!("driver_policy_override|{driver_name}|{parameter}|{value}"),
            Self::QuirksKeyValue {
                subsystem,
                key,
                value,
            } => format!("quirks_kv|{}|{key}|{value}", subsystem.as_str()),
            Self::PciResetQuirk {
                vendor_id,
                device_id,
                reset_method,
            } => format!(
                "pci_reset_quirk|{}|{}|{}",
                normalize_id_token(vendor_id),
                normalize_id_token(device_id),
                reset_method.as_str()
            ),
            Self::AudioCodecPinQuirk {
                codec_id,
                pin_nid,
                config_default,
            } => format!("audio_codec_pin_quirk|{codec_id}|{pin_nid:#04x}|{config_default:#010x}"),
            Self::PowerManagementQuirk {
                subsystem,
                disable_runtime_pm,
                max_cstate,
            } => format!(
                "pm_quirk|{}|{}|{}",
                subsystem.as_str(),
                disable_runtime_pm,
                max_cstate
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| String::from("none"))
            ),
        }
    }

    fn validate(&self) -> Result<(), DoctorError> {
        match self {
            Self::DriverPolicyOverride {
                driver_name,
                parameter,
                value,
            } => {
                validate_declarative_token("driver_name", driver_name, 64)?;
                validate_declarative_token("parameter", parameter, 64)?;
                validate_declarative_value("value", value, 128)?;
            }
            Self::QuirksKeyValue { key, value, .. } => {
                validate_declarative_token("quirk.key", key, 64)?;
                validate_declarative_value("quirk.value", value, 128)?;
            }
            Self::PciResetQuirk {
                vendor_id,
                device_id,
                ..
            } => {
                validate_declarative_token("pci.vendor_id", vendor_id, 32)?;
                validate_declarative_token("pci.device_id", device_id, 32)?;
            }
            Self::AudioCodecPinQuirk { codec_id, .. } => {
                validate_declarative_token("codec_id", codec_id, 64)?;
            }
            Self::PowerManagementQuirk { max_cstate, .. } => {
                if let Some(c) = max_cstate
                    && *c > 10
                {
                    return Err(DoctorError::DisallowedOperation {
                        detail: format!("max_cstate `{c}` exceeds bound 10"),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Untrusted external operation descriptor parsed through [`parse_raw_declarative_operation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawDeclarativeOperation {
    pub kind: String,
    pub target: String,
    pub key: String,
    pub value: String,
}

/// Parses an untrusted external operation descriptor strictly into an allowlisted
/// [`DeclarativeFixOperation`], rejecting scripts/shell commands with
/// [`DoctorError::ExecutableAttachmentRejected`].
pub fn parse_raw_declarative_operation(
    raw: &RawDeclarativeOperation,
    subsystem: HardwareComponentKind,
) -> Result<DeclarativeFixOperation, DoctorError> {
    let kind_norm = raw.kind.trim().to_ascii_lowercase();
    for field in [&raw.kind, &raw.target, &raw.key, &raw.value] {
        reject_shell_or_script_text(field)?;
    }
    if matches!(
        kind_norm.as_str(),
        "shell"
            | "shell_script"
            | "script"
            | "exec"
            | "run_command"
            | "command"
            | "binary_patch"
            | "kernel_module"
            | "install_script"
    ) {
        return Err(DoctorError::ExecutableAttachmentRejected {
            detail: format!("executable operation kind `{}` is forbidden", raw.kind),
        });
    }

    let op = match kind_norm.as_str() {
        "driver_policy_override" => DeclarativeFixOperation::DriverPolicyOverride {
            driver_name: raw.target.trim().to_string(),
            parameter: raw.key.trim().to_string(),
            value: raw.value.trim().to_string(),
        },
        "quirks_kv" => DeclarativeFixOperation::QuirksKeyValue {
            subsystem,
            key: raw.key.trim().to_string(),
            value: raw.value.trim().to_string(),
        },
        "pci_reset_quirk" => DeclarativeFixOperation::PciResetQuirk {
            vendor_id: raw.target.trim().to_string(),
            device_id: raw.key.trim().to_string(),
            reset_method: PciResetMethod::parse(&raw.value)?,
        },
        other => {
            return Err(DoctorError::DisallowedOperation {
                detail: format!("operation kind `{other}` is outside the declarative allowlist"),
            });
        }
    };
    op.validate()?;
    Ok(op)
}

/// Declarative prerequisite checked before applying a [`HardwareFixRecipe`] in isolation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipePrerequisite {
    RequiredDriver(String),
    RequiredStateKey { key: String, expected_value: String },
    RollbackBackupPresent(String),
}

/// Declarative post-fix expected state check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeCheckSpec {
    pub state_key: String,
    pub expected_value: String,
    pub description: String,
}

/// Explicit negative test case declared inside a [`HardwareFixRecipe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeNegativeTest {
    pub test_id: String,
    pub scenario: String,
    pub expected_rejection: String,
}

/// Declarative rollback instruction specifying the precondition required BEFORE mutation
/// and the exact value restored if health verification fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclarativeRollbackStep {
    pub state_key: String,
    pub required_backup_key: String,
    pub restore_value: Option<String>,
    pub description: String,
}

/// Cryptographic publisher provenance for a [`HardwareFixRecipe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeProvenance {
    pub publisher_id: String,
    pub publisher_pubkey: [u8; 32],
    pub published_at: String,
    pub source_environment: EvidenceEnvironmentKind,
    pub source_os_build: String,
    pub source_firmware_version: String,
    pub content_sha256: [u8; 32],
    pub ed25519_signature: [u8; 64],
}

/// Independent reproduction attestation cryptographically separated from the recipe publisher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentVerificationRecord {
    pub verifier_id: String,
    pub verifier_pubkey: [u8; 32],
    pub recipe_id: String,
    pub recipe_content_sha256: [u8; 32],
    pub tested_environment: EvidenceEnvironmentKind,
    pub tested_hardware: HardwareIdentifier,
    pub reproduced_ok: bool,
    pub notes: String,
    pub verified_at: String,
    pub ed25519_signature: [u8; 64],
}

/// Six governance lifecycle states required by `#275`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecipeLifecycleState {
    Submitted,
    Reviewed,
    Reproduced,
    Disputed,
    Superseded,
    Withdrawn,
}

impl RecipeLifecycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Reviewed => "reviewed",
            Self::Reproduced => "reproduced",
            Self::Disputed => "disputed",
            Self::Superseded => "superseded",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Versioned declarative hardware-fix recipe (`continuum-community-recipe-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareFixRecipe {
    pub schema_version: String,
    pub recipe_id: String,
    pub title: String,
    pub target_component_kind: HardwareComponentKind,
    pub min_hardware: HardwareIdentifier,
    pub affected_os_builds: Vec<String>,
    pub affected_firmware_versions: Vec<String>,
    pub symptoms: Vec<String>,
    pub prerequisites: Vec<RecipePrerequisite>,
    pub operations: Vec<DeclarativeFixOperation>,
    pub expected_results: Vec<RecipeCheckSpec>,
    pub negative_tests: Vec<RecipeNegativeTest>,
    pub rollback_instructions: Vec<DeclarativeRollbackStep>,
    pub provenance: RecipeProvenance,
    pub lifecycle: RecipeLifecycleState,
    pub superseded_by: Option<String>,
    pub withdrawal_reason: Option<String>,
    pub independent_verifications: Vec<IndependentVerificationRecord>,
}

/// Validates schema version, bounds, hardware identity, declarative-only operations, rollback
/// steps, and non-empty provenance metadata.
pub fn validate_recipe(recipe: &HardwareFixRecipe) -> Result<(), DoctorError> {
    if recipe.schema_version != COMMUNITY_RECIPE_SCHEMA_VERSION {
        return Err(DoctorError::InvalidSchemaVersion(
            recipe.schema_version.clone(),
        ));
    }
    validate_declarative_token("recipe_id", &recipe.recipe_id, 64)?;
    if recipe.title.trim().is_empty() {
        return Err(DoctorError::EmptyRequiredField("title"));
    }
    reject_shell_or_script_text(&recipe.title)?;
    recipe.min_hardware.validate()?;
    for (name, empty) in [
        ("affected_os_builds", recipe.affected_os_builds.is_empty()),
        (
            "affected_firmware_versions",
            recipe.affected_firmware_versions.is_empty(),
        ),
        ("symptoms", recipe.symptoms.is_empty()),
        ("operations", recipe.operations.is_empty()),
        ("expected_results", recipe.expected_results.is_empty()),
        ("negative_tests", recipe.negative_tests.is_empty()),
        (
            "rollback_instructions",
            recipe.rollback_instructions.is_empty(),
        ),
        (
            "provenance.publisher_id",
            recipe.provenance.publisher_id.trim().is_empty(),
        ),
    ] {
        if empty {
            return Err(DoctorError::EmptyRequiredField(name));
        }
    }
    if recipe.operations.len() > MAX_RECIPE_OPERATIONS {
        return Err(DoctorError::LimitExceeded {
            field: "operations",
            max: MAX_RECIPE_OPERATIONS,
        });
    }
    if recipe.prerequisites.len() > MAX_RECIPE_PREREQUISITES {
        return Err(DoctorError::LimitExceeded {
            field: "prerequisites",
            max: MAX_RECIPE_PREREQUISITES,
        });
    }
    if recipe.expected_results.len() > MAX_RECIPE_TESTS
        || recipe.negative_tests.len() > MAX_RECIPE_TESTS
    {
        return Err(DoctorError::LimitExceeded {
            field: "tests",
            max: MAX_RECIPE_TESTS,
        });
    }
    for s in &recipe.symptoms {
        reject_shell_or_script_text(s)?;
    }
    for op in &recipe.operations {
        op.validate()?;
    }
    for chk in &recipe.expected_results {
        validate_declarative_token("expected.state_key", &chk.state_key, 96)?;
        validate_declarative_value("expected.expected_value", &chk.expected_value, 128)?;
        reject_shell_or_script_text(&chk.description)?;
    }
    for neg in &recipe.negative_tests {
        validate_declarative_token("negative.test_id", &neg.test_id, 64)?;
        reject_shell_or_script_text(&neg.scenario)?;
        reject_shell_or_script_text(&neg.expected_rejection)?;
    }
    for rb in &recipe.rollback_instructions {
        validate_declarative_token("rollback.state_key", &rb.state_key, 96)?;
        validate_declarative_token("rollback.required_backup_key", &rb.required_backup_key, 96)?;
        if let Some(ref v) = rb.restore_value {
            validate_declarative_value("rollback.restore_value", v, 128)?;
        }
        reject_shell_or_script_text(&rb.description)?;
    }
    Ok(())
}

/// Deterministic canonical payload hashed and signed with Ed25519 for [`HardwareFixRecipe`].
pub fn canonical_recipe_payload(recipe: &HardwareFixRecipe) -> Vec<u8> {
    let mut out = format!(
        "schema={}\nrecipe_id={}\ntitle={}\nkind={}\nmin_hw={}\naffected_os={}\naffected_fw={}\nsymptoms={}",
        recipe.schema_version,
        recipe.recipe_id,
        recipe.title,
        recipe.target_component_kind.as_str(),
        recipe.min_hardware.canonical_key(),
        recipe.affected_os_builds.join(","),
        recipe.affected_firmware_versions.join(","),
        recipe.symptoms.join(";"),
    );
    for pre in &recipe.prerequisites {
        match pre {
            RecipePrerequisite::RequiredDriver(d) => out.push_str(&format!("\npre=driver:{d}")),
            RecipePrerequisite::RequiredStateKey {
                key,
                expected_value,
            } => out.push_str(&format!("\npre=state:{key}={expected_value}")),
            RecipePrerequisite::RollbackBackupPresent(b) => {
                out.push_str(&format!("\npre=backup:{b}"));
            }
        }
    }
    for op in &recipe.operations {
        out.push_str(&format!("\nop={}", op.canonical_line()));
    }
    for chk in &recipe.expected_results {
        out.push_str(&format!(
            "\nexpect={}={}",
            chk.state_key, chk.expected_value
        ));
    }
    for neg in &recipe.negative_tests {
        out.push_str(&format!("\nneg={}:{}", neg.test_id, neg.expected_rejection));
    }
    for rb in &recipe.rollback_instructions {
        out.push_str(&format!(
            "\nrollback={}|{}|{}",
            rb.state_key,
            rb.required_backup_key,
            rb.restore_value.as_deref().unwrap_or("<delete>")
        ));
    }
    out.push_str(&format!(
        "\npublisher_id={}\npublisher_pubkey={}\npublished_at={}\nsource_env={}\nsource_os={}\nsource_fw={}\n",
        recipe.provenance.publisher_id,
        hex_encode(&recipe.provenance.publisher_pubkey),
        recipe.provenance.published_at,
        recipe.provenance.source_environment.as_str(),
        recipe.provenance.source_os_build,
        recipe.provenance.source_firmware_version,
    ));
    out.into_bytes()
}

/// Validates and signs a [`HardwareFixRecipe`] using `rustic_crypto` Ed25519 + SHA-256.
pub fn sign_recipe(
    recipe: &mut HardwareFixRecipe,
    publisher_seed: &[u8; 32],
) -> Result<[u8; 32], DoctorError> {
    validate_recipe(recipe)?;
    recipe.provenance.publisher_pubkey = ed25519_public_from_seed(publisher_seed);
    let payload = canonical_recipe_payload(recipe);
    let digest = sha256(&payload);
    recipe.provenance.content_sha256 = digest;
    let mut signing_msg = Vec::with_capacity(RECIPE_SIGNING_DOMAIN.len() + payload.len());
    signing_msg.extend_from_slice(RECIPE_SIGNING_DOMAIN);
    signing_msg.extend_from_slice(&payload);
    recipe.provenance.ed25519_signature = ed25519_sign(publisher_seed, &signing_msg);
    Ok(digest)
}

/// Verifies declarative compliance, SHA-256 digest, optional publisher allowlist, and Ed25519
/// signature of a [`HardwareFixRecipe`].
pub fn verify_recipe_signature(
    recipe: &HardwareFixRecipe,
    trusted_pubkeys: Option<&[[u8; 32]]>,
) -> Result<[u8; 32], DoctorError> {
    validate_recipe(recipe)?;
    if let Some(trusted) = trusted_pubkeys
        && !trusted
            .iter()
            .any(|k| k == &recipe.provenance.publisher_pubkey)
    {
        return Err(DoctorError::UnknownSignerKey {
            signer: recipe.provenance.publisher_id.clone(),
        });
    }
    let payload = canonical_recipe_payload(recipe);
    let expected_digest = sha256(&payload);
    if expected_digest != recipe.provenance.content_sha256 {
        return Err(DoctorError::InvalidSignature {
            signer: recipe.provenance.publisher_id.clone(),
        });
    }
    let mut signing_msg = Vec::with_capacity(RECIPE_SIGNING_DOMAIN.len() + payload.len());
    signing_msg.extend_from_slice(RECIPE_SIGNING_DOMAIN);
    signing_msg.extend_from_slice(&payload);
    ed25519_verify(
        &recipe.provenance.publisher_pubkey,
        &signing_msg,
        &recipe.provenance.ed25519_signature,
    )
    .map_err(|_| DoctorError::InvalidSignature {
        signer: recipe.provenance.publisher_id.clone(),
    })?;
    Ok(expected_digest)
}

fn canonical_verification_payload(ver: &IndependentVerificationRecord) -> Vec<u8> {
    format!(
        "verifier_id={}\nverifier_pubkey={}\nrecipe_id={}\nrecipe_sha256={}\ntested_env={}\ntested_hw={}\nreproduced_ok={}\nverified_at={}\nnotes={}\n",
        ver.verifier_id,
        hex_encode(&ver.verifier_pubkey),
        ver.recipe_id,
        hex_encode(&ver.recipe_content_sha256),
        ver.tested_environment.as_str(),
        ver.tested_hardware.canonical_key(),
        usize::from(ver.reproduced_ok),
        ver.verified_at,
        ver.notes,
    )
    .into_bytes()
}

/// Signs an [`IndependentVerificationRecord`] with the independent verifier's Ed25519 seed.
pub fn sign_independent_verification(
    ver: &mut IndependentVerificationRecord,
    verifier_seed: &[u8; 32],
) -> Result<(), DoctorError> {
    if ver.verifier_id.trim().is_empty() {
        return Err(DoctorError::EmptyRequiredField("verifier_id"));
    }
    ver.tested_hardware.validate()?;
    reject_shell_or_script_text(&ver.notes)?;
    ver.verifier_pubkey = ed25519_public_from_seed(verifier_seed);
    let payload = canonical_verification_payload(ver);
    let mut msg = Vec::with_capacity(VERIFY_SIGNING_DOMAIN.len() + payload.len());
    msg.extend_from_slice(VERIFY_SIGNING_DOMAIN);
    msg.extend_from_slice(&payload);
    ver.ed25519_signature = ed25519_sign(verifier_seed, &msg);
    Ok(())
}

/// Verifies an [`IndependentVerificationRecord`] signature and checks strict separation from
/// the recipe publisher identity and public key.
pub fn verify_independent_verification(
    recipe: &HardwareFixRecipe,
    ver: &IndependentVerificationRecord,
) -> Result<(), DoctorError> {
    if ver.recipe_id != recipe.recipe_id
        || ver.recipe_content_sha256 != recipe.provenance.content_sha256
    {
        return Err(DoctorError::InvalidSignature {
            signer: ver.verifier_id.clone(),
        });
    }
    if ver
        .verifier_id
        .eq_ignore_ascii_case(&recipe.provenance.publisher_id)
        || ver.verifier_pubkey == recipe.provenance.publisher_pubkey
    {
        return Err(DoctorError::SelfVerificationForbidden {
            publisher_id: recipe.provenance.publisher_id.clone(),
        });
    }
    let payload = canonical_verification_payload(ver);
    let mut msg = Vec::with_capacity(VERIFY_SIGNING_DOMAIN.len() + payload.len());
    msg.extend_from_slice(VERIFY_SIGNING_DOMAIN);
    msg.extend_from_slice(&payload);
    ed25519_verify(&ver.verifier_pubkey, &msg, &ver.ed25519_signature).map_err(|_| {
        DoctorError::InvalidSignature {
            signer: ver.verifier_id.clone(),
        }
    })
}

/// Records a cryptographically verified independent reproduction attestation on `recipe`.
pub fn record_independent_verification(
    recipe: &mut HardwareFixRecipe,
    ver: IndependentVerificationRecord,
) -> Result<(), DoctorError> {
    verify_recipe_signature(recipe, None)?;
    verify_independent_verification(recipe, &ver)?;
    if recipe.independent_verifications.len() >= MAX_RECIPE_VERIFICATIONS {
        return Err(DoctorError::LimitExceeded {
            field: "independent_verifications",
            max: MAX_RECIPE_VERIFICATIONS,
        });
    }
    recipe.independent_verifications.push(ver);
    Ok(())
}

/// Transitions a recipe across `#275` governance lifecycle states (`Submitted`, `Reviewed`,
/// `Reproduced`, `Disputed`, `Superseded`, `Withdrawn`), enforcing publisher/verifier separation.
pub fn transition_recipe_lifecycle(
    recipe: &mut HardwareFixRecipe,
    next: RecipeLifecycleState,
    actor_id: &str,
    reason_or_successor: Option<&str>,
) -> Result<(), DoctorError> {
    if actor_id.trim().is_empty() {
        return Err(DoctorError::EmptyRequiredField("actor_id"));
    }
    let cur = recipe.lifecycle;
    if cur == RecipeLifecycleState::Withdrawn {
        return Err(DoctorError::InvalidLifecycleTransition {
            from: cur.as_str(),
            to: next.as_str(),
            reason: String::from("withdrawn recipes are terminal and cannot be reactivated"),
        });
    }
    match next {
        RecipeLifecycleState::Submitted => {
            return Err(DoctorError::InvalidLifecycleTransition {
                from: cur.as_str(),
                to: next.as_str(),
                reason: String::from("cannot transition backwards to Submitted"),
            });
        }
        RecipeLifecycleState::Reviewed => {
            if actor_id.eq_ignore_ascii_case(&recipe.provenance.publisher_id) {
                return Err(DoctorError::SelfVerificationForbidden {
                    publisher_id: recipe.provenance.publisher_id.clone(),
                });
            }
            verify_recipe_signature(recipe, None)?;
        }
        RecipeLifecycleState::Reproduced => {
            verify_recipe_signature(recipe, None)?;
            let has_repro = recipe
                .independent_verifications
                .iter()
                .any(|v| v.reproduced_ok && verify_independent_verification(recipe, v).is_ok());
            if !has_repro {
                return Err(DoctorError::InvalidLifecycleTransition {
                    from: cur.as_str(),
                    to: next.as_str(),
                    reason: String::from(
                        "Reproduced state requires at least one valid independent verification",
                    ),
                });
            }
        }
        RecipeLifecycleState::Disputed => {
            if reason_or_successor.is_none_or(|r| r.trim().is_empty()) {
                return Err(DoctorError::EmptyRequiredField("dispute_reason"));
            }
        }
        RecipeLifecycleState::Superseded => {
            let Some(succ) = reason_or_successor.filter(|s| !s.trim().is_empty()) else {
                return Err(DoctorError::EmptyRequiredField("superseded_by"));
            };
            recipe.superseded_by = Some(succ.trim().to_string());
        }
        RecipeLifecycleState::Withdrawn => {
            let Some(reason) = reason_or_successor.filter(|s| !s.trim().is_empty()) else {
                return Err(DoctorError::EmptyRequiredField("withdrawal_reason"));
            };
            recipe.withdrawal_reason = Some(reason.trim().to_string());
        }
    }
    recipe.lifecycle = next;
    Ok(())
}

fn validate_declarative_token(
    field: &'static str,
    raw: &str,
    max_len: usize,
) -> Result<(), DoctorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DoctorError::EmptyRequiredField(field));
    }
    if trimmed.len() > max_len {
        return Err(DoctorError::LimitExceeded {
            field,
            max: max_len,
        });
    }
    reject_shell_or_script_text(trimmed)?;
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(DoctorError::InvalidIdentifier {
            field,
            detail: format!("non-declarative character in `{trimmed}`"),
        });
    }
    Ok(())
}

fn validate_declarative_value(
    field: &'static str,
    raw: &str,
    max_len: usize,
) -> Result<(), DoctorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DoctorError::EmptyRequiredField(field));
    }
    if trimmed.len() > max_len {
        return Err(DoctorError::LimitExceeded {
            field,
            max: max_len,
        });
    }
    reject_shell_or_script_text(trimmed)?;
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(DoctorError::InvalidIdentifier {
            field,
            detail: String::from("control characters forbidden in declarative value"),
        });
    }
    Ok(())
}

pub(crate) fn reject_shell_or_script_text(text: &str) -> Result<(), DoctorError> {
    for pat in FORBIDDEN_SHELL_PATTERNS {
        if contains_ascii_ci(text, pat) {
            return Err(DoctorError::ExecutableAttachmentRejected {
                detail: format!("forbidden script/shell pattern `{pat}` detected"),
            });
        }
    }
    Ok(())
}
