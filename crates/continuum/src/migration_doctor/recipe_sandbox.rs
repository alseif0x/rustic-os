// SPDX-License-Identifier: Apache-2.0
//! Sanitized Local Community Submission Preview, Per-Submission Consent, Offline Bundles,
//! Recipe Eligibility Evaluation, and Isolated Fixture Reproduction with Rollback (`#275`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::sha256;

use super::inventory::SanitizedHardwareComponent;
use super::recipes::{
    HardwareFixRecipe, RecipeLifecycleState, RecipePrerequisite, canonical_recipe_payload,
    reject_shell_or_script_text, validate_recipe, verify_independent_verification,
    verify_recipe_signature,
};
use super::{
    COMMUNITY_RECIPE_SCHEMA_VERSION, CONSENT_ARMING_DELAY_MS, DoctorError, EvidenceEnvironmentKind,
    HardwareComponentKind, HardwareIdentifier, MAX_ATTACHMENT_BYTES, contains_pii_or_private_path,
    count_planted_markers, hex_encode, normalize_version_token, sanitize_and_redact_text,
};

const FORBIDDEN_EXEC_EXTENSIONS: &[&str] = &[
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".py",
    ".pl",
    ".rb",
    ".ps1",
    ".bat",
    ".cmd",
    ".exe",
    ".dll",
    ".so",
    ".ko",
    ".elf",
    ".bin",
    ".wasm",
    ".js",
    ".mjs",
    ".vbs",
    ".msi",
    ".appimage",
    ".run",
    ".deb",
    ".rpm",
];

const FORBIDDEN_EXEC_MEDIA_TYPES: &[&str] = &[
    "application/x-executable",
    "application/x-sh",
    "application/x-shellscript",
    "text/x-shellscript",
    "text/x-sh",
    "text/x-python",
    "application/x-dosexec",
    "application/x-sharedlib",
    "application/x-mach-binary",
    "application/wasm",
    "application/javascript",
    "text/javascript",
    "application/x-msdownload",
];

/// Optional attachment inspected strictly for non-executable compliance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeAttachment {
    pub filename: String,
    pub media_type: String,
    pub content: Vec<u8>,
}

/// Rejects any executable file extension, binary magic header, shebang, executable MIME type,
/// or embedded shell script inside a [`RecipeAttachment`].
pub fn validate_attachment_declarative_only(att: &RecipeAttachment) -> Result<(), DoctorError> {
    if att.filename.trim().is_empty() {
        return Err(DoctorError::EmptyRequiredField("attachment.filename"));
    }
    if att.content.len() > MAX_ATTACHMENT_BYTES {
        return Err(DoctorError::LimitExceeded {
            field: "attachment.content",
            max: MAX_ATTACHMENT_BYTES,
        });
    }
    let lower_name = att.filename.trim().to_ascii_lowercase();
    for ext in FORBIDDEN_EXEC_EXTENSIONS {
        if lower_name.ends_with(ext) {
            return Err(DoctorError::ExecutableAttachmentRejected {
                detail: format!(
                    "forbidden executable extension `{ext}` on `{}`",
                    att.filename
                ),
            });
        }
    }
    let lower_mime = att.media_type.trim().to_ascii_lowercase();
    if FORBIDDEN_EXEC_MEDIA_TYPES.contains(&lower_mime.as_str())
        || !matches!(
            lower_mime.as_str(),
            "text/plain" | "application/json" | "text/markdown"
        )
    {
        return Err(DoctorError::ExecutableAttachmentRejected {
            detail: format!("attachment media type `{}` is forbidden", att.media_type),
        });
    }
    let bytes = att.content.as_slice();
    let has_binary_magic = bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(b"\x00asm")
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(b"#!");
    if has_binary_magic {
        return Err(DoctorError::ExecutableAttachmentRejected {
            detail: format!("executable magic header detected in `{}`", att.filename),
        });
    }
    let text =
        core::str::from_utf8(bytes).map_err(|_| DoctorError::ExecutableAttachmentRejected {
            detail: format!("non-UTF-8 binary attachment `{}` rejected", att.filename),
        })?;
    reject_shell_or_script_text(text)
}

/// Raw local submission draft prior to PII/credential/log stripping and deliberate consent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawCommunitySubmissionDraft {
    pub recipe: HardwareFixRecipe,
    pub attachments: Vec<RecipeAttachment>,
    pub submitter_account: Option<String>,
    pub machine_serial: Option<String>,
    pub raw_diagnostic_logs: Vec<String>,
    pub credentials_or_tokens: Vec<String>,
    pub private_paths: Vec<String>,
    pub user_notes: String,
}

/// Local sanitized export preview generated with submission strictly disabled until consent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedSubmissionPreview {
    pub schema_version: String,
    pub recipe_id: String,
    pub sanitized_notes: String,
    pub stripped_personal_identifiers: usize,
    pub stripped_credentials: usize,
    pub stripped_raw_log_lines: usize,
    pub stripped_private_paths: usize,
    pub planted_markers_leaked: usize,
    pub submission_enabled: bool,
    pub consent_required: bool,
    pub auto_uploads: u32,
    pub network_calls: u32,
    pub preview_digest: [u8; 32],
    pub preview_text: String,
}

/// Explicit per-submission human consent bound to the exact reviewed preview digest (`ADR-0002`,
/// `ADR-0007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerSubmissionConsent {
    pub approved_preview_digest: [u8; 32],
    pub human_confirmed: bool,
    pub arming_elapsed_ms: u64,
    pub offline_bundle_only: bool,
}

/// Offline exportable community recipe bundle constructed strictly after deliberate consent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineRecipeBundle {
    pub schema_version: String,
    pub bundle_id: String,
    pub recipe: HardwareFixRecipe,
    pub sanitized_notes: String,
    pub consent_digest: [u8; 32],
    pub bundle_sha256: [u8; 32],
    pub offline_capable: bool,
    pub auto_uploads: u32,
    pub network_calls: u32,
    pub planted_markers_leaked: usize,
}

/// Produces a local sanitized export preview stripping personal identifiers, credentials, raw
/// logs, private paths, and planted secret markers (`planted_markers_leaked == 0`), keeping
/// submission strictly disabled (`submission_enabled == false`, `consent_required == true`).
pub fn preview_sanitized_submission(
    draft: &RawCommunitySubmissionDraft,
    planted_markers: &[String],
) -> Result<SanitizedSubmissionPreview, DoctorError> {
    validate_recipe(&draft.recipe)?;
    for att in &draft.attachments {
        validate_attachment_declarative_only(att)?;
    }

    let mut markers: Vec<String> = planted_markers.to_vec();
    let mut stripped_personal = 0usize;
    let mut stripped_creds = 0usize;
    let mut stripped_paths = 0usize;
    let stripped_raw_logs = draft.raw_diagnostic_logs.len();

    if let Some(ref acct) = draft.submitter_account
        && !acct.trim().is_empty()
    {
        stripped_personal += 1;
        markers.push(acct.trim().to_string());
    }
    if let Some(ref serial) = draft.machine_serial
        && !serial.trim().is_empty()
    {
        stripped_personal += 1;
        markers.push(serial.trim().to_string());
    }
    for cred in &draft.credentials_or_tokens {
        if !cred.trim().is_empty() {
            stripped_creds += 1;
            markers.push(cred.trim().to_string());
        }
    }
    for path in &draft.private_paths {
        if !path.trim().is_empty() {
            stripped_paths += 1;
            markers.push(path.trim().to_string());
        }
    }

    let (sanitized_notes, _) = sanitize_and_redact_text(&draft.user_notes, &markers);
    let recipe_payload =
        String::from_utf8_lossy(&canonical_recipe_payload(&draft.recipe)).into_owned();
    let (sanitized_recipe_view, _) = sanitize_and_redact_text(&recipe_payload, &markers);

    let mut preview_text = String::new();
    preview_text.push_str("COMMUNITY_RECIPE_PREVIEW\n");
    preview_text.push_str(&sanitized_recipe_view);
    preview_text.push_str("notes=");
    preview_text.push_str(&sanitized_notes);
    preview_text.push_str("\nraw_logs_omitted=");
    preview_text.push_str(&stripped_raw_logs.to_string());
    preview_text.push('\n');

    if count_planted_markers(&preview_text, &markers) > 0 {
        return Err(DoctorError::SecretMarkerDetected {
            field: String::from("sanitized_submission_preview"),
        });
    }
    if contains_pii_or_private_path(&preview_text) {
        return Err(DoctorError::PiiLeakDetected {
            field: String::from("sanitized_submission_preview"),
        });
    }

    let preview_digest = sha256(preview_text.as_bytes());
    Ok(SanitizedSubmissionPreview {
        schema_version: COMMUNITY_RECIPE_SCHEMA_VERSION.to_string(),
        recipe_id: draft.recipe.recipe_id.clone(),
        sanitized_notes,
        stripped_personal_identifiers: stripped_personal,
        stripped_credentials: stripped_creds,
        stripped_raw_log_lines: stripped_raw_logs,
        stripped_private_paths: stripped_paths,
        planted_markers_leaked: 0,
        submission_enabled: false,
        consent_required: true,
        auto_uploads: 0,
        network_calls: 0,
        preview_digest,
        preview_text,
    })
}

/// Builds an [`OfflineRecipeBundle`] ONLY after explicit per-submission human consent matching
/// the exact preview digest and satisfying the `ADR-0007` arming delay.
pub fn build_offline_submission_bundle(
    draft: &RawCommunitySubmissionDraft,
    preview: &SanitizedSubmissionPreview,
    consent: &PerSubmissionConsent,
    planted_markers: &[String],
) -> Result<OfflineRecipeBundle, DoctorError> {
    if !consent.human_confirmed
        || consent.arming_elapsed_ms < CONSENT_ARMING_DELAY_MS
        || consent.approved_preview_digest != preview.preview_digest
    {
        return Err(DoctorError::ConsentRequired);
    }
    verify_recipe_signature(&draft.recipe, None)?;
    for att in &draft.attachments {
        validate_attachment_declarative_only(att)?;
    }

    if count_planted_markers(&preview.preview_text, planted_markers) > 0 {
        return Err(DoctorError::SecretMarkerDetected {
            field: String::from("offline_recipe_bundle"),
        });
    }

    let mut bundle_material = preview.preview_text.clone();
    bundle_material.push_str("consent_digest=");
    bundle_material.push_str(&hex_encode(&consent.approved_preview_digest));
    bundle_material.push('\n');
    let bundle_sha256 = sha256(bundle_material.as_bytes());
    let bundle_id = format!(
        "bundle-{}-{}",
        draft.recipe.recipe_id,
        &hex_encode(&bundle_sha256)[..12]
    );

    Ok(OfflineRecipeBundle {
        schema_version: COMMUNITY_RECIPE_SCHEMA_VERSION.to_string(),
        bundle_id,
        recipe: draft.recipe.clone(),
        sanitized_notes: preview.sanitized_notes.clone(),
        consent_digest: consent.approved_preview_digest,
        bundle_sha256,
        offline_capable: true,
        auto_uploads: 0,
        network_calls: 0,
        planted_markers_leaked: 0,
    })
}

/// Strict eligibility classification for applying a recipe in isolation (never auto-installed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipeEligibility {
    EligibleVerified {
        auto_installed: bool,
        verified_independently: bool,
    },
    EligibleNeedsPhysicalVerification {
        auto_installed: bool,
        reason: String,
    },
    NearMatchRejected {
        reason: String,
    },
    StaleBuildOrFirmware {
        reason: String,
    },
    WithdrawnRejected {
        reason: String,
    },
    LifecycleBlocked {
        state: RecipeLifecycleState,
        reason: String,
    },
    RollbackPreconditionMissing {
        missing_backup_key: String,
    },
    NoMatch,
}

/// Evaluates whether `recipe` matches `component` and satisfies rollback preconditions.
///
/// Enforces zero automatic installation: requesting `request_auto_install == true` immediately
/// fails closed with [`DoctorError::AutoInstallForbidden`].
pub fn evaluate_recipe_eligibility(
    recipe: &HardwareFixRecipe,
    component: &SanitizedHardwareComponent,
    inventory_env: EvidenceEnvironmentKind,
    available_backups: &[String],
    request_auto_install: bool,
) -> Result<RecipeEligibility, DoctorError> {
    if request_auto_install {
        return Err(DoctorError::AutoInstallForbidden);
    }
    verify_recipe_signature(recipe, None)?;

    match recipe.lifecycle {
        RecipeLifecycleState::Withdrawn => {
            return Ok(RecipeEligibility::WithdrawnRejected {
                reason: recipe
                    .withdrawal_reason
                    .clone()
                    .unwrap_or_else(|| String::from("Recipe has been withdrawn.")),
            });
        }
        RecipeLifecycleState::Superseded
        | RecipeLifecycleState::Disputed
        | RecipeLifecycleState::Submitted => {
            return Ok(RecipeEligibility::LifecycleBlocked {
                state: recipe.lifecycle,
                reason: format!(
                    "Recipe lifecycle state `{}` blocks installation.",
                    recipe.lifecycle.as_str()
                ),
            });
        }
        RecipeLifecycleState::Reviewed | RecipeLifecycleState::Reproduced => {}
    }

    if recipe.target_component_kind != component.kind {
        return Ok(RecipeEligibility::NoMatch);
    }
    if !recipe
        .min_hardware
        .hardware_silicon_matches(&component.identity)
    {
        if recipe.min_hardware.is_near_model_of(&component.identity) {
            return Ok(RecipeEligibility::NearMatchRejected {
                reason: format!(
                    "Near-model match only (recipe {}:{}@{} vs observed {}:{}@{}); exact hardware ID required.",
                    recipe.min_hardware.vendor_id,
                    recipe.min_hardware.device_id,
                    recipe.min_hardware.revision,
                    component.identity.vendor_id,
                    component.identity.device_id,
                    component.identity.revision
                ),
            });
        }
        return Ok(RecipeEligibility::NoMatch);
    }

    let obs_os = normalize_version_token(&component.identity.os_build);
    let obs_fw = normalize_version_token(&component.identity.firmware_version);
    let os_matched = recipe
        .affected_os_builds
        .iter()
        .any(|b| normalize_version_token(b) == obs_os);
    let fw_matched = recipe
        .affected_firmware_versions
        .iter()
        .any(|f| normalize_version_token(f) == obs_fw);
    if !os_matched || !fw_matched {
        return Ok(RecipeEligibility::StaleBuildOrFirmware {
            reason: format!(
                "Observed os_build=`{obs_os}` / firmware=`{obs_fw}` outside recipe affected versions."
            ),
        });
    }

    for rb in &recipe.rollback_instructions {
        if !available_backups
            .iter()
            .any(|b| b == &rb.required_backup_key)
        {
            return Ok(RecipeEligibility::RollbackPreconditionMissing {
                missing_backup_key: rb.required_backup_key.clone(),
            });
        }
    }

    let has_matching_env_repro = recipe.independent_verifications.iter().any(|v| {
        v.reproduced_ok
            && v.tested_environment.can_certify_target(inventory_env)
            && v.tested_hardware
                .hardware_silicon_matches(&component.identity)
            && verify_independent_verification(recipe, v).is_ok()
    });
    if inventory_env.is_physical() && !has_matching_env_repro {
        return Ok(RecipeEligibility::EligibleNeedsPhysicalVerification {
            auto_installed: false,
            reason: String::from(
                "No independent physical-hardware reproduction exists; VM results never certify physical hardware.",
            ),
        });
    }

    Ok(RecipeEligibility::EligibleVerified {
        auto_installed: false,
        verified_independently: has_matching_env_repro,
    })
}

/// Isolated hardware fixture used to test declarative fix recipes safely without host mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolatedHardwareFixture {
    pub environment: EvidenceEnvironmentKind,
    pub component_kind: HardwareComponentKind,
    pub hardware: HardwareIdentifier,
    pub installed_drivers: Vec<String>,
    pub state: BTreeMap<String, String>,
    pub available_backups: Vec<String>,
}

impl IsolatedHardwareFixture {
    /// Deterministic SHA-256 digest of the fixture's complete declarative state map.
    pub fn state_sha256(&self) -> [u8; 32] {
        let mut out = String::new();
        for (k, v) in &self.state {
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        }
        sha256(out.as_bytes())
    }
}

/// Strict attribution binding an isolated trial result exclusively to the tested environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentAttribution {
    pub tested_environment: EvidenceEnvironmentKind,
    pub tested_hardware: HardwareIdentifier,
    pub generalizes_to_other_hardware: bool,
    pub vm_cannot_certify_physical: bool,
}

/// Auditable result of reproducing a [`HardwareFixRecipe`] in isolation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolationTrialOutcome {
    pub recipe_id: String,
    pub pre_state_sha256: [u8; 32],
    pub post_apply_state_sha256: [u8; 32],
    pub final_state_sha256: [u8; 32],
    pub applied_operations: usize,
    pub health_check_passed: bool,
    pub health_failure_reason: Option<String>,
    pub rolled_back: bool,
    pub state_restored_exactly: bool,
    pub auto_installed: bool,
    pub attributed_environment: EnvironmentAttribution,
}

/// Reproduces a signed declarative [`HardwareFixRecipe`] in isolation against `fixture`,
/// runs post-apply expected checks plus `health_check`, and automatically restores the exact
/// prior state on any failure while attributing results strictly to the tested environment.
pub fn reproduce_recipe_in_isolation<F>(
    recipe: &HardwareFixRecipe,
    fixture: &mut IsolatedHardwareFixture,
    health_check: F,
) -> Result<IsolationTrialOutcome, DoctorError>
where
    F: FnOnce(&BTreeMap<String, String>) -> Result<(), String>,
{
    verify_recipe_signature(recipe, None)?;

    let synthetic_comp = SanitizedHardwareComponent {
        component_key: format!(
            "{}:{}",
            fixture.component_kind.as_str(),
            fixture.hardware.canonical_key()
        ),
        kind: fixture.component_kind,
        label: String::from("isolated-fixture"),
        identity: fixture.hardware.clone(),
        driver_hint: None,
        features: Vec::new(),
        bus_path: None,
    };

    match evaluate_recipe_eligibility(
        recipe,
        &synthetic_comp,
        fixture.environment,
        &fixture.available_backups,
        false,
    )? {
        RecipeEligibility::EligibleVerified { .. }
        | RecipeEligibility::EligibleNeedsPhysicalVerification { .. } => {}
        RecipeEligibility::RollbackPreconditionMissing { missing_backup_key } => {
            return Err(DoctorError::RollbackPreconditionFailed {
                recipe_id: recipe.recipe_id.clone(),
                detail: format!("required rollback backup `{missing_backup_key}` is absent"),
            });
        }
        other => {
            return Err(DoctorError::RecipeNotEligible {
                recipe_id: recipe.recipe_id.clone(),
                reason: format!("{other:?}"),
            });
        }
    }

    for pre in &recipe.prerequisites {
        match pre {
            RecipePrerequisite::RequiredDriver(drv) => {
                if !fixture.installed_drivers.iter().any(|d| d == drv) {
                    return Err(DoctorError::RecipeNotEligible {
                        recipe_id: recipe.recipe_id.clone(),
                        reason: format!("missing required driver `{drv}`"),
                    });
                }
            }
            RecipePrerequisite::RequiredStateKey {
                key,
                expected_value,
            } => {
                if fixture.state.get(key).map(String::as_str) != Some(expected_value.as_str()) {
                    return Err(DoctorError::RecipeNotEligible {
                        recipe_id: recipe.recipe_id.clone(),
                        reason: format!(
                            "prerequisite state `{key}={expected_value}` not satisfied"
                        ),
                    });
                }
            }
            RecipePrerequisite::RollbackBackupPresent(bk) => {
                if !fixture.available_backups.iter().any(|b| b == bk) {
                    return Err(DoctorError::RollbackPreconditionFailed {
                        recipe_id: recipe.recipe_id.clone(),
                        detail: format!("prerequisite rollback backup `{bk}` missing"),
                    });
                }
            }
        }
    }
    for rb in &recipe.rollback_instructions {
        if let Some(ref expected_prior) = rb.restore_value
            && fixture.state.get(&rb.state_key).map(String::as_str) != Some(expected_prior.as_str())
        {
            return Err(DoctorError::RollbackPreconditionFailed {
                recipe_id: recipe.recipe_id.clone(),
                detail: format!(
                    "prior state for `{}` did not match expected rollback baseline `{expected_prior}`",
                    rb.state_key
                ),
            });
        }
    }

    let pre_state = fixture.state.clone();
    let pre_state_sha256 = fixture.state_sha256();
    for op in &recipe.operations {
        fixture.state.insert(op.state_key(), op.state_value());
    }
    let post_apply_state_sha256 = fixture.state_sha256();

    let mut failure_reason: Option<String> = None;
    for chk in &recipe.expected_results {
        if fixture.state.get(&chk.state_key).map(String::as_str)
            != Some(chk.expected_value.as_str())
        {
            failure_reason = Some(format!(
                "expected state `{}={}` was not reached",
                chk.state_key, chk.expected_value
            ));
            break;
        }
    }
    if failure_reason.is_none()
        && let Err(reason) = health_check(&fixture.state)
    {
        failure_reason = Some(reason);
    }

    let (health_check_passed, rolled_back) = if failure_reason.is_some() {
        for rb in &recipe.rollback_instructions {
            match &rb.restore_value {
                Some(v) => {
                    fixture.state.insert(rb.state_key.clone(), v.clone());
                }
                None => {
                    fixture.state.remove(&rb.state_key);
                }
            }
        }
        fixture.state = pre_state;
        (false, true)
    } else {
        (true, false)
    };

    let final_state_sha256 = fixture.state_sha256();
    Ok(IsolationTrialOutcome {
        recipe_id: recipe.recipe_id.clone(),
        pre_state_sha256,
        post_apply_state_sha256,
        final_state_sha256,
        applied_operations: recipe.operations.len(),
        health_check_passed,
        health_failure_reason: failure_reason,
        rolled_back,
        state_restored_exactly: rolled_back && final_state_sha256 == pre_state_sha256,
        auto_installed: false,
        attributed_environment: EnvironmentAttribution {
            tested_environment: fixture.environment,
            tested_hardware: fixture.hardware.normalized(),
            generalizes_to_other_hardware: false,
            vm_cannot_certify_physical: true,
        },
    })
}
