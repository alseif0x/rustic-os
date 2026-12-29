// SPDX-License-Identifier: Apache-2.0
//! Deterministic offline 200-photograph email-attachment fixture (`#264`),
//! exact MIME/Base64 encoding overhead calculation, and constraint trade-off planner.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::ActionMask;

use crate::living_objects::{
    ContentType, EffectClass, ExecutionLocation, LivingActionGrant, LivingObjectRegistry,
    ObjectHandlerDesc,
};

use super::executor::{
    DraftDeliveryState, MissionBranchStore, StagedEmailDraft, StagedFile, StepDispatchOutput,
};
use super::solver::plan_goal;
use super::{
    ActionEffectKind, ActionNode, ExecutionPlan, GoalConstraints, IntentGoal, LocalityPolicy,
    PlanError, PlanStep, StructuredGoalForm, TradeoffAlternative,
};

/// Canonical photograph count for the `#264` offline acceptance fixture.
pub const PHOTO_FIXTURE_COUNT: usize = 200;
/// Per-attachment MIME boundary + Content-Type/Disposition/Encoding header bytes.
pub const MIME_PART_HEADER_OVERHEAD_BYTES: usize = 184;
/// Top-level RFC 5322 email envelope + multipart boundary overhead bytes.
pub const MIME_ENVELOPE_OVERHEAD_BYTES: usize = 512;

/// Parsed deterministic header embedded inside each synthetic JPEG photo fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhotoHeader {
    pub photo_id: String,
    pub width_px: u32,
    pub height_px: u32,
    pub quality_pct: u8,
}

/// One deterministic synthetic photograph fixture with valid JPEG SOI/EOI framing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhotoFixture {
    pub photo_id: String,
    pub path: String,
    pub filename: String,
    pub revision_id: String,
    pub width_px: u32,
    pub height_px: u32,
    pub original_quality_pct: u8,
    pub bytes: Vec<u8>,
}

/// Exact MIME + Base64 wire-size accounting breakdown for an email attachment draft.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MimeSizeBreakdown {
    pub attachment_count: usize,
    pub raw_payload_bytes: usize,
    pub base64_encoded_bytes: usize,
    pub mime_overhead_bytes: usize,
    pub total_mime_bytes: usize,
    /// Total MIME size relative to raw payload in basis points (`10_000` = 1.00x, `13_700` ≈ 1.37x).
    pub overhead_ratio_bps: u64,
}

/// Structured manual request for planning an offline photo-batch local email draft.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhotoEmailDraftRequest {
    pub goal_id: String,
    pub recipient: String,
    pub subject: String,
    pub body: String,
    pub output_branch_scope: String,
    pub max_attachment_bytes: usize,
    pub min_quality_pct: u8,
    pub locality: LocalityPolicy,
    pub inference_enabled: bool,
}

/// Computes exact RFC 2045 Base64 (`+33.3%` + 76-char CRLF breaks) + MIME part & envelope overhead.
pub fn compute_mime_base64_size(
    attachment_raw_sizes: &[usize],
    subject_len: usize,
    body_len: usize,
) -> MimeSizeBreakdown {
    let mut raw_payload_bytes = 0usize;
    let mut base64_encoded_bytes = 0usize;
    let mut mime_overhead_bytes = MIME_ENVELOPE_OVERHEAD_BYTES
        .saturating_add(subject_len)
        .saturating_add(body_len);

    for &raw in attachment_raw_sizes {
        raw_payload_bytes = raw_payload_bytes.saturating_add(raw);
        let b64_core = raw.div_ceil(3).saturating_mul(4);
        let line_breaks = (b64_core / 76).saturating_mul(2);
        base64_encoded_bytes = base64_encoded_bytes
            .saturating_add(b64_core)
            .saturating_add(line_breaks);
        mime_overhead_bytes = mime_overhead_bytes.saturating_add(MIME_PART_HEADER_OVERHEAD_BYTES);
    }

    let total_mime_bytes = base64_encoded_bytes.saturating_add(mime_overhead_bytes);
    let overhead_ratio_bps = if raw_payload_bytes == 0 {
        10_000
    } else {
        ((total_mime_bytes as u128 * 10_000) / (raw_payload_bytes as u128)) as u64
    };

    MimeSizeBreakdown {
        attachment_count: attachment_raw_sizes.len(),
        raw_payload_bytes,
        base64_encoded_bytes,
        mime_overhead_bytes,
        total_mime_bytes,
        overhead_ratio_bps,
    }
}

/// Generates 200 deterministic JPEG-framed photograph fixtures (~12 KiB each, ~2.4 MiB raw,
/// ~3.3 MiB MIME/Base64) under `base_dir` (e.g. `"/work/photos"`).
pub fn generate_200_photo_fixtures(base_dir: &str) -> Vec<PhotoFixture> {
    let dir = base_dir.trim_end_matches('/');
    let mut fixtures = Vec::with_capacity(PHOTO_FIXTURE_COUNT);
    for idx in 1..=PHOTO_FIXTURE_COUNT {
        let photo_id = format!("photo-{idx:03}");
        let filename = format!("photo_{idx:03}.jpg");
        let path = format!("{dir}/{filename}");
        let revision_id = format!("rev-p{idx:03}-v1");
        let body_len = 11_600 + ((idx * 37) % 800);
        let bytes = encode_synthetic_jpeg(&photo_id, 2400, 1600, 95, body_len);
        fixtures.push(PhotoFixture {
            photo_id,
            path,
            filename,
            revision_id,
            width_px: 2400,
            height_px: 1600,
            original_quality_pct: 95,
            bytes,
        });
    }
    fixtures
}

/// Parses and validates a synthetic JPEG fixture's SOI, metadata header, and trailing EOI.
pub fn parse_photo_fixture_header(bytes: &[u8]) -> Option<PhotoHeader> {
    if bytes.len() < 16 {
        return None;
    }
    // JPEG SOI (FF D8 FF E0) and trailing EOI (FF D9).
    if bytes[0] != 0xFF
        || bytes[1] != 0xD8
        || bytes[2] != 0xFF
        || bytes[3] != 0xE0
        || bytes[bytes.len() - 2] != 0xFF
        || bytes[bytes.len() - 1] != 0xD9
    {
        return None;
    }
    let header_slice = &bytes[4..bytes.len().min(128)];
    let end_marker = header_slice.iter().position(|&b| b == b'\n')?;
    let header_str = core::str::from_utf8(&header_slice[..end_marker]).ok()?;
    let rest = header_str.strip_prefix("RUSTIC_PHOTO_V1|")?;

    let mut photo_id = None;
    let mut width_px = None;
    let mut height_px = None;
    let mut quality_pct = None;

    for part in rest.split('|') {
        if let Some(v) = part.strip_prefix("id=") {
            photo_id = Some(String::from(v));
        } else if let Some(v) = part.strip_prefix("w=") {
            width_px = v.parse::<u32>().ok();
        } else if let Some(v) = part.strip_prefix("h=") {
            height_px = v.parse::<u32>().ok();
        } else if let Some(v) = part.strip_prefix("q=") {
            quality_pct = v.parse::<u8>().ok();
        }
    }

    let q = quality_pct?;
    if q == 0 || q > 100 {
        return None;
    }
    Some(PhotoHeader {
        photo_id: photo_id?,
        width_px: width_px?,
        height_px: height_px?,
        quality_pct: q,
    })
}

/// Deterministically re-encodes a synthetic JPEG photo fixture at `target_quality_pct` (`10..=95`),
/// scaling payload length monotonically while preserving valid SOI/header/EOI readability.
pub fn transcode_photo_deterministic(orig_bytes: &[u8], target_quality_pct: u8) -> Option<Vec<u8>> {
    let hdr = parse_photo_fixture_header(orig_bytes)?;
    let q = target_quality_pct.clamp(10, 95);
    let new_body_len = estimate_transcoded_body_len(orig_bytes.len(), q);
    let (new_w, new_h) = if q >= 80 {
        (1600, 1066)
    } else if q >= 60 {
        (1280, 853)
    } else {
        (960, 640)
    };
    Some(encode_synthetic_jpeg(
        &hdr.photo_id,
        new_w,
        new_h,
        q,
        new_body_len,
    ))
}

/// Registers the authenticated offline handlers required for the 200-photo email draft workflow
/// (plus an optional remote external-link handler so tests can prove zero silent external upload).
pub fn register_photo_email_handlers(registry: &mut LivingObjectRegistry) {
    let handlers = [
        ObjectHandlerDesc {
            handler_id: String::from("org.rusticos.photos/resize_batch"),
            package_id: String::from("rustic-photos"),
            package_version: String::from("1.0.0"),
            publisher_id: String::from("pub:rusticos-core"),
            action_id: String::from("resize_photos_batch"),
            label: String::from("Resize & Re-encode Photos in Mission Branch"),
            schema_version: 1,
            supported_types: vec![ContentType::Jpeg, ContentType::Png],
            min_selection: 1,
            max_selection: PHOTO_FIXTURE_COUNT,
            max_bytes: 64 * 1024 * 1024,
            required_actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            required_scopes: Vec::new(),
            effect_class: EffectClass::LocalWrite,
            execution_location: ExecutionLocation::LocalDeterministic,
            confirmation_required: false,
            preview_template: String::from("Resize photos locally in mission branch"),
        },
        ObjectHandlerDesc {
            handler_id: String::from("org.rusticos.mail/create_local_draft"),
            package_id: String::from("rustic-mail"),
            package_version: String::from("1.0.0"),
            publisher_id: String::from("pub:rusticos-core"),
            action_id: String::from("create_local_email_draft"),
            label: String::from("Assemble Local Email Draft (No Send)"),
            schema_version: 1,
            supported_types: vec![ContentType::Jpeg, ContentType::PlainText],
            min_selection: 1,
            max_selection: PHOTO_FIXTURE_COUNT,
            max_bytes: 64 * 1024 * 1024,
            required_actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            required_scopes: Vec::new(),
            effect_class: EffectClass::LocalWrite,
            execution_location: ExecutionLocation::LocalDeterministic,
            confirmation_required: false,
            preview_template: String::from("Create local email draft without sending"),
        },
        ObjectHandlerDesc {
            handler_id: String::from("org.rusticos.cloud/upload_share_link"),
            package_id: String::from("rustic-cloud-link"),
            package_version: String::from("1.0.0"),
            publisher_id: String::from("pub:rusticos-optional"),
            action_id: String::from("upload_external_link"),
            label: String::from("Upload Photos to External Link"),
            schema_version: 1,
            supported_types: vec![ContentType::Jpeg],
            min_selection: 1,
            max_selection: PHOTO_FIXTURE_COUNT,
            max_bytes: 64 * 1024 * 1024,
            required_actions: ActionMask::READ,
            required_scopes: vec![String::from("service:net")],
            effect_class: EffectClass::RemoteEnrichment,
            execution_location: ExecutionLocation::RemoteModelEnrichment,
            confirmation_required: true,
            preview_template: String::from("Upload photos externally (requires remote grant)"),
        },
    ];
    for h in handlers {
        let _ = registry.register_handler(h);
    }
}

/// Deterministically plans the 200-photograph offline email-draft workflow (`inference_enabled: false`).
///
/// Accounts for exact MIME/Base64 encoding overhead (`+33%+`) before choosing quality,
/// stops at local draft creation (`allow_external_send = false`), and returns explicit
/// plain-language trade-off alternatives whenever size + quality cannot both be satisfied
/// (NEVER silently uploading to an external link!).
pub fn plan_email_photo_draft(
    req: &PhotoEmailDraftRequest,
    photos: &[PhotoFixture],
    registry: &LivingObjectRegistry,
    grant: &LivingActionGrant,
) -> Result<ExecutionPlan, PlanError> {
    if photos.is_empty() {
        return Err(PlanError::InvalidGoal {
            detail: String::from("photo list must not be empty"),
        });
    }
    if req.min_quality_pct == 0 || req.min_quality_pct > 95 {
        return Err(PlanError::InvalidGoal {
            detail: String::from("min_quality_pct must be within 1..=95"),
        });
    }

    // Find highest quality in [min_quality_pct..=95] whose measured MIME/Base64 size fits limit.
    let mut chosen_quality: Option<(u8, MimeSizeBreakdown)> = None;
    for q in (req.min_quality_pct..=95).rev() {
        let sizes: Vec<usize> = photos
            .iter()
            .map(|p| predicted_transcoded_total_bytes(p, q))
            .collect();
        let mime = compute_mime_base64_size(&sizes, req.subject.len(), req.body.len());
        if mime.total_mime_bytes <= req.max_attachment_bytes {
            chosen_quality = Some((q, mime));
            break;
        }
    }

    let Some((selected_q, selected_mime)) = chosen_quality else {
        // Compute exact minimum MIME size at the requested quality floor for honest trade-offs.
        let floor_sizes: Vec<usize> = photos
            .iter()
            .map(|p| predicted_transcoded_total_bytes(p, req.min_quality_pct))
            .collect();
        let floor_mime = compute_mime_base64_size(&floor_sizes, req.subject.len(), req.body.len());
        let split_drafts = floor_mime
            .total_mime_bytes
            .div_ceil(req.max_attachment_bytes.max(1))
            .max(2);

        // Find highest lower quality (if any down to 10%) that would fit inside the limit.
        let mut lower_q_suggestion = None;
        for q in (10..req.min_quality_pct).rev() {
            let sizes: Vec<usize> = photos
                .iter()
                .map(|p| predicted_transcoded_total_bytes(p, q))
                .collect();
            let mime = compute_mime_base64_size(&sizes, req.subject.len(), req.body.len());
            if mime.total_mime_bytes <= req.max_attachment_bytes {
                lower_q_suggestion = Some((q, mime.total_mime_bytes));
                break;
            }
        }

        let mut tradeoffs = vec![
            TradeoffAlternative {
                option_id: String::from("split-local-drafts"),
                title: format!(
                    "Split {} photos across {split_drafts} local email drafts",
                    photos.len()
                ),
                explanation: format!(
                    "Keeps quality >= {}% and 100% local offline execution by dividing the {} bytes (Base64+MIME) into {split_drafts} drafts each under {} bytes.",
                    req.min_quality_pct, floor_mime.total_mime_bytes, req.max_attachment_bytes
                ),
                requires_new_grant: false,
                leaves_device: false,
            },
            TradeoffAlternative {
                option_id: String::from("raise-attachment-limit"),
                title: format!(
                    "Increase attachment limit to at least {} bytes",
                    floor_mime.total_mime_bytes
                ),
                explanation: format!(
                    "At quality {}%, {} photos are {} raw bytes and {} bytes after Base64 (+33%) and MIME headers.",
                    req.min_quality_pct,
                    photos.len(),
                    floor_mime.raw_payload_bytes,
                    floor_mime.total_mime_bytes
                ),
                requires_new_grant: false,
                leaves_device: false,
            },
        ];

        if let Some((q, bytes)) = lower_q_suggestion {
            tradeoffs.push(TradeoffAlternative {
                option_id: format!("lower-quality-to-{q}"),
                title: format!("Lower minimum quality floor to {q}%"),
                explanation: format!(
                    "Fits all {} photos into one local draft ({bytes} MIME/Base64 bytes <= {} bytes) without leaving the device.",
                    photos.len(),
                    req.max_attachment_bytes
                ),
                requires_new_grant: false,
                leaves_device: false,
            });
        }

        tradeoffs.push(TradeoffAlternative {
            option_id: String::from("separate-external-link"),
            title: String::from("Start a separate explicitly-authorized external link workflow"),
            explanation: String::from(
                "No files were uploaded or sent externally. External hosting requires explicit remote disclosure approval in a separate workflow.",
            ),
            requires_new_grant: true,
            leaves_device: true,
        });

        return Err(PlanError::UnsatisfiableConstraints {
            summary: format!(
                "Cannot fit {} photos at quality >= {}% within {} bytes once Base64 (+33%) and MIME envelope overhead are included (minimum achievable: {} bytes). Waiting for human choice; zero external upload performed.",
                photos.len(),
                req.min_quality_pct,
                req.max_attachment_bytes,
                floor_mime.total_mime_bytes
            ),
            violated_constraints: vec![
                format!(
                    "mime_base64_size={} > max_attachment_bytes={}",
                    floor_mime.total_mime_bytes, req.max_attachment_bytes
                ),
                format!(
                    "min_quality_pct={} cannot be lowered automatically",
                    req.min_quality_pct
                ),
            ],
            tradeoffs,
            silent_external_fallback_refused: true,
        });
    };

    let input_paths: Vec<String> = photos.iter().map(|p| p.path.clone()).collect();
    let input_revisions: Vec<(String, String)> = photos
        .iter()
        .map(|p| (p.path.clone(), p.revision_id.clone()))
        .collect();

    let form = StructuredGoalForm {
        goal_id: req.goal_id.clone(),
        title: format!(
            "Prepare local email draft for {} ({} photos, q={selected_q}%, MIME={}B)",
            req.recipient,
            photos.len(),
            selected_mime.total_mime_bytes
        ),
        input_artifact_type: String::from("image/jpeg-batch"),
        target_artifact_type: String::from("mail/local-draft"),
        input_paths,
        input_revisions,
        output_branch_scope: req.output_branch_scope.clone(),
        locality: req.locality,
        inference_enabled: req.inference_enabled,
        constraints: GoalConstraints {
            max_steps: 4,
            max_cost_minor: 0,
            max_memory_bytes: 128 * 1024 * 1024,
            max_output_bytes: Some(req.max_attachment_bytes),
            min_quality_pct: Some(req.min_quality_pct),
            expected_file_count: Some(photos.len()),
            require_readable_outputs: true,
            forbid_silent_external_fallback: true,
        },
        preferred_route_id: None,
        allow_external_send: false,
        confirmed_by_human: true,
    };

    let nodes = vec![
        ActionNode {
            node_id: String::from("resize-photos"),
            handler_id: String::from("org.rusticos.photos/resize_batch"),
            action_id: String::from("resize_photos_batch"),
            label: format!(
                "Resize {} photos locally in branch (quality={selected_q}%)",
                photos.len()
            ),
            consumes_artifact: String::from("image/jpeg-batch"),
            produces_artifact: String::from("image/jpeg-resized-batch"),
            depends_on: Vec::new(),
            required_actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            required_scopes: Vec::new(),
            effect_class: EffectClass::LocalWrite,
            effect_kind: ActionEffectKind::StageInBranch,
            execution_location: ExecutionLocation::LocalDeterministic,
            requires_network: false,
            requires_inference: false,
            estimated_memory_bytes: 32 * 1024 * 1024,
            estimated_cost_minor: 0,
            estimated_duration_ms: 450,
            estimated_output_bytes: selected_mime.raw_payload_bytes,
            achieved_quality_pct: Some(selected_q),
            rollback_limit: String::from(
                "Fully reversible: writes only inside mission branch; originals untouched.",
            ),
            confirmation_required: false,
            route_tag: Some(String::from("local-photo-email-draft")),
        },
        ActionNode {
            node_id: String::from("create-draft"),
            handler_id: String::from("org.rusticos.mail/create_local_draft"),
            action_id: String::from("create_local_email_draft"),
            label: format!("Create local email draft for {} (no send)", req.recipient),
            consumes_artifact: String::from("image/jpeg-resized-batch"),
            produces_artifact: String::from("mail/local-draft"),
            depends_on: vec![String::from("resize-photos")],
            required_actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            required_scopes: Vec::new(),
            effect_class: EffectClass::LocalWrite,
            effect_kind: ActionEffectKind::DraftCreate,
            execution_location: ExecutionLocation::LocalDeterministic,
            requires_network: false,
            requires_inference: false,
            estimated_memory_bytes: 16 * 1024 * 1024,
            estimated_cost_minor: 0,
            estimated_duration_ms: 150,
            estimated_output_bytes: selected_mime.total_mime_bytes,
            achieved_quality_pct: Some(selected_q),
            rollback_limit: String::from(
                "Fully reversible: draft created locally only; sending requires separate approval.",
            ),
            confirmation_required: false,
            route_tag: Some(String::from("local-photo-email-draft")),
        },
        // Present in catalog to prove LocalOnly strictly excludes external upload fallback.
        ActionNode {
            node_id: String::from("upload-external-link"),
            handler_id: String::from("org.rusticos.cloud/upload_share_link"),
            action_id: String::from("upload_external_link"),
            label: String::from("Upload Photos to External Link"),
            consumes_artifact: String::from("image/jpeg-batch"),
            produces_artifact: String::from("mail/local-draft"),
            depends_on: Vec::new(),
            required_actions: ActionMask::READ,
            required_scopes: vec![String::from("service:net")],
            effect_class: EffectClass::RemoteEnrichment,
            effect_kind: ActionEffectKind::ExternalUpload,
            execution_location: ExecutionLocation::RemoteModelEnrichment,
            requires_network: true,
            requires_inference: false,
            estimated_memory_bytes: 8 * 1024 * 1024,
            estimated_cost_minor: 0,
            estimated_duration_ms: 1200,
            estimated_output_bytes: 2048,
            achieved_quality_pct: Some(95),
            rollback_limit: String::from("Irreversible once uploaded externally."),
            confirmation_required: true,
            route_tag: Some(String::from("external-upload")),
        },
    ];

    plan_goal(
        &IntentGoal::from_structured_form(form),
        registry,
        &nodes,
        grant,
    )
}

fn estimate_transcoded_body_len(orig_total_len: usize, quality_pct: u8) -> usize {
    let q = usize::from(quality_pct.clamp(10, 95));
    // Deterministic quadratic-like size curve: q=95 -> ~92%, q=80 -> ~66%, q=75 -> ~58%, q=50 -> ~30%.
    let scaled_num = (q * q * 75) / 10_000 + (q * 25) / 100;
    let body = (orig_total_len.saturating_mul(scaled_num)) / 100;
    body.max(900)
}

fn predicted_transcoded_total_bytes(photo: &PhotoFixture, quality_pct: u8) -> usize {
    let body_len = estimate_transcoded_body_len(photo.bytes.len(), quality_pct);
    let (w, h) = if quality_pct >= 80 {
        (1600u32, 1066u32)
    } else if quality_pct >= 60 {
        (1280, 853)
    } else {
        (960, 640)
    };
    let hdr = format!(
        "RUSTIC_PHOTO_V1|id={}|w={w}|h={h}|q={quality_pct}\n",
        photo.photo_id
    );
    4 + hdr.len() + body_len + 2
}

fn encode_synthetic_jpeg(
    photo_id: &str,
    width_px: u32,
    height_px: u32,
    quality_pct: u8,
    body_len: usize,
) -> Vec<u8> {
    let header =
        format!("RUSTIC_PHOTO_V1|id={photo_id}|w={width_px}|h={height_px}|q={quality_pct}\n");
    let mut bytes = Vec::with_capacity(4 + header.len() + body_len + 2);
    // Valid JPEG SOI + APP0 marker prefix so detect_content_type identifies ContentType::Jpeg.
    bytes.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]);
    bytes.extend_from_slice(header.as_bytes());
    let seed = photo_id.bytes().fold(0x5Au8, u8::wrapping_add);
    for i in 0..body_len {
        let mut v = seed
            .wrapping_add((i as u8).wrapping_mul(31))
            .wrapping_add(quality_pct);
        if v == 0xFF {
            v = 0xFE;
        }
        bytes.push(v);
    }
    // Valid JPEG EOI trailer.
    bytes.extend_from_slice(&[0xFF, 0xD9]);
    bytes
}

/// Built-in deterministic offline step runner for photo resizing and local email draft staging.
pub(super) fn builtin_step_runner(
    step: &PlanStep,
    plan: &ExecutionPlan,
    branch_store: &mut MissionBranchStore,
) -> Result<StepDispatchOutput, String> {
    match step.action_id.as_str() {
        "resize_photos_batch" => {
            let quality = step
                .achieved_quality_pct
                .or(plan.constraints.min_quality_pct)
                .unwrap_or(80);
            let originals: Vec<(String, Vec<u8>)> = branch_store
                .originals()
                .iter()
                .map(|(p, f)| (p.clone(), f.bytes.clone()))
                .collect();
            if originals.is_empty() {
                return Err(String::from("no original photo fixtures seeded in store"));
            }
            let mut produced = Vec::with_capacity(originals.len());
            for (orig_path, bytes) in originals {
                let filename = orig_path.rsplit('/').next().unwrap_or("photo.jpg");
                let transcoded = transcode_photo_deterministic(&bytes, quality)
                    .ok_or_else(|| format!("failed to transcode '{orig_path}'"))?;
                let staged_path = format!(
                    "{}work/photos_resized/{filename}",
                    branch_store.branch_prefix
                );
                branch_store
                    .write_branch_file(StagedFile {
                        path: staged_path.clone(),
                        revision_id: format!("resized-q{quality}"),
                        bytes: transcoded,
                        quality_pct: Some(quality),
                    })
                    .map_err(|e| format!("branch write failed: {}", e.code()))?;
                produced.push(staged_path);
            }
            Ok(StepDispatchOutput {
                tool_call_accepted: true,
                produced_paths: produced,
                draft_subject_len: 0,
                draft_body_len: 0,
                draft_created_only: true,
            })
        }
        "create_local_email_draft" => {
            let resized_paths: Vec<(String, usize)> = branch_store
                .branch_files()
                .iter()
                .filter(|(p, _)| p.ends_with(".jpg") || p.ends_with(".jpeg"))
                .map(|(p, f)| (p.clone(), f.bytes.len()))
                .collect();
            let raw_sizes: Vec<usize> = resized_paths.iter().map(|(_, len)| *len).collect();
            let subject = format!("Photo batch ({} images)", resized_paths.len());
            let body = format!(
                "Prepared {} resized photographs locally in mission branch {}. Draft only — review before sending.",
                resized_paths.len(),
                branch_store.mission_id
            );
            let mime = compute_mime_base64_size(&raw_sizes, subject.len(), body.len());
            let draft_path = format!("{}work/drafts/photo_batch.eml", branch_store.branch_prefix);
            let manifest = format!(
                "RUSTIC-LOCAL-DRAFT-V1\nSubject: {subject}\nAttachments: {}\nRawBytes: {}\nMimeBase64Bytes: {}\nDeliveryState: draft_created_only\n\n{body}\n",
                resized_paths.len(),
                mime.raw_payload_bytes,
                mime.total_mime_bytes
            );
            branch_store
                .write_branch_file(StagedFile {
                    path: draft_path.clone(),
                    revision_id: String::from("draft-v1"),
                    bytes: manifest.into_bytes(),
                    quality_pct: None,
                })
                .map_err(|e| format!("draft write failed: {}", e.code()))?;

            let attachment_paths: Vec<String> = resized_paths.into_iter().map(|(p, _)| p).collect();
            branch_store
                .record_draft(StagedEmailDraft {
                    draft_id: format!("draft-{}", plan.plan_id),
                    branch_path: draft_path.clone(),
                    to: String::from("recipient@example.local"),
                    subject: subject.clone(),
                    body: body.clone(),
                    attachment_paths,
                    raw_attachment_bytes: mime.raw_payload_bytes,
                    measured_mime_base64_bytes: mime.total_mime_bytes,
                    delivery_state: DraftDeliveryState::DraftCreatedOnly,
                })
                .map_err(|e| format!("draft record failed: {}", e.code()))?;

            Ok(StepDispatchOutput {
                tool_call_accepted: true,
                produced_paths: vec![draft_path],
                draft_subject_len: subject.len(),
                draft_body_len: body.len(),
                draft_created_only: true,
            })
        }
        _ => {
            let out_path = format!(
                "{}work/staged/{}.txt",
                branch_store.branch_prefix, step.node_id
            );
            let content = format!(
                "staged-step={} handler={}@{}\n",
                step.step_id, step.handler_id, step.handler_version
            );
            branch_store
                .write_branch_file(StagedFile {
                    path: out_path.clone(),
                    revision_id: String::from("staged-v1"),
                    bytes: content.into_bytes(),
                    quality_pct: step.achieved_quality_pct,
                })
                .map_err(|e| format!("branch write failed: {}", e.code()))?;
            Ok(StepDispatchOutput {
                tool_call_accepted: true,
                produced_paths: vec![out_path],
                draft_subject_len: 0,
                draft_body_len: 0,
                draft_created_only: true,
            })
        }
    }
}
