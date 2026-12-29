// SPDX-License-Identifier: Apache-2.0
//! Issue `#305` `.rcapsule` Reproducible App Environment Transfer (`rustic-rcapsule-v1`):
//! - Explicitly distinguishes [`CapsuleMode::PortableRecipe`] vs
//!   [`CapsuleMode::CompleteOfflineBundle`].
//! - Carries app identity, architecture (`x86_64`), ABI version, pinned dependency versions,
//!   SHA-256 integrity digests, provenance, SPDX licenses (referencing non-redistributable
//!   dependencies instead of bundling them), selected project files, scrubbed preferences,
//!   and strictly opt-in inert resume records (personal history excluded by default).
//! - Uses the unified [`SecretGrantScrubber`] so zero secrets, tokens, keys, active sessions,
//!   live processes, or `ADR-0002` source grants enter the capsule.
//! - Pre-execution inspector bounds unpack size (`MAX_CAPSULE_UNPACK_BYTES`), rejects path
//!   traversal, detects incompatible arch/ABI, unavailable dependency, and corrupt archives.
//! - Stages into a fresh isolated workspace on real `RusticFS`, cleans up interrupted/failed
//!   imports leaving existing user files byte-untouched, and refuses source-machine grants
//!   (`imported_grants_from_source == 0`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rusticfs::{BlockDevice, FileKind, FsckReport, RusticFs};

use super::manifest::{
    ScrubDecision, ScrubReason, ScrubSummary, SecretGrantScrubber, compute_fs_snapshot_digest,
    ensure_dir_tree, extract_json_bool, extract_json_string, hex_digest, json_str, live,
    parse_hex_digest, remove_tree_recursive, render_kv_json, validate_archive_rel_path,
    validate_workspace_root, write_file_chunked,
};
use super::{ArchiveEntryDigest, MAX_CAPSULE_UNPACK_BYTES, PortabilityError, RCAPSULE_SCHEMA_V1};

const RCAPSULE_MANIFEST_FILE: &str = "rcapsule-manifest.json";

/// Explicit distinction between lightweight recipe and self-contained offline bundle (`#305`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CapsuleMode {
    PortableRecipe,
    CompleteOfflineBundle,
}

impl CapsuleMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortableRecipe => "portable_recipe",
            Self::CompleteOfflineBundle => "complete_offline_bundle",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, PortabilityError> {
        match raw {
            "portable_recipe" => Ok(Self::PortableRecipe),
            "complete_offline_bundle" => Ok(Self::CompleteOfflineBundle),
            other => Err(PortabilityError::MalformedArchive(format!(
                "unknown capsule mode: {other}"
            ))),
        }
    }
}

/// Build and source provenance carried in [`RcapsuleManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsuleProvenance {
    pub source_repo: String,
    pub commit_or_tag: String,
    pub built_by: String,
    pub reproducible_build_digest: String,
    pub created_utc: String,
}

/// Pinned dependency descriptor with SPDX license and redistributability rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsuleDependency {
    pub name: String,
    pub pinned_version: String,
    pub sha256_hex: String,
    pub spdx_license: String,
    pub redistributable: bool,
    pub bundled_in_archive: bool,
    pub bundle_rel_path: Option<String>,
    pub external_reference: Option<String>,
    pub artifact_bytes: Option<Vec<u8>>,
}

/// Strictly inert opt-in resume pointer (personal history excluded by default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsuleResumeRecord {
    pub doc_rel_path: String,
    pub cursor_line: u32,
    pub cursor_col: u32,
    pub scroll_top: u32,
    pub inert_only: bool,
}

/// Source specification used to pack an `.rcapsule` from a real `RusticFs<S>` workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcapsuleSource {
    pub capsule_id: String,
    pub source_root: String,
    pub app_id: String,
    pub app_version: String,
    pub app_spdx_license: String,
    pub target_arch: String,
    pub abi_version: String,
    pub provenance: CapsuleProvenance,
    pub dependencies: Vec<CapsuleDependency>,
    pub selected_project_files: Vec<(String, String, String)>,
    pub preferences: BTreeMap<String, String>,
    pub resume_records: Vec<CapsuleResumeRecord>,
    pub requested_target_capabilities: Vec<String>,
    pub source_runtime_grants_or_sessions: Vec<String>,
}

/// Options controlling `.rcapsule` packing behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsulePackOptions {
    pub mode: CapsuleMode,
    /// Strictly opt-in: defaults to `false` so personal history / resume pointers stay excluded.
    pub include_personal_history: bool,
}

impl CapsulePackOptions {
    pub const fn portable_recipe() -> Self {
        Self {
            mode: CapsuleMode::PortableRecipe,
            include_personal_history: false,
        }
    }

    pub const fn complete_offline_bundle() -> Self {
        Self {
            mode: CapsuleMode::CompleteOfflineBundle,
            include_personal_history: false,
        }
    }
}

/// Versioned `.rcapsule` manifest (`rustic-rcapsule-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcapsuleManifest {
    pub schema_version: String,
    pub capsule_id: String,
    pub mode: CapsuleMode,
    pub app_id: String,
    pub app_version: String,
    pub app_spdx_license: String,
    pub target_arch: String,
    pub abi_version: String,
    pub provenance: CapsuleProvenance,
    pub dependencies: Vec<CapsuleDependency>,
    pub project_files: Vec<ArchiveEntryDigest>,
    pub preferences: BTreeMap<String, String>,
    pub personal_history_included: bool,
    pub resume_records: Vec<CapsuleResumeRecord>,
    pub requested_target_capabilities: Vec<String>,
    pub total_unpacked_bytes: u64,
    pub source_grants_exported: usize,
    pub requires_fresh_target_grants: bool,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub manifest_sha256: [u8; 32],
}

/// Complete `.rcapsule` archive combining canonical JSON manifest + payload entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcapsuleArchive {
    pub manifest: RcapsuleManifest,
    pub manifest_json: String,
    pub entries: BTreeMap<String, Vec<u8>>,
}

/// Auditable report returned by [`pack_rcapsule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcapsulePackReport {
    pub schema_version: String,
    pub mode: CapsuleMode,
    pub bundled_dependency_count: usize,
    pub referenced_non_redistributable_deps: Vec<String>,
    pub personal_history_included: bool,
    pub source_digest_before: [u8; 32],
    pub source_digest_after: [u8; 32],
    pub source_unchanged: bool,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub source_grants_exported: usize,
    pub scrub_summary: ScrubSummary,
}

/// Target host environment used by the pre-execution `.rcapsule` inspector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetHostProfile {
    pub arch: String,
    pub abi_version: String,
    pub available_dependencies: BTreeMap<String, String>,
    pub max_unpack_bytes: u64,
}

impl TargetHostProfile {
    pub fn x86_64_default() -> Self {
        Self {
            arch: "x86_64".to_string(),
            abi_version: "rustic-abi-v1".to_string(),
            available_dependencies: BTreeMap::new(),
            max_unpack_bytes: MAX_CAPSULE_UNPACK_BYTES,
        }
    }
}

/// Severity of a pre-execution inspection finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InspectionSeverity {
    Info,
    Warning,
    Blocking,
}

/// Structured finding returned by [`inspect_rcapsule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectionFinding {
    pub severity: InspectionSeverity,
    pub code: &'static str,
    pub detail: String,
}

/// Pre-execution inspection result produced before unpacking a single byte on the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcapsuleInspectionReport {
    pub schema_version: String,
    pub mode: CapsuleMode,
    pub safe_to_stage: bool,
    pub declared_unpack_bytes: u64,
    pub actual_unpack_bytes: u64,
    pub verified_entry_count: usize,
    pub missing_dependencies: Vec<String>,
    pub non_redistributable_references: Vec<String>,
    pub required_fresh_grants: Vec<String>,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub findings: Vec<InspectionFinding>,
}

/// Options for staging an `.rcapsule` into an isolated target workspace on real `RusticFS`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RcapsuleStageOptions {
    pub attempted_source_grants: Vec<String>,
    pub interrupt_after_entries: Option<usize>,
}

/// Auditable result of staging an `.rcapsule` into a fresh isolated `RusticFS` workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcapsuleStageReport {
    pub schema_version: String,
    pub mode: CapsuleMode,
    pub workspace_root: String,
    pub staged_files_verified: usize,
    pub imported_grants_from_source: usize,
    pub requires_fresh_grants: bool,
    pub required_fresh_grants: Vec<String>,
    pub personal_history_restored: bool,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub fsck_clean: bool,
    pub fsck_report: FsckReport,
}

/// Packs an `.rcapsule` archive from a real `RusticFs<S>` workspace using the unified
/// [`SecretGrantScrubber`] and proving source immutability.
pub fn pack_rcapsule<S: BlockDevice>(
    source_fs: &RusticFs<S>,
    source: &RcapsuleSource,
    opts: CapsulePackOptions,
) -> Result<(RcapsuleArchive, RcapsulePackReport), PortabilityError> {
    if source.app_id.trim().is_empty()
        || source.target_arch.trim().is_empty()
        || source.abi_version.trim().is_empty()
    {
        return Err(PortabilityError::InvalidArgument(
            "app_id, target_arch, and abi_version must be non-empty",
        ));
    }
    let src_root = validate_workspace_root(&source.source_root)?;
    let source_before = compute_fs_snapshot_digest(source_fs, &src_root)?;

    let mut scrub = ScrubSummary::default();
    let mut entries = BTreeMap::new();
    let mut project_files = Vec::new();
    let mut manifest_deps = Vec::new();
    let mut bundled_dep_count = 0usize;
    let mut non_redist_refs = Vec::new();

    for rt in &source.source_runtime_grants_or_sessions {
        let r = SecretGrantScrubber::inspect_path(rt)
            .or_else(|| SecretGrantScrubber::inspect_bytes(rt.as_bytes()))
            .unwrap_or(ScrubReason::AuthorityGrantOrCapability);
        scrub.record(rt.clone(), "source_runtime", r);
    }

    for (fs_path, rel_path, media_type) in &source.selected_project_files {
        let bytes = source_fs.read_all(live(fs_path))?;
        if let ScrubDecision::Excluded(r) =
            SecretGrantScrubber::classify_entry(fs_path, &bytes, false)
        {
            scrub.record(fs_path.clone(), "project_files", r);
            continue;
        }
        let safe_rel = validate_archive_rel_path(rel_path)?;
        if let Some(r) = SecretGrantScrubber::inspect_path(&safe_rel) {
            scrub.record(fs_path.clone(), "project_files", r);
            continue;
        }
        project_files.push(ArchiveEntryDigest {
            archive_path: safe_rel.clone(),
            sha256_hex: hex_digest(&sha256(&bytes)),
            size_bytes: bytes.len() as u64,
            media_type: media_type.clone(),
            category: "project_file".to_string(),
        });
        entries.insert(safe_rel, bytes);
    }

    for dep in &source.dependencies {
        if dep.spdx_license.trim().is_empty() {
            return Err(PortabilityError::InvalidArgument(
                "every dependency must carry an SPDX license identifier",
            ));
        }
        let mut clean = dep.clone();
        clean.artifact_bytes = None;
        if !dep.redistributable {
            clean.bundled_in_archive = false;
            clean.bundle_rel_path = None;
            if clean.external_reference.is_none() {
                clean.external_reference = Some(format!(
                    "external-ref:{}@{} ({})",
                    dep.name, dep.pinned_version, dep.spdx_license
                ));
            }
            non_redist_refs.push(format!("{}@{}", dep.name, dep.pinned_version));
        } else if opts.mode == CapsuleMode::CompleteOfflineBundle {
            let blob = dep.artifact_bytes.as_ref().ok_or(PortabilityError::InvalidArgument(
                "CompleteOfflineBundle requires artifact_bytes for redistributable dependencies",
            ))?;
            if hex_digest(&sha256(blob)) != dep.sha256_hex {
                return Err(PortabilityError::DigestMismatch {
                    path: format!("deps/{}-{}", dep.name, dep.pinned_version),
                });
            }
            let rel = validate_archive_rel_path(&format!(
                "deps/{}-{}.pkg",
                dep.name, dep.pinned_version
            ))?;
            if let Some(reason) = SecretGrantScrubber::inspect_bytes(blob) {
                return Err(PortabilityError::SecretOrGrantLeakDetected { path: rel, reason });
            }
            entries.insert(rel.clone(), blob.clone());
            clean.bundled_in_archive = true;
            clean.bundle_rel_path = Some(rel);
            bundled_dep_count += 1;
        } else {
            clean.bundled_in_archive = false;
            clean.bundle_rel_path = None;
        }
        manifest_deps.push(clean);
    }

    let clean_prefs =
        SecretGrantScrubber::scrub_kv_map("preferences", &source.preferences, &mut scrub);
    let mut kept_resume = Vec::new();
    if opts.include_personal_history {
        for rec in &source.resume_records {
            if let Some(r) = SecretGrantScrubber::inspect_path(&rec.doc_rel_path) {
                scrub.record(rec.doc_rel_path.clone(), "resume_records", r);
                continue;
            }
            kept_resume.push(CapsuleResumeRecord {
                doc_rel_path: validate_archive_rel_path(&rec.doc_rel_path)?,
                cursor_line: rec.cursor_line,
                cursor_col: rec.cursor_col,
                scroll_top: rec.scroll_top,
                inert_only: true,
            });
        }
    }

    let total_unpacked_bytes = entries
        .values()
        .map(|b| b.len() as u64)
        .fold(0u64, u64::saturating_add);
    if total_unpacked_bytes > MAX_CAPSULE_UNPACK_BYTES {
        return Err(PortabilityError::UnpackSizeLimitExceeded {
            required_bytes: total_unpacked_bytes,
            max_bytes: MAX_CAPSULE_UNPACK_BYTES,
        });
    }

    let mut manifest = RcapsuleManifest {
        schema_version: RCAPSULE_SCHEMA_V1.to_string(),
        capsule_id: source.capsule_id.clone(),
        mode: opts.mode,
        app_id: source.app_id.clone(),
        app_version: source.app_version.clone(),
        app_spdx_license: source.app_spdx_license.clone(),
        target_arch: source.target_arch.clone(),
        abi_version: source.abi_version.clone(),
        provenance: source.provenance.clone(),
        dependencies: manifest_deps,
        project_files,
        preferences: clean_prefs,
        personal_history_included: opts.include_personal_history && !kept_resume.is_empty(),
        resume_records: kept_resume,
        requested_target_capabilities: source.requested_target_capabilities.clone(),
        total_unpacked_bytes,
        source_grants_exported: 0,
        requires_fresh_target_grants: true,
        leaked_secret_count: 0,
        leaked_grant_count: 0,
        manifest_sha256: [0u8; 32],
    };
    let manifest_json = render_rcapsule_manifest_json(&manifest);
    manifest.manifest_sha256 = sha256(manifest_json.as_bytes());

    let mut audit_map = entries.clone();
    audit_map.insert(
        RCAPSULE_MANIFEST_FILE.into(),
        manifest_json.as_bytes().to_vec(),
    );
    let audit = SecretGrantScrubber::audit_entries(&audit_map);
    if !audit.is_clean()
        && let Some(first) = audit.findings.first()
    {
        return Err(PortabilityError::SecretOrGrantLeakDetected {
            path: first.archive_path.clone(),
            reason: first.reason,
        });
    }

    let source_after = compute_fs_snapshot_digest(source_fs, &src_root)?;
    if source_before != source_after {
        return Err(PortabilityError::SourceModifiedDuringExport);
    }

    let archive = RcapsuleArchive {
        manifest: manifest.clone(),
        manifest_json,
        entries,
    };
    let report = RcapsulePackReport {
        schema_version: RCAPSULE_SCHEMA_V1.to_string(),
        mode: opts.mode,
        bundled_dependency_count: bundled_dep_count,
        referenced_non_redistributable_deps: non_redist_refs,
        personal_history_included: manifest.personal_history_included,
        source_digest_before: source_before,
        source_digest_after: source_after,
        source_unchanged: source_before == source_after,
        leaked_secret_count: audit.leaked_secret_count,
        leaked_grant_count: audit.leaked_grant_count,
        source_grants_exported: 0,
        scrub_summary: scrub,
    };
    Ok((archive, report))
}

/// Pre-execution inspector validating an `.rcapsule` archive BEFORE unpacking any byte to disk.
pub fn inspect_rcapsule(
    archive: &RcapsuleArchive,
    host: &TargetHostProfile,
) -> Result<RcapsuleInspectionReport, PortabilityError> {
    let m = &archive.manifest;
    if m.schema_version != RCAPSULE_SCHEMA_V1 {
        return Err(PortabilityError::UnsupportedSchemaVersion(
            m.schema_version.clone(),
        ));
    }
    let json_schema = extract_json_string(&archive.manifest_json, "schema")
        .ok_or_else(|| PortabilityError::MalformedArchive("manifest JSON missing schema".into()))?;
    if json_schema != RCAPSULE_SCHEMA_V1 {
        return Err(PortabilityError::MalformedArchive(format!(
            "manifest JSON schema mismatch: {json_schema}"
        )));
    }
    let json_mode = extract_json_string(&archive.manifest_json, "mode")
        .ok_or_else(|| PortabilityError::MalformedArchive("manifest JSON missing mode".into()))?;
    if CapsuleMode::parse(&json_mode)? != m.mode {
        return Err(PortabilityError::MalformedArchive(
            "manifest mode mismatch".into(),
        ));
    }
    if sha256(archive.manifest_json.as_bytes()) != m.manifest_sha256 {
        return Err(PortabilityError::DigestMismatch {
            path: RCAPSULE_MANIFEST_FILE.into(),
        });
    }
    if extract_json_bool(&archive.manifest_json, "requires_fresh_target_grants") != Some(true)
        || m.source_grants_exported != 0
        || !m.requires_fresh_target_grants
    {
        return Err(PortabilityError::SourceGrantsForbidden);
    }

    for path in archive.entries.keys() {
        validate_archive_rel_path(path)?;
    }
    for f in &m.project_files {
        validate_archive_rel_path(&f.archive_path)?;
    }
    for dep in &m.dependencies {
        if let Some(rel) = &dep.bundle_rel_path {
            validate_archive_rel_path(rel)?;
        }
    }

    let actual_unpack_bytes = archive
        .entries
        .values()
        .map(|b| b.len() as u64)
        .fold(0u64, u64::saturating_add);
    let limit = host.max_unpack_bytes.min(MAX_CAPSULE_UNPACK_BYTES);
    if actual_unpack_bytes > limit || m.total_unpacked_bytes > limit {
        return Err(PortabilityError::UnpackSizeLimitExceeded {
            required_bytes: actual_unpack_bytes.max(m.total_unpacked_bytes),
            max_bytes: limit,
        });
    }
    if m.target_arch != host.arch {
        return Err(PortabilityError::IncompatibleArchitecture {
            expected: host.arch.clone(),
            found: m.target_arch.clone(),
        });
    }
    if m.abi_version != host.abi_version {
        return Err(PortabilityError::IncompatibleAbiVersion {
            expected: host.abi_version.clone(),
            found: m.abi_version.clone(),
        });
    }

    let mut expected_keys = BTreeMap::new();
    let mut missing_deps = Vec::new();
    let mut non_redist_refs = Vec::new();
    for f in &m.project_files {
        let _ = parse_hex_digest(&f.sha256_hex)?;
        expected_keys.insert(f.archive_path.clone(), f.sha256_hex.clone());
    }
    for dep in &m.dependencies {
        let _ = parse_hex_digest(&dep.sha256_hex)?;
        if !dep.redistributable {
            if dep.bundled_in_archive || dep.bundle_rel_path.is_some() {
                return Err(PortabilityError::MalformedArchive(format!(
                    "non-redistributable dependency '{}' must not be bundled",
                    dep.name
                )));
            }
            non_redist_refs.push(format!(
                "{}@{} ({})",
                dep.name, dep.pinned_version, dep.spdx_license
            ));
            check_host_dependency(host, dep, &mut missing_deps)?;
        } else if m.mode == CapsuleMode::CompleteOfflineBundle {
            let rel = dep.bundle_rel_path.as_ref().ok_or_else(|| {
                PortabilityError::MalformedArchive(format!(
                    "offline bundle missing bundle_rel_path for '{}'",
                    dep.name
                ))
            })?;
            expected_keys.insert(rel.clone(), dep.sha256_hex.clone());
        } else {
            check_host_dependency(host, dep, &mut missing_deps)?;
        }
    }

    if archive.entries.len() != expected_keys.len() {
        return Err(PortabilityError::MalformedArchive(format!(
            "archive entry count ({}) != manifest ({})",
            archive.entries.len(),
            expected_keys.len()
        )));
    }
    for (rel, expected_sha) in &expected_keys {
        let bytes = archive.entries.get(rel).ok_or_else(|| {
            PortabilityError::MalformedArchive(format!("missing archive payload '{rel}'"))
        })?;
        if hex_digest(&sha256(bytes)) != *expected_sha {
            return Err(PortabilityError::DigestMismatch { path: rel.clone() });
        }
    }

    let mut audit_map = archive.entries.clone();
    audit_map.insert(
        RCAPSULE_MANIFEST_FILE.into(),
        archive.manifest_json.as_bytes().to_vec(),
    );
    let audit = SecretGrantScrubber::audit_entries(&audit_map);
    if !audit.is_clean()
        && let Some(first) = audit.findings.first()
    {
        return Err(PortabilityError::SecretOrGrantLeakDetected {
            path: first.archive_path.clone(),
            reason: first.reason,
        });
    }

    let mut findings = Vec::new();
    if !non_redist_refs.is_empty() {
        findings.push(InspectionFinding {
            severity: InspectionSeverity::Info,
            code: "non_redistributable_referenced",
            detail: format!(
                "{} non-redistributable deps referenced",
                non_redist_refs.len()
            ),
        });
    }
    if !m.requested_target_capabilities.is_empty() {
        findings.push(InspectionFinding {
            severity: InspectionSeverity::Info,
            code: "fresh_grants_required",
            detail: format!(
                "{} target grants require fresh ADR-0002 approval",
                m.requested_target_capabilities.len()
            ),
        });
    }
    Ok(RcapsuleInspectionReport {
        schema_version: m.schema_version.clone(),
        mode: m.mode,
        safe_to_stage: true,
        declared_unpack_bytes: m.total_unpacked_bytes,
        actual_unpack_bytes,
        verified_entry_count: expected_keys.len(),
        missing_dependencies: missing_deps,
        non_redistributable_references: non_redist_refs,
        required_fresh_grants: m.requested_target_capabilities.clone(),
        leaked_secret_count: audit.leaked_secret_count,
        leaked_grant_count: audit.leaked_grant_count,
        findings,
    })
}

/// Stages a validated `.rcapsule` into a fresh isolated workspace on real `RusticFs<D>`,
/// refusing source-machine grants and cleaning up partial files on interrupted/failed imports.
pub fn stage_rcapsule_into_workspace<D: BlockDevice>(
    target_fs: &mut RusticFs<D>,
    workspace_root: &str,
    archive: &RcapsuleArchive,
    host: &TargetHostProfile,
    opts: &RcapsuleStageOptions,
    tick: u64,
) -> Result<RcapsuleStageReport, PortabilityError> {
    if !opts.attempted_source_grants.is_empty() {
        return Err(PortabilityError::SourceGrantsForbidden);
    }
    let root = validate_workspace_root(workspace_root)?;
    let inspection = inspect_rcapsule(archive, host)?;
    if !inspection.safe_to_stage {
        return Err(PortabilityError::MalformedArchive(
            "failed inspection".into(),
        ));
    }
    if let Ok(st) = target_fs.lstat(live(&root))
        && (st.kind != FileKind::Directory || !target_fs.readdir(live(&root))?.is_empty())
    {
        return Err(PortabilityError::ForbiddenPath(format!(
            "staging workspace '{root}' already exists and is non-empty"
        )));
    }

    match perform_isolated_staging(target_fs, &root, archive, opts, tick) {
        Ok(verified_count) => {
            target_fs.sync()?;
            let fsck_report = target_fs.fsck()?;
            let audit = SecretGrantScrubber::audit_exported_tree(target_fs, &root)?;
            if !audit.is_clean() {
                let _ = remove_tree_recursive(target_fs, &root, tick.saturating_add(1000));
                let _ = target_fs.sync();
                let first = &audit.findings[0];
                return Err(PortabilityError::SecretOrGrantLeakDetected {
                    path: first.archive_path.clone(),
                    reason: first.reason,
                });
            }
            Ok(RcapsuleStageReport {
                schema_version: RCAPSULE_SCHEMA_V1.to_string(),
                mode: archive.manifest.mode,
                workspace_root: root,
                staged_files_verified: verified_count,
                imported_grants_from_source: 0,
                requires_fresh_grants: true,
                required_fresh_grants: inspection.required_fresh_grants,
                personal_history_restored: archive.manifest.personal_history_included,
                leaked_secret_count: audit.leaked_secret_count,
                leaked_grant_count: audit.leaked_grant_count,
                fsck_clean: true,
                fsck_report,
            })
        }
        Err(err) => {
            let _ = remove_tree_recursive(target_fs, &root, tick.saturating_add(1000));
            let _ = target_fs.sync();
            Err(err)
        }
    }
}

/// Writes an `.rcapsule` archive bundle into a transfer directory on real `RusticFs<D>`.
pub fn write_rcapsule_to_fs<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    bundle_dir: &str,
    archive: &RcapsuleArchive,
    tick: u64,
) -> Result<(), PortabilityError> {
    let dir = validate_workspace_root(bundle_dir)?;
    ensure_dir_tree(fs, &dir, tick)?;
    write_file_chunked(
        fs,
        &format!("{dir}/{RCAPSULE_MANIFEST_FILE}"),
        archive.manifest_json.as_bytes(),
        4096,
        tick,
    )?;
    for (idx, (rel, bytes)) in archive.entries.iter().enumerate() {
        let safe = validate_archive_rel_path(rel)?;
        write_file_chunked(
            fs,
            &format!("{dir}/{safe}"),
            bytes,
            4096,
            tick.saturating_add(idx as u64 + 1),
        )?;
    }
    fs.sync()?;
    Ok(())
}

/// Reloads an `.rcapsule` archive from a transfer directory on real `RusticFs<D>`.
pub fn read_rcapsule_from_fs<D: BlockDevice>(
    fs: &RusticFs<D>,
    bundle_dir: &str,
    expected_manifest: &RcapsuleManifest,
) -> Result<RcapsuleArchive, PortabilityError> {
    let dir = validate_workspace_root(bundle_dir)?;
    let manifest_bytes = fs.read_all(live(&format!("{dir}/{RCAPSULE_MANIFEST_FILE}")))?;
    let manifest_json = String::from_utf8(manifest_bytes)
        .map_err(|_| PortabilityError::MalformedArchive("rcapsule manifest not UTF-8".into()))?;
    let mut entries = BTreeMap::new();
    for f in &expected_manifest.project_files {
        let safe = validate_archive_rel_path(&f.archive_path)?;
        entries.insert(safe.clone(), fs.read_all(live(&format!("{dir}/{safe}")))?);
    }
    for dep in &expected_manifest.dependencies {
        if let Some(rel) = &dep.bundle_rel_path {
            let safe = validate_archive_rel_path(rel)?;
            entries.insert(safe.clone(), fs.read_all(live(&format!("{dir}/{safe}")))?);
        }
    }
    Ok(RcapsuleArchive {
        manifest: expected_manifest.clone(),
        manifest_json,
        entries,
    })
}

fn perform_isolated_staging<D: BlockDevice>(
    target_fs: &mut RusticFs<D>,
    root: &str,
    archive: &RcapsuleArchive,
    opts: &RcapsuleStageOptions,
    tick: u64,
) -> Result<usize, PortabilityError> {
    ensure_dir_tree(target_fs, root, tick)?;
    let mut written = 0usize;
    let total = archive.entries.len();

    for (idx, (rel, bytes)) in archive.entries.iter().enumerate() {
        if opts
            .interrupt_after_entries
            .is_some_and(|lim| written >= lim)
        {
            return Err(PortabilityError::Interrupted {
                checkpoint_id: format!("rcapsule-stage-{written}"),
                completed_entries: written,
                remaining_entries: total.saturating_sub(written),
            });
        }
        let safe = validate_archive_rel_path(rel)?;
        let dest_path = format!("{root}/{safe}");
        write_file_chunked(
            target_fs,
            &dest_path,
            bytes,
            4096,
            tick.saturating_add(idx as u64 + 1),
        )?;
        if sha256(&target_fs.read_all(live(&dest_path))?) != sha256(bytes) {
            return Err(PortabilityError::DigestMismatch { path: dest_path });
        }
        written += 1;
    }

    if !archive.manifest.preferences.is_empty() {
        let prefs = render_kv_json(&archive.manifest.preferences);
        write_file_chunked(
            target_fs,
            &format!("{root}/.rcapsule-preferences.json"),
            prefs.as_bytes(),
            4096,
            tick,
        )?;
    }
    if archive.manifest.personal_history_included && !archive.manifest.resume_records.is_empty() {
        let rows: Vec<String> = archive
            .manifest
            .resume_records
            .iter()
            .map(|r| {
                format!(
                    "  {{\"doc_rel_path\": {}, \"cursor_line\": {}, \"cursor_col\": {}, \"scroll_top\": {}, \"inert_only\": true}}",
                    json_str(&r.doc_rel_path), r.cursor_line, r.cursor_col, r.scroll_top
                )
            })
            .collect();
        let body = format!("[\n{}\n]\n", rows.join(",\n"));
        write_file_chunked(
            target_fs,
            &format!("{root}/.rcapsule-resume.json"),
            body.as_bytes(),
            4096,
            tick,
        )?;
    }
    write_file_chunked(
        target_fs,
        &format!("{root}/{RCAPSULE_MANIFEST_FILE}"),
        archive.manifest_json.as_bytes(),
        4096,
        tick,
    )?;
    Ok(written)
}

fn check_host_dependency(
    host: &TargetHostProfile,
    dep: &CapsuleDependency,
    missing: &mut Vec<String>,
) -> Result<(), PortabilityError> {
    match host.available_dependencies.get(&dep.name) {
        Some(v) if v == &dep.pinned_version => Ok(()),
        Some(v) => {
            missing.push(format!("{}@{} (found {v})", dep.name, dep.pinned_version));
            Err(PortabilityError::UnavailableDependency {
                name: dep.name.clone(),
                version: dep.pinned_version.clone(),
                reason: format!("host has '{v}', need pinned '{}'", dep.pinned_version),
            })
        }
        None => {
            missing.push(format!("{}@{}", dep.name, dep.pinned_version));
            Err(PortabilityError::UnavailableDependency {
                name: dep.name.clone(),
                version: dep.pinned_version.clone(),
                reason: if dep.redistributable {
                    "pinned dependency not available on target host".to_string()
                } else {
                    format!(
                        "non-redistributable ({}) must be installed separately",
                        dep.spdx_license
                    )
                },
            })
        }
    }
}

fn render_rcapsule_manifest_json(m: &RcapsuleManifest) -> String {
    let dep_rows: Vec<String> = m
        .dependencies
        .iter()
        .map(|d| {
            let b = d.bundle_rel_path.as_deref().map(json_str).unwrap_or_else(|| "null".into());
            let e = d.external_reference.as_deref().map(json_str).unwrap_or_else(|| "null".into());
            format!(
                "    {{\"name\": {}, \"pinned_version\": {}, \"sha256\": {}, \"spdx_license\": {}, \"redistributable\": {}, \"bundled_in_archive\": {}, \"bundle_rel_path\": {}, \"external_reference\": {}}}",
                json_str(&d.name), json_str(&d.pinned_version), json_str(&d.sha256_hex),
                json_str(&d.spdx_license), d.redistributable, d.bundled_in_archive, b, e
            )
        })
        .collect();
    let file_rows: Vec<String> = m
        .project_files
        .iter()
        .map(|f| {
            format!(
                "    {{\"path\": {}, \"sha256\": {}, \"size_bytes\": {}, \"media_type\": {}}}",
                json_str(&f.archive_path),
                json_str(&f.sha256_hex),
                f.size_bytes,
                json_str(&f.media_type)
            )
        })
        .collect();
    let caps: Vec<String> = m
        .requested_target_capabilities
        .iter()
        .map(|c| json_str(c))
        .collect();
    format!(
        "{{\n  \"schema\": {},\n  \"capsule_id\": {},\n  \"mode\": {},\n  \"app_id\": {},\n  \"app_version\": {},\n  \"app_spdx_license\": {},\n  \"target_arch\": {},\n  \"abi_version\": {},\n  \"provenance\": {{\"source_repo\": {}, \"commit_or_tag\": {}, \"built_by\": {}, \"reproducible_build_digest\": {}, \"created_utc\": {}}},\n  \"total_unpacked_bytes\": {},\n  \"personal_history_included\": {},\n  \"source_grants_exported\": {},\n  \"requires_fresh_target_grants\": {},\n  \"leaked_secret_count\": 0,\n  \"leaked_grant_count\": 0,\n  \"dependencies\": [\n{}\n  ],\n  \"project_files\": [\n{}\n  ],\n  \"requested_target_capabilities\": [{}]\n}}\n",
        json_str(&m.schema_version),
        json_str(&m.capsule_id),
        json_str(m.mode.as_str()),
        json_str(&m.app_id),
        json_str(&m.app_version),
        json_str(&m.app_spdx_license),
        json_str(&m.target_arch),
        json_str(&m.abi_version),
        json_str(&m.provenance.source_repo),
        json_str(&m.provenance.commit_or_tag),
        json_str(&m.provenance.built_by),
        json_str(&m.provenance.reproducible_build_digest),
        json_str(&m.provenance.created_utc),
        m.total_unpacked_bytes,
        m.personal_history_included,
        m.source_grants_exported,
        m.requires_fresh_target_grants,
        dep_rows.join(",\n"),
        file_rows.join(",\n"),
        caps.join(", "),
    )
}
