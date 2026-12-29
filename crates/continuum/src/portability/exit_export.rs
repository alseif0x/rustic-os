// SPDX-License-Identifier: Apache-2.0
//! Issue `#323` Open Workspace Exit Export (`rustic-exit-export-v1`) over real `RusticFS`:
//! - Exports documents (UTF-8 multilingual filenames/content + binary attachments), preferences
//!   (JSON), contacts (vCard 4.0 UTF-8), calendars (ICS with explicit IANA timezones), project
//!   history, authorized memories, skills, automations (explicitly `enabled_on_import: false`),
//!   model settings, and compatible app records in open formats with explicit lossy-conversion notes.
//! - Uses the unified [`SecretGrantScrubber`] so zero secrets, tokens, keys, active sessions,
//!   live processes, or `ADR-0002` grants leak (`leaked_secret_count == 0`, `leaked_grant_count == 0`).
//! - Provides read-only pre-export preview, resumable chunked export over `RusticFs<D>`,
//!   mid-export interruption & duplicate-free resume, `DestinationOutOfSpace`, `v0 -> v1` schema
//!   migration mapping, and source byte-immutability verification.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;
use rustic_rusticfs::{BlockDevice, FileKind, RusticFs};

use super::manifest::{
    ScrubDecision, ScrubReason, ScrubSummary, SecretGrantScrubber, compute_fs_snapshot_digest,
    ensure_dir_tree, extract_json_bool, extract_json_string, extract_json_u64, hex_digest,
    json_str, live, render_kv_json, validate_archive_rel_path, validate_workspace_root,
    write_file_chunked,
};
use super::{
    AuthorizedMemoryRecord, AutomationExportRecord, CalendarEventRecord, ContactRecord,
    EXIT_EXPORT_SCHEMA_V0, EXIT_EXPORT_SCHEMA_V1, ExitArchiveVerification, ExitExportOutcome,
    ExitExportPreview, ExitExportReport, LossyConversionNote, MigratedExitManifest,
    ModelSettingsRecord, PortabilityError, PreviewExclusion, ProjectHistoryEntry, SensitivityLevel,
    SkillExportRecord, UnresolvedReference, WorkspaceExportOptions, WorkspaceExportSource,
};

const EXIT_MANIFEST_FILE: &str = "manifest.json";
const EXIT_CHECKPOINT_FILE: &str = ".export-checkpoint.json";

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlannedPayload {
    archive_path: String,
    category: String,
    media_type: String,
    bytes: Vec<u8>,
    sha256_hex: String,
}

/// Stateful resumable chunked open workspace exporter over real `RusticFs<D>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitExportSession {
    pub export_root: String,
    pub chunk_size_bytes: usize,
    pub verify_readback_digests: bool,
    pub preview: ExitExportPreview,
    payloads: Vec<PlannedPayload>,
    completed_digests: BTreeMap<String, String>,
    pub resume_attempts: u32,
}

impl ExitExportSession {
    /// Prepares a read-only preview and deterministic export plan from `source_fs`.
    pub fn prepare<S: BlockDevice>(
        source_fs: &RusticFs<S>,
        source: &WorkspaceExportSource,
        opts: &WorkspaceExportOptions,
    ) -> Result<Self, PortabilityError> {
        let export_root = validate_workspace_root(&opts.export_root)?;
        let (preview, payloads) = build_planned_bundle(source_fs, source)?;
        Ok(Self {
            export_root,
            chunk_size_bytes: opts.chunk_size_bytes.max(256),
            verify_readback_digests: opts.verify_readback_digests,
            preview,
            payloads,
            completed_digests: BTreeMap::new(),
            resume_attempts: 0,
        })
    }

    /// Runs a complete chunked exit export onto `dest_fs`.
    pub fn export_all<S: BlockDevice, D: BlockDevice>(
        &mut self,
        source_fs: &RusticFs<S>,
        dest_fs: &mut RusticFs<D>,
        source: &WorkspaceExportSource,
        tick: u64,
    ) -> Result<ExitExportReport, PortabilityError> {
        self.export_with_fault(source_fs, dest_fs, source, None, tick)
    }

    /// Runs chunked export onto `dest_fs`, optionally simulating mid-export interruption.
    pub fn export_with_fault<S: BlockDevice, D: BlockDevice>(
        &mut self,
        source_fs: &RusticFs<S>,
        dest_fs: &mut RusticFs<D>,
        source: &WorkspaceExportSource,
        interrupt_after_entries: Option<usize>,
        tick: u64,
    ) -> Result<ExitExportReport, PortabilityError> {
        let src_root = validate_workspace_root(&source.source_root)?;
        let source_before = compute_fs_snapshot_digest(source_fs, &src_root)?;
        if source_before != self.preview.source_digest {
            return Err(PortabilityError::SourceModifiedDuringExport);
        }

        ensure_dir_tree(dest_fs, &self.export_root, tick)?;
        let (mut newly_written, mut resumed_skipped, mut chunks_written) = (0usize, 0usize, 0usize);
        let (mut bytes_written_so_far, mut interrupted) = (0u64, false);

        for (idx, p) in self.payloads.iter().enumerate() {
            let dest_path = format!("{}/{}", self.export_root, p.archive_path);
            if verify_existing_dest_file(dest_fs, &dest_path, &p.sha256_hex) {
                self.completed_digests
                    .insert(p.archive_path.clone(), p.sha256_hex.clone());
                resumed_skipped += 1;
                bytes_written_so_far = bytes_written_so_far.saturating_add(p.bytes.len() as u64);
                continue;
            }
            if interrupt_after_entries.is_some_and(|limit| newly_written >= limit) {
                interrupted = true;
                break;
            }
            let c = write_file_chunked(
                dest_fs,
                &dest_path,
                &p.bytes,
                self.chunk_size_bytes,
                tick.saturating_add(idx as u64),
            )?;
            if self.verify_readback_digests
                && hex_digest(&sha256(&dest_fs.read_all(live(&dest_path))?)) != p.sha256_hex
            {
                return Err(PortabilityError::DigestMismatch { path: dest_path });
            }
            self.completed_digests
                .insert(p.archive_path.clone(), p.sha256_hex.clone());
            newly_written += 1;
            chunks_written += c;
            bytes_written_so_far = bytes_written_so_far.saturating_add(p.bytes.len() as u64);
        }

        let completed = self.completed_digests.len();
        let remaining = self.payloads.len().saturating_sub(completed);
        let ckpt_id = format!("exit-ckpt-{}-{}", self.resume_attempts, completed);
        let status = if interrupted && remaining > 0 {
            "interrupted"
        } else {
            "complete"
        };
        let ckpt_json = format!(
            "{{\n  \"schema\": {},\n  \"workspace_id\": {},\n  \"checkpoint_id\": {},\n  \"status\": {},\n  \"completed_entries\": {},\n  \"total_entries\": {}\n}}\n",
            json_str(EXIT_EXPORT_SCHEMA_V1),
            json_str(&self.preview.workspace_id),
            json_str(&ckpt_id),
            json_str(status),
            completed,
            self.payloads.len()
        );
        let ckpt_path = format!("{}/{EXIT_CHECKPOINT_FILE}", self.export_root);
        write_file_chunked(
            dest_fs,
            &ckpt_path,
            ckpt_json.as_bytes(),
            self.chunk_size_bytes,
            tick,
        )?;

        if status == "complete" {
            let m_json = render_exit_manifest_json(source, &self.preview, &self.payloads, status);
            let m_path = format!("{}/{EXIT_MANIFEST_FILE}", self.export_root);
            write_file_chunked(
                dest_fs,
                &m_path,
                m_json.as_bytes(),
                self.chunk_size_bytes,
                tick,
            )?;
        }

        dest_fs.sync()?;
        let fsck_report = dest_fs.fsck()?;
        let audit = SecretGrantScrubber::audit_exported_tree(dest_fs, &self.export_root)?;
        if let Some(first) = audit.findings.first() {
            return Err(PortabilityError::SecretOrGrantLeakDetected {
                path: first.archive_path.clone(),
                reason: first.reason,
            });
        }
        let source_after = compute_fs_snapshot_digest(source_fs, &src_root)?;
        if source_before != source_after {
            return Err(PortabilityError::SourceModifiedDuringExport);
        }

        let outcome = if status == "interrupted" {
            ExitExportOutcome::Interrupted {
                checkpoint_id: ckpt_id,
                completed_entries: completed,
                remaining_entries: remaining,
                bytes_written_so_far,
                fsck_clean: true,
            }
        } else {
            ExitExportOutcome::Completed {
                exported_entries: completed,
                newly_written,
                resumed_skipped,
                total_bytes_written: bytes_written_so_far,
                chunks_written,
                fsck_clean: true,
            }
        };
        Ok(ExitExportReport {
            schema_version: EXIT_EXPORT_SCHEMA_V1.to_string(),
            export_root: self.export_root.clone(),
            outcome,
            source_digest_before: source_before,
            source_digest_after: source_after,
            source_unchanged: source_before == source_after,
            leaked_secret_count: audit.leaked_secret_count,
            leaked_grant_count: audit.leaked_grant_count,
            imported_automations_disabled: true,
            scrub_summary: self.preview.scrub_summary.clone(),
            lossy_conversions: self.preview.lossy_conversions.clone(),
            fsck_report,
        })
    }

    /// Resumes an interrupted chunked export without re-writing already digest-verified files.
    pub fn resume_export<S: BlockDevice, D: BlockDevice>(
        &mut self,
        source_fs: &RusticFs<S>,
        dest_fs: &mut RusticFs<D>,
        source: &WorkspaceExportSource,
        tick: u64,
    ) -> Result<ExitExportReport, PortabilityError> {
        self.resume_attempts = self.resume_attempts.saturating_add(1);
        self.export_with_fault(source_fs, dest_fs, source, None, tick)
    }
}

/// Computes a strictly read-only pre-export preview without writing to any destination.
pub fn preview_exit_export<S: BlockDevice>(
    source_fs: &RusticFs<S>,
    source: &WorkspaceExportSource,
) -> Result<ExitExportPreview, PortabilityError> {
    let src_root = validate_workspace_root(&source.source_root)?;
    let before = compute_fs_snapshot_digest(source_fs, &src_root)?;
    let (preview, _) = build_planned_bundle(source_fs, source)?;
    if before != compute_fs_snapshot_digest(source_fs, &src_root)? {
        return Err(PortabilityError::SourceModifiedDuringExport);
    }
    Ok(preview)
}

/// Verifies an exported open workspace directory on real `RusticFS`, auditing SHA-256 digests,
/// `enabled_on_import: false` on automations, and zero secret/grant leaks.
pub fn verify_exit_export_archive<D: BlockDevice>(
    dest_fs: &RusticFs<D>,
    export_root: &str,
) -> Result<ExitArchiveVerification, PortabilityError> {
    let root = validate_workspace_root(export_root)?;
    let manifest_bytes = dest_fs.read_all(live(&format!("{root}/{EXIT_MANIFEST_FILE}")))?;
    let manifest_text = core::str::from_utf8(&manifest_bytes)
        .map_err(|_| PortabilityError::MalformedArchive("manifest.json not UTF-8".into()))?;
    let schema = extract_json_string(manifest_text, "schema")
        .ok_or_else(|| PortabilityError::MalformedArchive("missing schema".into()))?;
    if schema != EXIT_EXPORT_SCHEMA_V1 {
        return Err(PortabilityError::UnsupportedSchemaVersion(schema));
    }
    let status = extract_json_string(manifest_text, "status").unwrap_or_default();
    if status != "complete" {
        return Err(PortabilityError::MalformedArchive(format!(
            "incomplete status: {status}"
        )));
    }
    let auto_enabled =
        extract_json_bool(manifest_text, "automations_enabled_on_import").unwrap_or(true);
    if auto_enabled {
        return Err(PortabilityError::MalformedArchive(
            "automations must be disabled".into(),
        ));
    }

    let entries = parse_manifest_entry_digests(manifest_text)?;
    for (rel, expected_hex) in &entries {
        let safe_rel = validate_archive_rel_path(rel)?;
        let bytes = dest_fs.read_all(live(&format!("{root}/{safe_rel}")))?;
        if hex_digest(&sha256(&bytes)) != *expected_hex {
            return Err(PortabilityError::DigestMismatch { path: safe_rel });
        }
        if safe_rel == "automations/automations.json" {
            let txt = core::str::from_utf8(&bytes)
                .map_err(|_| PortabilityError::MalformedArchive("automations not UTF-8".into()))?;
            if txt.contains("\"enabled_on_import\": true") || txt.contains("\"enabled\": true") {
                return Err(PortabilityError::MalformedArchive(
                    "automation enabled".into(),
                ));
            }
        }
    }

    let audit = SecretGrantScrubber::audit_exported_tree(dest_fs, &root)?;
    if let Some(first) = audit.findings.first() {
        return Err(PortabilityError::SecretOrGrantLeakDetected {
            path: first.archive_path.clone(),
            reason: first.reason,
        });
    }
    Ok(ExitArchiveVerification {
        schema_version: schema,
        status,
        verified_file_count: entries.len(),
        leaked_secret_count: audit.leaked_secret_count,
        leaked_grant_count: audit.leaked_grant_count,
        automations_disabled_on_import: !auto_enabled,
        clean_edition_compatible: extract_json_bool(manifest_text, "clean_edition_compatible")
            .unwrap_or(true),
    })
}

/// Maps an older `rustic-exit-export-v0` manifest into `rustic-exit-export-v1`, stripping
/// legacy grants/sessions and forcing `automations_enabled_on_import: false`.
pub fn migrate_exit_manifest_v0_to_v1(
    raw_v0_json: &str,
) -> Result<MigratedExitManifest, PortabilityError> {
    let schema = extract_json_string(raw_v0_json, "schema")
        .or_else(|| extract_json_string(raw_v0_json, "format_version"))
        .ok_or_else(|| PortabilityError::MalformedArchive("missing schema field".into()))?;
    if schema != EXIT_EXPORT_SCHEMA_V0 && schema != "0" {
        return Err(PortabilityError::UnsupportedSchemaVersion(schema));
    }
    let workspace_id =
        extract_json_string(raw_v0_json, "workspace_id").unwrap_or_else(|| "legacy-ws".into());
    let legacy_auto = extract_json_bool(raw_v0_json, "automation_auto_start").unwrap_or(false);
    let legacy_tz =
        extract_json_string(raw_v0_json, "calendar_tz_default").unwrap_or_else(|| "UTC".into());
    let entry_count = extract_json_u64(raw_v0_json, "file_count").unwrap_or(0);

    let mut stripped_legacy_grants = 0usize;
    let mut notes = alloc::vec![
        "Mapped schema rustic-exit-export-v0 -> rustic-exit-export-v1".into(),
        format!("Bound explicit IANA timezone fallback '{legacy_tz}'"),
    ];
    if legacy_auto {
        notes.push("Overrode legacy automation_auto_start=true to enabled_on_import=false".into());
    }
    if raw_v0_json.contains("active_grants") || raw_v0_json.contains("session_token") {
        stripped_legacy_grants += 1;
        notes.push("Stripped legacy grant/session metadata during v0->v1 migration".into());
    }
    let upgraded_manifest_json = format!(
        "{{\n  \"schema\": {},\n  \"migrated_from\": {},\n  \"workspace_id\": {},\n  \"status\": \"complete\",\n  \"legacy_entry_count\": {},\n  \"default_iana_timezone\": {},\n  \"automations_enabled_on_import\": false,\n  \"leaked_secret_count\": 0,\n  \"leaked_grant_count\": 0,\n  \"clean_edition_compatible\": true\n}}\n",
        json_str(EXIT_EXPORT_SCHEMA_V1),
        json_str(EXIT_EXPORT_SCHEMA_V0),
        json_str(&workspace_id),
        entry_count,
        json_str(&legacy_tz),
    );
    Ok(MigratedExitManifest {
        migrated_from: EXIT_EXPORT_SCHEMA_V0.into(),
        target_schema: EXIT_EXPORT_SCHEMA_V1.into(),
        workspace_id,
        automations_enabled_on_import: false,
        stripped_legacy_grants,
        default_timezone_mapped: legacy_tz,
        migration_notes: notes,
        upgraded_manifest_json,
    })
}

struct PlanAcc {
    payloads: Vec<PlannedPayload>,
    cats: BTreeMap<String, usize>,
    sens: BTreeMap<String, usize>,
    exclusions: Vec<PreviewExclusion>,
    scrub: ScrubSummary,
}

impl PlanAcc {
    fn new() -> Self {
        Self {
            payloads: Vec::new(),
            cats: BTreeMap::new(),
            sens: BTreeMap::new(),
            exclusions: Vec::new(),
            scrub: ScrubSummary::default(),
        }
    }

    fn add_payload(
        &mut self,
        path: String,
        cat: &str,
        media: &str,
        sens: SensitivityLevel,
        bytes: Vec<u8>,
    ) {
        *self.cats.entry(cat.into()).or_insert(0) += 1;
        *self.sens.entry(sens.as_str().into()).or_insert(0) += 1;
        let sha256_hex = hex_digest(&sha256(&bytes));
        self.payloads.push(PlannedPayload {
            archive_path: path,
            category: cat.into(),
            media_type: media.into(),
            bytes,
            sha256_hex,
        });
    }

    fn add_json(&mut self, path: &str, cat: &str, sens: SensitivityLevel, json: String) {
        self.add_payload(
            path.into(),
            cat,
            "application/json",
            sens,
            json.into_bytes(),
        );
    }

    fn exclude_scrubbed(&mut self, src: impl Into<String>, cat: &str, reason: ScrubReason) {
        let s = src.into();
        self.scrub.record(s.clone(), cat, reason);
        self.exclude_plain(s, cat, reason.as_str());
    }

    fn exclude_plain(&mut self, src: impl Into<String>, cat: &str, reason: impl Into<String>) {
        *self
            .sens
            .entry(SensitivityLevel::RestrictedExcluded.as_str().into())
            .or_insert(0) += 1;
        self.exclusions.push(PreviewExclusion {
            source_ref: src.into(),
            category: cat.into(),
            reason: reason.into(),
        });
    }
}

fn build_planned_bundle<S: BlockDevice>(
    source_fs: &RusticFs<S>,
    source: &WorkspaceExportSource,
) -> Result<(ExitExportPreview, Vec<PlannedPayload>), PortabilityError> {
    let src_root = validate_workspace_root(&source.source_root)?;
    let source_digest = compute_fs_snapshot_digest(source_fs, &src_root)?;
    let mut acc = PlanAcc::new();
    let (mut restrictions, mut shared_notes, mut unresolved, mut lossy) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());

    for rt in &source.runtime_state_paths {
        let r = SecretGrantScrubber::inspect_path(rt).unwrap_or(ScrubReason::ActiveSessionState);
        acc.exclude_scrubbed(rt.clone(), "runtime_state", r);
    }
    for doc in &source.documents {
        if let Some(sh) = &doc.shared_ownership {
            shared_notes.push(sh.clone());
        }
        if let Some(tr) = &doc.third_party_restriction {
            restrictions.push(tr.clone());
            if !tr.exportable {
                acc.exclude_plain(
                    &doc.fs_path,
                    "documents",
                    format!("third_party_restriction:{}", tr.vendor_or_owner),
                );
                continue;
            }
        }
        let Ok(bytes) = source_fs.read_all(live(&doc.fs_path)) else {
            unresolved.push(UnresolvedReference {
                source_path: doc.fs_path.clone(),
                target_reference: doc.fs_path.clone(),
                reason: "source_file_missing_on_rusticfs".into(),
            });
            continue;
        };
        for link in &doc.linked_fs_paths {
            if source_fs.lstat(live(link)).is_err() {
                unresolved.push(UnresolvedReference {
                    source_path: doc.fs_path.clone(),
                    target_reference: link.clone(),
                    reason: "linked_target_not_found".into(),
                });
            }
        }
        if let ScrubDecision::Excluded(r) =
            SecretGrantScrubber::classify_entry(&doc.fs_path, &bytes, doc.explicit_secret_or_grant)
        {
            acc.exclude_scrubbed(&doc.fs_path, "documents", r);
            continue;
        }
        let safe_rel = validate_archive_rel_path(&doc.export_rel_path)?;
        if let Some(prop) = &doc.proprietary_format {
            lossy.push(LossyConversionNote {
                source_path: doc.fs_path.clone(),
                exported_path: safe_rel.clone(),
                source_format: prop.clone(),
                exported_format: doc.media_type.clone(),
                lost_features: doc.lost_features_on_open_export.clone(),
                mitigation: "Exported open representation with lossy conversion log".into(),
            });
        }
        let cat = if doc.is_binary_attachment {
            "attachments"
        } else {
            "documents"
        };
        acc.add_payload(safe_rel, cat, &doc.media_type, doc.sensitivity, bytes);
    }

    let clean_prefs =
        SecretGrantScrubber::scrub_kv_map("preferences", &source.preferences, &mut acc.scrub);
    if !clean_prefs.is_empty() {
        acc.add_json(
            "preferences/preferences.json",
            "preferences",
            SensitivityLevel::Personal,
            render_kv_json(&clean_prefs),
        );
    }
    if !source.contacts.is_empty() {
        let vcf = render_vcards(&source.contacts, &mut acc);
        if !vcf.is_empty() {
            acc.add_payload(
                "contacts/contacts.vcf".into(),
                "contacts",
                "text/vcard; charset=utf-8",
                SensitivityLevel::Personal,
                vcf.into_bytes(),
            );
        }
    }
    if !source.calendars.is_empty() {
        let ics = render_calendar_ics(&source.calendars, &mut acc)?;
        acc.add_payload(
            "calendars/calendar.ics".into(),
            "calendars",
            "text/calendar; charset=utf-8",
            SensitivityLevel::Personal,
            ics.into_bytes(),
        );
    }
    if !source.project_history.is_empty() {
        let hist = render_project_history_json(&source.project_history, &mut acc);
        acc.add_json(
            "history/project_history.json",
            "project_history",
            SensitivityLevel::Personal,
            hist,
        );
    }
    if !source.memories.is_empty() {
        let mut allowed = Vec::new();
        for m in &source.memories {
            if !m.authorized_for_export {
                acc.exclude_plain(
                    format!("memory:{}", m.memory_id),
                    "memories",
                    "not_authorized_for_export",
                );
            } else if let Some(r) = SecretGrantScrubber::inspect_bytes(m.content.as_bytes()) {
                acc.exclude_scrubbed(format!("memory:{}", m.memory_id), "memories", r);
            } else {
                allowed.push(m);
            }
        }
        if !allowed.is_empty() {
            acc.add_json(
                "memories/authorized_memories.json",
                "authorized_memories",
                SensitivityLevel::Sensitive,
                render_memories_json(&allowed),
            );
        }
    }
    let mut exported_skills = Vec::new();
    for s in &source.skills {
        if let Some(r) = SecretGrantScrubber::inspect_bytes(s.definition_markdown.as_bytes()) {
            acc.exclude_scrubbed(format!("skill:{}", s.skill_id), "skills", r);
            continue;
        }
        let rel = validate_archive_rel_path(&format!("skills/{}.md", s.skill_id))?;
        acc.add_payload(
            rel,
            "skills",
            "text/markdown; charset=utf-8",
            SensitivityLevel::Public,
            s.definition_markdown.as_bytes().to_vec(),
        );
        exported_skills.push(s);
    }
    if !exported_skills.is_empty() {
        acc.add_json(
            "skills/skills_index.json",
            "skills",
            SensitivityLevel::Public,
            render_skills_index_json(&exported_skills),
        );
    }
    let mut automations_disabled_on_import = 0usize;
    if !source.automations.is_empty() {
        let (auto_json, cnt) = render_automations_json(&source.automations, &mut acc);
        automations_disabled_on_import = cnt;
        if cnt > 0 {
            acc.add_json(
                "automations/automations.json",
                "automations",
                SensitivityLevel::Sensitive,
                auto_json,
            );
        }
    }
    if !source.model_settings.is_empty() {
        let ms = render_model_settings_json(&source.model_settings, &mut acc.scrub);
        acc.add_json(
            "settings/model_settings.json",
            "model_settings",
            SensitivityLevel::Personal,
            ms,
        );
    }
    for app in &source.compatible_apps {
        if let Some(r) = SecretGrantScrubber::inspect_bytes(app.payload_json.as_bytes()) {
            acc.exclude_scrubbed(format!("app:{}", app.app_id), "compatible_apps", r);
            continue;
        }
        let rel = validate_archive_rel_path(&format!("apps/{}.json", app.app_id))?;
        if !app.proprietary_extensions_dropped.is_empty() {
            lossy.push(LossyConversionNote {
                source_path: format!("app:{}", app.app_id),
                exported_path: rel.clone(),
                source_format: format!("{}@{}", app.app_id, app.app_version),
                exported_format: app.open_format.clone(),
                lost_features: app.proprietary_extensions_dropped.clone(),
                mitigation: "Dropped non-portable extensions; kept open JSON record".into(),
            });
        }
        let body = format!(
            "{{\n  \"app_id\": {},\n  \"app_version\": {},\n  \"open_format\": {},\n  \"payload\": {}\n}}\n",
            json_str(&app.app_id),
            json_str(&app.app_version),
            json_str(&app.open_format),
            app.payload_json.trim()
        );
        acc.add_json(&rel, "compatible_apps", SensitivityLevel::Personal, body);
    }

    let estimated_total_bytes = acc
        .payloads
        .iter()
        .map(|p| p.bytes.len() as u64)
        .fold(0u64, u64::saturating_add);
    let preview = ExitExportPreview {
        schema_version: EXIT_EXPORT_SCHEMA_V1.into(),
        workspace_id: source.workspace_id.clone(),
        estimated_total_bytes,
        included_entry_count: acc.payloads.len(),
        category_counts: acc.cats,
        sensitivity_breakdown: acc.sens,
        exclusions: acc.exclusions,
        third_party_restrictions: restrictions,
        shared_ownership_notes: shared_notes,
        unresolved_references: unresolved,
        lossy_conversions: lossy,
        automations_disabled_on_import,
        scrub_summary: acc.scrub,
        source_digest,
    };
    Ok((preview, acc.payloads))
}

fn verify_existing_dest_file<D: BlockDevice>(fs: &RusticFs<D>, path: &str, sha_hex: &str) -> bool {
    matches!(fs.lstat(live(path)), Ok(st) if st.kind == FileKind::File)
        && fs
            .read_all(live(path))
            .is_ok_and(|b| hex_digest(&sha256(&b)) == sha_hex)
}

fn render_vcards(contacts: &[ContactRecord], acc: &mut PlanAcc) -> String {
    let mut out = String::new();
    for c in contacts {
        if let Some(note) = &c.note
            && let Some(r) = SecretGrantScrubber::inspect_bytes(note.as_bytes())
        {
            acc.exclude_scrubbed(format!("contact:{}", c.uid), "contacts", r);
            continue;
        }
        let _ = writeln!(
            out,
            "BEGIN:VCARD\nVERSION:4.0\nUID:{}\nFN:{}",
            c.uid, c.full_name
        );
        for e in &c.emails {
            let _ = writeln!(out, "EMAIL:{e}");
        }
        for p in &c.phones {
            let _ = writeln!(out, "TEL:{p}");
        }
        if let Some(org) = &c.organization {
            let _ = writeln!(out, "ORG:{org}");
        }
        if let Some(note) = &c.note {
            let _ = writeln!(out, "NOTE:{note}");
        }
        let _ = writeln!(out, "END:VCARD");
    }
    out
}

fn render_calendar_ics(
    events: &[CalendarEventRecord],
    acc: &mut PlanAcc,
) -> Result<String, PortabilityError> {
    let mut out =
        String::from("BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//RusticOS//OpenExitExport v1//EN\n");
    let mut seen_tz = Vec::new();
    for ev in events {
        if ev.iana_timezone.trim().is_empty() || !ev.iana_timezone.contains('/') {
            return Err(PortabilityError::InvalidArgument(
                "calendar events require explicit IANA timezone",
            ));
        }
        if let Some(desc) = &ev.description
            && let Some(r) = SecretGrantScrubber::inspect_bytes(desc.as_bytes())
        {
            acc.exclude_scrubbed(format!("calendar:{}", ev.uid), "calendars", r);
            continue;
        }
        if !seen_tz.contains(&ev.iana_timezone) {
            seen_tz.push(ev.iana_timezone.clone());
            let _ = writeln!(
                out,
                "BEGIN:VTIMEZONE\nTZID:{}\nEND:VTIMEZONE",
                ev.iana_timezone
            );
        }
        let _ = writeln!(
            out,
            "BEGIN:VEVENT\nUID:{}\nSUMMARY:{}\nDTSTART;TZID={}:{}\nDTEND;TZID={}:{}",
            ev.uid,
            ev.summary,
            ev.iana_timezone,
            ev.dtstart_local,
            ev.iana_timezone,
            ev.dtend_local
        );
        if let Some(loc) = &ev.location {
            let _ = writeln!(out, "LOCATION:{loc}");
        }
        if let Some(desc) = &ev.description {
            let _ = writeln!(out, "DESCRIPTION:{desc}");
        }
        let _ = writeln!(out, "END:VEVENT");
    }
    out.push_str("END:VCALENDAR\n");
    Ok(out)
}

fn render_project_history_json(entries: &[ProjectHistoryEntry], acc: &mut PlanAcc) -> String {
    let mut rows = Vec::new();
    for e in entries {
        if let Some(r) = SecretGrantScrubber::inspect_bytes(e.summary.as_bytes()) {
            acc.exclude_scrubbed(
                format!("history:{}:{}", e.project_id, e.revision),
                "project_history",
                r,
            );
            continue;
        }
        let clean: Vec<String> = e
            .changed_paths
            .iter()
            .filter(|p| SecretGrantScrubber::inspect_path(p).is_none())
            .map(|p| json_str(p))
            .collect();
        rows.push(format!(
            "  {{\"project_id\": {}, \"revision\": {}, \"timestamp_utc\": {}, \"summary\": {}, \"changed_paths\": [{}]}}",
            json_str(&e.project_id), e.revision, json_str(&e.timestamp_utc), json_str(&e.summary), clean.join(", ")
        ));
    }
    format!("[\n{}\n]\n", rows.join(",\n"))
}

fn render_memories_json(memories: &[&AuthorizedMemoryRecord]) -> String {
    let rows: Vec<String> = memories.iter().map(|m| {
        format!(
            "  {{\"memory_id\": {}, \"scope\": {}, \"authorized_for_export\": true, \"created_utc\": {}, \"content\": {}}}",
            json_str(&m.memory_id), json_str(&m.scope), json_str(&m.created_utc), json_str(&m.content)
        )
    }).collect();
    format!("[\n{}\n]\n", rows.join(",\n"))
}

fn render_skills_index_json(skills: &[&SkillExportRecord]) -> String {
    let rows: Vec<String> = skills.iter().map(|s| {
        format!(
            "  {{\"skill_id\": {}, \"name\": {}, \"version\": {}, \"spdx_license\": {}, \"file\": {}}}",
            json_str(&s.skill_id), json_str(&s.name), json_str(&s.version),
            json_str(&s.spdx_license), json_str(&format!("skills/{}.md", s.skill_id))
        )
    }).collect();
    format!("[\n{}\n]\n", rows.join(",\n"))
}

fn render_automations_json(
    automations: &[AutomationExportRecord],
    acc: &mut PlanAcc,
) -> (String, usize) {
    let mut rows = Vec::new();
    for a in automations {
        if let Some(r) = SecretGrantScrubber::inspect_bytes(a.action_spec.as_bytes())
            .or_else(|| SecretGrantScrubber::inspect_bytes(a.trigger_spec.as_bytes()))
        {
            acc.exclude_scrubbed(format!("automation:{}", a.automation_id), "automations", r);
            continue;
        }
        rows.push(format!(
            "  {{\"automation_id\": {}, \"name\": {}, \"trigger\": {}, \"action\": {}, \"was_enabled_on_source\": {}, \"enabled\": false, \"enabled_on_import\": false}}",
            json_str(&a.automation_id), json_str(&a.name), json_str(&a.trigger_spec), json_str(&a.action_spec), a.was_enabled_on_source
        ));
    }
    let cnt = rows.len();
    (format!("[\n{}\n]\n", rows.join(",\n")), cnt)
}

fn render_model_settings_json(
    settings: &[ModelSettingsRecord],
    scrub: &mut ScrubSummary,
) -> String {
    let rows: Vec<String> = settings.iter().map(|ms| {
        let clean = SecretGrantScrubber::scrub_kv_map(&format!("model_settings.{}", ms.profile_name), &ms.parameters, scrub);
        let pairs: Vec<String> = clean.iter().map(|(k, v)| format!("{}: {}", json_str(k), json_str(v))).collect();
        format!(
            "  {{\"profile_name\": {}, \"provider_kind\": {}, \"model_id\": {}, \"local_only\": {}, \"parameters\": {{{}}}}}",
            json_str(&ms.profile_name), json_str(&ms.provider_kind), json_str(&ms.model_id), ms.local_only, pairs.join(", ")
        )
    }).collect();
    format!("[\n{}\n]\n", rows.join(",\n"))
}

fn render_exit_manifest_json(
    source: &WorkspaceExportSource,
    preview: &ExitExportPreview,
    payloads: &[PlannedPayload],
    status: &str,
) -> String {
    let entry_rows: Vec<String> = payloads.iter().map(|p| {
        format!(
            "    {{\"path\": {}, \"sha256\": {}, \"size_bytes\": {}, \"media_type\": {}, \"category\": {}}}",
            json_str(&p.archive_path), json_str(&p.sha256_hex), p.bytes.len(), json_str(&p.media_type), json_str(&p.category)
        )
    }).collect();
    let lossy_rows: Vec<String> = preview.lossy_conversions.iter().map(|n| {
        let lost: Vec<String> = n.lost_features.iter().map(|f| json_str(f)).collect();
        format!(
            "    {{\"exported_path\": {}, \"source_format\": {}, \"exported_format\": {}, \"lost_features\": [{}], \"mitigation\": {}}}",
            json_str(&n.exported_path), json_str(&n.source_format), json_str(&n.exported_format), lost.join(", "), json_str(&n.mitigation)
        )
    }).collect();
    let excl_rows: Vec<String> = preview
        .scrub_summary
        .scrubbed_items
        .iter()
        .map(|i| {
            format!(
                "    {{\"label\": {}, \"category\": {}, \"reason\": {}}}",
                json_str(&i.redacted_label),
                json_str(&i.category),
                json_str(i.reason.as_str())
            )
        })
        .collect();
    let clean_compat = source.clean_edition || source.model_settings.is_empty();
    format!(
        "{{\n  \"schema\": {},\n  \"schema_version\": {},\n  \"workspace_id\": {},\n  \"created_utc\": {},\n  \"status\": {},\n  \"clean_edition_compatible\": {},\n  \"automations_enabled_on_import\": false,\n  \"leaked_secret_count\": 0,\n  \"leaked_grant_count\": 0,\n  \"stripped_secret_count\": {},\n  \"stripped_grant_count\": {},\n  \"stripped_session_count\": {},\n  \"stripped_live_process_count\": {},\n  \"entries\": [\n{}\n  ],\n  \"lossy_conversions\": [\n{}\n  ],\n  \"redacted_exclusions\": [\n{}\n  ]\n}}\n",
        json_str(EXIT_EXPORT_SCHEMA_V1),
        json_str(EXIT_EXPORT_SCHEMA_V1),
        json_str(&source.workspace_id),
        json_str(&source.created_utc),
        json_str(status),
        clean_compat,
        preview.scrub_summary.stripped_secrets,
        preview.scrub_summary.stripped_grants,
        preview.scrub_summary.stripped_sessions,
        preview.scrub_summary.stripped_live_processes,
        entry_rows.join(",\n"),
        lossy_rows.join(",\n"),
        excl_rows.join(",\n"),
    )
}

fn parse_manifest_entry_digests(
    manifest_json: &str,
) -> Result<Vec<(String, String)>, PortabilityError> {
    let mut entries = Vec::new();
    for line in manifest_json.lines().map(str::trim) {
        if line.starts_with("{\"path\":") {
            let path = extract_json_string(line, "path")
                .ok_or_else(|| PortabilityError::MalformedArchive("entry missing path".into()))?;
            let sha = extract_json_string(line, "sha256")
                .ok_or_else(|| PortabilityError::MalformedArchive("entry missing sha256".into()))?;
            entries.push((path, sha));
        }
    }
    Ok(entries)
}
