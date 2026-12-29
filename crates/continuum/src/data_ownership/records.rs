// SPDX-License-Identifier: Apache-2.0
//! `#292` User-Owned Shared Record Store (`rustic-data-ownership-v1`) over real `RusticFs<D>`.
//!
//! Enforces `ADR-0002`, `ADR-0005`, `ADR-0007`, and `ADR-0011`:
//! - Open schemas for `Notes` and `CalendarEvents`, preserving unknown extension fields verbatim.
//! - Disjoint storage trees separating personal records, private app settings, indexes, and caches.
//! - App uninstall revokes the old client (`old_client_revoked == true`) while keeping records,
//!   attachments, and relationships intact for replacement clients (`fresh_grant_required == true`).
//! - Relationships NEVER grant target authority; optimistic concurrency prevents silent overwrites;
//!   CoW snapshots roll back interrupted migrations cleanly (`dangling_records == 0`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_rusticfs::{BlockDevice, RusticFs};

use super::records_codec::{
    apply_patch_to_record, attachment_dir, attachment_path, compute_record_digest,
    encode_record_json, load_all_type_records, load_record_from_fs, rebuild_type_index,
    record_fields_map, record_path, relationship_path, validate_patch_scope, validate_record_shape,
    write_relationships_file, write_schema_meta,
};
pub use super::records_export::{
    ExportedAttachmentBlob, ExportedRecordItem, OfflineRecordExport, OfflineRestoreReport,
    OverheadComparisonReport, measure_overhead_vs_app_private_baseline,
};
pub use super::records_types::{
    AppUninstallReport, AttachmentMeta, CalendarEventPayload, NotePayload, PersonalRecord,
    RecordPatch, RecordPayload, RecordRelationship, RecurrenceFrequency, RecurrenceRule,
    SchemaMigrationReport, ScopedRecordView, StoreIntegrityReport,
};
use super::{
    DataOwnershipError, FieldScope, NewGrantRequest, RecordAction, RecordGrant, RecordType,
    RetentionPolicy, SchemaVersion, SpaceId, is_forbidden_coarse_tier, live, read_live_file,
    remove_tree_recursive, sha256_hex, validate_identifier, validate_space_id, write_live_file,
};

/// User-owned shared record store coordinating `ADR-0002` grants, open-schema validation,
/// transactional `RusticFS` writes, CoW migrations, and offline export/restore.
#[derive(Clone, Debug)]
pub struct UserOwnedRecordStore {
    grants: BTreeMap<u64, RecordGrant>,
    revoked_clients: BTreeMap<(SpaceId, String), u64>,
    client_generations: BTreeMap<(SpaceId, String), u64>,
    active_schemas: BTreeMap<(SpaceId, RecordType), SchemaVersion>,
    next_grant_id: u64,
    store_sequence: u64,
    retention: RetentionPolicy,
}

impl Default for UserOwnedRecordStore {
    fn default() -> Self {
        Self::new(RetentionPolicy::default())
    }
}

impl UserOwnedRecordStore {
    /// Creates an empty coordinator over a `RusticFs<D>` volume.
    pub fn new(retention: RetentionPolicy) -> Self {
        Self {
            grants: BTreeMap::new(),
            revoked_clients: BTreeMap::new(),
            client_generations: BTreeMap::new(),
            active_schemas: BTreeMap::new(),
            next_grant_id: 1,
            store_sequence: 0,
            retention,
        }
    }

    pub const fn store_sequence(&self) -> u64 {
        self.store_sequence
    }

    pub(crate) fn bump_store_sequence(&mut self) -> u64 {
        self.store_sequence += 1;
        self.store_sequence
    }

    pub(crate) fn schemas_map(&self) -> &BTreeMap<(SpaceId, RecordType), SchemaVersion> {
        &self.active_schemas
    }

    pub(crate) fn set_active_schema_if_absent(
        &mut self,
        space_id: SpaceId,
        record_type: RecordType,
        version: SchemaVersion,
    ) {
        self.active_schemas
            .entry((space_id, record_type))
            .or_insert(version);
    }

    /// Returns the currently active [`SchemaVersion`] for `(space_id, record_type)`.
    pub fn active_schema_version(
        &self,
        space_id: SpaceId,
        record_type: RecordType,
    ) -> SchemaVersion {
        self.active_schemas
            .get(&(space_id, record_type))
            .copied()
            .unwrap_or(SchemaVersion { major: 1, minor: 0 })
    }

    /// Returns `true` if `client_id` was explicitly revoked in `space_id` with no active fresh grant.
    pub fn is_client_revoked(&self, client_id: &str, space_id: SpaceId) -> bool {
        let Some(&revoked_gen) = self.revoked_clients.get(&(space_id, client_id.to_string()))
        else {
            return false;
        };
        !self.grants.values().any(|g| {
            !g.revoked
                && g.space_id == space_id
                && g.client_id == client_id
                && g.generation > revoked_gen
        })
    }

    /// Issues an explicit, finite-TTL, space- and field-scoped `ADR-0002` grant.
    pub fn issue_grant(
        &mut self,
        req: NewGrantRequest,
        now_tick: u64,
    ) -> Result<RecordGrant, DataOwnershipError> {
        validate_space_id(req.space_id)?;
        validate_identifier(&req.client_id, "client_id")?;
        if is_forbidden_coarse_tier(&req.client_id)
            || req.record_types.is_empty()
            || req.actions.is_empty()
        {
            return Err(DataOwnershipError::CoarseTierOrGlobalAccessForbidden);
        }
        if req.ttl_ticks == 0 {
            return Err(DataOwnershipError::InvalidGrantTtl);
        }
        let expires_at_tick = now_tick
            .checked_add(req.ttl_ticks)
            .ok_or(DataOwnershipError::InvalidGrantTtl)?;
        req.field_scope.validate()?;

        let gen_entry = self
            .client_generations
            .entry((req.space_id, req.client_id.clone()))
            .or_insert(0);
        *gen_entry += 1;
        let generation = *gen_entry;

        let grant_id = self.next_grant_id;
        self.next_grant_id += 1;
        let grant = RecordGrant {
            grant_id,
            client_id: req.client_id,
            space_id: req.space_id,
            record_types: req.record_types,
            actions: req.actions,
            field_scope: req.field_scope,
            allow_attachments: req.allow_attachments,
            allow_relationships: req.allow_relationships,
            issued_tick: now_tick,
            expires_at_tick,
            revoked: false,
            generation,
        };
        self.grants.insert(grant_id, grant.clone());
        Ok(grant)
    }

    /// Revokes one grant in O(1).
    pub fn revoke_grant(&mut self, grant_id: u64) -> bool {
        if let Some(grant) = self.grants.get_mut(&grant_id) {
            grant.revoked = true;
            return true;
        }
        false
    }

    /// Revokes every active grant held by `client_id` inside `space_id`.
    pub fn revoke_client(&mut self, client_id: &str, space_id: SpaceId) -> usize {
        let mut count = 0usize;
        let mut max_gen = self
            .client_generations
            .get(&(space_id, client_id.to_string()))
            .copied()
            .unwrap_or(0);
        for grant in self.grants.values_mut() {
            if grant.space_id == space_id && grant.client_id == client_id && !grant.revoked {
                grant.revoked = true;
                max_gen = max_gen.max(grant.generation);
                count += 1;
            }
        }
        self.revoked_clients
            .insert((space_id, client_id.to_string()), max_gen);
        count
    }

    pub(crate) fn authorize_checked(
        &self,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        action: RecordAction,
        now_tick: u64,
    ) -> Result<&RecordGrant, DataOwnershipError> {
        validate_space_id(space_id)?;
        validate_identifier(client_id, "client_id")?;

        let mut saw_any_for_client = false;
        let mut saw_active_for_client = false;
        let mut saw_revoked = false;
        for grant in self.grants.values() {
            if grant.client_id == client_id && grant.space_id == space_id {
                saw_any_for_client = true;
                if grant.revoked {
                    saw_revoked = true;
                    continue;
                }
                if now_tick < grant.expires_at_tick {
                    saw_active_for_client = true;
                }
                if grant.permits(space_id, record_type, action, now_tick) {
                    return Ok(grant);
                }
            }
        }
        if self.is_client_revoked(client_id, space_id) || (saw_revoked && !saw_active_for_client) {
            return Err(DataOwnershipError::ClientRevoked {
                client_id: client_id.to_string(),
            });
        }
        if !saw_any_for_client {
            return Err(DataOwnershipError::FreshGrantRequired {
                client_id: client_id.to_string(),
            });
        }
        Err(DataOwnershipError::PermissionDenied {
            client_id: client_id.to_string(),
            reason: format!(
                "missing {:?} grant for {} in {}",
                action,
                record_type.slug(),
                space_id
            ),
        })
    }

    /// Writes an app-private setting cleanly separated from personal records.
    pub fn write_private_app_setting<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        space_id: SpaceId,
        app_id: &str,
        key: &str,
        value_json: &str,
        tick: u64,
    ) -> Result<String, DataOwnershipError> {
        validate_space_id(space_id)?;
        validate_identifier(app_id, "app_id")?;
        validate_identifier(key, "setting_key")?;
        let path = format!(
            "/data/spaces/{}/apps/{}/settings/{}.json",
            space_id.raw(),
            app_id,
            key
        );
        write_live_file(fs, &path, value_json.as_bytes(), tick)?;
        fs.sync()?;
        Ok(path)
    }

    /// Writes an ephemeral app cache cleanly separated from personal records.
    pub fn write_app_cache<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        space_id: SpaceId,
        app_id: &str,
        key: &str,
        bytes: &[u8],
        tick: u64,
    ) -> Result<String, DataOwnershipError> {
        validate_space_id(space_id)?;
        validate_identifier(app_id, "app_id")?;
        validate_identifier(key, "cache_key")?;
        let path = format!(
            "/data/spaces/{}/caches/{}/{}.bin",
            space_id.raw(),
            app_id,
            key
        );
        write_live_file(fs, &path, bytes, tick)?;
        fs.sync()?;
        Ok(path)
    }

    /// Creates a new personal record and its checksummed attachments transactionally on `RusticFS`.
    pub fn create_record<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        client_id: &str,
        mut record: PersonalRecord,
        attachment_blobs: &BTreeMap<String, Vec<u8>>,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        validate_record_shape(&record)?;
        let grant = self.authorize_checked(
            client_id,
            record.space_id,
            record.record_type,
            RecordAction::Create,
            now_tick,
        )?;
        if !attachment_blobs.is_empty() && !grant.allow_attachments {
            return Err(DataOwnershipError::PermissionDenied {
                client_id: client_id.to_string(),
                reason: "attachment write requires allow_attachments".to_string(),
            });
        }
        if !record.relationships.is_empty() && !grant.allow_relationships {
            return Err(DataOwnershipError::PermissionDenied {
                client_id: client_id.to_string(),
                reason: "relationship write requires allow_relationships".to_string(),
            });
        }

        let active_ver = self.active_schema_version(record.space_id, record.record_type);
        if !record.schema_version.is_compatible_with(active_ver) {
            return Err(DataOwnershipError::SchemaNegotiationFailed {
                required: record.schema_version,
                available: active_ver,
            });
        }

        let rec_path = record_path(record.space_id, record.record_type, &record.record_id);
        if fs.stat(live(&rec_path)).is_ok() {
            return Err(DataOwnershipError::RecordAlreadyExists {
                record_id: record.record_id,
            });
        }

        record.revision = 1;
        record.created_tick = now_tick;
        record.updated_tick = now_tick;
        record.deleted_at_tick = None;

        for att in &mut record.attachments {
            validate_identifier(&att.attachment_id, "attachment_id")?;
            let blob = attachment_blobs.get(&att.attachment_id).ok_or(
                DataOwnershipError::MalformedEncoding("missing_attachment_blob"),
            )?;
            att.byte_len = blob.len() as u64;
            att.sha256_hex = sha256_hex(blob);
            write_live_file(
                fs,
                &attachment_path(record.space_id, &record.record_id, &att.attachment_id),
                blob,
                now_tick,
            )?;
        }

        record.content_sha256 = compute_record_digest(&record);
        write_live_file(
            fs,
            &rec_path,
            encode_record_json(&record).as_bytes(),
            now_tick,
        )?;
        write_relationships_file(fs, &record, now_tick)?;
        self.store_sequence += 1;
        self.set_active_schema_if_absent(
            record.space_id,
            record.record_type,
            record.schema_version,
        );
        rebuild_type_index(fs, record.space_id, record.record_type, now_tick)?;
        write_schema_meta(
            fs,
            record.space_id,
            &self.active_schemas,
            self.store_sequence,
            now_tick,
        )?;
        fs.sync()?;
        Ok(record)
    }

    /// Reads one personal record after verifying the caller's `ADR-0002` grant.
    pub fn read_record<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        record_id: &str,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        validate_identifier(record_id, "record_id")?;
        let grant = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Read,
            now_tick,
        )?;
        if !matches!(grant.field_scope, FieldScope::AllFields) {
            return Err(DataOwnershipError::PermissionDenied {
                client_id: client_id.to_string(),
                reason: "full record read requires FieldScope::AllFields; use read_record_scoped"
                    .to_string(),
            });
        }
        load_record_from_fs(fs, space_id, record_type, record_id)
    }

    /// Reads one personal record projected strictly through the caller's [`FieldScope`].
    pub fn read_record_scoped<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        record_id: &str,
        now_tick: u64,
    ) -> Result<ScopedRecordView, DataOwnershipError> {
        validate_identifier(record_id, "record_id")?;
        let grant = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Read,
            now_tick,
        )?;
        let record = load_record_from_fs(fs, space_id, record_type, record_id)?;
        let mut visible_fields = BTreeMap::new();
        let mut redacted_fields = Vec::new();
        for (k, v) in record_fields_map(&record) {
            if grant.field_scope.allows_field(&k) {
                visible_fields.insert(k, v);
            } else {
                redacted_fields.push(k);
            }
        }
        Ok(ScopedRecordView {
            record_id: record.record_id,
            record_type: record.record_type,
            space_id: record.space_id,
            schema_version: record.schema_version,
            revision: record.revision,
            visible_fields,
            redacted_fields,
            attachments_accessible: grant.allow_attachments,
            relationships_accessible: grant.allow_relationships,
        })
    }

    /// Reads and SHA-256 verifies an attachment blob owned by a record.
    #[allow(clippy::too_many_arguments)]
    pub fn read_attachment<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        record_id: &str,
        attachment_id: &str,
        now_tick: u64,
    ) -> Result<Vec<u8>, DataOwnershipError> {
        validate_identifier(record_id, "record_id")?;
        validate_identifier(attachment_id, "attachment_id")?;
        let grant = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Read,
            now_tick,
        )?;
        if !grant.allow_attachments {
            return Err(DataOwnershipError::PermissionDenied {
                client_id: client_id.to_string(),
                reason: "attachment read requires allow_attachments".to_string(),
            });
        }
        let rec = load_record_from_fs(fs, space_id, record_type, record_id)?;
        let meta = rec
            .attachments
            .iter()
            .find(|a| a.attachment_id == attachment_id)
            .ok_or_else(|| DataOwnershipError::RecordNotFound {
                record_id: attachment_id.to_string(),
            })?;
        let bytes = read_live_file(fs, &attachment_path(space_id, record_id, attachment_id))?;
        if sha256_hex(&bytes) != meta.sha256_hex {
            return Err(DataOwnershipError::MalformedEncoding(
                "attachment_digest_mismatch",
            ));
        }
        Ok(bytes)
    }

    /// Follows a relationship edge while enforcing `ADR-0002`: holding a link NEVER grants target
    /// authority; the caller must hold an independent valid grant for the target record.
    #[allow(clippy::too_many_arguments)]
    pub fn follow_relationship<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        client_id: &str,
        source_space: SpaceId,
        source_type: RecordType,
        source_id: &str,
        rel_id: &str,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        let src_grant = self.authorize_checked(
            client_id,
            source_space,
            source_type,
            RecordAction::Read,
            now_tick,
        )?;
        if !src_grant.allow_relationships {
            return Err(DataOwnershipError::PermissionDenied {
                client_id: client_id.to_string(),
                reason: "relationship traversal requires allow_relationships".to_string(),
            });
        }
        let src = load_record_from_fs(fs, source_space, source_type, source_id)?;
        let rel = src
            .relationships
            .iter()
            .find(|r| r.rel_id == rel_id)
            .ok_or_else(|| DataOwnershipError::RecordNotFound {
                record_id: rel_id.to_string(),
            })?;
        if self
            .authorize_checked(
                client_id,
                rel.target_space_id,
                rel.target_record_type,
                RecordAction::Read,
                now_tick,
            )
            .is_err()
        {
            return Err(DataOwnershipError::RelationshipDoesNotGrantAuthority {
                source_id: source_id.to_string(),
                target_id: rel.target_record_id.clone(),
            });
        }
        load_record_from_fs(
            fs,
            rel.target_space_id,
            rel.target_record_type,
            &rel.target_record_id,
        )
    }

    /// Lists all records of `record_type` inside `space_id` for an authorized caller.
    pub fn list_records<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        include_soft_deleted: bool,
        now_tick: u64,
    ) -> Result<Vec<PersonalRecord>, DataOwnershipError> {
        let _ = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Read,
            now_tick,
        )?;
        Ok(load_all_type_records(fs, space_id, record_type)?
            .into_iter()
            .filter(|r| include_soft_deleted || r.deleted_at_tick.is_none())
            .collect())
    }

    /// Applies an optimistic-concurrency patch transactionally, rejecting racing edits with
    /// [`DataOwnershipError::ConcurrentRevisionConflict`] and preserving unknown fields verbatim.
    #[allow(clippy::too_many_arguments)]
    pub fn update_record<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        record_id: &str,
        expected_revision: u64,
        patch: &RecordPatch,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        validate_identifier(record_id, "record_id")?;
        let grant = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Update,
            now_tick,
        )?;
        validate_patch_scope(grant, patch)?;

        let mut rec = load_record_from_fs(fs, space_id, record_type, record_id)?;
        if !patch
            .client_schema_version
            .is_compatible_with(rec.schema_version)
        {
            return Err(DataOwnershipError::SchemaNegotiationFailed {
                required: patch.client_schema_version,
                available: rec.schema_version,
            });
        }
        if rec.revision != expected_revision {
            return Err(DataOwnershipError::ConcurrentRevisionConflict {
                record_id: record_id.to_string(),
                expected: expected_revision,
                current: rec.revision,
            });
        }

        apply_patch_to_record(&mut rec, patch)?;
        validate_record_shape(&rec)?;
        rec.revision += 1;
        rec.updated_tick = now_tick;
        rec.content_sha256 = compute_record_digest(&rec);

        let snap_name = format!("tx-upd-{}", self.store_sequence + 1);
        fs.snapshot_create(&snap_name, now_tick)?;
        let write_res = (|| -> Result<(), DataOwnershipError> {
            write_live_file(
                fs,
                &record_path(space_id, record_type, record_id),
                encode_record_json(&rec).as_bytes(),
                now_tick,
            )?;
            write_relationships_file(fs, &rec, now_tick)?;
            rebuild_type_index(fs, space_id, record_type, now_tick)?;
            fs.sync()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs.snapshot_rollback(&snap_name, now_tick);
            let _ = fs.snapshot_delete(&snap_name);
            let _ = fs.sync();
            return Err(err);
        }
        fs.snapshot_delete(&snap_name)?;
        self.store_sequence += 1;
        write_schema_meta(
            fs,
            space_id,
            &self.active_schemas,
            self.store_sequence,
            now_tick,
        )?;
        fs.sync()?;
        Ok(rec)
    }

    /// Marks a record soft-deleted (explicit user deletion under retention policy).
    #[allow(clippy::too_many_arguments)]
    pub fn soft_delete_record<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        record_id: &str,
        expected_revision: u64,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        let _ = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Delete,
            now_tick,
        )?;
        let mut rec = load_record_from_fs(fs, space_id, record_type, record_id)?;
        if rec.revision != expected_revision {
            return Err(DataOwnershipError::ConcurrentRevisionConflict {
                record_id: record_id.to_string(),
                expected: expected_revision,
                current: rec.revision,
            });
        }
        rec.deleted_at_tick = Some(now_tick);
        rec.revision += 1;
        rec.updated_tick = now_tick;
        rec.content_sha256 = compute_record_digest(&rec);
        write_live_file(
            fs,
            &record_path(space_id, record_type, record_id),
            encode_record_json(&rec).as_bytes(),
            now_tick,
        )?;
        self.store_sequence += 1;
        rebuild_type_index(fs, space_id, record_type, now_tick)?;
        fs.sync()?;
        Ok(rec)
    }

    /// Restores a soft-deleted record during its retention window.
    pub fn restore_soft_deleted_record<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        record_id: &str,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        let _ = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Delete,
            now_tick,
        )?;
        let mut rec = load_record_from_fs(fs, space_id, record_type, record_id)?;
        rec.deleted_at_tick = None;
        rec.revision += 1;
        rec.updated_tick = now_tick;
        rec.content_sha256 = compute_record_digest(&rec);
        write_live_file(
            fs,
            &record_path(space_id, record_type, record_id),
            encode_record_json(&rec).as_bytes(),
            now_tick,
        )?;
        self.store_sequence += 1;
        rebuild_type_index(fs, space_id, record_type, now_tick)?;
        fs.sync()?;
        Ok(rec)
    }

    /// Permanently purges a soft-deleted record once retention expires (or via manual override).
    #[allow(clippy::too_many_arguments)]
    pub fn purge_soft_deleted_record<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        record_id: &str,
        manual_override: bool,
        now_tick: u64,
    ) -> Result<(), DataOwnershipError> {
        let _ = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Delete,
            now_tick,
        )?;
        let rec = load_record_from_fs(fs, space_id, record_type, record_id)?;
        let deleted_at =
            rec.deleted_at_tick
                .ok_or_else(|| DataOwnershipError::PermissionDenied {
                    client_id: client_id.to_string(),
                    reason: "record must be soft-deleted before purge".to_string(),
                })?;
        let eligible_at = deleted_at.saturating_add(self.retention.soft_delete_retention_ticks);
        if now_tick < eligible_at && !(manual_override && self.retention.allow_manual_purge) {
            return Err(DataOwnershipError::RetentionWindowActive {
                record_id: record_id.to_string(),
                eligible_at_tick: eligible_at,
            });
        }
        let _ = fs.unlink(
            live(&record_path(space_id, record_type, record_id)),
            now_tick,
        );
        let _ = remove_tree_recursive(fs, &attachment_dir(space_id, record_id), now_tick);
        let _ = fs.unlink(live(&relationship_path(space_id, record_id)), now_tick);
        self.store_sequence += 1;
        rebuild_type_index(fs, space_id, record_type, now_tick)?;
        fs.sync()?;
        Ok(())
    }

    /// Uninstalls `app_id`: revokes all grants (`old_client_revoked == true`), optionally removes
    /// private app settings & caches, and preserves 100% of personal records/attachments/links.
    pub fn uninstall_app<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        space_id: SpaceId,
        app_id: &str,
        remove_private_settings: bool,
        remove_caches: bool,
        now_tick: u64,
    ) -> Result<AppUninstallReport, DataOwnershipError> {
        validate_space_id(space_id)?;
        validate_identifier(app_id, "app_id")?;
        let revoked_grant_count = self.revoke_client(app_id, space_id);

        let private_settings_removed = if remove_private_settings {
            remove_tree_recursive(
                fs,
                &format!("/data/spaces/{}/apps/{}", space_id.raw(), app_id),
                now_tick,
            )?
        } else {
            0
        };
        let caches_removed = if remove_caches {
            remove_tree_recursive(
                fs,
                &format!("/data/spaces/{}/caches/{}", space_id.raw(), app_id),
                now_tick,
            )?
        } else {
            0
        };
        fs.sync()?;

        let mut personal_records_preserved = 0usize;
        let mut attachments_preserved = 0usize;
        let mut relationships_preserved = 0usize;
        for rt in [RecordType::Note, RecordType::CalendarEvent] {
            for rec in load_all_type_records(fs, space_id, rt)? {
                personal_records_preserved += 1;
                attachments_preserved += rec.attachments.len();
                relationships_preserved += rec.relationships.len();
            }
        }
        Ok(AppUninstallReport {
            app_id: app_id.to_string(),
            space_id,
            old_client_revoked: true,
            revoked_grant_count,
            private_settings_removed,
            caches_removed,
            personal_records_preserved,
            attachments_preserved,
            relationships_preserved,
        })
    }

    /// Runs a CoW-snapshot-protected schema migration; rolls back cleanly on interruption leaving
    /// `dangling_records == 0`.
    #[allow(clippy::too_many_arguments)]
    pub fn migrate_schema<D: BlockDevice, F>(
        &mut self,
        fs: &mut RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        record_type: RecordType,
        target_version: SchemaVersion,
        mut transform: F,
        interrupt_after_records: Option<usize>,
        now_tick: u64,
    ) -> Result<SchemaMigrationReport, DataOwnershipError>
    where
        F: FnMut(&mut PersonalRecord) -> Result<(), DataOwnershipError>,
    {
        let _ = self.authorize_checked(
            client_id,
            space_id,
            record_type,
            RecordAction::Migrate,
            now_tick,
        )?;
        if target_version.major == 0 {
            return Err(DataOwnershipError::InvalidSchemaVersion);
        }
        let from_version = self.active_schema_version(space_id, record_type);
        let snap_name = format!("mig-pre-{}-{}", space_id.raw(), self.store_sequence + 1);
        fs.snapshot_create(&snap_name, now_tick)?;

        let records = load_all_type_records(fs, space_id, record_type)?;
        let mut migrated = 0usize;
        for (idx, mut rec) in records.into_iter().enumerate() {
            if interrupt_after_records == Some(idx) {
                fs.snapshot_rollback(&snap_name, now_tick)?;
                fs.snapshot_delete(&snap_name)?;
                fs.sync()?;
                let integrity = self.verify_integrity(fs, space_id)?;
                return Err(DataOwnershipError::MigrationInterruptedRolledBack {
                    from: from_version,
                    to: target_version,
                    dangling_records: integrity.dangling_records,
                });
            }
            if let Err(err) = transform(&mut rec) {
                fs.snapshot_rollback(&snap_name, now_tick)?;
                fs.snapshot_delete(&snap_name)?;
                fs.sync()?;
                return Err(err);
            }
            rec.schema_version = target_version;
            rec.revision += 1;
            rec.updated_tick = now_tick;
            rec.content_sha256 = compute_record_digest(&rec);
            write_live_file(
                fs,
                &record_path(space_id, record_type, &rec.record_id),
                encode_record_json(&rec).as_bytes(),
                now_tick,
            )?;
            migrated += 1;
        }

        self.active_schemas
            .insert((space_id, record_type), target_version);
        self.store_sequence += 1;
        rebuild_type_index(fs, space_id, record_type, now_tick)?;
        write_schema_meta(
            fs,
            space_id,
            &self.active_schemas,
            self.store_sequence,
            now_tick,
        )?;
        fs.snapshot_delete(&snap_name)?;
        fs.sync()?;

        let integrity = self.verify_integrity(fs, space_id)?;
        Ok(SchemaMigrationReport {
            space_id,
            record_type,
            from_version,
            to_version: target_version,
            migrated_records: migrated,
            dangling_records: integrity.dangling_records,
            rolled_back: false,
        })
    }
}
