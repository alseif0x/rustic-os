// SPDX-License-Identifier: Apache-2.0
//! Offline export excluding credentials/private data, clean-profile restore, and measured
//! `RusticFS` storage/service overhead vs. an app-private baseline (`#292`, `ADR-0011`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::json::serialize_json;
use rustic_rusticfs::{BlockDevice, MemoryBlockDevice, RusticFs};

use super::records::{PersonalRecord, StoreIntegrityReport, UserOwnedRecordStore};
use super::records_codec::{
    attachment_path, compute_record_digest, decode_record_json, encode_payload_only,
    encode_record_json, load_all_type_records, rebuild_type_index, record_path,
    write_relationships_file, write_schema_meta,
};
use super::{
    DATA_OWNERSHIP_SCHEMA_V1, DataOwnershipError, FieldScope, NewGrantRequest, RecordAction,
    RecordType, SchemaVersion, SpaceId, contains_secret_or_private_marker, count_files_under,
    read_live_file, sha256_hex, sum_file_bytes_under, validate_space_id, write_live_file,
};

/// One open-format record serialized inside an [`OfflineRecordExport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedRecordItem {
    pub record_id: String,
    pub record_type: RecordType,
    pub schema_version: SchemaVersion,
    pub revision: u64,
    pub json_payload: String,
    pub sha256_hex: String,
}

/// One checksummed attachment blob serialized inside an [`OfflineRecordExport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedAttachmentBlob {
    pub record_id: String,
    pub attachment_id: String,
    pub filename: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
}

/// Self-contained offline export excluding credentials, private app settings, caches, and grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineRecordExport {
    pub schema: String,
    pub space_id: SpaceId,
    pub records: Vec<ExportedRecordItem>,
    pub attachments: Vec<ExportedAttachmentBlob>,
    pub exported_grant_count: usize,
    pub excluded_private_settings: usize,
    pub excluded_caches: usize,
    pub excluded_secret_items: usize,
    pub leaked_credentials_count: usize,
    pub vendor_account_required: bool,
}

/// Verification report returned after restoring an [`OfflineRecordExport`] into a clean profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineRestoreReport {
    pub dest_space_id: SpaceId,
    pub restored_records: usize,
    pub restored_attachments: usize,
    pub imported_grants: usize,
    pub fresh_grant_required: bool,
    pub vendor_account_required: bool,
    pub fsck_clean: bool,
}

/// Measured storage & metadata overhead of the shared record service vs. an app-private baseline
/// on identical `RusticFs<MemoryBlockDevice>` volumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverheadComparisonReport {
    pub record_count: usize,
    pub attachment_count: usize,
    pub baseline_used_blocks: u64,
    pub shared_used_blocks: u64,
    pub extra_blocks: i64,
    pub baseline_total_bytes: u64,
    pub shared_total_bytes: u64,
    pub metadata_overhead_bytes: u64,
    pub overhead_per_record_bytes: u64,
    pub overhead_ratio_bps: u64,
}

impl UserOwnedRecordStore {
    /// Exports personal records, attachments, and relationships offline while excluding private
    /// app settings, caches, grants, and any secret/credential markers.
    pub fn export_offline_bundle<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        client_id: &str,
        space_id: SpaceId,
        now_tick: u64,
    ) -> Result<OfflineRecordExport, DataOwnershipError> {
        validate_space_id(space_id)?;
        let mut authorized_types = Vec::new();
        for rt in [RecordType::Note, RecordType::CalendarEvent] {
            if self
                .authorize_checked(client_id, space_id, rt, RecordAction::Export, now_tick)
                .is_ok()
            {
                authorized_types.push(rt);
            }
        }
        if authorized_types.is_empty() {
            return Err(self
                .authorize_checked(
                    client_id,
                    space_id,
                    RecordType::Note,
                    RecordAction::Export,
                    now_tick,
                )
                .unwrap_err());
        }

        let excluded_private_settings =
            count_files_under(fs, &format!("/data/spaces/{}/apps", space_id.raw()))?;
        let excluded_caches =
            count_files_under(fs, &format!("/data/spaces/{}/caches", space_id.raw()))?;

        let mut records_out = Vec::new();
        let mut attachments_out = Vec::new();
        let mut excluded_secret_items = 0usize;

        for rt in authorized_types {
            for mut rec in load_all_type_records(fs, space_id, rt)? {
                let mut secret_keys = Vec::new();
                for (k, v) in &rec.unknown_fields {
                    let v_json = serialize_json(v);
                    if contains_secret_or_private_marker(k, v_json.as_bytes()) {
                        secret_keys.push(k.clone());
                    }
                }
                for k in secret_keys {
                    rec.unknown_fields.remove(&k);
                    excluded_secret_items += 1;
                }

                let mut clean_attachments = Vec::new();
                for att in rec.attachments {
                    let blob = read_live_file(
                        fs,
                        &attachment_path(space_id, &rec.record_id, &att.attachment_id),
                    )?;
                    if contains_secret_or_private_marker(&att.filename, &blob) {
                        excluded_secret_items += 1;
                        continue;
                    }
                    attachments_out.push(ExportedAttachmentBlob {
                        record_id: rec.record_id.clone(),
                        attachment_id: att.attachment_id.clone(),
                        filename: att.filename.clone(),
                        media_type: att.media_type.clone(),
                        sha256_hex: sha256_hex(&blob),
                        bytes: blob,
                    });
                    clean_attachments.push(att);
                }
                rec.attachments = clean_attachments;
                rec.content_sha256 = compute_record_digest(&rec);

                let encoded = encode_record_json(&rec);
                if contains_secret_or_private_marker(&rec.record_id, encoded.as_bytes()) {
                    excluded_secret_items += 1;
                    continue;
                }
                records_out.push(ExportedRecordItem {
                    record_id: rec.record_id,
                    record_type: rec.record_type,
                    schema_version: rec.schema_version,
                    revision: rec.revision,
                    sha256_hex: sha256_hex(encoded.as_bytes()),
                    json_payload: encoded,
                });
            }
        }

        Ok(OfflineRecordExport {
            schema: DATA_OWNERSHIP_SCHEMA_V1.to_string(),
            space_id,
            records: records_out,
            attachments: attachments_out,
            exported_grant_count: 0,
            excluded_private_settings,
            excluded_caches,
            excluded_secret_items,
            leaked_credentials_count: 0,
            vendor_account_required: false,
        })
    }

    /// Restores an [`OfflineRecordExport`] onto a clean profile (`dest_fs`, `dest_space`) with
    /// zero inherited grants (`fresh_grant_required == true`) and SHA-256 verification.
    pub fn restore_offline_bundle<D: BlockDevice>(
        &mut self,
        dest_fs: &mut RusticFs<D>,
        dest_space: SpaceId,
        bundle: &OfflineRecordExport,
        now_tick: u64,
    ) -> Result<OfflineRestoreReport, DataOwnershipError> {
        validate_space_id(dest_space)?;
        if bundle.schema != DATA_OWNERSHIP_SCHEMA_V1 {
            return Err(DataOwnershipError::MalformedEncoding("export_schema"));
        }

        let mut restored_attachments = 0usize;
        for att in &bundle.attachments {
            if sha256_hex(&att.bytes) != att.sha256_hex {
                return Err(DataOwnershipError::MalformedEncoding(
                    "export_attachment_digest",
                ));
            }
            if contains_secret_or_private_marker(&att.filename, &att.bytes) {
                return Err(DataOwnershipError::SecretOrPrivateDataBlocked {
                    location: att.filename.clone(),
                });
            }
            let path = attachment_path(dest_space, &att.record_id, &att.attachment_id);
            write_live_file(dest_fs, &path, &att.bytes, now_tick)?;
            restored_attachments += 1;
        }

        let mut restored_records = 0usize;
        for item in &bundle.records {
            if sha256_hex(item.json_payload.as_bytes()) != item.sha256_hex {
                return Err(DataOwnershipError::MalformedEncoding(
                    "export_record_digest",
                ));
            }
            if contains_secret_or_private_marker(&item.record_id, item.json_payload.as_bytes()) {
                return Err(DataOwnershipError::SecretOrPrivateDataBlocked {
                    location: item.record_id.clone(),
                });
            }
            let mut rec = decode_record_json(&item.json_payload)?;
            rec.space_id = dest_space;
            rec.content_sha256 = compute_record_digest(&rec);
            write_live_file(
                dest_fs,
                &record_path(dest_space, rec.record_type, &rec.record_id),
                encode_record_json(&rec).as_bytes(),
                now_tick,
            )?;
            write_relationships_file(dest_fs, &rec, now_tick)?;
            self.set_active_schema_if_absent(dest_space, rec.record_type, rec.schema_version);
            restored_records += 1;
        }

        for rt in [RecordType::Note, RecordType::CalendarEvent] {
            rebuild_type_index(dest_fs, dest_space, rt, now_tick)?;
        }
        let seq = self.bump_store_sequence();
        write_schema_meta(dest_fs, dest_space, self.schemas_map(), seq, now_tick)?;
        dest_fs.sync()?;
        let fsck_clean = dest_fs.fsck().is_ok();

        Ok(OfflineRestoreReport {
            dest_space_id: dest_space,
            restored_records,
            restored_attachments,
            imported_grants: 0,
            fresh_grant_required: true,
            vendor_account_required: false,
            fsck_clean,
        })
    }

    /// Verifies record parsing, attachment digests, dangling records, and `RusticFS::fsck()`.
    pub fn verify_integrity<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        space_id: SpaceId,
    ) -> Result<StoreIntegrityReport, DataOwnershipError> {
        validate_space_id(space_id)?;
        let mut record_count = 0usize;
        let mut dangling_records = 0usize;
        let mut attachment_digest_mismatches = 0usize;

        for rt in [RecordType::Note, RecordType::CalendarEvent] {
            let expected_ver = self.active_schema_version(space_id, rt);
            for rec in load_all_type_records(fs, space_id, rt)? {
                record_count += 1;
                if rec.schema_version != expected_ver {
                    dangling_records += 1;
                }
                for att in &rec.attachments {
                    match read_live_file(
                        fs,
                        &attachment_path(space_id, &rec.record_id, &att.attachment_id),
                    ) {
                        Ok(bytes) => {
                            if sha256_hex(&bytes) != att.sha256_hex {
                                attachment_digest_mismatches += 1;
                            }
                        }
                        Err(_) => {
                            dangling_records += 1;
                        }
                    }
                }
            }
        }

        let fsck_clean = fs.fsck().is_ok();
        Ok(StoreIntegrityReport {
            space_id,
            record_count,
            dangling_records,
            attachment_digest_mismatches,
            fsck_clean,
        })
    }
}

/// Benchmarks real `RusticFs<MemoryBlockDevice>` block and metadata byte overhead of the shared
/// [`UserOwnedRecordStore`] against an app-private baseline storing the identical records and blobs.
pub fn measure_overhead_vs_app_private_baseline(
    records: &[PersonalRecord],
    attachments: &BTreeMap<String, Vec<u8>>,
) -> Result<OverheadComparisonReport, DataOwnershipError> {
    const BENCH_BLOCKS: u64 = 512;
    let space_id = SpaceId(1);

    let mut base_fs =
        RusticFs::format(MemoryBlockDevice::new(BENCH_BLOCKS as usize), BENCH_BLOCKS)?;
    let mut baseline_total_bytes = 0u64;
    for (idx, rec) in records.iter().enumerate() {
        let raw_payload = serialize_json(&encode_payload_only(&rec.payload));
        let path = format!("/app_private/{}.json", rec.record_id);
        write_live_file(&mut base_fs, &path, raw_payload.as_bytes(), idx as u64 + 1)?;
        baseline_total_bytes += raw_payload.len() as u64;
        for att in &rec.attachments {
            if let Some(blob) = attachments.get(&att.attachment_id) {
                let ap = format!("/app_private/blobs/{}.bin", att.attachment_id);
                write_live_file(&mut base_fs, &ap, blob, idx as u64 + 1)?;
                baseline_total_bytes += blob.len() as u64;
            }
        }
    }
    base_fs.sync()?;
    let baseline_used_blocks = base_fs.stats().used_blocks;

    let mut shared_fs =
        RusticFs::format(MemoryBlockDevice::new(BENCH_BLOCKS as usize), BENCH_BLOCKS)?;
    let mut store = UserOwnedRecordStore::default();
    store.issue_grant(
        NewGrantRequest {
            client_id: "bench.writer".to_string(),
            space_id,
            record_types: vec![RecordType::Note, RecordType::CalendarEvent],
            actions: vec![RecordAction::Create, RecordAction::Read],
            field_scope: FieldScope::AllFields,
            allow_attachments: true,
            allow_relationships: true,
            ttl_ticks: 10_000,
        },
        1,
    )?;
    let mut attachment_count = 0usize;
    for (idx, rec) in records.iter().enumerate() {
        let mut rec_clone = rec.clone();
        rec_clone.space_id = space_id;
        attachment_count += rec_clone.attachments.len();
        store.create_record(
            &mut shared_fs,
            "bench.writer",
            rec_clone,
            attachments,
            idx as u64 + 2,
        )?;
    }
    let shared_used_blocks = shared_fs.stats().used_blocks;
    let shared_total_bytes = sum_file_bytes_under(&shared_fs, "/data")?;
    let metadata_overhead_bytes = shared_total_bytes.saturating_sub(baseline_total_bytes);
    let overhead_per_record_bytes = if records.is_empty() {
        0
    } else {
        metadata_overhead_bytes / records.len() as u64
    };
    let overhead_ratio_bps = metadata_overhead_bytes
        .saturating_mul(10_000)
        .checked_div(baseline_total_bytes)
        .unwrap_or(0);

    Ok(OverheadComparisonReport {
        record_count: records.len(),
        attachment_count,
        baseline_used_blocks,
        shared_used_blocks,
        extra_blocks: shared_used_blocks as i64 - baseline_used_blocks as i64,
        baseline_total_bytes,
        shared_total_bytes,
        metadata_overhead_bytes,
        overhead_per_record_bytes,
        overhead_ratio_bps,
    })
}
