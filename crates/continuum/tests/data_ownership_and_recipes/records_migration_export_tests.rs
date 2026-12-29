// SPDX-License-Identifier: Apache-2.0
//! `#292` concurrency conflict, interrupted CoW schema migration rollback, offline export /
//! clean-profile restore, and measured app-private baseline overhead tests over real `RusticFS`.

use std::collections::BTreeMap;

use rustic_continuum::data_ownership::{
    AttachmentMeta, DATA_OWNERSHIP_SCHEMA_V1, DataOwnershipError, PersonalRecord, RecordAction,
    RecordPatch, RecordPayload, RecordType, SchemaVersion, SpaceId, UserOwnedRecordStore,
    measure_overhead_vs_app_private_baseline,
};
use rustic_rbus::json::JsonValue;

use super::fixtures::{fresh_fs, full_grant, sample_event};

#[test]
fn concurrent_revision_conflict_and_interrupted_schema_migration_rollback() {
    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::default();
    let space = SpaceId::new(1).unwrap();

    for client in ["client.alpha", "client.beta"] {
        store
            .issue_grant(
                full_grant(
                    client,
                    space,
                    vec![RecordType::Note],
                    vec![
                        RecordAction::Create,
                        RecordAction::Read,
                        RecordAction::Update,
                        RecordAction::Migrate,
                    ],
                ),
                1,
            )
            .unwrap();
    }

    for id in ["n1", "n2", "n3"] {
        store
            .create_record(
                &mut fs,
                "client.alpha",
                PersonalRecord::new_note(id, space, format!("Title {id}"), "Initial", vec![]),
                &BTreeMap::new(),
                2,
            )
            .unwrap();
    }

    // Two clients race on n1 (both observed revision 1). Alpha wins; Beta gets conflict.
    let alpha_patch = RecordPatch {
        set_body: Some("Alpha edit".to_string()),
        ..RecordPatch::default()
    };
    let beta_patch = RecordPatch {
        set_body: Some("Beta stale overwrite".to_string()),
        ..RecordPatch::default()
    };
    let committed = store
        .update_record(
            &mut fs,
            "client.alpha",
            space,
            RecordType::Note,
            "n1",
            1,
            &alpha_patch,
            3,
        )
        .unwrap();
    assert_eq!(committed.revision, 2);
    assert_eq!(
        store.update_record(
            &mut fs,
            "client.beta",
            space,
            RecordType::Note,
            "n1",
            1,
            &beta_patch,
            4
        ),
        Err(DataOwnershipError::ConcurrentRevisionConflict {
            record_id: "n1".to_string(),
            expected: 1,
            current: 2,
        })
    );
    let after_conflict = store
        .read_record(&fs, "client.alpha", space, RecordType::Note, "n1", 5)
        .unwrap();
    assert!(matches!(
        after_conflict.payload,
        RecordPayload::Note(ref n) if n.body == "Alpha edit"
    ));

    // Interrupted schema migration 1.0 -> 2.0 rolls back via RusticFS CoW snapshot cleanly.
    let v2 = SchemaVersion::new(2, 0).unwrap();
    let interrupted = store.migrate_schema(
        &mut fs,
        "client.alpha",
        space,
        RecordType::Note,
        v2,
        |rec| {
            rec.unknown_fields
                .insert("migrated_v2".to_string(), JsonValue::Bool(true));
            Ok(())
        },
        Some(2),
        10,
    );
    assert_eq!(
        interrupted,
        Err(DataOwnershipError::MigrationInterruptedRolledBack {
            from: SchemaVersion { major: 1, minor: 0 },
            to: v2,
            dangling_records: 0,
        })
    );
    assert_eq!(
        store.active_schema_version(space, RecordType::Note),
        SchemaVersion { major: 1, minor: 0 }
    );
    let all_prior = store
        .list_records(&fs, "client.alpha", space, RecordType::Note, false, 11)
        .unwrap();
    assert_eq!(all_prior.len(), 3);
    assert!(
        all_prior
            .iter()
            .all(|r| r.schema_version == SchemaVersion { major: 1, minor: 0 })
    );
    assert!(
        all_prior
            .iter()
            .all(|r| !r.unknown_fields.contains_key("migrated_v2"))
    );

    let integrity = store.verify_integrity(&fs, space).unwrap();
    assert_eq!(integrity.dangling_records, 0);
    assert!(integrity.fsck_clean);

    // Retry without interruption succeeds cleanly; incompatible 1.0 client fails negotiation.
    let report = store
        .migrate_schema(
            &mut fs,
            "client.alpha",
            space,
            RecordType::Note,
            v2,
            |rec| {
                rec.unknown_fields
                    .insert("migrated_v2".to_string(), JsonValue::Bool(true));
                Ok(())
            },
            None,
            12,
        )
        .unwrap();
    assert_eq!(report.migrated_records, 3);
    assert_eq!(report.dangling_records, 0);
    assert!(!report.rolled_back);
    assert!(matches!(
        store.update_record(
            &mut fs,
            "client.beta",
            space,
            RecordType::Note,
            "n1",
            3,
            &RecordPatch::default(),
            13
        ),
        Err(DataOwnershipError::SchemaNegotiationFailed { .. })
    ));
}

#[test]
fn offline_export_clean_profile_restore_and_measured_overhead_baseline() {
    let mut src_fs = fresh_fs();
    let mut src_store = UserOwnedRecordStore::default();
    let s1 = SpaceId::new(1).unwrap();

    src_store
        .issue_grant(
            full_grant(
                "client.exporter",
                s1,
                vec![RecordType::Note, RecordType::CalendarEvent],
                vec![
                    RecordAction::Create,
                    RecordAction::Read,
                    RecordAction::Export,
                ],
            ),
            1,
        )
        .unwrap();

    src_store
        .write_private_app_setting(
            &mut src_fs,
            s1,
            "client.exporter",
            "ui_prefs",
            r#"{"font":14}"#,
            2,
        )
        .unwrap();
    src_store
        .write_app_cache(
            &mut src_fs,
            s1,
            "client.exporter",
            "thumb_cache",
            b"CACHE",
            2,
        )
        .unwrap();

    let mut note = PersonalRecord::new_note(
        "note-clean",
        s1,
        "Portable Journal",
        "Zero vendor lock-in.",
        vec!["personal".to_string()],
    );
    note.unknown_fields.insert(
        "api_key".to_string(),
        JsonValue::Str("sk-secret-must-be-stripped".to_string()),
    );
    note.unknown_fields
        .insert("mood".to_string(), JsonValue::Str("focused".to_string()));
    note.attachments.push(AttachmentMeta {
        attachment_id: "diagram".to_string(),
        filename: "diagram.svg".to_string(),
        media_type: "image/svg+xml".to_string(),
        byte_len: 0,
        sha256_hex: String::new(),
    });
    note.attachments.push(AttachmentMeta {
        attachment_id: "leaked-key".to_string(),
        filename: "id_rsa.pem".to_string(),
        media_type: "application/x-pem-file".to_string(),
        byte_len: 0,
        sha256_hex: String::new(),
    });

    let mut blobs = BTreeMap::new();
    blobs.insert("diagram".to_string(), b"<svg>rustic</svg>".to_vec());
    blobs.insert(
        "leaked-key".to_string(),
        b"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----".to_vec(),
    );
    src_store
        .create_record(&mut src_fs, "client.exporter", note, &blobs, 3)
        .unwrap();

    let bundle = src_store
        .export_offline_bundle(&src_fs, "client.exporter", s1, 4)
        .unwrap();
    assert_eq!(bundle.schema, DATA_OWNERSHIP_SCHEMA_V1);
    assert_eq!(bundle.exported_grant_count, 0);
    assert_eq!(bundle.excluded_private_settings, 1);
    assert_eq!(bundle.excluded_caches, 1);
    assert_eq!(bundle.excluded_secret_items, 2);
    assert_eq!(bundle.leaked_credentials_count, 0);
    assert!(!bundle.vendor_account_required);
    assert_eq!(bundle.records.len(), 1);
    assert_eq!(bundle.attachments.len(), 1);
    assert_eq!(bundle.attachments[0].attachment_id, "diagram");

    // Restore into a completely fresh RusticFS clean profile with zero inherited grants.
    let mut clean_fs = fresh_fs();
    let mut clean_store = UserOwnedRecordStore::default();
    let clean_space = SpaceId::new(3).unwrap();
    let restore = clean_store
        .restore_offline_bundle(&mut clean_fs, clean_space, &bundle, 10)
        .unwrap();
    assert_eq!(restore.restored_records, 1);
    assert_eq!(restore.restored_attachments, 1);
    assert_eq!(restore.imported_grants, 0);
    assert!(restore.fresh_grant_required);
    assert!(!restore.vendor_account_required);
    assert!(restore.fsck_clean);

    // Client on clean profile needs a fresh grant; restored record has zero leaked secrets.
    assert!(matches!(
        clean_store.read_record(
            &clean_fs,
            "client.exporter",
            clean_space,
            RecordType::Note,
            "note-clean",
            11
        ),
        Err(DataOwnershipError::FreshGrantRequired { .. })
    ));
    clean_store
        .issue_grant(
            full_grant(
                "clean.reader",
                clean_space,
                vec![RecordType::Note],
                vec![RecordAction::Read],
            ),
            12,
        )
        .unwrap();
    let restored_rec = clean_store
        .read_record(
            &clean_fs,
            "clean.reader",
            clean_space,
            RecordType::Note,
            "note-clean",
            13,
        )
        .unwrap();
    assert!(!restored_rec.unknown_fields.contains_key("api_key"));
    assert_eq!(
        restored_rec.unknown_fields.get("mood"),
        Some(&JsonValue::Str("focused".to_string()))
    );

    // Measure concrete RusticFS block & metadata byte overhead vs. an app-private baseline.
    let mut bench_note = PersonalRecord::new_note(
        "bench-n1",
        s1,
        "Overhead Sample Note",
        "Payload text for real RusticFS overhead measurement.",
        vec!["bench".to_string()],
    );
    bench_note.attachments.push(AttachmentMeta {
        attachment_id: "att-1".to_string(),
        filename: "clip.bin".to_string(),
        media_type: "application/octet-stream".to_string(),
        byte_len: 0,
        sha256_hex: String::new(),
    });
    let bench_ev = sample_event("bench-e1", s1, "Overhead Sample Event", "UTC");
    let mut bench_blobs = BTreeMap::new();
    bench_blobs.insert("att-1".to_string(), vec![0xAB; 2048]);
    let report =
        measure_overhead_vs_app_private_baseline(&[bench_note, bench_ev], &bench_blobs).unwrap();
    assert_eq!(report.record_count, 2);
    assert_eq!(report.attachment_count, 1);
    assert!(report.baseline_used_blocks > 0);
    assert!(report.shared_used_blocks >= report.baseline_used_blocks);
    assert!(report.shared_total_bytes > report.baseline_total_bytes);
    assert!(report.metadata_overhead_bytes > 0);
    assert!(report.overhead_per_record_bytes > 0);
}
