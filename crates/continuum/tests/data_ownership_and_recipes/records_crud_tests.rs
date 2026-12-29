// SPDX-License-Identifier: Apache-2.0
//! `#292` User-Owned Record Store CRUD, `ADR-0002` guardrails, app replacement, relationships,
//! and retention acceptance tests over real `RusticFs<MemoryBlockDevice>`.

use std::collections::BTreeMap;

use rustic_continuum::data_ownership::{
    AttachmentMeta, DATA_OWNERSHIP_SCHEMA_V1, DataOwnershipError, FieldScope,
    LIVE_COMPONENTS_SCHEMA_V1, NewGrantRequest, PersonalRecord, RECIPES_SCHEMA_V1, RecordAction,
    RecordPatch, RecordRelationship, RecordType, RetentionPolicy, SpaceId, UserOwnedRecordStore,
    canonical_domain_adapters,
};
use rustic_rbus::json::JsonValue;

use super::fixtures::{fresh_fs, full_grant, sample_event};

#[test]
fn schema_constants_domain_adapters_and_adr0002_grant_guardrails() {
    assert_eq!(DATA_OWNERSHIP_SCHEMA_V1, "rustic-data-ownership-v1");
    assert_eq!(LIVE_COMPONENTS_SCHEMA_V1, "rustic-live-components-v1");
    assert_eq!(RECIPES_SCHEMA_V1, "rustic-recipes-v1");

    let adapters = canonical_domain_adapters();
    assert_eq!(adapters.len(), 8);
    let implemented: Vec<RecordType> = adapters
        .iter()
        .filter(|a| a.implemented_in_v1)
        .map(|a| a.record_type)
        .collect();
    assert_eq!(
        implemented,
        vec![RecordType::Note, RecordType::CalendarEvent]
    );
    let mapped_followup: Vec<RecordType> = adapters
        .iter()
        .filter(|a| !a.implemented_in_v1)
        .map(|a| a.record_type)
        .collect();
    assert_eq!(
        mapped_followup,
        vec![
            RecordType::Contact,
            RecordType::Media,
            RecordType::Task,
            RecordType::Document,
            RecordType::Project,
            RecordType::Knowledge,
        ]
    );
    assert!(adapters.iter().all(|a| a.specialized_app_formats_preserved));

    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::default();
    let space1 = SpaceId::new(1).unwrap();
    let space2 = SpaceId::new(2).unwrap();

    // SpaceId(0), coarse tiers, empty scopes, and zero TTL all fail closed.
    assert_eq!(
        store.issue_grant(
            full_grant(
                "app.a",
                SpaceId(0),
                vec![RecordType::Note],
                vec![RecordAction::Read]
            ),
            1
        ),
        Err(DataOwnershipError::InvalidSpaceId)
    );
    assert_eq!(
        store.issue_grant(
            full_grant(
                "all",
                space1,
                vec![RecordType::Note],
                vec![RecordAction::Read]
            ),
            1
        ),
        Err(DataOwnershipError::CoarseTierOrGlobalAccessForbidden)
    );
    let mut zero_ttl = full_grant(
        "app.a",
        space1,
        vec![RecordType::Note],
        vec![RecordAction::Read],
    );
    zero_ttl.ttl_ticks = 0;
    assert_eq!(
        store.issue_grant(zero_ttl, 1),
        Err(DataOwnershipError::InvalidGrantTtl)
    );

    // Writer in space1 creates a note; reader with AllowedFields(["title"]) cannot see "body"
    // or mutate out-of-scope fields, and cross-space access in space2 fails closed.
    store
        .issue_grant(
            full_grant(
                "writer.s1",
                space1,
                vec![RecordType::Note],
                vec![
                    RecordAction::Create,
                    RecordAction::Read,
                    RecordAction::Update,
                ],
            ),
            1,
        )
        .unwrap();
    store
        .issue_grant(
            NewGrantRequest {
                client_id: "scoped.reader".to_string(),
                space_id: space1,
                record_types: vec![RecordType::Note],
                actions: vec![RecordAction::Read, RecordAction::Update],
                field_scope: FieldScope::AllowedFields(vec!["title".to_string()]),
                allow_attachments: false,
                allow_relationships: false,
                ttl_ticks: 1000,
            },
            1,
        )
        .unwrap();

    let note = PersonalRecord::new_note(
        "note-scoped",
        space1,
        "Public Title",
        "Private Body",
        vec!["music".to_string()],
    );
    store
        .create_record(&mut fs, "writer.s1", note, &BTreeMap::new(), 2)
        .unwrap();

    let view = store
        .read_record_scoped(
            &fs,
            "scoped.reader",
            space1,
            RecordType::Note,
            "note-scoped",
            3,
        )
        .unwrap();
    assert_eq!(
        view.visible_fields.get("title"),
        Some(&JsonValue::Str("Public Title".to_string()))
    );
    assert!(!view.visible_fields.contains_key("body"));
    assert!(view.redacted_fields.contains(&"body".to_string()));
    assert!(!view.attachments_accessible);

    // Out-of-scope update fails closed; in-scope update succeeds.
    let bad_patch = RecordPatch {
        set_body: Some("hijack".to_string()),
        ..RecordPatch::default()
    };
    assert_eq!(
        store.update_record(
            &mut fs,
            "scoped.reader",
            space1,
            RecordType::Note,
            "note-scoped",
            1,
            &bad_patch,
            4
        ),
        Err(DataOwnershipError::FieldOutOfScope {
            field: "body".to_string()
        })
    );
    let ok_patch = RecordPatch {
        set_title: Some("Updated Title".to_string()),
        ..RecordPatch::default()
    };
    let updated = store
        .update_record(
            &mut fs,
            "scoped.reader",
            space1,
            RecordType::Note,
            "note-scoped",
            1,
            &ok_patch,
            5,
        )
        .unwrap();
    assert_eq!(updated.revision, 2);

    // Cross-space read in space2 requires a fresh grant in space2 (zero global visibility).
    assert!(matches!(
        store.read_record(&fs, "writer.s1", space2, RecordType::Note, "note-scoped", 6),
        Err(DataOwnershipError::FreshGrantRequired { .. })
    ));
}

#[test]
fn notes_unicode_attachments_unknown_fields_and_app_replacement() {
    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::default();
    let space = SpaceId::new(1).unwrap();

    store
        .issue_grant(
            full_grant(
                "app.notes-v1",
                space,
                vec![RecordType::Note],
                vec![
                    RecordAction::Create,
                    RecordAction::Read,
                    RecordAction::Update,
                ],
            ),
            1,
        )
        .unwrap();

    // Writer app #1 stores private settings + ephemeral caches separately from personal records.
    store
        .write_private_app_setting(
            &mut fs,
            space,
            "app.notes-v1",
            "theme",
            r#"{"dark":true}"#,
            2,
        )
        .unwrap();
    store
        .write_app_cache(
            &mut fs,
            space,
            "app.notes-v1",
            "search_trie",
            b"\x01\x02\x03\x04",
            2,
        )
        .unwrap();

    let mut note = PersonalRecord::new_note(
        "note-symphony",
        space,
        "Ensayo Sinfónico — 音楽ノート ♯♭",
        "Acordes en Mi bemol mayor (E♭) y notas de dirección.",
        vec!["orquesta".to_string(), "ensayo".to_string()],
    );
    note.attachments.push(AttachmentMeta {
        attachment_id: "score-pdf".to_string(),
        filename: "partitura-es.pdf".to_string(),
        media_type: "application/pdf".to_string(),
        byte_len: 0,
        sha256_hex: String::new(),
    });
    note.relationships.push(RecordRelationship {
        rel_id: "rel-rehearsal".to_string(),
        relation_kind: "attached_to_event".to_string(),
        target_space_id: space,
        target_record_type: RecordType::CalendarEvent,
        target_record_id: "ev-friday".to_string(),
    });
    note.unknown_fields.insert(
        "custom_chord_grid".to_string(),
        JsonValue::Str("Cmaj7 | Fmaj7 | G7 | Cmaj7".to_string()),
    );
    note.unknown_fields
        .insert("app1_color_tag".to_string(), JsonValue::Int(42));

    let pdf_bytes = b"%PDF-1.7\n%RusticOS Unicode Score\n".to_vec();
    let mut blobs = BTreeMap::new();
    blobs.insert("score-pdf".to_string(), pdf_bytes.clone());

    let created = store
        .create_record(&mut fs, "app.notes-v1", note, &blobs, 3)
        .unwrap();
    assert_eq!(created.revision, 1);

    // Compatible edit touching only `body` MUST preserve all unknown fields verbatim.
    let patch = RecordPatch {
        set_body: Some("Updated body preserving unknown fields — 完了".to_string()),
        ..RecordPatch::default()
    };
    let edited = store
        .update_record(
            &mut fs,
            "app.notes-v1",
            space,
            RecordType::Note,
            "note-symphony",
            1,
            &patch,
            4,
        )
        .unwrap();
    assert_eq!(edited.revision, 2);
    assert_eq!(
        edited.unknown_fields.get("custom_chord_grid"),
        Some(&JsonValue::Str("Cmaj7 | Fmaj7 | G7 | Cmaj7".to_string()))
    );
    assert_eq!(
        edited.unknown_fields.get("app1_color_tag"),
        Some(&JsonValue::Int(42))
    );

    // Uninstall writer app #1: revokes grants + removes private settings/caches, keeps records.
    let uninstall = store
        .uninstall_app(&mut fs, space, "app.notes-v1", true, true, 5)
        .unwrap();
    assert!(uninstall.old_client_revoked);
    assert_eq!(uninstall.revoked_grant_count, 1);
    assert_eq!(uninstall.private_settings_removed, 1);
    assert_eq!(uninstall.caches_removed, 1);
    assert_eq!(uninstall.personal_records_preserved, 1);
    assert_eq!(uninstall.attachments_preserved, 1);
    assert_eq!(uninstall.relationships_preserved, 1);

    // Old client #1 is blocked immediately.
    assert!(matches!(
        store.read_record(
            &fs,
            "app.notes-v1",
            space,
            RecordType::Note,
            "note-symphony",
            6
        ),
        Err(DataOwnershipError::ClientRevoked { .. })
    ));

    // Replacement client #2 requires a fresh ADR-0002 grant (zero inherited access, zero account).
    assert!(matches!(
        store.read_record(
            &fs,
            "app.notes-replacement",
            space,
            RecordType::Note,
            "note-symphony",
            6
        ),
        Err(DataOwnershipError::FreshGrantRequired { .. })
    ));

    store
        .issue_grant(
            full_grant(
                "app.notes-replacement",
                space,
                vec![RecordType::Note],
                vec![RecordAction::Read],
            ),
            7,
        )
        .unwrap();
    let loaded = store
        .read_record(
            &fs,
            "app.notes-replacement",
            space,
            RecordType::Note,
            "note-symphony",
            8,
        )
        .unwrap();
    assert_eq!(loaded.revision, 2);
    assert_eq!(
        loaded.unknown_fields.get("custom_chord_grid"),
        Some(&JsonValue::Str("Cmaj7 | Fmaj7 | G7 | Cmaj7".to_string()))
    );
    assert_eq!(loaded.relationships.len(), 1);
    let read_pdf = store
        .read_attachment(
            &fs,
            "app.notes-replacement",
            space,
            RecordType::Note,
            "note-symphony",
            "score-pdf",
            8,
        )
        .unwrap();
    assert_eq!(read_pdf, pdf_bytes);
    assert!(fs.fsck().is_ok());
}

#[test]
fn calendar_events_iana_tz_relationship_non_escalation_and_retention() {
    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::new(RetentionPolicy {
        soft_delete_retention_ticks: 500,
        allow_manual_purge: false,
    });
    let s1 = SpaceId::new(1).unwrap();
    let s2 = SpaceId::new(2).unwrap();

    for space in [s1, s2] {
        store
            .issue_grant(
                full_grant(
                    "owner.seeder",
                    space,
                    vec![RecordType::Note, RecordType::CalendarEvent],
                    vec![
                        RecordAction::Create,
                        RecordAction::Read,
                        RecordAction::Update,
                        RecordAction::Delete,
                    ],
                ),
                1,
            )
            .unwrap();
    }

    // Invalid timezone fails closed.
    let bad_tz = sample_event("ev-bad-tz", s1, "Bad TZ", "EST");
    assert!(matches!(
        store.create_record(&mut fs, "owner.seeder", bad_tz, &BTreeMap::new(), 2),
        Err(DataOwnershipError::InvalidTimezone { .. })
    ));

    // Seed target notes in Space 1 and Space 2.
    store
        .create_record(
            &mut fs,
            "owner.seeder",
            PersonalRecord::new_note("note-s1", s1, "Setlist S1", "Body", vec![]),
            &BTreeMap::new(),
            2,
        )
        .unwrap();
    store
        .create_record(
            &mut fs,
            "owner.seeder",
            PersonalRecord::new_note("note-s2", s2, "Secret Work Note", "Body", vec![]),
            &BTreeMap::new(),
            2,
        )
        .unwrap();

    let mut ev = sample_event("ev-weekly", s1, "Weekly Rehearsal", "Europe/Madrid");
    ev.relationships.push(RecordRelationship {
        rel_id: "rel-s1-note".to_string(),
        relation_kind: "setlist".to_string(),
        target_space_id: s1,
        target_record_type: RecordType::Note,
        target_record_id: "note-s1".to_string(),
    });
    ev.relationships.push(RecordRelationship {
        rel_id: "rel-s2-note".to_string(),
        relation_kind: "cross_space_ref".to_string(),
        target_space_id: s2,
        target_record_type: RecordType::Note,
        target_record_id: "note-s2".to_string(),
    });
    store
        .create_record(&mut fs, "owner.seeder", ev, &BTreeMap::new(), 3)
        .unwrap();

    // Calendar-only client can read the event & its relationship edges, but following a link to a
    // Note MUST fail closed (relationships never grant authority!).
    store
        .issue_grant(
            full_grant(
                "client.cal-only",
                s1,
                vec![RecordType::CalendarEvent],
                vec![RecordAction::Read],
            ),
            4,
        )
        .unwrap();
    assert_eq!(
        store.follow_relationship(
            &fs,
            "client.cal-only",
            s1,
            RecordType::CalendarEvent,
            "ev-weekly",
            "rel-s1-note",
            5
        ),
        Err(DataOwnershipError::RelationshipDoesNotGrantAuthority {
            source_id: "ev-weekly".to_string(),
            target_id: "note-s1".to_string(),
        })
    );

    // Granting Note read in Space 1 lets client follow rel-s1-note, while Space 2 remains denied.
    store
        .issue_grant(
            full_grant(
                "client.cal-only",
                s1,
                vec![RecordType::Note],
                vec![RecordAction::Read],
            ),
            6,
        )
        .unwrap();
    let target = store
        .follow_relationship(
            &fs,
            "client.cal-only",
            s1,
            RecordType::CalendarEvent,
            "ev-weekly",
            "rel-s1-note",
            7,
        )
        .unwrap();
    assert_eq!(target.record_id, "note-s1");
    assert!(matches!(
        store.follow_relationship(
            &fs,
            "client.cal-only",
            s1,
            RecordType::CalendarEvent,
            "ev-weekly",
            "rel-s2-note",
            7
        ),
        Err(DataOwnershipError::RelationshipDoesNotGrantAuthority { .. })
    ));

    // Explicit deletion respects retention window and supports restore before purge.
    let soft = store
        .soft_delete_record(
            &mut fs,
            "owner.seeder",
            s1,
            RecordType::Note,
            "note-s1",
            1,
            100,
        )
        .unwrap();
    assert_eq!(soft.deleted_at_tick, Some(100));
    assert!(matches!(
        store.purge_soft_deleted_record(
            &mut fs,
            "owner.seeder",
            s1,
            RecordType::Note,
            "note-s1",
            false,
            200
        ),
        Err(DataOwnershipError::RetentionWindowActive {
            eligible_at_tick: 600,
            ..
        })
    ));
    let restored = store
        .restore_soft_deleted_record(
            &mut fs,
            "owner.seeder",
            s1,
            RecordType::Note,
            "note-s1",
            250,
        )
        .unwrap();
    assert_eq!(restored.deleted_at_tick, None);
    let soft2 = store
        .soft_delete_record(
            &mut fs,
            "owner.seeder",
            s1,
            RecordType::Note,
            "note-s1",
            restored.revision,
            300,
        )
        .unwrap();
    assert_eq!(soft2.deleted_at_tick, Some(300));
    store
        .purge_soft_deleted_record(
            &mut fs,
            "owner.seeder",
            s1,
            RecordType::Note,
            "note-s1",
            false,
            900,
        )
        .unwrap();
    assert!(matches!(
        store.read_record(&fs, "owner.seeder", s1, RecordType::Note, "note-s1", 901),
        Err(DataOwnershipError::RecordNotFound { .. })
    ));
}
