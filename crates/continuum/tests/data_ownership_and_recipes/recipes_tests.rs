// SPDX-License-Identifier: Apache-2.0
//! `#298` Declarative Personal App Recipes & `#291` Offline Rehearsal Planner vertical slice
//! acceptance tests over real `RusticFs<MemoryBlockDevice>`.

use std::collections::BTreeSet;

use rustic_continuum::data_ownership::{
    AudioPlayerBinding, AvailabilityStatus, DataOwnershipError, MusicianAvailability,
    NativeComponentRegistry, PermissionDiffApproval, RECIPES_SCHEMA_V1,
    REHEARSAL_PLANNER_RECIPE_ID, RecipeManager, RecordAction, RecordType, RecurrenceFrequency,
    RecurrenceRule, RehearsalDraft, RehearsalPlannerRuntime, RehearsalSong, SchemaVersion, SpaceId,
    UserOwnedRecordStore, export_recipe_template, import_recipe_template,
    rehearsal_planner_template,
};
use rustic_rbus::json::JsonValue;

use super::fixtures::{approve_diff, fresh_fs, full_grant};

#[test]
fn declarative_recipes_guardrails_portability_and_permission_diff_review() {
    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::default();
    let space = SpaceId::new(1).unwrap();
    let registry = NativeComponentRegistry::default_native();
    let caps = RecipeManager::default_offline_capabilities();
    let mut mgr = RecipeManager::new(registry.clone(), caps.clone());

    let template = rehearsal_planner_template();
    assert_eq!(template.schema, RECIPES_SCHEMA_V1);
    assert_eq!(template.recipe_id, REHEARSAL_PLANNER_RECIPE_ID);
    assert!(template.offline_capable);
    assert!(!template.ai_required);
    assert!(!template.requested_permissions[0].sharing_enabled);
    assert!(!template.requested_permissions[0].invitations_enabled);

    // Export omits personal data by default and round-trips cleanly offline.
    let exported = export_recipe_template(&template).unwrap();
    assert!(exported.personal_records_omitted);
    assert_eq!(exported.exported_record_count, 0);
    let imported = import_recipe_template(&exported.template_json).unwrap();
    assert_eq!(imported, template);

    // Unregistered component fails closed (never silently generates/runs code).
    let mut unreg = template.clone();
    unreg.views[0].component_type = "custom.arbitrary_script_widget".to_string();
    assert_eq!(
        registry.validate_recipe(&unreg, &caps),
        Err(DataOwnershipError::UnregisteredComponentRejected {
            component_type: "custom.arbitrary_script_widget".to_string(),
        })
    );

    // Missing capability is flagged cleanly.
    let mut need_net = template.clone();
    need_net
        .required_capabilities
        .push("net.cloud_sync".to_string());
    assert_eq!(
        registry.validate_recipe(&need_net, &caps),
        Err(DataOwnershipError::MissingCapabilities {
            missing: vec!["net.cloud_sync".to_string()],
        })
    );

    // Unsupported custom imperative logic hands off to RusticOS Studio boundary.
    let mut custom_logic = template.clone();
    custom_logic
        .custom_logic_requests
        .push("realtime_dsp_pitch_shifter_plugin".to_string());
    assert_eq!(
        registry.validate_recipe(&custom_logic, &caps),
        Err(DataOwnershipError::StudioHandoffRequired {
            unsupported_features: vec!["realtime_dsp_pitch_shifter_plugin".to_string()],
        })
    );
    let handoff = NativeComponentRegistry::build_studio_handoff(&custom_logic);
    assert_eq!(handoff.handoff_target, "rustic-studio-native-app-boundary");
    assert_eq!(handoff.unsupported_features.len(), 1);

    // Initial activation requires permission-diff review + ADR-0007 >= 800 ms hardware confirmation.
    let initial_diff = RecipeManager::compute_permission_diff(None, &imported);
    assert!(initial_diff.requires_review);
    assert!(matches!(
        mgr.activate_recipe(
            &mut store,
            &mut fs,
            space,
            imported.clone(),
            None,
            10_000,
            1
        ),
        Err(DataOwnershipError::PermissionDiffReviewRequired { .. })
    ));
    let premature = PermissionDiffApproval {
        reviewed_diff_sha256: initial_diff.diff_sha256.clone(),
        approved_by_human: true,
        hardware_confirmed: true,
        arming_elapsed_ms: 400,
    };
    assert_eq!(
        mgr.activate_recipe(
            &mut store,
            &mut fs,
            space,
            imported.clone(),
            Some(&premature),
            10_000,
            1
        ),
        Err(DataOwnershipError::HardwareConfirmationRequired)
    );
    mgr.activate_recipe(
        &mut store,
        &mut fs,
        space,
        imported.clone(),
        Some(&approve_diff(&initial_diff.diff_sha256)),
        10_000,
        2,
    )
    .unwrap();

    // Imported recipe upgrade requesting MORE access (sharing + Delete) requires explicit diff review.
    let mut expanded = imported.clone();
    expanded.version = SchemaVersion::new(1, 1).unwrap();
    expanded.requested_permissions[0]
        .actions
        .push(RecordAction::Delete);
    expanded.requested_permissions[0].sharing_enabled = true;
    expanded.requested_permissions[0].invitations_enabled = true;
    let expand_diff = RecipeManager::compute_permission_diff(Some(&imported), &expanded);
    assert!(expand_diff.requires_review);
    assert!(
        expand_diff
            .added_permissions
            .iter()
            .any(|p| p.contains("sharing_enabled"))
    );
    assert!(matches!(
        mgr.activate_recipe(
            &mut store,
            &mut fs,
            space,
            expanded.clone(),
            None,
            10_000,
            3
        ),
        Err(DataOwnershipError::PermissionDiffReviewRequired { .. })
    ));
    let receipt = mgr
        .activate_recipe(
            &mut store,
            &mut fs,
            space,
            expanded,
            Some(&approve_diff(&expand_diff.diff_sha256)),
            10_000,
            4,
        )
        .unwrap();
    assert!(receipt.permission_diff_reviewed);
    assert_eq!(receipt.active_version, SchemaVersion { major: 1, minor: 1 });
}

#[test]
fn rehearsal_planner_vertical_slice_end_to_end() {
    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::default();
    let space = SpaceId::new(1).unwrap();
    let mut mgr = RecipeManager::new(
        NativeComponentRegistry::default_native(),
        RecipeManager::default_offline_capabilities(),
    );

    // 1. Activate offline Rehearsal Planner template (sharing/invitations disabled by default).
    let template = rehearsal_planner_template();
    let diff = RecipeManager::compute_permission_diff(None, &template);
    let receipt = mgr
        .activate_recipe(
            &mut store,
            &mut fs,
            space,
            template.clone(),
            Some(&approve_diff(&diff.diff_sha256)),
            50_000,
            1,
        )
        .unwrap();
    let planner = RehearsalPlannerRuntime::from_receipt(&receipt);

    // 2. Add two rehearsals with songs, musical keys, role-aware availability, and local audio.
    let wav_bytes = b"RIFF\x24\x00\x00\x00WAVEfmt-offline-practice-track".to_vec();
    let reh1 = planner
        .add_rehearsal(
            &mut store,
            &mut fs,
            RehearsalDraft {
                record_id: "rehearsal-01".to_string(),
                title: "Friday Brass & Rhythm Rehearsal".to_string(),
                start_local: "2026-12-30T19:00:00".to_string(),
                end_local: "2026-12-30T21:00:00".to_string(),
                iana_timezone: "Europe/Madrid".to_string(),
                recurrence: Some(RecurrenceRule {
                    freq: RecurrenceFrequency::Weekly,
                    interval: 1,
                    count: Some(6),
                    until_utc: None,
                    by_day: vec!["FR".to_string()],
                }),
                location: Some("Local Rehearsal Room 3".to_string()),
                primary_key: "C major".to_string(),
                songs: vec![
                    RehearsalSong {
                        title: "Autumn Groove".to_string(),
                        musical_key: "C major".to_string(),
                        tempo_bpm: 112,
                        chart_attachment_id: None,
                    },
                    RehearsalSong {
                        title: "Midnight Waltz".to_string(),
                        musical_key: "A minor".to_string(),
                        tempo_bpm: 96,
                        chart_attachment_id: None,
                    },
                ],
                availability: vec![
                    MusicianAvailability {
                        musician_name: "Lucia".to_string(),
                        role: "Lead Vocals".to_string(),
                        status: AvailabilityStatus::Available,
                    },
                    MusicianAvailability {
                        musician_name: "Mateo".to_string(),
                        role: "Bass".to_string(),
                        status: AvailabilityStatus::Available,
                    },
                    MusicianAvailability {
                        musician_name: "Nora".to_string(),
                        role: "Drums".to_string(),
                        status: AvailabilityStatus::Tentative,
                    },
                ],
                audio_binding: AudioPlayerBinding {
                    track_attachment_id: "track-autumn".to_string(),
                    track_title: "Autumn Groove Reference Mix".to_string(),
                    local_only: true,
                },
            },
            wav_bytes.clone(),
            2,
        )
        .unwrap();
    assert_eq!(
        reh1.unknown_fields.get("musical_key"),
        Some(&JsonValue::Str("C major".to_string()))
    );

    planner
        .add_rehearsal(
            &mut store,
            &mut fs,
            RehearsalDraft {
                record_id: "rehearsal-02".to_string(),
                title: "Sunday Acoustic Run".to_string(),
                start_local: "2027-01-01T16:00:00".to_string(),
                end_local: "2027-01-01T18:00:00".to_string(),
                iana_timezone: "Europe/Madrid".to_string(),
                recurrence: None,
                location: Some("Living Room".to_string()),
                primary_key: "G major".to_string(),
                songs: vec![RehearsalSong {
                    title: "Acoustic Opener".to_string(),
                    musical_key: "G major".to_string(),
                    tempo_bpm: 100,
                    chart_attachment_id: None,
                }],
                availability: vec![MusicianAvailability {
                    musician_name: "Lucia".to_string(),
                    role: "Lead Vocals".to_string(),
                    status: AvailabilityStatus::Available,
                }],
                audio_binding: AudioPlayerBinding {
                    track_attachment_id: "track-acoustic".to_string(),
                    track_title: "Acoustic Click".to_string(),
                    local_only: true,
                },
            },
            b"RIFFWAVEacoustic".to_vec(),
            3,
        )
        .unwrap();

    // 3. Transpose stored key field ("C major" -> "D major") with optimistic revision check.
    let transposed = planner
        .transpose_key(&mut store, &mut fs, "rehearsal-01", 1, "D major", 4)
        .unwrap();
    assert_eq!(transposed.revision, 2);
    assert_eq!(
        transposed.unknown_fields.get("musical_key"),
        Some(&JsonValue::Str("D major".to_string()))
    );

    // 4. Confirm a SECOND independent authorized client reads the updated event & audio track.
    store
        .issue_grant(
            full_grant(
                "client.independent-calendar",
                space,
                vec![RecordType::CalendarEvent],
                vec![RecordAction::Read],
            ),
            5,
        )
        .unwrap();
    let seen_by_other = store
        .read_record(
            &fs,
            "client.independent-calendar",
            space,
            RecordType::CalendarEvent,
            "rehearsal-01",
            6,
        )
        .unwrap();
    assert_eq!(seen_by_other.revision, 2);
    assert_eq!(
        seen_by_other.unknown_fields.get("musical_key"),
        Some(&JsonValue::Str("D major".to_string()))
    );
    assert!(seen_by_other.unknown_fields.contains_key("songs"));
    assert!(
        seen_by_other
            .unknown_fields
            .contains_key("musician_availability")
    );
    assert!(
        seen_by_other
            .unknown_fields
            .contains_key("audio_player_binding")
    );
    let audio_readback = store
        .read_attachment(
            &fs,
            "client.independent-calendar",
            space,
            RecordType::CalendarEvent,
            "rehearsal-01",
            "track-autumn",
            6,
        )
        .unwrap();
    assert_eq!(audio_readback, wav_bytes);

    // 5. Evolve schema 1.0 -> 1.1: first recover from interrupted migration, then complete cleanly.
    let v1_1 = SchemaVersion::new(1, 1).unwrap();
    assert_eq!(
        planner.evolve_schema(&mut store, &mut fs, v1_1, 30, Some(1), 7),
        Err(DataOwnershipError::MigrationInterruptedRolledBack {
            from: SchemaVersion { major: 1, minor: 0 },
            to: v1_1,
            dangling_records: 0,
        })
    );
    assert_eq!(
        store.active_schema_version(space, RecordType::CalendarEvent),
        SchemaVersion { major: 1, minor: 0 }
    );
    let migrated = planner
        .evolve_schema(&mut store, &mut fs, v1_1, 30, None, 8)
        .unwrap();
    assert_eq!(migrated.migrated_records, 2);
    assert_eq!(migrated.dangling_records, 0);
    let evolved_rec = store
        .read_record(
            &fs,
            "client.independent-calendar",
            space,
            RecordType::CalendarEvent,
            "rehearsal-01",
            9,
        )
        .unwrap();
    assert_eq!(evolved_rec.schema_version, v1_1);
    assert_eq!(
        evolved_rec.unknown_fields.get("musical_key"),
        Some(&JsonValue::Str("D major".to_string()))
    );
    assert_eq!(
        evolved_rec.unknown_fields.get("soundcheck_minutes"),
        Some(&JsonValue::Int(30))
    );

    // 6. Upgrade recipe version -> rollback cleanly -> remove recipe while keeping personal records!
    let mut v1_1_recipe = template.clone();
    v1_1_recipe.version = v1_1;
    mgr.activate_recipe(&mut store, &mut fs, space, v1_1_recipe, None, 50_000, 10)
        .unwrap();
    let rolled = mgr
        .rollback_recipe(
            &mut store,
            &mut fs,
            space,
            REHEARSAL_PLANNER_RECIPE_ID,
            50_000,
            11,
        )
        .unwrap();
    assert_eq!(rolled.version, SchemaVersion { major: 1, minor: 0 });

    let removed = mgr
        .remove_recipe(&mut store, &mut fs, space, REHEARSAL_PLANNER_RECIPE_ID, 12)
        .unwrap();
    assert!(removed.old_client_revoked);
    assert_eq!(removed.personal_records_preserved, 2);

    // Removed recipe client is revoked; independent calendar client still reads both rehearsals!
    assert!(matches!(
        store.read_record(
            &fs,
            &planner.client_id,
            space,
            RecordType::CalendarEvent,
            "rehearsal-01",
            13
        ),
        Err(DataOwnershipError::ClientRevoked { .. })
    ));
    let remaining = store
        .list_records(
            &fs,
            "client.independent-calendar",
            space,
            RecordType::CalendarEvent,
            false,
            13,
        )
        .unwrap();
    assert_eq!(remaining.len(), 2);
    assert!(fs.fsck().is_ok());

    // Sanity check Clean Edition capabilities remain zero-network / zero-AI.
    let caps: BTreeSet<String> = RecipeManager::default_offline_capabilities();
    assert!(!caps.iter().any(|c| c.contains("ai") || c.contains("cloud")));
}
