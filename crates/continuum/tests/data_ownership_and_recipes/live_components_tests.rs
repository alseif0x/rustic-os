// SPDX-License-Identifier: Apache-2.0
//! `#293` Inert Live Components & Subscription Bus acceptance tests: 5-view schedule convergence,
//! pinned stability, exact-once offline catch-up, conflict resolution, coalescing, cycle rejection,
//! bounded queues, outage status, revocation cache wipe, and zero-leak view close.

use std::collections::BTreeMap;

use rustic_continuum::data_ownership::{
    ComponentLiveStatus, ComponentRevisionPolicy, ComponentSourceIdentity, DataOwnershipError,
    LiveComponentBus, RecordAction, RecordPatch, RecordType, SpaceId, SubscriptionConfig,
    UserOwnedRecordStore,
};

use super::fixtures::{fresh_fs, full_grant, make_descriptor, sample_event};

#[test]
fn live_components_5_view_schedule_pinning_offline_catchup_conflicts_and_zero_leak() {
    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::default();
    let mut bus = LiveComponentBus::new();
    let space = SpaceId::new(1).unwrap();

    for client in [
        "view.agenda",
        "view.week",
        "view.dashboard",
        "view.program",
        "view.mobile",
    ] {
        store
            .issue_grant(
                full_grant(
                    client,
                    space,
                    vec![RecordType::CalendarEvent],
                    vec![
                        RecordAction::Create,
                        RecordAction::Read,
                        RecordAction::Update,
                    ],
                ),
                1,
            )
            .unwrap();
    }

    let created = store
        .create_record(
            &mut fs,
            "view.agenda",
            sample_event("ev-concert", space, "Dress Rehearsal", "Europe/Madrid"),
            &BTreeMap::new(),
            2,
        )
        .unwrap();

    let src = ComponentSourceIdentity {
        service_id: "service:records".to_string(),
        space_id: space,
        record_type: RecordType::CalendarEvent,
        record_id: "ev-concert".to_string(),
    };

    // Executable third-party Live Components are strictly rejected (deferred to isolation review).
    let mut bad_exec = make_descriptor(
        "exec-bad",
        src.clone(),
        ComponentRevisionPolicy::LiveReference,
        false,
    );
    bad_exec.renderer_requirements.executable_code_allowed = true;
    assert_eq!(
        bus.register_view(
            "view.agenda",
            bad_exec,
            SubscriptionConfig::default(),
            &store,
            &fs,
            3
        ),
        Err(DataOwnershipError::ExecutableComponentDeferred)
    );

    // Open 5 distinct views over the single schedule event.
    let v1_agenda = bus
        .register_view(
            "view.agenda",
            make_descriptor(
                "agenda",
                src.clone(),
                ComponentRevisionPolicy::LiveReference,
                true,
            ),
            SubscriptionConfig::default(),
            &store,
            &fs,
            3,
        )
        .unwrap();
    let v2_week = bus
        .register_view(
            "view.week",
            make_descriptor(
                "week-grid",
                src.clone(),
                ComponentRevisionPolicy::LiveReference,
                false,
            ),
            SubscriptionConfig::default(),
            &store,
            &fs,
            3,
        )
        .unwrap();
    let v3_dash = bus
        .register_view(
            "view.dashboard",
            make_descriptor(
                "band-dash",
                src.clone(),
                ComponentRevisionPolicy::LiveReference,
                true,
            ),
            SubscriptionConfig::default(),
            &store,
            &fs,
            3,
        )
        .unwrap();
    let v4_pinned = bus
        .register_view(
            "view.program",
            make_descriptor(
                "printed-program",
                src.clone(),
                ComponentRevisionPolicy::PinnedReference {
                    pinned_revision: created.revision,
                    pinned_digest: created.content_sha256.clone(),
                },
                false,
            ),
            SubscriptionConfig::default(),
            &store,
            &fs,
            3,
        )
        .unwrap();
    let v5_offline = bus
        .register_view(
            "view.mobile",
            make_descriptor(
                "mobile-offline",
                src.clone(),
                ComponentRevisionPolicy::LiveReference,
                false,
            ),
            SubscriptionConfig::default(),
            &store,
            &fs,
            3,
        )
        .unwrap();
    assert_eq!(bus.set_view_offline(v5_offline).unwrap(), 1);
    assert_eq!(bus.metrics().active_subscriptions, 5);

    // Update the single event through View 1 -> commits via owning service to rev 2.
    let patch_rev2 = RecordPatch {
        set_summary: Some("Dress Rehearsal (Doors 18:30)".to_string()),
        ..RecordPatch::default()
    };
    let rev2 = bus
        .apply_component_edit(v1_agenda, &mut store, &mut fs, 1, &patch_rev2, 4)
        .unwrap();
    assert_eq!(rev2.revision, 2);

    // Online live views (1, 2, 3) all converge to revision 2.
    for sub_id in [v1_agenda, v2_week, v3_dash] {
        let evs = bus.drain_events(sub_id).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].record_revision, 2);
        assert_eq!(bus.view_revision(sub_id).unwrap(), 2);
    }

    // Pinned View 4 stays strictly frozen at rev 1 and rejects edits.
    assert!(bus.drain_events(v4_pinned).unwrap().is_empty());
    assert_eq!(bus.view_revision(v4_pinned).unwrap(), 1);
    assert_eq!(
        bus.view_status(v4_pinned).unwrap(),
        &ComponentLiveStatus::Pinned { pinned_revision: 1 }
    );
    assert!(matches!(
        bus.apply_component_edit(v4_pinned, &mut store, &mut fs, 1, &patch_rev2, 5),
        Err(DataOwnershipError::PinnedReferenceImmutable { .. })
    ));

    // Offline View 5 catches up EXACTLY ONCE from rev 1 -> rev 2.
    let catch_up_1 = bus
        .catch_up_from_version(v5_offline, 1, &store, &fs, 6)
        .unwrap()
        .expect("offline view must catch up once");
    assert_eq!(catch_up_1.record_revision, 2);
    assert!(catch_up_1.is_catch_up);
    assert_eq!(
        bus.catch_up_from_version(v5_offline, 1, &store, &fs, 7)
            .unwrap(),
        None,
        "offline view must NOT deliver duplicate catch-up"
    );

    // Read-only view cannot edit; stale edit on View 3 gets owning-service conflict, then succeeds.
    assert!(matches!(
        bus.apply_component_edit(v2_week, &mut store, &mut fs, 2, &patch_rev2, 8),
        Err(DataOwnershipError::PermissionDenied { .. })
    ));
    let patch_rev3 = RecordPatch {
        set_location: Some(Some("Main Hall".to_string())),
        ..RecordPatch::default()
    };
    assert_eq!(
        bus.apply_component_edit(v3_dash, &mut store, &mut fs, 1, &patch_rev3, 9),
        Err(DataOwnershipError::ConcurrentRevisionConflict {
            record_id: "ev-concert".to_string(),
            expected: 1,
            current: 2,
        })
    );
    let rev3 = bus
        .apply_component_edit(v3_dash, &mut store, &mut fs, 2, &patch_rev3, 10)
        .unwrap();
    assert_eq!(rev3.revision, 3);
    for sub_id in [v1_agenda, v2_week, v3_dash, v5_offline] {
        let evs = bus.drain_events(sub_id).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].record_revision, 3);
    }
    assert_eq!(bus.view_revision(v4_pinned).unwrap(), 1);

    // Closing every view returns subscription count, queues, cached memory, and edges strictly to 0.
    for sub_id in [v1_agenda, v2_week, v3_dash, v4_pinned, v5_offline] {
        bus.close_view(sub_id).unwrap();
    }
    let m = bus.metrics();
    assert_eq!(m.active_subscriptions, 0);
    assert_eq!(m.total_queued_events, 0);
    assert_eq!(m.total_cached_bytes, 0);
    assert_eq!(m.active_reference_edges, 0);
}

#[test]
fn live_components_coalescing_cycles_bounded_queues_outage_and_revocation() {
    let mut fs = fresh_fs();
    let mut store = UserOwnedRecordStore::default();
    let mut bus = LiveComponentBus::new();
    let space = SpaceId::new(1).unwrap();

    for client in ["client.coal", "client.bounded", "client.revoked"] {
        store
            .issue_grant(
                full_grant(
                    client,
                    space,
                    vec![RecordType::CalendarEvent],
                    vec![
                        RecordAction::Create,
                        RecordAction::Read,
                        RecordAction::Update,
                    ],
                ),
                1,
            )
            .unwrap();
    }

    let ev = store
        .create_record(
            &mut fs,
            "client.coal",
            sample_event("ev-bus", space, "Bus Event", "UTC"),
            &BTreeMap::new(),
            2,
        )
        .unwrap();
    let src = ComponentSourceIdentity {
        service_id: "service:records".to_string(),
        space_id: space,
        record_type: RecordType::CalendarEvent,
        record_id: "ev-bus".to_string(),
    };

    let sub_coal = bus
        .register_view(
            "client.coal",
            make_descriptor(
                "comp-a",
                src.clone(),
                ComponentRevisionPolicy::LiveReference,
                true,
            ),
            SubscriptionConfig {
                max_queue_len: 4,
                coalesce_updates: true,
            },
            &store,
            &fs,
            3,
        )
        .unwrap();
    let sub_bounded = bus
        .register_view(
            "client.bounded",
            make_descriptor(
                "comp-b",
                src.clone(),
                ComponentRevisionPolicy::LiveReference,
                false,
            ),
            SubscriptionConfig {
                max_queue_len: 2,
                coalesce_updates: false,
            },
            &store,
            &fs,
            3,
        )
        .unwrap();

    // Cyclic-reference loop detection rejects self-loops and indirect cycles cleanly.
    bus.add_reference_edge("comp-a", "comp-b").unwrap();
    bus.add_reference_edge("comp-b", "comp-c").unwrap();
    assert!(matches!(
        bus.add_reference_edge("comp-a", "comp-a"),
        Err(DataOwnershipError::CyclicReferenceRejected { .. })
    ));
    assert!(matches!(
        bus.add_reference_edge("comp-c", "comp-a"),
        Err(DataOwnershipError::CyclicReferenceRejected { .. })
    ));

    // Two rapid edits queue on bounded view (2/2) and coalesce to 1 item on coalescing view.
    for (exp, label) in [(1, "Rev 2"), (2, "Rev 3")] {
        let p = RecordPatch {
            set_summary: Some(label.to_string()),
            ..RecordPatch::default()
        };
        let u = store
            .update_record(
                &mut fs,
                "client.coal",
                space,
                RecordType::CalendarEvent,
                "ev-bus",
                exp,
                &p,
                4 + exp,
            )
            .unwrap();
        bus.publish_record_revision(&src, &u).unwrap();
    }
    // Third un-drained revision overflows the non-coalescing bounded queue (max_queue_len = 2).
    let r4 = store
        .update_record(
            &mut fs,
            "client.coal",
            space,
            RecordType::CalendarEvent,
            "ev-bus",
            3,
            &RecordPatch {
                set_summary: Some("Rev 4".to_string()),
                ..RecordPatch::default()
            },
            10,
        )
        .unwrap();
    assert_eq!(
        bus.publish_record_revision(&src, &r4),
        Err(DataOwnershipError::QueueCapacityExceeded {
            subscription_id: sub_bounded,
            max_queue: 2,
        })
    );

    let coal_evs = bus.drain_events(sub_coal).unwrap();
    assert_eq!(coal_evs.len(), 1);
    assert_eq!(coal_evs[0].record_revision, 3);
    assert_eq!(coal_evs[0].coalesced_from_count, 2);
    assert_eq!(bus.drain_events(sub_bounded).unwrap().len(), 2);

    // Source outage transitions live views to StaleOutage (never falsely Live).
    assert_eq!(
        bus.set_source_outage("service:records", true, "disk_maintenance"),
        2
    );
    assert!(matches!(
        bus.view_status(sub_coal).unwrap(),
        ComponentLiveStatus::StaleOutage { .. }
    ));
    assert_eq!(bus.set_source_outage("service:records", false, ""), 2);
    assert!(matches!(
        bus.view_status(sub_coal).unwrap(),
        ComponentLiveStatus::Live { .. }
    ));

    // Revocation stops updates, wipes protected cached content, and explains non-recallable exports.
    let sub_rev_live = bus
        .register_view(
            "client.revoked",
            make_descriptor(
                "rev-live",
                src.clone(),
                ComponentRevisionPolicy::LiveReference,
                false,
            ),
            SubscriptionConfig::default(),
            &store,
            &fs,
            11,
        )
        .unwrap();
    let sub_rev_export = bus
        .register_view(
            "client.revoked",
            make_descriptor(
                "rev-export",
                src.clone(),
                ComponentRevisionPolicy::ExportedCopy {
                    exported_at_revision: ev.revision,
                    exported_digest: ev.content_sha256,
                    non_recallable_notice: String::new(),
                },
                false,
            ),
            SubscriptionConfig::default(),
            &store,
            &fs,
            11,
        )
        .unwrap();
    let cleanup = bus.revoke_client_subscriptions("client.revoked", space, "grant_revoked");
    assert!(cleanup.updates_stopped);
    assert_eq!(cleanup.subscriptions_revoked, 1);
    assert!(cleanup.protected_cache_bytes_wiped > 0);
    assert_eq!(cleanup.remaining_protected_cache_bytes, 0);
    assert_eq!(cleanup.exported_copies_present, 1);
    assert!(!cleanup.exported_copies_recallable);
    assert!(
        cleanup
            .non_recallable_explanation
            .contains("cannot be remotely recalled")
    );
    assert_eq!(bus.view_cached_payload(sub_rev_live).unwrap(), None);
    assert!(matches!(
        bus.drain_events(sub_rev_live),
        Err(DataOwnershipError::SubscriptionRevoked { .. })
    ));
    assert!(bus.view_cached_payload(sub_rev_export).unwrap().is_some());
}
