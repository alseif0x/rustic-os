// SPDX-License-Identifier: Apache-2.0
//! Tier-1 host tests for the `ADR-0002` `RBus` authority engine.

use rustic_rbus::{
    ActionDesc, ActionMask, AuthorityTable, AutonomyMode, ConfirmationPolicy, GrantId, ParamDesc,
    ParamType, RBusError, ResourceScope, SchemaRegistry, ServiceDesc, SubjectId,
    normalize_workspace_path,
};

#[test]
fn workspace_scope_containment_and_escape_denial() {
    let mut table = AuthorityTable::new();
    let agent = SubjectId::new(1, 42);

    let grant_id = table.issue_grant(
        agent,
        ResourceScope::Workspace(String::from("/work/a/")),
        ActionMask::READ | ActionMask::WRITE,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        10,
        None,
        None,
    );

    // Grant path is stored canonically without trailing slash.
    assert_eq!(
        table.get_grant(grant_id).expect("grant exists").scope,
        ResourceScope::Workspace(String::from("/work/a"))
    );

    // Allowed targets strictly inside /work/a.
    for allowed in [
        "/work/a",
        "/work/a/",
        "/work/a/x.txt",
        "/work/a//nested/./file.rs",
    ] {
        let scope = ResourceScope::Workspace(String::from(allowed));
        assert_eq!(
            table.authorize(agent, &scope, ActionMask::READ, 20, false),
            Ok(grant_id),
            "expected {allowed} to be authorized"
        );
    }

    // Sibling workspace, textual-prefix trap, parent, traversal escapes, relative, and control chars.
    for denied in [
        "/work/b",
        "/work/b/secret.txt",
        "/work/ab",
        "/work/ab/x.txt",
        "/work",
        "/",
        "/work/a/..",
        "/work/a/../b",
        "/work/a/../../etc/passwd",
        "/../work/a",
        "/work/a/sub/../x.txt",
        "work/a/x.txt",
        "",
        "/work/a/\0hidden",
        "/work/a/bad\nname",
        "/work/a/del\x7f",
    ] {
        let scope = ResourceScope::Workspace(String::from(denied));
        assert_eq!(
            table.authorize(agent, &scope, ActionMask::READ, 20, false),
            Err(RBusError::Denied),
            "expected {denied:?} to be denied"
        );
    }

    // Direct normalization rejects traversal, relative paths, and control chars with Invalid.
    assert_eq!(
        normalize_workspace_path("/work//a/./x.txt"),
        Ok(String::from("/work/a/x.txt"))
    );
    assert_eq!(normalize_workspace_path("///"), Ok(String::from("/")));
    assert_eq!(
        normalize_workspace_path("/work/a/../b"),
        Err(RBusError::Invalid)
    );
    assert_eq!(
        normalize_workspace_path("/work/a\0"),
        Err(RBusError::Invalid)
    );
    assert_eq!(normalize_workspace_path("work/a"), Err(RBusError::Invalid));

    // Even a Global grant rejects malformed workspace paths containing `..` or NUL.
    let admin = SubjectId::new(1, 1);
    let global_id = table.issue_grant(
        admin,
        ResourceScope::Global,
        ActionMask::ALL,
        AutonomyMode::Manual,
        ConfirmationPolicy::None,
        10,
        None,
        None,
    );
    assert_eq!(
        table.authorize(
            admin,
            &ResourceScope::Workspace(String::from("/work/b/file.txt")),
            ActionMask::READ,
            20,
            false,
        ),
        Ok(global_id)
    );
    assert_eq!(
        table.authorize(
            admin,
            &ResourceScope::Workspace(String::from("/work/a/../b")),
            ActionMask::READ,
            20,
            false,
        ),
        Err(RBusError::Denied)
    );
}

#[test]
fn subject_boot_generation_and_service_process_scopes() {
    let mut table = AuthorityTable::new();
    let old_boot = SubjectId::new(1, 50);
    let new_boot = SubjectId::new(2, 50);
    let other_pid = SubjectId::new(1, 51);

    let svc_grant = table.issue_grant(
        old_boot,
        ResourceScope::service("proc").expect("valid service"),
        ActionMask::READ,
        AutonomyMode::Manual,
        ConfirmationPolicy::None,
        0,
        None,
        None,
    );
    let proc_grant = table.issue_grant(
        old_boot,
        ResourceScope::Process(99),
        ActionMask::EXEC,
        AutonomyMode::Manual,
        ConfirmationPolicy::None,
        0,
        None,
        None,
    );

    assert_eq!(
        table.authorize(
            old_boot,
            &ResourceScope::Service(String::from("proc")),
            ActionMask::READ,
            1,
            false,
        ),
        Ok(svc_grant)
    );
    assert_eq!(
        table.authorize(
            old_boot,
            &ResourceScope::Service(String::from("vfs")),
            ActionMask::READ,
            1,
            false,
        ),
        Err(RBusError::Denied)
    );
    assert_eq!(
        table.authorize(
            old_boot,
            &ResourceScope::Process(99),
            ActionMask::EXEC,
            1,
            false,
        ),
        Ok(proc_grant)
    );
    assert_eq!(
        table.authorize(
            old_boot,
            &ResourceScope::Process(100),
            ActionMask::EXEC,
            1,
            false,
        ),
        Err(RBusError::Denied)
    );

    // Same PID from a new boot incarnation or another PID never inherits the grant.
    assert_eq!(
        table.authorize(
            new_boot,
            &ResourceScope::Service(String::from("proc")),
            ActionMask::READ,
            1,
            false,
        ),
        Err(RBusError::Denied)
    );
    assert_eq!(
        table.authorize(
            other_pid,
            &ResourceScope::Process(99),
            ActionMask::EXEC,
            1,
            false,
        ),
        Err(RBusError::Denied)
    );

    assert_eq!(ResourceScope::service(""), Err(RBusError::Invalid));
    assert_eq!(ResourceScope::service("bad/name"), Err(RBusError::Invalid));
}

#[test]
fn ttl_expiry_boundary_fails_at_exact_deadline() {
    let mut table = AuthorityTable::new();
    let subject = SubjectId::new(1, 7);
    let scope = ResourceScope::workspace("/work/a").expect("valid path");

    let grant_id = table.issue_grant(
        subject,
        scope.clone(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        100,
        Some(500),
        None,
    );

    assert_eq!(
        table.authorize(subject, &scope, ActionMask::READ, 100, false),
        Ok(grant_id)
    );
    assert_eq!(
        table.authorize(subject, &scope, ActionMask::READ, 499, false),
        Ok(grant_id)
    );
    assert!(table.is_grant_live(grant_id, 499));

    // At the exact deadline (now_tick == expires_tick), the grant is expired.
    assert_eq!(
        table.authorize(subject, &scope, ActionMask::READ, 500, false),
        Err(RBusError::Expired)
    );
    assert!(!table.is_grant_live(grant_id, 500));

    // Past the deadline, still expired (even if confirmed = true).
    assert_eq!(
        table.authorize(subject, &scope, ActionMask::READ, 999, true),
        Err(RBusError::Expired)
    );
}

#[test]
fn grant_revocation_is_instant_and_never_revives() {
    let mut table = AuthorityTable::new();
    let subject = SubjectId::new(3, 12);
    let scope_a = ResourceScope::workspace("/work/a").expect("valid path");
    let scope_b = ResourceScope::workspace("/work/b").expect("valid path");

    let grant_a = table.issue_grant(
        subject,
        scope_a.clone(),
        ActionMask::READ | ActionMask::WRITE,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        10,
        Some(1000),
        Some(String::from("snap-a-0")),
    );

    assert_eq!(table.revocation_epoch(), 0);
    assert_eq!(
        table.authorize(subject, &scope_a, ActionMask::WRITE, 20, false),
        Ok(grant_a)
    );

    // Revoking unknown GrantId returns NotFound without bumping epoch.
    assert_eq!(table.revoke_grant(GrantId(0), 25), Err(RBusError::NotFound));
    assert_eq!(
        table.revoke_grant(GrantId(99), 25),
        Err(RBusError::NotFound)
    );
    assert_eq!(table.revocation_epoch(), 0);

    // Instant revocation prunes the dead grant record immediately while preserving Revoked errors.
    assert_eq!(table.revoke_grant(grant_a, 30), Ok(()));
    assert_eq!(table.revocation_epoch(), 1);
    assert!(!table.is_grant_live(grant_a, 30));
    assert!(table.get_grant(grant_a).is_none());
    assert!(table.list_grants().is_empty());
    assert_eq!(
        table.authorize(subject, &scope_a, ActionMask::READ, 30, true),
        Err(RBusError::Revoked)
    );

    // Re-revoking an already revoked grant is idempotent without bumping revocation epoch.
    assert_eq!(table.revoke_grant(grant_a, 40), Ok(()));
    assert_eq!(table.revocation_epoch(), 1);
    assert!(table.get_grant(grant_a).is_none());

    // Issuing a fresh grant on /work/b never revives the revoked grant on /work/a.
    let grant_b = table.issue_grant(
        subject,
        scope_b.clone(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        50,
        None,
        None,
    );
    assert_eq!(
        table.authorize(subject, &scope_b, ActionMask::READ, 55, false),
        Ok(grant_b)
    );
    assert_eq!(
        table.authorize(subject, &scope_a, ActionMask::READ, 55, false),
        Err(RBusError::Revoked)
    );
}

#[test]
fn subject_revocation_fences_old_generations_without_reviving_after_reissue() {
    let mut table = AuthorityTable::new();
    let agent = SubjectId::new(1, 200);
    let human = SubjectId::new(1, 100);
    let scope_a = ResourceScope::workspace("/work/a").expect("valid path");
    let scope_b = ResourceScope::workspace("/work/b").expect("valid path");

    let g1 = table.issue_grant(
        agent,
        scope_a.clone(),
        ActionMask::READ | ActionMask::WRITE,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        10,
        None,
        Some(String::from("pre-agent-1")),
    );
    let g2 = table.issue_grant(
        agent,
        scope_b.clone(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        11,
        None,
        None,
    );
    let human_grant = table.issue_grant(
        human,
        scope_a.clone(),
        ActionMask::ALL,
        AutonomyMode::Manual,
        ConfirmationPolicy::None,
        12,
        None,
        None,
    );

    let g2_generation = table.get_grant(g2).unwrap().generation;
    let revoked_count = table.revoke_subject(agent, 50);
    assert_eq!(revoked_count, 2);
    assert_eq!(table.revocation_epoch(), 1);
    assert!(table.subject_min_generation(agent) > g2_generation);
    assert!(table.get_grant(g1).is_none());
    assert!(table.get_grant(g2).is_none());
    assert_eq!(table.list_grants().len(), 1);

    // Both old agent grants are immediately revoked.
    assert_eq!(
        table.authorize(agent, &scope_a, ActionMask::READ, 51, false),
        Err(RBusError::Revoked)
    );
    assert_eq!(
        table.authorize(agent, &scope_b, ActionMask::READ, 51, false),
        Err(RBusError::Revoked)
    );
    assert!(!table.is_grant_live(g1, 51));
    assert!(!table.is_grant_live(g2, 51));

    // Manual human control remains completely unaffected!
    assert_eq!(
        table.authorize(human, &scope_a, ActionMask::ROLLBACK, 51, false),
        Ok(human_grant)
    );

    // Fresh issuance for the same agent gets a newer generation and works ONLY for the new grant.
    let g3 = table.issue_grant(
        agent,
        scope_a.clone(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        60,
        None,
        Some(String::from("pre-agent-2")),
    );
    assert!(table.get_grant(g3).unwrap().generation >= table.subject_min_generation(agent));
    assert_eq!(
        table.authorize(agent, &scope_a, ActionMask::READ, 61, false),
        Ok(g3)
    );
    // Old WRITE permission on /work/a and old READ permission on /work/b MUST NOT revive!
    assert_eq!(
        table.authorize(agent, &scope_a, ActionMask::WRITE, 61, false),
        Err(RBusError::Revoked)
    );
    assert_eq!(
        table.authorize(agent, &scope_b, ActionMask::READ, 61, false),
        Err(RBusError::Revoked)
    );
    assert!(!table.is_grant_live(g1, 61));
    assert!(!table.is_grant_live(g2, 61));
    assert!(table.is_grant_live(g3, 61));
}

#[test]
fn never_combines_two_separate_grants_to_manufacture_permission() {
    let mut table = AuthorityTable::new();
    let subject = SubjectId::new(1, 33);
    let scope_a = ResourceScope::workspace("/work/a").expect("valid path");
    let scope_b = ResourceScope::workspace("/work/b").expect("valid path");

    // Split actions on the same workspace.
    let g_read = table.issue_grant(
        subject,
        scope_a.clone(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        0,
        None,
        None,
    );
    let g_write = table.issue_grant(
        subject,
        scope_a.clone(),
        ActionMask::WRITE,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        0,
        None,
        None,
    );

    // Individual actions work via their respective grants...
    assert_eq!(
        table.authorize(subject, &scope_a, ActionMask::READ, 1, false),
        Ok(g_read)
    );
    assert_eq!(
        table.authorize(subject, &scope_a, ActionMask::WRITE, 1, false),
        Ok(g_write)
    );
    // ...but requesting READ | WRITE together cannot combine two grants!
    assert_eq!(
        table.authorize(
            subject,
            &scope_a,
            ActionMask::READ | ActionMask::WRITE,
            1,
            false,
        ),
        Err(RBusError::Denied)
    );

    // Split resource and action across two grants: DELETE on /work/b never grants DELETE on /work/a.
    table.issue_grant(
        subject,
        scope_b.clone(),
        ActionMask::DELETE,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        0,
        None,
        None,
    );
    assert_eq!(
        table.authorize(subject, &scope_a, ActionMask::DELETE, 1, false),
        Err(RBusError::Denied)
    );
}

#[test]
fn confirmation_autonomy_snapshot_and_discovery_separation() {
    let mut table = AuthorityTable::new();
    let agent = SubjectId::new(1, 88);
    let scope = ResourceScope::workspace("/work/a").expect("valid path");

    // Discovery grant grants zero READ/WRITE authority.
    let disc_grant = table.issue_grant(
        agent,
        scope.clone(),
        ActionMask::DISCOVER,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        0,
        None,
        None,
    );
    assert_eq!(
        table.authorize(agent, &scope, ActionMask::DISCOVER, 1, false),
        Ok(disc_grant)
    );
    assert_eq!(
        table.authorize(agent, &scope, ActionMask::READ, 1, true),
        Err(RBusError::Denied)
    );

    // Schema registry discovery is purely informational and never grants authority.
    let mut registry = SchemaRegistry::new();
    registry.register(ServiceDesc {
        name: String::from("vfs"),
        version: String::from("0.1.0"),
        description: String::from("Virtual filesystem"),
        actions: vec![ActionDesc {
            name: String::from("write"),
            description: String::from("Write file"),
            required_action: ActionMask::WRITE,
            params: vec![ParamDesc {
                name: String::from("path"),
                kind: ParamType::Str,
                required: true,
                description: String::from("Target path"),
            }],
        }],
    });
    assert_eq!(registry.list_services(), vec!["vfs"]);
    assert!(registry.describe("vfs").is_some());
    assert_eq!(
        table.authorize(agent, &scope, ActionMask::WRITE, 1, true),
        Err(RBusError::Denied)
    );

    // Delegated autonomy + ConfirmationPolicy::Required + snapshot binding.
    let write_grant = table.issue_grant(
        agent,
        scope.clone(),
        ActionMask::WRITE | ActionMask::SNAPSHOT,
        AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        10,
        Some(200),
        Some(String::from("ws-a-checkpoint")),
    );

    // Delegated mode does NOT bypass ConfirmationPolicy::Required.
    assert_eq!(
        table.authorize(agent, &scope, ActionMask::WRITE, 20, false),
        Err(RBusError::ConfirmationRequired)
    );
    // Supplying confirmation permits the already-authorized action.
    assert_eq!(
        table.authorize(agent, &scope, ActionMask::WRITE, 20, true),
        Ok(write_grant)
    );
    // Confirmation never grants an action outside the grant (DELETE is still Denied).
    assert_eq!(
        table.authorize(agent, &scope, ActionMask::DELETE, 20, true),
        Err(RBusError::Denied)
    );

    let record = table.get_grant(write_grant).expect("grant exists");
    assert_eq!(record.autonomy, AutonomyMode::Delegated);
    assert_eq!(record.confirmation, ConfirmationPolicy::Required);
    assert_eq!(record.snapshot_name.as_deref(), Some("ws-a-checkpoint"));
    assert_eq!(table.list_grants().len(), 2);

    // ActionMask rejects undefined bits beyond ALL (1023) and empty required mask fails Invalid.
    assert_eq!(ActionMask::from_bits(1023), Some(ActionMask::ALL));
    assert_eq!(ActionMask::from_bits(1024), None);
    assert_eq!(
        table.authorize(agent, &scope, ActionMask::NONE, 20, true),
        Err(RBusError::Invalid)
    );
}

#[test]
fn revoked_and_expired_grants_are_pruned_while_grant_ids_stay_strictly_monotonic() {
    let mut table = AuthorityTable::new();
    let long_lived_subject = SubjectId::new(1, 1);
    let persistent_scope = ResourceScope::service("vfs").expect("valid service");
    let persistent_id = table.issue_grant(
        long_lived_subject,
        persistent_scope.clone(),
        ActionMask::READ,
        AutonomyMode::Manual,
        ConfirmationPolicy::None,
        1,
        None,
        None,
    );

    let mut last_id = persistent_id.raw();
    let mut tick = 10u64;

    // Simulate 500 ephemeral app lifecycles with mixed subject revocations,
    // single-grant revocations, and TTL-expiring grants.
    for pid in 100..600u64 {
        let subject = SubjectId::new(1, pid);
        let ws = ResourceScope::workspace("/work/session").expect("valid path");

        let g_perm = table.issue_grant(
            subject,
            ws.clone(),
            ActionMask::READ | ActionMask::WRITE,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            None,
            None,
        );
        assert!(g_perm.raw() > last_id, "GrantId must increase strictly");
        last_id = g_perm.raw();

        let g_ttl = table.issue_grant(
            subject,
            ws.clone(),
            ActionMask::EXEC,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            Some(tick + 5),
            None,
        );
        assert!(g_ttl.raw() > last_id, "GrantId must increase strictly");
        last_id = g_ttl.raw();

        let g_single = table.issue_grant(
            subject,
            ResourceScope::service("net").expect("valid service"),
            ActionMask::READ,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            None,
            None,
        );
        assert!(g_single.raw() > last_id, "GrantId must increase strictly");
        last_id = g_single.raw();

        // Single-grant revoke prunes immediately.
        assert_eq!(table.revoke_grant(g_single, tick + 1), Ok(()));
        assert!(table.get_grant(g_single).is_none());

        // Advance past TTL and revoke subject on exit.
        tick += 10;
        let _ = table.revoke_subject(subject, tick);
        assert!(table.get_grant(g_perm).is_none());
        assert!(table.get_grant(g_ttl).is_none());
        assert!(!table.is_grant_live(g_perm, tick));
        assert!(!table.is_grant_live(g_ttl, tick));
    }

    // Active grant list stays strictly bounded to the 1 live persistent grant!
    assert_eq!(table.list_grants().len(), 1);
    assert_eq!(table.list_grants()[0].id, persistent_id);
    assert!(
        table.tracked_subject_fences() <= 256,
        "dead subject fences must stay bounded, saw {}",
        table.tracked_subject_fences()
    );
    assert_eq!(
        table.authorize(
            long_lived_subject,
            &persistent_scope,
            ActionMask::READ,
            tick + 1,
            false
        ),
        Ok(persistent_id)
    );

    // Explicit prune_expired sweeps expired grants and keeps GrantId monotonic.
    let ttl_subject = SubjectId::new(1, 999);
    let ttl_scope = ResourceScope::workspace("/work/tmp").expect("valid path");
    let exp_grant = table.issue_grant(
        ttl_subject,
        ttl_scope.clone(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        tick,
        Some(tick + 20),
        None,
    );
    assert!(exp_grant.raw() > last_id);
    assert_eq!(table.list_grants().len(), 2);
    assert_eq!(table.prune_expired(tick + 19), 0);
    assert_eq!(table.prune_expired(tick + 20), 1);
    assert_eq!(table.list_grants().len(), 1);
    assert!(table.get_grant(exp_grant).is_none());
    assert_eq!(
        table.authorize(ttl_subject, &ttl_scope, ActionMask::READ, tick + 20, false),
        Err(RBusError::Expired)
    );
}
