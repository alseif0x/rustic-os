// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `rai/v1` compact permission-scoped session summaries (`#362`) and
//! progressive action discovery / on-demand schema expansion (`#363`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, GrantId, GrantRecord,
    JsonValue, McpId, RBusError, ResourceScope, SubjectId, Value, parse_json, serialize_json,
};

use crate::{
    ActionAvailability, CANONICAL_TOOLS, DEFAULT_DISCOVER_LIMIT, DiscoverError, DiscoverQuery,
    EffectClass, ExecutionDomain, MAX_DISCOVER_QUERY_BYTES, MAX_RAI_SESSION_SUMMARY_BYTES,
    RAI_ACTION_CATALOG, RAI_PROTOCOL_VERSION, RaiActionDescriptor, RaiClientState,
    RaiSessionContext, SchemaExpandRequest, SchemaExpandStatus, SelfGrantsSnapshot, ToolExecutor,
    build_rai_session_summary, descriptor_revision, discover_actions, encode_mcp_tools_list,
    encode_progressive_mcp_tools_list, execute_tool, expand_action_schemas, find_action_descriptor,
};

const SUBJ: SubjectId = SubjectId::new(1, 12);

fn grant(
    id: u64,
    scope: ResourceScope,
    actions: ActionMask,
    confirmation: ConfirmationPolicy,
    expires_tick: Option<u64>,
    revoked: bool,
) -> GrantRecord {
    GrantRecord {
        id: GrantId(id),
        subject: SUBJ,
        scope,
        actions,
        autonomy: AutonomyMode::Delegated,
        confirmation,
        issued_tick: 10,
        expires_tick,
        generation: id,
        revoked,
        revoked_tick: revoked.then_some(50),
        snapshot_name: None,
    }
}

fn full_cart_grants() -> Vec<GrantRecord> {
    vec![
        grant(
            1,
            ResourceScope::workspace("/work/tienda").unwrap(),
            ActionMask::READ | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
            Some(50_000),
            false,
        ),
        grant(
            2,
            ResourceScope::service("mission").unwrap(),
            ActionMask::READ | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
            Some(40_000),
            false,
        ),
        grant(
            3,
            ResourceScope::service("run").unwrap(),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
            ConfirmationPolicy::None,
            Some(60_000),
            false,
        ),
    ]
}

#[test]
fn session_summary_classifies_all_four_states_and_never_leaks_unauthorized_families() {
    let ctx = RaiSessionContext::new("0.2.0");

    // 1. Unpaired: 0 grants, no session -> ONLY session + permissions families, unavailable backends.
    let unpaired_snap = SelfGrantsSnapshot {
        grants: Vec::new(),
        now_tick: 100,
        has_session: false,
        session_id: None,
        compositor_available: true,
    };
    let unpaired = build_rai_session_summary(&unpaired_snap, &ctx);
    assert_eq!(unpaired.rai_version, RAI_PROTOCOL_VERSION);
    assert_eq!(unpaired.state, RaiClientState::Unpaired);
    assert!(unpaired.advisory_only);
    assert!(unpaired.progressive_discovery_supported);
    assert_eq!(unpaired.execution_backend, "unavailable");
    assert_eq!(unpaired.network_policy, "unavailable");
    assert!(unpaired.workspaces.is_empty());
    assert_eq!(unpaired.earliest_grant_expiry_tick, None);
    let fam_names: Vec<&str> = unpaired.action_families.iter().map(|f| f.family).collect();
    assert_eq!(fam_names, vec!["session", "permissions"]);
    let unpaired_json = serialize_json(&unpaired.to_json());
    assert!(unpaired_json.len() <= MAX_RAI_SESSION_SUMMARY_BYTES);
    for forbidden in ["\"files\"", "\"mission\"", "\"runs\"", "/work/tienda"] {
        assert!(!unpaired_json.contains(forbidden), "leaked {forbidden}");
    }

    // 2. Restricted (read-only workspace): no edit/mission grants -> Restricted, files only read.
    let ro_snap = SelfGrantsSnapshot {
        grants: vec![grant(
            1,
            ResourceScope::workspace("/work/docs").unwrap(),
            ActionMask::READ,
            ConfirmationPolicy::None,
            Some(5_000),
            false,
        )],
        now_tick: 100,
        has_session: true,
        session_id: Some(7),
        compositor_available: false,
    };
    let ro = build_rai_session_summary(&ro_snap, &ctx);
    assert_eq!(ro.state, RaiClientState::Restricted);
    assert_eq!(ro.workspaces.len(), 1);
    assert_eq!(ro.workspaces[0].ref_id, "ws_0");
    assert_eq!(ro.workspaces[0].scope, "/work/docs");
    assert_eq!(ro.workspaces[0].effects, vec!["read"]);
    assert!(!ro.workspaces[0].confirmation_required);
    assert_eq!(ro.earliest_grant_expiry_tick, Some(5_000));
    let ro_fams: Vec<&str> = ro.action_families.iter().map(|f| f.family).collect();
    assert_eq!(ro_fams, vec!["session", "permissions", "files"]);

    // 3. Restricted (confirmation-required write workspace): confirmation_required is preserved!
    let conf_snap = SelfGrantsSnapshot {
        grants: vec![grant(
            2,
            ResourceScope::workspace("/work/prod").unwrap(),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::Required,
            Some(9_000),
            false,
        )],
        now_tick: 100,
        has_session: true,
        session_id: Some(8),
        compositor_available: true,
    };
    let conf = build_rai_session_summary(&conf_snap, &ctx);
    assert_eq!(conf.state, RaiClientState::Restricted);
    assert!(conf.confirmation_required);
    assert!(conf.workspaces[0].confirmation_required);
    assert!(
        conf.action_families
            .iter()
            .find(|f| f.family == "files")
            .unwrap()
            .confirmation_required
    );

    // 4. Paired: full cart grants + service:net -> Paired, execution_backend="wasm", network_policy="authorized_scoped".
    let mut paired_grants = full_cart_grants();
    paired_grants.push(grant(
        4,
        ResourceScope::service("net").unwrap(),
        ActionMask::READ,
        ConfirmationPolicy::None,
        Some(45_000),
        false,
    ));
    let paired_snap = SelfGrantsSnapshot {
        grants: paired_grants,
        now_tick: 100,
        has_session: true,
        session_id: Some(9),
        compositor_available: true,
    };
    let mut paired_ctx = RaiSessionContext::new("0.2.0");
    paired_ctx.progressive_mode = true;
    let paired = build_rai_session_summary(&paired_snap, &paired_ctx);
    assert_eq!(paired.state, RaiClientState::Paired);
    assert_eq!(paired.execution_backend, "wasm");
    assert_eq!(paired.network_policy, "authorized_scoped");
    assert_eq!(paired.earliest_grant_expiry_tick, Some(40_000));
    assert_eq!(paired.workspaces[0].effects, vec!["read", "snapshot"]);
    assert_eq!(paired.action_families.len(), 5);

    // 5. Expired: all grants past expires_tick -> Expired, 0 workspaces, unavailable backends.
    let expired_snap = SelfGrantsSnapshot {
        grants: full_cart_grants(),
        now_tick: 70_000,
        has_session: true,
        session_id: Some(9),
        compositor_available: true,
    };
    let expired = build_rai_session_summary(&expired_snap, &paired_ctx);
    assert_eq!(expired.state, RaiClientState::Expired);
    assert!(expired.workspaces.is_empty());
    assert_eq!(expired.execution_backend, "unavailable");
    assert_eq!(expired.earliest_grant_expiry_tick, None);
    let exp_fams: Vec<&str> = expired.action_families.iter().map(|f| f.family).collect();
    assert_eq!(exp_fams, vec!["session", "permissions"]);

    // 6. Expired via `had_prior_grants` when broker pruned expired grants out of snapshot.
    let mut had_prior_ctx = RaiSessionContext::new("0.2.0");
    had_prior_ctx.had_prior_grants = true;
    let pruned_expired = build_rai_session_summary(&unpaired_snap, &had_prior_ctx);
    assert_eq!(pruned_expired.state, RaiClientState::Expired);
}

#[test]
fn session_revision_is_deterministic_order_independent_and_invalidates_on_any_change() {
    let grants_a = full_cart_grants();
    let mut grants_b = grants_a.clone();
    grants_b.reverse();

    let snap_a = SelfGrantsSnapshot {
        grants: grants_a,
        now_tick: 100,
        has_session: true,
        session_id: Some(5),
        compositor_available: false,
    };
    let snap_b = SelfGrantsSnapshot {
        grants: grants_b,
        ..snap_a.clone()
    };

    let base_ctx = RaiSessionContext {
        adapter_version: "0.2.0",
        edition_profile: Some("developer"),
        active_mission_id: Some(3),
        active_mission_revision: Some(1),
        active_mission_state: Some("open"),
        had_prior_grants: true,
        progressive_mode: true,
    };

    let s_a = build_rai_session_summary(&snap_a, &base_ctx);
    let s_b = build_rai_session_summary(&snap_b, &base_ctx);
    assert_eq!(s_a.session_revision.len(), 32);
    assert!(
        s_a.session_revision
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_eq!(s_a.session_revision, s_b.session_revision);

    // Every single context or grant mutation MUST invalidate `session_revision`.
    let rev0 = s_a.session_revision.clone();

    let mut ctx_adapter = base_ctx;
    ctx_adapter.adapter_version = "0.2.1";
    assert_ne!(
        build_rai_session_summary(&snap_a, &ctx_adapter).session_revision,
        rev0
    );

    let mut ctx_profile = base_ctx;
    ctx_profile.edition_profile = Some("intelligence");
    assert_ne!(
        build_rai_session_summary(&snap_a, &ctx_profile).session_revision,
        rev0
    );

    let mut ctx_mission_rev = base_ctx;
    ctx_mission_rev.active_mission_revision = Some(2);
    assert_ne!(
        build_rai_session_summary(&snap_a, &ctx_mission_rev).session_revision,
        rev0
    );

    let mut ctx_mission_state = base_ctx;
    ctx_mission_state.active_mission_state = Some("submitted");
    assert_ne!(
        build_rai_session_summary(&snap_a, &ctx_mission_state).session_revision,
        rev0
    );

    let mut snap_perm_change = snap_a.clone();
    snap_perm_change.grants[0].confirmation = ConfirmationPolicy::Required;
    assert_ne!(
        build_rai_session_summary(&snap_perm_change, &base_ctx).session_revision,
        rev0
    );

    let mut snap_expiry_change = snap_a.clone();
    snap_expiry_change.grants[1].expires_tick = Some(40_001);
    assert_ne!(
        build_rai_session_summary(&snap_expiry_change, &base_ctx).session_revision,
        rev0
    );
}

#[test]
fn session_summary_compacts_under_2048_bytes_without_dropping_invariants() {
    let mut grants = Vec::new();
    for i in 0..45u64 {
        let path = format!("/work/org/team/project_{i:02}/subworkspace_long_name_{i:02}");
        grants.push(grant(
            i + 1,
            ResourceScope::workspace(&path).unwrap(),
            ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
            if i == 40 {
                ConfirmationPolicy::Required
            } else {
                ConfirmationPolicy::None
            },
            Some(5_000 + i * 10),
            false,
        ));
    }
    let snap = SelfGrantsSnapshot {
        grants,
        now_tick: 100,
        has_session: true,
        session_id: Some(77),
        compositor_available: true,
    };
    let ctx = RaiSessionContext::new("0.2.0");
    let summary = build_rai_session_summary(&snap, &ctx);
    let json = summary.to_json();
    let encoded = serialize_json(&json);

    assert!(
        encoded.len() <= MAX_RAI_SESSION_SUMMARY_BYTES,
        "compacted summary was {} bytes > {}",
        encoded.len(),
        MAX_RAI_SESSION_SUMMARY_BYTES
    );
    assert_eq!(
        json.get("confirmation_required")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        json.get("earliest_grant_expiry_tick")
            .and_then(JsonValue::as_u64),
        Some(5_000)
    );
    assert_eq!(
        json.get("session_revision").and_then(JsonValue::as_str),
        Some(summary.session_revision.as_str())
    );
    assert_eq!(
        json.get("advisory_only").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        json.get("workspaces_truncated")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    // RBus conversion also succeeds and preserves invariants.
    let val = summary.to_rbus_value();
    assert_eq!(
        val.get("confirmation_required").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        val.get("advisory_only").and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn catalog_maps_all_20_canonical_tools_plus_honest_unsupported_os_ops() {
    let real_count = RAI_ACTION_CATALOG
        .iter()
        .filter(|d| d.tool_name.is_some())
        .count();
    assert_eq!(real_count, 20);
    for tool in &CANONICAL_TOOLS {
        let desc = find_action_descriptor(tool.name).expect("every canonical tool mapped");
        assert_eq!(desc.tool_name, Some(tool.name));
        assert_eq!(desc.group, Some(tool.group));
        assert!(desc.unsupported_reason.is_none());
        let rev = descriptor_revision(desc);
        assert_eq!(rev.len(), 16);
    }

    for unsupported_id in [
        "pkg.install",
        "service.start",
        "sys.mem_inspect",
        "app.open",
        "ui.windows",
        "mission.undo",
    ] {
        let desc = find_action_descriptor(unsupported_id).expect("unsupported op mapped");
        assert!(desc.tool_name.is_none());
        assert_eq!(desc.execution_domain, ExecutionDomain::Unsupported);
        assert!(
            desc.unsupported_reason
                .is_some_and(|reason| !reason.is_empty()),
            "{unsupported_id} must include an honest unsupported_reason"
        );
    }
}

#[test]
fn discover_actions_resolves_cart_workflow_filters_grants_paginates_and_guards_bounds() {
    let grants = full_cart_grants();

    // 1. Cart-test query returns ONLY relevant file/mission/run actions and zero unrelated tools.
    let q = DiscoverQuery {
        query: Some(String::from("search edit test cart")),
        limit: Some(10),
        ..DiscoverQuery::default()
    };
    let resp = discover_actions(&q, &grants, 100, None).unwrap();
    assert!(!resp.ambiguous);
    assert!(resp.advisory_only);
    let ids: Vec<&str> = resp.items.iter().map(|i| i.action_id.as_str()).collect();
    for expected in [
        "files.search",
        "files.edit",
        "files.read",
        "mission.open",
        "mission.diff",
        "mission.submit",
        "runs.start",
        "runs.wait",
    ] {
        assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
    }
    for unrelated in [
        "files.delete",
        "files.move",
        "mission.abandon",
        "runs.cancel",
        "permissions.request",
        "pkg.install",
    ] {
        assert!(
            !ids.contains(&unrelated),
            "unrelated {unrelated} leaked into {ids:?}"
        );
    }

    // 2. Pagination with default limit (6) deterministically splits 8 items into 6 + 2.
    let page1 = discover_actions(
        &DiscoverQuery {
            query: Some(String::from("search edit test cart")),
            ..DiscoverQuery::default()
        },
        &grants,
        100,
        None,
    )
    .unwrap();
    assert_eq!(page1.items.len(), DEFAULT_DISCOVER_LIMIT);
    assert_eq!(page1.next_cursor, Some(6));
    let page2 = discover_actions(
        &DiscoverQuery {
            query: Some(String::from("search edit test cart")),
            cursor: 6,
            ..DiscoverQuery::default()
        },
        &grants,
        100,
        None,
    )
    .unwrap();
    assert_eq!(page2.items.len(), 2);
    assert_eq!(page2.next_cursor, None);

    // 3. Read-only grants NEVER leak unauthorized edit/mission/run actions!
    let ro_grants = vec![grant(
        1,
        ResourceScope::workspace("/work/tienda").unwrap(),
        ActionMask::READ,
        ConfirmationPolicy::Required,
        Some(50_000),
        false,
    )];
    let ro_resp = discover_actions(&q, &ro_grants, 100, None).unwrap();
    let ro_ids: Vec<&str> = ro_resp.items.iter().map(|i| i.action_id.as_str()).collect();
    assert!(ro_ids.contains(&"files.search"));
    assert!(ro_ids.contains(&"files.read"));
    for forbidden in ["files.edit", "mission.open", "runs.start"] {
        assert!(!ro_ids.contains(&forbidden));
    }
    // Confirmation requirement is NEVER hidden!
    for item in &ro_resp.items {
        assert!(item.confirmation_required);
        assert_eq!(item.availability, ActionAvailability::RequiresApproval);
    }

    // 4. Oversized query (>512 B) rejected cleanly with QueryTooLarge.
    let big_q = DiscoverQuery {
        query: Some("a".repeat(MAX_DISCOVER_QUERY_BYTES + 1)),
        ..DiscoverQuery::default()
    };
    assert!(matches!(
        discover_actions(&big_q, &grants, 100, None),
        Err(DiscoverError::QueryTooLarge { .. })
    ));

    // 5. Empty and ambiguous queries return bounded authorized summary without broadening access.
    let empty_resp = discover_actions(&DiscoverQuery::default(), &ro_grants, 100, None).unwrap();
    assert!(empty_resp.ambiguous);
    assert!(empty_resp.clarification_hint.is_some());
    assert!(empty_resp.items.len() <= DEFAULT_DISCOVER_LIMIT);
    assert!(empty_resp.items.iter().all(|i| i.group != Some("mission")));

    // 6. Unauthorized resource_scope never returns workspace tools.
    let bad_scope = discover_actions(
        &DiscoverQuery {
            query: Some(String::from("search edit")),
            resource_scope: Some(String::from("/vault/secret")),
            ..DiscoverQuery::default()
        },
        &grants,
        100,
        None,
    )
    .unwrap();
    assert!(
        bad_scope
            .items
            .iter()
            .all(|i| i.group != Some("files") && i.group != Some("mission"))
    );

    // 7. Unsupported OS operations appear ONLY when explicitly requested.
    let unsup_resp = discover_actions(
        &DiscoverQuery {
            action_ids: vec![String::from("pkg.install"), String::from("mission.undo")],
            ..DiscoverQuery::default()
        },
        &grants,
        100,
        None,
    )
    .unwrap();
    assert_eq!(unsup_resp.items.len(), 2);
    assert!(unsup_resp.items.iter().all(
        |i| i.availability == ActionAvailability::Unsupported && i.unsupported_reason.is_some()
    ));
}

#[test]
fn expand_action_schemas_handles_ok_unauthorized_stale_and_removed_handlers() {
    let grants = vec![grant(
        1,
        ResourceScope::workspace("/work/tienda").unwrap(),
        ActionMask::READ | ActionMask::WRITE,
        ConfirmationPolicy::None,
        Some(50_000),
        false,
    )];

    let edit_desc = find_action_descriptor("files.edit").unwrap();
    let live_rev = descriptor_revision(edit_desc);

    // 1. Authorized + matching revision expands full inputSchema; unauthorized leaks nothing.
    let mut expected_revs = BTreeMap::new();
    expected_revs.insert(String::from("files.edit"), live_rev.clone());
    let resp = expand_action_schemas(
        &SchemaExpandRequest {
            action_ids: vec![
                String::from("files.edit"),
                String::from("runs.start"),
                String::from("pkg.install"),
            ],
            expected_revisions: expected_revs,
        },
        &grants,
        100,
        None,
    );
    assert_eq!(resp.actions.len(), 3);
    assert_eq!(resp.actions[0].status, SchemaExpandStatus::Ok);
    assert!(resp.actions[0].input_schema.is_some());
    assert_eq!(resp.actions[1].status, SchemaExpandStatus::Unauthorized);
    assert!(resp.actions[1].input_schema.is_none());
    assert!(resp.actions[1].descriptor_revision.is_none());
    assert_eq!(resp.actions[2].status, SchemaExpandStatus::Unsupported);
    assert!(resp.actions[2].recovery_hint.is_some());

    // 2. Updated handler changes revision -> stale_descriptor with current_revision & recovery_hint.
    let updated_catalog: [RaiActionDescriptor; 1] = [RaiActionDescriptor {
        action_id: "files.edit",
        tool_name: Some("fs_edit"),
        group: Some(crate::ToolGroup::Files),
        summary: "Updated handler v2 for exact substring replacement.",
        effect_class: EffectClass::StagedWrite,
        execution_domain: ExecutionDomain::VfsCow,
        keywords: &["edit"],
        unsupported_reason: None,
    }];
    let new_rev = descriptor_revision(&updated_catalog[0]);
    assert_ne!(new_rev, live_rev);
    let mut stale_revs = BTreeMap::new();
    stale_revs.insert(String::from("files.edit"), live_rev);
    let stale_resp = expand_action_schemas(
        &SchemaExpandRequest {
            action_ids: vec![String::from("files.edit")],
            expected_revisions: stale_revs,
        },
        &grants,
        100,
        Some(&updated_catalog),
    );
    assert_eq!(
        stale_resp.actions[0].status,
        SchemaExpandStatus::StaleDescriptor
    );
    assert_eq!(stale_resp.actions[0].current_revision, Some(new_rev));
    assert!(stale_resp.actions[0].input_schema.is_none());
    assert!(stale_resp.actions[0].recovery_hint.is_some());

    // 3. Removed handler in catalog_override -> handler_unavailable (no silent substitution!).
    let empty_catalog: [RaiActionDescriptor; 0] = [];
    let removed_resp = expand_action_schemas(
        &SchemaExpandRequest {
            action_ids: vec![String::from("files.edit")],
            expected_revisions: BTreeMap::new(),
        },
        &grants,
        100,
        Some(&empty_catalog),
    );
    assert_eq!(
        removed_resp.actions[0].status,
        SchemaExpandStatus::HandlerUnavailable
    );
    assert!(removed_resp.actions[0].input_schema.is_none());
    assert!(removed_resp.actions[0].recovery_hint.is_some());
}

#[test]
fn progressive_mcp_tools_list_is_3_unpaired_5_paired_and_saves_upfront_wire_bytes() {
    let grants = full_cart_grants();
    let all_specs: Vec<_> = CANONICAL_TOOLS.iter().collect();

    let classic_20_wire = encode_mcp_tools_list(&McpId::Int(1), &all_specs);
    let prog_unpaired_wire = encode_progressive_mcp_tools_list(&McpId::Int(2), &[], 100);
    let prog_expired_wire = encode_progressive_mcp_tools_list(&McpId::Int(3), &grants, 99_999);
    let prog_paired_wire = encode_progressive_mcp_tools_list(&McpId::Int(4), &grants, 100);

    let names = |wire: &str| -> Vec<String> {
        parse_json(wire)
            .unwrap()
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(String::from))
            .collect()
    };

    assert_eq!(
        names(&prog_unpaired_wire),
        vec!["session_info", "permission_request", "permission_wait"]
    );
    assert_eq!(
        names(&prog_expired_wire),
        vec!["session_info", "permission_request", "permission_wait"]
    );
    assert_eq!(
        names(&prog_paired_wire),
        vec![
            "session_info",
            "action_discover",
            "action_schema",
            "permission_request",
            "permission_wait",
        ]
    );
    // Progressive 5-tool bootstrap MUST be drastically smaller than full 20-tool list.
    assert!(
        prog_paired_wire.len() * 2 < classic_20_wire.len(),
        "expected progressive {} B << classic {} B",
        prog_paired_wire.len(),
        classic_20_wire.len()
    );
}

struct MockSessionExec;

impl ToolExecutor for MockSessionExec {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("agent", "grants") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("subject_pid"), Value::U64(7)),
                    (String::from("boot_gen"), Value::U64(1)),
                    (String::from("now_tick"), Value::U64(250)),
                    (String::from("has_session"), Value::Bool(false)),
                    (
                        String::from("grants"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(1)),
                            (
                                String::from("scope"),
                                Value::Str(String::from("/work/tienda")),
                            ),
                            (
                                String::from("actions"),
                                Value::U64(u64::from(
                                    (ActionMask::READ | ActionMask::WRITE).bits(),
                                )),
                            ),
                            (String::from("expires_tick"), Value::U64(10_000)),
                            (String::from("revoked"), Value::Bool(false)),
                        ])]),
                    ),
                ]),
                audit_seq: 1,
            }),
            _ => Err(RBusError::NotFound),
        }
    }
}

#[test]
fn exec_session_info_attaches_live_additive_rai_session_summary() {
    let mut exec = MockSessionExec;
    let resp = execute_tool(&mut exec, "session_info", &JsonValue::Object(Vec::new())).unwrap();
    assert_eq!(resp.status, Ok(()));
    let rai = resp
        .payload
        .get("rai_session")
        .expect("additive rai_session");
    assert_eq!(
        rai.get("rai_version").and_then(Value::as_str),
        Some(RAI_PROTOCOL_VERSION)
    );
    assert_eq!(rai.get("state").and_then(Value::as_str), Some("paired"));
    assert_eq!(
        rai.get("advisory_only").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        rai.get("earliest_grant_expiry_tick")
            .and_then(Value::as_u64),
        Some(10_000)
    );
}
