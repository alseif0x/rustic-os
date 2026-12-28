// SPDX-License-Identifier: Apache-2.0
//! Deterministic serialized wire-byte measurement test for `rai/v1` progressive discovery
//! vs classic 20-tool MCP `tools/list` (`#362` + `#363`).

use rustic_agent_tools::{
    CANONICAL_TOOLS, DiscoverQuery, MAX_RAI_SESSION_SUMMARY_BYTES, RaiSessionContext,
    SchemaExpandRequest, SelfGrantsSnapshot, build_rai_session_summary, discover_actions,
    encode_mcp_tools_list, encode_progressive_mcp_tools_list, expand_action_schemas,
};
use rustic_rbus::{
    ActionMask, AutonomyMode, ConfirmationPolicy, GrantId, GrantRecord, McpId, ResourceScope,
    SubjectId, serialize_json,
};

fn full_cart_grants() -> Vec<GrantRecord> {
    let subj = SubjectId::new(1, 7);
    let mk = |id, scope, actions| GrantRecord {
        id: GrantId(id),
        subject: subj,
        scope,
        actions,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        issued_tick: 10,
        expires_tick: Some(50_000),
        generation: id,
        revoked: false,
        revoked_tick: None,
        snapshot_name: None,
    };
    vec![
        mk(
            1,
            ResourceScope::workspace("/work/tienda").unwrap(),
            ActionMask::READ | ActionMask::SNAPSHOT,
        ),
        mk(
            2,
            ResourceScope::service("mission").unwrap(),
            ActionMask::READ | ActionMask::SNAPSHOT,
        ),
        mk(
            3,
            ResourceScope::service("run").unwrap(),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
        ),
    ]
}

#[test]
fn measure_rai_wire_bytes_progressive_vs_classic_20_tools() {
    let grants = full_cart_grants();
    let all_specs: Vec<_> = CANONICAL_TOOLS.iter().collect();

    let classic_20_bytes = encode_mcp_tools_list(&McpId::Int(1), &all_specs).len();
    let unpaired_3_bytes = encode_progressive_mcp_tools_list(&McpId::Int(1), &[], 100).len();
    let progressive_5_bytes = encode_progressive_mcp_tools_list(&McpId::Int(1), &grants, 100).len();

    let snap = SelfGrantsSnapshot {
        grants: grants.clone(),
        now_tick: 100,
        has_session: true,
        session_id: Some(42),
        compositor_available: true,
    };
    let mut ctx = RaiSessionContext::new("0.2.0");
    ctx.progressive_mode = true;
    let summary_bytes = serialize_json(&build_rai_session_summary(&snap, &ctx).to_json()).len();

    let disc_cart = discover_actions(
        &DiscoverQuery {
            query: Some(String::from("search edit test cart")),
            limit: Some(10),
            ..DiscoverQuery::default()
        },
        &grants,
        100,
        None,
    )
    .unwrap();
    let disc_cart_bytes = serialize_json(&disc_cart.to_json()).len();

    let expand_w1 = expand_action_schemas(
        &SchemaExpandRequest {
            action_ids: vec![String::from("files.search"), String::from("files.read")],
            ..SchemaExpandRequest::default()
        },
        &grants,
        100,
        None,
    );
    let expand_w1_bytes = serialize_json(&expand_w1.to_json()).len();

    let expand_cart8 = expand_action_schemas(
        &SchemaExpandRequest {
            action_ids: vec![
                String::from("files.search"),
                String::from("files.read"),
                String::from("files.edit"),
                String::from("mission.open"),
                String::from("mission.diff"),
                String::from("mission.submit"),
                String::from("runs.start"),
                String::from("runs.wait"),
            ],
            ..SchemaExpandRequest::default()
        },
        &grants,
        100,
        None,
    );
    let expand_cart8_bytes = serialize_json(&expand_cart8.to_json()).len();

    eprintln!(
        "RAI_WIRE_MEASURE: classic_20_tools={}B unpaired_3_tools={}B progressive_5_tools={}B summary={}B discover_cart8={}B expand_w1_2tools={}B expand_cart_8tools={}B",
        classic_20_bytes,
        unpaired_3_bytes,
        progressive_5_bytes,
        summary_bytes,
        disc_cart_bytes,
        expand_w1_bytes,
        expand_cart8_bytes,
    );

    assert!(summary_bytes <= MAX_RAI_SESSION_SUMMARY_BYTES);
    assert!(progressive_5_bytes < classic_20_bytes / 2);
    assert!(progressive_5_bytes + expand_w1_bytes < classic_20_bytes);
}
