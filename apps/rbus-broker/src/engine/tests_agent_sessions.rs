// SPDX-License-Identifier: Apache-2.0
//! End-to-end broker tests for Phase F2a:
//! - Concrete `ADR-0002` resource/action policy matrix (zero Low/Medium/High tiers)
//! - Fail-closed `/etc/agents/policy` validation blocking ANY session open while corrupt
//! - Mandatory finite TTL enforcement on agent sessions & grants, plus expiry cleanup
//! - Permanent disconnect teardown of agent sessions, grants, approvals, and missions
//! - Strict session-bound ownership (same-PID second session cannot touch first session's
//!   missions or approval tickets)
//! - Staged stop (`stopping` while active runs remain unconfirmed -> `stopped` ONLY once
//!   every pending run is confirmed, with access fenced immediately and branches intact)

use alloc::format;
use alloc::string::String;
use alloc::vec;

use rustic_agent::{AGENT_POLICY_PATH, MAX_AGENT_TTL};
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy, RBusError, Value};

use super::mock_fs::MockFs;
use super::tests_authority::{approval_id, approve, call, detail, grant, s};
use super::tests_core::{ADMIN, AGENT, vfs_read_req, vfs_write_req};
use super::*;

const ADAPTER: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 25),
    is_admin: false,
};

fn session_engine(policy_text: Option<&str>) -> BrokerEngine<MockFs> {
    let mut fs = MockFs::new();
    fs.seed_file("/work/alpha/a.txt", b"alpha-v1\n");
    fs.seed_file("/work/alpha/sub/s.txt", b"sub-v1\n");
    fs.seed_file("/work/readonly/r.txt", b"readonly-v1\n");
    fs.seed_file("/work/guarded/g.txt", b"guarded-v1\n");
    fs.seed_file("/work/beta/secret.txt", b"beta-secret\n");
    fs.seed_file("/vault/key.txt", b"vault-secret\n");
    if let Some(policy) = policy_text {
        fs.seed_file(AGENT_POLICY_PATH, policy.as_bytes());
    }
    let mut engine = BrokerEngine::new(fs);
    engine.note_admin_client(ADMIN.subject.pid);
    engine
}

const MATRIX_POLICY: &str = "\
format = rustic-agent-policy-v1

[rule coder-alpha]
agent = coder
kind = external_mcp
scope = /work/alpha
actions = read, write, create, snapshot
confirmation = none
max_ttl_ms = 60000

[rule coder-readonly]
agent = coder
kind = external_mcp
scope = /work/readonly
actions = read
confirmation = none
max_ttl_ms = 60000

[rule coder-guarded]
agent = coder
kind = external_mcp
scope = /work/guarded
actions = read, write
confirmation = required
max_ttl_ms = 30000

[rule coder-mission]
agent = coder
kind = external_mcp
scope = service:mission
actions = read, snapshot
confirmation = none
max_ttl_ms = 60000
";

fn open_session(
    engine: &mut BrokerEngine<MockFs>,
    caller: CallerContext,
    name: &str,
    kind: &str,
    subject_pid: u64,
    ttl_ms: Option<u64>,
    tick: u64,
) -> CallResponse {
    let mut args = vec![
        ("name", s(name)),
        ("kind", s(kind)),
        ("subject_pid", Value::U64(subject_pid)),
    ];
    if let Some(ttl) = ttl_ms {
        args.push(("ttl_ms", Value::U64(ttl)));
    }
    engine.handle_call(
        caller,
        &call("agent", "session_open", "service:agent", &args),
        tick,
    )
}

#[test]
fn concrete_adr0002_policy_matrix_enforces_scopes_actions_confirmation_and_rule_ttls() {
    let mut engine = session_engine(Some(MATRIX_POLICY));

    // Open session for AGENT with 50_000 ms TTL (within 60_000 alpha rule; guarded capped at 30_000).
    let opened = open_session(
        &mut engine,
        ADMIN,
        "coder",
        "external_mcp",
        AGENT.subject.pid,
        Some(50_000),
        100,
    );
    assert_eq!(opened.status, Ok(()));
    let sid = opened
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(sid, 1);
    assert_eq!(
        opened.payload.get("expires_tick").and_then(Value::as_u64),
        Some(5_100)
    );
    assert_eq!(
        opened.payload.get("state").and_then(Value::as_str),
        Some("active")
    );

    // Allowed: read & write inside /work/alpha, read inside /work/readonly.
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/a.txt"), 110)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &vfs_write_req("/work/alpha/a.txt", "alpha-v2\n", None, None),
                111,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/readonly/r.txt"), 112)
            .status,
        Ok(())
    );

    // Denied: delete on /work/alpha (not granted), write on /work/readonly (read-only),
    // read on /work/beta (outside scope), read on /vault (forbidden).
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "unlink",
                    "/work/alpha/a.txt",
                    &[("path", s("/work/alpha/a.txt"))],
                ),
                113,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &vfs_write_req("/work/readonly/r.txt", "nope", None, None),
                114,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/beta/secret.txt"), 115)
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/vault/key.txt"), 116)
            .status,
        Err(RBusError::Denied)
    );

    // Confirmation-gated scope (/work/guarded): requires explicit human approval, tagged with session_id.
    let guarded_write = vfs_write_req("/work/guarded/g.txt", "approved-write\n", None, None);
    let pending = engine.handle_call(AGENT, &guarded_write, 120);
    assert_eq!(pending.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pending);

    let list_resp = engine.handle_call(
        ADMIN,
        &call("approval", "list", "service:approval", &[]),
        121,
    );
    let Value::List(entries) = list_resp.payload.get("entries").unwrap() else {
        panic!("expected approval list");
    };
    assert_eq!(
        entries[0].get("session_id").and_then(Value::as_u64),
        Some(sid)
    );

    assert_eq!(approve(&mut engine, aid, 122).status, Ok(()));
    assert_eq!(
        engine.handle_call(AGENT, &guarded_write, 123).status,
        Ok(())
    );

    // Per-rule TTL cap: /work/guarded had max_ttl_ms=30_000 (3_000 ticks -> expires at 3_100),
    // while /work/alpha stays live until session expires at 5_100.
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/guarded/g.txt"), 3_100)
            .status,
        Err(RBusError::Expired)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/a.txt"), 3_100)
            .status,
        Ok(())
    );

    // Missing policy defaults to empty deny-all for auto-grants (session opens with 0 grants).
    let mut empty_engine = session_engine(None);
    let no_pol = open_session(
        &mut empty_engine,
        ADMIN,
        "coder",
        "external_mcp",
        AGENT.subject.pid,
        Some(5_000),
        10,
    );
    assert_eq!(no_pol.status, Ok(()));
    assert_eq!(
        no_pol.payload.get("policy_loaded").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        no_pol.payload.get("active_grants").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        empty_engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/a.txt"), 11)
            .status,
        Err(RBusError::Denied)
    );
}

#[test]
fn corrupt_policy_fails_closed_and_blocks_opening_any_agent_session() {
    let corrupt_policies = [
        "[rule bad-tier]\nagent = coder\ntier = high\nscope = /work/alpha\nactions = read\nmax_ttl_ms = 1000\n",
        "[rule bad-action]\nagent = coder\nscope = /work/alpha\nactions = medium\nmax_ttl_ms = 1000\n",
        "[rule bad-path]\nagent = coder\nscope = /work/../etc\nactions = read\nmax_ttl_ms = 1000\n",
        "[rule bad-vault]\nagent = coder\nscope = /vault\nactions = read\nmax_ttl_ms = 1000\n",
        "[rule bad-ttl]\nagent = coder\nscope = /work/alpha\nactions = read\nmax_ttl_ms = 0\n",
        "[rule bad-unbounded]\nagent = coder\nscope = /work/alpha\nactions = read\nmax_ttl_ms = 999999999\n",
        "orphan_key = broken\n",
    ];

    for bad in corrupt_policies {
        let mut engine = session_engine(Some(bad));

        // Reload reports corrupt clearly.
        let reload = engine.handle_call(
            ADMIN,
            &call("agent", "policy_reload", "service:agent", &[]),
            10,
        );
        assert_eq!(reload.status, Err(RBusError::Invalid));
        assert_eq!(detail(&reload), Some("policy_corrupt"));

        // policy_show surfaces status=corrupt and error detail.
        let show = engine.handle_call(
            ADMIN,
            &call("agent", "policy_show", "service:agent", &[]),
            11,
        );
        assert_eq!(show.status, Ok(()));
        assert_eq!(
            show.payload.get("status").and_then(Value::as_str),
            Some("corrupt")
        );

        // Opening ANY agent session (even an unrelated name) is refused fail-closed!
        let opened = open_session(
            &mut engine,
            ADMIN,
            "unrelated-agent",
            "custom",
            AGENT.subject.pid,
            Some(5_000),
            12,
        );
        assert_eq!(opened.status, Err(RBusError::Denied));
        assert_eq!(detail(&opened), Some("policy_corrupt"));
        assert!(engine.agent_sessions.all().is_empty());
        assert!(engine.authority.list_grants().is_empty());
    }

    // Repairing `/etc/agents/policy` restores clean reload & session opening.
    let mut engine = session_engine(Some("broken syntax without equals\n"));
    assert_eq!(
        open_session(
            &mut engine,
            ADMIN,
            "coder",
            "external_mcp",
            AGENT.subject.pid,
            Some(5_000),
            10
        )
        .status,
        Err(RBusError::Denied)
    );
    engine
        .fs
        .seed_file(AGENT_POLICY_PATH, MATRIX_POLICY.as_bytes());
    let reload = engine.handle_call(
        ADMIN,
        &call("agent", "policy_reload", "service:agent", &[]),
        20,
    );
    assert_eq!(reload.status, Ok(()));
    assert_eq!(
        reload.payload.get("status").and_then(Value::as_str),
        Some("loaded")
    );
    assert_eq!(
        open_session(
            &mut engine,
            ADMIN,
            "coder",
            "external_mcp",
            AGENT.subject.pid,
            Some(5_000),
            21
        )
        .status,
        Ok(())
    );
}

#[test]
fn mandatory_ttl_rejects_indefinite_grants_and_expiry_revokes_permanently() {
    let mut engine = session_engine(Some(MATRIX_POLICY));

    // Reject zero / null / over-8h TTLs on session_open.
    assert_eq!(
        open_session(
            &mut engine,
            ADMIN,
            "coder",
            "external_mcp",
            AGENT.subject.pid,
            Some(0),
            100
        )
        .status,
        Err(RBusError::Invalid)
    );
    assert_eq!(
        open_session(
            &mut engine,
            ADMIN,
            "coder",
            "external_mcp",
            AGENT.subject.pid,
            Some(MAX_AGENT_TTL + 1),
            100,
        )
        .status,
        Err(RBusError::Invalid)
    );

    // Open session with 10_000 ms (1_000 ticks at 100 Hz) expiring at tick 1100.
    let opened = open_session(
        &mut engine,
        ADMIN,
        "coder",
        "external_mcp",
        AGENT.subject.pid,
        Some(10_000),
        100,
    );
    assert_eq!(opened.status, Ok(()));
    let sid = opened
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        opened.payload.get("expires_tick").and_then(Value::as_u64),
        Some(1_100)
    );

    // Indefinite grant (expires_tick: None) MUST be rejected for active agent session.
    assert_eq!(
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/beta").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                110,
            )
            .unwrap_err()
            .0,
        RBusError::Invalid
    );
    // Grant exceeding session.expires_tick MUST be rejected.
    assert_eq!(
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/beta").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(1_101),
                    snapshot_name: None,
                },
                110,
            )
            .unwrap_err()
            .0,
        RBusError::Invalid
    );
    // Finite grant <= session.expires_tick succeeds.
    assert!(
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/beta").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(1_100),
                    snapshot_name: None,
                },
                110,
            )
            .is_ok()
    );

    // Non-agent desktop/shell subject still permits indefinite grants (backward compatibility).
    assert!(
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: ADAPTER.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Manual,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                110,
            )
            .is_ok()
    );

    // Open a mission and queue a pending approval before expiry.
    let m_open = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "/work/alpha",
            &[("name", s("exp-mission")), ("scope", s("/work/alpha"))],
        ),
        120,
    );
    assert_eq!(m_open.status, Ok(()));
    let mid = m_open
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    let pend = engine.handle_call(
        AGENT,
        &vfs_write_req("/work/guarded/g.txt", "before-expiry", None, None),
        121,
    );
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pend);

    // At tick == 1_100, expiry sweep fires immediately: all calls denied/revoked and never revive.
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/a.txt"), 1_100)
            .status,
        Err(RBusError::Revoked)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/beta/secret.txt"), 1_101)
            .status,
        Err(RBusError::Revoked)
    );
    // Even calling at an earlier tick cannot revive revoked grants!
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/a.txt"), 500)
            .status,
        Err(RBusError::Revoked)
    );

    let info = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_info",
            "service:agent",
            &[("session_id", Value::U64(sid))],
        ),
        1_102,
    );
    assert_eq!(
        info.payload.get("state").and_then(Value::as_str),
        Some("expired")
    );
    assert_eq!(
        info.payload.get("active_grants").and_then(Value::as_u64),
        Some(0)
    );

    // Mission suspended on expiry, pending approval closed.
    assert_eq!(
        engine.missions.get(mid).unwrap().state.as_str(),
        "suspended"
    );
    assert_eq!(
        approve(&mut engine, aid, 1_103).status,
        Err(RBusError::Invalid)
    );
}

#[test]
fn disconnect_kills_agent_session_grants_and_approvals_permanently() {
    let mut engine = session_engine(Some(MATRIX_POLICY));
    let opened = open_session(
        &mut engine,
        ADMIN,
        "coder",
        "external_mcp",
        AGENT.subject.pid,
        Some(10_000),
        100,
    );
    assert_eq!(opened.status, Ok(()));
    let sid = opened
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Open mission, stage a file, and queue an approval ticket.
    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "/work/alpha",
            &[("name", s("dc-work")), ("scope", s("/work/alpha"))],
        ),
        110,
    );
    assert_eq!(m.status, Ok(()));
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "mission",
                    "step",
                    "service:mission",
                    &[
                        ("mission_id", Value::U64(mid)),
                        ("op", s("write")),
                        ("path", s("/work/alpha/a.txt")),
                        ("content", s("staged-before-disconnect\n")),
                    ],
                ),
                111,
            )
            .status,
        Ok(())
    );
    let pend = engine.handle_call(
        AGENT,
        &vfs_write_req("/work/guarded/g.txt", "queued", None, None),
        112,
    );
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pend);

    // Client disconnects: session ends permanently, grants revoked, ticket closed, mission suspended.
    engine.client_disconnected(AGENT.subject);

    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/a.txt"), 120)
            .status,
        Err(RBusError::Revoked)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call("agent", "session_info", "service:agent", &[]),
                121
            )
            .status,
        Err(RBusError::Denied)
    );
    let info = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_info",
            "service:agent",
            &[("session_id", Value::U64(sid))],
        ),
        122,
    );
    assert_eq!(
        info.payload.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        info.payload.get("active_grants").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        engine.missions.get(mid).unwrap().state.as_str(),
        "suspended"
    );
    assert_eq!(
        approve(&mut engine, aid, 123).status,
        Err(RBusError::Invalid)
    );

    // RusticFS branch remains intact for admin review via mission.diff.
    let diff = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "diff",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        124,
    );
    assert_eq!(diff.status, Ok(()));
    assert_eq!(diff.payload.get("changes").and_then(Value::as_u64), Some(1));
}

#[test]
fn same_pid_second_session_cannot_access_first_sessions_missions_or_approvals() {
    let mut engine = session_engine(Some(MATRIX_POLICY));

    // Session #1 on AGENT PID opens a mission, stages a write, and creates an approval ticket.
    let s1 = open_session(
        &mut engine,
        ADMIN,
        "coder",
        "external_mcp",
        AGENT.subject.pid,
        Some(10_000),
        100,
    );
    assert_eq!(s1.status, Ok(()));
    let sid1 = s1
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();

    let m1 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "/work/alpha",
            &[("name", s("shared-name")), ("scope", s("/work/alpha"))],
        ),
        110,
    );
    assert_eq!(m1.status, Ok(()));
    let mid1 = m1
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    let bid1 = m1.payload.get("branch_id").and_then(Value::as_u64).unwrap();
    assert_eq!(
        m1.payload.get("session_id").and_then(Value::as_u64),
        Some(sid1)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "mission",
                    "step",
                    "service:mission",
                    &[
                        ("mission_id", Value::U64(mid1)),
                        ("op", s("write")),
                        ("path", s("/work/alpha/a.txt")),
                        ("content", s("from-session-1\n")),
                    ],
                ),
                111,
            )
            .status,
        Ok(())
    );

    let guarded_req = vfs_write_req("/work/guarded/g.txt", "same-call", None, None);
    let pend1 = engine.handle_call(AGENT, &guarded_req, 112);
    assert_eq!(pend1.status, Err(RBusError::ConfirmationRequired));
    let aid1 = approval_id(&pend1);
    assert_eq!(approve(&mut engine, aid1, 113).status, Ok(()));
    let saved_call = engine.approvals[0].call.clone();
    let saved_resource = engine.approvals[0].exact.resource.clone();
    let saved_digest = engine.approvals[0].exact.request_digest_hex.clone();
    assert!(!saved_call.is_empty());

    // Stop Session #1 (cleanly closes ticket #1 and suspends Mission #1).
    let stop1 = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_stop",
            "service:agent",
            &[("session_id", Value::U64(sid1))],
        ),
        120,
    );
    assert_eq!(stop1.status, Ok(()));
    assert_eq!(
        stop1.payload.get("state").and_then(Value::as_str),
        Some("stopped")
    );

    // Open Session #2 on the EXACT SAME PID (AGENT.subject.pid)!
    let s2 = open_session(
        &mut engine,
        ADMIN,
        "coder",
        "external_mcp",
        AGENT.subject.pid,
        Some(10_000),
        130,
    );
    assert_eq!(s2.status, Ok(()));
    let sid2 = s2
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_ne!(sid1, sid2);

    // Session #2 sees 0 missions in mission.list (Session #1's mission is hidden).
    let list2 = engine.handle_call(AGENT, &call("mission", "list", "service:mission", &[]), 131);
    assert_eq!(list2.status, Ok(()));
    let Value::List(ref mlist) = *list2.payload.get("missions").unwrap() else {
        panic!("expected missions list");
    };
    assert!(mlist.is_empty());

    // Session #2 CANNOT status, diff, step, submit, discard, or VFS-read Session #1's mission!
    let cross_session_calls = [
        call(
            "mission",
            "status",
            "service:mission",
            &[("mission_id", Value::U64(mid1))],
        ),
        call(
            "mission",
            "diff",
            "service:mission",
            &[("mission_id", Value::U64(mid1))],
        ),
        call(
            "mission",
            "diff",
            "service:mission",
            &[("name", s("shared-name"))],
        ),
        call(
            "mission",
            "step",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid1)),
                ("op", s("read")),
                ("path", s("/work/alpha/a.txt")),
            ],
        ),
        call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid1))],
        ),
        call(
            "mission",
            "discard",
            "service:mission",
            &[("mission_id", Value::U64(mid1))],
        ),
        call(
            "vfs",
            "read",
            "/work/alpha/a.txt",
            &[
                ("path", s("/work/alpha/a.txt")),
                ("mission_id", Value::U64(mid1)),
            ],
        ),
        call(
            "vfs",
            "read",
            &format!("/missions/{bid1}/a.txt"),
            &[("path", s(&format!("/missions/{bid1}/a.txt")))],
        ),
    ];
    for req in &cross_session_calls {
        let resp = engine.handle_call(AGENT, req, 132);
        assert_eq!(
            resp.status,
            Err(RBusError::Denied),
            "expected Denied for cross-session {}.{}",
            req.service,
            req.action
        );
        assert_eq!(detail(&resp), Some("mission_session_mismatch"));
    }

    // Session #2 CANNOT consume Session #1's approval ticket — it must get a brand-new ticket!
    let pend2 = engine.handle_call(AGENT, &guarded_req, 135);
    assert_eq!(pend2.status, Err(RBusError::ConfirmationRequired));
    let aid2 = approval_id(&pend2);
    assert_ne!(aid1, aid2);

    // Defense-in-depth check: even if an Approved ticket with the EXACT same subject,
    // resource label, encoded call bytes, and matching Session #2 grant existed, differing
    // ONLY in session_id (Some(sid1) vs Some(sid2)), Session #2 still CANNOT consume it!
    let grant_for_guarded = engine
        .authority
        .authorize(
            AGENT.subject,
            &ResourceScope::workspace("/work/guarded/g.txt").unwrap(),
            ActionMask::WRITE,
            136,
            true,
        )
        .unwrap();
    let mut forged_exact =
        rustic_agent::ExactApprovalRecord::new(rustic_agent::NewExactApprovalParams {
            id: 999,
            session_id: Some(sid1),
            subject: AGENT.subject,
            service: String::from("vfs"),
            action: String::from("write"),
            resource: saved_resource,
            request_digest: rustic_crypto::sha256(&saved_call),
            preview: String::from("forged"),
            agent_reason: None,
            precondition: None,
            created_tick: 130,
            expires_tick: 50_000,
        });
    forged_exact.request_digest_hex = saved_digest;
    forged_exact.approve_once(131, None).unwrap();
    engine.approvals.push(ApprovalRecord {
        exact: forged_exact,
        call: saved_call,
        stored_request: Some(guarded_req.clone()),
        grants: vec![grant_for_guarded],
        orig_idempotency_key: None,
        net_host: None,
        pinned_resource: String::from("vfs:/work/guarded/g.txt"),
        permission_spec: None,
    });
    assert_eq!(
        engine.handle_call(AGENT, &guarded_req, 137).status,
        Err(RBusError::ConfirmationRequired)
    );

    // Session #2 CAN create its own mission with the same name and inspect ONLY its own mission.
    let m2 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "/work/alpha",
            &[("name", s("shared-name")), ("scope", s("/work/alpha"))],
        ),
        140,
    );
    assert_eq!(m2.status, Ok(()));
    let mid2 = m2
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_ne!(mid1, mid2);
    assert_eq!(
        m2.payload.get("session_id").and_then(Value::as_u64),
        Some(sid2)
    );
    let diff2 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "diff",
            "service:mission",
            &[("name", s("shared-name"))],
        ),
        141,
    );
    assert_eq!(diff2.status, Ok(()));
    assert_eq!(
        diff2.payload.get("mission_id").and_then(Value::as_u64),
        Some(mid2)
    );

    // Admin retains full visibility across BOTH sessions and BOTH missions.
    let admin_missions =
        engine.handle_call(ADMIN, &call("mission", "list", "service:mission", &[]), 142);
    let Value::List(ref all_m) = *admin_missions.payload.get("missions").unwrap() else {
        panic!("expected admin missions list");
    };
    assert_eq!(all_m.len(), 2);
    let admin_sessions = engine.handle_call(
        ADMIN,
        &call("agent", "session_list", "service:agent", &[]),
        143,
    );
    assert_eq!(
        admin_sessions.payload.get("count").and_then(Value::as_u64),
        Some(2)
    );
}

#[test]
fn staged_stop_cuts_access_immediately_and_reports_stopped_only_after_runs_confirm() {
    let mut engine = session_engine(Some(MATRIX_POLICY));

    let opened = open_session(
        &mut engine,
        ADMIN,
        "coder",
        "external_mcp",
        AGENT.subject.pid,
        Some(10_000),
        100,
    );
    assert_eq!(opened.status, Ok(()));
    let sid = opened
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Open a mission and stage work so we verify branches remain untouched on stop.
    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "/work/alpha",
            &[("name", s("in-flight")), ("scope", s("/work/alpha"))],
        ),
        110,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "mission",
                    "step",
                    "service:mission",
                    &[
                        ("mission_id", Value::U64(mid)),
                        ("op", s("write")),
                        ("path", s("/work/alpha/a.txt")),
                        ("content", s("partial-work\n")),
                    ],
                ),
                111,
            )
            .status,
        Ok(())
    );
    // Queue a pending approval ticket.
    let pend = engine.handle_call(
        AGENT,
        &vfs_write_req("/work/guarded/g.txt", "pending-op", None, None),
        112,
    );
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pend);

    // Register run 101 via broker hook AND pass run 202 at stop time.
    engine.register_agent_run(sid, 101).unwrap();

    // Initiate staged stop.
    let stop = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_stop",
            "service:agent",
            &[
                ("session_id", Value::U64(sid)),
                ("pending_run_ids", Value::List(vec![Value::U64(202)])),
            ],
        ),
        200,
    );
    assert_eq!(stop.status, Ok(()));
    assert_eq!(
        stop.payload.get("state").and_then(Value::as_str),
        Some("stopping")
    );
    assert_eq!(
        stop.payload.get("stage").and_then(Value::as_str),
        Some("terminating_runs")
    );
    assert_eq!(
        stop.payload.get("access_revoked").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        stop.payload
            .get("missions_suspended")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(stop.payload.get("confirmed_tick"), Some(&Value::Null));

    // Access is cut IMMEDIATELY while stopping (calls, self-info, and new grants all blocked).
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/a.txt"), 201)
            .status,
        Err(RBusError::Revoked)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call("agent", "session_info", "service:agent", &[]),
                202
            )
            .status,
        Err(RBusError::Revoked)
    );
    assert_eq!(
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5_000),
                    snapshot_name: None,
                },
                203,
            )
            .unwrap_err()
            .0,
        RBusError::Revoked
    );

    // Pending approval is closed, mission is suspended, and staged branch work is untouched!
    assert_eq!(
        approve(&mut engine, aid, 204).status,
        Err(RBusError::Invalid)
    );
    assert_eq!(
        engine.missions.get(mid).unwrap().state.as_str(),
        "suspended"
    );
    let diff = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "diff",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        205,
    );
    assert_eq!(diff.status, Ok(()));
    assert_eq!(diff.payload.get("changes").and_then(Value::as_u64), Some(1));

    // Non-admin cannot confirm run termination.
    assert_eq!(
        engine
            .handle_call(
                ADAPTER,
                &call(
                    "agent",
                    "session_confirm_run_stopped",
                    "service:agent",
                    &[("session_id", Value::U64(sid)), ("run_id", Value::U64(101))],
                ),
                206,
            )
            .status,
        Err(RBusError::Denied)
    );

    // Confirm first run (101): MUST remain "stopping" while run 202 is unconfirmed!
    let c1 = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_confirm_run_stopped",
            "service:agent",
            &[("session_id", Value::U64(sid)), ("run_id", Value::U64(101))],
        ),
        210,
    );
    assert_eq!(c1.status, Ok(()));
    assert_eq!(
        c1.payload.get("state").and_then(Value::as_str),
        Some("stopping")
    );
    assert_eq!(c1.payload.get("confirmed_tick"), Some(&Value::Null));

    // Confirming unknown run fails cleanly without completing stop.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "agent",
                    "session_confirm_run_stopped",
                    "service:agent",
                    &[("session_id", Value::U64(sid)), ("run_id", Value::U64(999))],
                ),
                215,
            )
            .status,
        Err(RBusError::NotFound)
    );

    // Confirm final run (202): NOW transitions to "stopped" with confirmed_tick=220!
    let c2 = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_confirm_run_stopped",
            "service:agent",
            &[("session_id", Value::U64(sid)), ("run_id", Value::U64(202))],
        ),
        220,
    );
    assert_eq!(c2.status, Ok(()));
    assert_eq!(
        c2.payload.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        c2.payload.get("stage").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        c2.payload.get("confirmed_tick").and_then(Value::as_u64),
        Some(220)
    );

    let info = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_info",
            "service:agent",
            &[("session_id", Value::U64(sid))],
        ),
        221,
    );
    assert_eq!(
        info.payload.get("state").and_then(Value::as_str),
        Some("stopped")
    );
}

#[test]
fn paired_adapter_can_open_own_session_inspect_self_and_self_stop() {
    let mut engine = session_engine(Some(MATRIX_POLICY));
    // Grant ADAPTER explicit service:agent CREATE so a paired adapter may open its own session.
    grant(&mut engine, ADAPTER, "agent", ActionMask::CREATE);

    // Paired adapter cannot open a session for another PID.
    let other_pid = engine.handle_call(
        ADAPTER,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("coder")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
                ("ttl_ms", Value::U64(5_000)),
            ],
        ),
        10,
    );
    assert_eq!(other_pid.status, Err(RBusError::Denied));

    // Paired adapter opens its own session with pairing metadata and narrower scope subset.
    let own = engine.handle_call(
        ADAPTER,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("coder")),
                ("kind", s("external_mcp")),
                ("client_name", s("Claude Desktop")),
                ("pairing_code", s("PAIR-99")),
                ("ttl_ms", Value::U64(5_000)),
                ("scopes", Value::List(vec![s("/work/alpha/sub")])),
            ],
        ),
        20,
    );
    assert_eq!(own.status, Ok(()));
    let sid = own
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Narrowed scope allows /work/alpha/sub/s.txt but denies sibling /work/alpha/a.txt.
    assert_eq!(
        engine
            .handle_call(ADAPTER, &vfs_read_req("/work/alpha/sub/s.txt"), 21)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(ADAPTER, &vfs_read_req("/work/alpha/a.txt"), 22)
            .status,
        Err(RBusError::Denied)
    );

    // Self-introspection works; admin-only policy calls are denied.
    let self_info = engine.handle_call(
        ADAPTER,
        &call("agent", "session_info", "service:agent", &[]),
        23,
    );
    assert_eq!(self_info.status, Ok(()));
    assert_eq!(
        self_info.payload.get("session_id").and_then(Value::as_u64),
        Some(sid)
    );
    let self_list = engine.handle_call(
        ADAPTER,
        &call("agent", "session_list", "service:agent", &[]),
        24,
    );
    assert_eq!(
        self_list.payload.get("count").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        engine
            .handle_call(
                ADAPTER,
                &call("agent", "policy_show", "service:agent", &[]),
                25,
            )
            .status,
        Err(RBusError::Denied)
    );

    // Session stops ITSELF cleanly (0 active runs -> immediate "stopped"), and is blocked after.
    let self_stop = engine.handle_call(
        ADAPTER,
        &call("agent", "session_stop", "service:agent", &[]),
        30,
    );
    assert_eq!(self_stop.status, Ok(()));
    assert_eq!(
        self_stop.payload.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        engine
            .handle_call(ADAPTER, &vfs_read_req("/work/alpha/sub/s.txt"), 31)
            .status,
        Err(RBusError::Revoked)
    );
}
