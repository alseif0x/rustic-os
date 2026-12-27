// SPDX-License-Identifier: Apache-2.0
//! Phase F3a exact-content approval security & lifecycle tests:
//! - Digest binding: mutating request content after approval fails
//! - Single-shot execution (`execute=true` / `approval.execute`) & double-approval/execution refusal
//! - Short confirmation code verification (`code=`) on broker
//! - Expired ticket cannot be approved or executed
//! - Concurrent file edit between request and approval/execution fails (`Stat.generation` precondition)
//! - `vfs.rename` & `mission.merge` (`review_digest`) preconditions
//! - `for_mission` approval works while mission is open and dies on discard/merge/session stop
//! - `deny` with comment & `request_changes` reopening submitted mission with comment
//! - Non-blocking `approval.show`, `approval.wait` (`permission_wait`), and `mission.wait` + owner isolation

use alloc::format;
use alloc::string::String;
use alloc::vec;

use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy, RBusError, ResourceScope, Value};

use super::mock_fs::MockFs;
use super::tests_authority::{approval_id, call, detail, grant_with, s};
use super::tests_core::{ADMIN, AGENT, seeded_engine, vfs_read_req, vfs_write_req};
use super::*;

const OTHER_AGENT: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 9),
    is_admin: false,
};

fn vfs_write_with_reason(path: &str, content: &str, reason: &str) -> CallRequest {
    CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from(path),
        args: vec![
            (String::from("path"), Value::Str(String::from(path))),
            (String::from("content"), Value::Str(String::from(content))),
            (String::from("reason"), Value::Str(String::from(reason))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn show_approval(engine: &mut BrokerEngine<MockFs>, id: u64, tick: u64) -> CallResponse {
    engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(id))],
        ),
        tick,
    )
}

fn wait_approval(
    engine: &mut BrokerEngine<MockFs>,
    caller: CallerContext,
    id: u64,
    tick: u64,
) -> CallResponse {
    engine.handle_call(
        caller,
        &call(
            "approval",
            "wait",
            "service:approval",
            &[("id", Value::U64(id))],
        ),
        tick,
    )
}

fn wait_mission(
    engine: &mut BrokerEngine<MockFs>,
    caller: CallerContext,
    mission_id: u64,
    tick: u64,
) -> CallResponse {
    engine.handle_call(
        caller,
        &call(
            "mission",
            "wait",
            "service:mission",
            &[("mission_id", Value::U64(mission_id))],
        ),
        tick,
    )
}

fn grant_required_work(engine: &mut BrokerEngine<MockFs>, caller: CallerContext, scope: &str) {
    grant_with(
        engine,
        caller,
        scope,
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        ConfirmationPolicy::Required,
        None,
    );
}

#[test]
fn changing_request_content_after_approval_fails_and_show_exposes_exact_metadata() {
    let mut engine = seeded_engine();
    grant_required_work(&mut engine, AGENT, "/work/alpha");

    let req = vfs_write_with_reason(
        "/work/alpha/doc.txt",
        "approved-v1\n",
        "update documentation\nwith newline",
    );
    let pending = engine.handle_call(AGENT, &req, 10);
    assert_eq!(pending.status, Err(RBusError::ConfirmationRequired));
    let id = approval_id(&pending);
    assert!(
        pending.payload.get("short_code").is_none(),
        "short_code must not be leaked to the untrusted requesting agent"
    );

    // Non-admin cannot call approval.show.
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "approval",
                    "show",
                    "service:approval",
                    &[("id", Value::U64(id))]
                ),
                11
            )
            .status,
        Err(RBusError::Denied)
    );

    // Admin inspects exact details via approval.show.
    let shown = show_approval(&mut engine, id, 11);
    assert_eq!(shown.status, Ok(()));
    let short_code = shown
        .payload
        .get("short_code")
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(short_code.len(), 6);
    let digest = shown
        .payload
        .get("request_digest")
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(digest.len(), 64);
    assert_eq!(
        shown.payload.get("agent_reason").and_then(Value::as_str),
        Some("update documentation with newline")
    );
    assert_eq!(
        shown
            .payload
            .get("agent_reason_untrusted")
            .and_then(Value::as_bool),
        Some(true)
    );
    let preview = shown
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    assert!(preview.contains("/work/alpha/doc.txt"), "{preview}");
    assert!(preview.contains("overwrite=true"), "{preview}");
    assert!(preview.contains("gen=1"), "{preview}");
    let pre = shown.payload.get("precondition").unwrap();
    assert_eq!(
        pre.get("kind").and_then(Value::as_str),
        Some("file_generation")
    );
    assert_eq!(
        pre.get("expected_generation").and_then(Value::as_u64),
        Some(1)
    );

    // Approve once using legacy retry flow (without execute=true).
    let approved = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(id)), ("code", s(short_code))],
        ),
        12,
    );
    assert_eq!(approved.status, Ok(()));
    assert_eq!(
        approved.payload.get("state").and_then(Value::as_str),
        Some("approved")
    );
    assert_eq!(
        approved.payload.get("status").and_then(Value::as_str),
        Some("approved_once")
    );

    // Tampering with content after approval MUST NOT match the approved ticket!
    let tampered = vfs_write_with_reason(
        "/work/alpha/doc.txt",
        "tampered-v2\n",
        "update documentation\nwith newline",
    );
    let refused = engine.handle_call(AGENT, &tampered, 13);
    assert_eq!(refused.status, Err(RBusError::ConfirmationRequired));
    assert_ne!(approval_id(&refused), id);
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"initial alpha content\n"
    );

    // Exact original call succeeds ONCE and records executed_audit_seq.
    let ok = engine.handle_call(AGENT, &req, 14);
    assert_eq!(ok.status, Ok(()));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"approved-v1\n"
    );
    let after = show_approval(&mut engine, id, 15);
    assert_eq!(
        after.payload.get("status").and_then(Value::as_str),
        Some("executed")
    );
    assert_eq!(
        after
            .payload
            .get("executed_audit_seq")
            .and_then(Value::as_u64),
        Some(ok.audit_seq)
    );
}

#[test]
fn single_shot_execute_on_approval_enforces_short_code_live_grants_and_blocks_double_execution() {
    let mut engine = seeded_engine();
    let gid = grant_with(
        &mut engine,
        AGENT,
        "/work/alpha",
        ActionMask::READ | ActionMask::WRITE,
        ConfirmationPolicy::Required,
        None,
    );

    let req = vfs_write_with_reason("/work/alpha/doc.txt", "direct-once\n", "save result");
    let pend = engine.handle_call(AGENT, &req, 20);
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let id = approval_id(&pend);
    let shown = show_approval(&mut engine, id, 21);
    let code = String::from(
        shown
            .payload
            .get("short_code")
            .and_then(Value::as_str)
            .unwrap(),
    );

    // Wrong short code is refused and does not execute or change status.
    let bad_code = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(id)),
                ("code", s("000000")),
                ("execute", Value::Bool(true)),
            ],
        ),
        22,
    );
    assert_eq!(bad_code.status, Err(RBusError::Invalid));
    assert_eq!(detail(&bad_code), Some("short_code_mismatch"));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"initial alpha content\n"
    );

    // Correct short code with execute=true executes exact stored request ONCE.
    let exec_resp = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "decide",
            "service:approval",
            &[
                ("id", Value::U64(id)),
                ("mode", s("once")),
                ("code", s(&code)),
                ("execute", Value::Bool(true)),
                ("comment", s("verified exact diff")),
            ],
        ),
        23,
    );
    assert_eq!(exec_resp.status, Ok(()));
    assert_eq!(
        exec_resp.payload.get("executed").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        exec_resp.payload.get("status").and_then(Value::as_str),
        Some("executed")
    );
    let exec_seq = exec_resp
        .payload
        .get("executed_audit_seq")
        .and_then(Value::as_u64)
        .unwrap();
    assert!(exec_seq > 0);
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"direct-once\n"
    );

    // Approving OR executing a second time MUST FAIL!
    let double_approve = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(id))],
        ),
        24,
    );
    assert_eq!(double_approve.status, Err(RBusError::Invalid));
    assert_eq!(detail(&double_approve), Some("approval_already_executed"));

    let double_exec = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "execute",
            "service:approval",
            &[("id", Value::U64(id))],
        ),
        25,
    );
    assert_eq!(double_exec.status, Err(RBusError::Invalid));
    assert_eq!(detail(&double_exec), Some("approval_already_executed"));

    // Agent retry cannot reuse executed ticket #1.
    let retry = engine.handle_call(AGENT, &req, 26);
    assert_eq!(retry.status, Err(RBusError::ConfirmationRequired));
    let id2 = approval_id(&retry);
    assert_ne!(id2, id);

    // Revoking the requester's grant prevents executing ticket #2.
    engine.handle_grant_revoke(ADMIN, gid, 27).unwrap();
    let exec_revoked = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "execute",
            "service:approval",
            &[("id", Value::U64(id2))],
        ),
        28,
    );
    assert_eq!(exec_revoked.status, Err(RBusError::Invalid));
}

#[test]
fn expired_ticket_cannot_be_approved_or_executed() {
    let mut engine = seeded_engine();
    grant_required_work(&mut engine, AGENT, "/work/alpha");

    let req1 = vfs_write_req("/work/alpha/doc.txt", "stale-1\n", None, None);
    let p1 = engine.handle_call(AGENT, &req1, 100);
    let id1 = approval_id(&p1);
    let expired_tick = 100 + DEFAULT_APPROVAL_TTL_TICKS;

    // Wait snapshot immediately surfaces expiry.
    let w_exp = wait_approval(&mut engine, AGENT, id1, expired_tick);
    assert_eq!(w_exp.status, Ok(()));
    assert_eq!(
        w_exp.payload.get("status").and_then(Value::as_str),
        Some("expired")
    );
    assert_eq!(
        w_exp.payload.get("resolved").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        w_exp
            .payload
            .get("recommended_poll_ms")
            .and_then(Value::as_u64),
        Some(0)
    );

    // Approving or executing expired ticket fails with Expired.
    let app_exp = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(id1)), ("execute", Value::Bool(true))],
        ),
        expired_tick,
    );
    assert_eq!(app_exp.status, Err(RBusError::Expired));

    // Also test ticket approved before expiry, then expired before execution.
    let req2 = vfs_write_req("/work/alpha/doc.txt", "stale-2\n", None, None);
    let p2 = engine.handle_call(AGENT, &req2, 200);
    let id2 = approval_id(&p2);
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "approval",
                    "approve",
                    "service:approval",
                    &[("id", Value::U64(id2))],
                ),
                205
            )
            .status,
        Ok(())
    );
    let exec_late = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "execute",
            "service:approval",
            &[("id", Value::U64(id2))],
        ),
        200 + DEFAULT_APPROVAL_TTL_TICKS,
    );
    assert_eq!(exec_late.status, Err(RBusError::Expired));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"initial alpha content\n"
    );
}

#[test]
fn concurrent_file_edit_fails_stat_generation_precondition_on_approve_and_retry() {
    let mut engine = seeded_engine();
    grant_required_work(&mut engine, AGENT, "/work/alpha");

    // Case A: human edits file between request and approval(execute=true).
    let req_a = vfs_write_req("/work/alpha/doc.txt", "agent-a\n", None, None);
    let id_a = approval_id(&engine.handle_call(AGENT, &req_a, 10));

    // Human edits /work/alpha/doc.txt concurrently (generation 1 -> 2).
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &vfs_write_req("/work/alpha/doc.txt", "human-v2\n", None, None),
                11,
            )
            .status,
        Ok(())
    );

    let conflict_a = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(id_a)), ("execute", Value::Bool(true))],
        ),
        12,
    );
    assert_eq!(conflict_a.status, Err(RBusError::Conflict));
    assert_eq!(detail(&conflict_a), Some("precondition_failed"));
    assert_eq!(
        show_approval(&mut engine, id_a, 13)
            .payload
            .get("status")
            .and_then(Value::as_str),
        Some("precondition_failed")
    );
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"human-v2\n"
    );

    // Case B: human edits file AFTER approval(once, execute=false) and BEFORE caller retry!
    let req_b = vfs_write_req("/work/alpha/doc.txt", "agent-b\n", None, None);
    let id_b = approval_id(&engine.handle_call(AGENT, &req_b, 20));
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "approval",
                    "approve",
                    "service:approval",
                    &[("id", Value::U64(id_b))],
                ),
                21,
            )
            .status,
        Ok(())
    );
    // Human edits /work/alpha/doc.txt (generation 2 -> 3).
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &vfs_write_req("/work/alpha/doc.txt", "human-v3\n", None, None),
                22,
            )
            .status,
        Ok(())
    );
    let conflict_b = engine.handle_call(AGENT, &req_b, 23);
    assert_eq!(conflict_b.status, Err(RBusError::Conflict));
    assert_eq!(detail(&conflict_b), Some("precondition_failed"));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"human-v3\n"
    );

    // Case C: vfs.rename precondition also fails if source file changes concurrently.
    let rename_req = call(
        "vfs",
        "rename",
        "/work/alpha/doc.txt",
        &[
            ("path", s("/work/alpha/doc.txt")),
            ("dest", s("/work/alpha/renamed.txt")),
        ],
    );
    let id_r = approval_id(&engine.handle_call(AGENT, &rename_req, 30));
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &vfs_write_req("/work/alpha/doc.txt", "human-v4\n", None, None),
                31,
            )
            .status,
        Ok(())
    );
    let conflict_r = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(id_r)), ("execute", Value::Bool(true))],
        ),
        32,
    );
    assert_eq!(conflict_r.status, Err(RBusError::Conflict));
    assert_eq!(detail(&conflict_r), Some("precondition_failed"));
    assert!(engine.fs().files.contains_key("/work/alpha/doc.txt"));
    assert!(!engine.fs().files.contains_key("/work/alpha/renamed.txt"));
}

#[test]
fn for_mission_approval_works_while_open_and_dies_on_discard_and_session_stop() {
    let mut engine = seeded_engine();
    let policy = "\
format = rustic-agent-policy-v1

[rule coder-alpha]
agent = coder
kind = external_mcp
scope = /work/alpha
actions = read, write, create
confirmation = required
max_ttl_ms = 60000

[rule coder-beta]
agent = coder
kind = external_mcp
scope = /work/beta
actions = read, write, create
confirmation = required
max_ttl_ms = 60000

[rule coder-mission]
agent = coder
kind = external_mcp
scope = service:mission
actions = read, snapshot
confirmation = none
max_ttl_ms = 60000
";
    engine
        .fs
        .seed_file(rustic_agent::AGENT_POLICY_PATH, policy.as_bytes());
    engine.fs.seed_file("/work/alpha/a.txt", b"base-a\n");
    engine.fs.seed_file("/work/alpha/b.txt", b"base-b\n");
    engine.fs.seed_file("/work/beta/out.txt", b"base-beta\n");

    // Open agent session for AGENT.
    let sess = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("coder")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
                ("ttl_ms", Value::U64(30_000)),
            ],
        ),
        100,
    );
    assert_eq!(sess.status, Ok(()));
    let sid = sess
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();

    let open_mission = |engine: &mut BrokerEngine<MockFs>, name: &str, tick: u64| -> u64 {
        let req = call(
            "mission",
            "open",
            "service:mission",
            &[("name", s(name)), ("scope", s("/work/alpha"))],
        );
        let resp = engine.handle_call(AGENT, &req, tick);
        if resp.status == Ok(()) {
            return resp
                .payload
                .get("mission_id")
                .and_then(Value::as_u64)
                .unwrap();
        }
        assert_eq!(resp.status, Err(RBusError::ConfirmationRequired));
        let aid = approval_id(&resp);
        let exec = engine.handle_call(
            ADMIN,
            &call(
                "approval",
                "approve",
                "service:approval",
                &[
                    ("id", Value::U64(aid)),
                    ("mode", s("once")),
                    ("execute", Value::Bool(true)),
                ],
            ),
            tick + 1,
        );
        assert_eq!(exec.status, Ok(()));
        exec.payload
            .get("result")
            .and_then(|r| r.get("mission_id"))
            .and_then(Value::as_u64)
            .unwrap()
    };

    // Open mission M1 scoped to /work/alpha.
    let mid1 = open_mission(&mut engine, "alpha-work", 105);

    // Rule 3: Live workspace `vfs.write` MUST reject `for_mission` so unseen content can never
    // overwrite real files without re-asking!
    let w_live = vfs_write_req("/work/alpha/a.txt", "one\n", None, None);
    let p_live = engine.handle_call(AGENT, &w_live, 108);
    assert_eq!(p_live.status, Err(RBusError::ConfirmationRequired));
    let aid_live = approval_id(&p_live);
    let rej_live = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(aid_live)),
                ("mode", s("for_mission")),
                ("mission_id", Value::U64(mid1)),
                ("execute", Value::Bool(true)),
            ],
        ),
        109,
    );
    assert_eq!(rej_live.status, Err(RBusError::Invalid));
    assert_eq!(
        rej_live.payload.get("error").and_then(Value::as_str),
        Some("for_mission_not_allowed_for_live_write")
    );
    assert_eq!(
        engine.fs().files.get("/work/alpha/a.txt").unwrap(),
        b"base-a\n"
    );

    // Non-mutating `vfs.read` under /work/alpha supports `for_mission(M1)`, stays pinned to the
    // exact file, and dies immediately on mission discard or session_stop.
    let r_a = vfs_read_req("/work/alpha/a.txt");
    let p1 = engine.handle_call(AGENT, &r_a, 110);
    assert_eq!(p1.status, Err(RBusError::ConfirmationRequired));
    let aid1 = approval_id(&p1);
    let app1 = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(aid1)),
                ("mode", s("for_mission")),
                ("mission_id", Value::U64(mid1)),
                ("execute", Value::Bool(true)),
            ],
        ),
        111,
    );
    assert_eq!(app1.status, Ok(()));
    assert_eq!(
        app1.payload.get("status").and_then(Value::as_str),
        Some("approved_for_mission")
    );

    // While M1 is open, subsequent reads of the SAME pinned file `/work/alpha/a.txt` succeed!
    assert_eq!(engine.handle_call(AGENT, &r_a, 112).status, Ok(()));

    // Reads of a DIFFERENT file (/work/alpha/b.txt) are NOT covered by a.txt's approval!
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/b.txt"), 112)
            .status,
        Err(RBusError::ConfirmationRequired)
    );

    // Reads OUTSIDE M1's scope (/work/beta) are NOT covered by M1's for_mission approval!
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/beta/out.txt"), 113)
            .status,
        Err(RBusError::ConfirmationRequired)
    );

    // Discard M1 -> for_mission approval dies IMMEDIATELY!
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "mission",
                    "discard",
                    "service:mission",
                    &[("mission_id", Value::U64(mid1))],
                ),
                114,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        show_approval(&mut engine, aid1, 115)
            .payload
            .get("status")
            .and_then(Value::as_str),
        Some("closed")
    );
    assert_eq!(
        engine.handle_call(AGENT, &r_a, 116).status,
        Err(RBusError::ConfirmationRequired)
    );

    // Open mission M2, approve for_mission(M2), then stop session -> dies immediately!
    let mid2 = open_mission(&mut engine, "alpha-two", 120);
    let aid2 = approval_id(&engine.handle_call(AGENT, &r_a, 122));
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "approval",
                    "approve",
                    "service:approval",
                    &[
                        ("id", Value::U64(aid2)),
                        ("mode", s("for_mission")),
                        ("mission_id", Value::U64(mid2)),
                    ],
                ),
                123,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "agent",
                    "session_stop",
                    "service:agent",
                    &[("session_id", Value::U64(sid))],
                ),
                124,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        show_approval(&mut engine, aid2, 125)
            .payload
            .get("status")
            .and_then(Value::as_str),
        Some("closed")
    );
    assert_eq!(
        engine.handle_call(AGENT, &r_a, 126).status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn deny_with_comment_and_request_changes_reopen_submitted_mission_and_wait_snapshots_work() {
    let mut engine = seeded_engine();
    // Grant AGENT workspace write (confirmation required) and mission read/snapshot + confirmed admin merge.
    grant_required_work(&mut engine, AGENT, "/work/alpha");
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("mission").unwrap(),
        ActionMask::READ | ActionMask::SNAPSHOT,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        1,
        None,
        None,
    );
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("mission").unwrap(),
        ActionMask::ADMIN,
        AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        1,
        None,
        None,
    );
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::workspace("/work/alpha").unwrap(),
        ActionMask::READ | ActionMask::SNAPSHOT,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        1,
        None,
        None,
    );

    // 1. Deny with human comment + approval.wait owner isolation & idle audit skipping.
    let w_req = vfs_write_with_reason("/work/alpha/doc.txt", "risky\n", "cleanup");
    let tid = approval_id(&engine.handle_call(AGENT, &w_req, 10));

    // Unrelated subject cannot wait on AGENT's approval ticket.
    let other_wait = wait_approval(&mut engine, OTHER_AGENT, tid, 11);
    assert_eq!(other_wait.status, Err(RBusError::Denied));
    assert_eq!(detail(&other_wait), Some("approval_owner_mismatch"));

    // Owner polls approval.wait while pending -> immediate non-blocking snapshot, no audit spam.
    let audit_before = engine.audit_log().entries().len();
    let w_pend = wait_approval(&mut engine, AGENT, tid, 12);
    assert_eq!(w_pend.status, Ok(()));
    assert_eq!(
        w_pend.payload.get("resolved").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        w_pend.payload.get("status").and_then(Value::as_str),
        Some("pending")
    );
    assert_eq!(
        w_pend
            .payload
            .get("recommended_poll_ms")
            .and_then(Value::as_u64),
        Some(250)
    );
    assert_eq!(
        w_pend.payload.get("max_wait_s").and_then(Value::as_u64),
        Some(45)
    );
    assert!(w_pend.payload.get("short_code").is_none());
    assert_eq!(engine.audit_log().entries().len(), audit_before);

    // Admin denies with human comment.
    let denied = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "deny",
            "service:approval",
            &[("id", Value::U64(tid)), ("comment", s("wrong target file"))],
        ),
        13,
    );
    assert_eq!(denied.status, Ok(()));
    assert_eq!(
        denied
            .payload
            .get("decision_comment")
            .and_then(Value::as_str),
        Some("wrong target file")
    );

    // Owner polls approval.wait -> resolved=true with denial comment!
    let w_done = wait_approval(&mut engine, AGENT, tid, 14);
    assert_eq!(w_done.status, Ok(()));
    assert_eq!(
        w_done.payload.get("resolved").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        w_done.payload.get("decision").and_then(Value::as_str),
        Some("deny")
    );
    assert_eq!(
        w_done.payload.get("comment").and_then(Value::as_str),
        Some("wrong target file")
    );
    assert_eq!(
        w_done
            .payload
            .get("recommended_poll_ms")
            .and_then(Value::as_u64),
        Some(0)
    );

    // 2. Open mission -> stage edit -> submit -> mission.wait(pending) -> request_changes -> reopen!
    let m_open = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("doc-fix")), ("scope", s("/work/alpha"))],
        ),
        20,
    );
    assert_eq!(m_open.status, Ok(()));
    let mid = m_open
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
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
                        ("path", s("/work/alpha/doc.txt")),
                        ("content", s("mission draft v1\n")),
                    ],
                ),
                21,
            )
            .status,
        Ok(())
    );
    let sub1 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        22,
    );
    assert_eq!(sub1.status, Ok(()));
    let digest1 = String::from(
        sub1.payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );

    // Unrelated subject cannot wait on AGENT's mission.
    assert_eq!(
        wait_mission(&mut engine, OTHER_AGENT, mid, 23).status,
        Err(RBusError::Denied)
    );

    // Owner polls mission.wait while Submitted -> resolved=false, recommended_poll_ms=250, max_wait_s=45.
    let audit_m_before = engine.audit_log().entries().len();
    let mw_pend = wait_mission(&mut engine, AGENT, mid, 24);
    assert_eq!(mw_pend.status, Ok(()));
    assert_eq!(
        mw_pend.payload.get("resolved").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        mw_pend.payload.get("status").and_then(Value::as_str),
        Some("submitted")
    );
    assert_eq!(
        mw_pend
            .payload
            .get("recommended_poll_ms")
            .and_then(Value::as_u64),
        Some(250)
    );
    assert_eq!(
        mw_pend.payload.get("max_wait_s").and_then(Value::as_u64),
        Some(45)
    );
    assert_eq!(engine.audit_log().entries().len(), audit_m_before);

    // Agent requests mission.merge with mandatory review digest -> queues approval ticket!
    let merge_req = call(
        "mission",
        "merge",
        "service:mission",
        &[
            ("mission_id", Value::U64(mid)),
            ("expected_review_digest", s(&digest1)),
        ],
    );
    let merge_pend = engine.handle_call(AGENT, &merge_req, 25);
    assert_eq!(merge_pend.status, Err(RBusError::ConfirmationRequired));
    let merge_aid = approval_id(&merge_pend);
    let merge_shown = show_approval(&mut engine, merge_aid, 26);
    assert_eq!(
        merge_shown
            .payload
            .get("precondition")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str),
        Some("mission_review_digest")
    );
    assert_eq!(
        merge_shown
            .payload
            .get("precondition")
            .and_then(|p| p.get("review_digest"))
            .and_then(Value::as_str),
        Some(digest1.as_str())
    );

    // Admin decides `request_changes` with comment -> reopens submitted mission to Open!
    let req_chg = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "decide",
            "service:approval",
            &[
                ("id", Value::U64(merge_aid)),
                ("mode", s("request_changes")),
                ("comment", s("please include summary line")),
            ],
        ),
        27,
    );
    assert_eq!(req_chg.status, Ok(()));
    assert_eq!(
        req_chg.payload.get("decision").and_then(Value::as_str),
        Some("request_changes")
    );
    assert_eq!(
        req_chg.payload.get("mission_state").and_then(Value::as_str),
        Some("open")
    );

    // mission.wait immediately surfaces request_changes + human comment!
    let mw_rc = wait_mission(&mut engine, AGENT, mid, 28);
    assert_eq!(mw_rc.status, Ok(()));
    assert_eq!(
        mw_rc.payload.get("resolved").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        mw_rc.payload.get("status").and_then(Value::as_str),
        Some("open")
    );
    assert_eq!(
        mw_rc.payload.get("decision").and_then(Value::as_str),
        Some("request_changes")
    );
    assert_eq!(
        mw_rc.payload.get("comment").and_then(Value::as_str),
        Some("please include summary line")
    );

    // Agent updates the unsealed branch, resubmits, requests merge, and admin approves+executes ONCE!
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
                        ("path", s("/work/alpha/doc.txt")),
                        ("content", s("mission draft v2\nsummary: ok\n")),
                    ],
                ),
                29,
            )
            .status,
        Ok(())
    );
    let sub2 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        30,
    );
    assert_eq!(sub2.status, Ok(()));
    let digest2 = String::from(
        sub2.payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );
    let merge_req2 = call(
        "mission",
        "merge",
        "service:mission",
        &[
            ("mission_id", Value::U64(mid)),
            ("expected_review_digest", s(&digest2)),
        ],
    );
    let merge_aid2 = approval_id(&engine.handle_call(AGENT, &merge_req2, 31));
    let merged = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(merge_aid2)),
                ("execute", Value::Bool(true)),
            ],
        ),
        32,
    );
    assert_eq!(merged.status, Ok(()));
    assert_eq!(
        merged.payload.get("status").and_then(Value::as_str),
        Some("executed")
    );
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"mission draft v2\nsummary: ok\n"
    );

    // mission.wait reports resolved=true, decision="merged" even after mission closes!
    let mw_merged = wait_mission(&mut engine, AGENT, mid, 33);
    assert_eq!(mw_merged.status, Ok(()));
    assert_eq!(
        mw_merged.payload.get("resolved").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        mw_merged.payload.get("decision").and_then(Value::as_str),
        Some("merged")
    );
    assert_eq!(
        mw_merged.payload.get("status").and_then(Value::as_str),
        Some("merged")
    );
    assert_eq!(format!("{:?}", merged.status), "Ok(())");
}

#[test]
fn mission_merge_precondition_detects_branch_mutation_and_net_preview_shows_destination() {
    let mut engine = seeded_engine();
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::workspace("/work/alpha").unwrap(),
        ActionMask::READ | ActionMask::SNAPSHOT,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        1,
        None,
        None,
    );
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("mission").unwrap(),
        ActionMask::READ | ActionMask::SNAPSHOT,
        AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        1,
        None,
        None,
    );
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("mission").unwrap(),
        ActionMask::ADMIN,
        AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        1,
        None,
        None,
    );
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("net").unwrap(),
        ActionMask::READ | ActionMask::WRITE,
        AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        1,
        None,
        None,
    );

    // 1. Open mission, stage v1, submit -> request mission.merge (captures frozen review_digest).
    let m_open = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("drift-check")), ("scope", s("/work/alpha"))],
        ),
        10,
    );
    let mid = m_open
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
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
                        ("path", s("/work/alpha/doc.txt")),
                        ("content", s("draft-1\n")),
                    ],
                ),
                11,
            )
            .status,
        Ok(())
    );
    // Attempting mission.merge on an Open (unsubmitted) mission is refused!
    let unsubmitted = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        11,
    );
    assert_eq!(unsubmitted.status, Err(RBusError::Invalid));
    assert_eq!(detail(&unsubmitted), Some("mission_not_submitted"));

    let sub1 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        11,
    );
    assert_eq!(sub1.status, Ok(()));
    let digest1 = String::from(
        sub1.payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );
    let merge_req = call(
        "mission",
        "merge",
        "service:mission",
        &[
            ("mission_id", Value::U64(mid)),
            ("expected_review_digest", s(&digest1)),
        ],
    );
    let merge_aid = approval_id(&engine.handle_call(AGENT, &merge_req, 12));

    // Mission is reopened (via refresh) and mutated, then resubmitted -> review digest changes!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "mission",
                    "refresh",
                    "service:mission",
                    &[("mission_id", Value::U64(mid))],
                ),
                13,
            )
            .status,
        Ok(())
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
                        ("mission_id", Value::U64(mid)),
                        ("op", s("write")),
                        ("path", s("/work/alpha/doc.txt")),
                        ("content", s("sneaky-draft-2\n")),
                    ],
                ),
                13,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "mission",
                    "submit",
                    "service:mission",
                    &[("mission_id", Value::U64(mid))],
                ),
                13,
            )
            .status,
        Ok(())
    );

    // Approving & executing the stale merge ticket MUST fail with Conflict / precondition_failed!
    let stale_merge = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(merge_aid)),
                ("execute", Value::Bool(true)),
            ],
        ),
        14,
    );
    assert_eq!(stale_merge.status, Err(RBusError::Conflict));
    assert_eq!(detail(&stale_merge), Some("precondition_failed"));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"initial alpha content\n"
    );

    // 2. Network approval preview clearly identifies destination host/port/path & agent_reason.
    let net_req = call(
        "net",
        "https_post",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(443)),
            ("path", s("/v1/upload")),
            ("body", s("payload-1234")),
            ("reason", s("sync release notes")),
        ],
    );
    let net_aid = approval_id(&engine.handle_call(AGENT, &net_req, 20));
    let net_shown = show_approval(&mut engine, net_aid, 21);
    let preview = net_shown
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    assert!(
        preview.contains("api.example.com:443/v1/upload"),
        "{preview}"
    );
    assert!(preview.contains("body=12B"), "{preview}");
    assert_eq!(
        net_shown
            .payload
            .get("agent_reason")
            .and_then(Value::as_str),
        Some("sync release notes")
    );
}
