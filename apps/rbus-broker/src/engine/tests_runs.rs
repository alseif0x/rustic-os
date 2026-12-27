// SPDX-License-Identifier: Apache-2.0
//! Phase F4 end-to-end broker integration tests for isolated mission runs (`run.*`):
//! - Happy-path JS and WASM runs with transparent VFS branch routing (live `/work` untouched)
//! - Infinite-loop timeout kill directive (`run.poll_kills` at `deadline_tick`)
//! - 256 KiB output capture cap + 64-write flood kill + zero audit spam on `Ok` chunks
//! - Sandbox isolation: network, UI, `/vault`, outside-scope writes, and non-VFS services denied
//! - Cancel mid-run (`Queued` immediate cancel & `Running` kill directive)
//! - Staged stop waiting for active run completion before transitioning `Stopping -> Stopped`
//! - Expiry and client disconnect triggering run termination
//! - Cross-session and cross-PID isolation
//! - Non-bound PID `run.append_output` denied (including admin and post-completion)
//! - Native `elf` runs requiring explicit PR 8 exact-content human confirmation
//! - Concurrency caps (`<= 2` per mission, `<= 4` globally) and entry traversal rejection

use alloc::string::String;
use alloc::vec;

use rustic_agent::{
    AGENT_POLICY_PATH, MAX_FLOOD_WRITES_AFTER_CAP, MAX_RUN_OUTPUT_BYTES, RUN_TICKS_PER_SEC,
};
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy, RBusError, ResourceScope, Value};

use super::mock_fs::MockFs;
use super::tests_authority::{approval_id, call, detail, grant, s};
use super::tests_core::{ADMIN, AGENT, vfs_read_req, vfs_write_req};
use super::*;

const PEER_AGENT: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 19),
    is_admin: false,
};

const WORKER_A: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 60),
    is_admin: false,
};

const WORKER_B: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 61),
    is_admin: false,
};

const RUN_POLICY: &str = "\
format = rustic-agent-policy-v1

[rule coder-tienda]
agent = coder
kind = external_mcp
scope = /work/tienda
actions = read, write, create, snapshot
confirmation = none
max_ttl_ms = 60000

[rule coder-mission]
agent = coder
kind = external_mcp
scope = service:mission
actions = read, snapshot
confirmation = none
max_ttl_ms = 60000

[rule coder-run]
agent = coder
kind = external_mcp
scope = service:run
actions = read, write, exec
confirmation = none
max_ttl_ms = 60000
";

fn run_engine() -> BrokerEngine<MockFs> {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/app.js", b"export const price = 10;\n");
    fs.seed_file("/work/tienda/test.js", b"console.log('ok');\n");
    fs.seed_file("/work/tienda/check.wasm", b"\0asm\x01\0\0\0");
    fs.seed_file("/work/other/keep.txt", b"live-other-v1\n");
    fs.seed_file("/etc/passwd", b"root:x:0:0\n");
    fs.seed_file("/vault/key.txt", b"top-secret-key\n");
    fs.seed_file("/apps/tool.elf", b"\x7fELF");
    fs.seed_file(AGENT_POLICY_PATH, RUN_POLICY.as_bytes());
    let mut engine = BrokerEngine::new(fs);
    engine.note_admin_client(ADMIN.subject.pid);
    engine
}

fn open_agent_session(
    engine: &mut BrokerEngine<MockFs>,
    subject_pid: u64,
    ttl_ms: u64,
    tick: u64,
) -> u64 {
    let resp = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("coder")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(subject_pid)),
                ("ttl_ms", Value::U64(ttl_ms)),
            ],
        ),
        tick,
    );
    assert_eq!(resp.status, Ok(()), "open session failed: {resp:?}");
    resp.payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap()
}

fn open_mission(
    engine: &mut BrokerEngine<MockFs>,
    caller: CallerContext,
    name: &str,
    scope: &str,
    tick: u64,
) -> (u64, u64) {
    let resp = engine.handle_call(
        caller,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s(name)), ("scope", s(scope))],
        ),
        tick,
    );
    assert_eq!(resp.status, Ok(()), "open mission failed: {resp:?}");
    let mid = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    let bid = resp
        .payload
        .get("branch_id")
        .and_then(Value::as_u64)
        .unwrap();
    (mid, bid)
}

fn grant_isolated_worker(
    engine: &mut BrokerEngine<MockFs>,
    worker: CallerContext,
    mission_scope: &str,
    tick: u64,
) {
    grant(
        engine,
        worker,
        mission_scope,
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
    );
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: worker.subject,
                scope: ResourceScope::Service(String::from("run")),
                actions: ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            tick,
        )
        .unwrap();
}

fn spawn_and_bind(
    engine: &mut BrokerEngine<MockFs>,
    worker: CallerContext,
    mission_scope: &str,
    tick: u64,
) -> u64 {
    let poll = engine.handle_call(ADMIN, &call("run", "poll_spawn", "service:run", &[]), tick);
    assert_eq!(poll.status, Ok(()));
    let run_id = poll.payload.get("run_id").and_then(Value::as_u64).unwrap();
    assert!(run_id > 0, "expected pending run to spawn");
    grant_isolated_worker(engine, worker, mission_scope, tick);
    let bind = engine.handle_call(
        ADMIN,
        &call(
            "run",
            "bind_worker",
            "service:run",
            &[
                ("run_id", Value::U64(run_id)),
                ("pid", Value::U64(worker.subject.pid)),
            ],
        ),
        tick,
    );
    assert_eq!(bind.status, Ok(()), "bind_worker failed: {bind:?}");
    run_id
}

#[test]
fn happy_path_js_and_wasm_runs_route_vfs_to_branch_and_leave_live_work_untouched() {
    let mut engine = run_engine();
    let _sid = open_agent_session(&mut engine, AGENT.subject.pid, 50_000, 10);
    let (mid, _bid) = open_mission(&mut engine, AGENT, "fix-discount", "/work/tienda", 12);

    // Agent edits a file inside its mission branch before running tests.
    let edit = engine.handle_call(
        AGENT,
        &call(
            "vfs",
            "write",
            "/work/tienda/app.js",
            &[
                ("path", s("/work/tienda/app.js")),
                ("content", s("export const price = 8;\n")),
                ("mission_id", Value::U64(mid)),
            ],
        ),
        15,
    );
    assert_eq!(edit.status, Ok(()));

    // Start JS run using a relative entry path (resolved inside /work/tienda).
    let started = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("js")),
                ("entry", s("test.js")),
                ("args", Value::List(vec![s("--verbose")])),
            ],
        ),
        20,
    );
    assert_eq!(started.status, Ok(()));
    assert_eq!(
        started.payload.get("entry").and_then(Value::as_str),
        Some("/work/tienda/test.js")
    );
    let run_id = started
        .payload
        .get("run_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Supervisor polls spawn and binds WORKER_A with isolated grants.
    let spawned_id = spawn_and_bind(&mut engine, WORKER_A, "/work/tienda", 25);
    assert_eq!(spawned_id, run_id);

    // Idle poll_spawn returns run_id=0 and skips audit spam.
    let idle_spawn = engine.handle_call(ADMIN, &call("run", "poll_spawn", "service:run", &[]), 26);
    assert_eq!(
        idle_spawn.payload.get("run_id").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(idle_spawn.audit_seq, 0);

    // Worker reads `/work/tienda/app.js` WITHOUT passing `mission_id`: sees branch edit (`8`), not live (`10`)!
    let worker_read = engine.handle_call(WORKER_A, &vfs_read_req("/work/tienda/app.js"), 30);
    assert_eq!(worker_read.status, Ok(()));
    assert_eq!(
        worker_read.payload.get("content").and_then(Value::as_str),
        Some("export const price = 8;\n")
    );

    // Worker writes `/work/tienda/report.txt` WITHOUT passing `mission_id`: lands ONLY in mission branch!
    let worker_write = engine.handle_call(
        WORKER_A,
        &vfs_write_req("/work/tienda/report.txt", "all tests passed\n", None, None),
        31,
    );
    assert_eq!(worker_write.status, Ok(()));

    // Live `/work/tienda/app.js` is STILL `10` and `/work/tienda/report.txt` does NOT exist live!
    assert_eq!(
        engine
            .fs()
            .files
            .get("/work/tienda/app.js")
            .map(Vec::as_slice),
        Some(b"export const price = 10;\n".as_slice())
    );
    assert!(!engine.fs().files.contains_key("/work/tienda/report.txt"));

    // Worker streams output via `run.append_output` (no disk audit spam on Ok chunks).
    let out1 = engine.handle_call(
        WORKER_A,
        &call(
            "run",
            "append_output",
            "service:run",
            &[("data", Value::Bytes(b"PASS 1/2\n".to_vec()))],
        ),
        32,
    );
    assert_eq!(out1.status, Ok(()));
    assert_eq!(
        out1.audit_seq, 0,
        "normal Ok output chunk must skip audit flood"
    );
    let out2 = engine.handle_call(
        WORKER_A,
        &call(
            "run",
            "append_output",
            "service:run",
            &[("data", s("PASS 2/2\n"))],
        ),
        33,
    );
    assert_eq!(out2.status, Ok(()));

    // Non-blocking `run.wait` while running returns done=false and skips audit spam.
    let waiting = engine.handle_call(
        AGENT,
        &call(
            "run",
            "wait",
            "service:run",
            &[
                ("run_id", Value::U64(run_id)),
                ("max_wait_s", Value::U64(999)),
            ],
        ),
        34,
    );
    assert_eq!(waiting.status, Ok(()));
    assert_eq!(waiting.audit_seq, 0);
    assert_eq!(
        waiting.payload.get("done").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        waiting.payload.get("max_wait_s").and_then(Value::as_u64),
        Some(45),
        "max_wait_s must clamp to 45s"
    );

    // Supervisor completes run cleanly.
    let done = engine.handle_call(
        ADMIN,
        &call(
            "run",
            "complete",
            "service:run",
            &[
                ("run_id", Value::U64(run_id)),
                ("state", s("completed")),
                ("exit_kind", Value::U64(0)),
                ("exit_code", Value::U64(0)),
            ],
        ),
        40,
    );
    assert_eq!(done.status, Ok(()));
    assert!(done.audit_seq > 0, "run.complete must be audited");

    // `run.wait` now reports done=true with full captured output and exit_code=0.
    let final_snap = engine.handle_call(
        AGENT,
        &call(
            "run",
            "wait",
            "service:run",
            &[("run_id", Value::U64(run_id))],
        ),
        41,
    );
    assert_eq!(final_snap.status, Ok(()));
    assert_eq!(
        final_snap.payload.get("done").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        final_snap.payload.get("state").and_then(Value::as_str),
        Some("completed")
    );
    assert_eq!(
        final_snap.payload.get("exit_code").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        final_snap.payload.get("output").and_then(Value::as_str),
        Some("PASS 1/2\nPASS 2/2\n")
    );

    // `run.output` supports offset/max_bytes pagination cleanly.
    let slice = engine.handle_call(
        AGENT,
        &call(
            "run",
            "output",
            "service:run",
            &[
                ("run_id", Value::U64(run_id)),
                ("offset", Value::U64(9)),
                ("max_bytes", Value::U64(9)),
            ],
        ),
        42,
    );
    assert_eq!(slice.status, Ok(()));
    assert_eq!(
        slice.payload.get("output").and_then(Value::as_str),
        Some("PASS 2/2\n")
    );

    // Branch diff includes `report.txt` written transparently by the worker.
    let diff = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "diff",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        43,
    );
    assert_eq!(diff.status, Ok(()));
    let Value::List(files) = diff.payload.get("files").unwrap() else {
        panic!("expected diff files");
    };
    assert!(
        files
            .iter()
            .any(|e| e.get("path").and_then(Value::as_str) == Some("/work/tienda/report.txt"))
    );

    // WASM run also starts cleanly with absolute in-scope path and completes.
    let wasm_start = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("wasm")),
                ("entry", s("/work/tienda/check.wasm")),
            ],
        ),
        50,
    );
    assert_eq!(wasm_start.status, Ok(()));
    let wasm_id = spawn_and_bind(&mut engine, WORKER_B, "/work/tienda", 51);
    assert_eq!(
        engine
            .handle_call(
                WORKER_B,
                &call(
                    "run",
                    "append_output",
                    "service:run",
                    &[("data", s("WASM_RUN ok\n"))]
                ),
                52,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "complete",
                    "service:run",
                    &[
                        ("run_id", Value::U64(wasm_id)),
                        ("state", s("completed")),
                        ("exit_kind", Value::U64(0)),
                        ("exit_code", Value::U64(0)),
                    ],
                ),
                53,
            )
            .status,
        Ok(())
    );
}

#[test]
fn infinite_loop_timeout_and_output_cap_flood_kill() {
    let mut engine = run_engine();
    let _sid = open_agent_session(&mut engine, AGENT.subject.pid, 50_000, 10);
    let (mid, _) = open_mission(&mut engine, AGENT, "limits", "/work/tienda", 12);

    // 1. Timeout enforcement (`timeout_s = 3` -> deadline at bind_tick + 300).
    let start_loop = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("js")),
                ("entry", s("test.js")),
                ("timeout_s", Value::U64(3)),
            ],
        ),
        100,
    );
    assert_eq!(start_loop.status, Ok(()));
    let r_loop = spawn_and_bind(&mut engine, WORKER_A, "/work/tienda", 100);
    let deadline = 100 + 3 * RUN_TICKS_PER_SEC;

    let before = engine.handle_call(
        ADMIN,
        &call("run", "poll_kills", "service:run", &[]),
        deadline - 1,
    );
    assert_eq!(before.payload.get("count").and_then(Value::as_u64), Some(0));
    assert_eq!(before.audit_seq, 0, "empty poll_kills skips audit spam");

    let at_deadline = engine.handle_call(
        ADMIN,
        &call("run", "poll_kills", "service:run", &[]),
        deadline,
    );
    let Value::List(kills) = at_deadline.payload.get("kills").unwrap() else {
        panic!("expected kills list");
    };
    assert_eq!(kills.len(), 1);
    assert_eq!(kills[0].get("run_id").and_then(Value::as_u64), Some(r_loop));
    assert_eq!(
        kills[0].get("target_state").and_then(Value::as_str),
        Some("timed_out")
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "complete",
                    "service:run",
                    &[
                        ("run_id", Value::U64(r_loop)),
                        ("state", s("timed_out")),
                        ("exit_kind", Value::U64(1)),
                        ("exit_code", Value::U64(0)),
                        ("detail", s("timed_out")),
                    ],
                ),
                deadline + 1,
            )
            .status,
        Ok(())
    );

    // 2. Output cap at 256 KiB + flood kill after 64 overflow writes.
    let start_flood = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("js")),
                ("entry", s("test.js")),
            ],
        ),
        500,
    );
    assert_eq!(start_flood.status, Ok(()));
    let r_flood = spawn_and_bind(&mut engine, WORKER_B, "/work/tienda", 501);

    // Write 16 chunks of 16 KiB = exact 256 KiB cap.
    let chunk_16k = vec![b'X'; 16_384];
    for i in 0..16u64 {
        let resp = engine.handle_call(
            WORKER_B,
            &call(
                "run",
                "append_output",
                "service:run",
                &[("data", Value::Bytes(chunk_16k.clone()))],
            ),
            502 + i,
        );
        assert_eq!(resp.status, Ok(()));
    }

    // Overflow writes return Full and trigger kill at MAX_FLOOD_WRITES_AFTER_CAP.
    for i in 1..=MAX_FLOOD_WRITES_AFTER_CAP {
        let resp = engine.handle_call(
            WORKER_B,
            &call(
                "run",
                "append_output",
                "service:run",
                &[("data", Value::Bytes(b"spam".to_vec()))],
            ),
            520 + u64::from(i),
        );
        assert_eq!(resp.status, Err(RBusError::Full));
        assert!(resp.audit_seq > 0, "Full failure must be audited");
    }

    let flood_kills =
        engine.handle_call(ADMIN, &call("run", "poll_kills", "service:run", &[]), 600);
    let Value::List(fk) = flood_kills.payload.get("kills").unwrap() else {
        panic!("expected kills");
    };
    assert_eq!(fk.len(), 1);
    assert_eq!(fk[0].get("run_id").and_then(Value::as_u64), Some(r_flood));
    assert_eq!(
        fk[0].get("reason").and_then(Value::as_str),
        Some("output_flood")
    );
    assert_eq!(
        fk[0].get("target_state").and_then(Value::as_str),
        Some("killed")
    );

    let snap = engine.handle_call(
        AGENT,
        &call(
            "run",
            "wait",
            "service:run",
            &[("run_id", Value::U64(r_flood))],
        ),
        601,
    );
    assert_eq!(
        snap.payload.get("output_bytes").and_then(Value::as_u64),
        Some(MAX_RUN_OUTPUT_BYTES as u64)
    );
    assert_eq!(
        snap.payload.get("truncated").and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn isolated_worker_cannot_escape_to_net_ui_vault_other_folders_or_other_services() {
    let mut engine = run_engine();
    let _sid = open_agent_session(&mut engine, AGENT.subject.pid, 50_000, 10);
    let (mid, _) = open_mission(&mut engine, AGENT, "sandbox", "/work/tienda", 12);

    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "run",
                    "start",
                    "service:run",
                    &[
                        ("mission_id", Value::U64(mid)),
                        ("kind", s("js")),
                        ("entry", s("test.js")),
                    ],
                ),
                20,
            )
            .status,
        Ok(())
    );
    let _rid = spawn_and_bind(&mut engine, WORKER_A, "/work/tienda", 21);

    // Network denied.
    let net_try = engine.handle_call(
        WORKER_A,
        &call(
            "net",
            "https_get",
            "service:net",
            &[
                ("host", s("example.com")),
                ("port", Value::U64(443)),
                ("path", s("/")),
            ],
        ),
        30,
    );
    assert_eq!(net_try.status, Err(RBusError::Denied));
    assert_eq!(detail(&net_try), Some("run_worker_sandbox_denied"));

    // UI denied.
    let ui_try = engine.handle_call(
        WORKER_A,
        &call(
            "ui",
            "open",
            "service:ui",
            &[
                ("title", s("pop")),
                ("x", Value::U64(0)),
                ("y", Value::U64(0)),
                ("w", Value::U64(100)),
                ("h", Value::U64(100)),
            ],
        ),
        31,
    );
    assert_eq!(ui_try.status, Err(RBusError::Denied));

    // /vault read and vault_status denied.
    assert_eq!(
        engine
            .handle_call(WORKER_A, &vfs_read_req("/vault/key.txt"), 32)
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(WORKER_A, &call("vfs", "vault_status", "/vault", &[]), 33)
            .status,
        Err(RBusError::Denied)
    );

    // Write outside mission folder (/work/other, /etc/passwd, traversal) denied!
    assert_eq!(
        engine
            .handle_call(
                WORKER_A,
                &vfs_write_req("/work/other/keep.txt", "pwned", None, None),
                34,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(WORKER_A, &vfs_read_req("/etc/passwd"), 35)
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                WORKER_A,
                &vfs_write_req("/work/tienda/../other/keep.txt", "pwned", None, None),
                36,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .fs()
            .files
            .get("/work/other/keep.txt")
            .map(Vec::as_slice),
        Some(b"live-other-v1\n".as_slice())
    );

    // Workspace-scoped services that would otherwise touch live trees (snap/index/tar/workflow) are ALSO blocked!
    assert_eq!(
        engine
            .handle_call(
                WORKER_A,
                &call(
                    "snap",
                    "list",
                    "/work/tienda",
                    &[("path", s("/work/tienda"))]
                ),
                37
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                WORKER_A,
                &call(
                    "index",
                    "search",
                    "/work/tienda",
                    &[("path", s("/work/tienda")), ("query", s("price"))]
                ),
                38
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                WORKER_A,
                &call(
                    "vfs",
                    "tar_create",
                    "/work/tienda/out.tar",
                    &[
                        ("path", s("/work/tienda/out.tar")),
                        ("source", s("/work/tienda"))
                    ],
                ),
                39,
            )
            .status,
        Err(RBusError::Denied)
    );
}

#[test]
fn cancel_mid_run_and_staged_stop_waits_for_run_completion() {
    let mut engine = run_engine();
    let sid = open_agent_session(&mut engine, AGENT.subject.pid, 50_000, 10);
    let (mid, _) = open_mission(&mut engine, AGENT, "stoppable", "/work/tienda", 12);

    // Start run #1 and cancel it mid-run.
    let s1 = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("js")),
                ("entry", s("test.js")),
            ],
        ),
        20,
    );
    let r1 = spawn_and_bind(&mut engine, WORKER_A, "/work/tienda", 21);
    assert_eq!(s1.payload.get("run_id").and_then(Value::as_u64), Some(r1));

    let cancelled = engine.handle_call(
        AGENT,
        &call(
            "run",
            "cancel",
            "service:run",
            &[("run_id", Value::U64(r1))],
        ),
        25,
    );
    assert_eq!(cancelled.status, Ok(()));
    assert_eq!(
        cancelled
            .payload
            .get("kill_requested")
            .and_then(Value::as_bool),
        Some(true)
    );
    let kills = engine.handle_call(ADMIN, &call("run", "poll_kills", "service:run", &[]), 26);
    let Value::List(k_items) = kills.payload.get("kills").unwrap() else {
        panic!("expected kills");
    };
    assert_eq!(k_items.len(), 1);
    assert_eq!(k_items[0].get("run_id").and_then(Value::as_u64), Some(r1));
    assert_eq!(
        k_items[0].get("target_state").and_then(Value::as_str),
        Some("cancelled")
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "complete",
                    "service:run",
                    &[("run_id", Value::U64(r1)), ("state", s("cancelled"))],
                ),
                27,
            )
            .status,
        Ok(())
    );

    // Now start run #2 (Running) AND run #3 (Queued), then initiate `agent.session_stop`!
    let _ = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("js")),
                ("entry", s("test.js")),
            ],
        ),
        30,
    );
    let r2 = spawn_and_bind(&mut engine, WORKER_B, "/work/tienda", 31);
    let r3 = engine
        .handle_call(
            AGENT,
            &call(
                "run",
                "start",
                "service:run",
                &[
                    ("mission_id", Value::U64(mid)),
                    ("kind", s("wasm")),
                    ("entry", s("check.wasm")),
                ],
            ),
            32,
        )
        .payload
        .get("run_id")
        .and_then(Value::as_u64)
        .unwrap();

    // `agent.session_stop`: cancels queued r3 immediately, flags running r2 for kill,
    // revokes grants & suspends mission, and MUST remain `stopping` until r2 completes!
    let stop_resp = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_stop",
            "service:agent",
            &[("session_id", Value::U64(sid))],
        ),
        40,
    );
    assert_eq!(stop_resp.status, Ok(()));
    assert_eq!(
        stop_resp.payload.get("state").and_then(Value::as_str),
        Some("stopping")
    );
    assert_eq!(
        stop_resp.payload.get("stage").and_then(Value::as_str),
        Some("terminating_runs")
    );
    assert_eq!(
        stop_resp.payload.get("pending_run_ids"),
        Some(&Value::List(vec![Value::U64(r2)]))
    );
    assert_eq!(engine.runs.get(r3).unwrap().state.as_str(), "cancelled");

    // Supervisor drains `run.poll_kills` and receives r2 (`session_stopped`).
    let stop_kills = engine.handle_call(ADMIN, &call("run", "poll_kills", "service:run", &[]), 41);
    let Value::List(sk) = stop_kills.payload.get("kills").unwrap() else {
        panic!("expected kills");
    };
    assert_eq!(sk.len(), 1);
    assert_eq!(sk[0].get("run_id").and_then(Value::as_u64), Some(r2));
    assert_eq!(
        sk[0].get("reason").and_then(Value::as_str),
        Some("session_stopped")
    );

    // Completing r2 automatically confirms `StagedStop::confirm_run_stopped` -> `stopped`!
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "complete",
                    "service:run",
                    &[
                        ("run_id", Value::U64(r2)),
                        ("state", s("killed")),
                        ("detail", s("session_stopped")),
                    ],
                ),
                45,
            )
            .status,
        Ok(())
    );
    let info = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_info",
            "service:agent",
            &[("session_id", Value::U64(sid))],
        ),
        46,
    );
    assert_eq!(
        info.payload.get("state").and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        info.payload
            .get("stop")
            .and_then(|v| v.get("stage"))
            .and_then(Value::as_str),
        Some("stopped")
    );
    assert_eq!(
        info.payload
            .get("stop")
            .and_then(|v| v.get("confirmed_tick"))
            .and_then(Value::as_u64),
        Some(45)
    );
}

#[test]
fn cross_session_isolation_non_bound_append_denied_and_concurrency_limits() {
    let mut engine = run_engine();
    let sid1 = open_agent_session(&mut engine, AGENT.subject.pid, 50_000, 10);
    let (mid1, _) = open_mission(&mut engine, AGENT, "m1", "/work/tienda", 12);

    let r1 = engine
        .handle_call(
            AGENT,
            &call(
                "run",
                "start",
                "service:run",
                &[
                    ("mission_id", Value::U64(mid1)),
                    ("kind", s("js")),
                    ("entry", s("test.js")),
                ],
            ),
            15,
        )
        .payload
        .get("run_id")
        .and_then(Value::as_u64)
        .unwrap();
    let _ = spawn_and_bind(&mut engine, WORKER_A, "/work/tienda", 16);

    // Non-bound PID (even with service:run WRITE grant) AND ADMIN cannot call `run.append_output`!
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: PEER_AGENT.subject,
                scope: ResourceScope::Service(String::from("run")),
                actions: ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            17,
        )
        .unwrap();
    let peer_append = engine.handle_call(
        PEER_AGENT,
        &call(
            "run",
            "append_output",
            "service:run",
            &[("data", s("spoof"))],
        ),
        17,
    );
    assert_eq!(peer_append.status, Err(RBusError::Denied));
    assert!(peer_append.audit_seq > 0);
    let admin_append = engine.handle_call(
        ADMIN,
        &call(
            "run",
            "append_output",
            "service:run",
            &[("data", s("spoof"))],
        ),
        18,
    );
    assert_eq!(admin_append.status, Err(RBusError::Denied));

    // Peer agent cannot inspect, wait, output, cancel, or list AGENT's run, nor start on AGENT's mission.
    assert_eq!(
        engine
            .handle_call(
                PEER_AGENT,
                &call("run", "wait", "service:run", &[("run_id", Value::U64(r1))]),
                19
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                PEER_AGENT,
                &call(
                    "run",
                    "output",
                    "service:run",
                    &[("run_id", Value::U64(r1))]
                ),
                20
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                PEER_AGENT,
                &call(
                    "run",
                    "cancel",
                    "service:run",
                    &[("run_id", Value::U64(r1))]
                ),
                21
            )
            .status,
        Err(RBusError::Denied)
    );
    let peer_list = engine.handle_call(PEER_AGENT, &call("run", "list", "service:run", &[]), 22);
    assert_eq!(
        peer_list.payload.get("count").and_then(Value::as_u64),
        Some(0)
    );

    // Non-admin cannot invoke supervisor actions.
    for action in ["poll_spawn", "poll_kills"] {
        assert_eq!(
            engine
                .handle_call(PEER_AGENT, &call("run", action, "service:run", &[]), 23)
                .status,
            Err(RBusError::Denied)
        );
    }

    // Per-mission cap (2) and global cap (4).
    let r2 = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid1)),
                ("kind", s("js")),
                ("entry", s("test.js")),
            ],
        ),
        25,
    );
    assert_eq!(r2.status, Ok(()));
    let r3_over_mission = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid1)),
                ("kind", s("js")),
                ("entry", s("test.js")),
            ],
        ),
        26,
    );
    assert_eq!(r3_over_mission.status, Err(RBusError::Full));
    assert_eq!(detail(&r3_over_mission), Some("too_many_mission_runs"));

    let (mid2, _) = open_mission(&mut engine, ADMIN, "m2", "/work/other", 27);
    let (mid3, _) = open_mission(&mut engine, ADMIN, "m3", "/work/other", 28);
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "start",
                    "service:run",
                    &[
                        ("mission_id", Value::U64(mid2)),
                        ("kind", s("js")),
                        ("entry", s("keep.txt")),
                    ],
                ),
                29,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "start",
                    "service:run",
                    &[
                        ("mission_id", Value::U64(mid2)),
                        ("kind", s("js")),
                        ("entry", s("keep.txt")),
                    ],
                ),
                30,
            )
            .status,
        Ok(())
    );
    let over_global = engine.handle_call(
        ADMIN,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid3)),
                ("kind", s("js")),
                ("entry", s("keep.txt")),
            ],
        ),
        31,
    );
    assert_eq!(over_global.status, Err(RBusError::Full));
    assert_eq!(detail(&over_global), Some("too_many_global_runs"));

    // Stop session 1, complete r1, then open session 2 on the SAME PID -> cannot see session 1's r1!
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "agent",
                    "session_stop",
                    "service:agent",
                    &[("session_id", Value::U64(sid1))]
                ),
                40,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "complete",
                    "service:run",
                    &[("run_id", Value::U64(r1)), ("state", s("killed"))]
                ),
                41,
            )
            .status,
        Ok(())
    );
    let _sid2 = open_agent_session(&mut engine, AGENT.subject.pid, 50_000, 50);
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call("run", "wait", "service:run", &[("run_id", Value::U64(r1))]),
                51
            )
            .status,
        Err(RBusError::Denied)
    );
    let s2_list = engine.handle_call(AGENT, &call("run", "list", "service:run", &[]), 52);
    assert_eq!(
        s2_list.payload.get("count").and_then(Value::as_u64),
        Some(0)
    );
}

#[test]
fn native_elf_run_requires_exact_human_confirmation_and_rejects_spoofed_confirmed_flag() {
    let mut engine = run_engine();
    let _sid = open_agent_session(&mut engine, AGENT.subject.pid, 50_000, 10);
    let (mid, _) = open_mission(&mut engine, AGENT, "native-check", "/work/tienda", 12);

    // Even with `ConfirmationPolicy::None` on `service:run` AND a spoofed `confirmed = true`,
    // native `elf` execution MUST queue an exact PR 8 confirmation ticket!
    let mut elf_req = call(
        "run",
        "start",
        "service:run",
        &[
            ("mission_id", Value::U64(mid)),
            ("kind", s("elf")),
            ("entry", s("/apps/tool.elf")),
            ("args", Value::List(vec![s("--check")])),
            ("reason", s("run native diagnostic tool")),
        ],
    );
    elf_req.confirmed = true;

    let pending = engine.handle_call(AGENT, &elf_req, 20);
    assert_eq!(pending.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pending);

    // Human inspects the approval ticket and verifies preview + short code.
    let shown = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(aid))],
        ),
        21,
    );
    assert_eq!(shown.status, Ok(()));
    let preview = shown
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    assert!(preview.contains("run.start kind=elf"), "preview={preview}");
    assert!(preview.contains("/apps/tool.elf"), "preview={preview}");
    let short_code = String::from(
        shown
            .payload
            .get("short_code")
            .and_then(Value::as_str)
            .unwrap(),
    );

    // Approve with `execute = true` -> executes exact stored `run.start` ONCE and returns `run_id`!
    let approved = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(aid)),
                ("code", Value::Str(short_code)),
                ("execute", Value::Bool(true)),
            ],
        ),
        22,
    );
    assert_eq!(approved.status, Ok(()), "approve failed: {approved:?}");
    let run_id = approved
        .payload
        .get("result")
        .and_then(|r| r.get("run_id"))
        .and_then(Value::as_u64)
        .unwrap();
    assert!(run_id > 0);

    // Replaying the same `elf` request requires a fresh confirmation (single-shot consumed).
    let replay = engine.handle_call(AGENT, &elf_req, 25);
    assert_eq!(replay.status, Err(RBusError::ConfirmationRequired));

    // Admin can start a native `elf` directly without confirmation.
    let admin_elf = engine.handle_call(
        ADMIN,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("elf")),
                ("entry", s("/apps/tool.elf")),
            ],
        ),
        26,
    );
    assert_eq!(admin_elf.status, Ok(()));
}

#[test]
fn entry_traversal_outside_scope_and_expiry_disconnect_kill_active_runs() {
    let mut engine = run_engine();
    let _sid = open_agent_session(&mut engine, AGENT.subject.pid, 500, 100);
    let (mid, _) = open_mission(&mut engine, AGENT, "exp-test", "/work/tienda", 102);

    // Reject traversal and out-of-scope JS/WASM entry paths.
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "run",
                    "start",
                    "service:run",
                    &[
                        ("mission_id", Value::U64(mid)),
                        ("kind", s("js")),
                        ("entry", s("../other/keep.txt")),
                    ],
                ),
                105,
            )
            .status,
        Err(RBusError::Invalid)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "run",
                    "start",
                    "service:run",
                    &[
                        ("mission_id", Value::U64(mid)),
                        ("kind", s("wasm")),
                        ("entry", s("/work/other/keep.txt")),
                    ],
                ),
                106,
            )
            .status,
        Err(RBusError::Denied)
    );

    // Start a run and expire the session at tick = 600 -> broker queues kill directive!
    let _ = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("js")),
                ("entry", s("test.js")),
            ],
        ),
        110,
    );
    let r_exp = spawn_and_bind(&mut engine, WORKER_A, "/work/tienda", 111);

    let kills = engine.handle_call(ADMIN, &call("run", "poll_kills", "service:run", &[]), 600);
    let Value::List(k_exp) = kills.payload.get("kills").unwrap() else {
        panic!("expected kills");
    };
    assert_eq!(k_exp.len(), 1);
    assert_eq!(k_exp[0].get("run_id").and_then(Value::as_u64), Some(r_exp));
    assert_eq!(
        k_exp[0].get("reason").and_then(Value::as_str),
        Some("session_stopped")
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "run",
                    "complete",
                    "service:run",
                    &[("run_id", Value::U64(r_exp)), ("state", s("killed"))]
                ),
                601,
            )
            .status,
        Ok(())
    );

    // Open a new session, start a run, then disconnect client -> broker queues kill directive!
    let _sid2 = open_agent_session(&mut engine, AGENT.subject.pid, 5_000, 700);
    let (mid2, _) = open_mission(&mut engine, AGENT, "disc-test", "/work/tienda", 701);
    let _ = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid2)),
                ("kind", s("js")),
                ("entry", s("test.js")),
            ],
        ),
        702,
    );
    let r_disc = spawn_and_bind(&mut engine, WORKER_B, "/work/tienda", 703);

    engine.client_disconnected(AGENT.subject);
    let disc_kills = engine.handle_call(ADMIN, &call("run", "poll_kills", "service:run", &[]), 705);
    let Value::List(k_disc) = disc_kills.payload.get("kills").unwrap() else {
        panic!("expected kills");
    };
    assert_eq!(k_disc.len(), 1);
    assert_eq!(
        k_disc[0].get("run_id").and_then(Value::as_u64),
        Some(r_disc)
    );
}
