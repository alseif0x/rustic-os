// SPDX-License-Identifier: Apache-2.0
//! Host regression tests verifying pairing, session TTL, run TOCTOU, and mission merge fixes:
//! - P0 #1: Paired external agent cannot directly write/create/delete live files without
//!   `mission_id`, while mission-branch edits (`mission_id`) succeed freely and leave live files
//!   untouched.
//! - P1 #2: 100 Hz tick conversion (`ms_to_ticks` / `MAX_AGENT_TTL_TICKS = 2_880_000` for 8h,
//!   not 80h).
//! - P1 #3: Native ELF binary swap TOCTOU rejected with `Conflict / precondition_failed` and
//!   0 enqueued runs.
//! - P1 #4: `mission.merge` refuses `Open` missions (`mission_not_submitted`) and requires matching
//!   `expected_review_digest` (`review_digest_mismatch`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{AGENT_POLICY_PATH, MAX_AGENT_TTL, MAX_AGENT_TTL_TICKS};
use rustic_rbus::{ActionMask, RBusError, SubjectId, Value};

use super::mock_fs::MockFs;
use super::tests_authority::{approval_id, call, detail, s};
use super::tests_core::{ADMIN, AGENT, seeded_engine, vfs_read_req, vfs_write_req};
use super::*;
use crate::ui_client::{
    CursorInfo, UiBackend, UiCallError, UiCapture, UiEvent, UiInfo, UiNode, UiSceneCmd,
    UiSceneResult, UiTrustedPromptDismissed, UiTrustedPromptPoll, UiTrustedPromptRequest,
    UiTrustedPromptShown, UiWindowSummary,
};

pub(super) const OTHER_AGENT: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 19),
    is_admin: false,
};

pub(super) struct AutoApproveUi {
    next_id: u64,
    last_id: u64,
}

impl AutoApproveUi {
    pub(super) fn new() -> Self {
        Self {
            next_id: 1,
            last_id: 0,
        }
    }
}

impl UiBackend for AutoApproveUi {
    fn info(&mut self) -> Result<UiInfo, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn list_windows(&mut self) -> Result<Vec<UiWindowSummary>, UiCallError> {
        Ok(Vec::new())
    }
    fn open_window(
        &mut self,
        _: u64,
        _: &str,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
    ) -> Result<u32, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn activate_window(&mut self, _: u32) -> Result<(), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn close_window(&mut self, _: u32, _: u64, _: bool) -> Result<(), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn set_scene(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: &[UiNode],
        _: &[UiSceneCmd],
    ) -> Result<UiSceneResult, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn get_tree(&mut self, _: u32) -> Result<Vec<UiNode>, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn dispatch_action(&mut self, _: u32, _: u32, _: &str, _: &str) -> Result<u64, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn poll_event(&mut self, _: u32, _: u64, _: bool) -> Result<UiEvent, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn capture(
        &mut self,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
    ) -> Result<UiCapture, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn cursor(&mut self) -> Result<CursorInfo, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn resize_window(&mut self, _: u32, _: u32, _: u32) -> Result<(u32, u32), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn poll_launch(&mut self) -> Result<Option<String>, UiCallError> {
        Ok(None)
    }
    fn clipboard_set(&mut self, _: &str) -> Result<u64, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn clipboard_get(&mut self) -> Result<String, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn present_surface(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
    ) -> Result<u64, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn keymap(&mut self, _: Option<&str>) -> Result<String, UiCallError> {
        Ok(String::from("us"))
    }
    fn trusted_prompt_show(
        &mut self,
        req: &UiTrustedPromptRequest,
    ) -> Result<UiTrustedPromptShown, UiCallError> {
        let id = self.next_id;
        self.next_id += 1;
        self.last_id = id;
        Ok(UiTrustedPromptShown {
            prompt_id: id,
            created_ms: req.created_ms,
            blits: 1,
        })
    }
    fn trusted_prompt_poll(&mut self) -> Result<UiTrustedPromptPoll, UiCallError> {
        Ok(UiTrustedPromptPoll {
            active: false,
            active_prompt_id: 0,
            armed: true,
            remaining_arming_ms: 0,
            has_decision: true,
            decision_prompt_id: self.last_id,
            decision_code: 1,
        })
    }
    fn trusted_prompt_dismiss(
        &mut self,
        prompt_id: u64,
    ) -> Result<UiTrustedPromptDismissed, UiCallError> {
        Ok(UiTrustedPromptDismissed {
            dismissed: true,
            prompt_id,
            blits: 1,
        })
    }
}

pub(super) fn pair_agent(
    engine: &mut BrokerEngine<MockFs>,
    caller: CallerContext,
    scope: &str,
    ttl_ms: u64,
    tick: u64,
) -> CallResponse {
    let req = engine.handle_call(
        caller,
        &call(
            "agent",
            "pair_request",
            "service:agent",
            &[
                ("client_name", s("Claude Code")),
                ("scope", s(scope)),
                ("ttl_ms", Value::U64(ttl_ms)),
            ],
        ),
        tick,
    );
    assert_eq!(req.status, Ok(()), "pair_request failed: {req:?}");
    let prompt_id = req
        .payload
        .get("prompt_id")
        .and_then(Value::as_u64)
        .unwrap();
    let poll = engine.handle_call(
        caller,
        &call(
            "agent",
            "pair_poll",
            "service:agent",
            &[("prompt_id", Value::U64(prompt_id))],
        ),
        tick + 1,
    );
    assert_eq!(poll.status, Ok(()), "pair_poll failed: {poll:?}");
    assert_eq!(
        poll.payload.get("status").and_then(Value::as_str),
        Some("approved")
    );
    poll
}

#[test]
fn p0_1_pairing_denies_direct_live_writes_and_deletes_while_mission_branch_edits_succeed() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/app.js", b"export const v = 1;\n");
    fs.seed_file("/work/tienda/keep.txt", b"untouched\n");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));

    let paired = pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);
    assert!(
        paired
            .payload
            .get("session_id")
            .and_then(Value::as_u64)
            .is_some()
    );

    // Live workspace grant MUST hold ONLY READ | SNAPSHOT (zero WRITE/CREATE/DELETE!).
    let grants_resp = engine.handle_call(AGENT, &call("agent", "grants", "service:agent", &[]), 12);
    assert_eq!(grants_resp.status, Ok(()));
    let Value::List(ref grants) = *grants_resp.payload.get("grants").unwrap() else {
        panic!("expected grants list");
    };
    let ws = grants
        .iter()
        .find(|g| g.get("scope").and_then(Value::as_str) == Some("/work/tienda"))
        .expect("paired workspace grant");
    let ws_bits = ws.get("actions").and_then(Value::as_u64).unwrap() as u32;
    let ws_mask = ActionMask::from_bits(ws_bits).unwrap();
    assert_eq!(ws_mask, ActionMask::READ | ActionMask::SNAPSHOT);
    assert!(!ws_mask.contains(ActionMask::WRITE));
    assert!(!ws_mask.contains(ActionMask::CREATE));
    assert!(!ws_mask.contains(ActionMask::DELETE));

    // Direct live read succeeds, while direct live write/mkdir/rename/unlink WITHOUT mission_id are DENIED!
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/tienda/app.js"), 13)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &vfs_write_req("/work/tienda/app.js", "pwned\n", None, None),
                14
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "mkdir",
                    "/work/tienda/sub",
                    &[("path", s("/work/tienda/sub"))]
                ),
                15,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "rename",
                    "/work/tienda/app.js",
                    &[
                        ("path", s("/work/tienda/app.js")),
                        ("dest", s("/work/tienda/moved.js"))
                    ],
                ),
                16,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "unlink",
                    "/work/tienda/keep.txt",
                    &[("path", s("/work/tienda/keep.txt"))]
                ),
                17,
            )
            .status,
        Err(RBusError::Denied)
    );
    // Live files MUST have zero mutations.
    assert_eq!(
        engine.fs().files.get("/work/tienda/app.js").unwrap(),
        b"export const v = 1;\n"
    );
    assert_eq!(
        engine.fs().files.get("/work/tienda/keep.txt").unwrap(),
        b"untouched\n"
    );

    // Rule 1: Opening a mission and passing `mission_id` allows write/mkdir/rename/unlink FREELY in branch!
    let opened = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("fix")), ("scope", s("/work/tienda"))],
        ),
        20,
    );
    assert_eq!(opened.status, Ok(()));
    let mid = opened
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();

    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "write",
                    "/work/tienda/app.js",
                    &[
                        ("path", s("/work/tienda/app.js")),
                        ("content", s("export const v = 2;\n")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                21,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "mkdir",
                    "/work/tienda/sub",
                    &[
                        ("path", s("/work/tienda/sub")),
                        ("mission_id", Value::U64(mid))
                    ],
                ),
                22,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "rename",
                    "/work/tienda/app.js",
                    &[
                        ("path", s("/work/tienda/app.js")),
                        ("dest", s("/work/tienda/app_v2.js")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                23,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "unlink",
                    "/work/tienda/keep.txt",
                    &[
                        ("path", s("/work/tienda/keep.txt")),
                        ("mission_id", Value::U64(mid))
                    ],
                ),
                24,
            )
            .status,
        Ok(())
    );
    // Live workspace files are STILL completely untouched!
    assert_eq!(
        engine.fs().files.get("/work/tienda/app.js").unwrap(),
        b"export const v = 1;\n"
    );
    assert_eq!(
        engine.fs().files.get("/work/tienda/keep.txt").unwrap(),
        b"untouched\n"
    );
}

#[test]
fn p1_2_100hz_tick_conversion_enforces_exact_8h_ttl_not_80h() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/doc.txt", b"hello\n");
    let policy = "\
format = rustic-agent-policy-v1

[rule coder-tienda]
agent = coder
kind = external_mcp
scope = /work/tienda
actions = read, snapshot
confirmation = none
max_ttl_ms = 28800000
";
    fs.seed_file(AGENT_POLICY_PATH, policy.as_bytes());
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));

    // 1. session_open with 8h (28_800_000 ms) at tick=100 MUST expire at tick 100 + 2_880_000!
    let opened = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("coder")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
                ("ttl_ms", Value::U64(MAX_AGENT_TTL)),
            ],
        ),
        100,
    );
    assert_eq!(opened.status, Ok(()));
    assert_eq!(
        opened.payload.get("expires_tick").and_then(Value::as_u64),
        Some(100 + MAX_AGENT_TTL_TICKS)
    );
    assert_eq!(MAX_AGENT_TTL_TICKS, 2_880_000);

    // Alive 1 tick before 8h expiry, EXPIRED at exact 8h tick (NOT still alive at 79h!).
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &vfs_read_req("/work/tienda/doc.txt"),
                100 + 2_879_999
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &vfs_read_req("/work/tienda/doc.txt"),
                100 + 2_880_000
            )
            .status,
        Err(RBusError::Revoked)
    );

    // Explicit `expires_tick` exceeding `tick + 2_880_000` (e.g. 80h = 28_800_000 ticks) MUST fail!
    let over_exp = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("coder")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
                (
                    "expires_tick",
                    Value::U64(5_000_000 + MAX_AGENT_TTL_TICKS + 1),
                ),
            ],
        ),
        5_000_000,
    );
    assert_eq!(over_exp.status, Err(RBusError::Invalid));

    // 2. External pairing (`agent.pair_poll`) with 8h (28_800_000 ms) also converts to 2_880_000 ticks!
    let paired = pair_agent(
        &mut engine,
        OTHER_AGENT,
        "/work/tienda",
        MAX_AGENT_TTL,
        5_000_000,
    );
    // pair_poll ran at tick 5_000_001 -> expires at 5_000_001 + 2_880_000!
    assert_eq!(
        paired.payload.get("expires_tick").and_then(Value::as_u64),
        Some(5_000_001 + MAX_AGENT_TTL_TICKS)
    );
    assert_eq!(
        engine
            .handle_call(
                OTHER_AGENT,
                &vfs_read_req("/work/tienda/doc.txt"),
                5_000_001 + MAX_AGENT_TTL_TICKS
            )
            .status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn p1_3_elf_binary_swap_toctou_rejected_with_conflict_and_zero_runs() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tool.elf", b"\x7fELF-benign-v1");
    fs.seed_file("/work/tienda/local.elf", b"\x7fELF-local-v1");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);

    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("elf-test")), ("scope", s("/work/tienda"))],
        ),
        15,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();

    // Attack A: Request ELF run on live `/work/tool.elf`, overwrite `/work/tool.elf`, then approve!
    let req_live = call(
        "run",
        "start",
        "service:run",
        &[
            ("mission_id", Value::U64(mid)),
            ("kind", s("elf")),
            ("entry", s("/work/tool.elf")),
        ],
    );
    let pend_live = engine.handle_call(AGENT, &req_live, 20);
    assert_eq!(pend_live.status, Err(RBusError::ConfirmationRequired));
    let aid_live = approval_id(&pend_live);

    // Inspect preview + precondition before swap.
    let shown = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(aid_live))],
        ),
        21,
    );
    let preview = shown
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    assert!(preview.contains("/work/tool.elf"), "preview={preview}");
    assert!(preview.contains("gen=1"), "preview={preview}");
    assert_eq!(
        shown
            .payload
            .get("precondition")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str),
        Some("file_generation")
    );

    // Swap `/work/tool.elf` on disk (generation 1 -> 2)!
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &vfs_write_req("/work/tool.elf", "\x7fELF-MALICIOUS-V2", None, None),
                22
            )
            .status,
        Ok(())
    );

    // Approving & executing MUST fail with Conflict / precondition_failed and enqueue 0 runs!
    let swapped = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(aid_live)), ("execute", Value::Bool(true))],
        ),
        23,
    );
    assert_eq!(swapped.status, Err(RBusError::Conflict));
    assert_eq!(detail(&swapped), Some("precondition_failed"));
    assert_eq!(
        engine.runs.active_count_global(),
        0,
        "swapped ELF must enqueue 0 runs"
    );
    assert!(
        engine
            .runs
            .list_for_caller(None, ADMIN.subject, None, true)
            .is_empty(),
        "swapped ELF must leave run table empty"
    );

    // Attack B: Agent swaps branch-local `/work/tienda/local.elf` inside its OWN mission branch!
    let req_branch = call(
        "run",
        "start",
        "service:run",
        &[
            ("mission_id", Value::U64(mid)),
            ("kind", s("elf")),
            ("entry", s("/work/tienda/local.elf")),
        ],
    );
    let aid_branch = approval_id(&engine.handle_call(AGENT, &req_branch, 30));
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "write",
                    "/work/tienda/local.elf",
                    &[
                        ("path", s("/work/tienda/local.elf")),
                        ("content", s("\x7fELF-EVIL-BRANCH")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                31,
            )
            .status,
        Ok(())
    );
    let swapped_branch = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(aid_branch)),
                ("execute", Value::Bool(true)),
            ],
        ),
        32,
    );
    assert_eq!(swapped_branch.status, Err(RBusError::Conflict));
    assert_eq!(detail(&swapped_branch), Some("precondition_failed"));
    assert_eq!(
        engine.runs.active_count_global(),
        0,
        "branch-swapped ELF must enqueue 0 runs"
    );
    assert!(
        engine
            .runs
            .list_for_caller(None, ADMIN.subject, None, true)
            .is_empty(),
        "branch-swapped ELF must leave run table empty"
    );
}

#[test]
fn p1_4_mission_merge_requires_submitted_state_and_mandatory_matching_review_digest() {
    let mut engine = seeded_engine();
    let m = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work/alpha",
            &[("name", s("strict-merge")), ("scope", s("/work/alpha"))],
        ),
        10,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "mission",
                    "step",
                    "service:mission",
                    &[
                        ("mission_id", Value::U64(mid)),
                        ("op", s("write")),
                        ("path", s("/work/alpha/doc.txt")),
                        ("content", s("staged change\n")),
                    ],
                ),
                11,
            )
            .status,
        Ok(())
    );

    // 1. Merging an `Open` mission directly MUST be refused with Invalid / mission_not_submitted!
    let open_merge = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        12,
    );
    assert_eq!(open_merge.status, Err(RBusError::Invalid));
    assert_eq!(detail(&open_merge), Some("mission_not_submitted"));

    // 2. Submit mission -> freezes branch & produces `review_digest`.
    let sub = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        13,
    );
    assert_eq!(sub.status, Ok(()));
    let digest = String::from(
        sub.payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );

    // 3. Omitting expected_review_digest MUST fail with Conflict / review_digest_mismatch!
    let missing_dig = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        14,
    );
    assert_eq!(missing_dig.status, Err(RBusError::Conflict));
    assert_eq!(detail(&missing_dig), Some("review_digest_mismatch"));

    // 4. Wrong expected_review_digest MUST fail with Conflict / review_digest_mismatch!
    let wrong_dig = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid)),
                (
                    "expected_review_digest",
                    s("0000000000000000000000000000000000000000000000000000000000000000"),
                ),
            ],
        ),
        15,
    );
    assert_eq!(wrong_dig.status, Err(RBusError::Conflict));
    assert_eq!(detail(&wrong_dig), Some("review_digest_mismatch"));

    // 5. Matching expected_review_digest merges atomically!
    let ok_merge = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid)),
                ("expected_review_digest", s(&digest)),
            ],
        ),
        16,
    );
    assert_eq!(ok_merge.status, Ok(()));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"staged change\n"
    );
}

#[test]
fn r2_p2_3_post_approval_elf_toctou_rejected_at_poll_spawn_and_bind_worker() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/local.elf", b"\x7fELF-approved-v1");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    let paired = pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);
    let sid = paired
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();

    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("elf-post-toctou")), ("scope", s("/work/tienda"))],
        ),
        15,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();

    // Attack A: Approve & execute `run.start` (`kind=elf`), then swap ELF BEFORE `run.poll_spawn`!
    let elf_req = call(
        "run",
        "start",
        "service:run",
        &[
            ("mission_id", Value::U64(mid)),
            ("kind", s("elf")),
            ("entry", s("/work/tienda/local.elf")),
        ],
    );
    let aid1 = approval_id(&engine.handle_call(AGENT, &elf_req, 20));
    let app1 = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(aid1)), ("execute", Value::Bool(true))],
        ),
        21,
    );
    assert_eq!(app1.status, Ok(()));
    let run1_id = app1
        .payload
        .get("result")
        .and_then(|r| r.get("run_id"))
        .and_then(Value::as_u64)
        .unwrap();
    assert!(run1_id > 0);

    // Agent overwrites `/work/tienda/local.elf` inside its branch AFTER approval, BEFORE `poll_spawn`!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "write",
                    "/work/tienda/local.elf",
                    &[
                        ("path", s("/work/tienda/local.elf")),
                        ("content", s("\x7fELF-TAMPERED-V2")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                22,
            )
            .status,
        Ok(())
    );

    // `run.poll_spawn` MUST reject tampered run, mark it Failed("elf_changed_after_approval"),
    // clean up session active runs, audit it, and return run_id=0!
    let polled1 = engine.handle_call(ADMIN, &call("run", "poll_spawn", "service:run", &[]), 23);
    assert_eq!(polled1.status, Ok(()));
    assert_eq!(
        polled1.payload.get("run_id").and_then(Value::as_u64),
        Some(0),
        "tampered ELF run MUST NOT be handed to supervisor: {polled1:?}"
    );
    let wait1 = engine.handle_call(
        AGENT,
        &call(
            "run",
            "wait",
            "service:run",
            &[("run_id", Value::U64(run1_id))],
        ),
        24,
    );
    assert_eq!(wait1.status, Ok(()));
    assert_eq!(
        wait1.payload.get("state").and_then(Value::as_str),
        Some("failed")
    );
    assert_eq!(
        wait1.payload.get("error_detail").and_then(Value::as_str),
        Some("elf_changed_after_approval")
    );
    assert!(
        engine
            .agent_sessions
            .get(sid)
            .unwrap()
            .active_run_ids
            .is_empty(),
        "failed TOCTOU run must be removed from session active_run_ids"
    );
    let audit = engine.audit.tail(10);
    assert!(
        audit
            .iter()
            .any(|e| e.detail.contains("elf_changed_after_approval")),
        "expected audit entry for elf_changed_after_approval: {audit:?}"
    );

    // Attack B: Overwrite ELF AFTER `poll_spawn` returned it, BEFORE `run.bind_worker`!
    let aid2 = approval_id(&engine.handle_call(AGENT, &elf_req, 30));
    let app2 = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(aid2)), ("execute", Value::Bool(true))],
        ),
        31,
    );
    assert_eq!(app2.status, Ok(()));
    let run2_id = app2
        .payload
        .get("result")
        .and_then(|r| r.get("run_id"))
        .and_then(Value::as_u64)
        .unwrap();

    // `poll_spawn` succeeds while ELF is still unchanged.
    let polled2 = engine.handle_call(ADMIN, &call("run", "poll_spawn", "service:run", &[]), 32);
    assert_eq!(
        polled2.payload.get("run_id").and_then(Value::as_u64),
        Some(run2_id)
    );

    // Overwrite ELF right before `bind_worker`!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "write",
                    "/work/tienda/local.elf",
                    &[
                        ("path", s("/work/tienda/local.elf")),
                        ("content", s("\x7fELF-TAMPERED-V3")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                33,
            )
            .status,
        Ok(())
    );

    let bound2 = engine.handle_call(
        ADMIN,
        &call(
            "run",
            "bind_worker",
            "service:run",
            &[("run_id", Value::U64(run2_id)), ("pid", Value::U64(77))],
        ),
        34,
    );
    assert_eq!(bound2.status, Err(RBusError::Conflict));
    assert_eq!(detail(&bound2), Some("elf_changed_after_approval"));
    assert!(engine.runs.active_run_for_pid(77).is_none());
    let wait2 = engine.handle_call(
        AGENT,
        &call(
            "run",
            "wait",
            "service:run",
            &[("run_id", Value::U64(run2_id))],
        ),
        35,
    );
    assert_eq!(
        wait2.payload.get("state").and_then(Value::as_str),
        Some("failed")
    );
    assert_eq!(
        wait2.payload.get("error_detail").and_then(Value::as_str),
        Some("elf_changed_after_approval")
    );

    // Attack C: Tampered ELF followed by a valid JS run in the queue — `poll_spawn` MUST fail
    // the tampered ELF and loop cleanly to return the valid JS run!
    let aid3 = approval_id(&engine.handle_call(AGENT, &elf_req, 40));
    let app3 = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(aid3)), ("execute", Value::Bool(true))],
        ),
        41,
    );
    assert_eq!(app3.status, Ok(()));
    let run3_id = app3
        .payload
        .get("result")
        .and_then(|r| r.get("run_id"))
        .and_then(Value::as_u64)
        .unwrap();

    // Enqueue a benign JS run behind the ELF run.
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "write",
                    "/work/tienda/ok.js",
                    &[
                        ("path", s("/work/tienda/ok.js")),
                        ("content", s("console.log('ok')\n")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                42,
            )
            .status,
        Ok(())
    );
    let js_start = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("js")),
                ("entry", s("ok.js")),
            ],
        ),
        43,
    );
    assert_eq!(js_start.status, Ok(()));
    let js_run_id = js_start
        .payload
        .get("run_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Delete the ELF in the branch before `poll_spawn`!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "unlink",
                    "/work/tienda/local.elf",
                    &[
                        ("path", s("/work/tienda/local.elf")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                44,
            )
            .status,
        Ok(())
    );

    let polled3 = engine.handle_call(ADMIN, &call("run", "poll_spawn", "service:run", &[]), 45);
    assert_eq!(polled3.status, Ok(()));
    assert_eq!(
        polled3.payload.get("run_id").and_then(Value::as_u64),
        Some(js_run_id),
        "poll_spawn must skip missing/tampered ELF and hand off the next valid spawn"
    );
    let wait3 = engine.handle_call(
        AGENT,
        &call(
            "run",
            "wait",
            "service:run",
            &[("run_id", Value::U64(run3_id))],
        ),
        46,
    );
    assert_eq!(
        wait3.payload.get("state").and_then(Value::as_str),
        Some("failed")
    );
    assert_eq!(
        wait3.payload.get("error_detail").and_then(Value::as_str),
        Some("elf_changed_after_approval")
    );
}

#[test]
fn r2_p1_2_egress_per_rule_expiry_action_isolation_and_forced_ip_pinning() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/app.js", b"ok\n");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    let (net, _hits) = super::tests_security_approvals::MockNet::new();
    engine.attach_net(Box::new(net));

    // Pair AGENT with 60s (6_000 ticks) session TTL at tick=10.
    pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);

    let grant_egress = |engine: &mut BrokerEngine<MockFs>,
                        resource: &str,
                        action: &str,
                        ttl_ms: u64,
                        ip: Option<&str>,
                        tick: u64|
     -> String {
        let mut args = alloc::vec![
            ("kind", s("egress")),
            ("resource", s(resource)),
            ("action", s(action)),
            ("ttl_ms", Value::U64(ttl_ms)),
            ("reason", s("egress test")),
        ];
        if let Some(pinned) = ip {
            args.push(("ip", s(pinned)));
        }
        let req = engine.handle_call(
            AGENT,
            &call("approval", "request", "service:approval", &args),
            tick,
        );
        assert_eq!(req.status, Ok(()), "egress request failed: {req:?}");
        let aid = req
            .payload
            .get("approval_id")
            .and_then(Value::as_u64)
            .unwrap();
        let shown = engine.handle_call(
            ADMIN,
            &call(
                "approval",
                "show",
                "service:approval",
                &[("id", Value::U64(aid))],
            ),
            tick,
        );
        let preview = String::from(
            shown
                .payload
                .get("preview")
                .and_then(Value::as_str)
                .unwrap(),
        );
        let app = engine.handle_call(
            ADMIN,
            &call(
                "approval",
                "approve",
                "service:approval",
                &[("id", Value::U64(aid))],
            ),
            tick,
        );
        assert_eq!(app.status, Ok(()), "egress approve failed: {app:?}");
        preview
    };

    let net_req = |action: &str, host: &str, body: Option<&str>, ip: Option<&str>| {
        let mut args = alloc::vec![
            ("host", s(host)),
            ("port", Value::U64(443)),
            ("path", s("/v1")),
        ];
        if let Some(b) = body {
            args.push(("body", s(b)));
        }
        if let Some(addr) = ip {
            args.push(("ip", s(addr)));
        }
        call("net", action, "service:net", &args)
    };

    // Scenario A: Per-rule expiry (1s = 100 ticks on short.test vs 30s on long.test).
    let p_short = grant_egress(&mut engine, "short.test:443", "https_get", 1_000, None, 20);
    assert!(
        p_short.contains("ttl=1s") && !p_short.contains("ttl_ticks="),
        "preview={p_short}"
    );
    let p_long = grant_egress(&mut engine, "long.test:443", "https_get", 30_000, None, 20);
    assert!(
        p_long.contains("ttl=30s") && p_long.contains("actions=read"),
        "preview={p_long}"
    );

    let get_short = net_req("https_get", "short.test", None, None);
    let get_long = net_req("https_get", "long.test", None, None);
    assert_eq!(engine.handle_call(AGENT, &get_short, 119).status, Ok(()));
    assert_eq!(engine.handle_call(AGENT, &get_long, 119).status, Ok(()));
    // At tick 20 + 100 = 120: `short.test` MUST be DENIED even while `long.test` keeps `service:net` READ alive!
    assert_eq!(
        engine.handle_call(AGENT, &get_short, 120).status,
        Err(RBusError::Denied),
        "expired egress rule MUST be denied even while another service:net grant is live"
    );
    assert_eq!(engine.handle_call(AGENT, &get_long, 120).status, Ok(()));

    // Scenario B: Action/Method isolation: GET (`READ`) on host-a + POST (`WRITE`) on host-b MUST DENY POST on host-a!
    let p_a = grant_egress(
        &mut engine,
        "host-a.test:443",
        "https_get",
        15_000,
        None,
        130,
    );
    let p_b = grant_egress(
        &mut engine,
        "host-b.test:443",
        "https_post",
        15_000,
        None,
        130,
    );
    assert!(p_a.contains("actions=read"), "preview={p_a}");
    assert!(p_b.contains("actions=write"), "preview={p_b}");

    // Allowed pairs succeed:
    assert_eq!(
        engine
            .handle_call(AGENT, &net_req("https_get", "host-a.test", None, None), 135)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call("net", "dns", "service:net", &[("host", s("host-a.test"))]),
                135
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &net_req("https_post", "host-b.test", Some("{}"), None),
                135
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &net_req("https_stream_start", "host-b.test", Some("{}"), None),
                135
            )
            .status,
        Ok(())
    );
    // Cross-method attacks MUST be DENIED!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &net_req("https_post", "host-a.test", Some("stolen"), None),
                136
            )
            .status,
        Err(RBusError::Denied),
        "POST on READ-only host-a MUST be denied"
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &net_req("https_stream_start", "host-a.test", Some("stolen"), None),
                136
            )
            .status,
        Err(RBusError::Denied),
        "https_stream_start on READ-only host-a MUST be denied"
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &net_req("https_get", "host-b.test", None, None), 136)
            .status,
        Err(RBusError::Denied),
        "GET on WRITE-only host-b MUST be denied"
    );

    // Scenario C: Forced-IP pinning!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &net_req("https_get", "host-a.test", None, Some("198.51.100.77")),
                140
            )
            .status,
        Err(RBusError::Denied),
        "forced IP on unpinned egress rule MUST be denied"
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "net",
                    "dns",
                    "service:net",
                    &[
                        ("host", s("host-a.test")),
                        ("server_ip", s("198.51.100.53")),
                    ],
                ),
                140,
            )
            .status,
        Err(RBusError::Denied),
        "forced server_ip on unpinned DNS rule MUST be denied"
    );

    // Pinned rule allows ONLY the exact approved IP!
    let p_pinned = grant_egress(
        &mut engine,
        "pinned.test:443",
        "https_get",
        15_000,
        Some("198.51.100.42"),
        145,
    );
    assert!(
        p_pinned.contains("ip=198.51.100.42") && p_pinned.contains("actions=read"),
        "preview={p_pinned}"
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &net_req("https_get", "pinned.test", None, Some("198.51.100.42")),
                146
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &net_req("https_get", "pinned.test", None, Some("198.51.100.99")),
                147
            )
            .status,
        Err(RBusError::Denied),
        "different forced IP MUST be denied"
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &net_req("https_get", "pinned.test", None, None), 148)
            .status,
        Err(RBusError::Denied),
        "unpinned DNS call against IP-pinned rule MUST be denied"
    );
}
