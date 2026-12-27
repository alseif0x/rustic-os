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
