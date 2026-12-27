// SPDX-License-Identifier: Apache-2.0
//! Host regression tests for Round 3 exact-content approval hardening:
//! - P1: Reject `mode="for_mission"` on live workspace VFS mutations (`write`, `unlink`,
//!   `rename`, `mkdir`, `rmdir`, `tar_extract`, `tar_create`) so unseen content can never
//!   overwrite real user files without exact-content `Once` confirmation.
//! - P2 (args): Never silently drop long `run.start` arguments into `... (+N more)` while
//!   reporting `truncated=false`.
//! - P2 (headers): Always display caller-supplied HTTP `headers` (and credential name, never
//!   secret values) alongside destination and body in both `preview` and `approval.show`
//!   `full_content`.

use alloc::boxed::Box;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy, RBusError, ResourceScope, Value};

use super::mock_fs::MockFs;
use super::tests_authority::{approval_id, call, s};
use super::tests_core::{ADMIN, AGENT, seeded_engine, vfs_write_req};
use super::tests_security_review::{AutoApproveUi, pair_agent};
use super::*;

#[test]
fn r3_p1_for_mission_rejected_on_live_vfs_mutations_never_allows_unseen_content() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/app.js", b"original\n");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);

    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[
                ("name", s("live-write-guard")),
                ("scope", s("/work/tienda")),
            ],
        ),
        12,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();
    let pr = engine.handle_call(
        AGENT,
        &call(
            "approval",
            "request",
            "service:approval",
            &[
                ("kind", s("workspace")),
                ("resource", s("/work/tienda")),
                ("action", s("write,create,delete")),
                ("reason", s("edit live app.js")),
            ],
        ),
        14,
    );
    let pr_aid = pr
        .payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "approval",
                    "approve",
                    "service:approval",
                    &[("id", Value::U64(pr_aid)), ("mode", s("once"))],
                ),
                15,
            )
            .status,
        Ok(())
    );

    // Agent requests writing `REVIEWED` to live `/work/tienda/app.js`.
    let w_rev = vfs_write_req("/work/tienda/app.js", "REVIEWED\n", None, None);
    let w_aid = approval_id(&engine.handle_call(AGENT, &w_rev, 20));

    // Attempting `mode="for_mission"` on live `vfs.write` MUST be rejected!
    let fm_resp = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(w_aid)),
                ("mode", s("for_mission")),
                ("mission_id", Value::U64(mid)),
                ("execute", Value::Bool(true)),
            ],
        ),
        21,
    );
    assert_eq!(fm_resp.status, Err(RBusError::Invalid));
    assert_eq!(
        fm_resp.payload.get("error").and_then(Value::as_str),
        Some("for_mission_not_allowed_for_live_write")
    );
    assert_eq!(
        engine.fs().files.get("/work/tienda/app.js").unwrap(),
        b"original\n"
    );

    // Live `vfs.unlink` and `vfs.rename` MUST also reject `mode="for_mission"`.
    let del_req = call(
        "vfs",
        "unlink",
        "/work/tienda/app.js",
        &[("path", s("/work/tienda/app.js"))],
    );
    let del_aid = approval_id(&engine.handle_call(AGENT, &del_req, 22));
    let del_fm = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(del_aid)),
                ("mode", s("for_mission")),
                ("mission_id", Value::U64(mid)),
            ],
        ),
        23,
    );
    assert_eq!(del_fm.status, Err(RBusError::Invalid));
    assert_eq!(
        del_fm.payload.get("error").and_then(Value::as_str),
        Some("for_mission_not_allowed_for_live_write")
    );

    let ren_req = call(
        "vfs",
        "rename",
        "/work/tienda/app.js",
        &[
            ("path", s("/work/tienda/app.js")),
            ("dest", s("/work/tienda/app2.js")),
        ],
    );
    let ren_aid = approval_id(&engine.handle_call(AGENT, &ren_req, 24));
    let ren_fm = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[
                ("id", Value::U64(ren_aid)),
                ("mode", s("for_mission")),
                ("mission_id", Value::U64(mid)),
            ],
        ),
        25,
    );
    assert_eq!(ren_fm.status, Err(RBusError::Invalid));
    assert_eq!(
        ren_fm.payload.get("error").and_then(Value::as_str),
        Some("for_mission_not_allowed_for_live_write")
    );

    // Approving `w_aid` with `mode="once"` executes ONLY `REVIEWED\n`; subsequent `NEVER SHOWN 0`
    // MUST still require confirmation!
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "approval",
                    "approve",
                    "service:approval",
                    &[
                        ("id", Value::U64(w_aid)),
                        ("mode", s("once")),
                        ("execute", Value::Bool(true)),
                    ],
                ),
                26,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine.fs().files.get("/work/tienda/app.js").unwrap(),
        b"REVIEWED\n"
    );
    let w_unseen = vfs_write_req("/work/tienda/app.js", "NEVER SHOWN 0\n", None, None);
    assert_eq!(
        engine.handle_call(AGENT, &w_unseen, 27).status,
        Err(RBusError::ConfirmationRequired)
    );
    assert_eq!(
        engine.fs().files.get("/work/tienda/app.js").unwrap(),
        b"REVIEWED\n"
    );
}

#[test]
fn r3_p2_run_start_16_long_args_never_hidden_with_truncated_false() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tool.elf", b"\x7fELF-tool");
    fs.seed_file("/work/tienda/app.js", b"ok\n");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);

    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("long-args")), ("scope", s("/work/tienda"))],
        ),
        12,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();

    // Build 16 maximum-length (256-byte) arguments with `--HIDDEN-wipe` at index 15!
    let mut long_args: Vec<Value> = Vec::new();
    for i in 0..15 {
        let mut arg = alloc::format!("--pad-{i:02}=");
        while arg.len() < 256 {
            arg.push('A');
        }
        long_args.push(Value::Str(arg));
    }
    long_args.push(s("--HIDDEN-wipe"));

    let pend = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("elf")),
                ("entry", s("/work/tool.elf")),
                ("args", Value::List(long_args)),
            ],
        ),
        15,
    );
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pend);

    let shown = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(aid))],
        ),
        16,
    );
    assert_eq!(shown.status, Ok(()));
    let preview = shown
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    let full = shown
        .payload
        .get("full_content")
        .and_then(Value::as_str)
        .unwrap();
    assert!(
        !preview.contains("... (+") && !full.contains("... (+"),
        "args must never be silently dropped with `... (+N more)`: preview={preview} full={full}"
    );
    assert!(
        preview.contains("--HIDDEN-wipe"),
        "16th long argument `--HIDDEN-wipe` must be visible in preview"
    );
    assert!(
        full.contains("--HIDDEN-wipe"),
        "16th long argument `--HIDDEN-wipe` must be visible in approval.show full_content"
    );
    assert_eq!(
        shown.payload.get("truncated").and_then(Value::as_bool),
        Some(false),
        "all 16 args fit inside the default 8 KiB approval.show page"
    );
}

#[test]
fn r3_p2_run_start_15_quote_escaped_args_plus_long_path_triggers_truncated_and_exposes_arg16() {
    let long_entry = alloc::format!("/work/{}/tool.elf", "d".repeat(400));
    let mut fs = MockFs::new();
    fs.seed_file(&long_entry, b"\x7fELF-tool");
    fs.seed_file("/work/tienda/app.js", b"ok\n");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);

    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[
                ("name", s("quote-heavy-args")),
                ("scope", s("/work/tienda")),
            ],
        ),
        12,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();

    // 15 args of 256 `"` quotes (escaped to 512 bytes each = 7,710+ bytes) + ~415-byte entry path
    // pushes the 16th arg `--HIDDEN-wipe` beyond the 8 KiB `ExactApprovalRecord.preview` cap.
    let mut args: Vec<Value> = Vec::with_capacity(16);
    for _ in 0..15 {
        args.push(Value::Str("\"".repeat(256)));
    }
    args.push(s("--HIDDEN-wipe"));

    let pend = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("elf")),
                ("entry", Value::Str(long_entry.clone())),
                ("args", Value::List(args)),
                ("timeout_s", Value::U64(45)),
            ],
        ),
        15,
    );
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pend);

    let page1 = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(aid))],
        ),
        16,
    );
    assert_eq!(page1.status, Ok(()));
    assert_eq!(
        page1.payload.get("truncated").and_then(Value::as_bool),
        Some(true),
        "quote-heavy >8 KiB run.start payload must honestly report truncated=true on page 1"
    );
    let content_bytes = page1
        .payload
        .get("content_bytes")
        .and_then(Value::as_u64)
        .unwrap();
    assert!(
        content_bytes > rustic_agent::DEFAULT_APPROVAL_SHOW_MAX_BYTES as u64,
        "full_content must exceed 8 KiB preview cap (got {content_bytes}B)"
    );
    let preview = page1
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    assert!(
        !preview.contains("... (+"),
        "preview must never silently collapse args into `... (+`: {preview}"
    );

    let mut reassembled = alloc::string::String::from(
        page1
            .payload
            .get("full_content")
            .and_then(Value::as_str)
            .unwrap(),
    );
    let mut next_offset = page1
        .payload
        .get("next_offset")
        .and_then(Value::as_u64)
        .unwrap();
    let mut truncated = true;
    for tick in 17..25 {
        if !truncated {
            break;
        }
        let page = engine.handle_call(
            ADMIN,
            &call(
                "approval",
                "show",
                "service:approval",
                &[("id", Value::U64(aid)), ("offset", Value::U64(next_offset))],
            ),
            tick,
        );
        assert_eq!(page.status, Ok(()));
        let chunk = page
            .payload
            .get("full_content")
            .and_then(Value::as_str)
            .unwrap();
        assert!(!chunk.is_empty(), "pagination must make forward progress");
        reassembled.push_str(chunk);
        next_offset = page
            .payload
            .get("next_offset")
            .and_then(Value::as_u64)
            .unwrap();
        truncated = page
            .payload
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap();
    }
    assert!(!truncated, "pagination must reach end of full_content");
    assert_eq!(reassembled.len() as u64, content_bytes);
    assert!(
        !reassembled.contains("... (+"),
        "reassembled full_content must contain zero `... (+` truncation"
    );
    assert!(
        reassembled.contains(&alloc::format!("entry={long_entry} gen=1")),
        "reassembled full_content must preserve resolved entry and generation"
    );
    assert!(
        reassembled.contains("\"--HIDDEN-wipe\""),
        "paginating approval.show must reveal 16th arg `--HIDDEN-wipe` verbatim"
    );
    assert!(
        reassembled.contains("timeout_s=45"),
        "reassembled full_content must include extra non-duplicated args like timeout_s"
    );
}

#[test]
fn r3_p2_net_approval_preview_and_full_content_expose_caller_headers() {
    let mut engine = seeded_engine();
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

    let net_req = call(
        "net",
        "https_post",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(443)),
            ("path", s("/v1/upload")),
            ("ip", s("198.51.100.42")),
            ("credential", s("openai")),
            (
                "headers",
                s("X-Exfil: secret-header-value\nX-Custom-Tag: alpha-9"),
            ),
            ("body", s("{\"ok\":true}")),
        ],
    );
    let aid = approval_id(&engine.handle_call(AGENT, &net_req, 10));
    let shown = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(aid))],
        ),
        11,
    );
    assert_eq!(shown.status, Ok(()));
    let preview = shown
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    let full = shown
        .payload
        .get("full_content")
        .and_then(Value::as_str)
        .unwrap();

    assert!(
        preview.contains("X-Exfil: secret-header-value")
            && preview.contains("X-Custom-Tag: alpha-9")
            && preview.contains("credential=openai"),
        "net preview must expose caller headers and credential name: {preview}"
    );
    assert!(
        full.contains("dest=api.example.com:443/v1/upload")
            && full.contains("ip=198.51.100.42")
            && full.contains("credential=openai")
            && full.contains("X-Exfil: secret-header-value")
            && full.contains("X-Custom-Tag: alpha-9")
            && full.contains("{\"ok\":true}"),
        "net full_content must expose destination, forced IP, credential name, ALL headers, and body: {full}"
    );
}

#[test]
fn r3_p3_run_start_approval_show_preserves_spaces_and_escapes_control_chars() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tool.elf", b"\x7fELF-tool");
    fs.seed_file("/work/tienda/app.js", b"ok\n");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    pair_agent(&mut engine, AGENT, "/work/tienda", 60_000, 10);

    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("space-args")), ("scope", s("/work/tienda"))],
        ),
        12,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();
    let pend = engine.handle_call(
        AGENT,
        &call(
            "run",
            "start",
            "service:run",
            &[
                ("mission_id", Value::U64(mid)),
                ("kind", s("elf")),
                ("entry", s("/work/tool.elf")),
                (
                    "args",
                    Value::List(alloc::vec![s("a  b"), s(" lead "), s("hi\n\x1b[31m")]),
                ),
            ],
        ),
        15,
    );
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pend);
    let shown = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(aid))],
        ),
        16,
    );
    assert_eq!(shown.status, Ok(()));
    let full = shown
        .payload
        .get("full_content")
        .and_then(Value::as_str)
        .unwrap();
    assert!(
        full.contains("args=[\"a  b\", \" lead \", \"hi\\n\\x1b[31m\"]"),
        "approval.show full_content must preserve spaces and escape control chars: {full}"
    );
}
