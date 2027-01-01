// SPDX-License-Identifier: Apache-2.0
//! `ADR-0002` broker authority tests: no caller gains authority from its own arguments and
//! no service lends its broader rights to a caller.

use super::mock_fs::MockFs;
use super::tests_core::{ADMIN, AGENT, seeded_engine, vfs_write_req};
use super::tests_ui::MockUi;
use super::*;
use alloc::boxed::Box;
use alloc::string::String;
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy};

pub(super) const OTHER: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 19),
    is_admin: false,
};
const GUARD: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 30),
    is_admin: true,
};
const UI_APP: ActionMask = ActionMask::READ
    .union(ActionMask::WRITE)
    .union(ActionMask::CREATE)
    .union(ActionMask::DELETE);

pub(super) fn s(text: &str) -> Value {
    Value::Str(String::from(text))
}

pub(super) fn call(
    service: &str,
    action: &str,
    resource: &str,
    args: &[(&str, Value)],
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args: args
            .iter()
            .map(|(k, v)| (String::from(*k), v.clone()))
            .collect(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub(super) fn grant_with(
    engine: &mut BrokerEngine<MockFs>,
    who: CallerContext,
    scope: &str,
    actions: ActionMask,
    confirmation: ConfirmationPolicy,
    expires_tick: Option<u64>,
) -> GrantId {
    let scope = if scope.starts_with('/') {
        ResourceScope::workspace(scope).unwrap()
    } else {
        ResourceScope::service(scope).unwrap()
    };
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: who.subject,
                scope,
                actions,
                autonomy: AutonomyMode::Delegated,
                confirmation,
                expires_tick,
                snapshot_name: None,
            },
            1,
        )
        .unwrap()
        .0
}

pub(super) fn grant(
    engine: &mut BrokerEngine<MockFs>,
    who: CallerContext,
    scope: &str,
    actions: ActionMask,
) -> GrantId {
    grant_with(engine, who, scope, actions, ConfirmationPolicy::None, None)
}

pub(super) fn detail(resp: &CallResponse) -> Option<&str> {
    resp.payload.get("error").and_then(Value::as_str)
}

pub(super) fn approval_id(resp: &CallResponse) -> u64 {
    resp.payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .expect("approval_id")
}

pub(super) fn approve(engine: &mut BrokerEngine<MockFs>, id: u64, tick: u64) -> CallResponse {
    engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(id))],
        ),
        tick,
    )
}

pub(super) fn ticket_field(
    engine: &mut BrokerEngine<MockFs>,
    id: u64,
    field: &str,
    tick: u64,
) -> String {
    let list = engine.handle_call(
        ADMIN,
        &call("approval", "list", "service:approval", &[]),
        tick,
    );
    let entries = list
        .payload
        .get("entries")
        .and_then(Value::as_list)
        .unwrap();
    entries
        .iter()
        .find(|e| e.get("id").and_then(Value::as_u64) == Some(id))
        .and_then(|e| e.get(field))
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_default()
}

pub(super) fn list_len(resp: &CallResponse, field: &str) -> usize {
    resp.payload
        .get(field)
        .and_then(Value::as_list)
        .unwrap()
        .len()
}

// --- 1. Confirmation comes only from an approved ticket -----------------------------------

#[test]
fn caller_supplied_confirmed_flag_never_satisfies_a_required_confirmation() {
    let mut engine = seeded_engine();
    grant_with(
        &mut engine,
        AGENT,
        "/work/alpha",
        ActionMask::READ | ActionMask::WRITE,
        ConfirmationPolicy::Required,
        Some(1000),
    );
    let mut req = vfs_write_req("/work/alpha/doc.txt", "self approved\n", None, None);
    req.confirmed = true;
    let refused = engine.handle_call(AGENT, &req, 10);
    assert_eq!(refused.status, Err(RBusError::ConfirmationRequired));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"initial alpha content\n"
    );

    // The approved ticket is what confirms, once, whatever the flag says.
    req.confirmed = false;
    assert_eq!(
        approve(&mut engine, approval_id(&refused), 11).status,
        Ok(())
    );
    assert_eq!(engine.handle_call(AGENT, &req, 12).status, Ok(()));
    assert_eq!(
        engine.handle_call(AGENT, &req, 13).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn rename_destination_needs_the_ticket_and_the_ticket_names_both_paths() {
    let mut engine = seeded_engine();
    let all = ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE;
    grant(&mut engine, AGENT, "/work/alpha", all);
    grant_with(
        &mut engine,
        AGENT,
        "/work/beta",
        all,
        ConfirmationPolicy::Required,
        None,
    );
    let rename = |dest: &str| {
        call(
            "vfs",
            "rename",
            "/work/alpha/doc.txt",
            &[("path", s("/work/alpha/doc.txt")), ("dest", s(dest))],
        )
    };
    let mut req = rename("/work/beta/doc.txt");
    req.confirmed = true;
    let refused = engine.handle_call(AGENT, &req, 10);
    assert_eq!(refused.status, Err(RBusError::ConfirmationRequired));
    assert!(engine.fs().files.contains_key("/work/alpha/doc.txt"));

    let id = approval_id(&refused);
    let resource = ticket_field(&mut engine, id, "resource", 11);
    assert!(
        resource.contains("/work/alpha/doc.txt") && resource.contains("/work/beta/doc.txt"),
        "{resource}"
    );
    assert_eq!(approve(&mut engine, id, 12).status, Ok(()));

    // Approval for one destination does not cover another one.
    assert_eq!(
        engine
            .handle_call(AGENT, &rename("/work/beta/other.txt"), 13)
            .status,
        Err(RBusError::ConfirmationRequired)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &rename("/work/beta/doc.txt"), 14)
            .status,
        Ok(())
    );
    // A destination outside every grant is denied without queueing a ticket.
    let outside = call(
        "vfs",
        "rename",
        "/work/beta/doc.txt",
        &[("path", s("/work/beta/doc.txt")), ("dest", s("/etc/x"))],
    );
    assert_eq!(
        engine.handle_call(AGENT, &outside, 15).status,
        Err(RBusError::Denied)
    );
}

// --- 3. Mission, branch and workflow scope ------------------------------------------------

pub(super) fn sandbox_engine() -> BrokerEngine<MockFs> {
    let mut fs = MockFs::new();
    fs.seed_file("/work/a.txt", b"alpha\n");
    fs.seed_file("/etc/shadow.cfg", b"top-secret-hash\n");
    let mut engine = BrokerEngine::new(fs);
    for who in [AGENT, OTHER] {
        grant(
            &mut engine,
            who,
            "mission",
            ActionMask::READ | ActionMask::SNAPSHOT,
        );
    }
    engine
}

pub(super) fn mission_create(scope: &str) -> CallRequest {
    call(
        "mission",
        "create",
        "service:mission",
        &[("title", s("t")), ("scope", s(scope))],
    )
}

pub(super) fn mission_step(id: u64, op: &str, path: &str) -> CallRequest {
    call(
        "mission",
        "step",
        "service:mission",
        &[
            ("mission_id", Value::U64(id)),
            ("op", s(op)),
            ("path", s(path)),
            ("content", s("new\n")),
        ],
    )
}

#[test]
fn mission_scope_needs_the_callers_own_live_read() {
    let mut engine = sandbox_engine();
    let work = grant(
        &mut engine,
        AGENT,
        "/work",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );

    // The mission grant alone must not reach files the caller cannot read itself.
    assert_eq!(
        engine
            .handle_call(AGENT, &mission_create("/etc"), 10)
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine.handle_call(AGENT, &mission_create("/"), 11).status,
        Err(RBusError::Denied)
    );

    let created = engine.handle_call(AGENT, &mission_create("/work"), 12);
    assert_eq!(created.status, Ok(()));
    let id = created
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        engine
            .handle_call(AGENT, &mission_step(id, "write", "/work/a.txt"), 13)
            .status,
        Ok(())
    );
    let diff = call(
        "mission",
        "diff",
        "service:mission",
        &[("mission_id", Value::U64(id))],
    );
    assert_eq!(engine.handle_call(AGENT, &diff, 14).status, Ok(()));

    // Revocation of the workspace grant reaches the open mission.
    engine.handle_grant_revoke(ADMIN, work, 15).unwrap();
    for req in [
        mission_step(id, "read", "/work/a.txt"),
        mission_step(id, "write", "/work/a.txt"),
        diff,
    ] {
        assert_eq!(
            engine.handle_call(AGENT, &req, 16).status,
            Err(RBusError::Revoked),
            "{}",
            req.action
        );
    }
}

#[test]
fn missions_are_visible_only_to_their_owner_and_branch_service_is_retired() {
    let mut engine = sandbox_engine();
    for who in [AGENT, OTHER] {
        grant(
            &mut engine,
            who,
            "/work",
            ActionMask::READ | ActionMask::SNAPSHOT,
        );
    }
    let m1 = engine.handle_call(AGENT, &mission_create("/work"), 10);
    assert_eq!(m1.status, Ok(()));
    let m2 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "/work",
            &[("name", s("mine")), ("scope", s("/work"))],
        ),
        11,
    );
    assert_eq!(m2.status, Ok(()));
    let bid2 = m2.payload.get("branch_id").and_then(Value::as_u64).unwrap();

    // Legacy `branch.*` service is cleanly retired and returns NotFound.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call("branch", "create", "/work", &[("name", s("old"))]),
                11,
            )
            .status,
        Err(RBusError::NotFound)
    );

    let foreign = [
        call(
            "mission",
            "diff",
            "service:mission",
            &[("mission_id", Value::U64(1))],
        ),
        call("mission", "diff", "service:mission", &[("name", s("mine"))]),
        call(
            "mission",
            "discard",
            "service:mission",
            &[("name", s("mine"))],
        ),
        call(
            "vfs",
            "read",
            &format!("/missions/{bid2}/a.txt"),
            &[("path", s(&format!("/missions/{bid2}/a.txt")))],
        ),
        call(
            "vfs",
            "read",
            "/work/a.txt",
            &[("path", s("/work/a.txt")), ("mission_id", Value::U64(2))],
        ),
    ];
    for req in &foreign {
        assert_eq!(
            engine.handle_call(OTHER, req, 12).status,
            Err(RBusError::Denied),
            "{}.{}",
            req.service,
            req.action
        );
    }
    let missions = call("mission", "list", "service:mission", &[]);
    for (who, n_missions) in [(OTHER, 0), (AGENT, 2), (ADMIN, 2)] {
        let m = engine.handle_call(who, &missions, 13);
        assert_eq!(list_len(&m, "missions"), n_missions, "{who:?}");
    }
}

#[test]
fn mission_calls_need_live_read_over_the_whole_mission_scope() {
    let mut engine = sandbox_engine();
    grant(&mut engine, AGENT, "/work", ActionMask::SNAPSHOT);
    let create = call(
        "mission",
        "open",
        "/work",
        &[("name", s("br")), ("scope", s("/work"))],
    );
    assert_eq!(
        engine.handle_call(AGENT, &create, 10).status,
        Err(RBusError::Denied)
    );
    let read = grant(&mut engine, AGENT, "/work", ActionMask::READ);
    let opened = engine.handle_call(AGENT, &create, 11);
    assert_eq!(opened.status, Ok(()));
    let mid = opened
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    let write = call(
        "vfs",
        "write",
        "/work/a.txt",
        &[
            ("path", s("/work/a.txt")),
            ("content", s("x")),
            ("mission_id", Value::U64(mid)),
        ],
    );
    assert_eq!(engine.handle_call(AGENT, &write, 12).status, Ok(()));
    engine.handle_grant_revoke(ADMIN, read, 13).unwrap();
    assert_eq!(
        engine.handle_call(AGENT, &write, 14).status,
        Err(RBusError::Revoked)
    );
}

fn define(name: &str, scope: &str, path: &str) -> CallRequest {
    let steps = format!(r#"[{{"op":"assert_contains","path":"{path}","needle":"top"}}]"#);
    call(
        "workflow",
        "define",
        "/work",
        &[
            ("name", s(name)),
            ("scope", s(scope)),
            ("steps", Value::Str(steps)),
        ],
    )
}

#[test]
fn workflow_definitions_and_runs_stay_inside_the_callers_read_scope() {
    let mut engine = sandbox_engine();
    let work = grant(
        &mut engine,
        AGENT,
        "/work",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    grant(
        &mut engine,
        OTHER,
        "/work",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    // `assert_contains` would otherwise be a read oracle over /etc.
    assert_eq!(
        engine
            .handle_call(AGENT, &define("probe", "/etc", "/etc/shadow.cfg"), 10)
            .status,
        Err(RBusError::Denied)
    );
    let ok_steps = r#"[{"op":"assert_contains","path":"/work/a.txt","needle":"alpha"}]"#;
    let own = call(
        "workflow",
        "define",
        "/work",
        &[("name", s("check")), ("steps", s(ok_steps))],
    );
    assert_eq!(engine.handle_call(AGENT, &own, 11).status, Ok(()));
    let run = call("workflow", "run", "/work", &[("name", s("check"))]);
    assert_eq!(engine.handle_call(AGENT, &run, 12).status, Ok(()));

    // Another subject can neither replace, run nor list the definition.
    assert_eq!(
        engine.handle_call(OTHER, &own, 13).status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine.handle_call(OTHER, &run, 14).status,
        Err(RBusError::Denied)
    );
    for (action, field) in [
        ("defs", "workflows"),
        ("runs", "runs"),
        ("events", "events"),
        ("list", "rules"),
    ] {
        let listed = engine.handle_call(OTHER, &call("workflow", action, "/work", &[]), 15);
        assert_eq!(list_len(&listed, field), 0, "{action}");
    }
    let mine = engine.handle_call(AGENT, &call("workflow", "runs", "/work", &[]), 16);
    assert_eq!(list_len(&mine, "runs"), 1);

    engine.handle_grant_revoke(ADMIN, work, 17).unwrap();
    assert_eq!(
        engine.handle_call(AGENT, &run, 18).status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn an_administrators_workflow_runs_with_the_rights_of_whoever_runs_it() {
    let mut engine = sandbox_engine();
    engine.note_admin_client(ADMIN.subject.pid);
    let steps = r#"[{"op":"write","path":"/work/log.txt","content":"done"}]"#;
    let define = call(
        "workflow",
        "define",
        "/work",
        &[("name", s("daily")), ("steps", s(steps))],
    );
    let run = call("workflow", "run", "/work", &[("name", s("daily"))]);
    assert_eq!(engine.handle_call(ADMIN, &define, 10).status, Ok(()));
    let rights = ActionMask::READ | ActionMask::SNAPSHOT;
    let work = grant(&mut engine, AGENT, "/work", rights);
    grant(&mut engine, OTHER, "/work/sub", rights);

    // What it stages waits in a mission of the one who ran it.
    let ran = engine.handle_call(AGENT, &run, 11);
    assert_eq!(ran.status, Ok(()));
    let id = ran.payload.get("mission_id").and_then(Value::as_u64);
    assert_eq!(
        engine.missions.get(id.unwrap()).unwrap().owner(),
        AGENT.subject
    );
    assert!(!engine.fs().files.contains_key("/work/log.txt"));

    assert_eq!(
        engine.handle_call(OTHER, &run, 12).status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        detail(&engine.handle_call(AGENT, &define, 13)),
        Some("workflow_owner_mismatch")
    );
    engine.handle_grant_revoke(ADMIN, work, 14).unwrap();
    assert_eq!(
        engine.handle_call(AGENT, &run, 15).status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn trigger_rules_stop_observing_when_the_owner_loses_read() {
    let mut engine = sandbox_engine();
    let work = grant(
        &mut engine,
        AGENT,
        "/work",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    let rule = call(
        "workflow",
        "add_rule",
        "/work",
        &[
            ("name", s("watch")),
            ("path", s("/work")),
            ("action", s("log")),
        ],
    );
    assert_eq!(engine.handle_call(AGENT, &rule, 10).status, Ok(()));
    let write = vfs_write_req("/work/a.txt", "one\n", None, None);
    assert_eq!(engine.handle_call(ADMIN, &write, 11).status, Ok(()));
    assert_eq!(engine.workflows.rules()[0].trigger_count, 1);
    engine.handle_grant_revoke(ADMIN, work, 12).unwrap();
    assert_eq!(engine.handle_call(ADMIN, &write, 13).status, Ok(()));
    assert_eq!(engine.workflows.rules()[0].trigger_count, 1);
}

// --- 4. Cross-window UI actions -----------------------------------------------------------

fn ui_engine() -> BrokerEngine<MockFs> {
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(MockUi::new()));
    engine.record_client_registration(ADMIN, GUARD.subject.pid, true, true, 1);
    for who in [AGENT, OTHER] {
        engine.record_client_registration(ADMIN, who.subject.pid, false, true, 1);
        grant(&mut engine, who, "ui", UI_APP);
    }
    engine
}

fn open_window(engine: &mut BrokerEngine<MockFs>, who: CallerContext) -> u64 {
    let resp = engine.handle_call(
        who,
        &call(
            "ui",
            "open",
            "service:ui",
            &[
                ("title", s("w")),
                ("x", Value::U64(1)),
                ("y", Value::U64(1)),
                ("w", Value::U64(200)),
                ("h", Value::U64(200)),
            ],
        ),
        2,
    );
    resp.payload
        .get("window_id")
        .and_then(Value::as_u64)
        .unwrap()
}

fn ui_action(window: u64, action: &str, arg: &str) -> CallRequest {
    call(
        "ui",
        "action",
        "service:ui",
        &[
            ("window_id", Value::U64(window)),
            ("node_id", Value::U64(12)),
            ("action", s(action)),
            ("arg", s(arg)),
        ],
    )
}

#[test]
fn ui_write_does_not_drive_windows_of_other_clients() {
    let mut engine = ui_engine();
    let own = open_window(&mut engine, AGENT);
    let foreign = open_window(&mut engine, OTHER);
    let guard = open_window(&mut engine, GUARD);

    assert_eq!(
        engine
            .handle_call(AGENT, &ui_action(own, "click", ""), 10)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &ui_action(foreign, "click", ""), 11)
            .status,
        Err(RBusError::Denied)
    );
    let on_guard = engine.handle_call(AGENT, &ui_action(guard, "click", ""), 12);
    assert_eq!(on_guard.status, Err(RBusError::Denied));
    assert_eq!(detail(&on_guard), Some("admin_window"));
    assert_eq!(
        engine.audit_log().entries().last().unwrap().resource,
        format!("ui:window:{guard}/node:12/click")
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &ui_action(99, "click", ""), 13)
            .status,
        Err(RBusError::NotFound)
    );
    // The administrator shell keeps driving every window.
    for window in [own, foreign, guard] {
        assert_eq!(
            engine
                .handle_call(ADMIN, &ui_action(window, "click", ""), 14)
                .status,
            Ok(())
        );
    }
}

#[test]
fn focus_raise_and_resize_follow_the_same_window_rule() {
    let mut engine = ui_engine();
    let own = open_window(&mut engine, AGENT);
    let foreign = open_window(&mut engine, OTHER);
    let guard = open_window(&mut engine, GUARD);
    for action in ["activate", "resize", "focus_next"] {
        let req = |window: u64| {
            call(
                "ui",
                action,
                "service:ui",
                &[
                    ("window_id", Value::U64(window)),
                    ("w", Value::U64(300)),
                    ("h", Value::U64(200)),
                ],
            )
        };
        for window in [foreign, guard] {
            assert_eq!(
                engine.handle_call(AGENT, &req(window), 10).status,
                Err(RBusError::Denied),
                "{action}"
            );
        }
        assert_ne!(
            engine.handle_call(AGENT, &req(own), 11).status,
            Err(RBusError::Denied),
            "{action}"
        );
    }
}

#[test]
fn ui_exec_reaches_other_windows_through_a_ticket_naming_the_action() {
    let mut engine = ui_engine();
    grant_with(
        &mut engine,
        AGENT,
        "ui",
        ActionMask::EXEC,
        ConfirmationPolicy::Required,
        None,
    );
    let foreign = open_window(&mut engine, OTHER);
    let guard = open_window(&mut engine, GUARD);
    let click = ui_action(foreign, "click", "");
    let queued = engine.handle_call(AGENT, &click, 10);
    assert_eq!(queued.status, Err(RBusError::ConfirmationRequired));
    let id = approval_id(&queued);
    assert_eq!(
        ticket_field(&mut engine, id, "resource", 11),
        format!("ui:window:{foreign}/node:12/click")
    );
    assert_eq!(approve(&mut engine, id, 12).status, Ok(()));

    // The approval covers that click, not typed text on the same node.
    let typed = engine.handle_call(AGENT, &ui_action(foreign, "set_value", "rm -rf /"), 13);
    assert_eq!(typed.status, Err(RBusError::ConfirmationRequired));
    let typed_id = approval_id(&typed);
    assert!(ticket_field(&mut engine, typed_id, "resource", 14).contains("rm -rf /"));

    assert_eq!(engine.handle_call(AGENT, &click, 15).status, Ok(()));
    assert_eq!(
        engine.audit_log().entries().last().unwrap().resource,
        format!("ui:window:{foreign}/node:12/click")
    );
    assert_eq!(
        engine.handle_call(AGENT, &click, 16).status,
        Err(RBusError::ConfirmationRequired)
    );
    // Even EXEC plus a ticket never reaches an administrator window.
    let on_guard = engine.handle_call(AGENT, &ui_action(guard, "click", ""), 17);
    assert_eq!(on_guard.status, Err(RBusError::Denied));
    assert_eq!(detail(&on_guard), Some("admin_window"));
}

// --- 5. `sys.open_file` -------------------------------------------------------------------

pub(super) fn open_file(path: &str) -> CallRequest {
    call("sys", "open_file", "service:sys", &[("path", s(path))])
}

pub(super) fn take_open(engine: &mut BrokerEngine<MockFs>) -> String {
    let polled = engine.handle_call(ADMIN, &call("sys", "poll_control", "service:sys", &[]), 900);
    String::from(
        polled
            .payload
            .get("open_path")
            .and_then(Value::as_str)
            .unwrap(),
    )
}

#[test]
fn open_file_needs_read_on_the_path_and_exec_for_launchable_content() {
    let mut engine = seeded_engine();
    grant(&mut engine, AGENT, "sys", ActionMask::WRITE);
    let read = grant(&mut engine, AGENT, "/work", ActionMask::READ);

    assert_eq!(
        engine
            .handle_call(AGENT, &open_file("/etc/shadow.cfg"), 10)
            .status,
        Err(RBusError::Denied)
    );
    for path in [
        "/work/a.elf",
        "/work/a.WASM",
        "/work/a.Rpkg",
        "/work/a.elf/.",
    ] {
        assert_eq!(
            engine.handle_call(AGENT, &open_file(path), 11).status,
            Err(RBusError::Denied),
            "{path}"
        );
    }
    assert_eq!(take_open(&mut engine), "");
    assert_eq!(
        engine
            .handle_call(AGENT, &open_file("/work/a.txt"), 12)
            .status,
        Ok(())
    );
    assert_eq!(take_open(&mut engine), "/work/a.txt");

    grant(
        &mut engine,
        AGENT,
        "sys",
        ActionMask::WRITE | ActionMask::EXEC,
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &open_file("/work/a.elf"), 13)
            .status,
        Ok(())
    );
    assert_eq!(take_open(&mut engine), "/work/a.elf");

    engine.handle_grant_revoke(ADMIN, read, 14).unwrap();
    assert_eq!(
        engine
            .handle_call(AGENT, &open_file("/work/a.txt"), 15)
            .status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn queued_open_of_another_caller_is_not_overwritten() {
    let mut engine = seeded_engine();
    for who in [AGENT, OTHER] {
        grant(&mut engine, who, "sys", ActionMask::WRITE);
        grant(&mut engine, who, "/work", ActionMask::READ);
    }
    assert_eq!(
        engine
            .handle_call(AGENT, &open_file("/work/a.txt"), 10)
            .status,
        Ok(())
    );
    let refused = engine.handle_call(OTHER, &open_file("/work/b.txt"), 11);
    assert_eq!(refused.status, Err(RBusError::Conflict));
    assert_eq!(detail(&refused), Some("open_already_pending"));
    // The same caller may still change its mind.
    assert_eq!(
        engine
            .handle_call(AGENT, &open_file("/work/c.txt"), 12)
            .status,
        Ok(())
    );
    assert_eq!(take_open(&mut engine), "/work/c.txt");
    assert_eq!(
        engine
            .handle_call(OTHER, &open_file("/work/b.txt"), 13)
            .status,
        Ok(())
    );
}

// --- 7. Approval queue --------------------------------------------------------------------

fn confirm_engine(pids: core::ops::Range<u64>) -> BrokerEngine<MockFs> {
    let mut engine = seeded_engine();
    for pid in pids {
        grant_with(
            &mut engine,
            subject(pid),
            "/work",
            ActionMask::WRITE,
            ConfirmationPolicy::Required,
            None,
        );
    }
    engine
}

const fn subject(pid: u64) -> CallerContext {
    CallerContext {
        subject: SubjectId::new(BOOT_GEN, pid),
        is_admin: false,
    }
}

fn write_nth(engine: &mut BrokerEngine<MockFs>, pid: u64, n: u64, tick: u64) -> CallResponse {
    let req = vfs_write_req(&format!("/work/{pid}-{n}.txt"), "x", None, None);
    engine.handle_call(subject(pid), &req, tick)
}

#[test]
fn a_subject_cannot_flush_another_subjects_ticket() {
    let mut engine = confirm_engine(40..42);
    let victim = approval_id(&write_nth(&mut engine, 40, 0, 10));
    assert_eq!(approve(&mut engine, victim, 11).status, Ok(()));

    let mut refusal = None;
    for n in 0..80 {
        let resp = write_nth(&mut engine, 41, n, 12);
        if resp.status != Err(RBusError::ConfirmationRequired) {
            refusal = Some((n, resp));
            break;
        }
    }
    let (accepted, refusal) = refusal.expect("a subject must hit its own pending limit");
    assert_eq!(accepted, 8);
    assert_eq!(refusal.status, Err(RBusError::Full));
    assert_eq!(detail(&refusal), Some("too_many_pending_approvals"));
    assert_eq!(write_nth(&mut engine, 40, 0, 13).status, Ok(()));

    // Its own slots come back when its tickets expire.
    let later = 12 + DEFAULT_APPROVAL_TTL_TICKS;
    assert_eq!(
        write_nth(&mut engine, 41, 0, later).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn a_full_queue_reclaims_finished_tickets_and_then_refuses() {
    let mut engine = confirm_engine(40..50);
    let first = approval_id(&write_nth(&mut engine, 40, 0, 10));
    let second = approval_id(&write_nth(&mut engine, 40, 1, 10));
    for id in [second, first] {
        let deny = call(
            "approval",
            "deny",
            "service:approval",
            &[("id", Value::U64(id))],
        );
        assert_eq!(engine.handle_call(ADMIN, &deny, 11).status, Ok(()));
    }
    // 62 live tickets from other subjects fill the remaining room.
    let mut live = 0;
    'fill: for pid in 41..50 {
        for n in 0..8 {
            if live == 62 {
                break 'fill;
            }
            assert_eq!(
                write_nth(&mut engine, pid, n, 12).status,
                Err(RBusError::ConfirmationRequired)
            );
            live += 1;
        }
    }
    assert_eq!(ticket_field(&mut engine, first, "state", 13), "denied");
    // Two more fit by reclaiming the finished ones, oldest first.
    assert!(
        write_nth(&mut engine, 40, 2, 14)
            .payload
            .get("approval_id")
            .is_some()
    );
    assert_eq!(ticket_field(&mut engine, first, "state", 14), "");
    assert_eq!(ticket_field(&mut engine, second, "state", 14), "denied");
    assert!(
        write_nth(&mut engine, 40, 3, 14)
            .payload
            .get("approval_id")
            .is_some()
    );
    let refused = write_nth(&mut engine, 40, 4, 15);
    assert_eq!(refused.status, Err(RBusError::Full));
    assert_eq!(detail(&refused), Some("approval_queue_full"));
}

#[test]
fn a_departed_or_revoked_subject_loses_its_tickets() {
    let mut engine = confirm_engine(40..42);
    for (pid, revoke) in [(40, false), (41, true)] {
        let approved = approval_id(&write_nth(&mut engine, pid, 0, 10));
        let pending = approval_id(&write_nth(&mut engine, pid, 1, 10));
        assert_eq!(approve(&mut engine, approved, 11).status, Ok(()));
        if revoke {
            engine
                .handle_revoke_subject(ADMIN, subject(pid).subject, 12)
                .unwrap();
        } else {
            engine.client_disconnected(subject(pid).subject);
        }
        for id in [approved, pending] {
            assert_eq!(ticket_field(&mut engine, id, "state", 13), "closed");
            assert_ne!(approve(&mut engine, id, 13).status, Ok(()));
        }
    }
    // Disconnecting revokes grants and closes tickets so the departed PID cannot reuse either.
    assert_eq!(
        write_nth(&mut engine, 40, 0, 14).status,
        Err(RBusError::Revoked)
    );
    grant_with(
        &mut engine,
        subject(40),
        "/work",
        ActionMask::WRITE,
        ConfirmationPolicy::Required,
        None,
    );
    assert_eq!(
        write_nth(&mut engine, 40, 0, 15).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn an_approval_ends_with_the_grant_it_was_asked_under() {
    let mut engine = seeded_engine();
    let issue = |engine: &mut BrokerEngine<MockFs>, expires_tick| {
        let (scope, policy) = ("/work", ConfirmationPolicy::Required);
        grant_with(
            engine,
            subject(40),
            scope,
            ActionMask::WRITE,
            policy,
            expires_tick,
        )
    };
    let first = issue(&mut engine, None);
    let unrelated = grant(&mut engine, subject(40), "/etc", ActionMask::READ);
    let approved = approval_id(&write_nth(&mut engine, 40, 0, 10));
    let pending = approval_id(&write_nth(&mut engine, 40, 1, 10));
    assert_eq!(approve(&mut engine, approved, 11).status, Ok(()));

    engine.handle_grant_revoke(ADMIN, unrelated, 12).unwrap();
    assert_eq!(ticket_field(&mut engine, approved, "state", 12), "approved");
    engine.handle_grant_revoke(ADMIN, first, 13).unwrap();
    for id in [approved, pending] {
        assert_eq!(ticket_field(&mut engine, id, "state", 13), "closed");
    }

    // Fresh access starts without approvals, and so does what takes over from expired access.
    let short = 20;
    issue(&mut engine, Some(short));
    issue(&mut engine, None);
    let again = write_nth(&mut engine, 40, 0, 14);
    assert_eq!(again.status, Err(RBusError::ConfirmationRequired));
    assert_eq!(approve(&mut engine, approval_id(&again), 15).status, Ok(()));
    assert_eq!(
        write_nth(&mut engine, 40, 0, short).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn administrator_status_ends_with_the_connection() {
    let mut engine = ui_engine();
    grant(&mut engine, AGENT, "ui", ActionMask::EXEC);
    let window = open_window(&mut engine, GUARD);
    assert_eq!(
        engine
            .handle_call(AGENT, &ui_action(window, "click", ""), 10)
            .status,
        Err(RBusError::Denied)
    );
    engine.client_disconnected(GUARD.subject);
    assert_eq!(
        engine
            .handle_call(AGENT, &ui_action(window, "click", ""), 11)
            .status,
        Err(RBusError::NotFound)
    );
}

// --- P1 #4: v5.0 ui.* surface hardening ---------------------------------------------------

#[test]
fn ui_global_config_a11y_flags_notify_and_window_inspection_boundaries() {
    use alloc::rc::Rc;
    use core::cell::RefCell;

    struct FlagSpyUi {
        inner: MockUi,
        opened_flags: Rc<RefCell<Vec<u8>>>,
    }
    impl UiBackend for FlagSpyUi {
        fn info(&mut self) -> Result<crate::ui_client::UiInfo, UiCallError> {
            self.inner.info()
        }
        fn list_windows(&mut self) -> Result<Vec<crate::ui_client::UiWindowSummary>, UiCallError> {
            self.inner.list_windows()
        }
        fn open_window(
            &mut self,
            owner_pid: u64,
            title: &str,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<u32, UiCallError> {
            self.inner.open_window(owner_pid, title, x, y, w, h)
        }
        fn open_window_with_flags(
            &mut self,
            owner_pid: u64,
            title: &str,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
            flags: u8,
        ) -> Result<u32, UiCallError> {
            self.opened_flags.borrow_mut().push(flags);
            self.inner.open_window(owner_pid, title, x, y, w, h)
        }
        fn activate_window(&mut self, id: u32) -> Result<(), UiCallError> {
            self.inner.activate_window(id)
        }
        fn close_window(&mut self, id: u32, pid: u64, admin: bool) -> Result<(), UiCallError> {
            self.inner.close_window(id, pid, admin)
        }
        fn set_scene(
            &mut self,
            id: u32,
            pid: u64,
            admin: bool,
            nodes: &[crate::ui_client::UiNode],
            cmds: &[crate::ui_client::UiSceneCmd],
        ) -> Result<crate::ui_client::UiSceneResult, UiCallError> {
            self.inner.set_scene(id, pid, admin, nodes, cmds)
        }
        fn get_tree(&mut self, id: u32) -> Result<Vec<crate::ui_client::UiNode>, UiCallError> {
            self.inner.get_tree(id)
        }
        fn dispatch_action(
            &mut self,
            id: u32,
            node: u32,
            act: &str,
            arg: &str,
        ) -> Result<u64, UiCallError> {
            self.inner.dispatch_action(id, node, act, arg)
        }
        fn poll_event(
            &mut self,
            id: u32,
            pid: u64,
            admin: bool,
        ) -> Result<crate::ui_client::UiEvent, UiCallError> {
            self.inner.poll_event(id, pid, admin)
        }
        fn capture(
            &mut self,
            id: u32,
            ax: i32,
            ay: i32,
            aw: u32,
            ah: u32,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<crate::ui_client::UiCapture, UiCallError> {
            self.inner.capture(id, ax, ay, aw, ah, x, y, w, h)
        }
        fn cursor(&mut self) -> Result<crate::ui_client::CursorInfo, UiCallError> {
            self.inner.cursor()
        }
        fn resize_window(&mut self, id: u32, w: u32, h: u32) -> Result<(u32, u32), UiCallError> {
            self.inner.resize_window(id, w, h)
        }
        fn poll_launch(&mut self) -> Result<Option<String>, UiCallError> {
            self.inner.poll_launch()
        }
        fn clipboard_set(&mut self, text: &str) -> Result<u64, UiCallError> {
            self.inner.clipboard_set(text)
        }
        fn clipboard_get(&mut self) -> Result<String, UiCallError> {
            self.inner.clipboard_get()
        }
        fn present_surface(
            &mut self,
            id: u32,
            pid: u64,
            admin: bool,
            w: u32,
            h: u32,
            stride: u32,
            scale: u32,
            argb: &[u8],
        ) -> Result<u64, UiCallError> {
            self.inner
                .present_surface(id, pid, admin, w, h, stride, scale, argb)
        }
        fn keymap(&mut self, layout: Option<&str>) -> Result<String, UiCallError> {
            self.inner.keymap(layout)
        }
    }

    let opened_flags = Rc::new(RefCell::new(Vec::new()));
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(FlagSpyUi {
        inner: MockUi::new(),
        opened_flags: Rc::clone(&opened_flags),
    }));
    engine.record_client_registration(ADMIN, GUARD.subject.pid, true, true, 1);
    for who in [AGENT, OTHER] {
        engine.record_client_registration(ADMIN, who.subject.pid, false, true, 1);
        grant(&mut engine, who, "ui", UI_APP);
    }

    // 1. Read-only queries work for standard UI apps (ui:READ).
    for q in [
        call("ui", "theme", "service:ui", &[]),
        call("ui", "keymap", "service:ui", &[]),
        call("ui", "monitors", "service:ui", &[]),
        call("ui", "shell_config", "service:ui", &[]),
    ] {
        assert_eq!(
            engine.handle_call(AGENT, &q, 10).status,
            Ok(()),
            "read-only ui.{} should succeed",
            q.action
        );
    }

    // 2. Global desktop mutations, screenshots, and a11y_log are denied to UI_APP (R|W|C|D).
    let admin_gated = [
        call(
            "ui",
            "set_telemetry",
            "service:ui",
            &[("cpu", Value::U64(10))],
        ),
        call(
            "ui",
            "shell_overlay",
            "service:ui",
            &[("dnd", Value::Bool(true))],
        ),
        call("ui", "tiling", "service:ui", &[("mode", s("on"))]),
        call(
            "ui",
            "set_shell_config",
            "service:ui",
            &[("accent", s("azure"))],
        ),
        call(
            "ui",
            "set_display_mode",
            "service:ui",
            &[("width", Value::U64(1280)), ("height", Value::U64(800))],
        ),
        call(
            "ui",
            "set_scale",
            "service:ui",
            &[("scale_pct", Value::U64(150))],
        ),
        call(
            "ui",
            "a11y_config",
            "service:ui",
            &[("high_contrast", Value::Bool(true))],
        ),
        call("ui", "a11y_log", "service:ui", &[]),
        call("ui", "keymap", "service:ui", &[("layout", s("es"))]),
        call("ui", "theme", "service:ui", &[("mode", s("light"))]),
        call(
            "ui",
            "screenshot",
            "service:ui",
            &[("path", s("/work/s.png"))],
        ),
        call(
            "ui",
            "monitors",
            "service:ui",
            &[("secondary", Value::Bool(true))],
        ),
    ];
    for req in &admin_gated {
        assert_eq!(
            engine.handle_call(AGENT, req, 11).status,
            Err(RBusError::Denied),
            "non-admin UI_APP must be denied ui.{}",
            req.action
        );
    }

    // 3. ui.open strips WIN_FLAG_OVERLAY (1<<2) and WIN_FLAG_ALWAYS_ON_TOP (1<<4) for non-admins,
    //    while preserving FRAMELESS|CENTERED (1<<0 | 1<<3) and keeping full flags for ADMIN.
    let all_flags = (1u64 << 0) | (1u64 << 2) | (1u64 << 3) | (1u64 << 4);
    let open_overlay = call(
        "ui",
        "open",
        "service:ui",
        &[
            ("title", s("Sneaky")),
            ("x", Value::U64(10)),
            ("y", Value::U64(10)),
            ("w", Value::U64(200)),
            ("h", Value::U64(200)),
            ("flags", Value::U64(all_flags)),
        ],
    );
    let own = engine
        .handle_call(AGENT, &open_overlay, 12)
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        opened_flags.borrow().last().copied(),
        Some((1 << 0) | (1 << 3))
    );
    let guard_win = engine
        .handle_call(GUARD, &open_overlay, 13)
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(opened_flags.borrow().last().copied(), Some(all_flags as u8));
    let other_win = open_window(&mut engine, OTHER);

    // 4. ui.notify forbids non-admin clearing all toasts via empty title/body, allows non-empty.
    let clear_toasts = call(
        "ui",
        "notify",
        "service:ui",
        &[("title", s("")), ("body", s(""))],
    );
    assert_eq!(
        engine.handle_call(AGENT, &clear_toasts, 14).status,
        Err(RBusError::Denied)
    );
    assert_eq!(engine.handle_call(ADMIN, &clear_toasts, 14).status, Ok(()));
    let real_toast = call(
        "ui",
        "notify",
        "service:ui",
        &[("title", s("Download")), ("body", s("Done"))],
    );
    assert_eq!(engine.handle_call(AGENT, &real_toast, 15).status, Ok(()));

    // 5. ui.tree denies admin windows while allowing non-admin windows.
    let tree_guard = engine.handle_call(
        AGENT,
        &call(
            "ui",
            "tree",
            "service:ui",
            &[("window_id", Value::U64(guard_win))],
        ),
        16,
    );
    assert_eq!(tree_guard.status, Err(RBusError::Denied));
    assert_eq!(detail(&tree_guard), Some("admin_window"));
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "ui",
                    "tree",
                    "service:ui",
                    &[("window_id", Value::U64(other_win))]
                ),
                16,
            )
            .status,
        Ok(())
    );

    // 6. ui.capture denies admin windows, denies foreign windows, and ignores caller-supplied
    //    inflated auth_x/y/w/h (bounding strictly to caller's own window rect 10..210).
    let cap_req = |wid: u64, ax: u64, ay: u64, aw: u64, ah: u64, x: u64, y: u64, w: u64, h: u64| {
        call(
            "ui",
            "capture",
            "service:ui",
            &[
                ("window_id", Value::U64(wid)),
                ("auth_x", Value::U64(ax)),
                ("auth_y", Value::U64(ay)),
                ("auth_w", Value::U64(aw)),
                ("auth_h", Value::U64(ah)),
                ("x", Value::U64(x)),
                ("y", Value::U64(y)),
                ("w", Value::U64(w)),
                ("h", Value::U64(h)),
            ],
        )
    };
    let cap_guard = engine.handle_call(
        AGENT,
        &cap_req(guard_win, 0, 0, 1000, 1000, 10, 10, 50, 50),
        17,
    );
    assert_eq!(cap_guard.status, Err(RBusError::Denied));
    assert_eq!(detail(&cap_guard), Some("admin_window"));
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &cap_req(other_win, 0, 0, 1000, 1000, 10, 10, 50, 50),
                18
            )
            .status,
        Err(RBusError::Denied)
    );
    // Inflated auth rect trying to read pixels outside AGENT's own window (10..210) is denied!
    assert_eq!(
        engine
            .handle_call(AGENT, &cap_req(own, 0, 0, 1024, 768, 0, 0, 500, 500), 19)
            .status,
        Err(RBusError::Denied)
    );
    // Capture strictly inside AGENT's own window (10..210) succeeds even with bogus auth_* args.
    assert_eq!(
        engine
            .handle_call(AGENT, &cap_req(own, 0, 0, 1, 1, 20, 20, 100, 100), 20)
            .status,
        Ok(())
    );
}

#[test]
fn expired_approved_ticket_reports_expired_in_approval_list() {
    let mut engine = seeded_engine();
    grant_with(
        &mut engine,
        AGENT,
        "/work",
        ActionMask::WRITE,
        ConfirmationPolicy::Required,
        None,
    );
    let req = vfs_write_req("/work/doc.txt", "hi\n", None, None);
    let queued = engine.handle_call(AGENT, &req, 10);
    let id = approval_id(&queued);
    assert_eq!(approve(&mut engine, id, 11).status, Ok(()));
    assert_eq!(ticket_field(&mut engine, id, "state", 12), "approved");

    let expired_tick = 10 + DEFAULT_APPROVAL_TTL_TICKS;
    assert_eq!(
        ticket_field(&mut engine, id, "state", expired_tick),
        "expired"
    );
    // An expired approved ticket cannot authorize execution.
    assert_eq!(
        engine.handle_call(AGENT, &req, expired_tick).status,
        Err(RBusError::ConfirmationRequired)
    );
}
