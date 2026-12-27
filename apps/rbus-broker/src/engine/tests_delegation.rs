// SPDX-License-Identifier: Apache-2.0
//! `ADR-0002` broker tests: what a ticket binds, what reaches a launched child, and what
//! happens to missions, branches and trigger rules when names or owners change.

use super::mock_fs::MockFs;
use super::tests_authority::{
    OTHER, approval_id, approve, call, detail, grant, grant_with, list_len, mission_create,
    mission_step, open_file, s, sandbox_engine, take_open, ticket_field,
};
use super::tests_core::{ADMIN, AGENT, seeded_engine, vfs_write_req};
use super::*;
use crate::branch::MAX_BRANCHES;
use rustic_rbus::{ActionMask, ConfirmationPolicy};

const SANDBOX: ActionMask = ActionMask::READ.union(ActionMask::SNAPSHOT);
const EDIT: ActionMask = ActionMask::READ
    .union(ActionMask::WRITE)
    .union(ActionMask::CREATE);

fn required(engine: &mut BrokerEngine<MockFs>, scope: &str, actions: ActionMask) {
    grant_with(
        engine,
        AGENT,
        scope,
        actions,
        ConfirmationPolicy::Required,
        None,
    );
}

fn branch_create(name: &str, scope: &str) -> CallRequest {
    call("branch", "create", scope, &[("name", s(name))])
}

fn branch_write(name: &str, path: &str) -> CallRequest {
    call(
        "branch",
        "write",
        path,
        &[("branch", s(name)), ("path", s(path)), ("content", s("x"))],
    )
}

fn stage_rule(name: &str, path: &str, branch: &str) -> CallRequest {
    call(
        "workflow",
        "add_rule",
        path,
        &[
            ("name", s(name)),
            ("path", s(path)),
            ("action", s("stage")),
            ("branch", s(branch)),
        ],
    )
}

// --- Caller text in the argument string of a launched child -------------------------------

const SPLITTING: [&str; 5] = [
    "/work/x path=/etc/shadow.cfg",
    "/work/x\tpath=/etc/shadow.cfg",
    "/work/x\u{a0}path=/etc/shadow.cfg",
    "/work/x\u{2003}path=/etc/shadow.cfg",
    "/work/x\u{85}path=/etc/shadow.cfg",
];

#[test]
fn an_opened_path_cannot_smuggle_a_second_launch_argument() {
    let mut engine = seeded_engine();
    grant(&mut engine, AGENT, "sys", ActionMask::WRITE);
    grant(&mut engine, AGENT, "/work", ActionMask::READ);
    for path in SPLITTING {
        assert_eq!(
            engine.handle_call(AGENT, &open_file(path), 10).status,
            Err(RBusError::Invalid),
            "{path:?}"
        );
        assert_eq!(
            engine.handle_call(ADMIN, &open_file(path), 10).status,
            Err(RBusError::Invalid),
            "{path:?}"
        );
    }
    assert_eq!(take_open(&mut engine), "");
}

fn pty_spawn(args: &str) -> CallRequest {
    call(
        "pty",
        "spawn",
        "service:pty",
        &[
            ("pty_id", Value::U64(1)),
            ("program", s("/bin/edit.elf")),
            ("args", s(args)),
        ],
    )
}

fn terminal_engine() -> BrokerEngine<MockFs> {
    let mut engine = seeded_engine();
    grant(&mut engine, AGENT, "pty", EDIT.union(ActionMask::DELETE));
    let open = call("pty", "open", "service:pty", &[]);
    assert_eq!(engine.handle_call(AGENT, &open, 2).status, Ok(()));
    engine
}

#[test]
fn a_pty_argument_cannot_smuggle_a_second_launch_argument() {
    let mut engine = terminal_engine();
    grant(&mut engine, AGENT, "/work", EDIT);
    for args in SPLITTING {
        assert_eq!(
            engine.handle_call(AGENT, &pty_spawn(args), 10).status,
            Err(RBusError::Invalid),
            "{args:?}"
        );
    }
    assert!(!engine.pty.has_pending_spawn());
}

#[test]
fn pty_spawn_needs_the_callers_own_rights_on_the_edited_file() {
    let mut engine = terminal_engine();
    let read = grant(&mut engine, AGENT, "/", ActionMask::READ);
    for args in ["/etc/shadow.cfg", "/work/a.txt", ""] {
        assert_eq!(
            engine.handle_call(AGENT, &pty_spawn(args), 10).status,
            Err(RBusError::Denied),
            "{args:?}"
        );
    }
    assert!(!engine.pty.has_pending_spawn());

    let edit = grant(&mut engine, AGENT, "/work", EDIT);
    assert_eq!(
        engine
            .handle_call(AGENT, &pty_spawn("/etc/shadow.cfg"), 11)
            .status,
        Err(RBusError::Denied)
    );
    for (args, opened) in [("/work/a.txt", "/work/a.txt"), ("", "/work/untitled.txt")] {
        assert_eq!(
            engine.handle_call(AGENT, &pty_spawn(args), 12).status,
            Ok(())
        );
        // The child is confined to this path, so an implicit default is spelled out.
        assert_eq!(engine.pty.take_pending_spawn().unwrap().args, opened);
    }
    engine.handle_grant_revoke(ADMIN, edit, 13).unwrap();
    engine.handle_grant_revoke(ADMIN, read, 13).unwrap();
    assert_eq!(
        engine
            .handle_call(AGENT, &pty_spawn("/work/a.txt"), 14)
            .status,
        Err(RBusError::Revoked)
    );
}

// --- What a ticket binds ------------------------------------------------------------------

#[test]
fn a_ticket_covers_only_the_arguments_it_was_created_for() {
    let mut engine = seeded_engine();
    required(&mut engine, "/work", ActionMask::WRITE);
    let reviewed = vfs_write_req("/work/alpha/doc.txt", "reviewed\n", None, None);
    let queued = engine.handle_call(AGENT, &reviewed, 10);
    assert_eq!(queued.status, Err(RBusError::ConfirmationRequired));
    let id = approval_id(&queued);
    assert_eq!(approve(&mut engine, id, 11).status, Ok(()));

    let mut appended = reviewed.clone();
    appended
        .args
        .push((String::from("append"), Value::Bool(true)));
    let mut other_version = reviewed.clone();
    other_version.expected_version = Some(1);
    for swapped in [
        vfs_write_req("/work/alpha/doc.txt", "something else\n", None, None),
        appended,
        other_version,
    ] {
        let refused = engine.handle_call(AGENT, &swapped, 12);
        assert_eq!(refused.status, Err(RBusError::ConfirmationRequired));
        assert_ne!(approval_id(&refused), id);
        // Repeating the same call keeps pointing at its own pending ticket.
        assert_eq!(
            approval_id(&engine.handle_call(AGENT, &swapped, 13)),
            approval_id(&refused)
        );
    }
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"initial alpha content\n"
    );

    // Fields without meaning for the effect do not make it a different call.
    let mut same = reviewed;
    same.confirmed = true;
    same.idempotency_key = Some(77);
    assert_eq!(engine.handle_call(AGENT, &same, 14).status, Ok(()));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"reviewed\n"
    );
}

#[test]
fn a_ticket_keeps_secrets_out_of_the_queue_listing_and_the_audit_log() {
    let mut engine = seeded_engine();
    required(&mut engine, "keyring", ActionMask::ALL);
    let set = |secret: &str| {
        call(
            "keyring",
            "set",
            "service:keyring",
            &[
                ("app", s("mail")),
                ("key", s("token")),
                ("value", s(secret)),
            ],
        )
    };
    let queued = engine.handle_call(AGENT, &set("hunter2-secret"), 10);
    assert_eq!(queued.status, Err(RBusError::ConfirmationRequired));
    let id = approval_id(&queued);
    let listed = engine.handle_call(ADMIN, &call("approval", "list", "", &[]), 11);
    let audit = format!("{:?}", engine.audit_log().entries());
    for text in [format!("{listed:?}"), audit] {
        assert!(!text.contains("hunter2"), "{text}");
    }
    assert_eq!(approve(&mut engine, id, 12).status, Ok(()));
    // Yet another secret under the same label needs its own approval.
    assert_eq!(
        engine.handle_call(AGENT, &set("attacker-token"), 13).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn a_call_too_large_to_keep_is_not_queued() {
    let mut engine = seeded_engine();
    required(&mut engine, "/work", ActionMask::WRITE);
    let big = vfs_write_req("/work/big.txt", &"x".repeat(40_000), None, None);
    let refused = engine.handle_call(AGENT, &big, 10);
    assert_eq!(refused.status, Err(RBusError::TooLarge));
    let list = engine.handle_call(ADMIN, &call("approval", "list", "", &[]), 11);
    assert_eq!(list_len(&list, "entries"), 0);
}

#[test]
fn ticket_labels_name_what_distinguishes_the_request() {
    let mut engine = sandbox_engine();
    grant(&mut engine, AGENT, "/work", SANDBOX);
    assert_eq!(
        engine
            .handle_call(AGENT, &mission_create("/work"), 5)
            .status,
        Ok(())
    );
    let unconfirmed: Vec<GrantId> = engine
        .authority()
        .list_grants()
        .iter()
        .filter(|grant| grant.subject == AGENT.subject)
        .map(|grant| grant.id)
        .collect();
    for id in unconfirmed {
        engine.handle_grant_revoke(ADMIN, id, 6).unwrap();
    }
    required(&mut engine, "/work", ActionMask::ALL);
    for service in ["pkg", "sys", "mission"] {
        required(&mut engine, service, ActionMask::ALL);
    }
    let snap = |action: &str| call("snap", action, "/work", &[("name", s("nightly"))]);
    let cases = [
        (
            call(
                "vfs",
                "tar_create",
                "/work/out.tgz",
                &[("source", s("/work/src"))],
            ),
            vec!["/work/out.tgz", "/work/src"],
        ),
        (
            call(
                "vfs",
                "tar_extract",
                "/work/dest",
                &[("archive", s("/work/in.tgz"))],
            ),
            vec!["/work/in.tgz", "/work/dest"],
        ),
        (snap("create"), vec!["create", "nightly", "/work"]),
        (snap("rollback"), vec!["rollback", "nightly", "/work"]),
        (snap("delete"), vec!["delete", "nightly", "/work"]),
        (
            mission_step(1, "delete", "/work/a.txt"),
            vec!["mission/1", "delete", "/work/a.txt"],
        ),
        (
            call(
                "pkg",
                "install",
                "service:pkg",
                &[
                    ("path", s("/packages/a.rpkg")),
                    ("pubkey_path", s("/work/k")),
                ],
            ),
            vec!["install", "/packages/a.rpkg", "/work/k"],
        ),
        (
            call(
                "pkg",
                "rollback",
                "service:pkg",
                &[("name", s("pkg-pre-7"))],
            ),
            vec!["rollback", "pkg-pre-7"],
        ),
        (
            call("sys", "launch_app", "service:sys", &[("app", s("store"))]),
            vec!["launch", "store"],
        ),
    ];
    for (n, (req, expected)) in cases.into_iter().enumerate() {
        let tick = 10 + n as u64;
        let queued = engine.handle_call(AGENT, &req, tick);
        assert_eq!(
            queued.status,
            Err(RBusError::ConfirmationRequired),
            "{}.{}",
            req.service,
            req.action
        );
        let id = approval_id(&queued);
        let label = ticket_field(&mut engine, id, "resource", tick);
        for part in expected {
            assert!(label.contains(part), "{label} lacks {part}");
        }
        let deny = call("approval", "deny", "", &[("id", Value::U64(id))]);
        assert_eq!(engine.handle_call(ADMIN, &deny, tick).status, Ok(()));
    }
}

#[test]
fn a_write_ticket_shows_the_real_path_and_tells_contents_apart() {
    let mut engine = sandbox_engine();
    required(&mut engine, "/work", ActionMask::WRITE);
    let mut label = |path: &str, content: &str, append: bool| {
        let args = [
            ("path", s(path)),
            ("content", s(content)),
            ("append", Value::Bool(append)),
        ];
        let queued = engine.handle_call(AGENT, &call("vfs", "write", path, &args), 10);
        ticket_field(&mut engine, approval_id(&queued), "resource", 10)
    };
    let one = label("/work/./././keys.txt", "one", false);
    assert_eq!(
        one,
        r#""/work/keys.txt" (3 bytes, sha256 7692c3ad3540bb80)"#
    );
    assert_ne!(label("/work/keys.txt", "two", false), one);
    assert_eq!(
        label("/work/keys.txt", "one", true),
        r#""/work/keys.txt" (append 3 bytes, sha256 7692c3ad3540bb80)"#
    );
}

#[test]
fn an_archive_ticket_covers_the_required_read_on_the_other_end() {
    for destination in [ConfirmationPolicy::Required, ConfirmationPolicy::None] {
        let mut engine = seeded_engine();
        grant_with(
            &mut engine,
            AGENT,
            "/work/beta",
            ActionMask::READ | ActionMask::WRITE,
            destination,
            None,
        );
        required(&mut engine, "/work/alpha", ActionMask::READ);
        let create = call(
            "vfs",
            "tar_create",
            "/work/beta/a.tgz",
            &[("source", s("/work/alpha/doc.txt"))],
        );
        let queued = engine.handle_call(AGENT, &create, 10);
        assert_eq!(queued.status, Err(RBusError::ConfirmationRequired));
        let id = approval_id(&queued);
        assert_eq!(approve(&mut engine, id, 11).status, Ok(()));
        // One approval is enough and is not spent on a call that then fails.
        assert_eq!(engine.handle_call(AGENT, &create, 12).status, Ok(()));
        assert!(engine.fs().files.contains_key("/work/beta/a.tgz"));

        // Reading an archive outside every grant is refused without a ticket.
        let extract = call(
            "vfs",
            "tar_extract",
            "/work/beta/out",
            &[("archive", s("/etc/secrets.tgz"))],
        );
        let refused = engine.handle_call(AGENT, &extract, 13);
        assert_eq!(refused.status, Err(RBusError::Denied));
    }
}

#[test]
fn a_screenshot_ticket_covers_the_file_it_writes() {
    let mut engine = seeded_engine();
    engine.attach_ui(alloc::boxed::Box::new(super::tests_ui::MockUi::new()));
    grant(&mut engine, AGENT, "ui", ActionMask::WRITE);
    required(&mut engine, "/work", ActionMask::WRITE);
    let shot = call(
        "ui",
        "screenshot",
        "service:ui",
        &[("path", s("/work/shot.png"))],
    );
    // ui.screenshot captures the whole desktop framebuffer and requires ui:ADMIN.
    assert_eq!(
        engine.handle_call(AGENT, &shot, 9).status,
        Err(RBusError::Denied)
    );
    grant(&mut engine, AGENT, "ui", ActionMask::ADMIN);
    let queued = engine.handle_call(AGENT, &shot, 10);
    assert_eq!(queued.status, Err(RBusError::ConfirmationRequired));
    let id = approval_id(&queued);
    assert!(ticket_field(&mut engine, id, "resource", 11).contains("/work/shot.png"));
    assert_eq!(approve(&mut engine, id, 11).status, Ok(()));
    assert_eq!(engine.handle_call(AGENT, &shot, 12).status, Ok(()));
    assert!(engine.fs().files.contains_key("/work/shot.png"));
}

// --- Mission and branch ownership ---------------------------------------------------------

#[test]
fn mission_branch_names_are_reserved() {
    let mut engine = sandbox_engine();
    grant(&mut engine, AGENT, "/work", SANDBOX);
    assert_eq!(
        engine
            .handle_call(AGENT, &mission_create("/work"), 10)
            .status,
        Ok(())
    );
    let plan = call(
        "workflow",
        "run_plan",
        "/work",
        &[
            ("name", s("p")),
            ("branch", s("mission-8")),
            ("steps", s(r#"[{"op":"diff"}]"#)),
        ],
    );
    for req in [
        branch_create("mission-7", "/work"),
        call("branch", "discard", "/work", &[("branch", s("mission-1"))]),
        stage_rule("r", "/work", "mission-9"),
        plan,
    ] {
        for who in [AGENT, ADMIN] {
            let refused = engine.handle_call(who, &req, 11);
            assert_eq!(
                refused.status,
                Err(RBusError::Denied),
                "{}.{}",
                req.service,
                req.action
            );
            assert_eq!(detail(&refused), Some("reserved_branch_name"));
        }
    }
}

#[test]
fn a_mission_ignores_a_branch_that_is_not_its_own() {
    for (owner, scope) in [(OTHER, "/work"), (AGENT, "/")] {
        let mut engine = sandbox_engine();
        grant(&mut engine, AGENT, "/", SANDBOX);
        assert_eq!(
            engine
                .handle_call(AGENT, &mission_create("/work"), 10)
                .status,
            Ok(())
        );
        // Somebody else's branch cannot directly overwrite AGENT's closed branch name;
        // simulate prior table eviction so mission_branch() defense-in-depth is still verified.
        engine
            .branches
            .discard("mission-1", AGENT.subject, true)
            .unwrap();
        if owner.subject != AGENT.subject {
            assert_eq!(
                engine.branches.create(
                    "mission-1",
                    owner.subject,
                    MAX_BRANCHES,
                    scope,
                    String::from("b"),
                    11,
                ),
                Err(RBusError::Conflict)
            );
            engine.branches.drop_closed("mission-1");
        }
        engine
            .branches
            .create(
                "mission-1",
                owner.subject,
                MAX_BRANCHES,
                scope,
                String::from("b"),
                11,
            )
            .unwrap();
        engine
            .branches
            .stage_write(
                "mission-1",
                owner.subject,
                false,
                "/work/a.txt",
                b"planted\n".to_vec(),
                1,
            )
            .unwrap();
        let id = ("mission_id", Value::U64(1));
        for req in [
            call("mission", "diff", "", core::slice::from_ref(&id)),
            mission_step(1, "read", "/work/a.txt"),
            mission_step(1, "write", "/work/a.txt"),
            call("mission", "merge", "", &[id]),
        ] {
            let refused = engine.handle_call(ADMIN, &req, 12);
            assert_eq!(refused.status, Err(RBusError::Conflict), "{}", req.action);
            assert_eq!(detail(&refused), Some("mission_branch_mismatch"));
        }
        assert_eq!(engine.fs().files.get("/work/a.txt").unwrap(), b"alpha\n");
    }
}

#[test]
fn a_trigger_rule_stages_only_inside_its_own_prefix() {
    let mut engine = sandbox_engine();
    engine.fs.mkdir("/work/inbox").unwrap();
    grant(&mut engine, AGENT, "/work/inbox", SANDBOX);
    let rule = stage_rule("watch", "/work/inbox", "auto");
    assert_eq!(engine.handle_call(AGENT, &rule, 10).status, Ok(()));
    let write = vfs_write_req("/work/inbox/n.txt", "one\n", None, None);
    assert_eq!(engine.handle_call(ADMIN, &write, 11).status, Ok(()));
    let branch = engine.branches.get("auto").unwrap();
    assert_eq!(branch.scope_prefix, "/work/inbox");
    let staged: Vec<&String> = branch.staged.keys().collect();
    assert_eq!(staged, ["/work/inbox/.wf-watch.txt"]);
}

#[test]
fn a_subject_holds_at_most_four_open_branches_missions_included() {
    let mut engine = sandbox_engine();
    for who in [AGENT, OTHER] {
        grant(&mut engine, who, "/work", SANDBOX);
    }
    for name in ["a", "b", "c"] {
        let req = branch_create(name, "/work");
        assert_eq!(engine.handle_call(AGENT, &req, 10).status, Ok(()));
    }
    assert_eq!(
        engine
            .handle_call(AGENT, &mission_create("/work"), 11)
            .status,
        Ok(())
    );
    let snapshots = engine.fs().snapshots.len();
    for req in [branch_create("d", "/work"), mission_create("/work")] {
        assert_eq!(
            engine.handle_call(AGENT, &req, 12).status,
            Err(RBusError::Full),
            "{}",
            req.service
        );
    }
    // A refused branch leaves no snapshot behind, and nobody else is affected.
    assert_eq!(engine.fs().snapshots.len(), snapshots);
    let other = branch_create("d", "/work");
    assert_eq!(engine.handle_call(OTHER, &other, 13).status, Ok(()));
    let discard = call("branch", "discard", "/work", &[("branch", s("a"))]);
    assert_eq!(engine.handle_call(AGENT, &discard, 14).status, Ok(()));
    let again = branch_create("e", "/work");
    assert_eq!(engine.handle_call(AGENT, &again, 15).status, Ok(()));
}

#[test]
fn administrators_are_bound_only_by_the_size_of_the_branch_table() {
    let mut engine = sandbox_engine();
    engine.note_admin_client(ADMIN.subject.pid);
    for n in 0..MAX_BRANCHES {
        let req = branch_create(&format!("b{n}"), "/work");
        assert_eq!(engine.handle_call(ADMIN, &req, 10).status, Ok(()), "{n}");
    }
    let req = branch_create("one-more", "/work");
    assert_eq!(
        engine.handle_call(ADMIN, &req, 11).status,
        Err(RBusError::Full)
    );
}

#[test]
fn a_departed_or_revoked_subject_leaves_only_its_staged_work() {
    for revoke in [false, true] {
        let mut engine = sandbox_engine();
        grant(&mut engine, AGENT, "/work", SANDBOX);
        let define = call(
            "workflow",
            "define",
            "/work",
            &[("name", s("wf")), ("steps", s(r#"[{"op":"diff"}]"#))],
        );
        for req in [
            branch_create("empty", "/work"),
            branch_create("staged", "/work"),
            branch_write("staged", "/work/b.txt"),
            mission_create("/work"),
            mission_create("/work"),
            mission_step(2, "write", "/work/a.txt"),
            stage_rule("watch", "/work", "auto"),
            define,
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &req, 10).status,
                Ok(()),
                "{}.{}",
                req.service,
                req.action
            );
        }
        if revoke {
            engine
                .handle_revoke_subject(ADMIN, AGENT.subject, 11)
                .unwrap();
        } else {
            engine.client_disconnected(AGENT.subject);
        }
        for (name, state) in [
            ("empty", "discarded"),
            ("mission-1", "discarded"),
            ("staged", "open"),
            ("mission-2", "open"),
        ] {
            let branch = engine.branches.get(name).unwrap();
            assert_eq!(branch.state.as_str(), state, "{name}");
        }
        assert_eq!(
            engine.missions.get(1).unwrap().state.as_str(),
            "rolled_back"
        );
        assert_eq!(engine.missions.get(2).unwrap().state.as_str(), "open");
        assert!(engine.workflows.rules().is_empty());
        assert!(engine.workflows.defs().is_empty());

        // The administrator can still review and merge what was staged.
        let merge = call("mission", "merge", "", &[("mission_id", Value::U64(2))]);
        assert_eq!(engine.handle_call(ADMIN, &merge, 12).status, Ok(()));
        assert_eq!(engine.fs().files.get("/work/a.txt").unwrap(), b"new\n");
    }
}

#[test]
fn only_the_last_connection_of_a_subject_ends_its_state() {
    let mut engine = sandbox_engine();
    grant(&mut engine, AGENT, "/work", SANDBOX);
    let create = branch_create("empty", "/work");
    assert_eq!(engine.handle_call(AGENT, &create, 10).status, Ok(()));
    let state =
        |engine: &BrokerEngine<MockFs>| engine.branches.get("empty").unwrap().state.as_str();

    // One of two connections closes; so does a connection of somebody else.
    engine.connection_closed(AGENT.subject, [OTHER.subject, AGENT.subject].into_iter());
    engine.connection_closed(OTHER.subject, [AGENT.subject].into_iter());
    assert_eq!(state(&engine), "open");
    engine.connection_closed(AGENT.subject, [OTHER.subject].into_iter());
    assert_eq!(state(&engine), "discarded");
}

// --- P0 #1: service:sys WRITE escalation --------------------------------------------------

#[test]
fn sys_write_cannot_launch_power_install_timezone_or_eject() {
    let mut engine = seeded_engine();
    grant(
        &mut engine,
        AGENT,
        "sys",
        ActionMask::READ | ActionMask::WRITE,
    );
    // Copilot's actual service:sys grant is READ-only.
    grant(&mut engine, OTHER, "sys", ActionMask::READ);

    let privileged = [
        call(
            "sys",
            "launch_app",
            "service:sys",
            &[("app", s("terminal"))],
        ),
        call("sys", "power", "service:sys", &[("action", s("poweroff"))]),
        call(
            "sys",
            "install_start",
            "service:sys",
            &[("plan", s("disk_driver=nvme\n"))],
        ),
        call(
            "sys",
            "set_timezone",
            "service:sys",
            &[("timezone", s("UTC")), ("tz_offset_min", s("0"))],
        ),
        call("sys", "eject_usb", "service:sys", &[]),
    ];
    for who in [AGENT, OTHER] {
        for req in &privileged {
            assert_eq!(
                engine.handle_call(who, req, 10).status,
                Err(RBusError::Denied),
                "pid={} must be denied sys.{}",
                who.subject.pid,
                req.action
            );
        }
    }
    // Copilot with sys:READ cannot queue sys.open_file either.
    assert_eq!(
        engine
            .handle_call(OTHER, &open_file("/work/notes.txt"), 11)
            .status,
        Err(RBusError::Denied)
    );

    // EXEC allows sys.launch_app only; power/install/timezone/eject still require ADMIN.
    grant(&mut engine, AGENT, "sys", ActionMask::EXEC);
    assert_eq!(engine.handle_call(AGENT, &privileged[0], 12).status, Ok(()));
    for req in &privileged[1..] {
        assert_eq!(
            engine.handle_call(AGENT, req, 13).status,
            Err(RBusError::Denied),
            "EXEC alone must not allow sys.{}",
            req.action
        );
    }

    // System apps granted service:sys ADMIN may invoke power/install/timezone/eject,
    // while supervisor-only broker endpoints still require caller.is_admin.
    grant(&mut engine, AGENT, "sys", ActionMask::ADMIN);
    for req in &privileged[1..] {
        assert_eq!(
            engine.handle_call(AGENT, req, 14).status,
            Ok(()),
            "service:sys ADMIN should allow sys.{}",
            req.action
        );
    }
    assert_eq!(
        engine
            .handle_call(AGENT, &call("sys", "poll_control", "service:sys", &[]), 15)
            .status,
        Err(RBusError::Denied)
    );
}

// --- P0 #2: pkg.repo_list & pkg.check_update SSRF + pubkey_path VFS oracle ----------------

#[test]
fn pkg_repo_list_and_check_update_enforce_egress_and_pubkey_scope() {
    use crate::app_firewall::AppEgressMode;
    use crate::net_client::HttpsResult;
    use alloc::boxed::Box;
    use alloc::rc::Rc;
    use core::cell::Cell;
    use rustic_net::{HttpMethod, Protocol};
    use rustic_pkg::{Package, PkgFile, RepoEntry, RepoIndex};

    struct CountingRepoNet {
        body: Vec<u8>,
        calls: Rc<Cell<usize>>,
    }

    impl NetBackend for CountingRepoNet {
        fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
            Ok((0, 0))
        }
        fn allow_egress(
            &mut self,
            _: Option<&str>,
            _: Protocol,
            _: u16,
            _: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            Ok(1)
        }
        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            Ok(())
        }
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Ok([10, 0, 2, 2])
        }
        fn https_request(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            _: &str,
            _: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            self.calls.set(self.calls.get() + 1);
            Ok(HttpsResult {
                status: 200,
                body: self.body.clone(),
                is_h2: false,
                reused: false,
            })
        }
    }

    let seed = [0x51u8; 32];
    let pkg = Package::create_signed(
        &seed,
        "sys-update",
        "5.1.0",
        vec![PkgFile {
            path: String::from("/etc/rustic-version"),
            executable: false,
            bytes: b"5.1.0\n".to_vec(),
        }],
    )
    .unwrap();
    let pkg_bytes = pkg.encode();
    let repo = RepoIndex::create_signed(
        &seed,
        "stable",
        vec![RepoEntry {
            name: String::from("sys-update"),
            version: String::from("5.1.0"),
            path: String::from("/repo/sys-update.rpkg"),
            sha256: rustic_crypto::sha256(&pkg_bytes),
            size_bytes: pkg_bytes.len() as u64,
        }],
    )
    .unwrap();

    let calls = Rc::new(Cell::new(0usize));
    let mut engine = seeded_engine();
    engine
        .fs
        .seed_file(DEFAULT_PKG_PUBKEY_PATH, &pkg.signer_pubkey);
    engine.fs.seed_file("/work/custom.pub", &pkg.signer_pubkey);
    engine.fs.seed_file("/etc/shadow.cfg", &[0xAA; 32]);
    engine.attach_net(Box::new(CountingRepoNet {
        body: repo.encode(),
        calls: Rc::clone(&calls),
    }));

    let repo_list = call(
        "pkg",
        "repo_list",
        "service:pkg",
        &[
            ("host", s("repo.rustic.test")),
            ("port", Value::U64(443)),
            ("path", s("/repo/index.sig")),
        ],
    );
    let check_update = call(
        "pkg",
        "check_update",
        "service:pkg",
        &[("host", s("repo.rustic.test")), ("port", Value::U64(443))],
    );

    // 1. pkg:READ alone cannot trigger outbound HTTPS requests.
    grant(&mut engine, AGENT, "pkg", ActionMask::READ);
    for req in [&repo_list, &check_update] {
        assert_eq!(
            engine.handle_call(AGENT, req, 10).status,
            Err(RBusError::Denied)
        );
    }
    assert_eq!(calls.get(), 0);

    // 2. With net:READ, AppFirewall Deny blocks both pkg.repo_list and pkg.check_update.
    grant(&mut engine, AGENT, "net", ActionMask::READ);
    engine
        .app_firewall
        .set_pid_policy(AGENT.subject.pid, AppEgressMode::Deny)
        .unwrap();
    for req in [&repo_list, &check_update] {
        let resp = engine.handle_call(AGENT, req, 11);
        assert_eq!(resp.status, Err(RBusError::Denied));
        assert_eq!(detail(&resp), Some("app_egress_denied"));
    }
    assert_eq!(calls.get(), 0);

    // 3. AllowHost permits only the matching repo host; other hosts are still blocked.
    engine
        .app_firewall
        .set_pid_policy(
            AGENT.subject.pid,
            AppEgressMode::AllowHost {
                host: String::from("repo.rustic.test"),
                port: 443,
            },
        )
        .unwrap();
    let other_host = call(
        "pkg",
        "repo_list",
        "service:pkg",
        &[
            ("host", s("internal.lan")),
            ("port", Value::U64(443)),
            ("path", s("/repo/index.sig")),
        ],
    );
    let blocked = engine.handle_call(AGENT, &other_host, 12);
    assert_eq!(blocked.status, Err(RBusError::Denied));
    assert_eq!(detail(&blocked), Some("app_egress_denied"));
    assert_eq!(calls.get(), 0);

    assert_eq!(engine.handle_call(AGENT, &repo_list, 13).status, Ok(()));
    assert_eq!(engine.handle_call(AGENT, &check_update, 14).status, Ok(()));
    assert_eq!(calls.get(), 2);

    // 4. pubkey_path VFS oracle: non-admin without pkg:ADMIN cannot override pubkey_path
    //    even for a readable file, nor probe /etc/shadow.cfg.
    grant(&mut engine, AGENT, "/work", ActionMask::READ);
    for pk in ["/etc/shadow.cfg", "/work/custom.pub"] {
        let probe = call(
            "pkg",
            "repo_list",
            "service:pkg",
            &[
                ("host", s("repo.rustic.test")),
                ("port", Value::U64(443)),
                ("path", s("/repo/index.sig")),
                ("pubkey_path", s(pk)),
            ],
        );
        assert_eq!(
            engine.handle_call(AGENT, &probe, 15).status,
            Err(RBusError::Denied),
            "pubkey_path={pk} without pkg:ADMIN must be denied"
        );
    }
    // Even with pkg:ADMIN (e.g. Store), an unreadable path (/etc/shadow.cfg) is denied,
    // while a readable custom key (/work/custom.pub) is permitted.
    grant(&mut engine, AGENT, "pkg", ActionMask::ADMIN);
    let shadow_probe = call(
        "pkg",
        "check_update",
        "service:pkg",
        &[
            ("host", s("repo.rustic.test")),
            ("port", Value::U64(443)),
            ("pubkey_path", s("/etc/shadow.cfg")),
        ],
    );
    assert_eq!(
        engine.handle_call(AGENT, &shadow_probe, 16).status,
        Err(RBusError::Denied)
    );
    let custom_ok = call(
        "pkg",
        "check_update",
        "service:pkg",
        &[
            ("host", s("repo.rustic.test")),
            ("port", Value::U64(443)),
            ("pubkey_path", s("/work/custom.pub")),
        ],
    );
    assert_eq!(engine.handle_call(AGENT, &custom_ok, 17).status, Ok(()));
}

// --- P0 #3: PlanStep::SnapCreate root snapshot & reserved prefix enforcement --------------

#[test]
fn workflow_snap_create_requires_root_snapshot_and_rejects_reserved_prefixes() {
    let mut engine = sandbox_engine();
    engine.note_admin_client(ADMIN.subject.pid);
    grant(&mut engine, AGENT, "/work", SANDBOX);

    let snap_step = |name: &str| format!(r#"[{{"op":"snap.create","name":"{name}"}}]"#);
    let run_plan = |branch: &str, name: &str| {
        call(
            "workflow",
            "run_plan",
            "/work",
            &[
                ("name", s("snap-plan")),
                ("branch", s(branch)),
                ("steps", s(&snap_step(name))),
            ],
        )
    };
    let define = |wf: &str, name: &str| {
        call(
            "workflow",
            "define",
            "/work",
            &[
                ("name", s(wf)),
                ("scope", s("/work")),
                ("steps", s(&snap_step(name))),
            ],
        )
    };

    // 1. /work SNAPSHOT alone cannot create root snapshots via run_plan or define.
    assert_eq!(
        engine
            .handle_call(AGENT, &run_plan("b1", "user-snap"), 10)
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &define("wf1", "user-snap"), 11)
            .status,
        Err(RBusError::Denied)
    );
    // Nor by running an admin-defined workflow that contains PlanStep::SnapCreate.
    assert_eq!(
        engine
            .handle_call(ADMIN, &define("admin-snap", "user-snap"), 12)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call("workflow", "run", "/work", &[("name", s("admin-snap"))]),
                13
            )
            .status,
        Err(RBusError::Denied)
    );
    assert!(!engine.fs().snapshots.contains_key("user-snap"));

    // 2. Even with / SNAPSHOT, reserved snapshot prefixes are rejected for non-admins.
    grant(&mut engine, AGENT, "/", ActionMask::SNAPSHOT);
    for bad in ["~internal", "mission-base-9", "br-base-9"] {
        assert!(
            engine
                .handle_call(AGENT, &run_plan("b2", bad), 14)
                .status
                .is_err(),
            "run_plan must reject reserved snapshot {bad}"
        );
        assert!(
            engine
                .handle_call(AGENT, &define("wf-bad", bad), 15)
                .status
                .is_err(),
            "define must reject reserved snapshot {bad}"
        );
        assert!(!engine.fs().snapshots.contains_key(bad));
    }
    // Admin-defined workflow with reserved prefix cannot be executed by non-admin either.
    assert_eq!(
        engine
            .handle_call(ADMIN, &define("admin-reserved", "mission-base-77"), 16)
            .status,
        Ok(())
    );
    let refused = engine.handle_call(
        AGENT,
        &call("workflow", "run", "/work", &[("name", s("admin-reserved"))]),
        17,
    );
    assert_eq!(refused.status, Err(RBusError::Denied));
    assert_eq!(detail(&refused), Some("reserved_snapshot_name"));

    // 3. With / SNAPSHOT and a non-reserved name, both run_plan and define+run succeed.
    assert_eq!(
        engine
            .handle_call(AGENT, &run_plan("b3", "ok-plan-snap"), 18)
            .status,
        Ok(())
    );
    assert!(engine.fs().snapshots.contains_key("ok-plan-snap"));
    assert_eq!(
        engine
            .handle_call(AGENT, &define("wf-ok", "ok-wf-snap"), 19)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call("workflow", "run", "/work", &[("name", s("wf-ok"))]),
                20
            )
            .status,
        Ok(())
    );
    assert!(engine.fs().snapshots.contains_key("ok-wf-snap"));
}

// --- P2 edge cases: approvals, idempotency, PTY conflicts, disconnect, branch/mission ----

#[test]
fn approval_cap_counts_live_approved_and_pending_tickets_together() {
    let mut engine = seeded_engine();
    required(&mut engine, "/work", ActionMask::WRITE | ActionMask::CREATE);

    let write_i = |i: usize| vfs_write_req(&format!("/work/cap-{i}.txt"), "v", None, None);

    // Queue 4 tickets and approve all 4 (leaving them live and unconsumed).
    let mut approved_ids = Vec::new();
    for i in 0..4 {
        let resp = engine.handle_call(AGENT, &write_i(i), 10 + i as u64);
        assert_eq!(resp.status, Err(RBusError::ConfirmationRequired));
        let id = approval_id(&resp);
        approve(&mut engine, id, 20 + i as u64);
        approved_ids.push(id);
    }
    // Queue 4 more pending tickets -> total live tickets for AGENT reaches cap (8).
    for i in 4..8 {
        let resp = engine.handle_call(AGENT, &write_i(i), 30 + i as u64);
        assert_eq!(resp.status, Err(RBusError::ConfirmationRequired));
    }
    // A 9th distinct ticket must be rejected (cannot starve the 64-slot table with approved tickets).
    let over = engine.handle_call(AGENT, &write_i(8), 40);
    assert_eq!(over.status, Err(RBusError::Full));
    assert_eq!(detail(&over), Some("too_many_pending_approvals"));

    // Consuming one approved ticket frees a live slot so a new pending ticket succeeds.
    assert_eq!(engine.handle_call(AGENT, &write_i(0), 41).status, Ok(()));
    assert_eq!(
        engine.handle_call(AGENT, &write_i(8), 42).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn idempotency_is_bound_to_canonical_call_and_replays_before_consuming_approval() {
    let mut engine = seeded_engine();
    let gid = engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::workspace("/work").unwrap(),
        ActionMask::WRITE | ActionMask::CREATE,
        rustic_rbus::AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        1,
        None,
        None,
    );

    let req_a = vfs_write_req("/work/idem-a.txt", "first", None, Some(777));
    let pending = engine.handle_call(AGENT, &req_a, 10);
    assert_eq!(pending.status, Err(RBusError::ConfirmationRequired));
    let id1 = approval_id(&pending);
    approve(&mut engine, id1, 11);

    // First approved execution consumes ticket #1 and stores idempotency entry.
    let first = engine.handle_call(AGENT, &req_a, 12);
    assert_eq!(first.status, Ok(()));

    // Replaying the exact same call + idempotency key succeeds from cache WITHOUT queueing
    // a new pending ticket or needing another approval.
    let before_approvals = engine.approvals.len();
    let replay = engine.handle_call(AGENT, &req_a, 13);
    assert_eq!(replay.status, Ok(()));
    assert_eq!(replay.new_version, first.new_version);
    assert_eq!(engine.approvals.len(), before_approvals);

    // Even if a fresh approved ticket exists for the same call (e.g., queued without an
    // idempotency key), replaying the idempotent call returns from cache BEFORE consuming it.
    let req_a_unkeyed = vfs_write_req("/work/idem-a.txt", "first", None, None);
    let pending2 = engine.handle_call(AGENT, &req_a_unkeyed, 13);
    assert_eq!(pending2.status, Err(RBusError::ConfirmationRequired));
    let id2 = approval_id(&pending2);
    approve(&mut engine, id2, 14);
    let replay2 = engine.handle_call(AGENT, &req_a, 15);
    assert_eq!(replay2.status, Ok(()));
    assert_eq!(replay2.new_version, first.new_version);
    assert_eq!(
        ticket_field(&mut engine, id2, "state", 15),
        "approved",
        "idempotent replay must not consume an unrelated approved ticket"
    );

    // Reusing the same idempotency key for a different path/args must NOT replay.
    let req_b = vfs_write_req("/work/idem-b.txt", "second", None, Some(777));
    let diff = engine.handle_call(AGENT, &req_b, 16);
    assert_eq!(
        diff.status,
        Err(RBusError::ConfirmationRequired),
        "reusing an idempotency key for a different path/args must not replay"
    );
    assert!(!engine.fs().files.contains_key("/work/idem-b.txt"));

    // Once the live grant is revoked, idempotent replay must still be denied.
    engine.revoke_grant(gid, 17).unwrap();
    assert_eq!(
        engine.handle_call(AGENT, &req_a, 18).status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn pty_spawn_rejects_conflicts_and_disconnect_cleans_up_pending_state() {
    let mut engine = terminal_engine();
    grant(&mut engine, AGENT, "/work", EDIT);
    grant(&mut engine, AGENT, "sys", ActionMask::WRITE);
    grant(&mut engine, OTHER, "pty", EDIT.union(ActionMask::DELETE));
    grant(&mut engine, OTHER, "/work", EDIT);

    // OTHER opens PTY #2 while AGENT already owns PTY #1.
    let open = call("pty", "open", "service:pty", &[]);
    assert_eq!(engine.handle_call(OTHER, &open, 3).status, Ok(()));

    // AGENT queues pending_spawn, pending_open, and owns a net stream.
    assert_eq!(
        engine
            .handle_call(AGENT, &pty_spawn("/work/a.txt"), 4)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &open_file("/work/a.txt"), 5)
            .status,
        Ok(())
    );
    engine.net_stream_owners.insert(99, AGENT.subject);

    // OTHER cannot clobber AGENT's unpolled pending_spawn.
    let other_spawn = call(
        "pty",
        "spawn",
        "service:pty",
        &[
            ("pty_id", Value::U64(2)),
            ("program", s("/bin/edit.elf")),
            ("args", s("/work/b.txt")),
        ],
    );
    assert_eq!(
        engine.handle_call(OTHER, &other_spawn, 6).status,
        Err(RBusError::Conflict)
    );
    assert!(engine.pty.has_pending_spawn());

    // Disconnecting AGENT clears pending_spawn, pending_open, and net_stream_owners.
    engine.client_disconnected(AGENT.subject);
    assert!(!engine.pty.has_pending_spawn());
    assert!(engine.sys.pending_open.is_none());
    assert!(!engine.net_stream_owners.contains_key(&99));

    // Now OTHER can spawn cleanly on PTY #2; once a slave is bound, another spawn conflicts.
    assert_eq!(engine.handle_call(OTHER, &other_spawn, 7).status, Ok(()));
    let _ = engine.pty.take_pending_spawn();
    let bind_slave = call(
        "pty",
        "bind_slave",
        "service:pty",
        &[("pty_id", Value::U64(2)), ("pid", Value::U64(555))],
    );
    assert_eq!(engine.handle_call(ADMIN, &bind_slave, 8).status, Ok(()));
    assert_eq!(
        engine.handle_call(OTHER, &other_spawn, 9).status,
        Err(RBusError::Conflict)
    );
}

#[test]
fn branch_workflow_and_mission_p2_vault_overwrite_snapshot_and_rollback_invariants() {
    let mut engine = sandbox_engine();
    engine.note_admin_client(ADMIN.subject.pid);
    grant(&mut engine, AGENT, "/work", SANDBOX);
    grant(&mut engine, OTHER, "/work", SANDBOX);

    // 1. /vault is rejected in branch.create and workflow.run_plan (even for admin).
    let vault_br = engine.handle_call(ADMIN, &branch_create("vbr", "/vault"), 10);
    assert_eq!(vault_br.status, Err(RBusError::Denied));
    assert_eq!(detail(&vault_br), Some("vault_scope_forbidden"));

    let vault_plan = call(
        "workflow",
        "run_plan",
        "/vault",
        &[
            ("name", s("vp")),
            ("branch", s("vplan")),
            (
                "steps",
                s(r#"[{"op":"branch.write","path":"/vault/x","content":"no"}]"#),
            ),
        ],
    );
    let vault_wf = engine.handle_call(ADMIN, &vault_plan, 11);
    assert_eq!(vault_wf.status, Err(RBusError::Denied));
    assert_eq!(detail(&vault_wf), Some("vault_scope_forbidden"));

    // 2. Closed branch name cannot be overwritten by a different caller, only by its owner.
    assert_eq!(
        engine
            .handle_call(AGENT, &branch_create("shared-br", "/work"), 12)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call("branch", "discard", "/work", &[("branch", s("shared-br"))]),
                13,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(OTHER, &branch_create("shared-br", "/work"), 14)
            .status,
        Err(RBusError::Conflict)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &branch_create("shared-br", "/work"), 15)
            .status,
        Ok(())
    );

    // 3. StageSummary trigger rule requires live SNAPSHOT; revoking SNAPSHOT stops staging.
    let mut snap_engine = sandbox_engine();
    snap_engine.note_admin_client(ADMIN.subject.pid);
    grant(
        &mut snap_engine,
        AGENT,
        "workflow",
        ActionMask::WRITE | ActionMask::READ,
    );
    let snap_gid = snap_engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::workspace("/work").unwrap(),
        ActionMask::SNAPSHOT,
        rustic_rbus::AutonomyMode::Delegated,
        ConfirmationPolicy::None,
        1,
        None,
        None,
    );
    grant(&mut snap_engine, AGENT, "/work", ActionMask::READ);
    assert_eq!(
        snap_engine
            .handle_call(AGENT, &stage_rule("r1", "/work", "auto-stage"), 20)
            .status,
        Ok(())
    );
    // Revoke SNAPSHOT while keeping READ: writing a live file must NOT open/stage "auto-stage".
    snap_engine.revoke_grant(snap_gid, 21).unwrap();
    assert_eq!(
        snap_engine
            .handle_call(
                ADMIN,
                &vfs_write_req("/work/trigger.txt", "hello", None, None),
                22
            )
            .status,
        Ok(())
    );
    assert!(snap_engine.branches.get("auto-stage").is_none());

    // 4. mission.create rolls back base_snapshot and AppFirewall policy when missions.insert fails.
    let mut m_engine = sandbox_engine();
    m_engine.note_admin_client(ADMIN.subject.pid);
    for i in 0..crate::mission::MAX_MISSIONS {
        let mid = m_engine.missions.alloc_id();
        m_engine
            .missions
            .insert(crate::mission::CreateMissionParams {
                id: mid,
                title: format!("m{i}"),
                branch_name: format!("mission-{mid}"),
                display_branch: format!("mission/{mid}"),
                subject: AGENT.subject,
                scope: String::from("/work"),
                base_snapshot: format!("mission-base-{mid}"),
                grant_ids: Vec::new(),
                egress_policy: crate::mission::MissionEgressPolicy::Deny,
                egress_applied: false,
                max_steps: 4,
                created_tick: 1,
                expires_tick: None,
            })
            .unwrap();
    }
    let prev_mode = crate::app_firewall::AppEgressMode::AllowHost {
        host: String::from("keep.rustic.test"),
        port: 443,
    };
    m_engine
        .app_firewall
        .set_pid_policy(AGENT.subject.pid, prev_mode.clone())
        .unwrap();
    let snaps_before = m_engine.fs().snapshots.len();
    let failed = m_engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "create",
            "/work",
            &[
                ("title", s("overflow")),
                ("scope", s("/work")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
            ],
        ),
        30,
    );
    assert_eq!(failed.status, Err(RBusError::Full));
    assert_eq!(
        m_engine.fs().snapshots.len(),
        snaps_before,
        "base_snapshot must be cleaned up when missions.insert fails"
    );
    assert_eq!(
        m_engine.app_firewall.pid_policy(AGENT.subject.pid),
        Some(prev_mode),
        "previous AppFirewall policy must be restored when missions.insert fails"
    );
}
