// SPDX-License-Identifier: Apache-2.0
//! Core authority, VFS, snapshot, audit, and package broker unit tests.

use super::mock_fs::MockFs;
use super::*;
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy};

pub(super) const ADMIN: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 2),
    is_admin: true,
};
pub(super) const AGENT: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 7),
    is_admin: false,
};

pub(super) fn seeded_engine() -> BrokerEngine<MockFs> {
    let mut fs = MockFs::new();
    fs.seed_file("/work/alpha/doc.txt", b"initial alpha content\n");
    fs.seed_file("/work/beta/secret.txt", b"top secret beta\n");
    BrokerEngine::new(fs)
}

pub(super) fn vfs_read_req(path: &str) -> CallRequest {
    CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: String::from(path),
        args: vec![(String::from("path"), Value::Str(String::from(path)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub(super) fn vfs_write_req(
    path: &str,
    content: &str,
    expected_version: Option<u64>,
    idempotency_key: Option<u64>,
) -> CallRequest {
    CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from(path),
        args: vec![
            (String::from("path"), Value::Str(String::from(path))),
            (String::from("content"), Value::Str(String::from(content))),
        ],
        expected_version,
        idempotency_key,
        confirmed: false,
    }
}

#[test]

fn default_schema_exposes_all_first_party_services_and_actions() {
    let reg = default_schema_registry();
    assert_eq!(
        reg.list_services(),
        vec![
            "vfs", "snap", "audit", "pkg", "net", "ui", "approval", "audio", "branch", "index",
            "llm", "workflow", "keyring", "session", "sys"
        ]
    );

    let vfs = reg.describe("vfs").unwrap();
    let vfs_actions: Vec<&str> = vfs.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        vfs_actions,
        vec![
            "read",
            "write",
            "list",
            "stat",
            "mkdir",
            "unlink",
            "vault_unlock",
            "vault_lock",
            "vault_status",
            "tar_create",
            "tar_extract",
            "tar_list",
        ]
    );

    let snap = reg.describe("snap").unwrap();
    let snap_actions: Vec<&str> = snap.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        snap_actions,
        vec!["create", "list", "diff", "rollback", "delete"]
    );

    let audit = reg.describe("audit").unwrap();
    let audit_actions: Vec<&str> = audit.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(audit_actions, vec!["tail", "grants", "revoke_pid"]);
    assert_eq!(audit.actions[0].required_action, ActionMask::AUDIT_READ);
    assert_eq!(audit.actions[1].required_action, ActionMask::ADMIN);
    assert_eq!(audit.actions[2].required_action, ActionMask::ADMIN);

    let pkg = reg.describe("pkg").unwrap();
    let pkg_actions: Vec<&str> = pkg.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        pkg_actions,
        vec![
            "install",
            "rollback",
            "list",
            "repo_list",
            "fetch",
            "slots",
            "upgrade",
            "health_confirm",
            "slot_rollback"
        ]
    );

    let net = reg.describe("net").unwrap();
    let net_actions: Vec<&str> = net.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        net_actions,
        vec![
            "info",
            "load_trust",
            "allow_egress",
            "clear_egress",
            "list_egress",
            "set_profile",
            "set_static",
            "dhcp",
            "dns",
            "https_get",
            "https_post",
            "ntp",
            "dns_aaaa",
            "ws_send",
            "ping6",
            "https6",
            "set_app_policy",
            "list_app_policies",
        ]
    );

    let approval = reg.describe("approval").unwrap();
    let approval_actions: Vec<&str> = approval.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(approval_actions, vec!["list", "approve", "deny"]);

    let ui = reg.describe("ui").unwrap();
    let ui_actions: Vec<&str> = ui.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        ui_actions,
        vec![
            "info",
            "windows",
            "open",
            "activate",
            "close",
            "set_scene",
            "tree",
            "action",
            "poll_event",
            "capture",
            "cursor",
            "resize",
            "poll_launch",
            "clipboard_set",
            "clipboard_get",
            "present_surface",
            "keymap",
            "theme",
            "notify",
            "status_bar",
            "screenshot",
        ]
    );

    let audio = reg.describe("audio").unwrap();
    let audio_actions: Vec<&str> = audio.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        audio_actions,
        vec!["info", "volume", "tone", "play_wav", "wav_info"]
    );
}

#[test]
fn enforces_scoped_grants_path_traversal_denial_and_admin_isolation() {
    let mut engine = seeded_engine();

    // Non-admin cannot issue/revoke/list grants or tail raw audit control op.
    let grant_payload = GrantIssuePayload {
        subject: AGENT.subject,
        scope: ResourceScope::workspace("/work/alpha").unwrap(),
        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: Some(60_000),
        snapshot_name: Some(String::from("agent-base")),
    };
    assert_eq!(
        engine
            .handle_grant_issue(AGENT, grant_payload.clone(), 10)
            .unwrap_err()
            .0,
        RBusError::Denied
    );
    assert_eq!(
        engine
            .handle_grant_revoke(AGENT, GrantId(1), 11)
            .unwrap_err()
            .0,
        RBusError::Denied
    );
    assert_eq!(
        engine
            .handle_revoke_subject(AGENT, AGENT.subject, 12)
            .unwrap_err()
            .0,
        RBusError::Denied
    );
    assert_eq!(engine.handle_grant_list(AGENT), Err(RBusError::Denied));
    assert_eq!(engine.handle_audit_tail(AGENT, 10), Err(RBusError::Denied));

    // Admin issues grant with automatic pre-grant snapshot `agent-base`.
    let (gid, _) = engine
        .handle_grant_issue(ADMIN, grant_payload, 20)
        .expect("admin grant issue");
    assert_eq!(gid, GrantId(1));
    assert!(engine.fs().snapshots.contains_key("agent-base"));

    // Agent reads authorized file -> version 1.
    let read_ok = engine.handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 21);
    assert_eq!(read_ok.status, Ok(()));
    assert_eq!(read_ok.new_version, Some(1));
    assert_eq!(
        read_ok.payload.get("content").and_then(Value::as_str),
        Some("initial alpha content\n")
    );
    assert_eq!(
        read_ok.payload.get("version").and_then(Value::as_u64),
        Some(1)
    );

    // Agent denied outside grant scope AND on path traversal.
    let denied_beta = engine.handle_call(AGENT, &vfs_read_req("/work/beta/secret.txt"), 22);
    assert_eq!(denied_beta.status, Err(RBusError::Denied));
    assert!(denied_beta.audit_seq > read_ok.audit_seq);

    let denied_traversal =
        engine.handle_call(AGENT, &vfs_read_req("/work/alpha/../beta/secret.txt"), 23);
    assert_eq!(denied_traversal.status, Err(RBusError::Denied));

    // Agent denied for ungranted actions (`DELETE`, `ROLLBACK`).
    let unlink_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("unlink"),
        resource: String::from("/work/alpha/doc.txt"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/work/alpha/doc.txt")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &unlink_req, 24).status,
        Err(RBusError::Denied)
    );

    let rollback_req = CallRequest {
        service: String::from("snap"),
        action: String::from("rollback"),
        resource: String::from("/work/alpha"),
        args: vec![(String::from("name"), Value::Str(String::from("agent-base")))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &rollback_req, 25).status,
        Err(RBusError::Denied)
    );
}

#[test]
fn optimistic_concurrency_idempotency_and_human_override_work_together() {
    let mut engine = seeded_engine();
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/alpha").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(60_000),
                snapshot_name: None,
            },
            10,
        )
        .unwrap();

    let r1 = engine.handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 11);
    assert_eq!(r1.new_version, Some(1));

    // Agent write v1 -> v2 with idempotency key 42.
    let w_req = vfs_write_req("/work/alpha/doc.txt", "agent edit 1\n", Some(1), Some(42));
    let w1 = engine.handle_call(AGENT, &w_req, 12);
    assert_eq!(w1.status, Ok(()));
    assert_eq!(w1.new_version, Some(2));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"agent edit 1\n"
    );

    // Idempotent retry of the exact same write returns prior CallResponse with no conflict.
    let w1_retry = engine.handle_call(AGENT, &w_req, 13);
    assert_eq!(w1_retry, w1);

    // Human concurrent edit bumps v2 -> v3.
    let human_write = vfs_write_req("/work/alpha/doc.txt", "human override", None, None);
    let h1 = engine.handle_call(ADMIN, &human_write, 14);
    assert_eq!(h1.status, Ok(()));
    assert_eq!(h1.new_version, Some(3));

    // Stale agent write expecting v2 fails with Conflict and preserves human content!
    let stale_req = vfs_write_req(
        "/work/alpha/doc.txt",
        "stale overwrite\n",
        Some(2),
        Some(99),
    );
    let conflict = engine.handle_call(AGENT, &stale_req, 15);
    assert_eq!(conflict.status, Err(RBusError::Conflict));
    assert_eq!(conflict.new_version, Some(3));
    assert_eq!(
        conflict
            .payload
            .get("current_version")
            .and_then(Value::as_u64),
        Some(3)
    );
    assert_eq!(
        conflict
            .payload
            .get("expected_version")
            .and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"human override"
    );

    // Verify persisted JSONL audit log recorded conflict and allowed events.
    let persisted = engine.fs().files.get(AUDIT_LOG_PATH).unwrap();
    let persisted_text = core::str::from_utf8(persisted).unwrap();
    assert!(persisted_text.contains("\"outcome\":\"conflict\""));
    assert!(persisted_text.contains("\"outcome\":\"allowed\""));
}

#[test]
fn instant_revocation_expiry_and_confirmation_enforcement() {
    let mut engine = seeded_engine();
    let (gid, _) = engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/alpha").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::Required,
                expires_tick: Some(100),
                snapshot_name: None,
            },
            10,
        )
        .unwrap();

    // Confirmation required blocks unconfirmed calls, permits confirmed calls.
    let mut req = vfs_write_req("/work/alpha/doc.txt", "confirmed\n", Some(1), Some(7));
    assert_eq!(
        engine.handle_call(AGENT, &req, 20).status,
        Err(RBusError::ConfirmationRequired)
    );
    req.confirmed = true;
    assert_eq!(engine.handle_call(AGENT, &req, 21).status, Ok(()));

    // Expiry at tick >= 100 blocks call.
    assert_eq!(
        engine.handle_call(AGENT, &req, 100).status,
        Err(RBusError::Expired)
    );

    // Revocation blocks even earlier ticks and blocks idempotency replay!
    let (count, _) = engine
        .handle_revoke_subject(ADMIN, AGENT.subject, 30)
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        engine.handle_call(AGENT, &req, 31).status,
        Err(RBusError::Revoked)
    );

    // Single-grant revocation also works cleanly.
    let (gid2, _) = engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/alpha").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            32,
        )
        .unwrap();
    assert_ne!(gid, gid2);
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 33)
            .status,
        Ok(())
    );
    engine.handle_grant_revoke(ADMIN, gid2, 34).unwrap();
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 35)
            .status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn vfs_snap_and_audit_actions_execute_and_rollback_resets_versions() {
    let mut engine = seeded_engine();

    // Admin mkdir, list, stat, snap.create, write, diff, rollback, unlink, audit.tail.
    let mkdir_resp = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("mkdir"),
            resource: String::from("/work/alpha/sub"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/alpha/sub")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        10,
    );
    assert_eq!(mkdir_resp.status, Ok(()));

    let snap_create = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("snap"),
            action: String::from("create"),
            resource: String::from("/"),
            args: vec![(String::from("name"), Value::Str(String::from("base")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        11,
    );
    assert_eq!(snap_create.status, Ok(()));

    let w = engine.handle_call(
        ADMIN,
        &vfs_write_req("/work/alpha/doc.txt", "changed\n", None, None),
        12,
    );
    assert_eq!(w.new_version, Some(2));

    let diff = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("snap"),
            action: String::from("diff"),
            resource: String::new(),
            args: vec![(String::from("from"), Value::Str(String::from("base")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        13,
    );
    assert_eq!(diff.status, Ok(()));
    let entries = diff
        .payload
        .get("entries")
        .and_then(Value::as_list)
        .unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.get("path").and_then(Value::as_str) == Some("/work/alpha/doc.txt"))
    );

    let rb = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("snap"),
            action: String::from("rollback"),
            resource: String::new(),
            args: vec![(String::from("name"), Value::Str(String::from("base")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        14,
    );
    assert_eq!(rb.status, Ok(()));

    // After rollback, doc.txt content is restored and version resets to 1.
    let after_rb = engine.handle_call(ADMIN, &vfs_read_req("/work/alpha/doc.txt"), 15);
    assert_eq!(after_rb.new_version, Some(1));
    assert_eq!(
        after_rb.payload.get("content").and_then(Value::as_str),
        Some("initial alpha content\n")
    );

    let audit = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("audit"),
            action: String::from("tail"),
            resource: String::new(),
            args: vec![(String::from("limit"), Value::U64(5))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        16,
    );
    assert_eq!(audit.status, Ok(()));
    assert_eq!(
        audit
            .payload
            .get("entries")
            .and_then(Value::as_list)
            .unwrap()
            .len(),
        5
    );
}

#[test]
fn pkg_service_verifies_ed25519_signatures_installs_lists_and_rolls_back() {
    use rustic_pkg::{Package, PkgFile};

    let mut fs = MockFs::new();
    let trusted_seed = [0x42u8; 32];
    let rogue_seed = [0x99u8; 32];

    let valid_pkg = Package::create_signed(
        &trusted_seed,
        "demo",
        "2.0.0",
        vec![PkgFile {
            path: String::from("/opt/demo/version.txt"),
            executable: false,
            bytes: b"v2.0\n".to_vec(),
        }],
    )
    .unwrap();
    let valid_bytes = valid_pkg.encode();

    let mut tampered_bytes = valid_bytes.clone();
    // Flip one bit in the signed header payload hash / signature region.
    let flip_idx = valid_bytes.len() - 1;
    tampered_bytes[flip_idx] ^= 0x01;

    let rogue_pkg = Package::create_signed(
        &rogue_seed,
        "rogue",
        "1.0.0",
        vec![PkgFile {
            path: String::from("/opt/rogue/evil.txt"),
            executable: false,
            bytes: b"nope\n".to_vec(),
        }],
    )
    .unwrap();

    fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &valid_pkg.signer_pubkey);
    fs.seed_file("/packages/demo.rpkg", &valid_bytes);
    fs.seed_file("/packages/tampered.rpkg", &tampered_bytes);
    fs.seed_file("/packages/rogue.rpkg", &rogue_pkg.encode());

    let mut engine = BrokerEngine::new(fs);

    // Non-admin agent cannot call pkg.install without ADMIN grant.
    let install_demo = CallRequest {
        service: String::from("pkg"),
        action: String::from("install"),
        resource: String::from("service:pkg"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/packages/demo.rpkg")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &install_demo, 10).status,
        Err(RBusError::Denied)
    );

    // Tampered package rejected before touching filesystem (digest or signature).
    let install_tampered = CallRequest {
        service: String::from("pkg"),
        action: String::from("install"),
        resource: String::from("service:pkg"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/packages/tampered.rpkg")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let tampered_resp = engine.handle_call(ADMIN, &install_tampered, 11);
    assert_eq!(tampered_resp.status, Err(RBusError::Denied));
    assert!(matches!(
        tampered_resp.payload.get("error").and_then(Value::as_str),
        Some("digest_mismatch" | "invalid_signature")
    ));
    assert!(!engine.fs().files.contains_key("/opt/demo/version.txt"));

    // Corrupt the Ed25519 signature bytes directly -> exact "invalid_signature".
    let mut bad_sig = valid_bytes.clone();
    let sig_idx = bad_sig.len() - 40;
    bad_sig[sig_idx] ^= 0x80;
    let _ = engine
        .fs
        .write_file("/packages/badsig.rpkg", &bad_sig, false);
    let install_badsig = CallRequest {
        service: String::from("pkg"),
        action: String::from("install"),
        resource: String::from("service:pkg"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/packages/badsig.rpkg")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let badsig_resp = engine.handle_call(ADMIN, &install_badsig, 12);
    assert_eq!(badsig_resp.status, Err(RBusError::Denied));
    assert_eq!(
        badsig_resp.payload.get("error").and_then(Value::as_str),
        Some("invalid_signature")
    );

    // Untrusted signer rejected with exact "untrusted_signer".
    let install_rogue = CallRequest {
        service: String::from("pkg"),
        action: String::from("install"),
        resource: String::from("service:pkg"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/packages/rogue.rpkg")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let rogue_resp = engine.handle_call(ADMIN, &install_rogue, 13);
    assert_eq!(rogue_resp.status, Err(RBusError::Denied));
    assert_eq!(
        rogue_resp.payload.get("error").and_then(Value::as_str),
        Some("untrusted_signer")
    );

    // Valid signed package installs atomically with CoW pre-snapshot!
    let ok_resp = engine.handle_call(ADMIN, &install_demo, 14);
    assert_eq!(ok_resp.status, Ok(()));
    assert_eq!(
        ok_resp.payload.get("name").and_then(Value::as_str),
        Some("demo")
    );
    assert_eq!(
        ok_resp.payload.get("version").and_then(Value::as_str),
        Some("2.0.0")
    );
    assert_eq!(
        ok_resp
            .payload
            .get("files_installed")
            .and_then(Value::as_u64),
        Some(1)
    );
    let snap = String::from(
        ok_resp
            .payload
            .get("snapshot")
            .and_then(Value::as_str)
            .unwrap(),
    );
    assert_eq!(
        engine.fs().files.get("/opt/demo/version.txt").unwrap(),
        b"v2.0\n"
    );

    // pkg.list reports the installed package receipt.
    let list_resp = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("pkg"),
            action: String::from("list"),
            resource: String::from("service:pkg"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        15,
    );
    assert_eq!(list_resp.status, Ok(()));
    let pkgs = list_resp
        .payload
        .get("packages")
        .and_then(Value::as_list)
        .unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].get("name").and_then(Value::as_str), Some("demo"));

    // pkg.rollback restores pre-install state cleanly without AI.
    let rb_resp = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("pkg"),
            action: String::from("rollback"),
            resource: String::from("service:pkg"),
            args: vec![(String::from("snapshot"), Value::Str(snap))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        16,
    );
    assert_eq!(rb_resp.status, Ok(()));
    assert!(!engine.fs().files.contains_key("/opt/demo/version.txt"));
}
