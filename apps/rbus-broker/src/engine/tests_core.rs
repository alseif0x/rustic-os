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
            "vfs",
            "snap",
            "audit",
            "pkg",
            "net",
            "ui",
            "approval",
            "audio",
            "index",
            #[cfg(feature = "llm-bridge")]
            "llm",
            "workflow",
            "keyring",
            "session",
            "sys",
            "pty",
            "js",
            "mission",
            #[cfg(feature = "ai-local")]
            "ai",
            "ssh",
            "agent",
            "run",
            "apps",
            "context",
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
            "rmdir",
            "rename",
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
    assert_eq!(
        audit_actions,
        vec!["tail", "grants", "revoke_pid", "verify"]
    );
    assert_eq!(audit.actions[0].required_action, ActionMask::AUDIT_READ);
    assert_eq!(audit.actions[1].required_action, ActionMask::ADMIN);
    assert_eq!(audit.actions[2].required_action, ActionMask::ADMIN);
    assert_eq!(audit.actions[3].required_action, ActionMask::AUDIT_READ);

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
            "slot_rollback",
            "check_update",
            "sys_upgrade",
            "ota_start",
            "ota_poll",
            "ota_cancel",
            "remove",
            "inspect",
            "upgrade_diff",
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
            "ping",
            "ping6",
            "https6",
            "set_app_policy",
            "list_app_policies",
            "set_doh",
            "stats",
            "https_stream_start",
            "https_stream_poll",
            "wifi_status",
            "wifi_scan",
            "wifi_connect",
            "wifi_disconnect",
            "wifi_restart",
            "set_wifi_domain",
            "wifi_scan_start",
            "wifi_scan_poll",
            "wifi_connect_start",
            "wifi_connect_poll",
            "wifi_connect_cancel",
            "dhcp_start",
            "dhcp_poll",
            "bt_scan_start",
            "bt_scan_poll",
            "remove_egress",
            "bt_status",
            "bt_scan",
            "bt_pair",
            "bt_disconnect",
            "set_bt_domain",
            "tcp_listen",
            "tcp_unlisten",
            "tcp_accept",
            "tcp_io",
            "tcp_close",
            "isolate",
            "isolate_restore",
            "isolate_status",
        ]
    );

    let approval = reg.describe("approval").unwrap();
    let approval_actions: Vec<&str> = approval.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        approval_actions,
        vec![
            "list", "show", "approve", "deny", "decide", "execute", "wait", "request"
        ]
    );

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
            "present_surface_rect",
            "keymap",
            "theme",
            "set_display_mode",
            "notify",
            "status_bar",
            "screenshot",
            "shell_config",
            "set_shell_config",
            "a11y_status",
            "a11y_config",
            "a11y_log",
            "focus_next",
            "monitors",
            "set_scale",
            "set_telemetry",
            "shell_overlay",
            "tiling",
            "trusted_prompt_show",
            "trusted_prompt_poll",
            "trusted_prompt_dismiss",
            "perf",
            "experience_profile",
            "shortcut_translate",
        ]
    );

    let audio = reg.describe("audio").unwrap();
    let audio_actions: Vec<&str> = audio.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        audio_actions,
        vec![
            "info",
            "volume",
            "mute",
            "channel_volume",
            "mixer_info",
            "pcm_write",
            "mixer_flush",
            "tone",
            "play_wav",
            "mix_wav",
            "wav_info",
            "capture_info",
            "capture_start",
            "capture_read",
            "capture_stop",
        ]
    );

    #[cfg(feature = "ai-local")]
    {
        let ai = reg.describe("ai").unwrap();
        let ai_actions: Vec<&str> = ai.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(ai_actions, vec!["info", "infer", "plan_mission"]);
    }
    #[cfg(not(feature = "ai-local"))]
    assert!(reg.describe("ai").is_none());
    #[cfg(not(feature = "llm-bridge"))]
    assert!(reg.describe("llm").is_none());

    let ssh = reg.describe("ssh").unwrap();
    let ssh_actions: Vec<&str> = ssh.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        ssh_actions,
        vec![
            "status",
            "enable",
            "disable",
            "add_key",
            "list_keys",
            "remove_key",
            "set_runtime",
            "poll_control",
        ]
    );

    let apps = reg.describe("apps").unwrap();
    let apps_actions: Vec<&str> = apps.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        apps_actions,
        vec![
            "status",
            "list",
            "launch",
            "stop",
            "clipboard",
            "set_config",
            "set_state",
            "wine_prefixes",
            "wine_reset_prefix",
            "mac_prefixes",
            "mac_reset_prefix",
            "android_profiles",
            "android_reset_prefix",
            "ios_prefixes",
            "ios_reset_prefix",
        ]
    );

    let context = reg.describe("context").unwrap();
    let context_actions: Vec<&str> = context.actions.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(context_actions, vec!["snapshot", "changes_since"]);

    let sys = reg.describe("sys").unwrap();
    for a in "supervision_status supervision_report_fault live_evolution_plan repair_diagnose rescue_inspect resource_status resource_profile_set resource_pressure_eval resource_budget_reserve resource_budget_reconcile fde_inventory cred_vault_op hw_swap_rehearse trust_commitments compat_doctor_scan passport_preview trial_plan recipe_verify exit_export_preview exit_export_run rcapsule_pack rcapsule_inspect record_store_op live_component_sync morph_layout_apply ambient_panel_status intel_pack_inspect resource_exchange_lease translate_text caption_session_ctrl runtime_resolve runtime_gc digital_twin_snapshot digital_twin_repro studio_build_pkg time_budget_op parallel_eval_run self_lab_propose".split(' ') {
        assert!(sys.actions.iter().any(|d| d.name == a), "missing sys.{a}");
    }
    let agent = reg.describe("agent").unwrap();
    for a in "router_select connector_call skill_run guest_action".split(' ') {
        assert!(
            agent.actions.iter().any(|d| d.name == a),
            "missing agent.{a}"
        );
    }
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

    // The caller's own `confirmed` flag changes nothing; an approved ticket permits one call.
    let mut req = vfs_write_req("/work/alpha/doc.txt", "confirmed\n", Some(1), Some(7));
    assert_eq!(
        engine.handle_call(AGENT, &req, 20).status,
        Err(RBusError::ConfirmationRequired)
    );
    req.confirmed = true;
    let refused = engine.handle_call(AGENT, &req, 21);
    assert_eq!(refused.status, Err(RBusError::ConfirmationRequired));
    let approve = CallRequest {
        service: String::from("approval"),
        action: String::from("approve"),
        resource: String::from("service:approval"),
        args: vec![(
            String::from("id"),
            refused.payload.get("approval_id").cloned().unwrap(),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &approve, 21).status, Ok(()));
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

#[test]
fn audio_mixer_pcm_write_mix_wav_mute_and_chvol_work_end_to_end() {
    use crate::audio_client::{AudioBackend, AudioCallError, AudioStatus};
    use alloc::rc::Rc;
    use core::cell::RefCell;

    struct RecordingAudio {
        volume: u8,
        tones: u64,
        frames: u64,
        last_pcm: Rc<RefCell<Vec<u8>>>,
    }
    impl AudioBackend for RecordingAudio {
        fn info(&mut self) -> Result<AudioStatus, AudioCallError> {
            Ok(AudioStatus {
                streams: 2,
                output_stream_id: 0,
                volume_pct: self.volume,
                sample_rate: 48_000,
                channels: 2,
                tones_played: self.tones,
                frames_sent: self.frames,
            })
        }
        fn set_volume(&mut self, level: u8) -> Result<u8, AudioCallError> {
            self.volume = level.min(100);
            Ok(self.volume)
        }
        fn play_tone(&mut self, _: u32, d: u32) -> Result<(u64, u64), AudioCallError> {
            let f = (48_000 * u64::from(d)) / 1000;
            self.tones += 1;
            self.frames += f;
            Ok((f, self.tones))
        }
        fn play_pcm(&mut self, pcm: &[u8]) -> Result<(u64, u64), AudioCallError> {
            *self.last_pcm.borrow_mut() = pcm.to_vec();
            let f = (pcm.len() / 4) as u64;
            self.tones += 1;
            self.frames += f;
            Ok((f, self.tones))
        }
    }

    let last_pcm = Rc::new(RefCell::new(Vec::new()));
    let mut engine = seeded_engine();
    engine.attach_audio(Box::new(RecordingAudio {
        volume: 80,
        tones: 0,
        frames: 0,
        last_pcm: Rc::clone(&last_pcm),
    }));

    // Configure ch1 to 50%, stage ch0 (+4000, -4000) and ch1 (+6000, -2000), then flush.
    let chvol = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("audio"),
            action: String::from("channel_volume"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("channel"), Value::U64(1)),
                (String::from("level"), Value::U64(50)),
                (String::from("label"), Value::Str(String::from("synth"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        1,
    );
    assert_eq!(chvol.status, Ok(()));
    assert_eq!(
        chvol.payload.get("volume").and_then(Value::as_u64),
        Some(50)
    );

    let f0 = [
        4000i16.to_le_bytes()[0],
        4000i16.to_le_bytes()[1],
        (-4000i16).to_le_bytes()[0],
        (-4000i16).to_le_bytes()[1],
    ];
    let f1 = [
        6000i16.to_le_bytes()[0],
        6000i16.to_le_bytes()[1],
        (-2000i16).to_le_bytes()[0],
        (-2000i16).to_le_bytes()[1],
    ];
    let w0 = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("audio"),
            action: String::from("pcm_write"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("channel"), Value::U64(0)),
                (String::from("pcm"), Value::Bytes(f0.to_vec())),
                (String::from("flush"), Value::Bool(false)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        2,
    );
    assert_eq!(w0.status, Ok(()));
    assert_eq!(
        w0.payload.get("flushed").and_then(Value::as_bool),
        Some(false)
    );

    let w1 = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("audio"),
            action: String::from("pcm_write"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("channel"), Value::U64(1)),
                (String::from("pcm"), Value::Bytes(f1.to_vec())),
                (String::from("flush"), Value::Bool(true)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        3,
    );
    assert_eq!(w1.status, Ok(()));
    assert_eq!(
        w1.payload
            .get("contributing_channels")
            .and_then(Value::as_u64),
        Some(2)
    );
    {
        let mixed = last_pcm.borrow();
        assert_eq!(mixed.len(), 4);
        let l = i16::from_le_bytes([mixed[0], mixed[1]]);
        let r = i16::from_le_bytes([mixed[2], mixed[3]]);
        assert_eq!((l, r), (7000, -5000));
    }

    // Master mute zeroes hardware PCM output cleanly.
    let m = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("audio"),
            action: String::from("mute"),
            resource: String::from("service:audio"),
            args: vec![(String::from("muted"), Value::Bool(true))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        4,
    );
    assert_eq!(m.status, Ok(()));
    assert_eq!(m.payload.get("muted").and_then(Value::as_bool), Some(true));

    let w_muted = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("audio"),
            action: String::from("pcm_write"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("channel"), Value::U64(0)),
                (String::from("pcm"), Value::Bytes(f0.to_vec())),
                (String::from("flush"), Value::Bool(true)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        5,
    );
    assert_eq!(w_muted.status, Ok(()));
    assert_eq!(last_pcm.borrow().as_slice(), &[0, 0, 0, 0]);

    // Verify audio.mixer_info reflects multi-stream mixes and channels.
    let info = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("audio"),
            action: String::from("mixer_info"),
            resource: String::from("service:audio"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        6,
    );
    assert_eq!(info.status, Ok(()));
    assert_eq!(
        info.payload
            .get("multi_stream_mixes")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        info.payload.get("master_muted").and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn vfs_rename_and_rmdir_enforce_scoped_dest_authority() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/box/a.txt", b"hello");
    fs.mkdir("/work/box/empty").unwrap();
    let mut engine = BrokerEngine::new(fs);

    // Grant AGENT full R/W/C/D strictly on /work/box (not /work/other).
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/box").unwrap(),
                actions: ActionMask::READ
                    | ActionMask::WRITE
                    | ActionMask::CREATE
                    | ActionMask::DELETE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(500),
                snapshot_name: None,
            },
            1,
        )
        .unwrap();

    // Cross-scope rename out of /work/box -> /work/escaped.txt must be DENIED!
    let escaped = engine.handle_call(
        AGENT,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("rename"),
            resource: String::from("/work/box/a.txt"),
            args: vec![
                (
                    String::from("path"),
                    Value::Str(String::from("/work/box/a.txt")),
                ),
                (
                    String::from("dest"),
                    Value::Str(String::from("/work/escaped.txt")),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        2,
    );
    assert_eq!(escaped.status, Err(RBusError::Denied));
    assert!(engine.fs.read_file("/work/box/a.txt").is_ok());

    // In-scope rename /work/box/a.txt -> /work/box/b.txt succeeds.
    let ok = engine.handle_call(
        AGENT,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("rename"),
            resource: String::from("/work/box/a.txt"),
            args: vec![
                (
                    String::from("path"),
                    Value::Str(String::from("/work/box/a.txt")),
                ),
                (
                    String::from("dest"),
                    Value::Str(String::from("/work/box/b.txt")),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        3,
    );
    assert_eq!(ok.status, Ok(()));
    assert_eq!(engine.fs.read_file("/work/box/b.txt").unwrap(), b"hello");

    // In-scope rmdir on empty directory succeeds.
    let rm = engine.handle_call(
        AGENT,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("rmdir"),
            resource: String::from("/work/box/empty"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/box/empty")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        4,
    );
    assert_eq!(rm.status, Ok(()));
    assert!(engine.fs.stat("/work/box/empty").is_err());
}

#[test]
fn non_blocking_https_stream_start_and_128k_body_forward_cleanly_through_broker() {
    use crate::net_client::{HttpsResult, HttpsStreamChunkResult, HttpsStreamStartResult};
    use rustic_net::{HttpMethod, Protocol};

    struct SlowStartStreamNet {
        last_body_len: usize,
        polls: usize,
    }
    impl NetBackend for SlowStartStreamNet {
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
            Ok(HttpsResult {
                status: 200,
                body: Vec::new(),
                is_h2: false,
                reused: false,
            })
        }
        fn https_stream_start(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            _: &str,
            _: &str,
            body: &[u8],
        ) -> Result<HttpsStreamStartResult, NetCallError> {
            self.last_body_len = body.len();
            Ok(HttpsStreamStartResult {
                status: 0,
                stream_id: 9,
                is_h2: false,
                headers_ready: false,
            })
        }
        fn https_stream_poll(&mut self, _: u64) -> Result<HttpsStreamChunkResult, NetCallError> {
            self.polls += 1;
            if self.polls == 1 {
                Ok(HttpsStreamChunkResult {
                    status: 0,
                    headers_ready: false,
                    is_h2: false,
                    data: Vec::new(),
                    done: false,
                })
            } else {
                Ok(HttpsStreamChunkResult {
                    status: 200,
                    headers_ready: true,
                    is_h2: true,
                    data: b"data: ok\n\n".to_vec(),
                    done: true,
                })
            }
        }
    }

    let mut engine = seeded_engine();
    engine.attach_net(alloc::boxed::Box::new(SlowStartStreamNet {
        last_body_len: 0,
        polls: 0,
    }));
    let big_body = "x".repeat(120_000);
    let start_req = CallRequest {
        service: String::from("net"),
        action: String::from("https_stream_start"),
        resource: String::from("service:net"),
        args: vec![
            (
                String::from("host"),
                Value::Str(String::from("api.openai.com")),
            ),
            (String::from("port"), Value::U64(443)),
            (
                String::from("path"),
                Value::Str(String::from("/v1/chat/completions")),
            ),
            (String::from("body"), Value::Str(big_body)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let wire = start_req.encode().expect("120 KiB CallRequest must encode");
    let decoded = CallRequest::decode(&wire).expect("120 KiB CallRequest must decode");
    let started = engine.handle_call(ADMIN, &decoded, 10);
    assert_eq!(started.status, Ok(()));
    assert_eq!(
        started.payload.get("status").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        started
            .payload
            .get("headers_ready")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        started.payload.get("stream_id").and_then(Value::as_u64),
        Some(9)
    );

    let poll_req = CallRequest {
        service: String::from("net"),
        action: String::from("https_stream_poll"),
        resource: String::from("service:net"),
        args: vec![(String::from("stream_id"), Value::U64(9))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let p1 = engine.handle_call(ADMIN, &poll_req, 11);
    assert_eq!(
        p1.payload.get("headers_ready").and_then(Value::as_bool),
        Some(false)
    );
    let p2 = engine.handle_call(ADMIN, &poll_req, 12);
    assert_eq!(p2.payload.get("status").and_then(Value::as_u64), Some(200));
    assert_eq!(
        p2.payload.get("headers_ready").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        p2.payload.get("chunk").and_then(Value::as_str),
        Some("data: ok\n\n")
    );
    assert_eq!(p2.payload.get("done").and_then(Value::as_bool), Some(true));
}
