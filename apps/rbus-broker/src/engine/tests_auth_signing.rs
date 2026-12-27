// SPDX-License-Identifier: Apache-2.0
//! Host security tests for bare-metal shadow authentication hardening and
//! rejection of known published Ed25519 development signing keys.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::{ed25519_public_from_seed, parse_shadow_file};
use rustic_pkg::{Package, PkgFile};
use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, GrantIssuePayload, RBusError,
    ResourceScope, SubjectId, Value,
};

use super::mock_fs::MockFs;
use super::pkg_ops::{ALLOW_DEV_PKG_KEYS_PATH, KNOWN_DEV_PKG_PUBKEYS};
use super::tests_core::{ADMIN, AGENT};
use super::*;
use crate::keyring::{INSTALLED_MARKER_PATH, SHADOW_CFG_PATH};

fn sreq(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("session"),
        action: String::from(action),
        resource: String::from("service:session"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn pkg_install_req(path: &str) -> CallRequest {
    CallRequest {
        service: String::from("pkg"),
        action: String::from("install"),
        resource: String::from("service:pkg"),
        args: vec![(String::from("path"), Value::Str(String::from(path)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn detail(resp: &CallResponse) -> Option<&str> {
    resp.payload.get("error").and_then(Value::as_str)
}

#[test]
fn shadow_login_denies_empty_passwords_and_unconfigured_shadow_and_uses_csprng_salts() {
    let mut fs = MockFs::new();
    fs.seed_file("/etc/user.cfg", b"username=joe\n");
    let mut engine = BrokerEngine::new(fs);

    let login_gui = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 40),
        is_admin: false,
    };
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: login_gui.subject,
                scope: ResourceScope::Service(String::from("session")),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            1,
        )
        .unwrap();

    // 1. Empty and whitespace-only passwords are ALWAYS denied with `empty_password_denied`.
    for blank in ["", "   ", "\t "] {
        let resp = engine.handle_call(
            login_gui,
            &sreq(
                "login",
                vec![
                    (String::from("username"), Value::Str(String::from("joe"))),
                    (String::from("password"), Value::Str(String::from(blank))),
                ],
            ),
            2,
        );
        assert_eq!(resp.status, Err(RBusError::Denied));
        assert_eq!(detail(&resp), Some("empty_password_denied"));
    }

    // 2. Non-empty password when `/etc/shadow.cfg` is absent MUST be denied (`shadow_not_configured`).
    let no_shadow = engine.handle_call(
        login_gui,
        &sreq(
            "login",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("SomePassword123!")),
                ),
            ],
        ),
        3,
    );
    assert_eq!(no_shadow.status, Err(RBusError::Denied));
    assert_eq!(detail(&no_shadow), Some("shadow_not_configured"));

    // 3. `session.status` reports `has_password=false` and `shadow_configured=false`.
    let st0 = engine.handle_call(login_gui, &sreq("status", Vec::new()), 4);
    assert_eq!(st0.status, Ok(()));
    assert_eq!(
        st0.payload.get("has_password").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        st0.payload
            .get("shadow_configured")
            .and_then(Value::as_bool),
        Some(false)
    );

    // 4. `set_password` and `create_user` reject empty / whitespace-only passwords.
    for blank in ["", "   "] {
        let bad_set = engine.handle_call(
            login_gui,
            &sreq(
                "set_password",
                vec![
                    (String::from("username"), Value::Str(String::from("joe"))),
                    (
                        String::from("new_password"),
                        Value::Str(String::from(blank)),
                    ),
                ],
            ),
            5,
        );
        assert_eq!(bad_set.status, Err(RBusError::Invalid));

        let bad_create = engine.handle_call(
            ADMIN,
            &sreq(
                "create_user",
                vec![
                    (String::from("username"), Value::Str(String::from("bob"))),
                    (String::from("password"), Value::Str(String::from(blank))),
                ],
            ),
            5,
        );
        assert_eq!(bad_create.status, Err(RBusError::Invalid));
    }

    // 5. Initial Admin Setup: `login-gui` (with session:WRITE) bootstraps first admin when shadow is absent.
    let init_ok = engine.handle_call(
        login_gui,
        &sreq(
            "set_password",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("new_password"),
                    Value::Str(String::from("mi-clave-segura!")),
                ),
            ],
        ),
        6,
    );
    assert_eq!(init_ok.status, Ok(()));
    assert_eq!(
        init_ok.payload.get("role").and_then(Value::as_str),
        Some("admin")
    );

    // 6. Once `/etc/shadow.cfg` exists, non-admin `login_gui` (WRITE only) can NO LONGER call `set_password`!
    let post_init_denied = engine.handle_call(
        login_gui,
        &sreq(
            "set_password",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("old_password"),
                    Value::Str(String::from("mi-clave-segura!")),
                ),
                (
                    String::from("new_password"),
                    Value::Str(String::from("hijacked-pass!")),
                ),
            ],
        ),
        7,
    );
    assert_eq!(post_init_denied.status, Err(RBusError::Denied));

    // 7. Empty password is STILL denied with `empty_password_denied` when shadow exists.
    let blank_after = engine.handle_call(
        login_gui,
        &sreq(
            "login",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (String::from("password"), Value::Str(String::new())),
            ],
        ),
        8,
    );
    assert_eq!(blank_after.status, Err(RBusError::Denied));
    assert_eq!(detail(&blank_after), Some("empty_password_denied"));

    // 8. Valid login succeeds after initialization.
    let login_ok = engine.handle_call(
        login_gui,
        &sreq(
            "login",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("mi-clave-segura!")),
                ),
            ],
        ),
        9,
    );
    assert_eq!(login_ok.status, Ok(()));
    assert_eq!(
        login_ok.payload.get("is_admin").and_then(Value::as_bool),
        Some(true)
    );

    // 9. CSPRNG shadow salts: identical username/password/tick produces distinct 16-byte salts!
    let salt_first = parse_shadow_file(
        core::str::from_utf8(engine.fs().files.get(SHADOW_CFG_PATH).unwrap()).unwrap(),
    )[0]
    .salt;
    let upd_same_tick = engine.handle_call(
        ADMIN,
        &sreq(
            "set_password",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("old_password"),
                    Value::Str(String::from("mi-clave-segura!")),
                ),
                (
                    String::from("new_password"),
                    Value::Str(String::from("mi-clave-segura!")),
                ),
            ],
        ),
        6, // Same tick as initial creation!
    );
    assert_eq!(upd_same_tick.status, Ok(()));
    let salt_second = parse_shadow_file(
        core::str::from_utf8(engine.fs().files.get(SHADOW_CFG_PATH).unwrap()).unwrap(),
    )[0]
    .salt;
    assert_ne!(
        salt_first, salt_second,
        "CSPRNG shadow salt must differ even for identical username, password, and tick"
    );

    // 10. Fail-closed role resolution: when shadow is non-empty, unknown user NEVER defaults to Admin!
    engine.active_user = String::from("ghost");
    let st_ghost = engine.handle_call(ADMIN, &sreq("status", Vec::new()), 10);
    assert_eq!(st_ghost.status, Ok(()));
    assert_eq!(
        st_ghost.payload.get("role").and_then(Value::as_str),
        Some("standard")
    );
    assert_eq!(
        st_ghost.payload.get("is_admin").and_then(Value::as_bool),
        Some(false)
    );

    // `session.users` also reports default_user missing from non-empty shadow as `standard`.
    engine
        .fs
        .write_file("/etc/user.cfg", b"username=ghost\n", false)
        .unwrap();
    let users_resp = engine.handle_call(ADMIN, &sreq("users", Vec::new()), 11);
    assert_eq!(users_resp.status, Ok(()));
    let users = users_resp
        .payload
        .get("users")
        .and_then(Value::as_list)
        .unwrap();
    let ghost_row = users
        .iter()
        .find(|u| u.get("username").and_then(Value::as_str) == Some("ghost"))
        .expect("ghost row");
    assert_eq!(
        ghost_row.get("role").and_then(Value::as_str),
        Some("standard")
    );
    assert_eq!(
        ghost_row.get("has_password").and_then(Value::as_bool),
        Some(false)
    );
}

#[test]
fn corrupt_empty_and_non_utf8_shadow_fail_closed_and_block_admin_bootstrap() {
    let valid_entry = rustic_crypto::ShadowEntry::create("joe", "RealPass123!", &[0x42; 32])
        .expect("valid shadow entry");
    let partial_corrupt = alloc::format!(
        "{}corrupt-trailing-line-without-fields\n",
        rustic_crypto::encode_shadow_file(&[valid_entry])
    );

    let cases: [(&str, &[u8]); 4] = [
        ("corrupt_text", b"not-a-valid-shadow-line\n"),
        ("empty_file", b""),
        ("non_utf8", &[0xFF, 0xFE, 0x00, 0x80]),
        ("partial_corrupt", partial_corrupt.as_bytes()),
    ];

    for (label, bytes) in cases {
        let mut fs = MockFs::new();
        fs.seed_file("/etc/user.cfg", b"username=joe\n");
        fs.seed_file(SHADOW_CFG_PATH, bytes);
        let mut engine = BrokerEngine::new(fs);

        let writer = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 41),
            is_admin: false,
        };
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: writer.subject,
                    scope: ResourceScope::Service(String::from("session")),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        // Non-admin with session:WRITE MUST NOT bootstrap a new admin when shadow exists & is corrupt!
        let hijack = engine.handle_call(
            writer,
            &sreq(
                "set_password",
                vec![
                    (
                        String::from("username"),
                        Value::Str(String::from("mallory")),
                    ),
                    (
                        String::from("new_password"),
                        Value::Str(String::from("MalloryAdmin!1")),
                    ),
                ],
            ),
            2,
        );
        assert_eq!(
            hijack.status,
            Err(RBusError::Denied),
            "{label}: session:WRITE caller must be denied set_password on corrupt shadow"
        );

        // Even ADMIN `set_password`, `create_user`, `delete_user`, `verify_admin`, and `login` fail closed.
        let admin_set = engine.handle_call(
            ADMIN,
            &sreq(
                "set_password",
                vec![
                    (String::from("username"), Value::Str(String::from("joe"))),
                    (
                        String::from("new_password"),
                        Value::Str(String::from("ResetPass!1")),
                    ),
                ],
            ),
            3,
        );
        assert_eq!(admin_set.status, Err(RBusError::Denied), "{label}");
        assert_eq!(detail(&admin_set), Some("shadow_corrupt"), "{label}");

        let login = engine.handle_call(
            writer,
            &sreq(
                "login",
                vec![
                    (String::from("username"), Value::Str(String::from("joe"))),
                    (
                        String::from("password"),
                        Value::Str(String::from("RealPass123!")),
                    ),
                ],
            ),
            4,
        );
        assert_eq!(login.status, Err(RBusError::Denied), "{label}");
        assert_eq!(detail(&login), Some("shadow_corrupt"), "{label}");

        let verify = engine.handle_call(
            writer,
            &sreq(
                "verify_admin",
                vec![(
                    String::from("password"),
                    Value::Str(String::from("RealPass123!")),
                )],
            ),
            5,
        );
        assert_eq!(verify.status, Err(RBusError::Denied), "{label}");
        assert_eq!(detail(&verify), Some("shadow_corrupt"), "{label}");

        let st = engine.handle_call(writer, &sreq("status", Vec::new()), 6);
        assert_eq!(st.status, Ok(()), "{label}");
        assert_eq!(
            st.payload.get("shadow_configured").and_then(Value::as_bool),
            Some(true),
            "{label}"
        );
        assert_eq!(
            st.payload.get("shadow_corrupt").and_then(Value::as_bool),
            Some(true),
            "{label}"
        );
        assert_eq!(
            st.payload.get("is_admin").and_then(Value::as_bool),
            Some(false),
            "{label}"
        );
    }
}

#[test]
fn pkg_rejects_known_dev_signing_keys_by_default_and_allows_only_with_explicit_marker() {
    let dev_seeds: [[u8; 32]; 3] = [
        [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0,
            0xd0, 0xe0, 0xf0, 0x01,
        ],
        [0x89u8; 32],
        [0x73u8; 32],
    ];
    for (idx, seed) in dev_seeds.iter().enumerate() {
        assert_eq!(
            ed25519_public_from_seed(seed),
            KNOWN_DEV_PKG_PUBKEYS[idx],
            "known dev pubkey #{idx} must match published dev seed"
        );
    }

    // a) Fresh random/non-dev Ed25519 keypair is accepted normally with no override marker.
    let fresh_seed = [0x5Au8; 32];
    let fresh_pkg = Package::create_signed(
        &fresh_seed,
        "fresh-app",
        "1.0.0",
        vec![PkgFile {
            path: String::from("/opt/fresh/info.txt"),
            executable: false,
            bytes: b"ok\n".to_vec(),
        }],
    )
    .unwrap();
    let mut fs = MockFs::new();
    fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &fresh_pkg.signer_pubkey);
    fs.seed_file("/packages/fresh.rpkg", &fresh_pkg.encode());
    let mut engine = BrokerEngine::new(fs);
    let ok = engine.handle_call(ADMIN, &pkg_install_req("/packages/fresh.rpkg"), 1);
    assert_eq!(ok.status, Ok(()));

    // b) Every single one of the 3 known dev pubkeys is REJECTED by default!
    for (idx, seed) in dev_seeds.iter().enumerate() {
        let dev_pkg = Package::create_signed(
            seed,
            "dev-pkg",
            "1.0.0",
            vec![PkgFile {
                path: String::from("/opt/dev/file.txt"),
                executable: false,
                bytes: b"dev\n".to_vec(),
            }],
        )
        .unwrap();
        let mut dev_fs = MockFs::new();
        dev_fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &dev_pkg.signer_pubkey);
        dev_fs.seed_file("/packages/dev.rpkg", &dev_pkg.encode());
        let mut dev_engine = BrokerEngine::new(dev_fs);

        let rejected = dev_engine.handle_call(ADMIN, &pkg_install_req("/packages/dev.rpkg"), 2);
        assert_eq!(
            rejected.status,
            Err(RBusError::Denied),
            "dev key #{idx} must be denied without allow-dev-keys marker"
        );
        assert_eq!(detail(&rejected), Some("dev_signing_key_rejected"));
        assert!(!dev_engine.fs().files.contains_key("/opt/dev/file.txt"));

        // Even concatenated alongside a non-dev key, a known dev key must be rejected.
        let mut mixed_keys = Vec::with_capacity(64);
        mixed_keys.extend_from_slice(&fresh_pkg.signer_pubkey);
        mixed_keys.extend_from_slice(&dev_pkg.signer_pubkey);
        dev_engine
            .fs
            .write_file(DEFAULT_PKG_PUBKEY_PATH, &mixed_keys, false)
            .unwrap();
        let mixed_rejected =
            dev_engine.handle_call(ADMIN, &pkg_install_req("/packages/dev.rpkg"), 3);
        assert_eq!(mixed_rejected.status, Err(RBusError::Denied));
        assert_eq!(detail(&mixed_rejected), Some("dev_signing_key_rejected"));

        // c) Explicitly creating `/etc/pkg/allow-dev-keys` permits the dev key.
        dev_engine
            .fs
            .write_file(ALLOW_DEV_PKG_KEYS_PATH, b"allow-dev-keys=1\n", false)
            .unwrap();
        let allowed = dev_engine.handle_call(ADMIN, &pkg_install_req("/packages/dev.rpkg"), 4);
        assert_eq!(
            allowed.status,
            Ok(()),
            "dev key #{idx} should succeed when /etc/pkg/allow-dev-keys exists"
        );
        assert_eq!(
            dev_engine.fs().files.get("/opt/dev/file.txt").unwrap(),
            b"dev\n"
        );
    }

    // Confirm non-admin AGENT is still denied on pkg.install even when allow-dev-keys exists.
    assert_eq!(
        engine
            .handle_call(AGENT, &pkg_install_req("/packages/fresh.rpkg"), 5)
            .status,
        Err(RBusError::Denied)
    );
}

#[test]
fn installed_system_missing_shadow_fails_closed_and_blocks_admin_bootstrap() {
    let mut fs = MockFs::new();
    fs.seed_file(INSTALLED_MARKER_PATH, b"installed=1\nusername=joe\n");
    fs.seed_file("/etc/user.cfg", b"username=joe\n");
    let mut engine = BrokerEngine::new(fs);

    let writer = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 42),
        is_admin: false,
    };
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: writer.subject,
                scope: ResourceScope::Service(String::from("session")),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            1,
        )
        .unwrap();

    // Missing `/etc/shadow.cfg` on an installed system MUST report `shadow_corrupt=true`
    // and NEVER downgrade `session.set_password` to `ActionMask::WRITE` for unauthenticated bootstrap.
    let hijack = engine.handle_call(
        writer,
        &sreq(
            "set_password",
            vec![
                (
                    String::from("username"),
                    Value::Str(String::from("mallory")),
                ),
                (
                    String::from("new_password"),
                    Value::Str(String::from("MalloryAdmin!1")),
                ),
            ],
        ),
        2,
    );
    assert_eq!(hijack.status, Err(RBusError::Denied));
    assert!(!engine.fs().files.contains_key(SHADOW_CFG_PATH));

    let admin_set = engine.handle_call(
        ADMIN,
        &sreq(
            "set_password",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("new_password"),
                    Value::Str(String::from("ResetPass!1")),
                ),
            ],
        ),
        3,
    );
    assert_eq!(admin_set.status, Err(RBusError::Denied));
    assert_eq!(detail(&admin_set), Some("shadow_corrupt"));

    let verify_user = engine.handle_call(
        writer,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AnyPass!1")),
                ),
            ],
        ),
        4,
    );
    assert_eq!(verify_user.status, Err(RBusError::Denied));
    assert_eq!(detail(&verify_user), Some("shadow_corrupt"));

    let st = engine.handle_call(writer, &sreq("status", Vec::new()), 5);
    assert_eq!(st.status, Ok(()));
    assert_eq!(
        st.payload.get("shadow_configured").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        st.payload.get("shadow_corrupt").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        st.payload.get("is_admin").and_then(Value::as_bool),
        Some(false)
    );

    let users = engine.handle_call(ADMIN, &sreq("users", Vec::new()), 6);
    assert_eq!(users.status, Ok(()));
    assert_eq!(
        users.payload.get("shadow_corrupt").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        users.payload.get("active_role").and_then(Value::as_str),
        Some("standard")
    );
}

#[test]
fn session_verify_user_validates_without_unlocking_or_leaking_passwords() {
    let mut fs = MockFs::new();
    fs.seed_file("/etc/user.cfg", b"username=joe\n");
    fs.vault_passphrase = Some(String::from("AdminSecret#2026"));
    let mut engine = BrokerEngine::new(fs);

    let serial_gate = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 43),
        is_admin: false,
    };
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: serial_gate.subject,
                scope: ResourceScope::Service(String::from("session")),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            1,
        )
        .unwrap();

    // 1. Missing shadow fails closed with `shadow_not_configured`.
    let missing = engine.handle_call(
        serial_gate,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AdminSecret#2026")),
                ),
            ],
        ),
        2,
    );
    assert_eq!(missing.status, Err(RBusError::Denied));
    assert_eq!(detail(&missing), Some("shadow_not_configured"));

    // 2. Corrupt shadow fails closed with `shadow_corrupt`.
    engine
        .fs
        .write_file(SHADOW_CFG_PATH, b"corrupt-entry\n", false)
        .unwrap();
    let corrupt = engine.handle_call(
        serial_gate,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AdminSecret#2026")),
                ),
            ],
        ),
        3,
    );
    assert_eq!(corrupt.status, Err(RBusError::Denied));
    assert_eq!(detail(&corrupt), Some("shadow_corrupt"));

    // 3. Configure admin `joe` and standard `alice`, then lock session & /vault.
    engine.fs.unlink(SHADOW_CFG_PATH).unwrap();
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &sreq(
                    "set_password",
                    vec![
                        (String::from("username"), Value::Str(String::from("joe"))),
                        (
                            String::from("new_password"),
                            Value::Str(String::from("AdminSecret#2026")),
                        ),
                    ],
                ),
                4,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &sreq(
                    "create_user",
                    vec![
                        (String::from("username"), Value::Str(String::from("alice"))),
                        (
                            String::from("password"),
                            Value::Str(String::from("AliceSecret#2026")),
                        ),
                        (String::from("role"), Value::Str(String::from("standard"))),
                    ],
                ),
                5,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(ADMIN, &sreq("lock", Vec::new()), 6)
            .status,
        Ok(())
    );
    assert!(engine.session_locked);
    assert!(!engine.fs().vault_unlocked);

    // 4. Reject invalid username and empty/whitespace password.
    for bad_user in ["", "   ", "bad/user", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
        let resp = engine.handle_call(
            serial_gate,
            &sreq(
                "verify_user",
                vec![
                    (String::from("username"), Value::Str(String::from(bad_user))),
                    (
                        String::from("password"),
                        Value::Str(String::from("AdminSecret#2026")),
                    ),
                ],
            ),
            7,
        );
        assert_eq!(resp.status, Err(RBusError::Invalid));
        assert_eq!(detail(&resp), Some("invalid_username"));
    }
    for blank in ["", "   ", "\t "] {
        let resp = engine.handle_call(
            serial_gate,
            &sreq(
                "verify_user",
                vec![
                    (String::from("username"), Value::Str(String::from("joe"))),
                    (String::from("password"), Value::Str(String::from(blank))),
                ],
            ),
            8,
        );
        assert_eq!(resp.status, Err(RBusError::Denied));
        assert_eq!(detail(&resp), Some("empty_password_denied"));
    }

    // 5. Reject wrong password and unknown user.
    let wrong_pw = engine.handle_call(
        serial_gate,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("WrongSecret#9999")),
                ),
            ],
        ),
        9,
    );
    assert_eq!(wrong_pw.status, Err(RBusError::Denied));
    assert_eq!(detail(&wrong_pw), Some("invalid_credentials"));

    let unknown_user = engine.handle_call(
        serial_gate,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("ghost"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AdminSecret#2026")),
                ),
            ],
        ),
        10,
    );
    assert_eq!(unknown_user.status, Err(RBusError::Denied));
    assert_eq!(detail(&unknown_user), Some("invalid_credentials"));

    // 6. Accept valid admin & standard credentials WITHOUT unlocking session or /vault!
    let ok_admin = engine.handle_call(
        serial_gate,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AdminSecret#2026")),
                ),
            ],
        ),
        11,
    );
    assert_eq!(ok_admin.status, Ok(()));
    assert_eq!(
        ok_admin.payload.get("verified").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        ok_admin.payload.get("user").and_then(Value::as_str),
        Some("joe")
    );
    assert_eq!(
        ok_admin.payload.get("role").and_then(Value::as_str),
        Some("admin")
    );
    assert_eq!(
        ok_admin.payload.get("is_admin").and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        engine.session_locked,
        "verify_user must NOT unlock desktop session"
    );
    assert!(
        !engine.fs().vault_unlocked,
        "verify_user must NOT unlock /vault"
    );

    let ok_std = engine.handle_call(
        serial_gate,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("alice"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AliceSecret#2026")),
                ),
            ],
        ),
        12,
    );
    assert_eq!(ok_std.status, Ok(()));
    assert_eq!(
        ok_std.payload.get("verified").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        ok_std.payload.get("user").and_then(Value::as_str),
        Some("alice")
    );
    assert_eq!(
        ok_std.payload.get("role").and_then(Value::as_str),
        Some("standard")
    );
    assert_eq!(
        ok_std.payload.get("is_admin").and_then(Value::as_bool),
        Some(false)
    );
    assert!(engine.session_locked);
    assert!(!engine.fs().vault_unlocked);

    // 7. Confirmation-gated `verify_user` MUST redact password in approval preview & `approval.show`.
    let gated = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 44),
        is_admin: false,
    };
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: gated.subject,
                scope: ResourceScope::Service(String::from("session")),
                actions: ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::Required,
                expires_tick: None,
                snapshot_name: None,
            },
            13,
        )
        .unwrap();
    let queued = engine.handle_call(
        gated,
        &sreq(
            "verify_user",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("ApprovalSecret#77")),
                ),
            ],
        ),
        14,
    );
    assert_eq!(queued.status, Err(RBusError::ConfirmationRequired));
    let aid = queued
        .payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .expect("approval_id");
    let show = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("approval"),
            action: String::from("show"),
            resource: String::from("service:approval"),
            args: vec![(String::from("id"), Value::U64(aid))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        15,
    );
    assert_eq!(show.status, Ok(()));
    let preview = show.payload.get("preview").and_then(Value::as_str).unwrap();
    let full = show
        .payload
        .get("full_content")
        .and_then(Value::as_str)
        .unwrap();
    assert!(preview.contains("[secret redacted]"));
    assert!(full.contains("[secret redacted]"));
    assert!(!preview.contains("ApprovalSecret#77"));
    assert!(!full.contains("ApprovalSecret#77"));

    // 8. `/var/audit.log` MUST record `verify_user` calls and NEVER leak any plaintext password.
    let audit = core::str::from_utf8(engine.fs().files.get(AUDIT_LOG_PATH).unwrap()).unwrap();
    assert!(audit.contains("\"verify_user\""));
    for secret in [
        "AdminSecret#2026",
        "AliceSecret#2026",
        "WrongSecret#9999",
        "ApprovalSecret#77",
    ] {
        assert!(
            !audit.contains(secret),
            "audit log leaked plaintext secret {secret}"
        );
    }
}
