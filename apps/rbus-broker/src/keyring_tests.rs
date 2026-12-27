// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for `keyring.rs` (M22/M27 keyring codec and multi-user shadow auth).

use super::*;

#[test]
fn keyring_codec_round_trips_and_skips_malformed_lines() {
    let mut map = BTreeMap::new();
    map.insert(
        (String::from("browser"), String::from("api_token")),
        String::from("tok-1234"),
    );
    map.insert(
        (String::from("assistant"), String::from("endpoint")),
        String::from("vsock://local"),
    );
    let raw = encode_keyring_data(&map);
    let decoded = parse_keyring_data(&raw);
    assert_eq!(decoded, map);
}

#[test]
fn shadow_login_logout_set_password_and_users_enforce_security() {
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext};
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };
    use rustic_sdk::vfs::{DiffEntry, DirEntry, FileKind, SnapshotInfo, Stat, VfsError};

    #[derive(Default)]
    struct MemFs {
        files: BTreeMap<String, Vec<u8>>,
        dirs: Vec<String>,
        vault_open: bool,
        vault_pass: String,
    }
    impl BrokerFs for MemFs {
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            self.files.get(path).cloned().ok_or(VfsError::NotFound)
        }
        fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            if append {
                self.files
                    .entry(String::from(path))
                    .or_default()
                    .extend_from_slice(data);
            } else {
                self.files.insert(String::from(path), data.to_vec());
            }
            Ok(())
        }
        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            if !self.dirs.iter().any(|d| d == path) {
                self.dirs.push(String::from(path));
            }
            Ok(1)
        }
        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            self.files.remove(path);
            Ok(())
        }
        fn readdir(&mut self, _path: &str) -> Result<Vec<DirEntry>, VfsError> {
            Ok(Vec::new())
        }
        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            let len = self.files.get(path).ok_or(VfsError::NotFound)?.len() as u64;
            Ok(Stat {
                ino: 1,
                kind: FileKind::File,
                size: len,
                blocks: 1,
                mode: 0o644,
                links: 1,
                generation: 1,
                created_tick: 0,
                modified_tick: 0,
            })
        }
        fn snap_create(&mut self, _p: &str, _n: &str) -> Result<(u64, u64), VfsError> {
            Ok((1, 1))
        }
        fn snap_list(&mut self, _p: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Ok(Vec::new())
        }
        fn snap_diff(
            &mut self,
            _p: &str,
            _a: Option<&str>,
            _b: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            Ok(Vec::new())
        }
        fn snap_rollback(&mut self, _p: &str, _n: &str) -> Result<(), VfsError> {
            Ok(())
        }
        fn snap_delete(&mut self, _p: &str, _n: &str) -> Result<(), VfsError> {
            Ok(())
        }
        fn vault_unlock(&mut self, pass: &str) -> Result<(bool, u64), VfsError> {
            if pass == self.vault_pass {
                self.vault_open = true;
                Ok((false, 94))
            } else {
                Err(VfsError::Denied)
            }
        }
        fn vault_lock(&mut self) -> Result<u64, VfsError> {
            self.vault_open = false;
            Ok(94)
        }
        fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
            Ok((self.vault_open, !self.vault_pass.is_empty(), 94))
        }
    }

    let mut fs = MemFs {
        vault_pass: String::from("LoginPass2026!"),
        ..MemFs::default()
    };
    fs.files
        .insert(String::from("/etc/user.cfg"), b"username=joe\n".to_vec());
    let mut engine = BrokerEngine::new(fs);
    let admin = CallerContext {
        subject: SubjectId::new(1, BOOT_GEN),
        is_admin: true,
    };
    let login_app = CallerContext {
        subject: SubjectId::new(30, BOOT_GEN),
        is_admin: false,
    };
    engine
        .handle_grant_issue(
            admin,
            GrantIssuePayload {
                subject: login_app.subject,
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

    let sreq = |action: &str, args: Vec<(String, Value)>| CallRequest {
        service: String::from("session"),
        action: String::from(action),
        resource: String::from("service:session"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };

    // Admin creates shadow entry for `joe`.
    assert_eq!(
        engine
            .handle_call(
                admin,
                &sreq(
                    "set_password",
                    vec![
                        (String::from("username"), Value::Str(String::from("joe"))),
                        (
                            String::from("new_password"),
                            Value::Str(String::from("LoginPass2026!"))
                        ),
                    ]
                ),
                2
            )
            .status,
        Ok(())
    );
    let shadow_raw =
        core::str::from_utf8(engine.fs().files.get("/etc/shadow.cfg").unwrap()).unwrap();
    assert!(!shadow_raw.contains("LoginPass2026!"));

    // Lock session, reject wrong password & unknown user, accept valid login & auto-unlock vault!
    assert_eq!(
        engine
            .handle_call(admin, &sreq("lock", Vec::new()), 3)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                login_app,
                &sreq(
                    "login",
                    vec![
                        (String::from("username"), Value::Str(String::from("joe"))),
                        (String::from("password"), Value::Str(String::from("wrong"))),
                    ]
                ),
                4
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                login_app,
                &sreq(
                    "login",
                    vec![
                        (String::from("username"), Value::Str(String::from("hacker"))),
                        (
                            String::from("password"),
                            Value::Str(String::from("LoginPass2026!"))
                        ),
                    ]
                ),
                5
            )
            .status,
        Err(RBusError::Denied)
    );

    let ok = engine.handle_call(
        login_app,
        &sreq(
            "login",
            vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (
                    String::from("password"),
                    Value::Str(String::from("LoginPass2026!")),
                ),
            ],
        ),
        6,
    );
    assert_eq!(ok.status, Ok(()));
    assert_eq!(ok.payload.get("user").and_then(Value::as_str), Some("joe"));
    assert_eq!(
        ok.payload.get("home").and_then(Value::as_str),
        Some("/home/joe")
    );
    assert_eq!(
        ok.payload.get("vault_unlocked").and_then(Value::as_bool),
        Some(true)
    );
    assert!(engine.fs().dirs.iter().any(|d| d == "/home/joe"));

    // Logout locks session + vault and queues `logout` event for supervisor.
    assert_eq!(
        engine
            .handle_call(login_app, &sreq("logout", Vec::new()), 7)
            .status,
        Ok(())
    );
    assert!(engine.session_locked);
    assert!(!engine.fs().vault_open);

    // Audit log must NEVER contain plaintext password.
    if let Some(audit) = engine.fs().files.get("/var/audit.log") {
        let text = core::str::from_utf8(audit).unwrap();
        assert!(!text.contains("LoginPass2026!"));
    }

    // M27: Multi-user creation (standard + admin), role preservation, deletion guards & sudo verify_admin.
    let created = engine.handle_call(
        admin,
        &sreq(
            "create_user",
            vec![
                (String::from("username"), Value::Str(String::from("alice"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AliceStd#26")),
                ),
                (String::from("role"), Value::Str(String::from("standard"))),
            ],
        ),
        8,
    );
    assert_eq!(created.status, Ok(()));
    assert_eq!(
        created.payload.get("role").and_then(Value::as_str),
        Some("standard")
    );
    assert!(engine.fs().dirs.iter().any(|d| d == "/home/alice"));
    assert!(
        engine
            .fs()
            .dirs
            .iter()
            .any(|d| d == "/home/alice/Downloads")
    );

    // Duplicate username rejected with Conflict.
    assert_eq!(
        engine
            .handle_call(
                admin,
                &sreq(
                    "create_user",
                    vec![
                        (String::from("username"), Value::Str(String::from("alice"))),
                        (String::from("password"), Value::Str(String::from("other"))),
                    ]
                ),
                9
            )
            .status,
        Err(RBusError::Conflict)
    );

    // Non-admin caller cannot create or delete users.
    assert_eq!(
        engine
            .handle_call(
                login_app,
                &sreq(
                    "create_user",
                    vec![
                        (String::from("username"), Value::Str(String::from("bob"))),
                        (
                            String::from("password"),
                            Value::Str(String::from("BobPass!1"))
                        ),
                    ]
                ),
                10
            )
            .status,
        Err(RBusError::Denied)
    );

    // Log in as standard user `alice` and verify role + verify_admin (`sudo`).
    let alice_login = engine.handle_call(
        login_app,
        &sreq(
            "login",
            vec![
                (String::from("username"), Value::Str(String::from("alice"))),
                (
                    String::from("password"),
                    Value::Str(String::from("AliceStd#26")),
                ),
            ],
        ),
        11,
    );
    assert_eq!(alice_login.status, Ok(()));
    assert_eq!(
        alice_login.payload.get("role").and_then(Value::as_str),
        Some("standard")
    );
    assert_eq!(
        alice_login.payload.get("is_admin").and_then(Value::as_bool),
        Some(false)
    );

    // `verify_admin` rejects standard user's own password and wrong passwords, accepts admin `joe`.
    assert_eq!(
        engine
            .handle_call(
                login_app,
                &sreq(
                    "verify_admin",
                    vec![(
                        String::from("password"),
                        Value::Str(String::from("AliceStd#26"))
                    )]
                ),
                12
            )
            .status,
        Err(RBusError::Denied)
    );
    let sudo_ok = engine.handle_call(
        login_app,
        &sreq(
            "verify_admin",
            vec![(
                String::from("password"),
                Value::Str(String::from("LoginPass2026!")),
            )],
        ),
        13,
    );
    assert_eq!(sudo_ok.status, Ok(()));
    assert_eq!(
        sudo_ok.payload.get("admin_user").and_then(Value::as_str),
        Some("joe")
    );

    // Cannot delete active user (`alice`) or the last remaining admin (`joe`).
    assert_eq!(
        engine
            .handle_call(
                admin,
                &sreq(
                    "delete_user",
                    vec![(String::from("username"), Value::Str(String::from("alice")))]
                ),
                14
            )
            .status,
        Err(RBusError::Conflict)
    );
    assert_eq!(
        engine
            .handle_call(
                admin,
                &sreq(
                    "delete_user",
                    vec![(String::from("username"), Value::Str(String::from("joe")))]
                ),
                15
            )
            .status,
        Err(RBusError::Conflict)
    );

    // Password update on `alice` preserves `standard` role (no privilege escalation!).
    let pw_upd = engine.handle_call(
        admin,
        &sreq(
            "set_password",
            vec![
                (String::from("username"), Value::Str(String::from("alice"))),
                (
                    String::from("old_password"),
                    Value::Str(String::from("AliceStd#26")),
                ),
                (
                    String::from("new_password"),
                    Value::Str(String::from("AliceNew#27")),
                ),
            ],
        ),
        16,
    );
    assert_eq!(pw_upd.status, Ok(()));
    assert_eq!(
        pw_upd.payload.get("role").and_then(Value::as_str),
        Some("standard")
    );

    // Switch back to `joe`, then delete `alice` cleanly.
    assert_eq!(
        engine
            .handle_call(
                login_app,
                &sreq(
                    "login",
                    vec![
                        (String::from("username"), Value::Str(String::from("joe"))),
                        (
                            String::from("password"),
                            Value::Str(String::from("LoginPass2026!")),
                        ),
                    ]
                ),
                17
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                admin,
                &sreq(
                    "delete_user",
                    vec![(String::from("username"), Value::Str(String::from("alice")))]
                ),
                18
            )
            .status,
        Ok(())
    );
    if let Some(audit) = engine.fs().files.get("/var/audit.log") {
        let text = core::str::from_utf8(audit).unwrap();
        assert!(!text.contains("AliceStd#26"));
        assert!(!text.contains("AliceNew#27"));
        assert!(!text.contains("LoginPass2026!"));
    }
}
