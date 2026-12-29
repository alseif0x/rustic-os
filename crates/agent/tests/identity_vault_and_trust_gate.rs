// SPDX-License-Identifier: Apache-2.0
//! Comprehensive M133 Part 2 (`#288` & `#307`) integration tests covering:
//! 1. Per-account & per-app `ChaCha20Poly1305` `PasswordManager` isolation, AEAD tamper
//!    resistance, and `on_session_lock()` key zeroization.
//! 2. Optional FIDO2 / WebAuthn CTAP2 P-256 ECDSA assertion verification (raw & DER),
//!    `rp_id_hash`, `UserPresence`/`UserVerification`, strictly monotonic `sign_count`
//!    anti-cloning (`CloneSuspected`), and graceful no-key fallback.
//! 3. Strict `StandardUser` vs `Admin` vs `LockedSession` vs `AgentCaller` boundaries
//!    (`AgentCredentialAccessDenied`, `SessionLockedDenied`, `AdminRecoverySlotDenied`).
//! 4. Planted-secret diagnostic & audit leak audit proving `planted_markers_leaked == 0`.

use rustic_agent::identity_vault::{
    AuthDecision, AuthenticatorTransport, CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT,
    CREDENTIALS_EXCLUDED_FROM_TELEMETRY, CredentialKind, FLAG_UP, FLAG_UV, FallbackPolicy,
    Fido2AuthenticatorRegistry, Fido2Signature, IDENTITY_VAULT_SCHEMA, IdentityAction,
    IdentityBoundaryGate, IdentityCallerRole, IdentityVaultError, PasswordManager,
    SoftwarePasskeyAuthenticator, StoreCredentialParams, VerificationRequirement,
};

#[test]
fn password_manager_enforces_account_app_origin_isolation_aead_tamper_and_lock_zeroization() {
    let mut pm = PasswordManager::new();
    let salt_a = *b"alice-salt-00001";
    let salt_b = *b"bob-salt-0000002";

    pm.unlock_account("alice", b"AliceStrongPass#1", salt_a)
        .expect("unlock alice");
    pm.unlock_account("bob", b"BobStrongPass#2", salt_b)
        .expect("unlock bob");
    assert_eq!(pm.unlocked_account_count(), 2);

    // Wrong passphrase on existing account must fail closed.
    assert_eq!(
        pm.unlock_account("alice", b"WrongPassphrase", salt_a),
        Err(IdentityVaultError::InvalidPassphrase)
    );

    // Coarse tier identifiers are forbidden per ADR-0002.
    assert_eq!(
        pm.unlock_account("high", b"ValidPass", salt_a),
        Err(IdentityVaultError::CoarseTierForbidden)
    );

    let alice_bank_secret = b"BankVaultSecret-998877";
    let alice_mail_secret = b"ImapSecret-112233";
    let bob_bank_secret = b"BobBankSecret-445566";

    let meta_ab = pm
        .store_credential(
            "alice",
            "browser",
            StoreCredentialParams {
                credential_id: "bank-login",
                account_id: "alice",
                app_id: "browser",
                origin: "https://bank.example",
                username_hint: "alice@bank.example",
                kind: CredentialKind::Password,
                secret: alice_bank_secret,
                tick: 10,
            },
        )
        .expect("store alice browser credential");
    assert!(meta_ab.excluded_from_telemetry);
    assert!(meta_ab.excluded_from_agent_context);
    assert_eq!(meta_ab.revision, 1);

    pm.store_credential(
        "alice",
        "mail",
        StoreCredentialParams {
            credential_id: "imap-token",
            account_id: "alice",
            app_id: "mail",
            origin: "imaps://mail.example",
            username_hint: "alice@mail.example",
            kind: CredentialKind::ApiToken,
            secret: alice_mail_secret,
            tick: 11,
        },
    )
    .expect("store alice mail credential");

    pm.store_credential(
        "bob",
        "browser",
        StoreCredentialParams {
            credential_id: "bob-bank",
            account_id: "bob",
            app_id: "browser",
            origin: "https://bank.example",
            username_hint: "bob@bank.example",
            kind: CredentialKind::Password,
            secret: bob_bank_secret,
            tick: 12,
        },
    )
    .expect("store bob browser credential");

    // Plaintext secrets must NEVER appear inside encrypted ciphertexts or Debug output.
    assert!(!pm.any_ciphertext_contains(alice_bank_secret));
    assert!(!pm.any_ciphertext_contains(alice_mail_secret));
    assert!(!pm.any_ciphertext_contains(bob_bank_secret));
    let pm_debug = format!("{pm:?}");
    assert!(!pm_debug.contains("BankVaultSecret-998877"));
    assert!(!pm_debug.contains("BobBankSecret-445566"));

    // Exact owning (account, app, origin) read succeeds; Debug redacts secret.
    let decrypted = pm
        .read_credential(
            "alice",
            "browser",
            "https://bank.example",
            "alice",
            "bank-login",
        )
        .expect("alice browser reads own bank credential");
    assert_eq!(decrypted.secret_bytes(), alice_bank_secret);
    let dec_debug = format!("{decrypted:?}");
    assert!(!dec_debug.contains("BankVaultSecret-998877"));
    assert!(dec_debug.contains("[REDACTED]"));

    // Cross-account read and write are strictly forbidden.
    assert_eq!(
        pm.read_credential(
            "alice",
            "browser",
            "https://bank.example",
            "bob",
            "bob-bank"
        )
        .unwrap_err(),
        IdentityVaultError::CrossAccountAccessDenied
    );
    assert_eq!(
        pm.read_credential(
            "alice",
            "browser",
            "https://bank.example",
            "alice",
            "bob-bank"
        )
        .unwrap_err(),
        IdentityVaultError::CrossAccountAccessDenied
    );
    assert_eq!(
        pm.store_credential(
            "alice",
            "browser",
            StoreCredentialParams {
                credential_id: "hijack",
                account_id: "bob",
                app_id: "browser",
                origin: "https://bank.example",
                username_hint: "bob",
                kind: CredentialKind::Password,
                secret: b"evil",
                tick: 13,
            },
        ),
        Err(IdentityVaultError::CrossAccountAccessDenied)
    );

    // Cross-app read & origin mismatch are strictly forbidden.
    assert_eq!(
        pm.read_credential(
            "alice",
            "mail",
            "https://bank.example",
            "alice",
            "bank-login"
        )
        .unwrap_err(),
        IdentityVaultError::CrossAppAccessDenied
    );
    assert_eq!(
        pm.read_credential(
            "alice",
            "browser",
            "https://phishing.example",
            "alice",
            "bank-login"
        )
        .unwrap_err(),
        IdentityVaultError::OriginMismatch
    );

    // Metadata listing is strictly scoped to (account, app).
    let alice_browser_list = pm.list_metadata("alice", "browser").unwrap();
    assert_eq!(alice_browser_list.len(), 1);
    assert_eq!(alice_browser_list[0].credential_id, "bank-login");
    let alice_mail_list = pm.list_metadata("alice", "mail").unwrap();
    assert_eq!(alice_mail_list.len(), 1);
    assert_eq!(alice_mail_list[0].credential_id, "imap-token");

    // AEAD ChaCha20-Poly1305 tamper checks: 1-bit flip in ciphertext or tag MUST fail.
    let original_blob = pm.export_sealed_blob("alice", "bank-login").unwrap();
    let mut bad_ct = original_blob.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    pm.import_sealed_blob(bad_ct).unwrap();
    assert_eq!(
        pm.read_credential(
            "alice",
            "browser",
            "https://bank.example",
            "alice",
            "bank-login"
        )
        .unwrap_err(),
        IdentityVaultError::CryptoAuthFailed
    );

    let mut bad_tag = original_blob.clone();
    bad_tag.tag[15] ^= 0x80;
    pm.import_sealed_blob(bad_tag).unwrap();
    assert_eq!(
        pm.read_credential(
            "alice",
            "browser",
            "https://bank.example",
            "alice",
            "bank-login"
        )
        .unwrap_err(),
        IdentityVaultError::CryptoAuthFailed
    );

    // Scope transplant (moving ciphertext to another app_id) MUST fail AEAD auth.
    let mut transplanted = original_blob.clone();
    transplanted.scope.app_id = String::from("mail");
    pm.import_sealed_blob(transplanted).unwrap();
    assert_eq!(
        pm.read_credential(
            "alice",
            "mail",
            "https://bank.example",
            "alice",
            "bank-login"
        )
        .unwrap_err(),
        IdentityVaultError::CryptoAuthFailed
    );

    // Restore authentic sealed blob and verify on_session_lock() zeroizes all keys.
    pm.import_sealed_blob(original_blob).unwrap();
    let lock_report = pm.on_session_lock();
    assert_eq!(lock_report.accounts_locked, 2);
    assert_eq!(lock_report.key_bytes_zeroized, 64);
    assert_eq!(lock_report.active_unlocked_accounts, 0);
    assert!(pm.is_session_locked());
    assert!(!pm.is_account_unlocked("alice"));
    assert!(!pm.is_account_unlocked("bob"));

    // Locked session denies reads, writes, and listings.
    assert_eq!(
        pm.read_credential(
            "alice",
            "browser",
            "https://bank.example",
            "alice",
            "bank-login"
        )
        .unwrap_err(),
        IdentityVaultError::SessionLockedDenied
    );
    assert_eq!(
        pm.list_metadata("alice", "browser"),
        Err(IdentityVaultError::SessionLockedDenied)
    );

    // Re-unlocking alice restores only alice (bob remains locked).
    pm.unlock_account("alice", b"AliceStrongPass#1", salt_a)
        .expect("re-unlock alice");
    assert!(pm.is_account_unlocked("alice"));
    assert!(!pm.is_account_unlocked("bob"));
    let restored = pm
        .read_credential(
            "alice",
            "browser",
            "https://bank.example",
            "alice",
            "bank-login",
        )
        .expect("alice reads after re-unlock");
    assert_eq!(restored.secret_bytes(), alice_bank_secret);
    assert_eq!(
        pm.read_credential("bob", "browser", "https://bank.example", "bob", "bob-bank")
            .unwrap_err(),
        IdentityVaultError::AccountNotUnlocked
    );
}

#[test]
fn fido2_verifies_real_p256_assertions_flags_anti_clone_and_supports_graceful_fallback() {
    let mut reg = Fido2AuthenticatorRegistry::new();
    let seed = *b"rustic-p256-hw-key-seed-00000042";
    let mut token = SoftwarePasskeyAuthenticator::from_seed(
        b"cred-alice-yubikey-1",
        "rusticos.local",
        &seed,
        10,
    )
    .expect("create p256 software authenticator");

    // Private scalar must never appear in Debug representation.
    let tok_dbg = format!("{token:?}");
    assert!(tok_dbg.contains("[REDACTED]"));

    // Off-curve public key is rejected at registration time.
    let mut bad_pk = token.public_key_sec1();
    bad_pk[64] ^= 0x01;
    assert_eq!(
        reg.register_credential(
            "alice",
            "rusticos.local",
            b"bad-cred",
            bad_pk,
            0,
            AuthenticatorTransport::UsbHid,
            "Bad Key",
            1,
        ),
        Err(IdentityVaultError::InvalidPublicKey)
    );

    // Valid uncompressed P-256 public key registers cleanly.
    reg.register_credential(
        "alice",
        "rusticos.local",
        token.credential_id(),
        token.public_key_sec1(),
        10,
        AuthenticatorTransport::UsbHid,
        "Alice USB-C Key",
        2,
    )
    .expect("register alice passkey");

    // 1. Real P-256 Raw (r, s) assertion with UP + UV verifies & advances sign_count 10 -> 11.
    let raw_assertion = token
        .sign_assertion(
            "chal-raw-001",
            "https://rusticos.local",
            FLAG_UP | FLAG_UV,
            false,
        )
        .expect("sign raw assertion");
    let out1 = reg
        .verify_assertion(
            "alice",
            "rusticos.local",
            "chal-raw-001",
            VerificationRequirement::UserVerificationRequired,
            &raw_assertion,
        )
        .expect("verify raw p256 assertion");
    assert_eq!((out1.previous_sign_count, out1.new_sign_count), (10, 11));
    assert!(out1.user_present && out1.user_verified);

    // 2. Real P-256 ASN.1 DER assertion with UP + UV verifies & advances sign_count 11 -> 12.
    let der_assertion = token
        .sign_assertion(
            "chal-der-002",
            "https://rusticos.local",
            FLAG_UP | FLAG_UV,
            true,
        )
        .expect("sign der assertion");
    assert!(matches!(der_assertion.signature, Fido2Signature::Der(_)));
    let out2 = reg
        .verify_assertion(
            "alice",
            "rusticos.local",
            "chal-der-002",
            VerificationRequirement::UserVerificationRequired,
            &der_assertion,
        )
        .expect("verify der p256 assertion");
    assert_eq!((out2.previous_sign_count, out2.new_sign_count), (11, 12));

    // 3. Negative checks: wrong RP ID, wrong challenge, missing UP, missing UV, cross-account, tampered sig.
    let wrong_rp = token
        .sign_assertion_with_counter(
            "evil.example",
            "chal-rp",
            "https://evil.example",
            FLAG_UP | FLAG_UV,
            13,
            false,
        )
        .unwrap();
    assert_eq!(
        reg.verify_assertion(
            "alice",
            "rusticos.local",
            "chal-rp",
            VerificationRequirement::PresenceOnly,
            &wrong_rp,
        ),
        Err(IdentityVaultError::RpIdMismatch)
    );

    let no_up = token
        .sign_assertion_with_counter(
            "rusticos.local",
            "chal-up",
            "https://rusticos.local",
            0x00,
            13,
            false,
        )
        .unwrap();
    assert_eq!(
        reg.verify_assertion(
            "alice",
            "rusticos.local",
            "chal-up",
            VerificationRequirement::PresenceOnly,
            &no_up,
        ),
        Err(IdentityVaultError::UserPresenceRequired)
    );

    let up_only = token
        .sign_assertion_with_counter(
            "rusticos.local",
            "chal-uv",
            "https://rusticos.local",
            FLAG_UP,
            13,
            false,
        )
        .unwrap();
    assert_eq!(
        reg.verify_assertion(
            "alice",
            "rusticos.local",
            "chal-uv",
            VerificationRequirement::UserVerificationRequired,
            &up_only,
        ),
        Err(IdentityVaultError::UserVerificationRequired)
    );
    assert_eq!(
        reg.verify_assertion(
            "alice",
            "rusticos.local",
            "wrong-challenge",
            VerificationRequirement::PresenceOnly,
            &up_only,
        ),
        Err(IdentityVaultError::ChallengeMismatch)
    );
    assert_eq!(
        reg.verify_assertion(
            "bob",
            "rusticos.local",
            "chal-uv",
            VerificationRequirement::PresenceOnly,
            &up_only,
        ),
        Err(IdentityVaultError::CrossAccountAccessDenied)
    );

    // 1-bit tamper in signature MUST fail cryptographic P-256 verification and NOT advance sign_count.
    let mut tampered = up_only.clone();
    if let Fido2Signature::Raw { ref mut s, .. } = tampered.signature {
        s[31] ^= 0x01;
    }
    assert_eq!(
        reg.verify_assertion(
            "alice",
            "rusticos.local",
            "chal-uv",
            VerificationRequirement::PresenceOnly,
            &tampered,
        ),
        Err(IdentityVaultError::InvalidAssertionSignature)
    );
    assert_eq!(reg.list_for_account("alice")[0].sign_count, 12);

    // 4. Optional hardware-key graceful fallback when no hardware key is attached.
    let fallback = reg
        .authenticate_or_fallback(
            "alice",
            "rusticos.local",
            "chal-fb",
            VerificationRequirement::PresenceOnly,
            FallbackPolicy::AllowPasswordFallback,
            None,
            false,
        )
        .expect("graceful fallback when no hardware key is present");
    assert_eq!(
        fallback,
        AuthDecision::FallbackToPassword {
            reason: "no_hardware_security_key_present",
            hardware_key_present: false,
        }
    );
    assert_eq!(
        reg.authenticate_or_fallback(
            "alice",
            "rusticos.local",
            "chal-fb",
            VerificationRequirement::PresenceOnly,
            FallbackPolicy::RequireHardwareKey,
            None,
            false,
        ),
        Err(IdentityVaultError::HardwareKeyUnavailable)
    );
    // A bad assertion MUST NEVER silently downgrade to password fallback.
    assert_eq!(
        reg.authenticate_or_fallback(
            "alice",
            "rusticos.local",
            "chal-uv",
            VerificationRequirement::PresenceOnly,
            FallbackPolicy::AllowPasswordFallback,
            Some(&tampered),
            true,
        ),
        Err(IdentityVaultError::InvalidAssertionSignature)
    );

    // 5. Anti-cloning strictly monotonic sign_count detection (`CloneSuspected`):
    // Replaying counter 12 (<= stored 12) with a VALID signature flags CloneSuspected!
    let cloned_replay = token
        .sign_assertion_with_counter(
            "rusticos.local",
            "chal-clone-1",
            "https://rusticos.local",
            FLAG_UP | FLAG_UV,
            12,
            false,
        )
        .unwrap();
    assert_eq!(
        reg.verify_assertion(
            "alice",
            "rusticos.local",
            "chal-clone-1",
            VerificationRequirement::UserVerificationRequired,
            &cloned_replay,
        ),
        Err(IdentityVaultError::CloneSuspected)
    );
    assert_eq!(reg.cloned_alert_count(), 1);
    assert!(reg.list_for_account("alice")[0].cloned_flagged);

    // Once flagged as cloned, even a higher counter (99) remains rejected until revoked/re-enrolled.
    let later_after_clone = token
        .sign_assertion_with_counter(
            "rusticos.local",
            "chal-after-clone",
            "https://rusticos.local",
            FLAG_UP | FLAG_UV,
            99,
            false,
        )
        .unwrap();
    assert_eq!(
        reg.verify_assertion(
            "alice",
            "rusticos.local",
            "chal-after-clone",
            VerificationRequirement::UserVerificationRequired,
            &later_after_clone,
        ),
        Err(IdentityVaultError::CloneSuspected)
    );
}

#[test]
fn boundary_gate_enforces_standard_admin_locked_agent_roles_and_zero_planted_secret_leaks() {
    let mut pm = PasswordManager::new();
    let fido2 = Fido2AuthenticatorRegistry::new();
    let mut gate = IdentityBoundaryGate::new();

    // Plant 4 distinct synthetic secret classes (passphrase, API key, recovery key, passkey seed).
    let planted_pass = "PLANTED-VAULT-PASS-9f8e7d6c";
    let planted_api = "sk-planted-live-4411223344";
    let planted_rec = "RUSTIC-REC-KEY-7788-9900-AABB";
    let planted_seed = "P256-SEED-DEAD-BEEF-CAFE-0042";

    gate.register_planted_marker("passphrase", planted_pass)
        .unwrap();
    gate.register_planted_marker("api_key", planted_api)
        .unwrap();
    gate.register_planted_marker("recovery_key", planted_rec)
        .unwrap();
    gate.register_planted_marker("passkey_private_seed", planted_seed)
        .unwrap();

    pm.unlock_account("alice", planted_pass.as_bytes(), *b"salt-alice-12345")
        .unwrap();
    pm.unlock_account("admin", b"AdminUnlock#99", *b"salt-admin-67890")
        .unwrap();

    pm.store_credential(
        "alice",
        "browser",
        StoreCredentialParams {
            credential_id: "api-key-1",
            account_id: "alice",
            app_id: "browser",
            origin: "https://api.example",
            username_hint: "alice",
            kind: CredentialKind::ApiToken,
            secret: planted_api.as_bytes(),
            tick: 1,
        },
    )
    .unwrap();
    pm.store_credential(
        "admin",
        "recovery",
        StoreCredentialParams {
            credential_id: "fde-slot-0",
            account_id: "admin",
            app_id: "recovery",
            origin: "rustic://local-fde",
            username_hint: "admin",
            kind: CredentialKind::RecoverySlot,
            secret: planted_rec.as_bytes(),
            tick: 2,
        },
    )
    .unwrap();

    let std_alice = IdentityCallerRole::StandardUser {
        account_id: String::from("alice"),
        app_id: String::from("browser"),
    };
    let admin_unconfirmed = IdentityCallerRole::Admin {
        account_id: String::from("admin"),
        app_id: String::from("recovery"),
        hardware_confirmed: false,
    };
    let admin_confirmed = IdentityCallerRole::Admin {
        account_id: String::from("admin"),
        app_id: String::from("recovery"),
        hardware_confirmed: true,
    };
    let locked_role = IdentityCallerRole::LockedSession {
        account_id: String::from("alice"),
    };
    let agent_role = IdentityCallerRole::AgentCaller {
        agent_id: String::from("planner-1"),
        delegated_account_id: String::from("alice"),
        app_id: String::from("browser"),
    };

    let read_alice_browser = IdentityAction::ReadCredential {
        target_account: String::from("alice"),
        target_app: String::from("browser"),
        origin: String::from("https://api.example"),
        credential_id: String::from("api-key-1"),
    };
    let read_alice_mail = IdentityAction::ReadCredential {
        target_account: String::from("alice"),
        target_app: String::from("mail"),
        origin: String::from("imaps://mail.example"),
        credential_id: String::from("imap-1"),
    };
    let read_bob_browser = IdentityAction::ReadCredential {
        target_account: String::from("bob"),
        target_app: String::from("browser"),
        origin: String::from("https://bank.example"),
        credential_id: String::from("bob-bank"),
    };
    let read_admin_slot = IdentityAction::ReadAdminRecoverySlot {
        target_account: String::from("admin"),
        slot_id: String::from("fde-slot-0"),
    };

    // Standard user: allowed own (account, app), denied cross-account, cross-app, and admin slot.
    assert_eq!(
        gate.authorize(&std_alice, false, &read_alice_browser, 10),
        Ok(())
    );
    assert_eq!(
        gate.authorize(&std_alice, false, &read_bob_browser, 11),
        Err(IdentityVaultError::CrossAccountAccessDenied)
    );
    assert_eq!(
        gate.authorize(&std_alice, false, &read_alice_mail, 12),
        Err(IdentityVaultError::CrossAppAccessDenied)
    );
    assert_eq!(
        gate.authorize(&std_alice, false, &read_admin_slot, 13),
        Err(IdentityVaultError::AdminRecoverySlotDenied)
    );

    // Admin: recovery slot requires ADR-0007 hardware confirmation; still cannot read alice's app password.
    assert_eq!(
        gate.authorize(&admin_unconfirmed, false, &read_admin_slot, 14),
        Err(IdentityVaultError::AdminRecoverySlotDenied)
    );
    assert_eq!(
        gate.authorize(&admin_confirmed, false, &read_admin_slot, 15),
        Ok(())
    );
    assert_eq!(
        gate.authorize(&admin_confirmed, false, &read_alice_browser, 16),
        Err(IdentityVaultError::CrossAccountAccessDenied)
    );

    // AgentCaller: ALWAYS denied raw credential reads, stores, metadata lists, recovery slots, passkeys!
    for act in [
        read_alice_browser.clone(),
        read_admin_slot.clone(),
        IdentityAction::ListMetadata {
            target_account: String::from("alice"),
            target_app: String::from("browser"),
        },
        IdentityAction::VerifyPasskey {
            target_account: String::from("alice"),
            rp_id: String::from("rusticos.local"),
        },
    ] {
        assert_eq!(
            gate.authorize(&agent_role, false, &act, 17),
            Err(IdentityVaultError::AgentCredentialAccessDenied)
        );
    }

    // LockedSession: denies ALL secret reads (even for hardware-confirmed Admin when session_locked).
    assert_eq!(
        gate.authorize(&locked_role, true, &read_alice_browser, 18),
        Err(IdentityVaultError::SessionLockedDenied)
    );
    assert_eq!(
        gate.authorize(&admin_confirmed, true, &read_admin_slot, 19),
        Err(IdentityVaultError::SessionLockedDenied)
    );
    // Non-secret redacted diagnostics export remains available while locked.
    assert_eq!(
        gate.authorize(&locked_role, true, &IdentityAction::ExportDiagnostics, 20),
        Ok(())
    );

    // Inject hostile diagnostic inputs containing ALL 4 planted markers, PEM key, and /vault path.
    let hostile_note = format!(
        "unlock failed pass={planted_pass} bearer Bearer {planted_api} rec={planted_rec} seed={planted_seed} /vault/keyring.dat -----BEGIN EC PRIVATE KEY-----\nSECRETKEYDATA\n-----END EC PRIVATE KEY-----"
    );
    gate.record_scrubbed_note(21, "standard_user", &hostile_note);
    let lowercase_leak_attempt = format!(
        "lower={} api={} rec={} seed={}",
        planted_pass.to_ascii_lowercase(),
        planted_api.to_ascii_lowercase(),
        planted_rec.to_ascii_lowercase(),
        planted_seed.to_ascii_lowercase(),
    );

    let _ = pm.on_session_lock();
    let export =
        gate.export_redacted_diagnostics(&pm, &fido2, &[&hostile_note, &lowercase_leak_attempt]);

    assert_eq!(export.schema, IDENTITY_VAULT_SCHEMA);
    assert!(export.session_locked);
    assert_eq!(export.unlocked_account_count, 0);
    assert_eq!(export.stored_credential_count, 2);
    assert_eq!(
        export.credentials_excluded_from_telemetry,
        CREDENTIALS_EXCLUDED_FROM_TELEMETRY
    );
    assert_eq!(
        export.credentials_excluded_from_agent_context,
        CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT
    );
    assert_eq!(export.planted_markers_checked, 4);
    assert_eq!(export.planted_markers_leaked, 0);
    assert_eq!(export.agent_denials, 4);
    assert_eq!(export.locked_denials, 2);
    assert_eq!(export.cross_account_denials, 2);
    assert_eq!(export.cross_app_denials, 1);
    assert_eq!(export.admin_slot_denials, 2);

    // Independent verifier confirms zero planted secret markers or PEM fragments leaked.
    IdentityBoundaryGate::verify_zero_leaks(
        &export,
        &[
            planted_pass,
            planted_api,
            planted_rec,
            planted_seed,
            "SECRETKEYDATA",
        ],
    )
    .expect("zero planted secrets may appear in redacted diagnostics");
}
