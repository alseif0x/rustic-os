// SPDX-License-Identifier: Apache-2.0
//! Sealed, pre-login system Wi-Fi credential store (`/var/wifi-system.rfsenc`) backed by
//! ChaCha20-Poly1305 AEAD (`rustic_crypto::tpm2::{seal_vault_blob, unseal_vault_blob}`),
//! a CSPRNG 32-byte machine key (`/var/wifi-system.key`), and optional hardware TPM 2.0
//! PCR0 boot-measurement binding.
//!
//! Plaintext passphrases are NEVER written to `/etc/net/wifi.cfg`, audit logs, or the
//! workspace search index.
#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::tpm2::{seal_vault_blob, unseal_vault_blob};

use crate::keyring::valid_secret_value;
use crate::tpm_ops::parse_pcr0_hex;

use super::net_autoconfig::wifi_keyring_key;
use super::wifi_ops::{validate_passphrase, validate_ssid};
use super::{BrokerEngine, BrokerFs};

/// Sealed ChaCha20-Poly1305 AEAD container storing `auto_connect=true` Wi-Fi passphrases
/// for pre-login reconnect before user `/vault` is unlocked.
pub const WIFI_SYSTEM_STORE_PATH: &str = "/var/wifi-system.rfsenc";
/// Hex-encoded 32-byte CSPRNG machine key paired with optional HW TPM PCR0 to seal
/// [`WIFI_SYSTEM_STORE_PATH`].
pub const WIFI_SYSTEM_KEY_PATH: &str = "/var/wifi-system.key";
/// Maximum saved Wi-Fi credential records persisted in [`WIFI_SYSTEM_STORE_PATH`].
pub const MAX_SAVED_WIFI_PROFILES: usize = 16;

const STORE_MAGIC: &[u8; 10] = b"RWIFISYS1\0";
const FLAG_NO_TPM: u8 = 0x00;
const FLAG_TPM_PCR0: u8 = 0x01;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const AEAD_TAG_LEN: usize = 16;
const HEADER_LEN: usize = STORE_MAGIC.len() + 1 + SALT_LEN + NONCE_LEN;

fn fill_random(out: &mut [u8]) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    rustic_sdk::runtime::getrandom(out);
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    rustic_sdk::entropy::getrandom(out);
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Encodes validated `<ssid>\t<passphrase>` lines (capped at [`MAX_SAVED_WIFI_PROFILES`]).
pub(crate) fn encode_records(records: &[(String, String)]) -> Vec<u8> {
    let mut out = String::new();
    let mut count = 0usize;
    for (raw_ssid, pass) in records {
        if count >= MAX_SAVED_WIFI_PROFILES {
            break;
        }
        let Ok(ssid) = validate_ssid(raw_ssid) else {
            continue;
        };
        if pass.is_empty() || !valid_secret_value(pass) || validate_passphrase(pass).is_err() {
            continue;
        }
        out.push_str(&ssid);
        out.push('\t');
        out.push_str(pass);
        out.push('\n');
        count += 1;
    }
    out.into_bytes()
}

/// Parses validated `<ssid>\t<passphrase>` lines from decrypted AEAD plaintext.
/// Fails closed (`None`) on invalid UTF-8 or any malformed record.
pub(crate) fn parse_records(raw: &[u8]) -> Option<Vec<(String, String)>> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (raw_ssid, pass) = line.split_once('\t')?;
        let ssid = validate_ssid(raw_ssid).ok()?;
        if pass.is_empty() || !valid_secret_value(pass) || validate_passphrase(pass).is_err() {
            return None;
        }
        if !out.iter().any(|(existing, _)| existing == &ssid) {
            out.push((ssid, String::from(pass)));
            if out.len() >= MAX_SAVED_WIFI_PROFILES {
                break;
            }
        }
    }
    Some(out)
}

/// Seals `records` into the `RWIFISYS1\0` binary format with fresh CSPRNG `salt` and `nonce`.
///
/// Format: `MAGIC (10B) || flags (1B) || salt (16B) || nonce (12B) || ciphertext+tag`.
pub(crate) fn seal_store_blob(
    records: &[(String, String)],
    machine_key: &[u8; 32],
    hw_pcr0: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut salt);
    fill_random(&mut nonce);

    let (flags, pcr0) = match hw_pcr0 {
        Some(pcr) => (FLAG_TPM_PCR0, pcr),
        None => (FLAG_NO_TPM, [0u8; 32]),
    };

    let plaintext = encode_records(records);
    let sealed = seal_vault_blob(&plaintext, machine_key, &salt, &nonce, &pcr0);

    let mut out = Vec::with_capacity(HEADER_LEN + sealed.len());
    out.extend_from_slice(STORE_MAGIC);
    out.push(flags);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    out
}

/// Unseals an `RWIFISYS1\0` blob, failing closed on corrupt headers, unknown flags,
/// missing or mismatched HW TPM PCR0, wrong machine key, or AEAD tamper.
pub(crate) fn unseal_store_blob(
    blob: &[u8],
    machine_key: &[u8; 32],
    hw_pcr0: Option<[u8; 32]>,
) -> Option<Vec<(String, String)>> {
    if blob.len() < HEADER_LEN + AEAD_TAG_LEN {
        return None;
    }
    if &blob[..STORE_MAGIC.len()] != STORE_MAGIC {
        return None;
    }
    let flags = blob[STORE_MAGIC.len()];
    let pcr0 = match flags {
        FLAG_NO_TPM => [0u8; 32],
        FLAG_TPM_PCR0 => hw_pcr0?,
        _ => return None,
    };

    let salt_start = STORE_MAGIC.len() + 1;
    let nonce_start = salt_start + SALT_LEN;
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&blob[salt_start..nonce_start]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&blob[nonce_start..HEADER_LEN]);

    let ct_and_tag = &blob[HEADER_LEN..];
    let plaintext = unseal_vault_blob(ct_and_tag, machine_key, &salt, &nonce, &pcr0).ok()?;
    parse_records(&plaintext)
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn current_hw_pcr0(&self) -> Option<[u8; 32]> {
        if self.tpm.pcr0_hw {
            parse_pcr0_hex(&self.tpm.pcr0_hex)
        } else {
            None
        }
    }

    fn read_wifi_system_key(&mut self) -> Option<[u8; 32]> {
        let raw = self.fs.read_file(WIFI_SYSTEM_KEY_PATH).ok()?;
        let text = core::str::from_utf8(&raw).ok()?;
        parse_pcr0_hex(text.trim())
    }

    fn load_or_create_wifi_system_key(&mut self) -> Option<[u8; 32]> {
        if let Some(existing) = self.read_wifi_system_key() {
            return Some(existing);
        }
        let mut key = [0u8; 32];
        fill_random(&mut key);
        let hex = encode_hex_32(&key);
        let _ = self.fs.mkdir("/var");
        self.fs
            .write_file(WIFI_SYSTEM_KEY_PATH, hex.as_bytes(), false)
            .ok()?;
        let _ = self.fs.sync_path(WIFI_SYSTEM_KEY_PATH);
        Some(key)
    }

    fn load_system_wifi_records(&mut self) -> Option<Vec<(String, String)>> {
        let key = self.read_wifi_system_key()?;
        let blob = self.fs.read_file(WIFI_SYSTEM_STORE_PATH).ok()?;
        let hw_pcr0 = self.current_hw_pcr0();
        unseal_store_blob(&blob, &key, hw_pcr0)
    }

    fn write_system_wifi_records(&mut self, records: &[(String, String)]) -> bool {
        let Some(key) = self.load_or_create_wifi_system_key() else {
            return false;
        };
        let hw_pcr0 = self.current_hw_pcr0();
        let blob = seal_store_blob(records, &key, hw_pcr0);
        let _ = self.fs.mkdir("/var");
        if self
            .fs
            .write_file(WIFI_SYSTEM_STORE_PATH, &blob, false)
            .is_err()
        {
            return false;
        }
        let _ = self.fs.sync_path(WIFI_SYSTEM_STORE_PATH);
        true
    }

    /// Seals and persists a validated `(ssid, passphrase)` entry into
    /// [`WIFI_SYSTEM_STORE_PATH`] with fresh random salt and nonce.
    pub(crate) fn save_system_wifi_passphrase(&mut self, ssid: &str, passphrase: &str) -> bool {
        let Ok(clean_ssid) = validate_ssid(ssid) else {
            return false;
        };
        if passphrase.is_empty()
            || !valid_secret_value(passphrase)
            || validate_passphrase(passphrase).is_err()
        {
            return false;
        }
        let mut records = self.load_system_wifi_records().unwrap_or_default();
        records.retain(|(existing, _)| existing != &clean_ssid);
        records.insert(0, (clean_ssid, String::from(passphrase)));
        records.truncate(MAX_SAVED_WIFI_PROFILES);
        self.write_system_wifi_records(&records)
    }

    /// Unseals [`WIFI_SYSTEM_STORE_PATH`] and returns the stored passphrase for `ssid`,
    /// failing closed (`None`) on tamper, missing key, or HW TPM PCR0 mismatch.
    pub(crate) fn lookup_system_wifi_passphrase(&mut self, ssid: &str) -> Option<String> {
        let clean_ssid = validate_ssid(ssid).ok()?;
        let records = self.load_system_wifi_records()?;
        records
            .into_iter()
            .find_map(|(s, pass)| (s == clean_ssid).then_some(pass))
    }

    /// Returns `true` iff [`WIFI_SYSTEM_STORE_PATH`] cleanly unseals and contains `ssid`.
    pub(crate) fn has_system_wifi_passphrase(&mut self, ssid: &str) -> bool {
        self.lookup_system_wifi_passphrase(ssid).is_some()
    }

    /// When `/vault` is unlocked, ensures every `auto_connect == true` profile in
    /// `self.wifi.saved_profiles` whose passphrase exists in the user `/vault` keyring
    /// is also sealed into [`WIFI_SYSTEM_STORE_PATH`] if not already stored there.
    pub(crate) fn migrate_saved_wifi_passphrases_to_system_store(&mut self) -> usize {
        if !self.wifi.saved_profiles_loaded || self.wifi.saved_profiles.is_empty() {
            self.load_wifi_profiles_from_fs();
        }
        if self.ensure_keyring_unlocked().is_err() {
            return 0;
        }
        let auto_ssids: Vec<String> = self
            .wifi
            .saved_profiles
            .iter()
            .filter(|p| p.auto_connect)
            .map(|p| p.ssid.clone())
            .collect();
        if auto_ssids.is_empty() {
            return 0;
        }
        let Ok(map) = self.load_scoped_keyring_entries(None) else {
            return 0;
        };

        let mut records = self.load_system_wifi_records().unwrap_or_default();
        let mut migrated = 0usize;
        for raw_ssid in auto_ssids {
            let Ok(clean_ssid) = validate_ssid(&raw_ssid) else {
                continue;
            };
            if records.iter().any(|(existing, _)| existing == &clean_ssid) {
                continue;
            }
            let key = (String::from("wifi"), wifi_keyring_key(&clean_ssid));
            let Some(entry) = map.get(&key) else {
                continue;
            };
            if entry.value.is_empty()
                || !valid_secret_value(&entry.value)
                || validate_passphrase(&entry.value).is_err()
            {
                continue;
            }
            if records.len() >= MAX_SAVED_WIFI_PROFILES {
                break;
            }
            records.push((clean_ssid, entry.value.clone()));
            migrated += 1;
        }
        if migrated > 0 && !self.write_system_wifi_records(&records) {
            return 0;
        }
        migrated
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use rustic_crypto::{ShadowEntry, UserRole, encode_shadow_file};
    use rustic_rbus::{CallRequest, Value};

    use super::*;
    use crate::credential_inject::{KeyringEntry, encode_keyring_entries};
    use crate::engine::mock_fs::MockFs;
    use crate::engine::net_autoconfig::{SavedWifiProfile, WIFI_CFG_PATH, encode_wifi_cfg};
    use crate::engine::tests_core::{ADMIN, AGENT};
    use crate::index::is_indexable_path;
    use crate::keyring::SHADOW_CFG_PATH;
    use crate::profiles::user_keyring_path;
    use crate::trust_center_schema::{is_sensitive_audit_target, sanitize_policy_token};

    const TEST_PCR0_HEX: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00";
    const OTHER_PCR0_HEX: &str = "a0b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00";

    #[test]
    fn seal_unseal_roundtrip_with_and_without_tpm_pcr0_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let pcr0 = parse_pcr0_hex(TEST_PCR0_HEX).unwrap();
        let records = vec![
            (String::from("HEMMET_AJ"), String::from("SuperSecretWPA3!")),
            (String::from("Office-5G"), String::from("AnotherPass9876")),
        ];

        // 1. Non-TPM fallback (`flags = 0x00`) round-trips cleanly and uses fresh salt+nonce.
        let blob_a = seal_store_blob(&records, &key, None);
        let blob_b = seal_store_blob(&records, &key, None);
        assert_eq!(&blob_a[..10], STORE_MAGIC);
        assert_eq!(blob_a[10], FLAG_NO_TPM);
        assert_ne!(&blob_a[11..27], &blob_b[11..27], "salt must be fresh");
        assert_ne!(&blob_a[27..39], &blob_b[27..39], "nonce must be fresh");
        assert_ne!(blob_a, blob_b);
        assert!(
            !blob_a
                .windows(b"SuperSecretWPA3!".len())
                .any(|w| w == b"SuperSecretWPA3!"),
            "ciphertext must never contain plaintext passphrase"
        );
        assert_eq!(
            unseal_store_blob(&blob_a, &key, None),
            Some(records.clone())
        );
        assert_eq!(
            unseal_store_blob(&blob_a, &key, Some(pcr0)),
            Some(records.clone())
        );

        // 2. HW TPM PCR0-bound (`flags = 0x01`) round-trips with matching PCR0 only.
        let tpm_blob = seal_store_blob(&records, &key, Some(pcr0));
        assert_eq!(&tpm_blob[..10], STORE_MAGIC);
        assert_eq!(tpm_blob[10], FLAG_TPM_PCR0);
        assert_eq!(
            unseal_store_blob(&tpm_blob, &key, Some(pcr0)),
            Some(records.clone())
        );

        // Missing HW TPM fails closed for a `flags = 0x01` blob.
        assert_eq!(unseal_store_blob(&tpm_blob, &key, None), None);

        // 1-bit PCR0 change fails closed.
        let wrong_pcr0 = parse_pcr0_hex(OTHER_PCR0_HEX).unwrap();
        assert_eq!(unseal_store_blob(&tpm_blob, &key, Some(wrong_pcr0)), None);

        // Wrong machine key fails closed.
        let mut wrong_key = key;
        wrong_key[31] ^= 0x01;
        assert_eq!(unseal_store_blob(&tpm_blob, &wrong_key, Some(pcr0)), None);

        // Tampering with magic, flags, salt, nonce, ciphertext, or tag all fail closed.
        for offset in [0usize, 9, 10, 11, 27, HEADER_LEN, tpm_blob.len() - 1] {
            let mut tampered = tpm_blob.clone();
            tampered[offset] ^= 0x01;
            assert_eq!(
                unseal_store_blob(&tampered, &key, Some(pcr0)),
                None,
                "tamper at byte {offset} must fail closed"
            );
        }

        // Unknown flags byte or truncated blob fails closed.
        let mut bad_flag = blob_a.clone();
        bad_flag[10] = 0x02;
        assert_eq!(unseal_store_blob(&bad_flag, &key, None), None);
        assert_eq!(unseal_store_blob(&blob_a[..HEADER_LEN], &key, None), None);
    }

    #[test]
    fn engine_save_lookup_tpm_binding_and_profile_cap() {
        let mut engine = BrokerEngine::new(MockFs::new());
        engine.tpm.pcr0_hw = true;
        engine.tpm.pcr0_hex = String::from(TEST_PCR0_HEX);

        // Reject invalid SSID / invalid or empty passphrase.
        assert!(!engine.save_system_wifi_passphrase("   ", "ValidPass123"));
        assert!(!engine.save_system_wifi_passphrase("HEMMET_AJ", ""));
        assert!(!engine.save_system_wifi_passphrase("HEMMET_AJ", "short"));
        assert!(!engine.has_system_wifi_passphrase("HEMMET_AJ"));

        // Save 18 profiles -> capped strictly at MAX_SAVED_WIFI_PROFILES (16), most recent kept.
        for i in 0..18 {
            let ssid = format!("Net-{i:02}");
            let pass = format!("Passphrase-{i:02}!");
            assert!(engine.save_system_wifi_passphrase(&ssid, &pass));
        }
        assert_eq!(
            engine.lookup_system_wifi_passphrase("Net-17").as_deref(),
            Some("Passphrase-17!")
        );
        assert_eq!(
            engine.lookup_system_wifi_passphrase("Net-02").as_deref(),
            Some("Passphrase-02!")
        );
        assert!(!engine.has_system_wifi_passphrase("Net-01"));
        assert!(!engine.has_system_wifi_passphrase("Net-00"));

        // Verify raw key is 64 hex chars and raw store is TPM-bound with zero plaintext.
        let key_bytes = engine.fs.read_file(WIFI_SYSTEM_KEY_PATH).unwrap();
        let key_text = core::str::from_utf8(&key_bytes).unwrap();
        assert_eq!(key_text.trim().len(), 64);
        assert!(parse_pcr0_hex(key_text.trim()).is_some());

        let blob = engine.fs.read_file(WIFI_SYSTEM_STORE_PATH).unwrap();
        assert_eq!(&blob[..10], STORE_MAGIC);
        assert_eq!(blob[10], FLAG_TPM_PCR0);
        assert!(
            !blob
                .windows(b"Passphrase-17!".len())
                .any(|w| w == b"Passphrase-17!")
        );

        // Changing PCR0 causes read methods to fail closed.
        engine.tpm.pcr0_hex = String::from(OTHER_PCR0_HEX);
        assert!(!engine.has_system_wifi_passphrase("Net-17"));
        assert_eq!(engine.lookup_system_wifi_passphrase("Net-17"), None);

        // Restoring PCR0 restores unseal.
        engine.tpm.pcr0_hex = String::from(TEST_PCR0_HEX);
        assert_eq!(
            engine.lookup_system_wifi_passphrase("Net-17").as_deref(),
            Some("Passphrase-17!")
        );
    }

    #[test]
    fn legacy_vault_migrates_to_system_store_on_session_login_and_wifi_status() {
        let mut fs = MockFs::new();
        let _ = fs.mkdir("/etc");
        let _ = fs.mkdir("/etc/net");
        let hemmet = SavedWifiProfile {
            ssid: String::from("HEMMET_AJ"),
            security: String::from("WPA3-SAE"),
            channel: 36,
            auto_connect: true,
        };
        let manual = SavedWifiProfile {
            ssid: String::from("ManualOnly"),
            security: String::from("WPA2-PSK"),
            channel: 6,
            auto_connect: false,
        };
        let cfg = encode_wifi_cfg(&hemmet, &[hemmet.clone(), manual]);
        fs.write_file(WIFI_CFG_PATH, cfg.as_bytes(), false).unwrap();

        // Seed shadow account and legacy /vault keyring (NO /var/wifi-system.rfsenc yet!).
        let login_pw = "rustic-login-pw!";
        let shadow_entry =
            ShadowEntry::create_with_role("alice", login_pw, UserRole::Admin, &[0x77u8; 32])
                .unwrap();
        fs.write_file(
            SHADOW_CFG_PATH,
            encode_shadow_file(&[shadow_entry]).as_bytes(),
            false,
        )
        .unwrap();
        fs.vault_unlock(login_pw).unwrap();
        let _ = fs.mkdir("/vault/users");
        let _ = fs.mkdir("/vault/users/alice");
        let mut map = alloc::collections::BTreeMap::new();
        map.insert(
            (String::from("wifi"), wifi_keyring_key("HEMMET_AJ")),
            KeyringEntry::plain(String::from("LegacyHemmetKey!")),
        );
        map.insert(
            (String::from("wifi"), wifi_keyring_key("ManualOnly")),
            KeyringEntry::plain(String::from("ManualOnlyKey123")),
        );
        fs.write_file(
            &user_keyring_path("alice"),
            &encode_keyring_entries(&map),
            false,
        )
        .unwrap();
        // Lock /vault to simulate reboot with legacy disk state.
        fs.vault_lock().unwrap();
        assert!(fs.read_file(WIFI_SYSTEM_STORE_PATH).is_err());

        let mut engine = BrokerEngine::new(fs);
        engine.session_locked = true;
        // Pre-login before migration: system store does not exist yet.
        assert!(!engine.has_system_wifi_passphrase("HEMMET_AJ"));

        // 1. User logs in -> /vault auto-unlocks -> auto_connect=true profile migrates!
        let login_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("session"),
                action: String::from("login"),
                resource: String::from("service:session"),
                args: vec![
                    (String::from("username"), Value::Str(String::from("alice"))),
                    (String::from("password"), Value::Str(String::from(login_pw))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            10,
        );
        assert_eq!(login_resp.status, Ok(()));
        assert_eq!(
            login_resp.payload.get("vault_unlocked"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            engine.lookup_system_wifi_passphrase("HEMMET_AJ").as_deref(),
            Some("LegacyHemmetKey!")
        );
        // auto_connect=false profile MUST NOT be migrated into pre-login system store.
        assert!(!engine.has_system_wifi_passphrase("ManualOnly"));
        // Calling migrate again is idempotent (0 newly migrated).
        assert_eq!(engine.migrate_saved_wifi_passphrases_to_system_store(), 0);

        // 2. Also verify wifi_status mirrors a legacy /vault entry when /vault is unlocked
        //    and /var/wifi-system.rfsenc is removed.
        engine.fs.unlink(WIFI_SYSTEM_STORE_PATH).unwrap();
        assert!(!engine.has_system_wifi_passphrase("HEMMET_AJ"));
        let st = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_status"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            11,
        );
        assert_eq!(st.status, Ok(()));
        assert_eq!(
            st.payload.get("autoconnect_ssid").and_then(Value::as_str),
            Some("HEMMET_AJ")
        );
        assert_eq!(
            engine.lookup_system_wifi_passphrase("HEMMET_AJ").as_deref(),
            Some("LegacyHemmetKey!")
        );

        // Verify /etc/net/wifi.cfg and /var/audit.log contain ZERO plaintext passphrases.
        let wifi_cfg = String::from_utf8(engine.fs.read_file(WIFI_CFG_PATH).unwrap()).unwrap();
        assert!(!wifi_cfg.contains("LegacyHemmetKey!"));
        assert!(!wifi_cfg.contains("ManualOnlyKey123"));
        if let Ok(audit_raw) = engine.fs.read_file("/var/audit.log") {
            let audit_txt = String::from_utf8_lossy(&audit_raw);
            assert!(!audit_txt.contains("LegacyHemmetKey!"));
            assert!(!audit_txt.contains("ManualOnlyKey123"));
        }
    }

    #[test]
    fn sensitive_path_guards_block_indexing_audit_and_unprivileged_inspection() {
        for path in [WIFI_SYSTEM_STORE_PATH, WIFI_SYSTEM_KEY_PATH] {
            assert!(!is_indexable_path(path), "{path} must never be indexable");
            assert!(
                is_sensitive_audit_target("vfs", "read", path),
                "{path} must be sensitive audit target"
            );
            assert_eq!(
                sanitize_policy_token(path),
                "redacted_policy_detail",
                "{path} must be redacted in policy tokens"
            );
        }

        // Unprivileged caller cannot read /var/wifi-system.* via vfs.read.
        let mut engine = BrokerEngine::new(MockFs::new());
        assert!(engine.save_system_wifi_passphrase("HEMMET_AJ", "ProtectedPass99!"));
        for path in [WIFI_SYSTEM_STORE_PATH, WIFI_SYSTEM_KEY_PATH] {
            let read_resp = engine.handle_call(
                AGENT,
                &CallRequest {
                    service: String::from("vfs"),
                    action: String::from("read"),
                    resource: String::from(path),
                    args: Vec::new(),
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                },
                20,
            );
            assert_eq!(read_resp.status, Err(rustic_rbus::RBusError::Denied));
        }
    }

    #[test]
    fn open_autoconnect_profile_advertises_without_passphrase_while_vault_locked() {
        let mut fs = MockFs::new();
        let _ = fs.mkdir("/etc");
        let _ = fs.mkdir("/etc/net");
        let open_prof = SavedWifiProfile {
            ssid: String::from("PublicCafe"),
            security: String::from("Open"),
            channel: 6,
            auto_connect: true,
        };
        let cfg = encode_wifi_cfg(&open_prof, core::slice::from_ref(&open_prof));
        fs.write_file(WIFI_CFG_PATH, cfg.as_bytes(), false).unwrap();

        let mut engine = BrokerEngine::new(fs);
        engine.session_locked = true;
        let st = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_status"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            1,
        );
        assert_eq!(st.status, Ok(()));
        assert_eq!(
            st.payload.get("autoconnect_ssid").and_then(Value::as_str),
            Some("PublicCafe")
        );
        assert_eq!(
            st.payload.get("user_disconnected"),
            Some(&Value::Bool(false))
        );
    }
}
