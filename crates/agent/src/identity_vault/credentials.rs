// SPDX-License-Identifier: Apache-2.0
//! Per-account & per-app isolated [`PasswordManager`] encrypted with RFC 8439
//! `ChaCha20Poly1305`, strict `(account_id, app_id, origin)` key scoping,
//! lock-time key zeroization, and unconditional telemetry/agent exclusion.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_crypto::{ChaCha20Poly1305, hkdf_expand, hkdf_extract, hmac_sha256, sha256};

use super::{
    CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT, CREDENTIALS_EXCLUDED_FROM_TELEMETRY,
    IDENTITY_VAULT_SCHEMA, IdentityVaultError, MAX_ACCOUNT_ID_LEN, MAX_APP_ID_LEN,
    MAX_CREDENTIAL_ID_LEN, MAX_CREDENTIAL_SECRET_BYTES, MAX_CREDENTIALS_PER_ACCOUNT,
    validate_ident_token, validate_origin, zeroize_bytes,
};

const ACCOUNT_MASTER_INFO: &[u8] = b"rustic-identity-vault-v1:account-master-key";
const ACCOUNT_VERIFIER_TAG: &[u8] = b"rustic-identity-vault-v1:account-verifier";

/// Strict triple binding every stored credential entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CredentialScope {
    pub account_id: String,
    pub app_id: String,
    pub origin: String,
}

impl CredentialScope {
    /// Validates and constructs a strict `(account_id, app_id, origin)` scope.
    pub fn new(account_id: &str, app_id: &str, origin: &str) -> Result<Self, IdentityVaultError> {
        let acct = validate_ident_token(
            account_id,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        let app = validate_ident_token(app_id, MAX_APP_ID_LEN, IdentityVaultError::InvalidAppId)?;
        let orig = validate_origin(origin)?;
        Ok(Self {
            account_id: String::from(acct),
            app_id: String::from(app),
            origin: String::from(orig),
        })
    }
}

/// Classification of a credential stored inside [`PasswordManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    Password,
    ApiToken,
    /// Privileged administrator recovery slot (never readable by standard users or agents).
    RecoverySlot,
    PasskeyBackupSeed,
}

impl CredentialKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::ApiToken => "api_token",
            Self::RecoverySlot => "recovery_slot",
            Self::PasskeyBackupSeed => "passkey_backup_seed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "password" => Some(Self::Password),
            "api_token" => Some(Self::ApiToken),
            "recovery_slot" => Some(Self::RecoverySlot),
            "passkey_backup_seed" => Some(Self::PasskeyBackupSeed),
            _ => None,
        }
    }
}

/// Parameters for storing or updating an encrypted credential entry.
#[derive(Clone, Copy, Debug)]
pub struct StoreCredentialParams<'a> {
    pub credential_id: &'a str,
    pub account_id: &'a str,
    pub app_id: &'a str,
    pub origin: &'a str,
    pub username_hint: &'a str,
    pub kind: CredentialKind,
    pub secret: &'a [u8],
    pub tick: u64,
}

/// Non-secret metadata view returned by listings (never includes ciphertext, key, or plaintext).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialMetadata {
    pub credential_id: String,
    pub account_id: String,
    pub app_id: String,
    pub origin: String,
    pub username_hint: String,
    pub kind: CredentialKind,
    pub revision: u64,
    pub created_tick: u64,
    pub updated_tick: u64,
    pub excluded_from_telemetry: bool,
    pub excluded_from_agent_context: bool,
}

/// Sealed AEAD blob for persistence inspection or tamper-resistance verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedCredentialBlob {
    pub credential_id: String,
    pub scope: CredentialScope,
    pub username_hint: String,
    pub kind: CredentialKind,
    pub revision: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    pub created_tick: u64,
    pub updated_tick: u64,
}

/// Decrypted credential returned strictly to the authorized owning `(account, app, origin)`.
///
/// Automatically zeroizes its secret payload bytes on [`Drop`] and redacts secret bytes in [`fmt::Debug`].
pub struct DecryptedCredential {
    pub metadata: CredentialMetadata,
    secret: Vec<u8>,
}

impl DecryptedCredential {
    /// Borrows the decrypted secret bytes.
    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }

    /// Borrows the decrypted secret as UTF-8 if valid.
    pub fn secret_utf8(&self) -> Option<&str> {
        core::str::from_utf8(&self.secret).ok()
    }
}

impl fmt::Debug for DecryptedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedCredential")
            .field("metadata", &self.metadata)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Drop for DecryptedCredential {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

/// Report emitted by [`PasswordManager::on_session_lock`] documenting wiped key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockZeroizationReport {
    pub accounts_locked: usize,
    pub key_bytes_zeroized: usize,
    pub active_unlocked_accounts: usize,
}

struct UnlockedAccountKey {
    master_key: [u8; 32],
}

impl UnlockedAccountKey {
    fn wipe(&mut self) -> usize {
        zeroize_bytes(&mut self.master_key);
        self.master_key.len()
    }
}

impl Drop for UnlockedAccountKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master_key);
    }
}

#[derive(Clone)]
struct EncryptedRecord {
    credential_id: String,
    scope: CredentialScope,
    username_hint: String,
    kind: CredentialKind,
    revision: u64,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    tag: [u8; 16],
    created_tick: u64,
    updated_tick: u64,
}

impl EncryptedRecord {
    fn metadata(&self) -> CredentialMetadata {
        CredentialMetadata {
            credential_id: self.credential_id.clone(),
            account_id: self.scope.account_id.clone(),
            app_id: self.scope.app_id.clone(),
            origin: self.scope.origin.clone(),
            username_hint: self.username_hint.clone(),
            kind: self.kind,
            revision: self.revision,
            created_tick: self.created_tick,
            updated_tick: self.updated_tick,
            excluded_from_telemetry: CREDENTIALS_EXCLUDED_FROM_TELEMETRY,
            excluded_from_agent_context: CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT,
        }
    }

    fn to_sealed_blob(&self) -> SealedCredentialBlob {
        SealedCredentialBlob {
            credential_id: self.credential_id.clone(),
            scope: self.scope.clone(),
            username_hint: self.username_hint.clone(),
            kind: self.kind,
            revision: self.revision,
            nonce: self.nonce,
            ciphertext: self.ciphertext.clone(),
            tag: self.tag,
            created_tick: self.created_tick,
            updated_tick: self.updated_tick,
        }
    }
}

impl Drop for EncryptedRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ciphertext);
        zeroize_bytes(&mut self.tag);
    }
}

/// Account- and app-isolated encrypted password manager (`rustic-identity-vault-v1`).
pub struct PasswordManager {
    session_locked: bool,
    account_verifiers: BTreeMap<String, ([u8; 16], [u8; 32])>,
    unlocked_keys: BTreeMap<String, UnlockedAccountKey>,
    records: BTreeMap<(String, String), EncryptedRecord>,
    nonce_counter: u64,
}

impl Clone for PasswordManager {
    /// Clones only encrypted ciphertext records and account verifiers; NEVER duplicates
    /// unlocked account key material in RAM (the cloned vault starts locked).
    fn clone(&self) -> Self {
        Self {
            session_locked: true,
            account_verifiers: self.account_verifiers.clone(),
            unlocked_keys: BTreeMap::new(),
            records: self.records.clone(),
            nonce_counter: self.nonce_counter,
        }
    }
}

impl Default for PasswordManager {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PasswordManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordManager")
            .field("schema", &IDENTITY_VAULT_SCHEMA)
            .field("session_locked", &self.session_locked)
            .field("registered_accounts", &self.account_verifiers.len())
            .field("unlocked_accounts", &self.unlocked_keys.len())
            .field("stored_credentials", &self.records.len())
            .finish()
    }
}

impl PasswordManager {
    /// Creates an empty unlocked-session password manager with zero accounts unlocked yet.
    pub fn new() -> Self {
        Self {
            session_locked: false,
            account_verifiers: BTreeMap::new(),
            unlocked_keys: BTreeMap::new(),
            records: BTreeMap::new(),
            nonce_counter: 1,
        }
    }

    /// Returns `true` when the global session lock is active.
    pub const fn is_session_locked(&self) -> bool {
        self.session_locked
    }

    /// Returns `true` if `account_id` currently holds an unlocked master key in memory.
    pub fn is_account_unlocked(&self, account_id: &str) -> bool {
        !self.session_locked && self.unlocked_keys.contains_key(account_id)
    }

    /// Number of currently unlocked account keys held in RAM.
    pub fn unlocked_account_count(&self) -> usize {
        self.unlocked_keys.len()
    }

    /// Total encrypted credential entries across all accounts (non-secret count).
    pub fn total_credential_count(&self) -> usize {
        self.records.len()
    }

    /// Unlocks (or initializes) an isolated per-account key slot using HKDF-SHA256.
    pub fn unlock_account(
        &mut self,
        account_id: &str,
        passphrase: &[u8],
        salt: [u8; 16],
    ) -> Result<(), IdentityVaultError> {
        let acct = validate_ident_token(
            account_id,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        if passphrase.is_empty() || passphrase.len() > 256 {
            return Err(IdentityVaultError::InvalidPassphrase);
        }
        let effective_salt = match self.account_verifiers.get(acct) {
            Some((existing_salt, _)) => *existing_salt,
            None => salt,
        };
        let mut master = derive_account_master_key(acct, passphrase, &effective_salt)?;
        let verifier = hmac_sha256(&master, ACCOUNT_VERIFIER_TAG);

        if let Some((_, expected_verifier)) = self.account_verifiers.get(acct) {
            if !ct_eq_32(&verifier, expected_verifier) {
                zeroize_bytes(&mut master);
                return Err(IdentityVaultError::InvalidPassphrase);
            }
        } else {
            self.account_verifiers
                .insert(String::from(acct), (effective_salt, verifier));
        }

        self.session_locked = false;
        self.unlocked_keys.insert(
            String::from(acct),
            UnlockedAccountKey { master_key: master },
        );
        Ok(())
    }

    /// Locks the session and explicitly zeroizes EVERY unlocked account key in memory.
    pub fn on_session_lock(&mut self) -> LockZeroizationReport {
        self.session_locked = true;
        let mut accounts_locked = 0usize;
        let mut key_bytes_zeroized = 0usize;
        for key in self.unlocked_keys.values_mut() {
            key_bytes_zeroized = key_bytes_zeroized.saturating_add(key.wipe());
            accounts_locked = accounts_locked.saturating_add(1);
        }
        self.unlocked_keys.clear();
        LockZeroizationReport {
            accounts_locked,
            key_bytes_zeroized,
            active_unlocked_accounts: self.unlocked_keys.len(),
        }
    }

    /// Encrypts and stores a credential scoped strictly to `(account_id, app_id, origin)`.
    pub fn store_credential(
        &mut self,
        caller_account: &str,
        caller_app: &str,
        params: StoreCredentialParams<'_>,
    ) -> Result<CredentialMetadata, IdentityVaultError> {
        if self.session_locked {
            return Err(IdentityVaultError::SessionLockedDenied);
        }
        let scope = CredentialScope::new(params.account_id, params.app_id, params.origin)?;
        let cred_id = validate_ident_token(
            params.credential_id,
            MAX_CREDENTIAL_ID_LEN,
            IdentityVaultError::InvalidCredentialId,
        )?;
        if caller_account.trim() != scope.account_id {
            return Err(IdentityVaultError::CrossAccountAccessDenied);
        }
        if caller_app.trim() != scope.app_id {
            return Err(IdentityVaultError::CrossAppAccessDenied);
        }
        if params.secret.is_empty() || params.secret.len() > MAX_CREDENTIAL_SECRET_BYTES {
            return Err(IdentityVaultError::InvalidSecret);
        }
        let master = self
            .unlocked_keys
            .get(&scope.account_id)
            .ok_or(IdentityVaultError::AccountNotUnlocked)?
            .master_key;

        let map_key = (scope.account_id.clone(), String::from(cred_id));
        if let Some(existing) = self.records.get(&map_key)
            && existing.scope.app_id != scope.app_id
        {
            return Err(IdentityVaultError::CrossAppAccessDenied);
        }

        let is_new = !self.records.contains_key(&map_key);
        if is_new {
            let count = self
                .records
                .keys()
                .filter(|(acct, _)| acct == &scope.account_id)
                .count();
            if count >= MAX_CREDENTIALS_PER_ACCOUNT {
                return Err(IdentityVaultError::CredentialCapacityExceeded);
            }
        }

        let (revision, created_tick) = match self.records.get(&map_key) {
            Some(prev) => (prev.revision.saturating_add(1), prev.created_tick),
            None => (1, params.tick),
        };
        let write_seq = self.nonce_counter;
        self.nonce_counter = self.nonce_counter.saturating_add(1);

        let mut scope_key = derive_scope_subkey(&master, &scope)?;
        let nonce = derive_nonce(&scope, cred_id, revision, write_seq);
        let aad = build_aad(&scope, cred_id, params.kind, revision);
        let (ciphertext, tag) = ChaCha20Poly1305::encrypt(&scope_key, &nonce, &aad, params.secret);
        zeroize_bytes(&mut scope_key);

        let hint: String = params
            .username_hint
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let rec = EncryptedRecord {
            credential_id: String::from(cred_id),
            scope,
            username_hint: hint,
            kind: params.kind,
            revision,
            nonce,
            ciphertext,
            tag,
            created_tick,
            updated_tick: params.tick,
        };
        let meta = rec.metadata();
        self.records.insert(map_key, rec);
        Ok(meta)
    }

    /// Decrypts a credential strictly for the owning `(account_id, app_id, origin)`.
    pub fn read_credential(
        &self,
        caller_account: &str,
        caller_app: &str,
        caller_origin: &str,
        target_account: &str,
        credential_id: &str,
    ) -> Result<DecryptedCredential, IdentityVaultError> {
        if self.session_locked {
            return Err(IdentityVaultError::SessionLockedDenied);
        }
        let caller_acct = validate_ident_token(
            caller_account,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        let target_acct = validate_ident_token(
            target_account,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        if caller_acct != target_acct {
            return Err(IdentityVaultError::CrossAccountAccessDenied);
        }
        let caller_app_clean =
            validate_ident_token(caller_app, MAX_APP_ID_LEN, IdentityVaultError::InvalidAppId)?;
        let caller_orig = validate_origin(caller_origin)?;
        let cred_id = validate_ident_token(
            credential_id,
            MAX_CREDENTIAL_ID_LEN,
            IdentityVaultError::InvalidCredentialId,
        )?;

        let master = self
            .unlocked_keys
            .get(caller_acct)
            .ok_or(IdentityVaultError::AccountNotUnlocked)?
            .master_key;

        let Some(rec) = self
            .records
            .get(&(String::from(caller_acct), String::from(cred_id)))
        else {
            if self
                .records
                .keys()
                .any(|(acct, cid)| cid == cred_id && acct != caller_acct)
            {
                return Err(IdentityVaultError::CrossAccountAccessDenied);
            }
            return Err(IdentityVaultError::CredentialNotFound);
        };

        if rec.scope.app_id != caller_app_clean {
            return Err(IdentityVaultError::CrossAppAccessDenied);
        }
        if rec.scope.origin != caller_orig {
            return Err(IdentityVaultError::OriginMismatch);
        }

        let mut scope_key = derive_scope_subkey(&master, &rec.scope)?;
        let aad = build_aad(&rec.scope, &rec.credential_id, rec.kind, rec.revision);
        let plaintext =
            ChaCha20Poly1305::decrypt(&scope_key, &rec.nonce, &aad, &rec.ciphertext, &rec.tag)
                .map_err(|_| IdentityVaultError::CryptoAuthFailed);
        zeroize_bytes(&mut scope_key);

        Ok(DecryptedCredential {
            metadata: rec.metadata(),
            secret: plaintext?,
        })
    }

    /// Lists non-secret metadata scoped strictly to `(caller_account, caller_app)`.
    pub fn list_metadata(
        &self,
        caller_account: &str,
        caller_app: &str,
    ) -> Result<Vec<CredentialMetadata>, IdentityVaultError> {
        if self.session_locked {
            return Err(IdentityVaultError::SessionLockedDenied);
        }
        let acct = validate_ident_token(
            caller_account,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        let app =
            validate_ident_token(caller_app, MAX_APP_ID_LEN, IdentityVaultError::InvalidAppId)?;
        if !self.unlocked_keys.contains_key(acct) {
            return Err(IdentityVaultError::AccountNotUnlocked);
        }
        Ok(self
            .records
            .values()
            .filter(|rec| rec.scope.account_id == acct && rec.scope.app_id == app)
            .map(EncryptedRecord::metadata)
            .collect())
    }

    /// Deletes and zeroizes a credential owned by `(caller_account, caller_app)`.
    pub fn delete_credential(
        &mut self,
        caller_account: &str,
        caller_app: &str,
        credential_id: &str,
    ) -> Result<(), IdentityVaultError> {
        if self.session_locked {
            return Err(IdentityVaultError::SessionLockedDenied);
        }
        let acct = validate_ident_token(
            caller_account,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        let app =
            validate_ident_token(caller_app, MAX_APP_ID_LEN, IdentityVaultError::InvalidAppId)?;
        let cid = validate_ident_token(
            credential_id,
            MAX_CREDENTIAL_ID_LEN,
            IdentityVaultError::InvalidCredentialId,
        )?;
        let key = (String::from(acct), String::from(cid));
        let Some(rec) = self.records.get(&key) else {
            return Err(IdentityVaultError::CredentialNotFound);
        };
        if rec.scope.app_id != app {
            return Err(IdentityVaultError::CrossAppAccessDenied);
        }
        self.records.remove(&key);
        Ok(())
    }

    /// Exports the sealed encrypted AEAD blob (no plaintext, no key material).
    pub fn export_sealed_blob(
        &self,
        account_id: &str,
        credential_id: &str,
    ) -> Result<SealedCredentialBlob, IdentityVaultError> {
        let rec = self
            .records
            .get(&(String::from(account_id), String::from(credential_id)))
            .ok_or(IdentityVaultError::CredentialNotFound)?;
        Ok(rec.to_sealed_blob())
    }

    /// Replaces a stored encrypted record with an externally persisted [`SealedCredentialBlob`].
    ///
    /// Any bit flip in ciphertext, tag, nonce, or scope metadata will fail AEAD authentication
    /// with [`IdentityVaultError::CryptoAuthFailed`] on read.
    pub fn import_sealed_blob(
        &mut self,
        blob: SealedCredentialBlob,
    ) -> Result<(), IdentityVaultError> {
        let _ = CredentialScope::new(
            &blob.scope.account_id,
            &blob.scope.app_id,
            &blob.scope.origin,
        )?;
        let cid = validate_ident_token(
            &blob.credential_id,
            MAX_CREDENTIAL_ID_LEN,
            IdentityVaultError::InvalidCredentialId,
        )?;
        let key = (blob.scope.account_id.clone(), String::from(cid));
        self.records.insert(
            key,
            EncryptedRecord {
                credential_id: String::from(cid),
                scope: blob.scope,
                username_hint: blob.username_hint,
                kind: blob.kind,
                revision: blob.revision,
                nonce: blob.nonce,
                ciphertext: blob.ciphertext,
                tag: blob.tag,
                created_tick: blob.created_tick,
                updated_tick: blob.updated_tick,
            },
        );
        Ok(())
    }

    /// Checks whether any raw plaintext substring appears inside stored ciphertexts.
    pub fn any_ciphertext_contains(&self, needle: &[u8]) -> bool {
        if needle.is_empty() {
            return false;
        }
        self.records
            .values()
            .any(|rec| rec.ciphertext.windows(needle.len()).any(|w| w == needle))
    }
}

fn derive_account_master_key(
    account_id: &str,
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<[u8; 32], IdentityVaultError> {
    let mut salted = Vec::with_capacity(16 + 1 + account_id.len());
    salted.extend_from_slice(salt);
    salted.push(0);
    salted.extend_from_slice(account_id.as_bytes());
    let prk = hkdf_extract(&salted, passphrase);
    let expanded = hkdf_expand(&prk, ACCOUNT_MASTER_INFO, 32)
        .map_err(|_| IdentityVaultError::CryptoAuthFailed)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&expanded);
    Ok(out)
}

fn derive_scope_subkey(
    master_key: &[u8; 32],
    scope: &CredentialScope,
) -> Result<[u8; 32], IdentityVaultError> {
    let mut info =
        Vec::with_capacity(36 + scope.account_id.len() + scope.app_id.len() + scope.origin.len());
    info.extend_from_slice(b"rustic-identity-vault-v1:scope:");
    info.extend_from_slice(scope.account_id.as_bytes());
    info.push(0);
    info.extend_from_slice(scope.app_id.as_bytes());
    info.push(0);
    info.extend_from_slice(scope.origin.as_bytes());
    let expanded =
        hkdf_expand(master_key, &info, 32).map_err(|_| IdentityVaultError::CryptoAuthFailed)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&expanded);
    Ok(out)
}

fn derive_nonce(scope: &CredentialScope, cred_id: &str, revision: u64, write_seq: u64) -> [u8; 12] {
    let mut input = Vec::with_capacity(
        64 + scope.account_id.len() + scope.app_id.len() + scope.origin.len() + cred_id.len(),
    );
    input.extend_from_slice(b"rustic-identity-vault-v1:nonce:");
    input.extend_from_slice(scope.account_id.as_bytes());
    input.push(0);
    input.extend_from_slice(scope.app_id.as_bytes());
    input.push(0);
    input.extend_from_slice(scope.origin.as_bytes());
    input.push(0);
    input.extend_from_slice(cred_id.as_bytes());
    input.extend_from_slice(&revision.to_le_bytes());
    input.extend_from_slice(&write_seq.to_le_bytes());
    let digest = sha256(&input);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

fn build_aad(
    scope: &CredentialScope,
    cred_id: &str,
    kind: CredentialKind,
    revision: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        64 + scope.account_id.len() + scope.app_id.len() + scope.origin.len() + cred_id.len(),
    );
    aad.extend_from_slice(IDENTITY_VAULT_SCHEMA.as_bytes());
    aad.push(0);
    aad.extend_from_slice(scope.account_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(scope.app_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(scope.origin.as_bytes());
    aad.push(0);
    aad.extend_from_slice(cred_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kind.as_str().as_bytes());
    aad.extend_from_slice(&revision.to_le_bytes());
    aad
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
