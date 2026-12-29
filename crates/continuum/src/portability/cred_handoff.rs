// SPDX-License-Identifier: Apache-2.0
//! Issue `#323` Separate Authenticated Protected Synthetic Credential Migration
//! (`rustic-cred-handoff-v1`), strictly isolated from ordinary open workspace exit exports.
//!
//! Security invariants (`ADR-0002`, `ADR-0007`, Clean Edition):
//! - Encrypts portable synthetic credentials with RFC 8439 `ChaCha20Poly1305` under a key
//!   derived from a user-supplied transfer passphrase via iterated `HKDF-SHA256`.
//! - Enforces explicit `ADR-0007` hardware confirmation (`>= 800 ms` arming delay).
//! - Explicitly classifies hardware-bound TPM 2.0 / FIDO2 / Secure Enclave / SmartCard
//!   credentials as [`CredentialPortabilityClass::NonExportableHardwareBound`] and emits
//!   actionable replacement steps instead of attempting private-key extraction.
//! - Refuses active OS sessions and `ADR-0002` authority grants even in protected handoff.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use rustic_crypto::{ChaCha20Poly1305, hkdf_expand, hkdf_extract, sha256};
use rustic_rusticfs::{BlockDevice, DEFAULT_PASSPHRASE_ROUNDS, RusticFs, derive_passphrase_key};

use super::manifest::{live, validate_workspace_root, write_file_chunked};
use super::{CRED_HANDOFF_SCHEMA_V1, PORTABILITY_CONFIRM_ARMING_DELAY_MS, PortabilityError};

/// 8-byte binary header magic for standalone protected credential handoff files.
pub const CRED_HANDOFF_MAGIC: [u8; 8] = *b"RCHND01\0";

const CRED_HANDOFF_VERSION: u32 = 1;
const MIN_TRANSFER_PASSPHRASE_LEN: usize = 12;
const HANDOFF_AEAD_INFO: &[u8] = b"rustic-cred-handoff-aead-v1";
const HANDOFF_AAD_DOMAIN: &[u8] = b"rustic-cred-handoff-aad-v1";

/// Hardware-bound authenticator family that cannot be exported in software.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HardwareBoundKind {
    Tpm2SealedKey,
    Fido2HardwarePasskey,
    SecureEnclaveKey,
    SmartCardPkcs11,
}

impl HardwareBoundKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tpm2SealedKey => "tpm2_sealed_key",
            Self::Fido2HardwarePasskey => "fido2_hardware_passkey",
            Self::SecureEnclaveKey => "secure_enclave_key",
            Self::SmartCardPkcs11 => "smartcard_pkcs11",
        }
    }
}

/// Portability classification of one credential candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialPortabilityClass {
    /// Synthetic or user-managed portable credential eligible for encrypted handoff.
    PortableSyntheticSecret,
    /// Hardware-bound secret (TPM/FIDO2/Enclave/SmartCard): NEVER exported; emits replacement steps.
    NonExportableHardwareBound(HardwareBoundKind),
    /// Active OS session or `ADR-0002` authority grant: strictly refused even in protected handoff.
    NonExportableSessionOrGrant,
}

/// Candidate credential item evaluated for protected handoff.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialSourceItem {
    pub cred_id: String,
    pub label: String,
    pub account_or_origin: String,
    pub class: CredentialPortabilityClass,
    pub secret_bytes: Vec<u8>,
}

impl fmt::Debug for CredentialSourceItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialSourceItem")
            .field("cred_id", &self.cred_id)
            .field("label", &self.label)
            .field("account_or_origin", &self.account_or_origin)
            .field("class", &self.class)
            .field("secret_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Actionable replacement guidance for a hardware-bound credential excluded from export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareBoundReplacementGuide {
    pub cred_id: String,
    pub label: String,
    pub account_or_origin: String,
    pub hardware_kind: HardwareBoundKind,
    pub exported: bool,
    pub reason: String,
    pub replacement_steps: Vec<String>,
}

/// Explicit `ADR-0007` hardware-origin confirmation required before sealing credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialHandoffApproval {
    pub hardware_origin: bool,
    pub armed_elapsed_ms: u64,
    pub explicit_user_intent: bool,
}

impl CredentialHandoffApproval {
    pub const fn verified_hardware(armed_elapsed_ms: u64) -> Self {
        Self {
            hardware_origin: true,
            armed_elapsed_ms,
            explicit_user_intent: true,
        }
    }

    pub fn validate(&self) -> Result<(), PortabilityError> {
        if !self.hardware_origin {
            return Err(PortabilityError::HardwareConfirmationRequired(
                "synthetic or non-hardware input rejected for credential handoff",
            ));
        }
        if self.armed_elapsed_ms < PORTABILITY_CONFIRM_ARMING_DELAY_MS {
            return Err(PortabilityError::HardwareConfirmationRequired(
                "ADR-0007 800 ms arming delay not elapsed",
            ));
        }
        if !self.explicit_user_intent {
            return Err(PortabilityError::HardwareConfirmationRequired(
                "explicit user intent required for separate protected credential handoff",
            ));
        }
        Ok(())
    }
}

/// Decrypted portable synthetic credential entry recovered on the destination machine.
#[derive(Clone, PartialEq, Eq)]
pub struct PortableCredentialEntry {
    pub cred_id: String,
    pub label: String,
    pub account_or_origin: String,
    pub secret_bytes: Vec<u8>,
}

impl fmt::Debug for PortableCredentialEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableCredentialEntry")
            .field("cred_id", &self.cred_id)
            .field("label", &self.label)
            .field("account_or_origin", &self.account_or_origin)
            .field("secret_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Separate authenticated `ChaCha20Poly1305` encrypted credential migration bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedCredentialHandoff {
    pub schema_version: String,
    /// Mandatory invariant: always `true` (never embedded in `rustic-exit-export-v1`).
    pub separate_from_ordinary_export: bool,
    pub handoff_id: String,
    pub kdf_algorithm: String,
    pub kdf_rounds: u32,
    pub salt: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub auth_tag: [u8; 16],
    pub portable_count: usize,
    pub non_exportable_hardware_bound: Vec<HardwareBoundReplacementGuide>,
    pub refused_sessions_or_grants: Vec<String>,
    pub plaintext_leaked: bool,
}

/// Seals portable synthetic credentials into a strictly separate `ChaCha20Poly1305`
/// [`ProtectedCredentialHandoff`] encrypted with `transfer_passphrase`.
pub fn create_protected_credential_handoff(
    handoff_id: &str,
    items: &[CredentialSourceItem],
    transfer_passphrase: &str,
    salt: [u8; 32],
    nonce: [u8; 12],
    kdf_rounds: Option<u32>,
    approval: &CredentialHandoffApproval,
) -> Result<ProtectedCredentialHandoff, PortabilityError> {
    approval.validate()?;
    if handoff_id.trim().is_empty() {
        return Err(PortabilityError::InvalidArgument(
            "handoff_id must be non-empty",
        ));
    }
    if transfer_passphrase.len() < MIN_TRANSFER_PASSPHRASE_LEN {
        return Err(PortabilityError::InvalidArgument(
            "transfer passphrase must be at least 12 bytes",
        ));
    }

    let mut portable = Vec::new();
    let mut non_exportable_hardware_bound = Vec::new();
    let mut refused_sessions_or_grants = Vec::new();

    for item in items {
        match item.class {
            CredentialPortabilityClass::PortableSyntheticSecret => {
                if item.secret_bytes.is_empty() {
                    return Err(PortabilityError::InvalidArgument(
                        "portable credential secret_bytes must be non-empty",
                    ));
                }
                portable.push(PortableCredentialEntry {
                    cred_id: item.cred_id.clone(),
                    label: item.label.clone(),
                    account_or_origin: item.account_or_origin.clone(),
                    secret_bytes: item.secret_bytes.clone(),
                });
            }
            CredentialPortabilityClass::NonExportableHardwareBound(kind) => {
                non_exportable_hardware_bound.push(build_hw_replacement_guide(item, kind));
            }
            CredentialPortabilityClass::NonExportableSessionOrGrant => {
                refused_sessions_or_grants.push(item.cred_id.clone());
            }
        }
    }

    let rounds = kdf_rounds.unwrap_or(DEFAULT_PASSPHRASE_ROUNDS).max(1);
    let aead_key = derive_handoff_aead_key(transfer_passphrase, &salt, rounds)?;
    let aad = build_handoff_aad(
        handoff_id,
        &salt,
        portable.len() as u32,
        non_exportable_hardware_bound.len() as u32,
    );
    let plaintext = encode_portable_entries(&portable);
    let (ciphertext, auth_tag) = ChaCha20Poly1305::encrypt(&aead_key, &nonce, &aad, &plaintext);

    let plaintext_leaked = portable.iter().any(|entry| {
        entry.secret_bytes.len() >= 4
            && ciphertext
                .windows(entry.secret_bytes.len())
                .any(|w| w == entry.secret_bytes.as_slice())
    });

    Ok(ProtectedCredentialHandoff {
        schema_version: CRED_HANDOFF_SCHEMA_V1.to_string(),
        separate_from_ordinary_export: true,
        handoff_id: handoff_id.to_string(),
        kdf_algorithm: "iterated-hkdf-sha256".to_string(),
        kdf_rounds: rounds,
        salt,
        nonce,
        ciphertext,
        auth_tag,
        portable_count: portable.len(),
        non_exportable_hardware_bound,
        refused_sessions_or_grants,
        plaintext_leaked,
    })
}

/// Authenticates and decrypts a [`ProtectedCredentialHandoff`] with `transfer_passphrase`.
/// Fails closed with [`PortabilityError::CredentialAuthFailed`] on wrong passphrase or tamper.
pub fn open_protected_credential_handoff(
    handoff: &ProtectedCredentialHandoff,
    transfer_passphrase: &str,
) -> Result<Vec<PortableCredentialEntry>, PortabilityError> {
    if handoff.schema_version != CRED_HANDOFF_SCHEMA_V1 || !handoff.separate_from_ordinary_export {
        return Err(PortabilityError::MalformedArchive(
            "invalid protected credential handoff header".to_string(),
        ));
    }
    let aead_key = derive_handoff_aead_key(
        transfer_passphrase,
        &handoff.salt,
        handoff.kdf_rounds.max(1),
    )?;
    let aad = build_handoff_aad(
        &handoff.handoff_id,
        &handoff.salt,
        handoff.portable_count as u32,
        handoff.non_exportable_hardware_bound.len() as u32,
    );
    let plaintext = ChaCha20Poly1305::decrypt(
        &aead_key,
        &handoff.nonce,
        &aad,
        &handoff.ciphertext,
        &handoff.auth_tag,
    )
    .map_err(|_| PortabilityError::CredentialAuthFailed)?;

    let entries = decode_portable_entries(&plaintext)?;
    if entries.len() != handoff.portable_count {
        return Err(PortabilityError::MalformedArchive(
            "decrypted credential entry count mismatch".to_string(),
        ));
    }
    Ok(entries)
}

/// Persists a sealed [`ProtectedCredentialHandoff`] to an explicit separate path on `RusticFs<D>`.
/// Rejects writing inside any ordinary exit export directory (`manifest.json` sibling check).
pub fn write_protected_handoff_to_fs<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    handoff_dir: &str,
    file_name: &str,
    handoff: &ProtectedCredentialHandoff,
    tick: u64,
) -> Result<String, PortabilityError> {
    let dir = validate_workspace_root(handoff_dir)?;
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains("..")
    {
        return Err(PortabilityError::PathTraversalDetected(
            file_name.to_string(),
        ));
    }
    // Enforce strict separation from ordinary exit export directory.
    let ordinary_manifest = format!("{dir}/manifest.json");
    if fs.lstat(live(&ordinary_manifest)).is_ok() {
        return Err(PortabilityError::ForbiddenPath(format!(
            "{dir} already contains an ordinary exit export; store protected credential handoff separately"
        )));
    }
    let full_path = format!("{dir}/{file_name}");
    let encoded = encode_handoff_blob(handoff);
    write_file_chunked(fs, &full_path, &encoded, 4096, tick)?;
    fs.sync()?;
    Ok(full_path)
}

/// Reads and parses a sealed [`ProtectedCredentialHandoff`] from `RusticFs<D>`.
pub fn read_protected_handoff_from_fs<D: BlockDevice>(
    fs: &RusticFs<D>,
    full_path: &str,
) -> Result<ProtectedCredentialHandoff, PortabilityError> {
    let bytes = fs.read_all(live(full_path))?;
    decode_handoff_blob(&bytes)
}

fn build_hw_replacement_guide(
    item: &CredentialSourceItem,
    kind: HardwareBoundKind,
) -> HardwareBoundReplacementGuide {
    let (reason, steps) = match kind {
        HardwareBoundKind::Tpm2SealedKey => (
            "TPM 2.0 sealed private keys are non-exportable and bound to source platform PCRs."
                .to_string(),
            vec![
                format!(
                    "On the destination machine, unlock '{}' using your passphrase or offline recovery key.",
                    item.label
                ),
                "Enroll the destination board's TPM 2.0 chip as a fresh keyslot.".to_string(),
                "Revoke the retired source machine's TPM keyslot once verified.".to_string(),
            ],
        ),
        HardwareBoundKind::Fido2HardwarePasskey => (
            "FIDO2 / WebAuthn hardware-bound passkeys cannot leave the authenticator chip."
                .to_string(),
            vec![
                format!(
                    "Sign into '{}' using your backup authenticator or recovery code on the destination machine.",
                    item.account_or_origin
                ),
                "Register a new FIDO2 security key or platform passkey for the destination device."
                    .to_string(),
                "Remove the lost/retired device credential in account security settings."
                    .to_string(),
            ],
        ),
        HardwareBoundKind::SecureEnclaveKey => (
            "Secure Enclave private keys are hardware-locked to the originating silicon."
                .to_string(),
            vec![
                format!(
                    "Generate a fresh keypair on the destination machine for '{}'.",
                    item.label
                ),
                "Upload or authorize the new public key with the relying service.".to_string(),
                "Revoke the source machine's public key.".to_string(),
            ],
        ),
        HardwareBoundKind::SmartCardPkcs11 => (
            "PKCS#11 smartcard keys reside exclusively on the physical token.".to_string(),
            vec![
                format!(
                    "Insert the physical smartcard into the destination machine to use '{}'.",
                    item.label
                ),
                "Configure PKCS#11 driver access and verify PIN locally on the target machine."
                    .to_string(),
            ],
        ),
    };
    HardwareBoundReplacementGuide {
        cred_id: item.cred_id.clone(),
        label: item.label.clone(),
        account_or_origin: item.account_or_origin.clone(),
        hardware_kind: kind,
        exported: false,
        reason,
        replacement_steps: steps,
    }
}

fn derive_handoff_aead_key(
    passphrase: &str,
    salt: &[u8; 32],
    rounds: u32,
) -> Result<[u8; 32], PortabilityError> {
    let stretched = derive_passphrase_key(passphrase, salt, rounds);
    let prk = hkdf_extract(salt, &stretched);
    let okm = hkdf_expand(&prk, HANDOFF_AEAD_INFO, 32)
        .map_err(|_| PortabilityError::CredentialAuthFailed)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    Ok(key)
}

fn build_handoff_aad(
    handoff_id: &str,
    salt: &[u8; 32],
    portable_count: u32,
    hw_bound_count: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96 + handoff_id.len());
    aad.extend_from_slice(HANDOFF_AAD_DOMAIN);
    aad.extend_from_slice(CRED_HANDOFF_SCHEMA_V1.as_bytes());
    aad.extend_from_slice(&(handoff_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(handoff_id.as_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&portable_count.to_le_bytes());
    aad.extend_from_slice(&hw_bound_count.to_le_bytes());
    aad
}

fn encode_portable_entries(entries: &[PortableCredentialEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        put_len_bytes(&mut out, e.cred_id.as_bytes());
        put_len_bytes(&mut out, e.label.as_bytes());
        put_len_bytes(&mut out, e.account_or_origin.as_bytes());
        put_len_bytes(&mut out, &e.secret_bytes);
    }
    out
}

fn decode_portable_entries(bytes: &[u8]) -> Result<Vec<PortableCredentialEntry>, PortabilityError> {
    let mut cur = 0usize;
    let count = take_u32(bytes, &mut cur)? as usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let cred_id = take_string(bytes, &mut cur)?;
        let label = take_string(bytes, &mut cur)?;
        let account_or_origin = take_string(bytes, &mut cur)?;
        let secret_bytes = take_bytes(bytes, &mut cur)?;
        entries.push(PortableCredentialEntry {
            cred_id,
            label,
            account_or_origin,
            secret_bytes,
        });
    }
    if cur != bytes.len() {
        return Err(PortabilityError::MalformedArchive(
            "trailing bytes in decrypted credential handoff".to_string(),
        ));
    }
    Ok(entries)
}

fn encode_handoff_blob(h: &ProtectedCredentialHandoff) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + h.ciphertext.len());
    out.extend_from_slice(&CRED_HANDOFF_MAGIC);
    out.extend_from_slice(&CRED_HANDOFF_VERSION.to_le_bytes());
    out.extend_from_slice(&h.kdf_rounds.to_le_bytes());
    out.extend_from_slice(&h.salt);
    out.extend_from_slice(&h.nonce);
    out.extend_from_slice(&h.auth_tag);
    out.extend_from_slice(&(h.portable_count as u32).to_le_bytes());
    put_len_bytes(&mut out, h.handoff_id.as_bytes());
    put_len_bytes(&mut out, &h.ciphertext);
    out.extend_from_slice(&(h.non_exportable_hardware_bound.len() as u32).to_le_bytes());
    for g in &h.non_exportable_hardware_bound {
        put_len_bytes(&mut out, g.cred_id.as_bytes());
        put_len_bytes(&mut out, g.label.as_bytes());
        put_len_bytes(&mut out, g.account_or_origin.as_bytes());
        out.push(hw_kind_tag(g.hardware_kind));
        put_len_bytes(&mut out, g.reason.as_bytes());
        out.extend_from_slice(&(g.replacement_steps.len() as u32).to_le_bytes());
        for s in &g.replacement_steps {
            put_len_bytes(&mut out, s.as_bytes());
        }
    }
    out.extend_from_slice(&(h.refused_sessions_or_grants.len() as u32).to_le_bytes());
    for r in &h.refused_sessions_or_grants {
        put_len_bytes(&mut out, r.as_bytes());
    }
    let checksum = sha256(&out);
    out.extend_from_slice(&checksum);
    out
}

fn decode_handoff_blob(bytes: &[u8]) -> Result<ProtectedCredentialHandoff, PortabilityError> {
    if bytes.len() < 8 + 4 + 4 + 32 + 12 + 16 + 4 + 32 {
        return Err(PortabilityError::MalformedArchive(
            "credential handoff file truncated".to_string(),
        ));
    }
    let body_len = bytes.len() - 32;
    let expected_sum = sha256(&bytes[..body_len]);
    if expected_sum.as_slice() != &bytes[body_len..] {
        return Err(PortabilityError::CredentialAuthFailed);
    }
    let body = &bytes[..body_len];
    if body[..8] != CRED_HANDOFF_MAGIC {
        return Err(PortabilityError::MalformedArchive(
            "invalid credential handoff magic".to_string(),
        ));
    }
    let mut cur = 8usize;
    let ver = take_u32(body, &mut cur)?;
    if ver != CRED_HANDOFF_VERSION {
        return Err(PortabilityError::UnsupportedSchemaVersion(format!(
            "v{ver}"
        )));
    }
    let kdf_rounds = take_u32(body, &mut cur)?;
    let mut salt = [0u8; 32];
    salt.copy_from_slice(take_exact(body, &mut cur, 32)?);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(take_exact(body, &mut cur, 12)?);
    let mut auth_tag = [0u8; 16];
    auth_tag.copy_from_slice(take_exact(body, &mut cur, 16)?);
    let portable_count = take_u32(body, &mut cur)? as usize;
    let handoff_id = take_string(body, &mut cur)?;
    let ciphertext = take_bytes(body, &mut cur)?;

    let hw_count = take_u32(body, &mut cur)? as usize;
    let mut non_exportable_hardware_bound = Vec::with_capacity(hw_count);
    for _ in 0..hw_count {
        let cred_id = take_string(body, &mut cur)?;
        let label = take_string(body, &mut cur)?;
        let account_or_origin = take_string(body, &mut cur)?;
        let tag = take_exact(body, &mut cur, 1)?[0];
        let hardware_kind = hw_kind_from_tag(tag)?;
        let reason = take_string(body, &mut cur)?;
        let step_count = take_u32(body, &mut cur)? as usize;
        let mut replacement_steps = Vec::with_capacity(step_count);
        for _ in 0..step_count {
            replacement_steps.push(take_string(body, &mut cur)?);
        }
        non_exportable_hardware_bound.push(HardwareBoundReplacementGuide {
            cred_id,
            label,
            account_or_origin,
            hardware_kind,
            exported: false,
            reason,
            replacement_steps,
        });
    }
    let refused_count = take_u32(body, &mut cur)? as usize;
    let mut refused_sessions_or_grants = Vec::with_capacity(refused_count);
    for _ in 0..refused_count {
        refused_sessions_or_grants.push(take_string(body, &mut cur)?);
    }
    if cur != body.len() {
        return Err(PortabilityError::MalformedArchive(
            "trailing bytes in credential handoff blob".to_string(),
        ));
    }
    Ok(ProtectedCredentialHandoff {
        schema_version: CRED_HANDOFF_SCHEMA_V1.to_string(),
        separate_from_ordinary_export: true,
        handoff_id,
        kdf_algorithm: "iterated-hkdf-sha256".to_string(),
        kdf_rounds,
        salt,
        nonce,
        ciphertext,
        auth_tag,
        portable_count,
        non_exportable_hardware_bound,
        refused_sessions_or_grants,
        plaintext_leaked: false,
    })
}

const fn hw_kind_tag(k: HardwareBoundKind) -> u8 {
    match k {
        HardwareBoundKind::Tpm2SealedKey => 1,
        HardwareBoundKind::Fido2HardwarePasskey => 2,
        HardwareBoundKind::SecureEnclaveKey => 3,
        HardwareBoundKind::SmartCardPkcs11 => 4,
    }
}

fn hw_kind_from_tag(tag: u8) -> Result<HardwareBoundKind, PortabilityError> {
    match tag {
        1 => Ok(HardwareBoundKind::Tpm2SealedKey),
        2 => Ok(HardwareBoundKind::Fido2HardwarePasskey),
        3 => Ok(HardwareBoundKind::SecureEnclaveKey),
        4 => Ok(HardwareBoundKind::SmartCardPkcs11),
        _ => Err(PortabilityError::MalformedArchive(
            "unknown hardware-bound credential kind".to_string(),
        )),
    }
}

fn put_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn take_exact<'a>(buf: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8], PortabilityError> {
    let end = cur
        .checked_add(n)
        .ok_or_else(|| PortabilityError::MalformedArchive("offset overflow".to_string()))?;
    if end > buf.len() {
        return Err(PortabilityError::MalformedArchive(
            "unexpected EOF in credential handoff".to_string(),
        ));
    }
    let slice = &buf[*cur..end];
    *cur = end;
    Ok(slice)
}

fn take_u32(buf: &[u8], cur: &mut usize) -> Result<u32, PortabilityError> {
    let b = take_exact(buf, cur, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_bytes(buf: &[u8], cur: &mut usize) -> Result<Vec<u8>, PortabilityError> {
    let len = take_u32(buf, cur)? as usize;
    Ok(take_exact(buf, cur, len)?.to_vec())
}

fn take_string(buf: &[u8], cur: &mut usize) -> Result<String, PortabilityError> {
    let bytes = take_bytes(buf, cur)?;
    String::from_utf8(bytes)
        .map_err(|_| PortabilityError::MalformedArchive("non-UTF-8 field".to_string()))
}
