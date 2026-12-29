// SPDX-License-Identifier: Apache-2.0
//! `LUKS2`-style multi-keyslot authenticated volume header (`RFSHDR01`) wrapping a random
//! 256-bit DEK over `rustic_rusticfs::EncryptedBlockDevice` (`RFSENC01`).
//!
//! Credential rotation and TPM 2.0 re-enrollment after motherboard replacement update only
//! keyslots in [`VolumeHeader`] while keeping the 256-bit DEK and `volume_salt` unchanged
//! (zero volume re-encryption).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::tpm2::{seal_vault_blob, unseal_vault_blob};
use rustic_crypto::{ChaCha20Poly1305, hkdf_expand, hkdf_extract, hmac_sha256, sha256};
use rustic_rusticfs::{BlockDevice, EncryptedBlockDevice, RusticFs, derive_passphrase_key};

pub use super::{
    CipherSuite, HardwareIdentity, KdfAlgorithm, KeySlot, KeySlotKind, UnlockCredential,
    UnlockReceipt,
};
use super::{
    DEK_LEN, MAX_KEYSLOTS, VOLUME_CRYPTO_SCHEMA_VERSION, VOLUME_HEADER_MAGIC,
    VOLUME_HEADER_VERSION, VolumeCryptoError, ct_eq_32,
};

const RECOVERY_KEY_PREFIX: &str = "RUSTIC-REC1-";
const RECOVERY_CSUM_DOMAIN: &[u8] = b"continuum-recovery-key-checksum-v1";
const RECOVERY_KEK_INFO: &[u8] = b"continuum-recovery-key-kek-v1";
const TPM_SLOT_AUTH_INFO: &[u8] = b"continuum-tpm2-slot-auth-v1";
const SLOT_NONCE_INFO: &[u8] = b"continuum-keyslot-nonce-v1";
const SLOT_SALT_INFO: &[u8] = b"continuum-keyslot-salt-v1";
const DEK_FP_DOMAIN: &[u8] = b"continuum-dek-fingerprint-v1";
const HEADER_MAC_INFO: &[u8] = b"continuum-volume-header-mac-v1";
const SLOT_AAD_DOMAIN: &[u8] = b"continuum-keyslot-aad-v1";

/// 256-bit offline recovery key with checksummed human-transcribable encoding (`RUSTIC-REC1-...`).
#[derive(Clone, PartialEq, Eq)]
pub struct OfflineRecoveryKey {
    bytes: [u8; 32],
}

impl core::fmt::Debug for OfflineRecoveryKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OfflineRecoveryKey([REDACTED])")
    }
}

impl OfflineRecoveryKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, VolumeCryptoError> {
        if bytes == [0u8; 32] {
            return Err(VolumeCryptoError::EmptyCredential);
        }
        Ok(Self { bytes })
    }

    pub fn derive_from_entropy(seed: &[u8]) -> Result<Self, VolumeCryptoError> {
        if seed.is_empty() {
            return Err(VolumeCryptoError::EmptyCredential);
        }
        let prk = hkdf_extract(RECOVERY_CSUM_DOMAIN, seed);
        let okm = hkdf_expand(&prk, b"continuum-offline-recovery-key-v1", 32)
            .map_err(|_| VolumeCryptoError::InvalidArgument("hkdf expand failed"))?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&okm);
        Self::from_bytes(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Formats as `RUSTIC-REC1-<16x4 uppercase hex>-<4 hex SHA-256 checksum>`.
    pub fn to_formatted_string(&self) -> String {
        let mut out = String::with_capacity(RECOVERY_KEY_PREFIX.len() + 16 * 5 + 4);
        out.push_str(RECOVERY_KEY_PREFIX);
        for (idx, pair) in self.bytes.as_chunks::<2>().0.iter().enumerate() {
            if idx > 0 {
                out.push('-');
            }
            let _ = write!(out, "{:02X}{:02X}", pair[0], pair[1]);
        }
        let csum = recovery_key_checksum(&self.bytes);
        let _ = write!(out, "-{:02X}{:02X}", csum[0], csum[1]);
        out
    }

    /// Parses and checksum-verifies a formatted recovery key (case-insensitive, ignores spaces).
    pub fn parse_formatted(input: &str) -> Result<Self, VolumeCryptoError> {
        let upper = input.trim().to_ascii_uppercase();
        let rest = upper
            .strip_prefix(RECOVERY_KEY_PREFIX)
            .ok_or(VolumeCryptoError::MalformedRecoveryKey)?;
        let hex: String = rest
            .chars()
            .filter(|c| *c != '-' && !c.is_ascii_whitespace())
            .collect();
        if hex.len() != 68 {
            return Err(VolumeCryptoError::MalformedRecoveryKey);
        }
        let mut decoded = [0u8; 34];
        let raw = hex.as_bytes();
        for (i, dst) in decoded.iter_mut().enumerate() {
            *dst = (decode_hex_nibble(raw[i * 2])? << 4) | decode_hex_nibble(raw[i * 2 + 1])?;
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded[..32]);
        let expected = recovery_key_checksum(&bytes);
        if decoded[32] != expected[0] || decoded[33] != expected[1] {
            return Err(VolumeCryptoError::RecoveryKeyChecksumMismatch);
        }
        Self::from_bytes(bytes)
    }
}

/// Authenticated `LUKS2`-style multi-keyslot header wrapping a single 256-bit DEK over `RFSENC01`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeHeader {
    pub schema_version: String,
    pub volume_id: String,
    pub volume_salt: [u8; 32],
    pub cipher_suite: CipherSuite,
    pub header_generation: u64,
    pub next_slot_id: u8,
    pub dek_fingerprint: [u8; 32],
    pub slots: Vec<KeySlot>,
    pub header_mac: [u8; 32],
}

impl VolumeHeader {
    /// Creates an authenticated [`VolumeHeader`] with primary `Passphrase` + mandatory
    /// `OfflineRecoveryKey` slots wrapping the identical 256-bit `dek`.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        volume_id: impl Into<String>,
        dek: [u8; DEK_LEN],
        volume_salt: [u8; 32],
        passphrase: &str,
        passphrase_rounds: u32,
        recovery_key: &OfflineRecoveryKey,
        epoch: u64,
    ) -> Result<Self, VolumeCryptoError> {
        let volume_id = volume_id.into();
        if volume_id.is_empty() || volume_id.len() > 128 {
            return Err(VolumeCryptoError::InvalidArgument("invalid volume_id"));
        }
        if dek == [0u8; DEK_LEN] {
            return Err(VolumeCryptoError::InvalidArgument("DEK must be non-zero"));
        }
        if passphrase.is_empty() {
            return Err(VolumeCryptoError::EmptyCredential);
        }

        let mut header = Self {
            schema_version: VOLUME_CRYPTO_SCHEMA_VERSION.to_string(),
            volume_id,
            volume_salt,
            cipher_suite: CipherSuite::ChaCha20Poly1305,
            header_generation: 1,
            next_slot_id: 0,
            dek_fingerprint: compute_dek_fingerprint(&volume_salt, &dek),
            slots: Vec::with_capacity(3),
            header_mac: [0u8; 32],
        };
        let pass_slot = header.build_aead_slot(
            &dek,
            KeySlotKind::Passphrase,
            passphrase_rounds.max(1),
            epoch,
            |salt| {
                Ok(derive_passphrase_key(
                    passphrase,
                    salt,
                    passphrase_rounds.max(1),
                ))
            },
        )?;
        let rec_slot =
            header.build_aead_slot(&dek, KeySlotKind::OfflineRecoveryKey, 1, epoch, |salt| {
                derive_recovery_kek(recovery_key, salt)
            })?;
        header.slots.push(pass_slot);
        header.slots.push(rec_slot);
        header.header_mac = header.compute_header_mac(&dek);
        Ok(header)
    }

    pub fn fallback_slot_ids(&self) -> Vec<u8> {
        self.slots
            .iter()
            .filter(|s| s.kind.is_hardware_independent())
            .map(|s| s.slot_id)
            .collect()
    }

    pub fn slot_ids_of_kind(&self, kind: KeySlotKind) -> Vec<u8> {
        self.slots
            .iter()
            .filter(|s| s.kind == kind)
            .map(|s| s.slot_id)
            .collect()
    }

    /// Enrolls or replaces an optional `Tpm2Pcr0Sealed` slot without re-encrypting the volume.
    /// Returns [`VolumeCryptoError::TpmUnavailable`] cleanly if TPM 2.0 is absent/disabled.
    pub fn enroll_tpm_slot(
        &mut self,
        current_cred: UnlockCredential<'_>,
        hw: &HardwareIdentity,
        pin: Option<&str>,
        epoch: u64,
    ) -> Result<u8, VolumeCryptoError> {
        let Some(pcr0) = hw.available_pcr0() else {
            return Err(VolumeCryptoError::TpmUnavailable {
                fallback_slots: self.fallback_slot_ids(),
            });
        };
        if hw.board_id.is_empty() || hw.board_id.len() > 128 {
            return Err(VolumeCryptoError::InvalidArgument("invalid board_id"));
        }
        let receipt = self.unlock(current_cred)?;
        self.ensure_replacement_capacity(KeySlotKind::Tpm2Pcr0Sealed)?;
        let slot = self.build_tpm_slot(&receipt.dek, hw, pcr0, pin, epoch)?;
        let verified = unwrap_tpm_slot(&self.volume_id, &slot, hw, pcr0, pin)?;
        self.commit_replacement_slot(slot, &receipt.dek, &verified)
    }

    /// Rotates the passphrase slot wrapping the **identical 256-bit DEK** (zero re-encryption).
    pub fn rotate_passphrase(
        &mut self,
        current_cred: UnlockCredential<'_>,
        new_passphrase: &str,
        rounds: u32,
        epoch: u64,
    ) -> Result<u8, VolumeCryptoError> {
        if new_passphrase.is_empty() {
            return Err(VolumeCryptoError::EmptyCredential);
        }
        let receipt = self.unlock(current_cred)?;
        self.ensure_replacement_capacity(KeySlotKind::Passphrase)?;
        let r = rounds.max(1);
        let slot =
            self.build_aead_slot(&receipt.dek, KeySlotKind::Passphrase, r, epoch, |salt| {
                Ok(derive_passphrase_key(new_passphrase, salt, r))
            })?;
        let verified = unwrap_aead_slot(&self.volume_id, &slot, |s| {
            Ok(derive_passphrase_key(
                new_passphrase,
                s,
                slot.kdf_rounds.max(1),
            ))
        })?;
        self.commit_replacement_slot(slot, &receipt.dek, &verified)
    }

    /// Rotates the offline recovery key slot wrapping the **identical 256-bit DEK** (zero re-encryption).
    pub fn rotate_recovery_key(
        &mut self,
        current_cred: UnlockCredential<'_>,
        new_key: &OfflineRecoveryKey,
        epoch: u64,
    ) -> Result<u8, VolumeCryptoError> {
        let receipt = self.unlock(current_cred)?;
        self.ensure_replacement_capacity(KeySlotKind::OfflineRecoveryKey)?;
        let slot = self.build_aead_slot(
            &receipt.dek,
            KeySlotKind::OfflineRecoveryKey,
            1,
            epoch,
            |salt| derive_recovery_kek(new_key, salt),
        )?;
        let verified =
            unwrap_aead_slot(&self.volume_id, &slot, |s| derive_recovery_kek(new_key, s))?;
        self.commit_replacement_slot(slot, &receipt.dek, &verified)
    }

    /// Revokes `slot_id`, refusing to leave zero hardware-independent recovery paths.
    pub fn revoke_slot(
        &mut self,
        current_cred: UnlockCredential<'_>,
        slot_id: u8,
    ) -> Result<(), VolumeCryptoError> {
        let receipt = self.unlock(current_cred)?;
        let pos = self
            .slots
            .iter()
            .position(|s| s.slot_id == slot_id)
            .ok_or(VolumeCryptoError::SlotNotFound(slot_id))?;
        let remaining = self
            .slots
            .iter()
            .enumerate()
            .filter(|(i, s)| *i != pos && s.kind.is_hardware_independent())
            .count();
        if remaining == 0 {
            return Err(VolumeCryptoError::CannotRevokeLastRecoveryPath);
        }
        self.slots.remove(pos);
        self.header_generation = self.header_generation.saturating_add(1);
        self.header_mac = self.compute_header_mac(&receipt.dek);
        Ok(())
    }

    /// Authenticates `cred`, verifies `dek_fingerprint` and `header_mac` in constant time, and
    /// returns an [`UnlockReceipt`].
    pub fn unlock(&self, cred: UnlockCredential<'_>) -> Result<UnlockReceipt, VolumeCryptoError> {
        if self.schema_version != VOLUME_CRYPTO_SCHEMA_VERSION {
            return Err(VolumeCryptoError::InvalidHeaderFormat);
        }
        match cred {
            UnlockCredential::Passphrase(pass) => {
                if pass.is_empty() {
                    return Err(VolumeCryptoError::EmptyCredential);
                }
                for slot in self
                    .slots
                    .iter()
                    .filter(|s| s.kind == KeySlotKind::Passphrase)
                {
                    let res = unwrap_aead_slot(&self.volume_id, slot, |salt| {
                        Ok(derive_passphrase_key(pass, salt, slot.kdf_rounds.max(1)))
                    });
                    if let Ok(dek) = res {
                        return self.finalize_unlock(slot, dek);
                    }
                }
                Err(VolumeCryptoError::AuthenticationFailed)
            }
            UnlockCredential::OfflineRecoveryKey(key) => {
                for slot in self
                    .slots
                    .iter()
                    .filter(|s| s.kind == KeySlotKind::OfflineRecoveryKey)
                {
                    if let Ok(dek) = unwrap_aead_slot(&self.volume_id, slot, |salt| {
                        derive_recovery_kek(key, salt)
                    }) {
                        return self.finalize_unlock(slot, dek);
                    }
                }
                Err(VolumeCryptoError::AuthenticationFailed)
            }
            UnlockCredential::Tpm2Pcr0 { hw, pin } => {
                let Some(pcr0) = hw.available_pcr0() else {
                    return Err(VolumeCryptoError::TpmUnavailable {
                        fallback_slots: self.fallback_slot_ids(),
                    });
                };
                let tpm_slots: Vec<&KeySlot> = self
                    .slots
                    .iter()
                    .filter(|s| s.kind == KeySlotKind::Tpm2Pcr0Sealed)
                    .collect();
                if tpm_slots.is_empty() {
                    return Err(VolumeCryptoError::TpmUnavailable {
                        fallback_slots: self.fallback_slot_ids(),
                    });
                }
                for slot in &tpm_slots {
                    if let Ok(dek) = unwrap_tpm_slot(&self.volume_id, slot, hw, pcr0, pin) {
                        return self.finalize_unlock(slot, dek);
                    }
                }
                Err(VolumeCryptoError::TpmPcr0Mismatch {
                    expected_board_id: tpm_slots[0]
                        .bound_board_id
                        .clone()
                        .unwrap_or_else(|| "unknown-board".to_string()),
                    actual_board_id: hw.board_id.clone(),
                    fallback_slots: self.fallback_slot_ids(),
                })
            }
        }
    }

    /// Tries `preferred` (e.g. optional TPM 2.0) and cleanly falls back to `fallback` on
    /// `TpmUnavailable` or `TpmPcr0Mismatch`.
    pub fn unlock_with_fallback(
        &self,
        preferred: UnlockCredential<'_>,
        fallback: Option<UnlockCredential<'_>>,
    ) -> Result<(UnlockReceipt, Option<VolumeCryptoError>), VolumeCryptoError> {
        match self.unlock(preferred) {
            Ok(receipt) => Ok((receipt, None)),
            Err(
                err @ (VolumeCryptoError::TpmUnavailable { .. }
                | VolumeCryptoError::TpmPcr0Mismatch { .. }),
            ) => match fallback {
                Some(fb) => Ok((self.unlock(fb)?, Some(err))),
                None => Err(err),
            },
            Err(other) => Err(other),
        }
    }

    /// Honest zero-backdoor permanent data-loss error when all unlock methods are lost.
    pub fn report_all_recovery_methods_lost(&self) -> VolumeCryptoError {
        VolumeCryptoError::AllRecoveryMethodsLostPermanentDataLoss {
            volume_id: self.volume_id.clone(),
            notice: format!(
                "Volume '{}' cannot be decrypted: all unlock credentials (passphrase, offline \
                 recovery key, and matching TPM hardware) are lost or invalid. RusticOS has zero \
                 vendor account, zero cloud key escrow, and zero recovery backdoor; data loss is \
                 permanent.",
                self.volume_id
            ),
        }
    }

    /// Tries optional TPM 2.0 -> passphrase -> offline recovery key; if all fail or are missing,
    /// returns [`VolumeCryptoError::AllRecoveryMethodsLostPermanentDataLoss`] (zero backdoor).
    pub fn attempt_unlock_all_known(
        &self,
        tpm: Option<(&HardwareIdentity, Option<&str>)>,
        passphrase: Option<&str>,
        recovery_key: Option<&OfflineRecoveryKey>,
    ) -> Result<UnlockReceipt, VolumeCryptoError> {
        if let Some((hw, pin)) = tpm
            && let Ok(r) = self.unlock(UnlockCredential::Tpm2Pcr0 { hw, pin })
        {
            return Ok(r);
        }
        if let Some(pass) = passphrase
            && let Ok(r) = self.unlock(UnlockCredential::Passphrase(pass))
        {
            return Ok(r);
        }
        if let Some(key) = recovery_key
            && let Ok(r) = self.unlock(UnlockCredential::OfflineRecoveryKey(key))
        {
            return Ok(r);
        }
        Err(self.report_all_recovery_methods_lost())
    }

    /// Encodes the header into a deterministic authenticated binary format (`RFSHDR01`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_body();
        out.extend_from_slice(&self.header_mac);
        out
    }

    /// Decodes a binary [`VolumeHeader`] (`RFSHDR01`), failing closed on malformed or unsupported tags.
    pub fn decode(bytes: &[u8]) -> Result<Self, VolumeCryptoError> {
        let mut cur = Cursor::new(bytes);
        if cur.read_fixed::<8>()? != VOLUME_HEADER_MAGIC || cur.read_u32()? != VOLUME_HEADER_VERSION
        {
            return Err(VolumeCryptoError::InvalidHeaderFormat);
        }
        let schema_version = cur.read_string()?;
        if schema_version != VOLUME_CRYPTO_SCHEMA_VERSION {
            return Err(VolumeCryptoError::InvalidHeaderFormat);
        }
        let volume_id = cur.read_string()?;
        if volume_id.is_empty() || volume_id.len() > 128 {
            return Err(VolumeCryptoError::InvalidHeaderFormat);
        }
        let volume_salt = cur.read_fixed::<32>()?;
        let cipher_suite = CipherSuite::from_tag(cur.read_u8()?)?;
        let header_generation = cur.read_u64()?;
        let next_slot_id = cur.read_u8()?;
        let dek_fingerprint = cur.read_fixed::<32>()?;
        let slot_count = usize::from(cur.read_u8()?);
        if slot_count == 0 || slot_count > MAX_KEYSLOTS {
            return Err(VolumeCryptoError::InvalidHeaderFormat);
        }
        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            let slot_id = cur.read_u8()?;
            let kind = KeySlotKind::from_tag(cur.read_u8()?)?;
            let kdf = KdfAlgorithm::from_tag(cur.read_u8()?)?;
            if kdf == KdfAlgorithm::Argon2idPlanned {
                return Err(VolumeCryptoError::UnsupportedKdfAlgorithm);
            }
            let kdf_rounds = cur.read_u32()?;
            let salt = cur.read_fixed::<32>()?;
            let nonce = cur.read_fixed::<12>()?;
            let wrapped_dek = cur.read_fixed::<DEK_LEN>()?;
            let wrap_tag = cur.read_fixed::<16>()?;
            let bound_board_id = match cur.read_u8()? {
                0 => None,
                1 => Some(cur.read_string()?),
                _ => return Err(VolumeCryptoError::InvalidHeaderFormat),
            };
            let created_epoch = cur.read_u64()?;
            if slots.iter().any(|s: &KeySlot| s.slot_id == slot_id) {
                return Err(VolumeCryptoError::InvalidHeaderFormat);
            }
            slots.push(KeySlot {
                slot_id,
                kind,
                kdf,
                kdf_rounds,
                salt,
                nonce,
                wrapped_dek,
                wrap_tag,
                bound_board_id,
                created_epoch,
            });
        }
        let header_mac = cur.read_fixed::<32>()?;
        if !cur.is_eof() {
            return Err(VolumeCryptoError::InvalidHeaderFormat);
        }
        Ok(Self {
            schema_version,
            volume_id,
            volume_salt,
            cipher_suite,
            header_generation,
            next_slot_id,
            dek_fingerprint,
            slots,
            header_mac,
        })
    }

    fn ensure_replacement_capacity(&self, kind: KeySlotKind) -> Result<(), VolumeCryptoError> {
        if self.slots.iter().filter(|s| s.kind != kind).count() >= MAX_KEYSLOTS {
            return Err(VolumeCryptoError::SlotTableFull);
        }
        Ok(())
    }

    fn commit_replacement_slot(
        &mut self,
        slot: KeySlot,
        expected_dek: &[u8; DEK_LEN],
        verified_dek: &[u8; DEK_LEN],
    ) -> Result<u8, VolumeCryptoError> {
        if !ct_eq_32(verified_dek, expected_dek) {
            return Err(VolumeCryptoError::AuthenticationFailed);
        }
        let new_id = slot.slot_id;
        let kind = slot.kind;
        self.slots.retain(|s| s.kind != kind);
        self.slots.push(slot);
        self.header_generation = self.header_generation.saturating_add(1);
        self.header_mac = self.compute_header_mac(expected_dek);
        Ok(new_id)
    }

    fn finalize_unlock(
        &self,
        slot: &KeySlot,
        dek: [u8; DEK_LEN],
    ) -> Result<UnlockReceipt, VolumeCryptoError> {
        if !ct_eq_32(
            &compute_dek_fingerprint(&self.volume_salt, &dek),
            &self.dek_fingerprint,
        ) {
            return Err(VolumeCryptoError::AuthenticationFailed);
        }
        if !ct_eq_32(&self.compute_header_mac(&dek), &self.header_mac) {
            return Err(VolumeCryptoError::HeaderAuthenticationFailed);
        }
        Ok(UnlockReceipt {
            volume_id: self.volume_id.clone(),
            matched_slot_id: slot.slot_id,
            matched_kind: slot.kind,
            dek,
            dek_fingerprint: self.dek_fingerprint,
            header_generation: self.header_generation,
        })
    }

    fn allocate_slot_id(&mut self) -> Result<u8, VolumeCryptoError> {
        for _ in 0..=u8::MAX {
            let candidate = self.next_slot_id;
            self.next_slot_id = self.next_slot_id.wrapping_add(1);
            if self.slots.iter().all(|s| s.slot_id != candidate) {
                return Ok(candidate);
            }
        }
        Err(VolumeCryptoError::SlotTableFull)
    }

    fn derive_slot_salt_and_nonce(
        &self,
        dek: &[u8; DEK_LEN],
        slot_id: u8,
        kind: KeySlotKind,
        epoch: u64,
    ) -> Result<([u8; 32], [u8; 12]), VolumeCryptoError> {
        let mut ctx = Vec::with_capacity(64);
        ctx.extend_from_slice(self.volume_id.as_bytes());
        ctx.push(slot_id);
        ctx.push(kind.tag());
        ctx.extend_from_slice(&self.header_generation.to_le_bytes());
        ctx.extend_from_slice(&epoch.to_le_bytes());
        let prk = hkdf_extract(&self.volume_salt, dek);

        let salt_vec = hkdf_expand(&prk, &[SLOT_SALT_INFO, &ctx].concat(), 32)
            .map_err(|_| VolumeCryptoError::InvalidArgument("salt hkdf"))?;
        let nonce_vec = hkdf_expand(&prk, &[SLOT_NONCE_INFO, &ctx].concat(), 12)
            .map_err(|_| VolumeCryptoError::InvalidArgument("nonce hkdf"))?;
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 12];
        salt.copy_from_slice(&salt_vec);
        nonce.copy_from_slice(&nonce_vec);
        Ok((salt, nonce))
    }

    fn build_aead_slot<F>(
        &mut self,
        dek: &[u8; DEK_LEN],
        kind: KeySlotKind,
        kdf_rounds: u32,
        epoch: u64,
        derive_kek: F,
    ) -> Result<KeySlot, VolumeCryptoError>
    where
        F: FnOnce(&[u8; 32]) -> Result<[u8; 32], VolumeCryptoError>,
    {
        let slot_id = self.allocate_slot_id()?;
        let (salt, nonce) = self.derive_slot_salt_and_nonce(dek, slot_id, kind, epoch)?;
        let kek = derive_kek(&salt)?;
        let aad = build_slot_aad(&self.volume_id, slot_id, kind, epoch, None);
        let (ct, wrap_tag) = ChaCha20Poly1305::encrypt(&kek, &nonce, &aad, dek);
        let mut wrapped_dek = [0u8; DEK_LEN];
        wrapped_dek.copy_from_slice(&ct);
        Ok(KeySlot {
            slot_id,
            kind,
            kdf: KdfAlgorithm::IteratedHkdfSha256,
            kdf_rounds,
            salt,
            nonce,
            wrapped_dek,
            wrap_tag,
            bound_board_id: None,
            created_epoch: epoch,
        })
    }

    fn build_tpm_slot(
        &mut self,
        dek: &[u8; DEK_LEN],
        hw: &HardwareIdentity,
        pcr0: &[u8; 32],
        pin: Option<&str>,
        epoch: u64,
    ) -> Result<KeySlot, VolumeCryptoError> {
        let slot_id = self.allocate_slot_id()?;
        let (salt, nonce) =
            self.derive_slot_salt_and_nonce(dek, slot_id, KeySlotKind::Tpm2Pcr0Sealed, epoch)?;
        let seal_auth = derive_tpm_seal_auth(
            &self.volume_id,
            slot_id,
            &hw.board_id,
            &salt,
            pin.unwrap_or(""),
        )?;
        let mut salt16 = [0u8; 16];
        salt16.copy_from_slice(&salt[..16]);
        let sealed = seal_vault_blob(dek, &seal_auth, &salt16, &nonce, pcr0);
        if sealed.len() != DEK_LEN + 16 {
            return Err(VolumeCryptoError::InvalidHeaderFormat);
        }
        let mut wrapped_dek = [0u8; DEK_LEN];
        let mut wrap_tag = [0u8; 16];
        wrapped_dek.copy_from_slice(&sealed[..DEK_LEN]);
        wrap_tag.copy_from_slice(&sealed[DEK_LEN..]);
        Ok(KeySlot {
            slot_id,
            kind: KeySlotKind::Tpm2Pcr0Sealed,
            kdf: KdfAlgorithm::IteratedHkdfSha256,
            kdf_rounds: 1,
            salt,
            nonce,
            wrapped_dek,
            wrap_tag,
            bound_board_id: Some(hw.board_id.clone()),
            created_epoch: epoch,
        })
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.slots.len() * 140);
        out.extend_from_slice(&VOLUME_HEADER_MAGIC);
        out.extend_from_slice(&VOLUME_HEADER_VERSION.to_le_bytes());
        write_str(&mut out, &self.schema_version);
        write_str(&mut out, &self.volume_id);
        out.extend_from_slice(&self.volume_salt);
        out.push(self.cipher_suite.tag());
        out.extend_from_slice(&self.header_generation.to_le_bytes());
        out.push(self.next_slot_id);
        out.extend_from_slice(&self.dek_fingerprint);
        out.push(self.slots.len() as u8);
        for slot in &self.slots {
            out.push(slot.slot_id);
            out.push(slot.kind.tag());
            out.push(slot.kdf.tag());
            out.extend_from_slice(&slot.kdf_rounds.to_le_bytes());
            out.extend_from_slice(&slot.salt);
            out.extend_from_slice(&slot.nonce);
            out.extend_from_slice(&slot.wrapped_dek);
            out.extend_from_slice(&slot.wrap_tag);
            match &slot.bound_board_id {
                Some(board) => {
                    out.push(1);
                    write_str(&mut out, board);
                }
                None => out.push(0),
            }
            out.extend_from_slice(&slot.created_epoch.to_le_bytes());
        }
        out
    }

    fn compute_header_mac(&self, dek: &[u8; DEK_LEN]) -> [u8; 32] {
        let prk = hkdf_extract(&self.volume_salt, dek);
        let mac_key = hkdf_expand(&prk, HEADER_MAC_INFO, 32).expect("32-byte HKDF output");
        hmac_sha256(&mac_key, &self.encode_body())
    }
}

/// Formats a fresh real `EncryptedBlockDevice` + `RusticFs` volume bound to a new [`VolumeHeader`].
#[allow(clippy::too_many_arguments)]
pub fn format_encrypted_volume<D: BlockDevice>(
    volume_id: impl Into<String>,
    raw_dev: D,
    dek: [u8; DEK_LEN],
    volume_salt: [u8; 32],
    passphrase: &str,
    passphrase_rounds: u32,
    recovery_key: &OfflineRecoveryKey,
    epoch: u64,
) -> Result<(RusticFs<EncryptedBlockDevice<D>>, VolumeHeader), VolumeCryptoError> {
    let header = VolumeHeader::create(
        volume_id,
        dek,
        volume_salt,
        passphrase,
        passphrase_rounds,
        recovery_key,
        epoch,
    )?;
    let enc_dev = EncryptedBlockDevice::format(raw_dev, &dek, volume_salt)?;
    let logical_blocks = enc_dev.block_count();
    Ok((RusticFs::format(enc_dev, logical_blocks)?, header))
}

/// Unlocks `header`, opens the real `RFSENC01` [`EncryptedBlockDevice`], and mounts [`RusticFs`].
pub fn open_encrypted_volume<D: BlockDevice>(
    header: &VolumeHeader,
    raw_dev: D,
    cred: UnlockCredential<'_>,
) -> Result<(RusticFs<EncryptedBlockDevice<D>>, UnlockReceipt), VolumeCryptoError> {
    let receipt = header.unlock(cred)?;
    let enc_dev = EncryptedBlockDevice::open(raw_dev, &receipt.dek)
        .map_err(|_| VolumeCryptoError::AuthenticationFailed)?;
    Ok((RusticFs::mount(enc_dev)?, receipt))
}

fn unwrap_aead_slot<F>(
    volume_id: &str,
    slot: &KeySlot,
    derive_kek: F,
) -> Result<[u8; DEK_LEN], VolumeCryptoError>
where
    F: FnOnce(&[u8; 32]) -> Result<[u8; 32], VolumeCryptoError>,
{
    if slot.kdf != KdfAlgorithm::IteratedHkdfSha256 {
        return Err(VolumeCryptoError::UnsupportedKdfAlgorithm);
    }
    let kek = derive_kek(&slot.salt)?;
    let aad = build_slot_aad(volume_id, slot.slot_id, slot.kind, slot.created_epoch, None);
    let pt = ChaCha20Poly1305::decrypt(&kek, &slot.nonce, &aad, &slot.wrapped_dek, &slot.wrap_tag)
        .map_err(|_| VolumeCryptoError::AuthenticationFailed)?;
    if pt.len() != DEK_LEN {
        return Err(VolumeCryptoError::AuthenticationFailed);
    }
    let mut dek = [0u8; DEK_LEN];
    dek.copy_from_slice(&pt);
    Ok(dek)
}

fn unwrap_tpm_slot(
    volume_id: &str,
    slot: &KeySlot,
    hw: &HardwareIdentity,
    pcr0: &[u8; 32],
    pin: Option<&str>,
) -> Result<[u8; DEK_LEN], VolumeCryptoError> {
    let seal_auth = derive_tpm_seal_auth(
        volume_id,
        slot.slot_id,
        &hw.board_id,
        &slot.salt,
        pin.unwrap_or(""),
    )?;
    let mut salt16 = [0u8; 16];
    salt16.copy_from_slice(&slot.salt[..16]);
    let sealed = [&slot.wrapped_dek[..], &slot.wrap_tag[..]].concat();
    let pt = unseal_vault_blob(&sealed, &seal_auth, &salt16, &slot.nonce, pcr0)
        .map_err(|_| VolumeCryptoError::AuthenticationFailed)?;
    if pt.len() != DEK_LEN {
        return Err(VolumeCryptoError::AuthenticationFailed);
    }
    let mut dek = [0u8; DEK_LEN];
    dek.copy_from_slice(&pt);
    Ok(dek)
}

fn derive_recovery_kek(
    recovery_key: &OfflineRecoveryKey,
    salt: &[u8; 32],
) -> Result<[u8; 32], VolumeCryptoError> {
    let okm = hkdf_expand(
        &hkdf_extract(salt, recovery_key.as_bytes()),
        RECOVERY_KEK_INFO,
        32,
    )
    .map_err(|_| VolumeCryptoError::InvalidArgument("recovery kek"))?;
    let mut kek = [0u8; 32];
    kek.copy_from_slice(&okm);
    Ok(kek)
}

fn derive_tpm_seal_auth(
    volume_id: &str,
    slot_id: u8,
    board_id: &str,
    salt: &[u8; 32],
    pin: &str,
) -> Result<[u8; 32], VolumeCryptoError> {
    let mut info =
        Vec::with_capacity(TPM_SLOT_AUTH_INFO.len() + volume_id.len() + board_id.len() + 4);
    info.extend_from_slice(TPM_SLOT_AUTH_INFO);
    info.push(slot_id);
    info.extend_from_slice(&(volume_id.len() as u16).to_le_bytes());
    info.extend_from_slice(volume_id.as_bytes());
    info.extend_from_slice(board_id.as_bytes());
    let okm = hkdf_expand(&hkdf_extract(salt, pin.as_bytes()), &info, 32)
        .map_err(|_| VolumeCryptoError::InvalidArgument("tpm seal auth"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    Ok(out)
}

fn build_slot_aad(
    volume_id: &str,
    slot_id: u8,
    kind: KeySlotKind,
    epoch: u64,
    board_id: Option<&str>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    aad.extend_from_slice(SLOT_AAD_DOMAIN);
    aad.extend_from_slice(VOLUME_CRYPTO_SCHEMA_VERSION.as_bytes());
    aad.extend_from_slice(&(volume_id.len() as u16).to_le_bytes());
    aad.extend_from_slice(volume_id.as_bytes());
    aad.push(slot_id);
    aad.push(kind.tag());
    aad.extend_from_slice(&epoch.to_le_bytes());
    if let Some(board) = board_id {
        aad.extend_from_slice(board.as_bytes());
    }
    aad
}

fn compute_dek_fingerprint(volume_salt: &[u8; 32], dek: &[u8; DEK_LEN]) -> [u8; 32] {
    sha256(&[DEK_FP_DOMAIN, volume_salt, dek].concat())
}

fn recovery_key_checksum(raw: &[u8; 32]) -> [u8; 2] {
    let digest = sha256(&[RECOVERY_CSUM_DOMAIN, raw].concat());
    [digest[0], digest[1]]
}

fn decode_hex_nibble(b: u8) -> Result<u8, VolumeCryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(VolumeCryptoError::MalformedRecoveryKey),
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], VolumeCryptoError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(VolumeCryptoError::InvalidHeaderFormat)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(VolumeCryptoError::InvalidHeaderFormat)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, VolumeCryptoError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, VolumeCryptoError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, VolumeCryptoError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], VolumeCryptoError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn read_string(&mut self) -> Result<String, VolumeCryptoError> {
        let len = usize::from(u16::from_le_bytes(self.read_fixed::<2>()?));
        let raw = self.take(len)?;
        core::str::from_utf8(raw)
            .map(ToString::to_string)
            .map_err(|_| VolumeCryptoError::InvalidHeaderFormat)
    }
}
