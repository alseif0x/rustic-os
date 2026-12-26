// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` TCG PC Client TPM 2.0 wire protocol codec,
//! SHA-256 PCR measurement extension, and PCR0-bound `/vault` AEAD sealing.

use alloc::vec::Vec;
use core::fmt;

use crate::chacha20::ChaCha20Poly1305;
use crate::hmac::{hkdf_expand, hkdf_extract, sha256};

/// TPM 2.0 structure tag for commands/responses without authorization sessions.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// TPM 2.0 structure tag for commands/responses carrying an authorization area.
pub const TPM_ST_SESSIONS: u16 = 0x8002;

/// TPM 2.0 success response code.
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
/// TPM 2.0 response code indicating `TPM2_Startup` was already executed (e.g. by firmware).
pub const TPM_RC_INITIALIZE: u32 = 0x0000_0100;

/// TPM 2.0 command code: `TPM2_Startup`.
pub const TPM_CC_STARTUP: u32 = 0x0000_0144;
/// TPM 2.0 command code: `TPM2_SelfTest`.
pub const TPM_CC_SELF_TEST: u32 = 0x0000_0143;
/// TPM 2.0 command code: `TPM2_GetRandom`.
pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
/// TPM 2.0 command code: `TPM2_PCR_Read`.
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
/// TPM 2.0 command code: `TPM2_PCR_Extend`.
pub const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
/// TPM 2.0 command code: `TPM2_GetCapability`.
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;

/// `TPM2_Startup` type for a fresh clear boot (`TPM_SU_CLEAR`).
pub const TPM_SU_CLEAR: u16 = 0x0000;
/// TPM 2.0 algorithm identifier for SHA-256.
pub const TPM_ALG_SHA256: u16 = 0x000B;
/// TPM 2.0 permanent password authorization session handle (`TPM_RS_PW`).
pub const TPM_RS_PW: u32 = 0x4000_0009;
/// `TPM2_GetCapability` selector for fixed/variable TPM properties (`TPM_CAP_TPM_PROPERTIES`).
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;

/// Size in bytes of every TPM 2.0 command or response header (`tag + size + code`).
pub const TPM_HEADER_LEN: usize = 10;
/// Standard PC Client TPM 2.0 PCR bank count (`PCR0..=PCR23`).
pub const TPM_PCR_COUNT: u8 = 24;
/// HKDF-SHA256 & AEAD domain separation label for PCR0-bound `/vault` sealing.
pub const TPM_VAULT_HKDF_LABEL: &[u8] = b"rustic-os-tpm2-vault-v1";

const AEAD_TAG_LEN: usize = 16;
const CLIENT_RESP_BUF_LEN: usize = 512;

/// Errors returned by TPM 2.0 wire parsing, transport submission, or vault unsealing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TpmError {
    /// Input buffer or sealed blob ended before all expected bytes were read.
    Truncated,
    /// Declared header length is smaller than 10 bytes or exceeds the buffer.
    InvalidLength,
    /// Response tag, selection list, or digest structure is malformed.
    MalformedResponse,
    /// TPM hardware returned a non-zero response code (`TPM_RC`).
    ResponseCode(u32),
    /// Requested PCR index is out of range (`>= 24`) or non-SHA-256.
    InvalidPcr,
    /// Vault AEAD tag verification failed (wrong passphrase, salt, nonce, or PCR0 mismatch).
    AuthFailed,
    /// Underlying MMIO/CRB/TIS or mock transport failed or timed out.
    TransportFailed,
    /// Caller response buffer was too small for the TPM response.
    BufferTooSmall,
}

impl fmt::Display for TpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated TPM 2.0 message or sealed blob"),
            Self::InvalidLength => f.write_str("invalid TPM 2.0 message length"),
            Self::MalformedResponse => f.write_str("malformed TPM 2.0 response"),
            Self::ResponseCode(rc) => write!(f, "TPM 2.0 error response 0x{rc:08x}"),
            Self::InvalidPcr => f.write_str("invalid TPM 2.0 PCR index"),
            Self::AuthFailed => f.write_str("PCR0-bound vault authentication failed"),
            Self::TransportFailed => f.write_str("TPM 2.0 transport failure"),
            Self::BufferTooSmall => f.write_str("TPM 2.0 response buffer too small"),
        }
    }
}

impl core::error::Error for TpmError {}

/// Decoded 10-byte big-endian TPM 2.0 response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TpmResponseHeader {
    pub tag: u16,
    pub size: u32,
    pub response_code: u32,
}

fn push_header(buf: &mut Vec<u8>, tag: u16, total_len: u32, command_code: u32) {
    buf.extend_from_slice(&tag.to_be_bytes());
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&command_code.to_be_bytes());
}

fn read_be_u16(buf: &[u8], off: usize) -> Result<u16, TpmError> {
    let end = off.checked_add(2).ok_or(TpmError::Truncated)?;
    let slice = buf.get(off..end).ok_or(TpmError::Truncated)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, TpmError> {
    let end = off.checked_add(4).ok_or(TpmError::Truncated)?;
    let slice = buf.get(off..end).ok_or(TpmError::Truncated)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Builds a `TPM2_Startup(TPM_SU_CLEAR)` command buffer (12 bytes, big-endian).
pub fn build_startup_clear() -> Vec<u8> {
    let mut cmd = Vec::with_capacity(12);
    push_header(&mut cmd, TPM_ST_NO_SESSIONS, 12, TPM_CC_STARTUP);
    cmd.extend_from_slice(&TPM_SU_CLEAR.to_be_bytes());
    cmd
}

/// Builds a `TPM2_SelfTest(fullTest)` command buffer (11 bytes, big-endian).
pub fn build_self_test(full: bool) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(11);
    push_header(&mut cmd, TPM_ST_NO_SESSIONS, 11, TPM_CC_SELF_TEST);
    cmd.push(u8::from(full));
    cmd
}

/// Builds a `TPM2_GetRandom(bytesRequested)` command buffer (12 bytes, big-endian).
pub fn build_get_random(num_bytes: u16) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(12);
    push_header(&mut cmd, TPM_ST_NO_SESSIONS, 12, TPM_CC_GET_RANDOM);
    cmd.extend_from_slice(&num_bytes.to_be_bytes());
    cmd
}

/// Builds a `TPM2_PCR_Read` command selecting a single SHA-256 PCR index (`0..24`, 20 bytes).
pub fn build_pcr_read_sha256(pcr_index: u8) -> Vec<u8> {
    let mut select = [0u8; 3];
    if pcr_index < TPM_PCR_COUNT {
        select[usize::from(pcr_index / 8)] = 1u8 << (pcr_index % 8);
    }
    let mut cmd = Vec::with_capacity(20);
    push_header(&mut cmd, TPM_ST_NO_SESSIONS, 20, TPM_CC_PCR_READ);
    cmd.extend_from_slice(&1u32.to_be_bytes()); // TPML_PCR_SELECTION.count = 1
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd.push(3); // sizeofSelect = 3 (24 PCRs)
    cmd.extend_from_slice(&select);
    cmd
}

/// Builds a `TPM2_PCR_Extend` command extending `pcr_index` in the SHA-256 bank (65 bytes).
///
/// Uses `TPM_ST_SESSIONS` with an empty-password `TPM_RS_PW` authorization area and a
/// single-entry `TPML_DIGEST_VALUES` carrying `TPM_ALG_SHA256`.
pub fn build_pcr_extend_sha256(pcr_index: u8, digest: &[u8; 32]) -> Vec<u8> {
    const TOTAL_LEN: u32 = 10 + 4 + 4 + 9 + 4 + 2 + 32;
    let mut cmd = Vec::with_capacity(TOTAL_LEN as usize);
    push_header(&mut cmd, TPM_ST_SESSIONS, TOTAL_LEN, TPM_CC_PCR_EXTEND);
    cmd.extend_from_slice(&u32::from(pcr_index).to_be_bytes()); // pcrHandle
    cmd.extend_from_slice(&9u32.to_be_bytes()); // authorizationSize = 9
    cmd.extend_from_slice(&TPM_RS_PW.to_be_bytes()); // sessionHandle
    cmd.extend_from_slice(&0u16.to_be_bytes()); // nonce.size = 0
    cmd.push(0x00); // sessionAttributes
    cmd.extend_from_slice(&0u16.to_be_bytes()); // hmac.size = 0 (empty password)
    cmd.extend_from_slice(&1u32.to_be_bytes()); // TPML_DIGEST_VALUES.count = 1
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // hashAlg = SHA-256
    cmd.extend_from_slice(digest);
    cmd
}

/// Builds a `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, property, count)` command (22 bytes).
pub fn build_get_capability_properties(property: u32, count: u32) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(22);
    push_header(&mut cmd, TPM_ST_NO_SESSIONS, 22, TPM_CC_GET_CAPABILITY);
    cmd.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    cmd.extend_from_slice(&property.to_be_bytes());
    cmd.extend_from_slice(&count.to_be_bytes());
    cmd
}

/// Parses and validates the 10-byte big-endian TPM 2.0 response header.
pub fn parse_response_header(buf: &[u8]) -> Result<TpmResponseHeader, TpmError> {
    if buf.len() < TPM_HEADER_LEN {
        return Err(TpmError::Truncated);
    }
    let tag = read_be_u16(buf, 0)?;
    if tag != TPM_ST_NO_SESSIONS && tag != TPM_ST_SESSIONS {
        return Err(TpmError::MalformedResponse);
    }
    let size = read_be_u32(buf, 2)?;
    let size_usize = usize::try_from(size).map_err(|_| TpmError::InvalidLength)?;
    if size_usize < TPM_HEADER_LEN {
        return Err(TpmError::InvalidLength);
    }
    if size_usize > buf.len() {
        return Err(TpmError::Truncated);
    }
    let response_code = read_be_u32(buf, 6)?;
    Ok(TpmResponseHeader {
        tag,
        size,
        response_code,
    })
}

/// Parses a `TPM2_GetRandom` response and returns the extracted hardware entropy bytes.
pub fn parse_get_random_response(buf: &[u8]) -> Result<Vec<u8>, TpmError> {
    let hdr = parse_response_header(buf)?;
    if hdr.response_code != TPM_RC_SUCCESS {
        return Err(TpmError::ResponseCode(hdr.response_code));
    }
    let body = &buf[TPM_HEADER_LEN..hdr.size as usize];
    let byte_len = usize::from(read_be_u16(body, 0)?);
    let end = 2usize
        .checked_add(byte_len)
        .ok_or(TpmError::InvalidLength)?;
    let bytes = body.get(2..end).ok_or(TpmError::Truncated)?;
    Ok(bytes.to_vec())
}

/// Parses a `TPM2_PCR_Read` response and extracts the first 32-byte SHA-256 PCR digest.
pub fn parse_pcr_read_sha256_response(buf: &[u8]) -> Result<[u8; 32], TpmError> {
    let hdr = parse_response_header(buf)?;
    if hdr.response_code != TPM_RC_SUCCESS {
        return Err(TpmError::ResponseCode(hdr.response_code));
    }
    let body = &buf[TPM_HEADER_LEN..hdr.size as usize];
    let mut pos = 0usize;

    // pcrUpdateCounter (u32)
    let _update_counter = read_be_u32(body, pos)?;
    pos += 4;

    // pcrSelectionOut (TPML_PCR_SELECTION)
    let sel_count = read_be_u32(body, pos)?;
    pos += 4;
    if sel_count > 16 {
        return Err(TpmError::MalformedResponse);
    }
    for _ in 0..sel_count {
        let _hash_alg = read_be_u16(body, pos)?;
        pos += 2;
        let sizeof_select = usize::from(*body.get(pos).ok_or(TpmError::Truncated)?);
        pos += 1;
        pos = pos.checked_add(sizeof_select).ok_or(TpmError::Truncated)?;
        if pos > body.len() {
            return Err(TpmError::Truncated);
        }
    }

    // pcrValues (TPML_DIGEST)
    let digest_count = read_be_u32(body, pos)?;
    pos += 4;
    if digest_count == 0 {
        return Err(TpmError::MalformedResponse);
    }
    let digest_size = usize::from(read_be_u16(body, pos)?);
    pos += 2;
    if digest_size != 32 {
        return Err(TpmError::MalformedResponse);
    }
    let end = pos.checked_add(32).ok_or(TpmError::Truncated)?;
    let slice = body.get(pos..end).ok_or(TpmError::Truncated)?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(slice);
    Ok(digest)
}

/// Extends a 32-byte SHA-256 PCR register with raw `measurement`:
/// `SHA256(current || SHA256(measurement))`.
pub fn pcr_extend_sha256(current: &[u8; 32], measurement: &[u8]) -> [u8; 32] {
    let meas_hash = sha256(measurement);
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(current);
    buf[32..].copy_from_slice(&meas_hash);
    sha256(&buf)
}

/// Derives a 32-byte PCR0-bound `/vault` key via RFC 5869 `HKDF-SHA256` under label
/// `b"rustic-os-tpm2-vault-v1"`, binding `passphrase`, `salt`, `pcr0`, and optional `hw_random`.
pub fn derive_pcr_bound_vault_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    pcr0: &[u8; 32],
    hw_random: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut extract_salt = [0u8; 48];
    extract_salt[..16].copy_from_slice(salt);
    extract_salt[16..].copy_from_slice(pcr0);

    let extra = if hw_random.is_some() { 33 } else { 1 };
    let mut ikm = Vec::with_capacity(4 + passphrase.len() + extra);
    ikm.extend_from_slice(&(passphrase.len() as u32).to_be_bytes());
    ikm.extend_from_slice(passphrase);
    match hw_random {
        Some(rng) => {
            ikm.push(1);
            ikm.extend_from_slice(rng);
        }
        None => ikm.push(0),
    }

    let prk = hkdf_extract(&extract_salt, &ikm);

    let mut info = Vec::with_capacity(TPM_VAULT_HKDF_LABEL.len() + 32);
    info.extend_from_slice(TPM_VAULT_HKDF_LABEL);
    info.extend_from_slice(pcr0);

    let okm = hkdf_expand(&prk, &info, 32).expect("32-byte HKDF-SHA256 output");
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    key
}

fn build_vault_aad(salt: &[u8; 16], pcr0: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(TPM_VAULT_HKDF_LABEL.len() + 16 + 32);
    aad.extend_from_slice(TPM_VAULT_HKDF_LABEL);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(pcr0);
    aad
}

/// Seals `key_material` using `ChaCha20Poly1305` with a key and AAD both bound to `pcr0`.
///
/// Returns `ciphertext || 16-byte Poly1305 tag`.
pub fn seal_vault_blob(
    key_material: &[u8],
    passphrase: &[u8],
    salt: &[u8; 16],
    nonce: &[u8; 12],
    pcr0: &[u8; 32],
) -> Vec<u8> {
    let key = derive_pcr_bound_vault_key(passphrase, salt, pcr0, None);
    let aad = build_vault_aad(salt, pcr0);
    let (mut ct, tag) = ChaCha20Poly1305::encrypt(&key, nonce, &aad, key_material);
    ct.extend_from_slice(&tag);
    ct
}

/// Unseals a `ChaCha20Poly1305` blob produced by [`seal_vault_blob`].
///
/// Any 1-bit mismatch in `pcr0`, `passphrase`, `salt`, `nonce`, ciphertext, or tag
/// fails constant-time Poly1305 authentication with [`TpmError::AuthFailed`].
pub fn unseal_vault_blob(
    sealed: &[u8],
    passphrase: &[u8],
    salt: &[u8; 16],
    nonce: &[u8; 12],
    pcr0: &[u8; 32],
) -> Result<Vec<u8>, TpmError> {
    if sealed.len() < AEAD_TAG_LEN {
        return Err(TpmError::Truncated);
    }
    let (ct, tag_slice) = sealed.split_at(sealed.len() - AEAD_TAG_LEN);
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(tag_slice);
    let key = derive_pcr_bound_vault_key(passphrase, salt, pcr0, None);
    let aad = build_vault_aad(salt, pcr0);
    ChaCha20Poly1305::decrypt(&key, nonce, &aad, ct, &tag).map_err(|_| TpmError::AuthFailed)
}

/// Abstract TPM 2.0 command/response byte transport (implemented by Ring-0 CRB/TIS MMIO
/// or deterministic mocks in unit tests).
pub trait TpmTransport {
    fn submit(&mut self, cmd: &[u8], resp: &mut [u8]) -> Result<usize, TpmError>;
}

/// High-level TPM 2.0 client over any [`TpmTransport`].
pub struct Tpm2Client<T: TpmTransport> {
    transport: T,
}

impl<T: TpmTransport> Tpm2Client<T> {
    /// Creates a new TPM 2.0 client wrapping `transport`.
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Returns a shared reference to the underlying transport.
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns a mutable reference to the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consumes the client and returns the inner transport.
    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Executes `TPM2_Startup(TPM_SU_CLEAR)`, treating both `TPM_RC_SUCCESS` and
    /// `TPM_RC_INITIALIZE` (already initialized by firmware) as success.
    pub fn startup_clear(&mut self) -> Result<(), TpmError> {
        let cmd = build_startup_clear();
        let mut resp = [0u8; CLIENT_RESP_BUF_LEN];
        let n = self.transport.submit(&cmd, &mut resp)?;
        let hdr = parse_response_header(&resp[..n])?;
        if hdr.response_code == TPM_RC_SUCCESS || hdr.response_code == TPM_RC_INITIALIZE {
            Ok(())
        } else {
            Err(TpmError::ResponseCode(hdr.response_code))
        }
    }

    /// Executes `TPM2_SelfTest(full)`.
    pub fn self_test(&mut self, full: bool) -> Result<(), TpmError> {
        let cmd = build_self_test(full);
        let mut resp = [0u8; CLIENT_RESP_BUF_LEN];
        let n = self.transport.submit(&cmd, &mut resp)?;
        let hdr = parse_response_header(&resp[..n])?;
        if hdr.response_code == TPM_RC_SUCCESS {
            Ok(())
        } else {
            Err(TpmError::ResponseCode(hdr.response_code))
        }
    }

    /// Executes `TPM2_GetRandom(num_bytes)` and returns the entropy bytes.
    pub fn get_random(&mut self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        let cmd = build_get_random(num_bytes);
        let mut resp = [0u8; CLIENT_RESP_BUF_LEN];
        let n = self.transport.submit(&cmd, &mut resp)?;
        parse_get_random_response(&resp[..n])
    }

    /// Executes `TPM2_PCR_Extend` for `pcr_index` (`0..24`) with a 32-byte SHA-256 `digest`.
    pub fn pcr_extend_sha256(&mut self, pcr_index: u8, digest: &[u8; 32]) -> Result<(), TpmError> {
        if pcr_index >= TPM_PCR_COUNT {
            return Err(TpmError::InvalidPcr);
        }
        let cmd = build_pcr_extend_sha256(pcr_index, digest);
        let mut resp = [0u8; CLIENT_RESP_BUF_LEN];
        let n = self.transport.submit(&cmd, &mut resp)?;
        let hdr = parse_response_header(&resp[..n])?;
        if hdr.response_code == TPM_RC_SUCCESS {
            Ok(())
        } else {
            Err(TpmError::ResponseCode(hdr.response_code))
        }
    }

    /// Executes `TPM2_PCR_Read` for `pcr_index` (`0..24`) in the SHA-256 bank.
    pub fn pcr_read_sha256(&mut self, pcr_index: u8) -> Result<[u8; 32], TpmError> {
        if pcr_index >= TPM_PCR_COUNT {
            return Err(TpmError::InvalidPcr);
        }
        let cmd = build_pcr_read_sha256(pcr_index);
        let mut resp = [0u8; CLIENT_RESP_BUF_LEN];
        let n = self.transport.submit(&cmd, &mut resp)?;
        parse_pcr_read_sha256_response(&resp[..n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct MockTpm2 {
        started: bool,
        self_tested: bool,
        pcrs: [[u8; 32]; 24],
        update_counter: u32,
        rng_counter: u64,
        force_rc: Option<u32>,
    }

    impl MockTpm2 {
        fn new() -> Self {
            Self {
                started: false,
                self_tested: false,
                pcrs: [[0u8; 32]; 24],
                update_counter: 0,
                rng_counter: 1,
                force_rc: None,
            }
        }

        fn write_resp(out: &mut [u8], tag: u16, rc: u32, body: &[u8]) -> Result<usize, TpmError> {
            let total = TPM_HEADER_LEN + body.len();
            if out.len() < total {
                return Err(TpmError::BufferTooSmall);
            }
            out[0..2].copy_from_slice(&tag.to_be_bytes());
            out[2..6].copy_from_slice(&(total as u32).to_be_bytes());
            out[6..10].copy_from_slice(&rc.to_be_bytes());
            out[10..total].copy_from_slice(body);
            Ok(total)
        }
    }

    impl TpmTransport for MockTpm2 {
        fn submit(&mut self, cmd: &[u8], resp: &mut [u8]) -> Result<usize, TpmError> {
            if cmd.len() < TPM_HEADER_LEN {
                return Err(TpmError::Truncated);
            }
            let tag = read_be_u16(cmd, 0)?;
            let size = read_be_u32(cmd, 2)? as usize;
            let cc = read_be_u32(cmd, 6)?;
            if size != cmd.len() {
                return Err(TpmError::InvalidLength);
            }
            if let Some(rc) = self.force_rc.take() {
                return Self::write_resp(resp, TPM_ST_NO_SESSIONS, rc, &[]);
            }

            match cc {
                TPM_CC_STARTUP => {
                    if tag != TPM_ST_NO_SESSIONS || cmd.len() != 12 {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, 0x0000_01D5, &[]);
                    }
                    let su = read_be_u16(cmd, 10)?;
                    if su != TPM_SU_CLEAR {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, 0x0000_0184, &[]);
                    }
                    if self.started {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_INITIALIZE, &[]);
                    }
                    self.started = true;
                    Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &[])
                }
                TPM_CC_SELF_TEST => {
                    if !self.started {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_INITIALIZE, &[]);
                    }
                    self.self_tested = true;
                    Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &[])
                }
                TPM_CC_GET_RANDOM => {
                    if !self.started {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_INITIALIZE, &[]);
                    }
                    let req_len = usize::from(read_be_u16(cmd, 10)?).min(64);
                    let mut body = Vec::with_capacity(2 + req_len);
                    body.extend_from_slice(&(req_len as u16).to_be_bytes());
                    while body.len() < 2 + req_len {
                        let block = sha256(&self.rng_counter.to_le_bytes());
                        self.rng_counter += 1;
                        let need = (2 + req_len) - body.len();
                        body.extend_from_slice(&block[..need.min(32)]);
                    }
                    Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body)
                }
                TPM_CC_PCR_EXTEND => {
                    if !self.started || tag != TPM_ST_SESSIONS || cmd.len() != 65 {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, 0x0000_0195, &[]);
                    }
                    let pcr_idx = read_be_u32(cmd, 10)? as usize;
                    let auth_size = read_be_u32(cmd, 14)?;
                    let session_handle = read_be_u32(cmd, 18)?;
                    let digest_count = read_be_u32(cmd, 27)?;
                    let hash_alg = read_be_u16(cmd, 31)?;
                    if pcr_idx >= 24
                        || auth_size != 9
                        || session_handle != TPM_RS_PW
                        || digest_count != 1
                        || hash_alg != TPM_ALG_SHA256
                    {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, 0x0000_0184, &[]);
                    }
                    let mut buf = [0u8; 64];
                    buf[..32].copy_from_slice(&self.pcrs[pcr_idx]);
                    buf[32..].copy_from_slice(&cmd[33..65]);
                    self.pcrs[pcr_idx] = sha256(&buf);
                    self.update_counter += 1;
                    // TPM_ST_SESSIONS response carries 4-byte parameterSize + 5-byte empty auth ack.
                    let ack = [0, 0, 0, 0, 0, 0, 0, 0, 0];
                    Self::write_resp(resp, TPM_ST_SESSIONS, TPM_RC_SUCCESS, &ack)
                }
                TPM_CC_PCR_READ => {
                    if !self.started || cmd.len() != 20 {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_INITIALIZE, &[]);
                    }
                    let sel = &cmd[17..20];
                    let mut chosen = None;
                    for idx in 0..24usize {
                        if (sel[idx / 8] & (1u8 << (idx % 8))) != 0 {
                            chosen = Some(idx);
                            break;
                        }
                    }
                    let Some(idx) = chosen else {
                        return Self::write_resp(resp, TPM_ST_NO_SESSIONS, 0x0000_0184, &[]);
                    };
                    let mut body = Vec::with_capacity(52);
                    body.extend_from_slice(&self.update_counter.to_be_bytes());
                    body.extend_from_slice(&1u32.to_be_bytes());
                    body.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                    body.push(3);
                    body.extend_from_slice(sel);
                    body.extend_from_slice(&1u32.to_be_bytes());
                    body.extend_from_slice(&32u16.to_be_bytes());
                    body.extend_from_slice(&self.pcrs[idx]);
                    Self::write_resp(resp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body)
                }
                _ => Self::write_resp(resp, TPM_ST_NO_SESSIONS, 0x0000_0143, &[]),
            }
        }
    }

    #[test]
    fn full_tpm2_lifecycle_and_pcr0_vault_sealing() {
        let mut client = Tpm2Client::new(MockTpm2::new());

        // Startup -> repeated Startup (TPM_RC_INITIALIZE accepted) -> SelfTest.
        client.startup_clear().unwrap();
        client.startup_clear().unwrap();
        client.self_test(true).unwrap();
        assert!(client.transport().started);
        assert!(client.transport().self_tested);

        // Extend PCR0 with a boot measurement digest and verify Read matches software formula.
        let boot_measurement = b"rustic-os-kernel-v3-image-digest";
        let boot_hash = sha256(boot_measurement);
        client.pcr_extend_sha256(0, &boot_hash).unwrap();
        let pcr0 = client.pcr_read_sha256(0).unwrap();
        assert_eq!(pcr0, pcr_extend_sha256(&[0u8; 32], boot_measurement));

        // Hardware RNG returns 32 bytes of non-zero entropy.
        let rnd = client.get_random(32).unwrap();
        assert_eq!(rnd.len(), 32);
        assert_ne!(rnd, vec![0u8; 32]);

        // Seal & unseal `/vault` key material bound to PCR0.
        let secret_key = b"vault-master-key-material-32byte";
        let passphrase = b"correct-horse-battery-staple";
        let salt = [0xA5u8; 16];
        let nonce = [0x3Cu8; 12];

        let sealed = seal_vault_blob(secret_key, passphrase, &salt, &nonce, &pcr0);
        assert_eq!(sealed.len(), secret_key.len() + AEAD_TAG_LEN);
        let unsealed = unseal_vault_blob(&sealed, passphrase, &salt, &nonce, &pcr0).unwrap();
        assert_eq!(unsealed, secret_key);

        // Flipping any single bit in PCR0 must fail authentication cleanly.
        let mut tampered_pcr0 = pcr0;
        tampered_pcr0[31] ^= 0x01;
        assert_eq!(
            unseal_vault_blob(&sealed, passphrase, &salt, &nonce, &tampered_pcr0),
            Err(TpmError::AuthFailed)
        );

        // Wrong passphrase or tampered ciphertext/tag must also fail authentication.
        assert_eq!(
            unseal_vault_blob(&sealed, b"wrong-passphrase", &salt, &nonce, &pcr0),
            Err(TpmError::AuthFailed)
        );
        let mut bad_blob = sealed.clone();
        bad_blob[0] ^= 0x80;
        assert_eq!(
            unseal_vault_blob(&bad_blob, passphrase, &salt, &nonce, &pcr0),
            Err(TpmError::AuthFailed)
        );
        assert_eq!(
            unseal_vault_blob(&sealed[..8], passphrase, &salt, &nonce, &pcr0),
            Err(TpmError::Truncated)
        );
    }

    #[test]
    fn rejects_bad_response_codes_malformed_frames_and_invalid_pcr() {
        let mut client = Tpm2Client::new(MockTpm2::new());

        // Calling SelfTest before Startup returns TPM_RC_INITIALIZE.
        assert_eq!(
            client.self_test(true),
            Err(TpmError::ResponseCode(TPM_RC_INITIALIZE))
        );
        client.startup_clear().unwrap();

        // Forced TPM failure code propagates verbatim.
        client.transport_mut().force_rc = Some(0x0000_0101);
        assert_eq!(
            client.get_random(16),
            Err(TpmError::ResponseCode(0x0000_0101))
        );
        client.transport_mut().force_rc = Some(0x0000_0102);
        assert_eq!(
            client.pcr_read_sha256(0),
            Err(TpmError::ResponseCode(0x0000_0102))
        );

        // Out-of-range PCR index rejected before transport call.
        assert_eq!(client.pcr_read_sha256(24), Err(TpmError::InvalidPcr));
        assert_eq!(
            client.pcr_extend_sha256(24, &[0u8; 32]),
            Err(TpmError::InvalidPcr)
        );

        // Parser framing edge cases.
        assert_eq!(
            parse_response_header(&[0x80, 0x01]),
            Err(TpmError::Truncated)
        );
        assert_eq!(
            parse_response_header(&[0x12, 0x34, 0, 0, 0, 10, 0, 0, 0, 0]),
            Err(TpmError::MalformedResponse)
        );
        assert_eq!(
            parse_response_header(&[0x80, 0x01, 0, 0, 0, 4, 0, 0, 0, 0]),
            Err(TpmError::InvalidLength)
        );
        assert_eq!(
            parse_response_header(&[0x80, 0x01, 0, 0, 0, 20, 0, 0, 0, 0]),
            Err(TpmError::Truncated)
        );
    }

    #[test]
    fn command_builders_and_key_derivation_bindings() {
        let cap = build_get_capability_properties(0x0000_0100, 1);
        assert_eq!(cap.len(), 22);
        assert_eq!(&cap[0..2], &TPM_ST_NO_SESSIONS.to_be_bytes());
        assert_eq!(&cap[6..10], &TPM_CC_GET_CAPABILITY.to_be_bytes());
        assert_eq!(&cap[10..14], &TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        assert_eq!(&cap[14..18], &0x0000_0100u32.to_be_bytes());
        assert_eq!(&cap[18..22], &1u32.to_be_bytes());

        let ext = build_pcr_extend_sha256(7, &[0x5Au8; 32]);
        assert_eq!(ext.len(), 65);
        assert_eq!(&ext[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(&ext[10..14], &7u32.to_be_bytes());
        assert_eq!(&ext[14..18], &9u32.to_be_bytes());
        assert_eq!(&ext[18..22], &TPM_RS_PW.to_be_bytes());
        assert_eq!(&ext[31..33], &TPM_ALG_SHA256.to_be_bytes());

        let salt = [0x11u8; 16];
        let pcr0 = [0x22u8; 32];
        let hw_rng = [0x33u8; 32];
        let k1 = derive_pcr_bound_vault_key(b"pass", &salt, &pcr0, None);
        let k2 = derive_pcr_bound_vault_key(b"pass", &salt, &pcr0, Some(&hw_rng));
        let k3 = derive_pcr_bound_vault_key(b"pass", &salt, &[0x23u8; 32], None);
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
    }
}
