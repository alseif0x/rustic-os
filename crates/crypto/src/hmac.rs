// SPDX-License-Identifier: Apache-2.0
//! RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, and RFC 8446 TLS 1.3 key derivation.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::error::CryptoError;

/// SHA-256 digest length in bytes.
pub const SHA256_LEN: usize = 32;

const HMAC_BLOCK_LEN: usize = 64;
const MAX_HKDF_OUT_LEN: usize = 255 * SHA256_LEN;
const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";

/// Computes the one-shot SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    Sha256::digest(data).into()
}

/// Computes RFC 2104 `HMAC-SHA256(key, data)`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_LEN] {
    hmac_sha256_parts(key, &[data])
}

/// Computes RFC 5869 `HKDF-Extract(salt, ikm)` with SHA-256.
///
/// An empty `salt` defaults to `SHA256_LEN` zero bytes per RFC 5869 Section 2.2.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; SHA256_LEN] {
    let zero_salt = [0u8; SHA256_LEN];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    hmac_sha256(effective_salt, ikm)
}

/// Computes RFC 5869 `HKDF-Expand(prk, info, out_len)` with SHA-256.
pub fn hkdf_expand(
    prk: &[u8; SHA256_LEN],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    if out_len > MAX_HKDF_OUT_LEN {
        return Err(CryptoError::BufferTooSmall);
    }
    if out_len == 0 {
        return Ok(Vec::new());
    }

    let blocks = out_len.div_ceil(SHA256_LEN);
    let mut okm = Vec::with_capacity(out_len);
    let mut prev = [0u8; SHA256_LEN];

    for counter in 1..=blocks {
        let ctr = [counter as u8];
        let t = if counter == 1 {
            hmac_sha256_parts(prk, &[info, &ctr])
        } else {
            hmac_sha256_parts(prk, &[&prev, info, &ctr])
        };
        let remaining = out_len - okm.len();
        let take = remaining.min(SHA256_LEN);
        okm.extend_from_slice(&t[..take]);
        prev = t;
    }

    Ok(okm)
}

/// Computes RFC 8446 Section 7.1 `HKDF-Expand-Label(secret, label, context, out_len)`.
///
/// The `"tls13 "` prefix is added automatically to `label`.
pub fn hkdf_expand_label(
    secret: &[u8; SHA256_LEN],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let full_label_len = TLS13_LABEL_PREFIX
        .len()
        .checked_add(label.len())
        .ok_or(CryptoError::BufferTooSmall)?;
    if out_len > MAX_HKDF_OUT_LEN || full_label_len > 255 || context.len() > 255 {
        return Err(CryptoError::BufferTooSmall);
    }

    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(TLS13_LABEL_PREFIX);
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    hkdf_expand(secret, &hkdf_label, out_len)
}

/// Computes RFC 8446 Section 7.1 `Derive-Secret` from a precomputed SHA-256
/// `transcript_hash`.
pub fn derive_secret(
    secret: &[u8; SHA256_LEN],
    label: &[u8],
    transcript_hash: &[u8; SHA256_LEN],
) -> Result<[u8; SHA256_LEN], CryptoError> {
    let expanded = hkdf_expand_label(secret, label, transcript_hash, SHA256_LEN)?;
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(&expanded);
    Ok(out)
}

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_LEN] {
    let mut key_block = [0u8; HMAC_BLOCK_LEN];
    if key.len() > HMAC_BLOCK_LEN {
        let hashed = sha256(key);
        key_block[..SHA256_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_BLOCK_LEN];
    let mut opad = [0x5cu8; HMAC_BLOCK_LEN];
    for ((ip, op), &kb) in ipad.iter_mut().zip(&mut opad).zip(&key_block) {
        *ip ^= kb;
        *op ^= kb;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest: [u8; SHA256_LEN] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}
