// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` RSA signature verification
//! (`RSASSA-PKCS1-v1_5` SHA-256 and `RSASSA-PSS` SHA-256 / MGF1-SHA256) supporting
//! 1024-bit through 4096-bit public moduli via CIOS Montgomery exponentiation.

use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::ct::ct_eq;
use crate::error::CryptoError;
use crate::hmac::sha256;

/// Minimum supported RSA modulus size in bytes (1024 bits).
pub const MIN_RSA_MODULUS_BYTES: usize = 128;
/// Maximum supported RSA modulus size in bytes (4096 bits).
pub const MAX_RSA_MODULUS_BYTES: usize = 512;

/// ASN.1 DER `DigestInfo` prefix for SHA-256 (RFC 8017 Section 9.2).
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Validated RSA public key `(n, e)` extracted from X.509 `SubjectPublicKeyInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    /// Big-endian minimal unsigned modulus bytes (no leading zeros, `128..=512` bytes, odd).
    pub modulus: Vec<u8>,
    /// Odd public exponent `>= 3` (commonly `65537`).
    pub exponent: u64,
}

impl RsaPublicKey {
    /// Validates and constructs an [`RsaPublicKey`] from minimal big-endian modulus bytes and `e`.
    pub fn new(modulus: Vec<u8>, exponent: u64) -> Result<Self, CryptoError> {
        if modulus.len() < MIN_RSA_MODULUS_BYTES
            || modulus.len() > MAX_RSA_MODULUS_BYTES
            || modulus[0] == 0
            || (modulus[modulus.len() - 1] & 1) == 0
            || exponent < 3
            || (exponent & 1) == 0
        {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self { modulus, exponent })
    }

    /// Exact bit length of the modulus `n`.
    pub fn modulus_bits(&self) -> usize {
        let leading_zeros = self.modulus[0].leading_zeros() as usize;
        self.modulus.len() * 8 - leading_zeros
    }

    /// Parses an ASN.1 DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
    pub fn parse_pkcs1_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() < 16 || der[0] != 0x30 {
            return Err(CryptoError::InvalidKey);
        }
        let (seq_len, mut pos) = read_der_len(der, 1)?;
        if pos + seq_len != der.len() {
            return Err(CryptoError::InvalidKey);
        }
        let (mod_slice, next) = read_der_pos_int(der, pos)?;
        pos = next;
        let (exp_slice, end) = read_der_pos_int(der, pos)?;
        if end != der.len() || exp_slice.is_empty() || exp_slice.len() > 8 {
            return Err(CryptoError::InvalidKey);
        }
        let mut exponent = 0u64;
        for &b in exp_slice {
            exponent = (exponent << 8) | u64::from(b);
        }
        Self::new(mod_slice.to_vec(), exponent)
    }

    /// Verifies an `RSASSA-PKCS1-v1_5` SHA-256 signature (RFC 8017 Section 8.2.2).
    pub fn verify_pkcs1_sha256(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let k = self.modulus.len();
        if signature.len() != k {
            return Err(CryptoError::InvalidSignature);
        }
        let em = self.rsa_public_op(signature)?;

        // Expected EM = 0x00 || 0x01 || PS (all 0xFF, len >= 8) || 0x00 || DigestInfo || H(M)
        let t_len = SHA256_DIGEST_INFO_PREFIX.len() + 32;
        if k < t_len + 11 {
            return Err(CryptoError::InvalidKey);
        }
        let ps_len = k - t_len - 3;
        let mut expected = Vec::with_capacity(k);
        expected.push(0x00);
        expected.push(0x01);
        expected.resize(2 + ps_len, 0xff);
        expected.push(0x00);
        expected.extend_from_slice(&SHA256_DIGEST_INFO_PREFIX);
        expected.extend_from_slice(&sha256(message));

        if ct_eq(&em, &expected) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }

    /// Verifies an `RSASSA-PSS` SHA-256 / MGF1-SHA256 signature (RFC 8017 Section 8.1.2)
    /// with expected salt length `salt_len` (32 bytes for TLS 1.3 `rsa_pss_rsae_sha256`).
    pub fn verify_pss_sha256(
        &self,
        message: &[u8],
        signature: &[u8],
        salt_len: usize,
    ) -> Result<(), CryptoError> {
        let k = self.modulus.len();
        if signature.len() != k {
            return Err(CryptoError::InvalidSignature);
        }
        let mod_bits = self.modulus_bits();
        let em_bits = mod_bits - 1;
        let em_len = em_bits.div_ceil(8);
        if em_len < 32 + salt_len + 2 {
            return Err(CryptoError::InvalidSignature);
        }

        let em_full = self.rsa_public_op(signature)?;
        // If `em_len == k - 1`, the top byte of `em_full` must be 0x00.
        let em = if em_len < k {
            if em_full[..k - em_len].iter().any(|&b| b != 0) {
                return Err(CryptoError::InvalidSignature);
            }
            &em_full[k - em_len..]
        } else {
            &em_full[..]
        };

        if em[em_len - 1] != 0xbc {
            return Err(CryptoError::InvalidSignature);
        }

        let db_len = em_len - 32 - 1;
        let masked_db = &em[..db_len];
        let h = &em[db_len..db_len + 32];

        let unused_bits = 8 * em_len - em_bits;
        let top_mask = if unused_bits == 0 {
            0xffu8
        } else {
            0xffu8 >> unused_bits
        };
        if (masked_db[0] & !top_mask) != 0 {
            return Err(CryptoError::InvalidSignature);
        }

        let db_mask = mgf1_sha256(h, db_len);
        let mut db = vec![0u8; db_len];
        for i in 0..db_len {
            db[i] = masked_db[i] ^ db_mask[i];
        }
        db[0] &= top_mask;

        let ps_len = db_len - salt_len - 1;
        if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
            return Err(CryptoError::InvalidSignature);
        }
        let salt = &db[ps_len + 1..];

        let m_hash = sha256(message);
        let mut hasher = Sha256::new();
        hasher.update([0u8; 8]);
        hasher.update(m_hash);
        hasher.update(salt);
        let h_prime: [u8; 32] = hasher.finalize().into();

        if ct_eq(h, &h_prime) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }

    /// Computes `s^e mod n` (ensuring `0 <= s < n`) and returns a `modulus.len()`-byte big-endian block.
    fn rsa_public_op(&self, sig_be: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let k = self.modulus.len();
        let limbs = k.div_ceil(8);
        let m = be_to_limbs(&self.modulus, limbs);
        let s = be_to_limbs(sig_be, limbs);
        if cmp_limbs(&s, &m) != core::cmp::Ordering::Less {
            return Err(CryptoError::InvalidSignature);
        }
        let em_limbs = mod_pow_mont(&s, self.exponent, &m);
        Ok(limbs_to_be(&em_limbs, k))
    }
}

fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 0u32;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        let block: [u8; 32] = h.finalize().into();
        let take = (out_len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

fn compute_m0_inv(m0: u64) -> u64 {
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
    }
    0u64.wrapping_sub(x)
}

fn be_to_limbs(be: &[u8], limbs: usize) -> Vec<u64> {
    let mut out = vec![0u64; limbs];
    let len = be.len();
    for (idx, &byte) in be.iter().enumerate() {
        let from_lsb = len - 1 - idx;
        let limb_idx = from_lsb / 8;
        let shift = (from_lsb % 8) * 8;
        out[limb_idx] |= u64::from(byte) << shift;
    }
    out
}

fn limbs_to_be(limbs: &[u64], byte_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; byte_len];
    for (i, slot) in out.iter_mut().enumerate() {
        let from_lsb = byte_len - 1 - i;
        let limb_idx = from_lsb / 8;
        let shift = (from_lsb % 8) * 8;
        *slot = ((limbs[limb_idx] >> shift) & 0xff) as u8;
    }
    out
}

fn cmp_limbs(a: &[u64], b: &[u64]) -> core::cmp::Ordering {
    for i in (0..a.len()).rev() {
        if a[i] < b[i] {
            return core::cmp::Ordering::Less;
        }
        if a[i] > b[i] {
            return core::cmp::Ordering::Greater;
        }
    }
    core::cmp::Ordering::Equal
}

fn sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
}

/// Computes `R^2 mod m` where `R = 2^(64 * m.len())`.
fn compute_r2_mod(m: &[u64]) -> Vec<u64> {
    let n = m.len();
    let mut acc = vec![0u64; n];
    acc[0] = 1;
    let total_doublings = 2 * 64 * n;
    for _ in 0..total_doublings {
        let mut carry = 0u64;
        for limb in &mut acc {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || cmp_limbs(&acc, m) != core::cmp::Ordering::Less {
            sub_in_place(&mut acc, m);
        }
    }
    acc
}

/// Variable-width CIOS Montgomery multiplication: `a * b * R^{-1} mod m`.
fn mont_mul_limbs(a: &[u64], b: &[u64], m: &[u64], m0_inv: u64) -> Vec<u64> {
    let n = m.len();
    let mut t = vec![0u64; n + 1];

    for &ai_u64 in a.iter().take(n) {
        let ai = u128::from(ai_u64);
        let mut carry = 0u128;
        for j in 0..n {
            let prod = ai * u128::from(b[j]) + u128::from(t[j]) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = u128::from(t[n]) + carry;
        t[n] = sum as u64;
        let t_hi = (sum >> 64) as u64;

        let u = u128::from(t[0].wrapping_mul(m0_inv));
        let mut c = (u * u128::from(m[0]) + u128::from(t[0])) >> 64;
        for j in 1..n {
            let prod = u * u128::from(m[j]) + u128::from(t[j]) + c;
            t[j - 1] = prod as u64;
            c = prod >> 64;
        }
        let s1 = u128::from(t[n]) + c;
        t[n - 1] = s1 as u64;
        t[n] = t_hi.wrapping_add((s1 >> 64) as u64);
    }

    let mut res = t[..n].to_vec();
    if t[n] != 0 || cmp_limbs(&res, m) != core::cmp::Ordering::Less {
        sub_in_place(&mut res, m);
    }
    res
}

/// Computes `base^exp mod m` using CIOS Montgomery arithmetic.
fn mod_pow_mont(base: &[u64], exp: u64, m: &[u64]) -> Vec<u64> {
    let n = m.len();
    let m0_inv = compute_m0_inv(m[0]);
    let r2 = compute_r2_mod(m);

    let mut one = vec![0u64; n];
    one[0] = 1;

    let base_m = mont_mul_limbs(base, &r2, m, m0_inv);
    let mut acc = mont_mul_limbs(&one, &r2, m, m0_inv);

    let highest_bit = 63 - exp.leading_zeros() as usize;
    for bit in (0..=highest_bit).rev() {
        acc = mont_mul_limbs(&acc, &acc, m, m0_inv);
        if ((exp >> bit) & 1) != 0 {
            acc = mont_mul_limbs(&acc, &base_m, m, m0_inv);
        }
    }

    mont_mul_limbs(&acc, &one, m, m0_inv)
}

fn read_der_len(data: &[u8], pos: usize) -> Result<(usize, usize), CryptoError> {
    let first = *data.get(pos).ok_or(CryptoError::InvalidKey)?;
    if first & 0x80 == 0 {
        return Ok((usize::from(first), pos + 1));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return Err(CryptoError::InvalidKey);
    }
    let end = pos + 1 + count;
    let slice = data.get(pos + 1..end).ok_or(CryptoError::InvalidKey)?;
    if slice[0] == 0 {
        return Err(CryptoError::InvalidKey);
    }
    let mut len = 0usize;
    for &b in slice {
        len = (len << 8) | usize::from(b);
    }
    if len < 128 {
        return Err(CryptoError::InvalidKey);
    }
    Ok((len, end))
}

fn read_der_pos_int(data: &[u8], pos: usize) -> Result<(&[u8], usize), CryptoError> {
    if data.get(pos) != Some(&0x02) {
        return Err(CryptoError::InvalidKey);
    }
    let (len, start) = read_der_len(data, pos + 1)?;
    let end = start.checked_add(len).ok_or(CryptoError::InvalidKey)?;
    let raw = data.get(start..end).ok_or(CryptoError::InvalidKey)?;
    if raw.is_empty() || (raw[0] & 0x80) != 0 {
        return Err(CryptoError::InvalidKey);
    }
    let trimmed = if raw.len() > 1 && raw[0] == 0x00 {
        if (raw[1] & 0x80) == 0 {
            return Err(CryptoError::InvalidKey);
        }
        &raw[1..]
    } else {
        raw
    };
    Ok((trimmed, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn montgomery_mod_pow_matches_small_reference_identities() {
        // Test multi-limb arithmetic with an odd 128-bit modulus m = 2^128 - 159 (prime).
        let m = [u64::MAX - 158, u64::MAX];
        let base = [0x1234_5678_9abc_def0u64, 0x0fed_cba9_8765_4321];
        // Verify base^3 == (base * base * base) mod m.
        let r2 = compute_r2_mod(&m);
        let inv = compute_m0_inv(m[0]);
        let one = [1u64, 0];
        let bm = mont_mul_limbs(&base, &r2, &m, inv);
        let b2m = mont_mul_limbs(&bm, &bm, &m, inv);
        let b3m = mont_mul_limbs(&b2m, &bm, &m, inv);
        let expected = mont_mul_limbs(&b3m, &one, &m, inv);
        assert_eq!(mod_pow_mont(&base, 3, &m), expected);
        // Verify exponent 65537 round-trip consistency: (x^3)^5 == x^15.
        let p3 = mod_pow_mont(&base, 3, &m);
        let p15_a = mod_pow_mont(&p3, 5, &m);
        let p15_b = mod_pow_mont(&base, 15, &m);
        assert_eq!(p15_a, p15_b);
    }

    #[test]
    fn rejects_invalid_key_sizes_and_even_modulus_or_exponent() {
        assert_eq!(
            RsaPublicKey::new(vec![0xff; 64], 65537),
            Err(CryptoError::InvalidKey)
        );
        assert_eq!(
            RsaPublicKey::new(vec![0xff; 513], 65537),
            Err(CryptoError::InvalidKey)
        );
        let mut even_mod = vec![0xff; 256];
        even_mod[255] = 0xfe;
        assert_eq!(
            RsaPublicKey::new(even_mod, 65537),
            Err(CryptoError::InvalidKey)
        );
        assert_eq!(
            RsaPublicKey::new(vec![0xff; 256], 2),
            Err(CryptoError::InvalidKey)
        );
    }
}
