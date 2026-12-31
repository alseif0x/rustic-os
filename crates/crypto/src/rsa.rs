// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` RSA signature verification
//! (`RSASSA-PKCS1-v1_5` and `RSASSA-PSS` with SHA-256 / SHA-384 / SHA-512)
//! supporting 1024-bit through 4096-bit public moduli via CIOS Montgomery
//! exponentiation.

use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::ct::ct_eq;
use crate::error::CryptoError;

/// Minimum supported RSA modulus size in bytes (1024 bits).
pub const MIN_RSA_MODULUS_BYTES: usize = 128;
/// Maximum supported RSA modulus size in bytes (4096 bits).
pub const MAX_RSA_MODULUS_BYTES: usize = 512;

/// ASN.1 DER `DigestInfo` prefix for SHA-256 (RFC 8017 Section 9.2).
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// ASN.1 DER `DigestInfo` prefix for SHA-384 (RFC 8017 Section 9.2).
const SHA384_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];

/// ASN.1 DER `DigestInfo` prefix for SHA-512 (RFC 8017 Section 9.2).
const SHA512_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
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
        let digest: [u8; 32] = Sha256::digest(message).into();
        self.verify_pkcs1_with_digest(&SHA256_DIGEST_INFO_PREFIX, &digest, signature)
    }

    /// Verifies an `RSASSA-PKCS1-v1_5` SHA-384 signature (RFC 8017 Section 8.2.2).
    pub fn verify_pkcs1_sha384(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let digest: [u8; 48] = Sha384::digest(message).into();
        self.verify_pkcs1_with_digest(&SHA384_DIGEST_INFO_PREFIX, &digest, signature)
    }

    /// Verifies an `RSASSA-PKCS1-v1_5` SHA-512 signature (RFC 8017 Section 8.2.2).
    pub fn verify_pkcs1_sha512(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let digest: [u8; 64] = Sha512::digest(message).into();
        self.verify_pkcs1_with_digest(&SHA512_DIGEST_INFO_PREFIX, &digest, signature)
    }

    fn verify_pkcs1_with_digest(
        &self,
        digest_info_prefix: &[u8],
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let k = self.modulus.len();
        if signature.len() != k {
            return Err(CryptoError::InvalidSignature);
        }
        let em = self.rsa_public_op(signature)?;

        // Expected EM = 0x00 || 0x01 || PS (all 0xFF, len >= 8) || 0x00 || DigestInfo || H(M)
        let t_len = digest_info_prefix.len() + digest.len();
        if k < t_len + 11 {
            return Err(CryptoError::InvalidKey);
        }
        let ps_len = k - t_len - 3;
        let mut expected = Vec::with_capacity(k);
        expected.push(0x00);
        expected.push(0x01);
        expected.resize(2 + ps_len, 0xff);
        expected.push(0x00);
        expected.extend_from_slice(digest_info_prefix);
        expected.extend_from_slice(digest);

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
        self.verify_pss::<Sha256>(message, signature, salt_len)
    }

    /// Verifies an `RSASSA-PSS` SHA-384 / MGF1-SHA384 signature (RFC 8017 Section 8.1.2)
    /// with expected salt length `salt_len` (48 bytes for TLS 1.3 `rsa_pss_rsae_sha384`).
    pub fn verify_pss_sha384(
        &self,
        message: &[u8],
        signature: &[u8],
        salt_len: usize,
    ) -> Result<(), CryptoError> {
        self.verify_pss::<Sha384>(message, signature, salt_len)
    }

    /// Verifies an `RSASSA-PSS` SHA-512 / MGF1-SHA512 signature (RFC 8017 Section 8.1.2)
    /// with expected salt length `salt_len` (64 bytes for TLS 1.3 `rsa_pss_rsae_sha512`).
    pub fn verify_pss_sha512(
        &self,
        message: &[u8],
        signature: &[u8],
        salt_len: usize,
    ) -> Result<(), CryptoError> {
        self.verify_pss::<Sha512>(message, signature, salt_len)
    }

    fn verify_pss<D: Digest>(
        &self,
        message: &[u8],
        signature: &[u8],
        salt_len: usize,
    ) -> Result<(), CryptoError> {
        let h_len = <D as Digest>::output_size();
        let k = self.modulus.len();
        if signature.len() != k {
            return Err(CryptoError::InvalidSignature);
        }
        let mod_bits = self.modulus_bits();
        let em_bits = mod_bits - 1;
        let em_len = em_bits.div_ceil(8);
        let min_em_len = h_len
            .checked_add(salt_len)
            .and_then(|v| v.checked_add(2))
            .ok_or(CryptoError::InvalidSignature)?;
        if em_len < min_em_len {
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

        let db_len = em_len - h_len - 1;
        let masked_db = &em[..db_len];
        let h = &em[db_len..db_len + h_len];

        let unused_bits = 8 * em_len - em_bits;
        let top_mask = if unused_bits == 0 {
            0xffu8
        } else {
            0xffu8 >> unused_bits
        };
        if (masked_db[0] & !top_mask) != 0 {
            return Err(CryptoError::InvalidSignature);
        }

        let db_mask = mgf1::<D>(h, db_len);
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

        let m_hash = D::digest(message);
        let mut hasher = D::new();
        hasher.update([0u8; 8]);
        hasher.update(&m_hash);
        hasher.update(salt);
        let h_prime = hasher.finalize();

        if ct_eq(h, h_prime.as_slice()) {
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

fn mgf1<D: Digest>(seed: &[u8], out_len: usize) -> Vec<u8> {
    let h_len = <D as Digest>::output_size();
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 0u32;
    while out.len() < out_len {
        let mut h = D::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        let block = h.finalize();
        let take = (out_len - out.len()).min(h_len);
        out.extend_from_slice(&block.as_slice()[..take]);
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

    fn decode_hex(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let (pairs, rem) = bytes.as_chunks::<2>();
        assert!(rem.is_empty());
        for pair in pairs {
            let nibble = |b: u8| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("invalid hex byte"),
            };
            out.push((nibble(pair[0]) << 4) | nibble(pair[1]));
        }
        out
    }

    #[test]
    fn rsa_pkcs1_and_pss_sha384_sha512_verify_and_reject_tamper() {
        const PUB_DER_HEX: &str = "3082010a0282010100d4211adeb15b18e4188610b5cb3ea88c8c7f65bab764f6ee1f3ff0ef77fb96681acfa63774ee150646411892d2e880e1b057b732cebf7ce960d7f8eaf41674ea28659881a56d47c89e919cafb37ee0189ecb3b55510a36754411d521107698f1d77792c52920d3d918f6f587e29369e241f6233b26070db00e16a1edebdb5b1383dac82aa9d3540a3fd9092a9a5fee2ee9e47ada9f0b312a2e9edb282067d3f5e245258999036acfd86cf794505397948ddf1aa31ab2effe4c6964d6958d1ba02ac4cb6a1c39e1e2859741a108126e063784f4bf1bfddb623d63dec6cebf86a9a080a774d81b704b06a01339952aad399795a7bc6aad2ad171bd0795966cb8f10203010001";
        const PKCS1_SHA384_HEX: &str = "7bd17c06017891f5457ba733d1359ee0b66ada762ff231cb41e1f71e20cebf8a68cb7544878f8eb113a6e16ec574237d48a123a093314ebfd28dc60fc352efcc96b07bc385eaf3e5649acd17a45ed18d79ef1ed748f5f1eb5e16ad4c1b87d2b50683cce02b327fa993e2fe1485e946d5134475fe22401a917c734a3462ce1d90bf0587760ad02ac344146b5a72996398c4d15362232b4d5f8eba9709eeb11da691d91a1d06f523d80eb496a8a168d76e2c4b316673325d123b1f00b38143178d6d2794034112adb8e9340e47087b9658301fac4d5495936b7ec308b5bc264399b67576f7fbe007b7974114c0a5b22ec78c8e905b9443453b1f5784b4502cbea5";
        const PKCS1_SHA512_HEX: &str = "4523e2cff808ee53cb824b59479402b79d0721cc6a4e102e013f4168b178b1ec581c64b728b0973278743da0fd23c3d6f43832ba85a8b4aa07273f513b16cfa533fad79b9a94db1c2b2b0b55797197b2913ca7e4915891fe4c4ce38a310e40c14be049c964978b74853c800f4bd7114f0e63e2e7e13538102fca7be2dce1d6103df44c1d02c45003d0f979e09965b04c7b77522e20d368d5b88cd3a24d6d372c729b27024bfc5df5f0d9b98911fac6f560edfb081a8933020e374dd4e85961b37a5fec758bdf130d7194f61c4c69bc1f0f222e5bb2231937f5193d215444826bc8ac8f01b1bcbb7d4fd0e4809ec04c97de78824f64a595a8f1bfe077e2d8ac66";
        const PSS_SHA384_HEX: &str = "6d80dc9003246a9cf390375f1370e991be8e5f1e9dca338d90d15309f108cf84215832cae81ee1da864d088ac0fb1694f4e2762be60194828cea5928b7db8ce532e542d3f90e61f4b226815d71f8ed641b38e4c60a29dbc171cfa0b93685f622ea5d160d6e792861e98d63e4199269cb9e10221778089f17b1c9ce5d9965b676e983140d7d8e4d6d034b30598e5261415fb13bac7ac0f74a8cda4587543e41dc50cc073fb8f1226c75689f7e4eeaca9f8d7ffe98d56db5fc3ebb16d78df5a8c9c3fa708fa7c567b6852b6cc8a4a52945d95ef33b54b0934f5ebbfd1063b4fcc136268c93dbc429f5aa2aa8fc702ece6072aa4a5daa967619d8428ec821468dcf";
        const PSS_SHA512_HEX: &str = "1e1795edf6a1ba11a7a8ac562e34cb09d064132e72964c22b68ed1c589a9ec93ea4a4358f36822b68952dcbb0224c09922ef32c6d9f27fe149e634a89fb19db7f66dc0e92d9b2d5afb233696091203195e760eb32fb7e7655888ae3d3893232997a6f143a1e5d646c4b59d40bb50edd3504fcabb766e008e5253131c900f88bc838a75c330449dcd52ee10a6e81e4ca2924fcefd0c082fc894338dc99cca30f5c7a0417cdd9e1f752cc4af2631c12edec57ff0ed72f6c735247e7f3f08397133869455a713f7ed553662d6a59f57ff61c2525b85d4d4bc3a3e464c8c4d828ccde984d5ab432622a6601b9b79c5d3004d3bc1d21dce2fe48201500421f8d7d9bc";

        let msg = b"rusticos-rsa-sha384-sha512-kat";
        let key = RsaPublicKey::parse_pkcs1_der(&decode_hex(PUB_DER_HEX)).unwrap();
        let pkcs1_384 = decode_hex(PKCS1_SHA384_HEX);
        let pkcs1_512 = decode_hex(PKCS1_SHA512_HEX);
        let pss_384 = decode_hex(PSS_SHA384_HEX);
        let pss_512 = decode_hex(PSS_SHA512_HEX);

        assert_eq!(key.verify_pkcs1_sha384(msg, &pkcs1_384), Ok(()));
        assert_eq!(key.verify_pkcs1_sha512(msg, &pkcs1_512), Ok(()));
        assert_eq!(key.verify_pss_sha384(msg, &pss_384, 48), Ok(()));
        assert_eq!(key.verify_pss_sha512(msg, &pss_512, 64), Ok(()));

        // Cross-hash and wrong salt length rejections.
        assert_eq!(
            key.verify_pkcs1_sha512(msg, &pkcs1_384),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            key.verify_pkcs1_sha384(msg, &pkcs1_512),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            key.verify_pss_sha512(msg, &pss_384, 64),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            key.verify_pss_sha384(msg, &pss_384, 32),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            key.verify_pss_sha512(msg, &pss_512, usize::MAX),
            Err(CryptoError::InvalidSignature)
        );

        // Tampered message and tampered signature bytes rejected.
        assert_eq!(
            key.verify_pkcs1_sha384(b"tampered", &pkcs1_384),
            Err(CryptoError::InvalidSignature)
        );
        let mut bad_pss = pss_512.clone();
        bad_pss[0] ^= 0x01;
        assert_eq!(
            key.verify_pss_sha512(msg, &bad_pss, 64),
            Err(CryptoError::InvalidSignature)
        );
    }
}
