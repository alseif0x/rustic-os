// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` FIPS 197 AES-128 block cipher and NIST SP 800-38D
//! AES-128-GCM authenticated encryption (AEAD) with 96-bit nonces and 128-bit tags.

use alloc::vec::Vec;

use crate::ct::ct_eq;
use crate::error::CryptoError;

/// AES-128 key size in bytes.
pub const AES128_KEY_LEN: usize = 16;
/// AES block size in bytes.
pub const AES_BLOCK_LEN: usize = 16;
/// Standard GCM nonce (IV) length in bytes (96 bits).
pub const GCM_NONCE_LEN: usize = 12;
/// Standard GCM authentication tag length in bytes (128 bits).
pub const GCM_TAG_LEN: usize = 16;

/// FIPS 197 Section 5.1.1 Rijndael S-box.
#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// FIPS 197 AES-128 round constants `Rcon[1..=10]`.
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Reduction polynomial `R = 0xe1 || 0^120` in `GF(2^128)` for GHASH (SP 800-38D).
const GHASH_POLY: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

/// Expanded FIPS 197 AES-128 encryption key schedule (11 round keys).
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u8; AES_BLOCK_LEN]; 11],
}

impl Aes128 {
    /// Expands a 128-bit AES key into 11 round keys per FIPS 197 Section 5.2.
    pub fn new(key: &[u8; AES128_KEY_LEN]) -> Self {
        let mut round_keys = [[0u8; AES_BLOCK_LEN]; 11];
        round_keys[0] = *key;

        for round in 1..=10 {
            let prev = round_keys[round - 1];
            let mut next = [0u8; AES_BLOCK_LEN];

            // SubWord(RotWord(w[i - 1])) ^ Rcon[round]
            let t0 = SBOX[usize::from(prev[13])] ^ RCON[round - 1];
            let t1 = SBOX[usize::from(prev[14])];
            let t2 = SBOX[usize::from(prev[15])];
            let t3 = SBOX[usize::from(prev[12])];

            next[0] = prev[0] ^ t0;
            next[1] = prev[1] ^ t1;
            next[2] = prev[2] ^ t2;
            next[3] = prev[3] ^ t3;

            for i in 4..AES_BLOCK_LEN {
                next[i] = prev[i] ^ next[i - 4];
            }
            round_keys[round] = next;
        }

        Self { round_keys }
    }

    /// Encrypts a single 16-byte block in place using FIPS 197 AES-128.
    pub fn encrypt_block(&self, block: &[u8; AES_BLOCK_LEN]) -> [u8; AES_BLOCK_LEN] {
        let mut state = *block;
        add_round_key(&mut state, &self.round_keys[0]);

        for round in 1..10 {
            sub_bytes(&mut state);
            shift_rows(&mut state);
            mix_columns(&mut state);
            add_round_key(&mut state, &self.round_keys[round]);
        }

        sub_bytes(&mut state);
        shift_rows(&mut state);
        add_round_key(&mut state, &self.round_keys[10]);
        state
    }
}

#[inline]
fn add_round_key(state: &mut [u8; AES_BLOCK_LEN], rk: &[u8; AES_BLOCK_LEN]) {
    for (s, &k) in state.iter_mut().zip(rk.iter()) {
        *s ^= k;
    }
}

#[inline]
fn sub_bytes(state: &mut [u8; AES_BLOCK_LEN]) {
    for b in state.iter_mut() {
        *b = SBOX[usize::from(*b)];
    }
}

#[inline]
fn shift_rows(s: &mut [u8; AES_BLOCK_LEN]) {
    // Row 1: shift left by 1
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;

    // Row 2: shift left by 2
    s.swap(2, 10);
    s.swap(6, 14);

    // Row 3: shift left by 3 (right by 1)
    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

/// Constant-time multiplication by `x` (`0x02`) in `GF(2^8)` modulo `x^8 + x^4 + x^3 + x + 1`.
#[inline]
const fn xtime(x: u8) -> u8 {
    let hi_mask = 0u8.wrapping_sub(x >> 7);
    (x << 1) ^ (0x1b & hi_mask)
}

#[inline]
fn mix_columns(s: &mut [u8; AES_BLOCK_LEN]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] ^= t ^ xtime(a0 ^ a1);
        s[i + 1] ^= t ^ xtime(a1 ^ a2);
        s[i + 2] ^= t ^ xtime(a2 ^ a3);
        s[i + 3] ^= t ^ xtime(a3 ^ a0);
    }
}

/// Constant-time multiplication in `GF(2^128)` per NIST SP 800-38D Algorithm 1.
#[inline]
fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let x_bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(x_bit);
        let lsb = v & 1;
        v = (v >> 1) ^ (GHASH_POLY & 0u128.wrapping_sub(lsb));
    }
    z
}

/// Increments the rightmost 32-bit big-endian counter of a 128-bit GCM counter block.
#[inline]
fn inc32(counter: &mut [u8; AES_BLOCK_LEN]) {
    let c = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let next = c.wrapping_add(1).to_be_bytes();
    counter[12..16].copy_from_slice(&next);
}

/// Computes GHASH over `aad` and `ciphertext` with hash subkey `h`.
fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> [u8; GCM_TAG_LEN] {
    let mut acc = 0u128;

    let absorb = |acc: &mut u128, data: &[u8]| {
        for chunk in data.chunks(AES_BLOCK_LEN) {
            let mut block = [0u8; AES_BLOCK_LEN];
            block[..chunk.len()].copy_from_slice(chunk);
            *acc = gf128_mul(*acc ^ u128::from_be_bytes(block), h);
        }
    };

    absorb(&mut acc, aad);
    absorb(&mut acc, ciphertext);

    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    let mut len_block = [0u8; AES_BLOCK_LEN];
    len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_block[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    acc = gf128_mul(acc ^ u128::from_be_bytes(len_block), h);

    acc.to_be_bytes()
}

/// Applies GCTR keystream XOR starting from `initial_counter` to `input`.
fn gctr(aes: &Aes128, initial_counter: [u8; AES_BLOCK_LEN], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut cb = initial_counter;
    for chunk in input.chunks(AES_BLOCK_LEN) {
        let keystream = aes.encrypt_block(&cb);
        for (&p, &k) in chunk.iter().zip(keystream.iter()) {
            out.push(p ^ k);
        }
        inc32(&mut cb);
    }
    out
}

/// NIST SP 800-38D AES-128-GCM AEAD cipher (96-bit nonce, 128-bit authentication tag).
pub struct Aes128Gcm;

impl Aes128Gcm {
    /// Encrypts `plaintext` and authenticates `aad` under `(key, nonce)`,
    /// returning `(ciphertext, tag)`.
    pub fn encrypt(
        key: &[u8; AES128_KEY_LEN],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, [u8; GCM_TAG_LEN]) {
        let aes = Aes128::new(key);
        let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; AES_BLOCK_LEN]));

        let mut j0 = [0u8; AES_BLOCK_LEN];
        j0[..GCM_NONCE_LEN].copy_from_slice(nonce);
        j0[15] = 1;

        let mut ctr = j0;
        inc32(&mut ctr);
        let ciphertext = gctr(&aes, ctr, plaintext);

        let tag_mask = aes.encrypt_block(&j0);
        let s = ghash(h, aad, &ciphertext);
        let mut tag = [0u8; GCM_TAG_LEN];
        for i in 0..GCM_TAG_LEN {
            tag[i] = s[i] ^ tag_mask[i];
        }

        (ciphertext, tag)
    }

    /// Verifies `tag` in constant time and decrypts `ciphertext` under `(key, nonce, aad)`.
    ///
    /// Returns [`CryptoError::AuthFailed`] without exposing unauthenticated plaintext
    /// if authentication fails.
    pub fn decrypt(
        key: &[u8; AES128_KEY_LEN],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; GCM_TAG_LEN],
    ) -> Result<Vec<u8>, CryptoError> {
        let aes = Aes128::new(key);
        let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; AES_BLOCK_LEN]));

        let mut j0 = [0u8; AES_BLOCK_LEN];
        j0[..GCM_NONCE_LEN].copy_from_slice(nonce);
        j0[15] = 1;

        let tag_mask = aes.encrypt_block(&j0);
        let s = ghash(h, aad, ciphertext);
        let mut expected_tag = [0u8; GCM_TAG_LEN];
        for i in 0..GCM_TAG_LEN {
            expected_tag[i] = s[i] ^ tag_mask[i];
        }

        if !ct_eq(&expected_tag, tag) {
            return Err(CryptoError::AuthFailed);
        }

        let mut ctr = j0;
        inc32(&mut ctr);
        Ok(gctr(&aes, ctr, ciphertext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        let nibble = |b: u8| -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("bad hex byte"),
            }
        };
        clean
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| (nibble(c[0]) << 4) | nibble(c[1]))
            .collect()
    }

    fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if (b & 1) != 0 {
                p ^= a;
            }
            a = xtime(a);
            b >>= 1;
        }
        p
    }

    fn gf256_inv(a: u8) -> u8 {
        if a == 0 {
            return 0;
        }
        // a^254 = a^-1 in GF(2^8)*
        let mut res = 1u8;
        let mut base = a;
        let mut exp = 254u8;
        while exp > 0 {
            if (exp & 1) != 0 {
                res = gf256_mul(res, base);
            }
            base = gf256_mul(base, base);
            exp >>= 1;
        }
        res
    }

    #[test]
    fn sbox_matches_fips197_algebraic_definition() {
        for x in 0u8..=255 {
            let inv = gf256_inv(x);
            let affine = inv
                ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63;
            assert_eq!(SBOX[usize::from(x)], affine, "mismatch at SBOX[{x:#04x}]");
        }
    }

    #[test]
    fn aes128_fips197_appendix_b_and_c1() {
        // Appendix B
        let key_b: [u8; 16] = decode_hex("2b7e151628aed2a6abf7158809cf4f3c")
            .try_into()
            .unwrap();
        let pt_b: [u8; 16] = decode_hex("3243f6a8885a308d313198a2e0370734")
            .try_into()
            .unwrap();
        let ct_b: [u8; 16] = decode_hex("3925841d02dc09fbdc118597196a0b32")
            .try_into()
            .unwrap();
        assert_eq!(Aes128::new(&key_b).encrypt_block(&pt_b), ct_b);

        // Appendix C.1
        let key_c: [u8; 16] = decode_hex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let pt_c: [u8; 16] = decode_hex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        let ct_c: [u8; 16] = decode_hex("69c4e0d86a7b0430d8cdb78070b4c55a")
            .try_into()
            .unwrap();
        assert_eq!(Aes128::new(&key_c).encrypt_block(&pt_c), ct_c);
    }

    #[test]
    fn aes128_gcm_nist_sp800_38d_test_cases_1_to_4() {
        // Test Case 1: empty PT, empty AAD
        let k0 = [0u8; 16];
        let iv0 = [0u8; 12];
        let (ct1, tag1) = Aes128Gcm::encrypt(&k0, &iv0, b"", b"");
        assert!(ct1.is_empty());
        assert_eq!(
            tag1.as_slice(),
            decode_hex("58e2fccefa7e3061367f1d57a4e7455a").as_slice()
        );
        assert_eq!(
            Aes128Gcm::decrypt(&k0, &iv0, b"", &ct1, &tag1),
            Ok(Vec::new())
        );

        // Test Case 2: 16 zero-byte PT, empty AAD
        let pt2 = [0u8; 16];
        let (ct2, tag2) = Aes128Gcm::encrypt(&k0, &iv0, b"", &pt2);
        assert_eq!(ct2, decode_hex("0388dace60b6a392f328c2b971b2fe78"));
        assert_eq!(
            tag2.as_slice(),
            decode_hex("ab6e47d42cec13bdf53a67b21257bddf").as_slice()
        );
        assert_eq!(
            Aes128Gcm::decrypt(&k0, &iv0, b"", &ct2, &tag2),
            Ok(pt2.to_vec())
        );

        // Test Case 3: 64-byte PT, empty AAD
        let k3: [u8; 16] = decode_hex("feffe9928665731c6d6a8f9467308308")
            .try_into()
            .unwrap();
        let iv3: [u8; 12] = decode_hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let pt3 = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let expected_ct3 = decode_hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        );
        let expected_tag3 = decode_hex("4d5c2af327cd64a62cf35abd2ba6fab4");
        let (ct3, tag3) = Aes128Gcm::encrypt(&k3, &iv3, b"", &pt3);
        assert_eq!(ct3, expected_ct3);
        assert_eq!(tag3.as_slice(), expected_tag3.as_slice());
        assert_eq!(Aes128Gcm::decrypt(&k3, &iv3, b"", &ct3, &tag3), Ok(pt3));

        // Test Case 4: 60-byte PT (partial block) + 20-byte AAD (partial block)
        let aad4 = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt4 = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let expected_ct4 = decode_hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        );
        let expected_tag4 = decode_hex("5bc94fbc3221a5db94fae95ae7121a47");
        let (ct4, tag4) = Aes128Gcm::encrypt(&k3, &iv3, &aad4, &pt4);
        assert_eq!(ct4, expected_ct4);
        assert_eq!(tag4.as_slice(), expected_tag4.as_slice());
        assert_eq!(Aes128Gcm::decrypt(&k3, &iv3, &aad4, &ct4, &tag4), Ok(pt4));
    }

    #[test]
    fn aes128_gcm_rejects_tampered_ciphertext_aad_or_tag() {
        let key = [0x42u8; 16];
        let nonce = [0x13u8; 12];
        let aad = b"tls13-aad-header";
        let pt = b"RusticOS M25 AES-128-GCM authenticated payload";
        let (ct, tag) = Aes128Gcm::encrypt(&key, &nonce, aad, pt);

        // Tamper ciphertext
        let mut bad_ct = ct.clone();
        bad_ct[5] ^= 0x01;
        assert_eq!(
            Aes128Gcm::decrypt(&key, &nonce, aad, &bad_ct, &tag),
            Err(CryptoError::AuthFailed)
        );

        // Tamper AAD
        let mut bad_aad = aad.to_vec();
        bad_aad[0] ^= 0x80;
        assert_eq!(
            Aes128Gcm::decrypt(&key, &nonce, &bad_aad, &ct, &tag),
            Err(CryptoError::AuthFailed)
        );

        // Tamper tag
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x01;
        assert_eq!(
            Aes128Gcm::decrypt(&key, &nonce, aad, &ct, &bad_tag),
            Err(CryptoError::AuthFailed)
        );

        // Wrong nonce
        let mut bad_nonce = nonce;
        bad_nonce[0] ^= 0x01;
        assert_eq!(
            Aes128Gcm::decrypt(&key, &bad_nonce, aad, &ct, &tag),
            Err(CryptoError::AuthFailed)
        );
    }
}
