// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` RFC 8439 ChaCha20, Poly1305, and ChaCha20-Poly1305 AEAD.

use alloc::vec::Vec;

use crate::ct::ct_eq;
use crate::error::CryptoError;

const CHACHA_CONSTANTS: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
const LIMB_MASK_26: u64 = 0x03ff_ffff;

/// RFC 8439 ChaCha20 stream cipher.
#[derive(Clone, Debug)]
pub struct ChaCha20 {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
}

impl ChaCha20 {
    /// Creates a new ChaCha20 stream cipher initialized at `counter`.
    pub const fn new(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        Self {
            key: *key,
            nonce: *nonce,
            counter,
        }
    }

    /// Generates a single 64-byte ChaCha20 keystream block for `(key, counter, nonce)`.
    pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
        let mut initial = [0u32; 16];
        initial[0..4].copy_from_slice(&CHACHA_CONSTANTS);
        for (slot, chunk) in initial[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
            *slot = u32::from_le_bytes(*chunk);
        }
        initial[12] = counter;
        for (slot, chunk) in initial[13..16].iter_mut().zip(nonce.as_chunks::<4>().0) {
            *slot = u32::from_le_bytes(*chunk);
        }

        let mut working = initial;
        for _ in 0..10 {
            quarter_round(&mut working, 0, 4, 8, 12);
            quarter_round(&mut working, 1, 5, 9, 13);
            quarter_round(&mut working, 2, 6, 10, 14);
            quarter_round(&mut working, 3, 7, 11, 15);
            quarter_round(&mut working, 0, 5, 10, 15);
            quarter_round(&mut working, 1, 6, 11, 12);
            quarter_round(&mut working, 2, 7, 8, 13);
            quarter_round(&mut working, 3, 4, 9, 14);
        }

        let mut out = [0u8; 64];
        for (chunk, (&w, &init)) in out
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(working.iter().zip(initial.iter()))
        {
            *chunk = w.wrapping_add(init).to_le_bytes();
        }
        out
    }

    /// XORs `data` in place with the ChaCha20 keystream, advancing the block counter.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_mut(64) {
            let block = Self::block(&self.key, self.counter, &self.nonce);
            self.counter = self.counter.wrapping_add(1);
            for (dst, &ks) in chunk.iter_mut().zip(&block) {
                *dst ^= ks;
            }
        }
    }
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

/// RFC 8439 Poly1305 one-time authenticator using 5x26-bit limb arithmetic.
#[derive(Clone, Debug)]
pub struct Poly1305 {
    r: [u64; 5],
    s: [u64; 4],
    pad: u128,
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    /// Initializes a Poly1305 state from a 32-byte one-time key `(r || s)`.
    pub fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&key[..16]);
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let r_val = u128::from_le_bytes(r_bytes);
        let r0 = (r_val as u64) & LIMB_MASK_26;
        let r1 = ((r_val >> 26) as u64) & LIMB_MASK_26;
        let r2 = ((r_val >> 52) as u64) & LIMB_MASK_26;
        let r3 = ((r_val >> 78) as u64) & LIMB_MASK_26;
        let r4 = ((r_val >> 104) as u64) & LIMB_MASK_26;

        let mut pad_bytes = [0u8; 16];
        pad_bytes.copy_from_slice(&key[16..32]);

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            pad: u128::from_le_bytes(pad_bytes),
            h: [0u64; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    /// Feeds `data` into the Poly1305 accumulator.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = data.len().min(16 - self.buf_len);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];

            if self.buf_len == 16 {
                let block = self.buf;
                self.process_block(&block, 16);
                self.buf_len = 0;
            }
        }

        let (chunks, rem) = data.as_chunks::<16>();
        for chunk in chunks {
            self.process_block(chunk, 16);
        }

        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    /// Finalizes the accumulator and returns the 16-byte Poly1305 tag.
    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let block = self.buf;
            let len = self.buf_len;
            self.process_block(&block[..len], len);
            self.buf_len = 0;
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        let mut c = h1 >> 26;
        h1 &= LIMB_MASK_26;
        h2 += c;
        c = h2 >> 26;
        h2 &= LIMB_MASK_26;
        h3 += c;
        c = h3 >> 26;
        h3 &= LIMB_MASK_26;
        h4 += c;
        c = h4 >> 26;
        h4 &= LIMB_MASK_26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= LIMB_MASK_26;
        h1 += c;

        // Constant-time conditional reduction modulo 2^130 - 5.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= LIMB_MASK_26;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= LIMB_MASK_26;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= LIMB_MASK_26;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= LIMB_MASK_26;
        let mut g4 = h4 + c;
        let mask = (g4 >> 26).wrapping_neg();
        g4 &= LIMB_MASK_26;

        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let f = u128::from(h0)
            | (u128::from(h1) << 26)
            | (u128::from(h2) << 52)
            | (u128::from(h3) << 78)
            | (u128::from(h4) << 104);

        f.wrapping_add(self.pad).to_le_bytes()
    }

    /// Computes a one-shot Poly1305 tag over `data`.
    pub fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
        let mut state = Self::new(key);
        state.update(data);
        state.finalize()
    }

    fn process_block(&mut self, chunk: &[u8], len: usize) {
        let mut block = [0u8; 17];
        block[..len].copy_from_slice(&chunk[..len]);
        block[len] = 1;

        let mut lo_bytes = [0u8; 16];
        lo_bytes.copy_from_slice(&block[..16]);
        let lo = u128::from_le_bytes(lo_bytes);
        let hi = u64::from(block[16]);

        let h0 = self.h[0] + ((lo as u64) & LIMB_MASK_26);
        let h1 = self.h[1] + (((lo >> 26) as u64) & LIMB_MASK_26);
        let h2 = self.h[2] + (((lo >> 52) as u64) & LIMB_MASK_26);
        let h3 = self.h[3] + (((lo >> 78) as u64) & LIMB_MASK_26);
        let h4 = self.h[4] + (((lo >> 104) as u64) & LIMB_MASK_26) + (hi << 24);

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        let mut nh0 = d0 & LIMB_MASK_26;
        d1 += c;
        c = d1 >> 26;
        let mut nh1 = d1 & LIMB_MASK_26;
        d2 += c;
        c = d2 >> 26;
        let nh2 = d2 & LIMB_MASK_26;
        d3 += c;
        c = d3 >> 26;
        let nh3 = d3 & LIMB_MASK_26;
        d4 += c;
        c = d4 >> 26;
        let nh4 = d4 & LIMB_MASK_26;
        nh0 += c * 5;
        c = nh0 >> 26;
        nh0 &= LIMB_MASK_26;
        nh1 += c;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }
}

/// RFC 8439 Section 2.8 AEAD_CHACHA20_POLY1305 cipher.
pub struct ChaCha20Poly1305;

impl ChaCha20Poly1305 {
    /// Encrypts `plaintext` with `aad`, returning `(ciphertext, tag)`.
    pub fn encrypt(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, [u8; 16]) {
        let mut ciphertext = plaintext.to_vec();
        let mut cipher = ChaCha20::new(key, nonce, 1);
        cipher.apply_keystream(&mut ciphertext);

        let tag = compute_aead_tag(key, nonce, aad, &ciphertext);
        (ciphertext, tag)
    }

    /// Authenticates `aad` and `ciphertext` against `tag` in constant time,
    /// returning the decrypted plaintext or `CryptoError::AuthFailed`.
    pub fn decrypt(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>, CryptoError> {
        let expected = compute_aead_tag(key, nonce, aad, ciphertext);
        if !ct_eq(&expected, tag) {
            return Err(CryptoError::AuthFailed);
        }

        let mut plaintext = ciphertext.to_vec();
        let mut cipher = ChaCha20::new(key, nonce, 1);
        cipher.apply_keystream(&mut plaintext);
        Ok(plaintext)
    }
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let otk_block = ChaCha20::block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&otk_block[..32]);

    let zeros = [0u8; 16];
    let aad_pad = (16 - (aad.len() & 15)) & 15;
    let ct_pad = (16 - (ciphertext.len() & 15)) & 15;

    let mut poly = Poly1305::new(&poly_key);
    poly.update(aad);
    poly.update(&zeros[..aad_pad]);
    poly.update(ciphertext);
    poly.update(&zeros[..ct_pad]);
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    poly.finalize()
}
