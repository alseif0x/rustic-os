// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` `GF(2^255 - 19)` arithmetic, RFC 7748 X25519 key
//! agreement, and RFC 8032 Ed25519 digital signatures.

use crate::ct::{ct_eq, ct_is_zero};
use crate::error::CryptoError;
use crate::sha512::{Sha512, sha512};

const MASK_51: u64 = (1u64 << 51) - 1;

// 4 * p = 4 * (2^255 - 19) in 5x51-bit limbs for underflow-free subtraction.
const FOUR_P_0: u64 = 4 * ((1u64 << 51) - 19);
const FOUR_P_REST: u64 = 4 * ((1u64 << 51) - 1);

/// Canonical prime `p = 2^255 - 19` in little-endian bytes.
const P_LE_BYTES: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Ed25519 base point order `L = 2^252 + 27742317777372353535851937790883648493`
/// as four little-endian `u64` words.
const L_LIMBS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Twisted Edwards constant `d = -121665 / 121666 mod p`.
const ED_D: Fe = Fe([
    0x0003_4dca_1359_78a3,
    0x0001_a828_3b15_6ebd,
    0x0005_e7a2_6001_c029,
    0x0007_39c6_63a0_3cbb,
    0x0005_2036_cee2_b6ff,
]);

/// `2 * d mod p` for unified extended Edwards point addition.
const ED_D2: Fe = Fe([
    0x0006_9b94_26b2_f159,
    0x0003_5050_762a_dd7a,
    0x0003_cf44_c003_8052,
    0x0006_738c_c740_7977,
    0x0002_406d_9dc5_6dff,
]);

/// Square root of `-1` in `GF(2^255 - 19)`: `2^((p - 1) / 4) mod p`.
const SQRT_M1: Fe = Fe([
    0x0006_1b27_4a0e_a0b0,
    0x0000_d5a5_fc8f_189d,
    0x0007_ef5e_9cbd_0c60,
    0x0007_8595_a680_4c9e,
    0x0002_b832_4804_fc1d,
]);

/// RFC 8032 Ed25519 base point `B` in extended coordinates `(X, Y, Z, T)`.
const BASE_POINT: ExtPoint = ExtPoint {
    x: Fe([
        0x0006_2d60_8f25_d51a,
        0x0004_12a4_b4f6_592a,
        0x0007_5b71_71a4_b31d,
        0x0001_ff60_5271_18fe,
        0x0002_1693_6d3c_d6e5,
    ]),
    y: Fe([
        0x0006_6666_6666_6658,
        0x0004_cccc_cccc_cccc,
        0x0001_9999_9999_9999,
        0x0003_3333_3333_3333,
        0x0006_6666_6666_6666,
    ]),
    z: Fe::ONE,
    t: Fe([
        0x0006_8ab3_a5b7_dda3,
        0x0000_0eea_2a5e_adbb,
        0x0002_af8d_f483_c27e,
        0x0003_32b3_7527_4732,
        0x0006_7875_f0fd_78b7,
    ]),
};

/// Element of `GF(2^255 - 19)` represented in five 51-bit limbs.
///
/// Invariant: every limb is strictly `< 2^52` after every operation.
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    const fn from_u64(v: u64) -> Self {
        Self([v & MASK_51, v >> 51, 0, 0, 0])
    }

    /// Decodes a 32-byte little-endian integer with bit 255 cleared (RFC 7748).
    fn from_bytes_masked(bytes: &[u8; 32]) -> Self {
        let mut b = *bytes;
        b[31] &= 0x7f;
        let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);

        let l0 = w0 & MASK_51;
        let l1 = ((w0 >> 51) | (w1 << 13)) & MASK_51;
        let l2 = ((w1 >> 38) | (w2 << 26)) & MASK_51;
        let l3 = ((w2 >> 25) | (w3 << 39)) & MASK_51;
        let l4 = (w3 >> 12) & MASK_51;
        Self([l0, l1, l2, l3, l4])
    }

    fn carry(mut h: [u64; 5]) -> Self {
        let mut c = h[0] >> 51;
        h[0] &= MASK_51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK_51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK_51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK_51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK_51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK_51;
        h[1] += c;
        Self(h)
    }

    fn add(self, rhs: Self) -> Self {
        Self::carry([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        Self::carry([
            self.0[0] + FOUR_P_0 - rhs.0[0],
            self.0[1] + FOUR_P_REST - rhs.0[1],
            self.0[2] + FOUR_P_REST - rhs.0[2],
            self.0[3] + FOUR_P_REST - rhs.0[3],
            self.0[4] + FOUR_P_REST - rhs.0[4],
        ])
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0.map(u128::from);
        let [b0, b1, b2, b3, b4] = rhs.0.map(u128::from);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = u128::from(MASK_51);
        let mut c = t0 >> 51;
        let mut h0 = (t0 & mask) as u64;
        t1 += c;
        c = t1 >> 51;
        let mut h1 = (t1 & mask) as u64;
        t2 += c;
        c = t2 >> 51;
        let h2 = (t2 & mask) as u64;
        t3 += c;
        c = t3 >> 51;
        let h3 = (t3 & mask) as u64;
        t4 += c;
        c = t4 >> 51;
        let h4 = (t4 & mask) as u64;

        let h0_ext = u128::from(h0) + c * 19;
        c = h0_ext >> 51;
        h0 = (h0_ext & mask) as u64;
        h1 += c as u64;

        Self([h0, h1, h2, h3, h4])
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    /// Computes `self^(2^252 - 3) mod p`.
    fn pow22523(self) -> Self {
        let t0 = self.square();
        let t1 = t0.square().square();
        let t1 = self.mul(t1);
        let t0 = t0.mul(t1);
        let t2 = t0.square();
        let mut t1 = t1.mul(t2);

        let mut t2 = t1;
        for _ in 0..5 {
            t2 = t2.square();
        }
        t1 = t2.mul(t1);

        t2 = t1;
        for _ in 0..10 {
            t2 = t2.square();
        }
        t2 = t2.mul(t1);

        let mut t3 = t2;
        for _ in 0..20 {
            t3 = t3.square();
        }
        t2 = t3.mul(t2);

        for _ in 0..10 {
            t2 = t2.square();
        }
        t1 = t2.mul(t1);

        t2 = t1;
        for _ in 0..50 {
            t2 = t2.square();
        }
        t2 = t2.mul(t1);

        t3 = t2;
        for _ in 0..100 {
            t3 = t3.square();
        }
        t2 = t3.mul(t2);

        for _ in 0..50 {
            t2 = t2.square();
        }
        t1 = t2.mul(t1);
        t1 = t1.square().square();
        t1.mul(self)
    }

    /// Computes `self^(p - 2) = self^(2^255 - 21) mod p` (returns `0` for `0`).
    fn invert(self) -> Self {
        let t = self.pow22523().square().square().square();
        let z3 = self.square().mul(self);
        t.mul(z3)
    }

    /// Returns the canonical 32-byte little-endian representation in `[0, p)`.
    fn to_bytes(self) -> [u8; 32] {
        let Fe([mut h0, mut h1, mut h2, mut h3, mut h4]) = Self::carry(Self::carry(self.0).0);

        // Constant-time conditional subtraction of p = 2^255 - 19.
        let mut q = (h0 + 19) >> 51;
        q = (h1 + q) >> 51;
        q = (h2 + q) >> 51;
        q = (h3 + q) >> 51;
        q = (h4 + q) >> 51;

        h0 += 19 * q;
        let mut c = h0 >> 51;
        h0 &= MASK_51;
        h1 += c;
        c = h1 >> 51;
        h1 &= MASK_51;
        h2 += c;
        c = h2 >> 51;
        h2 &= MASK_51;
        h3 += c;
        c = h3 >> 51;
        h3 &= MASK_51;
        h4 += c;
        h4 &= MASK_51;

        let w0 = h0 | (h1 << 51);
        let w1 = (h1 >> 13) | (h2 << 38);
        let w2 = (h2 >> 26) | (h3 << 25);
        let w3 = (h3 >> 39) | (h4 << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }

    fn is_zero(self) -> bool {
        ct_is_zero(&self.to_bytes())
    }

    fn cswap(choice: u8, a: &mut Self, b: &mut Self) {
        let mask = u64::from(choice).wrapping_neg();
        for (x, y) in a.0.iter_mut().zip(&mut b.0) {
            let diff = (*x ^ *y) & mask;
            *x ^= diff;
            *y ^= diff;
        }
    }

    fn cselect(choice: u8, when_one: Self, when_zero: Self) -> Self {
        let mask = u64::from(choice).wrapping_neg();
        Self([
            (when_zero.0[0] & !mask) | (when_one.0[0] & mask),
            (when_zero.0[1] & !mask) | (when_one.0[1] & mask),
            (when_zero.0[2] & !mask) | (when_one.0[2] & mask),
            (when_zero.0[3] & !mask) | (when_one.0[3] & mask),
            (when_zero.0[4] & !mask) | (when_one.0[4] & mask),
        ])
    }
}

/// Computes the raw RFC 7748 X25519 scalar multiplication `X25519(scalar, u_coord)`
/// with standard RFC 7748 scalar clamping and MSB masking of `u_coord`.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = Fe::from_bytes_masked(u_coord);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u8;
    let a24 = Fe::from_u64(121_665);

    for t in (0..255).rev() {
        let k_t = (k[t / 8] >> (t & 7)) & 1;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.square();
        let b = x_2.sub(z_2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).square();
        z_3 = x_1.mul(da.sub(cb).square());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(a24.mul(e)));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);
    x_2.mul(z_2.invert()).to_bytes()
}

/// Computes the X25519 public key for `scalar` using the standard base point `u = 9`.
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

/// Performs RFC 7748 X25519 Diffie-Hellman key agreement, rejecting all-zero
/// shared secrets from low-order peer public keys with `CryptoError::InvalidKey`.
pub fn x25519_diffie_hellman(
    scalar: &[u8; 32],
    peer_public: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let shared = x25519(scalar, peer_public);
    if ct_is_zero(&shared) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(shared)
}

/// Point on Ed25519 in extended twisted Edwards coordinates `(X, Y, Z, T)`.
#[derive(Clone, Copy, Debug)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// Complete unified point addition (`add-2008-hwcd-3`, `a = -1`).
    fn add(self, other: Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(ED_D2).mul(other.t);
        let z1z2 = self.z.mul(other.z);
        let d = z1z2.add(z1z2);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Dedicated extended twisted Edwards doubling (`dbl-2008-hwcd`, `a = -1`).
    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let z2 = self.z.square();
        let c = z2.add(z2);
        let d = a.neg();
        let e = self.x.add(self.y).square().sub(a).sub(b);
        let g = d.add(b);
        let f = g.sub(c);
        let h = d.sub(b);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn cselect(choice: u8, when_one: Self, when_zero: Self) -> Self {
        Self {
            x: Fe::cselect(choice, when_one.x, when_zero.x),
            y: Fe::cselect(choice, when_one.y, when_zero.y),
            z: Fe::cselect(choice, when_one.z, when_zero.z),
            t: Fe::cselect(choice, when_one.t, when_zero.t),
        }
    }

    /// Constant-time 256-bit scalar multiplication `[scalar]self`.
    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        for &byte in scalar.iter().rev() {
            for bit_idx in (0..8).rev() {
                acc = acc.double();
                let added = acc.add(self);
                let bit = (byte >> bit_idx) & 1;
                acc = Self::cselect(bit, added, acc);
            }
        }
        acc
    }

    /// Encodes this point to canonical 32-byte RFC 8032 compressed form.
    fn encode(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= x.is_negative() << 7;
        out
    }

    /// Decodes a 32-byte RFC 8032 compressed point, strictly enforcing `y < p`
    /// and rejecting `x == 0 && sign == 1`.
    fn decode(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let x_sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;

        if !le_bytes_lt(&y_bytes, &P_LE_BYTES) {
            return Err(CryptoError::InvalidKey);
        }

        let y = Fe::from_bytes_masked(&y_bytes);
        let y2 = y.square();
        let u = y2.sub(Fe::ONE);
        let v = ED_D.mul(y2).add(Fe::ONE);

        let v2 = v.square();
        let v3 = v2.mul(v);
        let v7 = v3.square().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());

        let check = v.mul(x.square());
        let check_bytes = check.to_bytes();
        if !ct_eq(&check_bytes, &u.to_bytes()) {
            if ct_eq(&check_bytes, &u.neg().to_bytes()) {
                x = x.mul(SQRT_M1);
            } else {
                return Err(CryptoError::InvalidKey);
            }
        }

        if x.is_zero() && x_sign == 1 {
            return Err(CryptoError::InvalidKey);
        }
        if x.is_negative() != x_sign {
            x = x.neg();
        }

        Ok(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

/// Derives the RFC 8032 Ed25519 32-byte public key from a 32-byte secret seed.
pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(seed);
    let scalar = clamp_ed25519_scalar(&h[..32]);
    BASE_POINT.scalar_mul(&scalar).encode()
}

/// Signs `msg` using RFC 8032 pure Ed25519 with a 32-byte secret `seed`.
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h = sha512(seed);
    let a = clamp_ed25519_scalar(&h[..32]);
    let prefix = &h[32..64];
    let public = BASE_POINT.scalar_mul(&a).encode();

    let mut r_hasher = Sha512::new();
    r_hasher.update(prefix);
    r_hasher.update(msg);
    let r = scalar_reduce_512(&r_hasher.finalize());
    let r_encoded = BASE_POINT.scalar_mul(&r).encode();

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_encoded);
    k_hasher.update(&public);
    k_hasher.update(msg);
    let k = scalar_reduce_512(&k_hasher.finalize());

    let s = scalar_mul_add(&k, &a, &r);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_encoded);
    sig[32..64].copy_from_slice(&s);
    sig
}

/// Verifies an RFC 8032 pure Ed25519 signature over `msg`.
pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError> {
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..64]);

    if !scalar_is_canonical(&s_bytes) {
        return Err(CryptoError::InvalidSignature);
    }

    let a_point = ExtPoint::decode(pubkey).map_err(|_| CryptoError::InvalidKey)?;
    let r_point = ExtPoint::decode(&r_bytes).map_err(|_| CryptoError::InvalidSignature)?;

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_bytes);
    k_hasher.update(pubkey);
    k_hasher.update(msg);
    let k = scalar_reduce_512(&k_hasher.finalize());

    let lhs = BASE_POINT.scalar_mul(&s_bytes).encode();
    let rhs = r_point.add(a_point.scalar_mul(&k)).encode();

    if ct_eq(&lhs, &rhs) {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

fn clamp_ed25519_scalar(raw: &[u8]) -> [u8; 32] {
    let mut s = [0u8; 32];
    s.copy_from_slice(raw);
    s[0] &= 248;
    s[31] &= 63;
    s[31] |= 64;
    s
}

/// Returns `true` iff little-endian 32-byte unsigned integer `a < b`.
fn le_bytes_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for (&x, &y) in a.iter().zip(b.iter()).rev() {
        if x != y {
            return x < y;
        }
    }
    false
}

/// Returns `true` iff 32-byte little-endian scalar `s < L`.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let limbs = bytes32_to_u64x4(s);
    for (&x, &y) in limbs.iter().zip(L_LIMBS.iter()).rev() {
        if x != y {
            return x < y;
        }
    }
    false
}

/// Constant-time reduction of a 512-bit little-endian integer modulo `L`.
fn scalar_reduce_512(input: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u64; 4];
    for &byte in input.iter().rev() {
        for bit_idx in (0..8).rev() {
            let bit = u64::from((byte >> bit_idx) & 1);
            let c3 = rem[2] >> 63;
            let c2 = rem[1] >> 63;
            let c1 = rem[0] >> 63;
            rem[3] = (rem[3] << 1) | c3;
            rem[2] = (rem[2] << 1) | c2;
            rem[1] = (rem[1] << 1) | c1;
            rem[0] = (rem[0] << 1) | bit;
            rem = sub_if_ge_l(rem);
        }
    }
    u64x4_to_bytes32(&rem)
}

/// Computes `(a * b + c) mod L` for 256-bit little-endian inputs where `a < L`,
/// `c < L`, and `b < 2^255`.
fn scalar_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let al = bytes32_to_u64x4(a);
    let bl = bytes32_to_u64x4(b);
    let cl = bytes32_to_u64x4(c);

    let mut acc = [0u64; 8];
    for (i, &ai) in al.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &bj) in bl.iter().enumerate() {
            let prod = u128::from(ai) * u128::from(bj) + u128::from(acc[i + j]) + carry;
            acc[i + j] = prod as u64;
            carry = prod >> 64;
        }
        acc[i + 4] = carry as u64;
    }

    let mut carry = 0u128;
    for (i, &ci) in cl.iter().enumerate() {
        let sum = u128::from(acc[i]) + u128::from(ci) + carry;
        acc[i] = sum as u64;
        carry = sum >> 64;
    }
    for slot in &mut acc[4..8] {
        let sum = u128::from(*slot) + carry;
        *slot = sum as u64;
        carry = sum >> 64;
    }

    let mut wide = [0u8; 64];
    for (chunk, &word) in wide.as_chunks_mut::<8>().0.iter_mut().zip(&acc) {
        *chunk = word.to_le_bytes();
    }
    scalar_reduce_512(&wide)
}

fn sub_if_ge_l(r: [u64; 4]) -> [u64; 4] {
    let mut diff = [0u64; 4];
    let mut borrow = 0u64;
    for ((dst, &ri), &li) in diff.iter_mut().zip(&r).zip(&L_LIMBS) {
        let (d1, b1) = ri.overflowing_sub(li);
        let (d2, b2) = d1.overflowing_sub(borrow);
        *dst = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    // borrow == 0 iff r >= L; select diff when borrow == 0, else keep r.
    let mask = borrow.wrapping_sub(1);
    [
        (r[0] & !mask) | (diff[0] & mask),
        (r[1] & !mask) | (diff[1] & mask),
        (r[2] & !mask) | (diff[2] & mask),
        (r[3] & !mask) | (diff[3] & mask),
    ]
}

fn bytes32_to_u64x4(bytes: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (slot, chunk) in out.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *slot = u64::from_le_bytes(*chunk);
    }
    out
}

fn u64x4_to_bytes32(words: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    out
}
