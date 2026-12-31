// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` NIST P-384 (`secp384r1`)
//! elliptic curve arithmetic and ECDSA-SHA384 / digest signature verification.
//!
//! Uses 6-limb 64-bit CIOS Montgomery multiplication for both the prime field
//! `Fp` and the scalar group order `Fq`, plus Jacobian projective coordinates
//! for point addition and doubling.

use sha2::{Digest, Sha384};

use crate::ct::ct_eq;
use crate::error::CryptoError;

/// P-384 prime modulus `p = 2^384 - 2^128 - 2^96 + 2^32 - 1` (little-endian limbs).
const P: [u64; 6] = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// `-p[0]^{-1} mod 2^64 = 2^32 + 1`.
const P_M0_INV: u64 = 0x0000_0001_0000_0001;

/// `R mod p = 2^384 mod p` (little-endian limbs).
const P_R: [u64; 6] = [
    0xffff_ffff_0000_0001,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

/// `R^2 mod p = 2^768 mod p` (little-endian limbs).
const P_R2: [u64; 6] = [
    0xffff_fffe_0000_0001,
    0x0000_0002_0000_0000,
    0xffff_fffe_0000_0000,
    0x0000_0002_0000_0000,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0000,
];

/// `p - 2` (for Fermat inversion in `Fp`).
const P_MINUS_2: [u64; 6] = [
    0x0000_0000_ffff_fffd,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// P-384 curve order `n` (little-endian limbs).
const N: [u64; 6] = [
    0xecec_196a_ccc5_2973,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// `-n[0]^{-1} mod 2^64`.
const N_M0_INV: u64 = compute_m0_inv(N[0]);

/// `R mod n = 2^384 mod n` (little-endian limbs).
const N_R: [u64; 6] = [
    0x1313_e695_333a_d68d,
    0xa7e5_f24d_b74f_5885,
    0x389c_b27e_0bc8_d220,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

/// `R^2 mod n = 2^768 mod n` (little-endian limbs).
const N_R2: [u64; 6] = [
    0x2d31_9b24_19b4_09a9,
    0xff3d_81e5_df1a_a419,
    0xbc3e_483a_fcb8_2947,
    0xd40d_4917_4aab_1cc5,
    0x3fb0_5b7a_2826_6895,
    0x0c84_ee01_2b39_bf21,
];

/// `n - 2` (for Fermat inversion in `Fq`).
const N_MINUS_2: [u64; 6] = [
    0xecec_196a_ccc5_2971,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// Curve equation parameter `b` (standard representation, little-endian limbs).
const CURVE_B: [u64; 6] = [
    0x2a85_c8ed_d3ec_2aef,
    0xc656_398d_8a2e_d19d,
    0x0314_088f_5013_875a,
    0x181d_9c6e_fe81_4112,
    0x988e_056b_e3f8_2d19,
    0xb331_2fa7_e23e_e7e4,
];

/// Base point `G` x-coordinate (standard representation, little-endian limbs).
const GX: [u64; 6] = [
    0x3a54_5e38_7276_0ab7,
    0x5502_f25d_bf55_296c,
    0x59f7_41e0_8254_2a38,
    0x6e1d_3b62_8ba7_9b98,
    0x8eb1_c71e_f320_ad74,
    0xaa87_ca22_be8b_0537,
];

/// Base point `G` y-coordinate (standard representation, little-endian limbs).
const GY: [u64; 6] = [
    0x7a43_1d7c_90ea_0e5f,
    0x0a60_b1ce_1d7e_819d,
    0xe9da_3113_b5f0_b8c0,
    0xf8f4_1dbd_289a_147c,
    0x5d9e_98bf_9292_dc29,
    0x3617_de4a_9626_2c6f,
];

const fn compute_m0_inv(m0: u64) -> u64 {
    let mut x = 1u64;
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
        i += 1;
    }
    0u64.wrapping_sub(x)
}

#[inline]
const fn cmp_u384(a: &[u64; 6], b: &[u64; 6]) -> core::cmp::Ordering {
    let mut i = 5;
    loop {
        if a[i] < b[i] {
            return core::cmp::Ordering::Less;
        }
        if a[i] > b[i] {
            return core::cmp::Ordering::Greater;
        }
        if i == 0 {
            return core::cmp::Ordering::Equal;
        }
        i -= 1;
    }
}

#[inline]
const fn is_zero_u384(a: &[u64; 6]) -> bool {
    (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) == 0
}

#[inline]
fn add_u384(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut carry = 0u128;
    for i in 0..6 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

#[inline]
fn sub_u384(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut borrow = 0u64;
    for i in 0..6 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    (out, borrow)
}

#[inline]
fn mod_add(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let (sum, carry) = add_u384(a, b);
    if carry != 0 || cmp_u384(&sum, m) != core::cmp::Ordering::Less {
        sub_u384(&sum, m).0
    } else {
        sum
    }
}

#[inline]
fn mod_sub(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let (diff, borrow) = sub_u384(a, b);
    if borrow != 0 {
        add_u384(&diff, m).0
    } else {
        diff
    }
}

/// 6-limb CIOS Montgomery multiplication: returns `a * b * R^{-1} mod m`.
fn mont_mul(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6], m0_inv: u64) -> [u64; 6] {
    let mut t = [0u64; 7];

    for &ai_u64 in a {
        // t += a[i] * b
        let mut carry = 0u128;
        let ai = u128::from(ai_u64);
        for j in 0..6 {
            let prod = ai * u128::from(b[j]) + u128::from(t[j]) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = u128::from(t[6]) + carry;
        t[6] = sum as u64;
        let t_hi = (sum >> 64) as u64;

        // Montgomery reduction step: u = t[0] * m0_inv mod 2^64; t = (t + u * m) / 2^64
        let u = u128::from(t[0].wrapping_mul(m0_inv));
        let mut c = (u * u128::from(m[0]) + u128::from(t[0])) >> 64;
        for j in 1..6 {
            let prod = u * u128::from(m[j]) + u128::from(t[j]) + c;
            t[j - 1] = prod as u64;
            c = prod >> 64;
        }
        let s1 = u128::from(t[6]) + c;
        t[5] = s1 as u64;
        t[6] = t_hi.wrapping_add((s1 >> 64) as u64);
    }

    let res = [t[0], t[1], t[2], t[3], t[4], t[5]];
    if t[6] != 0 || cmp_u384(&res, m) != core::cmp::Ordering::Less {
        sub_u384(&res, m).0
    } else {
        res
    }
}

fn mont_pow(
    base: &[u64; 6],
    exp: &[u64; 6],
    m: &[u64; 6],
    m0_inv: u64,
    one_mont: &[u64; 6],
) -> [u64; 6] {
    let mut acc = *one_mont;
    for limb_idx in (0..6).rev() {
        let word = exp[limb_idx];
        for bit in (0..64).rev() {
            acc = mont_mul(&acc, &acc, m, m0_inv);
            if ((word >> bit) & 1) != 0 {
                acc = mont_mul(&acc, base, m, m0_inv);
            }
        }
    }
    acc
}

fn be_bytes_to_u384(bytes: &[u8; 48]) -> [u64; 6] {
    let read = |off: usize| {
        u64::from_be_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ])
    };
    [read(40), read(32), read(24), read(16), read(8), read(0)]
}

fn u384_to_be_bytes(v: &[u64; 6]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&v[5].to_be_bytes());
    out[8..16].copy_from_slice(&v[4].to_be_bytes());
    out[16..24].copy_from_slice(&v[3].to_be_bytes());
    out[24..32].copy_from_slice(&v[2].to_be_bytes());
    out[32..40].copy_from_slice(&v[1].to_be_bytes());
    out[40..48].copy_from_slice(&v[0].to_be_bytes());
    out
}

/// Element of `Fp` stored in Montgomery form (`x * R mod p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fp([u64; 6]);

impl Fp {
    const ZERO: Self = Self([0; 6]);
    const ONE: Self = Self(P_R);

    fn from_u384(v: [u64; 6]) -> Self {
        Self(mont_mul(&v, &P_R2, &P, P_M0_INV))
    }

    fn to_u384(self) -> [u64; 6] {
        mont_mul(&self.0, &[1, 0, 0, 0, 0, 0], &P, P_M0_INV)
    }

    fn is_zero(self) -> bool {
        is_zero_u384(&self.0)
    }

    fn add(self, rhs: Self) -> Self {
        Self(mod_add(&self.0, &rhs.0, &P))
    }

    fn sub(self, rhs: Self) -> Self {
        Self(mod_sub(&self.0, &rhs.0, &P))
    }

    fn double(self) -> Self {
        self.add(self)
    }

    fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(&self.0, &rhs.0, &P, P_M0_INV))
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn invert(self) -> Self {
        Self(mont_pow(&self.0, &P_MINUS_2, &P, P_M0_INV, &P_R))
    }
}

/// Element of scalar field `Fq` (`mod n`) stored in Montgomery form (`x * R mod n`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fq([u64; 6]);

impl Fq {
    fn from_u384(v: [u64; 6]) -> Self {
        let reduced = if cmp_u384(&v, &N) != core::cmp::Ordering::Less {
            sub_u384(&v, &N).0
        } else {
            v
        };
        Self(mont_mul(&reduced, &N_R2, &N, N_M0_INV))
    }

    fn to_u384(self) -> [u64; 6] {
        mont_mul(&self.0, &[1, 0, 0, 0, 0, 0], &N, N_M0_INV)
    }

    fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(&self.0, &rhs.0, &N, N_M0_INV))
    }

    fn invert(self) -> Self {
        Self(mont_pow(&self.0, &N_MINUS_2, &N, N_M0_INV, &N_R))
    }
}

/// Jacobian projective point `(X, Y, Z)` representing `(X/Z^2, Y/Z^3)` (infinity when `Z == 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JacobianPoint {
    x: Fp,
    y: Fp,
    z: Fp,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: Fp::ONE,
        y: Fp::ONE,
        z: Fp::ZERO,
    };

    fn from_affine(x: Fp, y: Fp) -> Self {
        Self { x, y, z: Fp::ONE }
    }

    fn generator() -> Self {
        Self::from_affine(Fp::from_u384(GX), Fp::from_u384(GY))
    }

    fn is_infinity(self) -> bool {
        self.z.is_zero()
    }

    /// Jacobian doubling for short Weierstrass curves with `a = -3` (dbl-2001-b).
    fn double(self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x.mul(gamma);
        let x_minus_d = self.x.sub(delta);
        let x_plus_d = self.x.add(delta);
        let prod = x_minus_d.mul(x_plus_d);
        let alpha = prod.double().add(prod); // 3 * (X - Z^2) * (X + Z^2)

        let four_beta = beta.double().double();
        let eight_beta = four_beta.double();
        let x3 = alpha.square().sub(eight_beta);

        let y_plus_z_sq = self.y.add(self.z).square();
        let z3 = y_plus_z_sq.sub(gamma).sub(delta);

        let gamma_sq = gamma.square();
        let eight_gamma_sq = gamma_sq.double().double().double();
        let y3 = alpha.mul(four_beta.sub(x3)).sub(eight_gamma_sq);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete Jacobian addition handling identity, doubling, and inverses.
    fn add(self, rhs: Self) -> Self {
        if self.is_infinity() {
            return rhs;
        }
        if rhs.is_infinity() {
            return self;
        }
        let z1z1 = self.z.square();
        let z2z2 = rhs.z.square();
        let u1 = self.x.mul(z2z2);
        let u2 = rhs.x.mul(z1z1);
        let s1 = self.y.mul(rhs.z).mul(z2z2);
        let s2 = rhs.y.mul(self.z).mul(z1z1);

        let h = u2.sub(u1);
        let r = s2.sub(s1);
        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            }
            return Self::INFINITY;
        }

        let hh = h.square();
        let hhh = hh.mul(h);
        let v = u1.mul(hh);

        let x3 = r.square().sub(hhh).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(rhs.z).mul(h);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn to_affine(self) -> Option<([u64; 6], [u64; 6])> {
        if self.is_infinity() {
            return None;
        }
        let z_inv = self.z.invert();
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(z_inv);
        Some((self.x.mul(z_inv2).to_u384(), self.y.mul(z_inv3).to_u384()))
    }

    fn to_affine_x(self) -> Option<[u64; 6]> {
        self.to_affine().map(|(x, _)| x)
    }
}

/// Computes `u1 * G + u2 * Q` using Shamir's simultaneous double-and-add trick.
fn shamir_mul(u1: &[u64; 6], u2: &[u64; 6], q: JacobianPoint) -> JacobianPoint {
    let g = JacobianPoint::generator();
    let g_plus_q = g.add(q);
    let mut acc = JacobianPoint::INFINITY;

    for limb_idx in (0..6).rev() {
        let w1 = u1[limb_idx];
        let w2 = u2[limb_idx];
        for bit in (0..64).rev() {
            acc = acc.double();
            let b1 = ((w1 >> bit) & 1) != 0;
            let b2 = ((w2 >> bit) & 1) != 0;
            match (b1, b2) {
                (true, true) => acc = acc.add(g_plus_q),
                (true, false) => acc = acc.add(g),
                (false, true) => acc = acc.add(q),
                (false, false) => {}
            }
        }
    }
    acc
}

/// Parses and validates an uncompressed 97-byte SEC1 P-384 public key (`0x04 || X || Y`),
/// checking field bounds (`x < p`, `y < p`) and the curve equation `Y^2 = X^3 - 3X + b (mod p)`.
pub fn parse_p384_public_key(sec1: &[u8]) -> Result<([u64; 6], [u64; 6]), CryptoError> {
    if sec1.len() != 97 || sec1[0] != 0x04 {
        return Err(CryptoError::InvalidKey);
    }
    let mut x_bytes = [0u8; 48];
    let mut y_bytes = [0u8; 48];
    x_bytes.copy_from_slice(&sec1[1..49]);
    y_bytes.copy_from_slice(&sec1[49..97]);
    let x = be_bytes_to_u384(&x_bytes);
    let y = be_bytes_to_u384(&y_bytes);

    if cmp_u384(&x, &P) != core::cmp::Ordering::Less
        || cmp_u384(&y, &P) != core::cmp::Ordering::Less
    {
        return Err(CryptoError::InvalidKey);
    }
    if is_zero_u384(&x) && is_zero_u384(&y) {
        return Err(CryptoError::InvalidKey);
    }

    // Verify y^2 == x^3 - 3x + b (mod p)
    let fx = Fp::from_u384(x);
    let fy = Fp::from_u384(y);
    let fb = Fp::from_u384(CURVE_B);
    let lhs = fy.square();
    let three_x = fx.double().add(fx);
    let rhs = fx.square().mul(fx).sub(three_x).add(fb);
    if lhs != rhs {
        return Err(CryptoError::InvalidKey);
    }
    Ok((x, y))
}

/// Verifies a raw `(r, s)` ECDSA signature over a precomputed message `digest`
/// against an uncompressed 97-byte SEC1 P-384 public key.
///
/// Per FIPS 186-4 Section 6.4, digests longer than 48 bytes are truncated to
/// their leftmost 48 bytes, while shorter non-empty digests (such as SHA-256)
/// are right-aligned (zero-padded on the left).
pub fn ecdsa_p384_verify_digest_raw(
    pubkey: &[u8; 97],
    digest: &[u8],
    r_be: &[u8; 48],
    s_be: &[u8; 48],
) -> Result<(), CryptoError> {
    let (qx, qy) = parse_p384_public_key(pubkey)?;
    let r = be_bytes_to_u384(r_be);
    let s = be_bytes_to_u384(s_be);

    if digest.is_empty()
        || is_zero_u384(&r)
        || cmp_u384(&r, &N) != core::cmp::Ordering::Less
        || is_zero_u384(&s)
        || cmp_u384(&s, &N) != core::cmp::Ordering::Less
    {
        return Err(CryptoError::InvalidSignature);
    }

    let mut z_bytes = [0u8; 48];
    if digest.len() >= 48 {
        z_bytes.copy_from_slice(&digest[..48]);
    } else {
        z_bytes[48 - digest.len()..].copy_from_slice(digest);
    }

    let z = Fq::from_u384(be_bytes_to_u384(&z_bytes));
    let r_fq = Fq::from_u384(r);
    let s_fq = Fq::from_u384(s);

    let w = s_fq.invert();
    let u1 = z.mul(w).to_u384();
    let u2 = r_fq.mul(w).to_u384();

    let q_pt = JacobianPoint::from_affine(Fp::from_u384(qx), Fp::from_u384(qy));
    let r_pt = shamir_mul(&u1, &u2, q_pt);
    let Some(x1) = r_pt.to_affine_x() else {
        return Err(CryptoError::InvalidSignature);
    };

    let v = if cmp_u384(&x1, &N) != core::cmp::Ordering::Less {
        sub_u384(&x1, &N).0
    } else {
        x1
    };

    let v_be = u384_to_be_bytes(&v);
    let r_canon = u384_to_be_bytes(&r);
    if ct_eq(&v_be, &r_canon) {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

/// Verifies an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { r INTEGER, s INTEGER }`)
/// over a precomputed message `digest` against an uncompressed 97-byte SEC1 P-384 public key.
pub fn ecdsa_p384_verify_digest_der(
    pubkey: &[u8; 97],
    digest: &[u8],
    der_sig: &[u8],
) -> Result<(), CryptoError> {
    let (r, s) = decode_der_ecdsa_sig(der_sig)?;
    ecdsa_p384_verify_digest_raw(pubkey, digest, &r, &s)
}

/// Verifies a raw `(r, s)` ECDSA-SHA384 signature over `message` against an
/// uncompressed 97-byte SEC1 P-384 public key.
pub fn ecdsa_p384_verify_raw(
    pubkey: &[u8; 97],
    message: &[u8],
    r_be: &[u8; 48],
    s_be: &[u8; 48],
) -> Result<(), CryptoError> {
    let digest: [u8; 48] = Sha384::digest(message).into();
    ecdsa_p384_verify_digest_raw(pubkey, &digest, r_be, s_be)
}

/// Verifies an ASN.1 DER-encoded ECDSA-SHA384 signature (`SEQUENCE { r INTEGER, s INTEGER }`)
/// over `message` against an uncompressed 97-byte SEC1 P-384 public key.
pub fn ecdsa_p384_verify_der(
    pubkey: &[u8; 97],
    message: &[u8],
    der_sig: &[u8],
) -> Result<(), CryptoError> {
    let digest: [u8; 48] = Sha384::digest(message).into();
    ecdsa_p384_verify_digest_der(pubkey, &digest, der_sig)
}

fn decode_der_ecdsa_sig(der: &[u8]) -> Result<([u8; 48], [u8; 48]), CryptoError> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err(CryptoError::InvalidSignature);
    }
    let (seq_len, mut pos) = read_der_len(der, 1)?;
    if pos + seq_len != der.len() {
        return Err(CryptoError::InvalidSignature);
    }
    let (r, next) = read_der_pos_u384(der, pos)?;
    pos = next;
    let (s, end) = read_der_pos_u384(der, pos)?;
    if end != der.len() {
        return Err(CryptoError::InvalidSignature);
    }
    Ok((r, s))
}

fn read_der_len(data: &[u8], pos: usize) -> Result<(usize, usize), CryptoError> {
    let first = *data.get(pos).ok_or(CryptoError::InvalidSignature)?;
    if first & 0x80 == 0 {
        Ok((usize::from(first), pos + 1))
    } else if first == 0x81 {
        let len = *data.get(pos + 1).ok_or(CryptoError::InvalidSignature)?;
        if len < 128 {
            return Err(CryptoError::InvalidSignature);
        }
        Ok((usize::from(len), pos + 2))
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

fn read_der_pos_u384(data: &[u8], pos: usize) -> Result<([u8; 48], usize), CryptoError> {
    if data.get(pos) != Some(&0x02) {
        return Err(CryptoError::InvalidSignature);
    }
    let (len, start) = read_der_len(data, pos + 1)?;
    let end = start
        .checked_add(len)
        .ok_or(CryptoError::InvalidSignature)?;
    let raw = data.get(start..end).ok_or(CryptoError::InvalidSignature)?;
    if raw.is_empty() || (raw[0] & 0x80) != 0 {
        return Err(CryptoError::InvalidSignature);
    }
    // Enforce minimal DER integer encoding (no unnecessary leading 0x00).
    let trimmed = if raw.len() > 1 && raw[0] == 0x00 {
        if (raw[1] & 0x80) == 0 {
            return Err(CryptoError::InvalidSignature);
        }
        &raw[1..]
    } else {
        raw
    };
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err(CryptoError::InvalidSignature);
    }
    let mut out = [0u8; 48];
    out[48 - trimmed.len()..].copy_from_slice(trimmed);
    Ok((out, end))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::hmac::sha256;

    fn compute_pow2_mod(m: &[u64; 6], exp: usize) -> [u64; 6] {
        let mut acc = [1u64, 0, 0, 0, 0, 0];
        for _ in 0..exp {
            acc = mod_add(&acc, &acc, m);
        }
        acc
    }

    fn encode_der_sig(r: &[u8; 48], s: &[u8; 48]) -> Vec<u8> {
        let encode_int = |bytes: &[u8; 48]| -> Vec<u8> {
            let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(47);
            let slice = &bytes[first_nz..];
            let mut out = Vec::with_capacity(slice.len() + 3);
            out.push(0x02);
            if (slice[0] & 0x80) != 0 {
                out.push((slice.len() + 1) as u8);
                out.push(0x00);
            } else {
                out.push(slice.len() as u8);
            }
            out.extend_from_slice(slice);
            out
        };
        let r_enc = encode_int(r);
        let s_enc = encode_int(s);
        let mut seq = Vec::with_capacity(2 + r_enc.len() + s_enc.len());
        seq.push(0x30);
        seq.push((r_enc.len() + s_enc.len()) as u8);
        seq.extend_from_slice(&r_enc);
        seq.extend_from_slice(&s_enc);
        seq
    }

    #[test]
    fn montgomery_constants_and_generator_order_are_exact() {
        assert_eq!(P[0].wrapping_mul(P_M0_INV), u64::MAX);
        assert_eq!(N[0].wrapping_mul(N_M0_INV), u64::MAX);
        assert_eq!(P_M0_INV, compute_m0_inv(P[0]));
        assert_eq!(P_R, compute_pow2_mod(&P, 384));
        assert_eq!(P_R2, compute_pow2_mod(&P, 768));
        assert_eq!(N_R, compute_pow2_mod(&N, 384));
        assert_eq!(N_R2, compute_pow2_mod(&N, 768));

        // Field & scalar inversion round-trips.
        let gx_fp = Fp::from_u384(GX);
        assert_eq!(gx_fp.to_u384(), GX);
        assert_eq!(gx_fp.mul(gx_fp.invert()), Fp::ONE);
        let gx_fq = Fq::from_u384(GX);
        assert_eq!(gx_fq.mul(gx_fq.invert()).to_u384(), [1, 0, 0, 0, 0, 0]);

        // Verify G is on the curve via public key parser.
        let mut g_sec1 = [0u8; 97];
        g_sec1[0] = 0x04;
        g_sec1[1..49].copy_from_slice(&u384_to_be_bytes(&GX));
        g_sec1[49..97].copy_from_slice(&u384_to_be_bytes(&GY));
        assert_eq!(parse_p384_public_key(&g_sec1), Ok((GX, GY)));

        // Verify 1*G == G, 2*G == G.double(), 3*G == 2*G + G.
        let g = JacobianPoint::generator();
        let one = [1, 0, 0, 0, 0, 0];
        let two = [2, 0, 0, 0, 0, 0];
        let three = [3, 0, 0, 0, 0, 0];
        let zero = [0; 6];
        assert_eq!(shamir_mul(&one, &zero, g).to_affine(), Some((GX, GY)));
        assert_eq!(
            shamir_mul(&two, &zero, g).to_affine(),
            g.double().to_affine()
        );
        assert_eq!(
            shamir_mul(&three, &zero, g).to_affine(),
            g.double().add(g).to_affine()
        );

        // Verify (n - 1)*G == -G and n*G == infinity.
        let n_minus_1 = sub_u384(&N, &one).0;
        let neg_gy = sub_u384(&P, &GY).0;
        let pt = shamir_mul(&n_minus_1, &zero, g);
        assert_eq!(pt.to_affine(), Some((GX, neg_gy)));
        assert!(pt.add(g).is_infinity());
        assert!(shamir_mul(&N, &zero, g).is_infinity());
    }

    #[test]
    fn rfc6979_p384_sha384_and_sha256_vectors_verify_and_reject_tamper() {
        // RFC 6979 Appendix A.2.6 (ECDSA P-384, message = "sample").
        let mut pubkey = [0u8; 97];
        pubkey[0] = 0x04;
        pubkey[1..49].copy_from_slice(&[
            0xec, 0x3a, 0x4e, 0x41, 0x5b, 0x4e, 0x19, 0xa4, 0x56, 0x86, 0x18, 0x02, 0x9f, 0x42,
            0x7f, 0xa5, 0xda, 0x9a, 0x8b, 0xc4, 0xae, 0x92, 0xe0, 0x2e, 0x06, 0xaa, 0xe5, 0x28,
            0x6b, 0x30, 0x0c, 0x64, 0xde, 0xf8, 0xf0, 0xea, 0x90, 0x55, 0x86, 0x60, 0x64, 0xa2,
            0x54, 0x51, 0x54, 0x80, 0xbc, 0x13,
        ]);
        pubkey[49..97].copy_from_slice(&[
            0x80, 0x15, 0xd9, 0xb7, 0x2d, 0x7d, 0x57, 0x24, 0x4e, 0xa8, 0xef, 0x9a, 0xc0, 0xc6,
            0x21, 0x89, 0x67, 0x08, 0xa5, 0x93, 0x67, 0xf9, 0xdf, 0xb9, 0xf5, 0x4c, 0xa8, 0x4b,
            0x3f, 0x1c, 0x9d, 0xb1, 0x28, 0x8b, 0x23, 0x1c, 0x3a, 0xe0, 0xd4, 0xfe, 0x73, 0x44,
            0xfd, 0x25, 0x33, 0x26, 0x47, 0x20,
        ]);

        // SHA-384("sample") signature (RFC 6979 A.2.6).
        let r_sha384 = [
            0x94, 0xed, 0xbb, 0x92, 0xa5, 0xec, 0xb8, 0xaa, 0xd4, 0x73, 0x6e, 0x56, 0xc6, 0x91,
            0x91, 0x6b, 0x3f, 0x88, 0x14, 0x06, 0x66, 0xce, 0x9f, 0xa7, 0x3d, 0x64, 0xc4, 0xea,
            0x95, 0xad, 0x13, 0x3c, 0x81, 0xa6, 0x48, 0x15, 0x2e, 0x44, 0xac, 0xf9, 0x6e, 0x36,
            0xdd, 0x1e, 0x80, 0xfa, 0xbe, 0x46,
        ];
        let s_sha384 = [
            0x99, 0xef, 0x4a, 0xeb, 0x15, 0xf1, 0x78, 0xce, 0xa1, 0xfe, 0x40, 0xdb, 0x26, 0x03,
            0x13, 0x8f, 0x13, 0x0e, 0x74, 0x0a, 0x19, 0x62, 0x45, 0x26, 0x20, 0x3b, 0x63, 0x51,
            0xd0, 0xa3, 0xa9, 0x4f, 0xa3, 0x29, 0xc1, 0x45, 0x78, 0x6e, 0x67, 0x9e, 0x7b, 0x82,
            0xc7, 0x1a, 0x38, 0x62, 0x8a, 0xc8,
        ];

        // SHA-256("sample") signature (RFC 6979 A.2.6).
        let r_sha256 = [
            0x21, 0xb1, 0x3d, 0x1e, 0x01, 0x3c, 0x7f, 0xa1, 0x39, 0x2d, 0x03, 0xc5, 0xf9, 0x9a,
            0xf8, 0xb3, 0x0c, 0x57, 0x0c, 0x6f, 0x98, 0xd4, 0xea, 0x8e, 0x35, 0x4b, 0x63, 0xa2,
            0x1d, 0x3d, 0xaa, 0x33, 0xbd, 0xe1, 0xe8, 0x88, 0xe6, 0x33, 0x55, 0xd9, 0x2f, 0xa2,
            0xb3, 0xc3, 0x6d, 0x8f, 0xb2, 0xcd,
        ];
        let s_sha256 = [
            0xf3, 0xaa, 0x44, 0x3f, 0xb1, 0x07, 0x74, 0x5b, 0xf4, 0xbd, 0x77, 0xcb, 0x38, 0x91,
            0x67, 0x46, 0x32, 0x06, 0x8a, 0x10, 0xca, 0x67, 0xe3, 0xd4, 0x5d, 0xb2, 0x26, 0x6f,
            0xa7, 0xd1, 0xfe, 0xeb, 0xef, 0xdc, 0x63, 0xec, 0xcd, 0x1a, 0xc4, 0x2e, 0xc0, 0xcb,
            0x86, 0x68, 0xa4, 0xfa, 0x0a, 0xb0,
        ];

        assert!(parse_p384_public_key(&pubkey).is_ok());

        // Off-curve, wrong-tag, wrong-length, and out-of-range public keys rejected.
        let mut bad_pk = pubkey;
        bad_pk[96] ^= 1;
        assert_eq!(parse_p384_public_key(&bad_pk), Err(CryptoError::InvalidKey));
        let mut bad_tag = pubkey;
        bad_tag[0] = 0x02;
        assert_eq!(
            parse_p384_public_key(&bad_tag),
            Err(CryptoError::InvalidKey)
        );
        assert_eq!(
            parse_p384_public_key(&pubkey[..96]),
            Err(CryptoError::InvalidKey)
        );
        let mut x_eq_p = pubkey;
        x_eq_p[1..49].copy_from_slice(&u384_to_be_bytes(&P));
        assert_eq!(parse_p384_public_key(&x_eq_p), Err(CryptoError::InvalidKey));

        // Valid SHA-384 raw & DER signatures verify.
        assert_eq!(
            ecdsa_p384_verify_raw(&pubkey, b"sample", &r_sha384, &s_sha384),
            Ok(())
        );
        let der_384 = encode_der_sig(&r_sha384, &s_sha384);
        assert_eq!(ecdsa_p384_verify_der(&pubkey, b"sample", &der_384), Ok(()));

        // Valid SHA-256 digest-level raw & DER signatures verify.
        let d256 = sha256(b"sample");
        assert_eq!(
            ecdsa_p384_verify_digest_raw(&pubkey, &d256, &r_sha256, &s_sha256),
            Ok(())
        );
        let der_256 = encode_der_sig(&r_sha256, &s_sha256);
        assert_eq!(
            ecdsa_p384_verify_digest_der(&pubkey, &d256, &der_256),
            Ok(())
        );

        // Tampered message, tampered s, zero/out-of-range scalars, and trailing DER rejected.
        assert_eq!(
            ecdsa_p384_verify_raw(&pubkey, b"Sample", &r_sha384, &s_sha384),
            Err(CryptoError::InvalidSignature)
        );
        let mut bad_s = s_sha384;
        bad_s[47] ^= 1;
        assert_eq!(
            ecdsa_p384_verify_raw(&pubkey, b"sample", &r_sha384, &bad_s),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            ecdsa_p384_verify_raw(&pubkey, b"sample", &[0u8; 48], &s_sha384),
            Err(CryptoError::InvalidSignature)
        );
        let n_be = u384_to_be_bytes(&N);
        assert_eq!(
            ecdsa_p384_verify_raw(&pubkey, b"sample", &n_be, &s_sha384),
            Err(CryptoError::InvalidSignature)
        );
        let mut bad_der = der_384.clone();
        bad_der.push(0x00);
        assert_eq!(
            ecdsa_p384_verify_der(&pubkey, b"sample", &bad_der),
            Err(CryptoError::InvalidSignature)
        );
    }
}
