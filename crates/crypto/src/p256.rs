// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` NIST P-256 (`secp256r1`)
//! elliptic curve arithmetic and ECDSA-SHA256 signature verification.
//!
//! Uses 4-limb 64-bit CIOS Montgomery multiplication for both the prime field
//! `Fp` and the scalar group order `Fq`, plus Jacobian projective coordinates
//! for point addition and doubling.

use crate::ct::ct_eq;
use crate::error::CryptoError;
use crate::hmac::sha256;

/// P-256 prime modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (little-endian limbs).
const P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// `-p[0]^{-1} mod 2^64 = 1`.
const P_M0_INV: u64 = 0x0000_0000_0000_0001;

/// `R mod p = 2^256 mod p` (little-endian limbs).
const P_R: [u64; 4] = [
    0x0000_0000_0000_0001,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_fffe,
];

/// `R^2 mod p = 2^512 mod p` (little-endian limbs).
const P_R2: [u64; 4] = [
    0x0000_0000_0000_0003,
    0xffff_fffb_ffff_ffff,
    0xffff_ffff_ffff_fffe,
    0x0000_0004_ffff_fffd,
];

/// `p - 2` (for Fermat inversion in `Fp`).
const P_MINUS_2: [u64; 4] = [
    0xffff_ffff_ffff_fffd,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// P-256 curve order `n` (little-endian limbs).
const N: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// `-n[0]^{-1} mod 2^64`.
const N_M0_INV: u64 = compute_m0_inv(N[0]);

/// `R mod n = 2^256 mod n` (little-endian limbs).
const N_R: [u64; 4] = [
    0x0c46_353d_039c_daaf,
    0x4319_0552_58e8_617b,
    0x0000_0000_0000_0000,
    0x0000_0000_ffff_ffff,
];

/// `R^2 mod n = 2^512 mod n` (little-endian limbs).
const N_R2: [u64; 4] = [
    0x8324_4c95_be79_eea2,
    0x4699_799c_49bd_6fa6,
    0x2845_b239_2b6b_ec59,
    0x66e1_2d94_f3d9_5620,
];

/// `n - 2` (for Fermat inversion in `Fq`).
const N_MINUS_2: [u64; 4] = [
    0xf3b9_cac2_fc63_254f,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// Curve equation parameter `b` (standard representation, little-endian limbs).
const CURVE_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// Base point `G` x-coordinate (standard representation, little-endian limbs).
const GX: [u64; 4] = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];

/// Base point `G` y-coordinate (standard representation, little-endian limbs).
const GY: [u64; 4] = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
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
const fn cmp_u256(a: &[u64; 4], b: &[u64; 4]) -> core::cmp::Ordering {
    let mut i = 3;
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
const fn is_zero_u256(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

#[inline]
fn add_u256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

#[inline]
fn sub_u256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    (out, borrow)
}

#[inline]
fn mod_add(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = add_u256(a, b);
    if carry != 0 || cmp_u256(&sum, m) != core::cmp::Ordering::Less {
        sub_u256(&sum, m).0
    } else {
        sum
    }
}

#[inline]
fn mod_sub(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub_u256(a, b);
    if borrow != 0 {
        add_u256(&diff, m).0
    } else {
        diff
    }
}

/// 4-limb CIOS Montgomery multiplication: returns `a * b * R^{-1} mod m`.
fn mont_mul(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4], m0_inv: u64) -> [u64; 4] {
    let mut t = [0u64; 5];

    for &ai_u64 in a {
        // t += a[i] * b
        let mut carry = 0u128;
        let ai = u128::from(ai_u64);
        for j in 0..4 {
            let prod = ai * u128::from(b[j]) + u128::from(t[j]) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = u128::from(t[4]) + carry;
        t[4] = sum as u64;
        let t_hi = (sum >> 64) as u64;

        // Montgomery reduction step: u = t[0] * m0_inv mod 2^64; t = (t + u * m) / 2^64
        let u = u128::from(t[0].wrapping_mul(m0_inv));
        let mut c = (u * u128::from(m[0]) + u128::from(t[0])) >> 64;
        for j in 1..4 {
            let prod = u * u128::from(m[j]) + u128::from(t[j]) + c;
            t[j - 1] = prod as u64;
            c = prod >> 64;
        }
        let s1 = u128::from(t[4]) + c;
        t[3] = s1 as u64;
        t[4] = t_hi.wrapping_add((s1 >> 64) as u64);
    }

    let res = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || cmp_u256(&res, m) != core::cmp::Ordering::Less {
        sub_u256(&res, m).0
    } else {
        res
    }
}

fn mont_pow(
    base: &[u64; 4],
    exp: &[u64; 4],
    m: &[u64; 4],
    m0_inv: u64,
    one_mont: &[u64; 4],
) -> [u64; 4] {
    let mut acc = *one_mont;
    for limb_idx in (0..4).rev() {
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

fn be_bytes_to_u256(bytes: &[u8; 32]) -> [u64; 4] {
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
    [read(24), read(16), read(8), read(0)]
}

fn u256_to_be_bytes(v: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&v[3].to_be_bytes());
    out[8..16].copy_from_slice(&v[2].to_be_bytes());
    out[16..24].copy_from_slice(&v[1].to_be_bytes());
    out[24..32].copy_from_slice(&v[0].to_be_bytes());
    out
}

/// Element of `Fp` stored in Montgomery form (`x * R mod p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fp([u64; 4]);

impl Fp {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self(P_R);

    fn from_u256(v: [u64; 4]) -> Self {
        Self(mont_mul(&v, &P_R2, &P, P_M0_INV))
    }

    fn to_u256(self) -> [u64; 4] {
        mont_mul(&self.0, &[1, 0, 0, 0], &P, P_M0_INV)
    }

    fn is_zero(self) -> bool {
        is_zero_u256(&self.0)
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
struct Fq([u64; 4]);

impl Fq {
    fn from_u256(v: [u64; 4]) -> Self {
        let reduced = if cmp_u256(&v, &N) != core::cmp::Ordering::Less {
            sub_u256(&v, &N).0
        } else {
            v
        };
        Self(mont_mul(&reduced, &N_R2, &N, N_M0_INV))
    }

    fn to_u256(self) -> [u64; 4] {
        mont_mul(&self.0, &[1, 0, 0, 0], &N, N_M0_INV)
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
        Self::from_affine(Fp::from_u256(GX), Fp::from_u256(GY))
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

    fn to_affine_x(self) -> Option<[u64; 4]> {
        if self.is_infinity() {
            return None;
        }
        let z_inv = self.z.invert();
        let z_inv2 = z_inv.square();
        Some(self.x.mul(z_inv2).to_u256())
    }
}

/// Computes `u1 * G + u2 * Q` using Shamir's simultaneous double-and-add trick.
fn shamir_mul(u1: &[u64; 4], u2: &[u64; 4], q: JacobianPoint) -> JacobianPoint {
    let g = JacobianPoint::generator();
    let g_plus_q = g.add(q);
    let mut acc = JacobianPoint::INFINITY;

    for limb_idx in (0..4).rev() {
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

/// Parses and validates an uncompressed 65-byte SEC1 P-256 public key (`0x04 || X || Y`),
/// checking field bounds and the curve equation `Y^2 = X^3 - 3X + b (mod p)`.
pub fn parse_p256_public_key(sec1: &[u8]) -> Result<([u64; 4], [u64; 4]), CryptoError> {
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return Err(CryptoError::InvalidKey);
    }
    let mut x_bytes = [0u8; 32];
    let mut y_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&sec1[1..33]);
    y_bytes.copy_from_slice(&sec1[33..65]);
    let x = be_bytes_to_u256(&x_bytes);
    let y = be_bytes_to_u256(&y_bytes);

    if cmp_u256(&x, &P) != core::cmp::Ordering::Less
        || cmp_u256(&y, &P) != core::cmp::Ordering::Less
    {
        return Err(CryptoError::InvalidKey);
    }
    if is_zero_u256(&x) && is_zero_u256(&y) {
        return Err(CryptoError::InvalidKey);
    }

    // Verify y^2 == x^3 - 3x + b (mod p)
    let fx = Fp::from_u256(x);
    let fy = Fp::from_u256(y);
    let fb = Fp::from_u256(CURVE_B);
    let lhs = fy.square();
    let three_x = fx.double().add(fx);
    let rhs = fx.square().mul(fx).sub(three_x).add(fb);
    if lhs != rhs {
        return Err(CryptoError::InvalidKey);
    }
    Ok((x, y))
}

/// Verifies a raw `(r, s)` ECDSA-SHA256 signature over `message` against an
/// uncompressed 65-byte SEC1 P-256 public key.
pub fn ecdsa_p256_verify_raw(
    pubkey_sec1: &[u8],
    message: &[u8],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> Result<(), CryptoError> {
    let (qx, qy) = parse_p256_public_key(pubkey_sec1)?;
    let r = be_bytes_to_u256(r_bytes);
    let s = be_bytes_to_u256(s_bytes);

    if is_zero_u256(&r)
        || cmp_u256(&r, &N) != core::cmp::Ordering::Less
        || is_zero_u256(&s)
        || cmp_u256(&s, &N) != core::cmp::Ordering::Less
    {
        return Err(CryptoError::InvalidSignature);
    }

    let digest = sha256(message);
    let z = Fq::from_u256(be_bytes_to_u256(&digest));
    let r_fq = Fq::from_u256(r);
    let s_fq = Fq::from_u256(s);

    let w = s_fq.invert();
    let u1 = z.mul(w).to_u256();
    let u2 = r_fq.mul(w).to_u256();

    let q_pt = JacobianPoint::from_affine(Fp::from_u256(qx), Fp::from_u256(qy));
    let r_pt = shamir_mul(&u1, &u2, q_pt);
    let Some(x1) = r_pt.to_affine_x() else {
        return Err(CryptoError::InvalidSignature);
    };

    let v = if cmp_u256(&x1, &N) != core::cmp::Ordering::Less {
        sub_u256(&x1, &N).0
    } else {
        x1
    };

    let v_be = u256_to_be_bytes(&v);
    let r_be = u256_to_be_bytes(&r);
    if ct_eq(&v_be, &r_be) {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

/// Verifies an ASN.1 DER-encoded ECDSA-SHA256 signature (`SEQUENCE { r INTEGER, s INTEGER }`)
/// over `message` against an uncompressed 65-byte SEC1 P-256 public key.
pub fn ecdsa_p256_verify_der(
    pubkey_sec1: &[u8],
    message: &[u8],
    der_sig: &[u8],
) -> Result<(), CryptoError> {
    let (r, s) = decode_der_ecdsa_sig(der_sig)?;
    ecdsa_p256_verify_raw(pubkey_sec1, message, &r, &s)
}

fn decode_der_ecdsa_sig(der: &[u8]) -> Result<([u8; 32], [u8; 32]), CryptoError> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err(CryptoError::InvalidSignature);
    }
    let (seq_len, mut pos) = read_der_len(der, 1)?;
    if pos + seq_len != der.len() {
        return Err(CryptoError::InvalidSignature);
    }
    let (r, next) = read_der_pos_u256(der, pos)?;
    pos = next;
    let (s, end) = read_der_pos_u256(der, pos)?;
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

fn read_der_pos_u256(data: &[u8], pos: usize) -> Result<([u8; 32], usize), CryptoError> {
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
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(CryptoError::InvalidSignature);
    }
    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    Ok((out, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_r2(m: &[u64; 4]) -> [u64; 4] {
        let mut acc = [1u64, 0, 0, 0];
        for _ in 0..512 {
            acc = mod_add(&acc, &acc, m);
        }
        acc
    }

    #[test]
    fn montgomery_constants_and_generator_order_are_exact() {
        assert_eq!(P[0].wrapping_mul(P_M0_INV), u64::MAX);
        assert_eq!(N[0].wrapping_mul(N_M0_INV), u64::MAX);
        assert_eq!(P_R2, compute_r2(&P));
        assert_eq!(N_R2, compute_r2(&N));

        let g = JacobianPoint::generator();
        // Verify G is on the curve via public key parser.
        let mut g_sec1 = [0u8; 65];
        g_sec1[0] = 0x04;
        g_sec1[1..33].copy_from_slice(&u256_to_be_bytes(&GX));
        g_sec1[33..65].copy_from_slice(&u256_to_be_bytes(&GY));
        assert!(parse_p256_public_key(&g_sec1).is_ok());

        // Verify n * G == O (point at infinity) and (n - 1) * G == -G.
        let n_minus_1 = sub_u256(&N, &[1, 0, 0, 0]).0;
        let pt = shamir_mul(&n_minus_1, &[0; 4], g);
        assert_eq!(pt.to_affine_x(), Some(GX));
        assert!(pt.add(g).is_infinity());
    }

    #[test]
    fn rfc6979_p256_sha256_test_vector_verifies_and_rejects_tamper() {
        // RFC 6979 Appendix A.2.5 ECDSA-P256-SHA256("sample")
        let mut pubkey = [0u8; 65];
        pubkey[0] = 0x04;
        pubkey[1..33].copy_from_slice(&[
            0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35,
            0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e,
            0x60, 0xf2, 0x9f, 0xb6,
        ]);
        pubkey[33..65].copy_from_slice(&[
            0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28,
            0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94,
            0xd4, 0x46, 0x22, 0x99,
        ]);
        let r_rfc = [
            0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e,
            0x81, 0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8,
            0x4e, 0xaf, 0x37, 0x16,
        ];
        let s_rfc = [
            0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2,
            0x9f, 0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f,
            0x84, 0x3a, 0xcd, 0xa8,
        ];
        // Verify off-curve key is rejected.
        let mut bad_pk = pubkey;
        bad_pk[64] ^= 1;
        assert_eq!(parse_p256_public_key(&bad_pk), Err(CryptoError::InvalidKey));
        // Valid RFC 6979 A.2.5 signature verifies; flipped message/sig bit fails.
        assert_eq!(
            ecdsa_p256_verify_raw(&pubkey, b"sample", &r_rfc, &s_rfc),
            Ok(())
        );
        assert_eq!(
            ecdsa_p256_verify_raw(&pubkey, b"Sample", &r_rfc, &s_rfc),
            Err(CryptoError::InvalidSignature)
        );
        let mut bad_s = s_rfc;
        bad_s[31] ^= 1;
        assert_eq!(
            ecdsa_p256_verify_raw(&pubkey, b"sample", &r_rfc, &bad_s),
            Err(CryptoError::InvalidSignature)
        );
    }
}
