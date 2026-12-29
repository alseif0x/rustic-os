// SPDX-License-Identifier: Apache-2.0
//! Optional FIDO2 / WebAuthn CTAP2 [`Fido2AuthenticatorRegistry`] verifying real
//! `rustic_crypto::p256` ECDSA assertions over `authenticator_data || sha256(client_data_json)`
//! with `rp_id_hash` checks, `UserPresence`/`UserVerification` flags, strictly monotonic
//! `sign_count` anti-cloning detection (`CloneSuspected`), and graceful password fallback
//! when no hardware security key is present.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use rustic_crypto::p256::{
    ecdsa_p256_verify_der, ecdsa_p256_verify_raw, p256_derive_scalar_bytes,
    p256_public_from_secret, parse_p256_public_key,
};
use rustic_crypto::{hmac_sha256, sha256};

use super::{
    IdentityVaultError, MAX_ACCOUNT_ID_LEN, MAX_PASSKEYS_PER_ACCOUNT, validate_ident_token,
    validate_origin, zeroize_bytes,
};

/// WebAuthn authenticator data flag: User Presence (UP, bit 0).
pub const FLAG_UP: u8 = 0x01;
/// WebAuthn authenticator data flag: User Verification (UV, bit 2).
pub const FLAG_UV: u8 = 0x04;
/// WebAuthn authenticator data flag: Backup Eligibility (BE, bit 3).
pub const FLAG_BE: u8 = 0x08;
/// WebAuthn authenticator data flag: Backup State (BS, bit 4).
pub const FLAG_BS: u8 = 0x10;
/// WebAuthn authenticator data flag: Attested Credential Data included (AT, bit 6).
pub const FLAG_AT: u8 = 0x40;

const MIN_AUTH_DATA_LEN: usize = 37;
const MAX_PASSKEY_CRED_ID_LEN: usize = 64;

/// P-256 curve group order `n` (little-endian 64-bit limbs).
const P256_N: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// `n - 2` for Fermat inversion in `Fq`.
const P256_N_MINUS_2: [u64; 4] = [
    0xf3b9_cac2_fc63_254f,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// Physical or platform transport used by a FIDO2 authenticator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthenticatorTransport {
    UsbHid,
    Nfc,
    Ble,
    InternalPlatform,
    SoftwareTestToken,
}

impl AuthenticatorTransport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UsbHid => "usb_hid",
            Self::Nfc => "nfc",
            Self::Ble => "ble",
            Self::InternalPlatform => "internal_platform",
            Self::SoftwareTestToken => "software_test_token",
        }
    }
}

/// User interaction requirement for WebAuthn assertion verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerificationRequirement {
    /// Requires `FLAG_UP` (physical touch / user presence).
    PresenceOnly,
    /// Requires both `FLAG_UP` and `FLAG_UV` (PIN/biometric verification).
    UserVerificationRequired,
}

/// Policy controlling behavior when no hardware security key is present.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FallbackPolicy {
    /// Gracefully falls back to local password/vault authentication when no key is attached.
    AllowPasswordFallback,
    /// Fails closed with [`IdentityVaultError::HardwareKeyUnavailable`].
    RequireHardwareKey,
}

/// P-256 ECDSA assertion signature encoding (raw `(r, s)` or ASN.1 DER).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fido2Signature {
    Raw { r: [u8; 32], s: [u8; 32] },
    Der(Vec<u8>),
}

/// WebAuthn CTAP2 assertion payload submitted for verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Fido2Signature,
}

/// Registered FIDO2 / passkey public credential bound to one account and relying party.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fido2CredentialRecord {
    pub credential_id: Vec<u8>,
    pub account_id: String,
    pub rp_id: String,
    pub rp_id_hash: [u8; 32],
    pub public_key_sec1: [u8; 65],
    pub sign_count: u32,
    pub transport: AuthenticatorTransport,
    pub label: String,
    pub cloned_flagged: bool,
    pub registered_tick: u64,
}

/// Result of a cryptographically verified WebAuthn P-256 assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionOutcome {
    pub account_id: String,
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub previous_sign_count: u32,
    pub new_sign_count: u32,
    pub user_present: bool,
    pub user_verified: bool,
}

/// Result of optional FIDO2 authentication with graceful fallback support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDecision {
    VerifiedWithPasskey(AssertionOutcome),
    FallbackToPassword {
        reason: &'static str,
        hardware_key_present: bool,
    },
}

/// Registry storing account-scoped P-256 passkey / security-key credentials.
#[derive(Clone, Debug, Default)]
pub struct Fido2AuthenticatorRegistry {
    credentials: Vec<Fido2CredentialRecord>,
}

impl Fido2AuthenticatorRegistry {
    pub const fn new() -> Self {
        Self {
            credentials: Vec::new(),
        }
    }

    /// Total registered passkeys across all accounts.
    pub fn total_registered(&self) -> usize {
        self.credentials.len()
    }

    /// Count of credentials currently flagged for suspected cloning.
    pub fn cloned_alert_count(&self) -> usize {
        self.credentials.iter().filter(|c| c.cloned_flagged).count()
    }

    /// Lists registered passkey public records scoped strictly to `account_id`.
    pub fn list_for_account(&self, account_id: &str) -> Vec<&Fido2CredentialRecord> {
        self.credentials
            .iter()
            .filter(|c| c.account_id == account_id)
            .collect()
    }

    /// Registers a validated uncompressed 65-byte SEC1 NIST P-256 passkey for `(account_id, rp_id)`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_credential(
        &mut self,
        account_id: &str,
        rp_id: &str,
        credential_id: &[u8],
        public_key_sec1: [u8; 65],
        initial_sign_count: u32,
        transport: AuthenticatorTransport,
        label: &str,
        tick: u64,
    ) -> Result<(), IdentityVaultError> {
        let acct = validate_ident_token(
            account_id,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        let rp = validate_origin(rp_id)?;
        if credential_id.is_empty() || credential_id.len() > MAX_PASSKEY_CRED_ID_LEN {
            return Err(IdentityVaultError::InvalidCredentialId);
        }
        parse_p256_public_key(&public_key_sec1)
            .map_err(|_| IdentityVaultError::InvalidPublicKey)?;

        if self
            .credentials
            .iter()
            .any(|c| c.credential_id.as_slice() == credential_id)
        {
            return Err(IdentityVaultError::PasskeyAlreadyRegistered);
        }
        let acct_count = self
            .credentials
            .iter()
            .filter(|c| c.account_id == acct)
            .count();
        if acct_count >= MAX_PASSKEYS_PER_ACCOUNT {
            return Err(IdentityVaultError::PasskeyCapacityExceeded);
        }

        let clean_label: String = label
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        self.credentials.push(Fido2CredentialRecord {
            credential_id: credential_id.to_vec(),
            account_id: String::from(acct),
            rp_id: String::from(rp),
            rp_id_hash: sha256(rp.as_bytes()),
            public_key_sec1,
            sign_count: initial_sign_count,
            transport,
            label: clean_label,
            cloned_flagged: false,
            registered_tick: tick,
        });
        Ok(())
    }

    /// Verifies a real P-256 WebAuthn assertion over `authenticator_data || sha256(client_data_json)`.
    pub fn verify_assertion(
        &mut self,
        account_id: &str,
        expected_rp_id: &str,
        expected_challenge: &str,
        requirement: VerificationRequirement,
        assertion: &WebAuthnAssertion,
    ) -> Result<AssertionOutcome, IdentityVaultError> {
        let acct = validate_ident_token(
            account_id,
            MAX_ACCOUNT_ID_LEN,
            IdentityVaultError::InvalidAccountId,
        )?;
        let rp = validate_origin(expected_rp_id)?;
        let challenge = expected_challenge.trim();
        if challenge.is_empty() {
            return Err(IdentityVaultError::ChallengeMismatch);
        }
        if assertion.authenticator_data.len() < MIN_AUTH_DATA_LEN {
            return Err(IdentityVaultError::InvalidAuthenticatorData);
        }

        let rec = self
            .credentials
            .iter_mut()
            .find(|c| c.credential_id == assertion.credential_id)
            .ok_or(IdentityVaultError::PasskeyNotFound)?;

        if rec.account_id != acct {
            return Err(IdentityVaultError::CrossAccountAccessDenied);
        }
        if rec.rp_id != rp {
            return Err(IdentityVaultError::RpIdMismatch);
        }

        let expected_rp_hash = sha256(rp.as_bytes());
        if assertion.authenticator_data[..32] != expected_rp_hash
            || rec.rp_id_hash != expected_rp_hash
        {
            return Err(IdentityVaultError::RpIdMismatch);
        }

        let flags = assertion.authenticator_data[32];
        let user_present = (flags & FLAG_UP) != 0;
        let user_verified = (flags & FLAG_UV) != 0;
        if !user_present {
            return Err(IdentityVaultError::UserPresenceRequired);
        }
        if requirement == VerificationRequirement::UserVerificationRequired && !user_verified {
            return Err(IdentityVaultError::UserVerificationRequired);
        }

        let client_json = core::str::from_utf8(&assertion.client_data_json)
            .map_err(|_| IdentityVaultError::ChallengeMismatch)?;
        let expected_field = format!("\"challenge\":\"{challenge}\"");
        if !client_json.contains(&expected_field) {
            return Err(IdentityVaultError::ChallengeMismatch);
        }

        let client_data_hash = sha256(&assertion.client_data_json);
        let mut signed_payload = Vec::with_capacity(assertion.authenticator_data.len() + 32);
        signed_payload.extend_from_slice(&assertion.authenticator_data);
        signed_payload.extend_from_slice(&client_data_hash);

        let sig_res = match &assertion.signature {
            Fido2Signature::Raw { r, s } => {
                ecdsa_p256_verify_raw(&rec.public_key_sec1, &signed_payload, r, s)
            }
            Fido2Signature::Der(der) => {
                ecdsa_p256_verify_der(&rec.public_key_sec1, &signed_payload, der)
            }
        };
        sig_res.map_err(|_| IdentityVaultError::InvalidAssertionSignature)?;

        let new_sign_count = u32::from_be_bytes([
            assertion.authenticator_data[33],
            assertion.authenticator_data[34],
            assertion.authenticator_data[35],
            assertion.authenticator_data[36],
        ]);
        if rec.cloned_flagged || new_sign_count <= rec.sign_count {
            rec.cloned_flagged = true;
            return Err(IdentityVaultError::CloneSuspected);
        }

        let previous_sign_count = rec.sign_count;
        rec.sign_count = new_sign_count;
        Ok(AssertionOutcome {
            account_id: rec.account_id.clone(),
            rp_id: rec.rp_id.clone(),
            credential_id: rec.credential_id.clone(),
            previous_sign_count,
            new_sign_count,
            user_present,
            user_verified,
        })
    }

    /// Evaluates optional FIDO2 authentication, verifying any presented assertion strictly and
    /// gracefully falling back to local password auth only when no hardware key is present.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_or_fallback(
        &mut self,
        account_id: &str,
        expected_rp_id: &str,
        expected_challenge: &str,
        requirement: VerificationRequirement,
        fallback_policy: FallbackPolicy,
        assertion: Option<&WebAuthnAssertion>,
        hardware_key_present: bool,
    ) -> Result<AuthDecision, IdentityVaultError> {
        if let Some(a) = assertion {
            let outcome = self.verify_assertion(
                account_id,
                expected_rp_id,
                expected_challenge,
                requirement,
                a,
            )?;
            return Ok(AuthDecision::VerifiedWithPasskey(outcome));
        }

        if !hardware_key_present {
            return match fallback_policy {
                FallbackPolicy::AllowPasswordFallback => Ok(AuthDecision::FallbackToPassword {
                    reason: "no_hardware_security_key_present",
                    hardware_key_present: false,
                }),
                FallbackPolicy::RequireHardwareKey => {
                    Err(IdentityVaultError::HardwareKeyUnavailable)
                }
            };
        }

        Err(IdentityVaultError::UserPresenceRequired)
    }
}

/// Builds canonical 37-byte WebAuthn `authenticator_data`: `sha256(rp_id) || flags || sign_count_be`.
pub fn build_authenticator_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(MIN_AUTH_DATA_LEN);
    out.extend_from_slice(&sha256(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

/// Builds canonical WebAuthn `clientDataJSON` bytes binding `challenge` and `origin`.
pub fn build_client_data_json(challenge: &str, origin: &str) -> Vec<u8> {
    format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{challenge}\",\"origin\":\"{origin}\"}}")
        .into_bytes()
}

/// Encodes a raw `(r, s)` P-256 ECDSA signature into minimal ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
pub fn encode_ecdsa_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    fn encode_int(val: &[u8; 32]) -> Vec<u8> {
        let first_nz = val.iter().position(|&b| b != 0).unwrap_or(31);
        let slice = &val[first_nz..];
        let need_pad = (slice[0] & 0x80) != 0;
        let len = slice.len() + usize::from(need_pad);
        let mut out = Vec::with_capacity(2 + len);
        out.push(0x02);
        out.push(len as u8);
        if need_pad {
            out.push(0x00);
        }
        out.extend_from_slice(slice);
        out
    }
    let ri = encode_int(r);
    let si = encode_int(s);
    let seq_len = ri.len() + si.len();
    let mut der = Vec::with_capacity(2 + seq_len);
    der.push(0x30);
    der.push(seq_len as u8);
    der.extend_from_slice(&ri);
    der.extend_from_slice(&si);
    der
}

/// Pure-Rust `#![no_std]` NIST P-256 software/test passkey authenticator generating real
/// ECDSA-SHA256 WebAuthn assertions verifiable by [`Fido2AuthenticatorRegistry`].
///
/// Redacts private key material in [`fmt::Debug`] and zeroizes the private scalar on [`Drop`].
pub struct SoftwarePasskeyAuthenticator {
    credential_id: Vec<u8>,
    rp_id: String,
    secret_scalar: [u8; 32],
    public_key_sec1: [u8; 65],
    sign_count: u32,
}

impl fmt::Debug for SoftwarePasskeyAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwarePasskeyAuthenticator")
            .field("rp_id", &self.rp_id)
            .field("sign_count", &self.sign_count)
            .field("secret_scalar", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SoftwarePasskeyAuthenticator {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret_scalar);
    }
}

impl SoftwarePasskeyAuthenticator {
    /// Derives a valid NIST P-256 keypair from a 32-byte seed.
    pub fn from_seed(
        credential_id: &[u8],
        rp_id: &str,
        seed: &[u8; 32],
        initial_sign_count: u32,
    ) -> Result<Self, IdentityVaultError> {
        let rp = validate_origin(rp_id)?;
        if credential_id.is_empty() || credential_id.len() > MAX_PASSKEY_CRED_ID_LEN {
            return Err(IdentityVaultError::InvalidCredentialId);
        }
        let secret_scalar = p256_derive_scalar_bytes(seed);
        let public_key_sec1 = p256_public_from_secret(&secret_scalar)
            .map_err(|_| IdentityVaultError::InvalidPublicKey)?;
        Ok(Self {
            credential_id: credential_id.to_vec(),
            rp_id: String::from(rp),
            secret_scalar,
            public_key_sec1,
            sign_count: initial_sign_count,
        })
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub const fn public_key_sec1(&self) -> [u8; 65] {
        self.public_key_sec1
    }

    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Increments the internal counter and produces a real signed [`WebAuthnAssertion`].
    pub fn sign_assertion(
        &mut self,
        challenge: &str,
        origin: &str,
        flags: u8,
        use_der: bool,
    ) -> Result<WebAuthnAssertion, IdentityVaultError> {
        self.sign_count = self.sign_count.saturating_add(1);
        self.sign_assertion_with_counter(
            &self.rp_id,
            challenge,
            origin,
            flags,
            self.sign_count,
            use_der,
        )
    }

    /// Signs a [`WebAuthnAssertion`] with an explicit counter and RP ID (also useful for testing
    /// cloned-token counter replay and RP-mismatch rejection with real valid ECDSA signatures).
    pub fn sign_assertion_with_counter(
        &self,
        rp_id: &str,
        challenge: &str,
        origin: &str,
        flags: u8,
        sign_count: u32,
        use_der: bool,
    ) -> Result<WebAuthnAssertion, IdentityVaultError> {
        let auth_data = build_authenticator_data(rp_id, flags, sign_count);
        let client_data_json = build_client_data_json(challenge, origin);
        let client_hash = sha256(&client_data_json);
        let mut msg = Vec::with_capacity(auth_data.len() + 32);
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(&client_hash);

        let (r, s) = ecdsa_p256_sign_deterministic(&self.secret_scalar, &msg, sign_count)?;
        let signature = if use_der {
            Fido2Signature::Der(encode_ecdsa_der(&r, &s))
        } else {
            Fido2Signature::Raw { r, s }
        };
        Ok(WebAuthnAssertion {
            credential_id: self.credential_id.clone(),
            authenticator_data: auth_data,
            client_data_json,
            signature,
        })
    }
}

fn ecdsa_p256_sign_deterministic(
    secret: &[u8; 32],
    message: &[u8],
    domain_ctr: u32,
) -> Result<([u8; 32], [u8; 32]), IdentityVaultError> {
    let msg_hash = sha256(message);
    let z = reduce_mod_n(be_to_u256(&msg_hash));
    let d = reduce_mod_n(be_to_u256(secret));

    for attempt in 0u32..16 {
        let mut nonce_input = [0u8; 40];
        nonce_input[..32].copy_from_slice(&msg_hash);
        nonce_input[32..36].copy_from_slice(&domain_ctr.to_be_bytes());
        nonce_input[36..40].copy_from_slice(&attempt.to_be_bytes());
        let k_seed = hmac_sha256(secret, &nonce_input);
        let k_bytes = p256_derive_scalar_bytes(&k_seed);
        let k = be_to_u256(&k_bytes);

        let Ok(r_sec1) = p256_public_from_secret(&k_bytes) else {
            continue;
        };
        let mut rx = [0u8; 32];
        rx.copy_from_slice(&r_sec1[1..33]);
        let r = reduce_mod_n(be_to_u256(&rx));
        if is_zero(&r) {
            continue;
        }
        let k_inv = mod_pow_n(&k, &P256_N_MINUS_2);
        let rd = mod_mul_n(&r, &d);
        let z_plus_rd = mod_add_n(&z, &rd);
        let s = mod_mul_n(&k_inv, &z_plus_rd);
        if is_zero(&s) {
            continue;
        }
        return Ok((u256_to_be(&r), u256_to_be(&s)));
    }
    Err(IdentityVaultError::InvalidAssertionSignature)
}

const fn is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

const fn cmp_u256(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
    let mut i = 3;
    loop {
        if a[i] < b[i] {
            return Ordering::Less;
        }
        if a[i] > b[i] {
            return Ordering::Greater;
        }
        if i == 0 {
            return Ordering::Equal;
        }
        i -= 1;
    }
}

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

fn reduce_mod_n(v: [u64; 4]) -> [u64; 4] {
    if cmp_u256(&v, &P256_N) != Ordering::Less {
        sub_u256(&v, &P256_N).0
    } else {
        v
    }
}

fn mod_add_n(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = add_u256(a, b);
    if carry != 0 || cmp_u256(&sum, &P256_N) != Ordering::Less {
        sub_u256(&sum, &P256_N).0
    } else {
        sum
    }
}

fn mod_mul_n(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    for limb_idx in (0..4).rev() {
        let word = a[limb_idx];
        for bit in (0..64).rev() {
            acc = mod_add_n(&acc, &acc);
            if ((word >> bit) & 1) != 0 {
                acc = mod_add_n(&acc, b);
            }
        }
    }
    acc
}

fn mod_pow_n(base: &[u64; 4], exp: &[u64; 4]) -> [u64; 4] {
    let mut acc = [1u64, 0, 0, 0];
    for limb_idx in (0..4).rev() {
        let word = exp[limb_idx];
        for bit in (0..64).rev() {
            acc = mod_mul_n(&acc, &acc);
            if ((word >> bit) & 1) != 0 {
                acc = mod_mul_n(&acc, base);
            }
        }
    }
    acc
}

fn be_to_u256(bytes: &[u8; 32]) -> [u64; 4] {
    let r = |off: usize| {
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
    [r(24), r(16), r(8), r(0)]
}

fn u256_to_be(v: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&v[3].to_be_bytes());
    out[8..16].copy_from_slice(&v[2].to_be_bytes());
    out[16..24].copy_from_slice(&v[1].to_be_bytes());
    out[24..32].copy_from_slice(&v[0].to_be_bytes());
    out
}
