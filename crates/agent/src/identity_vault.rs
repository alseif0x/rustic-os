// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Account/App Credential Isolation,
//! Integrated Password Manager, Optional FIDO2/WebAuthn Passkey Verification, and
//! Access Boundary & Planted-Secret Leak Auditor (`M133`, Issues `#288` & `#307`).
//!
//! Architectural invariants:
//! - **`ADR-0002` (Concrete Authority, Zero Coarse Tiers):** Credentials are strictly
//!   scoped to `(account_id, app_id, origin)`. Cross-account reads, cross-app reads,
//!   coarse tier tokens, and agent credential access (`AgentCredentialAccessDenied`)
//!   fail closed.
//! - **`ADR-0005` (Clean Storage Separation):** Strictly in-memory `#![no_std]` vault
//!   with zero writes into `RusticFS` metadata sectors; all stored credential payloads
//!   are encrypted with RFC 8439 `ChaCha20Poly1305` under per-scope derived keys.
//! - **`ADR-0007` (Hardware-Only Protected Boundaries & Zero Secret Leakage):** Unlocked
//!   account keys are explicitly zeroized on `on_session_lock()`, admin recovery slots
//!   require hardware confirmation, and all credential values & planted secret markers
//!   are excluded from telemetry, diagnostics, and agent context (`planted_markers_leaked == 0`).

pub mod boundaries;
pub mod credentials;
pub mod fido2;

use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};

use rustic_rbus::RBusError;

use crate::intent::is_coarse_tier_token;

pub use boundaries::{
    BoundaryAuditEntry, IdentityAction, IdentityBoundaryGate, IdentityCallerRole,
    PUBLIC_TRUST_COMMITMENTS, PlantedSecretMarker, RedactedIdentityDiagnostics,
    TRUST_COMMITMENTS_SCHEMA, TrustCommitmentRow, TrustCommitmentStatus,
};
pub use credentials::{
    CredentialKind, CredentialMetadata, CredentialScope, DecryptedCredential,
    LockZeroizationReport, PasswordManager, SealedCredentialBlob, StoreCredentialParams,
};
pub use fido2::{
    AssertionOutcome, AuthDecision, AuthenticatorTransport, FLAG_AT, FLAG_BE, FLAG_BS, FLAG_UP,
    FLAG_UV, FallbackPolicy, Fido2AuthenticatorRegistry, Fido2CredentialRecord, Fido2Signature,
    SoftwarePasskeyAuthenticator, VerificationRequirement, WebAuthnAssertion,
    build_authenticator_data, build_client_data_json, encode_ecdsa_der,
};

/// Canonical versioned schema identifier for the identity vault and boundary exports.
pub const IDENTITY_VAULT_SCHEMA: &str = "rustic-identity-vault-v1";
/// Maximum UTF-8 byte length for an account identifier.
pub const MAX_ACCOUNT_ID_LEN: usize = 64;
/// Maximum UTF-8 byte length for an application identifier.
pub const MAX_APP_ID_LEN: usize = 64;
/// Maximum UTF-8 byte length for a credential origin or relying-party ID.
pub const MAX_ORIGIN_LEN: usize = 128;
/// Maximum UTF-8 byte length for a credential identifier or label.
pub const MAX_CREDENTIAL_ID_LEN: usize = 96;
/// Maximum raw secret payload size per credential entry (4 KiB).
pub const MAX_CREDENTIAL_SECRET_BYTES: usize = 4096;
/// Maximum stored credential records per account.
pub const MAX_CREDENTIALS_PER_ACCOUNT: usize = 128;
/// Maximum registered FIDO2 passkeys per account.
pub const MAX_PASSKEYS_PER_ACCOUNT: usize = 32;
/// Maximum synthetic planted secret markers tracked by an [`IdentityBoundaryGate`].
pub const MAX_PLANTED_MARKERS: usize = 32;
/// Maximum bounded audit log entries retained in an [`IdentityBoundaryGate`].
pub const MAX_AUDIT_LOG_ENTRIES: usize = 256;
/// Invariant constant: credentials are unconditionally excluded from telemetry/diagnostics.
pub const CREDENTIALS_EXCLUDED_FROM_TELEMETRY: bool = true;
/// Invariant constant: credentials are unconditionally excluded from agent context.
pub const CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT: bool = true;

/// Fail-closed validation, cryptography, FIDO2, and access-boundary errors.
///
/// All static codes and opaque messages strictly omit secret values, keys, and
/// private account contents so error channels never leak sensitive data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityVaultError {
    InvalidAccountId,
    InvalidAppId,
    InvalidOrigin,
    InvalidCredentialId,
    InvalidSecret,
    InvalidPassphrase,
    CoarseTierForbidden,
    AccountNotUnlocked,
    SessionLockedDenied,
    CrossAccountAccessDenied,
    CrossAppAccessDenied,
    OriginMismatch,
    AdminRecoverySlotDenied,
    AgentCredentialAccessDenied,
    CredentialNotFound,
    CredentialCapacityExceeded,
    CryptoAuthFailed,
    InvalidPublicKey,
    PasskeyNotFound,
    PasskeyAlreadyRegistered,
    PasskeyCapacityExceeded,
    RpIdMismatch,
    ChallengeMismatch,
    UserPresenceRequired,
    UserVerificationRequired,
    InvalidAuthenticatorData,
    InvalidAssertionSignature,
    CloneSuspected,
    HardwareKeyUnavailable,
    TooManyPlantedMarkers,
    InvalidPlantedMarker,
    PlantedSecretLeakDetected,
}

impl IdentityVaultError {
    /// Stable machine-readable error code free of secrets or restricted identifiers.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidAccountId => "identity_invalid_account_id",
            Self::InvalidAppId => "identity_invalid_app_id",
            Self::InvalidOrigin => "identity_invalid_origin",
            Self::InvalidCredentialId => "identity_invalid_credential_id",
            Self::InvalidSecret => "identity_invalid_secret",
            Self::InvalidPassphrase => "identity_invalid_passphrase",
            Self::CoarseTierForbidden => "identity_coarse_tier_forbidden",
            Self::AccountNotUnlocked => "identity_account_not_unlocked",
            Self::SessionLockedDenied => "SessionLockedDenied",
            Self::CrossAccountAccessDenied => "CrossAccountAccessDenied",
            Self::CrossAppAccessDenied => "CrossAppAccessDenied",
            Self::OriginMismatch => "identity_origin_mismatch",
            Self::AdminRecoverySlotDenied => "AdminRecoverySlotDenied",
            Self::AgentCredentialAccessDenied => "AgentCredentialAccessDenied",
            Self::CredentialNotFound => "identity_credential_not_found",
            Self::CredentialCapacityExceeded => "identity_credential_capacity_exceeded",
            Self::CryptoAuthFailed => "identity_crypto_auth_failed",
            Self::InvalidPublicKey => "identity_invalid_public_key",
            Self::PasskeyNotFound => "identity_passkey_not_found",
            Self::PasskeyAlreadyRegistered => "identity_passkey_already_registered",
            Self::PasskeyCapacityExceeded => "identity_passkey_capacity_exceeded",
            Self::RpIdMismatch => "identity_rp_id_mismatch",
            Self::ChallengeMismatch => "identity_challenge_mismatch",
            Self::UserPresenceRequired => "identity_user_presence_required",
            Self::UserVerificationRequired => "identity_user_verification_required",
            Self::InvalidAuthenticatorData => "identity_invalid_authenticator_data",
            Self::InvalidAssertionSignature => "identity_invalid_assertion_signature",
            Self::CloneSuspected => "CloneSuspected",
            Self::HardwareKeyUnavailable => "identity_hardware_key_unavailable",
            Self::TooManyPlantedMarkers => "identity_too_many_planted_markers",
            Self::InvalidPlantedMarker => "identity_invalid_planted_marker",
            Self::PlantedSecretLeakDetected => "PlantedSecretLeakDetected",
        }
    }

    /// Safe static diagnostic description containing zero secret material.
    pub const fn opaque_message(self) -> &'static str {
        match self {
            Self::InvalidAccountId => "Account identifier is empty or invalid.",
            Self::InvalidAppId => "Application identifier is empty or invalid.",
            Self::InvalidOrigin => "Origin or relying-party identifier is empty or invalid.",
            Self::InvalidCredentialId => "Credential identifier is empty or invalid.",
            Self::InvalidSecret => "Credential secret is empty or exceeds size limit.",
            Self::InvalidPassphrase => "Account unlock passphrase is empty or incorrect.",
            Self::CoarseTierForbidden => "Coarse permission tier identifiers are forbidden.",
            Self::AccountNotUnlocked => "Target account vault is not unlocked.",
            Self::SessionLockedDenied => "Credential access denied while session is locked.",
            Self::CrossAccountAccessDenied => "Cross-account credential access is forbidden.",
            Self::CrossAppAccessDenied => "Cross-application credential access is forbidden.",
            Self::OriginMismatch => "Credential origin does not match the bound scope.",
            Self::AdminRecoverySlotDenied => {
                "Admin recovery slot requires hardware-confirmed administrator authority."
            }
            Self::AgentCredentialAccessDenied => {
                "Agent callers are unconditionally denied raw credential vault access."
            }
            Self::CredentialNotFound => "Credential record was not found in caller scope.",
            Self::CredentialCapacityExceeded => "Account credential capacity limit reached.",
            Self::CryptoAuthFailed => "AEAD credential authentication tag verification failed.",
            Self::InvalidPublicKey => "FIDO2 public key is not a valid uncompressed P-256 point.",
            Self::PasskeyNotFound => "Registered passkey credential was not found.",
            Self::PasskeyAlreadyRegistered => {
                "Passkey credential identifier is already registered."
            }
            Self::PasskeyCapacityExceeded => "Account passkey registry limit reached.",
            Self::RpIdMismatch => "WebAuthn relying-party hash does not match registered RP ID.",
            Self::ChallengeMismatch => "WebAuthn client data does not bind the expected challenge.",
            Self::UserPresenceRequired => "WebAuthn authenticator did not assert User Presence.",
            Self::UserVerificationRequired => {
                "WebAuthn authenticator did not assert User Verification."
            }
            Self::InvalidAuthenticatorData => "WebAuthn authenticator_data is malformed.",
            Self::InvalidAssertionSignature => {
                "WebAuthn P-256 ECDSA assertion signature verification failed."
            }
            Self::CloneSuspected => {
                "Authenticator sign_count failed strict monotonic check; cloned token suspected."
            }
            Self::HardwareKeyUnavailable => {
                "Hardware security key required by policy is unavailable."
            }
            Self::TooManyPlantedMarkers => "Planted secret marker capacity limit reached.",
            Self::InvalidPlantedMarker => "Planted secret marker label or value is invalid.",
            Self::PlantedSecretLeakDetected => {
                "Diagnostic or audit export contained a planted secret marker."
            }
        }
    }
    /// Maps this vault error to a canonical `RBusError` code.
    pub const fn to_rbus_error(self) -> RBusError {
        match self {
            Self::CredentialNotFound | Self::PasskeyNotFound => RBusError::NotFound,
            Self::CredentialCapacityExceeded
            | Self::PasskeyCapacityExceeded
            | Self::TooManyPlantedMarkers => RBusError::Full,
            Self::PasskeyAlreadyRegistered => RBusError::Conflict,
            Self::InvalidAccountId
            | Self::InvalidAppId
            | Self::InvalidOrigin
            | Self::InvalidCredentialId
            | Self::InvalidSecret
            | Self::CoarseTierForbidden
            | Self::ChallengeMismatch
            | Self::InvalidAuthenticatorData
            | Self::InvalidPublicKey
            | Self::InvalidPlantedMarker
            | Self::PlantedSecretLeakDetected => RBusError::Invalid,
            _ => RBusError::Denied,
        }
    }
}

impl fmt::Display for IdentityVaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Explicitly overwrites sensitive bytes with zeros and inserts a compiler barrier.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    compiler_fence(Ordering::SeqCst);
    let _ = core::hint::black_box(&buf);
}

/// Unified `#![no_std]` coordinator binding [`PasswordManager`], [`Fido2AuthenticatorRegistry`],
/// and [`IdentityBoundaryGate`] so boundary authorization, lock-time zeroization, and
/// planted-secret scrubbing are always enforced together.
#[derive(Clone, Debug, Default)]
pub struct IdentityVault {
    pub password_manager: PasswordManager,
    pub fido2: Fido2AuthenticatorRegistry,
    pub gate: IdentityBoundaryGate,
}

impl IdentityVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Synchronizes external session lock state and zeroizes any unlocked account keys.
    pub fn sync_lock_state(&mut self, locked: bool) {
        if locked && self.password_manager.unlocked_account_count() > 0 {
            let _ = self.password_manager.on_session_lock();
        }
    }

    /// Authorizes `role` and lists scoped non-secret metadata for `(caller_account, caller_app)`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorized_list(
        &mut self,
        role: &IdentityCallerRole,
        locked: bool,
        caller_account: &str,
        target_account: &str,
        caller_app: &str,
        target_app: &str,
        tick: u64,
    ) -> Result<alloc::vec::Vec<CredentialMetadata>, IdentityVaultError> {
        self.sync_lock_state(locked);
        let act = IdentityAction::ListMetadata {
            target_account: alloc::string::String::from(target_account),
            target_app: alloc::string::String::from(target_app),
        };
        self.gate.authorize(role, locked, &act, tick)?;
        self.password_manager
            .list_metadata(caller_account, caller_app)
    }

    /// Authorizes `role` and encrypts/stores a scoped credential.
    pub fn authorized_store(
        &mut self,
        role: &IdentityCallerRole,
        locked: bool,
        caller_account: &str,
        caller_app: &str,
        params: StoreCredentialParams<'_>,
    ) -> Result<CredentialMetadata, IdentityVaultError> {
        self.sync_lock_state(locked);
        let act = IdentityAction::StoreCredential {
            target_account: alloc::string::String::from(params.account_id),
            target_app: alloc::string::String::from(params.app_id),
            origin: alloc::string::String::from(params.origin),
            credential_id: alloc::string::String::from(params.credential_id),
            kind: params.kind,
        };
        self.gate.authorize(role, locked, &act, params.tick)?;
        self.password_manager
            .store_credential(caller_account, caller_app, params)
    }

    /// Authorizes `role` and verifies a stored credential against `probe_secret` without returning plaintext.
    #[allow(clippy::too_many_arguments)]
    pub fn authorized_verify_secret(
        &mut self,
        role: &IdentityCallerRole,
        locked: bool,
        caller_account: &str,
        target_account: &str,
        caller_app: &str,
        target_app: &str,
        origin: &str,
        credential_id: &str,
        is_recovery_slot: bool,
        probe_secret: &[u8],
        tick: u64,
    ) -> Result<(CredentialMetadata, bool), IdentityVaultError> {
        self.sync_lock_state(locked);
        let act = if is_recovery_slot {
            IdentityAction::ReadAdminRecoverySlot {
                target_account: alloc::string::String::from(target_account),
                slot_id: alloc::string::String::from(credential_id),
            }
        } else {
            IdentityAction::ReadCredential {
                target_account: alloc::string::String::from(target_account),
                target_app: alloc::string::String::from(target_app),
                origin: alloc::string::String::from(origin),
                credential_id: alloc::string::String::from(credential_id),
            }
        };
        self.gate.authorize(role, locked, &act, tick)?;
        let dec = self.password_manager.read_credential(
            caller_account,
            caller_app,
            origin,
            target_account,
            credential_id,
        )?;
        let matched = !probe_secret.is_empty() && dec.secret_bytes() == probe_secret;
        Ok((dec.metadata.clone(), matched))
    }

    /// Authorizes `role` and evaluates optional FIDO2 passkey authentication or graceful fallback.
    #[allow(clippy::too_many_arguments)]
    pub fn authorized_verify_passkey(
        &mut self,
        role: &IdentityCallerRole,
        locked: bool,
        caller_account: &str,
        target_account: &str,
        rp_id: &str,
        challenge: &str,
        require_hardware_key: bool,
        hardware_key_present: bool,
        tick: u64,
    ) -> Result<AuthDecision, IdentityVaultError> {
        self.sync_lock_state(locked);
        let act = IdentityAction::VerifyPasskey {
            target_account: alloc::string::String::from(target_account),
            rp_id: alloc::string::String::from(rp_id),
        };
        self.gate.authorize(role, locked, &act, tick)?;
        let pol = if require_hardware_key {
            FallbackPolicy::RequireHardwareKey
        } else {
            FallbackPolicy::AllowPasswordFallback
        };
        self.fido2.authenticate_or_fallback(
            caller_account,
            rp_id,
            challenge,
            VerificationRequirement::PresenceOnly,
            pol,
            None,
            hardware_key_present,
        )
    }

    /// Registers optional CSV planted secret markers, scrubs any diagnostic note, and exports
    /// verified zero-leak diagnostics.
    pub fn run_diagnostics_audit(
        &mut self,
        role: &IdentityCallerRole,
        locked: bool,
        planted_markers_csv: &str,
        diag_note: &str,
        tick: u64,
    ) -> Result<RedactedIdentityDiagnostics, IdentityVaultError> {
        self.sync_lock_state(locked);
        for (i, m) in planted_markers_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .enumerate()
        {
            let lbl = alloc::format!("m{i}");
            self.gate.register_planted_marker(&lbl, m)?;
        }
        if !diag_note.is_empty() {
            self.gate
                .record_scrubbed_note(tick, role.kind_str(), diag_note);
        }
        let extra = if diag_note.is_empty() {
            alloc::vec::Vec::new()
        } else {
            alloc::vec![diag_note]
        };
        Ok(self
            .gate
            .export_redacted_diagnostics(&self.password_manager, &self.fido2, &extra))
    }
}

pub(crate) fn validate_ident_token(
    raw: &str,
    max_len: usize,
    err: IdentityVaultError,
) -> Result<&str, IdentityVaultError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > max_len {
        return Err(err);
    }
    if is_coarse_tier_token(s) {
        return Err(IdentityVaultError::CoarseTierForbidden);
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(err);
    }
    Ok(s)
}

pub(crate) fn validate_origin(raw: &str) -> Result<&str, IdentityVaultError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_ORIGIN_LEN {
        return Err(IdentityVaultError::InvalidOrigin);
    }
    if s.contains("..")
        || s.bytes()
            .any(|b| b < 0x21 || b == 0x7f || matches!(b, b'\\' | b'<' | b'>' | b'"' | b'\''))
    {
        return Err(IdentityVaultError::InvalidOrigin);
    }
    Ok(s)
}
