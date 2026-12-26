// SPDX-License-Identifier: Apache-2.0
//! Error types for the `rustic-ssh` SSHv2 server protocol crate.

use core::fmt;
use rustic_crypto::CryptoError;

/// Errors returned by SSH wire decoding, cryptographic operations, and session
/// state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SshError {
    /// Input ended before the expected field or packet was complete.
    UnexpectedEof,
    /// Wire encoding, banner, padding, or packet length is malformed.
    InvalidEncoding,
    /// Packet exceeds the maximum permitted SSH packet size.
    PacketTooLarge,
    /// Invalid UTF-8 string where UTF-8 or ASCII text was required.
    InvalidUtf8,
    /// Invalid Base64 encoding or malformed `authorized_keys` entry.
    InvalidBase64,
    /// Algorithm, key type, or cipher is not supported by this server.
    UnsupportedAlgorithm,
    /// Key exchange failed (no shared algorithm or invalid peer key).
    KeyExchangeFailed,
    /// AEAD Poly1305 authentication tag verification failed.
    AuthTagMismatch,
    /// Ed25519 signature verification failed.
    InvalidSignature,
    /// Protocol state machine violation or unexpected SSH message.
    ProtocolError,
    /// Remote peer failed authentication too many times.
    TooManyAuthFailures,
    /// Underlying cryptographic primitive error.
    Crypto(CryptoError),
}

impl From<CryptoError> for SshError {
    fn from(err: CryptoError) -> Self {
        match err {
            CryptoError::AuthFailed => Self::AuthTagMismatch,
            CryptoError::InvalidSignature => Self::InvalidSignature,
            other => Self::Crypto(other),
        }
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of SSH input"),
            Self::InvalidEncoding => f.write_str("invalid SSH wire encoding"),
            Self::PacketTooLarge => f.write_str("SSH packet exceeds maximum length"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in SSH field"),
            Self::InvalidBase64 => f.write_str("invalid Base64 encoding"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported SSH algorithm or key type"),
            Self::KeyExchangeFailed => f.write_str("SSH key exchange failed"),
            Self::AuthTagMismatch => f.write_str("SSH packet authentication tag mismatch"),
            Self::InvalidSignature => f.write_str("SSH signature verification failed"),
            Self::ProtocolError => f.write_str("SSH protocol state violation"),
            Self::TooManyAuthFailures => f.write_str("too many SSH authentication failures"),
            Self::Crypto(err) => write!(f, "SSH crypto error: {err}"),
        }
    }
}

impl core::error::Error for SshError {}
