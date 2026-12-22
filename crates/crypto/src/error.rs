// SPDX-License-Identifier: Apache-2.0
//! Error types for `rustic-crypto` primitives, X.509 validation, and TLS 1.3.

use core::fmt;

/// Errors returned by cryptographic primitives, X.509 verification, and TLS 1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CryptoError {
    /// Key material or elliptic-curve point encoding is invalid or low-order.
    InvalidKey,
    /// Digital signature verification failed or signature encoding is malformed.
    InvalidSignature,
    /// AEAD authentication tag or handshake MAC verification failed.
    AuthFailed,
    /// ASN.1 DER structure is malformed, non-canonical, or contains trailing bytes.
    InvalidDer,
    /// A certificate in the verified chain has passed its `notAfter` timestamp.
    CertExpired,
    /// A certificate in the verified chain is not yet valid (`now < notBefore`).
    CertNotYetValid,
    /// Leaf certificate DNS SAN/CN does not match the requested hostname.
    HostnameMismatch,
    /// Certificate chain does not terminate at an explicitly trusted CA anchor.
    UntrustedCa,
    /// Certificate chain structure, CA constraints, or linkage is invalid.
    BadCertChain,
    /// TLS 1.3 record framing, state transition, or message encoding is invalid.
    TlsProtocol,
    /// Peer sent a fatal or unexpected TLS alert with the given description code.
    TlsAlert(u8),
    /// Requested algorithm, version, cipher suite, or extension is unsupported.
    Unsupported,
    /// Output length or caller buffer bounds are invalid or too small.
    BufferTooSmall,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid cryptographic key"),
            Self::InvalidSignature => f.write_str("invalid signature"),
            Self::AuthFailed => f.write_str("authentication tag or MAC mismatch"),
            Self::InvalidDer => f.write_str("malformed ASN.1 DER encoding"),
            Self::CertExpired => f.write_str("certificate expired"),
            Self::CertNotYetValid => f.write_str("certificate not yet valid"),
            Self::HostnameMismatch => f.write_str("certificate hostname mismatch"),
            Self::UntrustedCa => f.write_str("untrusted certificate authority"),
            Self::BadCertChain => f.write_str("invalid certificate chain"),
            Self::TlsProtocol => f.write_str("TLS 1.3 protocol error"),
            Self::TlsAlert(code) => write!(f, "TLS alert ({code})"),
            Self::Unsupported => f.write_str("unsupported algorithm or protocol feature"),
            Self::BufferTooSmall => f.write_str("buffer too small or invalid output length"),
        }
    }
}

impl core::error::Error for CryptoError {}
