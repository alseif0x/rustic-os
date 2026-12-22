// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` cryptography, X.509 v3 DER verification, and RFC 8446
//! TLS 1.3 client library for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod ct;

pub mod chacha20;
pub mod curve25519;
pub mod error;
pub mod hmac;
pub mod sha512;
pub mod tls13;
pub mod x509;

pub use chacha20::{ChaCha20, ChaCha20Poly1305, Poly1305};
pub use curve25519::{
    ed25519_public_from_seed, ed25519_sign, ed25519_verify, x25519, x25519_base,
    x25519_diffie_hellman,
};
pub use error::CryptoError;
pub use hmac::{derive_secret, hkdf_expand, hkdf_expand_label, hkdf_extract, hmac_sha256, sha256};
pub use sha512::{Sha512, sha512};
pub use tls13::Tls13Client;
pub use x509::{
    OID_BASIC_CONSTRAINTS, OID_COMMON_NAME, OID_ED25519, OID_SUBJECT_ALT_NAME, X509Cert,
    dns_name_matches, verify_chain,
};
