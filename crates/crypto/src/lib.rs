// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` cryptography, X.509 v3 DER verification, and RFC 8446
//! TLS 1.3 client library for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod ct;

pub mod aes_gcm;
pub mod chacha20;
pub mod curve25519;
pub mod error;
pub mod hmac;
pub mod p256;
pub mod p384;
pub mod rsa;
pub mod sha512;
pub mod shadow;
pub mod tls13;
pub mod tpm2;
pub mod x509;

pub use aes_gcm::{AES_BLOCK_LEN, AES128_KEY_LEN, Aes128, Aes128Gcm, GCM_NONCE_LEN, GCM_TAG_LEN};
pub use chacha20::{ChaCha20, ChaCha20Poly1305, Poly1305};
pub use curve25519::{
    ed25519_public_from_seed, ed25519_sign, ed25519_verify, x25519, x25519_base,
    x25519_diffie_hellman,
};
pub use error::CryptoError;
pub use hmac::{derive_secret, hkdf_expand, hkdf_expand_label, hkdf_extract, hmac_sha256, sha256};
pub use p256::{
    ecdsa_p256_verify_der, ecdsa_p256_verify_digest_der, ecdsa_p256_verify_digest_raw,
    ecdsa_p256_verify_raw, p256_derive_scalar_bytes, p256_diffie_hellman, p256_public_from_secret,
    parse_p256_public_key,
};
pub use p384::{
    ecdsa_p384_verify_der, ecdsa_p384_verify_digest_der, ecdsa_p384_verify_digest_raw,
    ecdsa_p384_verify_raw, parse_p384_public_key,
};
pub use rsa::RsaPublicKey;
pub use sha512::{Sha512, sha512};
pub use shadow::{
    DEFAULT_SHADOW_ROUNDS, SHADOW_VERSION, ShadowEntry, UserRole, derive_shadow_salt,
    derive_shadow_verifier, encode_shadow_file, parse_shadow_file,
};
pub use tls13::Tls13Client;
pub use tpm2::{
    TPM_ALG_SHA256, TPM_CAP_TPM_PROPERTIES, TPM_CC_GET_CAPABILITY, TPM_CC_GET_RANDOM,
    TPM_CC_PCR_EXTEND, TPM_CC_PCR_READ, TPM_CC_SELF_TEST, TPM_CC_STARTUP, TPM_RC_INITIALIZE,
    TPM_RC_SUCCESS, TPM_RS_PW, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TPM_SU_CLEAR, Tpm2Client,
    TpmError, TpmResponseHeader, TpmTransport, build_get_capability_properties, build_get_random,
    build_pcr_extend_sha256, build_pcr_read_sha256, build_self_test, build_startup_clear,
    derive_pcr_bound_vault_key, parse_get_random_response, parse_pcr_read_sha256_response,
    parse_response_header, pcr_extend_sha256, seal_vault_blob, unseal_vault_blob,
};
pub use x509::{
    OID_BASIC_CONSTRAINTS, OID_COMMON_NAME, OID_EC_PUBLIC_KEY, OID_ECDSA_WITH_SHA256,
    OID_ECDSA_WITH_SHA384, OID_ED25519, OID_PRIME256V1, OID_RSA_ENCRYPTION, OID_RSASSA_PSS,
    OID_SECP384R1, OID_SHA256, OID_SHA256_WITH_RSA, OID_SHA384, OID_SHA384_WITH_RSA, OID_SHA512,
    OID_SHA512_WITH_RSA, OID_SUBJECT_ALT_NAME, SubjectPublicKey, X509Cert, dns_name_matches,
    parse_ca_bundle, verify_chain,
};
