// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` OpenSSH-compatible SSHv2
//! server protocol library for RusticOS.
//!
//! Implements:
//! - RFC 4251 binary wire encoding (`SshReader`, `SshWriter`, `mpint`, `name-list`),
//!   RFC 8709 `ssh-ed25519` key/signature blobs, OpenSSH `authorized_keys` parsing,
//!   and `SHA256:` key fingerprinting ([`wire`]).
//! - RFC 8731 `curve25519-sha256` key exchange, RFC 4253 Section 7.2 key derivation,
//!   and OpenSSH `chacha20-poly1305@openssh.com` AEAD packet framing ([`crypto_ssh`]).
//! - Sans-I/O SSHv2 server session state machine supporting `publickey` (`ssh-ed25519`)
//!   and `password` authentication, `exec`, interactive `shell` + PTY, windowing,
//!   and clean channel lifecycle ([`session`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod channel;
pub mod crypto_ssh;
pub mod error;
pub mod session;
pub mod wire;

pub use crypto_ssh::{
    CHACHAPOLY_KEY_LEN, CHACHAPOLY_TAG_LEN, ChaCha20Poly1305Ssh, ExchangeHashInputs,
    MAX_SSH_PACKET, compute_curve25519_kex, compute_exchange_hash, derive_chachapoly_keys,
    derive_ssh_key, encode_plaintext_packet, seqno_nonce12, try_decode_plaintext_packet,
};
pub use error::SshError;
pub use session::{
    MAX_AUTH_ATTEMPTS, PtyInfo, SERVER_BANNER, SshAuthBackend, SshEvent, SshServerSession,
};
pub use wire::{
    AuthorizedKey, SSH_ED25519_ALG, SshReader, SshWriter, base64_decode, base64_encode,
    decode_ed25519_pubkey_blob, decode_ed25519_signature_blob, ed25519_fingerprint,
    encode_ed25519_pubkey_blob, encode_ed25519_signature_blob, format_authorized_key_line,
    key_blob_fingerprint, parse_authorized_key_line, parse_authorized_keys,
};
