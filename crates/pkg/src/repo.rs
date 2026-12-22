// SPDX-License-Identifier: Apache-2.0
//! Ed25519-signed HTTPS package repository index manifest (`RUSTREPO1`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::curve25519::{ed25519_public_from_seed, ed25519_sign, ed25519_verify};
use rustic_crypto::sha256;

use crate::error::PkgError;
use crate::format::{validate_pkg_name, validate_pkg_path, validate_pkg_version};

/// Magic line identifying a canonical RusticOS v1 signed repository index.
pub const REPO_MAGIC: &str = "RUSTREPO1";
/// Maximum entries permitted in one repository index manifest.
pub const MAX_REPO_ENTRIES: usize = 256;

/// Single package catalog entry inside a signed [`RepoIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoEntry {
    pub name: String,
    pub version: String,
    /// Relative HTTPS URL path on the repository host (e.g. `/repo/sys-update.rpkg`).
    pub path: String,
    /// Expected SHA-256 digest of the complete `.rpkg` archive bytes.
    pub sha256: [u8; 32],
    /// Expected exact byte size of the `.rpkg` archive.
    pub size_bytes: u64,
}

impl RepoEntry {
    /// Verifies that downloaded `.rpkg` archive `bytes` match this signed entry's exact length and SHA-256 digest.
    pub fn verify_bytes(&self, bytes: &[u8]) -> Result<(), PkgError> {
        if bytes.len() as u64 != self.size_bytes {
            return Err(PkgError::DigestMismatch);
        }
        let actual = sha256(bytes);
        let mut diff = 0u8;
        for (&a, &b) in actual.iter().zip(self.sha256.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(PkgError::DigestMismatch);
        }
        Ok(())
    }
}

/// Verified or freshly signed RusticOS package repository index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoIndex {
    pub channel: String,
    pub entries: Vec<RepoEntry>,
    pub signer_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl RepoIndex {
    /// Creates and signs a canonical [`RepoIndex`] using Ed25519 `seed`.
    pub fn create_signed(
        seed: &[u8; 32],
        channel: &str,
        entries: Vec<RepoEntry>,
    ) -> Result<Self, PkgError> {
        validate_pkg_name(channel)?;
        if entries.len() > MAX_REPO_ENTRIES {
            return Err(PkgError::TooLarge);
        }
        for e in &entries {
            validate_pkg_name(&e.name)?;
            validate_pkg_version(&e.version)?;
            validate_pkg_path(&e.path)?;
            if e.size_bytes == 0 {
                return Err(PkgError::InvalidFormat);
            }
        }
        let signer_pubkey = ed25519_public_from_seed(seed);
        let body = encode_signed_body(channel, &signer_pubkey, &entries);
        let signature = ed25519_sign(seed, body.as_bytes());
        Ok(Self {
            channel: channel.to_string(),
            entries,
            signer_pubkey,
            signature,
        })
    }

    /// Serializes this signed repository index into deterministic UTF-8 text.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_signed_body(&self.channel, &self.signer_pubkey, &self.entries);
        out.push_str("sig=");
        push_hex(&mut out, &self.signature);
        out.push('\n');
        out.into_bytes()
    }

    /// Parses and cryptographically verifies a serialized [`RepoIndex`] against `trusted_pubkeys`.
    pub fn decode_and_verify(bytes: &[u8], trusted_pubkeys: &[[u8; 32]]) -> Result<Self, PkgError> {
        let text = core::str::from_utf8(bytes).map_err(|_| PkgError::InvalidFormat)?;
        let sig_marker = "\nsig=";
        let sig_pos = text.rfind(sig_marker).ok_or(PkgError::InvalidFormat)?;
        let signed_body = &text[..sig_pos + 1];
        let sig_rest = &text[sig_pos + sig_marker.len()..];
        let sig_hex = sig_rest.trim_end_matches(['\r', '\n']);
        if sig_hex.contains('\n') {
            return Err(PkgError::InvalidFormat);
        }
        let signature = decode_hex_64(sig_hex)?;

        let mut lines = signed_body.lines();
        if lines.next() != Some(REPO_MAGIC) {
            return Err(PkgError::InvalidFormat);
        }
        let mut channel: Option<String> = None;
        let mut signer_pubkey: Option<[u8; 32]> = None;
        let mut entries = Vec::new();

        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(PkgError::InvalidFormat)?;
            match k {
                "channel" => {
                    validate_pkg_name(v)?;
                    channel = Some(v.to_string());
                }
                "signer" => {
                    signer_pubkey = Some(decode_hex_32(v)?);
                }
                "entry" => {
                    if entries.len() >= MAX_REPO_ENTRIES {
                        return Err(PkgError::TooLarge);
                    }
                    entries.push(parse_entry(v)?);
                }
                _ => return Err(PkgError::InvalidFormat),
            }
        }

        let channel = channel.ok_or(PkgError::InvalidFormat)?;
        let signer_pubkey = signer_pubkey.ok_or(PkgError::InvalidFormat)?;

        if !is_trusted_pubkey(&signer_pubkey, trusted_pubkeys) {
            return Err(PkgError::UntrustedSigner);
        }
        ed25519_verify(&signer_pubkey, signed_body.as_bytes(), &signature)
            .map_err(|_| PkgError::InvalidSignature)?;

        Ok(Self {
            channel,
            entries,
            signer_pubkey,
            signature,
        })
    }

    /// Finds an entry by package name.
    pub fn find(&self, name: &str) -> Option<&RepoEntry> {
        self.entries.iter().find(|e| e.name == name)
    }
}

fn encode_signed_body(channel: &str, signer_pubkey: &[u8; 32], entries: &[RepoEntry]) -> String {
    let mut out = String::new();
    out.push_str(REPO_MAGIC);
    out.push('\n');
    out.push_str("channel=");
    out.push_str(channel);
    out.push('\n');
    out.push_str("signer=");
    push_hex(&mut out, signer_pubkey);
    out.push('\n');
    for e in entries {
        out.push_str("entry=");
        out.push_str(&e.name);
        out.push('|');
        out.push_str(&e.version);
        out.push('|');
        out.push_str(&e.path);
        out.push('|');
        push_hex(&mut out, &e.sha256);
        let _ = writeln!(out, "|{}", e.size_bytes);
    }
    out
}

fn parse_entry(raw: &str) -> Result<RepoEntry, PkgError> {
    let mut parts = raw.split('|');
    let name = parts.next().ok_or(PkgError::InvalidFormat)?;
    let version = parts.next().ok_or(PkgError::InvalidFormat)?;
    let path = parts.next().ok_or(PkgError::InvalidFormat)?;
    let sha_hex = parts.next().ok_or(PkgError::InvalidFormat)?;
    let size_raw = parts.next().ok_or(PkgError::InvalidFormat)?;
    if parts.next().is_some() {
        return Err(PkgError::InvalidFormat);
    }
    validate_pkg_name(name)?;
    validate_pkg_version(version)?;
    validate_pkg_path(path)?;
    let sha256 = decode_hex_32(sha_hex)?;
    let size_bytes = size_raw
        .parse::<u64>()
        .map_err(|_| PkgError::InvalidFormat)?;
    if size_bytes == 0 {
        return Err(PkgError::InvalidFormat);
    }
    Ok(RepoEntry {
        name: name.to_string(),
        version: version.to_string(),
        path: path.to_string(),
        sha256,
        size_bytes,
    })
}

fn is_trusted_pubkey(pk: &[u8; 32], trusted: &[[u8; 32]]) -> bool {
    let mut ok = false;
    for candidate in trusted {
        let mut diff = 0u8;
        for (&a, &b) in pk.iter().zip(candidate.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            ok = true;
        }
    }
    ok
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
}

fn hex_nibble(b: u8) -> Result<u8, PkgError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PkgError::InvalidFormat),
    }
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], PkgError> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return Err(PkgError::InvalidFormat);
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        *slot = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Ok(out)
}

fn decode_hex_64(s: &str) -> Result<[u8; 64], PkgError> {
    let raw = s.as_bytes();
    if raw.len() != 128 {
        return Err(PkgError::InvalidFormat);
    }
    let mut out = [0u8; 64];
    for (slot, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        *slot = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn signs_verifies_and_rejects_tampered_repo_index() {
        let seed = [0x42u8; 32];
        let pubkey = ed25519_public_from_seed(&seed);
        let idx = RepoIndex::create_signed(
            &seed,
            "stable",
            vec![RepoEntry {
                name: String::from("sys-update"),
                version: String::from("0.2.0"),
                path: String::from("/repo/sys-update.rpkg"),
                sha256: [0xAB; 32],
                size_bytes: 512,
            }],
        )
        .unwrap();
        let encoded = idx.encode();
        let decoded = RepoIndex::decode_and_verify(&encoded, &[pubkey]).unwrap();
        assert_eq!(decoded, idx);
        assert_eq!(decoded.find("sys-update").unwrap().version, "0.2.0");

        // Reject untrusted signer.
        assert_eq!(
            RepoIndex::decode_and_verify(&encoded, &[[0x99u8; 32]]),
            Err(PkgError::UntrustedSigner)
        );

        // Reject tampered content (flip 1 byte in version).
        let mut tampered = encoded.clone();
        let pos = tampered.windows(5).position(|w| w == b"0.2.0").unwrap();
        tampered[pos + 4] = b'9';
        assert_eq!(
            RepoIndex::decode_and_verify(&tampered, &[pubkey]),
            Err(PkgError::InvalidSignature)
        );
    }
}
