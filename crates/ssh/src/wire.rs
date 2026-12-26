// SPDX-License-Identifier: Apache-2.0
//! RFC 4251 SSH binary wire encoding, RFC 8709 `ssh-ed25519` key/signature blobs,
//! pure-Rust Base64 codec, OpenSSH `authorized_keys` parsing, and `SHA256:` key
//! fingerprinting.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str;

use rustic_crypto::sha256;

use crate::error::SshError;

/// OpenSSH key and signature algorithm name for Ed25519 (RFC 8709).
pub const SSH_ED25519_ALG: &str = "ssh-ed25519";

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Sequential reader over an SSH RFC 4251 binary buffer.
#[derive(Clone, Copy, Debug)]
pub struct SshReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SshReader<'a> {
    /// Creates a new reader positioned at the start of `buf`.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the number of unread bytes remaining.
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Returns `true` if all bytes have been consumed.
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Returns the unread tail slice without advancing the cursor.
    pub fn tail(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Fails with `SshError::InvalidEncoding` if trailing bytes remain.
    pub fn expect_eof(&self) -> Result<(), SshError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(SshError::InvalidEncoding)
        }
    }

    /// Reads a single raw byte.
    pub fn read_u8(&mut self) -> Result<u8, SshError> {
        let b = *self.buf.get(self.pos).ok_or(SshError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    /// Reads an RFC 4251 `boolean` (`0` = `false`, any non-zero byte = `true`).
    pub fn read_bool(&mut self) -> Result<bool, SshError> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads a big-endian `uint32`.
    pub fn read_u32(&mut self) -> Result<u32, SshError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads exactly `len` raw bytes.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], SshError> {
        let end = self.pos.checked_add(len).ok_or(SshError::UnexpectedEof)?;
        let slice = self.buf.get(self.pos..end).ok_or(SshError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads an RFC 4251 length-prefixed `string` as raw bytes.
    pub fn read_string(&mut self) -> Result<&'a [u8], SshError> {
        let len = self.read_u32()? as usize;
        self.read_bytes(len)
    }

    /// Reads an RFC 4251 `string` and validates it as UTF-8.
    pub fn read_str(&mut self) -> Result<&'a str, SshError> {
        let raw = self.read_string()?;
        str::from_utf8(raw).map_err(|_| SshError::InvalidUtf8)
    }

    /// Reads an RFC 4251 comma-separated `name-list`.
    pub fn read_name_list(&mut self) -> Result<Vec<&'a str>, SshError> {
        let raw = self.read_str()?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for item in raw.split(',') {
            if item.is_empty() || !item.is_ascii() {
                return Err(SshError::InvalidEncoding);
            }
            names.push(item);
        }
        Ok(names)
    }

    /// Reads an RFC 4251 non-negative `mpint`, validating minimal canonical
    /// two's-complement encoding and returning its unsigned big-endian magnitude
    /// without leading zeros (empty slice for zero).
    pub fn read_mpint_unsigned(&mut self) -> Result<&'a [u8], SshError> {
        let raw = self.read_string()?;
        if raw.is_empty() {
            return Ok(raw);
        }
        // Negative two's-complement value (MSB set on leading byte).
        if (raw[0] & 0x80) != 0 {
            return Err(SshError::InvalidEncoding);
        }
        if raw[0] == 0x00 {
            // Leading 0x00 is ONLY legal when followed by a byte with MSB set.
            let next = *raw.get(1).ok_or(SshError::InvalidEncoding)?;
            if (next & 0x80) == 0 {
                return Err(SshError::InvalidEncoding);
            }
            return Ok(&raw[1..]);
        }
        Ok(raw)
    }
}

/// Builder for RFC 4251 SSH binary payloads.
#[derive(Clone, Debug, Default)]
pub struct SshWriter {
    buf: Vec<u8>,
}

impl SshWriter {
    /// Creates an empty writer.
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates an empty writer preallocated for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Returns the encoded bytes written so far.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Returns the encoded byte count.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if no bytes have been written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consumes the writer and returns the backing byte vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Writes a single raw byte.
    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// Writes an RFC 4251 `boolean` (`0` or `1`).
    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    /// Writes a big-endian `uint32`.
    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends raw unframed bytes.
    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Writes an RFC 4251 length-prefixed `string`.
    pub fn write_string(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    /// Writes a UTF-8 string as an RFC 4251 `string`.
    pub fn write_str(&mut self, s: &str) {
        self.write_string(s.as_bytes());
    }

    /// Writes an RFC 4251 comma-separated `name-list`.
    pub fn write_name_list(&mut self, names: &[&str]) {
        if names.is_empty() {
            self.write_u32(0);
            return;
        }
        let total_len: usize =
            names.iter().map(|n| n.len()).sum::<usize>() + names.len().saturating_sub(1);
        self.write_u32(total_len as u32);
        for (idx, name) in names.iter().enumerate() {
            if idx > 0 {
                self.buf.push(b',');
            }
            self.buf.extend_from_slice(name.as_bytes());
        }
    }

    /// Encodes an unsigned big-endian integer as a canonical RFC 4251 `mpint`.
    ///
    /// Leading `0x00` bytes are stripped. Zero encodes as length `0`. If the
    /// most significant remaining byte has bit 7 set (`>= 0x80`), a single
    /// leading `0x00` sign byte is prepended.
    pub fn write_mpint(&mut self, unsigned_be: &[u8]) {
        let first_nonzero = unsigned_be.iter().position(|&b| b != 0);
        let Some(start) = first_nonzero else {
            self.write_u32(0);
            return;
        };
        let trimmed = &unsigned_be[start..];
        let needs_sign_zero = (trimmed[0] & 0x80) != 0;
        let encoded_len = trimmed.len() + usize::from(needs_sign_zero);
        self.write_u32(encoded_len as u32);
        if needs_sign_zero {
            self.buf.push(0x00);
        }
        self.buf.extend_from_slice(trimmed);
    }
}

/// Encodes an Ed25519 32-byte public key as an OpenSSH `ssh-ed25519` wire blob.
pub fn encode_ed25519_pubkey_blob(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(4 + SSH_ED25519_ALG.len() + 4 + 32);
    w.write_str(SSH_ED25519_ALG);
    w.write_string(pubkey);
    w.into_bytes()
}

/// Decodes an OpenSSH `ssh-ed25519` public key wire blob into a 32-byte key.
pub fn decode_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], SshError> {
    let mut r = SshReader::new(blob);
    let alg = r.read_str()?;
    if alg != SSH_ED25519_ALG {
        return Err(SshError::UnsupportedAlgorithm);
    }
    let key_bytes = r.read_string()?;
    r.expect_eof()?;
    if key_bytes.len() != 32 {
        return Err(SshError::InvalidEncoding);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(key_bytes);
    Ok(out)
}

/// Encodes a raw 64-byte Ed25519 signature as an OpenSSH `ssh-ed25519` signature blob.
pub fn encode_ed25519_signature_blob(signature: &[u8; 64]) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(4 + SSH_ED25519_ALG.len() + 4 + 64);
    w.write_str(SSH_ED25519_ALG);
    w.write_string(signature);
    w.into_bytes()
}

/// Decodes an OpenSSH `ssh-ed25519` signature wire blob into a 64-byte signature.
pub fn decode_ed25519_signature_blob(blob: &[u8]) -> Result<[u8; 64], SshError> {
    let mut r = SshReader::new(blob);
    let alg = r.read_str()?;
    if alg != SSH_ED25519_ALG {
        return Err(SshError::UnsupportedAlgorithm);
    }
    let sig_bytes = r.read_string()?;
    r.expect_eof()?;
    if sig_bytes.len() != 64 {
        return Err(SshError::InvalidEncoding);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(sig_bytes);
    Ok(out)
}

/// Encodes `input` using RFC 4648 standard Base64, with or without `=` padding.
pub fn base64_encode(input: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        out.push(B64_ALPHABET[(a >> 2) as usize] as char);
        out.push(B64_ALPHABET[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
        out.push(B64_ALPHABET[(((b & 0x0f) << 2) | (c >> 6)) as usize] as char);
        out.push(B64_ALPHABET[(c & 0x3f) as usize] as char);
    }
    match rem {
        [] => {}
        [a] => {
            out.push(B64_ALPHABET[(a >> 2) as usize] as char);
            out.push(B64_ALPHABET[((a & 0x03) << 4) as usize] as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        [a, b] => {
            out.push(B64_ALPHABET[(a >> 2) as usize] as char);
            out.push(B64_ALPHABET[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
            out.push(B64_ALPHABET[((b & 0x0f) << 2) as usize] as char);
            if pad {
                out.push('=');
            }
        }
        _ => unreachable!(),
    }
    out
}

/// Decodes RFC 4648 standard Base64 (accepts either canonical `=` padding or
/// unpadded inputs, while rejecting malformed characters or non-zero trailing bits).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, SshError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let unpadded = if let Some(stripped) = bytes.strip_suffix(b"==") {
        if !bytes.len().is_multiple_of(4) || stripped.len() % 4 != 2 {
            return Err(SshError::InvalidBase64);
        }
        stripped
    } else if let Some(stripped) = bytes.strip_suffix(b"=") {
        if !bytes.len().is_multiple_of(4) || stripped.len() % 4 != 3 {
            return Err(SshError::InvalidBase64);
        }
        stripped
    } else {
        bytes
    };

    if unpadded.len() % 4 == 1 {
        return Err(SshError::InvalidBase64);
    }

    let mut out = Vec::with_capacity((unpadded.len() * 3) / 4);
    let (chunks, rem) = unpadded.as_chunks::<4>();
    for &[c0, c1, c2, c3] in chunks {
        let v0 = b64_val(c0)?;
        let v1 = b64_val(c1)?;
        let v2 = b64_val(c2)?;
        let v3 = b64_val(c3)?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match rem {
        [] => {}
        [c0, c1] => {
            let v0 = b64_val(*c0)?;
            let v1 = b64_val(*c1)?;
            if (v1 & 0x0f) != 0 {
                return Err(SshError::InvalidBase64);
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let v0 = b64_val(*c0)?;
            let v1 = b64_val(*c1)?;
            let v2 = b64_val(*c2)?;
            if (v2 & 0x03) != 0 {
                return Err(SshError::InvalidBase64);
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => unreachable!(),
    }

    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, SshError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(SshError::InvalidBase64),
    }
}

/// Formats an OpenSSH `SHA256:<base64-no-pad>` fingerprint from a raw SSH public
/// key wire blob.
pub fn key_blob_fingerprint(pubkey_blob: &[u8]) -> String {
    let digest = sha256(pubkey_blob);
    format!("SHA256:{}", base64_encode(&digest, false))
}

/// Formats an OpenSSH `SHA256:<base64-no-pad>` fingerprint for an Ed25519 public key.
pub fn ed25519_fingerprint(pubkey: &[u8; 32]) -> String {
    let blob = encode_ed25519_pubkey_blob(pubkey);
    key_blob_fingerprint(&blob)
}

/// Formats an Ed25519 public key as an OpenSSH `authorized_keys` line.
pub fn format_authorized_key_line(pubkey: &[u8; 32], comment: Option<&str>) -> String {
    let blob = encode_ed25519_pubkey_blob(pubkey);
    let b64 = base64_encode(&blob, true);
    match comment {
        Some(c) if !c.trim().is_empty() => format!("{SSH_ED25519_ALG} {b64} {}", c.trim()),
        _ => format!("{SSH_ED25519_ALG} {b64}"),
    }
}

/// Parsed `ssh-ed25519` entry from an OpenSSH `authorized_keys` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedKey {
    /// Raw 32-byte RFC 8032 Ed25519 public key.
    pub pubkey: [u8; 32],
    /// Optional trailing comment field from the `authorized_keys` line.
    pub comment: Option<String>,
}

/// Parses a single `authorized_keys` line of the form
/// `ssh-ed25519 <base64> [comment]`.
///
/// Blank lines and `#`-prefixed comments return `Ok(None)`.
pub fn parse_authorized_key_line(line: &str) -> Result<Option<AuthorizedKey>, SshError> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    let (alg, rest) = split_ws_token(trimmed);
    if alg != SSH_ED25519_ALG {
        return Err(SshError::UnsupportedAlgorithm);
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    if rest.is_empty() {
        return Err(SshError::InvalidEncoding);
    }

    let (b64_token, comment_rest) = split_ws_token(rest);
    if b64_token.is_empty() {
        return Err(SshError::InvalidEncoding);
    }

    let blob = base64_decode(b64_token)?;
    let pubkey = decode_ed25519_pubkey_blob(&blob)?;
    let comment_trimmed = comment_rest.trim();
    let comment = if comment_trimmed.is_empty() {
        None
    } else {
        Some(comment_trimmed.to_string())
    };

    Ok(Some(AuthorizedKey { pubkey, comment }))
}

/// Parses all valid `ssh-ed25519` entries from an `authorized_keys` file body,
/// skipping blank lines, comments, and unsupported or malformed lines.
pub fn parse_authorized_keys(contents: &str) -> Vec<AuthorizedKey> {
    let mut keys = Vec::new();
    for line in contents.lines() {
        if let Ok(Some(entry)) = parse_authorized_key_line(line) {
            keys.push(entry);
        }
    }
    keys
}

fn split_ws_token(s: &str) -> (&str, &str) {
    match s.find([' ', '\t']) {
        Some(idx) => (&s[..idx], &s[idx..]),
        None => (s, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_crypto::ed25519_public_from_seed;

    #[test]
    fn mpint_matches_rfc4251_examples() {
        let mut w = SshWriter::new();
        w.write_mpint(&[]);
        assert_eq!(w.as_slice(), &[0, 0, 0, 0]);

        let mut w = SshWriter::new();
        w.write_mpint(&[0, 0, 0, 0]);
        assert_eq!(w.as_slice(), &[0, 0, 0, 0]);

        let mut w = SshWriter::new();
        w.write_mpint(&[0x00, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]);
        assert_eq!(
            w.as_slice(),
            &[0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]
        );

        let mut w = SshWriter::new();
        w.write_mpint(&[0x00, 0x80]);
        assert_eq!(w.as_slice(), &[0, 0, 0, 2, 0x00, 0x80]);

        let mut r = SshReader::new(&[0, 0, 0, 2, 0x00, 0x80]);
        assert_eq!(r.read_mpint_unsigned().unwrap(), &[0x80]);

        // Non-canonical leading zero before byte with MSB == 0 is rejected.
        let mut r = SshReader::new(&[0, 0, 0, 2, 0x00, 0x7f]);
        assert_eq!(r.read_mpint_unsigned(), Err(SshError::InvalidEncoding));
    }

    #[test]
    fn base64_roundtrip_and_strict_validation() {
        for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = base64_encode(sample, true);
            assert_eq!(base64_decode(&enc).unwrap(), sample);
            let enc_nopad = base64_encode(sample, false);
            assert_eq!(base64_decode(&enc_nopad).unwrap(), sample);
        }
        assert_eq!(base64_encode(b"foobar", true), "Zm9vYmFy");
        assert_eq!(base64_encode(b"f", true), "Zg==");
        assert_eq!(base64_encode(b"f", false), "Zg");
        assert_eq!(base64_decode("A"), Err(SshError::InvalidBase64));
        assert_eq!(base64_decode("Zh=="), Err(SshError::InvalidBase64));
        assert_eq!(base64_decode("Zm9v==="), Err(SshError::InvalidBase64));
    }

    #[test]
    fn authorized_keys_and_fingerprint_roundtrip() {
        let seed = [0x42u8; 32];
        let pubkey = ed25519_public_from_seed(&seed);
        let line = format_authorized_key_line(&pubkey, Some("joe@rustic-os"));
        assert!(line.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));

        let parsed = parse_authorized_key_line(&line).unwrap().unwrap();
        assert_eq!(parsed.pubkey, pubkey);
        assert_eq!(parsed.comment.as_deref(), Some("joe@rustic-os"));

        assert_eq!(parse_authorized_key_line("   # a comment").unwrap(), None);
        assert_eq!(parse_authorized_key_line("   ").unwrap(), None);
        assert_eq!(
            parse_authorized_key_line("ssh-rsa AAAAB3NzaC1yc2E= foo"),
            Err(SshError::UnsupportedAlgorithm)
        );

        let fp = ed25519_fingerprint(&pubkey);
        assert!(fp.starts_with("SHA256:"));
        assert!(!fp.ends_with('='));
        // 32-byte SHA-256 digest in unpadded base64 is always 43 characters.
        assert_eq!(fp.len(), "SHA256:".len() + 43);

        let file = format!("# header\n\n{line}\nssh-rsa AAAAB3Nza= ignored\n");
        let list = parse_authorized_keys(&file);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].pubkey, pubkey);
    }
}
