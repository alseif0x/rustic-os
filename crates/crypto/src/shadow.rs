// SPDX-License-Identifier: Apache-2.0
//! Constant-time iterated HKDF-SHA256 password shadow hashing and verification
//! (`/etc/shadow.cfg`) with strict domain separation from `/vault` encryption keys.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::ct::ct_eq;
use crate::hmac::{hkdf_expand, hkdf_extract};

/// Current `/etc/shadow.cfg` line format tag.
pub const SHADOW_VERSION: &str = "v1";
/// Default iterated HKDF-SHA256 stretching rounds for login password verification.
pub const DEFAULT_SHADOW_ROUNDS: u32 = 1024;

const HKDF_INFO_SHADOW_SALT: &[u8] = b"rusticos-shadow-salt-v1";
const HKDF_INFO_SHADOW_KEY: &[u8] = b"rusticos-shadow-v1";

/// Privilege role assigned to a `/etc/shadow.cfg` user account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserRole {
    /// Full system administrator (user management, packages, settings, `sudo`).
    Admin,
    /// Unprivileged desktop account confined to `/home/<user>` and removable media.
    Standard,
}

impl UserRole {
    /// Returns the canonical lowercase string tag persisted in `/etc/shadow.cfg`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Standard => "standard",
        }
    }

    /// Parses a persisted role string (`"admin"` or `"standard"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "admin" => Some(Self::Admin),
            "standard" => Some(Self::Standard),
            _ => None,
        }
    }

    /// Returns `true` when this role holds administrative privileges.
    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// One parsed `/etc/shadow.cfg` user credential record (never stores plaintext passwords).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowEntry {
    pub username: String,
    pub salt: [u8; 16],
    pub verifier: [u8; 32],
    pub rounds: u32,
    pub role: UserRole,
}

/// Derives a 16-byte per-user shadow salt from caller-supplied seed entropy.
pub fn derive_shadow_salt(seed: &[u8]) -> [u8; 16] {
    let prk = hkdf_extract(HKDF_INFO_SHADOW_SALT, seed);
    let okm = hkdf_expand(&prk, HKDF_INFO_SHADOW_SALT, 16).expect("16-byte HKDF-SHA256 output");
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&okm);
    salt
}

/// Derives a 32-byte password verifier using iterated RFC 5869 `HKDF-SHA256`
/// under domain label `rusticos-shadow-v1` (cryptographically independent from `/vault`).
pub fn derive_shadow_verifier(password: &str, salt: &[u8; 16], rounds: u32) -> [u8; 32] {
    let iters = rounds.clamp(1, 16_384);
    let mut prk = hkdf_extract(salt, password.as_bytes());
    let mut acc = [0u8; 32];
    for r in 0..iters {
        let mut info = [0u8; 24];
        let tag_len = HKDF_INFO_SHADOW_KEY.len().min(20);
        info[..tag_len].copy_from_slice(&HKDF_INFO_SHADOW_KEY[..tag_len]);
        info[20..24].copy_from_slice(&r.to_le_bytes());
        let okm = hkdf_expand(&prk, &info, 32).expect("32-byte HKDF-SHA256 output");
        for (dst, src) in acc.iter_mut().zip(okm.iter()) {
            *dst ^= *src;
        }
        prk = hkdf_extract(&prk, &okm);
    }
    acc
}

fn is_valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_n<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = nibble(bytes[i * 2])?;
        let lo = nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

impl ShadowEntry {
    /// Creates a new KDF-backed administrator shadow entry for `username` and `password`.
    pub fn create(username: &str, password: &str, seed: &[u8]) -> Option<Self> {
        Self::create_with_role(username, password, UserRole::Admin, seed)
    }

    /// Creates a new KDF-backed shadow entry with an explicit privilege [`UserRole`].
    pub fn create_with_role(
        username: &str,
        password: &str,
        role: UserRole,
        seed: &[u8],
    ) -> Option<Self> {
        if !is_valid_username(username) || password.is_empty() || password.len() > 256 {
            return None;
        }
        let salt = derive_shadow_salt(seed);
        let verifier = derive_shadow_verifier(password, &salt, DEFAULT_SHADOW_ROUNDS);
        Some(Self {
            username: String::from(username),
            salt,
            verifier,
            rounds: DEFAULT_SHADOW_ROUNDS,
            role,
        })
    }

    /// Verifies `candidate` in constant time against this shadow entry.
    pub fn verify(&self, candidate: &str) -> bool {
        if candidate.is_empty() || candidate.len() > 256 {
            return false;
        }
        let derived = derive_shadow_verifier(candidate, &self.salt, self.rounds);
        ct_eq(&derived, &self.verifier)
    }

    /// Encodes this entry as a single `/etc/shadow.cfg` line
    /// (`v1:<user>:<salt>:<verifier>:<rounds>:<role>`).
    pub fn encode_line(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}",
            SHADOW_VERSION,
            self.username,
            encode_hex(&self.salt),
            encode_hex(&self.verifier),
            self.rounds,
            self.role.as_str()
        )
    }

    /// Parses one `/etc/shadow.cfg` line (supporting both legacy 5-field admin lines and
    /// 6-field role-tagged lines), returning `None` on any malformed field.
    pub fn parse_line(line: &str) -> Option<Self> {
        let mut parts = line.trim().split(':');
        let ver = parts.next()?;
        let username = parts.next()?;
        let salt_hex = parts.next()?;
        let verifier_hex = parts.next()?;
        let rounds_str = parts.next()?;
        let role = match parts.next() {
            None => UserRole::Admin,
            Some(raw_role) => UserRole::parse(raw_role)?,
        };
        if parts.next().is_some() || ver != SHADOW_VERSION || !is_valid_username(username) {
            return None;
        }
        let salt = decode_hex_n::<16>(salt_hex)?;
        let verifier = decode_hex_n::<32>(verifier_hex)?;
        let rounds = rounds_str.parse::<u32>().ok()?;
        if rounds == 0 || rounds > 16_384 {
            return None;
        }
        Some(Self {
            username: String::from(username),
            salt,
            verifier,
            rounds,
            role,
        })
    }
}

/// Parses all valid entries from `/etc/shadow.cfg`, skipping blank lines and comments.
pub fn parse_shadow_file(raw: &str) -> Vec<ShadowEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(entry) = ShadowEntry::parse_line(trimmed) {
            entries.push(entry);
        }
    }
    entries
}

/// Encodes all shadow entries into deterministic `/etc/shadow.cfg` text.
pub fn encode_shadow_file(entries: &[ShadowEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&entry.encode_line());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_entry_round_trips_verifies_and_never_exposes_plaintext() {
        let entry =
            ShadowEntry::create("joe", "MiClaveSegura2026!", b"rustic-pc:joe:seed1").unwrap();
        let line = entry.encode_line();
        assert!(!line.contains("MiClaveSegura2026!"));
        assert!(line.starts_with("v1:joe:"));

        let parsed = parse_shadow_file(&format!("# comment\n{line}\nmalformed:line\n"));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0], entry);
        assert!(parsed[0].verify("MiClaveSegura2026!"));
        assert!(!parsed[0].verify("MiClaveSegura2026?"));
        assert!(!parsed[0].verify(""));
    }

    #[test]
    fn rejects_invalid_usernames_and_empty_passwords() {
        assert!(ShadowEntry::create("", "secret", b"seed").is_none());
        assert!(ShadowEntry::create("bad:user", "secret", b"seed").is_none());
        assert!(ShadowEntry::create("joe", "", b"seed").is_none());
    }

    #[test]
    fn shadow_roles_round_trip_and_accept_legacy_five_field_lines() {
        let std_user =
            ShadowEntry::create_with_role("alice", "AlicePass!26", UserRole::Standard, b"seed-a")
                .unwrap();
        let line = std_user.encode_line();
        assert!(line.ends_with(":standard"));
        assert!(!line.contains("AlicePass!26"));
        let decoded = ShadowEntry::parse_line(&line).unwrap();
        assert_eq!(decoded, std_user);
        assert_eq!(decoded.role, UserRole::Standard);
        assert!(!decoded.role.is_admin());
        assert!(decoded.verify("AlicePass!26"));

        // Legacy 5-field line defaults to Admin role for full backward compatibility.
        let legacy_line = line.strip_suffix(":standard").unwrap();
        let legacy = ShadowEntry::parse_line(legacy_line).unwrap();
        assert_eq!(legacy.role, UserRole::Admin);
        assert!(legacy.role.is_admin());

        // Unknown role tag or trailing extra colon is rejected.
        let bad_role = format!("{legacy_line}:superuser");
        assert!(ShadowEntry::parse_line(&bad_role).is_none());
        let extra = format!("{line}:extra");
        assert!(ShadowEntry::parse_line(&extra).is_none());
    }
}
