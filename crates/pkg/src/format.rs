// SPDX-License-Identifier: Apache-2.0
//! Canonical Ed25519-signed RusticOS package binary format and strict validator.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::curve25519::{ed25519_public_from_seed, ed25519_sign, ed25519_verify};
use sha2::{Digest, Sha256};

use crate::error::PkgError;

/// Eight-byte magic header identifying RusticOS v1 signed packages.
pub const MAGIC: [u8; 8] = *b"RUSTPKG1";

/// Current canonical binary package format version.
pub const VERSION: u32 = 1;

/// Maximum UTF-8 byte length of a package name.
pub const MAX_NAME_LEN: usize = 64;

/// Maximum UTF-8 byte length of a package version string.
pub const MAX_VERSION_LEN: usize = 64;

/// Maximum UTF-8 byte length of an individual file path inside a package.
pub const MAX_PATH_LEN: usize = 256;

/// Maximum number of files permitted inside a single package.
pub const MAX_FILES: usize = 256;

/// Maximum byte size permitted for any single file inside a package (48 MiB).
pub const MAX_FILE_BYTES: usize = 48 * 1024 * 1024;

const FLAG_EXECUTABLE: u8 = 0x01;

/// Single file entry carried inside a signed [`Package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgFile {
    /// Absolute destination path (e.g. `"/bin/tool"`).
    pub path: String,
    /// Whether the destination file should be marked executable.
    pub executable: bool,
    /// Raw file contents.
    pub bytes: Vec<u8>,
}

/// Verified or freshly signed RusticOS binary package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    /// Safe package identifier (ASCII `[A-Za-z0-9._-]`, not starting with `.` or `-`).
    pub name: String,
    /// Package version string (printable ASCII, no whitespace/control chars).
    pub version: String,
    /// Signer's 32-byte Ed25519 public key.
    pub signer_pubkey: [u8; 32],
    /// Ordered list of files contained in the package.
    pub files: Vec<PkgFile>,
    /// SHA-256 digest over the canonical encoded file table.
    pub payload_sha256: [u8; 32],
    /// Ed25519 signature over the canonical signed header (which commits to `payload_sha256`).
    pub signature: [u8; 64],
}

impl Package {
    /// Builds and signs a new canonical RusticOS package with `seed`.
    pub fn create_signed(
        seed: &[u8; 32],
        name: &str,
        version: &str,
        files: Vec<PkgFile>,
    ) -> Result<Self, PkgError> {
        validate_pkg_name(name)?;
        validate_pkg_version(version)?;
        validate_files(&files)?;

        let signer_pubkey = ed25519_public_from_seed(seed);
        let file_table = encode_file_table(&files);
        let payload_sha256: [u8; 32] = Sha256::digest(&file_table).into();
        let header = encode_signed_header(
            name,
            version,
            &signer_pubkey,
            files.len() as u32,
            &payload_sha256,
        );
        let signature = ed25519_sign(seed, &header);

        Ok(Self {
            name: name.to_string(),
            version: version.to_string(),
            signer_pubkey,
            files,
            payload_sha256,
            signature,
        })
    }

    /// Serializes this package into its canonical binary wire format:
    /// `signed_header || signature (64B) || file_table`.
    pub fn encode(&self) -> Vec<u8> {
        let file_table = encode_file_table(&self.files);
        let header = encode_signed_header(
            &self.name,
            &self.version,
            &self.signer_pubkey,
            self.files.len() as u32,
            &self.payload_sha256,
        );
        let mut out = Vec::with_capacity(header.len() + 64 + file_table.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&file_table);
        out
    }

    /// Decodes a binary package and strictly verifies signer trust, Ed25519
    /// signature, payload SHA-256 digest, framing, and all file paths.
    pub fn decode_and_verify(bytes: &[u8], trusted_pubkeys: &[[u8; 32]]) -> Result<Self, PkgError> {
        let mut r = Reader::new(bytes);

        let magic = r.read_bytes(8)?;
        if magic != MAGIC {
            return Err(PkgError::InvalidFormat);
        }
        let version_num = r.read_u32()?;
        if version_num != VERSION {
            return Err(PkgError::UnsupportedVersion);
        }

        let name_len = usize::from(r.read_u16()?);
        if name_len > MAX_NAME_LEN {
            return Err(PkgError::TooLarge);
        }
        let name_bytes = r.read_bytes(name_len)?;
        let name = core::str::from_utf8(name_bytes).map_err(|_| PkgError::InvalidFormat)?;

        let ver_len = usize::from(r.read_u16()?);
        if ver_len > MAX_VERSION_LEN {
            return Err(PkgError::TooLarge);
        }
        let ver_bytes = r.read_bytes(ver_len)?;
        let version = core::str::from_utf8(ver_bytes).map_err(|_| PkgError::InvalidFormat)?;

        let signer_pubkey: [u8; 32] = r
            .read_bytes(32)?
            .try_into()
            .map_err(|_| PkgError::InvalidFormat)?;
        let file_count = r.read_u32()? as usize;
        if file_count > MAX_FILES {
            return Err(PkgError::TooLarge);
        }
        let payload_sha256: [u8; 32] = r
            .read_bytes(32)?
            .try_into()
            .map_err(|_| PkgError::InvalidFormat)?;

        let header_end = r.pos;
        let signed_header = &bytes[..header_end];

        let signature: [u8; 64] = r
            .read_bytes(64)?
            .try_into()
            .map_err(|_| PkgError::InvalidFormat)?;

        let file_table_bytes = r.remaining();

        // 1. Signer pubkey MUST be explicitly trusted.
        if !is_trusted_pubkey(&signer_pubkey, trusted_pubkeys) {
            return Err(PkgError::UntrustedSigner);
        }

        // 2. Verify Ed25519 signature over canonical signed header.
        ed25519_verify(&signer_pubkey, signed_header, &signature)
            .map_err(|_| PkgError::InvalidSignature)?;

        // 3. Verify SHA-256 digest over canonical file table.
        let actual_digest: [u8; 32] = Sha256::digest(file_table_bytes).into();
        if !ct_eq_32(&actual_digest, &payload_sha256) {
            return Err(PkgError::DigestMismatch);
        }

        // 4. Parse file table entries with strict bounds and no trailing bytes.
        let mut ft = Reader::new(file_table_bytes);
        let mut files = Vec::with_capacity(file_count);
        for _ in 0..file_count {
            let path_len = usize::from(ft.read_u16()?);
            if path_len > MAX_PATH_LEN {
                return Err(PkgError::TooLarge);
            }
            let path_raw = ft.read_bytes(path_len)?;
            let path = core::str::from_utf8(path_raw)
                .map_err(|_| PkgError::InvalidPath)?
                .to_string();

            let flags = ft.read_u8()?;
            if (flags & !FLAG_EXECUTABLE) != 0 {
                return Err(PkgError::InvalidFormat);
            }
            let executable = (flags & FLAG_EXECUTABLE) != 0;

            let data_len = ft.read_u32()? as usize;
            if data_len > MAX_FILE_BYTES {
                return Err(PkgError::TooLarge);
            }
            let data = ft.read_bytes(data_len)?.to_vec();

            files.push(PkgFile {
                path,
                executable,
                bytes: data,
            });
        }
        if !ft.is_empty() {
            return Err(PkgError::InvalidFormat);
        }

        // 5. Enforce strict name, version, and path safety rules.
        validate_pkg_name(name)?;
        validate_pkg_version(version)?;
        validate_files(&files)?;

        Ok(Self {
            name: name.to_string(),
            version: version.to_string(),
            signer_pubkey,
            files,
            payload_sha256,
            signature,
        })
    }
}

/// Validates a package identifier (single safe ASCII component).
pub fn validate_pkg_name(name: &str) -> Result<(), PkgError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(PkgError::InvalidName);
    }
    let bytes = name.as_bytes();
    if bytes[0] == b'.' || bytes[0] == b'-' {
        return Err(PkgError::InvalidName);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PkgError::InvalidName);
    }
    Ok(())
}

/// Validates a package version string (non-empty printable ASCII without whitespace).
pub fn validate_pkg_version(version: &str) -> Result<(), PkgError> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return Err(PkgError::InvalidName);
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(PkgError::InvalidName);
    }
    Ok(())
}

/// Strictly validates an absolute destination path inside a package.
///
/// Rejects relative paths, trailing slashes, empty segments (`//`), `.` / `..`
/// traversal components, backslashes, NUL bytes, and ASCII control characters.
pub fn validate_pkg_path(path: &str) -> Result<(), PkgError> {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err(PkgError::InvalidPath);
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(PkgError::InvalidPath);
    };
    if rest.is_empty() || path.ends_with('/') {
        return Err(PkgError::InvalidPath);
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(PkgError::InvalidPath);
    }
    for component in rest.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(PkgError::InvalidPath);
        }
    }
    Ok(())
}

fn validate_files(files: &[PkgFile]) -> Result<(), PkgError> {
    if files.len() > MAX_FILES {
        return Err(PkgError::TooLarge);
    }
    let mut seen_paths = BTreeSet::new();
    let mut dir_prefixes = BTreeSet::new();

    for file in files {
        validate_pkg_path(&file.path)?;
        if file.bytes.len() > MAX_FILE_BYTES {
            return Err(PkgError::TooLarge);
        }
        if !seen_paths.insert(file.path.as_str()) {
            return Err(PkgError::InvalidPath);
        }
        // Record every ancestor directory prefix to catch file/directory conflicts.
        let mut cursor = file.path.as_str();
        while let Some(idx) = cursor.rfind('/') {
            if idx == 0 {
                break;
            }
            let parent = &cursor[..idx];
            dir_prefixes.insert(parent);
            cursor = parent;
        }
    }

    for file in files {
        if dir_prefixes.contains(file.path.as_str()) {
            return Err(PkgError::InvalidPath);
        }
    }
    Ok(())
}

fn encode_signed_header(
    name: &str,
    version: &str,
    signer_pubkey: &[u8; 32],
    file_count: u32,
    payload_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 4 + 2 + name.len() + 2 + version.len() + 32 + 4 + 32);
    buf.extend_from_slice(&MAGIC);
    buf.extend_from_slice(&VERSION.to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(&(version.len() as u16).to_le_bytes());
    buf.extend_from_slice(version.as_bytes());
    buf.extend_from_slice(signer_pubkey);
    buf.extend_from_slice(&file_count.to_le_bytes());
    buf.extend_from_slice(payload_sha256);
    buf
}

fn encode_file_table(files: &[PkgFile]) -> Vec<u8> {
    let total: usize = files
        .iter()
        .map(|f| 2 + f.path.len() + 1 + 4 + f.bytes.len())
        .sum();
    let mut buf = Vec::with_capacity(total);
    for file in files {
        buf.extend_from_slice(&(file.path.len() as u16).to_le_bytes());
        buf.extend_from_slice(file.path.as_bytes());
        buf.push(if file.executable { FLAG_EXECUTABLE } else { 0 });
        buf.extend_from_slice(&(file.bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&file.bytes);
    }
    buf
}

fn is_trusted_pubkey(pk: &[u8; 32], trusted: &[[u8; 32]]) -> bool {
    let mut matched = false;
    for candidate in trusted {
        if ct_eq_32(pk, candidate) {
            matched = true;
        }
    }
    matched
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], PkgError> {
        let end = self.pos.checked_add(len).ok_or(PkgError::InvalidFormat)?;
        if end > self.data.len() {
            return Err(PkgError::InvalidFormat);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, PkgError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, PkgError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, PkgError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn craft_signed_pkg_with_declared_file_len(seed: &[u8; 32], declared_len: u32) -> Vec<u8> {
        let signer_pubkey = ed25519_public_from_seed(seed);
        let path = "/var/pkg/initramfs.cpio.gz";
        let mut file_table = Vec::new();
        file_table.extend_from_slice(&(path.len() as u16).to_le_bytes());
        file_table.extend_from_slice(path.as_bytes());
        file_table.push(0);
        file_table.extend_from_slice(&declared_len.to_le_bytes());

        let payload_sha256: [u8; 32] = Sha256::digest(&file_table).into();
        let header =
            encode_signed_header("driver-domain", "4.2.0", &signer_pubkey, 1, &payload_sha256);
        let sig = ed25519_sign(seed, &header);

        let mut wire = Vec::with_capacity(header.len() + 64 + file_table.len());
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&sig);
        wire.extend_from_slice(&file_table);
        wire
    }

    #[test]
    fn max_file_bytes_ceiling_is_48_mib_and_enforced_before_allocation() {
        assert_eq!(MAX_FILE_BYTES, 48 * 1024 * 1024);

        let seed = [0x5Au8; 32];
        let pubkey = ed25519_public_from_seed(&seed);

        // Above old 16 MiB cap (e.g. 29 MiB initramfs) and exact 48 MiB ceiling pass the
        // length ceiling check and fail only because the synthetic wire buffer has no payload.
        for allowed_len in [29 * 1024 * 1024u32, MAX_FILE_BYTES as u32] {
            let wire = craft_signed_pkg_with_declared_file_len(&seed, allowed_len);
            assert_eq!(
                Package::decode_and_verify(&wire, &[pubkey]),
                Err(PkgError::InvalidFormat)
            );
        }

        // `MAX_FILE_BYTES + 1` is immediately rejected as `PkgError::TooLarge` without allocating.
        let too_large_wire =
            craft_signed_pkg_with_declared_file_len(&seed, (MAX_FILE_BYTES as u32) + 1);
        assert_eq!(
            Package::decode_and_verify(&too_large_wire, &[pubkey]),
            Err(PkgError::TooLarge)
        );

        // Valid small package still round-trips cleanly.
        let pkg = Package::create_signed(
            &seed,
            "driver-domain",
            "4.2.0",
            vec![PkgFile {
                path: "/var/pkg/manifest.json".to_string(),
                executable: false,
                bytes: b"{\"ok\":true}".to_vec(),
            }],
        )
        .unwrap();
        let encoded = pkg.encode();
        assert_eq!(Package::decode_and_verify(&encoded, &[pubkey]), Ok(pkg));
    }
}
