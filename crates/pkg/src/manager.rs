// SPDX-License-Identifier: Apache-2.0
//! Atomic RusticOS package manager backed by O(1) `RusticFS` CoW snapshots.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::error::PkgError;
use crate::format::{Package, validate_pkg_name, validate_pkg_path, validate_pkg_version};

/// Directory where installed package receipts (`/var/pkg/<name>.meta`) are stored.
pub const RECEIPT_DIR: &str = "/var/pkg";

/// Filesystem and CoW snapshot abstraction consumed by [`PkgManager`].
pub trait PkgFs {
    /// Creates directory `path`; implementations should treat an already-existing
    /// directory as idempotent `Ok(())`.
    fn mkdir(&mut self, path: &str) -> Result<(), PkgError>;

    /// Atomically creates or replaces file `path` with `data` and `executable` flag.
    fn write_file(&mut self, path: &str, data: &[u8], executable: bool) -> Result<(), PkgError>;

    /// Reads the complete byte contents of file `path`.
    fn read_file(&self, path: &str) -> Result<Vec<u8>, PkgError>;

    /// Removes file `path`.
    fn unlink(&mut self, path: &str) -> Result<(), PkgError>;

    /// Creates an O(1) copy-on-write snapshot named `name`.
    fn snap_create(&mut self, name: &str) -> Result<(), PkgError>;

    /// Rolls the entire filesystem back to the state captured in snapshot `name`.
    fn snap_rollback(&mut self, name: &str) -> Result<(), PkgError>;

    /// Deletes snapshot `name`.
    fn snap_delete(&mut self, name: &str) -> Result<(), PkgError>;
}

/// Persistent installation receipt stored at `/var/pkg/<name>.meta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReceipt {
    /// Installed package name.
    pub name: String,
    /// Installed package version string.
    pub version: String,
    /// Verified signer Ed25519 public key.
    pub signer_pubkey: [u8; 32],
    /// Verified SHA-256 digest of the canonical file table.
    pub payload_sha256: [u8; 32],
    /// Pre-install snapshot name (`pkg-pre-<name>-<seq>`) for O(1) rollback.
    pub snapshot_name: String,
    /// Monotonic kernel/system tick when installation occurred.
    pub installed_tick: u64,
    /// Absolute paths of all files installed by this package.
    pub files: Vec<String>,
}

impl InstallReceipt {
    /// Serializes this receipt into deterministic line-oriented UTF-8 metadata.
    pub fn encode_meta(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str("name=");
        out.push_str(&self.name);
        out.push('\n');
        out.push_str("version=");
        out.push_str(&self.version);
        out.push('\n');
        out.push_str("signer=");
        push_hex(&mut out, &self.signer_pubkey);
        out.push('\n');
        out.push_str("sha256=");
        push_hex(&mut out, &self.payload_sha256);
        out.push('\n');
        out.push_str("snapshot=");
        out.push_str(&self.snapshot_name);
        out.push('\n');
        let _ = writeln!(out, "tick={}", self.installed_tick);
        for file in &self.files {
            out.push_str("file=");
            out.push_str(file);
            out.push('\n');
        }
        out.into_bytes()
    }

    /// Parses a receipt previously serialized with [`Self::encode_meta`].
    pub fn decode_meta(bytes: &[u8]) -> Result<Self, PkgError> {
        let text = core::str::from_utf8(bytes).map_err(|_| PkgError::InvalidFormat)?;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut signer_pubkey: Option<[u8; 32]> = None;
        let mut payload_sha256: Option<[u8; 32]> = None;
        let mut snapshot_name: Option<String> = None;
        let mut installed_tick: Option<u64> = None;
        let mut files = Vec::new();

        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(PkgError::InvalidFormat)?;
            match key {
                "name" => {
                    validate_pkg_name(value)?;
                    name = Some(value.to_string());
                }
                "version" => {
                    validate_pkg_version(value)?;
                    version = Some(value.to_string());
                }
                "signer" => {
                    signer_pubkey = Some(decode_hex_32(value)?);
                }
                "sha256" => {
                    payload_sha256 = Some(decode_hex_32(value)?);
                }
                "snapshot" => {
                    validate_snapshot_name(value)?;
                    snapshot_name = Some(value.to_string());
                }
                "tick" => {
                    installed_tick =
                        Some(value.parse::<u64>().map_err(|_| PkgError::InvalidFormat)?);
                }
                "file" => {
                    validate_pkg_path(value)?;
                    files.push(value.to_string());
                }
                _ => return Err(PkgError::InvalidFormat),
            }
        }

        Ok(Self {
            name: name.ok_or(PkgError::InvalidFormat)?,
            version: version.ok_or(PkgError::InvalidFormat)?,
            signer_pubkey: signer_pubkey.ok_or(PkgError::InvalidFormat)?,
            payload_sha256: payload_sha256.ok_or(PkgError::InvalidFormat)?,
            snapshot_name: snapshot_name.ok_or(PkgError::InvalidFormat)?,
            installed_tick: installed_tick.ok_or(PkgError::InvalidFormat)?,
            files,
        })
    }
}

/// Atomic package installer and snapshot-based rollback manager.
#[derive(Clone, Debug)]
pub struct PkgManager {
    next_seq: u64,
}

impl Default for PkgManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PkgManager {
    /// Creates a new `PkgManager` starting snapshot sequence numbers at `1`.
    pub const fn new() -> Self {
        Self { next_seq: 1 }
    }

    /// Verifies `pkg_bytes` against `trusted_pubkeys`, captures an O(1)
    /// `pkg-pre-<name>-<seq>` CoW snapshot, installs all files, and writes
    /// `/var/pkg/<name>.meta`.
    ///
    /// Verification happens strictly BEFORE any filesystem or snapshot call.
    /// If any write fails mid-installation, the filesystem is automatically
    /// rolled back to the pre-install snapshot.
    pub fn install_and_activate<F: PkgFs>(
        &mut self,
        fs: &mut F,
        pkg_bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        tick: u64,
    ) -> Result<InstallReceipt, PkgError> {
        // 1. Verify signature, trust, digest, and all paths BEFORE touching fs.
        let pkg = Package::decode_and_verify(pkg_bytes, trusted_pubkeys)?;

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let snapshot_name = format!("pkg-pre-{}-{seq}", pkg.name);

        // 2. Capture O(1) pre-install snapshot.
        fs.snap_create(&snapshot_name)?;

        // 3. Apply files and receipt; auto-rollback on any filesystem failure.
        match apply_package(fs, &pkg, &snapshot_name, tick) {
            Ok(receipt) => Ok(receipt),
            Err(install_err) => {
                if fs.snap_rollback(&snapshot_name).is_err() {
                    return Err(PkgError::RollbackFailed);
                }
                Err(install_err)
            }
        }
    }

    /// Rolls the filesystem back to `snapshot_name` directly via `RusticFS` O(1)
    /// snapshot rollback without involving any AI or external service.
    pub fn rollback_package<F: PkgFs>(
        &self,
        fs: &mut F,
        snapshot_name: &str,
    ) -> Result<(), PkgError> {
        validate_snapshot_name(snapshot_name)?;
        fs.snap_rollback(snapshot_name)
    }

    /// Reads and parses `/var/pkg/<package_name>.meta`.
    pub fn read_receipt<F: PkgFs>(
        &self,
        fs: &F,
        package_name: &str,
    ) -> Result<InstallReceipt, PkgError> {
        validate_pkg_name(package_name)?;
        let path = format!("{RECEIPT_DIR}/{package_name}.meta");
        let bytes = fs.read_file(&path)?;
        InstallReceipt::decode_meta(&bytes)
    }
}

fn apply_package<F: PkgFs>(
    fs: &mut F,
    pkg: &Package,
    snapshot_name: &str,
    tick: u64,
) -> Result<InstallReceipt, PkgError> {
    let mut installed_paths = Vec::with_capacity(pkg.files.len());
    for file in &pkg.files {
        ensure_parent_dirs(fs, &file.path)?;
        fs.write_file(&file.path, &file.bytes, file.executable)?;
        installed_paths.push(file.path.clone());
    }

    let receipt = InstallReceipt {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        signer_pubkey: pkg.signer_pubkey,
        payload_sha256: pkg.payload_sha256,
        snapshot_name: snapshot_name.to_string(),
        installed_tick: tick,
        files: installed_paths,
    };

    let receipt_path = format!("{RECEIPT_DIR}/{}.meta", pkg.name);
    ensure_parent_dirs(fs, &receipt_path)?;
    fs.write_file(&receipt_path, &receipt.encode_meta(), false)?;

    Ok(receipt)
}

fn ensure_parent_dirs<F: PkgFs>(fs: &mut F, abs_path: &str) -> Result<(), PkgError> {
    let rest = abs_path.strip_prefix('/').ok_or(PkgError::InvalidPath)?;
    let mut parts = rest.split('/').peekable();
    let mut current = String::new();
    while let Some(part) = parts.next() {
        // Stop before the final filename component.
        if parts.peek().is_none() {
            break;
        }
        current.push('/');
        current.push_str(part);
        fs.mkdir(&current)?;
    }
    Ok(())
}

fn validate_snapshot_name(name: &str) -> Result<(), PkgError> {
    if name.is_empty() || name.len() > 128 {
        return Err(PkgError::InvalidName);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PkgError::InvalidName);
    }
    Ok(())
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], PkgError> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return Err(PkgError::InvalidFormat);
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, PkgError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PkgError::InvalidFormat),
    }
}
