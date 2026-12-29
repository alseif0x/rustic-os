// SPDX-License-Identifier: Apache-2.0
//! Backward-compatible Ed25519-signed `.rpkg` v2 (`RUSTPKG2`) archive codec,
//! `AnyPackage` v1/v2 dispatcher, and shared cross-channel activation validator.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;

use rustic_crypto::curve25519::{ed25519_public_from_seed, ed25519_sign, ed25519_verify};
use sha2::{Digest, Sha256};

pub use crate::dna::DistributionChannel;
use crate::dna::{
    ApplicationDna, DataClass, MAX_DNA_BYTES, UpgradeReport, compare_versions, decode_dna_bytes,
    encode_dna, generate_upgrade_report, is_user_data_reserved_path, parse_permission_tokens,
    validate_dna,
};
use crate::error::PkgError;
use crate::format::{
    MAGIC, MAX_FILE_BYTES, MAX_FILES, MAX_NAME_LEN, MAX_PATH_LEN, MAX_VERSION_LEN, Package,
    validate_pkg_name, validate_pkg_path, validate_pkg_version,
};
use crate::manager::InstallReceipt;

/// Eight-byte magic header identifying RusticOS v2 signed packages with embedded DNA.
pub const MAGIC_V2: [u8; 8] = *b"RUSTPKG2";

/// Canonical binary format version for `.rpkg` v2 archives.
pub const VERSION_V2: u32 = 2;

/// Maximum UTF-8 byte length of a pinned `source_identity` string.
pub const MAX_SOURCE_ID_LEN: usize = 128;

const FLAG_EXECUTABLE: u8 = 0x01;

/// Allowed payload file classes inside a signed `RUSTPKG2` archive.
///
/// `UserData` is intentionally absent and strictly forbidden inside package payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FileClass {
    /// Package-owned binary, manifest, or immutable asset removed on uninstall.
    PackageOwned = 1,
    /// Ephemeral cache artifact removed only when `purge_cache` is requested.
    Cache = 2,
}

impl FileClass {
    /// Wire tag byte encoded inside `RUSTPKG2` file table entries.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Decodes a wire tag byte into a [`FileClass`].
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::PackageOwned),
            2 => Some(Self::Cache),
            _ => None,
        }
    }

    /// Canonical lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PackageOwned => "package_owned",
            Self::Cache => "cache",
        }
    }
}

/// Single classified file entry carried inside a signed [`PackageV2`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgFileV2 {
    /// Absolute destination path (strictly non-UserData).
    pub path: String,
    /// Whether the destination file should be marked executable.
    pub executable: bool,
    /// Ownership class (`PackageOwned` or `Cache`).
    pub file_class: FileClass,
    /// Raw file bytes.
    pub bytes: Vec<u8>,
}

/// Verified or freshly signed RusticOS v2 package (`RUSTPKG2`) embedding [`ApplicationDna`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageV2 {
    pub name: String,
    pub version: String,
    pub channel: DistributionChannel,
    pub source_identity: String,
    pub signer_pubkey: [u8; 32],
    pub dna: ApplicationDna,
    pub dna_sha256: [u8; 32],
    pub files: Vec<PkgFileV2>,
    pub payload_sha256: [u8; 32],
    pub signature: [u8; 64],
}

impl PackageV2 {
    /// Validates `dna`, `source_identity`, and classified `files`, then signs a canonical
    /// `RUSTPKG2` archive with Ed25519 `seed`.
    pub fn create_signed(
        seed: &[u8; 32],
        source_identity: &str,
        dna: ApplicationDna,
        files: Vec<PkgFileV2>,
    ) -> Result<Self, PkgError> {
        validate_source_identity(source_identity)?;
        validate_dna(&dna).map_err(PkgError::from)?;
        validate_files_v2(&files, &dna)?;

        let dna_bytes = encode_dna(&dna).into_bytes();
        if dna_bytes.is_empty() || dna_bytes.len() > MAX_DNA_BYTES {
            return Err(PkgError::TooLarge);
        }
        let dna_sha256: [u8; 32] = Sha256::digest(&dna_bytes).into();
        let file_table = encode_file_table_v2(&files);
        let payload_sha256: [u8; 32] = Sha256::digest(&file_table).into();
        let signer_pubkey = ed25519_public_from_seed(seed);

        let header = encode_signed_header_v2(&HeaderFieldsV2 {
            name: &dna.id,
            version: &dna.version,
            channel: dna.channel,
            source_identity,
            signer_pubkey: &signer_pubkey,
            dna_len: dna_bytes.len() as u32,
            dna_sha256: &dna_sha256,
            file_count: files.len() as u32,
            payload_sha256: &payload_sha256,
        });
        let signature = ed25519_sign(seed, &header);

        Ok(Self {
            name: dna.id.clone(),
            version: dna.version.clone(),
            channel: dna.channel,
            source_identity: source_identity.to_string(),
            signer_pubkey,
            dna,
            dna_sha256,
            files,
            payload_sha256,
            signature,
        })
    }

    /// Serializes this package into its canonical `RUSTPKG2` binary wire format:
    /// `signed_header || signature (64B) || dna_bytes || file_table_v2`.
    pub fn encode(&self) -> Vec<u8> {
        let dna_bytes = encode_dna(&self.dna).into_bytes();
        let file_table = encode_file_table_v2(&self.files);
        let header = encode_signed_header_v2(&HeaderFieldsV2 {
            name: &self.name,
            version: &self.version,
            channel: self.channel,
            source_identity: &self.source_identity,
            signer_pubkey: &self.signer_pubkey,
            dna_len: dna_bytes.len() as u32,
            dna_sha256: &self.dna_sha256,
            file_count: self.files.len() as u32,
            payload_sha256: &self.payload_sha256,
        });
        let mut out = Vec::with_capacity(header.len() + 64 + dna_bytes.len() + file_table.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&dna_bytes);
        out.extend_from_slice(&file_table);
        out
    }

    /// Strictly decodes and verifies a `RUSTPKG2` archive BEFORE any filesystem write:
    /// trust check -> Ed25519 signature -> SHA-256 (DNA + file table) -> DNA validation ->
    /// header/DNA consistency -> classified path safety checks.
    pub fn decode_and_verify(bytes: &[u8], trusted_pubkeys: &[[u8; 32]]) -> Result<Self, PkgError> {
        let mut r = ReaderV2::new(bytes);

        if r.read_bytes(8)? != MAGIC_V2 {
            return Err(PkgError::InvalidFormat);
        }
        if r.read_u32()? != VERSION_V2 {
            return Err(PkgError::UnsupportedVersion);
        }

        let name_len = usize::from(r.read_u16()?);
        if name_len > MAX_NAME_LEN {
            return Err(PkgError::TooLarge);
        }
        let name =
            core::str::from_utf8(r.read_bytes(name_len)?).map_err(|_| PkgError::InvalidFormat)?;

        let ver_len = usize::from(r.read_u16()?);
        if ver_len > MAX_VERSION_LEN {
            return Err(PkgError::TooLarge);
        }
        let version =
            core::str::from_utf8(r.read_bytes(ver_len)?).map_err(|_| PkgError::InvalidFormat)?;

        let channel = DistributionChannel::from_tag(r.read_u8()?).ok_or(PkgError::InvalidFormat)?;

        let source_len = usize::from(r.read_u16()?);
        if source_len == 0 || source_len > MAX_SOURCE_ID_LEN {
            return Err(PkgError::InvalidName);
        }
        let source_identity =
            core::str::from_utf8(r.read_bytes(source_len)?).map_err(|_| PkgError::InvalidFormat)?;

        let signer_pubkey: [u8; 32] = r
            .read_bytes(32)?
            .try_into()
            .map_err(|_| PkgError::InvalidFormat)?;

        let dna_len = r.read_u32()? as usize;
        if dna_len == 0 || dna_len > MAX_DNA_BYTES {
            return Err(PkgError::TooLarge);
        }
        let dna_sha256: [u8; 32] = r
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

        let dna_bytes = r.read_bytes(dna_len)?;
        let file_table_bytes = r.remaining();

        // 1. Trust check.
        if !is_trusted_pubkey(&signer_pubkey, trusted_pubkeys) {
            return Err(PkgError::UntrustedSigner);
        }

        // 2. Ed25519 signature over canonical signed header.
        ed25519_verify(&signer_pubkey, signed_header, &signature)
            .map_err(|_| PkgError::InvalidSignature)?;

        // 3. SHA-256 digests over embedded DNA and file table.
        let actual_dna_sha: [u8; 32] = Sha256::digest(dna_bytes).into();
        if !ct_eq_32(&actual_dna_sha, &dna_sha256) {
            return Err(PkgError::DigestMismatch);
        }
        let actual_payload_sha: [u8; 32] = Sha256::digest(file_table_bytes).into();
        if !ct_eq_32(&actual_payload_sha, &payload_sha256) {
            return Err(PkgError::DigestMismatch);
        }

        // 4. Validate header fields and embedded ApplicationDna.
        validate_pkg_name(name)?;
        validate_pkg_version(version)?;
        validate_source_identity(source_identity)?;
        let dna = decode_dna_bytes(dna_bytes)?;
        if dna.id != name || dna.version != version || dna.channel != channel {
            return Err(PkgError::InvalidDna);
        }

        // 5. Parse file table v2 with strict bounds and no trailing bytes.
        let mut ft = ReaderV2::new(file_table_bytes);
        let mut files = Vec::with_capacity(file_count);
        for _ in 0..file_count {
            let path_len = usize::from(ft.read_u16()?);
            if path_len > MAX_PATH_LEN {
                return Err(PkgError::TooLarge);
            }
            let path = core::str::from_utf8(ft.read_bytes(path_len)?)
                .map_err(|_| PkgError::InvalidPath)?
                .to_string();
            let flags = ft.read_u8()?;
            if (flags & !FLAG_EXECUTABLE) != 0 {
                return Err(PkgError::InvalidFormat);
            }
            let executable = (flags & FLAG_EXECUTABLE) != 0;
            let file_class = FileClass::from_tag(ft.read_u8()?).ok_or(PkgError::InvalidFormat)?;
            let data_len = ft.read_u32()? as usize;
            if data_len > MAX_FILE_BYTES {
                return Err(PkgError::TooLarge);
            }
            let data = ft.read_bytes(data_len)?.to_vec();
            files.push(PkgFileV2 {
                path,
                executable,
                file_class,
                bytes: data,
            });
        }
        if !ft.is_empty() {
            return Err(PkgError::InvalidFormat);
        }

        // 6. Enforce classified path rules (forbidding UserData/system paths & overlaps).
        validate_files_v2(&files, &dna)?;

        Ok(Self {
            name: name.to_string(),
            version: version.to_string(),
            channel,
            source_identity: source_identity.to_string(),
            signer_pubkey,
            dna,
            dna_sha256,
            files,
            payload_sha256,
            signature,
        })
    }
}

/// Backward-compatible package wrapper decoding either `RUSTPKG1` (v1) or `RUSTPKG2` (v2).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyPackage {
    V1(Package),
    V2(PackageV2),
}

impl AnyPackage {
    /// Inspects the 8-byte magic header and strictly verifies a v1 or v2 `.rpkg` archive.
    pub fn decode_and_verify(bytes: &[u8], trusted_pubkeys: &[[u8; 32]]) -> Result<Self, PkgError> {
        match bytes.get(..8) {
            Some(magic) if magic == MAGIC => {
                Package::decode_and_verify(bytes, trusted_pubkeys).map(Self::V1)
            }
            Some(magic) if magic == MAGIC_V2 => {
                PackageV2::decode_and_verify(bytes, trusted_pubkeys).map(Self::V2)
            }
            _ => Err(PkgError::InvalidFormat),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::V1(p) => &p.name,
            Self::V2(p) => &p.name,
        }
    }

    pub fn version(&self) -> &str {
        match self {
            Self::V1(p) => &p.version,
            Self::V2(p) => &p.version,
        }
    }

    pub const fn format_version(&self) -> u32 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => VERSION_V2,
        }
    }

    pub const fn signer_pubkey(&self) -> &[u8; 32] {
        match self {
            Self::V1(p) => &p.signer_pubkey,
            Self::V2(p) => &p.signer_pubkey,
        }
    }

    pub const fn dna(&self) -> Option<&ApplicationDna> {
        match self {
            Self::V1(_) => None,
            Self::V2(p) => Some(&p.dna),
        }
    }
}

/// Host target context consumed by the shared cross-channel [`validate_activation`] gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostActivationContext {
    pub host_arch: String,
    pub host_abi_version: u32,
    pub clean_edition_block_ai: bool,
    pub allow_ai: bool,
    pub allow_source_migration: bool,
}

impl HostActivationContext {
    /// Default RusticOS `x86_64` ABI v1 activation context.
    pub fn default_x86_64() -> Self {
        Self {
            host_arch: String::from("x86_64"),
            host_abi_version: 1,
            clean_edition_block_ai: false,
            allow_ai: false,
            allow_source_migration: false,
        }
    }
}

/// Advisory permission difference between an existing installation and a candidate package.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PermissionDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub expanded: Vec<String>,
    pub narrowed: Vec<String>,
}

/// Verified activation plan returned by [`validate_activation`] prior to filesystem mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationPlan {
    pub name: String,
    pub version: String,
    pub channel: DistributionChannel,
    pub source_identity: String,
    pub is_upgrade: bool,
    pub previous_version: Option<String>,
    pub permission_diff: PermissionDiff,
    pub upgrade_report: Option<UpgradeReport>,
}

/// Shared cross-channel activation validator applied identically to `Store`, `PrivateRepo`,
/// `Community`, and `OfflineArchive` packages.
///
/// Enforces target arch, host ABI window, Clean Edition AI policy, pinned source identity and
/// signer continuity across upgrades, dependency satisfaction, and computes permission/upgrade
/// diffs before any filesystem write occurs.
pub fn validate_activation(
    pkg: &PackageV2,
    host: &HostActivationContext,
    installed_receipts: &[InstallReceipt],
    previous_dna: Option<&ApplicationDna>,
) -> Result<ActivationPlan, PkgError> {
    if pkg.dna.arch != "noarch" && pkg.dna.arch != host.host_arch {
        return Err(PkgError::IncompatibleArch);
    }
    if host.host_abi_version < pkg.dna.abi_min || host.host_abi_version > pkg.dna.abi_max {
        return Err(PkgError::IncompatibleAbi);
    }
    if host.clean_edition_block_ai && !host.allow_ai && package_v2_targets_ai(pkg) {
        return Err(PkgError::CleanEditionAiBlocked);
    }

    let existing = installed_receipts.iter().find(|r| r.name == pkg.name);
    if let Some(prev) = existing
        && !host.allow_source_migration
    {
        if let Some(ref pinned_src) = prev.source_identity
            && pinned_src != &pkg.source_identity
        {
            return Err(PkgError::SourceMismatch);
        }
        if !ct_eq_32(&prev.signer_pubkey, &pkg.signer_pubkey) {
            return Err(PkgError::SourceMismatch);
        }
    }

    let missing = find_missing_dependencies(&pkg.dna, installed_receipts);
    if !missing.is_empty() {
        return Err(PkgError::DependencyMissing);
    }

    let (permission_diff, upgrade_report) = compute_diff_and_report(pkg, previous_dna);

    Ok(ActivationPlan {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        channel: pkg.channel,
        source_identity: pkg.source_identity.clone(),
        is_upgrade: existing.is_some(),
        previous_version: existing.map(|r| r.version.clone()),
        permission_diff,
        upgrade_report,
    })
}

/// Returns human-readable descriptions of any dependencies declared by `dna` that are absent
/// or outside their declared `[min_version, max_version]` window.
pub fn find_missing_dependencies(
    dna: &ApplicationDna,
    installed_receipts: &[InstallReceipt],
) -> Vec<String> {
    let mut missing = Vec::new();
    for dep in &dna.dependencies {
        let Some(inst) = installed_receipts.iter().find(|r| r.name == dep.name) else {
            missing.push(format!("{} (>={})", dep.name, dep.min_version));
            continue;
        };
        if compare_versions(&inst.version, &dep.min_version) == Ordering::Less {
            missing.push(format!(
                "{} (installed {}, need >={})",
                dep.name, inst.version, dep.min_version
            ));
            continue;
        }
        if let Some(ref max_v) = dep.max_version
            && compare_versions(&inst.version, max_v) == Ordering::Greater
        {
            missing.push(format!(
                "{} (installed {}, need <={})",
                dep.name, inst.version, max_v
            ));
        }
    }
    missing
}

/// Computes the advisory [`PermissionDiff`] and optional [`UpgradeReport`] for `pkg`.
pub(crate) fn compute_diff_and_report(
    pkg: &PackageV2,
    previous_dna: Option<&ApplicationDna>,
) -> (PermissionDiff, Option<UpgradeReport>) {
    if let Some(prev) = previous_dna {
        let report = generate_upgrade_report(prev, &pkg.dna);
        let old_res: BTreeSet<&str> = prev
            .requested_permissions
            .iter()
            .map(|p| p.resource.as_str())
            .collect();
        let new_res: BTreeSet<&str> = pkg
            .dna
            .requested_permissions
            .iter()
            .map(|p| p.resource.as_str())
            .collect();
        let mut added = Vec::new();
        let mut removed = Vec::new();
        for p in &pkg.dna.requested_permissions {
            if !old_res.contains(p.resource.as_str()) {
                added.push(format!("{}:{}", p.resource, p.action_mask));
            }
        }
        for p in &prev.requested_permissions {
            if !new_res.contains(p.resource.as_str()) {
                removed.push(format!("{}:{}", p.resource, p.action_mask));
            }
        }
        added.sort();
        removed.sort();
        let diff = PermissionDiff {
            added,
            removed,
            expanded: report.permissions_expanded.clone(),
            narrowed: report.permissions_narrowed.clone(),
        };
        (diff, Some(report))
    } else {
        let mut added_map: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for p in &pkg.dna.requested_permissions {
            let tokens = parse_permission_tokens(&p.resource, &p.action_mask)
                .map(|(_, t)| t)
                .unwrap_or_default();
            added_map.insert(p.resource.as_str(), tokens);
        }
        let mut added = Vec::new();
        for (res, toks) in added_map {
            for tok in toks {
                added.push(format!("{res}:{tok}"));
            }
        }
        (
            PermissionDiff {
                added: added.clone(),
                removed: Vec::new(),
                expanded: added,
                narrowed: Vec::new(),
            },
            None,
        )
    }
}

/// Returns `true` when `pkg` identifies an AI / assistant / MCP package or installs AI paths.
pub fn package_v2_targets_ai(pkg: &PackageV2) -> bool {
    is_ai_stem(&pkg.name.trim().to_ascii_lowercase())
        || pkg.files.iter().any(|f| is_ai_component_path(&f.path))
}

fn is_ai_stem(stem: &str) -> bool {
    let s = stem.strip_suffix(".elf").unwrap_or(stem);
    let s = s.strip_prefix("rustic-").unwrap_or(s);
    let exact = [
        "assistant",
        "guest-agent",
        "mcp-adapter",
        "ai-local",
        "copilot",
        "ai",
        "llm",
    ];
    let pfx = [
        "ai-",
        "llm-",
        "copilot",
        "assistant-",
        "guest-agent-",
        "mcp-adapter-",
    ];
    exact.contains(&s) || pfx.iter().any(|p| s.starts_with(p))
}

fn is_ai_component_path(path: &str) -> bool {
    let l = path.trim().to_ascii_lowercase();
    matches!(l.as_str(), "/etc/assistant" | "/var/ai")
        || l.starts_with("/etc/assistant/")
        || l.starts_with("/var/ai/")
        || is_ai_stem(l.rsplit('/').next().unwrap_or(""))
}

/// Validates a pinned `source_identity` string (non-empty printable ASCII without whitespace).
pub fn validate_source_identity(source_identity: &str) -> Result<(), PkgError> {
    if source_identity.is_empty() || source_identity.len() > MAX_SOURCE_ID_LEN {
        return Err(PkgError::InvalidName);
    }
    if !source_identity
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(PkgError::InvalidName);
    }
    Ok(())
}

fn is_forbidden_payload_path(path: &str) -> bool {
    is_user_data_reserved_path(path)
        || path == "/vault"
        || path.starts_with("/vault/")
        || path == "/var/pkg"
        || path.starts_with("/var/pkg/")
}

fn paths_overlap(a: &str, b: &str) -> bool {
    a == b
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
        || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
}

fn validate_files_v2(files: &[PkgFileV2], dna: &ApplicationDna) -> Result<(), PkgError> {
    if files.len() > MAX_FILES {
        return Err(PkgError::TooLarge);
    }
    let user_data_paths: Vec<&str> = dna
        .data_paths
        .iter()
        .filter(|dp| dp.class == DataClass::UserData)
        .map(|dp| dp.path.as_str())
        .collect();

    let mut seen_paths = BTreeSet::new();
    let mut dir_prefixes = BTreeSet::new();

    for file in files {
        validate_pkg_path(&file.path)?;
        if is_forbidden_payload_path(&file.path) {
            return Err(PkgError::InvalidPath);
        }
        if user_data_paths.iter().any(|u| paths_overlap(&file.path, u)) {
            return Err(PkgError::InvalidPath);
        }
        if file.bytes.len() > MAX_FILE_BYTES {
            return Err(PkgError::TooLarge);
        }
        if !seen_paths.insert(file.path.as_str()) {
            return Err(PkgError::InvalidPath);
        }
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

struct HeaderFieldsV2<'a> {
    name: &'a str,
    version: &'a str,
    channel: DistributionChannel,
    source_identity: &'a str,
    signer_pubkey: &'a [u8; 32],
    dna_len: u32,
    dna_sha256: &'a [u8; 32],
    file_count: u32,
    payload_sha256: &'a [u8; 32],
}

fn encode_signed_header_v2(h: &HeaderFieldsV2<'_>) -> Vec<u8> {
    let cap = 8
        + 4
        + 2
        + h.name.len()
        + 2
        + h.version.len()
        + 1
        + 2
        + h.source_identity.len()
        + 32
        + 4
        + 32
        + 4
        + 32;
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&MAGIC_V2);
    buf.extend_from_slice(&VERSION_V2.to_le_bytes());
    buf.extend_from_slice(&(h.name.len() as u16).to_le_bytes());
    buf.extend_from_slice(h.name.as_bytes());
    buf.extend_from_slice(&(h.version.len() as u16).to_le_bytes());
    buf.extend_from_slice(h.version.as_bytes());
    buf.push(h.channel.tag());
    buf.extend_from_slice(&(h.source_identity.len() as u16).to_le_bytes());
    buf.extend_from_slice(h.source_identity.as_bytes());
    buf.extend_from_slice(h.signer_pubkey);
    buf.extend_from_slice(&h.dna_len.to_le_bytes());
    buf.extend_from_slice(h.dna_sha256);
    buf.extend_from_slice(&h.file_count.to_le_bytes());
    buf.extend_from_slice(h.payload_sha256);
    buf
}

fn encode_file_table_v2(files: &[PkgFileV2]) -> Vec<u8> {
    let total: usize = files
        .iter()
        .map(|f| 2 + f.path.len() + 1 + 1 + 4 + f.bytes.len())
        .sum();
    let mut buf = Vec::with_capacity(total);
    for file in files {
        buf.extend_from_slice(&(file.path.len() as u16).to_le_bytes());
        buf.extend_from_slice(file.path.as_bytes());
        buf.push(if file.executable { FLAG_EXECUTABLE } else { 0 });
        buf.push(file.file_class.tag());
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

struct ReaderV2<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ReaderV2<'a> {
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
