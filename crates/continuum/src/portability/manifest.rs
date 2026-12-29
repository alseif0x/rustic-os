// SPDX-License-Identifier: Apache-2.0
//! Unified [`SecretGrantScrubber`], path guards, deterministic JSON helpers, and real `RusticFS`
//! tree utilities shared by `#323` Open Workspace Exit Export and `#305` `.rcapsule`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::contains_forbidden_secret_or_grant;
use rustic_crypto::sha256;
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef,
};

use super::PortabilityError;

const SECRET_EXTS: [&str; 6] = [".key", ".pem", ".p12", ".pfx", ".kdbx", ".jks"];
const SECRET_PATHS: [&str; 16] = [
    "/vault",
    "vault.rfsenc",
    "/etc/shadow",
    ".ssh/id_",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".gnupg/private",
    "credentials.json",
    "passwords.csv",
    "logins.json",
    "cookies.sqlite",
    "key4.db",
    "/.env",
    ".env.local",
    ".keychain",
];
const GRANT_PATHS: [&str; 7] = [
    "active_grants",
    "grants.json",
    "rbus_grants",
    "capabilities.grant",
    "permission_grants",
    "/etc/agents/grants",
    ".grant",
];
const SESSION_PATHS: [&str; 5] = [
    "active_session",
    "sessions.json",
    "session.cookie",
    "/run/sessions",
    "/var/sessions",
];
const LIVE_PROC_PATHS: [&str; 4] = [
    "/proc/",
    "live_process",
    "proc_snapshot",
    "process_memory.dump",
];
const PEM_MARKERS: [&[u8]; 5] = [
    b"BEGIN PRIVATE KEY",
    b"BEGIN RSA PRIVATE KEY",
    b"BEGIN EC PRIVATE KEY",
    b"BEGIN OPENSSH PRIVATE KEY",
    b"BEGIN PGP PRIVATE KEY BLOCK",
];
const GRANT_MARKERS_CI: [&[u8]; 6] = [
    b"active_grants",
    b"grant_token=",
    b"live_grant=",
    b"grant_id=",
    b"rbus_grant=",
    b"permission_grant=",
];
const SESSION_MARKERS_CI: [&[u8]; 3] = [b"session_token=", b"active_session=", b"session_cookie="];
const LIVE_PROC_MARKERS_CI: [&[u8]; 3] =
    [b"live_process_pid=", b"proc_state=running", b"/proc/self/"];
const SECRET_KV_MARKERS_CI: [&[u8]; 7] = [
    b"bearer ",
    b"password=",
    b"api_key=",
    b"secret=",
    b"token=",
    b"refresh_token=",
    b"client_secret=",
];

/// Reason the unified [`SecretGrantScrubber`] stripped or blocked an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScrubReason {
    VaultOrProtectedPath,
    PrivateKeyMaterial,
    ApiKeyOrBearerToken,
    PasswordOrCredentialFile,
    ActiveSessionState,
    AuthorityGrantOrCapability,
    LiveProcessState,
    PermissionGrantMetadata,
    ExplicitSecretOrGrantFlag,
}

impl ScrubReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultOrProtectedPath => "vault_or_protected_path",
            Self::PrivateKeyMaterial => "private_key_material",
            Self::ApiKeyOrBearerToken => "api_key_or_bearer_token",
            Self::PasswordOrCredentialFile => "password_or_credential_file",
            Self::ActiveSessionState => "active_session_state",
            Self::AuthorityGrantOrCapability => "authority_grant_or_capability",
            Self::LiveProcessState => "live_process_state",
            Self::PermissionGrantMetadata => "permission_grant_metadata",
            Self::ExplicitSecretOrGrantFlag => "explicit_secret_or_grant_flag",
        }
    }

    pub const fn is_secret(self) -> bool {
        matches!(
            self,
            Self::VaultOrProtectedPath
                | Self::PrivateKeyMaterial
                | Self::ApiKeyOrBearerToken
                | Self::PasswordOrCredentialFile
                | Self::ExplicitSecretOrGrantFlag
        )
    }

    pub const fn is_grant(self) -> bool {
        matches!(
            self,
            Self::AuthorityGrantOrCapability | Self::PermissionGrantMetadata
        )
    }

    pub const fn is_session(self) -> bool {
        matches!(self, Self::ActiveSessionState)
    }

    pub const fn is_live_process(self) -> bool {
        matches!(self, Self::LiveProcessState)
    }
}

/// Decision returned by [`SecretGrantScrubber::classify_entry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrubDecision {
    Allowed,
    Excluded(ScrubReason),
}

/// Record of one item stripped by the unified [`SecretGrantScrubber`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubbedItem {
    /// Local source identifier for operator preview (NEVER serialized verbatim into exported archives).
    pub source_path: String,
    /// Safe sanitized label emitted in portable manifests so no `/vault` or `.pem` path leaks.
    pub redacted_label: String,
    pub reason: ScrubReason,
    pub category: String,
}

/// Aggregate counters and records produced by [`SecretGrantScrubber`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubSummary {
    pub stripped_secrets: usize,
    pub stripped_grants: usize,
    pub stripped_sessions: usize,
    pub stripped_live_processes: usize,
    pub stripped_permissions: usize,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub scrubbed_items: Vec<ScrubbedItem>,
}

impl ScrubSummary {
    pub fn record(&mut self, source_path: impl Into<String>, category: &str, reason: ScrubReason) {
        let idx = self.scrubbed_items.len() + 1;
        if reason.is_secret() {
            self.stripped_secrets += 1;
        }
        if reason.is_grant() {
            self.stripped_grants += 1;
            if matches!(reason, ScrubReason::PermissionGrantMetadata) {
                self.stripped_permissions += 1;
            }
        }
        if reason.is_session() {
            self.stripped_sessions += 1;
        }
        if reason.is_live_process() {
            self.stripped_live_processes += 1;
        }
        self.scrubbed_items.push(ScrubbedItem {
            source_path: source_path.into(),
            redacted_label: format!("redacted-item-{idx:04}:{}", reason.as_str()),
            reason,
            category: category.to_string(),
        });
    }

    pub const fn total_stripped(&self) -> usize {
        self.scrubbed_items.len()
    }
}

/// One finding raised during post-export leak verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubFinding {
    pub archive_path: String,
    pub reason: ScrubReason,
}

/// Post-export leak audit verifying `leaked_secret_count == 0` and `leaked_grant_count == 0`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubAudit {
    pub audited_files: usize,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub findings: Vec<ScrubFinding>,
}

impl ScrubAudit {
    pub const fn is_clean(&self) -> bool {
        self.leaked_secret_count == 0 && self.leaked_grant_count == 0 && self.findings.is_empty()
    }
}

/// Unified secret, grant, session, live-process, and permission scrubber shared by BOTH
/// `#323` Open Workspace Exit Export and `#305` `.rcapsule` archives.
pub struct SecretGrantScrubber;

impl SecretGrantScrubber {
    /// Inspects a filesystem or archive path for forbidden secret, grant, session, or `/proc` markers.
    pub fn inspect_path(path: &str) -> Option<ScrubReason> {
        let norm = path.to_ascii_lowercase().replace('\\', "/");
        if norm == "/vault"
            || norm.starts_with("/vault/")
            || norm.contains("/vault/")
            || norm.ends_with("/vault")
            || norm.contains("vault.rfsenc")
            || norm.contains("/etc/shadow")
        {
            return Some(ScrubReason::VaultOrProtectedPath);
        }
        if LIVE_PROC_PATHS.iter().any(|f| norm.contains(f)) {
            return Some(ScrubReason::LiveProcessState);
        }
        if GRANT_PATHS.iter().any(|f| norm.contains(f)) {
            return Some(ScrubReason::AuthorityGrantOrCapability);
        }
        if SESSION_PATHS.iter().any(|f| norm.contains(f)) {
            return Some(ScrubReason::ActiveSessionState);
        }
        if SECRET_EXTS.iter().any(|ext| norm.ends_with(ext)) {
            return Some(ScrubReason::PrivateKeyMaterial);
        }
        for frag in SECRET_PATHS {
            if norm.contains(frag) {
                return Some(if frag.contains("id_") || frag.contains("gnupg") {
                    ScrubReason::PrivateKeyMaterial
                } else {
                    ScrubReason::PasswordOrCredentialFile
                });
            }
        }
        None
    }

    /// Inspects raw UTF-8 or binary payload bytes for secrets, API keys, private keys,
    /// active sessions, authority grants, or live process state.
    pub fn inspect_bytes(bytes: &[u8]) -> Option<ScrubReason> {
        if PEM_MARKERS.iter().any(|m| contains_bytes(bytes, m)) {
            return Some(ScrubReason::PrivateKeyMaterial);
        }
        if GRANT_MARKERS_CI.iter().any(|m| contains_ascii_ci(bytes, m)) {
            return Some(ScrubReason::AuthorityGrantOrCapability);
        }
        if SESSION_MARKERS_CI
            .iter()
            .any(|m| contains_ascii_ci(bytes, m))
        {
            return Some(ScrubReason::ActiveSessionState);
        }
        if LIVE_PROC_MARKERS_CI
            .iter()
            .any(|m| contains_ascii_ci(bytes, m))
        {
            return Some(ScrubReason::LiveProcessState);
        }
        if contains_token_prefixed(bytes, b"sk-")
            || contains_token_prefixed(bytes, b"ghp_")
            || contains_token_prefixed(bytes, b"AKIA")
        {
            return Some(ScrubReason::ApiKeyOrBearerToken);
        }
        for marker in SECRET_KV_MARKERS_CI {
            if contains_ascii_ci(bytes, marker) {
                return Some(if matches!(marker, b"bearer " | b"api_key=") {
                    ScrubReason::ApiKeyOrBearerToken
                } else {
                    ScrubReason::PasswordOrCredentialFile
                });
            }
        }
        if contains_vault_path_bytes(bytes) {
            return Some(ScrubReason::VaultOrProtectedPath);
        }
        if let Ok(text) = core::str::from_utf8(bytes)
            && contains_forbidden_secret_or_grant(text)
        {
            return Some(ScrubReason::ApiKeyOrBearerToken);
        }
        None
    }

    /// Classifies one candidate export entry using path, raw payload, and explicit secret/grant flag.
    pub fn classify_entry(
        path: &str,
        bytes: &[u8],
        explicit_secret_or_grant: bool,
    ) -> ScrubDecision {
        if let Some(reason) = Self::inspect_path(path).or_else(|| Self::inspect_bytes(bytes)) {
            return ScrubDecision::Excluded(reason);
        }
        if explicit_secret_or_grant {
            return ScrubDecision::Excluded(ScrubReason::ExplicitSecretOrGrantFlag);
        }
        ScrubDecision::Allowed
    }

    /// Strips any secret, token, session, grant, live-process, or permission-grant entries
    /// from a key-value map (preferences, model settings, app settings).
    pub fn scrub_kv_map(
        category: &str,
        input: &BTreeMap<String, String>,
        summary: &mut ScrubSummary,
    ) -> BTreeMap<String, String> {
        let mut clean = BTreeMap::new();
        for (k, v) in input {
            let kl = k.to_ascii_lowercase();
            let reason =
                if kl.contains("grant") || kl.contains("capability") || kl.contains("permission") {
                    Some(ScrubReason::PermissionGrantMetadata)
                } else if kl.contains("session") || kl.contains("cookie") {
                    Some(ScrubReason::ActiveSessionState)
                } else if kl.contains("pid") || kl.contains("live_proc") {
                    Some(ScrubReason::LiveProcessState)
                } else if kl.contains("password")
                    || kl.contains("secret")
                    || kl.contains("api_key")
                    || kl.contains("private_key")
                    || kl.contains("token")
                    || kl.contains("auth_header")
                {
                    Some(ScrubReason::ApiKeyOrBearerToken)
                } else {
                    Self::inspect_path(v).or_else(|| Self::inspect_bytes(v.as_bytes()))
                };

            if let Some(r) = reason {
                summary.record(format!("{category}.{k}"), category, r);
            } else {
                clean.insert(k.clone(), v.clone());
            }
        }
        clean
    }

    /// Audits an in-memory archive entry map to guarantee zero leaked secrets or grants.
    pub fn audit_entries(entries: &BTreeMap<String, Vec<u8>>) -> ScrubAudit {
        let mut audit = ScrubAudit::default();
        for (path, bytes) in entries {
            audit.audited_files += 1;
            if let Some(reason) = Self::inspect_path(path).or_else(|| Self::inspect_bytes(bytes)) {
                record_audit_finding(&mut audit, path, reason);
            }
        }
        audit
    }

    /// Audits every real file persisted under `export_root` on `RusticFs<D>`.
    pub fn audit_exported_tree<D: BlockDevice>(
        fs: &RusticFs<D>,
        export_root: &str,
    ) -> Result<ScrubAudit, PortabilityError> {
        let mut files = BTreeMap::new();
        collect_tree_files(fs, export_root, &mut files)?;
        let mut audit = ScrubAudit::default();
        for (full_path, bytes) in &files {
            audit.audited_files += 1;
            let rel = full_path
                .strip_prefix(export_root)
                .unwrap_or(full_path)
                .trim_start_matches('/');
            if let Some(reason) = Self::inspect_path(rel).or_else(|| Self::inspect_bytes(bytes)) {
                record_audit_finding(&mut audit, rel, reason);
            }
        }
        Ok(audit)
    }
}

fn record_audit_finding(audit: &mut ScrubAudit, path: &str, reason: ScrubReason) {
    if reason.is_grant() || reason.is_session() {
        audit.leaked_grant_count += 1;
    } else {
        audit.leaked_secret_count += 1;
    }
    audit.findings.push(ScrubFinding {
        archive_path: path.to_string(),
        reason,
    });
}

/// Validates a relative archive path, rejecting absolute paths, drive prefixes, NUL/control
/// bytes, backslashes, and `.` / `..` traversal segments.
pub fn validate_archive_rel_path(raw: &str) -> Result<String, PortabilityError> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(PortabilityError::PathTraversalDetected(raw.to_string()));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PortabilityError::PathTraversalDetected(raw.to_string()));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PortabilityError::PathTraversalDetected(raw.to_string()));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Validates an absolute workspace/destination root path on `RusticFS`, rejecting protected
/// system roots (`/`, `/etc`, `/vault`, `/boot`, `/efi`, `/bin`, `/lib`, `/proc`) and traversal.
pub fn validate_workspace_root(raw: &str) -> Result<String, PortabilityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return Err(PortabilityError::ForbiddenPath(trimmed.to_string()));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(PortabilityError::PathTraversalDetected(trimmed.to_string()));
        }
        parts.push(seg);
    }
    if parts.len() < 2 {
        return Err(PortabilityError::ForbiddenPath(trimmed.to_string()));
    }
    let norm = format!("/{}", parts.join("/"));
    let lower = norm.to_ascii_lowercase();
    const FORBIDDEN: [&str; 8] = [
        "/vault",
        "/etc",
        "/boot",
        "/efi",
        "/bin",
        "/lib",
        "/proc",
        "/var/vault.rfsenc",
    ];
    if FORBIDDEN
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p}/")))
    {
        return Err(PortabilityError::ForbiddenPath(norm));
    }
    Ok(norm)
}

/// Encodes a 32-byte SHA-256 digest as lowercase 64-character hex.
pub fn hex_digest(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parses a 64-character hexadecimal SHA-256 string into `[u8; 32]`.
pub fn parse_hex_digest(hex: &str) -> Result<[u8; 32], PortabilityError> {
    if hex.len() != 64 {
        return Err(PortabilityError::MalformedArchive(
            "SHA-256 hex digest must be 64 characters".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        out[i] = (hex_nibble(bytes[i * 2])? << 4) | hex_nibble(bytes[i * 2 + 1])?;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, PortabilityError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PortabilityError::MalformedArchive(
            "invalid hex nibble in digest".to_string(),
        )),
    }
}

pub(crate) fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn render_kv_json(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{\n");
    for (idx, (k, v)) in map.iter().enumerate() {
        let comma = if idx + 1 < map.len() { "," } else { "" };
        let _ = writeln!(out, "  {}: {}{comma}", json_str(k), json_str(v));
    }
    out.push_str("}\n");
    out
}

fn json_field_rest<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    Some(rest[colon + 1..].trim_start())
}

pub(crate) fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let after = json_field_rest(json, key)?;
    let mut chars = after.strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => out.push(match chars.next()? {
                '"' => '"',
                '\\' => '\\',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '/' => '/',
                other => other,
            }),
            other => out.push(other),
        }
    }
    None
}

pub(crate) fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let after = json_field_rest(json, key)?;
    if after.starts_with("true") {
        Some(true)
    } else if after.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let after = json_field_rest(json, key)?;
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

pub(crate) fn live(path: &str) -> TreePath<'_> {
    TreePath::new(TreeRef::Live, path)
}

pub(crate) fn ensure_dir_tree<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    dir_path: &str,
    tick: u64,
) -> Result<(), PortabilityError> {
    let mut cur = String::new();
    for seg in dir_path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        if fs.lstat(live(&cur)).is_err() {
            fs.mkdir(live(&cur), tick)
                .map_err(|e| map_fs_err(e, &cur, BLOCK_SIZE as u64, fs.stats().free_blocks))?;
        }
    }
    Ok(())
}

pub(crate) fn write_file_chunked<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    path: &str,
    data: &[u8],
    chunk_size: usize,
    tick: u64,
) -> Result<usize, PortabilityError> {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        ensure_dir_tree(fs, parent, tick)?;
    }
    let avail = fs.stats().free_blocks.saturating_mul(BLOCK_SIZE as u64);
    let req = data.len() as u64;
    if req > avail {
        return Err(PortabilityError::DestinationOutOfSpace {
            dest_path: path.to_string(),
            required_bytes: req,
            available_bytes: avail,
        });
    }
    match fs.lstat(live(path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(live(path), 0, tick)
                .map_err(|e| map_fs_err(e, path, req, fs.stats().free_blocks))?;
        }
        Ok(_) => {
            fs.unlink(live(path), tick)?;
            fs.create_file(live(path), tick)
                .map_err(|e| map_fs_err(e, path, req, fs.stats().free_blocks))?;
        }
        Err(_) => {
            fs.create_file(live(path), tick)
                .map_err(|e| map_fs_err(e, path, req, fs.stats().free_blocks))?;
        }
    }
    let step = chunk_size.max(256);
    let mut chunks = 0usize;
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + step).min(data.len());
        fs.write_at(live(path), off as u64, &data[off..end], tick)
            .map_err(|e| map_fs_err(e, path, req, fs.stats().free_blocks))?;
        off = end;
        chunks += 1;
    }
    Ok(chunks.max(1))
}

fn map_fs_err(err: FsError, path: &str, req: u64, free_blocks: u64) -> PortabilityError {
    if err == FsError::NoSpace {
        PortabilityError::DestinationOutOfSpace {
            dest_path: path.to_string(),
            required_bytes: req,
            available_bytes: free_blocks.saturating_mul(BLOCK_SIZE as u64),
        }
    } else {
        PortabilityError::Filesystem(err)
    }
}

pub(crate) fn remove_tree_recursive<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    path: &str,
    tick: u64,
) -> Result<(), PortabilityError> {
    let Ok(st) = fs.lstat(live(path)) else {
        return Ok(());
    };
    if st.kind == FileKind::Directory {
        for entry in fs.readdir(live(path))? {
            let child = if path == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{path}/{}", entry.name)
            };
            remove_tree_recursive(fs, &child, tick)?;
        }
        if path != "/" {
            fs.rmdir(live(path), tick)?;
        }
    } else {
        fs.unlink(live(path), tick)?;
    }
    Ok(())
}

pub(crate) fn collect_tree_files<D: BlockDevice>(
    fs: &RusticFs<D>,
    root: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), PortabilityError> {
    let Ok(st) = fs.lstat(live(root)) else {
        return Ok(());
    };
    if st.kind == FileKind::File {
        out.insert(root.to_string(), fs.read_all(live(root))?);
        return Ok(());
    }
    if st.kind == FileKind::Directory {
        for entry in fs.readdir(live(root))? {
            let child = if root == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{root}/{}", entry.name)
            };
            match entry.kind {
                FileKind::Directory => collect_tree_files(fs, &child, out)?,
                FileKind::File => {
                    out.insert(child.clone(), fs.read_all(live(&child))?);
                }
                FileKind::Symlink => {}
            }
        }
    }
    Ok(())
}

/// Computes a deterministic SHA-256 snapshot digest over every file path and byte content
/// under `root` on real `RusticFs<D>` to prove byte-unchanged immutability.
pub fn compute_fs_snapshot_digest<D: BlockDevice>(
    fs: &RusticFs<D>,
    root: &str,
) -> Result<[u8; 32], PortabilityError> {
    let mut files = BTreeMap::new();
    collect_tree_files(fs, root, &mut files)?;
    let mut buf = Vec::with_capacity(64 + files.len() * 64);
    buf.extend_from_slice(b"rustic-portability-tree-snapshot-v1");
    for (path, bytes) in &files {
        buf.extend_from_slice(&(path.len() as u32).to_le_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(&sha256(bytes));
    }
    Ok(sha256(&buf))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    !needle_lower.is_empty()
        && haystack.windows(needle_lower.len()).any(|w| {
            w.iter()
                .zip(needle_lower.iter())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        })
}

fn contains_token_prefixed(haystack: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() || prefix.len() >= haystack.len() {
        return false;
    }
    for i in 0..=(haystack.len() - prefix.len()) {
        if &haystack[i..i + prefix.len()] != prefix {
            continue;
        }
        let prev_ok = i == 0 || !is_ident_byte(haystack[i - 1]);
        let next = haystack[i + prefix.len()];
        if prev_ok && (next.is_ascii_alphanumeric() || next == b'_' || next == b'-') {
            return true;
        }
    }
    false
}

fn contains_vault_path_bytes(haystack: &[u8]) -> bool {
    let pat = b"/vault";
    if haystack.len() < pat.len() {
        return false;
    }
    for i in 0..=(haystack.len() - pat.len()) {
        let ok = haystack[i..i + pat.len()]
            .iter()
            .zip(pat.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b);
        if !ok {
            continue;
        }
        let prev_ok = i == 0 || !is_ident_byte(haystack[i - 1]);
        let next_ok = i + pat.len() == haystack.len()
            || matches!(
                haystack[i + pat.len()],
                b'/' | b' ' | b'"' | b'\'' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}'
            );
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
