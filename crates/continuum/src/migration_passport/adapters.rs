// SPDX-License-Identifier: Apache-2.0
//! Read-only source adapters for `Windows`, `MacOs`, and `Linux` export fixtures (`#283`),
//! producing a deterministic [`MigrationManifest`] with collision detection, Unicode/symlink/
//! permission handling, unsupported metadata notices, strict secret exclusion
//! (`raw_credentials_copied == 0`), and explicit dual-boot / cloud / encrypted-volume guidance.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rusticfs::BLOCK_SIZE;

use super::{
    CloudPlaceholderGuidance, DualBootGuidance, EncryptedVolumeGuidance, ItemCategory,
    PASSPORT_SCHEMA_VERSION, PassportError, SourceOs, validate_staging_workspace,
};

const SECRET_PATH_MARKERS: [&str; 22] = [
    ".ssh/id_",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".gnupg/private",
    ".keychain",
    "login data",
    "cookies.sqlite",
    "key4.db",
    "logins.json",
    "passwords.csv",
    "credentials.json",
    "/.env",
    "\\.env",
    "dpapi",
    "ntuser.dat",
    "/sam",
    "\\sam",
    "/vault",
    "/etc/shadow",
    ".kdbx",
    ".pfx",
];

const SECRET_CONTENT_MARKERS: [&str; 8] = [
    "BEGIN PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "sk-live-",
    "ghp_",
    "AKIA",
    "client_secret=",
    "refresh_token=",
];

/// Payload kind carried by one read-only entry in a [`SourceExportFixture`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceEntryKind {
    File(Vec<u8>),
    Symlink {
        target: String,
        dangling: bool,
        escapes_source_root: bool,
    },
    CloudPlaceholder {
        provider: String,
        remote_size_bytes: u64,
    },
}

/// One read-only source item exported from Windows, macOS, or Linux.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceEntry {
    pub source_path: String,
    pub category: ItemCategory,
    pub kind: SourceEntryKind,
    pub posix_mode: u32,
    pub unsupported_metadata: Vec<String>,
    pub contains_secret_or_credential: bool,
}

/// Honest migration readiness status for an inventoried source application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppMigrationStatus {
    NativeAvailable {
        rustic_package: String,
    },
    WebOrPortableAlternative {
        alternative: String,
    },
    Unsupported {
        reason: String,
        suggested_alternative: String,
    },
    UnverifiedInventoryOnly,
}

/// One application entry observed in the source OS export inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInventoryEntry {
    pub name: String,
    pub version: String,
    pub category: String,
    pub status: AppMigrationStatus,
}

/// Strictly read-only foreign OS export fixture inspected by Passport adapters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceExportFixture {
    pub source_os: SourceOs,
    pub volume_id: String,
    pub dual_boot_detected: bool,
    pub encrypted_or_locked: bool,
    pub encryption_kind: Option<String>,
    pub entries: Vec<SourceEntry>,
    pub app_inventory: Vec<AppInventoryEntry>,
}

impl SourceExportFixture {
    /// Deterministic SHA-256 digest over the entire fixture to prove immutability.
    pub fn source_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256 + self.entries.len() * 64);
        buf.extend_from_slice(PASSPORT_SCHEMA_VERSION.as_bytes());
        buf.extend_from_slice(self.source_os.as_str().as_bytes());
        buf.extend_from_slice(self.volume_id.as_bytes());
        buf.push(u8::from(self.dual_boot_detected));
        buf.push(u8::from(self.encrypted_or_locked));
        if let Some(enc) = &self.encryption_kind {
            buf.extend_from_slice(enc.as_bytes());
        }
        for e in &self.entries {
            buf.extend_from_slice(&(e.source_path.len() as u32).to_le_bytes());
            buf.extend_from_slice(e.source_path.as_bytes());
            buf.extend_from_slice(e.category.as_str().as_bytes());
            buf.extend_from_slice(&e.posix_mode.to_le_bytes());
            buf.push(u8::from(e.contains_secret_or_credential));
            match &e.kind {
                SourceEntryKind::File(bytes) => {
                    buf.push(1);
                    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&sha256(bytes));
                }
                SourceEntryKind::Symlink {
                    target,
                    dangling,
                    escapes_source_root,
                } => {
                    buf.push(2);
                    buf.extend_from_slice(target.as_bytes());
                    buf.push(u8::from(*dangling));
                    buf.push(u8::from(*escapes_source_root));
                }
                SourceEntryKind::CloudPlaceholder {
                    provider,
                    remote_size_bytes,
                } => {
                    buf.push(3);
                    buf.extend_from_slice(provider.as_bytes());
                    buf.extend_from_slice(&remote_size_bytes.to_le_bytes());
                }
            }
            for meta in &e.unsupported_metadata {
                buf.extend_from_slice(meta.as_bytes());
            }
        }
        for app in &self.app_inventory {
            buf.extend_from_slice(app.name.as_bytes());
            buf.extend_from_slice(app.version.as_bytes());
            buf.extend_from_slice(app.category.as_bytes());
        }
        sha256(&buf)
    }

    pub fn find_entry(&self, source_path: &str) -> Option<&SourceEntry> {
        self.entries.iter().find(|e| e.source_path == source_path)
    }
}

/// Planning configuration for [`build_migration_manifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassportPlanOptions {
    pub staging_workspace: String,
    pub include_categories: Vec<ItemCategory>,
    pub allow_safe_relative_symlinks: bool,
}

impl PassportPlanOptions {
    pub fn for_workspace(workspace: impl Into<String>) -> Self {
        Self {
            staging_workspace: workspace.into(),
            include_categories: Vec::new(),
            allow_safe_relative_symlinks: true,
        }
    }

    fn allows_category(&self, cat: ItemCategory) -> bool {
        self.include_categories.is_empty() || self.include_categories.contains(&cat)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollisionReason {
    CaseInsensitiveName,
    UnicodeNfcEquivalence,
    SanitizedPathCollision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollisionRecord {
    pub canonical_key: String,
    pub original_source_path: String,
    pub collided_with_dest: String,
    pub resolved_dest_path: String,
    pub reason: CollisionReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnicodeHandlingNote {
    pub source_path: String,
    pub normalized_path: String,
    pub change: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymlinkDisposition {
    PreservedRelative,
    SkippedEscapingRoot,
    SkippedDangling,
    SkippedByPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymlinkHandlingNote {
    pub source_path: String,
    pub target: String,
    pub disposition: SymlinkDisposition,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionHandlingNote {
    pub source_path: String,
    pub dest_path: String,
    pub source_mode: u32,
    pub normalized_mode: u32,
    pub stripped_special_bits: bool,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedMetadataNote {
    pub source_path: String,
    pub metadata_key: String,
    pub impact: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludedSecretRecord {
    pub source_path: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInventoryReport {
    pub name: String,
    pub version: String,
    pub category: String,
    pub status: AppMigrationStatus,
    pub compatibility_promised: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedAppReport {
    pub name: String,
    pub version: String,
    pub reason: String,
    pub suggested_alternative: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedImportItem {
    pub item_id: String,
    pub source_path: String,
    pub dest_path: String,
    pub category: ItemCategory,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub size_bytes: u64,
    pub expected_sha256: Option<[u8; 32]>,
    pub normalized_mode: u32,
}

/// Complete read-only preview manifest produced before writing a single byte to `RusticFS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationManifest {
    pub schema_version: String,
    pub source_os: SourceOs,
    pub source_volume_id: String,
    pub source_digest: [u8; 32],
    pub staging_workspace: String,
    pub read_only_source: bool,
    pub estimated_space_bytes: u64,
    pub items: Vec<PlannedImportItem>,
    pub collisions: Vec<CollisionRecord>,
    pub unicode_handling: Vec<UnicodeHandlingNote>,
    pub symlink_handling: Vec<SymlinkHandlingNote>,
    pub permission_handling: Vec<PermissionHandlingNote>,
    pub unsupported_metadata: Vec<UnsupportedMetadataNote>,
    pub excluded_secrets: Vec<ExcludedSecretRecord>,
    pub raw_credentials_copied: usize,
    pub inventory_promises_compatibility: bool,
    pub app_inventory: Vec<AppInventoryReport>,
    pub unsupported_apps: Vec<UnsupportedAppReport>,
    pub cloud_placeholders: Vec<CloudPlaceholderGuidance>,
    pub dual_boot_guidance: Option<DualBootGuidance>,
    pub encrypted_volume_guidance: Option<EncryptedVolumeGuidance>,
    pub network_calls: u64,
    pub ai_used: bool,
}

/// Read-only adapter contract implemented for `Windows`, `MacOs`, and `Linux`.
pub trait ReadOnlySourceAdapter {
    fn source_os(&self) -> SourceOs;
    fn inspect(
        &self,
        fixture: &SourceExportFixture,
        opts: &PassportPlanOptions,
    ) -> Result<MigrationManifest, PassportError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsSourceAdapter;

#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsSourceAdapter;

#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxSourceAdapter;

impl ReadOnlySourceAdapter for WindowsSourceAdapter {
    fn source_os(&self) -> SourceOs {
        SourceOs::Windows
    }
    fn inspect(
        &self,
        f: &SourceExportFixture,
        o: &PassportPlanOptions,
    ) -> Result<MigrationManifest, PassportError> {
        inspect_fixture_for_os(SourceOs::Windows, f, o)
    }
}

impl ReadOnlySourceAdapter for MacOsSourceAdapter {
    fn source_os(&self) -> SourceOs {
        SourceOs::MacOs
    }
    fn inspect(
        &self,
        f: &SourceExportFixture,
        o: &PassportPlanOptions,
    ) -> Result<MigrationManifest, PassportError> {
        inspect_fixture_for_os(SourceOs::MacOs, f, o)
    }
}

impl ReadOnlySourceAdapter for LinuxSourceAdapter {
    fn source_os(&self) -> SourceOs {
        SourceOs::Linux
    }
    fn inspect(
        &self,
        f: &SourceExportFixture,
        o: &PassportPlanOptions,
    ) -> Result<MigrationManifest, PassportError> {
        inspect_fixture_for_os(SourceOs::Linux, f, o)
    }
}

/// Dispatches a [`SourceExportFixture`] to its matching read-only OS adapter.
pub fn build_migration_manifest(
    fixture: &SourceExportFixture,
    opts: &PassportPlanOptions,
) -> Result<MigrationManifest, PassportError> {
    match fixture.source_os {
        SourceOs::Windows => WindowsSourceAdapter.inspect(fixture, opts),
        SourceOs::MacOs => MacOsSourceAdapter.inspect(fixture, opts),
        SourceOs::Linux => LinuxSourceAdapter.inspect(fixture, opts),
    }
}

fn empty_manifest(
    fixture: &SourceExportFixture,
    workspace: String,
    source_digest: [u8; 32],
    app_inventory: Vec<AppInventoryReport>,
    unsupported_apps: Vec<UnsupportedAppReport>,
    dual_boot_guidance: Option<DualBootGuidance>,
    encrypted_volume_guidance: Option<EncryptedVolumeGuidance>,
) -> MigrationManifest {
    MigrationManifest {
        schema_version: PASSPORT_SCHEMA_VERSION.to_string(),
        source_os: fixture.source_os,
        source_volume_id: fixture.volume_id.clone(),
        source_digest,
        staging_workspace: workspace,
        read_only_source: true,
        estimated_space_bytes: 0,
        items: Vec::new(),
        collisions: Vec::new(),
        unicode_handling: Vec::new(),
        symlink_handling: Vec::new(),
        permission_handling: Vec::new(),
        unsupported_metadata: Vec::new(),
        excluded_secrets: Vec::new(),
        raw_credentials_copied: 0,
        inventory_promises_compatibility: false,
        app_inventory,
        unsupported_apps,
        cloud_placeholders: Vec::new(),
        dual_boot_guidance,
        encrypted_volume_guidance,
        network_calls: 0,
        ai_used: false,
    }
}

fn inspect_fixture_for_os(
    expected_os: SourceOs,
    fixture: &SourceExportFixture,
    opts: &PassportPlanOptions,
) -> Result<MigrationManifest, PassportError> {
    if fixture.source_os != expected_os {
        return Err(PassportError::InvalidArgument("adapter OS mismatch"));
    }
    if fixture.volume_id.trim().is_empty() {
        return Err(PassportError::InvalidArgument("empty source volume_id"));
    }
    let workspace = validate_staging_workspace(&opts.staging_workspace)?;
    let source_digest = fixture.source_digest();
    let dual_boot = fixture
        .dual_boot_detected
        .then(|| build_dual_boot_guidance(fixture.source_os, &workspace));
    let (app_inventory, unsupported_apps) = classify_app_inventory(&fixture.app_inventory);

    if fixture.encrypted_or_locked {
        let guidance = build_encrypted_volume_guidance(fixture);
        return Ok(empty_manifest(
            fixture,
            workspace,
            source_digest,
            app_inventory,
            unsupported_apps,
            dual_boot,
            Some(guidance),
        ));
    }

    let mut manifest = empty_manifest(
        fixture,
        workspace.clone(),
        source_digest,
        app_inventory,
        unsupported_apps,
        dual_boot,
        None,
    );
    manifest.estimated_space_bytes = (BLOCK_SIZE as u64) * 4;
    let mut seen_exact: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_ci: BTreeMap<String, String> = BTreeMap::new();

    for (idx, entry) in fixture.entries.iter().enumerate() {
        let file_bytes = match &entry.kind {
            SourceEntryKind::File(b) => Some(b.as_slice()),
            _ => None,
        };
        if let Some(reason) = detect_secret_reason(
            &entry.source_path,
            entry.category,
            entry.contains_secret_or_credential,
            file_bytes,
        ) {
            manifest.excluded_secrets.push(ExcludedSecretRecord {
                source_path: entry.source_path.clone(),
                reason,
            });
            continue;
        }
        if !opts.allows_category(entry.category) {
            continue;
        }
        if let SourceEntryKind::CloudPlaceholder {
            provider,
            remote_size_bytes,
        } = &entry.kind
        {
            manifest.cloud_placeholders.push(CloudPlaceholderGuidance {
                source_path: entry.source_path.clone(),
                provider: provider.clone(),
                remote_size_bytes: *remote_size_bytes,
                copied: false,
                action_required: format!(
                    "Hydrate '{}' locally from {provider} before re-running Passport; placeholders are never copied.",
                    entry.source_path
                ),
            });
            continue;
        }

        let (norm_rel, uni_note, sanitized) =
            normalize_relative_path(fixture.source_os, entry.category, &entry.source_path);
        if let Some(change) = uni_note {
            manifest.unicode_handling.push(UnicodeHandlingNote {
                source_path: entry.source_path.clone(),
                normalized_path: norm_rel.clone(),
                change,
            });
        }
        for meta in &entry.unsupported_metadata {
            manifest.unsupported_metadata.push(UnsupportedMetadataNote {
                source_path: entry.source_path.clone(),
                metadata_key: meta.clone(),
                impact: format!("Foreign metadata '{meta}' not preserved natively on RusticFS"),
            });
        }

        let base_dest = format!("{workspace}/{norm_rel}");
        let dest_path = resolve_collision(
            &base_dest,
            &entry.source_path,
            sanitized,
            &mut seen_exact,
            &mut seen_ci,
            &mut manifest.collisions,
        );
        let (normalized_mode, stripped_special) = normalize_permissions(entry.posix_mode);
        if stripped_special || normalized_mode != (entry.posix_mode & 0o7777) {
            manifest.permission_handling.push(PermissionHandlingNote {
                source_path: entry.source_path.clone(),
                dest_path: dest_path.clone(),
                source_mode: entry.posix_mode,
                normalized_mode,
                stripped_special_bits: stripped_special,
                note: if stripped_special {
                    "Stripped special/world-write bits in staging".to_string()
                } else {
                    "Normalized mode bits for staging".to_string()
                },
            });
        }

        match &entry.kind {
            SourceEntryKind::File(bytes) => {
                let blocks = (bytes.len() as u64).div_ceil(BLOCK_SIZE as u64).max(1);
                manifest.estimated_space_bytes = manifest
                    .estimated_space_bytes
                    .saturating_add(blocks * (BLOCK_SIZE as u64));
                manifest.items.push(PlannedImportItem {
                    item_id: format!("item-{idx:04}"),
                    source_path: entry.source_path.clone(),
                    dest_path,
                    category: entry.category,
                    is_symlink: false,
                    symlink_target: None,
                    size_bytes: bytes.len() as u64,
                    expected_sha256: Some(sha256(bytes)),
                    normalized_mode,
                });
            }
            SourceEntryKind::Symlink {
                target,
                dangling,
                escapes_source_root,
            } => {
                let escapes = *escapes_source_root
                    || target.starts_with('/')
                    || target.starts_with('\\')
                    || target.contains(':')
                    || target.split('/').any(|s| s == "..");
                let (disp, reason) = if escapes {
                    (
                        SymlinkDisposition::SkippedEscapingRoot,
                        "Escapes source root; refused",
                    )
                } else if *dangling {
                    (
                        SymlinkDisposition::SkippedDangling,
                        "Dangling symlink target missing",
                    )
                } else if !opts.allow_safe_relative_symlinks {
                    (
                        SymlinkDisposition::SkippedByPolicy,
                        "Symlinks disabled by plan",
                    )
                } else {
                    (
                        SymlinkDisposition::PreservedRelative,
                        "Safe internal relative symlink",
                    )
                };
                manifest.symlink_handling.push(SymlinkHandlingNote {
                    source_path: entry.source_path.clone(),
                    target: target.clone(),
                    disposition: disp,
                    reason: reason.to_string(),
                });
                if disp == SymlinkDisposition::PreservedRelative {
                    manifest.estimated_space_bytes = manifest
                        .estimated_space_bytes
                        .saturating_add(BLOCK_SIZE as u64);
                    manifest.items.push(PlannedImportItem {
                        item_id: format!("item-{idx:04}"),
                        source_path: entry.source_path.clone(),
                        dest_path,
                        category: entry.category,
                        is_symlink: true,
                        symlink_target: Some(target.clone()),
                        size_bytes: target.len() as u64,
                        expected_sha256: None,
                        normalized_mode: 0o777,
                    });
                }
            }
            SourceEntryKind::CloudPlaceholder { .. } => {}
        }
    }
    Ok(manifest)
}

fn classify_app_inventory(
    apps: &[AppInventoryEntry],
) -> (Vec<AppInventoryReport>, Vec<UnsupportedAppReport>) {
    let mut all = Vec::with_capacity(apps.len());
    let mut unsupported = Vec::new();
    for app in apps {
        if let AppMigrationStatus::Unsupported {
            reason,
            suggested_alternative,
        } = &app.status
        {
            unsupported.push(UnsupportedAppReport {
                name: app.name.clone(),
                version: app.version.clone(),
                reason: reason.clone(),
                suggested_alternative: suggested_alternative.clone(),
            });
        }
        all.push(AppInventoryReport {
            name: app.name.clone(),
            version: app.version.clone(),
            category: app.category.clone(),
            status: app.status.clone(),
            compatibility_promised: false,
        });
    }
    (all, unsupported)
}

fn detect_secret_reason(
    source_path: &str,
    category: ItemCategory,
    explicit_flag: bool,
    file_bytes: Option<&[u8]>,
) -> Option<String> {
    if explicit_flag || category == ItemCategory::SecretCredential {
        return Some("Marked secret/credential; excluded from Passport copy".to_string());
    }
    let lower = source_path.to_ascii_lowercase();
    if let Some(m) = SECRET_PATH_MARKERS.iter().find(|&&m| lower.contains(m)) {
        return Some(format!("Excluded credential path pattern '{m}'"));
    }
    if let Some(bytes) = file_bytes
        && let Ok(text) = core::str::from_utf8(bytes)
        && let Some(m) = SECRET_CONTENT_MARKERS.iter().find(|&&m| text.contains(m))
    {
        return Some(format!("Excluded secret content marker '{m}'"));
    }
    None
}

fn normalize_relative_path(
    source_os: SourceOs,
    category: ItemCategory,
    raw: &str,
) -> (String, Option<String>, bool) {
    let mut stripped = raw.trim();
    if source_os == SourceOs::Windows {
        let b = stripped.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            stripped = &stripped[2..];
        }
    }
    let (nfc, nfd_folded) = fold_common_nfd_to_nfc(&stripped.replace('\\', "/"));
    let mut segments = Vec::new();
    let mut sanitized = false;
    for seg in nfc
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
    {
        let mut clean = String::with_capacity(seg.len());
        for ch in seg.chars() {
            if matches!(ch, ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0') || ch.is_control() {
                clean.push('_');
                sanitized = true;
            } else {
                clean.push(ch);
            }
        }
        if !clean.is_empty() {
            segments.push(clean);
        }
    }
    let prefix = category.default_subdir();
    let rel = if segments
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    {
        segments.join("/")
    } else if segments.is_empty() {
        format!("{prefix}/unnamed")
    } else {
        format!("{prefix}/{}", segments.join("/"))
    };
    let mut notes = Vec::new();
    if nfd_folded {
        notes.push("normalized NFD to NFC");
    }
    if sanitized {
        notes.push("sanitized reserved characters");
    }
    if !rel.is_ascii() {
        notes.push("preserved non-ASCII UTF-8");
    }
    (
        rel,
        (!notes.is_empty()).then(|| notes.join("; ")),
        sanitized,
    )
}

fn fold_common_nfd_to_nfc(input: &str) -> (String, bool) {
    const PAIRS: [(char, char, char); 14] = [
        ('e', '\u{0301}', '\u{00e9}'),
        ('E', '\u{0301}', '\u{00c9}'),
        ('a', '\u{0301}', '\u{00e1}'),
        ('o', '\u{0301}', '\u{00f3}'),
        ('i', '\u{0301}', '\u{00ed}'),
        ('u', '\u{0301}', '\u{00fa}'),
        ('n', '\u{0303}', '\u{00f1}'),
        ('N', '\u{0303}', '\u{00d1}'),
        ('u', '\u{0308}', '\u{00fc}'),
        ('o', '\u{0308}', '\u{00f6}'),
        ('a', '\u{0308}', '\u{00e4}'),
        ('a', '\u{030a}', '\u{00e5}'),
        ('c', '\u{0327}', '\u{00e7}'),
        ('e', '\u{0300}', '\u{00e8}'),
    ];
    let chars: Vec<char> = input.chars().collect();
    let (mut out, mut folded, mut i) = (String::with_capacity(input.len()), false, 0);
    while i < chars.len() {
        if i + 1 < chars.len()
            && let Some(&(_, _, c)) = PAIRS
                .iter()
                .find(|&&(a, b, _)| a == chars[i] && b == chars[i + 1])
        {
            out.push(c);
            folded = true;
            i += 2;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    (out, folded)
}

fn resolve_collision(
    base_dest: &str,
    source_path: &str,
    sanitized: bool,
    seen_exact: &mut BTreeMap<String, String>,
    seen_ci: &mut BTreeMap<String, String>,
    collisions: &mut Vec<CollisionRecord>,
) -> String {
    let ci_key = base_dest.to_ascii_lowercase();
    let exact_hit = seen_exact.get(base_dest).cloned();
    let ci_hit = seen_ci.get(&ci_key).cloned();
    if exact_hit.is_none() && ci_hit.is_none() {
        seen_exact.insert(base_dest.to_string(), base_dest.to_string());
        seen_ci.insert(ci_key, base_dest.to_string());
        return base_dest.to_string();
    }
    let reason = if exact_hit.is_some() {
        if sanitized {
            CollisionReason::SanitizedPathCollision
        } else {
            CollisionReason::UnicodeNfcEquivalence
        }
    } else {
        CollisionReason::CaseInsensitiveName
    };
    let collided_with = exact_hit
        .or(ci_hit)
        .unwrap_or_else(|| base_dest.to_string());
    let mut suffix = 2u32;
    let resolved = loop {
        let cand = match base_dest.rsplit_once('/') {
            Some((d, f)) => match f.rsplit_once('.') {
                Some((s, e)) if !s.is_empty() => format!("{d}/{s}__conflict{suffix}.{e}"),
                _ => format!("{d}/{f}__conflict{suffix}"),
            },
            None => format!("{base_dest}__conflict{suffix}"),
        };
        let c_ci = cand.to_ascii_lowercase();
        if !seen_exact.contains_key(&cand) && !seen_ci.contains_key(&c_ci) {
            seen_exact.insert(cand.clone(), cand.clone());
            seen_ci.insert(c_ci, cand.clone());
            break cand;
        }
        suffix = suffix.saturating_add(1);
    };
    collisions.push(CollisionRecord {
        canonical_key: ci_key,
        original_source_path: source_path.to_string(),
        collided_with_dest: collided_with,
        resolved_dest_path: resolved.clone(),
        reason,
    });
    resolved
}

fn normalize_permissions(source_mode: u32) -> (u32, bool) {
    let special = (source_mode & 0o7000) != 0;
    let clean = (source_mode & 0o0777) & !0o0022;
    let safe = if clean == 0 || (clean & 0o0100) == 0 {
        0o644
    } else {
        0o755
    };
    (safe, special)
}

fn build_dual_boot_guidance(source_os: SourceOs, workspace: &str) -> DualBootGuidance {
    let note = match source_os {
        SourceOs::Windows => "Disable Windows Fast Startup & hibernation before reading NTFS.",
        SourceOs::MacOs => "Keep APFS system volumes read-only; exchange via portable export.",
        SourceOs::Linux => "Mount sibling Linux partitions read-only; preserve /boot and fstab.",
    };
    DualBootGuidance {
        detected: true,
        source_os,
        mount_foreign_os_readonly: true,
        disable_fast_startup_or_hibernation: source_os == SourceOs::Windows,
        preserve_foreign_efi_entries: true,
        shared_workspace_recommendation: format!(
            "Stage copies into '{workspace}' without writing back to foreign OS."
        ),
        steps: vec![
            note.to_string(),
            "Preserve existing UEFI boot entries so the original OS remains bootable.".to_string(),
            format!("Verify staged files inside '{workspace}' before retiring the old OS."),
        ],
    }
}

fn build_encrypted_volume_guidance(fixture: &SourceExportFixture) -> EncryptedVolumeGuidance {
    let enc = fixture
        .encryption_kind
        .clone()
        .unwrap_or_else(|| match fixture.source_os {
            SourceOs::Windows => "BitLocker".to_string(),
            SourceOs::MacOs => "FileVault".to_string(),
            SourceOs::Linux => "LUKS2".to_string(),
        });
    EncryptedVolumeGuidance {
        volume_id: fixture.volume_id.clone(),
        source_os: fixture.source_os,
        encryption_kind: enc.clone(),
        raw_partition_import_blocked: true,
        portable_export_fallback: true,
        bypass_attempted: false,
        steps: vec![
            format!(
                "Volume '{}' uses {enc}; Passport never bypasses foreign encryption.",
                fixture.volume_id
            ),
            format!(
                "Unlock inside {} or export user-selected folders to a portable transfer archive.",
                fixture.source_os.as_str()
            ),
            "Re-run Passport on the unlocked read-only export (portable_export_fallback)."
                .to_string(),
        ],
    }
}
