// SPDX-License-Identifier: Apache-2.0
//! Authoritative Application DNA (`rustic-app-dna-v1`): single typed source of truth
//! for package identity, UI controls, typed actions, data schemas, formats, dependencies,
//! advisory requested permissions, quotas, data classes, deterministic generators, and
//! versioned document migration previews.
//!
//! Requested permissions declared inside an [`ApplicationDna`] are strictly advisory metadata
//! and NEVER confer runtime `ADR-0002` authority.

mod codec;
mod generate;
mod migration;
mod validate;

use alloc::string::String;
use alloc::vec::Vec;

pub use codec::{decode_dna, decode_dna_bytes, encode_dna};
pub use generate::{
    UpgradeCompatibility, UpgradeReport, generate_action_discovery, generate_regression_tests,
    generate_upgrade_report, generate_user_help,
};
pub use migration::{
    MigrationLoss, MigrationPreview, NoteDocument, migrate_note_document, notes_app_dna_v1,
    notes_app_dna_v2, notes_cli_client_dna, preview_document_migration,
};
pub use validate::{
    DnaValidationError, compare_versions, is_user_data_reserved_path, parse_permission_tokens,
    validate_dna,
};

/// Canonical Application DNA schema version tag.
pub const APP_DNA_SCHEMA_VERSION: &str = "rustic-app-dna-v1";

/// Maximum canonical serialized Application DNA byte length (64 KiB).
pub const MAX_DNA_BYTES: usize = 64 * 1024;

/// Maximum number of entries in any single DNA declaration collection.
pub const MAX_DNA_ITEMS: usize = 128;

/// Maximum UTF-8 byte length of free-text metadata strings inside DNA declarations.
pub const MAX_DNA_TEXT_LEN: usize = 256;

/// Supported package distribution channels sharing one activation pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DistributionChannel {
    /// First-party or curated store catalog.
    Store = 1,
    /// Enterprise or self-hosted private signed repository.
    PrivateRepo = 2,
    /// Community-maintained signed repository.
    Community = 3,
    /// Air-gapped or local offline `.rpkg` archive.
    OfflineArchive = 4,
}

impl DistributionChannel {
    /// Returns the wire tag byte (`1..=4`) used in `RUSTPKG2` headers.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Parses a wire tag byte into a [`DistributionChannel`].
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Store),
            2 => Some(Self::PrivateRepo),
            3 => Some(Self::Community),
            4 => Some(Self::OfflineArchive),
            _ => None,
        }
    }

    /// Returns the canonical lowercase string identifier for this channel.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::PrivateRepo => "private_repo",
            Self::Community => "community",
            Self::OfflineArchive => "offline_archive",
        }
    }

    /// Parses a canonical lowercase channel identifier.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "store" => Some(Self::Store),
            "private_repo" => Some(Self::PrivateRepo),
            "community" => Some(Self::Community),
            "offline_archive" => Some(Self::OfflineArchive),
            _ => None,
        }
    }
}

/// Update rollout policy declared by a package author.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdatePolicy {
    /// Only upgrade when explicitly triggered by the user/admin.
    Manual,
    /// Surface available updates while waiting for explicit activation.
    Notify,
    /// Stage verified updates in an inactive snapshot/slot awaiting confirmation.
    StagedAuto,
}

impl UpdatePolicy {
    /// Canonical lowercase serialization token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Notify => "notify",
            Self::StagedAuto => "staged_auto",
        }
    }

    /// Parses a canonical update policy token.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "manual" => Some(Self::Manual),
            "notify" => Some(Self::Notify),
            "staged_auto" => Some(Self::StagedAuto),
            _ => None,
        }
    }
}

/// Side-effect classification for a typed application action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectClass {
    /// Pure inspection or read-only query.
    ReadOnly,
    /// Mutates scoped local application or workspace files.
    LocalWrite,
    /// Permanently deletes or overwrites user content.
    Destructive,
    /// Initiates external network transmission.
    ExternalNetwork,
    /// Modifies system or administrative state.
    Admin,
}

impl EffectClass {
    /// Canonical lowercase serialization token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::LocalWrite => "local_write",
            Self::Destructive => "destructive",
            Self::ExternalNetwork => "external_network",
            Self::Admin => "admin",
        }
    }

    /// Parses a canonical effect class token.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read_only" => Some(Self::ReadOnly),
            "local_write" => Some(Self::LocalWrite),
            "destructive" => Some(Self::Destructive),
            "external_network" => Some(Self::ExternalNetwork),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Ownership class for filesystem paths declared by an application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DataClass {
    /// Immutable or package-managed binaries, manifests, and read-only assets removed on uninstall.
    PackageOwned = 1,
    /// User-authored documents and personal state strictly preserved across upgrades and removal.
    UserData = 2,
    /// Ephemeral regenerable caches optionally purged on uninstall.
    Cache = 3,
}

impl DataClass {
    /// Canonical lowercase serialization token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PackageOwned => "package_owned",
            Self::UserData => "user_data",
            Self::Cache => "cache",
        }
    }

    /// Parses a canonical data class token.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "package_owned" => Some(Self::PackageOwned),
            "user_data" => Some(Self::UserData),
            "cache" => Some(Self::Cache),
            _ => None,
        }
    }
}

/// Stable semantic UI control declaration with mandatory accessibility label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiControlDecl {
    pub id: String,
    pub a11y_label: String,
    pub role: String,
    pub shortcut: Option<String>,
}

/// Typed parameter declaration belonging to an [`ActionDecl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionParamDecl {
    pub name: String,
    pub param_type: String,
    pub required: bool,
}

/// Typed application action declaration with schema versioning and lifecycle markers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionDecl {
    pub id: String,
    pub schema_version: u32,
    pub params: Vec<ActionParamDecl>,
    pub effect_class: EffectClass,
    pub human_only: bool,
    pub deprecated: bool,
    pub removed_in: Option<String>,
}

/// Typed field declaration inside a versioned [`DataSchemaDecl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaFieldDecl {
    pub name: String,
    pub field_type: String,
    pub required: bool,
    pub default_value: Option<String>,
}

/// Versioned application document/data schema declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSchemaDecl {
    pub id: String,
    pub version: u32,
    pub fields: Vec<SchemaFieldDecl>,
}

/// Import/export document format capability declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatDecl {
    pub id: String,
    pub media_type: String,
    pub version: u32,
    pub can_import: bool,
    pub can_export: bool,
    pub lossless: bool,
}

/// Declared dependency constraint against another installed package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencySpec {
    pub name: String,
    pub min_version: String,
    pub max_version: Option<String>,
}

/// Advisory permission request declared in DNA metadata.
///
/// Strictly metadata for human review and upgrade diffs — NEVER grants runtime authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedPermission {
    pub resource: String,
    pub action_mask: String,
    pub reason: String,
}

/// Static resource quota envelope requested by the application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaDecl {
    pub max_memory_kib: u64,
    pub max_disk_kib: u64,
    pub max_open_files: u32,
    pub max_cpu_pct: u8,
}

/// Classified filesystem path ownership declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPathDecl {
    pub path: String,
    pub class: DataClass,
    pub description: String,
}

/// Reusable UI or library component declared by the application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentDecl {
    pub id: String,
    pub version: String,
    pub interface: String,
}

/// Conformance test fixture declared in DNA for deterministic regression generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceFixtureDecl {
    pub id: String,
    pub target_action: String,
    pub input_spec: String,
    pub expected_outcome: String,
}

/// Authoritative Application DNA (`rustic-app-dna-v1`) descriptor embedded inside `.rpkg` v2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationDna {
    pub schema_version: String,
    pub id: String,
    pub version: String,
    pub arch: String,
    pub abi_min: u32,
    pub abi_max: u32,
    pub publisher_id: String,
    pub channel: DistributionChannel,
    pub provenance: String,
    pub update_policy: UpdatePolicy,
    pub ui_controls: Vec<UiControlDecl>,
    pub actions: Vec<ActionDecl>,
    pub data_schemas: Vec<DataSchemaDecl>,
    pub formats: Vec<FormatDecl>,
    pub dependencies: Vec<DependencySpec>,
    pub requested_permissions: Vec<RequestedPermission>,
    pub quotas: QuotaDecl,
    pub data_paths: Vec<DataPathDecl>,
    pub components: Vec<ComponentDecl>,
    pub conformance_fixtures: Vec<ConformanceFixtureDecl>,
}
