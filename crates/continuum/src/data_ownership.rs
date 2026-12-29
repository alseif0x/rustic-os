// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` User-Owned Shared Record Store (`#292`), Inert Typed Live Components
//! (`#293`), and Declarative Personal App Recipes (`#298` / `#291` Rehearsal Planner vertical
//! slice), governed by `ADR-0011`.
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, `ADR-0011`, Clean Edition):
//! - **Shared service never implies global read access (`ADR-0002`):** Every client requires
//!   explicit per-`SpaceId`, per-`RecordType`, per-action, and field-scoped grants with finite
//!   TTLs and O(1) revocation. Replacement apps require fresh grants; relationships NEVER grant
//!   authority to linked targets.
//! - **Unchanged `RusticFS` format (`ADR-0005`):** Persists open-schema JSON records, checksummed
//!   binary attachments, relationships, private app settings, indexes, and caches directly on
//!   standard `RusticFs<D>` trees with CoW snapshot rollback for interrupted migrations.
//! - **Inert declarative boundaries:** Live Components are strictly inert descriptors (executable
//!   third-party components are deferred to independent isolation review), and Personal App
//!   Recipes resolve strictly against registered native components with zero arbitrary code
//!   generation or execution.
//! - **Clean Edition safe:** 0% AI, 100% offline-capable, zero mandatory vendor accounts, zero
//!   new third-party crates.

mod fs_helpers;
pub mod live_components;
mod live_descriptor;
pub mod recipes;
mod recipes_rehearsal;
pub mod records;
mod records_codec;
mod records_export;
mod records_types;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use rustic_rusticfs::Error as FsError;

pub(crate) use fs_helpers::{
    contains_secret_or_private_marker, count_files_under, is_forbidden_coarse_tier, live,
    read_live_file, remove_tree_recursive, sha256_hex, sum_file_bytes_under,
    validate_iana_timezone, validate_identifier, validate_space_id, write_live_file,
};
pub use live_components::{
    AccessibleFallback, ComponentDescriptor, ComponentLiveStatus, ComponentRevisionPolicy,
    ComponentSourceIdentity, ComponentUpdateEvent, EditCapabilities, LiveBusMetrics,
    LiveComponentBus, RendererRequirements, RevocationCleanupReport, SubscriptionConfig,
    ViewConnectionState,
};
pub use recipes::{
    AppRecipe, AudioPlayerBinding, AvailabilityStatus, ExportedRecipeTemplate,
    MusicianAvailability, NativeComponentRegistry, PermissionDiffApproval,
    REHEARSAL_PLANNER_RECIPE_ID, RecipeActivationReceipt, RecipeManager, RecipePermissionDiff,
    RecipePermissionRequest, RecipeRemovalReport, RecipeSchemaSpec, RecipeViewSpec, RehearsalDraft,
    RehearsalPlannerRuntime, RehearsalSong, StudioHandoffDescriptor, export_recipe_template,
    import_recipe_template, rehearsal_planner_template,
};
pub use records::{
    AppUninstallReport, AttachmentMeta, CalendarEventPayload, NotePayload, PersonalRecord,
    RecordPatch, RecordPayload, RecordRelationship, RecurrenceFrequency, RecurrenceRule,
    SchemaMigrationReport, ScopedRecordView, StoreIntegrityReport, UserOwnedRecordStore,
};
pub use records_export::{
    ExportedAttachmentBlob, ExportedRecordItem, OfflineRecordExport, OfflineRestoreReport,
    OverheadComparisonReport, measure_overhead_vs_app_private_baseline,
};
pub use rustic_agent::SpaceId;

/// Versioned schema identifier for `#292` User-Owned Shared Record Store.
pub const DATA_OWNERSHIP_SCHEMA_V1: &str = "rustic-data-ownership-v1";
/// Versioned schema identifier for `#293` Inert Typed Live Components & Subscription Bus.
pub const LIVE_COMPONENTS_SCHEMA_V1: &str = "rustic-live-components-v1";
/// Versioned schema identifier for `#298` Declarative Personal App Recipes.
pub const RECIPES_SCHEMA_V1: &str = "rustic-recipes-v1";
/// Minimum `ADR-0007` hardware-confirmation arming delay (ms) for broadened recipe permissions.
pub const RECIPE_CONFIRM_ARMING_DELAY_MS: u64 = 800;
/// Default bounded per-subscription event queue ceiling.
pub const DEFAULT_SUBSCRIPTION_QUEUE_LIMIT: usize = 16;
/// Default soft-delete retention window in monotonic ticks before purge eligibility.
pub const DEFAULT_RETENTION_TICKS: u64 = 86_400;

/// Major/minor semantic schema version used for negotiation and migrations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion {
    pub major: u16,
    pub minor: u16,
}

impl SchemaVersion {
    /// Constructs a validated schema version (`major >= 1`).
    pub const fn new(major: u16, minor: u16) -> Result<Self, DataOwnershipError> {
        if major == 0 {
            return Err(DataOwnershipError::InvalidSchemaVersion);
        }
        Ok(Self { major, minor })
    }

    /// Returns `true` when `self` (client/reader) is compatible with `stored` under open-schema
    /// rules: identical `major` version (unknown minor fields are preserved verbatim).
    pub const fn is_compatible_with(self, stored: Self) -> bool {
        self.major == stored.major
    }

    /// Formats as `"<major>.<minor>"`.
    pub fn to_version_string(self) -> String {
        format!("{}.{}", self.major, self.minor)
    }

    /// Parses `"<major>.<minor>"` fail-closed.
    pub fn parse_version_string(raw: &str) -> Result<Self, DataOwnershipError> {
        let (maj_s, min_s) = raw
            .split_once('.')
            .ok_or(DataOwnershipError::InvalidSchemaVersion)?;
        let major = maj_s
            .parse::<u16>()
            .map_err(|_| DataOwnershipError::InvalidSchemaVersion)?;
        let minor = min_s
            .parse::<u16>()
            .map_err(|_| DataOwnershipError::InvalidSchemaVersion)?;
        Self::new(major, minor)
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Core personal record domain types governed by `ADR-0011`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordType {
    /// Implemented in v1: Unicode notes, attachments, relationships, unknown-field preservation.
    Note,
    /// Implemented in v1: recurring calendar events, explicit IANA timezones, relationships.
    CalendarEvent,
    /// Mapped follow-up adapter descriptor (`vCard 4.0` / open JSON).
    Contact,
    /// Mapped follow-up adapter descriptor (checksummed media library metadata + blobs).
    Media,
    /// Mapped follow-up adapter descriptor (open task/checklist records).
    Task,
    /// Mapped follow-up adapter descriptor (open document metadata + binary references).
    Document,
    /// Mapped follow-up adapter descriptor (structured project state & links).
    Project,
    /// Mapped follow-up adapter descriptor (personal knowledge graph items).
    Knowledge,
}

impl RecordType {
    /// Canonical lowercase storage/schema slug.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Note => "notes",
            Self::CalendarEvent => "calendar_events",
            Self::Contact => "contacts",
            Self::Media => "media",
            Self::Task => "tasks",
            Self::Document => "documents",
            Self::Project => "projects",
            Self::Knowledge => "knowledge",
        }
    }

    /// Canonical open schema identifier.
    pub const fn schema_id(self) -> &'static str {
        match self {
            Self::Note => "rustic.note",
            Self::CalendarEvent => "rustic.calendar_event",
            Self::Contact => "rustic.contact",
            Self::Media => "rustic.media",
            Self::Task => "rustic.task",
            Self::Document => "rustic.document",
            Self::Project => "rustic.project",
            Self::Knowledge => "rustic.knowledge",
        }
    }

    /// Parses a record type from its canonical slug.
    pub fn from_slug(slug: &str) -> Result<Self, DataOwnershipError> {
        match slug {
            "notes" => Ok(Self::Note),
            "calendar_events" => Ok(Self::CalendarEvent),
            "contacts" => Ok(Self::Contact),
            "media" => Ok(Self::Media),
            "tasks" => Ok(Self::Task),
            "documents" => Ok(Self::Document),
            "projects" => Ok(Self::Project),
            "knowledge" => Ok(Self::Knowledge),
            _ => Err(DataOwnershipError::MalformedEncoding("unknown_record_type")),
        }
    }

    /// Returns `true` for the v1 fully implemented record schemas (`Notes`, `CalendarEvents`).
    pub const fn is_v1_implemented(self) -> bool {
        matches!(self, Self::Note | Self::CalendarEvent)
    }
}

/// Domain adapter descriptor mapping v1 and follow-up personal record domains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainAdapterDescriptor {
    pub record_type: RecordType,
    pub schema_id: &'static str,
    pub schema_version: SchemaVersion,
    pub open_export_format: &'static str,
    pub implemented_in_v1: bool,
    pub specialized_app_formats_preserved: bool,
    pub notes: &'static str,
}

/// Returns the canonical `ADR-0011` domain adapter catalog: `Notes` and `CalendarEvents`
/// implemented in v1, plus mapped follow-up adapters (`Contacts`, `Media`, `Tasks`, `Documents`,
/// `Projects`, `Knowledge`) that preserve specialized app-private formats.
pub fn canonical_domain_adapters() -> Vec<DomainAdapterDescriptor> {
    let v1 = SchemaVersion { major: 1, minor: 0 };
    vec![
        DomainAdapterDescriptor {
            record_type: RecordType::Note,
            schema_id: RecordType::Note.schema_id(),
            schema_version: v1,
            open_export_format: "UTF-8 JSON + Markdown + checksummed attachments",
            implemented_in_v1: true,
            specialized_app_formats_preserved: true,
            notes: "Full v1 CRUD, Unicode, attachments, relationships, unknown-field preservation.",
        },
        DomainAdapterDescriptor {
            record_type: RecordType::CalendarEvent,
            schema_id: RecordType::CalendarEvent.schema_id(),
            schema_version: v1,
            open_export_format: "UTF-8 JSON + iCalendar (RFC 5545, explicit IANA TZID)",
            implemented_in_v1: true,
            specialized_app_formats_preserved: true,
            notes: "Full v1 CRUD, recurrence rules, validated IANA timezones, relationships.",
        },
        DomainAdapterDescriptor {
            record_type: RecordType::Contact,
            schema_id: RecordType::Contact.schema_id(),
            schema_version: v1,
            open_export_format: "vCard 4.0 UTF-8 + open JSON",
            implemented_in_v1: false,
            specialized_app_formats_preserved: true,
            notes: "Mapped follow-up adapter; integrates with #323 open vCard export.",
        },
        DomainAdapterDescriptor {
            record_type: RecordType::Media,
            schema_id: RecordType::Media.schema_id(),
            schema_version: v1,
            open_export_format: "Open JSON metadata + content-addressed media blobs",
            implemented_in_v1: false,
            specialized_app_formats_preserved: true,
            notes: "Mapped follow-up adapter; keeps DAW/raw project formats app-private.",
        },
        DomainAdapterDescriptor {
            record_type: RecordType::Task,
            schema_id: RecordType::Task.schema_id(),
            schema_version: v1,
            open_export_format: "UTF-8 JSON + VTODO open representation",
            implemented_in_v1: false,
            specialized_app_formats_preserved: true,
            notes: "Mapped follow-up adapter; links cleanly to CalendarEvents without granting authority.",
        },
        DomainAdapterDescriptor {
            record_type: RecordType::Document,
            schema_id: RecordType::Document.schema_id(),
            schema_version: v1,
            open_export_format: "Open JSON index + user-owned document files",
            implemented_in_v1: false,
            specialized_app_formats_preserved: true,
            notes: "Mapped follow-up adapter; preserves specialized CAD/office formats in app stores.",
        },
        DomainAdapterDescriptor {
            record_type: RecordType::Project,
            schema_id: RecordType::Project.schema_id(),
            schema_version: v1,
            open_export_format: "UTF-8 JSON project manifest + workspace references",
            implemented_in_v1: false,
            specialized_app_formats_preserved: true,
            notes: "Mapped follow-up adapter; aligns with SpaceId and task-resume snapshots.",
        },
        DomainAdapterDescriptor {
            record_type: RecordType::Knowledge,
            schema_id: RecordType::Knowledge.schema_id(),
            schema_version: v1,
            open_export_format: "UTF-8 JSON + Markdown linked entries",
            implemented_in_v1: false,
            specialized_app_formats_preserved: true,
            notes: "Mapped follow-up adapter; explicit scoped grants per collection, zero global read.",
        },
    ]
}

/// Disjoint storage partitions enforced on `RusticFS` per `SpaceId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoragePartition {
    PersonalRecords,
    PrivateAppSettings,
    Indexes,
    Caches,
}

impl StoragePartition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PersonalRecords => "personal_records",
            Self::PrivateAppSettings => "private_app_settings",
            Self::Indexes => "indexes",
            Self::Caches => "caches",
        }
    }
}

/// Explicit `ADR-0002` actions on user-owned records (zero coarse tiers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordAction {
    Read,
    Create,
    Update,
    Delete,
    Export,
    Migrate,
}

impl RecordAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Export => "export",
            Self::Migrate => "migrate",
        }
    }

    pub fn from_str_checked(s: &str) -> Result<Self, DataOwnershipError> {
        if is_forbidden_coarse_tier(s) {
            return Err(DataOwnershipError::CoarseTierOrGlobalAccessForbidden);
        }
        match s {
            "read" => Ok(Self::Read),
            "create" => Ok(Self::Create),
            "update" => Ok(Self::Update),
            "delete" => Ok(Self::Delete),
            "export" => Ok(Self::Export),
            "migrate" => Ok(Self::Migrate),
            _ => Err(DataOwnershipError::MalformedEncoding("unknown_action")),
        }
    }
}

/// Field-level authorization boundary within an authorized record type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldScope {
    /// All fields of the explicitly authorized record type(s) inside the granted `SpaceId`.
    AllFields,
    /// Only the listed field names may be read or mutated.
    AllowedFields(Vec<String>),
}

impl FieldScope {
    /// Validates field names and rejects wildcard/coarse-tier tokens.
    pub fn validate(&self) -> Result<(), DataOwnershipError> {
        match self {
            Self::AllFields => Ok(()),
            Self::AllowedFields(fields) => {
                if fields.is_empty() {
                    return Err(DataOwnershipError::CoarseTierOrGlobalAccessForbidden);
                }
                for f in fields {
                    if is_forbidden_coarse_tier(f) {
                        return Err(DataOwnershipError::CoarseTierOrGlobalAccessForbidden);
                    }
                    validate_identifier(f, "field_name")?;
                }
                Ok(())
            }
        }
    }

    /// Returns `true` when `field` falls inside this scope.
    pub fn allows_field(&self, field: &str) -> bool {
        match self {
            Self::AllFields => true,
            Self::AllowedFields(allowed) => allowed.iter().any(|f| f == field),
        }
    }

    /// Returns `true` if `self` grants strictly broader field access than `baseline`.
    pub fn is_broader_than(&self, baseline: &Self) -> bool {
        match (baseline, self) {
            (Self::AllFields, _) => false,
            (Self::AllowedFields(_), Self::AllFields) => true,
            (Self::AllowedFields(base), Self::AllowedFields(cand)) => {
                cand.iter().any(|f| !base.iter().any(|b| b == f))
            }
        }
    }
}

/// Explicit `ADR-0002` grant scoping one authenticated client in one `SpaceId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordGrant {
    pub grant_id: u64,
    pub client_id: String,
    pub space_id: SpaceId,
    pub record_types: Vec<RecordType>,
    pub actions: Vec<RecordAction>,
    pub field_scope: FieldScope,
    pub allow_attachments: bool,
    pub allow_relationships: bool,
    pub issued_tick: u64,
    pub expires_at_tick: u64,
    pub revoked: bool,
    pub generation: u64,
}

impl RecordGrant {
    /// Returns `true` if this grant is active at `now_tick` and covers `(space_id, record_type, action)`.
    pub fn permits(
        &self,
        space_id: SpaceId,
        record_type: RecordType,
        action: RecordAction,
        now_tick: u64,
    ) -> bool {
        !self.revoked
            && now_tick < self.expires_at_tick
            && self.space_id == space_id
            && self.record_types.contains(&record_type)
            && self.actions.contains(&action)
    }
}

/// Request parameters for issuing a scoped [`RecordGrant`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewGrantRequest {
    pub client_id: String,
    pub space_id: SpaceId,
    pub record_types: Vec<RecordType>,
    pub actions: Vec<RecordAction>,
    pub field_scope: FieldScope,
    pub allow_attachments: bool,
    pub allow_relationships: bool,
    pub ttl_ticks: u64,
}

/// Retention policy separating soft deletion from irreversible purge (and completely separate from
/// app uninstall, which NEVER deletes personal records).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub soft_delete_retention_ticks: u64,
    pub allow_manual_purge: bool,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            soft_delete_retention_ticks: DEFAULT_RETENTION_TICKS,
            allow_manual_purge: true,
        }
    }
}

/// Error surface for User-Owned Record Store (`#292`), Live Components (`#293`), and Declarative
/// Personal App Recipes (`#298`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataOwnershipError {
    InvalidSpaceId,
    InvalidIdentifier(&'static str),
    InvalidSchemaVersion,
    SchemaNegotiationFailed {
        required: SchemaVersion,
        available: SchemaVersion,
    },
    CoarseTierOrGlobalAccessForbidden,
    InvalidGrantTtl,
    ClientRevoked {
        client_id: String,
    },
    FreshGrantRequired {
        client_id: String,
    },
    PermissionDenied {
        client_id: String,
        reason: String,
    },
    RelationshipDoesNotGrantAuthority {
        source_id: String,
        target_id: String,
    },
    FieldOutOfScope {
        field: String,
    },
    RecordNotFound {
        record_id: String,
    },
    RecordAlreadyExists {
        record_id: String,
    },
    ConcurrentRevisionConflict {
        record_id: String,
        expected: u64,
        current: u64,
    },
    InvalidTimezone {
        timezone: String,
    },
    RetentionWindowActive {
        record_id: String,
        eligible_at_tick: u64,
    },
    MigrationInterruptedRolledBack {
        from: SchemaVersion,
        to: SchemaVersion,
        dangling_records: usize,
    },
    SecretOrPrivateDataBlocked {
        location: String,
    },
    ExecutableComponentDeferred,
    CyclicReferenceRejected {
        cycle_path: Vec<String>,
    },
    QueueCapacityExceeded {
        subscription_id: u64,
        max_queue: usize,
    },
    SubscriptionNotFound {
        subscription_id: u64,
    },
    SubscriptionRevoked {
        subscription_id: u64,
    },
    PinnedReferenceImmutable {
        component_id: String,
    },
    ExportedCopyCannotBeRecalled {
        component_id: String,
    },
    UnregisteredComponentRejected {
        component_type: String,
    },
    MissingCapabilities {
        missing: Vec<String>,
    },
    StudioHandoffRequired {
        unsupported_features: Vec<String>,
    },
    PermissionDiffReviewRequired {
        added_permissions: Vec<String>,
    },
    HardwareConfirmationRequired,
    RecipeNotFound {
        recipe_id: String,
    },
    MalformedEncoding(&'static str),
    Storage(FsError),
}

impl From<FsError> for DataOwnershipError {
    fn from(err: FsError) -> Self {
        Self::Storage(err)
    }
}

impl fmt::Display for DataOwnershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpaceId => write!(f, "invalid SpaceId (0 is reserved)"),
            Self::InvalidIdentifier(k) => write!(f, "invalid identifier for {k}"),
            Self::InvalidSchemaVersion => write!(f, "invalid schema version"),
            Self::SchemaNegotiationFailed {
                required,
                available,
            } => {
                write!(
                    f,
                    "incompatible schema: required {required}, available {available}"
                )
            }
            Self::CoarseTierOrGlobalAccessForbidden => {
                write!(
                    f,
                    "coarse tier or global read access is forbidden by ADR-0002"
                )
            }
            Self::InvalidGrantTtl => write!(f, "grant TTL must be finite and non-zero"),
            Self::ClientRevoked { client_id } => write!(f, "client '{client_id}' is revoked"),
            Self::FreshGrantRequired { client_id } => {
                write!(f, "client '{client_id}' requires a fresh ADR-0002 grant")
            }
            Self::PermissionDenied { client_id, reason } => {
                write!(f, "permission denied for '{client_id}': {reason}")
            }
            Self::RelationshipDoesNotGrantAuthority {
                source_id,
                target_id,
            } => {
                write!(
                    f,
                    "relationship {source_id} -> {target_id} does not grant authority"
                )
            }
            Self::FieldOutOfScope { field } => write!(f, "field '{field}' is out of scope"),
            Self::RecordNotFound { record_id } => write!(f, "record '{record_id}' not found"),
            Self::RecordAlreadyExists { record_id } => {
                write!(f, "record '{record_id}' already exists")
            }
            Self::ConcurrentRevisionConflict {
                record_id,
                expected,
                current,
            } => write!(
                f,
                "concurrent revision conflict on '{record_id}': expected {expected}, current {current}"
            ),
            Self::InvalidTimezone { timezone } => write!(f, "invalid IANA timezone '{timezone}'"),
            Self::RetentionWindowActive {
                record_id,
                eligible_at_tick,
            } => {
                write!(
                    f,
                    "record '{record_id}' retained until tick {eligible_at_tick}"
                )
            }
            Self::MigrationInterruptedRolledBack {
                from,
                to,
                dangling_records,
            } => write!(
                f,
                "migration {from} -> {to} interrupted and rolled back (dangling={dangling_records})"
            ),
            Self::SecretOrPrivateDataBlocked { location } => {
                write!(f, "secret or private data blocked at '{location}'")
            }
            Self::ExecutableComponentDeferred => {
                write!(f, "executable components deferred pending isolation review")
            }
            Self::CyclicReferenceRejected { cycle_path } => {
                write!(
                    f,
                    "cyclic live component reference rejected: {cycle_path:?}"
                )
            }
            Self::QueueCapacityExceeded {
                subscription_id,
                max_queue,
            } => {
                write!(
                    f,
                    "subscription {subscription_id} exceeded max queue {max_queue}"
                )
            }
            Self::SubscriptionNotFound { subscription_id } => {
                write!(f, "subscription {subscription_id} not found")
            }
            Self::SubscriptionRevoked { subscription_id } => {
                write!(f, "subscription {subscription_id} revoked")
            }
            Self::PinnedReferenceImmutable { component_id } => {
                write!(f, "pinned reference '{component_id}' is immutable")
            }
            Self::ExportedCopyCannotBeRecalled { component_id } => {
                write!(
                    f,
                    "exported copy '{component_id}' cannot be remotely recalled"
                )
            }
            Self::UnregisteredComponentRejected { component_type } => {
                write!(f, "unregistered component '{component_type}' rejected")
            }
            Self::MissingCapabilities { missing } => {
                write!(f, "missing required capabilities: {missing:?}")
            }
            Self::StudioHandoffRequired {
                unsupported_features,
            } => {
                write!(f, "Studio handoff required for: {unsupported_features:?}")
            }
            Self::PermissionDiffReviewRequired { added_permissions } => {
                write!(f, "permission-diff review required: {added_permissions:?}")
            }
            Self::HardwareConfirmationRequired => {
                write!(f, "ADR-0007 hardware confirmation (>= 800 ms) required")
            }
            Self::RecipeNotFound { recipe_id } => write!(f, "recipe '{recipe_id}' not found"),
            Self::MalformedEncoding(msg) => write!(f, "malformed encoding: {msg}"),
            Self::Storage(err) => write!(f, "RusticFS error: {err:?}"),
        }
    }
}
