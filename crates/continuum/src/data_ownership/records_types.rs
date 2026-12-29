// SPDX-License-Identifier: Apache-2.0
//! Data models and report structures for `#292` User-Owned Shared Record Store.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::json::JsonValue;

use super::{DataOwnershipError, RecordType, SchemaVersion, SpaceId};

/// Checksummed attachment metadata owned alongside a personal record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentMeta {
    pub attachment_id: String,
    pub filename: String,
    pub media_type: String,
    pub byte_len: u64,
    pub sha256_hex: String,
}

/// Typed relationship edge linking one record to another (NEVER grants target authority).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordRelationship {
    pub rel_id: String,
    pub relation_kind: String,
    pub target_space_id: SpaceId,
    pub target_record_type: RecordType,
    pub target_record_id: String,
}

/// Calendar recurrence frequency (`RFC 5545`-aligned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecurrenceFrequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

impl RecurrenceFrequency {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "DAILY",
            Self::Weekly => "WEEKLY",
            Self::Monthly => "MONTHLY",
            Self::Yearly => "YEARLY",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DataOwnershipError> {
        match raw {
            "DAILY" => Ok(Self::Daily),
            "WEEKLY" => Ok(Self::Weekly),
            "MONTHLY" => Ok(Self::Monthly),
            "YEARLY" => Ok(Self::Yearly),
            _ => Err(DataOwnershipError::MalformedEncoding("recurrence_freq")),
        }
    }
}

/// Structured recurrence rule for `CalendarEvent` records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurrenceRule {
    pub freq: RecurrenceFrequency,
    pub interval: u32,
    pub count: Option<u32>,
    pub until_utc: Option<String>,
    pub by_day: Vec<String>,
}

/// Open-schema payload for `Notes` (`rustic.note`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotePayload {
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
}

/// Open-schema payload for `CalendarEvents` (`rustic.calendar_event`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarEventPayload {
    pub summary: String,
    pub start_local: String,
    pub end_local: String,
    pub iana_timezone: String,
    pub recurrence: Option<RecurrenceRule>,
    pub location: Option<String>,
    pub description: String,
}

/// Domain-specific payload for v1 user-owned personal records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordPayload {
    Note(NotePayload),
    CalendarEvent(CalendarEventPayload),
}

impl RecordPayload {
    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::Note(_) => RecordType::Note,
            Self::CalendarEvent(_) => RecordType::CalendarEvent,
        }
    }
}

/// User-owned persistent record stored on `RusticFS` with open-schema unknown-field preservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonalRecord {
    pub record_id: String,
    pub record_type: RecordType,
    pub space_id: SpaceId,
    pub schema_version: SchemaVersion,
    pub revision: u64,
    pub created_tick: u64,
    pub updated_tick: u64,
    pub deleted_at_tick: Option<u64>,
    pub payload: RecordPayload,
    pub attachments: Vec<AttachmentMeta>,
    pub relationships: Vec<RecordRelationship>,
    pub unknown_fields: BTreeMap<String, JsonValue>,
    pub content_sha256: String,
}

impl PersonalRecord {
    /// Builds a new unpersisted `Note` record (`schema 1.0`, `revision 1`).
    pub fn new_note(
        record_id: impl Into<String>,
        space_id: SpaceId,
        title: impl Into<String>,
        body: impl Into<String>,
        tags: Vec<String>,
    ) -> Self {
        Self {
            record_id: record_id.into(),
            record_type: RecordType::Note,
            space_id,
            schema_version: SchemaVersion { major: 1, minor: 0 },
            revision: 1,
            created_tick: 0,
            updated_tick: 0,
            deleted_at_tick: None,
            payload: RecordPayload::Note(NotePayload {
                title: title.into(),
                body: body.into(),
                tags,
            }),
            attachments: Vec::new(),
            relationships: Vec::new(),
            unknown_fields: BTreeMap::new(),
            content_sha256: String::new(),
        }
    }

    /// Builds a new unpersisted `CalendarEvent` record (`schema 1.0`, `revision 1`).
    pub fn new_calendar_event(
        record_id: impl Into<String>,
        space_id: SpaceId,
        payload: CalendarEventPayload,
    ) -> Self {
        Self {
            record_id: record_id.into(),
            record_type: RecordType::CalendarEvent,
            space_id,
            schema_version: SchemaVersion { major: 1, minor: 0 },
            revision: 1,
            created_tick: 0,
            updated_tick: 0,
            deleted_at_tick: None,
            payload: RecordPayload::CalendarEvent(payload),
            attachments: Vec::new(),
            relationships: Vec::new(),
            unknown_fields: BTreeMap::new(),
            content_sha256: String::new(),
        }
    }
}

/// Compatible partial update preserving all untouched `unknown_fields` verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordPatch {
    pub client_schema_version: SchemaVersion,
    pub set_title: Option<String>,
    pub set_body: Option<String>,
    pub set_tags: Option<Vec<String>>,
    pub set_summary: Option<String>,
    pub set_start_local: Option<String>,
    pub set_end_local: Option<String>,
    pub set_iana_timezone: Option<String>,
    pub set_recurrence: Option<Option<RecurrenceRule>>,
    pub set_location: Option<Option<String>>,
    pub set_description: Option<String>,
    pub set_unknown_fields: BTreeMap<String, JsonValue>,
    pub add_relationships: Vec<RecordRelationship>,
}

impl Default for RecordPatch {
    fn default() -> Self {
        Self {
            client_schema_version: SchemaVersion { major: 1, minor: 0 },
            set_title: None,
            set_body: None,
            set_tags: None,
            set_summary: None,
            set_start_local: None,
            set_end_local: None,
            set_iana_timezone: None,
            set_recurrence: None,
            set_location: None,
            set_description: None,
            set_unknown_fields: BTreeMap::new(),
            add_relationships: Vec::new(),
        }
    }
}

/// Field-scoped read projection returned to clients operating under [`super::FieldScope::AllowedFields`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedRecordView {
    pub record_id: String,
    pub record_type: RecordType,
    pub space_id: SpaceId,
    pub schema_version: SchemaVersion,
    pub revision: u64,
    pub visible_fields: BTreeMap<String, JsonValue>,
    pub redacted_fields: Vec<String>,
    pub attachments_accessible: bool,
    pub relationships_accessible: bool,
}

/// Receipt proving app uninstall revokes the old client while preserving personal records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppUninstallReport {
    pub app_id: String,
    pub space_id: SpaceId,
    pub old_client_revoked: bool,
    pub revoked_grant_count: usize,
    pub private_settings_removed: usize,
    pub caches_removed: usize,
    pub personal_records_preserved: usize,
    pub attachments_preserved: usize,
    pub relationships_preserved: usize,
}

/// Outcome of a transactional CoW schema migration over `RusticFS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaMigrationReport {
    pub space_id: SpaceId,
    pub record_type: RecordType,
    pub from_version: SchemaVersion,
    pub to_version: SchemaVersion,
    pub migrated_records: usize,
    pub dangling_records: usize,
    pub rolled_back: bool,
}

/// Integrity verification summary across personal records, attachments, and `RusticFS::fsck()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreIntegrityReport {
    pub space_id: SpaceId,
    pub record_count: usize,
    pub dangling_records: usize,
    pub attachment_digest_mismatches: usize,
    pub fsck_clean: bool,
}
