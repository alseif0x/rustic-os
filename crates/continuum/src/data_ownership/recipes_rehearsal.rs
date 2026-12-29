// SPDX-License-Identifier: Apache-2.0
//! `#291` Offline Rehearsal Planner vertical slice built declaratively atop `#292` User-Owned
//! Record Store and `#298` Personal App Recipes (`rustic-recipes-v1`, 0% AI, offline-capable).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::json::JsonValue;
use rustic_rusticfs::{BlockDevice, RusticFs};

use super::recipes::{
    AppRecipe, RecipeActivationReceipt, RecipePermissionRequest, RecipeSchemaSpec, RecipeViewSpec,
};
use super::records::{
    AttachmentMeta, CalendarEventPayload, PersonalRecord, RecordPatch, RecurrenceRule,
    SchemaMigrationReport, UserOwnedRecordStore,
};
use super::{
    DataOwnershipError, FieldScope, RECIPES_SCHEMA_V1, RecordAction, RecordType, SchemaVersion,
    SpaceId,
};

/// Canonical identifier for the `#291` offline Rehearsal Planner template.
pub const REHEARSAL_PLANNER_RECIPE_ID: &str = "recipe.rehearsal-planner";

/// Role-aware musician availability status for `#291` Rehearsal Planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvailabilityStatus {
    Available,
    Tentative,
    Unavailable,
}

impl AvailabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Tentative => "tentative",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Role-aware musician availability item stored on a rehearsal event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MusicianAvailability {
    pub musician_name: String,
    pub role: String,
    pub status: AvailabilityStatus,
}

/// Song entry tracked inside a rehearsal schedule event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RehearsalSong {
    pub title: String,
    pub musical_key: String,
    pub tempo_bpm: u16,
    pub chart_attachment_id: Option<String>,
}

/// Local audio playback binding (offline-only, backed by user-owned attachment blob).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioPlayerBinding {
    pub track_attachment_id: String,
    pub track_title: String,
    pub local_only: bool,
}

/// Input draft for creating a rehearsal record via [`RehearsalPlannerRuntime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RehearsalDraft {
    pub record_id: String,
    pub title: String,
    pub start_local: String,
    pub end_local: String,
    pub iana_timezone: String,
    pub recurrence: Option<RecurrenceRule>,
    pub location: Option<String>,
    pub primary_key: String,
    pub songs: Vec<RehearsalSong>,
    pub availability: Vec<MusicianAvailability>,
    pub audio_binding: AudioPlayerBinding,
}

/// Returns the canonical offline **Rehearsal Planner** declarative template (`#291`):
/// - Dates/timezones, songs, musical keys, role-aware musician availability, local audio binding.
/// - Sharing and invitations are **disabled by default** (`0% AI`, 100% offline).
pub fn rehearsal_planner_template() -> AppRecipe {
    let v1 = SchemaVersion { major: 1, minor: 0 };
    AppRecipe {
        schema: RECIPES_SCHEMA_V1.to_string(),
        recipe_id: REHEARSAL_PLANNER_RECIPE_ID.to_string(),
        name: "Rehearsal Planner".to_string(),
        version: v1,
        description: "Offline band rehearsal schedule with songs, musical keys, role-aware musician availability, and local audio track playback.".to_string(),
        offline_capable: true,
        ai_required: false,
        views: vec![
            RecipeViewSpec {
                view_id: "rehearsal_calendar".to_string(),
                component_type: "native.calendar_list".to_string(),
                bound_record_type: RecordType::CalendarEvent,
                bound_fields: vec![
                    "summary".to_string(),
                    "start_local".to_string(),
                    "end_local".to_string(),
                    "iana_timezone".to_string(),
                ],
                accessible_label: "Upcoming Rehearsals".to_string(),
            },
            RecipeViewSpec {
                view_id: "song_keys".to_string(),
                component_type: "native.song_key_table".to_string(),
                bound_record_type: RecordType::CalendarEvent,
                bound_fields: vec!["musical_key".to_string(), "songs".to_string()],
                accessible_label: "Rehearsal Songs and Musical Keys".to_string(),
            },
            RecipeViewSpec {
                view_id: "band_availability".to_string(),
                component_type: "native.availability_matrix".to_string(),
                bound_record_type: RecordType::CalendarEvent,
                bound_fields: vec!["musician_availability".to_string()],
                accessible_label: "Role-Aware Musician Availability".to_string(),
            },
            RecipeViewSpec {
                view_id: "practice_audio".to_string(),
                component_type: "native.audio_player_binding".to_string(),
                bound_record_type: RecordType::CalendarEvent,
                bound_fields: vec!["audio_player_binding".to_string()],
                accessible_label: "Local Practice Track Player".to_string(),
            },
        ],
        record_schemas: vec![RecipeSchemaSpec {
            record_type: RecordType::CalendarEvent,
            schema_version: v1,
            custom_fields: vec![
                "musical_key".to_string(),
                "songs".to_string(),
                "musician_availability".to_string(),
                "audio_player_binding".to_string(),
            ],
        }],
        required_capabilities: vec![
            "records.calendar_event.read".to_string(),
            "records.calendar_event.create".to_string(),
            "records.calendar_event.update".to_string(),
            "records.calendar_event.migrate".to_string(),
            "audio.playback.local".to_string(),
        ],
        requested_permissions: vec![RecipePermissionRequest {
            record_type: RecordType::CalendarEvent,
            actions: vec![
                RecordAction::Read,
                RecordAction::Create,
                RecordAction::Update,
                RecordAction::Migrate,
            ],
            field_scope: FieldScope::AllFields,
            allow_attachments: true,
            allow_relationships: true,
            sharing_enabled: false,
            invitations_enabled: false,
        }],
        custom_logic_requests: Vec::new(),
    }
}

/// Thin runtime adapter executing the Rehearsal Planner recipe strictly through
/// [`UserOwnedRecordStore`] over real `RusticFS`.
#[derive(Clone, Debug)]
pub struct RehearsalPlannerRuntime {
    pub client_id: String,
    pub space_id: SpaceId,
}

impl RehearsalPlannerRuntime {
    pub fn from_receipt(receipt: &RecipeActivationReceipt) -> Self {
        Self {
            client_id: receipt.client_id.clone(),
            space_id: receipt.space_id,
        }
    }

    /// Adds a rehearsal as a user-owned `CalendarEvent` record with songs, musical key,
    /// role-aware musician availability, and a checksummed local audio attachment.
    pub fn add_rehearsal<D: BlockDevice>(
        &self,
        store: &mut UserOwnedRecordStore,
        fs: &mut RusticFs<D>,
        draft: RehearsalDraft,
        audio_track_bytes: Vec<u8>,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        let mut rec = PersonalRecord::new_calendar_event(
            draft.record_id,
            self.space_id,
            CalendarEventPayload {
                summary: draft.title,
                start_local: draft.start_local,
                end_local: draft.end_local,
                iana_timezone: draft.iana_timezone,
                recurrence: draft.recurrence,
                location: draft.location,
                description: "Band rehearsal scheduled by Rehearsal Planner".to_string(),
            },
        );
        rec.attachments.push(AttachmentMeta {
            attachment_id: draft.audio_binding.track_attachment_id.clone(),
            filename: format!("{}.wav", draft.audio_binding.track_attachment_id),
            media_type: "audio/wav".to_string(),
            byte_len: audio_track_bytes.len() as u64,
            sha256_hex: String::new(),
        });
        let songs_json = JsonValue::Array(
            draft
                .songs
                .into_iter()
                .map(|s| {
                    let mut fields = vec![
                        ("title".to_string(), JsonValue::Str(s.title)),
                        ("musical_key".to_string(), JsonValue::Str(s.musical_key)),
                        (
                            "tempo_bpm".to_string(),
                            JsonValue::Int(i64::from(s.tempo_bpm)),
                        ),
                    ];
                    if let Some(cid) = s.chart_attachment_id {
                        fields.push(("chart_attachment_id".to_string(), JsonValue::Str(cid)));
                    }
                    JsonValue::Object(fields)
                })
                .collect(),
        );
        let avail_json = JsonValue::Array(
            draft
                .availability
                .into_iter()
                .map(|m| {
                    JsonValue::Object(vec![
                        ("musician_name".to_string(), JsonValue::Str(m.musician_name)),
                        ("role".to_string(), JsonValue::Str(m.role)),
                        (
                            "status".to_string(),
                            JsonValue::Str(m.status.as_str().to_string()),
                        ),
                    ])
                })
                .collect(),
        );
        let audio_json = JsonValue::Object(vec![
            (
                "track_attachment_id".to_string(),
                JsonValue::Str(draft.audio_binding.track_attachment_id.clone()),
            ),
            (
                "track_title".to_string(),
                JsonValue::Str(draft.audio_binding.track_title),
            ),
            (
                "local_only".to_string(),
                JsonValue::Bool(draft.audio_binding.local_only),
            ),
        ]);

        rec.unknown_fields
            .insert("musical_key".to_string(), JsonValue::Str(draft.primary_key));
        rec.unknown_fields.insert("songs".to_string(), songs_json);
        rec.unknown_fields
            .insert("musician_availability".to_string(), avail_json);
        rec.unknown_fields
            .insert("audio_player_binding".to_string(), audio_json);

        let mut blobs = BTreeMap::new();
        blobs.insert(draft.audio_binding.track_attachment_id, audio_track_bytes);
        store.create_record(fs, &self.client_id, rec, &blobs, now_tick)
    }

    /// Transposes the stored `"musical_key"` field (e.g., `"C major"` -> `"D major"`) through the
    /// owning store with optimistic concurrency while preserving all other fields.
    #[allow(clippy::too_many_arguments)]
    pub fn transpose_key<D: BlockDevice>(
        &self,
        store: &mut UserOwnedRecordStore,
        fs: &mut RusticFs<D>,
        record_id: &str,
        expected_revision: u64,
        new_key: &str,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        let mut patch = RecordPatch {
            client_schema_version: store
                .active_schema_version(self.space_id, RecordType::CalendarEvent),
            ..RecordPatch::default()
        };
        patch.set_unknown_fields.insert(
            "musical_key".to_string(),
            JsonValue::Str(new_key.to_string()),
        );
        store.update_record(
            fs,
            &self.client_id,
            self.space_id,
            RecordType::CalendarEvent,
            record_id,
            expected_revision,
            &patch,
            now_tick,
        )
    }

    /// Evolves the rehearsal `CalendarEvent` schema (adding `"soundcheck_minutes"`) via CoW
    /// migration, retaining every record and recovering cleanly if interrupted.
    pub fn evolve_schema<D: BlockDevice>(
        &self,
        store: &mut UserOwnedRecordStore,
        fs: &mut RusticFs<D>,
        target_version: SchemaVersion,
        default_soundcheck_minutes: i64,
        interrupt_after_records: Option<usize>,
        now_tick: u64,
    ) -> Result<SchemaMigrationReport, DataOwnershipError> {
        store.migrate_schema(
            fs,
            &self.client_id,
            self.space_id,
            RecordType::CalendarEvent,
            target_version,
            |rec| {
                rec.unknown_fields
                    .entry("soundcheck_minutes".to_string())
                    .or_insert(JsonValue::Int(default_soundcheck_minutes));
                Ok(())
            },
            interrupt_after_records,
            now_tick,
        )
    }
}
