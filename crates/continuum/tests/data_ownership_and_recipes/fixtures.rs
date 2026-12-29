// SPDX-License-Identifier: Apache-2.0
//! Shared `RusticFs<MemoryBlockDevice>` fixtures for M136 Part 1 integration tests.

use rustic_continuum::data_ownership::{
    AccessibleFallback, CalendarEventPayload, ComponentDescriptor, ComponentRevisionPolicy,
    ComponentSourceIdentity, EditCapabilities, FieldScope, LIVE_COMPONENTS_SCHEMA_V1,
    NewGrantRequest, PermissionDiffApproval, PersonalRecord, RecordAction, RecordType,
    RecurrenceFrequency, RecurrenceRule, RendererRequirements, SchemaVersion, SpaceId,
};
use rustic_rusticfs::{MemoryBlockDevice, RusticFs};

const VOL_BLOCKS: u64 = 512;

pub fn fresh_fs() -> RusticFs<MemoryBlockDevice> {
    RusticFs::format(MemoryBlockDevice::new(VOL_BLOCKS as usize), VOL_BLOCKS).unwrap()
}

pub fn full_grant(
    client_id: &str,
    space_id: SpaceId,
    record_types: Vec<RecordType>,
    actions: Vec<RecordAction>,
) -> NewGrantRequest {
    NewGrantRequest {
        client_id: client_id.to_string(),
        space_id,
        record_types,
        actions,
        field_scope: FieldScope::AllFields,
        allow_attachments: true,
        allow_relationships: true,
        ttl_ticks: 50_000,
    }
}

pub fn approve_diff(diff_sha256: &str) -> PermissionDiffApproval {
    PermissionDiffApproval {
        reviewed_diff_sha256: diff_sha256.to_string(),
        approved_by_human: true,
        hardware_confirmed: true,
        arming_elapsed_ms: 900,
    }
}

pub fn sample_event(id: &str, space_id: SpaceId, summary: &str, tz: &str) -> PersonalRecord {
    PersonalRecord::new_calendar_event(
        id,
        space_id,
        CalendarEventPayload {
            summary: summary.to_string(),
            start_local: "2026-12-30T18:00:00".to_string(),
            end_local: "2026-12-30T20:00:00".to_string(),
            iana_timezone: tz.to_string(),
            recurrence: Some(RecurrenceRule {
                freq: RecurrenceFrequency::Weekly,
                interval: 1,
                count: Some(8),
                until_utc: None,
                by_day: vec!["WE".to_string()],
            }),
            location: Some("Studio B".to_string()),
            description: "Weekly ensemble practice".to_string(),
        },
    )
}

pub fn make_descriptor(
    component_id: &str,
    src: ComponentSourceIdentity,
    policy: ComponentRevisionPolicy,
    editable: bool,
) -> ComponentDescriptor {
    ComponentDescriptor {
        bus_schema: LIVE_COMPONENTS_SCHEMA_V1.to_string(),
        component_id: component_id.to_string(),
        source_identity: src,
        schema: "rustic.calendar_event@1.0".to_string(),
        revision_policy: policy,
        renderer_requirements: RendererRequirements::inert_native(
            "native.calendar_list",
            SchemaVersion { major: 1, minor: 0 },
        ),
        accessible_fallback: AccessibleFallback {
            role: "region".to_string(),
            label: format!("Schedule view {component_id}"),
            summary_text: "Band rehearsal schedule item".to_string(),
            keyboard_navigable: true,
        },
        edit_capabilities: if editable {
            EditCapabilities::editable(FieldScope::AllFields)
        } else {
            EditCapabilities::read_only()
        },
    }
}
