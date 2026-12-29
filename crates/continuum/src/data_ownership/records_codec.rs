// SPDX-License-Identifier: Apache-2.0
//! Path layout, open-schema JSON serialization, validation, and `RusticFS` index helpers
//! backing [`super::records::UserOwnedRecordStore`].

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::json::{JsonValue, parse_json, serialize_json};
use rustic_rusticfs::{BlockDevice, FileKind, RusticFs};

use super::records::{
    AttachmentMeta, CalendarEventPayload, NotePayload, PersonalRecord, RecordPatch, RecordPayload,
    RecordRelationship, RecurrenceFrequency, RecurrenceRule,
};
use super::{
    DATA_OWNERSHIP_SCHEMA_V1, DataOwnershipError, RecordGrant, RecordType, SchemaVersion, SpaceId,
    live, read_live_file, sha256_hex, validate_iana_timezone, validate_identifier,
    validate_space_id, write_live_file,
};

pub(crate) fn record_dir(space_id: SpaceId, record_type: RecordType) -> String {
    format!(
        "/data/spaces/{}/records/{}",
        space_id.raw(),
        record_type.slug()
    )
}

pub(crate) fn record_path(space_id: SpaceId, record_type: RecordType, record_id: &str) -> String {
    format!("{}/{}.json", record_dir(space_id, record_type), record_id)
}

pub(crate) fn attachment_dir(space_id: SpaceId, record_id: &str) -> String {
    format!("/data/spaces/{}/attachments/{}", space_id.raw(), record_id)
}

pub(crate) fn attachment_path(space_id: SpaceId, record_id: &str, attachment_id: &str) -> String {
    format!(
        "{}/{}.bin",
        attachment_dir(space_id, record_id),
        attachment_id
    )
}

pub(crate) fn relationship_path(space_id: SpaceId, record_id: &str) -> String {
    format!(
        "/data/spaces/{}/relationships/{}.json",
        space_id.raw(),
        record_id
    )
}

pub(crate) fn validate_record_shape(record: &PersonalRecord) -> Result<(), DataOwnershipError> {
    validate_space_id(record.space_id)?;
    validate_identifier(&record.record_id, "record_id")?;
    if !record.record_type.is_v1_implemented() || record.payload.record_type() != record.record_type
    {
        return Err(DataOwnershipError::MalformedEncoding(
            "record_type_mismatch",
        ));
    }
    if record.schema_version.major == 0 {
        return Err(DataOwnershipError::InvalidSchemaVersion);
    }
    if let RecordPayload::CalendarEvent(ev) = &record.payload {
        validate_iana_timezone(&ev.iana_timezone)?;
        if let Some(rr) = &ev.recurrence
            && rr.interval == 0
        {
            return Err(DataOwnershipError::MalformedEncoding("recurrence_interval"));
        }
    }
    for rel in &record.relationships {
        validate_identifier(&rel.rel_id, "rel_id")?;
        validate_space_id(rel.target_space_id)?;
        validate_identifier(&rel.target_record_id, "target_record_id")?;
    }
    Ok(())
}

pub(crate) fn validate_patch_fields(
    field_scope: &super::FieldScope,
    patch: &RecordPatch,
) -> Result<(), DataOwnershipError> {
    let checks: [(&str, bool); 10] = [
        ("title", patch.set_title.is_some()),
        ("body", patch.set_body.is_some()),
        ("tags", patch.set_tags.is_some()),
        ("summary", patch.set_summary.is_some()),
        ("start_local", patch.set_start_local.is_some()),
        ("end_local", patch.set_end_local.is_some()),
        ("iana_timezone", patch.set_iana_timezone.is_some()),
        ("recurrence", patch.set_recurrence.is_some()),
        ("location", patch.set_location.is_some()),
        ("description", patch.set_description.is_some()),
    ];
    for (field, present) in checks {
        if present && !field_scope.allows_field(field) {
            return Err(DataOwnershipError::FieldOutOfScope {
                field: field.to_string(),
            });
        }
    }
    for key in patch.set_unknown_fields.keys() {
        if !field_scope.allows_field(key) {
            return Err(DataOwnershipError::FieldOutOfScope { field: key.clone() });
        }
    }
    Ok(())
}

pub(crate) fn validate_patch_scope(
    grant: &RecordGrant,
    patch: &RecordPatch,
) -> Result<(), DataOwnershipError> {
    validate_patch_fields(&grant.field_scope, patch)?;
    if !patch.add_relationships.is_empty() && !grant.allow_relationships {
        return Err(DataOwnershipError::PermissionDenied {
            client_id: grant.client_id.clone(),
            reason: "relationship update requires allow_relationships".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn apply_patch_to_record(
    rec: &mut PersonalRecord,
    patch: &RecordPatch,
) -> Result<(), DataOwnershipError> {
    match &mut rec.payload {
        RecordPayload::Note(n) => {
            if let Some(t) = &patch.set_title {
                n.title = t.clone();
            }
            if let Some(b) = &patch.set_body {
                n.body = b.clone();
            }
            if let Some(tags) = &patch.set_tags {
                n.tags = tags.clone();
            }
        }
        RecordPayload::CalendarEvent(ev) => {
            if let Some(s) = &patch.set_summary {
                ev.summary = s.clone();
            }
            if let Some(st) = &patch.set_start_local {
                ev.start_local = st.clone();
            }
            if let Some(en) = &patch.set_end_local {
                ev.end_local = en.clone();
            }
            if let Some(tz) = &patch.set_iana_timezone {
                validate_iana_timezone(tz)?;
                ev.iana_timezone = tz.clone();
            }
            if let Some(rr) = &patch.set_recurrence {
                ev.recurrence = rr.clone();
            }
            if let Some(loc) = &patch.set_location {
                ev.location = loc.clone();
            }
            if let Some(desc) = &patch.set_description {
                ev.description = desc.clone();
            }
        }
    }
    for (k, v) in &patch.set_unknown_fields {
        rec.unknown_fields.insert(k.clone(), v.clone());
    }
    for rel in &patch.add_relationships {
        rec.relationships.push(rel.clone());
    }
    Ok(())
}

pub(crate) fn record_fields_map(rec: &PersonalRecord) -> BTreeMap<String, JsonValue> {
    let mut map = BTreeMap::new();
    match &rec.payload {
        RecordPayload::Note(n) => {
            map.insert("title".to_string(), JsonValue::Str(n.title.clone()));
            map.insert("body".to_string(), JsonValue::Str(n.body.clone()));
            map.insert(
                "tags".to_string(),
                JsonValue::Array(n.tags.iter().cloned().map(JsonValue::Str).collect()),
            );
        }
        RecordPayload::CalendarEvent(ev) => {
            map.insert("summary".to_string(), JsonValue::Str(ev.summary.clone()));
            map.insert(
                "start_local".to_string(),
                JsonValue::Str(ev.start_local.clone()),
            );
            map.insert(
                "end_local".to_string(),
                JsonValue::Str(ev.end_local.clone()),
            );
            map.insert(
                "iana_timezone".to_string(),
                JsonValue::Str(ev.iana_timezone.clone()),
            );
            map.insert(
                "description".to_string(),
                JsonValue::Str(ev.description.clone()),
            );
            if let Some(loc) = &ev.location {
                map.insert("location".to_string(), JsonValue::Str(loc.clone()));
            }
        }
    }
    for (k, v) in &rec.unknown_fields {
        map.insert(k.clone(), v.clone());
    }
    map
}

pub(crate) fn load_record_from_fs<D: BlockDevice>(
    fs: &RusticFs<D>,
    space_id: SpaceId,
    record_type: RecordType,
    record_id: &str,
) -> Result<PersonalRecord, DataOwnershipError> {
    let path = record_path(space_id, record_type, record_id);
    let bytes = read_live_file(fs, &path).map_err(|_| DataOwnershipError::RecordNotFound {
        record_id: record_id.to_string(),
    })?;
    let text =
        core::str::from_utf8(&bytes).map_err(|_| DataOwnershipError::MalformedEncoding("utf8"))?;
    decode_record_json(text)
}

pub(crate) fn load_all_type_records<D: BlockDevice>(
    fs: &RusticFs<D>,
    space_id: SpaceId,
    record_type: RecordType,
) -> Result<Vec<PersonalRecord>, DataOwnershipError> {
    let dir = record_dir(space_id, record_type);
    let Ok(entries) = fs.readdir(live(&dir)) else {
        return Ok(Vec::new());
    };
    let mut names: Vec<String> = entries
        .into_iter()
        .filter(|e| e.kind == FileKind::File && e.name.ends_with(".json"))
        .map(|e| e.name)
        .collect();
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let bytes = read_live_file(fs, &format!("{dir}/{name}"))?;
        let text = core::str::from_utf8(&bytes)
            .map_err(|_| DataOwnershipError::MalformedEncoding("utf8"))?;
        out.push(decode_record_json(text)?);
    }
    Ok(out)
}

pub(crate) fn write_relationships_file<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    rec: &PersonalRecord,
    tick: u64,
) -> Result<(), DataOwnershipError> {
    let path = relationship_path(rec.space_id, &rec.record_id);
    if rec.relationships.is_empty() {
        let _ = fs.unlink(live(&path), tick);
        return Ok(());
    }
    let arr = JsonValue::Array(rec.relationships.iter().map(encode_rel).collect());
    write_live_file(fs, &path, serialize_json(&arr).as_bytes(), tick)
}

pub(crate) fn rebuild_type_index<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    space_id: SpaceId,
    record_type: RecordType,
    tick: u64,
) -> Result<(), DataOwnershipError> {
    let recs = load_all_type_records(fs, space_id, record_type)?;
    let items: Vec<JsonValue> = recs
        .iter()
        .map(|r| {
            JsonValue::Object(vec![
                ("record_id".to_string(), JsonValue::Str(r.record_id.clone())),
                ("revision".to_string(), JsonValue::Int(r.revision as i64)),
                (
                    "schema_version".to_string(),
                    JsonValue::Str(r.schema_version.to_version_string()),
                ),
                (
                    "deleted".to_string(),
                    JsonValue::Bool(r.deleted_at_tick.is_some()),
                ),
            ])
        })
        .collect();
    let idx_doc = JsonValue::Object(vec![
        (
            "schema".to_string(),
            JsonValue::Str(DATA_OWNERSHIP_SCHEMA_V1.to_string()),
        ),
        (
            "record_type".to_string(),
            JsonValue::Str(record_type.slug().to_string()),
        ),
        ("entries".to_string(), JsonValue::Array(items)),
    ]);
    let path = format!(
        "/data/spaces/{}/indexes/{}.json",
        space_id.raw(),
        record_type.slug()
    );
    write_live_file(fs, &path, serialize_json(&idx_doc).as_bytes(), tick)
}

pub(crate) fn write_schema_meta<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    space_id: SpaceId,
    schemas: &BTreeMap<(SpaceId, RecordType), SchemaVersion>,
    seq: u64,
    tick: u64,
) -> Result<(), DataOwnershipError> {
    let mut entries = Vec::new();
    for ((sid, rt), ver) in schemas {
        if *sid == space_id {
            entries.push((
                rt.slug().to_string(),
                JsonValue::Str(ver.to_version_string()),
            ));
        }
    }
    let meta = JsonValue::Object(vec![
        (
            "schema".to_string(),
            JsonValue::Str(DATA_OWNERSHIP_SCHEMA_V1.to_string()),
        ),
        (
            "space_id".to_string(),
            JsonValue::Int(space_id.raw() as i64),
        ),
        ("store_sequence".to_string(), JsonValue::Int(seq as i64)),
        ("versions".to_string(), JsonValue::Object(entries)),
    ]);
    let path = format!("/data/spaces/{}/schema_meta.json", space_id.raw());
    write_live_file(fs, &path, serialize_json(&meta).as_bytes(), tick)
}

pub(crate) fn compute_record_digest(rec: &PersonalRecord) -> String {
    let mut copy = rec.clone();
    copy.content_sha256.clear();
    sha256_hex(encode_record_json(&copy).as_bytes())
}

pub(crate) fn encode_payload_only(payload: &RecordPayload) -> JsonValue {
    match payload {
        RecordPayload::Note(n) => JsonValue::Object(vec![
            ("title".to_string(), JsonValue::Str(n.title.clone())),
            ("body".to_string(), JsonValue::Str(n.body.clone())),
            (
                "tags".to_string(),
                JsonValue::Array(n.tags.iter().cloned().map(JsonValue::Str).collect()),
            ),
        ]),
        RecordPayload::CalendarEvent(ev) => {
            let mut fields = vec![
                ("summary".to_string(), JsonValue::Str(ev.summary.clone())),
                (
                    "start_local".to_string(),
                    JsonValue::Str(ev.start_local.clone()),
                ),
                (
                    "end_local".to_string(),
                    JsonValue::Str(ev.end_local.clone()),
                ),
                (
                    "iana_timezone".to_string(),
                    JsonValue::Str(ev.iana_timezone.clone()),
                ),
                (
                    "description".to_string(),
                    JsonValue::Str(ev.description.clone()),
                ),
            ];
            if let Some(loc) = &ev.location {
                fields.push(("location".to_string(), JsonValue::Str(loc.clone())));
            }
            if let Some(rr) = &ev.recurrence {
                let mut r_obj = vec![
                    (
                        "freq".to_string(),
                        JsonValue::Str(rr.freq.as_str().to_string()),
                    ),
                    ("interval".to_string(), JsonValue::Int(rr.interval as i64)),
                    (
                        "by_day".to_string(),
                        JsonValue::Array(rr.by_day.iter().cloned().map(JsonValue::Str).collect()),
                    ),
                ];
                if let Some(c) = rr.count {
                    r_obj.push(("count".to_string(), JsonValue::Int(c as i64)));
                }
                if let Some(u) = &rr.until_utc {
                    r_obj.push(("until_utc".to_string(), JsonValue::Str(u.clone())));
                }
                fields.push(("recurrence".to_string(), JsonValue::Object(r_obj)));
            }
            JsonValue::Object(fields)
        }
    }
}

fn encode_rel(r: &RecordRelationship) -> JsonValue {
    JsonValue::Object(vec![
        ("rel_id".to_string(), JsonValue::Str(r.rel_id.clone())),
        (
            "relation_kind".to_string(),
            JsonValue::Str(r.relation_kind.clone()),
        ),
        (
            "target_space_id".to_string(),
            JsonValue::Int(r.target_space_id.raw() as i64),
        ),
        (
            "target_record_type".to_string(),
            JsonValue::Str(r.target_record_type.slug().to_string()),
        ),
        (
            "target_record_id".to_string(),
            JsonValue::Str(r.target_record_id.clone()),
        ),
    ])
}

pub(crate) fn encode_record_json(rec: &PersonalRecord) -> String {
    let atts = rec
        .attachments
        .iter()
        .map(|a| {
            JsonValue::Object(vec![
                (
                    "attachment_id".to_string(),
                    JsonValue::Str(a.attachment_id.clone()),
                ),
                ("filename".to_string(), JsonValue::Str(a.filename.clone())),
                (
                    "media_type".to_string(),
                    JsonValue::Str(a.media_type.clone()),
                ),
                ("byte_len".to_string(), JsonValue::Int(a.byte_len as i64)),
                (
                    "sha256_hex".to_string(),
                    JsonValue::Str(a.sha256_hex.clone()),
                ),
            ])
        })
        .collect();
    let rels = rec.relationships.iter().map(encode_rel).collect();
    let extras = rec
        .unknown_fields
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let mut obj = vec![
        (
            "store_schema".to_string(),
            JsonValue::Str(DATA_OWNERSHIP_SCHEMA_V1.to_string()),
        ),
        (
            "record_id".to_string(),
            JsonValue::Str(rec.record_id.clone()),
        ),
        (
            "record_type".to_string(),
            JsonValue::Str(rec.record_type.slug().to_string()),
        ),
        (
            "space_id".to_string(),
            JsonValue::Int(rec.space_id.raw() as i64),
        ),
        (
            "schema_version".to_string(),
            JsonValue::Str(rec.schema_version.to_version_string()),
        ),
        ("revision".to_string(), JsonValue::Int(rec.revision as i64)),
        (
            "created_tick".to_string(),
            JsonValue::Int(rec.created_tick as i64),
        ),
        (
            "updated_tick".to_string(),
            JsonValue::Int(rec.updated_tick as i64),
        ),
        ("payload".to_string(), encode_payload_only(&rec.payload)),
        ("attachments".to_string(), JsonValue::Array(atts)),
        ("relationships".to_string(), JsonValue::Array(rels)),
        ("unknown_fields".to_string(), JsonValue::Object(extras)),
        (
            "content_sha256".to_string(),
            JsonValue::Str(rec.content_sha256.clone()),
        ),
    ];
    if let Some(dt) = rec.deleted_at_tick {
        obj.push(("deleted_at_tick".to_string(), JsonValue::Int(dt as i64)));
    }
    serialize_json(&JsonValue::Object(obj))
}

pub(crate) fn decode_record_json(raw: &str) -> Result<PersonalRecord, DataOwnershipError> {
    let val = parse_json(raw).map_err(|_| DataOwnershipError::MalformedEncoding("json"))?;
    let req_str = |obj: &JsonValue, k: &str| -> Result<String, DataOwnershipError> {
        obj.get(k)
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .ok_or(DataOwnershipError::MalformedEncoding("missing_string"))
    };
    let req_u64 = |obj: &JsonValue, k: &str| -> Result<u64, DataOwnershipError> {
        obj.get(k)
            .and_then(JsonValue::as_u64)
            .ok_or(DataOwnershipError::MalformedEncoding("missing_u64"))
    };

    let record_id = req_str(&val, "record_id")?;
    let record_type = RecordType::from_slug(&req_str(&val, "record_type")?)?;
    let space_raw = u32::try_from(req_u64(&val, "space_id")?)
        .map_err(|_| DataOwnershipError::InvalidSpaceId)?;
    let space_id = validate_space_id(SpaceId(space_raw))?;
    let schema_version = SchemaVersion::parse_version_string(&req_str(&val, "schema_version")?)?;
    let revision = req_u64(&val, "revision")?;
    let created_tick = req_u64(&val, "created_tick")?;
    let updated_tick = req_u64(&val, "updated_tick")?;
    let deleted_at_tick = val.get("deleted_at_tick").and_then(JsonValue::as_u64);
    let content_sha256 = req_str(&val, "content_sha256")?;

    let p_obj = val
        .get("payload")
        .ok_or(DataOwnershipError::MalformedEncoding("payload"))?;
    let payload = match record_type {
        RecordType::Note => {
            let tags = p_obj
                .get("tags")
                .and_then(JsonValue::as_array)
                .ok_or(DataOwnershipError::MalformedEncoding("tags"))?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .ok_or(DataOwnershipError::MalformedEncoding("tag"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            RecordPayload::Note(NotePayload {
                title: req_str(p_obj, "title")?,
                body: req_str(p_obj, "body")?,
                tags,
            })
        }
        RecordType::CalendarEvent => {
            let recurrence = if let Some(rr) = p_obj.get("recurrence") {
                let by_day = rr
                    .get("by_day")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                Some(RecurrenceRule {
                    freq: RecurrenceFrequency::parse(&req_str(rr, "freq")?)?,
                    interval: req_u64(rr, "interval")? as u32,
                    count: rr
                        .get("count")
                        .and_then(JsonValue::as_u64)
                        .map(|n| n as u32),
                    until_utc: rr
                        .get("until_utc")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    by_day,
                })
            } else {
                None
            };
            RecordPayload::CalendarEvent(CalendarEventPayload {
                summary: req_str(p_obj, "summary")?,
                start_local: req_str(p_obj, "start_local")?,
                end_local: req_str(p_obj, "end_local")?,
                iana_timezone: req_str(p_obj, "iana_timezone")?,
                recurrence,
                location: p_obj
                    .get("location")
                    .and_then(JsonValue::as_str)
                    .map(ToString::to_string),
                description: req_str(p_obj, "description")?,
            })
        }
        _ => return Err(DataOwnershipError::MalformedEncoding("unsupported_type")),
    };

    let mut attachments = Vec::new();
    if let Some(arr) = val.get("attachments").and_then(JsonValue::as_array) {
        for item in arr {
            attachments.push(AttachmentMeta {
                attachment_id: req_str(item, "attachment_id")?,
                filename: req_str(item, "filename")?,
                media_type: req_str(item, "media_type")?,
                byte_len: req_u64(item, "byte_len")?,
                sha256_hex: req_str(item, "sha256_hex")?,
            });
        }
    }

    let mut relationships = Vec::new();
    if let Some(arr) = val.get("relationships").and_then(JsonValue::as_array) {
        for item in arr {
            let t_sid = u32::try_from(req_u64(item, "target_space_id")?)
                .map_err(|_| DataOwnershipError::InvalidSpaceId)?;
            relationships.push(RecordRelationship {
                rel_id: req_str(item, "rel_id")?,
                relation_kind: req_str(item, "relation_kind")?,
                target_space_id: validate_space_id(SpaceId(t_sid))?,
                target_record_type: RecordType::from_slug(&req_str(item, "target_record_type")?)?,
                target_record_id: req_str(item, "target_record_id")?,
            });
        }
    }

    let mut unknown_fields = BTreeMap::new();
    if let Some(entries) = val.get("unknown_fields").and_then(JsonValue::as_object) {
        for (k, v) in entries {
            unknown_fields.insert(k.clone(), v.clone());
        }
    }

    Ok(PersonalRecord {
        record_id,
        record_type,
        space_id,
        schema_version,
        revision,
        created_tick,
        updated_tick,
        deleted_at_tick,
        payload,
        attachments,
        relationships,
        unknown_fields,
        content_sha256,
    })
}
