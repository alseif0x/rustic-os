// SPDX-License-Identifier: Apache-2.0
//! Deterministic text key-value persistence for `/var/agents/missions/<id>.meta`.
//!
//! Zero `serde` dependency; every write goes through `<id>.meta.tmp` followed by an
//! atomic `rename` and directory sync so a crash never leaves a half-written metadata file.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use rustic_vfs::{DirEntry, FileKind, VfsError};

use crate::mission::{
    AGENTS_DIR, MISSIONS_DIR, MissionEgressPolicy, MissionId, MissionRecord, MissionState,
    ReconcileStatus, VAR_DIR, is_valid_sha256_hex, sanitize_mission_comment, sanitize_mission_name,
    validate_mission_scope,
};

/// Magic format tag stored in line 1 of every `/var/agents/missions/<id>.meta` file.
pub const MISSION_FORMAT_VERSION: &str = "rustic-mission-v1";

/// Errors returned while serializing, parsing, saving, or loading mission metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    BadFormat,
    MissingField,
    InvalidField,
    InvalidUtf8,
    Io(VfsError),
}

impl StoreError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadFormat => "mission_meta_bad_format",
            Self::MissingField => "mission_meta_missing_field",
            Self::InvalidField => "mission_meta_invalid_field",
            Self::InvalidUtf8 => "mission_meta_invalid_utf8",
            Self::Io(_) => "mission_meta_io_error",
        }
    }
}

/// Abstract minimal filesystem operations required by the persistent mission store.
pub trait MissionStoreFs {
    fn ensure_dir(&mut self, path: &str) -> Result<(), VfsError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError>;
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError>;
    fn write_file_truncate(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError>;
    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError>;
    fn sync_path(&mut self, path: &str) -> Result<(), VfsError>;
}

/// Result of loading all `/var/agents/missions/*.meta` files from storage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadReport {
    pub records: Vec<MissionRecord>,
    pub parse_errors: Vec<(String, StoreError)>,
}

/// Canonical metadata file path `/var/agents/missions/<id>.meta`.
pub fn meta_path(id: MissionId) -> String {
    format!("{MISSIONS_DIR}/{id}.meta")
}

/// Atomic staging file path `/var/agents/missions/<id>.meta.tmp`.
pub fn tmp_meta_path(id: MissionId) -> String {
    format!("{MISSIONS_DIR}/{id}.meta.tmp")
}

/// Parses canonical `<id>.meta` filenames, ignoring `.meta.tmp` and unrelated files.
pub fn parse_meta_filename(name: &str) -> Option<MissionId> {
    let stem = name.strip_suffix(".meta")?;
    if stem.is_empty() || (stem.len() > 1 && stem.starts_with('0')) {
        return None;
    }
    if !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = stem.parse::<MissionId>().ok()?;
    (id > 0).then_some(id)
}

fn escape_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_value(raw: &str) -> Result<String, StoreError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return Err(StoreError::InvalidField),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Serializes `record` into a deterministic `rustic-mission-v1` key-value text document.
pub fn serialize_mission(record: &MissionRecord) -> String {
    let mut out = String::with_capacity(512);
    let frozen_gen = record.state.frozen_branch_generation().unwrap_or(0);
    let undo_avail = u8::from(record.state.undo_available());
    let _ = writeln!(out, "format={MISSION_FORMAT_VERSION}");
    let _ = writeln!(out, "id={}", record.id);
    let _ = writeln!(out, "branch_id={}", record.branch_id);
    let _ = writeln!(out, "name={}", escape_value(&record.name));
    let _ = writeln!(out, "scope={}", escape_value(&record.scope));
    let _ = writeln!(out, "owner_boot_gen={}", record.owner_boot_gen);
    let _ = writeln!(out, "owner_pid={}", record.owner_pid);
    match record.session_id {
        Some(sid) => {
            let _ = writeln!(out, "session_id={sid}");
        }
        None => {
            let _ = writeln!(out, "session_id=none");
        }
    }
    let _ = writeln!(out, "state={}", record.state.as_str());
    let _ = writeln!(out, "frozen_branch_generation={frozen_gen}");
    let _ = writeln!(out, "undo_available={undo_avail}");
    let _ = writeln!(out, "created_tick={}", record.created_tick);
    let _ = writeln!(out, "updated_tick={}", record.updated_tick);
    match record.expires_tick {
        Some(exp) => {
            let _ = writeln!(out, "expires_tick={exp}");
        }
        None => {
            let _ = writeln!(out, "expires_tick=none");
        }
    }
    let _ = writeln!(out, "max_steps={}", record.max_steps);
    let _ = writeln!(out, "steps_used={}", record.steps_used);
    match record.review_digest.as_deref() {
        Some(digest) => {
            let _ = writeln!(out, "review_digest={digest}");
        }
        None => {
            let _ = writeln!(out, "review_digest=none");
        }
    }
    let _ = writeln!(out, "comment={}", escape_value(&record.comment));
    let _ = writeln!(out, "reconcile_status={}", record.reconcile_status.as_str());
    let _ = writeln!(
        out,
        "reconcile_note={}",
        escape_value(&record.reconcile_note)
    );
    let _ = writeln!(out, "egress_policy={}", record.egress_policy.as_str());
    let _ = writeln!(
        out,
        "egress_host={}",
        escape_value(record.egress_policy.host())
    );
    let _ = writeln!(out, "egress_port={}", record.egress_policy.port());
    out
}

/// Parses a `rustic-mission-v1` key-value text document back into a [`MissionRecord`].
///
/// Ephemeral runtime fields (`grant_ids`, `egress_applied`, `step_log`) are always empty.
pub fn parse_mission(raw: &str) -> Result<MissionRecord, StoreError> {
    let mut format_ok = false;
    let mut id: Option<MissionId> = None;
    let mut branch_id: Option<u64> = None;
    let mut name: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut owner_boot_gen: Option<u64> = None;
    let mut owner_pid: Option<u64> = None;
    let mut session_id: Option<u64> = None;
    let mut state_str: Option<String> = None;
    let mut frozen_gen: u64 = 0;
    let mut undo_available = false;
    let mut created_tick: Option<u64> = None;
    let mut updated_tick: Option<u64> = None;
    let mut expires_tick: Option<u64> = None;
    let mut max_steps: u64 = 16;
    let mut steps_used: u64 = 0;
    let mut review_digest: Option<String> = None;
    let mut comment = String::new();
    let mut reconcile_status = ReconcileStatus::Ok;
    let mut reconcile_note = String::new();
    let mut egress_kind = String::from("deny");
    let mut egress_host = String::new();
    let mut egress_port: u16 = 0;

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key, val) = trimmed.split_once('=').ok_or(StoreError::BadFormat)?;
        match key {
            "format" => {
                if val != MISSION_FORMAT_VERSION {
                    return Err(StoreError::BadFormat);
                }
                format_ok = true;
            }
            "id" => {
                let parsed = val.parse::<u64>().map_err(|_| StoreError::InvalidField)?;
                if parsed == 0 {
                    return Err(StoreError::InvalidField);
                }
                id = Some(parsed);
            }
            "branch_id" => {
                let parsed = val.parse::<u64>().map_err(|_| StoreError::InvalidField)?;
                if parsed == 0 {
                    return Err(StoreError::InvalidField);
                }
                branch_id = Some(parsed);
            }
            "name" => {
                let unesc = unescape_value(val)?;
                name = Some(sanitize_mission_name(&unesc).map_err(|_| StoreError::InvalidField)?);
            }
            "scope" => {
                let unesc = unescape_value(val)?;
                scope = Some(validate_mission_scope(&unesc).map_err(|_| StoreError::InvalidField)?);
            }
            "owner_boot_gen" => {
                owner_boot_gen = Some(val.parse::<u64>().map_err(|_| StoreError::InvalidField)?);
            }
            "owner_pid" => {
                owner_pid = Some(val.parse::<u64>().map_err(|_| StoreError::InvalidField)?);
            }
            "session_id" => {
                session_id = if val == "none" || val.is_empty() {
                    None
                } else {
                    let parsed = val.parse::<u64>().map_err(|_| StoreError::InvalidField)?;
                    if parsed == 0 {
                        return Err(StoreError::InvalidField);
                    }
                    Some(parsed)
                };
            }
            "state" => state_str = Some(String::from(val)),
            "frozen_branch_generation" => {
                frozen_gen = val.parse::<u64>().map_err(|_| StoreError::InvalidField)?;
            }
            "undo_available" => {
                undo_available = match val {
                    "0" | "false" => false,
                    "1" | "true" => true,
                    _ => return Err(StoreError::InvalidField),
                };
            }
            "created_tick" => {
                created_tick = Some(val.parse::<u64>().map_err(|_| StoreError::InvalidField)?);
            }
            "updated_tick" => {
                updated_tick = Some(val.parse::<u64>().map_err(|_| StoreError::InvalidField)?);
            }
            "expires_tick" => {
                expires_tick = if val == "none" || val.is_empty() {
                    None
                } else {
                    Some(val.parse::<u64>().map_err(|_| StoreError::InvalidField)?)
                };
            }
            "max_steps" => {
                max_steps = val.parse::<u64>().map_err(|_| StoreError::InvalidField)?;
                if max_steps == 0 {
                    return Err(StoreError::InvalidField);
                }
            }
            "steps_used" => {
                steps_used = val.parse::<u64>().map_err(|_| StoreError::InvalidField)?;
            }
            "review_digest" => {
                review_digest = if val == "none" || val.is_empty() {
                    None
                } else if is_valid_sha256_hex(val) {
                    Some(String::from(val))
                } else {
                    return Err(StoreError::InvalidField);
                };
            }
            "comment" => {
                comment = sanitize_mission_comment(&unescape_value(val)?);
            }
            "reconcile_status" => {
                reconcile_status = ReconcileStatus::parse(val).ok_or(StoreError::InvalidField)?;
            }
            "reconcile_note" => {
                reconcile_note = sanitize_mission_comment(&unescape_value(val)?);
            }
            "egress_policy" => egress_kind = String::from(val),
            "egress_host" => egress_host = unescape_value(val)?,
            "egress_port" => {
                egress_port = val.parse::<u16>().map_err(|_| StoreError::InvalidField)?;
            }
            _ => {
                // Forward-compatible: ignore unknown optional keys cleanly.
            }
        }
    }

    if !format_ok {
        return Err(StoreError::BadFormat);
    }

    let id = id.ok_or(StoreError::MissingField)?;
    let branch_id = branch_id.ok_or(StoreError::MissingField)?;
    let name = name.ok_or(StoreError::MissingField)?;
    let scope = scope.ok_or(StoreError::MissingField)?;
    let owner_boot_gen = owner_boot_gen.ok_or(StoreError::MissingField)?;
    let owner_pid = owner_pid.ok_or(StoreError::MissingField)?;
    let created_tick = created_tick.ok_or(StoreError::MissingField)?;
    let updated_tick = updated_tick.unwrap_or(created_tick);
    let raw_state = state_str.ok_or(StoreError::MissingField)?;

    let state = match raw_state.as_str() {
        "open" => MissionState::Open,
        "submitted" => {
            let digest = review_digest.clone().ok_or(StoreError::MissingField)?;
            MissionState::Submitted {
                digest,
                frozen_branch_generation: frozen_gen,
            }
        }
        "merged" => MissionState::Merged { undo_available },
        "undone" => MissionState::Undone,
        "suspended" => MissionState::Suspended,
        "discarded" => MissionState::Discarded,
        _ => return Err(StoreError::InvalidField),
    };

    let egress_policy = match egress_kind.as_str() {
        "deny" => MissionEgressPolicy::Deny,
        "allow_host" => {
            if egress_host.is_empty() {
                return Err(StoreError::InvalidField);
            }
            MissionEgressPolicy::AllowHost {
                host: egress_host,
                port: egress_port,
            }
        }
        _ => return Err(StoreError::InvalidField),
    };

    Ok(MissionRecord {
        id,
        branch_id,
        name,
        scope,
        owner_boot_gen,
        owner_pid,
        session_id,
        state,
        created_tick,
        updated_tick,
        expires_tick,
        max_steps,
        steps_used,
        review_digest,
        comment,
        reconcile_status,
        reconcile_note,
        egress_policy,
        grant_ids: Vec::new(),
        egress_applied: false,
        step_log: Vec::new(),
    })
}

/// Atomically persists `record` to `/var/agents/missions/<id>.meta` via `.meta.tmp` + `rename`.
pub fn save_mission(
    fs: &mut impl MissionStoreFs,
    record: &MissionRecord,
) -> Result<(), StoreError> {
    for dir in [VAR_DIR, AGENTS_DIR, MISSIONS_DIR] {
        fs.ensure_dir(dir).map_err(StoreError::Io)?;
    }
    let tmp = tmp_meta_path(record.id);
    let final_path = meta_path(record.id);
    let encoded = serialize_mission(record);
    fs.write_file_truncate(&tmp, encoded.as_bytes())
        .map_err(StoreError::Io)?;
    fs.rename(&tmp, &final_path).map_err(StoreError::Io)?;
    fs.sync_path(MISSIONS_DIR).map_err(StoreError::Io)?;
    Ok(())
}

/// Loads all `/var/agents/missions/*.meta` files sorted by `MissionId`.
///
/// Corrupted `.meta` files are reported in `parse_errors` and NEVER silently deleted.
pub fn load_all_missions(fs: &mut impl MissionStoreFs) -> Result<LoadReport, StoreError> {
    let entries = match fs.readdir(MISSIONS_DIR) {
        Ok(list) => list,
        Err(VfsError::NotFound | VfsError::Unsupported) => return Ok(LoadReport::default()),
        Err(err) => return Err(StoreError::Io(err)),
    };

    let mut report = LoadReport::default();
    let mut meta_files: Vec<(MissionId, String)> = Vec::new();
    for entry in entries {
        if entry.kind != FileKind::File {
            continue;
        }
        if let Some(id) = parse_meta_filename(&entry.name) {
            meta_files.push((id, entry.name));
        }
    }
    meta_files.sort_by_key(|(id, _)| *id);

    for (expected_id, filename) in meta_files {
        let path = format!("{MISSIONS_DIR}/{filename}");
        let raw = match fs.read_file(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                report.parse_errors.push((path, StoreError::Io(err)));
                continue;
            }
        };
        let Ok(text) = core::str::from_utf8(&raw) else {
            report.parse_errors.push((path, StoreError::InvalidUtf8));
            continue;
        };
        match parse_mission(text) {
            Ok(rec) if rec.id == expected_id => report.records.push(rec),
            Ok(_) => report.parse_errors.push((path, StoreError::InvalidField)),
            Err(err) => report.parse_errors.push((path, err)),
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mission::{NewMissionParams, compute_review_digest};
    use alloc::collections::{BTreeMap, BTreeSet};
    use alloc::vec;
    use rustic_rbus::{GrantId, SubjectId};

    #[derive(Default)]
    struct MemStore {
        dirs: BTreeSet<String>,
        files: BTreeMap<String, Vec<u8>>,
        renames: Vec<(String, String)>,
        syncs: usize,
    }

    impl MemStore {
        fn new() -> Self {
            let mut dirs = BTreeSet::new();
            dirs.insert(String::from("/"));
            Self {
                dirs,
                files: BTreeMap::new(),
                renames: Vec::new(),
                syncs: 0,
            }
        }
    }

    impl MissionStoreFs for MemStore {
        fn ensure_dir(&mut self, path: &str) -> Result<(), VfsError> {
            self.dirs.insert(String::from(path));
            Ok(())
        }
        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            if !self.dirs.contains(path) {
                return Err(VfsError::NotFound);
            }
            let prefix = format!("{path}/");
            let mut out = Vec::new();
            for (k, v) in &self.files {
                if let Some(rest) = k.strip_prefix(&prefix)
                    && !rest.contains('/')
                {
                    out.push(DirEntry {
                        name: String::from(rest),
                        ino: 1,
                        kind: FileKind::File,
                        size: v.len() as u64,
                    });
                }
            }
            Ok(out)
        }
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            self.files.get(path).cloned().ok_or(VfsError::NotFound)
        }
        fn write_file_truncate(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError> {
            self.files.insert(String::from(path), data.to_vec());
            Ok(())
        }
        fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
            let data = self.files.remove(old).ok_or(VfsError::NotFound)?;
            self.files.insert(String::from(new), data);
            self.renames.push((String::from(old), String::from(new)));
            Ok(())
        }
        fn sync_path(&mut self, _path: &str) -> Result<(), VfsError> {
            self.syncs += 1;
            Ok(())
        }
    }

    #[test]
    fn serialize_and_parse_round_trip_preserves_fields_and_drops_ephemeral_grants() {
        let mut rec = MissionRecord::open(NewMissionParams {
            id: 4,
            branch_id: 19,
            name: String::from("Patch net\\tls = v1.3"),
            scope: String::from("/work/net"),
            owner: SubjectId::new(1, 55),
            session_id: Some(7),
            created_tick: 100,
            expires_tick: Some(9000),
            max_steps: 24,
            egress_policy: MissionEgressPolicy::AllowHost {
                host: String::from("api.example.test"),
                port: 443,
            },
            egress_applied: true,
            grant_ids: vec![GrantId(10), GrantId(11)],
            comment: String::from("initial note"),
        })
        .unwrap();
        let digest = compute_review_digest(19, "/work/net", 77, &[]);
        rec.submit(digest.clone(), 77, Some("review\\ready = yes"), 150)
            .unwrap();
        rec.reconcile_note = String::from("checked=ok\\1");

        let text = serialize_mission(&rec);
        let parsed = parse_mission(&text).unwrap();

        assert_eq!(parsed.id, 4);
        assert_eq!(parsed.branch_id, 19);
        assert_eq!(parsed.name, rec.name);
        assert_eq!(parsed.scope, "/work/net");
        assert_eq!(parsed.owner(), SubjectId::new(1, 55));
        assert_eq!(parsed.session_id, Some(7));
        assert_eq!(
            parsed.state,
            MissionState::Submitted {
                digest,
                frozen_branch_generation: 77
            }
        );
        assert_eq!(parsed.expires_tick, Some(9000));
        assert_eq!(parsed.max_steps, 24);
        assert_eq!(parsed.comment, "review\\ready = yes");
        assert_eq!(parsed.reconcile_note, "checked=ok\\1");
        assert_eq!(
            parsed.egress_policy,
            MissionEgressPolicy::AllowHost {
                host: String::from("api.example.test"),
                port: 443
            }
        );
        // Grants must NEVER survive persistence!
        assert!(parsed.grant_ids.is_empty());
        assert!(!parsed.egress_applied);
    }

    #[test]
    fn atomic_save_uses_tmp_rename_and_load_surfaces_corrupt_files_without_deleting() {
        let mut store = MemStore::new();
        let rec = MissionRecord::open(NewMissionParams {
            id: 2,
            branch_id: 9,
            name: String::from("Docs"),
            scope: String::from("/work"),
            owner: SubjectId::new(1, 7),
            session_id: None,
            created_tick: 10,
            expires_tick: None,
            max_steps: 16,
            egress_policy: MissionEgressPolicy::Deny,
            egress_applied: false,
            grant_ids: Vec::new(),
            comment: String::new(),
        })
        .unwrap();
        save_mission(&mut store, &rec).unwrap();
        assert_eq!(store.renames, vec![(tmp_meta_path(2), meta_path(2))]);
        assert_eq!(store.syncs, 1);

        // Drop a lingering .tmp file (ignored) and a corrupt 99.meta (surfaced, not deleted).
        store
            .files
            .insert(tmp_meta_path(5), b"partial write".to_vec());
        store
            .files
            .insert(meta_path(99), b"not-a-valid-meta".to_vec());

        let loaded = load_all_missions(&mut store).unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert_eq!(loaded.records[0].id, 2);
        assert_eq!(loaded.parse_errors.len(), 1);
        assert_eq!(loaded.parse_errors[0].0, meta_path(99));
        // Corrupt file must remain untouched on disk for operator inspection.
        assert!(store.files.contains_key(&meta_path(99)));
    }

    #[test]
    fn legacy_meta_without_session_id_parses_backward_compatibly_as_none() {
        let legacy = "\
format=rustic-mission-v1
id=12
branch_id=34
name=Legacy Mission
scope=/work/legacy
owner_boot_gen=1
owner_pid=9
state=open
frozen_branch_generation=0
undo_available=0
created_tick=10
updated_tick=20
expires_tick=none
max_steps=16
steps_used=2
review_digest=none
comment=
reconcile_status=ok
reconcile_note=
egress_policy=deny
egress_host=
egress_port=0
";
        let parsed = parse_mission(legacy).unwrap();
        assert_eq!(parsed.id, 12);
        assert_eq!(parsed.session_id, None);
    }
}
