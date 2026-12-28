// SPDX-License-Identifier: Apache-2.0
//! Append-only structured `RBus` audit log with binary VMO/persistence codecs and JSON-lines formatting.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::authority::{GrantId, SubjectId};
use crate::codec::{BinaryReader, BinaryWriter};
use crate::error::RBusError;
use crate::json::write_json_str;

const AUDIT_WIRE_MAGIC: [u8; 4] = *b"RBAL";
/// Legacy v1 binary audit wire version (accepted on decode for backward compatibility).
pub const AUDIT_WIRE_VERSION_V1: u16 = 1;
/// Current binary audit wire version (`AuditEntry v2` additive observability).
pub const AUDIT_WIRE_VERSION: u16 = 2;
const AUDIT_ENTRY_MIN_BYTES_V1: usize = 50;
const AUDIT_ENTRY_MIN_BYTES_V2: usize = 83;

/// Default maximum in-memory entries retained by [`AuditLog::new`].
pub const DEFAULT_AUDIT_CAPACITY: usize = 4096;

/// Structured outcome recorded for every audited `RBus` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuditOutcome {
    Allowed = 1,
    Denied = 2,
    Revoked = 3,
    Expired = 4,
    Conflict = 5,
    ConfirmationRequired = 6,
    Error = 7,
}

impl AuditOutcome {
    /// Returns the stable wire tag for this audit outcome.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a wire tag back into an [`AuditOutcome`].
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Allowed),
            2 => Some(Self::Denied),
            3 => Some(Self::Revoked),
            4 => Some(Self::Expired),
            5 => Some(Self::Conflict),
            6 => Some(Self::ConfirmationRequired),
            7 => Some(Self::Error),
            _ => None,
        }
    }

    /// Returns the stable lowercase string identifier for JSON-lines output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Conflict => "conflict",
            Self::ConfirmationRequired => "confirmation_required",
            Self::Error => "error",
        }
    }

    /// Maps an [`RBusError`] to its corresponding [`AuditOutcome`].
    pub const fn from_error(err: RBusError) -> Self {
        match err {
            RBusError::Denied => Self::Denied,
            RBusError::Revoked => Self::Revoked,
            RBusError::Expired => Self::Expired,
            RBusError::Conflict => Self::Conflict,
            RBusError::ConfirmationRequired => Self::ConfirmationRequired,
            _ => Self::Error,
        }
    }
}

/// Additive v2 observability metadata attached to an [`AuditEntry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditMeta {
    pub correlation_id: u64,
    pub delegated_origin: Option<SubjectId>,
    pub resource_class: String,
    pub byte_count: u64,
    pub space_id: u32,
    pub dropped_since_last: u64,
}

/// One append-only audit record emitted by the `RBus` broker or a first-party service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub tick: u64,
    pub subject: SubjectId,
    pub grant_id: Option<GrantId>,
    pub service: String,
    pub action: String,
    pub resource: String,
    pub outcome: AuditOutcome,
    pub detail: String,
    pub correlation_id: u64,
    pub delegated_origin: Option<SubjectId>,
    pub resource_class: String,
    pub byte_count: u64,
    pub space_id: u32,
    pub dropped_since_last: u64,
}

impl AuditEntry {
    /// Constructs an [`AuditEntry`] with default v2 observability metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        seq: u64,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        service: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: AuditOutcome,
        detail: impl Into<String>,
    ) -> Self {
        Self::with_meta(
            seq,
            tick,
            subject,
            grant_id,
            service,
            action,
            resource,
            outcome,
            detail,
            AuditMeta::default(),
        )
    }

    /// Constructs an [`AuditEntry`] with explicit v2 observability metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn with_meta(
        seq: u64,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        service: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: AuditOutcome,
        detail: impl Into<String>,
        meta: AuditMeta,
    ) -> Self {
        Self {
            seq,
            tick,
            subject,
            grant_id,
            service: service.into(),
            action: action.into(),
            resource: resource.into(),
            outcome,
            detail: detail.into(),
            correlation_id: meta.correlation_id,
            delegated_origin: meta.delegated_origin,
            resource_class: meta.resource_class,
            byte_count: meta.byte_count,
            space_id: meta.space_id,
            dropped_since_last: meta.dropped_since_last,
        }
    }

    /// Returns `true` if any additive v2 observability field is non-default.
    pub fn has_v2_fields(&self) -> bool {
        self.correlation_id != 0
            || self.delegated_origin.is_some()
            || !self.resource_class.is_empty()
            || self.byte_count != 0
            || self.space_id != 0
            || self.dropped_since_last != 0
    }

    /// Formats this audit entry as a single compact RFC 8259 JSON object line (no trailing `\n`).
    pub fn to_json_line(&self) -> String {
        let mut out = String::new();
        append_entry_json(&mut out, self);
        out
    }
}

/// Bounded append-only audit log assigning strictly monotonic sequence numbers.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    next_seq: u64,
    max_entries: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLog {
    /// Creates an empty audit log with [`DEFAULT_AUDIT_CAPACITY`] retention.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 1,
            max_entries: DEFAULT_AUDIT_CAPACITY,
        }
    }

    /// Creates an empty audit log retaining at most `max_entries` recent records
    /// (`0` disables eviction and retains all records).
    pub const fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 1,
            max_entries,
        }
    }

    /// Appends a new audit record with default v2 metadata and returns its monotonic sequence number (`>= 1`).
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        service: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: AuditOutcome,
        detail: impl Into<String>,
    ) -> u64 {
        self.record_with_meta(
            tick,
            subject,
            grant_id,
            service,
            action,
            resource,
            outcome,
            detail,
            AuditMeta::default(),
        )
    }

    /// Appends a new audit record with additive v2 observability metadata and returns its monotonic sequence number (`>= 1`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_meta(
        &mut self,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        service: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: AuditOutcome,
        detail: impl Into<String>,
        meta: AuditMeta,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        if self.max_entries > 0 && self.entries.len() >= self.max_entries {
            let drop_count = self.entries.len() - self.max_entries + 1;
            self.entries.drain(..drop_count);
        }

        self.entries.push(AuditEntry::with_meta(
            seq, tick, subject, grant_id, service, action, resource, outcome, detail, meta,
        ));

        seq
    }

    /// Returns up to `max_entries` most recent audit records in chronological order.
    pub fn tail(&self, max_entries: usize) -> &[AuditEntry] {
        let start = self.entries.len().saturating_sub(max_entries);
        &self.entries[start..]
    }

    /// Returns all currently retained audit records in chronological order.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Returns the number of currently retained audit entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no audit entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the most recently assigned sequence number (`0` when empty).
    pub const fn last_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    /// Advances `next_seq` so future records continue strictly after `last_seq`
    /// when resuming a persisted audit chain across broker restarts or rollbacks.
    pub fn resume_after(&mut self, last_seq: u64) {
        let target = last_seq.saturating_add(1);
        if target > self.next_seq {
            self.next_seq = target;
        }
    }

    /// Encodes the last `max_entries` audit records for VMO transport or persistence.
    pub fn encode_tail(&self, max_entries: usize) -> Result<Vec<u8>, RBusError> {
        encode_entries(self.tail(max_entries))
    }

    /// Formats the last `max_entries` audit records as newline-delimited JSON lines.
    pub fn to_jsonl(&self, max_entries: usize) -> String {
        format_entries_jsonl(self.tail(max_entries))
    }
}

/// Encodes a slice of [`AuditEntry`] records into the current v2 binary payload suitable
/// for shared-VMO transport and `/var/audit.log` persistence.
pub fn encode_entries(entries: &[AuditEntry]) -> Result<Vec<u8>, RBusError> {
    let mut w = BinaryWriter::new();
    w.write_raw(&AUDIT_WIRE_MAGIC)?;
    w.write_u16(AUDIT_WIRE_VERSION)?;
    w.write_count(entries.len())?;
    for entry in entries {
        write_entry_v1_fields(&mut w, entry)?;
        w.write_u64(entry.correlation_id)?;
        write_opt_subject(&mut w, entry.delegated_origin)?;
        w.write_str(&entry.resource_class)?;
        w.write_u64(entry.byte_count)?;
        w.write_u32(entry.space_id)?;
        w.write_u64(entry.dropped_since_last)?;
    }
    Ok(w.into_vec())
}

/// Encodes a slice of [`AuditEntry`] records into legacy wire v1 format (v1 fields only).
pub fn encode_entries_v1(entries: &[AuditEntry]) -> Result<Vec<u8>, RBusError> {
    let mut w = BinaryWriter::new();
    w.write_raw(&AUDIT_WIRE_MAGIC)?;
    w.write_u16(AUDIT_WIRE_VERSION_V1)?;
    w.write_count(entries.len())?;
    for entry in entries {
        write_entry_v1_fields(&mut w, entry)?;
    }
    Ok(w.into_vec())
}

/// Decodes a slice of [`AuditEntry`] records from either legacy wire v1 or current wire v2 bytes.
pub fn decode_entries(bytes: &[u8]) -> Result<Vec<AuditEntry>, RBusError> {
    let mut r = BinaryReader::new(bytes)?;
    let magic = r.read_exact(4)?;
    if magic != AUDIT_WIRE_MAGIC {
        return Err(RBusError::ParseError);
    }
    let version = r.read_u16()?;
    let min_bytes = match version {
        AUDIT_WIRE_VERSION_V1 => AUDIT_ENTRY_MIN_BYTES_V1,
        AUDIT_WIRE_VERSION => AUDIT_ENTRY_MIN_BYTES_V2,
        _ => return Err(RBusError::BadVersion),
    };
    let count = r.read_count(min_bytes)?;
    let mut entries = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let mut entry = read_entry_v1_fields(&mut r)?;
        if version == AUDIT_WIRE_VERSION {
            entry.correlation_id = r.read_u64()?;
            entry.delegated_origin = read_opt_subject(&mut r)?;
            entry.resource_class = r.read_str()?;
            entry.byte_count = r.read_u64()?;
            entry.space_id = r.read_u32()?;
            entry.dropped_since_last = r.read_u64()?;
        }
        entries.push(entry);
    }
    r.finish()?;
    Ok(entries)
}

fn write_entry_v1_fields(w: &mut BinaryWriter, entry: &AuditEntry) -> Result<(), RBusError> {
    w.write_u64(entry.seq)?;
    w.write_u64(entry.tick)?;
    w.write_u64(entry.subject.boot_gen)?;
    w.write_u64(entry.subject.pid)?;
    w.write_opt_u64(entry.grant_id.map(GrantId::raw))?;
    w.write_str(&entry.service)?;
    w.write_str(&entry.action)?;
    w.write_str(&entry.resource)?;
    w.write_u8(entry.outcome.code())?;
    w.write_str(&entry.detail)?;
    Ok(())
}

fn read_entry_v1_fields(r: &mut BinaryReader<'_>) -> Result<AuditEntry, RBusError> {
    let seq = r.read_u64()?;
    let tick = r.read_u64()?;
    let boot_gen = r.read_u64()?;
    let pid = r.read_u64()?;
    let grant_id = r.read_opt_u64()?.map(GrantId);
    let service = r.read_str()?;
    let action = r.read_str()?;
    let resource = r.read_str()?;
    let outcome = AuditOutcome::from_code(r.read_u8()?).ok_or(RBusError::ParseError)?;
    let detail = r.read_str()?;
    Ok(AuditEntry::new(
        seq,
        tick,
        SubjectId::new(boot_gen, pid),
        grant_id,
        service,
        action,
        resource,
        outcome,
        detail,
    ))
}

fn write_opt_subject(w: &mut BinaryWriter, subject: Option<SubjectId>) -> Result<(), RBusError> {
    match subject {
        None => w.write_u8(0),
        Some(s) => {
            w.write_u8(1)?;
            w.write_u64(s.boot_gen)?;
            w.write_u64(s.pid)
        }
    }
}

fn read_opt_subject(r: &mut BinaryReader<'_>) -> Result<Option<SubjectId>, RBusError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => {
            let boot_gen = r.read_u64()?;
            let pid = r.read_u64()?;
            Ok(Some(SubjectId::new(boot_gen, pid)))
        }
        _ => Err(RBusError::ParseError),
    }
}

/// Formats a slice of audit entries as newline-delimited JSON (JSONL).
pub fn format_entries_jsonl(entries: &[AuditEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        append_entry_json(&mut out, entry);
        out.push('\n');
    }
    out
}

fn append_entry_json(out: &mut String, entry: &AuditEntry) {
    let _ = write!(
        out,
        "{{\"seq\":{},\"tick\":{},\"subject\":{{\"boot_gen\":{},\"pid\":{}}},\"grant_id\":",
        entry.seq, entry.tick, entry.subject.boot_gen, entry.subject.pid
    );
    match entry.grant_id {
        Some(id) => {
            let _ = write!(out, "{}", id.raw());
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"service\":");
    write_json_str(out, &entry.service);
    out.push_str(",\"action\":");
    write_json_str(out, &entry.action);
    out.push_str(",\"resource\":");
    write_json_str(out, &entry.resource);
    out.push_str(",\"outcome\":");
    write_json_str(out, entry.outcome.as_str());
    out.push_str(",\"detail\":");
    write_json_str(out, &entry.detail);
    if entry.correlation_id != 0 {
        let _ = write!(out, ",\"correlation_id\":{}", entry.correlation_id);
    }
    if let Some(origin) = entry.delegated_origin {
        let _ = write!(
            out,
            ",\"delegated_origin\":{{\"boot_gen\":{},\"pid\":{}}}",
            origin.boot_gen, origin.pid
        );
    }
    if !entry.resource_class.is_empty() {
        out.push_str(",\"resource_class\":");
        write_json_str(out, &entry.resource_class);
    }
    if entry.byte_count != 0 {
        let _ = write!(out, ",\"byte_count\":{}", entry.byte_count);
    }
    if entry.space_id != 0 {
        let _ = write!(out, ",\"space_id\":{}", entry.space_id);
    }
    if entry.dropped_since_last != 0 {
        let _ = write!(out, ",\"dropped_since_last\":{}", entry.dropped_since_last);
    }
    out.push('}');
}
