// SPDX-License-Identifier: Apache-2.0
//! Versioned state schemas, bounded state export validation, and checksummed handover
//! journal records (`#340`).
//!
//! Preserves `ADR-0002` (forbids smuggling credentials/grants inside exported service state)
//! and `ADR-0005` (no RPC/context logs persisted in `RusticFs` sectors).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_agent::contains_forbidden_secret_or_grant;
use rustic_crypto::sha256;

use super::{HandoverPhase, LIVE_EVOLUTION_SCHEMA_VERSION, LiveEvolutionError};

/// Default upper bound for bounded service state exports (256 KiB).
pub const DEFAULT_MAX_STATE_EXPORT_BYTES: usize = 256 * 1024;

/// Versioned state schema (`major.minor`) exported during planned stateful handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateSchemaVersion {
    pub major: u16,
    pub minor: u16,
}

impl StateSchemaVersion {
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
}

/// Inclusive minor-version compatibility range accepted by a candidate service release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaCompatibilityRange {
    pub major: u16,
    pub min_minor: u16,
    pub max_minor: u16,
}

impl SchemaCompatibilityRange {
    pub const fn new(major: u16, min_minor: u16, max_minor: u16) -> Self {
        Self {
            major,
            min_minor,
            max_minor,
        }
    }

    /// Evaluates whether an incumbent state schema `exported` can be imported cleanly.
    ///
    /// Major version mismatches ALWAYS return [`SchemaCheckResult::IncompatibleMajor`] so the
    /// coordinator falls back to [`HandoverPhase::MaintenanceWindowFallback`] while keeping
    /// user apps open.
    pub const fn check(self, exported: StateSchemaVersion) -> SchemaCheckResult {
        if exported.major != self.major {
            return SchemaCheckResult::IncompatibleMajor {
                incumbent: exported,
                candidate_major: self.major,
            };
        }
        if exported.minor < self.min_minor || exported.minor > self.max_minor {
            return SchemaCheckResult::IncompatibleMinor {
                incumbent: exported,
                candidate_range: self,
            };
        }
        SchemaCheckResult::Compatible
    }
}

/// Result of verifying incumbent state schema compatibility against a candidate release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaCheckResult {
    Compatible,
    IncompatibleMajor {
        incumbent: StateSchemaVersion,
        candidate_major: u16,
    },
    IncompatibleMinor {
        incumbent: StateSchemaVersion,
        candidate_range: SchemaCompatibilityRange,
    },
}

/// Bounded, checksummed state export passed from incumbent to candidate during handover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedStateExport {
    pub schema_version: StateSchemaVersion,
    pub service_name: String,
    pub source_instance_id: u64,
    pub stateful: bool,
    pub max_export_bytes: usize,
    pub payload: Vec<u8>,
    pub payload_sha256: [u8; 32],
    pub owned_resource_ids: Vec<u64>,
    pub owned_surface_ids: Vec<u64>,
}

impl BoundedStateExport {
    /// Builds a validated bounded state export, rejecting oversized dumps and embedded secrets
    /// or authority tokens fail-closed (`ADR-0002`).
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        schema_version: StateSchemaVersion,
        service_name: &str,
        source_instance_id: u64,
        stateful: bool,
        max_export_bytes: usize,
        payload: Vec<u8>,
        owned_resource_ids: Vec<u64>,
        owned_surface_ids: Vec<u64>,
    ) -> Result<Self, LiveEvolutionError> {
        if max_export_bytes == 0 || payload.len() > max_export_bytes {
            return Err(LiveEvolutionError::ExportExceedsBudget {
                bytes: payload.len(),
                max_bytes: max_export_bytes,
            });
        }
        if !stateful && !payload.is_empty() {
            return Err(LiveEvolutionError::InvalidServiceSpec {
                reason: String::from("stateless service export must have empty payload"),
            });
        }
        if let Ok(text) = core::str::from_utf8(&payload)
            && contains_forbidden_secret_or_grant(text)
        {
            return Err(LiveEvolutionError::ForbiddenAuthorityInStateExport);
        }
        let payload_sha256 = sha256(&payload);
        Ok(Self {
            schema_version,
            service_name: service_name.to_string(),
            source_instance_id,
            stateful,
            max_export_bytes,
            payload,
            payload_sha256,
            owned_resource_ids,
            owned_surface_ids,
        })
    }

    /// Re-verifies payload size budget, SHA-256 integrity, and absence of copied authority tokens.
    pub fn validate(&self, max_allowed_bytes: usize) -> Result<(), LiveEvolutionError> {
        if self.payload.len() > self.max_export_bytes || self.payload.len() > max_allowed_bytes {
            return Err(LiveEvolutionError::ExportExceedsBudget {
                bytes: self.payload.len(),
                max_bytes: self.max_export_bytes.min(max_allowed_bytes),
            });
        }
        if sha256(&self.payload) != self.payload_sha256 {
            return Err(LiveEvolutionError::StateDigestMismatch);
        }
        if let Ok(text) = core::str::from_utf8(&self.payload)
            && contains_forbidden_secret_or_grant(text)
        {
            return Err(LiveEvolutionError::ForbiddenAuthorityInStateExport);
        }
        Ok(())
    }
}

/// Checksummed metadata-only handover journal record for power-loss reconciliation.
///
/// Contains strictly minimal handover authority metadata (zero RPC/context logs per `ADR-0005`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverJournalRecord {
    pub schema_version: String,
    pub handover_id: u64,
    pub service_name: String,
    pub phase_at_interrupt: HandoverPhase,
    pub incumbent_instance_id: u64,
    pub candidate_instance_id: u64,
    pub incumbent_handle_gen: u64,
    pub candidate_handle_gen: u64,
    pub commit_marker_written: bool,
    pub committed_operation_ids: Vec<String>,
    pub record_sha256: [u8; 32],
}

impl HandoverJournalRecord {
    /// Creates a new checksummed journal record.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        handover_id: u64,
        service_name: &str,
        phase_at_interrupt: HandoverPhase,
        incumbent_instance_id: u64,
        candidate_instance_id: u64,
        incumbent_handle_gen: u64,
        candidate_handle_gen: u64,
        commit_marker_written: bool,
        mut committed_operation_ids: Vec<String>,
    ) -> Self {
        committed_operation_ids.sort();
        committed_operation_ids.dedup();
        let mut record = Self {
            schema_version: LIVE_EVOLUTION_SCHEMA_VERSION.to_string(),
            handover_id,
            service_name: service_name.to_string(),
            phase_at_interrupt,
            incumbent_instance_id,
            candidate_instance_id,
            incumbent_handle_gen,
            candidate_handle_gen,
            commit_marker_written,
            committed_operation_ids,
            record_sha256: [0u8; 32],
        };
        record.record_sha256 = record.compute_digest();
        record
    }

    /// Computes a deterministic SHA-256 digest over all handover journal fields.
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.schema_version.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&self.handover_id.to_le_bytes());
        buf.extend_from_slice(self.service_name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.phase_at_interrupt.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&self.incumbent_instance_id.to_le_bytes());
        buf.extend_from_slice(&self.candidate_instance_id.to_le_bytes());
        buf.extend_from_slice(&self.incumbent_handle_gen.to_le_bytes());
        buf.extend_from_slice(&self.candidate_handle_gen.to_le_bytes());
        buf.push(u8::from(self.commit_marker_written));
        for op_id in &self.committed_operation_ids {
            buf.extend_from_slice(&(op_id.len() as u32).to_le_bytes());
            buf.extend_from_slice(op_id.as_bytes());
        }
        sha256(&buf)
    }

    /// Verifies record schema version and SHA-256 checksum fail-closed.
    pub fn verify_integrity(&self) -> Result<(), LiveEvolutionError> {
        if self.schema_version != LIVE_EVOLUTION_SCHEMA_VERSION
            || self.service_name.trim().is_empty()
            || self.incumbent_instance_id == 0
            || self.candidate_instance_id == 0
            || self.incumbent_instance_id == self.candidate_instance_id
        {
            return Err(LiveEvolutionError::JournalIntegrityFailed);
        }
        if self.compute_digest() != self.record_sha256 {
            return Err(LiveEvolutionError::JournalIntegrityFailed);
        }
        Ok(())
    }
}
