// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Versioned Frozen `ObjectOffer`, Bidirectional Outbound/Inbound DLP Gate,
//! Anchored Patch Verification/Conflict Safety, and Minimal-Payload Adapters (`#255` + `#250` §2).
//!
//! Architectural invariants:
//! - **Frozen read-only by default (`OfferMode::FrozenReadOnly`):** `LiveReference` and
//!   `RecursiveFolder` fail closed unless explicitly opted in.
//! - **Exact serialized preview:** `preview_object_offer` returns the byte-for-byte payload
//!   that would cross the boundary, bound by SHA-256 and strictly stripped of neighboring
//!   paragraphs, hidden columns, comments, and non-selected metadata.
//! - **Strict local vs remote separation:** A local-agent grant NEVER authorizes transmission
//!   to `OfferDestination::RemoteModel` (`OfferError::RemoteDisclosureDenied`).
//! - **Bidirectional DLP (`DlpGate`):** Outbound scan blocks private/secret/vault/PEM/card/SSN
//!   markers before bytes leave the source app; inbound scan rejects prompt-injection and
//!   authority-escalation payloads (`instructions_cannot_grant_authority`).
//! - **Anchored patch safety:** Re-verifies live scope/grant, offer validity, and exact revision
//!   and anchor text at apply time; concurrent human edits yield explicit conflicts with zero
//!   silent overwrite.

mod adapters;
mod dlp;
mod patch;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rbus::{ActionMask, normalize_workspace_path};

use crate::approval::hex_encode_digest;
use crate::continuum_privacy::{CallerAuthView, is_hard_excluded_path};
use crate::mission::path_within_scope;

pub use adapters::{
    DiagnosticAdapter, DiagnosticInput, DiagnosticItem, EditorDocument, EditorParagraph,
    EditorSelectionAdapter, FolderAdapterConfig, FolderEntry, FolderPreviewAdapter, TableColumn,
    TableDocument, TwoDocComparisonAdapter,
};
pub use dlp::{
    DlpDirection, DlpFinding, DlpFindingKind, DlpGate, DlpScanResult, DlpSeverity,
    instructions_cannot_grant_authority,
};
pub use patch::{
    AnchoredPatch, PatchApplyOutcome, PatchConflict, PatchDecision, PatchHunk, PatchPreview,
    apply_anchored_patch, preview_anchored_patch,
};

/// Canonical schema identifier for versioned `ObjectOffer` envelopes and anchored patches.
pub const OBJECT_OFFER_SCHEMA: &str = "rustic-object-offer-v1";
/// Hard upper bound on serialized frozen offer payload size (64 KiB).
pub const MAX_OFFER_BYTES: usize = 64 * 1024;
/// Default bounded entry limit for [`FolderPreviewAdapter`].
pub const DEFAULT_FOLDER_MAX_ENTRIES: usize = 64;
/// Hard ceiling on entries included by [`FolderPreviewAdapter`].
pub const MAX_FOLDER_ENTRIES_HARD_CAP: usize = 256;
/// Maximum UTF-8 byte length for offer metadata strings (`source_app`, `purpose`, `recipient`).
pub const MAX_OFFER_META_LEN: usize = 160;

/// Representation shape of a scoped [`ObjectOffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OfferRepresentation {
    SelectedText,
    SelectedTable,
    DiagnosticSnapshot,
    DocumentExcerpt,
    FolderListing,
    TwoDocComparison,
}

impl OfferRepresentation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelectedText => "selected_text",
            Self::SelectedTable => "selected_table",
            Self::DiagnosticSnapshot => "diagnostic_snapshot",
            Self::DocumentExcerpt => "document_excerpt",
            Self::FolderListing => "folder_listing",
            Self::TwoDocComparison => "two_doc_comparison",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "selected_text" => Some(Self::SelectedText),
            "selected_table" => Some(Self::SelectedTable),
            "diagnostic_snapshot" => Some(Self::DiagnosticSnapshot),
            "document_excerpt" => Some(Self::DocumentExcerpt),
            "folder_listing" => Some(Self::FolderListing),
            "two_doc_comparison" => Some(Self::TwoDocComparison),
            _ => None,
        }
    }
}

/// Strictly separated destination class for an [`ObjectOffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OfferDestination {
    LocalAgent,
    RemoteModel,
}

impl OfferDestination {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalAgent => "local_agent",
            Self::RemoteModel => "remote_model",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local_agent" | "local" => Some(Self::LocalAgent),
            "remote_model" | "remote" => Some(Self::RemoteModel),
            _ => None,
        }
    }
}

/// Access mode for an [`ObjectOffer`]; defaults to [`OfferMode::FrozenReadOnly`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OfferMode {
    #[default]
    FrozenReadOnly,
    LiveReference,
    RecursiveFolder,
}

impl OfferMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FrozenReadOnly => "frozen_read_only",
            Self::LiveReference => "live_reference",
            Self::RecursiveFolder => "recursive_folder",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "frozen_read_only" | "frozen" => Some(Self::FrozenReadOnly),
            "live_reference" | "live" => Some(Self::LiveReference),
            "recursive_folder" | "recursive" => Some(Self::RecursiveFolder),
            _ => None,
        }
    }
}

/// Fail-closed validation, DLP, and grant errors for `ObjectOffer` and `AnchoredPatch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OfferError {
    InvalidSchemaVersion,
    InvalidMetadata,
    InvalidPath,
    ProtectedPathExcluded,
    InvalidExpiry,
    OfferExpired,
    OfferRevoked,
    InvalidMaxBytes,
    PayloadExceedsMaxBytes,
    PayloadDigestMismatch,
    EmptyAllowedOps,
    LiveReferenceOptInRequired,
    RecursiveFolderOptInRequired,
    RemoteDisclosureDenied,
    LocalAccessDenied,
    ScopeNotAuthorized,
    OutboundDlpBlocked,
    InboundDlpBlocked,
    PatchOfferMismatch,
    PatchPathMismatch,
    PatchWriteNotAllowed,
    EmptyPatchHunks,
    InvalidSelection,
}

impl OfferError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidSchemaVersion => "offer_invalid_schema_version",
            Self::InvalidMetadata => "offer_invalid_metadata",
            Self::InvalidPath => "offer_invalid_path",
            Self::ProtectedPathExcluded => "offer_protected_path_excluded",
            Self::InvalidExpiry => "offer_invalid_expiry",
            Self::OfferExpired => "offer_expired",
            Self::OfferRevoked => "offer_revoked",
            Self::InvalidMaxBytes => "offer_invalid_max_bytes",
            Self::PayloadExceedsMaxBytes => "offer_payload_exceeds_max_bytes",
            Self::PayloadDigestMismatch => "offer_payload_digest_mismatch",
            Self::EmptyAllowedOps => "offer_empty_allowed_ops",
            Self::LiveReferenceOptInRequired => "offer_live_reference_opt_in_required",
            Self::RecursiveFolderOptInRequired => "offer_recursive_folder_opt_in_required",
            Self::RemoteDisclosureDenied => "offer_remote_disclosure_denied",
            Self::LocalAccessDenied => "offer_local_access_denied",
            Self::ScopeNotAuthorized => "offer_scope_not_authorized",
            Self::OutboundDlpBlocked => "offer_outbound_dlp_blocked",
            Self::InboundDlpBlocked => "offer_inbound_dlp_blocked",
            Self::PatchOfferMismatch => "offer_patch_id_mismatch",
            Self::PatchPathMismatch => "offer_patch_path_mismatch",
            Self::PatchWriteNotAllowed => "offer_patch_write_not_allowed",
            Self::EmptyPatchHunks => "offer_empty_patch_hunks",
            Self::InvalidSelection => "offer_invalid_selection",
        }
    }
}

/// Live caller authorization view with strictly separated local vs remote model disclosure grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferGrant {
    pub caller: CallerAuthView,
    pub granted_ops: ActionMask,
    pub local_agent_authorized: bool,
    pub remote_model_authorized: bool,
    pub revoked_scopes: BTreeSet<String>,
}

impl OfferGrant {
    /// Creates a local-only grant that explicitly denies `OfferDestination::RemoteModel`.
    pub fn local_only(
        space_id: impl Into<String>,
        authorized_scopes: Vec<String>,
        granted_ops: ActionMask,
    ) -> Self {
        Self {
            caller: CallerAuthView::scoped(space_id, authorized_scopes),
            granted_ops,
            local_agent_authorized: true,
            remote_model_authorized: false,
            revoked_scopes: BTreeSet::new(),
        }
    }

    /// Creates a grant explicitly permitting remote model transmission for authorized scopes.
    pub fn with_remote_model(mut self, authorized: bool) -> Self {
        self.remote_model_authorized = authorized;
        self
    }

    /// Revokes `scope` immediately so subsequent preview or patch apply fails closed.
    pub fn revoke_scope(&mut self, scope: &str) {
        if let Ok(norm) = normalize_workspace_path(scope) {
            self.revoked_scopes.insert(norm);
        } else {
            self.revoked_scopes.insert(String::from(scope));
        }
    }

    /// Evaluates whether `self` authorizes `required_ops` on `raw_path` right now.
    pub fn authorizes_path(&self, raw_path: &str, required_ops: ActionMask) -> bool {
        let Ok(norm) = normalize_workspace_path(raw_path) else {
            return false;
        };
        if is_hard_excluded_path(&norm).is_some() {
            return false;
        }
        if self
            .revoked_scopes
            .iter()
            .any(|rev| path_within_scope(&norm, rev))
        {
            return false;
        }
        if !self.granted_ops.contains(required_ops) {
            return false;
        }
        if self.caller.is_admin && self.caller.authorized_scopes.is_empty() {
            return true;
        }
        self.caller.authorized_scopes.iter().any(|raw| {
            normalize_workspace_path(raw)
                .ok()
                .is_some_and(|scope| scope != "/" && path_within_scope(&norm, &scope))
        })
    }
}

/// Parameters for constructing a validated versioned [`ObjectOffer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewObjectOfferParams {
    pub offer_id: u64,
    pub source_app: String,
    pub source_path: String,
    pub source_revision: String,
    pub representation: OfferRepresentation,
    pub purpose: String,
    pub recipient: String,
    pub destination: OfferDestination,
    pub created_tick: u64,
    pub expires_tick: u64,
    pub max_bytes: usize,
    pub allowed_ops: ActionMask,
    pub mode: OfferMode,
    pub explicit_live_opt_in: bool,
    pub explicit_recursive_opt_in: bool,
    pub frozen_payload: String,
    pub stripped_omissions: Vec<String>,
}

/// Versioned, bounded, frozen-by-default [`ObjectOffer`] (`rustic-object-offer-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectOffer {
    pub schema_version: String,
    pub offer_id: u64,
    pub source_app: String,
    pub source_path: String,
    pub source_revision: String,
    pub representation: OfferRepresentation,
    pub purpose: String,
    pub recipient: String,
    pub destination: OfferDestination,
    pub created_tick: u64,
    pub expires_tick: u64,
    pub max_bytes: usize,
    pub allowed_ops: ActionMask,
    pub mode: OfferMode,
    pub explicit_live_opt_in: bool,
    pub explicit_recursive_opt_in: bool,
    pub revoked: bool,
    pub frozen_payload: String,
    pub payload_sha256: [u8; 32],
    pub stripped_omissions: Vec<String>,
}

impl ObjectOffer {
    /// Constructs and validates a versioned [`ObjectOffer`], enforcing opt-in flags,
    /// hard-excluded path rejection, finite expiry, byte bounds, and SHA-256 payload binding.
    pub fn new(params: NewObjectOfferParams) -> Result<Self, OfferError> {
        if params.offer_id == 0
            || !valid_meta(&params.source_app)
            || !valid_meta(&params.source_revision)
            || !valid_meta(&params.purpose)
            || !valid_meta(&params.recipient)
        {
            return Err(OfferError::InvalidMetadata);
        }
        let norm_path =
            normalize_workspace_path(&params.source_path).map_err(|_| OfferError::InvalidPath)?;
        if norm_path == "/" {
            return Err(OfferError::InvalidPath);
        }
        if is_hard_excluded_path(&norm_path).is_some() {
            return Err(OfferError::ProtectedPathExcluded);
        }
        if params.expires_tick <= params.created_tick {
            return Err(OfferError::InvalidExpiry);
        }
        if params.max_bytes == 0 || params.max_bytes > MAX_OFFER_BYTES {
            return Err(OfferError::InvalidMaxBytes);
        }
        if params.frozen_payload.len() > params.max_bytes {
            return Err(OfferError::PayloadExceedsMaxBytes);
        }
        if params.allowed_ops.is_empty() {
            return Err(OfferError::EmptyAllowedOps);
        }
        if params.mode == OfferMode::LiveReference && !params.explicit_live_opt_in {
            return Err(OfferError::LiveReferenceOptInRequired);
        }
        if params.mode == OfferMode::RecursiveFolder && !params.explicit_recursive_opt_in {
            return Err(OfferError::RecursiveFolderOptInRequired);
        }

        let payload_sha256 = sha256(params.frozen_payload.as_bytes());
        Ok(Self {
            schema_version: String::from(OBJECT_OFFER_SCHEMA),
            offer_id: params.offer_id,
            source_app: params.source_app,
            source_path: norm_path,
            source_revision: params.source_revision,
            representation: params.representation,
            purpose: params.purpose,
            recipient: params.recipient,
            destination: params.destination,
            created_tick: params.created_tick,
            expires_tick: params.expires_tick,
            max_bytes: params.max_bytes,
            allowed_ops: params.allowed_ops,
            mode: params.mode,
            explicit_live_opt_in: params.explicit_live_opt_in,
            explicit_recursive_opt_in: params.explicit_recursive_opt_in,
            revoked: false,
            frozen_payload: params.frozen_payload,
            payload_sha256,
            stripped_omissions: params.stripped_omissions,
        })
    }

    /// Immediately revokes this offer so any further preview or patch apply fails closed.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Validates offer invariants, integrity digest, revocation, expiry, and live grant.
    pub(crate) fn verify_active_for_grant(
        &self,
        grant: &OfferGrant,
        required_ops: ActionMask,
        now_tick: u64,
    ) -> Result<(), OfferError> {
        if self.schema_version != OBJECT_OFFER_SCHEMA {
            return Err(OfferError::InvalidSchemaVersion);
        }
        if self.revoked {
            return Err(OfferError::OfferRevoked);
        }
        if now_tick >= self.expires_tick {
            return Err(OfferError::OfferExpired);
        }
        if is_hard_excluded_path(&self.source_path).is_some() {
            return Err(OfferError::ProtectedPathExcluded);
        }
        if self.frozen_payload.len() > self.max_bytes {
            return Err(OfferError::PayloadExceedsMaxBytes);
        }
        if sha256(self.frozen_payload.as_bytes()) != self.payload_sha256 {
            return Err(OfferError::PayloadDigestMismatch);
        }
        if self.mode == OfferMode::LiveReference && !self.explicit_live_opt_in {
            return Err(OfferError::LiveReferenceOptInRequired);
        }
        if self.mode == OfferMode::RecursiveFolder && !self.explicit_recursive_opt_in {
            return Err(OfferError::RecursiveFolderOptInRequired);
        }
        match self.destination {
            OfferDestination::LocalAgent => {
                if !grant.local_agent_authorized {
                    return Err(OfferError::LocalAccessDenied);
                }
            }
            OfferDestination::RemoteModel => {
                if !grant.remote_model_authorized {
                    return Err(OfferError::RemoteDisclosureDenied);
                }
            }
        }
        if !grant.authorizes_path(&self.source_path, required_ops) {
            return Err(OfferError::ScopeNotAuthorized);
        }
        Ok(())
    }
}

/// Exact serialized payload preview returned to the human/UI before any bytes leave the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferPayloadPreview {
    pub schema_version: String,
    pub offer_id: u64,
    pub source_app: String,
    pub source_path: String,
    pub source_revision: String,
    pub representation: OfferRepresentation,
    pub destination: OfferDestination,
    pub mode: OfferMode,
    pub exact_payload: String,
    pub payload_bytes: usize,
    pub payload_sha256_hex: String,
    pub stripped_omissions: Vec<String>,
    pub dlp_scan: DlpScanResult,
    pub can_transmit: bool,
}

/// Produces the exact serialized payload preview and executes the outbound [`DlpGate`] scan.
///
/// Enforces local-vs-remote destination separation fail-closed (`RemoteDisclosureDenied` when
/// only local access is granted) and reports all outbound DLP findings before transmission.
pub fn preview_object_offer(
    offer: &ObjectOffer,
    dlp_gate: &DlpGate,
    grant: &OfferGrant,
    now_tick: u64,
) -> Result<OfferPayloadPreview, OfferError> {
    offer.verify_active_for_grant(grant, ActionMask::READ, now_tick)?;

    let dlp_scan = dlp_gate.scan_outbound(
        &offer.source_path,
        &offer.frozen_payload,
        offer.destination,
        grant.remote_model_authorized,
    );
    let can_transmit = dlp_scan.allowed && !dlp_scan.blocked;

    Ok(OfferPayloadPreview {
        schema_version: offer.schema_version.clone(),
        offer_id: offer.offer_id,
        source_app: offer.source_app.clone(),
        source_path: offer.source_path.clone(),
        source_revision: offer.source_revision.clone(),
        representation: offer.representation,
        destination: offer.destination,
        mode: offer.mode,
        exact_payload: offer.frozen_payload.clone(),
        payload_bytes: offer.frozen_payload.len(),
        payload_sha256_hex: hex_encode_digest(&offer.payload_sha256),
        stripped_omissions: offer.stripped_omissions.clone(),
        dlp_scan,
        can_transmit,
    })
}

fn valid_meta(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_OFFER_META_LEN
        && !trimmed.chars().any(char::is_control)
}
