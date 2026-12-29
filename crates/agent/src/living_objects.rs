// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Authenticated MIME/Content-Typed Living Objects, Keyboard Action Picker,
//! Collision-Safe Handler Registry, and Deterministic Offline Invoice Fixture Engine (`#263`).
//!
//! Architectural invariants:
//! - **Zero content bytes sent during discovery:** Action discovery inspects only bounded
//!   metadata tags (`ObjectMetaTag`) and records `content_bytes_sent_during_discovery == 0`.
//! - **Bounded sniffing (`MAX_SNIFF_BYTES = 4096`):** Content-type detection never trusts
//!   file extensions alone and explicitly reports misleading extensions (`extension_mismatch`).
//! - **Strict local vs remote separation:** `ExecutionLocation::LocalDeterministic` and
//!   `ExecutionLocation::RemoteModelEnrichment` are structurally distinct; remote enrichment
//!   requires explicit remote authorization and is never silently substituted for local tools.
//! - **Mandatory confirmation for accounting/reminder writes:** `EffectClass::AccountingWrite`
//!   handlers cannot register with `confirmation_required == false`.
//! - **Live `ADR-0002` re-authorization at dispatch:** Post-preview grant revocation rejects
//!   dispatch cleanly without modifying original documents.

mod detect;
mod invoice;
mod picker;
mod registry;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, normalize_workspace_path};

use crate::continuum_privacy::{CallerAuthView, is_hard_excluded_path};
use crate::mission::path_within_scope;

pub use detect::{ContentDetection, ContentType, detect_content_type};
pub use invoice::{
    DuplicateInvoiceMatch, FieldCitation, InvoiceComparison, InvoiceDocument, InvoiceLineDiff,
    InvoiceLineItem, ScopedObject, TrackedFolderStore, UncertaintyMarker, compare_invoices,
    detect_duplicate_invoices, extract_invoice,
};
pub use picker::{
    ActionPickerEntry, ActionPickerView, CollisionWarning, DisabledReason, LivingActionOutcome,
    LivingActionPreview, PickerLatencyReport, discover_object_actions, dispatch_living_action,
    measure_picker_latency, preview_living_action,
};
pub use registry::{
    CacheInvalidationReport, CollisionResolution, LivingObjectRegistry, ObjectHandlerDesc,
    PreferredHandlerPolicy,
};

/// Canonical schema identifier for Living Objects catalogs, picker views, and dispatch previews.
pub const LIVING_OBJECTS_SCHEMA: &str = "rustic-living-objects-v1";
/// Hard upper bound on bytes inspected by [`detect_content_type`].
pub const MAX_SNIFF_BYTES: usize = 4096;
/// Minimum handler schema version accepted by this runtime.
pub const LIVING_OBJECTS_MIN_SCHEMA_VERSION: u32 = 1;
/// Maximum handler schema version accepted by this runtime.
pub const LIVING_OBJECTS_MAX_SCHEMA_VERSION: u32 = 1;
/// Maximum number of handlers allowed in a single [`LivingObjectRegistry`].
pub const MAX_REGISTERED_HANDLERS: usize = 512;
/// Maximum number of selected objects evaluated in one discovery or dispatch call.
pub const MAX_SELECTION_OBJECTS: usize = 64;
/// Maximum UTF-8 bytes allowed in handler metadata identifiers/labels.
pub const MAX_HANDLER_TEXT_LEN: usize = 160;

/// Side-effect classification declared by an authenticated living-object handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectClass {
    /// Pure local read/inspection with zero mutations and zero network egress.
    ReadOnly,
    /// Writes to scoped local workspace files.
    LocalWrite,
    /// Mutates accounting/ledger entries or creates payment reminders (confirmation mandatory).
    AccountingWrite,
    /// Sends explicitly approved data to a remote model enrichment backend.
    RemoteEnrichment,
}

impl EffectClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::LocalWrite => "local_write",
            Self::AccountingWrite => "accounting_write",
            Self::RemoteEnrichment => "remote_enrichment",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read_only" => Some(Self::ReadOnly),
            "local_write" => Some(Self::LocalWrite),
            "accounting_write" => Some(Self::AccountingWrite),
            "remote_enrichment" => Some(Self::RemoteEnrichment),
            _ => None,
        }
    }

    /// Returns `true` when policy mandates explicit human confirmation before dispatch.
    pub const fn requires_mandatory_confirmation(self) -> bool {
        matches!(self, Self::AccountingWrite)
    }
}

/// Strict separation between offline local deterministic handlers and remote model enrichment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExecutionLocation {
    /// Executes deterministically on-device with zero network or remote model calls.
    LocalDeterministic,
    /// Sends scoped input to a remote model enrichment service (requires separate remote grant).
    RemoteModelEnrichment,
}

impl ExecutionLocation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalDeterministic => "local_deterministic",
            Self::RemoteModelEnrichment => "remote_model_enrichment",
        }
    }

    pub const fn badge(self) -> &'static str {
        match self {
            Self::LocalDeterministic => "[LOCAL]",
            Self::RemoteModelEnrichment => "[REMOTE MODEL]",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local_deterministic" | "local" => Some(Self::LocalDeterministic),
            "remote_model_enrichment" | "remote" => Some(Self::RemoteModelEnrichment),
            _ => None,
        }
    }
}

/// Metadata-only object descriptor passed to action discovery.
///
/// Structurally carries ZERO raw file payload bytes so discovery enforces
/// `content_bytes_sent_during_discovery == 0` by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMetaTag {
    pub object_id: String,
    pub path: String,
    pub filename: String,
    pub content_type: ContentType,
    pub byte_len: usize,
    pub revision_id: String,
    pub extension_mismatch: bool,
    pub malformed: bool,
}

impl ObjectMetaTag {
    /// Builds a metadata-only tag from a bounded [`ContentDetection`] result.
    pub fn from_detection(
        object_id: impl Into<String>,
        path: impl Into<String>,
        filename: impl Into<String>,
        byte_len: usize,
        revision_id: impl Into<String>,
        detection: &ContentDetection,
    ) -> Self {
        Self {
            object_id: object_id.into(),
            path: path.into(),
            filename: filename.into(),
            content_type: detection.detected,
            byte_len,
            revision_id: revision_id.into(),
            extension_mismatch: detection.extension_mismatch,
            malformed: detection.malformed,
        }
    }
}

/// Live `ADR-0002` caller grant view evaluated at discovery, preview, and dispatch time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LivingActionGrant {
    pub caller: CallerAuthView,
    pub granted_actions: ActionMask,
    pub remote_enrichment_authorized: bool,
    pub revoked_scopes: BTreeSet<String>,
}

impl LivingActionGrant {
    /// Constructs a local-only scoped grant with `remote_enrichment_authorized = false`.
    pub fn local_scoped(
        space_id: impl Into<String>,
        authorized_scopes: Vec<String>,
        granted_actions: ActionMask,
    ) -> Self {
        Self {
            caller: CallerAuthView::scoped(space_id, authorized_scopes),
            granted_actions,
            remote_enrichment_authorized: false,
            revoked_scopes: BTreeSet::new(),
        }
    }

    /// Marks `scope` as revoked so any subsequent discovery, preview, or dispatch fails closed.
    pub fn revoke_scope(&mut self, scope: &str) {
        if let Ok(norm) = normalize_workspace_path(scope) {
            self.revoked_scopes.insert(norm);
        } else {
            self.revoked_scopes.insert(String::from(scope));
        }
    }

    /// Returns `true` when `self` currently authorizes `raw_path` and `required` actions.
    pub fn authorizes_object(&self, raw_path: &str, required: ActionMask) -> bool {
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
        if !self.granted_actions.contains(required) {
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

    /// Returns `true` when `self` authorizes an auxiliary handler scope (`service:` or workspace).
    pub fn authorizes_extra_scope(&self, scope: &str) -> bool {
        if self.caller.is_admin {
            return true;
        }
        if scope.starts_with("service:") {
            return self.caller.authorized_scopes.iter().any(|s| s == scope)
                && !self.revoked_scopes.contains(scope);
        }
        self.authorizes_object(scope, ActionMask::READ)
    }
}

/// Fail-closed errors returned by Living Objects registration, parsing, preview, and dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LivingObjectError {
    InvalidHandlerDescriptor,
    DuplicateHandlerId,
    RegistryFull,
    ConfirmationMandatoryForAccountingWrite,
    ExecutionLocationMismatch,
    ForbiddenScopeOrCoarseTier,
    HandlerNotFound,
    IncompatibleSchemaVersion,
    EmptySelection,
    SelectionCountMismatch,
    UnsupportedContentType,
    OversizedInput,
    ExtensionMismatchRejected,
    MalformedInput,
    ProtectedPathExcluded,
    MissingGrant,
    RemoteEnrichmentDenied,
    GrantRevokedAfterPreview,
    ConfirmationRequired,
    StaleCatalogGeneration,
    SelectionMismatchAfterPreview,
    RevisionChangedAfterPreview,
    InvalidInvoiceFixture,
    ObjectNotInScope,
}

impl LivingObjectError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidHandlerDescriptor => "living_obj_invalid_handler",
            Self::DuplicateHandlerId => "living_obj_duplicate_handler",
            Self::RegistryFull => "living_obj_registry_full",
            Self::ConfirmationMandatoryForAccountingWrite => {
                "living_obj_confirmation_mandatory_for_accounting"
            }
            Self::ExecutionLocationMismatch => "living_obj_execution_location_mismatch",
            Self::ForbiddenScopeOrCoarseTier => "living_obj_forbidden_scope_or_tier",
            Self::HandlerNotFound => "living_obj_handler_not_found",
            Self::IncompatibleSchemaVersion => "living_obj_incompatible_schema_version",
            Self::EmptySelection => "living_obj_empty_selection",
            Self::SelectionCountMismatch => "living_obj_selection_count_mismatch",
            Self::UnsupportedContentType => "living_obj_unsupported_content_type",
            Self::OversizedInput => "living_obj_oversized_input",
            Self::ExtensionMismatchRejected => "living_obj_extension_mismatch",
            Self::MalformedInput => "living_obj_malformed_input",
            Self::ProtectedPathExcluded => "living_obj_protected_path_excluded",
            Self::MissingGrant => "living_obj_missing_grant",
            Self::RemoteEnrichmentDenied => "living_obj_remote_enrichment_denied",
            Self::GrantRevokedAfterPreview => "living_obj_grant_revoked_after_preview",
            Self::ConfirmationRequired => "living_obj_confirmation_required",
            Self::StaleCatalogGeneration => "living_obj_stale_catalog_generation",
            Self::SelectionMismatchAfterPreview => "living_obj_selection_mismatch",
            Self::RevisionChangedAfterPreview => "living_obj_revision_changed",
            Self::InvalidInvoiceFixture => "living_obj_invalid_invoice_fixture",
            Self::ObjectNotInScope => "living_obj_object_not_in_scope",
        }
    }
}
