// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Typed Universal Clipboard (`#269`) with deterministic local
//! table/format transformations, per-space isolation, strict secret & protected-input
//! exclusion, lock/expiry wiping, keyboard-accessible transform preview with target-change
//! revalidation, and explicit single-item cross-device peer transfer.
//!
//! Architectural invariants (`ADR-0002`, `ADR-0006`, `ADR-0007`):
//! - **Content is strictly data (`content_as_data_only == true`):** Copied payloads never
//!   grant authority, execute commands, or self-authorize remote egress/database writes.
//! - **Strict secret & protected-input exclusion:** Items tagged `Sensitivity::Secret` or
//!   `Sensitivity::ProtectedInput`, originating from protected inputs (`password_field`,
//!   `/vault`), or matching secret markers never enter history, audit logs, remote peer
//!   fixtures, or transformation suggestions, and their ephemeral buffers are wiped on
//!   session lock or expiry.
//! - **Zero silent cross-space or bulk-history sync:** Space boundaries block cross-space
//!   paste without explicit approval, and peer transfers move at most one explicitly
//!   approved item subject to live grant verification.

mod picker;
mod sensitivity;
mod store;
mod table;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use picker::{
    ClipboardTransformPicker, CommittedPaste, CrossSpaceApproval, PasteTarget,
    SeparateTransformAuth, TransformDestination, TransformHandlerDesc, TransformHandlerFn,
    TransformOption, TransformPreview,
};
pub use sensitivity::{
    SensitivityAssessment, classify_sensitivity, is_excluded_secret_text, redact_for_audit,
    wipe_bytes_buffer, wipe_string_buffer,
};
pub use store::{
    ClipboardAuditEvent, ClipboardEntry, PeerGrant, PeerTransferOffer, PeerTransferReceipt,
    UniversalClipboard,
};
pub use table::{
    TableData, TableJsonFormat, convert_representation, parse_csv_table, parse_html_table,
    parse_json_table, parse_markdown_table, parse_plaintext_table, render_csv_table,
    render_html_table, render_json_table, render_markdown_table, render_plaintext_table,
};

/// Stable schema identifier for RusticOS Typed Universal Clipboard state and exports.
pub const UNIVERSAL_CLIPBOARD_SCHEMA: &str = "rustic-universal-clipboard-v1";
/// Maximum UTF-8 byte size permitted for a single clipboard item or representation payload.
pub const MAX_CLIPBOARD_ITEM_BYTES: usize = 65_536;
/// Maximum non-secret entries retained in the typed universal clipboard history ring.
pub const MAX_CLIPBOARD_HISTORY_ITEMS: usize = 16;
/// Maximum total rows (including header row) accepted by deterministic table converters.
pub const MAX_TABLE_ROWS: usize = 256;
/// Maximum columns accepted by deterministic table converters.
pub const MAX_TABLE_COLS: usize = 64;
/// Maximum UTF-8 bytes permitted for a [`SpaceId`].
pub const MAX_SPACE_ID_BYTES: usize = 64;
/// Default finite expiry window (in monotonic ticks) for normal clipboard items.
pub const DEFAULT_NORMAL_TTL_TICKS: u64 = 300_000;
/// Short finite expiry window (in monotonic ticks) for ephemeral secret clipboard items.
pub const DEFAULT_SECRET_TTL_TICKS: u64 = 30_000;

/// Validated per-space isolation identifier (`1..=64` ASCII identifier bytes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceId(String);

impl SpaceId {
    /// Creates a validated [`SpaceId`], rejecting empty, oversized, or control/path-traversal values.
    pub fn new(raw: &str) -> Result<Self, ClipboardError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_SPACE_ID_BYTES
            || trimmed.contains("..")
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(ClipboardError::InvalidSpaceId);
        }
        Ok(Self(String::from(trimmed)))
    }

    /// Returns the canonical space identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SpaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Typed representation carried by a [`ClipboardEntry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClipboardRepresentation {
    PlainText,
    Markdown,
    HtmlTable,
    Json,
    TabularCsv,
    ImageRef,
}

impl ClipboardRepresentation {
    /// Returns the canonical wire/UI name of this representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlainText => "plain_text",
            Self::Markdown => "markdown",
            Self::HtmlTable => "html_table",
            Self::Json => "json",
            Self::TabularCsv => "tabular_csv",
            Self::ImageRef => "image_ref",
        }
    }

    /// Returns a concise human-readable label for the keyboard picker UI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::PlainText => "Plain Text",
            Self::Markdown => "Markdown Table",
            Self::HtmlTable => "HTML Table",
            Self::Json => "JSON",
            Self::TabularCsv => "CSV Table",
            Self::ImageRef => "Image Reference",
        }
    }

    /// Returns `true` when this representation supports built-in deterministic table conversion.
    pub const fn is_tabular_convertible(self) -> bool {
        matches!(
            self,
            Self::PlainText | Self::Markdown | Self::HtmlTable | Self::Json | Self::TabularCsv
        )
    }
}

/// A single typed representation payload attached to a [`ClipboardEntry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedRepresentation {
    pub kind: ClipboardRepresentation,
    pub mime: String,
    pub payload: String,
}

impl TypedRepresentation {
    /// Constructs a validated [`TypedRepresentation`] bounded by [`MAX_CLIPBOARD_ITEM_BYTES`].
    pub fn new(kind: ClipboardRepresentation, payload: String) -> Result<Self, ClipboardError> {
        if payload.len() > MAX_CLIPBOARD_ITEM_BYTES {
            return Err(ClipboardError::OversizedInput);
        }
        let mime = match kind {
            ClipboardRepresentation::PlainText => "text/plain; charset=utf-8",
            ClipboardRepresentation::Markdown => "text/markdown; charset=utf-8",
            ClipboardRepresentation::HtmlTable => "text/html; charset=utf-8",
            ClipboardRepresentation::Json => "application/json; charset=utf-8",
            ClipboardRepresentation::TabularCsv => "text/csv; charset=utf-8",
            ClipboardRepresentation::ImageRef => "application/x-rustic-image-ref",
        };
        Ok(Self {
            kind,
            mime: String::from(mime),
            payload,
        })
    }

    /// Overwrites the underlying UTF-8 buffer with zeroes before clearing it.
    pub fn wipe(&mut self) {
        wipe_string_buffer(&mut self.payload);
    }
}

/// Sensitivity classification governing history retention, logging, transforms, and peer sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sensitivity {
    /// Ordinary desktop content eligible for bounded same-space history and local transforms.
    Normal,
    /// Sensitive workspace material; excluded from remote transfer without explicit approval.
    Confidential,
    /// Explicit or detected secret (credentials, tokens, vault paths); strictly ephemeral.
    Secret,
    /// Protected human input (password field, login/unlock prompt); strictly ephemeral.
    ProtectedInput,
}

impl Sensitivity {
    /// Returns `true` when items at this level MUST be excluded from history, logs,
    /// transformation suggestions, and remote peer fixtures.
    pub const fn is_excluded_secret(self) -> bool {
        matches!(self, Self::Secret | Self::ProtectedInput)
    }

    /// Returns the canonical snake_case name for metadata and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Confidential => "confidential",
            Self::Secret => "secret",
            Self::ProtectedInput => "protected_input",
        }
    }
}

/// Fail-closed error codes returned by Universal Clipboard operations and table converters.
///
/// Error displays intentionally omit payload text and secret fragments so error channels
/// never leak excluded clipboard contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClipboardError {
    InvalidSpaceId,
    EmptyInput,
    OversizedInput,
    MalformedInput,
    AmbiguousTable,
    UnsupportedConversion,
    EmptyClipboard,
    EntryExpired,
    SecretExcludedFromTransform,
    SecretExcludedFromPeerTransfer,
    SpaceBoundaryDenied,
    SeparateAuthorizationRequired,
    NoActivePreview,
    TargetChangedRevalidationRequired,
    StaleRemoteGrant,
    BulkHistorySyncForbidden,
    OfferNotFound,
    InvalidHandlerDescriptor,
    DuplicateHandlerId,
}

impl ClipboardError {
    /// Returns a stable machine-readable code containing zero payload contents.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidSpaceId => "clipboard_invalid_space_id",
            Self::EmptyInput => "clipboard_empty_input",
            Self::OversizedInput => "clipboard_oversized_input",
            Self::MalformedInput => "clipboard_malformed_input",
            Self::AmbiguousTable => "clipboard_ambiguous_table",
            Self::UnsupportedConversion => "clipboard_unsupported_conversion",
            Self::EmptyClipboard => "clipboard_empty",
            Self::EntryExpired => "clipboard_entry_expired",
            Self::SecretExcludedFromTransform => "clipboard_secret_excluded_from_transform",
            Self::SecretExcludedFromPeerTransfer => "clipboard_secret_excluded_from_peer_transfer",
            Self::SpaceBoundaryDenied => "clipboard_space_boundary_denied",
            Self::SeparateAuthorizationRequired => "clipboard_separate_authorization_required",
            Self::NoActivePreview => "clipboard_no_active_preview",
            Self::TargetChangedRevalidationRequired => {
                "clipboard_target_changed_revalidation_required"
            }
            Self::StaleRemoteGrant => "clipboard_stale_remote_grant",
            Self::BulkHistorySyncForbidden => "clipboard_bulk_history_sync_forbidden",
            Self::OfferNotFound => "clipboard_offer_not_found",
            Self::InvalidHandlerDescriptor => "clipboard_invalid_handler_descriptor",
            Self::DuplicateHandlerId => "clipboard_duplicate_handler_id",
        }
    }
}

impl fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidSpaceId => "clipboard space identifier is invalid",
            Self::EmptyInput => "clipboard payload or representation list is empty",
            Self::OversizedInput => "clipboard payload or table dimensions exceed bounded limits",
            Self::MalformedInput => "clipboard input syntax is malformed",
            Self::AmbiguousTable => "table structure is ragged, merged, or ambiguous",
            Self::UnsupportedConversion => "requested clipboard conversion is unsupported",
            Self::EmptyClipboard => "clipboard has no active item",
            Self::EntryExpired => "clipboard item has expired",
            Self::SecretExcludedFromTransform => {
                "secret or protected input is excluded from transformation suggestions"
            }
            Self::SecretExcludedFromPeerTransfer => {
                "secret or protected input is excluded from cross-device peer transfer"
            }
            Self::SpaceBoundaryDenied => {
                "cross-space clipboard paste requires explicit cross-space approval"
            }
            Self::SeparateAuthorizationRequired => {
                "remote or database-writing transform requires explicit separate authorization"
            }
            Self::NoActivePreview => "no active transform preview is staged for commit",
            Self::TargetChangedRevalidationRequired => {
                "paste target changed after preview; revalidation is required"
            }
            Self::StaleRemoteGrant => "remote peer transfer grant is revoked, expired, or invalid",
            Self::BulkHistorySyncForbidden => {
                "bulk clipboard history synchronization is forbidden; only single-item transfer is allowed"
            }
            Self::OfferNotFound => "pending peer transfer offer not found",
            Self::InvalidHandlerDescriptor => "transform handler descriptor is invalid",
            Self::DuplicateHandlerId => "transform handler identifier is already registered",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for ClipboardError {}

/// Helper to build a single-representation clipboard vector cleanly.
pub fn single_representation(
    kind: ClipboardRepresentation,
    payload: &str,
) -> Result<Vec<TypedRepresentation>, ClipboardError> {
    if payload.is_empty() {
        return Err(ClipboardError::EmptyInput);
    }
    Ok(alloc::vec![TypedRepresentation::new(
        kind,
        String::from(payload)
    )?])
}
