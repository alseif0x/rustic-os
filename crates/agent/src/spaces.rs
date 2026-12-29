// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` OS-Enforced `SpaceId` Isolation (`#267`), 7 Editable Space Templates,
//! Fail-Closed Mandatory VPN Enforcement, Explicit Cross-Space Transfer with Preview, and
//! Deterministic Disposable Guest Reboot Cleanup.
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`):
//! - **Stable OS-enforced `SpaceId(u32)`:** Matches `AuditEntry v2`'s `space_id: u32`
//!   (`0` is reserved/unassigned; valid OS spaces use `>= 1`).
//! - **Explicit separation of security vs presentation:** Storage roots, secret handles,
//!   app profiles, recent files, search indexes, agent memory, notifications, clipboard,
//!   grants, and network/VPN policy are OS-enforced boundaries; themes, badges, wallpapers,
//!   and virtual desktops are presentation-only and are NEVER treated as security boundaries.
//! - **Fail-closed mandatory VPN:** When `VpnPolicy::MandatoryFailClosed` is active and the
//!   VPN link is `Disconnected` or `Degraded`, ALL outbound network traffic is rejected with
//!   [`SpaceError::VpnRequiredTrafficBlocked`] with zero unencrypted fallback.
//! - **Honest limitations:** Logical cleanup of disposable `Guest`/`Private` spaces never
//!   claims forensic flash erasure (`forensic_erasure_claimed == false`) or network anonymity
//!   (`network_anonymity_claimed == false`), and explicitly reports preserved append-only
//!   system `AuditEntry v2` security records (`system_audit_records_preserved == true`).

pub mod cleanup;
pub mod isolation;
pub mod registry;
pub mod state;
pub mod templates;
pub mod transfer;

use alloc::string::String;
use core::fmt;

use rustic_rbus::RBusError;

use crate::continuum_privacy::is_hard_excluded_path;
use crate::intent::is_coarse_tier_token;

pub use cleanup::{
    DisposableCleanupEntry, DisposableCleanupReport, HONEST_CLEANUP_LIMITATION_NOTICE,
    PreservedAuditRecord,
};
pub use registry::{NetworkEgressPermit, SpaceRegistry, SpaceSwitchReport};
pub use state::{
    ActiveSpaceWork, AgentMemoryEntry, AppSpaceBinding, DeliveredTransferRecord, SearchDocument,
    SecretHandleRecord, SpaceClipboardItem, SpaceGrant, SpaceLifecycleState, SpaceNotification,
    SpaceRecord, SpaceWorkState,
};
pub use templates::{
    AppearanceProfile, BackgroundTaskPolicy, GpuPriority, IoPriority, ResourceProfile,
    SpaceTemplate, SpaceTemplateConfig, SpaceTemplatePatch, VpnPolicy, VpnState,
};
pub use transfer::{
    CrossSpaceTransfer, NewTransferParams, TransferItemKind, TransferPreview, TransferStatus,
};

/// Canonical versioned schema identifier for OS-enforced Spaces state and broker payloads.
pub const SPACES_SCHEMA: &str = "rustic-spaces-v1";
/// Default persistent primary OS space (`Personal`, `space_id = 1`).
pub const DEFAULT_SPACE_ID: SpaceId = SpaceId(1);
/// Maximum concurrent spaces retained in a [`SpaceRegistry`].
pub const MAX_SPACES: usize = 32;
/// Maximum UTF-8 byte length for a space name or identifier.
pub const MAX_SPACE_NAME_LEN: usize = 64;
/// Maximum UTF-8 byte length for bounded space metadata strings.
pub const MAX_SPACE_TEXT_LEN: usize = 256;
/// Maximum apps bound inside a single space.
pub const MAX_APPS_PER_SPACE: usize = 64;
/// Maximum recent file paths retained per app binding inside a space.
pub const MAX_RECENT_FILES_PER_APP: usize = 64;
/// Maximum secret handles stored per app binding inside a space.
pub const MAX_SECRETS_PER_APP: usize = 64;
/// Maximum search index documents retained per space.
pub const MAX_SEARCH_DOCS_PER_SPACE: usize = 256;
/// Maximum agent memory entries retained per space.
pub const MAX_AGENT_MEMORY_PER_SPACE: usize = 128;
/// Maximum notifications retained per space.
pub const MAX_NOTIFICATIONS_PER_SPACE: usize = 128;
/// Maximum clipboard items retained per space.
pub const MAX_CLIPBOARD_ITEMS_PER_SPACE: usize = 16;
/// Maximum active grants retained per space.
pub const MAX_GRANTS_PER_SPACE: usize = 64;
/// Maximum concurrent work items tracked per space.
pub const MAX_ACTIVE_WORK_PER_SPACE: usize = 64;
/// Maximum pending/retained cross-space transfer records.
pub const MAX_PENDING_TRANSFERS: usize = 64;
/// Maximum payload bytes allowed in a single explicit cross-space transfer (64 KiB).
pub const MAX_TRANSFER_BYTES: usize = 65_536;
/// Default finite transfer expiry window in monotonic ticks (5 minutes at 100 Hz).
pub const DEFAULT_TRANSFER_TTL_TICKS: u64 = 30_000;
/// Maximum finite transfer expiry window in monotonic ticks (50 minutes at 100 Hz).
pub const MAX_TRANSFER_TTL_TICKS: u64 = 300_000;

/// Honest disclaimer constant: logical OS cleanup never claims forensic hardware erasure.
pub const FORENSIC_ERASURE_CLAIMED: bool = false;
/// Honest disclaimer constant: mandatory VPN enforcement never claims network anonymity.
pub const NETWORK_ANONYMITY_CLAIMED: bool = false;
/// Honest disclaimer constant: append-only system `AuditEntry v2` security records survive cleanup.
pub const SYSTEM_AUDIT_RECORDS_PRESERVED: bool = true;

/// Stable OS-enforced space identifier matching `AuditEntry v2`'s `space_id: u32`.
///
/// `0` is reserved as unassigned/no-space; every valid space carries `SpaceId(id)` with `id >= 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceId(pub u32);

impl SpaceId {
    /// Validates and constructs a [`SpaceId`], rejecting `0`.
    pub const fn new(raw: u32) -> Result<Self, SpaceError> {
        if raw == 0 {
            return Err(SpaceError::InvalidSpaceId);
        }
        Ok(Self(raw))
    }

    /// Returns the raw `u32` identifier matching `AuditEntry::space_id`.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns the raw `u32` identifier matching `AuditEntry::space_id`.
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl fmt::Display for SpaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "space:{}", self.0)
    }
}

/// Authenticated execution owner bound to an OS-enforced [`SpaceId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkspaceOwner {
    /// Direct interactive human principal operating inside `space_id`.
    Human { space_id: SpaceId },
    /// Scoped agent session (optionally bound to a mission) operating inside `space_id`.
    Agent {
        space_id: SpaceId,
        session_id: u64,
        mission_id: Option<u64>,
    },
}

impl WorkspaceOwner {
    /// Returns the OS-enforced [`SpaceId`] this owner is bound to.
    pub const fn space_id(self) -> SpaceId {
        match self {
            Self::Human { space_id } | Self::Agent { space_id, .. } => space_id,
        }
    }

    /// Returns `true` when this owner represents a human principal.
    pub const fn is_human(self) -> bool {
        matches!(self, Self::Human { .. })
    }

    /// Returns `true` when this owner represents an agent session.
    pub const fn is_agent(self) -> bool {
        matches!(self, Self::Agent { .. })
    }

    /// Returns the agent session ID if this owner is an agent.
    pub const fn session_id(self) -> Option<u64> {
        match self {
            Self::Agent { session_id, .. } => Some(session_id),
            Self::Human { .. } => None,
        }
    }

    /// Returns the mission ID if this owner is a mission-scoped agent.
    pub const fn mission_id(self) -> Option<u64> {
        match self {
            Self::Agent { mission_id, .. } => mission_id,
            Self::Human { .. } => None,
        }
    }

    /// Stable wire tag for owner kind.
    pub const fn kind_str(self) -> &'static str {
        match self {
            Self::Human { .. } => "human",
            Self::Agent { .. } => "agent",
        }
    }
}

/// Classification distinguishing OS-enforced security boundaries from presentation layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BoundaryLayer {
    OsEnforced,
    VisualPresentationOnly,
}

impl BoundaryLayer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsEnforced => "os_enforced",
            Self::VisualPresentationOnly => "visual_presentation_only",
        }
    }
}

/// Explicit classification of all OS-enforced isolation boundaries vs presentation-only UI layout,
/// accompanied by honest non-overclaim privacy and cleanup flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsBoundaryMatrix {
    pub schema_version: &'static str,
    pub storage_root_enforced: bool,
    pub secret_handles_enforced: bool,
    pub app_profiles_enforced: bool,
    pub recent_files_enforced: bool,
    pub search_index_enforced: bool,
    pub agent_memory_enforced: bool,
    pub notifications_enforced: bool,
    pub clipboard_enforced: bool,
    pub grants_enforced: bool,
    pub network_vpn_policy_enforced: bool,
    pub visual_layout_is_security_boundary: bool,
    pub theme_or_wallpaper_is_security_boundary: bool,
    pub virtual_desktop_is_security_boundary: bool,
    pub forensic_erasure_claimed: bool,
    pub network_anonymity_claimed: bool,
    pub system_audit_records_preserved: bool,
}

impl OsBoundaryMatrix {
    /// Returns the authoritative OS boundary matrix enforced by RusticOS Spaces.
    pub const fn canonical() -> Self {
        Self {
            schema_version: SPACES_SCHEMA,
            storage_root_enforced: true,
            secret_handles_enforced: true,
            app_profiles_enforced: true,
            recent_files_enforced: true,
            search_index_enforced: true,
            agent_memory_enforced: true,
            notifications_enforced: true,
            clipboard_enforced: true,
            grants_enforced: true,
            network_vpn_policy_enforced: true,
            visual_layout_is_security_boundary: false,
            theme_or_wallpaper_is_security_boundary: false,
            virtual_desktop_is_security_boundary: false,
            forensic_erasure_claimed: FORENSIC_ERASURE_CLAIMED,
            network_anonymity_claimed: NETWORK_ANONYMITY_CLAIMED,
            system_audit_records_preserved: SYSTEM_AUDIT_RECORDS_PRESERVED,
        }
    }

    /// Names of every OS-enforced per-space boundary.
    pub const fn os_enforced_boundaries(&self) -> &'static [&'static str] {
        &[
            "storage_root",
            "secret_handles",
            "app_profiles",
            "recent_files",
            "search_index",
            "agent_memory",
            "notifications",
            "clipboard",
            "grants",
            "network_vpn_policy",
        ]
    }

    /// Names of visual layout attributes explicitly excluded from security boundary claims.
    pub const fn visual_presentation_only(&self) -> &'static [&'static str] {
        &[
            "visual_layout",
            "theme_palette",
            "accent_color",
            "wallpaper_id",
            "badge_label",
            "virtual_desktop_arrangement",
        ]
    }

    /// Classifies a named boundary surface as OS-enforced or presentation-only.
    pub fn classify(&self, boundary: &str) -> Option<BoundaryLayer> {
        if self.os_enforced_boundaries().contains(&boundary) {
            Some(BoundaryLayer::OsEnforced)
        } else if self.visual_presentation_only().contains(&boundary) {
            Some(BoundaryLayer::VisualPresentationOnly)
        } else {
            None
        }
    }
}

/// Fail-closed validation, isolation, VPN, transfer, and lifecycle errors for Spaces (`#267`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpaceError {
    InvalidSpaceId,
    InvalidSpaceName,
    InvalidIdentifier,
    InvalidPath,
    ProtectedPathForbidden,
    CoarseTierForbidden,
    SpaceNotFound,
    AppNotOpenInSpace,
    SecretNotFound,
    DuplicateSpaceName,
    SpaceLimitReached,
    CannotDeleteActiveSpace,
    CannotDeleteLastSpace,
    SpaceLocked,
    SpaceSuspended,
    AgentMemoryDisabled,
    CrossSpaceAccessDenied,
    CrossSpaceWriteBlocked,
    CrossSpaceTrafficBlocked,
    VpnRequiredTrafficBlocked,
    VpnProfileRequired,
    TransferNotFound,
    TransferSameSpace,
    TransferNotApproved,
    TransferAlreadyDecided,
    TransferExpired,
    TransferInvalidTtl,
    TransferPayloadTooLarge,
    TransferPreviewRequired,
    TransferDigestMismatch,
    TransferLimitReached,
    HumanApprovalRequired,
    NotDisposableSpace,
    CapacityExceeded,
}

impl SpaceError {
    /// Stable machine-readable error code suitable for audit logs and RBus error details.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidSpaceId => "space_invalid_id",
            Self::InvalidSpaceName => "space_invalid_name",
            Self::InvalidIdentifier => "space_invalid_identifier",
            Self::InvalidPath => "space_invalid_path",
            Self::ProtectedPathForbidden => "space_protected_path_forbidden",
            Self::CoarseTierForbidden => "space_coarse_tier_forbidden",
            Self::SpaceNotFound => "space_not_found",
            Self::AppNotOpenInSpace => "space_app_not_open",
            Self::SecretNotFound => "space_secret_not_found",
            Self::DuplicateSpaceName => "space_duplicate_name",
            Self::SpaceLimitReached => "space_limit_reached",
            Self::CannotDeleteActiveSpace => "space_cannot_delete_active",
            Self::CannotDeleteLastSpace => "space_cannot_delete_last",
            Self::SpaceLocked => "space_locked",
            Self::SpaceSuspended => "space_suspended",
            Self::AgentMemoryDisabled => "space_agent_memory_disabled",
            Self::CrossSpaceAccessDenied => "space_cross_space_access_denied",
            Self::CrossSpaceWriteBlocked => "space_cross_space_write_blocked",
            Self::CrossSpaceTrafficBlocked => "space_cross_space_traffic_blocked",
            Self::VpnRequiredTrafficBlocked => "space_vpn_required_traffic_blocked",
            Self::VpnProfileRequired => "space_vpn_profile_required",
            Self::TransferNotFound => "space_transfer_not_found",
            Self::TransferSameSpace => "space_transfer_same_space",
            Self::TransferNotApproved => "space_transfer_not_approved",
            Self::TransferAlreadyDecided => "space_transfer_already_decided",
            Self::TransferExpired => "space_transfer_expired",
            Self::TransferInvalidTtl => "space_transfer_invalid_ttl",
            Self::TransferPayloadTooLarge => "space_transfer_payload_too_large",
            Self::TransferPreviewRequired => "space_transfer_preview_required",
            Self::TransferDigestMismatch => "space_transfer_digest_mismatch",
            Self::TransferLimitReached => "space_transfer_limit_reached",
            Self::HumanApprovalRequired => "space_human_approval_required",
            Self::NotDisposableSpace => "space_not_disposable",
            Self::CapacityExceeded => "space_capacity_exceeded",
        }
    }

    /// Maps this domain error to the canonical `RBusError` status code.
    pub const fn rbus_error(self) -> RBusError {
        match self {
            Self::SpaceNotFound
            | Self::AppNotOpenInSpace
            | Self::SecretNotFound
            | Self::TransferNotFound => RBusError::NotFound,
            Self::ProtectedPathForbidden
            | Self::SpaceLocked
            | Self::SpaceSuspended
            | Self::AgentMemoryDisabled
            | Self::CrossSpaceAccessDenied
            | Self::CrossSpaceWriteBlocked
            | Self::CrossSpaceTrafficBlocked
            | Self::VpnRequiredTrafficBlocked
            | Self::TransferNotApproved
            | Self::TransferPreviewRequired
            | Self::HumanApprovalRequired => RBusError::Denied,
            Self::TransferExpired => RBusError::Expired,
            Self::DuplicateSpaceName
            | Self::CannotDeleteActiveSpace
            | Self::CannotDeleteLastSpace
            | Self::TransferAlreadyDecided
            | Self::TransferDigestMismatch => RBusError::Conflict,
            Self::SpaceLimitReached | Self::TransferLimitReached | Self::CapacityExceeded => {
                RBusError::Full
            }
            Self::InvalidSpaceId
            | Self::InvalidSpaceName
            | Self::InvalidIdentifier
            | Self::InvalidPath
            | Self::CoarseTierForbidden
            | Self::VpnProfileRequired
            | Self::TransferSameSpace
            | Self::TransferInvalidTtl
            | Self::TransferPayloadTooLarge
            | Self::NotDisposableSpace => RBusError::Invalid,
        }
    }
}

pub(crate) fn validate_space_name(raw: &str) -> Result<String, SpaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SPACE_NAME_LEN {
        return Err(SpaceError::InvalidSpaceName);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(SpaceError::CoarseTierForbidden);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
        || trimmed.contains("..")
    {
        return Err(SpaceError::InvalidSpaceName);
    }
    Ok(String::from(trimmed))
}

pub(crate) fn validate_ident(raw: &str) -> Result<String, SpaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SPACE_NAME_LEN {
        return Err(SpaceError::InvalidIdentifier);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        || trimmed.contains("..")
    {
        return Err(SpaceError::InvalidIdentifier);
    }
    Ok(String::from(trimmed))
}

pub(crate) fn validate_rel_path(raw: &str) -> Result<String, SpaceError> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > MAX_SPACE_TEXT_LEN
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(SpaceError::InvalidPath);
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SpaceError::InvalidPath);
        }
    }
    let normalized = alloc::format!("/{trimmed}");
    if is_hard_excluded_path(&normalized).is_some() {
        return Err(SpaceError::ProtectedPathForbidden);
    }
    Ok(String::from(trimmed))
}

pub(crate) fn validate_host(raw: &str) -> Result<String, SpaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains('*')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return Err(SpaceError::InvalidIdentifier);
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(crate) fn bounded_text(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > MAX_SPACE_TEXT_LEN {
            break;
        }
        out.push(safe);
    }
    out
}
