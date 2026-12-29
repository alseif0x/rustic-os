// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Narrow Linux Guest Semantic Adapter, 5-Domain App Inventory, and
//! Versioned Capability Matrix (`#367` / `#249` WP6, closing `#361`).
//!
//! Architectural invariants:
//! - Explicit narrow guest RPC over approved host object sharing (`ADR-0002`), never silent
//!   downgrade into unrestricted input injection, desktop capture, guest shell, or broader mounts.
//! - Every guest handle is pinned to `(guest_instance_id, session_id, revision)` and fails
//!   closed on guest restart, revocation, or revision drift while keeping unrelated host files
//!   inaccessible.
//! - Protected fields (`/vault`, password inputs, keyrings) and `ADR-0007` hardware-only approval
//!   surfaces (`TRUSTED_PROMPT_*`, `LOGIN_AUTH_*`) are unconditionally excluded.
//! - Honest separation between `HostMockFixture`, `BootedQemuVm`, `PhysicalHardware`, and
//!   `Untested` evidence across all 5 app domains (`Linux`, `Windows`, `macOS`, `Android`, `iOS`).

mod inventory;
mod linux_adapter;
mod matrix;

use alloc::string::String;
use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;

pub use inventory::{
    AppDomainInventoryEntry, AppDomainStage, EvidenceTier, GuestAppDomain, StageSupportStatus,
    recorded_app_domain_inventory,
};
pub use linux_adapter::{
    AdapterOverheadMetrics, ForbiddenFallback, GuestActionKind, GuestActionRequest,
    GuestActionResult, GuestDocHandle, HostAuthContext, LinuxGuestAdapter, ObjectShareBinding,
    UnsupportedActionGuidance,
};
pub use matrix::{
    CapabilityMatrixRow, GuestCapabilityMatrix, NativeVsGuestParityReport,
    build_default_capability_matrix, compare_native_vs_guest_open_read,
};

/// Canonical schema identifier for `#367` guest adapter handles, matrices, and parity reports.
pub const GUEST_ADAPTER_SCHEMA: &str = "rustic-guest-adapter-v1";
/// Maximum normalized compact text bytes returned by a single narrow guest semantic action.
pub const MAX_GUEST_COMPACT_RESULT_BYTES: usize = 4 * 1024;

/// Fail-closed error taxonomy for [`LinuxGuestAdapter`] and guest capability queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuestAdapterError {
    InvalidInput,
    HostAuthorizationDenied,
    HostPathOutOfSharedScope,
    ObjectShareRevokedOrExpired,
    ProtectedSurfaceExcluded,
    HandleNotFound,
    StaleGuestInstance,
    HandleSessionMismatch,
    HandleRevisionStale,
    SilentDowngradeRefused,
    UnsupportedAction,
    CompactResultTooLarge,
}

impl GuestAdapterError {
    /// Stable machine-readable error code free of leaked host/guest paths or secrets.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "guest_invalid_input",
            Self::HostAuthorizationDenied => "guest_host_authorization_denied",
            Self::HostPathOutOfSharedScope => "guest_host_path_out_of_shared_scope",
            Self::ObjectShareRevokedOrExpired => "guest_object_share_revoked_or_expired",
            Self::ProtectedSurfaceExcluded => "guest_protected_surface_excluded",
            Self::HandleNotFound => "guest_handle_not_found",
            Self::StaleGuestInstance => "guest_stale_instance_after_restart",
            Self::HandleSessionMismatch => "guest_handle_session_mismatch",
            Self::HandleRevisionStale => "guest_handle_revision_stale",
            Self::SilentDowngradeRefused => "guest_silent_downgrade_refused",
            Self::UnsupportedAction => "guest_unsupported_action",
            Self::CompactResultTooLarge => "guest_compact_result_too_large",
        }
    }
}

pub(crate) fn guest_sha256_hex(bytes: &[u8]) -> String {
    hex_encode_digest(&sha256(bytes))
}
