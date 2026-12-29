// SPDX-License-Identifier: Apache-2.0
//! Zero-`unsafe` `#[repr(C)]` C ABI descriptor structs and error/state enums matching
//! `include/rustic_personal_api.h`.

/// Fixed buffer byte capacity for C ABI job phase labels.
pub const MAX_PROGRESS_PHASE_BYTES: usize = 32;
/// Fixed buffer byte capacity for C ABI job progress messages.
pub const MAX_PROGRESS_MESSAGE_BYTES: usize = 128;

/// `RusticPersonalVersion::flags` bit for exact minor version match.
pub const RUSTIC_PERSONAL_VER_EXACT: u32 = 0;
/// `RusticPersonalVersion::flags` bit set when the server minor version is newer than the client's.
pub const RUSTIC_PERSONAL_VER_SERVER_MINOR_NEWER: u32 = 1 << 0;

/// Pure `#[repr(C)]` C ABI version descriptor (`include/rustic_personal_api.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RusticPersonalVersion {
    pub major: u16,
    pub minor: u16,
    pub flags: u32,
}

/// Pure `#[repr(C)]` C ABI error status enum matching `include/rustic_personal_api.h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub enum RusticPersonalErrorCode {
    Ok = 0,
    InvalidParameter = 1,
    AccessDenied = 2,
    AccessExpired = 3,
    AccessRevoked = 4,
    AdminSurfacePrivate = 5,
    ApprovalRequired = 6,
    VersionIncompatible = 7,
    SchemaUnsupported = 8,
    PayloadTooLarge = 9,
    ScopeViolation = 10,
    DeadlineExceeded = 11,
    Cancelled = 12,
    NotFound = 13,
    Conflict = 14,
    TransportError = 15,
}

impl RusticPersonalErrorCode {
    /// Returns the stable machine-readable snake_case error name shared across all bindings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::InvalidParameter => "invalid_parameter",
            Self::AccessDenied => "access_denied",
            Self::AccessExpired => "access_expired",
            Self::AccessRevoked => "access_revoked",
            Self::AdminSurfacePrivate => "admin_surface_private",
            Self::ApprovalRequired => "approval_required",
            Self::VersionIncompatible => "version_incompatible",
            Self::SchemaUnsupported => "schema_unsupported",
            Self::PayloadTooLarge => "payload_too_large",
            Self::ScopeViolation => "scope_violation",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::Cancelled => "cancelled",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::TransportError => "transport_error",
        }
    }

    /// Returns the numeric integer value of this error code.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Pure `#[repr(C)]` C ABI asynchronous job lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub enum RusticPersonalJobState {
    Pending = 0,
    Running = 1,
    Completed = 2,
    Cancelled = 3,
    Failed = 4,
    DeadlineExceeded = 5,
}

/// Safe Rust alias for asynchronous job lifecycle states.
pub type JobState = RusticPersonalJobState;

impl RusticPersonalJobState {
    /// Returns the stable snake_case state name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::DeadlineExceeded => "deadline_exceeded",
        }
    }

    /// Parses a wire/response job state label.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "pending" => Some(Self::Pending),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "cancelled" => Some(Self::Cancelled),
            "failed" => Some(Self::Failed),
            "deadline_exceeded" => Some(Self::DeadlineExceeded),
            _ => None,
        }
    }
}

/// Pure `#[repr(C)]` C ABI progress snapshot descriptor (`192` bytes, zero `unsafe`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RusticPersonalProgress {
    pub job_id: u64,
    pub audit_seq: u64,
    pub state: RusticPersonalJobState,
    pub percent: u8,
    pub _reserved: [u8; 3],
    pub phase_len: u16,
    pub message_len: u16,
    pub _pad: [u8; 4],
    pub phase: [u8; MAX_PROGRESS_PHASE_BYTES],
    pub message: [u8; MAX_PROGRESS_MESSAGE_BYTES],
}

const _: () = {
    assert!(core::mem::size_of::<RusticPersonalVersion>() == 8);
    assert!(core::mem::size_of::<RusticPersonalProgress>() == 192);
};
