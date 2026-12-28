// SPDX-License-Identifier: Apache-2.0
//! Stable wire error codes and error type for the RusticOS `RBus` subsystem.

use core::fmt;

/// Unified error returned across `RBus` authority checks, binary wire codecs,
/// JSON/MCP translation, and service calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RBusError {
    /// Request parameters, path syntax, or argument types are invalid.
    Invalid = 1,
    /// No live grant covers the requested `(subject, scope, actions)` tuple.
    Denied = 2,
    /// Requested service, action, grant, or resource was not found.
    NotFound = 3,
    /// Matching grant's monotonic lifetime deadline has been reached or passed.
    Expired = 4,
    /// Matching grant or subject generation has been revoked.
    Revoked = 5,
    /// Optimistic concurrency version precondition (`expected_version`) did not match.
    Conflict = 6,
    /// Live grant requires explicit human confirmation (`ConfirmationPolicy::Required`).
    ConfirmationRequired = 7,
    /// Unsupported wire protocol or encoded record version.
    BadVersion = 8,
    /// Payload, collection, string, or nesting depth exceeds protocol bounds.
    TooLarge = 9,
    /// Underlying transport or persistence I/O failure.
    Io = 10,
    /// Operation is recognized but not supported by the target service or backend.
    Unsupported = 11,
    /// Bounded table, queue, or buffer has reached capacity.
    Full = 12,
    /// Malformed, truncated, or syntactically invalid binary or JSON payload.
    ParseError = 13,
    /// Target dynamic service or backend is unavailable, unregistered, or timed out.
    Unavailable = 14,
}

impl RBusError {
    /// Returns the stable non-zero wire status discriminant for this error.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Decodes a wire status code back into an [`RBusError`].
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::Invalid),
            2 => Some(Self::Denied),
            3 => Some(Self::NotFound),
            4 => Some(Self::Expired),
            5 => Some(Self::Revoked),
            6 => Some(Self::Conflict),
            7 => Some(Self::ConfirmationRequired),
            8 => Some(Self::BadVersion),
            9 => Some(Self::TooLarge),
            10 => Some(Self::Io),
            11 => Some(Self::Unsupported),
            12 => Some(Self::Full),
            13 => Some(Self::ParseError),
            14 => Some(Self::Unavailable),
            _ => None,
        }
    }

    /// Returns a stable machine-readable snake_case identifier for audit and MCP output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Denied => "denied",
            Self::NotFound => "not_found",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Conflict => "conflict",
            Self::ConfirmationRequired => "confirmation_required",
            Self::BadVersion => "bad_version",
            Self::TooLarge => "too_large",
            Self::Io => "io",
            Self::Unsupported => "unsupported",
            Self::Full => "full",
            Self::ParseError => "parse_error",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for RBusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Invalid => "invalid request or argument",
            Self::Denied => "permission denied",
            Self::NotFound => "not found",
            Self::Expired => "grant expired",
            Self::Revoked => "grant revoked",
            Self::Conflict => "version conflict",
            Self::ConfirmationRequired => "confirmation required",
            Self::BadVersion => "unsupported protocol version",
            Self::TooLarge => "payload or nesting limit exceeded",
            Self::Io => "i/o error",
            Self::Unsupported => "unsupported operation",
            Self::Full => "capacity limit reached",
            Self::ParseError => "malformed payload",
            Self::Unavailable => "service unavailable",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for RBusError {}
