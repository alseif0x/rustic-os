// SPDX-License-Identifier: Apache-2.0
//! Core types, version negotiation, scoped handles, typed parameters, and zero-`unsafe`
//! `#[repr(C)]` C ABI descriptors for [`crate::personal_api`].

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use rustic_rbus::{
    ActionDesc, ActionMask, ParamDesc, RBusError, SubjectId, Value, normalize_workspace_path,
};

pub use super::c_abi::{
    JobState, MAX_PROGRESS_MESSAGE_BYTES, MAX_PROGRESS_PHASE_BYTES, RUSTIC_PERSONAL_VER_EXACT,
    RUSTIC_PERSONAL_VER_SERVER_MINOR_NEWER, RusticPersonalErrorCode, RusticPersonalJobState,
    RusticPersonalProgress, RusticPersonalVersion,
};

/// Canonical schema identifier for the RusticOS Personal API v1 facade.
pub const PERSONAL_API_SCHEMA: &str = "rustic-personal-api-v1";
/// Stable major ABI version for [`PERSONAL_API_SCHEMA`].
pub const PERSONAL_API_ABI_MAJOR: u16 = 1;
/// Stable minor ABI version for [`PERSONAL_API_SCHEMA`].
pub const PERSONAL_API_ABI_MINOR: u16 = 0;

/// Strict maximum serialized payload size (16 KiB) accepted on Personal API calls.
pub const MAX_PERSONAL_PAYLOAD_BYTES: usize = 16_384;
/// Maximum number of typed parameters allowed in one [`TypedParamMap`].
pub const MAX_PARAM_COUNT: usize = 32;

/// Explicitly distinguishes native guest runtimes from host-side / staged adapters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExecutionDomain {
    /// Runs directly inside RusticOS Ring-3 over native IPC/VMO `RBus`.
    NativeGuest = 1,
    /// Runs on the host or via an edge bridge translating into `rustic-personal-api-v1`.
    HostAdapter = 2,
}

impl ExecutionDomain {
    /// Returns the stable machine-readable domain label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeGuest => "native_guest",
            Self::HostAdapter => "host_adapter",
        }
    }
}

/// Client binding category recorded for caller attribution and parity auditing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BindingKind {
    RustNative = 1,
    ShellCli = 2,
    CApi = 3,
    HostPythonAdapter = 4,
    HostJsAdapter = 5,
    HostWasmAdapter = 6,
    HostMcpAdapter = 7,
}

impl BindingKind {
    /// Returns the execution domain separating native guest runtimes from host adapters.
    pub const fn execution_domain(self) -> ExecutionDomain {
        match self {
            Self::RustNative | Self::ShellCli | Self::CApi => ExecutionDomain::NativeGuest,
            Self::HostPythonAdapter
            | Self::HostJsAdapter
            | Self::HostWasmAdapter
            | Self::HostMcpAdapter => ExecutionDomain::HostAdapter,
        }
    }

    /// Returns `true` when this binding executes inside the RusticOS guest runtime.
    pub const fn is_native_guest(self) -> bool {
        matches!(self.execution_domain(), ExecutionDomain::NativeGuest)
    }

    /// Returns the stable wire tag for this binding kind.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Returns the stable snake_case identifier for audit logs and cross-binding parity tests.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustNative => "rust_native",
            Self::ShellCli => "shell_cli",
            Self::CApi => "c_api",
            Self::HostPythonAdapter => "host_python_adapter",
            Self::HostJsAdapter => "host_js_adapter",
            Self::HostWasmAdapter => "host_wasm_adapter",
            Self::HostMcpAdapter => "host_mcp_adapter",
        }
    }
}

/// Authenticated caller attribution carried on every Personal API facade instance.
///
/// Note (`ADR-0002`): kernel/broker enforcement binds authority to the IPC endpoint's
/// real [`SubjectId`]; `principal_label` and `binding_kind` provide explicit operator
/// attribution without conferring any additional authority.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CallerIdentity {
    pub subject_pid: u64,
    pub principal_label: String,
    pub binding_kind: BindingKind,
}

impl CallerIdentity {
    /// Constructs a new [`CallerIdentity`].
    pub fn new(
        subject_pid: u64,
        principal_label: impl Into<String>,
        binding_kind: BindingKind,
    ) -> Self {
        Self {
            subject_pid,
            principal_label: principal_label.into(),
            binding_kind,
        }
    }

    /// Returns the [`ExecutionDomain`] for this caller's binding.
    pub const fn execution_domain(&self) -> ExecutionDomain {
        self.binding_kind.execution_domain()
    }

    /// Builds the corresponding `RBus` [`SubjectId`] for `boot_gen`.
    pub const fn subject_id(&self, boot_gen: u64) -> SubjectId {
        SubjectId::new(boot_gen, self.subject_pid)
    }

    /// Validates that the caller identity is well-formed (non-zero PID, clean label).
    pub fn validate(&self) -> Result<(), PersonalApiError> {
        if self.subject_pid == 0 {
            return Err(PersonalApiError::InvalidParameter {
                field: String::from("subject_pid"),
                detail: String::from("subject_pid must be non-zero"),
            });
        }
        if self.principal_label.is_empty()
            || self.principal_label.len() > 64
            || self.principal_label.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(PersonalApiError::InvalidParameter {
                field: String::from("principal_label"),
                detail: String::from("principal_label must be 1..=64 printable bytes"),
            });
        }
        Ok(())
    }
}

/// Structured Personal API errors with deterministic cross-binding codes and recovery hints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PersonalApiError {
    InvalidParameter {
        field: String,
        detail: String,
    },
    AccessDenied {
        resource: String,
        detail: String,
    },
    AccessExpired {
        resource: String,
        detail: String,
    },
    AccessRevoked {
        resource: String,
        detail: String,
    },
    AdminSurfacePrivate {
        service: String,
        action: String,
        hint: String,
    },
    ApprovalRequired {
        service: String,
        action: String,
        hint: String,
    },
    VersionIncompatible {
        client_major: u16,
        client_minor: u16,
        server_major: u16,
        server_minor: u16,
        hint: String,
    },
    SchemaUnsupported {
        service: String,
        action: String,
        hint: String,
    },
    PayloadTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    ScopeViolation {
        scope_root: String,
        target: String,
    },
    DeadlineExceeded {
        job_id: Option<u64>,
        deadline_tick: u64,
        now_tick: u64,
    },
    Cancelled {
        job_id: u64,
    },
    NotFound {
        resource: String,
    },
    Conflict {
        resource: String,
        current_version: Option<u64>,
    },
    Transport(RBusError),
}

impl PersonalApiError {
    /// Returns the stable cross-binding C ABI [`RusticPersonalErrorCode`].
    pub const fn code(&self) -> RusticPersonalErrorCode {
        match self {
            Self::InvalidParameter { .. } => RusticPersonalErrorCode::InvalidParameter,
            Self::AccessDenied { .. } => RusticPersonalErrorCode::AccessDenied,
            Self::AccessExpired { .. } => RusticPersonalErrorCode::AccessExpired,
            Self::AccessRevoked { .. } => RusticPersonalErrorCode::AccessRevoked,
            Self::AdminSurfacePrivate { .. } => RusticPersonalErrorCode::AdminSurfacePrivate,
            Self::ApprovalRequired { .. } => RusticPersonalErrorCode::ApprovalRequired,
            Self::VersionIncompatible { .. } => RusticPersonalErrorCode::VersionIncompatible,
            Self::SchemaUnsupported { .. } => RusticPersonalErrorCode::SchemaUnsupported,
            Self::PayloadTooLarge { .. } => RusticPersonalErrorCode::PayloadTooLarge,
            Self::ScopeViolation { .. } => RusticPersonalErrorCode::ScopeViolation,
            Self::DeadlineExceeded { .. } => RusticPersonalErrorCode::DeadlineExceeded,
            Self::Cancelled { .. } => RusticPersonalErrorCode::Cancelled,
            Self::NotFound { .. } => RusticPersonalErrorCode::NotFound,
            Self::Conflict { .. } => RusticPersonalErrorCode::Conflict,
            Self::Transport(_) => RusticPersonalErrorCode::TransportError,
        }
    }

    /// Returns the stable machine-readable snake_case error code name.
    pub const fn code_name(&self) -> &'static str {
        self.code().as_str()
    }

    /// Returns an actionable recovery hint when applicable.
    pub fn recovery_hint(&self) -> &str {
        match self {
            Self::InvalidParameter { detail, .. } => detail.as_str(),
            Self::AccessDenied { detail, .. } => detail.as_str(),
            Self::AccessExpired { detail, .. } => detail.as_str(),
            Self::AccessRevoked { detail, .. } => detail.as_str(),
            Self::AdminSurfacePrivate { hint, .. } => hint.as_str(),
            Self::ApprovalRequired { hint, .. } => hint.as_str(),
            Self::VersionIncompatible { hint, .. } => hint.as_str(),
            Self::SchemaUnsupported { hint, .. } => hint.as_str(),
            Self::PayloadTooLarge { .. } => {
                "Reduce request payload to <= 16384 bytes or split into multiple scoped reads/writes."
            }
            Self::ScopeViolation { .. } => {
                "Request a ScopedHandle rooted at the target workspace or mission branch."
            }
            Self::DeadlineExceeded { .. } => {
                "Retry with a larger monotonic deadline or inspect partial job progress before restarting."
            }
            Self::Cancelled { .. } => {
                "Job was cancelled explicitly; start a new job if the operation is still needed."
            }
            Self::NotFound { .. } => "Verify the target path or service exists within your scope.",
            Self::Conflict { .. } => {
                "Re-read the latest file generation and retry with the updated expected_version."
            }
            Self::Transport(_) => {
                "Check local RBus broker connection health and retry once the service is reachable."
            }
        }
    }

    /// Maps an `RBus` execution error into a structured [`PersonalApiError`].
    pub fn from_rbus(err: RBusError, service: &str, action: &str, resource: &str) -> Self {
        match err {
            RBusError::Invalid | RBusError::ParseError => Self::InvalidParameter {
                field: String::from(action),
                detail: String::from("RBus rejected malformed or invalid request arguments"),
            },
            RBusError::Denied => Self::AccessDenied {
                resource: String::from(resource),
                detail: String::from(
                    "No active ADR-0002 capability grant authorizes this operation.",
                ),
            },
            RBusError::Expired => Self::AccessExpired {
                resource: String::from(resource),
                detail: String::from(
                    "Capability grant expired after discovery; obtain a fresh bounded grant from the owner.",
                ),
            },
            RBusError::Revoked => Self::AccessRevoked {
                resource: String::from(resource),
                detail: String::from(
                    "Capability grant was revoked; owner must explicitly re-authorize access.",
                ),
            },
            RBusError::ConfirmationRequired => Self::ApprovalRequired {
                service: String::from(service),
                action: String::from(action),
                hint: String::from(
                    "ADR-0007 hardware-confirmed human approval is required; programmatic callers cannot self-confirm.",
                ),
            },
            RBusError::BadVersion => Self::VersionIncompatible {
                client_major: PERSONAL_API_ABI_MAJOR,
                client_minor: PERSONAL_API_ABI_MINOR,
                server_major: 0,
                server_minor: 0,
                hint: String::from(
                    "Wire protocol version mismatch; reconnect with a matching rustic-personal-api version.",
                ),
            },
            RBusError::Unsupported => Self::SchemaUnsupported {
                service: String::from(service),
                action: String::from(action),
                hint: format!(
                    "Action '{service}.{action}' is not supported by this service schema; re-run discover_actions."
                ),
            },
            RBusError::TooLarge => Self::PayloadTooLarge {
                actual_bytes: MAX_PERSONAL_PAYLOAD_BYTES + 1,
                max_bytes: MAX_PERSONAL_PAYLOAD_BYTES,
            },
            RBusError::NotFound => Self::NotFound {
                resource: String::from(resource),
            },
            RBusError::Conflict => Self::Conflict {
                resource: String::from(resource),
                current_version: None,
            },
            other => Self::Transport(other),
        }
    }
}

impl fmt::Display for PersonalApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code_name(), self.recovery_hint())
    }
}

impl core::error::Error for PersonalApiError {}

/// Outcome category of Personal API version negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VersionCompatibility {
    /// Client and server major and minor versions match identically.
    ExactMatch,
    /// Same major version; server advertises a newer additive minor version.
    ServerMinorNewer,
}

/// Result of [`negotiate_version`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiatedVersion {
    pub negotiated_major: u16,
    pub negotiated_minor: u16,
    pub server_major: u16,
    pub server_minor: u16,
    pub compatibility: VersionCompatibility,
    pub warning: Option<String>,
}

impl NegotiatedVersion {
    /// Converts this negotiation result into its pure `#[repr(C)]` C ABI descriptor.
    pub const fn to_c_version(&self) -> RusticPersonalVersion {
        let flags = match self.compatibility {
            VersionCompatibility::ExactMatch => RUSTIC_PERSONAL_VER_EXACT,
            VersionCompatibility::ServerMinorNewer => RUSTIC_PERSONAL_VER_SERVER_MINOR_NEWER,
        };
        RusticPersonalVersion {
            major: self.negotiated_major,
            minor: self.negotiated_minor,
            flags,
        }
    }
}

/// Negotiates compatibility between a Personal API client and server.
///
/// - Identical `(major, minor)` -> `Ok(ExactMatch)` with no warning.
/// - Same `major` and `server_minor > client_minor` -> `Ok(ServerMinorNewer)` with an
///   advisory warning so older clients keep operating cleanly across additive upgrades.
/// - Mismatched `major`, zero `major`, or `client_minor > server_minor` ->
///   `Err(PersonalApiError::VersionIncompatible)` with an actionable recovery hint.
pub fn negotiate_version(
    client_major: u16,
    client_minor: u16,
    server_major: u16,
    server_minor: u16,
) -> Result<NegotiatedVersion, PersonalApiError> {
    if client_major == 0 || server_major == 0 || client_major != server_major {
        let hint = if server_major > client_major {
            format!(
                "Server upgraded to breaking major v{server_major}.{server_minor}; upgrade client from v{client_major}.{client_minor} to rustic-personal-api-v{server_major} or connect to a v{client_major} endpoint."
            )
        } else {
            format!(
                "Server v{server_major}.{server_minor} does not support client major v{client_major}.{client_minor}; update the OS service or use a v{server_major} binding."
            )
        };
        return Err(PersonalApiError::VersionIncompatible {
            client_major,
            client_minor,
            server_major,
            server_minor,
            hint,
        });
    }

    if client_minor > server_minor {
        return Err(PersonalApiError::VersionIncompatible {
            client_major,
            client_minor,
            server_major,
            server_minor,
            hint: format!(
                "Client requires v{client_major}.{client_minor} features unavailable on server v{server_major}.{server_minor}; downgrade requested minor version or upgrade the service."
            ),
        });
    }

    if server_minor > client_minor {
        return Ok(NegotiatedVersion {
            negotiated_major: client_major,
            negotiated_minor: client_minor,
            server_major,
            server_minor,
            compatibility: VersionCompatibility::ServerMinorNewer,
            warning: Some(format!(
                "Server minor v{server_major}.{server_minor} is newer than client v{client_major}.{client_minor}; operating in compatible v{client_major}.{client_minor} subset."
            )),
        });
    }

    Ok(NegotiatedVersion {
        negotiated_major: client_major,
        negotiated_minor: client_minor,
        server_major,
        server_minor,
        compatibility: VersionCompatibility::ExactMatch,
        warning: None,
    })
}

/// Monotonic tick deadline enforced before dispatch and on asynchronous job polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline {
    pub expires_tick: u64,
}

impl Deadline {
    /// Constructs a deadline that expires when `now_tick >= expires_tick`.
    pub const fn at_tick(expires_tick: u64) -> Self {
        Self { expires_tick }
    }

    /// Returns `true` when `now_tick` has reached or passed `expires_tick`.
    pub const fn is_expired(self, now_tick: u64) -> bool {
        now_tick >= self.expires_tick
    }
}

/// Explicit workspace/mission-branch handle confining path arguments without conferring
/// ambient authority (`ADR-0002`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedHandle {
    scope_root: String,
    allowed_actions: ActionMask,
    mission_id: Option<u64>,
}

impl ScopedHandle {
    /// Binds a handle to a canonical workspace or mission-branch path and explicit action subset.
    ///
    /// Rejects `/vault`, `/etc`, `/var/pkg`, root `/`, path traversal, and privileged
    /// `ActionMask::ADMIN` / `ActionMask::ROLLBACK` bits.
    pub fn new(
        scope_root: &str,
        allowed_actions: ActionMask,
        mission_id: Option<u64>,
    ) -> Result<Self, PersonalApiError> {
        let norm = normalize_workspace_path(scope_root).map_err(|_| {
            PersonalApiError::InvalidParameter {
                field: String::from("scope_root"),
                detail: String::from("scope_root must be a canonical absolute path without '..'"),
            }
        })?;
        if is_forbidden_personal_root(&norm) {
            return Err(PersonalApiError::AdminSurfacePrivate {
                service: String::from("vfs"),
                action: String::from("open_scoped_handle"),
                hint: format!(
                    "Path '{norm}' is outside the personal workspace/mission boundary; use a scoped /work or /missions path."
                ),
            });
        }
        if allowed_actions.is_empty() {
            return Err(PersonalApiError::InvalidParameter {
                field: String::from("allowed_actions"),
                detail: String::from("ScopedHandle requires at least one explicit action bit"),
            });
        }
        if allowed_actions.contains(ActionMask::ADMIN)
            || allowed_actions.contains(ActionMask::ROLLBACK)
        {
            return Err(PersonalApiError::AdminSurfacePrivate {
                service: String::from("vfs"),
                action: String::from("open_scoped_handle"),
                hint: String::from(
                    "ScopedHandle cannot carry ADMIN or ROLLBACK authority on the Personal API.",
                ),
            });
        }
        Ok(Self {
            scope_root: norm,
            allowed_actions,
            mission_id,
        })
    }

    /// Returns the canonical workspace or mission-branch root path.
    pub fn scope_root(&self) -> &str {
        &self.scope_root
    }

    /// Returns the maximum client-side action mask requested through this handle.
    pub const fn allowed_actions(&self) -> ActionMask {
        self.allowed_actions
    }

    /// Returns the optional mission context ID bound to this handle.
    pub const fn mission_id(&self) -> Option<u64> {
        self.mission_id
    }

    /// Canonicalizes `target_path` and verifies strict component-boundary containment.
    pub fn resolve_path(&self, target_path: &str) -> Result<String, PersonalApiError> {
        let norm = normalize_workspace_path(target_path).map_err(|_| {
            PersonalApiError::ScopeViolation {
                scope_root: self.scope_root.clone(),
                target: target_path.to_string(),
            }
        })?;
        if is_forbidden_personal_root(&norm) || !is_within_scope(&norm, &self.scope_root) {
            return Err(PersonalApiError::ScopeViolation {
                scope_root: self.scope_root.clone(),
                target: norm,
            });
        }
        Ok(norm)
    }

    /// Checks whether this handle's declared action mask covers `required`.
    pub fn permits(&self, required: ActionMask) -> Result<(), PersonalApiError> {
        if self.allowed_actions.contains(required) {
            Ok(())
        } else {
            Err(PersonalApiError::AccessDenied {
                resource: self.scope_root.clone(),
                detail: String::from(
                    "ScopedHandle does not include the required action bit; open a handle with explicit read/write intent.",
                ),
            })
        }
    }
}

fn is_forbidden_personal_root(norm: &str) -> bool {
    norm == "/"
        || is_within_scope(norm, "/vault")
        || is_within_scope(norm, "/etc")
        || is_within_scope(norm, "/var/pkg")
        || is_within_scope(norm, "/var/log")
}

fn is_within_scope(target: &str, root: &str) -> bool {
    target == root || (target.starts_with(root) && target.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Deterministic, bounded typed parameter map validated against `RBus` [`ActionDesc`] schemas.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypedParamMap {
    entries: Vec<(String, Value)>,
}

impl TypedParamMap {
    /// Creates an empty typed parameter map.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts a UTF-8 string parameter.
    pub fn insert_str(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<&mut Self, PersonalApiError> {
        self.insert_value(key.into(), Value::Str(value.into()))
    }

    /// Inserts an unsigned 64-bit integer parameter.
    pub fn insert_u64(
        &mut self,
        key: impl Into<String>,
        value: u64,
    ) -> Result<&mut Self, PersonalApiError> {
        self.insert_value(key.into(), Value::U64(value))
    }

    /// Inserts a boolean parameter.
    pub fn insert_bool(
        &mut self,
        key: impl Into<String>,
        value: bool,
    ) -> Result<&mut Self, PersonalApiError> {
        self.insert_value(key.into(), Value::Bool(value))
    }

    /// Inserts a raw byte-buffer parameter.
    pub fn insert_bytes(
        &mut self,
        key: impl Into<String>,
        value: Vec<u8>,
    ) -> Result<&mut Self, PersonalApiError> {
        self.insert_value(key.into(), Value::Bytes(value))
    }

    fn insert_value(&mut self, key: String, value: Value) -> Result<&mut Self, PersonalApiError> {
        if key.is_empty() || key.len() > 64 || key.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(PersonalApiError::InvalidParameter {
                field: key,
                detail: String::from("parameter key must be 1..=64 printable non-whitespace bytes"),
            });
        }
        if self.entries.iter().any(|(k, _)| k == &key) {
            return Err(PersonalApiError::InvalidParameter {
                field: key,
                detail: String::from("duplicate parameter key is forbidden"),
            });
        }
        if self.entries.len() >= MAX_PARAM_COUNT {
            return Err(PersonalApiError::PayloadTooLarge {
                actual_bytes: MAX_PERSONAL_PAYLOAD_BYTES + 1,
                max_bytes: MAX_PERSONAL_PAYLOAD_BYTES,
            });
        }
        self.entries.push((key, value));
        Ok(self)
    }

    /// Looks up a parameter by name.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Returns the number of entries in this parameter map.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no parameters are set.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns all `(key, Value)` pairs as a slice.
    pub fn entries(&self) -> &[(String, Value)] {
        &self.entries
    }

    /// Returns deterministically key-sorted `CallRequest::args` pairs.
    pub fn into_sorted_args(mut self) -> Vec<(String, Value)> {
        self.entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        self.entries
    }
}

/// Grant-filtered action descriptor returned by [`crate::personal_api::PersonalApi::discover_actions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredAction {
    pub service: String,
    pub service_version: String,
    pub action: String,
    pub description: String,
    pub required_action: ActionMask,
    pub params: Vec<ParamDesc>,
    /// Always `false`: per `ADR-0002`, discovery grants zero operational authority.
    pub grants_authority: bool,
}

impl DiscoveredAction {
    /// Builds a [`DiscoveredAction`] from a service name, version, and [`ActionDesc`].
    pub fn from_desc(service: &str, service_version: &str, desc: &ActionDesc) -> Self {
        Self {
            service: String::from(service),
            service_version: String::from(service_version),
            action: desc.name.clone(),
            description: desc.description.clone(),
            required_action: desc.required_action,
            params: desc.params.clone(),
            grants_authority: false,
        }
    }
}

/// Result returned by a synchronous [`crate::personal_api::PersonalApi::invoke`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionInvocationResult {
    pub payload: Value,
    pub new_version: Option<u64>,
    pub audit_seq: u64,
    pub negotiated: NegotiatedVersion,
    pub caller: CallerIdentity,
}

/// Opaque handle representing an active asynchronous Personal API job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobHandle {
    pub job_id: u64,
    pub service: String,
    pub action: String,
    pub resource: String,
    pub deadline: Option<Deadline>,
    pub owner_pid: u64,
}

/// Progress snapshot emitted by [`crate::personal_api::PersonalApi::poll_progress`] or
/// [`crate::personal_api::PersonalApi::cancel_job`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgressEvent {
    pub job_id: u64,
    pub state: JobState,
    pub percent: u8,
    pub phase: String,
    pub message: String,
    pub audit_seq: u64,
}

impl ProgressEvent {
    /// Copies this progress snapshot into its zero-`unsafe` `#[repr(C)]` C ABI descriptor.
    pub fn to_c_progress(&self) -> RusticPersonalProgress {
        let mut phase = [0u8; MAX_PROGRESS_PHASE_BYTES];
        let phase_bytes = truncate_utf8(self.phase.as_bytes(), MAX_PROGRESS_PHASE_BYTES);
        phase[..phase_bytes.len()].copy_from_slice(phase_bytes);

        let mut message = [0u8; MAX_PROGRESS_MESSAGE_BYTES];
        let msg_bytes = truncate_utf8(self.message.as_bytes(), MAX_PROGRESS_MESSAGE_BYTES);
        message[..msg_bytes.len()].copy_from_slice(msg_bytes);

        RusticPersonalProgress {
            job_id: self.job_id,
            audit_seq: self.audit_seq,
            state: self.state,
            percent: self.percent.min(100),
            _reserved: [0; 3],
            phase_len: phase_bytes.len() as u16,
            message_len: msg_bytes.len() as u16,
            _pad: [0; 4],
            phase,
            message,
        }
    }
}

fn truncate_utf8(bytes: &[u8], max_len: usize) -> &[u8] {
    if bytes.len() <= max_len {
        return bytes;
    }
    let mut end = max_len;
    while end > 0 && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    &bytes[..end]
}
