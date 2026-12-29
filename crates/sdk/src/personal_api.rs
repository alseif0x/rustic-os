// SPDX-License-Identifier: Apache-2.0
//! Stable user-space typed Personal API OS facade over `RBus` (`rustic-personal-api-v1`).
//!
//! Provides a narrow, fail-closed, capability-scoped programmatic interface for personal
//! workflows across native guest runtimes (`RustNative`, `ShellCli`, `CApi`) and explicitly
//! labeled host-side/staged adapters (`HostPythonAdapter`, `HostJsAdapter`,
//! `HostWasmAdapter`, `HostMcpAdapter`).
//!
//! Security boundaries enforced by construction (`ADR-0002`, `ADR-0006`, `ADR-0007`):
//! - Raw administrative surfaces (`sys.power_off`, `pkg.install`, `snap.rollback`,
//!   `audit.clear`, `agent.session_open`, `policy.reload`, etc.) are private and rejected
//!   with [`PersonalApiError::AdminSurfacePrivate`].
//! - Protected human approvals (`ADR-0007`) cannot be bypassed or self-confirmed by
//!   programmatic callers (`PersonalApiError::ApprovalRequired`).
//! - Action discovery (`discover_actions`) grants zero authority; every call is
//!   re-authorized live on the underlying `RBus` transport so expired or revoked grants
//!   always fail closed with zero writes.

pub mod bus;
pub mod c_abi;
pub mod policy;
pub mod types;
pub mod workflow;

pub use bus::{PersonalApi, PersonalBus};
pub use policy::{
    SurfaceDisposition, classify_surface, estimate_payload_bytes, is_allowed_personal_action,
    validate_typed_params,
};
pub use types::{
    ActionInvocationResult, BindingKind, CallerIdentity, Deadline, DiscoveredAction,
    ExecutionDomain, JobHandle, JobState, MAX_PARAM_COUNT, MAX_PERSONAL_PAYLOAD_BYTES,
    MAX_PROGRESS_MESSAGE_BYTES, MAX_PROGRESS_PHASE_BYTES, NegotiatedVersion,
    PERSONAL_API_ABI_MAJOR, PERSONAL_API_ABI_MINOR, PERSONAL_API_SCHEMA, PersonalApiError,
    ProgressEvent, RUSTIC_PERSONAL_VER_EXACT, RUSTIC_PERSONAL_VER_SERVER_MINOR_NEWER,
    RusticPersonalErrorCode, RusticPersonalJobState, RusticPersonalProgress, RusticPersonalVersion,
    ScopedHandle, TypedParamMap, VersionCompatibility, negotiate_version,
};
pub use workflow::{
    FacadeOverheadReport, ManualEquivalentPlan, SourceFileSummary, WorkspaceSummaryReport,
    WorkspaceSummaryRequest, format_workspace_summary_markdown, manual_workspace_summary_plan,
    measure_facade_overhead, run_workspace_summary_workflow,
};
