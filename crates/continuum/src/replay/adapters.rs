// SPDX-License-Identifier: Apache-2.0
//! Zero-egress sandbox policy, external side-effect counter, compensation proposals,
//! and versioned allowlisted [`ReplayAdapter`] registry for What-If replay (`#355`).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_rusticfs::Error as FsError;

use crate::fixture5::{
    BUNDLE_REL_PATH, FIXTURE5_SMOKE_VERIFIER_ID, FixtureError, RENDER_BUNDLE_ADAPTER_ID,
    RENDER_BUNDLE_ADAPTER_VERSION, RENDERER_INPUT_PATHS, render_bundle_from_map,
};
use crate::impact::ImpactError;

/// Strict zero-egress sandbox policy enforced on every What-If replay run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplaySandboxPolicy {
    pub egress_allowed: bool,
    pub live_device_access: bool,
    pub credentials_present: bool,
    pub background_dispatch: bool,
}

impl ReplaySandboxPolicy {
    /// Mandatory fail-closed zero-egress sandbox configuration.
    pub const fn strict_zero_egress() -> Self {
        Self {
            egress_allowed: false,
            live_device_access: false,
            credentials_present: false,
            background_dispatch: false,
        }
    }

    /// Validates that all four isolation flags remain strictly `false`.
    pub const fn validate_strict(self) -> Result<(), ReplayError> {
        if self.egress_allowed
            || self.live_device_access
            || self.credentials_present
            || self.background_dispatch
        {
            return Err(ReplayError::SandboxPolicyViolation);
        }
        Ok(())
    }
}

/// Record of an already-completed historical external effect (immutable; never auto-reversed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalDispatchRecord {
    pub op_id: String,
    pub destination: String,
    pub payload_digest: [u8; 32],
}

/// Counts external side-effect dispatches and structurally blocks any dispatch during preview.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExternalEffectCounter {
    historical_dispatches: u64,
    preview_dispatches: u64,
    blocked_preview_attempts: u64,
    preview_active: bool,
    historical_records: Vec<ExternalDispatchRecord>,
}

impl ExternalEffectCounter {
    pub const fn new() -> Self {
        Self {
            historical_dispatches: 0,
            preview_dispatches: 0,
            blocked_preview_attempts: 0,
            preview_active: false,
            historical_records: Vec::new(),
        }
    }

    /// Records an external effect that already occurred in historical live execution.
    pub fn record_historical_dispatch(
        &mut self,
        op_id: impl Into<String>,
        destination: impl Into<String>,
        payload_digest: [u8; 32],
    ) {
        self.historical_dispatches = self.historical_dispatches.saturating_add(1);
        self.historical_records.push(ExternalDispatchRecord {
            op_id: op_id.into(),
            destination: destination.into(),
            payload_digest,
        });
    }

    /// Total external dispatches executed historically before preview.
    pub const fn historical_dispatches(&self) -> u64 {
        self.historical_dispatches
    }

    /// Total external dispatches executed during What-If preview (MUST always remain `0`).
    pub const fn preview_dispatches(&self) -> u64 {
        self.preview_dispatches
    }

    /// Number of forbidden external dispatch attempts rejected during preview.
    pub const fn blocked_preview_attempts(&self) -> u64 {
        self.blocked_preview_attempts
    }

    /// Attempts to dispatch an external effect; strictly refused whenever preview is active.
    pub fn attempt_dispatch_during_preview(
        &mut self,
        _destination: &str,
        _payload: &[u8],
    ) -> Result<(), ReplayError> {
        if self.preview_active {
            self.blocked_preview_attempts = self.blocked_preview_attempts.saturating_add(1);
        }
        Err(ReplayError::ExternalSideEffectForbidden)
    }

    pub(super) fn begin_preview(&mut self) {
        self.preview_active = true;
    }

    pub(super) fn end_preview(&mut self) {
        self.preview_active = false;
    }
}

/// Separate human-reviewed compensating action proposed for an irreversible external effect.
///
/// Strictly NEVER executed during preview and NEVER silently bundled into local file merges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompensationProposal {
    pub source_op_id: String,
    pub destination: String,
    pub proposed_action: String,
    pub requires_fresh_human_approval: bool,
    pub bundled_into_local_merge: bool,
}

/// Versioned declaration of an allowlisted deterministic offline replay adapter (`#355`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayAdapterSpec {
    pub adapter_id: String,
    pub version: String,
    /// Relative paths inside workspace scope that this adapter is permitted to read.
    pub declared_inputs: Vec<String>,
    /// Relative paths inside workspace scope that this adapter is permitted to write.
    pub expected_outputs: Vec<String>,
    /// Maximum deterministic work steps allowed per adapter invocation.
    pub max_steps: usize,
    /// Identifier of the paired deterministic verifier (e.g. smoke test).
    pub verifier_id: String,
}

/// Branch-confined execution context passed into an allowlisted [`ReplayAdapter`].
pub struct AdapterContext<'a> {
    pub inputs: &'a BTreeMap<String, Vec<u8>>,
    pub run_index: u8,
    pub max_steps: usize,
    pub sandbox: ReplaySandboxPolicy,
    pub external_counter: &'a mut ExternalEffectCounter,
}

impl<'a> AdapterContext<'a> {
    /// Any adapter attempting an external side effect during preview is rejected fail-closed.
    pub fn attempt_external_dispatch(
        &mut self,
        destination: &str,
        payload: &[u8],
    ) -> Result<(), ReplayError> {
        self.external_counter
            .attempt_dispatch_during_preview(destination, payload)
    }
}

/// Outputs produced by one isolated [`ReplayAdapter::execute`] invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterOutput {
    pub files: BTreeMap<String, Vec<u8>>,
    pub steps_used: usize,
}

/// Trait implemented by allowlisted deterministic offline replay adapters.
pub trait ReplayAdapter {
    fn spec(&self) -> &ReplayAdapterSpec;
    fn execute(&self, ctx: &mut AdapterContext<'_>) -> Result<AdapterOutput, ReplayError>;
}

/// Built-in deterministic `#351` renderer adapter (`continuum.render_bundle@1.0.0`).
#[derive(Clone, Debug)]
pub struct Fixture5RenderBundleAdapter {
    spec: ReplayAdapterSpec,
}

impl Fixture5RenderBundleAdapter {
    pub fn new() -> Self {
        Self {
            spec: ReplayAdapterSpec {
                adapter_id: RENDER_BUNDLE_ADAPTER_ID.to_string(),
                version: RENDER_BUNDLE_ADAPTER_VERSION.to_string(),
                declared_inputs: RENDERER_INPUT_PATHS
                    .iter()
                    .map(|p| (*p).to_string())
                    .collect(),
                expected_outputs: vec![BUNDLE_REL_PATH.to_string()],
                max_steps: 64,
                verifier_id: FIXTURE5_SMOKE_VERIFIER_ID.to_string(),
            },
        }
    }
}

impl Default for Fixture5RenderBundleAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayAdapter for Fixture5RenderBundleAdapter {
    fn spec(&self) -> &ReplayAdapterSpec {
        &self.spec
    }

    fn execute(&self, ctx: &mut AdapterContext<'_>) -> Result<AdapterOutput, ReplayError> {
        ctx.sandbox.validate_strict()?;
        let mut utf8_inputs = BTreeMap::new();
        for rel in &self.spec.declared_inputs {
            let bytes = ctx
                .inputs
                .get(rel)
                .ok_or_else(|| ReplayError::MissingRequiredInput(rel.clone()))?;
            let text = String::from_utf8(bytes.clone())
                .map_err(|_| ReplayError::AdapterExecutionFailed("invalid utf-8 input".into()))?;
            utf8_inputs.insert(rel.clone(), text);
        }
        let rendered = render_bundle_from_map(&utf8_inputs).map_err(|err| {
            ReplayError::AdapterExecutionFailed(format!("fixture5 render error: {err:?}"))
        })?;
        let mut files = BTreeMap::new();
        files.insert(BUNDLE_REL_PATH.to_string(), rendered.into_bytes());
        Ok(AdapterOutput {
            files,
            steps_used: self.spec.declared_inputs.len() + 1,
        })
    }
}

/// Versioned allowlist registry of permitted offline replay adapters.
#[derive(Default)]
pub struct ReplayAdapterRegistry {
    adapters: BTreeMap<String, Box<dyn ReplayAdapter>>,
}

impl ReplayAdapterRegistry {
    /// Creates an empty allowlist registry.
    pub fn empty() -> Self {
        Self {
            adapters: BTreeMap::new(),
        }
    }

    /// Creates a registry pre-populated with the built-in `#351` deterministic renderer adapter.
    pub fn with_builtin_adapters() -> Self {
        let mut reg = Self::empty();
        reg.register(Box::new(Fixture5RenderBundleAdapter::new()));
        reg
    }

    /// Registers or replaces an allowlisted adapter keyed by its `adapter_id`.
    pub fn register(&mut self, adapter: Box<dyn ReplayAdapter>) {
        let id = adapter.spec().adapter_id.clone();
        self.adapters.insert(id, adapter);
    }

    /// Resolves an adapter by exact `(adapter_id, version)` pair, failing closed on mismatch.
    pub fn resolve(
        &self,
        adapter_id: &str,
        expected_version: &str,
    ) -> Result<&dyn ReplayAdapter, ReplayError> {
        let Some(adapter) = self.adapters.get(adapter_id) else {
            return Err(ReplayError::UnknownAdapter(adapter_id.to_string()));
        };
        let actual = adapter.spec().version.as_str();
        if actual != expected_version {
            return Err(ReplayError::AdapterVersionMismatch {
                adapter_id: adapter_id.to_string(),
                expected: expected_version.to_string(),
                found: actual.to_string(),
            });
        }
        Ok(adapter.as_ref())
    }
}

/// Cancellation and resource bounds for What-If replay execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayControl {
    pub start_tick: u64,
    pub timeout_ticks: u64,
    pub ticks_per_step: u64,
    pub max_total_steps: usize,
    /// Optional deterministic cancellation trigger at a specific step index (1-based).
    pub cancel_at_step: Option<usize>,
    /// Permits previewing local allowlisted operations when the plan also flags irreversible
    /// external effects (which remain skipped with `0` dispatches and separate compensation).
    pub allow_local_preview_with_compensation: bool,
}

impl Default for ReplayControl {
    fn default() -> Self {
        Self {
            start_tick: 1_000,
            timeout_ticks: 10_000,
            ticks_per_step: 1,
            max_total_steps: 1_024,
            cancel_at_step: None,
            allow_local_preview_with_compensation: false,
        }
    }
}

/// Fail-closed errors returned by What-If replay or branch cleanup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    SandboxPolicyViolation,
    PlanDigestMismatch,
    PlanNotReplayable(String),
    BaseDriftDetected(Vec<String>),
    MissingPreimage(String),
    PreimageDigestMismatch(String),
    MissingRequiredInput(String),
    UnknownAdapter(String),
    AdapterVersionMismatch {
        adapter_id: String,
        expected: String,
        found: String,
    },
    UndeclaredOutput {
        adapter_id: String,
        output_path: String,
    },
    AdapterStepBudgetExceeded {
        adapter_id: String,
        steps_used: usize,
        max_steps: usize,
    },
    NondeterministicOutput {
        adapter_id: String,
        output_path: String,
    },
    ExternalSideEffectForbidden,
    Cancelled {
        step: usize,
        reclaimed_branch: bool,
    },
    TimedOut {
        elapsed_ticks: u64,
        reclaimed_branch: bool,
    },
    BranchQuotaExceeded {
        reclaimed_branch: bool,
    },
    AdapterExecutionFailed(String),
    Fs(FsError),
    Fixture(FixtureError),
    Impact(ImpactError),
}

impl From<FsError> for ReplayError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl From<FixtureError> for ReplayError {
    fn from(err: FixtureError) -> Self {
        Self::Fixture(err)
    }
}

impl From<ImpactError> for ReplayError {
    fn from(err: ImpactError) -> Self {
        Self::Impact(err)
    }
}
