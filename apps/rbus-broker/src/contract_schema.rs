// SPDX-License-Identifier: Apache-2.0
//! RBus schema descriptors, RAM-only runtime state, request argument parsers, and
//! redacted payload encoders for `#308` Proof Receipts and `#309` Pre-Mission Agent Contracts.
//!
//! Strictly in-memory (`ADR-0005`: zero writes into `RusticFS` metadata sectors) and
//! strictly tier-free (`ADR-0002`: concrete actions and scopes only).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::autonomy_presets::{AutonomyState, SupplyChainFingerprint};
use rustic_agent::living_objects::{ActionPickerEntry, LivingObjectRegistry};
use rustic_agent::object_offer::{
    AnchoredPatch, DlpGate, MAX_OFFER_BYTES, NewObjectOfferParams, OBJECT_OFFER_SCHEMA,
    ObjectOffer, OfferDestination, OfferError, OfferMode, OfferRepresentation, PatchHunk,
};
use rustic_agent::{
    AgentContract, AgentPolicy, ContractError, MockDeployTarget, PolicyScope, ProofReceipt,
    ReceiptError, ReceiptLedger, SkippedStepRecord, hex_encode_digest, path_within_scope,
    redact_receipt, redact_sensitive_text,
};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SubjectId, Value,
    is_valid_service_name, normalize_workspace_path,
};

use crate::decision_ops::{DecisionFocusRuntimeState, decision_focus_action_descs};
use crate::ecosystem_ops::EcosystemRuntimeState;
use crate::engine::{ExecFailure, optional_str_arg, require_str_arg};
use crate::intent_schema::IntentRuntimeState;
use crate::spaces_ops::{SpacesRuntimeState, spaces_actions};

/// Bounded maximum number of contracts retained in broker RAM.
pub(crate) const MAX_RETAINED_CONTRACTS: usize = 64;

/// Strictly RAM-only broker runtime state for Pre-Mission Contracts & Proof Receipts.
///
/// Never persisted into `RusticFS` metadata sectors (`ADR-0005`); automatically empty after
/// reboot and explicitly wiped on session lock via [`Self::reset_on_lock`].
#[derive(Clone, Debug)]
pub(crate) struct ContractRuntimeState {
    pub(crate) contracts: Vec<AgentContract>,
    pub(crate) next_contract_id: u64,
    pub(crate) ledger: ReceiptLedger,
    pub(crate) deploy_targets: BTreeMap<String, MockDeployTarget>,
    pub(crate) autonomy: AutonomyState,
    pub(crate) intents: IntentRuntimeState,
    pub(crate) living_objects: LivingObjectRuntimeState,
    pub(crate) decision_focus: DecisionFocusRuntimeState,
    pub(crate) spaces: SpacesRuntimeState,
    pub(crate) ecosystem: EcosystemRuntimeState,
    pub(crate) lock_reset_epoch: u64,
}

impl Default for ContractRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

impl ContractRuntimeState {
    pub fn new() -> Self {
        Self {
            contracts: Vec::new(),
            next_contract_id: 1,
            ledger: ReceiptLedger::new(),
            deploy_targets: BTreeMap::new(),
            autonomy: AutonomyState::new_with_defaults(0, SupplyChainFingerprint::default()),
            intents: IntentRuntimeState::new(),
            living_objects: LivingObjectRuntimeState::new(),
            decision_focus: DecisionFocusRuntimeState::default(),
            spaces: SpacesRuntimeState::default(),
            ecosystem: EcosystemRuntimeState::new(),
            lock_reset_epoch: 0,
        }
    }

    /// Wipes all in-memory contracts, proof receipts, and mock deploy targets on session lock,
    /// returning autonomy safely to `Manual` mode while preserving declined recommendations.
    pub fn reset_on_lock(&mut self) {
        self.contracts.clear();
        self.ledger.clear();
        self.deploy_targets.clear();
        let _ = self.autonomy.switch_to_manual_mode();
        let _ = self.intents.suspend_on_lock();
        self.living_objects.reset_on_lock();
        self.decision_focus.reset_on_lock();
        self.spaces.reset_on_lock();
        self.ecosystem.reset_on_lock();
        self.lock_reset_epoch = self.lock_reset_epoch.saturating_add(1);
    }

    /// Cancels all `Approved`/`Active` contracts while preserving completed external effects,
    /// and immediately revokes delegated autonomy to `Manual` mode.
    pub fn cancel_all_active(&mut self, reason: &str, tick: u64) -> u64 {
        let _ = self.autonomy.revoke_immediately(tick, reason);
        let _ = self.intents.suspend_all_active(reason, tick);
        self.living_objects.revoke_all();
        self.spaces.fence_all_active(reason);
        self.ecosystem.cancel_all_active(reason);
        let mut count = 0u64;
        for c in &mut self.contracts {
            if c.status.allows_dispatch() && c.cancel_midway(reason, tick).is_ok() {
                count = count.saturating_add(1);
            }
        }
        count
    }

    pub fn alloc_contract_id(&mut self) -> u64 {
        let id = self.next_contract_id.max(1);
        self.next_contract_id = id.saturating_add(1).max(1);
        id
    }

    pub fn insert_contract(&mut self, contract: AgentContract) {
        if self.contracts.len() >= MAX_RETAINED_CONTRACTS {
            self.contracts.remove(0);
        }
        self.contracts.push(contract);
    }

    pub fn get(&self, id: u64) -> Option<&AgentContract> {
        self.contracts.iter().find(|c| c.contract_id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut AgentContract> {
        self.contracts.iter_mut().find(|c| c.contract_id == id)
    }
}

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Returns the `service:agent` RBus action descriptors for `#308`, `#309`, `#263`, and `#255`.
pub(crate) fn contract_and_receipt_action_descs() -> Vec<ActionDesc> {
    let mut actions = vec![
        ActionDesc {
            name: String::from("contract_create"),
            description: String::from(
                "Create a versioned Draft pre-mission contract or derive a narrowed subagent contract",
            ),
            required_action: ActionMask::CREATE,
            params: vec![
                p(
                    "objective",
                    ParamType::Str,
                    true,
                    "Mission objective summary",
                ),
                p("actor", ParamType::Str, true, "Target agent actor name"),
                p(
                    "actor_kind",
                    ParamType::Str,
                    false,
                    "external_mcp|internal_assistant|custom",
                ),
                p(
                    "target_revision",
                    ParamType::Str,
                    false,
                    "Pinned target revision (required for root)",
                ),
                p(
                    "plan_digest",
                    ParamType::Str,
                    false,
                    "Optional 64-hex SHA-256 plan digest",
                ),
                p(
                    "steps",
                    ParamType::Str,
                    false,
                    "Optional list/CSV of planned step IDs",
                ),
                p(
                    "time_limit_ms",
                    ParamType::U64,
                    true,
                    "Finite contract time limit in ms",
                ),
                p(
                    "currency",
                    ParamType::Str,
                    false,
                    "ISO currency code (default EUR)",
                ),
                p(
                    "spend_ceiling_minor",
                    ParamType::U64,
                    true,
                    "Spend cap in minor units (cents)",
                ),
                p(
                    "readable_scopes",
                    ParamType::Str,
                    false,
                    "Allowed read scopes (list or CSV)",
                ),
                p(
                    "writable_scopes",
                    ParamType::Str,
                    false,
                    "Allowed write scopes (list or CSV)",
                ),
                p(
                    "allowed_hosts",
                    ParamType::Str,
                    false,
                    "Allowed destination hosts (list or CSV)",
                ),
                p(
                    "allowed_effects",
                    ParamType::Str,
                    false,
                    "Allowed effect labels (list or CSV)",
                ),
                p(
                    "exclusions",
                    ParamType::Str,
                    false,
                    "Explicit path/host/effect exclusions",
                ),
                p(
                    "success_checks",
                    ParamType::Str,
                    false,
                    "Verification criteria (list or CSV)",
                ),
                p(
                    "recovery_limits",
                    ParamType::Str,
                    false,
                    "Recovery/abort rules (list or CSV)",
                ),
                p(
                    "irreversible_actions",
                    ParamType::Str,
                    false,
                    "Irreversible effects (list or CSV)",
                ),
                p(
                    "affected_recipients",
                    ParamType::Str,
                    false,
                    "External recipients (list or CSV)",
                ),
                p(
                    "unresolved_requirements",
                    ParamType::Str,
                    false,
                    "Open items blocking approval",
                ),
                p(
                    "parent_contract_id",
                    ParamType::U64,
                    false,
                    "Derive narrowed subagent contract",
                ),
            ],
        },
        ActionDesc {
            name: String::from("contract_approve"),
            description: String::from(
                "Admin: approve a reviewed Draft pre-mission contract so narrowed dispatch may start",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                p(
                    "contract_id",
                    ParamType::U64,
                    true,
                    "Contract ID to approve",
                ),
                p(
                    "resolve_requirements",
                    ParamType::Bool,
                    false,
                    "Clear unresolved requirements before approval",
                ),
            ],
        },
        ActionDesc {
            name: String::from("contract_preview"),
            description: String::from(
                "Render plain-language preview from the exact enforced contract intersected with effective policy",
            ),
            required_action: ActionMask::READ,
            params: vec![
                p(
                    "contract_id",
                    ParamType::U64,
                    true,
                    "Contract ID to preview",
                ),
                p(
                    "include_receipts",
                    ParamType::Bool,
                    false,
                    "Include contract-vs-receipts comparison",
                ),
                p(
                    "policy_text",
                    ParamType::Str,
                    false,
                    "Optional explicit policy text override",
                ),
            ],
        },
        ActionDesc {
            name: String::from("contract_check"),
            description: String::from(
                "Evaluate narrowing-only dispatch intersection across contract, /etc/agents/policy, and live grants",
            ),
            required_action: ActionMask::READ,
            params: vec![
                p("contract_id", ParamType::U64, true, "Contract ID to check"),
                p(
                    "action",
                    ParamType::Str,
                    true,
                    "Concrete ADR-0002 action name",
                ),
                p(
                    "scope",
                    ParamType::Str,
                    true,
                    "Target workspace path or service:<name>",
                ),
                p("effect", ParamType::Str, true, "Planned effect identifier"),
                p(
                    "current_target_revision",
                    ParamType::Str,
                    true,
                    "Observed current target revision",
                ),
                p(
                    "current_plan_digest",
                    ParamType::Str,
                    false,
                    "Observed 64-hex SHA-256 plan digest",
                ),
                p("host", ParamType::Str, false, "Optional destination host"),
                p(
                    "estimated_cost_minor",
                    ParamType::U64,
                    false,
                    "Projected cost in minor currency units",
                ),
                p(
                    "subject_pid",
                    ParamType::U64,
                    false,
                    "Subject PID (admin for other PIDs)",
                ),
                p(
                    "actor",
                    ParamType::Str,
                    false,
                    "Override actor name to test",
                ),
                p(
                    "actor_kind",
                    ParamType::Str,
                    false,
                    "Override actor kind to test",
                ),
                p(
                    "policy_text",
                    ParamType::Str,
                    false,
                    "Optional explicit policy text override",
                ),
            ],
        },
        ActionDesc {
            name: String::from("contract_amend"),
            description: String::from(
                "Admin: apply an explicitly reviewed contract amendment bumping version and recording history",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                p("contract_id", ParamType::U64, true, "Contract ID to amend"),
                p("reviewer", ParamType::Str, true, "Human reviewer identity"),
                p(
                    "reason",
                    ParamType::Str,
                    true,
                    "Reviewed amendment rationale",
                ),
                p(
                    "add_hosts",
                    ParamType::Str,
                    false,
                    "Additional approved hosts",
                ),
                p(
                    "add_readable_scopes",
                    ParamType::Str,
                    false,
                    "Additional readable scopes",
                ),
                p(
                    "add_writable_scopes",
                    ParamType::Str,
                    false,
                    "Additional writable scopes",
                ),
                p(
                    "add_effects",
                    ParamType::Str,
                    false,
                    "Additional allowed effects",
                ),
                p(
                    "new_spend_ceiling_minor",
                    ParamType::U64,
                    false,
                    "Updated spend ceiling in minor units",
                ),
                p(
                    "new_time_limit_ms",
                    ParamType::U64,
                    false,
                    "Updated finite time limit in ms",
                ),
                p(
                    "new_target_revision",
                    ParamType::Str,
                    false,
                    "Updated pinned target revision",
                ),
                p(
                    "new_plan_digest",
                    ParamType::Str,
                    false,
                    "Updated 64-hex SHA-256 plan digest",
                ),
            ],
        },
        ActionDesc {
            name: String::from("contract_cancel"),
            description: String::from(
                "Cancel pending contract work and block new dispatch while preserving completed external effects",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("contract_id", ParamType::U64, true, "Contract ID to cancel"),
                p(
                    "reason",
                    ParamType::Str,
                    false,
                    "Optional cancellation reason",
                ),
            ],
        },
        ActionDesc {
            name: String::from("receipt_record"),
            description: String::from(
                "Record a versioned proof receipt, deterministic verifier observation, skipped step, staleness invalidation, or compensation",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p(
                    "operation_id",
                    ParamType::Str,
                    false,
                    "Unique operation identifier",
                ),
                p(
                    "skipped",
                    ParamType::Bool,
                    false,
                    "Record a separate SkippedStepRecord",
                ),
                p(
                    "contract_id",
                    ParamType::U64,
                    false,
                    "Optional contract ID to link spend/effects",
                ),
                p("mission_id", ParamType::U64, false, "Optional mission ID"),
                p("step_id", ParamType::Str, false, "Step identifier"),
                p("attempt", ParamType::U64, false, "Attempt number (>=1)"),
                p("actor", ParamType::Str, false, "Actor identifier"),
                p(
                    "authorized_target",
                    ParamType::Str,
                    false,
                    "Authorized target path/service",
                ),
                p(
                    "input_revision",
                    ParamType::Str,
                    false,
                    "Input revision before effect",
                ),
                p(
                    "expected_effect",
                    ParamType::Str,
                    false,
                    "Expected effect description",
                ),
                p(
                    "model_statement",
                    ParamType::Str,
                    false,
                    "Untrusted model claim (never verifies)",
                ),
                p(
                    "verifier",
                    ParamType::Str,
                    false,
                    "file_change|build_exit_status|test_result|mock_deploy",
                ),
                p(
                    "expected_revision",
                    ParamType::Str,
                    false,
                    "Expected target revision for file_change",
                ),
                p(
                    "observed_revision",
                    ParamType::Str,
                    false,
                    "Observed revision for verifier",
                ),
                p(
                    "request_accepted",
                    ParamType::Bool,
                    false,
                    "Whether destination accepted request",
                ),
                p(
                    "exit_code",
                    ParamType::Str,
                    false,
                    "Observed build exit code",
                ),
                p(
                    "artifact_observed",
                    ParamType::Bool,
                    false,
                    "Whether expected build artifact exists",
                ),
                p(
                    "tests_passed",
                    ParamType::U64,
                    false,
                    "Observed passed test count",
                ),
                p(
                    "tests_failed",
                    ParamType::U64,
                    false,
                    "Observed failed test count",
                ),
                p(
                    "tests_skipped",
                    ParamType::U64,
                    false,
                    "Observed skipped test count",
                ),
                p(
                    "observed_run",
                    ParamType::Bool,
                    false,
                    "Whether test execution was observed",
                ),
                p(
                    "deploy_service",
                    ParamType::Str,
                    false,
                    "Mock deploy target service name",
                ),
                p(
                    "has_status_endpoint",
                    ParamType::Bool,
                    false,
                    "Whether deploy target exposes status endpoint",
                ),
                p(
                    "target_revision",
                    ParamType::Str,
                    false,
                    "Target revision for mock_deploy",
                ),
                p(
                    "compensate_receipt_id",
                    ParamType::U64,
                    false,
                    "Original receipt ID being compensated",
                ),
                p(
                    "invalidate_target_revision",
                    ParamType::Str,
                    false,
                    "Mark earlier target receipts historical_stale",
                ),
                p(
                    "detail",
                    ParamType::Str,
                    false,
                    "Optional observation or skip reason detail",
                ),
                p(
                    "cost_minor",
                    ParamType::U64,
                    false,
                    "Optional spend amount to record on contract_id",
                ),
            ],
        },
        ActionDesc {
            name: String::from("receipt_reconcile"),
            description: String::from(
                "Reconcile an existing operation_id via destination status endpoint without duplicate dispatch",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p(
                    "operation_id",
                    ParamType::Str,
                    true,
                    "Operation ID to reconcile",
                ),
                p(
                    "deploy_service",
                    ParamType::Str,
                    false,
                    "Destination deploy service name",
                ),
                p(
                    "has_status_endpoint",
                    ParamType::Bool,
                    false,
                    "Endpoint capability if not yet registered",
                ),
                p(
                    "prepare_retry",
                    ParamType::Bool,
                    false,
                    "Validate whether retry is permitted",
                ),
                p(
                    "human_confirmed_retry",
                    ParamType::Bool,
                    false,
                    "Explicit human confirmation for Unknown retry",
                ),
            ],
        },
        ActionDesc {
            name: String::from("receipt_export"),
            description: String::from(
                "Export strictly redacted proof receipts, CLI summary, and optional contract-vs-receipts comparison",
            ),
            required_action: ActionMask::READ,
            params: vec![
                p(
                    "contract_id",
                    ParamType::U64,
                    false,
                    "Optional contract ID for comparison",
                ),
                p(
                    "mission_id",
                    ParamType::U64,
                    false,
                    "Optional mission ID filter",
                ),
            ],
        },
    ];
    actions.extend(living_object_action_descs());
    actions.extend(decision_focus_action_descs());
    actions.extend(spaces_actions());
    actions
}

fn living_object_action_descs() -> Vec<ActionDesc> {
    let spec = |name: &str, desc: &str, required_action: ActionMask, raw: &str| ActionDesc {
        name: String::from(name),
        description: String::from(desc),
        required_action,
        params: raw
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|tok| {
                let mut it = tok.split(':');
                let n = it.next().unwrap_or("");
                let kind = match it.next().unwrap_or("s") {
                    "u" => ParamType::U64,
                    "b" => ParamType::Bool,
                    _ => ParamType::Str,
                };
                p(n, kind, it.next() == Some("1"), n)
            })
            .collect(),
    };
    vec![
        spec(
            "object_discover",
            "Metadata-only living object action discovery (0 content bytes sent)",
            ActionMask::READ,
            "filename:s:1,path:s:0,sample:s:0,byte_len:u:0,selection_count:u:0,allow_remote:b:0",
        ),
        spec(
            "object_offer_create",
            "Create frozen ObjectOffer with outbound DLP and local-vs-remote separation",
            ActionMask::CREATE,
            "source_app:s:1,source_path:s:1,source_revision:s:1,representation:s:1,purpose:s:1,\
             recipient:s:1,payload:s:1,destination:s:0,max_bytes:u:0,ttl_ticks:u:0,mode:s:0,\
             explicit_live_opt_in:b:0,explicit_recursive_opt_in:b:0,allow_write_patch:b:0",
        ),
        spec(
            "object_offer_preview",
            "Preview exact ObjectOffer payload or anchored patch diff under live grants and DLP",
            ActionMask::READ,
            "offer_id:u:1,patch_id:s:0,expected_revision:s:0,start_line:u:0,original_excerpt:s:0,\
             replacement:s:0,current_document:s:0,current_revision:s:0,rationale:s:0",
        ),
        spec(
            "object_offer_apply",
            "Apply or reject AnchoredPatch after live grant, inbound DLP, and conflict checks",
            ActionMask::WRITE,
            "offer_id:u:1,patch_id:s:1,expected_revision:s:1,start_line:u:1,original_excerpt:s:1,\
             replacement:s:1,current_document:s:0,current_revision:s:0,rationale:s:0,\
             decision:s:0,write_vfs:b:0",
        ),
        spec(
            "object_offer_revoke",
            "Immediately revoke an active ObjectOffer so further previews or applies fail closed",
            ActionMask::WRITE,
            "offer_id:u:1,reason:s:0",
        ),
    ]
}

pub(crate) fn kv(key: &str, val: Value) -> (String, Value) {
    (String::from(key), val)
}

pub(crate) fn sv(val: &str) -> Value {
    Value::Str(String::from(val))
}

pub(crate) fn parse_string_list(req: &CallRequest, key: &str) -> Result<Vec<String>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_string_list",
                    ));
                };
                if !s.trim().is_empty() {
                    out.push(String::from(s.trim()));
                }
            }
            Ok(out)
        }
        Some(Value::Str(csv)) => Ok(csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()),
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_string_list",
        )),
    }
}

pub(crate) fn parse_bool_arg(
    req: &CallRequest,
    key: &str,
    default: bool,
) -> Result<bool, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_bool_argument",
        )),
    }
}

pub(crate) fn parse_u64_arg(req: &CallRequest, key: &str) -> Result<Option<u64>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(n)) => Ok(Some(*n)),
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_u64_argument",
        )),
    }
}

pub(crate) fn parse_i32_arg(req: &CallRequest, key: &str) -> Result<Option<i32>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(n)) => i32::try_from(*n)
            .map(Some)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_exit_code")),
        Some(Value::Str(s)) => s
            .trim()
            .parse::<i32>()
            .map(Some)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_exit_code")),
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_exit_code",
        )),
    }
}

pub(crate) fn parse_hex_digest32(raw: &str) -> Result<[u8; 32], ExecFailure> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_plan_digest",
        ));
    }
    let mut out = [0u8; 32];
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0])
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_plan_digest"))?;
        let lo = hex_nibble(chunk[1])
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_plan_digest"))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn parse_concrete_action(raw: &str) -> Result<ActionMask, ExecFailure> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "discover" => Ok(ActionMask::DISCOVER),
        "read" => Ok(ActionMask::READ),
        "write" => Ok(ActionMask::WRITE),
        "create" => Ok(ActionMask::CREATE),
        "delete" => Ok(ActionMask::DELETE),
        "snapshot" => Ok(ActionMask::SNAPSHOT),
        "rollback" => Ok(ActionMask::ROLLBACK),
        "exec" => Ok(ActionMask::EXEC),
        "audit_read" => Ok(ActionMask::AUDIT_READ),
        "admin" => Ok(ActionMask::ADMIN),
        "low" | "medium" | "high" | "total" | "all" | "*" => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "coarse_tier_forbidden",
        )),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_action",
        )),
    }
}

pub(crate) fn parse_policy_scope_arg(raw: &str) -> Result<PolicyScope, ExecFailure> {
    let trimmed = raw.trim();
    if let Some(svc) = trimmed.strip_prefix("service:") {
        if !is_valid_service_name(svc) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_scope",
            ));
        }
        return Ok(PolicyScope::Service(String::from(svc)));
    }
    let norm = normalize_workspace_path(trimmed).map_err(ExecFailure::from_err)?;
    if norm == "/vault" || norm.starts_with("/vault/") {
        return Err(ExecFailure::with_detail(
            RBusError::Denied,
            "vault_scope_forbidden",
        ));
    }
    Ok(PolicyScope::Workspace(norm))
}

pub(crate) fn map_contract_err(err: ContractError) -> ExecFailure {
    let rbus_err = match err {
        ContractError::VaultScopeForbidden
        | ContractError::PolicyDenied
        | ContractError::GrantDenied
        | ContractError::ExcludedByContract
        | ContractError::ScopeDenied
        | ContractError::HostDenied
        | ContractError::EffectDenied
        | ContractError::ContractCancelled
        | ContractError::ActorMismatch => RBusError::Denied,
        ContractError::StaleTargetRevision | ContractError::StalePlanDigest => RBusError::Conflict,
        _ => RBusError::Invalid,
    };
    ExecFailure::with_detail(rbus_err, err.code())
}

pub(crate) fn map_receipt_err(err: ReceiptError) -> ExecFailure {
    let rbus_err = match err {
        ReceiptError::ReceiptNotFound => RBusError::NotFound,
        ReceiptError::RetryBlockedRequiresHumanConfirmation => RBusError::Denied,
        ReceiptError::DuplicateOperationId | ReceiptError::AlreadyReverted => RBusError::Conflict,
        _ => RBusError::Invalid,
    };
    ExecFailure::with_detail(rbus_err, err.code())
}

/// Computes the concrete intersection between a contract's scopes and effective `/etc/agents/policy`
/// rules so CLI and desktop previews always reflect the real narrowed authority.
pub(crate) fn effective_policy_narrowed_scopes(
    contract: &AgentContract,
    policy: &AgentPolicy,
) -> Vec<String> {
    let rules = policy.matching_rules(&contract.actor, contract.actor_kind);
    let mut effective = Vec::new();
    for scope in contract
        .readable_scopes
        .iter()
        .chain(contract.writable_scopes.iter())
    {
        let covered = rules.iter().any(|rule| match &rule.scope {
            PolicyScope::Workspace(dir) if !scope.starts_with("service:") => {
                path_within_scope(scope, dir)
            }
            PolicyScope::Service(svc) => {
                scope == &format!("service:{svc}")
                    || (svc == "mission"
                        && (scope == "/missions" || scope.starts_with("/missions/")))
            }
            _ => false,
        });
        if covered && !effective.iter().any(|s| s == scope) {
            effective.push(scope.clone());
        }
    }
    effective
}

pub(crate) fn encode_str_list(items: &[String]) -> Value {
    Value::List(
        items
            .iter()
            .map(|s| Value::Str(redact_sensitive_text(s)))
            .collect(),
    )
}

pub(crate) fn encode_contract(c: &AgentContract) -> Value {
    let effects: Vec<Value> = c
        .completed_effects
        .iter()
        .map(|e| {
            Value::Map(vec![
                kv("operation_id", sv(&redact_sensitive_text(&e.operation_id))),
                kv("target", sv(&redact_sensitive_text(&e.target))),
                kv("effect", sv(&redact_sensitive_text(&e.effect))),
                kv("receipt_id", e.receipt_id.map_or(Value::Null, Value::U64)),
                kv("completed_tick", Value::U64(e.completed_tick)),
            ])
        })
        .collect();
    Value::Map(vec![
        kv("schema_version", sv(&c.schema_version)),
        kv("contract_id", Value::U64(c.contract_id)),
        kv(
            "parent_contract_id",
            c.parent_contract_id.map_or(Value::Null, Value::U64),
        ),
        kv("version", Value::U64(u64::from(c.version))),
        kv("status", sv(c.status.as_str())),
        kv("plan_digest", sv(&hex_encode_digest(&c.plan_digest))),
        kv(
            "target_revision",
            sv(&redact_sensitive_text(&c.target_revision)),
        ),
        kv("objective", sv(&redact_sensitive_text(&c.objective))),
        kv("actor", sv(&redact_sensitive_text(&c.actor))),
        kv("actor_kind", sv(c.actor_kind.as_str())),
        kv("time_limit_ms", Value::U64(c.time_limit_ms)),
        kv("currency", sv(&c.currency)),
        kv("spend_ceiling_minor", Value::U64(c.spend_ceiling_minor)),
        kv("spent_minor", Value::U64(c.spent_minor)),
        kv("readable_scopes", encode_str_list(&c.readable_scopes)),
        kv("writable_scopes", encode_str_list(&c.writable_scopes)),
        kv("allowed_hosts", encode_str_list(&c.allowed_hosts)),
        kv("allowed_effects", encode_str_list(&c.allowed_effects)),
        kv("exclusions", encode_str_list(&c.exclusions)),
        kv("success_checks", encode_str_list(&c.success_checks)),
        kv("recovery_limits", encode_str_list(&c.recovery_limits)),
        kv(
            "irreversible_actions",
            encode_str_list(&c.irreversible_actions),
        ),
        kv(
            "affected_recipients",
            encode_str_list(&c.affected_recipients),
        ),
        kv(
            "unresolved_requirements",
            encode_str_list(&c.unresolved_requirements),
        ),
        kv("amendment_count", Value::U64(c.amendments.len() as u64)),
        kv("pending_step_ids", encode_str_list(&c.pending_step_ids)),
        kv("cancelled_step_ids", encode_str_list(&c.cancelled_step_ids)),
        kv("completed_effects", Value::List(effects)),
    ])
}

pub(crate) fn encode_receipt_redacted(raw: &ProofReceipt) -> Value {
    let r = redact_receipt(raw);
    let obs = match r.destination_observation {
        Some(o) => Value::Map(vec![
            kv("service_name", sv(&o.service_name)),
            kv("observed_state", sv(&o.observed_state)),
            kv(
                "observed_revision",
                o.observed_revision.map_or(Value::Null, Value::Str),
            ),
            kv(
                "status_code",
                o.status_code
                    .map_or(Value::Null, |c| Value::Str(format!("{c}"))),
            ),
            kv("detail", sv(&o.detail)),
        ]),
        None => Value::Null,
    };
    Value::Map(vec![
        kv("schema_version", sv(&r.schema_version)),
        kv("receipt_id", Value::U64(r.receipt_id)),
        kv("operation_id", sv(&r.operation_id)),
        kv("mission_id", r.mission_id.map_or(Value::Null, Value::U64)),
        kv("step_id", sv(&r.step_id)),
        kv("attempt", Value::U64(u64::from(r.attempt))),
        kv("actor", sv(&r.actor)),
        kv("authorized_target", sv(&r.authorized_target)),
        kv("input_revision", sv(&r.input_revision)),
        kv("started_tick", Value::U64(r.started_tick)),
        kv(
            "completed_tick",
            r.completed_tick.map_or(Value::Null, Value::U64),
        ),
        kv("expected_effect", sv(&r.expected_effect)),
        kv("verification_method", sv(r.verification_method.as_str())),
        kv("state", sv(r.state.as_str())),
        kv(
            "model_statement",
            r.model_statement.map_or(Value::Null, Value::Str),
        ),
        kv("destination_observation", obs),
        kv(
            "original_outcome",
            r.original_outcome.map_or(Value::Null, |s| sv(s.as_str())),
        ),
        kv(
            "compensation_receipt_id",
            r.compensation_receipt_id.map_or(Value::Null, Value::U64),
        ),
        kv("historical_stale", Value::Bool(r.historical_stale)),
        kv(
            "dependent_work_paused",
            Value::Bool(r.dependent_work_paused),
        ),
        kv(
            "requires_human_confirmation_before_retry",
            Value::Bool(r.requires_human_confirmation_before_retry),
        ),
    ])
}

pub(crate) fn encode_skipped_redacted(s: &SkippedStepRecord) -> Value {
    Value::Map(vec![
        kv("step_id", sv(&redact_sensitive_text(&s.step_id))),
        kv("reason", sv(&redact_sensitive_text(&s.reason))),
        kv("tick", Value::U64(s.tick)),
    ])
}

const MAX_RETAINED_OFFERS: usize = 64;
const DEFAULT_OFFER_TTL_TICKS: u64 = 6_000;

#[derive(Clone, Debug)]
pub(crate) struct StoredOffer {
    pub(crate) offer: ObjectOffer,
    pub(crate) owner: SubjectId,
}

/// Strictly RAM-only broker runtime state for Living Objects and active `ObjectOffer`s.
#[derive(Clone, Debug)]
pub(crate) struct LivingObjectRuntimeState {
    pub(crate) registry: LivingObjectRegistry,
    pub(crate) offers: BTreeMap<u64, StoredOffer>,
    pub(crate) next_offer_id: u64,
    pub(crate) dlp: DlpGate,
}

impl LivingObjectRuntimeState {
    pub fn new() -> Self {
        Self {
            registry: LivingObjectRegistry::with_builtin_handlers(),
            offers: BTreeMap::new(),
            next_offer_id: 1,
            dlp: DlpGate::new(),
        }
    }
    pub fn reset_on_lock(&mut self) {
        self.offers.clear();
    }
    pub fn revoke_all(&mut self) {
        self.offers.values_mut().for_each(|s| s.offer.revoke());
    }
    pub fn revoke_subject_offers(&mut self, subject: SubjectId) {
        for s in self.offers.values_mut().filter(|s| s.owner == subject) {
            s.offer.revoke();
        }
    }
    pub fn alloc_offer_id(&mut self) -> u64 {
        let id = self.next_offer_id.max(1);
        self.next_offer_id = id.saturating_add(1).max(1);
        id
    }
    pub fn insert_offer(&mut self, offer: ObjectOffer, owner: SubjectId) {
        if self.offers.len() >= MAX_RETAINED_OFFERS
            && let Some(&k) = self.offers.keys().next()
        {
            self.offers.remove(&k);
        }
        self.offers
            .insert(offer.offer_id, StoredOffer { offer, owner });
    }
    pub fn get(&self, id: u64) -> Option<&StoredOffer> {
        self.offers.get(&id)
    }
}

pub(crate) fn map_offer_err(err: OfferError) -> ExecFailure {
    let rbus = match err {
        OfferError::OfferRevoked => RBusError::Revoked,
        OfferError::ProtectedPathExcluded
        | OfferError::RemoteDisclosureDenied
        | OfferError::LocalAccessDenied
        | OfferError::ScopeNotAuthorized
        | OfferError::OutboundDlpBlocked
        | OfferError::InboundDlpBlocked
        | OfferError::PatchWriteNotAllowed => RBusError::Denied,
        OfferError::OfferExpired => RBusError::Conflict,
        _ => RBusError::Invalid,
    };
    ExecFailure::with_detail(rbus, err.code())
}

pub(crate) fn parse_usize_arg(
    req: &CallRequest,
    key: &str,
    default: usize,
) -> Result<usize, ExecFailure> {
    Ok(parse_u64_arg(req, key)?
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(default))
}

pub(crate) fn build_offer_from_req(
    offer_id: u64,
    req: &CallRequest,
    tick: u64,
) -> Result<ObjectOffer, ExecFailure> {
    let inv = |d: &'static str| ExecFailure::with_detail(RBusError::Invalid, d);
    let rep = OfferRepresentation::parse(require_str_arg(req, "representation")?)
        .ok_or_else(|| inv("invalid_representation"))?;
    let dest = optional_str_arg(req, "destination")?
        .map_or(Ok(OfferDestination::LocalAgent), |r| {
            OfferDestination::parse(r).ok_or_else(|| inv("invalid_destination"))
        })?;
    let mode = optional_str_arg(req, "mode")?.map_or(Ok(OfferMode::FrozenReadOnly), |r| {
        OfferMode::parse(r).ok_or_else(|| inv("invalid_mode"))
    })?;
    let patch_ok = parse_bool_arg(req, "allow_write_patch", false)?;
    let ttl = parse_u64_arg(req, "ttl_ticks")?.unwrap_or(DEFAULT_OFFER_TTL_TICKS);
    ObjectOffer::new(NewObjectOfferParams {
        offer_id,
        source_app: String::from(require_str_arg(req, "source_app")?),
        source_path: String::from(require_str_arg(req, "source_path")?),
        source_revision: String::from(require_str_arg(req, "source_revision")?),
        representation: rep,
        purpose: String::from(require_str_arg(req, "purpose")?),
        recipient: String::from(require_str_arg(req, "recipient")?),
        destination: dest,
        created_tick: tick,
        expires_tick: tick.saturating_add(ttl),
        max_bytes: parse_usize_arg(req, "max_bytes", MAX_OFFER_BYTES)?,
        allowed_ops: if patch_ok {
            ActionMask::READ | ActionMask::WRITE
        } else {
            ActionMask::READ
        },
        mode,
        explicit_live_opt_in: parse_bool_arg(req, "explicit_live_opt_in", false)?,
        explicit_recursive_opt_in: parse_bool_arg(req, "explicit_recursive_opt_in", false)?,
        frozen_payload: String::from(require_str_arg(req, "payload")?),
        stripped_omissions: Vec::new(),
    })
    .map_err(map_offer_err)
}

pub(crate) fn parse_anchored_patch_req(
    req: &CallRequest,
    offer_id: u64,
    path: &str,
    pid: &str,
) -> Result<AnchoredPatch, ExecFailure> {
    let start_line = parse_usize_arg(req, "start_line", 0)?;
    if start_line == 0 {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_start_line",
        ));
    }
    Ok(AnchoredPatch {
        schema_version: String::from(OBJECT_OFFER_SCHEMA),
        patch_id: String::from(pid),
        offer_id,
        target_path: String::from(path),
        expected_revision: String::from(require_str_arg(req, "expected_revision")?),
        worker_actor: String::from("agent-worker"),
        rationale: String::from(optional_str_arg(req, "rationale")?.unwrap_or("anchored patch")),
        hunks: vec![PatchHunk {
            hunk_id: String::from("h1"),
            start_line,
            original_excerpt: String::from(require_str_arg(req, "original_excerpt")?),
            replacement: String::from(require_str_arg(req, "replacement")?),
        }],
    })
}

pub(crate) fn encode_picker_entry(e: &ActionPickerEntry) -> Value {
    let reason = e
        .disabled_reason
        .as_ref()
        .map_or(Value::Null, |r| sv(r.code()));
    Value::Map(vec![
        kv("keyboard_index", Value::U64(e.keyboard_index as u64)),
        kv("handler_id", sv(&e.handler_id)),
        kv("action_id", sv(&e.action_id)),
        kv("label", sv(&e.label)),
        kv("provider_identity", sv(&e.provider_identity)),
        kv("execution_badge", sv(e.execution_badge)),
        kv("effect_class", sv(e.effect_class.as_str())),
        kv(
            "confirmation_required",
            Value::Bool(e.confirmation_required),
        ),
        kv("enabled", Value::Bool(e.enabled)),
        kv("disabled_reason", reason),
        kv("is_default", Value::Bool(e.is_default)),
        kv("preview_summary", sv(&e.preview_summary)),
    ])
}
