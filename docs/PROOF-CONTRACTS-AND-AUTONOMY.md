<!-- SPDX-License-Identifier: Apache-2.0 -->

# Proof Receipts, Pre-Mission Contracts, and Autonomy Profiles (`M118`)

Engineering reference for the unified RusticOS Wave 1 / `M118` agent accountability and bounded autonomy stack covering `#308` (Proof Receipts), `#309` (Pre-Mission Agent Contracts), and `#311` (Autonomy Profiles / Policy Presets).

All modules are pure `#![no_std]` + `#![forbid(unsafe_code)]`, require zero third-party crates, operate 100% offline with zero AI/LLM dependencies, and preserve default and `--no-default-features` Clean Edition parity.

## Architectural Invariants

- **`ADR-0002` (Concrete Authority, Zero Coarse Tiers):** No `Low`/`Medium`/`High`/`Total` permission tier is ever accepted, rendered, or stored. Contracts only **narrow** existing `AgentPolicy` and live grants; autonomy presets compile strictly into concrete `PolicyRule` entries (`/etc/agents/policy`, `rustic-agent-policy-v1`); unresolved authority always defaults to **`Deny`**; active grants and queued jobs never revive across reboots.
- **`ADR-0005` (Clean Storage Separation):** Runtime contract and receipt state lives in RAM (`ContractRuntimeState`) and resets cleanly on lock/reboot without writing into `RusticFS` metadata sectors.
- **`ADR-0007` (Human-Origin Control Boundaries):** Exact-content approval, contract approval/amendment, preset activation, and immediate revocation remain explicit human control actions; model statements never authorize execution or confirm external completion.

## Unified `Contract -> Receipt -> Preset` Architecture

```mermaid
flowchart LR
    P["Autonomy Preset\n(rustic-autonomy-preset-v1)"] -->|"compile_preset_to_policy\n(concrete ADR-0002 rules)"| AP["AgentPolicy\n(/etc/agents/policy)"]
    AP -->|"narrowing-only\nintersection"| C["Pre-Mission Contract\n(rustic-contract-v1)"]
    C -->|"authorize_dispatch\n+ plan_digest + revision"| D["Bounded Execution\n(branch-only / exact approval)"]
    D -->|"4 deterministic verifiers\n+ destination reconciliation"| R["Proof Receipt\n(rustic-receipt-v1)"]
    R -->|"verified outcomes &\nreviewed errors"| REC["Scoped Recommendation\n(auto_expanded = false)"]
    REC -->|"explicit human edit\nor persisted decline"| P
```

| Layer | Issue | Primary Rust Module | Schema Version | Role in Pipeline |
| --- | --- | --- | --- | --- |
| **Pre-Mission Contracts** | `#309` | `crates/agent/src/contract.rs` | `rustic-contract-v1` | Freezes plan digest, target revision, budgets, scopes, hosts, exclusions, and irreversible actions before execution |
| **Proof Receipts** | `#308` | `crates/agent/src/receipts.rs` | `rustic-receipt-v1` | Separates untrusted model claims from destination-verified observations across 8 explicit lifecycle states |
| **Autonomy Profiles** | `#311` | `crates/agent/src/autonomy_presets.rs` (+ `evaluator`, `recommend`, `lifecycle`, `persist`) | `rustic-autonomy-preset-v1` / `rustic-autonomy-state-v1` | Reusable editable concrete rule presets, layered default-deny precedence, non-auto-expanding recommendations, and zero-stale-dispatch queues |

---

## 1. Proof Receipts (`#308`)

Implemented in `crates/agent/src/receipts.rs` (`RECEIPT_SCHEMA_VERSION = "rustic-receipt-v1"`).

### 1.1 Schema & Claim-vs-Observation Separation

Every `ProofReceipt` records:
- **Identity & binding:** `receipt_id`, `operation_id`, `mission_id`, `step_id`, `attempt`, `actor`, `authorized_target`, `input_revision`, `started_tick`, `completed_tick`, `expected_effect`, `verification_method`.
- **Untrusted claim vs authoritative evidence:** `model_statement: Option<String>` is stored strictly separate from `destination_observation: Option<DestinationObservation>` (`service_name`, `observed_state`, `observed_revision`, `status_code`, `detail`). A model claim alone can never transition a receipt to `Verified`.
- **Non-destructive history:** `SkippedStepRecord` (`step_id`, `reason`, `tick`) tracks omitted steps explicitly; compensation records `original_outcome: Option<ReceiptState>` and `compensation_receipt_id: Option<u64>` without erasing the original effect. Updating a tested target revision marks earlier receipts `historical_stale = true` while keeping their original `Verified` outcome and `input_revision` intact.

### 1.2 Eight Receipt States & Deterministic Reconciliation

| `ReceiptState` | Meaning |
| --- | --- |
| `Pending` | Operation recorded, not yet dispatched |
| `Running` | Execution currently in flight |
| `ExecutedUnverified` | Request accepted/dispatched, destination outcome not yet verified |
| `Verified` | Independent verifier confirmed the expected destination state and revision |
| `Failed` | Execution or verification deterministically failed |
| `PartiallyCompleted` | Subset of target effects succeeded; remaining effects incomplete |
| `Unknown` | Ambiguous transport/outcome without authoritative status check; dependent work paused |
| `Reverted` | Compensated/reverted with `original_outcome` and `compensation_receipt_id` preserved |

Four deterministic verifiers distinguish request acceptance from actual completion:
1. **File change verifier:** compares observed target revision against expected revision.
2. **Build exit status verifier:** checks concrete build termination status.
3. **Test result verifier:** records passed/failed/skipped counts pinned to the tested revision.
4. **External deploy target verifier (`MockDeployTarget`):**
   - `execute_with_dropped_response` + `reconcile_by_operation_id` queries an independent destination status endpoint to confirm completion **without** duplicate deployment (`dispatch_count == 1`).
   - Ambiguous responses with **no** independent status endpoint transition to `ReceiptState::Unknown`, set `dependent_work_paused = true` and `requires_human_confirmation_before_retry = true`, and refuse unsafe automatic retry.

### 1.3 Secret-Redacted Export & Summaries

`export_redacted_receipts` and `render_receipt_summary` strictly redact credentials and protected paths (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `/vault/...`) before rendering or exporting receipts.

---

## 2. Pre-Mission Agent Contracts (`#309`)

Implemented in `crates/agent/src/contract.rs` (`CONTRACT_SCHEMA_VERSION = "rustic-contract-v1"`).

### 2.1 Contract Structure & Unified Preview

`AgentContract` captures `contract_id`, `version`, `plan_digest: [u8; 32]`, `target_revision`, `objective`, `actor`, `time_limit_ms`, `currency` (e.g. `"EUR"`), `spend_ceiling_minor: u64` (integer minor units, e.g. `150` = €1.50), `spent_minor: u64`, `readable_scopes`, `writable_scopes`, `allowed_hosts`, `allowed_effects`, `exclusions`, `success_checks`, `recovery_limits`, `irreversible_actions`, `affected_recipients`, `unresolved_requirements`, `status` (`Draft` / `Approved` / `Active` / `Completed` / `Cancelled`), and `amendments: Vec<ContractAmendment>`.

- `render_contract_preview` renders a compact plain-language summary directly from the **same** enforced `AgentContract`, surfacing unresolved requirements, affected recipients, and irreversible actions so CLI and desktop previews always match runtime enforcement.
- `render_contract_vs_receipts` renders contracted outcomes side-by-side with actual `ProofReceipt` records.

### 2.2 Narrowing-Only Intersection, Stale Rejection & Subagent Propagation

- **Narrowing-only enforcement (`authorize_dispatch`):** intersects `AgentContract` with `AgentPolicy`, live grants, `plan_digest`, `target_revision`, remaining time/spend ceilings, scopes, hosts, and exclusions. A contract can **only narrow** existing authority — it can never authorize an operation forbidden by `AgentPolicy`.
- **Stale execution protection:** mutating the target revision or plan digest after approval causes `authorize_dispatch` to fail closed with `StaleTargetRevision` / `StalePlanDigest`.
- **Reviewed amendments:** expanding scope, adding hosts, or raising budgets requires explicit `apply_amendment(...)`, which increments `version` and appends an auditable `ContractAmendment`.
- **Subagent propagation (`derive_subagent_contract`):** child contracts receive strictly the remaining time/spend budgets and a subset of parent scopes and hosts; over-budget or unapproved-host child calls are rejected.
- **Midway cancellation (`cancel_midway`):** cancels pending work and blocks further dispatch while keeping already-completed external effects visible and un-erased.

---

## 3. Autonomy Profiles / Policy Presets (`#311`)

Implemented in `crates/agent/src/autonomy_presets.rs` with cohesive submodules:
- `crates/agent/src/autonomy_presets/evaluator.rs` — layered precedence evaluator & branch-vs-original enforcement
- `crates/agent/src/autonomy_presets/recommend.rs` — scoped non-auto-expanding recommendations
- `crates/agent/src/autonomy_presets/lifecycle.rs` — preview diffs, supply-chain change detection, `QueuedJobQueue`, `AutonomyState`
- `crates/agent/src/autonomy_presets/persist.rs` — deterministic zero-`serde` state persistence

### 3.1 Schema & Built-In Editable Starter Presets

- Preset schema: `AUTONOMY_PRESET_SCHEMA_VERSION = "rustic-autonomy-preset-v1"`.
- Persisted state schema: `AUTONOMY_STATE_SCHEMA_VERSION = "rustic-autonomy-state-v1"`.
- Each `AutonomyRule` specifies concrete `ADR-0002` fields: `rule_id`, `actor`, `actor_kind`, `resource_scope: PolicyScope`, `target_kind` (`BranchOnly`, `OriginalOnly`, `WorkspacePath`, `Service`), `actions: ActionMask`, optional `destination`, `effect_kind` (`DownloadSort`, `BranchCodeEdit`, `DraftCreate`, `ExternalSend`, `OriginalDelete`, `Custom`), mandatory finite `max_ttl_ms <= MAX_AGENT_TTL`, and `confirmation: RuleConfirmation` (`None`, `Required`, `Forbidden`).
- Two built-in editable starter presets (`built_in_starter_presets`):
  - `daily-workspace-assistant`: allows automatic download sorting (`/work/downloads`), branch-only code edits (`/missions/<id>/work/...`, strictly rejecting original `/work/...`), and draft creation (`/work/drafts`); enforces exact-content `Required` approval on external sends (`service:net -> mail.example.org`); and explicitly marks original-file deletion `Forbidden`.
  - `branch-coding-agent`: allows `ExternalMcp` read inspection of `/work` and branch-only code edits on `/missions/<id>/work/...`, while enforcing exact-content approval on outbound sends (`api.example.org`) and forbidding original-file deletion.

### 3.2 Strict `ADR-0002` Compilation (`compile_preset_to_policy`)

`compile_preset_to_policy` validates every preset and compiles exclusively into `AgentPolicy { rules: Vec<PolicyRule> }` that round-trips identically through `crate::policy::render_policy` / `parse_policy`:
- Rejects coarse tier keywords (`low`, `medium`, `high`, `total`, `tier`, `trust_level`, `permission_level`, `unrestricted`, `unlimited`, `infinite`).
- Rejects zero, expired, or `> MAX_AGENT_TTL` lifetimes on both rules and presets.
- Rejects wildcard scopes (`*`, `global`, `/`), wildcard actions (`ActionMask::ALL`), wildcard destinations, and `/vault` scopes.
- Rejects attempts to bypass `ConfirmationPolicy::Required` on `ExternalSend`, `ActionMask::ADMIN`, or `ActionMask::ROLLBACK`, and rejects any rule permitting `OriginalDelete` (`RuleConfirmation::Forbidden` rules intentionally emit **no** allowing `PolicyRule`).

### 3.3 Layered Precedence & Branch-vs-Original Enforcement

`resolve_effective_decision` and `evaluate_file_operation` evaluate overlapping layers in strict restrictive-wins precedence order:

1. **Unconditional `ADR-0002` floor (`GlobalPolicy`):** malformed paths, `/vault/...`, and `/missions/<id>/vault/...` always fail closed.
2. **`ManualOverride`:** `AutonomyMode::Manual` or an explicit manual override blocks automatic execution immediately.
3. **`GlobalPolicy` -> `OrgPolicy` -> `MissionLimit` -> `ParentGrant` -> `AutonomyPreset`:**
   - Any `Deny` wins over `RequireExactApproval` and `AllowAuto`, citing the highest-precedence denying `DecisionSource`.
   - When `require_live_parent_grant` is set, missing or expired parent grants deny with `DecisionSource::ParentGrant`.
   - Any `RequireExactApproval` wins over `AllowAuto`, citing the highest-precedence requiring `DecisionSource`.
   - When an active preset is attached, a broader outer layer or parent grant ceiling cannot silently bypass a narrower preset.
   - Any unresolved authority defaults strictly to **`DecisionVerdict::Deny`** with `DecisionSource::DefaultDeny`.
4. **Branch-vs-Original separation (`is_branch_target`, `extract_branch_logical_path`):** `TargetKind::BranchOnly` accepts canonical `/missions/<id>/work/...` paths (`id > 0`, no leading zeros, non-`/vault`) and rejects the exact same operation on original `/work/...` files.

### 3.4 Non-Auto-Expanding Recommendations & Reboot Persistence

- `generate_recommendation` analyzes `OutcomeSample` records (verified outcomes, reviewed errors, sample size, and recency window) for one explicit scope/action/effect.
- Every recommendation unconditionally returns `sample_size`, an explicit `uncertainty_note`, `requires_explicit_human_acceptance = true`, and `auto_expanded = false`. Sensitive effects (`ExternalSend`, `OriginalDelete`) and `/vault` are rejected outright.
- `AutonomyState::decline_recommendation` records the decline without modifying any preset or compiled policy. `serialize_autonomy_state` / `parse_autonomy_state` persist presets and declines across reboots while intentionally omitting ephemeral queued jobs and restoring safely into `AutonomyMode::Manual`.

### 3.5 Lifecycle, Supply-Chain & Zero-Stale-Dispatch Controls

- `preview_preset(current, candidate)` renders plain-language rule descriptions, `Added`/`Removed`/`Modified`/`Unchanged` diffs, sensitive guard callouts, and exact `render_policy` text.
- `detect_supply_chain_changes(prev, next)` detects `Provider`, `Tool`, and `Skill` digest/version updates and sets `requires_re_review = true`.
- `QueuedJobQueue` + `AutonomyState` enforce **zero stale dispatch**:
  - `switch_to_manual_mode` immediately cancels all queued jobs (`JobCancelReason::SwitchedToManualMode`).
  - `on_parent_grant_expired(grant_id)` immediately cancels all queued jobs bound to that grant (`JobCancelReason::ParentGrantExpired`).
  - `on_provider_changed` / `on_supply_chain_changed` immediately transitions affected queued jobs to `QueuedJobState::BlockedRequiresReview(...)`.
  - `check_expiration(now_tick)` deactivates expired presets, returns to `Manual` mode, and cancels expired jobs.
  - `revoke_immediately` and `reset_to_defaults` immediately clear/reset autonomy and cancel queued jobs; `dispatch_next` re-validates mode, fingerprint, expiration, and layered policy right before dispatching any job.

---

## 4. RBus `service:agent` Control Plane Actions

| Action (`service:agent`) | Required `ActionMask` | Backing Component & Responsibility |
| --- | --- | --- |
| `contract_create` | `CREATE` | `apps/rbus-broker/src/contract_ops.rs` — creates a `Draft` `rustic-contract-v1` record in RAM (`ContractRuntimeState`) |
| `contract_approve` | `ADMIN` | Approves/activates a contract pinned to `plan_digest` and `target_revision` |
| `contract_preview` | `READ` | Returns `render_contract_preview` + policy intersection summary for CLI/desktop parity |
| `contract_check` | `READ` | Evaluates `authorize_dispatch` against `AgentContract` + live `AgentPolicy` + grants |
| `contract_amend` | `ADMIN` | Applies reviewed `ContractAmendment` (bumping `version`) for scope/host/budget updates |
| `contract_cancel` | `WRITE` | Invokes `cancel_midway`, blocking future dispatch while retaining completed effects |
| `receipt_record` | `WRITE` | Records a `rustic-receipt-v1` entry with separated `model_statement` and `destination_observation` |
| `receipt_reconcile` | `WRITE` | Reconciles dropped/ambiguous operations by `operation_id` without duplicate dispatch |
| `receipt_export` | `READ` | Returns secret-redacted receipts and `render_contract_vs_receipts` comparison |
| `preset_list` | `READ` | `apps/rbus-broker/src/autonomy_ops.rs` — lists stored presets, active mode (`manual`/`delegated`), and declined recommendations |
| `preset_preview` | `READ` | Compiles a preset strictly via `compile_preset_to_policy` and returns plain-language lines, rule diffs, and `rustic-agent-policy-v1` text |
| `preset_activate` | `ADMIN` | Activates a validated preset or switches execution mode (`manual` cancels all queued jobs immediately) |
| `preset_evaluate` | `READ` | Evaluates `resolve_effective_decision` over active preset, mode, live `/etc/agents/policy`, and branch-vs-original enforcement (default-deny) |
| `preset_decline` | `ADMIN` | Records a human decline for a recommendation with zero privilege expansion (`auto_expanded: false`) |
| `preset_revoke` | `ADMIN` | Calls `revoke_immediately`, switching to `manual` and cancelling all queued jobs |
| `preset_reset` | `ADMIN` | Calls `reset_to_defaults`, restoring built-in editable starter presets in `manual` mode while keeping declines |

---

## 5. Reproducible Validation Commands

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# Formatting & strict lints
cargo fmt --all -- --check
cargo clippy -p rustic-agent --all-targets --locked -- -D warnings
cargo clippy -p rustic-agent -p rustic-rbus-broker --all-targets --locked -- -D warnings

# Unit & integration tests (including #308, #309, #311 suites)
cargo test -p rustic-agent --locked
cargo test -p rustic-rbus-broker --locked
cargo test -p rustic-rbus-broker --no-default-features --locked

# Repository modularity & architecture invariants
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```
