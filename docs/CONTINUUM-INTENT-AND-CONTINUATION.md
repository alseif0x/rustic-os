<!-- SPDX-License-Identifier: Apache-2.0 -->

# Continuum Persistent Intent & Predicate-Verified Continuation (`M120` / `#352`, `#312`)

Unified engineering reference for RusticOS Wave 2 / `M120` covering:

- **`#352` Persistent Intent (`crates/agent/src/intent.rs` + `intent/{store,codec,recovery}.rs`):** durable user objectives that survive process exits, worker handoffs, and VM reboots without persisting live grants or secrets, with strict 8-state lifecycle control, shared-service lease isolation, and receipt-gated completion.
- **`#312` Predicate-Verified Continuation (`crates/agent/src/intent/continuation.rs`, `WaitCheckpoint`):** event-driven zero-LLM wait checkpoints that separate raw event notifications from predicate verification, revalidate target identity, code revision, live authority, deadline, and budget before dispatch, and resume strictly once with plain-language explanations.
- **`service:agent` RBus Control Plane, Tests & `intent` Shell CLI (`apps/rbus-broker/src/intent_{schema,ops}.rs`, `crates/agent/tests/intent_continuation.rs`, `apps/shell/src/intent_cmds.rs`):** 9 typed `service:agent` actions and full shell parity.

All components are pure `#![no_std]` + `#![forbid(unsafe_code)]`, require zero new third-party crates, operate 100% offline with zero mandatory AI/LLM runtime, and maintain default and `--no-default-features` Clean Edition parity.

---

## 1. Architectural Invariants

- **`ADR-0002` (Concrete Authority, Zero Coarse Tiers, Zero Revived Grants):** Intents never store live capability grant tokens, wildcard scopes (`/` or `*`), or coarse permission tiers. Reboot restoration unconditionally transitions active intents into `Suspended` with `revived_grants == 0`. Resuming an intent or waking a checkpoint always enforces current authenticated caller identity (`CallerContext`) and live authorization.
- **`ADR-0004` (Kernel Ignorance):** The Ring-0 capability microkernel carries zero intent, lease, or continuation state; identity relies solely on kernel-attested `SubjectId (boot_gen, pid)` and monotonic ticks.
- **`ADR-0005` (Clean Storage Separation):** Intent state never enters `RusticFS` metadata sectors. Runtime broker state resides in `ContractRuntimeState` (`apps/rbus-broker/src/contract_schema.rs`), and serialized `rustic-intent-v1` snapshots are ordinary deterministic zero-`serde` payloads.
- **`ADR-0007` (Protected Boundaries & Immediate Suspension):** `/vault`, `/vault/...`, `/missions/<id>/vault/...`, `/var/vault.rfsenc`, and `service:vault` scopes are rejected fail-closed across core validation, broker handlers, and shell CLI. `session.lock` and `agent.stop_all` immediately suspend active intents and release active leases with zero revived grants.
- **`ADR-0008` (Continuum Integration):** Persistent intents serve as the durable goal root across `0..N` `ADR-0007` CoW missions and `0..N` single-incarnation attempts, linking completion strictly to independent `#308` `ProofReceipt` records (`rustic-receipt-v1`).

---

## 2. `rustic-intent-v1` Schema & Record Model (`#352`)

Schema tag: `INTENT_SCHEMA_VERSION = "rustic-intent-v1"`.

### 2.1 `IntentRecord` Fields

| Field | Type / Format | Semantics & Invariants |
| --- | --- | --- |
| `intent_id` | `IntentId(u64)` (`> 0`) | Monotonic stable identifier surviving process exits, worker swaps, and VM reboots. |
| `owner` | `String` | Authenticated principal label bound from `CallerContext` (never self-escalated by untrusted workers). |
| `objective` | `String` | Bounded plain-language user goal (`<= 256` bytes, no control bytes). |
| `scope_references` | `Vec<String>` | Concrete workspace paths (`/work/...`) or service scopes (`service:<name>`). Rejects `/vault`, `/`, `*`, `..`, `\`. |
| `limits` | `IntentLimits` | Explicit time ceiling (`time_limit_ms`), integer minor-unit spend ceiling (`spend_ceiling_minor`), and retry bounds. |
| `success_checks` | `Vec<String>` | Concrete human-inspectable verification criteria. |
| `linked_mission_ids` | `Vec<u64>` | Zero or more `ADR-0007` CoW mission IDs associated across the intent's lifetime. |
| `linked_attempts` | `Vec<IntentAttempt>` | Single-incarnation execution episodes (`attempt_id`, `worker_actor`, `mission_id`, `state`, `failure_reason`, `owned_pids`, `shared_service_leases`). |
| `blockers` | `Vec<String>` | Explicit structured blockers explaining why an intent is paused, waiting, or failed. |
| `verified_receipt_ids` | `Vec<u64>` | Verified `#308` `ProofReceipt` IDs attesting destination outcomes; **required** before entering `Completed`. |
| `state` | `IntentState` | One of 8 explicit lifecycle states (Section 3). |
| `state_version` | `u64` | Monotonic optimistic concurrency version incremented on every committed transition. |
| `created_tick` / `updated_tick` | `u64` | Monotonic broker timestamps for creation and last state transition. |
| `active_checkpoint` | `Option<WaitCheckpoint>` | Current `#312` predicate-verified wait checkpoint when in `Waiting`. |
| `last_wake_explanation` | `Option<String>` | Human-readable record of what changed and why work resumed, paused, or stopped. |

### 2.2 Request Deduplication & Receipt-Gated Completion

- **Idempotent Creation (`idempotency_key: u64`):** Re-submitting `intent_create` with the same non-zero `idempotency_key` returns the existing `intent_id` with `deduplicated = true` rather than spawning duplicate intents.
- **Event Deduplication (`event_id: String`):** `WaitCheckpoint::consumed_event_ids` tracks processed event identifiers so duplicate event deliveries never trigger a second wake or duplicate side effects (`deduplicated = true`, `resume_count == 1`).
- **Mandatory Receipt Verification:** Transitioning an intent to `Completed` via `intent_complete` strictly requires a matching verified `receipt_id > 0` (`#308` `ProofReceipt`). Completion without a matching verified receipt fails closed and preserves the prior state.

---

## 3. Eight-State Machine & Legal Transitions

```mermaid
stateDiagram-v2
    [*] --> Planned : intent_create
    Planned --> Running : intent_resume / start
    Planned --> Cancelled : intent_cancel
    Running --> Waiting : intent_wait
    Running --> Suspended : intent_pause / reboot / lock / stop_all
    Running --> Verifying : submit_for_verification
    Running --> Completed : intent_complete (verified receipt)
    Running --> Failed : unrecoverable_error / limit_exceeded
    Running --> Cancelled : intent_cancel
    Waiting --> Running : intent_event (predicate + auth pass)
    Waiting --> Suspended : intent_pause / auth_expired / rev_drift / reboot
    Waiting --> Failed : deadline_missed / retry_exhausted
    Waiting --> Cancelled : intent_cancel / policy=cancel
    Suspended --> Running : intent_resume (live auth + fresh attempt)
    Suspended --> Cancelled : intent_cancel
    Suspended --> Failed : unrecoverable_failure
    Verifying --> Completed : intent_complete (verified receipt)
    Verifying --> Running : verification_rework
    Verifying --> Suspended : intent_pause / reboot
    Verifying --> Failed : verification_failed
    Verifying --> Cancelled : intent_cancel
    Completed --> [*]
    Failed --> [*]
    Cancelled --> [*]
```

| State | Terminal? | Active Attempt / Leases Allowed? | Legal Outgoing Transitions |
| --- | --- | --- | --- |
| `Planned` | No | No | `Running`, `Cancelled` |
| `Running` | No | Yes (single active worker/attempt) | `Waiting`, `Suspended`, `Verifying`, `Completed` (receipt required), `Failed`, `Cancelled` |
| `Waiting` | No | No inference resources (`model_calls_during_wait == 0`); active `WaitCheckpoint` | `Running` (predicate + auth verified), `Suspended`, `Failed`, `Cancelled` |
| `Suspended` | No | No (all leases released, `0` live grants) | `Running` (requires fresh authorized resume), `Failed`, `Cancelled` |
| `Verifying` | No | Verification only | `Completed` (receipt required), `Running`, `Suspended`, `Failed`, `Cancelled` |
| `Completed` | **Yes** | No | None (immutable terminal state; verified receipts preserved) |
| `Failed` | **Yes** | No | None (immutable terminal state; failure reason & evidence preserved) |
| `Cancelled` | **Yes** | No | None (immutable terminal state; leases released strictly once) |

**Worker Handoff (`intent_handoff`):** Replaces the active worker on a `Running` or `Suspended` intent by closing the superseded attempt, releasing its leases, rejecting any subsequent stale messages from the old worker/attempt, linking an optional `new_mission_id`, starting a fresh `IntentAttempt` for `new_worker`, and bumping `state_version`.

**Interrupted-Transition Reconciliation:** Any partial transition marker present during crash/reboot recovery is reconciled deterministically into `Suspended` with active attempt leases released and `state_version` advanced so no intent ever wakes in a split-brain state.

---

## 4. Zero-Grant / Zero-Secret Reboot Persistence

Persistence uses a deterministic, zero-`serde` text codec (`serialize_intent_store` / `parse_intent_store`):

1. **Zero Persisted Grants (`ADR-0002`):** `IntentRecord` contains no grant IDs, session cookies, capability handles, or cached authorization verdicts. Any serialized input carrying forbidden grant-token or secret markers (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `grant_token=`, `/vault/...`) is scrubbed or rejected fail-closed.
2. **Deterministic Reboot Recovery (`recover_after_reboot`):**
   - Transitions every non-terminal active intent (`Running`, `Waiting`, `Verifying`) to `Suspended`.
   - Leaves `Planned`, `Suspended`, `Completed`, `Failed`, and `Cancelled` records intact.
   - Releases every active attempt's leases (`released = true`) and marks interrupted attempts cleanly closed.
   - Guarantees `revived_grants == 0`.
   - Rejects stale messages from pre-reboot workers/attempts and rejects unauthorized `intent_resume` calls lacking live `ADR-0002` authority.
3. **Lock & Emergency Stop Integration:** Broker `session.lock` and `agent.stop_all` hooks invoke the same safe suspension path inside `ContractRuntimeState`, suspending active intents and releasing active leases immediately while preserving all recorded evidence and verified receipts.

---

## 5. Shared-Service Lease Isolation

Concurrent intents frequently share underlying OS services (e.g., `service:build`, `service:net`, hardware device proxy). Each attempt tracks its concrete allocations via `ServiceLease`:

```text
ServiceLease {
    lease_id: u64,
    intent_id: IntentId,
    attempt_id: u64,
    service_name: String,
    charge_minor: u64,
    released: bool,
}
```

Isolation guarantees enforced on `intent_pause`, `intent_cancel`, `intent_handoff`, and reboot recovery:

1. **Owned Scope Only:** Stopping or cancelling Intent A terminates only Intent A's owned attempts and PIDs (`owned_pids`).
2. **Exactly-Once Release & Accounting:** Every lease owned by Intent A flips `released: false -> true` strictly once (`release_count == 1`). Repeated pause/cancel/recovery calls never double-release or double-credit `charge_minor`.
3. **Sibling Preservation:** Intent B sharing the same `service_name` retains its active leases and remains 100% usable without interruption.
4. **Evidence Preservation:** Pausing or cancelling an intent never deletes prior `linked_attempts`, `blockers`, or `verified_receipt_ids`.

---

## 6. Predicate-Verified Wait Checkpoints & Zero-LLM Idle Wait (`#312`)

Long-running workflows frequently block on external events (builds, USB hardware reconnection, human replies, network readiness, memory thresholds, or time windows). Polling an LLM in a loop wastes compute, leaks inference memory, and risks unsafe duplicate retries.

### 6.1 `WaitCheckpoint` Schema

| Field | Semantics |
| --- | --- |
| `checkpoint_id` | Monotonic wait checkpoint identifier (`> 0`). |
| `blocked_step` | Concrete step paused on this checkpoint. |
| `dependencies` | Step identifiers blocked behind `blocked_step`. |
| `expected_event` | One of 6 `WaitEventKind` values: `build_complete`, `device_connected`, `reply_received`, `connection_ready`, `memory_below`, `time_window`. |
| `verification_predicate` | `WaitPredicate` pinning exact target / device model & serial (`predicate_target`), optional `expected_revision`, and optional numeric threshold. |
| `deadline_tick` | Absolute monotonic deadline tick (`> 0`). Exceeding it fails cleanly with `Failed("deadline_missed")`. |
| `retry_limit` / `retry_count` | Bounded retry budget and observed failed-verification count. |
| `cancellation_handle` | Explicit handle checked before wake so cancellation right before wake never dispatches. |
| `resume_policy` | One of `notify_only`, `resume_when_authorized`, or `cancel`. |
| `allow_independent_steps` | When `true`, non-dependent steps may continue while `blocked_step` remains checkpointed. |
| `backoff_ticks` / `idle_wakeups` | Bounded wakeup pacing and counter of non-matching/idle evaluations. |
| `model_calls_during_wait` | **MUST stay `0`** across the entire wait lifecycle; inference resources are explicitly released upon entering `Waiting`. |
| `consumed_event_ids` / `resolved` | Exact-once deduplication ledger and resolution flag. |

### 6.2 Event Notification vs. Predicate Verification Pipeline

```mermaid
flowchart TD
    W["Intent in Waiting\n(inference released, model_calls_during_wait = 0)"] --> E["Raw Event Notification Arrives\n(intent_event)"]
    E --> D{"Already cancelled\nor deadline missed?"}
    D -- "Cancelled" --> C["Stay Cancelled\n(0 side effects replayed)"]
    D -- "now > deadline_tick" --> F["Transition to Failed\n(deadline_missed)"]
    D -- "Active" --> DUP{"event_id already\nconsumed?"}
    DUP -- "Yes" --> IDEM["No-op deduplicated=true\n(resume_count unchanged)"]
    DUP -- "No" --> PRED{"WaitPredicate matches?\n(event_kind, exact target,\nverified_payload)"}
    PRED -- "Mismatch\n(e.g. wrong device model)" --> STAY["Stay Waiting\nidle_wakeups += 1\nresume_count = 0"]
    PRED -- "Match" --> REVAL{"Pre-Dispatch Revalidation:\n1. current_revision == expected_revision\n2. permission_valid & live ADR-0002 auth\n3. cost_within_budget"}
    REVAL -- "Rev drift / auth expired /\nover budget" --> SUSP["Transition to Suspended\n(0 prior side effects replayed;\nrecord blocker & explanation)"]
    REVAL -- "All pass" --> POL{"resume_policy"}
    POL -- "notify_only" --> NOTIFY["Record verified match;\nkeep Waiting/Suspended for human"]
    POL -- "cancel" --> CANCEL["Transition to Cancelled\n(policy=cancel)"]
    POL -- "resume_when_authorized" --> RUN["Resume Strictly Once\n(state=Running, resume_count=1,\nset last_wake_explanation)"]
```

Key guarantees verified by `#312` scenarios:

1. **No False Wake on Wrong Target:** Disconnecting test device `X` and attaching a different model `Y` delivers a raw `device_connected` notification, fails `WaitPredicate`, increments `idle_wakeups` (bounded), keeps `state == Waiting`, `resume_count == 0`, and `model_calls_during_wait == 0`.
2. **Exact-Once Wake on Duplicate Events:** Reconnecting expected device `X` with duplicate event deliveries resumes strictly once (`resume_count == 1`, subsequent deliveries return `deduplicated == true`), records `last_wake_explanation`, and keeps `model_calls_during_wait == 0`.
3. **Fail-Closed Pre-Dispatch Revalidation:** Expired permissions (`permission_valid = false` or revoked live `ADR-0002` grant), changed code revisions (`current_revision != expected_revision`), budget exhaustion (`cost_within_budget = false`), or immediate pre-wake cancellation pause or stop cleanly with **zero replay** of prior side effects.

---

## 7. Exact `service:agent` RBus Contract (9 Actions)

All 9 actions are registered under `service: "agent"` (`resource: "service:agent"`) in `apps/rbus-broker/src/intent_schema.rs` and dispatched by `apps/rbus-broker/src/intent_ops.rs` against `ContractRuntimeState::intents`.

| # | Action | Required `ActionMask` | Request Arguments (`name: Type (req/opt)`) | Response Payload Keys |
| --- | --- | --- | --- | --- |
| 1 | `intent_create` | `CREATE` | `objective: Str (req)`, `owner: Str (opt)`, `scopes: Str (opt)`, `time_limit_ms: U64 (opt)`, `spend_ceiling_minor: U64 (opt)`, `success_checks: Str (opt)`, `idempotency_key: U64 (opt)` | `intent_id`, `state`, `state_version`, `owner`, `objective`, `scopes`, `deduplicated` |
| 2 | `intent_inspect` | `READ` | `intent_id: U64 (opt)` (omit to list all) | **Single:** `intent_id`, `state`, `state_version`, `owner`, `objective`, `scopes`, `linked_missions`, `attempt_count`, `active_worker`, `blockers`, `receipt_ids`, `active_leases`, `waiting_step`, `idle_wakeups`, `model_calls_during_wait`, `last_wake_explanation`<br>**List:** `count`, `intents` |
| 3 | `intent_pause` | `WRITE` | `intent_id: U64 (req)`, `reason: Str (opt)` | `intent_id`, `state`, `released_leases`, `state_version` |
| 4 | `intent_resume` | `WRITE` | `intent_id: U64 (req)`, `worker_actor: Str (opt)`, `expected_revision: Str (opt)`, `authorized: Bool (opt)` | `intent_id`, `state`, `attempt_id`, `worker_actor`, `state_version` |
| 5 | `intent_cancel` | `WRITE` | `intent_id: U64 (req)`, `reason: Str (opt)` | `intent_id`, `state`, `released_leases`, `state_version` |
| 6 | `intent_handoff` | `WRITE` | `intent_id: U64 (req)`, `new_worker: Str (req)`, `new_mission_id: U64 (opt)`, `reason: Str (opt)` | `intent_id`, `state`, `attempt_id`, `active_worker`, `linked_missions`, `state_version` |
| 7 | `intent_wait` | `WRITE` | `intent_id: U64 (req)`, `blocked_step: Str (req)`, `expected_event: Str (req)`, `predicate_target: Str (req)`, `expected_revision: Str (opt)`, `deadline_tick: U64 (req)`, `retry_limit: U64 (opt)`, `resume_policy: Str (opt)`, `allow_independent_steps: Bool (opt)` | `intent_id`, `state`, `checkpoint_id`, `blocked_step`, `expected_event`, `predicate_target`, `resume_policy`, `model_calls_during_wait` |
| 8 | `intent_event` | `WRITE` | `intent_id: U64 (req)`, `event_kind: Str (req)`, `event_target: Str (req)`, `verified_payload: Str (opt)`, `current_revision: Str (opt)`, `permission_valid: Bool (opt)`, `cost_within_budget: Bool (opt)`, `event_id: Str (opt)` | `intent_id`, `state`, `resumed`, `deduplicated`, `resume_count`, `explanation`, `model_calls_during_wait` |
| 9 | `intent_complete` | `WRITE` | `intent_id: U64 (req)`, `receipt_id: U64 (req)` | `intent_id`, `state`, `receipt_id`, `state_version` |

---

## 8. `intent` Shell CLI Reference (`apps/shell/src/intent_cmds.rs`)

Wired into `apps/shell/src/commands.rs` (`intent`) and `help` with strict client-side validation before issuing any RBus call:

| Subcommand | RBus Action | Validation Enforced |
| --- | --- | --- |
| `intent` / `intent list` | `intent_inspect` (no `intent_id`) | Rejects trailing arguments. |
| `intent inspect <id>` | `intent_inspect` | `id > 0`. |
| `intent create <objective> [--scope <path>] [--time-ms <ms>] [--budget <minor>] [--check <desc>] [--key <idempotency_key>] [--owner <name>]` | `intent_create` | Non-empty bounded text (no control bytes); rejects `/vault`, `/missions/*/vault`, `/var/vault.rfsenc`, `service:vault`, `/`, `*`, `..`, `\`; `time_limit_ms > 0`; `idempotency_key > 0`; `--scope` and `--check` repeatable up to 16 items. |
| `intent pause <id> [reason]` | `intent_pause` | `id > 0`; optional reason non-empty, `<= 256` bytes, no control bytes. |
| `intent resume <id> [--worker <name>] [--rev <rev>]` | `intent_resume` | `id > 0`; bounded non-empty worker & revision (`<= 64` bytes). |
| `intent cancel <id> [reason]` | `intent_cancel` | `id > 0`; optional reason non-empty, `<= 256` bytes, no control bytes. |
| `intent handoff <id> <new_worker> [--mission <id>] [--reason <text>]` | `intent_handoff` | `id > 0`; `new_worker` bounded; optional `mission_id > 0`. |
| `intent wait <id> <step> <event> <target> --deadline <tick> [--rev <rev>] [--retries <n>] [--policy notify_only\|resume_when_authorized\|cancel] [--independent]` | `intent_wait` | `id > 0`; `deadline_tick > 0`; `retries <= 1000`; exact 6 event kinds & 3 policies; rejects `/vault` targets. |
| `intent event <id> <event> <target> [--rev <rev>] [--event-id <id>] [--payload <text>] [--denied] [--over-budget]` | `intent_event` | `id > 0`; exact 6 event kinds; rejects `/vault` targets; `--denied` sends `permission_valid=false`; `--over-budget` sends `cost_within_budget=false`. |
| `intent complete <id> --receipt <receipt_id>` | `intent_complete` | `id > 0` and `receipt_id > 0`. |

### End-to-End Shell Session Example

```text
rustic> intent create "Flash firmware to board A" --scope /work/fw --time-ms 60000 --budget 250 --check "smoke test" --key 101
intent 1 created state=planned v=1 owner=alice deduplicated=false scopes=/work/fw objective=Flash firmware to board A

rustic> intent resume 1 --worker builder-1 --rev rev-a1
intent 1 state=running attempt_id=1 worker=builder-1 v=2

rustic> intent wait 1 flash_device device_connected usb:board-a-001 --deadline 50000 --rev rev-a1 --retries 3 --policy resume_when_authorized
intent 1 state=waiting checkpoint_id=1 step=flash_device event=device_connected target=usb:board-a-001 policy=resume_when_authorized model_calls_during_wait=0

rustic> intent event 1 device_connected usb:board-a-001 --rev rev-a1 --event-id ev-42
intent 1 state=running resumed=true deduplicated=false resume_count=1 model_calls_during_wait=0 explanation=predicate matched target

rustic> intent handoff 1 verifier-2 --mission 7 --reason "verify flashed image"
intent 1 state=running attempt_id=2 active_worker=verifier-2 linked_missions=[7] v=5

rustic> intent complete 1 --receipt 55
intent 1 state=completed receipt_id=55 v=6

rustic> intent inspect 1
intent 1 [completed] v=6
  owner=alice objective=Flash firmware to board A
  scopes=/work/fw
  linked_missions=[7] attempts=2 active_worker=verifier-2 active_leases=0
  receipt_ids=[55] blockers=[]
  waiting_step=- idle_wakeups=0 model_calls_during_wait=0
  last_wake_explanation=predicate matched target
```

---

## 9. Reproducible Validation Commands & Evidence Boundaries

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# Formatting & strict clippy lints
cargo fmt --all -- --check
cargo clippy -p rustic-agent -p rustic-rbus-broker -p rustic-shell --all-targets --locked -- -D warnings

# Host unit & integration tests (default + Clean Edition --no-default-features)
cargo test -p rustic-agent --locked
cargo test -p rustic-rbus-broker --locked
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo test -p rustic-shell --locked

# Bare-metal #![no_std] cross-compilation checks
cargo check -p rustic-agent -p rustic-rbus-broker -p rustic-shell --target x86_64-unknown-none --locked

# Modularity & architecture invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

**Evidence Boundary:** The commands above verify host unit/integration behavior, `#![no_std]` bare-metal compilation, Clean Edition `--no-default-features` parity, and repository modularity/architecture invariants. End-to-end booted QEMU VM reboot and persistence verification across Continuum components is tracked under `#359`.
