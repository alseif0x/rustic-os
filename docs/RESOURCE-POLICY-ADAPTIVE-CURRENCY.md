<!-- SPDX-License-Identifier: Apache-2.0 -->

# Resource Policy, Adaptive Core, and Computational Currency (`M131`)

This guide documents RusticOS Wave 4 / `M131`, unifying three pure `#![no_std]` + `#![forbid(unsafe_code)]` resource-governance subsystems with zero new third-party crates, zero `RusticFS` on-disk format changes (`ADR-0005`), strict `ADR-0002` concrete authority, `ADR-0007` hardware-only confirmation invariants, and 0% AI Clean Edition (`--no-default-features`) compatibility:

1. **Memory & Real-`RusticFS` CoW Storage Pressure Controller (`#280`)** — `crates/continuum/src/resource_pressure.rs` + `resource_pressure/{accounting,reclaim,storage_cow}.rs` (`continuum-resource-pressure-v1`)
2. **Adaptive Core Dynamic Resource Policy (`#268`)** — `crates/continuum/src/adaptive_core.rs` + Ring-0 scheduling/profile foundations (`continuum-adaptive-core-v1`)
3. **Computational Currency Atomic Reservation Ledger (`#301`)** — `crates/continuum/src/currency_ledger.rs` + `currency_ledger/{units,reservations,reconcile}.rs` (`continuum-currency-v1`)
4. **Live `service:sys` Broker Resource Policy Actions** — `apps/rbus-broker/src/resource_policy_ops.rs` (`continuum-resource-policy-v1`, decoupled from `rustic-continuum`)

---

## 1. Architecture Overview

```mermaid
flowchart LR
    AC["Adaptive Core (#268)\nProfiles, Hysteresis & Manual Pin"] -->|"policy target"| RP["Memory & CoW Storage Pressure (#280)\n4 Levels, Reserves & Draft Shield"]
    RP -->|"SharedPageTracker\n0 double-count"| Mem["EmergencyReservePool\nInput / Supervisor / FS Meta / Recovery"]
    RP -->|"SharedBlockEstimator\nReal RusticFS CoW"| FS["RusticFs<MemoryBlockDevice>\nAtomic Merge, OOS Cleanup & fsck"]
    CL["Computational Currency Ledger (#301)\n11 Currencies & 3-Way Enforcement"] -->|"Preflight Hard-Limit Check"| Gate["Enforceable vs Estimated vs Unavailable\nBlock Unenforceable Hard Limits"]
    CL -->|"Atomic Cap Chain"| Res["Descendant/Peer Cap Race Safety\nIdempotent Single-Release Cancel"]
    Broker["rbus-broker service:sys\nresource_policy_ops.rs"] -->|"ADR-0002 Scoped\nClean Edition Safe"| AC
    Broker --> RP
    Broker --> CL
```

---

## 2. Memory & Real-`RusticFS` CoW Storage Pressure (`#280`)

Implemented in `crates/continuum/src/resource_pressure.rs` (`accounting`, `reclaim`, `storage_cow`):

- **Exact Shared-Page Accounting (`SharedPageTracker`):** Tracks per-process, per-mission, and read-only shared physical pages so shared extents are counted **strictly once** across processes, missions, and repeated pressure cycles. Cross-user page deduplication is strictly disabled (`cross_user_dedup_enabled: false`), rejecting cross-user or writable sharing with `CrossUserDedupForbidden`.
- **Bounded Emergency Reserves (`EmergencyReservePool`):** Isolates four mandatory reserve buckets (`Input`, `Supervisor`, `FilesystemMetadata`, `Recovery`) from general workload memory exhaustion and explicitly tracks draw/replenish cycles (`replenish_cycles`, `fully_replenished`).
- **Four-Level Pressure & Draft Protection:** Progresses through `Normal`, `Elevated`, `Critical`, and `Emergency` with staged cache reclamation, cooperative throttling, priority-ordered victim pausing (`BatchIndex` -> `LocalInference` -> `AgentMission` -> `BackgroundUserApp`), user-visible `PausedWorkloadExplanation`, and unconditional protection of unsaved drafts (`unsaved_drafts_protected == true`) and essential services (`EssentialServiceCannotBeEvicted`).
- **Memory Exhaustion Drill:** `run_memory_exhaustion_drill` spikes a local inference fixture to exhaust general RAM while the user types in an editor -> verifies bounded input delay (`<= 50 ms`), executes `emergency_save_draft` via `FilesystemMetadata` + `Recovery` reserves, cancels inference, and verifies return to `Normal` + 100% reserve replenishment.
- **Independent Memory Techniques (`default_memory_technique_evaluations`):** Separately evaluates **Compressed Memory** (in-RAM, zero SSD wear, moderate CPU, enabled by default), **Optional Protected Swap** (opt-in only, requires per-boot AEAD encryption, high SSD write-amplification risk), and **Read-Only Page Sharing** (immutable signed code / same-user RO mappings only; `cross_user_dedup_enabled: false`).
- **Real `RusticFs<MemoryBlockDevice>` CoW Quotas & Atomic OOS Recovery (`StorageCowController`):** Enforces bounded quotas on CoW branches (`BranchLimits`), snapshots, `/var/log`, and `/tmp/downloads`. `SharedBlockEstimator` computes exact reclaimable vs shared-retained blocks (proving unlinking a snapshot-pinned file frees zero shared data blocks). Under out-of-space during `attempt_atomic_branch_merge` or `attempt_atomic_staged_update`, live files stay untouched, ranked `CleanupOption`s are surfaced, and `simulate_reboot_and_verify` (`into_device` -> `RusticFs::mount` -> real `fsck`) proves disk holds strictly old or committed content with consistent metadata.

---

## 3. Ring-0 Primitives & Adaptive Core Dynamic Policy (`#280` / `#268`)

- **Minimal Ring-0 ABI & Kernel Primitives (`crates/abi/src/runtime.rs`, `kernel/src/memory/frames.rs`, `kernel/src/process/sched_policy.rs`):** Adds three bounded control opcodes (`MEM_STATS=24`, `PRESSURE_WAIT=25`, `SCHED_SET_CLASS=26`), emergency frame reserves (`min(4096, total/16)`), 4-level kernel pressure reporting (`PRESSURE_*`), and a `#![no_std]` `#![forbid(unsafe_code)]` 3-class 20-slot weighted scheduler (`13/6/1 = 65%/30%/5%` with `ANTI_STARVATION_FLOOR_PCT = 5` and unused-slot redistribution).
- **Adaptive Core Policy (`crates/continuum/src/adaptive_core.rs` + `{profiles,hysteresis,harness}.rs`, `continuum-adaptive-core-v1`):** Exposes `ControlCapabilityInventory`, 8 operational profiles, per-app overrides, manual pinning, deterministic conflict resolution (`Safety > ManualPin > Call/Audio/Game > AppOverride > Builds/Inference > IdleMaintenance > Balanced`), hysteresis/debounce with exact restoration on disconnect/crash/cancel/unpin, essential/`ADR-0007` protection, and a repeatable audio+build+inference harness reporting honest `physical_power_measured: false` / `simulated_result: true` metrics.
- **Broker Live Control:** Surfaces live profile state, active trigger, manual pin status, and dwell windows over `service:sys` (`sys.resource_status` and `sys.resource_profile_set`) while preserving Clean Edition 0% AI compatibility.

---

## 4. Computational Currency Atomic Reservation Ledger (`#301`)

Implemented in `crates/continuum/src/currency_ledger.rs` (`units`, `reservations`, `reconcile`):

- **Unified 11 Currencies & Windows:** Tracks `CpuMillis`, `RamBytes`, `VramBytes`, `NetworkBytes`, `StorageBytes`, `SsdWriteBytes`, `ProcessCount`, `RuntimeSecs`, `PowerWatts`, `EnergyMillijoules`, and `ProviderFeeMinor` (ISO-4217 `CurrencyCode` + integer minor units, e.g. `200` EUR cents = `EUR 2.00`), with local-timezone-offset (`-720..=840`) `AccountingWindow` reset rules (`Hourly`, `Daily`, `Weekly`, `Monthly30d`, `RollingSeconds`, `MissionLifetime`, `OneShotDeadline`).
- **Strict 3-Way Limit Enforcement:** Classifies every constraint as `LimitEnforcement::{Enforceable, Estimated, Unavailable}` and separates machine-wide power telemetry from per-workload power estimates (`PowerMeasurementScope`). Any required hard limit that is `Estimated` or `Unavailable` fails closed with `HardLimitUnenforceable`.
- **Overnight Job Preflight (`07:00` / `€2.00` / `100 W`):** When hardware power capping is missing, `preflight_plan` classifies `ProviderFeeMinor` (`EUR 2.00`) as `Enforceable` and `PowerWatts` (`100 W`) as `Unavailable`/`Estimated`, returning `execution_blocked: true` and `requires_revised_plan: true` with concrete revised-plan options (downgrade power limit to advisory or run on verified RAPL/ACPI hardware).
- **Atomic Cap Race Safety & Single Release:** `reserve_atomic` validates the entire descendant-to-root ancestor chain before mutating any pool, deduplicates retries via `idempotency_key`, emits progressive `75%`/`90%`/`100%` alerts (`Warn75`, `Warn90`, `Limit100`), and guarantees racing concurrent requests never exceed shared caps (`total_committed <= cap`). `cancel_reservation` and `settle_reservation` release unused capacity **strictly once** (`release_count <= 1`, idempotent on repeat calls).
- **Full Operational Reconciliation:** Covers exact largest-remainder shared-model attribution (zero drift), uncertain holds + delayed billing reports, unknown provider pricing rejection, restart orphan cleanup (`double_release_count == 0`), worker disconnect partial settlement, backward wall-clock jump rejection for resets, suspend-across-deadline graceful stop (`GracefulStop`/`CheckpointAndPause`), disk pressure pausing, unconditional protection of essential services & human input (`EssentialServiceStarvationBlocked`), and honest measurement error bounds (`no_physical_power_or_ssd_precision_without_telemetry: true`).

---

## 5. Live `service:sys` Broker Actions (`apps/rbus-broker/src/resource_policy_ops.rs`)

| Action | Required Right | Behavior |
| --- | --- | --- |
| `sys.resource_status` | `READ` | Memory reserve status, active Adaptive Core profile/trigger, paused workloads, and ledger summary |
| `sys.resource_profile_set` | `ADMIN` | Switches or pins Adaptive Core profile with hysteresis dwell enforcement and manual override |
| `sys.resource_pressure_eval` | `ADMIN` | Evaluates 4-level pressure, shields unsaved drafts & reserves, reports paused victims, supports cancel recovery |
| `sys.resource_budget_reserve` | `ADMIN` | Atomic currency reservation enforcing cap race safety, retry idempotency, and `hard_limit_unenforceable` refusal |
| `sys.resource_budget_reconcile` | `ADMIN` | Idempotent single-release cancellation (`op=cancel`) or delayed usage settlement (`op=settle`) |

---

## 6. Reproduction, Measured Checks, Negative Cases & Honest Limits

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-continuum -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-continuum --locked
cargo test -p rustic-rbus-broker --locked && cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-continuum -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

- **Verified Acceptance & Negative Cases:** Cross-user page dedup & writable page sharing rejected (`cross_user_dedup_enabled: false`); repeated pressure cycles never double-count shared pages; essential service eviction & unsaved-draft cancellation rejected; real `RusticFs<MemoryBlockDevice>` snapshot/log/temp/branch quotas and out-of-space merge/staged-update failures keep live files byte-identical across simulated reboot + `fsck`; unenforceable hard `100 W` power ceiling & unknown provider pricing refused; racing concurrent requests never exceed shared caps; repeated cancel releases unused capacity strictly once; backward wall-clock jumps never falsely reset caps; suspend across `07:00` deadline stops job cleanly; Clean Edition (`--no-default-features`) passes with 0% AI.
- **Honest Simulated vs. Physical Hardware Limits:** In-memory `RusticFs<MemoryBlockDevice>` tests prove exact CoW refcount, quota, out-of-space, and `fsck` crash/reboot semantics, and host ledger/pressure tests prove deterministic accounting, atomic cap fencing, and draft protection. They do **not** claim physical RAPL/ACPI package power capping accuracy, physical NVMe SMART flash write amplification (`no_physical_power_or_ssd_precision_without_telemetry: true`), or bare-metal kernel OOM/page-reclaim latency across arbitrary physical DIMMs and SSD controllers.
