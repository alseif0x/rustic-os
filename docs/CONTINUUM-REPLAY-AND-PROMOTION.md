<!-- SPDX-License-Identifier: Apache-2.0 -->

# Continuum Causal Impact, What-If Replay, Atomic Promotion & Multiverse Trials (`M122` / `#354`, `#355`, `#356`, `#302`)

Unified Wave 2 / `M122` engineering reference for the pure `#![no_std]` crate `crates/continuum` (`rustic-continuum`), implementing RusticOS Continuum's conservative impact analysis, zero-egress CoW What-If replay, exact-approval atomic 3-way promotion with crash recovery, and isolated multi-branch Multiverse trials over real `RusticFS` CoW branches.

All modules in `crates/continuum` are `#![no_std]` + `#![forbid(unsafe_code)]`, require zero new third-party crates, touch zero kernel or `RusticFS` on-disk metadata sectors (`ADR-0005`), enforce zero coarse permission tiers (`ADR-0002`), and contain zero AI/LLM dependencies (100% offline & Clean Edition safe).

---

## 1. Crate Architecture & Module Boundaries

```mermaid
flowchart TB
    subgraph Crate["crates/continuum (#![no_std], #![forbid(unsafe_code)], 0% AI)"]
        F5["fixture5.rs\n#351 5-Doc Synthetic Project &\nIndependent Reference Oracle"]
        IMP["impact.rs\n#354 Conservative Impact Graph &\nBounded RecoveryPlan"]
        REP["replay.rs\n#355 Allowlisted Zero-Egress\nCoW What-If Replay"]
        PRO["promotion.rs + promotion/{fs_ops,recovery}.rs\n#356 Exact-Approval Atomic 3-Way\nPromotion & Crash Recovery"]
        MV["multiverse.rs + multiverse/{compare,merge}.rs\n#302 Isolated Multi-Branch\nMultiverse Trials & Selective Merge"]
    end

    RFS["crates/rusticfs (ADR-0005)\nCoW Blocks, Branch Create/Seal/Merge/Undo/Drop, fsck"]
    AGT["crates/agent (ADR-0002 / ADR-0007)\nCallerAuthView, Hard Exclusions, Secret Redaction"]
    CRY["crates/crypto\nPure-Rust SHA-256 Digests"]
    RBS["crates/rbus\nCanonical Path Normalization"]

    IMP --> REP
    REP --> PRO
    F5 -.-> IMP
    F5 -.-> REP
    REP --> RFS
    PRO --> RFS
    MV --> RFS
    IMP --> AGT
    PRO --> AGT
    MV --> AGT
    REP --> CRY
    PRO --> CRY
    MV --> CRY
    PRO --> RBS
    MV --> RBS
```

| Module | Issue | Schema Tag | Primary Responsibility |
| --- | --- | --- | --- |
| `src/fixture5.rs` | `#351` | — | Deterministic `#![no_std]` 5-doc synthetic project (`deps.toml`, `README.md`, `docs/{intro,architecture,guide,notes,changelog}.md`, `dist/bundle.txt`) executing directly on `RusticFs<MemoryBlockDevice>` plus independent from-scratch reference oracle (`build_expected_reference_map`). |
| `src/impact.rs` | `#354` | `continuum-recovery-plan-v1` | Conservative revision-indexed (`ObjectRevKey`) causal Impact Graph, strict separation of data/control/tool-version edges from chronological order & shared mission parentage, bounded traversal (`TraversalLimits`), non-leaking `CallerAuthView` restricted-edge protection, base-drift detection, and CLI summary / accuracy evaluator. |
| `src/replay.rs` | `#355` | `continuum-whatif-v1` | Disposable `RusticFS` CoW candidate branch execution (`fs.branch_create`), allowlisted versioned `ReplayAdapter` registry, double-run determinism verification, zero-egress/zero-credential sandbox enforcement (`ReplaySandboxPolicy`, `ExternalEffectCounter` `dispatches == 0`), cancellation, quota handling, and abandoned-branch cleanup. |
| `src/promotion.rs`, `src/promotion/{fs_ops,recovery}.rs` | `#356` | `continuum-promotion-v1` | Exact-approval precondition validation (`PromotionApproval`, `validate_promotion_preconditions`), single-superblock scoped 3-way merge (`branch_seal` + `branch_merge`), idempotency & cancel handling, deterministic crash-boundary injection (`CommitCrashPoint`), restart reconciliation (`reconcile_promotion_after_restart`), post-commit verification, and `branch_undo` preservation. |
| `src/multiverse.rs`, `src/multiverse/{compare,merge}.rs` | `#302` | `continuum-multiverse-v1` | Isolated multi-branch trials (`TrialBranchManifest`, `TrialKind`), concurrent live editability, side-by-side `MultiverseInventory` comparison, selective file merge with fresh combined-check digest (`compute_combined_check_digest`), external-action blocking, honest discard reporting (`DiscardReport`), mid-test termination, and quota reclamation. |

---

## 2. `#354` Conservative Impact Graph & Bounded `RecoveryPlan`

Schema: `RECOVERY_PLAN_SCHEMA_VERSION = "continuum-recovery-plan-v1"`.

- **Revision-Bound Indexing (`ObjectRevKey`):** Indexes producer and consumer operations strictly by `(object_id, revision)`, explicit control dependencies, and pinned tool/environment version strings. Shared mission membership (`parentage_only`) and chronological adjacency (`order_only`) NEVER trigger automatic downstream removal or recomputation.
- **Six Explicit `ImpactClass` Verdicts:** Every reachable operation is classified into `Preserve`, `Remove`, `Recompute`, `ResolveConflict`, `Review`, or `Blocked` with a plain-language reason and concrete evidence reference.
- **Fail-Closed Conservative Handling:** Same-file overlapping overwrites, renames, multiple producers, shared inputs, deleted/expired revisions, missing read edges, cycles, `TraversalLimits` exhaustion (`max_nodes`, `max_depth`, `max_steps`, `scope`), and post-plan base drift (`detect_base_drift`) all refuse automatic promotion and escalate to human review.
- **Restricted Dependency Non-Disclosure:** `CallerAuthView` filters unauthorized causal dependencies into opaque `Blocked` / `Review` markers without leaking restricted paths, contents, or counts, and without silently misclassifying hidden dependencies as safe to ignore.
- **Operator Read-Only Tools:** `render_impact_summary` formats human-readable inspection reports; `evaluate_against_labels` measures false positives, missed dependencies (`0` on `#351` fixtures), and traversal step scaling.

---

## 3. `#355` Allowlisted Zero-Egress CoW What-If Replay

Schema: `WHATIF_MANIFEST_SCHEMA_VERSION = "continuum-whatif-v1"`.

- **Zero Live Mutations Before Approval:** Pins the `RecoveryPlan`, base revisions, and required inputs, forks a disposable `RusticFS` writable CoW branch (`fs.branch_create`), restores ONLY the selected target preimage (e.g., `deps.toml` → `A`), and leaves same-mission independent work (`README.md`) and later human edits (`docs/notes.md`, `docs/changelog.md`) completely untouched in both live and candidate trees.
- **Allowlisted Deterministic Adapters:** Runs only registered versioned `ReplayAdapter` handlers (`adapter_id`, `version`, `declared_inputs`, `expected_outputs`, `max_steps`, `verifier_id`). Unrecognized adapters, version mismatches, and nondeterministic outputs (caught via double-run digest equality verification) fail closed.
- **Strict Sandbox Policy (`ReplaySandboxPolicy`):** Enforces `egress_allowed: false`, `live_device_access: false`, `credentials_present: false`, and `background_dispatch: false`. `ExternalEffectCounter` proves `dispatches == 0` during every preview; irreversible external actions are surfaced strictly as separate human-reviewed compensating proposals.
- **Bounded Lifecycle & Reclamation:** Returns `WhatIfPreviewResult` (SHA-256 digests, per-op diagnostics, live-vs-candidate smoke test outcomes, structured diff, branch ID), and reclaims branches cleanly on cancellation, timeout, quota exhaustion, or restart (`cleanup_abandoned_branches_after_restart`).

---

## 4. `#356` Exact-Approval Atomic 3-Way Promotion & Crash Recovery

Schema: `PROMOTION_SCHEMA_VERSION = "continuum-promotion-v1"`.

### 4.1 Exact-Content Approval Binding (`PromotionApproval`)

Every promotion requires a hardware-confirmed (`ADR-0007`), single-use `PromotionApproval` pinned to:

| Field | Fail-Closed Pre-Commit Guarantee (`validate_promotion_preconditions`) |
| --- | --- |
| `approval_id`, `plan_id`, `plan_digest` | Non-zero IDs; single-use (`ApprovalAlreadyConsumed` on cross-key reuse, `ApprovalCancelled` if cancelled). |
| `plan_complete` | Must be `true` (`IncompletePlan` if unresolved conflicts or evidence gaps remain). |
| `test_evidence_receipt_id` | Must be non-zero (`MissingTestEvidence`). |
| `expires_tick` | Strictly enforces `now_tick < expires_tick` (`ApprovalExpired`). |
| `scope` | Validated canonical workspace folder; rejects `/`, coarse tiers (`ADR-0002`), and `/vault` / hard-excluded paths (`ForbiddenTargetPath`). |
| `affected_input_revisions` | Every pinned required live input's `Stat.generation` must still match `TreeRef::Live` (`StaleInputRevision`). Unrelated live files NOT in this list remain concurrently editable and survive merge intact. |
| `affected_output_revisions` | Every reviewed output's `Stat.generation` in `TreeRef::Branch(branch_id)` must still match approval (`CandidateOutputModified`). |
| `reviewed_diff_digest`, `candidate_tree_digest` | Recomputed SHA-256 digests over `fs.branch_changes(branch_id)` and the full candidate branch subtree must match byte-for-byte (`ReviewedDiffMismatch` / `CandidateDigestMismatch`). |
| `PromotionAuthority` | Live `CallerAuthView` + `authority_valid == true` + `hardware_confirmed == true` + zero revoked scopes covering target paths (`AuthorityRevoked` / `HardwareConfirmationRequired`). |

### 4.2 Atomic Commit, Idempotency & Crash-Boundary Reconciliation

```mermaid
sequenceDiagram
    participant Op as Caller / Operator
    participant Eng as promotion.rs
    participant J as PromotionJournal
    participant FS as RusticFs (ADR-0005)

    Op->>Eng: promote_candidate(idempotency_key, approval, branch_id)
    Eng->>J: Check idempotency_key & single-use approval
    Eng->>FS: validate_promotion_preconditions (inputs, outputs, digests, /vault, auth)
    Eng->>J: Write Preparing record + planned pre/post SHA-256 expectations
    Note over Eng,FS: Crash Point 1: BeforeSeal -> Restart drops orphan branch -> Aborted (old state)
    Eng->>FS: fs.branch_seal(branch_id) -> sealed_gen
    Eng->>J: Update phase = Sealed(sealed_gen)
    Note over Eng,FS: Crash Point 2: BeforeMerge -> Restart drops orphan branch -> Aborted (old state)
    Eng->>FS: fs.branch_merge(branch_id, sealed_gen, tick) [Single-Superblock Atomic]
    Note over Eng,FS: Crash Point 3: AfterMergeBeforeJournal -> Restart verifies live & finalizes ONCE
    Eng->>FS: Post-commit output digests + fs.fsck() + invariant verifier
    alt All checks pass
        Eng->>J: Record ONE CorrectionOpRecord (original op stays visible) + Committed
    else Verification fails
        Eng->>J: Mark UncertainRequiresReview (ZERO silent replay)
    end
```

- **Scoped 3-Way Merge:** `fs.branch_merge` commits all planned outputs in one flush-ordered `RusticFS` dual-superblock commit, preserving concurrent human edits to unrelated files while failing closed with `PromotionOutcome::ConflictAborted { conflicts }` on any touched-path conflict.
- **Idempotency & Cancel:** Repeating an identical `(idempotency_key, plan_id, plan_digest, branch_id)` returns the exact recorded `PromotionOutcome` (`replayed_idempotently: true`) with zero re-application or duplicate `CorrectionOpRecord`. `cancel_promotion` records `Cancelled`, invalidates `approval_id`, and optionally drops the unmerged candidate branch.
- **Crash-Boundary Recovery (`reconcile_promotion_after_restart`):**
  - Verifies `fs.fsck()` before and after reconciliation.
  - `BeforeSeal` / `BeforeMerge`: live state matches pre-commit snapshot → drops orphan unmerged candidate branch, marks `Aborted`, preserves exact old live state.
  - `AfterMergeBeforeJournal`: `RusticFS` branch is `BranchState::Merged` and live planned outputs + invariant verifier pass → finalizes ONCE into `Committed` with a single `CorrectionOpRecord { correction_op_id, caused_by_op_id, revertible_paths, non_revertible_effects }`, keeping the original operation visible in `historical_ops` and keeping `BranchState::Merged` intact so existing `RusticFs::branch_undo` continues to work identically.
  - Failed post-commit verification or state divergence → marks `PromotionOutcome::UncertainRequiresReview` explicitly without silent transaction replay.

---

## 5. `#302` Isolated Multi-Branch Multiverse Trials & Selective Merge

Schema: `MULTIVERSE_SCHEMA_VERSION = "continuum-multiverse-v1"`.

- **Explicit Trial Boundaries (`TrialKind` & `TrialBranchManifest`):**
  - Permits `TrialKind::FilesystemTrial` (isolated `RusticFS` CoW branch) and `TrialKind::DisposableGuest` (CoW branch + virtual-only devices).
  - Strictly refuses `TrialKind::UnsupportedPhysical` (live hardware mutation), `clone_running_process == true` (arbitrary running-kernel/process cloning), physical/raw devices (`/dev/nvme*`, `/dev/input*`, `/dev/pci*`, `physical:*`, passthrough), coarse tier tokens, `/vault` / `/etc/shadow` / `/etc/keyring` scopes, and any cloning of credentials, active grants, live kernel/IPC handles, or external effects.
- **Concurrent Trials & Side-by-Side Comparison (`MultiverseInventory`):** Multiple trials (`trial_a`, `trial_b`, …) fork directly via `fs.branch_create` while the live workspace remains concurrently editable. `compare_trials` classifies touched paths into `File`, `Setting`, `Dependency`, and `Service`, highlights concurrent live divergence and per-trial conflicts, reports CoW byte usage, and compares recorded `TrialMeasurement` outcomes side by side.
- **Selective File Promotion (`promote_selected_files`):**
  - Enforces live `CallerAuthView`, trial liveness/expiry, `exportable_paths`, and content secret-marker scanning (blocking credential leakage into live files).
  - Revalidates every selected path in 3-way fashion (`BranchBase(trial)` vs. `Live` vs. `Branch(trial)`), flagging concurrent live edits as explicit `Conflict` entries without mutating `Live`.
  - When merging `> 1` files together, mandates a fresh `combined_check_digest` from `compute_combined_check_digest` bound to both current `Live` and trial digests (`CombinedVerificationRequired` / `CombinedVerificationMismatch` on omission or drift).
  - Commits ONLY the chosen files atomically via a disposable scoped `RusticFS` staging branch (`branch_create` → write selected paths → `branch_seal` → `branch_merge` → `branch_drop`), leaving unselected trial edits isolated and unrelated live edits 100% preserved.
- **External Effect Guard & Honest Discard (`DiscardReport`):**
  - `attempt_external_action_in_trial` always returns `ExternalActionOutcome::BlockedInTrial` (`external_dispatch_count() == 0`).
  - `discard_trial` and `terminate_trial` reclaim `RusticFS` CoW blocks immediately and return explicit `DiscardReport { reclaimed_branch, reclaimed_blocks, unreversed_external_effects, honest_warning }` making clear that discarding a local CoW branch **cannot** reverse any external side effect that already completed across an external boundary.
- **Quota Exhaustion & Reclamation:** Enforces active-trial caps, per-trial `resource_quota_bytes`, and real `RusticFS` `BranchLimits` (`MultiverseError::QuotaExceeded`), preserving live workspace integrity (`fs.fsck()` clean) and reclaiming terminated or expired branches via `terminate_trial` / `reclaim_expired_trials`.

---

## 6. Honest Atomicity & Recovery Limits

To prevent overclaiming, RusticOS documents the exact boundaries of Continuum atomic promotion and Multiverse rollback:

| Scope / Boundary | Atomic Guarantee? | Honest Limitation & Required Handling |
| --- | --- | --- |
| **Single local `RusticFS` workspace volume** | **Yes** (single dual-superblock CRC32C commit) | All local files within the branch scope commit or abort atomically via `RusticFS` CoW 3-way merge, verifiable via `fs.fsck()`. |
| **Cross-volume / removable media (`FAT32`, USB, second disk)** | **No** | Two independent volumes cannot share one `RusticFS` superblock commit; cross-volume operations are outside single-volume atomicity and require explicit verification/reconciliation. |
| **Remote hosts, network APIs, emails, webhooks, registries** | **No** | Already-transmitted external effects cannot be recalled or undone by branch merge, `branch_undo`, or `discard_trial`. Blocked inside preview/trials (`dispatches == 0`); completed external effects stay explicitly listed in `non_revertible_effects` / `unreversed_external_effects` and require a separate human-approved compensating action. |
| **Physical hardware state & live running processes** | **No** | Physical device mutation (`UnsupportedPhysical`) and arbitrary live process/kernel cloning are refused fail-closed; hardware effects cannot be rolled back by filesystem CoW snapshots. |
| **Append-only security audit logs (`AuditEntry v2`)** | **Never rolled back** | Promotions record a new causal `CorrectionOpRecord` while keeping original historical operations and immutable audit chains intact (`ADR-0008`). |

---

## 7. Preserved Architectural Invariants

- **`ADR-0002` (Authority & Delegation):** Concrete per-space `CallerAuthView` scopes, zero coarse permission tiers, fail-closed revocation enforcement, zero revived grants across reboot.
- **`ADR-0005` (VFS & `RusticFS` CoW):** Zero changes to `RusticFS` on-disk format or metadata sectors; all Continuum branches use existing reserved snapshot table entries (`~<id>.<role>.<ino>`) and preserve `RusticFs::branch_undo` verbatim.
- **`ADR-0007` (Agent System):** Hardware-confirmed exact-content approvals, non-overridable `/vault` and system-secret exclusions, zero egress and zero credentials inside replay/trial sandboxes.
- **`ADR-0008` (Continuum):** Conservative fail-closed defaults (`unknown` → human review), revision-bound causality distinct from mission parentage/order, crash-safe reconciliation across durable boundaries, and 100% offline 0% AI Clean Edition compatibility.

---

## 8. Reproducible Verification Commands

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-continuum --all-targets --locked -- -D warnings
cargo test -p rustic-continuum --locked
cargo clippy -p rustic-continuum --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```
