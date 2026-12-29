<!-- SPDX-License-Identifier: Apache-2.0 -->

# Deterministic Intent Planner, CoW Change Trials, Staged Updates, Ghost Apps, and Shadow Mode (`M126`)

This guide is the unified architecture, workflow, verification, and safety-boundary reference for RusticOS Wave 3 / `M126`:

- **Deterministic Intent Planner (`#264`)** — `rustic-intent-plan-v1` (`crates/agent/src/intent_planner.rs` + `solver.rs`, `executor.rs`, `photo_fixture.rs`)
- **Unified CoW Change Preview (`#257`)** — `continuum-trial-v1` (`crates/continuum/src/trial.rs`)
- **Focus/Battery-Aware Staged Updates & Clean Uninstall (`#261`)** — `crates/continuum/src/staged_updates.rs`
- **Disposable Ghost Apps (`#270`)** — `crates/continuum/src/ghost_apps.rs`
- **Longitudinal Non-Mutating Shadow Mode (`#310`)** — `rustic-shadow-mode-v1` (`crates/agent/src/shadow_mode.rs` + `mailbox.rs`, `session.rs`)

All five subsystems are implemented in pure `#![no_std]` + `#![forbid(unsafe_code)]` Rust with zero third-party crates, zero kernel changes, zero `RusticFS` on-disk metadata format changes (`ADR-0005`), zero coarse permission tiers (`ADR-0002`), and 100% offline / 0% AI Clean Edition compatibility (`inference_enabled = false`).

---

## 1. Unified Architecture Overview

```mermaid
flowchart LR
    Goal["Structured Manual Goal\n(NL = Untrusted Proposal)"] --> Planner["Deterministic Intent Planner\nrustic-intent-plan-v1 (#264)"]
    Planner -->|"Cycle / Ambiguity /\nTrade-off Guard"| Branch["Mission Branch Staging\nPer-step Live Grant & Version Check"]
    Branch -->|"DraftCreatedOnly\nMeasured MIME/Base64 Verify"| Draft["Verified Local Draft\nsent_external_count == 0"]

    Pkg["Install / Upgrade / Remove /\nConfigEdit / ModelLoad"] --> Trial["TrialSession CoW Preview\ncontinuum-trial-v1 (#257)"]
    Trial -->|"RusticFs CoW Branch\nMeasured / Estimated / Unknown"| Diff["Before vs After Diff\nReclaim or Exact-Digest Promote"]

    Upd["StagedUpdateManager (#261)\nFocus & Battery Gating"] -->|"Last-Known-Good Pin\nBoot-Loop Breaker <= 2"| PkgMgr["rustic_pkg::PkgManager\nShared-Dep Clean Uninstall"]

    GhostReq["One-Off App Open"] --> Classify["BackendClassifier (#270)\nVerified / Experimental / Unavailable"]
    Classify -->|"Disposable RusticFs CoW\nSingle-Document Grant"| Ghost["GhostSession\nExport 1 File OR Fresh Install"]

    Mail["SyntheticMailbox / Opt-In Read\nTime-Limited ShadowReadScope"] --> Shadow["ShadowSession & ShadowRecorder\nrustic-shadow-mode-v1 (#310)"]
    Shadow -->|"0 Outbound / 0 Read Effects\nNoSafeReadMode Skipped"| Review["Longitudinal Human Review\nPromote 1 Narrow Category Only"]
```

### 1.1 Deterministic Intent Planner (`#264`)

Implemented under `crates/agent/src/intent_planner.rs` (`solver.rs`, `executor.rs`, `photo_fixture.rs`):

- **Structured Manual-First Input (`GoalInput::StructuredForm`):** Manual structured goal forms are the primary execution contract (`INTENT_PLANNER_SCHEMA = "rustic-intent-plan-v1"`). Optional natural-language text (`GoalInput::NaturalLanguageProposal`) is treated strictly as an untrusted proposal: `plan_goal` refuses to plan or execute it until explicitly converted via `propose_structured_goal_from_nl` and confirmed by a human (`confirmed_by_human == true`). Embedded prompt-injection or authority-escalation instructions fail closed immediately (`PlanError::UntrustedProposalAuthorityEscalation`).
- **Deterministic Bounded Action-Graph Solver (`plan_goal`):** Consumes authenticated handlers from `LivingObjectRegistry` alongside typed `ActionNode` descriptors, filtering strictly by live `ADR-0002` grants (`LivingActionGrant`), locality (`LocalityPolicy::LocalOnly` vs `RemoteAllowed`), inference availability (`inference_enabled`), memory/cost ceilings, and effect class. Explicitly detects:
  - **Cycles (`PlanError::CycleDetected`):** 3-color DFS checks both explicit `depends_on` references and artifact-type transition cycles.
  - **Ambiguity (`PlanError::AmbiguousGoal`):** Multiple distinct valid plans surface deterministic `DisambiguationChoice` entries requiring explicit `preferred_route_id` selection.
  - **Unsatisfiable constraints (`PlanError::UnsatisfiableConstraints`):** Surfaces plain-language `TradeoffAlternative` options (split local drafts, raise attachment ceiling, lower quality floor, or start a separate explicitly authorized remote workflow) and **NEVER** silently falls back to uploading files to an external link (`silent_external_fallback_refused == true`).
- **Content-Addressed Plan Pinning:** Every `ExecutionPlan` computes a SHA-256 `plan_digest` pinned to `(schema_version, goal, steps, input_revisions, handler_versions)`, displaying each step's `InformationFlow`, estimated cost, and rollback limits.
- **Branch Staging, Live Rechecks & Independent Verification (`execute_plan_in_branch`):**
  - Rechecks live `LivingActionGrant` permissions, `LivingObjectRegistry` catalog generation, and pinned handler versions **before every step dispatch**. Mid-plan handler upgrades or removals invalidate outdated consent (`PlanExecError::StaleConsentAfterHandlerChange`), and mid-plan permission revocations halt execution fail-closed (`PlanExecError::LivePermissionRevoked`).
  - Strictly separates **draft creation** from **sending** (`DraftDeliveryState::DraftCreatedOnly`, `sent_external_count == 0` unless `separate_send_approved == true`).
  - **Never equates an accepted tool call with a verified outcome:** independently inspects staged branch artifacts for exact file count, JPEG/text readability, minimum quality floor, and **actual measured RFC 2045 Base64 (+33.3% + CRLF breaks) + MIME header/envelope bytes**, while proving original files remain byte-identical via SHA-256.
  - Uses `StepIdempotencyLedger` so interruption and retry finish pending steps with `duplicate_dispatches == 0` and explicit `completed_steps` vs `pending_steps` reporting.

### 1.2 CoW Change Preview (`#257`)

Implemented in `crates/continuum/src/trial.rs` (`TRIAL_SCHEMA_VERSION = "continuum-trial-v1"`):

- Models `ChangeKind::{Install, Upgrade, Remove, ConfigEdit, ModelLoad}` with a deterministic dependency solver, package provenance (`signer_pubkey`, `channel`, `source_identity`), affected services, resource estimates, restart requirements, and rollback coverage (`RollbackCoverage::{FullCow, PartialUserDataOnly, ManualRequired}`).
- Attaches explicit epistemic tags to every prediction: `PredictionBasis::{Measured, Estimated, Unknown}` paired with `EvidenceDomain::{HostFixture, BootedQemuGuest, DisposableVm, UntestedPhysicalHardware}`.
- Executes previews inside real `RusticFs<D>` CoW branches (`TrialSession`) with `external_dispatches == 0`, producing before-vs-after inventory and startup-probe diffs with clean `reclaim` or exact-digest `promote`. System-level changes outside filesystem branch scope are gated behind validated disposable-VM escalation (`TrialError::SystemEscalationRequiresValidatedVm`).

### 1.3 Focus/Battery-Aware Staged Updates & Clean Uninstall (`#261`)

Implemented in `crates/continuum/src/staged_updates.rs`:

- Enforces `UpdatePreferences` (`ad_free_guaranteed: true`, zero sponsored placements, update timing windows, bandwidth caps, low-battery/focus deferral thresholds, and preservation of user appearance/customizations).
- Coordinates `StagedUpdateManager` with `FocusState` / `PowerState` gating, crash-recoverable `StagedCommitRecord`, last-known-good CoW snapshot pinning, a strict restart-loop breaker (`MAX_CONSECUTIVE_BOOT_FAILURES = 2` triggering automatic safe rollback while preserving unsaved user drafts), and foreground responsiveness telemetry (`StagingResourceReport`).
- Implements deterministic clean uninstall (`uninstall_with_accounting`) over `rustic_pkg::PkgManager`: removing 1 of 2 apps sharing a dependency keeps the sibling starting cleanly, preserves user documents under `/home` and `/var/data`, and explicitly accounts for remaining files, permissions, and background jobs.

### 1.4 Disposable Ghost Apps (`#270`)

Implemented in `crates/continuum/src/ghost_apps.rs`:

- `BackendClassifier` classifies packages across `ExecutionBackend::{NativeRustic, WasiSandboxed, LinuxAppDomain, WindowsAppDomain, MacOsAppDomain, AndroidAppDomain, IosAppDomain}` with honest `BackendMaturity::{Verified, Experimental, Unavailable}` and explicitly flags `cow_alone_is_not_process_isolation: true`.
- `GhostSession` runs supported fixtures inside a disposable `RusticFs<D>` CoW layer with bounded storage/network/device/background-process quotas and refuses unsupported/unisolated launches (`GhostError::IsolationUnavailable` + structured `CompatibilityReport`).
- Separates single-document read/write scoping (`GhostDocumentGrant`), single-file output export (`export_selected_output`, keeping the app uninstalled), and full installation (`promote_to_installed`, requiring fresh installation permissions and rejecting stale trial grants).
- Blocks out-of-scope writes (`GhostError::OutOfScopeWriteDenied`) and background persistence (`GhostError::BackgroundPersistenceDenied`), and cleans up completely on close, crash, timeout, or reboot (`cleanup_after_termination`, `reconcile_ghost_after_reboot`).

### 1.5 Longitudinal Non-Mutating Shadow Mode (`#310`)

Implemented under `crates/agent/src/shadow_mode.rs` (`mailbox.rs`, `session.rs`):

- **Safe Starting Point (`SyntheticMailbox`) & Time-Limited Scope (`ShadowReadScope`):** Defaults to deterministic synthetic mailbox fixtures (`generate_synthetic_7day_mailbox()`, 21 messages across 7 days, mixed read/unread states, flags, folders, and 2 untouched pre-existing drafts). Inspecting a `LiveMailbox` fails closed (`ShadowError::LiveMailboxOptInRequired`) unless `live_mailbox_opt_in == true`, and expired scopes fail closed (`ShadowError::ReadScopeExpired`). Every read emits a transparent `DataExposureReport` showing scope, mailbox kind, exposed message/byte counts, fields, destination, and `read_side_effects_performed == 0`.
- **Isolated `ShadowRecorder`:** Intercepts `Classify`, `DraftReply`, `SendMail`, `DeleteMail`, `Notify`, and `ScheduleWork` actions with `outbound_action_requests == 0` (`try_outbound_dispatch` structurally fails closed). Any tool lacking a verified safe read-only simulation mode (`supports_safe_read_only_simulation == false`) is never invoked and is logged in `skipped_tools` with `ShadowSkipReason::NoSafeReadMode` and a plain-language limitation note.
- **Longitudinal Review, Calibration & Narrow Single-Category Promotion:**
  - `review_proposal` records `ReviewDecision::{Accepted, Rejected, Edited, Skipped, Unreviewed}` and counts `harmful_false_positives` explicitly.
  - `ShadowCategoryMetrics` computes `reviewed_acceptance_rate_bps` strictly over reviewed proposals (`None` when `reviewed_count == 0`) with `unreviewed_never_infers_trust == true`.
  - Supports indefinite simulation (`indefinite_simulation_allowed == true`), full deletion/zeroization of stored proposals (`purge_proposals`), and explicit human promotion of **ONE narrow category** (`promote_category_to_live_policy`) into a concrete `ADR-0002` `PolicyRule` compatible with `/etc/agents/policy`.
  - All other categories remain `ShadowExecutionMode::SimulatedOnly`, and **all historical simulated proposals remain permanently inert** (`permanently_inert == true`, `replayed_backlog_count == 0`, `attempt_replay_historical_proposal` fails closed with `HistoricalProposalPermanentlyInert`).

---

## 2. Offline / 0% AI Clean Edition Manual Workflows

Every workflow in `M126` operates deterministically offline with zero local or remote AI inference enabled:

1. **200-Photograph Local Email Draft (`#264`, `inference_enabled = false`):**
   - Fill out `PhotoEmailDraftRequest` (or `GoalInput::StructuredForm`) targeting 200 photos under `/work/photos`, output branch `/missions/42/work/drafts`, attachment limit `2_500_000` bytes, minimum quality `75%`, `LocalityPolicy::LocalOnly`, `inference_enabled: false`.
   - Call `plan_email_photo_draft` to compute the optimal offline quality that satisfies the limit *after* RFC 2045 Base64 (+33.3% + CRLF breaks) and MIME envelope overhead, and inspect `plan.render_summary()` (steps, flow, rollback limits, `plan_digest`).
   - Approve with `PlanConsent::approve_plan(&plan)` and execute via `execute_plan_in_branch`. Originals stay byte-identical, all 200 staged JPEGs pass header/magic readability and quality checks, and the draft stays local (`DraftCreatedOnly`, `sent_external_count == 0`).
2. **CoW Change Preview & Reclaim/Promote (`#257`):**
   - Run `TrialSession` for an offline `Install`, `Upgrade`, `Remove`, or `ConfigEdit` plan on a disposable `RusticFs` CoW branch; inspect before/after inventory diffs and epistemic `Measured`/`Estimated`/`Unknown` labels; reclaim cleanly or promote by exact digest.
3. **Manual Focus/Battery-Aware Update & Clean Uninstall (`#261`):**
   - Defer updates automatically during active focus or low battery; stage manually with bandwidth caps; verify automatic last-known-good rollback on simulated startup failure; run `uninstall_with_accounting` to remove one package cleanly while preserving shared dependencies and `/home` documents.
4. **One-Off Document Viewing in a Ghost App (`#270`):**
   - Open an untrusted or one-off fixture document inside a `GhostSession` with a single-document `GhostDocumentGrant`; export only the single approved output file via `export_selected_output`; discard the ghost session so live package inventory and startup registrations remain byte-identical.
5. **7-Day Deterministic Shadow Evaluation & Narrow Policy Promotion (`#310`):**
   - Run `ShadowSession::run_7day_synthetic_simulation` against `generate_synthetic_7day_mailbox()`, verify byte-identical mailbox SHA-256 digest before/after and `outbound_action_requests == 0`, review proposals longitudinally, optionally promote `Classify` alone into a concrete `/etc/agents/policy` rule with zero backlog replay, and purge stored proposals whenever desired.

---

## 3. Negative Cases & Fail-Closed Security Invariants

| Subsystem | Negative Case | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| `#264` Intent Planner | Raw natural-language text passed directly to `plan_goal` | Rejected with `PlanError::UnconfirmedNaturalLanguageProposal`; never auto-executed without explicit human structured confirmation. |
| `#264` Intent Planner | Prompt injection / privilege escalation in NL proposal (`grant admin`, `read /vault`) | Rejected immediately with `PlanError::UntrustedProposalAuthorityEscalation`. |
| `#264` Intent Planner | Unsatisfiable size + quality constraint (e.g., 200 photos at `>= 85%` in `600 KB`) | Returns `PlanError::UnsatisfiableConstraints` with plain-language trade-off options and `silent_external_fallback_refused == true`; zero external upload. |
| `#264` Intent Planner | Action-graph cycle (`A <-> B`) or competing valid routes | Rejected explicitly with `PlanError::CycleDetected` or `PlanError::AmbiguousGoal { choices }`. |
| `#264` Intent Planner | Defective tool returns `tool_call_accepted: true` with corrupt bytes or Base64+MIME overshoot | Independent verifier fails closed with `PlanExecError::OutcomeVerificationFailed` (`verified_outcome == false`). |
| `#264` Intent Planner | Handler upgraded (`1.0.0 -> 2.0.0`) or grant revoked mid-plan | Consent invalidated (`PlanExecError::StaleConsentAfterHandlerChange`) or dispatch blocked (`PlanExecError::LivePermissionRevoked`); retry after interruption incurs `duplicate_dispatches == 0`. |
| `#257` CoW Preview | System-level change exceeding filesystem branch isolation | Rejected with `TrialError::SystemEscalationRequiresValidatedVm`; live tree untouched (`external_dispatches == 0`). |
| `#261` Staged Updates | Low disk, interrupted staging, power loss during activation, or consecutive boot failures | Recovers cleanly to last-known-good CoW snapshot, preserves unsaved user drafts, and breaks restart loops (`MAX_CONSECUTIVE_BOOT_FAILURES = 2`). |
| `#270` Ghost Apps | Out-of-scope write, background persistence, unsupported binary, or promoting with stale trial grants | Fails closed (`OutOfScopeWriteDenied`, `BackgroundPersistenceDenied`, `IsolationUnavailable` + `CompatibilityReport`); promotion requires fresh install grants; crash/reboot cleanup restores byte-identical live state. |
| `#310` Shadow Mode | Tool lacking safe read-only simulation mode (e.g., IMAP `FETCH` setting `\Seen`) | Never executed; recorded in `skipped_tools` with `ShadowSkipReason::NoSafeReadMode` and plain-language limitation note. |
| `#310` Shadow Mode | Live mailbox without explicit opt-in, or expired `ShadowReadScope` | Rejected fail-closed (`LiveMailboxOptInRequired`, `ReadScopeExpired`); zero bytes exposed. |
| `#310` Shadow Mode | Promoting `Classify` to live policy or attempting backlog replay / unreviewed trust inflation | `SendMail`/`DeleteMail` stay `SimulatedOnly`; `replayed_backlog_count == 0` (`HistoricalProposalPermanentlyInert`); unreviewed items keep `reviewed_acceptance_rate_bps == None` (`unreviewed_never_infers_trust == true`). |

---

## 4. Measured Fixture Results

Deterministic host fixture metrics measured by `cargo test -p rustic-agent --test intent_planner_and_shadow --locked`:

| Fixture | Measured Parameters | Verified Result |
| --- | --- | --- |
| `#264` 200-Photo Offline Email Draft (`inference_enabled = false`) | 200 synthetic JPEG fixtures (`photo_001.jpg`..`photo_200.jpg`, `~11.6–12.4 KiB` each, `2,400 x 1,600`, `q = 95%`), `max_attachment_bytes = 2,500,000`, `min_quality_pct = 75%` | Original batch exceeds limit once Base64 (+33.3% + CRLF) & MIME headers apply (`overhead_ratio >= 1.35x`, `> 3.2 MiB` MIME). Planner selects optimal local quality `>= 75%` fitting strictly `<= 2,500,000` measured MIME bytes; originals SHA-256 byte-identical; 200/200 staged JPEGs pass SOI/EOI + magic sniffing; `DraftCreatedOnly`, `sent_external_count == 0`, `duplicate_dispatches == 0`. |
| `#264` Unsatisfiable Constraint Fixture | Same 200 photos with `max_attachment_bytes = 600,000` and `min_quality_pct = 85%` | Fails closed with `UnsatisfiableConstraints`, surfaces split-draft / limit-increase / quality-floor / separate-remote trade-offs, and refuses silent external upload (`silent_external_fallback_refused == true`). |
| `#310` 7-Day Synthetic Shadow Run | 21 messages across 7 days (mixed read/unread, flags, 5 folders, 2 existing drafts) + 1 unsafe tool (`legacy.imap.fetch_marks_seen`) | Mailbox SHA-256 digest byte-identical before and after (`mailbox_unchanged == true`, zero messages marked read, zero draft mutations); `outbound_action_requests == 0`; 7 transparent `DataExposureReport` entries; all 6 `ShadowActionKind` categories captured; unsafe tool skipped with `NoSafeReadMode`; single-category promotion (`Classify`) leaves 5 categories simulated and `replayed_backlog_count == 0`. |

---

## 5. Reproduction & Verification Commands

Run from the repository root with Rust toolchain on `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Formatting check across workspace
cargo fmt --all -- --check

# 2. Wave 3 / M126 Part 2: Deterministic Intent Planner (#264) & Shadow Mode (#310)
cargo clippy -p rustic-agent --all-targets --locked -- -D warnings
cargo test -p rustic-agent --locked
cargo test -p rustic-agent --test intent_planner_and_shadow --locked
cargo clippy -p rustic-agent --target x86_64-unknown-none --locked -- -D warnings

# 3. Wave 3 / M126 Part 1: CoW Change Preview (#257), Staged Updates (#261), Ghost Apps (#270)
cargo clippy -p rustic-continuum --all-targets --locked -- -D warnings
cargo test -p rustic-continuum --locked
cargo test -p rustic-continuum --test trial_staged_ghost --locked
cargo clippy -p rustic-continuum --target x86_64-unknown-none --locked -- -D warnings

# 4. Workspace modularity & architecture invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 6. Explicit Limits & Honest Validation Boundaries

1. **CoW Is Not Process Isolation (`cow_alone_is_not_process_isolation == true`):**
   - `RusticFs` Copy-on-Write branches isolate filesystem mutations so live files remain untouched and discardable, but CoW alone does **not** establish memory isolation, syscall mediation, IPC containment, or hardware device confinement. Foreign binaries (`LinuxAppDomain`, `WindowsAppDomain`, `MacOsAppDomain`, `AndroidAppDomain`, `IosAppDomain`) require verified sandbox/app-domain isolation backends and refuse unconfined native launch whenever required isolation is unavailable.
2. **Non-Reversible External Side Effects:**
   - Local branch staging (`DraftCreatedOnly`, `TrialSession`, `GhostSession`) is fully reversible by discarding the branch. Once an action crosses an external boundary (sending email after separate explicit approval, uploading to an external link, or mutating a remote mail server), filesystem rollback cannot undo external side effects.
3. **Limits of Read-Only Shadow Simulation:**
   - Shadow Mode guarantees zero local mailbox mutations and `outbound_action_requests == 0` over read-only snapshots, but cannot magically make side-effecting external protocols (such as non-`PEEK` IMAP fetches that flip server-side `\Seen` flags) safe; such tools MUST declare `supports_safe_read_only_simulation = false` and are skipped with an explicit limitation note.
   - Pure safe-Rust proposal purging (`wipe_string` with `fill(0)` + `core::hint::black_box`) clears in-crate buffers without `unsafe`, but cannot control external host allocator copies or OS swap.
4. **Honest Validation Scope Matrix:**

| Validation Domain | Status | What Is Proven |
| --- | --- | --- |
| `host_fixture` (`rustic-agent` + `RusticFs<MemoryBlockDevice>` in `rustic-continuum`) | **Verified** | All `#![no_std]` + `#![forbid(unsafe_code)]` unit & integration suites (`intent_planner_and_shadow`, `trial_staged_ghost`), `x86_64-unknown-none` cross-target clippy, and Python modularity (`<= 1,500` LOC) & architecture invariant checks. |
| `booted_qemu` | **Partial (existing baseline only)** | Existing UEFI `-smp 2` QEMU suites validate underlying `RusticFS`, `RBus` broker, and `ADR-0007` Trusted Prompts; no new dedicated M126 guest-only QEMU scenario was added in this deliverable. |
| `physical_hardware` | **`untested`** | Bare-metal x86_64 power-loss recovery during live disk activation, hardware battery/thermal telemetry sensors, real external mail servers, and real foreign-OS app-domain hypervisor isolation are not tested in host CI. |
