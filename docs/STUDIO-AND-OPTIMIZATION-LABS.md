<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Studio, Opt-In Time Budget, Parallel Intelligence & Self-Improvement Lab (`M139`)

**Schemas:** `rustic-studio-v1` (`#286`) · `rustic-time-budget-v1` (`#300`) · `rustic-parallel-eval-v1` (`#303`) · `rustic-self-lab-v1` (`#304`) · `rustic-studio-labs-broker-v1` · **ADRs:** `ADR-0002`, `ADR-0005`, `ADR-0006`, `ADR-0007` · **Editions:** `#![no_std]` + `#![forbid(unsafe_code)]`, offline-first, Clean Edition (`--no-default-features`, `0% AI`) safe.

Wave 5 Finale (`M139`) completes four developer, personal-workflow, and optimization subsystems under strict `ADR-0002` authority boundaries, deterministic offline verification, and zero silent privilege escalation:

1. **RusticOS Studio & Honest Self-Hosting Matrix (`#286`):** Isolated workspace app creation, round-trip visual layout editing preserving hand-written business logic byte-for-byte, signed `rpkg-v2` packaging, sandboxed trial execution (`modifies_live_os == false`), offline/no-AI parity, and an explicit matrix distinguishing native in-OS steps from host-assisted cross-compilation (`host_assisted_proves_self_hosting == false`).
2. **Opt-In Local Personal Time Budget (`#300`):** Off-by-default (`collection_enabled == false`) local workflow accounting that structurally forbids raw keystrokes, screenshots, `/vault`, and protected fields, merges overlapping intervals to prevent concurrent double-counting (`double_counted_ms == 0`), drafts non-auto-scheduled skills strictly for local human review (`auto_scheduled == false`, `outbound_data_sent == false`), stops immediately on disable, and erases both raw history and derived suggestions on delete (`derived_artifacts_remaining == 0`).
3. **Parallel Intelligence Evaluation (`#303`):** Pre-sealed `FixedEvalPlan` with SHA-256 `sealed_eval_inputs_digest`, isolated per-worker branches and narrow authorities, repeated matched trials that unconditionally exclude faster candidates failing any correctness gate, honest noisy-timing uncertainty (`InconclusiveNoisyTiming`), shared budget and worker-timeout reclamation, stale/late and changed-baseline output rejection, unapproved-new-work patch combination (`inherited_approvals == 0`, `requires_fresh_evaluation == true`), and strict separation between scoring and promotion (`scoring_grants_promotion == false`).
4. **Controlled Self-Improvement Lab (`#304`):** Repeatable hardware/build-profile regression detector that suppresses one-off spikes (`IgnoredOneOffSpike`) and deduplicates repeat incidents (`DeduplicatedIncident`); pinned disposable checkout (`modifies_running_os == false`, `modifies_own_authority == false`) with a fail-closed write fence rejecting policy, validation, benchmark, evaluation-input, production, credential, `/vault`, and deployment paths; independent build/correctness/accessibility/rendering/limits/recovery checks plus environmental drift detection; immediate budget-exhaustion halting with transparent retention of failed attempts (`failed_attempts_retained == true`); and local unified patch + draft PR assembly verified from a clean checkout with non-negotiable human-authorization invariants (`auto_pushed == false`, `auto_pr_submitted == false`, `live_replacement_performed == false`, `privilege_expanded == false`, `requires_separate_human_auth == true`).

---

## 1. Architecture & Module Responsibilities

| Issue | Subsystem & Schema | Primary Modules | Core Guarantees |
| --- | --- | --- | --- |
| `#286` | RusticOS Studio & Self-Hosting Matrix (`rustic-studio-v1`) | `crates/pkg/src/studio.rs`, `crates/pkg/src/studio/{wizard,layout,builder}.rs`, `crates/pkg/tests/studio_workflow.rs`, `apps/rbus-broker/src/studio_ops.rs` (`sys.studio_build_pkg`) | `ToolchainMatrix` & 4-stage `SelfHostingStage` (`HOST_ASSISTED_PROVES_SELF_HOSTING == false`), `StudioWorkspace::create_project`, `VisualLayoutEditor` preserving hand-written logic byte-for-byte (`hand_written_logic_preserved == true`), `run_isolated_preview` (`modifies_live_os == false`), signed `PackageV2` export, and byte-identical offline/no-AI parity (`artifacts_byte_identical == true`). |
| `#300` | Opt-In Time Budget (`rustic-time-budget-v1`) | `crates/agent/src/time_budget.rs`, `crates/agent/src/time_budget/{observer,detector,forecast}.rs`, `crates/agent/tests/time_budget.rs`, `apps/rbus-broker/src/studio_ops.rs` (`sys.time_budget_op`) | Default-OFF `TimeBudgetObserver` (`PRODUCTIVITY_SCORING_ENABLED == false`, `EMPLOYER_MONITORING_SUPPORTED == false`), hard `ProtectedContentRejected` exclusions, interval-union `PatternDetector` (`double_counted_ms == 0`), `SavingsForecaster` (`ForecastLabel::Estimate`) + dry-run `DraftSkillProposal` (`scheduled_jobs == 0`, `outbound_bytes == 0`, `grants_created == 0`), immediate disable stop (`events_recorded_after_disable == 0`), and zero-remnant `delete_history` (`derived_suggestions_remaining == 0`). |
| `#303` | Parallel Intelligence Evaluation (`rustic-parallel-eval-v1`) | `crates/continuum/src/optimization_labs.rs`, `crates/continuum/src/optimization_labs/parallel_eval.rs`, `crates/continuum/tests/parallel_and_self_lab.rs` | Pre-sealed `FixedEvalPlan` + SHA-256 `sealed_eval_inputs_digest`, unique per-worker `branch_id` & `worker_authority_id`, repeated matched trials, unconditional correctness gating, `InconclusiveNoisyTiming`/`Tie`/`NoAcceptableCandidate` honesty, budget/timeout worker reclamation, stale & changed-baseline rejection, unapproved-new-work `combine_candidates`, and `scoring_grants_promotion == false`. |
| `#304` | Controlled Self-Improvement Lab & Draft Proposals (`rustic-self-lab-v1`) | `crates/continuum/src/optimization_labs/self_lab.rs`, `crates/continuum/src/optimization_labs/patch_proposal.rs`, `crates/continuum/tests/parallel_and_self_lab.rs` | `RegressionTrigger` (matching hardware/build profile, spike suppression, incident dedup), pinned disposable checkout (`modifies_running_os == false`, `modifies_own_authority == false`), write-scope fence, 6 independent checks + env drift detection, budget-cap stop, `failed_attempts_retained == true`, `DraftPatchProposal` + `reproduce_from_clean_checkout`, and `enforce_human_auth_gate`. |
| `M139` | Live `service:sys` Broker Actions (`rustic-studio-labs-broker-v1`) | `apps/rbus-broker/src/studio_ops.rs` (wired via `lib.rs`, `sys_ops.rs`, `engine/{dispatch_routes,call_requirements,tests_core}.rs`) | Exposes `sys.studio_build_pkg`, `sys.time_budget_op`, `sys.parallel_eval_run`, and `sys.self_lab_propose` under `ADR-0002` `READ`/`WRITE` gating, `/vault` & traversal denial, and Clean Edition (`0% AI`) honesty. |

---

## 2. RusticOS Studio Self-Hosting Matrix (`#286`)

Host-assisted builds are never mislabeled as native self-hosting (`host_assisted_proves_self_hosting == false`). Every stage is reported in its true execution tier:

| Stage | Current Classification | Executed Where | Honesty & Isolation Boundary |
| --- | --- | --- | --- |
| Project scaffolding & workspace isolation (`init`) | **Native in RusticOS** | Isolated user workspace (`/work/...`) | Rejects `/bin`, `/etc`, `/boot`, `/sys`, `/vault`, and traversal (`modifies_live_os == false`). |
| Visual layout editing (`visual_edit`) | **Native in RusticOS** | Structured layout AST only | Hand-written business logic digest verified unchanged (`hand_written_logic_preserved == true`); destructive overwrite denied. |
| Signed `rpkg-v2` packaging & digest verification (`package_v2`) | **Native in RusticOS** | Pure `#![no_std]` `rustic-pkg` + `rustic-crypto` | Deterministic SHA-256 / Ed25519 packaging offline with `ai_required == false` and `network_calls == 0`. |
| Isolated sandbox trial execution (`run_isolated`) | **Native in RusticOS** | Isolated Ring-3 trial sandbox | Never mutates live installed OS binaries or grants (`modifies_live_os == false`). |
| Full Rust workspace cross-compilation (`build`) | **Host-Assisted** | Host `rustc` / `cargo` toolchain | Explicitly reported as `host_assisted`; `claim_host_as_self_hosted=true` is rejected (`RBusError::Denied`). |
| Automated QEMU desktop & regression CI | **Host-Assisted** | Host QEMU / `tools/xtask` harness | Reproducible verification harness; never represented as on-target native compiler self-hosting. |

---

## 3. Parallel Evaluation & Self-Improvement Lab Contracts (`#303`, `#304`)

### 3.1 Parallel Evaluation Guarantees (`#303`)
- **Fixed plan before worker launch:** `FixedEvalPlan::seal` commits `task_id`, `baseline_rev`, allowlisted `permitted_change_set`, independently sealed `sealed_eval_inputs_digest` (SHA-256 via `rustic_crypto`), mandatory `correctness_gates`, `SharedResourceBudget` (`max_compute_units`, `max_wall_ms`, `max_cost_micros`), `worker_timeout_ms`, `trials_per_candidate >= 2`, variance ceilings, and `StopConditions` into a deterministic `sealed_plan_digest`.
- **Independent worker isolation:** `ParallelEvaluator::register_worker` rejects duplicate `worker_id`, duplicate `branch_id`, duplicate `worker_authority_id`, `can_access_sibling_branches == true`, `can_access_eval_inputs == true`, undisclosed providers, or paths outside the fixed allowlist.
- **Correctness supremacy & honest uncertainty:** Any candidate failing a single mandatory gate on any trial is unconditionally excluded (`CandidateVerdict::ExcludedFailedCorrectness`) regardless of speed. Overlapping 95% confidence intervals or excessive variance (`latency_cv_pct > max_acceptable_cv_pct`) report `EvalOutcome::InconclusiveNoisyTiming` (`recommended_candidate_id == None`). Both `compute_overhead_vs_single_x100` and `elapsed_overhead_vs_single_ms` are reported explicitly against `SingleWorkerBaseline`.
- **Patch combination & promotion separation:** `combine_candidates` detects overlapping line hunks (`conflicts_detected`) and ALWAYS marks combined output—conflicting or disjoint—as new unapproved work (`inherited_approvals == 0`, `inherited_score_valid == false`, `requires_fresh_evaluation == true`). Scoring never auto-promotes (`scoring_grants_promotion == false`); `request_promotion_selection` requires explicit separate confirmation and rejects excluded or baseline-drifted candidates.

### 3.2 Controlled Self-Improvement Lab Guarantees (`#304`)
- **Repeatable regression trigger:** `RegressionTrigger::evaluate` requires both matching `(hardware_profile, build_profile)` and `repeatable_sample_count >= min_samples` exceeding both percentage and sigma thresholds. Single samples or isolated spikes return `TriggerDecision::IgnoredOneOffSpike`; repeat reports return `TriggerDecision::DeduplicatedIncident` with the original `incident_id`.
- **Disposable pinned checkout & write fence:** `SelfImprovementLab` enforces `modifies_running_os == false`, `modifies_own_authority == false`, pinned `pinned_rev`, and a fail-closed write fence rejecting `eval_inputs`/benchmarks (`EvalInputTamperingRejected`) as well as `/etc/agents/policy`, `/vault`, credentials, production paths, deployment permissions, and any unapproved source file (`OutOfScopeWriteForbidden`).
- **Independent checks, drift, budget stop & visible failures:** Every attempt must pass build, correctness, accessibility, rendering fidelity, resource limits, recovery, and matching environment profile (`EnvDriftDetected`). Exhausting `max_compute_units`, `max_wall_ms`, or `max_attempts` halts immediately (`StoppedBudgetExhausted`). All failed attempts stay recorded in `LabEvidenceSummary` (`failed_attempts_retained == true`, `unresolved_regression == true` when no candidate passes).
- **Human-gated local proposals:** `assemble_draft_proposal` emits a local unified diff and markdown PR draft (method, before/after metrics, trade-offs, licensing, rollback steps, and retained failure count) enforcing `auto_pushed == false`, `auto_pr_submitted == false`, `live_replacement_performed == false`, `privilege_expanded == false`, and `requires_separate_human_auth == true`. `enforce_human_auth_gate` blocks `Publish`, `Merge`, `Release`, and `Install` without separate human authorization, and `reproduce_from_clean_checkout` verifies patch digest integrity and metric reproduction on a clean checkout at `pinned_rev`.

---

## 4. Verified Negative Cases & Fail-Closed Boundaries

| Negative Case | Issue | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- | --- |
| Claiming host-assisted build proves self-hosting | `#286` | `sys.studio_build_pkg op=matrix claim_host_as_self_hosted=true` | `RBusError::Denied("host_assisted_not_self_hosting")`; `host_assisted_proves_self_hosting == false`. |
| Studio touching live OS or overwriting hand-written logic | `#286` | `modify_live_os=true`, `/etc/...` workspace, or `overwrite_hand_written=true` | `RBusError::Denied`; `modifies_live_os == false`, `hand_written_logic_preserved == true`. |
| Time-budget capture while disabled or after `disable` | `#300` | `sys.time_budget_op op=record_event` before `enable` or after `disable` | `RBusError::Denied("collection_disabled")`; default `collection_enabled == false`. |
| Raw keystrokes, screenshots, `/vault`, or protected telemetry | `#300` | Non-empty `raw_keystrokes`, `screenshot_bytes`, `vault_path`, `protected_field`, or secret marker | `RBusError::Denied("protected_telemetry_forbidden")`; `raw_input_captured == false`. |
| Concurrent event double-counting or auto-schedule/egress | `#300` | Overlapping `[100..200]` + `[150..250]` intervals, or `auto_schedule=true` / `send_outbound=true` | Attributed union = `150 ms` (`double_counted_ms == 0`); auto-schedule/egress denied (`RBusError::Denied`); `delete_history` leaves `derived_artifacts_remaining == 0`. |
| Faster candidate failing correctness gates | `#303` | `correctness_passed == false` (e.g., broken pixel fidelity at 3.1 ms vs 9.2 ms passing) | Unconditionally `CandidateVerdict::ExcludedFailedCorrectness`; excluded from winner selection and promotion. |
| Noisy timing, timeout, budget cap, late/stale, or changed baseline | `#303` | High-CV/overlapping trials, `elapsed_ms > worker_timeout_ms`, budget exhaustion, late arrival, or `notify_baseline_changed` | `InconclusiveNoisyTiming`, clean `reclaimed_workers`, `StaleOutputRejected`, and `BaselineChangedRequiresFreshEval` / `InvalidatedBaselineChanged`. |
| Combining passing patches (conflicting or disjoint) | `#303` | `combine_candidates` / `sys.parallel_eval_run op=combine` | Conflicts reported explicitly; `inherited_approvals == 0`, `inherited_score_valid == false`, `requires_fresh_evaluation == true`. |
| One-off timing spike or duplicate regression incident | `#304` | Single outlier sample or repeat observation for same `(incident_key, hw, build)` | `TriggerDecision::IgnoredOneOffSpike` and `TriggerDecision::DeduplicatedIncident`. |
| Eval tampering, out-of-scope write, broken rendering/a11y, drift, or budget exhaustion | `#304` | Mutating `eval_inputs`, `/etc/agents/policy`, `/vault/...`, `deploy/...`, failing render/a11y, drifted build profile, or exceeding compute/wall cap | Rejected with explicit `LabRejectionReason` / `RBusError::Denied`, halted on budget cap, and all failed attempts preserved (`failed_attempts_retained == true`). |
| Auto-push, auto-PR, live replacement, or unapproved publish/merge/release/install | `#304` | `enforce_human_auth_gate(..., false)` or broker `auto_push`/`auto_submit_pr`/`replace_live_os`/`expand_privilege=true` | `SeparateHumanAuthRequired` / `RBusError::Denied("self_lab_safety_invariant_violation")`; tampered unified patch rejected with `PatchDigestMismatch`. |
| Missing `ADR-0002` `READ`/`WRITE` grant or `/vault` / `..` path | `M139` | Untrusted caller, `READ`-only caller on mutating ops, or `/vault` / traversal args | `RBusError::Denied` enforced in `studio_call_requirements` before any state mutation. |

---

## 5. Reproduction & Verification Commands

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Formatting
cargo fmt --all -- --check

# 2. #286 RusticOS Studio & #300 Opt-In Time Budget (crates/pkg, crates/agent)
cargo test -p rustic-pkg --locked
cargo test -p rustic-agent --test time_budget --locked

# 3. #303 Parallel Intelligence & #304 Self-Improvement Lab acceptance tests (crates/continuum)
cargo test -p rustic-continuum --test parallel_and_self_lab --locked

# 4. Live RBus Broker actions — Clean Edition (0% AI) & Default features
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo test -p rustic-rbus-broker --locked

# 5. Strict Clippy checks (host tests + bare-metal #![no_std] x86_64-unknown-none)
cargo clippy -p rustic-continuum -p rustic-rbus-broker --tests -- -D warnings
cargo clippy -p rustic-continuum -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 6. Modularity ceilings (<= 1,500 LOC) & architectural invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 6. Honest Scope & Known Limitations

1. **Host-Assisted Cross-Compilation vs Self-Hosted Native Rust Compiler (`#286`):** Packaging (`rpkg-v2`), signing, visual layout editing, and isolated trial execution are implemented in pure `#![no_std]` Rust, whereas full Rust workspace compilation remains host-assisted (`host_assisted_proves_self_hosting == false`). Native in-OS `rustc`/LLVM self-hosting is not claimed in `M139`.
2. **Deterministic Offline Fixtures vs External Multi-Provider Runs (`#303`):** `crates/continuum/src/optimization_labs/parallel_eval.rs` verifies isolation, fixed sealed plans, integer-math matched-trial confidence intervals, noise/timeout/budget/staleness handling, and unapproved patch combination deterministically offline (`0% AI`). Live external multi-model provider dispatch and physical bare-metal micro-architectural variance remain outside offline host fixture claims.
3. **Simulated Disposable Checkout & Clean-Checkout Repro (`#304`):** `SelfImprovementLab` and `reproduce_from_clean_checkout` enforce pinned revisions, write-scope fencing, independent check gates, unified diff generation, SHA-256 tamper checks, and hard local-only safety invariants in pure `#![no_std]` Rust. Executing actual `git checkout`/`cargo build` subprocesses inside an isolated VM/container runner is delegated to the external host or developer workflow after separate human review.
4. **Clean Edition (`0% AI`) Parity:** All `#286`, `#300`, `#303`, `#304` broker actions and `crates/continuum/src/optimization_labs*` compile and pass cleanly under `--no-default-features` and `x86_64-unknown-none` with zero AI/LLM crate dependencies (`ai_enabled == false` on Clean Edition profiles).
