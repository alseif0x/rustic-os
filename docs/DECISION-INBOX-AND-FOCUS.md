<!-- SPDX-License-Identifier: Apache-2.0 -->

# Unified Decision Inbox, Timed Focus Mode, and Upfront Plan Questions (`M127`)

This guide is the unified architecture, keyboard/screen-reader accessibility workflow, security-boundary, and verification reference for RusticOS Wave 3 / `M127`:

- **Unified N-Way Decision Inbox (`#295`)** — `rustic-decision-inbox-v1` (`crates/agent/src/decision_inbox.rs`) + `rustic-attention-ui-v1` (`crates/ui/src/attention_ui.rs`) + live `service:agent` RBus actions (`decision_submit`, `decision_list`, `decision_resolve` in `apps/rbus-broker/src/decision_ops.rs`)
- **Timed Focus Interruption Budgeting & Lock-Screen Privacy (`#259`)** — `AttentionRouter` / `FocusMode` (`crates/agent/src/attention_router.rs`) + `FocusPanelUi` / `FocusProfileMode` / `redact_for_lock_screen` (`crates/ui/src/attention_ui/`, `crates/ui/src/compositor/quick_drawer.rs`) + live `service:agent` RBus actions (`focus_set`, `focus_summary`)
- **Upfront Plan-Question Extraction & Non-Blocking Attention (`#318`)** — `extract_upfront_questions`, `QuestionTiming::{AnswerableUpfront, RequiresExactContentLater}`, stale-draft invalidation, and expiry handoff summaries (`crates/agent/src/attention_router.rs`, `crates/ui/src/attention_ui/`)

All components are pure `#![no_std]` + `#![forbid(unsafe_code)]` Rust with zero new crates, zero coarse permission tiers ([ADR-0002](architecture/ADR-0002-authority-and-delegation.md)), unconditional preservation of hardware-confirmed Trusted System Prompts ([ADR-0007](architecture/ADR-0007-agent-system.md)), and 100% offline / 0% AI Clean Edition (`--no-default-features`) compatibility.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    Plan["ExecutionPlan / Mission Step"] --> Extract["Upfront Question Extractor (#318)\nAnswerableUpfront vs RequiresExactContentLater"]
    Extract --> Inbox["DecisionInbox (#295)\nrustic-decision-inbox-v1"]
    Broker["RBus Broker (service:agent)\ndecision_* / focus_*"] <--> Inbox
    Broker <--> Router["AttentionRouter (#259)\nFocusMode + Bounded Queue"]
    Inbox --> UI["DecisionInboxUi (#295)\nrustic-attention-ui-v1"]
    Router --> FocusUI["FocusPanelUi + QuickDrawer (#259)\nFocusProfileMode + Handoff"]
    UI --> A11y["Keyboard + Screen Reader\na11y_announce_current / SemanticTree"]
    FocusUI --> Bypass["ADR-0007 Trusted System Prompt\nHardware Input + 800 ms Arming"]
    UI --> Lock["Lock-Screen Redactor\nredact_for_lock_screen + clear_private_previews_on_lock"]
    FocusUI --> Lock
```

### 1.1 Split of Responsibilities

| Boundary | Crate / Module | Responsibility |
| --- | --- | --- |
| Decision authority & persistence | `crates/agent/src/decision_inbox.rs` | `DECISION_INBOX_SCHEMA = "rustic-decision-inbox-v1"`, N-way typed `DecisionRequest`, `DecisionRoute::{AgentAdvice, PolicyRoutine, HumanProtected}`, `DecisionGroup` (`grouped_never_merges_grants: true`), SHA-256 `content_digest` & revision pinning, single-winner concurrency, self-approval/timeout refusal, idempotent delivery, reboot reconciliation with `0` revived authority. |
| Interruption routing & upfront questions | `crates/agent/src/attention_router.rs` | `FocusMode::{Available, Focus, Meeting, Rest, Overnight}`, `FocusSession`, non-suppressible urgent bypass (`CriticalSystemWarning`, `TrustedSystemPrompt`, `AccessibilitySignal`, allowlisted `UrgentContact`), `extract_upfront_questions`, bounded queue + overflow summarization, `HandoffSummary`, and offline `compare_focus_vs_immediate`. |
| Live RBus service surface | `apps/rbus-broker/src/decision_ops.rs` | 5 typed `service:agent` actions (`decision_submit`, `decision_list`, `decision_resolve`, `focus_set`, `focus_summary`), `DecisionFocusRuntimeState`, and lock-screen preview wipe hooked into `reset_on_lock`. |
| Keyboard & screen-reader UI | `crates/ui/src/attention_ui.rs` (`inbox.rs`, `focus.rs`, `privacy.rs`) | `ATTENTION_UI_SCHEMA = "rustic-attention-ui-v1"`, `DecisionInboxUi`, `FocusPanelUi`, `UiDecisionCard`, `UiDecisionGroup` (`bulk_grant_merge_forbidden: true`), `a11y_announce_current`, `a11y_urgent_banner`, `SemanticTree` projection, and `redact_for_lock_screen`. |
| Compositor Quick Drawer hook | `crates/ui/src/compositor/quick_drawer.rs` | Typed `FocusProfileMode` alongside existing `dnd` toggle, `Desktop::should_bypass_focus(is_critical_or_trusted_or_a11y)`, and `Desktop::clear_private_previews_on_lock()`. |

---

## 2. Offline / 0% AI Keyboard & Screen-Reader Workflow

The entire Decision Inbox and Focus Mode workflow executes deterministically offline with AI disabled (`--no-default-features` Clean Edition). No chat prompt, LLM call, or network round-trip is required to review N-way decisions, switch focus profiles, inspect expiry handoffs, or approve protected actions.

### 2.1 Keyboard Controls (`DecisionInboxUi::handle_key`)

| Key | Action | Behavior & Invariant |
| --- | --- | --- |
| `Up` / `Down` | Select decision request | Moves selection across inbox cards and records a fresh `a11y_announce_current` announcement. |
| `1`..=`9` | Focus typed option | Focuses option `1..=9` on the active card (`OptionOutOfRange` if out of bounds; never silently maps to another option). |
| `Enter` | Apply / approve focused option | Enforces exact `content_digest` freshness, unexpired deadline, unlocked screen, and **`InputOrigin::Hardware`** for `HumanProtected` / `ActionClass::HumanOnly` options. Commits **only** the single selected card (`individual_review: true`). |
| `D` | Defer decision | Marks the active card `Deferred` without granting authority; independent tasks continue unobstructed. |
| `Esc` | Dismiss / cancel | Clears active option focus and dismisses review cleanly with zero authority granted. |
| `F` | Cycle focus mode | Cycles `Available -> Focus -> Meeting -> Rest -> Overnight -> Available` and announces the new interruption policy to the screen reader. |

### 2.2 Screen-Reader Accessibility & `SemanticTree` Guarantees

- **`a11y_announce_current(now_tick)`:** Emits a single, unambiguous announcement covering card position (`Decision 1 of 3`), title, risk level, authority route (`Advice` / `Policy routine` / `Human-only protected`), requester, blocked task count, expiry countdown, group individual-review notice, stale-evidence warning (when active), passive advisory recommendation badge, and focused option consequences + action status.
- **`a11y_urgent_banner()`:** Surfaces immediate urgent bypass alerts (critical system warnings, `ADR-0007` Trusted System Prompts, accessibility signals) and stale-draft invalidations without waiting for focus expiry.
- **Strict Separation of Recommendation vs Approval:** `UiDecisionOption::recommendation_grants_authority()` is unconditionally `false`. In `DecisionInboxUi::to_semantic_tree`, the recommendation renders as a passive `Role::Label` (`"recommendation_badge"`), completely separate from the interactive `"apply_decision"` `Role::Button`.
- **No `"Approve All"` Control:** Neither `DecisionInboxUi` nor `to_semantic_tree` ever exposes a bulk-approve button. Calling `attempt_bulk_approve_group` fails closed with `AttentionUiError::BulkGrantMergeForbidden` and records an explicit screen-reader refusal.
- **Stale / Expired Visual & Semantic Degradation:** When `live_content_digest != expected_content_digest` or `now_tick >= deadline_tick`, `"apply_decision"` degrades to a non-pressable `Role::Label` with `value = "disabled"` and explicit disabled text (`"Apply disabled (Stale draft - refresh & re-review)"` or `"Apply disabled (Expired - timeout grants no access)"`).

---

## 3. Focus Mode Matrix (`#259`)

| Mode (`FocusProfileMode` / `FocusMode`) | Routine Toasts & App Notices | Routine Pending Decisions | Independent Authorized Work | Allowlisted Urgent Contacts | Critical System Warnings | `ADR-0007` Trusted System Prompts | Accessibility Signals |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`Available`** | Immediate | Immediate | Runs normally | Immediate | Immediate | Immediate | Immediate |
| **`Focus`** | Batched for handoff | Batched (dependent steps pause only) | Continues & completes | Immediate (if allowlisted) | **Immediate bypass** | **Immediate bypass** | **Immediate bypass** |
| **`Meeting`** | Batched / muted | Batched for handoff | Continues & completes | Immediate (if allowlisted) | **Immediate bypass** | **Immediate bypass** | **Immediate bypass** |
| **`Rest`** | Batched / held | Batched for handoff | Continues & completes | Immediate (if allowlisted) | **Immediate bypass** | **Immediate bypass** | **Immediate bypass** |
| **`Overnight`** | Batched overnight | Batched for handoff | Continues & completes | Immediate (if allowlisted) | **Immediate bypass** | **Immediate bypass** | **Immediate bypass** |

### 3.1 Expiry, Early Exit, Sleep, Reboot & Clock-Jump Handoff

- Timed focus sessions (e.g., 25-minute `Focus`) automatically transition back to `Available` when `now_tick >= session_ends_tick` (including across sleep wakeups or monotonic clock jumps) or on manual early exit.
- Ending focus emits an actionable **`HandoffSummary` / `UiHandoffSummary`** reporting completed independent tasks, batched routine notice count, `summarized_overflow_count` (when the bounded queue cap `MAX_FOCUS_QUEUE = 64` summarizes older routine items), urgent bypass count, and pending/stale/expired decisions.
- **Zero Automatic Consent on Handoff:** `auto_consent_granted == false` and `individual_revalidation_required == true` unconditionally. Every pending decision must still be individually validated against live content digests, recipients, and grant lifetimes.

---

## 4. Urgent Bypass & `ADR-0007` Guarantees

1. **Zero Suppression of `ADR-0007` Trusted System Prompts:**
   - `FocusPanelUi::suppresses_trusted_prompt()` and `DecisionInboxUi::suppresses_trusted_prompt()` return `false` unconditionally across every `FocusProfileMode` (`Available`, `Focus`, `Meeting`, `Rest`, `Overnight`) and Do Not Disturb (`dnd`) toggle.
   - `FocusProfileMode::should_bypass_focus(true)` and `Desktop::should_bypass_focus(true)` return `true` unconditionally for critical system warnings, `ADR-0007` Trusted System Prompts, and accessibility signals.
   - Compositor `Desktop::show_trusted_prompt` continues to render above all overlays with mandatory `800 ms` anti-clickjacking arming, `InputOrigin::Hardware`-only confirmation, exclusion from `ui.windows`, and capture denial (`ui.capture -> Err(UiError::Denied)`).
2. **Zero Default Model Exposure of Notification Text:**
   - `model_notification_exposure_allowed` is structurally `false`: incoming notifications, message previews, and inbox cards are never forwarded to an LLM or external MCP client by default.
3. **Upfront Plan Questions Without Blanket Future Consent (`#318`):**
   - `extract_upfront_questions` separates questions into `QuestionTiming::AnswerableUpfront` (missing paths, output format, local preferences) vs `QuestionTiming::RequiresExactContentLater` (final merge, outbound send, exact-digest approval).
   - Answering upfront questions NEVER pre-approves future content mutations: editing a draft or package set after planning drifts `content_digest` and invalidates prior answers (`DraftChangedAfterPlanning` / `StaleEvidenceDraftChanged`).

---

## 5. Lock-Screen Privacy Redaction

While the screen is locked:

1. **`redact_for_lock_screen(inbox, focus)`** hides every card title, summary, `draft_snippet`, `requester`, `evidence_refs`, `affected_resources`, routine notification title, `private_body`, and `sender`, exposing ONLY generic non-sensitive counts (for example: `"Focus: Meeting | 3 pending decisions (unlock to review)"`).
2. **Safety Alerts Still Surface Safely:** Critical system warnings (`"Battery critically low: 4% remaining"`), `ADR-0007` Trusted System Prompt notices, and accessibility alerts continue to appear on the lock screen. As defense-in-depth, any safety notice text containing secret/private tokens (`is_excluded_secret_text`, `SECRET`, `TOKEN=`, `API_KEY`, `DRAFT:`, `@`) is scrubbed to a generic non-sensitive system fallback.
3. **Compositor & Broker Lock Hooks:**
   - `Desktop::clear_private_previews_on_lock()` (`crates/ui/src/compositor/quick_drawer.rs`) zeroes and drains `self.notifications` and `self.m92.notification_inbox` via `wipe_string_buffer` and closes `ShellOverlayKind::QuickAccessDrawer`.
   - `DecisionInboxUi::lock_with_desktop(&mut desktop)` combines desktop preview clearing with inbox/focus lock redaction, rejects interactive approval keys (`LockedScreenInteractionDenied`), and projects only redacted generic counts into `SemanticTree`.
   - `apps/rbus-broker` hooks `reset_on_lock` to wipe private focus previews in runtime broker state.

---

## 6. Negative Cases & Fail-Closed Security Invariants

| Negative Case | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| **Self-approval** | Requester (`origin_subject`) attempts to approve its own restricted or human-only decision | Rejected with `DecisionError::SelfApprovalForbidden`; `executed_actions == 0`. |
| **Timeout / expiry** | Decision passes `deadline_tick` without human resolution | Transitions to `Expired`; rejected with `DecisionError::TimeoutNeverGrantsAccess` / `AttentionUiError::CardExpired`; `0` actions executed. |
| **Stale draft / revision drift** | Package set or draft edited after planning/proposal (`live_content_digest != expected_content_digest`) | Stale-evidence warning banner shown, apply control disabled, commit rejected with `DecisionError::StaleRevisionOrContent`, `AttentionError::DraftChangedAfterPlanning`, or `AttentionUiError::StaleEvidenceDraftChanged`. |
| **Reviewer race** | Two reviewers submit resolutions concurrently for one request | Single winner commits exactly ONE selected option; second submission fails with `AlreadyResolved`; idempotent delivery guarantees `delivery_count == 1`. |
| **Bulk-grant refusal** | Caller attempts `"Approve All"` on a `DecisionGroup` / `UiDecisionGroup` | Structurally refused (`grouped_never_merges_grants == true`, `bulk_grant_merge_forbidden == true`, `AttentionUiError::BulkGrantMergeForbidden`); every item requires individual review. |
| **Synthetic input on human-only control** | `InputOrigin::Synthetic` sends `Enter` on a `HumanProtected` / `ActionClass::HumanOnly` option | Rejected with `AttentionUiError::HardwareOriginRequired` (`ADR-0007`). |
| **Locked-screen approval** | Keyboard approval attempted while session is locked | Rejected with `AttentionUiError::LockedScreenInteractionDenied`; private text stays redacted. |
| **Reboot during delivery** | System restarts while decisions or focus sessions are pending | `reconcile_after_reboot` preserves audit/state cleanly with `0` revived authority and single terminal delivery (`delivery_count <= 1`). |

---

## 7. Focus-vs-Immediate Evaluation Metrics

The offline deterministic comparison harness (`compare_focus_vs_immediate` in `crates/agent/src/attention_router.rs`) and `crates/ui/tests/attention_ui.rs` evaluate batched Focus workflows against immediate interruption across five concrete metrics:

| Metric | Immediate Interruption Baseline | Timed Focus + Upfront Questions (`M127`) | Target Invariant |
| --- | --- | --- | --- |
| **Interruption count** | Interrupts on every routine question and notice | Batches routine notices into 1 expiry handoff; interrupts only on urgent bypass | Strictly lower during active Focus/Meeting/Rest/Overnight |
| **Blocked independent time** | Routine interruptions stall unrelated tasks | Unrelated authorized branches continue & finish during Focus | Only dependent branches pause |
| **Missed urgent alerts** | `0` | **`0`** (critical warnings, `ADR-0007` prompts, a11y alerts bypass immediately) | Must equal `0` unconditionally |
| **Unnecessary repeated questions** | Repeated prompts & duplicates re-interrupt | Deduplicated by ID + upfront questions answered once before execution | Strictly reduced via deduplication + upfront batching |
| **Decision / consent errors** | Risk of fatigue mis-clicks or stale approvals | **`0`** (stale digest rejection, no bulk-grant merge, hardware-only human gate, timeout = deny) | Must equal `0` unconditionally |

---

## 8. Reproduction & Verification Commands

Run from the repository root with the Rust toolchain on `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Workspace formatting check
cargo fmt --all -- --check

# 2. Wave 3 / M127 Part 2: Decision Inbox UI, Focus Panel, Lock Privacy & Quick Drawer
cargo clippy -p rustic-ui --all-targets --locked -- -D warnings
cargo test -p rustic-ui --locked
cargo test -p rustic-ui --no-default-features --test attention_ui --locked
cargo clippy -p rustic-ui --target x86_64-unknown-none --locked -- -D warnings

# 3. Wave 3 / M127 Part 1: Decision Inbox, Attention Router & Live RBus Broker Ops
cargo clippy -p rustic-agent -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-agent -p rustic-rbus-broker --locked
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-agent -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 4. Workspace modularity & architecture invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 9. Explicit Limitations & Honest Validation Scope

1. **Local Inbox Only — Remote Approvals Gated on `#272`:**
   - `M127` implements a **local-device** Decision Inbox and Focus router only. Cross-device / remote approvals, mobile push approvals, and multi-device inbox synchronization are **not** implemented here and remain explicitly gated on `#272` (authenticated peer trusted path, mutual device attestation, and replay-resistant transport).
2. **Defense-in-Depth Redaction & Safe-Rust Buffer Wiping (`#![forbid(unsafe_code)]`):**
   - Lock-screen redaction structurally excludes private fields (`summary`, `draft_snippet`, `requester`, `private_body`, `sender`) from `LockScreenRedactedView` and scrubs secret markers in safety titles as defense-in-depth, while `wipe_string_buffer` zeroes volatile UTF-8 buffers before drop. Copies made by external host allocators, compositor framebuffer history prior to repaint, or OS swap are outside the guarantee boundary of a `#![no_std]` safe-Rust crate.
3. **Honest Validation Scope Matrix:**

| Validation Domain | Status | What Is Proven |
| --- | --- | --- |
| `host_fixture` (`rustic-ui`, `rustic-agent`, `rustic-rbus-broker`) | **Verified** | All `#![no_std]` + `#![forbid(unsafe_code)]` unit & integration suites (`crates/ui/tests/attention_ui.rs`, `crates/ui/tests/v5_overlays_tiling.rs`, `crates/agent/tests/decision_inbox_and_focus.rs`, broker `decision_ops` tests), Clean Edition `--no-default-features` tests, `x86_64-unknown-none` cross-target clippy, and Python modularity (`<= 1,500` LOC) & architecture invariant checks. |
| `booted_qemu` | **Partial (existing baseline only)** | Existing `-smp 2` UEFI QEMU suites verify the underlying Aurora Forge compositor, Quick Access Drawer, `RBus` broker, and `ADR-0007` Trusted System Prompt; no new dedicated M127 guest-only QEMU scenario was added in this deliverable. |
| `physical_hardware` | **`untested`** | Real bare-metal x86_64 screen-reader audio/Braille hardware, physical lock-screen display scanout power states, ACPI sleep/RTC clock jumps, and real external contact channels are not tested in host CI. |
