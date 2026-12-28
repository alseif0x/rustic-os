<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Deterministic Verification Helpers & 4-Class SDK Action Parity (`#365` / `#366`)

This document specifies RusticOS's Wave 1 / M116 deterministic execution verification lifecycle (**Issue `#365`**) and 4-class SDK action parity contract (**Issue `#366`**). Both subsystems are pure `#![no_std]` + `#![forbid(unsafe_code)]`, add zero third-party crates, work **100% deterministically with AI/inference disabled** (including on 0% AI Clean Editions), and keep [ADR-0002](architecture/ADR-0002-authority-and-delegation.md), [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md), and [ADR-0007](architecture/ADR-0007-agent-system.md) completely intact.

---

## 1. `#365` Deterministic Verification Lifecycle (`preflight` / `preview` / `execute` / `wait` / `cancel` / `verify`)

Implemented in [`crates/agent-tools/src/rai_verify.rs`](../crates/agent-tools/src/rai_verify.rs) and re-exported from `rustic_agent_tools`.

### Core Lifecycle Stages

| Stage | Purpose | Key Contract Guarantees |
| --- | --- | --- |
| `preflight` | Check prerequisites, scope, version constraints, port availability, and resource budgets in **1 typed call** | Returns `PreflightResult` with `ready`, per-check `PreflightCheck` list, `actionable_errors`, `retryable`, `missing_prerequisites`, `port_conflicts`, `resource_budget_ok`, `approval_required`, deterministic 32-hex FNV-1a-128 `input_digest`, and bounded `diagnostics_ref` (e.g. `diag:pg-preflight/5433`, never raw logs). |
| `preview` | Describe planned mutations and compute canonical `input_digest` prior to review | Returns `PreviewResult` with `planned_effects`, `scope`, `input_digest`, `requires_fresh_approval`, and `ambiguous_choices` (escalates ambiguous targets cleanly instead of polling). |
| `execute` (`execute_reviewed`) | Perform a single reviewed side effect with fresh-approval and idempotency protection | Rejects ambiguous inputs (`VerifyError::AmbiguousInput`), missing approvals (`VerifyError::ApprovalRequired`), and stale approvals whose canonical inputs changed (`VerifyError::ApprovalStaleInputChanged`). Re-submitting an identical `(idempotency_key, input_digest)` returns the stored `VerificationReceipt` with `already_dispatched = true` without duplicating side effects. |
| `wait` | Event-based completion or cancellation observation | Returns `WaitOutcome::{Pending, Completed, Cancelled}` without unbounded busy polling. |
| `cancel` | Stop an active run/setup and roll back staged disposable state | Emits `ObservedStatus::Cancelled` and leaves **zero partial live mutations outside scope**. |
| `verify` | Independent post-condition verification (never trusts exit code `0` alone) | Inspects actual artifact revisions, independent test assertions, or TCP/health probes to emit an honest `ObservedStatus`. |

### `ObservedStatus` Semantics

| Variant | Wire String | Meaning |
| --- | --- | --- |
| `VerifiedPass` | `verified_pass` | Process succeeded AND independent artifact/assertion/TCP checks passed. |
| `VerifiedFail` | `verified_fail` | Process returned non-zero or executed assertions failed cleanly. |
| `CoverageMissing` | `coverage_missing` | Process exited `0`, but `0` test assertions executed (empty oracle) — explicitly distinct from `VerifiedFail` and `VerifiedPass`. |
| `UncertainHealthCheckFailed` | `uncertain_health_check_failed` | Process exited `0`, but independent artifact/assertion or TCP health verification failed. |
| `UncertainAckLost` | `uncertain_ack_lost` | Dispatch succeeded locally, but external acknowledgement was lost; retrying with the same `idempotency_key` returns `already_dispatched = true` with zero duplicate dispatch. |
| `Cancelled` | `cancelled` | Operation was cancelled cleanly with staged state rolled back. |
| `Denied` | `denied` | Operation was denied by scope, revocation, or `ADR-0007` policy. |

### Concrete Disposable Verification Fixtures (`#365`)

1. **`ProjectTestFixture`:** Models an isolated workspace test run with `inference_enabled = false` by default. Validates scope, test entry existence, budget, ambiguity escalation, artifact revisions, and independent assertion oracles (`VerifiedPass`, `CoverageMissing`, `VerifiedFail`, `UncertainHealthCheckFailed`, `Cancelled`).
2. **`DryRunPostgresFixture`:** Models a disposable scoped PostgreSQL setup (`>= 16.0`). Catches version mismatch, occupied port (`5432`), supervisor unavailability, and memory budget overflow in **one** preflight call; enforces fresh approval on changed inputs; proves zero live mutations outside scope on `cancel`; and catches both `exit=0` + failed TCP health check (`UncertainHealthCheckFailed`) and lost external ack (`UncertainAckLost`) with idempotent replay (`already_dispatched = true`).
3. **Structured Calls vs. Scripted Shell Discovery:** Completing a verified dry-run PostgreSQL setup uses **5 bounded typed calls** (`preflight` -> `preview` -> `execute` -> `wait` -> `verify`) with `<= 48 B` scoped `diagnostics_ref` tokens, compared to **11+ ad-hoc shell discovery/polling commands** (`which`, `--version`, service probe, `ss`, `free`, `mkdir`, `initdb`, start, polling loops, `pg_isready`, log tailing).

---

## 2. `#366` 4-Class SDK Action Parity Taxonomy & `ADR-0007` Wall

Defined in [`crates/ui/src/sdk_parity.rs`](../crates/ui/src/sdk_parity.rs) (`rustic_ui::sdk_parity`) and enforced in CI by [`tools/sdk_parity_audit.py`](../tools/sdk_parity_audit.py) + [`tools/tests/test_sdk_parity.py`](../tools/tests/test_sdk_parity.py).

| `ActionClass` | Wire Name | Contract Rule | Counted as Automation Failure? |
| --- | --- | --- | --- |
| `SemanticallyInvocable` | `semantically_invocable` | MUST bind to a real `canonical_action_id` from `crates/agent-tools/src/rai_catalog.rs` (excluding `unsupported_action`) or a core `vfs`/`snap`/`run`/`ui` RBus action, with non-empty `expected_effect`. | No (covered) |
| `HumanOnly` | `human_only` | Protected `ADR-0007` hardware-input confirmation / credential controls (`TRUSTED_PROMPT_*`, `LOGIN_AUTH_*`). MUST carry an explicit `reason` and MUST NEVER be `SemanticallyInvocable`. | **No** (excluded from denominator) |
| `PresentationOnly` | `presentation_only` | Read-only labels, window containers, viewport scroll buttons, or local UI chrome with no persisted OS side effect. MUST carry an explicit `reason`. | **No** (excluded from denominator) |
| `PendingSupport` | `pending_support` | Real user-facing action not yet bound to a canonical `rai/v1` action. MUST carry an explicit `reason`. | **Yes** (tracked honestly) |

### Multi-Actor Identity Parity

`CallerIdentity::{Gui { user }, Cli { user }, Agent { session_id, client }}` ensures GUI clicks, CLI commands, and external/internal agents execute the **exact same destination service, scope checks, optimistic revision guards, and receipt emitter** while preserving distinct caller identity in every `VerificationReceipt`.

---

## 3. Short Rust SDK Example

```rust
use rustic_agent_tools::{
    CallerIdentity, DryRunPostgresFixture, ObservedStatus, PgRuntimeOutcome, PgSetupRequest,
};
use rustic_ui::UiReceiptAttribution;

fn run_verified_setup() {
    let mut fx = DryRunPostgresFixture::new("/work/pg-dryrun", (16, 4), true, &[5432], 1024);
    let actor = CallerIdentity::Agent {
        session_id: 7,
        client: String::from("codex-cli"),
    };
    let req = PgSetupRequest {
        scope: String::from("/work/pg-dryrun"),
        min_version: (16, 0),
        port: 5433,
        memory_mb: 512,
        mission_id: Some(22),
    };

    let pre = fx.preflight(&req);
    assert!(pre.ready);
    let prev = fx.preview(&req);

    // Human reviews `prev.planned_effects` and approves `prev.input_digest`.
    let (job_id, _exec_rcpt) = fx
        .execute(
            &actor,
            &req,
            &prev,
            Some(&prev.input_digest),
            "pg-setup-22",
            PgRuntimeOutcome {
                process_exit_code: 0,
                tcp_health_ok: true,
                ack_lost: false,
            },
        )
        .expect("approved execution");

    let _wait = fx.wait(job_id).expect("event wait");
    let verified = fx.verify(job_id, &actor).expect("independent verify");
    assert_eq!(verified.observed_status, ObservedStatus::VerifiedPass);

    let badge = UiReceiptAttribution {
        actor: verified.actor.label(),
        object_revision: verified.output_revisions[0].1,
        mission_id: verified.mission_id,
        receipt_id: verified.receipt_id,
    }
    .format_status_badge();
    // Example status bar badge: "actor=agent:7/codex-cli rev=1 mission=22 receipt=rcpt-pg-verify-1"
    assert!(badge.contains("rev=1"));
}
```

---

## 4. Human Takeover Guide (Zero Chat Transcript Dependency)

Humans can inspect, intervene, or take over work directly from native GUI/CLI surfaces at any moment — even on Clean Editions where AI/inference is disabled:

1. **Direct Live Attribution in UI Status Bars:** `UiReceiptAttribution` carries `{ actor, object_revision, mission_id, receipt_id }` directly into native status bars (`actor=agent:7/codex-cli rev=4 mission=12 receipt=rcpt-parity-4`). Humans inspect live file revisions and audit receipts without opening or parsing any agent chat transcript.
2. **Optimistic Concurrency & Takeover Safety:** When a human edits a file via GUI (`CallerIdentity::Gui`) or CLI (`CallerIdentity::Cli`), the object revision advances atomically. Any concurrent stale agent write targeting the older revision fails closed with `VerifyError::ConflictHumanTakeover`, guaranteeing **zero overwritten human edits**.
3. **Immediate Worker Revocation:** Revoking an agent session (`ParityWorkspace::revoke_agent_session` / broker grant revocation) takes effect immediately; all subsequent delayed writes from that worker fail closed with `VerifyError::ScopeDenied`.
4. **Protected Confirmation Wall (`ADR-0007`):** Confirmations on `TRUSTED_PROMPT_*` and `LOGIN_AUTH_*` controls always return `VerifyError::ProtectedHumanOnly` for agents, while humans complete them cleanly with AI disabled and keyboard-only hardware input.

---

## 5. Per-App SDK Parity Coverage Report (`python3 tools/sdk_parity_audit.py --json`)

Validated directly against `apps/files/src/app/mod.rs` (19 `NODE_*` constants), `apps/editor-gui/src/app.rs` (23 `NODE_*` constants), `apps/shell/src/run_cmds.rs` (5 `run` subcommands), `crates/ui/src/compositor/trusted.rs`, `apps/login-gui/src/app.rs`, and `crates/agent-tools/src/rai_catalog.rs` (20 real actions + 6 honest unsupported actions):

| Application / Surface | Total Controls | `semantically_invocable` | `human_only` | `presentation_only` | `pending_support` | Automatable (`SemInv + Pend`) | Automation Failures | Automatable Coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `files` | 19 | 12 | 0 | 4 | 3 | 15 | 3 | **80.00%** |
| `editor-gui` | 23 | 8 | 0 | 13 | 2 | 10 | 2 | **80.00%** |
| `test-runner` | 7 | 6 | 1 | 0 | 0 | 6 | 0 | **100.00%** |
| `compositor-trusted` | 6 | 0 | 6 | 0 | 0 | 0 | 0 | **100.00%** |
| **TOTAL** | **55** | **26** | **7** | **17** | **5** | **31** | **5** | **83.87%** |

`human_only` (7) and `presentation_only` (17) controls are intentionally excluded from `Automatable` and `Automation Failures`.

---

## 6. Explicit List of `pending_support`, `human_only`, and Unsupported Operations

### `pending_support` Controls (Honest Automation Gaps)

| App | Control | Node ID | Reason |
| --- | --- | ---: | --- |
| `files` | `NODE_OPEN_FILE` | 17 | Launches associated GUI application via `sys.open_file`; `app.open` is not yet exposed over `rai/v1` MCP. |
| `files` | `NODE_CTX_OPEN` | 900 | Context-menu open dispatches `sys.open_file` for files; GUI app launch (`app.open`) is not exposed over `rai/v1` MCP. |
| `files` | `NODE_CTX_ARCHIVE` | 904 | Invokes `vfs.tar_create` / `vfs.tar_extract`; archive pack/extract is not yet bound to `rai/v1` canonical tools. |
| `editor-gui` | `NODE_BTN_UNDO` | 3 | Local in-memory editor undo stack is not exposed over RBus/RAI; use `mission.abandon` or explicit `files.edit`. |
| `editor-gui` | `NODE_BTN_REDO` | 4 | Local in-memory editor redo stack is not exposed over RBus/RAI; apply explicit `files.edit`. |

### `human_only` Protected Controls (`ADR-0007` — Never Agent-Invocable)

| Surface | Control | Reason |
| --- | --- | --- |
| `test-runner` | `TRUSTED_PROMPT_ELF_EXEC_APPROVAL` | `ADR-0002`/`ADR-0007` hardware-only human confirmation required before running native ELF binaries. |
| `compositor-trusted` | `TRUSTED_PROMPT_ALLOW` | `ADR-0007` hardware-only `TrustedSystemPrompt` approval button with 800 ms anti-clickjacking arming delay. |
| `compositor-trusted` | `TRUSTED_PROMPT_DENY` | `ADR-0007` hardware-only `TrustedSystemPrompt` denial button (active immediately at `t = 0 ms`). |
| `compositor-trusted` | `TRUSTED_PROMPT_DISMISS` | `ADR-0007` hardware-only Escape dismissal of `TrustedSystemPrompt` modal. |
| `compositor-trusted` | `TRUSTED_PROMPT_PAIRING_CONFIRM` | `ADR-0007` hardware-only MCP/RAI client pairing confirmation dialog. |
| `compositor-trusted` | `LOGIN_AUTH_PASSWORD` | `ADR-0007` local credential password entry is strictly human-only. |
| `compositor-trusted` | `LOGIN_AUTH_SIGN_IN` | `ADR-0007` local login/unlock sign-in confirmation is strictly human-only. |

### Intentionally Unsupported `rai/v1` MCP Operations (`crates/agent-tools/src/rai_catalog.rs`)

- `pkg.install` — privileged local admin package installation not exposed over MCP v1.
- `service.start` — internal supervisor service lifecycle control not exposed over MCP v1.
- `sys.mem_inspect` — kernel/process memory inspection never exposed to external MCP agents.
- `app.open` — desktop GUI application launch not exposed over MCP v1.
- `ui.windows` — desktop window enumeration not exposed over MCP v1 (and never exposes trusted prompts).
- `mission.undo` — post-merge mission rollback not yet exposed over MCP v1 (use `mission.abandon` before merge).
