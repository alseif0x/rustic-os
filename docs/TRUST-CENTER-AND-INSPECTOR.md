<!-- SPDX-License-Identifier: Apache-2.0 -->

# Trust Center, Privacy Radar, and Read-Only Target Inspector

Engineering reference for RusticOS Wave 1 / M117 security operations (`#321`, `#265`, `#266`, and `#296`).

All broker surfaces below are `#![no_std]` + `#![forbid(unsafe_code)]`, require zero third-party crates, operate 100% offline with zero AI/LLM dependencies, and compile identically in default and `--no-default-features` Clean Edition builds.

## Architectural Invariants

- **`ADR-0002` (Concrete Authority, Zero Opaque Trust Scores):** No opaque trust score or coarse permission tier is ever computed or displayed. Revoked agent sessions and grants fail closed (`Revoked` / `Denied`) and never revive across reboots.
- **`ADR-0005` (RAM-Only Ephemeral State, Intact Audit):** Private Mode, timed network isolation, and open-handle tables live strictly in broker RAM (`TrustCenterState`) with zero writes into `RusticFS` metadata sectors. Required `audit_chain` logging (`/var/log/rbus-audit.log` + `/var/log/rbus-audit.anchor`) is never disabled or retroactively erased.
- **`ADR-0007` (Hardware-Origin Controls):** Trust Center mutation buttons and shortcuts in `/bin/approvals.elf` (`Stop All [S]`, `Isolate 15m [N]`, `Private [P]`) enforce `InputOrigin::Hardware` gating so non-admin synthetic clicks/keys are rejected.

---

## 1. Trust Center Operations (`#321`)

Implemented in `apps/rbus-broker/src/trust_center_ops.rs`.

### 1.1 Emergency Stop All (`agent.stop_all`)

- **Authority:** `ActionMask::ADMIN` on `service:agent` (admin caller required).
- **Arguments:** optional `reason: Str`.
- **Behavior:**
  - Stops all `Active` and `Stopping` sessions in `SessionTable` immediately without waiting for any LLM or external model response (`waited_for_llm: false`).
  - Revokes all live grants held by agent subjects and bound worker PIDs immediately.
  - Closes all active pending approval tickets and dismisses any in-flight pairing prompt.
  - Cancels `Queued` runs immediately, queues supervisor kills for `Running` workers, and enforces immediate refusal (`RBusError::Revoked`, `"run_stop_enforced"`) on any further call from a kill-flagged worker.
  - Suspends active missions (leaving `RusticFS` branches intact for review) and severs agent-owned HTTPS streams.
  - Surfaces any in-flight worker run or severed network stream in `outstanding_external_effects` with `status: "unknown_requires_reconciliation"` instead of falsely claiming confirmed external cancellation.
  - Records a high-priority `AuditEntry v2` (`agent.stop_all_enforced`, `resource_class: "agent"`) and flushes the SHA-256 audit chain anchor.

### 1.2 Timed Network Isolation (`net.isolate`, `net.isolate_restore`, `net.isolate_status`)

- **`net.isolate` (`ActionMask::ADMIN`):**
  - `scope`: `"all" | "agents" | "non_local"`
  - `ttl_ms`: finite duration strictly bounded `1_000..=86_400_000` (1 second to 24 hours), converted to 100 Hz ticks (`expires_tick = tick + ms_to_ticks(ttl_ms)`).
  - Returns explicit `warnings` (interrupted calls, blocked remote/MCP access, paused sync) and honest `uncovered_interfaces` (`guest_passthrough_nic`, `hardware_usb_or_dma_link`, `bluetooth_radio`).
- **Enforcement (`apps/rbus-broker/src/engine/net_ops.rs`):**
  - `exec_net_dns`, `exec_net_dns_aaaa`, `exec_net_https`, `exec_net_https6`, `exec_net_ws_send`, `exec_net_https_stream_start`, `exec_net_ntp`, and `exec_net_ping6` check `check_network_isolation(...)` before dispatching.
  - Covered callers receive `Err(RBusError::Denied)` with detail `"network_isolated"`.
  - Auto-expires cleanly once `tick >= expires_tick`.
- **`net.isolate_restore` (`ActionMask::ADMIN`):** Immediately clears isolation locally in broker RAM even when remote hosts/clients are unreachable.
- **`net.isolate_status` (`ActionMask::READ`):** Reports `active`, `scope`, `remaining_ticks`, `auto_expired`, `warnings`, and `uncovered_interfaces`.

### 1.3 Ephemeral Private Mode (`sys.private_mode`)

- **Authority:** `ActionMask::READ` to query; `ActionMask::ADMIN` to set `enabled`, `suppress_optional_index`, or `suppress_context_deltas`.
- **Policy Contract:**
  - Always returns `retain_required_audit: true`, `retention_policy`, `cannot_erase_retroactively_note`, and `lock_reset_policy: "clears_ephemeral_view_preserves_audit"`.
  - While active, `context_ops` skips recording optional `ContextDeltaLog` entries and `ai_ops` / `mission_ops` skip optional `WorkspaceIndex` upserts, while `audit_chain` continues appending and verifying normally.
  - On `session.lock` (or reboot), ephemeral Private Mode / optional index / context delta views reset while `/var/log/rbus-audit.log` remains intact.

---

## 2. Privacy Radar (`#265`, `sys.privacy_radar`)

- **Authority:** `ActionMask::READ` on `service:sys` (non-admin callers only observe their own `actor_pid`).
- **Filters:** optional `resource_class` (`files` | `network` | `audio` | `clipboard` | `ui` | `agent` | `pkg` | `system`), `actor_pid`, `outcome`, and `limit` (clamped `1..=64`, default `32`).
- **Strict Redaction:** Emits structured metadata (`actor_pid`, `delegated_origin`, `resource_class`, `operation`, `target_summary`, `outcome`, `tick`, `byte_count`, `policy_reason`, `observed_vs_inferred: "observed_fact"`). File contents, passphrases, keyring keys, and `/vault/...` paths are always redacted (`"[redacted_protected_target]"`).
- **Honesty & Coverage Gaps:** Always reports `dropped_since_last`, explicit `coverage_gaps` (`camera: "unavailable_no_driver"`, `guest_unattributed_traffic: "uninstrumented_outside_broker"`, `microphone_hw_bypass: "unmonitored_if_direct_dma"`, plus broker audio/network backend attachment status), and `unavailable_monitors`. Whenever any monitor is unavailable or events were dropped, `all_clear_allowed` is strictly `false`.

---

## 3. Unified Read-Only Target Inspector (`#266` + `#296`, `sys.inspect_target`)

Implemented in `apps/rbus-broker/src/trust_inspector.rs`.

- **Authority:** `ActionMask::READ` on `service:sys`.
- **Arguments:** `target_kind: "correlation" | "pid" | "path" | "service" | "volume"`, `target_id: Str`, optional `correlation_id: U64`.
- **Strictly Read-Only & Offline:** Handler borrows `&self` immutably — it cannot kill processes, force-eject `/mnt/usb`, or alter grants. Always returns `read_only: true`, `offline_capable: true`, `requires_ai: false`, and `remediation_handoff: "preview_and_fresh_approval_required"`.
- **Evidence Separation:**
  - `direct_evidence`: structural matches (`"direct_handle"`, `"direct_grant"`, `"audit_correlation"`).
  - `timing_proximity_events`: nearby-in-time audit records explicitly tagged `evidence_kind: "timing_proximity_only"` and `causation_asserted: false` (never inferring causation from timing alone).
- **Restricted Redaction:** Non-admin callers querying `/vault` or another subject's PID receive redacted empty details with `unavailable_evidence_label: "redacted_or_unavailable"`.
- **Open-Handle Registry:** `register_open_handle` / `close_open_handle` allow inspecting live volume holders (e.g., `target_kind="volume", target_id="/mnt/usb"`) and confirming when holders drop to `0` before performing a separate user-approved eject.

---

## 4. UI Integration

- **Agents / Trust Center (`apps/approvals/src/app/trust_center.rs`):** Adds the `Trust` subview in the `Permissions` tab with hardware-gated buttons & keyboard shortcuts (`T` open Trust subview, `S` Stop All Agents, `N` Isolate Net 15m / Restore Net, `P` Private Mode toggle) plus the honest Privacy Radar coverage-gaps strip.
- **RBus Inspector (`apps/rbus-inspector/src/app/state.rs`):** Adds `inspect_target_request(kind, id)` and `Super+?` / `I` read-only target inspection shortcuts (inspecting filter `/mnt/...` volumes, `/...` paths, numeric PIDs, selected services, or active subjects without mutating state).

## 5. Validation Commands

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo test -p rustic-rbus-broker -p rustic-approvals -p rustic-rbus-inspector --locked
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-rbus-broker -p rustic-approvals -p rustic-rbus-inspector --features native --target x86_64-unknown-none --locked -- -D warnings
cargo clippy -p rustic-rbus-broker --no-default-features --features native --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```
