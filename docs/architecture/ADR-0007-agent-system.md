<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0007: Persistent CoW Mission Agent System, Trusted Approvals, and Isolated Execution

Status and date: **Adopted and Implemented (2026-12-27)** building on [ADR-0002](ADR-0002-authority-and-delegation.md), [ADR-0005](ADR-0005-vfs-and-rusticfs-cow.md), and [ADR-0006](ADR-0006-rbus-semantic-ui-and-web.md).

## Context and decision

While `ADR-0002` established kernel-authenticated subjects, scoped revocable grants, and append-only auditing, and `ADR-0006` introduced `RBus` and an edge MCP adapter, safely delegating real multi-step engineering tasks to external or local agents requires six stronger OS-level primitives:

1. **Isolated, persistent workspace branches** so agents never mutate live human files until explicit human review and merge, and long tasks survive VM reboots without preserving ambient authority.
2. **Session-scoped lifecycles with mandatory finite TTLs** and a human-editable, fail-closed policy matrix free of coarse `Low`/`Medium`/`High` tiers.
3. **Strict egress and credential confinement** so an active agent session cannot inherit desktop browser allowlists or read raw provider API keys.
4. **Tamper-proof human approvals** bound cryptographically to exact request payloads and current file/branch versions, confirmed through hardware-only input on a compositor surface invisible to untrusted apps.
5. **Isolated execution inside mission branches** with zero console, network, or UI capabilities and hard timeout/output ceilings.
6. **A minimal, stable canonical tool surface** filtered dynamically by live broker grants rather than exposing raw admin `RBus` RPCs to external MCP clients.

**Decision:** Implement the RusticOS Agent System across six cohesive boundaries:

### 1. RusticFS CoW Folder Branches & Persistent Missions (`crates/rusticfs`, `apps/vfs-srv`, `apps/rbus-broker`)

- `RusticFS` supports writable CoW folder branches rooted at `/missions/<branch_id>` over a scoped workspace directory, with O(changed nodes) `branch_changes`, deterministic SHA-256 `review_digest`, 3-way `branch_merge` with conflict detection, `branch_refresh` rebasing onto live edits, and targeted `mission undo` that reverts only the mission's files without disturbing subsequent unrelated human writes.
- `apps/vfs-srv` enforces resolved-path confinement on branch paths, rejecting symlink escapes, cross-scope renames/hardlinks, and `..` traversal before touching storage.
- Mission metadata persists on `RusticFS` under `/var/agents/missions/`. On reboot, every previously open or submitted mission automatically reconciles into `suspended` with **zero revived grants**; the human explicitly inspects and runs `mission resume` before continuing or merging.

### 2. Agent Sessions, Mandatory Finite TTLs & Fail-Closed `/etc/agents/policy` (`crates/agent`, `apps/rbus-broker`)

- Every agent operates inside an explicit `AgentSession` (`external_mcp`, `internal_assistant`, or `custom`) carrying a mandatory finite lifetime (`1 ms ..= 8 hours`; zero or indefinite TTLs are rejected).
- `/etc/agents/policy` (`format = rustic-agent-policy-v1`) declares concrete `(agent, kind, scope, actions, confirmation, max_ttl_ms)` rules. Any syntax error, unknown directive, tier keyword (`low`/`medium`/`high`/`total`/`all`), `/vault` or `/missions` scope, or zero/oversized TTL **fails closed** and blocks opening any agent session until fixed.
- Missions and approval tickets are bound to `(SubjectId, session_id)` so a second process or second session cannot inspect, submit, or hijack another session's work.
- Stopping a session (`agent stop <id>` or client disconnect) performs a **staged stop**: access is fenced immediately (`stopping`), pending runs receive supervisor kill directives, and the session transitions to `stopped` only after every bound worker terminates.

### 3. Default-Deny Agent Egress, Host-Bound Credentials & Chained Audit Log (`apps/rbus-broker`)

- Any caller with an active `AgentSession` is **default-denied** on `net.dns`, `net.https_get`, `net.https_post`, and streaming requests—even if the global desktop firewall allows the host—unless an explicit `session:<id>` `allow_host` rule matches the exact `(host, port)`.
- Provider API keys stored via `keyring.set` with `allowed_hosts` and `header_format` are **host-bound**: non-admin callers cannot read (`credential_raw_read_denied`), rebind, or delete them (`admin_required`). `rbus-broker` injects the secret header only when the outbound target host matches `allowed_hosts`, strips spoofed headers, and never logs secrets.
- Audit records are chained with SHA-256 across `/var/log/rbus-audit.log` (rotated to `/var/log/rbus-audit.1.log`) and `/var/log/rbus-audit.anchor`; `audit verify` validates continuity, tip hashes, and rollback counters.

### 4. Exact-Content SHA-256 Approvals & Compositor Trusted System Prompt (`apps/rbus-broker`, `crates/ui`, `apps/compositor`)

- Confirmation-gated actions generate single-use approval tickets recording the canonical request SHA-256 digest, optimistic precondition (`Stat.generation` or `review_digest`), caller-supplied reason (strictly tagged as untrusted), and an admin-only 6-hex `short_code`.
- Approvals cannot be forged (`confirmed: true` from non-admin callers is ignored), replayed after consumption, double-approved, or applied to a modified payload or stale file generation.
- For graphical interactive confirmation (including external MCP pairing), `compositor` renders a modal **Trusted System Prompt** that:
  - Accepts decisions **strictly** from `InputOrigin::Hardware` (ignoring synthetic/RBus input).
  - Enforces an **800 ms anti-clickjacking arming delay** before `Allow` / `Enter` becomes active.
  - Is invisible in `ui.windows`, cannot be spoofed by non-admin callers (`ui.prompt_show` requires admin), and blocks `ui.capture` while active.

### 5. Isolated Mission Runs (`run.*`, `apps/supervisor/src/services/runs.rs`, `apps/wasm-run`)

- Agents execute builds or test suites inside their mission branch via `run.start` (`wasm` via `/bin/wasm-run.elf`, `js` via `/apps/qjs.elf` when installed, or confirmation-gated `elf`).
- Supervisor spawns each bound `RunWorker` with `admin_rbus = false`, **zero** console grant, **zero** `service:net`, and **zero** `service:ui`—granting only `Workspace(mission_scope)` (transparently routed to `/missions/<branch_id>`) and `Service("run")` (`WRITE`).
- Broker enforces a **256 KiB** captured output ceiling (`truncated = true`), kills output flooders (>64 writes past cap), and supervisor enforces wall-clock timeouts (`1..=120 s`).

### 6. Canonical 20-Tool Catalog & Edge MCP Adapter (`crates/agent-tools`, `apps/mcp-adapter`, `tools/rustic_mcp.py`)

- `crates/agent-tools` defines exactly **20 canonical tools** across 5 groups:
  - **Session (1):** `session_info`
  - **Mission (7):** `mission_open`, `mission_status`, `mission_diff`, `mission_submit`, `mission_wait`, `mission_refresh`, `mission_abandon`
  - **Files (7):** `fs_list`, `fs_read`, `fs_search`, `fs_write`, `fs_edit`, `fs_move`, `fs_delete`
  - **Runs (3):** `run_start`, `run_wait`, `run_cancel`
  - **Permissions (2):** `permission_request`, `permission_wait`
- `apps/mcp-adapter` enforces one active external agent at a time, supports `initialize` (`2025-11-25`/`2024-11-05`) and `server/discover` (`2026-07-28`), filters `tools/list` dynamically by live `agent.grants` (exposing only 3 tools before pairing and all 20 after hardware-confirmed `rustic/pair`), rejects raw internal `RBus` tool names (`snap.rollback`, `sys.power_off`, `pkg.install`), and services `ping` / `notifications/cancelled` non-blockingly during 45s-capped waits.
- `tools/rustic_mcp.py` bridges standard host stdio MCP clients (Claude Code, Codex CLI) onto the QEMU Unix socket without adding external Python dependencies.
- `apps/approvals` (Aurora Forge **Agents** app) provides the graphical 4-tab operator console (Active, Missions, Approvals, Policy & Audit).

## Alternatives and costs

| Area | Alternative | Cost / risk | Choice |
| --- | --- | --- | --- |
| Isolation | Whole-disk snapshots per agent step | Undo reverts concurrent human work on unrelated files | **Per-folder CoW branches** with 3-way merge and targeted `mission undo` |
| Policy model | Coarse autonomy tiers (`Low`/`Medium`/`High`) | Violates `ADR-0002`, hides concrete blast radius | **Explicit resource/action/TTL rules** in `/etc/agents/policy` (fail-closed) |
| External MCP tool surface | Expose raw `RBus` services directly | Leaks admin RPCs (`sys.power_off`, `pkg.install`) and bloats model context | **20 canonical grant-filtered tools** in `crates/agent-tools` |
| Approval UI | Standard RBus application dialog | Vulnerable to clickjacking, synthetic `ui.action`, and screen capture | **Compositor-native Trusted System Prompt** with hardware-only input + 800 ms arming |

## Validation and evidence

- **Tier 1 host tests:** Unit and broker integration tests covering `crates/rusticfs` CoW branches, `crates/agent` policy/TTL/run limits, `crates/agent-tools` 20-tool catalog/executor, `apps/rbus-broker` sessions/egress/credentials/exact approvals/runs, `apps/mcp-adapter` pairing/waits, `apps/approvals` 4-tab UI, and `tools/tests` (`test_qa_helpers.py`, `test_agent_scenarios.py`, `test_rustic_mcp.py`).
- **Tier 2 live `-smp 2` UEFI QEMU verification (dedicated `agents` CI job):**
  - `python3 tools/boot.py run --mode agent --timeout 180`: 11-step end-to-end demo including real hardware-confirmed MCP pairing, isolated WASI test fail -> branch fix -> pass with live SHA-256 unchanged, `/vault` and egress denials, concurrent human edit conflict -> `mission_refresh`, `request_changes`, actual VM reboot verifying `suspended` mission with 0 revived grants, atomic merge + targeted `mission undo` preserving post-merge human files, `audit verify`, and `rustic-mkfs fsck`.
  - `python3 tools/boot.py run --mode agent-redteam --timeout 180`: 19-attack live adversarial suite asserting every attack (including paired direct live write/delete without `mission_id`, Rule 3 confirmation after `permission_request`, scoped egress method/IP/TTL expiry, ELF swap TOCTOU, and `<800 ms` premature Trusted Prompt input) fails cleanly with zero secret leakage, intact SHA-256 audit chain, and clean `rustic-mkfs fsck`.

## Honest boundaries and post-QEMU bare-metal prerequisites

- **External provider data egress:** RusticOS enforces every action inside RusticOS, but any file an external MCP client (such as Claude Code or Codex) is allowed to read is transmitted by that client to its external LLM provider. Every pairing prompt and doc surfaces this warning explicitly.
- **Bare-metal hardening outside QEMU scope:** Physical deployments still require locking empty-password default admin login, rotating development Ed25519 package keys to offline production keys, and completing AMD-Vi IOMMU page-table enforcement alongside existing Intel VT-d support.
