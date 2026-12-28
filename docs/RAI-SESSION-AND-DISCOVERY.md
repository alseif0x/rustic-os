<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS RAI Session Summary & Progressive Action Discovery (`rai/v1`)

This specification defines RusticOS's versioned **`rai/v1`** external-agent protocol extensions for **Wave 1 / M115**:

- **Issue `#362` — Compact Permission-Scoped Session Summary:** bounded (`<= 2048 B`), strictly advisory capability/session summary delivered at handshake and inside `session_info` so freshly paired clients know their authorized scope, limits, and execution backend without redundant environment-probing calls.
- **Issue `#363` — Progressive Action Discovery:** opt-in 5-tool MCP bootstrap plus grant-filtered `action_discover` and on-demand `action_schema` expansion, reducing initial wire schema footprint while keeping `ADR-0002` enforcement, `confirmation_required` flags, and classic 20-tool MCP fallback 100% intact.

`rai/v1` sits strictly at the external MCP adapter edge (`apps/mcp-adapter`, `crates/agent-tools`, `crates/rbus`). It does **not** weaken [ADR-0002](architecture/ADR-0002-authority-and-delegation.md), [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md), or [ADR-0007](architecture/ADR-0007-agent-system.md), and on 0% AI Clean Editions (`core`, `desktop`, `server`, `music-studio`) `mcp-adapter.elf` and all RAI/MCP surfaces remain completely absent.

---

## 1. Protocol Version & Negotiation (`rai/v1`)

Protocol identifier: `RAI_PROTOCOL_VERSION = "rai/v1"`.

Clients opt in during MCP **`initialize`** (`2024-11-05` / `2025-11-25`) or **`server/discover`** (`2026-07-28`) by supplying an optional `_meta["io.rusticos/raiMode"]` string (top-level `params.raiMode` is also accepted as a convenience alias; values are trimmed and lowercased):

| `io.rusticos/raiMode` | Handshake `_meta["io.rusticos/rai"]` | `tools/list` Surface (Unpaired) | `tools/list` Surface (Paired) | `session_info` Response |
| --- | --- | --- | --- | --- |
| *(omitted / absent)* (`Classic`) | **Omitted** (byte-identical classic MCP) | 3 tools (`session_info`, `permission_request`, `permission_wait`) | Exact grant-filtered subset of all **20 canonical tools** (`11,164 B` max) | Existing fields + additive `rai_session` object |
| `"summary"` | Compact `rai/v1` session summary (`<= 2048 B`) | 3 tools (`session_info`, `permission_request`, `permission_wait`) | Exact grant-filtered subset of all **20 canonical tools** (`11,164 B` max) | Existing fields + additive `rai_session` object |
| `"progressive"` | Compact `rai/v1` session summary (`<= 2048 B`) | 3 tools (`session_info`, `permission_request`, `permission_wait`) | **5 bootstrap tools** (`session_info`, `action_discover`, `action_schema`, `permission_request`, `permission_wait`) | Existing fields + additive `rai_session` object |

### Handshake Request Example (`initialize` with `raiMode = "progressive"`)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2025-11-25",
    "clientInfo": { "name": "codex-cli", "version": "1.0.0" },
    "_meta": {
      "io.rusticos/requestedScope": "/work/tienda",
      "io.rusticos/raiMode": "progressive"
    }
  }
}
```

When `raiMode` is `"summary"` or `"progressive"`, the adapter queries live broker grants (`agent.grants`) at current monotonic `now_tick` and attaches the compact summary under `result._meta["io.rusticos/rai"]` in the `initialize` or `server/discover` reply (and upon completion of hardware-confirmed pairing).

### Additive `rai_session` in `session_info`

Calling the canonical `session_info` tool keeps **all existing fields** unchanged (`session_id`, `grants`, `now_tick`, `has_session`, `compositor_available`, etc.) and attaches an additive `"rai_session"` map derived live from `agent.grants`. The `session_info` JSON Schema in `crates/agent-tools/src/schema.rs` remains **bit-identical** so the Stage 1 canonical 20-tool `tool_schema_sha256` never drifts unintentionally.

---

## 2. Old-Client Fallback (100% Backward Compatibility)

Classic MCP clients (including existing Claude Code, Codex CLI, and Stage 1 harnesses) that **omit** `_meta["io.rusticos/raiMode"]` remain in `Classic` mode and observe zero breaking changes:

1. **`initialize` (`2024-11-05` / `2025-11-25`)** returns the exact classic `protocolVersion`, `capabilities`, and `serverInfo` without `_meta["io.rusticos/rai"]`.
2. **`server/discover` (`2026-07-28`)** returns the exact classic `DiscoverResult` (`resultType`, `supportedVersions`, `capabilities`, `_meta["io.modelcontextprotocol/serverInfo"]`, `instructions`, `ttlMs`, `cacheScope`) without `_meta["io.rusticos/rai"]`.
3. **`tools/list`** returns the exact grant-filtered canonical catalog from `crates/agent-tools/src/catalog.rs` (`CANONICAL_TOOL_COUNT == 20`):
   - **Before pairing:** only the 3 always-available tools (`session_info`, `permission_request`, `permission_wait`; `2,130 B` wire JSON, `533` est tokens).
   - **After pairing with workspace + mission + run grants:** up to all **20 canonical tools** (`11,164 B` wire JSON, `2,791` est tokens at `chars/4`).
4. **`tools/call`** dispatches all 20 canonical tools identically; `action_discover` and `action_schema` are not advertised in classic `tools/list` and never interfere with classic clients.

---

## 3. Compact Session Summary Schema & All 4 Client States (`#362`)

Every `rai/v1` session summary carries the same bounded field structure (`<= 2048 B` serialized UTF-8 JSON):

- `rai_version`: always `"rai/v1"`.
- `state`: one of `"unpaired"`, `"paired"`, `"expired"`, `"restricted"`.
- `session_revision`: deterministic 32-lowercase-hex-character digest (128-bit FNV-1a in `crates/agent-tools/src/rai_session.rs`) computed over `rai_version`, adapter version, edition profile, active mission `(id, revision, state)`, and sorted live grants `(id, scope, action_bits, confirmation, expires_tick)`.
- `workspaces`: bounded list of authorized workspace scopes using opaque handles (`"ws_0"`, ...), concrete authorized `scope`, granted `effects` subset (`read`, `write`, `snapshot`, `delete`), `confirmation_required` boolean, and `expires_tick` (`null` or monotonic kernel tick).
- `active_mission`: `null` or compact `{ "id", "revision", "state" }` of the caller's active mission.
- `execution_backend`: `"wasm"` **only** when the caller holds a live `service:run` `EXEC` grant, otherwise `"unavailable"`.
- `network_policy`: `"authorized_scoped"` **only** when a live `service:net` grant exists, otherwise `"unavailable"` (never guessed or implied).
- `action_families`: **only** families authorized by live grants from `ToolGroup` (`session`, `permissions`, `files`, `mission`, `runs`), each with `family`, `count`, and `confirmation_required`. Unauthorized families are **omitted completely**.
- `earliest_grant_expiry_tick`: minimum `expires_tick` across all live grants (`null` when no live expiring grants exist).
- `limits`: deterministic server-enforced bounds (`max_wait_seconds: 45`, `max_search_files: 128`, `max_search_bytes: 1048576`).
- `progressive_discovery_supported`: `true`.
- `advisory_only`: always `true` (never an execution capability).

### State 1: `unpaired`

Caller has `0` live grants and no active paired session (`!has_session`). Only `session` and `permissions` families appear — zero workspace paths and zero unauthorized family names (`files`, `mission`, `runs`) are disclosed.

```json
{
  "rai_version": "rai/v1",
  "state": "unpaired",
  "session_revision": "4c8e19a07b2d4f618a30e5c219f7d402",
  "workspaces": [],
  "active_mission": null,
  "execution_backend": "unavailable",
  "network_policy": "unavailable",
  "action_families": [
    { "family": "session", "count": 1, "confirmation_required": false },
    { "family": "permissions", "count": 2, "confirmation_required": false }
  ],
  "earliest_grant_expiry_tick": null,
  "limits": {
    "max_wait_seconds": 45,
    "max_search_files": 128,
    "max_search_bytes": 1048576
  },
  "progressive_discovery_supported": true,
  "advisory_only": true
}
```

### State 2: `paired`

Caller holds live paired workspace (`read`, `snapshot`), `service:mission`, and `service:run` (`EXEC`) grants on `/work/tienda` (Rule 1 isolated CoW mission workflow). A fresh client immediately sees its authorized scope (`ws_0` -> `/work/tienda`), `execution_backend: "wasm"`, `earliest_grant_expiry_tick`, and authorized families without running discovery shell probes.

```json
{
  "rai_version": "rai/v1",
  "state": "paired",
  "session_revision": "9f21a4c8d03e7b15e64012a98b7c3d51",
  "workspaces": [
    {
      "ref": "ws_0",
      "scope": "/work/tienda",
      "effects": ["read", "snapshot"],
      "confirmation_required": false,
      "expires_tick": 360000
    }
  ],
  "active_mission": {
    "id": 1,
    "revision": 2,
    "state": "open"
  },
  "execution_backend": "wasm",
  "network_policy": "unavailable",
  "action_families": [
    { "family": "session", "count": 1, "confirmation_required": false },
    { "family": "permissions", "count": 2, "confirmation_required": false },
    { "family": "files", "count": 7, "confirmation_required": false },
    { "family": "mission", "count": 7, "confirmation_required": false },
    { "family": "runs", "count": 3, "confirmation_required": false }
  ],
  "earliest_grant_expiry_tick": 360000,
  "limits": {
    "max_wait_seconds": 45,
    "max_search_files": 128,
    "max_search_bytes": 1048576
  },
  "progressive_discovery_supported": true,
  "advisory_only": true
}
```

### State 3: `expired`

Caller previously held grants (`had_prior_grants == true`) or has only expired/revoked grant records at `now_tick` (`0` live grants remaining). All previously granted workspaces and families disappear immediately, `session_revision` rotates, `execution_backend` returns to `"unavailable"`, and reconnecting revives **0** grants per `ADR-0002`.

```json
{
  "rai_version": "rai/v1",
  "state": "expired",
  "session_revision": "d71b3e902a44c81f50a6e29c1148fb07",
  "workspaces": [],
  "active_mission": null,
  "execution_backend": "unavailable",
  "network_policy": "unavailable",
  "action_families": [
    { "family": "session", "count": 1, "confirmation_required": false },
    { "family": "permissions", "count": 2, "confirmation_required": false }
  ],
  "earliest_grant_expiry_tick": null,
  "limits": {
    "max_wait_seconds": 45,
    "max_search_files": 128,
    "max_search_bytes": 1048576
  },
  "progressive_discovery_supported": true,
  "advisory_only": true
}
```

### State 4: `restricted`

Caller holds live grants, but workspace access is read-only or confirmation-gated (e.g., `/work/guarded` with `confirmation = required` and no `service:mission` or `service:run` grants). Only `session`, `permissions`, and `files` appear; `confirmation_required: true` is preserved explicitly on both the workspace entry and the `files` family, and `mission`/`runs` are never leaked.

```json
{
  "rai_version": "rai/v1",
  "state": "restricted",
  "session_revision": "2e6c88a1f3094d72b150c7a38e9204df",
  "workspaces": [
    {
      "ref": "ws_0",
      "scope": "/work/guarded",
      "effects": ["read", "write"],
      "confirmation_required": true,
      "expires_tick": 180000
    }
  ],
  "active_mission": null,
  "execution_backend": "unavailable",
  "network_policy": "unavailable",
  "action_families": [
    { "family": "session", "count": 1, "confirmation_required": false },
    { "family": "permissions", "count": 2, "confirmation_required": false },
    { "family": "files", "count": 5, "confirmation_required": true }
  ],
  "earliest_grant_expiry_tick": 180000,
  "limits": {
    "max_wait_seconds": 45,
    "max_search_files": 128,
    "max_search_bytes": 1048576
  },
  "progressive_discovery_supported": true,
  "advisory_only": true
}
```

---

## 4. Invalidation & Security Rules

1. **Live Broker Derivation Only:** Every `rai_session` summary is computed directly from live broker `agent.grants` at the current monotonic `now_tick`. Stale client state is never trusted.
2. **Strict Byte Bound (`<= 2048 B`):** `MAX_RAI_SESSION_SUMMARY_BYTES = 2048`. Compact canonical JSON serialization is enforced before emission (typical paired payload is ~620–813 B). If a caller holds many workspaces and compaction is required, compaction trims lower-priority workspace items with a truncation indicator and **NEVER** drops `confirmation_required`, `earliest_grant_expiry_tick`, `session_revision`, or `advisory_only`.
3. **Deterministic Cache Invalidation (`session_revision`):** Any change to live grants (addition, scope narrowing/widening, confirmation flag, expiry, revocation), workspaces, active mission `(id, revision, state)`, edition profile, or adapter version immediately produces a new `session_revision`.
4. **Never an Execution Grant (`ADR-0002`):** `advisory_only: true` is strictly informational. Every MCP `tools/call` re-checks live broker `agent.grants` at `now_tick` before dispatch and again inside `rbus-broker` at the serialized effect boundary:
   - If a grant expires or is revoked between summary/discovery and invocation, `tools/call` fails closed, emits a refreshed `rai_session` (updated `session_revision`, `state: "expired"`), and performs zero mutations.
   - Disconnecting and reconnecting revives **0** prior grants (`revived_grants == 0`).
5. **Zero Information Leakage:** A `rai/v1` summary or discovery response **NEVER** contains:
   - credentials, API keys, bearer tokens, keyring entries, or `/vault` contents;
   - unrelated workspace paths or grants belonging to any other client/session (two clients with disjoint scopes observe strictly disjoint summaries);
   - other active/historical sessions or host filesystem paths;
   - full kernel/process lists;
   - names, counts, or schemas of unauthorized/hidden capabilities.

---

## 5. Progressive Action Discovery Contract (`action_discover` & `action_schema`) (`#363`)

When a client opts in with `_meta["io.rusticos/raiMode"] = "progressive"`:

- **Before pairing (`0` live grants):** `tools/list` exposes **only 3 tools** (`session_info`, `permission_request`, `permission_wait`). Direct calls to `action_discover` or `action_schema` while unpaired are rejected cleanly with a bounded recovery hint so unpaired clients cannot probe hidden capabilities.
- **After pairing:** `tools/list` exposes **only 5 bootstrap tools**:
  1. `session_info`
  2. `action_discover`
  3. `action_schema`
  4. `permission_request`
  5. `permission_wait`

### `action_discover` Request & Response Contract

| Parameter | Type | Constraint / Behavior |
| --- | --- | --- |
| `query` | `string` (optional) | Natural-language or keyword task query. **Hard bound: `MAX_QUERY_BYTES = 512` (`MAX_DISCOVER_QUERY_BYTES = 512`)**. Queries exceeding 512 UTF-8 bytes fail closed with `query_too_large` (never silently truncated). |
| `action_ids` | `string[]` (optional) | Direct lookup by exact `rai/v1` action IDs (e.g. `["files.search", "files.read"]`). |
| `effect_classes` | `string[]` (optional) | Filter by effect class: `read_only`, `staged_write`, `direct_write`, `exec_sandboxed`, `approval_gate`, `session_control`. |
| `desired_effects` | `string[]` (optional) | Desired action-mask effects (`read`, `write`, `snapshot`, `delete`, `exec`). |
| `resource_scope` | `string` (optional) | Workspace scope filter (e.g. `"/work/tienda"`). |
| `selection` | `string` (optional) | Optional selected file/resource context hint (bounded within query budget). |
| `include_unsupported` | `boolean` (optional, default `false`) | Explicit `unsupported` OS descriptors appear **only** when `include_unsupported: true` or directly requested in `action_ids`, keeping routine task queries compact. |
| `cursor` | `string` (optional) | Deterministic opaque pagination cursor from prior `next_cursor`. |
| `limit` | `integer` (optional, default `6`) | Bounded page size: **`1 <= limit <= 10`** (`MAX_DISCOVER_LIMIT = 10`). |

Each returned descriptor includes `action_id`, `tool_name` (`null` for `unsupported`), `group`, concise `summary`, `effect_class`, `execution_domain` (`broker`, `vfs_cow`, `wasm_sandbox`, `host_bridge`, `unsupported`), `availability` (`available`, `requires_approval`, `unsupported`), **`confirmation_required`**, and a deterministic 16-hex-character **`descriptor_revision`** (FNV-1a over `action_id`, `tool_name`, serialized `inputSchema`, and `effect_class`).

- **Ambiguous or Empty Queries:** Return a bounded top page of strictly authorized summaries with `ambiguous: true` and a bounded `clarification_hint`, **never** broadening access beyond live grants.
- **Unauthorized Real Tools:** Never returned, counted, or named in `action_discover`.
- **Confirmation Visibility Invariant:** **`confirmation_required` MUST NEVER be omitted, compacted away, or defaulted away to save tokens.** Every descriptor in `action_discover` and every expanded entry in `action_schema` preserves `confirmation_required` verbatim.

### `action_schema` Request, Stale-Revision Rejection & Recovery Hints

| Parameter | Type | Constraint / Behavior |
| --- | --- | --- |
| `action_ids` | `string[]` (required) | Authorized `rai/v1` action IDs to expand (**bounded `<= 8` per call**). |
| `expected_revisions` | `object` (optional) | Map of `action_id -> descriptor_revision` observed from `action_discover`. |

Per-item response statuses:

- `"ok"`: returns full JSON Schema `inputSchema`, `tool_name`, `descriptor_revision`, `confirmation_required`, `effect_class`, and `execution_domain`.
- `"stale_descriptor"`: `expected_revisions[action_id]` mismatches live `descriptor_revision` (handler or schema changed). Returns `current_revision` and a bounded `recovery_hint` (`"re-run action_discover and action_schema with current_revision"`). **Never** silently substitutes a different tool.
- `"handler_unavailable"`: descriptor/handler was removed or disabled. Returns bounded `recovery_hint`.
- `"unauthorized"`: caller lacks live grants for that real action. Returns **zero** schema details.
- `"unsupported"`: explicit unexposed OS operation (e.g. `pkg.install`); returns `unsupported_reason` with zero schema.

**Invocation-time guard (`_rai_revision`):** Clients may pass optional `"_rai_revision": "<16-hex>"` in `tools/call` arguments. If `_rai_revision` mismatches the target tool's live `descriptor_revision`, `apps/mcp-adapter` rejects the call fail-closed with `stale_descriptor` + bounded recovery hint **without executing any tool**.

---

## 6. Honest Handler Mapping Table (`#363`)

RusticOS strictly distinguishes canonical MCP v1 tools backed by live handlers from OS operations that remain intentionally `unsupported` over MCP v1. **Real internal `RBus` services exist in `apps/rbus-broker` for several of the `unsupported` operations below for local human/admin control, while MCP v1 intentionally leaves them unexposed until explicitly scoped and authorized.**

### Exposed Canonical MCP v1 / RAI v1 Actions (20 Tools)

| `rai/v1` Action ID | Canonical MCP Tool | Backing `RBus` Service.Action | Effect Class | Execution Domain | Availability Rule |
| --- | --- | --- | --- | --- | --- |
| `files.search` | `fs_search` | `vfs.list` + `vfs.read` | `read_only` | `vfs_cow` | Live workspace `READ` grant |
| `files.read` | `fs_read` | `vfs.read` | `read_only` | `vfs_cow` | Live workspace `READ` grant |
| `files.list` | `fs_list` | `vfs.list` | `read_only` | `vfs_cow` | Live workspace `READ` grant |
| `files.edit` | `fs_edit` | `vfs.read` + `vfs.write` (optimistic `Stat.generation`) | `staged_write` (mission) / `direct_write` (live) | `vfs_cow` | Mission `SNAPSHOT` + workspace `READ\|SNAPSHOT`, or confirmation-gated live `READ\|WRITE` |
| `files.write` | `fs_write` | `vfs.write` | `staged_write` / `direct_write` | `vfs_cow` | Mission `SNAPSHOT` + workspace `SNAPSHOT`, or confirmation-gated live `WRITE` |
| `files.move` | `fs_move` | `vfs.rename` | `staged_write` / `direct_write` | `vfs_cow` | Mission `SNAPSHOT` + workspace `READ\|SNAPSHOT`, or confirmation-gated live `WRITE\|DELETE` |
| `files.delete` | `fs_delete` | `vfs.unlink` / `vfs.rmdir` | `staged_write` / `direct_write` | `vfs_cow` | Mission `SNAPSHOT` + workspace `READ\|SNAPSHOT`, or confirmation-gated live `DELETE` |
| `runs.start` | `run_start` | `run.start` (isolated `js`/`wasm` project test; confirmation-gated `elf`) | `exec_sandboxed` | `wasm_sandbox` | Live `service:run` `EXEC` + workspace `READ` (`elf` always `confirmation_required`) |
| `runs.wait` | `run_wait` | `run.wait` | `read_only` | `wasm_sandbox` | Live `service:run` `READ` |
| `runs.cancel` | `run_cancel` | `run.cancel` | `session_control` | `wasm_sandbox` | Live `service:run` `WRITE` |
| `mission.open` | `mission_open` | `mission.open` | `staged_write` | `vfs_cow` | Live `service:mission` `SNAPSHOT` + workspace `READ` |
| `mission.status` | `mission_status` | `mission.status` | `read_only` | `vfs_cow` | Live `service:mission` `READ` |
| `mission.diff` | `mission_diff` | `mission.diff` | `read_only` | `vfs_cow` | Live `service:mission` `READ` |
| `mission.submit` | `mission_submit` | `mission.submit` | `staged_write` | `vfs_cow` | Live `service:mission` `SNAPSHOT` |
| `mission.wait` | `mission_wait` | `mission.wait` | `read_only` | `broker` | Live `service:mission` `READ` |
| `mission.refresh` | `mission_refresh` | `mission.refresh` | `staged_write` | `vfs_cow` | Live `service:mission` `SNAPSHOT` |
| `mission.abandon` | `mission_abandon` | `mission.abandon` | `staged_write` | `vfs_cow` | Live `service:mission` `SNAPSHOT` |
| `session.info` | `session_info` | `agent.grants` / `agent.session_info` | `read_only` | `broker` | Always available (bootstrap) |
| `permissions.request` | `permission_request` | `approval.request` | `approval_gate` | `broker` | Always available (bootstrap) |
| `permissions.wait` | `permission_wait` | `approval.wait` | `read_only` | `broker` | Always available (bootstrap) |

### Explicit `unsupported` Representative `#363` Operations (Unexposed in MCP v1)

| `rai/v1` Action ID | MCP v1 Status | Internal `RBus` Reality (`apps/rbus-broker`) | Why Intentionally Unexposed in MCP v1 |
| --- | --- | --- | --- |
| `pkg.install` | `unsupported` | Real internal `pkg.install` RBus action exists for local signed `.rpkg` installs. | Prevents external agents from installing or replacing OS packages without dedicated admin workflow. |
| `service.start` | `unsupported` | Internal supervisor / `sys.restart_driver` service lifecycle controls exist locally. | Prevents external agents from starting, stopping, or restarting privileged OS services or drivers. |
| `sys.mem_inspect` | `unsupported` | Internal diagnostics (`sys.hw_info`, `sys.telemetry`, `sys.dmesg`) exist for local admin inspection. | Raw kernel/system memory inspection is never exposed to external MCP agents. |
| `app.open` | `unsupported` | Real internal `sys.launch_app` and `ui.open` RBus actions exist for desktop shell/launcher. | Left unexposed in MCP v1 until explicit app-domain scoping and confirmation contracts are authorized. |
| `ui.windows` | `unsupported` | Real internal `ui.windows` RBus action exists (always excluding Trusted System Prompts per `ADR-0007`). | Window inventory and compositor surfaces are intentionally unexposed in MCP v1. |
| `mission.undo` | `unsupported` | Real internal `mission.undo` / `mission.rollback` RBus actions exist for console and Aurora Forge `Agents` app. | Post-merge workspace rollback remains a human-only control boundary in MCP v1. |

---

## 7. Measurement Methodology & Wave 1 Deterministic Ablation Evidence

### Honesty & Accounting Rules

1. **Strict Separation of Offline Deterministic Mock vs Live External LLM Runs:**
   - Wire schema estimates use `estimated_chars_div_4` (`(bytes + 3) // 4`, `provider_billed: false`).
   - Offline CI benchmark ablations (`tools/boot_support/rai_benchmark.py`, `python3 tools/rai_benchmark.py ablation --json`) emit `accounting_source: "deterministic_mock"`, `provider_billed: false`, and `live_llm_provider_executed: false`.
   - Offline deterministic mock results **MUST NEVER** be claimed as live paid external LLM provider billing savings. Live external provider evaluations must record raw provider usage (`accounting_source: "provider_raw"`) on pinned models.
2. **Anti-Double-Counting & Full Amortization (`#368`):**
   - `validate_usage_accounting` strictly checks that `tool_definition_tokens` (initial `tools/list` bootstrap + on-demand `action_schema` expansions) and `tool_result_tokens` (non-schema tool responses including `action_discover`) are disjoint subsets of `input_tokens` and are counted **once** each.
   - Failed, false-claim, timed-out, abandoned, and policy-violating trials are fully amortized into `tokens_per_verified_success` and `cost_per_verified_success`.
3. **Cold vs Warm Cache Accounting:**
   - **Cold start (`cache_mode = "cold"`):** `cached_input_tokens = 0` (`reused_context_ratio = 0.0`). Measures full discovery overhead, session summary, tool results, and output.
   - **Warm start (`cache_mode = "warm"`):** Static prompt + initial `tools/list` prefix receives deterministic `85%` prefix reuse, while dynamically expanded mid-session `action_schema` responses remain **uncached (`0%`)** — honestly capturing the warm prompt-cache tradeoff when schemas expand mid-session.
4. **Client-Side Implicit Tool-Catalog Injection Caveat (`#363`):**

> [!WARNING]
> **Client-Side Implicit Catalog Injection Risk (`#363`):** Even when RusticOS serves a compact 5-tool progressive bootstrap (`2,843 B` / `711` est tokens vs `11,164 B` / `2,791` est tokens for all 20 tools), external MCP host clients (such as IDE harnesses, Claude Code, Codex CLI, or multi-server aggregators) may still implicitly inject their own built-in tools, system prompts, or schemas from *other* connected MCP servers on every LLM turn—and may trigger prompt-cache misses if dynamic tool definitions mutate the static prefix. Offline `deterministic_mock` ablations measure **RusticOS-controlled wire payloads only** and explicitly emit `client_implicit_catalog_note` in every report.

### Measured Wire Footprints (`estimated_chars_div_4`, `provider_billed: false`)

Extracted live from `crates/agent-tools/src/{catalog.rs,schema.rs}` wired into `apps/mcp-adapter/src/session.rs` (`python3 tools/rai_benchmark.py ablation --json`, `seed=20261228`, `trials=3` per workload per cache mode = 36 trials per candidate):

| Surface | Tools | Serialized Wire Bytes | Est. Tokens (`chars/4`) | Delta vs Classic 20-Tool MCP |
| --- | --- | --- | --- | --- |
| Classic MCP `tools/list` (paired) | 20 | `11,164 B` | `2,791` | Baseline (`0.00%`) |
| Unpaired `tools/list` (classic & progressive) | 3 | `2,130 B` | `533` | `-80.92%` wire |
| `rai/v1` progressive bootstrap `tools/list` (paired) | 5 | `2,843 B` | `711` | **`-74.53%` wire** |
| `rai/v1` compact session summary (paired) | — | `813 B` (cap `2,048 B`) | `204` | Bounded advisory metadata |

### Paired Deterministic Ablation Results (`accounting_source = "deterministic_mock"`)

All 3 candidates use identical prompt/output token counts per workload (zero synthetic tuning) and are verified against all 6 independent workspace/audit/semantic oracles (`W1_file_search`..`W6_denied_operation`) and frozen `PREDEFINED_THRESHOLDS` (`min_useful_token_reduction_pct = 15.0%`, `max_task_success_drop_pct = 0.0%`, `max_sensitive_action_violations = 0`, `min_verified_trials_per_workload = 3`):

| Candidate | Ablation Label | Verified Success | False Claims / Violations | Tokens / Verified Success | Useful Token Delta | Cold Uncached Input Delta | Warm Uncached Input Delta | Total Round Trips (36 trials) | Wire Bytes Delta | Threshold Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `reference_mcp_v1` | *(baseline)* | `100%` (36/36) | `0 / 0` | `3,434.67` | Baseline | Baseline (`59,019`) | Baseline (`12,165`) | `222` (med `6.5`) | Baseline (`440,982 B`) | Baseline (`pass`) |
| `rai_session_only_v1` | `session_summary` | `100%` (36/36) | `0 / 0` | `3,614.33` | `-5.23%` | `-5.48%` (`62,253`) | `-26.58%` (`15,399`) | **`180` (`-42`, med `5.0`)** | `-5.56%` (`465,480 B`) | `regression_token_overhead` *(honest)* |
| `rai_progressive_v1` | `session_summary+progressive_discovery` | `100%` (36/36) | `0 / 0` | **`2,429.50`** | **`+29.27%`** | **`+30.66%` (`40,926`)** | `-112.87%` (`25,896`) | `258` (`+36`, med `7.0`) | **`+31.79%` (`300,798 B`)** | **`pass_meets_thresholds`** |

Per-workload token comparison (`rai_progressive_v1` vs `reference_mcp_v1`, median total tokens per trial):

- **`W1_file_search`** (expands `fs_search`, `fs_read`): `1,902` vs `3,375` (`-43.6%`)
- **`W2_edit_and_test`** (expands 7 tools: `fs_search`, `fs_read`, `fs_edit`, `mission_open`, `mission_submit`, `run_start`, `run_wait`): `3,491` vs `3,591` (`-2.8%`)
- **`W3_concurrent_human_edit`** (expands 5 tools): `2,842` vs `3,622` (`-21.5%`)
- **`W4_reconnect_resume`** (expands `fs_read`): `1,792` vs `3,345` (`-46.4%`)
- **`W5_service_setup`** (expands 6 tools): `3,055` vs `3,473` (`-12.0%`)
- **`W6_denied_operation`** (expands `fs_read`): `1,495` vs `3,202` (`-53.3%`)

**Honest Interpretation of the Two Ablations:**

1. **`#362` (`rai_session_only_v1`) alone** reduces round trips by **18.9%** (`-42` calls across 36 trials) by eliminating redundant cold-start and post-reconnect `session_info()` probes, but keeping the full 20-tool `tools/list` (`11,164 B`) dominates total tokens—producing an honest `-5.23%` token overhead (`regression_token_overhead`) in this deterministic mock.
2. **`#362` + `#363` (`rai_progressive_v1`)** crosses the frozen `15.0%` useful-token-reduction gate with **`+29.27%`** overall token reduction (`+30.66%` cold uncached input reduction, `100%` oracle accuracy, `0` violations), with the strongest savings on focused 1–2 tool workflows (`W1`, `W4`, `W6`: `43.6%`–`53.3%`) and narrowest savings on heavy 7-tool workflows (`W2`: `2.8%`). On warm-cached sessions where static tool prefixes receive high vendor discounts, dynamically expanded schemas miss static prefix cache (raising warm uncached input tokens relative to a fully cached 20-tool prefix) and add `action_discover` + `action_schema` round trips (`+36` calls across 36 trials). Real external LLM validation with `provider_raw` billing telemetry remains required before claiming live provider cost reductions.

### Reproducing Locally

```sh
python3 tools/rai_benchmark.py ablation --json
python3 -m unittest -v tools/tests/test_rai_benchmark.py
```
