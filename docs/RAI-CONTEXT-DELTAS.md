<!-- SPDX-License-Identifier: Apache-2.0 -->

# Revision-Based Context Deltas (`context.snapshot` & `context.changes_since`)

**Milestone:** M116 (Wave 1, Issue `#364`)  
**Shared Reuse Target:** Wave 2 Issue `#353` (Continuum Causal Journal)  
**Architectural Invariants:** `ADR-0002` (Live Capability Enforcement & Zero Revival Across Reboot), `ADR-0005` (Strict In-Memory / RBus Separation from `RusticFS`)

---

## 1. Overview & Motivation

AI agents, IDE adapters, and MCP clients operating over large workspaces waste significant IPC bandwidth and context-window tokens when repeatedly scanning unchanged files. RusticOS solves this in the Ring-3 `RBus` broker with a first-party, capability-scoped revision stream:

- **`context.snapshot`** captures a deterministic, metadata-only view of authorized objects inside a workspace scope and returns an opaque cursor pinned to the exact log revision (`head_seq`) at capture time — guaranteeing **zero gap** between snapshot completion and subsequent delta reads.
- **`context.changes_since`** returns bounded, scope-filtered incremental events strictly after a verified cursor, collapsing repetitive edit bursts while preserving structural causality (`FileMove` + `FileDelete`) and surfacing explicit `ResyncRequired` errors whenever continuity cannot be guaranteed.

All delta ring state lives strictly in volatile broker memory (`crates/agent/src/context_deltas.rs`, owned by `BrokerEngine::context_log`). Per **`ADR-0005`**, context deltas and RPC cursor state are **never** written into `crates/rusticfs` sectors.

---

## 2. First-Party `RBus` Service Contract (`service:context`)

### Live Authority Enforcement (`ADR-0002`)

Both `context.snapshot` and `context.changes_since` require a **live** `ResourceScope::Workspace(<scope>)` grant with `ActionMask::READ` checked by `BrokerEngine::authorize_call` on **every** invocation:

- Calls targeting an unauthorized workspace return `RBusError::Denied`.
- Revoking a client's grant midway causes the very next `context.changes_since` call to fail immediately with `RBusError::Revoked` and `Value::Null` payload (zero unauthorized data).
- Expired grants fail with `RBusError::Expired`; stopping agent sessions fail with `RBusError::Revoked`.
- `/vault`, `/vault/*`, and `/var/vault.rfsenc` are **unconditionally denied** (`RBusError::Denied`) for both non-admin agents and administrators, and `ContextDeltaLog::record` ignores all `/vault` paths without advancing `head_seq`.
- Sandboxed `run.*` workers (`active_run_for_pid`) are excluded from `context.*`.

### `context.snapshot`

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `path` | `Str` | No | Authorized workspace scope root (default `/work`; `/vault` denied). |
| `scope` | `Str` | No | Alias for `path` (if both are supplied they must normalize identically). |
| `kinds` | `Str` | No | Comma-separated filter: `file_create`, `file_edit`, `file_move`, `file_delete`, `mission_status`, `test_receipt`, or `all` (default). |
| `limit` | `U64` | No | Maximum snapshot entries returned (`1..=256`, default `256`). |
| `offset` | `U64` | No | Zero-based pagination offset into sorted scoped items (default `0`). |

**Response Payload (`Value::Map`):**
- `schema_version: U64` (`1`)
- `scope: Str` (canonical normalized scope)
- `kinds_mask: U64`
- `cursor: Str` (opaque `ctxv1.<hex_payload>.<mac16>` pinned to exact `head_seq`)
- `items: List<Map>` (metadata-only entries: `object_ref`, `kind`, `path`, `version`, `size`, `summary` — **never** file contents)
- `count: U64`, `total_in_scope: U64`, `truncated: Bool`, `next_offset: U64 | Null`

### `context.changes_since`

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `cursor` | `Str` | Yes | Opaque cursor returned by `context.snapshot` or a prior `context.changes_since`. |
| `path` / `scope` | `Str` | No | Authorized workspace scope matching the cursor (default `/work`). |
| `kinds` | `Str` | No | Comma-separated event kinds filter matching the cursor. |
| `limit` | `U64` | No | Maximum events returned in this page (`1..=64`, default `64`). |
| `coalesce` | `Bool` | No | Collapse repeated `file_edit` events on the same path (default `true`). |

**Response Payload (`Value::Map`) — Normal Delta (`resync_required: false`):**
- `schema_version: U64`, `scope: Str`, `kinds_mask: U64`, `resync_required: Bool(false)`
- `next_cursor: Str`, `has_more: Bool`, `coalesced: Bool`, `coalesced_count: U64`, `count: U64`
- `events: List<Map>` where each event contains:
  - `seq: U64` (monotonic `> 0`), `tick: U64`, `kind: Str`, `object_ref: Str` (`obj_<16-hex>` FNV-1a-64)
  - `path: Str`, `old_path: Str | Null`, `version: U64` (`Stat.generation` or mission/run rev)
  - `actor_pid: U64`, `mission_id: U64 | Null`, `receipt_id: Str | Null`, `diagnostics_ref: Str | Null` (`"run:<id>"` for `TestReceipt`)
  - `summary: Str` (control-stripped metadata summary `<= 160` chars; **never** file contents or stdout blobs)

---

## 3. Opaque Cursor Binding & Security Model

Cursors have the wire format:

```text
ctxv1.<76-hex-payload>.<16-hex-mac>
```

1. **Header (10 bytes, unmasked):** `schema_version: u16` (BE) + `boot_gen: u64` (BE).
2. **Private Body (28 bytes, XOR-masked):** `(principal_pid: u64, scope_hash: u64, kinds_mask: u32, seq: u64)` XOR-masked with `HMAC-SHA256(boot_key, "ctxv1-cursor-mask")[..28]`, where `boot_key = SHA-256("rustic-ctxv1" || boot_gen || boot_salt)` and `scope_hash = FNV-1a-64(normalized_scope)`.
3. **Authentication Tag (8 bytes):** `HMAC-SHA256(boot_key, "ctxv1-mac" || payload)[..8]`, verified in constant time.

**Privacy & Anti-Forgery Properties:**
- Callers inspecting a cursor string cannot read global `head_seq`, infer global event volume, or recover other scopes' paths.
- Because `boot_gen` is checked before MAC verification, cursors presented after a system reboot (`boot_gen` incremented) deterministically return `reboot_resync` rather than reviving stale authority or misreporting tampering.
- Any same-boot bit flip in payload or MAC fails constant-time HMAC verification and returns `cursor_tampered`.

---

## 4. Coalescing, Scope-Crossing Moves & Bounded Pagination

- **Bounded Ring & Budgets:** `DEFAULT_CONTEXT_RING_CAPACITY = 512`, `MAX_DELTA_PAGE_LIMIT = 64`, `MAX_SNAPSHOT_ENTRIES = 256`, `MAX_DELTA_RESPONSE_BYTES = 16_384`.
- **Causally Convergent Coalescing:** When `coalesce = true`, repeated `file_edit` events on the same path collapse to the newest `(seq, version, summary)` only if no structural event (`file_create`, `file_move`, `file_delete`) touched that path in between. A `file_move(A -> B)` followed by `file_delete(B)` always preserves **both** events (within a page or split across pages) so local mirrors delete both `A` and `B` deterministically.
- **Scope-Crossing Moves (`ADR-0002`):**
  - Moving `src` (in scope) -> `dst` (out of scope) is projected as `file_delete(path = src, old_path = None)` without leaking `dst`.
  - Moving `src` (out of scope) -> `dst` (in scope) is projected as `file_create(path = dst, old_path = None)` without leaking `src`.
- **Exact Pagination:** When a page stops early due to `limit` or `MAX_DELTA_RESPONSE_BYTES`, `has_more = true` and `next_cursor` pins to the last consumed event's `seq`. When caught up (even if unseen out-of-scope events occurred), `has_more = false` and `next_cursor` advances to `head_seq` so idle scopes do not suffer spurious history evictions.
- **Optimistic Concurrency Convergence:** Human edits bump `Stat.generation`; stale agent writes with an outdated `expected_version` fail with `RBusError::Conflict` (preserving human content), and `context.changes_since` delivers the new version so the agent converges cleanly without full rescans.

---

## 5. `ResyncRequired` Contract

Whenever cursor continuity or binding fails, `context.changes_since` returns `resync_required: true`, `events: []`, `next_cursor: Null`, a machine-readable `reason`, and a static recovery `hint` containing **zero** global counts or hidden paths:

| `ResyncReason` | Wire `reason` | Trigger Condition |
|----------------|---------------|-------------------|
| `CursorMalformed` | `cursor_malformed` | Invalid framing, segment count, length, or hex encoding |
| `CursorTampered` | `cursor_tampered` | Constant-time HMAC mismatch, zero `boot_gen`, or `seq > head_seq` |
| `PrincipalMismatch` | `principal_mismatch` | Caller PID differs from cursor's bound `principal_pid` |
| `RebootResync` | `reboot_resync` | Broker `boot_gen` changed across reboot |
| `ScopeChanged` | `scope_changed` | Requested scope hash differs from cursor's bound `scope_hash` |
| `FilterChanged` | `filter_changed` | Requested `kinds_mask` differs from cursor's bound mask |
| `SchemaMismatch` | `schema_mismatch` | Cursor prefix/version differs from `CONTEXT_DELTA_SCHEMA_VERSION` (`1`) |
| `HistoryEvicted` | `history_evicted` | `cursor.seq < evicted_through_seq` (ring rollover or `snap.rollback`) |

Client recovery is uniform: call `context.snapshot` under the authorized scope to establish a fresh baseline and cursor.

---

## 6. Commit-Point Instrumentation & Wave 2 `#353` Continuum Reuse

### Instrumented Broker Commit Points

| Commit Point | Broker Module | Emitted `ContextEventKind` |
|--------------|---------------|----------------------------|
| `vfs.write` (live) | `apps/rbus-broker/src/engine/vfs_ops.rs` | `FileCreate` (prior gen 0) / `FileEdit` (live `Stat.generation`) |
| `vfs.rename` (live) | `apps/rbus-broker/src/engine/vfs_ops.rs` | `FileMove` |
| `vfs.unlink` (live) | `apps/rbus-broker/src/engine/vfs_ops.rs` | `FileDelete` |
| `snap.rollback` | `apps/rbus-broker/src/engine/vfs_ops.rs` | Invalidates active cursors (`HistoryEvicted`) |
| `mission.{open,submit,merge,discard/abandon,undo,suspend}` | `apps/rbus-broker/src/mission_ops.rs` | `MissionStatus` (+ merged live file deltas on `mission.merge`) |
| `run.complete` | `apps/rbus-broker/src/run_ops.rs` | `TestReceipt` (`receipt_id` & `diagnostics_ref = "run:<id>"`) |

### Continuum `#353` Shared Stream Reuse & Future Adapter Contract

`crates/agent/src/context_deltas.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external crates) is designed for verbatim reuse by Wave 2 `#353` Continuum Causal Journal:

- `kinds_mask` is a `u32` bitfield with bits `0..=5` assigned to M116 file/mission/test events and bits `6..=31` reserved for Wave 2+ domain adapters.
- Future adapters (**windows**, **settings**, **processes**, **connectors**) MUST satisfy five invariants before emitting into `ContextDeltaLog`:
  1. **Stable `object_ref`:** Compute deterministic `obj_<16-hex>` via `compute_object_ref("<domain>:<canonical_id>")` (e.g., `window:42`, `setting:/etc/settings.cfg#theme`, `proc:19`, `connector:github#pr-12`).
  2. **Scope Mapping:** Map every event to a canonical capability-checked scope path (never `/vault` or admin-only secrets).
  3. **Metadata-Only Summaries:** Bound `summary <= 160` characters (`sanitize_context_summary`); never embed clipboard contents, keystrokes, window pixel buffers, credentials, or raw file bodies.
  4. **Monotonic Version:** Populate `version` with the domain object's monotonic generation/revision so optimistic concurrency clients can detect staleness without polling full state.
  5. **Live Authority Gate:** Check live `ADR-0002` capability grants on every `snapshot` and `changes_since` call; never revive authority across reboot (`boot_gen` mismatch -> `reboot_resync`).

---

## 7. Measured 1,482-File Incremental vs. Full-Reread Benchmark

Measured directly by `rustic_agent::context_deltas::tests::benchmark_1482_files_incremental_delta_vs_full_snapshot` (`cargo test -p rustic-agent context_deltas --locked -- --nocapture`):

- **Workspace Fixture:** 1,482 unchanged source files under `/work/project/src/mod_0000.rs` .. `mod_1481.rs` (2,048 bytes each) + noise edits in `/vault/k` (excluded) and `/work/other/x.rs` (out of scope).
- **Turn Workload:** 1 file edit (`/work/project/src/mod_0042.rs`, v1 -> v2) + 4 `TestReceipt` completions (`run:1`..`run:4`).

| Strategy | Measured Bytes | Est. Tokens (~4 B/tok) | Reduction vs. Baseline |
|----------|---------------:|-----------------------:|-----------------------:|
| **Incremental `context.changes_since` (5 events)** | **1,270 B** | **~318** | — |
| Full 1,482-file metadata snapshot | 243,240 B | ~60,810 | **99.48% smaller (191.5x)** |
| Full 1,482-file source content re-read | 3,035,136 B | ~758,784 | **99.96% smaller (2,390x)** |

The incremental delta converges bit-for-bit with a fresh 1,482-file snapshot while staying well under the `16,384 B` single-page budget.
