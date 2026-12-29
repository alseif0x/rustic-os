<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Personal API v1 & Application DNA Guide

This guide documents the RusticOS **Typed Personal API OS Facade** (`rustic-personal-api-v1`, `#338`), the **C11 ABI header** (`include/rustic_personal_api.h`), the **host-side Python/CLI adapter** (`tools/personal_api_client.py`), and the **Application DNA (`rustic-app-dna-v1`) + `.rpkg` v2 (`RUSTPKG2`) developer CLI** (`tools/app_dna_cli.py`, `#337` / `#285` / `#336`).

All interfaces preserve the active RusticOS security invariants in [ADR-0002](architecture/ADR-0002-authority-and-delegation.md), [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md), and [ADR-0007](architecture/ADR-0007-agent-system.md):

- **Explicit scoped authority, zero ambient access:** `ScopedHandle` confines paths to a canonical workspace or mission branch (`/work/...`, `/missions/...`) and rejects `/vault`, `/etc`, `/var/pkg`, `/var/log`, `/`, `..` traversal, and `ADMIN`/`ROLLBACK` masks.
- **Discovery grants zero authority:** `discover_actions` returns grant-filtered public actions (`grants_authority = false`). Every actual call is re-authorized live at the `RBus` broker so grants that expire or are revoked after discovery fail closed with `access_expired` (`3`) or `access_revoked` (`4`) and **zero writes**.
- **Administrative privacy:** Raw OS administration (`sys.power_off`, `sys.reboot`, `pkg.install`, `pkg.remove`, `snap.rollback`, `audit.clear`, `agent.session_open`, `policy.reload`, `vfs.vault_unlock`, `ui.screenshot`, etc.) is private and always rejected with `admin_surface_private` (`5`).
- **Protected human approvals (`ADR-0007`):** Approval-gated writes and merge actions (`approval.*`, `mission.merge`, `context-engine.continuum_apply`, and confirmation-gated `RBus` grants) return `approval_required` (`6`); programmatic callers can never self-confirm.
- **Strict payload ceiling & version negotiation:** Payloads above `MAX_PERSONAL_PAYLOAD_BYTES` (`16_384` bytes) fail before bus dispatch (`payload_too_large`, `9`). Minor server upgrades (`1.0` -> `1.2`) succeed with `ServerMinorNewer` and an advisory warning; breaking major upgrades (`1.0` -> `2.0`) fail closed with `version_incompatible` (`7`) and an actionable recovery hint.

---

## 1. Tutorial: Summarize Selected Notes into a Mission Branch

This end-to-end tutorial reads two notes (`/work/notes/roadmap.md` and `/work/notes/standup.md`) through a read-only workspace `ScopedHandle` and writes a deterministic Markdown summary inside a scoped mission branch (`/missions/notes-summary-1/summary.md`).

Every binding below — **Rust native**, **Shell CLI**, **host Python adapter**, and the **manual non-AI workflow** — produces the **exact same 394-byte Markdown output**:

```markdown
# Weekly Notes Summary

- Schema: `rustic-personal-api-v1`
- Mission Branch: `/missions/notes-summary-1`
- Files Summarized: 2
- Total Bytes Read: 144
- Total Lines Read: 5

## Source Files

### 1. `/work/notes/roadmap.md`
- Bytes: 74
- Lines: 3
- Excerpt: # Q4 Architecture Roadmap

### 2. `/work/notes/standup.md`
- Bytes: 70
- Lines: 2
- Excerpt: Daily standup: verify cross-binding parity.
```

### 1.1 Rust Native (`execution_domain = "native_guest"`)

Uses `crates/sdk/src/personal_api/` (`#![no_std]`, `#![forbid(unsafe_code)]`) over `PersonalBus` (implemented directly for Ring-3 `rustic_sdk::rbus::RBusClient` on `x86_64-unknown-none` and any host test transport):

```rust
use rustic_rbus::ActionMask;
use rustic_sdk::personal_api::{
    BindingKind, CallerIdentity, PersonalApi, ScopedHandle, WorkspaceSummaryRequest,
    run_workspace_summary_workflow,
};

let caller = CallerIdentity::new(41, "notes-rust-app", BindingKind::RustNative);
let mut api = PersonalApi::new(bus, caller)?;

let read_handle = api.open_scoped_handle("/work/notes", ActionMask::READ, None)?;
let branch_handle = api.open_scoped_handle(
    "/missions/notes-summary-1",
    ActionMask::WRITE | ActionMask::CREATE,
    Some(7),
)?;

let request = WorkspaceSummaryRequest {
    mission_branch: "/missions/notes-summary-1".into(),
    title: "Weekly Notes Summary".into(),
    source_files: vec![
        "/work/notes/standup.md".into(),
        "/work/notes/roadmap.md".into(),
    ],
    output_path: "/missions/notes-summary-1/summary.md".into(),
    deadline: None,
};

let report = run_workspace_summary_workflow(&mut api, &read_handle, &branch_handle, &request)?;
// report.summary_markdown matches all other bindings byte-for-byte;
// report.caller and broker audit records attribute PID 41 (rust_native / native_guest).
```

### 1.2 Shell / CLI (`execution_domain = "native_guest"` in guest, or host CLI verification)

Inside RusticOS Shell, native shell commands invoke the same `RBus` endpoints under `BindingKind::ShellCli`. On the host, run the identical fixture via CLI:

```bash
# Run the tutorial fixture and print the canonical Markdown summary:
python3 tools/personal_api_client.py summarize-fixture --raw-markdown

# Inspect full structured envelope (caller attribution, execution_domain, audit_seq, manual plan):
python3 tools/personal_api_client.py summarize-fixture --pid 43 --principal host-python-cli

# Test version negotiation (1.0 client against 1.2 compatible server vs 2.0 breaking server):
python3 tools/personal_api_client.py negotiate --client-major 1 --client-minor 0 --server-major 1 --server-minor 2
python3 tools/personal_api_client.py negotiate --client-major 1 --client-minor 0 --server-major 2 --server-minor 0
```

### 1.3 Host Python Adapter (`execution_domain = "host_adapter"`)

`tools/personal_api_client.py` uses only the Python standard library and explicitly labels every client and response envelope with `execution_domain = "host_adapter"`:

```python
import personal_api_client as papi

broker = papi.HostFixtureBroker.notes_tutorial_fixture()
broker.issue_grant(43, "/work/notes", papi.ACTION_READ, expires_tick=5000)
broker.issue_grant(
    43,
    "/missions/notes-summary-1",
    papi.ACTION_READ | papi.ACTION_WRITE | papi.ACTION_CREATE,
    expires_tick=5000,
)

caller = papi.CallerIdentity(43, "host-python-script", "host_python_adapter")
client = papi.PersonalApiClient(broker, caller)
assert client.execution_domain == "host_adapter"

read_h = papi.ScopedHandle.open("/work/notes", papi.ACTION_READ)
branch_h = papi.ScopedHandle.open(
    "/missions/notes-summary-1", papi.ACTION_WRITE | papi.ACTION_CREATE, mission_id=7
)

report = papi.run_workspace_summary_workflow(
    client,
    read_h,
    branch_h,
    mission_branch="/missions/notes-summary-1",
    title="Weekly Notes Summary",
    source_files=["/work/notes/standup.md", "/work/notes/roadmap.md"],
    output_path="/missions/notes-summary-1/summary.md",
)
```

### 1.4 Manual Non-AI Equivalent (0% AI / Clean Edition Safe)

Every `WorkspaceSummaryReport` embeds a `manual_equivalent` plan with `requires_ai = false`. A human operator on a 0% AI Clean Edition profile (`core` or `desktop`) executes the identical workflow manually without scripts or models:

```text
mission open --branch /missions/notes-summary-1
vfs read /work/notes/roadmap.md
vfs read /work/notes/standup.md
edit /missions/notes-summary-1/summary.md  # write deterministic markdown summary inside mission branch
mission diff /missions/notes-summary-1 && mission submit /missions/notes-summary-1
```

Human review and merge (`mission merge`) always require explicit `ADR-0007` hardware-confirmed approval in Aurora Forge or the local owner console.

---

## 2. Staged Language Binding Compatibility Matrix

RusticOS explicitly separates **native guest runtimes** (running inside Ring-3 directly over IPC/VMO `RBus`) from **host-side / staged adapters** (running on the host or via an edge bridge). Every binding shares the same error codes (`0..=15`), job states (`0..=5`), surface gate, and 16 KiB payload ceiling.

| Binding | `BindingKind` | Execution Domain | Status | Implementation / Entry Point | Authority & Isolation Notes |
| --- | --- | --- | --- | --- | --- |
| **Rust Native** | `RustNative` (`1`) | `native_guest` | Implemented (`#![no_std]`, `#![forbid(unsafe_code)]`) | `crates/sdk/src/personal_api/` (`PersonalBus` for `RBusClient`) | Direct Ring-3 VMO/IPC `RBus`; zero JSON overhead on wire. |
| **Shell CLI** | `ShellCli` (`2`) | `native_guest` | Implemented (`BindingKind` & parity fixtures; guest `shell` uses `RBus`) | `crates/sdk/src/personal_api/`, `apps/shell/` | Same `ADR-0002` grants and audit trail as Rust native calls. |
| **C11 ABI** | `CApi` (`3`) | `native_guest` | Header + pure `#[repr(C)]` descriptors implemented; dynamic `.so` exports staged | `include/rustic_personal_api.h`, `crates/sdk/src/personal_api/c_abi.rs` | `_Static_assert` verified layout (`RusticPersonalVersion` 8B, `RusticPersonalProgress` 192B); pairs with `rustic-libc` C11 sysroot. |
| **Python Host Adapter** | `HostPythonAdapter` (`4`) | `host_adapter` | Implemented (pure stdlib host fixture & CLI) | `tools/personal_api_client.py` | Explicitly tagged `execution_domain = "host_adapter"`; never runs inside kernel/guest root. |
| **JS / QuickJS Adapter** | `HostJsAdapter` (`5`) | `host_adapter` | Staged (envelope & attribution defined) | Typed JSON/C ABI v1 envelope | Designed to bind via `rustic_personal_api.h` or `RBus` JSON bridge without ambient authority. |
| **WebAssembly Adapter** | `HostWasmAdapter` (`6`) | `host_adapter` | Staged (guest `wasm-run` exists separately for WASI apps) | Typed Personal API v1 envelope + `rustic_pkg_sdk.py` `wasm-rust` template | Host/sandbox adapter surface separated from native Ring-3 IPC handles. |
| **MCP Edge Adapter** | `HostMcpAdapter` (`7`) | `host_adapter` | Existing edge bridge (`ADR-0007`) | `apps/mcp-adapter/`, `tools/rustic_mcp.py` | Edge-only translation over `virtio-vsock`/TLS; 20 canonical grant-filtered tools; never an OS security boundary. |

### Structured Error Code Parity (`0..=15`)

| Code | C11 Enum (`include/rustic_personal_api.h`) | Rust (`RusticPersonalErrorCode`) | Snake-Case Name |
| ---: | --- | --- | --- |
| `0` | `RUSTIC_PERSONAL_ERR_OK` | `Ok` | `ok` |
| `1` | `RUSTIC_PERSONAL_ERR_INVALID_PARAMETER` | `InvalidParameter` | `invalid_parameter` |
| `2` | `RUSTIC_PERSONAL_ERR_ACCESS_DENIED` | `AccessDenied` | `access_denied` |
| `3` | `RUSTIC_PERSONAL_ERR_ACCESS_EXPIRED` | `AccessExpired` | `access_expired` |
| `4` | `RUSTIC_PERSONAL_ERR_ACCESS_REVOKED` | `AccessRevoked` | `access_revoked` |
| `5` | `RUSTIC_PERSONAL_ERR_ADMIN_SURFACE_PRIVATE` | `AdminSurfacePrivate` | `admin_surface_private` |
| `6` | `RUSTIC_PERSONAL_ERR_APPROVAL_REQUIRED` | `ApprovalRequired` | `approval_required` |
| `7` | `RUSTIC_PERSONAL_ERR_VERSION_INCOMPATIBLE` | `VersionIncompatible` | `version_incompatible` |
| `8` | `RUSTIC_PERSONAL_ERR_SCHEMA_UNSUPPORTED` | `SchemaUnsupported` | `schema_unsupported` |
| `9` | `RUSTIC_PERSONAL_ERR_PAYLOAD_TOO_LARGE` | `PayloadTooLarge` | `payload_too_large` |
| `10` | `RUSTIC_PERSONAL_ERR_SCOPE_VIOLATION` | `ScopeViolation` | `scope_violation` |
| `11` | `RUSTIC_PERSONAL_ERR_DEADLINE_EXCEEDED` | `DeadlineExceeded` | `deadline_exceeded` |
| `12` | `RUSTIC_PERSONAL_ERR_CANCELLED` | `Cancelled` | `cancelled` |
| `13` | `RUSTIC_PERSONAL_ERR_NOT_FOUND` | `NotFound` | `not_found` |
| `14` | `RUSTIC_PERSONAL_ERR_CONFLICT` | `Conflict` | `conflict` |
| `15` | `RUSTIC_PERSONAL_ERR_TRANSPORT_ERROR` | `TransportError` | `transport_error` |

---

## 3. Application DNA (`rustic-app-dna-v1`) & `.rpkg` v2 (`RUSTPKG2`) CLI

`tools/app_dna_cli.py` provides deterministic validation, documentation/discovery/test generation, non-destructive document migration preview, reproducible Ed25519-signed `RUSTPKG2` packaging (pure Python stdlib RFC 8032 Ed25519), and backward-compatible `RUSTPKG1` + `RUSTPKG2` inspection. Its wire format is byte-compatible with `crates/pkg/src/{dna,v2,format}.rs`.

Existing `tools/rustic_pkg_sdk.py` and `tools/rustic_sdk_cli.py` workflows (`RUSTPKG1`) remain 100% backward compatible.

### Common Commands

```bash
# 1. Fail-closed validation (rejects duplicate IDs, blank a11y labels, conflicting/vault/tier permissions, UserData/PackageOwned overlap)
python3 tools/app_dna_cli.py validate path/to/app.dna

# 2. Deterministic generated artifacts (run1 == run2 byte-for-byte)
python3 tools/app_dna_cli.py gen-help path/to/app.dna
python3 tools/app_dna_cli.py gen-discovery path/to/app.dna
python3 tools/app_dna_cli.py gen-tests path/to/app.dna

# 3. Upgrade compatibility diff between v1 and v2 Application DNA
python3 tools/app_dna_cli.py upgrade-report notes-v1.dna notes-v2.dna

# 4. Non-destructive Notes v1 -> v2 document migration preview (preserves unknown fields, reports losses before apply)
python3 tools/app_dna_cli.py migrate-preview note-v1.json

# 5. Reproducible Ed25519-signed RUSTPKG2 archive build & cryptographic verification
python3 tools/app_dna_cli.py build-rpkg-v2 \
  --dna notes-v2.dna \
  --seed-hex <64-hex-ed25519-seed> \
  --source-id store.rusticos.local/stable \
  --file /apps/notes.elf=build/notes.elf:exec \
  --file /var/cache/notes/index.bin=build/index.bin:cache \
  --out dist/notes-2.0.0.rpkg

python3 tools/app_dna_cli.py inspect-rpkg dist/notes-2.0.0.rpkg --pubkey-hex <64-hex-ed25519-pubkey>
```

### Multi-Channel & Packaging Guarantees

- **Channel parity:** Installing or inspecting the same signed app from `store`, `private_repo`, `community`, or `offline_archive` applies the exact same DNA validator, requested-permission metadata, file inventory, and `PackageOwned`/`Cache` cleanup classification.
- **Strict user-data isolation:** `RUSTPKG2` file tables only permit `PackageOwned` (`1`) and `Cache` (`2`) entries; paths under `/home/...` or `/var/data/...` are rejected at build and verification time so package upgrades or removals never overwrite or delete user files.
- **Metadata never grants authority:** `perm=...` declarations inside `ApplicationDna` are declarative metadata for review, diffing, and help generation only — runtime authority still comes solely from live `ADR-0002` grants.

---

## 4. Measured `PersonalApi` Facade Overhead vs Direct SDK Calls

Measured using `cargo test -p rustic-sdk --test personal_api --release --locked -- --nocapture async_jobs_progress_deadline_payload_ceiling_c_abi_and_facade_overhead` on the Linux development host against the in-memory `MockPersonalBroker` (`rustic_rbus::AuthorityTable` + `SchemaRegistry` + `AuditLog`, `1,000` sequential `vfs.read` calls):

| Metric | `PersonalApi::invoke_scoped` | Direct `CallRequest` (`call_action`) | Delta |
| --- | ---: | ---: | ---: |
| Mean latency (`1,000` calls, host `--release`) | `2,341 ns/call` (`~2.34 µs`) | `946 ns/call` (`~0.95 µs`) | `+1,395 ns/call` (`~1.40 µs`) |
| Serialized `CallRequest` wire bytes per call | `85 bytes` (`measure_facade_overhead`: `17,000 B / 200`) | `85 bytes` (`17,000 B / 200`) | `0 extra bytes/call` |
| Client-side safety checks per call | `5` (surface gate, version check, scope check, typed schema validation, 16 KiB bound) | `0` (raw broker validation only) | `+5` fail-closed checks |

> **Measurement honesty:** These figures are **host release-build in-memory fixture measurements**, not booted QEMU guest IPC latencies or bare-metal hardware numbers. On a live guest Ring-3 `RBusClient`, IPC + shared-VMO round-trip cost dominates, while wire payload overhead remains `0` extra bytes because `PersonalApi` lowers directly to compact binary `rustic_rbus::CallRequest` frames (never JSON inside guest IPC per `ADR-0006`).

---

## 5. Honest Limitations & Validation Scope

1. **Local interface only in v1:** `rustic-personal-api-v1` is strictly a local OS boundary. It exposes no TCP/HTTP listener, no remote authentication protocol, and no arbitrary shell execution primitive.
2. **Host fixtures vs booted QEMU vs physical hardware:**
   - **Verified in this deliverable:** Pure `#![no_std]` + `#![forbid(unsafe_code)]` Rust facade (`cargo test -p rustic-sdk --locked`, `cargo clippy -p rustic-sdk --target x86_64-unknown-none --locked -- -D warnings`), C11 header syntax & `_Static_assert` ABI sizes (`gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only`), pure-stdlib Python host adapter parity, RFC 8032 Ed25519 Test Vector 1, deterministic Application DNA generators, migration preview, and reproducible `RUSTPKG2` inspection (`tools/tests/test_personal_api_and_dna.py`).
   - **Not executed as a dedicated QEMU guest smoke in this unit:** End-to-end live `-smp 2` UEFI QEMU execution of a standalone `PersonalApi` guest binary over `rbus-broker` (existing `RBusClient` and `agent` QEMU suites test the underlying IPC/VMO `RBus` transport independently).
   - **Untested physical hardware:** Real bare-metal x86_64 execution, hardware IOMMU isolation, and offline production Ed25519 key ceremony workflows are outside host CI coverage.
3. **Staged bindings:** `HostJsAdapter`, `HostWasmAdapter`, and dynamic `.so` C ABI exports are defined at the schema/header/attribution contract layer and remain staged for follow-on runtime integration.
