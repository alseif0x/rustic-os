<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0006: `RBus`, MCP Interoperability, Semantic-First Compositor, and Two-Stage Browser

Status and date: **Adopted design decision (2026-12-22)** for Architecture v2 (**M3–M5** targets; not yet implemented in M0). Supersedes [ADR-0003](ADR-0003-service-contracts.md); builds directly on active [ADR-0002](ADR-0002-authority-and-delegation.md).
Issue / requirements: [Architecture v2](../ARCHITECTURE-V2.md) Pillars 4 & 6, M3–M5; continuity for `R03`–`R09` and web cases `W1–W5` in [requirements-v0.1.md](../requirements-v0.1.md).

## Context and decision

[ADR-0003](ADR-0003-service-contracts.md) specified an eight-operation JSON Schema 2020-12 catalog (`contracts/`) alongside a host Python validator and storage-specific native wire profiles. In practice, that approach created thousands of lines of host schema ceremony and file-service-only RPC mechanics while delivering zero shared bus across OS services, zero MCP bridge, zero GUI semantics, and an unrealistic expectation of porting a full desktop browser engine directly onto a single-CPU `no_std` kernel.

Meanwhile, the core authority principles of [ADR-0002](ADR-0002-authority-and-delegation.md) remain sound and central to RusticOS: kernel-authenticated subjects, no `Low`/`Medium`/`Total` tiers, separation of authority/autonomy/confirmation, scoped revocable grants, and manual-first recovery.

**Decision:** Replace `ADR-0003` with a three-part product interaction architecture spanning **M3–M5**:

1. **`RBus` — Unified Typed Capability / Action / State / Audit Bus (M3):**
   - Every first-party service (`vfs`, `proc`, `pkg`, `net`, `compositor`, `browser`, user apps) exposes typed schemas, capabilities, actions, live state queries, and event streams through one compact binary protocol (`list`, `describe`, `call`, `state`, `events`) over VMO-backed shared-memory IPC.
   - Authority enforcement follows [ADR-0002](ADR-0002-authority-and-delegation.md) directly at each service boundary: kernel-authenticated subject identity, explicit resource/action grants with bounded TTL, **O(1) revocation** via grant-generation checks, and an append-only structured audit stream. Discovery (`list`/`describe`) grants zero authority.
   - Optimistic concurrency (`expected_version`) and optional `RusticFS` O(1) workspace snapshots ([ADR-0005](ADR-0005-vfs-and-rusticfs-cow.md)) replace the retired storage admission/scheduling/retention machinery.
   - **Shared by every operator:** Native CLI tools, GUI controls, the optional guest-native agent (M4), and the external **MCP adapter over `virtio-vsock` and TLS** (M3) all translate to the exact same `RBus` calls under identical grants. MCP is strictly an adapter at the edge, never the internal OS protocol or security boundary.

2. **Semantic-First Ring-3 GUI Compositor (M5):**
   - A Ring-3 compositor driving `virtio-gpu` and UEFI GOP with input (`virtio-input`, PS/2, xHCI) and full Unicode shaping/rendering via `cosmic-text`.
   - Every native window and widget publishes a live semantic tree (roles, labels, focus, state, typed actions) directly on `RBus`. Humans and agents interact through identical structured operations without relying on OCR or fragile screen scraping.
   - Bounded, capability-scoped visual capture (specific window or authorized region) remains available as a complementary interface when visual verification or non-semantic content (such as rendered web pages) requires it.

3. **Two-Stage Isolated Native Browser (M5+):**
   - **Stage 1 (M5):** Build a real, process-per-tab isolated native Rust browser inside RusticOS combining an HTML5 parser, CSS layout engine, sandboxed JavaScript runtime, `cosmic-text` Unicode rendering, and Ring-3 TLS 1.3 (`rustls`). Each tab runs in a minimal-privilege process with no ambient filesystem or unrestricted network handles, exposing DOM/navigation/form actions on `RBus` and satisfying web contract cases **W1–W5** (`HTML/CSS`, `Unicode`, `JS`, `Forms`, `HTTPS` in [requirements-v0.1.md](../requirements-v0.1.md)).
   - **Stage 2 (post-Stage 1):** Adopt **Servo** once the `x86_64-unknown-rustic` `std` target, multi-threading, C/POSIX shims, and GPU/compositor substrates mature enough to host Servo without distorting kernel boundaries.

## Alternatives and costs

| Area | Alternative / Reference | Cost / gap | Choice |
| --- | --- | --- | --- |
| Service bus | Keep `ADR-0003` JSON Schema `contracts/` + per-service ad-hoc binary RPC | Duplicates schema definitions, leaves services siloed, forces JSON/host tooling onto native RPC design | **Replace** with single typed binary `RBus` + edge MCP adapter |
| Service bus | Adopt Linux D-Bus / Fuchsia FIDL / macOS XPC directly | External daemons or OS-specific runtimes are unavailable on RusticOS; D-Bus lacks native capability handles | Adapt typed introspection/signals ([D-Bus](https://dbus.freedesktop.org/doc/dbus-specification.html)) and handle-carrying typed channels ([FIDL](https://fuchsia.dev/fuchsia-src/concepts/fidl/overview)) in an original compact Rust binary protocol |
| MCP transport | COM2 serial-only JSON-RPC | Slow (~115 kbps), fragile framing, contends with serial diagnostics | Use **`virtio-vsock`** (fast, framed host↔guest stream) and **TLS** over Ring-3 networking |
| GUI automation | Pixel-first compositor + accessibility bolted on later (Windows UIA / macOS AX / Linux AT-SPI) | Retrofitting accessibility trees creates drift between visual UI and programmatic control | Make the **`RBus` semantic tree** a first-class widget primitive from day one, with scoped visual capture as complement |
| Web browser | Port Servo or Chromium directly in M3/M4 | Pre-redesign `Servo v0.5.0` preflight (`archive/pre-redesign-v7`) showed a 134 MB PIE requiring `ld-linux`, `libstdc++`, GLib, fontconfig, and GStreamer; blocks OS progress for years | **Two-stage:** Stage 1 native process-per-tab Rust browser passing W1–W5 in M5; Stage 2 Servo once `std`/threads/GPU mature |
| Web browser | Permanent host-bridged browser only | Violates local execution/isolation goal (`R08`) and leaks browser trust boundary to host | Reject as final architecture; deliver local Stage 1 browser in M5 |

## Responsibilities and boundaries

- **Kernel (`kernel/`):** Zero awareness of `RBus` schemas, MCP, GUI widgets, HTML, CSS, or JavaScript. Enforces only process/thread isolation, VMO shared memory, handle transfer, and authenticated sender identity.
- **Supervisor & `RBus` broker (M3):** Issue/revoke scoped capability grants with TTL, route service discovery, enforce per-client quotas, and persist/stream the append-only audit log.
- **MCP adapter (M3):** Runs as an unprivileged Ring-3 bridge translating MCP tool calls over `virtio-vsock`/TLS into `RBus` requests bound to the caller's explicit grant token. It holds no ambient bypass authority.
- **Compositor & browser tabs (M5):** Compositor owns framebuffer/GPU surfaces and input dispatch; browser tabs run isolated per-origin/per-tab with zero direct disk or raw socket handles, receiving network/storage access solely via scoped Ring-3 service handles.

## Validation and evidence

- **M3 (`RBus` + MCP):** Tier 1 schema/grant/revocation unit tests; Tier 2 QEMU smoke run connecting a real external MCP client over `virtio-vsock` alongside a concurrent manual shell user — proving scoped workspace denial, optimistic version conflict, instant `O(1)` revocation, `RusticFS` snapshot rollback, and complete audit trail.
- **M5 (Compositor + Stage 1 Browser):** Tier 2 QEMU graphical boot verifying `RBus` semantic window/widget actions, bounded authorized visual capture, and local web fixture tests **W1–W5** (`HTML/CSS`, `Unicode`, `JS`, `Forms`, `HTTPS` with valid/invalid CA verification) running in isolated tab processes.

## Risks and review conditions

- **Stage 1 browser scope creep:** Stage 1 targets the W1–W5 contract and clean modern-subset web apps, not full Chrome/Firefox web compatibility. Track CSS/JS gaps explicitly rather than delaying M5 indefinitely; transition to Stage 2 (Servo) when `x86_64-unknown-rustic` `std`, threads, and GPU drivers satisfy Servo's dependency checklist.
- **`RBus` wire stability:** Keep `RBus` framing explicitly versioned and compact; avoid embedding dynamic text-heavy JSON inside internal guest IPC rings (convert to JSON only at the MCP edge).
- **Review trigger:** Reopen if `RBus` latency or schema maintenance costs impede adding new first-party services in M4/M5, or when Stage 2 Servo feasibility prerequisites are met.
