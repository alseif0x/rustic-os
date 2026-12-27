<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Master Roadmap (`v1.4` → `v2.0`, Milestones `M47`–`M64`)

Status: **Completed (`v1.4` → `v2.0`, Milestones `M47`–`M64`, 2026-12-25)** following the published `v1.3` baseline (`d5f8e20`, `M0`–`M46`). Superseded as the active milestone track by **`v3.0`** ([ROADMAP-V3.md](ROADMAP-V3.md)), **`v4.0`/`v5.0`** ([ROADMAP-V4.md](ROADMAP-V4.md)), and the **Agent System** ([ADR-0007](architecture/ADR-0007-agent-system.md), [AGENT-SYSTEM.md](AGENT-SYSTEM.md)). All five `v1.4`–`v2.0` releases passed full local, live `-smp 2` UEFI QEMU + VNC visual QA, 26/26 boot scenarios, 7/7 installer wizard, and CI gates.
Traceability: Extends [ARCHITECTURE-V2.md](ARCHITECTURE-V2.md), preserves [ADR-0002](architecture/ADR-0002-authority-and-delegation.md), [ADR-0004](architecture/ADR-0004-capability-microkernel-and-smp.md), [ADR-0005](architecture/ADR-0005-vfs-and-rusticfs-cow.md), [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md), and [ADR-0007](architecture/ADR-0007-agent-system.md), and keeps Stage 2 Servo gated by [SERVO-READINESS.md](SERVO-READINESS.md).

## 1. Honest Baseline Audit (`v1.3` @ `d5f8e20`)

RusticOS `v1.3` proves a complete vertical slice (**217,368 Rust LOC**, **60 workspace packages**, 3 core external crates: `limine`, `bitflags`, `sha2`; UEFI Live + Graphical Installer ISO/IMG + signed `.rpkg` samples):

- **Delivered strengths (`M0`–`M46`):** Multi-core SMP preemptive kernel with Ring-0 ASLR (`RDRAND`+`RDTSC`+SplitMix64), shared read-only `.text` demand paging, VMOs, futexes, PCIe MSI-X Ring-3 drivers (VirtIO, NVMe, AHCI, xHCI USB HID/Storage, e1000e, RTL8169, HDA/VirtIO-Snd, VirtIO-GPU, ACPI S5), crash-safe encrypted CoW `RusticFS` + `FAT32`, typed `RBus` + `ADR-0002` grants/revocation + per-app egress firewall, pure RFC 8446 TLS 1.3 + Dual-Stack IPv6 SLAAC/TCPv6, remote signed App Store, semantic UEFI GOP compositor, Editor v2 IDE, freestanding C11 (`c11-chip8.rpkg`), and WASI UI/Audio (`wasm-synth.rpkg`).
- **Real structural ceilings addressed by this redesign:**
  1. **Growing single-file monoliths:** `apps/rbus-broker/src/engine.rs` (`8,747` LOC), `apps/supervisor/src/services.rs` (`5,367` LOC), `apps/browser-tab/src/tab.rs` (`4,523` LOC), `crates/web/src/js.rs` (`3,684` LOC), `apps/settings/src/app.rs` (`3,360` LOC), `crates/ui/src/compositor.rs` (`3,302` LOC), `apps/compositor/src/service.rs` (`2,860` LOC), and `apps/files/src/app.rs` (`2,819` LOC).
  2. **Global kernel spinlock (`KERNEL_LOCK`):** Still serializes concurrent syscall/scheduler paths across CPUs and burns CPU cycles in idle spinloops rather than per-CPU `HLT` + wake-on-IPI.
  3. **Daily-driver desktop gaps:** Bitmap `8×16` UI text instead of system-wide proportional TrueType typography; Editor still uses a bottom single-line edit box instead of true in-canvas multi-line cursor/selection/undo; Desktop Terminal lacks a real PTY + full ANSI/VT100 emulator; Audio supports single tones (`audio.tone`) rather than a multi-stream PCM mixer.
  4. **Third-party software ceiling:** No unmodified upstream third-party C/Rust projects yet running as signed `.rpkg` packages (`wasm32-wasip1`, Lua 5.4, SQLite 3, QuickJS, classic graphical ports).
  5. **Modern web ceiling:** Stage 1 browser lacks HTTP/2 multiplexing, connection pooling, WebP, and a full ES2023 JavaScript engine.
  6. **AI-native OS integration gap:** `RBus`, CoW snapshots, `Agent Guard`, and `[AI]` Copilot exist as building blocks, but lack transactional CoW mission branches with side-by-side visual diffs, SSE streaming across providers, a live `RBus` Inspector, and deterministic offline workflows.

## 2. Governing Engineering Charter (`v1.4` → `v2.0`)

1. **Balanced execution order:** Pay down monolith and SMP/substrate debt first (`v1.4`), elevate desktop ergonomics (`v1.5`), unlock real third-party software (`v1.6`), upgrade networking & web (`v1.7`), and unify the definitive AI-native OS experience (`v2.0`).
2. **Pragmatic hybrid browser path:** Upgrade `RusticBrowser` with native `#![no_std]` HTTP/2 + **QuickJS (ES2023, no-JIT strict `W^X`)** in isolated Ring-3 tab processes while preserving Stage 2 Servo ([SERVO-READINESS.md](SERVO-READINESS.md)) as a clean optional future track.
3. **Two-tier dependency policy:**
   - **Kernel & core OS crates (`kernel/`, `crates/*`, core daemons):** Remain minimal-dependency `#![no_std]` Rust (no third-party bloat; narrow documented `unsafe` boundaries only in arch/MMIO/FFI).
   - **Ring-3 user applications (`.rpkg` ecosystem):** Real upstream third-party C/Rust projects (Lua 5.4, SQLite 3, QuickJS, Doom-class graphical showcase, standard `wasm32-wasip1` crates) are explicitly authorized as isolated Ring-3 signed `.rpkg` packages compiled against `rustic-libc` or WASI with zero kernel compromises.
4. **Hard modularity ceiling & fast CI discipline:**
   - Target `<1,500` LOC per Rust source file on every refactored or newly added module; never grow monolith files back.
   - Keep PR CI (`check` + `boot`) fast (`<10 min`) via Tier 1 host unit tests + Tier 2 live UEFI QEMU/VNC QA + Tier 3 release/stress certification.
   - Every visual UI milestone requires live VNC screenshot inspection before merge; host mocks never substitute for live guest execution.

## 3. Release Overview (`v1.4` → `v2.0`)

```mermaid
flowchart LR
    V13["v1.3 Baseline (M0-M46)"] --> V14["v1.4 Hygiene & Substrates (M47-M50)"]
    V14 --> V15["v1.5 Desktop v3 (M51-M53)"]
    V15 --> V16["v1.6 Real Ecosystem (M54-M57)"]
    V16 --> V17["v1.7 Modern Web & Net v2 (M58-M60)"]
    V17 --> V20["v2.0 AI-Native OS (M61-M64)"]
```

---

### Release `v1.4` — Architectural Hygiene & Pro Substrates (`M47`–`M50`) — **SHIPPED**

| Milestone | Scope & Deliverables | Objective Exit Criteria |
| --- | --- | --- |
| **M47** | **Modular Monolith Refactor & Doc Sync** | Split `apps/rbus-broker/src/engine.rs`, `apps/supervisor/src/services.rs`, `apps/browser-tab/src/tab.rs`, `crates/ui/src/compositor.rs`, `apps/settings/src/app.rs`, and `apps/files/src/app.rs` into cohesive submodules (`<1,500` LOC per file) with zero behavioral regression; add a modularity file-size check in `tools/xtask` or `tools/tests`. |
| **M48** | **Fine-Grained SMP Kernel Locking & Core Idle `HLT`** | Replace global `KERNEL_LOCK` with documented lock-ordered per-subsystem locks (`FrameAllocator`, `Scheduler`, `ProcessTable`, `IpcTable`, `VmoTable`, `HwTable`); implement per-CPU idle `HLT` + wake-on-`VECTOR_RESCHED` IPI; pass `-smp 2` concurrent stress tests with zero deadlocks and zero leaked frames. |
| **M49** | **Multi-Channel PCM Audio Mixer & `.wav` Playback** | Add Ring-3 4-channel 48 kHz 16-bit stereo PCM mixer over shared VMO rings feeding `virtio-snd-drv`/`hda-drv` with per-stream volume, master volume, and mute; pure `#![no_std]` RIFF `.wav` decoder + `audio play <file.wav>` CLI + GUI playback in `Files`/`Viewer`; expose streaming PCM in `rustic-libc` (`rustic_audio_pcm_write`) and WASI (`rustic_audio_v1::audio_pcm_write`). |
| **M50** | **Real Ring-3 PTY & ANSI VT100/256-Color Terminal** | Implement VMO-backed Ring-3 PTY master/slave streams + full ANSI/VT100 parser (CSI cursor movement, alternate screen buffer, SGR 16/256/truecolor, erase/scroll regions, live resize events) in `apps/desktop-term`; run `/bin/edit.elf` and colored interactive CLI tools natively inside Desktop Terminal, verified via live VNC screenshots. |

---

### Release `v1.5` — Daily-Driver Desktop v3 (`M51`–`M53`) — **SHIPPED**

| Milestone | Scope & Deliverables | Objective Exit Criteria |
| --- | --- | --- |
| **M51** | **System-Wide Proportional TrueType Typography & Glyph Atlas** | Upgrade `crates/ui` TrueType (`SFNT`/`glyf`) rasterizer with an LRU anti-aliased alpha-blended glyph atlas cache, proportional advance/kerning metrics, and bundled permissively licensed sans-serif + monospace fonts (Latin, Spanish, Greek, symbols + CJK fallback); render all desktop chrome, taskbar, menus, browser, and apps with crisp TrueType typography (visually verified across VNC screenshots). |
| **M52** | **Editor v3 — True In-Canvas Multi-Line IDE** | Replace the bottom single-line edit box in `apps/editor-gui` with direct in-canvas editing: blinking caret `(line, col)`, keyboard/mouse caret positioning, Shift/drag multi-line selection, `Ctrl+C`/`Ctrl+X`/`Ctrl+V` multi-line clipboard, bounded `Undo`/`Redo` (`Ctrl+Z`/`Ctrl+Y`), auto-indent, and bracket matching alongside existing syntax highlighting and multi-file tabs. |
| **M53** | **Window Manager v3 (Tiling, Virtual Desktops, Alt+Tab & Drag-and-Drop)** | Add screen-edge & keyboard snap tiling (`Super+Left/Right/Up`, half & quadrant layouts), 4 Virtual Desktops (`Ctrl+Alt+1..4` + taskbar workspace switcher), visual `Alt+Tab` live window switcher overlay, and cross-window drag-and-drop (dragging files from `Files` onto `Editor`, `Viewer`, or `Terminal`), verified live over VNC. |

---

### Release `v1.6` — Real Third-Party Ecosystem (`M54`–`M57`) — **SHIPPED**

| Milestone | Scope & Deliverables | Objective Exit Criteria |
| --- | --- | --- |
| **M54** | **Full `rustc --target wasm32-wasip1` Compatibility** | Complete WASI Preview 1 (`fd_readdir`, `path_rename`, `path_remove_directory`, full `args_get`/`environ_get`, `fd_advise`/`fd_allocate`) and WebAssembly 1.0 + bulk-memory/sign-extension ops in `crates/wasm`; compile a real Rust app verbatim using standard `cargo build --target wasm32-wasip1` and execute it unmodified on `/bin/wasm-run.elf` packaged as a signed `.rpkg`. |
| **M55** | **`rustic-libc` v3 & Upstream C Ports (`Lua 5.4` + `SQLite 3`)** | Extend `crates/rustic-libc` in Ring-3 (`setjmp`/`longjmp`, `strtod`/`strtol`/`qsort`/`bsearch`, `fprintf`/`sscanf`, essential `<math.h>`, `stat`/`unlink`/`rename`/`getcwd`, `getenv`/`time`/`gmtime`) with zero kernel changes; cross-compile upstream **Lua 5.4** and **SQLite 3** into Ed25519-signed `.rpkg` packages and verify live SQLite queries and Lua scripts on `RusticFS`. |
| **M56** | **Upstream QuickJS (ES2023) Port & Classic Graphics Showcase `.rpkg`** | Cross-compile upstream **QuickJS** (strict `W^X` interpreter mode, no JIT) against `rustic-libc` v3 and verify ES2023 scripts (`Promise`, `JSON`, `Map`/`Set`, `RegExp`) in isolated Ring-3; port a real freestanding C11 graphical showcase (Doom-class engine/emulator using `rustic_ui_present_surface` + `rustic_audio_pcm_write` + input) as a signed `.rpkg` installable and launchable from App Store. |
| **M57** | **External App SDK v2 & Self-Hosted Remote Package Catalog** | Ship standalone external developer templates and CLI (`rustic-pkg-sdk`) supporting both `wasm32-wasip1` Rust and `rustic-libc` v3 C11 builds, automated Ed25519 signing, `.app` manifest generation, remote repo index generation, and one-command QEMU verification outside the monorepo. |

---

### Release `v1.7` — Modern Web & Networking v2 (`M58`–`M60`) — **SHIPPED**

| Milestone | Scope & Deliverables | Objective Exit Criteria |
| --- | --- | --- |
| **M58** | **HTTP/2 (RFC 9113 + HPACK), Connection Pooling & DNS-over-HTTPS** | Implement pure `#![no_std]` TLS ALPN `h2` negotiation (`crates/crypto/src/tls13.rs`), HTTP/2 framing, HPACK header compression, stream multiplexing, and persistent TCP/TLS connection pooling (`crates/net`, `apps/net-srv`); add TTL-bounded DNS cache + optional DNS-over-HTTPS (DoH) governed by `EgressPolicy` and per-app firewall profiles. |
| **M59** | **`RusticBrowser v8` Powered by Ring-3 QuickJS (ES2023) + WebP/SVG** | Bridge isolated Ring-3 QuickJS into `apps/browser-tab` (`querySelector`/`querySelectorAll`, `createElement`, `classList`, `dataset`, `addEventListener`, scoped `fetch`, origin-scoped `localStorage`, microtasks/`setTimeout`) while preserving `W^X`, zero direct VFS, and per-tab OOM quotas; add pure `#![no_std]` WebP + expanded inline SVG + TrueType web typography, verified live over TLS 1.3 HTTP/2 + IPv6. |
| **M60** | **Bare-Metal Connectivity v2 (USB Ethernet & ACPI Battery/Power)** | Add Ring-3 USB Ethernet (`CDC-ECM` / `RNDIS`) class support atop `apps/xhci-drv` for plug-and-play USB-C networking on physical laptops; add ACPI AC/battery & thermal telemetry in kernel/supervisor, Taskbar power indicator, and `HwDiag`. |

---

### Release `v2.0` — Definitive AI-Native OS (`M61`–`M64`) — **SHIPPED**

| Milestone | Scope & Deliverables | Objective Exit Criteria |
| --- | --- | --- |
| **M61** | **CoW Mission Sandboxes & Transactional Agent Branches** | Add first-class `RBus` Mission Sessions binding every delegated AI mission to a named `RusticFS` CoW snapshot/branch (`mission/<id>`), scoped `ADR-0002` grants, per-app egress policy, and action/step budgets; build a side-by-side **Visual Diff + 1-Click Merge/Rollback** review workflow in `Agent Guard`. |
| **M62** | **Streaming Multi-Provider Copilot & Full-OS Semantic Tool Loop** | Add chunked HTTP/1.1 & HTTP/2 SSE streaming to `apps/net-srv` and `apps/assistant` (`[AI]`) supporting OpenAI, Anthropic, Gemini, and local Ollama endpoints; wire multi-step semantic tool execution across `Files`, `Editor IDE`, `Terminal`, `Browser` DOM, `SysMon`, and `App Store` strictly through `ADR-0002` confirmations and CoW mission snapshots. |
| **M63** | **Live `RBus` Inspector & Deterministic Offline Workflow Engine** | Build `/bin/rbus-inspector.elf`: real-time GUI inspecting all active `RBus` subjects, granted scopes/TTLs, firewall stats, live event stream, and interactive semantic trees with 1-click instant subject revocation; add declarative **Rustic Workflows** runnable completely offline without AI (and callable as verified tools by agents). |
| **M64** | **`v2.0` Production Hardening, Multi-User Profiles & Release Kit** | Persistent encrypted per-user profiles & credential vault, Tier-3 stress/fault-injection certification, updated bare-metal & architecture guides, and official **`RusticOS v2.0`** GitHub Release (`.iso`, `.img`, `SHA256SUMS`, `release-manifest.json`, and signed `.rpkg` suite: Lua, SQLite, QuickJS, Doom-class showcase, CHIP-8, WASM Synth Studio). |

## 4. Verification Gate Policy

Every milestone PR (`M47`–`M64`) must pass:
1. `cargo fmt --all -- --check` and `cargo xtask check` (all host + `x86_64-unknown-none` targets, Clippy `-D warnings`, all unit tests).
2. `bash tools/check-failure.sh` and `python3 -m unittest discover -s tools/tests`.
3. Milestone-specific live QEMU/VNC Frontend (visually inspected PNG captures) + Backend/Forensic E2E QA (`fsck`, persistence, zero leaked frames).
4. `python3 tools/boot.py test --timeout 30` and `python3 tools/boot.py vm-install --wizard`.
5. Green 2/2 GitHub Actions CI (`check` + `boot`) before squash-merging into `main`.
