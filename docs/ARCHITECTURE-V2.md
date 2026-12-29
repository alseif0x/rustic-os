<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Architecture v2

Status: **RusticOS `v2.0` complete (`M0`–`M64`, 2026-12-25).** All six Architecture v2 pillars plus the full **`v1.4` → `v2.0`** roadmap ([ROADMAP-V2.md](ROADMAP-V2.md)) are implemented and verified live in `-smp 2` UEFI QEMU + VNC; Stage 2 Servo integration remains cleanly gated by [SERVO-READINESS.md](SERVO-READINESS.md).

## Why Architecture v2

RusticOS exists to build an independent Rust operating system where people and AI agents operate the same first-party capabilities through structured, authority-checked interfaces, with full manual usability and recovery without AI.

The pre-redesign codebase (`v7-single-format`, preserved permanently at Git tag `archive/pre-redesign-v7`, commit `b92e91e`; Draft PR #121 closed) proved real low-level foundations: UEFI/Limine v3 boot, HHDM 4-level W^X paging, Ring-3 ELF64 process isolation, kernel-authenticated opaque handles with rights attenuation, and the shared authority principles in [ADR-0002](architecture/ADR-0002-authority-and-delegation.md).

However, building product storage workflows directly atop single-CPU static-array ceilings (`16` processes, `24` IPC channels, `64 B` IPC payloads, `256 KiB` user heaps, `512 KiB` max files, zero kernel `alloc`, zero user `std`, zero threads) caused severe architectural inversion: **42.7k Rust LOC** and **~30k Python LOC** accumulated in bespoke storage-admission, scheduling, prevention-cause, and wire-profile bureaucracy while delivering zero SMP, zero VFS, zero networking, zero GUI, and zero live agent/MCP execution, with PR CI taking ~75 minutes.

Architecture v2 resets RusticOS onto a clean, modular, dependency-ordered foundation: real multi-core capability kernel primitives first, real CoW filesystem and `std` userspace next, then the unified `RBus` agent/human service layer, isolated networking and signed atomic packages, and finally a semantic-first graphical desktop and isolated native browser.

## System Architecture: Six Pillars

```mermaid
flowchart BT
    HW["Hardware & VM Targets (QEMU VirtIO 1.0 + Bare-Metal PCIe/NVMe/xHCI/NIC/GOP)"]
    P1["Pillar 1: Multi-Core Capability Microkernel / Hybrid (SMP, alloc, VMOs, SYSCALL, Threads, PCIe/MSI-X)"]
    DRV["Ring-3 Isolated Drivers (virtio-blk, virtio-net, virtio-vsock, virtio-gpu, NVMe, AHCI, xHCI, NIC, GOP)"]
    P2["Pillar 2: Ring-3 VFS + RusticFS CoW + FAT32 + tmpfs"]
    P3["Pillar 3: Userspace Runtime (Disk ELF64 + x86_64-unknown-rustic std + C/POSIX Shim)"]
    P5["Pillar 5: Ring-3 Networking (smoltcp, DNS, rustls TLS 1.3, Entropy, Egress) + Signed Atomic Packages"]
    P4["Pillar 4: RBus Unified Typed Capability/Action/State/Audit Bus (ADR-0002 Authority + CoW Snapshots)"]
    P6["Pillar 6: Semantic-First GUI Compositor (virtio-gpu/GOP, cosmic-text) + Two-Stage Isolated Browser"]
    CLIENTS["Humans (Shell/GUI) · Optional Native Guest Agent · External MCP over virtio-vsock/TLS"]

    HW --> P1
    P1 --> DRV
    DRV --> P2
    DRV --> P5
    P1 --> P3
    P2 --> P3
    P3 --> P4
    P2 --> P4
    P5 --> P4
    P4 --> P6
    P5 --> P6
    P4 --> CLIENTS
    P6 --> CLIENTS
```

Arrows indicate provided substrate support. The kernel never depends on the user SDK, filesystems, networking stacks, GUI toolkits, MCP, or AI models.

### Pillar 1 — Multi-Core Capability Microkernel / Hybrid in Rust
*Decision record: [ADR-0004](architecture/ADR-0004-capability-microkernel-and-smp.md) (supersedes single-CPU/monolithic limits of [ADR-0001](architecture/ADR-0001-kernel-and-boot.md)).*

- **Multi-core & modern interrupts:** ACPI `MADT`/`MCFG` parsing, per-CPU state, `LAPIC` + `IOAPIC` + calibrated `TSC`/LAPIC timers, SMP bring-up, and synchronized TLB shootdowns.
- **Dynamic, quota-bounded kernel state:** Kernel heap (`alloc`) layered over the physical frame allocator replaces fixed static tables (`16` processes / `24` channels / `64` handles) with explicit per-principal quotas.
- **Fast ABI & real execution context:** `SYSCALL/SYSRET` syscall entry, `FXSAVE/XSAVE` per-thread FP/SIMD state (unlocking standard Rust cryptography, graphics, and runtimes), and multi-threaded processes (multiple thread control blocks per address space).
- **VMOs & zero-copy IPC:** First-class Virtual Memory Objects (`VMO`) enabling shared-memory IPC rings, zero-copy bulk transfers, and explicit kernel-mediated capability/handle transfer.
- **Ring-3 driver isolation:** PCIe `ECAM` enumeration, `MSI-X` routing, and capability-scoped user-mode MMIO/IRQ/DMA grants supporting Ring-3 isolated drivers for both **VirtIO 1.0 modern transport** (`blk`, `net`, `vsock`, `gpu`, `input`, `rng`) and **bare-metal reference hardware** (NVMe, AHCI, xHCI, physical NICs, UEFI GOP).

### Pillar 2 — Modular Ring-3 VFS + `RusticFS` (CoW) + `FAT32` / `tmpfs`
*Decision record: [ADR-0005](architecture/ADR-0005-vfs-and-rusticfs-cow.md).*

- **Uniform Ring-3 VFS:** Standard file/directory namespace operations (`open`, `read`, `write`, `seek`, `stat`, `readdir`, `mkdir`, `unlink`, `rename`, `fsync`) plus explicit snapshot/rollback control for CoW-capable mounts.
- **`RusticFS` (primary persistent filesystem):** Crash-safe Copy-on-Write filesystem built on 4 KiB blocks, extent/B-tree indexing, end-to-end CRC32C/BLAKE3 data and metadata checksums, atomic dual-root commits, multi-GiB files and volumes, and **O(1) workspace snapshots** for safe transactional agent work and instant human rollback.
- **`FAT32` and `tmpfs`:** Native `FAT32` for UEFI boot volumes and host disk interchange; `tmpfs` for fast ephemeral runtime state.
- **Zero RPC ceremony in disk sectors:** No staged RPC admission records, volatile scheduling queues, retry-epoch tables, or wire-profile negotiations are stored in filesystem blocks.

### Pillar 3 — Real Userspace Runtime
- **Disk-loaded ELF64 binaries:** Applications and services load as independent ELF64 executables from VFS mounts rather than being embedded in the kernel binary with `include_bytes!` or capped by a 512 KiB staging buffer. Only minimal bootstrap components ship in the boot module/initramfs.
- **`x86_64-unknown-rustic` full `alloc`/`std` target:** First-class Rust standard library target layered cleanly over RusticOS VMOs, threads, VFS, and networking so applications and services use standard `alloc`/`std` idioms instead of hand-rolled `no_std` static arrays.
- **Focused C/POSIX shim:** A narrow userspace compatibility layer where needed for third-party libraries and web-engine components, without compromising native RusticOS capability boundaries in the kernel.

### Pillar 4 — `RBus` Unified Typed Capability / Action / State / Audit Bus
*Decision records: [ADR-0002](architecture/ADR-0002-authority-and-delegation.md) (active) and [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md) (supersedes [ADR-0003](architecture/ADR-0003-service-contracts.md)).*

- **One typed binary bus:** Services publish capabilities, schemas, live state, actions, and events (`list`, `describe`, `call`, `state`, `events`) over VMO-backed shared-memory IPC, paired with an append-only structured audit log.
- **Shared across every client:** Native CLI tools, GUI widgets, the optional guest agent, and the external MCP adapter (over `virtio-vsock` and TLS) call the exact same `RBus` endpoints under identical authority enforcement.
- **Preserved `ADR-0002` authority invariants:**
  - Kernel-authenticated subject identity (never trusted from caller arguments or model text).
  - No mandatory `Low`/`Medium`/`Total` permission tiers.
  - Strict separation of **authority** (what is permitted), **autonomy** (manual vs delegated execution), and **confirmation** (human approval policy).
  - Explicit resource/action grants with bounded TTL and **O(1) revocation**; capability discovery never grants authority.
  - Full manual-first usability and recovery without AI or a running model.
- **CoW transactional safety:** Agent workspace sessions can bind to `RusticFS` O(1) snapshots, letting humans inspect diffs, commit, or roll back instantaneously alongside live grant revocation.

### Pillar 5 — Isolated Ring-3 Networking & Signed Atomic Packages
- **Isolated network stack:** Ring-3 `virtio-net` and physical NIC drivers feed an isolated `smoltcp` TCP/IP daemon, DNS resolver, TLS 1.3 via `rustls`, and real cryptographic entropy (`virtio-rng` / hardware RNG; never derived from system clocks).
- **Capability-scoped egress:** Network access is granted per destination, protocol, and port; reading local files never implies permission to transmit them, and brokered model/external calls mediate selected payloads without exposing credentials to untrusted callers.
- **Signed atomic packages:** Applications and system services are packaged with cryptographic signatures and activated atomically atop `RusticFS` O(1) CoW snapshots, providing verified installation and deterministic rollback without AI.

### Pillar 6 — Semantic-First Ring-3 GUI Compositor & Two-Stage Isolated Native Browser
*Decision record: [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md).*

- **Semantic-first compositor:** Ring-3 compositor targeting `virtio-gpu` and UEFI GOP with full Unicode shaping and layout via `cosmic-text`. Every window and widget exposes a live semantic tree and typed actions directly on `RBus`, eliminating mandatory OCR or fragile pixel clicking for first-party apps while still supporting bounded, capability-checked visual region capture.
- **Two-stage real isolated native browser:**
  - **Stage 1 (M5):** Process-per-tab native Rust browser combining an HTML5 parser, CSS layout, sandboxed JavaScript execution, and Ring-3 TLS 1.3 to pass web contract cases **W1–W5** (`docs/requirements-v0.1.md`) cleanly on RusticOS without requiring a full Linux/C++ compatibility layer first.
  - **Stage 2 (post-Stage 1):** Servo integration once `x86_64-unknown-rustic` `std`, multi-threading, and GPU/compositor substrates satisfy Servo's runtime requirements.

## Milestone Roadmap (M0–M18)

| Milestone | Scope | Primary Exit Criteria | Status |
| --- | --- | --- | --- |
| **M0** | **Clean Reset & Constitution v2** | Archive `v7-single-format` (`archive/pre-redesign-v7`); delete legacy storage/V7/JEV bloat; shrink workspace to 7 core packages; lean v2 `supervisor` + serial `shell` (`BootMode::Shell`); publish `ARCHITECTURE-V2.md` and `ADR-0004`–`ADR-0006`; fast `<5 min` PR CI (`check` + `boot`) green. | **Complete** |
| **M1** | **Multi-Core Capability Kernel, Threads, Zero-Copy IPC & Ring-3 `virtio-blk`** | Kernel `alloc` + dynamic quota-bounded tables; `SYSCALL/SYSRET`; `FXSAVE/XSAVE`; ACPI `MADT`/`MCFG` + `LAPIC`/`IOAPIC`/`TSC` + SMP boot (`>=2` vCPUs); user threads; VMOs + zero-copy IPC rings + handle transfer; PCIe ECAM + MSI-X + Ring-3 isolated VirtIO 1.0 `virtio-blk` passing persistence/fault checks. | **Complete** |
| **M2** | **VFS + `RusticFS` CoW + `FAT32` + `std` Runtime + Disk ELF + Real Shell/Editor** | Ring-3 VFS mounting `RusticFS` (4 KiB blocks, extents/B-tree, checksums, multi-GiB files, O(1) snapshots/rollback, crash-safe dual-root commits), `FAT32`, and `tmpfs`; `x86_64-unknown-rustic` `alloc`/`std` toolchain target; disk-loaded ELF64 execution; real shell (pipes, jobs, history) and terminal text editor. | **Complete** |
| **M3** | **`RBus` + Authority/Snapshots + MCP over `virtio-vsock` + First Dual Human/Agent OS** | Typed binary `RBus` over shared-memory IPC (`list`/`describe`/`call`/`state`/`events`/audit); `ADR-0002` scoped grants + TTL + O(1) revocation bound to `RusticFS` O(1) workspace snapshots; external MCP adapter over `virtio-vsock`/TLS; verified dual human + external AI agent workspace mission with denial, conflict safety, live revocation, and manual recovery. | **Complete** |
| **M4** | **Networking/TLS + Guest Agent + Signed Atomic Packages + Bare-Metal Reference Drivers** | Ring-3 `virtio-net` + pure IPv4/UDP/DNS/TCP/HTTP + pure RFC 8446 TLS 1.3 (`crates/crypto`, `crates/net`) + `virtio-rng` entropy + default-deny `EgressPolicy`; optional disk-resident guest-native agent (`/bin/guest-agent.elf`) over `RBus`/HTTPS; Ed25519-signed atomic packages (`crates/pkg`) with CoW snapshot rollback; bare-metal Ring-3 PCIe NVMe 1.4 (`nvme-drv`) & UEFI GOP hardware capabilities. | **Complete** |
| **M5** | **Interactive Semantic Desktop Compositor + Isolated Native Browser** | Ring-3 UEFI GOP compositor (`apps/compositor` + `crates/ui`) + Ring-3 VirtIO 1.0 input driver (`apps/virtio-input-drv` for `virtio-keyboard`/`virtio-tablet`) + cursor, window drag/`[X]` close, taskbar, and graphical terminal (`/bin/desktop-term.elf`, launchable interactively via `python3 tools/boot.py gui`); original multi-script Unicode bitmap rasterizer (ASCII, Spanish/Latin-1, Greek, CJK); semantic UI tree/actions exposed on `RBus` (`ui.*`) + bounded authorized capture; Stage 1 process-per-tab isolated native Rust browser (`crates/web` + `/bin/browser-tab.elf`) passing **W1–W5** (`HTML/CSS`, `Unicode`, `JS`, `Forms`, `HTTPS`) live in `-smp 2` UEFI QEMU (`mode=desktop`); documented Stage 2 Servo readiness gate ([SERVO-READINESS.md](SERVO-READINESS.md)). | **Complete** |
| **M6** | **Daily-Driver Desktop UX (Resize, Taskbar Launcher, Browser Toolbar, Graphical Files & CoW Snapshots)** | Hardware mouse window resizing (bottom-right `14×14` resize grip, `ui.resize`, live `"resize"` re-layout across Terminal/Files/Browser); real clickable taskbar launcher (`[Terminal]`, `[Browser]`, `[Files]`, `[Notes]` -> `ui.poll_launch` -> `supervisor` spawning isolated Ring-3 apps with least-privilege `ADR-0002` grants and automatic reaping); native browser navigation toolbar (`[<]` Back, `[R]` Reload, editable URL bar, `[Go]`, bounded history); standalone disk-resident graphical File Manager + CoW Snapshot app (`apps/files`, `/bin/files.elf`) with split-pane browse/preview and 1-click `+ Snap` / `Rollback` verified live in `-smp 2` UEFI QEMU (`mode=desktop` `m6=1`) and `python3 tools/boot.py gui`. | **Complete** |
| **M7** | **Real Kernel (True SMP Multi-Core Scheduler, PCIe MSI-X Ring-3 IRQs, CMOS/RTC, TSC & Futexes)** | True multi-core Ring-3 preemptive scheduler across BSP + APs (per-CPU `CpuLocal::active_exchange`, per-CPU LAPIC timer `252`, `VECTOR_RESCHED = 251`, deadlock-free `KERNEL_LOCK` + address-space quiescing, verified `max_concurrent_user >= 2` in `-smp 2` QEMU); PCIe MSI-X Ring-3 IRQ capabilities (`IRQ_BIND`/`IRQ_ACK`, IDT `64..=95`, `WAIT_SET` integration) wired into NVMe, VirtIO-blk, VirtIO-net, and VirtIO-input drivers; hardware CMOS/RTC UTC wall-clock (`WALL_NS`), calibrated sub-ms TSC monotonic clock (`MONOTONIC_NS`), kernel `FUTEX_WAIT`/`FUTEX_WAKE`, and futex-backed `rustic_sdk::sync::{Mutex, Condvar}`. | **Complete** |
| **M8** | **Real Execution Ecosystem (`PIE/PT_TLS`, `std` Runtime, Multi-Driver Storage & Persistent Disk)** | `ET_DYN` PIE relocation + `PT_TLS` thread-local initialization + shared read-only `.text` VMOs (Gates G1–G2 foundation); `crates/rustic-std` `x86_64-unknown-rustic` `std`-compatible PAL runtime layer; `supervisor` NVMe / VirtIO-blk auto-probe + live `FAT32` mount (`/mnt/fat`) in `vfs-srv`; persistent `--disk` (and `--fat-disk`) mode in `python3 tools/boot.py gui`. | **Complete** |
| **M9** | **Real Internet Connectivity & Live Human-in-the-Loop Agent Approvals** | Pure `#![no_std]` ECDSA P-256 + RSA-PKCS1/PSS X.509 certificate verification in `crates/crypto` + multi-CA PEM/DER bundle; RFC 2131 DHCPv4 client in `crates/net` / `apps/net-srv` + hardware CMOS/RTC wall-clock TLS validation (`net info`, `net load-trust ... rtc`); live `ConfirmationPolicy::Required` human-in-the-loop approval queue (`approval.{list, approve, deny}`) in `apps/rbus-broker` and `apps/shell` (`approvals`/`approve`/`deny`) verified live in `-smp 2` UEFI QEMU (`mode=net` and `mode=rbus`). | **Complete** |
| **M10** | **Real-World Web, Rich Desktop UX & Graphical Agent Guard** | Pure `#![no_std]` RFC 1951/1950/1952 `DEFLATE`/`zlib`/`gzip` HTTP decompression + origin-scoped RFC 6265 `CookieJar` + relative redirect resolution (`crates/net`, `apps/net-srv`); pure `#![no_std]` PNG + Baseline JPEG (`SOF0`) image decoders (`crates/web`); mouse-wheel/`PageUp`/`PageDown` scrolling (`crates/ui`, `apps/browser-tab`, `apps/desktop-term`); desktop clipboard (`Ctrl+C`/`Ctrl+V`, `ui.clipboard_set`/`ui.clipboard_get`, `ui clip`); 2× edge-smoothed anti-aliased typography (`draw_text_aa`); standalone graphical Agent Guard control app (`apps/approvals`, `/bin/approvals.elf`, taskbar `[Guard]` launcher); `--public-web` host Root CA bundle flag in `boot.py gui`. | **Complete** |
| **M11** | **Bare-Metal Hardware Drivers (`ACPI`, `xHCI`, `e1000e`, `AHCI`, `virtio-gpu`)** | Real ACPI `FADT`/`DSDT` `\_S5` shutdown & reset (`poweroff`/`reboot`); Ring-3 PCIe AHCI 1.3.1 SATA (`apps/ahci-drv`); Ring-3 Intel `e1000e` NIC (`apps/e1000e-drv`); Ring-3 USB xHCI 1.2 + USB HID Boot Keyboard/Mouse (`apps/xhci-drv`); Ring-3 modern VirtIO 1.0 `virtio-gpu` 2D scanout (`apps/virtio-gpu-drv`); `apps/supervisor` multi-driver auto-probe; verified live in `-smp 2` UEFI QEMU Q35 (`mode=hardware`). | **Complete** |
| **M12** | **Production Hardening (`NTP`, `IPv6`, Per-Process OOM Quotas & Volume Encryption)** | Pure `#![no_std]` RFC 4330 SNTPv4 client (`crates/net/src/ntp.rs`, `apps/net-srv`, `rbus-broker` `net.ntp`, `shell` `net ntp`); IPv6 core (`crates/net/src/ipv6.rs`: EtherType `0x86DD`, ICMPv6 Echo, NDP NS/NA, UDPv6, DNS `AAAA`, IPv6 `EgressPolicy`); strict per-process VMO (`MAX_VMO_PAGES_PER_OWNER = 2048`) + combined heap/VMO (`MAX_PROC_MEMORY_PAGES = 5120`) frame quotas & isolated OOM containment (`vmo_quota=1` live in `mode=ok`); ChaCha20-Poly1305 + HKDF-SHA256 authenticated `RusticFS` block-layer volume encryption (`EncryptedBlockDevice` + `rustic-mkfs --encrypt-key-hex`). | **Complete** |
| **M13** | **Stage 2 Servo Substrate Gates (`G1`–`G4`)** | Raised 128 MiB / `32_768`-page / `65_536`-relocation ELF64 loader (`kernel/src/process/elf.rs`) + real lazy `#PF` demand-paged read-only `PT_LOAD` over `SharedTextCache` (`demand_faults >= 2` live in `-smp 2` `mode=ok`); non-blocking `TcpStream`/`UdpSocket` + `WAIT_SET`-backed `mio`-style `Poll` in `crates/rustic-std` + `targets/pal-rustic-std.md` PAL mapping; narrow Ring-3 `#![no_std]` C/POSIX shim (`crates/rustic-libc`: `malloc`/`calloc`/`realloc`/`free`, `W^X` `mmap`/`mprotect`/`munmap`, futex `pthread_mutex`/`cond`, `clock_gettime`, fail-closed `getrandom`, scoped `FdTable`, verified live in Ring-3 `sdk-probe`); VMO-backed offscreen ARGB surface presentation (`UI_OP_PRESENT_SURFACE` / `ui.present_surface` / `ui surface-demo`) preserving `RBus` semantic trees and bounded capture live in `mode=desktop`. | **Complete** |
| **M14** | **End-to-End AI-Native Copilot & Visual Agent Guard** | Standalone Ring-3 graphical AI Copilot (`apps/assistant`, `/bin/assistant.elf`, taskbar `[AI]` launcher) speaking OpenAI-compatible JSON over TLS 1.3 `net.https_post` with automatic pre-action `RusticFS` CoW snapshots (`ai-pre-<n>`), semantic UI inspection, and `ADR-0002` `ConfirmationPolicy::Required` write gating; upgraded **Agent Guard** (`apps/approvals`) with live `snap.diff` preview and 1-click `snap.rollback`; `--llm-url` host bridge in `boot.py gui`; verified end-to-end in `-smp 2` UEFI QEMU `mode=desktop`. | **Complete** |
| **M15** | **Desktop v2 Daily-Driver, Audio, ES Keyboard, TrueType Fonts & Vault Unlock** | Spanish ISO-ES keyboard layout (`ñ`, tildes, dead keys, `AltGr`), maximize/minimize & `Alt+Tab`; pure `#![no_std]` TrueType (`SFNT`/`glyf`) vector rasterizer; Ring-3 `virtio-snd` PCIe audio driver + `audio` RBus service; System Monitor (`/bin/sysmon.elf`), Settings (`/bin/settings.elf`), and runtime encrypted `RusticFS` vault unlock. | **Complete** |
| **M16** | **Bootable Real-Hardware USB/ISO Image & Hardened Bare-Metal Drivers** | Standalone UEFI GPT live USB/ISO image builder (`tools/boot.py iso`); hardened `xhci-drv` with USB descriptor/hub routing and USB Mass Storage (BOT/SCSI); Ring-3 Realtek `RTL8168`/`RTL8169` NIC driver (`apps/rtl8169-drv`); on-screen Hardware Diagnostics app (`/bin/hwdiag.elf`). | **Complete** |
| **M17** | **Modern Web Stage 2 (Browser v2 + Real C/Stage-2 Cross-Compile Harness)** | CSS Flexbox, inline SVG, multi-tab bar + persistent bookmarks, upgraded JS (`JSON`, `Array`, `querySelector`, `createElement`, `fetch`) in `crates/web` + `apps/browser-tab`; drop-in `std::sys::pal::rustic` PAL + C header `include/rustic_libc.h` and live `clang` cross-compiled C-to-RusticOS PIE verification + double-buffered offscreen surface pipeline. | **Complete** |
| **M18** | **Atomic A/B Self-Updates, Signed Package Repo & External App SDK** | Ed25519-signed HTTPS package repository (`pkg repo-list`/`fetch`/`upgrade`/`rollback`), atomic A/B CoW system slot updates with automatic health rollback, and standalone external App SDK template + developer CLI verified outside the monorepo. | **Complete** |
| **M19–M46** | **`v1.0` → `v1.3` Platform Evolution** | Live Graphical Installer Wizard (`vm-install --wizard`), multi-user login & screen lock, Spotlight Launcher, Remote Ed25519 HTTPS App Store v2 (`[Launch]`), Dual-Stack IPv6 SLAAC/TCPv6 Browser v7, freestanding C11 POSIX `rustic-libc` v2 (`c11-chip8.rpkg`), pure `#![no_std]` PNG screenshots & `.tar.gz`, Taskbar Volume/Calendar popups, Real Ring-0 ASLR + SMP v2 + Per-App Firewall, Editor v2 IDE, and Extended WASI UI/Audio (`wasm-synth.rpkg`). See [WORK-STATE.md](WORK-STATE.md). | **Complete (`v1.3`)** |
| **M47–M64** | **Redesigned `v1.4` → `v2.0` Master Roadmap** | Modular monolith refactor + fine-grained SMP locking + PCM audio mixer + PTY/VT100 (`v1.4`), system-wide TrueType + Editor v3 in-canvas IDE + WM v3 (`v1.5`), real `wasm32-wasip1` + Lua/SQLite/QuickJS/Doom-class `.rpkg` ecosystem (`v1.6`), HTTP/2 + QuickJS Browser v8 + USB Ethernet (`v1.7`), and CoW Mission Sandboxes + Streaming Copilot + `RBus` Inspector (`v2.0`). See **[ROADMAP-V2.md](ROADMAP-V2.md)**. | **Approved** |

## Four Anti-Bloat Engineering Rules

Every Architecture v2 change is reviewed against four hard rules derived directly from the pre-redesign post-mortem:

1. **Right layer, zero ceremony leakage.** Filesystems store durable blocks, trees, checksums, and CoW snapshots — never RPC admission tickets, scheduling queues, prevention causes, or wire-profile negotiations. Kernel syscalls enforce memory, scheduling, handles, and hardware capabilities — never JSON, MCP, or product workflows. Authority, audit, and retries belong in `RBus` and owning services.
2. **Real substrates before product bureaucracy.** When an OS ceiling blocks a real feature (static arrays, missing `alloc`, `64 B` IPC, `512 KiB` files, no threads, no `std`), fix the substrate in dependency order (`M1 -> M2 -> M3 -> M4 -> M5`). Never write thousands of lines of workarounds or multi-profile protocols to live inside toy limits.
3. **Fast, tiered verification pyramid (`<5 min` PR CI).**
   - *Tier 1 (Host Rust tests, seconds):* Pure logic, codecs, allocators, VFS/`RusticFS` invariants, crash-cut and property sweeps against in-memory fakes.
   - *Tier 2 (QEMU smoke & integration suite, `<5 min` PR wall time):* Real UEFI boot, exceptions, memory protection, SMP/threads, Ring-3 drivers, persistence, `RBus`, and interactive shell/MCP smoke tests.
   - *Tier 3 (Nightly / release):* Long fault-injection sweeps, stress workloads, physical hardware validation, and reproducible performance benchmarks.
   Do not rebuild multi-hour CI suites or tens of thousands of lines of bespoke Python harnesses to test logic that belongs in Tier 1 Rust tests.
4. **Strict modularity, narrow `unsafe`, and honest evidence.** Enforce [AGENTS.md](../AGENTS.md) continuously: cohesive submodules, minimal visibility (`pub(super)`/`pub(crate)`), acyclic dependencies, `#![forbid(unsafe_code)]` on pure libraries, documented safety invariants on narrow `unsafe` boundaries, no speculative empty trees, and zero claims that unimplemented or host-mocked behavior runs inside RusticOS.

## Traceability to `archive/pre-redesign-v7` and v0.1 Requirements

- **Historical archive:** All pre-redesign code, V5/V7 storage formats, `contracts/` JSON schemas, JEV experiments, evidence logs, and prior design docs remain untouched at Git tag `archive/pre-redesign-v7` (commit `b92e91e`). Draft PR #121 was closed without merging `RUSTFS1`/V7 single-format complexity into the v2 baseline.
- **Active vs superseded ADRs:**
  - [ADR-0001](architecture/ADR-0001-kernel-and-boot.md): Single-CPU/monolithic kernel-driver scope superseded by [ADR-0004](architecture/ADR-0004-capability-microkernel-and-smp.md); UEFI/Limine boot, W^X paging, modular Rust rules, and diagnostic exit checks remain retained foundations.
  - [ADR-0002](architecture/ADR-0002-authority-and-delegation.md): **Active.** Core authority invariants carry directly into M3 `RBus`, M4/M5 services, `ADR-0007` agent missions, and `ADR-0008` Continuum.
  - [ADR-0003](architecture/ADR-0003-service-contracts.md): Superseded by [ADR-0005](architecture/ADR-0005-vfs-and-rusticfs-cow.md) (storage) and [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md) (`RBus`, semantic UI, browser).
  - [ADR-0004](architecture/ADR-0004-capability-microkernel-and-smp.md): **Active & Implemented.** Multi-core capability microkernel, VMOs, SMP, and Ring-3 isolated drivers.
  - [ADR-0005](architecture/ADR-0005-vfs-and-rusticfs-cow.md): **Active & Implemented.** Ring-3 VFS, `RusticFS` CoW filesystem, snapshots, and writable folder branches.
  - [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md): **Active & Implemented.** `RBus` typed service bus, MCP interoperability, semantic-first compositor, and isolated browser.
  - [ADR-0007](architecture/ADR-0007-agent-system.md): **Active & Implemented.** Persistent CoW mission branches, finite-TTL sessions, fail-closed `/etc/agents/policy`, exact-content SHA-256 approvals, hardware-only Trusted System Prompt, isolated `run.*` workers, and 20-tool canonical MCP catalog.
  - [ADR-0008](architecture/ADR-0008-continuum.md): **Active Design Decision (Wave 2, `#349`/`#350`).** RusticOS Continuum — persistent user-space intents, revision-bound causal journal (`context-srv` via `M112` dynamic `RBus`), 7 recovery classes with fail-closed `unknown -> human_review` default, isolated What-If reconstruction, and atomic scoped 3-way promotion with zero kernel or `RusticFS` on-disk format changes (preserves `ADR-0002`–`ADR-0007`).
  - [ADR-0009](architecture/ADR-0009-application-dna-and-packages-v2.md): **Active Design Decision & Tier-1/Broker Implementation (Wave 3, `M124`, `#337`/`#285`).** Authoritative Application DNA (`rustic-app-dna-v1`), backward-compatible `.rpkg` v2 (`RUSTPKG2`), shared cross-channel activation validation, dependency-refcount GC with `UserData` preservation, and live `service:pkg` v2 `RBus` handlers (preserves `ADR-0002`, `ADR-0005`, `ADR-0007`).
  - [ADR-0010](architecture/ADR-0010-full-volume-encryption-and-recovery.md): **Active Design Decision & Tier-1 Implementation (Wave 4, `M133` Part 1, `#288`).** Full-volume encryption data-boundary inventory (separating `/vault` & keyrings from FDE), `LUKS2`-style multi-keyslot `VolumeHeader` (`continuum-volume-crypto-v1`) wrapping a 256-bit DEK over `RFSENC01` (`ChaCha20-Poly1305` + `HKDF-SHA256`), optional TPM 2.0 `PCR0` unlock with clean fallback, safe staged live migration with LKG preservation, guided HW-swap offline recovery rehearsal, and honest zero-backdoor permanent data-loss disclosure (preserves `ADR-0002`, `ADR-0004`, `ADR-0005`, `ADR-0007`).
  - [ADR-0011](architecture/ADR-0011-user-owned-data-and-live-components.md): **Active Design Decision & Tier-1 Implementation (Wave 5, `M136` Part 1, `#292`/`#293`/`#298`/`#291`).** Hybrid app-private vs. shared user-space record store (`rustic-data-ownership-v1`) over unchanged `RusticFS` with stable IDs, `SpaceId` ownership, monotonic revisions, field-level `ADR-0002` grants, uninstall-vs-deletion separation, transactional CoW schema migration rollback, inert typed Live Components (`rustic-live-components-v1`, executable components deferred to independent isolation review), and declarative personal app recipes (`rustic-recipes-v1`, offline Rehearsal Planner vertical slice) with measured storage/service overhead baselines (preserves `ADR-0002`, `ADR-0005`, `ADR-0007`).
- **Requirement continuity ([requirements-v0.1.md](requirements-v0.1.md)):**
  - `R01` (boot/failure diagnostics) & `R12` (licensing/provenance): preserved in **M0** and maintained through **M5**.
  - `R02` (manual OS, isolated processes, persistent files): kernel isolation preserved in **M0**, scaled in **M1**, full VFS/`RusticFS`/shell/editor in **M2**.
  - `R03`, `R04`, `R06` (structured capabilities, shared authority, revocation, external MCP): unified in **M3** (`RBus` + `ADR-0002` + CoW snapshots + `virtio-vsock` MCP).
  - `R05`, `R07`, `R10`, `R11` (optional guest agent, DNS/HTTPS/entropy, deterministic capability adaptation, verified activation & recovery): delivered in **M4** (networking/TLS, guest agent, signed atomic packages).
  - `R08`, `R09` (semantic desktop, bounded optional vision, local browser W1–W5): delivered in **M5** (semantic compositor + two-stage isolated native browser).
