<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Documentation

Start with the [project overview](../README.md), **[Architecture v2](ARCHITECTURE-V2.md)**, and **[Master Roadmap `v3.1` → `v4.0`](ROADMAP-V4.md)** (`M0`–`M94` shipped in **[RusticOS `v5.0` — "Aurora Forge"](https://github.com/alseif0x/rustic-os/releases/tag/v5.0)**). Every document below distinguishes verified implemented mechanisms from post-`v5.0` hardware horizons.

Pre-redesign storage, V7, contract-schema, and JEV documentation (`v7-single-format`) is preserved permanently in Git tag `archive/pre-redesign-v7` (`b92e91e`).

## Architecture v2 & Decisions

| Document | Status & Scope |
| --- | --- |
| [Architecture v2](ARCHITECTURE-V2.md) | Six architectural pillars (`M0`–`M64`), four anti-bloat engineering rules, and traceability to `archive/pre-redesign-v7` |
| [Master Roadmap `v3.1` → `v4.0`](ROADMAP-V4.md) | **Shipped (`M75`–`M86`)** — 256 GiB RAM/SMEP/SMAP/AVX/VT-d + RusticFS LRU/TRIM/mmap/pthreads + ACPI AML/TPM 2.0 (`v3.1`), Hypervisor v2/SVM + Linux `bzImage`/VirtIO-MMIO Driver VM + Wi-Fi/BT (`v3.2`), `ld-rustic.so` + `rustic-std` PAL v3 + typed `rcc` v2 + Linux static-PIE sandbox (`v3.3`), bidirectional audio capture + zero-copy HiDPI/multi-monitor/A11y + `VirGL`/`Demo3D` + `Browser v9` + offline `Q8_0` `ai.infer` (`v4.0`) |
| [Master Roadmap `v2.1` → `v3.0`](ROADMAP-V3.md) | **Shipped (`M65`–`M74`)** — Universal Ring-3 generic drivers (`v2.1`), `x2APIC` & non-destructive Dual-Boot (`v2.2`), and VT-x/VT-d Driver Domain + self-hosting (`v3.0`) |
| [Master Roadmap `v1.4` → `v2.0`](ROADMAP-V2.md) | **Shipped (`M47`–`M64`)** — Architectural hygiene & SMP/PCM/PTY (`v1.4`), Desktop v3 (`v1.5`), third-party `wasm32-wasip1`/C11 `.rpkg` ecosystem (`v1.6`), HTTP/2 + QuickJS Browser v8 + USB-Net/ACPI (`v1.7`), and AI-Native CoW Missions + SSE Copilot + Live `RBus` Inspector + Per-User Profiles/Vaults (`v2.0`) |
| [ADR-0004: Capability microkernel & SMP](architecture/ADR-0004-capability-microkernel-and-smp.md) | **Implemented** — SMP, `x2APIC`/LAPIC/IOAPIC/TSC, SMEP/SMAP/UMIP, XSAVE64/AVX, 256 GiB dynamic bitmap, multi-DRHD per-driver VT-d, Hypervisor v2 (VT-x/SVM), OS-agnostic `SET_SYSCALL_TRAP`, Ring-3 isolated drivers |
| [ADR-0005: VFS & `RusticFS` CoW](architecture/ADR-0005-vfs-and-rusticfs-cow.md) | **Implemented** — Ring-3 VFS, crash-safe `RusticFS` CoW (4 KiB blocks, 1 MiB LRU cache, symlinks/hardlinks, TRIM, file-backed `mmap`, CRC32C, O(1) workspace snapshots), ChaCha20-Poly1305 `/vault`, `FAT32`, and `tmpfs` |
| [ADR-0007: Persistent CoW Agent System](architecture/ADR-0007-agent-system.md) | **Implemented** — Persistent `RusticFS` CoW mission branches (`/missions/<id>`), finite-TTL `AgentSession`s, fail-closed `/etc/agents/policy`, default-deny agent egress, host-bound credentials, exact-content SHA-256 approvals, hardware-only compositor Trusted System Prompt, isolated `run.*` workers, 20-tool canonical MCP catalog, and SHA-256 chained `audit verify` |
| [ADR-0006: `RBus`, semantic UI & web](architecture/ADR-0006-rbus-semantic-ui-and-web.md) | **Implemented** — 20 first-party `RBus` services (including `ssh`, `audio_capture`, and offline `Q8_0` `ai`), MCP over `virtio-vsock`, zero-copy HiDPI/multi-monitor/A11y UEFI GOP compositor, Live `RBus` Inspector, and isolated `RusticBrowser v9` (`Canvas2D`, CSS v9, timers, QuickJS ES2023) |
| [ADR-0002: Shared authority & delegation](architecture/ADR-0002-authority-and-delegation.md) | **Active & Enforced** — Kernel-authenticated identity, no fixed permission tiers, authority ≠ autonomy ≠ confirmation, scoped grants with TTL and O(1) revocation, CoW Mission Sandboxes, manual-first recovery |
| [ADR-0001: Kernel and boot](architecture/ADR-0001-kernel-and-boot.md) | *Partially superseded by ADR-0004* — Retains UEFI/Limine v3 boot, W^X paging, modular Rust rules, and diagnostic exit checks |
| [ADR-0003: Bounded service schemas](architecture/ADR-0003-service-contracts.md) | *Superseded by ADR-0005 & ADR-0006* — Historical pre-redesign contract baseline |
| [Servo Readiness Gate](SERVO-READINESS.md) | Post-`v4.0` upstream Stage 2 Servo integration gate & prerequisites |
| [ADR template](architecture/ADR-template.md) | Template for new architecture decision records |
| [Requirements v0.1](requirements-v0.1.md) | Historical requirements baseline (`R01`–`R12`, web contract `W1`–`W5`) |

## Build, Run, Bare-Metal & Ecosystem

| Guide | Purpose |
| --- | --- |
| [Agent System Guide](AGENT-SYSTEM.md) | Interactive/scripted `boot.py demo agents`, Claude Code & Codex MCP setup (`tools/rustic_mcp.py`), `/etc/agents/policy`, console commands, Aurora Forge `Agents` app, live `agent`/`agent-redteam` verification, and bare-metal prerequisites |
| [Current work state](WORK-STATE.md) | Compact continuation checkpoint for `v5.0` (`M90`–`M94`) + Agent System (`F0`–`F6`) and pinned baselines |
| [Development and checks](DEVELOPMENT.md) | Pinned Ubuntu 24.04/26.04 environments, 71-member workspace layout, check commands, and CI structure |
| [Boot and VM tests](BOOT.md) | Build UEFI images, run all 26 QEMU boot modes, interactive GUI desktop, installer wizard, and release kits |
| [Bare-Metal Deployment Guide](BARE-METAL-GUIDE.md) | Flashing `v5.0` `.iso`/`.img` to USB, Aurora Forge Desktop & Live RAM Mode, `dmesg`/`lspci`/USB `HwDiag`, OpenSSH `sshd`, LAN A/B ESP OTA (`tools/ota_server.py`), and bare-metal certification checklist |
| [External App SDK v2](EXTERNAL-SDK.md) | Build, Ed25519-sign, publish, and live-verify external `wasm32-wasip1`, C11, and native apps with `rustic-pkg-sdk` |
| [Development orchestration](ORCHESTRATION.md) | Optional project-scoped Codex / Claude Code delegation roles and evidence rules |

## Core Kernel & SDK Contracts

| Contract | Scope |
| --- | --- |
| [Interrupts and time](INTERRUPTS.md) | CPU exceptions, IST emergency stack, `x2APIC`/LAPIC/IOAPIC/TSC/RTC timers, futexes, and bounded waits |
| [Memory](MEMORY.md) | 256 GiB dynamic physical frame allocator, KASLR, owned 4-level page tables, W^X + `MEMORY_PROTECT`, VMOs, and RAM-proportional quotas |
| [Processes](PROCESSES.md) | ELF64, `ET_DYN` PIE, `PT_INTERP` (`ld-rustic.so`), `PT_TLS`, shared `.text` dedup, SMP preemption, fault containment, and reclamation |
| [Process ABI](PROCESS-ABI.md) | `SYSCALL/SYSRET` ABI, VMOs, threads, futexes, PCIe/MSI-X/GOP capabilities, Hypervisor v2 (`52..=59`), `SET_SYSCALL_TRAP = 60`, and power control |
| [IPC and handles](IPC.md) | Versioned messages, kernel-provided sender identity, opaque handles, rights attenuation, and closure |
| [Block storage](BLOCK.md) | Block driver contracts, DMA ownership, disposable disks, TRIM discard, and restart persistence |
| [User-mode block access](BLOCK-ACCESS.md) | Asynchronous sector ABI, scoped handles, cancellation, and DMA lifetime rules |
| [Native SDK and manifests](SDK.md) | Guest entry macro, manifest schema v2 (SHA-256 integrity), `#[global_allocator]`, and typed VFS/`RBus`/HW clients |

## Contribute & Distribute

- [Contribution guide](../CONTRIBUTING.md)
- [Engineering rules](../AGENTS.md)
- [Licensing and provenance](LICENSING.md)
- [Dependency and tool inventory](dependencies.md)
- [Post-`v4.0` Horizon #31](https://github.com/alseif0x/rustic-os/issues/31) · [GitHub Releases](https://github.com/alseif0x/rustic-os/releases)

All maintained documentation is written in English. Documentation and design decisions never establish implementation; capability claims require revision-specific guest or host verification evidence.
