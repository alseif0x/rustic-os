<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Documentation

Start with the [project overview](../README.md), **[Architecture v2](ARCHITECTURE-V2.md)** (shipped `M0`–`M46` / `v1.3`), and **[Master Roadmap `v1.4` → `v2.0`](ROADMAP-V2.md)** (`M47`–`M64`). Every document below distinguishes currently implemented mechanisms from planned milestones.

Pre-redesign storage, V7, contract-schema, and JEV documentation (`v7-single-format`) is preserved permanently in Git tag `archive/pre-redesign-v7` (`b92e91e`).

## Architecture v2 & Decisions

| Document | Status & Scope |
| --- | --- |
| [Architecture v2](ARCHITECTURE-V2.md) | Six architectural pillars, completed `M0`–`M46` (`v1.3`) summary, four anti-bloat engineering rules, and traceability to `archive/pre-redesign-v7` |
| [Master Roadmap `v1.4` → `v2.0`](ROADMAP-V2.md) | **Approved (`M47`–`M64`)** — Architectural hygiene & SMP/PCM/PTY (`v1.4`), Desktop v3 (`v1.5`), real third-party `wasm32-wasip1`/C11 `.rpkg` ports (`v1.6`), HTTP/2 + QuickJS Browser v8 (`v1.7`), and AI-Native OS CoW Mission Sandboxes + `RBus` Inspector (`v2.0`) |
| [ADR-0004: Capability microkernel & SMP](architecture/ADR-0004-capability-microkernel-and-smp.md) | **Adopted (M1 target)** — SMP, ACPI/LAPIC/IOAPIC/TSC, kernel `alloc`, `SYSCALL/SYSRET`, `FXSAVE/XSAVE`, user threads, VMOs, zero-copy IPC, PCIe ECAM/MSI-X, Ring-3 isolated drivers |
| [ADR-0005: VFS & `RusticFS` CoW](architecture/ADR-0005-vfs-and-rusticfs-cow.md) | **Adopted (M2 target)** — Ring-3 VFS, crash-safe `RusticFS` CoW (4 KiB blocks, extents/B-tree, checksums, O(1) workspace snapshots), `FAT32`, and `tmpfs` |
| [ADR-0006: `RBus`, semantic UI & web](architecture/ADR-0006-rbus-semantic-ui-and-web.md) | **Adopted (M3–M5 target)** — Unified typed binary `RBus`, MCP over `virtio-vsock`/TLS, semantic-first Ring-3 compositor, and two-stage isolated native browser |
| [ADR-0002: Shared authority & delegation](architecture/ADR-0002-authority-and-delegation.md) | **Active** — Kernel-authenticated identity, no fixed permission tiers, authority ≠ autonomy ≠ confirmation, scoped grants with TTL and revocation, manual-first recovery |
| [ADR-0001: Kernel and boot](architecture/ADR-0001-kernel-and-boot.md) | *Partially superseded by ADR-0004* — Retains UEFI/Limine v3 boot, W^X paging, modular Rust rules, and diagnostic exit checks |
| [ADR-0003: Bounded service schemas](architecture/ADR-0003-service-contracts.md) | *Superseded by ADR-0005 & ADR-0006* — Historical pre-redesign contract baseline |
| [ADR template](architecture/ADR-template.md) | Template for new architecture decision records |
| [Requirements v0.1](requirements-v0.1.md) | Historical requirements baseline (`R01`–`R12`, web contract `W1`–`W5`), mapped into M0–M5 in `ARCHITECTURE-V2.md` |

## Build, Run & State

| Guide | Purpose |
| --- | --- |
| [Current work state](WORK-STATE.md) | Compact continuation checkpoint for active branch, milestones, and pinned baselines |
| [Development and checks](DEVELOPMENT.md) | Pinned Ubuntu 24.04/26.04 environments, workspace layout, check commands, and `<5 min` PR CI structure |
| [Boot and VM tests](BOOT.md) | Build UEFI images, run QEMU smoke/shell modes, and inspect verification evidence |
| [Development orchestration](ORCHESTRATION.md) | Optional project-scoped Codex / Claude Code delegation roles and evidence rules |

## Implemented M0 Kernel & SDK Contracts

These documents record the verified single-CPU M0 baseline that **M1** evolves into the multi-core capability kernel:

| Contract | Scope |
| --- | --- |
| [Interrupts and time](INTERRUPTS.md) | CPU exceptions, emergency IST stack, PIC/PIT timer interrupts, and bounded waits |
| [Memory](MEMORY.md) | Physical frame allocator, owned 4-level page tables, W^X protection, and user heap pages |
| [Processes](PROCESSES.md) | Static ELF64 loading, Ring-3 execution, timer preemption, fault containment, and reclamation |
| [Process ABI](PROCESS-ABI.md) | M0 `INT 0x80` calling convention, version queries, exit, identity, diagnostics, and heap mapping |
| [IPC and handles](IPC.md) | Versioned messages, kernel-provided sender identity, opaque handles, rights attenuation, and closure |
| [Block storage](BLOCK.md) | Bounded kernel `virtio-blk` driver, DMA ownership, disposable disks, and restart persistence |
| [User-mode block access](BLOCK-ACCESS.md) | Copied asynchronous sector ABI, scoped handles, cancellation, and DMA lifetime rules |
| [Native SDK and manifests](SDK.md) | Guest entry macro, manifest schema v2 (SHA-256 integrity), bounded heap, and typed IPC/block clients |

## Contribute & Distribute

- [Contribution guide](../CONTRIBUTING.md)
- [Engineering rules](../AGENTS.md)
- [Licensing and provenance](LICENSING.md)
- [Dependency and tool inventory](dependencies.md)
- [Living project issues](https://github.com/alseif0x/rustic-os/issues)

All maintained documentation is written in English. Documentation and design decisions never establish implementation; capability claims require revision-specific guest or host verification evidence.
