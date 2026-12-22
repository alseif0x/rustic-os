<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS

**An independent Rust operating system built from first principles for both people and AI agents.**

[![CI](https://github.com/alseif0x/rustic-os/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/alseif0x/rustic-os/actions/workflows/check.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Architecture: v2 (M0)](https://img.shields.io/badge/architecture-v2%20%28M0%29-blue.svg)](docs/ARCHITECTURE-V2.md)
[![Target: x86_64 UEFI](https://img.shields.io/badge/target-x86__64%20UEFI-555.svg)](docs/ARCHITECTURE-V2.md)

[Architecture v2](docs/ARCHITECTURE-V2.md) · [Get Started](#get-started) · [Documentation](docs/README.md) · [Roadmap](#roadmap-m0m5) · [Contribute](CONTRIBUTING.md)

RusticOS is an independent operating system written in Rust where humans and AI agents operate the same underlying capabilities through typed, authority-checked interfaces. Every capability works **manually without AI**; agent integration is an architectural peer built on explicit, revocable capability grants rather than screen scraping or ambient root access.

## Architecture v2 Reset

RusticOS is executing **[Architecture v2](docs/ARCHITECTURE-V2.md)** (Milestones **M0–M5**), built cleanly in dependency order across six pillars:

1. **Multi-Core Capability Microkernel / Hybrid ([ADR-0004](docs/architecture/ADR-0004-capability-microkernel-and-smp.md)):** SMP via ACPI `MADT`/`MCFG`, `LAPIC`/`IOAPIC`/`TSC`, kernel `alloc`, `SYSCALL/SYSRET`, `FXSAVE/XSAVE`, user threads, VMOs & zero-copy shared-memory IPC, PCIe `ECAM` + `MSI-X`, and Ring-3 isolated drivers (VirtIO 1.0 modern transport and bare-metal NVMe/AHCI/xHCI/NIC/GOP).
2. **Modular Ring-3 VFS + `RusticFS` CoW ([ADR-0005](docs/architecture/ADR-0005-vfs-and-rusticfs-cow.md)):** Crash-safe Copy-on-Write filesystem (4 KiB blocks, extents/B-tree, CRC32C/BLAKE3 checksums, multi-GiB files, O(1) workspace snapshots for safe agent transactions & instant rollback) alongside `FAT32` and `tmpfs`.
3. **Real Userspace Runtime:** Disk-loaded ELF64 executables and a full `x86_64-unknown-rustic` `alloc`/`std` Rust target (plus a focused C/POSIX shim where required).
4. **`RBus` Unified Typed Capability/Action/State/Audit Bus ([ADR-0006](docs/architecture/ADR-0006-rbus-semantic-ui-and-web.md), [ADR-0002](docs/architecture/ADR-0002-authority-and-delegation.md)):** One typed binary bus over shared-memory IPC shared by CLI, GUI, optional native guest agent, and external MCP (over `virtio-vsock`/TLS), preserving kernel-authenticated identity, explicit scoped grants + TTL + O(1) revocation, and manual-first recovery.
5. **Isolated Ring-3 Networking & Signed Atomic Packages:** Ring-3 `virtio-net`/physical NICs, `smoltcp`, DNS, `rustls` TLS 1.3, real entropy, capability-scoped egress, and cryptographically signed packages with atomic `RusticFS` CoW snapshot rollback.
6. **Semantic-First Ring-3 Compositor & Two-Stage Isolated Browser ([ADR-0006](docs/architecture/ADR-0006-rbus-semantic-ui-and-web.md)):** `virtio-gpu`/GOP compositor with `cosmic-text` Unicode rendering where every widget publishes its live semantic tree and actions on `RBus` (plus bounded visual capture), paired with a process-per-tab isolated native Rust browser (Stage 1: W1–W5; Stage 2: Servo once `std`/threads/GPU mature).

> Pre-redesign work (`v7-single-format`) is preserved permanently in Git tag `archive/pre-redesign-v7` (`b92e91e`).

## Current Status (M0)

**M0 (Clean Reset & Constitution v2) is in progress.** The current bootable kernel retains the verified single-CPU `x86_64` UEFI/Limine foundation while clearing legacy storage bloat to establish a fast, minimal baseline for **M1**. Features from **M1–M5** (SMP, kernel `alloc`, VFS/`RusticFS`, `std`, `RBus`, MCP, networking, compositor, browser) are **planned and not yet implemented**.

| Verified M0 Foundation | What Runs in QEMU Today |
| --- | --- |
| [UEFI boot & diagnostics](docs/BOOT.md) | Limine v3 FAT32 UEFI image, serial diagnostics, positive boot, and deliberate panic/hang/invalid fault checks |
| [Interrupts & time](docs/INTERRUPTS.md) | CPU exceptions (`#UD`, `#GP`, `#DF` on IST emergency stack), PIC/PIT timer interrupts, and bounded waits |
| [Memory protection](docs/MEMORY.md) | Physical frame allocator, owned 4-level page tables, W^X enforcement, alias/guard faults, and bounded user heap pages |
| [Ring-3 processes & ABI](docs/PROCESSES.md) | Static ELF64 loading, Ring-3 preemption, fault containment, process reclamation, and [Process ABI](docs/PROCESS-ABI.md) |
| [IPC & opaque handles](docs/IPC.md) | Versioned messages, kernel-authenticated sender identity, validated user buffer copies, rights attenuation, and closure |
| [Native SDK & manifests](docs/SDK.md) | Independent Rust ELF64 apps, schema v2 manifests with SHA-256 verification, bounded `Heap`, and typed IPC/block clients |
| [Block storage](docs/BLOCK.md) | Kernel `virtio-blk` persistence, read-only, error, timeout, missing-device checks, and [user-mode block ABI](docs/BLOCK-ACCESS.md) |
| Lean v2 supervisor & serial shell | Interactive `BootMode::Shell` (`help`, `echo`, `ps`, `uptime`, `exit`) with clean shutdown and zero frame/IPC leaks |

## Workspace Layout

| Location | Responsibility |
| --- | --- |
| [`kernel/`](kernel/) | Pure `no_std` kernel logic (`#![forbid(unsafe_code)]` library) plus `arch/x86_64` boot, memory, interrupts, processes, IPC, and drivers |
| [`crates/abi/`](crates/abi/) | Shared `no_std`, unsafe-free binary ABI constants, codecs, and manifest v2 definitions |
| [`crates/sdk/`](crates/sdk/) | Native guest entry, syscall wrappers, bounded heap, console, IPC, block, and process clients |
| [`apps/sdk-probe/`](apps/sdk-probe/) | Native Ring-3 acceptance probe verifying manifest admission, IPC, and dynamic user heap pages |
| [`apps/supervisor/`](apps/supervisor/) | Lean v2 bootstrap supervisor launching `shell`, serving minimal control IPC, and reclaiming children |
| [`apps/shell/`](apps/shell/) | Lean v2 interactive serial shell (`help`, `echo`, `ps`, `uptime`, `exit`) |
| [`tools/`](tools/) | `xtask` workspace checks, pinned environment manager, guest ELF/manifest packager, and fast QEMU boot/smoke runner |
| [`docs/`](docs/README.md) | Architecture v2 blueprint, ADRs (`ADR-0001`–`ADR-0006`), subsystem contracts, and work state |

Engineering rules in [AGENTS.md](AGENTS.md) enforce strict modularity, minimal visibility, acyclic dependencies, narrow documented `unsafe` boundaries, and honest verification.

## Get Started

Use **Ubuntu 24.04 or 26.04 amd64** (natively or via WSL2) with Rust `1.98.1`. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for prerequisites and pinned package baselines.

```sh
git clone https://github.com/alseif0x/rustic-os.git
cd rustic-os
source ~/.cargo/env

# Install pinned QEMU, OVMF, and disk-image tools (requires sudo).
python3 tools/environment.py install

# Run formatting, Clippy, host tests, and guest ELF/kernel checks.
cargo xtask check
python3 -m unittest discover -s tools/tests -v

# Boot the fast M0 QEMU verification suite (ok, faults, memory, block, and shell smoke).
python3 tools/boot.py test --timeout 45

# Or run a single mode directly (e.g., interactive serial shell or ok self-tests):
python3 tools/boot.py run --mode shell
python3 tools/boot.py run --mode ok
```

## Roadmap (M0–M5)

Full architectural details, exit criteria, and anti-bloat engineering rules live in **[docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md)**.

| Milestone | Target Capability | Status |
| --- | --- | --- |
| **M0 — Clean Reset & Constitution v2** | Archive pre-redesign v7, remove legacy bloat, shrink to 7 packages, lean v2 supervisor/shell, Architecture v2 + ADRs 0004–0006, `<5 min` PR CI | **In progress** |
| **M1 — Multi-Core Capability Kernel** | Kernel `alloc`, SMP (`ACPI`/`LAPIC`/`IOAPIC`/`TSC`), `SYSCALL/SYSRET`, `FXSAVE/XSAVE`, user threads, VMOs/zero-copy IPC, PCIe/MSI-X, Ring-3 `virtio-blk` | Planned |
| **M2 — VFS, `RusticFS` CoW & `std` Runtime** | Ring-3 VFS, crash-safe `RusticFS` (4 KiB blocks, extents/B-tree, checksums, O(1) snapshots), `FAT32`/`tmpfs`, `x86_64-unknown-rustic` `std`, disk ELF64, real shell/editor | Planned |
| **M3 — `RBus` & First Dual Human/Agent OS** | Typed binary `RBus`, `ADR-0002` scoped grants + TTL + O(1) revocation + CoW snapshots, external MCP over `virtio-vsock`/TLS, first live human+agent workspace mission | Planned |
| **M4 — Networking, Packages & Bare-Metal Drivers** | Ring-3 `virtio-net`/`smoltcp`/DNS/`rustls` TLS 1.3 + scoped egress, optional guest agent, signed atomic CoW packages, bare-metal NVMe/AHCI/xHCI/NIC/GOP drivers | Planned |
| **M5 — Semantic Desktop & Isolated Native Browser** | Semantic-first Ring-3 compositor (`virtio-gpu`/GOP, `cosmic-text`, live `RBus` widget trees + bounded capture) & two-stage process-per-tab browser (W1–W5, then Servo) | Planned |

## Contributing

Start with [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md), and [docs/WORK-STATE.md](docs/WORK-STATE.md). Human and AI-assisted changes follow identical modularity, review, and evidence requirements.

## License

Original RusticOS code and documentation are licensed under the **[Apache License 2.0](LICENSE)**. Third-party components retain their own licenses and notices. See [docs/LICENSING.md](docs/LICENSING.md) and [docs/dependencies.md](docs/dependencies.md).
