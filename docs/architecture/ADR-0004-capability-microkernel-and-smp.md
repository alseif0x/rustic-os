<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0004: Multi-Core Capability Microkernel / Hybrid and Ring-3 Driver Isolation

Status and date: **Adopted design decision (2026-12-22)** for Architecture v2 (**M1** target; not yet implemented in M0). Partially supersedes [ADR-0001](ADR-0001-kernel-and-boot.md).
Issue / requirements: [Architecture v2](../ARCHITECTURE-V2.md) Pillar 1, M1; continuity for `R01`, `R02`, `R10` in [requirements-v0.1.md](../requirements-v0.1.md).

## Context and decision

[ADR-0001](ADR-0001-kernel-and-boot.md) started RusticOS as a single-CPU modular monolithic kernel with `INT 0x80` traps, 8259 PIC/PIT timing, static fixed-capacity tables, soft-float-only user code, and kernel-resident drivers. That baseline proved UEFI/Limine v3 boot, HHDM 4-level W^X paging, Ring-3 process isolation, and handle-based IPC, and explicitly stated it should be revisited when concurrency, scaling, or real driver isolation became necessary.

Those limits now block every higher OS layer: `16` resident processes, `24` IPC channels, `64 B` message payloads, `256 KiB` user heaps, zero threads, no FP/SIMD state, single-sector polled legacy VirtIO on hardcoded PCI `00:06.0`, and no shared memory prevent building a real VFS, Rust `std`, networking, desktop compositor, or browser.

**Decision:** Evolve the RusticOS kernel from a single-CPU static monolithic prototype into a **multi-core capability microkernel / hybrid** in Rust:

1. **SMP & modern interrupt architecture:** Parse ACPI `MADT` and `MCFG` tables; replace 8259 PIC/PIT with per-CPU `LAPIC`, `IOAPIC`, calibrated `TSC`/LAPIC timers, per-CPU runqueues/kernel stacks, SMP AP startup, and cross-CPU TLB shootdowns.
2. **Kernel `alloc` and quota-bounded dynamic tables:** Layer a kernel heap allocator over the physical frame allocator and replace fixed static arrays for processes, threads, address spaces, VMOs, channels, and handle tables with dynamic structures bounded by explicit per-principal quotas.
3. **Fast ABI, FP/SIMD, and user threads:** Adopt `SYSCALL/SYSRET` (with per-CPU `GSBASE` kernel-stack swap) as the primary v2 syscall boundary, save/restore user FP/SIMD context via `FXSAVE/XSAVE`, and separate **Process** (address space + capability table + quotas) from **Thread** (register context + stack + scheduling state).
4. **VMOs and zero-copy shared-memory IPC:** Introduce kernel-managed Virtual Memory Objects (`VMO`) with explicit read/write/map/slice rights, enabling zero-copy shared-memory IPC rings, bulk I/O buffers, and kernel-mediated handle transfer across channels.
5. **PCIe ECAM, MSI-X, and Ring-3 isolated drivers:** Implement PCIe ECAM bus enumeration, MSI-X interrupt delivery, and capability-scoped user-mode MMIO, IRQ-notification, and DMA-buffer objects so block, network, vsock, GPU, input, and bare-metal drivers (VirtIO 1.0 modern transport, NVMe, AHCI, xHCI, physical NICs, UEFI GOP) execute in isolated Ring-3 processes rather than sharing Ring-0 privilege.

**Preserved from ADR-0001:** UEFI/Limine v3 boot, HHDM 4-level paging with strict W^X enforcement, modular Rust architecture with narrow `unsafe` boundaries ([AGENTS.md](../../AGENTS.md)), and verifiable boot/fault exit diagnostics.

## Alternatives and costs

| Option / Reference | Relevant mechanism | Cost / gap for RusticOS | Choice |
| --- | --- | --- | --- |
| Stay single-CPU static monolithic (`ADR-0001`) | Simplest debugging; no SMP locking or user DMA objects | Permanently blocks `std`, multi-core scaling, high-throughput I/O, GPU/browser workloads, and real driver containment | Superseded after M0 |
| Pure seL4-style minimal kernel ([seL4 API](https://docs.sel4.systems/projects/sel4/api-doc.html)) | Formal capability derivation and zero kernel allocation | Requires userspace untyped-memory management and heavy ceremony before every basic service; high bring-up cost | Adapt explicit capability handles and attenuation without adopting untyped-memory ceremonies |
| Fuchsia / Zircon capability microkernel ([Zircon concepts](https://fuchsia.dev/fuchsia-src/concepts/kernel/concepts)) | VMOs, channels with handle transfer, threads, Ring-3 drivers, quota-bounded kernel `alloc` | Requires disciplined lock ordering, SMP TLB shootdowns, and user IRQ/DMA lifetime validation | **Primary architectural reference** (original Rust implementation; no code copied) |
| Linux / Windows monolithic driver models | Broad hardware maturity and direct kernel driver calls | Every storage, NIC, USB, or GPU driver bug compromises Ring-0 memory and breaks isolation goals | Reject in-kernel driver accumulation; keep Ring-0 limited to boot, CPU/MMU, scheduler, IPC, and hardware-capability mediation |
| macOS / XNU hybrid | Mach IPC/VM primitives with in-kernel BSD/I/O subsystems | Dual internal abstractions increase complexity when building from scratch | Avoid dual monolithic+microkernel paths for the same device class; isolate all post-boot device drivers in Ring 3 |

No third-party kernel source is copied, and no superiority over mature production kernels is claimed.

## Responsibilities and boundaries

- **Stays in Ring 0 (`kernel/`):** Boot/ACPI validation, physical frame allocator and kernel `alloc`, virtual memory & VMO mapping/TLB shootdowns, SMP scheduler and threads, `SYSCALL/SYSRET` + `FXSAVE/XSAVE`, capability handle tables, IPC channels/signals, PCIe ECAM discovery, and hardware-capability primitives (scoped MMIO regions, MSI-X IRQ objects, pinned DMA-capable VMOs, and IOMMU integration when available).
- **Moves to Ring 3 (isolated services/drivers):** Modern VirtIO 1.0 drivers (`virtio-blk`, `virtio-net`, `virtio-vsock`, `virtio-gpu`, `virtio-input`, `virtio-rng`), bare-metal drivers (NVMe, AHCI, xHCI, physical NICs, GOP display), VFS/`RusticFS`, `smoltcp`/TLS networking, `RBus`, supervisor policy, compositor, and applications.
- **Transitional M0 boundary:** During M0, the existing single-CPU `INT 0x80` / PIC / PIT / kernel `virtio-blk` baseline remains operational and tested so `main`/`redesign/v2` stays bootable and verifiable until M1 replaces each subsystem cleanly.

## Validation and evidence

M1 is complete only with live multi-vCPU QEMU guest evidence (not host mocks alone):

- Tier 1 host Rust tests for kernel `alloc` edge cases, VMO slicing/rights, dynamic handle/quota enforcement, ACPI `MADT`/`MCFG` parsers, and PCIe ECAM decoding.
- Tier 2 QEMU SMP boot (`>=2` vCPUs) proving LAPIC/IOAPIC/TSC scheduling, cross-CPU TLB shootdown correctness, `SYSCALL/SYSRET` + `FXSAVE/XSAVE` isolation across concurrent user threads, VMO zero-copy IPC transfer with handle passing, and Ring-3 modern VirtIO 1.0 `virtio-blk` persistence and driver-crash containment/restart.

## Risks and review conditions

- **DMA isolation without IOMMU:** Without an active IOMMU (Intel VT-d / AMD-Vi), a compromised Ring-3 DMA-capable driver could still target physical memory outside its granted DMA VMO. Ring-3 isolation immediately contains CPU faults, memory corruption, and crashes; DMA-capable drivers remain part of the hardware TCB until IOMMU page-table enforcement is implemented and tested.
- **SMP concurrency bugs:** Moving from single-CPU invariants (e.g., `validate-then-copy` in [MEMORY.md](../MEMORY.md)) to SMP requires explicit lock ordering, page-pinning/VMO copying, and TLB shootdowns before enabling multi-core execution.
- **Review trigger:** Revisit VMO/IPC fast-path design if M1/M2 throughput measurements show syscall or shootdown bottlenecks under VFS or compositor workloads.
