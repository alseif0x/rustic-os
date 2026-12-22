<!-- SPDX-License-Identifier: Apache-2.0 -->

# Current Work State

Updated 2026-12-22. Replace this checkpoint rather than appending historical logs.

## Active Checkpoint — Architecture v2 (**M0, M1, M2 & M3 COMPLETE; Starting M4**)

- **Active branch:** `redesign/v2` (Draft PR #122)
- **Active milestone:** **M4 — Isolated Ring-3 Networking/TLS 1.3 + Guest Agent + Signed Atomic Packages + Bare-Metal Reference Drivers** (M0, M1, M2, and **M3** [M3.1, M3.2] complete & verified; see [ARCHITECTURE-V2.md](ARCHITECTURE-V2.md))
- **Pre-redesign archive:** Branch `v7-single-format` is permanently preserved at Git tag `archive/pre-redesign-v7` (commit `b92e91e`); Draft PR #121 is closed.

### Authorized Reset Scope

The owner authorized a full Architecture v2 reset to build RusticOS cleanly in dependency order (`M0 -> M1 -> M2 -> M3 -> M4 -> M5`) without carrying forward the 42.7k-LOC pre-redesign storage/admission/scheduling/profile bureaucracy or ~75-minute CI pipeline:

1. **Architecture & ADR constitution (`docs/` + `README.md`):**
   - Published [ARCHITECTURE-V2.md](ARCHITECTURE-V2.md) defining the 6 pillars, M0–M5 milestones with exit criteria, 4 anti-bloat engineering rules, and traceability to `archive/pre-redesign-v7` and `requirements-v0.1.md`.
   - Added [ADR-0004](architecture/ADR-0004-capability-microkernel-and-smp.md) (multi-core capability microkernel/hybrid & Ring-3 driver isolation), [ADR-0005](architecture/ADR-0005-vfs-and-rusticfs-cow.md) (Ring-3 VFS + `RusticFS` CoW + `FAT32`/`tmpfs`), and [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md) (`RBus`, MCP over `virtio-vsock`/TLS, semantic-first compositor, two-stage isolated browser).
   - Marked [ADR-0001](architecture/ADR-0001-kernel-and-boot.md) partially superseded and [ADR-0003](architecture/ADR-0003-service-contracts.md) superseded; kept [ADR-0002](architecture/ADR-0002-authority-and-delegation.md) active.
   - Deleted obsolete pre-redesign storage, V7, JEV, contract, measurement, and executor documentation (all preserved in `archive/pre-redesign-v7`).
2. **Surgical legacy cut & clean 7-package workspace (completed on `redesign/v2`):**
   - Workspace narrowed from 16 packages (81,258 Rust LOC) to 7 packages (**12,958 Rust LOC**): `kernel` (8,400), `crates/abi` (1,132), `crates/sdk` (2,112), `apps/sdk-probe` (256), `apps/supervisor` (338), `apps/shell` (576), `tools/xtask` (144). Python tooling narrowed from 30,224 to 2,603 LOC; docs from ~21,500 to 2,071 LOC.
   - Removed legacy `crates/fs`, `crates/file-service`, `crates/tasks-*`, `apps/file-server`, `apps/tasks`, `apps/utility`, `apps/block-probe`, `tools/volume`, `contracts/`, and legacy V5/V7/JEV/sandbox/measurement Python harnesses.
   - Replaced legacy supervisor and shell with lean modular v2 `apps/supervisor` and `apps/shell` exercised through `BootMode::Shell` (`help`, `echo`, `ps`, `mem`, `uptime`, `exit`) alongside core `ok`, fault, memory, and `block-*` boot modes.
   - Streamlined `.github/workflows/check.yml` to two fast jobs (`check` + `boot`) targeting `<5 min` PR CI wall time.

### Pinned Tooling & Reference Baselines

- **Rust toolchain:** `1.98.1` (edition 2024, `x86_64-unknown-none`, `rust-lld`), Limine `12.8.0` (`limine` crate `0.5.0`, base revision 3), `bitflags` `2.13.1`, `sha2` `=0.11.0` (`sha2_backend="soft"` for guest manifest SHA-256 verification).
- **CI baseline (Ubuntu 24.04 amd64):** `qemu-system-x86` `1:8.2.2+ds-0ubuntu1.18`, `ovmf` `2024.02-2ubuntu0.10` (`OVMF_CODE_4M.fd` SHA-256 `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083`).
- **Local developer baseline (Ubuntu 26.04 amd64):** `qemu-system-x86` `1:10.2.1+ds-1ubuntu3.4`, `ovmf` `2025.11-3ubuntu7.4` (`OVMF_CODE_4M.fd` SHA-256 `0d362a7daf354c9b16cf6b257f6853a3e4e10b274de414060652b33d4e8f3730`).

### Verification Status

- **Observed local M0 checks (Ubuntu 26.04, QEMU 10.2.1, OVMF 2025.11-3ubuntu7.4):**
  - `cargo xtask check`: passed (formatting, host + guest Clippy `-D warnings`, all workspace tests, `rustic-kernel` `no_std`, `sdk-probe`/`supervisor`/`shell` release ELFs, and `rustic-os` UEFI binary).
  - `bash tools/check-failure.sh`: failure propagation verified.
  - `python3 -m unittest discover -s tools/tests`: 53/53 passed in 0.04 s.
  - `python3 tools/boot.py test --timeout 30`: all 19 UEFI/QEMU boot scenarios verified in **2m 13.7s** (including interactive `shell` verifying `help`, `echo hello-v2`, `ps`, `uptime`, `exit` with zero leaked frames: `free_before=52277 free_after=52277`).
- **Observed local M1.1 checks (Ubuntu 26.04, QEMU 10.2.1, OVMF 2025.11-3ubuntu7.4):**
  - Implemented kernel `alloc` + coalescing multi-region `#[global_allocator]` (`KHeap` + 2 MiB `.bss` bootstrap arena + HHDM `grow_kernel_heap`), quota-bounded dynamic `Vec` tables (`256` processes, `512` IPC channels, `1024` handles, `128`/owner, 64 MiB user heap window / 16 MiB per-process quota), guest `#[global_allocator]` in `crates/sdk`, x86_64 `SYSCALL` entry (`IA32_STAR`/`LSTAR`/`FMASK`, `SWAPGS`, per-CPU `CpuLocal`), and per-process `FXSAVE64`/`FXRSTOR64` FPU/SSE context switching.
  - `cargo xtask check`: passed (host + guest Clippy `-D warnings`, all unit tests including `kheap`, `handles`, `ipc`, `process_heap`, `process_lifecycle`, `sdk` memory allocator).
  - `python3 -m unittest discover -s tools/tests`: 53/53 passed in 0.04 s.
  - `python3 tools/boot.py test --timeout 30`: all 19 UEFI/QEMU boot scenarios verified in **2m 33.8s** (`syscall=1 fpu=1 slots=256`, `sdk-probe` `alloc::Vec`/`String` multi-page growth and full reclamation `heap_final_pages=0`, interactive `shell` over `SYSCALL` with zero leaked frames).
- **Observed local M1.2 checks (Ubuntu 26.04, QEMU 10.2.1, OVMF 2025.11-3ubuntu7.4):**
  - Implemented refcounted kernel `VmoTable` (`0x2000_0000..0x4000_0000` shared mapping window, syscalls `24..=29`, capability-attenuated `VMO_SHARE` over IPC peer lookup, lock-free SPSC `SharedRing` in `crates/abi` + `crates/sdk`) and user threads (`Process`/`Thread` separation, 31 worker stack slots with guard pages in `0x7000_0000..0x7F00_0000`, `IA32_FS_BASE` TLS context switching, syscalls `30..=35`).
  - `cargo xtask check` + `python3 -m unittest discover -s tools/tests`: passed (host unit tests for `vmo`, `ring`, `thread`, `sdk` concurrent 256 KiB ring, and 53/53 Python tests).
  - Real QEMU UEFI boot (`ok` + `shell` + full 19-scenario suite): verified `vmo=1 ring_bytes=65536 threads=2` across two isolated Ring-3 processes with FNV-1a verification, `FS_BASE` TLS + `AtomicU64` + `join`, `vmos.live_counts() == (0, 0, 0)`, and `free_before == free_after` (zero leaked frames).
  - Remote GitHub Actions CI on M1.1 (`ac8f5b2`, PR #122): passed 2/2 (`check` 32s, `boot` 2m35s on Ubuntu 24.04).
- **Observed local M1.3a checks (Ubuntu 26.04, QEMU 10.2.1 `-smp 2`, OVMF 2025.11-3ubuntu7.4):**
  - Implemented pure `#![forbid(unsafe_code)]` ACPI parser (`RSDP`/`XSDT`/`RSDT`/`MADT`/`MCFG`), pure PCIe config/BAR/capability decoder (`VirtioPciCap`, `MsixCap`, `MsiCap`), uncached kernel/user MMIO mapping (`PWT|PCD|NX`, PML4 slot 480 window), PCIe `ECAM` enumerator with legacy fallback, Limine `RsdpRequest`/`MpRequest`, per-CPU `CpuLocal`/GDT/TSS/IST, `LAPIC`/`IOAPIC`/`TSC`, and real AP SMP bring-up with directed ping (`0xFD`) and broadcast TLB shootdown (`0xFE`) IPIs.
  - `cargo xtask check` + `python3 -m unittest discover -s tools/tests` (55/55 passed): passed.
  - Real `-smp 2` QEMU UEFI suite (all 19 scenarios): verified `RUSTIC SMP verified=1 cpus=2 online=2 bsp_apic=0 lapic=1 ioapic=1 madt_cpus=2 mcfg=1 pci_devices=6 tsc_khz>0 ipi_acks=1 tlb_shootdowns=2`, plus `shell` on `-smp 2` with zero leaked frames.
  - Remote GitHub Actions CI on M1.3a (`9ddbbe3`, PR #122): passed 2/2 (`check` 33s, `boot` 2m49s on Ubuntu 24.04 `-smp 2`).
- **Observed local M1.3b checks — M1 COMPLETE (Ubuntu 26.04, QEMU 10.2.1 `-smp 2`, OVMF 2025.11-3ubuntu7.4):**
  - Implemented Ring-3 hardware-capability isolation (`crates/abi/src/hw.rs` syscalls `36..=41`, `application::DEVICE`, `runtime::VIRTIO_BLK_DRV`, pure `#![forbid(unsafe_code)]` `kernel/src/hw/mod.rs` `HwTable`, zero-frame-delta ECAM `pcie::set_command_bits`, `Memory::{alloc_user_dma, free_user_dma}`, `crates/sdk/src/hw.rs` `PciDevice`/`MmioBar`/`DmaBuffer`).
  - Implemented isolated Ring-3 modern VirtIO 1.0 PCI MMIO `virtio-blk` driver (`apps/virtio-blk-drv`) serving multi-sector (up to 8 sectors / 4 KiB) reads/writes/flush over IPC + shared VMO with automatic Bus Master disable + MMIO/DMA/claim teardown on driver crash/exit.
  - `cargo xtask check` + `python3 -m unittest discover -s tools/tests` (61/61 passed): passed.
  - Real `-smp 2` UEFI QEMU suite (**all 20 scenarios verified in 2m 0s**): `block-ring3` verified modern VirtIO 1.0 (`disable-legacy=on,disable-modern=off`), 8-sector I/O, deliberate Ring-3 `#UD` crash containment with `hw.live_counts() == (0, 0, 0)`, driver restart reclaiming the exact same disk, 2-boot persistence verified by host disk oracle (`16` data sectors + sentinel), and zero leaked frames (`free_before=51417 free_after=51417`).
  - Remote GitHub Actions CI on M1.3b (`ef63120`, PR #122): passed 2/2 (`check` 27s, `boot` 2m54s on Ubuntu 24.04 `-smp 2`, all 20 scenarios including `block-ring3`).
- **Observed local M2.1 checks (Ubuntu 26.04, Rust 1.98.1):**
  - Implemented pure `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` **`crates/rusticfs`** (`rustic-rusticfs`, zero external deps): 4 KiB CoW blocks, Castagnoli CRC32C on metadata + every data extent, dual superblocks with alternating generation commits, multi-TiB sparse CoW radix refcount tree with deferred freeing, CoW B+Tree with lazy refcount propagation (`cow_detach_node`), O(1) snapshots/rollback, O(changed nodes) `snapshot_diff`, `fsck`, and Tier-1 host tests (4 MiB dense, 2 GiB sparse, 672 files, corruption rejection, deterministic power-loss write/flush cut sweeps).
  - Implemented pure `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` **`crates/fat32`** (`rustic-fat32`: BPB/FSInfo/format, dual FATs, full VFAT UTF-16LE LFN read/write) and **`crates/vfs`** (`rustic-vfs`: `TmpFs` byte quotas, longest-prefix `MountTable`, `ADR-0002` `CapabilityRoot` path confinement + O(1) live rights revocation, VMO-backed binary IPC wire codec `VFS_WIRE_VERSION = 1`).
  - Implemented single-sourced host CLI **`tools/mkfs`** (`rustic-mkfs`: `format`, `fsck`, `inspect`, `populate`, `cat`, `snap-create`) sharing `rustic-rusticfs`.
  - `cargo xtask check` (including guest `x86_64-unknown-none` Clippy `-D warnings` on `rustic-rusticfs`, `rustic-fat32`, `rustic-vfs` and all host integration/crash-cut tests): **passed in 12s**.
  - Remote GitHub Actions CI on M2.1 (`af3ed6c`, PR #122): passed 2/2 (`check` 51s, `boot` 2m28s on Ubuntu 24.04 `-smp 2`).
- **Observed local M2.2 checks (Ubuntu 26.04, QEMU 10.2.1 `-smp 2`, OVMF 2025.11-3ubuntu7.4):**
  - Implemented kernel disk-ELF64 execution (`SPAWN_ELF_VMO = 14`, `VFS_SRV = 3`, `elf::MAX_BYTES = 16 MiB`, `elf::MAX_PAGES = 4096`, `VmoTable::read_frames`, PCIe attachment in `native::run`).
  - Implemented isolated Ring-3 VFS daemon (`apps/vfs-srv`, zero `device` cap, mounting `RusticFS` over `apps/virtio-blk-drv` IPC+VMO and `TmpFs` at `/tmp`) and standalone disk-resident ELF64 utility (`apps/disk-probe`, NOT embedded in kernel, placed at `/bin/disk-probe.elf` by `rustic-mkfs`).
  - `cargo xtask check` + `python3 -m unittest discover -s tools/tests` (68/68 passed): passed.
  - Real `-smp 2` UEFI QEMU 2-boot `mode=vfs` verification (`vfs_runner.py` + `ok` + `shell`): passed in 4.79s across 2 separate VM boots (`RUSTIC VFS verified=1 phase=1/2 disk_elf=1 big_bytes=1048576 snap_rollback=1 tmpfs=1 corrupt_rejected=0/1 free_before=51178 free_after=51178`), including host `rustic-mkfs fsck`, exact 1 MiB SHA-256 verification, and CRC32C refusal on a host-corrupted disk block.
  - Remote GitHub Actions CI on M2.2 (`e63d561`, PR #122): passed 2/2 (`check` 58s, `boot` 3m09s on Ubuntu 24.04 `-smp 2`, all 21 scenarios including 2-boot `vfs`).
- **Observed local M2.3 checks — M2 COMPLETE (Ubuntu 26.04, QEMU 10.2.1 `-smp 2`, OVMF 2025.11-3ubuntu7.4):**
  - Published `targets/x86_64-unknown-rustic.json` (validated via `rustc --print cfg`) + `targets/README.md`; extended VFS wire (`VfsOp::AddClient = 20`, `VfsOp::SyncPath = 21`) & multi-client `apps/vfs-srv`; added ergonomic zero-copy VMO-backed `rustic_sdk::vfs::VfsClient`.
  - Upgraded `apps/supervisor` (automatic `virtio-blk-drv` + `vfs-srv` bring-up with graceful no-disk fallback, `EXEC_VMO`/`KILL_CHILD`/`POLL_CHILD`/`WAIT_CHILD` with console handoff & RAII VMO cleanup) and `apps/shell` (ANSI cursor/arrow command history, quotes, pipelines `|` + `grep`/`wc`/`head`/`sort`, redirection `>`/`>>`/`<`, background jobs `&`/`jobs`/`kill`, full VFS & CoW `snap` commands, `exec`, `edit`).
  - Built standalone disk-resident native Ring-3 TUI editor `apps/edit` (`/bin/edit.elf`, `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]`, NOT embedded in kernel).
  - `cargo xtask check` + `python3 -m unittest discover -s tools/tests` (68/68 passed): passed.
  - Real `-smp 2` UEFI QEMU suite (**all 21 scenarios verified in 2m 9s**): `shell` passed in 3.03s exercising live `virtio-blk-drv` + `vfs-srv` + `shell` + pipes + redirects + CoW `snap create`/`rollback` + disk-loaded `/bin/edit.elf` TUI typing/Ctrl-S/Ctrl-Q + `history` + host `rustic-mkfs fsck` & file verification + zero leaked frames (`free_before=51102 free_after=51102`).
  - Remote GitHub Actions CI on M2.3 (`ccc835c`, PR #122): passed 2/2 (`check` 55s, `boot` 3m00s on Ubuntu 24.04 `-smp 2`, all 21 scenarios including upgraded interactive `shell` + `edit`).
- **Observed local M3.1 checks (Ubuntu 26.04, Rust 1.98.1):**
  - Implemented pure `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` **`crates/rbus`** (`rustic-rbus`, zero external deps): typed service/action `SchemaRegistry`, full `ADR-0002` `AuthorityTable` (kernel-authenticated `SubjectId`, explicit `ActionMask` without fixed tiers, separate `AutonomyMode`/`ConfirmationPolicy`, component-boundary `ResourceScope`, monotonic TTL expiry, O(1) non-revivable grant & subject revocation, snapshot binding), append-only structured `AuditLog` (binary + JSONL), versioned 64-byte + VMO binary `RBus` wire protocol (`RBUS_WIRE_VERSION = 1`), zero-dep RFC 8259 JSON parser/serializer, and edge MCP JSON-RPC 2.0 translator (`initialize`, `tools/list`, `tools/call`, `ping`).
  - Implemented isolated Ring-3 modern VirtIO 1.0 dual-transport stream driver **`apps/virtio-vsock-drv`** (`#![no_std]` + `#![forbid(unsafe_code)]`, supporting both `virtio-vsock` `0x1af4:0x1053` with full 44-byte header/credit state machine and unprivileged TCG/CI-compatible `virtio-serial` `0x1af4:0x1043` over `rustic_sdk::hw`).
  - `cargo xtask check` (including guest `x86_64-unknown-none` Clippy `-D warnings` on `rustic-rbus` and `rustic-virtio-vsock-drv` + all host Tier-1 `authority`/`wire_audit`/`mcp`/`protocol` tests) + `tools/tests`: passed.
  - Remote GitHub Actions CI on M3.1 (`103440e`, PR #122): passed 2/2 (`check` 1m00s, `boot` 3m00s on Ubuntu 24.04 `-smp 2`).
- **Observed local M3.2 checks — M3 COMPLETE (Ubuntu 26.04, QEMU 10.2.1 `-smp 2`, OVMF 2025.11-3ubuntu7.4):**
  - Wired `VIRTIO_VSOCK_DRV = 4`, `RBUS_BROKER = 5`, `MCP_ADAPTER = 6`, `BootMode::Rbus`, `supervisor::GET_SERVICES = 8`, and ergonomic zero-copy VMO-backed `rustic_sdk::rbus::RBusClient`.
  - Built isolated Ring-3 **`apps/rbus-broker`** (`ADR-0002` grants/TTL/O(1) revocation, `vfs`/`snap`/`audit` services, optimistic file versioning, bounded `(SubjectId, idempotency_key)` cache, `/var/audit.log` persistence, kernel `msg.sender()` PID pinning) and unprivileged Ring-3 **`apps/mcp-adapter`** (zero `device` cap, zero VFS handle, bridging external MCP JSON-RPC 2.0 over `virtio-vsock-drv` -> `rbus-broker`).
  - Integrated `rbus`/`grant`/`grants`/`revoke`/`audit` into `apps/shell` and automatic service lifecycle into `apps/supervisor`.
  - `cargo xtask check` + `python3 -m unittest discover -s tools/tests` (74/74 passed): passed.
  - Real `-smp 2` UEFI QEMU suite (**all 22 scenarios verified in 2m 15s**): `mode=rbus` passed in 3.31s with 7 isolated Ring-3 processes and a real external `AF_UNIX` MCP JSON-RPC 2.0 client running concurrently with manual shell editing — verifying `initialize`, `tools/list`, scoped grant + CoW snapshot `agent-base`, optimistic `vfs.write` + idempotent retry, `/work/beta` and `../` denial, human concurrent edit + stale `Conflict`, O(1) instant `revoke mcp` -> `Revoked`, 12-entry `/var/audit.log`, `snap diff`/`rollback` without AI, host `rustic-mkfs fsck` & file oracle, and zero leaked frames (`free_before=50874 free_after=50874`).
  - Remote GitHub Actions CI on M3.2 (`e5b7a1d`, PR #122): passed 2/2 (`check` 1m08s, `boot` 3m35s on Ubuntu 24.04 `-smp 2`, all 22 scenarios including live dual-operator `mode=rbus`).
- **Observed local M4.1 checks (Ubuntu 26.04, Rust 1.98.1, OpenSSL 3.5.5):**
  - Implemented pure `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` **`crates/crypto`** (`rustic-crypto`, depending only on existing `sha2 = 0.11.0`, zero new external dependencies): RFC 6234 SHA-512, RFC 2104/5869 HMAC-SHA256/HKDF-SHA256, RFC 8439 ChaCha20-Poly1305 AEAD, RFC 7748 X25519, RFC 8032 Ed25519, strict ASN.1 DER X.509 v3 chain/validity/SAN verifier, and sans-I/O RFC 8446 **TLS 1.3** (`TLS_CHACHA20_POLY1305_SHA256`) client verified against RFC test vectors AND live OpenSSL 3.5.5 TLS 1.3 HTTPS servers (valid + wildcard SAN, expired, wrong-hostname, and untrusted-CA rejection).
  - Implemented pure `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` **`crates/pkg`** (`rustic-pkg`: Ed25519-signed `RUSTPKG1` packages + atomic CoW snapshot install/auto-rollback/manual-rollback) and **`crates/net`** (`rustic-net`: Ethernet/ARP/IPv4/UDP/RFC 1035 DNS/TCP/HTTP/1.1 + default-deny `ADR-0002` `EgressPolicy` blocking unapproved hosts/ports/redirects).
  - Implemented isolated Ring-3 modern VirtIO 1.0 drivers **`apps/virtio-rng-drv`** (`0x1af4:0x1044` real external entropy) and **`apps/virtio-net-drv`** (`0x1af4:0x1041` Ethernet frames) over `rustic_sdk::hw`.
  - `cargo xtask check` (host + guest `x86_64-unknown-none` Clippy `-D warnings` across all 22 crates + live OpenSSL TLS 1.3 interop + all unit/integration tests) + `tools/tests`: passed.
- **Honest scope boundary:** M4.2 (Ring-3 `apps/net-srv` + Ring-3 `apps/nvme-drv` bare-metal storage driver + Ring-3 optional `apps/guest-agent` + signed package activation over `RusticFS` + live QEMU `mode=net` & `mode=nvme`) and M5 remain pending.

## Next Increment — M4.2 (Closes M4! Live Ring-3 Networking/TLS 1.3, Signed Packages, Guest Agent & Bare-Metal Ring-3 NVMe)

1. Build isolated Ring-3 **`apps/net-srv`** (zero `device` cap! Connects to `virtio-net-drv` + `virtio-rng-drv` + `vfs-srv` to read explicitly installed trust-anchor CAs from `/etc/ssl/ca.der`, enforces `ADR-0002` `EgressPolicy`, executes real UDP DNS + TCP + RFC 8446 TLS 1.3 HTTPS GET/POST inside RusticOS) AND optional Ring-3 **`apps/guest-agent`** (runs inside RusticOS without vision, talking HTTPS to a replaceable fixture model endpoint over `net-srv` + `RBus` under scoped `ADR-0002` grants, with provider outage & budget/cancellation handling!).
2. Build isolated Ring-3 bare-metal reference PCIe **NVMe 1.4 driver** (`apps/nvme-drv`, PCI class `01:08:02` / QEMU `-device nvme`, `CAP_DEVICE`, admin + I/O submission/completion queues over `rustic_sdk::hw` MMIO BAR0 + DMA buffers, exposing the exact same 64-byte + VMO block IPC protocol as `virtio-blk-drv`!), plus host `tools/mkpkg` / `pkg` commands in `apps/shell` + `rbus-broker` (`pkg.install`, `pkg.rollback`).
3. Verify live in `-smp 2` UEFI QEMU:
   - **`mode=net`**: real QEMU `-netdev user` + `-device virtio-net-pci` + `-device virtio-rng-pci` talking to a live local host Python DNS server + OpenSSL 3.x TLS 1.3 HTTPS servers (valid CA -> HTTP 200, expired cert -> rejected, wrong-name cert -> rejected, untrusted CA -> rejected, DNS NXDOMAIN -> explicit error, disallowed host/redirect -> `EgressDenied`), PLUS live Ring-3 `guest-agent` executing a workspace task via the HTTPS fixture provider + `RBus`, PLUS Ed25519-signed atomic package install/verify/tamper-rejection/CoW-snapshot-rollback without AI!
   - **`mode=nvme`**: real QEMU `-device nvme` + `-drive` bare-metal PCIe NVMe controller claimed by Ring-3 `apps/nvme-drv` (NOT VirtIO!), proving multi-sector read/write/flush persistence across 2 separate UEFI VM reboots with zero leaked frames!
