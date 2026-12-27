<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0005: Ring-3 VFS, `RusticFS` CoW Filesystem, and `FAT32`/`tmpfs`

Status and date: **Adopted design decision (2026-12-22)** for Architecture v2 (**M2** target; not yet implemented in M0). Replaces the pre-redesign `RUSTFS1` (v5) and `Volume7` (V7) storage architecture archived in `archive/pre-redesign-v7` (`b92e91e`).
Issue / requirements: [Architecture v2](../ARCHITECTURE-V2.md) Pillar 2, M2; continuity for `R02`, `R04`, `R11` in [requirements-v0.1.md](../requirements-v0.1.md).

## Context and decision

In the pre-redesign codebase, persistent storage grew to **42.7k Rust LOC** (`crates/fs`, `crates/file-service`, `apps/file-server`, `tools/volume`) plus **~20k+ Python LOC** of bespoke test harnesses and oracles. Despite that complexity, the resulting format (`Volume7`) was capped at **256 objects**, **512 KiB max file size**, **64 MiB volume size**, and **8 retained operation records**, because distributed-RPC bureaucracy (staged admissions, scheduling tickets, prevention causes, retry-epoch tables, and triple wire profiles) had been baked directly into on-disk sectors.

RusticOS needs a clean, scalable, crash-safe storage stack that supports multi-GiB files, disk-loaded executables, signed package rollback, and safe agent collaboration — without conflating filesystem layout with RPC protocol state machines.

**Decision:** Replace `RUSTFS1`/`Volume7` with a modular **Ring-3 VFS daemon** supporting three cleanly separated filesystem backends:

1. **Ring-3 VFS service:** Exposes standard namespace and file handles (`open`, `read`, `write`, `seek`, `stat`, `readdir`, `mkdir`, `unlink`, `rename`, `fsync`, plus explicit `snapshot`, `rollback`, and `clone` operations on CoW-capable mounts) over VMO-backed zero-copy IPC. Path/workspace confinement follows [ADR-0002](ADR-0002-authority-and-delegation.md) capability grants enforced at handle open/bind time.
2. **`RusticFS` (primary crash-safe Copy-on-Write filesystem):**
   - **Geometry & scaling:** 4 KiB blocks, extent-based allocation, B-tree directory and inode/extent indexing, supporting multi-GiB files, multi-TiB logical addressability, and arbitrary directory hierarchies (eliminating 256-node / 512 KiB / 64 MiB ceilings).
   - **Integrity & crash safety:** End-to-end **CRC32C or BLAKE3** checksums covering both metadata nodes and data extents; strict Copy-on-Write updates with flush-ordered **dual-superblock atomic root commits** so power loss at any block write cleanly mounts the last intact generation.
   - **O(1) workspace snapshots & instant rollback:** Because tree roots are immutable once committed, taking a workspace or system snapshot is an O(1) root-pointer reference copy. Agent sessions and package upgrades execute against snapshotted trees, allowing atomic commit, diff inspection, or instant rollback without storing RPC receipts or staging records inside disk sectors.
3. **`FAT32` and `tmpfs`:**
   - **`FAT32`** provides host-interchangeable volumes and UEFI boot-partition access using standard Linux/Windows/macOS disk tooling.
   - **`tmpfs`** provides fast, quota-bounded in-memory storage backed by VMOs for ephemeral caches, runtime sockets, and temporary build artifacts.

Amended on 2026-12-27 with [writable branches](#amendment-writable-branches-2026-12-27).

**Explicit removal:** `RUSTFS1` (v5), `Volume7` (V7), `crates/fs`, `crates/file-service`, `apps/file-server`, `tools/volume`, and the legacy V5/V7 host harnesses are removed in M0 (preserved permanently in Git tag `archive/pre-redesign-v7`, commit `b92e91e`).

## Alternatives and costs

| Option / Reference | Benefits | Costs / gaps | Choice |
| --- | --- | --- | --- |
| Continue simplifying `Volume7` (`archive/pre-redesign-v7`) | Already implemented and guest-tested | Baked-in 256-node / 512 KiB / 64 MiB geometry and admission/retention metadata require a ground-up format rewrite anyway | **Rejected**; retire cleanly in M0 |
| `ext2`/`ext4` only behind Ring-3 VFS | Standard Linux tooling (`mke2fs`, `e2fsck`, `debugfs`); fast initial bring-up | No native data checksums or O(1) CoW workspace snapshots; forces ad-hoc copy/backup logic for safe agent rollback and atomic package updates | Use `FAT32` for host interchange; build `RusticFS` for native CoW snapshots & integrity |
| Porting or copying ZFS / Btrfs / APFS / ReFS | Proven CoW B-tree + checksumming + O(1) snapshot designs ([Btrfs](https://btrfs.readthedocs.io/), [OpenZFS](https://openzfs.github.io/openzfs-docs/)) | Massive C codebases, license mismatches (GPL/CDDL/proprietary), and deep host-OS assumptions | **Design inspiration only**; implement a clean, minimal original Apache-2.0 `RusticFS` in pure Rust (`#![forbid(unsafe_code)]`) |

No third-party filesystem source is copied.

## Responsibilities and boundaries

- **Kernel (`kernel/`):** Knows nothing about `RusticFS`, `FAT32`, paths, or files. Provides only VMOs, IPC channels, capability handles, and Ring-3 hardware access for the `virtio-blk` / NVMe / AHCI driver.
- **Ring-3 block driver (`M1`):** Exposes multi-sector asynchronous read/write/flush over VMO rings.
- **Ring-3 VFS + filesystem crates (`M2`):** Pure `no_std`/`alloc` filesystem engines (`rusticfs`, `fat32`, `tmpfs`) with `#![forbid(unsafe_code)]`, mounted by a Ring-3 VFS service enforcing per-client capability roots and quotas.
- **`RBus` & Supervisor (`M3`):** Own agent grant lifecycles, audit logs, idempotency/retry semantics, and policy for when to create/commit/roll back `RusticFS` snapshots. Filesystem sectors never store RPC protocol state.

## Validation and evidence

- **Tier 1 (Host Rust tests, seconds):** Pure-Rust `RusticFS` B-tree, extent allocator, CRC32C/BLAKE3 corruption rejection, O(1) snapshot/clone/rollback invariants, and deterministic write/flush power-loss cut sweeps on an in-memory block device (replacing slow VM-per-cut Python loops).
- **Tier 2 (QEMU guest smoke suite, `<5 min` CI):** Mount real `RusticFS` and `FAT32` images over the Ring-3 `virtio-blk` driver, load and run ELF64 binaries from disk, verify multi-MiB file persistence across VM reboot, exercise O(1) snapshot + rollback, and verify checksum refusal on a corrupted block.

## Risks and review conditions

- **Format complexity creep:** `RusticFS` must stay strictly scoped to CoW blocks, extents, B-tree metadata, checksums, dual-root commits, and O(1) snapshots. Defer compression, deduplication, encryption-at-rest, and RAID until M2–M5 core milestones are complete.
- **Host tooling ergonomics:** Provide a compact, pure-Rust host CLI (`mkfs.rusticfs` / `fsck.rusticfs` / `inspect`) sharing the exact same `rusticfs` library crate so host image provisioning and verification stay fast and single-sourced.
- **Review trigger:** Revisit `RusticFS` space-amplification or write-barrier latency if M2/M3 workloads show unacceptable metadata overhead under QEMU or bare-metal NVMe.

## Amendment: writable branches (2026-12-27)

**Context.** An agent needs a place to work on real files, of any size and across reboots, without touching the user's copy until the user accepts the result. Staging changes in broker memory does not provide that, and it cannot notice edits made outside the broker.

**Decision.** `crates/rusticfs` can branch one folder. A branch is written like the live tree and costs only what it changes. It can then be merged, refreshed with newer live content, or dropped; a merge can be undone. The crate offers the mechanism. Who may create, review or merge a branch is policy, and stays with the broker under [ADR-0002](ADR-0002-authority-and-delegation.md).

| Property | Rule |
| --- | --- |
| Confinement | Only the branched folder is reachable. Symbolic links, `..`, renames and hard links that lead out of it fail. |
| What a merge compares | Inode records and directory entries of three trees: where the branch started, the branch, and the live tree. It does not matter who edited the live one, or through which service. |
| Merge and undo | One superblock commit, so everything or nothing, also after a power loss. Any conflict leaves both trees as they were. |
| Reviewed content | Every change gives the branch a new generation. A merge names the generation that was reviewed and does nothing if the branch has moved on. |
| Refresh | A file changed on both sides keeps the names the branch gave it, and its data if the branch wrote any. Each such case is reported. Conflicts between folders stop the refresh. |
| Space | A branch may own a tenth of the volume, and all of them together half. There can be 64, including merged ones kept for undo. |

**On-disk format.** It does not change. The two roots of a branch are entries of the snapshot table with reserved names, `~<branch>.<role>.<folder inode>`. The roles are `base` and `head` while it is open, `base` and `sealed` while it is frozen, and `before` and `after` once merged. RusticOS v5.0 and earlier mount, check and write such a volume, and list those entries as ordinary snapshots. If one of the two is deleted there, the other stays as an ordinary snapshot whose space can be reclaimed.

**Alternatives.** Copying the folder costs time and space for every task and still needs a way to merge. Recording edits in a log makes each read replay them and moves conflict detection to another component. A new on-disk structure would have prevented going back to the previous system slot.

**Validation.** `crates/rusticfs/tests/branches` covers isolation, confinement, limits, merging and undoing. It also compares long random histories with an independent model, and cuts the power at every write of a merge, a refresh and an undo. `fsck` checks the namespace of every branch, since any of them can become the live tree. Nothing in the guest uses branches yet: routing paths to them through the VFS service is separate work.
