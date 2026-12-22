<!-- SPDX-License-Identifier: Apache-2.0 -->

# Native Rust SDK and application manifest

> **Architecture v2 note (2026-12-22):** This document records the verified M0 `no_std` SDK (`crates/sdk/`) and schema v2 binary manifest used by `apps/sdk-probe`, `apps/supervisor`, and `apps/shell`. Pre-redesign file-service, admission, scheduling, and lifecycle-negotiation client bindings were retired in M0 (preserved in `archive/pre-redesign-v7`, `b92e91e`). In **M2**, RusticOS adds a full `x86_64-unknown-rustic` `alloc`/`std` userspace target and disk-loaded ELF64 execution ([ARCHITECTURE-V2.md](ARCHITECTURE-V2.md)).

Implemented for #11 on the R0 single-CPU x86_64 target. This is an allocation-free native application SDK over process ABI 1.0, IPC extension 1 and block extension 1, not a POSIX environment. [Process ABI](PROCESS-ABI.md), [IPC](IPC.md) and [loader limits](PROCESSES.md) remain authoritative.

## Boundaries and available API

| Component | Responsibility |
| --- | --- |
| `crates/abi` | Independent `no_std`, unsafe-free constants and manifest parser |
| `crates/sdk/src/arch.rs` | The single guest instruction boundary, synchronous INT 0x80 |
| `crates/sdk/src/startup.rs` | Entry macro, version check and exit on return |
| `crates/sdk/src/process.rs` | Version queries, identity, bounded integer diagnostics and exit |
| `crates/sdk/src/ipc/` | Owned fixed-size message encoding and endpoint send/receive/wait/close |
| `crates/sdk/src/block/` | Scoped disk geometry, copied request submission, result collection, wait/cancel/close |
| `apps/sdk-probe/` | Separate native IPC & heap executable; imports only the public SDK |
| `apps/supervisor/` | Lean v2 bootstrap supervisor launching `shell` and serving minimal control IPC |
| `apps/shell/` | Lean v2 interactive serial shell (`help`, `echo`, `ps`, `uptime`, `exit`) |
| `tools/application.py` | Host build and strict TOML-to-binary manifest encoding |
| `kernel/src/process/runtime/application.rs` | Trusted admission before process allocation; used by the acceptance launcher |

The kernel depends on shared ABI contracts, never on the SDK. The test image embeds the independently linked ELF as opaque bytes; it does not link application Rust code as kernel functions. Runtime SDK calls are exposed only for `x86_64-unknown-none`; host tests exercise portable encoding and parsing without executing host INT 0x80.

`entry!(run)` accepts a function `fn(u64, u64, u64) -> u64`. The trusted launcher supplies RDI/RSI/RDX integers and a 64 KiB private stack with a guard page. The startup code clears the direction flag and calls Rust with the correct stack alignment; it checks both ABI versions before calling the application. Returning invokes EXIT. The example panic handler exits with 127; startup version mismatch exits with 126.

`process::report` is the existing eight-value integer diagnostic facility, not text output. `Endpoint::from_bootstrap` wraps a token without granting anything; the kernel validates owner, lifetime and rights on every operation. There is no public create/transfer-channel or kill-by-PID call.

Messages own 88 bytes of storage and expose at most 64 payload bytes. Outbound sender is zero; receive validates size, version, opcode and the kernel-supplied nonzero sender. Replies use a new message with the original correlation. Re-sending a received message directly is rejected because its sender field is populated. Receive is nonblocking; wait blocks for readiness and may return cancellation or closure. Close is explicit and consumes the wrapper; process exit remains the cleanup backstop. Handles are local tokens, not transferable authority when copied as integers.

## Memory and runtime limits

Rust `core`, stack variables, static data, slices and fixed arrays are available. Image segments retain the loader's R/RX/RW permissions. #49 adds the explicit bounded heap described below; the SDK still has no `GlobalAlloc`, `alloc` crate, `std`, networking, threads, TLS, floating point or SIMD support. It does not publish placeholders for those functions. The pinned target avoids a red zone and SIMD. Do not add dependencies that require a runtime the OS has not implemented.

## Bounded dynamic memory

Memory is explicit and owned, never ambient. Three responsibilities stay separate: the kernel owns frames and page tables, `memory::raw` is the typed syscall boundary, and `memory::allocator` is pure block policy inside one byte region. `memory::Heap` is the guest object that owns a run of mapped pages and delegates to both; the bytes in a block belong to the caller.

```rust
use rustic_sdk::memory::{Heap, raw::{self, Query}};
let limit = raw::query(Query::PageLimit)?;      // kernel policy, never assumed
let mut heap = Heap::reserve(1, true)?;         // one MAP of zeroed pages
let block = heap.alloc(1024, 64)?;              // first fit, 64-byte aligned
heap.bytes_mut(&block)?.fill(0xa5);
heap.grow(3)?;                                  // MAP directly after the end
heap.free(block)?;
let released = heap.shrink_trailing()?;         // UNMAP whole idle tail pages
// Dropping the heap unmaps everything it still holds.
```

`Heap::reserve` performs exactly one `MAP`; `grow` maps at the address right after the current end and returns the kernel's refusal unchanged, because the heap never relocates. `shrink_trailing` unmaps only whole trailing pages that hold no live block. `Drop` releases the rest; process exit remains the backstop. A read-only reservation carries no allocator, since bookkeeping lives inside the region, and answers every allocation call with `ReadOnly`.

A block handle is checked against the allocator on every use and carries no authority of its own. Each block header holds three words: its own total size, the total size of the block before it, and one word packing the free/used marker with the generation of the allocation that occupies the block, taken from a counter that never reissues a value in one region. A handle records that generation, so a copy left over from a released allocation is refused as `Unowned` even after the same address and size have been handed out again; freeing an allocation invalidates every copy of its handle at once.

Window base, window size and the per-process page limit are kernel policy, read with `raw::query` and never hardcoded in the SDK. Pages arrive zeroed and are never executable. There is no swap, no shared or cross-process mapping, no relocation, no implicit growth, no thread safety and no `unsafe`-free access to a block from another process.

| Error | Reported when |
| --- | --- |
| `Map(Size)` | `pages` is zero or above the per-process limit |
| `Map(Address)` | an explicit address is misaligned, outside the window or not free |
| `Map(Invalid)` | unknown flags, a partial release, or an unknown query selector |
| `Map(Full)` | the per-process budget or the frame pool is exhausted; nothing was mapped |
| `Alloc(Request)` | zero size, or an alignment that is not a power of two or exceeds 4096 |
| `Alloc(Empty)` | the region has no free byte left |
| `Alloc(Exhausted)` | free bytes remain, but no single run fits the size and alignment |
| `Alloc(Unowned)` | the address is outside the region, is not the start of a live block, or is a stale handle whose allocation was released and whose address has been reused |
| `Alloc(DoubleFree)` | the address lies inside a block that is already free |
| `Alloc(Region)` | the byte range cannot carry the bookkeeping the operation needs |
| `ReadOnly` | the run was mapped read-only, so it holds no allocator |

`Heap::stats` returns one snapshot: `capacity`, `used`, `free`, `largest_free`, `peak_used` and `blocks`. Accounting is exact and `used + free == capacity` always holds; `used` includes each block's header and its alignment padding, so a caller can see fragmentation instead of guessing it. `Exhausted` with a non-zero `free` is fragmentation and is deliberately distinct from `Empty`.

Host tests in `crates/sdk/tests/memory.rs` drive the same policy code over a plain byte buffer: alignment, reuse, coalescing, fragmentation, double free, foreign and stale handles, region growth and truncation. They demonstrate nothing about mapping, page permissions or reclamation. Guest evidence comes from the kernel probe fixture, below.

`apps/sdk-probe` exercises alignment, reuse, zeroing, per-process budget refusal, and full page reclamation inside `BootMode::Ok`. In M2, `x86_64-unknown-rustic` replaces manual bounded heaps with standard Rust `alloc`/`std` over VMOs ([ARCHITECTURE-V2.md](ARCHITECTURE-V2.md)).

Higher-level service clients (VFS/`RusticFS` in M2 and `RBus` in M3) will be added cleanly above the M1 VMO/IPC substrate ([ADR-0005](architecture/ADR-0005-vfs-and-rusticfs-cow.md), [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md)); legacy file-service client modules were retired in M0 and archived in `archive/pre-redesign-v7` (`b92e91e`).

## Manifest schema 2

The editable descriptor is [app.toml](../apps/sdk-probe/app.toml). The host encoder rejects unknown fields, unsupported versions, paths, duplicate/unknown requests and malformed versions before compiling. It derives the artifact digest from the compiled ELF. Text input is limited to 4096 bytes.

The kernel independently parses exactly 128 bytes with explicit little-endian decoding and checks the full ELF byte digest before allocating process memory. No Rust struct layout, references, padding or pointers cross this boundary.

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 8 | Magic `RUSTAPP\0` |
| 8 | 2 | Manifest schema, 2 |
| 10 | 2 | Total length, 128 |
| 12 | 4 | Required process ABI, 65536 (1.0), exact match |
| 16 | 2 | Required IPC extension, 1, exact match |
| 18 | 6 | Application major/minor/patch, three u16 integers |
| 24 | 8 | Capability requests: bit 0 IPC, bit 1 diagnostic, bit 2 block, bit 3 console, bit 4 supervisor control; unknown bits rejected |
| 32 | 32 | Application identity |
| 64 | 32 | Executable filename, ending in `.elf` |
| 96 | 32 | SHA-256 of the exact executable bytes |

Names contain 1–31 ASCII bytes, start with a lowercase letter, and otherwise allow lowercase letters, digits, dot, underscore and hyphen. A terminating zero and all-zero remainder are required. Executable names are single filenames; slash and directory traversal paths cannot enter the descriptor.

Admission rejects a mismatch between the manifest's executable name and the trusted launcher's selected name, a mismatched executable digest, unavailable requests, invalid manifest/ABI versions and invalid ELF before execution. The digest binds a manifest to exact bytes; it is not a signature and does not authenticate a publisher. Identity and version remain descriptive metadata, and the manifest does not grant capabilities or provide an installation system.

**Requests never grant authority.** The caller supplies the available feature set for admission and must separately provision actual handles. The test launcher creates an endpoint for each process and supplies its token. Diagnostics are already a bounded ambient syscall; the diagnostic request states a requirement, not a new per-app enforcement mechanism. [ADR-0002](architecture/ADR-0002-authority-and-delegation.md) defines the active authority model carried into M3 `RBus` ([ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md)).

## Build and run the example

From the repository root in the pinned Ubuntu 24.04 environment:

```sh
source ~/.cargo/env
python3 tools/application.py
# Outputs: target/native/{sdk-probe,supervisor,shell}.elf and {app,supervisor,shell}.manifest

cargo xtask check
python3 -m unittest discover -s tools/tests -v
python3 tools/boot.py run --mode ok
```

The image builder compiles the M0 native applications first, then builds the kernel with `RUSTIC_APPLICATION_DIRECTORY` set explicitly. No nested Cargo invocation runs in the kernel build script. `cargo xtask check` compiles and lints all three guest applications before checking the boot image.

The app linker script emits a static ET_EXEC with separate PT_LOAD segments at 0x400000. No ELF parser relaxation was required. The observed release executable for `sdk-probe` is ~25 KiB with Rust 1.98.1 (not a fixed format requirement). The M0 loader enforces its 1 MiB file, 256-page process and W^X limits until M1/M2 introduce dynamic VMOs and disk-loaded ELF64 execution.

To create another M0 native application, follow `apps/sdk-probe`'s Cargo package, linker script, entry function and panic handler, add it to the workspace, and extend `tools/application.py`. In M0, the builder packages three applications: `sdk-probe`, `supervisor`, and `shell`. Disk-based discovery, signed packages, and `std` execution arrive in M2–M4 ([ARCHITECTURE-V2.md](ARCHITECTURE-V2.md)).

The example runs two instances with opposite roles. They verify identity, reject an oversized payload and invalid handle, exchange four correlated requests/replies with authenticated sender IDs, close their endpoints and report completion. Malformed example roles or peer identities return a nonzero exit code.

## Acceptance and provenance

The guest acceptance asserts twelve admission failures: eight corrupted fields, truncated manifest, wrong executable selection, unavailable requests and invalid ELF. None leaks frames. Two independent SDK applications then execute in ring 3, verify four exchanges and four parameter rejections in total, exit successfully and release every process frame, channel and handle. Serial output includes `RUSTIC SDK verified=1`, executable size, peak simultaneously allocated process frames and before/after free frames.

Each application also runs the bounded-memory phase in ring 3: it queries the limits, reserves one page, reuses a released block, grows the run and writes and re-reads every byte of the freshly mapped pages, shrinks the idle tail again, is refused a growth past the per-process limit and keeps working, is refused an unmap of a run it does not own, and finally releases everything. Because the fixture retains only the last integer a process reports, the phase packs its findings into one tagged report word; the layout is documented in `apps/sdk-probe/src/heap.rs` and is a fixture detail, not an ABI. The kernel decodes both words, requires them to agree and adds `heap_limit`, `heap_peak_pages`, `heap_peak_bytes`, `heap_full=1`, `heap_reuse=1`, `heap_zeroed=1`, `heap_guarded=1` and `heap_final_pages=0` to the record. Unchanged `free_before`/`free_after` after both processes exit is the reclamation evidence.

Both direct and isolated suites require the complete SDK summary, in addition to existing process, IPC, memory and interrupt acceptance. Host regression tests reject missing, duplicated or incomplete evidence. At #11 acceptance there were 33 Rust and 22 Python tests, with 13 VM and 17 executor scenarios. SDK checks remain inside `ok`; [block storage](BLOCK.md) expands the current suites.

Direct image metadata records the application ELF and manifest hashes as well as the containing kernel/image hashes. The isolated executor builds from an exact revision, exports bounded application/manifest artifacts and records their hashes. The separate trusted boot worker executes the resulting kernel; a successful compiler output alone is insufficient. Published revision and CI evidence are recorded in [#11](https://github.com/alseif0x/rustic-os/issues/11).

External dependencies remain the pinned host Rust/compiler/linker, Python, Limine, QEMU and OVMF described in [the inventory](dependencies.md). No new third-party crate, code template or runtime was introduced. The SDK and applications are original Apache-2.0 code. Compiler, linker and VM run on the host; the application instructions run inside RusticOS. Review was performed by the implementing agent, without an independent audit.

## Bounded block client

`block::Device` wraps a scoped M0 block handle (`from_bootstrap` wraps the token without granting rights). Query the independent block wire version with `Device::version()`. `read`, `write` and `flush` return a request ID after admission; `wait(id)` yields until completion, and `result()` copies and consumes the retained result. Check completion status/effect as well as syscall success. Write admission snapshots exactly 512 bytes, so the source slice need not live until completion. Read buffers are supplied only during collection.

`cancel(id)` returns true only for cancellation before device submission; false means too late and requires reading the actual result. Closing a handle consumes the wrapper but does not roll back submitted writes. Errors, byte layouts, quotas, scope, and resource recovery are specified in [BLOCK-ACCESS.md](BLOCK-ACCESS.md).

Pre-redesign file-service RPC, admission, scheduling, and lifecycle-negotiation SDK sections were removed in M0 and remain preserved in `archive/pre-redesign-v7` (`b92e91e`).
