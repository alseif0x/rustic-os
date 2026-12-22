<!-- SPDX-License-Identifier: Apache-2.0 -->

# `x86_64-unknown-rustic` Upstream `std::sys::pal::rustic` Mapping (`-Z build-std`)

Status: **Gate G1 PAL Specification (M13.2).**
Target spec: [x86_64-unknown-rustic.json](x86_64-unknown-rustic.json).
Reference implementation: [crates/rustic-std](../crates/rustic-std) + [crates/rustic-libc](../crates/rustic-libc) + [crates/sdk](../crates/sdk).

## Overview

RusticOS strictly separates kernel mechanism (`crates/abi` syscalls `0..=49`) from userspace product policy (`vfs-srv`, `net-srv`, `rbus-broker`, `compositor`). Upstream `std` compilation via `cargo +nightly -Z build-std=core,alloc,std --target targets/x86_64-unknown-rustic.json` maps every `library/std/src/sys/` Platform Abstraction Layer (PAL) module directly onto the verified `rustic-std` / `rustic-sdk` primitives without introducing Linux syscalls or ambient root authority into `kernel/`.

## Module-by-Module `std::sys` PAL Mapping

| Upstream `std::sys` Module | RusticOS Implementation | Underlying Kernel / Service Mechanism | Authority / Isolation Guarantee |
| --- | --- | --- | --- |
| `sys::alloc` | `rustic_sdk::memory::GlobalAllocator` | `MEMORY_MAP (21)` / `MEMORY_UNMAP (22)` / `MEMORY_QUERY (23)` | Per-process heap (`PROCESS_PAGES`) + combined heap/VMO (`MAX_PROC_MEMORY_PAGES`) quota |
| `sys::thread` | `rustic_std::thread::{spawn, JoinHandle, sleep, yield_now}` | `THREAD_SPAWN (30)` / `THREAD_EXIT (31)` / `THREAD_JOIN (32)` / `THREAD_YIELD (33)` / `THREAD_ID (34)` / `THREAD_SET_FS (35)` | Per-thread `IA32_FS_BASE` Variant-II `PT_TLS`, guard-paged stacks (`0x7000_0000..0x7F00_0000`), SMP scheduling |
| `sys::sync::{Mutex, Condvar, RwLock}` | `rustic_std::sync::{Mutex, Condvar, RwLock, Barrier, OnceLock}` | `FUTEX_WAIT (46)` / `FUTEX_WAKE (47)` | Zero busy-spinning; kernel wait queues wake on exact user address |
| `sys::time::{Instant, SystemTime}` | `rustic_std::time::{Instant, SystemTime, Duration, UNIX_EPOCH}` | `MONOTONIC_NS (44)` (calibrated TSC) / `WALL_NS (45)` (CMOS/RTC + optional SNTPv4) | Sub-millisecond monotonic floor + UTC wall clock |
| `sys::fs` | `rustic_std::fs::{File, OpenOptions, Metadata, FsTransport}` | Ring-3 `VfsClient` IPC + shared VMO to `apps/vfs-srv` (`RusticFS`/`FAT32`/`tmpfs`) | Scoped to capability-granted workspace roots; zero ambient `/` access |
| `sys::net` | `rustic_std::net::{TcpStream, UdpSocket, ScopedNetClient}` + `rustic_std::poll::{Poll, Token, Interest}` | Ring-3 IPC + VMO to `apps/net-srv` / `apps/rbus-broker` + `WAIT_SET (19)` | Default-deny `ADR-0002` `EgressPolicy`; zero raw kernel sockets |
| `sys::random` | `rustic_libc::rustic_getrandom` / `virtio-rng-drv` client | Capability-scoped entropy channel to `apps/virtio-rng-drv` | Never fabricated from timestamps; returns `EAGAIN` if unseeded |
| `sys::pal::os` & `stdio` | `rustic_sdk::runtime::{console_read, console_write, exit}` | `EXIT (2)` / `CONSOLE_READ (15)` / `CONSOLE_WRITE (16)` | Console authority explicitly granted by `supervisor` |
| C / POSIX FFI (`mozjs` / `swgl` / `harfbuzz`) | `crates/rustic-libc` (`malloc`, `W^X` `mmap`/`mprotect`, `pthread_*`, `clock_gettime`, scoped `fd`) | Strictly Ring-3 over `rustic-sdk` + `rustic-std` | Zero kernel changes; `PROT_WRITE \| PROT_EXEC` unconditionally denied (`EACCES`) |

## Reference `-Z build-std` Invocation (External Stage 2 Bring-Up)

```bash
# Requires rust-src component on nightly when building upstream std for Stage 2 Servo bring-up:
cargo +nightly build \
  --target targets/x86_64-unknown-rustic.json \
  -Z build-std=core,alloc,std,panic_abort \
  -Z build-std-features=panic_immediate_abort
```

Note: RusticOS core workspace CI remains pinned on stable Rust `1.98.1` (`#![no_std]` + `alloc` + `rustic-std` + `rustic-libc`) so all core checks and 26 UEFI QEMU `-smp 2` scenarios run deterministically without nightly toolchain drift.
