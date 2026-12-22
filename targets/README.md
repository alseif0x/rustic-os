<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Custom Target Specification (`x86_64-unknown-rustic`)

This directory holds the Rust compiler target specification for RusticOS Ring-3
userspace binaries: [x86_64-unknown-rustic.json](x86_64-unknown-rustic.json).

## Design Choices

- **Architecture & ELF ABI:** 64-bit little-endian x86_64 ELF (`llvm-target`:
  `x86_64-unknown-none-elf`), statically linked with `rust-lld`
  (`linker-flavor: "gnu-lld"`, `relocation-model: "static"`,
  `position-independent-executables: false`) to match the RusticOS static ELF64
  loader (`PT_LOAD` segments mapped below the Ring-3 stack guard).
- **Hardware Floating Point & SSE2 (`+sse,+sse2`):** Unlike Ring-0 kernel code
  (which compiles soft-float with no SIMD so interrupts never touch x87/XMM
  state), M1.1 added per-thread `FXSAVE64`/`FXRSTOR64` context switching in the
  kernel. Ring-3 applications on `x86_64-unknown-rustic` can safely use
  hardware SSE/SSE2 and floating-point arithmetic.
- **Red Zone (`"disable-redzone": false`):** Ring-3 threads execute on isolated
  64 KiB user stacks and transition to dedicated kernel `TSS.RSP0` stacks on
  interrupts and `SYSCALL` entries, so the standard SysV AMD64 128-byte user
  red zone is preserved across preemptions.
- **Panic Strategy (`"panic-strategy": "abort"`):** Matches the workspace
  release profile and avoids unwinding tables in Ring-3 binaries.
- **Operating System Tag (`"os": "rustic"`):** Distinguishes RusticOS native
  userspace targets from generic bare-metal `target_os = "none"`.

## How Guest Applications Build Today

Today, all RusticOS guest services and disk-resident applications (such as
`apps/supervisor`, `apps/shell`, `apps/vfs-srv`, `apps/virtio-blk-drv`,
`apps/disk-probe`, and `apps/edit`) build on stable Rust using the built-in
`x86_64-unknown-none` target together with `rustic-sdk`:

- `rustic-sdk` supplies the Ring-3 `_start` entry macro (`rustic_sdk::entry!`),
  a kernel-backed `#[global_allocator]` (`rustic_sdk::memory`), IPC endpoints,
  VMO handles/mappings, threads (`IA32_FS_BASE`), and the high-level
  `rustic_sdk::vfs::VfsClient` client.
- No nightly `-Z build-std` flag is required for normal workspace builds or CI.

## Path to a Full Rust `std` Port

`targets/x86_64-unknown-rustic.json` is the stepping stone for a future
`std::sys::pal::rustic` port built with `cargo -Z build-std=core,alloc,std
--target targets/x86_64-unknown-rustic.json`:

1. **Allocator (`std::alloc`):** Backed by `rustic_sdk::memory` (`MEM_MAP` /
   `MEM_UNMAP` / `MEM_QUERY`).
2. **Threads & TLS (`std::thread`, `thread_local!`):** Backed by M1.1
   `THREAD_SPAWN` / `THREAD_EXIT` / `THREAD_YIELD` / `THREAD_SET_FS`
   (`IA32_FS_BASE`), plus future `PT_TLS` loader support before flipping
   `"has-thread-local": true`.
3. **Filesystem & I/O (`std::fs`, `std::io`):** Backed by
   `rustic_sdk::vfs::VfsClient` over Ring-3 IPC + shared VMO to `vfs-srv`, and
   `CONSOLE_READ` / `CONSOLE_WRITE` / `CONSOLE_WAIT` for stdio.
4. **Process Spawning (`std::process`):** Backed by `supervisor` IPC
   (`EXEC_VMO`, `POLL_CHILD`, `WAIT_CHILD`, `KILL_CHILD`).
5. **Time (`std::time`):** Backed by `CLOCK` monotonic ticks.
