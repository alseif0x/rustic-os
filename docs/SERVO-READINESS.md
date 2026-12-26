<!-- SPDX-License-Identifier: Apache-2.0 -->

# Stage 2 Servo Integration Readiness Gate

Status: **M73 OS substrate, native Ring-3 self-hosting C-to-ELF64 compiler (`apps/rcc` + signed `rcc-toolchain.rpkg`), `rustic-std-pal` v2 (`PAL_ABI_VERSION = 2` with capability-scoped `std::process`), and Stage-2 freestanding C11 ELF64 Ring-3 execution verified (`G1`–`G4` RusticOS primitives delivered; upstream Servo/SpiderMonkey build remains external Stage 2 work).**
Traceability: [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md), [Architecture v2](ARCHITECTURE-V2.md) (Pillar 6 / M5), and web contract cases `W1–W5` in [requirements-v0.1.md](requirements-v0.1.md).

## Current Delivery Boundary

- **Stage 1 (delivered in M5):** RusticOS delivers a real, locally executed, process-per-tab isolated native Rust browser (`crates/web` + `/bin/browser-tab.elf`) operating strictly inside kernel-authenticated `ADR-0002` `RBus` grants (`service:net` and `service:ui` only; zero direct VFS, device, or raw socket authority). Stage 1 satisfies web contract cases **W1–W5** (`HTML/CSS`, trilingual `Unicode`, sandboxed `JS`, labeled `GET`/`POST` `Forms`, and TLS 1.3 `HTTPS` certificate verification) over the Ring-3 semantic-first UEFI GOP compositor (`crates/ui` + `apps/compositor`).
- **Stage 2 (future milestone — NOT implemented in M5):** Adopting **Servo** as a full-featured modern web engine remains a post-M5 milestone. Servo MUST NOT be integrated by distorting kernel capability boundaries, shipping a Linux binary compatibility shim in the kernel, or waiving isolation guarantees.

## Historical Preflight Baseline

The archived `Servo v0.5.0` preflight (`archive/pre-redesign-v7`, commit `b92e91e`, cited in [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md)) measured a **134 MiB** dynamically linked Linux PIE executable depending on `ld-linux`, `libstdc++`, GLib, Fontconfig, HarfBuzz/FreeType, ICU, SpiderMonkey, and GStreamer. Every requirement below closes a concrete substrate gap identified by that baseline.

## 1. `x86_64-unknown-rustic` Full `std` Target Requirements

Stage 1 binaries compile as `#![no_std]` + `alloc` against `rustic-sdk`. Servo and its crate graph (`stylo`, `script`, `net`, `webrender`, `ipc-channel`, `tokio`/`rayon`) require a complete `std` implementation for `x86_64-unknown-rustic` layered over RusticOS user services:

| `std` Subsystem | Required Primitives | Current M13 Substrate | Remaining External Stage 2 Work |
| --- | --- | --- | --- |
| **Threads, Sync & TLS** | `std::thread::spawn`/`join`, `Mutex`, `RwLock`, `Condvar`, futex-style park/unpark, ELF `PT_TLS` / `#[thread_local]` | M7 true SMP scheduler + kernel `FUTEX_WAIT`/`FUTEX_WAKE` + M8.1 Variant-II `PT_TLS` per thread + M8.2 `rustic_std::{thread, sync}` (`Mutex`, `Condvar`, `RwLock`, `Barrier`, `OnceLock`, closure `spawn`, timed `sleep`) + `"has-thread-local": true` + M13.2 `targets/pal-rustic-std.md` PAL mapping | Hook `targets/pal-rustic-std.md` into upstream `library/std/src/sys/pal/rustic` (`-Z build-std`) when building Servo |
| **Networking (`std::net`)** | `TcpStream`, `TcpListener`, `UdpSocket`, `ToSocketAddrs`, non-blocking poll (`mio`-equivalent) | Isolated Ring-3 `net-srv` (IPv4/IPv6/DHCPv4/SNTPv4/UDP/DNS `A`+`AAAA`/TCP/TLS 1.3 + `DEFLATE`/`gzip`/Cookies) over `RBus` + M13.2 non-blocking `rustic_std::net::{TcpStream, UdpSocket}` and `WAIT_SET`-backed `rustic_std::poll::{Poll, Token, Interest, Events, Source}` | Add `mio` platform backend glue pointing at `rustic_std::poll::Poll` when building Servo/tokio |
| **Filesystem (`std::fs`)** | `File`, `OpenOptions`, `ReadDir`, `Metadata`, temp dirs (scoped cache/profile dirs only) | Ring-3 `vfs-srv` (`RusticFS` CoW + ChaCha20-Poly1305 encryption + live `FAT32` + `tmpfs`) + M8.2 capability-scoped `rustic_std::{fs, io}` + M13.3 `rustic_libc::FdTable` | Wire into upstream `std::fs` PAL for explicitly granted per-profile VFS roots |
| **Time (`std::time`)** | Monotonic `Instant` (sub-millisecond precision), `SystemTime` (wall-clock UTC epoch), sleep/timers | M7 calibrated sub-ms TSC (`MONOTONIC_NS`) + hardware CMOS/RTC UTC (`WALL_NS`) + M8.2 `rustic_std::time` + M12.1 RFC 4330 SNTPv4 client (`net.ntp`) + M13.3 POSIX `clock_gettime` | Optional continuous background NTP slew daemon |
| **IPC & Process** | Multi-process `ipc-channel` / shared memory for Servo constellation ↔ content processes | Kernel VMOs + IPC endpoints + `SPAWN_ELF_VMO` + M12.2 per-process VMO/heap OOM quotas + M13.1 `MAX_BYTES = 128 MiB` (`32_768` pages, `65_536` relocations) + live `#PF` demand-paged read-only `PT_LOAD` over refcounted `SharedTextCache` + **M73 `rustic-std-pal` v2 (`PAL_ABI_VERSION = 2`)** capability-scoped `process::{Command, Child, ExitStatus, Output, ProcessSpawner}` & `os::{temp_dir, home_dir, join_paths}` | Build upstream `ipc-channel` transport adapter over kernel IPC + VMO handles |
| **Narrow C/POSIX Shim & Self-Hosting Compiler** | `malloc`/`calloc`/`realloc`/`free`, `W^X` `mmap`/`munmap`/`mprotect`, `pthread_mutex`/`cond`, `clock_gettime`, `getrandom`, scoped FDs, native compiler | M13.3 `crates/rustic-libc` (`#![no_std]`, strict `W^X`, fail-closed capability `getrandom`) + M29.3 freestanding C11 ELF64 (`examples/c11-smoke/main.c`) + **M73 native Ring-3 self-hosting C-to-x86_64-ELF64 compiler** (`apps/rcc` -> `/bin/rcc.elf`, shell `cc`/`rcc` CLI, Ed25519-signed `rcc-toolchain.rpkg`, `rustic_libc.h` v3 `puts`/`putchar`/`atoi`) compiling and executing strict W^X ELF64 binaries inside RusticOS Ring 3 | Cross-compile C++17 `libc++` + SpiderMonkey (no-JIT interpreter config) against `rustic-libc` |
| **Display & Surface Submission** | Offscreen ARGB surface submission (`swgl`/WebRender) into compositor preserving `RBus` semantic UI | M11.5 `apps/virtio-gpu-drv` 2D scanout + M13.4 `UI_OP_PRESENT_SURFACE` (`ui.present_surface` / `ui surface-demo`) presenting VMO-backed little-endian `0xAARRGGBB` surfaces with owner isolation while preserving `win.tree` and bounded `ui.capture` | Wire Servo WebRender `swgl` framebuffer output to `ui.present_surface` + DOM accessibility bridge to `ui.set_scene` |

## 2. Narrow C / C++ / POSIX Userspace Shim Requirements

Servo links several non-Rust native libraries. These MUST remain strictly inside Ring-3 userspace (never in `kernel/`):

- **SpiderMonkey (`mozjs`):** Requires C++17 runtime (`libc++`/`libstdc++`), `libc` (`malloc`/`free`/`mmap`/`mprotect` with `W^X` transitions or JIT-disabled interpreter mode), `pthread` mutex/condvar/TLS, `setjmp`/`longjmp`, and atomic intrinsics. *Policy gate:* JIT compilation (`W^X` executable anonymous mappings) requires an explicit security review; initial Stage 2 bring-up should target SpiderMonkey's interpreter/no-JIT configuration first to preserve strict kernel `W^X`.
- **Text Shaping & Fonts (HarfBuzz, FreeType, Fontconfig or Rust-native replacement):** Requires `libc` file/memory shims or replacing Fontconfig discovery with a deterministic RusticOS font-catalog service over `RBus`, paired with bundled permissively licensed TrueType/OpenType fonts covering Latin, Greek, and CJK (`W2`).
- **Unicode & Internationalization (`ICU4C` / `ICU4X`):** Either provide minimal `libc` data-file mmap support for ICU data bundles or align with Servo's ongoing `ICU4X` pure-Rust migration to avoid C++ ICU bloat.
- **Media / Image Decoders:** Prefer Servo's Rust-native image decoders (`png`, `jpeg`, `webp`) and build with GStreamer disabled until a dedicated Ring-3 audio/media service exists.

## 3. GPU & Compositor Path (`virtio-gpu` / Software WebRender)

- **Current M5 baseline:** Ring-3 semantic-first compositor (`apps/compositor`) renders 2D surfaces and embedded Unicode glyphs onto a UEFI GOP linear framebuffer (`32-bit BGRX/RGBX`), exposing semantic trees and bounded authorized capture on `RBus`.
- **Stage 2 rendering path:**
  1. **Phase 2a (Software WebRender + `swgl`):** Run WebRender's software rasterizer (`swgl`) inside a dedicated Ring-3 compositor/render process blitting damage rectangles into `virtio-gpu` 2D scanouts (with UEFI GOP fallback). Requires no host 3D acceleration and stays verifiable on QEMU `q35` + TCG/KVM CI.
  2. **Phase 2b (Hardware / VirGL acceleration, optional):** Add `virtio-gpu` 3D (`virgl`) or bare-metal GPU command submission only after Phase 2a passes W1–W5 deterministically, keeping software fallback mandatory.
- **Semantic tree preservation:** Stage 2 Servo integration MUST bridge Servo's accessibility/DOM tree back onto RusticOS's `RBus` semantic UI contract (`ui.tree`, `ui.action`, bounded `ui.capture`) so human operators and agents retain non-visual structured control.

## 4. Memory & ELF Loader Budgets

- **RAM profile:** Stage 2 Servo requires the integrated **2048 MiB** memory profile (already supported by RusticOS's 16 GiB physical frame bitmap in M1/M4; the 256 MiB / 512 MiB restricted profiles continue to declare degradation to Stage 1 native browser per `R10`).
- **Large ELF & PIE loading (upgraded in M13.1):**
  - Kernel `kernel/src/process/elf.rs` now admits up to **`MAX_BYTES = 128 MiB`**, **`MAX_PAGES = 32_768`**, and **`MAX_RELOCATIONS = 65_536`** with `ET_DYN` PIE relocation (`PT_DYNAMIC` / `R_X86_64_RELATIVE`), `PT_TLS`, and live `#PF` demand-paged read-only `PT_LOAD` mapping over `SharedTextCache` (sharing cached read-only frames across concurrent sibling processes while preserving strict `W^X` and `NX`).
- **Per-tab memory quotas (enforced in M12.2):** Kernel enforces explicit per-owner VMO (`MAX_VMO_PAGES_PER_OWNER = 2048`) and combined heap+VMO (`MAX_PROC_MEMORY_PAGES = 5120`) frame quotas so a single misbehaving tab fails with `Error::Full` without impacting the compositor, shell, or sibling tabs.

## 5. Objective Go / No-Go Criteria for Starting Stage 2

Stage 2 Servo integration is **NO-GO** until ALL criteria below are demonstrated with reproducible Tier 1 and Tier 2 QEMU evidence:

| # | Gate | Objective Pass Criterion |
| --- | --- | --- |
| **G1** | **`x86_64-unknown-rustic` `std` toolchain** | Multi-threaded `std` binary (`std::thread`, `Mutex`, `Condvar`, `#[thread_local]`, `std::fs`, `std::net`, `std::time`) compiles via upstream/documented Rust target spec and passes live `-smp 2` QEMU tests with zero frame leaks. |
| **G2** | **Large PIE + shared text VMOs** | Kernel + supervisor load and execute a `>= 64 MiB` PIE ELF64 binary from `RusticFS` with shared read-only code mappings across 2 concurrent processes under the `2048 MiB` profile and clean frame reclaim on exit. |
| **G3** | **Narrow Ring-3 C/C++ shim** | Standalone `mozjs` (SpiderMonkey) evaluation smoke binary compiles for `x86_64-unknown-rustic` with zero kernel modifications and executes bounded JS inside an unprivileged Ring-3 process preserving strict `W^X`. |
| **G4** | **Display & WebRender substrate** | Ring-3 `virtio-gpu` (or GOP-backed) compositor renders a `swgl` offscreen surface into a compositor window while maintaining `RBus` semantic tree inspection and bounded authorized capture (`D1`). |
| **G5** | **Isolation & authority parity** | Servo content process runs without ambient VFS, device, or raw-socket handles, enforces `net-srv` default-deny egress + TLS 1.3 verification (`W5`), and passes the full `W1–W5` live fixture suite in `mode=desktop` without regressing Stage 1 or CI wall-time budgets (`< 5 min` PR CI for core suite; dedicated Tier 3 / 2048 MiB job for Stage 2). |
| **G6** | **Manual-first recovery** | Killing or crashing a Servo tab process leaves the compositor, shell, and sibling tabs operational with zero leaked kernel frames, VMOs, or IPC channels. |

Until **G1–G6** are green, RusticOS ships and maintains the **Stage 1 native Rust browser** (`crates/web` + `/bin/browser-tab.elf`) as its verified local browser implementation.
