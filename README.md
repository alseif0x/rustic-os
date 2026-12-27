<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS v5.0 — "Aurora Forge"

**An independent Rust operating system built from first principles for both people and AI agents.**

[![CI](https://github.com/alseif0x/rustic-os/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/alseif0x/rustic-os/actions/workflows/check.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release: v5.0](https://img.shields.io/badge/release-v5.0%20%28M0%E2%80%93M94%29-E8703A.svg)](https://github.com/alseif0x/rustic-os/releases/tag/v5.0)
[![Target: x86_64 UEFI](https://img.shields.io/badge/target-x86__64%20UEFI-555.svg)](docs/BARE-METAL-GUIDE.md)

[Architecture v2](docs/ARCHITECTURE-V2.md) · [Agent System](docs/AGENT-SYSTEM.md) · [Roadmap v4.0](docs/ROADMAP-V4.md) · [Roadmap v3.0](docs/ROADMAP-V3.md) · [Bare-Metal Guide](docs/BARE-METAL-GUIDE.md) · [External App SDK](docs/EXTERNAL-SDK.md) · [Get Started](#get-started) · [Contribute](CONTRIBUTING.md)

RusticOS is an independent `x86_64` UEFI operating system written in `#![no_std]` Rust (72 workspace members, ~350k+ Rust LOC) where humans and AI agents operate the exact same first-party capabilities through typed, authority-checked `RBus` interfaces. **Every capability works 100% manually and offline without AI or internet access**; agent delegation is built atop persistent `RusticFS` CoW folder branches, mandatory finite-TTL agent sessions, fail-closed `/etc/agents/policy` rules, exact-content SHA-256 approvals, hardware-only compositor Trusted System Prompts, isolated mission runs, and tamper-evident chained audit logs.

## Highlights in RusticOS `v5.0` (`M0`–`M94`)

| Subsystem | Verified Capabilities in `v5.0` |
| :--- | :--- |
| **Hardened Capability Microkernel & Hypervisor v2** | Dynamic **256 GiB** HHDM physical RAM bitmap, **64 MiB** kernel heap ceiling, RAM-proportional process quotas, **SMEP/SMAP/UMIP**, **XSAVE64/AVX**, Ring-3 PIE/stack/heap ASLR (`RDRAND`+`RDTSC`), native `x2APIC` + fine-grained SMP locking + per-CPU idle `HLT`, **multi-DRHD per-driver Intel VT-d IOMMU** (`DOMAIN_ID 2..=17`) + AMD-Vi `IVRS` parser, pure-Rust **ACPI 6.5 AML interpreter** + HWP/S3 power modes + TPM 2.0 CRB/TIS & PCR0 sealing, hardware PTE `MEMORY_PROTECT`, OS-agnostic Ring-0 `SET_SYSCALL_TRAP`, and Ring-0 **Hypervisor ABI v2** (Intel VT-x `VMRESUME`/IRQ injection/Unrestricted Guest/`VM_MAP_PCI_BAR` + AMD-V `SVM`/`NPT`) |
| **Universal Ring-3 Drivers & Linux Driver Micro-VM** | `#![forbid(unsafe_code)]` Ring-3 drivers: `nvme-drv` (`4Kn`, multi-NS, `CAP.TO`, `DSM`/TRIM), `ahci-drv` (`TRIM`), `e1000e-drv` (`I219`/`I225`/`I226`), `rtl8169-drv` (`RTL8125/8125B` 2.5GbE), `xhci-drv` (HID Report Descriptor parser, Mass Storage, `UAC 1.0`, `CDC-ECM`/`NCM`/`RNDIS`/`RTL8152`/`AX88179`), `i2c-hid-drv` (`PNP0C50`), `ps2-drv`, full-duplex `hda-drv` & `virtio-snd-drv` (bidirectional PCM audio capture + 4-ch playback), `virtio-gpu-drv` (dynamic resolutions, VSync, Gallium `VirGL` 3D pipeline + honest 2D fallback), and **`driver-vm-srv`** (Linux Boot Protocol `bzImage` loader + OASIS VirtIO 1.2 MMIO `virtio-net`/`virtio-console` + bidirectional Wi-Fi L2 data plane & Bluetooth 5.x H4 HCI codec) |
| **Crash-Safe CoW `RusticFS` & Dual-Boot GPT** | 4 KiB CoW B+Tree with Castagnoli CRC32C, **1 MiB LRU block cache**, **symlinks & hardlinks**, NVMe/AHCI **TRIM**, file-backed `mmap`, dual superblocks, O(1) snapshots/diff/rollback, `FAT32` + `tmpfs`, ChaCha20-Poly1305 encrypted `/vault`, persistent per-user profiles & keyrings, Ed25519-signed atomic `.rpkg` packages, and **Non-Destructive Dual-Boot GPT Installer v2** |
| **Dynamic Linking, Self-Hosting & Linux Binary Sandbox** | Kernel `PT_INTERP`/`PT_PHDR`/`PT_GNU_RELRO` + SysV `AT_*` auxv + `#![forbid(unsafe_code)]` ELF64 dynamic linker **`/lib/ld-rustic.so`** (`dlopen`/`dlsym`/`dlclose`); **`rustic-std`** (`HashMap`/`HashSet`/`env`) + **`rustic-std-pal` v3** + `/bin/std-smoke.elf`; real `pthread_create`; typed **self-hosting Ring-3 C compiler `rcc` v2** (structs, pointers, arrays, `#include`, `.data`/`.bss` W^X); `#![forbid(unsafe_code)]` Ring-3 **static-PIE Linux x86_64 binary sandbox** (`/bin/linux-run.elf`, strict `ADR-0002` `/work` confinement); plus upstream C11 (`Lua 5.4`, `SQLite 3`, `QuickJS`, `CHIP-8`, `Rustic Doom3D`) and `wasm32-wasip1` apps |
| **Aurora Forge v5 Desktop, Design System & All 15 Native Apps (`v5.0`)** | Pure `#![no_std]` `#![forbid(unsafe_code)]` 2D graphics engine v5 (SWAR alpha blending, SDF rounded rects, Bayer-dithered gradients, 4 procedural wallpapers, adaptive 2×/4× frosted glass blur, 9-slice shadows, 59 analytic SDF vector icons, 8 HiDPI AA cursors, `Q16` tweens/springs, `CursorSaveUnder` fast pointer path up to **4K `3840×2160`**); **Adaptive `32dp` Frosted Top Bar** (floating → `0px` docked → fullscreen-hidden), **`56dp` Floating Glass Dock** with Intelligent Dodge + 1-click **`44dp` Full Taskbar**, original **Proposal A Forge Capsules** (`[—][□][×]` Right default / `[×][—][□]` Left option); **Control Center**, **SteamOS-inspired Quick Access Drawer** (`Super+Q` + Mini Perf HUD), **Mission Control Overview** (`Super`), **Windows-11 Snap Layouts / Snap Assist / Shared Divider Paired Resize**, opt-in **Per-Workspace Master-Stack Auto-Tiling** (`Super+T`), Clipboard History (`Super+V`); shared **`rustic_sdk::ui_kit`** Design Kit unifying **all 15 native GUI apps** with 100% **Obsidian Mist Dark** + **Alabaster Mist Light** + 5 accent presets (`Ember Copper`, `Azure`, `Emerald`, `Amethyst`, `Graphite`), live **Appearance Studio** in `Settings`, fullscreen frameless Lock Screen, and frameless floating Spotlight |
| **Zero-Copy HiDPI Compositor, A11y & 3D Graphics** | Ring-3 UEFI GOP / VirtIO-GPU compositor with **zero-copy shared-VMO surface presentation** (`UI_OP_PRESENT_SURFACE_ZC`), **HiDPI scaling (`100|150|200%`)**, **multi-monitor scanout table** (`Primary-0` + `Virtual-1`), and first-class **`SemanticTree` Accessibility suite** (WCAG AAA high-contrast, double focus ring, 180×110 magnifier lens, screen-reader log, `Tab`/`Shift+Tab`); proportional TrueType typography (`Regular`/`Medium`/`Bold`), 4 virtual desktops, interactive Ring-3 **3D Demo** (`/bin/demo3d.elf`), and bidirectional PCM audio capture (`audio_capture` capability) |
| **Modern Web (`Browser v9`) & Networking v2** | Pure `#![no_std]` Dual-Stack IPv4/IPv6 SLAAC + DHCPv4 + SNTPv4 + RFC 8484 DoH + RFC 8446 TLS 1.3 + RFC 9113 HTTP/2 & HPACK + WHATWG SSE streaming; process-per-tab **`RusticBrowser v9`** with QuickJS ES2023 (`W^X`), **`Canvas2D`** (`getContext("2d")`), **CSS layout v9** (`position`, `z-index`, `overflow`, `%`/`rem`/`vw`/`vh`), external `<script src>`, persistent **`setTimeout`/`requestAnimationFrame` event loop**, WebP/PNG/JPEG/SVG, and per-app egress firewall |
| **Bare-Metal Diagnostics, Native OpenSSH & A/B OTA (`v4.1`)** | Ring-0 16 KiB `klog` ring (`dmesg`, verbose crimson crash tail) & `lspci` PCIe inventory (`KLOG_READ = 61`, `PCI_LIST = 62`) bundled into 1-click `HwDiag` USB reports + Live RAM Mode UX (`Try Live` + Spotlight re-open); pure-Rust `#![forbid(unsafe_code)]` **OpenSSH-compatible `sshd` server** (`crates/ssh` + `/bin/sshd.elf`, `curve25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com`, passive TCP under `service:net_listen`, `sshd` CLI & `Settings` toggle); automatic FAT32 ESP mount at `/boot/esp` + **streaming TLS 1.3 Ed25519 A/B OTA updates** (`pkg check-update`, `pkg sys-upgrade`, real `/boot/slot-a|b/kernel.elf` & `limine.conf` flashing, `App Store` OTA tab, and `tools/ota_server.py` LAN dev server) |
| **Persistent CoW Agent System (`ADR-0007`)** | **Persistent `RusticFS` CoW folder branches** (`/missions/<branch_id>`) with 3-way merge, `refresh`, targeted `mission undo`, and reboot survival in `suspended` state with zero revived grants; finite-TTL `AgentSession`s (`<= 8h`), fail-closed `/etc/agents/policy`, default-deny agent egress, host-bound credentials, exact-content SHA-256 approvals + compositor **Trusted System Prompt** (`InputOrigin::Hardware`, 800 ms arming, capture-blocked), isolated `run.*` (`wasm`/`js`/`elf`, 256 KiB cap), **20-tool canonical grant-filtered MCP catalog** (`2025-11-25` + `2026-07-28` `server/discover`, `tools/rustic_mcp.py`), Aurora Forge **Agents** 4-tab app, SHA-256 `audit verify`, and on-device quantized `Q8_0` offline AI (`crates/ai-local`) |

> See **[docs/ROADMAP-V4.md](docs/ROADMAP-V4.md#honest-v40-verification-matrix)** for the explicit breakdown of capabilities verified live in QEMU/OVMF/nested-KVM vs host unit/wire tests vs physical hardware HCL horizons. Pre-redesign historical work (`v7-single-format`) is preserved permanently in Git tag `archive/pre-redesign-v7` (`b92e91e`).

## Get Started

Use **Ubuntu 24.04 or 26.04 amd64** (natively or via WSL2) with Rust `1.98.1`. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and [docs/BARE-METAL-GUIDE.md](docs/BARE-METAL-GUIDE.md) for prerequisites and bare-metal flashing instructions.

```sh
git clone https://github.com/alseif0x/rustic-os.git
cd rustic-os
source ~/.cargo/env

# Install pinned QEMU, OVMF, and ISO/FAT32 tools (requires sudo).
python3 tools/environment.py install

# Run formatting, Clippy (-D warnings across host + guest), unit tests, and modularity checks.
cargo xtask check
bash tools/check-failure.sh
python3 -m unittest discover -s tools/tests -v

# Run all 26 live -smp 2 UEFI QEMU boot scenarios & the 7-phase bare-metal graphical installer QA.
python3 tools/boot.py test --timeout 60
python3 tools/boot.py vm-install --wizard --timeout 90

# Run the live Agent System 11-step demo + reboot test and 19-attack redteam suite:
python3 tools/boot.py run --mode agent --timeout 180
python3 tools/boot.py run --mode agent-redteam --timeout 180

# Try the interactive 512 MiB Agent System demo (or offline scripted 11-step transcript):
python3 tools/boot.py demo agents
python3 tools/boot.py demo agents --scripted

# Boot the interactive graphical desktop directly (GTK/SDL/VNC auto-detection):
python3 tools/boot.py gui

# Build a reproducible UEFI Live ISO + raw GPT USB disk image + signed rcc-toolchain release kit:
python3 tools/boot.py release --version v5.0
python3 tools/build_rcc_rpkg.py --out-dir artifacts/release/v5.0 --version 5.0.0
```

## Roadmap Summary (`v1.3` → `v5.0`)

Full milestone specifications, honest verification evidence, and merged PR history live in **[docs/ROADMAP-V4.md](docs/ROADMAP-V4.md)** (`v3.1`–`v4.0`), **[docs/ROADMAP-V3.md](docs/ROADMAP-V3.md)** (`v2.1`–`v3.0`), and **[docs/ROADMAP-V2.md](docs/ROADMAP-V2.md)** (`v1.4`–`v2.0`).

| Release | Milestones | Scope | Status |
| :--- | :--- | :--- | :--- |
| **`v1.3`** | `M0`–`M46` | Multi-core capability kernel, `RusticFS` CoW + `/vault`, `RBus` + MCP, TLS 1.3 + IPv6, bare-metal drivers, semantic desktop, graphical installer, C11 & WASI samples | **Shipped** |
| **`v1.4`** | `M47`–`M50` | Modular monolith refactor + file-size guard, fine-grained SMP locking + idle `HLT`, 4-ch PCM audio mixer + `.wav`, Ring-3 PTY & ANSI VT100/256-color Terminal | **Shipped** |
| **`v1.5`** | `M51`–`M53` | System-wide proportional TrueType typography & glyph atlas, Editor v3 in-canvas IDE, Window Manager v3 (tiling, 4 virtual desktops, `Alt+Tab`, drag-and-drop) | **Shipped** |
| **`v1.6`** | `M54`–`M57` | Standard `wasm32-wasip1`, `rustic-libc` v3, upstream Lua 5.4, SQLite 3, QuickJS ES2023, Doom3D showcase, External App SDK v2 & signed remote catalogs | **Shipped** |
| **`v1.7`** | `M58`–`M60` | Pure `#![no_std]` HTTP/2 + HPACK + connection pooling + RFC 8484 DoH, `RusticBrowser v8` (QuickJS ES2023 + WebP/SVG), USB Ethernet (`CDC-ECM`/`RNDIS`) & ACPI power/thermal | **Shipped** |
| **`v2.0`** | `M61`–`M64` | CoW Mission Sandboxes & Agent Guard Side-by-Side Diff, Streaming Multi-Provider SSE Copilot & OS Tool Loop, Live `RBus` Inspector & Offline Workflows, Persistent Per-User Profiles/Vaults & Tier-3 Hardening | **Shipped** |
| **`v3.0`** | `M65`–`M74` | Universal Ring-3 Generic Class Drivers (`NCM`/`RTL8152`/`AX88179`, HID Report Parser, `i2c-hid-drv`, `UAC 1.0`, `RTL8125`/`I225`, dynamic `VirtIO-GPU`), `x2APIC` + `HwDiag` USB export, Non-Destructive Dual-Boot GPT Installer v2, Ring-0 Intel VT-x/VT-d Driver Domain Wi-Fi/BT bridge, Native Ring-3 Self-Hosting C Compiler (`rcc`) + PAL v2 | **Shipped** |
| **`v4.0`** | `M75`–`M86` | 256 GiB RAM + SMEP/SMAP/UMIP + XSAVE/AVX + per-driver VT-d/IVRS, RusticFS LRU cache/links/TRIM/mprotect/mmap/pthreads, ACPI AML interpreter + HWP/S3 + TPM 2.0, Hypervisor v2 (VMRESUME/IRQ/SVM) + Linux `bzImage`/VirtIO-MMIO Driver VM + Wi-Fi L2/BT H4, `ld-rustic.so` + `rustic-std` PAL v3 + typed `rcc` v2 + Ring-3 Linux static-PIE sandbox (`linux-run`), bidirectional audio capture + zero-copy HiDPI/multi-monitor/A11y compositor, `VirGL` 3D pipeline + `Demo3D` + `Browser v9` (`Canvas2D`/CSSv9/timers) + offline quantized `Q8_0` `ai.infer` | **Shipped** |
| **`v4.1`** | `M87`–`M89` | Bare-metal diagnostics kit (`dmesg`, `lspci`, verbose panic trace, enriched `HwDiag` USB bundle & Live RAM Mode UX), passive TCP server (`service:net_listen`) & native OpenSSH-compatible `sshd` server (`crates/ssh` + `/bin/sshd.elf`, verified live against `/usr/bin/ssh`), automatic `/boot/esp` FAT32 mount & streaming TLS 1.3 Ed25519 A/B OTA updates (`pkg sys-upgrade`, real `/boot/slot-a|b/kernel.elf` & `limine.conf` flashing, `Store` OTA tab, `tools/ota_server.py`) | **Shipped** |
| **`v5.0`** | `M90`–`M94` | **Aurora Forge Desktop & Design System:** v5 `#![no_std]` 2D graphics engine (SWAR alpha, SDF rounded rects, adaptive frosted blur, 9-slice shadows, 59 SDF vector icons, `CursorSaveUnder` up to 4K), Adaptive Top Bar + Floating Glass Dock / Full Taskbar + original Proposal A Forge Capsules (Right/Left), 8-way resize, Control Center, SteamOS Quick Access Drawer (`Super+Q` + Mini Perf HUD), Mission Control Overview, Snap Layouts/Snap Assist/Shared Divider Resize, Per-Workspace Auto-Tiling (`Super+T`), shared `rustic_sdk::ui_kit` Design Kit, and complete Dark/Light/5-Accent migration of all 15 native GUI apps | **Shipped** |

## Contributing

Start with [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md), [docs/ROADMAP-V4.md](docs/ROADMAP-V4.md), and [docs/WORK-STATE.md](docs/WORK-STATE.md). Long-term post-`v4.0` horizons (physical hardware HCL lab, UEFI Secure Boot signing, full upstream Servo/hardware 3D passthrough, `aarch64` port) are tracked in [Horizon #31](https://github.com/alseif0x/rustic-os/issues/31). Human and AI-assisted changes follow identical modularity, review, and live verification requirements.

## License

Original RusticOS code and documentation are licensed under the **[Apache License 2.0](LICENSE)**. Third-party components retain their own licenses and notices. See [docs/LICENSING.md](docs/LICENSING.md) and [docs/dependencies.md](docs/dependencies.md).
