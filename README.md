<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS v3.0

**An independent Rust operating system built from first principles for both people and AI agents.**

[![CI](https://github.com/alseif0x/rustic-os/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/alseif0x/rustic-os/actions/workflows/check.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release: v3.0](https://img.shields.io/badge/release-v3.0%20%28M0%E2%80%93M74%29-2ea44f.svg)](https://github.com/alseif0x/rustic-os/releases/tag/v3.0)
[![Target: x86_64 UEFI](https://img.shields.io/badge/target-x86__64%20UEFI-555.svg)](docs/BARE-METAL-GUIDE.md)

[Architecture v2](docs/ARCHITECTURE-V2.md) · [Roadmap v4.0](docs/ROADMAP-V4.md) · [Roadmap v3.0](docs/ROADMAP-V3.md) · [Bare-Metal Guide](docs/BARE-METAL-GUIDE.md) · [External App SDK](docs/EXTERNAL-SDK.md) · [Get Started](#get-started) · [Contribute](CONTRIBUTING.md)

RusticOS is an independent `x86_64` UEFI operating system written in `#![no_std]` Rust where humans and AI agents operate the exact same first-party capabilities through typed, authority-checked `RBus` interfaces. **Every capability works 100% manually and offline without AI**; agent delegation is built atop explicit revocable `ADR-0002` capability grants, per-app egress firewalls, and transactional `RusticFS` Copy-on-Write mission sandboxes rather than screen scraping or ambient root privileges.

## Highlights in RusticOS `v3.0` (`M0`–`M74`)

| Subsystem | Verified Capabilities in `v3.0` |
| :--- | :--- |
| **Multi-Core Capability Microkernel & VT-x** | Native **`x2APIC`** MSR routing + fine-grained per-subsystem SMP locking, per-CPU idle `HLT`, Ring-3 PIE/stack/heap ASLR (`RDRAND`+`RDTSC`), SMEP/SMAP/UMIP & XSAVE/AVX, `SYSCALL/SYSRET`, user threads, VMOs & shared-memory IPC, `ET_DYN` PIE + `PT_TLS` + shared `.text` deduplication, futexes, PCIe `ECAM` + `MSI-X`, scrollable early GOP crash console, ACPI `\_S5` + EC battery/thermal, and a minimal Ring-0 **Intel VT-x (`VMX` + 4-level EPT) & VT-d IOMMU** hypervisor (`VmHandle` syscalls `52..=57`) |
| **Universal Ring-3 Generic Class Drivers** | `#![forbid(unsafe_code)]` Ring-3 drivers: `nvme-drv` (`4Kn` + multi-NS + `CAP.TO`), `ahci-drv`, `e1000e-drv` (`I219`/`I225`/`I226`), `rtl8169-drv` (`RTL8125/8125B` 2.5GbE), `xhci-drv` (USB HID Report Descriptor parser, Mass Storage, `UAC 1.0` audio, `CDC-ECM`/`CDC-NCM`/`RNDIS`/`RTL8152`/`AX88179` USB-Ethernet), **`i2c-hid-drv`** (`PNP0C50` touchpads), `ps2-drv`, `hda-drv`, dynamic **`virtio-gpu-drv`** (`1280x800`/`1920x1080` + VSync + `VirGL` 3D base), VirtIO 1.0 (`blk`/`net`/`vsock`/`rng`/`input`/`snd`), and **`driver-vm-srv`** (VT-x/VT-d Driver Domain Wi-Fi/BT bridge) |
| **Crash-Safe CoW `RusticFS` & Dual-Boot GPT** | 4 KiB CoW B+Tree with Castagnoli CRC32C, dual superblocks, O(1) snapshots/diff/rollback, `FAT32` + `tmpfs`, ChaCha20-Poly1305 encrypted `/vault`, persistent encrypted per-user profiles & isolated per-user keyrings, Ed25519-signed atomic `.rpkg` packages, and **Non-Destructive Dual-Boot GPT Installer v2** (shared ESP `/EFI/RusticOS/BOOTX64.EFI` preserving existing OS partitions) |
| **Daily-Driver Semantic Desktop v3** | Ring-3 UEFI GOP compositor with proportional anti-aliased TrueType typography (UTF-8 Latin/Spanish/Greek/CJK), 4 Virtual Desktops, snap tiling, `Alt+Tab`, drag-and-drop, 4-channel 48 kHz PCM audio mixer + `.wav`, PTY + ANSI VT100/256-color Terminal, Editor v3 IDE, Files, Settings (Display + Network + **Wi-Fi** + Users), SysMon, **`HwDiag` `8/8`** with 1-click USB diagnostic dump, App Store, Spotlight Launcher, and 7-step Graphical Installer v2 |
| **Self-Hosting Compiler & `.rpkg` Ecosystem** | Native Ring-3 **self-hosting C-to-x86_64-ELF64 compiler** (`apps/rcc` -> `/bin/rcc.elf`, `shell` `cc`/`rcc` CLI, signed `rcc-toolchain.rpkg`), **`rustic-std-pal` v2** (`PAL_ABI_VERSION = 2` with capability-scoped `std::process`), `rustic-libc` v3 freestanding C11/upstream C ports (**Lua 5.4**, **SQLite 3**, **QuickJS**, **CHIP-8**, **Rustic Doom3D**), standard `wasm32-wasip1` apps, and standalone `rustic-pkg-sdk` CLI |
| **Modern Web & Networking v2** | Pure `#![no_std]` Dual-Stack IPv4/IPv6 SLAAC + DHCPv4 + RFC 4330 SNTPv4 + RFC 8484 DNS-over-HTTPS + RFC 8446 TLS 1.3 (`X25519`, `ECDSA P-256`, `RSA`) + RFC 9113 HTTP/2 & HPACK + connection pooling + WHATWG SSE streaming; process-per-tab `RusticBrowser v8` powered by Ring-3 QuickJS (ES2023, `W^X`), WebP/PNG/JPEG/SVG, and per-app egress firewall |
| **AI-Native OS (`RBus` + CoW Missions)** | 18 first-party `RBus` services + external MCP over `virtio-vsock`; **CoW Mission Sandboxes** (`mission/<id>`) with step budgets & **Side-by-Side Visual Diff + 1-Click Merge/Rollback** in `Agent Guard`; streaming multi-provider `[AI]` Copilot (OpenAI, Anthropic, Gemini, Ollama) with OS semantic tools; standalone **Live `RBus` Inspector** (`/bin/rbus-inspector.elf`) with 1-click PID revocation; and **Deterministic Offline Rustic Workflows** runnable with zero AI and zero network |

> Pre-redesign historical work (`v7-single-format`) is preserved permanently in Git tag `archive/pre-redesign-v7` (`b92e91e`).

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

# Boot the interactive graphical desktop directly (GTK/SDL/VNC auto-detection):
python3 tools/boot.py gui

# Build a reproducible UEFI Live ISO + raw GPT USB disk image + signed rcc-toolchain release kit:
python3 tools/boot.py release --version v3.0
python3 tools/build_rcc_rpkg.py --out-dir artifacts/release/v3.0 --version 3.0.0
```

## Roadmap Summary (`v1.3` → `v3.0`)

Full milestone specifications and verified PR history live in **[docs/ROADMAP-V3.md](docs/ROADMAP-V3.md)** (`v2.1`–`v3.0`) and **[docs/ROADMAP-V2.md](docs/ROADMAP-V2.md)** (`v1.4`–`v2.0`).

| Release | Milestones | Scope | Status |
| :--- | :--- | :--- | :--- |
| **`v1.3`** | `M0`–`M46` | Multi-core capability kernel, `RusticFS` CoW + `/vault`, `RBus` + MCP, TLS 1.3 + IPv6, bare-metal drivers, semantic desktop, graphical installer, C11 & WASI samples | **Shipped** |
| **`v1.4`** | `M47`–`M50` | Modular monolith refactor + file-size guard, fine-grained SMP locking + idle `HLT`, 4-ch PCM audio mixer + `.wav`, Ring-3 PTY & ANSI VT100/256-color Terminal | **Shipped** |
| **`v1.5`** | `M51`–`M53` | System-wide proportional TrueType typography & glyph atlas, Editor v3 in-canvas IDE, Window Manager v3 (tiling, 4 virtual desktops, `Alt+Tab`, drag-and-drop) | **Shipped** |
| **`v1.6`** | `M54`–`M57` | Standard `wasm32-wasip1`, `rustic-libc` v3, upstream Lua 5.4, SQLite 3, QuickJS ES2023, Doom3D showcase, External App SDK v2 & signed remote catalogs | **Shipped** |
| **`v1.7`** | `M58`–`M60` | Pure `#![no_std]` HTTP/2 + HPACK + connection pooling + RFC 8484 DoH, `RusticBrowser v8` (QuickJS ES2023 + WebP/SVG), USB Ethernet (`CDC-ECM`/`RNDIS`) & ACPI power/thermal | **Shipped** |
| **`v2.0`** | `M61`–`M64` | CoW Mission Sandboxes & Agent Guard Side-by-Side Diff, Streaming Multi-Provider SSE Copilot & OS Tool Loop, Live `RBus` Inspector & Offline Workflows, Persistent Per-User Profiles/Vaults & Tier-3 Hardening | **Shipped** |
| **`v3.0`** | `M65`–`M74` | Universal Ring-3 Generic Class Drivers (`NCM`/`RTL8152`/`AX88179`, HID Report Parser, `i2c-hid-drv`, `UAC 1.0`, `RTL8125`/`I225`, dynamic `VirtIO-GPU` + `VirGL` base), `x2APIC` + `HwDiag` USB export, Non-Destructive Dual-Boot GPT Installer v2, Ring-0 Intel VT-x/VT-d Driver Domain Wi-Fi/BT bridge, Native Ring-3 Self-Hosting C Compiler (`rcc`) + PAL v2 | **Shipped** |

## Contributing

Start with [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md), [docs/ROADMAP-V3.md](docs/ROADMAP-V3.md), and [docs/WORK-STATE.md](docs/WORK-STATE.md). Long-term post-`v3.0` horizons (upstream Stage 2 Servo, self-hosting `rustc`, full hardware 3D rendering) are tracked in [Horizon #31](https://github.com/alseif0x/rustic-os/issues/31). Human and AI-assisted changes follow identical modularity, review, and live verification requirements.

## License

Original RusticOS code and documentation are licensed under the **[Apache License 2.0](LICENSE)**. Third-party components retain their own licenses and notices. See [docs/LICENSING.md](docs/LICENSING.md) and [docs/dependencies.md](docs/dependencies.md).
