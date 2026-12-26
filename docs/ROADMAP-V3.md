<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Master Roadmap (`v2.1` → `v3.0`, Milestones `M65`–`M74`)

Status: **100% Complete — `RusticOS v3.0` Certified & Shipped (`M65`–`M74`, PRs `#189`–`#198`).**

This document specifies the post-`v2.0` architecture and completed execution of `RusticOS v3.0`. All `v1.4`–`v2.0` milestones (`M0`–`M64`) shipped in [RusticOS `v2.0`](https://github.com/alseif0x/rustic-os/releases/tag/v2.0) and remain archived in [ROADMAP-V2.md](ROADMAP-V2.md).

## Architectural Thesis: Hybrid Microkernel Hardware Strategy

Rather than porting Linux's monolithic GPLv2 C kernel driver tree into Ring-0 (which would violate RusticOS's Apache-2.0 license, `#![forbid(unsafe_code)]` Ring-3 driver isolation, and microkernel fault containment), RusticOS implements a 3-layer hardware strategy:

1. **Native Rust Ring-3 Generic Class Drivers (90% of daily PC/laptop hardware):** AHCI, NVMe (`512B`/`4Kn`), xHCI USB 3.x, USB Mass Storage BOT, USB HID (Boot + full Report Descriptor parser), I2C-HID touchpads (`apps/i2c-hid-drv`), USB Audio Class 1.0 (`UAC 1.0`), HDA, UEFI GOP, dynamic VirtIO-GPU + `VirGL` 3D command base, PCIe Ethernet (`e1000e`/`I219`/`I225`/`I226`, `RTL8169`/`RTL8125`/`RTL8125B`), and USB-Ethernet (`CDC-ECM`, `CDC-NCM`, `RNDIS`, `RTL8152/8153/8156`, `AX88179/178A`).
2. **Bare-Metal Robustness & Safe Non-Destructive Dual-Boot:** Native `x2APIC` MSR interrupt routing, UEFI/ACPI/NVMe `CAP.TO` quirks hardening, scrollable early GOP crash console, 1-click USB hardware diagnostic capture in `HwDiag` (`/mnt/usb/rustic-hw-report.txt`), and a non-destructive Dual-Boot GPT Installer v2 sharing an existing ESP at `/EFI/RusticOS/BOOTX64.EFI`.
3. **Optional VT-x + VT-d Driver Domain for Vendor-Locked Wi-Fi/Bluetooth & Self-Hosting:** A minimal Ring-0 Intel VT-x (`VMX` + 4-level EPT) hypervisor paired with Intel VT-d IOMMU PCIe passthrough (`VM_ATTACH_PCI = 57`) powers isolated Ring-3 `apps/driver-vm-srv`, bridging clean `net.wifi_*` `RBus` calls into `Settings` (Tab 4 `Wi-Fi`), `HwDiag` (`8/8` subsystems), and `shell` (`wifi` CLI) with zero GPL code in the RusticOS kernel or base image — alongside native Ring-3 self-hosting C compilation (`apps/rcc`, `/bin/rcc.elf`) and `x86_64-unknown-rustic` PAL v2 (`PAL_ABI_VERSION = 2`).

## Phase 1 — `v2.1`: Universal Ring-3 Generic Class Drivers (`M65`–`M68`)

| Milestone | Status & PR | Delivered Scope & Verified Evidence |
| --- | --- | --- |
| **`M65`** | **Done** (`PR #189`, `dd74cd9`) | Modularized `apps/xhci-drv` (`< 1,500` LOC, removed from `LEGACY_FILE_CEILINGS`); added universal USB-Ethernet `CDC-NCM` (`NTB16`/`NTB32`), Realtek `RTL8152/8153/8156`, and ASIX `AX88179/178A` codecs; published `docs/ROADMAP-V3.md`. Verified via host codec tests, live `-smp 2` UEFI QEMU USB-Ethernet QA, 26/26 boot, 7/7 wizard, 2/2 CI. |
| **`M66`** | **Done** (`PR #190`, `ffe963a`) | Pure `#![no_std]` USB HID Report Descriptor parser (`hid_report.rs`); new Ring-3 `apps/i2c-hid-drv` (Intel LPSS / AMD DesignWare I2C + ACPI `PNP0C50` touchpads); USB Audio Class (`UAC 1.0`) playback path in `xhci-drv`. Verified via unit tests, live QEMU QA, 26/26 boot, 7/7 wizard, 2/2 CI. |
| **`M67`** | **Done** (`PR #191`, `a946e32`) | Modern PCIe 2.5GbE Ethernet (`RTL8125/8125B` in `rtl8169-drv`, Intel `I219`/`I225`/`I226` in `e1000e-drv`) + real ACPI EC battery/backlight telemetry (`_BIF`/`_BST`/EC) wired into `sys.power_info`, `HwDiag`, and taskbar. Verified via host unit tests, live QEMU QA, 26/26 boot, 7/7 wizard, 2/2 CI. |
| **`M68`** | **Done** (`PR #192`, `753a648`) | Dynamic `VirtIO-GPU` resolutions (`1280x800` / `1920x1080`), VSync frame pacing, `VIRTIO_GPU_CMD_SUBMIT_3D` (`VirGL`) framing base, and `Settings` display resolution switcher. Verified via live QEMU `virtio-gpu` Visual QA, 26/26 boot, 7/7 wizard, 2/2 CI. |

## Phase 2 — `v2.2`: Bare-Metal Lab Bring-Up & Non-Destructive Dual-Boot (`M69`–`M70`)

| Milestone | Status & PR | Delivered Scope & Verified Evidence |
| --- | --- | --- |
| **`M69`** | **Done** (`PR #193`, `211a941`) | Native `x2APIC` MSR support in `kernel/src/arch/x86_64/apic.rs`, NVMe `CAP.TO` / bare-metal ACPI quirks hardening, scrollable early GOP crash console, and 1-click USB hardware diagnostic dump in `HwDiag` (`/mnt/usb/rustic-hw-report.txt`). Verified via live QEMU `-cpu qemu64,+x2apic` SMP + USB dump Visual QA, 26/26 boot, 7/7 wizard, 2/2 CI. |
| **`M70`** | **Done** (`PR #194`, `b3d7b8d`) | Non-destructive Dual-Boot GPT Installer v2 (`apps/install-gui` + `apps/installer`): live OS & GPT inspection, install into free space without touching existing partitions, shared ESP at `/EFI/RusticOS/BOOTX64.EFI`. Verified via SHA-256 preservation of a pre-populated NTFS/Windows partition across live install + Visual QA, 26/26 boot, 7/7 wizard, 2/2 CI. |

## Phase 3 — `v3.0`: VT-x Driver Domain & Self-Hosting (`M71`–`M74`)

| Milestone | Status & PR | Delivered Scope & Verified Evidence |
| --- | --- | --- |
| **`M71`** | **Done** (`PR #195`, `9f56e59`) | Minimal Ring-0 Intel VT-x (`VMX` + 4-level EPT) hypervisor in `kernel/src/arch/x86_64/vmx/` + `kernel/src/vm/mod.rs` with capability-scoped Ring-3 `VmHandle` syscalls (`52..=56`) and zero leaked frames. Verified via live nested-KVM (`-accel kvm -cpu host,+vmx`) real `VMLAUNCH`/`VMEXIT` QA, EPT/VMCS unit tests, 26/26 boot, 7/7 wizard, 2/2 CI. |
| **`M72`** | **Done** (`PR #196`, `2c63977`) | Intel VT-d IOMMU PCIe passthrough (`VM_ATTACH_PCI = 57`), Ring-3 `apps/driver-vm-srv` (`DRIVER_VM_SRV = 23`), `RBus` `net.wifi_*` with sanitized `/etc/net/wifi.cfg`, `Settings` Tab 4 (`Wi-Fi`), `HwDiag` `8/8` subsystems (`DriverVmDiag`), `shell` `wifi` CLI, and SMP `REAP` IPI-storm fix. Verified via live nested-KVM + Desktop Visual QA (`vtx=1 ept=1 vm=1 bt=1 exits=12 guest_log=DRVVM:OK`), 26/26 boot, 7/7 wizard, 2/2 CI. |
| **`M73`** | **Done** (`PR #197`, `77c7d71`) | Native Ring-3 self-hosting C-to-x86_64-ELF64 compiler (`apps/rcc` -> `/bin/rcc.elf`, shell `cc`/`rcc` CLI), Ed25519-signed `rcc-toolchain.rpkg` (`tools/build_rcc_rpkg.py`, bundling `/bin/rcc.elf`, freestanding C11 `/bin/c11-smoke.elf`, `/work/hello.c`), `rustic-std-pal` v2 (`PAL_ABI_VERSION = 2` with capability-scoped `std::process`), and `rustic-libc` v3 C11 helpers. Verified via live UEFI KVM compile-and-execute E2E (`fib(10)=55 sum=15`, `code=42`, `reclaimed=1`), 108/108 `tools/tests`, 26/26 boot, 7/7 wizard, 2/2 CI. |
| **`M74`** | **Done** (`PR #198`) | Tier-3 `RusticOS v3.0` live nested-KVM certification (`x2APIC` + VT-x Driver Domain Wi-Fi + self-hosted `cc` + `HwDiag` `8/8` USB dump + Visual QA), workspace `3.0.0` version bump, updated `docs/BARE-METAL-GUIDE.md`, `docs/WORK-STATE.md`, `README.md`, 15-asset `.github/workflows/release.yml`, and official **`RusticOS v3.0`** GitHub Release. |

## Engineering Invariants

- Every newly added or refactored Rust file stays strictly `<= 1,500` LOC under `tools/tests/test_modularity_guard.py`.
- All Ring-3 drivers, services, compilers, and apps compile under `#![forbid(unsafe_code)]`; `unsafe` remains confined to narrow kernel `arch`/`mm` boundaries with documented invariants.
- Every milestone shipped as one cleanly scoped PR merged only after milestone QEMU/KVM E2E QA, `cargo fmt --all -- --check`, `cargo xtask check`, `bash tools/check-failure.sh`, `tools/tests`, 26/26 `tools/boot.py test`, 7/7 `tools/boot.py vm-install --wizard`, and 2/2 GitHub Actions CI passed.
