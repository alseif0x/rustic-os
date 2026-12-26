<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Master Roadmap (`v2.1` → `v3.0`, Milestones `M65`–`M74`)

This document specifies the post-`v2.0` architecture and execution plan for RusticOS. All `v1.4`–`v2.0` milestones (`M0`–`M64`) shipped in [RusticOS `v2.0`](https://github.com/alseif0x/rustic-os/releases/tag/v2.0) and remain archived in [ROADMAP-V2.md](ROADMAP-V2.md).

## Architectural Thesis: Hybrid Microkernel Hardware Strategy

Rather than porting Linux's monolithic GPLv2 C kernel driver tree into Ring-0 (which would violate RusticOS's Apache-2.0 license, `#![forbid(unsafe_code)]` Ring-3 driver isolation, and microkernel fault containment), RusticOS adopts a 3-layer hardware strategy:

1. **Native Rust Ring-3 Generic Class Drivers (90% of daily PC/laptop hardware):** AHCI, NVMe, xHCI USB 3.x, USB Mass Storage BOT, USB HID (Boot + Report Descriptor), I2C-HID touchpads, USB Audio Class 1.0, HDA, UEFI GOP, VirtIO-GPU, PCIe Ethernet (`e1000e`/`I219`/`I225`/`I226`, `RTL8169`/`RTL8125`), and USB-Ethernet (`CDC-ECM`, `CDC-NCM`, `RNDIS`, `RTL8152/8153/8156`, `AX88179/178A`).
2. **Bare-Metal Robustness & Safe Non-Destructive Dual-Boot:** `x2APIC` interrupt routing, UEFI/ACPI/NVMe bare-metal quirks, 1-click USB hardware diagnostic capture in `HwDiag`, and a GPT Dual-Boot Installer that installs RusticOS alongside existing OS partitions without wiping them.
3. **Optional VT-x + VT-d Driver Domain for Vendor-Locked Wi-Fi/Bluetooth:** A minimal Ring-0 Intel VT-x (`VMX` + EPT) hypervisor paired with the existing Intel VT-d IOMMU passes a PCIe Wi-Fi/BT adapter exclusively to a sandboxed micro-VM (`driver-domain.rpkg`), bridging clean Ethernet frames and `net.wifi_*` `RBus` calls into `net-srv` with zero GPL code in the RusticOS kernel or base image.

## Phase 1 — `v2.1`: Universal Ring-3 Generic Class Drivers (`M65`–`M68`)

| Milestone | Scope | Verification Gate |
| --- | --- | --- |
| **`M65`** | Refactor `apps/xhci-drv/src/driver.rs` (`< 1,500` LOC, remove from `LEGACY_FILE_CEILINGS`); add universal USB-Ethernet `CDC-NCM` (`NTB16`/`NTB32`), Realtek `RTL8152/8153/8156`, and ASIX `AX88179/178A` codecs + xHCI integration; publish `docs/ROADMAP-V3.md` | Host unit tests for NCM/RTL8152/AX88179 + live `-smp 2` UEFI QEMU USB-Ethernet DHCP/TLS/HTTP2 + full 26/26 boot + 7/7 wizard + 2/2 CI |
| **`M66`** | `#![no_std]` USB HID Report Descriptor parser (`hid_report.rs`); new Ring-3 `apps/i2c-hid-drv` (Intel LPSS / AMD DesignWare I2C + ACPI `PNP0C50` touchpads); USB Audio Class (`UAC 1.0`) playback path in `xhci-drv` | Host parser/descriptor unit tests + live QEMU xHCI HID/audio QA + full gate |
| **`M67`** | Modern PCIe Ethernet (`RTL8125/8125B` 2.5GbE in `rtl8169-drv`, Intel `I219`/`I225`/`I226` in `e1000e-drv`) + real ACPI battery/EC/backlight evaluation (`_BIF`/`_BST`/EC) wired into `sys.power_status`, `HwDiag`, and taskbar | Unit tests + live QEMU `e1000e`/`rtl8169` + ACPI power QA + full gate |
| **`M68`** | Dynamic `VirtIO-GPU` resolutions (`1280x800` / `1920x1080`), VSync frame pacing, and `VIRTIO_GPU_CMD_SUBMIT_3D` (`VirGL`) framing base + blitting perf polish | Live QEMU `virtio-gpu` VNC visual QA + full gate |

## Phase 2 — `v2.2`: Bare-Metal Lab Bring-Up & Non-Destructive Dual-Boot (`M69`–`M70`)

| Milestone | Scope | Verification Gate |
| --- | --- | --- |
| **`M69`** | `x2APIC` support in `kernel/src/arch/x86_64/apic.rs`, bare-metal UEFI/ACPI/NVMe quirks hardening, scrollable early GOP crash console, and 1-click USB hardware diagnostic dump in `HwDiag` (`/mnt/usb/rustic-hw-report.txt`) | Live QEMU `-cpu qemu64,+x2apic` SMP QA + USB report export QA + VNC visual QA + full gate |
| **`M70`** | Non-destructive Dual-Boot GPT Installer v2 (`apps/install-gui` + `apps/installer`): inspect existing GPT partitions, install into free space / chosen partition, share ESP at `/EFI/RusticOS/BOOTX64.EFI` without touching existing partitions | QEMU dual-boot SHA-256 preservation test of a pre-populated mock Windows/Data partition + VNC visual QA + full gate |

## Phase 3 — `v3.0`: VT-x Driver Domain & Self-Hosting (`M71`–`M74`)

| Milestone | Scope | Verification Gate |
| --- | --- | --- |
| **`M71`** | Minimal Ring-0 Intel VT-x (`VMX` + EPT) hypervisor in `kernel/src/arch/x86_64/vmx/` with capability-scoped Ring-3 `VmHandle` syscalls (`VM_CREATE`/`VM_RUN`) and zero frame leaks | Nested-KVM QEMU (`-cpu host,+vmx`) + host EPT/VMCS unit tests + full gate |
| **`M72`** | Intel VT-d IOMMU PCIe passthrough integration + Ring-3 `apps/driver-vm-srv` bridging an external optional Linux micro-VM (`driver-domain.rpkg`) into `net-srv`, `RBus` `net.wifi_*`, `Settings` (`Wi-Fi`), and `HwDiag` | Live QEMU `driver-vm-srv` + `Settings` Wi-Fi VNC visual QA + full gate |
| **`M73`** | Self-hosting compiler `.rpkg` compiled against `rustic-libc` v3 (compiling and executing native ELF64 inside RusticOS Terminal) + `x86_64-unknown-rustic` PAL/Servo readiness advances | Live QEMU Terminal compile-and-run ELF64 E2E + full gate |
| **`M74`** | Tier-3 `RusticOS v3.0` certification, updated `docs/BARE-METAL-GUIDE.md`, `docs/WORK-STATE.md`, `README.md`, and official **`RusticOS v3.0`** GitHub Release | Full 26/26 boot + 7/7 wizard + Tier-3 multi-boot QA + VNC visual audit + GitHub Release |

## Engineering Invariants

- Every newly added or refactored Rust file stays strictly `<= 1,500` LOC under `tools/tests/test_modularity_guard.py`.
- All Ring-3 drivers, services, and apps compile under `#![forbid(unsafe_code)]`; `unsafe` remains confined to narrow kernel `arch`/`mm` boundaries with documented invariants.
- Every milestone ships as one cleanly scoped PR merged only after milestone QEMU E2E QA, `cargo fmt --all -- --check`, `cargo xtask check`, `bash tools/check-failure.sh`, `tools/tests`, 26/26 `tools/boot.py test`, 7/7 `tools/boot.py vm-install --wizard`, and 2/2 GitHub Actions CI pass.
