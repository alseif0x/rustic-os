<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS v3.0 Bare-Metal Deployment & Hardware Guide

This guide covers generating, verifying, flashing, and booting **RusticOS v3.0** on 64-bit `x86_64` UEFI PCs and laptops (as well as virtual machines simulating bare-metal hardware, including nested-KVM Intel VT-x).

---

## 1. Building and Verifying the Reproducible v3.0 Release Kit

From a Linux build host with Rust (`1.98.1`, `x86_64-unknown-none`, `wasm32-wasip1`), `mtools`, `dosfstools`, and `xorriso` installed:

```bash
python3 tools/boot.py release --version v3.0
python3 tools/build_rcc_rpkg.py --out-dir artifacts/release/v3.0 --version 3.0.0
```

This generates and independently verifies the UEFI media artifacts under `artifacts/release/v3.0/` (paired with the 8 Ed25519-signed `.rpkg` packages and signed repository index published in the official GitHub Release):

| Artifact | Format | Purpose |
| :--- | :--- | :--- |
| `rustic-os-v3.0-x86_64.iso` | Hybrid UEFI El-Torito ISO-9660 | Live Desktop, self-hosting `/bin/rcc.elf`, and Non-Destructive Dual-Boot Graphical Installer (`install-gui.elf`); compatible with Ventoy, Rufus (ISO/DD), and virtual CD/DVD drives |
| `rustic-os-v3.0-x86_64.img` | Raw GPT UEFI Disk Image (130 MiB) | Direct USB flashable image with Protective MBR, dual CRC32 GPT headers, 64 MiB FAT32 ESP (A/B kernel slots), and 64 MiB `RusticFS` root |
| `*.rpkg` (8 signed packages) | Ed25519-signed `RUSTPKG1` | `rcc-toolchain`, `c11-chip8`, `wasm-synth`, `wasm-rust-notes`, `lua-5.4`, `sqlite3`, `quickjs`, and `rustic-doom3d` plus `index.sig` & `catalog.json` |
| `SHA256SUMS` | GNU `sha256sum` manifest | Cryptographic integrity manifest covering every image, package, public key, and metadata file |
| `release-manifest.json` | Structured build metadata | Commit SHA, byte sizes, ISO-9660/El-Torito verification, GPT CRC32, and packaged Ring-3 applications |

Verify checksums before flashing:

```bash
cd artifacts/release/v3.0 && sha256sum -c SHA256SUMS
```

---

## 2. Flashing USB Installation Media

> [!WARNING]
> Writing a raw disk image overwrites every partition on the target USB flash drive. Double-check the device node (`/dev/sdX` or `/dev/diskN`) before proceeding.

### Linux (`dd`)

```bash
# Identify your USB drive (e.g. /dev/sdb — never a partition like /dev/sdb1)
lsblk -o NAME,SIZE,MODEL,TRAN

# Flash the Live Installer ISO (or raw GPT USB image)
sudo dd if=artifacts/release/v3.0/rustic-os-v3.0-x86_64.iso of=/dev/sdX bs=4M status=progress conv=fsync
sync
```

### Windows (Rufus or BalenaEtcher)

- **Rufus:** Select `rustic-os-v3.0-x86_64.iso` (or `.img`), choose **GPT / UEFI (non-CSM)**, and select **Write in DD Image mode** when prompted.
- **BalenaEtcher:** Select either `.iso` or `.img`, pick the target USB drive, and click **Flash**.
- **Ventoy:** Copy `rustic-os-v3.0-x86_64.iso` directly onto the Ventoy data partition and choose it from the UEFI Ventoy boot menu.

---

## 3. Required UEFI Firmware (BIOS) Settings

Before booting RusticOS on a physical PC or laptop, enter UEFI setup (`F2`, `F10`, `F12`, or `Del` at power-on) and confirm:

1. **Boot Mode:** Pure **UEFI 64-bit** (Legacy/CSM is not required and should be disabled).
2. **Secure Boot:** **Disabled** (RusticOS ships an unsigned open-source Limine UEFI loader and kernel).
3. **Storage Controller Mode:** **AHCI** or **NVMe** (disable Intel RST / RAID / VMD mode if present on laptops so NVMe/SATA controllers expose standard PCIe BARs).
4. **USB xHCI Handoff:** Enabled when available (`xhci-drv` also executes the xHCI 1.2 §7.1 `USBLEGSUP` BIOS-to-OS semaphore handoff automatically).
5. **Virtualization (Optional, for VT-x/VT-d Driver Domain Wi-Fi):** Enable **Intel VT-x** and **Intel VT-d (IOMMU)** if using the isolated `driver-vm-srv` Wi-Fi/BT bridge.

---

## 4. Supported Hardware Matrix (`v3.0`)

Every hardware driver in RusticOS runs **isolated in Ring-3 user space** under `#![forbid(unsafe_code)]` with capability-scoped MMIO/DMA/port grants and automatic supervisor watchdog recovery. Verification to date covers QEMU/OVMF/nested-KVM emulation (`x2APIC`, `VT-x`, `NVMe`, `AHCI`, `xHCI`, `e1000e`, `RTL8169`, `VirtIO-GPU`, `HDA`); physical bare-metal validation varies by motherboard firmware and can be captured directly via `HwDiag` USB export.

| Subsystem | Supported Hardware / Class Protocols | Ring-3 Driver / Service | Notes |
| :--- | :--- | :--- | :--- |
| **CPU & Interrupts** | 64-bit `x86_64` SMP with native **`x2APIC`** MSR mode + `xAPIC` fallback, Intel **VT-x** (`VMX` + EPT) & **VT-d** DMAR | `kernel` (`apic`, `vmx`, `iommu`) | Automatic `x2APIC` activation when advertised in CPUID; per-CPU idle `HLT` + KASLR |
| **Display** | Any UEFI GOP framebuffer (up to `1920x1200@32bpp`), dynamic `VirtIO-GPU` (`1280x800` / `1920x1080`) + VSync + `VirGL` 3D command base | `compositor`, `virtio-gpu-drv` | Scrollable early Ring-0 GOP boot/crash console hands off cleanly to Ring-3 compositor; live resolution switcher in `Settings` |
| **Storage (NVMe)** | PCIe NVMe 1.x/2.x SSDs (`512B` and `4Kn` `4096B` LBA, multi-namespace `CNS=2`, hardware `CAP.TO` timeout scaling) | `nvme-drv` | Supports installing to non-zero namespace IDs and `4Kn` drives |
| **Storage (SATA & USB)** | PCIe AHCI 1.x SATA controllers; USB 3.x xHCI Mass Storage (`BOT`/`SCSI`, FAT32 hotplug at `/mnt/usb`); VirtIO-blk 1.0 | `ahci-drv`, `xhci-drv`, `virtio-blk-drv` | Safe flush & unmount via taskbar `[USB]` or `eject /mnt/usb` |
| **Networking (PCIe)** | Intel `e1000e` (`82574L`, `I219`, `I225`, `I226`), Realtek `RTL8168`/`RTL8169`/`RTL8125`/`RTL8125B` 2.5GbE, VirtIO-Net 1.0 | `e1000e-drv`, `rtl8169-drv`, `virtio-net-drv` | Dual-Stack IPv4/IPv6 SLAAC, DHCPv4, RFC 8484 DoH, HTTP/2 + HPACK, TLS 1.3 (`X25519`, `ECDSA P-256`, `RSA`) |
| **Networking (USB)** | Generic `CDC-ECM`, `CDC-NCM` (`NTB16`/`NTB32`), MS-`RNDIS` 1.0, Realtek `RTL8152/8153/8156`, ASIX `AX88179/178A` | `xhci-drv` | Universal multi-config USB-Ethernet fallback when no supported PCIe NIC is present |
| **Wi-Fi / Bluetooth (VT-x Driver Domain)** | Isolated Ring-3 micro-VM bridge over Ring-0 Intel VT-x (`VMX` + EPT) & VT-d IOMMU (`VM_ATTACH_PCI = 57`) | `driver-vm-srv`, `rbus-broker` | Exposes `net.wifi_{status,scan,connect,disconnect}` (`Settings` Tab 4 `Wi-Fi`, `wifi` CLI, `HwDiag` `8/8`) with sanitized `/etc/net/wifi.cfg` and zero GPL code in kernel |
| **Input (USB, I2C-HID & PS/2)** | xHCI USB HID (Boot + full Report Descriptor parser), **I2C-HID touchpads** (Intel LPSS / AMD DesignWare + ACPI `PNP0C50`), i8042 PS/2 (`US`/`ISO-ES` + IntelliMouse wheel) | `xhci-drv`, `i2c-hid-drv`, `ps2-drv`, `virtio-input-drv` | Modular Ring-3 input isolation with zero kernel input drivers |
| **Audio** | Intel HDA, **USB Audio Class 1.0 (`UAC 1.0`)**, VirtIO-Snd | `hda-drv`, `xhci-drv`, `virtio-snd-drv` | 4-channel 48 kHz stereo `S16_LE` PCM VMO mixer + pure-Rust `.wav` decoder |
| **Power & Thermal** | ACPI `FADT`/`ECDT`/`DSDT`/`SSDT` EC battery (`_BIF`/`_BST`), backlight, thermal + Intel CPU DTS MSR + ACPI `\_S5` Shutdown & Reset | `kernel`, `supervisor`, `hwdiag` | Live Taskbar AC/Battery + temperature indicator, `power` CLI, and `HwDiag` **8/8** self-test |
| **Self-Hosting Toolchain** | Native Ring-3 C-to-x86_64-ELF64 compiler (`/bin/rcc.elf`) + freestanding `rustic-libc` v3 + `rustic-std-pal` v2 (`PAL_ABI_VERSION = 2`) | `rcc`, `shell` (`cc` / `rcc`) | Compiles C source directly into strict `W^X` ELF64 binaries inside RusticOS Ring 3 over least-privilege `RBus` VFS grants |

---

## 5. Graphical Installation (Erase Disk or Non-Destructive Dual-Boot GPT)

1. Boot from the Live USB / ISO. The scrollable early Ring-0 UEFI GOP console prints kernel bring-up diagnostics directly to your monitor, then transitions into the desktop and launches the **7-step RusticOS Graphical Installer v2** (`Español` / `English`).
2. Select language, keyboard layout (`ES` / `US`), Dark/Light theme, and timezone.
3. Configure **Internet & Net** (DHCP + Public HTTPS, Static IPv4 + Custom DNS, or Offline Default-Deny).
4. In **Target Disk & Partitioning**, choose:
   - **Erase Disk & Install:** Formats the target NVMe or AHCI disk with a fresh dual-slot A/B GPT layout (`FAT32 ESP` + `RusticFS`).
   - **Dual-Boot Alongside Existing OS (`M70`):** Inspects existing GPT partitions, preserves every existing Windows/Linux/Data partition byte-for-byte, installs RusticOS into unallocated free space, and installs Limine onto the shared ESP at `/EFI/RusticOS/BOOTX64.EFI`.
5. Configure hostname, user credentials, and optional ChaCha20-Poly1305 encrypted `/vault`, then click **Install**.
6. After reaching **100%**, click **Power Off**, remove the USB stick, and select RusticOS in your UEFI boot menu.

Post-install, manage wired networking, Wi-Fi Driver Domain, and native compilation right from `Settings` or Terminal:

```text
net info
wifi status
wifi scan
wifi connect RusticOS-VTx-Bridge <passphrase>
cc /work/hello.c -o /work/hello.elf
exec /work/hello.elf
```

---

## 6. Bare-Metal Diagnostics & Recovery

- **Scrollable Early Boot & Fatal Crash Console (`M69`):** During UEFI startup before the desktop compositor maps the framebuffer, kernel boot milestones (`x2APIC`, `SMP`, `ACPI`, `PCIe`, `VT-x`, `VFS`) scroll directly on the GOP display; on an unrecoverable Ring-0 fault without a serial cable, RusticOS paints a high-contrast crimson diagnostic screen with the panic reason and CPU registers.
- **1-Click USB Hardware Diagnostic Export (`HwDiag` `8/8`):** Insert a FAT32 USB drive, open **Hardware Diagnostics (`HwDiag`)**, verify all 8 subsystems (`Storage`, `Network`, `Audio`, `Input`, `Display`, `ACPI/Power`, `USB/Storage`, `DriverVmDiag`), and click **Export USB Report** to save `/mnt/usb/rustic-hw-report.txt` for offline inspection or issue reporting.
- **Ring-3 Driver Auto-Recovery:** If an audio (`hda-drv` / `virtio-snd-drv`) or network (`e1000e-drv` / `rtl8169-drv` / `virtio-net-drv` / `net-srv`) driver crashes, `supervisor` reclaims its handles, respawns a fresh Ring-3 driver, hot-reattaches it to `rbus-broker`, and posts a `"Driver Recovered"` desktop notification without crashing the desktop (`driver restart <audio|net>`).
- **Live Capability Audit & Revocation:** Open **Live `RBus` Inspector** or **Agent Guard (`[Guard]`) → Audit/Grants** to inspect every Ring-3 process's active `RBus` capabilities and revoke a process's authority in one click while monitoring `/var/audit.log` live.
