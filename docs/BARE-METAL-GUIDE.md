<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS v2.0 Bare-Metal Deployment & Hardware Guide

This guide covers generating, verifying, flashing, and booting RusticOS on real 64-bit x86_64 UEFI PCs and laptops (as well as virtual machines simulating bare-metal hardware).

---

## 1. Building and Verifying the Reproducible v2.0 Release Kit

From a Linux build host with Rust (`1.98.1`, `x86_64-unknown-none`, `wasm32-wasip1`), `mtools`, `dosfstools`, and `xorriso` installed:

```bash
python3 tools/boot.py release --version v2.0
```

This generates and independently verifies the UEFI media artifacts under `artifacts/release/v2.0/` (paired with the 7 Ed25519-signed `.rpkg` packages and signed repository index published in the official GitHub Release):

| Artifact | Format | Purpose |
| :--- | :--- | :--- |
| `rustic-os-v2.0-x86_64.iso` | Hybrid UEFI El-Torito ISO-9660 | Live Desktop & Graphical 7-Step Installer (`install-gui.elf`); compatible with Ventoy, Rufus (ISO/DD), and virtual CD/DVD drives |
| `rustic-os-v2.0-x86_64.img` | Raw GPT UEFI Disk Image (130 MiB) | Direct USB flashable image with Protective MBR, dual CRC32 GPT headers, 64 MiB FAT32 ESP (A/B kernel slots), and 64 MiB `RusticFS` root |
| `*.rpkg` (7 signed packages) | Ed25519-signed `RUSTPKG1` | `c11-chip8`, `wasm-synth`, `wasm-rust-notes`, `lua-5.4`, `sqlite3`, `quickjs`, and `rustic-doom3d` plus `index.sig` & `catalog.json` |
| `SHA256SUMS` | GNU `sha256sum` manifest | Cryptographic integrity manifest covering every image, package, public key, and metadata file |
| `release-manifest.json` | Structured build metadata | Commit SHA, byte sizes, ISO-9660/El-Torito verification, GPT CRC32, and packaged Ring-3 applications |

Verify checksums before flashing:

```bash
cd artifacts/release && sha256sum -c SHA256SUMS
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
sudo dd if=artifacts/release/v2.0/rustic-os-v2.0-x86_64.iso of=/dev/sdX bs=4M status=progress conv=fsync
sync
```

### Windows (Rufus or BalenaEtcher)

- **Rufus:** Select `rustic-os-v2.0-x86_64.iso` (or `.img`), choose **GPT / UEFI (non-CSM)**, and select **Write in DD Image mode** when prompted.
- **BalenaEtcher:** Select either `.iso` or `.img`, pick the target USB drive, and click **Flash**.
- **Ventoy:** Copy `rustic-os-v2.0-x86_64.iso` directly onto the Ventoy data partition and choose it from the UEFI Ventoy boot menu.

---

## 3. Required UEFI Firmware (BIOS) Settings

Before booting RusticOS on a physical PC or laptop, enter UEFI setup (`F2`, `F10`, `F12`, or `Del` at power-on) and confirm:

1. **Boot Mode:** Pure **UEFI 64-bit** (Legacy/CSM is not required and should be disabled).
2. **Secure Boot:** **Disabled** (RusticOS v1.0 ships an unsigned open-source Limine UEFI loader and kernel).
3. **Storage Controller Mode:** **AHCI** or **NVMe** (disable Intel RST / RAID / VMD mode if present on laptops so NVMe/SATA controllers expose standard PCIe BARs).
4. **USB xHCI Handoff:** Enabled when available (RusticOS's `xhci-drv` also executes the xHCI 1.2 §7.1 `USBLEGSUP` BIOS-to-OS semaphore handoff automatically).

---

## 4. Supported Bare-Metal Hardware Matrix

Every hardware driver in RusticOS runs **isolated in Ring-3 user space** with capability-scoped MMIO/DMA/port grants and automatic supervisor watchdog recovery (`M33`).

| Subsystem | Supported Hardware | Ring-3 Driver | Notes |
| :--- | :--- | :--- | :--- |
| **Display** | Any UEFI GOP framebuffer (up to `1920x1200@32bpp` / FullHD `1080p`), VirtIO-GPU 2D | `compositor`, `virtio-gpu-drv` | Early Ring-0 GOP boot console (`BGRX32`/`RGBX32`/`24bpp`) hands off cleanly to Ring-3 compositor |
| **Storage (NVMe)** | PCIe NVMe 1.x/2.x SSDs (`512B` and native `4Kn` `4096B` LBA, multi-namespace `CNS=2`) | `nvme-drv` | Supports installing to non-zero namespace IDs and 4Kn drives |
| **Storage (SATA)** | PCIe AHCI 1.x SATA controllers (HDD/SSD) | `ahci-drv` | DMA PRDT reads/writes + `FLUSH CACHE` |
| **Storage (USB)** | USB 3.0 xHCI Mass Storage (BOT / SCSI, FAT32 hotplug at `/mnt/usb`) | `xhci-drv` | Safe flush & unmount via taskbar `[USB]` or `eject /mnt/usb` |
| **Storage (Virtual)** | Modern VirtIO 1.0 Block (`virtio-blk-pci`) | `virtio-blk-drv` | Full CoW `RusticFS` with Castagnoli CRC32C |
| **Networking (PCIe)** | Intel PRO/1000e (`e1000e`), Realtek `RTL8168`/`RTL8169`, VirtIO-Net 1.0 | `e1000e-drv`, `rtl8169-drv`, `virtio-net-drv` | Dual-Stack IPv4/IPv6 SLAAC, DHCPv4, RFC 8484 DoH, HTTP/2 + HPACK + Connection Pool, TLS 1.3 (`X25519`, `ECDSA P-256`, `RSA`) |
| **Networking (USB)** | USB-Ethernet `CDC-ECM` and MS-`RNDIS` 1.0 dongles over xHCI | `xhci-drv` | Automatic multi-config descriptor scan & zero-PCI-NIC fallback |
| **Input (USB & Laptop)** | xHCI USB HID Keyboard + Mouse/Wheel, i8042 PS/2 Keyboard (`US` & `ISO-ES` AltGr/dead-keys) + Touchpad/Mouse + IntelliMouse 4-byte Scroll Wheel (`REL_WHEEL`) | `xhci-drv`, `ps2-drv`, `virtio-input-drv` | Automatic `0xF3 200/100/80` IntelliMouse probe with 3-byte PS/2 fallback |
| **Audio** | Intel High Definition Audio (HDA), VirtIO-Snd | `hda-drv`, `virtio-snd-drv` | 4-channel 48 kHz stereo `S16_LE` PCM VMO mixer + pure-Rust `.wav` decoder |
| **Power & Thermal** | ACPI `FADT`/`ECDT`/`DSDT`/`SSDT` AC/Battery/Thermal + Intel CPU DTS MSR + ACPI `\_S5` Shutdown & Reset | `kernel`, `supervisor`, `hwdiag` | Live Taskbar AC/Battery + temperature indicator, `power` CLI, and `HwDiag` 7/7 self-test |
| **Clock, Crypto & Profiles** | Hardware CMOS RTC + RFC 4330 SNTPv4 sync, VirtIO-RNG / RDRAND | `kernel`, `net-srv`, `rbus-broker`, `virtio-rng-drv` | ChaCha20-Poly1305 `/vault`, isolated per-user encrypted profiles & keyrings, Ed25519 signed `.rpkg` packages |

---

## 5. Graphical Installation & Networking Setup

1. Boot from the Live USB / ISO. The early Ring-0 UEFI GOP console prints kernel bring-up diagnostics directly to your monitor, then transitions into the desktop and launches the **7-step RusticOS Graphical Installer** (`Español` / `English`).
2. Select language, keyboard layout (`ES` / `US`), Dark/Light theme, and timezone.
3. In **Step 4 (Internet & Net)**:
   - Choose **DHCP + Public HTTPS** (loads public Root CAs and validates TLS 1.3 via CMOS RTC) or **Offline / Default-Deny**.
   - For enterprise or static LAN environments without DHCP, toggle **IPv4: Static** and enter your IPv4 address, Netmask, Gateway, and Custom DNS resolver (`1.1.1.1`, `8.8.8.8`, or local DNS). Settings are written to `/etc/net/config.cfg` and restored automatically on every boot.
4. Select your target NVMe or AHCI disk, configure hostname/username and optional encrypted `/vault` passphrase, and click **Erase Disk & Install**.
5. After reaching **100%**, click **Power Off**, remove the USB stick, and power on to boot directly from your installed GPT disk (complete with dual-slot A/B kernel rollback).
6. Post-install, you can adjust Static IPv4, Custom DNS, DHCP renewal, SNTP clock sync, and `ADR-0002` egress firewall profiles live from **Settings → Network** (`[Set]` tray button) or from Terminal:

```text
net info
net static 192.168.1.50 255.255.255.0 192.168.1.1 1.1.1.1
net profile public_web
net ntp 192.168.1.1
net dhcp
```

---

## 6. Bare-Metal Diagnostics & Recovery

- **Early Boot Screen:** During UEFI startup before the desktop compositor maps the framebuffer, kernel boot milestones (`SMP`, `ACPI`, `PCIe`, `VFS`) are drawn directly on screen via the lock-free Ring-0 GOP console.
- **Fatal Panic Screen:** If an unrecoverable Ring-0 fault occurs on hardware without a serial cable, RusticOS paints a high-contrast crimson diagnostic banner with the panic reason and CPU registers directly onto the UEFI GOP display.
- **Ring-3 Driver Auto-Recovery:** If an audio (`hda-drv` / `virtio-snd-drv`) or network (`e1000e-drv` / `rtl8169-drv` / `virtio-net-drv` / `net-srv`) driver crashes, `supervisor` automatically reclaims its handles, respawns a fresh Ring-3 driver, hot-reattaches it to `rbus-broker`, and posts a `"Driver Recovered"` desktop notification without crashing the desktop. You can also trigger recovery manually from **System Monitor (`[SysMon]`)** or `driver restart <audio|net>`.
- **Live Capability Audit & Revocation:** Open **Agent Guard (`[Guard]`) → Audit/Grants** to inspect every Ring-3 process's active `RBus` capabilities and revoke a process's authority in one click while monitoring `/var/audit.log` live.
