<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS v5.0 Bare-Metal Deployment & Hardware Guide

This guide covers generating, verifying, flashing, booting, remote-debugging over OpenSSH, and OTA-updating **RusticOS v5.0 ("Aurora Forge")** on 64-bit `x86_64` UEFI PCs and laptops (as well as virtual machines simulating bare-metal hardware, including nested-KVM Intel VT-x + VT-d IOMMU).

---

## 1. Building and Verifying the Reproducible v5.0 Release Kit

From a Linux build host with Rust (`1.98.1`, `x86_64-unknown-none`, `wasm32-wasip1`), `mtools`, `dosfstools`, and `xorriso` installed:

```bash
python3 tools/boot.py release --version v5.0
python3 tools/build_rcc_rpkg.py --out-dir artifacts/release/v5.0 --version 5.0.0
```

This generates and independently verifies the UEFI media artifacts under `artifacts/release/v5.0/` (paired with the 8 Ed25519-signed `.rpkg` packages and signed repository index published in the official GitHub Release):

| Artifact | Format | Purpose |
| :--- | :--- | :--- |
| `rustic-os-v5.0-x86_64.iso` | Hybrid UEFI El-Torito ISO-9660 | Aurora Forge v5 Live RAM-Mode Desktop (`Try Live`), all 15 redesigned GUI apps, `/bin/sshd.elf`, `/lib/ld-rustic.so`, `/bin/std-smoke.elf`, `/bin/rcc.elf` v2, `/bin/linux-run.elf`, `/bin/demo3d.elf`, offline `Q8_0` `ai.infer`, and Non-Destructive Dual-Boot Graphical Installer (`install-gui.elf`); compatible with Ventoy, Rufus (ISO/DD), and virtual CD/DVD drives |
| `rustic-os-v5.0-x86_64.img` | Raw GPT UEFI Disk Image (130 MiB) | Direct USB flashable image with Protective MBR, dual CRC32 GPT headers, 64 MiB FAT32 ESP (A/B kernel slots auto-mounted at `/boot/esp`), and 64 MiB `RusticFS` root |
| `*.rpkg` (8 signed packages) | Ed25519-signed `RUSTPKG1` | `rcc-toolchain`, `c11-chip8`, `wasm-synth`, `wasm-rust-notes`, `lua-5.4`, `sqlite3`, `quickjs`, and `rustic-doom3d` plus `index.sig` & `catalog.json` |
| `SHA256SUMS` | GNU `sha256sum` manifest | Cryptographic integrity manifest covering every image, package, public key, and metadata file |
| `release-manifest.json` | Structured build metadata | Commit SHA, byte sizes, ISO-9660/El-Torito verification, GPT CRC32, and packaged Ring-3 applications |

Verify checksums before flashing:

```bash
cd artifacts/release/v5.0 && sha256sum -c SHA256SUMS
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
sudo dd if=artifacts/release/v4.0/rustic-os-v4.0-x86_64.iso of=/dev/sdX bs=4M status=progress conv=fsync
sync
```

### Windows (Rufus or BalenaEtcher)

- **Rufus:** Select `rustic-os-v4.0-x86_64.iso` (or `.img`), choose **GPT / UEFI (non-CSM)**, and select **Write in DD Image mode** when prompted.
- **BalenaEtcher:** Select either `.iso` or `.img`, pick the target USB drive, and click **Flash**.
- **Ventoy:** Copy `rustic-os-v4.0-x86_64.iso` directly onto the Ventoy data partition and choose it from the UEFI Ventoy boot menu.

---

## 3. Required UEFI Firmware (BIOS) Settings

Before booting RusticOS on a physical PC or laptop, enter UEFI setup (`F2`, `F10`, `F12`, or `Del` at power-on) and confirm:

1. **Boot Mode:** Pure **UEFI 64-bit** (Legacy/CSM is not required and should be disabled).
2. **Secure Boot:** **Disabled** (RusticOS `v4.0` ships an unsigned open-source Limine UEFI loader and kernel; `Shim`/MOK signing is tracked as a post-`v4.0` horizon).
3. **Storage Controller Mode:** **AHCI** or **NVMe** (disable Intel RST / RAID / VMD mode if present on laptops so NVMe/SATA controllers expose standard PCIe BARs).
4. **USB xHCI Handoff:** Enabled when available (`xhci-drv` also executes the xHCI 1.2 §7.1 `USBLEGSUP` BIOS-to-OS semaphore handoff automatically).
5. **Virtualization & IOMMU (Optional, for Driver Domain Wi-Fi/BT):** Enable **Intel VT-x + Intel VT-d** (or **AMD-V + AMD-Vi**) to run the isolated `driver-vm-srv` Linux `bzImage` driver micro-VM.
6. **TPM 2.0 (Optional):** Enable firmware TPM (`fTPM` / `PTT` / discrete TPM 2.0 CRB/TIS) for TPM telemetry and PCR0 `/vault` sealing support.

---

## 4. Supported Hardware Matrix (`v4.0`)

Every hardware driver in RusticOS runs **isolated in Ring-3 user space** under `#![forbid(unsafe_code)]` with capability-scoped MMIO/DMA/port grants and automatic supervisor watchdog recovery. See [ROADMAP-V4.md](ROADMAP-V4.md#honest-v40-verification-matrix) for the explicit distinction between live QEMU/OVMF/nested-KVM verification and host-unit-tested / physical silicon paths.

| Subsystem | Supported Hardware / Class Protocols | Ring-3 Driver / Service | Notes |
| :--- | :--- | :--- | :--- |
| **CPU, Memory & Virtualization** | 64-bit `x86_64` SMP up to **256 GiB** RAM (dynamic HHDM bitmap), 64 MiB kernel heap, **SMEP/SMAP/UMIP**, **XSAVE64/AVX**, native **`x2APIC`** + `xAPIC`, multi-DRHD **Intel VT-d** per-driver IOMMU (`DOMAIN_ID 2..=17`), AMD-Vi `IVRS` parser, **Intel VT-x** (VMRESUME/IRQ/Unrestricted Guest/`VM_MAP_PCI_BAR`) & **AMD-V** (`SVM`/`NPT`) | `kernel` (`apic`, `mm`, `vmx`, `svm`, `iommu`) | Verified live under nested-KVM Intel VT-x + Intel VT-d; AMD-V/AMD-Vi verified via host unit tests (awaiting physical AMD silicon validation) |
| **Display & 3D Graphics** | UEFI GOP framebuffer (up to `1920x1200@32bpp`), dynamic `VirtIO-GPU` (`1280x800` / `1920x1080`) + VSync + Gallium `VirGL` 3D pipeline (with honest 2D fallback), zero-copy VMO surfaces, HiDPI (`100|150|200%`), multi-monitor (`Primary-0` + `Virtual-1`), `SemanticTree` Accessibility suite | `compositor`, `virtio-gpu-drv`, `demo3d` | Scrollable early Ring-0 GOP boot/crash console hands off cleanly to Ring-3 compositor; live resolution, HiDPI, multi-monitor, and a11y controls |
| **Storage (NVMe & SATA & USB)** | PCIe NVMe 1.x/2.x SSDs (`512B`/`4Kn`, multi-NS, `CAP.TO`, `DSM`/TRIM), PCIe AHCI 1.x (`TRIM`), USB 3.x xHCI Mass Storage (`BOT`/`SCSI`, FAT32 hotplug at `/mnt/usb`), VirtIO-blk 1.0 | `nvme-drv`, `ahci-drv`, `xhci-drv`, `virtio-blk-drv` | `RusticFS` 1 MiB LRU cache, symlinks/hardlinks, file-backed `mmap`, safe USB flush & unmount via `eject /mnt/usb` |
| **Networking (PCIe & USB)** | Intel `e1000e` (`82574L`, `I219`, `I225`, `I226`), Realtek `RTL8168`/`RTL8169`/`RTL8125`/`RTL8125B` 2.5GbE, VirtIO-Net 1.0; USB `CDC-ECM`, `CDC-NCM`, `RNDIS`, `RTL8152/8153/8156`, `AX88179/178A` | `e1000e-drv`, `rtl8169-drv`, `virtio-net-drv`, `xhci-drv`, `net-srv` | Dual-Stack IPv4/IPv6 SLAAC, DHCPv4, RFC 8484 DoH, HTTP/2 + HPACK, TLS 1.3 (`X25519`, `ECDSA P-256`, `RSA`) |
| **Wi-Fi / Bluetooth (Driver Micro-VM)** | Isolated Ring-3 **Linux `bzImage` + OASIS VirtIO 1.2 MMIO** (`virtio-net`/`virtio-console`) micro-VM with bidirectional L2 Wi-Fi bridge & Bluetooth 5.x H4 HCI codec (`hci-standby` when no BT controller attached) | `driver-vm-srv`, `rbus-broker` | Exposes `net.wifi_*` & `bt.*` (`Settings` Wi-Fi/BT tab, `wifi`/`bt` CLI, `HwDiag` `8/8`) with zero GPL code in kernel |
| **Input (USB, I2C-HID & PS/2)** | xHCI USB HID (Boot + full Report Descriptor parser), **I2C-HID touchpads** (Intel LPSS / AMD DesignWare + ACPI `PNP0C50`), i8042 PS/2 (`US`/`ISO-ES` + IntelliMouse wheel) | `xhci-drv`, `i2c-hid-drv`, `ps2-drv`, `virtio-input-drv` | Modular Ring-3 input isolation with zero kernel input drivers |
| **Audio (Full-Duplex Playback & Capture)** | Intel HDA, USB Audio Class 1.0 (`UAC 1.0`), VirtIO-Snd (`QUEUE_TX` + `QUEUE_RX` capture ring) | `hda-drv`, `xhci-drv`, `virtio-snd-drv` | 4-channel 48 kHz stereo `S16_LE` PCM VMO playback + capability-gated `audio_capture` recording (`audio capture ...`) |
| **Power, ACPI AML & TPM 2.0** | Pure-Rust **ACPI 6.5 AML bytecode interpreter**, EC battery/backlight/thermal, CPU HWP/P-state & S3 modes, ACPI `\_S5` Shutdown/Reset, **TPM 2.0 CRB/TIS** driver & PCR0 `/vault` sealing | `kernel`, `supervisor`, `hwdiag` | `power` & `tpm` CLI, live taskbar AC/Battery indicator, and `HwDiag` **8/8** self-test |
| **Runtime, Toolchains, Web & Offline AI** | Dynamic linker `/lib/ld-rustic.so`, `rustic-std` PAL v3 + `pthreads`, typed self-hosted `/bin/rcc.elf` v2, Ring-3 static-PIE Linux binary sandbox (`/bin/linux-run.elf`), `RusticBrowser v9` (`Canvas2D`/CSSv9/timers), on-device quantized `Q8_0` local AI (`ai.infer`) | `ld-rustic`, `rcc`, `linux-compat`, `browser-tab`, `rbus-broker`, `assistant` | Works 100% offline with zero external network or AI API dependencies |

---

## 5. Graphical Installation (Erase Disk or Non-Destructive Dual-Boot GPT)

1. Boot from the Live USB / ISO. The scrollable early Ring-0 UEFI GOP console prints kernel bring-up diagnostics directly to your monitor, then transitions into the desktop and launches the **7-step RusticOS Graphical Installer v2** (`Español` / `English`).
2. Select language, keyboard layout (`ES` / `US`), Dark/Light theme, and timezone.
3. Configure **Internet & Net** (DHCP + Public HTTPS, Static IPv4 + Custom DNS, or Offline Default-Deny).
4. In **Target Disk & Partitioning**, choose:
   - **Erase Disk & Install:** Formats the target NVMe or AHCI disk with a fresh dual-slot A/B GPT layout (`FAT32 ESP` + `RusticFS`).
   - **Dual-Boot Alongside Existing OS:** Inspects existing GPT partitions, preserves every existing Windows/Linux/Data partition byte-for-byte, installs RusticOS into unallocated free space, and installs Limine onto the shared ESP at `/EFI/RusticOS/BOOTX64.EFI`.
5. Configure hostname, user credentials, and optional ChaCha20-Poly1305 encrypted `/vault`, then click **Install**.
6. After reaching **100%**, click **Power Off**, remove the USB stick, and select RusticOS in your UEFI boot menu.

Post-install, exercise core `v4.0` subsystems right from `Settings` or Terminal:

```text
power
tpm
wifi status
bt status
exec /bin/std-smoke.elf
cc /work/hello.c -o /work/hello.elf && exec /work/hello.elf
audio capture info
ui monitors
ui scale 150
ui a11y screen_reader=1
ai info
ai infer create a cow mission to audit /work
demo3d /bin/demo3d.elf bg=1
```

---

## 6. Bare-Metal `v4.1` Diagnostics, OpenSSH Remote Debugging & LAN A/B OTA Updates

### Live Diagnostics (`dmesg`, `lspci` & Enriched USB Export)
1. **Early Boot & Verbose Crash Screen:** Limine boots the kernel and the scrollable Ring-0 UEFI GOP console hands off cleanly to the Ring-3 desktop; on any Ring-0 panic, the crimson crash screen prints the trailing Ring-0 `klog` ring buffer directly on screen.
2. **Terminal Diagnostics:** Run `dmesg 40` and `lspci` to inspect the 16 KiB kernel log ring and every discovered PCIe device (Vendor:Device, class/subclass, BAR0, claimed/free).
3. **1-Click USB Diagnostic Bundle (`HwDiag`):** Insert a FAT32 USB drive, open **Hardware Diagnostics (`HwDiag`)**, and click **Export USB Report** to write `/mnt/usb/rustic-hw-report.txt` (containing all 9 subsystem self-tests, `sys.hw_info`, full `lspci` inventory, and `dmesg`).

### Remote Debugging Over Real OpenSSH (`sshd`)
On the RusticOS target PC (connected via Ethernet or USB-Ethernet):

```text
net info
sshd add-key ssh-ed25519 AAAA... you@dev-pc
sshd start 22
sshd status
```

(Or toggle **SSH Remote Access** ON in `Settings → Network`.) Then from your development PC:

```bash
ssh -i ~/.ssh/id_ed25519 joe@<rusticos-ip> "uname && dmesg 30 && lspci"
ssh -i ~/.ssh/id_ed25519 joe@<rusticos-ip>
```

### Atomic A/B OTA System Updates Over LAN (`tools/ota_server.py`)
Installed GPT systems automatically mount their FAT32 EFI System Partition at `/boot/esp`. To push a freshly compiled kernel + userland update from your dev PC over TLS 1.3 HTTPS without reflashing USB media:

```bash
# On your Linux dev host:
python3 tools/ota_server.py build --out-dir /tmp/rustic-ota --version 4.1.1 --kernel target/x86_64-unknown-none/release/rustic-os
python3 tools/ota_server.py serve --dir /tmp/rustic-ota --host 0.0.0.0 --port 8443
```

On the RusticOS target PC (after trusting `ota-ca.der` and `ota-trusted.pub`):

```text
net load-trust /etc/ssl/ota-ca.der rtc
net allow ota.rustic.local https 8443 <dev-pc-ip>
pkg check-update https://ota.rustic.local:8443/repo/index.sig ip=<dev-pc-ip> pubkey=/etc/pkg/ota-trusted.pub
pkg sys-upgrade https://ota.rustic.local:8443/repo/index.sig ip=<dev-pc-ip> pubkey=/etc/pkg/ota-trusted.pub
reboot
# After confirming the new slot boots cleanly (or revert in O(1) with `pkg slot-rollback`):
pkg health-confirm
```

---

## 7. Intel 12th–14th Gen Laptops (e.g. ASUS Zenbook 14 OLED UX3402Z) & Offline Wi-Fi Driver Domain

### Bare-Metal Boot & HiDPI OLED Readiness (`v5.1+`)
- **Line-1 Early UEFI GOP Console & On-Screen Exceptions:** The kernel initializes the Limine UEFI GOP console immediately on entry before `Memory::initialize()`, prints numbered bring-up stages (`[boot] 1/7..7/7`), skips absent LPC COM1 ports via a 16550A scratch-register probe, and renders any Ring-0 CPU exception directly onto the crimson on-screen crash banner.
- **PIC-Independent LAPIC System Clock:** On Intel Alder Lake / Raptor Lake / Meteor Lake laptops running in native `x2APIC` mode (where legacy 8259 PIC IRQ0 may not fire), LAPIC timer calibration uses CPUID `0x15`/`0x16` + `rdtsc` with polled PIT Channel 2 fallback and runs the 100 Hz system clock on BSP LAPIC (`VECTOR_BSP_TICK = 250`).
- **HiDPI OLED / 4K User Heap Scaling:** Systems with `> 1 GiB` RAM automatically scale per-process user heap quotas up to `128 MiB` (`256 MiB` combined process RAM), giving `compositor` headroom for `2880×1800` OLED and `3840×2160` 4K framebuffers plus wallpaper caches.

### Preparing a Local Wi-Fi + Bluetooth Driver-Domain & Secure-Boot-Signed Live ISO (Zero GPL/Proprietary Blobs in Git)
RusticOS keeps its repository strictly Apache-2.0 with zero GPL kernel binaries, proprietary firmware blobs, or third-party signed EFI binaries committed to Git. Native Ring-3 drivers cover UEFI GOP (`2880×1800` / `4K`), NVMe/AHCI storage, **concurrent** I2C-HID Precision Touchpad (`apps/i2c-hid-drv`, Intel Alder/Raptor/Meteor Lake LPSS + ASUS/ELAN/Goodix), built-in PS/2 keyboard (`apps/ps2-drv`), USB xHCI (`apps/xhci-drv`), HDA audio (`apps/hda-drv`), Ethernet, ACPI AML, and TPM 2.0 simultaneously.

To attach your local Linux host's `bzImage`, Intel Wi-Fi (`iwlwifi-so-a0-gf-a0*`) + Bluetooth (`intel/ibt-0040-0041*`) firmware/modules, AND sign the Live ISO with Microsoft-signed `shim` + your own MOK key (so UEFI **Secure Boot can stay ENABLED** alongside Windows 11/BitLocker):

```bash
# 1. Generate your personal offline MOK / Secure Boot signing keys (once, chmod 0600):
python3 tools/secure_boot.py keygen --out-dir artifacts/secure-boot-keys --cn-prefix "RusticOS MOK"

# 2. If /boot/vmlinuz-* is root-only (0600), copy a readable copy into /tmp first:
sudo cp /boot/vmlinuz-$(uname -r) /tmp/rustic-vmlinuz && sudo chmod 0644 /tmp/rustic-vmlinuz

# 3. Assemble the offline Wi-Fi + Bluetooth Driver-Domain bundle (bzImage + compact initramfs.cpio.gz):
python3 tools/build_wifi_driver_domain.py \
  --kernel /tmp/rustic-vmlinuz \
  --profile ux3402z \
  --out-dir artifacts/wifi-domain

# 4. Build a Secure-Boot-signed UEFI Live ISO (Microsoft-signed shim + SBAT/MOK-signed Limine + BLAKE2b-512 sealed kernel & rootfs):
python3 tools/boot.py iso \
  --wifi-domain artifacts/wifi-domain \
  --secure-boot-keys artifacts/secure-boot-keys
```

- **First Boot with Secure Boot ENABLED (10-second one-time MOK enrollment):** Your laptop's UEFI trusts Microsoft-signed `/EFI/BOOT/BOOTX64.EFI` (`shimx64.efi.signed`), which launches blue MokManager (`mmx64.efi`). Choose **Enroll key from disk** → select the USB drive → select **`RUSTICOS-MOK.cer`** → **Continue** → **Yes** → **Reboot**. From the second boot onward, RusticOS boots directly with Secure Boot **ON** and full cryptographic verification (`shim` → MOK-signed Limine → BLAKE2b-512 `limine.conf` → `kernel.elf` & `rootfs.rfs`). With Secure Boot OFF, `shim` chains transparently into Limine with zero prompts.
- **BIOS Settings for ASUS UX3402Z:** Enable **Intel VT-x + Intel VT-d** (for `driver-vm-srv` PCIe `02:80` Wi-Fi isolation at virtual slot `00:02.0`, `BAR0 = 0xFE00_0000`) and disable **Intel VMD** if you plan to install onto the internal NVMe SSD. Note that full stock Linux `iwlwifi` bring-up on physical CNVi silicon and Intel SOF DSP audio (vs legacy HDA) are active bare-metal bring-up paths that may require board-specific iteration from live `HwDiag` / `dmesg` logs.
- **"0 disks" in the live installer:** if the hardware card says the SSD is hidden by Intel VMD, disable VMD in the BIOS setup. An existing Windows installation may stop booting after that change unless its storage driver was prepared first.
- **Touchpad diagnostics:** when the touchpad driver cannot start, the same card shows `touchpad: E<code>`:

  | Code | Meaning |
  | --- | --- |
  | `E3` | No known I2C controller in the PCI inventory |
  | `E4` | The kernel refused the claim or enable |
  | `E5` | `BAR0` cannot be mapped (left unassigned by firmware, no safe gap found) |
  | `E6` | Registers read as all-ones (function still powered down) |
  | `E7` | The function is not a working DesignWare controller |
  | `E8` | No device answered on any bus |
  | `E9` | The I2C bus is stuck |
  | `E10` | A device answered but rejected HID initialization |
