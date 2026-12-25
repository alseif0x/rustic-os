<!-- SPDX-License-Identifier: Apache-2.0 -->

# Booting RusticOS (`v2.0`)

RusticOS `v2.0` boots natively on 64-bit `x86_64` UEFI via Limine `12.8.0` under QEMU (`pc-q35-8.2`, `-smp 2`, OVMF) or real bare-metal hardware ([BARE-METAL-GUIDE.md](BARE-METAL-GUIDE.md)). QEMU and host tools run on a reviewed Ubuntu amd64 baseline (`24.04` or `26.04`, natively or through WSL2).

## Quick Run Commands

From the repository root, inside Ubuntu with the [development tools](DEVELOPMENT.md):

```sh
source ~/.cargo/env
python3 tools/environment.py install
cargo xtask check
python3 -m unittest discover -s tools/tests -v

# Run all 26 live -smp 2 UEFI QEMU acceptance scenarios:
python3 tools/boot.py test --timeout 60

# Run the 7-phase bare-metal graphical installer wizard (Live ISO -> blank NVMe GPT install -> cold reboot):
python3 tools/boot.py vm-install --wizard --timeout 90

# Boot the interactive graphical RusticOS v2.0 desktop (auto-selects GTK, SDL, or VNC):
python3 tools/boot.py gui

# Build a single UEFI image without booting:
python3 tools/boot.py image --mode desktop

# Build the reproducible UEFI Live ISO + raw GPT USB disk image release kit:
python3 tools/boot.py release --version v2.0
```

## All 26 Verified Boot Scenarios (`tools/boot.py test`)

| Scenario(s) | Guest & Host Oracle Evidence | QEMU Exit | Runner Exit |
| --- | --- | --- | --- |
| `ok` | `-smp 2` UEFI boot, KASLR, SMP scheduler (`max_concurrent_user=2`), interrupts/timers/RTC, VMOs/threads/futexes, `ET_DYN` PIE + `PT_TLS` + shared `.text`, `rustic-std` PAL, VMO quotas, ACPI `\_S5`, `sdk-probe`, zero leaked frames | `33` | `0` |
| `panic`, `hang`, `invalid` | Terminal kernel panic, bounded hang timeout, and unknown boot-mode rejection | `35` / timeout / `37` | `1` / `124` / `1` |
| `exception`, `gp`, `doublefault`, `timer-stall` | `#UD` (vec 6), `#GP` (vec 13), `#DF` (vec 8 on IST stack), masked-IRQ0 timeout | `39` / timeout | `1` / `124` |
| `memory-ro`, `memory-nx`, `memory-unmapped`, `memory-text-alias`, `memory-guard` | `#PF` W^X, RO, NX, alias, unmapped, and guard-page enforcement (`CR2` verified) | `39` | `1` |
| `block-persist`, `block-readonly`, `block-error`, `block-timeout`, `block-missing` | Block persistence across 2 boots, RO/error/timeout/missing-device contracts + host disk oracle | `33` | `0` |
| `block-ring3` | Isolated Ring-3 modern VirtIO 1.0 `virtio-blk-drv`, deliberate `#UD` crash containment + restart + 2-boot host disk oracle | `33` | `0` |
| `vfs` | 2-boot `RusticFS` CoW + `TmpFs` + `/bin/disk-probe.elf` disk ELF64 + 1 MiB SHA-256 + O(1) snapshot rollback + CRC32C corruption rejection + host `rustic-mkfs fsck` | `33` | `0` |
| `shell` | Dual-storage (`VirtIO-blk` `RusticFS` + `NVMe` `FAT32` `/mnt/fat`), pipes, redirection, CoW `snap`, `/bin/edit.elf`, `fsck.fat` + `rustic-mkfs fsck` | `33` | `0` |
| `rbus` | 7 isolated Ring-3 processes, external `AF_UNIX` MCP JSON-RPC 2.0 client over `virtio-vsock`, `ADR-0002` grants/approvals/O(1) revocation, `/var/audit.log`, CoW rollback | `33` | `0` |
| `nvme` | 2-boot bare-metal Ring-3 PCIe NVMe 1.4 MSI-X driver (`msix_irqs > 0`, 8-sector I/O) + host disk oracle | `33` | `0` |
| `net` | 8 isolated Ring-3 processes, DHCPv4, SNTPv4, Dual-Stack IPv6, OpenSSL TLS 1.3 (`Ed25519`/`ECDSA P-256`/`RSA`), HTTP/2, default-deny egress, `/bin/guest-agent.elf`, Ed25519 `.rpkg` install/tamper-reject/rollback | `33` | `0` |
| `desktop` | Real `1280x800@32` UEFI GOP Ring-3 compositor, TrueType typography, VirtIO hardware input/cursor/drag/resize, taskbar launchers (`Files`, `Terminal`, `Browser`), `W1`–`W5` isolated browser tabs (UTF-8, images, JS, forms, TLS errors), zero leaked frames | `33` | `0` |
| `hardware` | Bare-metal Q35 Ring-3 driver suite: ACPI `FADT`/`DSDT` `\_S5`, `ahci-drv` SATA + host SHA-256 oracle, `e1000e-drv` DHCP, `xhci-drv` USB HID, `virtio-gpu-drv` 2D scanout | `33` | `0` |

## Exit Codes & Evidence Artifacts

The QEMU `isa-debug-exit` device maps kernel exit code `v` to `(v × 2) + 1` (`33` = clean success, `35` = panic, `37` = fatal config, `39` = expected fault). Real ACPI S5 `poweroff` (used by `vm-install --wizard` and live VNC QA suites) exits QEMU cleanly with code `0` (`reclaimed=1`).

Each fixture writes fresh evidence under `artifacts/boot/<mode>/` (`image.json`, `kernel.elf`, `rustic-os.img`, `serial.log`, `qemu.log`, `result.json`), and `artifacts/boot/suite.json` is written only when all 26 scenarios succeed. Licenses for Limine, Rust crates, and bundled TrueType font subsets are copied into `/licenses/` on every image and ISO (see [dependencies.md](dependencies.md)).
