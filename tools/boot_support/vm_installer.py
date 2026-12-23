# SPDX-License-Identifier: Apache-2.0
"""Real-PC UEFI VM simulation: boot Live ISO -> install to blank disk -> eject ISO -> boot installed disk."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import environment
from . import desktop_runner, gui_launcher, iso_builder, net_runner, rbus_runner, shell_runner, vfs_runner

ROOT = environment.ROOT
DEFAULT_DISK_MIB = 256
DEFAULT_VM_MEMORY_MIB = 512
SHELL_PROMPT = shell_runner.SHELL_PROMPT


def target_disk_qemu_args(disk_path, bus="ahci", *, bootindex=2):
    """Build QEMU storage CLI arguments attaching `disk_path` via SATA AHCI, PCIe NVMe, or VirtIO-Blk."""
    disk = str(Path(disk_path).resolve())
    if bus == "ahci":
        return [
            "-drive",
            f"if=none,id=hd0,format=raw,file={disk}",
            "-device",
            f"ide-hd,drive=hd0,bus=ide.1,bootindex={bootindex}",
        ]
    if bus == "nvme":
        return [
            "-drive",
            f"if=none,id=hd0,format=raw,file={disk}",
            "-device",
            f"nvme,serial=rusticpc0,drive=hd0,bootindex={bootindex}",
        ]
    if bus == "virtio":
        return [
            "-drive",
            f"if=none,id=hd0,format=raw,file={disk}",
            "-device",
            f"virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off,bootindex={bootindex}",
        ]
    raise ValueError(f"unsupported disk bus: {bus!r}")


def cdrom_qemu_args(iso_path, *, bootindex=1):
    """Build QEMU UEFI SATA ATAPI CD-ROM arguments attaching a bootable `.iso`."""
    iso = str(Path(iso_path).resolve())
    return [
        "-drive",
        f"if=none,id=cd0,media=cdrom,readonly=on,file={iso}",
        "-device",
        f"ide-cd,drive=cd0,bus=ide.0,bootindex={bootindex}",
    ]


def _base_uefi_vm_args(ovmf_vars, memory_mib, display_args):
    config = environment.CONFIG
    return (
        [
            "qemu-system-x86_64",
            "-machine",
            config["machine"],
            "-accel",
            config["accelerator"],
            "-cpu",
            config["cpu"],
            "-smp",
            "2",
            "-m",
            f"{memory_mib}M",
            "-drive",
            "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive",
            f"if=pflash,format=raw,file={ovmf_vars}",
            "-vga",
            "std",
        ]
        + display_args
        + [
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-no-reboot",
        ]
    )


def verify_installed_disk_externally(disk_path):
    """Independently inspect the GPT table, FAT32 ESP, and RusticFS root partition written by the guest installer."""
    disk_path = Path(disk_path).resolve()
    gpt = iso_builder.verify_gpt_disk_dynamic(disk_path)
    esp_first, esp_last = gpt["esp_lba_range"]
    rfs_first, rfs_last = gpt["rootfs_lba_range"]
    esp_bytes = (esp_last - esp_first + 1) * 512
    rfs_bytes = (rfs_last - rfs_first + 1) * 512
    mkfs_bin = vfs_runner.ensure_mkfs(ROOT)

    with tempfile.TemporaryDirectory(prefix="rustic-disk-verify-") as tmp:
        tmp_root = Path(tmp)
        esp_img = tmp_root / "esp.fat32"
        rfs_img = tmp_root / "rootfs.rfs"
        with disk_path.open("rb") as src:
            src.seek(esp_first * 512)
            esp_img.write_bytes(src.read(esp_bytes))
            src.seek(rfs_first * 512)
            rfs_img.write_bytes(src.read(rfs_bytes))

        # Verify FAT32 EFI partition using external GNU mtools.
        mdir_boot = subprocess.run(
            ["mdir", "-i", str(esp_img), "::/EFI/BOOT"],
            capture_output=True,
            text=True,
            check=True,
        )
        if "BOOTX64  EFI" not in mdir_boot.stdout.upper() and "BOOTX64.EFI" not in mdir_boot.stdout.upper():
            raise RuntimeError(f"BOOTX64.EFI missing from installed FAT32 ESP:\n{mdir_boot.stdout}")
        mdir_slots = subprocess.run(
            ["mdir", "-i", str(esp_img), "::/boot/slot-a"],
            capture_output=True,
            text=True,
            check=True,
        )
        if "KERNEL" not in mdir_slots.stdout.upper():
            raise RuntimeError(f"slot-a/kernel.elf missing from installed ESP:\n{mdir_slots.stdout}")

        # Verify RusticFS root partition with host rustic-mkfs fsck + cat.
        subprocess.run([str(mkfs_bin), "fsck", str(rfs_img)], check=True, capture_output=True)
        cat_marker = subprocess.run(
            [str(mkfs_bin), "cat", str(rfs_img), "/etc/sys/installed.txt"],
            capture_output=True,
            text=True,
            check=True,
        )
        if "installed=1" not in cat_marker.stdout:
            raise RuntimeError(f"unexpected /etc/sys/installed.txt:\n{cat_marker.stdout}")

    return {
        **gpt,
        "esp_verified": True,
        "rootfs_fsck_verified": True,
    }


def install_from_iso_in_vm(
    *,
    iso_path=None,
    disk_path=None,
    disk_mib=DEFAULT_DISK_MIB,
    bus="ahci",
    memory_mib=DEFAULT_VM_MEMORY_MIB,
    timeout=90.0,
):
    """Boot a clean UEFI VM from `rustic-os.iso` with a brand-new blank disk and run `install-os` inside RusticOS."""
    if iso_path is None:
        iso_path = iso_builder.build_bootable_iso("desktop")
    iso_path = Path(iso_path).resolve()

    if disk_path is None:
        disk_path = ROOT / "artifacts/live/rustic-pc-disk.raw"
    disk_path = Path(disk_path).resolve()
    disk_path.parent.mkdir(parents=True, exist_ok=True)
    # Create a completely blank all-zero hard disk image (simulating a brand-new PC drive).
    with disk_path.open("wb") as f:
        f.truncate(disk_mib * 1024 * 1024)

    with tempfile.TemporaryDirectory(prefix="rustic-vm-install-") as tmp:
        ovmf_vars = Path(tmp) / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars)
        cmd = (
            _base_uefi_vm_args(ovmf_vars, memory_mib, ["-display", "none"])
            + cdrom_qemu_args(iso_path, bootindex=1)
            + target_disk_qemu_args(disk_path, bus=bus, bootindex=2)
        )
        print(
            f"[Phase 1] Booting UEFI VM from Live ISO ({iso_path.name}) + blank {disk_mib} MiB {bus.upper()} disk...",
            flush=True,
        )
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        shell = rbus_runner.SerialShellDriver(proc.stdin, proc.stdout.fileno())
        deadline = time.monotonic() + timeout
        try:
            shell.wait_for(SHELL_PROMPT, deadline)
            live_marker = shell.run_command("cat /etc/sys/live.txt", deadline)
            if "live=1" not in live_marker:
                raise RuntimeError(f"VM did not boot into Live ISO rootfs:\n{live_marker}")
            ps_live = shell.run_command("ps", deadline)
            if "ramdisk-drv" not in ps_live:
                raise RuntimeError(f"expected ramdisk-drv in Live ISO session:\n{ps_live}")

            print("[Phase 2] Running `install-os` inside RusticOS Live VM...", flush=True)
            install_out = shell.run_command("install-os", deadline)
            print(install_out.strip(), flush=True)
            if "RUSTIC INSTALL ok=1" not in install_out or "exit_code=0" not in install_out:
                raise RuntimeError(f"in-guest installation failed:\n{install_out}")

            shell.send_paced(b"poweroff\n", deadline)
            proc.wait(timeout=max(10.0, deadline - time.monotonic()))
            shell.drain_nonblocking()
            full_serial = shell.transcript()
            if "RUSTIC SHELL stopped=1 reclaimed=1" not in full_serial:
                raise RuntimeError(f"Live VM did not reclaim cleanly on poweroff:\n{full_serial[-2000:]}")
        finally:
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    print("[Phase 3] Verifying installed GPT + FAT32 EFI + RusticFS disk externally...", flush=True)
    disk_report = verify_installed_disk_externally(disk_path)
    print(
        f"  Verified GPT CRC={disk_report['entries_crc32']}, "
        f"ESP={disk_report['esp_lba_range']}, RusticFS={disk_report['rootfs_lba_range']}",
        flush=True,
    )
    return disk_path, disk_report


def verify_installed_disk_boot(
    disk_path,
    *,
    bus="ahci",
    memory_mib=DEFAULT_VM_MEMORY_MIB,
    timeout=60.0,
):
    """Boot the UEFI VM strictly from the installed disk (ISO EJECTED) and verify real persistence."""
    disk_path = Path(disk_path).resolve()
    expected_driver = {"ahci": "ahci-drv", "nvme": "nvme-drv", "virtio": "virtio-blk-drv"}[bus]

    with tempfile.TemporaryDirectory(prefix="rustic-vm-installed-verify-") as tmp:
        ovmf_vars = Path(tmp) / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars)
        cmd = (
            _base_uefi_vm_args(ovmf_vars, memory_mib, ["-display", "none"])
            + target_disk_qemu_args(disk_path, bus=bus, bootindex=1)
            + net_runner.virtio_net_and_rng_args()
            + desktop_runner.virtio_input_args()
            + desktop_runner.virtio_sound_args()
        )
        print(
            f"[Phase 4] Ejected ISO! Booting UEFI VM strictly from installed {bus.upper()} disk ({disk_path.name})...",
            flush=True,
        )
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        shell = rbus_runner.SerialShellDriver(proc.stdin, proc.stdout.fileno())
        deadline = time.monotonic() + timeout
        try:
            shell.wait_for(SHELL_PROMPT, deadline)
            installed = shell.run_command("cat /etc/sys/installed.txt", deadline)
            if "installed=1" not in installed:
                raise RuntimeError(f"missing installed marker after disk boot:\n{installed}")
            ps_out = shell.run_command("ps", deadline)
            if expected_driver not in ps_out or "ramdisk-drv" in ps_out:
                raise RuntimeError(
                    f"expected rootfs backed by {expected_driver} without ramdisk-drv:\n{ps_out}"
                )
            if "compositor" not in ps_out or "net-srv" not in ps_out:
                raise RuntimeError(f"expected compositor and net-srv running on installed disk:\n{ps_out}")

            # Verify real read-write persistence on the installed GPT RusticFS partition.
            shell.run_command("echo installed-pc-boot-ok > /work/pc-boot.txt", deadline)
            readback = shell.run_command("cat /work/pc-boot.txt", deadline)
            if "installed-pc-boot-ok" not in readback:
                raise RuntimeError(f"persistence check failed:\n{readback}")
            shell.run_command("sync", deadline)

            shell.send_paced(b"poweroff\n", deadline)
            proc.wait(timeout=max(10.0, deadline - time.monotonic()))
            shell.drain_nonblocking()
            full_serial = shell.transcript()
            if "RUSTIC SHELL stopped=1 reclaimed=1" not in full_serial:
                raise RuntimeError(
                    f"Installed VM did not reclaim cleanly on poweroff:\n{full_serial[-2000:]}"
                )
        finally:
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    # Cross-check persisted file externally on the GPT RusticFS partition!
    gpt = iso_builder.verify_gpt_disk_dynamic(disk_path)
    rfs_first, rfs_last = gpt["rootfs_lba_range"]
    mkfs_bin = vfs_runner.ensure_mkfs(ROOT)
    with tempfile.TemporaryDirectory(prefix="rustic-persist-check-") as tmp:
        rfs_img = Path(tmp) / "rootfs.rfs"
        with disk_path.open("rb") as src:
            src.seek(rfs_first * 512)
            rfs_img.write_bytes(src.read((rfs_last - rfs_first + 1) * 512))
        subprocess.run([str(mkfs_bin), "fsck", str(rfs_img)], check=True, capture_output=True)
        persisted = subprocess.run(
            [str(mkfs_bin), "cat", str(rfs_img), "/work/pc-boot.txt"],
            capture_output=True,
            text=True,
            check=True,
        )
        if "installed-pc-boot-ok" not in persisted.stdout:
            raise RuntimeError(f"persisted file missing from GPT RusticFS partition:\n{persisted.stdout}")
    print("[Phase 5] Installed VM booted autonomously with ZERO ISO, persisted writes, and reclaimed 100% frames!", flush=True)
    return True


def launch_installed_vm_gui(
    disk_path,
    *,
    bus="ahci",
    display="auto",
    vnc_port=5900,
    memory_mib=DEFAULT_VM_MEMORY_MIB,
):
    """Boot the installed RusticOS hard disk interactively with real GUI display and zero ISO attached."""
    disk_path = Path(disk_path).resolve()
    if not disk_path.is_file():
        raise RuntimeError(f"installed disk not found: {disk_path}")

    available = gui_launcher.query_display_backends()
    backend = gui_launcher.select_display(display, available)

    with tempfile.TemporaryDirectory(prefix="rustic-pc-gui-") as tmp:
        ovmf_vars = Path(tmp) / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars)
        cmd = (
            _base_uefi_vm_args(
                ovmf_vars, memory_mib, gui_launcher.display_args_for(backend, vnc_port)
            )
            + target_disk_qemu_args(disk_path, bus=bus, bootindex=1)
            + net_runner.virtio_net_and_rng_args()
            + desktop_runner.virtio_input_args()
            + desktop_runner.virtio_sound_args()
        )
        if backend == "vnc":
            print(
                f"RusticOS Installed PC VM running on vnc://127.0.0.1:{vnc_port} (no ISO attached!)",
                flush=True,
            )
        else:
            print(
                f"Booting RusticOS Installed PC VM ({bus.upper()} disk, NO ISO) with QEMU `{backend}` display...",
                flush=True,
            )

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            gui_launcher._relay_serial_interactive(proc)
        except KeyboardInterrupt:
            print("\nPowering off RusticOS Installed PC VM cleanly (ACPI S5)...", flush=True)
            try:
                if proc.poll() is None and proc.stdin is not None:
                    gui_launcher._send_paced_bytes(proc.stdin, b"poweroff\n")
                    proc.wait(timeout=8.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        finally:
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    return 0
