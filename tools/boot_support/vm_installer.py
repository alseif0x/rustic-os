# SPDX-License-Identifier: Apache-2.0
"""Real-PC UEFI VM simulation: boot Live ISO -> install to blank disk -> eject ISO -> boot installed disk."""
from pathlib import Path
import re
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
SERIAL_LOGIN_PROMPT = "RusticOS login: "
SERIAL_PASSWORD_PROMPT = "Password: "


def _authenticate_serial_console(shell, username, password, deadline, *, denied_account=None):
    """Verify installed-system serial login rejects bad/non-admin credentials, suppresses echo, and unlocks shell."""
    pre_login = shell.wait_for(SERIAL_LOGIN_PROMPT, deadline)
    if SHELL_PROMPT in pre_login:
        raise RuntimeError(f"shell prompt appeared before serial login gate:\n{pre_login}")

    bad_password = "bad-serial-pass!"
    shell.send_paced((username + "\n").encode("utf-8"), deadline)
    shell.wait_for(SERIAL_PASSWORD_PROMPT, deadline)
    shell.send_paced((bad_password + "\n").encode("utf-8"), deadline)
    reject_segment = shell.wait_for(SERIAL_LOGIN_PROMPT, deadline)
    if "Login incorrect" not in reject_segment:
        raise RuntimeError(
            f"expected 'Login incorrect' after wrong serial password:\n{reject_segment}"
        )
    if bad_password in reject_segment:
        raise RuntimeError(f"wrong serial password leaked in serial echo:\n{reject_segment}")

    if denied_account is not None:
        std_user, std_pass = denied_account
        shell.send_paced((std_user + "\n").encode("utf-8"), deadline)
        shell.wait_for(SERIAL_PASSWORD_PROMPT, deadline)
        shell.send_paced((std_pass + "\n").encode("utf-8"), deadline)
        denied_segment = shell.wait_for(SERIAL_LOGIN_PROMPT, deadline)
        if "Access denied: serial console requires administrator privileges" not in denied_segment:
            raise RuntimeError(
                f"expected admin-only serial denial for standard user {std_user!r}:\n{denied_segment}"
            )
        if SHELL_PROMPT in denied_segment:
            raise RuntimeError(
                f"shell prompt appeared for non-admin user {std_user!r}:\n{denied_segment}"
            )
        if std_pass in denied_segment:
            raise RuntimeError(f"standard user password leaked in serial echo:\n{denied_segment}")

    shell.send_paced((username + "\n").encode("utf-8"), deadline)
    shell.wait_for(SERIAL_PASSWORD_PROMPT, deadline)
    shell.send_paced((password + "\n").encode("utf-8"), deadline)
    authed_segment = shell.wait_for(SHELL_PROMPT, deadline)
    if f"Authenticated as {username} (admin)." not in authed_segment:
        raise RuntimeError(f"expected admin serial login confirmation banner:\n{authed_segment}")
    if password in authed_segment:
        raise RuntimeError(f"serial password leaked in serial echo:\n{authed_segment}")


def target_disk_qemu_args(disk_path, bus="ahci", *, bootindex=2, index=0):
    """Build QEMU storage CLI arguments attaching `disk_path` via SATA AHCI, PCIe NVMe, or VirtIO-Blk."""
    disk = str(Path(disk_path).resolve())
    drive_id = f"hd{index}"
    if bus == "ahci":
        return [
            "-drive",
            f"if=none,id={drive_id},format=raw,file={disk}",
            "-device",
            f"ide-hd,drive={drive_id},bus=ide.{index + 1},bootindex={bootindex}",
        ]
    if bus == "nvme":
        return [
            "-drive",
            f"if=none,id={drive_id},format=raw,file={disk}",
            "-device",
            f"nvme,serial=rusticpc{index},drive={drive_id},bootindex={bootindex}",
        ]
    if bus == "virtio":
        return [
            "-drive",
            f"if=none,id={drive_id},format=raw,file={disk}",
            "-device",
            f"virtio-blk-pci,drive={drive_id},disable-legacy=on,disable-modern=off,bootindex={bootindex}",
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
            install_out = shell.run_command("install-os RusticInstallPass2026!", deadline)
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
            _authenticate_serial_console(shell, "user", "RusticInstallPass2026!", deadline)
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
            # Create a temporary standard user to verify admin-only serial console enforcement on reboot.
            useradd_out = shell.run_command("useradd alice AlicePass2026! standard", deadline)
            if "useradd ok user=alice role=standard" not in useradd_out:
                raise RuntimeError(f"failed to create standard test user:\n{useradd_out}")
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

        # Verify valid standard user credentials are rejected on the serial console, then clean up `alice`.
        ovmf_vars_std = Path(tmp) / "OVMF_VARS_STD.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars_std)
        cmd_std = (
            _base_uefi_vm_args(ovmf_vars_std, memory_mib, ["-display", "none"])
            + target_disk_qemu_args(disk_path, bus=bus, bootindex=1)
            + net_runner.virtio_net_and_rng_args()
            + desktop_runner.virtio_input_args()
            + desktop_runner.virtio_sound_args()
        )
        proc_std = subprocess.Popen(
            cmd_std,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        shell_std = rbus_runner.SerialShellDriver(proc_std.stdin, proc_std.stdout.fileno())
        deadline_std = time.monotonic() + timeout
        try:
            _authenticate_serial_console(
                shell_std,
                "user",
                "RusticInstallPass2026!",
                deadline_std,
                denied_account=("alice", "AlicePass2026!"),
            )
            userdel_out = shell_std.run_command("userdel alice", deadline_std)
            if "userdel ok user=alice" not in userdel_out:
                raise RuntimeError(f"failed to clean up standard test user:\n{userdel_out}")
            shell_std.run_command("sync", deadline_std)
            shell_std.send_paced(b"poweroff\n", deadline_std)
            proc_std.wait(timeout=max(10.0, deadline_std - time.monotonic()))
            shell_std.drain_nonblocking()
            std_serial = shell_std.transcript()
            if "RUSTIC SHELL stopped=1 reclaimed=1" not in std_serial:
                raise RuntimeError(
                    f"Second installed VM boot did not reclaim cleanly:\n{std_serial[-2000:]}"
                )
        finally:
            for s in (proc_std.stdin, proc_std.stdout, proc_std.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc_std.poll() is None:
                proc_std.kill()
                proc_std.wait()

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


def _wait_ui_window(shell, title_substr, deadline):
    """Poll `ui windows` until a window containing `title_substr` appears and return its numeric ID."""
    last = ""
    while time.monotonic() < deadline:
        out = shell.run_command("ui windows", deadline)
        last = out
        for line in out.splitlines():
            if title_substr in line:
                m = re.search(r"win=(\d+)", line)
                if m:
                    return int(m.group(1)), out
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for window {title_substr!r}; last output:\n{last}")


def _wait_tree_contains(shell, win_id, needle, deadline):
    """Poll `ui tree <win_id>` until `needle` appears in the semantic tree."""
    last = ""
    while time.monotonic() < deadline:
        out = shell.run_command(f"ui tree {win_id}", deadline)
        last = out
        if needle in out:
            return out
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for {needle!r} in window {win_id}; last tree:\n{last}")


def verify_graphical_wizard_install(
    *,
    iso_path=None,
    disk_dir=None,
    memory_mib=DEFAULT_VM_MEMORY_MIB,
    timeout=120.0,
):
    """End-to-end verification of the 7-step graphical RusticOS installer across 2 blank disks (AHCI + NVMe)."""
    if iso_path is None:
        iso_path = iso_builder.build_bootable_iso("desktop")
    iso_path = Path(iso_path).resolve()

    with tempfile.TemporaryDirectory(prefix="rustic-wizard-e2e-") as tmp:
        work = Path(disk_dir).resolve() if disk_dir else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        disk_ahci = work / "wizard-disk-ahci.raw"
        disk_nvme = work / "wizard-disk-nvme.raw"
        with disk_ahci.open("wb") as f:
            f.truncate(256 * 1024 * 1024)
        with disk_nvme.open("wb") as f:
            f.truncate(384 * 1024 * 1024)

        ovmf_vars = Path(tmp) / "OVMF_VARS_LIVE.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars)
        cmd = (
            _base_uefi_vm_args(ovmf_vars, memory_mib, ["-display", "none"])
            + cdrom_qemu_args(iso_path, bootindex=1)
            + target_disk_qemu_args(disk_ahci, bus="ahci", bootindex=2, index=0)
            + target_disk_qemu_args(disk_nvme, bus="nvme", bootindex=3, index=1)
            + net_runner.virtio_net_and_rng_args()
            + desktop_runner.virtio_input_args()
            + desktop_runner.virtio_sound_args()
        )
        print(
            "[Wizard Phase 1] Booting Live ISO with 2 blank disks (256 MiB AHCI + 384 MiB NVMe) + Net/Input/Audio...",
            flush=True,
        )
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        shell = rbus_runner.SerialShellDriver(proc.stdin, proc.stdout.fileno())
        deadline = time.monotonic() + timeout
        try:
            shell.wait_for(SHELL_PROMPT, deadline)
            win_id, wins = _wait_ui_window(shell, "RusticOS Installer", deadline)
            print(f"[Wizard Phase 2] Auto-launched graphical installer detected (win={win_id}):", flush=True)
            print("  " + wins.strip().replace("\n", "\n  "), flush=True)

            # Step 0: Language (Spanish) -> Next
            _wait_tree_contains(shell, win_id, "name=LangEs", deadline)
            shell.run_command(f"ui action {win_id} 20 click", deadline)
            shell.run_command(f"ui action {win_id} 11 click", deadline)

            # Step 1: Keyboard (ES) & Theme (Light) -> Next
            _wait_tree_contains(shell, win_id, "name=ThemeLight", deadline)
            shell.run_command(f"ui action {win_id} 30 click", deadline)
            shell.run_command(f"ui action {win_id} 34 click", deadline)
            shell.run_command(f"ui action {win_id} 11 click", deadline)

            # Step 2: Timezone (Europe/Madrid = node 41) -> Next
            _wait_tree_contains(shell, win_id, "name=Europe/Madrid", deadline)
            shell.run_command(f"ui action {win_id} 41 click", deadline)
            shell.run_command(f"ui action {win_id} 11 click", deadline)

            # Step 3: Network (Public DHCP + test) -> Next
            _wait_tree_contains(shell, win_id, "name=NetPublic", deadline)
            shell.run_command(f"ui action {win_id} 50 click", deadline)
            shell.run_command(f"ui action {win_id} 52 click", deadline)
            shell.run_command(f"ui action {win_id} 11 click", deadline)

            # Step 4: Drivers (audio test), Apps (disable wasm-run), AI policy (readonly) -> Next
            _wait_tree_contains(shell, win_id, "name=ToggleWasm", deadline)
            shell.run_command(f"ui action {win_id} 60 click", deadline)
            shell.run_command(f"ui action {win_id} 65 click", deadline)
            shell.run_command(f"ui action {win_id} 68 click", deadline)
            shell.run_command(f"ui action {win_id} 11 click", deadline)

            # Step 5: Verify BOTH disks detected, pick 2nd disk (NVMe = node 71), configure host/user/vault -> Next
            disk_tree = _wait_tree_contains(shell, win_id, "name=Disk_nvme", deadline)
            if "name=Disk_ahci" not in disk_tree:
                raise RuntimeError(f"expected both AHCI and NVMe disks in wizard:\n{disk_tree}")
            shell.run_command(f"ui action {win_id} 71 click", deadline)
            shell.run_command(f"ui action {win_id} 74 set_value mi-rustic", deadline)
            shell.run_command(f"ui action {win_id} 75 set_value joe", deadline)
            shell.run_command(f"ui action {win_id} 76 set_value mi-clave-segura!", deadline)
            shell.run_command(f"ui action {win_id} 11 click", deadline)

            # Step 6: Summary -> Erase Disk & Install -> wait for completion -> GUI PowerOff!
            _wait_tree_contains(shell, win_id, "name=InstallNow", deadline)
            print("[Wizard Phase 3] Triggering Erase Disk & Install via GUI button (targeting NVMe)...", flush=True)
            shell.run_command(f"ui action {win_id} 80 click", deadline)
            _wait_tree_contains(shell, win_id, "name=PowerOffNow", deadline)
            print("[Wizard Phase 4] Graphical install completed (100%)! Clicking GUI Power Off button...", flush=True)
            shell.send_paced(f"ui action {win_id} 82 click\n".encode("utf-8"), deadline)
            proc.wait(timeout=max(15.0, deadline - time.monotonic()))
            shell.drain_nonblocking()
            live_serial = shell.transcript()
            if "RUSTIC SHELL stopped=1 reclaimed=1" not in live_serial:
                raise RuntimeError(
                    f"Live Wizard VM did not reclaim cleanly after GUI PowerOff:\n{live_serial[-2000:]}"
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

        # Verify untouched AHCI disk remained all-zero while NVMe disk got GPT + FAT32 + RusticFS!
        if any(disk_ahci.read_bytes()[:4096]):
            raise RuntimeError("unselected AHCI disk was unexpectedly modified!")
        print("[Wizard Phase 5] Verified untouched AHCI disk stayed clean; inspecting installed NVMe disk...", flush=True)
        disk_report = verify_installed_disk_externally(disk_nvme)
        print(
            f"  NVMe GPT CRC={disk_report['entries_crc32']} ESP={disk_report['esp_lba_range']} "
            f"RusticFS={disk_report['rootfs_lba_range']}",
            flush=True,
        )

        # Phase 6: Eject ISO & AHCI disk, boot UEFI VM strictly from installed NVMe disk and check ALL settings + /vault!
        ovmf_vars_boot = Path(tmp) / "OVMF_VARS_BOOT.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars_boot)
        boot_cmd = (
            _base_uefi_vm_args(ovmf_vars_boot, memory_mib, ["-display", "none"])
            + target_disk_qemu_args(disk_nvme, bus="nvme", bootindex=1, index=0)
            + net_runner.virtio_net_and_rng_args()
            + desktop_runner.virtio_input_args()
            + desktop_runner.virtio_sound_args()
        )
        print("[Wizard Phase 6] Ejected ISO! Booting strictly from installed NVMe disk and verifying persisted settings + /vault...", flush=True)
        proc2 = subprocess.Popen(
            boot_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        shell2 = rbus_runner.SerialShellDriver(proc2.stdin, proc2.stdout.fileno())
        deadline2 = time.monotonic() + 75.0
        try:
            _authenticate_serial_console(shell2, "joe", "mi-clave-segura!", deadline2)
            # Verify serial login did NOT unlock the graphical desktop session or /vault!
            pre_gui_sess = shell2.run_command("session status", deadline2)
            if "locked=1" not in pre_gui_sess or "vault_unlocked=0" not in pre_gui_sess:
                raise RuntimeError(
                    f"serial login must keep graphical session and /vault locked until login-gui completes:\n{pre_gui_sess}"
                )
            host_out = shell2.run_command("hostname", deadline2)
            if "mi-rustic" not in host_out:
                raise RuntimeError(f"hostname mismatch:\n{host_out}")
            date_out = shell2.run_command("date", deadline2)
            if "Europe/Madrid" not in date_out:
                raise RuntimeError(f"timezone mismatch in date:\n{date_out}")
            km_out = shell2.run_command("ui keymap", deadline2)
            if "keymap=es" not in km_out:
                raise RuntimeError(f"restored keymap mismatch:\n{km_out}")
            th_out = shell2.run_command("ui theme", deadline2)
            if "theme=light" not in th_out:
                raise RuntimeError(f"restored theme mismatch:\n{th_out}")
            user_out = shell2.run_command("cat /etc/user.cfg", deadline2)
            if "username=joe" not in user_out:
                raise RuntimeError(f"user.cfg mismatch:\n{user_out}")
            net_cfg = shell2.run_command("cat /etc/net/config.cfg", deadline2)
            if "profile=public_dhcp" not in net_cfg:
                raise RuntimeError(f"net config mismatch:\n{net_cfg}")
            bins_out = shell2.run_command("ls /bin", deadline2)
            if (
                "browser-tab.elf" not in bins_out
                or "desktop-term.elf" not in bins_out
                or "login-gui.elf" not in bins_out
            ):
                raise RuntimeError(f"expected selected/core apps missing in /bin:\n{bins_out}")
            if "wasm-run.elf" in bins_out or "install-gui.elf" in bins_out:
                raise RuntimeError(f"unselected wasm-run.elf or live install-gui.elf should not be in /bin:\n{bins_out}")

            # Verify M23 /home/joe personal directory + KDF-hashed /etc/shadow.cfg (zero plaintext!).
            home_readme = shell2.run_command("cat /home/joe/README.txt", deadline2)
            if "joe" not in home_readme or "mi-rustic" not in home_readme:
                raise RuntimeError(f"/home/joe/README.txt missing or invalid:\n{home_readme}")
            shadow_out = shell2.run_command("cat /etc/shadow.cfg", deadline2)
            if "v1:joe:" not in shadow_out or "mi-clave-segura!" in shadow_out:
                raise RuntimeError(f"/etc/shadow.cfg invalid or leaked plaintext:\n{shadow_out}")

            # Verify M23 Graphical Login Display Manager auto-launched & gates desktop apps until auth!
            login_win, login_wins = _wait_ui_window(shell2, "RusticOS Login", deadline2)
            if "Terminal" in login_wins or "Files" in login_wins:
                raise RuntimeError(f"desktop apps launched before login authentication:\n{login_wins}")
            _wait_tree_contains(shell2, login_win, "name=LoginPass", deadline2)
            # Wrong password must be rejected!
            shell2.run_command(f"ui action {login_win} 3 set_value wrong-password", deadline2)
            shell2.run_command(f"ui action {login_win} 4 click", deadline2)
            _wait_tree_contains(shell2, login_win, "Credenciales incorrectas", deadline2)
            # Valid password authenticates, auto-unlocks /vault, and opens deferred desktop apps!
            shell2.run_command(f"ui action {login_win} 3 set_value mi-clave-segura!", deadline2)
            shell2.run_command(f"ui action {login_win} 4 click", deadline2)
            _wait_ui_window(shell2, "Terminal", deadline2)

            whoami_out = shell2.run_command("whoami", deadline2)
            if "joe" not in whoami_out:
                raise RuntimeError(f"whoami mismatch after login:\n{whoami_out}")
            sess_out = shell2.run_command("session status", deadline2)
            if "user=joe" not in sess_out or "locked=0" not in sess_out or "vault_unlocked=1" not in sess_out:
                raise RuntimeError(f"session status mismatch after login:\n{sess_out}")

            # Verify real ChaCha20-Poly1305 /vault auto-unlocked on login, persists writes, and rejects wrong pass on relock!
            shell2.run_command("echo vault-secret-ok > /vault/installed-secret.txt", deadline2)
            vread = shell2.run_command("cat /vault/installed-secret.txt", deadline2)
            if "vault-secret-ok" not in vread:
                raise RuntimeError(f"encrypted vault write/read failed:\n{vread}")
            shell2.run_command("vault lock", deadline2)
            bad_vault = shell2.run_command("vault unlock wrong-password", deadline2)
            if "unlocked" in bad_vault.lower() and "error" not in bad_vault.lower():
                raise RuntimeError(f"wrong passphrase unexpectedly unlocked vault:\n{bad_vault}")
            good_vault = shell2.run_command("vault unlock mi-clave-segura!", deadline2)
            if "unlocked" not in good_vault.lower():
                raise RuntimeError(f"valid passphrase failed to unlock installer-created vault:\n{good_vault}")
            shell2.run_command("vault lock", deadline2)

            shell2.send_paced(b"poweroff\n", deadline2)
            proc2.wait(timeout=max(10.0, deadline2 - time.monotonic()))
            shell2.drain_nonblocking()
            boot_serial = shell2.transcript()
            if "RUSTIC SHELL stopped=1 reclaimed=1" not in boot_serial:
                raise RuntimeError(
                    f"Installed Wizard VM did not reclaim cleanly on poweroff:\n{boot_serial[-2000:]}"
                )
        finally:
            for s in (proc2.stdin, proc2.stdout, proc2.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            if proc2.poll() is None:
                proc2.kill()
                proc2.wait()

    print(
        "[Wizard Phase 7] ALL graphical wizard checks passed (2-disk detection, NVMe GPT install, "
        "ES keymap, Light theme, Europe/Madrid TZ, public_dhcp, app filter, ChaCha20-Poly1305 /vault, reclaimed=1)!",
        flush=True,
    )
    return disk_report


def launch_live_wizard_gui(
    *,
    iso_path=None,
    disk_path=None,
    disk_mib=DEFAULT_DISK_MIB,
    bus="ahci",
    extra_disk_path=None,
    extra_disk_mib=None,
    extra_bus="nvme",
    display="auto",
    vnc_port=5900,
    memory_mib=DEFAULT_VM_MEMORY_MIB,
):
    """Boot the Live ISO Graphical Installer interactively with real display and blank target disk(s)."""
    if iso_path is None:
        iso_path = iso_builder.build_bootable_iso("desktop")
    iso_path = Path(iso_path).resolve()

    if disk_path is None:
        disk_path = ROOT / "artifacts/live/rustic-live-target.raw"
    disk_path = Path(disk_path).resolve()
    disk_path.parent.mkdir(parents=True, exist_ok=True)
    with disk_path.open("wb") as f:
        f.truncate(disk_mib * 1024 * 1024)

    extra_args = []
    if extra_disk_mib is not None:
        if extra_disk_path is None:
            extra_disk_path = disk_path.with_name(f"{disk_path.stem}-{extra_bus}.raw")
        extra_disk_path = Path(extra_disk_path).resolve()
        extra_disk_path.parent.mkdir(parents=True, exist_ok=True)
        with extra_disk_path.open("wb") as f:
            f.truncate(extra_disk_mib * 1024 * 1024)
        extra_args = target_disk_qemu_args(extra_disk_path, bus=extra_bus, bootindex=3, index=1)

    available = gui_launcher.query_display_backends()
    backend = gui_launcher.select_display(display, available)

    with tempfile.TemporaryDirectory(prefix="rustic-live-gui-") as tmp:
        ovmf_vars = Path(tmp) / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf_vars)
        cmd = (
            _base_uefi_vm_args(
                ovmf_vars, memory_mib, gui_launcher.display_args_for(backend, vnc_port)
            )
            + cdrom_qemu_args(iso_path, bootindex=1)
            + target_disk_qemu_args(disk_path, bus=bus, bootindex=2, index=0)
            + extra_args
            + net_runner.virtio_net_and_rng_args()
            + desktop_runner.virtio_input_args()
            + desktop_runner.virtio_sound_args()
        )
        if backend == "vnc":
            print(
                f"RusticOS Live Graphical Installer running on vnc://127.0.0.1:{vnc_port} "
                f"(ISO={iso_path.name}, Disk0={bus.upper()} {disk_mib} MiB"
                + (
                    f", Disk1={extra_bus.upper()} {extra_disk_mib} MiB"
                    if extra_disk_mib is not None
                    else ""
                )
                + ")",
                flush=True,
            )
        else:
            print(
                f"Booting RusticOS Live Graphical Installer with QEMU `{backend}` display...",
                flush=True,
            )

        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            gui_launcher._relay_serial_interactive(proc)
        except KeyboardInterrupt:
            print("\nPowering off RusticOS Live VM cleanly (ACPI S5)...", flush=True)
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
    print(
        f"Live Installer VM exited. After installing, boot your disk without ISO via:\n"
        f"  python3 tools/boot.py vm-boot --bus {bus} --disk {disk_path}",
        flush=True,
    )
    return 0
