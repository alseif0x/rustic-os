# SPDX-License-Identifier: Apache-2.0
"""Drive the interactive v2 serial shell (with RusticFS disk + RusticEdit) over QEMU stdio."""
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import time

import environment
from . import nvme_runner, vfs_runner

ROOT = environment.ROOT
SHELL_PROMPT = "rustic> "
SMP_CPUS = 2
DISK_SIZE_MIB = vfs_runner.DISK_SIZE_MIB
DISK_SIZE_BYTES = vfs_runner.DISK_SIZE_BYTES
FAT32_DISK_SIZE_MIB = 36

EDIT_REL_PATH = "bin/edit.elf"
DISK_PROBE_REL_PATH = "bin/disk-probe.elf"
SEED_README_REL_PATH = "seed/readme.txt"
SEED_README_BYTES = b"RusticOS M2.3 interactive shell, RusticFS, and RusticEdit seed volume\n"
FAT32_SEED_NAME = "hello-fat32.txt"
FAT32_SEED_TEXT = "RusticOS M8.3 FAT32 over PCIe NVMe!\n"
FAT32_GUEST_NAME = "guest.txt"
FAT32_GUEST_TEXT = "written-from-rustic-m8"

EDITED_FILE_PATH = "/work/edited.txt"
EDITED_TEXT = "Saved from RusticOS TUI editor"
NOTES_FILE_PATH = "/work/notes.txt"
EXPECTED_NOTES_BYTES = b"alpha\nbeta\n"

# Pace serial TX below COM1's 16-byte polled UART FIFO so multi-byte lines never overrun.
TX_CHUNK_BYTES = 8
TX_CHUNK_DELAY_SECONDS = 0.025

# Ordered interactive transcript steps: `(wait_for_marker, raw_bytes_to_send)`.
SHELL_INTERACTIONS = (
    (SHELL_PROMPT, b"help\n"),
    (SHELL_PROMPT, b"echo hello-v2\n"),
    (SHELL_PROMPT, b"ps\n"),
    (SHELL_PROMPT, b"uptime\n"),
    (SHELL_PROMPT, b"mkdir /work\n"),
    (SHELL_PROMPT, b"echo alpha > /work/notes.txt\n"),
    (SHELL_PROMPT, b"echo beta >> /work/notes.txt\n"),
    (SHELL_PROMPT, b"cat /work/notes.txt | grep beta\n"),
    (SHELL_PROMPT, b"snap create v1\n"),
    (SHELL_PROMPT, b"echo mutated > /work/notes.txt\n"),
    (SHELL_PROMPT, b"snap rollback v1\n"),
    (SHELL_PROMPT, b"cat /work/notes.txt\n"),
    (SHELL_PROMPT, b"edit /work/edited.txt\n"),
    ("RusticEdit | /work/edited.txt", EDITED_TEXT.encode("ascii") + b"\x13"),
    ("[saved", b"\x11"),
    (SHELL_PROMPT, b"cat /work/edited.txt\n"),
    (SHELL_PROMPT, b"ls /mnt/fat\n"),
    (SHELL_PROMPT, b"cat /mnt/fat/hello-fat32.txt\n"),
    (SHELL_PROMPT, b"echo written-from-rustic-m8 > /mnt/fat/guest.txt\n"),
    (SHELL_PROMPT, b"cat /mnt/fat/guest.txt\n"),
    (SHELL_PROMPT, b"history\n"),
    (SHELL_PROMPT, b"exit\n"),
)


def locate_standalone_elf(name, root=ROOT, env=None):
    """Locate a standalone disk-resident `target/native/<name>.elf` binary."""
    elf = vfs_runner.target_directory(root, env) / f"native/{name}.elf"
    if not elf.is_file():
        raise RuntimeError(f"missing standalone {name} ELF at {elf}")
    return elf


def stage_shell_seed_tree(staging_dir, edit_elf, disk_probe_elf):
    """Populate host staging directory for `rustic-mkfs populate` on `mode=shell`."""
    staging_dir = Path(staging_dir)
    for rel in (EDIT_REL_PATH, DISK_PROBE_REL_PATH, SEED_README_REL_PATH):
        (staging_dir / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(edit_elf, staging_dir / EDIT_REL_PATH)
    shutil.copyfile(disk_probe_elf, staging_dir / DISK_PROBE_REL_PATH)
    (staging_dir / SEED_README_REL_PATH).write_bytes(SEED_README_BYTES)


def prepare_shell_disk(disk_path, mkfs_bin, edit_elf, disk_probe_elf, staging_dir):
    """Format a fresh 64 MiB `RusticFS` image populated with M2.3 shell utilities and seed files."""
    stage_shell_seed_tree(staging_dir, edit_elf, disk_probe_elf)
    subprocess.run(
        [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(DISK_SIZE_MIB)],
        check=True,
    )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging_dir)],
        check=True,
    )


def prepare_fat32_disk(disk_path, staging_dir):
    """Format a 36 MiB FAT32 volume via host `mkfs.vfat` and seed `hello-fat32.txt` via `mcopy`."""
    disk_path = Path(disk_path)
    staging = Path(staging_dir)
    staging.mkdir(parents=True, exist_ok=True)
    with disk_path.open("wb") as out:
        out.truncate(FAT32_DISK_SIZE_MIB * 1024 * 1024)
    subprocess.run(
        ["mkfs.vfat", "-F", "32", "-n", "RUSTICFAT", str(disk_path)],
        check=True,
        capture_output=True,
    )
    seed_file = staging / FAT32_SEED_NAME
    seed_file.write_text(FAT32_SEED_TEXT, encoding="utf-8")
    subprocess.run(
        ["mcopy", "-i", str(disk_path), str(seed_file), f"::/{FAT32_SEED_NAME}"],
        check=True,
        capture_output=True,
    )


def verify_fat32_host_oracle(fat_disk_path):
    """Independently verify guest FAT32 writes with Linux `fsck.fat` and `mtype`."""
    fsck = subprocess.run(
        ["fsck.fat", "-n", str(fat_disk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if fsck.returncode != 0:
        raise RuntimeError(
            f"host fsck.fat failed (rc={fsck.returncode}): {(fsck.stdout + fsck.stderr).strip()}"
        )
    mtype = subprocess.run(
        ["mtype", "-i", str(fat_disk_path), f"::/{FAT32_GUEST_NAME}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if mtype.returncode != 0:
        raise RuntimeError(
            f"host mtype ::/{FAT32_GUEST_NAME} failed (rc={mtype.returncode}): {mtype.stderr.strip()}"
        )
    if FAT32_GUEST_TEXT not in mtype.stdout:
        raise RuntimeError(
            f"host FAT32 oracle ::/{FAT32_GUEST_NAME} mismatch: got {mtype.stdout!r}, "
            f"expected substring {FAT32_GUEST_TEXT!r}"
        )
    return {"fat_fsck_ok": True, "fat_guest_bytes": len(mtype.stdout.encode("utf-8"))}


def verify_shell_host_oracle(disk_path, mkfs_bin, fat_disk_path=None):
    """Verify guest shell + RusticEdit persistence via independent host `rustic-mkfs`."""
    fsck = subprocess.run(
        [str(mkfs_bin), "fsck", str(disk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if fsck.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs fsck failed (rc={fsck.returncode}): {fsck.stderr.strip()}"
        )

    edited = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), EDITED_FILE_PATH],
        capture_output=True,
        check=False,
    )
    if edited.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs cat {EDITED_FILE_PATH} failed (rc={edited.returncode}): "
            f"{edited.stderr.decode(errors='replace').strip()}"
        )
    edited_text = edited.stdout.decode("utf-8", errors="replace")
    if EDITED_TEXT not in edited_text:
        raise RuntimeError(
            f"host oracle {EDITED_FILE_PATH} mismatch: got {edited_text!r}, "
            f"expected substring {EDITED_TEXT!r}"
        )

    notes = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), NOTES_FILE_PATH],
        capture_output=True,
        check=False,
    )
    if notes.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs cat {NOTES_FILE_PATH} failed (rc={notes.returncode}): "
            f"{notes.stderr.decode(errors='replace').strip()}"
        )
    if notes.stdout != EXPECTED_NOTES_BYTES:
        raise RuntimeError(
            f"host oracle {NOTES_FILE_PATH} mismatch: got {notes.stdout!r}, "
            f"expected {EXPECTED_NOTES_BYTES!r}"
        )

    result = {
        "fsck_ok": True,
        "edited_bytes": len(edited.stdout),
        "notes_bytes": len(notes.stdout),
    }
    if fat_disk_path is not None:
        result.update(verify_fat32_host_oracle(fat_disk_path))
    return result


def run(
    image,
    timeout,
    *,
    classify,
    guest_memory,
    memory=None,
    mkfs_bin=None,
    edit_elf=None,
    disk_probe_elf=None,
):
    image = Path(image).resolve()
    directory = image.parent
    metadata_path = directory / "image.json"
    if not metadata_path.is_file():
        raise RuntimeError(f"no image metadata beside {image}")
    metadata = json.loads(metadata_path.read_text())
    if environment.digest(image) != metadata["image_sha256"]:
        raise RuntimeError("image changed since construction")

    mkfs_path = Path(mkfs_bin) if mkfs_bin is not None else vfs_runner.ensure_mkfs(ROOT)
    edit_path = Path(edit_elf) if edit_elf is not None else locate_standalone_elf("edit", ROOT)
    probe_path = (
        Path(disk_probe_elf)
        if disk_probe_elf is not None
        else locate_standalone_elf("disk-probe", ROOT)
    )

    config = environment.CONFIG
    memory = memory or guest_memory(metadata)
    serial_path = directory / "serial.log"
    serial_path.write_text("")
    started = time.monotonic()
    deadline = started + timeout
    timed_out = False
    raw = bytearray()
    oracle = None
    oracle_error = None
    allocated_bytes = 0

    with tempfile.TemporaryDirectory(prefix="rustic-shell-") as temporary:
        temp_root = Path(temporary)
        variables = temp_root / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", variables)

        disk = temp_root / "rusticfs-shell.raw"
        staging = temp_root / "seed"
        prepare_shell_disk(disk, mkfs_path, edit_path, probe_path, staging)

        fat_disk = temp_root / "fat32-nvme.raw"
        prepare_fat32_disk(fat_disk, temp_root / "fat-seed")

        command = (
            [
                "qemu-system-x86_64",
                "-machine",
                config["machine"],
                "-accel",
                config["accelerator"],
                "-cpu",
                config["cpu"],
                "-smp",
                str(SMP_CPUS),
                "-m",
                f"{memory}M",
                "-drive",
                "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                "-drive",
                f"if=pflash,format=raw,file={variables}",
                "-drive",
                f"if=virtio,format=raw,readonly=on,file={image}",
                "-device",
                "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-display",
                "none",
                "-serial",
                "stdio",
                "-monitor",
                "none",
                "-nic",
                "none",
                "-no-reboot",
            ]
            + vfs_runner.virtio_storage_args(disk)
            + nvme_runner.nvme_storage_args(fat_disk)
        )

        with (directory / "qemu.log").open("w") as log:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=log,
            )
            try:
                stdout_fd = process.stdout.fileno()
                step = 0
                cursor = 0
                pending_tx = bytearray()
                next_tx_at = 0.0
                stdin_closed = False

                while True:
                    now = time.monotonic()
                    remaining = deadline - now
                    if remaining <= 0:
                        timed_out = True
                        process.kill()
                        break

                    if not pending_tx and step < len(SHELL_INTERACTIONS):
                        transcript = raw.decode("utf-8", errors="replace")
                        wait_marker, payload = SHELL_INTERACTIONS[step]
                        pos = transcript.find(wait_marker, cursor)
                        if pos != -1:
                            cursor = pos + len(wait_marker)
                            pending_tx.extend(payload)
                            next_tx_at = 0.0
                            step += 1

                    if pending_tx and now >= next_tx_at:
                        chunk = bytes(pending_tx[:TX_CHUNK_BYTES])
                        del pending_tx[:TX_CHUNK_BYTES]
                        try:
                            process.stdin.write(chunk)
                            process.stdin.flush()
                        except OSError:
                            pending_tx.clear()
                        next_tx_at = now + TX_CHUNK_DELAY_SECONDS
                        if not pending_tx and step == len(SHELL_INTERACTIONS) and not stdin_closed:
                            try:
                                process.stdin.close()
                            except OSError:
                                pass
                            stdin_closed = True

                    wait_for = min(0.05, remaining)
                    if pending_tx:
                        wait_for = min(wait_for, max(0.005, next_tx_at - time.monotonic()))

                    readable, _, _ = select.select([stdout_fd], [], [], wait_for)
                    if readable:
                        chunk = os.read(stdout_fd, 4096)
                        if not chunk:
                            break
                        raw.extend(chunk)
                    elif process.poll() is not None:
                        break
                returncode = process.wait(timeout=max(0.5, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                returncode = process.wait()
            finally:
                for stream in (process.stdin, process.stdout):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                if process.poll() is None:
                    process.kill()
                    process.wait()

        allocated_bytes = disk.stat().st_blocks * 512
        serial = raw.decode("utf-8", errors="replace")
        outcome = classify(returncode, timed_out, serial, metadata["build_id"])
        if outcome == "success" and returncode == 33:
            try:
                oracle = verify_shell_host_oracle(disk, mkfs_path, fat_disk_path=fat_disk)
            except Exception as err:
                oracle_error = str(err)
                outcome = "unexpected"

    serial_path.write_text(serial)
    shell_disk = {
        "logical_bytes": DISK_SIZE_BYTES,
        "allocated_bytes": allocated_bytes,
        "host_fsck_ok": bool(oracle and oracle["fsck_ok"]),
        "fat_fsck_ok": bool(oracle and oracle.get("fat_fsck_ok")),
        "fat_guest_bytes": oracle.get("fat_guest_bytes") if oracle else None,
        "edited_bytes": oracle["edited_bytes"] if oracle else None,
        "notes_bytes": oracle["notes_bytes"] if oracle else None,
        "host_verified": oracle is not None,
        "error": oracle_error,
    }
    result = {
        "outcome": outcome,
        "returncode": returncode,
        "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "timeout_seconds": timeout,
        "command": command,
        "build_id": metadata["build_id"],
        "image_sha256": metadata["image_sha256"],
        "memory_mib": memory,
        "shell_disk": shell_disk,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{metadata['mode']}: {outcome} ({result['elapsed_seconds']}s)", flush=True)
    return result
