# SPDX-License-Identifier: Apache-2.0
"""2-boot QEMU `mode=vfs` harness with host `rustic-mkfs` oracle and corruption injection."""
import functools
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import environment

ROOT = environment.ROOT
DISK_SIZE_MIB = 64
DISK_SIZE_BYTES = DISK_SIZE_MIB * 1024 * 1024
BLOCK_SIZE = 4096
BIG_FILE_BYTES = 1_048_576

DISK_PROBE_REL_PATH = "bin/disk-probe.elf"
SEED_WELCOME_REL_PATH = "seed/welcome.txt"
SEED_WELCOME_BYTES = b"RusticOS M2.2 RusticFS + Ring-3 VFS + disk ELF64 verification\n"
CORRUPT_VICTIM_REL_PATH = "corrupt/victim.bin"
CORRUPT_VICTIM_HEADER = b"RUSTICFS_CORRUPT_VICTIM_M22_BLK\0"
CORRUPT_FLIP_OFFSET = 128


@functools.lru_cache(maxsize=1)
def victim_sentinel():
    """Return the exact 4096-byte unique sentinel written to `/corrupt/victim.bin`."""
    if len(CORRUPT_VICTIM_HEADER) != 32:
        raise AssertionError("victim header must be exactly 32 bytes")
    tail = bytes((i * 73 + 19) % 251 + 1 for i in range(32, BLOCK_SIZE))
    return CORRUPT_VICTIM_HEADER + tail


@functools.lru_cache(maxsize=1)
def big_file_pattern():
    """Return the exact 1 MiB deterministic payload written by guest Phase 1 to `/data/big.bin`."""
    return bytes(
        ((i * 131) ^ ((i >> 8) * 17) ^ ((i >> 16) * 37) ^ 0xA5) & 0xFF
        for i in range(BIG_FILE_BYTES)
    )


@functools.lru_cache(maxsize=1)
def big_file_sha256():
    """Return the expected SHA-256 hex digest of `/data/big.bin`."""
    return hashlib.sha256(big_file_pattern()).hexdigest()


def target_directory(root=ROOT, env=None):
    source_env = os.environ if env is None else env
    target = Path(source_env.get("CARGO_TARGET_DIR", root / "target"))
    if not target.is_absolute():
        target = root / target
    return target


def ensure_mkfs(root=ROOT, env=None):
    """Build host `rustic-mkfs` CLI if needed and return its binary path."""
    run_env = (os.environ if env is None else env).copy()
    subprocess.run(
        ["cargo", "build", "-p", "rustic-mkfs", "--locked"],
        cwd=root,
        env=run_env,
        check=True,
    )
    binary = target_directory(root, run_env) / "debug/rustic-mkfs"
    if not binary.is_file():
        raise RuntimeError(f"missing rustic-mkfs binary at {binary}")
    return binary


def locate_disk_probe_elf(root=ROOT, env=None):
    """Locate the standalone disk-resident `target/native/disk-probe.elf` binary."""
    elf = target_directory(root, env) / "native/disk-probe.elf"
    if not elf.is_file():
        raise RuntimeError(f"missing standalone disk-probe ELF at {elf}")
    return elf


def stage_seed_tree(staging_dir, disk_probe_elf):
    """Populate host staging directory for `rustic-mkfs populate`."""
    staging_dir = Path(staging_dir)
    for rel in (DISK_PROBE_REL_PATH, SEED_WELCOME_REL_PATH, CORRUPT_VICTIM_REL_PATH):
        (staging_dir / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(disk_probe_elf, staging_dir / DISK_PROBE_REL_PATH)
    (staging_dir / SEED_WELCOME_REL_PATH).write_bytes(SEED_WELCOME_BYTES)
    (staging_dir / CORRUPT_VICTIM_REL_PATH).write_bytes(victim_sentinel())


def prepare_disk(disk_path, mkfs_bin, disk_probe_elf, staging_dir):
    """Format a fresh 64 MiB `RusticFS` image and populate it with M2.2 seed files."""
    stage_seed_tree(staging_dir, disk_probe_elf)
    subprocess.run(
        [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(DISK_SIZE_MIB)],
        check=True,
    )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging_dir)],
        check=True,
    )


def inject_victim_corruption(disk_path):
    """Locate the unique 4 KiB `/corrupt/victim.bin` block on disk and flip 1 byte in place."""
    disk_path = Path(disk_path)
    disk_size = disk_path.stat().st_size
    if disk_size == 0 or disk_size % BLOCK_SIZE != 0:
        raise RuntimeError(f"disk size {disk_size} is not a positive multiple of {BLOCK_SIZE}")

    sentinel = victim_sentinel()
    chunk_blocks = 256
    chunk_bytes = chunk_blocks * BLOCK_SIZE
    matches = []
    with disk_path.open("rb") as source:
        base_offset = 0
        while True:
            chunk = source.read(chunk_bytes)
            if not chunk:
                break
            view = memoryview(chunk)
            for rel in range(0, len(chunk), BLOCK_SIZE):
                if view[rel : rel + BLOCK_SIZE] == sentinel:
                    matches.append(base_offset + rel)
            base_offset += len(chunk)

    if len(matches) != 1:
        raise RuntimeError(
            f"expected exactly 1 4 KiB victim sentinel block on disk, found {len(matches)}"
        )

    block_offset = matches[0]
    flip_pos = block_offset + CORRUPT_FLIP_OFFSET
    with disk_path.open("r+b") as target:
        target.seek(flip_pos)
        original = target.read(1)
        if len(original) != 1:
            raise RuntimeError("failed to read victim byte for corruption injection")
        target.seek(flip_pos)
        target.write(bytes([original[0] ^ 0xFF]))
        target.flush()
    return block_offset


def verify_host_oracle_and_inject_corruption(disk_path, mkfs_bin):
    """Verify guest Phase 1 writes via independent host `rustic-mkfs`, then corrupt victim block."""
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

    cat = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), "/data/big.bin"],
        capture_output=True,
        check=False,
    )
    if cat.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs cat /data/big.bin failed (rc={cat.returncode}): "
            f"{cat.stderr.decode(errors='replace').strip()}"
        )

    expected_bytes = big_file_pattern()
    expected_sha = big_file_sha256()
    observed_sha = hashlib.sha256(cat.stdout).hexdigest()
    if len(cat.stdout) != BIG_FILE_BYTES or observed_sha != expected_sha or cat.stdout != expected_bytes:
        raise RuntimeError(
            f"host oracle /data/big.bin mismatch: len={len(cat.stdout)} sha256={observed_sha} "
            f"(expected len={BIG_FILE_BYTES} sha256={expected_sha})"
        )

    corrupted_offset = inject_victim_corruption(disk_path)
    return {
        "fsck_ok": True,
        "big_file_bytes": len(cat.stdout),
        "big_file_sha256": observed_sha,
        "corrupted_block_offset": corrupted_offset,
    }


def virtio_storage_args(disk_path):
    """Modern VirtIO 1.0 PCI block device arguments matching `block-ring3`."""
    return [
        "-drive",
        f"if=none,id=rusticdata,format=raw,cache=writeback,file={disk_path}",
        "-device",
        "virtio-blk-pci,drive=rusticdata,addr=0x7,disable-legacy=on,disable-modern=off,"
        "queue-size=16,num-queues=1,vectors=2",
    ]


def run(image, timeout, run_once, *, mkfs_bin=None, disk_probe_elf=None):
    from .scenarios import records
    from .vfs_evidence import verified, verified_phase

    image = Path(image).resolve()
    directory = image.parent
    mkfs_path = Path(mkfs_bin) if mkfs_bin is not None else ensure_mkfs(ROOT)
    probe_path = Path(disk_probe_elf) if disk_probe_elf is not None else locate_disk_probe_elf(ROOT)

    phases = []
    serials, logs = [], []
    oracle = None
    allocation = 0

    with tempfile.TemporaryDirectory(prefix="rustic-vfs-") as temporary:
        temp_root = Path(temporary)
        disk = temp_root / "rusticfs.raw"
        staging = temp_root / "seed"
        prepare_disk(disk, mkfs_path, probe_path, staging)
        storage = virtio_storage_args(disk)

        # Boot 1 (Phase 1): mount seeded RusticFS, execute disk-loaded ELF, write 1 MiB,
        # exercise TmpFs + snapshot rollback, and persist Phase 1 marker + snap-v1.
        out1 = directory / "phase-1"
        out1.mkdir(exist_ok=True)
        res1 = run_once(image, timeout, storage, out1)
        serial1 = (out1 / "serial.log").read_text(errors="replace")
        log1 = (out1 / "qemu.log").read_text(errors="replace")
        phases.append(res1)
        serials.append(serial1)
        logs.append(log1)

        if res1["outcome"] == "success" and verified_phase(serial1, 1, records):
            try:
                oracle = verify_host_oracle_and_inject_corruption(disk, mkfs_path)
            except Exception:
                (directory / "serial.log").write_text("\n".join(serials))
                (directory / "qemu.log").write_text("\n".join(logs))
                raise

            # Boot 2 (Phase 2): independent VM boot verifying persistence, snap-v1,
            # disk-loaded ELF re-execution, and CRC32C rejection of corrupted victim block.
            out2 = directory / "phase-2"
            out2.mkdir(exist_ok=True)
            res2 = run_once(image, timeout, storage, out2)
            serial2 = (out2 / "serial.log").read_text(errors="replace")
            log2 = (out2 / "qemu.log").read_text(errors="replace")
            phases.append(res2)
            serials.append(serial2)
            logs.append(log2)

        allocation = disk.stat().st_blocks * 512

    serial = "\n".join(serials)
    (directory / "serial.log").write_text(serial)
    (directory / "qemu.log").write_text("\n".join(logs))
    host_verified = bool(
        oracle is not None
        and len(phases) == 2
        and all(p["outcome"] == "success" for p in phases)
        and verified(serial, records)
    )
    evidence = {
        "logical_bytes": DISK_SIZE_BYTES,
        "allocated_bytes": allocation,
        "big_file_bytes": BIG_FILE_BYTES,
        "big_file_sha256": oracle["big_file_sha256"] if oracle else None,
        "host_fsck_ok": bool(oracle and oracle["fsck_ok"]),
        "corrupted_block_offset": oracle["corrupted_block_offset"] if oracle else None,
        "separate_vm_boots": len(phases),
        "host_verified": host_verified,
    }
    (directory / "vfs.json").write_text(json.dumps(evidence, indent=2) + "\n")
    result = {
        **phases[-1],
        "phases": phases,
        "vfs": evidence,
        "elapsed_seconds": round(sum(p["elapsed_seconds"] for p in phases), 3),
    }
    if not host_verified:
        result["outcome"] = "unexpected"
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
