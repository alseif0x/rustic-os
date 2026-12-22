# SPDX-License-Identifier: Apache-2.0
"""2-boot `-smp 2` UEFI QEMU `mode=nvme` harness with independent host NVMe disk oracle."""
import hashlib
import json
from pathlib import Path
import tempfile

NVME_SIZE = 64 * 1024 ** 2
NVME_SECTORS = (0, *range(8, 16))
NVME_SENTINEL = b"RUSTIC_NVME_OK\x00\x00" + bytes((i * 31 + 7) % 251 + 1 for i in range(496))


def pattern(sector):
    """Exact 512-byte deterministic pattern matching `kernel/src/process/runtime/tests/nvme.rs`."""
    return bytes((sector * 17 + i * 29) % 251 + 1 for i in range(512))


def nvme_storage_args(disk_path):
    """QEMU PCIe NVMe 1.4 controller attached at PCI slot `0xb`."""
    return [
        "-drive",
        f"if=none,id=nvmedata,format=raw,cache=writeback,file={disk_path}",
        "-device",
        "nvme,serial=rusticnvme,drive=nvmedata,addr=0xb",
    ]


def inspect_nvme_disk(disk, written):
    """Independently verify sector 0 sentinel and 8 data sectors (4 KiB) on the raw NVMe file."""
    disk = Path(disk)
    if written:
        expected = NVME_SENTINEL + b"".join(pattern(sector) for sector in range(8, 16))
    else:
        expected = bytes(512 * len(NVME_SECTORS))
    with disk.open("rb") as source:
        selected = b""
        for sector in NVME_SECTORS:
            source.seek(sector * 512)
            selected += source.read(512)
    if disk.stat().st_size != NVME_SIZE or selected != expected:
        raise RuntimeError("persistent NVMe disk content differs from independent host oracle")
    return selected


def run(image, timeout, run_once):
    from .nvme_evidence import verified
    from .scenarios import records

    image = Path(image).resolve()
    directory = image.parent
    phases = []
    serials, logs = [], []

    with tempfile.TemporaryDirectory(prefix="rustic-nvme-") as temporary:
        disk = Path(temporary) / "nvme.raw"
        with disk.open("xb") as output:
            output.truncate(NVME_SIZE)
        selected = inspect_nvme_disk(disk, False)
        arguments = nvme_storage_args(disk)

        for number in range(2):
            output = directory / f"phase-{number + 1}"
            output.mkdir(exist_ok=True)
            result = run_once(image, timeout, arguments, output)
            serials.append((output / "serial.log").read_text(errors="replace"))
            logs.append((output / "qemu.log").read_text(errors="replace"))
            phases.append(result)
            if result["outcome"] != "success":
                break
            selected = inspect_nvme_disk(disk, True)
        allocation = disk.stat().st_blocks * 512

    serial = "\n".join(serials)
    (directory / "serial.log").write_text(serial)
    (directory / "qemu.log").write_text("\n".join(logs))
    host_verified = (
        len(phases) == 2
        and all(phase["outcome"] == "success" for phase in phases)
        and verified(serial, records)
    )
    evidence = {
        "logical_bytes": NVME_SIZE,
        "allocated_bytes": allocation,
        "selected_sectors": list(NVME_SECTORS),
        "selected_sha256": hashlib.sha256(selected).hexdigest(),
        "separate_vm_boots": len(phases),
        "host_verified": host_verified,
    }
    (directory / "nvme.bin").write_bytes(selected)
    (directory / "nvme.json").write_text(json.dumps(evidence, indent=2) + "\n")
    result = {
        **phases[-1],
        "phases": phases,
        "nvme": evidence,
        "elapsed_seconds": round(sum(phase["elapsed_seconds"] for phase in phases), 3),
    }
    if not host_verified:
        result["outcome"] = "unexpected"
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
