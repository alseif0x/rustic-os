# SPDX-License-Identifier: Apache-2.0
"""Reference fixture contract for Tier-2 UEFI boot, memory, block, and shell checks."""
from .agent_evidence import verified as agent_verified
from .agent_redteam_evidence import verified as agent_redteam_verified
from .block_evidence import MODES as BLOCK_MODES, verified as block_verified
from .continuum_evidence import verified as continuum_verified
from .desktop_evidence import verified as desktop_verified
from .hardware_evidence import verified as hardware_verified
from .ipc_evidence import verified as ipc_verified
from .net_evidence import verified as net_verified
from .nvme_evidence import verified as nvme_verified
from .process_evidence import verified as process_verified
from .rbus_evidence import verified as rbus_verified
from .sdk_evidence import verified as sdk_verified
from .vfs_evidence import verified as vfs_verified

MEMORY_FAULTS = {
    "memory-ro": (3, "MemoryReadOnly"),
    "memory-nx": (17, "MemoryNx"),
    "memory-unmapped": (0, "MemoryUnmapped"),
    "memory-text-alias": (3, "MemoryTextAlias"),
    "memory-guard": (0, "MemoryGuard"),
}
EXPECTED = {
    "ok": "success",
    "panic": "panic",
    "hang": "timeout",
    "invalid": "fatal",
    "exception": "exception",
    "gp": "exception",
    "doublefault": "exception",
    "timer-stall": "timeout",
}
EXPECTED.update({mode: "exception" for mode in MEMORY_FAULTS})
EXPECTED.update({mode: "success" for mode in BLOCK_MODES})
EXPECTED["vfs"] = "success"
EXPECTED["shell"] = "success"
EXPECTED["rbus"] = "success"
EXPECTED["net"] = "success"
EXPECTED["nvme"] = "success"
EXPECTED["desktop"] = "success"
EXPECTED["hardware"] = "success"
AGENT_EXPECTED = {
    "agent": "success",
    "agent-redteam": "success",
    "continuum": "success",
}
MODES = tuple(EXPECTED) + tuple(AGENT_EXPECTED)


def reached(mode, serial):
    if mode == "agent":
        return agent_verified(serial, records)
    if mode == "agent-redteam":
        return agent_redteam_verified(serial, records)
    if mode == "continuum":
        return continuum_verified(serial, records)
    if mode == "desktop":
        return desktop_verified(serial, records)
    if mode == "hardware":
        return hardware_verified(serial, records)
    if mode == "net":
        return net_verified(serial, records)
    if mode == "nvme":
        return nvme_verified(serial, records)
    if mode == "rbus":
        return rbus_verified(serial, records)
    if mode == "shell":
        return shell_verified(serial)
    if mode == "vfs":
        return vfs_verified(serial, records)
    if mode in BLOCK_MODES:
        return block_verified(mode, serial, records)
    if mode == "ok":
        return (
            "RUSTIC IRQ verified=1 breakpoint=1 spurious=2 waits=3 cancelled=1 race_waits=100"
            in serial
            and memory_verified(serial)
            and frames_verified(serial)
            and smp_verified(serial)
            and smp_sched_verified(serial)
            and pie_tls_verified(serial)
            and process_verified(serial, records)
            and ipc_verified(serial, records)
            and sdk_verified(serial, records)
        )
    if mode == "hang":
        return "RUSTIC HANG deliberate=1" in serial
    if mode == "timer-stall":
        return "RUSTIC TIMER_STALL reached_wait=1" in serial
    if mode in MEMORY_FAULTS:
        return memory_fault(mode, serial)
    vectors = {"exception": (6, "0x0", 0), "gp": (13, "0xfff8", 0), "doublefault": (8, "0x0", 1)}
    if mode in vectors:
        vector, error, emergency = vectors[mode]
        return "RUSTIC FAULT_FIXTURE" in serial and any(
            "RUSTIC EXCEPTION" in line
            and f" vector={vector} error={error} " in line
            and line.rstrip().endswith(f"emergency={emergency}")
            for line in serial.splitlines()
        )
    return True


def records(serial, prefix):
    return [
        dict(part.split("=", 1) for part in line[len(prefix) :].split() if "=" in part)
        for line in serial.splitlines()
        if line.startswith(prefix)
    ]


def smp_verified(serial):
    """Require live multi-vCPU bring-up, ACPI/APIC/PCIe discovery, TSC, and IPIs."""
    try:
        smp_records = records(serial, "RUSTIC SMP ")
        if len(smp_records) != 1:
            return False
        values = {key: int(value) for key, value in smp_records[0].items()}
        return (
            values.get("verified") == 1
            and values.get("cpus") == 2
            and values.get("online") == 2
            and values.get("bsp_apic", -1) >= 0
            and values.get("lapic") == 1
            and values.get("ioapic") == 1
            and values.get("madt_cpus", 0) >= 2
            and values.get("mcfg") == 1
            and values.get("pci_devices", 0) >= 2
            and values.get("tsc_khz", 0) > 0
            and values.get("ipi_acks", 0) >= 1
            and values.get("tlb_shootdowns", 0) >= 1
            and values.get("acpi_pm1a", 0) > 0
            and values.get("acpi_s5") == 1
        )
    except (KeyError, ValueError):
        return False


def smp_sched_verified(serial):
    """Require true multi-core Ring-3 parallel execution across BSP and AP with zero leaks."""
    try:
        sched_records = records(serial, "RUSTIC SMP_SCHED ")
        if len(sched_records) != 1:
            return False
        values = {key: int(value) for key, value in sched_records[0].items()}
        return (
            values.get("verified") == 1
            and values.get("cpus", 0) >= 2
            and values.get("bsp_slices", 0) > 0
            and values.get("ap_slices", 0) > 0
            and values.get("max_concurrent_user", 0) >= 2
            and values.get("lapic_ticks", 0) > 0
            and values.get("fine_locks") == 1
            and values.get("lock_order_ok") == 1
            and values.get("fast_syscalls", 0) > 0
            and values.get("idle_halts", 0) > 0
            and values.get("reclaimed") == 1
            and values["free_before"] == values["free_after"] > 0
        )
    except (KeyError, ValueError):
        return False


def pie_tls_verified(serial):
    """Require ET_DYN PIE relocation, Variant-II PT_TLS (main+worker), and shared .text frames."""
    try:
        pie_records = records(serial, "RUSTIC PIE_TLS ")
        if len(pie_records) != 1:
            return False
        values = {key: int(value) for key, value in pie_records[0].items()}
        return (
            values.get("verified") == 1
            and values.get("pie") == 1
            and values.get("relocs", 0) >= 1
            and values.get("tls_main") == 1
            and values.get("tls_worker") == 1
            and values.get("demand_faults", 0) >= 2
            and values.get("shared_text_frames", 0) >= 1
            and values.get("reclaimed") == 1
            and values["free_before"] == values["free_after"] > 0
        )
    except (KeyError, ValueError):
        return False


def shell_verified(serial):
    """Require full M2.3 interactive shell, VFS/CoW rollback, RusticEdit, and clean reclaim."""
    if any(marker in serial for marker in ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")):
        return False
    lines = [line.strip() for line in serial.splitlines()]
    required_substrings = (
        "RusticOS v2 shell",
        "Commands:",
        "supervisor",
        "shell",
        "virtio-blk-drv",
        "nvme-drv",
        "vfs-srv",
        "uptime:",
        "snapshot 'v1' created",
        "rolled back to snapshot 'v1'",
        "RusticEdit | /work/edited.txt",
        "[saved ",
        "hello-fat32.txt",
        "RusticOS M8.3 FAT32 over PCIe NVMe!",
        "written-from-rustic-m8",
        "shutting down...",
    )
    if any(marker not in serial for marker in required_substrings):
        return False
    if "hello-v2" not in lines or "beta" not in lines:
        return False

    # Verify post-rollback `cat /work/notes.txt` restored alpha + beta and dropped mutated.
    rollback_idx = serial.find("rolled back to snapshot 'v1'")
    edit_idx = serial.find("RusticEdit | /work/edited.txt", rollback_idx)
    if rollback_idx == -1 or edit_idx == -1:
        return False
    post_rollback_lines = [line.strip() for line in serial[rollback_idx:edit_idx].splitlines()]
    if (
        "alpha" not in post_rollback_lines
        or "beta" not in post_rollback_lines
        or "mutated" in post_rollback_lines
    ):
        return False

    # Verify `cat /work/edited.txt` and `history` output after RusticEdit saved & exited.
    saved_idx = serial.find("[saved ", edit_idx)
    if saved_idx == -1:
        return False
    post_edit = serial[saved_idx:]
    post_edit_lines = [line.strip() for line in post_edit.splitlines()]
    if "Saved from RusticOS TUI editor" not in post_edit_lines:
        return False
    if "snap rollback v1" not in post_edit:
        return False

    try:
        shell_records = records(serial, "RUSTIC SHELL ")
        if len(shell_records) != 1:
            return False
        values = {key: int(value) for key, value in shell_records[0].items()}
        return (
            values.get("stopped") == 1
            and values.get("reclaimed") == 1
            and values["free_before"] == values["free_after"] > 0
        )
    except (KeyError, ValueError):
        return False


def memory_verified(serial):
    """The whole memory fixture: accounting, exhaustion and the frame budget."""
    try:
        for raw in records(serial, "RUSTIC MEMORY "):
            values = {key: int(value) for key, value in raw.items()}
            expected = {
                "verified": 1,
                "page_bytes": 4096,
                "rollback": 1,
                "zero_reuse": 1,
                "spaces": 2,
                "wx": 1,
                "aliases": 1,
                "guard": 1,
            }
            if (
                all(values.get(key) == value for key, value in expected.items())
                and values["limit_bytes"] > 0
                and values["metadata_bytes"] == values["limit_bytes"] // 4096 // 8 * 2
                and values["free_before"] == values["free_after"] == values["exhausted"] > 0
                and values["managed_frames"] - values["free_before"] == values["table_frames"] > 0
                and high_frames_consistent(values)
            ):
                return True
    except (KeyError, ValueError):
        pass
    return False


def high_frames_consistent(values):
    """A machine below the boundary reports neither value; above it, the highest
    frame index taken must lie at or past the boundary and the count cannot
    exceed the frames that index allows."""
    if values["high_frames"] == 0:
        return values["high_frame"] == 0
    if values["high_frame"] < values["high_boundary_frame"]:
        return False
    span = values["high_frame"] - values["high_boundary_frame"] + 1
    return values["high_frames"] <= span


def frames_verified(serial):
    """The boot frame report must add up: usable memory splits into managed
    frames plus what the loader and reservations keep out, and every managed
    frame is either allocated or free."""
    try:
        (frames,) = records(serial, "RUSTIC MEMORY_FRAMES ")
        (memory,) = records(serial, "RUSTIC MEMORY ")
        values = {key: int(value) for key, value in frames.items()}
        managed = int(memory["managed_frames"])
        return (
            values["usable_bytes"] >= values["managed_bytes"] > 0
            and values["reserved_bytes"] == values["usable_bytes"] - values["managed_bytes"]
            and values["managed_bytes"] == managed * 4096
            and values["free_frames"] > 0
            and values["allocated_frames"] + values["free_frames"] == managed
        )
    except (KeyError, ValueError):
        return False


def memory_fault(mode, serial):
    expected_error, fixture = MEMORY_FAULTS[mode]
    try:
        for start in records(serial, "RUSTIC MEMORY_FAULT "):
            if start.get("mode") != fixture:
                continue
            for fault in records(serial, "RUSTIC EXCEPTION "):
                if (
                    int(fault["vector"]) == 14
                    and int(fault["error"], 16) == expected_error
                    and int(fault["cr2"], 16) == int(start["address"], 16)
                    and fault["emergency"] == "0"
                ):
                    return True
    except (KeyError, ValueError):
        pass
    return False
