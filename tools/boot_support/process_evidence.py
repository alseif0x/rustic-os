# SPDX-License-Identifier: Apache-2.0
"""Require user-mode protection, survivor progress and complete reclamation."""
FAULTS = {
    "other-read": (14, 4, 0x700008), "other-write": (14, 6, 0x700008),
    "kernel-read": (14, 5, None), "kernel-write": (14, 7, None),
    "code-write": (14, 7, 0x400000), "stack-execute": (14, 21, 0x7ffff000),
    "stack-guard": (14, 4, 0x7ffef000), "privileged-cli": (13, 0, 0),
    "invalid-opcode": (6, 0, 0), "kernel-gate": (13, 0x40a, 0),
    "invalid-return": (13, 0, 0), "port-io": (13, 0, 0), "privileged-halt": (13, 0, 0),
}
STACK_ASLR_RANGES = {
    "stack-execute": (0x7FFC0000 - 0x1000, 0x7FFFF000),
    "stack-guard": (0x7FFB0000 - 0x1000, 0x7FFEF000),
}


def verified(serial, records):
    try:
        summaries = records(serial, "RUSTIC PROCESS ")
        if len(summaries) != 1:
            return False
        summary = {key: int(value) for key, value in summaries[0].items()}
        memory = records(serial, "RUSTIC PROCESS_MEMORY ")
        if len(memory) != 1:
            return False
        budget = {key: int(value) for key, value in memory[0].items()}
        if (budget["slots"] != 256 or budget["entry_stack_bytes"] != 20480 or budget["oom_cases"] != 3
                or not 0 < budget["metadata_bytes"] <= 256 * 2048
                or not 0 < budget["peak_frames"] <= 256 * (256 + 16)):
            return False
        expected = {"verified": 1, "ring": 3, "elf": 1, "syscall": 1, "fpu": 1,
                    "isolated_faults": len(FAULTS), "repeats": 16, "reclaimed": 1, "abi": 65536}
        if (not all(summary.get(key) == value for key, value in expected.items())
                or summary["preemptions"] < 2
                or not summary["free_before"] == summary["free_after"] > 0):
            return False
        faults = records(serial, "RUSTIC PROCESS_FAULT ")
        if len(faults) != len(FAULTS) or {f["case"] for f in faults} != set(FAULTS):
            return False
        kernel_addresses = set()
        for fault in faults:
            vector, error, address = FAULTS[fault["case"]]
            if (int(fault["vector"]) != vector or int(fault["error"], 16) != error
                    or any(fault.get(key) != value for key, value in
                           {"ring": "3", "survivor": "1", "reclaimed": "1"}.items())):
                return False
            actual = int(fault["address"], 16)
            if address is None:
                if not 0xffff800000000000 <= actual <= 0xffffffffffffffff:
                    return False
                kernel_addresses.add(actual)
            elif fault["case"] in STACK_ASLR_RANGES:
                lo, hi = STACK_ASLR_RANGES[fault["case"]]
                if not (lo <= actual <= hi and (actual & 0xFFF) == 0):
                    return False
            elif actual != address:
                return False
        return len(kernel_addresses) == 1
    except (KeyError, ValueError):
        return False
