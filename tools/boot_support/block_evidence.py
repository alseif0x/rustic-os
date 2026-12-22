# SPDX-License-Identifier: Apache-2.0
"""Block-device acceptance on the fixed 4 GiB legacy disk and 64 MiB Ring-3 modern disk."""
from .block_diagnostics import verified as diagnostics_verified

MODES = (
    "block-persist",
    "block-readonly",
    "block-error",
    "block-timeout",
    "block-missing",
    "block-ring3",
)
PHASES = {
    "block-persist": ["write", "read"],
    "block-readonly": ["readonly"],
    "block-error": ["error"],
    "block-timeout": ["timeout"],
    "block-missing": ["missing"],
}
RING3_FIELDS = {
    "verified",
    "phase",
    "modern_virtio",
    "multi_sector",
    "crash_recovered",
    "persisted",
    "reclaimed",
    "free_before",
    "free_after",
}


def _verify_ring3(serial, records):
    if any(marker in serial for marker in ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")):
        return False
    try:
        raw_records = records(serial, "RUSTIC BLOCK_RING3 ")
        if len(raw_records) != 2:
            return False
        parsed = []
        for raw in raw_records:
            if set(raw) != RING3_FIELDS:
                return False
            parsed.append({key: int(value) for key, value in raw.items()})
        if [entry["phase"] for entry in parsed] != [1, 2]:
            return False
        for entry, expected_crash in zip(parsed, (1, 0)):
            if (
                entry["verified"] != 1
                or entry["modern_virtio"] != 1
                or entry["multi_sector"] != 8
                or entry["crash_recovered"] != expected_crash
                or entry["persisted"] != 1
                or entry["reclaimed"] != 1
                or not (entry["free_before"] == entry["free_after"] > 0)
            ):
                return False
        return True
    except (KeyError, ValueError):
        return False


def verified(mode, serial, records):
    if not diagnostics_verified(mode, serial):
        return False
    if mode == "block-ring3":
        return _verify_ring3(serial, records)
    try:
        values = records(serial, "RUSTIC BLOCK ")
        if [value["phase"] for value in values] != PHASES[mode]:
            return False
        for value in values:
            missing = value["phase"] == "missing"
            expected = {
                "verified": 1,
                "sectors": 8388608,
                "sector_bytes": 512,
                "max_bytes": 512,
                "dma_frames": 0 if missing else 3,
                "rejected": 0 if missing else 5,
            }
            if any(int(value.get(key, -1)) != number for key, number in expected.items()):
                return False
            if not int(value["free_before"]) == int(value["free_after"]) > 0:
                return False
        return True
    except (KeyError, ValueError):
        return False
