# SPDX-License-Identifier: Apache-2.0
"""Strict 2-boot evidence verification for Ring-3 bare-metal PCIe NVMe 1.4 (`mode=nvme`)."""

FATAL_MARKERS = ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")
NVME_FIELDS = {
    "verified",
    "phase",
    "sectors",
    "multi_sector",
    "persisted",
    "msix_irqs",
    "reclaimed",
    "free_before",
    "free_after",
}


def verified_phase(serial, expected_phase, records):
    """Validate one boot phase of `RUSTIC NVME` serial output."""
    if any(marker in serial for marker in FATAL_MARKERS):
        return False
    try:
        raw_records = records(serial, "RUSTIC NVME ")
        if len(raw_records) != 1:
            return False
        raw = raw_records[0]
        if set(raw) != NVME_FIELDS:
            return False
        values = {key: int(value) for key, value in raw.items()}
        return (
            values["verified"] == 1
            and values["phase"] == expected_phase
            and values["sectors"] >= 1024
            and values["multi_sector"] == 8
            and values["persisted"] == 1
            and values["msix_irqs"] > 0
            and values["reclaimed"] == 1
            and values["free_before"] == values["free_after"] > 0
        )
    except (KeyError, ValueError):
        return False


def verified(serial, records):
    """Require complete 2-boot `mode=nvme` persistence and zero-leak frame reclaim."""
    if any(marker in serial for marker in FATAL_MARKERS):
        return False
    try:
        raw_records = records(serial, "RUSTIC NVME ")
        if len(raw_records) != 2:
            return False
        parsed = []
        for raw in raw_records:
            if set(raw) != NVME_FIELDS:
                return False
            parsed.append({key: int(value) for key, value in raw.items()})
        if [entry["phase"] for entry in parsed] != [1, 2]:
            return False
        if parsed[0]["sectors"] != parsed[1]["sectors"] or parsed[0]["sectors"] < 1024:
            return False
        for entry in parsed:
            if (
                entry["verified"] != 1
                or entry["multi_sector"] != 8
                or entry["persisted"] != 1
                or entry["msix_irqs"] <= 0
                or entry["reclaimed"] != 1
                or not (entry["free_before"] == entry["free_after"] > 0)
            ):
                return False
        return True
    except (KeyError, ValueError):
        return False
