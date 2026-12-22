# SPDX-License-Identifier: Apache-2.0
"""Strict verification of 2-phase `mode=vfs` (`RUSTIC VFS ...`) serial records."""
import re

PREFIX = "RUSTIC VFS "
EXPECTED_BIG_BYTES = 1_048_576
FATAL_MARKERS = ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")
VFS_FIELDS = {
    "verified",
    "phase",
    "disk_elf",
    "big_bytes",
    "snap_rollback",
    "tmpfs",
    "corrupt_rejected",
    "free_before",
    "free_after",
}
_UINT_RE = re.compile(r"0|[1-9][0-9]*")


def _has_fatal_marker(serial):
    return any(marker in serial for marker in FATAL_MARKERS)


def _parse_records(serial, records):
    parsed_raw = []
    for line in serial.splitlines():
        if not line.startswith(PREFIX.rstrip()):
            continue
        if not line.startswith(PREFIX):
            raise ValueError("truncated VFS record")
        entry = {}
        for token in line[len(PREFIX) :].split():
            key, sep, raw_val = token.partition("=")
            if not sep or not raw_val or key in entry:
                raise ValueError("malformed VFS record token")
            if _UINT_RE.fullmatch(raw_val) is None:
                raise ValueError("invalid VFS integer field")
            entry[key] = int(raw_val)
        if set(entry) != VFS_FIELDS:
            raise ValueError("incomplete VFS record")
        parsed_raw.append(entry)

    via_helper = records(serial, PREFIX)
    if len(via_helper) != len(parsed_raw):
        raise ValueError("record count mismatch")
    for raw_dict, parsed in zip(via_helper, parsed_raw):
        if set(raw_dict) != VFS_FIELDS:
            raise ValueError("incomplete VFS record")
        if any(int(raw_dict[key]) != parsed[key] for key in VFS_FIELDS):
            raise ValueError("record value mismatch")
    return parsed_raw


def _entry_valid(entry, expected_phase):
    expected_corrupt = 0 if expected_phase == 1 else 1
    return (
        entry["verified"] == 1
        and entry["phase"] == expected_phase
        and entry["disk_elf"] == 1
        and entry["big_bytes"] == EXPECTED_BIG_BYTES
        and entry["snap_rollback"] == 1
        and entry["tmpfs"] == 1
        and entry["corrupt_rejected"] == expected_corrupt
        and entry["free_before"] == entry["free_after"] > 0
    )


def verified_phase(serial, expected_phase, records):
    """Verify a single Phase 1 (`corrupt_rejected=0`) or Phase 2 (`corrupt_rejected=1`) log."""
    if expected_phase not in (1, 2) or _has_fatal_marker(serial):
        return False
    try:
        parsed = _parse_records(serial, records)
        return len(parsed) == 1 and _entry_valid(parsed[0], expected_phase)
    except (KeyError, ValueError):
        return False


def verified(serial, records):
    """Verify the concatenated 2-boot `mode=vfs` serial log (Phase 1 followed by Phase 2)."""
    if _has_fatal_marker(serial):
        return False
    try:
        parsed = _parse_records(serial, records)
        if len(parsed) != 2:
            return False
        return _entry_valid(parsed[0], 1) and _entry_valid(parsed[1], 2)
    except (KeyError, ValueError):
        return False
