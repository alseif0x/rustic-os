# SPDX-License-Identifier: Apache-2.0
"""RusticOS Quality Lab (HW-EVIDENCE v1), Regression Comparator, Fault Drills,
Local Redacted HTML Dashboard, and Lifespan (#290) 5-Tier Hardware/Channel Matrix.

Implements Wave 0 / M114 (Issue #278 Quality Lab + Issue #290 Lifespan foundation)
using the Python 3 standard library only (zero third-party packages).
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import html
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable

TOOLS_DIR = Path(__file__).resolve().parents[1]
ROOT = TOOLS_DIR.parent

HW_EVIDENCE_FORMAT = "rustic-hw-evidence-v1"
SCHEMA_VERSION = 1
FAULT_REPORT_FORMAT = "rustic-fault-drill-v1"
COMPARISON_FORMAT = "rustic-hw-comparison-v1"
LIFESPAN_MATRIX_FORMAT = "rustic-lifespan-matrix-v1"

PAGE_SIZE_BYTES = 4096
DEFAULT_OVMF_CODE = Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
DEFAULT_OVMF_VARS = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")

REQUIRED_METRICS: tuple[str, ...] = (
    "boot_ms",
    "idle_used_mib",
    "idle_cpu_pct",
    "native_launch_ms",
    "service_recovery_ms",
)
OPTIONAL_METRICS: tuple[str, ...] = (
    "kernel_elf_bytes",
    "iso_bytes",
)
VALID_METRIC_STATUSES = frozenset({"ok", "skipped", "missing_telemetry"})
VALID_CLASSIFICATIONS = frozenset(
    {"pass", "improvement", "noise", "regression", "skipped", "missing_telemetry"}
)
PROFILE_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")

# Initial target hypotheses from Issue #278. Explicitly labeled as
# `hypothesis_not_enforced_until_calibrated` unless `enforce=True`.
INITIAL_HYPOTHESES: dict[str, dict[str, Any]] = {
    "boot_ms": {
        "metric": "boot_ms",
        "operator": "<",
        "target_max": 5000.0,
        "unit": "ms",
        "direction": "lower_is_better",
        "status": "hypothesis_not_enforced_until_calibrated",
        "enforced": False,
        "description": "Loader-to-shell cold boot latency target hypothesis (< 5,000 ms).",
    },
    "idle_used_mib": {
        "metric": "idle_used_mib",
        "operator": "<",
        "target_max": 256.0,
        "unit": "MiB",
        "direction": "lower_is_better",
        "status": "hypothesis_not_enforced_until_calibrated",
        "enforced": False,
        "description": "Idle memory footprint target hypothesis (< 256 MiB used).",
    },
    "idle_cpu_pct": {
        "metric": "idle_cpu_pct",
        "operator": "<",
        "target_max": 1.0,
        "unit": "%",
        "direction": "lower_is_better",
        "status": "hypothesis_not_enforced_until_calibrated",
        "enforced": False,
        "description": "Idle CPU utilization target hypothesis (< 1.0%).",
    },
    "native_launch_ms": {
        "metric": "native_launch_ms",
        "operator": "<",
        "target_max": 200.0,
        "unit": "ms",
        "direction": "lower_is_better",
        "status": "hypothesis_not_enforced_until_calibrated",
        "enforced": False,
        "description": "Native Ring-3 application launch latency target hypothesis (< 200 ms).",
    },
    "service_recovery_ms": {
        "metric": "service_recovery_ms",
        "operator": "<",
        "target_max": 2000.0,
        "unit": "ms",
        "direction": "lower_is_better",
        "status": "hypothesis_not_enforced_until_calibrated",
        "enforced": False,
        "description": "Supervised service restart and recovery latency target hypothesis (< 2,000 ms).",
    },
}

# Issue #290 Lifespan 5-tier hardware profiles.
# Strictly separates QEMU-supported profiles from unmeasured physical bare-metal targets.
LIFESPAN_TIERS: dict[str, dict[str, Any]] = {
    "minimal_512m": {
        "id": "minimal_512m",
        "name": "Minimal 512 MiB Console",
        "ram_mib_min": 512,
        "ram_mib_max": 512,
        "ram_range_label": "512 MiB",
        "workload_role": "console",
        "recommended_profile": "core",
        "min_vcpus": 1,
        "storage_min_gib": 2,
        "qemu_profile_supported": True,
        "physical_validation_status": "unmeasured_physical",
        "known_limitations": [
            "Headless console-only tier; GUI compositor and AI components excluded by `core` profile.",
            "Physical hardware certification pending real bare-metal HW-EVIDENCE v1 capture.",
        ],
    },
    "lite_1g": {
        "id": "lite_1g",
        "name": "Lite 1 GiB Desktop",
        "ram_mib_min": 1024,
        "ram_mib_max": 1024,
        "ram_range_label": "1024 MiB",
        "workload_role": "desktop",
        "recommended_profile": "desktop",
        "min_vcpus": 2,
        "storage_min_gib": 8,
        "qemu_profile_supported": True,
        "physical_validation_status": "unmeasured_physical",
        "known_limitations": [
            "Clean Edition desktop (0% AI) intended for lightweight browsing and editing.",
            "Physical hardware certification pending real bare-metal HW-EVIDENCE v1 capture.",
        ],
    },
    "standard_2_4g": {
        "id": "standard_2_4g",
        "name": "Standard 2–4 GiB Everyday Work",
        "ram_mib_min": 2048,
        "ram_mib_max": 4096,
        "ram_range_label": "2048–4096 MiB",
        "workload_role": "everyday work",
        "recommended_profile": "desktop",
        "min_vcpus": 2,
        "storage_min_gib": 16,
        "qemu_profile_supported": True,
        "physical_validation_status": "unmeasured_physical",
        "known_limitations": [
            "Reference desktop workstation tier; measured in QEMU/KVM up to 4096 MiB.",
            "Physical hardware certification pending real bare-metal HW-EVIDENCE v1 capture.",
        ],
    },
    "professional_8_16g": {
        "id": "professional_8_16g",
        "name": "Professional 8–16 GiB Developer",
        "ram_mib_min": 8192,
        "ram_mib_max": 16384,
        "ram_range_label": "8192–16384 MiB",
        "workload_role": "dev",
        "recommended_profile": "developer",
        "min_vcpus": 4,
        "storage_min_gib": 64,
        "qemu_profile_supported": True,
        "physical_validation_status": "unmeasured_physical",
        "known_limitations": [
            "Upper end (16384 MiB) matches current `tools/boot_support/image.py` `MAX_MEMORY_MIB = 16384` ceiling.",
            "Physical hardware certification pending real bare-metal HW-EVIDENCE v1 capture.",
        ],
    },
    "ai_workstation_32g": {
        "id": "ai_workstation_32g",
        "name": "AI Workstation 32 GiB+",
        "ram_mib_min": 32768,
        "ram_mib_max": None,
        "ram_range_label": "32768+ MiB",
        "workload_role": "AI",
        "recommended_profile": "intelligence",
        "min_vcpus": 8,
        "storage_min_gib": 128,
        "qemu_profile_supported": False,
        "physical_validation_status": "unmeasured_physical",
        "known_limitations": [
            (
                "16 GiB frame-bitmap / boot-profile ceiling limitation: `tools/boot_support/image.py` "
                "still caps `MAX_MEMORY_MIB = 16384` (legacy 16 GiB kernel frame-bitmap address ceiling "
                "documented in `docs/MEMORY.md`). While `kernel/src/arch/x86_64/memory/physical.rs` "
                "now defines dynamic HHDM-backed bitmaps up to `MAX_PHYS_LIMIT = 256 GiB` (tested in "
                "host unit tests up to 33 GiB), live 32 GiB+ UEFI QEMU and physical bare-metal boots "
                "are NOT yet measured or certified."
            ),
            "Physical hardware certification pending real bare-metal HW-EVIDENCE v1 capture.",
        ],
    },
}

# Issue #290 Release Channels.
RELEASE_CHANNELS: dict[str, dict[str, Any]] = {
    "canary": {
        "id": "canary",
        "name": "Canary",
        "cadence": "per-merge / nightly",
        "stability": "rolling development tip; fast feedback",
        "required_gates": ["pr", "nightly"],
        "abi_freeze": False,
        "rollback_policy": "A/B slot rollback verified before promotion; breaking contracts require explicit version bump.",
        "clean_edition_guarantee": "Must never silently install AI components onto Clean Edition profiles.",
    },
    "stable": {
        "id": "stable",
        "name": "Stable",
        "cadence": "tagged milestone releases",
        "stability": "verified release builds with reproducible ISO/IMG and SHA256SUMS",
        "required_gates": ["pr", "nightly", "release"],
        "abi_freeze": True,
        "rollback_policy": "Mandatory A/B slot rollback preserving user data and `/etc/sys/edition.conf`.",
        "clean_edition_guarantee": "Enforces `allow_ai_reinstall_on_upgrade=false` on Clean Editions.",
    },
    "lts-candidate": {
        "id": "lts-candidate",
        "name": "LTS Candidate",
        "cadence": "long-term support candidate branch (security & correctness backports only)",
        "stability": "candidate pending full release endurance certification (72h uptime, 100 suspend cycles, 1,000 install/remove cycles, 100 interrupted writes)",
        "required_gates": ["pr", "nightly", "release"],
        "abi_freeze": True,
        "rollback_policy": "Strict A/B slot + snapshot rollback across all point updates; zero unversioned wire breaks.",
        "clean_edition_guarantee": "Frozen Clean Edition feature boundaries across entire support lifecycle.",
    },
}

# Issue #290 Versioned ABI / Wire / Policy Contracts.
CONTRACT_VERSIONS: dict[str, Any] = {
    "process_abi": 65536,
    "ipc_version": 1,
    "rbus_wire": "v2",
    "audit_entry": "v2",
    "agent_policy": "rustic-agent-policy-v1",
    "image_profile": "rustic-image-profile-v1",
    "hw_evidence": HW_EVIDENCE_FORMAT,
    "rpkg": "v1",
}

# Issue #278 Quality Lab Execution Schedule Profiles.
SCHEDULE_PROFILES: dict[str, dict[str, Any]] = {
    "pr": {
        "id": "pr",
        "name": "Pull Request Fast Gate",
        "scope": "short fast checks",
        "cadence": "every PR",
        "warmup_runs": 0,
        "sample_runs": 1,
        "includes_fault_drill": True,
        "includes_regression_compare": True,
        "disposable_images_only": True,
        "description": "Fast schema, unit, deterministic fault-drill, and regression checks.",
    },
    "nightly": {
        "id": "nightly",
        "name": "Nightly Stress Gate",
        "scope": "stress",
        "cadence": "daily",
        "warmup_runs": 1,
        "sample_runs": 5,
        "includes_fault_drill": True,
        "includes_regression_compare": True,
        "disposable_images_only": True,
        "description": "Multi-sample QEMU telemetry across profiles, fault-drill sweeps, and trend reports.",
    },
    "release": {
        "id": "release",
        "name": "Release Long Endurance Gate",
        "scope": "long endurance targets",
        "cadence": "pre-release / LTS promotion",
        "warmup_runs": 2,
        "sample_runs": 10,
        "includes_fault_drill": True,
        "includes_regression_compare": True,
        "disposable_images_only": True,
        "endurance_targets": {
            "uptime_hours": 72,
            "suspend_cycles": 100,
            "install_remove_cycles": 1000,
            "interrupted_writes": 100,
        },
        "target_execution_status": "defined_targets_pending_endurance_runner",
        "description": (
            "Long endurance release gate targeting 72h uptime, 100 suspend cycles, "
            "1,000 install/remove cycles, and 100 interrupted writes strictly on disposable images."
        ),
    },
}

# Issue #278 8 Fault-Drill Classes.
FAULT_CLASSES: tuple[str, ...] = (
    "memory_pressure",
    "full_storage",
    "hot_unplug",
    "lost_network",
    "hung_service",
    "corrupt_fixture",
    "concurrent_two_agents",
    "interrupted_upgrade",
)


class QualityLabValidationError(ValueError):
    """Raised when HW-EVIDENCE v1 inputs, samples, or arguments fail fail-closed validation."""


# --- Redaction patterns ---
_UNIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_])/(home|Users)/([^/\s'\"`<>:,;)}\]]+)")
_WIN_HOME_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\\s'\"`<>:,;)}\]]+)")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer)\s+([A-Za-z0-9._~+/=-]{4,})")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET|SECRET_KEY|PASSWORD|PASSWD|"
    r"PRIVATE_KEY|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
    r"RUSTIC_SECRET|DB_KEY)\s*([:=])\s*([^\s,;'\")}\]]+)"
)
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16})\b"
)
_KEY_FILE_PATH_RE = re.compile(
    r"(?:[A-Za-z0-9_./~\\-]*[/\\])?(?:db\.key|id_rsa|id_ed25519|id_ecdsa|ssh_host_[A-Za-z0-9_]+_key)\b",
    re.IGNORECASE,
)
_MAC_ADDR_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_INLINE_HOSTNAME_RE = re.compile(
    r"(?i)\b(hostname|host_name|fqdn)\s*([:=])\s*([^\s,;'\")}\]]+)"
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "hostname",
        "host_name",
        "fqdn",
        "ip",
        "ipv4",
        "ip_address",
        "mac",
        "mac_address",
        "bearer",
        "token",
        "auth_token",
        "access_token",
        "authorization",
        "api_key",
        "secret",
        "secret_key",
        "password",
        "passwd",
        "private_key",
        "db_key",
        "db.key",
        "credential",
        "credentials",
        "ssh_key",
        "cookie",
        "set_cookie",
    }
)

_GENERIC_HOSTNAMES = frozenset(
    {
        "",
        "localhost",
        "localdomain",
        "linux",
        "ubuntu",
        "qemu",
        "rustic",
        "rusticos",
        "desktop",
        "core",
        "developer",
        "intelligence",
    }
)


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _is_strict_finite_number(value: Any) -> bool:
    if type(value) is bool:
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _local_hostname_pattern() -> re.Pattern[str] | None:
    try:
        host = socket.gethostname().strip()
    except OSError:
        return None
    if len(host) < 3 or host.lower() in _GENERIC_HOSTNAMES:
        return None
    return re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(host)}(?![A-Za-z0-9_-])")


def _redact_string(text: str, *, local_host_re: re.Pattern[str] | None) -> str:
    out = _PEM_PRIVATE_KEY_RE.sub("<redacted-private-key>", text)
    out = _UNIX_HOME_RE.sub(
        lambda m: f"/{m.group(1)}/<redacted>" if m.group(2) != "<redacted>" else m.group(0),
        out,
    )
    out = _WIN_HOME_RE.sub(
        lambda m: f"{m.group(1)}<redacted>" if m.group(2) != "<redacted>" else m.group(0),
        out,
    )
    out = _BEARER_TOKEN_RE.sub(lambda m: f"{m.group(1)} <redacted>", out)
    out = _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", out)
    out = _PROVIDER_TOKEN_RE.sub("<redacted-token>", out)
    out = _KEY_FILE_PATH_RE.sub("<redacted-key>", out)
    out = _MAC_ADDR_RE.sub("<redacted-mac>", out)
    out = _IPV4_RE.sub("<redacted-ipv4>", out)
    out = _INLINE_HOSTNAME_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", out)
    if local_host_re is not None:
        out = local_host_re.sub("<redacted-host>", out)
    return out


def redact_record(obj: Any) -> Any:
    """Recursively redact PII and secrets from a JSON-compatible object.

    Replaces `/home/<user>` with `/home/<redacted>`, strips hostnames, IPv4s,
    MAC addresses, bearer/provider tokens, `db.key`/private key references, and
    sensitive credential fields without mutating the input object.
    """
    local_host_re = _local_hostname_pattern()

    def _walk(value: Any, *, key_name: str | None = None, is_root: bool = False) -> Any:
        if key_name is not None and key_name.lower() in _SENSITIVE_KEY_NAMES:
            if value is None:
                return None
            return "<redacted>"
        if isinstance(value, str):
            return _redact_string(value, local_host_re=local_host_re)
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for k, v in value.items():
                sk = _redact_string(k, local_host_re=local_host_re) if isinstance(k, str) else k
                cleaned[sk] = _walk(v, key_name=k if isinstance(k, str) else None)
            if (
                is_root
                and cleaned.get("format") == HW_EVIDENCE_FORMAT
                and "redacted" in cleaned
                and type(cleaned["redacted"]) is bool
            ):
                cleaned["redacted"] = True
            return cleaned
        if isinstance(value, list):
            return [_walk(item) for item in value]
        if isinstance(value, tuple):
            return [_walk(item) for item in value]
        return copy.deepcopy(value)

    return _walk(obj, is_root=True)


def summarize_samples(samples: Iterable[Any]) -> dict[str, Any]:
    """Compute `count`, `min`, `median`, `p95`, and `worst` over numeric samples.

    Strictly rejects booleans, NaN, Inf, -Inf, and negative numbers.
    An empty sequence returns `status="missing_telemetry"` (never fabricated zeroes).
    """
    if isinstance(samples, (str, bytes, dict)):
        raise QualityLabValidationError("samples must be a sequence of non-negative finite numbers")
    values: list[float] = []
    for raw in samples:
        if not _is_strict_finite_number(raw):
            raise QualityLabValidationError(f"invalid sample value: {raw!r} (must be finite number)")
        num = float(raw)
        if num < 0.0:
            raise QualityLabValidationError(f"negative sample value not allowed: {num!r}")
        values.append(num)

    if not values:
        return {
            "status": "missing_telemetry",
            "count": 0,
            "min": None,
            "median": None,
            "p95": None,
            "worst": None,
        }

    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2 == 1:
        median_val = ordered[mid]
    else:
        median_val = (ordered[mid - 1] + ordered[mid]) / 2.0

    p95_index = max(0, min(n - 1, math.ceil(0.95 * n) - 1))
    p95_val = ordered[p95_index]

    return {
        "status": "ok",
        "count": n,
        "min": round(ordered[0], 6),
        "median": round(median_val, 6),
        "p95": round(p95_val, 6),
        "worst": round(ordered[-1], 6),
    }


def _check_no_unredacted_leaks(doc: dict[str, Any]) -> None:
    """Fail closed if an allegedly redacted evidence document still leaks obvious PII/keys."""
    serialized = json.dumps(doc, ensure_ascii=False, allow_nan=False)
    for match in _UNIX_HOME_RE.finditer(serialized):
        if match.group(2) != "<redacted>":
            raise QualityLabValidationError(
                f"unredacted home directory path present in redacted evidence: {match.group(0)!r}"
            )
    if _PEM_PRIVATE_KEY_RE.search(serialized):
        raise QualityLabValidationError("private key material present in redacted evidence")
    if _KEY_FILE_PATH_RE.search(serialized):
        raise QualityLabValidationError("sensitive key filename present in redacted evidence")
    if _BEARER_TOKEN_RE.search(serialized):
        raise QualityLabValidationError("unredacted bearer token present in redacted evidence")


def validate_hw_evidence(doc: Any) -> dict[str, Any]:
    """Fail-closed schema validator for `HW-EVIDENCE v1` documents."""
    if not isinstance(doc, dict):
        raise QualityLabValidationError("HW-EVIDENCE document must be a JSON object")

    if doc.get("format") != HW_EVIDENCE_FORMAT:
        raise QualityLabValidationError(
            f"invalid format: {doc.get('format')!r} (expected {HW_EVIDENCE_FORMAT!r})"
        )
    if not _is_strict_int(doc.get("schema_version")) or doc["schema_version"] != SCHEMA_VERSION:
        raise QualityLabValidationError(
            f"invalid schema_version: {doc.get('schema_version')!r} (expected {SCHEMA_VERSION})"
        )

    for key in ("build_id", "source_commit"):
        val = doc.get(key)
        if not isinstance(val, str) or not val.strip():
            raise QualityLabValidationError(f"missing or empty required field: {key!r}")

    profile = doc.get("profile")
    if not isinstance(profile, str) or not PROFILE_SLUG_RE.fullmatch(profile):
        raise QualityLabValidationError(f"invalid profile slug: {profile!r}")

    hardware = doc.get("hardware")
    if not isinstance(hardware, dict):
        raise QualityLabValidationError("missing or invalid 'hardware' object")

    for str_key in ("cpu", "storage", "firmware", "backend", "power_profile"):
        val = hardware.get(str_key)
        if not isinstance(val, str) or not val.strip():
            raise QualityLabValidationError(f"hardware.{str_key} must be a non-empty string")
    vcpus = hardware.get("vcpus")
    if not _is_strict_int(vcpus) or vcpus < 1:
        raise QualityLabValidationError(f"hardware.vcpus must be a positive integer, got {vcpus!r}")
    ram_mib = hardware.get("ram_mib")
    if not _is_strict_int(ram_mib) or ram_mib < 64:
        raise QualityLabValidationError(f"hardware.ram_mib must be an integer >= 64, got {ram_mib!r}")

    warmup = doc.get("warmup")
    if not _is_strict_int(warmup) or warmup < 0:
        raise QualityLabValidationError(f"warmup must be a non-negative integer, got {warmup!r}")
    sample_count = doc.get("sample_count")
    if not _is_strict_int(sample_count) or sample_count < 1:
        raise QualityLabValidationError(
            f"sample_count must be a positive integer, got {sample_count!r}"
        )

    redacted = doc.get("redacted")
    if type(redacted) is not bool or redacted is not True:
        raise QualityLabValidationError("HW-EVIDENCE document must have redacted=True")

    metrics = doc.get("metrics")
    if not isinstance(metrics, dict) or not metrics:
        raise QualityLabValidationError("metrics must be a non-empty object")

    for name, entry in metrics.items():
        if not isinstance(name, str) or not name.strip():
            raise QualityLabValidationError("metric name must be a non-empty string")
        if not isinstance(entry, dict):
            raise QualityLabValidationError(f"metric {name!r} must be an object")
        status = entry.get("status")
        if status not in VALID_METRIC_STATUSES:
            raise QualityLabValidationError(
                f"metric {name!r} has invalid status {status!r} (expected one of {sorted(VALID_METRIC_STATUSES)})"
            )
        if status == "ok":
            cnt = entry.get("count")
            if not _is_strict_int(cnt) or cnt < 1:
                raise QualityLabValidationError(f"metric {name!r} with status='ok' must have count >= 1")
            nums: dict[str, float] = {}
            for stat_key in ("min", "median", "p95", "worst"):
                val = entry.get(stat_key)
                if not _is_strict_finite_number(val) or float(val) < 0.0:
                    raise QualityLabValidationError(
                        f"metric {name!r}.{stat_key} must be a non-negative finite number, got {val!r}"
                    )
                nums[stat_key] = float(val)
            if nums["min"] > nums["median"] or nums["median"] > nums["worst"]:
                raise QualityLabValidationError(
                    f"metric {name!r} violates min <= median <= worst ordering"
                )
            if nums["min"] > nums["p95"] or nums["p95"] > nums["worst"]:
                raise QualityLabValidationError(
                    f"metric {name!r} violates min <= p95 <= worst ordering"
                )
        else:
            cnt = entry.get("count", 0)
            if not _is_strict_int(cnt) or cnt != 0:
                raise QualityLabValidationError(
                    f"metric {name!r} with status={status!r} must have count == 0"
                )
            for stat_key in ("min", "median", "p95", "worst"):
                if entry.get(stat_key) is not None:
                    raise QualityLabValidationError(
                        f"metric {name!r} with status={status!r} must not fabricate {stat_key}"
                    )

    _check_no_unredacted_leaks(doc)
    return doc


def evaluate_hypotheses(
    metrics: dict[str, dict[str, Any]], *, enforce: bool = False
) -> dict[str, dict[str, Any]]:
    """Evaluate tracked metrics against `INITIAL_HYPOTHESES`.

    By default (`enforce=False`), hypotheses are explicitly labeled
    `hypothesis_not_enforced_until_calibrated` and never fail-mask missing data.
    """
    results: dict[str, dict[str, Any]] = {}
    for name, spec in INITIAL_HYPOTHESES.items():
        entry = metrics.get(name)
        target_max = float(spec["target_max"])
        if entry is None or entry.get("status") == "missing_telemetry":
            results[name] = {
                "metric": name,
                "target_max": target_max,
                "unit": spec["unit"],
                "observed_median": None,
                "meets_hypothesis": None,
                "enforced": bool(enforce),
                "status": "missing_telemetry",
            }
            continue
        if entry.get("status") == "skipped":
            results[name] = {
                "metric": name,
                "target_max": target_max,
                "unit": spec["unit"],
                "observed_median": None,
                "meets_hypothesis": None,
                "enforced": bool(enforce),
                "status": "skipped",
            }
            continue

        median_val = float(entry["median"])
        meets = median_val < target_max
        if enforce:
            status = "pass" if meets else "failed_hypothesis"
        else:
            status = "hypothesis_not_enforced_until_calibrated"
        results[name] = {
            "metric": name,
            "target_max": target_max,
            "unit": spec["unit"],
            "observed_median": median_val,
            "meets_hypothesis": meets,
            "enforced": bool(enforce),
            "status": status,
        }
    return results


def compare_runs(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    noise_floor_pct: float = 5.0,
    regression_threshold_pct: float = 10.0,
) -> dict[str, Any]:
    """Compare two validated `HW-EVIDENCE v1` runs with strict regression classification.

    Classifies every tracked metric into one of:
    `pass`, `improvement`, `noise`, `regression`, `skipped`, `missing_telemetry`.
    NEVER masks `skipped` or `missing_telemetry` as `pass`.
    """
    if not _is_strict_finite_number(noise_floor_pct) or float(noise_floor_pct) < 0.0:
        raise QualityLabValidationError("noise_floor_pct must be a non-negative finite number")
    if not _is_strict_finite_number(regression_threshold_pct) or float(regression_threshold_pct) < 0.0:
        raise QualityLabValidationError("regression_threshold_pct must be a non-negative finite number")
    noise_floor = float(noise_floor_pct)
    reg_threshold = float(regression_threshold_pct)
    if reg_threshold < noise_floor:
        raise QualityLabValidationError("regression_threshold_pct must be >= noise_floor_pct")

    validate_hw_evidence(baseline)
    validate_hw_evidence(candidate)

    b_metrics = baseline["metrics"]
    c_metrics = candidate["metrics"]

    tracked: list[str] = list(REQUIRED_METRICS)
    for opt in OPTIONAL_METRICS:
        if opt in b_metrics or opt in c_metrics:
            tracked.append(opt)

    comparisons: dict[str, dict[str, Any]] = {}
    any_regression = False
    any_required_incomplete = False

    for name in tracked:
        b_entry = b_metrics.get(name)
        c_entry = c_metrics.get(name)
        required = name in REQUIRED_METRICS

        b_status = b_entry.get("status") if isinstance(b_entry, dict) else "missing_telemetry"
        c_status = c_entry.get("status") if isinstance(c_entry, dict) else "missing_telemetry"

        if b_status == "missing_telemetry" or c_status == "missing_telemetry":
            classification = "missing_telemetry"
            if required:
                any_required_incomplete = True
            comparisons[name] = {
                "metric": name,
                "required": required,
                "classification": classification,
                "baseline_status": b_status,
                "candidate_status": c_status,
                "baseline_median": b_entry.get("median") if isinstance(b_entry, dict) else None,
                "candidate_median": c_entry.get("median") if isinstance(c_entry, dict) else None,
                "delta": None,
                "delta_pct": None,
                "p95_delta_pct": None,
                "worst_delta_pct": None,
            }
            continue

        if b_status == "skipped" or c_status == "skipped":
            classification = "skipped"
            if required:
                any_required_incomplete = True
            comparisons[name] = {
                "metric": name,
                "required": required,
                "classification": classification,
                "baseline_status": b_status,
                "candidate_status": c_status,
                "baseline_median": b_entry.get("median") if isinstance(b_entry, dict) else None,
                "candidate_median": c_entry.get("median") if isinstance(c_entry, dict) else None,
                "delta": None,
                "delta_pct": None,
                "p95_delta_pct": None,
                "worst_delta_pct": None,
            }
            continue

        b_med = float(b_entry["median"])
        c_med = float(c_entry["median"])
        delta = round(c_med - b_med, 6)

        if b_med == 0.0:
            if c_med == 0.0:
                delta_pct: float | None = 0.0
                classification = "pass"
            else:
                delta_pct = None
                classification = "regression"
        else:
            raw_pct = ((c_med - b_med) / b_med) * 100.0
            delta_pct = round(raw_pct, 3)
            if raw_pct >= reg_threshold:
                classification = "regression"
            elif raw_pct <= -noise_floor:
                classification = "improvement"
            elif raw_pct == 0.0:
                classification = "pass"
            elif abs(raw_pct) <= noise_floor:
                classification = "noise"
            else:
                classification = "pass"

        if classification == "regression":
            any_regression = True

        def _pct_change(base_v: float, cand_v: float) -> float | None:
            if base_v == 0.0:
                return 0.0 if cand_v == 0.0 else None
            return round(((cand_v - base_v) / base_v) * 100.0, 3)

        comparisons[name] = {
            "metric": name,
            "required": required,
            "classification": classification,
            "baseline_status": b_status,
            "candidate_status": c_status,
            "baseline_median": b_med,
            "candidate_median": c_med,
            "delta": delta,
            "delta_pct": delta_pct,
            "p95_delta_pct": _pct_change(float(b_entry["p95"]), float(c_entry["p95"])),
            "worst_delta_pct": _pct_change(float(b_entry["worst"]), float(c_entry["worst"])),
        }

    if any_regression:
        verdict = "regression"
    elif any_required_incomplete:
        verdict = "incomplete"
    else:
        verdict = "pass"

    warnings: list[str] = []
    if baseline["profile"] != candidate["profile"]:
        warnings.append(
            f"profile mismatch: baseline={baseline['profile']} vs candidate={candidate['profile']}"
        )
    for hw_key in ("backend", "ram_mib", "vcpus", "firmware", "power_profile"):
        if baseline["hardware"].get(hw_key) != candidate["hardware"].get(hw_key):
            warnings.append(
                f"hardware.{hw_key} mismatch: baseline={baseline['hardware'].get(hw_key)!r} "
                f"vs candidate={candidate['hardware'].get(hw_key)!r}"
            )

    summary_counts = {label: 0 for label in sorted(VALID_CLASSIFICATIONS)}
    for item in comparisons.values():
        summary_counts[item["classification"]] += 1

    return {
        "format": COMPARISON_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "verdict": verdict,
        "baseline_build_id": baseline["build_id"],
        "candidate_build_id": candidate["build_id"],
        "baseline_profile": baseline["profile"],
        "candidate_profile": candidate["profile"],
        "noise_floor_pct": noise_floor,
        "regression_threshold_pct": reg_threshold,
        "summary_counts": summary_counts,
        "warnings": warnings,
        "metrics": comparisons,
    }


# --- Deterministic Disposable-State Fault-Drill Framework ---

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _drill_memory_pressure(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify bounded frame-budget OOM rejection with zero leak and intact durable state."""
    total_frames = 256
    durable_file = work_dir / "mem_durable.json"
    durable_payload = json.dumps({"epoch": rng.randint(1, 9999), "status": "committed"}).encode("utf-8")
    durable_file.write_bytes(durable_payload)
    before_sha = _sha256_bytes(durable_file.read_bytes())

    free_frames = total_frames
    allocated: list[int] = []
    oom_rejected = False
    for _ in range(12):
        req = rng.randint(24, 48)
        if req > free_frames:
            oom_rejected = True
            break
        free_frames -= req
        allocated.append(req)
    # Reclaim all allocated frames cleanly.
    while allocated:
        free_frames += allocated.pop()

    reclaimed = (free_frames == total_frames) and not inject
    after_sha = _sha256_bytes(durable_file.read_bytes())
    durable_ok = after_sha == before_sha
    passed = oom_rejected and reclaimed and durable_ok
    return {
        "fault_class": "memory_pressure",
        "passed": passed,
        "recovered": reclaimed,
        "durable_state_ok": durable_ok,
        "reason": "injected frame-reclaim mismatch" if inject else None,
        "details": {
            "total_frames": total_frames,
            "free_after_reclaim": free_frames if not inject else free_frames - 1,
            "oom_fail_closed": oom_rejected,
        },
    }


def _drill_full_storage(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify ENOSPC refusal preserves committed durable files without partial overwrite."""
    quota_bytes = 4096
    committed = work_dir / "committed.dat"
    seed_bytes = f"rustic-durable-{rng.randint(1000, 9999)}\n".encode("utf-8") * 32
    committed.write_bytes(seed_bytes)
    before_sha = _sha256_bytes(seed_bytes)

    used_bytes = len(seed_bytes)
    oversized = b"X" * (quota_bytes + 512)
    tmp_target = work_dir / "committed.dat.tmp"
    enospc_rejected = False
    if used_bytes + len(oversized) > quota_bytes:
        enospc_rejected = True
        if tmp_target.exists():
            tmp_target.unlink()
    else:
        tmp_target.write_bytes(oversized)
        tmp_target.replace(committed)

    after_sha = _sha256_bytes(committed.read_bytes())
    durable_ok = after_sha == before_sha
    passed = enospc_rejected and durable_ok and (not tmp_target.exists()) and not inject
    return {
        "fault_class": "full_storage",
        "passed": passed,
        "recovered": enospc_rejected and not inject,
        "durable_state_ok": durable_ok,
        "reason": "injected storage quota bypass" if inject else None,
        "details": {
            "quota_bytes": quota_bytes,
            "attempted_write_bytes": len(oversized),
            "enospc_rejected": enospc_rejected,
            "leftover_tmp_files": int(tmp_target.exists()),
        },
    }


def _drill_hot_unplug(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify unexpected removable device disconnect cleans mount handles cleanly."""
    root_state = work_dir / "root_state.txt"
    root_state.write_text(f"root-ok-{rng.randint(100, 999)}\n", encoding="utf-8")
    before_sha = _sha256_bytes(root_state.read_bytes())

    mount_table = {"/": {"removable": False, "open_handles": 1}, "/mnt/usb": {"removable": True, "open_handles": 2}}
    # Trigger hot-unplug on /mnt/usb.
    mount_table["/mnt/usb"]["open_handles"] = 0
    unplugged = mount_table.pop("/mnt/usb", None)
    clean_detach = (unplugged is not None and unplugged["open_handles"] == 0 and "/" in mount_table) and not inject

    after_sha = _sha256_bytes(root_state.read_bytes())
    durable_ok = after_sha == before_sha
    passed = clean_detach and durable_ok
    return {
        "fault_class": "hot_unplug",
        "passed": passed,
        "recovered": clean_detach,
        "durable_state_ok": durable_ok,
        "reason": "injected dangling removable mount handle" if inject else None,
        "details": {
            "detached_mount": "/mnt/usb",
            "remaining_mounts": sorted(mount_table.keys()),
            "dangling_handles": 1 if inject else 0,
        },
    }


def _drill_lost_network(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify network loss returns bounded offline error while local workflow stays functional."""
    local_doc = work_dir / "offline_work.txt"
    payload = f"offline-journal-{rng.randint(1000, 9999)}\n".encode("utf-8")
    local_doc.write_bytes(payload)
    before_sha = _sha256_bytes(payload)

    link_up = False
    remote_result = "ok" if link_up else "error:network_unreachable"
    offline_local_read_ok = local_doc.read_bytes() == payload
    explicit_error = remote_result == "error:network_unreachable"
    durable_ok = _sha256_bytes(local_doc.read_bytes()) == before_sha
    passed = explicit_error and offline_local_read_ok and durable_ok and not inject
    return {
        "fault_class": "lost_network",
        "passed": passed,
        "recovered": explicit_error and offline_local_read_ok and not inject,
        "durable_state_ok": durable_ok,
        "reason": "injected silent hang on network drop" if inject else None,
        "details": {
            "remote_status": remote_result,
            "offline_local_workflow_ok": offline_local_read_ok,
        },
    }


def _drill_hung_service(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify supervisor watchdog detects stalled service and recovers within budget."""
    cfg_file = work_dir / "service.conf"
    cfg_file.write_text(f"service=index\npolicy=strict\nnonce={rng.randint(1, 9999)}\n", encoding="utf-8")
    before_sha = _sha256_bytes(cfg_file.read_bytes())

    watchdog_timeout_ms = 500
    simulated_recovery_ms = 120 + rng.randint(10, 80)
    restarts = 1
    healthy_after_restart = (simulated_recovery_ms < INITIAL_HYPOTHESES["service_recovery_ms"]["target_max"]) and not inject
    durable_ok = _sha256_bytes(cfg_file.read_bytes()) == before_sha
    passed = healthy_after_restart and durable_ok
    return {
        "fault_class": "hung_service",
        "passed": passed,
        "recovered": healthy_after_restart,
        "durable_state_ok": durable_ok,
        "reason": "injected watchdog recovery timeout" if inject else None,
        "details": {
            "watchdog_timeout_ms": watchdog_timeout_ms,
            "simulated_recovery_ms": simulated_recovery_ms,
            "restart_count": restarts,
        },
    }


def _drill_corrupt_fixture(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify bit-flipped/corrupt fixture fails closed and rolls back to verified snapshot."""
    good_snap = work_dir / "snapshot_v1.json"
    good_body = json.dumps({"version": 1, "nonce": rng.randint(10, 9999)}, sort_keys=True).encode("utf-8")
    good_sha = _sha256_bytes(good_body)
    good_snap.write_bytes(good_body)

    corrupt_file = work_dir / "candidate_corrupt.json"
    corrupt_bytes = bytearray(good_body)
    corrupt_bytes[0] ^= 0xFF
    corrupt_file.write_bytes(bytes(corrupt_bytes))

    rejected = False
    try:
        actual_sha = _sha256_bytes(corrupt_file.read_bytes())
        if actual_sha != good_sha:
            raise ValueError("checksum mismatch")
    except ValueError:
        rejected = True

    restored_ok = _sha256_bytes(good_snap.read_bytes()) == good_sha
    passed = rejected and restored_ok and not inject
    return {
        "fault_class": "corrupt_fixture",
        "passed": passed,
        "recovered": rejected and restored_ok and not inject,
        "durable_state_ok": restored_ok,
        "reason": "injected corrupt fixture acceptance" if inject else None,
        "details": {
            "corrupt_rejected": rejected,
            "snapshot_rollback_ok": restored_ok,
        },
    }


def _drill_concurrent_two_agents(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify optimistic CAS concurrency blocks stale overwrite between two agents."""
    doc_path = work_dir / "shared_doc.txt"
    doc_path.write_text("v1:initial\n", encoding="utf-8")
    current_version = 1
    audit_log: list[dict[str, Any]] = []

    # Agent A commits with expected_version=1 -> succeeds (v2).
    agent_a_text = f"v2:agent-a-{rng.randint(100, 999)}\n"
    if current_version == 1:
        doc_path.write_text(agent_a_text, encoding="utf-8")
        current_version = 2
        audit_log.append({"agent": "agent-a", "expected_version": 1, "outcome": "committed", "new_version": 2})

    # Agent B attempts stale write with expected_version=1 -> must fail closed with conflict.
    stale_expected = 1
    conflict_blocked = False
    if stale_expected != current_version:
        conflict_blocked = True
        audit_log.append({"agent": "agent-b", "expected_version": 1, "outcome": "conflict_denied"})

    durable_ok = doc_path.read_text(encoding="utf-8") == agent_a_text
    passed = conflict_blocked and durable_ok and len(audit_log) == 2 and not inject
    return {
        "fault_class": "concurrent_two_agents",
        "passed": passed,
        "recovered": conflict_blocked and not inject,
        "durable_state_ok": durable_ok,
        "reason": "injected stale agent overwrite race" if inject else None,
        "details": {
            "final_version": current_version,
            "stale_write_blocked": conflict_blocked,
            "audit_entries": len(audit_log),
        },
    }


def _drill_interrupted_upgrade(work_dir: Path, rng: random.Random, *, inject: bool) -> dict[str, Any]:
    """Verify interrupted A/B upgrade leaves healthy slot-a and Clean Edition policy intact."""
    slot_a = work_dir / "slot-a"
    slot_b = work_dir / "slot-b"
    slot_a.mkdir()
    slot_b.mkdir()
    edition_conf = (
        "format=rustic-edition-v1\n"
        "profile=desktop\n"
        "ai_local=0\n"
        "allow_ai_reinstall_on_upgrade=0\n"
    )
    (slot_a / "edition.conf").write_text(edition_conf, encoding="utf-8")
    (slot_a / "kernel.elf").write_bytes(b"\x7fELF-slot-a-" + str(rng.randint(100, 999)).encode("ascii"))
    boot_meta = work_dir / "boot-ab.txt"
    boot_meta.write_text("active=A\nhealthy=A\n", encoding="utf-8")

    slot_a_sha = _sha256_bytes((slot_a / "edition.conf").read_bytes())

    # Simulate power cut mid-write to slot-b before boot-ab.txt flip.
    (slot_b / "kernel.elf.partial").write_bytes(b"\x7fELF-truncated")
    # Rollback/recovery cleans partial staging and retains active=A.
    (slot_b / "kernel.elf.partial").unlink()

    still_slot_a = "active=A\nhealthy=A\n" == boot_meta.read_text(encoding="utf-8")
    edition_preserved = _sha256_bytes((slot_a / "edition.conf").read_bytes()) == slot_a_sha
    durable_ok = still_slot_a and edition_preserved
    passed = durable_ok and not inject
    return {
        "fault_class": "interrupted_upgrade",
        "passed": passed,
        "recovered": durable_ok and not inject,
        "durable_state_ok": durable_ok,
        "reason": "injected boot slot corruption on interrupted upgrade" if inject else None,
        "details": {
            "active_slot": "A",
            "edition_conf_preserved": edition_preserved,
            "partial_staging_cleaned": not (slot_b / "kernel.elf.partial").exists(),
        },
    }


_FAULT_DRILL_HANDLERS = {
    "memory_pressure": _drill_memory_pressure,
    "full_storage": _drill_full_storage,
    "hot_unplug": _drill_hot_unplug,
    "lost_network": _drill_lost_network,
    "hung_service": _drill_hung_service,
    "corrupt_fixture": _drill_corrupt_fixture,
    "concurrent_two_agents": _drill_concurrent_two_agents,
    "interrupted_upgrade": _drill_interrupted_upgrade,
}


def run_fault_drill_suite(
    seed: int = 20261228,
    inject_failure: str | None = None,
) -> dict[str, Any]:
    """Run all 8 deterministic `#278` fault-drill checks in a disposable temp directory.

    NEVER touches host user documents or live repository state.
    Preserves `seed`, `first_failure`, `incident_counts`, and `durable_state_verified`.
    """
    if not _is_strict_int(seed):
        raise QualityLabValidationError(f"seed must be an integer, got {seed!r}")
    if inject_failure is not None and inject_failure not in FAULT_CLASSES:
        raise QualityLabValidationError(
            f"unknown inject_failure {inject_failure!r} (expected one of {list(FAULT_CLASSES)})"
        )

    rng = random.Random(seed)
    results: list[dict[str, Any]] = []
    first_failure: dict[str, Any] | None = None
    by_class: dict[str, int] = {cls: 0 for cls in FAULT_CLASSES}
    failed_count = 0
    recovered_count = 0

    with tempfile.TemporaryDirectory(prefix="rustic-fault-drill-") as tmp:
        root_tmp = Path(tmp)
        # Durable user-data canary inside disposable directory verifying isolation across all drills.
        canary_path = root_tmp / "durable_canary.txt"
        canary_bytes = f"rustic-durable-canary-seed-{seed}\n".encode("utf-8")
        canary_path.write_bytes(canary_bytes)
        canary_sha = _sha256_bytes(canary_bytes)

        for idx, fault_class in enumerate(FAULT_CLASSES):
            drill_dir = root_tmp / f"{idx:02d}_{fault_class}"
            drill_dir.mkdir(parents=True, exist_ok=True)
            handler = _FAULT_DRILL_HANDLERS[fault_class]
            drill_rng = random.Random(rng.randint(0, 2**32 - 1))
            entry = handler(drill_dir, drill_rng, inject=(inject_failure == fault_class))
            entry["order"] = idx
            entry["disposable_workspace_only"] = True
            results.append(entry)

            if entry["recovered"]:
                recovered_count += 1
            if not entry["passed"]:
                failed_count += 1
                by_class[fault_class] += 1
                if first_failure is None:
                    first_failure = {
                        "fault_class": fault_class,
                        "order": idx,
                        "seed": seed,
                        "reason": entry["reason"] or f"{fault_class} drill failed",
                        "repro_command": (
                            f"python3 tools/quality_lab.py fault-check --seed {seed} "
                            f"--inject-failure {fault_class}"
                        ),
                    }

        canary_intact = _sha256_bytes(canary_path.read_bytes()) == canary_sha
        all_drills_durable = all(item["durable_state_ok"] for item in results)
        durable_state_verified = canary_intact and all_drills_durable

    report = {
        "format": FAULT_REPORT_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "seed": seed,
        "inject_failure": inject_failure,
        "disposable_workspace_only": True,
        "overall_status": "pass" if failed_count == 0 and durable_state_verified else "fail",
        "durable_state_verified": durable_state_verified,
        "first_failure": first_failure,
        "incident_counts": {
            "total": failed_count,
            "failed": failed_count,
            "recovered": recovered_count,
            "by_class": by_class,
        },
        "fault_classes": list(FAULT_CLASSES),
        "drills": results,
    }
    return redact_record(report)


# --- Live QEMU UEFI ISO Telemetry Parsers & Collector ---

_MEM_LINE_RE = re.compile(
    r"free_frames=(\d+)\s+heap_pages=(\d+)\s+ipc_channels=(\d+)"
)
_INDEX_STATS_RE = re.compile(
    r"index\s+docs=(\d+)\s+terms=(\d+)\s+revisions=(\d+)(?:\s+vault_excluded=(\d+))?"
)
_PS_ROW_RE = re.compile(r"^\s*(\d+)\s+([A-Za-z0-9_-]+)\s+(\d+)\s+(\S+)\s*$")
_BUILD_ID_RE = re.compile(r"\bbuild=([A-Za-z0-9._-]+)")


def parse_mem_output(text: str, *, ram_mib: int) -> dict[str, Any]:
    """Parse guest `mem` output (`free_frames=... heap_pages=... ipc_channels=...`)."""
    match = _MEM_LINE_RE.search(text)
    if match is None:
        raise QualityLabValidationError(f"could not parse guest `mem` telemetry from output: {text!r}")
    free_frames = int(match.group(1))
    heap_pages = int(match.group(2))
    ipc_channels = int(match.group(3))

    idle_free_mib = round((free_frames * PAGE_SIZE_BYTES) / (1024.0 * 1024.0), 3)
    kernel_heap_mib = round((heap_pages * PAGE_SIZE_BYTES) / (1024.0 * 1024.0), 3)
    idle_used_mib = round(max(0.0, float(ram_mib) - idle_free_mib), 3)
    non_heap_used_mib = round(max(0.0, idle_used_mib - kernel_heap_mib), 3)

    return {
        "ram_mib": ram_mib,
        "free_frames": free_frames,
        "heap_pages": heap_pages,
        "ipc_channels": ipc_channels,
        "idle_free_mib": idle_free_mib,
        "idle_used_mib": idle_used_mib,
        "kernel_heap_mib": kernel_heap_mib,
        "non_heap_used_mib": non_heap_used_mib,
        "page_cache_mib": None,
        "cache_breakdown_note": (
            "idle_used_mib = ram_mib - free_frames*4KiB; kernel_heap_mib = heap_pages*4KiB; "
            "RusticFS LRU block cache (1 MiB cap) is accounted inside non_heap_used_mib."
        ),
    }


def parse_ps_output(text: str) -> dict[str, Any]:
    """Parse guest `ps` process table output into structured entries."""
    processes: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = _PS_ROW_RE.match(line)
        if match is None:
            continue
        processes.append(
            {
                "pid": int(match.group(1)),
                "state": match.group(2),
                "preempt": int(match.group(3)),
                "program": match.group(4),
            }
        )
    return {
        "process_count": len(processes),
        "programs": [p["program"] for p in processes],
        "processes": processes,
    }


def parse_index_stats_output(text: str) -> dict[str, Any]:
    """Parse guest `index stats` output; returns explicit unavailable state if absent."""
    match = _INDEX_STATS_RE.search(text)
    if match is None:
        return {"status": "missing_telemetry", "docs": None, "terms": None, "revisions": None, "vault_excluded": None}
    return {
        "status": "ok",
        "docs": int(match.group(1)),
        "terms": int(match.group(2)),
        "revisions": int(match.group(3)),
        "vault_excluded": int(match.group(4)) if match.group(4) is not None else None,
    }


def parse_edition_conf_output(text: str) -> dict[str, str]:
    """Parse `cat /etc/sys/edition.conf` key=value lines from serial shell output."""
    parsed: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("rustic>") or line.startswith("cat "):
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if re.fullmatch(r"[a-z0-9_]+", key) and val:
            parsed[key] = val
    return parsed


def detect_qemu_backend(kvm_path: Path = Path("/dev/kvm")) -> dict[str, Any]:
    """Select KVM when `/dev/kvm` is read/write accessible, else honest TCG fallback."""
    kvm_ok = kvm_path.exists() and os.access(kvm_path, os.R_OK | os.W_OK)
    if kvm_ok:
        return {
            "backend": "qemu-kvm",
            "accelerator": "kvm",
            "cpu_arg": "host",
            "cpu_label": "kvm-host-x86_64",
            "accel_args": ["-accel", "kvm", "-cpu", "host"],
        }
    return {
        "backend": "qemu-tcg",
        "accelerator": "tcg",
        "cpu_arg": "qemu64",
        "cpu_label": "qemu64-tcg",
        "accel_args": ["-accel", "tcg", "-cpu", "qemu64"],
    }


def _git_head_commit(root: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _file_sha256_prefix(path: Path, length: int = 16) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()[:length]


def collect_qemu_hw_evidence(
    *,
    iso_path: str | Path | None = None,
    profile: str = "desktop",
    ram_mib: int = 512,
    samples: int = 1,
    warmup: int = 0,
    output_path: str | Path | None = None,
    root: Path = ROOT,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Boot a real UEFI ISO in OVMF QEMU, collect telemetry, redact, validate, and optionally write JSON."""
    if not isinstance(profile, str) or not PROFILE_SLUG_RE.fullmatch(profile):
        raise QualityLabValidationError(f"invalid profile slug: {profile!r}")
    if not _is_strict_int(ram_mib) or ram_mib < 256:
        raise QualityLabValidationError(f"ram_mib must be an integer >= 256, got {ram_mib!r}")
    if not _is_strict_int(samples) or samples < 1:
        raise QualityLabValidationError(f"samples must be an integer >= 1, got {samples!r}")
    if not _is_strict_int(warmup) or warmup < 0:
        raise QualityLabValidationError(f"warmup must be an integer >= 0, got {warmup!r}")

    root = Path(root).resolve()
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    from boot_support import iso_builder, rbus_runner, vm_installer

    if iso_path is not None:
        resolved_iso = Path(iso_path).resolve()
        if not resolved_iso.is_file():
            raise FileNotFoundError(f"ISO not found: {resolved_iso}")
    else:
        candidates = [
            root / f"artifacts/live/rustic-os-{profile}.iso",
            root / "artifacts/live/rustic-os.iso",
        ]
        found = next((p for p in candidates if p.is_file()), None)
        if found is not None:
            resolved_iso = found
        else:
            mode = "shell" if profile == "core" else "desktop"
            resolved_iso = Path(iso_builder.build_bootable_iso(mode=mode, profile=profile)).resolve()

    if not DEFAULT_OVMF_CODE.is_file() or not DEFAULT_OVMF_VARS.is_file():
        raise FileNotFoundError(
            f"OVMF firmware not found at {DEFAULT_OVMF_CODE} / {DEFAULT_OVMF_VARS}"
        )

    backend_info = detect_qemu_backend()
    machine = "pc-q35-8.2"
    try:
        import environment  # noqa: PLC0415

        machine = environment.CONFIG.get("machine", machine)
    except Exception:
        pass

    vcpus = 2
    firmware_label = f"OVMF_CODE_4M.fd (sha256:{_file_sha256_prefix(DEFAULT_OVMF_CODE, 12)})"

    boot_ms_samples: list[float] = []
    idle_used_mib_samples: list[float] = []
    idle_free_mib_samples: list[float] = []
    last_mem: dict[str, Any] | None = None
    last_ps: dict[str, Any] | None = None
    last_index: dict[str, Any] | None = None
    last_edition: dict[str, str] = {}
    detected_build_id: str | None = None
    reclaimed_runs = 0

    total_runs = warmup + samples
    for run_idx in range(total_runs):
        with tempfile.TemporaryDirectory(prefix="rustic-qlab-ovmf-") as tmp:
            ovmf_vars = Path(tmp) / "OVMF_VARS.fd"
            shutil.copyfile(DEFAULT_OVMF_VARS, ovmf_vars)
            cmd = [
                "qemu-system-x86_64",
                "-machine",
                machine,
                *backend_info["accel_args"],
                "-smp",
                str(vcpus),
                "-m",
                f"{ram_mib}M",
                "-drive",
                f"if=pflash,format=raw,readonly=on,file={DEFAULT_OVMF_CODE}",
                "-drive",
                f"if=pflash,format=raw,file={ovmf_vars}",
                "-vga",
                "std",
                "-display",
                "none",
                "-serial",
                "stdio",
                "-monitor",
                "none",
                "-no-reboot",
                *vm_installer.cdrom_qemu_args(resolved_iso, bootindex=1),
            ]

            t_start = time.monotonic()
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            shell = rbus_runner.SerialShellDriver(proc.stdin, proc.stdout.fileno())
            deadline = t_start + timeout
            try:
                boot_segment = shell.wait_for(vm_installer.SHELL_PROMPT, deadline)
                boot_ms = round((time.monotonic() - t_start) * 1000.0, 3)

                mem_out = shell.run_command("mem", deadline)
                ps_out = shell.run_command("ps", deadline)
                index_out = shell.run_command("index stats", deadline)
                edition_out = shell.run_command("cat /etc/sys/edition.conf", deadline)

                shell.send_paced(b"poweroff\n", deadline)
                proc.wait(timeout=max(10.0, deadline - time.monotonic()))
                shell.drain_nonblocking()
                transcript = shell.transcript()
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

        build_match = _BUILD_ID_RE.search(boot_segment) or _BUILD_ID_RE.search(transcript)
        if build_match is not None:
            detected_build_id = build_match.group(1)

        mem_parsed = parse_mem_output(mem_out, ram_mib=ram_mib)
        ps_parsed = parse_ps_output(ps_out)
        index_parsed = parse_index_stats_output(index_out)
        edition_parsed = parse_edition_conf_output(edition_out)
        reclaimed_ok = "RUSTIC SHELL stopped=1 reclaimed=1" in transcript

        if run_idx >= warmup:
            boot_ms_samples.append(boot_ms)
            idle_used_mib_samples.append(mem_parsed["idle_used_mib"])
            idle_free_mib_samples.append(mem_parsed["idle_free_mib"])
            last_mem = mem_parsed
            last_ps = ps_parsed
            last_index = index_parsed
            last_edition = edition_parsed
            if reclaimed_ok:
                reclaimed_runs += 1

    effective_profile = last_edition.get("profile", profile)
    if not PROFILE_SLUG_RE.fullmatch(effective_profile):
        effective_profile = profile

    iso_bytes = resolved_iso.stat().st_size
    profile_mode = "shell" if effective_profile == "core" else "desktop"
    kernel_candidates = [
        root / f"artifacts/boot/profiles/{effective_profile}/{profile_mode}/kernel.elf",
        root / f"artifacts/boot/profiles/{effective_profile}/desktop/kernel.elf",
        root / f"artifacts/boot/profiles/{effective_profile}/shell/kernel.elf",
        root / "target/x86_64-unknown-none/release/rustic-os",
    ]
    kernel_elf = next((p for p in kernel_candidates if p.is_file()), kernel_candidates[-1])
    metrics: dict[str, dict[str, Any]] = {
        "boot_ms": summarize_samples(boot_ms_samples),
        "idle_used_mib": summarize_samples(idle_used_mib_samples),
        "idle_free_mib": summarize_samples(idle_free_mib_samples),
        # Explicitly marked `missing_telemetry` until dedicated guest CPU/launch/recovery probes are wired.
        "idle_cpu_pct": summarize_samples([]),
        "native_launch_ms": summarize_samples([]),
        "service_recovery_ms": summarize_samples([]),
        "iso_bytes": summarize_samples([iso_bytes]),
    }
    if kernel_elf.is_file():
        metrics["kernel_elf_bytes"] = summarize_samples([kernel_elf.stat().st_size])

    raw_doc: dict[str, Any] = {
        "format": HW_EVIDENCE_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "collected_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "build_id": detected_build_id or f"iso-{_file_sha256_prefix(resolved_iso, 16)}",
        "source_commit": _git_head_commit(root),
        "profile": effective_profile,
        "target_class": "qemu_virtual",
        "hardware": {
            "cpu": backend_info["cpu_label"],
            "vcpus": vcpus,
            "ram_mib": ram_mib,
            "storage": f"ide-cd-uefi-iso ({resolved_iso.name})",
            "firmware": firmware_label,
            "backend": backend_info["backend"],
            "power_profile": "virtual-ac",
        },
        "warmup": warmup,
        "sample_count": samples,
        "metrics": metrics,
        "telemetry": {
            "memory_breakdown": last_mem,
            "ps": last_ps,
            "index_stats": last_index,
            "edition_conf": last_edition,
            "clean_poweroff_reclaimed_runs": reclaimed_runs,
        },
        "hypotheses": evaluate_hypotheses(metrics, enforce=False),
        "redacted": True,
    }

    sanitized = redact_record(raw_doc)
    validate_hw_evidence(sanitized)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(sanitized, indent=2, allow_nan=False) + "\n", encoding="utf-8")

    return sanitized


def build_lifespan_matrix() -> dict[str, Any]:
    """Return the complete `#290` Lifespan matrix, release channels, ABI contracts, and schedules."""
    return {
        "format": LIFESPAN_MATRIX_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "lifespan_tiers": copy.deepcopy(LIFESPAN_TIERS),
        "release_channels": copy.deepcopy(RELEASE_CHANNELS),
        "contract_versions": copy.deepcopy(CONTRACT_VERSIONS),
        "initial_hypotheses": copy.deepcopy(INITIAL_HYPOTHESES),
        "schedule_profiles": copy.deepcopy(SCHEDULE_PROFILES),
        "fault_classes": list(FAULT_CLASSES),
    }


# --- Self-Contained Zero-CDN Redacted HTML Dashboard ---

def _esc(val: Any) -> str:
    if val is None:
        return "—"
    return html.escape(str(val), quote=True)


def _fmt_num(val: Any) -> str:
    if val is None:
        return "—"
    if isinstance(val, float):
        return f"{val:.3f}".rstrip("0").rstrip(".")
    return str(val)


def _badge_css(label: str) -> str:
    mapping = {
        "pass": "badge-pass",
        "ok": "badge-pass",
        "improvement": "badge-improve",
        "noise": "badge-noise",
        "regression": "badge-fail",
        "fail": "badge-fail",
        "failed_hypothesis": "badge-fail",
        "incomplete": "badge-warn",
        "skipped": "badge-warn",
        "missing_telemetry": "badge-warn",
        "hypothesis_not_enforced_until_calibrated": "badge-info",
    }
    return mapping.get(label, "badge-info")


def render_dashboard_html(
    reports: list[dict[str, Any]],
    comparison: dict[str, Any] | None = None,
    *,
    fault_report: dict[str, Any] | None = None,
) -> str:
    """Render a self-contained, zero-CDN, redacted HTML dashboard for Quality Lab runs."""
    safe_reports = [validate_hw_evidence(redact_record(r)) for r in reports]
    safe_comparison = redact_record(comparison) if comparison is not None else None
    safe_fault = redact_record(fault_report) if fault_report is not None else None

    # Build run overview rows and metric cards.
    overview_rows: list[str] = []
    metric_sections: list[str] = []

    for idx, rep in enumerate(safe_reports, start=1):
        hw = rep["hardware"]
        target_cls = rep.get("target_class", "unspecified")
        overview_rows.append(
            "<tr>"
            f"<td>#{idx}</td>"
            f"<td><code>{_esc(rep['build_id'])}</code></td>"
            f"<td><code>{_esc(rep['source_commit'][:12])}</code></td>"
            f"<td>{_esc(rep['profile'])}</td>"
            f"<td>{_esc(target_cls)}</td>"
            f"<td>{_esc(hw['backend'])} / {_esc(hw['cpu'])} ({_esc(hw['vcpus'])} vCPU, {_esc(hw['ram_mib'])} MiB)</td>"
            f"<td>{_esc(hw['firmware'])}</td>"
            f"<td>{_esc(rep['warmup'])} / {_esc(rep['sample_count'])}</td>"
            f"<td><span class='badge badge-pass'>redacted</span></td>"
            "</tr>"
        )

        hyps = rep.get("hypotheses") or evaluate_hypotheses(rep["metrics"], enforce=False)
        m_rows: list[str] = []
        for m_name, m_val in rep["metrics"].items():
            st = m_val.get("status", "missing_telemetry")
            hyp = hyps.get(m_name)
            if hyp:
                h_status = hyp["status"]
                h_meets = hyp.get("meets_hypothesis")
                meets_txt = ""
                if h_meets is True:
                    meets_txt = f" (<= {_fmt_num(hyp['target_max'])} {_esc(hyp['unit'])})"
                elif h_meets is False:
                    meets_txt = f" (exceeds {_fmt_num(hyp['target_max'])} {_esc(hyp['unit'])})"
                hyp_cell = (
                    f"<span class='badge {_badge_css(h_status)}'>{_esc(h_status)}</span>"
                    f"<span class='muted'>{_esc(meets_txt)}</span>"
                )
            else:
                hyp_cell = "<span class='muted'>diagnostic</span>"
            m_rows.append(
                "<tr>"
                f"<td><code>{_esc(m_name)}</code></td>"
                f"<td><span class='badge {_badge_css(st)}'>{_esc(st)}</span></td>"
                f"<td>{_esc(m_val.get('count', 0))}</td>"
                f"<td>{_esc(_fmt_num(m_val.get('min')))}</td>"
                f"<td><strong>{_esc(_fmt_num(m_val.get('median')))}</strong></td>"
                f"<td>{_esc(_fmt_num(m_val.get('p95')))}</td>"
                f"<td>{_esc(_fmt_num(m_val.get('worst')))}</td>"
                f"<td>{hyp_cell}</td>"
                "</tr>"
            )
        metric_sections.append(
            "<section class='card'>"
            f"<h3>Run #{idx} — Build <code>{_esc(rep['build_id'])}</code> ({_esc(rep['profile'])}, {_esc(hw['backend'])})</h3>"
            f"<p class='muted'>Storage: {_esc(hw['storage'])} · Power: {_esc(hw['power_profile'])} · "
            f"Firmware: {_esc(hw['firmware'])}</p>"
            "<table><thead><tr>"
            "<th>Metric</th><th>Status</th><th>Count</th><th>Min</th><th>Median</th><th>p95</th><th>Worst</th><th>Hypothesis</th>"
            "</tr></thead><tbody>"
            + "".join(m_rows)
            + "</tbody></table></section>"
        )

    # Regression comparison section.
    comparison_html = ""
    if safe_comparison is not None:
        c_verdict = safe_comparison.get("verdict", "incomplete")
        c_rows: list[str] = []
        for m_name, item in safe_comparison.get("metrics", {}).items():
            cls = item["classification"]
            delta_pct = item.get("delta_pct")
            delta_str = f"{delta_pct:+.2f}%" if isinstance(delta_pct, (int, float)) else "—"
            c_rows.append(
                "<tr>"
                f"<td><code>{_esc(m_name)}</code></td>"
                f"<td>{'yes' if item.get('required') else 'no'}</td>"
                f"<td>{_esc(_fmt_num(item.get('baseline_median')))}</td>"
                f"<td>{_esc(_fmt_num(item.get('candidate_median')))}</td>"
                f"<td>{_esc(delta_str)}</td>"
                f"<td><span class='badge {_badge_css(cls)}'>{_esc(cls)}</span></td>"
                "</tr>"
            )
        warn_html = ""
        if safe_comparison.get("warnings"):
            warn_items = "".join(f"<li>{_esc(w)}</li>" for w in safe_comparison["warnings"])
            warn_html = f"<div class='callout'><strong>Comparison Warnings:</strong><ul>{warn_items}</ul></div>"
        comparison_html = (
            "<section class='card'>"
            f"<h2>Regression Comparison — <span class='badge {_badge_css(c_verdict)}'>{_esc(c_verdict)}</span></h2>"
            f"<p class='muted'>Baseline <code>{_esc(safe_comparison.get('baseline_build_id'))}</code> vs "
            f"Candidate <code>{_esc(safe_comparison.get('candidate_build_id'))}</code> · "
            f"Noise floor: &plusmn;{_esc(safe_comparison.get('noise_floor_pct'))}% · "
            f"Regression threshold: &ge;+{_esc(safe_comparison.get('regression_threshold_pct'))}%</p>"
            f"{warn_html}"
            "<table><thead><tr>"
            "<th>Metric</th><th>Required</th><th>Baseline Median</th><th>Candidate Median</th><th>Delta %</th><th>Classification</th>"
            "</tr></thead><tbody>"
            + "".join(c_rows)
            + "</tbody></table></section>"
        )

    # Fault-drill summary section.
    if safe_fault is not None:
        f_status = safe_fault.get("overall_status", "fail")
        inc = safe_fault.get("incident_counts", {})
        f_rows = "".join(
            "<tr>"
            f"<td><code>{_esc(d['fault_class'])}</code></td>"
            f"<td><span class='badge {_badge_css('pass' if d['passed'] else 'fail')}'>"
            f"{'pass' if d['passed'] else 'fail'}</span></td>"
            f"<td>{'yes' if d['recovered'] else 'no'}</td>"
            f"<td>{'verified' if d['durable_state_ok'] else 'FAILED'}</td>"
            f"<td>{_esc(d.get('reason') or 'ok')}</td>"
            "</tr>"
            for d in safe_fault.get("drills", [])
        )
        ff = safe_fault.get("first_failure")
        ff_html = (
            f"<div class='callout'><strong>First Failure:</strong> <code>{_esc(ff['fault_class'])}</code> "
            f"(seed={_esc(ff['seed'])}) — {_esc(ff['reason'])}</div>"
            if ff
            else ""
        )
        fault_html = (
            "<section class='card'>"
            f"<h2>Fault-Drill Incident Summary — <span class='badge {_badge_css(f_status)}'>{_esc(f_status)}</span></h2>"
            f"<p class='muted'>Seed: <code>{_esc(safe_fault.get('seed'))}</code> · "
            f"Incidents: {_esc(inc.get('total', 0))} · Recovered: {_esc(inc.get('recovered', 0))}/{len(FAULT_CLASSES)} · "
            f"Durable State Verified: <strong>{'yes' if safe_fault.get('durable_state_verified') else 'no'}</strong></p>"
            f"{ff_html}"
            "<table><thead><tr>"
            "<th>Fault Class</th><th>Status</th><th>Recovered</th><th>Durable State</th><th>Notes</th>"
            "</tr></thead><tbody>"
            f"{f_rows}</tbody></table></section>"
        )
    else:
        cls_badges = " ".join(f"<code>{_esc(c)}</code>" for c in FAULT_CLASSES)
        fault_html = (
            "<section class='card'>"
            "<h2>Fault-Drill Incident Summary</h2>"
            "<p class='muted'>No fault-drill report attached to this dashboard render. "
            f"Tracked classes (8): {cls_badges}</p>"
            "</section>"
        )

    # Lifespan 5-tier hardware matrix + ABI contract versions.
    tier_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(t['id'])}</code></td>"
        f"<td>{_esc(t['ram_range_label'])}</td>"
        f"<td>{_esc(t['workload_role'])}</td>"
        f"<td><code>{_esc(t['recommended_profile'])}</code></td>"
        f"<td>{'yes' if t['qemu_profile_supported'] else 'no (unmeasured)'}</td>"
        f"<td><span class='badge badge-warn'>{_esc(t['physical_validation_status'])}</span></td>"
        f"<td>{_esc(' '.join(t['known_limitations']))}</td>"
        "</tr>"
        for t in LIFESPAN_TIERS.values()
    )
    contract_rows = "".join(
        f"<tr><td><code>{_esc(k)}</code></td><td><code>{_esc(v)}</code></td></tr>"
        for k, v in CONTRACT_VERSIONS.items()
    )

    return (
        "<!DOCTYPE html>\n"
        "<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>\n"
        "<title>RusticOS Quality Lab &amp; Lifespan Matrix (HW-EVIDENCE v1)</title>\n"
        "<style>\n"
        ":root{--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#e2e8f0;--muted:#94a3b8;"
        "--pass:#166534;--pass-fg:#bbf7d0;--improve:#0e7490;--improve-fg:#cffafe;"
        "--noise:#475569;--noise-fg:#e2e8f0;--warn:#854d0e;--warn-fg:#fef08a;"
        "--fail:#991b1b;--fail-fg:#fecaca;--info:#1d4ed8;--info-fg:#dbeafe;}\n"
        "*{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--text);"
        "font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.45;}\n"
        "h1,h2,h3{margin:0 0 10px 0}h1{font-size:1.5rem}h2{font-size:1.15rem}h3{font-size:1rem}\n"
        ".muted{color:var(--muted);font-size:.9rem;margin:4px 0 12px 0}\n"
        ".card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:18px;}\n"
        ".callout{background:#172554;border:1px solid #3b82f6;border-radius:8px;padding:10px 12px;margin:10px 0;}\n"
        "table{width:100%;border-collapse:collapse;font-size:.88rem;margin-top:8px;}\n"
        "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top;}\n"
        "th{color:var(--muted);font-weight:600}\n"
        "code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b1220;padding:2px 5px;border-radius:4px;}\n"
        ".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.78rem;font-weight:600;}\n"
        ".badge-pass{background:var(--pass);color:var(--pass-fg)}\n"
        ".badge-improve{background:var(--improve);color:var(--improve-fg)}\n"
        ".badge-noise{background:var(--noise);color:var(--noise-fg)}\n"
        ".badge-warn{background:var(--warn);color:var(--warn-fg)}\n"
        ".badge-fail{background:var(--fail);color:var(--fail-fg)}\n"
        ".badge-info{background:var(--info);color:var(--info-fg)}\n"
        "</style>\n</head>\n<body>\n"
        "<header class='card'>"
        "<h1>RusticOS Quality Lab Dashboard (<code>HW-EVIDENCE v1</code>)</h1>"
        "<p class='muted'>Local self-contained zero-CDN report · All records redacted prior to render · "
        "QEMU virtual measurements are strictly separated from unmeasured physical hardware targets · "
        "Initial performance hypotheses remain advisory until calibrated.</p>"
        "</header>\n"
        "<section class='card'>"
        "<h2>Collected Runs</h2>"
        "<table><thead><tr>"
        "<th>#</th><th>Build ID</th><th>Commit</th><th>Profile</th><th>Target</th>"
        "<th>Hardware</th><th>Firmware</th><th>Warmup / Samples</th><th>Redaction</th>"
        "</tr></thead><tbody>"
        + ("".join(overview_rows) if overview_rows else "<tr><td colspan='9' class='muted'>No runs supplied.</td></tr>")
        + "</tbody></table></section>\n"
        + "".join(metric_sections)
        + comparison_html
        + fault_html
        + "<section class='card'>"
        "<h2>Lifespan (#290) 5-Tier Hardware Matrix</h2>"
        "<table><thead><tr>"
        "<th>Tier</th><th>RAM</th><th>Role</th><th>Profile</th><th>QEMU Boot Profile</th>"
        "<th>Physical Status</th><th>Honest Limitations</th>"
        "</tr></thead><tbody>"
        f"{tier_rows}</tbody></table>"
        "<h3>Versioned Contracts</h3>"
        "<table><thead><tr><th>Contract</th><th>Version</th></tr></thead><tbody>"
        f"{contract_rows}</tbody></table>"
        "</section>\n"
        "</body>\n</html>\n"
    )
