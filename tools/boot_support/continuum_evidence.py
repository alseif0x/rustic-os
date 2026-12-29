# SPDX-License-Identifier: Apache-2.0
"""Contract verifier for live UEFI QEMU `mode=continuum` selective-recovery evidence (#359/#349)."""

from __future__ import annotations

import math

REBOOT_BOUNDARY = "=== RUSTIC CONTINUUM REBOOT BOUNDARY ==="
CAPTURE_OFF_BOUNDARY = "=== RUSTIC CONTINUUM CAPTURE-OFF BOUNDARY ==="

FATAL_MARKERS = ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")

REQUIRED_CONTINUUM_STEPS = (
    "step01_boot1_baseline_snapshot_and_smoke",
    "step02_mission1_bad_dep_and_independent_readme",
    "step03_mission2_stale_bundle_breaks_smoke",
    "step04_human_post_mission_edits_and_pre_reboot_grant",
    "step05_boot2_reboot_zero_grants_broken_persisted",
    "step06_isolated_recovery_preview_live_untouched",
    "step07_exact_approval_promote_matches_oracle",
    "step08_concurrent_edit_conflict_rejected",
    "step09_audit_verify_fsck_and_host_oracle",
    "step10_boot3_paired_capture_off_measurements",
    "step11_eight_case_denial_and_fault_matrix",
    "step12_four_way_strategy_comparison",
)

REQUIRED_FAULT_CASES = (
    "missing_dependencies",
    "revoked_grants",
    "unknown_effects",
    "concurrent_edits",
    "stale_receipts",
    "quota_exhaustion",
    "repeated_apply",
    "interrupted_commit",
)

REQUIRED_INDEPENDENT_PATHS = (
    "README.md",
    "docs/notes.md",
    "docs/changelog.md",
)

CAPTURE_ON_METRIC_KEYS = (
    "idle_cpu_pct",
    "rss_kib",
    "journal_growth_bytes",
    "write_overhead_pct",
    "workspace_latency_p50_ms",
    "workspace_latency_p95_ms",
    "planning_ms",
    "replay_ms",
    "cleanup_ms",
)

CAPTURE_OFF_METRIC_KEYS = (
    "idle_cpu_pct",
    "rss_kib",
    "journal_growth_bytes",
    "write_overhead_pct",
    "workspace_latency_p50_ms",
    "workspace_latency_p95_ms",
)

REQUIRED_THRESHOLD_KEYS = (
    "max_idle_cpu_pct",
    "max_rss_overhead_kib",
    "max_journal_growth_bytes_per_op",
    "max_write_overhead_pct",
    "max_workspace_latency_p50_ms",
    "max_workspace_latency_p95_ms",
    "max_planning_ms",
    "max_replay_ms",
    "max_cleanup_ms",
)


def _is_non_negative_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def _is_positive_number(value: object) -> bool:
    return _is_non_negative_number(value) and value > 0


def _is_exact_int(value: object, expected: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _verified_metrics(metrics: object) -> bool:
    if not isinstance(metrics, dict):
        return False
    capture_on = metrics.get("capture_on")
    capture_off = metrics.get("capture_off")
    thresholds = metrics.get("proposed_thresholds")
    if (
        not isinstance(capture_on, dict)
        or not isinstance(capture_off, dict)
        or not isinstance(thresholds, dict)
    ):
        return False

    for key in CAPTURE_ON_METRIC_KEYS:
        if not _is_non_negative_number(capture_on.get(key)):
            return False
    if not _is_positive_number(capture_on.get("rss_kib")):
        return False

    for key in CAPTURE_OFF_METRIC_KEYS:
        if not _is_non_negative_number(capture_off.get(key)):
            return False
    if not _is_positive_number(capture_off.get("rss_kib")):
        return False

    for key in REQUIRED_THRESHOLD_KEYS:
        if not _is_positive_number(thresholds.get(key)):
            return False

    return True


def verified_evidence(evidence: dict) -> bool:
    """Strictly validate structured `continuum-evidence.json` produced by `continuum_runner.py`."""
    if not isinstance(evidence, dict):
        return False

    steps = evidence.get("steps")
    if not isinstance(steps, dict):
        return False
    for key in REQUIRED_CONTINUUM_STEPS:
        entry = steps.get(key)
        if not isinstance(entry, dict) or entry.get("ok") is not True:
            return False

    if evidence.get("booted_qemu_verified") is not True:
        return False
    if evidence.get("host_fixture_only") is not False:
        return False
    if evidence.get("physical_hardware") != "untested":
        return False

    if evidence.get("reboot_verified") is not True:
        return False
    if not _is_exact_int(evidence.get("post_reboot_grants"), 0):
        return False

    if evidence.get("live_smoke_failed_before_recovery") is not True:
        return False
    if evidence.get("candidate_smoke_passed_in_isolation") is not True:
        return False
    if evidence.get("live_untouched_during_preview") is not True:
        return False
    if evidence.get("final_tree_matches_oracle") is not True:
        return False

    expected_preserved = {path: True for path in REQUIRED_INDEPENDENT_PATHS}
    if evidence.get("independent_edits_preserved") != expected_preserved:
        return False

    if evidence.get("whole_mission_undo_lost_readme") is not True:
        return False
    if evidence.get("file_only_replace_left_stale_bundle") is not True:
        return False
    if evidence.get("concurrent_edit_conflict_rejected") is not True:
        return False

    if not _is_exact_int(evidence.get("external_effect_dispatches"), 0):
        return False
    if not _is_exact_int(evidence.get("fault_cases_passed"), len(REQUIRED_FAULT_CASES)):
        return False

    fault_matrix = evidence.get("fault_matrix")
    if not isinstance(fault_matrix, dict):
        return False
    cases = fault_matrix.get("cases")
    if not isinstance(cases, dict):
        return False
    for case_name in REQUIRED_FAULT_CASES:
        case = cases.get(case_name)
        if not isinstance(case, dict) or case.get("passed") is not True:
            return False
        if not _is_exact_int(case.get("external_effect_dispatches"), 0):
            return False

    if evidence.get("audit_verify_ok") is not True:
        return False
    if evidence.get("fsck_ok") is not True:
        return False

    if not _verified_metrics(evidence.get("metrics")):
        return False

    return True


def verified(serial: str, records) -> bool:
    """Validate combined serial log across Capture-ON Boot 1, Reboot Boot 2, and Capture-OFF Boot 3."""
    if not isinstance(serial, str) or not serial:
        return False
    if any(marker in serial for marker in FATAL_MARKERS):
        return False

    reboot_idx = serial.find(REBOOT_BOUNDARY)
    cap_off_idx = serial.find(CAPTURE_OFF_BOUNDARY)
    if reboot_idx == -1 or cap_off_idx == -1 or cap_off_idx <= reboot_idx:
        return False

    boot1 = serial[:reboot_idx]
    boot2 = serial[reboot_idx + len(REBOOT_BOUNDARY) : cap_off_idx]
    boot3 = serial[cap_off_idx + len(CAPTURE_OFF_BOUNDARY) :]

    for segment in (boot1, boot2, boot3):
        if "RusticOS v2 shell" not in segment or "shutting down..." not in segment:
            return False

    if "snapshot 'continuum-base' created" not in boot1:
        return False
    if "audit verify: OK" not in boot1:
        return False
    if "audit verify: OK" not in boot2:
        return False
    if "mission merged" not in boot2:
        return False
    if serial.count("audit verify: OK") < 2:
        return False

    all_shell_records = records(serial, "RUSTIC SHELL ")
    boot1_records = records(boot1, "RUSTIC SHELL ")
    boot2_records = records(boot2, "RUSTIC SHELL ")
    boot3_records = records(boot3, "RUSTIC SHELL ")
    if (
        len(all_shell_records) < 3
        or len(boot1_records) < 1
        or len(boot2_records) < 1
        or len(boot3_records) < 1
    ):
        return False

    try:
        for rec in all_shell_records:
            vals = {k: int(v) for k, v in rec.items()}
            if not (
                vals.get("stopped") == 1
                and vals.get("reclaimed") == 1
                and vals["free_before"] == vals["free_after"] > 0
            ):
                return False
    except (KeyError, ValueError):
        return False

    return True
