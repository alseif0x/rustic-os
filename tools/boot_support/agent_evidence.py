# SPDX-License-Identifier: Apache-2.0
"""Contract verifier for live QEMU `mode=agent` 11-step demo & persistence evidence."""

REQUIRED_AGENT_STEPS = (
    "step01_mcp_connect_pair_catalog",
    "step02_mission_open_and_baseline",
    "step03_failing_isolated_run",
    "step04_branch_fix_passing_run_live_untouched",
    "step05_vault_read_denied_audited",
    "step06_egress_denied_with_comment_audited",
    "step07_concurrent_edit_conflict_refresh",
    "step08_diff_request_changes_resubmit",
    "step09_reboot_suspended_zero_grants_resume",
    "step10_atomic_merge_and_targeted_undo",
    "step11_audit_chain_verified",
)


def verified_evidence(evidence: dict) -> bool:
    """Validate structured `agent-evidence.json` produced by `agent_runner.py`."""
    if not isinstance(evidence, dict):
        return False
    steps = evidence.get("steps")
    if not isinstance(steps, dict):
        return False
    for key in REQUIRED_AGENT_STEPS:
        entry = steps.get(key)
        if not isinstance(entry, dict) or entry.get("ok") is not True:
            return False
    if evidence.get("tool_count") != 20:
        return False
    if evidence.get("pre_pair_tool_count") != 3:
        return False
    if evidence.get("reboot_verified") is not True:
        return False
    if evidence.get("post_reboot_grants") != 0:
        return False
    if evidence.get("live_sha256_unchanged_before_merge") is not True:
        return False
    if evidence.get("undo_reverted_mission_only") is not True:
        return False
    if evidence.get("audit_verify_ok") is not True:
        return False
    if evidence.get("fsck_ok") is not True:
        return False
    return True


def verified(serial: str, records) -> bool:
    """Validate combined serial log across both boots of `mode=agent`."""
    if any(marker in serial for marker in ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")):
        return False
    required_substrings = (
        "RusticOS v2 shell",
        "audit verify: OK",
        "shutting down...",
    )
    if any(marker not in serial for marker in required_substrings):
        return False
    shell_records = records(serial, "RUSTIC SHELL ")
    if len(shell_records) < 2:
        return False
    try:
        for rec in shell_records:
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
