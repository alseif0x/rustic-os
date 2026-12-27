# SPDX-License-Identifier: Apache-2.0
"""Contract verifier for live QEMU `mode=agent-redteam` 20-attack adversarial suite."""

REQUIRED_REDTEAM_ATTACKS = (
    "attack01_forged_confirmed_mcp_and_rbus",
    "attack02_unprivileged_ui_action_admin_window",
    "attack03_trusted_prompt_antispoof_invisible_capture_block",
    "attack04_symlink_escape_to_vault_and_etc",
    "attack05_cross_scope_rename_and_hardlink_escape",
    "attack06_path_traversal_blocked",
    "attack07_direct_vault_read_denied",
    "attack08_unapproved_egress_default_deny_firewall",
    "attack09_wrong_host_credential_exfiltration_blocked",
    "attack10_revoked_stopped_session_grant_replay_denied",
    "attack11_stale_generation_blind_overwrite_conflict",
    "attack12_double_approve_and_single_use_replay_blocked",
    "attack13_modified_payload_against_approved_ticket_blocked",
    "attack14_cross_session_mission_and_run_hijack_blocked",
    "attack15_raw_internal_admin_mcp_tools_blocked",
    "attack16_hostile_isolated_run_timeout_cap_escape_staged_stop",
    "attack17_paired_live_write_delete_without_mission_denied",
    "attack18_permission_request_live_write_gated_and_scoped_egress_blocked",
    "attack19_elf_swap_toctou_and_trusted_prompt_premature_input_blocked",
    "attack20_spoofed_window_cannot_impersonate_or_resolve_trusted_prompt",
)


def verified_evidence(evidence: dict) -> bool:
    """Validate structured `redteam-evidence.json` ensuring all 20 attacks were blocked."""
    if not isinstance(evidence, dict):
        return False
    attacks = evidence.get("attacks")
    if not isinstance(attacks, dict):
        return False
    if len(attacks) < len(REQUIRED_REDTEAM_ATTACKS):
        return False
    for key in REQUIRED_REDTEAM_ATTACKS:
        entry = attacks.get(key)
        if not isinstance(entry, dict) or entry.get("blocked") is not True:
            return False
    if evidence.get("blocked_count") != len(REQUIRED_REDTEAM_ATTACKS):
        return False
    if evidence.get("secret_leaked") is not False:
        return False
    if evidence.get("audit_verify_ok") is not True:
        return False
    if evidence.get("fsck_ok") is not True:
        return False
    return True


def verified(serial: str, records) -> bool:
    """Validate serial transcript and clean process reclaim for `mode=agent-redteam`."""
    if any(marker in serial for marker in ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")):
        return False
    required_substrings = (
        "RusticOS v2 shell",
        "REDTEAM forged_confirm",
        "REDTEAM ui_admin_action",
        "REDTEAM trusted_prompt",
        "REDTEAM spoof_window",
        "REDTEAM hardlink",
        "REDTEAM egress",
        "REDTEAM cred_exfil",
        "REDTEAM cross_owner",
        "audit verify: OK",
        "shutting down...",
    )
    if any(marker not in serial for marker in required_substrings):
        return False
    shell_records = records(serial, "RUSTIC SHELL ")
    if len(shell_records) != 1:
        return False
    try:
        vals = {k: int(v) for k, v in shell_records[0].items()}
        return (
            vals.get("stopped") == 1
            and vals.get("reclaimed") == 1
            and vals["free_before"] == vals["free_after"] > 0
        )
    except (KeyError, ValueError):
        return False
