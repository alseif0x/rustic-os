# SPDX-License-Identifier: Apache-2.0
"""Strict verification of M3.2/F5a `mode=rbus` dual Human + External MCP Agent evidence."""
import re

FATAL_MARKERS = ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")
REQUIRED_SERVICES = (
    "supervisor",
    "shell",
    "virtio-blk-drv",
    "vfs-srv",
    "virtio-vsock-drv",
    "rbus-broker",
    "mcp-adapter",
)
REQUIRED_RBUS_SERVICES = ("vfs", "snap", "audit", "approval")
REQUIRED_MCP_TOOLS = (
    "session_info",
    "fs_list",
    "fs_read",
    "fs_search",
    "fs_write",
    "fs_edit",
    "permission_request",
    "permission_wait",
)
FORBIDDEN_MCP_TOOLS = (
    "vfs.read",
    "vfs.write",
    "snap.create",
    "snap.rollback",
    "audit.tail",
    "sys.power",
    "pkg.install",
    "mission_open",
    "run_start",
)
SUPPORTED_DISCOVER_VERSIONS = ("2026-07-28", "2025-11-25", "2024-11-05")
SUPPORTED_INITIALIZE_VERSIONS = ("2025-11-25", "2024-11-05")
REQUIRED_AUDIT_OUTCOMES = (
    "outcome=allowed",
    "outcome=denied",
    "outcome=conflict",
    "outcome=revoked",
    "outcome=confirmation_required",
)
_GRANT_ISSUED_RE = re.compile(r"grant [1-9][0-9]* issued")
_NEW_VERSION_RE = re.compile(r"new_version=([1-9][0-9]*)")


def verify_mcp_evidence(mcp_checks):
    """Validate structured external MCP JSON-RPC 2.0 client assertions."""
    if not isinstance(mcp_checks, dict):
        return False
    supported_versions = mcp_checks.get("supported_versions")
    if not isinstance(supported_versions, list) or any(
        ver not in supported_versions for ver in SUPPORTED_DISCOVER_VERSIONS
    ):
        return False
    tools = mcp_checks.get("tools_listed")
    if not isinstance(tools, list):
        return False
    if any(tool not in tools for tool in REQUIRED_MCP_TOOLS):
        return False
    if any(tool in tools for tool in FORBIDDEN_MCP_TOOLS):
        return False
    if any(not isinstance(tool, str) or "." in tool for tool in tools):
        return False
    read_ver = mcp_checks.get("read_alpha_version")
    write_ver = mcp_checks.get("write_alpha_new_version")
    retry_ver = mcp_checks.get("idempotent_retry_new_version")
    if not (
        isinstance(read_ver, int)
        and not isinstance(read_ver, bool)
        and read_ver >= 1
        and isinstance(write_ver, int)
        and not isinstance(write_ver, bool)
        and write_ver > read_ver
        and retry_ver == write_ver
    ):
        return False
    return (
        mcp_checks.get("discover_ok") is True
        and mcp_checks.get("initialize_ok") is True
        and mcp_checks.get("protocol_version") in SUPPORTED_INITIALIZE_VERSIONS
        and mcp_checks.get("server_name") == "rusticos-mcp"
        and mcp_checks.get("session_info_ok") is True
        and mcp_checks.get("read_alpha_ok") is True
        and mcp_checks.get("write_alpha_ok") is True
        and mcp_checks.get("idempotent_retry_ok") is True
        and mcp_checks.get("beta_denied") is True
        and mcp_checks.get("traversal_denied") is True
        and mcp_checks.get("stale_conflict") is True
        and mcp_checks.get("post_revoke_revoked") is True
        and mcp_checks.get("approval_required") is True
        and mcp_checks.get("approval_listed") is True
        and mcp_checks.get("approval_approved") is True
        and mcp_checks.get("approved_write_ok") is True
        and mcp_checks.get("approval_single_use") is True
        and mcp_checks.get("approval_denied") is True
    )


def verified(serial, records):
    """Require complete `mode=rbus` dual-operator transcript and zero-leak frame reclaim."""
    if any(marker in serial for marker in FATAL_MARKERS):
        return False
    if "RusticOS v2 shell" not in serial:
        return False
    if any(service not in serial for service in REQUIRED_SERVICES):
        return False

    list_idx = serial.find("rbus list")
    grant_match = _GRANT_ISSUED_RE.search(serial, max(list_idx, 0))
    if list_idx == -1 or grant_match is None:
        return False
    list_section_lines = [
        line.strip() for line in serial[list_idx : grant_match.start()].splitlines()
    ]
    if any(svc not in list_section_lines for svc in REQUIRED_RBUS_SERVICES):
        return False

    write_match = _NEW_VERSION_RE.search(serial, grant_match.end())
    if write_match is None or int(write_match.group(1)) < 3:
        return False
    write_idx = write_match.start()

    revoke_idx = serial.find("revoke mcp", write_idx)
    if revoke_idx == -1:
        return False
    mid_cat = serial[write_idx:revoke_idx]
    if "human override" not in mid_cat:
        return False

    approve_idx = serial.find("approval 1 approved", revoke_idx)
    if approve_idx == -1:
        return False
    if "revoked" not in serial[revoke_idx:approve_idx]:
        return False
    if "pending" not in serial[revoke_idx:approve_idx]:
        return False

    deny_idx = serial.find("approval 2 denied", approve_idx)
    if deny_idx == -1:
        return False
    if "approved agent edit" not in serial[approve_idx:deny_idx]:
        return False

    audit_idx = serial.find("audit 32", deny_idx)
    if audit_idx == -1:
        return False

    diff_idx = serial.find("snap diff agent-base", audit_idx)
    if diff_idx == -1:
        return False
    audit_section = serial[audit_idx:diff_idx]
    if any(outcome not in audit_section for outcome in REQUIRED_AUDIT_OUTCOMES):
        return False
    if "/work/alpha/doc.txt" not in audit_section or "/work/beta/secret.txt" not in audit_section:
        return False

    rollback_idx = serial.find("rolled back to snapshot 'agent-base'", diff_idx)
    if rollback_idx == -1:
        return False
    if "/work/alpha/doc.txt" not in serial[diff_idx:rollback_idx]:
        return False

    shutdown_idx = serial.find("shutting down...", rollback_idx)
    if shutdown_idx == -1:
        return False
    post_rollback_lines = [
        line.strip() for line in serial[rollback_idx:shutdown_idx].splitlines()
    ]
    if "initial alpha content" not in post_rollback_lines:
        return False
    if any("human override" in line for line in post_rollback_lines):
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
