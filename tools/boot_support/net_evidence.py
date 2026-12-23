# SPDX-License-Identifier: Apache-2.0
"""Strict verification of M4.2 `mode=net` TLS 1.3, DNS, egress, guest-agent, and pkg evidence."""
import re

FATAL_MARKERS = ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")
REQUIRED_SERVICES = (
    "supervisor",
    "shell",
    "virtio-blk-drv",
    "vfs-srv",
    "rbus-broker",
    "virtio-rng-drv",
    "virtio-net-drv",
    "net-srv",
)
REQUIRED_TLS_REJECTIONS = (
    "cert_expired",
    "hostname_mismatch",
    "untrusted_ca",
    "redirect_blocked",
)
_DHCP_INFO_RE = re.compile(r"net ip=10\.0\.2\.15 .*dhcp=1")
_TRUST_LOADED_RE = re.compile(r"trust loaded epoch=[1-9][0-9]{8,} ca_bytes=[1-9][0-9]*")
_NTP_SYNCED_RE = re.compile(r"ntp unix=[1-9][0-9]{8,}\.[0-9]{9} stratum=1")
_RTC_TRUST_RE = re.compile(r"trust loaded epoch=[1-9][0-9]{8,} ca_bytes=[1-9][0-9]* rtc=1")
_PKG_INSTALLED_RE = re.compile(r"installed demo 2\.0 snapshot=([^\s]+) files=1")
_AGENT_OK_RE = re.compile(r"GUEST_AGENT ok action=vfs\.write path=/work/agent/task\.txt")
_AGENT_EXIT_RE = re.compile(r"agent pid=[1-9][0-9]* exited \(code=0\)")


def verify_net_evidence(checks):
    """Validate structured host DNS/HTTPS server and mission assertions."""
    if not isinstance(checks, dict):
        return False
    required_true = (
        "dhcp_acquired",
        "trust_loaded",
        "default_deny_egress",
        "dns_resolved",
        "dns_nxdomain",
        "ntp_synced",
        "https_get_ok",
        "redirect_blocked",
        "cert_expired",
        "hostname_mismatch",
        "untrusted_ca",
        "multi_ca_rtc_loaded",
        "https_ecdsa_p256_ok",
        "https_rsa2048_ok",
        "guest_agent_ok",
        "agent_file_updated",
        "pkg_tampered_rejected",
        "pkg_installed",
        "pkg_listed",
        "pkg_rolled_back",
        "pkg_file_removed",
        "m18_repo_tamper_rejected",
        "m18_repo_listed",
        "m18_pkg_fetched",
        "m18_ab_rollback_ok",
        "m18_ab_confirmed_ok",
        "m21_wasm_pkg_installed",
        "m21_wasm_wasi_ok",
        "m21_wasm_file_written",
        "m21_wasm_fuel_trapped",
        "egress_cleared",
    )
    if any(checks.get(key) is not True for key in required_true):
        return False
    snap = checks.get("pkg_snapshot")
    return isinstance(snap, str) and len(snap) > 0


def verified(serial, records):
    """Require complete M4.2 `mode=net` serial transcript and zero-leak frame reclaim."""
    if any(marker in serial for marker in FATAL_MARKERS):
        return False
    if "RusticOS v2 shell" not in serial:
        return False
    if any(service not in serial for service in REQUIRED_SERVICES):
        return False

    dhcp_match = _DHCP_INFO_RE.search(serial)
    if dhcp_match is None:
        return False

    trust_match = _TRUST_LOADED_RE.search(serial, dhcp_match.end())
    if trust_match is None:
        return False
    trust_idx = trust_match.end()

    deny_idx = serial.find("egress_denied", trust_idx)
    if deny_idx == -1:
        return False

    dns_ok_idx = serial.find("fixture.rustic.test -> 10.0.2.2", deny_idx)
    if dns_ok_idx == -1:
        return False
    nx_idx = serial.find("dns_nxdomain", dns_ok_idx)
    if nx_idx == -1:
        return False

    ntp_match = _NTP_SYNCED_RE.search(serial, nx_idx)
    if ntp_match is None:
        return False

    https_idx = serial.find("hello from rustic tls13 fixture", ntp_match.end())
    if https_idx == -1 or "status=200" not in serial[ntp_match.end() : https_idx]:
        return False

    # All four TLS/redirect enforcement rejections + multi-CA RTC + ECDSA P-256 + RSA-2048
    # must appear after the valid Ed25519 HTTPS GET and before the guest agent.
    agent_match = _AGENT_OK_RE.search(serial, https_idx)
    if agent_match is None:
        return False
    tls_section = serial[https_idx : agent_match.start()]
    if any(err not in tls_section for err in REQUIRED_TLS_REJECTIONS):
        return False
    if _RTC_TRUST_RE.search(tls_section) is None:
        return False
    if "ecdsa-p256 tls13 ok" not in tls_section or "rsa-2048 tls13 ok" not in tls_section:
        return False

    agent_exit = _AGENT_EXIT_RE.search(serial, agent_match.end())
    if agent_exit is None:
        return False

    agent_cat_idx = serial.find("planned by guest agent over tls13", agent_exit.end())
    if agent_cat_idx == -1:
        return False

    tamper_idx = serial.find("invalid_signature", agent_cat_idx)
    if tamper_idx == -1:
        return False

    install_match = _PKG_INSTALLED_RE.search(serial, tamper_idx)
    if install_match is None:
        return False
    snap_name = install_match.group(1)

    rollback_marker = f"rolled back package snapshot '{snap_name}'"
    rollback_idx = serial.find(rollback_marker, install_match.end())
    if rollback_idx == -1:
        return False
    pre_rollback = serial[install_match.end() : rollback_idx]
    if "v2.0" not in pre_rollback:
        return False

    shutdown_idx = serial.find("shutting down...", rollback_idx)
    if shutdown_idx == -1:
        return False
    post_rollback = serial[rollback_idx:shutdown_idx]
    if "v2.0" in post_rollback or "egress cleared" not in post_rollback:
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
