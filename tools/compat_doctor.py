#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-side Read-Only RusticOS Compatibility Doctor Fixture Importer & CLI (`#274`).

Pure Python 3.11+ standard-library tool (`compat-doctor-v1`) that:
  - Imports Windows (`dxdiag` / WMI-style) and Linux (`lspci` / `dmidecode`-style) JSON
    hardware + optional application inventory fixtures strictly read-only.
  - Performs ZERO network calls, ZERO automatic uploads, and ZERO disk writes unless the
    caller explicitly supplies `--export <path>`.
  - Strictly strips serial numbers, account names, hostnames, MAC addresses, credentials,
    private document paths, and planted secret markers (`pii_stripped == True`,
    `planted_markers_leaked == 0`).
  - Matches normalized hardware & apps against an offline curated evidence manifest using
    exact `(vendor_id, device_id, revision, subsystem, firmware_version, os_build)` tuples,
    marking firmware/app/OS build changes `stale` and enforcing
    `vm_cannot_certify_physical == True` (neither near models nor VM results certify
    physical hardware).
  - Generates an accessible plain-text report and a prioritized live-boot checklist.
  - Compares redacted reports against live-boot observations, computing exact
    `false_positives`, `false_negatives`, and `unknown_coverage`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence

SCHEMA_VERSION = "compat-doctor-v1"
RUST_SCHEMA_VERSION = "continuum-compat-doctor-v1"
DEFAULT_OS_BUILD = "rusticos-2026.4.0-b134"

ALL_SUBSYSTEMS: tuple[str, ...] = (
    "cpu",
    "memory",
    "firmware",
    "storage_controller",
    "graphics",
    "network",
    "bluetooth",
    "audio",
    "input",
)

BOOT_CRITICAL_SUBSYSTEMS: frozenset[str] = frozenset(
    {"cpu", "memory", "firmware", "storage_controller", "graphics", "input"}
)

APP_EXECUTION_PATHS: tuple[str, ...] = (
    "native",
    "web",
    "linux_guest",
    "windows_compatible",
    "alternative",
)

STATUS_BADGES: dict[str, str] = {
    "verified": "[VERIFIED]",
    "partial": "[PARTIAL]",
    "experimental": "[EXPERIMENTAL]",
    "known_incompatible": "[INCOMPATIBLE]",
    "unknown": "[UNKNOWN]",
    "stale": "[STALE]",
}

CONSERVATIVE_RANK: dict[str, int] = {
    "known_incompatible": 5,
    "partial": 4,
    "experimental": 3,
    "stale": 2,
    "unknown": 1,
    "verified": 0,
}

USABILITY_SCORE: dict[str, int] = {
    "verified": 5,
    "partial": 4,
    "experimental": 3,
    "stale": 2,
    "unknown": 1,
    "known_incompatible": 0,
}

PRIORITY_ORDER: dict[str, int] = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
}

_PNP_PCI_RE = re.compile(
    r"VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})"
    r"(?:&SUBSYS_([0-9A-Fa-f]{4})([0-9A-Fa-f]{4}))?"
    r"(?:&REV_([0-9A-Fa-f]{2}))?"
)
_PNP_USB_RE = re.compile(
    r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})(?:&REV_([0-9A-Fa-f]{2,4}))?"
)
_PRIVATE_PATH_RE = re.compile(
    r"(?i)(?:[a-z]:\\users\\[^\s\"',;]+|/home/[^\s\"',;]+|/users/[^\s\"',;]+"
    r"|/vault(?:/[^\s\"',;]*)?|/etc/shadow[^\s\"',;]*|/etc/keyring[^\s\"',;]*)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DOMAIN_USER_RE = re.compile(r"\b(?!PCI\\|USB\\|ACPI\\|HID\\)[A-Za-z0-9_-]{2,}\\([A-Za-z0-9._-]+)\b")
_SERIAL_KV_RE = re.compile(r"(?i)\b(?:serial|serial_number|s/n|sn|uuid|mac|mac_address)\s*[:=]\s*[^\s,;\"']+")
_CRED_KV_RE = re.compile(
    r"(?i)\b(?:password|passphrase|token|api_key|apikey|secret)\s*[:=]\s*[^\s,;\"']+"
    r"|\bghp_[A-Za-z0-9_]+\b|\bsk-[A-Za-z0-9_-]+\b|\bSYNTHETIC_SECRET_[A-Za-z0-9_-]+\b"
)
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")


def _normalize_id(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text.startswith("0x") and len(text) > 2 and all(c in "0123456789abcdef" for c in text[2:]):
        return text[2:]
    return text


def _normalize_version(raw: Any) -> str:
    return "".join(ch for ch in str(raw or "").strip() if ord(ch) >= 32)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(obj: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(obj)).hexdigest()


def _parse_pnp_device_id(pnp: str | None) -> dict[str, str | None]:
    if not pnp:
        return {}
    m_pci = _PNP_PCI_RE.search(pnp)
    if m_pci:
        # Windows SUBSYS encodes <subsys_dev 4 hex><subsys_ven 4 hex>.
        sub_dev = m_pci.group(3).lower() if m_pci.group(3) else None
        sub_ven = m_pci.group(4).lower() if m_pci.group(4) else None
        rev = m_pci.group(5).lower() if m_pci.group(5) else None
        return {
            "vendor_id": m_pci.group(1).lower(),
            "device_id": m_pci.group(2).lower(),
            "subsystem_vendor_id": sub_ven,
            "subsystem_device_id": sub_dev,
            "revision": rev,
        }
    m_usb = _PNP_USB_RE.search(pnp)
    if m_usb:
        return {
            "vendor_id": m_usb.group(1).lower(),
            "device_id": m_usb.group(2).lower(),
            "revision": m_usb.group(3).lower() if m_usb.group(3) else "00",
        }
    return {}


def _sanitize_text(raw: Any, dynamic_markers: Sequence[str]) -> tuple[str, int]:
    text = str(raw or "")
    redactions = 0

    for marker in dynamic_markers:
        if marker:
            pattern = re.compile(re.escape(marker), re.IGNORECASE)
            text, hits = pattern.subn("[REDACTED_MARKER]", text)
            redactions += hits

    for rx, repl in (
        (_PRIVATE_PATH_RE, "[REDACTED_PATH]"),
        (_SERIAL_KV_RE, "[REDACTED_SERIAL]"),
        (_CRED_KV_RE, "[REDACTED_CREDENTIAL]"),
        (_EMAIL_RE, "[REDACTED_ACCOUNT]"),
        (_DOMAIN_USER_RE, "[REDACTED_ACCOUNT]"),
        (_MAC_RE, "[REDACTED_MAC]"),
    ):
        text, hits = rx.subn(repl, text)
        redactions += hits

    cleaned = " ".join("".join(ch for ch in text if ord(ch) >= 32).split())
    return cleaned, redactions


def _contains_unredacted_pii(text: str, markers: Sequence[str]) -> list[str]:
    leaks: list[str] = []
    lower = text.lower()
    for m in markers:
        if m and m.lower() in lower:
            leaks.append(f"marker:{m}")
    for name, rx in (
        ("private_path", _PRIVATE_PATH_RE),
        ("serial", _SERIAL_KV_RE),
        ("credential", _CRED_KV_RE),
        ("email", _EMAIL_RE),
        ("mac", _MAC_RE),
    ):
        if rx.search(text):
            leaks.append(name)
    return leaks


def _normalize_environment(raw_env: Any) -> str:
    val = str(raw_env or "physical_hardware").strip().lower()
    if val in ("physical", "physical_hardware", "bare_metal", "bare-metal"):
        return "physical_hardware"
    if val in ("vm", "virtual_machine", "virtual-machine", "qemu", "kvm", "hyper-v", "vmware"):
        return "virtual_machine"
    if val in ("emulated", "emulator"):
        return "emulated"
    raise ValueError(f"unsupported environment kind: {raw_env!r}")


def _make_component(
    *,
    kind: str,
    label: str,
    vendor_id: str,
    device_id: str,
    revision: str,
    firmware_version: str,
    os_build: str,
    subsystem_vendor_id: str | None,
    subsystem_device_id: str | None,
    driver_hint: str | None,
    features: Sequence[str],
    bus_path: str | None,
    dynamic_markers: Sequence[str],
    audit: dict[str, int],
    seen_keys: set[str],
) -> dict[str, Any]:
    if kind not in ALL_SUBSYSTEMS:
        raise ValueError(f"unsupported hardware subsystem kind: {kind!r}")
    vid = _normalize_id(vendor_id)
    did = _normalize_id(device_id)
    rev = _normalize_id(revision or "00")
    fw = _normalize_version(firmware_version or "unknown")
    osb = _normalize_version(os_build)
    if not vid or not did:
        raise ValueError(f"hardware component `{kind}` missing vendor_id or device_id")

    svid = _normalize_id(subsystem_vendor_id) if subsystem_vendor_id else None
    sdid = _normalize_id(subsystem_device_id) if subsystem_device_id else None
    clean_label, r_l = _sanitize_text(label, dynamic_markers)
    audit["redacted_inline_tokens"] += r_l

    clean_drv = None
    if driver_hint:
        d_s, r_d = _sanitize_text(driver_hint, dynamic_markers)
        audit["redacted_inline_tokens"] += r_d
        clean_drv = d_s or None

    clean_bus = None
    if bus_path:
        b_s, r_b = _sanitize_text(bus_path, dynamic_markers)
        audit["redacted_inline_tokens"] += r_b
        clean_bus = b_s or None

    clean_feats: list[str] = []
    for feat in features:
        f_s, r_f = _sanitize_text(feat, dynamic_markers)
        audit["redacted_inline_tokens"] += r_f
        if f_s and f_s not in clean_feats:
            clean_feats.append(f_s)
    clean_feats.sort()

    base_key = f"{kind}:{vid}:{did}@{rev}"
    comp_key = base_key
    suffix = 1
    while comp_key in seen_keys:
        comp_key = f"{base_key}#{suffix}"
        suffix += 1
    seen_keys.add(comp_key)

    return {
        "component_key": comp_key,
        "kind": kind,
        "label": clean_label or f"{vid}:{did}",
        "identity": {
            "vendor_id": vid,
            "device_id": did,
            "revision": rev,
            "subsystem_vendor_id": svid or None,
            "subsystem_device_id": sdid or None,
            "firmware_version": fw,
            "os_build": osb,
        },
        "driver_hint": clean_drv,
        "features": clean_feats,
        "bus_path": clean_bus,
    }


def _collect_sensitive_field(
    val: Any,
    dynamic_markers: list[str],
    audit: dict[str, int],
    counter_key: str,
) -> None:
    if isinstance(val, str) and val.strip():
        audit[counter_key] += 1
        dynamic_markers.append(val.strip())
    elif isinstance(val, list):
        for item in val:
            if isinstance(item, str) and item.strip():
                audit[counter_key] += 1
                dynamic_markers.append(item.strip())


def import_windows_dxdiag_wmi_fixture(
    raw: dict[str, Any],
    *,
    target_os_build: str | None = None,
    planted_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """Imports a Windows `dxdiag`/WMI-style JSON inventory fixture read-only, stripping PII."""
    sys_info = raw.get("SystemInformation") or {}
    os_build = _normalize_version(
        target_os_build or sys_info.get("TargetRusticOsBuild") or raw.get("target_rusticos_build") or DEFAULT_OS_BUILD
    )
    env = _normalize_environment(sys_info.get("Environment") or raw.get("environment") or "physical_hardware")

    audit = {
        "stripped_serial_count": 0,
        "stripped_account_count": 0,
        "stripped_hostname_count": 0,
        "stripped_private_path_count": 0,
        "redacted_inline_tokens": 0,
        "planted_markers_leaked": 0,
    }
    dynamic_markers: list[str] = [m for m in planted_markers if m]

    _collect_sensitive_field(sys_info.get("UserName"), dynamic_markers, audit, "stripped_account_count")
    _collect_sensitive_field(sys_info.get("MachineName"), dynamic_markers, audit, "stripped_hostname_count")
    _collect_sensitive_field(sys_info.get("SerialNumber"), dynamic_markers, audit, "stripped_serial_count")
    _collect_sensitive_field(sys_info.get("SystemUUID"), dynamic_markers, audit, "stripped_serial_count")
    _collect_sensitive_field(sys_info.get("BIOSSerialNumber"), dynamic_markers, audit, "stripped_serial_count")
    _collect_sensitive_field(sys_info.get("BaseBoardSerialNumber"), dynamic_markers, audit, "stripped_serial_count")
    _collect_sensitive_field(sys_info.get("UserProfile"), dynamic_markers, audit, "stripped_private_path_count")
    _collect_sensitive_field(raw.get("PrivateDocumentPaths"), dynamic_markers, audit, "stripped_private_path_count")

    # Pre-scan all component/app PII fields so cross-field mentions are also redacted.
    section_map: tuple[tuple[str, str], ...] = (
        ("Win32_Processor", "cpu"),
        ("Win32_PhysicalMemory", "memory"),
        ("Win32_BIOS", "firmware"),
        ("StorageControllers", "storage_controller"),
        ("DisplayDevices", "graphics"),
        ("NetworkAdapters", "network"),
        ("BluetoothDevices", "bluetooth"),
        ("SoundDevices", "audio"),
        ("InputDevices", "input"),
    )
    for sec_key, _ in section_map:
        for entry in raw.get(sec_key) or []:
            for sn_field in ("SerialNumber", "ProcessorId", "MACAddress", "Address", "UUID"):
                _collect_sensitive_field(entry.get(sn_field), dynamic_markers, audit, "stripped_serial_count")
    for app in raw.get("InstalledApps") or []:
        _collect_sensitive_field(app.get("InstallLocation"), dynamic_markers, audit, "stripped_private_path_count")
        _collect_sensitive_field(app.get("UserProfilePath"), dynamic_markers, audit, "stripped_private_path_count")

    components: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for sec_key, kind in section_map:
        for entry in raw.get(sec_key) or []:
            pnp = _parse_pnp_device_id(entry.get("PNPDeviceID"))
            vid = entry.get("VendorId") or pnp.get("vendor_id") or ""
            did = entry.get("DeviceId") or pnp.get("device_id") or ""
            rev = entry.get("Revision") or pnp.get("revision") or "00"
            svid = entry.get("SubsystemVendorId") or pnp.get("subsystem_vendor_id")
            sdid = entry.get("SubsystemDeviceId") or pnp.get("subsystem_device_id")
            fw = entry.get("FirmwareVersion") or entry.get("MicrocodeVersion") or entry.get("SMBIOSBIOSVersion") or "unknown"
            label = entry.get("Name") or entry.get("CardName") or entry.get("Label") or f"{vid}:{did}"
            components.append(
                _make_component(
                    kind=kind,
                    label=str(label),
                    vendor_id=str(vid),
                    device_id=str(did),
                    revision=str(rev),
                    firmware_version=str(fw),
                    os_build=os_build,
                    subsystem_vendor_id=svid,
                    subsystem_device_id=sdid,
                    driver_hint=entry.get("DriverName"),
                    features=entry.get("Features") or [],
                    bus_path=entry.get("BusPath"),
                    dynamic_markers=dynamic_markers,
                    audit=audit,
                    seen_keys=seen_keys,
                )
            )

    apps = _normalize_apps(raw.get("InstalledApps") or [], dynamic_markers, audit)
    source_os, r_os = _sanitize_text(sys_info.get("OperatingSystem") or "Windows", dynamic_markers)
    model_family, r_mf = _sanitize_text(
        sys_info.get("SystemModel") or raw.get("machine_model_family") or "Unknown-Windows-PC",
        dynamic_markers,
    )
    audit["redacted_inline_tokens"] += r_os + r_mf

    return _finalize_inventory(
        source_format="windows-dxdiag-wmi",
        source_os=source_os,
        target_os_build=os_build,
        environment=env,
        model_family=model_family,
        components=components,
        apps=apps,
        audit=audit,
        dynamic_markers=dynamic_markers,
    )


def import_linux_lspci_dmidecode_fixture(
    raw: dict[str, Any],
    *,
    target_os_build: str | None = None,
    planted_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """Imports a Linux `lspci`/`dmidecode`/`lscpu`-style JSON inventory fixture read-only."""
    dmi = raw.get("dmidecode") or {}
    os_build = _normalize_version(
        target_os_build or raw.get("target_rusticos_build") or DEFAULT_OS_BUILD
    )
    env = _normalize_environment(raw.get("environment") or dmi.get("environment") or "physical_hardware")

    audit = {
        "stripped_serial_count": 0,
        "stripped_account_count": 0,
        "stripped_hostname_count": 0,
        "stripped_private_path_count": 0,
        "redacted_inline_tokens": 0,
        "planted_markers_leaked": 0,
    }
    dynamic_markers: list[str] = [m for m in planted_markers if m]

    _collect_sensitive_field(raw.get("username") or dmi.get("username"), dynamic_markers, audit, "stripped_account_count")
    _collect_sensitive_field(raw.get("hostname") or dmi.get("hostname"), dynamic_markers, audit, "stripped_hostname_count")
    _collect_sensitive_field(dmi.get("system_serial"), dynamic_markers, audit, "stripped_serial_count")
    _collect_sensitive_field(dmi.get("system_uuid"), dynamic_markers, audit, "stripped_serial_count")
    _collect_sensitive_field(dmi.get("baseboard_serial"), dynamic_markers, audit, "stripped_serial_count")
    _collect_sensitive_field(raw.get("home_dir") or dmi.get("home_dir"), dynamic_markers, audit, "stripped_private_path_count")
    _collect_sensitive_field(raw.get("private_paths"), dynamic_markers, audit, "stripped_private_path_count")

    for bucket in ("lspci", "lsusb", "input_devices", "audio_devices"):
        for item in raw.get(bucket) or []:
            for sn_k in ("serial", "serial_number", "mac_address", "uuid"):
                _collect_sensitive_field(item.get(sn_k), dynamic_markers, audit, "stripped_serial_count")
    for mem in dmi.get("memory_devices") or []:
        _collect_sensitive_field(mem.get("serial_number"), dynamic_markers, audit, "stripped_serial_count")
    lscpu = raw.get("lscpu") or {}
    _collect_sensitive_field(lscpu.get("serial"), dynamic_markers, audit, "stripped_serial_count")
    for app in raw.get("installed_apps") or []:
        _collect_sensitive_field(app.get("install_path"), dynamic_markers, audit, "stripped_private_path_count")
        _collect_sensitive_field(app.get("user_profile_path"), dynamic_markers, audit, "stripped_private_path_count")

    components: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    if lscpu:
        components.append(
            _make_component(
                kind="cpu",
                label=str(lscpu.get("model_name") or "Linux CPU"),
                vendor_id=str(lscpu.get("vendor_id") or ""),
                device_id=str(lscpu.get("device_id") or ""),
                revision=str(lscpu.get("revision") or lscpu.get("stepping") or "00"),
                firmware_version=str(lscpu.get("firmware_version") or lscpu.get("microcode") or "unknown"),
                os_build=os_build,
                subsystem_vendor_id=None,
                subsystem_device_id=None,
                driver_hint=lscpu.get("driver"),
                features=lscpu.get("flags") or lscpu.get("features") or [],
                bus_path="acpi:CPU0",
                dynamic_markers=dynamic_markers,
                audit=audit,
                seen_keys=seen_keys,
            )
        )

    for mem in dmi.get("memory_devices") or []:
        components.append(
            _make_component(
                kind="memory",
                label=str(mem.get("label") or "System Memory"),
                vendor_id=str(mem.get("vendor_id") or ""),
                device_id=str(mem.get("device_id") or ""),
                revision=str(mem.get("revision") or "rev-a"),
                firmware_version=str(mem.get("firmware_version") or "spd-1.0"),
                os_build=os_build,
                subsystem_vendor_id=None,
                subsystem_device_id=None,
                driver_hint=None,
                features=mem.get("features") or [],
                bus_path=mem.get("locator"),
                dynamic_markers=dynamic_markers,
                audit=audit,
                seen_keys=seen_keys,
            )
        )

    if dmi.get("bios_vendor") and dmi.get("bios_version"):
        components.append(
            _make_component(
                kind="firmware",
                label=str(dmi.get("bios_label") or f"{dmi['bios_vendor']} UEFI {dmi['bios_version']}"),
                vendor_id=str(dmi.get("bios_vendor_id") or dmi["bios_vendor"]),
                device_id=str(dmi.get("bios_device_id") or dmi.get("system_product_code") or "uefi"),
                revision=str(dmi.get("bios_revision") or dmi["bios_version"]),
                firmware_version=str(dmi["bios_version"]),
                os_build=os_build,
                subsystem_vendor_id=None,
                subsystem_device_id=None,
                driver_hint="uefi-acpi",
                features=dmi.get("bios_features") or [],
                bus_path="acpi:UEFI",
                dynamic_markers=dynamic_markers,
                audit=audit,
                seen_keys=seen_keys,
            )
        )

    for dev in (raw.get("lspci") or []) + (raw.get("lsusb") or []) + (raw.get("input_devices") or []) + (raw.get("audio_devices") or []):
        components.append(
            _make_component(
                kind=str(dev.get("kind") or dev.get("class") or ""),
                label=str(dev.get("label") or dev.get("device_name") or ""),
                vendor_id=str(dev.get("vendor_id") or ""),
                device_id=str(dev.get("device_id") or ""),
                revision=str(dev.get("revision") or "00"),
                firmware_version=str(dev.get("firmware_version") or "unknown"),
                os_build=os_build,
                subsystem_vendor_id=dev.get("subsystem_vendor_id"),
                subsystem_device_id=dev.get("subsystem_device_id"),
                driver_hint=dev.get("driver"),
                features=dev.get("features") or [],
                bus_path=dev.get("slot") or dev.get("bus_path"),
                dynamic_markers=dynamic_markers,
                audit=audit,
                seen_keys=seen_keys,
            )
        )

    apps = _normalize_apps(raw.get("installed_apps") or [], dynamic_markers, audit)
    source_os, r_os = _sanitize_text(raw.get("source_os") or raw.get("os_release") or "Linux", dynamic_markers)
    model_family, r_mf = _sanitize_text(
        dmi.get("system_product_name") or raw.get("machine_model_family") or "Unknown-Linux-PC",
        dynamic_markers,
    )
    audit["redacted_inline_tokens"] += r_os + r_mf

    return _finalize_inventory(
        source_format="linux-lspci-dmidecode",
        source_os=source_os,
        target_os_build=os_build,
        environment=env,
        model_family=model_family,
        components=components,
        apps=apps,
        audit=audit,
        dynamic_markers=dynamic_markers,
    )


def _normalize_apps(
    raw_apps: Sequence[dict[str, Any]],
    dynamic_markers: Sequence[str],
    audit: dict[str, int],
) -> list[dict[str, Any]]:
    apps: list[dict[str, Any]] = []
    seen: set[str] = set()
    for app in raw_apps:
        app_id = _normalize_id(app.get("app_id") or app.get("AppId") or app.get("id"))
        if not app_id:
            raise ValueError("application entry missing app_id")
        if app_id in seen:
            raise ValueError(f"duplicate app_id: {app_id}")
        seen.add(app_id)
        display_raw = app.get("display_name") or app.get("DisplayName") or app.get("Name") or app_id
        display_name, rd = _sanitize_text(display_raw, dynamic_markers)
        audit["redacted_inline_tokens"] += rd
        version = _normalize_version(app.get("version") or app.get("Version"))
        if not version:
            raise ValueError(f"application `{app_id}` missing version")
        periphs: list[str] = []
        for p in app.get("needs_peripherals") or app.get("NeedsPeripherals") or []:
            ps, rp = _sanitize_text(p, dynamic_markers)
            audit["redacted_inline_tokens"] += rp
            if ps and ps not in periphs:
                periphs.append(ps)
        periphs.sort()
        apps.append(
            {
                "app_id": app_id,
                "display_name": display_name,
                "version": version,
                "needs_gpu_acceleration": bool(
                    app.get("needs_gpu_acceleration") or app.get("NeedsGpuAcceleration")
                ),
                "needs_plugins": bool(app.get("needs_plugins") or app.get("NeedsPlugins")),
                "needs_low_latency_audio": bool(
                    app.get("needs_low_latency_audio") or app.get("NeedsLowLatencyAudio")
                ),
                "needs_peripherals": periphs,
            }
        )
    return apps


def _finalize_inventory(
    *,
    source_format: str,
    source_os: str,
    target_os_build: str,
    environment: str,
    model_family: str,
    components: list[dict[str, Any]],
    apps: list[dict[str, Any]],
    audit: dict[str, int],
    dynamic_markers: Sequence[str],
) -> dict[str, Any]:
    if not components:
        raise ValueError("inventory fixture contains zero hardware components")
    covered = sorted({c["kind"] for c in components}, key=ALL_SUBSYSTEMS.index)
    missing = [k for k in ALL_SUBSYSTEMS if k not in covered]
    inv: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "rust_schema_version": RUST_SCHEMA_VERSION,
        "source_format": source_format,
        "source_os": source_os,
        "target_rusticos_build": target_os_build,
        "environment": environment,
        "machine_model_family": model_family,
        "components": components,
        "apps": apps,
        "covered_subsystems": covered,
        "missing_subsystems": missing,
        "redaction_audit": audit,
        "safety": {
            "pii_stripped": True,
            "network_calls": 0,
            "disk_writes": 0,
            "auto_uploads": 0,
            "ai_enabled": False,
            "offline_capable": True,
            "vm_cannot_certify_physical": True,
            "consent_required": True,
        },
    }
    serialized = _canonical_json_bytes(inv).decode("utf-8")
    leaks = _contains_unredacted_pii(serialized, dynamic_markers)
    if leaks:
        audit["planted_markers_leaked"] = len(leaks)
        raise ValueError(f"PII/secret leak detected after sanitization: {leaks}")
    inv["inventory_sha256"] = _sha256_hex(inv)
    return inv


def import_inventory_fixture(
    raw: dict[str, Any],
    *,
    target_os_build: str | None = None,
    planted_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """Auto-detects and imports a Windows (`dxdiag`/WMI) or Linux (`lspci`/`dmidecode`) fixture."""
    fmt = str(raw.get("format") or "").strip().lower()
    if fmt == "windows-dxdiag-wmi" or "SystemInformation" in raw or "Win32_Processor" in raw:
        return import_windows_dxdiag_wmi_fixture(
            raw, target_os_build=target_os_build, planted_markers=planted_markers
        )
    if fmt == "linux-lspci-dmidecode" or "dmidecode" in raw or "lspci" in raw or "lscpu" in raw:
        return import_linux_lspci_dmidecode_fixture(
            raw, target_os_build=target_os_build, planted_markers=planted_markers
        )
    raise ValueError("unrecognized fixture format; expected windows-dxdiag-wmi or linux-lspci-dmidecode")


def _can_certify_env(record_env: str, target_env: str) -> bool:
    return record_env == target_env


def _silicon_matches(rec_id: dict[str, Any], obs_id: dict[str, Any]) -> bool:
    if (
        _normalize_id(rec_id.get("vendor_id")) != _normalize_id(obs_id.get("vendor_id"))
        or _normalize_id(rec_id.get("device_id")) != _normalize_id(obs_id.get("device_id"))
        or _normalize_id(rec_id.get("revision")) != _normalize_id(obs_id.get("revision"))
    ):
        return False
    rec_sv = rec_id.get("subsystem_vendor_id")
    rec_sd = rec_id.get("subsystem_device_id")
    if rec_sv and _normalize_id(rec_sv) != _normalize_id(obs_id.get("subsystem_vendor_id")):
        return False
    if rec_sd and _normalize_id(rec_sd) != _normalize_id(obs_id.get("subsystem_device_id")):
        return False
    return True


def _match_component(
    comp: dict[str, Any],
    inv_env: str,
    hw_records: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    obs_id = comp["identity"]
    exact: list[dict[str, Any]] = []
    stale: list[tuple[dict[str, Any], list[dict[str, str]]]] = []
    non_cert: list[dict[str, Any]] = []

    for rec in hw_records:
        if rec.get("kind") != comp["kind"]:
            continue
        rec_id = rec["identity"]
        rec_env = _normalize_environment(rec.get("environment", "physical_hardware"))
        if _silicon_matches(rec_id, obs_id):
            if not _can_certify_env(rec_env, inv_env):
                non_cert.append(
                    {
                        "reason": "vm_evidence_cannot_certify_physical",
                        "record_id": rec["record_id"],
                        "record_environment": rec_env,
                    }
                )
                continue
            rec_fw = _normalize_version(rec_id.get("firmware_version"))
            obs_fw = _normalize_version(obs_id.get("firmware_version"))
            rec_os = _normalize_version(rec_id.get("os_build"))
            obs_os = _normalize_version(obs_id.get("os_build"))
            if rec_fw == obs_fw and rec_os == obs_os:
                exact.append(rec)
            else:
                reasons: list[dict[str, str]] = []
                if rec_fw != obs_fw:
                    reasons.append(
                        {"kind": "firmware_version_changed", "recorded": rec_fw, "observed": obs_fw}
                    )
                if rec_os != obs_os:
                    reasons.append(
                        {"kind": "os_build_changed", "recorded": rec_os, "observed": obs_os}
                    )
                stale.append((rec, reasons))
        elif _normalize_id(rec_id.get("vendor_id")) == _normalize_id(obs_id.get("vendor_id")):
            non_cert.append(
                {
                    "reason": "similar_model_not_exact",
                    "record_id": rec["record_id"],
                    "vendor_id": obs_id["vendor_id"],
                    "evidence_device_id": _normalize_id(rec_id.get("device_id")),
                    "observed_device_id": obs_id["device_id"],
                    "evidence_revision": _normalize_id(rec_id.get("revision")),
                    "observed_revision": obs_id["revision"],
                }
            )

    if exact:
        exact.sort(key=lambda r: (-CONSERVATIVE_RANK[r["status"]], r["record_id"]))
        best = exact[0]
        return {
            "component_key": comp["component_key"],
            "kind": comp["kind"],
            "label": comp["label"],
            "identity": obs_id,
            "status": best["status"],
            "matched_record_id": best["record_id"],
            "prior_status_before_stale": None,
            "stale_reasons": [],
            "non_certifying_reasons": non_cert,
            "limitations": list(best.get("limitations") or []),
            "explanation": best.get("summary") or "Exact offline evidence match.",
        }

    if stale:
        stale.sort(key=lambda pair: (len(pair[1]), pair[0]["record_id"]))
        rec, reasons = stale[0]
        return {
            "component_key": comp["component_key"],
            "kind": comp["kind"],
            "label": comp["label"],
            "identity": obs_id,
            "status": "stale",
            "matched_record_id": rec["record_id"],
            "prior_status_before_stale": rec["status"],
            "stale_reasons": reasons,
            "non_certifying_reasons": non_cert,
            "limitations": list(rec.get("limitations") or []),
            "explanation": (
                f"Prior {rec['status']} record {rec['record_id']} is stale due to "
                "firmware or RusticOS build change."
            ),
        }

    if any(r["reason"] == "vm_evidence_cannot_certify_physical" for r in non_cert):
        expl = "Only VM/emulated evidence exists; virtualized results never certify physical hardware."
    elif any(r["reason"] == "similar_model_not_exact" for r in non_cert):
        expl = "Only similar/near-model evidence exists; exact vendor/device/revision match is required."
    else:
        expl = "No exact offline evidence record found; verify in live boot."

    return {
        "component_key": comp["component_key"],
        "kind": comp["kind"],
        "label": comp["label"],
        "identity": obs_id,
        "status": "unknown",
        "matched_record_id": None,
        "prior_status_before_stale": None,
        "stale_reasons": [],
        "non_certifying_reasons": non_cert,
        "limitations": [],
        "explanation": expl,
    }


def _match_app(
    app: dict[str, Any],
    os_build: str,
    inv_env: str,
    app_records: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    path_evals: list[dict[str, Any]] = []
    for path in APP_EXECUTION_PATHS:
        exact: list[dict[str, Any]] = []
        stale: list[tuple[dict[str, Any], list[dict[str, str]]]] = []
        non_cert: list[dict[str, Any]] = []

        for rec in app_records:
            if _normalize_id(rec.get("app_id")) != app["app_id"] or rec.get("path") != path:
                continue
            rec_env = _normalize_environment(rec.get("environment", "physical_hardware"))
            if not _can_certify_env(rec_env, inv_env):
                non_cert.append(
                    {
                        "reason": "vm_evidence_cannot_certify_physical",
                        "record_id": rec["record_id"],
                        "record_environment": rec_env,
                    }
                )
                continue
            rec_ver = _normalize_version(rec.get("app_version"))
            rec_os = _normalize_version(rec.get("os_build"))
            if rec_ver == app["version"] and rec_os == os_build:
                exact.append(rec)
            else:
                reasons: list[dict[str, str]] = []
                if rec_ver != app["version"]:
                    reasons.append(
                        {"kind": "app_version_changed", "recorded": rec_ver, "observed": app["version"]}
                    )
                if rec_os != os_build:
                    reasons.append(
                        {"kind": "os_build_changed", "recorded": rec_os, "observed": os_build}
                    )
                stale.append((rec, reasons))

        if exact:
            exact.sort(key=lambda r: (-CONSERVATIVE_RANK[r["launch_status"]], r["record_id"]))
            rec = exact[0]
            gpu = rec.get("gpu_acceleration", "unknown") if app["needs_gpu_acceleration"] else "not_required"
            plugins = rec.get("plugins", "unknown") if app["needs_plugins"] else "not_required"
            audio = rec.get("low_latency_audio", "unknown") if app["needs_low_latency_audio"] else "not_required"
            if not app["needs_peripherals"]:
                periphs = "not_required"
            else:
                supported = {p.lower() for p in (rec.get("supported_peripherals") or [])}
                if all(p.lower() in supported for p in app["needs_peripherals"]):
                    periphs = rec.get("peripherals", "unknown")
                elif rec.get("peripherals") == "verified":
                    periphs = "partial"
                else:
                    periphs = rec.get("peripherals", "unknown")

            overall = rec["launch_status"]
            gaps: list[str] = []
            for dim, val in (
                ("gpu_acceleration", gpu),
                ("plugins", plugins),
                ("low_latency_audio", audio),
                ("peripherals", periphs),
            ):
                if val in ("verified", "not_required"):
                    continue
                gaps.append(f"{dim}:{val}")
                if val == "experimental" and overall in ("verified", "partial"):
                    overall = "experimental"
                elif val in ("partial", "unsupported", "unknown") and overall in ("verified", "experimental"):
                    overall = "partial"
                elif val == "stale" and overall == "verified":
                    overall = "stale"

            path_evals.append(
                {
                    "path": path,
                    "alternative_app_name": rec.get("alternative_app_name"),
                    "overall_status": overall,
                    "launch_status": rec["launch_status"],
                    "gpu_acceleration": gpu,
                    "plugins": plugins,
                    "low_latency_audio": audio,
                    "peripherals": periphs,
                    "matched_record_id": rec["record_id"],
                    "stale_reasons": [],
                    "non_certifying_reasons": non_cert,
                    "capability_gaps": gaps,
                }
            )
        elif stale:
            stale.sort(key=lambda pair: (len(pair[1]), pair[0]["record_id"]))
            rec, reasons = stale[0]
            path_evals.append(
                {
                    "path": path,
                    "alternative_app_name": rec.get("alternative_app_name"),
                    "overall_status": "stale",
                    "launch_status": "stale",
                    "gpu_acceleration": "stale" if app["needs_gpu_acceleration"] else "not_required",
                    "plugins": "stale" if app["needs_plugins"] else "not_required",
                    "low_latency_audio": "stale" if app["needs_low_latency_audio"] else "not_required",
                    "peripherals": "stale" if app["needs_peripherals"] else "not_required",
                    "matched_record_id": rec["record_id"],
                    "stale_reasons": reasons,
                    "non_certifying_reasons": non_cert,
                    "capability_gaps": ["stale_evidence"],
                }
            )
        else:
            path_evals.append(
                {
                    "path": path,
                    "alternative_app_name": None,
                    "overall_status": "unknown",
                    "launch_status": "unknown",
                    "gpu_acceleration": "unknown" if app["needs_gpu_acceleration"] else "not_required",
                    "plugins": "unknown" if app["needs_plugins"] else "not_required",
                    "low_latency_audio": "unknown" if app["needs_low_latency_audio"] else "not_required",
                    "peripherals": "unknown" if app["needs_peripherals"] else "not_required",
                    "matched_record_id": None,
                    "stale_reasons": [],
                    "non_certifying_reasons": non_cert,
                    "capability_gaps": [],
                }
            )

    usable = [p for p in path_evals if p["overall_status"] in ("verified", "partial", "experimental")]
    if usable:
        usable.sort(key=lambda p: -USABILITY_SCORE[p["overall_status"]])
        rec_path = usable[0]["path"]
        eff_status = usable[0]["overall_status"]
    elif any(p["overall_status"] == "stale" for p in path_evals):
        rec_path = None
        eff_status = "stale"
    elif any(p["overall_status"] == "known_incompatible" for p in path_evals):
        rec_path = None
        eff_status = "known_incompatible"
    else:
        rec_path = None
        eff_status = "unknown"

    return {
        "app_id": app["app_id"],
        "display_name": app["display_name"],
        "requested_version": app["version"],
        "paths": path_evals,
        "recommended_path": rec_path,
        "effective_status": eff_status,
    }


def _build_checklist(
    component_results: Sequence[dict[str, Any]],
    app_matrix: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for c in component_results:
        st = c["status"]
        if st == "known_incompatible" or (st in ("unknown", "stale") and c["kind"] in BOOT_CRITICAL_SUBSYSTEMS):
            prio = "critical"
        elif st in ("unknown", "stale", "experimental"):
            prio = "high"
        elif st == "partial":
            prio = "medium"
        else:
            prio = "low"
        items.append(
            {
                "item_id": f"hw:{c['component_key']}",
                "priority": prio,
                "target_id": c["component_key"],
                "target_label": f"{c['label']} ({c['kind']})",
                "predicted_status": st,
                "check_action": f"Boot RusticOS live media and test {c['kind']} ({c['label']}) read-only.",
            }
        )
    for a in app_matrix:
        st = a["effective_status"]
        if st in ("known_incompatible", "unknown", "stale", "experimental"):
            prio = "high"
        elif st == "partial":
            prio = "medium"
        else:
            prio = "low"
        items.append(
            {
                "item_id": f"app:{a['app_id']}",
                "priority": prio,
                "target_id": a["app_id"],
                "target_label": f"{a['display_name']} {a['requested_version']}",
                "predicted_status": st,
                "check_action": (
                    f"Validate {a['display_name']} {a['requested_version']} launch plus GPU, "
                    "plugin, low-latency audio, and peripheral support."
                ),
            }
        )
    items.sort(key=lambda it: (PRIORITY_ORDER[it["priority"]], it["item_id"]))
    return items


def evaluate_compatibility(
    inventory: dict[str, Any],
    manifest: dict[str, Any],
) -> dict[str, Any]:
    """Matches a sanitized offline inventory against an offline curated evidence manifest."""
    if inventory.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"unsupported inventory schema: {inventory.get('schema_version')!r}")
    if manifest.get("schema_version") not in (SCHEMA_VERSION, RUST_SCHEMA_VERSION):
        raise ValueError(f"unsupported manifest schema: {manifest.get('schema_version')!r}")

    inv_env = inventory["environment"]
    os_build = inventory["target_rusticos_build"]
    hw_results = [_match_component(c, inv_env, manifest.get("hardware_records") or []) for c in inventory["components"]]
    app_matrix = [_match_app(a, os_build, inv_env, manifest.get("app_records") or []) for a in inventory["apps"]]

    counts = {k: 0 for k in STATUS_BADGES}
    for c in hw_results:
        counts[c["status"]] += 1
    for a in app_matrix:
        counts[a["effective_status"]] += 1

    checklist = _build_checklist(hw_results, app_matrix)
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "rust_schema_version": RUST_SCHEMA_VERSION,
        "manifest_id": manifest.get("manifest_id", "offline-manifest"),
        "target_rusticos_build": os_build,
        "environment": inv_env,
        "machine_model_family": inventory["machine_model_family"],
        "component_results": hw_results,
        "app_matrix": app_matrix,
        "live_boot_checklist": checklist,
        "summary_counts": counts,
        "safety": {
            "pii_stripped": True,
            "network_calls": 0,
            "disk_writes": 0,
            "auto_uploads": 0,
            "ai_enabled": False,
            "offline_capable": True,
            "vm_cannot_certify_physical": True,
            "consent_required": True,
        },
    }
    report["accessible_summary_lines"] = format_accessible_report(report).splitlines()
    report["report_sha256"] = _sha256_hex(report)
    return report


def format_accessible_report(report: dict[str, Any]) -> str:
    """Renders a screen-reader-friendly plain-text compatibility report without color-only cues."""
    counts = report["summary_counts"]
    lines = [
        f"RusticOS Compatibility Doctor ({report['schema_version']}) - Offline Read-Only Report",
        (
            f"Target Build: {report['target_rusticos_build']} | "
            f"Environment: {report['environment']} | "
            f"Model Family: {report['machine_model_family']}"
        ),
        (
            "Safety: pii_stripped=true network_calls=0 disk_writes=0 auto_uploads=0 "
            "vm_cannot_certify_physical=true ai_enabled=false"
        ),
        (
            f"Summary: Verified={counts['verified']} Partial={counts['partial']} "
            f"Experimental={counts['experimental']} Incompatible={counts['known_incompatible']} "
            f"Unknown={counts['unknown']} Stale={counts['stale']}"
        ),
    ]
    for c in report["component_results"]:
        badge = STATUS_BADGES[c["status"]]
        lines.append(f"HW {badge} {c['kind']} ({c['label']}) - {c['explanation']}")
    for a in report["app_matrix"]:
        badge = STATUS_BADGES[a["effective_status"]]
        rec = a["recommended_path"] or "none"
        lines.append(f"APP {badge} {a['display_name']} {a['requested_version']} (recommended={rec})")
    lines.append(f"Live-Boot Checklist ({len(report['live_boot_checklist'])} items, critical -> low):")
    for item in report["live_boot_checklist"]:
        lines.append(f"  - [{item['priority'].upper()}] {item['target_label']}: {item['check_action']}")
    return "\n".join(lines)


def compare_live_boot_observations(
    report: dict[str, Any],
    observations: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Compares a redacted Compatibility Doctor report against live-boot observations."""
    obs_by_target = {str(o["target_id"]): str(o["outcome"]).strip().lower() for o in observations}

    targets: list[tuple[str, str]] = [
        (c["component_key"], c["status"]) for c in report.get("component_results") or []
    ]
    targets.extend((a["app_id"], a["effective_status"]) for a in report.get("app_matrix") or [])

    true_positives = 0
    true_negatives = 0
    false_positives = 0
    false_negatives = 0
    unknown_targets = 0
    resolved_unknowns = 0
    tested_targets = 0
    diffs: list[dict[str, Any]] = []

    for target_id, predicted in targets:
        if predicted in ("unknown", "stale"):
            unknown_targets += 1
        outcome = obs_by_target.get(target_id, "not_tested")
        if outcome == "not_tested":
            diffs.append(
                {
                    "target_id": target_id,
                    "predicted_status": predicted,
                    "observed_outcome": outcome,
                    "classification": "unobserved",
                }
            )
            continue

        tested_targets += 1
        if predicted == "verified" and outcome == "works":
            true_positives += 1
            cls = "true_positive"
        elif predicted == "verified" and outcome in ("works_partially", "fails"):
            false_positives += 1
            cls = "false_positive"
        elif predicted in ("partial", "experimental") and outcome in ("works", "works_partially"):
            true_positives += 1
            cls = "true_positive"
        elif predicted in ("partial", "experimental") and outcome == "fails":
            false_positives += 1
            cls = "false_positive"
        elif predicted == "known_incompatible" and outcome == "fails":
            true_negatives += 1
            cls = "true_negative"
        elif predicted == "known_incompatible" and outcome in ("works", "works_partially"):
            false_negatives += 1
            cls = "false_negative"
        elif predicted in ("unknown", "stale") and outcome in ("works", "works_partially", "fails"):
            resolved_unknowns += 1
            cls = "unknown_resolved"
        else:
            raise ValueError(f"unsupported live-boot outcome `{outcome}` for target `{target_id}`")

        diffs.append(
            {
                "target_id": target_id,
                "predicted_status": predicted,
                "observed_outcome": outcome,
                "classification": cls,
            }
        )

    unknown_coverage = 1.0 if unknown_targets == 0 else resolved_unknowns / unknown_targets
    unknown_coverage_bps = 10_000 if unknown_targets == 0 else (resolved_unknowns * 10_000) // unknown_targets
    unknown_share_bps = 0 if not targets else (unknown_targets * 10_000) // len(targets)

    return {
        "schema_version": SCHEMA_VERSION,
        "report_sha256": report.get("report_sha256"),
        "total_targets": len(targets),
        "tested_targets": tested_targets,
        "true_positives": true_positives,
        "true_negatives": true_negatives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "unknown_targets": unknown_targets,
        "resolved_unknowns": resolved_unknowns,
        "unknown_coverage": unknown_coverage,
        "unknown_coverage_bps": unknown_coverage_bps,
        "unknown_share_bps": unknown_share_bps,
        "diffs": diffs,
    }


def export_redacted_report_file(report: dict[str, Any], out_path: Path) -> dict[str, Any]:
    """Explicitly writes a redacted report JSON to `out_path` (only when `--export` is requested)."""
    leaks = _contains_unredacted_pii(_canonical_json_bytes(report).decode("utf-8"), ())
    if leaks:
        raise ValueError(f"refusing to export report containing unredacted PII: {leaks}")
    payload = dict(report)
    payload["safety"] = dict(report["safety"], disk_writes=1)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compat_doctor.py",
        description=(
            "RusticOS Compatibility Doctor (#274) read-only offline fixture importer, "
            "exact evidence matcher, and live-boot observation comparator."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser(
        "scan",
        help="Import a Windows/Linux inventory fixture read-only and match against an offline manifest.",
    )
    p_scan.add_argument("--input", type=Path, required=True, help="Path to Windows or Linux fixture JSON.")
    p_scan.add_argument("--manifest", type=Path, required=True, help="Path to offline curated evidence manifest JSON.")
    p_scan.add_argument("--os-build", default=None, help="Override target RusticOS build identifier.")
    p_scan.add_argument(
        "--export",
        type=Path,
        default=None,
        help="Optional explicit output path for redacted report JSON (zero disk writes if omitted).",
    )
    p_scan.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    p_scan.add_argument("--text", action="store_true", help="Print accessible plain-text report to stdout.")

    p_cmp = sub.add_parser(
        "compare",
        help="Compare a redacted Compatibility Doctor report against live-boot observations.",
    )
    p_cmp.add_argument("--report", type=Path, required=True, help="Path to redacted report JSON.")
    p_cmp.add_argument("--observations", type=Path, required=True, help="Path to live-boot observations JSON.")
    p_cmp.add_argument("--json", action="store_true", help="Print JSON comparison to stdout.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        raw_fixture = json.loads(args.input.read_text(encoding="utf-8"))
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        inv = import_inventory_fixture(raw_fixture, target_os_build=args.os_build)
        report = evaluate_compatibility(inv, manifest)
        if args.export is not None:
            report = export_redacted_report_file(report, args.export)
        if args.text and not args.json:
            print(format_accessible_report(report))
        else:
            print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    if args.command == "compare":
        report = json.loads(args.report.read_text(encoding="utf-8"))
        obs_payload = json.loads(args.observations.read_text(encoding="utf-8"))
        obs_list = obs_payload.get("observations") if isinstance(obs_payload, dict) else obs_payload
        diff = compare_live_boot_observations(report, obs_list)
        print(json.dumps(diff, indent=2, sort_keys=True))
        return 0

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
