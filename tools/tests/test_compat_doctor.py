# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for `tools/compat_doctor.py` (`#274` Compatibility Doctor).

Covers:
  1. Zero network imports/calls (AST guard) and read-only default (zero disk writes unless `--export`).
  2. Windows (`dxdiag`/WMI-style) & Linux (`lspci`/`dmidecode`-style) known-good fixtures.
  3. Mixed machine fixture (Verified, Partial, Experimental, KnownIncompatible, Unknown, Stale)
     plus 5-path application matrix separating launch from GPU, plugins, audio, peripherals.
  4. Unknown hardware, stale firmware, stale RusticOS build, and stale app version detection.
  5. Near-model non-certification and VM-result non-certification (`vm_cannot_certify_physical`).
  6. Strict PII & planted secret marker stripping (`pii_stripped == True`, `planted_markers_leaked == 0`).
  7. Live-boot observation diff computing exact `false_positives`, `false_negatives`, `unknown_coverage`.
  8. CLI `scan` (read-only vs explicit `--export`) and `compare` subcommands.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import compat_doctor as cd  # noqa: E402

CLI_PATH = TOOLS_DIR / "compat_doctor.py"
OS_BUILD = "rusticos-2026.4.0-b134"
OLD_BUILD = "rusticos-2026.3.0-b120"


def _sample_windows_fixture(
    *,
    environment: str = "physical_hardware",
    bios_version: str = "1.52",
    os_build: str = OS_BUILD,
    touchpad_pnp: str = "PCI\\VEN_06CB&DEV_CE78&REV_02\\1",
) -> dict:
    return {
        "format": "windows-dxdiag-wmi",
        "SystemInformation": {
            "OperatingSystem": "Windows 11 Pro 24H2",
            "SystemModel": "ThinkPad-X1-Carbon-Gen11",
            "MachineName": "ALICE-WIN11-LAPTOP",
            "UserName": "CORP\\alice.smith",
            "SerialNumber": "PF4X987654321",
            "SystemUUID": "550e8400-e29b-41d4-a716-446655440000",
            "UserProfile": "C:\\Users\\alice.smith",
            "Environment": environment,
            "TargetRusticOsBuild": os_build,
        },
        "PrivateDocumentPaths": [
            "C:\\Users\\alice.smith\\Documents\\payroll-2026.xlsx",
            "/vault/personal/recovery.key",
        ],
        "Win32_Processor": [
            {
                "Name": "Intel Core i7-1365U serial=CPU-SECRET-123",
                "VendorId": "0x8086",
                "DeviceId": "0xA708",
                "Revision": "0x04",
                "MicrocodeVersion": "microcode-0x411c",
                "ProcessorId": "BFEBFBFF000A06A4",
                "Features": ["avx2", "aes", "vmx"],
            }
        ],
        "Win32_PhysicalMemory": [
            {
                "Label": "32GiB LPDDR5-6400",
                "VendorId": "jedec-micron",
                "DeviceId": "lpddr5-6400",
                "Revision": "rev-a",
                "FirmwareVersion": "spd-1.2",
                "SerialNumber": "DIMM-SN-8899",
                "Features": ["32768MiB"],
            }
        ],
        "Win32_BIOS": [
            {
                "Name": f"Lenovo UEFI {bios_version}",
                "VendorId": "lenovo",
                "DeviceId": "n3xet",
                "Revision": "1.52",
                "SMBIOSBIOSVersion": bios_version,
                "SerialNumber": "BIOS-SN-4455",
                "Features": ["uefi-2.8", "tpm2"],
            }
        ],
        "StorageControllers": [
            {
                "Name": "Samsung PM9A1 NVMe",
                "PNPDeviceID": "PCI\\VEN_144D&DEV_A80A&SUBSYS_A801144D&REV_00\\4&1",
                "FirmwareVersion": "GXA7601Q",
                "SerialNumber": "S64GNE0R998877",
                "DriverName": "nvme-drv",
                "Features": ["nvme-1.4"],
            }
        ],
        "DisplayDevices": [
            {
                "CardName": "Intel Iris Xe Graphics",
                "PNPDeviceID": "PCI\\VEN_8086&DEV_A7A1&SUBSYS_231517AA&REV_04\\3&1",
                "FirmwareVersion": "guc-70.13.1",
                "DriverName": "intel-xe",
                "Features": ["vulkan-1.3"],
            }
        ],
        "NetworkAdapters": [
            {
                "Name": "Intel Wi-Fi 6E AX211",
                "PNPDeviceID": "PCI\\VEN_8086&DEV_51F1&SUBSYS_00948086&REV_01\\3&1",
                "FirmwareVersion": "iwlwifi-so-a0-86",
                "MACAddress": "AA:BB:CC:DD:EE:FF",
                "DriverName": "wifi-drv",
                "Features": ["wifi-6e"],
            }
        ],
        "BluetoothDevices": [
            {
                "Name": "Intel Bluetooth AX211",
                "PNPDeviceID": "USB\\VID_8087&PID_0033&REV_00\\5&1",
                "FirmwareVersion": "ibt-0040-0041",
                "Address": "11:22:33:44:55:66",
                "Features": ["ble-5.3"],
            }
        ],
        "SoundDevices": [
            {
                "Name": "Realtek ALC287 HDA",
                "PNPDeviceID": "PCI\\VEN_10EC&DEV_0287&SUBSYS_231517AA&REV_01\\3&1",
                "FirmwareVersion": "hda-1.0",
                "Features": ["stereo-48khz"],
            }
        ],
        "InputDevices": [
            {
                "Name": "Synaptics Precision Touchpad",
                "PNPDeviceID": touchpad_pnp,
                "FirmwareVersion": "tp-3.4.1",
                "Features": ["multitouch"],
            }
        ],
        "InstalledApps": [
            {
                "AppId": "blender",
                "DisplayName": "Blender",
                "Version": "4.2.1",
                "NeedsGpuAcceleration": True,
                "NeedsPlugins": True,
                "NeedsLowLatencyAudio": False,
                "NeedsPeripherals": ["wacom-tablet"],
                "InstallLocation": "C:\\Users\\alice.smith\\Apps\\Blender",
                "UserProfilePath": "C:\\Users\\alice.smith\\AppData\\Blender",
            },
            {
                "AppId": "daw-studio",
                "DisplayName": "DAW Studio",
                "Version": "12.0.3",
                "NeedsGpuAcceleration": False,
                "NeedsPlugins": True,
                "NeedsLowLatencyAudio": True,
                "NeedsPeripherals": ["midi-usb"],
                "InstallLocation": "C:\\Users\\alice.smith\\Apps\\DAW",
            },
        ],
    }


def _sample_linux_known_good_fixture() -> dict:
    return {
        "format": "linux-lspci-dmidecode",
        "source_os": "Ubuntu 24.04.2 LTS",
        "target_rusticos_build": OS_BUILD,
        "environment": "physical_hardware",
        "username": "bob",
        "hostname": "bob-linux-box",
        "home_dir": "/home/bob",
        "private_paths": ["/home/bob/Documents/diary.txt"],
        "dmidecode": {
            "system_product_name": "ThinkPad-X1-Carbon-Gen11",
            "system_serial": "LNX-SERIAL-778899",
            "system_uuid": "11111111-2222-3333-4444-555555555555",
            "bios_vendor": "Lenovo",
            "bios_vendor_id": "lenovo",
            "bios_device_id": "n3xet",
            "bios_revision": "1.52",
            "bios_version": "1.48",
            "bios_features": ["uefi-2.8", "tpm2"],
            "memory_devices": [
                {
                    "label": "32GiB LPDDR5-6400",
                    "vendor_id": "jedec-micron",
                    "device_id": "lpddr5-6400",
                    "revision": "rev-a",
                    "firmware_version": "spd-1.2",
                    "serial_number": "MEM-LNX-001",
                    "features": ["32768MiB"],
                }
            ],
        },
        "lscpu": {
            "model_name": "Intel Core i7-1365U",
            "vendor_id": "8086",
            "device_id": "a708",
            "revision": "04",
            "microcode": "microcode-0x411c",
            "flags": ["avx2", "aes", "vmx"],
            "serial": "CPU-LNX-999",
        },
        "lspci": [
            {
                "kind": "storage_controller",
                "label": "Samsung PM9A1 NVMe",
                "vendor_id": "144d",
                "device_id": "a80a",
                "revision": "00",
                "subsystem_vendor_id": "144d",
                "subsystem_device_id": "a801",
                "firmware_version": "GXA7601Q",
                "driver": "nvme",
                "slot": "pci:0000:04:00.0",
                "serial_number": "NVME-LNX-123",
            }
        ],
        "installed_apps": [],
    }


def _sample_manifest() -> dict:
    return {
        "schema_version": cd.SCHEMA_VERSION,
        "manifest_id": "curated-offline-2026.4",
        "target_os_build": OS_BUILD,
        "hardware_records": [
            {
                "record_id": "hw-cpu-ok",
                "kind": "cpu",
                "environment": "physical_hardware",
                "status": "verified",
                "summary": "Verified physical CPU.",
                "identity": {
                    "vendor_id": "8086",
                    "device_id": "a708",
                    "revision": "04",
                    "firmware_version": "microcode-0x411c",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-mem-ok",
                "kind": "memory",
                "environment": "physical_hardware",
                "status": "verified",
                "summary": "Verified LPDDR5.",
                "identity": {
                    "vendor_id": "jedec-micron",
                    "device_id": "lpddr5-6400",
                    "revision": "rev-a",
                    "firmware_version": "spd-1.2",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-fw-148",
                "kind": "firmware",
                "environment": "physical_hardware",
                "status": "verified",
                "summary": "Verified on BIOS 1.48.",
                "identity": {
                    "vendor_id": "lenovo",
                    "device_id": "n3xet",
                    "revision": "1.52",
                    "firmware_version": "1.48",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-nvme-ok",
                "kind": "storage_controller",
                "environment": "physical_hardware",
                "status": "verified",
                "summary": "Verified NVMe.",
                "identity": {
                    "vendor_id": "144d",
                    "device_id": "a80a",
                    "revision": "00",
                    "subsystem_vendor_id": "144d",
                    "subsystem_device_id": "a801",
                    "firmware_version": "GXA7601Q",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-gpu-partial",
                "kind": "graphics",
                "environment": "physical_hardware",
                "status": "partial",
                "summary": "2D modeset ok; hw video decode unsupported.",
                "limitations": ["hw-decode-unsupported"],
                "identity": {
                    "vendor_id": "8086",
                    "device_id": "a7a1",
                    "revision": "04",
                    "subsystem_vendor_id": "17aa",
                    "subsystem_device_id": "2315",
                    "firmware_version": "guc-70.13.1",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-wifi-exp",
                "kind": "network",
                "environment": "physical_hardware",
                "status": "experimental",
                "summary": "Experimental Wi-Fi 6E.",
                "identity": {
                    "vendor_id": "8086",
                    "device_id": "51f1",
                    "revision": "01",
                    "subsystem_vendor_id": "8086",
                    "subsystem_device_id": "0094",
                    "firmware_version": "iwlwifi-so-a0-86",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-bt-incompat",
                "kind": "bluetooth",
                "environment": "physical_hardware",
                "status": "known_incompatible",
                "summary": "Known incompatible BT controller.",
                "identity": {
                    "vendor_id": "8087",
                    "device_id": "0033",
                    "revision": "00",
                    "firmware_version": "ibt-0040-0041",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-audio-vm-only",
                "kind": "audio",
                "environment": "virtual_machine",
                "status": "verified",
                "summary": "QEMU VM only — MUST NOT certify physical hardware.",
                "identity": {
                    "vendor_id": "10ec",
                    "device_id": "0287",
                    "revision": "01",
                    "subsystem_vendor_id": "17aa",
                    "subsystem_device_id": "2315",
                    "firmware_version": "hda-1.0",
                    "os_build": OS_BUILD,
                },
            },
            {
                "record_id": "hw-input-near-model",
                "kind": "input",
                "environment": "physical_hardware",
                "status": "verified",
                "summary": "Different device_id ce79 (near model only).",
                "identity": {
                    "vendor_id": "06cb",
                    "device_id": "ce79",
                    "revision": "02",
                    "firmware_version": "tp-3.4.1",
                    "os_build": OS_BUILD,
                },
            },
        ],
        "app_records": [
            {
                "record_id": "app-blender-linux",
                "app_id": "blender",
                "app_version": "4.2.1",
                "os_build": OS_BUILD,
                "path": "linux_guest",
                "environment": "physical_hardware",
                "launch_status": "verified",
                "gpu_acceleration": "unsupported",
                "plugins": "verified",
                "low_latency_audio": "not_required",
                "peripherals": "verified",
                "supported_peripherals": ["wacom-tablet"],
            },
            {
                "record_id": "app-daw-stale",
                "app_id": "daw-studio",
                "app_version": "11.5.0",
                "os_build": OS_BUILD,
                "path": "windows_compatible",
                "environment": "physical_hardware",
                "launch_status": "verified",
                "gpu_acceleration": "not_required",
                "plugins": "partial",
                "low_latency_audio": "experimental",
                "peripherals": "verified",
                "supported_peripherals": ["midi-usb"],
            },
        ],
    }


class CompatDoctorTests(unittest.TestCase):
    def test_zero_network_imports_stdlib_only(self) -> None:
        tree = ast.parse(CLI_PATH.read_text(encoding="utf-8"))
        forbidden = {"urllib", "http", "socket", "ftplib", "smtplib", "ssl", "requests"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(sorted(imported & forbidden), [])

    def test_known_good_linux_fixture_and_pii_stripping(self) -> None:
        raw = _sample_linux_known_good_fixture()
        inv = cd.import_inventory_fixture(raw, planted_markers=["SECRET_CANARY_99"])
        self.assertEqual(inv["schema_version"], cd.SCHEMA_VERSION)
        self.assertTrue(inv["safety"]["pii_stripped"])
        self.assertEqual(inv["safety"]["network_calls"], 0)
        self.assertEqual(inv["safety"]["disk_writes"], 0)
        self.assertEqual(inv["safety"]["auto_uploads"], 0)
        self.assertTrue(inv["safety"]["vm_cannot_certify_physical"])
        self.assertFalse(inv["safety"]["ai_enabled"])
        self.assertEqual(inv["redaction_audit"]["planted_markers_leaked"], 0)

        serialized = json.dumps(inv)
        for forbidden in ("bob-linux-box", "LNX-SERIAL-778899", "MEM-LNX-001", "CPU-LNX-999", "NVME-LNX-123", "/home/bob"):
            self.assertNotIn(forbidden, serialized)

        report = cd.evaluate_compatibility(inv, _sample_manifest())
        self.assertEqual(report["summary_counts"]["verified"], 4)
        self.assertEqual(report["summary_counts"]["stale"], 0)
        self.assertEqual(report["summary_counts"]["unknown"], 0)

    def test_mixed_windows_fixture_stale_near_model_vm_non_cert_and_pii_strip(self) -> None:
        raw = _sample_windows_fixture()
        raw["Win32_Processor"][0]["Name"] += " PLANTED_WIN_MARKER_777"
        inv = cd.import_inventory_fixture(raw, planted_markers=["PLANTED_WIN_MARKER_777"])
        self.assertEqual(len(inv["covered_subsystems"]), 9)
        self.assertEqual(inv["missing_subsystems"], [])
        self.assertEqual(inv["redaction_audit"]["planted_markers_leaked"], 0)

        serialized = json.dumps(inv)
        for secret in (
            "ALICE-WIN11-LAPTOP",
            "alice.smith",
            "PF4X987654321",
            "S64GNE0R998877",
            "AA:BB:CC:DD:EE:FF",
            "payroll-2026.xlsx",
            "/vault/personal",
            "CPU-SECRET-123",
            "PLANTED_WIN_MARKER_777",
        ):
            self.assertNotIn(secret, serialized)

        report = cd.evaluate_compatibility(inv, _sample_manifest())
        by_kind = {c["kind"]: c for c in report["component_results"]}
        self.assertEqual(by_kind["cpu"]["status"], "verified")
        self.assertEqual(by_kind["memory"]["status"], "verified")
        self.assertEqual(by_kind["storage_controller"]["status"], "verified")
        self.assertEqual(by_kind["graphics"]["status"], "partial")
        self.assertEqual(by_kind["network"]["status"], "experimental")
        self.assertEqual(by_kind["bluetooth"]["status"], "known_incompatible")

        # Stale firmware (1.48 -> 1.52)
        self.assertEqual(by_kind["firmware"]["status"], "stale")
        self.assertEqual(by_kind["firmware"]["stale_reasons"][0]["kind"], "firmware_version_changed")

        # VM-only audio evidence NEVER certifies physical hardware
        self.assertEqual(by_kind["audio"]["status"], "unknown")
        self.assertEqual(
            by_kind["audio"]["non_certifying_reasons"][0]["reason"],
            "vm_evidence_cannot_certify_physical",
        )

        # Near-model touchpad (ce79 vs ce78) NEVER certifies physical hardware
        self.assertEqual(by_kind["input"]["status"], "unknown")
        self.assertEqual(
            by_kind["input"]["non_certifying_reasons"][0]["reason"],
            "similar_model_not_exact",
        )

        # App path matrix separates launch from GPU acceleration & marks stale app version
        apps = {a["app_id"]: a for a in report["app_matrix"]}
        blender_lg = {p["path"]: p for p in apps["blender"]["paths"]}["linux_guest"]
        self.assertEqual(blender_lg["launch_status"], "verified")
        self.assertEqual(blender_lg["gpu_acceleration"], "unsupported")
        self.assertEqual(blender_lg["overall_status"], "partial")
        self.assertEqual(apps["daw-studio"]["effective_status"], "stale")

        # OS build change marks previously Verified CPU evidence stale
        old_inv = cd.import_inventory_fixture(_sample_windows_fixture(os_build=OLD_BUILD))
        old_report = cd.evaluate_compatibility(old_inv, _sample_manifest())
        old_cpu = {c["kind"]: c for c in old_report["component_results"]}["cpu"]
        self.assertEqual(old_cpu["status"], "stale")
        self.assertEqual(old_cpu["stale_reasons"][0]["kind"], "os_build_changed")

        # Pure unknown hardware stays unknown
        unknown_inv = cd.import_inventory_fixture(
            _sample_windows_fixture(touchpad_pnp="PCI\\VEN_9999&DEV_1234&REV_01\\1")
        )
        unknown_report = cd.evaluate_compatibility(unknown_inv, _sample_manifest())
        unknown_input = {c["kind"]: c for c in unknown_report["component_results"]}["input"]
        self.assertEqual(unknown_input["status"], "unknown")
        self.assertEqual(unknown_input["non_certifying_reasons"], [])

        # Checklist strictly prioritized critical -> low
        prios = [cd.PRIORITY_ORDER[it["priority"]] for it in report["live_boot_checklist"]]
        self.assertEqual(prios, sorted(prios))
        self.assertEqual(report["live_boot_checklist"][0]["priority"], "critical")

    def test_live_boot_diff_and_cli_readonly_vs_explicit_export(self) -> None:
        raw = _sample_windows_fixture()
        manifest = _sample_manifest()
        inv = cd.import_inventory_fixture(raw)
        report = cd.evaluate_compatibility(inv, manifest)
        by_kind = {c["kind"]: c["component_key"] for c in report["component_results"]}

        observations = [
            {"target_id": by_kind["cpu"], "outcome": "works"},
            {"target_id": by_kind["storage_controller"], "outcome": "fails"},  # false positive
            {"target_id": by_kind["bluetooth"], "outcome": "works"},  # false negative
            {"target_id": by_kind["firmware"], "outcome": "works"},  # resolved stale (1/4)
            {"target_id": by_kind["audio"], "outcome": "works_partially"},  # resolved unknown (2/4)
            {"target_id": by_kind["input"], "outcome": "works"},  # resolved unknown (3/4)
        ]
        diff = cd.compare_live_boot_observations(report, observations)
        self.assertEqual(diff["true_positives"], 1)
        self.assertEqual(diff["false_positives"], 1)
        self.assertEqual(diff["false_negatives"], 1)
        self.assertEqual(diff["unknown_targets"], 4)
        self.assertEqual(diff["resolved_unknowns"], 3)
        self.assertAlmostEqual(diff["unknown_coverage"], 0.75)
        self.assertEqual(diff["unknown_coverage_bps"], 7500)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture_file = tmp_path / "fixture.json"
            manifest_file = tmp_path / "manifest.json"
            obs_file = tmp_path / "observations.json"
            fixture_file.write_text(json.dumps(raw), encoding="utf-8")
            manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
            obs_file.write_text(json.dumps({"observations": observations}), encoding="utf-8")
            before_files = sorted(p.name for p in tmp_path.iterdir())

            # Default `scan` without --export performs ZERO disk writes!
            res_ro = subprocess.run(
                [sys.executable, str(CLI_PATH), "scan", "--input", str(fixture_file), "--manifest", str(manifest_file), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            after_ro_files = sorted(p.name for p in tmp_path.iterdir())
            self.assertEqual(before_files, after_ro_files)
            parsed_ro = json.loads(res_ro.stdout)
            self.assertEqual(parsed_ro["safety"]["disk_writes"], 0)
            self.assertEqual(parsed_ro["safety"]["network_calls"], 0)
            self.assertTrue(parsed_ro["safety"]["pii_stripped"])

            # Explicit `--export` writes redacted report JSON cleanly and feeds into `compare`.
            export_file = tmp_path / "redacted_report.json"
            subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "scan",
                    "--input",
                    str(fixture_file),
                    "--manifest",
                    str(manifest_file),
                    "--export",
                    str(export_file),
                    "--text",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue(export_file.is_file())
            exported_text = export_file.read_text(encoding="utf-8")
            self.assertNotIn("alice.smith", exported_text)
            self.assertNotIn("PF4X987654321", exported_text)

            res_cmp = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "compare",
                    "--report",
                    str(export_file),
                    "--observations",
                    str(obs_file),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            cli_diff = json.loads(res_cmp.stdout)
            self.assertEqual(cli_diff["false_positives"], 1)
            self.assertEqual(cli_diff["false_negatives"], 1)
            self.assertAlmostEqual(cli_diff["unknown_coverage"], 0.75)


if __name__ == "__main__":
    unittest.main()
