# SPDX-License-Identifier: Apache-2.0
"""Unit tests for bare-metal hardware driver evidence (Intel VT-d & AMD-Vi) and host SATA oracle."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support.hardware_evidence import verified, verified_amd_vi
from boot_support import hardware_runner
from boot_support.hardware_runner import (
    SATA_SENTINEL,
    SATA_SIZE,
    hardware_device_args,
    inspect_sata_disk,
    pattern,
)
from boot_support.scenarios import EXPECTED, reached, records


GOOD_HARDWARE_LINE = (
    "RUSTIC HARDWARE verified=1 acpi_pm1a=1540 acpi_s5=1 acpi_reset=1 "
    "iommu_units=1 iommu_te=1 iommu_flushes=24 "
    "ahci_sectors=65536 e1000e_dhcp=1 rtl_dhcp=1 xhci_kbds=1 xhci_ptrs=1 "
    "xhci_usb_sectors=4096 xhci_usb_nets=1 gpu_w=1280 gpu_h=800 gpu_flushes=1 "
    "snd_streams=2 snd_tones=1 hda_codecs=1 hda_streams=4 hda_tones=1 reclaimed=1 "
    "free_before=55000 free_after=55000"
)
GOOD_AMD_VI_LINE = (
    "RUSTIC AMD_VI units=1 active_units=1 ivrs=2 enabled=1 levels=4 devtab_pages=32 flushes=1"
)


class HardwareEvidenceTests(unittest.TestCase):
    def test_mode_hardware_registered_and_evidence_validated(self):
        self.assertEqual(EXPECTED["hardware"], "success")
        good = GOOD_HARDWARE_LINE
        self.assertTrue(verified(good, records))
        self.assertTrue(reached("hardware", good))
        self.assertFalse(verified(good + "\nRUSTIC PANIC boom", records))
        for old, new in [
            ("verified=1", "verified=0"),
            ("acpi_pm1a=1540", "acpi_pm1a=0"),
            ("acpi_s5=1", "acpi_s5=0"),
            ("iommu_units=1", "iommu_units=0"),
            ("iommu_te=1", "iommu_te=0"),
            ("iommu_flushes=24", "iommu_flushes=0"),
            ("ahci_sectors=65536", "ahci_sectors=128"),
            ("e1000e_dhcp=1", "e1000e_dhcp=0"),
            ("rtl_dhcp=1", "rtl_dhcp=0"),
            ("xhci_kbds=1", "xhci_kbds=0"),
            ("xhci_ptrs=1", "xhci_ptrs=0"),
            ("xhci_usb_sectors=4096", "xhci_usb_sectors=0"),
            ("xhci_usb_nets=1", "xhci_usb_nets=0"),
            ("gpu_flushes=1", "gpu_flushes=0"),
            ("snd_streams=2", "snd_streams=0"),
            ("snd_tones=1", "snd_tones=0"),
            ("hda_codecs=1", "hda_codecs=0"),
            ("hda_streams=4", "hda_streams=0"),
            ("hda_tones=1", "hda_tones=0"),
            ("free_after=55000", "free_after=54999"),
        ]:
            self.assertFalse(verified(good.replace(old, new, 1), records), old)

    def test_amd_vi_evidence_contract_requires_ivrs_4level_and_hardware_dma(self):
        good = f"{GOOD_AMD_VI_LINE}\n{GOOD_HARDWARE_LINE}\n"
        self.assertTrue(verified_amd_vi(good, records))
        # Missing or duplicate RUSTIC AMD_VI line must fail.
        self.assertFalse(verified_amd_vi(GOOD_HARDWARE_LINE, records))
        self.assertFalse(verified_amd_vi(f"{GOOD_AMD_VI_LINE}\n{good}", records))
        self.assertFalse(verified_amd_vi(good + "RUSTIC PANIC boom\n", records))
        for old, new in [
            ("units=1", "units=0"),
            ("active_units=1", "active_units=0"),
            ("ivrs=2", "ivrs=0"),
            ("enabled=1", "enabled=0"),
            ("levels=4", "levels=3"),
            ("devtab_pages=32", "devtab_pages=2"),
            ("flushes=1", "flushes=0"),
            ("iommu_te=1", "iommu_te=0"),
            ("free_after=55000", "free_after=54999"),
        ]:
            self.assertFalse(verified_amd_vi(good.replace(old, new, 1), records), old)

    def test_sata_disk_oracle_and_qemu_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "sata.raw"
            with disk.open("xb") as f:
                f.truncate(SATA_SIZE)
            inspect_sata_disk(disk, False)
            with disk.open("r+b") as f:
                f.seek(0)
                f.write(SATA_SENTINEL)
                for sec in range(8, 16):
                    f.seek(sec * 512)
                    f.write(pattern(sec))
            inspect_sata_disk(disk, True)
            usb = Path(tmp) / "usb.raw"
            usb.write_bytes(b"\x00" * 512)
            intel_args = hardware_device_args(disk, usb)
            self.assertIn("intel-iommu,intremap=off,aw-bits=39", intel_args)
            self.assertNotIn("amd-iommu,intremap=off", intel_args)
            self.assertIn("e1000e,netdev=hw_net0,mac=52:54:00:11:22:33", intel_args)
            self.assertIn("rtl8139,netdev=hw_rtl0,mac=52:54:00:44:55:66", intel_args)
            self.assertIn("qemu-xhci,id=xhci0,p2=8,p3=8", intel_args)
            self.assertIn("usb-net,bus=xhci0.0,netdev=hw_usbnet,mac=52:54:00:77:88:99", intel_args)
            self.assertIn("usb-storage,bus=xhci0.0,drive=usbstick", intel_args)
            self.assertIn(
                "virtio-gpu-pci,disable-legacy=on,disable-modern=off,iommu_platform=on",
                intel_args,
            )
            self.assertIn(
                "virtio-sound-pci,audiodev=snd0,streams=2,disable-legacy=on,disable-modern=off,iommu_platform=on",
                intel_args,
            )
            self.assertIn("intel-hda", intel_args)
            self.assertIn("hda-duplex,audiodev=snd0", intel_args)

            amd_args = hardware_device_args(disk, usb, iommu="amd")
            self.assertIn("amd-iommu,intremap=off", amd_args)
            self.assertNotIn("intel-iommu,intremap=off,aw-bits=39", amd_args)
            self.assertIn("e1000e,netdev=hw_net0,mac=52:54:00:11:22:33", amd_args)
            self.assertIn("qemu-xhci,id=xhci0,p2=8,p3=8", amd_args)
            self.assertIn(
                "virtio-gpu-pci,disable-legacy=on,disable-modern=off,iommu_platform=on",
                amd_args,
            )
            self.assertIn(
                "virtio-sound-pci,audiodev=snd0,streams=2,disable-legacy=on,disable-modern=off,iommu_platform=on",
                amd_args,
            )

            with self.assertRaises(ValueError):
                hardware_device_args(disk, usb, iommu="unknown")

    def test_hardware_runner_verifies_both_intel_vtd_and_amd_vi_and_fails_closed(self):
        def write_expected_sata(arguments):
            for arg in arguments:
                if "id=satadata," in arg and "file=" in arg:
                    disk = Path(arg.split("file=", 1)[1])
                    with disk.open("r+b") as fh:
                        fh.seek(0)
                        fh.write(SATA_SENTINEL)
                        for sec in range(8, 16):
                            fh.seek(sec * 512)
                            fh.write(pattern(sec))

        for fail_amd in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                image = Path(tmp) / "rustic-os.img"
                image.write_bytes(b"img")
                seen_iommus = []

                def fake_run_once(_image, _timeout, arguments, output_dir):
                    is_amd = "amd-iommu,intremap=off" in arguments
                    seen_iommus.append("amd" if is_amd else "intel")
                    write_expected_sata(arguments)
                    if is_amd:
                        serial = (
                            GOOD_HARDWARE_LINE + "\n"
                            if fail_amd
                            else f"{GOOD_AMD_VI_LINE}\n{GOOD_HARDWARE_LINE}\n"
                        )
                    else:
                        serial = GOOD_HARDWARE_LINE + "\n"
                    (output_dir / "serial.log").write_text(serial)
                    return {
                        "outcome": "success",
                        "returncode": 33,
                        "timed_out": False,
                        "elapsed_seconds": 1.5,
                    }

                result = hardware_runner.run(image, 30, fake_run_once)
                self.assertEqual(seen_iommus, ["intel", "amd"])
                hw_json = json.loads((Path(tmp) / "hardware.json").read_text())
                self.assertEqual(hw_json["separate_vm_boots"], 2)
                self.assertTrue(hw_json["intel_vtd_verified"])
                if fail_amd:
                    self.assertFalse(hw_json["amd_vi_verified"])
                    self.assertFalse(hw_json["host_verified"])
                    self.assertEqual(result["outcome"], "unexpected")
                else:
                    self.assertTrue(hw_json["amd_vi_verified"])
                    self.assertTrue(hw_json["host_verified"])
                    self.assertEqual(result["outcome"], "success")
                    self.assertEqual(hw_json["amd_iommu"]["outcome"], "success")


if __name__ == "__main__":
    unittest.main()
