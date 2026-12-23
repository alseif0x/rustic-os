# SPDX-License-Identifier: Apache-2.0
"""Unit tests for M11 bare-metal hardware driver evidence and host SATA oracle."""
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support.hardware_evidence import verified
from boot_support.hardware_runner import (
    SATA_SENTINEL,
    SATA_SIZE,
    hardware_device_args,
    inspect_sata_disk,
    pattern,
)
from boot_support.scenarios import EXPECTED, reached, records


class HardwareEvidenceTests(unittest.TestCase):
    def test_mode_hardware_registered_and_evidence_validated(self):
        self.assertEqual(EXPECTED["hardware"], "success")
        good = (
            "RUSTIC HARDWARE verified=1 acpi_pm1a=1540 acpi_s5=1 acpi_reset=1 "
            "iommu_units=1 iommu_te=1 iommu_flushes=24 "
            "ahci_sectors=65536 e1000e_dhcp=1 rtl_dhcp=1 xhci_kbds=1 xhci_ptrs=1 "
            "xhci_usb_sectors=4096 xhci_usb_nets=1 gpu_w=1280 gpu_h=800 gpu_flushes=1 "
            "snd_streams=2 snd_tones=1 hda_codecs=1 hda_streams=4 hda_tones=1 reclaimed=1 "
            "free_before=55000 free_after=55000"
        )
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
            args = hardware_device_args(disk, usb)
            self.assertIn("intel-iommu,intremap=off,aw-bits=39", args)
            self.assertIn("e1000e,netdev=hw_net0,mac=52:54:00:11:22:33", args)
            self.assertIn("rtl8139,netdev=hw_rtl0,mac=52:54:00:44:55:66", args)
            self.assertIn("qemu-xhci,id=xhci0,p2=8,p3=8", args)
            self.assertIn("usb-net,bus=xhci0.0,netdev=hw_usbnet,mac=52:54:00:77:88:99", args)
            self.assertIn("usb-storage,bus=xhci0.0,drive=usbstick", args)
            self.assertIn("virtio-gpu-pci,disable-legacy=on,disable-modern=off", args)
            self.assertIn(
                "virtio-sound-pci,audiodev=snd0,streams=2,disable-legacy=on,disable-modern=off",
                args,
            )
            self.assertIn("intel-hda", args)
            self.assertIn("hda-duplex,audiodev=snd0", args)


if __name__ == "__main__":
    unittest.main()
