# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for M16 standalone UEFI GPT live USB/disk image assembly and CRC32 verification."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support import iso_builder, vfs_runner


class IsoBuilderTests(unittest.TestCase):
    def test_gpt_disk_assembly_crc32_and_tamper_detection(self):
        with tempfile.TemporaryDirectory(prefix="rustic-gpt-test-") as tmp:
            root = Path(tmp)
            esp = root / "esp.img"
            rfs = root / "rootfs.img"
            out = root / "rustic-os-live.img"
            esp.write_bytes(b"\xeb\x58\x90" + bytes(iso_builder.ESP_SECTORS * 512 - 3))
            rfs.write_bytes(b"RUSTICFS" + bytes(iso_builder.ROOTFS_SECTORS * 512 - 8))

            iso_builder.assemble_gpt_disk(esp, rfs, out)
            report = iso_builder.verify_gpt_image(out)
            self.assertTrue(report["gpt_verified"])
            self.assertEqual(report["total_bytes"], iso_builder.TOTAL_SECTORS * 512)
            self.assertEqual(
                report["esp_lba_range"], [iso_builder.ESP_START_LBA, iso_builder.ESP_END_LBA]
            )
            self.assertEqual(
                report["rootfs_lba_range"],
                [iso_builder.ROOTFS_START_LBA, iso_builder.ROOTFS_END_LBA],
            )

            # Corrupting 1 byte in primary GPT header must fail CRC32 check.
            data = bytearray(out.read_bytes())
            data[512 + 40] ^= 0x01
            bad = root / "bad.img"
            bad.write_bytes(data)
            with self.assertRaises(ValueError):
                iso_builder.verify_gpt_image(bad)

            # Embedded RusticFS partition round-trips through rustic-mkfs fsck.
            mkfs = vfs_runner.ensure_mkfs(iso_builder.ROOT)
            real_rfs = root / "real.rfs"
            subprocess.run(
                [str(mkfs), "format", str(real_rfs), "--size-mib", str(iso_builder.ROOTFS_SIZE_MIB)],
                check=True,
                capture_output=True,
            )
            iso_builder.assemble_gpt_disk(esp, real_rfs, out)
            sliced = root / "extracted.rfs"
            with out.open("rb") as src:
                src.seek(iso_builder.ROOTFS_START_LBA * 512)
                sliced.write_bytes(src.read(iso_builder.ROOTFS_SECTORS * 512))
            fsck = subprocess.run([str(mkfs), "fsck", str(sliced)], capture_output=True, text=True)
            self.assertEqual(fsck.returncode, 0, fsck.stderr)

            # M20: Pure-Rust `rustic-mkfs install-disk` produces identical CRC32-valid UEFI GPT disk.
            rust_installed = root / "rust-installed.img"
            inst = subprocess.run(
                [
                    str(mkfs),
                    "install-disk",
                    str(rust_installed),
                    "--esp",
                    str(esp),
                    "--rootfs",
                    str(real_rfs),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(inst.returncode, 0, inst.stderr)
            self.assertIn("disk installed:", inst.stdout)
            rust_report = iso_builder.verify_gpt_image(rust_installed)
            self.assertTrue(rust_report["gpt_verified"])
            self.assertEqual(rust_report["entries_crc32"], report["entries_crc32"])


if __name__ == "__main__":
    unittest.main()
