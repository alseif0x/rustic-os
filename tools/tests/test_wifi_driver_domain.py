# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for the offline Wi-Fi Driver-Domain bundle builder (`build_wifi_driver_domain.py`)."""
import gzip
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_wifi_driver_domain as wifi_builder


def _make_synthetic_bzimage(payload_len: int = 4096) -> bytes:
    setup_sects = 4
    header = bytearray((setup_sects + 1) * 512)
    header[0x1F1] = setup_sects
    struct.pack_into("<H", header, 0x1FE, wifi_builder.BOOT_SECTOR_SIG)
    struct.pack_into("<I", header, 0x202, wifi_builder.BOOT_HDR_MAGIC)
    struct.pack_into("<H", header, 0x206, 0x020F)
    header[0x211] = 0x01
    return bytes(header) + (b"\x90" * payload_len)


def _parse_cpio_names(gz_bytes: bytes) -> dict[str, bytes]:
    raw = gzip.decompress(gz_bytes)
    pos = 0
    entries: dict[str, bytes] = {}
    while pos + 110 <= len(raw):
        magic = raw[pos : pos + 6]
        if magic != b"070701":
            raise AssertionError(f"bad cpio magic at {pos}: {magic!r}")
        filesize = int(raw[pos + 54 : pos + 62], 16)
        namesize = int(raw[pos + 94 : pos + 102], 16)
        name_start = pos + 110
        name = raw[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        data = raw[data_start:data_end]
        pos = (data_end + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = data
    return entries


class WifiDriverDomainBuilderTests(unittest.TestCase):
    def test_validate_bzimage_accepts_valid_and_rejects_corrupt(self):
        good = _make_synthetic_bzimage(2048)
        info = wifi_builder.validate_bzimage(good)
        self.assertEqual(info["protocol_version"], 0x020F)
        self.assertEqual(info["payload_bytes"], 2048)

        bad_sig = bytearray(good)
        bad_sig[0x202] ^= 0xFF
        with self.assertRaises(ValueError):
            wifi_builder.validate_bzimage(bytes(bad_sig))

        with self.assertRaises(ValueError):
            wifi_builder.validate_bzimage(b"too-short")

    def test_build_bundle_packages_intel_ax211_firmware_and_modules(self):
        with tempfile.TemporaryDirectory(prefix="rustic-wifi-domain-test-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.0-test"
            kernel.write_bytes(_make_synthetic_bzimage(8192))

            fw_dir = root / "firmware"
            intel_sub = fw_dir / "intel" / "iwlwifi"
            intel_sub.mkdir(parents=True)
            for rev in (72, 83, 86, 89):
                real_fw = intel_sub / f"iwlwifi-so-a0-gf-a0-{rev}.ucode.zst"
                real_fw.write_bytes(f"fw-rev-{rev}".encode("ascii"))
                (fw_dir / real_fw.name).symlink_to(real_fw)
            pnvm = intel_sub / "iwlwifi-so-a0-gf-a0.pnvm.zst"
            pnvm.write_bytes(b"pnvm-blob")
            (fw_dir / pnvm.name).symlink_to(pnvm)
            # Intel Alder Lake Bluetooth firmware under `intel/ibt-0040-0041*`
            bt_sfi = fw_dir / "intel" / "ibt-0040-0041.sfi.zst"
            bt_sfi.write_bytes(b"bt-sfi-blob")
            bt_ddc = fw_dir / "intel" / "ibt-0040-0041.ddc.zst"
            bt_ddc.write_bytes(b"bt-ddc-blob")
            # Unrelated firmware must be excluded under `intel-ax211` profile.
            (fw_dir / "unrelated-gpu.bin").write_bytes(b"ignore-me")

            mods_dir = root / "modules" / "6.12.0-test"
            iwl_dir = mods_dir / "kernel" / "drivers" / "net" / "wireless" / "intel" / "iwlwifi"
            (iwl_dir / "mvm").mkdir(parents=True)
            (iwl_dir / "iwlwifi.ko.zst").write_bytes(b"iwlwifi-mod")
            (iwl_dir / "mvm" / "iwlmvm.ko.zst").write_bytes(b"iwlmvm-mod")
            cfg_dir = mods_dir / "kernel" / "net" / "wireless"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "cfg80211.ko.zst").write_bytes(b"cfg80211-mod")
            bt_mod_dir = mods_dir / "kernel" / "drivers" / "bluetooth"
            bt_mod_dir.mkdir(parents=True)
            (bt_mod_dir / "btintel.ko.zst").write_bytes(b"btintel-mod")
            (bt_mod_dir / "btusb.ko.zst").write_bytes(b"btusb-mod")

            out_dir = root / "out"
            manifest = wifi_builder.build_wifi_driver_domain(
                out_dir=out_dir,
                kernel_path=kernel,
                modules_dir=mods_dir,
                firmware_dir=fw_dir,
                profile="ux3402z",
                max_versions_per_family=2,
            )

            self.assertTrue((out_dir / "bzImage").is_file())
            self.assertTrue((out_dir / "initramfs.cpio.gz").is_file())
            self.assertTrue((out_dir / "driver-domain.rpkg").is_file())
            self.assertTrue((out_dir / "manifest.json").is_file())

            # Only newest 2 `.ucode` revisions (89, 86) + `.pnvm` + Intel BT firmware should be selected.
            self.assertEqual(
                manifest["firmware_files"],
                [
                    "intel/ibt-0040-0041.ddc.zst",
                    "intel/ibt-0040-0041.sfi.zst",
                    "iwlwifi-so-a0-gf-a0-86.ucode.zst",
                    "iwlwifi-so-a0-gf-a0-89.ucode.zst",
                    "iwlwifi-so-a0-gf-a0.pnvm.zst",
                ],
            )
            self.assertEqual(len(manifest["module_files"]), 5)
            self.assertTrue(manifest["fits_128mib_live_rootfs"])

            entries = _parse_cpio_names((out_dir / "initramfs.cpio.gz").read_bytes())
            self.assertIn("init", entries)
            self.assertIn(b"RUSTIC-WIFI-DOMAIN:INIT", entries["init"])
            self.assertEqual(
                entries["lib/firmware/iwlwifi-so-a0-gf-a0-89.ucode.zst"], b"fw-rev-89"
            )
            self.assertEqual(
                entries["lib/firmware/iwlwifi-so-a0-gf-a0.pnvm.zst"], b"pnvm-blob"
            )
            self.assertEqual(
                entries["lib/firmware/intel/ibt-0040-0041.sfi.zst"], b"bt-sfi-blob"
            )
            self.assertEqual(
                entries[
                    "lib/modules/6.12.0-test/kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.zst"
                ],
                b"iwlwifi-mod",
            )
            self.assertEqual(
                entries[
                    "lib/modules/6.12.0-test/kernel/drivers/bluetooth/btusb.ko.zst"
                ],
                b"btusb-mod",
            )
            self.assertNotIn("lib/firmware/unrelated-gpu.bin", entries)

            # Verify determinism: second build produces bit-identical initramfs SHA-256.
            out_dir2 = root / "out2"
            manifest2 = wifi_builder.build_wifi_driver_domain(
                out_dir=out_dir2,
                kernel_path=kernel,
                modules_dir=mods_dir,
                firmware_dir=fw_dir,
                profile="ux3402z",
                max_versions_per_family=2,
            )
            self.assertEqual(manifest["initramfs_sha256"], manifest2["initramfs_sha256"])

            rpkg_meta = json.loads((out_dir / "driver-domain.rpkg").read_text(encoding="utf-8"))
            self.assertEqual(rpkg_meta["package"], "driver-domain")
            self.assertEqual(rpkg_meta["firmware_count"], 5)


if __name__ == "__main__":
    unittest.main()
