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

            dyn_report = iso_builder.verify_gpt_disk_dynamic(rust_installed)
            self.assertTrue(dyn_report["gpt_verified"])
            self.assertEqual(dyn_report["entries_crc32"], report["entries_crc32"])

    def test_verify_bootable_iso_and_vm_installer_args(self):
        from boot_support import vm_installer

        with tempfile.TemporaryDirectory(prefix="rustic-iso-meta-") as tmp:
            iso = Path(tmp) / "fake.iso"
            blob = bytearray(64 * 1024)
            blob[16 * 2048 : 16 * 2048 + 6] = b"\x01CD001"
            blob[16 * 2048 + 40 : 16 * 2048 + 53] = b"RUSTICOS_LIVE"
            blob[17 * 2048 : 17 * 2048 + 6] = b"\x00CD001"
            blob[17 * 2048 + 7 : 17 * 2048 + 30] = b"EL TORITO SPECIFICATION"
            iso.write_bytes(blob)
            info = iso_builder.verify_bootable_iso(iso)
            self.assertTrue(info["iso9660_verified"])
            self.assertTrue(info["el_torito_verified"])
            self.assertEqual(info["volume_id"], "RUSTICOS_LIVE")

            # Corrupting El Torito descriptor must fail verification.
            blob[17 * 2048 + 10] ^= 0xFF
            bad = Path(tmp) / "bad.iso"
            bad.write_bytes(blob)
            with self.assertRaises(ValueError):
                iso_builder.verify_bootable_iso(bad)

        ahci_args = vm_installer.target_disk_qemu_args("/tmp/disk.raw", bus="ahci", bootindex=2)
        self.assertIn("ide-hd,drive=hd0,bus=ide.1,bootindex=2", ahci_args)
        nvme_args = vm_installer.target_disk_qemu_args("/tmp/disk.raw", bus="nvme", bootindex=1)
        self.assertIn("nvme,serial=rusticpc0,drive=hd0,bootindex=1", nvme_args)
        nvme2_args = vm_installer.target_disk_qemu_args(
            "/tmp/disk2.raw", bus="nvme", bootindex=3, index=1
        )
        self.assertIn("nvme,serial=rusticpc1,drive=hd1,bootindex=3", nvme2_args)
        cd_args = vm_installer.cdrom_qemu_args("/tmp/rustic-os.iso", bootindex=1)
        self.assertIn("ide-cd,drive=cd0,bus=ide.0,bootindex=1", cd_args)
        self.assertIn("apps=install-gui", iso_builder.LIVE_AUTOSTART_CFG)

    def test_wifi_domain_staging_and_dynamic_live_rootfs_sizing(self):
        import boot

        parser = boot.build_parser()
        parsed = parser.parse_args(["iso", "--wifi-domain", "/tmp/wifi-bundle"])
        self.assertEqual(parsed.wifi_domain, "/tmp/wifi-bundle")

        with tempfile.TemporaryDirectory(prefix="rustic-wifi-stage-") as tmp:
            root = Path(tmp)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "bzImage").write_bytes(b"B" * (2 * 1024 * 1024))
            (bundle / "initramfs.cpio.gz").write_bytes(b"I" * (1 * 1024 * 1024))
            (bundle / "driver-domain.rpkg").write_text('{"package":"driver-domain"}\n', encoding="utf-8")

            staging = root / "staging"
            staging.mkdir()
            staged = iso_builder._stage_wifi_domain_bundle(bundle, staging)
            self.assertIn("bzImage", staged)
            self.assertIn("initramfs.cpio.gz", staged)
            self.assertIn("driver-domain.rpkg", staged)
            self.assertTrue((staging / "var/pkg/bzImage").is_file())
            self.assertTrue((staging / "var/pkg/initramfs.cpio.gz").is_file())

            # Small staged tree stays at 16 MiB default; larger payload grows smoothly up to 120 MiB.
            self.assertEqual(iso_builder._compute_live_rootfs_size_mib(staging), 16)
            (staging / "var/pkg/bzImage").write_bytes(b"Z" * (24 * 1024 * 1024))
            sized = iso_builder._compute_live_rootfs_size_mib(staging)
            self.assertGreaterEqual(sized, 38)
            self.assertLessEqual(sized, iso_builder.MAX_LIVE_ROOTFS_SIZE_MIB)

            # Missing bzImage must fail fast.
            empty_bundle = root / "empty"
            empty_bundle.mkdir()
            with self.assertRaises(FileNotFoundError):
                iso_builder._stage_wifi_domain_bundle(empty_bundle, staging)

    def test_seed_ota_trust_and_config_stages_pub_conf_and_ca_without_private_keys(self):
        import image_profiles
        import ota_server

        with tempfile.TemporaryDirectory(prefix="rustic-iso-ota-") as tmp:
            root = Path(tmp)
            keys_dir = root / "ota-keys"
            ota_server.init_ota_keys(keys_dir, bind_ip="192.168.1.77")

            staging = root / "staging"
            staging.mkdir()
            base_ca = (
                "-----BEGIN CERTIFICATE-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestbasecert\n"
                "-----END CERTIFICATE-----\n"
            )
            meta = iso_builder._seed_ota_trust_and_config(
                staging,
                base_ca,
                ota_keys_dir=keys_dir,
                lan_ip="192.168.1.77",
            )
            self.assertTrue(meta["trusted_pub_seeded"])
            self.assertTrue(meta["ota_ca_appended"])
            self.assertLessEqual(meta["ca_bundle_bytes"], iso_builder.MAX_OTA_CA_BUNDLE_BYTES)

            trusted_pub = staging / "etc/pkg/trusted.pub"
            self.assertTrue(trusted_pub.is_file())
            self.assertEqual(trusted_pub.read_bytes(), (keys_dir / "ota-trusted.pub").read_bytes())

            ota_conf = (staging / "etc/pkg/ota.conf").read_text(encoding="utf-8")
            self.assertIn("channel=public\n", ota_conf)
            self.assertIn(
                "repo_url=https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig\n",
                ota_conf,
            )
            self.assertIn("lan_url=https://ota.rustic.local:8443/repo/index.sig\n", ota_conf)
            self.assertIn("lan_ip=192.168.1.77\n", ota_conf)
            self.assertIn("auto_check=1\n", ota_conf)
            self.assertIn("auto_confirm=1\n", ota_conf)

            ca_bundle = (staging / "etc/ssl/ca-bundle.pem").read_text(encoding="utf-8")
            self.assertIn("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestbasecert", ca_bundle)
            self.assertIn((keys_dir / "ota-ca.pem").read_text(encoding="utf-8").strip(), ca_bundle)
            self.assertLessEqual(len(ca_bundle.encode("utf-8")), 120_000)

            # No private key files may ever be staged, and secret hygiene scanner must pass clean.
            staged_names = [p.name for p in staging.rglob("*") if p.is_file()]
            self.assertFalse(any(name.endswith(".key") for name in staged_names))
            scan = image_profiles.scan_staging_for_secrets(staging, strict=True)
            self.assertTrue(scan["clean"])


if __name__ == "__main__":
    unittest.main()
