# SPDX-License-Identifier: Apache-2.0
"""Host unit and live OVMF Secure Boot tamper tests for `tools/secure_boot.py`:
- UEFI EFI Signature List (`.esl`) encoding/validation
- Offline `0o600` `PK`/`KEK`/`db` key generation and boot manifests
- Limine BLAKE2b-512 `limine.conf` sealing & `++CONFIG_B2SUM_SIGNATURE++` enrollment
- Real `sbsign`/`sbverify` PE signing and tamper rejection
- End-to-end 4-case OVMF UEFI Secure Boot negative tamper suite (rejects unsigned EFI,
  boots authentic sealed chain, rejects tampered `kernel.elf`, rejects tampered `limine.conf`)."""
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import secure_boot  # noqa: E402


def _find_built_kernel() -> Path | None:
    candidates = [
        ROOT / "target/x86_64-unknown-none/release/rustic-os",
        *sorted((ROOT / "artifacts/images").glob("*/kernel.elf")),
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


class SecureBootTests(unittest.TestCase):
    def test_esl_roundtrip_and_corruption_rejection(self):
        cert = b"\x30\x82\x01\x0a" + bytes(range(64))
        owner = uuid.UUID("11223344-5566-7788-99aa-bbccddeeff00")
        esl = secure_boot.build_x509_esl(cert, owner_guid=owner)
        parsed = secure_boot.parse_x509_esl(esl)
        self.assertEqual(parsed, [(owner, cert)])

        with self.assertRaises(ValueError):
            secure_boot.parse_x509_esl(b"")
        with self.assertRaises(ValueError):
            secure_boot.parse_x509_esl(esl[:-3])
        wrong_guid = bytearray(esl)
        wrong_guid[0] ^= 0xFF
        with self.assertRaises(ValueError):
            secure_boot.parse_x509_esl(bytes(wrong_guid))

    def test_seal_limine_config_pins_all_paths_and_rejects_unverifiable_uris(self):
        with tempfile.TemporaryDirectory(prefix="rustic-sb-conf-") as tmp:
            esp = Path(tmp)
            (esp / "boot/slot-a").mkdir(parents=True)
            (esp / "boot/slot-b").mkdir(parents=True)
            (esp / "boot/slot-a/kernel.elf").write_bytes(b"KERNEL-SLOT-A")
            (esp / "boot/slot-b/kernel.elf").write_bytes(b"KERNEL-SLOT-B")
            (esp / "boot/initrd.img").write_bytes(b"INITRD-PAYLOAD")

            raw_conf = (
                "timeout: 0\n"
                "/RusticOS Slot A\n"
                "    protocol: limine\n"
                "    path: boot():/boot/slot-a/kernel.elf\n"
                "    module_path: boot():/boot/initrd.img\n"
                "/RusticOS Slot B\n"
                "    protocol: limine\n"
                "    path: boot():/boot/slot-b/kernel.elf#0000\n"
            )
            sealed, assets = secure_boot.seal_limine_config(raw_conf, esp)
            h_a = secure_boot.blake2b512_bytes(b"KERNEL-SLOT-A")
            h_b = secure_boot.blake2b512_bytes(b"KERNEL-SLOT-B")
            h_m = secure_boot.blake2b512_bytes(b"INITRD-PAYLOAD")
            self.assertIn(f"    path: boot():/boot/slot-a/kernel.elf#{h_a}", sealed)
            self.assertIn(f"    module_path: boot():/boot/initrd.img#{h_m}", sealed)
            self.assertIn(f"    path: boot():/boot/slot-b/kernel.elf#{h_b}", sealed)
            self.assertEqual(len(assets), 3)

            # Traversal, missing assets, external URIs, and empty configs MUST fail closed.
            with self.assertRaises(ValueError):
                secure_boot.seal_limine_config("    path: boot():/../../etc/passwd\n", esp)
            with self.assertRaises(ValueError):
                secure_boot.seal_limine_config("    path: tftp://10.0.0.1/kernel.elf\n", esp)
            with self.assertRaises(FileNotFoundError):
                secure_boot.seal_limine_config("    path: boot():/boot/missing.elf\n", esp)
            with self.assertRaises(ValueError):
                secure_boot.seal_limine_config("timeout: 0\nserial: yes\n", esp)

    def test_enroll_limine_config_patches_exact_signature_slot_and_rejects_zeros(self):
        with tempfile.TemporaryDirectory(prefix="rustic-sb-enroll-") as tmp:
            p = Path(tmp)
            fake_efi = p / "BOOTX64.EFI"
            fake_efi.write_bytes(
                b"\x4d\x5a" + b"\x00" * 32 + secure_boot.LIMINE_CONFIG_B2SUM_SIGNATURE + b"0" * 128 + b"END"
            )
            digest = secure_boot.blake2b512_bytes(b"sealed-config")
            out_efi = p / "BOOTX64.enrolled.EFI"
            res = secure_boot.enroll_limine_config(fake_efi, out_efi, digest)
            self.assertEqual(res["enrolled_config_blake2b"], digest)
            self.assertEqual(secure_boot.read_enrolled_config_hash(out_efi), digest)

            # All-zero reset hash MUST be refused by default.
            with self.assertRaises(ValueError):
                secure_boot.enroll_limine_config(fake_efi, out_efi, "0" * 128)
            # Wrong length or non-hex MUST fail.
            with self.assertRaises(ValueError):
                secure_boot.enroll_limine_config(fake_efi, out_efi, "ab" * 32)

    def test_keygen_creates_0600_keys_valid_esls_and_boot_manifest(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        with tempfile.TemporaryDirectory(prefix="rustic-sb-test-") as tmp:
            out_dir = Path(tmp) / "keys"
            summary = secure_boot.generate_secure_boot_keys(out_dir, cn_prefix="RusticTest")
            self.assertEqual(summary["schema"], "rustic-secure-boot-keys-v1")
            for role in ("PK", "KEK", "db"):
                key_path = Path(summary["keys"][role]["key"])
                esl_path = Path(summary["keys"][role]["esl"])
                der_path = Path(summary["keys"][role]["der"])
                self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
                parsed = secure_boot.parse_x509_esl(esl_path.read_bytes())
                self.assertEqual(len(parsed), 1)
                self.assertEqual(parsed[0][1], der_path.read_bytes())

            manifest_path = Path(tmp) / "boot-manifest.json"
            manifest = secure_boot.build_boot_manifest(
                [Path(summary["keys"]["db"]["crt"]), Path(summary["keys"]["db"]["esl"])],
                manifest_path,
            )
            self.assertEqual(manifest["schema"], "rustic-boot-manifest-v2")
            self.assertEqual(len(manifest["artifacts"]), 2)
            self.assertEqual(len(manifest["artifacts"][0]["blake2b512"]), 128)

    def test_seal_esp_enrolls_config_and_signs_real_limine_bootx64_efi(self):
        limine_tar = ROOT / ".cache/limine-12.8.0-binary.tar.gz"
        if not (
            shutil.which("openssl")
            and shutil.which("sbsign")
            and shutil.which("sbverify")
            and shutil.which("sbattach")
        ):
            self.skipTest("openssl/sbsign/sbverify/sbattach not all installed")
        if not limine_tar.is_file():
            self.skipTest("cached Limine tarball absent")

        with tempfile.TemporaryDirectory(prefix="rustic-sb-sign-") as tmp:
            tmp_path = Path(tmp)
            keys_a = secure_boot.generate_secure_boot_keys(tmp_path / "keys-a", cn_prefix="RusticA")
            keys_b = secure_boot.generate_secure_boot_keys(tmp_path / "keys-b", cn_prefix="RusticB")

            esp = tmp_path / "esp"
            (esp / "EFI/BOOT").mkdir(parents=True)
            with tarfile.open(limine_tar, "r:gz") as tar:
                member = next(m for m in tar.getmembers() if m.name.endswith("/BOOTX64.EFI"))
                (esp / "EFI/BOOT/BOOTX64.EFI").write_bytes(tar.extractfile(member).read())
            (esp / "kernel.elf").write_bytes(b"\x7fELFdummy-kernel-payload-v1")
            (esp / "limine.conf").write_text(
                "timeout: 0\n/RusticOS\n    protocol: limine\n    path: boot():/kernel.elf\n",
                encoding="utf-8",
            )

            manifest_path = tmp_path / "boot-manifest.json"
            res = secure_boot.seal_and_sign_esp(
                Path(keys_a["keys"]["db"]["key"]),
                Path(keys_a["keys"]["db"]["crt"]),
                esp,
                out_manifest=manifest_path,
            )
            efi_signed = esp / "EFI/BOOT/BOOTX64.EFI"
            self.assertEqual(
                secure_boot.read_enrolled_config_hash(efi_signed),
                res["config_blake2b"],
            )
            self.assertEqual(
                res["config_blake2b"],
                secure_boot.blake2b512_file(esp / "limine.conf"),
            )
            self.assertEqual(res["signed_efis"][0]["previous_signatures_stripped"], 0)
            self.assertTrue(secure_boot.verify_efi(Path(keys_a["keys"]["db"]["crt"]), efi_signed))
            self.assertFalse(secure_boot.verify_efi(Path(keys_b["keys"]["db"]["crt"]), efi_signed))

            # Updating kernel.elf and re-running seal_and_sign_esp MUST strip the old signature,
            # enroll the new limine.conf digest, re-sign cleanly, and pass sbverify!
            (esp / "kernel.elf").write_bytes(b"\x7fELFdummy-kernel-payload-v2-updated")
            res2 = secure_boot.seal_and_sign_esp(
                Path(keys_a["keys"]["db"]["key"]),
                Path(keys_a["keys"]["db"]["crt"]),
                esp,
                out_manifest=manifest_path,
            )
            self.assertNotEqual(res2["config_blake2b"], res["config_blake2b"])
            self.assertEqual(res2["signed_efis"][0]["previous_signatures_stripped"], 1)
            self.assertEqual(
                secure_boot.read_enrolled_config_hash(efi_signed),
                res2["config_blake2b"],
            )
            self.assertTrue(secure_boot.verify_efi(Path(keys_a["keys"]["db"]["crt"]), efi_signed))

            # Failed re-seal (e.g., mismatched key/cert or missing key) MUST leave ESP untouched!
            conf_snapshot = (esp / "limine.conf").read_bytes()
            efi_snapshot = efi_signed.read_bytes()
            (esp / "kernel.elf").write_bytes(b"\x7fELFdummy-kernel-payload-v3-failed")
            with self.assertRaises(Exception):
                secure_boot.seal_and_sign_esp(
                    Path(keys_b["keys"]["db"]["key"]),
                    Path(keys_a["keys"]["db"]["crt"]),
                    esp,
                )
            self.assertEqual((esp / "limine.conf").read_bytes(), conf_snapshot)
            self.assertEqual(efi_signed.read_bytes(), efi_snapshot)
            self.assertTrue(secure_boot.verify_efi(Path(keys_a["keys"]["db"]["crt"]), efi_signed))

            tampered = tmp_path / "BOOTX64.tampered.EFI"
            raw = bytearray(efi_signed.read_bytes())
            raw[1024] ^= 0xFF
            tampered.write_bytes(bytes(raw))
            self.assertFalse(secure_boot.verify_efi(Path(keys_a["keys"]["db"]["crt"]), tampered))

    def test_ovmf_secure_boot_rejects_unsigned_tampered_kernel_and_tampered_config(self):
        limine_tar = ROOT / ".cache/limine-12.8.0-binary.tar.gz"
        kernel_elf = _find_built_kernel()
        ovmf_code = Path("/usr/share/OVMF/OVMF_CODE_4M.snakeoil.fd")
        ovmf_vars = Path("/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd")
        snake_key = Path("/usr/share/ovmf/PkKek-1-snakeoil.key")
        snake_cert = Path("/usr/share/ovmf/PkKek-1-snakeoil.pem")

        required_tools = ("qemu-system-x86_64", "sbsign", "sbverify", "sbattach", "mformat", "mmd", "mcopy")
        if any(not shutil.which(t) for t in required_tools):
            self.skipTest("QEMU/sbsigntool/mtools not all installed")
        if not all(p.is_file() for p in (limine_tar, ovmf_code, ovmf_vars, snake_key, snake_cert)):
            self.skipTest("OVMF snakeoil Secure Boot firmware/keys or Limine tarball absent")
        if kernel_elf is None:
            self.skipTest("built kernel.elf not present yet")

        with tempfile.TemporaryDirectory(prefix="rustic-sb-ovmf-test-") as tmp:
            limine_efi = Path(tmp) / "BOOTX64.EFI"
            with tarfile.open(limine_tar, "r:gz") as tar:
                member = next(m for m in tar.getmembers() if m.name.endswith("/BOOTX64.EFI"))
                limine_efi.write_bytes(tar.extractfile(member).read())

            report = secure_boot.verify_ovmf_secure_boot_chain(
                kernel_elf,
                limine_efi,
                snake_key,
                snake_cert,
                ovmf_code=ovmf_code,
                ovmf_vars=ovmf_vars,
                timeout_s=10.0,
            )
            self.assertTrue(report["unsigned_efi_rejected"], report)
            self.assertTrue(report["signed_authentic_kernel_boots"], report)
            self.assertTrue(report["tampered_kernel_rejected"], report)
            self.assertTrue(report["tampered_config_rejected"], report)
            self.assertTrue(report["resealed_kernel_boots"], report)
            self.assertTrue(report["failed_reseal_preserved_esp"], report)
            self.assertTrue(report["ok"], report)

    def test_append_sbat_pe32plus_and_shim_mok_iso_sealing(self):
        import struct
        import boot

        parser = boot.build_parser()
        parsed = parser.parse_args(
            ["iso", "--secure-boot-keys", "/tmp/sb-keys", "--shim-dir", "/tmp/shim"]
        )
        self.assertEqual(parsed.secure_boot_keys, "/tmp/sb-keys")
        self.assertEqual(parsed.shim_dir, "/tmp/shim")

        limine_tar = ROOT / ".cache/limine-12.8.0-binary.tar.gz"
        if not limine_tar.is_file():
            self.skipTest("Limine tarball absent")
        with tarfile.open(limine_tar, "r:gz") as tar:
            member = next(m for m in tar.getmembers() if m.name.endswith("/BOOTX64.EFI"))
            raw_efi = tar.extractfile(member).read()

        patched = secure_boot.append_sbat_pe32plus(raw_efi)
        self.assertGreater(len(patched), len(raw_efi))
        self.assertIn(b"limine,1,Limine", patched)
        # Idempotent if `.sbat` section already exists.
        self.assertEqual(secure_boot.append_sbat_pe32plus(patched), patched)

        # Verify PE32+ SizeOfImage increased cleanly past original SizeOfImage.
        pe_off = struct.unpack_from("<I", raw_efi, 0x3C)[0]
        orig_sz = struct.unpack_from("<I", raw_efi, pe_off + 24 + 56)[0]
        new_sz = struct.unpack_from("<I", patched, pe_off + 24 + 56)[0]
        self.assertGreater(new_sz, orig_sz)

        # Reject invalid non-PE inputs cleanly.
        with self.assertRaises(ValueError):
            secure_boot.append_sbat_pe32plus(b"not-a-pe-file")

        required_tools = ("openssl", "sbsign", "sbverify", "sbattach", "mformat", "mmd", "mcopy")
        if any(not shutil.which(t) for t in required_tools):
            self.skipTest("openssl/sbsigntool/mtools not installed")

        with tempfile.TemporaryDirectory(prefix="rustic-shim-mok-test-") as tmp:
            root = Path(tmp)
            keys = root / "keys"
            secure_boot.generate_secure_boot_keys(keys, cn_prefix="RusticOS Test MOK")
            shim_dir = root / "shim"
            shim_dir.mkdir()
            (shim_dir / "shimx64.efi.signed").write_bytes(b"FAKE_MS_SIGNED_SHIM")
            (shim_dir / "mmx64.efi").write_bytes(b"FAKE_MOK_MANAGER")

            iso_root = root / "iso_root"
            for sub in ("EFI/BOOT", "boot/limine", "live"):
                (iso_root / sub).mkdir(parents=True)
            (iso_root / "EFI/BOOT/BOOTX64.EFI").write_bytes(raw_efi)
            (iso_root / "boot/kernel.elf").write_bytes(b"\x7fELF" + b"\x00" * 4096)
            (iso_root / "live/rootfs.rfs").write_bytes(b"RUSTICFS" + b"\x00" * 4096)
            conf = (
                "timeout: 1\nserial: yes\n\n/RusticOS Live\n"
                "    protocol: limine\n"
                "    path: boot():/boot/kernel.elf\n"
                "    module_path: boot():/live/rootfs.rfs\n"
            )
            (iso_root / "limine.conf").write_text(conf, encoding="utf-8")
            (iso_root / "boot/limine/limine.conf").write_text(conf, encoding="utf-8")

            meta = secure_boot.seal_iso_with_shim_mok(iso_root, keys, shim_dir=shim_dir)
            self.assertEqual(meta["mode"], "shim-mok")
            self.assertEqual((iso_root / "EFI/BOOT/BOOTX64.EFI").read_bytes(), b"FAKE_MS_SIGNED_SHIM")
            self.assertEqual((iso_root / "EFI/BOOT/mmx64.efi").read_bytes(), b"FAKE_MOK_MANAGER")
            self.assertTrue((iso_root / "RUSTICOS-MOK.cer").is_file())
            self.assertTrue((iso_root / "boot/limine/efi-boot.img").is_file())
            self.assertTrue(secure_boot.verify_efi(keys / "db.crt", iso_root / "EFI/BOOT/grubx64.efi"))
            self.assertEqual(
                secure_boot.read_enrolled_config_hash(iso_root / "EFI/BOOT/grubx64.efi"),
                meta["config_blake2b"],
            )
            self.assertIn("boot():/boot/kernel.elf", meta["sealed_assets"])
            self.assertIn("boot():/live/rootfs.rfs", meta["sealed_assets"])


if __name__ == "__main__":
    unittest.main()
