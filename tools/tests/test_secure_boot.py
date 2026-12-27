# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for `tools/secure_boot.py` (Custom UEFI Secure Boot keygen,
UEFI EFI Signature List encoding/validation, and real `sbsign`/`sbverify` PE signing)."""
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


class SecureBootTests(unittest.TestCase):
    def test_esl_roundtrip_and_corruption_rejection(self):
        cert = b"\x30\x82\x01\x0a" + bytes(range(64))
        owner = uuid.UUID("11223344-5566-7788-99aa-bbccddeeff00")
        esl = secure_boot.build_x509_esl(cert, owner_guid=owner)
        parsed = secure_boot.parse_x509_esl(esl)
        self.assertEqual(parsed, [(owner, cert)])

        # Truncated, empty, and wrong-GUID ESL blobs MUST be rejected.
        with self.assertRaises(ValueError):
            secure_boot.parse_x509_esl(b"")
        with self.assertRaises(ValueError):
            secure_boot.parse_x509_esl(esl[:-3])
        wrong_guid = bytearray(esl)
        wrong_guid[0] ^= 0xFF
        with self.assertRaises(ValueError):
            secure_boot.parse_x509_esl(bytes(wrong_guid))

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
            self.assertEqual(manifest["schema"], "rustic-boot-manifest-v1")
            self.assertEqual(len(manifest["artifacts"]), 2)

    def test_sign_and_verify_real_limine_bootx64_efi_when_sbsign_available(self):
        limine_tar = ROOT / ".cache/limine-12.8.0-binary.tar.gz"
        if not (shutil.which("openssl") and shutil.which("sbsign") and shutil.which("sbverify")):
            self.skipTest("openssl/sbsign/sbverify not all installed")
        if not limine_tar.is_file():
            self.skipTest("cached Limine tarball absent")

        with tempfile.TemporaryDirectory(prefix="rustic-sb-sign-") as tmp:
            tmp_path = Path(tmp)
            keys_a = secure_boot.generate_secure_boot_keys(tmp_path / "keys-a", cn_prefix="RusticA")
            keys_b = secure_boot.generate_secure_boot_keys(tmp_path / "keys-b", cn_prefix="RusticB")

            efi_in = tmp_path / "BOOTX64.EFI"
            with tarfile.open(limine_tar, "r:gz") as tar:
                member = next(m for m in tar.getmembers() if m.name.endswith("/BOOTX64.EFI"))
                efi_in.write_bytes(tar.extractfile(member).read())

            efi_signed = tmp_path / "BOOTX64.signed.EFI"
            res = secure_boot.sign_efi(
                Path(keys_a["keys"]["db"]["key"]),
                Path(keys_a["keys"]["db"]["crt"]),
                efi_in,
                efi_signed,
            )
            self.assertTrue(res["verified"])
            self.assertNotEqual(res["input_sha256"], res["signed_sha256"])

            # Valid cert verifies; wrong cert fails; tampered signed EFI fails!
            self.assertTrue(
                secure_boot.verify_efi(Path(keys_a["keys"]["db"]["crt"]), efi_signed)
            )
            self.assertFalse(
                secure_boot.verify_efi(Path(keys_b["keys"]["db"]["crt"]), efi_signed)
            )
            tampered = tmp_path / "BOOTX64.tampered.EFI"
            raw = bytearray(efi_signed.read_bytes())
            raw[1024] ^= 0xFF
            tampered.write_bytes(bytes(raw))
            self.assertFalse(
                secure_boot.verify_efi(Path(keys_a["keys"]["db"]["crt"]), tampered)
            )


if __name__ == "__main__":
    unittest.main()
