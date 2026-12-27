# SPDX-License-Identifier: Apache-2.0
"""Host verification tests for the M73 Ed25519-signed `rcc-toolchain.rpkg` package."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT), str(ROOT / "tools")):
    if p not in sys.path:
        sys.path.insert(0, p)

from tools import build_rcc_rpkg
from tools.boot_support import vfs_runner


class RccToolchainPackageTests(unittest.TestCase):
    def test_signed_rcc_toolchain_package_builds_and_verifies(self):
        if not (shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")):
            self.skipTest("no host C compiler available for c11-smoke.elf")

        with tempfile.TemporaryDirectory(prefix="rustic-test-rcc-pkg-") as tmp:
            rpkg, pub = build_rcc_rpkg.build_rcc_rpkg(Path(tmp), version="5.0.0")
            self.assertTrue(rpkg.is_file())
            self.assertTrue(pub.is_file())
            self.assertGreater(rpkg.stat().st_size, 4096)
            seed_file = Path(tmp) / ".rcc-toolchain-signing.key"
            self.assertTrue(seed_file.is_file())
            self.assertEqual(os.stat(seed_file).st_mode & 0o777, 0o600)
            self.assertNotEqual(seed_file.read_text(encoding="utf-8").strip(), "73" * 32)

            mkfs = vfs_runner.ensure_mkfs(ROOT)
            verified = subprocess.run(
                [str(mkfs), "pkg-verify", str(rpkg), "--pubkey", str(pub)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertIn("rcc-toolchain", verified.stdout)

            # Tampering one byte inside the signed archive must fail Ed25519 verification.
            tampered = Path(tmp) / "tampered.rpkg"
            raw = bytearray(rpkg.read_bytes())
            raw[-1] ^= 0xFF
            tampered.write_bytes(raw)
            bad = subprocess.run(
                [str(mkfs), "pkg-verify", str(tampered), "--pubkey", str(pub)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
