# SPDX-License-Identifier: Apache-2.0
"""End-to-end test for the standalone External RusticOS App SDK (`sdk-template/` + `rustic_sdk_cli.py`)."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import rustic_sdk_cli  # noqa: E402
from boot_support import net_runner  # noqa: E402

TEST_SEED_HEX = "22" * 32


class ExternalSdkCliTests(unittest.TestCase):
    def test_scaffold_build_pack_verify_and_reject_tamper_outside_monorepo(self):
        with tempfile.TemporaryDirectory(prefix="rustic-ext-sdk-") as tmp:
            tmp_root = Path(tmp)
            app_dir = tmp_root / "hello-ext"
            pkg_out = tmp_root / "hello-ext.rpkg"
            pub_out = tmp_root / "hello-ext.pub"

            # 1. Scaffold standalone project completely outside the RusticOS monorepo.
            rustic_sdk_cli.cmd_new("hello-ext", app_dir)
            self.assertTrue((app_dir / "Cargo.toml").is_file())
            self.assertTrue((app_dir / "linker.ld").is_file())
            self.assertTrue((app_dir / "src/main.rs").is_file())

            # 2. Build & sign into an Ed25519-signed RUSTPKG1 archive.
            rustic_sdk_cli.cmd_pack(app_dir, "0.1.0", TEST_SEED_HEX, pkg_out, pub_out)
            self.assertTrue(pkg_out.is_file())
            self.assertEqual(pub_out.stat().st_size, 32)
            self.assertTrue(pkg_out.read_bytes().startswith(b"RUSTPKG1"))

            # 3. Verify valid signature & SHA-256 payload digest.
            out = rustic_sdk_cli.cmd_verify(pkg_out, pub_out)
            self.assertIn("package verified: name=hello-ext version=0.1.0 files=1", out)

            # 4. Flip 1 bit in Ed25519 signature -> must fail closed.
            tampered = tmp_root / "tampered.rpkg"
            tampered.write_bytes(net_runner.tamper_rpkg_signature(pkg_out.read_bytes()))
            with self.assertRaises(RuntimeError):
                rustic_sdk_cli.cmd_verify(tampered, pub_out)

            # 5. Package & verify a WebAssembly 1.0 module into a signed .rpkg.
            wasm_file = tmp_root / "mini.wasm"
            wasm_file.write_bytes(b"\x00asm\x01\x00\x00\x00")
            wasm_pkg = tmp_root / "mini-wasm.rpkg"
            rustic_sdk_cli.cmd_pack_wasm("mini-wasm", wasm_file, "1.0.0", TEST_SEED_HEX, wasm_pkg)
            w_out = rustic_sdk_cli.cmd_verify(wasm_pkg, pub_out)
            self.assertIn("package verified: name=mini-wasm version=1.0.0 files=1", w_out)


if __name__ == "__main__":
    unittest.main()
