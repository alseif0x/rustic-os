# SPDX-License-Identifier: Apache-2.0
"""Host integration tests for M57 External App SDK v2 (`rustic-pkg-sdk`):
scaffolding, building, `.app` manifest generation, Ed25519 signing, tamper rejection,
and signed self-hosted remote catalog (`repo-index`) for `wasm-rust`, `c11`, and `c11-gui`
completely outside the RusticOS monorepo."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import rustic_pkg_sdk  # noqa: E402
import rustic_sdk_cli  # noqa: E402
from boot_support import net_runner  # noqa: E402

TEST_SEED_HEX = "57" * 32


class M57ExternalSdkV2Tests(unittest.TestCase):
    def test_c11_cli_c11_gui_and_wasm_rust_external_build_pack_and_repo_index(self) -> None:
        has_cc = bool(shutil.which("gcc") or shutil.which("clang"))
        has_wasm_target = False
        try:
            installed = subprocess.check_output(
                ["rustup", "target", "list", "--installed"], text=True
            )
            has_wasm_target = "wasm32-wasip1" in installed.splitlines()
        except OSError:
            has_wasm_target = False

        with tempfile.TemporaryDirectory(prefix="rustic-sdk-v2-") as tmp:
            tmp_root = Path(tmp)
            repo_dir = tmp_root / "repo"
            repo_dir.mkdir()
            pub_path = repo_dir / "trusted.pub"
            expected_pkgs: list[str] = []

            if has_wasm_target:
                wasm_dir = tmp_root / "ext-wasi"
                rustic_pkg_sdk.cmd_new(
                    "ext-wasi",
                    wasm_dir,
                    template="wasm-rust",
                    title="External WASI App",
                    version="1.0.0",
                )
                self.assertTrue((wasm_dir / "rustic-app.toml").is_file())
                wasm_rpkg = repo_dir / "ext-wasi.rpkg"
                rustic_pkg_sdk.cmd_pack(
                    wasm_dir,
                    seed_hex=TEST_SEED_HEX,
                    out_path=wasm_rpkg,
                    pubkey_out=pub_path,
                )
                info = rustic_pkg_sdk.inspect_rpkg(wasm_rpkg)
                self.assertEqual(info["name"], "ext-wasi")
                self.assertEqual(info["version"], "1.0.0")
                paths = [f["path"] for f in info["files"]]
                self.assertIn("/apps/ext-wasi.wasm", paths)
                self.assertIn("/apps/ext-wasi.app", paths)
                out = rustic_sdk_cli.cmd_verify(wasm_rpkg, pub_path)
                self.assertIn("package verified: name=ext-wasi version=1.0.0 files=2", out)
                expected_pkgs.append("ext-wasi")

            if has_cc:
                for name, tmpl in (("ext-c11", "c11"), ("ext-gui", "c11-gui")):
                    app_dir = tmp_root / name
                    rustic_pkg_sdk.cmd_new(
                        name,
                        app_dir,
                        template=tmpl,
                        title=f"External {tmpl.upper()}",
                        version="1.2.0",
                    )
                    rpkg = repo_dir / f"{name}.rpkg"
                    rustic_pkg_sdk.cmd_pack(
                        app_dir,
                        seed_hex=TEST_SEED_HEX,
                        out_path=rpkg,
                        pubkey_out=pub_path,
                    )
                    info = rustic_pkg_sdk.inspect_rpkg(rpkg)
                    self.assertEqual(info["name"], name)
                    self.assertEqual(info["version"], "1.2.0")
                    paths = [f["path"] for f in info["files"]]
                    self.assertIn(f"/apps/{name}.elf", paths)
                    self.assertIn(f"/apps/{name}.app", paths)
                    out = rustic_sdk_cli.cmd_verify(rpkg, pub_path)
                    self.assertIn(f"package verified: name={name} version=1.2.0 files=2", out)
                    expected_pkgs.append(name)

            self.assertTrue(expected_pkgs, "at least one external toolchain must be available")

            # Verify tampering fails closed.
            first_rpkg = repo_dir / f"{expected_pkgs[0]}.rpkg"
            tampered = tmp_root / "tampered.rpkg"
            tampered.write_bytes(net_runner.tamper_rpkg_signature(first_rpkg.read_bytes()))
            with self.assertRaises(RuntimeError):
                rustic_sdk_cli.cmd_verify(tampered, pub_path)

            # Generate signed remote repository index + catalog.json.
            idx_path = rustic_pkg_sdk.cmd_repo_index(
                repo_dir,
                seed_hex=TEST_SEED_HEX,
                channel="stable",
                url_prefix="/repo",
                pubkey_out=pub_path,
            )
            self.assertTrue(idx_path.is_file())
            idx_text = idx_path.read_text(encoding="utf-8")
            self.assertIn("RUSTREPO1", idx_text)
            self.assertIn("channel=stable", idx_text)
            for pkg_name in expected_pkgs:
                self.assertIn(f"entry={pkg_name}|", idx_text)

            catalog = json.loads((repo_dir / "catalog.json").read_text(encoding="utf-8"))
            self.assertEqual(catalog["schema"], "rustic-pkg-catalog/v1")
            self.assertEqual(
                sorted(p["name"] for p in catalog["packages"]),
                sorted(expected_pkgs),
            )

    def test_manifest_generator_rejects_path_traversal(self) -> None:
        m = rustic_pkg_sdk.render_app_manifest(
            title="Demo",
            exec_path="/apps/demo.elf",
            description="Test app",
            keywords="demo test",
        )
        self.assertIn("name=Demo\n", m)
        self.assertIn("exec=/apps/demo.elf\n", m)
        with self.assertRaises(ValueError):
            rustic_pkg_sdk.render_app_manifest(
                title="Bad",
                exec_path="/apps/../etc/passwd",
                description="bad",
                keywords="bad",
            )

    def test_ephemeral_csprng_seed_and_seed_file_resolution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rustic-sdk-seed-") as tmp:
            root = Path(tmp)
            s1, p1 = rustic_pkg_sdk._resolve_signing_seed(None, None, root / ".a.key")
            s2, p2 = rustic_pkg_sdk._resolve_signing_seed(None, None, root / ".b.key")
            self.assertEqual(len(s1), 64)
            self.assertNotEqual(s1, s2)
            assert p1 is not None and p2 is not None
            self.assertEqual(os.stat(p1).st_mode & 0o777, 0o600)
            self.assertEqual(p1.read_text(encoding="utf-8").strip(), s1)

            loaded, gen = rustic_pkg_sdk._resolve_signing_seed(None, p1, root / ".unused.key")
            self.assertEqual(loaded, s1)
            self.assertIsNone(gen)

            with self.assertRaises(ValueError):
                rustic_pkg_sdk._resolve_signing_seed(s1, p1, root / ".both.key")


if __name__ == "__main__":
    unittest.main()
