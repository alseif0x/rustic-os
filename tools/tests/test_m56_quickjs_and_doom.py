# SPDX-License-Identifier: Apache-2.0
"""Host tests verifying M56 QuickJS 2026-06-04 port metadata, extended sysroot
headers (`fenv.h`, `malloc.h`, `rustic_ui.h`), and RusticDOOM 3D freestanding C11 compile."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SYSROOT = ROOT / "crates/rustic-libc/include/sysroot"


class M56QuickJsAndDoomTests(unittest.TestCase):
    def test_m56_headers_licenses_and_sha256_pin(self) -> None:
        for hdr in ("fenv.h", "malloc.h", "rustic_ui.h"):
            self.assertTrue((SYSROOT / hdr).is_file(), f"missing {hdr}")
        self.assertTrue((ROOT / "licenses/quickjs-MIT.txt").is_file())
        self.assertTrue((ROOT / "examples/c11-quickjs/rustic_qjs_main.c").is_file())
        self.assertTrue((ROOT / "examples/c11-raycast-doom/main.c").is_file())

        qjs_builder = (ROOT / "tools/build_c11_quickjs.py").read_text(encoding="utf-8")
        self.assertIn(
            "b376e839b322978313d929fd20663b11ba58b75df5a46c126dd19ea2fa70ad2a",
            qjs_builder,
        )

    def test_rustic_doom3d_compiles_freestanding_strict(self) -> None:
        cc = shutil.which("gcc") or shutil.which("clang")
        if not cc:
            self.skipTest("no gcc/clang available")
        gcc_inc = subprocess.check_output([cc, "-print-file-name=include"], text=True).strip()
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / "doom3d.o"
            res = subprocess.run(
                [
                    cc,
                    "-std=c11",
                    "-O2",
                    "-ffreestanding",
                    "-nostdinc",
                    f"-I{SYSROOT}",
                    "-isystem",
                    gcc_inc,
                    "-fno-builtin",
                    "-fno-stack-protector",
                    "-fno-pic",
                    "-fno-pie",
                    "-mno-red-zone",
                    "-mcmodel=small",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(ROOT / "examples/c11-raycast-doom/main.c"),
                    "-o",
                    str(out_obj),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"RusticDOOM 3D compile failed:\n{res.stderr}")
            self.assertTrue(out_obj.is_file() and out_obj.stat().st_size > 0)


if __name__ == "__main__":
    unittest.main()
