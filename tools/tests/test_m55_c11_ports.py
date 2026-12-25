# SPDX-License-Identifier: Apache-2.0
"""Host tests verifying `rustic-libc` v3 sysroot headers, C11 ABI bridge sources,
and SHA-256-pinned upstream Lua 5.4.7 / SQLite 3.49.1 port metadata."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SYSROOT = ROOT / "crates/rustic-libc/include/sysroot"
CSRC = ROOT / "crates/rustic-libc/c_src"


class M55LibcV3AndPortsTests(unittest.TestCase):
    def test_sysroot_headers_and_licenses_present(self) -> None:
        required_headers = [
            "assert.h",
            "ctype.h",
            "dirent.h",
            "errno.h",
            "fcntl.h",
            "inttypes.h",
            "limits.h",
            "locale.h",
            "math.h",
            "pthread.h",
            "setjmp.h",
            "signal.h",
            "stdio.h",
            "stdlib.h",
            "string.h",
            "strings.h",
            "time.h",
            "unistd.h",
            "sys/mman.h",
            "sys/stat.h",
            "sys/time.h",
            "sys/types.h",
        ]
        for rel in required_headers:
            self.assertTrue((SYSROOT / rel).is_file(), f"missing sysroot header {rel}")
        self.assertTrue((ROOT / "licenses/lua-5.4.7-MIT.txt").is_file())
        self.assertTrue((ROOT / "licenses/sqlite3-PublicDomain.txt").is_file())
        self.assertTrue((ROOT / "examples/c11-sqlite3/rustic_sqlite_main.c").is_file())

    def test_c11_abi_bridge_sources_compile_freestanding(self) -> None:
        cc = shutil.which("gcc") or shutil.which("clang")
        if not cc:
            self.skipTest("no gcc/clang available")
        gcc_inc = subprocess.check_output([cc, "-print-file-name=include"], text=True).strip()
        with tempfile.TemporaryDirectory() as tmp:
            for src_name in ("variadic.c", "fp_abi.c"):
                out_obj = Path(tmp) / (src_name[:-2] + ".o")
                res = subprocess.run(
                    [
                        cc,
                        "-std=c11",
                        "-Os",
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
                        str(CSRC / src_name),
                        "-o",
                        str(out_obj),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"{src_name} failed freestanding compile:\n{res.stderr}",
                )
                self.assertTrue(out_obj.is_file() and out_obj.stat().st_size > 0)

    def test_port_builders_pin_sha256_digests(self) -> None:
        lua_builder = (ROOT / "tools/build_c11_lua.py").read_text(encoding="utf-8")
        sqlite_builder = (ROOT / "tools/build_c11_sqlite.py").read_text(encoding="utf-8")
        self.assertIn(
            "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30",
            lua_builder,
        )
        self.assertIn(
            "6cebd1d8403fc58c30e93939b246f3e6e58d0765a5cd50546f16c00fd805d2c3",
            sqlite_builder,
        )


if __name__ == "__main__":
    unittest.main()
