# SPDX-License-Identifier: Apache-2.0
"""Verify Stage 2 C11 freestanding PIE cross-compilation against `rustic_libc.h`."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/stage2"))
import verify_stage2  # noqa: E402


class Stage2CrossCompileTest(unittest.TestCase):
    def test_c_abi_object_compiles_freestanding_pie_and_matches_rustic_libc_exports(self):
        report = verify_stage2.verify()
        self.assertIn("rustic_stage2_c_smoke", report["defined"])
        for sym in (
            "calloc",
            "free",
            "mmap",
            "mprotect",
            "munmap",
            "clock_gettime",
            "pthread_mutex_lock",
            "pthread_mutex_unlock",
            "strlen",
            "rustic_errno",
        ):
            self.assertIn(sym, report["undefined_verified"])


if __name__ == "__main__":
    unittest.main()
