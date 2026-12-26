# SPDX-License-Identifier: Apache-2.0
"""Unit tests for `tools/build_rust_std_app.py` (target spec, ELF64 W^X, real build)."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT), str(ROOT / "tools")):
    if p not in sys.path:
        sys.path.insert(0, p)

from tools import build_rust_std_app


def _make_synthetic_elf64(segments: list[tuple[int, int, int]]) -> bytes:
    """Build a minimal x86_64 ELF64 binary with `(p_flags, vaddr, size)` PT_LOAD entries."""
    ehdr_size = 64
    phent_size = 56
    phnum = len(segments)
    data_offset = ehdr_size + phent_size * phnum
    payload = bytearray()
    phdrs = bytearray()
    for flags, vaddr, size in segments:
        off = data_offset + len(payload)
        payload.extend(b"\x90" * size)
        phdrs.extend(
            struct.pack(
                "<IIQQQQQQ",
                build_rust_std_app.PT_LOAD,
                flags,
                off,
                vaddr,
                vaddr,
                size,
                size,
                0x1000,
            )
        )
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    entry = segments[0][1] if segments else 0x400000
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,
        build_rust_std_app.EM_X86_64,
        1,
        entry,
        ehdr_size,
        0,
        0,
        ehdr_size,
        phent_size,
        phnum,
        0,
        0,
        0,
    )
    return bytes(ehdr + phdrs + payload)


class RustStdAppBuilderTests(unittest.TestCase):
    def test_validates_target_spec_and_rejects_mismatches(self):
        spec = build_rust_std_app.validate_target_spec()
        self.assertEqual(spec["arch"], "x86_64")
        self.assertEqual(spec["os"], "rustic")
        self.assertEqual(spec["linker"], "rust-lld")

        with tempfile.TemporaryDirectory(prefix="rustic-spec-test-") as tmp:
            for field, bad_val in (("arch", "aarch64"), ("os", "linux"), ("linker", "ld")):
                bad = dict(spec)
                bad[field] = bad_val
                path = Path(tmp) / f"bad-{field}.json"
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError, msg=field):
                    build_rust_std_app.validate_target_spec(path)

    def test_elf64_wx_validator_accepts_rx_rw_and_rejects_wx(self):
        valid_elf = _make_synthetic_elf64(
            [
                (build_rust_std_app.PF_R | build_rust_std_app.PF_X, 0x400000, 64),
                (build_rust_std_app.PF_R | build_rust_std_app.PF_W, 0x402000, 32),
            ]
        )
        info = build_rust_std_app.validate_elf64_wx(valid_elf)
        self.assertTrue(info["wx_strict"])
        self.assertEqual([s["flags"] for s in info["load_segments"]], ["RX", "RW"])

        bad_wx_elf = _make_synthetic_elf64(
            [(build_rust_std_app.PF_R | build_rust_std_app.PF_W | build_rust_std_app.PF_X, 0x400000, 64)]
        )
        with self.assertRaisesRegex(ValueError, "W\\^X"):
            build_rust_std_app.validate_elf64_wx(bad_wx_elf)

    def test_real_build_of_rustic_std_smoke(self):
        with tempfile.TemporaryDirectory(prefix="rustic-std-smoke-build-") as tmp:
            out = Path(tmp) / "std-smoke.elf"
            report = build_rust_std_app.build_rust_std_app("rustic-std-smoke", "std-smoke", out)
            self.assertTrue(out.is_file())
            self.assertTrue(report["wx_strict"])
            self.assertEqual(len(report["sha256"]), 64)
            self.assertGreater(report["bytes"], 4096)
            flags = [seg["flags"] for seg in report["load_segments"]]
            self.assertIn("RX", flags)
            self.assertIn("RW", flags)
            self.assertTrue(all("WX" not in f for f in flags))


if __name__ == "__main__":
    unittest.main()
