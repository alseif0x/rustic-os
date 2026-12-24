# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for reproducible v1.0 Release Kit checksums and validation."""
from pathlib import Path
import tempfile
import unittest

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support import iso_builder


class ReleaseKitTest(unittest.TestCase):
    def test_sha256sums_format_verify_and_reject_tampering(self):
        with tempfile.TemporaryDirectory(prefix="rustic-rel-test-") as tmp:
            root = Path(tmp)
            iso_file = root / "rustic-os-v1.0-x86_64.iso"
            img_file = root / "rustic-os-v1.0-x86_64.img"
            iso_file.write_bytes(b"CD001-rustic-iso-payload" * 64)
            img_file.write_bytes(b"EFI PART-rustic-gpt-payload" * 64)

            iso_sha = iso_builder.sha256_file(iso_file)
            img_sha = iso_builder.sha256_file(img_file)
            sums = root / "SHA256SUMS"
            formatted = iso_builder.format_sha256sums(
                [(iso_file.name, iso_sha), (img_file.name, img_sha)]
            )
            self.assertIn(f"{iso_sha}  {iso_file.name}\n", formatted)
            self.assertIn(f"{img_sha}  {img_file.name}\n", formatted)
            sums.write_text(formatted, encoding="utf-8")

            verified = iso_builder.verify_release_checksums(sums)
            self.assertEqual(
                verified,
                {iso_file.name: iso_sha, img_file.name: img_sha},
            )

            # Corrupting a single byte in either artifact must be detected immediately.
            iso_file.write_bytes(b"TAMPERED" + iso_file.read_bytes()[8:])
            with self.assertRaises(ValueError):
                iso_builder.verify_release_checksums(sums)

            # Unsafe relative path entries in SHA256SUMS must be rejected.
            sums.write_text(f"{img_sha}  ../escape.img\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                iso_builder.verify_release_checksums(sums)

    def test_release_workflow_ci_contract(self):
        repo_root = Path(__file__).resolve().parents[2]
        wf = repo_root / ".github/workflows/release.yml"
        self.assertTrue(wf.is_file(), f"missing release workflow: {wf}")
        text = wf.read_text(encoding="utf-8")
        for required in (
            'tags:',
            '"v*"',
            "workflow_dispatch:",
            "contents: write",
            "1.98.1",
            "x86_64-unknown-none",
            "cargo xtask check",
            "python3 tools/build_c11_gui.py",
            "python3 tools/build_c11_chip8.py",
            "python3 tools/build_wasm_synth.py",
            'python3 tools/boot.py release --version "$RELEASE_VERSION" --output "$KIT_DIR"',
            "c11-chip8.rpkg",
            "wasm-synth.rpkg",
            "rustic-samples-trusted.pub",
            "sha256sum -c SHA256SUMS",
            "rustic-os-${RELEASE_VERSION}-x86_64.iso",
            "rustic-os-${RELEASE_VERSION}-x86_64.img",
            "release-manifest.json",
            'gh release create "$RELEASE_VERSION"',
        ):
            self.assertIn(required, text, f"release.yml missing {required!r}")

    def test_c11_chip8_source_and_packager_contract(self):
        repo_root = Path(__file__).resolve().parents[2]
        src = repo_root / "examples/c11-chip8/main.c"
        builder = repo_root / "tools/build_c11_chip8.py"
        header = repo_root / "crates/rustic-libc/include/rustic_libc.h"
        self.assertTrue(src.is_file(), f"missing CHIP-8 C11 source: {src}")
        self.assertTrue(builder.is_file(), f"missing CHIP-8 packager: {builder}")
        src_text = src.read_text(encoding="utf-8")
        for token in (
            "rustic_libc.h",
            "rustic_audio_tone",
            "rustic_ui_set_buttons",
            "rustic_ui_poll_event_ex",
            "fopen(",
            "fwrite(",
            "fread(",
            "opendir(",
            "readdir(",
            "snprintf(",
        ):
            self.assertIn(token, src_text, f"c11-chip8/main.c missing {token!r}")
        hdr_text = header.read_text(encoding="utf-8")
        for sym in ("fopen(", "opendir(", "vsnprintf(", "rustic_audio_tone("):
            self.assertIn(sym, hdr_text, f"rustic_libc.h missing {sym!r}")

    def test_wasm_synth_packager_contract(self):
        repo_root = Path(__file__).resolve().parents[2]
        builder = repo_root / "tools/build_wasm_synth.py"
        synth_src = repo_root / "crates/wasm/src/synth_demo.rs"
        self.assertTrue(builder.is_file(), f"missing WASM Synth packager: {builder}")
        self.assertTrue(synth_src.is_file(), f"missing WASM Synth source: {synth_src}")
        builder_text = builder.read_text(encoding="utf-8")
        for token in (
            "wasm-synth",
            "WASM Synth Studio",
            "pkg-sign",
            "pkg-verify",
            "/apps/wasm-synth.wasm",
        ):
            self.assertIn(token, builder_text, f"build_wasm_synth.py missing {token!r}")


if __name__ == "__main__":
    unittest.main()
