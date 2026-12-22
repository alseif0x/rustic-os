# SPDX-License-Identifier: Apache-2.0
import copy
import sys
from pathlib import Path
import struct
import tomllib
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from application import encode
from boot_support.sdk_evidence import verified
from boot_support.scenarios import records

ROOT = Path(__file__).resolve().parents[2]


class ApplicationTests(unittest.TestCase):
    def test_manifest_wire_representation(self):
        document = tomllib.loads((ROOT / "apps/sdk-probe/app.toml").read_text())
        digest = bytes(range(32))
        wire = encode(document, digest)
        self.assertEqual(len(wire), 128)
        self.assertEqual(wire[:24], struct.pack("<8sHHIHHHH", b"RUSTAPP\0", 2, 128, 65536, 1, 0, 1, 0))
        self.assertEqual(wire[24:32], (3).to_bytes(8, "little"))
        self.assertEqual(wire[32:64], b"org.rusticos.sdk-probe".ljust(32, b"\0"))
        self.assertEqual(wire[64:96], b"sdk-probe.elf".ljust(32, b"\0"))
        self.assertEqual(wire[96:], digest)
        with self.assertRaises(ValueError):
            encode(document, b"short")

    def test_virtio_blk_drv_manifest_requests_device_capability(self):
        document = tomllib.loads((ROOT / "apps/virtio-blk-drv/app.toml").read_text())
        digest = bytes(reversed(range(32)))
        wire = encode(document, digest)
        self.assertEqual(len(wire), 128)
        self.assertEqual(wire[24:32], (1 | 2 | 32).to_bytes(8, "little"))
        self.assertEqual(wire[32:64], b"virtio-blk-drv".ljust(32, b"\0"))
        self.assertEqual(wire[64:96], b"virtio-blk-drv.elf".ljust(32, b"\0"))
        self.assertEqual(wire[96:], digest)

    def test_manifest_rejects_bad_contract_and_paths(self):
        original = tomllib.loads((ROOT / "apps/sdk-probe/app.toml").read_text())
        for key, value in [("schema", 1), ("schema", True), ("process_abi", 1), ("ipc_version", 2),
                           ("executable", "../app.elf"), ("identity", "x" * 32),
                           ("version", [0, -1, 0]), ("version", [True, 1, 0]),
                           ("requests", ["ipc", "ipc"]), ("requests", ["root"]),
                           ("requests", "ipc"), ("unknown", 1)]:
            bad = copy.deepcopy(original)
            bad[key] = value
            with self.assertRaises(ValueError, msg=key):
                encode(bad, bytes(32))

    def test_missing_or_incomplete_sdk_evidence_fails(self):
        good = "RUSTIC SDK verified=1 ring=3 applications=2 exchanges=4 admission_rejected=12 parameters_rejected=4 reports=4 reclaimed=1 vmo=1 ring_bytes=65536 threads=2 heap_limit=64 heap_peak_pages=4 heap_peak_bytes=9052 heap_full=1 heap_reuse=1 heap_zeroed=1 heap_guarded=1 heap_final_pages=0 free_before=90 free_after=90"
        self.assertTrue(verified(good, records))
        for before, after in [("ring=3", "ring=0"), ("applications=2", "applications=1"),
                              ("admission_rejected=12", "admission_rejected=11"),
                              ("free_after=90", "free_after=89"), ("reports=4", "reports=0"),
                              ("vmo=1", "vmo=0"), ("ring_bytes=65536", "ring_bytes=4096"),
                              ("threads=2", "threads=1"),
                              ("heap_full=1", "heap_full=0"), ("heap_zeroed=1", "heap_zeroed=0"),
                              ("heap_final_pages=0", "heap_final_pages=1"),
                              ("heap_peak_pages=4", "heap_peak_pages=1")]:
            self.assertFalse(verified(good.replace(before, after), records))
        for bad in ["", "RUSTIC SDK verified=1", good + "\n" + good]:
            self.assertFalse(verified(bad, records))
