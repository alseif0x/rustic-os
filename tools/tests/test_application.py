# SPDX-License-Identifier: Apache-2.0
import copy
import sys
from pathlib import Path
import struct
import tomllib
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from application import NATIVE_APPS, STANDALONE_APPS, encode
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

    def test_vfs_srv_manifest_isolates_from_device_capability_and_disk_probe_is_standalone(self):
        document = tomllib.loads((ROOT / "apps/vfs-srv/app.toml").read_text())
        digest = bytes((i * 7) & 0xFF for i in range(32))
        wire = encode(document, digest)
        self.assertEqual(len(wire), 128)
        # Only ipc (1) + diagnostic (2); strictly zero device (32) capability!
        self.assertEqual(wire[24:32], (1 | 2).to_bytes(8, "little"))
        self.assertEqual(wire[32:64], b"vfs-srv".ljust(32, b"\0"))
        self.assertEqual(wire[64:96], b"vfs-srv.elf".ljust(32, b"\0"))
        self.assertEqual(wire[96:], digest)

        self.assertIn(("vfs-srv", "vfs-srv.manifest"), NATIVE_APPS)
        self.assertIn(("virtio-vsock-drv", "virtio-vsock-drv.manifest"), NATIVE_APPS)
        self.assertIn(("virtio-rng-drv", "virtio-rng-drv.manifest"), NATIVE_APPS)
        self.assertIn(("virtio-net-drv", "virtio-net-drv.manifest"), NATIVE_APPS)
        for drv in ("virtio-rng-drv", "virtio-net-drv"):
            drv_doc = tomllib.loads((ROOT / f"apps/{drv}/app.toml").read_text())
            self.assertEqual(encode(drv_doc, bytes(32))[24:32], (1 | 2 | 32).to_bytes(8, "little"))
        self.assertIn(("rbus-broker", "rbus-broker.manifest"), NATIVE_APPS)
        self.assertIn(("mcp-adapter", "mcp-adapter.manifest"), NATIVE_APPS)
        self.assertIn(("net-srv", "net-srv.manifest"), NATIVE_APPS)
        self.assertIn(("nvme-drv", "nvme-drv.manifest"), NATIVE_APPS)
        self.assertIn(("ps2-drv", "ps2-drv.manifest"), NATIVE_APPS)
        ps2_doc = tomllib.loads((ROOT / "apps/ps2-drv/app.toml").read_text())
        ps2_wire = encode(ps2_doc, bytes(32))
        self.assertEqual(ps2_wire[24:32], (1 | 2 | 32).to_bytes(8, "little"))
        self.assertEqual(ps2_wire[32:64], b"ps2-drv".ljust(32, b"\0"))
        self.assertEqual(ps2_wire[64:96], b"ps2-drv.elf".ljust(32, b"\0"))
        nvme_doc = tomllib.loads((ROOT / "apps/nvme-drv/app.toml").read_text())
        nvme_wire = encode(nvme_doc, bytes(32))
        self.assertEqual(nvme_wire[24:32], (1 | 2 | 32).to_bytes(8, "little"))
        self.assertEqual(nvme_wire[32:64], b"nvme-drv".ljust(32, b"\0"))
        self.assertEqual(nvme_wire[64:96], b"nvme-drv.elf".ljust(32, b"\0"))

        vsock_doc = tomllib.loads((ROOT / "apps/virtio-vsock-drv/app.toml").read_text())
        vsock_wire = encode(vsock_doc, bytes(32))
        self.assertEqual(vsock_wire[24:32], (1 | 2 | 32).to_bytes(8, "little"))

        for unprivileged in ("rbus-broker", "mcp-adapter", "net-srv"):
            doc = tomllib.loads((ROOT / f"apps/{unprivileged}/app.toml").read_text())
            encoded = encode(doc, bytes(32))
            # Only ipc (1) + diagnostic (2); strictly zero device (32) capability!
            self.assertEqual(encoded[24:32], (1 | 2).to_bytes(8, "little"), unprivileged)
            self.assertEqual(encoded[32:64], unprivileged.encode().ljust(32, b"\0"))
            self.assertEqual(encoded[64:96], f"{unprivileged}.elf".encode().ljust(32, b"\0"))
        self.assertIn("disk-probe", STANDALONE_APPS)
        self.assertNotIn("disk-probe", [name for name, _ in NATIVE_APPS])
        self.assertFalse((ROOT / "apps/disk-probe/app.toml").exists())

        self.assertIn("edit", STANDALONE_APPS)
        self.assertNotIn("edit", [name for name, _ in NATIVE_APPS])
        self.assertFalse((ROOT / "apps/edit/app.toml").exists())

        self.assertIn("guest-agent", STANDALONE_APPS)
        self.assertNotIn("guest-agent", [name for name, _ in NATIVE_APPS])
        self.assertFalse((ROOT / "apps/guest-agent/app.toml").exists())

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
        good = "RUSTIC SDK verified=1 ring=3 applications=2 exchanges=4 admission_rejected=12 parameters_rejected=4 reports=4 reclaimed=1 vmo=1 vmo_quota=1 ring_bytes=65536 threads=3 futex=1 rtc=1 heap_limit=64 heap_peak_pages=4 heap_peak_bytes=9052 heap_full=1 heap_reuse=1 heap_zeroed=1 heap_guarded=1 heap_final_pages=0 free_before=90 free_after=90"
        self.assertTrue(verified(good, records))
        for before, after in [("ring=3", "ring=0"), ("applications=2", "applications=1"),
                              ("admission_rejected=12", "admission_rejected=11"),
                              ("free_after=90", "free_after=89"), ("reports=4", "reports=0"),
                              ("vmo=1", "vmo=0"), ("vmo_quota=1", "vmo_quota=0"),
                              ("ring_bytes=65536", "ring_bytes=4096"),
                              ("threads=3", "threads=2"),
                              ("futex=1", "futex=0"), ("rtc=1", "rtc=0"),
                              ("heap_full=1", "heap_full=0"), ("heap_zeroed=1", "heap_zeroed=0"),
                              ("heap_final_pages=0", "heap_final_pages=1"),
                              ("heap_peak_pages=4", "heap_peak_pages=1")]:
            self.assertFalse(verified(good.replace(before, after), records))
        for bad in ["", "RUSTIC SDK verified=1", good + "\n" + good]:
            self.assertFalse(verified(bad, records))
