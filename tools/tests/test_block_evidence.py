# SPDX-License-Identifier: Apache-2.0
"""Host tests for Ring-3 modern VirtIO 1.0 block driver evidence and persistence oracle."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support.block_evidence import MODES as BLOCK_MODES, verified
from boot_support.block_runner import (
    RING3_SECTORS,
    RING3_SENTINEL,
    RING3_SIZE,
    inspect_ring3_disk,
    pattern,
    run,
)
from boot_support.scenarios import EXPECTED, MODES, reached, records


def ring3_marker(phase, crash_recovered):
    return (
        f"RUSTIC BLOCK_RING3 verified=1 phase={phase} modern_virtio=1 "
        f"multi_sector=8 crash_recovered={crash_recovered} persisted=1 "
        "reclaimed=1 free_before=60000 free_after=60000"
    )


def write_valid_ring3_disk(disk):
    with disk.open("r+b") as target:
        target.seek(0)
        target.write(RING3_SENTINEL)
        for sector in range(8, 24):
            target.seek(sector * 512)
            target.write(pattern(sector))


class BlockRing3EvidenceTests(unittest.TestCase):
    def test_block_ring3_registered_in_modes_and_expected(self):
        self.assertIn("block-ring3", BLOCK_MODES)
        self.assertIn("block-ring3", MODES)
        self.assertEqual(EXPECTED["block-ring3"], "success")

    def test_ring3_evidence_requires_two_phases_crash_recovery_and_zero_leaks(self):
        good = ring3_marker(1, 1) + "\n" + ring3_marker(2, 0)
        self.assertTrue(verified("block-ring3", good, records))
        self.assertTrue(reached("block-ring3", good))

        bad_cases = [
            ring3_marker(1, 1),
            ring3_marker(2, 0),
            ring3_marker(2, 0) + "\n" + ring3_marker(1, 1),
            good + "\n" + ring3_marker(2, 0),
            good.replace("crash_recovered=1", "crash_recovered=0", 1),
            good.replace("crash_recovered=0", "crash_recovered=1", 1),
            good.replace("modern_virtio=1", "modern_virtio=0", 1),
            good.replace("multi_sector=8", "multi_sector=1", 1),
            good.replace("persisted=1", "persisted=0", 1),
            good.replace("reclaimed=1", "reclaimed=0", 1),
            good.replace("free_after=60000", "free_after=59999", 1),
            good + "\nRUSTIC PANIC",
            good + "\nRUSTIC EXCEPTION vector=6",
        ]
        for bad in bad_cases:
            self.assertFalse(verified("block-ring3", bad, records), bad)

    def test_ring3_host_oracle_checks_sentinel_and_all_16_sectors(self):
        self.assertEqual(len(RING3_SENTINEL), 512)
        self.assertEqual(RING3_SIZE, 64 * 1024 * 1024)
        self.assertEqual(len(RING3_SECTORS), 17)

        with tempfile.TemporaryDirectory() as temporary:
            disk = Path(temporary) / "ring3.raw"
            with disk.open("xb") as output:
                output.truncate(RING3_SIZE)
            self.assertEqual(inspect_ring3_disk(disk, False), bytes(17 * 512))
            with self.assertRaises(RuntimeError):
                inspect_ring3_disk(disk, True)

            write_valid_ring3_disk(disk)
            selected = inspect_ring3_disk(disk, True)
            self.assertEqual(len(selected), 17 * 512)

            # Corrupt a single byte in sector 23 (last sector of second 8-sector block).
            with disk.open("r+b") as output:
                output.seek(23 * 512 + 511)
                output.write(bytes([pattern(23)[511] ^ 0x55]))
            with self.assertRaises(RuntimeError):
                inspect_ring3_disk(disk, True)

            # Restore and corrupt sector 0 sentinel.
            write_valid_ring3_disk(disk)
            with disk.open("r+b") as output:
                output.seek(0)
                output.write(b"X")
            with self.assertRaises(RuntimeError):
                inspect_ring3_disk(disk, True)

            # Wrong disk size must fail.
            with disk.open("wb") as output:
                output.truncate(4096)
            with self.assertRaises(RuntimeError):
                inspect_ring3_disk(disk, False)

    def test_ring3_runner_passes_modern_virtio_args_and_verifies_two_boots(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "image.img"
            image.write_bytes(b"fixture")
            (image.parent / "image.json").write_text(json.dumps({"mode": "block-ring3"}))
            seen_storage = []

            def fake_boot(img, timeout, storage, output):
                del img, timeout
                seen_storage.append(list(storage))
                disk = Path(storage[1].split("file=")[1])
                phase = len(seen_storage)
                if phase == 1:
                    write_valid_ring3_disk(disk)
                (output / "serial.log").write_text(
                    ring3_marker(phase, 1 if phase == 1 else 0) + "\n"
                )
                (output / "qemu.log").write_text("")
                return {"outcome": "success", "elapsed_seconds": 0.5}

            result = run(image, 10, fake_boot)
            self.assertEqual(len(seen_storage), 2)
            self.assertEqual(result["outcome"], "success")
            self.assertTrue(result["block"]["host_verified"])
            self.assertEqual(result["block"]["logical_bytes"], RING3_SIZE)
            self.assertEqual(result["block"]["separate_vm_boots"], 2)
            self.assertEqual(len(result["block"]["selected_sectors"]), 17)
            device_arg = seen_storage[0][3]
            self.assertIn("virtio-blk-pci", device_arg)
            self.assertIn("addr=0x7", device_arg)
            self.assertIn("disable-legacy=on", device_arg)
            self.assertIn("disable-modern=off", device_arg)
            self.assertIn("queue-size=16", device_arg)
            self.assertIn("num-queues=1", device_arg)
            self.assertIn("vectors=0", device_arg)

    def test_ring3_runner_rejects_unwritten_disk_and_second_boot_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "image.img"
            image.write_bytes(b"fixture")
            (image.parent / "image.json").write_text(json.dumps({"mode": "block-ring3"}))

            def fake_no_write(img, timeout, storage, output):
                del img, timeout, storage
                (output / "serial.log").write_text(ring3_marker(1, 1) + "\n")
                (output / "qemu.log").write_text("")
                return {"outcome": "success", "elapsed_seconds": 0}

            with self.assertRaises(RuntimeError):
                run(image, 5, fake_no_write)

            calls = 0

            def fake_second_timeout(img, timeout, storage, output):
                nonlocal calls
                del img, timeout
                calls += 1
                disk = Path(storage[1].split("file=")[1])
                if calls == 1:
                    write_valid_ring3_disk(disk)
                (output / "serial.log").write_text(ring3_marker(1, 1) if calls == 1 else "")
                (output / "qemu.log").write_text("")
                return {"outcome": "success" if calls == 1 else "timeout", "elapsed_seconds": 0}

            result = run(image, 5, fake_second_timeout)
            self.assertEqual(calls, 2)
            self.assertEqual(result["outcome"], "unexpected")
            self.assertFalse(result["block"]["host_verified"])


if __name__ == "__main__":
    unittest.main()
