# SPDX-License-Identifier: Apache-2.0
"""Host tests for M2.2 `mode=vfs` serial evidence, corruption injection, and 2-boot runner."""
import json
from pathlib import Path
import stat
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support.image import IMAGE_MODES
from boot_support.scenarios import EXPECTED, MODES, reached, records
from boot_support.vfs_evidence import verified, verified_phase
from boot_support.vfs_runner import (
    BIG_FILE_BYTES,
    BLOCK_SIZE,
    CORRUPT_FLIP_OFFSET,
    CORRUPT_VICTIM_HEADER,
    DISK_SIZE_BYTES,
    SEED_WELCOME_BYTES,
    big_file_pattern,
    big_file_sha256,
    inject_victim_corruption,
    run,
    victim_sentinel,
)


def vfs_marker(phase, corrupt_rejected):
    return (
        f"RUSTIC VFS verified=1 phase={phase} disk_elf=1 big_bytes={BIG_FILE_BYTES} "
        f"snap_rollback=1 tmpfs=1 corrupt_rejected={corrupt_rejected} "
        "free_before=58000 free_after=58000"
    )


def make_fake_mkfs(directory, *, fsck_fail=False, corrupt_big=False):
    """Create a tiny Python executable emulating `rustic-mkfs` for runner unit tests."""
    script = Path(directory) / "fake-rustic-mkfs"
    state_dir = Path(directory) / "mkfs-state"
    state_dir.mkdir(exist_ok=True)
    script.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import pathlib
            import shutil
            import sys

            state = pathlib.Path({str(state_dir)!r})
            cmd = sys.argv[1]
            img = pathlib.Path(sys.argv[2])
            if cmd == "format":
                size_mib = int(sys.argv[4])
                with img.open("wb") as out:
                    out.truncate(size_mib * 1024 * 1024)
                sys.exit(0)
            if cmd == "populate":
                src = pathlib.Path(sys.argv[4])
                victim = (src / "corrupt/victim.bin").read_bytes()
                assert len(victim) == {BLOCK_SIZE}
                assert (src / "seed/welcome.txt").read_bytes() == {SEED_WELCOME_BYTES!r}
                assert (src / "bin/disk-probe.elf").is_file()
                with img.open("r+b") as out:
                    out.seek(4 * {BLOCK_SIZE})
                    out.write(victim)
                shutil.copytree(src, state / "seed", dirs_exist_ok=True)
                sys.exit(0)
            if cmd == "fsck":
                if {fsck_fail!r}:
                    sys.stderr.write("fsck checksum error\\n")
                    sys.exit(1)
                sys.exit(0)
            if cmd == "cat":
                target_path = sys.argv[3]
                if target_path != "/data/big.bin":
                    sys.exit(1)
                data = (state / "big.bin").read_bytes()
                if {corrupt_big!r}:
                    data = bytes([data[0] ^ 0xFF]) + data[1:]
                sys.stdout.buffer.write(data)
                sys.exit(0)
            sys.exit(2)
            """
        )
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script, state_dir


class VfsEvidenceTests(unittest.TestCase):
    def test_vfs_registered_in_modes_and_expected(self):
        self.assertIn("vfs", MODES)
        self.assertIn("vfs", IMAGE_MODES)
        self.assertEqual(EXPECTED["vfs"], "success")

    def test_vfs_evidence_accepts_valid_two_phase_and_single_phase_logs(self):
        p1 = vfs_marker(1, 0)
        p2 = vfs_marker(2, 1)
        combined = p1 + "\n" + p2

        self.assertTrue(verified_phase(p1, 1, records))
        self.assertFalse(verified_phase(p1, 2, records))
        self.assertTrue(verified_phase(p2, 2, records))
        self.assertFalse(verified_phase(p2, 1, records))
        self.assertTrue(verified(combined, records))
        self.assertTrue(reached("vfs", combined))

    def test_vfs_evidence_rejects_missing_tampered_or_fatal_records(self):
        p1 = vfs_marker(1, 0)
        p2 = vfs_marker(2, 1)
        good = p1 + "\n" + p2

        bad_cases = [
            "",
            p1,
            p2,
            p2 + "\n" + p1,
            good + "\n" + p2,
            good.replace("corrupt_rejected=0", "corrupt_rejected=1", 1),
            good.replace("corrupt_rejected=1", "corrupt_rejected=0", 1),
            good.replace("verified=1", "verified=0", 1),
            good.replace("disk_elf=1", "disk_elf=0", 1),
            good.replace(f"big_bytes={BIG_FILE_BYTES}", "big_bytes=1048575", 1),
            good.replace("snap_rollback=1", "snap_rollback=0", 1),
            good.replace("tmpfs=1", "tmpfs=0", 1),
            good.replace("free_after=58000", "free_after=57999", 1),
            good.replace("free_before=58000 free_after=58000", "free_before=0 free_after=0", 1),
            good.replace("tmpfs=1 ", "", 1),
            p1 + " extra=1\n" + p2,
            p1 + " tmpfs=1\n" + p2,
            p1 + " straytoken\n" + p2,
            good + "\nRUSTIC PANIC",
            good + "\nRUSTIC FATAL",
            good + "\nRUSTIC EXCEPTION vector=14",
        ]
        for bad in bad_cases:
            self.assertFalse(verified(bad, records), bad)
            self.assertFalse(reached("vfs", bad), bad)

    def test_deterministic_seed_victim_and_corruption_injector(self):
        sentinel = victim_sentinel()
        self.assertEqual(len(sentinel), BLOCK_SIZE)
        self.assertEqual(sentinel[:32], CORRUPT_VICTIM_HEADER)
        self.assertEqual(len(SEED_WELCOME_BYTES), 62)

        big = big_file_pattern()
        self.assertEqual(len(big), BIG_FILE_BYTES)
        self.assertEqual(len(big_file_sha256()), 64)

        with tempfile.TemporaryDirectory() as temporary:
            disk = Path(temporary) / "disk.raw"
            with disk.open("wb") as out:
                out.truncate(64 * BLOCK_SIZE)
            # Zero matches must fail.
            with self.assertRaises(RuntimeError):
                inject_victim_corruption(disk)

            # Exactly one match on a 4 KiB boundary succeeds and flips byte offset 128.
            block_offset = 17 * BLOCK_SIZE
            with disk.open("r+b") as out:
                out.seek(block_offset)
                out.write(sentinel)
            flipped_at = inject_victim_corruption(disk)
            self.assertEqual(flipped_at, block_offset)

            with disk.open("rb") as src:
                src.seek(block_offset)
                after = src.read(BLOCK_SIZE)
            self.assertNotEqual(after, sentinel)
            self.assertEqual(after[CORRUPT_FLIP_OFFSET], sentinel[CORRUPT_FLIP_OFFSET] ^ 0xFF)
            self.assertEqual(after[:CORRUPT_FLIP_OFFSET], sentinel[:CORRUPT_FLIP_OFFSET])
            self.assertEqual(after[CORRUPT_FLIP_OFFSET + 1 :], sentinel[CORRUPT_FLIP_OFFSET + 1 :])

            # Second scan after flip finds 0 matches -> fails cleanly.
            with self.assertRaises(RuntimeError):
                inject_victim_corruption(disk)

            # Duplicate matches on two 4 KiB blocks must fail.
            with disk.open("r+b") as out:
                out.seek(5 * BLOCK_SIZE)
                out.write(sentinel)
                out.seek(9 * BLOCK_SIZE)
                out.write(sentinel)
            with self.assertRaises(RuntimeError):
                inject_victim_corruption(disk)

    def test_vfs_runner_executes_two_boots_host_oracle_and_corruption_injection(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            image = temp / "rustic-os.img"
            image.write_bytes(b"fixture")
            (temp / "image.json").write_text(json.dumps({"mode": "vfs"}))
            probe_elf = temp / "disk-probe.elf"
            probe_elf.write_bytes(b"\x7fELF" + b"\x00" * 124)
            mkfs_bin, state_dir = make_fake_mkfs(temp)

            seen_storage = []
            seen_victim_blocks = []

            def fake_boot(img, timeout, storage, output):
                del img, timeout
                seen_storage.append(list(storage))
                disk = Path(storage[1].split("file=")[1])
                phase = len(seen_storage)
                with disk.open("rb") as src:
                    src.seek(4 * BLOCK_SIZE)
                    seen_victim_blocks.append(src.read(BLOCK_SIZE))
                if phase == 1:
                    (state_dir / "big.bin").write_bytes(big_file_pattern())
                (output / "serial.log").write_text(vfs_marker(phase, 0 if phase == 1 else 1) + "\n")
                (output / "qemu.log").write_text("")
                return {"outcome": "success", "elapsed_seconds": 0.4}

            result = run(image, 10, fake_boot, mkfs_bin=mkfs_bin, disk_probe_elf=probe_elf)
            self.assertEqual(len(seen_storage), 2)
            self.assertEqual(result["outcome"], "success")
            self.assertTrue(result["vfs"]["host_verified"])
            self.assertTrue(result["vfs"]["host_fsck_ok"])
            self.assertEqual(result["vfs"]["logical_bytes"], DISK_SIZE_BYTES)
            self.assertEqual(result["vfs"]["big_file_bytes"], BIG_FILE_BYTES)
            self.assertEqual(result["vfs"]["big_file_sha256"], big_file_sha256())
            self.assertEqual(result["vfs"]["corrupted_block_offset"], 4 * BLOCK_SIZE)
            self.assertEqual(result["vfs"]["separate_vm_boots"], 2)

            # Boot 1 saw intact victim block; Boot 2 saw exact 1-byte flipped victim block.
            self.assertEqual(seen_victim_blocks[0], victim_sentinel())
            self.assertNotEqual(seen_victim_blocks[1], victim_sentinel())
            self.assertEqual(
                seen_victim_blocks[1][CORRUPT_FLIP_OFFSET],
                victim_sentinel()[CORRUPT_FLIP_OFFSET] ^ 0xFF,
            )

            # Verify modern VirtIO 1.0 PCI parameters.
            device_arg = seen_storage[0][3]
            for expected_fragment in (
                "virtio-blk-pci",
                "addr=0x7",
                "disable-legacy=on",
                "disable-modern=off",
                "queue-size=16",
                "num-queues=1",
                "vectors=2",
            ):
                self.assertIn(expected_fragment, device_arg)

            combined_serial = (temp / "serial.log").read_text()
            self.assertTrue(reached("vfs", combined_serial))

    def test_vfs_runner_fails_on_host_fsck_big_mismatch_or_boot2_timeout(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            image = temp / "rustic-os.img"
            image.write_bytes(b"fixture")
            (temp / "image.json").write_text(json.dumps({"mode": "vfs"}))
            probe_elf = temp / "disk-probe.elf"
            probe_elf.write_bytes(b"\x7fELF" + b"\x00" * 124)

            # 1. Host fsck failure raises RuntimeError.
            fsck_dir = temp / "case-fsck"
            fsck_dir.mkdir()
            mkfs_fsck, state_fsck = make_fake_mkfs(fsck_dir, fsck_fail=True)

            def boot_ok_p1(img, timeout, storage, output):
                del img, timeout, storage
                (state_fsck / "big.bin").write_bytes(big_file_pattern())
                (output / "serial.log").write_text(vfs_marker(1, 0) + "\n")
                (output / "qemu.log").write_text("")
                return {"outcome": "success", "elapsed_seconds": 0.1}

            with self.assertRaises(RuntimeError):
                run(image, 5, boot_ok_p1, mkfs_bin=mkfs_fsck, disk_probe_elf=probe_elf)

            # 2. Corrupted /data/big.bin content raises RuntimeError.
            big_dir = temp / "case-big"
            big_dir.mkdir()
            mkfs_big, state_big = make_fake_mkfs(big_dir, corrupt_big=True)

            def boot_bad_big(img, timeout, storage, output):
                del img, timeout, storage
                (state_big / "big.bin").write_bytes(big_file_pattern())
                (output / "serial.log").write_text(vfs_marker(1, 0) + "\n")
                (output / "qemu.log").write_text("")
                return {"outcome": "success", "elapsed_seconds": 0.1}

            with self.assertRaises(RuntimeError):
                run(image, 5, boot_bad_big, mkfs_bin=mkfs_big, disk_probe_elf=probe_elf)

            # 3. Boot 2 timeout marks result unexpected.
            to_dir = temp / "case-timeout"
            to_dir.mkdir()
            mkfs_to, state_to = make_fake_mkfs(to_dir)
            calls = 0

            def boot_p2_timeout(img, timeout, storage, output):
                nonlocal calls
                del img, timeout, storage
                calls += 1
                if calls == 1:
                    (state_to / "big.bin").write_bytes(big_file_pattern())
                    (output / "serial.log").write_text(vfs_marker(1, 0) + "\n")
                    (output / "qemu.log").write_text("")
                    return {"outcome": "success", "elapsed_seconds": 0.1}
                (output / "serial.log").write_text("")
                (output / "qemu.log").write_text("")
                return {"outcome": "timeout", "elapsed_seconds": 5.0}

            result = run(image, 5, boot_p2_timeout, mkfs_bin=mkfs_to, disk_probe_elf=probe_elf)
            self.assertEqual(calls, 2)
            self.assertEqual(result["outcome"], "unexpected")
            self.assertFalse(result["vfs"]["host_verified"])


if __name__ == "__main__":
    unittest.main()
