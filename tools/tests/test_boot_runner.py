# SPDX-License-Identifier: Apache-2.0
"""Contract tests: success text alone must never create a passing boot."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support.image import (
    IMAGE_MODES,
    MAX_MEMORY_MIB,
    MEMORY_PROFILES,
    OUTPUT,
    image_directory,
    memory_supported,
)
from boot_support.runner import SMP_CPUS, classify, guest_memory
from boot_support.scenarios import (
    MODES,
    pie_tls_verified,
    reached,
    smp_sched_verified,
    smp_verified,
)
from boot_support import rbus_runner, shell_runner


class OutcomeTests(unittest.TestCase):
    def test_success_needs_matching_build_and_exit_status(self):
        line = "RUSTIC SUCCESS component=boot build=abc"
        self.assertEqual(classify(33, False, line, "abc"), "success")
        self.assertEqual(classify(0, False, line, "abc"), "unexpected")
        self.assertEqual(classify(33, False, line, "other"), "unexpected")
        self.assertEqual(classify(33, False, line + "def", "abc"), "unexpected")

    def test_timeout_and_fatal_cannot_be_hidden_by_success_text(self):
        line = "RUSTIC SUCCESS component=boot build=abc"
        self.assertEqual(classify(33, True, line, "abc"), "timeout")
        self.assertEqual(classify(33, False, line + "\nRUSTIC PANIC", "abc"), "unexpected")
        self.assertEqual(classify(37, False, "RUSTIC FATAL", "abc"), "fatal")

    def test_crash_or_firmware_exit_is_not_a_guest_panic(self):
        self.assertEqual(classify(-11, False, "RUSTIC START", "abc"), "unexpected")
        self.assertEqual(classify(35, False, "", "abc"), "unexpected")
        self.assertEqual(classify(35, False, "RUSTIC PANIC", "abc"), "panic")

    def test_the_declared_profiles_are_the_ones_the_runner_accepts(self):
        self.assertEqual(MEMORY_PROFILES, (256, 512, 2048))
        for value in MEMORY_PROFILES:
            self.assertEqual(guest_memory({"memory_mib": value}), value)
        self.assertEqual(guest_memory({}), 256)

    def test_a_non_reference_profile_never_overwrites_the_reference_image(self):
        self.assertEqual(image_directory("ok"), OUTPUT / "ok")
        for value in (512, 2048):
            self.assertEqual(image_directory("ok", value), OUTPUT / f"ok-{value}")
            self.assertNotEqual(image_directory("ok", value), image_directory("ok"))

    def test_memory_profile_bounds_and_declared_modes(self):
        self.assertEqual(IMAGE_MODES, MODES)
        self.assertIn("shell", MODES)
        self.assertIn("rbus", MODES)
        for mode in ("ok", "block-persist", "shell", "rbus"):
            for value in MEMORY_PROFILES:
                self.assertTrue(memory_supported(mode, value))
        self.assertTrue(memory_supported("ok", 4096))
        self.assertTrue(memory_supported("ok", 8192))
        self.assertTrue(memory_supported("ok", MAX_MEMORY_MIB))
        self.assertFalse(memory_supported("ok", MAX_MEMORY_MIB + 256))
        self.assertFalse(memory_supported("ok", 1024 + 128))
        self.assertFalse(memory_supported("terminal-v7", 256))

    def test_shell_evidence_requires_interactive_output_and_clean_reclaim(self):
        good = "\n".join(
            [
                "RusticOS v2 shell",
                "rustic> help",
                "Commands:",
                "  uptime       Show kernel ticks since boot",
                "rustic> echo hello-v2",
                "hello-v2",
                "rustic> ps",
                "PID  STATE    PREEMPT  PROGRAM",
                "1    running  0        supervisor",
                "2    blocked  0        shell",
                "3    blocked  0        virtio-blk-drv",
                "4    blocked  0        vfs-srv",
                "5    blocked  0        nvme-drv",
                "rustic> uptime",
                "uptime: 42 ticks",
                "rustic> mkdir /work",
                "rustic> echo alpha > /work/notes.txt",
                "rustic> echo beta >> /work/notes.txt",
                "rustic> cat /work/notes.txt | grep beta",
                "beta",
                "rustic> snap create v1",
                "snapshot 'v1' created (id=1 generation=4)",
                "rustic> echo mutated > /work/notes.txt",
                "rustic> snap rollback v1",
                "rolled back to snapshot 'v1'",
                "rustic> cat /work/notes.txt",
                "alpha",
                "beta",
                "rustic> edit /work/edited.txt",
                "\x1b[2J\x1b[H\x1b[7mRusticEdit | /work/edited.txt | 1L | ^S Save ^Q Quit\x1b[0m",
                "\x1b[7mRusticEdit | /work/edited.txt | 1L | ^S Save ^Q Quit | [saved 30 bytes]\x1b[0m",
                "\x1b[0m\x1b[2J\x1b[Hrustic> cat /work/edited.txt",
                "Saved from RusticOS TUI editor",
                "rustic> ls /mnt/fat",
                "hello-fat32.txt",
                "rustic> cat /mnt/fat/hello-fat32.txt",
                "RusticOS M8.3 FAT32 over PCIe NVMe!",
                "rustic> echo written-from-rustic-m8 > /mnt/fat/guest.txt",
                "rustic> cat /mnt/fat/guest.txt",
                "written-from-rustic-m8",
                "rustic> history",
                "   1  help",
                "   2  echo hello-v2",
                "  11  snap rollback v1",
                "rustic> exit",
                "shutting down...",
                "RUSTIC SHELL stopped=1 reclaimed=1 free_before=60000 free_after=60000",
                "RUSTIC SUCCESS component=boot build=abc",
            ]
        )
        self.assertTrue(reached("shell", good))
        for before, after in [
            ("RusticOS v2 shell", "Other shell"),
            ("\nhello-v2\n", "\nwrong\n"),
            ("reclaimed=1", "reclaimed=0"),
            ("free_after=60000", "free_after=59999"),
            ("supervisor", "init"),
            ("virtio-blk-drv", "blk"),
            ("nvme-drv", "otherdrv"),
            ("vfs-srv", "fs"),
            ("RusticOS M8.3 FAT32 over PCIe NVMe!", "wrong-fat"),
            ("written-from-rustic-m8", "wrong-write"),
            ("snapshot 'v1' created", "snapshot skipped"),
            ("rolled back to snapshot 'v1'", "rollback skipped"),
            ("\nalpha\nbeta\n", "\nmutated\n"),
            ("RusticEdit | /work/edited.txt", "OtherEditor"),
            ("[saved 30 bytes]", "[unsaved]"),
            ("Saved from RusticOS TUI editor", "wrong editor content"),
            ("11  snap rollback v1", "11  noop"),
        ]:
            self.assertFalse(reached("shell", good.replace(before, after)), before)
        self.assertFalse(reached("shell", good + "\nRUSTIC PANIC"))

    def test_shell_runner_interactions_and_staging(self):
        import tempfile

        commands = [payload for _, payload in shell_runner.SHELL_INTERACTIONS]
        self.assertIn(b"cat /work/notes.txt | grep beta\n", commands)
        self.assertIn(b"snap rollback v1\n", commands)
        self.assertIn(b"edit /work/edited.txt\n", commands)
        self.assertIn(shell_runner.EDITED_TEXT.encode("ascii") + b"\x13", commands)
        self.assertIn(b"\x11", commands)
        self.assertIn(b"history\n", commands)
        self.assertEqual(commands[-1], b"exit\n")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            edit_elf = root / "edit.elf"
            probe_elf = root / "disk-probe.elf"
            edit_elf.write_bytes(b"\x7fELFedit")
            probe_elf.write_bytes(b"\x7fELFprobe")
            staging = root / "stage"
            shell_runner.stage_shell_seed_tree(staging, edit_elf, probe_elf)
            self.assertEqual((staging / "bin/edit.elf").read_bytes(), b"\x7fELFedit")
            self.assertEqual((staging / "bin/disk-probe.elf").read_bytes(), b"\x7fELFprobe")
            self.assertEqual((staging / "seed/readme.txt").read_bytes(), shell_runner.SEED_README_BYTES)

    def test_qemu_runners_request_two_vcpus(self):
        self.assertEqual(SMP_CPUS, 2)
        self.assertEqual(shell_runner.SMP_CPUS, 2)
        self.assertEqual(rbus_runner.SMP_CPUS, 2)

    def test_smp_evidence_requires_two_online_cpus_acpi_pcie_tsc_and_ipis(self):
        good = (
            "RUSTIC SMP verified=1 cpus=2 online=2 bsp_apic=0 lapic=1 ioapic=1 "
            "madt_cpus=2 mcfg=1 pci_devices=4 tsc_khz=1000000 ipi_acks=1 tlb_shootdowns=2 "
            "acpi_pm1a=1540 acpi_s5=1 acpi_reset=1"
        )
        self.assertTrue(smp_verified(good))
        self.assertFalse(smp_verified("RUSTIC SUCCESS component=boot build=abc"))
        self.assertFalse(smp_verified(good + "\n" + good))
        for before, after in [
            ("verified=1", "verified=0"),
            ("cpus=2", "cpus=1"),
            ("online=2", "online=1"),
            ("bsp_apic=0", "bsp_apic=-1"),
            ("lapic=1", "lapic=0"),
            ("ioapic=1", "ioapic=0"),
            ("madt_cpus=2", "madt_cpus=1"),
            ("mcfg=1", "mcfg=0"),
            ("pci_devices=4", "pci_devices=1"),
            ("tsc_khz=1000000", "tsc_khz=0"),
            ("ipi_acks=1", "ipi_acks=0"),
            ("tlb_shootdowns=2", "tlb_shootdowns=0"),
            ("acpi_pm1a=1540", "acpi_pm1a=0"),
            ("acpi_s5=1", "acpi_s5=0"),
        ]:
            self.assertFalse(smp_verified(good.replace(before, after, 1)), before)

    def test_smp_sched_evidence_requires_simultaneous_ring3_execution_and_reclaim(self):
        good = (
            "RUSTIC SMP_SCHED verified=1 cpus=2 bsp_slices=40 ap_slices=35 "
            "max_concurrent_user=2 lapic_ticks=12 resched_ipis=18 "
            "fine_locks=1 lock_order_ok=1 lock_checks=120 fast_syscalls=16 "
            "idle_halts=5 idle_wakes=4 reclaimed=1 "
            "free_before=50000 free_after=50000"
        )
        self.assertTrue(smp_sched_verified(good))
        self.assertFalse(smp_sched_verified(good + "\n" + good))
        for before, after in [
            ("verified=1", "verified=0"),
            ("cpus=2", "cpus=1"),
            ("bsp_slices=40", "bsp_slices=0"),
            ("ap_slices=35", "ap_slices=0"),
            ("max_concurrent_user=2", "max_concurrent_user=1"),
            ("lapic_ticks=12", "lapic_ticks=0"),
            ("fine_locks=1", "fine_locks=0"),
            ("lock_order_ok=1", "lock_order_ok=0"),
            ("fast_syscalls=16", "fast_syscalls=0"),
            ("idle_halts=5", "idle_halts=0"),
            ("reclaimed=1", "reclaimed=0"),
            ("free_after=50000", "free_after=49999"),
        ]:
            self.assertFalse(smp_sched_verified(good.replace(before, after, 1)), before)

    def test_pie_tls_evidence_requires_pie_relocs_tls_and_shared_text(self):
        good = (
            "RUSTIC PIE_TLS verified=1 pie=1 relocs=1 tls_main=1 tls_worker=1 "
            "demand_faults=2 shared_text_frames=1 reclaimed=1 free_before=50000 free_after=50000"
        )
        self.assertTrue(pie_tls_verified(good))
        self.assertFalse(pie_tls_verified(good + "\n" + good))
        for before, after in [
            ("verified=1", "verified=0"),
            ("pie=1", "pie=0"),
            ("relocs=1", "relocs=0"),
            ("tls_main=1", "tls_main=0"),
            ("tls_worker=1", "tls_worker=0"),
            ("demand_faults=2", "demand_faults=0"),
            ("shared_text_frames=1", "shared_text_frames=0"),
            ("reclaimed=1", "reclaimed=0"),
            ("free_after=50000", "free_after=49999"),
        ]:
            self.assertFalse(pie_tls_verified(good.replace(before, after, 1)), before)


if __name__ == "__main__":
    unittest.main()
