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
from boot_support.scenarios import MODES, reached, smp_verified
from boot_support import shell_runner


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
        for mode in ("ok", "block-persist", "shell"):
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
                "rustic> uptime",
                "uptime: 42 ticks",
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
        ]:
            self.assertFalse(reached("shell", good.replace(before, after, 1)), before)
        self.assertFalse(reached("shell", good + "\nRUSTIC PANIC"))

    def test_qemu_runners_request_two_vcpus(self):
        self.assertEqual(SMP_CPUS, 2)
        self.assertEqual(shell_runner.SMP_CPUS, 2)

    def test_smp_evidence_requires_two_online_cpus_acpi_pcie_tsc_and_ipis(self):
        good = (
            "RUSTIC SMP verified=1 cpus=2 online=2 bsp_apic=0 lapic=1 ioapic=1 "
            "madt_cpus=2 mcfg=1 pci_devices=4 tsc_khz=1000000 ipi_acks=1 tlb_shootdowns=2"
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
        ]:
            self.assertFalse(smp_verified(good.replace(before, after, 1)), before)


if __name__ == "__main__":
    unittest.main()
