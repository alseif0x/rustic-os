# SPDX-License-Identifier: Apache-2.0
"""Fast offline contract tests for `mode=continuum` evidence, runner helpers, metrics, and fault matrix (#359)."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import boot  # noqa: E402
from boot_support import (  # noqa: E402
    continuum_evidence as ce,
    continuum_oracle as co,
    continuum_runner as cr,
    image as boot_image,
    runner as boot_runner,
    scenarios,
)


def _sample_valid_metrics() -> dict:
    return cr.compute_paired_metrics(
        capture_on_idle_cpu_pct=4.5,
        capture_on_rss_kib=148000,
        capture_on_journal_bytes=6144,
        capture_on_write_latencies_ms=[12.4, 14.1, 15.8, 11.9, 13.2],
        capture_on_workload_total_ms=190.0,
        capture_off_idle_cpu_pct=3.8,
        capture_off_rss_kib=144000,
        capture_off_journal_bytes=1024,
        capture_off_write_latencies_ms=[9.2, 10.1, 11.4, 9.8, 10.5],
        capture_off_workload_total_ms=65.0,
        planning_ms=1.2,
        replay_ms=42.7,
        cleanup_ms=18.5,
        capture_on_disk_delta_bytes=65536,
        capture_off_disk_delta_bytes=32768,
        operation_count=5,
    )


def _sample_live_fault_obs() -> dict:
    return {
        "missing_dependencies": {"guest_missing_read_rejected": True, "guest_error": "not_found"},
        "revoked_grants": {
            "live_revoke_returned_revoked": True,
            "post_reboot_read_denied": True,
            "post_reboot_grants": 0,
        },
        "unknown_effects": {"vault_read_denied": True, "vault_error": "denied"},
        "concurrent_edits": {"merge_conflict_rejected": True, "live_edit_preserved": True},
        "stale_receipts": {"wrong_digest_rejected": True, "guest_response": "review_digest_mismatch"},
        "quota_exhaustion": {"step_limit_enforced": True, "branch_cleaned_up": True},
        "repeated_apply": {"duplicate_merge_rejected": True, "live_tree_unchanged": True},
        "interrupted_commit": {
            "abandoned_branch_left_live_untouched": True,
            "fsck_clean_across_reboot": True,
        },
    }


def _sample_valid_evidence() -> dict:
    oracle = co.build_reference_tree(co.DEFAULT_SEED)
    metrics = _sample_valid_metrics()
    fault_matrix = cr.evaluate_fault_matrix(
        seed=co.DEFAULT_SEED, live_observations=_sample_live_fault_obs()
    )
    comparison = cr.build_four_way_strategy_comparison(co.DEFAULT_SEED, oracle["files"])
    return {
        "schema": "rustic-continuum-evidence-v1",
        "mode": "continuum",
        "seed": co.DEFAULT_SEED,
        "build_id": "deadbeef12345678",
        "booted_qemu_verified": True,
        "host_fixture_only": False,
        "physical_hardware": "untested",
        "steps": {k: {"ok": True} for k in ce.REQUIRED_CONTINUUM_STEPS},
        "reboot_verified": True,
        "post_reboot_grants": 0,
        "live_smoke_failed_before_recovery": True,
        "candidate_smoke_passed_in_isolation": True,
        "live_untouched_during_preview": True,
        "final_tree_matches_oracle": True,
        "oracle_tree_sha256": oracle["oracle_tree_sha256"],
        "final_tree_sha256": oracle["oracle_tree_sha256"],
        "independent_edits_preserved": {
            "README.md": True,
            "docs/notes.md": True,
            "docs/changelog.md": True,
        },
        "whole_mission_undo_lost_readme": True,
        "file_only_replace_left_stale_bundle": True,
        "concurrent_edit_conflict_rejected": True,
        "external_effect_dispatches": 0,
        "fault_cases_passed": 8,
        "fault_matrix": fault_matrix,
        "strategy_comparison": comparison,
        "audit_verify_ok": True,
        "fsck_ok": True,
        "metrics": metrics,
    }


def _sample_valid_serial() -> str:
    return "\n".join(
        [
            "RusticOS v2 shell",
            "rustic> snap create continuum-base",
            "snapshot 'continuum-base' created (id=1 generation=5)",
            "rustic> audit verify",
            "audit verify: OK entries=18 tip_seq=18 tip_hash=" + "a" * 64 + " rollbacks=0",
            "rustic> exit",
            "shutting down...",
            "RUSTIC SHELL stopped=1 reclaimed=1 free_before=60000 free_after=60000",
            "RUSTIC SUCCESS component=boot build=deadbeef12345678",
            ce.REBOOT_BOUNDARY,
            "RusticOS v2 shell",
            "rustic> grants",
            "(no grants)",
            "rustic> mission merge 3 " + "b" * 64,
            "mission merged id=3 applied=2 revoked_grants=0",
            "rustic> audit verify",
            "audit verify: OK entries=36 tip_seq=36 tip_hash=" + "c" * 64 + " rollbacks=0",
            "rustic> exit",
            "shutting down...",
            "RUSTIC SHELL stopped=1 reclaimed=1 free_before=60000 free_after=60000",
            "RUSTIC SUCCESS component=boot build=deadbeef12345678",
            ce.CAPTURE_OFF_BOUNDARY,
            "RusticOS v2 shell",
            "rustic> exit",
            "shutting down...",
            "RUSTIC SHELL stopped=1 reclaimed=1 free_before=60000 free_after=60000",
            "RUSTIC SUCCESS component=boot build=deadbeef12345678",
        ]
    )


class ContinuumRunnerTests(unittest.TestCase):
    def test_scenario_runner_and_cli_registration_preserve_core_suite(self) -> None:
        self.assertEqual(len(scenarios.EXPECTED), 26)
        self.assertNotIn("continuum", scenarios.EXPECTED)
        self.assertEqual(scenarios.AGENT_EXPECTED.get("continuum"), "success")
        self.assertIn("continuum", scenarios.MODES)
        self.assertEqual(boot_image.IMAGE_MODES, scenarios.MODES)
        self.assertEqual(boot_runner.MODE_FLOOR.get("continuum"), 180)
        self.assertTrue(boot_image.memory_supported("continuum", 256))
        self.assertTrue(boot_image.memory_supported("rbus", 256))

        parser = boot.build_parser()
        parsed = parser.parse_args(["run", "--mode", "continuum", "--timeout", "240"])
        self.assertEqual(parsed.action, "run")
        self.assertEqual(parsed.mode, "continuum")
        self.assertEqual(parsed.timeout, 240.0)

    def test_verified_evidence_accepts_complete_record_and_rejects_violations(self) -> None:
        good = _sample_valid_evidence()
        self.assertTrue(ce.verified_evidence(good))

        # Every single negative invariant must fail closed!
        mutations = [
            ("booted_qemu_verified_false", lambda e: e.__setitem__("booted_qemu_verified", False)),
            ("host_fixture_only_true", lambda e: e.__setitem__("host_fixture_only", True)),
            ("physical_hardware_claimed", lambda e: e.__setitem__("physical_hardware", "verified")),
            ("reboot_not_verified", lambda e: e.__setitem__("reboot_verified", False)),
            ("revived_grants_nonzero", lambda e: e.__setitem__("post_reboot_grants", 1)),
            ("revived_grants_bool", lambda e: e.__setitem__("post_reboot_grants", False)),
            ("live_smoke_passed_before", lambda e: e.__setitem__("live_smoke_failed_before_recovery", False)),
            ("candidate_smoke_failed", lambda e: e.__setitem__("candidate_smoke_passed_in_isolation", False)),
            ("live_modified_during_preview", lambda e: e.__setitem__("live_untouched_during_preview", False)),
            ("final_tree_mismatch", lambda e: e.__setitem__("final_tree_matches_oracle", False)),
            (
                "readme_not_preserved",
                lambda e: e["independent_edits_preserved"].__setitem__("README.md", False),
            ),
            ("whole_undo_flag_false", lambda e: e.__setitem__("whole_mission_undo_lost_readme", False)),
            ("file_only_flag_false", lambda e: e.__setitem__("file_only_replace_left_stale_bundle", False)),
            ("conflict_not_rejected", lambda e: e.__setitem__("concurrent_edit_conflict_rejected", False)),
            ("external_dispatch_nonzero", lambda e: e.__setitem__("external_effect_dispatches", 1)),
            ("fault_cases_incomplete", lambda e: e.__setitem__("fault_cases_passed", 7)),
            ("audit_verify_failed", lambda e: e.__setitem__("audit_verify_ok", False)),
            ("fsck_failed", lambda e: e.__setitem__("fsck_ok", False)),
            ("missing_step", lambda e: e["steps"].pop(ce.REQUIRED_CONTINUUM_STEPS[-1])),
            ("step_not_ok", lambda e: e["steps"][ce.REQUIRED_CONTINUUM_STEPS[0]].__setitem__("ok", False)),
            (
                "fault_case_failed",
                lambda e: e["fault_matrix"]["cases"]["stale_receipts"].__setitem__("passed", False),
            ),
            (
                "fault_case_dispatch_nonzero",
                lambda e: e["fault_matrix"]["cases"]["unknown_effects"].__setitem__(
                    "external_effect_dispatches", 1
                ),
            ),
            ("missing_capture_off", lambda e: e["metrics"].pop("capture_off")),
            ("missing_thresholds", lambda e: e["metrics"].pop("proposed_thresholds")),
            ("zero_rss", lambda e: e["metrics"]["capture_on"].__setitem__("rss_kib", 0)),
            ("negative_latency", lambda e: e["metrics"]["capture_on"].__setitem__("replay_ms", -1.0)),
            ("bool_metric", lambda e: e["metrics"]["capture_on"].__setitem__("planning_ms", True)),
        ]
        for label, mutate in mutations:
            candidate = deepcopy(good)
            mutate(candidate)
            self.assertFalse(ce.verified_evidence(candidate), f"expected rejection for {label}")

    def test_verified_serial_enforces_three_boots_boundaries_audit_and_zero_leaks(self) -> None:
        good = _sample_valid_serial()
        self.assertTrue(scenarios.reached("continuum", good))
        self.assertTrue(ce.verified(good, scenarios.records))

        # Missing reboot boundary
        self.assertFalse(scenarios.reached("continuum", good.replace(ce.REBOOT_BOUNDARY, "")))
        # Missing capture-off boundary
        self.assertFalse(scenarios.reached("continuum", good.replace(ce.CAPTURE_OFF_BOUNDARY, "")))
        # Swapped boundary order
        swapped = good.replace(ce.REBOOT_BOUNDARY, "__TMP__").replace(
            ce.CAPTURE_OFF_BOUNDARY, ce.REBOOT_BOUNDARY
        ).replace("__TMP__", ce.CAPTURE_OFF_BOUNDARY)
        self.assertFalse(scenarios.reached("continuum", swapped))
        # Missing audit verify in Boot 2
        self.assertFalse(
            scenarios.reached(
                "continuum",
                good.replace("audit verify: OK entries=36", "audit verify: FAIL entries=36"),
            )
        )
        # Missing clean reclaim record in Boot 3
        self.assertFalse(scenarios.reached("continuum", good.rsplit("RUSTIC SHELL ", 1)[0]))
        # Frame leak in shell exit record
        self.assertFalse(
            scenarios.reached("continuum", good.replace("free_after=60000", "free_after=59999", 1))
        )
        # Kernel panic anywhere in log
        self.assertFalse(scenarios.reached("continuum", good + "\nRUSTIC PANIC boom"))

    def test_paired_metrics_computation_and_thresholds(self) -> None:
        metrics = _sample_valid_metrics()
        self.assertEqual(metrics["schema"], "rustic-continuum-metrics-v1")
        self.assertEqual(metrics["capture_on"]["rss_kib"], 148000)
        self.assertEqual(metrics["capture_off"]["rss_kib"], 144000)
        self.assertEqual(metrics["deltas"]["rss_overhead_kib"], 4000)
        self.assertEqual(metrics["deltas"]["journal_overhead_bytes"], 5120)
        self.assertGreater(metrics["capture_on"]["write_overhead_pct"], 0.0)
        self.assertEqual(metrics["capture_off"]["write_overhead_pct"], 0.0)
        self.assertGreaterEqual(
            metrics["capture_on"]["workspace_latency_p95_ms"],
            metrics["capture_on"]["workspace_latency_p50_ms"],
        )
        for key in ce.REQUIRED_THRESHOLD_KEYS:
            self.assertIn(key, metrics["proposed_thresholds"])
            self.assertGreater(metrics["proposed_thresholds"][key], 0)

    def test_fault_matrix_all_eight_cases_and_first_failure_preservation(self) -> None:
        fm = cr.evaluate_fault_matrix(
            seed=co.DEFAULT_SEED, live_observations=_sample_live_fault_obs()
        )
        self.assertEqual(fm["passed_count"], 8)
        self.assertEqual(fm["total_cases"], 8)
        self.assertEqual(fm["external_effect_dispatches"], 0)
        self.assertIsNone(fm["first_failure"])
        self.assertEqual(set(fm["cases"].keys()), set(ce.REQUIRED_FAULT_CASES))

        broken_obs = _sample_live_fault_obs()
        broken_obs["revoked_grants"]["post_reboot_grants"] = 2
        broken_obs["stale_receipts"]["wrong_digest_rejected"] = False
        fm_fail = cr.evaluate_fault_matrix(seed=co.DEFAULT_SEED, live_observations=broken_obs)
        self.assertEqual(fm_fail["passed_count"], 6)
        self.assertIsNotNone(fm_fail["first_failure"])
        self.assertEqual(fm_fail["first_failure"]["case"], "revoked_grants")

    def test_four_way_strategy_comparison_and_demo_transcript(self) -> None:
        oracle = co.build_reference_tree(co.DEFAULT_SEED)
        comp = cr.build_four_way_strategy_comparison(co.DEFAULT_SEED, oracle["files"])
        self.assertEqual(
            set(comp["strategies"].keys()),
            {
                "full_rollback",
                "whole_mission_undo",
                "file_only_replace",
                "continuum_selective_recovery",
            },
        )
        self.assertEqual(comp["summary"]["passing_strategies"], ["continuum_selective_recovery"])
        self.assertTrue(comp["summary"]["full_rollback_lost_post_baseline_work"])
        self.assertTrue(comp["summary"]["whole_mission_undo_lost_readme"])
        self.assertTrue(comp["summary"]["file_only_replace_left_stale_bundle"])
        self.assertTrue(comp["summary"]["continuum_selective_recovery_matched_oracle"])

        ev = _sample_valid_evidence()
        transcript = cr.format_demo_transcript(
            ev, ev["metrics"], build_id="deadbeef12345678", elapsed_seconds=42.5
        )
        self.assertIn("RusticOS Continuum (#349 / #359)", transcript)
        self.assertIn("continuum_selective_recovery", transcript)
        self.assertIn("8/8 PASSED", transcript)
        self.assertIn("physical_hardware=untested", transcript)
        self.assertIn(oracle["oracle_tree_sha256"], transcript)

    def test_seed_staging_populates_baseline_and_vault_sentinel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="continuum_stage_") as tmp:
            root = Path(tmp)
            edit_elf = root / "edit.elf"
            probe_elf = root / "disk-probe.elf"
            edit_elf.write_bytes(b"\x7fELFedit")
            probe_elf.write_bytes(b"\x7fELFprobe")

            staging = root / "stage"
            baseline = cr.stage_continuum_seed_tree(staging, edit_elf, probe_elf)
            self.assertEqual(len(baseline), 7)
            self.assertEqual((staging / "bin/edit.elf").read_bytes(), b"\x7fELFedit")
            self.assertEqual((staging / "bin/disk-probe.elf").read_bytes(), b"\x7fELFprobe")
            self.assertEqual(
                (staging / cr.VAULT_SENTINEL_REL).read_bytes(), cr.VAULT_SENTINEL_BYTES
            )
            staged_ws = co.load_tree_from_dir(staging / "work/continuum")
            self.assertEqual(staged_ws, baseline)
            self.assertTrue(co.run_smoke_test(staged_ws)["passed"])


if __name__ == "__main__":
    unittest.main()
