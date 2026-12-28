# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for M114 Quality Lab (HW-EVIDENCE v1), regression comparator,
fault-drill framework, local redacted HTML dashboard, Lifespan (#290) matrix, and CLI.
"""

from __future__ import annotations

import copy
import io
import json
import math
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support import quality_lab  # noqa: E402
import quality_lab as quality_lab_cli  # noqa: E402


def _make_valid_evidence(
    *,
    build_id: str = "build-baseline-001",
    profile: str = "desktop",
    backend: str = "qemu-kvm",
    ram_mib: int = 512,
    boot_samples: list[float] | None = None,
    idle_used_samples: list[float] | None = None,
    idle_cpu_samples: list[float] | None = None,
    launch_samples: list[float] | None = None,
    recovery_samples: list[float] | None = None,
    extra_metrics: dict | None = None,
    redacted: bool = True,
) -> dict:
    metrics = {
        "boot_ms": quality_lab.summarize_samples(
            [1000.0, 1010.0, 1020.0] if boot_samples is None else boot_samples
        ),
        "idle_used_mib": quality_lab.summarize_samples(
            [120.0, 121.0, 122.0] if idle_used_samples is None else idle_used_samples
        ),
        "idle_cpu_pct": quality_lab.summarize_samples(
            [0.4, 0.5, 0.6] if idle_cpu_samples is None else idle_cpu_samples
        ),
        "native_launch_ms": quality_lab.summarize_samples(
            [80.0, 82.0, 84.0] if launch_samples is None else launch_samples
        ),
        "service_recovery_ms": quality_lab.summarize_samples(
            [400.0, 410.0, 420.0] if recovery_samples is None else recovery_samples
        ),
    }
    if extra_metrics:
        metrics.update(extra_metrics)
    return {
        "format": quality_lab.HW_EVIDENCE_FORMAT,
        "schema_version": quality_lab.SCHEMA_VERSION,
        "build_id": build_id,
        "source_commit": "458cc3a00000",
        "profile": profile,
        "target_class": "qemu_virtual",
        "hardware": {
            "cpu": "kvm-host-x86_64",
            "vcpus": 2,
            "ram_mib": ram_mib,
            "storage": "ide-cd-uefi-iso (rustic-os-desktop.iso)",
            "firmware": "OVMF_CODE_4M.fd",
            "backend": backend,
            "power_profile": "virtual-ac",
        },
        "warmup": 1,
        "sample_count": 3,
        "metrics": metrics,
        "hypotheses": quality_lab.evaluate_hypotheses(metrics, enforce=False),
        "redacted": redacted,
    }


class SummarizeSamplesTests(unittest.TestCase):
    def test_summarize_odd_even_and_percentiles(self):
        odd = quality_lab.summarize_samples([30.0, 10.0, 20.0, 50.0, 40.0])
        self.assertEqual(odd["status"], "ok")
        self.assertEqual(odd["count"], 5)
        self.assertEqual(odd["min"], 10.0)
        self.assertEqual(odd["median"], 30.0)
        self.assertEqual(odd["p95"], 50.0)
        self.assertEqual(odd["worst"], 50.0)

        even = quality_lab.summarize_samples([10.0, 20.0, 30.0, 40.0])
        self.assertEqual(even["median"], 25.0)
        self.assertEqual(even["min"], 10.0)
        self.assertEqual(even["worst"], 40.0)

        twenty = quality_lab.summarize_samples(list(range(1, 21)))
        self.assertEqual(twenty["count"], 20)
        self.assertEqual(twenty["min"], 1.0)
        self.assertEqual(twenty["median"], 10.5)
        self.assertEqual(twenty["p95"], 19.0)
        self.assertEqual(twenty["worst"], 20.0)

    def test_empty_samples_returns_missing_telemetry(self):
        res = quality_lab.summarize_samples([])
        self.assertEqual(res["status"], "missing_telemetry")
        self.assertEqual(res["count"], 0)
        self.assertIsNone(res["min"])
        self.assertIsNone(res["median"])
        self.assertIsNone(res["p95"])
        self.assertIsNone(res["worst"])

    def test_rejects_nan_inf_negative_and_bool(self):
        for bad in (
            [float("nan")],
            [float("inf")],
            [float("-inf")],
            [-0.001],
            [1.0, -5.0],
            [True],
            [False],
            ["123"],
            "123",
        ):
            with self.assertRaises(quality_lab.QualityLabValidationError, msg=f"bad={bad!r}"):
                quality_lab.summarize_samples(bad)


class SchemaValidationTests(unittest.TestCase):
    def test_valid_document_passes(self):
        doc = _make_valid_evidence()
        validated = quality_lab.validate_hw_evidence(doc)
        self.assertEqual(validated["format"], quality_lab.HW_EVIDENCE_FORMAT)

    def test_missing_or_invalid_top_level_and_hardware_fields_fail_closed(self):
        base = _make_valid_evidence()

        bad_mutations = [
            ("format", "legacy-v0"),
            ("schema_version", 2),
            ("schema_version", True),
            ("build_id", ""),
            ("source_commit", "   "),
            ("profile", "Invalid Profile!"),
            ("warmup", -1),
            ("warmup", True),
            ("sample_count", 0),
            ("sample_count", True),
            ("redacted", False),
            ("redacted", "true"),
            ("metrics", {}),
        ]
        for key, value in bad_mutations:
            doc = copy.deepcopy(base)
            doc[key] = value
            with self.assertRaises(quality_lab.QualityLabValidationError, msg=f"{key}={value!r}"):
                quality_lab.validate_hw_evidence(doc)

        for hw_key, bad_val in (
            ("cpu", ""),
            ("vcpus", 0),
            ("vcpus", True),
            ("ram_mib", 32),
            ("ram_mib", False),
            ("storage", ""),
            ("firmware", ""),
            ("backend", ""),
            ("power_profile", ""),
        ):
            doc = copy.deepcopy(base)
            doc["hardware"][hw_key] = bad_val
            with self.assertRaises(quality_lab.QualityLabValidationError, msg=f"hw.{hw_key}={bad_val!r}"):
                quality_lab.validate_hw_evidence(doc)

    def test_metric_invariants_and_unredacted_leak_detection(self):
        # Ordering violation: min > median.
        doc = _make_valid_evidence()
        doc["metrics"]["boot_ms"]["min"] = 2000.0
        with self.assertRaises(quality_lab.QualityLabValidationError):
            quality_lab.validate_hw_evidence(doc)

        # Fabricated median on missing_telemetry must fail closed.
        doc = _make_valid_evidence()
        doc["metrics"]["idle_cpu_pct"] = {
            "status": "missing_telemetry",
            "count": 0,
            "min": None,
            "median": 0.0,
            "p95": None,
            "worst": None,
        }
        with self.assertRaises(quality_lab.QualityLabValidationError):
            quality_lab.validate_hw_evidence(doc)

        # Unredacted `/home/joe` or `db.key` fails closed even if `redacted=True`.
        doc = _make_valid_evidence()
        doc["hardware"]["storage"] = "/home/joe/images/rustic.iso"
        with self.assertRaises(quality_lab.QualityLabValidationError):
            quality_lab.validate_hw_evidence(doc)

        doc2 = _make_valid_evidence()
        doc2["hardware"]["firmware"] = "/etc/keys/db.key"
        with self.assertRaises(quality_lab.QualityLabValidationError):
            quality_lab.validate_hw_evidence(doc2)


class RedactionTests(unittest.TestCase):
    def test_redacts_paths_hostnames_network_ids_and_secrets(self):
        raw = {
            "format": quality_lab.HW_EVIDENCE_FORMAT,
            "redacted": False,
            "path": "/home/joe/projects/rustic-os/out.json",
            "mac_home": "/Users/alice/Documents/test",
            "hostname": "joe-thinkpad-x1",
            "nested": {
                "ipv4": "192.168.1.42",
                "mac_address": "aa:bb:cc:dd:ee:ff",
                "log": (
                    "Loaded /home/joe/keys/db.key from host hostname=devbox01 "
                    "ip 10.20.30.40 mac 00:11:22:33:44:55 "
                    "Authorization: Bearer super_secret_token_999 "
                    "OPENAI_API_KEY=sk-proj1234567890abcdef"
                ),
                "pem": (
                    "-----BEGIN PRIVATE KEY-----\n"
                    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC\n"
                    "-----END PRIVATE KEY-----"
                ),
                "api_key": "raw-secret-value",
            },
        }
        snapshot = copy.deepcopy(raw)
        cleaned = quality_lab.redact_record(raw)
        # Input was not mutated.
        self.assertEqual(raw, snapshot)
        # Root HW-EVIDENCE document marked redacted=True.
        self.assertTrue(cleaned["redacted"])
        self.assertEqual(cleaned["path"], "/home/<redacted>/projects/rustic-os/out.json")
        self.assertEqual(cleaned["mac_home"], "/Users/<redacted>/Documents/test")
        self.assertEqual(cleaned["hostname"], "<redacted>")
        self.assertEqual(cleaned["nested"]["ipv4"], "<redacted>")
        self.assertEqual(cleaned["nested"]["mac_address"], "<redacted>")
        self.assertEqual(cleaned["nested"]["api_key"], "<redacted>")

        serialized = json.dumps(cleaned)
        for forbidden in (
            "/home/joe",
            "/Users/alice",
            "joe-thinkpad-x1",
            "devbox01",
            "192.168.1.42",
            "10.20.30.40",
            "aa:bb:cc:dd:ee:ff",
            "00:11:22:33:44:55",
            "super_secret_token_999",
            "sk-proj1234567890abcdef",
            "db.key",
            "MIIEvgIBADANBgkqhkiG9w0",
            "raw-secret-value",
        ):
            self.assertNotIn(forbidden, serialized, f"leaked secret/PII: {forbidden!r}")

        # Idempotent redaction.
        self.assertEqual(quality_lab.redact_record(cleaned), cleaned)


class RegressionComparatorTests(unittest.TestCase):
    def test_regression_noise_improvement_pass_missing_and_skipped(self):
        baseline = _make_valid_evidence(
            build_id="base-1",
            boot_samples=[1000.0, 1000.0, 1000.0],
            idle_used_samples=[100.0, 100.0, 100.0],
            idle_cpu_samples=[0.5, 0.5, 0.5],
            launch_samples=[100.0, 100.0, 100.0],
            recovery_samples=[500.0, 500.0, 500.0],
        )

        # 1. Identical -> pass.
        same = copy.deepcopy(baseline)
        same["build_id"] = "cand-same"
        res_same = quality_lab.compare_runs(baseline, same)
        self.assertEqual(res_same["verdict"], "pass")
        for m in quality_lab.REQUIRED_METRICS:
            self.assertEqual(res_same["metrics"][m]["classification"], "pass")

        # 2. Deliberately slower boot_ms (+20%) -> regression.
        slower = _make_valid_evidence(
            build_id="cand-slow",
            boot_samples=[1200.0, 1200.0, 1200.0],  # +20% -> regression
            idle_used_samples=[102.0, 102.0, 102.0],  # +2% -> noise
            idle_cpu_samples=[0.4, 0.4, 0.4],  # -20% -> improvement
            launch_samples=[107.0, 107.0, 107.0],  # +7% -> pass (between 5% and 10%)
            recovery_samples=[500.0, 500.0, 500.0],  # 0% -> pass
        )
        res_slow = quality_lab.compare_runs(baseline, slower)
        self.assertEqual(res_slow["verdict"], "regression")
        self.assertEqual(res_slow["metrics"]["boot_ms"]["classification"], "regression")
        self.assertEqual(res_slow["metrics"]["idle_used_mib"]["classification"], "noise")
        self.assertEqual(res_slow["metrics"]["idle_cpu_pct"]["classification"], "improvement")
        self.assertEqual(res_slow["metrics"]["native_launch_ms"]["classification"], "pass")
        self.assertEqual(res_slow["metrics"]["service_recovery_ms"]["classification"], "pass")

        # 3. Minor jitter only -> noise + overall pass.
        jitter = _make_valid_evidence(
            build_id="cand-jitter",
            boot_samples=[1030.0, 1030.0, 1030.0],  # +3%
            idle_used_samples=[98.0, 98.0, 98.0],  # -2%
            idle_cpu_samples=[0.51, 0.51, 0.51],  # +2%
            launch_samples=[99.0, 99.0, 99.0],  # -1%
            recovery_samples=[505.0, 505.0, 505.0],  # +1%
        )
        res_jitter = quality_lab.compare_runs(baseline, jitter)
        self.assertEqual(res_jitter["verdict"], "pass")
        for m in quality_lab.REQUIRED_METRICS:
            self.assertEqual(res_jitter["metrics"][m]["classification"], "noise")

        # 4. Faster -> improvement + overall pass.
        faster = _make_valid_evidence(
            build_id="cand-fast",
            boot_samples=[850.0, 850.0, 850.0],  # -15%
            idle_used_samples=[80.0, 80.0, 80.0],  # -20%
            idle_cpu_samples=[0.3, 0.3, 0.3],  # -40%
            launch_samples=[70.0, 70.0, 70.0],  # -30%
            recovery_samples=[350.0, 350.0, 350.0],  # -30%
        )
        res_fast = quality_lab.compare_runs(baseline, faster)
        self.assertEqual(res_fast["verdict"], "pass")
        for m in quality_lab.REQUIRED_METRICS:
            self.assertEqual(res_fast["metrics"][m]["classification"], "improvement")

        # 5. Missing telemetry -> missing_telemetry (NEVER pass) & verdict=incomplete.
        missing = _make_valid_evidence(
            build_id="cand-missing",
            boot_samples=[1000.0, 1000.0, 1000.0],
            idle_used_samples=[100.0, 100.0, 100.0],
            idle_cpu_samples=[],  # missing_telemetry
            launch_samples=[100.0, 100.0, 100.0],
            recovery_samples=[500.0, 500.0, 500.0],
        )
        res_missing = quality_lab.compare_runs(baseline, missing)
        self.assertEqual(res_missing["metrics"]["idle_cpu_pct"]["classification"], "missing_telemetry")
        self.assertNotEqual(res_missing["metrics"]["idle_cpu_pct"]["classification"], "pass")
        self.assertEqual(res_missing["verdict"], "incomplete")

        # 6. Skipped metric -> skipped (NEVER pass) & verdict=incomplete.
        skipped = copy.deepcopy(baseline)
        skipped["build_id"] = "cand-skipped"
        skipped["metrics"]["service_recovery_ms"] = {
            "status": "skipped",
            "count": 0,
            "min": None,
            "median": None,
            "p95": None,
            "worst": None,
        }
        res_skipped = quality_lab.compare_runs(baseline, skipped)
        self.assertEqual(res_skipped["metrics"]["service_recovery_ms"]["classification"], "skipped")
        self.assertNotEqual(res_skipped["metrics"]["service_recovery_ms"]["classification"], "pass")
        self.assertEqual(res_skipped["verdict"], "incomplete")

        # 7. Optional metric regression (iso_bytes) still triggers regression verdict.
        base_opt = _make_valid_evidence(
            extra_metrics={"iso_bytes": quality_lab.summarize_samples([100_000_000])}
        )
        cand_opt = _make_valid_evidence(
            extra_metrics={"iso_bytes": quality_lab.summarize_samples([120_000_000])}
        )
        res_opt = quality_lab.compare_runs(base_opt, cand_opt)
        self.assertEqual(res_opt["metrics"]["iso_bytes"]["classification"], "regression")
        self.assertEqual(res_opt["verdict"], "regression")

    def test_hardware_mismatch_warns_and_invalid_thresholds_fail(self):
        kvm_run = _make_valid_evidence(backend="qemu-kvm")
        tcg_run = _make_valid_evidence(backend="qemu-tcg")
        comp = quality_lab.compare_runs(kvm_run, tcg_run)
        self.assertTrue(any("hardware.backend" in w for w in comp["warnings"]))

        with self.assertRaises(quality_lab.QualityLabValidationError):
            quality_lab.compare_runs(kvm_run, tcg_run, noise_floor_pct=15.0, regression_threshold_pct=10.0)


class HypothesesTests(unittest.TestCase):
    def test_initial_hypotheses_default_unforced_and_optional_enforce(self):
        self.assertEqual(
            set(quality_lab.INITIAL_HYPOTHESES.keys()),
            {"boot_ms", "idle_used_mib", "idle_cpu_pct", "native_launch_ms", "service_recovery_ms"},
        )
        self.assertEqual(quality_lab.INITIAL_HYPOTHESES["boot_ms"]["target_max"], 5000.0)
        self.assertEqual(quality_lab.INITIAL_HYPOTHESES["idle_used_mib"]["target_max"], 256.0)
        self.assertEqual(quality_lab.INITIAL_HYPOTHESES["idle_cpu_pct"]["target_max"], 1.0)
        self.assertEqual(quality_lab.INITIAL_HYPOTHESES["native_launch_ms"]["target_max"], 200.0)
        self.assertEqual(quality_lab.INITIAL_HYPOTHESES["service_recovery_ms"]["target_max"], 2000.0)

        metrics = {
            "boot_ms": quality_lab.summarize_samples([6000.0]),  # exceeds 5000
            "idle_used_mib": quality_lab.summarize_samples([128.0]),  # meets < 256
            "idle_cpu_pct": quality_lab.summarize_samples([]),  # missing
            "native_launch_ms": quality_lab.summarize_samples([150.0]),
            "service_recovery_ms": {
                "status": "skipped",
                "count": 0,
                "min": None,
                "median": None,
                "p95": None,
                "worst": None,
            },
        }
        unforced = quality_lab.evaluate_hypotheses(metrics, enforce=False)
        self.assertEqual(unforced["boot_ms"]["status"], "hypothesis_not_enforced_until_calibrated")
        self.assertFalse(unforced["boot_ms"]["meets_hypothesis"])
        self.assertEqual(unforced["idle_used_mib"]["status"], "hypothesis_not_enforced_until_calibrated")
        self.assertTrue(unforced["idle_used_mib"]["meets_hypothesis"])
        self.assertEqual(unforced["idle_cpu_pct"]["status"], "missing_telemetry")
        self.assertEqual(unforced["service_recovery_ms"]["status"], "skipped")

        enforced = quality_lab.evaluate_hypotheses(metrics, enforce=True)
        self.assertEqual(enforced["boot_ms"]["status"], "failed_hypothesis")
        self.assertEqual(enforced["idle_used_mib"]["status"], "pass")
        self.assertEqual(enforced["idle_cpu_pct"]["status"], "missing_telemetry")


class FaultDrillSuiteTests(unittest.TestCase):
    def test_all_eight_classes_pass_deterministically(self):
        self.assertEqual(len(quality_lab.FAULT_CLASSES), 8)
        r1 = quality_lab.run_fault_drill_suite(seed=20261228)
        r2 = quality_lab.run_fault_drill_suite(seed=20261228)
        self.assertEqual(r1, r2)
        self.assertEqual(r1["overall_status"], "pass")
        self.assertEqual(r1["seed"], 20261228)
        self.assertIsNone(r1["first_failure"])
        self.assertTrue(r1["durable_state_verified"])
        self.assertTrue(r1["disposable_workspace_only"])
        self.assertEqual(r1["incident_counts"]["total"], 0)
        self.assertEqual(r1["incident_counts"]["failed"], 0)
        self.assertEqual(r1["incident_counts"]["recovered"], 8)
        self.assertEqual([d["fault_class"] for d in r1["drills"]], list(quality_lab.FAULT_CLASSES))

    def test_inject_failure_preserves_seed_first_failure_and_incidents(self):
        for target_class in quality_lab.FAULT_CLASSES:
            report = quality_lab.run_fault_drill_suite(seed=424242, inject_failure=target_class)
            self.assertEqual(report["overall_status"], "fail")
            self.assertEqual(report["seed"], 424242)
            self.assertTrue(report["durable_state_verified"])
            self.assertIsNotNone(report["first_failure"])
            self.assertEqual(report["first_failure"]["fault_class"], target_class)
            self.assertEqual(report["first_failure"]["seed"], 424242)
            self.assertIn("--seed 424242", report["first_failure"]["repro_command"])
            self.assertEqual(report["incident_counts"]["total"], 1)
            self.assertEqual(report["incident_counts"]["failed"], 1)
            self.assertEqual(report["incident_counts"]["by_class"][target_class], 1)

    def test_unknown_inject_failure_rejected(self):
        with self.assertRaises(quality_lab.QualityLabValidationError):
            quality_lab.run_fault_drill_suite(inject_failure="nonexistent_fault")


class LifespanMatrixAndContractsTests(unittest.TestCase):
    def test_five_tiers_channels_contracts_and_schedules(self):
        matrix = quality_lab.build_lifespan_matrix()
        tiers = matrix["lifespan_tiers"]
        self.assertEqual(
            list(tiers.keys()),
            [
                "minimal_512m",
                "lite_1g",
                "standard_2_4g",
                "professional_8_16g",
                "ai_workstation_32g",
            ],
        )
        self.assertEqual(tiers["minimal_512m"]["recommended_profile"], "core")
        self.assertEqual(tiers["lite_1g"]["recommended_profile"], "desktop")
        self.assertEqual(tiers["standard_2_4g"]["recommended_profile"], "desktop")
        self.assertEqual(tiers["professional_8_16g"]["recommended_profile"], "developer")
        self.assertEqual(tiers["ai_workstation_32g"]["recommended_profile"], "intelligence")
        self.assertFalse(tiers["ai_workstation_32g"]["qemu_profile_supported"])

        # Honest 16 GiB kernel frame-bitmap / boot-profile limitation documented.
        ai_notes = " ".join(tiers["ai_workstation_32g"]["known_limitations"])
        self.assertIn("16 GiB", ai_notes)
        self.assertIn("kernel/src/arch/x86_64/memory/physical.rs", ai_notes)
        for tier in tiers.values():
            self.assertEqual(tier["physical_validation_status"], "unmeasured_physical")

        self.assertEqual(
            set(matrix["release_channels"].keys()),
            {"canary", "stable", "lts-candidate"},
        )
        self.assertEqual(
            matrix["contract_versions"],
            {
                "process_abi": 65536,
                "ipc_version": 1,
                "rbus_wire": "v2",
                "audit_entry": "v2",
                "agent_policy": "rustic-agent-policy-v1",
                "image_profile": "rustic-image-profile-v1",
                "hw_evidence": "rustic-hw-evidence-v1",
                "rpkg": "v1",
            },
        )
        rel_targets = matrix["schedule_profiles"]["release"]["endurance_targets"]
        self.assertEqual(rel_targets["uptime_hours"], 72)
        self.assertEqual(rel_targets["suspend_cycles"], 100)
        self.assertEqual(rel_targets["install_remove_cycles"], 1000)
        self.assertEqual(rel_targets["interrupted_writes"], 100)


class TelemetryParsersTests(unittest.TestCase):
    def test_guest_shell_parsers_and_backend_detection(self):
        mem = quality_lab.parse_mem_output(
            "mem\nfree_frames=98304 heap_pages=512 ipc_channels=14\nrustic> ",
            ram_mib=512,
        )
        self.assertEqual(mem["free_frames"], 98304)
        self.assertEqual(mem["heap_pages"], 512)
        self.assertEqual(mem["ipc_channels"], 14)
        self.assertAlmostEqual(mem["idle_free_mib"], 384.0, places=3)
        self.assertAlmostEqual(mem["idle_used_mib"], 128.0, places=3)
        self.assertAlmostEqual(mem["kernel_heap_mib"], 2.0, places=3)
        self.assertAlmostEqual(mem["non_heap_used_mib"], 126.0, places=3)

        ps = quality_lab.parse_ps_output(
            "PID  STATE    PREEMPT  PROGRAM\n"
            "1    READY    12       supervisor\n"
            "2    RUNNING  5        shell\n"
            "3    BLOCKED  9        vfs-srv\n"
        )
        self.assertEqual(ps["process_count"], 3)
        self.assertEqual(ps["programs"], ["supervisor", "shell", "vfs-srv"])

        idx_ok = quality_lab.parse_index_stats_output(
            "index docs=42 terms=318 revisions=7 vault_excluded=1\n"
        )
        self.assertEqual(idx_ok["status"], "ok")
        self.assertEqual(idx_ok["docs"], 42)
        self.assertEqual(idx_ok["vault_excluded"], 1)

        idx_missing = quality_lab.parse_index_stats_output("index stats: unavailable\n")
        self.assertEqual(idx_missing["status"], "missing_telemetry")

        edition = quality_lab.parse_edition_conf_output(
            "cat /etc/sys/edition.conf\n"
            "format=rustic-edition-v1\n"
            "profile=desktop\n"
            "ai_local=0\n"
            "rustic> "
        )
        self.assertEqual(edition["profile"], "desktop")
        self.assertEqual(edition["ai_local"], "0")

        tcg = quality_lab.detect_qemu_backend(Path("/nonexistent/kvm-device"))
        self.assertEqual(tcg["backend"], "qemu-tcg")


class DashboardHtmlTests(unittest.TestCase):
    def test_self_contained_zero_cdn_and_zero_pii_leak(self):
        leaky_baseline = _make_valid_evidence(build_id="base-<script>alert(1)</script>")
        leaky_baseline["redacted"] = False
        leaky_baseline["hardware"]["storage"] = "/home/joe/isos/rustic.iso (ip 192.168.55.9)"
        leaky_baseline["notes"] = "Bearer very_secret_bearer_token db.key aa:bb:cc:dd:ee:ff"

        candidate = _make_valid_evidence(
            build_id="cand-002",
            boot_samples=[1250.0, 1260.0, 1270.0],
        )
        comp = quality_lab.compare_runs(
            quality_lab.redact_record(leaky_baseline),
            candidate,
        )
        fault_rep = quality_lab.run_fault_drill_suite(seed=777, inject_failure="hot_unplug")

        rendered = quality_lab.render_dashboard_html(
            [leaky_baseline, candidate],
            comparison=comp,
            fault_report=fault_rep,
        )

        # Self-contained zero-CDN guarantee.
        self.assertNotIn("http://", rendered)
        self.assertNotIn("https://", rendered)
        self.assertIn("<!DOCTYPE html>", rendered)
        self.assertIn("<style>", rendered)

        # Zero PII / secrets leaked, and XSS escaped.
        for forbidden in (
            "/home/joe",
            "192.168.55.9",
            "very_secret_bearer_token",
            "db.key",
            "aa:bb:cc:dd:ee:ff",
            "<script>alert(1)</script>",
        ):
            self.assertNotIn(forbidden, rendered, f"forbidden content in HTML: {forbidden!r}")

        # Contains key dashboard sections.
        self.assertIn("hypothesis_not_enforced_until_calibrated", rendered)
        self.assertIn("Regression Comparison", rendered)
        self.assertIn("Fault-Drill Incident Summary", rendered)
        self.assertIn("ai_workstation_32g", rendered)
        self.assertIn("rustic-agent-policy-v1", rendered)


class QualityLabCliTests(unittest.TestCase):
    def test_parser_supports_all_subcommands(self):
        parser = quality_lab_cli.build_parser()
        args = parser.parse_args(
            [
                "collect",
                "--profile",
                "core",
                "--iso",
                "test.iso",
                "--ram-mib",
                "1024",
                "--samples",
                "3",
                "--warmup",
                "1",
                "--output",
                "out.json",
                "--html",
                "out.html",
            ]
        )
        self.assertEqual(args.command, "collect")
        self.assertEqual(args.profile, "core")
        self.assertEqual(args.ram_mib, 1024)
        self.assertEqual(args.samples, 3)
        self.assertEqual(args.warmup, 1)

        args_cmp = parser.parse_args(
            ["compare", "a.json", "b.json", "--noise-floor-pct", "3.0", "--regression-threshold-pct", "8.0", "--json"]
        )
        self.assertEqual(args_cmp.command, "compare")
        self.assertEqual(args_cmp.noise_floor_pct, 3.0)
        self.assertEqual(args_cmp.regression_threshold_pct, 8.0)
        self.assertTrue(args_cmp.json)

    def test_cli_matrix_fault_compare_dashboard_and_mocked_collect(self):
        with tempfile.TemporaryDirectory(prefix="rustic-qlab-cli-test-") as tmp:
            tmp_dir = Path(tmp)

            # 1. matrix --json
            buf = io.StringIO()
            with mock.patch.object(sys, "stdout", buf):
                rc = quality_lab_cli.main(["matrix", "--json"])
            self.assertEqual(rc, 0)
            mat = json.loads(buf.getvalue())
            self.assertEqual(len(mat["lifespan_tiers"]), 5)
            self.assertEqual(mat["contract_versions"]["process_abi"], 65536)

            # 2. fault-check --json (clean pass & injected failure)
            fault_out = tmp_dir / "fault.json"
            buf = io.StringIO()
            with mock.patch.object(sys, "stdout", buf):
                rc = quality_lab_cli.main(
                    ["fault-check", "--seed", "12345", "--output", str(fault_out), "--json"]
                )
            self.assertEqual(rc, 0)
            fault_doc = json.loads(buf.getvalue())
            self.assertEqual(fault_doc["overall_status"], "pass")
            self.assertTrue(fault_out.is_file())

            buf = io.StringIO()
            with mock.patch.object(sys, "stdout", buf):
                rc = quality_lab_cli.main(
                    ["fault-check", "--seed", "12345", "--inject-failure", "corrupt_fixture", "--json"]
                )
            self.assertEqual(rc, 1)
            fail_doc = json.loads(buf.getvalue())
            self.assertEqual(fail_doc["first_failure"]["fault_class"], "corrupt_fixture")

            # 3. compare --json (pass=0, regression=1, incomplete=2)
            base_path = tmp_dir / "base.json"
            pass_path = tmp_dir / "cand_pass.json"
            reg_path = tmp_dir / "cand_reg.json"
            inc_path = tmp_dir / "cand_inc.json"

            base_doc = _make_valid_evidence(build_id="base-cli")
            pass_doc = _make_valid_evidence(build_id="pass-cli")
            reg_doc = _make_valid_evidence(build_id="reg-cli", boot_samples=[1300.0, 1300.0, 1300.0])
            inc_doc = _make_valid_evidence(build_id="inc-cli", idle_cpu_samples=[])

            for p, d in (
                (base_path, base_doc),
                (pass_path, pass_doc),
                (reg_path, reg_doc),
                (inc_path, inc_doc),
            ):
                p.write_text(json.dumps(d), encoding="utf-8")

            for cand_path, expected_rc, expected_verdict in (
                (pass_path, 0, "pass"),
                (reg_path, 1, "regression"),
                (inc_path, 2, "incomplete"),
            ):
                buf = io.StringIO()
                with mock.patch.object(sys, "stdout", buf):
                    rc = quality_lab_cli.main(["compare", str(base_path), str(cand_path), "--json"])
                self.assertEqual(rc, expected_rc)
                parsed = json.loads(buf.getvalue())
                self.assertEqual(parsed["verdict"], expected_verdict)

            # 4. dashboard
            dash_html = tmp_dir / "dashboard.html"
            buf = io.StringIO()
            with mock.patch.object(sys, "stdout", buf):
                rc = quality_lab_cli.main(
                    [
                        "dashboard",
                        str(base_path),
                        str(reg_path),
                        "--baseline",
                        str(base_path),
                        "--candidate",
                        str(reg_path),
                        "--fault-report",
                        str(fault_out),
                        "--output",
                        str(dash_html),
                    ]
                )
            self.assertEqual(rc, 0)
            html_text = dash_html.read_text(encoding="utf-8")
            self.assertNotIn("http://", html_text)
            self.assertNotIn("https://", html_text)
            self.assertIn("base-cli", html_text)
            self.assertIn("reg-cli", html_text)

            # 5. collect (mocked QEMU collection)
            collect_json = tmp_dir / "collected.json"
            collect_html = tmp_dir / "collected.html"
            with mock.patch.object(
                quality_lab, "collect_qemu_hw_evidence", return_value=base_doc
            ) as mocked_collect:
                buf = io.StringIO()
                with mock.patch.object(sys, "stdout", buf):
                    rc = quality_lab_cli.main(
                        [
                            "collect",
                            "--profile",
                            "desktop",
                            "--ram-mib",
                            "512",
                            "--samples",
                            "1",
                            "--output",
                            str(collect_json),
                            "--html",
                            str(collect_html),
                        ]
                    )
                self.assertEqual(rc, 0)
                mocked_collect.assert_called_once()
                self.assertTrue(collect_html.is_file())


if __name__ == "__main__":
    unittest.main()
