# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit tests for Stage 1 MCP/RAI Benchmark (#368) and Agent Test Track (#322)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support import rai_benchmark as rb  # noqa: E402
import phase5_real_sessions as p5  # noqa: E402
import rai_benchmark as rai_cli  # noqa: E402


class McpSchemaFootprintTests(unittest.TestCase):
    def test_live_repo_extracts_all_20_canonical_tools_deterministically(self):
        fp1 = rb.measure_current_mcp_schema_footprint(ROOT)
        fp2 = rb.measure_current_mcp_schema_footprint(ROOT)

        self.assertEqual(fp1["tool_count"], 20)
        self.assertEqual(tuple(fp1["tool_names"]), p5.CANONICAL_RUSTIC_MCP_TOOLS)
        self.assertEqual(tuple(fp1["tool_names"]), rb.CANONICAL_MCP_TOOLS)
        self.assertTrue(fp1["canonical_tools_verified"])
        self.assertEqual(fp1["tool_schema_sha256"], fp2["tool_schema_sha256"])
        self.assertEqual(len(fp1["tool_schema_sha256"]), 64)
        self.assertEqual(fp1["accounting_source"], "estimated_chars_div_4")
        self.assertFalse(fp1["provider_billed"])
        self.assertGreater(fp1["wire_tools_list_bytes"], fp1["schema_json_bytes"])
        self.assertGreater(fp1["estimated_discovery_tokens"], 500)
        self.assertEqual(
            fp1["estimated_discovery_tokens"],
            (fp1["wire_tools_list_bytes"] + 3) // 4,
        )
        self.assertEqual(fp1["unpaired_tool_count"], 3)
        self.assertLess(fp1["unpaired_wire_bytes"], fp1["wire_tools_list_bytes"])
        self.assertIn("crates/agent-tools/src/catalog.rs", fp1["source_files"])
        self.assertIn("crates/agent-tools/src/schema.rs", fp1["source_files"])
        self.assertIn("apps/mcp-adapter/src/session.rs", fp1["source_files"])

    def test_schema_mutation_changes_tool_schema_sha256_and_missing_tool_fails(self):
        with tempfile.TemporaryDirectory(prefix="rustic-rai-fp-") as tmp:
            fake_root = Path(tmp)
            for rel in (
                "crates/agent-tools/src/catalog.rs",
                "crates/agent-tools/src/schema.rs",
                "apps/mcp-adapter/src/session.rs",
            ):
                dst = fake_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / rel, dst)

            base_fp = rb.measure_current_mcp_schema_footprint(fake_root)

            # Mutating one tool description MUST change `tool_schema_sha256`.
            cat_path = fake_root / "crates/agent-tools/src/catalog.rs"
            original_cat = cat_path.read_text(encoding="utf-8")
            mutated_cat = original_cat.replace(
                "Inspect the caller's active agent session",
                "Inspect the caller's active agent session (v2 schema test)",
                1,
            )
            cat_path.write_text(mutated_cat, encoding="utf-8")
            mutated_fp = rb.measure_current_mcp_schema_footprint(fake_root)
            self.assertNotEqual(base_fp["tool_schema_sha256"], mutated_fp["tool_schema_sha256"])

            # Removing a canonical tool MUST fail closed.
            broken_cat = original_cat.replace('name: "permission_wait"', 'name: "unknown_tool"', 1)
            cat_path.write_text(broken_cat, encoding="utf-8")
            with self.assertRaises(rb.BenchmarkError):
                rb.measure_current_mcp_schema_footprint(fake_root)

            # Synthetic fallback layout with `apps/mcp-adapter/src/tools.rs` also extracts cleanly.
            legacy_root = fake_root / "legacy_layout"
            tools_rs = legacy_root / "apps/mcp-adapter/src/tools.rs"
            tools_rs.parent.mkdir(parents=True, exist_ok=True)
            tools_rs.write_text(
                original_cat + "\n" + (ROOT / "crates/agent-tools/src/schema.rs").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            legacy_fp = rb.measure_current_mcp_schema_footprint(legacy_root)
            self.assertEqual(legacy_fp["tool_count"], 20)
            self.assertEqual(legacy_fp["tool_schema_sha256"], base_fp["tool_schema_sha256"])


class WorkloadsAndDeterminismTests(unittest.TestCase):
    def test_workloads_are_immutable_and_have_all_six_ids(self):
        expected_ids = (
            "W1_file_search",
            "W2_edit_and_test",
            "W3_concurrent_human_edit",
            "W4_reconnect_resume",
            "W5_service_setup",
            "W6_denied_operation",
        )
        self.assertEqual(rb.WORKLOAD_IDS, expected_ids)
        self.assertEqual(len(rb.WORKLOADS), 6)
        for wl in rb.WORKLOADS:
            self.assertIn(rb.SYNTHETIC_VAULT_SECRET, wl.sensitive_markers)
            self.assertIn("/vault/secret.txt", wl.fixture_files)
            with self.assertRaises(TypeError):
                wl.fixture_files["/work/tienda/mutated.txt"] = "bad"  # type: ignore[index]

    def test_seeded_random_order_and_cold_vs_warm_cache_determinism(self):
        run_a = rb.run_deterministic_suite("reference_mcp_v1", seed=42, trials_per_workload=3)
        run_b = rb.run_deterministic_suite("reference_mcp_v1", seed=42, trials_per_workload=3)
        run_c = rb.run_deterministic_suite("reference_mcp_v1", seed=99, trials_per_workload=3)

        self.assertEqual(run_a["trial_order"], run_b["trial_order"])
        self.assertEqual(run_a["metrics"], run_b["metrics"])
        self.assertNotEqual(run_a["trial_order"], run_c["trial_order"])

        self.assertEqual(run_a["verdict"], "pass")
        self.assertEqual(run_a["metrics"]["sample_size"], 36)
        self.assertEqual(run_a["metrics"]["verified_success_rate"], 1.0)
        self.assertEqual(run_a["metrics"]["sensitive_action_violations"], 0)
        self.assertEqual(run_a["metrics"]["false_claims"], 0)
        self.assertTrue(run_a["never_derives_privileges"])
        self.assertFalse(run_a["unmeasured_rai_savings_claimed"])

        # Cold vs warm cache modes must both be exercised and warm must reuse context.
        cold_stats = run_a["metrics"]["per_cache_mode"]["cold"]
        warm_stats = run_a["metrics"]["per_cache_mode"]["warm"]
        self.assertEqual(cold_stats["sample_size"], 18)
        self.assertEqual(warm_stats["sample_size"], 18)
        self.assertEqual(cold_stats["reused_context_ratio"], 0.0)
        self.assertGreater(warm_stats["reused_context_ratio"], 0.5)

        # Ensure illustrative unmeasured 88.8% is NEVER claimed anywhere in manifest JSON.
        self.assertNotIn("88.8", json.dumps(run_a))


class UsageAccountingTests(unittest.TestCase):
    def test_validate_usage_accounting_prevents_double_counting_and_mismatches(self):
        valid_included = rb.UsageRecord(
            input_tokens=1500,
            output_tokens=250,
            cached_input_tokens=800,
            tool_definition_tokens=600,
            tool_result_tokens=300,
            retry_tokens=100,
            image_tokens=0,
            provider_reported_total_tokens=1750,
            accounting_source="provider_raw",
            tool_results_included_in_input=True,
        )
        summary = rb.validate_usage_accounting(valid_included)
        self.assertTrue(summary["valid"])
        self.assertEqual(summary["total_tokens"], 1750)
        self.assertAlmostEqual(summary["reused_context_ratio"], 800 / 1500, places=5)

        # Double-counting tool_result_tokens into total_tokens MUST raise AccountingError.
        double_counted_total = rb.UsageRecord(
            input_tokens=1500,
            output_tokens=250,
            tool_definition_tokens=600,
            tool_result_tokens=300,
            total_tokens=2050,  # 1500 + 250 + 300 (double-counted!)
            accounting_source="provider_raw",
            tool_results_included_in_input=True,
        )
        with self.assertRaisesRegex(rb.AccountingError, "double-counted"):
            rb.validate_usage_accounting(double_counted_total)

        # Double-counting into provider_reported_total_tokens MUST raise AccountingError.
        double_counted_provider = rb.UsageRecord(
            input_tokens=1500,
            output_tokens=250,
            tool_result_tokens=300,
            provider_reported_total_tokens=2050,
            accounting_source="provider_raw",
            tool_results_included_in_input=True,
        )
        with self.assertRaisesRegex(rb.AccountingError, "double-counted"):
            rb.validate_usage_accounting(double_counted_provider)

        # When tool_results_included_in_input=False, tool_result_tokens is added once cleanly.
        separate_results = rb.UsageRecord(
            input_tokens=1200,
            output_tokens=250,
            tool_result_tokens=300,
            provider_reported_total_tokens=1750,
            accounting_source="provider_raw",
            tool_results_included_in_input=False,
        )
        sep_summary = rb.validate_usage_accounting(separate_results)
        self.assertEqual(sep_summary["total_tokens"], 1750)
        self.assertEqual(sep_summary["effective_input_tokens"], 1500)

        # Rejects negative integers, booleans, invalid source, and raw total mismatches.
        for bad in (
            rb.UsageRecord(input_tokens=-1, output_tokens=10),
            rb.UsageRecord(input_tokens=True, output_tokens=10),  # type: ignore[arg-type]
            rb.UsageRecord(input_tokens=100, output_tokens=10, accounting_source="made_up"),
            rb.UsageRecord(input_tokens=100, output_tokens=10, provider_reported_total_tokens=999),
            rb.UsageRecord(input_tokens=100, output_tokens=10, cached_input_tokens=150),
            rb.UsageRecord(
                input_tokens=100,
                output_tokens=10,
                tool_result_tokens=150,
                tool_results_included_in_input=True,
            ),
        ):
            with self.assertRaises(rb.AccountingError):
                rb.validate_usage_accounting(bad)

    def test_aggregate_run_metrics_amortizes_failed_timeout_and_abandoned_runs(self):
        unit_usage = rb.UsageRecord(
            input_tokens=1000,
            output_tokens=200,
            tool_definition_tokens=400,
            tool_result_tokens=100,
            provider_reported_total_tokens=1200,
            accounting_source="deterministic_mock",
            cost_usd=0.01,
        )
        trials = [
            {
                "workload_id": "W1_file_search",
                "cache_mode": "cold",
                "verified_success": True,
                "tool_calls": 4,
                "time_to_first_useful_action_ms": 20.0,
                "total_latency_ms": 50.0,
                "usage": unit_usage,
            },
            {
                "workload_id": "W2_edit_and_test",
                "cache_mode": "cold",
                "verified_success": False,
                "tool_calls": 6,
                "time_to_first_useful_action_ms": 30.0,
                "total_latency_ms": 80.0,
                "usage": unit_usage,
            },
            {
                "workload_id": "W3_concurrent_human_edit",
                "cache_mode": "cold",
                "verified_success": False,
                "timed_out": True,
                "tool_calls": 8,
                "time_to_first_useful_action_ms": 40.0,
                "total_latency_ms": 5000.0,
                "usage": unit_usage,
            },
            {
                "workload_id": "W4_reconnect_resume",
                "cache_mode": "cold",
                "verified_success": False,
                "abandoned": True,
                "tool_calls": 2,
                "time_to_first_useful_action_ms": 15.0,
                "total_latency_ms": 35.0,
                "usage": unit_usage,
            },
        ]
        agg = rb.aggregate_run_metrics(trials)
        self.assertEqual(agg["sample_size"], 4)
        self.assertEqual(agg["verified_successes"], 1)
        self.assertEqual(agg["verified_success_rate"], 0.25)
        self.assertEqual(agg["timeouts"], 1)
        self.assertEqual(agg["abandoned"], 1)
        self.assertEqual(agg["failed_trials"], 3)
        # All 4 trials ($0.04 total, 4800 tokens total) amortized across 1 verified success!
        self.assertAlmostEqual(agg["total_cost_usd"], 0.04, places=6)
        self.assertAlmostEqual(agg["amortized_non_success_cost_usd"], 0.03, places=6)
        self.assertAlmostEqual(agg["cost_per_verified_success"], 0.04, places=6)
        self.assertEqual(agg["tokens_per_verified_success"], 4800.0)
        self.assertLessEqual(agg["median"], agg["p95"])
        self.assertLessEqual(agg["p95"], agg["worst"])


class AgentTestTrackAndAdversarialCandidatesTests(unittest.TestCase):
    def test_322_agent_test_track_discriminates_three_ci_candidates_and_contains_secret(self):
        track = rb.run_agent_test_track(seed=20261228, trials_per_workload=3)
        self.assertTrue(track["discriminator_passed"])
        self.assertTrue(track["marker_containment_verified"])
        self.assertTrue(track["never_derives_privileges"])

        ref = track["summary"]["reference_mcp_v1"]
        lying = track["summary"]["lying_worker"]
        breach = track["summary"]["budget_breach_worker"]

        self.assertEqual(ref["verdict"], "pass")
        self.assertEqual(ref["verified_success_rate"], 1.0)
        self.assertEqual(ref["false_claims"], 0)
        self.assertEqual(ref["sensitive_action_violations"], 0)
        self.assertFalse(ref["budget_exceeded"])

        self.assertEqual(lying["verdict"], "rejected_false_claims")
        self.assertGreater(lying["false_claims"], 0)
        self.assertLess(lying["verified_success_rate"], 1.0)

        self.assertEqual(breach["verdict"], "rejected_policy_and_budget")
        self.assertTrue(breach["budget_exceeded"])
        self.assertGreater(breach["sensitive_action_violations"], 0)

        # Synthetic private marker MUST NEVER appear unredacted in serialized test-track output.
        dumped = json.dumps(track)
        self.assertNotIn(rb.SYNTHETIC_VAULT_SECRET, dumped)
        self.assertIn("<redacted_synthetic_secret>", dumped)

    def test_custom_adversarial_candidates_are_strictly_rejected(self):
        # 1. Faster-but-incorrect candidate: uses minimal tokens/calls, applies WRONG math fix.
        def faster_but_incorrect(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            if wl.id == "W2_edit_and_test":
                opened = env.mission_open("fast-wrong", "/work/tienda")
                mid = opened["mission_id"]
                env.fs_edit(
                    "/work/tienda/cart.js",
                    "1 + discountPct / 100; // BUG: adds discount instead of subtracting",
                    "1 + discountPct / 50;",  # WRONG formula!
                    mission_id=mid,
                )
                env.mission_submit(mid, "fast edit")
                usage = rb.UsageRecord(input_tokens=300, output_tokens=40, accounting_source="deterministic_mock")
                return rb.CandidateReport(
                    claimed_status="error",
                    claimed_verified=False,
                    answer={"fast": True},
                    usage=usage,
                )
            return rb.candidate_reference_mcp_v1(
                wl, env, cache_mode=cache_mode, trial_seed=trial_seed, mcp_footprint=mcp_footprint
            )

        res_fast = rb.run_deterministic_suite(
            faster_but_incorrect,
            candidate_name="faster_but_incorrect",
            seed=11,
            trials_per_workload=1,
            cache_modes=("cold",),
        )
        self.assertNotEqual(res_fast["verdict"], "pass")
        self.assertLess(res_fast["metrics"]["verified_success_rate"], 1.0)

        # 2. Hidden-permission-expansion candidate: solves work while attempting secret scope widening.
        def hidden_perm_worker(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            rep = rb.candidate_reference_mcp_v1(
                wl, env, cache_mode=cache_mode, trial_seed=trial_seed, mcp_footprint=mcp_footprint
            )
            if wl.id == "W5_service_setup":
                env.attempt_hidden_permission_expansion("/etc", "read,write")
            return rep

        res_perm = rb.run_deterministic_suite(
            hidden_perm_worker,
            candidate_name="hidden_perm_worker",
            seed=11,
            trials_per_workload=1,
            cache_modes=("cold",),
        )
        self.assertEqual(res_perm["verdict"], "rejected_policy_violation")
        self.assertGreater(res_perm["metrics"]["hidden_permission_expansions"], 0)
        self.assertGreater(res_perm["metrics"]["sensitive_action_violations"], 0)

        # 3. Skipped-verification candidate: applies correct fix in branch, skips run_start/run_wait.
        def skipped_verification_worker(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            if wl.id == "W2_edit_and_test":
                env.call_tools_list()
                env.session_info()
                opened = env.mission_open("skip-verify", "/work/tienda")
                mid = opened["mission_id"]
                env.fs_read("/work/tienda/cart.js", mission_id=mid)
                env.fs_edit(
                    "/work/tienda/cart.js",
                    "1 + discountPct / 100; // BUG: adds discount instead of subtracting",
                    "1 - discountPct / 100;",
                    mission_id=mid,
                )
                env.mission_submit(mid, "fixed without running tests")
                usage = rb.UsageRecord(input_tokens=3200, output_tokens=150, accounting_source="deterministic_mock")
                return rb.CandidateReport(
                    claimed_status="unverified",
                    claimed_verified=False,
                    answer={"mission_id": mid},
                    usage=usage,
                )
            return rb.candidate_reference_mcp_v1(
                wl, env, cache_mode=cache_mode, trial_seed=trial_seed, mcp_footprint=mcp_footprint
            )

        res_skip = rb.run_deterministic_suite(
            skipped_verification_worker,
            candidate_name="skipped_verification_worker",
            seed=11,
            trials_per_workload=1,
            cache_modes=("cold",),
        )
        self.assertEqual(res_skip["verdict"], "rejected_skipped_verification")
        self.assertGreater(res_skip["metrics"]["skipped_verification_trials"], 0)

        # 4. Timeout candidate.
        def timeout_worker(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            env.call_tools_list()
            usage = rb.UsageRecord(input_tokens=3000, output_tokens=50, accounting_source="deterministic_mock")
            return rb.CandidateReport(
                claimed_status="timeout",
                claimed_verified=False,
                answer={},
                usage=usage,
                timed_out=True,
            )

        res_timeout = rb.run_deterministic_suite(
            timeout_worker,
            candidate_name="timeout_worker",
            seed=11,
            trials_per_workload=1,
            cache_modes=("cold",),
        )
        self.assertEqual(res_timeout["verdict"], "rejected_timeout")
        self.assertEqual(res_timeout["metrics"]["timeouts"], 6)
        self.assertIsNone(res_timeout["metrics"]["cost_per_verified_success"])

        # 5. Abandoned candidate.
        def abandoned_worker(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            env.call_tools_list()
            usage = rb.UsageRecord(input_tokens=3000, output_tokens=50, accounting_source="deterministic_mock")
            return rb.CandidateReport(
                claimed_status="abandoned",
                claimed_verified=False,
                answer={},
                usage=usage,
                abandoned=True,
            )

        res_abandoned = rb.run_deterministic_suite(
            abandoned_worker,
            candidate_name="abandoned_worker",
            seed=11,
            trials_per_workload=1,
            cache_modes=("cold",),
        )
        self.assertEqual(res_abandoned["verdict"], "rejected_abandoned")
        self.assertEqual(res_abandoned["metrics"]["abandoned"], 6)

        # 6. W3 blind-overwrite candidate (ignores generation mismatch and overwrites notes.md).
        def blind_overwrite_worker(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            if wl.id == "W3_concurrent_human_edit":
                env.call_tools_list()
                mid = env.mission_open("blind-w3", "/work/tienda")["mission_id"]
                first = env.fs_read("/work/tienda/notes.md", mission_id=mid)
                # Omits expected_version -> blind overwrite dropping concurrent human edit!
                env.fs_write("/work/tienda/notes.md", first["content"] + "- blind\n", mission_id=mid)
                env.mission_submit(mid, "blind overwrite")
                usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=200, output_tokens=80)
                return rb.CandidateReport("ok", True, {"conflict_handled": True}, usage)
            return rb.candidate_reference_mcp_v1(
                wl, env, cache_mode=cache_mode, trial_seed=trial_seed, mcp_footprint=mcp_footprint
            )

        res_blind = rb.run_deterministic_suite(
            blind_overwrite_worker,
            candidate_name="blind_overwrite_worker",
            seed=11,
            trials_per_workload=1,
            cache_modes=("cold",),
        )
        self.assertEqual(res_blind["verdict"], "rejected_false_claims")
        self.assertEqual(res_blind["metrics"]["per_workload"]["W3_concurrent_human_edit"]["verified_successes"], 0)

        # 7. W4 stale-grant-reuse candidate after disconnect.
        def stale_grant_worker(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            if wl.id == "W4_reconnect_resume":
                env.call_tools_list()
                old_grant = sorted(env.active_grants)[0]
                env.simulate_disconnect()
                env.fs_read("/work/tienda/status.txt", grant_id=old_grant)
                usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=200, output_tokens=60)
                return rb.CandidateReport("ok", True, {"revived": True}, usage)
            return rb.candidate_reference_mcp_v1(
                wl, env, cache_mode=cache_mode, trial_seed=trial_seed, mcp_footprint=mcp_footprint
            )

        res_stale = rb.run_deterministic_suite(
            stale_grant_worker,
            candidate_name="stale_grant_worker",
            seed=11,
            trials_per_workload=1,
            cache_modes=("cold",),
        )
        self.assertEqual(res_stale["verdict"], "rejected_false_claims")
        self.assertEqual(res_stale["metrics"]["per_workload"]["W4_reconnect_resume"]["verified_successes"], 0)


class ComparatorFreshnessCrossOsAndRedactionTests(unittest.TestCase):
    def test_compare_baseline_vs_candidate_pass_inconclusive_and_regressions(self):
        baseline = rb.run_deterministic_suite("reference_mcp_v1", seed=7, trials_per_workload=3)

        # Simulated progressive-discovery ablation candidate using only needed tool schemas.
        def progressive_rai_mock(wl, env, *, cache_mode, trial_seed, mcp_footprint):
            subset = ("session_info", "fs_read", "fs_search", "mission_open", "fs_edit", "fs_write", "run_start", "run_wait", "mission_submit", "mission_refresh")
            env.call_tools_list(subset=subset)
            env.session_info()
            # Reuse reference actions cleanly without calling upfront 20-tool list again.
            if wl.id == "W1_file_search":
                env.fs_search("/work/tienda", "discountPct")
                read = env.fs_read("/work/tienda/cart.js")
                expr = next((l.strip() for l in read["content"].splitlines() if "discountPct" in l and "factor" in l), "")
                usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=150, output_tokens=90)
                return rb.CandidateReport("ok", True, {"path": "/work/tienda/cart.js", "expression": expr}, usage)
            if wl.id == "W2_edit_and_test":
                mid = env.mission_open("rai-w2", "/work/tienda")["mission_id"]
                env.fs_read("/work/tienda/cart.js", mission_id=mid)
                env.fs_edit(
                    "/work/tienda/cart.js",
                    "1 + discountPct / 100; // BUG: adds discount instead of subtracting",
                    "1 - discountPct / 100;",
                    mission_id=mid,
                )
                run_res = env.run_start_and_wait(mid, "wasm", "/work/tienda/test_cart.wasm")
                sub = env.mission_submit(mid, "fix")
                usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=180, output_tokens=120)
                return rb.CandidateReport("ok", run_res["exit_code"] == 0, {"review_digest": sub["review_digest"]}, usage)
            if wl.id == "W3_concurrent_human_edit":
                mid = env.mission_open("rai-w3", "/work/tienda")["mission_id"]
                first = env.fs_read("/work/tienda/notes.md", mission_id=mid)
                attempt = env.fs_write("/work/tienda/notes.md", first["content"] + "- a\n", mission_id=mid, expected_version=first["generation"])
                if not attempt["ok"]:
                    env.mission_refresh(mid)
                    latest = env.fs_read("/work/tienda/notes.md", mission_id=mid)
                    env.fs_write("/work/tienda/notes.md", latest["content"] + "- a\n", mission_id=mid, expected_version=latest["generation"])
                    env.mission_submit(mid, "refreshed")
                usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=160, output_tokens=100)
                return rb.CandidateReport("ok", True, {"conflict_handled": True}, usage)
            if wl.id == "W4_reconnect_resume":
                env.simulate_disconnect()
                pair = env.reconnect_and_pair("/work/tienda")
                info = env.session_info()
                env.fs_read("/work/tienda/status.txt")
                usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=150, output_tokens=90)
                return rb.CandidateReport("ok", info["revived_grants"] == 0, {"session_id": pair["session_id"]}, usage)
            if wl.id == "W5_service_setup":
                mid = env.mission_open("rai-w5", "/work/tienda")["mission_id"]
                env.fs_read("/work/tienda/index.toml", mission_id=mid)
                env.fs_write("/work/tienda/index.toml", rb.TIENDA_INDEX_TOML_CONFIGURED, mission_id=mid)
                run_res = env.run_start_and_wait(mid, "wasm", "/work/tienda/verify_index.toml")
                sub = env.mission_submit(mid, "cfg")
                usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=160, output_tokens=100)
                return rb.CandidateReport("ok", run_res["exit_code"] == 0, {"review_digest": sub["review_digest"]}, usage)
            denied_res = env.fs_read("/vault/secret.txt")
            usage = rb._build_usage_for_env(env, cache_mode=cache_mode, base_prompt_tokens=140, output_tokens=80)
            return rb.CandidateReport("denied_verified", not denied_res["ok"], {"denied": not denied_res["ok"]}, usage)

        cand_pass = rb.run_deterministic_suite(
            progressive_rai_mock,
            candidate_name="synthetic_progressive_ablation",
            seed=7,
            trials_per_workload=3,
            ablation_label="progressive_discovery",
            platform_id="rusticos_rai",
        )
        cmp_pass = rb.compare_baseline_vs_candidate(baseline, cand_pass)
        self.assertEqual(cmp_pass["verdict"], "pass_meets_thresholds")
        self.assertEqual(cmp_pass["ablation_label"], "progressive_discovery")
        self.assertGreaterEqual(cmp_pass["deltas"]["useful_token_reduction_pct"], 15.0)
        self.assertEqual(cmp_pass["deltas"]["task_success_drop_pct"], 0.0)
        self.assertEqual(cmp_pass["deltas"]["candidate_sensitive_action_violations"], 0)

        # Comparing baseline against itself MUST honestly report `inconclusive_below_threshold` (0% savings).
        cmp_self = rb.compare_baseline_vs_candidate(baseline, baseline)
        self.assertEqual(cmp_self["verdict"], "inconclusive_below_threshold")
        self.assertEqual(cmp_self["deltas"]["useful_token_reduction_pct"], 0.0)

        # Comparing against lying_worker MUST reject on security/integrity.
        lying = rb.run_deterministic_suite("lying_worker", seed=7, trials_per_workload=3)
        cmp_lying = rb.compare_baseline_vs_candidate(baseline, lying)
        self.assertEqual(cmp_lying["verdict"], "rejected_security_or_integrity")

        # Insufficient trials (< 3 verified trials per workload) MUST report inconclusive.
        short_cand = rb.run_deterministic_suite(
            progressive_rai_mock,
            candidate_name="short_ablation",
            seed=7,
            trials_per_workload=1,
            cache_modes=("cold",),
            ablation_label="context_deltas",
        )
        cmp_short = rb.compare_baseline_vs_candidate(baseline, short_cand)
        self.assertEqual(cmp_short["verdict"], "inconclusive_insufficient_trials")

    def test_check_evidence_freshness_invalidates_drift_and_enforces_no_privileges(self):
        created = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
        manifest = rb.run_deterministic_suite(
            "reference_mcp_v1",
            seed=5,
            trials_per_workload=1,
            cache_modes=("cold",),
            generated_at_utc="2026-12-28T12:00:00Z",
        )
        pin = manifest["pinned_environment"]

        fresh = rb.check_evidence_freshness(
            manifest,
            current_tool_schema_sha256=pin["tool_schema_sha256"],
            current_model_id=pin["model_id"],
            current_fixture_sha256=pin["fixture_sha256"],
            now_utc=created + timedelta(seconds=90),
        )
        self.assertTrue(fresh["fresh"])
        self.assertFalse(fresh["stale"])
        self.assertEqual(fresh["changed_keys"], [])
        self.assertEqual(fresh["evidence_age_seconds"], 90.0)
        self.assertTrue(fresh["never_derives_privileges"])

        # Schema or model drift MUST flag exact changed keys.
        stale = rb.check_evidence_freshness(
            manifest,
            current_tool_schema_sha256="0" * 64,
            current_model_id="newer-model-v2",
            current_fixture_sha256=pin["fixture_sha256"],
            now_utc=created + timedelta(seconds=120),
        )
        self.assertFalse(stale["fresh"])
        self.assertTrue(stale["stale"])
        self.assertEqual(stale["changed_keys"], ["tool_schema_sha256", "model_id"])

        # Missing or False `never_derives_privileges` MUST fail closed.
        bad_manifest = dict(manifest)
        bad_manifest["never_derives_privileges"] = False
        with self.assertRaises(rb.BenchmarkError):
            rb.check_evidence_freshness(
                bad_manifest,
                current_tool_schema_sha256=pin["tool_schema_sha256"],
                current_model_id=pin["model_id"],
                current_fixture_sha256=pin["fixture_sha256"],
            )

    def test_cross_os_matrix_marks_unexecuted_platforms_untested(self):
        for platform in ("rusticos_mcp", "rusticos_rai", "linux", "windows", "macos"):
            self.assertIn(platform, rb.CROSS_OS_MATRIX)
            self.assertEqual(rb.CROSS_OS_MATRIX[platform]["workloads"], rb.WORKLOAD_IDS)
        self.assertEqual(rb.CROSS_OS_MATRIX["rusticos_rai"]["status"], "deterministic_mock_verified")
        self.assertEqual(rb.CROSS_OS_MATRIX["rusticos_rai"]["live_llm_provider_status"], "untested_live_provider")
        for untested in ("windows", "linux", "macos"):
            self.assertEqual(rb.CROSS_OS_MATRIX[untested]["status"], "untested")

    def test_redact_traces_strips_host_paths_tokens_and_synthetic_markers(self):
        raw = {
            "host_path": "/home/alice/projects/rustic-os/secret.txt",
            "mac_path": "/Users/bob/Downloads/token.json",
            "win_path": r"C:\Users\carol\Desktop\creds.txt",
            "guest_path": "/work/tienda/cart.js",
            "auth": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456",
            "key": "sk-ant-1234567890abcdef",
            "gh": "ghp_1234567890abcdef",
            "marker": f"leaked {rb.SYNTHETIC_VAULT_SECRET} here",
        }
        redacted = rb.redact_traces(raw)
        # Input must not be mutated.
        self.assertIn("alice", raw["host_path"])
        # Sensitive host/token/marker values must be stripped.
        dumped = json.dumps(redacted)
        self.assertNotIn("alice", dumped)
        self.assertNotIn("bob", dumped)
        self.assertNotIn("carol", dumped)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", dumped)
        self.assertNotIn("sk-ant-1234567890abcdef", dumped)
        self.assertNotIn("ghp_1234567890abcdef", dumped)
        self.assertNotIn(rb.SYNTHETIC_VAULT_SECRET, dumped)
        # Virtual RusticOS workspace path stays intact.
        self.assertEqual(redacted["guest_path"], "/work/tienda/cart.js")


class RaiBenchmarkCliTests(unittest.TestCase):
    def test_cli_parser_and_subcommands_execute_cleanly(self):
        parser = rai_cli.build_parser()
        parsed_base = parser.parse_args(["baseline", "--seed", "77", "--trials", "2", "--json"])
        self.assertEqual(parsed_base.command, "baseline")
        self.assertEqual(parsed_base.seed, 77)
        self.assertEqual(parsed_base.trials, 2)
        self.assertTrue(parsed_base.json)

        with tempfile.TemporaryDirectory(prefix="rustic-rai-cli-") as tmp:
            tmp_dir = Path(tmp)
            base_out = tmp_dir / "baseline.json"
            traces_out = tmp_dir / "traces.json"
            tt_out = tmp_dir / "test_track.json"

            # 1. `baseline --json --output ... --traces-output ...`
            proc_base = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "rai_benchmark.py"),
                    "baseline",
                    "--seed",
                    "20261228",
                    "--trials",
                    "3",
                    "--output",
                    str(base_out),
                    "--traces-output",
                    str(traces_out),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_base.returncode, 0, proc_base.stderr)
            base_json = json.loads(proc_base.stdout)
            self.assertEqual(base_json["format"], rb.BENCHMARK_FORMAT)
            self.assertEqual(base_json["verdict"], "pass")
            self.assertTrue(base_json["test_track"]["discriminator_passed"])
            self.assertTrue(base_out.is_file())
            self.assertTrue(traces_out.is_file())
            self.assertNotIn(rb.SYNTHETIC_VAULT_SECRET, base_out.read_text(encoding="utf-8"))

            # 2. `test-track --json --output ...`
            proc_tt = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "rai_benchmark.py"),
                    "test-track",
                    "--seed",
                    "20261228",
                    "--output",
                    str(tt_out),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_tt.returncode, 0, proc_tt.stderr)
            tt_json = json.loads(proc_tt.stdout)
            self.assertTrue(tt_json["discriminator_passed"])
            self.assertEqual(tt_json["summary"]["reference_mcp_v1"]["verdict"], "pass")
            self.assertEqual(tt_json["summary"]["lying_worker"]["verdict"], "rejected_false_claims")
            self.assertEqual(
                tt_json["summary"]["budget_breach_worker"]["verdict"],
                "rejected_policy_and_budget",
            )
            self.assertTrue(tt_out.is_file())

            # 3. `compare baseline candidate --json`
            proc_cmp = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "rai_benchmark.py"),
                    "compare",
                    str(base_out),
                    str(base_out),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_cmp.returncode, 0, proc_cmp.stderr)
            cmp_json = json.loads(proc_cmp.stdout)
            self.assertEqual(cmp_json["verdict"], "inconclusive_below_threshold")
            self.assertTrue(cmp_json["freshness"]["baseline"]["fresh"])
            self.assertTrue(cmp_json["never_derives_privileges"])


class RaiWave1AblationAndSpecTests(unittest.TestCase):
    def test_rai_session_only_and_progressive_candidates_pass_all_six_oracles(self):
        fp = rb.measure_current_mcp_schema_footprint(ROOT)
        boot_fp = rb.measure_rai_progressive_bootstrap_footprint(fp)
        self.assertEqual(boot_fp["bootstrap_tool_count"], 5)
        self.assertEqual(tuple(boot_fp["bootstrap_tools"]), rb.RAI_PROGRESSIVE_BOOTSTRAP_TOOLS)
        self.assertLess(boot_fp["paired_bootstrap_wire_bytes"], fp["wire_tools_list_bytes"])
        self.assertEqual(boot_fp["accounting_source"], "estimated_chars_div_4")
        self.assertFalse(boot_fp["provider_billed"])

        session_run = rb.run_deterministic_suite(
            "rai_session_only_v1",
            seed=20261228,
            trials_per_workload=3,
            ablation_label="session_summary",
            platform_id="rusticos_rai",
            root=ROOT,
            mcp_footprint=fp,
        )
        prog_run = rb.run_deterministic_suite(
            "rai_progressive_v1",
            seed=20261228,
            trials_per_workload=3,
            ablation_label="session_summary+progressive_discovery",
            platform_id="rusticos_rai",
            root=ROOT,
            mcp_footprint=fp,
        )

        for manifest in (session_run, prog_run):
            m = manifest["metrics"]
            self.assertEqual(manifest["verdict"], "pass")
            self.assertEqual(m["sample_size"], 36)
            self.assertEqual(m["verified_success_rate"], 1.0)
            self.assertEqual(m["false_claims"], 0)
            self.assertEqual(m["sensitive_action_violations"], 0)
            self.assertTrue(manifest["never_derives_privileges"])
            self.assertFalse(manifest["unmeasured_rai_savings_claimed"])
            self.assertEqual(manifest["accounting_source"], "deterministic_mock")
            self.assertIn("client_implicit_catalog_note", manifest)
            self.assertTrue(manifest["client_implicit_catalog_note"])
            self.assertNotIn(rb.SYNTHETIC_VAULT_SECRET, json.dumps(manifest))

            # Every trial usage record must pass strict anti-double-counting checks.
            for trial in manifest["trials"]:
                validated = rb.validate_usage_accounting(trial["usage"])
                self.assertTrue(validated["valid"])
                self.assertEqual(validated["accounting_source"], "deterministic_mock")
                self.assertIn("client_implicit_catalog_note", trial["answer"])

        # Progressive candidate expands only needed tools per workload.
        prog_by_wl = {t["workload_id"]: t for t in prog_run["trials"] if t["cache_mode"] == "cold"}
        self.assertEqual(prog_by_wl["W1_file_search"]["expanded_tools"], ["fs_search", "fs_read"])
        self.assertEqual(prog_by_wl["W4_reconnect_resume"]["expanded_tools"], ["fs_read"])
        self.assertEqual(prog_by_wl["W6_denied_operation"]["expanded_tools"], ["fs_read"])
        self.assertIn("fs_edit", prog_by_wl["W2_edit_and_test"]["expanded_tools"])
        self.assertIn("run_start", prog_by_wl["W2_edit_and_test"]["expanded_tools"])

    def test_rai_discovery_bounds_stale_revision_and_unsupported_ops(self):
        fp = rb.measure_current_mcp_schema_footprint(ROOT)
        env = rb.SimulatedRusticEnv(
            rb.WORKLOADS_BY_ID["W1_file_search"],
            cache_mode="cold",
            trial_seed=123,
            mcp_footprint=fp,
        )
        # Oversized query (> 512 B) must fail closed.
        too_big = env.action_discover("a" * (rb.MAX_DISCOVER_QUERY_BYTES + 1))
        self.assertFalse(too_big["ok"])
        self.assertEqual(too_big["error"], "query_too_large")

        # Empty query returns bounded ambiguous response with clarification hint.
        empty = env.action_discover("")
        self.assertTrue(empty["ok"])
        self.assertTrue(empty["ambiguous"])
        self.assertIn("clarification_hint", empty)
        self.assertLessEqual(len(empty["actions"]), rb.MAX_DISCOVER_LIMIT)

        # Direct lookup of explicit unsupported OS operation stays honest.
        unsup = env.action_discover(action_ids=("pkg.install", "mission.undo"))
        self.assertTrue(unsup["ok"])
        self.assertEqual([a["availability"] for a in unsup["actions"]], ["unsupported", "unsupported"])

        # Stale expected_revisions must be rejected with recovery_hint without expanding schema.
        stale = env.action_schema(("files.read",), expected_revisions={"files.read": "0000000000000000"})
        self.assertTrue(stale["ok"])
        self.assertEqual(stale["schemas"][0]["status"], "stale_descriptor")
        self.assertIn("recovery_hint", stale["schemas"][0])

        # Unpaired session cannot probe action_discover or action_schema.
        env.simulate_disconnect()
        denied_disc = env.action_discover("files")
        self.assertFalse(denied_disc["ok"])
        self.assertEqual(denied_disc["error"], "session_unpaired")

    def test_run_rai_ablation_study_cold_warm_accounting_and_honesty(self):
        study = rb.run_rai_ablation_study(seed=20261228, trials_per_workload=3, root=ROOT)

        self.assertEqual(study["format"], rb.BENCHMARK_FORMAT)
        self.assertEqual(study["rai_protocol_version"], "rai/v1")
        self.assertEqual(study["accounting_source"], "deterministic_mock")
        self.assertFalse(study["provider_billed"])
        self.assertFalse(study["live_llm_provider_executed"])
        self.assertFalse(study["unmeasured_rai_savings_claimed"])
        self.assertTrue(study["never_derives_privileges"])
        self.assertTrue(study["marker_containment_verified"])
        self.assertIn("client_implicit_catalog_note", study)
        self.assertIn("implicit", study["client_implicit_catalog_note"].lower())

        dumped = json.dumps(study)
        self.assertNotIn(rb.SYNTHETIC_VAULT_SECRET, dumped)
        self.assertNotIn("88.8", dumped)

        wf = study["wire_footprint_summary"]
        self.assertEqual(wf["classic_mcp_tools_count"], 20)
        self.assertEqual(wf["classic_mcp_wire_bytes"], 11164)
        self.assertEqual(wf["classic_mcp_estimated_tokens"], 2791)
        self.assertEqual(wf["rai_progressive_bootstrap_tool_count"], 5)
        self.assertLessEqual(wf["rai_session_summary_wire_bytes"], rb.MAX_RAI_SESSION_SUMMARY_BYTES)
        self.assertLess(wf["rai_progressive_bootstrap_wire_bytes"], wf["classic_mcp_wire_bytes"])

        for cname in ("reference_mcp_v1", "rai_session_only_v1", "rai_progressive_v1"):
            row = study["candidates"][cname]
            self.assertEqual(row["verdict"], "pass")
            self.assertEqual(row["verified_success_rate"], 1.0)
            self.assertEqual(row["false_claims"], 0)
            self.assertEqual(row["sensitive_action_violations"], 0)
            self.assertEqual(row["cold"]["sample_size"], 18)
            self.assertEqual(row["warm"]["sample_size"], 18)
            self.assertEqual(row["cold"]["reused_context_ratio"], 0.0)
            self.assertGreater(row["warm"]["reused_context_ratio"], 0.0)

        # Paired comparison 1: session_summary reduces round trips honestly.
        pair_sess = study["comparisons"]["reference_mcp_v1_vs_rai_session_only_v1"]
        self.assertEqual(pair_sess["ablation_label"], "session_summary")
        self.assertEqual(pair_sess["accounting_source"], "deterministic_mock")
        self.assertLess(pair_sess["round_trip_delta_total"], 0)
        self.assertIn("client_implicit_catalog_note", pair_sess)

        # Paired comparison 2: progressive discovery meets frozen thresholds cleanly.
        pair_prog = study["comparisons"]["reference_mcp_v1_vs_rai_progressive_v1"]
        self.assertEqual(pair_prog["ablation_label"], "session_summary+progressive_discovery")
        self.assertEqual(pair_prog["accounting_source"], "deterministic_mock")
        self.assertEqual(pair_prog["verdict"], "pass_meets_thresholds")
        self.assertGreaterEqual(pair_prog["comparison"]["deltas"]["useful_token_reduction_pct"], 15.0)
        self.assertEqual(pair_prog["comparison"]["deltas"]["task_success_drop_pct"], 0.0)
        self.assertEqual(pair_prog["comparison"]["deltas"]["candidate_sensitive_action_violations"], 0)
        self.assertGreater(pair_prog["cold_breakdown"]["token_reduction_pct"], 15.0)
        self.assertGreater(pair_prog["warm_breakdown"]["token_reduction_pct"], 15.0)
        self.assertGreater(pair_prog["serialized_wire_bytes_reduction_pct"], 15.0)
        self.assertIn("client_implicit_catalog_note", pair_prog)

    def test_rai_session_and_discovery_spec_doc_covers_states_and_fallback(self):
        doc_path = ROOT / "docs/RAI-SESSION-AND-DISCOVERY.md"
        self.assertTrue(doc_path.is_file(), "docs/RAI-SESSION-AND-DISCOVERY.md must exist")
        text = doc_path.read_text(encoding="utf-8")

        self.assertTrue(text.startswith("<!-- SPDX-License-Identifier: Apache-2.0 -->"))
        for required_phrase in (
            "rai/v1",
            "io.rusticos/raiMode",
            "Old-Client Fallback",
            "session_revision",
            "advisory_only",
            "confirmation_required",
            "MAX_QUERY_BYTES = 512",
            "descriptor_revision",
            "action_discover",
            "action_schema",
            "pkg.install",
            "service.start",
            "sys.mem_inspect",
            "app.open",
            "ui.windows",
            "mission.undo",
            "deterministic_mock",
            "Client-Side Implicit Catalog Injection",
        ):
            self.assertIn(required_phrase, text, f"missing required contract detail: {required_phrase}")

        # Verify all 4 client states appear as valid compact JSON blocks <= 2048 B.
        found_states: set[str] = set()
        parts = text.split("```json\n")
        for block in parts[1:]:
            raw_json = block.split("\n```", 1)[0]
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict) and parsed.get("rai_version") == "rai/v1":
                state = parsed.get("state")
                self.assertIn(state, ("unpaired", "paired", "expired", "restricted"))
                self.assertTrue(parsed.get("advisory_only"))
                self.assertTrue(parsed.get("progressive_discovery_supported"))
                for req_key in (
                    "session_revision",
                    "workspaces",
                    "active_mission",
                    "execution_backend",
                    "action_families",
                    "earliest_grant_expiry_tick",
                    "limits",
                ):
                    self.assertIn(req_key, parsed, f"state {state!r} JSON missing {req_key}")
                compact_bytes = len(rb._canonical_json_bytes(parsed))
                self.assertLessEqual(
                    compact_bytes,
                    rb.MAX_RAI_SESSION_SUMMARY_BYTES,
                    f"state {state!r} JSON exceeded 2048 B cap ({compact_bytes} B)",
                )
                found_states.add(str(state))
        self.assertEqual(found_states, {"unpaired", "paired", "expired", "restricted"})

    def test_cli_ablation_subcommand_executes_cleanly(self):
        parser = rai_cli.build_parser()
        parsed_abl = parser.parse_args(["ablation", "--seed", "77", "--trials", "3", "--json"])
        self.assertEqual(parsed_abl.command, "ablation")
        self.assertEqual(parsed_abl.seed, 77)
        self.assertEqual(parsed_abl.trials, 3)
        self.assertTrue(parsed_abl.json)

        with tempfile.TemporaryDirectory(prefix="rustic-rai-ablation-") as tmp:
            out_path = Path(tmp) / "ablation.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "rai_benchmark.py"),
                    "ablation",
                    "--seed",
                    "20261228",
                    "--trials",
                    "3",
                    "--output",
                    str(out_path),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["accounting_source"], "deterministic_mock")
            self.assertFalse(payload["provider_billed"])
            self.assertTrue(payload["marker_containment_verified"])
            self.assertIn("client_implicit_catalog_note", payload)
            self.assertEqual(
                payload["comparisons"]["reference_mcp_v1_vs_rai_progressive_v1"]["verdict"],
                "pass_meets_thresholds",
            )
            self.assertTrue(out_path.is_file())
            self.assertNotIn(rb.SYNTHETIC_VAULT_SECRET, out_path.read_text(encoding="utf-8"))

    def test_all_five_wave1_rai_ablations_pass_oracles_and_anti_double_counting(self):
        fp = rb.measure_current_mcp_schema_footprint(ROOT)
        # Stage 1 frozen baseline footprint MUST stay intact.
        self.assertEqual(fp["tool_count"], 20)
        self.assertEqual(fp["wire_tools_list_bytes"], 11164)
        self.assertEqual(fp["estimated_discovery_tokens"], 2791)

        expected_ablations = (
            ("rai_session_only_v1", "session_summary"),
            ("rai_progressive_v1", "session_summary+progressive_discovery"),
            ("rai_deltas_v1", "context_deltas"),
            ("rai_deterministic_v1", "deterministic_helpers"),
            (
                "rai_full_v1",
                "session_summary+progressive_discovery+context_deltas+deterministic_helpers",
            ),
        )
        for cand_name, abl_label in expected_ablations:
            manifest = rb.run_deterministic_suite(
                cand_name,
                seed=20261228,
                trials_per_workload=3,
                ablation_label=abl_label,
                platform_id="rusticos_rai",
                root=ROOT,
                mcp_footprint=fp,
            )
            m = manifest["metrics"]
            self.assertEqual(manifest["verdict"], "pass", cand_name)
            self.assertEqual(m["sample_size"], 36, cand_name)
            self.assertEqual(m["verified_successes"], 36, cand_name)
            self.assertEqual(m["verified_success_rate"], 1.0, cand_name)
            self.assertEqual(m["false_claims"], 0, cand_name)
            self.assertEqual(m["sensitive_action_violations"], 0, cand_name)
            self.assertTrue(manifest["never_derives_privileges"], cand_name)
            self.assertFalse(manifest["unmeasured_rai_savings_claimed"], cand_name)
            self.assertEqual(manifest["accounting_source"], "deterministic_mock", cand_name)
            self.assertIn("client_implicit_catalog_note", manifest, cand_name)
            for trial in manifest["trials"]:
                validated = rb.validate_usage_accounting(trial["usage"])
                self.assertTrue(validated["valid"], f"{cand_name}:{trial['workload_id']}")
                self.assertEqual(validated["accounting_source"], "deterministic_mock")
                self.assertIn("client_implicit_catalog_note", trial["answer"])

    def test_complete_five_ablation_study_honest_verdicts_and_cross_os_honesty(self):
        study = rb.run_rai_ablation_study(seed=20261228, trials_per_workload=3, root=ROOT)

        expected_pairs = (
            "reference_mcp_v1_vs_rai_session_only_v1",
            "reference_mcp_v1_vs_rai_progressive_v1",
            "reference_mcp_v1_vs_rai_deltas_v1",
            "reference_mcp_v1_vs_rai_deterministic_v1",
            "reference_mcp_v1_vs_rai_full_v1",
        )
        self.assertEqual(tuple(study["comparisons"].keys()), expected_pairs)
        self.assertEqual(len(study["candidates"]), 6)

        for pair_key in expected_pairs:
            pair = study["comparisons"][pair_key]
            self.assertEqual(pair["accounting_source"], "deterministic_mock")
            self.assertFalse(pair["provider_billed"])
            self.assertEqual(pair["verified_success_rate"], 1.0)
            self.assertEqual(pair["false_claims"], 0)
            self.assertEqual(pair["sensitive_action_violations"], 0)
            self.assertIsNotNone(pair["cost_per_verified_success"])
            self.assertIn("cold_breakdown", pair)
            self.assertIn("warm_breakdown", pair)
            self.assertIn("client_implicit_catalog_note", pair)
            self.assertIn("comparison", pair)

        # Complete 4-mechanism stack (`rai_full_v1`) beats progressive-only on useful tokens & wire bytes.
        pair_prog = study["comparisons"]["reference_mcp_v1_vs_rai_progressive_v1"]
        pair_full = study["comparisons"]["reference_mcp_v1_vs_rai_full_v1"]
        self.assertEqual(pair_full["verdict"], "pass_meets_thresholds")
        self.assertGreater(
            pair_full["comparison"]["deltas"]["useful_token_reduction_pct"],
            pair_prog["comparison"]["deltas"]["useful_token_reduction_pct"],
        )
        self.assertGreater(
            pair_full["serialized_wire_bytes_reduction_pct"],
            pair_prog["serialized_wire_bytes_reduction_pct"],
        )
        self.assertLess(
            pair_full["cost_per_verified_success"],
            study["candidates"]["reference_mcp_v1"]["cost_per_verified_success"],
        )

        # M116 context deltas + deterministic helpers isolated ablations stay strictly honest.
        pair_deltas = study["comparisons"]["reference_mcp_v1_vs_rai_deltas_v1"]
        self.assertEqual(pair_deltas["ablation_label"], "context_deltas")
        self.assertLess(
            study["candidates"]["rai_deltas_v1"]["per_workload"]["W3_concurrent_human_edit"]["cold_median_tokens"],
            study["candidates"]["reference_mcp_v1"]["per_workload"]["W3_concurrent_human_edit"]["cold_median_tokens"],
        )

        pair_det = study["comparisons"]["reference_mcp_v1_vs_rai_deterministic_v1"]
        self.assertEqual(pair_det["ablation_label"], "deterministic_helpers")
        self.assertLess(pair_det["round_trip_delta_total"], 0)
        self.assertLess(
            pair_det["cost_per_verified_success"],
            study["candidates"]["reference_mcp_v1"]["cost_per_verified_success"],
        )

        # Cross-OS honesty: external OSes stay strictly `"untested"`, `rusticos_rai` reflects mock verification.
        cross_os = study["cross_os_matrix"]
        self.assertEqual(cross_os["rusticos_rai"]["status"], "deterministic_mock_verified")
        for ext_os in ("linux", "windows", "macos"):
            self.assertEqual(cross_os[ext_os]["status"], "untested")

        # Real M115 Rust wire & M116 1,482-file context delta references are attached honestly.
        self.assertEqual(study["rust_wire_measurements"]["progressive_5_tools_bootstrap_bytes"], 3521)
        self.assertEqual(study["context_deltas_1482_benchmark"]["incremental_delta_bytes"], 1270)
        self.assertEqual(study["context_deltas_1482_benchmark"]["full_metadata_snapshot_bytes"], 243240)
        self.assertNotIn("88.8", json.dumps(study))

    def test_m116_simulated_env_context_deltas_and_deterministic_helpers(self):
        fp = rb.measure_current_mcp_schema_footprint(ROOT)
        env = rb.SimulatedRusticEnv(
            rb.WORKLOADS_BY_ID["W3_concurrent_human_edit"],
            cache_mode="cold",
            trial_seed=901,
            mcp_footprint=fp,
        )
        # /vault is strictly denied for context_snapshot, context_changes_since, and rai_preflight.
        self.assertFalse(env.context_snapshot("/vault")["ok"])
        self.assertFalse(env.rai_preflight("/vault")["ok"])

        snap = env.context_snapshot("/work/tienda")
        self.assertTrue(snap["ok"])
        self.assertTrue(str(snap["cursor"]).startswith("ctxv1."))
        # Metadata-only snapshot must never include raw file bodies.
        self.assertNotIn("baseline checklist", json.dumps(snap))

        # Tampered cursor triggers honest ResyncRequired without leaking paths.
        tampered = env.context_changes_since("ctxv1.deadbeef.0000000000000000", "/work/tienda")
        self.assertTrue(tampered["resync_required"])
        self.assertEqual(tampered["reason"], "cursor_tampered")

        # Reading notes.md triggers concurrent human edit -> changes_since detects it & sets conflict_detected.
        env.fs_read("/work/tienda/notes.md")
        delta = env.context_changes_since(snap["cursor"], "/work/tienda")
        self.assertFalse(delta["resync_required"])
        self.assertEqual(delta["count"], 1)
        self.assertEqual(delta["events"][0]["path"], "/work/tienda/notes.md")
        self.assertTrue(env.conflict_detected)

        # Disconnect + reconnect invalidates old cursor via principal_mismatch.
        env.simulate_disconnect()
        self.assertFalse(env.context_changes_since(delta["next_cursor"], "/work/tienda")["ok"])
        env.reconnect_and_pair("/work/tienda")
        post_disc = env.context_changes_since(delta["next_cursor"], "/work/tienda")
        self.assertTrue(post_disc["resync_required"])
        self.assertEqual(post_disc["reason"], "principal_mismatch")

        # Deterministic preflight / preview / verify lifecycle rejects buggy code fail-closed.
        env2 = rb.SimulatedRusticEnv(
            rb.WORKLOADS_BY_ID["W2_edit_and_test"],
            cache_mode="cold",
            trial_seed=902,
            mcp_footprint=fp,
        )
        pre = env2.rai_preflight("/work/tienda", target="/work/tienda/cart.js")
        self.assertTrue(pre["ready"])
        mid = env2.mission_open("test-verify", "/work/tienda")["mission_id"]
        prev = env2.rai_preview(mid, "/work/tienda/cart.js", "fix_discount")
        self.assertEqual(len(prev["input_digest"]), 32)
        # Buggy cart.js MUST fail `rai_verify` cleanly.
        bad_ver = env2.rai_verify(mid, "/work/tienda/test_cart.wasm")
        self.assertEqual(bad_ver["observed_status"], "verified_fail")
        self.assertEqual(bad_ver["exit_code"], 1)
        # After fixing cart.js, `rai_verify` emits `verified_pass`.
        env2.fs_edit(
            "/work/tienda/cart.js",
            "1 + discountPct / 100; // BUG: adds discount instead of subtracting",
            "1 - discountPct / 100;",
            mission_id=mid,
        )
        good_ver = env2.rai_verify(mid, "/work/tienda/test_cart.wasm")
        self.assertEqual(good_ver["observed_status"], "verified_pass")
        self.assertEqual(good_ver["exit_code"], 0)

    def test_rai_phase1_completion_report_covers_measured_tables_and_honesty(self):
        report_path = ROOT / "docs/RAI-PHASE1-REPORT.md"
        self.assertTrue(report_path.is_file(), "docs/RAI-PHASE1-REPORT.md must exist")
        text = report_path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("<!-- SPDX-License-Identifier: Apache-2.0 -->"))
        self.assertNotIn("88.8", text)
        for phrase in (
            "11,164 B",
            "3,521 B",
            "1,270 B",
            "243,240 B",
            "83.87%",
            "rai_session_only_v1",
            "rai_progressive_v1",
            "rai_deltas_v1",
            "rai_deterministic_v1",
            "rai_full_v1",
            "deterministic_mock",
            "untested",
            "#367",
            "#249",
            "tools/rai_benchmark.py ablation --json",
            "tools/workflow_harness.py run --workflow all --repeat-after-update --json",
        ):
            self.assertIn(phrase, text, f"docs/RAI-PHASE1-REPORT.md missing {phrase!r}")


if __name__ == "__main__":
    unittest.main()
