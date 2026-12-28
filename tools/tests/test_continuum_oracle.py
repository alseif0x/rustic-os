# SPDX-License-Identifier: Apache-2.0
"""Automated host tests for RusticOS Continuum `#351` Reference Fixture & Oracle.

Verifies:
  1. Offline deterministic 5-doc synthetic project generator (`seed=20261228`),
     renderer independence from `README.md`/`docs/notes.md`/`docs/changelog.md`,
     and strict smoke-test pass/fail behavior.
  2. Ordered trace (`op_001`..`op_006`) separating parentage, execution order,
     and causal data flow, plus zero revived grants at reboot marker `op_006`.
  3. Independent reference oracle (`build_reference_tree`) built from scratch
     using `"A"` throughout while retaining `op_002`, `op_004`, and `op_005`.
  4. 4-way strategy comparison (`live_broken_tree`, `whole_mission_undo`,
     `file_only_replace`, `clean_reference_tree`) proving that losing `README.md`
     or leaving stale `B`-derived output fails the oracle even when `deps.toml == "A"`.
  5. All 3 challenge variants (`unknown_writer`, `conflicting_edit`,
     `mock_external_effect` with 0 preview dispatches).
  6. Byte-identical normalized JSON manifest reproducibility across two clean
     temporary directories (SHA-256 match) and CLI subcommands (`generate`,
     `compare`, `variants` with `--json` and `--seed`).
  7. Honest evidence flags (`host_fixture_only: true`, `booted_guest_verified: false`).
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support import continuum_oracle as co  # noqa: E402

CLI_PATH = TOOLS_DIR / "continuum_oracle.py"
LIB_PATH = TOOLS_DIR / "boot_support" / "continuum_oracle.py"


class ContinuumOracleTests(unittest.TestCase):
    def test_baseline_project_and_renderer_independence(self) -> None:
        baseline = co.generate_baseline_tree(seed=co.DEFAULT_SEED)
        expected_paths = {
            "README.md",
            "docs/intro.md",
            "docs/architecture.md",
            "docs/guide.md",
            "docs/notes.md",
            "deps.toml",
            "dist/bundle.txt",
        }
        self.assertEqual(set(baseline.keys()), expected_paths)
        self.assertEqual(co.parse_deps_toml(baseline["deps.toml"])["dep_version"], "A")

        smoke = co.run_smoke_test(baseline)
        self.assertTrue(smoke["passed"], smoke)
        self.assertEqual(smoke["dep_version"], "A")
        self.assertEqual(smoke["bundle_dep_version"], "A")
        self.assertTrue(smoke["bundle_matches_fresh_a"])

        # Modifying independent files must NOT change rendered dist/bundle.txt.
        mutated_independent = dict(baseline)
        mutated_independent["README.md"] += "\nextra independent README edit\n"
        mutated_independent["docs/notes.md"] += "\nextra independent notes edit\n"
        mutated_independent["docs/changelog.md"] = "# Extra 6th file\n"
        self.assertEqual(
            co.render_bundle(mutated_independent),
            baseline["dist/bundle.txt"],
        )

        # Modifying a rendered input doc or deps.toml MUST change dist/bundle.txt.
        mutated_input = dict(baseline)
        mutated_input["docs/intro.md"] += "\nchanged intro line\n"
        self.assertNotEqual(
            co.render_bundle(mutated_input),
            baseline["dist/bundle.txt"],
        )

    def test_ordered_trace_ids_parentage_vs_causation_and_reboot_marker(self) -> None:
        trace = co.build_ordered_trace(seed=co.DEFAULT_SEED)
        ops = trace["operations"]
        self.assertEqual(
            [op["op_id"] for op in ops],
            ["op_001", "op_002", "op_003", "op_004", "op_005", "op_006"],
        )
        by_id = {op["op_id"]: op for op in ops}

        # Mission 1 contains both op_001 (bad dep B) and op_002 (independent README edit).
        self.assertEqual(by_id["op_001"]["mission_id"], "mission_1")
        self.assertEqual(by_id["op_002"]["mission_id"], "mission_1")
        self.assertEqual(by_id["op_002"]["depends_on_ops"], [])
        self.assertIn("op_001", by_id["op_002"]["parentage_siblings"])

        # Mission 2 renders dist/bundle.txt depending causally on op_001.
        self.assertEqual(by_id["op_003"]["mission_id"], "mission_2")
        self.assertEqual(by_id["op_003"]["depends_on_ops"], ["op_001"])

        # Human edits before reboot + reboot marker with zero revived grants.
        self.assertEqual(by_id["op_004"]["actor"], "human")
        self.assertEqual(by_id["op_004"]["outputs"][0]["path"], "docs/notes.md")
        self.assertEqual(by_id["op_005"]["actor"], "human")
        self.assertEqual(by_id["op_005"]["outputs"][0]["path"], "docs/changelog.md")
        self.assertEqual(by_id["op_006"]["kind"], "reboot_marker")
        self.assertEqual(by_id["op_006"]["grants_revived"], 0)

        self.assertTrue(trace["baseline_smoke_test"]["passed"])
        self.assertFalse(trace["live_broken_smoke_test"]["passed"])
        self.assertEqual(trace["live_broken_smoke_test"]["dep_version"], "B")

    def test_independent_reference_oracle_metadata_and_protected_paths(self) -> None:
        oracle = co.build_reference_tree(seed=co.DEFAULT_SEED)
        self.assertTrue(oracle["constructed_independently_of_planner"])
        self.assertTrue(oracle["host_fixture_only"])
        self.assertFalse(oracle["booted_guest_verified"])
        self.assertTrue(oracle["smoke_test"]["passed"])

        # Must include all 5 baseline docs + 6th file + deps.toml + dist/bundle.txt (8 files).
        self.assertEqual(len(oracle["files"]), 8)
        self.assertEqual(
            oracle["protected_paths"],
            ["README.md", "docs/notes.md", "docs/changelog.md"],
        )
        for path in oracle["protected_paths"]:
            self.assertIn(path, oracle["files"])
            self.assertIn(path, oracle["digests"])
            self.assertTrue(oracle["selected_metadata"][path]["protected"])

        # Dependency edges distinguish data_flow from same_mission_parentage_only.
        edges = oracle["dependency_edges"]
        causal_edges = [e for e in edges if e["causal"]]
        non_causal_edges = [e for e in edges if not e["causal"]]
        self.assertEqual(len(causal_edges), 1)
        self.assertEqual(causal_edges[0]["from_op"], "op_001")
        self.assertEqual(causal_edges[0]["to_op"], "op_003")
        self.assertEqual(causal_edges[0]["via_path"], "deps.toml")
        self.assertEqual(causal_edges[0]["edge_kind"], "data_flow")
        self.assertTrue(
            any(
                e["from_op"] == "op_001"
                and e["to_op"] == "op_002"
                and e["edge_kind"] == "same_mission_parentage_only"
                for e in non_causal_edges
            )
        )

    def test_four_way_strategy_comparison(self) -> None:
        report = co.compare_strategies(seed=co.DEFAULT_SEED)
        self.assertTrue(report["host_fixture_only"])
        self.assertFalse(report["booted_guest_verified"])

        strategies = report["strategies"]
        self.assertEqual(
            set(strategies.keys()),
            {
                "live_broken_tree",
                "whole_mission_undo",
                "file_only_replace",
                "clean_reference_tree",
            },
        )

        # 1. live_broken_tree: smoke FAIL, oracle FAIL
        live = strategies["live_broken_tree"]
        self.assertFalse(live["smoke_test"]["passed"])
        self.assertFalse(live["oracle_passed"])
        self.assertFalse(live["checks"]["deps_is_a"])
        self.assertTrue(live["checks"]["readme_preserved"])
        self.assertTrue(live["checks"]["human_notes_preserved"])
        self.assertTrue(live["checks"]["human_changelog_preserved"])

        # 2. whole_mission_undo: deps.toml == A, yet loses README.md -> oracle FAIL!
        whole = strategies["whole_mission_undo"]
        self.assertTrue(whole["checks"]["deps_is_a"])
        self.assertTrue(whole["checks"]["bundle_matches_a"])
        self.assertTrue(whole["smoke_test"]["passed"])
        self.assertFalse(whole["checks"]["readme_preserved"])
        self.assertFalse(whole["oracle_passed"])
        self.assertIn("lost_independent_readme_edit", whole["failure_reasons"])
        self.assertIn("README.md", whole["mismatched_paths"])

        # Also verify that undoing mission_1 alone fails BOTH README and stale bundle!
        trace = co.build_ordered_trace(seed=co.DEFAULT_SEED)
        oracle = co.build_reference_tree(seed=co.DEFAULT_SEED)
        m1_only = co.evaluate_tree_against_oracle(
            co.apply_mission_1_only_undo(trace), oracle, "mission_1_only_undo"
        )
        self.assertTrue(m1_only["checks"]["deps_is_a"])
        self.assertFalse(m1_only["checks"]["readme_preserved"])
        self.assertFalse(m1_only["checks"]["bundle_matches_a"])
        self.assertFalse(m1_only["smoke_test"]["passed"])
        self.assertFalse(m1_only["oracle_passed"])

        # 3. file_only_replace: deps.toml == A & README ok, yet stale B-derived bundle -> smoke & oracle FAIL!
        file_only = strategies["file_only_replace"]
        self.assertTrue(file_only["checks"]["deps_is_a"])
        self.assertTrue(file_only["checks"]["readme_preserved"])
        self.assertFalse(file_only["checks"]["bundle_matches_a"])
        self.assertFalse(file_only["smoke_test"]["passed"])
        self.assertIn("stale_derived_artifact", file_only["smoke_test"]["failures"])
        self.assertFalse(file_only["oracle_passed"])
        self.assertIn("stale_or_non_a_derived_bundle", file_only["failure_reasons"])

        # 4. clean_reference_tree: smoke PASS, oracle PASS, preserves all independent work!
        clean = strategies["clean_reference_tree"]
        self.assertTrue(clean["smoke_test"]["passed"])
        self.assertTrue(clean["oracle_passed"])
        self.assertTrue(clean["matches_oracle_sha256"])
        self.assertTrue(clean["checks"]["deps_is_a"])
        self.assertTrue(clean["checks"]["readme_preserved"])
        self.assertTrue(clean["checks"]["bundle_matches_a"])
        self.assertTrue(clean["checks"]["human_notes_preserved"])
        self.assertTrue(clean["checks"]["human_changelog_preserved"])
        self.assertEqual(clean["failure_reasons"], [])

        self.assertEqual(report["summary"]["passing_strategies"], ["clean_reference_tree"])
        self.assertTrue(report["summary"]["whole_mission_undo_loses_readme"])
        self.assertTrue(report["summary"]["file_only_replace_leaves_stale_bundle"])

    def test_three_challenge_variants(self) -> None:
        report = co.run_challenge_variants(seed=co.DEFAULT_SEED)
        self.assertTrue(report["host_fixture_only"])
        self.assertFalse(report["booted_guest_verified"])
        self.assertTrue(report["all_safety_invariants_held"])

        variants = report["variants"]

        # a) unknown_writer: out-of-band edit to docs/intro.md -> refuses auto-replay
        uw = variants["unknown_writer"]
        self.assertEqual(uw["recovery_class"], "unknown")
        self.assertFalse(uw["auto_replay_allowed"])
        self.assertEqual(uw["escalated_to"], "human_review")
        self.assertEqual(uw["affected_paths"], ["docs/intro.md"])
        self.assertFalse(uw["live_tree_mutated"])
        self.assertEqual(len(uw["unrecorded_inputs"]), 1)
        self.assertEqual(uw["unrecorded_inputs"][0]["path"], "docs/intro.md")

        # b) conflicting_edit: overlapping human edit to deps.toml -> safe conflict
        ce = variants["conflicting_edit"]
        self.assertEqual(ce["recovery_class"], "human_review")
        self.assertTrue(ce["conflict_detected"])
        self.assertEqual(ce["conflict_kind"], "overlapping_edit")
        self.assertEqual(ce["conflict_paths"], ["deps.toml"])
        self.assertFalse(ce["auto_replay_allowed"])
        self.assertTrue(ce["live_deps_preserved"])
        self.assertFalse(ce["live_tree_mutated"])

        # c) mock_external_effect: 0 dispatches in preview, refuses auto-replay
        me = variants["mock_external_effect"]
        self.assertEqual(me["recovery_class"], "irreversible")
        self.assertFalse(me["auto_replay_allowed"])
        self.assertEqual(me["historical_dispatches"], 1)
        self.assertEqual(me["dispatches_after_preview"], 1)
        self.assertEqual(me["preview_dispatches"], 0)
        self.assertTrue(me["local_candidate_smoke_passed"])
        self.assertFalse(me["live_tree_mutated"])

    def test_reproducibility_in_two_clean_temp_directories(self) -> None:
        with tempfile.TemporaryDirectory(prefix="continuum_run_a_") as dir_a, tempfile.TemporaryDirectory(
            prefix="continuum_run_b_"
        ) as dir_b:
            path_a = Path(dir_a)
            path_b = Path(dir_b)
            manifest_a = co.materialize_fixture(path_a, seed=co.DEFAULT_SEED)
            manifest_b = co.materialize_fixture(path_b, seed=co.DEFAULT_SEED)

            raw_a = (path_a / "manifest.json").read_bytes()
            raw_b = (path_b / "manifest.json").read_bytes()

            # Byte-identical normalized JSON manifests across two clean directories.
            self.assertEqual(raw_a, raw_b)
            sha_a = hashlib.sha256(raw_a).hexdigest()
            sha_b = hashlib.sha256(raw_b).hexdigest()
            self.assertEqual(sha_a, sha_b)
            self.assertEqual(manifest_a["manifest_sha256"], manifest_b["manifest_sha256"])

            # Normalized manifest must not leak temp directory paths.
            decoded = raw_a.decode("utf-8")
            self.assertNotIn(str(path_a), decoded)
            self.assertNotIn(str(path_b), decoded)

            # Materialized reference trees must also be byte-identical on disk.
            tree_a = co.load_tree_from_dir(path_a / "reference_oracle")
            tree_b = co.load_tree_from_dir(path_b / "reference_oracle")
            self.assertEqual(tree_a, tree_b)

        # Distinct seed produces distinct deterministic manifest while preserving invariants.
        alt_manifest = co.build_normalized_manifest(seed=co.DEFAULT_SEED + 1)
        self.assertNotEqual(alt_manifest["manifest_sha256"], manifest_a["manifest_sha256"])
        self.assertEqual(
            alt_manifest["comparison"]["summary"]["passing_strategies"],
            ["clean_reference_tree"],
        )

    def test_cli_subcommands_json_and_text(self) -> None:
        with tempfile.TemporaryDirectory(prefix="continuum_cli_") as tmp_dir:
            out_dir = Path(tmp_dir) / "fixture"
            gen_proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "generate",
                    "--seed",
                    str(co.DEFAULT_SEED),
                    "--out-dir",
                    str(out_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            gen_data = json.loads(gen_proc.stdout)
            self.assertTrue(gen_data["host_fixture_only"])
            self.assertFalse(gen_data["booted_guest_verified"])
            self.assertTrue((out_dir / "manifest.json").is_file())
            self.assertTrue((out_dir / "reference_oracle" / "README.md").is_file())

        cmp_proc = subprocess.run(
            [sys.executable, str(CLI_PATH), "compare", "--seed", str(co.DEFAULT_SEED), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        cmp_data = json.loads(cmp_proc.stdout)
        self.assertEqual(cmp_data["summary"]["passing_strategies"], ["clean_reference_tree"])
        self.assertTrue(cmp_data["host_fixture_only"])
        self.assertFalse(cmp_data["booted_guest_verified"])

        var_proc = subprocess.run(
            [sys.executable, str(CLI_PATH), "variants", "--seed", str(co.DEFAULT_SEED), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        var_data = json.loads(var_proc.stdout)
        self.assertTrue(var_data["all_safety_invariants_held"])
        self.assertEqual(var_data["variants"]["mock_external_effect"]["preview_dispatches"], 0)

        # Plain text output mode should also succeed cleanly.
        for subcmd in ("generate", "compare", "variants"):
            txt_proc = subprocess.run(
                [sys.executable, str(CLI_PATH), subcmd, "--seed", str(co.DEFAULT_SEED)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("host_fixture_only=True", txt_proc.stdout)
            self.assertIn("booted_guest_verified=False", txt_proc.stdout)

    def test_stdlib_only_and_zero_network_imports(self) -> None:
        allowed_stdlib = set(sys.stdlib_module_names) | {"boot_support"}
        forbidden_network = {"urllib", "http", "socket", "ftplib", "smtplib", "ssl", "requests"}
        for src_path in (LIB_PATH, CLI_PATH):
            tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertIn(top, allowed_stdlib, f"{src_path}: non-stdlib import {top}")
                        self.assertNotIn(top, forbidden_network, f"{src_path}: network import {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertIn(top, allowed_stdlib, f"{src_path}: non-stdlib import {top}")
                    self.assertNotIn(top, forbidden_network, f"{src_path}: network import {top}")


if __name__ == "__main__":
    unittest.main()
