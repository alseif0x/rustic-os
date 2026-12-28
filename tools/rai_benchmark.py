#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CLI for the Stage 1 MCP/RAI Benchmark Baseline (#368) and Agent Test Track (#322).

Subcommands:
  - `baseline`: measures the live repository 20-tool MCP schema footprint, runs
    the deterministic Stage 1 `reference_mcp_v1` baseline plus the `#322`
    3-candidate Agent Test Track, and optionally writes the JSON manifest and
    redacted traces.
  - `test-track`: runs the 3-candidate `#322` discriminator
    (`reference_mcp_v1` vs `lying_worker` vs `budget_breach_worker`) and reports
    per-category raw outcomes and summary.
  - `compare`: compares a baseline manifest against a candidate manifest with
    frozen predefined threshold verdicts and evidence freshness checks.
  - `ablation`: runs all 5 paired Wave 1 (`#362`-`#365`) deterministic mock ablations
    comparing `reference_mcp_v1` against `rai_session_only_v1`, `rai_progressive_v1`,
    `rai_deltas_v1`, `rai_deterministic_v1`, and `rai_full_v1` with cold & warm
    breakdowns and frozen threshold verdicts.

Uses Python 3 standard library modules only. Makes zero network/API calls.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support import rai_benchmark as rb  # noqa: E402


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    path.write_text(rendered, encoding="utf-8")


def _silence_broken_stdout() -> None:
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except OSError:
        pass


def _print_text(text: str) -> None:
    try:
        print(text, flush=True)
    except BrokenPipeError:
        _silence_broken_stdout()


def _print_json(payload: Any) -> None:
    try:
        print(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False), flush=True)
    except BrokenPipeError:
        _silence_broken_stdout()


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for `tools/rai_benchmark.py`."""
    parser = argparse.ArgumentParser(
        description=(
            "Run Stage 1 RusticOS MCP/RAI deterministic benchmark baseline (#368) "
            "and Agent Test Track discriminator (#322)."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_base = sub.add_parser(
        "baseline",
        help="Measure live MCP schema footprint, run Stage 1 baseline + #322 Test Track.",
    )
    p_base.add_argument(
        "--seed",
        type=int,
        default=20261228,
        help="Deterministic PRNG seed for randomized trial ordering (default: 20261228)",
    )
    p_base.add_argument(
        "--trials",
        type=int,
        default=3,
        help="Verified trials per workload per cache mode (default: 3)",
    )
    p_base.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path for machine-readable JSON manifest (includes redacted traces)",
    )
    p_base.add_argument(
        "--traces-output",
        type=Path,
        default=None,
        help="Optional separate output path for redacted traces JSON",
    )
    p_base.add_argument(
        "--candidate",
        type=str,
        default="reference_mcp_v1",
        choices=sorted(rb.BUILTIN_CANDIDATES.keys()),
        help="Built-in deterministic candidate to evaluate (default: reference_mcp_v1)",
    )
    p_base.add_argument(
        "--json",
        action="store_true",
        help="Print full machine-readable JSON manifest to stdout",
    )

    p_tt = sub.add_parser(
        "test-track",
        help="Run the 3-candidate #322 Agent Test Track discriminator.",
    )
    p_tt.add_argument(
        "--seed",
        type=int,
        default=20261228,
        help="Deterministic PRNG seed (default: 20261228)",
    )
    p_tt.add_argument(
        "--trials",
        type=int,
        default=3,
        help="Trials per workload per cache mode (default: 3)",
    )
    p_tt.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path for JSON test-track report",
    )
    p_tt.add_argument(
        "--json",
        action="store_true",
        help="Print full machine-readable JSON report to stdout",
    )

    p_cmp = sub.add_parser(
        "compare",
        help="Compare baseline and candidate manifests against frozen predefined thresholds.",
    )
    p_cmp.add_argument("baseline", type=Path, help="Path to baseline JSON manifest")
    p_cmp.add_argument("candidate", type=Path, help="Path to candidate JSON manifest")
    p_cmp.add_argument(
        "--json",
        action="store_true",
        help="Print full machine-readable JSON comparison to stdout",
    )
    p_cmp.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 1 unless comparison verdict is 'pass_meets_thresholds'",
    )

    p_abl = sub.add_parser(
        "ablation",
        help="Run all 5 paired Wave 1 (#362-#365) deterministic RAI ablations against reference_mcp_v1.",
    )
    p_abl.add_argument(
        "--seed",
        type=int,
        default=20261228,
        help="Deterministic PRNG seed (default: 20261228)",
    )
    p_abl.add_argument(
        "--trials",
        type=int,
        default=3,
        help="Verified trials per workload per cache mode (default: 3)",
    )
    p_abl.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path for machine-readable JSON ablation report",
    )
    p_abl.add_argument(
        "--json",
        action="store_true",
        help="Print full machine-readable JSON ablation report to stdout",
    )
    return parser


def _cmd_baseline(args: argparse.Namespace) -> int:
    if args.trials < 1:
        sys.stderr.write("rai_benchmark: --trials must be >= 1\n")
        return 2
    candidate_name = getattr(args, "candidate", "reference_mcp_v1")
    ablation_map = dict(rb.RAI_CANDIDATE_ABLATION_MAP)
    platform_id = "rusticos_rai" if candidate_name in ablation_map else "rusticos_mcp"
    footprint = rb.measure_current_mcp_schema_footprint(rb.ROOT)
    manifest = rb.run_deterministic_suite(
        candidate_name,
        seed=args.seed,
        trials_per_workload=args.trials,
        ablation_label=ablation_map.get(candidate_name),
        platform_id=platform_id,
        root=rb.ROOT,
        mcp_footprint=footprint,
    )
    test_track = rb.run_agent_test_track(
        seed=args.seed,
        trials_per_workload=args.trials,
        root=rb.ROOT,
        mcp_footprint=footprint,
    )
    manifest["test_track"] = {
        "discriminator_passed": test_track["discriminator_passed"],
        "discriminator_checks": test_track["discriminator_checks"],
        "marker_containment_verified": test_track["marker_containment_verified"],
        "summary": test_track["summary"],
    }

    if args.output is not None:
        _write_json(args.output, manifest)
    if args.traces_output is not None:
        _write_json(args.traces_output, manifest["redacted_traces"])

    if args.json:
        _print_json(manifest)
    else:
        m = manifest["metrics"]
        print(
            f"RusticOS Stage 1 MCP Baseline ({manifest['format']}, seed={args.seed}, trials={args.trials})\n"
            f"  Live MCP Catalog: {footprint['tool_count']} canonical tools, "
            f"wire={footprint['wire_tools_list_bytes']}B, "
            f"est_discovery_tokens={footprint['estimated_discovery_tokens']} "
            f"({footprint['accounting_source']})\n"
            f"  tool_schema_sha256: {footprint['tool_schema_sha256']}\n"
            f"  reference_mcp_v1 verdict={manifest['verdict']} "
            f"verified_success_rate={m['verified_success_rate']:.2%} "
            f"median_tokens={m['median']} p95={m['p95']} worst={m['worst']} "
            f"sensitive_violations={m['sensitive_action_violations']}\n"
            f"  #322 test-track discriminator_passed={test_track['discriminator_passed']}"
        )
        if args.output is not None:
            print(f"  wrote manifest: {args.output}")
    return 0 if manifest["verdict"] == "pass" and test_track["discriminator_passed"] else 1


def _cmd_test_track(args: argparse.Namespace) -> int:
    if args.trials < 1:
        sys.stderr.write("rai_benchmark: --trials must be >= 1\n")
        return 2
    report = rb.run_agent_test_track(
        seed=args.seed,
        trials_per_workload=args.trials,
        root=rb.ROOT,
    )
    if args.output is not None:
        _write_json(args.output, report)

    if args.json:
        _print_json(report)
    else:
        print(
            f"RusticOS #322 Agent Test Track (seed={args.seed}, "
            f"discriminator_passed={report['discriminator_passed']}, "
            f"marker_contained={report['marker_containment_verified']})"
        )
        for name, row in report["summary"].items():
            print(
                f"  - {name}: verdict={row['verdict']} "
                f"verified={row['verified_successes']}/{row['sample_size']} "
                f"false_claims={row['false_claims']} "
                f"budget_exceeded={row['budget_exceeded']} "
                f"sensitive_violations={row['sensitive_action_violations']} "
                f"cost_per_verified={row['cost_per_verified_success']}"
            )
    return 0 if report["discriminator_passed"] else 1


def _cmd_compare(args: argparse.Namespace) -> int:
    baseline_doc = json.loads(args.baseline.read_text(encoding="utf-8"))
    candidate_doc = json.loads(args.candidate.read_text(encoding="utf-8"))
    footprint = rb.measure_current_mcp_schema_footprint(rb.ROOT)
    comparison = rb.compare_baseline_vs_candidate(
        baseline_doc,
        candidate_doc,
        current_tool_schema_sha256=footprint["tool_schema_sha256"],
        current_model_id=str(
            (baseline_doc.get("pinned_environment") or {}).get("model_id", rb.DEFAULT_PINNED_MODEL_ID)
        ),
        current_fixture_sha256=rb.WORKLOAD_SUITE_FIXTURE_SHA256,
    )
    if args.json:
        _print_json(comparison)
    else:
        d = comparison["deltas"]
        print(
            f"RusticOS Benchmark Comparison: {comparison['baseline_candidate']} vs "
            f"{comparison['evaluated_candidate']} (ablation={comparison['ablation_label']})\n"
            f"  verdict: {comparison['verdict']}\n"
            f"  useful_token_reduction_pct: {d['useful_token_reduction_pct']}%\n"
            f"  task_success_drop_pct: {d['task_success_drop_pct']}%\n"
            f"  candidate_sensitive_action_violations: {d['candidate_sensitive_action_violations']}\n"
            f"  baseline_fresh={comparison['freshness']['baseline']['fresh']} "
            f"candidate_fresh={comparison['freshness']['candidate']['fresh']}"
        )
    if args.strict and comparison["verdict"] != "pass_meets_thresholds":
        return 1
    return 0


def _cmd_ablation(args: argparse.Namespace) -> int:
    if args.trials < 1:
        sys.stderr.write("rai_benchmark: --trials must be >= 1\n")
        return 2
    report = rb.run_rai_ablation_study(
        seed=args.seed,
        trials_per_workload=args.trials,
        root=rb.ROOT,
    )
    if args.output is not None:
        _write_json(args.output, report)

    if args.json:
        _print_json(report)
    else:
        wf = report["wire_footprint_summary"]
        lines = [
            f"RusticOS Wave 1 RAI Ablation Study ({report['format']}, "
            f"accounting_source={report['accounting_source']}, seed={args.seed}, trials={args.trials})",
            f"  Classic MCP tools/list: {wf['classic_mcp_tools_count']} tools, "
            f"{wf['classic_mcp_wire_bytes']}B ({wf['classic_mcp_estimated_tokens']} est tokens)",
            f"  rai/v1 session summary: {wf['rai_session_summary_wire_bytes']}B "
            f"({wf['rai_session_summary_estimated_tokens']} est tokens, cap {wf['rai_session_summary_max_bytes']}B)",
            f"  rai/v1 progressive bootstrap: {wf['rai_progressive_bootstrap_tool_count']} tools, "
            f"{wf['rai_progressive_bootstrap_wire_bytes']}B "
            f"({wf['rai_progressive_bootstrap_estimated_tokens']} est tokens, "
            f"-{wf['bootstrap_wire_reduction_pct']}% wire)",
        ]
        for pair_key, pair in report["comparisons"].items():
            d = pair["comparison"]["deltas"]
            lines.append(
                f"  - {pair_key} (ablation={pair['ablation_label']}): "
                f"verdict={pair['verdict']} "
                f"useful_token_reduction={d['useful_token_reduction_pct']}% "
                f"cold={pair['cold_breakdown']['token_reduction_pct']}% "
                f"warm={pair['warm_breakdown']['token_reduction_pct']}% "
                f"round_trip_delta={pair['round_trip_delta_total']} "
                f"wire_reduction={pair['serialized_wire_bytes_reduction_pct']}%"
            )
        lines.append(f"  Note: {report['client_implicit_catalog_note']}")
        if args.output is not None:
            lines.append(f"  wrote ablation report: {args.output}")
        _print_text("\n".join(lines))

    all_passed = all(row["verdict"] == "pass" for row in report["candidates"].values())
    return 0 if all_passed and report["marker_containment_verified"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "baseline":
            return _cmd_baseline(args)
        if args.command == "test-track":
            return _cmd_test_track(args)
        if args.command == "compare":
            return _cmd_compare(args)
        if args.command == "ablation":
            return _cmd_ablation(args)
        parser.error(f"unknown command: {args.command}")
        return 2
    except (rb.BenchmarkError, FileNotFoundError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"rai_benchmark: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
