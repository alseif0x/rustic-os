#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CLI for RusticOS Quality Lab (HW-EVIDENCE v1), regression comparison, fault drills,
Lifespan (#290) matrix inspection, and local redacted HTML dashboard rendering.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support import quality_lab  # noqa: E402


def _reject_json_constant(value: str) -> Any:
    raise quality_lab.QualityLabValidationError(f"non-finite JSON constant not allowed: {value}")


def _load_json_strict(path: str | Path) -> Any:
    file_path = Path(path)
    raw = file_path.read_text(encoding="utf-8")
    return json.loads(raw, parse_constant=_reject_json_constant)


def _format_matrix_text(matrix: dict[str, Any]) -> str:
    lines = ["RusticOS Lifespan (#290) 5-Tier Hardware Matrix", "=" * 47]
    lines.append(
        f"{'TIER':<20} {'RAM':<14} {'ROLE':<14} {'PROFILE':<13} {'QEMU':<6} PHYSICAL"
    )
    lines.append("-" * 85)
    for tier in matrix["lifespan_tiers"].values():
        qemu_flag = "yes" if tier["qemu_profile_supported"] else "no"
        lines.append(
            f"{tier['id']:<20} {tier['ram_range_label']:<14} {tier['workload_role']:<14} "
            f"{tier['recommended_profile']:<13} {qemu_flag:<6} {tier['physical_validation_status']}"
        )
    lines.append("")
    lines.append("Release Channels")
    lines.append("-" * 40)
    for ch in matrix["release_channels"].values():
        lines.append(f"  {ch['id']:<14} ({ch['cadence']}): {ch['stability']}")
    lines.append("")
    lines.append("ABI / Wire / Policy Contract Versions")
    lines.append("-" * 40)
    for k, v in matrix["contract_versions"].items():
        lines.append(f"  {k:<16} = {v}")
    return "\n".join(lines)


def _format_compare_text(comp: dict[str, Any]) -> str:
    lines = [
        f"Quality Lab Comparison Verdict: {comp['verdict'].upper()}",
        f"Baseline:  {comp['baseline_build_id']} ({comp['baseline_profile']})",
        f"Candidate: {comp['candidate_build_id']} ({comp['candidate_profile']})",
        f"Thresholds: noise=+/-{comp['noise_floor_pct']}%, regression>=+{comp['regression_threshold_pct']}%",
        "-" * 78,
        f"{'METRIC':<22} {'BASE MED':<12} {'CAND MED':<12} {'DELTA %':<10} CLASSIFICATION",
        "-" * 78,
    ]
    for name, item in comp["metrics"].items():
        b_med = "—" if item["baseline_median"] is None else f"{item['baseline_median']}"
        c_med = "—" if item["candidate_median"] is None else f"{item['candidate_median']}"
        d_pct = "—" if item["delta_pct"] is None else f"{item['delta_pct']:+.2f}%"
        lines.append(f"{name:<22} {b_med:<12} {c_med:<12} {d_pct:<10} {item['classification']}")
    if comp["warnings"]:
        lines.append("")
        lines.append("Warnings:")
        for w in comp["warnings"]:
            lines.append(f"  - {w}")
    return "\n".join(lines)


def _format_fault_text(report: dict[str, Any]) -> str:
    inc = report["incident_counts"]
    lines = [
        f"Quality Lab Fault-Drill Suite: {report['overall_status'].upper()}",
        f"Seed: {report['seed']} · Durable State Verified: {report['durable_state_verified']} · "
        f"Incidents: {inc['total']} · Recovered: {inc['recovered']}/{len(report['drills'])}",
        "-" * 72,
    ]
    for drill in report["drills"]:
        status = "PASS" if drill["passed"] else "FAIL"
        note = f" ({drill['reason']})" if drill["reason"] else ""
        lines.append(
            f"  [{status}] {drill['fault_class']:<24} recovered={drill['recovered']} "
            f"durable={drill['durable_state_ok']}{note}"
        )
    if report["first_failure"] is not None:
        ff = report["first_failure"]
        lines.append("")
        lines.append(f"First failure: {ff['fault_class']} (seed={ff['seed']}): {ff['reason']}")
        lines.append(f"Reproduce: {ff['repro_command']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser for `tools/quality_lab.py`."""
    parser = argparse.ArgumentParser(
        prog="quality_lab.py",
        description=__doc__,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # collect
    p_collect = subparsers.add_parser(
        "collect",
        help="Boot a UEFI ISO in OVMF QEMU and collect redacted HW-EVIDENCE v1 telemetry.",
    )
    p_collect.add_argument("--profile", default="desktop", help="Image profile slug (default: desktop).")
    p_collect.add_argument("--iso", default=None, help="Path to an existing bootable UEFI `.iso`.")
    p_collect.add_argument("--ram-mib", type=int, default=512, help="Guest RAM in MiB (default: 512).")
    p_collect.add_argument("--samples", type=int, default=1, help="Measured boot samples (default: 1).")
    p_collect.add_argument("--warmup", type=int, default=0, help="Discarded warmup boots (default: 0).")
    p_collect.add_argument("--timeout", type=float, default=90.0, help="Per-boot timeout seconds (default: 90).")
    p_collect.add_argument("--output", default=None, help="Write validated HW-EVIDENCE v1 JSON to path.")
    p_collect.add_argument("--html", default=None, help="Also render a self-contained HTML dashboard to path.")
    p_collect.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")

    # compare
    p_compare = subparsers.add_parser(
        "compare",
        help="Compare baseline vs candidate HW-EVIDENCE v1 JSON runs.",
    )
    p_compare.add_argument("baseline", help="Path to baseline HW-EVIDENCE v1 JSON.")
    p_compare.add_argument("candidate", help="Path to candidate HW-EVIDENCE v1 JSON.")
    p_compare.add_argument(
        "--noise-floor-pct",
        type=float,
        default=5.0,
        help="Percentage jitter band classified as noise (default: 5.0).",
    )
    p_compare.add_argument(
        "--regression-threshold-pct",
        type=float,
        default=10.0,
        help="Slowdown percentage threshold classified as regression (default: 10.0).",
    )
    p_compare.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    # fault-check
    p_fault = subparsers.add_parser(
        "fault-check",
        help="Run all 8 deterministic disposable-state fault drills.",
    )
    p_fault.add_argument("--seed", type=int, default=20261228, help="Deterministic RNG seed (default: 20261228).")
    p_fault.add_argument(
        "--inject-failure",
        choices=quality_lab.FAULT_CLASSES,
        default=None,
        help="Deliberately inject failure into one fault class to verify first-failure reporting.",
    )
    p_fault.add_argument("--output", default=None, help="Write fault-drill JSON report to path.")
    p_fault.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    # matrix
    p_matrix = subparsers.add_parser(
        "matrix",
        help="Print the Lifespan (#290) 5-tier RAM matrix, release channels, and ABI contract versions.",
    )
    p_matrix.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    # dashboard
    p_dash = subparsers.add_parser(
        "dashboard",
        help="Render a self-contained zero-CDN redacted HTML dashboard from HW-EVIDENCE v1 JSON files.",
    )
    p_dash.add_argument("inputs", nargs="+", help="One or more HW-EVIDENCE v1 JSON report paths.")
    p_dash.add_argument(
        "--output",
        default="quality-lab-dashboard.html",
        help="Destination HTML path (default: quality-lab-dashboard.html).",
    )
    p_dash.add_argument("--baseline", default=None, help="Optional baseline JSON for embedded regression comparison.")
    p_dash.add_argument("--candidate", default=None, help="Optional candidate JSON for embedded regression comparison.")
    p_dash.add_argument("--fault-report", default=None, help="Optional fault-drill JSON report to include.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "collect":
        doc = quality_lab.collect_qemu_hw_evidence(
            iso_path=args.iso,
            profile=args.profile,
            ram_mib=args.ram_mib,
            samples=args.samples,
            warmup=args.warmup,
            output_path=args.output,
            timeout=args.timeout,
        )
        if args.html:
            html_out = Path(args.html)
            html_out.parent.mkdir(parents=True, exist_ok=True)
            html_out.write_text(quality_lab.render_dashboard_html([doc]), encoding="utf-8")
        if args.json or not args.output:
            print(json.dumps(doc, indent=2, allow_nan=False))
        else:
            print(f"Wrote validated HW-EVIDENCE v1 report to {args.output}")
        return 0

    if args.command == "compare":
        baseline = _load_json_strict(args.baseline)
        candidate = _load_json_strict(args.candidate)
        comp = quality_lab.compare_runs(
            baseline,
            candidate,
            noise_floor_pct=args.noise_floor_pct,
            regression_threshold_pct=args.regression_threshold_pct,
        )
        if args.json:
            print(json.dumps(comp, indent=2, allow_nan=False))
        else:
            print(_format_compare_text(comp))
        if comp["verdict"] == "regression":
            return 1
        if comp["verdict"] == "incomplete":
            return 2
        return 0

    if args.command == "fault-check":
        report = quality_lab.run_fault_drill_suite(
            seed=args.seed,
            inject_failure=args.inject_failure,
        )
        if args.output:
            out = Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(report, indent=2, allow_nan=False))
        else:
            print(_format_fault_text(report))
        return 0 if report["overall_status"] == "pass" else 1

    if args.command == "matrix":
        matrix = quality_lab.build_lifespan_matrix()
        if args.json:
            print(json.dumps(matrix, indent=2, allow_nan=False))
        else:
            print(_format_matrix_text(matrix))
        return 0

    if args.command == "dashboard":
        if (args.baseline is None) ^ (args.candidate is None):
            parser.error("--baseline and --candidate must be supplied together")
        reports = [_load_json_strict(p) for p in args.inputs]
        comparison = None
        if args.baseline is not None and args.candidate is not None:
            comparison = quality_lab.compare_runs(
                _load_json_strict(args.baseline),
                _load_json_strict(args.candidate),
            )
        fault_rep = _load_json_strict(args.fault_report) if args.fault_report else None
        rendered = quality_lab.render_dashboard_html(
            reports,
            comparison=comparison,
            fault_report=fault_rep,
        )
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
        print(f"Rendered self-contained redacted dashboard to {out}")
        return 0

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
