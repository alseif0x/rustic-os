#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CLI for the RusticOS Continuum `#351` Deterministic Reference Fixture & Oracle.

Subcommands:
  - `generate`: build the deterministic 5-doc offline fixture, trace, and
    independent reference oracle (optionally materializing to `--out-dir`).
  - `compare`: evaluate the 4-way recovery strategy comparison
    (`live_broken_tree`, `whole_mission_undo`, `file_only_replace`,
    `clean_reference_tree`) against the independent reference oracle.
  - `variants`: run the 3 challenge variants (`unknown_writer`,
    `conflicting_edit`, `mock_external_effect`).

Uses Python 3 standard library modules only, zero network calls, and fixed
deterministic seed `20261228` by default.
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

from boot_support import continuum_oracle as co  # noqa: E402


def _silence_broken_stdout() -> None:
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except OSError:
        pass


def _print_json(payload: Any) -> None:
    try:
        print(
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False),
            flush=True,
        )
    except BrokenPipeError:
        _silence_broken_stdout()


def _print_text(text: str) -> None:
    try:
        print(text, flush=True)
    except BrokenPipeError:
        _silence_broken_stdout()


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for `tools/continuum_oracle.py`."""
    parser = argparse.ArgumentParser(
        prog="continuum_oracle.py",
        description=(
            "RusticOS Continuum #351 Deterministic 5-Doc Reference Fixture "
            "& Independent Recovery Oracle (offline, stdlib-only)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser(
        "generate",
        help="Generate normalized fixture manifest (and optionally materialize trees to --out-dir).",
    )
    p_gen.add_argument(
        "--seed",
        type=int,
        default=co.DEFAULT_SEED,
        help=f"Deterministic synthetic seed (default: {co.DEFAULT_SEED}).",
    )
    p_gen.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to materialize baseline/, live_broken/, reference_oracle/, and manifest.json.",
    )
    p_gen.add_argument("--json", action="store_true", help="Print normalized JSON manifest to stdout.")

    p_cmp = sub.add_parser(
        "compare",
        help="Run the 4-way recovery comparison against the independent reference oracle.",
    )
    p_cmp.add_argument(
        "--seed",
        type=int,
        default=co.DEFAULT_SEED,
        help=f"Deterministic synthetic seed (default: {co.DEFAULT_SEED}).",
    )
    p_cmp.add_argument("--json", action="store_true", help="Print JSON comparison report to stdout.")

    p_var = sub.add_parser(
        "variants",
        help="Run the 3 negative/challenge variants (unknown_writer, conflicting_edit, mock_external_effect).",
    )
    p_var.add_argument(
        "--seed",
        type=int,
        default=co.DEFAULT_SEED,
        help=f"Deterministic synthetic seed (default: {co.DEFAULT_SEED}).",
    )
    p_var.add_argument("--json", action="store_true", help="Print JSON challenge variant report to stdout.")

    return parser


def _cmd_generate(args: argparse.Namespace) -> int:
    if args.out_dir is not None:
        manifest = co.materialize_fixture(args.out_dir, seed=args.seed)
    else:
        manifest = co.build_normalized_manifest(seed=args.seed)

    if args.json:
        _print_json(manifest)
        return 0

    lines = [
        f"RusticOS Continuum #351 Fixture ({manifest['format']} v{manifest['schema_version']})",
        f"Seed: {manifest['seed']} | host_fixture_only={manifest['host_fixture_only']} | booted_guest_verified={manifest['booted_guest_verified']}",
        f"Baseline tree SHA-256:    {manifest['baseline']['tree_sha256']}",
        f"Live broken tree SHA-256: {manifest['trace']['live_broken_tree_sha256']}",
        f"Reference oracle SHA-256: {manifest['reference_oracle']['oracle_tree_sha256']}",
        f"Normalized manifest hash: {manifest['manifest_sha256']}",
        f"Protected paths:          {', '.join(manifest['reference_oracle']['protected_paths'])}",
    ]
    if args.out_dir is not None:
        lines.append(f"Materialized directory:   {args.out_dir}")
    _print_text("\n".join(lines))
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    report = co.compare_strategies(seed=args.seed)
    if args.json:
        _print_json(report)
        return 0

    lines = [
        f"RusticOS Continuum #351 4-Way Comparison ({report['format']}, seed={report['seed']})",
        f"host_fixture_only={report['host_fixture_only']} | booted_guest_verified={report['booted_guest_verified']}",
        "-" * 88,
        f"{'Strategy':<24} {'Deps':<6} {'README':<8} {'Bundle':<8} {'Smoke':<7} {'Oracle':<7} Failures",
        "-" * 88,
    ]
    for name in (
        "live_broken_tree",
        "whole_mission_undo",
        "file_only_replace",
        "clean_reference_tree",
    ):
        res = report["strategies"][name]
        chk = res["checks"]
        deps_s = "A" if chk["deps_is_a"] else "B"
        readme_s = "OK" if chk["readme_preserved"] else "LOST"
        bundle_s = "A" if chk["bundle_matches_a"] else "STALE"
        smoke_s = "PASS" if res["smoke_test"]["passed"] else "FAIL"
        oracle_s = "PASS" if res["oracle_passed"] else "FAIL"
        reasons = ", ".join(res["failure_reasons"]) or "none"
        lines.append(
            f"{name:<24} {deps_s:<6} {readme_s:<8} {bundle_s:<8} {smoke_s:<7} {oracle_s:<7} {reasons}"
        )
    lines.append("-" * 88)
    lines.append(f"Reference oracle SHA-256: {report['oracle_tree_sha256']}")
    _print_text("\n".join(lines))
    return 0


def _cmd_variants(args: argparse.Namespace) -> int:
    report = co.run_challenge_variants(seed=args.seed)
    if args.json:
        _print_json(report)
        return 0

    lines = [
        f"RusticOS Continuum #351 Challenge Variants ({report['format']}, seed={report['seed']})",
        f"host_fixture_only={report['host_fixture_only']} | booted_guest_verified={report['booted_guest_verified']}",
        "-" * 88,
    ]
    for name, res in report["variants"].items():
        lines.append(
            f"- {name:<22} class={res['recovery_class']:<14} "
            f"auto_replay={res['auto_replay_allowed']} live_mutated={res['live_tree_mutated']} "
            f"decision={res['decision']}"
        )
    lines.append("-" * 88)
    lines.append(f"All safety invariants held: {report['all_safety_invariants_held']}")
    _print_text("\n".join(lines))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "generate":
        return _cmd_generate(args)
    if args.command == "compare":
        return _cmd_compare(args)
    if args.command == "variants":
        return _cmd_variants(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
