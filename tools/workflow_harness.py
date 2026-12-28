#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CLI for the RusticOS `#316` 4-Domain Daily-Work Workflow Harness.

Subcommands:
  - `list`: inspect all 4 versioned `rustic-workflow-manifest-v1` manifests
    (`development`, `office`, `music`, `business`), execution paths, quality
    checks, and declared blockers.
  - `run`: execute selected workflow(s) inside disposable temporary workspaces
    with content-inspecting quality checks (never process exit code alone),
    optionally repeating after a simulated profile update.

Uses Python 3 standard library modules only. Makes zero external network calls,
zero real submissions, zero production writes, zero private certificates, and
zero paid transactions.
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

from boot_support import workflow_harness as wh  # noqa: E402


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


def _print_json(payload: Any) -> None:
    try:
        print(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False), flush=True)
    except BrokenPipeError:
        _silence_broken_stdout()


def _print_text(text: str) -> None:
    try:
        print(text, flush=True)
    except BrokenPipeError:
        _silence_broken_stdout()


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for `tools/workflow_harness.py`."""
    parser = argparse.ArgumentParser(
        prog="workflow_harness.py",
        description=(
            "RusticOS #316 4-Domain Daily-Work Workflow Harness "
            "(development / office / music / business)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser(
        "list",
        help="List all 4 versioned daily-work workflow manifests and step metadata.",
    )
    p_list.add_argument("--json", action="store_true", help="Print full JSON catalog to stdout.")

    p_run = sub.add_parser(
        "run",
        help="Run one or all 4 daily-work workflows in disposable workspaces.",
    )
    p_run.add_argument(
        "--workflow",
        choices=("development", "office", "music", "business", "all"),
        default="all",
        help="Workflow domain to run (default: all).",
    )
    p_run.add_argument(
        "--repeat-after-update",
        action="store_true",
        help="Run on a clean profile and repeat after a simulated profile update.",
    )
    p_run.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path to write the redacted JSON execution report.",
    )
    p_run.add_argument("--json", action="store_true", help="Print full JSON report to stdout.")
    p_run.add_argument(
        "--strict-complete",
        action="store_true",
        help="Return exit code 1 if any selected workflow is blocked (not just failed).",
    )
    return parser


def _cmd_list(args: argparse.Namespace) -> int:
    catalog = wh.list_workflow_manifests()
    if args.json:
        _print_json(catalog)
        return 0

    lines = [
        f"RusticOS #316 Daily-Work Workflow Manifests ({catalog['format']} v{catalog['schema_version']})",
        "-" * 78,
    ]
    for wid in catalog["workflow_ids"]:
        wf = catalog["workflows"][wid]
        lines.append(f"  {wid:<13} [{wf['support_tier']}] — {wf['title']}")
        for step in wf["steps"]:
            blk = f" blocker={step['expected_blocker']}" if "expected_blocker" in step else ""
            opt = " (optional)" if step.get("optional") else ""
            lines.append(
                f"    - {step['step_id']:<34} path={step['execution_path']:<11} "
                f"blocking={str(step['blocking']):<5}{opt}{blk}"
            )
    _print_text("\n".join(lines))
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    report = wh.run_workflow_suite(
        workflow=args.workflow,
        repeat_after_update=args.repeat_after_update,
    )
    if args.output is not None:
        _write_json(args.output, report)

    if args.json:
        _print_json(report)
    else:
        lines = [
            f"RusticOS #316 Workflow Harness Run ({report['format']}, "
            f"repeat_after_update={report['repeat_after_update']}, "
            f"overall={report['overall_status']})",
            "-" * 78,
        ]
        for wid, row in report["summary"].items():
            blocker_note = f" first_blocker={row['first_blocker']}" if row["first_blocker"] else ""
            lines.append(
                f"  - {wid:<12} status={row['status']:<8} "
                f"native={row['native_steps_passed']}/{row['native_steps_total']} "
                f"blocked={row['blocked_steps']} failed={row['failed_steps']} "
                f"elapsed={row['total_elapsed_ms']}ms{blocker_note}"
            )
        if args.output is not None:
            lines.append(f"  wrote report: {args.output}")
        _print_text("\n".join(lines))

    if report["overall_status"] == "failed":
        return 1
    if args.strict_complete and report["overall_status"] != "passed":
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return _cmd_list(args)
        if args.command == "run":
            return _cmd_run(args)
        parser.error(f"unknown command: {args.command}")
        return 2
    except wh.WorkflowHarnessError as exc:
        sys.stderr.write(f"workflow_harness: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
