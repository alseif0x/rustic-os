#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""RusticOS #366 4-Class SDK Action Parity Inventory & CI Conformance Validator.

Parses every `pub const NODE_*` constant directly from the live Rust sources of
`apps/files/src/app/mod.rs` and `apps/editor-gui/src/app.rs`, verifies the isolated
`test-runner` action set from `apps/shell/src/run_cmds.rs` / `apps/rbus-broker/src/run_schema.rs`,
verifies `ADR-0007` `compositor-trusted` human-only controls from
`crates/ui/src/compositor/trusted.rs` and `apps/login-gui/src/app.rs`, and cross-checks
every `semantically_invocable` binding against `crates/agent-tools/src/rai_catalog.rs`
(or core `vfs`/`snap`/`run`/`ui` RBus actions).
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]

VALID_ACTION_CLASSES = frozenset(
    (
        "semantically_invocable",
        "human_only",
        "presentation_only",
        "pending_support",
    )
)

# Real first-party RBus actions not duplicated in the 20-tool MCP rai_catalog.rs surface
# (e.g. RusticFS CoW snapshots, bounded run output/list, and desktop clipboard).
CORE_RBUS_ACTIONS = frozenset(
    (
        "snap.create",
        "snap.list",
        "snap.rollback",
        "run.output",
        "run.list",
        "ui.clipboard_set",
        "vfs.stat",
    )
)

PROTECTED_HUMAN_ONLY_PREFIXES = (
    "TRUSTED_PROMPT_",
    "NODE_TRUSTED_PROMPT_",
    "LOGIN_AUTH_",
    "NODE_LOGIN_AUTH_",
)

NODE_CONST_RE = re.compile(r"(?m)^\s*pub\s+const\s+(NODE_[A-Z0-9_]+)\s*:\s*u64\s*=\s*(\d+)\s*;")
REAL_ACTION_RE = re.compile(r'real_action\(\s*"([a-z0-9_.]+)"', re.MULTILINE)
UNSUPPORTED_ACTION_RE = re.compile(r'unsupported_action\(\s*"([a-z0-9_.]+)"', re.MULTILINE)
RUN_SUBCMD_RE = re.compile(
    r"pub\s+fn\s+is_run_service_subcommand.*?Some\(([^)]+)\)",
    re.DOTALL,
)
QUOTED_TOKEN_RE = re.compile(r'"([a-z0-9_]+)"')

SOURCE_APP_FILES: dict[str, str] = {
    "files": "apps/files/src/app/mod.rs",
    "editor-gui": "apps/editor-gui/src/app.rs",
}


def _entry(
    app: str,
    node_const: str,
    node_id: int,
    action_class: str,
    canonical_action_id: str | None = None,
    expected_effect: str | None = None,
    reason: str = "",
) -> dict[str, Any]:
    return {
        "app": app,
        "node_const": node_const,
        "node_id": node_id,
        "class": action_class,
        "canonical_action_id": canonical_action_id,
        "expected_effect": expected_effect,
        "reason": reason,
    }


# Authoritative 4-class #366 parity inventory across Files, Editor, Test Runner,
# and Compositor Trusted System Prompt / Login Auth controls.
PARITY_INVENTORY: tuple[dict[str, Any], ...] = (
    # --- files (apps/files/src/app/mod.rs: 19 pub const NODE_*) ---
    _entry(
        "files",
        "NODE_UP",
        10,
        "semantically_invocable",
        "files.list",
        "Navigate to parent directory and list entries inside authorized workspace scope",
    ),
    _entry(
        "files",
        "NODE_REFRESH",
        11,
        "semantically_invocable",
        "files.list",
        "Reload current directory listing, snapshot table, and active file preview",
    ),
    _entry(
        "files",
        "NODE_SNAP_CREATE",
        12,
        "semantically_invocable",
        "snap.create",
        "Create a RusticFS CoW snapshot on authorized root scope",
    ),
    _entry(
        "files",
        "NODE_PATH",
        13,
        "presentation_only",
        reason="Read-only toolbar breadcrumb displaying the active directory path",
    ),
    _entry(
        "files",
        "NODE_STATUS",
        14,
        "presentation_only",
        reason="Read-only status strip displaying operation results and receipt attribution",
    ),
    _entry(
        "files",
        "NODE_PREVIEW_TITLE",
        15,
        "presentation_only",
        reason="Read-only header displaying the currently previewed file name",
    ),
    _entry(
        "files",
        "NODE_HOME",
        16,
        "semantically_invocable",
        "files.list",
        "Navigate to the authorized user home or /work directory and list entries",
    ),
    _entry(
        "files",
        "NODE_OPEN_FILE",
        17,
        "pending_support",
        reason="Launches associated GUI application via sys.open_file; app.open is not yet exposed over rai/v1 MCP",
    ),
    _entry(
        "files",
        "NODE_USB",
        18,
        "semantically_invocable",
        "files.list",
        "List entries in /mnt/usb when authorized by live workspace grants",
    ),
    _entry(
        "files",
        "NODE_PLACE_WORK",
        19,
        "semantically_invocable",
        "files.list",
        "Navigate to /work and list directory entries inside authorized workspace scope",
    ),
    _entry(
        "files",
        "NODE_PLACE_SNAPS",
        20,
        "semantically_invocable",
        "snap.list",
        "List available RusticFS CoW snapshots on authorized root scope",
    ),
    _entry(
        "files",
        "NODE_ENTRY_BASE",
        100,
        "semantically_invocable",
        "files.read",
        "Select a directory row to descend into a folder or preview UTF-8 file contents",
    ),
    _entry(
        "files",
        "NODE_PREVIEW_BASE",
        200,
        "presentation_only",
        reason="Read-only rendered preview text line nodes in the right-hand card",
    ),
    _entry(
        "files",
        "NODE_SNAP_BASE",
        300,
        "semantically_invocable",
        "snap.rollback",
        "Roll back the authorized RusticFS tree to a selected CoW snapshot",
    ),
    _entry(
        "files",
        "NODE_CTX_OPEN",
        900,
        "pending_support",
        reason="Context-menu open dispatches sys.open_file for files; GUI app launch (app.open) is not exposed over rai/v1 MCP",
    ),
    _entry(
        "files",
        "NODE_CTX_COPY_PATH",
        901,
        "semantically_invocable",
        "ui.clipboard_set",
        "Copy the selected entry absolute path to the compositor clipboard",
    ),
    _entry(
        "files",
        "NODE_CTX_DUPLICATE",
        902,
        "semantically_invocable",
        "files.write",
        "Read selected file content and write a sibling .copy file inside authorized scope",
    ),
    _entry(
        "files",
        "NODE_CTX_DELETE",
        903,
        "semantically_invocable",
        "files.delete",
        "Delete a regular file inside the authorized workspace scope",
    ),
    _entry(
        "files",
        "NODE_CTX_ARCHIVE",
        904,
        "pending_support",
        reason="Invokes vfs.tar_create / vfs.tar_extract; archive pack/extract is not yet bound to rai/v1 canonical tools",
    ),
    # --- editor-gui (apps/editor-gui/src/app.rs: 23 pub const NODE_*) ---
    _entry(
        "editor-gui",
        "NODE_WINDOW",
        0,
        "presentation_only",
        reason="Root semantic window container chrome",
    ),
    _entry(
        "editor-gui",
        "NODE_HEADING",
        1,
        "presentation_only",
        reason="Read-only active file path and Saved/Modified heading badge",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_SAVE",
        2,
        "semantically_invocable",
        "files.write",
        "Persist active editor buffer to VFS with optimistic version check",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_UNDO",
        3,
        "pending_support",
        reason="Local in-memory editor undo stack is not exposed over RBus/RAI; use mission.abandon or explicit files.edit",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_REDO",
        4,
        "pending_support",
        reason="Local in-memory editor redo stack is not exposed over RBus/RAI; apply explicit files.edit",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_SNAP",
        5,
        "semantically_invocable",
        "snap.create",
        "Create a RusticFS CoW snapshot before or after editing",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_RELOAD",
        6,
        "semantically_invocable",
        "files.read",
        "Reload active file contents and optimistic revision from VFS",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_PAGE_UP",
        7,
        "presentation_only",
        reason="Local viewport scroll-up control with no persisted document mutation",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_PAGE_DOWN",
        8,
        "presentation_only",
        reason="Local viewport scroll-down control with no persisted document mutation",
    ),
    _entry(
        "editor-gui",
        "NODE_CANVAS",
        9,
        "semantically_invocable",
        "files.edit",
        "Edit document buffer contents with optimistic revision enforcement",
    ),
    _entry(
        "editor-gui",
        "NODE_STATUS",
        11,
        "presentation_only",
        reason="Read-only status bar displaying save outcome and actor/revision/receipt attribution",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_FIND",
        12,
        "semantically_invocable",
        "files.search",
        "Invoke deterministic substring search across the active file/scope",
    ),
    _entry(
        "editor-gui",
        "NODE_FIND_INPUT",
        13,
        "semantically_invocable",
        "files.search",
        "Provide substring search query matching files.search semantics",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_FIND_NEXT",
        14,
        "presentation_only",
        reason="Local viewport cursor navigation to the next highlighted find match",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_FIND_CLOSE",
        15,
        "presentation_only",
        reason="Dismiss local find subbar UI overlay",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_NEW_TAB",
        16,
        "presentation_only",
        reason="Toggle local Open-Tab path entry bar chrome",
    ),
    _entry(
        "editor-gui",
        "NODE_OPEN_INPUT",
        17,
        "semantically_invocable",
        "files.read",
        "Enter an absolute workspace path to read into an editor tab",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_OPEN_GO",
        18,
        "semantically_invocable",
        "files.read",
        "Load the specified workspace file path via VFS read into a tab",
    ),
    _entry(
        "editor-gui",
        "NODE_BTN_OPEN_CANCEL",
        19,
        "presentation_only",
        reason="Dismiss local Open-Tab subbar without reading or mutating files",
    ),
    _entry(
        "editor-gui",
        "NODE_IDE_META",
        20,
        "presentation_only",
        reason="Read-only cursor line/col, selection count, and language status strip",
    ),
    _entry(
        "editor-gui",
        "NODE_TAB_BASE",
        24,
        "presentation_only",
        reason="Local multi-tab focus switcher among already-loaded editor buffers",
    ),
    _entry(
        "editor-gui",
        "NODE_TAB_CLOSE_BASE",
        32,
        "presentation_only",
        reason="Close a local editor tab without modifying VFS state",
    ),
    _entry(
        "editor-gui",
        "NODE_LINE_ROW_BASE",
        40,
        "presentation_only",
        reason="Read-only semantic paragraph nodes for visible code viewport lines",
    ),
    # --- test-runner (apps/shell/src/run_cmds.rs + apps/rbus-broker/src/run_schema.rs) ---
    _entry(
        "test-runner",
        "RUN_ACTION_START",
        1,
        "semantically_invocable",
        "runs.start",
        "Start an isolated JS, WASM, or confirmation-gated ELF test run in an open mission",
    ),
    _entry(
        "test-runner",
        "RUN_ACTION_WAIT",
        2,
        "semantically_invocable",
        "runs.wait",
        "Wait on run completion events and collect bounded output snapshots",
    ),
    _entry(
        "test-runner",
        "RUN_ACTION_CANCEL",
        3,
        "semantically_invocable",
        "runs.cancel",
        "Cancel a queued or running isolated test execution with zero partial live mutations",
    ),
    _entry(
        "test-runner",
        "RUN_ACTION_OUTPUT",
        4,
        "semantically_invocable",
        "run.output",
        "Read a bounded captured stdout/stderr slice for an authorized run",
    ),
    _entry(
        "test-runner",
        "RUN_ACTION_LIST",
        5,
        "semantically_invocable",
        "run.list",
        "List isolated runs visible to caller, optionally filtered by mission_id",
    ),
    _entry(
        "test-runner",
        "RUN_ACTION_PREFLIGHT_VERIFY",
        6,
        "semantically_invocable",
        "runs.start",
        "Run deterministic preflight/preview/verify wrapper with AI disabled and bounded diagnostic refs",
    ),
    _entry(
        "test-runner",
        "TRUSTED_PROMPT_ELF_EXEC_APPROVAL",
        7,
        "human_only",
        reason="ADR-0002/ADR-0007 hardware-only human confirmation required before running native ELF binaries",
    ),
    # --- compositor-trusted (crates/ui/src/compositor/trusted.rs + apps/login-gui/src/app.rs) ---
    _entry(
        "compositor-trusted",
        "TRUSTED_PROMPT_ALLOW",
        1,
        "human_only",
        reason="ADR-0007 hardware-only TrustedSystemPrompt approval button with 800 ms arming delay",
    ),
    _entry(
        "compositor-trusted",
        "TRUSTED_PROMPT_DENY",
        2,
        "human_only",
        reason="ADR-0007 hardware-only TrustedSystemPrompt denial button (active immediately at t=0 ms)",
    ),
    _entry(
        "compositor-trusted",
        "TRUSTED_PROMPT_DISMISS",
        3,
        "human_only",
        reason="ADR-0007 hardware-only Escape dismissal of TrustedSystemPrompt modal",
    ),
    _entry(
        "compositor-trusted",
        "TRUSTED_PROMPT_PAIRING_CONFIRM",
        4,
        "human_only",
        reason="ADR-0007 hardware-only MCP/RAI client pairing confirmation dialog",
    ),
    _entry(
        "compositor-trusted",
        "LOGIN_AUTH_PASSWORD",
        5,
        "human_only",
        reason="ADR-0007 local credential password entry is strictly human-only and never agent-invocable",
    ),
    _entry(
        "compositor-trusted",
        "LOGIN_AUTH_SIGN_IN",
        6,
        "human_only",
        reason="ADR-0007 local login/unlock sign-in confirmation is strictly human-only",
    ),
)


def parse_node_constants(path: Path) -> dict[str, int]:
    """Extracts every `pub const NODE_*: u64 = <n>;` declaration from a Rust source file."""
    text = path.read_text(encoding="utf-8")
    out: dict[str, int] = {}
    for match in NODE_CONST_RE.finditer(text):
        out[match.group(1)] = int(match.group(2))
    return out


def parse_rai_catalog_actions(path: Path) -> tuple[set[str], set[str]]:
    """Extracts `(real_action_ids, unsupported_action_ids)` from `rai_catalog.rs`."""
    text = path.read_text(encoding="utf-8")
    real_ids = set(REAL_ACTION_RE.findall(text))
    unsupported_ids = set(UNSUPPORTED_ACTION_RE.findall(text))
    return real_ids, unsupported_ids


def parse_run_subcommands(path: Path) -> set[str]:
    """Extracts user-facing `run` subcommands from `apps/shell/src/run_cmds.rs`."""
    text = path.read_text(encoding="utf-8")
    match = RUN_SUBCMD_RE.search(text)
    if not match:
        return set()
    return set(QUOTED_TOKEN_RE.findall(match.group(1)))


def is_protected_human_only(app: str, node_const: str) -> bool:
    """Returns True for ADR-0007 trusted prompt / auth confirmation controls."""
    if app == "compositor-trusted":
        return True
    norm = node_const.strip()
    return any(norm.startswith(prefix) for prefix in PROTECTED_HUMAN_ONLY_PREFIXES)


def audit_repository(
    repo_root: Path = REPO_ROOT,
    inventory: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Runs full #366 SDK Action Parity conformance audit against `repo_root`."""
    entries = list(PARITY_INVENTORY if inventory is None else inventory)
    errors: list[str] = []

    catalog_path = repo_root / "crates/agent-tools/src/rai_catalog.rs"
    if not catalog_path.is_file():
        errors.append(f"missing canonical RAI catalog source: {catalog_path}")
        real_rai_actions: set[str] = set()
        unsupported_rai_actions: set[str] = set()
    else:
        real_rai_actions, unsupported_rai_actions = parse_rai_catalog_actions(catalog_path)

    valid_actions = real_rai_actions | set(CORE_RBUS_ACTIONS)

    # Parse live `pub const NODE_*` declarations from real Files and Editor sources.
    parsed_nodes_by_app: dict[str, dict[str, int]] = {}
    for app_name, rel_path in SOURCE_APP_FILES.items():
        src_path = repo_root / rel_path
        if not src_path.is_file():
            errors.append(f"missing source file for {app_name}: {rel_path}")
            parsed_nodes_by_app[app_name] = {}
        else:
            parsed_nodes_by_app[app_name] = parse_node_constants(src_path)

    # Verify live test-runner subcommands from `apps/shell/src/run_cmds.rs`.
    run_cmds_path = repo_root / "apps/shell/src/run_cmds.rs"
    live_run_subcommands: set[str] = set()
    if run_cmds_path.is_file():
        live_run_subcommands = parse_run_subcommands(run_cmds_path)
    else:
        errors.append("missing test-runner source: apps/shell/src/run_cmds.rs")

    # Verify compositor trusted prompt + login-gui protected controls exist in real sources.
    trusted_path = repo_root / "crates/ui/src/compositor/trusted.rs"
    if trusted_path.is_file():
        trusted_src = trusted_path.read_text(encoding="utf-8")
        for token in (
            "TRUSTED_PROMPT_ARMING_DELAY_MS",
            "TrustedPromptButton",
            "Allow",
            "Deny",
            "Dismissed",
            "Pairing",
        ):
            if token not in trusted_src:
                errors.append(f"compositor/trusted.rs missing expected ADR-0007 symbol: {token}")
    else:
        errors.append("missing compositor trusted prompt source: crates/ui/src/compositor/trusted.rs")

    login_path = repo_root / "apps/login-gui/src/app.rs"
    if login_path.is_file():
        login_nodes = parse_node_constants(login_path)
        for req_node in ("NODE_INPUT_PASS", "NODE_BTN_SIGN_IN"):
            if req_node not in login_nodes:
                errors.append(f"apps/login-gui/src/app.rs missing expected auth node: {req_node}")
    else:
        errors.append("missing login-gui source: apps/login-gui/src/app.rs")

    # Validate every inventory entry and track seen controls per app.
    seen_keys: set[tuple[str, str]] = set()
    inv_by_app: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    counts_by_app: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "total_controls": 0,
            "semantically_invocable": 0,
            "human_only": 0,
            "presentation_only": 0,
            "pending_support": 0,
        }
    )
    pending_operations: list[dict[str, Any]] = []
    human_only_controls: list[dict[str, Any]] = []

    for idx, item in enumerate(entries):
        app = str(item.get("app", "")).strip()
        node_const = str(item.get("node_const", "")).strip()
        action_class = str(item.get("class", "")).strip()
        node_id = item.get("node_id")
        canonical_action_id = item.get("canonical_action_id")
        expected_effect = item.get("expected_effect")
        reason = str(item.get("reason", "")).strip()

        if not app or not node_const:
            errors.append(f"inventory[{idx}] missing app or node_const")
            continue
        key = (app, node_const)
        if key in seen_keys:
            errors.append(f"duplicate inventory entry: {app}:{node_const}")
            continue
        seen_keys.add(key)
        inv_by_app[app][node_const] = item

        if action_class not in VALID_ACTION_CLASSES:
            errors.append(f"{app}:{node_const} has invalid class '{action_class}'")
            continue

        if is_protected_human_only(app, node_const) and action_class != "human_only":
            errors.append(
                f"ADR-0007 violation: protected control {app}:{node_const} MUST be 'human_only', got '{action_class}'"
            )

        if action_class == "semantically_invocable":
            if not canonical_action_id or not str(canonical_action_id).strip():
                errors.append(f"{app}:{node_const} (semantically_invocable) missing canonical_action_id")
            else:
                aid = str(canonical_action_id).strip()
                if aid in unsupported_rai_actions:
                    errors.append(
                        f"{app}:{node_const} binds to unsupported RAI action '{aid}'; must be pending_support"
                    )
                elif aid not in valid_actions:
                    errors.append(
                        f"{app}:{node_const} binds to unknown canonical_action_id '{aid}'"
                    )
            if not expected_effect or not str(expected_effect).strip():
                errors.append(f"{app}:{node_const} (semantically_invocable) missing expected_effect")
        else:
            if not reason:
                errors.append(f"{app}:{node_const} ({action_class}) missing non-empty reason")

        if app in parsed_nodes_by_app:
            live_nodes = parsed_nodes_by_app[app]
            if node_const not in live_nodes:
                errors.append(
                    f"stale inventory entry: {app}:{node_const} no longer exists in {SOURCE_APP_FILES[app]}"
                )
            elif node_id != live_nodes[node_const]:
                errors.append(
                    f"node_id drift for {app}:{node_const}: inventory={node_id} source={live_nodes[node_const]}"
                )

        c = counts_by_app[app]
        c["total_controls"] += 1
        c[action_class] += 1

        if action_class == "pending_support":
            pending_operations.append(
                {
                    "app": app,
                    "node_const": node_const,
                    "node_id": node_id,
                    "reason": reason,
                }
            )
        elif action_class == "human_only":
            human_only_controls.append(
                {
                    "app": app,
                    "node_const": node_const,
                    "node_id": node_id,
                    "reason": reason,
                }
            )

    # Check for unclassified NEW `pub const NODE_*` constants in live Files & Editor sources.
    for app_name, live_nodes in parsed_nodes_by_app.items():
        classified = set(inv_by_app.get(app_name, {}).keys())
        for const_name in sorted(live_nodes.keys()):
            if const_name not in classified:
                errors.append(
                    f"unclassified NODE constant in {SOURCE_APP_FILES[app_name]}: {app_name}:{const_name} = {live_nodes[const_name]}"
                )

    # Check every live `run` subcommand has a classified `test-runner` entry.
    tr_classified = set(inv_by_app.get("test-runner", {}).keys())
    for subcmd in sorted(live_run_subcommands):
        expected_const = f"RUN_ACTION_{subcmd.upper()}"
        if expected_const not in tr_classified:
            errors.append(
                f"unclassified test-runner subcommand from apps/shell/src/run_cmds.rs: {expected_const}"
            )

    # Build clean per-app coverage metrics excluding human_only and presentation_only from failures.
    apps_report: dict[str, dict[str, Any]] = {}
    totals = {
        "total_controls": 0,
        "semantically_invocable": 0,
        "human_only": 0,
        "presentation_only": 0,
        "pending_support": 0,
        "automatable_controls": 0,
        "automation_failures": 0,
    }

    for app_name in sorted(counts_by_app.keys()):
        c = counts_by_app[app_name]
        automatable = c["semantically_invocable"] + c["pending_support"]
        failures = c["pending_support"]
        coverage_bps = 10000 if automatable == 0 else (c["semantically_invocable"] * 10000) // automatable
        coverage_pct = round(coverage_bps / 100.0, 2)
        apps_report[app_name] = {
            "total_controls": c["total_controls"],
            "semantically_invocable": c["semantically_invocable"],
            "human_only": c["human_only"],
            "presentation_only": c["presentation_only"],
            "pending_support": c["pending_support"],
            "automatable_controls": automatable,
            "automation_failures": failures,
            "coverage_bps": coverage_bps,
            "coverage_pct": coverage_pct,
        }
        for k in (
            "total_controls",
            "semantically_invocable",
            "human_only",
            "presentation_only",
            "pending_support",
        ):
            totals[k] += c[k]
        totals["automatable_controls"] += automatable
        totals["automation_failures"] += failures

    total_auto = totals["automatable_controls"]
    totals["coverage_bps"] = (
        10000 if total_auto == 0 else (totals["semantically_invocable"] * 10000) // total_auto
    )
    totals["coverage_pct"] = round(totals["coverage_bps"] / 100.0, 2)

    return {
        "ok": len(errors) == 0,
        "schema": "rusticos-sdk-parity-v1",
        "errors": errors,
        "source_counts": {
            "files_node_consts": len(parsed_nodes_by_app.get("files", {})),
            "editor_gui_node_consts": len(parsed_nodes_by_app.get("editor-gui", {})),
            "test_runner_subcommands": len(live_run_subcommands),
            "rai_catalog_real_actions": len(real_rai_actions),
            "rai_catalog_unsupported_actions": len(unsupported_rai_actions),
        },
        "apps": apps_report,
        "totals": totals,
        "pending_support_operations": pending_operations,
        "human_only_controls": human_only_controls,
    }


def _print_table(report: dict[str, Any]) -> None:
    print("RusticOS #366 SDK Action Parity Audit")
    print(f"Status: {'PASS' if report['ok'] else 'FAIL'}")
    print(
        f"{'App':<20} {'Total':>5} {'SemInv':>6} {'Human':>5} {'Pres':>5} {'Pend':>5} {'Auto':>5} {'Fail':>5} {'Cov%':>7}"
    )
    for app_name, stats in report["apps"].items():
        print(
            f"{app_name:<20} {stats['total_controls']:>5} {stats['semantically_invocable']:>6} "
            f"{stats['human_only']:>5} {stats['presentation_only']:>5} {stats['pending_support']:>5} "
            f"{stats['automatable_controls']:>5} {stats['automation_failures']:>5} {stats['coverage_pct']:>6.2f}%"
        )
    t = report["totals"]
    print(
        f"{'TOTAL':<20} {t['total_controls']:>5} {t['semantically_invocable']:>6} "
        f"{t['human_only']:>5} {t['presentation_only']:>5} {t['pending_support']:>5} "
        f"{t['automatable_controls']:>5} {t['automation_failures']:>5} {t['coverage_pct']:>6.2f}%"
    )
    if report["errors"]:
        print("\nErrors:")
        for err in report["errors"]:
            print(f"  - {err}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RusticOS #366 SDK Action Parity CI Auditor")
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON report")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root to audit (defaults to live workspace)",
    )
    args = parser.parse_args(argv)
    report = audit_repository(args.repo_root.resolve())
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        _print_table(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
