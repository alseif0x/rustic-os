# SPDX-License-Identifier: Apache-2.0
"""CI Conformance Tests for the #366 4-Class SDK Action Parity Audit (`tools/sdk_parity_audit.py`)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import sdk_parity_audit as spa  # noqa: E402

REQUIRED_COPY_PATHS = (
    "apps/files/src/app/mod.rs",
    "apps/editor-gui/src/app.rs",
    "apps/shell/src/run_cmds.rs",
    "apps/login-gui/src/app.rs",
    "crates/agent-tools/src/rai_catalog.rs",
    "crates/ui/src/compositor/trusted.rs",
)


def _stage_repo_copy(dst_root: Path) -> None:
    for rel in REQUIRED_COPY_PATHS:
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / rel, dst)


class SdkParityAuditTests(unittest.TestCase):
    def test_live_repo_passes_audit_and_excludes_human_only_from_failures(self) -> None:
        report = spa.audit_repository(REPO_ROOT)
        self.assertTrue(report["ok"], f"live parity audit failed: {report['errors']}")
        self.assertEqual(report["errors"], [])

        # Live source counts match parsed real Rust files.
        self.assertEqual(report["source_counts"]["files_node_consts"], 19)
        self.assertEqual(report["source_counts"]["editor_gui_node_consts"], 23)
        self.assertEqual(report["source_counts"]["test_runner_subcommands"], 5)
        self.assertEqual(report["source_counts"]["rai_catalog_real_actions"], 20)
        self.assertEqual(report["source_counts"]["rai_catalog_unsupported_actions"], 6)

        # All 4 audited surfaces present.
        self.assertEqual(
            sorted(report["apps"].keys()),
            ["compositor-trusted", "editor-gui", "files", "test-runner"],
        )

        # HumanOnly controls in compositor-trusted & test-runner are NEVER counted as failures.
        trusted = report["apps"]["compositor-trusted"]
        self.assertEqual(trusted["human_only"], 6)
        self.assertEqual(trusted["automatable_controls"], 0)
        self.assertEqual(trusted["automation_failures"], 0)
        self.assertEqual(trusted["coverage_pct"], 100.0)

        runner = report["apps"]["test-runner"]
        self.assertEqual(runner["semantically_invocable"], 6)
        self.assertEqual(runner["human_only"], 1)
        self.assertEqual(runner["automation_failures"], 0)
        self.assertEqual(runner["coverage_pct"], 100.0)

        # Files & Editor have honest pending_support counts matching automation_failures.
        files = report["apps"]["files"]
        self.assertEqual(files["total_controls"], 19)
        self.assertEqual(files["automation_failures"], files["pending_support"])
        self.assertGreater(files["semantically_invocable"], 0)

        editor = report["apps"]["editor-gui"]
        self.assertEqual(editor["total_controls"], 23)
        self.assertEqual(editor["automation_failures"], editor["pending_support"])
        self.assertGreater(editor["semantically_invocable"], 0)

    def test_cli_json_output_exits_zero_and_is_valid_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "sdk_parity_audit.py"), "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["schema"], "rusticos-sdk-parity-v1")

    def test_rejects_unclassified_new_node_constant_in_files_or_editor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rustic-parity-unclassified-") as tmp:
            fake_root = Path(tmp)
            _stage_repo_copy(fake_root)
            files_mod = fake_root / "apps/files/src/app/mod.rs"
            original = files_mod.read_text(encoding="utf-8")
            files_mod.write_text(
                original + "\npub const NODE_BRAND_NEW_BUTTON: u64 = 999;\n",
                encoding="utf-8",
            )
            report = spa.audit_repository(fake_root)
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("NODE_BRAND_NEW_BUTTON" in err for err in report["errors"]),
                f"expected unclassified NODE error, got {report['errors']}",
            )

    def test_rejects_stale_binding_when_node_removed_or_renumbered(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rustic-parity-stale-") as tmp:
            fake_root = Path(tmp)
            _stage_repo_copy(fake_root)
            editor_app = fake_root / "apps/editor-gui/src/app.rs"
            src = editor_app.read_text(encoding="utf-8")
            # Remove one constant and renumber another.
            mutated = src.replace("pub const NODE_BTN_SNAP: u64 = 5;", "// removed NODE_BTN_SNAP")
            mutated = mutated.replace(
                "pub const NODE_BTN_SAVE: u64 = 2;",
                "pub const NODE_BTN_SAVE: u64 = 222;",
            )
            editor_app.write_text(mutated, encoding="utf-8")
            report = spa.audit_repository(fake_root)
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("stale inventory entry: editor-gui:NODE_BTN_SNAP" in e for e in report["errors"]),
                report["errors"],
            )
            self.assertTrue(
                any("node_id drift for editor-gui:NODE_BTN_SAVE" in e for e in report["errors"]),
                report["errors"],
            )

    def test_rejects_missing_reason_and_misclassified_trusted_prompt_control(self) -> None:
        # 1. Missing reason on pending_support / presentation_only / human_only.
        bad_reason = [copy.deepcopy(e) for e in spa.PARITY_INVENTORY]
        for entry in bad_reason:
            if entry["app"] == "files" and entry["node_const"] == "NODE_CTX_ARCHIVE":
                entry["reason"] = "   "
                break
        res_reason = spa.audit_repository(REPO_ROOT, inventory=bad_reason)
        self.assertFalse(res_reason["ok"])
        self.assertTrue(
            any("NODE_CTX_ARCHIVE" in e and "missing non-empty reason" in e for e in res_reason["errors"]),
            res_reason["errors"],
        )

        # 2. Misclassified ADR-0007 trusted_prompt control marked semantically_invocable.
        bad_trusted = [copy.deepcopy(e) for e in spa.PARITY_INVENTORY]
        for entry in bad_trusted:
            if entry["app"] == "compositor-trusted" and entry["node_const"] == "TRUSTED_PROMPT_ALLOW":
                entry["class"] = "semantically_invocable"
                entry["canonical_action_id"] = "permissions.wait"
                entry["expected_effect"] = "Attempt forbidden automation of trusted prompt"
                break
        res_trusted = spa.audit_repository(REPO_ROOT, inventory=bad_trusted)
        self.assertFalse(res_trusted["ok"])
        self.assertTrue(
            any("ADR-0007 violation" in e and "TRUSTED_PROMPT_ALLOW" in e for e in res_trusted["errors"]),
            res_trusted["errors"],
        )

        # 3. Binding a semantically_invocable control to an unsupported rai_catalog action fails.
        bad_unsupported = [copy.deepcopy(e) for e in spa.PARITY_INVENTORY]
        for entry in bad_unsupported:
            if entry["app"] == "files" and entry["node_const"] == "NODE_OPEN_FILE":
                entry["class"] = "semantically_invocable"
                entry["canonical_action_id"] = "app.open"
                entry["expected_effect"] = "Open desktop app"
                break
        res_unsup = spa.audit_repository(REPO_ROOT, inventory=bad_unsupported)
        self.assertFalse(res_unsup["ok"])
        self.assertTrue(
            any("unsupported RAI action 'app.open'" in e for e in res_unsup["errors"]),
            res_unsup["errors"],
        )


if __name__ == "__main__":
    unittest.main()
