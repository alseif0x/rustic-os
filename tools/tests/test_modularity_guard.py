# SPDX-License-Identifier: Apache-2.0
"""M47 Workspace Modularity File-Size Ceiling Guard.

Enforces the `< 1,500` LOC ceiling from `docs/ROADMAP-V2.md` across all Rust
source files in `kernel/`, `crates/`, and `apps/`, guaranteeing that:
  1. All 6 M47 refactored subsystems (`rbus-broker/engine`, `supervisor/services`,
     `browser-tab/tab`, `crates/ui/compositor`, `settings/app`, `files/app`) stay
     strictly <= 1,500 LOC per file.
  2. No newly created Rust source file exceeds 1,500 LOC.
  3. Pre-existing legacy files above 1,500 LOC are ratcheted at their current line
     counts and may only shrink over time.
"""
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MAX_LINES = 1500

# Ratchet ceilings for pre-existing legacy files still scheduled for future
# milestone refactors (e.g. M50 terminal PTY, M59 QuickJS browser, etc.).
# These caps MUST NEVER be raised; delete an entry once its file drops <= 1500.
LEGACY_FILE_CEILINGS = {
    "crates/web/src/js.rs": 3684,
    "apps/compositor/src/service.rs": 2860,
    "apps/shell/src/m5_cmds.rs": 2613,
    "apps/xhci-drv/src/driver.rs": 2458,
    "apps/net-srv/src/service.rs": 2391,
    "apps/shell/src/m4_cmds.rs": 2134,
    "apps/shell/src/commands.rs": 2080,
    "crates/web/src/layout.rs": 1950,
    "crates/rusticfs/src/fs.rs": 1914,
    "apps/approvals/src/app.rs": 1851,
    "crates/net/src/stack.rs": 1792,
    "crates/rusticfs/src/btree.rs": 1779,
    "crates/ui/tests/ui_compositor.rs": 1724,
    "apps/desktop-term/src/term.rs": 1622,
    "apps/rbus-broker/src/ai_ops.rs": 1533,
    "apps/rbus-broker/src/keyring.rs": 1532,
    "apps/vfs-srv/src/server.rs": 1521,
}

M47_REFACTORED_DIRS = (
    "apps/rbus-broker/src/engine",
    "apps/supervisor/src/services",
    "apps/browser-tab/src/tab",
    "crates/ui/src/compositor",
    "apps/settings/src/app",
    "apps/files/src/app",
)


def _line_count(path: Path) -> int:
    with path.open("rb") as fh:
        return sum(1 for _ in fh)


class ModularityGuardTests(unittest.TestCase):
    def test_m47_refactored_subsystems_are_modular_and_under_ceiling(self):
        for rel_dir in M47_REFACTORED_DIRS:
            abs_dir = REPO_ROOT / rel_dir
            self.assertTrue(abs_dir.is_dir(), f"missing refactored module dir: {rel_dir}")
            rs_files = sorted(abs_dir.rglob("*.rs"))
            self.assertGreaterEqual(
                len(rs_files),
                4,
                f"expected >=4 cohesive submodules in {rel_dir}, found {len(rs_files)}",
            )
            for rs in rs_files:
                rel = rs.relative_to(REPO_ROOT).as_posix()
                lines = _line_count(rs)
                self.assertLessEqual(
                    lines,
                    DEFAULT_MAX_LINES,
                    f"M47 refactored file {rel} has {lines} lines (limit {DEFAULT_MAX_LINES})",
                )

    def test_workspace_rust_files_respect_modularity_ceilings(self):
        violations = []
        for root_name in ("kernel", "crates", "apps"):
            for rs in sorted((REPO_ROOT / root_name).rglob("*.rs")):
                rel = rs.relative_to(REPO_ROOT).as_posix()
                lines = _line_count(rs)
                ceiling = LEGACY_FILE_CEILINGS.get(rel, DEFAULT_MAX_LINES)
                if lines > ceiling:
                    violations.append(f"{rel}: {lines} lines > ceiling {ceiling}")
        self.assertEqual(
            violations,
            [],
            "Modularity file-size ceiling violated:\n  " + "\n  ".join(violations),
        )


if __name__ == "__main__":
    unittest.main()
