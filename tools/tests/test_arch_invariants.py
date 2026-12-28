# SPDX-License-Identifier: Apache-2.0
"""RusticOS v7.0 Wave 0 Architecture Invariant CI Guard (M112).

Enforces concrete, non-flaky structural invariants across the repository:
  1. ADR-0002: Rebooted missions remain `Suspended` with zero revived grants, and
     `/etc/agents/policy` (`rustic-agent-policy-v1`) fails closed with zero coarse tiers.
  2. ADR-0005: `crates/rusticfs` and `kernel` maintain clean `#![no_std]` directed acyclic
     dependency boundaries per `AGENTS.md`.
  3. ADR-0007: Compositor-owned Trusted System Prompts enforce `InputOrigin::Hardware`,
     an `800 ms` anti-clickjacking arming delay, and exclusion from `ui.capture` / `ui.windows`.
  4. Wave 0 Modularity Headroom: All 8 pre-split hot-path Rust files (and their extracted
     sibling submodules) stay `<= 1,150 LOC` so they do not immediately re-saturate.
  5. Clean Source Tree: Zero ELF binaries or `.ko`/`.bin`/`.exe`/`.apk`/`.ipa` blobs are
     tracked under `tools/app_domain/` or `tools/driver_domain/`.
"""

from pathlib import Path
import re
import subprocess
import sys
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import image_profiles  # noqa: E402

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None

REPO_ROOT = Path(__file__).resolve().parents[2]
WAVE0_HEADROOM_MAX_LINES = 1150

WAVE0_PRESPLIT_FILES = (
    "crates/ui/src/compositor/mod.rs",
    "crates/ui/src/compositor/input.rs",
    "apps/supervisor/src/services/drivers.rs",
    "apps/files/src/app/mod.rs",
    "apps/settings/src/app/scene_compat.rs",
    "apps/launcher/src/app.rs",
    "apps/install-gui/src/app.rs",
    "crates/vfs/src/wire.rs",
)

WAVE0_EXTRACTED_SIBLINGS = (
    "crates/ui/src/compositor/window_ops.rs",
    "crates/ui/src/compositor/pointer_drag.rs",
    "crates/ui/src/compositor/keyboard_focus.rs",
    "apps/supervisor/src/services/driver_probe.rs",
    "apps/files/src/app/actions.rs",
    "apps/settings/src/app/compat_model.rs",
    "apps/launcher/src/query.rs",
    "apps/install-gui/src/install_state.rs",
    "crates/vfs/src/wire_codec.rs",
)

FORBIDDEN_BLOB_SUFFIXES = (".ko", ".bin", ".exe", ".apk", ".ipa")
DOMAIN_SOURCE_DIRS = ("tools/app_domain", "tools/driver_domain")
ELF_MAGIC = b"\x7fELF"


def _read_text(rel_path: str) -> str:
    path = REPO_ROOT / rel_path
    return path.read_text(encoding="utf-8")


def _line_count(path: Path) -> int:
    with path.open("rb") as fh:
        return sum(1 for _ in fh)


def _strip_cfg_test(src: str) -> str:
    """Returns production source before a trailing `#[cfg(test)]` test module."""
    match = re.search(r"(?m)^#\[cfg\(test\)\]\s*$", src)
    return src[: match.start()] if match else src


def _cargo_dependency_names(cargo_toml: Path) -> set[str]:
    """Collects all declared dependency and renamed-package names from a Cargo.toml."""
    raw = cargo_toml.read_text(encoding="utf-8")
    deps: set[str] = set()
    if tomllib is not None:
        data = tomllib.loads(raw)

        def collect_table(table: object) -> None:
            if not isinstance(table, dict):
                return
            for key, spec in table.items():
                deps.add(key)
                if isinstance(spec, dict):
                    pkg = spec.get("package")
                    if isinstance(pkg, str):
                        deps.add(pkg)

        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            collect_table(data.get(section))
        targets = data.get("target")
        if isinstance(targets, dict):
            for target_cfg in targets.values():
                if isinstance(target_cfg, dict):
                    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                        collect_table(target_cfg.get(section))
        return deps

    in_deps = False
    for line in raw.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            header = stripped[1:-1].strip()
            in_deps = header.endswith("dependencies")
            continue
        if in_deps and "=" in stripped:
            key = stripped.split("=", 1)[0].strip().strip('"')
            if key:
                deps.add(key)
            pkg_match = re.search(r'package\s*=\s*"([^"]+)"', stripped)
            if pkg_match:
                deps.add(pkg_match.group(1))
    return deps


def _tracked_files_under(rel_dirs: tuple[str, ...]) -> list[Path]:
    """Lists git-tracked files under `rel_dirs`, falling back to filesystem walk if no .git."""
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--", *rel_dirs],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0:
        out: list[Path] = []
        for entry in proc.stdout.split(b"\x00"):
            if entry:
                out.append(REPO_ROOT / entry.decode("utf-8"))
        return sorted(out)

    files: list[Path] = []
    for rel_dir in rel_dirs:
        base = REPO_ROOT / rel_dir
        if base.is_dir():
            files.extend(p for p in base.rglob("*") if p.is_file())
    return sorted(files)


class ArchInvariantsTests(unittest.TestCase):
    def test_adr0002_no_coarse_tiers_and_zero_revived_grants(self):
        reconcile_prod = _strip_cfg_test(_read_text("crates/agent/src/reconcile.rs"))
        self.assertIn(
            "if trigger == ReconcileTrigger::Boot",
            reconcile_prod,
            "reconcile.rs must handle ReconcileTrigger::Boot explicitly",
        )
        self.assertIn(
            "rec.grant_ids.clear();",
            reconcile_prod,
            "reconcile.rs must clear prior grant_ids on boot so zero grants revive",
        )
        self.assertIn(
            "rec.egress_applied = false;",
            reconcile_prod,
            "reconcile.rs must clear egress_applied on boot",
        )
        self.assertIn(
            "rec.state = MissionState::Suspended;",
            reconcile_prod,
            "reconcile.rs must suspend active missions across reboot",
        )
        self.assertIn(
            "ReconcileStatus::BootSuspended",
            reconcile_prod,
            "reconcile.rs must record ReconcileStatus::BootSuspended on rebooted missions",
        )
        for forbidden_revival in ("grant_ids.push", "grant_ids.extend", "grant_ids.insert"):
            self.assertNotIn(
                forbidden_revival,
                reconcile_prod,
                f"reconcile.rs must never revive grants ({forbidden_revival})",
            )

        policy_prod = _strip_cfg_test(_read_text("crates/agent/src/policy.rs"))
        self.assertIn(
            'pub const AGENT_POLICY_FORMAT: &str = "rustic-agent-policy-v1";',
            policy_prod,
            "policy.rs must define the rustic-agent-policy-v1 format header",
        )
        self.assertIn(
            "TierForbidden",
            policy_prod,
            "policy.rs must reject coarse permission tiers via PolicyError::TierForbidden",
        )
        for forbidden_key in ('"tier"', '"level"', '"trust"', '"trust_level"', '"permission_level"'):
            self.assertIn(
                forbidden_key,
                policy_prod,
                f"policy.rs must explicitly reject coarse tier key {forbidden_key}",
            )
        for forbidden_action in ('"low"', '"medium"', '"high"', '"total"', '"all"', '"*"'):
            self.assertIn(
                forbidden_action,
                policy_prod,
                f"policy.rs must explicitly reject coarse tier action {forbidden_action}",
            )
        for fail_closed_err in (
            "PolicyError::UnknownSection",
            "PolicyError::DirectiveOutsideSection",
            "PolicyError::UnknownDirective",
            "PolicyError::InvalidScope",
            "PolicyError::InvalidAction",
            "PolicyError::InvalidConfirmation",
            "PolicyError::InvalidTtl",
            "PolicyError::MissingField",
        ):
            self.assertIn(
                fail_closed_err,
                policy_prod,
                f"policy.rs must enforce fail-closed validation error {fail_closed_err}",
            )
        self.assertNotRegex(
            policy_prod,
            r"\buse\s+serde\b|serde::",
            "policy.rs must remain zero-serde fail-closed parser",
        )

    def test_adr0005_rusticfs_and_kernel_dependency_boundaries(self):
        rusticfs_deps = _cargo_dependency_names(REPO_ROOT / "crates/rusticfs/Cargo.toml")
        forbidden_rusticfs = {"rustic-rbus", "rustic-agent", "rustic-ui", "std"}
        leaked_rusticfs = sorted(rusticfs_deps & forbidden_rusticfs)
        self.assertEqual(
            leaked_rusticfs,
            [],
            f"ADR-0005 boundary violated: crates/rusticfs/Cargo.toml depends on {leaked_rusticfs}",
        )

        rusticfs_lib = _read_text("crates/rusticfs/src/lib.rs")
        self.assertIn("#![no_std]", rusticfs_lib)
        self.assertIn("#![forbid(unsafe_code)]", rusticfs_lib)
        for rs in sorted((REPO_ROOT / "crates/rusticfs/src").rglob("*.rs")):
            prod = _strip_cfg_test(rs.read_text(encoding="utf-8"))
            self.assertNotRegex(
                prod,
                r"(?m)^\s*(use\s+std::|extern\s+crate\s+std\b)",
                f"crates/rusticfs production file {rs.relative_to(REPO_ROOT)} must not import std",
            )

        kernel_deps = _cargo_dependency_names(REPO_ROOT / "kernel/Cargo.toml")
        forbidden_kernel = {"rustic-sdk", "rustic-rbus", "rustic-agent", "rustic-ui"}
        leaked_kernel = sorted(kernel_deps & forbidden_kernel)
        self.assertEqual(
            leaked_kernel,
            [],
            f"AGENTS.md acyclic boundary violated: kernel/Cargo.toml depends on {leaked_kernel}",
        )
        kernel_lib = _read_text("kernel/src/lib.rs")
        self.assertIn("#![no_std]", kernel_lib)

    def test_adr0007_hardware_only_trusted_system_prompt(self):
        trusted_src = _strip_cfg_test(_read_text("crates/ui/src/compositor/trusted.rs"))
        compositor_mod = _strip_cfg_test(_read_text("crates/ui/src/compositor/mod.rs"))
        compositor_input = _strip_cfg_test(_read_text("crates/ui/src/compositor/input.rs"))
        window_ops = _strip_cfg_test(_read_text("crates/ui/src/compositor/window_ops.rs"))

        self.assertIn(
            "pub const TRUSTED_PROMPT_ARMING_DELAY_MS: u64 = 800;",
            trusted_src,
            "trusted.rs must enforce the 800 ms anti-clickjacking arming delay",
        )
        self.assertIn(
            "pub const ARMING_DELAY_MS: u64 = TRUSTED_PROMPT_ARMING_DELAY_MS;",
            trusted_src,
        )
        self.assertIn(
            "now_ms.saturating_sub(self.created_ms) >= Self::ARMING_DELAY_MS",
            trusted_src,
            "trusted.rs must gate arming on the 800 ms elapsed clock check",
        )
        self.assertIn(
            "if !origin.is_hardware()",
            trusted_src,
            "trusted.rs must drop all non-Hardware (Synthetic) input events",
        )
        self.assertIn(
            "InputOrigin::Hardware",
            compositor_input,
            "compositor/input.rs must route trusted prompt input with InputOrigin::Hardware",
        )
        self.assertRegex(
            trusted_src,
            r"layout\.allow_btn\.contains_point\(px,\s*py\)\s*&&\s*armed",
            "Allow button click must require arming delay completion",
        )
        self.assertRegex(
            trusted_src,
            r"KEY_ENTER\s*\|\s*KEY_KPENTER\s+if\s+pressed\s*&&\s*armed",
            "Enter confirmation must require arming delay completion",
        )
        # Trusted System Prompts must NEVER enter Desktop::windows (excluded from ui.windows).
        self.assertNotIn("self.windows.push", trusted_src)
        self.assertNotIn("insert_window_z_order", trusted_src)
        self.assertIn("pub fn list_windows(&self)", window_ops)
        self.assertNotIn("trusted_prompt", window_ops)
        # Capture must fail closed whenever a Trusted System Prompt is active (excluded from ui.capture).
        capture_match = re.search(
            r"pub fn capture_authorized_region\b.*?\{(.*?)\n    \}",
            compositor_mod,
            re.DOTALL,
        )
        self.assertIsNotNone(capture_match, "capture_authorized_region not found in compositor/mod.rs")
        capture_body = capture_match.group(1)
        self.assertRegex(
            capture_body,
            r"if\s+self\.has_trusted_prompt\(\)\s*\{\s*return\s+Err\(UiError::Denied\);\s*\}",
            "ui.capture must deny capture while a Trusted System Prompt is active",
        )

    def test_wave0_presplit_modularity_headroom(self):
        violations: list[str] = []
        for rel in WAVE0_PRESPLIT_FILES + WAVE0_EXTRACTED_SIBLINGS:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"expected Wave 0 modular file to exist: {rel}")
            lines = _line_count(path)
            if lines > WAVE0_HEADROOM_MAX_LINES:
                violations.append(
                    f"{rel}: {lines} lines > Wave 0 headroom limit {WAVE0_HEADROOM_MAX_LINES}"
                )
        self.assertEqual(
            violations,
            [],
            "Wave 0 modularity headroom ceiling violated:\n  " + "\n  ".join(violations),
        )

    def test_zero_committed_proprietary_or_compiled_blobs(self):
        tracked = _tracked_files_under(DOMAIN_SOURCE_DIRS)
        self.assertGreater(
            len(tracked),
            0,
            "expected tracked source files under tools/app_domain/ and tools/driver_domain/",
        )
        violations: list[str] = []
        for path in tracked:
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            lower = rel.lower()
            if lower.endswith(FORBIDDEN_BLOB_SUFFIXES):
                violations.append(f"{rel}: forbidden compiled/proprietary extension")
                continue
            with path.open("rb") as fh:
                magic = fh.read(4)
            if magic == ELF_MAGIC:
                violations.append(f"{rel}: committed ELF binary blob")
        self.assertEqual(
            violations,
            [],
            "Committed compiled/proprietary blobs detected:\n  " + "\n  ".join(violations),
        )

    def test_clean_edition_profiles_and_absence_contract(self):
        profiles = image_profiles.list_profiles(REPO_ROOT, include_examples=True)
        by_id = {p.id: p for p in profiles}

        expected_official = {"core", "desktop", "intelligence", "developer"}
        expected_examples = {"server", "music-studio"}
        self.assertTrue(
            expected_official.issubset(by_id.keys()),
            f"missing official profiles: {sorted(expected_official - set(by_id))}",
        )
        self.assertTrue(
            expected_examples.issubset(by_id.keys()),
            f"missing Bootstrap #346 example profiles: {sorted(expected_examples - set(by_id))}",
        )

        # Clean Edition 0% AI profiles must forbid local inference, MCP, Copilot, and guest-agent.
        for clean_id in ("core", "desktop", "server", "music-studio"):
            prof = by_id[clean_id]
            self.assertTrue(prof.is_clean_edition, f"{clean_id} must be a 0% AI clean edition")
            self.assertFalse(prof.features["ai_local"], clean_id)
            self.assertFalse(prof.features["llm_bridge"], clean_id)
            self.assertFalse(prof.features["mcp"], clean_id)
            self.assertFalse(prof.features["assistant"], clean_id)
            self.assertFalse(prof.features["guest_agent"], clean_id)
            self.assertFalse(prof.policy["allow_ai_reinstall_on_upgrade"], clean_id)
            self.assertFalse(prof.policy["allow_telemetry"], clean_id)
            self.assertIn("rustic-ai-local", prof.forbidden_crates, clean_id)
            for forbidden_bin in ("mcp-adapter.elf", "assistant.elf", "guest-agent.elf"):
                self.assertIn(forbidden_bin, prof.forbidden_binaries, clean_id)
            for forbidden_svc in ("ai", "llm"):
                self.assertIn(forbidden_svc, prof.forbidden_services, clean_id)
            self.assertNotIn("mcp-adapter", prof.native_apps, clean_id)
            self.assertNotIn("assistant", prof.standalone_apps, clean_id)
            self.assertNotIn("guest-agent", prof.standalone_apps, clean_id)

        # Developer keeps dev tools + MCP while keeping inference & Copilot OFF by default.
        dev = by_id["developer"]
        self.assertTrue(dev.features["dev_tools"])
        self.assertTrue(dev.features["mcp"])
        self.assertFalse(dev.features["ai_local"])
        self.assertFalse(dev.features["llm_bridge"])
        self.assertFalse(dev.features["assistant"])
        self.assertFalse(dev.features["guest_agent"])
        self.assertFalse(dev.policy["allow_ai_reinstall_on_upgrade"])
        self.assertFalse(dev.policy["allow_telemetry"])
        self.assertIn("rustic-ai-local", dev.forbidden_crates)
        self.assertIn("assistant.elf", dev.forbidden_binaries)
        self.assertIn("guest-agent.elf", dev.forbidden_binaries)
        self.assertIn("ai", dev.forbidden_services)
        self.assertIn("llm", dev.forbidden_services)

        # Intelligence opts into AI features cleanly while keeping telemetry off.
        intel = by_id["intelligence"]
        self.assertTrue(intel.features["ai_local"])
        self.assertTrue(intel.features["llm_bridge"])
        self.assertTrue(intel.features["mcp"])
        self.assertTrue(intel.features["assistant"])
        self.assertTrue(intel.features["guest_agent"])
        self.assertFalse(intel.policy["allow_telemetry"])
        self.assertIn("mcp-adapter", intel.native_apps)
        self.assertIn("assistant", intel.standalone_apps)
        self.assertIn("guest-agent", intel.standalone_apps)

        # Every profile must produce a valid 64-hex recipe hash and parseable edition.conf.
        for prof in profiles:
            recipe = image_profiles.profile_recipe_sha256(prof)
            self.assertEqual(len(recipe), 64)
            edition = image_profiles.parse_edition_conf(image_profiles.render_edition_conf(prof))
            self.assertEqual(edition["profile"], prof.id)
            self.assertEqual(edition["recipe_sha256"], recipe)


if __name__ == "__main__":
    unittest.main()
