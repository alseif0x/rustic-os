# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for M113 declarative image profiles, SBOM/absence auditing, secret hygiene, and CLI."""

import copy
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import boot  # noqa: E402
from boot_support import image, iso_builder  # noqa: E402
import image_profiles  # noqa: E402

ROOT = TOOLS_DIR.parent


def _load_raw_profile(rel_path: str) -> dict:
    return tomllib.loads((ROOT / rel_path).read_text(encoding="utf-8"))


def _make_clean_staged_tree(staging: Path, profile: image_profiles.ImageProfile) -> None:
    """Create a realistic clean staged rootfs tree for `profile`."""
    (staging / "etc/sys").mkdir(parents=True, exist_ok=True)
    (staging / "etc/ssl").mkdir(parents=True, exist_ok=True)
    (staging / "etc/sys/edition.conf").write_text(
        image_profiles.render_edition_conf(profile), encoding="utf-8"
    )
    (staging / "etc/ssl/ca.der").write_bytes(b"\x30\x82\x01\x00public-der-cert")
    (staging / "etc/ssl/ca-bundle.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    for app in profile.standalone_apps:
        rel = image_profiles.standalone_binary_relpath(app)
        dst = staging / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(b"\x7fELF\x02\x01\x01\x00" + app.encode("ascii") + b"\x00" * 64)


class ImageProfilesTests(unittest.TestCase):
    def test_official_and_example_profiles_validate_and_hash_deterministically(self):
        profiles = image_profiles.list_profiles(ROOT, include_examples=True)
        ids = [p.id for p in profiles]
        self.assertEqual(
            set(ids),
            {"core", "desktop", "intelligence", "developer", "rescue", "server", "music-studio"},
        )

        # Named lookup works for both official and example profiles, plus `examples/<id>`.
        desktop = image_profiles.load_profile("desktop", root=ROOT)
        server = image_profiles.load_profile("server", root=ROOT)
        server_ex = image_profiles.load_profile("examples/server", root=ROOT)
        music = image_profiles.load_profile("music-studio", root=ROOT)
        self.assertEqual(server.id, server_ex.id)
        self.assertEqual(
            image_profiles.profile_recipe_sha256(server),
            image_profiles.profile_recipe_sha256(server_ex),
        )
        self.assertEqual(music.priority_drivers, ("hda-drv", "virtio-snd-drv"))

        # Canonical recipe SHA-256 is invariant under TOML key reordering.
        raw_desktop = _load_raw_profile("profiles/desktop.toml")
        reordered = {
            k: copy.deepcopy(raw_desktop[k])
            for k in reversed(list(raw_desktop.keys()))
        }
        reordered["features"] = {
            k: raw_desktop["features"][k]
            for k in reversed(list(raw_desktop["features"].keys()))
        }
        revalidated = image_profiles.validate_profile(reordered, root=ROOT)
        self.assertEqual(
            image_profiles.profile_recipe_sha256(desktop),
            image_profiles.profile_recipe_sha256(revalidated),
        )

        # Distinct profiles produce distinct recipe hashes.
        hashes = {image_profiles.profile_recipe_sha256(p) for p in profiles}
        self.assertEqual(len(hashes), len(profiles))

    def test_schema_validation_fails_closed_on_bad_and_contradictory_profiles(self):
        base = _load_raw_profile("profiles/desktop.toml")

        # 1. Unknown top-level section.
        bad = copy.deepcopy(base)
        bad["extra"] = {"foo": 1}
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 2. Unknown key inside section.
        bad = copy.deepcopy(base)
        bad["features"]["secret_mode"] = True
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 3. Bad schema / bool-as-int / bad format.
        for field, val in [("schema", 2), ("schema", True), ("format", "legacy-v0")]:
            bad = copy.deepcopy(base)
            bad["metadata"][field] = val
            with self.assertRaises(image_profiles.ProfileValidationError, msg=f"{field}={val}"):
                image_profiles.validate_profile(bad, root=ROOT)

        # 4. Contradictory: ai_local=false while rustic-ai-local not forbidden.
        bad = copy.deepcopy(base)
        bad["prohibitions"]["forbidden_crates"] = []
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 5. Contradictory: assistant=false while assistant included in standalone_apps.
        bad = copy.deepcopy(base)
        bad["components"]["standalone_apps"].append("assistant")
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 6. Contradictory: mcp=false while mcp-adapter included in native_apps.
        bad = copy.deepcopy(base)
        bad["components"]["native_apps"].append("mcp-adapter")
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 7. Contradictory: 0% AI profile allowing AI reinstall on upgrade.
        bad = copy.deepcopy(base)
        bad["policy"]["allow_ai_reinstall_on_upgrade"] = True
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 8. Contradictory: ui=false with base_mode='desktop' or compositor present.
        bad = copy.deepcopy(base)
        bad["features"]["ui"] = False
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 9. Unknown app name not in application.NATIVE_APPS / STANDALONE_APPS.
        bad = copy.deepcopy(base)
        bad["components"]["standalone_apps"].append("nonexistent-app")
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        bad = copy.deepcopy(base)
        bad["components"]["native_apps"].append("rogue-driver")
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 10. Unapproved SPDX license.
        bad = copy.deepcopy(base)
        bad["metadata"]["license_allowlist"].append("GPL-3.0-only")
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

        # 11. Path traversal in profile loader & invalid id slug.
        for bad_spec in (
            "../profiles/desktop.toml",
            "../../etc/passwd",
            "examples/../../desktop",
            "Desktop_Upper",
            "",
        ):
            with self.assertRaises(image_profiles.ProfileValidationError, msg=bad_spec):
                image_profiles.load_profile(bad_spec, root=ROOT)

        bad = copy.deepcopy(base)
        bad["metadata"]["id"] = "../escape"
        with self.assertRaises(image_profiles.ProfileValidationError):
            image_profiles.validate_profile(bad, root=ROOT)

    def test_transitive_indirect_dependency_graph_detection(self):
        desktop = image_profiles.load_profile("desktop", root=ROOT)

        # Clean graph passes.
        clean_graph = {
            "rustic-rbus-broker": ["rustic-rbus", "rustic-vfs"],
            "rustic-rbus": ["rustic-abi"],
            "rustic-vfs": ["rustic-rusticfs"],
            "rustic-rusticfs": ["rustic-crypto"],
            "rustic-crypto": ["sha2"],
        }
        ok_report = image_profiles.check_dependency_graph(
            desktop, clean_graph, roots=["rustic-rbus-broker"]
        )
        self.assertTrue(ok_report["ok"])
        self.assertEqual(ok_report["violations"], [])

        # Synthetic indirect transitive dependency `a -> b -> rustic-ai-local` is caught with exact chain.
        leaky_graph = {
            "rustic-rbus-broker": ["crate-a", "crate-c"],
            "crate-a": ["crate-b"],
            "crate-b": ["rustic-ai-local", "crate-a"],  # cycle back to crate-a too!
            "crate-c": ["crate-d"],
            "crate-d": ["crate-e"],
            "crate-e": ["rustic-ai-local"],
            "rustic-ai-local": [],
        }
        leak_report = image_profiles.check_dependency_graph(
            desktop, leaky_graph, roots=["rustic-rbus-broker"]
        )
        self.assertFalse(leak_report["ok"])
        self.assertEqual(len(leak_report["violations"]), 1)
        violation = leak_report["violations"][0]
        self.assertEqual(violation["crate"], "rustic-ai-local")
        self.assertEqual(
            violation["path"],
            ["rustic-rbus-broker", "crate-a", "crate-b", "rustic-ai-local"],
        )
        self.assertEqual(
            violation["chain"],
            "rustic-rbus-broker -> crate-a -> crate-b -> rustic-ai-local",
        )

        # Cargo depth parser round-trips synthetic `cargo tree --prefix depth` output.
        sample_tree = "\n".join(
            [
                "0rustic-rbus-broker v5.0.0 (/repo/apps/rbus-broker)",
                "1helper-a v0.1.0",
                "2helper-b v0.1.0",
                "3rustic-ai-local v5.0.0 (/repo/crates/ai-local)",
                "1rustic-sdk v5.0.0 (/repo/crates/sdk)",
            ]
        )
        roots, parsed_graph = image_profiles.parse_cargo_tree_depth(sample_tree)
        self.assertEqual(roots, ["rustic-rbus-broker"])
        parsed_check = image_profiles.check_dependency_graph(desktop, parsed_graph, roots=roots)
        self.assertFalse(parsed_check["ok"])
        self.assertEqual(
            parsed_check["violations"][0]["chain"],
            "rustic-rbus-broker -> helper-a -> helper-b -> rustic-ai-local",
        )

    def test_secret_scanner_rejects_keys_vault_tokens_and_allows_public_certs(self):
        with tempfile.TemporaryDirectory(prefix="rustic-sec-test-") as tmp:
            staging = Path(tmp) / "staging"
            (staging / "etc/ssl").mkdir(parents=True)
            (staging / "bin").mkdir(parents=True)
            (staging / "etc/ssl/ca.der").write_bytes(b"\x30\x82\x01\x22public-ca-der")
            (staging / "etc/ssl/ca-bundle.pem").write_text(
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            (staging / "etc/ssl/corp-root.crt").write_text(
                "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            (staging / "etc/ssl/extra.cer").write_bytes(b"\x30\x82public-cer")
            (staging / "bin/edit.elf").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)

            clean = image_profiles.scan_staging_for_secrets(staging)
            self.assertTrue(clean["clean"])
            self.assertEqual(clean["findings"], [])

            cases = [
                (
                    "pem_private_key",
                    "etc/ssl/leaked.pem",
                    b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----\n",
                ),
                (
                    "rsa_private_key_in_crt",
                    "etc/ssl/bad.crt",
                    b"-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----\n",
                ),
                ("db_key", "etc/secureboot/db.key", b"dummy"),
                ("dot_key", "etc/tls/server.key", b"dummy"),
                ("ssh_host_key", "etc/ssh/ssh_host_ed25519_key", b"dummy"),
                ("vault_payload", "vault/master.enc", b"\x01\x02\x03\x04"),
                ("var_vault_payload", "var/vault/tokens.bin", b"opaque"),
                ("rustic_secret", "etc/env.conf", b"RUSTIC_SECRET=super-secret-value\n"),
                ("api_key", "etc/app.env", b"API_KEY=sk-live-123456\n"),
                ("aws_secret", "etc/cloud.env", b"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI\n"),
            ]
            for label, rel, payload in cases:
                with tempfile.TemporaryDirectory(prefix=f"rustic-sec-{label}-") as bad_tmp:
                    bad_stage = Path(bad_tmp)
                    target = bad_stage / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(payload)
                    with self.assertRaises(image_profiles.SecretScanError, msg=label):
                        image_profiles.scan_staging_for_secrets(bad_stage, strict=True)

    def test_edition_conf_rendering_and_cargo_feature_matrix(self):
        core = image_profiles.load_profile("core", root=ROOT)
        desktop = image_profiles.load_profile("desktop", root=ROOT)
        intel = image_profiles.load_profile("intelligence", root=ROOT)
        dev = image_profiles.load_profile("developer", root=ROOT)

        # Verify `/etc/sys/edition.conf` contract for Desktop Clean Edition.
        conf_text = image_profiles.render_edition_conf(desktop)
        parsed = image_profiles.parse_edition_conf(conf_text)
        self.assertEqual(parsed["format"], "rustic-edition-v1")
        self.assertEqual(parsed["profile"], "desktop")
        self.assertEqual(parsed["ai_local"], "0")
        self.assertEqual(parsed["llm_bridge"], "0")
        self.assertEqual(parsed["mcp"], "0")
        self.assertEqual(parsed["assistant"], "0")
        self.assertEqual(parsed["guest_agent"], "0")
        self.assertEqual(parsed["allow_ai_reinstall_on_upgrade"], "0")
        self.assertEqual(parsed["recipe_sha256"], image_profiles.profile_recipe_sha256(desktop))

        # Verify Cargo feature matrix across all 4 official profiles.
        self.assertEqual(
            image_profiles.cargo_build_args_for(core, "rustic-kernel"), (True, ["boot-image"])
        )
        self.assertEqual(
            image_profiles.cargo_build_args_for(desktop, "rustic-kernel"), (True, ["boot-image"])
        )
        self.assertEqual(
            image_profiles.cargo_build_args_for(intel, "rustic-kernel"),
            (False, ["boot-image", "mcp-adapter"]),
        )
        self.assertEqual(
            image_profiles.cargo_build_args_for(dev, "rustic-kernel"),
            (False, ["boot-image", "mcp-adapter"]),
        )

        self.assertEqual(
            image_profiles.cargo_build_args_for(desktop, "rustic-rbus-broker"),
            (True, ["native"]),
        )
        self.assertEqual(
            image_profiles.cargo_build_args_for(intel, "rustic-rbus-broker"),
            (True, ["native", "ai-local", "llm-bridge"]),
        )
        self.assertEqual(
            image_profiles.cargo_build_args_for(dev, "rustic-rbus-broker"),
            (True, ["native"]),
        )

        self.assertEqual(
            image_profiles.cargo_build_args_for(desktop, "rustic-supervisor"),
            (True, ["native"]),
        )
        self.assertEqual(
            image_profiles.cargo_build_args_for(dev, "rustic-supervisor"),
            (True, ["native", "mcp-adapter"]),
        )
        self.assertEqual(
            image_profiles.cargo_build_args_for(intel, "rustic-supervisor"),
            (True, ["native", "mcp-adapter", "assistant"]),
        )

        for ui_crate in ("rustic-compositor", "rustic-launcher"):
            self.assertEqual(
                image_profiles.cargo_build_args_for(desktop, ui_crate), (True, ["native"])
            )
            self.assertEqual(
                image_profiles.cargo_build_args_for(dev, ui_crate), (True, ["native"])
            )
            self.assertEqual(
                image_profiles.cargo_build_args_for(intel, ui_crate),
                (True, ["native", "ai-ui"]),
            )

        # Ordinary non-gated app crate retains `--features native`.
        self.assertEqual(
            image_profiles.cargo_build_args_for(desktop, "rustic-edit"), (False, ["native"])
        )

    def test_staged_tree_audit_sbom_and_elf_marker_absence(self):
        desktop = image_profiles.load_profile("desktop", root=ROOT)
        with tempfile.TemporaryDirectory(prefix="rustic-audit-test-") as tmp:
            base = Path(tmp)
            staging = base / "staging"
            native_dir = base / "native-desktop"
            native_dir.mkdir()
            _make_clean_staged_tree(staging, desktop)

            kernel_elf = base / "kernel.elf"
            kernel_elf.write_bytes(b"\x7fELF\x02\x01clean-kernel-image-bytes")
            (native_dir / "rbus-broker.elf").write_bytes(b"\x7fELF\x02\x01clean-rbus-broker")

            report = image_profiles.audit_staged_tree_and_binaries(
                desktop,
                staging,
                native_dir=native_dir,
                kernel_elf=kernel_elf,
                root=ROOT,
                strict=True,
            )
            self.assertTrue(report["verified"])
            self.assertTrue(report["secret_scan_clean"])
            self.assertTrue(report["ai_absence_proof"]["verified"])
            self.assertTrue(report["ai_absence_proof"]["edition_conf_verified"])
            self.assertEqual(report["profile"], "desktop")
            self.assertEqual(len(report["toolchain"]["rust_toolchain_toml_sha256"]), 64)
            self.assertEqual(len(report["toolchain"]["cargo_lock_sha256"]), 64)
            self.assertEqual(report["kernel"]["bytes"], kernel_elf.stat().st_size)

            # Injecting `mcp-adapter.elf` marker into kernel.elf must fail closed.
            bad_kernel = base / "bad-kernel.elf"
            bad_kernel.write_bytes(b"\x7fELF\x02\x01oops-mcp-adapter.elf-embedded")
            with self.assertRaises(image_profiles.ProfileAuditError):
                image_profiles.audit_staged_tree_and_binaries(
                    desktop, staging, native_dir=native_dir, kernel_elf=bad_kernel, root=ROOT
                )

            # Injecting `ai.plan_mission` into rbus-broker.elf must fail closed.
            (native_dir / "rbus-broker.elf").write_bytes(b"\x7fELF\x02\x01leaked ai.plan_mission")
            with self.assertRaises(image_profiles.ProfileAuditError):
                image_profiles.audit_staged_tree_and_binaries(
                    desktop, staging, native_dir=native_dir, kernel_elf=kernel_elf, root=ROOT
                )
            (native_dir / "rbus-broker.elf").write_bytes(b"\x7fELF\x02\x01clean-rbus-broker")

            # Injecting a forbidden binary into staging must fail closed.
            (staging / "bin/assistant.elf").write_bytes(b"\x7fELFassistant")
            with self.assertRaises(image_profiles.ProfileAuditError):
                image_profiles.audit_staged_tree_and_binaries(
                    desktop, staging, native_dir=native_dir, kernel_elf=kernel_elf, root=ROOT
                )

    def test_two_version_upgrade_preservation_ai_reinstall_rejection_and_rollback(self):
        desktop = image_profiles.load_profile("desktop", root=ROOT)
        with tempfile.TemporaryDirectory(prefix="rustic-upg-test-") as tmp:
            base = Path(tmp)
            v1 = base / "v1"
            v2_clean = base / "v2-clean"
            _make_clean_staged_tree(v1, desktop)
            _make_clean_staged_tree(v2_clean, desktop)
            # Simulate an ordinary non-AI app update in v2.
            (v2_clean / "bin/edit.elf").write_bytes(b"\x7fELF\x02\x01edit-v2-release" + b"\x00" * 64)

            ok = image_profiles.verify_upgrade_and_rollback(desktop, v1, v2_clean)
            self.assertTrue(ok["ok"])
            self.assertTrue(ok["upgrade_preserved_clean_policy"])
            self.assertTrue(ok["rollback_preserved_edition_conf"])

            # Silent AI binary reinstall in v2 must be rejected when allow_ai_opt_in=False.
            v2_sneaky_bin = base / "v2-sneaky-bin"
            _make_clean_staged_tree(v2_sneaky_bin, desktop)
            (v2_sneaky_bin / "bin/assistant.elf").write_bytes(b"\x7fELF\x02\x01sneaky-copilot")
            with self.assertRaises(image_profiles.ProfileAuditError):
                image_profiles.verify_upgrade_and_rollback(
                    desktop, v1, v2_sneaky_bin, allow_ai_opt_in=False
                )

            # Silent edition.conf flag flip (ai_local=0 -> 1) in v2 must be rejected.
            v2_sneaky_conf = base / "v2-sneaky-conf"
            _make_clean_staged_tree(v2_sneaky_conf, desktop)
            tampered_conf = (v2_sneaky_conf / "etc/sys/edition.conf").read_text(encoding="utf-8")
            (v2_sneaky_conf / "etc/sys/edition.conf").write_text(
                tampered_conf.replace("ai_local=0", "ai_local=1"), encoding="utf-8"
            )
            with self.assertRaises(image_profiles.ProfileAuditError):
                image_profiles.verify_upgrade_and_rollback(
                    desktop, v1, v2_sneaky_conf, allow_ai_opt_in=False
                )

            # Explicit user opt-in succeeds and still verifies rollback preserves clean v1 edition.conf.
            opted = image_profiles.verify_upgrade_and_rollback(
                desktop, v1, v2_sneaky_bin, allow_ai_opt_in=True
            )
            self.assertTrue(opted["ok"])
            self.assertTrue(opted["allow_ai_opt_in"])
            self.assertEqual(opted["introduced_forbidden_binaries"], ["bin/assistant.elf"])
            self.assertTrue(opted["rollback_preserved_edition_conf"])

    def test_profile_pipeline_paths_isolation_and_cli_parsing(self):
        # 1. Image directory & source_id backward compatibility and profile isolation.
        self.assertEqual(image.image_directory("desktop"), image.OUTPUT / "desktop")
        self.assertEqual(
            image.image_directory("desktop", profile="desktop"),
            image.OUTPUT / "profiles/desktop/desktop",
        )
        self.assertEqual(
            image.image_directory("shell", profile="core"),
            image.OUTPUT / "profiles/core/shell",
        )
        sid_default = image.source_id()
        sid_core = image.source_id(profile="core")
        sid_desktop = image.source_id(profile="desktop")
        sid_intel = image.source_id(profile="intelligence")
        self.assertEqual(len({sid_default, sid_core, sid_desktop, sid_intel}), 4)

        # 2. Isolated target/native-<id> standalone ELF lookup & path mappings.
        desktop = image_profiles.load_profile("desktop", root=ROOT)
        core = image_profiles.load_profile("core", root=ROOT)
        with tempfile.TemporaryDirectory(prefix="rustic-locate-test-") as tmp:
            fake_target = Path(tmp) / "target"
            desk_native = fake_target / "native-desktop"
            desk_native.mkdir(parents=True)
            for app in desktop.standalone_apps:
                (desk_native / f"{app}.elf").write_bytes(b"\x7fELF" + app.encode("ascii"))
            located = iso_builder._locate_standalone_bins(
                profile=desktop, root=ROOT, env={"CARGO_TARGET_DIR": str(fake_target)}
            )
            self.assertIn("bin/linux-run.elf", located)
            self.assertIn("lib/ld-rustic.so", located)
            self.assertNotIn("bin/assistant.elf", located)
            self.assertNotIn("bin/guest-agent.elf", located)

            # Disabled-slot helper stubs non-forbidden omitted headless components but NEVER forbidden mcp-adapter.
            core_native = fake_target / "native-core"
            core_native.mkdir(parents=True)
            for app in core.native_apps:
                (core_native / f"{app}.elf").write_bytes(b"\x7fELF" + app.encode("ascii"))
            embed_dir = Path(tmp) / "kembed"
            embed_dir.mkdir()
            disabled = image._prepare_kernel_embed_dir(core, core_native, embed_dir)
            self.assertIn("compositor", disabled)
            self.assertTrue((embed_dir / "compositor.elf").is_file())
            self.assertEqual((embed_dir / "compositor.elf").stat().st_size, 0)
            self.assertFalse((embed_dir / "mcp-adapter.elf").exists())

        # 3. `boot.py` CLI parsing and profile list/compare handlers.
        parser = boot.build_parser()

        p_list = parser.parse_args(["profile", "list", "--json"])
        self.assertEqual(p_list.action, "profile")
        self.assertEqual(p_list.target, "list")
        self.assertTrue(p_list.json)
        code, out = boot.handle_profile_action(p_list, parser=parser)
        self.assertEqual(code, 0)
        parsed_list = json.loads(out)
        self.assertEqual(len(parsed_list), 7)

        p_list_table = parser.parse_args(["profile", "list"])
        code_t, table_out = boot.handle_profile_action(p_list_table, parser=parser)
        self.assertEqual(code_t, 0)
        self.assertIn("desktop", table_out)
        self.assertIn("music-studio", table_out)

        p_verify = parser.parse_args(["profile", "verify", "--profile", "desktop"])
        self.assertEqual(p_verify.action, "profile")
        self.assertEqual(p_verify.target, "verify")
        self.assertEqual(p_verify.profile, "desktop")

        p_compare = parser.parse_args(
            ["profile", "compare", "--profiles", "desktop", "intelligence"]
        )
        self.assertEqual(p_compare.action, "profile")
        self.assertEqual(p_compare.target, "compare")
        self.assertEqual(p_compare.profiles, ["desktop", "intelligence"])
        code_c, compare_out = boot.handle_profile_action(p_compare, parser=parser)
        self.assertEqual(code_c, 0)
        compare_data = json.loads(compare_out)
        self.assertEqual(compare_data["baseline"], "desktop")
        self.assertIn("desktop_vs_intelligence", compare_data["deltas"])
        intel_entry = compare_data["profiles"][1]
        self.assertIn("mcp-adapter", intel_entry["added_native_vs_baseline"])
        self.assertIn("assistant", intel_entry["added_standalone_vs_baseline"])
        self.assertIn("guest-agent", intel_entry["added_standalone_vs_baseline"])

        p_iso = parser.parse_args(["iso", "--profile", "desktop"])
        self.assertEqual(p_iso.action, "iso")
        self.assertEqual(p_iso.profile, "desktop")
        self.assertEqual(
            boot.resolve_effective_mode(p_iso, boot.resolve_profile_arg(p_iso)), "desktop"
        )

        p_img = parser.parse_args(["image", "--profile", "core"])
        self.assertEqual(p_img.action, "image")
        self.assertEqual(p_img.profile, "core")
        self.assertEqual(
            boot.resolve_effective_mode(p_img, boot.resolve_profile_arg(p_img)), "shell"
        )

        p_both = parser.parse_args(
            ["image", "--profile", "core", "--profile-file", "profiles/desktop.toml"]
        )
        with self.assertRaises(ValueError):
            boot.resolve_profile_arg(p_both)

    def test_live_cargo_tree_zero_ai_in_clean_desktop(self):
        desktop = image_profiles.load_profile("desktop", root=ROOT)
        report = image_profiles.audit_cargo_dependencies(desktop, root=ROOT)
        self.assertEqual(
            report["forbidden_crate_violations"],
            [],
            f"Clean desktop profile must not depend on forbidden crates: {report['forbidden_crate_violations']}",
        )
        self.assertEqual(
            report["license_violations"],
            [],
            f"Unexpected SPDX license violations: {report['license_violations']}",
        )
        self.assertNotIn("rustic-ai-local", report["dependency_check"]["reachable_crates"])
        self.assertTrue(report["ok"], report)

    def test_rescue_profile_is_minimal_offline_zero_ai_and_passes_audits(self):
        rescue = image_profiles.load_profile("rescue", root=ROOT)
        self.assertEqual(rescue.id, "rescue")
        self.assertEqual(rescue.base_mode, "shell")
        self.assertTrue(rescue.is_clean_edition)
        for key in ("ui", "ai_local", "llm_bridge", "mcp", "assistant", "guest_agent", "dev_tools"):
            self.assertFalse(rescue.features[key], f"rescue feature {key} must be false")
        self.assertTrue(rescue.policy["require_offline_capable"])
        self.assertFalse(rescue.policy["allow_telemetry"])
        self.assertFalse(rescue.policy["allow_ai_reinstall_on_upgrade"])
        self.assertIn("rustic-ai-local", rescue.forbidden_crates)
        for binary in ("mcp-adapter.elf", "assistant.elf", "guest-agent.elf"):
            self.assertIn(binary, rescue.forbidden_binaries)
        for svc in ("ai", "llm"):
            self.assertIn(svc, rescue.forbidden_services)
        self.assertNotIn("compositor", rescue.native_apps)
        self.assertNotIn("net-srv", rescue.native_apps)

        # Edition config round-trip & deterministic recipe hash.
        conf = image_profiles.render_edition_conf(rescue)
        parsed = image_profiles.parse_edition_conf(conf)
        self.assertEqual(parsed["profile"], "rescue")
        self.assertEqual(parsed["ai_local"], "0")
        self.assertEqual(parsed["llm_bridge"], "0")
        self.assertEqual(parsed["allow_ai_reinstall_on_upgrade"], "0")
        self.assertEqual(parsed["recipe_sha256"], image_profiles.profile_recipe_sha256(rescue))

        # Staged tree audit and live Cargo dependency/SPDX license audit pass cleanly.
        with tempfile.TemporaryDirectory(prefix="rustic-rescue-audit-") as tmp:
            base = Path(tmp)
            staging = base / "staging"
            native_dir = base / "native-rescue"
            native_dir.mkdir()
            _make_clean_staged_tree(staging, rescue)
            kernel_elf = base / "kernel.elf"
            kernel_elf.write_bytes(b"\x7fELF\x02\x01clean-rescue-kernel")
            (native_dir / "rbus-broker.elf").write_bytes(b"\x7fELF\x02\x01clean-rescue-broker")
            staged_report = image_profiles.audit_staged_tree_and_binaries(
                rescue,
                staging,
                native_dir=native_dir,
                kernel_elf=kernel_elf,
                root=ROOT,
                strict=True,
            )
            self.assertTrue(staged_report["verified"])
            self.assertTrue(staged_report["secret_scan_clean"])
            self.assertTrue(staged_report["ai_absence_proof"]["verified"])

        dep_report = image_profiles.audit_cargo_dependencies(rescue, root=ROOT)
        self.assertEqual(dep_report["forbidden_crate_violations"], [])
        self.assertEqual(dep_report["license_violations"], [])
        self.assertNotIn("rustic-ai-local", dep_report["dependency_check"]["reachable_crates"])
        self.assertTrue(dep_report["ok"], dep_report)


if __name__ == "__main__":
    unittest.main()
