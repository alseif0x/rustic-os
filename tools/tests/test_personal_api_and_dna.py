# SPDX-License-Identifier: Apache-2.0
"""Offline test suite for Personal API v1 cross-binding parity and Application DNA / RUSTPKG2 CLI."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import app_dna_cli  # noqa: E402
import personal_api_client as papi  # noqa: E402

# Exact byte-for-byte golden summary asserted in crates/sdk/tests/personal_api.rs.
RUST_GOLDEN_SUMMARY = (
    "# Weekly Notes Summary\n"
    "\n"
    "- Schema: `rustic-personal-api-v1`\n"
    "- Mission Branch: `/missions/notes-summary-1`\n"
    "- Files Summarized: 2\n"
    "- Total Bytes Read: 144\n"
    "- Total Lines Read: 5\n"
    "\n"
    "## Source Files\n"
    "\n"
    "### 1. `/work/notes/roadmap.md`\n"
    "- Bytes: 74\n"
    "- Lines: 3\n"
    "- Excerpt: # Q4 Architecture Roadmap\n"
    "\n"
    "### 2. `/work/notes/standup.md`\n"
    "- Bytes: 70\n"
    "- Lines: 2\n"
    "- Excerpt: Daily standup: verify cross-binding parity.\n"
)

TEST_SEED_HEX = "33" * 32


class PersonalApiParityTests(unittest.TestCase):
    def test_cross_binding_parity_python_cli_and_rust_golden_contract(self):
        broker = papi.HostFixtureBroker.notes_tutorial_fixture()
        for pid in (42, 43):
            broker.issue_grant(pid, "/work/notes", papi.ACTION_READ, expires_tick=5000)
            broker.issue_grant(
                pid,
                "/missions/notes-summary-1",
                papi.ACTION_READ | papi.ACTION_WRITE | papi.ACTION_CREATE,
                expires_tick=5000,
            )
            broker.issue_grant(
                pid,
                "service:jobs",
                papi.ACTION_READ | papi.ACTION_WRITE,
                expires_tick=5000,
            )

        read_h = papi.ScopedHandle.open("/work/notes", papi.ACTION_READ)
        branch_h = papi.ScopedHandle.open(
            "/missions/notes-summary-1", papi.ACTION_WRITE | papi.ACTION_CREATE, mission_id=7
        )

        # 1. Host Python adapter client (explicit execution_domain == "host_adapter").
        py_caller = papi.CallerIdentity(43, "host-python-script", "host_python_adapter")
        py_client = papi.PersonalApiClient(broker, py_caller)
        self.assertEqual(py_client.execution_domain, "host_adapter")
        py_report = papi.run_workspace_summary_workflow(
            py_client,
            read_h,
            branch_h,
            mission_branch="/missions/notes-summary-1",
            title="Weekly Notes Summary",
            source_files=["/work/notes/standup.md", "/work/notes/roadmap.md"],
            output_path="/missions/notes-summary-1/summary-py.md",
        )

        # 2. Native-guest Shell CLI attribution client.
        cli_caller = papi.CallerIdentity(42, "shell-notes-cli", "shell_cli")
        cli_client = papi.PersonalApiClient(broker, cli_caller)
        self.assertEqual(cli_client.execution_domain, "native_guest")
        cli_report = papi.run_workspace_summary_workflow(
            cli_client,
            read_h,
            branch_h,
            mission_branch="/missions/notes-summary-1",
            title="Weekly Notes Summary",
            source_files=["/work/notes/roadmap.md", "/work/notes/standup.md"],
            output_path="/missions/notes-summary-1/summary-cli.md",
        )

        # 3. Real CLI subprocess execution.
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/personal_api_client.py"),
                "summarize-fixture",
                "--raw-markdown",
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        # Byte-identical summary bytes across Python API, Shell CLI, subprocess CLI, and Rust golden.
        self.assertEqual(py_report["summary_markdown"].encode("utf-8"), RUST_GOLDEN_SUMMARY.encode("utf-8"))
        self.assertEqual(cli_report["summary_markdown"].encode("utf-8"), RUST_GOLDEN_SUMMARY.encode("utf-8"))
        self.assertEqual(proc.stdout.encode("utf-8"), RUST_GOLDEN_SUMMARY.encode("utf-8"))
        self.assertFalse(py_report["manual_equivalent"]["requires_ai"])

        # Identical structured error codes across bindings.
        for client in (py_client, cli_client):
            with self.assertRaises(papi.PersonalApiError) as ctx:
                client.invoke_scoped(read_h, "vfs", "read", "/work/private/secrets.txt")
            self.assertEqual(ctx.exception.code, papi.ErrorCode.SCOPE_VIOLATION)
            self.assertEqual(ctx.exception.code_name, "scope_violation")

        # Identical cancellation & deadline semantics across bindings.
        for client in (py_client, cli_client):
            job = client.start_job("vfs", "read", "/work/notes/roadmap.md", deadline_tick=9000)
            ev_run = client.poll_progress(job)
            self.assertEqual(ev_run.state, papi.JobState.RUNNING)
            ev_cancel = client.cancel_job(job)
            self.assertEqual(ev_cancel.state, papi.JobState.CANCELLED)
            with self.assertRaises(papi.PersonalApiError) as ctx:
                client.poll_progress(job)
            self.assertEqual(ctx.exception.code, papi.ErrorCode.CANCELLED)

        # Accurate caller attribution recorded in audit trail.
        domains_seen = {
            (e["caller"]["subject_pid"], e["caller"]["binding_kind"], e["caller"]["execution_domain"])
            for e in broker.audit_log
        }
        self.assertIn((43, "host_python_adapter", "host_adapter"), domains_seen)
        self.assertIn((42, "shell_cli", "native_guest"), domains_seen)

    def test_post_discovery_expiry_admin_privacy_approvals_and_version_upgrades(self):
        broker = papi.HostFixtureBroker.notes_tutorial_fixture()
        pid = 77
        broker.issue_grant(pid, "/work/notes", papi.ACTION_READ, expires_tick=150)
        broker.issue_grant(
            pid,
            "/missions/notes-summary-1",
            papi.ACTION_READ | papi.ACTION_WRITE | papi.ACTION_CREATE,
            expires_tick=150,
        )
        caller = papi.CallerIdentity(pid, "expiry-test", "host_python_adapter")
        client = papi.PersonalApiClient(broker, caller)

        # Discovery succeeds while live, hides admin actions, grants zero authority.
        discovered = client.discover_actions("/missions/notes-summary-1")
        self.assertTrue(any(d["service"] == "vfs" and d["action"] == "write" for d in discovered))
        self.assertFalse(any(d["service"] == "sys" for d in discovered))
        self.assertFalse(any(d["service"] == "pkg" and d["action"] == "install" for d in discovered))
        self.assertTrue(all(d["grants_authority"] is False for d in discovered))

        # Expire grant AFTER discovery -> fails closed with ACCESS_EXPIRED and ZERO writes.
        read_h = papi.ScopedHandle.open("/work/notes", papi.ACTION_READ)
        branch_h = papi.ScopedHandle.open(
            "/missions/notes-summary-1", papi.ACTION_WRITE | papi.ACTION_CREATE
        )
        broker.tick = 151
        with self.assertRaises(papi.PersonalApiError) as ctx:
            papi.run_workspace_summary_workflow(
                client,
                read_h,
                branch_h,
                mission_branch="/missions/notes-summary-1",
                title="Should Fail",
                source_files=["/work/notes/roadmap.md"],
                output_path="/missions/notes-summary-1/expired.md",
            )
        self.assertEqual(ctx.exception.code, papi.ErrorCode.ACCESS_EXPIRED)
        self.assertEqual(broker.write_count, 0)
        self.assertNotIn("/missions/notes-summary-1/expired.md", broker.files)

        # Private admin surfaces rejected with ADMIN_SURFACE_PRIVATE.
        for svc, act in (
            ("sys", "power_off"),
            ("sys", "reboot"),
            ("pkg", "install"),
            ("pkg", "remove"),
            ("snap", "rollback"),
            ("audit", "clear"),
            ("agent", "session_open"),
            ("policy", "reload"),
            ("vfs", "vault_unlock"),
        ):
            self.assertFalse(papi.is_allowed_personal_action(svc, act))
            with self.assertRaises(papi.PersonalApiError) as ctx:
                client.invoke(svc, act, "service:admin")
            self.assertEqual(ctx.exception.code, papi.ErrorCode.ADMIN_SURFACE_PRIVATE)

        # ADR-0007 protected approvals refused statically and dynamically.
        with self.assertRaises(papi.PersonalApiError) as ctx:
            client.invoke("mission", "merge", "/missions/notes-summary-1")
        self.assertEqual(ctx.exception.code, papi.ErrorCode.APPROVAL_REQUIRED)

        broker.issue_grant(
            pid,
            "/missions/notes-summary-1",
            papi.ACTION_WRITE,
            expires_tick=5000,
            confirmation_required=True,
        )
        with self.assertRaises(papi.PersonalApiError) as ctx:
            client.invoke_scoped(
                branch_h,
                "vfs",
                "write",
                "/missions/notes-summary-1/approval-gated.md",
                {"content": "blocked"},
            )
        self.assertEqual(ctx.exception.code, papi.ErrorCode.APPROVAL_REQUIRED)
        self.assertEqual(broker.write_count, 0)

        # Server minor upgrade 1.0 -> 1.2 succeeds with warning; major upgrade 2.0 fails recoverably.
        broker.issue_grant(pid, "/work/notes", papi.ACTION_READ, expires_tick=5000)
        broker.server_minor = 2
        res = client.invoke_scoped(read_h, "vfs", "read", "/work/notes/roadmap.md")
        self.assertEqual(res["negotiated"]["compatibility"], "server_minor_newer")
        self.assertIsNotNone(res["negotiated"]["warning"])

        broker.server_major = 2
        broker.server_minor = 0
        with self.assertRaises(papi.PersonalApiError) as ctx:
            client.invoke_scoped(read_h, "vfs", "read", "/work/notes/roadmap.md")
        self.assertEqual(ctx.exception.code, papi.ErrorCode.VERSION_INCOMPATIBLE)
        self.assertIn("rustic-personal-api-v2", ctx.exception.hint)

        # Payload > 16 KiB rejected before dispatch.
        broker.server_major = 1
        broker.server_minor = 0
        with self.assertRaises(papi.PersonalApiError) as ctx:
            client.invoke_scoped(
                branch_h,
                "vfs",
                "write",
                "/missions/notes-summary-1/huge.md",
                {"content": "X" * (papi.MAX_PERSONAL_PAYLOAD_BYTES + 128)},
            )
        self.assertEqual(ctx.exception.code, papi.ErrorCode.PAYLOAD_TOO_LARGE)


class AppDnaAndRpkgV2Tests(unittest.TestCase):
    def test_rfc8032_ed25519_vector1_compliance(self):
        # RFC 8032 Section 7.1 TEST 1 (empty message).
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        pub = app_dna_cli.ed25519_public_from_seed(seed)
        sig = app_dna_cli.ed25519_sign(seed, b"")
        self.assertEqual(pub, expected_pub)
        self.assertEqual(sig, expected_sig)
        self.assertTrue(app_dna_cli.ed25519_verify(pub, b"", sig))
        bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
        self.assertFalse(app_dna_cli.ed25519_verify(pub, b"", bad_sig))

    def test_deterministic_double_run_artifacts_and_dna_codec_roundtrip(self):
        v1 = app_dna_cli.notes_app_dna_v1()
        v2 = app_dna_cli.notes_app_dna_v2()

        # Codec round-trip preserves structure and escaping deterministically.
        encoded1 = app_dna_cli.encode_dna(v2)
        decoded = app_dna_cli.decode_dna(encoded1)
        encoded2 = app_dna_cli.encode_dna(decoded)
        self.assertEqual(encoded1, encoded2)

        # Double-run deterministic artifact generation: run1 == run2 byte-for-byte.
        self.assertEqual(app_dna_cli.generate_user_help(v2), app_dna_cli.generate_user_help(v2))
        self.assertEqual(
            app_dna_cli.generate_action_discovery(v2),
            app_dna_cli.generate_action_discovery(v2),
        )
        self.assertEqual(
            app_dna_cli.generate_regression_tests(v2),
            app_dna_cli.generate_regression_tests(v2),
        )
        rep1 = json.dumps(app_dna_cli.generate_upgrade_report(v1, v2), sort_keys=True)
        rep2 = json.dumps(app_dna_cli.generate_upgrade_report(v1, v2), sort_keys=True)
        self.assertEqual(rep1, rep2)
        rep = json.loads(rep1)
        self.assertIn("notes.quick_export_v1", rep["removed_actions"])
        self.assertIn("notes.summarize_branch", rep["added_actions"])
        self.assertEqual(rep["schema_changes"], ["note_document:1->2"])
        self.assertEqual(rep["verdict"], "breaking_or_review_required")

    def test_negative_dna_validation_rejects_malformed_declarations(self):
        # 1. Duplicate control ID.
        dup_ctrl = app_dna_cli.notes_app_dna_v1()
        dup_ctrl.controls.append(dict(dup_ctrl.controls[0]))
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.validate_dna(dup_ctrl)

        # 2. Missing / blank a11y_label.
        no_a11y = app_dna_cli.notes_app_dna_v1()
        no_a11y.controls[0]["a11y_label"] = "   "
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.validate_dna(no_a11y)

        # 3. Conflicting permission declarations on same resource.
        conflict_perm = app_dna_cli.notes_app_dna_v1()
        conflict_perm.permissions.append(
            {"resource": "/work/notes", "action_mask": "deny", "reason": "conflict"}
        )
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.validate_dna(conflict_perm)

        # 4. Forbidden coarse tier or /vault permission request.
        vault_perm = app_dna_cli.notes_app_dna_v1()
        vault_perm.permissions.append(
            {"resource": "/vault/keys", "action_mask": "read", "reason": "forbidden"}
        )
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.validate_dna(vault_perm)

        tier_perm = app_dna_cli.notes_app_dna_v1()
        tier_perm.permissions[0]["action_mask"] = "total"
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.validate_dna(tier_perm)

        # 5. UserData overlapping PackageOwned path.
        overlap = app_dna_cli.notes_app_dna_v1()
        overlap.data_paths.append(
            {"path": "/apps/notes.elf", "data_class": "user_data", "description": "bad overlap"}
        )
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.validate_dna(overlap)

        # 6. Invalid ABI window.
        bad_abi = app_dna_cli.notes_app_dna_v1()
        bad_abi.abi_min = 3
        bad_abi.abi_max = 1
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.validate_dna(bad_abi)

    def test_notes_v1_to_v2_migration_preview_preserves_unknown_fields_and_reports_losses(self):
        v1 = app_dna_cli.notes_app_dna_v1()
        v2 = app_dna_cli.notes_app_dna_v2()

        doc = {
            "format": "markdown-v1",
            "title": "Design Notes",
            "body": "Keep migration non-destructive.",
            "legacy_format_tag": "plain",
            "x_custom_color": "#44aa88",
            "x_plugin_meta": {"pinned_by": "user"},
        }
        snapshot_before = copy.deepcopy(doc)
        preview = app_dna_cli.preview_document_migration(doc, v1, v2)

        # Non-destructive: input untouched and preview explicitly marked applied=False.
        self.assertEqual(doc, snapshot_before)
        self.assertFalse(preview["applied"])
        self.assertTrue(preview["compatible"])
        self.assertEqual(preview["from_schema_version"], "1")
        self.assertEqual(preview["to_schema_version"], "2")
        self.assertEqual(preview["added_defaults"], ["pinned", "tags"])
        self.assertEqual(preview["preserved_unknown_fields"], ["x_custom_color", "x_plugin_meta"])
        self.assertIn("field 'legacy_format_tag' dropped in schema v2", preview["losses"])
        migrated = preview["migrated_document"]
        self.assertEqual(migrated["pinned"], False)
        self.assertEqual(migrated["tags"], [])
        self.assertEqual(migrated["x_custom_color"], "#44aa88")
        self.assertEqual(migrated["x_plugin_meta"], {"pinned_by": "user"})
        self.assertNotIn("legacy_format_tag", migrated)

        # Incompatible format rejected with explicit loss report.
        bad_doc = {"format": "notes-binary-v0", "title": "Old", "body": "Legacy"}
        bad_preview = app_dna_cli.preview_document_migration(bad_doc, v1, v2)
        self.assertFalse(bad_preview["compatible"])
        self.assertIsNone(bad_preview["migrated_document"])
        self.assertTrue(any("notes-binary-v0" in msg for msg in bad_preview["losses"]))

    def test_reproducible_rpkg_v2_inspection_tamper_rejection_and_channel_parity(self):
        pub_hex = app_dna_cli.ed25519_public_from_seed(bytes.fromhex(TEST_SEED_HEX)).hex()
        files_a = [
            {
                "path": "/var/cache/notes/index.bin",
                "bytes": b"cache-v2",
                "executable": False,
                "file_class": app_dna_cli.FILE_CLASS_CACHE,
            },
            {
                "path": "/apps/notes.elf",
                "bytes": b"\x7fELF\x02\x01notes-v2-binary",
                "executable": True,
                "file_class": app_dna_cli.FILE_CLASS_PACKAGE_OWNED,
            },
        ]
        files_b = list(reversed(files_a))

        store_dna = app_dna_cli.notes_app_dna_v2(channel="store")
        pkg_run1 = app_dna_cli.build_rpkg_v2(
            store_dna, files_a, seed_hex=TEST_SEED_HEX, source_identity="store.rusticos.local/stable"
        )
        pkg_run2 = app_dna_cli.build_rpkg_v2(
            store_dna, files_b, seed_hex=TEST_SEED_HEX, source_identity="store.rusticos.local/stable"
        )
        self.assertTrue(pkg_run1.startswith(b"RUSTPKG2"))
        self.assertEqual(pkg_run1, pkg_run2)
        self.assertEqual(hashlib.sha256(pkg_run1).hexdigest(), hashlib.sha256(pkg_run2).hexdigest())

        store_info = app_dna_cli.inspect_rpkg_any(pkg_run1, trusted_pubkeys_hex=[pub_hex])
        self.assertEqual(store_info["format"], "RUSTPKG2")
        self.assertEqual(store_info["channel"], "store")
        self.assertEqual(store_info["name"], "notes")
        self.assertEqual(store_info["version"], "2.0.0")

        # Multi-channel parity (`store` vs `offline_archive`): equivalent permissions, file inventory, and cleanup classes.
        offline_dna = app_dna_cli.notes_app_dna_v2(channel="offline_archive")
        offline_pkg = app_dna_cli.build_rpkg_v2(
            offline_dna, files_a, seed_hex=TEST_SEED_HEX, source_identity="offline://usb-archive"
        )
        offline_info = app_dna_cli.inspect_rpkg_any(offline_pkg, trusted_pubkeys_hex=[pub_hex])
        self.assertEqual(offline_info["channel"], "offline_archive")
        self.assertEqual(store_info["permissions"], offline_info["permissions"])
        self.assertEqual(store_info["files"], offline_info["files"])
        self.assertEqual(store_info["data_paths"], offline_info["data_paths"])

        # Tampering with signature or payload fails closed.
        tampered = bytearray(pkg_run1)
        tampered[-1] ^= 0x01
        with self.assertRaises(ValueError):
            app_dna_cli.inspect_rpkg_any(bytes(tampered), trusted_pubkeys_hex=[pub_hex])

        # UserData paths strictly forbidden inside .rpkg v2 payloads.
        with self.assertRaises(app_dna_cli.DnaValidationError):
            app_dna_cli.build_rpkg_v2(
                store_dna,
                [
                    {
                        "path": "/home/user/notes/overwrite.md",
                        "bytes": b"nope",
                        "executable": False,
                        "file_class": app_dna_cli.FILE_CLASS_PACKAGE_OWNED,
                    }
                ],
                seed_hex=TEST_SEED_HEX,
                source_identity="store.rusticos.local/stable",
            )

        # CLI end-to-end subcommands (`validate`, `gen-help`, `build-rpkg-v2`, `inspect-rpkg`).
        with tempfile.TemporaryDirectory(prefix="rustic-dna-cli-") as tmp:
            tdir = Path(tmp)
            dna_path = tdir / "notes.dna"
            dna_path.write_text(app_dna_cli.encode_dna(store_dna), encoding="utf-8")
            bin_path = tdir / "notes.elf"
            bin_path.write_bytes(b"\x7fELF\x02\x01notes-cli")
            out_pkg = tdir / "notes-v2.rpkg"

            subprocess.run(
                [sys.executable, str(ROOT / "tools/app_dna_cli.py"), "validate", str(dna_path)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools/app_dna_cli.py"),
                    "build-rpkg-v2",
                    "--dna",
                    str(dna_path),
                    "--seed-hex",
                    TEST_SEED_HEX,
                    "--source-id",
                    "store.rusticos.local/stable",
                    "--file",
                    f"/apps/notes.elf={bin_path}:exec",
                    "--out",
                    str(out_pkg),
                ],
                check=True,
                capture_output=True,
            )
            insp = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools/app_dna_cli.py"),
                    "inspect-rpkg",
                    str(out_pkg),
                    "--pubkey-hex",
                    pub_hex,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            parsed = json.loads(insp.stdout)
            self.assertEqual(parsed["format"], "RUSTPKG2")
            self.assertEqual(parsed["files"][0]["path"], "/apps/notes.elf")
            self.assertTrue(parsed["files"][0]["executable"])


if __name__ == "__main__":
    unittest.main()
