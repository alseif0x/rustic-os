# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit tests for `tools/rustic_exit_validator.py` (Issues #323 & #305).

Verifies:
  1. Pure Python 3.11+ stdlib AST purity: zero network imports, zero subprocess/RusticOS binary deps.
  2. Multilingual roundtrip export -> independent validation -> clean non-RusticOS restoration
     (ZIP and directory archives), comparing documents, binary attachments, vCard contacts,
     ICS calendars & IANA timezones, internal links, project history, skills, and automations.
  3. Older `rustic-exit-export-v0 -> v1` schema migration mapping.
  4. Interrupted / partial export detection (incomplete state, chunk count, missing file, `.partial`
     marker, truncated ZIP) without mutating destination files.
  5. Secret and authority-grant leak detection (`sk-`, `ghp_`, `Bearer `, `password=`,
     `BEGIN PRIVATE KEY`, `active_grants`, sensitive `/vault`/`.pem` paths) with zero secret echo.
  6. Path traversal (`../`, absolute paths), symlink rejection, SHA-256 tamper detection,
     bounded unpack size (`MAX_UNPACK_BYTES`), and OOS / collision preservation of existing files.
  7. All imported automations forced disabled (`enabled: false`, `enabled_on_import: false`).
  8. `.rcapsule` (`rustic-rcapsule-v1`) pre-execution inspection: valid `portable_recipe` &
     `complete_offline_bundle`, non-redistributable reference vs illegal bundling, incompatible
     arch/ABI, missing dependency, secret/grant leaks, path traversal, and bounded unpack size.
  9. Offline CLI execution for `validate`, `restore`, and `inspect-capsule`.
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import rustic_exit_validator as rev  # noqa: E402

CLI_PATH = TOOLS_DIR / "rustic_exit_validator.py"
FORBIDDEN_IMPORTS = {
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "subprocess",
    "ctypes",
    "requests",
    "httpx",
    "aiohttp",
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_multilingual_exit_payloads(*, automation_enabled: bool = False) -> tuple[dict, dict[str, bytes]]:
    doc_path = "documents/résumé-日本語-ملاحظات.md"
    doc_bytes = (
        "# Projet Multilingue / プロジェクト / مشروع\n\n"
        "Привет мир! Verified UTF-8 open Markdown document with attachment reference.\n"
    ).encode("utf-8")
    notes_path = "documents/отчёт-2026.txt"
    notes_bytes = "Еженедельный отчёт: все тесты пройдены без привязки к ОС.\n".encode("utf-8")
    attach_path = "attachments/diagram-図.png"
    attach_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
    vcard_path = "contacts/contacts.vcf"
    vcard_bytes = (
        "BEGIN:VCARD\r\n"
        "VERSION:4.0\r\n"
        "FN:山田 花子 (Hanako Yamada)\r\n"
        "EMAIL:hanako@example.invalid\r\n"
        "END:VCARD\r\n"
        "BEGIN:VCARD\r\n"
        "VERSION:4.0\r\n"
        "FN:José García\r\n"
        "EMAIL:jose@example.invalid\r\n"
        "END:VCARD\r\n"
    ).encode("utf-8")
    ics_path = "calendar/schedule.ics"
    ics_bytes = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//RusticOS//ExitExport//EN\r\n"
        "X-WR-TIMEZONE:Europe/Madrid\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:evt-1@rusticos.invalid\r\n"
        "DTSTART;TZID=Asia/Tokyo:20260601T090000\r\n"
        "DTEND;TZID=America/New_York:20260601T100000\r\n"
        "SUMMARY:Cross-timezone architecture review\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    ).encode("utf-8")
    prefs_path = "preferences/settings.json"
    prefs_bytes = json.dumps({"theme": "high-contrast", "locale": "es-ES", "timezone": "Europe/Madrid"}).encode("utf-8")
    links_path = "links/references.json"
    links_bytes = json.dumps(
        {
            "links": [
                {"source": doc_path, "target": attach_path, "kind": "internal"},
                {"source": doc_path, "target": ics_path, "kind": "internal"},
                {"source": notes_path, "target": "https://example.invalid/spec", "kind": "external"},
            ]
        },
        ensure_ascii=False,
    ).encode("utf-8")
    history_path = "history/project_history.json"
    history_bytes = json.dumps(
        {
            "events": [
                {
                    "id": "rev-001",
                    "timestamp": "2026-05-01T10:00:00Z",
                    "path": doc_path,
                    "summary": "Created multilingual design note",
                },
                {
                    "id": "rev-002",
                    "timestamp": "2026-05-02T14:30:00Z",
                    "path": attach_path,
                    "summary": "Attached architecture PNG",
                },
                {
                    "id": "rev-003",
                    "timestamp": "2026-05-03T18:00:00Z",
                    "path": "documents/old-draft.md",
                    "deleted": True,
                    "summary": "Removed obsolete draft",
                },
            ]
        },
        ensure_ascii=False,
    ).encode("utf-8")
    skill_path = "skills/portable_linter.json"
    skill_bytes = json.dumps(
        {"id": "portable_linter", "version": "1.0.0", "license": "Apache-2.0", "steps": ["check_utf8"]}
    ).encode("utf-8")
    auto_path = "automations/rules.json"
    auto_bytes = json.dumps(
        {
            "automations": [
                {
                    "id": "nightly-backup-reminder",
                    "schedule": "0 22 * * *",
                    "timezone": "Europe/Madrid",
                    "enabled": automation_enabled,
                    "enabled_on_import": automation_enabled,
                },
                {
                    "id": "invoice-sorter",
                    "trigger": "on_file_added",
                    "enabled": automation_enabled,
                    "enabled_on_import": automation_enabled,
                },
            ]
        },
        ensure_ascii=False,
    ).encode("utf-8")

    payloads: dict[str, tuple[str, bytes]] = {
        doc_path: ("document", doc_bytes),
        notes_path: ("document", notes_bytes),
        attach_path: ("attachment", attach_bytes),
        vcard_path: ("contacts", vcard_bytes),
        ics_path: ("calendar", ics_bytes),
        prefs_path: ("preferences", prefs_bytes),
        links_path: ("links", links_bytes),
        history_path: ("history", history_bytes),
        skill_path: ("skill", skill_bytes),
        auto_path: ("automation", auto_bytes),
    }

    entries = [
        {
            "path": rel,
            "kind": kind,
            "size_bytes": len(data),
            "sha256": _sha256(data),
        }
        for rel, (kind, data) in payloads.items()
    ]
    manifest = {
        "schema": rev.EXIT_SCHEMA_V1,
        "workspace_id": "ws-multilingual-01",
        "exported_at": "2026-06-01T12:00:00Z",
        "export_state": "complete",
        "expected_chunks": 3,
        "completed_chunks": 3,
        "expected_entry_count": len(entries),
        "source_grants_copied": False,
        "timezones": ["Europe/Madrid", "Asia/Tokyo", "America/New_York"],
        "inventory": {
            "attachments": 1,
            "contacts": 2,
            "links": 3,
            "history_events": 3,
            "automations": 2,
        },
        "lossy_conversions": [
            {"source": "continuum_causal_dag", "exported_as": "history/project_history.json", "note": "Flattened timeline"}
        ],
        "unresolved_references": [],
        "entries": entries,
    }
    return manifest, {rel: data for rel, (_, data) in payloads.items()}


def _write_zip_archive(dest: Path, manifest: dict, files: dict[str, bytes], extra: dict[str, bytes] | None = None) -> Path:
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"))
        for rel, data in files.items():
            zf.writestr(rel, data)
        if extra:
            for rel, data in extra.items():
                zf.writestr(rel, data)
    return dest


def _write_dir_archive(dest: Path, manifest: dict, files: dict[str, bytes]) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    for rel, data in files.items():
        fpath = dest / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(data)
    return dest


def _build_rcapsule_manifest(
    *,
    mode: str = "portable_recipe",
    arch: str = "x86_64",
    abi_version: str = "rusticos-abi-v1",
    dependencies: list[dict] | None = None,
    files: dict[str, bytes] | None = None,
    extra_manifest: dict | None = None,
) -> tuple[dict, dict[str, bytes]]:
    payloads = files if files is not None else {
        "project/Cargo.toml": b'[package]\nname = "demo"\nversion = "0.1.0"\n',
        "preferences/editor.json": b'{"tab_width": 4, "format_on_save": true}\n',
    }
    entries = [
        {"path": rel, "kind": "project_file", "size_bytes": len(data), "sha256": _sha256(data)}
        for rel, data in payloads.items()
    ]
    deps = dependencies if dependencies is not None else [
        {
            "name": "rust-std",
            "version": "1.98.1",
            "license": "Apache-2.0",
            "redistributable": True,
            "bundled": mode == "complete_offline_bundle",
            "available": True,
        },
        {
            "name": "vendor-gpu-sdk",
            "version": "3.2.0",
            "license": "Proprietary",
            "redistributable": False,
            "bundled": False,
            "reference_only": True,
            "source_url": "https://vendor.example.invalid/sdk/3.2.0",
            "available": True,
        },
    ]
    manifest = {
        "schema": rev.RCAPSULE_SCHEMA_V1,
        "mode": mode,
        "app": {"id": "dev-rust-workspace", "name": "Rust Dev Workspace", "version": "1.2.0"},
        "arch": arch,
        "abi_version": abi_version,
        "provenance": {"publisher": "local-user", "signature_present": True},
        "include_personal_history": False,
        "unpack_size_bytes": sum(len(d) for d in payloads.values()),
        "dependencies": deps,
        "entries": entries,
    }
    if extra_manifest:
        manifest.update(extra_manifest)
    return manifest, payloads


class StandaloneExitValidatorTests(unittest.TestCase):
    def test_pure_stdlib_zero_network_and_zero_rusticos_binary(self):
        self.assertFalse(rev.REQUIRES_RUSTICOS_BINARY)
        self.assertEqual(rev.NETWORK_CALLS, 0)
        tree = ast.parse(CLI_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_IMPORTS, set(), f"forbidden imports found: {imported & FORBIDDEN_IMPORTS}")
        non_stdlib = imported - set(sys.stdlib_module_names)
        self.assertEqual(non_stdlib, set(), f"non-stdlib imports found: {non_stdlib}")

    def test_multilingual_roundtrip_zip_and_dir_validate_and_clean_restore(self):
        manifest, files = _build_multilingual_exit_payloads(automation_enabled=False)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_path = _write_zip_archive(root / "exit.zip", manifest, files)
            dir_path = _write_dir_archive(root / "exit_dir", manifest, files)

            for label, archive in (("zip", zip_path), ("dir", dir_path)):
                val = rev.validate_exit_archive(archive)
                self.assertTrue(val["valid"], f"{label} validation failed: {val['errors']}")
                self.assertFalse(val["requires_rusticos_binary"])
                self.assertEqual(val["network_calls"], 0)
                self.assertEqual(val["leaked_secrets"], 0)
                self.assertEqual(val["leaked_grants"], 0)
                self.assertFalse(val["source_grants_copied"])
                self.assertTrue(val["automations_disabled_in_archive"])
                self.assertEqual(val["verified_files"], len(files))
                self.assertEqual(val["inventory"]["attachments"], ["attachments/diagram-図.png"])
                self.assertEqual(
                    set(val["inventory"]["timezones"]),
                    {"America/New_York", "Asia/Tokyo", "Europe/Madrid"},
                )
                self.assertEqual(val["inventory"]["links_count"], 3)
                self.assertEqual(val["inventory"]["history_events_count"], 3)
                self.assertEqual(val["inventory"]["contacts_count"], 2)
                self.assertIn("documents/résumé-日本語-ملاحظات.md", val["inventory"]["multilingual_paths"])

                target = root / f"restored_{label}"
                target.mkdir()
                unrelated = target / "existing_host_note.txt"
                unrelated.write_text("do-not-touch-on-non-rusticos-host\n", encoding="utf-8")

                res = rev.restore_exit_archive(archive, target)
                self.assertTrue(res["ok"], f"{label} restore failed: {res['errors']}")
                self.assertFalse(res["requires_rusticos_binary"])
                self.assertTrue(res["imported_automations_disabled"])
                self.assertEqual(res["enabled_automations_count"], 0)
                self.assertEqual(res["disabled_automations_count"], 2)
                self.assertEqual(res["restored_files"], len(files))
                self.assertEqual(unrelated.read_text(encoding="utf-8"), "do-not-touch-on-non-rusticos-host\n")

                # Compare non-automation payloads byte-for-byte, including binary attachments, ICS, links, history.
                for rel, expected_bytes in files.items():
                    restored_file = target / rel
                    self.assertTrue(restored_file.is_file(), f"missing restored file {rel}")
                    if rel != "automations/rules.json":
                        self.assertEqual(restored_file.read_bytes(), expected_bytes, f"content mismatch on {rel}")
                auto_restored = json.loads((target / "automations/rules.json").read_text(encoding="utf-8"))
                for rule in auto_restored["automations"]:
                    self.assertIs(rule["enabled"], False)
                    self.assertIs(rule["enabled_on_import"], False)

    def test_v0_to_v1_schema_migration_and_automations_forced_disabled(self):
        doc = "Legacy v0 note with UTF-8 café.\n".encode("utf-8")
        auto = json.dumps({"id": "legacy-sync", "trigger": "daily", "enabled": True}).encode("utf-8")
        v0_manifest = {
            "schema": "rustic-exit-export-v0",
            "workspace": "legacy-ws",
            "created": "2025-11-01T08:00:00Z",
            "status": "complete",
            "timezone": "Europe/Madrid",
            "files": [
                {"path": "documents/note.md", "type": "document", "bytes": len(doc), "digest": _sha256(doc)},
                {"path": "automations/legacy.json", "type": "automation", "bytes": len(auto), "digest": _sha256(auto)},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = _write_zip_archive(
                root / "v0.zip",
                v0_manifest,
                {"documents/note.md": doc, "automations/legacy.json": auto},
            )
            val = rev.validate_exit_archive(archive)
            self.assertTrue(val["valid"], val["errors"])
            self.assertEqual(val["schema"], rev.EXIT_SCHEMA_V1)
            self.assertEqual(val["migrated_from"], rev.EXIT_SCHEMA_V0)
            self.assertFalse(val["automations_disabled_in_archive"])
            self.assertTrue(any(w["code"] == "automation_will_be_disabled_on_restore" for w in val["warnings"]))

            target = root / "out_v0"
            res = rev.restore_exit_archive(archive, target)
            self.assertTrue(res["ok"], res["errors"])
            self.assertEqual(res["migrated_from"], rev.EXIT_SCHEMA_V0)
            self.assertTrue(res["imported_automations_disabled"])
            self.assertEqual(res["enabled_automations_count"], 0)
            self.assertEqual(res["disabled_automations_count"], 1)
            restored_rule = json.loads((target / "automations/legacy.json").read_text(encoding="utf-8"))
            self.assertIs(restored_rule["enabled"], False)
            self.assertIs(restored_rule["enabled_on_import"], False)

    def test_automations_enabled_in_v1_archive_are_disabled_by_default_on_restore(self):
        manifest, files = _build_multilingual_exit_payloads(automation_enabled=True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = _write_zip_archive(root / "enabled_auto.zip", manifest, files)
            target = root / "clean_host"
            res = rev.restore_exit_archive(archive, target)
            self.assertTrue(res["ok"], res["errors"])
            self.assertTrue(res["imported_automations_disabled"])
            self.assertEqual(res["enabled_automations_count"], 0)
            self.assertEqual(res["disabled_automations_count"], 2)
            restored = json.loads((target / "automations/rules.json").read_text(encoding="utf-8"))
            for rule in restored["automations"]:
                self.assertIs(rule["enabled"], False)
                self.assertIs(rule["enabled_on_import"], False)

    def test_interrupted_and_partial_exports_are_rejected_and_preserve_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            sentinel = target / "keep_me.txt"
            sentinel.write_text("safe-existing-data", encoding="utf-8")

            # Case 1: export_state != complete + incomplete chunks.
            m1, f1 = _build_multilingual_exit_payloads()
            m1["export_state"] = "interrupted"
            m1["completed_chunks"] = 1
            z1 = _write_zip_archive(root / "interrupted.zip", m1, f1)
            r1 = rev.restore_exit_archive(z1, target)
            self.assertFalse(r1["ok"])
            self.assertTrue(any(e["code"] == "interrupted_export" for e in r1["errors"]))

            # Case 2: missing payload file + .partial marker.
            m2, f2 = _build_multilingual_exit_payloads()
            f2.pop("attachments/diagram-図.png")
            z2 = _write_zip_archive(root / "partial.zip", m2, f2, extra={"attachments/diagram-図.png.partial": b"part"})
            r2 = rev.validate_exit_archive(z2)
            self.assertFalse(r2["valid"])
            codes2 = {e["code"] for e in r2["errors"]}
            self.assertIn("interrupted_export", codes2)
            self.assertIn("missing_payload", codes2)

            # Case 3: truncated corrupt ZIP.
            bad_zip = root / "truncated.zip"
            bad_zip.write_bytes(b"PK\x03\x04truncated-mid-write")
            r3 = rev.validate_exit_archive(bad_zip)
            self.assertFalse(r3["valid"])
            self.assertTrue(any(e["code"] == "corrupt_archive" for e in r3["errors"]))

            # Existing host file strictly untouched across all failed restores.
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "safe-existing-data")
            self.assertEqual([p.name for p in target.iterdir()], ["keep_me.txt"])

    def test_secret_and_authority_grant_leak_detection_fails_closed(self):
        secret_samples = [
            ("openai_key", "config: sk-live-synthetic999888", "secret_leak_detected"),
            ("github_pat", "token=ghp_SyntheticToken123456789", "secret_leak_detected"),
            ("bearer_hdr", "Authorization: Bearer eyJhbGciOi.synthetic.payload", "secret_leak_detected"),
            ("inline_pwd", "db_uri: password=MySyntheticPassword42", "secret_leak_detected"),
            ("private_pem", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqh\n-----END PRIVATE KEY-----\n", "secret_leak_detected"),
            ("active_grants_txt", 'active_grants=[{"scope":"service:sys","action":"ADMIN"}]', "grant_leak_detected"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, secret_text, expected_code in secret_samples:
                with self.subTest(label=label):
                    m, f = _build_multilingual_exit_payloads()
                    leaked_bytes = secret_text.encode("utf-8")
                    f["documents/отчёт-2026.txt"] = leaked_bytes
                    for entry in m["entries"]:
                        if entry["path"] == "documents/отчёт-2026.txt":
                            entry["size_bytes"] = len(leaked_bytes)
                            entry["sha256"] = _sha256(leaked_bytes)
                    zpath = _write_zip_archive(root / f"leak_{label}.zip", m, f)
                    res = rev.validate_exit_archive(zpath)
                    self.assertFalse(res["valid"], f"expected failure for {label}")
                    self.assertTrue(any(e["code"] == expected_code for e in res["errors"]), res["errors"])
                    self.assertGreater(res["leaked_secrets"] + res["leaked_grants"], 0)
                    # Raw secret value must never be echoed back in error details.
                    self.assertNotIn("synthetic999888", json.dumps(res["errors"]).lower())
                    self.assertNotIn("mysyntheticpassword42", json.dumps(res["errors"]).lower())

            # Active grants inside manifest.json itself must also fail closed.
            m_g, f_g = _build_multilingual_exit_payloads()
            m_g["active_grants"] = [{"subject": 42, "scope": "/work", "mask": "WRITE"}]
            zg = _write_zip_archive(root / "leak_manifest_grants.zip", m_g, f_g)
            res_g = rev.validate_exit_archive(zg)
            self.assertFalse(res_g["valid"])
            self.assertGreater(res_g["leaked_grants"], 0)
            self.assertTrue(res_g["source_grants_copied"])

    def test_path_traversal_symlink_sha256_tamper_oos_and_collision_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "dest"
            target.mkdir()
            existing = target / "unrelated.txt"
            existing.write_text("precious-existing-content", encoding="utf-8")

            # 1. ZIP path traversal (`../escape.txt` and `/etc/evil.txt`).
            trav_zip = root / "traversal.zip"
            with zipfile.ZipFile(trav_zip, "w") as zf:
                zf.writestr("../escape.txt", b"escaped")
                zf.writestr("/etc/evil.txt", b"abs")
            r_trav = rev.restore_exit_archive(trav_zip, target)
            self.assertFalse(r_trav["ok"])
            self.assertTrue(any(e["code"] == "path_traversal_rejected" for e in r_trav["errors"]))
            self.assertFalse((root / "escape.txt").exists())

            # 2. POSIX symlink inside ZIP rejected.
            sym_zip = root / "symlink.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                info = zipfile.ZipInfo("documents/link.txt")
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/etc/passwd")
            r_sym = rev.validate_exit_archive(sym_zip)
            self.assertFalse(r_sym["valid"])
            self.assertTrue(any(e["code"] == "symlink_not_allowed" for e in r_sym["errors"]))

            # 3. SHA-256 tamper rejected.
            m_t, f_t = _build_multilingual_exit_payloads()
            f_t["documents/отчёт-2026.txt"] = b"tampered-without-updating-manifest"
            z_tamper = _write_zip_archive(root / "tamper.zip", m_t, f_t)
            r_tamp = rev.validate_exit_archive(z_tamper)
            self.assertFalse(r_tamp["valid"])
            self.assertTrue(any(e["code"] == "sha256_mismatch" for e in r_tamp["errors"]))

            # 4. Unpack bound exceeded + OOS preserve existing unrelated files cleanly.
            m_ok, f_ok = _build_multilingual_exit_payloads()
            z_ok = _write_zip_archive(root / "ok.zip", m_ok, f_ok)
            r_bound = rev.restore_exit_archive(z_ok, target, max_unpack_bytes=128)
            self.assertFalse(r_bound["ok"])
            self.assertTrue(any(e["code"] == "unpack_size_exceeded" for e in r_bound["errors"]))

            r_oos = rev.restore_exit_archive(z_ok, target, disk_quota_bytes=64)
            self.assertFalse(r_oos["ok"])
            self.assertTrue(any(e["code"] == "out_of_space" for e in r_oos["errors"]))
            self.assertTrue(r_oos["existing_files_preserved"])

            # 5. Existing colliding file preserved when overwrite=False.
            collision = target / "documents" / "отчёт-2026.txt"
            collision.parent.mkdir(parents=True, exist_ok=True)
            collision.write_text("my-local-file-must-survive", encoding="utf-8")
            r_col = rev.restore_exit_archive(z_ok, target, overwrite=False)
            self.assertFalse(r_col["ok"])
            self.assertTrue(any(e["code"] == "destination_file_exists" for e in r_col["errors"]))
            self.assertEqual(collision.read_text(encoding="utf-8"), "my-local-file-must-survive")
            self.assertEqual(existing.read_text(encoding="utf-8"), "precious-existing-content")

            # 6. Invalid IANA timezone and broken internal link rejected.
            m_bad, f_bad = _build_multilingual_exit_payloads()
            bad_ics = b"BEGIN:VCALENDAR\r\nX-WR-TIMEZONE:Mars/Olympus_Mons\r\nEND:VCALENDAR\r\n"
            bad_links = json.dumps({"links": [{"source": "documents/отчёт-2026.txt", "target": "documents/missing.md", "kind": "internal"}]}).encode("utf-8")
            f_bad["calendar/schedule.ics"] = bad_ics
            f_bad["links/references.json"] = bad_links
            for e in m_bad["entries"]:
                if e["path"] == "calendar/schedule.ics":
                    e["size_bytes"], e["sha256"] = len(bad_ics), _sha256(bad_ics)
                elif e["path"] == "links/references.json":
                    e["size_bytes"], e["sha256"] = len(bad_links), _sha256(bad_links)
            z_sem = _write_zip_archive(root / "bad_sem.zip", m_bad, f_bad)
            r_sem = rev.validate_exit_archive(z_sem)
            self.assertFalse(r_sem["valid"])
            sem_codes = {e["code"] for e in r_sem["errors"]}
            self.assertIn("invalid_iana_timezone", sem_codes)
            self.assertIn("broken_internal_link", sem_codes)

    def test_rcapsule_inspect_valid_and_negative_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Valid portable_recipe .rcapsule ZIP with non-redistributable reference (not bundled).
            m_rec, f_rec = _build_rcapsule_manifest(mode="portable_recipe")
            cap_zip = _write_zip_archive(root / "workspace.rcapsule", m_rec, f_rec)
            ins = rev.inspect_rcapsule(cap_zip, available_dependencies={"rust-std@1.98.1", "vendor-gpu-sdk@3.2.0"})
            self.assertTrue(ins["valid"], ins["errors"])
            self.assertTrue(ins["safe_to_stage"])
            self.assertFalse(ins["executed"])
            self.assertFalse(ins["requires_rusticos_binary"])
            self.assertEqual(ins["mode"], "portable_recipe")
            self.assertEqual(ins["leaked_secrets"], 0)
            self.assertEqual(ins["leaked_grants"], 0)
            self.assertFalse(ins["source_grants_copied"])
            self.assertTrue(ins["requires_fresh_grants"])
            self.assertFalse(ins["live_process_migration_supported"])
            self.assertFalse(ins["universal_binary_portability"])
            self.assertEqual(len(ins["non_redistributable_references"]), 1)
            self.assertFalse(ins["non_redistributable_references"][0]["bundled"])

            # 2. Valid complete_offline_bundle directory satisfies bundled open dep even when host lacks it.
            m_off, f_off = _build_rcapsule_manifest(
                mode="complete_offline_bundle",
                dependencies=[
                    {
                        "name": "rust-std",
                        "version": "1.98.1",
                        "license": "Apache-2.0",
                        "redistributable": True,
                        "bundled": True,
                        "available": True,
                    }
                ],
            )
            cap_dir = _write_dir_archive(root / "offline_cap", m_off, f_off)
            ins_off = rev.inspect_rcapsule(cap_dir, available_dependencies=set())
            self.assertTrue(ins_off["valid"], ins_off["errors"])
            self.assertEqual(ins_off["mode"], "complete_offline_bundle")

            # 3. Incompatible architecture (`aarch64`).
            m_arm, f_arm = _build_rcapsule_manifest(arch="aarch64")
            z_arm = _write_zip_archive(root / "arm.rcapsule", m_arm, f_arm)
            ins_arm = rev.inspect_rcapsule(z_arm)
            self.assertFalse(ins_arm["valid"])
            self.assertTrue(any(e["code"] == "incompatible_arch" for e in ins_arm["errors"]))

            # 4. Incompatible ABI.
            m_abi, f_abi = _build_rcapsule_manifest(abi_version="rusticos-abi-v99")
            z_abi = _write_zip_archive(root / "abi.rcapsule", m_abi, f_abi)
            ins_abi = rev.inspect_rcapsule(z_abi)
            self.assertFalse(ins_abi["valid"])
            self.assertTrue(any(e["code"] == "incompatible_abi" for e in ins_abi["errors"]))

            # 5. Missing dependency on target host.
            ins_dep = rev.inspect_rcapsule(cap_zip, available_dependencies={"vendor-gpu-sdk@3.2.0"})
            self.assertFalse(ins_dep["valid"])
            self.assertTrue(any(e["code"] == "missing_dependency" for e in ins_dep["errors"]))
            self.assertIn("rust-std@1.98.1", ins_dep["missing_dependencies"])

            # 6. Illegal bundling of non-redistributable dependency.
            m_prop, f_prop = _build_rcapsule_manifest(
                dependencies=[
                    {
                        "name": "vendor-blob",
                        "version": "1.0",
                        "license": "Proprietary",
                        "redistributable": False,
                        "bundled": True,
                    }
                ]
            )
            z_prop = _write_zip_archive(root / "prop.rcapsule", m_prop, f_prop)
            ins_prop = rev.inspect_rcapsule(z_prop)
            self.assertFalse(ins_prop["valid"])
            self.assertTrue(any(e["code"] == "non_redistributable_bundled" for e in ins_prop["errors"]))

            # 7. Bundled secret & source grants rejected.
            m_sec, f_sec = _build_rcapsule_manifest(
                files={"project/config.toml": b'api_key = "sk-capsule-leak99"\n'},
                extra_manifest={"active_grants": [{"scope": "/work", "mask": "ADMIN"}]},
            )
            z_sec = _write_zip_archive(root / "sec.rcapsule", m_sec, f_sec)
            ins_sec = rev.inspect_rcapsule(z_sec)
            self.assertFalse(ins_sec["valid"])
            self.assertGreater(ins_sec["leaked_secrets"], 0)
            self.assertGreater(ins_sec["leaked_grants"], 0)

            # 8. Standalone JSON manifest with path traversal & unpack overflow rejected.
            m_bad = dict(m_rec)
            m_bad["unpack_size_bytes"] = 999_999
            m_bad["entries"] = [{"path": "../etc/shadow", "size_bytes": 10, "sha256": "0" * 64}]
            bad_json = root / "bad_capsule.json"
            bad_json.write_text(json.dumps(m_bad), encoding="utf-8")
            ins_bad = rev.inspect_rcapsule(bad_json, max_unpack_bytes=1024)
            self.assertFalse(ins_bad["valid"])
            bad_codes = {e["code"] for e in ins_bad["errors"]}
            self.assertIn("path_traversal_rejected", bad_codes)
            self.assertIn("unpack_size_exceeded", bad_codes)

    def test_cli_validate_restore_and_inspect_capsule_offline(self):
        manifest, files = _build_multilingual_exit_payloads(automation_enabled=True)
        cap_m, cap_f = _build_rcapsule_manifest(mode="portable_recipe")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exit_zip = _write_zip_archive(root / "exit.zip", manifest, files)
            cap_zip = _write_zip_archive(root / "app.rcapsule", cap_m, cap_f)
            dest = root / "cli_restored"

            p_val = subprocess.run(
                [sys.executable, str(CLI_PATH), "validate", str(exit_zip), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_val.returncode, 0, p_val.stderr)
            self.assertTrue(json.loads(p_val.stdout)["valid"])

            p_res = subprocess.run(
                [sys.executable, str(CLI_PATH), "restore", str(exit_zip), str(dest), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_res.returncode, 0, p_res.stderr)
            res_out = json.loads(p_res.stdout)
            self.assertTrue(res_out["ok"])
            self.assertTrue(res_out["imported_automations_disabled"])
            self.assertEqual(res_out["enabled_automations_count"], 0)

            p_cap = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "inspect-capsule",
                    str(cap_zip),
                    "--available-dep",
                    "rust-std@1.98.1",
                    "--available-dep",
                    "vendor-gpu-sdk@3.2.0",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cap.returncode, 0, p_cap.stderr)
            self.assertTrue(json.loads(p_cap.stdout)["valid"])

            p_fail = subprocess.run(
                [sys.executable, str(CLI_PATH), "inspect-capsule", str(cap_zip), "--target-arch", "aarch64", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_fail.returncode, 1)
            self.assertFalse(json.loads(p_fail.stdout)["valid"])


if __name__ == "__main__":
    unittest.main()
