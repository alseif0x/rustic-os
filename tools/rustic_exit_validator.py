#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Standalone Independent Non-RusticOS Exit Archive Validator, Restorer & `.rcapsule` Inspector.

Pure Python 3.11+ standard-library library & CLI supporting:
  - Issue #323 (`rustic-exit-export-v1` + `rustic-exit-export-v0 -> v1` migration):
      * Offline verification of open ZIP or directory exit archives with ZERO RusticOS binaries
        (`REQUIRES_RUSTICOS_BINARY = False`, zero network imports/calls).
      * Full SHA-256 payload integrity, UTF-8 multilingual filenames & documents, attachments,
        vCard contacts, iCalendar ICS with IANA timezone verification, internal links, project
        history, skills, and automations inventory checks.
      * Secret & authority-grant leak detection failing closed on leaked tokens, private keys,
        passwords, or `active_grants`.
      * Partial / interrupted export detection and safe bounded restoration (`MAX_UNPACK_BYTES`)
        with path-traversal rejection, ALL imported automations forced disabled (`enabled: false`),
        and preservation of unrelated existing files on failure or out-of-space (OOS).
  - Issue #305 (`rustic-rcapsule-v1`):
      * Pre-execution `.rcapsule` inspection validating architecture (`x86_64`), ABI version,
        dependency availability, SPDX open licenses & non-redistributable reference rules,
        zero bundled secrets/grants, bounded unpack size, and path-traversal safety.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import stat
import sys
from typing import Any, Sequence
import zipfile

try:
    from zoneinfo import ZoneInfo, available_timezones
except ImportError:  # pragma: no cover - Python 3.11+ always ships zoneinfo
    ZoneInfo = None  # type: ignore[assignment]
    available_timezones = None  # type: ignore[assignment]

EXIT_SCHEMA_V1 = "rustic-exit-export-v1"
EXIT_SCHEMA_V0 = "rustic-exit-export-v0"
RCAPSULE_SCHEMA_V1 = "rustic-rcapsule-v1"

REQUIRES_RUSTICOS_BINARY = False
NETWORK_CALLS = 0

MAX_UNPACK_BYTES = 64 * 1024 * 1024  # 64 MiB default bounded unpack ceiling
MAX_ARCHIVE_FILES = 10_000
_READ_CHUNK_BYTES = 65_536

SUPPORTED_ARCHES: frozenset[str] = frozenset({"x86_64"})
SUPPORTED_ABIS: frozenset[str] = frozenset({"rusticos-abi-v1", "1", "v1"})

CAPSULE_MODE_ALIASES: dict[str, str] = {
    "portable_recipe": "portable_recipe",
    "portablerecipe": "portable_recipe",
    "complete_offline_bundle": "complete_offline_bundle",
    "completeofflinebundle": "complete_offline_bundle",
}

ALLOWED_OPEN_LICENSES: frozenset[str] = frozenset(
    {
        "Apache-2.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "MPL-2.0",
        "CC0-1.0",
        "CC-BY-4.0",
        "Zlib",
        "Unlicense",
        "0BSD",
    }
)

FORBIDDEN_GRANT_KEYS: frozenset[str] = frozenset(
    {
        "active_grants",
        "source_grants",
        "authority_grants",
        "active_sessions",
        "session_tokens",
        "raw_credentials",
        "private_keys",
        "exported_grants",
    }
)

SENSITIVE_PATH_SEGMENTS: frozenset[str] = frozenset(
    {"vault", "shadow.cfg", "keyring", "login data", ".env", "id_rsa", "id_ed25519"}
)
SENSITIVE_SUFFIXES: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx", ".keychain-db")
PARTIAL_MARKER_SUFFIXES: tuple[str, ...] = (".partial", ".tmp", ".inprogress")
PARTIAL_MARKER_NAMES: frozenset[str] = frozenset(
    {"export_incomplete", ".export_incomplete", ".export.lock", "incomplete.marker"}
)

# Secret and authority-grant leak detection patterns.
_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("secret_leak_detected", "sk- API token", re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{2,}")),
    ("secret_leak_detected", "GitHub personal token", re.compile(r"\b(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]+\b")),
    ("secret_leak_detected", "Bearer authorization token", re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+")),
    ("secret_leak_detected", "inline password assignment", re.compile(r"(?i)\bpassword\s*=\s*[^\s,;\"'\]}]+")),
    (
        "secret_leak_detected",
        "PEM private key material",
        re.compile(r"BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY"),
    ),
    (
        "grant_leak_detected",
        "active authority grant payload",
        re.compile(
            r"(?i)\b(?:active_grants|source_grants)\b\s*[:=]\s*(?!\[\s*\]|\{\s*\}|0\b|false\b|null\b|none\b)\S+"
        ),
    ),
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_IANA_FALLBACK_RE = re.compile(r"^(?:UTC|Etc/UTC|Etc/GMT(?:[+-]\d{1,2})?|[A-Z][A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){1,2})$")
_ICS_TZID_RE = re.compile(r"(?:^|;)TZID=([^:;,\r\n]+)")
_ICS_XWR_TZ_RE = re.compile(r"^X-WR-TIMEZONE:([^\r\n]+)", re.MULTILINE)
_ICS_VTIMEZONE_TZID_RE = re.compile(r"^TZID:([^\r\n]+)", re.MULTILINE)

_AVAILABLE_TZ_CACHE: frozenset[str] | None = None


class ArchiveSafetyError(ValueError):
    """Raised when an archive violates path-traversal, symlink, or unpack-size bounds."""

    def __init__(self, code: str, message: str, path: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.path = path
        self.message = message


def _err(code: str, message: str, path: str = "") -> dict[str, str]:
    return {"code": code, "path": path, "message": message}


def _warn(code: str, message: str, path: str = "") -> dict[str, str]:
    return {"code": code, "path": path, "message": message}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_valid_iana_timezone(tz_name: str) -> bool:
    name = tz_name.strip()
    if not name or len(name) > 64:
        return False
    global _AVAILABLE_TZ_CACHE
    if _AVAILABLE_TZ_CACHE is None and available_timezones is not None:
        try:
            zones = available_timezones()
            _AVAILABLE_TZ_CACHE = frozenset(zones) if zones else frozenset()
        except Exception:
            _AVAILABLE_TZ_CACHE = frozenset()
    if _AVAILABLE_TZ_CACHE:
        if name in _AVAILABLE_TZ_CACHE:
            return True
        if name == "UTC":
            return True
        return False
    if ZoneInfo is not None:
        try:
            ZoneInfo(name)
            return True
        except Exception:
            pass
    return bool(_IANA_FALLBACK_RE.match(name))


def validate_safe_relpath(raw_path: str) -> str:
    """Validates and normalizes a relative POSIX archive member path.

    Rejects empty paths, NUL/control characters, absolute paths, Windows drive letters,
    backslash escapes, and any `..` traversal component.
    """
    if not isinstance(raw_path, str) or not raw_path:
        raise ArchiveSafetyError("invalid_path", "archive path must be a non-empty string", str(raw_path))
    if "\x00" in raw_path or any(ord(ch) < 32 for ch in raw_path):
        raise ArchiveSafetyError("invalid_path", "archive path contains NUL or control characters", raw_path)
    if raw_path.startswith("/") or raw_path.startswith("\\") or _WINDOWS_DRIVE_RE.match(raw_path):
        raise ArchiveSafetyError("path_traversal_rejected", "absolute archive path is forbidden", raw_path)
    if "\\" in raw_path:
        parts_bs = raw_path.replace("\\", "/").split("/")
        if ".." in parts_bs:
            raise ArchiveSafetyError("path_traversal_rejected", "path traversal '..' is forbidden", raw_path)
        raise ArchiveSafetyError("path_traversal_rejected", "backslash path separators are forbidden", raw_path)
    raw_parts = raw_path.split("/")
    for part in raw_parts:
        if part == "..":
            raise ArchiveSafetyError("path_traversal_rejected", "path traversal '..' is forbidden", raw_path)
    normalized = posixpath.normpath(raw_path)
    if (
        not normalized
        or normalized in (".", "..")
        or normalized.startswith("/")
        or normalized.startswith("../")
        or "/../" in f"/{normalized}/"
    ):
        raise ArchiveSafetyError("path_traversal_rejected", "normalized archive path escapes root", raw_path)
    return normalized


def _is_sensitive_path(relpath: str) -> bool:
    lower = relpath.lower()
    parts = [p for p in lower.split("/") if p]
    if any(p in SENSITIVE_PATH_SEGMENTS for p in parts):
        return True
    if any(lower.endswith(sfx) for sfx in SENSITIVE_SUFFIXES):
        return True
    return False


def _is_partial_marker(relpath: str) -> bool:
    lower = relpath.lower()
    name = posixpath.basename(lower)
    return name in PARTIAL_MARKER_NAMES or any(lower.endswith(sfx) for sfx in PARTIAL_MARKER_SUFFIXES)


def scan_for_secrets_and_grants(text: str, *, source_path: str = "") -> list[dict[str, str]]:
    """Scans UTF-8 text for leaked tokens, passwords, private keys, or authority grants.

    Never echoes raw secret material back into returned findings.
    """
    findings: list[dict[str, str]] = []
    for code, label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(_err(code, f"detected {label} in ordinary export/capsule payload", source_path))
    return findings


def _scan_json_for_leaks(obj: Any, *, source_path: str, key_prefix: str = "") -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k)
            k_lower = k_str.lower()
            loc = f"{source_path}:{key_prefix}{k_str}" if source_path else f"{key_prefix}{k_str}"
            if k_lower in FORBIDDEN_GRANT_KEYS:
                non_empty = (
                    (isinstance(v, (list, dict, str)) and len(v) > 0)
                    or (isinstance(v, bool) and v)
                    or (isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0)
                )
                if non_empty:
                    code = "grant_leak_detected" if "grant" in k_lower or "session" in k_lower else "secret_leak_detected"
                    findings.append(
                        _err(code, f"forbidden non-empty '{k_str}' field present in export/capsule", loc)
                    )
            findings.extend(_scan_json_for_leaks(v, source_path=source_path, key_prefix=f"{key_prefix}{k_str}."))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_json_for_leaks(item, source_path=source_path, key_prefix=f"{key_prefix}[{idx}]."))
    elif isinstance(obj, str):
        findings.extend(scan_for_secrets_and_grants(obj, source_path=source_path))
    return findings


def _scan_bytes_for_leaks(data: bytes, *, source_path: str) -> list[dict[str, str]]:
    text = data.decode("utf-8", errors="ignore")
    findings = scan_for_secrets_and_grants(text, source_path=source_path)
    if source_path.lower().endswith(".json"):
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = None
        if parsed is not None:
            json_findings = _scan_json_for_leaks(parsed, source_path=source_path)
            seen = {(f["code"], f["path"], f["message"]) for f in findings}
            for item in json_findings:
                sig = (item["code"], item["path"], item["message"])
                if sig not in seen:
                    seen.add(sig)
                    findings.append(item)
    return findings


class _ArchiveReader:
    """Read-only abstraction over an open ZIP archive or directory archive."""

    def __init__(self, root: Path, *, max_unpack_bytes: int) -> None:
        self.root = root
        self.max_unpack_bytes = max_unpack_bytes
        self.is_zip = False
        self._zf: zipfile.ZipFile | None = None
        self._members: dict[str, tuple[str, int]] = {}  # norm_path -> (raw_member_name, declared_size)
        self.declared_total_bytes = 0
        self.bytes_read = 0
        self.safety_errors: list[dict[str, str]] = []

    def __enter__(self) -> _ArchiveReader:
        if self.root.is_dir():
            self.is_zip = False
            self._index_dir()
        elif self.root.is_file():
            self.is_zip = True
            self._index_zip()
        else:
            self.safety_errors.append(_err("archive_not_found", "archive path does not exist", str(self.root)))
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._zf is not None:
            self._zf.close()
            self._zf = None

    def _index_zip(self) -> None:
        try:
            zf = zipfile.ZipFile(self.root, "r")
        except (zipfile.BadZipFile, OSError) as exc:
            self.safety_errors.append(_err("corrupt_archive", f"invalid or truncated ZIP archive: {exc}", str(self.root)))
            return
        self._zf = zf
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_FILES:
            self.safety_errors.append(
                _err("too_many_files", f"archive contains {len(infos)} entries > limit {MAX_ARCHIVE_FILES}", str(self.root))
            )
            return
        for info in infos:
            raw_name = info.filename
            is_dir = info.is_dir() or raw_name.endswith("/")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                self.safety_errors.append(_err("symlink_not_allowed", "symbolic links are forbidden in archives", raw_name))
                continue
            check_name = raw_name.rstrip("/") if is_dir else raw_name
            if not check_name:
                continue
            try:
                norm = validate_safe_relpath(check_name)
            except ArchiveSafetyError as exc:
                self.safety_errors.append(_err(exc.code, exc.message, exc.path))
                continue
            if is_dir:
                continue
            if norm in self._members:
                self.safety_errors.append(_err("duplicate_archive_entry", "duplicate normalized entry in ZIP", norm))
                continue
            self.declared_total_bytes += max(0, int(info.file_size))
            self._members[norm] = (raw_name, max(0, int(info.file_size)))
        if self.declared_total_bytes > self.max_unpack_bytes:
            self.safety_errors.append(
                _err(
                    "unpack_size_exceeded",
                    f"declared uncompressed size {self.declared_total_bytes} exceeds limit {self.max_unpack_bytes}",
                    str(self.root),
                )
            )

    def _index_dir(self) -> None:
        base_resolved = self.root.resolve()
        file_count = 0
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dp = Path(dirpath)
            for dname in list(dirnames):
                cand = dp / dname
                if cand.is_symlink():
                    rel = cand.relative_to(self.root).as_posix()
                    self.safety_errors.append(_err("symlink_not_allowed", "symbolic links are forbidden in archives", rel))
                    dirnames.remove(dname)
            for fname in sorted(filenames):
                file_count += 1
                if file_count > MAX_ARCHIVE_FILES:
                    self.safety_errors.append(
                        _err("too_many_files", f"archive exceeds file limit {MAX_ARCHIVE_FILES}", str(self.root))
                    )
                    return
                fpath = dp / fname
                rel = fpath.relative_to(self.root).as_posix()
                if fpath.is_symlink():
                    self.safety_errors.append(_err("symlink_not_allowed", "symbolic links are forbidden in archives", rel))
                    continue
                try:
                    norm = validate_safe_relpath(rel)
                except ArchiveSafetyError as exc:
                    self.safety_errors.append(_err(exc.code, exc.message, exc.path))
                    continue
                resolved = fpath.resolve()
                if not resolved.is_relative_to(base_resolved):
                    self.safety_errors.append(_err("path_traversal_rejected", "file resolves outside archive root", rel))
                    continue
                sz = fpath.stat().st_size
                self.declared_total_bytes += sz
                self._members[norm] = (rel, sz)
        if self.declared_total_bytes > self.max_unpack_bytes:
            self.safety_errors.append(
                _err(
                    "unpack_size_exceeded",
                    f"directory archive size {self.declared_total_bytes} exceeds limit {self.max_unpack_bytes}",
                    str(self.root),
                )
            )

    def member_paths(self) -> list[str]:
        return sorted(self._members.keys())

    def has_member(self, norm_path: str) -> bool:
        return norm_path in self._members

    def read_bytes(self, norm_path: str) -> bytes:
        raw_name, _ = self._members[norm_path]
        chunks: list[bytes] = []
        if self.is_zip:
            assert self._zf is not None
            with self._zf.open(raw_name, "r") as fh:
                while True:
                    chunk = fh.read(_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    self.bytes_read += len(chunk)
                    if self.bytes_read > self.max_unpack_bytes:
                        raise ArchiveSafetyError(
                            "unpack_size_exceeded",
                            f"streamed unpacked bytes exceed limit {self.max_unpack_bytes}",
                            norm_path,
                        )
                    chunks.append(chunk)
        else:
            fpath = self.root / norm_path
            with fpath.open("rb") as fh:
                while True:
                    chunk = fh.read(_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    self.bytes_read += len(chunk)
                    if self.bytes_read > self.max_unpack_bytes:
                        raise ArchiveSafetyError(
                            "unpack_size_exceeded",
                            f"streamed unpacked bytes exceed limit {self.max_unpack_bytes}",
                            norm_path,
                        )
                    chunks.append(chunk)
        return b"".join(chunks)


def migrate_manifest_v0_to_v1(raw_manifest: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Deterministically upgrades a legacy `rustic-exit-export-v0` manifest to `v1`."""
    notes: list[str] = ["migrated schema rustic-exit-export-v0 -> rustic-exit-export-v1"]
    migrated = dict(raw_manifest)
    migrated["schema"] = EXIT_SCHEMA_V1
    migrated["migrated_from_schema"] = EXIT_SCHEMA_V0

    if "workspace_id" not in migrated and "workspace" in migrated:
        migrated["workspace_id"] = migrated.pop("workspace")
        notes.append("mapped v0 field 'workspace' -> 'workspace_id'")
    if "exported_at" not in migrated and "created" in migrated:
        migrated["exported_at"] = migrated.pop("created")
        notes.append("mapped v0 field 'created' -> 'exported_at'")
    if "export_state" not in migrated:
        migrated["export_state"] = migrated.pop("status", "complete")
        notes.append("mapped v0 field 'status' -> 'export_state'")
    if "timezones" not in migrated and isinstance(migrated.get("timezone"), str):
        migrated["timezones"] = [migrated.pop("timezone")]
        notes.append("mapped v0 scalar 'timezone' -> 'timezones' list")

    raw_entries = migrated.get("entries")
    if raw_entries is None and isinstance(migrated.get("files"), list):
        raw_entries = migrated.pop("files")
        notes.append("mapped v0 field 'files' -> 'entries'")
    normalized_entries: list[dict[str, Any]] = []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            entry = dict(item)
            if "sha256" not in entry and "digest" in entry:
                entry["sha256"] = entry.pop("digest")
            if "size_bytes" not in entry and "bytes" in entry:
                entry["size_bytes"] = entry.pop("bytes")
            if "kind" not in entry and "type" in entry:
                entry["kind"] = entry.pop("type")
            entry.setdefault("kind", "document")
            if entry["kind"] == "automation":
                entry["enabled_on_import"] = False
            normalized_entries.append(entry)
    migrated["entries"] = normalized_entries
    migrated.setdefault("lossy_conversions", [])
    migrated.setdefault("unresolved_references", [])
    notes.append("enforced enabled_on_import=false for migrated automations")
    return migrated, notes


def _validate_ics_timezones(text: str, source_path: str) -> tuple[list[str], list[dict[str, str]]]:
    errors: list[dict[str, str]] = []
    unfolded = text.replace("\r\n ", "").replace("\n ", "").replace("\r\n\t", "").replace("\n\t", "")
    if "BEGIN:VCALENDAR" not in unfolded or "END:VCALENDAR" not in unfolded:
        errors.append(_err("invalid_calendar_ics", "calendar payload missing BEGIN/END:VCALENDAR", source_path))
    found_tzs: list[str] = []
    for regex in (_ICS_TZID_RE, _ICS_XWR_TZ_RE, _ICS_VTIMEZONE_TZID_RE):
        for match in regex.findall(unfolded):
            tz = match.strip().strip('"')
            if tz and tz not in found_tzs:
                found_tzs.append(tz)
    for tz in found_tzs:
        if not _is_valid_iana_timezone(tz):
            errors.append(_err("invalid_iana_timezone", f"unrecognized IANA timezone '{tz}'", source_path))
    return found_tzs, errors


def _validate_vcard(text: str, source_path: str) -> tuple[int, list[dict[str, str]]]:
    begins = text.count("BEGIN:VCARD")
    ends = text.count("END:VCARD")
    if begins == 0 or begins != ends:
        return 0, [_err("invalid_vcard", f"malformed vCard structure (BEGIN={begins}, END={ends})", source_path)]
    return begins, []


def _extract_automations_list(parsed: Any) -> list[dict[str, Any]]:
    if isinstance(parsed, dict):
        if isinstance(parsed.get("automations"), list):
            return [x for x in parsed["automations"] if isinstance(x, dict)]
        return [parsed]
    if isinstance(parsed, list):
        return [x for x in parsed if isinstance(x, dict)]
    return []


def _disable_automations_payload(parsed: Any) -> tuple[Any, int]:
    """Rewrites an automation JSON payload so every rule has `enabled=False` and `enabled_on_import=False`."""
    count = 0

    def _force_off(rule: dict[str, Any]) -> dict[str, Any]:
        nonlocal count
        updated = dict(rule)
        updated["enabled"] = False
        updated["enabled_on_import"] = False
        count += 1
        return updated

    if isinstance(parsed, dict):
        if isinstance(parsed.get("automations"), list):
            out = dict(parsed)
            out["automations"] = [
                _force_off(item) if isinstance(item, dict) else item for item in parsed["automations"]
            ]
            return out, count
        return _force_off(parsed), count
    if isinstance(parsed, list):
        return [_force_off(item) if isinstance(item, dict) else item for item in parsed], count
    return parsed, 0


def validate_exit_archive(
    archive_path: str | Path,
    *,
    max_unpack_bytes: int = MAX_UNPACK_BYTES,
) -> dict[str, Any]:
    """Validates a `rustic-exit-export-v1` (or `v0` migrated to `v1`) open ZIP or directory archive."""
    root = Path(archive_path)
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    migrated_from: str | None = None
    migration_notes: list[str] = []
    leaked_secrets = 0
    leaked_grants = 0
    verified_files = 0
    verified_bytes = 0
    multilingual_paths: list[str] = []
    verified_attachments: list[str] = []
    verified_timezones: list[str] = []
    verified_links: list[dict[str, Any]] = []
    verified_history_events = 0
    verified_contacts = 0
    automations_total = 0
    automations_enabled_in_archive = 0
    kind_counts: dict[str, int] = {}
    lossy_conversions: list[Any] = []
    unresolved_references: list[Any] = []
    schema_out = ""

    with _ArchiveReader(root, max_unpack_bytes=max_unpack_bytes) as reader:
        errors.extend(reader.safety_errors)
        all_members = reader.member_paths()

        for member in all_members:
            if _is_partial_marker(member):
                errors.append(_err("interrupted_export", "archive contains partial/incomplete export marker", member))
            if _is_sensitive_path(member):
                leaked_secrets += 1
                errors.append(
                    _err("secret_leak_detected", "forbidden credential/vault file path present in archive", member)
                )

        if not reader.safety_errors and not reader.has_member("manifest.json"):
            errors.append(_err("missing_manifest", "exit archive is missing manifest.json", "manifest.json"))

        manifest: dict[str, Any] | None = None
        if not reader.safety_errors and reader.has_member("manifest.json"):
            try:
                raw_manifest_bytes = reader.read_bytes("manifest.json")
                parsed_manifest = json.loads(raw_manifest_bytes.decode("utf-8"))
                if not isinstance(parsed_manifest, dict):
                    errors.append(_err("corrupt_manifest", "manifest.json root must be a JSON object", "manifest.json"))
                else:
                    manifest = parsed_manifest
            except ArchiveSafetyError as exc:
                errors.append(_err(exc.code, exc.message, exc.path))
            except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
                errors.append(_err("corrupt_manifest", f"manifest.json is corrupt: {exc}", "manifest.json"))

        if manifest is not None:
            raw_schema = str(manifest.get("schema") or manifest.get("format") or "")
            if raw_schema == EXIT_SCHEMA_V0 or (not raw_schema and manifest.get("schema_version") == 0):
                manifest, migration_notes = migrate_manifest_v0_to_v1(manifest)
                migrated_from = EXIT_SCHEMA_V0
                schema_out = EXIT_SCHEMA_V1
            elif raw_schema == EXIT_SCHEMA_V1:
                schema_out = EXIT_SCHEMA_V1
            else:
                schema_out = raw_schema
                errors.append(_err("unsupported_schema", f"unsupported exit export schema '{raw_schema}'", "manifest.json"))

            # Detect partial / interrupted exports in manifest metadata.
            export_state = str(manifest.get("export_state", "complete")).lower()
            if export_state != "complete":
                errors.append(
                    _err("interrupted_export", f"export_state is '{export_state}', expected 'complete'", "manifest.json")
                )
            exp_chunks = manifest.get("expected_chunks")
            comp_chunks = manifest.get("completed_chunks")
            if isinstance(exp_chunks, int) and isinstance(comp_chunks, int) and comp_chunks < exp_chunks:
                errors.append(
                    _err(
                        "interrupted_export",
                        f"resumable export incomplete ({comp_chunks}/{exp_chunks} chunks)",
                        "manifest.json",
                    )
                )

            # Scan manifest JSON itself for leaked secrets or active grants.
            manifest_leaks = _scan_json_for_leaks(manifest, source_path="manifest.json")
            for leak in manifest_leaks:
                if leak["code"] == "grant_leak_detected":
                    leaked_grants += 1
                else:
                    leaked_secrets += 1
                errors.append(leak)

            lossy_conversions = list(manifest.get("lossy_conversions") or [])
            unresolved_references = list(manifest.get("unresolved_references") or [])
            unresolved_set = {
                (item["target"] if isinstance(item, dict) and "target" in item else str(item))
                for item in unresolved_references
            }

            raw_entries = manifest.get("entries")
            if not isinstance(raw_entries, list):
                errors.append(_err("corrupt_manifest", "manifest.entries must be a list", "manifest.json"))
                raw_entries = []

            exp_count = manifest.get("expected_entry_count")
            if isinstance(exp_count, int) and len(raw_entries) != exp_count:
                errors.append(
                    _err(
                        "interrupted_export",
                        f"entry count {len(raw_entries)} != expected_entry_count {exp_count}",
                        "manifest.json",
                    )
                )

            declared_tzs = manifest.get("timezones") or []
            if isinstance(declared_tzs, list):
                for tz in declared_tzs:
                    tz_str = str(tz)
                    if not _is_valid_iana_timezone(tz_str):
                        errors.append(
                            _err("invalid_iana_timezone", f"manifest timezone '{tz_str}' is invalid", "manifest.json")
                        )
                    elif tz_str not in verified_timezones:
                        verified_timezones.append(tz_str)

            # First pass: validate every entry path and collect inventory set.
            manifest_entries: list[tuple[str, dict[str, Any]]] = []
            inventory_paths: set[str] = set()
            for idx, item in enumerate(raw_entries):
                if not isinstance(item, dict):
                    errors.append(_err("corrupt_manifest", f"manifest.entries[{idx}] must be an object", "manifest.json"))
                    continue
                try:
                    norm_path = validate_safe_relpath(str(item.get("path", "")))
                except ArchiveSafetyError as exc:
                    errors.append(_err(exc.code, exc.message, exc.path))
                    continue
                if norm_path in inventory_paths:
                    errors.append(_err("duplicate_manifest_entry", "duplicate entry path in manifest", norm_path))
                    continue
                if _is_sensitive_path(norm_path):
                    leaked_secrets += 1
                    errors.append(_err("secret_leak_detected", "manifest references forbidden sensitive path", norm_path))
                inventory_paths.add(norm_path)
                manifest_entries.append((norm_path, item))

            # Ensure no unexpected unlisted payload files exist in archive.
            for member in all_members:
                if member == "manifest.json" or _is_partial_marker(member):
                    continue
                if member not in inventory_paths:
                    errors.append(_err("unexpected_payload", "archive contains file not listed in manifest", member))

            # Second pass: verify payload integrity, semantics, and zero secret/grant leaks.
            for norm_path, entry in manifest_entries:
                if not reader.has_member(norm_path):
                    errors.append(_err("missing_payload", "manifest entry missing from archive", norm_path))
                    continue
                try:
                    data = reader.read_bytes(norm_path)
                except ArchiveSafetyError as exc:
                    errors.append(_err(exc.code, exc.message, exc.path))
                    break
                except OSError as exc:
                    errors.append(_err("corrupt_archive", f"failed reading payload: {exc}", norm_path))
                    continue

                verified_bytes += len(data)
                expected_size = entry.get("size_bytes")
                if isinstance(expected_size, int) and len(data) != expected_size:
                    errors.append(
                        _err(
                            "size_mismatch",
                            f"payload size {len(data)} != manifest size_bytes {expected_size}",
                            norm_path,
                        )
                    )
                expected_sha = str(entry.get("sha256") or entry.get("sha256_hex") or "").lower()
                if not _SHA256_RE.match(expected_sha):
                    errors.append(_err("invalid_sha256", "manifest entry missing valid 64-hex sha256", norm_path))
                else:
                    actual_sha = _sha256_bytes(data)
                    if actual_sha != expected_sha:
                        errors.append(
                            _err(
                                "sha256_mismatch",
                                f"SHA-256 mismatch (expected {expected_sha[:12]}..., got {actual_sha[:12]}...)",
                                norm_path,
                            )
                        )

                if any(ord(ch) > 127 for ch in norm_path):
                    multilingual_paths.append(norm_path)

                # Secret & authority-grant scan across every payload.
                payload_leaks = _scan_bytes_for_leaks(data, source_path=norm_path)
                for leak in payload_leaks:
                    if leak["code"] == "grant_leak_detected":
                        leaked_grants += 1
                    else:
                        leaked_secrets += 1
                    errors.append(leak)

                kind = str(entry.get("kind", "document")).lower()
                kind_counts[kind] = kind_counts.get(kind, 0) + 1

                if kind == "attachment":
                    verified_attachments.append(norm_path)
                elif kind in (
                    "document",
                    "contacts",
                    "calendar",
                    "links",
                    "history",
                    "preferences",
                    "skill",
                    "automation",
                    "memory",
                    "model_settings",
                    "app_record",
                ):
                    try:
                        text = data.decode("utf-8")
                    except UnicodeDecodeError:
                        errors.append(_err("invalid_utf8", f"{kind} payload is not valid UTF-8", norm_path))
                        continue
                    if kind == "document":
                        if any(ord(ch) > 127 for ch in text) and norm_path not in multilingual_paths:
                            multilingual_paths.append(norm_path)
                    elif kind == "contacts":
                        cnt, vc_errs = _validate_vcard(text, norm_path)
                        verified_contacts += cnt
                        errors.extend(vc_errs)
                    elif kind == "calendar":
                        tzs, ics_errs = _validate_ics_timezones(text, norm_path)
                        for tz in tzs:
                            if tz not in verified_timezones:
                                verified_timezones.append(tz)
                        errors.extend(ics_errs)
                    elif kind in ("links", "history", "preferences", "automation", "memory", "model_settings", "app_record"):
                        try:
                            parsed = json.loads(text)
                        except json.JSONDecodeError as exc:
                            errors.append(_err("invalid_json", f"{kind} payload is invalid JSON: {exc}", norm_path))
                            continue
                        if kind == "links":
                            raw_links = parsed.get("links") if isinstance(parsed, dict) else parsed
                            if not isinstance(raw_links, list):
                                errors.append(_err("invalid_links", "links payload must be a JSON list", norm_path))
                            else:
                                for lnk in raw_links:
                                    if not isinstance(lnk, dict) or "target" not in lnk:
                                        errors.append(_err("invalid_links", "link entry missing target", norm_path))
                                        continue
                                    target = str(lnk["target"])
                                    lkind = str(lnk.get("kind", "internal")).lower()
                                    if lkind == "internal" and target not in inventory_paths and target not in unresolved_set:
                                        errors.append(
                                            _err(
                                                "broken_internal_link",
                                                f"internal link target '{target}' missing from archive inventory",
                                                norm_path,
                                            )
                                        )
                                    verified_links.append(lnk)
                        elif kind == "history":
                            raw_events = parsed.get("events") if isinstance(parsed, dict) else parsed
                            if not isinstance(raw_events, list):
                                errors.append(_err("invalid_history", "history payload must be a JSON list", norm_path))
                            else:
                                for ev in raw_events:
                                    if not isinstance(ev, dict) or not ev.get("id") or not ev.get("timestamp"):
                                        errors.append(
                                            _err("invalid_history", "history event missing id or timestamp", norm_path)
                                        )
                                        continue
                                    ref_path = ev.get("path")
                                    if (
                                        isinstance(ref_path, str)
                                        and ref_path
                                        and not ev.get("deleted", False)
                                        and ref_path not in inventory_paths
                                        and ref_path not in unresolved_set
                                    ):
                                        errors.append(
                                            _err(
                                                "broken_history_reference",
                                                f"history event references missing path '{ref_path}'",
                                                norm_path,
                                            )
                                        )
                                    verified_history_events += 1
                        elif kind == "automation":
                            rules = _extract_automations_list(parsed)
                            if not rules:
                                errors.append(_err("invalid_automation", "automation payload contains no rule objects", norm_path))
                            for rule in rules:
                                automations_total += 1
                                if rule.get("enabled") is True or rule.get("enabled_on_import") is True:
                                    automations_enabled_in_archive += 1
                                    warnings.append(
                                        _warn(
                                            "automation_will_be_disabled_on_restore",
                                            f"automation '{rule.get('id', norm_path)}' will be forced enabled=false on restore",
                                            norm_path,
                                        )
                                    )
                    elif kind == "skill" and norm_path.lower().endswith(".json"):
                        try:
                            json.loads(text)
                        except json.JSONDecodeError as exc:
                            errors.append(_err("invalid_json", f"skill JSON is invalid: {exc}", norm_path))

                verified_files += 1

            # Cross-check declared manifest inventory summary counts when present.
            declared_inv = manifest.get("inventory")
            if isinstance(declared_inv, dict):
                checks = {
                    "attachments": len(verified_attachments),
                    "links": len(verified_links),
                    "history_events": verified_history_events,
                    "contacts": verified_contacts,
                    "automations": automations_total,
                }
                for key, actual in checks.items():
                    if key in declared_inv and isinstance(declared_inv[key], int) and declared_inv[key] != actual:
                        errors.append(
                            _err(
                                "inventory_mismatch",
                                f"manifest inventory.{key}={declared_inv[key]} != verified count {actual}",
                                "manifest.json",
                            )
                        )

    return {
        "valid": len(errors) == 0,
        "schema": schema_out or EXIT_SCHEMA_V1,
        "migrated_from": migrated_from,
        "migration_notes": migration_notes,
        "requires_rusticos_binary": REQUIRES_RUSTICOS_BINARY,
        "network_calls": NETWORK_CALLS,
        "leaked_secrets": leaked_secrets,
        "leaked_grants": leaked_grants,
        "source_grants_copied": leaked_grants > 0,
        "automations_disabled_in_archive": automations_enabled_in_archive == 0,
        "total_unpacked_bytes": verified_bytes,
        "max_unpack_bytes": max_unpack_bytes,
        "verified_files": verified_files,
        "inventory": {
            "kind_counts": kind_counts,
            "multilingual_paths": sorted(multilingual_paths),
            "attachments": sorted(verified_attachments),
            "timezones": sorted(verified_timezones),
            "links_count": len(verified_links),
            "history_events_count": verified_history_events,
            "contacts_count": verified_contacts,
            "automations_count": automations_total,
            "automations_enabled_in_archive": automations_enabled_in_archive,
        },
        "lossy_conversions": lossy_conversions,
        "unresolved_references": unresolved_references,
        "warnings": warnings,
        "errors": errors,
    }


def _nearest_existing_parent(path: Path) -> Path:
    cur = path
    while not cur.exists():
        if cur.parent == cur:
            break
        cur = cur.parent
    return cur


def restore_exit_archive(
    archive_path: str | Path,
    target_dir: str | Path,
    *,
    max_unpack_bytes: int = MAX_UNPACK_BYTES,
    disk_quota_bytes: int | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Extracts a validated exit archive into a clean non-RusticOS directory.

    Enforces `max_unpack_bytes` and optional `disk_quota_bytes`, rejects path traversal,
    forces ALL imported automations disabled (`enabled: false`, `enabled_on_import: false`),
    and preserves unrelated existing files on failure or out-of-space (OOS).
    """
    validation = validate_exit_archive(archive_path, max_unpack_bytes=max_unpack_bytes)
    if not validation["valid"]:
        return {
            "ok": False,
            "requires_rusticos_binary": REQUIRES_RUSTICOS_BINARY,
            "network_calls": NETWORK_CALLS,
            "imported_automations_disabled": True,
            "enabled_automations_count": 0,
            "disabled_automations_count": 0,
            "restored_files": 0,
            "restored_bytes": 0,
            "existing_files_preserved": True,
            "migrated_from": validation["migrated_from"],
            "validation": validation,
            "errors": list(validation["errors"]),
        }

    dest_root = Path(target_dir)
    projected_bytes = int(validation["total_unpacked_bytes"])
    if projected_bytes > max_unpack_bytes:
        return {
            "ok": False,
            "requires_rusticos_binary": REQUIRES_RUSTICOS_BINARY,
            "network_calls": NETWORK_CALLS,
            "imported_automations_disabled": True,
            "enabled_automations_count": 0,
            "disabled_automations_count": 0,
            "restored_files": 0,
            "restored_bytes": 0,
            "existing_files_preserved": True,
            "migrated_from": validation["migrated_from"],
            "validation": validation,
            "errors": [_err("unpack_size_exceeded", "projected restore exceeds max_unpack_bytes", str(dest_root))],
        }

    # Check both simulated disk_quota_bytes (for OOS tests) and actual filesystem free bytes.
    free_bytes = shutil.disk_usage(_nearest_existing_parent(dest_root)).free
    effective_free = free_bytes if disk_quota_bytes is None else min(free_bytes, disk_quota_bytes)
    if projected_bytes > effective_free:
        return {
            "ok": False,
            "requires_rusticos_binary": REQUIRES_RUSTICOS_BINARY,
            "network_calls": NETWORK_CALLS,
            "imported_automations_disabled": True,
            "enabled_automations_count": 0,
            "disabled_automations_count": 0,
            "restored_files": 0,
            "restored_bytes": 0,
            "existing_files_preserved": True,
            "migrated_from": validation["migrated_from"],
            "validation": validation,
            "errors": [
                _err(
                    "out_of_space",
                    f"destination out of space ({projected_bytes} bytes needed > {effective_free} bytes available)",
                    str(dest_root),
                )
            ],
        }

    created_dest_root = not dest_root.exists()
    dest_root.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_root.resolve()
    stage_dir = dest_root / f".rustic_restore_stage_{os.getpid()}_{secrets.token_hex(6)}"
    stage_dir.mkdir(parents=True, exist_ok=False)

    restored_paths: list[str] = []
    committed_paths: list[Path] = []
    restored_bytes = 0
    disabled_automations = 0
    errors: list[dict[str, str]] = []

    try:
        with _ArchiveReader(Path(archive_path), max_unpack_bytes=max_unpack_bytes) as reader:
            raw_manifest = json.loads(reader.read_bytes("manifest.json").decode("utf-8"))
            if str(raw_manifest.get("schema") or raw_manifest.get("format") or "") == EXIT_SCHEMA_V0 or (
                not raw_manifest.get("schema") and raw_manifest.get("schema_version") == 0
            ):
                manifest, _ = migrate_manifest_v0_to_v1(raw_manifest)
            else:
                manifest = raw_manifest

            staged_items: list[tuple[str, Path, Path]] = []
            for entry in manifest.get("entries", []):
                norm_path = validate_safe_relpath(str(entry["path"]))
                final_dest = (dest_root / norm_path).resolve()
                if not final_dest.is_relative_to(dest_resolved):
                    raise ArchiveSafetyError("path_traversal_rejected", "restore target escapes destination root", norm_path)
                if (final_dest.exists() or final_dest.is_symlink()) and not overwrite:
                    raise ArchiveSafetyError(
                        "destination_file_exists",
                        "destination file already exists; preserving existing file",
                        norm_path,
                    )

                raw_bytes = reader.read_bytes(norm_path)
                kind = str(entry.get("kind", "document")).lower()
                out_bytes = raw_bytes
                if kind == "automation":
                    parsed = json.loads(raw_bytes.decode("utf-8"))
                    disabled_obj, count = _disable_automations_payload(parsed)
                    disabled_automations += count
                    out_bytes = (json.dumps(disabled_obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")

                restored_bytes += len(out_bytes)
                if restored_bytes > max_unpack_bytes:
                    raise ArchiveSafetyError("unpack_size_exceeded", "restored size exceeds max_unpack_bytes", norm_path)
                if disk_quota_bytes is not None and restored_bytes > disk_quota_bytes:
                    raise ArchiveSafetyError("out_of_space", "restored size exceeds destination space quota", norm_path)

                staged_file = stage_dir / norm_path
                staged_file.parent.mkdir(parents=True, exist_ok=True)
                staged_file.write_bytes(out_bytes)
                staged_items.append((norm_path, staged_file, final_dest))

            # Commit staged files atomically per file; roll back newly created files on any failure.
            for norm_path, staged_file, final_dest in staged_items:
                final_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(staged_file), str(final_dest))
                committed_paths.append(final_dest)
                restored_paths.append(norm_path)
    except ArchiveSafetyError as exc:
        errors.append(_err(exc.code, exc.message, exc.path))
    except OSError as exc:
        code = "out_of_space" if exc.errno == errno.ENOSPC else "restore_io_error"
        errors.append(_err(code, f"restore I/O failure: {exc}", str(dest_root)))
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        if errors:
            for path in reversed(committed_paths):
                try:
                    if path.exists():
                        path.unlink()
                except OSError:
                    pass
            if created_dest_root and dest_root.exists():
                try:
                    if not any(dest_root.iterdir()):
                        dest_root.rmdir()
                except OSError:
                    pass

    return {
        "ok": len(errors) == 0,
        "requires_rusticos_binary": REQUIRES_RUSTICOS_BINARY,
        "network_calls": NETWORK_CALLS,
        "imported_automations_disabled": True,
        "enabled_automations_count": 0,
        "disabled_automations_count": disabled_automations if not errors else 0,
        "restored_files": len(restored_paths) if not errors else 0,
        "restored_paths": sorted(restored_paths) if not errors else [],
        "restored_bytes": restored_bytes if not errors else 0,
        "existing_files_preserved": True,
        "migrated_from": validation["migrated_from"],
        "validation": validation,
        "errors": errors,
    }


def inspect_rcapsule(
    capsule_path: str | Path,
    *,
    target_arch: str = "x86_64",
    supported_abis: frozenset[str] | set[str] = SUPPORTED_ABIS,
    available_dependencies: dict[str, str] | set[str] | None = None,
    max_unpack_bytes: int = MAX_UNPACK_BYTES,
) -> dict[str, Any]:
    """Pre-execution static inspector for `.rcapsule` (`rustic-rcapsule-v1`) archives & manifests."""
    path = Path(capsule_path)
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    leaked_secrets = 0
    leaked_grants = 0
    verified_entries = 0
    total_bytes = 0
    non_redistributable_refs: list[dict[str, Any]] = []
    missing_deps: list[str] = []
    manifest: dict[str, Any] | None = None
    manifest_name = "manifest.json"

    is_standalone_json = path.is_file() and path.suffix.lower() == ".json"
    reader_ctx: _ArchiveReader | None = None

    if is_standalone_json:
        try:
            raw_bytes = path.read_bytes()
            total_bytes = len(raw_bytes)
            if total_bytes > max_unpack_bytes:
                errors.append(_err("unpack_size_exceeded", "manifest exceeds max_unpack_bytes", str(path)))
            else:
                parsed = json.loads(raw_bytes.decode("utf-8"))
                if not isinstance(parsed, dict):
                    errors.append(_err("corrupt_manifest", "capsule manifest must be a JSON object", str(path)))
                else:
                    manifest = parsed
                    manifest_name = path.name
        except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
            errors.append(_err("corrupt_manifest", f"failed reading capsule manifest: {exc}", str(path)))
    else:
        reader_ctx = _ArchiveReader(path, max_unpack_bytes=max_unpack_bytes)

    def _run_inspection(reader: _ArchiveReader | None) -> None:
        nonlocal manifest, manifest_name, leaked_secrets, leaked_grants, verified_entries, total_bytes
        all_members: list[str] = []
        if reader is not None:
            errors.extend(reader.safety_errors)
            all_members = reader.member_paths()
            for member in all_members:
                if _is_partial_marker(member):
                    errors.append(_err("interrupted_capsule", "capsule contains incomplete marker file", member))
                if _is_sensitive_path(member):
                    leaked_secrets += 1
                    errors.append(_err("secret_leak_detected", "capsule contains forbidden credential/vault path", member))
            if not reader.safety_errors:
                for cand in ("manifest.json", "rcapsule.json"):
                    if reader.has_member(cand):
                        manifest_name = cand
                        break
                else:
                    errors.append(_err("missing_manifest", "capsule archive missing manifest.json", "manifest.json"))
            if not reader.safety_errors and reader.has_member(manifest_name):
                try:
                    m_bytes = reader.read_bytes(manifest_name)
                    parsed = json.loads(m_bytes.decode("utf-8"))
                    if not isinstance(parsed, dict):
                        errors.append(_err("corrupt_manifest", "capsule manifest must be a JSON object", manifest_name))
                    else:
                        manifest = parsed
                except ArchiveSafetyError as exc:
                    errors.append(_err(exc.code, exc.message, exc.path))
                except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
                    errors.append(_err("corrupt_manifest", f"capsule manifest is corrupt: {exc}", manifest_name))

        if manifest is None:
            return

        schema = str(manifest.get("schema", ""))
        if schema != RCAPSULE_SCHEMA_V1:
            errors.append(_err("unsupported_schema", f"expected '{RCAPSULE_SCHEMA_V1}', got '{schema}'", manifest_name))

        raw_mode = str(manifest.get("mode", "portable_recipe")).strip().lower()
        mode = CAPSULE_MODE_ALIASES.get(raw_mode)
        if mode is None:
            errors.append(_err("invalid_capsule_mode", f"unsupported capsule mode '{manifest.get('mode')}'", manifest_name))

        app_info = manifest.get("app") if isinstance(manifest.get("app"), dict) else {}
        app_id = str(app_info.get("id") or manifest.get("app_id") or "").strip()
        if not app_id:
            errors.append(_err("missing_app_identity", "capsule manifest missing app.id", manifest_name))

        arch = str(manifest.get("arch", "")).strip()
        if arch != target_arch or arch not in SUPPORTED_ARCHES:
            errors.append(
                _err("incompatible_arch", f"capsule arch '{arch}' is incompatible with target '{target_arch}'", manifest_name)
            )

        abi = str(manifest.get("abi_version", "")).strip()
        if abi not in supported_abis:
            errors.append(
                _err("incompatible_abi", f"capsule ABI '{abi}' is incompatible with supported ABIs", manifest_name)
            )

        declared_unpack = manifest.get("unpack_size_bytes")
        if isinstance(declared_unpack, int) and declared_unpack > max_unpack_bytes:
            errors.append(
                _err(
                    "unpack_size_exceeded",
                    f"manifest unpack_size_bytes {declared_unpack} exceeds limit {max_unpack_bytes}",
                    manifest_name,
                )
            )

        # Scan manifest for leaked secrets or authority grants.
        m_leaks = _scan_json_for_leaks(manifest, source_path=manifest_name)
        for leak in m_leaks:
            if leak["code"] == "grant_leak_detected":
                leaked_grants += 1
            else:
                leaked_secrets += 1
            errors.append(leak)

        # Validate dependencies, SPDX licenses, availability, and non-redistributable reference rules.
        deps = manifest.get("dependencies") or []
        if not isinstance(deps, list):
            errors.append(_err("corrupt_manifest", "capsule dependencies must be a list", manifest_name))
            deps = []

        avail_map: dict[str, str] | None = None
        avail_set: set[str] | None = None
        if isinstance(available_dependencies, dict):
            avail_map = {str(k): str(v) for k, v in available_dependencies.items()}
        elif isinstance(available_dependencies, set):
            avail_set = set(available_dependencies)

        for idx, dep in enumerate(deps):
            if not isinstance(dep, dict):
                errors.append(_err("corrupt_manifest", f"dependencies[{idx}] must be an object", manifest_name))
                continue
            dname = str(dep.get("name", "")).strip()
            dver = str(dep.get("version", "")).strip()
            dlic = str(dep.get("license", "")).strip()
            redistributable = bool(dep.get("redistributable", True))
            bundled = bool(dep.get("bundled", False))
            ref_only = bool(dep.get("reference_only", not redistributable))
            if not dname or not dver:
                errors.append(_err("invalid_dependency", f"dependencies[{idx}] missing name or version", manifest_name))
                continue
            if not redistributable:
                if bundled:
                    errors.append(
                        _err(
                            "non_redistributable_bundled",
                            f"non-redistributable dependency '{dname}@{dver}' MUST be referenced, never bundled",
                            dname,
                        )
                    )
                else:
                    if not ref_only or not (dep.get("source_url") or dep.get("fetch_instructions")):
                        warnings.append(
                            _warn(
                                "non_redistributable_missing_instructions",
                                f"non-redistributable reference '{dname}' should include source_url or fetch_instructions",
                                dname,
                            )
                        )
                    non_redistributable_refs.append(
                        {
                            "name": dname,
                            "version": dver,
                            "license": dlic or "Proprietary",
                            "bundled": False,
                            "source_url": dep.get("source_url", ""),
                        }
                    )
            else:
                if dlic not in ALLOWED_OPEN_LICENSES:
                    errors.append(
                        _err(
                            "invalid_dependency_license",
                            f"redistributable dependency '{dname}' license '{dlic}' is not in open SPDX allowlist",
                            dname,
                        )
                    )

            # Dependency availability check.
            dep_available = dep.get("available", True)
            if dep_available is False:
                missing_deps.append(f"{dname}@{dver}")
                errors.append(
                    _err("missing_dependency", f"required dependency '{dname}@{dver}' is unavailable", dname)
                )
            elif avail_map is not None:
                if dname not in avail_map or (avail_map[dname] not in ("*", dver)):
                    if not (mode == "complete_offline_bundle" and bundled and redistributable):
                        missing_deps.append(f"{dname}@{dver}")
                        errors.append(
                            _err(
                                "missing_dependency",
                                f"required dependency '{dname}@{dver}' not available on target host",
                                dname,
                            )
                        )
            elif avail_set is not None:
                if f"{dname}@{dver}" not in avail_set and dname not in avail_set:
                    if not (mode == "complete_offline_bundle" and bundled and redistributable):
                        missing_deps.append(f"{dname}@{dver}")
                        errors.append(
                            _err(
                                "missing_dependency",
                                f"required dependency '{dname}@{dver}' not available on target host",
                                dname,
                            )
                        )

        # Validate manifest entries (both standalone JSON manifest paths and archive payloads).
        raw_entries = manifest.get("entries") or manifest.get("files") or []
        if not isinstance(raw_entries, list):
            errors.append(_err("corrupt_manifest", "capsule entries must be a list", manifest_name))
            raw_entries = []

        entry_paths: set[str] = set()
        for entry in raw_entries:
            if not isinstance(entry, dict):
                continue
            try:
                norm_path = validate_safe_relpath(str(entry.get("path", "")))
            except ArchiveSafetyError as exc:
                errors.append(_err(exc.code, exc.message, exc.path))
                continue
            if _is_sensitive_path(norm_path):
                leaked_secrets += 1
                errors.append(_err("secret_leak_detected", "capsule entry targets forbidden sensitive path", norm_path))
            entry_paths.add(norm_path)

            if reader is not None:
                if not reader.has_member(norm_path):
                    errors.append(_err("missing_payload", "capsule manifest entry missing from archive", norm_path))
                    continue
                try:
                    data = reader.read_bytes(norm_path)
                except ArchiveSafetyError as exc:
                    errors.append(_err(exc.code, exc.message, exc.path))
                    break
                total_bytes += len(data)
                expected_sha = str(entry.get("sha256") or entry.get("sha256_hex") or "").lower()
                if not _SHA256_RE.match(expected_sha):
                    errors.append(_err("invalid_sha256", "capsule entry missing valid 64-hex sha256", norm_path))
                elif _sha256_bytes(data) != expected_sha:
                    errors.append(_err("sha256_mismatch", "capsule entry SHA-256 digest mismatch", norm_path))
                p_leaks = _scan_bytes_for_leaks(data, source_path=norm_path)
                for leak in p_leaks:
                    if leak["code"] == "grant_leak_detected":
                        leaked_grants += 1
                    else:
                        leaked_secrets += 1
                    errors.append(leak)
                verified_entries += 1
            else:
                sz = entry.get("size_bytes", 0)
                if isinstance(sz, int):
                    total_bytes += max(0, sz)
                verified_entries += 1

        if total_bytes > max_unpack_bytes:
            errors.append(
                _err("unpack_size_exceeded", f"capsule size {total_bytes} exceeds limit {max_unpack_bytes}", str(path))
            )

        if reader is not None:
            for member in all_members:
                if member == manifest_name or _is_partial_marker(member):
                    continue
                if member not in entry_paths:
                    errors.append(_err("unexpected_payload", "capsule archive contains unlisted file", member))

    if reader_ctx is not None:
        with reader_ctx as reader:
            _run_inspection(reader)
    else:
        _run_inspection(None)

    raw_mode_out = str((manifest or {}).get("mode", "portable_recipe")).strip().lower()
    mode_out = CAPSULE_MODE_ALIASES.get(raw_mode_out, raw_mode_out)
    app_obj = (manifest or {}).get("app") if isinstance((manifest or {}).get("app"), dict) else {}

    return {
        "valid": len(errors) == 0,
        "safe_to_stage": len(errors) == 0,
        "executed": False,
        "schema": str((manifest or {}).get("schema", "")),
        "mode": mode_out,
        "app_id": str(app_obj.get("id") or (manifest or {}).get("app_id") or ""),
        "app_version": str(app_obj.get("version") or (manifest or {}).get("app_version") or ""),
        "arch": str((manifest or {}).get("arch", "")),
        "abi_version": str((manifest or {}).get("abi_version", "")),
        "requires_rusticos_binary": REQUIRES_RUSTICOS_BINARY,
        "network_calls": NETWORK_CALLS,
        "leaked_secrets": leaked_secrets,
        "leaked_grants": leaked_grants,
        "source_grants_copied": leaked_grants > 0,
        "requires_fresh_grants": True,
        "includes_personal_history": bool((manifest or {}).get("include_personal_history", False)),
        "live_process_migration_supported": False,
        "universal_binary_portability": False,
        "verified_entries": verified_entries,
        "total_bytes": total_bytes,
        "max_unpack_bytes": max_unpack_bytes,
        "non_redistributable_references": non_redistributable_refs,
        "missing_dependencies": missing_deps,
        "warnings": warnings,
        "errors": errors,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rustic_exit_validator.py",
        description="Standalone offline zero-RusticOS validator/restorer for exit archives and .rcapsule bundles.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a rustic-exit-export-v1 (or v0) ZIP or directory archive.")
    p_val.add_argument("archive", help="Path to exit archive (.zip or directory)")
    p_val.add_argument("--max-unpack-bytes", type=int, default=MAX_UNPACK_BYTES)
    p_val.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")

    p_res = sub.add_parser("restore", help="Validate and restore an exit archive into a clean target directory.")
    p_res.add_argument("archive", help="Path to exit archive (.zip or directory)")
    p_res.add_argument("target_dir", help="Clean destination directory")
    p_res.add_argument("--max-unpack-bytes", type=int, default=MAX_UNPACK_BYTES)
    p_res.add_argument("--overwrite", action="store_true", help="Allow overwriting existing destination files")
    p_res.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")

    p_cap = sub.add_parser("inspect-capsule", help="Inspect a .rcapsule archive or manifest before execution.")
    p_cap.add_argument("capsule", help="Path to .rcapsule (.zip), directory, or manifest.json")
    p_cap.add_argument("--target-arch", default="x86_64")
    p_cap.add_argument("--target-abi", action="append", default=None, help="Allowed ABI version (repeatable)")
    p_cap.add_argument(
        "--available-dep",
        action="append",
        default=None,
        help="Available dependency on target host in name@version form (repeatable)",
    )
    p_cap.add_argument("--max-unpack-bytes", type=int, default=MAX_UNPACK_BYTES)
    p_cap.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    if args.command == "validate":
        report = validate_exit_archive(args.archive, max_unpack_bytes=args.max_unpack_bytes)
        ok = bool(report["valid"])
    elif args.command == "restore":
        report = restore_exit_archive(
            args.archive,
            args.target_dir,
            max_unpack_bytes=args.max_unpack_bytes,
            overwrite=args.overwrite,
        )
        ok = bool(report["ok"])
    elif args.command == "inspect-capsule":
        abis = frozenset(args.target_abi) if args.target_abi else SUPPORTED_ABIS
        avail = set(args.available_dep) if args.available_dep is not None else None
        report = inspect_rcapsule(
            args.capsule,
            target_arch=args.target_arch,
            supported_abis=abis,
            available_dependencies=avail,
            max_unpack_bytes=args.max_unpack_bytes,
        )
        ok = bool(report["valid"])
    else:  # pragma: no cover
        return 2

    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        status = "OK" if ok else "FAIL"
        print(f"[{status}] {args.command}: errors={len(report['errors'])} requires_rusticos_binary={REQUIRES_RUSTICOS_BINARY}")
        for err in report["errors"]:
            print(f"  - {err['code']} ({err['path']}): {err['message']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
