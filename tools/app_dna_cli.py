#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""RusticOS Application DNA (`rustic-app-dna-v1`) & `.rpkg` v2 (`RUSTPKG2`) CLI.

Implements deterministic validation, artifact generation (`gen-help`, `gen-discovery`,
`gen-tests`, `upgrade-report`), versioned document migration preview (`migrate-preview`),
pure-stdlib RFC 8032 Ed25519 signing/verification, reproducible `RUSTPKG2` archive
creation (`build-rpkg-v2`), and backward-compatible `RUSTPKG1` + `RUSTPKG2` inspection
(`inspect-rpkg`).

Wire-compatible with `crates/pkg/src/{dna,v2,format}.rs` using Python stdlib only.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tomllib
from typing import Any

APP_DNA_SCHEMA_VERSION = "rustic-app-dna-v1"
MAGIC_V1 = b"RUSTPKG1"
MAGIC_V2 = b"RUSTPKG2"
VERSION_V1 = 1
VERSION_V2 = 2
FLAG_EXECUTABLE = 0x01
FILE_CLASS_PACKAGE_OWNED = 1
FILE_CLASS_CACHE = 2

CHANNEL_TO_TAG: dict[str, int] = {
    "store": 1,
    "private_repo": 2,
    "community": 3,
    "offline_archive": 4,
}
TAG_TO_CHANNEL: dict[int, str] = {v: k for k, v in CHANNEL_TO_TAG.items()}
VALID_ARCHS = frozenset({"x86_64", "aarch64", "wasm32"})
VALID_UPDATE_POLICIES = frozenset({"manual", "notify", "staged_auto"})
VALID_EFFECT_CLASSES = frozenset(
    {"read_only", "local_write", "destructive", "external_network", "admin"}
)
VALID_DATA_CLASSES = frozenset({"package_owned", "user_data", "cache"})
FORBIDDEN_TIER_TOKENS = frozenset({"low", "medium", "high", "total", "all", "*"})
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# ---------------------------------------------------------------------------
# Pure Python stdlib RFC 8032 Ed25519 (matches rustic_crypto::curve25519)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int, sign: int) -> int:
    if y >= _P:
        raise ValueError("invalid y coordinate")
    x2 = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    if x2 == 0:
        if sign:
            raise ValueError("invalid zero x sign")
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        raise ValueError("no square root")
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_recover_x(_BY, 0)
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mul(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    acc = _NEUTRAL
    cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return acc


def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, _P - 2, _P)
    ax = (x * zinv) % _P
    ay = (y * zinv) % _P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise ValueError("invalid point length")
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    x = _ed_recover_x(y, sign)
    return (x, y, 1, (x * y) % _P)


def _clamp_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    return int.from_bytes(scalar_bytes, "little"), digest[32:]


def ed25519_public_from_seed(seed: bytes) -> bytes:
    scalar, _ = _clamp_seed(seed)
    return _encode_point(_scalar_mul(_BASE, scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    scalar, prefix = _clamp_seed(seed)
    pub = _encode_point(_scalar_mul(_BASE, scalar))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _encode_point(_scalar_mul(_BASE, r))
    h = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + h * scalar) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _decode_point(pubkey)
        r_pt = _decode_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + pubkey + message).digest(), "little") % _L
    lhs = _encode_point(_scalar_mul(_BASE, s))
    rhs = _encode_point(_point_add(r_pt, _scalar_mul(a_pt, h)))
    return lhs == rhs


# ---------------------------------------------------------------------------
# Application DNA (`rustic-app-dna-v1`) escaping, model, codec, and validation
# ---------------------------------------------------------------------------
def _esc(raw: str) -> str:
    return (
        raw.replace("%", "%25")
        .replace("|", "%7C")
        .replace(",", "%2C")
        .replace(":", "%3A")
        .replace("=", "%3D")
        .replace("\n", "%0A")
        .replace("\r", "%0D")
    )


def _unesc(raw: str) -> str:
    out: list[str] = []
    idx = 0
    while idx < len(raw):
        if raw[idx] == "%" and idx + 2 < len(raw):
            hex_code = raw[idx + 1 : idx + 3]
            try:
                out.append(chr(int(hex_code, 16)))
                idx += 3
                continue
            except ValueError:
                pass
        out.append(raw[idx])
        idx += 1
    return "".join(out)


class DnaValidationError(ValueError):
    """Raised on fail-closed Application DNA validation failures."""


@dataclass
class ApplicationDna:
    schema: str = APP_DNA_SCHEMA_VERSION
    id: str = ""
    version: str = ""
    arch: str = "x86_64"
    abi_min: int = 1
    abi_max: int = 1
    publisher_id: str = ""
    channel: str = "store"
    provenance: str = ""
    update_policy: str = "manual"
    quota: dict[str, int] = field(
        default_factory=lambda: {
            "max_mem_kib": 65536,
            "max_disk_kib": 131072,
            "max_open_files": 64,
            "max_cpu_pct": 50,
        }
    )
    controls: list[dict[str, Any]] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)
    data_schemas: list[dict[str, Any]] = field(default_factory=list)
    formats: list[dict[str, Any]] = field(default_factory=list)
    dependencies: list[dict[str, Any]] = field(default_factory=list)
    permissions: list[dict[str, Any]] = field(default_factory=list)
    data_paths: list[dict[str, Any]] = field(default_factory=list)
    components: list[dict[str, Any]] = field(default_factory=list)
    fixtures: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "id": self.id,
            "version": self.version,
            "arch": self.arch,
            "abi_min": self.abi_min,
            "abi_max": self.abi_max,
            "publisher_id": self.publisher_id,
            "channel": self.channel,
            "provenance": self.provenance,
            "update_policy": self.update_policy,
            "quota": dict(self.quota),
            "controls": list(self.controls),
            "actions": list(self.actions),
            "data_schemas": list(self.data_schemas),
            "formats": list(self.formats),
            "dependencies": list(self.dependencies),
            "permissions": list(self.permissions),
            "data_paths": list(self.data_paths),
            "components": list(self.components),
            "fixtures": list(self.fixtures),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ApplicationDna:
        return cls(
            schema=str(raw.get("schema", APP_DNA_SCHEMA_VERSION)),
            id=str(raw.get("id", "")),
            version=str(raw.get("version", "")),
            arch=str(raw.get("arch", "x86_64")),
            abi_min=int(raw.get("abi_min", 1)),
            abi_max=int(raw.get("abi_max", 1)),
            publisher_id=str(raw.get("publisher_id", "")),
            channel=str(raw.get("channel", "store")),
            provenance=str(raw.get("provenance", "")),
            update_policy=str(raw.get("update_policy", "manual")),
            quota=dict(raw.get("quota") or {}),
            controls=list(raw.get("controls") or []),
            actions=list(raw.get("actions") or []),
            data_schemas=list(raw.get("data_schemas") or []),
            formats=list(raw.get("formats") or []),
            dependencies=list(raw.get("dependencies") or []),
            permissions=list(raw.get("permissions") or []),
            data_paths=list(raw.get("data_paths") or []),
            components=list(raw.get("components") or []),
            fixtures=list(raw.get("fixtures") or []),
        )


def _validate_abs_path(path: str, label: str) -> None:
    if not path or not path.startswith("/") or path.endswith("/") or "\\" in path:
        raise DnaValidationError(f"invalid {label} path: {path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise DnaValidationError(f"control character in {label} path: {path!r}")
    for comp in path[1:].split("/"):
        if comp in ("", ".", ".."):
            raise DnaValidationError(f"path traversal/empty segment in {label}: {path!r}")


def _paths_overlap(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def validate_dna(dna: ApplicationDna) -> None:
    """Fail-closed validator for `ApplicationDna` (`rustic-app-dna-v1`)."""
    if dna.schema != APP_DNA_SCHEMA_VERSION:
        raise DnaValidationError(f"unsupported DNA schema: {dna.schema!r}")
    if not IDENT_RE.match(dna.id):
        raise DnaValidationError(f"invalid package id: {dna.id!r}")
    if not dna.version or any(ch.isspace() or ord(ch) < 0x20 for ch in dna.version):
        raise DnaValidationError(f"invalid version: {dna.version!r}")
    if dna.arch not in VALID_ARCHS:
        raise DnaValidationError(f"unsupported arch: {dna.arch!r}")
    if dna.abi_min <= 0 or dna.abi_min > dna.abi_max:
        raise DnaValidationError(f"invalid ABI window: {dna.abi_min}..={dna.abi_max}")
    if not dna.publisher_id.strip():
        raise DnaValidationError("publisher_id must be non-empty")
    if dna.channel not in CHANNEL_TO_TAG:
        raise DnaValidationError(f"unsupported channel: {dna.channel!r}")
    if dna.update_policy not in VALID_UPDATE_POLICIES:
        raise DnaValidationError(f"unsupported update_policy: {dna.update_policy!r}")

    for qk in ("max_mem_kib", "max_disk_kib", "max_open_files", "max_cpu_pct"):
        if int(dna.quota.get(qk, 0)) <= 0:
            raise DnaValidationError(f"quota.{qk} must be > 0")

    seen_controls: set[str] = set()
    for ctrl in dna.controls:
        cid = str(ctrl.get("id", "")).strip()
        if not cid or cid in seen_controls:
            raise DnaValidationError(f"duplicate or blank control id: {cid!r}")
        seen_controls.add(cid)
        if not str(ctrl.get("a11y_label", "")).strip():
            raise DnaValidationError(f"control '{cid}' missing non-empty a11y_label")
        if not str(ctrl.get("role", "")).strip():
            raise DnaValidationError(f"control '{cid}' missing role")

    seen_actions: set[str] = set()
    for act in dna.actions:
        aid = str(act.get("id", "")).strip()
        if not aid or aid in seen_actions:
            raise DnaValidationError(f"duplicate or blank action id: {aid!r}")
        seen_actions.add(aid)
        if str(act.get("effect_class", "")) not in VALID_EFFECT_CLASSES:
            raise DnaValidationError(f"action '{aid}' invalid effect_class")

    seen_schemas: set[str] = set()
    for sch in dna.data_schemas:
        sid = str(sch.get("id", "")).strip()
        if not sid or sid in seen_schemas:
            raise DnaValidationError(f"duplicate or blank data_schema id: {sid!r}")
        seen_schemas.add(sid)

    seen_deps: set[str] = set()
    for dep in dna.dependencies:
        dname = str(dep.get("name", "")).strip()
        if not dname or dname in seen_deps:
            raise DnaValidationError(f"duplicate or blank dependency name: {dname!r}")
        seen_deps.add(dname)

    seen_perms: dict[str, str] = {}
    for perm in dna.permissions:
        res = str(perm.get("resource", "")).strip()
        mask = str(perm.get("action_mask", "")).strip().lower()
        reason = str(perm.get("reason", "")).strip()
        if not res or not mask or not reason:
            raise DnaValidationError("permission requires resource, action_mask, and reason")
        if "*" in res or res == "/vault" or res.startswith("/vault/") or ".." in res:
            raise DnaValidationError(f"forbidden permission resource: {res!r}")
        tokens = [t.strip() for t in mask.split(",") if t.strip()]
        if not tokens or any(t in FORBIDDEN_TIER_TOKENS for t in tokens):
            raise DnaValidationError(f"forbidden coarse tier or wildcard action_mask: {mask!r}")
        if res in seen_perms:
            prev = seen_perms[res]
            if prev != mask or "deny" in tokens or "deny" in prev.split(","):
                raise DnaValidationError(
                    f"conflicting permission declarations for resource {res!r}: {prev!r} vs {mask!r}"
                )
        seen_perms[res] = mask

    pkg_owned_paths: list[str] = []
    user_data_paths: list[str] = []
    for dp in dna.data_paths:
        path = str(dp.get("path", ""))
        dclass = str(dp.get("data_class", ""))
        _validate_abs_path(path, "data_path")
        if dclass not in VALID_DATA_CLASSES:
            raise DnaValidationError(f"invalid data_class: {dclass!r}")
        if dclass == "package_owned":
            pkg_owned_paths.append(path)
        elif dclass == "user_data":
            user_data_paths.append(path)
    for up in user_data_paths:
        for pp in pkg_owned_paths:
            if _paths_overlap(up, pp):
                raise DnaValidationError(
                    f"user_data path {up!r} overlaps package_owned path {pp!r}"
                )


def encode_dna(dna: ApplicationDna) -> str:
    """Canonical deterministic LF-only UTF-8 codec matching `crates/pkg/src/dna.rs` (#445)."""
    validate_dna(dna)
    q = dna.quota
    lines = [
        f"schema={dna.schema}",
        f"id={dna.id}",
        f"version={dna.version}",
        f"arch={dna.arch}",
        f"abi_min={dna.abi_min}",
        f"abi_max={dna.abi_max}",
        f"publisher_id={_esc(dna.publisher_id)}",
        f"channel={dna.channel}",
        f"provenance={_esc(dna.provenance)}",
        f"update_policy={dna.update_policy}",
        f"quota={q['max_mem_kib']}|{q['max_disk_kib']}|{q['max_open_files']}|{q['max_cpu_pct']}",
    ]
    for c in sorted(dna.controls, key=lambda x: str(x["id"])):
        shortcut = _esc(str(c.get("shortcut") or ""))
        lines.append(
            f"control={_esc(str(c['id']))}|{_esc(str(c['a11y_label']))}|{_esc(str(c['role']))}|{shortcut}"
        )
    for a in sorted(dna.actions, key=lambda x: str(x["id"])):
        params_csv = ",".join(
            f"{_esc(str(p['name']))}:{_esc(str(p['type']))}:{1 if p.get('required') else 0}"
            for p in a.get("params", [])
        )
        removed_in = _esc(str(a.get("removed_in") or ""))
        lines.append(
            f"action={_esc(str(a['id']))}|{a['schema_version']}|{a['effect_class']}|"
            f"{1 if a.get('human_only') else 0}|{1 if a.get('deprecated') else 0}|"
            f"{removed_in}|{params_csv}"
        )
    for s in sorted(dna.data_schemas, key=lambda x: str(x["id"])):
        field_parts: list[str] = []
        for f in s.get("fields", []):
            default_part = f"={_esc(str(f['default']))}" if f.get("default") is not None else ""
            field_parts.append(
                f"{_esc(str(f['name']))}:{_esc(str(f['type']))}:{1 if f.get('required') else 0}:{default_part}"
            )
        lines.append(f"data_schema={_esc(str(s['id']))}|{s['version']}|{','.join(field_parts)}")
    for fmt in sorted(dna.formats, key=lambda x: str(x["id"])):
        lines.append(
            f"format={_esc(str(fmt['id']))}|{_esc(str(fmt['media_type']))}|{fmt['version']}|"
            f"{1 if fmt.get('import') else 0}|{1 if fmt.get('export') else 0}|{1 if fmt.get('lossless') else 0}"
        )
    for dep in sorted(dna.dependencies, key=lambda x: str(x["name"])):
        max_ver = _esc(str(dep.get("max_version") or ""))
        lines.append(f"dep={_esc(str(dep['name']))}|{_esc(str(dep['min_version']))}|{max_ver}")
    for perm in sorted(dna.permissions, key=lambda x: (str(x["resource"]), str(x["action_mask"]))):
        lines.append(
            f"perm={_esc(str(perm['resource']))}|{_esc(str(perm['action_mask']))}|{_esc(str(perm['reason']))}"
        )
    for dp in sorted(dna.data_paths, key=lambda x: str(x["path"])):
        lines.append(f"data_path={_esc(str(dp['path']))}|{dp['data_class']}|{_esc(str(dp['description']))}")
    for comp in sorted(dna.components, key=lambda x: str(x["id"])):
        lines.append(
            f"component={_esc(str(comp['id']))}|{_esc(str(comp['version']))}|{_esc(str(comp['interface']))}"
        )
    for fix in sorted(dna.fixtures, key=lambda x: str(x["id"])):
        lines.append(
            f"fixture={_esc(str(fix['id']))}|{_esc(str(fix['target_action']))}|"
            f"{_esc(str(fix['input_spec']))}|{_esc(str(fix['expected']))}"
        )
    return "\n".join(lines) + "\n"


def decode_dna(text: str) -> ApplicationDna:
    """Decodes canonical `rustic-app-dna-v1` text into a validated `ApplicationDna`."""
    dna = ApplicationDna()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise DnaValidationError(f"malformed DNA line: {line!r}")
        key, val = line.split("=", 1)
        if key == "schema":
            dna.schema = val
        elif key == "id":
            dna.id = val
        elif key == "version":
            dna.version = val
        elif key == "arch":
            dna.arch = val
        elif key == "abi_min":
            dna.abi_min = int(val)
        elif key == "abi_max":
            dna.abi_max = int(val)
        elif key == "publisher_id":
            dna.publisher_id = _unesc(val)
        elif key == "channel":
            dna.channel = val
        elif key == "provenance":
            dna.provenance = _unesc(val)
        elif key == "update_policy":
            dna.update_policy = val
        elif key == "quota":
            parts = val.split("|")
            if len(parts) != 4:
                raise DnaValidationError("quota must have 4 pipe-separated fields")
            dna.quota = {
                "max_mem_kib": int(parts[0]),
                "max_disk_kib": int(parts[1]),
                "max_open_files": int(parts[2]),
                "max_cpu_pct": int(parts[3]),
            }
        elif key == "control":
            parts = val.split("|")
            if len(parts) != 4:
                raise DnaValidationError("control must have 4 fields")
            dna.controls.append(
                {
                    "id": _unesc(parts[0]),
                    "a11y_label": _unesc(parts[1]),
                    "role": _unesc(parts[2]),
                    "shortcut": _unesc(parts[3]) or None,
                }
            )
        elif key == "action":
            parts = val.split("|")
            if len(parts) != 7:
                raise DnaValidationError("action must have 7 fields")
            params = []
            if parts[6]:
                for item in parts[6].split(","):
                    pn, pt, pr = item.split(":")
                    params.append({"name": _unesc(pn), "type": _unesc(pt), "required": pr == "1"})
            dna.actions.append(
                {
                    "id": _unesc(parts[0]),
                    "schema_version": parts[1],
                    "effect_class": parts[2],
                    "human_only": parts[3] == "1",
                    "deprecated": parts[4] == "1",
                    "removed_in": _unesc(parts[5]) or None,
                    "params": params,
                }
            )
        elif key == "data_schema":
            parts = val.split("|")
            if len(parts) != 3:
                raise DnaValidationError("data_schema must have 3 fields")
            fields = []
            if parts[2]:
                for item in parts[2].split(","):
                    fn, ft, fr, fd = item.split(":", 3)
                    default_val = _unesc(fd[1:]) if fd.startswith("=") else None
                    fields.append(
                        {
                            "name": _unesc(fn),
                            "type": _unesc(ft),
                            "required": fr == "1",
                            "default": default_val,
                        }
                    )
            dna.data_schemas.append({"id": _unesc(parts[0]), "version": parts[1], "fields": fields})
        elif key == "format":
            parts = val.split("|")
            if len(parts) != 6:
                raise DnaValidationError("format must have 6 fields")
            dna.formats.append(
                {
                    "id": _unesc(parts[0]),
                    "media_type": _unesc(parts[1]),
                    "version": parts[2],
                    "import": parts[3] == "1",
                    "export": parts[4] == "1",
                    "lossless": parts[5] == "1",
                }
            )
        elif key == "dep":
            parts = val.split("|")
            if len(parts) != 3:
                raise DnaValidationError("dep must have 3 fields")
            dna.dependencies.append(
                {
                    "name": _unesc(parts[0]),
                    "min_version": _unesc(parts[1]),
                    "max_version": _unesc(parts[2]) or None,
                }
            )
        elif key == "perm":
            parts = val.split("|")
            if len(parts) != 3:
                raise DnaValidationError("perm must have 3 fields")
            dna.permissions.append(
                {
                    "resource": _unesc(parts[0]),
                    "action_mask": _unesc(parts[1]),
                    "reason": _unesc(parts[2]),
                }
            )
        elif key == "data_path":
            parts = val.split("|")
            if len(parts) != 3:
                raise DnaValidationError("data_path must have 3 fields")
            dna.data_paths.append(
                {
                    "path": _unesc(parts[0]),
                    "data_class": parts[1],
                    "description": _unesc(parts[2]),
                }
            )
        elif key == "component":
            parts = val.split("|")
            if len(parts) != 3:
                raise DnaValidationError("component must have 3 fields")
            dna.components.append(
                {"id": _unesc(parts[0]), "version": _unesc(parts[1]), "interface": _unesc(parts[2])}
            )
        elif key == "fixture":
            parts = val.split("|")
            if len(parts) != 4:
                raise DnaValidationError("fixture must have 4 fields")
            dna.fixtures.append(
                {
                    "id": _unesc(parts[0]),
                    "target_action": _unesc(parts[1]),
                    "input_spec": _unesc(parts[2]),
                    "expected": _unesc(parts[3]),
                }
            )
        else:
            raise DnaValidationError(f"unknown DNA field: {key!r}")
    validate_dna(dna)
    return dna


def load_dna_file(path: Path) -> ApplicationDna:
    raw_text = Path(path).read_text(encoding="utf-8")
    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        dna = ApplicationDna.from_dict(json.loads(raw_text))
        validate_dna(dna)
        return dna
    if suffix == ".toml":
        dna = ApplicationDna.from_dict(tomllib.loads(raw_text))
        validate_dna(dna)
        return dna
    return decode_dna(raw_text)


# ---------------------------------------------------------------------------
# Built-in Notes App v1 -> v2 reference DNA + deterministic artifact generators
# ---------------------------------------------------------------------------
def notes_app_dna_v1(*, channel: str = "store") -> ApplicationDna:
    return ApplicationDna(
        id="notes",
        version="1.0.0",
        arch="x86_64",
        abi_min=1,
        abi_max=1,
        publisher_id="rustic-first-party",
        channel=channel,
        provenance="git:rustic-os/apps/notes@v1.0.0",
        update_policy="manual",
        controls=[
            {"id": "notes.new", "a11y_label": "New Note", "role": "button", "shortcut": "Ctrl+N"},
            {"id": "notes.save", "a11y_label": "Save Note", "role": "button", "shortcut": "Ctrl+S"},
        ],
        actions=[
            {
                "id": "notes.read",
                "schema_version": "1.0",
                "effect_class": "read_only",
                "human_only": False,
                "deprecated": False,
                "removed_in": None,
                "params": [{"name": "path", "type": "str", "required": True}],
            },
            {
                "id": "notes.write",
                "schema_version": "1.0",
                "effect_class": "local_write",
                "human_only": False,
                "deprecated": False,
                "removed_in": None,
                "params": [
                    {"name": "path", "type": "str", "required": True},
                    {"name": "content", "type": "str", "required": True},
                ],
            },
            {
                "id": "notes.quick_export_v1",
                "schema_version": "1.0",
                "effect_class": "local_write",
                "human_only": False,
                "deprecated": True,
                "removed_in": "2.0.0",
                "params": [{"name": "dest", "type": "str", "required": True}],
            },
        ],
        data_schemas=[
            {
                "id": "note_document",
                "version": "1",
                "fields": [
                    {"name": "title", "type": "str", "required": True, "default": None},
                    {"name": "body", "type": "str", "required": True, "default": None},
                    {"name": "legacy_format_tag", "type": "str", "required": False, "default": "plain"},
                ],
            }
        ],
        formats=[
            {
                "id": "markdown-v1",
                "media_type": "text/markdown",
                "version": "1",
                "import": True,
                "export": True,
                "lossless": True,
            }
        ],
        dependencies=[{"name": "rustic-ui-kit", "min_version": "1.0.0", "max_version": "2.0.0"}],
        permissions=[
            {
                "resource": "/work/notes",
                "action_mask": "read,write",
                "reason": "Read and update user notes inside explicitly granted workspace",
            }
        ],
        data_paths=[
            {"path": "/apps/notes.elf", "data_class": "package_owned", "description": "Notes binary"},
            {"path": "/var/cache/notes", "data_class": "cache", "description": "Search index cache"},
            {"path": "/home/user/notes", "data_class": "user_data", "description": "User note files"},
        ],
        components=[{"id": "markdown-preview", "version": "1.0.0", "interface": "rustic.ui.view.v1"}],
        fixtures=[
            {
                "id": "fx.read_note",
                "target_action": "notes.read",
                "input_spec": "/work/notes/roadmap.md",
                "expected": "ok:utf8",
            }
        ],
    )


def notes_app_dna_v2(*, channel: str = "store") -> ApplicationDna:
    dna = notes_app_dna_v1(channel=channel)
    dna.version = "2.0.0"
    dna.abi_max = 2
    dna.provenance = "git:rustic-os/apps/notes@v2.0.0"
    dna.controls.append(
        {"id": "notes.summarize", "a11y_label": "Summarize Selection", "role": "button", "shortcut": "Ctrl+Shift+S"}
    )
    dna.actions = [a for a in dna.actions if a["id"] != "notes.quick_export_v1"]
    dna.actions.append(
        {
            "id": "notes.summarize_branch",
            "schema_version": "1.0",
            "effect_class": "local_write",
            "human_only": False,
            "deprecated": False,
            "removed_in": None,
            "params": [
                {"name": "mission_branch", "type": "str", "required": True},
                {"name": "output_path", "type": "str", "required": True},
            ],
        }
    )
    dna.data_schemas = [
        {
            "id": "note_document",
            "version": "2",
            "fields": [
                {"name": "title", "type": "str", "required": True, "default": None},
                {"name": "body", "type": "str", "required": True, "default": None},
                {"name": "pinned", "type": "bool", "required": False, "default": "false"},
                {"name": "tags", "type": "list<str>", "required": False, "default": "[]"},
            ],
        }
    ]
    dna.formats.append(
        {
            "id": "markdown-v2",
            "media_type": "text/markdown",
            "version": "2",
            "import": True,
            "export": True,
            "lossless": True,
        }
    )
    return dna


def generate_user_help(dna: ApplicationDna) -> str:
    validate_dna(dna)
    lines = [
        f"# {dna.id} ({dna.version}) — User Help",
        "",
        f"- Schema: `{dna.schema}`",
        f"- Architecture / ABI: `{dna.arch}` (ABI `{dna.abi_min}..={dna.abi_max}`)",
        f"- Publisher / Channel: `{dna.publisher_id}` (`{dna.channel}`)",
        "",
        "## Controls",
    ]
    for c in sorted(dna.controls, key=lambda x: str(x["id"])):
        sc = f" [`{c['shortcut']}`]" if c.get("shortcut") else ""
        lines.append(f"- `{c['id']}` — {c['a11y_label']} ({c['role']}){sc}")
    lines.extend(["", "## Actions"])
    for a in sorted(dna.actions, key=lambda x: str(x["id"])):
        dep_tag = " *(deprecated)*" if a.get("deprecated") else ""
        lines.append(f"- `{a['id']}` (v{a['schema_version']}, `{a['effect_class']}`){dep_tag}")
    lines.extend(["", "## Requested Permissions (Metadata Only — Grants Zero Authority)"])
    for p in sorted(dna.permissions, key=lambda x: (str(x["resource"]), str(x["action_mask"]))):
        lines.append(f"- `{p['resource']}` (`{p['action_mask']}`): {p['reason']}")
    return "\n".join(lines) + "\n"


def generate_action_discovery(dna: ApplicationDna) -> str:
    validate_dna(dna)
    doc = {
        "schema": dna.schema,
        "app_id": dna.id,
        "version": dna.version,
        "grants_authority": False,
        "actions": [
            {
                "id": a["id"],
                "schema_version": a["schema_version"],
                "effect_class": a["effect_class"],
                "human_only": bool(a.get("human_only")),
                "deprecated": bool(a.get("deprecated")),
                "removed_in": a.get("removed_in"),
                "params": list(a.get("params", [])),
            }
            for a in sorted(dna.actions, key=lambda x: str(x["id"]))
        ],
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def generate_regression_tests(dna: ApplicationDna) -> str:
    validate_dna(dna)
    cases = [
        {
            "case_id": f"control_a11y::{c['id']}",
            "kind": "accessibility",
            "target": c["id"],
            "assert_non_empty_label": c["a11y_label"],
        }
        for c in sorted(dna.controls, key=lambda x: str(x["id"]))
    ]
    cases.extend(
        {
            "case_id": f"fixture::{f['id']}",
            "kind": "conformance",
            "target_action": f["target_action"],
            "input_spec": f["input_spec"],
            "expected": f["expected"],
        }
        for f in sorted(dna.fixtures, key=lambda x: str(x["id"]))
    )
    return json.dumps(
        {"schema": dna.schema, "app_id": dna.id, "version": dna.version, "cases": cases},
        indent=2,
        sort_keys=True,
    ) + "\n"


def generate_upgrade_report(old_dna: ApplicationDna, new_dna: ApplicationDna) -> dict[str, Any]:
    validate_dna(old_dna)
    validate_dna(new_dna)
    old_actions = {a["id"]: a for a in old_dna.actions}
    new_actions = {a["id"]: a for a in new_dna.actions}
    added_actions = sorted(set(new_actions) - set(old_actions))
    removed_actions = sorted(set(old_actions) - set(new_actions))

    old_perms = {p["resource"]: set(p["action_mask"].split(",")) for p in old_dna.permissions}
    new_perms = {p["resource"]: set(p["action_mask"].split(",")) for p in new_dna.permissions}
    perm_expansions = sorted(
        f"{res}:{','.join(sorted(new_perms[res] - old_perms.get(res, set())))}"
        for res in new_perms
        if new_perms[res] - old_perms.get(res, set())
    )
    perm_narrowings = sorted(
        f"{res}:{','.join(sorted(old_perms[res] - new_perms.get(res, set())))}"
        for res in old_perms
        if old_perms[res] - new_perms.get(res, set())
    )

    old_schemas = {s["id"]: s["version"] for s in old_dna.data_schemas}
    new_schemas = {s["id"]: s["version"] for s in new_dna.data_schemas}
    schema_changes = sorted(
        f"{sid}:{old_schemas.get(sid, 'none')}->{new_schemas.get(sid, 'removed')}"
        for sid in sorted(set(old_schemas) | set(new_schemas))
        if old_schemas.get(sid) != new_schemas.get(sid)
    )

    verdict = "compatible"
    if removed_actions or perm_expansions or new_dna.abi_min > old_dna.abi_max:
        verdict = "breaking_or_review_required"
    elif added_actions or schema_changes:
        verdict = "additive_minor"

    return {
        "app_id": new_dna.id,
        "from_version": old_dna.version,
        "to_version": new_dna.version,
        "added_actions": added_actions,
        "removed_actions": removed_actions,
        "permission_expansions": perm_expansions,
        "permission_narrowings": perm_narrowings,
        "schema_changes": schema_changes,
        "verdict": verdict,
    }


def preview_document_migration(
    document: dict[str, Any],
    old_dna: ApplicationDna,
    new_dna: ApplicationDna,
    *,
    schema_id: str = "note_document",
) -> dict[str, Any]:
    """Non-destructive migration preview preserving unknown fields and reporting explicit losses."""
    validate_dna(old_dna)
    validate_dna(new_dna)
    old_schema = next((s for s in old_dna.data_schemas if s["id"] == schema_id), None)
    new_schema = next((s for s in new_dna.data_schemas if s["id"] == schema_id), None)
    if old_schema is None or new_schema is None:
        raise DnaValidationError(f"schema '{schema_id}' missing in old or new DNA")

    fmt_id = document.get("format")
    supported_imports = {f["id"] for f in new_dna.formats if f.get("import")}
    if fmt_id is not None and fmt_id not in supported_imports:
        return {
            "compatible": False,
            "applied": False,
            "from_schema_version": old_schema["version"],
            "to_schema_version": new_schema["version"],
            "losses": [f"incompatible document format '{fmt_id}' not importable by v{new_dna.version}"],
            "added_defaults": [],
            "preserved_unknown_fields": [],
            "migrated_document": None,
        }

    old_fields = {f["name"]: f for f in old_schema["fields"]}
    new_fields = {f["name"]: f for f in new_schema["fields"]}
    migrated: dict[str, Any] = {}
    losses: list[str] = []
    added_defaults: list[str] = []
    preserved_unknown: list[str] = []

    for key in sorted(document.keys()):
        if key == "format":
            migrated[key] = document[key]
        elif key in new_fields:
            migrated[key] = document[key]
        elif key in old_fields:
            losses.append(f"field '{key}' dropped in schema v{new_schema['version']}")
        else:
            migrated[key] = document[key]
            preserved_unknown.append(key)

    for fname in sorted(new_fields.keys()):
        spec = new_fields[fname]
        if fname not in migrated:
            if spec.get("required"):
                losses.append(f"missing required target field '{fname}'")
            elif spec.get("default") is not None:
                raw_def = spec["default"]
                if raw_def == "false":
                    migrated[fname] = False
                elif raw_def == "true":
                    migrated[fname] = True
                elif raw_def == "[]":
                    migrated[fname] = []
                else:
                    migrated[fname] = raw_def
                added_defaults.append(fname)

    return {
        "compatible": not any("missing required" in l for l in losses),
        "applied": False,
        "from_schema_version": old_schema["version"],
        "to_schema_version": new_schema["version"],
        "losses": losses,
        "added_defaults": added_defaults,
        "preserved_unknown_fields": preserved_unknown,
        "migrated_document": migrated,
    }


# ---------------------------------------------------------------------------
# Reproducible `RUSTPKG2` builder & backward-compatible `RUSTPKG1`/`RUSTPKG2` inspector
# ---------------------------------------------------------------------------
def _validate_pkg_v2_file(path: str, file_class: int) -> None:
    _validate_abs_path(path, "package file")
    if file_class not in (FILE_CLASS_PACKAGE_OWNED, FILE_CLASS_CACHE):
        raise DnaValidationError(f"unsupported file_class={file_class}; UserData is forbidden in .rpkg")
    if path.startswith("/home/") or path == "/home" or path.startswith("/var/data/") or path == "/var/data":
        raise DnaValidationError(f"UserData path forbidden in .rpkg v2 payload: {path!r}")


def build_rpkg_v2(
    dna: ApplicationDna,
    files: list[dict[str, Any]],
    *,
    seed_hex: str,
    source_identity: str,
) -> bytes:
    """Builds a deterministic Ed25519-signed `RUSTPKG2` binary archive matching `#445`."""
    validate_dna(dna)
    seed = bytes.fromhex(seed_hex.strip())
    if len(seed) != 32:
        raise ValueError("seed_hex must decode to exactly 32 bytes")
    if not source_identity.strip():
        raise ValueError("source_identity must be non-empty")

    dna_bytes = encode_dna(dna).encode("utf-8")
    dna_sha256 = hashlib.sha256(dna_bytes).digest()
    pubkey = ed25519_public_from_seed(seed)

    sorted_files = sorted(files, key=lambda f: str(f["path"]))
    seen_paths: set[str] = set()
    file_table = bytearray()
    for entry in sorted_files:
        fpath = str(entry["path"])
        fclass = int(entry.get("file_class", FILE_CLASS_PACKAGE_OWNED))
        _validate_pkg_v2_file(fpath, fclass)
        if fpath in seen_paths:
            raise DnaValidationError(f"duplicate package file path: {fpath!r}")
        seen_paths.add(fpath)
        data = entry["bytes"]
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("file entry 'bytes' must be bytes")
        flags = FLAG_EXECUTABLE if entry.get("executable") else 0
        pb = fpath.encode("utf-8")
        file_table.extend(struct.pack("<H", len(pb)))
        file_table.extend(pb)
        file_table.append(flags)
        file_table.append(fclass)
        file_table.extend(struct.pack("<I", len(data)))
        file_table.extend(data)

    payload_sha256 = hashlib.sha256(file_table).digest()
    name_b = dna.id.encode("utf-8")
    ver_b = dna.version.encode("utf-8")
    src_b = source_identity.encode("utf-8")
    channel_tag = CHANNEL_TO_TAG[dna.channel]

    signed_header = bytearray()
    signed_header.extend(MAGIC_V2)
    signed_header.extend(struct.pack("<I", VERSION_V2))
    signed_header.extend(struct.pack("<H", len(name_b)))
    signed_header.extend(name_b)
    signed_header.extend(struct.pack("<H", len(ver_b)))
    signed_header.extend(ver_b)
    signed_header.append(channel_tag)
    signed_header.extend(struct.pack("<H", len(src_b)))
    signed_header.extend(src_b)
    signed_header.extend(pubkey)
    signed_header.extend(struct.pack("<I", len(dna_bytes)))
    signed_header.extend(dna_sha256)
    signed_header.extend(struct.pack("<I", len(sorted_files)))
    signed_header.extend(payload_sha256)

    signature = ed25519_sign(seed, bytes(signed_header))
    return bytes(signed_header) + signature + dna_bytes + bytes(file_table)


def inspect_rpkg_any(raw: bytes, *, trusted_pubkeys_hex: list[str] | None = None) -> dict[str, Any]:
    """Inspects and cryptographically verifies either `RUSTPKG1` or `RUSTPKG2` archives."""
    if len(raw) < 12:
        raise ValueError("truncated .rpkg archive")
    magic = raw[:8]
    if magic == MAGIC_V1:
        pos = 8
        (fmt_ver,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        if fmt_ver != VERSION_V1:
            raise ValueError(f"unsupported RUSTPKG1 version {fmt_ver}")
        (nlen,) = struct.unpack_from("<H", raw, pos)
        pos += 2
        name = raw[pos : pos + nlen].decode("utf-8")
        pos += nlen
        (vlen,) = struct.unpack_from("<H", raw, pos)
        pos += 2
        version = raw[pos : pos + vlen].decode("utf-8")
        pos += vlen
        pubkey = raw[pos : pos + 32]
        pos += 32
        (file_count,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        payload_sha256 = raw[pos : pos + 32]
        pos += 32
        signed_header = raw[:pos]
        sig = raw[pos : pos + 64]
        pos += 64
        file_table = raw[pos:]
        if trusted_pubkeys_hex is not None and pubkey.hex() not in {k.lower() for k in trusted_pubkeys_hex}:
            raise ValueError("untrusted signer pubkey")
        if not ed25519_verify(pubkey, signed_header, sig):
            raise ValueError("invalid Ed25519 signature")
        if hashlib.sha256(file_table).digest() != payload_sha256:
            raise ValueError("payload SHA-256 mismatch")
        files: list[dict[str, Any]] = []
        ft_pos = 0
        for _ in range(file_count):
            (plen,) = struct.unpack_from("<H", file_table, ft_pos)
            ft_pos += 2
            fpath = file_table[ft_pos : ft_pos + plen].decode("utf-8")
            ft_pos += plen
            flags = file_table[ft_pos]
            ft_pos += 1
            (dlen,) = struct.unpack_from("<I", file_table, ft_pos)
            ft_pos += 4
            ft_pos += dlen
            files.append({"path": fpath, "executable": bool(flags & FLAG_EXECUTABLE), "size_bytes": dlen})
        return {
            "format": "RUSTPKG1",
            "format_version": 1,
            "name": name,
            "version": version,
            "pubkey_hex": pubkey.hex(),
            "payload_sha256": payload_sha256.hex(),
            "archive_sha256": hashlib.sha256(raw).hexdigest(),
            "files": files,
        }

    if magic != MAGIC_V2:
        raise ValueError(f"unrecognized package magic: {magic!r}")

    pos = 8
    (fmt_ver,) = struct.unpack_from("<I", raw, pos)
    pos += 4
    if fmt_ver != VERSION_V2:
        raise ValueError(f"unsupported RUSTPKG2 version {fmt_ver}")
    (nlen,) = struct.unpack_from("<H", raw, pos)
    pos += 2
    name = raw[pos : pos + nlen].decode("utf-8")
    pos += nlen
    (vlen,) = struct.unpack_from("<H", raw, pos)
    pos += 2
    version = raw[pos : pos + vlen].decode("utf-8")
    pos += vlen
    channel_tag = raw[pos]
    pos += 1
    if channel_tag not in TAG_TO_CHANNEL:
        raise ValueError(f"invalid channel tag {channel_tag}")
    channel = TAG_TO_CHANNEL[channel_tag]
    (slen,) = struct.unpack_from("<H", raw, pos)
    pos += 2
    source_identity = raw[pos : pos + slen].decode("utf-8")
    pos += slen
    pubkey = raw[pos : pos + 32]
    pos += 32
    (dna_len,) = struct.unpack_from("<I", raw, pos)
    pos += 4
    dna_sha256 = raw[pos : pos + 32]
    pos += 32
    (file_count,) = struct.unpack_from("<I", raw, pos)
    pos += 4
    payload_sha256 = raw[pos : pos + 32]
    pos += 32
    signed_header = raw[:pos]
    sig = raw[pos : pos + 64]
    pos += 64
    dna_bytes = raw[pos : pos + dna_len]
    pos += dna_len
    file_table = raw[pos:]

    if trusted_pubkeys_hex is not None and pubkey.hex() not in {k.lower() for k in trusted_pubkeys_hex}:
        raise ValueError("untrusted signer pubkey")
    if not ed25519_verify(pubkey, signed_header, sig):
        raise ValueError("invalid Ed25519 signature")
    if hashlib.sha256(dna_bytes).digest() != dna_sha256:
        raise ValueError("DNA SHA-256 mismatch")
    if hashlib.sha256(file_table).digest() != payload_sha256:
        raise ValueError("payload SHA-256 mismatch")

    dna = decode_dna(dna_bytes.decode("utf-8"))
    if dna.id != name or dna.version != version or dna.channel != channel:
        raise ValueError("RUSTPKG2 header metadata mismatches embedded ApplicationDna")

    files_v2: list[dict[str, Any]] = []
    ft_pos = 0
    for _ in range(file_count):
        (plen,) = struct.unpack_from("<H", file_table, ft_pos)
        ft_pos += 2
        fpath = file_table[ft_pos : ft_pos + plen].decode("utf-8")
        ft_pos += plen
        flags = file_table[ft_pos]
        ft_pos += 1
        fclass = file_table[ft_pos]
        ft_pos += 1
        _validate_pkg_v2_file(fpath, fclass)
        (dlen,) = struct.unpack_from("<I", file_table, ft_pos)
        ft_pos += 4
        ft_pos += dlen
        files_v2.append(
            {
                "path": fpath,
                "executable": bool(flags & FLAG_EXECUTABLE),
                "file_class": "package_owned" if fclass == FILE_CLASS_PACKAGE_OWNED else "cache",
                "size_bytes": dlen,
            }
        )
    if ft_pos != len(file_table):
        raise ValueError("trailing garbage in RUSTPKG2 file table")

    return {
        "format": "RUSTPKG2",
        "format_version": 2,
        "name": name,
        "version": version,
        "channel": channel,
        "source_identity": source_identity,
        "pubkey_hex": pubkey.hex(),
        "dna_sha256": dna_sha256.hex(),
        "payload_sha256": payload_sha256.hex(),
        "archive_sha256": hashlib.sha256(raw).hexdigest(),
        "permissions": dna.permissions,
        "data_paths": dna.data_paths,
        "files": files_v2,
        "dna": dna.to_dict(),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    for cmd_name, help_text in (
        ("validate", "Validate an Application DNA descriptor (.dna/.json/.toml)"),
        ("gen-help", "Generate deterministic Markdown user help from Application DNA"),
        ("gen-discovery", "Generate deterministic action discovery JSON from Application DNA"),
        ("gen-tests", "Generate deterministic conformance regression test manifest"),
    ):
        p = sub.add_parser(cmd_name, help=help_text)
        p.add_argument("dna_path", type=Path)

    p_up = sub.add_parser("upgrade-report", help="Generate deterministic upgrade compatibility report")
    p_up.add_argument("old_dna", type=Path)
    p_up.add_argument("new_dna", type=Path)

    p_mig = sub.add_parser("migrate-preview", help="Preview non-destructive document migration")
    p_mig.add_argument("document_json", type=Path)
    p_mig.add_argument("--old-dna", type=Path, default=None)
    p_mig.add_argument("--new-dna", type=Path, default=None)

    p_bld = sub.add_parser("build-rpkg-v2", help="Build a reproducible signed RUSTPKG2 archive")
    p_bld.add_argument("--dna", required=True, type=Path)
    p_bld.add_argument("--seed-hex", required=True)
    p_bld.add_argument("--source-id", required=True)
    p_bld.add_argument("--file", action="append", default=[], help="dest_path=host_file[:exec|:cache]")
    p_bld.add_argument("--out", required=True, type=Path)

    p_insp = sub.add_parser("inspect-rpkg", help="Inspect and verify a RUSTPKG1 or RUSTPKG2 archive")
    p_insp.add_argument("pkg_path", type=Path)
    p_insp.add_argument("--pubkey-hex", action="append", default=None)

    args = ap.parse_args(argv)
    if args.cmd == "validate":
        dna = load_dna_file(args.dna_path)
        print(json.dumps({"ok": True, "id": dna.id, "version": dna.version, "schema": dna.schema}))
        return 0
    if args.cmd == "gen-help":
        sys.stdout.write(generate_user_help(load_dna_file(args.dna_path)))
        return 0
    if args.cmd == "gen-discovery":
        sys.stdout.write(generate_action_discovery(load_dna_file(args.dna_path)))
        return 0
    if args.cmd == "gen-tests":
        sys.stdout.write(generate_regression_tests(load_dna_file(args.dna_path)))
        return 0
    if args.cmd == "upgrade-report":
        report = generate_upgrade_report(load_dna_file(args.old_dna), load_dna_file(args.new_dna))
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.cmd == "migrate-preview":
        doc = json.loads(args.document_json.read_text(encoding="utf-8"))
        old_d = load_dna_file(args.old_dna) if args.old_dna else notes_app_dna_v1()
        new_d = load_dna_file(args.new_dna) if args.new_dna else notes_app_dna_v2()
        print(json.dumps(preview_document_migration(doc, old_d, new_d), indent=2, sort_keys=True))
        return 0
    if args.cmd == "build-rpkg-v2":
        dna = load_dna_file(args.dna)
        file_entries = []
        for spec in args.file:
            dest, rest = spec.split("=", 1)
            parts = rest.split(":")
            src_path = Path(parts[0])
            flags = set(parts[1:])
            file_entries.append(
                {
                    "path": dest,
                    "bytes": src_path.read_bytes(),
                    "executable": "exec" in flags,
                    "file_class": FILE_CLASS_CACHE if "cache" in flags else FILE_CLASS_PACKAGE_OWNED,
                }
            )
        archive = build_rpkg_v2(dna, file_entries, seed_hex=args.seed_hex, source_identity=args.source_id)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(archive)
        print(json.dumps({"ok": True, "out": str(args.out), "sha256": hashlib.sha256(archive).hexdigest()}))
        return 0
    if args.cmd == "inspect-rpkg":
        info = inspect_rpkg_any(args.pkg_path.read_bytes(), trusted_pubkeys_hex=args.pubkey_hex)
        print(json.dumps(info, indent=2, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
