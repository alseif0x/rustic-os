#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-side Python & CLI adapter for the RusticOS Personal API (`rustic-personal-api-v1`).

Execution domain: explicitly labeled ``execution_domain = "host_adapter"``.
Implements the exact ``rustic-personal-api-v1`` envelope, version negotiation,
public-vs-private surface gate, live grant-expiry re-validation, async job
cancellation/deadlines, and the canonical workspace-summary mission-branch
tutorial fixture so host Python/CLI callers produce byte-identical summary
outputs and identical structured error codes as native Rust/Shell bindings.

Pure Python standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from enum import IntEnum
import json
import sys
from typing import Any

PERSONAL_API_SCHEMA = "rustic-personal-api-v1"
PERSONAL_API_ABI_MAJOR = 1
PERSONAL_API_ABI_MINOR = 0
MAX_PERSONAL_PAYLOAD_BYTES = 16_384
MAX_PARAM_COUNT = 32
EXECUTION_DOMAIN = "host_adapter"

ACTION_NONE = 0
ACTION_DISCOVER = 1
ACTION_READ = 2
ACTION_WRITE = 4
ACTION_CREATE = 8
ACTION_DELETE = 16
ACTION_SNAPSHOT = 32
ACTION_ROLLBACK = 64
ACTION_EXEC = 128
ACTION_AUDIT_READ = 256
ACTION_ADMIN = 512


class ErrorCode(IntEnum):
    """Numeric error codes matching Rust `RusticPersonalErrorCode` and C11 header."""

    OK = 0
    INVALID_PARAMETER = 1
    ACCESS_DENIED = 2
    ACCESS_EXPIRED = 3
    ACCESS_REVOKED = 4
    ADMIN_SURFACE_PRIVATE = 5
    APPROVAL_REQUIRED = 6
    VERSION_INCOMPATIBLE = 7
    SCHEMA_UNSUPPORTED = 8
    PAYLOAD_TOO_LARGE = 9
    SCOPE_VIOLATION = 10
    DEADLINE_EXCEEDED = 11
    CANCELLED = 12
    NOT_FOUND = 13
    CONFLICT = 14
    TRANSPORT_ERROR = 15

    @property
    def code_name(self) -> str:
        return self.name.lower()


class JobState(IntEnum):
    """Job lifecycle states matching Rust `RusticPersonalJobState` and C11 header."""

    PENDING = 0
    RUNNING = 1
    COMPLETED = 2
    CANCELLED = 3
    FAILED = 4
    DEADLINE_EXCEEDED = 5

    @property
    def label(self) -> str:
        return self.name.lower()


BINDING_EXECUTION_DOMAINS: dict[str, str] = {
    "rust_native": "native_guest",
    "shell_cli": "native_guest",
    "c_api": "native_guest",
    "host_python_adapter": "host_adapter",
    "host_js_adapter": "host_adapter",
    "host_wasm_adapter": "host_adapter",
    "host_mcp_adapter": "host_adapter",
}

_ALLOWED_PERSONAL_ACTIONS: dict[str, frozenset[str]] = {
    "vfs": frozenset(
        {
            "read",
            "write",
            "list",
            "stat",
            "mkdir",
            "unlink",
            "rmdir",
            "rename",
            "tar_create",
            "tar_extract",
            "tar_list",
        }
    ),
    "mission": frozenset({"open", "status", "diff", "submit", "wait", "refresh", "abandon"}),
    "notes": frozenset({"list", "read", "write", "search", "export", "migrate_preview"}),
    "jobs": frozenset({"start", "poll", "cancel", "status"}),
    "pkg": frozenset({"list", "inspect", "upgrade_diff"}),
    "snap": frozenset({"list", "diff", "create"}),
    "audit": frozenset({"tail", "verify"}),
    "agent": frozenset({"session_info", "grants"}),
    "ui": frozenset(
        {"info", "windows", "tree", "action", "clipboard_get", "clipboard_set", "notify"}
    ),
    "net": frozenset({"info", "list_egress", "stats"}),
    "context-engine": frozenset(
        {
            "continuum_list",
            "continuum_inspect",
            "continuum_impact",
            "continuum_preview",
            "continuum_compare",
        }
    ),
    "run": frozenset({"start", "status", "wait", "cancel"}),
    "workflow": frozenset({"list", "run", "status", "cancel"}),
}

_ADMIN_PRIVATE_ACTIONS: dict[str, frozenset[str]] = {
    "vfs": frozenset({"vault_unlock", "vault_lock", "vault_status"}),
    "pkg": frozenset(
        {
            "install",
            "remove",
            "rollback",
            "fetch",
            "upgrade",
            "health_confirm",
            "slot_rollback",
            "ota_stage",
            "ota_apply",
            "ota_rollback",
        }
    ),
    "snap": frozenset({"rollback", "delete"}),
    "audit": frozenset({"clear", "grants", "revoke_pid", "truncate", "delete"}),
    "agent": frozenset({"session_open", "session_stop", "pair", "policy_reload"}),
    "ui": frozenset(
        {
            "poll_launch",
            "set_display_mode",
            "status_bar",
            "screenshot",
            "set_shell_config",
            "prompt_show",
            "prompt_decide",
        }
    ),
    "net": frozenset(
        {
            "allow_egress",
            "clear_egress",
            "set_profile",
            "set_static",
            "dhcp",
            "load_trust",
            "set_app_policy",
            "set_doh",
        }
    ),
}

_PROTECTED_APPROVAL_ACTIONS: dict[str, frozenset[str]] = {
    "mission": frozenset({"merge", "undo", "approve", "reject", "request_changes", "resume"}),
    "context-engine": frozenset({"continuum_apply", "continuum_discard", "continuum_resume"}),
}


class PersonalApiError(Exception):
    """Structured Personal API error matching Rust `PersonalApiError`."""

    def __init__(self, code: ErrorCode, hint: str, detail: dict[str, Any] | None = None) -> None:
        super().__init__(f"{code.code_name}: {hint}")
        self.code = code
        self.code_name = code.code_name
        self.hint = hint
        self.detail = detail or {}

    def to_envelope(self) -> dict[str, Any]:
        return {
            "schema": PERSONAL_API_SCHEMA,
            "ok": False,
            "error_code": int(self.code),
            "error_name": self.code_name,
            "recovery_hint": self.hint,
            "detail": self.detail,
        }


def classify_surface(service: str, action: str) -> str:
    """Classifies `(service, action)` identically to `crates/sdk/src/personal_api/policy.rs`."""
    if service in ("sys", "policy", "keyring"):
        return "admin_private"
    if service == "approval":
        return "protected_approval"
    if action in _ALLOWED_PERSONAL_ACTIONS.get(service, frozenset()):
        return "allowed_personal"
    if action in _ADMIN_PRIVATE_ACTIONS.get(service, frozenset()):
        return "admin_private"
    if action in _PROTECTED_APPROVAL_ACTIONS.get(service, frozenset()):
        return "protected_approval"
    return "unsupported_surface"


def is_allowed_personal_action(service: str, action: str) -> bool:
    return classify_surface(service, action) == "allowed_personal"


def normalize_workspace_path(raw: str) -> str:
    """Canonicalizes an absolute workspace path, rejecting relative paths, NUL/control chars, and `..`."""
    if not raw or not raw.startswith("/"):
        raise PersonalApiError(
            ErrorCode.INVALID_PARAMETER,
            "path must be a non-empty canonical absolute path",
            {"path": raw},
        )
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in raw):
        raise PersonalApiError(
            ErrorCode.INVALID_PARAMETER,
            "path contains forbidden control characters",
            {"path": raw},
        )
    parts: list[str] = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            raise PersonalApiError(
                ErrorCode.SCOPE_VIOLATION,
                "path traversal '..' is forbidden on the Personal API",
                {"path": raw},
            )
        parts.append(seg)
    return "/" + "/".join(parts) if parts else "/"


def _is_within_scope(target: str, root: str) -> bool:
    return target == root or (target.startswith(root) and target[len(root) : len(root) + 1] == "/")


def _is_forbidden_personal_root(norm: str) -> bool:
    return norm == "/" or any(
        _is_within_scope(norm, blocked) for blocked in ("/vault", "/etc", "/var/pkg", "/var/log")
    )


@dataclass(frozen=True)
class CallerIdentity:
    subject_pid: int
    principal_label: str
    binding_kind: str = "host_python_adapter"

    @property
    def execution_domain(self) -> str:
        return BINDING_EXECUTION_DOMAINS[self.binding_kind]

    def validate(self) -> None:
        if self.subject_pid <= 0:
            raise PersonalApiError(ErrorCode.INVALID_PARAMETER, "subject_pid must be non-zero")
        if (
            not self.principal_label
            or len(self.principal_label) > 64
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in self.principal_label)
        ):
            raise PersonalApiError(
                ErrorCode.INVALID_PARAMETER,
                "principal_label must be 1..=64 printable bytes",
            )
        if self.binding_kind not in BINDING_EXECUTION_DOMAINS:
            raise PersonalApiError(
                ErrorCode.INVALID_PARAMETER,
                f"unknown binding_kind '{self.binding_kind}'",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_pid": self.subject_pid,
            "principal_label": self.principal_label,
            "binding_kind": self.binding_kind,
            "execution_domain": self.execution_domain,
        }


@dataclass(frozen=True)
class NegotiatedVersion:
    negotiated_major: int
    negotiated_minor: int
    server_major: int
    server_minor: int
    compatibility: str
    warning: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "negotiated_major": self.negotiated_major,
            "negotiated_minor": self.negotiated_minor,
            "server_major": self.server_major,
            "server_minor": self.server_minor,
            "compatibility": self.compatibility,
            "warning": self.warning,
        }


def negotiate_version(
    client_major: int,
    client_minor: int,
    server_major: int,
    server_minor: int,
) -> NegotiatedVersion:
    """Matches Rust `negotiate_version` semantics identically."""
    if client_major == 0 or server_major == 0 or client_major != server_major:
        if server_major > client_major:
            hint = (
                f"Server upgraded to breaking major v{server_major}.{server_minor}; "
                f"upgrade client from v{client_major}.{client_minor} to "
                f"rustic-personal-api-v{server_major} or connect to a v{client_major} endpoint."
            )
        else:
            hint = (
                f"Server v{server_major}.{server_minor} does not support client major "
                f"v{client_major}.{client_minor}; update the OS service or use a "
                f"v{server_major} binding."
            )
        raise PersonalApiError(
            ErrorCode.VERSION_INCOMPATIBLE,
            hint,
            {
                "client_major": client_major,
                "client_minor": client_minor,
                "server_major": server_major,
                "server_minor": server_minor,
            },
        )
    if client_minor > server_minor:
        raise PersonalApiError(
            ErrorCode.VERSION_INCOMPATIBLE,
            (
                f"Client requires v{client_major}.{client_minor} features unavailable on "
                f"server v{server_major}.{server_minor}; downgrade requested minor version "
                f"or upgrade the service."
            ),
            {
                "client_major": client_major,
                "client_minor": client_minor,
                "server_major": server_major,
                "server_minor": server_minor,
            },
        )
    if server_minor > client_minor:
        return NegotiatedVersion(
            negotiated_major=client_major,
            negotiated_minor=client_minor,
            server_major=server_major,
            server_minor=server_minor,
            compatibility="server_minor_newer",
            warning=(
                f"Server minor v{server_major}.{server_minor} is newer than client "
                f"v{client_major}.{client_minor}; operating in compatible "
                f"v{client_major}.{client_minor} subset."
            ),
        )
    return NegotiatedVersion(
        negotiated_major=client_major,
        negotiated_minor=client_minor,
        server_major=server_major,
        server_minor=server_minor,
        compatibility="exact_match",
        warning=None,
    )


@dataclass(frozen=True)
class ScopedHandle:
    scope_root: str
    allowed_actions: int
    mission_id: int | None = None

    @classmethod
    def open(
        cls,
        scope_root: str,
        allowed_actions: int,
        mission_id: int | None = None,
    ) -> ScopedHandle:
        norm = normalize_workspace_path(scope_root)
        if _is_forbidden_personal_root(norm):
            raise PersonalApiError(
                ErrorCode.ADMIN_SURFACE_PRIVATE,
                f"Path '{norm}' is outside the personal workspace/mission boundary; use a scoped /work or /missions path.",
            )
        if allowed_actions == 0:
            raise PersonalApiError(
                ErrorCode.INVALID_PARAMETER,
                "ScopedHandle requires at least one explicit action bit",
            )
        if (allowed_actions & (ACTION_ADMIN | ACTION_ROLLBACK)) != 0:
            raise PersonalApiError(
                ErrorCode.ADMIN_SURFACE_PRIVATE,
                "ScopedHandle cannot carry ADMIN or ROLLBACK authority on the Personal API.",
            )
        return cls(scope_root=norm, allowed_actions=allowed_actions, mission_id=mission_id)

    def resolve_path(self, target_path: str) -> str:
        norm = normalize_workspace_path(target_path)
        if _is_forbidden_personal_root(norm) or not _is_within_scope(norm, self.scope_root):
            raise PersonalApiError(
                ErrorCode.SCOPE_VIOLATION,
                "Request a ScopedHandle rooted at the target workspace or mission branch.",
                {"scope_root": self.scope_root, "target": norm},
            )
        return norm

    def permits(self, required_mask: int) -> None:
        if (self.allowed_actions & required_mask) != required_mask:
            raise PersonalApiError(
                ErrorCode.ACCESS_DENIED,
                "ScopedHandle does not include the required action bit.",
                {"scope_root": self.scope_root, "required": required_mask},
            )


@dataclass
class GrantRecord:
    grant_id: int
    subject_pid: int
    scope: str
    actions: int
    expires_tick: int | None = None
    confirmation_required: bool = False
    revoked: bool = False


@dataclass
class JobHandle:
    job_id: int
    service: str
    action: str
    resource: str
    owner_pid: int
    deadline_tick: int | None = None


@dataclass
class ProgressEvent:
    job_id: int
    state: JobState
    percent: int
    phase: str
    message: str
    audit_seq: int


@dataclass
class HostFixtureBroker:
    """Deterministic host-side fixture broker implementing ADR-0002/0007 grant semantics."""

    files: dict[str, str] = field(default_factory=dict)
    grants: list[GrantRecord] = field(default_factory=list)
    audit_log: list[dict[str, Any]] = field(default_factory=list)
    jobs: dict[int, dict[str, Any]] = field(default_factory=dict)
    tick: int = 100
    server_major: int = PERSONAL_API_ABI_MAJOR
    server_minor: int = PERSONAL_API_ABI_MINOR
    write_count: int = 0
    _next_grant_id: int = 1
    _next_job_id: int = 1

    @classmethod
    def notes_tutorial_fixture(cls) -> HostFixtureBroker:
        """Creates the exact canonical Notes/Summary fixture shared with Rust tests."""
        return cls(
            files={
                "/work/notes/roadmap.md": (
                    "# Q4 Architecture Roadmap\n"
                    "Ship typed Personal API v1.\n"
                    "Keep admin private.\n"
                ),
                "/work/notes/standup.md": (
                    "Daily standup: verify cross-binding parity.\n"
                    "Zero writes after expiry.\n"
                ),
                "/work/private/secrets.txt": "TOP SECRET OUTSIDE SCOPE\n",
            }
        )

    def issue_grant(
        self,
        subject_pid: int,
        scope: str,
        actions: int,
        *,
        expires_tick: int | None = None,
        confirmation_required: bool = False,
    ) -> int:
        gid = self._next_grant_id
        self._next_grant_id += 1
        norm_scope = normalize_workspace_path(scope) if scope.startswith("/") else scope
        self.grants.append(
            GrantRecord(
                grant_id=gid,
                subject_pid=subject_pid,
                scope=norm_scope,
                actions=actions,
                expires_tick=expires_tick,
                confirmation_required=confirmation_required,
            )
        )
        return gid

    def revoke_grant(self, grant_id: int) -> None:
        for rec in self.grants:
            if rec.grant_id == grant_id:
                rec.revoked = True

    def authorize(
        self,
        caller: CallerIdentity,
        resource: str,
        required_mask: int,
    ) -> GrantRecord:
        seen_expired = False
        seen_revoked = False
        for rec in reversed(self.grants):
            if rec.subject_pid != caller.subject_pid:
                continue
            if (rec.actions & required_mask) != required_mask:
                continue
            if resource.startswith("/") and rec.scope.startswith("/"):
                if not _is_within_scope(resource, rec.scope):
                    continue
            elif rec.scope != resource:
                continue
            if rec.revoked:
                seen_revoked = True
                continue
            if rec.expires_tick is not None and self.tick >= rec.expires_tick:
                seen_expired = True
                continue
            if rec.confirmation_required:
                raise PersonalApiError(
                    ErrorCode.APPROVAL_REQUIRED,
                    "ADR-0007 hardware-confirmed human approval is required; programmatic callers cannot self-confirm.",
                    {"resource": resource},
                )
            return rec

        if seen_revoked:
            raise PersonalApiError(
                ErrorCode.ACCESS_REVOKED,
                "Capability grant was revoked; owner must explicitly re-authorize access.",
                {"resource": resource},
            )
        if seen_expired:
            raise PersonalApiError(
                ErrorCode.ACCESS_EXPIRED,
                "Capability grant expired after discovery; obtain a fresh bounded grant from the owner.",
                {"resource": resource},
            )
        raise PersonalApiError(
            ErrorCode.ACCESS_DENIED,
            "No active ADR-0002 capability grant authorizes this operation.",
            {"resource": resource},
        )

    def record_audit(
        self,
        caller: CallerIdentity,
        service: str,
        action: str,
        resource: str,
        outcome: str,
    ) -> int:
        seq = len(self.audit_log) + 1
        self.audit_log.append(
            {
                "seq": seq,
                "tick": self.tick,
                "caller": caller.to_dict(),
                "service": service,
                "action": action,
                "resource": resource,
                "outcome": outcome,
            }
        )
        return seq


class PersonalApiClient:
    """Host-side Python/CLI client for `rustic-personal-api-v1`."""

    execution_domain: str = EXECUTION_DOMAIN

    def __init__(
        self,
        broker: HostFixtureBroker,
        caller: CallerIdentity,
        *,
        client_major: int = PERSONAL_API_ABI_MAJOR,
        client_minor: int = PERSONAL_API_ABI_MINOR,
    ) -> None:
        caller.validate()
        self.broker = broker
        self.caller = caller
        self.execution_domain = caller.execution_domain
        self.client_major = client_major
        self.client_minor = client_minor
        self._cancelled_jobs: set[int] = set()

    def negotiate(self) -> NegotiatedVersion:
        return negotiate_version(
            self.client_major,
            self.client_minor,
            self.broker.server_major,
            self.broker.server_minor,
        )

    def _enforce_surface(self, service: str, action: str) -> None:
        disp = classify_surface(service, action)
        if disp == "allowed_personal":
            return
        if disp == "admin_private":
            raise PersonalApiError(
                ErrorCode.ADMIN_SURFACE_PRIVATE,
                f"'{service}.{action}' is a private administrative surface; run it via the local OS owner console or admin policy path.",
                {"service": service, "action": action},
            )
        if disp == "protected_approval":
            raise PersonalApiError(
                ErrorCode.APPROVAL_REQUIRED,
                f"'{service}.{action}' requires ADR-0007 hardware-confirmed human approval in Aurora Forge or compositor Trusted System Prompt.",
                {"service": service, "action": action},
            )
        raise PersonalApiError(
            ErrorCode.SCHEMA_UNSUPPORTED,
            f"Action '{service}.{action}' is not exposed by rustic-personal-api-v1; call discover_actions to inspect supported actions.",
            {"service": service, "action": action},
        )

    def discover_actions(self, scope: str) -> list[dict[str, Any]]:
        self.negotiate()
        if scope == "global":
            raise PersonalApiError(
                ErrorCode.ADMIN_SURFACE_PRIVATE,
                "Global administrative discovery is private; pass a Workspace or Service scope.",
            )
        norm_scope = normalize_workspace_path(scope) if scope.startswith("/") else scope
        catalog = [
            ("jobs", "cancel", ACTION_WRITE),
            ("jobs", "poll", ACTION_READ),
            ("jobs", "start", ACTION_READ),
            ("pkg", "list", ACTION_READ),
            ("pkg", "install", ACTION_ADMIN),
            ("sys", "power_off", ACTION_ADMIN),
            ("vfs", "read", ACTION_READ),
            ("vfs", "write", ACTION_WRITE),
        ]
        visible: list[dict[str, Any]] = []
        for svc, act, req_mask in catalog:
            if not is_allowed_personal_action(svc, act):
                continue
            if (req_mask & (ACTION_ADMIN | ACTION_ROLLBACK)) != 0:
                continue
            target = norm_scope if svc == "vfs" else f"service:{svc}"
            try:
                self.broker.authorize(self.caller, target, req_mask)
                permitted = True
            except PersonalApiError as err:
                permitted = err.code == ErrorCode.APPROVAL_REQUIRED
            if permitted:
                visible.append(
                    {
                        "service": svc,
                        "action": act,
                        "required_action": req_mask,
                        "grants_authority": False,
                    }
                )
        visible.sort(key=lambda item: (item["service"], item["action"]))
        return visible

    def invoke(
        self,
        service: str,
        action: str,
        resource: str,
        params: dict[str, Any] | None = None,
        *,
        deadline_tick: int | None = None,
    ) -> dict[str, Any]:
        self._enforce_surface(service, action)
        negotiated = self.negotiate()
        if deadline_tick is not None and self.broker.tick >= deadline_tick:
            raise PersonalApiError(
                ErrorCode.DEADLINE_EXCEEDED,
                "Retry with a larger monotonic deadline or inspect partial job progress before restarting.",
                {"deadline_tick": deadline_tick, "now_tick": self.broker.tick},
            )
        args = params or {}
        if len(args) > MAX_PARAM_COUNT:
            raise PersonalApiError(
                ErrorCode.PAYLOAD_TOO_LARGE,
                "Parameter count exceeds MAX_PARAM_COUNT.",
            )
        encoded = json.dumps(args, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_PERSONAL_PAYLOAD_BYTES:
            raise PersonalApiError(
                ErrorCode.PAYLOAD_TOO_LARGE,
                "Reduce request payload to <= 16384 bytes or split into multiple scoped reads/writes.",
                {"actual_bytes": len(encoded), "max_bytes": MAX_PERSONAL_PAYLOAD_BYTES},
            )

        self.broker.tick += 1
        if (service, action) == ("vfs", "read"):
            path = normalize_workspace_path(str(args.get("path", resource)))
            self.broker.authorize(self.caller, path, ACTION_READ)
            if path not in self.broker.files:
                raise PersonalApiError(ErrorCode.NOT_FOUND, f"file not found: {path}")
            seq = self.broker.record_audit(self.caller, service, action, path, "allowed")
            return {
                "schema": PERSONAL_API_SCHEMA,
                "ok": True,
                "execution_domain": self.execution_domain,
                "caller": self.caller.to_dict(),
                "negotiated": negotiated.to_dict(),
                "audit_seq": seq,
                "payload": {"content": self.broker.files[path]},
            }

        if (service, action) == ("vfs", "write"):
            path = normalize_workspace_path(str(args.get("path", resource)))
            content = args.get("content")
            if not isinstance(content, str):
                raise PersonalApiError(
                    ErrorCode.INVALID_PARAMETER, "vfs.write requires UTF-8 string 'content'"
                )
            self.broker.authorize(self.caller, path, ACTION_WRITE)
            self.broker.files[path] = content
            self.broker.write_count += 1
            seq = self.broker.record_audit(self.caller, service, action, path, "allowed")
            return {
                "schema": PERSONAL_API_SCHEMA,
                "ok": True,
                "execution_domain": self.execution_domain,
                "caller": self.caller.to_dict(),
                "negotiated": negotiated.to_dict(),
                "audit_seq": seq,
                "payload": {"bytes_written": len(content.encode("utf-8"))},
            }

        raise PersonalApiError(
            ErrorCode.SCHEMA_UNSUPPORTED,
            f"Action '{service}.{action}' is not registered on this host fixture.",
            {"service": service, "action": action},
        )

    def invoke_scoped(
        self,
        handle: ScopedHandle,
        service: str,
        action: str,
        target_path: str,
        params: dict[str, Any] | None = None,
        *,
        deadline_tick: int | None = None,
    ) -> dict[str, Any]:
        self._enforce_surface(service, action)
        canonical = handle.resolve_path(target_path)
        required_mask = ACTION_READ if action == "read" else ACTION_WRITE
        handle.permits(required_mask)
        merged = dict(params or {})
        merged.setdefault("path", canonical)
        if handle.mission_id is not None:
            merged.setdefault("mission_id", handle.mission_id)
        return self.invoke(service, action, canonical, merged, deadline_tick=deadline_tick)

    def start_job(
        self,
        service: str,
        action: str,
        resource: str,
        *,
        deadline_tick: int | None = None,
    ) -> JobHandle:
        self._enforce_surface(service, action)
        self.negotiate()
        if deadline_tick is not None and self.broker.tick >= deadline_tick:
            raise PersonalApiError(ErrorCode.DEADLINE_EXCEEDED, "Job deadline already expired.")
        self.broker.authorize(self.caller, "service:jobs", ACTION_READ)
        self.broker.tick += 1
        job_id = self.broker._next_job_id
        self.broker._next_job_id += 1
        self.broker.jobs[job_id] = {
            "owner_pid": self.caller.subject_pid,
            "service": service,
            "action": action,
            "resource": resource,
            "state": JobState.PENDING,
            "percent": 0,
            "phase": "queued",
            "message": "job accepted",
            "poll_count": 0,
            "deadline_tick": deadline_tick,
        }
        self.broker.record_audit(self.caller, "jobs", "start", resource, "allowed")
        return JobHandle(
            job_id=job_id,
            service=service,
            action=action,
            resource=resource,
            owner_pid=self.caller.subject_pid,
            deadline_tick=deadline_tick,
        )

    def poll_progress(self, handle: JobHandle) -> ProgressEvent:
        self.negotiate()
        if handle.owner_pid != self.caller.subject_pid:
            raise PersonalApiError(
                ErrorCode.ACCESS_DENIED,
                "JobHandle belongs to a different authenticated caller PID.",
            )
        if handle.job_id in self._cancelled_jobs:
            raise PersonalApiError(
                ErrorCode.CANCELLED,
                "Job was cancelled explicitly; start a new job if the operation is still needed.",
                {"job_id": handle.job_id},
            )
        if handle.deadline_tick is not None and self.broker.tick >= handle.deadline_tick:
            raise PersonalApiError(
                ErrorCode.DEADLINE_EXCEEDED,
                "Retry with a larger monotonic deadline or inspect partial job progress before restarting.",
                {"job_id": handle.job_id, "deadline_tick": handle.deadline_tick},
            )
        self.broker.tick += 1
        job = self.broker.jobs.get(handle.job_id)
        if job is None:
            raise PersonalApiError(ErrorCode.NOT_FOUND, f"unknown job_id={handle.job_id}")
        if job["state"] == JobState.CANCELLED:
            self._cancelled_jobs.add(handle.job_id)
            raise PersonalApiError(
                ErrorCode.CANCELLED,
                "Job was cancelled explicitly; start a new job if the operation is still needed.",
                {"job_id": handle.job_id},
            )
        job["poll_count"] += 1
        if job["poll_count"] == 1:
            job["state"] = JobState.RUNNING
            job["percent"] = 45
            job["phase"] = "reading"
            job["message"] = f"processing {job['service']}.{job['action']} on {job['resource']}"
        else:
            job["state"] = JobState.COMPLETED
            job["percent"] = 100
            job["phase"] = "completed"
            job["message"] = "summary artifact ready"
        seq = self.broker.record_audit(self.caller, "jobs", "poll", handle.resource, "allowed")
        return ProgressEvent(
            job_id=handle.job_id,
            state=job["state"],
            percent=job["percent"],
            phase=job["phase"],
            message=job["message"],
            audit_seq=seq,
        )

    def cancel_job(self, handle: JobHandle) -> ProgressEvent:
        self.negotiate()
        if handle.owner_pid != self.caller.subject_pid:
            raise PersonalApiError(
                ErrorCode.ACCESS_DENIED,
                "JobHandle belongs to a different authenticated caller PID.",
            )
        self.broker.tick += 1
        job = self.broker.jobs.get(handle.job_id)
        if job is None:
            raise PersonalApiError(ErrorCode.NOT_FOUND, f"unknown job_id={handle.job_id}")
        job["state"] = JobState.CANCELLED
        job["phase"] = "cancelled"
        job["message"] = "cancelled by caller"
        self._cancelled_jobs.add(handle.job_id)
        seq = self.broker.record_audit(self.caller, "jobs", "cancel", handle.resource, "allowed")
        return ProgressEvent(
            job_id=handle.job_id,
            state=JobState.CANCELLED,
            percent=job["percent"],
            phase=job["phase"],
            message=job["message"],
            audit_seq=seq,
        )


def format_workspace_summary_markdown(
    title: str,
    mission_branch: str,
    entries: list[dict[str, Any]],
) -> str:
    """Produces byte-identical markdown matching Rust `format_workspace_summary_markdown`."""
    total_bytes = sum(int(e["bytes"]) for e in entries)
    total_lines = sum(int(e["lines"]) for e in entries)
    lines = [
        f"# {title}",
        "",
        f"- Schema: `{PERSONAL_API_SCHEMA}`",
        f"- Mission Branch: `{mission_branch}`",
        f"- Files Summarized: {len(entries)}",
        f"- Total Bytes Read: {total_bytes}",
        f"- Total Lines Read: {total_lines}",
        "",
        "## Source Files",
    ]
    for idx, entry in enumerate(entries, start=1):
        lines.extend(
            [
                "",
                f"### {idx}. `{entry['path']}`",
                f"- Bytes: {entry['bytes']}",
                f"- Lines: {entry['lines']}",
                f"- Excerpt: {entry['excerpt']}",
            ]
        )
    return "\n".join(lines) + "\n"


def manual_workspace_summary_plan(
    mission_branch: str,
    source_files: list[str],
    output_path: str,
) -> dict[str, Any]:
    steps = [f"mission open --branch {mission_branch}"]
    for src in sorted(source_files):
        steps.append(f"vfs read {src}")
    steps.append(f"edit {output_path}  # write deterministic markdown summary inside mission branch")
    steps.append(f"mission diff {mission_branch} && mission submit {mission_branch}")
    return {
        "steps": steps,
        "output_path": output_path,
        "requires_ai": False,
    }


def run_workspace_summary_workflow(
    client: PersonalApiClient,
    read_handle: ScopedHandle,
    branch_handle: ScopedHandle,
    *,
    mission_branch: str,
    title: str,
    source_files: list[str],
    output_path: str,
    deadline_tick: int | None = None,
) -> dict[str, Any]:
    """Runs the canonical `#338` tutorial workflow matching Rust `run_workspace_summary_workflow`."""
    if not title.strip():
        raise PersonalApiError(ErrorCode.INVALID_PARAMETER, "summary title must be non-empty")
    if not source_files:
        raise PersonalApiError(
            ErrorCode.INVALID_PARAMETER, "at least one source file is required"
        )
    norm_branch = normalize_workspace_path(mission_branch)
    norm_output = branch_handle.resolve_path(output_path)
    canonical_sources = sorted({read_handle.resolve_path(p) for p in source_files})

    entries: list[dict[str, Any]] = []
    for path in canonical_sources:
        res = client.invoke_scoped(
            read_handle, "vfs", "read", path, {}, deadline_tick=deadline_tick
        )
        content = res["payload"]["content"]
        normalized = content.replace("\r\n", "\n")
        line_list = normalized.splitlines()
        excerpt = next((ln.strip() for ln in line_list if ln.strip()), "(empty)")
        entries.append(
            {
                "path": path,
                "bytes": len(content.encode("utf-8")),
                "lines": len(line_list),
                "excerpt": excerpt,
            }
        )

    summary_md = format_workspace_summary_markdown(title.strip(), norm_branch, entries)
    write_res = client.invoke_scoped(
        branch_handle,
        "vfs",
        "write",
        norm_output,
        {"content": summary_md},
        deadline_tick=deadline_tick,
    )
    return {
        "schema": PERSONAL_API_SCHEMA,
        "execution_domain": client.execution_domain,
        "output_path": norm_output,
        "summary_markdown": summary_md,
        "files_read": entries,
        "total_bytes_read": sum(e["bytes"] for e in entries),
        "total_lines_read": sum(e["lines"] for e in entries),
        "write_audit_seq": write_res["audit_seq"],
        "caller": client.caller.to_dict(),
        "manual_equivalent": manual_workspace_summary_plan(
            norm_branch, canonical_sources, norm_output
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_neg = sub.add_parser("negotiate", help="Negotiate Personal API v1 version compatibility")
    p_neg.add_argument("--client-major", type=int, default=1)
    p_neg.add_argument("--client-minor", type=int, default=0)
    p_neg.add_argument("--server-major", type=int, default=1)
    p_neg.add_argument("--server-minor", type=int, default=0)

    p_sum = sub.add_parser(
        "summarize-fixture",
        help="Run the canonical Notes/Summary mission-branch tutorial fixture",
    )
    p_sum.add_argument("--pid", type=int, default=43)
    p_sum.add_argument("--principal", default="host-python-cli")
    p_sum.add_argument("--binding", default="host_python_adapter")
    p_sum.add_argument("--raw-markdown", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "negotiate":
            ver = negotiate_version(
                args.client_major, args.client_minor, args.server_major, args.server_minor
            )
            print(
                json.dumps(
                    {
                        "schema": PERSONAL_API_SCHEMA,
                        "execution_domain": EXECUTION_DOMAIN,
                        "ok": True,
                        **ver.to_dict(),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0

        if args.cmd == "summarize-fixture":
            broker = HostFixtureBroker.notes_tutorial_fixture()
            broker.issue_grant(args.pid, "/work/notes", ACTION_READ, expires_tick=5000)
            broker.issue_grant(
                args.pid,
                "/missions/notes-summary-1",
                ACTION_READ | ACTION_WRITE | ACTION_CREATE,
                expires_tick=5000,
            )
            caller = CallerIdentity(args.pid, args.principal, args.binding)
            client = PersonalApiClient(broker, caller)
            read_h = ScopedHandle.open("/work/notes", ACTION_READ)
            branch_h = ScopedHandle.open(
                "/missions/notes-summary-1", ACTION_WRITE | ACTION_CREATE, mission_id=7
            )
            report = run_workspace_summary_workflow(
                client,
                read_h,
                branch_h,
                mission_branch="/missions/notes-summary-1",
                title="Weekly Notes Summary",
                source_files=["/work/notes/standup.md", "/work/notes/roadmap.md"],
                output_path="/missions/notes-summary-1/summary.md",
            )
            if args.raw_markdown:
                sys.stdout.write(report["summary_markdown"])
            else:
                print(json.dumps(report, indent=2, sort_keys=True))
            return 0
    except PersonalApiError as err:
        print(json.dumps(err.to_envelope(), indent=2, sort_keys=True), file=sys.stderr)
        return int(err.code)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
