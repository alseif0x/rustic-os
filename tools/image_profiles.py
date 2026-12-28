# SPDX-License-Identifier: Apache-2.0
"""Declarative RusticOS image profiles, SBOM/dependency/absence auditor, and secret scanner.

Implements Wave 0 / M113 (Issue #317 Clean Edition + Bootstrap #346 profile foundation)
with zero third-party dependencies (Python 3.11+ stdlib only).
"""

from collections import deque
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import application  # noqa: E402
from boot_support.scenarios import MODES as BOOT_MODES  # noqa: E402

ROOT = TOOLS_DIR.parent
PROFILES_DIR = ROOT / "profiles"

PROFILE_SCHEMA = 1
PROFILE_FORMAT = "rustic-image-profile-v1"
EDITION_CONF_FORMAT = "rustic-edition-v1"
INVENTORY_FORMAT = "rustic-image-inventory-v1"
MAX_PROFILE_BYTES = 65536

SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
CRATE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
BINARY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SERVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")

REQUIRED_SECTIONS = frozenset(
    {"metadata", "features", "policy", "components", "prohibitions", "hardware"}
)
METADATA_KEYS = frozenset(
    {
        "schema",
        "format",
        "id",
        "name",
        "description",
        "arch",
        "base_mode",
        "license_allowlist",
    }
)
FEATURE_KEYS = frozenset(
    {
        "ui",
        "ai_local",
        "llm_bridge",
        "mcp",
        "assistant",
        "guest_agent",
        "dev_tools",
    }
)
AI_FEATURE_KEYS = ("ai_local", "llm_bridge", "mcp", "assistant", "guest_agent")
POLICY_KEYS = frozenset(
    {
        "allow_ai_reinstall_on_upgrade",
        "require_offline_capable",
        "allow_telemetry",
    }
)
COMPONENT_KEYS = frozenset({"native_apps", "standalone_apps"})
PROHIBITION_KEYS = frozenset(
    {"forbidden_crates", "forbidden_binaries", "forbidden_services"}
)
HARDWARE_REQUIRED_KEYS = frozenset({"min_ram_mib", "firmware"})
HARDWARE_OPTIONAL_KEYS = frozenset({"priority_drivers"})
HARDWARE_ALL_KEYS = HARDWARE_REQUIRED_KEYS | HARDWARE_OPTIONAL_KEYS

REQUIRED_BOOT_CORE_NATIVE_APPS = (
    "sdk-probe",
    "supervisor",
    "shell",
    "vfs-srv",
    "rbus-broker",
)
NATIVE_APP_NAMES = frozenset(name for name, _ in application.NATIVE_APPS)
STANDALONE_APP_NAMES = frozenset(application.STANDALONE_APPS)

APPROVED_SPDX_LICENSES = frozenset(
    {
        "Apache-2.0",
        "MIT",
        "MIT OR Apache-2.0",
        "Apache-2.0 OR MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Zlib",
        "Unicode-3.0",
    }
)

# Secret scanner patterns.
PRIVATE_KEY_PEM_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
SSH_HOST_KEY_RE = re.compile(r"^ssh_host_.*_key$")
FORBIDDEN_KEY_FILENAMES = frozenset({"db.key", "id_rsa", "id_ed25519", "id_ecdsa"})
FORBIDDEN_KEY_SUFFIXES = (".key", ".p12", ".pfx", ".jks")
PUBLIC_CERT_FILENAMES = frozenset({"ca.der", "ca-bundle.pem"})
PUBLIC_CERT_SUFFIXES = (".crt", ".cer", ".pub")
SECRET_TOKEN_PATTERNS = (
    ("RUSTIC_SECRET", re.compile(rb"(?:^|[^A-Za-z0-9_])RUSTIC_SECRET\s*=")),
    ("API_KEY", re.compile(rb"(?:^|[^A-Za-z0-9_])API_KEY\s*=")),
    ("AWS_SECRET", re.compile(rb"(?:^|[^A-Za-z0-9_])AWS_SECRET(?:_ACCESS_KEY)?\s*=")),
    ("OPENAI_API_KEY", re.compile(rb"(?:^|[^A-Za-z0-9_])OPENAI_API_KEY\s*=")),
    ("ANTHROPIC_API_KEY", re.compile(rb"(?:^|[^A-Za-z0-9_])ANTHROPIC_API_KEY\s*=")),
    ("PRIVATE_KEY_ASSIGN", re.compile(rb"(?:^|[^A-Za-z0-9_])PRIVATE_KEY\s*=")),
)

CARGO_TREE_LINE_RE = re.compile(r"^(\d+)([A-Za-z0-9_-]+)\s+v")


class ProfileValidationError(ValueError):
    """Raised when a declarative image profile violates schema or fail-closed policy."""


class ProfileAuditError(ValueError):
    """Raised when a staged image, binary, dependency graph, or upgrade fails profile audit."""


class SecretScanError(ProfileAuditError):
    """Raised when secret material (keys, vault payloads, tokens) is found in image staging."""


def standalone_binary_relpath(app_name: str) -> str:
    """Map a `STANDALONE_APPS` crate short name to its staged rootfs path."""
    if app_name == "linux-compat":
        return "bin/linux-run.elf"
    if app_name == "ld-rustic":
        return "lib/ld-rustic.so"
    return f"bin/{app_name}.elf"


def native_output_dir(profile: "ImageProfile", target_dir: Path) -> Path:
    """Isolated per-profile native ELF directory (`target/native-<profile.id>`)."""
    return Path(target_dir) / f"native-{profile.id}"


@dataclass(frozen=True)
class ImageProfile:
    """Validated immutable representation of a declarative RusticOS image profile."""

    schema: int
    format: str
    id: str
    name: str
    description: str
    arch: str
    base_mode: str
    license_allowlist: tuple[str, ...]
    features: dict[str, bool]
    policy: dict[str, bool]
    native_apps: tuple[str, ...]
    standalone_apps: tuple[str, ...]
    forbidden_crates: tuple[str, ...]
    forbidden_binaries: tuple[str, ...]
    forbidden_services: tuple[str, ...]
    min_ram_mib: int
    firmware: str
    priority_drivers: tuple[str, ...] = ()
    source_path: Path | None = None

    @property
    def is_clean_edition(self) -> bool:
        """True when all 5 AI/agent/MCP features are compiled and staged off."""
        return not any(self.features[key] for key in AI_FEATURE_KEYS)

    @property
    def ai_ui_enabled(self) -> bool:
        """True when compositor/launcher should compile Copilot UI entry points."""
        return bool(self.features["assistant"])

    @property
    def is_example(self) -> bool:
        if self.source_path is None:
            return False
        return "examples" in self.source_path.parts

    def canonical_document(self) -> dict:
        """Return deterministic canonical dictionary used for hashing and serialization."""
        hardware = {
            "min_ram_mib": self.min_ram_mib,
            "firmware": self.firmware,
        }
        if self.priority_drivers:
            hardware["priority_drivers"] = list(self.priority_drivers)
        return {
            "metadata": {
                "schema": self.schema,
                "format": self.format,
                "id": self.id,
                "name": self.name,
                "description": self.description,
                "arch": self.arch,
                "base_mode": self.base_mode,
                "license_allowlist": list(self.license_allowlist),
            },
            "features": {key: bool(self.features[key]) for key in sorted(FEATURE_KEYS)},
            "policy": {key: bool(self.policy[key]) for key in sorted(POLICY_KEYS)},
            "components": {
                "native_apps": list(self.native_apps),
                "standalone_apps": list(self.standalone_apps),
            },
            "prohibitions": {
                "forbidden_crates": list(self.forbidden_crates),
                "forbidden_binaries": list(self.forbidden_binaries),
                "forbidden_services": list(self.forbidden_services),
            },
            "hardware": hardware,
        }

    def to_summary_dict(self) -> dict:
        """Compact summary for CLI tables/JSON listings."""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "kind": "example" if self.is_example else "official",
            "arch": self.arch,
            "base_mode": self.base_mode,
            "clean_edition": self.is_clean_edition,
            "recipe_sha256": profile_recipe_sha256(self),
            "features": dict(self.features),
            "policy": dict(self.policy),
            "native_app_count": len(self.native_apps),
            "standalone_app_count": len(self.standalone_apps),
            "min_ram_mib": self.min_ram_mib,
            "source_path": str(self.source_path) if self.source_path else None,
        }


def _check_unique_str_list(value, field_name: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ProfileValidationError(f"{field_name} must be a list of strings")
    if not allow_empty and not value:
        raise ProfileValidationError(f"{field_name} must not be empty")
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise ProfileValidationError(f"{field_name} entries must be non-empty strings")
        if item in seen:
            raise ProfileValidationError(f"duplicate entry {item!r} in {field_name}")
        seen.add(item)
        out.append(item)
    return tuple(out)


def _check_section_keys(
    section: object,
    section_name: str,
    required_keys: frozenset[str],
    optional_keys: frozenset[str] = frozenset(),
) -> dict:
    if not isinstance(section, dict):
        raise ProfileValidationError(f"[{section_name}] must be a table")
    present = set(section.keys())
    allowed = required_keys | optional_keys
    unknown = sorted(present - allowed)
    if unknown:
        raise ProfileValidationError(f"unknown key(s) in [{section_name}]: {', '.join(unknown)}")
    missing = sorted(required_keys - present)
    if missing:
        raise ProfileValidationError(f"missing key(s) in [{section_name}]: {', '.join(missing)}")
    return section


def validate_profile(doc: dict, root: Path = ROOT, source_path: Path | None = None) -> ImageProfile:
    """Strictly validate a parsed profile TOML document; fail closed on any error."""
    _ = root  # Reserved for future root-scoped checks; kept in public signature.
    if not isinstance(doc, dict):
        raise ProfileValidationError("profile document must be a TOML table")
    sections = set(doc.keys())
    unknown_sections = sorted(sections - REQUIRED_SECTIONS)
    if unknown_sections:
        raise ProfileValidationError(f"unknown profile section(s): {', '.join(unknown_sections)}")
    missing_sections = sorted(REQUIRED_SECTIONS - sections)
    if missing_sections:
        raise ProfileValidationError(f"missing profile section(s): {', '.join(missing_sections)}")

    meta = _check_section_keys(doc["metadata"], "metadata", METADATA_KEYS)
    features_raw = _check_section_keys(doc["features"], "features", FEATURE_KEYS)
    policy_raw = _check_section_keys(doc["policy"], "policy", POLICY_KEYS)
    comp = _check_section_keys(doc["components"], "components", COMPONENT_KEYS)
    prohib = _check_section_keys(doc["prohibitions"], "prohibitions", PROHIBITION_KEYS)
    hw = _check_section_keys(
        doc["hardware"], "hardware", HARDWARE_REQUIRED_KEYS, HARDWARE_OPTIONAL_KEYS
    )

    # [metadata]
    schema = meta["schema"]
    if type(schema) is not int or schema != PROFILE_SCHEMA:
        raise ProfileValidationError(f"unsupported profile schema: {schema!r} (expected {PROFILE_SCHEMA})")
    fmt = meta["format"]
    if fmt != PROFILE_FORMAT:
        raise ProfileValidationError(f"unsupported profile format: {fmt!r} (expected {PROFILE_FORMAT!r})")
    profile_id = meta["id"]
    if not isinstance(profile_id, str) or not SLUG_RE.fullmatch(profile_id):
        raise ProfileValidationError(f"invalid metadata.id: {profile_id!r}")
    for key in ("name", "description"):
        val = meta[key]
        if not isinstance(val, str) or not val.strip():
            raise ProfileValidationError(f"metadata.{key} must be a non-empty string")
    arch = meta["arch"]
    if arch != "x86_64":
        raise ProfileValidationError(f"unsupported metadata.arch: {arch!r}")
    base_mode = meta["base_mode"]
    if not isinstance(base_mode, str) or base_mode not in BOOT_MODES:
        raise ProfileValidationError(f"invalid metadata.base_mode: {base_mode!r}")
    license_allowlist = _check_unique_str_list(
        meta["license_allowlist"], "metadata.license_allowlist", allow_empty=False
    )
    unapproved_licenses = sorted(set(license_allowlist) - APPROVED_SPDX_LICENSES)
    if unapproved_licenses:
        raise ProfileValidationError(
            f"unapproved SPDX license(s) in metadata.license_allowlist: {', '.join(unapproved_licenses)}"
        )

    # [features]
    features: dict[str, bool] = {}
    for key in sorted(FEATURE_KEYS):
        val = features_raw[key]
        if type(val) is not bool:
            raise ProfileValidationError(f"features.{key} must be a boolean")
        features[key] = val

    # [policy]
    policy: dict[str, bool] = {}
    for key in sorted(POLICY_KEYS):
        val = policy_raw[key]
        if type(val) is not bool:
            raise ProfileValidationError(f"policy.{key} must be a boolean")
        policy[key] = val

    # [components]
    native_apps = _check_unique_str_list(
        comp["native_apps"], "components.native_apps", allow_empty=False
    )
    unknown_native = sorted(set(native_apps) - NATIVE_APP_NAMES)
    if unknown_native:
        raise ProfileValidationError(
            f"unknown app(s) in components.native_apps: {', '.join(unknown_native)}"
        )
    missing_core = [app for app in REQUIRED_BOOT_CORE_NATIVE_APPS if app not in native_apps]
    if missing_core:
        raise ProfileValidationError(
            f"components.native_apps missing required core service(s): {', '.join(missing_core)}"
        )

    standalone_apps = _check_unique_str_list(
        comp["standalone_apps"], "components.standalone_apps", allow_empty=True
    )
    unknown_standalone = sorted(set(standalone_apps) - STANDALONE_APP_NAMES)
    if unknown_standalone:
        raise ProfileValidationError(
            f"unknown app(s) in components.standalone_apps: {', '.join(unknown_standalone)}"
        )

    # [prohibitions]
    forbidden_crates = _check_unique_str_list(
        prohib["forbidden_crates"], "prohibitions.forbidden_crates", allow_empty=True
    )
    for crate in forbidden_crates:
        if not CRATE_NAME_RE.fullmatch(crate):
            raise ProfileValidationError(f"invalid crate name in forbidden_crates: {crate!r}")

    forbidden_binaries = _check_unique_str_list(
        prohib["forbidden_binaries"], "prohibitions.forbidden_binaries", allow_empty=True
    )
    for binary in forbidden_binaries:
        if not BINARY_NAME_RE.fullmatch(binary) or ".." in binary:
            raise ProfileValidationError(f"invalid binary name in forbidden_binaries: {binary!r}")

    forbidden_services = _check_unique_str_list(
        prohib["forbidden_services"], "prohibitions.forbidden_services", allow_empty=True
    )
    for service in forbidden_services:
        if not SERVICE_NAME_RE.fullmatch(service):
            raise ProfileValidationError(f"invalid service name in forbidden_services: {service!r}")

    # [hardware]
    min_ram_mib = hw["min_ram_mib"]
    if type(min_ram_mib) is not int or not (256 <= min_ram_mib <= 16384) or min_ram_mib % 256 != 0:
        raise ProfileValidationError(
            f"hardware.min_ram_mib must be a 256 MiB multiple in 256..=16384, got {min_ram_mib!r}"
        )
    firmware = hw["firmware"]
    if firmware != "uefi-x86_64":
        raise ProfileValidationError(f"unsupported hardware.firmware: {firmware!r}")
    priority_drivers: tuple[str, ...] = ()
    if "priority_drivers" in hw:
        priority_drivers = _check_unique_str_list(
            hw["priority_drivers"], "hardware.priority_drivers", allow_empty=True
        )
        missing_drv = sorted(set(priority_drivers) - set(native_apps))
        if missing_drv:
            raise ProfileValidationError(
                f"hardware.priority_drivers not included in components.native_apps: {', '.join(missing_drv)}"
            )

    # Cross-field fail-closed contradiction checks.
    if not features["ai_local"]:
        if "rustic-ai-local" not in forbidden_crates:
            raise ProfileValidationError(
                "contradictory profile: features.ai_local=false requires 'rustic-ai-local' in prohibitions.forbidden_crates"
            )
        if "ai" not in forbidden_services:
            raise ProfileValidationError(
                "contradictory profile: features.ai_local=false requires 'ai' in prohibitions.forbidden_services"
            )
    else:
        if "rustic-ai-local" in forbidden_crates:
            raise ProfileValidationError(
                "contradictory profile: features.ai_local=true conflicts with 'rustic-ai-local' in forbidden_crates"
            )
        if "ai" in forbidden_services:
            raise ProfileValidationError(
                "contradictory profile: features.ai_local=true conflicts with 'ai' in forbidden_services"
            )

    if not features["llm_bridge"]:
        if "llm" not in forbidden_services:
            raise ProfileValidationError(
                "contradictory profile: features.llm_bridge=false requires 'llm' in prohibitions.forbidden_services"
            )
    elif "llm" in forbidden_services:
        raise ProfileValidationError(
            "contradictory profile: features.llm_bridge=true conflicts with 'llm' in forbidden_services"
        )

    if not features["mcp"]:
        if "mcp-adapter" in native_apps:
            raise ProfileValidationError(
                "contradictory profile: features.mcp=false forbids 'mcp-adapter' in components.native_apps"
            )
        if "mcp-adapter.elf" not in forbidden_binaries:
            raise ProfileValidationError(
                "contradictory profile: features.mcp=false requires 'mcp-adapter.elf' in prohibitions.forbidden_binaries"
            )
    else:
        if "mcp-adapter" not in native_apps:
            raise ProfileValidationError(
                "contradictory profile: features.mcp=true requires 'mcp-adapter' in components.native_apps"
            )
        if "mcp-adapter.elf" in forbidden_binaries:
            raise ProfileValidationError(
                "contradictory profile: features.mcp=true conflicts with 'mcp-adapter.elf' in forbidden_binaries"
            )

    if not features["assistant"]:
        if "assistant" in standalone_apps:
            raise ProfileValidationError(
                "contradictory profile: features.assistant=false forbids 'assistant' in components.standalone_apps"
            )
        if "assistant.elf" not in forbidden_binaries:
            raise ProfileValidationError(
                "contradictory profile: features.assistant=false requires 'assistant.elf' in prohibitions.forbidden_binaries"
            )
    else:
        if "assistant" not in standalone_apps:
            raise ProfileValidationError(
                "contradictory profile: features.assistant=true requires 'assistant' in components.standalone_apps"
            )
        if "assistant.elf" in forbidden_binaries:
            raise ProfileValidationError(
                "contradictory profile: features.assistant=true conflicts with 'assistant.elf' in forbidden_binaries"
            )

    if not features["guest_agent"]:
        if "guest-agent" in standalone_apps:
            raise ProfileValidationError(
                "contradictory profile: features.guest_agent=false forbids 'guest-agent' in components.standalone_apps"
            )
        if "guest-agent.elf" not in forbidden_binaries:
            raise ProfileValidationError(
                "contradictory profile: features.guest_agent=false requires 'guest-agent.elf' in prohibitions.forbidden_binaries"
            )
    else:
        if "guest-agent" not in standalone_apps:
            raise ProfileValidationError(
                "contradictory profile: features.guest_agent=true requires 'guest-agent' in components.standalone_apps"
            )
        if "guest-agent.elf" in forbidden_binaries:
            raise ProfileValidationError(
                "contradictory profile: features.guest_agent=true conflicts with 'guest-agent.elf' in forbidden_binaries"
            )

    if features["ui"]:
        if "compositor" not in native_apps:
            raise ProfileValidationError(
                "contradictory profile: features.ui=true requires 'compositor' in components.native_apps"
            )
    else:
        if "compositor" in native_apps:
            raise ProfileValidationError(
                "contradictory profile: features.ui=false forbids 'compositor' in components.native_apps"
            )
        for gui_app in ("install-gui", "login-gui"):
            if gui_app in standalone_apps:
                raise ProfileValidationError(
                    f"contradictory profile: features.ui=false forbids {gui_app!r} in components.standalone_apps"
                )
        if base_mode == "desktop":
            raise ProfileValidationError(
                "contradictory profile: features.ui=false cannot use metadata.base_mode='desktop'"
            )

    # Ensure no included component maps to a forbidden binary.
    forbidden_bin_set = set(forbidden_binaries)
    for app in native_apps:
        if f"{app}.elf" in forbidden_bin_set:
            raise ProfileValidationError(
                f"contradictory profile: native app {app!r} conflicts with forbidden_binaries"
            )
    for app in standalone_apps:
        staged_name = Path(standalone_binary_relpath(app)).name
        if f"{app}.elf" in forbidden_bin_set or staged_name in forbidden_bin_set:
            raise ProfileValidationError(
                f"contradictory profile: standalone app {app!r} conflicts with forbidden_binaries"
            )

    # 0% AI profiles must never silently permit AI reinstall on upgrade.
    if not any(features[k] for k in AI_FEATURE_KEYS) and policy["allow_ai_reinstall_on_upgrade"]:
        raise ProfileValidationError(
            "contradictory profile: 0% AI profile cannot set policy.allow_ai_reinstall_on_upgrade=true"
        )

    return ImageProfile(
        schema=schema,
        format=fmt,
        id=profile_id,
        name=meta["name"],
        description=meta["description"],
        arch=arch,
        base_mode=base_mode,
        license_allowlist=license_allowlist,
        features=features,
        policy=policy,
        native_apps=native_apps,
        standalone_apps=standalone_apps,
        forbidden_crates=forbidden_crates,
        forbidden_binaries=forbidden_binaries,
        forbidden_services=forbidden_services,
        min_ram_mib=min_ram_mib,
        firmware=firmware,
        priority_drivers=priority_drivers,
        source_path=source_path,
    )


def _resolve_profile_path(profile_spec: str | Path, root: Path = ROOT) -> Path:
    if isinstance(profile_spec, Path):
        raw_str = str(profile_spec)
    elif isinstance(profile_spec, str):
        raw_str = profile_spec
    else:
        raise ProfileValidationError(f"profile specification must be a string or Path, got {type(profile_spec).__name__}")

    if not raw_str or "\x00" in raw_str:
        raise ProfileValidationError("empty or NUL-containing profile specification")

    raw_path = Path(raw_str)
    if ".." in raw_path.parts:
        raise ProfileValidationError(f"path traversal rejected in profile spec: {raw_str!r}")

    profiles_root = (Path(root) / "profiles").resolve()

    # 1. Named profile slug lookup (`desktop`, `core`, `server`, `music-studio`).
    if isinstance(profile_spec, str) and SLUG_RE.fullmatch(raw_str):
        candidates = (
            profiles_root / f"{raw_str}.toml",
            profiles_root / "examples" / f"{raw_str}.toml",
        )
        for candidate in candidates:
            if candidate.is_file():
                resolved = candidate.resolve()
                if not resolved.is_relative_to(profiles_root):
                    raise ProfileValidationError(f"profile path escapes profiles root: {raw_str!r}")
                return resolved
        raise FileNotFoundError(f"unknown image profile {raw_str!r} under {profiles_root}")

    # 2. `examples/<slug>` shorthand under `profiles/`.
    if isinstance(profile_spec, str) and re.fullmatch(r"examples/[a-z][a-z0-9-]{0,31}", raw_str):
        candidate = profiles_root / f"{raw_str}.toml"
        if candidate.is_file():
            resolved = candidate.resolve()
            if not resolved.is_relative_to(profiles_root):
                raise ProfileValidationError(f"profile path escapes profiles root: {raw_str!r}")
            return resolved
        raise FileNotFoundError(f"unknown example image profile {raw_str!r}")

    # 3. Explicit `.toml` file path (must end with `.toml` and contain no `..`).
    if not raw_str.endswith(".toml"):
        raise ProfileValidationError(f"invalid profile specification (expected profile id or .toml path): {raw_str!r}")

    if raw_path.is_absolute():
        resolved = raw_path.resolve()
    else:
        under_root = (Path(root) / raw_path)
        resolved = under_root.resolve() if under_root.is_file() else raw_path.resolve()

    if not resolved.is_file():
        raise FileNotFoundError(f"profile file not found: {resolved}")
    return resolved


def load_profile(profile_spec: "ImageProfile | str | Path", root: Path = ROOT) -> ImageProfile:
    """Load and strictly validate an image profile by name or `.toml` file path."""
    if isinstance(profile_spec, ImageProfile):
        return profile_spec
    path = _resolve_profile_path(profile_spec, root=root)
    if path.stat().st_size > MAX_PROFILE_BYTES:
        raise ProfileValidationError(f"profile file exceeds {MAX_PROFILE_BYTES} bytes: {path}")
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ProfileValidationError(f"failed to parse profile TOML {path}: {exc}") from exc
    return validate_profile(doc, root=root, source_path=path)


def list_profiles(root: Path = ROOT, *, include_examples: bool = True) -> list[ImageProfile]:
    """Discover, load, and validate all official (and optionally example) image profiles."""
    profiles_root = Path(root) / "profiles"
    paths: list[Path] = []
    if profiles_root.is_dir():
        paths.extend(sorted(profiles_root.glob("*.toml")))
        examples_dir = profiles_root / "examples"
        if include_examples and examples_dir.is_dir():
            paths.extend(sorted(examples_dir.glob("*.toml")))
    loaded: list[ImageProfile] = []
    seen_ids: set[str] = set()
    for path in paths:
        profile = load_profile(path, root=root)
        if profile.id in seen_ids:
            raise ProfileValidationError(f"duplicate profile id {profile.id!r} at {path}")
        seen_ids.add(profile.id)
        loaded.append(profile)
    return loaded


def profile_recipe_sha256(profile: ImageProfile) -> str:
    """Deterministic SHA-256 hex digest of a profile's canonical JSON recipe."""
    canonical = json.dumps(
        profile.canonical_document(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def render_edition_conf(profile: ImageProfile) -> str:
    """Render `/etc/sys/edition.conf` matching `apps/rbus-broker/src/edition.rs`."""
    flag = lambda b: "1" if b else "0"  # noqa: E731
    lines = [
        f"format={EDITION_CONF_FORMAT}",
        f"profile={profile.id}",
        f"ai_local={flag(profile.features['ai_local'])}",
        f"llm_bridge={flag(profile.features['llm_bridge'])}",
        f"mcp={flag(profile.features['mcp'])}",
        f"assistant={flag(profile.features['assistant'])}",
        f"guest_agent={flag(profile.features['guest_agent'])}",
        f"allow_ai_reinstall_on_upgrade={flag(profile.policy['allow_ai_reinstall_on_upgrade'])}",
        f"recipe_sha256={profile_recipe_sha256(profile)}",
    ]
    return "\n".join(lines) + "\n"


def parse_edition_conf(text: str) -> dict[str, str]:
    """Parse `/etc/sys/edition.conf` `key=value` text fail-closed."""
    parsed: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ProfileAuditError(f"malformed edition.conf line: {raw_line!r}")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key or key in parsed:
            raise ProfileAuditError(f"invalid or duplicate edition.conf key: {key!r}")
        parsed[key] = val
    if parsed.get("format") != EDITION_CONF_FORMAT:
        raise ProfileAuditError(
            f"invalid edition.conf format: {parsed.get('format')!r} (expected {EDITION_CONF_FORMAT!r})"
        )
    return parsed


def cargo_build_args_for(profile: ImageProfile, crate_name: str) -> tuple[bool, list[str]]:
    """Return `(no_default_features, features)` per the M113 Cargo feature contract."""
    pkg = crate_name if crate_name.startswith("rustic-") else f"rustic-{crate_name}"
    if pkg == "rustic-kernel":
        if profile.features["mcp"]:
            return (False, ["boot-image", "mcp-adapter"])
        return (True, ["boot-image"])
    if pkg == "rustic-rbus-broker":
        features = ["native"]
        if profile.features["ai_local"]:
            features.append("ai-local")
        if profile.features["llm_bridge"]:
            features.append("llm-bridge")
        return (True, features)
    if pkg == "rustic-supervisor":
        features = ["native"]
        if profile.features["mcp"]:
            features.append("mcp-adapter")
        if profile.features["assistant"]:
            features.append("assistant")
        return (True, features)
    if pkg in ("rustic-compositor", "rustic-launcher"):
        features = ["native"]
        if profile.ai_ui_enabled:
            features.append("ai-ui")
        return (True, features)
    return (False, ["native"])


def cargo_feature_cli_flags(no_default_features: bool, features: list[str]) -> list[str]:
    """Format `(no_default_features, features)` as Cargo CLI arguments."""
    args: list[str] = []
    if no_default_features:
        args.append("--no-default-features")
    if features:
        args.extend(["--features", ",".join(features)])
    return args


def check_dependency_graph(
    profile: ImageProfile,
    package_graph: dict[str, list[str] | tuple[str, ...]],
    roots: list[str] | tuple[str, ...] | None = None,
) -> dict:
    """Pure BFS graph traversal detecting exact shortest transitive paths to `forbidden_crates`."""
    resolved_roots = list(roots) if roots is not None else sorted(package_graph.keys())
    forbidden = set(profile.forbidden_crates)
    all_reachable: set[str] = set()
    best_by_pair: dict[tuple[str, str], list[str]] = {}

    for root in resolved_roots:
        visited: set[str] = {root}
        queue: deque[tuple[str, list[str]]] = deque([(root, [root])])
        while queue:
            node, path = queue.popleft()
            all_reachable.add(node)
            if node in forbidden:
                key = (root, node)
                if key not in best_by_pair or len(path) < len(best_by_pair[key]):
                    best_by_pair[key] = path
            for dep in package_graph.get(node, ()):
                if dep not in visited:
                    visited.add(dep)
                    queue.append((dep, path + [dep]))

    violations = [
        {
            "crate": crate,
            "root": root,
            "path": path,
            "chain": " -> ".join(path),
        }
        for (root, crate), path in sorted(
            best_by_pair.items(), key=lambda item: (item[0][1], len(item[1]), item[1])
        )
    ]
    return {
        "ok": len(violations) == 0,
        "roots": resolved_roots,
        "forbidden_crates": list(profile.forbidden_crates),
        "reachable_crates": sorted(all_reachable),
        "violations": violations,
    }


def parse_cargo_tree_depth(output: str) -> tuple[list[str], dict[str, list[str]]]:
    """Parse `cargo tree --edges normal --prefix depth` into `(roots, {pkg: [deps]})`."""
    roots: list[str] = []
    graph: dict[str, list[str]] = {}
    stack: dict[int, str] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = CARGO_TREE_LINE_RE.match(line)
        if not match:
            continue
        depth = int(match.group(1))
        pkg = match.group(2)
        graph.setdefault(pkg, [])
        if depth == 0:
            if pkg not in roots:
                roots.append(pkg)
            stack = {0: pkg}
        else:
            parent = stack.get(depth - 1)
            if parent is not None and pkg not in graph[parent]:
                graph[parent].append(pkg)
            stack[depth] = pkg
            for stale_depth in [d for d in stack if d > depth]:
                del stack[stale_depth]
    return roots, graph


def _cargo_env(env: dict[str, str] | None = None) -> dict[str, str]:
    merged = (os.environ if env is None else env).copy()
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    current_path = merged.get("PATH", "")
    if cargo_bin not in current_path.split(os.pathsep) and (Path(cargo_bin) / "cargo").is_file():
        merged["PATH"] = f"{cargo_bin}{os.pathsep}{current_path}" if current_path else cargo_bin
    return merged


def audit_cargo_dependencies(
    profile: ImageProfile,
    root: Path = ROOT,
    env: dict[str, str] | None = None,
) -> dict:
    """Audit live `cargo tree` dependency graphs + `cargo metadata` SPDX licenses for a profile."""
    run_env = _cargo_env(env)
    packages = ["rustic-kernel", "rustic-rbus-broker", "rustic-supervisor"]
    if profile.features["ui"]:
        packages.extend(["rustic-compositor", "rustic-launcher"])

    combined_graph: dict[str, list[str]] = {}
    all_roots: list[str] = []
    per_package: dict[str, dict] = {}

    for pkg in packages:
        no_default, features = cargo_build_args_for(profile, pkg)
        feature_flags = cargo_feature_cli_flags(no_default, features)
        cmd = [
            "cargo",
            "tree",
            "-p",
            pkg,
            *feature_flags,
            "--edges",
            "normal",
            "--prefix",
            "depth",
            "--target",
            "x86_64-unknown-none",
            "--locked",
        ]
        proc = subprocess.run(cmd, cwd=root, env=run_env, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"cargo tree failed for {pkg} ({' '.join(feature_flags)}): {proc.stderr.strip()}"
            )
        pkg_roots, pkg_graph = parse_cargo_tree_depth(proc.stdout)
        for r in pkg_roots:
            if r not in all_roots:
                all_roots.append(r)
        for node, deps in pkg_graph.items():
            bucket = combined_graph.setdefault(node, [])
            for dep in deps:
                if dep not in bucket:
                    bucket.append(dep)
        per_package[pkg] = {
            "no_default_features": no_default,
            "features": features,
            "crates": sorted(pkg_graph.keys()),
        }

    dep_check = check_dependency_graph(profile, combined_graph, roots=all_roots)

    # Check SPDX licenses via cargo metadata (resolved target optional features + workspace).
    meta_proc = subprocess.run(
        [
            "cargo",
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
            "--filter-platform",
            "x86_64-unknown-none",
        ],
        cwd=root,
        env=run_env,
        capture_output=True,
        text=True,
    )
    if meta_proc.returncode != 0:
        raise RuntimeError(f"cargo metadata failed: {meta_proc.stderr.strip()}")
    meta_no_deps_proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"],
        cwd=root,
        env=run_env,
        capture_output=True,
        text=True,
    )
    if meta_no_deps_proc.returncode != 0:
        raise RuntimeError(f"cargo metadata --no-deps failed: {meta_no_deps_proc.stderr.strip()}")

    full_meta = json.loads(meta_proc.stdout)
    workspace_meta = json.loads(meta_no_deps_proc.stdout)
    license_by_pkg: dict[str, str | None] = {}
    for pkg_entry in full_meta.get("packages", []):
        license_by_pkg[pkg_entry["name"]] = pkg_entry.get("license")
    for pkg_entry in workspace_meta.get("packages", []):
        license_by_pkg[pkg_entry["name"]] = pkg_entry.get("license")

    allowlist = set(profile.license_allowlist)
    observed_licenses: set[str] = set()
    license_violations: list[dict] = []
    for crate_name in dep_check["reachable_crates"]:
        lic = license_by_pkg.get(crate_name)
        if lic:
            observed_licenses.add(lic)
        if lic not in allowlist:
            license_violations.append({"crate": crate_name, "license": lic})

    return {
        "ok": dep_check["ok"] and len(license_violations) == 0,
        "profile": profile.id,
        "recipe_sha256": profile_recipe_sha256(profile),
        "audited_packages": per_package,
        "dependency_check": dep_check,
        "forbidden_crate_violations": dep_check["violations"],
        "licenses_observed": sorted(observed_licenses),
        "license_allowlist": list(profile.license_allowlist),
        "license_violations": license_violations,
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan_staging_for_secrets(staging_dir: Path | str, *, strict: bool = True) -> dict:
    """Scan a staged rootfs directory for private keys, vault payloads, and secret tokens.

    Explicitly allows public certificates (`ca.der`, `ca-bundle.pem`, `*.crt`, `*.cer`, `*.pub`)
    as long as they contain no PEM private key material.
    """
    base = Path(staging_dir)
    if not base.is_dir():
        raise FileNotFoundError(f"staging directory not found: {base}")

    findings: list[dict[str, str]] = []
    scanned_files = 0

    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        scanned_files += 1
        rel_path = path.relative_to(base)
        rel = rel_path.as_posix()
        name = path.name
        lower_name = name.lower()

        # 1. Reject any `/vault/*` payload (e.g. `vault/...`, `var/vault/...`, `etc/vault/...`).
        if "vault" in rel_path.parts[:-1]:
            findings.append({"path": rel, "rule": "vault_payload", "detail": "vault payload staged"})

        # 2. Reject private key filenames (`.key`, `db.key`, `ssh_host_*_key`, etc.).
        if (
            lower_name in FORBIDDEN_KEY_FILENAMES
            or lower_name.endswith(FORBIDDEN_KEY_SUFFIXES)
            or SSH_HOST_KEY_RE.fullmatch(name)
        ):
            findings.append(
                {"path": rel, "rule": "private_key_filename", "detail": f"forbidden key filename {name}"}
            )

        data = path.read_bytes()

        # 3. Reject PEM private key headers in ANY file (even `.pem` / `.crt` / `.cer` / ELF).
        if PRIVATE_KEY_PEM_RE.search(data):
            findings.append(
                {"path": rel, "rule": "pem_private_key", "detail": "PEM PRIVATE KEY header detected"}
            )

        # 4. Skip text-token scan on compiled ELF binaries and verified public cert bundles.
        is_elf = data.startswith(b"\x7fELF")
        is_public_cert = lower_name in PUBLIC_CERT_FILENAMES or lower_name.endswith(PUBLIC_CERT_SUFFIXES)
        if not is_elf and not is_public_cert:
            for rule_name, pattern in SECRET_TOKEN_PATTERNS:
                if pattern.search(data):
                    findings.append(
                        {"path": rel, "rule": "secret_token", "detail": f"matched {rule_name} token"}
                    )

    report = {
        "clean": len(findings) == 0,
        "scanned_files": scanned_files,
        "findings": findings,
    }
    if strict and findings:
        summary = "; ".join(f"{f['path']} ({f['rule']}: {f['detail']})" for f in findings)
        raise SecretScanError(f"staging secret hygiene check failed: {summary}")
    return report


def verify_kernel_and_native_absence(
    profile: ImageProfile,
    *,
    native_dir: Path | str | None = None,
    kernel_elf: Path | str | None = None,
    strict: bool = True,
) -> dict:
    """Verify absence of forbidden binaries and compiled ELF markers in native_dir/kernel_elf."""
    forbidden_set = set(profile.forbidden_binaries)
    found_forbidden_bins: list[str] = []
    checked_markers: list[dict[str, str]] = []
    found_markers: list[dict[str, str]] = []

    if native_dir is not None:
        ndir = Path(native_dir)
        if ndir.is_dir():
            for entry in sorted(ndir.rglob("*")):
                if entry.is_file() and entry.name in forbidden_set:
                    found_forbidden_bins.append(f"native:{entry.relative_to(ndir).as_posix()}")

            rbus_elf = ndir / "rbus-broker.elf"
            if not profile.features["ai_local"] and rbus_elf.is_file():
                rbus_bytes = rbus_elf.read_bytes()
                for marker in ("rustic-ai-local", "ai.plan_mission"):
                    checked_markers.append({"target": "rbus-broker.elf", "marker": marker})
                    if marker.encode("ascii") in rbus_bytes:
                        found_markers.append({"target": "rbus-broker.elf", "marker": marker})

    if kernel_elf is not None:
        kpath = Path(kernel_elf)
        if not kpath.is_file():
            raise FileNotFoundError(f"kernel ELF not found: {kpath}")
        kbytes = kpath.read_bytes()
        if not profile.features["mcp"]:
            checked_markers.append({"target": "kernel.elf", "marker": "mcp-adapter.elf"})
            if b"mcp-adapter.elf" in kbytes:
                found_markers.append({"target": "kernel.elf", "marker": "mcp-adapter.elf"})
        if not profile.features["ai_local"]:
            for marker in ("rustic-ai-local", "ai.plan_mission"):
                checked_markers.append({"target": "kernel.elf", "marker": marker})
                if marker.encode("ascii") in kbytes:
                    found_markers.append({"target": "kernel.elf", "marker": marker})

    verified = not found_forbidden_bins and not found_markers
    report = {
        "verified": verified,
        "forbidden_binaries_found": found_forbidden_bins,
        "elf_markers_checked": checked_markers,
        "elf_markers_found": found_markers,
    }
    if strict and not verified:
        parts = []
        if found_forbidden_bins:
            parts.append(f"forbidden binaries present: {', '.join(found_forbidden_bins)}")
        if found_markers:
            mstr = ", ".join(f"{m['target']}:{m['marker']}" for m in found_markers)
            parts.append(f"forbidden ELF markers present: {mstr}")
        raise ProfileAuditError(f"profile {profile.id!r} absence check failed: {'; '.join(parts)}")
    return report


def audit_staged_tree_and_binaries(
    profile: ImageProfile,
    staging_dir: Path | str,
    native_dir: Path | str | None = None,
    kernel_elf: Path | str | None = None,
    *,
    root: Path = ROOT,
    strict: bool = True,
) -> dict:
    """Audit a staged rootfs tree + native/kernel ELFs and emit a Component Inventory + SBOM report."""
    staging = Path(staging_dir)
    if not staging.is_dir():
        raise FileNotFoundError(f"staging directory not found: {staging}")

    violations: list[str] = []
    forbidden_set = set(profile.forbidden_binaries)
    found_forbidden_bins: list[str] = []

    staged_binaries: list[dict] = []
    staged_file_count = 0
    staged_total_bytes = 0

    for path in sorted(staging.rglob("*")):
        if not path.is_file():
            continue
        staged_file_count += 1
        size = path.stat().st_size
        staged_total_bytes += size
        rel = path.relative_to(staging).as_posix()
        if path.name in forbidden_set:
            found_forbidden_bins.append(rel)
            violations.append(f"forbidden binary staged: {rel}")
        if rel.startswith(("bin/", "lib/")):
            staged_binaries.append(
                {"path": rel, "bytes": size, "sha256": _sha256_file(path)}
            )

    # Check native_dir + kernel_elf absence & collect hashes.
    absence = verify_kernel_and_native_absence(
        profile, native_dir=native_dir, kernel_elf=kernel_elf, strict=False
    )
    found_forbidden_bins.extend(absence["forbidden_binaries_found"])
    for item in absence["forbidden_binaries_found"]:
        violations.append(f"forbidden native binary present: {item}")
    for marker in absence["elf_markers_found"]:
        violations.append(
            f"forbidden ELF marker {marker['marker']!r} detected in {marker['target']}"
        )

    # Check `/etc/sys/edition.conf`.
    edition_path = staging / "etc/sys/edition.conf"
    expected_edition_text = render_edition_conf(profile)
    expected_edition_map = parse_edition_conf(expected_edition_text)
    edition_verified = False
    if not edition_path.is_file():
        violations.append("missing /etc/sys/edition.conf in staged tree")
    else:
        try:
            actual_map = parse_edition_conf(edition_path.read_text(encoding="utf-8"))
            if actual_map != expected_edition_map:
                violations.append(
                    f"/etc/sys/edition.conf mismatch for profile {profile.id!r}"
                )
            else:
                edition_verified = True
        except ProfileAuditError as exc:
            violations.append(str(exc))

    # Secret scan.
    secret_report = scan_staging_for_secrets(staging, strict=False)
    if not secret_report["clean"]:
        for finding in secret_report["findings"]:
            violations.append(
                f"secret scan finding in {finding['path']} ({finding['rule']}: {finding['detail']})"
            )

    # Collect toolchain + native + kernel SBOM hashes.
    toolchain_path = Path(root) / "rust-toolchain.toml"
    lock_path = Path(root) / "Cargo.lock"
    toolchain_info = {
        "rust_toolchain_toml_sha256": _sha256_file(toolchain_path) if toolchain_path.is_file() else None,
        "cargo_lock_sha256": _sha256_file(lock_path) if lock_path.is_file() else None,
    }

    native_binaries: list[dict] = []
    if native_dir is not None and Path(native_dir).is_dir():
        ndir = Path(native_dir)
        for entry in sorted(ndir.iterdir()):
            if entry.is_file():
                native_binaries.append(
                    {
                        "name": entry.name,
                        "bytes": entry.stat().st_size,
                        "sha256": _sha256_file(entry),
                    }
                )

    kernel_info = None
    if kernel_elf is not None and Path(kernel_elf).is_file():
        kpath = Path(kernel_elf)
        kernel_info = {
            "path": str(kpath),
            "bytes": kpath.stat().st_size,
            "sha256": _sha256_file(kpath),
        }

    ai_absence_proof = {
        "verified": not found_forbidden_bins and not absence["elf_markers_found"] and edition_verified,
        "is_clean_edition": profile.is_clean_edition,
        "forbidden_crates": list(profile.forbidden_crates),
        "forbidden_services": list(profile.forbidden_services),
        "forbidden_binaries_checked": list(profile.forbidden_binaries),
        "forbidden_binaries_found": found_forbidden_bins,
        "elf_markers_checked": absence["elf_markers_checked"],
        "elf_markers_found": absence["elf_markers_found"],
        "edition_conf_verified": edition_verified,
    }

    report = {
        "schema": PROFILE_SCHEMA,
        "format": INVENTORY_FORMAT,
        "profile": profile.id,
        "profile_name": profile.name,
        "profile_recipe_sha256": profile_recipe_sha256(profile),
        "arch": profile.arch,
        "base_mode": profile.base_mode,
        "features": dict(profile.features),
        "policy": dict(profile.policy),
        "license_allowlist": list(profile.license_allowlist),
        "toolchain": toolchain_info,
        "kernel": kernel_info,
        "native_binaries": native_binaries,
        "staged_binaries": staged_binaries,
        "staged_file_count": staged_file_count,
        "staged_total_bytes": staged_total_bytes,
        "ai_absence_proof": ai_absence_proof,
        "secret_scan_clean": secret_report["clean"],
        "secret_scan": secret_report,
        "verified": len(violations) == 0,
        "violations": violations,
    }

    if strict and violations:
        raise ProfileAuditError(
            f"profile {profile.id!r} staged audit failed: {'; '.join(violations)}"
        )
    return report


def verify_upgrade_and_rollback(
    profile: ImageProfile,
    v1_staging: Path | str,
    v2_staging: Path | str,
    allow_ai_opt_in: bool = False,
) -> dict:
    """Verify two-version upgrade policy preservation and rollback back to v1."""
    v1 = Path(v1_staging)
    v2 = Path(v2_staging)

    # 1. Verify v1 baseline conforms strictly to `profile`.
    v1_audit = audit_staged_tree_and_binaries(profile, v1, strict=True)
    v1_edition_path = v1 / "etc/sys/edition.conf"
    v1_edition_bytes = v1_edition_path.read_bytes()
    v1_edition_sha = hashlib.sha256(v1_edition_bytes).hexdigest()
    v1_edition_map = parse_edition_conf(v1_edition_bytes.decode("utf-8"))

    # 2. Scan v2 for secrets unconditionally.
    scan_staging_for_secrets(v2, strict=True)

    # 3. Inspect v2 `edition.conf` and binaries.
    v2_edition_path = v2 / "etc/sys/edition.conf"
    if not v2_edition_path.is_file():
        raise ProfileAuditError("v2 staging is missing /etc/sys/edition.conf")
    v2_edition_bytes = v2_edition_path.read_bytes()
    v2_edition_sha = hashlib.sha256(v2_edition_bytes).hexdigest()
    v2_edition_map = parse_edition_conf(v2_edition_bytes.decode("utf-8"))

    forbidden_set = set(profile.forbidden_binaries)
    v2_forbidden_bins = sorted(
        p.relative_to(v2).as_posix()
        for p in v2.rglob("*")
        if p.is_file() and p.name in forbidden_set
    )

    silently_enabled_flags: list[str] = []
    for key in AI_FEATURE_KEYS:
        if v1_edition_map.get(key) == "0" and v2_edition_map.get(key) == "1":
            silently_enabled_flags.append(key)
    if (
        v1_edition_map.get("allow_ai_reinstall_on_upgrade") == "0"
        and v2_edition_map.get("allow_ai_reinstall_on_upgrade") == "1"
    ):
        silently_enabled_flags.append("allow_ai_reinstall_on_upgrade")

    can_reinstall_ai = bool(profile.policy["allow_ai_reinstall_on_upgrade"] or allow_ai_opt_in)
    if not can_reinstall_ai:
        if v2_forbidden_bins:
            raise ProfileAuditError(
                f"upgrade rejected for clean profile {profile.id!r}: v2 introduced forbidden AI binaries: "
                f"{', '.join(v2_forbidden_bins)}"
            )
        if silently_enabled_flags:
            raise ProfileAuditError(
                f"upgrade rejected for clean profile {profile.id!r}: v2 silently enabled AI flags: "
                f"{', '.join(silently_enabled_flags)}"
            )
        if v2_edition_map.get("profile") != profile.id:
            raise ProfileAuditError(
                f"upgrade rejected: v2 switched edition profile from {profile.id!r} to "
                f"{v2_edition_map.get('profile')!r} without explicit opt-in"
            )

    # 4. Validate rollback back to v1 preserves `edition.conf` and clean invariants.
    rollback_edition_bytes = v1_edition_path.read_bytes()
    rollback_sha = hashlib.sha256(rollback_edition_bytes).hexdigest()
    if rollback_sha != v1_edition_sha or parse_edition_conf(rollback_edition_bytes.decode("utf-8")) != v1_edition_map:
        raise ProfileAuditError("rollback to v1 failed to preserve /etc/sys/edition.conf")
    v1_rollback_audit = audit_staged_tree_and_binaries(profile, v1, strict=True)

    return {
        "ok": True,
        "profile": profile.id,
        "allow_ai_opt_in": bool(allow_ai_opt_in),
        "v1_verified": v1_audit["verified"],
        "v1_edition_sha256": v1_edition_sha,
        "v2_edition_sha256": v2_edition_sha,
        "introduced_forbidden_binaries": v2_forbidden_bins,
        "silently_enabled_flags": silently_enabled_flags,
        "upgrade_preserved_clean_policy": not v2_forbidden_bins and not silently_enabled_flags,
        "rollback_preserved_edition_conf": rollback_sha == v1_edition_sha and v1_rollback_audit["verified"],
    }


def _measure_profile_artifacts(profile: ImageProfile, root: Path = ROOT) -> dict:
    """Measure real built kernel/ISO/native sizes for a profile when present on disk."""
    boot_dir = Path(root) / "artifacts/boot/profiles" / profile.id / profile.base_mode
    kernel_path = boot_dir / "kernel.elf"
    esp_path = boot_dir / "rustic-os.img"
    iso_path = Path(root) / "artifacts/live" / f"rustic-os-{profile.id}.iso"
    native_dir = Path(root) / "target" / f"native-{profile.id}"

    native_total_bytes = None
    if native_dir.is_dir():
        native_total_bytes = sum(p.stat().st_size for p in native_dir.iterdir() if p.is_file())

    return {
        "kernel_elf_bytes": kernel_path.stat().st_size if kernel_path.is_file() else None,
        "esp_image_bytes": esp_path.stat().st_size if esp_path.is_file() else None,
        "iso_bytes": iso_path.stat().st_size if iso_path.is_file() else None,
        "native_dir_bytes": native_total_bytes,
    }


def compare_profiles(
    profile_specs: list["ImageProfile | str | Path"],
    *,
    root: Path = ROOT,
    build_images: bool = False,
) -> dict:
    """Compare features, policies, binaries, and built artifact sizes across 2+ profiles."""
    if len(profile_specs) < 2:
        raise ProfileValidationError("profile compare requires at least two profiles")
    profiles = [load_profile(spec, root=root) for spec in profile_specs]

    if build_images:
        from boot_support import image as image_mod
        from boot_support import iso_builder

        for prof in profiles:
            image_mod.build(prof.base_mode, image_mod.DEFAULT_MEMORY_MIB, profile=prof)
            if shutil.which("xorriso") is not None:
                iso_builder.build_bootable_iso(mode=prof.base_mode, profile=prof)

    baseline = profiles[0]
    baseline_native = set(baseline.native_apps)
    baseline_standalone = set(baseline.standalone_apps)

    entries = []
    for prof in profiles:
        sizes = _measure_profile_artifacts(prof, root=root)
        entries.append(
            {
                "id": prof.id,
                "name": prof.name,
                "clean_edition": prof.is_clean_edition,
                "base_mode": prof.base_mode,
                "recipe_sha256": profile_recipe_sha256(prof),
                "features": dict(prof.features),
                "policy": dict(prof.policy),
                "prohibitions": {
                    "forbidden_crates": list(prof.forbidden_crates),
                    "forbidden_binaries": list(prof.forbidden_binaries),
                    "forbidden_services": list(prof.forbidden_services),
                },
                "native_apps_count": len(prof.native_apps),
                "standalone_apps_count": len(prof.standalone_apps),
                "added_native_vs_baseline": sorted(set(prof.native_apps) - baseline_native),
                "removed_native_vs_baseline": sorted(baseline_native - set(prof.native_apps)),
                "added_standalone_vs_baseline": sorted(set(prof.standalone_apps) - baseline_standalone),
                "removed_standalone_vs_baseline": sorted(baseline_standalone - set(prof.standalone_apps)),
                "sizes": sizes,
            }
        )

    deltas: dict[str, dict] = {}
    base_sizes = entries[0]["sizes"]
    for entry in entries[1:]:
        pair_key = f"{baseline.id}_vs_{entry['id']}"
        size_delta = {}
        for metric in ("kernel_elf_bytes", "iso_bytes", "native_dir_bytes"):
            a = base_sizes.get(metric)
            b = entry["sizes"].get(metric)
            size_delta[metric] = (b - a) if (a is not None and b is not None) else None
        deltas[pair_key] = {
            "feature_diffs": {
                k: {"baseline": baseline.features[k], "other": entry["features"][k]}
                for k in sorted(FEATURE_KEYS)
                if baseline.features[k] != entry["features"][k]
            },
            "policy_diffs": {
                k: {"baseline": baseline.policy[k], "other": entry["policy"][k]}
                for k in sorted(POLICY_KEYS)
                if baseline.policy[k] != entry["policy"][k]
            },
            "size_deltas_bytes": size_delta,
        }

    return {
        "baseline": baseline.id,
        "profiles": entries,
        "deltas": deltas,
    }
