# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline RusticOS experimental honest iOS App-Domain bundle (`bzImage`,
`initramfs-ios.cpio.gz` with embedded static `/init` `rustic-app-agent`,
static `/usr/bin/rustic-wayland-bridge` proxy compositor, `/usr/bin/rustic-ios-launch`
wrapper, `/etc/rustic-ios-domain.conf`, and SPDX-2.3 `manifest.json`) targeting
`/var/pkg/ios-domain/` without committing any Apple proprietary binaries, FairPlay
DRM keys, GPL/MPL runtime binaries, kernel images, or compiled C ELF binaries into Git.

Supported experimental iOS compatibility runtimes:
- `touchhle+darling` (default): Dual-backend runtime combining `touchHLE` for legacy
  unencrypted 32-bit `armv7` iOS `.ipa` apps/games and `Darling` (`darling-ios`
  simulator mode) for unencrypted `x86_64`/`i386` iOS Simulator builds.
- `touchhle`: `touchHLE` (SDL2 Wayland) only for legacy unencrypted 32-bit `armv7` `.ipa`.
- `darling`: `Darling` Simulator mode only for unencrypted `x86_64`/`i386` iOS Simulator `.ipa`.

Compatibility scope (honest experimental boundary):
- Targets legacy unencrypted 32-bit `armv7` (`CPU_TYPE_ARM`) `.ipa` apps/games via
  `touchHLE` (SDL2 Wayland over `rustic-wayland-bridge`) and unencrypted `x86_64`/`i386`
  iOS Simulator `.ipa` builds via `Darling` inside a RusticOS Linux 6.12 LTS micro-VM.
- Explicitly NOT supported:
  - FairPlay DRM encrypted `.ipa` archives (`LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64`
    with `cryptid != 0`, cleanly rejected with `ipa_fairplay_drm_encrypted`).
  - Modern 64-bit `arm64` (`CPU_TYPE_ARM64`) iOS apps, modern UIKit/SwiftUI/Metal/
    StoreKit/App Store apps (cleanly rejected with `ios_arm64_uikit_unsupported`).
- Zero Apple proprietary binaries, FairPlay keys, or GPL blobs are shipped or committed to Git.
"""
from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path
import stat
import subprocess
import sys

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_driver_domain as dd_builder  # noqa: E402
import build_linux_app_domain as app_builder  # noqa: E402

DEFAULT_OUT_DIR = Path("artifacts/ios-domain")
GUEST_BUNDLE_DIR = "/var/pkg/ios-domain"
DEFAULT_IOS_KCONFIG = app_builder.DEFAULT_APP_KCONFIG
IOS_PREFIX_ROOT = "/var/apps/ios"
IOS_LAUNCH_WRAPPER_PATH = "/usr/bin/rustic-ios-launch"
IOS_DOMAIN_CONF_PATH = "/etc/rustic-ios-domain.conf"

VALID_RUNTIMES: tuple[str, ...] = ("touchhle+darling", "touchhle", "darling")
VALID_DISTROS: tuple[str, ...] = ("debian", "ubuntu", "host")
VALID_KERNEL_SOURCES: tuple[str, ...] = ("host", "lts-mini")

REQUIRED_IOS_KCONFIG: dict[str, str] = {
    "CONFIG_64BIT": "y",
    "CONFIG_BINFMT_ELF": "y",
    "CONFIG_FUTEX": "y",
    "CONFIG_USERFAULTFD": "y",
    "CONFIG_MEMFD_CREATE": "y",
    "CONFIG_SECCOMP_FILTER": "y",
    "CONFIG_NAMESPACES": "y",
    "CONFIG_USER_NS": "y",
    "CONFIG_OVERLAY_FS": "y",
    "CONFIG_VIRTIO_FS": "y",
    "CONFIG_VIRTIO_VSOCKETS": "y",
    "CONFIG_UNIX": "y",
}

COMPATIBILITY_SCOPE_NOTE = (
    "Honest experimental iOS App-Domain scope: supports legacy unencrypted 32-bit armv7 "
    "(CPU_TYPE_ARM) .ipa apps/games via touchHLE (SDL2 Wayland) and unencrypted x86-64/i386 "
    "iOS Simulator builds via Darling inside a RusticOS Linux 6.12 LTS micro-VM. "
    "Explicitly NOT supported: FairPlay DRM encrypted .ipa apps (LC_ENCRYPTION_INFO / "
    "LC_ENCRYPTION_INFO_64 cryptid != 0 -> rejected cleanly with ipa_fairplay_drm_encrypted), "
    "modern 64-bit arm64 iOS apps, and modern UIKit/SwiftUI/Metal/App Store apps "
    "(rejected cleanly with ios_arm64_uikit_unsupported). Zero Apple proprietary binaries, "
    "FairPlay keys, or GPL blobs are ever committed to Git."
)

COMPATIBILITY_SCOPE: dict[str, object] = {
    "experimental": True,
    "supported_architectures": [
        "armv7 (CPU_TYPE_ARM, legacy unencrypted 32-bit iOS .ipa -> touchHLE)",
        "x86_64 / i386 (unencrypted iOS Simulator builds -> Darling)",
    ],
    "rejected_drm": [
        "FairPlay DRM encrypted Mach-O (LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64 cryptid != 0 -> ipa_fairplay_drm_encrypted)",
    ],
    "rejected_architectures": [
        "arm64 (CPU_TYPE_ARM64 modern iOS UIKit/SwiftUI/Metal -> ios_arm64_uikit_unsupported)",
    ],
    "supported_workloads": [
        "Legacy unencrypted 32-bit armv7 iOS 2.x-4.x .ipa apps and games via touchHLE (SDL2 Wayland)",
        "Unencrypted x86-64 / i386 iOS Simulator .ipa builds via Darling (darling-ios simulator mode)",
        "Isolated 0700 per-app /var/apps/ios/<prefix> sandboxes with symlink-safe reset",
        "Wayland output routed over rustic-wayland-bridge",
    ],
    "unsupported_workloads": [
        "FairPlay DRM encrypted App Store .ipa archives (cryptid != 0)",
        "Modern 64-bit arm64 iOS apps (UIKit / SwiftUI / Metal / StoreKit / iCloud)",
        "Proprietary Apple frameworks, iOS runtime images, or FairPlay decryption keys",
    ],
    "apple_proprietary_files_included": False,
    "fairplay_keys_included": False,
    "gpl_blobs_in_git": False,
    "honesty_note": COMPATIBILITY_SCOPE_NOTE,
}

IOS_BASE_PACKAGES: dict[str, tuple[str, ...]] = {
    "debian": (
        "base-files",
        "ca-certificates",
        "fonts-dejavu-core",
        "fonts-liberation",
        "libwayland-client0",
        "libwayland-egl1",
        "libegl-mesa0",
        "libgl1-mesa-dri",
        "pipewire-audio",
        "unzip",
    ),
    "ubuntu": (
        "base-files",
        "ca-certificates",
        "fonts-dejavu-core",
        "fonts-liberation",
        "libwayland-client0",
        "libwayland-egl1",
        "libegl-mesa0",
        "libgl1-mesa-dri",
        "pipewire-audio",
        "unzip",
    ),
    "host": (
        "ca-certificates",
        "wayland-client",
        "fonts-dejavu",
        "unzip",
    ),
}

IOS_RUNTIME_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "debian": {
        "touchhle": ("touchhle", "libsdl2-2.0-0", "libopenal1"),
        "darling": ("darling", "darlingserver", "xwayland", "libfuse3-3", "libelf1"),
        "touchhle+darling": (
            "touchhle",
            "libsdl2-2.0-0",
            "libopenal1",
            "darling",
            "darlingserver",
            "xwayland",
            "libfuse3-3",
            "libelf1",
        ),
    },
    "ubuntu": {
        "touchhle": ("touchhle", "libsdl2-2.0-0", "libopenal1"),
        "darling": ("darling", "darlingserver", "xwayland", "libfuse3-3", "libelf1"),
        "touchhle+darling": (
            "touchhle",
            "libsdl2-2.0-0",
            "libopenal1",
            "darling",
            "darlingserver",
            "xwayland",
            "libfuse3-3",
            "libelf1",
        ),
    },
    "host": {
        "touchhle": ("touchhle", "sdl2"),
        "darling": ("darling", "darlingserver", "xwayland"),
        "touchhle+darling": ("touchhle", "sdl2", "darling", "darlingserver", "xwayland"),
    },
}

IOS_LAUNCH_WRAPPER = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# RusticOS experimental honest iOS App-Domain isolated launcher wrapper.
set -eu

PREFIX_ROOT="${RUSTIC_IOS_ROOT:-/var/apps/ios}"
PREFIX_NAME="${RUSTIC_IOS_PREFIX_NAME:-ios-app}"
case "$PREFIX_NAME" in
    ""|.*|*/*|*..*)
        echo "rustic-ios-launch: invalid iOS prefix name: $PREFIX_NAME" >&2
        exit 2
        ;;
esac

export RUSTIC_IOS_PREFIX="${RUSTIC_IOS_PREFIX:-$PREFIX_ROOT/$PREFIX_NAME}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-rustic}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run}"
export HOME="${HOME:-/home}"

mkdir -p "$RUSTIC_IOS_PREFIX/touchhle" "$RUSTIC_IOS_PREFIX/darling" "$RUSTIC_IOS_PREFIX/apps"
chmod 0700 "$RUSTIC_IOS_PREFIX" 2>/dev/null || true

if [ "$#" -lt 1 ]; then
    echo "usage: rustic-ios-launch [--backend touchhle|darling] <App.ipa> [args...]" >&2
    exit 64
fi

BACKEND="${RUSTIC_IOS_BACKEND:-touchhle}"
if [ "$1" = "--backend" ] && [ "$#" -ge 3 ]; then
    BACKEND="$2"
    shift 2
fi

TARGET="$1"
shift

case "$BACKEND" in
    touchhle)
        export SDL_VIDEODRIVER="${SDL_VIDEODRIVER:-wayland}"
        export TOUCHHLE_USR_DIR="${TOUCHHLE_USR_DIR:-$RUSTIC_IOS_PREFIX/touchhle}"
        BIN="${RUSTIC_TOUCHHLE_BIN:-}"
        if [ -z "$BIN" ]; then
            if command -v touchHLE >/dev/null 2>&1; then
                BIN="$(command -v touchHLE)"
            elif command -v touchhle >/dev/null 2>&1; then
                BIN="$(command -v touchhle)"
            else
                echo "rustic-ios-launch: ios_touchhle_unavailable" >&2
                exit 127
            fi
        fi
        exec "$BIN" "$TARGET" "$@"
        ;;
    darling)
        export DPREFIX="${DPREFIX:-$RUSTIC_IOS_PREFIX/darling}"
        export RUSTIC_IOS_SIMULATOR=1
        BIN="${RUSTIC_DARLING_BIN:-}"
        if [ -z "$BIN" ]; then
            if command -v darling >/dev/null 2>&1; then
                BIN="$(command -v darling)"
            else
                echo "rustic-ios-launch: ios_darling_unavailable" >&2
                exit 127
            fi
        fi
        exec "$BIN" shell "$TARGET" "$@"
        ;;
    *)
        echo "rustic-ios-launch: unsupported backend: $BACKEND" >&2
        exit 64
        ;;
esac
"""

FALLBACK_IOS_INIT_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fallback shell init when built with --no-agent.
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t virtiofs rustic_home /home 2>/dev/null || true
mkdir -p /var/apps/ios
chmod 0700 /var/apps/ios 2>/dev/null || true
echo "RUSTIC-IOS-APP:READY"
exec /bin/sh 2>/dev/null || sleep 1
"""


def runtime_flags(runtime: str) -> tuple[bool, bool]:
    """Return `(has_touchhle, has_sim_darling)` booleans for a validated `runtime`."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r} (valid: {', '.join(VALID_RUNTIMES)})")
    return (
        runtime in ("touchhle", "touchhle+darling"),
        runtime in ("darling", "touchhle+darling"),
    )


def resolve_ios_packages(distro: str, runtime: str) -> list[str]:
    """Compute a deterministic deduplicated package list for `(distro, runtime)`."""
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r} (valid: {', '.join(VALID_DISTROS)})")
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r} (valid: {', '.join(VALID_RUNTIMES)})")

    seen: set[str] = set()
    pkgs: list[str] = []
    for group in (IOS_BASE_PACKAGES[distro], IOS_RUNTIME_PACKAGES[distro][runtime]):
        for pkg in group:
            if pkg not in seen:
                seen.add(pkg)
                pkgs.append(pkg)
    return pkgs


def ios_spdx_provenance(distro: str, runtime: str) -> dict[str, object]:
    """Return SPDX-2.3 provenance metadata for an offline experimental iOS App-Domain bundle."""
    has_touchhle, has_darling = runtime_flags(runtime)
    userspace_licenses: list[str] = []
    if has_touchhle:
        userspace_licenses.append(
            "MPL-2.0 (touchHLE high-level iOS armv7 emulator, locally assembled only, never committed to Git)"
        )
        userspace_licenses.append(
            "Zlib (SDL2 Wayland backend, locally assembled only, never committed to Git)"
        )
    if has_darling:
        userspace_licenses.append(
            "GPL-3.0-only AND APSL-2.0 (Darling / darlingserver x86_64 Simulator mode, locally assembled only, never committed to Git)"
        )
    userspace_licenses.append(
        "MIT (Mesa / Wayland userspace, locally assembled only, never committed to Git)"
    )
    return {
        "spdx_version": "SPDX-2.3",
        "data_license": "CC0-1.0",
        "builder_license": "Apache-2.0",
        "agent_license": "Apache-2.0",
        "guest_kernel_license": "GPL-2.0-only",
        "guest_distro": distro,
        "ios_runtime": runtime,
        "ios_touchhle": has_touchhle,
        "ios_sim_darling": has_darling,
        "guest_userspace_licenses": userspace_licenses,
        "apple_proprietary_files_included": False,
        "fairplay_keys_included": False,
        "gpl_blobs_in_git": False,
        "tracked_in_git": False,
    }


def verify_ios_kconfig(kconfig_fragment: Path) -> dict[str, str]:
    """Validate that `kconfig_fragment` enables required iOS App-Domain & VirtIO symbols."""
    cfg_path = Path(kconfig_fragment).resolve()
    symbols = dd_builder.parse_kconfig_fragment(cfg_path)
    checked: dict[str, str] = {}
    for sym, expected in REQUIRED_IOS_KCONFIG.items():
        actual = symbols.get(sym)
        if actual != expected:
            raise ValueError(
                f"kconfig {cfg_path} missing required iOS/App-Domain symbol {sym}={expected} "
                f"(found {actual!r})"
            )
        checked[sym] = actual
    return checked


def plan_ios_app_domain_build(
    *,
    runtime: str = "touchhle+darling",
    distro: str = "debian",
    kernel_source: str = "host",
    out_dir: Path = DEFAULT_OUT_DIR,
    kconfig_fragment: Path = DEFAULT_IOS_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    jobs: int | None = None,
) -> dict[str, object]:
    """Compute a deterministic JSON build plan for the experimental iOS App-Domain."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if kernel_source not in VALID_KERNEL_SOURCES:
        raise ValueError(
            f"unsupported kernel source {kernel_source!r} (expected 'host' or 'lts-mini')"
        )

    has_touchhle, has_darling = runtime_flags(runtime)
    packages = resolve_ios_packages(distro, runtime)
    kconfig_path = Path(kconfig_fragment).resolve()
    ios_kconfig = verify_ios_kconfig(kconfig_path)

    plan: dict[str, object] = {
        "schema": "rusticos-ios-app-domain-plan-v1",
        "domain": "ios",
        "experimental": True,
        "runtime": runtime,
        "ios_touchhle": has_touchhle,
        "ios_sim_darling": has_darling,
        "runtime_architecture": (
            "Experimental honest iOS App-Domain: touchHLE (unencrypted 32-bit armv7 .ipa) + "
            "Darling Simulator (unencrypted x86_64/i386 .ipa) on Linux 6.12 LTS"
        ),
        "distro": distro,
        "packages": packages,
        "kernel_source": kernel_source,
        "kconfig_fragment": str(kconfig_path),
        "ios_kconfig": ios_kconfig,
        "out_dir": str(Path(out_dir).resolve()),
        "guest_bundle_dir": GUEST_BUNDLE_DIR,
        "target_paths": {
            "bzimage": f"{GUEST_BUNDLE_DIR}/bzImage",
            "initramfs": f"{GUEST_BUNDLE_DIR}/initramfs-ios.cpio.gz",
            "manifest": f"{GUEST_BUNDLE_DIR}/manifest.json",
        },
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "ios_prefix_root": IOS_PREFIX_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "wayland_bridge_path": "/usr/bin/rustic-wayland-bridge",
        "ios_launch_wrapper_path": IOS_LAUNCH_WRAPPER_PATH,
        "ios_launch_wrapper": IOS_LAUNCH_WRAPPER,
        "ios_domain_conf_path": IOS_DOMAIN_CONF_PATH,
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "spdx": ios_spdx_provenance(distro, runtime),
    }
    if kernel_source == "lts-mini":
        lts_plan = dd_builder.plan_lts_mini_build(
            version=lts_version,
            cache_dir=lts_cache_dir,
            kconfig_fragment=kconfig_path,
            jobs=jobs,
        )
        lts_plan["missing_prereqs"] = dd_builder.check_lts_build_prereqs()
        plan["lts_kernel_plan"] = lts_plan
    return plan


def write_ios_manifest_only(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    runtime: str = "touchhle+darling",
    distro: str = "debian",
    kernel_source: str = "host",
    kconfig_fragment: Path = DEFAULT_IOS_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    jobs: int | None = None,
) -> dict[str, object]:
    """Emit a deterministic SPDX-2.3 `manifest.json` into `out_dir` without compiling."""
    plan = plan_ios_app_domain_build(
        runtime=runtime,
        distro=distro,
        kernel_source=kernel_source,
        out_dir=out_dir,
        kconfig_fragment=kconfig_fragment,
        lts_version=lts_version,
        lts_cache_dir=lts_cache_dir,
        jobs=jobs,
    )
    manifest: dict[str, object] = {
        "schema": "rusticos-ios-app-domain-v1",
        "domain": "ios",
        "experimental": True,
        "manifest_only": True,
        "spdx": plan["spdx"],
        "license_note": (
            "Locally assembled offline by the user. Do NOT commit Apple proprietary binaries, "
            "FairPlay DRM keys, GPL kernel images, GPL/MPL runtime binaries, or compiled C ELF "
            "binaries to Git."
        ),
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "runtime": runtime,
        "ios_touchhle": plan["ios_touchhle"],
        "ios_sim_darling": plan["ios_sim_darling"],
        "distro": distro,
        "packages": plan["packages"],
        "ios_kconfig": plan["ios_kconfig"],
        "source": kernel_source,
        "guest_bundle_dir": GUEST_BUNDLE_DIR,
        "target_paths": plan["target_paths"],
        "initramfs_filename": "initramfs-ios.cpio.gz",
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "ios_prefix_root": IOS_PREFIX_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "ios_launch_wrapper": IOS_LAUNCH_WRAPPER_PATH,
        "ios_domain_conf": IOS_DOMAIN_CONF_PATH,
    }
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def _collect_ios_rootfs_tree(rootfs_dir: Path) -> tuple[set[str], list[tuple[str, int, bytes]]]:
    """Walk `rootfs_dir` safely and collect directories and regular files for CPIO packing."""
    root = rootfs_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"rootfs directory not found: {root}")

    reserved = {
        "init",
        IOS_DOMAIN_CONF_PATH.lstrip("/"),
        IOS_LAUNCH_WRAPPER_PATH.lstrip("/"),
        "usr/bin/rustic-wayland-bridge",
    }

    dirs: set[str] = set()
    files: list[tuple[str, int, bytes]] = []
    for entry in sorted(root.rglob("*")):
        rel = entry.relative_to(root).as_posix().lstrip("/")
        if not rel or ".." in Path(rel).parts or rel in reserved:
            continue
        st = entry.lstat()
        if stat.S_ISDIR(st.st_mode):
            dirs.add(rel)
        elif stat.S_ISREG(st.st_mode):
            mode = 0o100755 if (st.st_mode & 0o111) else 0o100644
            parts = rel.split("/")[:-1]
            for idx in range(1, len(parts) + 1):
                dirs.add("/".join(parts[:idx]))
            files.append((rel, mode, entry.read_bytes()))
    return dirs, files


def build_ios_initramfs_cpio_gz(
    *,
    runtime: str,
    distro: str,
    kernel_version: str,
    kernel_source: str,
    init_bytes: bytes,
    init_kind: str = "rustic-app-agent-elf",
    wayland_bridge_bytes: bytes | None = None,
    mock_rootfs: Path | None = None,
) -> tuple[bytes, int]:
    """Build a deterministic SVR4 `newc` gzipped `initramfs-ios.cpio.gz`."""
    has_touchhle, has_darling = runtime_flags(runtime)
    dirs: set[str] = {
        "bin",
        "dev",
        "etc",
        "home",
        "proc",
        "run",
        "sys",
        "tmp",
        "usr",
        "usr/bin",
        "usr/lib",
        "usr/share",
        "usr/share/applications",
        "var",
        "var/apps",
        "var/apps/ios",
    }
    files: list[tuple[str, int, bytes]] = []

    rootfs_count = 0
    if mock_rootfs is not None:
        extra_dirs, extra_files = _collect_ios_rootfs_tree(mock_rootfs)
        dirs.update(extra_dirs)
        files.extend(extra_files)
        rootfs_count = len(extra_files)

    files.append(("init", 0o100755, init_bytes))
    if wayland_bridge_bytes is not None:
        files.append(("usr/bin/rustic-wayland-bridge", 0o100755, wayland_bridge_bytes))
    files.append(
        (
            IOS_LAUNCH_WRAPPER_PATH.lstrip("/"),
            0o100755,
            IOS_LAUNCH_WRAPPER.encode("utf-8"),
        )
    )

    conf_text = (
        f"domain=ios\n"
        f"experimental=1\n"
        f"distro={distro}\n"
        f"runtime={runtime}\n"
        f"ios_touchhle={1 if has_touchhle else 0}\n"
        f"ios_sim_darling={1 if has_darling else 0}\n"
        f"source={kernel_source}\n"
        f"kernel_version={kernel_version}\n"
        f"init_kind={init_kind}\n"
        f"wayland_bridge={'/usr/bin/rustic-wayland-bridge' if wayland_bridge_bytes is not None else 'none'}\n"
        f"ios_launch_wrapper={IOS_LAUNCH_WRAPPER_PATH}\n"
        f"ios_prefix_root={IOS_PREFIX_ROOT}\n"
        f"guest_bundle_dir={GUEST_BUNDLE_DIR}\n"
        f"virtiofs_home_tag={app_builder.VIRTIOFS_HOME_TAG}\n"
        f"vsock_app_ctrl_port={app_builder.VSOCK_PORTS['app_ctrl']}\n"
        f"vsock_clipboard_port={app_builder.VSOCK_PORTS['clipboard']}\n"
        f"vsock_wayland_port={app_builder.VSOCK_PORTS['wayland']}\n"
        f"rootfs_file_count={rootfs_count}\n"
    )
    files.append((IOS_DOMAIN_CONF_PATH.lstrip("/"), 0o100644, conf_text.encode("utf-8")))

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        dir_mode = 0o040700 if directory == "var/apps/ios" else 0o040755
        archive.extend(dd_builder.encode_cpio_entry(ino, dir_mode, 2, directory))
        ino += 1
    for rel_path, mode, data in sorted(files, key=lambda item: item[0]):
        archive.extend(dd_builder.encode_cpio_entry(ino, mode, 1, rel_path, data))
        ino += 1
    archive.extend(dd_builder.encode_cpio_entry(0, 0, 1, "TRAILER!!!"))
    return gzip.compress(bytes(archive), compresslevel=6, mtime=0), rootfs_count


def build_ios_app_domain(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    runtime: str = "touchhle+darling",
    distro: str = "debian",
    kernel_source: str = "host",
    kernel_path: Path | None = None,
    mock_rootfs: Path | None = None,
    embed_agent: bool = True,
    agent_dir: Path = app_builder.AGENT_SRC_DIR,
    bridge_dir: Path = app_builder.WAYLAND_BRIDGE_SRC_DIR,
    kconfig_fragment: Path = DEFAULT_IOS_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_sha256: str | None = None,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    lts_tarball: Path | None = None,
    jobs: int | None = None,
) -> dict[str, object]:
    """Assemble `<out_dir>/{bzImage,initramfs-ios.cpio.gz,manifest.json}` offline."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if kernel_source not in VALID_KERNEL_SOURCES:
        raise ValueError(f"unsupported kernel source {kernel_source!r}")

    has_touchhle, has_darling = runtime_flags(runtime)
    packages = resolve_ios_packages(distro, runtime)
    ios_kconfig = verify_ios_kconfig(kconfig_fragment)

    if kernel_source == "lts-mini":
        src_kernel, _mod_dir, kver = dd_builder.build_lts_mini_kernel(
            version=lts_version,
            cache_dir=lts_cache_dir,
            kconfig_fragment=kconfig_fragment,
            jobs=jobs,
            explicit_sha256=lts_sha256,
            tarball_override=lts_tarball,
        )
    else:
        src_kernel = Path(kernel_path) if kernel_path is not None else dd_builder.discover_host_kernel()
        kver = dd_builder.infer_kernel_version(src_kernel)

    bz_bytes = src_kernel.read_bytes()
    bz_info = dd_builder.validate_bzimage(bz_bytes)

    agent_bytes: bytes | None = None
    wayland_bridge_bytes: bytes | None = None
    if embed_agent:
        agent_bytes = app_builder.compile_rustic_app_agent(agent_dir=agent_dir)
        wayland_bridge_bytes = app_builder.compile_rustic_wayland_bridge(bridge_dir=bridge_dir)
        init_bytes = agent_bytes
        init_kind = "rustic-app-agent-elf"
    else:
        init_bytes = FALLBACK_IOS_INIT_SCRIPT.encode("utf-8")
        init_kind = "fallback-shell-script"

    initrd_bytes, rootfs_file_count = build_ios_initramfs_cpio_gz(
        runtime=runtime,
        distro=distro,
        kernel_version=kver,
        kernel_source=kernel_source,
        init_bytes=init_bytes,
        init_kind=init_kind,
        wayland_bridge_bytes=wayland_bridge_bytes,
        mock_rootfs=mock_rootfs,
    )

    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "bzImage").write_bytes(bz_bytes)
    (out / "initramfs-ios.cpio.gz").write_bytes(initrd_bytes)

    spdx = ios_spdx_provenance(distro, runtime)
    manifest: dict[str, object] = {
        "schema": "rusticos-ios-app-domain-v1",
        "domain": "ios",
        "experimental": True,
        "manifest_only": False,
        "spdx": spdx,
        "license_note": (
            "Locally assembled offline by the user. Do NOT commit Apple proprietary binaries, "
            "FairPlay DRM keys, GPL kernel images, GPL/MPL runtime binaries, or compiled C ELF "
            "binaries to Git."
        ),
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "runtime": runtime,
        "ios_touchhle": has_touchhle,
        "ios_sim_darling": has_darling,
        "distro": distro,
        "packages": packages,
        "ios_kconfig": ios_kconfig,
        "source": kernel_source,
        "kernel_version": kver,
        "kernel_source": str(src_kernel),
        "guest_bundle_dir": GUEST_BUNDLE_DIR,
        "target_paths": {
            "bzimage": f"{GUEST_BUNDLE_DIR}/bzImage",
            "initramfs": f"{GUEST_BUNDLE_DIR}/initramfs-ios.cpio.gz",
            "manifest": f"{GUEST_BUNDLE_DIR}/manifest.json",
        },
        "init_kind": init_kind,
        "initramfs_filename": "initramfs-ios.cpio.gz",
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "ios_prefix_root": IOS_PREFIX_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "ios_launch_wrapper": IOS_LAUNCH_WRAPPER_PATH,
        "ios_domain_conf": IOS_DOMAIN_CONF_PATH,
        "wayland_bridge": (
            "/usr/bin/rustic-wayland-bridge" if wayland_bridge_bytes is not None else None
        ),
        "wayland_bridge_bytes": (
            len(wayland_bridge_bytes) if wayland_bridge_bytes is not None else 0
        ),
        "wayland_bridge_sha256": (
            dd_builder.sha256_bytes(wayland_bridge_bytes)
            if wayland_bridge_bytes is not None
            else None
        ),
        "agent_bytes": len(agent_bytes) if agent_bytes is not None else 0,
        "agent_sha256": dd_builder.sha256_bytes(agent_bytes) if agent_bytes is not None else None,
        "bzimage_bytes": len(bz_bytes),
        "bzimage_sha256": dd_builder.sha256_bytes(bz_bytes),
        "bzimage_protocol": f"0x{bz_info['protocol_version']:04x}",
        "initramfs_bytes": len(initrd_bytes),
        "initramfs_sha256": dd_builder.sha256_bytes(initrd_bytes),
        "rootfs_file_count": rootfs_file_count,
        "combined_bytes": len(bz_bytes) + len(initrd_bytes),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        "--out",
        "--out-dir",
        dest="output",
        default=str(DEFAULT_OUT_DIR),
        help=(
            "output directory for bzImage, initramfs-ios.cpio.gz, manifest.json "
            "(default: artifacts/ios-domain; installed on guest under /var/pkg/ios-domain/)"
        ),
    )
    parser.add_argument(
        "--runtime",
        choices=VALID_RUNTIMES,
        default="touchhle+darling",
        help=(
            "experimental iOS runtime: touchhle+darling (default), touchhle (armv7), "
            "or darling (x86_64 simulator)"
        ),
    )
    parser.add_argument(
        "--distro",
        choices=VALID_DISTROS,
        default="debian",
        help="guest Linux userspace distribution: debian, ubuntu, or host (default: debian)",
    )
    parser.add_argument(
        "--kernel-source",
        "--source",
        dest="kernel_source",
        choices=VALID_KERNEL_SOURCES,
        default="host",
        help="kernel source: local host kernel ('host') or reproducible 6.12 LTS ('lts-mini')",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="path to x86_64 Linux bzImage / vmlinuz for --kernel-source host",
    )
    parser.add_argument(
        "--mock-rootfs",
        default=None,
        help="offline rootfs directory to merge into initramfs-ios.cpio.gz (for reproducible builds/CI)",
    )
    parser.add_argument(
        "--kconfig",
        default=str(DEFAULT_IOS_KCONFIG),
        help="kconfig fragment path (default: tools/app_domain/rustic_app.config)",
    )
    parser.add_argument(
        "--no-agent",
        action="store_true",
        help="embed fallback /init shell script instead of compiling static rustic-app-agent ELF",
    )
    parser.add_argument(
        "--lts-version",
        default=dd_builder.DEFAULT_LTS_VERSION,
        help=f"Linux 6.12 LTS version for --kernel-source lts-mini (default: {dd_builder.DEFAULT_LTS_VERSION})",
    )
    parser.add_argument(
        "--lts-sha256",
        default=None,
        help="explicit expected SHA-256 hex digest for upstream linux-6.12*.tar.xz",
    )
    parser.add_argument(
        "--lts-cache-dir",
        default=str(dd_builder.DEFAULT_LTS_CACHE_DIR),
        help="cache directory for upstream Linux LTS tarball/build",
    )
    parser.add_argument(
        "--lts-tarball",
        default=None,
        help="optional local linux-6.12*.tar.xz tarball path",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="parallel make jobs for --kernel-source lts-mini",
    )
    parser.add_argument(
        "--dry-run",
        "--plan-only",
        dest="dry_run",
        action="store_true",
        help="print deterministic JSON build plan and exit without compiling or writing files",
    )
    parser.add_argument(
        "--manifest-only",
        action="store_true",
        help="write only SPDX-2.3 manifest.json to --output without building kernel or initramfs",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.dry_run:
        try:
            plan = plan_ios_app_domain_build(
                runtime=args.runtime,
                distro=args.distro,
                kernel_source=args.kernel_source,
                out_dir=Path(args.output),
                kconfig_fragment=Path(args.kconfig),
                lts_version=args.lts_version,
                lts_cache_dir=Path(args.lts_cache_dir),
                jobs=args.jobs,
            )
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(plan, indent=2))
        return 0

    if args.manifest_only:
        try:
            manifest = write_ios_manifest_only(
                out_dir=Path(args.output),
                runtime=args.runtime,
                distro=args.distro,
                kernel_source=args.kernel_source,
                kconfig_fragment=Path(args.kconfig),
                lts_version=args.lts_version,
                lts_cache_dir=Path(args.lts_cache_dir),
                jobs=args.jobs,
            )
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(
            f"iOS App-Domain manifest ready in {Path(args.output).resolve()}:\n"
            f"  runtime:    {manifest['runtime']} (touchhle={manifest['ios_touchhle']}, "
            f"darling={manifest['ios_sim_darling']})\n"
            f"  target dir: {manifest['guest_bundle_dir']}"
        )
        return 0

    try:
        manifest = build_ios_app_domain(
            out_dir=Path(args.output),
            runtime=args.runtime,
            distro=args.distro,
            kernel_source=args.kernel_source,
            kernel_path=Path(args.kernel) if args.kernel else None,
            mock_rootfs=Path(args.mock_rootfs) if args.mock_rootfs else None,
            embed_agent=not args.no_agent,
            kconfig_fragment=Path(args.kconfig),
            lts_version=args.lts_version,
            lts_sha256=args.lts_sha256,
            lts_cache_dir=Path(args.lts_cache_dir),
            lts_tarball=Path(args.lts_tarball) if args.lts_tarball else None,
            jobs=args.jobs,
        )
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(
        f"iOS App-Domain bundle ready in {Path(args.output).resolve()}:\n"
        f"  runtime:   {manifest['runtime']} | distro: {manifest['distro']}\n"
        f"  source:    {manifest['source']} (kernel {manifest['kernel_version']})\n"
        f"  init:      {manifest['init_kind']} ({manifest['agent_bytes']:,} bytes)\n"
        f"  bzImage:   {manifest['bzimage_bytes']:,} bytes (sha256 {manifest['bzimage_sha256'][:16]}...)\n"
        f"  initramfs: {manifest['initramfs_bytes']:,} bytes ({manifest['rootfs_file_count']} rootfs files)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
