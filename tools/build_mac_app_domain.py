# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline RusticOS macOS App-Domain bundle (`bzImage`,
`initramfs-mac.cpio.gz` with embedded static `/init` `rustic-app-agent`,
static `/usr/bin/rustic-wayland-bridge` proxy compositor, `/usr/bin/rustic-mac-launch`
wrapper, `/etc/rustic-mac-domain.conf`, and SPDX-2.3 `manifest.json`) without
committing any Apple proprietary files, GPL/APSL Darling binaries, kernel images,
or compiled C ELF binaries into Git.

Supported macOS compatibility runtime:
- `darling` (default): Userspace `darlingserver` + Mach/Darwin translation layer
  running inside a RusticOS Linux 6.12 LTS micro-VM.

Supported graphics translation stacks:
- `wayland-xwayland` (default): XWayland + Mesa EGL/GL routed over `rustic-wayland-bridge`.
- `vulkan-molten`: XWayland + Mesa Vulkan drivers for experimental MoltenVK/Vulkan translation.
- `swrast`: Software Mesa llvmpipe/lavapipe fallback (no host GPU passthrough required).

Compatibility scope (honest boundary):
- Targets x86-64 Mach-O CLI/POSIX/Darwin tools, developer utilities (e.g. Homebrew),
  and open-source AppKit/CoreFoundation/X11/OpenGL apps supported by Darling.
- Does NOT run Apple Silicon (`arm64` / `CPU_TYPE_ARM64`) only Mach-O binaries
  (cleanly rejected as `macho_arm64_unsupported`), proprietary Apple frameworks
  (Metal, SwiftUI, closed AppKit/Finder/iCloud/App Store/FairPlay DRM), or signed
  macOS kernel extensions. Zero Apple proprietary files are shipped or required.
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

DEFAULT_OUT_DIR = Path("artifacts/mac-domain")
DEFAULT_MAC_KCONFIG = app_builder.DEFAULT_APP_KCONFIG
MAC_PREFIX_ROOT = "/var/apps/mac"
MAC_LAUNCH_WRAPPER_PATH = "/usr/bin/rustic-mac-launch"
MAC_DOMAIN_CONF_PATH = "/etc/rustic-mac-domain.conf"

VALID_RUNTIMES: tuple[str, ...] = ("darling",)
VALID_GRAPHICS: tuple[str, ...] = ("wayland-xwayland", "vulkan-molten", "swrast")
VALID_DISTROS: tuple[str, ...] = ("debian", "ubuntu", "host")

REQUIRED_DARLING_KCONFIG: dict[str, str] = {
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
    "Honest Darling/macOS App-Domain scope: supports x86-64 Mach-O (CPU_TYPE_X86_64) "
    "POSIX/Darwin CLI tools, developer utilities, and open-source AppKit/CoreFoundation/"
    "X11/OpenGL GUI apps via userspace darlingserver + XWayland/Mesa on Linux 6.12 LTS. "
    "Explicitly NOT supported: Apple Silicon (arm64 / CPU_TYPE_ARM64) only Mach-O binaries "
    "(rejected cleanly with macho_arm64_unsupported), proprietary Apple frameworks "
    "(Metal, SwiftUI, Finder, iCloud, App Store, FairPlay DRM), and macOS kernel extensions. "
    "Zero Apple proprietary files or Darling GPL binaries are ever committed to Git."
)

COMPATIBILITY_SCOPE: dict[str, object] = {
    "supported_architectures": ["x86_64 (CPU_TYPE_X86_64)", "i386 (CPU_TYPE_I386, legacy)"],
    "rejected_architectures": ["arm64 (CPU_TYPE_ARM64 -> macho_arm64_unsupported)"],
    "supported_workloads": [
        "x86-64 Mach-O CLI and POSIX/Darwin developer tools",
        "Universal Fat Mach-O bundles containing an x86-64 slice",
        ".app bundle Info.plist resolution, .dmg disk images, and .pkg installers",
        "Open-source AppKit/CoreFoundation/X11/OpenGL apps via XWayland + rustic-wayland-bridge",
    ],
    "unsupported_workloads": [
        "Apple Silicon (arm64-only) binaries without an x86-64 Mach-O slice",
        "Proprietary Apple Metal, SwiftUI, Finder, iCloud, App Store, or FairPlay DRM apps",
        "Signed macOS kernel extensions (kexts / DriverKit)",
    ],
    "apple_proprietary_files_included": False,
    "darling_binaries_in_git": False,
    "honesty_note": COMPATIBILITY_SCOPE_NOTE,
}

MAC_BASE_PACKAGES: dict[str, tuple[str, ...]] = {
    "debian": (
        "base-files",
        "ca-certificates",
        "fonts-dejavu-core",
        "fonts-liberation",
        "fonts-noto-core",
        "libwayland-client0",
        "libwayland-egl1",
        "pipewire-audio",
        "libfreetype6",
        "libxml2",
        "dmg2img",
        "xar",
        "cpio",
        "gzip",
    ),
    "ubuntu": (
        "base-files",
        "ca-certificates",
        "fonts-dejavu-core",
        "fonts-liberation",
        "fonts-noto-core",
        "libwayland-client0",
        "libwayland-egl1",
        "pipewire-audio",
        "libfreetype6",
        "libxml2",
        "dmg2img",
        "xar",
        "cpio",
        "gzip",
    ),
    "host": (
        "ca-certificates",
        "wayland-client",
        "fonts-dejavu",
        "dmg2img",
        "xar",
    ),
}

MAC_RUNTIME_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "debian": {
        "darling": ("darling", "darlingserver", "libfuse3-3", "libelf1"),
    },
    "ubuntu": {
        "darling": ("darling", "darlingserver", "libfuse3-3", "libelf1"),
    },
    "host": {
        "darling": ("darling", "darlingserver"),
    },
}

MAC_GRAPHICS_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "debian": {
        "wayland-xwayland": (
            "xwayland",
            "libegl-mesa0",
            "libgl1-mesa-dri",
            "libvulkan1",
            "libx11-6",
            "libxext6",
        ),
        "vulkan-molten": (
            "xwayland",
            "mesa-vulkan-drivers",
            "libvulkan1",
            "libegl-mesa0",
            "libgl1-mesa-dri",
        ),
        "swrast": (
            "xwayland",
            "mesa-vulkan-drivers",
            "libgl1-mesa-dri",
            "libegl-mesa0",
        ),
    },
    "ubuntu": {
        "wayland-xwayland": (
            "xwayland",
            "libegl-mesa0",
            "libgl1-mesa-dri",
            "libvulkan1",
            "libx11-6",
            "libxext6",
        ),
        "vulkan-molten": (
            "xwayland",
            "mesa-vulkan-drivers",
            "libvulkan1",
            "libegl-mesa0",
            "libgl1-mesa-dri",
        ),
        "swrast": (
            "xwayland",
            "mesa-vulkan-drivers",
            "libgl1-mesa-dri",
            "libegl-mesa0",
        ),
    },
    "host": {
        "wayland-xwayland": ("xwayland", "mesa-dri"),
        "vulkan-molten": ("xwayland", "mesa-vulkan-drivers"),
        "swrast": ("xwayland", "mesa-dri"),
    },
}

MAC_LAUNCH_WRAPPER = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# RusticOS macOS App-Domain isolated Darling launcher wrapper.
set -eu

PREFIX_ROOT="${RUSTIC_MAC_ROOT:-/var/apps/mac}"
PREFIX_NAME="${RUSTIC_MAC_PREFIX:-default}"
case "$PREFIX_NAME" in
    ""|.*|*/*|*..*)
        echo "rustic-mac-launch: invalid macOS prefix name: $PREFIX_NAME" >&2
        exit 2
        ;;
esac

export DPREFIX="${DPREFIX:-$PREFIX_ROOT/$PREFIX_NAME}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-rustic}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run}"
export GDK_BACKEND="${GDK_BACKEND:-wayland}"
export RUSTIC_MAC_DOMAIN=1
export HOME="${HOME:-/home}"

mkdir -p "$DPREFIX/Applications" "$DPREFIX/Users/rustic"
chmod 0700 "$DPREFIX" 2>/dev/null || true

if [ "$#" -lt 1 ]; then
    echo "usage: rustic-mac-launch <App.app|Package.pkg|Image.dmg|macho-bin> [args...]" >&2
    exit 64
fi

TARGET="$1"
shift

DARLING_BIN="${RUSTIC_DARLING_BIN:-}"
if [ -z "$DARLING_BIN" ]; then
    if command -v darling >/dev/null 2>&1; then
        DARLING_BIN="$(command -v darling)"
    else
        echo "rustic-mac-launch: darling runtime not found in macOS App-Domain" >&2
        exit 127
    fi
fi

case "$TARGET" in
    *.pkg|*.PKG|*.Pkg)
        exec "$DARLING_BIN" shell installer -pkg "$TARGET" -target / "$@"
        ;;
    *.dmg|*.DMG|*.Dmg)
        exec "$DARLING_BIN" shell hdiutil attach "$TARGET" "$@"
        ;;
    *)
        exec "$DARLING_BIN" shell "$TARGET" "$@"
        ;;
esac
"""

FALLBACK_MAC_INIT_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fallback shell init when built with --no-agent.
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t virtiofs rustic_home /home 2>/dev/null || true
mkdir -p /var/apps/mac
chmod 0700 /var/apps/mac 2>/dev/null || true
echo "RUSTIC-MAC-APP:READY"
exec /bin/sh 2>/dev/null || sleep 1
"""


def resolve_mac_packages(distro: str, runtime: str, graphics: str) -> list[str]:
    """Compute a deterministic deduplicated package list for `(distro, runtime, graphics)`."""
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r} (valid: {', '.join(VALID_DISTROS)})")
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r} (valid: {', '.join(VALID_RUNTIMES)})")
    if graphics not in VALID_GRAPHICS:
        raise ValueError(f"unsupported graphics {graphics!r} (valid: {', '.join(VALID_GRAPHICS)})")

    seen: set[str] = set()
    pkgs: list[str] = []
    groups = (
        MAC_BASE_PACKAGES[distro],
        MAC_RUNTIME_PACKAGES[distro][runtime],
        MAC_GRAPHICS_PACKAGES[distro][graphics],
    )
    for group in groups:
        for pkg in group:
            if pkg not in seen:
                seen.add(pkg)
                pkgs.append(pkg)
    return pkgs


def mac_spdx_provenance(distro: str, runtime: str, graphics: str) -> dict[str, object]:
    """Return SPDX-2.3 provenance metadata for an offline macOS App-Domain bundle."""
    userspace_licenses = [
        "GPL-3.0-only AND APSL-2.0 (Darling / darlingserver, locally assembled only, never committed to Git)",
        "MIT (XWayland / Mesa / Wayland userspace, locally assembled only, never committed to Git)",
        "GPL-2.0-only AND BSD-3-Clause (dmg2img / xar archive helpers, locally assembled only, never committed to Git)",
    ]
    return {
        "spdx_version": "SPDX-2.3",
        "data_license": "CC0-1.0",
        "builder_license": "Apache-2.0",
        "agent_license": "Apache-2.0",
        "guest_kernel_license": "GPL-2.0-only",
        "guest_distro": distro,
        "mac_runtime": runtime,
        "graphics_stack": graphics,
        "guest_userspace_licenses": userspace_licenses,
        "apple_proprietary_files_included": False,
        "tracked_in_git": False,
    }


def verify_darling_kconfig(kconfig_fragment: Path) -> dict[str, str]:
    """Validate that `kconfig_fragment` enables required Darling userspace & VirtIO symbols."""
    cfg_path = Path(kconfig_fragment).resolve()
    symbols = dd_builder.parse_kconfig_fragment(cfg_path)
    checked: dict[str, str] = {}
    for sym, expected in REQUIRED_DARLING_KCONFIG.items():
        actual = symbols.get(sym)
        if actual != expected:
            raise ValueError(
                f"kconfig {cfg_path} missing required Darling/App-Domain symbol {sym}={expected} "
                f"(found {actual!r})"
            )
        checked[sym] = actual
    return checked


def plan_mac_app_domain_build(
    *,
    runtime: str = "darling",
    graphics: str = "wayland-xwayland",
    distro: str = "debian",
    source: str = "host",
    out_dir: Path = DEFAULT_OUT_DIR,
    kconfig_fragment: Path = DEFAULT_MAC_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    jobs: int | None = None,
) -> dict[str, object]:
    """Compute a deterministic JSON build plan for the macOS App-Domain (side-effect free)."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if graphics not in VALID_GRAPHICS:
        raise ValueError(f"unsupported graphics {graphics!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if source not in ("host", "lts-mini"):
        raise ValueError(f"unsupported kernel source {source!r} (expected 'host' or 'lts-mini')")

    packages = resolve_mac_packages(distro, runtime, graphics)
    kconfig_path = Path(kconfig_fragment).resolve()
    darling_kconfig = verify_darling_kconfig(kconfig_path)

    plan: dict[str, object] = {
        "schema": "rusticos-mac-app-domain-plan-v1",
        "domain": "macos",
        "runtime": runtime,
        "runtime_architecture": "userspace darlingserver + Mach/Darwin layer on Linux 6.12 LTS",
        "graphics": graphics,
        "gui_enabled": True,
        "distro": distro,
        "packages": packages,
        "kernel_source": source,
        "kconfig_fragment": str(kconfig_path),
        "darling_kconfig": darling_kconfig,
        "out_dir": str(Path(out_dir).resolve()),
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "mac_prefix_root": MAC_PREFIX_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "wayland_bridge_path": "/usr/bin/rustic-wayland-bridge",
        "mac_launch_wrapper_path": MAC_LAUNCH_WRAPPER_PATH,
        "mac_launch_wrapper": MAC_LAUNCH_WRAPPER,
        "mac_domain_conf_path": MAC_DOMAIN_CONF_PATH,
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "spdx": mac_spdx_provenance(distro, runtime, graphics),
    }
    if source == "lts-mini":
        lts_plan = dd_builder.plan_lts_mini_build(
            version=lts_version,
            cache_dir=lts_cache_dir,
            kconfig_fragment=kconfig_path,
            jobs=jobs,
        )
        lts_plan["missing_prereqs"] = dd_builder.check_lts_build_prereqs()
        plan["lts_kernel_plan"] = lts_plan
    return plan


def _collect_mac_rootfs_tree(rootfs_dir: Path) -> tuple[set[str], list[tuple[str, int, bytes]]]:
    """Walk `rootfs_dir` safely and collect directories and regular files for CPIO packing."""
    root = rootfs_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"rootfs directory not found: {root}")

    reserved = {
        "init",
        MAC_DOMAIN_CONF_PATH.lstrip("/"),
        MAC_LAUNCH_WRAPPER_PATH.lstrip("/"),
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


def build_mac_initramfs_cpio_gz(
    *,
    runtime: str,
    graphics: str,
    distro: str,
    kernel_version: str,
    source: str,
    init_bytes: bytes,
    init_kind: str = "rustic-app-agent-elf",
    wayland_bridge_bytes: bytes | None = None,
    mock_rootfs: Path | None = None,
) -> tuple[bytes, int]:
    """Build a deterministic SVR4 `newc` gzipped `initramfs-mac.cpio.gz`."""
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
        "var/apps/mac",
    }
    files: list[tuple[str, int, bytes]] = []

    rootfs_count = 0
    if mock_rootfs is not None:
        extra_dirs, extra_files = _collect_mac_rootfs_tree(mock_rootfs)
        dirs.update(extra_dirs)
        files.extend(extra_files)
        rootfs_count = len(extra_files)

    files.append(("init", 0o100755, init_bytes))
    if wayland_bridge_bytes is not None:
        files.append(("usr/bin/rustic-wayland-bridge", 0o100755, wayland_bridge_bytes))
    files.append(
        (
            MAC_LAUNCH_WRAPPER_PATH.lstrip("/"),
            0o100755,
            MAC_LAUNCH_WRAPPER.encode("utf-8"),
        )
    )

    conf_text = (
        f"domain=macos\n"
        f"distro={distro}\n"
        f"runtime={runtime}\n"
        f"graphics={graphics}\n"
        f"gui=1\n"
        f"source={source}\n"
        f"kernel_version={kernel_version}\n"
        f"init_kind={init_kind}\n"
        f"wayland_bridge={'/usr/bin/rustic-wayland-bridge' if wayland_bridge_bytes is not None else 'none'}\n"
        f"mac_launch_wrapper={MAC_LAUNCH_WRAPPER_PATH}\n"
        f"mac_prefix_root={MAC_PREFIX_ROOT}\n"
        f"virtiofs_home_tag={app_builder.VIRTIOFS_HOME_TAG}\n"
        f"vsock_app_ctrl_port={app_builder.VSOCK_PORTS['app_ctrl']}\n"
        f"vsock_clipboard_port={app_builder.VSOCK_PORTS['clipboard']}\n"
        f"vsock_wayland_port={app_builder.VSOCK_PORTS['wayland']}\n"
        f"rootfs_file_count={rootfs_count}\n"
    )
    files.append((MAC_DOMAIN_CONF_PATH.lstrip("/"), 0o100644, conf_text.encode("utf-8")))

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        dir_mode = 0o040700 if directory == "var/apps/mac" else 0o040755
        archive.extend(dd_builder.encode_cpio_entry(ino, dir_mode, 2, directory))
        ino += 1
    for rel_path, mode, data in sorted(files, key=lambda item: item[0]):
        archive.extend(dd_builder.encode_cpio_entry(ino, mode, 1, rel_path, data))
        ino += 1
    archive.extend(dd_builder.encode_cpio_entry(0, 0, 1, "TRAILER!!!"))
    return gzip.compress(bytes(archive), compresslevel=6, mtime=0), rootfs_count


def build_mac_app_domain(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    runtime: str = "darling",
    graphics: str = "wayland-xwayland",
    distro: str = "debian",
    source: str = "host",
    kernel_path: Path | None = None,
    mock_rootfs: Path | None = None,
    embed_agent: bool = True,
    agent_dir: Path = app_builder.AGENT_SRC_DIR,
    bridge_dir: Path = app_builder.WAYLAND_BRIDGE_SRC_DIR,
    kconfig_fragment: Path = DEFAULT_MAC_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_sha256: str | None = None,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    lts_tarball: Path | None = None,
    jobs: int | None = None,
) -> dict[str, object]:
    """Assemble `<out_dir>/{bzImage,initramfs-mac.cpio.gz,manifest.json}` offline."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if graphics not in VALID_GRAPHICS:
        raise ValueError(f"unsupported graphics {graphics!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if source not in ("host", "lts-mini"):
        raise ValueError(f"unsupported kernel source {source!r}")

    packages = resolve_mac_packages(distro, runtime, graphics)
    darling_kconfig = verify_darling_kconfig(kconfig_fragment)

    if source == "lts-mini":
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
        init_bytes = FALLBACK_MAC_INIT_SCRIPT.encode("utf-8")
        init_kind = "fallback-shell-script"

    initrd_bytes, rootfs_file_count = build_mac_initramfs_cpio_gz(
        runtime=runtime,
        graphics=graphics,
        distro=distro,
        kernel_version=kver,
        source=source,
        init_bytes=init_bytes,
        init_kind=init_kind,
        wayland_bridge_bytes=wayland_bridge_bytes,
        mock_rootfs=mock_rootfs,
    )

    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "bzImage").write_bytes(bz_bytes)
    (out / "initramfs-mac.cpio.gz").write_bytes(initrd_bytes)

    spdx = mac_spdx_provenance(distro, runtime, graphics)
    manifest: dict[str, object] = {
        "schema": "rusticos-mac-app-domain-v1",
        "domain": "macos",
        "spdx": spdx,
        "license_note": (
            "Locally assembled offline by the user. Do NOT commit Apple proprietary files, "
            "GPL kernel images, GPL/APSL Darling binaries, or compiled C ELF binaries to Git."
        ),
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "runtime": runtime,
        "graphics": graphics,
        "gui_enabled": True,
        "distro": distro,
        "packages": packages,
        "darling_kconfig": darling_kconfig,
        "source": source,
        "kernel_version": kver,
        "kernel_source": str(src_kernel),
        "init_kind": init_kind,
        "initramfs_filename": "initramfs-mac.cpio.gz",
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "mac_prefix_root": MAC_PREFIX_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "mac_launch_wrapper": MAC_LAUNCH_WRAPPER_PATH,
        "mac_domain_conf": MAC_DOMAIN_CONF_PATH,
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
        "--runtime",
        choices=VALID_RUNTIMES,
        default="darling",
        help="macOS translation runtime: darling (userspace darlingserver on Linux 6.12 LTS)",
    )
    parser.add_argument(
        "--graphics",
        choices=VALID_GRAPHICS,
        default="wayland-xwayland",
        help="GUI/graphics stack: wayland-xwayland, vulkan-molten, or swrast (default: wayland-xwayland)",
    )
    parser.add_argument(
        "--distro",
        choices=VALID_DISTROS,
        default="debian",
        help="guest Linux userspace distribution: debian, ubuntu, or host (default: debian)",
    )
    parser.add_argument(
        "--source",
        choices=("host", "lts-mini"),
        default="host",
        help="kernel source: local host kernel ('host') or reproducible 6.12 LTS ('lts-mini')",
    )
    parser.add_argument(
        "--out",
        "--out-dir",
        dest="out",
        default=str(DEFAULT_OUT_DIR),
        help="output directory for bzImage, initramfs-mac.cpio.gz, manifest.json (default: artifacts/mac-domain)",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="path to x86_64 Linux bzImage / vmlinuz for --source host",
    )
    parser.add_argument(
        "--mock-rootfs",
        default=None,
        help="offline rootfs directory to merge into initramfs-mac.cpio.gz (for reproducible builds/CI)",
    )
    parser.add_argument(
        "--kconfig",
        default=str(DEFAULT_MAC_KCONFIG),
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
        help=f"Linux 6.12 LTS version for --source lts-mini (default: {dd_builder.DEFAULT_LTS_VERSION})",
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
        help="parallel make jobs for --source lts-mini",
    )
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="print deterministic JSON build plan and exit without compiling",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.plan_only:
        try:
            plan = plan_mac_app_domain_build(
                runtime=args.runtime,
                graphics=args.graphics,
                distro=args.distro,
                source=args.source,
                out_dir=Path(args.out),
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

    try:
        manifest = build_mac_app_domain(
            out_dir=Path(args.out),
            runtime=args.runtime,
            graphics=args.graphics,
            distro=args.distro,
            source=args.source,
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
        f"macOS App-Domain bundle ready in {Path(args.out).resolve()}:\n"
        f"  runtime:   {manifest['runtime']} | graphics: {manifest['graphics']} | distro: {manifest['distro']}\n"
        f"  source:    {manifest['source']} (kernel {manifest['kernel_version']})\n"
        f"  init:      {manifest['init_kind']} ({manifest['agent_bytes']:,} bytes)\n"
        f"  bzImage:   {manifest['bzimage_bytes']:,} bytes (sha256 {manifest['bzimage_sha256'][:16]}...)\n"
        f"  initramfs: {manifest['initramfs_bytes']:,} bytes ({manifest['rootfs_file_count']} rootfs files)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
