# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline RusticOS Windows App-Domain bundle (`bzImage`,
`initramfs-win.cpio.gz` with embedded static `/init` `rustic-app-agent`,
static `/usr/bin/rustic-wayland-bridge` proxy compositor, `/usr/bin/rustic-wine-launch`
wrapper, `winewayland.reg` native Wayland registry template, and SPDX-2.3
`manifest.json`) without committing any GPL/LGPL/MPL/proprietary Wine, DXVK,
Proton, kernel, or compiled C ELF binaries into Git.

Supported Wine runtimes:
- `wine-wow64` (default): Upstream Wine64 + WoW64 32-bit compatibility (`CONFIG_IA32_EMULATION`).
- `proton-ge`: Proton-GE custom runtime with DXVK/VKD3D gaming/app compatibility layer.

Supported graphics translation stacks:
- `dxvk` (default): Direct3D 8/9/10/11 over Vulkan + VKD3D D3D12 support.
- `vkd3d`: Direct3D 12-first VKD3D-Proton + DXVK fallback over Vulkan.
- `swrast`: Pure software Mesa lavapipe/llvmpipe fallback (no host GPU passthrough required).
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

DEFAULT_OUT_DIR = Path("artifacts/win-domain")
DEFAULT_WIN_KCONFIG = app_builder.DEFAULT_APP_KCONFIG
WINE_PREFIX_ROOT = "/var/apps/wine"
WINE_WAYLAND_REG_PATH = "/etc/rustic-win-domain/winewayland.reg"
WINE_LAUNCH_WRAPPER_PATH = "/usr/bin/rustic-wine-launch"
WIN_DOMAIN_CONF_PATH = "/etc/rustic-win-domain.conf"

VALID_RUNTIMES: tuple[str, ...] = ("wine-wow64", "proton-ge")
VALID_GRAPHICS: tuple[str, ...] = ("dxvk", "vkd3d", "swrast")
VALID_DISTROS: tuple[str, ...] = app_builder.VALID_DISTROS

REQUIRED_WOW64_KCONFIG: dict[str, str] = {
    "CONFIG_64BIT": "y",
    "CONFIG_IA32_EMULATION": "y",
    "CONFIG_FUTEX": "y",
    "CONFIG_USERFAULTFD": "y",
    "CONFIG_VIRTIO_FS": "y",
    "CONFIG_VIRTIO_VSOCKETS": "y",
}

WIN_BASE_PACKAGES: dict[str, tuple[str, ...]] = {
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
        "libgnutls30",
    ),
    "alpine": (
        "musl",
        "busybox",
        "ca-certificates",
        "font-dejavu",
        "font-liberation",
        "font-noto",
        "wayland-libs-client",
        "wayland-libs-egl",
        "pipewire-pulse",
        "freetype",
        "gnutls",
    ),
    "host": (
        "ca-certificates",
        "wayland-client",
        "fonts-dejavu",
    ),
}

WIN_RUNTIME_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "debian": {
        "wine-wow64": ("wine64", "wine32", "winetricks", "cabextract"),
        "proton-ge": ("wine64", "wine32", "winetricks", "python3", "proton-ge-custom"),
    },
    "alpine": {
        "wine-wow64": ("wine", "wine64", "wine32", "winetricks"),
        "proton-ge": ("wine", "wine64", "winetricks", "python3", "proton-ge-custom"),
    },
    "host": {
        "wine-wow64": ("wine64", "wine32", "winetricks"),
        "proton-ge": ("wine64", "wine32", "winetricks", "proton-ge-custom"),
    },
}

WIN_GRAPHICS_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "debian": {
        "dxvk": ("dxvk", "vkd3d", "mesa-vulkan-drivers", "libvulkan1"),
        "vkd3d": ("vkd3d", "dxvk", "mesa-vulkan-drivers", "libvulkan1"),
        "swrast": ("mesa-vulkan-drivers", "libgl1-mesa-dri", "libvulkan1"),
    },
    "alpine": {
        "dxvk": ("dxvk", "vkd3d", "mesa-vulkan-drivers", "vulkan-loader"),
        "vkd3d": ("vkd3d", "dxvk", "mesa-vulkan-drivers", "vulkan-loader"),
        "swrast": ("mesa-vulkan-swrast", "mesa-dri-gallium", "vulkan-loader"),
    },
    "host": {
        "dxvk": ("dxvk", "vkd3d", "mesa-vulkan-drivers"),
        "vkd3d": ("vkd3d", "dxvk", "mesa-vulkan-drivers"),
        "swrast": ("mesa-vulkan-drivers",),
    },
}

WINE_WAYLAND_REG = """Windows Registry Editor Version 5.00

; SPDX-License-Identifier: Apache-2.0
; RusticOS Windows App-Domain native Wine Wayland driver template.
; Routes Wine windows directly to `rustic-wayland-bridge` via `winewayland.drv`
; without running an X11 or XWayland server inside the micro-VM.

[HKEY_CURRENT_USER\\Software\\Wine\\Drivers]
"Graphics"="wayland"

[HKEY_CURRENT_USER\\Software\\Wine\\Wayland Driver]
"EnableDecorations"="N"

[HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides]
"mscoree"=""
"mshtml"=""
"""

WINE_LAUNCH_WRAPPER = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# RusticOS Windows App-Domain isolated Wine64/WoW64 + DXVK Wayland launcher.
set -eu

PREFIX_ROOT="${RUSTIC_WINE_ROOT:-/var/apps/wine}"
PREFIX_NAME="${RUSTIC_WINE_PREFIX:-default}"
case "$PREFIX_NAME" in
    ""|.*|*/*|*..*)
        echo "rustic-wine-launch: invalid Wine prefix name: $PREFIX_NAME" >&2
        exit 2
        ;;
esac

export WINEPREFIX="${WINEPREFIX:-$PREFIX_ROOT/$PREFIX_NAME}"
export WINEARCH="${WINEARCH:-win64}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-rustic}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run}"
export HOME="${HOME:-/home}"
export WINEDLLOVERRIDES="${WINEDLLOVERRIDES:-mscoree,mshtml=}"
export DXVK_STATE_CACHE_PATH="${DXVK_STATE_CACHE_PATH:-$WINEPREFIX/dxvk}"
export DXVK_LOG_LEVEL="${DXVK_LOG_LEVEL:-none}"

mkdir -p "$WINEPREFIX/drive_c" "$DXVK_STATE_CACHE_PATH"
chmod 0700 "$WINEPREFIX" 2>/dev/null || true

if [ "$#" -lt 1 ]; then
    echo "usage: rustic-wine-launch <program.exe|installer.msi> [args...]" >&2
    exit 64
fi

TARGET="$1"
shift
case "$TARGET" in
    *.msi|*.MSI|*.Msi)
        if command -v msiexec >/dev/null 2>&1; then
            exec msiexec /i "$TARGET" "$@"
        fi
        ;;
esac

if [ -x /opt/proton-ge/proton ]; then
    exec /opt/proton-ge/proton run "$TARGET" "$@"
elif command -v wine64 >/dev/null 2>&1; then
    exec wine64 "$TARGET" "$@"
elif command -v wine >/dev/null 2>&1; then
    exec wine "$TARGET" "$@"
else
    echo "rustic-wine-launch: wine64/proton runtime not found in Windows App-Domain" >&2
    exit 127
fi
"""

FALLBACK_WIN_INIT_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fallback shell init when built with --no-agent.
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t virtiofs rustic_home /home 2>/dev/null || true
mkdir -p /var/apps/wine
chmod 0700 /var/apps/wine 2>/dev/null || true
echo "RUSTIC-WIN-APP:READY"
exec /bin/sh 2>/dev/null || sleep 1
"""


def resolve_win_packages(distro: str, runtime: str, graphics: str) -> list[str]:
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
        WIN_BASE_PACKAGES[distro],
        WIN_RUNTIME_PACKAGES[distro][runtime],
        WIN_GRAPHICS_PACKAGES[distro][graphics],
    )
    for group in groups:
        for pkg in group:
            if pkg not in seen:
                seen.add(pkg)
                pkgs.append(pkg)
    return pkgs


def win_spdx_provenance(distro: str, runtime: str, graphics: str) -> dict[str, object]:
    """Return SPDX-2.3 provenance metadata for an offline Windows App-Domain bundle."""
    userspace_licenses = [
        "LGPL-2.1-or-later (Wine/WoW64, locally assembled only, never committed to Git)",
        "MIT (Mesa Vulkan/Wayland userspace, never committed to Git)",
    ]
    if runtime == "proton-ge":
        userspace_licenses.append(
            "BSD-3-Clause AND LGPL-2.1-or-later (Proton-GE, locally assembled only, never committed to Git)"
        )
    if graphics in ("dxvk", "vkd3d"):
        userspace_licenses.append("Zlib (DXVK, locally assembled only, never committed to Git)")
        userspace_licenses.append(
            "LGPL-2.1-or-later (vkd3d-proton, locally assembled only, never committed to Git)"
        )
    return {
        "spdx_version": "SPDX-2.3",
        "data_license": "CC0-1.0",
        "builder_license": "Apache-2.0",
        "agent_license": "Apache-2.0",
        "guest_kernel_license": "GPL-2.0-only",
        "guest_distro": distro,
        "wine_runtime": runtime,
        "graphics_stack": graphics,
        "guest_userspace_licenses": userspace_licenses,
        "tracked_in_git": False,
    }


def verify_wow64_kconfig(kconfig_fragment: Path) -> dict[str, str]:
    """Validate that `kconfig_fragment` enables required WoW64 & VirtIO symbols."""
    cfg_path = Path(kconfig_fragment).resolve()
    symbols = dd_builder.parse_kconfig_fragment(cfg_path)
    checked: dict[str, str] = {}
    for sym, expected in REQUIRED_WOW64_KCONFIG.items():
        actual = symbols.get(sym)
        if actual != expected:
            raise ValueError(
                f"kconfig {cfg_path} missing required WoW64/App-Domain symbol {sym}={expected} "
                f"(found {actual!r})"
            )
        checked[sym] = actual
    return checked


def plan_win_app_domain_build(
    *,
    runtime: str = "wine-wow64",
    graphics: str = "dxvk",
    distro: str = "debian",
    source: str = "host",
    out_dir: Path = DEFAULT_OUT_DIR,
    kconfig_fragment: Path = DEFAULT_WIN_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    jobs: int | None = None,
) -> dict[str, object]:
    """Compute a deterministic JSON build plan for the Windows App-Domain (side-effect free)."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if graphics not in VALID_GRAPHICS:
        raise ValueError(f"unsupported graphics {graphics!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if source not in ("host", "lts-mini"):
        raise ValueError(f"unsupported kernel source {source!r} (expected 'host' or 'lts-mini')")

    packages = resolve_win_packages(distro, runtime, graphics)
    kconfig_path = Path(kconfig_fragment).resolve()
    wow64_kconfig = verify_wow64_kconfig(kconfig_path)

    plan: dict[str, object] = {
        "schema": "rusticos-win-app-domain-plan-v1",
        "domain": "windows",
        "runtime": runtime,
        "graphics": graphics,
        "dxvk_enabled": graphics in ("dxvk", "vkd3d"),
        "distro": distro,
        "packages": packages,
        "kernel_source": source,
        "kconfig_fragment": str(kconfig_path),
        "wow64_kconfig": wow64_kconfig,
        "out_dir": str(Path(out_dir).resolve()),
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "wine_prefix_root": WINE_PREFIX_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "wayland_bridge_path": "/usr/bin/rustic-wayland-bridge",
        "wine_launch_wrapper_path": WINE_LAUNCH_WRAPPER_PATH,
        "wine_launch_wrapper": WINE_LAUNCH_WRAPPER,
        "winewayland_reg_path": WINE_WAYLAND_REG_PATH,
        "winewayland_reg": WINE_WAYLAND_REG,
        "wine_wayland_driver": "winewayland.drv",
        "spdx": win_spdx_provenance(distro, runtime, graphics),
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


def _collect_win_rootfs_tree(rootfs_dir: Path) -> tuple[set[str], list[tuple[str, int, bytes]]]:
    """Walk `rootfs_dir` safely and collect directories and regular files for CPIO packing."""
    root = rootfs_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"rootfs directory not found: {root}")

    reserved = {
        "init",
        WIN_DOMAIN_CONF_PATH.lstrip("/"),
        WINE_WAYLAND_REG_PATH.lstrip("/"),
        WINE_LAUNCH_WRAPPER_PATH.lstrip("/"),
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


def build_win_initramfs_cpio_gz(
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
    """Build a deterministic SVR4 `newc` gzipped `initramfs-win.cpio.gz`."""
    dirs: set[str] = {
        "bin",
        "dev",
        "etc",
        "etc/rustic-win-domain",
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
        "var/apps/wine",
    }
    files: list[tuple[str, int, bytes]] = []

    rootfs_count = 0
    if mock_rootfs is not None:
        extra_dirs, extra_files = _collect_win_rootfs_tree(mock_rootfs)
        dirs.update(extra_dirs)
        files.extend(extra_files)
        rootfs_count = len(extra_files)

    files.append(("init", 0o100755, init_bytes))
    if wayland_bridge_bytes is not None:
        files.append(("usr/bin/rustic-wayland-bridge", 0o100755, wayland_bridge_bytes))
    files.append(
        (
            WINE_LAUNCH_WRAPPER_PATH.lstrip("/"),
            0o100755,
            WINE_LAUNCH_WRAPPER.encode("utf-8"),
        )
    )
    files.append(
        (
            WINE_WAYLAND_REG_PATH.lstrip("/"),
            0o100644,
            WINE_WAYLAND_REG.encode("utf-8"),
        )
    )

    dxvk_flag = 1 if graphics in ("dxvk", "vkd3d") else 0
    conf_text = (
        f"domain=windows\n"
        f"distro={distro}\n"
        f"runtime={runtime}\n"
        f"graphics={graphics}\n"
        f"dxvk={dxvk_flag}\n"
        f"source={source}\n"
        f"kernel_version={kernel_version}\n"
        f"init_kind={init_kind}\n"
        f"wayland_bridge={'/usr/bin/rustic-wayland-bridge' if wayland_bridge_bytes is not None else 'none'}\n"
        f"wine_launch_wrapper={WINE_LAUNCH_WRAPPER_PATH}\n"
        f"winewayland_reg={WINE_WAYLAND_REG_PATH}\n"
        f"wine_prefix_root={WINE_PREFIX_ROOT}\n"
        f"virtiofs_home_tag={app_builder.VIRTIOFS_HOME_TAG}\n"
        f"vsock_app_ctrl_port={app_builder.VSOCK_PORTS['app_ctrl']}\n"
        f"vsock_clipboard_port={app_builder.VSOCK_PORTS['clipboard']}\n"
        f"vsock_wayland_port={app_builder.VSOCK_PORTS['wayland']}\n"
        f"rootfs_file_count={rootfs_count}\n"
    )
    files.append((WIN_DOMAIN_CONF_PATH.lstrip("/"), 0o100644, conf_text.encode("utf-8")))

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        dir_mode = 0o040700 if directory == "var/apps/wine" else 0o040755
        archive.extend(dd_builder.encode_cpio_entry(ino, dir_mode, 2, directory))
        ino += 1
    for rel_path, mode, data in sorted(files, key=lambda item: item[0]):
        archive.extend(dd_builder.encode_cpio_entry(ino, mode, 1, rel_path, data))
        ino += 1
    archive.extend(dd_builder.encode_cpio_entry(0, 0, 1, "TRAILER!!!"))
    return gzip.compress(bytes(archive), compresslevel=6, mtime=0), rootfs_count


def build_win_app_domain(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    runtime: str = "wine-wow64",
    graphics: str = "dxvk",
    distro: str = "debian",
    source: str = "host",
    kernel_path: Path | None = None,
    mock_rootfs: Path | None = None,
    embed_agent: bool = True,
    agent_dir: Path = app_builder.AGENT_SRC_DIR,
    bridge_dir: Path = app_builder.WAYLAND_BRIDGE_SRC_DIR,
    kconfig_fragment: Path = DEFAULT_WIN_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_sha256: str | None = None,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    lts_tarball: Path | None = None,
    jobs: int | None = None,
) -> dict[str, object]:
    """Assemble `<out_dir>/{bzImage,initramfs-win.cpio.gz,manifest.json}` offline."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if graphics not in VALID_GRAPHICS:
        raise ValueError(f"unsupported graphics {graphics!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if source not in ("host", "lts-mini"):
        raise ValueError(f"unsupported kernel source {source!r}")

    packages = resolve_win_packages(distro, runtime, graphics)
    wow64_kconfig = verify_wow64_kconfig(kconfig_fragment)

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
        init_bytes = FALLBACK_WIN_INIT_SCRIPT.encode("utf-8")
        init_kind = "fallback-shell-script"

    initrd_bytes, rootfs_file_count = build_win_initramfs_cpio_gz(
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
    (out / "initramfs-win.cpio.gz").write_bytes(initrd_bytes)

    spdx = win_spdx_provenance(distro, runtime, graphics)
    manifest: dict[str, object] = {
        "schema": "rusticos-win-app-domain-v1",
        "domain": "windows",
        "spdx": spdx,
        "license_note": (
            "Locally assembled offline by the user. Do NOT commit GPL kernel binaries, "
            "LGPL Wine/Proton/DXVK blobs, or compiled C ELF binaries to Git."
        ),
        "runtime": runtime,
        "graphics": graphics,
        "dxvk_enabled": graphics in ("dxvk", "vkd3d"),
        "distro": distro,
        "packages": packages,
        "wow64_kconfig": wow64_kconfig,
        "source": source,
        "kernel_version": kver,
        "kernel_source": str(src_kernel),
        "init_kind": init_kind,
        "initramfs_filename": "initramfs-win.cpio.gz",
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "wine_prefix_root": WINE_PREFIX_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "wine_launch_wrapper": WINE_LAUNCH_WRAPPER_PATH,
        "winewayland_reg": WINE_WAYLAND_REG_PATH,
        "win_domain_conf": WIN_DOMAIN_CONF_PATH,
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
        default="wine-wow64",
        help="Windows translation runtime: wine-wow64 or proton-ge (default: wine-wow64)",
    )
    parser.add_argument(
        "--graphics",
        choices=VALID_GRAPHICS,
        default="dxvk",
        help="Direct3D translation stack: dxvk, vkd3d, or swrast (default: dxvk)",
    )
    parser.add_argument(
        "--distro",
        choices=VALID_DISTROS,
        default="debian",
        help="guest Linux userspace distribution: alpine, debian, or host (default: debian)",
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
        help="output directory for bzImage, initramfs-win.cpio.gz, manifest.json (default: artifacts/win-domain)",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="path to x86_64 Linux bzImage / vmlinuz for --source host",
    )
    parser.add_argument(
        "--mock-rootfs",
        default=None,
        help="offline rootfs directory to merge into initramfs-win.cpio.gz (for reproducible builds/CI)",
    )
    parser.add_argument(
        "--kconfig",
        default=str(DEFAULT_WIN_KCONFIG),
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
            plan = plan_win_app_domain_build(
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
        manifest = build_win_app_domain(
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
        f"Windows App-Domain bundle ready in {Path(args.out).resolve()}:\n"
        f"  runtime:   {manifest['runtime']} | graphics: {manifest['graphics']} | distro: {manifest['distro']}\n"
        f"  source:    {manifest['source']} (kernel {manifest['kernel_version']})\n"
        f"  init:      {manifest['init_kind']} ({manifest['agent_bytes']:,} bytes)\n"
        f"  bzImage:   {manifest['bzimage_bytes']:,} bytes (sha256 {manifest['bzimage_sha256'][:16]}...)\n"
        f"  initramfs: {manifest['initramfs_bytes']:,} bytes ({manifest['rootfs_file_count']} rootfs files)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
