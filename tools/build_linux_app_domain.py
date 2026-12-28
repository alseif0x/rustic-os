# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline RusticOS Linux App-Domain bundle (`bzImage`,
`initramfs-app.cpio.gz` with embedded static `/init` `rustic-app-agent`,
static `/usr/bin/rustic-wayland-bridge` proxy compositor, Wayland Firefox
wrapper, and SPDX-2.3 `manifest.json`) without committing any GPL/MPL
binaries, rootfs tarballs, or compiled ELFs into Git.

Supported distros:
- `alpine` (default): Lightweight musl userspace + Wayland + Firefox/dev/Wine profiles.
- `debian`: Debian Bookworm/Trixie glibc userspace + Wayland + Firefox-ESR/dev/Wine profiles.
- `host`: Local host kernel + custom/mock rootfs assembly.

Supported profiles (comma-separated):
- `base`, `firefox`, `dev`, `wine` (default: `base,firefox`).
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_driver_domain as dd_builder  # noqa: E402

APP_DOMAIN_DIR = TOOLS_DIR / "app_domain"
AGENT_SRC_DIR = APP_DOMAIN_DIR / "agent"
WAYLAND_BRIDGE_SRC_DIR = APP_DOMAIN_DIR / "wayland_bridge"
DEFAULT_APP_KCONFIG = APP_DOMAIN_DIR / "rustic_app.config"
DEFAULT_OUT_DIR = Path("artifacts/app-domain")

VALID_DISTROS: tuple[str, ...] = ("alpine", "debian", "host")
VALID_PROFILES: tuple[str, ...] = ("base", "firefox", "dev", "wine")

VSOCK_PORTS: dict[str, int] = {
    "app_ctrl": 5100,
    "clipboard": 5101,
    "wayland": 5102,
}
VIRTIOFS_HOME_TAG = "rustic_home"

DISTRO_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "alpine": {
        "base": (
            "musl",
            "busybox",
            "ca-certificates",
            "tzdata",
            "font-dejavu",
            "wayland-libs-client",
            "wayland-libs-egl",
            "mesa-egl",
            "mesa-gl",
            "mesa-dri-gallium",
            "pipewire-pulse",
        ),
        "firefox": (
            "firefox",
            "font-noto",
            "nss",
            "dbus-libs",
        ),
        "dev": (
            "git",
            "curl",
            "python3",
            "build-base",
            "ripgrep",
            "neovim",
        ),
        "wine": (
            "wine",
            "winetricks",
            "freetype",
            "gnutls",
        ),
    },
    "debian": {
        "base": (
            "base-files",
            "ca-certificates",
            "fonts-dejavu-core",
            "libwayland-client0",
            "libwayland-egl1",
            "libegl-mesa0",
            "libgl1-mesa-dri",
            "pipewire-audio",
        ),
        "firefox": (
            "firefox-esr",
            "fonts-noto-core",
            "libnss3",
            "libdbus-1-3",
        ),
        "dev": (
            "git",
            "curl",
            "python3",
            "build-essential",
            "ripgrep",
            "neovim",
        ),
        "wine": (
            "wine64",
            "wine32",
            "libfreetype6",
            "libgnutls30",
        ),
    },
    "host": {
        "base": ("wayland-client", "ca-certificates"),
        "firefox": ("firefox",),
        "dev": ("git", "python3"),
        "wine": ("wine",),
    },
}

FIREFOX_WAYLAND_WRAPPER = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# RusticOS App-Domain Firefox Wayland launcher wrapper.
export MOZ_ENABLE_WAYLAND=1
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-rustic}"
export GDK_BACKEND=wayland
export QT_QPA_PLATFORM=wayland
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run}"
export HOME="${HOME:-/home}"
if command -v firefox >/dev/null 2>&1; then
    exec firefox "$@"
elif command -v firefox-esr >/dev/null 2>&1; then
    exec firefox-esr "$@"
else
    echo "rustic-firefox-launch: firefox binary not found in App-Domain" >&2
    exit 127
fi
"""

FALLBACK_INIT_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fallback shell init when built with --no-agent.
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t virtiofs rustic_home /home 2>/dev/null || true
echo "RUSTIC-APP:READY"
exec /bin/sh 2>/dev/null || sleep 1
"""


def parse_profiles(raw: str) -> list[str]:
    """Parse and validate a comma-separated list of App-Domain profiles."""
    items = [tok.strip() for tok in raw.split(",") if tok.strip()]
    if not items:
        raise ValueError("at least one profile is required (e.g. base,firefox)")
    resolved: list[str] = []
    for item in items:
        if item not in VALID_PROFILES:
            raise ValueError(
                f"unknown App-Domain profile {item!r} (valid: {', '.join(VALID_PROFILES)})"
            )
        if item not in resolved:
            resolved.append(item)
    return resolved


def resolve_packages(distro: str, profiles: list[str]) -> list[str]:
    """Compute a deterministic deduplicated package list for `(distro, profiles)`."""
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r} (valid: {', '.join(VALID_DISTROS)})")
    table = DISTRO_PACKAGES[distro]
    seen: set[str] = set()
    pkgs: list[str] = []
    for prof in profiles:
        for pkg in table.get(prof, ()):
            if pkg not in seen:
                seen.add(pkg)
                pkgs.append(pkg)
    return pkgs


def spdx_provenance(distro: str, profiles: list[str]) -> dict[str, object]:
    """Return SPDX-2.3 provenance metadata for an offline App-Domain bundle."""
    userspace_licenses = ["MIT/GPL/MPL-Local-User-Assembled-Only"]
    if "firefox" in profiles:
        userspace_licenses.append("MPL-2.0 (Firefox, never committed to Git)")
    if "wine" in profiles:
        userspace_licenses.append("LGPL-2.1-or-later (Wine, never committed to Git)")
    return {
        "spdx_version": "SPDX-2.3",
        "data_license": "CC0-1.0",
        "builder_license": "Apache-2.0",
        "agent_license": "Apache-2.0",
        "guest_kernel_license": "GPL-2.0-only",
        "guest_distro": distro,
        "guest_userspace_licenses": userspace_licenses,
        "tracked_in_git": False,
    }


def compile_rustic_app_agent(
    agent_dir: Path = AGENT_SRC_DIR,
    cc: str | None = None,
) -> bytes:
    """Compile static x86-64 `rustic-app-agent` in a temp directory (never touching Git)."""
    src_dir = Path(agent_dir).resolve()
    if not (src_dir / "Makefile").is_file():
        raise FileNotFoundError(f"missing agent Makefile at {src_dir / 'Makefile'}")
    if shutil.which("make") is None:
        raise RuntimeError("`make` is required to build rustic-app-agent (or pass --no-agent)")
    compiler = cc or os.environ.get("CC") or "gcc"
    if shutil.which(compiler) is None:
        raise RuntimeError(
            f"C compiler `{compiler}` not found to build rustic-app-agent (install gcc or pass --no-agent)"
        )

    with tempfile.TemporaryDirectory(prefix="rustic-app-agent-build-") as tmp:
        build_dir = Path(tmp)
        out_bin = build_dir / "rustic-app-agent"
        cmd = [
            "make",
            "-C",
            str(src_dir),
            f"CC={compiler}",
            f"BUILD_DIR={build_dir}",
            f"OUT={out_bin}",
            "all",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(
                f"failed to compile rustic-app-agent (rc={res.returncode}):\n"
                f"{res.stdout}\n{res.stderr}".strip()
            )
        elf_bytes = out_bin.read_bytes()

    dd_builder.validate_static_x86_64_elf(elf_bytes)
    return elf_bytes


def compile_rustic_wayland_bridge(
    bridge_dir: Path = WAYLAND_BRIDGE_SRC_DIR,
    cc: str | None = None,
) -> bytes:
    """Compile static x86-64 `rustic-wayland-bridge` in a temp directory (never touching Git)."""
    src_dir = Path(bridge_dir).resolve()
    if not (src_dir / "Makefile").is_file():
        raise FileNotFoundError(f"missing wayland_bridge Makefile at {src_dir / 'Makefile'}")
    if shutil.which("make") is None:
        raise RuntimeError(
            "`make` is required to build rustic-wayland-bridge (or pass --no-agent)"
        )
    compiler = cc or os.environ.get("CC") or "gcc"
    if shutil.which(compiler) is None:
        raise RuntimeError(
            f"C compiler `{compiler}` not found to build rustic-wayland-bridge"
        )

    with tempfile.TemporaryDirectory(prefix="rustic-wl-bridge-build-") as tmp:
        build_dir = Path(tmp)
        out_bin = build_dir / "rustic-wayland-bridge"
        cmd = [
            "make",
            "-C",
            str(src_dir),
            f"CC={compiler}",
            f"BUILD_DIR={build_dir}",
            f"OUT={out_bin}",
            "all",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(
                f"failed to compile rustic-wayland-bridge (rc={res.returncode}):\n"
                f"{res.stdout}\n{res.stderr}".strip()
            )
        elf_bytes = out_bin.read_bytes()

    dd_builder.validate_static_x86_64_elf(elf_bytes)
    return elf_bytes


def plan_app_domain_build(
    *,
    distro: str = "alpine",
    profiles: list[str] | None = None,
    source: str = "host",
    out_dir: Path = DEFAULT_OUT_DIR,
    kconfig_fragment: Path = DEFAULT_APP_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    jobs: int | None = None,
) -> dict[str, object]:
    """Compute a deterministic JSON build plan (pure, side-effect free)."""
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if source not in ("host", "lts-mini"):
        raise ValueError(f"unsupported kernel source {source!r} (expected 'host' or 'lts-mini')")
    resolved_profiles = profiles if profiles is not None else ["base", "firefox"]
    for p in resolved_profiles:
        if p not in VALID_PROFILES:
            raise ValueError(f"unknown App-Domain profile {p!r}")

    packages = resolve_packages(distro, resolved_profiles)
    kconfig_path = Path(kconfig_fragment).resolve()
    plan: dict[str, object] = {
        "schema": "rusticos-app-domain-plan-v1",
        "distro": distro,
        "profiles": resolved_profiles,
        "packages": packages,
        "kernel_source": source,
        "kconfig_fragment": str(kconfig_path),
        "out_dir": str(Path(out_dir).resolve()),
        "virtiofs_home_tag": VIRTIOFS_HOME_TAG,
        "vsock_ports": dict(VSOCK_PORTS),
        "firefox_wayland_wrapper_path": "/usr/bin/rustic-firefox-launch",
        "firefox_wayland_wrapper": FIREFOX_WAYLAND_WRAPPER,
        "wayland_bridge_path": "/usr/bin/rustic-wayland-bridge",
        "spdx": spdx_provenance(distro, resolved_profiles),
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


def _collect_rootfs_tree(rootfs_dir: Path) -> tuple[set[str], list[tuple[str, int, bytes]]]:
    """Walk `rootfs_dir` safely and collect directories and regular files for CPIO packing."""
    root = rootfs_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"rootfs directory not found: {root}")

    dirs: set[str] = set()
    files: list[tuple[str, int, bytes]] = []
    for entry in sorted(root.rglob("*")):
        rel = entry.relative_to(root).as_posix().lstrip("/")
        if not rel or ".." in Path(rel).parts:
            continue
        if rel in (
            "init",
            "etc/rustic-app-domain.conf",
            "usr/bin/rustic-firefox-launch",
            "usr/bin/rustic-wayland-bridge",
        ):
            # Reserved agent-owned paths are always emitted authoritatively by the builder.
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


def build_app_initramfs_cpio_gz(
    *,
    distro: str,
    profiles: list[str],
    kernel_version: str,
    source: str,
    init_bytes: bytes,
    init_kind: str = "rustic-app-agent-elf",
    wayland_bridge_bytes: bytes | None = None,
    mock_rootfs: Path | None = None,
) -> tuple[bytes, int]:
    """Build a deterministic SVR4 `newc` gzipped `initramfs-app.cpio.gz`."""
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
        "usr/share",
        "usr/share/applications",
    }
    files: list[tuple[str, int, bytes]] = []

    rootfs_count = 0
    if mock_rootfs is not None:
        extra_dirs, extra_files = _collect_rootfs_tree(mock_rootfs)
        dirs.update(extra_dirs)
        files.extend(extra_files)
        rootfs_count = len(extra_files)

    files.append(("init", 0o100755, init_bytes))
    if wayland_bridge_bytes is not None:
        files.append(("usr/bin/rustic-wayland-bridge", 0o100755, wayland_bridge_bytes))
    files.append(
        (
            "usr/bin/rustic-firefox-launch",
            0o100755,
            FIREFOX_WAYLAND_WRAPPER.encode("utf-8"),
        )
    )

    conf_text = (
        f"distro={distro}\n"
        f"profiles={','.join(profiles)}\n"
        f"source={source}\n"
        f"kernel_version={kernel_version}\n"
        f"init_kind={init_kind}\n"
        f"wayland_bridge={'/usr/bin/rustic-wayland-bridge' if wayland_bridge_bytes is not None else 'none'}\n"
        f"virtiofs_home_tag={VIRTIOFS_HOME_TAG}\n"
        f"vsock_app_ctrl_port={VSOCK_PORTS['app_ctrl']}\n"
        f"vsock_clipboard_port={VSOCK_PORTS['clipboard']}\n"
        f"vsock_wayland_port={VSOCK_PORTS['wayland']}\n"
        f"rootfs_file_count={rootfs_count}\n"
    )
    files.append(("etc/rustic-app-domain.conf", 0o100644, conf_text.encode("utf-8")))

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        archive.extend(dd_builder.encode_cpio_entry(ino, 0o040755, 2, directory))
        ino += 1
    for rel_path, mode, data in sorted(files, key=lambda item: item[0]):
        archive.extend(dd_builder.encode_cpio_entry(ino, mode, 1, rel_path, data))
        ino += 1
    archive.extend(dd_builder.encode_cpio_entry(0, 0, 1, "TRAILER!!!"))
    return gzip.compress(bytes(archive), compresslevel=6, mtime=0), rootfs_count


def build_linux_app_domain(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    distro: str = "alpine",
    profiles: list[str] | None = None,
    source: str = "host",
    kernel_path: Path | None = None,
    mock_rootfs: Path | None = None,
    embed_agent: bool = True,
    agent_dir: Path = AGENT_SRC_DIR,
    bridge_dir: Path = WAYLAND_BRIDGE_SRC_DIR,
    kconfig_fragment: Path = DEFAULT_APP_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_sha256: str | None = None,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    lts_tarball: Path | None = None,
    jobs: int | None = None,
) -> dict[str, object]:
    """Assemble `<out_dir>/{bzImage,initramfs-app.cpio.gz,manifest.json}` offline."""
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if source not in ("host", "lts-mini"):
        raise ValueError(f"unsupported kernel source {source!r}")
    resolved_profiles = profiles if profiles is not None else ["base", "firefox"]
    packages = resolve_packages(distro, resolved_profiles)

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
        agent_bytes = compile_rustic_app_agent(agent_dir=agent_dir)
        wayland_bridge_bytes = compile_rustic_wayland_bridge(bridge_dir=bridge_dir)
        init_bytes = agent_bytes
        init_kind = "rustic-app-agent-elf"
    else:
        init_bytes = FALLBACK_INIT_SCRIPT.encode("utf-8")
        init_kind = "fallback-shell-script"

    initrd_bytes, rootfs_file_count = build_app_initramfs_cpio_gz(
        distro=distro,
        profiles=resolved_profiles,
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
    (out / "initramfs-app.cpio.gz").write_bytes(initrd_bytes)

    spdx = spdx_provenance(distro, resolved_profiles)
    manifest: dict[str, object] = {
        "schema": "rusticos-app-domain-v1",
        "spdx": spdx,
        "license_note": (
            "Locally assembled offline by the user. Do NOT commit GPL kernel binaries, "
            "MPL/LGPL distro rootfs tarballs, or compiled C ELF binaries to Git."
        ),
        "distro": distro,
        "profiles": resolved_profiles,
        "packages": packages,
        "source": source,
        "kernel_version": kver,
        "kernel_source": str(src_kernel),
        "init_kind": init_kind,
        "virtiofs_home_tag": VIRTIOFS_HOME_TAG,
        "vsock_ports": dict(VSOCK_PORTS),
        "firefox_wayland_wrapper": "/usr/bin/rustic-firefox-launch",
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
        "--distro",
        choices=VALID_DISTROS,
        default="alpine",
        help="guest Linux userspace distribution (default: alpine)",
    )
    parser.add_argument(
        "--profiles",
        default="base,firefox",
        help="comma-separated App-Domain profiles from base,firefox,dev,wine (default: base,firefox)",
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
        help="output directory for bzImage, initramfs-app.cpio.gz, manifest.json",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="path to x86_64 Linux bzImage / vmlinuz for --source host",
    )
    parser.add_argument(
        "--mock-rootfs",
        default=None,
        help="offline rootfs directory to merge into initramfs-app.cpio.gz (for reproducible builds/CI)",
    )
    parser.add_argument(
        "--kconfig",
        default=str(DEFAULT_APP_KCONFIG),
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
    try:
        profiles = parse_profiles(args.profiles)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.plan_only:
        try:
            plan = plan_app_domain_build(
                distro=args.distro,
                profiles=profiles,
                source=args.source,
                out_dir=Path(args.out),
                kconfig_fragment=Path(args.kconfig),
                lts_version=args.lts_version,
                lts_cache_dir=Path(args.lts_cache_dir),
                jobs=args.jobs,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(plan, indent=2))
        return 0

    try:
        manifest = build_linux_app_domain(
            out_dir=Path(args.out),
            distro=args.distro,
            profiles=profiles,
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
        f"App-Domain bundle ready in {Path(args.out).resolve()}:\n"
        f"  distro:    {manifest['distro']} | profiles: {','.join(manifest['profiles'])}\n"
        f"  source:    {manifest['source']} (kernel {manifest['kernel_version']})\n"
        f"  init:      {manifest['init_kind']} ({manifest['agent_bytes']:,} bytes)\n"
        f"  bzImage:   {manifest['bzimage_bytes']:,} bytes (sha256 {manifest['bzimage_sha256'][:16]}...)\n"
        f"  initramfs: {manifest['initramfs_bytes']:,} bytes ({manifest['rootfs_file_count']} rootfs files)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
