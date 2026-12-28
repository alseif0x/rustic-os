# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline RusticOS Android App-Domain bundle (`bzImage`,
`initramfs-android.cpio.gz` with embedded static `/init` `rustic-app-agent`,
static `/usr/bin/rustic-wayland-bridge` proxy compositor, Waydroid binderfs
initramfs hook, `/usr/bin/rustic-android-launch` wrapper,
`/etc/rustic-android-domain.conf`, and SPDX-2.3 `manifest.json`) targeting
`/var/pkg/android-domain/` without committing any Google GMS, proprietary blobs,
GPL Waydroid/LineageOS images, kernel binaries, or compiled C ELFs into Git.

Supported Android compatibility runtime:
- `waydroid` (default): FOSS Waydroid LXC container runtime + LineageOS/AOSP
  Android userspace running inside a RusticOS Linux 6.12 LTS micro-VM with
  `binderfs`, `squashfs`, `overlayfs`, `psi`, and `memfd`.

Supported FOSS Android system images:
- `lineage-20`: LineageOS 20 (Android 13, x86_64 VANILLA FOSS).
- `lineage-21` (default): LineageOS 21 (Android 14, x86_64 VANILLA FOSS).
- `aosp-14`: Upstream AOSP 14 (x86_64 FOSS).

Optional user-supplied ARM binary translators (NEVER bundled in Git):
- `none` (default): Pure `noarch` (DEX/ART) and `x86_64`/`x86` native APKs only.
- `libndk_translation`: User-supplied ChromeOS/Android NDK ARM-to-x86_64 translator.
- `libhoudini`: User-supplied Intel Houdini ARM-to-x86_64 translator.

Compatibility scope (honest boundary):
- Targets FOSS Waydroid + LineageOS/AOSP Android containers with Wayland output
  routed over `rustic-wayland-bridge`.
- Supports F-Droid and Aurora Store for FOSS/open app installation; optional
  user-supplied MicroG and optional user-supplied `libndk_translation`/`libhoudini`
  may be configured locally by the user.
- Does NOT include or ship proprietary Google Play Services (GMS), Play Integrity /
  SafetyNet attestation, or Widevine L1 hardware DRM.
- `.aab` bundles require `bundletool` conversion to `.apk` (`apk_aab_requires_bundletool`),
  and ARM-only native APKs fail cleanly with `apk_arm_abi_no_translator` unless an
  optional ARM translator is configured.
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

DEFAULT_OUT_DIR = Path("artifacts/android-domain")
GUEST_BUNDLE_DIR = "/var/pkg/android-domain"
DEFAULT_ANDROID_KCONFIG = app_builder.DEFAULT_APP_KCONFIG
ANDROID_PROFILE_ROOT = "/var/apps/android"
ANDROID_LAUNCH_WRAPPER_PATH = "/usr/bin/rustic-android-launch"
ANDROID_DOMAIN_CONF_PATH = "/etc/rustic-android-domain.conf"
ANDROID_BINDERFS_HOOK_PATH = "/etc/init.d/rustic-binderfs-hook"

VALID_RUNTIMES: tuple[str, ...] = ("waydroid",)
VALID_ANDROID_IMAGES: tuple[str, ...] = ("lineage-20", "lineage-21", "aosp-14")
VALID_ARM_TRANSLATORS: tuple[str, ...] = ("none", "libndk_translation", "libhoudini")
VALID_DISTROS: tuple[str, ...] = ("debian", "ubuntu", "host")
VALID_KERNEL_SOURCES: tuple[str, ...] = ("host", "lts-mini")

ANDROID_IMAGE_METADATA: dict[str, dict[str, str]] = {
    "lineage-20": {
        "android_version": "13",
        "api_level": "33",
        "flavor": "VANILLA-FOSS",
        "arch": "x86_64",
        "license": "Apache-2.0 AND GPL-2.0-only",
    },
    "lineage-21": {
        "android_version": "14",
        "api_level": "34",
        "flavor": "VANILLA-FOSS",
        "arch": "x86_64",
        "license": "Apache-2.0 AND GPL-2.0-only",
    },
    "aosp-14": {
        "android_version": "14",
        "api_level": "34",
        "flavor": "AOSP-FOSS",
        "arch": "x86_64",
        "license": "Apache-2.0 AND GPL-2.0-only",
    },
}

REQUIRED_WAYDROID_KCONFIG: dict[str, str] = {
    "CONFIG_64BIT": "y",
    "CONFIG_ANDROID_BINDER_IPC": "y",
    "CONFIG_ANDROID_BINDERFS": "y",
    "CONFIG_ANDROID_BINDER_DEVICES": '"binder,hwbinder,vndbinder"',
    "CONFIG_SQUASHFS": "y",
    "CONFIG_SQUASHFS_ZSTD": "y",
    "CONFIG_OVERLAY_FS": "y",
    "CONFIG_PSI": "y",
    "CONFIG_MEMFD_CREATE": "y",
    "CONFIG_NAMESPACES": "y",
    "CONFIG_USER_NS": "y",
    "CONFIG_VIRTIO_FS": "y",
    "CONFIG_VIRTIO_VSOCKETS": "y",
    "CONFIG_UNIX": "y",
}

COMPATIBILITY_SCOPE_NOTE = (
    "Honest Waydroid/Android App-Domain scope: runs FOSS Waydroid containers with "
    "LineageOS (20/21) or AOSP 14 x86-64 images on Linux 6.12 LTS using binderfs, "
    "squashfs, overlayfs, PSI, and memfd (superseding legacy ashmem). Pure Java/Kotlin "
    "(noarch) and x86/x86-64 native APKs/XAPKs run natively on x86-64 ART; F-Droid and "
    "Aurora Store are supported. Optional user-supplied MicroG and optional user-supplied "
    "libndk_translation or libhoudini ARM translators are supported locally only and are "
    "NEVER bundled or committed to Git. Explicitly NOT supported/shipped: proprietary "
    "Google Play Services (GMS), Play Integrity / SafetyNet attestation, Widevine L1 DRM, "
    "direct .aab execution (requires bundletool -> apk_aab_requires_bundletool), and "
    "ARM-only native APKs without a translator (apk_arm_abi_no_translator)."
)

COMPATIBILITY_SCOPE: dict[str, object] = {
    "supported_architectures": [
        "noarch (DEX/ART bytecode, native x86-64 execution)",
        "x86_64 (native)",
        "x86 (native 32-bit x86)",
        "arm64-v8a / armeabi-v7a (ONLY with optional user-supplied libndk_translation or libhoudini)",
    ],
    "rejected_without_translator": [
        "arm64-v8a / armeabi-v7a only APKs -> apk_arm_abi_no_translator",
    ],
    "rejected_formats": [
        ".aab (Android App Bundle) -> apk_aab_requires_bundletool",
    ],
    "supported_workloads": [
        "FOSS Waydroid + LineageOS 20/21 or AOSP 14 x86-64 container images",
        "F-Droid and Aurora Store open app ecosystems",
        "Isolated 0700 per-profile /var/apps/android/<profile> data sandboxes",
        "Optional user-supplied MicroG and user-supplied libndk_translation / libhoudini",
        "Wayland window forwarding via rustic-wayland-bridge",
    ],
    "unsupported_workloads": [
        "Proprietary Google Play Services (GMS) / Google Play Store binaries",
        "Google Play Integrity / SafetyNet hardware attestation",
        "Widevine L1 hardware DRM streaming",
        "Direct .aab bundle execution without bundletool conversion",
    ],
    "google_gms_included": False,
    "proprietary_blobs_included": False,
    "waydroid_binaries_in_git": False,
    "honesty_note": COMPATIBILITY_SCOPE_NOTE,
}

ANDROID_BASE_PACKAGES: dict[str, tuple[str, ...]] = {
    "debian": (
        "base-files",
        "ca-certificates",
        "dnsmasq-base",
        "iptables",
        "iproute2",
        "libwayland-client0",
        "libwayland-egl1",
        "libegl-mesa0",
        "libgl1-mesa-dri",
        "pipewire-audio",
        "python3",
        "python3-gbinder",
        "python3-gi",
        "squashfs-tools",
        "unzip",
    ),
    "ubuntu": (
        "base-files",
        "ca-certificates",
        "dnsmasq-base",
        "iptables",
        "iproute2",
        "libwayland-client0",
        "libwayland-egl1",
        "libegl-mesa0",
        "libgl1-mesa-dri",
        "pipewire-audio",
        "python3",
        "python3-gbinder",
        "python3-gi",
        "squashfs-tools",
        "unzip",
    ),
    "host": (
        "ca-certificates",
        "wayland-client",
        "python3",
        "squashfs-tools",
    ),
}

ANDROID_RUNTIME_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "debian": {
        "waydroid": ("waydroid", "lxc", "libgbinder", "libglibutil"),
    },
    "ubuntu": {
        "waydroid": ("waydroid", "lxc", "libgbinder", "libglibutil"),
    },
    "host": {
        "waydroid": ("waydroid", "lxc"),
    },
}

ANDROID_BINDERFS_HOOK = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# RusticOS Android App-Domain initramfs binderfs & Waydroid sandbox setup hook.
set -eu

mkdir -p /dev/binderfs /var/apps/android /var/lib/waydroid
chmod 0700 /var/apps/android 2>/dev/null || true

if ! mountpoint -q /dev/binderfs 2>/dev/null; then
    mount -t binder binder /dev/binderfs 2>/dev/null || true
fi

for node in binder hwbinder vndbinder; do
    if [ -e "/dev/binderfs/$node" ] && [ ! -e "/dev/$node" ]; then
        ln -s "/dev/binderfs/$node" "/dev/$node" 2>/dev/null || true
    fi
done
"""

ANDROID_LAUNCH_WRAPPER = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# RusticOS Android App-Domain isolated Waydroid launcher wrapper.
set -eu

PROFILE_ROOT="${RUSTIC_ANDROID_ROOT:-/var/apps/android}"
PROFILE_NAME="${RUSTIC_ANDROID_PROFILE:-default}"
case "$PROFILE_NAME" in
    ""|.*|*/*|*..*)
        echo "rustic-android-launch: invalid Android profile name: $PROFILE_NAME" >&2
        exit 2
        ;;
esac

export ANDROID_DATA="${ANDROID_DATA:-$PROFILE_ROOT/$PROFILE_NAME}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-rustic}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run}"
export RUSTIC_ANDROID_PROFILE="$PROFILE_NAME"
export HOME="${HOME:-/home}"

mkdir -p "$ANDROID_DATA/data" "$ANDROID_DATA/apps" "$ANDROID_DATA/cache"
chmod 0700 "$ANDROID_DATA" 2>/dev/null || true

if [ "$#" -lt 1 ]; then
    echo "usage: rustic-android-launch <app.apk|bundle.xapk|com.example.pkg> [args...]" >&2
    exit 64
fi

TARGET="$1"
shift

WAYDROID_BIN="${RUSTIC_WAYDROID_BIN:-}"
if [ -z "$WAYDROID_BIN" ]; then
    if command -v waydroid >/dev/null 2>&1; then
        WAYDROID_BIN="$(command -v waydroid)"
    else
        echo "rustic-android-launch: waydroid runtime not found in Android App-Domain" >&2
        exit 127
    fi
fi

case "$TARGET" in
    *.aab|*.AAB|*.Aab)
        echo "rustic-android-launch: apk_aab_requires_bundletool" >&2
        exit 65
        ;;
    *.apk|*.APK|*.Apk|*.xapk|*.XAPK|*.Xapk)
        export RUSTIC_ANDROID_APK="$TARGET"
        exec "$WAYDROID_BIN" app install "$TARGET" "$@"
        ;;
    *)
        exec "$WAYDROID_BIN" app launch "$TARGET" "$@"
        ;;
esac
"""

FALLBACK_ANDROID_INIT_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fallback shell init when built with --no-agent.
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mkdir -p /dev/binderfs /var/apps/android
mount -t binder binder /dev/binderfs 2>/dev/null || true
mount -t virtiofs rustic_home /home 2>/dev/null || true
chmod 0700 /var/apps/android 2>/dev/null || true
echo "RUSTIC-ANDROID-APP:READY"
exec /bin/sh 2>/dev/null || sleep 1
"""


def effective_android_abi(arm_translator: str) -> str:
    """Return the reported `android_abi` string for the configured translator."""
    if arm_translator not in VALID_ARM_TRANSLATORS:
        raise ValueError(
            f"unsupported arm_translator {arm_translator!r} "
            f"(valid: {', '.join(VALID_ARM_TRANSLATORS)})"
        )
    return "x86_64+arm64" if arm_translator != "none" else "x86_64"


def resolve_android_packages(
    distro: str,
    runtime: str,
    android_image: str,
    arm_translator: str,
) -> list[str]:
    """Compute a deterministic deduplicated package list for the Android App-Domain."""
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r} (valid: {', '.join(VALID_DISTROS)})")
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r} (valid: {', '.join(VALID_RUNTIMES)})")
    if android_image not in VALID_ANDROID_IMAGES:
        raise ValueError(
            f"unsupported android_image {android_image!r} "
            f"(valid: {', '.join(VALID_ANDROID_IMAGES)})"
        )
    if arm_translator not in VALID_ARM_TRANSLATORS:
        raise ValueError(
            f"unsupported arm_translator {arm_translator!r} "
            f"(valid: {', '.join(VALID_ARM_TRANSLATORS)})"
        )

    seen: set[str] = set()
    pkgs: list[str] = []
    for group in (
        ANDROID_BASE_PACKAGES[distro],
        ANDROID_RUNTIME_PACKAGES[distro][runtime],
    ):
        for pkg in group:
            if pkg not in seen:
                seen.add(pkg)
                pkgs.append(pkg)
    return pkgs


def android_spdx_provenance(
    distro: str,
    runtime: str,
    android_image: str,
    arm_translator: str,
) -> dict[str, object]:
    """Return SPDX-2.3 provenance metadata for an offline Android App-Domain bundle."""
    img = ANDROID_IMAGE_METADATA[android_image]
    userspace_licenses = [
        "GPL-3.0-only (Waydroid container manager, locally assembled only, never committed to Git)",
        "LGPL-2.1-or-later (LXC & libgbinder, locally assembled only, never committed to Git)",
        f"{img['license']} ({android_image} {img['flavor']} Android {img['android_version']} image, locally assembled only, never committed to Git)",
        "MIT (Mesa / Wayland userspace, locally assembled only, never committed to Git)",
    ]
    if arm_translator != "none":
        userspace_licenses.append(
            f"User-Supplied-Optional ({arm_translator} ARM binary translator, supplied offline by user, never committed to Git)"
        )
    return {
        "spdx_version": "SPDX-2.3",
        "data_license": "CC0-1.0",
        "builder_license": "Apache-2.0",
        "agent_license": "Apache-2.0",
        "guest_kernel_license": "GPL-2.0-only",
        "guest_distro": distro,
        "android_runtime": runtime,
        "android_image": android_image,
        "android_version": img["android_version"],
        "arm_translator": arm_translator,
        "guest_userspace_licenses": userspace_licenses,
        "google_gms_included": False,
        "proprietary_blobs_included": False,
        "tracked_in_git": False,
    }


def verify_waydroid_kconfig(kconfig_fragment: Path) -> dict[str, str]:
    """Validate that `kconfig_fragment` enables required Waydroid binderfs & VirtIO symbols."""
    cfg_path = Path(kconfig_fragment).resolve()
    symbols = dd_builder.parse_kconfig_fragment(cfg_path)
    checked: dict[str, str] = {}
    for sym, expected in REQUIRED_WAYDROID_KCONFIG.items():
        actual = symbols.get(sym)
        if actual != expected:
            raise ValueError(
                f"kconfig {cfg_path} missing required Waydroid/Android symbol {sym}={expected} "
                f"(found {actual!r})"
            )
        checked[sym] = actual
    return checked


def plan_android_app_domain_build(
    *,
    runtime: str = "waydroid",
    android_image: str = "lineage-21",
    arm_translator: str = "none",
    distro: str = "debian",
    kernel_source: str = "host",
    out_dir: Path = DEFAULT_OUT_DIR,
    kconfig_fragment: Path = DEFAULT_ANDROID_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    jobs: int | None = None,
) -> dict[str, object]:
    """Compute a deterministic JSON build plan for the Android App-Domain (side-effect free)."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if android_image not in VALID_ANDROID_IMAGES:
        raise ValueError(f"unsupported android_image {android_image!r}")
    if arm_translator not in VALID_ARM_TRANSLATORS:
        raise ValueError(f"unsupported arm_translator {arm_translator!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if kernel_source not in VALID_KERNEL_SOURCES:
        raise ValueError(
            f"unsupported kernel source {kernel_source!r} (expected 'host' or 'lts-mini')"
        )

    packages = resolve_android_packages(distro, runtime, android_image, arm_translator)
    kconfig_path = Path(kconfig_fragment).resolve()
    waydroid_kconfig = verify_waydroid_kconfig(kconfig_path)
    abi = effective_android_abi(arm_translator)

    plan: dict[str, object] = {
        "schema": "rusticos-android-app-domain-plan-v1",
        "domain": "android",
        "runtime": runtime,
        "runtime_architecture": "FOSS Waydroid LXC container + LineageOS/AOSP ART on Linux 6.12 LTS",
        "android_image": android_image,
        "android_image_info": dict(ANDROID_IMAGE_METADATA[android_image]),
        "arm_translator": arm_translator,
        "android_abi": abi,
        "distro": distro,
        "packages": packages,
        "kernel_source": kernel_source,
        "kconfig_fragment": str(kconfig_path),
        "waydroid_kconfig": waydroid_kconfig,
        "out_dir": str(Path(out_dir).resolve()),
        "guest_bundle_dir": GUEST_BUNDLE_DIR,
        "target_paths": {
            "bzimage": f"{GUEST_BUNDLE_DIR}/bzImage",
            "initramfs": f"{GUEST_BUNDLE_DIR}/initramfs-android.cpio.gz",
            "manifest": f"{GUEST_BUNDLE_DIR}/manifest.json",
        },
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "android_profile_root": ANDROID_PROFILE_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "wayland_bridge_path": "/usr/bin/rustic-wayland-bridge",
        "android_launch_wrapper_path": ANDROID_LAUNCH_WRAPPER_PATH,
        "android_launch_wrapper": ANDROID_LAUNCH_WRAPPER,
        "android_binderfs_hook_path": ANDROID_BINDERFS_HOOK_PATH,
        "android_binderfs_hook": ANDROID_BINDERFS_HOOK,
        "android_domain_conf_path": ANDROID_DOMAIN_CONF_PATH,
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "spdx": android_spdx_provenance(distro, runtime, android_image, arm_translator),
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


def write_android_manifest_only(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    runtime: str = "waydroid",
    android_image: str = "lineage-21",
    arm_translator: str = "none",
    distro: str = "debian",
    kernel_source: str = "host",
    kconfig_fragment: Path = DEFAULT_ANDROID_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    jobs: int | None = None,
) -> dict[str, object]:
    """Emit a deterministic SPDX-2.3 `manifest.json` into `out_dir` without compiling."""
    plan = plan_android_app_domain_build(
        runtime=runtime,
        android_image=android_image,
        arm_translator=arm_translator,
        distro=distro,
        kernel_source=kernel_source,
        out_dir=out_dir,
        kconfig_fragment=kconfig_fragment,
        lts_version=lts_version,
        lts_cache_dir=lts_cache_dir,
        jobs=jobs,
    )
    manifest: dict[str, object] = {
        "schema": "rusticos-android-app-domain-v1",
        "domain": "android",
        "manifest_only": True,
        "spdx": plan["spdx"],
        "license_note": (
            "Locally assembled offline by the user. Do NOT commit Google GMS, proprietary "
            "ARM translators, GPL kernel images, GPL Waydroid/LineageOS images, or compiled "
            "C ELF binaries to Git."
        ),
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "runtime": runtime,
        "android_image": android_image,
        "android_image_info": dict(ANDROID_IMAGE_METADATA[android_image]),
        "arm_translator": arm_translator,
        "android_abi": plan["android_abi"],
        "distro": distro,
        "packages": plan["packages"],
        "waydroid_kconfig": plan["waydroid_kconfig"],
        "source": kernel_source,
        "guest_bundle_dir": GUEST_BUNDLE_DIR,
        "target_paths": plan["target_paths"],
        "initramfs_filename": "initramfs-android.cpio.gz",
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "android_profile_root": ANDROID_PROFILE_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "android_launch_wrapper": ANDROID_LAUNCH_WRAPPER_PATH,
        "android_binderfs_hook": ANDROID_BINDERFS_HOOK_PATH,
        "android_domain_conf": ANDROID_DOMAIN_CONF_PATH,
    }
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def _collect_android_rootfs_tree(rootfs_dir: Path) -> tuple[set[str], list[tuple[str, int, bytes]]]:
    """Walk `rootfs_dir` safely and collect directories and regular files for CPIO packing."""
    root = rootfs_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"rootfs directory not found: {root}")

    reserved = {
        "init",
        ANDROID_DOMAIN_CONF_PATH.lstrip("/"),
        ANDROID_LAUNCH_WRAPPER_PATH.lstrip("/"),
        ANDROID_BINDERFS_HOOK_PATH.lstrip("/"),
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


def build_android_initramfs_cpio_gz(
    *,
    runtime: str,
    android_image: str,
    arm_translator: str,
    distro: str,
    kernel_version: str,
    kernel_source: str,
    init_bytes: bytes,
    init_kind: str = "rustic-app-agent-elf",
    wayland_bridge_bytes: bytes | None = None,
    mock_rootfs: Path | None = None,
) -> tuple[bytes, int]:
    """Build a deterministic SVR4 `newc` gzipped `initramfs-android.cpio.gz`."""
    abi = effective_android_abi(arm_translator)
    dirs: set[str] = {
        "bin",
        "dev",
        "dev/binderfs",
        "etc",
        "etc/init.d",
        "home",
        "proc",
        "run",
        "sys",
        "tmp",
        "usr",
        "usr/bin",
        "usr/lib",
        "usr/lib/waydroid",
        "usr/share",
        "usr/share/applications",
        "var",
        "var/apps",
        "var/apps/android",
        "var/lib",
        "var/lib/waydroid",
    }
    files: list[tuple[str, int, bytes]] = []

    rootfs_count = 0
    if mock_rootfs is not None:
        extra_dirs, extra_files = _collect_android_rootfs_tree(mock_rootfs)
        dirs.update(extra_dirs)
        files.extend(extra_files)
        rootfs_count = len(extra_files)

    files.append(("init", 0o100755, init_bytes))
    if wayland_bridge_bytes is not None:
        files.append(("usr/bin/rustic-wayland-bridge", 0o100755, wayland_bridge_bytes))
    files.append(
        (
            ANDROID_LAUNCH_WRAPPER_PATH.lstrip("/"),
            0o100755,
            ANDROID_LAUNCH_WRAPPER.encode("utf-8"),
        )
    )
    files.append(
        (
            ANDROID_BINDERFS_HOOK_PATH.lstrip("/"),
            0o100755,
            ANDROID_BINDERFS_HOOK.encode("utf-8"),
        )
    )

    conf_text = (
        f"domain=android\n"
        f"distro={distro}\n"
        f"runtime={runtime}\n"
        f"android_image={android_image}\n"
        f"arm_translator={arm_translator}\n"
        f"android_abi={abi}\n"
        f"source={kernel_source}\n"
        f"kernel_version={kernel_version}\n"
        f"init_kind={init_kind}\n"
        f"wayland_bridge={'/usr/bin/rustic-wayland-bridge' if wayland_bridge_bytes is not None else 'none'}\n"
        f"android_launch_wrapper={ANDROID_LAUNCH_WRAPPER_PATH}\n"
        f"android_binderfs_hook={ANDROID_BINDERFS_HOOK_PATH}\n"
        f"android_profile_root={ANDROID_PROFILE_ROOT}\n"
        f"guest_bundle_dir={GUEST_BUNDLE_DIR}\n"
        f"virtiofs_home_tag={app_builder.VIRTIOFS_HOME_TAG}\n"
        f"vsock_app_ctrl_port={app_builder.VSOCK_PORTS['app_ctrl']}\n"
        f"vsock_clipboard_port={app_builder.VSOCK_PORTS['clipboard']}\n"
        f"vsock_wayland_port={app_builder.VSOCK_PORTS['wayland']}\n"
        f"rootfs_file_count={rootfs_count}\n"
    )
    files.append((ANDROID_DOMAIN_CONF_PATH.lstrip("/"), 0o100644, conf_text.encode("utf-8")))

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        dir_mode = 0o040700 if directory == "var/apps/android" else 0o040755
        archive.extend(dd_builder.encode_cpio_entry(ino, dir_mode, 2, directory))
        ino += 1
    for rel_path, mode, data in sorted(files, key=lambda item: item[0]):
        archive.extend(dd_builder.encode_cpio_entry(ino, mode, 1, rel_path, data))
        ino += 1
    archive.extend(dd_builder.encode_cpio_entry(0, 0, 1, "TRAILER!!!"))
    return gzip.compress(bytes(archive), compresslevel=6, mtime=0), rootfs_count


def build_android_app_domain(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    runtime: str = "waydroid",
    android_image: str = "lineage-21",
    arm_translator: str = "none",
    distro: str = "debian",
    kernel_source: str = "host",
    kernel_path: Path | None = None,
    mock_rootfs: Path | None = None,
    embed_agent: bool = True,
    agent_dir: Path = app_builder.AGENT_SRC_DIR,
    bridge_dir: Path = app_builder.WAYLAND_BRIDGE_SRC_DIR,
    kconfig_fragment: Path = DEFAULT_ANDROID_KCONFIG,
    lts_version: str = dd_builder.DEFAULT_LTS_VERSION,
    lts_sha256: str | None = None,
    lts_cache_dir: Path = dd_builder.DEFAULT_LTS_CACHE_DIR,
    lts_tarball: Path | None = None,
    jobs: int | None = None,
) -> dict[str, object]:
    """Assemble `<out_dir>/{bzImage,initramfs-android.cpio.gz,manifest.json}` offline."""
    if runtime not in VALID_RUNTIMES:
        raise ValueError(f"unsupported runtime {runtime!r}")
    if android_image not in VALID_ANDROID_IMAGES:
        raise ValueError(f"unsupported android_image {android_image!r}")
    if arm_translator not in VALID_ARM_TRANSLATORS:
        raise ValueError(f"unsupported arm_translator {arm_translator!r}")
    if distro not in VALID_DISTROS:
        raise ValueError(f"unsupported distro {distro!r}")
    if kernel_source not in VALID_KERNEL_SOURCES:
        raise ValueError(f"unsupported kernel source {kernel_source!r}")

    packages = resolve_android_packages(distro, runtime, android_image, arm_translator)
    waydroid_kconfig = verify_waydroid_kconfig(kconfig_fragment)
    abi = effective_android_abi(arm_translator)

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
        init_bytes = FALLBACK_ANDROID_INIT_SCRIPT.encode("utf-8")
        init_kind = "fallback-shell-script"

    initrd_bytes, rootfs_file_count = build_android_initramfs_cpio_gz(
        runtime=runtime,
        android_image=android_image,
        arm_translator=arm_translator,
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
    (out / "initramfs-android.cpio.gz").write_bytes(initrd_bytes)

    spdx = android_spdx_provenance(distro, runtime, android_image, arm_translator)
    manifest: dict[str, object] = {
        "schema": "rusticos-android-app-domain-v1",
        "domain": "android",
        "manifest_only": False,
        "spdx": spdx,
        "license_note": (
            "Locally assembled offline by the user. Do NOT commit Google GMS, proprietary "
            "ARM translators, GPL kernel images, GPL Waydroid/LineageOS images, or compiled "
            "C ELF binaries to Git."
        ),
        "compatibility_scope": dict(COMPATIBILITY_SCOPE),
        "honesty_note": COMPATIBILITY_SCOPE_NOTE,
        "runtime": runtime,
        "android_image": android_image,
        "android_image_info": dict(ANDROID_IMAGE_METADATA[android_image]),
        "arm_translator": arm_translator,
        "android_abi": abi,
        "distro": distro,
        "packages": packages,
        "waydroid_kconfig": waydroid_kconfig,
        "source": kernel_source,
        "kernel_version": kver,
        "kernel_source": str(src_kernel),
        "guest_bundle_dir": GUEST_BUNDLE_DIR,
        "target_paths": {
            "bzimage": f"{GUEST_BUNDLE_DIR}/bzImage",
            "initramfs": f"{GUEST_BUNDLE_DIR}/initramfs-android.cpio.gz",
            "manifest": f"{GUEST_BUNDLE_DIR}/manifest.json",
        },
        "init_kind": init_kind,
        "initramfs_filename": "initramfs-android.cpio.gz",
        "virtiofs_home_tag": app_builder.VIRTIOFS_HOME_TAG,
        "android_profile_root": ANDROID_PROFILE_ROOT,
        "vsock_ports": dict(app_builder.VSOCK_PORTS),
        "android_launch_wrapper": ANDROID_LAUNCH_WRAPPER_PATH,
        "android_binderfs_hook": ANDROID_BINDERFS_HOOK_PATH,
        "android_domain_conf": ANDROID_DOMAIN_CONF_PATH,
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
            "output directory for bzImage, initramfs-android.cpio.gz, manifest.json "
            "(default: artifacts/android-domain; installed on guest under /var/pkg/android-domain/)"
        ),
    )
    parser.add_argument(
        "--runtime",
        choices=VALID_RUNTIMES,
        default="waydroid",
        help="Android container runtime: waydroid (FOSS Waydroid LXC on Linux 6.12 LTS)",
    )
    parser.add_argument(
        "--android-image",
        choices=VALID_ANDROID_IMAGES,
        default="lineage-21",
        help="FOSS Android system image: lineage-20, lineage-21, or aosp-14 (default: lineage-21)",
    )
    parser.add_argument(
        "--arm-translator",
        choices=VALID_ARM_TRANSLATORS,
        default="none",
        help="optional user-supplied ARM translator: none, libndk_translation, or libhoudini (default: none)",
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
        help="offline rootfs directory to merge into initramfs-android.cpio.gz (for reproducible builds/CI)",
    )
    parser.add_argument(
        "--kconfig",
        default=str(DEFAULT_ANDROID_KCONFIG),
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
            plan = plan_android_app_domain_build(
                runtime=args.runtime,
                android_image=args.android_image,
                arm_translator=args.arm_translator,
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
            manifest = write_android_manifest_only(
                out_dir=Path(args.output),
                runtime=args.runtime,
                android_image=args.android_image,
                arm_translator=args.arm_translator,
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
            f"Android App-Domain manifest ready in {Path(args.output).resolve()}:\n"
            f"  runtime:    {manifest['runtime']} | image: {manifest['android_image']} | "
            f"translator: {manifest['arm_translator']} ({manifest['android_abi']})\n"
            f"  target dir: {manifest['guest_bundle_dir']}"
        )
        return 0

    try:
        manifest = build_android_app_domain(
            out_dir=Path(args.output),
            runtime=args.runtime,
            android_image=args.android_image,
            arm_translator=args.arm_translator,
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
        f"Android App-Domain bundle ready in {Path(args.output).resolve()}:\n"
        f"  runtime:   {manifest['runtime']} | image: {manifest['android_image']} | "
        f"translator: {manifest['arm_translator']} ({manifest['android_abi']})\n"
        f"  source:    {manifest['source']} (kernel {manifest['kernel_version']})\n"
        f"  init:      {manifest['init_kind']} ({manifest['agent_bytes']:,} bytes)\n"
        f"  bzImage:   {manifest['bzimage_bytes']:,} bytes (sha256 {manifest['bzimage_sha256'][:16]}...)\n"
        f"  initramfs: {manifest['initramfs_bytes']:,} bytes ({manifest['rootfs_file_count']} rootfs files)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
