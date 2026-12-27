# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline Linux Wi-Fi Driver-Domain bundle (`bzImage` + `initramfs.cpio.gz`)
for RusticOS `driver-vm-srv` (`/var/pkg/`) from the local Linux host without committing
any GPL kernel binaries or proprietary Wi-Fi firmware blobs into the repository.

Supported hardware profiles:
- `intel-ax211` (default): Intel 10th-14th Gen CNVi & PCIe Wi-Fi (`AX201`/`AX211`/`AX210`/`AX200`,
  including ASUS Zenbook 14 OLED UX3402Z `0x8086:0x51F0`/`0x51F1`).
- `intel-all`: All locally installed `iwlwifi-*` firmware families.
- `broad`: Intel (`iwlwifi-*`) + Realtek (`rtw89/*`, `rtw88/*`) + MediaTek (`mediatek/WIFI_*`)
  + Qualcomm (`ath11k/*`).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import sys

# Linux x86 Boot Protocol constants (Documentation/arch/x86/boot.rst)
BOOT_SECTOR_SIG = 0xAA55
BOOT_HDR_MAGIC = 0x5372_6448  # "HdrS"
MIN_PROTOCOL_VERSION = 0x0206

# Hard ceiling so `bzImage + initramfs.cpio.gz` always fits inside the kernel's
# 128 MiB `live_rootfs` Limine module ceiling alongside RusticOS apps & RusticFS metadata.
MAX_COMBINED_PAYLOAD_BYTES = 96 * 1024 * 1024

PROFILE_FIRMWARE_PREFIXES: dict[str, tuple[str, ...]] = {
    "intel-ax211": (
        "iwlwifi-so-a0-gf-a0",
        "iwlwifi-so-a0-hr-b0",
        "iwlwifi-so-a0-jf-b0",
        "iwlwifi-ty-a0-gf-a0",
        "iwlwifi-QuZ-a0-hr-b0",
        "iwlwifi-cc-a0",
        "intel/ibt-0040-0041",
        "intel/ibt-0041-0041",
        "intel/ibt-1040-0041",
    ),
    "ux3402z": (
        "iwlwifi-so-a0-gf-a0",
        "iwlwifi-so-a0-hr-b0",
        "iwlwifi-so-a0-jf-b0",
        "iwlwifi-ty-a0-gf-a0",
        "iwlwifi-QuZ-a0-hr-b0",
        "iwlwifi-cc-a0",
        "intel/ibt-0040-0041",
        "intel/ibt-0041-0041",
        "intel/ibt-1040-0041",
    ),
    "intel-all": ("iwlwifi-", "intel/ibt-"),
    "broad": ("iwlwifi-", "intel/ibt-", "rtw89/", "rtw88/", "mediatek/WIFI_", "ath11k/"),
}

# Kernel modules (relative suffixes under `<modules_dir>/kernel/`) relevant to Wi-Fi & BT driver domains.
DRIVER_MODULE_PATTERNS: tuple[str, ...] = (
    "net/rfkill/rfkill.ko*",
    "net/wireless/cfg80211.ko*",
    "net/mac80211/mac80211.ko*",
    "drivers/net/wireless/intel/iwlwifi/iwlwifi.ko*",
    "drivers/net/wireless/intel/iwlwifi/mvm/iwlmvm.ko*",
    "drivers/net/wireless/intel/iwlwifi/mld/iwlmld.ko*",
    "drivers/net/wireless/intel/iwlwifi/dvm/iwldvm.ko*",
    "net/bluetooth/bluetooth.ko*",
    "drivers/bluetooth/btintel.ko*",
    "drivers/bluetooth/btintel_pcie.ko*",
    "drivers/bluetooth/btusb.ko*",
    "drivers/virtio/virtio.ko*",
    "drivers/virtio/virtio_ring.ko*",
    "drivers/virtio/virtio_mmio.ko*",
    "drivers/net/virtio_net.ko*",
)

INIT_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Minimal RusticOS Wi-Fi Driver-Domain initramfs bring-up script.
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "RUSTIC-WIFI-DOMAIN:INIT"
if [ -d /sys/bus/pci/devices ]; then
    for dev in /sys/bus/pci/devices/*; do
        v=$(cat "$dev/vendor" 2>/dev/null || echo "")
        d=$(cat "$dev/device" 2>/dev/null || echo "")
        c=$(cat "$dev/class" 2>/dev/null || echo "")
        echo "RUSTIC-WIFI-DOMAIN:PCI $(basename "$dev") $v:$d class=$c"
    done
fi
for mod in rfkill cfg80211 mac80211 iwlwifi iwlmvm bluetooth btintel btusb virtio_mmio virtio_net; do
    modprobe "$mod" 2>/dev/null || true
done
echo "RUSTIC-WIFI-DOMAIN:READY"
exec /bin/sh 2>/dev/null || sleep 1
"""


def validate_bzimage(blob: bytes) -> dict[str, int]:
    """Validate an x86 Linux Boot Protocol `bzImage` header."""
    if len(blob) < 1024:
        raise ValueError(f"bzImage too short ({len(blob)} bytes; need >= 1024)")
    boot_sig = struct.unpack_from("<H", blob, 0x1FE)[0]
    hdr_magic = struct.unpack_from("<I", blob, 0x202)[0]
    if boot_sig != BOOT_SECTOR_SIG or hdr_magic != BOOT_HDR_MAGIC:
        raise ValueError(
            f"invalid Linux bzImage signature (boot_sig=0x{boot_sig:04x}, magic=0x{hdr_magic:08x})"
        )
    protocol_version = struct.unpack_from("<H", blob, 0x206)[0]
    if protocol_version < MIN_PROTOCOL_VERSION:
        raise ValueError(
            f"unsupported Linux boot protocol 0x{protocol_version:04x} (need >= 0x{MIN_PROTOCOL_VERSION:04x})"
        )
    setup_sects = blob[0x1F1] or 4
    payload_offset = (setup_sects + 1) * 512
    if payload_offset >= len(blob):
        raise ValueError("bzImage setup_sects exceeds image length")
    return {
        "protocol_version": protocol_version,
        "setup_sects": setup_sects,
        "payload_offset": payload_offset,
        "payload_bytes": len(blob) - payload_offset,
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def discover_host_kernel(boot_dir: Path = Path("/boot")) -> Path:
    """Locate the newest x86 Linux `vmlinuz-*` kernel in `/boot`."""
    preferred = boot_dir / f"vmlinuz-{platform.release()}"
    if preferred.is_file():
        return preferred
    candidates = sorted(
        (p for p in boot_dir.glob("vmlinuz-*") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise FileNotFoundError(
            f"no vmlinuz-* kernel found in {boot_dir}; pass --kernel /path/to/bzImage"
        )
    return candidates[0]


def infer_kernel_version(kernel_path: Path) -> str:
    name = kernel_path.name
    if name.startswith("vmlinuz-"):
        return name[len("vmlinuz-") :]
    return platform.release()


def _firmware_api_sort_key(path: Path) -> tuple[str, int, str]:
    """Group firmware files by family stem and extract trailing numeric API revision."""
    name = path.name
    for ext in (".zst", ".xz", ".gz"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    m = re.match(r"^(.+?)-(\d+)\.ucode$", name)
    if m:
        return (m.group(1), int(m.group(2)), path.name)
    return (name, 10**9, path.name)


def collect_firmware_files(
    firmware_dir: Path,
    profile: str = "intel-ax211",
    max_versions_per_family: int = 2,
    all_versions: bool = False,
) -> list[tuple[str, Path]]:
    """Select Wi-Fi firmware files matching `profile` as `(initrd_relpath, resolved_host_path)`."""
    if profile not in PROFILE_FIRMWARE_PREFIXES:
        raise ValueError(f"unknown Wi-Fi firmware profile: {profile!r}")
    if not firmware_dir.is_dir():
        return []

    prefixes = PROFILE_FIRMWARE_PREFIXES[profile]
    matched: list[tuple[str, Path]] = []
    seen_rel: set[str] = set()

    for prefix in prefixes:
        if "/" in prefix:
            sub_dir = firmware_dir / Path(prefix).parent
            name_prefix = Path(prefix).name
            if not sub_dir.is_dir():
                continue
            for entry in sorted(sub_dir.rglob("*")):
                if not entry.is_file():
                    continue
                rel = entry.relative_to(firmware_dir).as_posix()
                if rel.startswith(prefix) and rel not in seen_rel:
                    resolved = entry.resolve()
                    if resolved.is_file():
                        seen_rel.add(rel)
                        matched.append((rel, resolved))
        else:
            for entry in sorted(firmware_dir.glob(f"{prefix}*")):
                try:
                    resolved = entry.resolve(strict=True)
                except OSError:
                    continue
                if not resolved.is_file():
                    continue
                rel = entry.name
                if rel not in seen_rel:
                    seen_rel.add(rel)
                    matched.append((rel, resolved))

    if all_versions or max_versions_per_family <= 0:
        return matched

    # Keep all non-versioned files (e.g. `.pnvm`) plus the newest `max_versions_per_family`
    # `.ucode` revisions per firmware family so the initramfs remains compact.
    by_family: dict[str, list[tuple[int, str, Path]]] = {}
    kept: list[tuple[str, Path]] = []
    for rel, host_path in matched:
        family, rev, _ = _firmware_api_sort_key(Path(rel))
        if rev == 10**9:
            kept.append((rel, host_path))
        else:
            by_family.setdefault(family, []).append((rev, rel, host_path))

    for family in sorted(by_family):
        revs = sorted(by_family[family], key=lambda item: item[0], reverse=True)
        for _rev, rel, host_path in revs[:max_versions_per_family]:
            kept.append((rel, host_path))

    kept.sort(key=lambda item: item[0])
    return kept


def collect_kernel_modules(modules_dir: Path | None) -> list[tuple[str, Path]]:
    """Collect Wi-Fi & VirtIO kernel modules from `<modules_dir>/kernel/...`."""
    if modules_dir is None or not modules_dir.is_dir():
        return []
    kernel_root = modules_dir / "kernel"
    if not kernel_root.is_dir():
        return []

    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for pattern in DRIVER_MODULE_PATTERNS:
        for entry in sorted(kernel_root.glob(pattern)):
            if not entry.is_file():
                continue
            rel = entry.relative_to(modules_dir).as_posix()
            if rel not in seen:
                seen.add(rel)
                found.append((rel, entry.resolve()))
    return found


def _cpio_pad4(length: int) -> bytes:
    rem = length & 3
    return b"" if rem == 0 else b"\x00" * (4 - rem)


def _encode_cpio_entry(
    ino: int, mode: int, nlink: int, name: str, data: bytes = b""
) -> bytes:
    name_bytes = name.encode("utf-8") + b"\x00"
    header = (
        f"070701"
        f"{ino:08X}{mode:08X}{0:08X}{0:08X}{nlink:08X}{0:08X}"
        f"{len(data):08X}{0:08X}{0:08X}{0:08X}{0:08X}"
        f"{len(name_bytes):08X}{0:08X}"
    ).encode("ascii")
    out = bytearray()
    out.extend(header)
    out.extend(name_bytes)
    out.extend(_cpio_pad4(len(header) + len(name_bytes)))
    if data:
        out.extend(data)
        out.extend(_cpio_pad4(len(data)))
    return bytes(out)


def build_initramfs_cpio_gz(
    *,
    kernel_version: str,
    profile: str,
    firmware_files: list[tuple[str, Path]],
    module_files: list[tuple[str, Path]],
) -> bytes:
    """Build a deterministic SVR4 `newc` gzipped `initramfs.cpio.gz` in pure Python."""
    dirs: set[str] = {
        "dev",
        "etc",
        "lib",
        "lib/firmware",
        "lib/modules",
        f"lib/modules/{kernel_version}",
        "proc",
        "run",
        "sys",
        "tmp",
    }
    files: list[tuple[str, int, bytes]] = []

    def _register_parents(rel_path: str) -> None:
        parts = rel_path.split("/")[:-1]
        for idx in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:idx]))

    files.append(("init", 0o100755, INIT_SCRIPT.encode("utf-8")))

    conf_lines = [
        f"profile={profile}",
        f"kernel_version={kernel_version}",
        f"firmware_count={len(firmware_files)}",
        f"module_count={len(module_files)}",
    ]
    files.append(
        ("etc/rustic-wifi-domain.conf", 0o100644, ("\n".join(conf_lines) + "\n").encode("utf-8"))
    )

    for rel, host_path in firmware_files:
        target = f"lib/firmware/{rel.lstrip('/')}"
        _register_parents(target)
        files.append((target, 0o100644, host_path.read_bytes()))

    for rel, host_path in module_files:
        target = f"lib/modules/{kernel_version}/{rel.lstrip('/')}"
        _register_parents(target)
        files.append((target, 0o100644, host_path.read_bytes()))

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        archive.extend(_encode_cpio_entry(ino, 0o040755, 2, directory))
        ino += 1
    for rel_path, mode, data in sorted(files, key=lambda item: item[0]):
        archive.extend(_encode_cpio_entry(ino, mode, 1, rel_path, data))
        ino += 1
    archive.extend(_encode_cpio_entry(0, 0, 1, "TRAILER!!!"))
    return gzip.compress(bytes(archive), compresslevel=6, mtime=0)


def build_wifi_driver_domain(
    *,
    out_dir: Path,
    kernel_path: Path | None = None,
    initrd_path: Path | None = None,
    modules_dir: Path | None = None,
    firmware_dir: Path = Path("/lib/firmware"),
    profile: str = "intel-ax211",
    max_versions_per_family: int = 2,
    all_versions: bool = False,
) -> dict[str, object]:
    """Assemble `<out_dir>/{bzImage,initramfs.cpio.gz,driver-domain.rpkg,manifest.json}`."""
    src_kernel = Path(kernel_path) if kernel_path is not None else discover_host_kernel()
    try:
        bz_bytes = src_kernel.read_bytes()
    except PermissionError as exc:
        raise PermissionError(
            f"cannot read host kernel {src_kernel} (permission denied). "
            f"Run with read access or copy it first, e.g.:\n"
            f"  sudo cp {src_kernel} /tmp/rustic-vmlinuz && sudo chmod 0644 /tmp/rustic-vmlinuz\n"
            f"  python3 tools/build_wifi_driver_domain.py --kernel /tmp/rustic-vmlinuz --out-dir {out_dir}"
        ) from exc

    bz_info = validate_bzimage(bz_bytes)
    kver = infer_kernel_version(src_kernel)
    resolved_modules_dir = (
        Path(modules_dir) if modules_dir is not None else Path("/lib/modules") / kver
    )

    firmware_files: list[tuple[str, Path]] = []
    module_files: list[tuple[str, Path]] = []
    if initrd_path is not None:
        initrd_bytes = Path(initrd_path).read_bytes()
        initrd_source = str(Path(initrd_path).resolve())
    else:
        firmware_files = collect_firmware_files(
            Path(firmware_dir),
            profile=profile,
            max_versions_per_family=max_versions_per_family,
            all_versions=all_versions,
        )
        module_files = collect_kernel_modules(resolved_modules_dir)
        initrd_bytes = build_initramfs_cpio_gz(
            kernel_version=kver,
            profile=profile,
            firmware_files=firmware_files,
            module_files=module_files,
        )
        initrd_source = "generated-newc-cpio-gz"

    combined_bytes = len(bz_bytes) + len(initrd_bytes)
    if combined_bytes > MAX_COMBINED_PAYLOAD_BYTES:
        raise ValueError(
            f"combined bzImage + initramfs ({combined_bytes} bytes) exceeds "
            f"{MAX_COMBINED_PAYLOAD_BYTES} bytes ceiling; use a narrower --profile "
            "or lower --max-firmware-versions"
        )

    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    bz_out = out / "bzImage"
    initrd_out = out / "initramfs.cpio.gz"
    rpkg_out = out / "driver-domain.rpkg"
    manifest_out = out / "manifest.json"

    bz_out.write_bytes(bz_bytes)
    initrd_out.write_bytes(initrd_bytes)

    manifest: dict[str, object] = {
        "schema": "rusticos-wifi-driver-domain-v1",
        "license_note": (
            "Locally assembled by the user from host Linux kernel/firmware. "
            "Do NOT commit GPL kernel binaries or proprietary firmware blobs to Git."
        ),
        "profile": profile,
        "kernel_version": kver,
        "kernel_source": str(src_kernel),
        "initrd_source": initrd_source,
        "bzimage_bytes": len(bz_bytes),
        "bzimage_sha256": sha256_bytes(bz_bytes),
        "bzimage_protocol": f"0x{bz_info['protocol_version']:04x}",
        "initramfs_bytes": len(initrd_bytes),
        "initramfs_sha256": sha256_bytes(initrd_bytes),
        "combined_bytes": combined_bytes,
        "fits_128mib_live_rootfs": combined_bytes <= MAX_COMBINED_PAYLOAD_BYTES,
        "firmware_files": [rel for rel, _ in firmware_files],
        "module_files": [rel for rel, _ in module_files],
    }
    rpkg_payload = json.dumps(
        {
            "package": "driver-domain",
            "profile": profile,
            "kernel_version": kver,
            "bzimage_sha256": manifest["bzimage_sha256"],
            "initramfs_sha256": manifest["initramfs_sha256"],
            "firmware_count": len(firmware_files),
            "module_count": len(module_files),
        },
        indent=2,
    ) + "\n"
    rpkg_out.write_text(rpkg_payload, encoding="utf-8")
    manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        default="artifacts/wifi-domain",
        help="output directory for bzImage, initramfs.cpio.gz, driver-domain.rpkg, manifest.json",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="path to x86_64 Linux bzImage / vmlinuz (default: auto-discover /boot/vmlinuz-*)",
    )
    parser.add_argument(
        "--initrd",
        default=None,
        help="optional prebuilt initramfs.cpio.gz to use instead of generating one",
    )
    parser.add_argument(
        "--modules-dir",
        default=None,
        help="host Linux modules directory (default: /lib/modules/<kernel-version>)",
    )
    parser.add_argument(
        "--firmware-dir",
        default="/lib/firmware",
        help="host Linux firmware directory (default: /lib/firmware)",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILE_FIRMWARE_PREFIXES.keys()),
        default="intel-ax211",
        help="Wi-Fi firmware subset to package (default: intel-ax211 for 10th-14th Gen Intel CNVi/PCIe)",
    )
    parser.add_argument(
        "--max-firmware-versions",
        type=int,
        default=2,
        help="newest .ucode API revisions kept per firmware family (default: 2)",
    )
    parser.add_argument(
        "--all-versions",
        action="store_true",
        help="keep every matching firmware revision instead of capping per family",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest = build_wifi_driver_domain(
            out_dir=Path(args.out_dir),
            kernel_path=Path(args.kernel) if args.kernel else None,
            initrd_path=Path(args.initrd) if args.initrd else None,
            modules_dir=Path(args.modules_dir) if args.modules_dir else None,
            firmware_dir=Path(args.firmware_dir),
            profile=args.profile,
            max_versions_per_family=args.max_firmware_versions,
            all_versions=args.all_versions,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Wi-Fi Driver-Domain bundle ready in {Path(args.out_dir).resolve()}:\n"
        f"  profile:   {manifest['profile']} (kernel {manifest['kernel_version']})\n"
        f"  bzImage:   {manifest['bzimage_bytes']:,} bytes (sha256 {manifest['bzimage_sha256'][:16]}...)\n"
        f"  initramfs: {manifest['initramfs_bytes']:,} bytes "
        f"({len(manifest['module_files'])} modules, {len(manifest['firmware_files'])} firmware files)\n"
        f"  next step: python3 tools/boot.py iso --wifi-domain {args.out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
