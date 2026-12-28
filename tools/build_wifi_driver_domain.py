# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline Linux Wi-Fi Driver-Domain bundle (`bzImage` + `initramfs.cpio.gz`)
for RusticOS `driver-vm-srv` (`/var/pkg/`) from the local Linux host without committing
any GPL kernel binaries or proprietary Wi-Fi firmware blobs into the repository.

Backwards-compatible Wi-Fi-focused CLI/API wrapper built on `tools/build_driver_domain.py`.
For full multi-subsystem profiles (`storage`, `audio`, `input`, `universal`), `--source lts-mini`,
and embedded static `rustic-dd-agent` PID-1 `/init` by default, see `tools/build_driver_domain.py`.

Supported hardware profiles:
- `intel-ax211` (default): Intel 10th-14th Gen CNVi & PCIe Wi-Fi (`AX201`/`AX211`/`AX210`/`AX200`,
  including ASUS Zenbook 14 OLED UX3402Z `0x8086:0x51F0`/`0x51F1`).
- `ux3402z`: ASUS UX3402Z Intel AX211 Wi-Fi + Intel BT firmware subset.
- `intel-all`: All locally installed `iwlwifi-*` firmware families.
- `broad`: Intel (`iwlwifi-*`) + Realtek (`rtw89/*`, `rtw88/*`) + MediaTek (`mediatek/WIFI_*`)
  + Qualcomm (`ath11k/*`).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import build_driver_domain as _dd  # noqa: E402

# Re-exported Linux x86 Boot Protocol & payload sizing constants for 100% API compatibility.
BOOT_SECTOR_SIG = _dd.BOOT_SECTOR_SIG
BOOT_HDR_MAGIC = _dd.BOOT_HDR_MAGIC
MIN_PROTOCOL_VERSION = _dd.MIN_PROTOCOL_VERSION
MAX_COMBINED_PAYLOAD_BYTES = _dd.MAX_COMBINED_PAYLOAD_BYTES

validate_bzimage = _dd.validate_bzimage
sha256_bytes = _dd.sha256_bytes
discover_host_kernel = _dd.discover_host_kernel
infer_kernel_version = _dd.infer_kernel_version

PROFILE_FIRMWARE_PREFIXES: dict[str, tuple[str, ...]] = {
    "intel-ax211": _dd.FW_INTEL_AX211,
    "ux3402z": _dd.FW_INTEL_AX211,
    "intel-all": ("iwlwifi-", "intel/ibt-"),
    "broad": _dd.FW_BROAD_WIFI,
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


def collect_firmware_files(
    firmware_dir: Path,
    profile: str = "intel-ax211",
    max_versions_per_family: int = 2,
    all_versions: bool = False,
) -> list[tuple[str, Path]]:
    """Select Wi-Fi firmware files matching `profile` as `(initrd_relpath, resolved_host_path)`."""
    if profile not in PROFILE_FIRMWARE_PREFIXES:
        raise ValueError(f"unknown Wi-Fi firmware profile: {profile!r}")
    return _dd.collect_firmware_files_for_prefixes(
        firmware_dir,
        PROFILE_FIRMWARE_PREFIXES[profile],
        max_versions_per_family=max_versions_per_family,
        all_versions=all_versions,
    )


def collect_kernel_modules(modules_dir: Path | None) -> list[tuple[str, Path]]:
    """Collect Wi-Fi & VirtIO kernel modules from `<modules_dir>/kernel/...`."""
    return _dd.collect_kernel_modules_for_patterns(modules_dir, DRIVER_MODULE_PATTERNS)


def build_initramfs_cpio_gz(
    *,
    kernel_version: str,
    profile: str,
    firmware_files: list[tuple[str, Path]],
    module_files: list[tuple[str, Path]],
    embed_agent: bool = False,
) -> bytes:
    """Build a deterministic SVR4 `newc` gzipped `initramfs.cpio.gz` in pure Python."""
    if embed_agent:
        init_bytes = _dd.compile_rustic_dd_agent()
        init_kind = "rustic-dd-agent-elf"
    else:
        init_bytes = INIT_SCRIPT.encode("utf-8")
        init_kind = "wifi-init-script"
    return _dd.build_initramfs_cpio_gz(
        kernel_version=kernel_version,
        profile=profile,
        firmware_files=firmware_files,
        module_files=module_files,
        init_bytes=init_bytes,
        source="host",
        init_kind=init_kind,
        conf_path="etc/rustic-wifi-domain.conf",
    )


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
    embed_agent: bool = False,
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
            embed_agent=embed_agent,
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
        "init_kind": "rustic-dd-agent-elf" if embed_agent else "wifi-init-script",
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
    parser.add_argument(
        "--with-agent",
        action="store_true",
        help="compile and embed the static rustic-dd-agent ELF as /init (same as tools/build_driver_domain.py)",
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
            embed_agent=args.with_agent,
        )
    except (OSError, ValueError, RuntimeError) as exc:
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
