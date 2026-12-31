# SPDX-License-Identifier: Apache-2.0
"""Assemble an offline RusticOS Linux Driver-Domain bundle (`bzImage` + `initramfs.cpio.gz`
with embedded static `/init` `rustic-dd-agent`) without committing any GPL kernel binaries,
compiled ELF artifacts, or proprietary firmware blobs into Git.

Supported kernel sources:
- `--source host` (default): Fast local assembly from `/boot/vmlinuz-*`, `/lib/modules`,
  and `/lib/firmware`.
- `--source lts-mini`: Reproducible minimal x86-64 Linux 6.12 LTS build cached under
  `.cache/linux-lts/`, SHA-256 verified, and configured with `tools/driver_domain/rustic_dd.config`.

Supported hardware profiles:
- `ux3402z`, `intel-ax211`, `intel-all`, `net`, `storage`, `audio`, `input`, `universal`, `broad`.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

# Paths
TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
DRIVER_DOMAIN_DIR = TOOLS_DIR / "driver_domain"
AGENT_SRC_DIR = DRIVER_DOMAIN_DIR / "agent"
DEFAULT_KCONFIG_FRAGMENT = DRIVER_DOMAIN_DIR / "rustic_dd.config"
DEFAULT_LTS_CACHE_DIR = REPO_ROOT / ".cache" / "linux-lts"

# Linux x86 Boot Protocol constants (Documentation/arch/x86/boot.rst)
BOOT_SECTOR_SIG = 0xAA55
BOOT_HDR_MAGIC = 0x5372_6448  # "HdrS"
MIN_PROTOCOL_VERSION = 0x0206

# Hard ceiling so `bzImage + initramfs.cpio.gz` fits inside the kernel's
# 128 MiB `live_rootfs` Limine module ceiling alongside RusticOS apps & RusticFS metadata.
MAX_COMBINED_PAYLOAD_BYTES = 96 * 1024 * 1024

# Pinned upstream kernel.org Linux 6.12 LTS source metadata.
DEFAULT_LTS_VERSION = "6.12"
KERNEL_ORG_V6_BASE = "https://cdn.kernel.org/pub/linux/kernel/v6.x"
PINNED_LINUX_LTS_SHA256: dict[str, str] = {
    "6.12": "ab836fd74824fa52859d8e7bc5a608f684b4e80269b9dced1109078fd8e85550",
}

# Reusable module glob families (relative to `<modules_dir>/kernel/`).
VIRTIO_MODULE_PATTERNS: tuple[str, ...] = (
    "drivers/virtio/virtio.ko*",
    "drivers/virtio/virtio_ring.ko*",
    "drivers/virtio/virtio_mmio.ko*",
    "drivers/net/virtio_net.ko*",
    "drivers/char/virtio_console.ko*",
    "drivers/block/virtio_blk.ko*",
    "drivers/virtio/virtio_input.ko*",
    "sound/virtio/virtio_snd.ko*",
)

WIFI_INTEL_MODULE_PATTERNS: tuple[str, ...] = (
    # WPA2-CCMP (AES-CCM), WPA3-SAE/PMF (AES-CMAC), TKIP fallback, and AES-NI/GHASH offload.
    "crypto/ccm.ko*",
    "crypto/cmac.ko*",
    "crypto/michael_mic.ko*",
    "arch/x86/crypto/aesni-intel.ko*",
    "arch/x86/crypto/ghash-clmulni-intel.ko*",
    "net/rfkill/rfkill.ko*",
    "net/wireless/cfg80211.ko*",
    "net/mac80211/mac80211.ko*",
    "drivers/net/wireless/intel/iwlwifi/iwlwifi.ko*",
    "drivers/net/wireless/intel/iwlwifi/mvm/iwlmvm.ko*",
    "drivers/net/wireless/intel/iwlwifi/mld/iwlmld.ko*",
    "drivers/net/wireless/intel/iwlwifi/dvm/iwldvm.ko*",
)

WIFI_BROAD_MODULE_PATTERNS: tuple[str, ...] = WIFI_INTEL_MODULE_PATTERNS + (
    "drivers/net/wireless/realtek/rtw88/*.ko*",
    "drivers/net/wireless/realtek/rtw89/*.ko*",
    "drivers/net/wireless/mediatek/mt76/*.ko*",
    "drivers/net/wireless/mediatek/mt76/mt7921/*.ko*",
    "drivers/net/wireless/ath/ath11k/*.ko*",
)

ETHERNET_MODULE_PATTERNS: tuple[str, ...] = (
    "drivers/net/ethernet/intel/e1000e/e1000e.ko*",
    "drivers/net/ethernet/realtek/r8169.ko*",
)

BT_MODULE_PATTERNS: tuple[str, ...] = (
    "net/bluetooth/bluetooth.ko*",
    "drivers/bluetooth/btintel.ko*",
    "drivers/bluetooth/btintel_pcie.ko*",
    "drivers/bluetooth/btrtl.ko*",
    "drivers/bluetooth/btbcm.ko*",
    "drivers/bluetooth/btusb.ko*",
)

STORAGE_MODULE_PATTERNS: tuple[str, ...] = (
    "drivers/pci/controller/vmd.ko*",
    "drivers/nvme/host/nvme-core.ko*",
    "drivers/nvme/host/nvme.ko*",
    "drivers/mmc/core/mmc_core.ko*",
    "drivers/mmc/host/sdhci*.ko*",
    "drivers/mmc/core/mmc_block.ko*",
)

AUDIO_MODULE_PATTERNS: tuple[str, ...] = (
    "sound/core/snd.ko*",
    "sound/pci/hda/snd-hda-intel.ko*",
    "sound/pci/hda/snd-hda-codec*.ko*",
    "sound/pci/hda/snd-hda-scodec-cs35l41*.ko*",
    "sound/hda/controllers/snd-hda-intel.ko*",
    "sound/hda/codecs/realtek/snd-hda-codec-*.ko*",
    "sound/hda/codecs/generic/snd-hda-codec-generic.ko*",
    "sound/hda/codecs/side-codecs/snd-hda-scodec-cs35l41*.ko*",
    "sound/soc/codecs/snd-soc-cs35l41*.ko*",
    "sound/soc/intel/boards/snd-soc-intel-sof-realtek*.ko*",
    "sound/soc/sof/snd-sof*.ko*",
    "sound/soc/sof/intel/snd-sof*.ko*",
)

INPUT_MODULE_PATTERNS: tuple[str, ...] = (
    "drivers/mfd/intel-lpss*.ko*",
    "drivers/i2c/busses/i2c-designware*.ko*",
    "drivers/hid/hid-multitouch.ko*",
    "drivers/hid/i2c-hid/i2c-hid*.ko*",
    "drivers/usb/host/xhci*.ko*",
    "drivers/usb/storage/*.ko*",
    "drivers/hid/usbhid/*.ko*",
)

# Reusable firmware prefix families (relative to `/lib/firmware`).
FW_INTEL_AX211: tuple[str, ...] = (
    "regulatory.db",
    "iwlwifi-so-a0-gf-a0",
    "iwlwifi-so-a0-gf4-a0",
    "iwlwifi-so-a0-hr-b0",
    "iwlwifi-so-a0-jf-b0",
    "iwlwifi-ty-a0-gf-a0",
    "iwlwifi-QuZ-a0-hr-b0",
    "iwlwifi-cc-a0",
    "intel/ibt-0040-",
    "intel/ibt-0041-",
    "intel/ibt-1040-",
)

FW_INTEL_ALDERLAKE_SOF: tuple[str, ...] = (
    "intel/sof/sof-adl",
    "intel/sof-tplg/sof-adl",
    "intel/sof-tplg/sof-hda",
    "cirrus/cs35l41-dsp1-spk-prot-1043",
    "cirrus/cs35l41-dsp1-spk-cali-1043",
    "cirrus/cs35l41-dsp1-spk-prot.",
)

FW_AUDIO_ALL: tuple[str, ...] = (
    "intel/sof/",
    "intel/sof-tplg/",
    "intel/avs/",
    "cirrus/cs35l41-dsp1-spk-prot-1043",
)

FW_BROAD_WIFI: tuple[str, ...] = (
    "regulatory.db",
    "iwlwifi-",
    "intel/ibt-",
    "rtw89/",
    "rtw88/",
    "mediatek/WIFI_",
    "ath11k/",
)

FW_NET_ALL: tuple[str, ...] = FW_BROAD_WIFI + (
    "rtl_nic/",
    "rtl_bt/",
    "mediatek/BT_",
)


@dataclass(frozen=True)
class DriverDomainProfile:
    name: str
    description: str
    firmware_prefixes: tuple[str, ...]
    module_patterns: tuple[str, ...]


def _dedup_tuple(items: tuple[str, ...]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


PROFILES: dict[str, DriverDomainProfile] = {
    "ux3402z": DriverDomainProfile(
        name="ux3402z",
        description="ASUS Zenbook 14 OLED UX3402Z (Alder Lake): AX211 Wi-Fi, Intel BT, SOF/CS35L41 audio, VMD/NVMe/SDHCI, I2C-HID, USB xHCI",
        firmware_prefixes=_dedup_tuple(FW_INTEL_AX211 + FW_INTEL_ALDERLAKE_SOF),
        module_patterns=_dedup_tuple(
            VIRTIO_MODULE_PATTERNS
            + WIFI_INTEL_MODULE_PATTERNS
            + BT_MODULE_PATTERNS
            + STORAGE_MODULE_PATTERNS
            + AUDIO_MODULE_PATTERNS
            + INPUT_MODULE_PATTERNS
        ),
    ),
    "intel-ax211": DriverDomainProfile(
        name="intel-ax211",
        description="Intel 10th-14th Gen CNVi/PCIe Wi-Fi (AX200/AX201/AX210/AX211) + Intel Bluetooth",
        firmware_prefixes=FW_INTEL_AX211,
        module_patterns=_dedup_tuple(
            VIRTIO_MODULE_PATTERNS + WIFI_INTEL_MODULE_PATTERNS + BT_MODULE_PATTERNS
        ),
    ),
    "intel-all": DriverDomainProfile(
        name="intel-all",
        description="All Intel Wi-Fi (iwlwifi-*), Intel Bluetooth (intel/ibt-*), and e1000e Ethernet",
        firmware_prefixes=("iwlwifi-", "intel/ibt-"),
        module_patterns=_dedup_tuple(
            VIRTIO_MODULE_PATTERNS
            + WIFI_INTEL_MODULE_PATTERNS
            + BT_MODULE_PATTERNS
            + ("drivers/net/ethernet/intel/e1000e/e1000e.ko*",)
        ),
    ),
    "net": DriverDomainProfile(
        name="net",
        description="Universal networking: Intel/Realtek/MediaTek/Qualcomm Wi-Fi, Ethernet (e1000e/r8169), Bluetooth",
        firmware_prefixes=FW_NET_ALL,
        module_patterns=_dedup_tuple(
            VIRTIO_MODULE_PATTERNS
            + WIFI_BROAD_MODULE_PATTERNS
            + ETHERNET_MODULE_PATTERNS
            + BT_MODULE_PATTERNS
        ),
    ),
    "storage": DriverDomainProfile(
        name="storage",
        description="Storage passthrough: Intel VMD, NVMe PCIe, and VirtIO-blk",
        firmware_prefixes=(),
        module_patterns=_dedup_tuple(VIRTIO_MODULE_PATTERNS + STORAGE_MODULE_PATTERNS),
    ),
    "audio": DriverDomainProfile(
        name="audio",
        description="Audio passthrough: Intel SOF, HDA Intel, and VirtIO-snd",
        firmware_prefixes=FW_AUDIO_ALL,
        module_patterns=_dedup_tuple(VIRTIO_MODULE_PATTERNS + AUDIO_MODULE_PATTERNS),
    ),
    "input": DriverDomainProfile(
        name="input",
        description="Input passthrough: I2C DesignWare, I2C-HID ACPI, USB xHCI, and VirtIO-input",
        firmware_prefixes=(),
        module_patterns=_dedup_tuple(VIRTIO_MODULE_PATTERNS + INPUT_MODULE_PATTERNS),
    ),
    "broad": DriverDomainProfile(
        name="broad",
        description="Broad Wi-Fi & Bluetooth: Intel, Realtek (rtw88/rtw89), MediaTek, Qualcomm",
        firmware_prefixes=FW_BROAD_WIFI,
        module_patterns=_dedup_tuple(
            VIRTIO_MODULE_PATTERNS + WIFI_BROAD_MODULE_PATTERNS + BT_MODULE_PATTERNS
        ),
    ),
    "universal": DriverDomainProfile(
        name="universal",
        description="All Driver-Domain subsystems: net (Wi-Fi/Eth/BT) + storage + audio + input",
        firmware_prefixes=_dedup_tuple(FW_NET_ALL + FW_AUDIO_ALL),
        module_patterns=_dedup_tuple(
            VIRTIO_MODULE_PATTERNS
            + WIFI_BROAD_MODULE_PATTERNS
            + ETHERNET_MODULE_PATTERNS
            + BT_MODULE_PATTERNS
            + STORAGE_MODULE_PATTERNS
            + AUDIO_MODULE_PATTERNS
            + INPUT_MODULE_PATTERNS
        ),
    ),
}

FALLBACK_INIT_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fallback shell initramfs bring-up script when built with `--no-agent`.
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "RUSTIC-DD:INIT"
if [ -d /sys/bus/pci/devices ]; then
    for dev in /sys/bus/pci/devices/*; do
        v=$(cat "$dev/vendor" 2>/dev/null || echo "")
        d=$(cat "$dev/device" 2>/dev/null || echo "")
        c=$(cat "$dev/class" 2>/dev/null || echo "")
        echo "RUSTIC-DD:PCI $(basename "$dev") $v:$d class=$c"
    done
fi
echo "RUSTIC-DD:READY"
exec /bin/sh 2>/dev/null || sleep 1
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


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


def validate_static_x86_64_elf(blob: bytes) -> dict[str, object]:
    """Validate that `blob` is a statically linked x86-64 Linux ELF with zero `PT_INTERP`."""
    if len(blob) < 64 or blob[:4] != b"\x7fELF":
        raise ValueError("agent binary is not a valid ELF file")
    ei_class, ei_data = blob[4], blob[5]
    if ei_class != 2 or ei_data != 1:
        raise ValueError(f"expected 64-bit little-endian ELF, got class={ei_class} data={ei_data}")
    e_type, e_machine = struct.unpack_from("<HH", blob, 16)
    if e_type not in (2, 3):  # ET_EXEC or ET_DYN (static-pie)
        raise ValueError(f"unexpected ELF type {e_type} (expected ET_EXEC=2 or ET_DYN=3)")
    if e_machine != 62:  # EM_X86_64
        raise ValueError(f"unexpected ELF machine {e_machine} (expected EM_X86_64=62)")
    e_phoff = struct.unpack_from("<Q", blob, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 54)
    if e_phoff == 0 or e_phnum == 0 or e_phentsize < 56:
        raise ValueError("ELF binary has no valid program headers")

    load_segments = 0
    interp_segments = 0
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 4 > len(blob):
            raise ValueError("ELF program header table truncated")
        p_type = struct.unpack_from("<I", blob, off)[0]
        if p_type == 1:  # PT_LOAD
            load_segments += 1
        elif p_type == 3:  # PT_INTERP
            interp_segments += 1

    if interp_segments != 0:
        raise ValueError(
            f"rustic-dd-agent must be statically linked (found {interp_segments} PT_INTERP segments)"
        )
    if load_segments == 0:
        raise ValueError("ELF binary has zero PT_LOAD segments")
    return {
        "e_type": "ET_EXEC" if e_type == 2 else "ET_DYN",
        "e_machine": "EM_X86_64",
        "pt_load_count": load_segments,
        "pt_interp_count": interp_segments,
        "bytes": len(blob),
    }


def compile_rustic_dd_agent(
    agent_dir: Path = AGENT_SRC_DIR,
    cc: str | None = None,
) -> bytes:
    """Compile static x86-64 `rustic-dd-agent` in a temp directory (never touching Git)."""
    src_dir = Path(agent_dir).resolve()
    if not (src_dir / "Makefile").is_file():
        raise FileNotFoundError(f"missing agent Makefile at {src_dir / 'Makefile'}")
    if shutil.which("make") is None:
        raise RuntimeError("`make` is required to build rustic-dd-agent (or pass --no-agent)")
    compiler = cc or os.environ.get("CC") or "gcc"
    if shutil.which(compiler) is None:
        raise RuntimeError(
            f"C compiler `{compiler}` not found to build rustic-dd-agent (install gcc or pass --no-agent)"
        )

    with tempfile.TemporaryDirectory(prefix="rustic-dd-agent-build-") as tmp:
        build_dir = Path(tmp)
        out_bin = build_dir / "rustic-dd-agent"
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
                f"failed to compile rustic-dd-agent (rc={res.returncode}):\n"
                f"{res.stdout}\n{res.stderr}".strip()
            )
        elf_bytes = out_bin.read_bytes()

    validate_static_x86_64_elf(elf_bytes)
    return elf_bytes


def parse_kconfig_fragment(path: Path) -> dict[str, str]:
    """Parse a Linux kconfig fragment into `{CONFIG_SYMBOL: value}` (`'n'` for `is not set`)."""
    symbols: dict[str, str] = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        m_unset = re.match(r"^#\s+(CONFIG_[A-Za-z0-9_]+)\s+is not set$", line)
        if m_unset:
            symbols[m_unset.group(1)] = "n"
            continue
        if line.startswith("#"):
            continue
        m_set = re.match(r"^(CONFIG_[A-Za-z0-9_]+)=(.+)$", line)
        if m_set:
            symbols[m_set.group(1)] = m_set.group(2).strip()
    return symbols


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


def collect_firmware_files_for_prefixes(
    firmware_dir: Path,
    prefixes: tuple[str, ...],
    max_versions_per_family: int = 2,
    all_versions: bool = False,
) -> list[tuple[str, Path]]:
    """Select firmware files matching `prefixes` as `(initrd_relpath, resolved_host_path)`."""
    if not prefixes or not firmware_dir.is_dir():
        return []

    matched: list[tuple[str, Path]] = []
    seen_rel: set[str] = set()

    for prefix in prefixes:
        if "/" in prefix:
            sub_dir = firmware_dir / Path(prefix).parent if not prefix.endswith("/") else firmware_dir / prefix.rstrip("/")
            if not sub_dir.is_dir():
                continue
            for entry in sorted(sub_dir.rglob("*")):
                if not entry.is_file():
                    continue
                rel = entry.relative_to(firmware_dir).as_posix()
                if rel.startswith(prefix) and rel not in seen_rel:
                    try:
                        resolved = entry.resolve(strict=True)
                    except OSError:
                        continue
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
        matched.sort(key=lambda item: item[0])
        return matched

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


def collect_firmware_files(
    firmware_dir: Path,
    profile: str = "ux3402z",
    max_versions_per_family: int = 2,
    all_versions: bool = False,
) -> list[tuple[str, Path]]:
    if profile not in PROFILES:
        raise ValueError(f"unknown Driver-Domain profile: {profile!r}")
    return collect_firmware_files_for_prefixes(
        firmware_dir,
        PROFILES[profile].firmware_prefixes,
        max_versions_per_family=max_versions_per_family,
        all_versions=all_versions,
    )


def parse_modules_dep(modules_dir: Path) -> dict[str, list[str]]:
    """Parse `<modules_dir>/modules.dep` into `{rel_mod: [dep_rel_mod, ...]}`."""
    dep_file = modules_dir / "modules.dep"
    if not dep_file.is_file():
        return {}
    graph: dict[str, list[str]] = {}
    for raw_line in dep_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        mod_rel, deps_str = line.split(":", 1)
        mod_rel = mod_rel.strip().lstrip("/")
        deps = [d.strip().lstrip("/") for d in deps_str.split() if d.strip()]
        if mod_rel:
            graph[mod_rel] = deps
    return graph


def collect_kernel_modules_for_patterns(
    modules_dir: Path | None,
    patterns: tuple[str, ...],
) -> list[tuple[str, Path]]:
    """Collect kernel modules matching `patterns` under `<modules_dir>/kernel/...`,
    recursively resolving transitive dependencies from `modules.dep` in topological order
    (deepest dependencies first, dependents after)."""
    if modules_dir is None or not modules_dir.is_dir():
        return []
    kernel_root = modules_dir / "kernel"
    if not kernel_root.is_dir():
        return []

    dep_graph = parse_modules_dep(modules_dir)
    seed_rels: list[str] = []
    seed_seen: set[str] = set()
    for pattern in patterns:
        for entry in sorted(kernel_root.glob(pattern)):
            if not entry.is_file():
                continue
            rel = entry.relative_to(modules_dir).as_posix()
            if rel not in seed_seen:
                seed_seen.add(rel)
                seed_rels.append(rel)

    found: list[tuple[str, Path]] = []
    visited: set[str] = set()
    visiting: set[str] = set()

    def _visit(rel: str) -> None:
        if rel in visited or rel in visiting:
            return
        mod_path = modules_dir / rel
        if not mod_path.is_file():
            return
        visiting.add(rel)
        # In `modules.dep`, Linux lists immediate/transitive deps left-to-right from closest
        # to deepest, so iterating reversed emits deepest prerequisites first.
        for dep in reversed(dep_graph.get(rel, ())):
            _visit(dep)
        visiting.remove(rel)
        visited.add(rel)
        found.append((rel, mod_path.resolve()))

    for rel in seed_rels:
        _visit(rel)
    return found


def collect_kernel_modules(
    modules_dir: Path | None,
    profile: str = "ux3402z",
) -> list[tuple[str, Path]]:
    if profile not in PROFILES:
        raise ValueError(f"unknown Driver-Domain profile: {profile!r}")
    return collect_kernel_modules_for_patterns(modules_dir, PROFILES[profile].module_patterns)


def _cpio_pad4(length: int) -> bytes:
    rem = length & 3
    return b"" if rem == 0 else b"\x00" * (4 - rem)


def encode_cpio_entry(ino: int, mode: int, nlink: int, name: str, data: bytes = b"") -> bytes:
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


def collect_wifi_userspace_tools() -> list[tuple[str, int, Path]]:
    """Collect host `iw` and `wpa_supplicant` binaries plus their `ldd` shared libraries
    so PID-1 `rustic-dd-agent` can run real 802.11 Wi-Fi scans and WPA2/WPA3 association."""
    tool_bins = ("iw", "wpa_supplicant")
    search_dirs = (Path("/usr/sbin"), Path("/sbin"), Path("/usr/bin"), Path("/bin"))
    entries: dict[str, tuple[int, Path]] = {}

    def _add_path(target_rel: str, host_path: Path, mode: int = 0o100755) -> None:
        rel = target_rel.lstrip("/")
        resolved = host_path.resolve()
        if rel and resolved.is_file() and rel not in entries:
            entries[rel] = (mode, resolved)

    for tool in tool_bins:
        found: Path | None = None
        for d in search_dirs:
            cand = d / tool
            if cand.is_file() and os.access(cand, os.X_OK):
                found = cand
                break
        if found is None:
            continue
        _add_path(f"usr/sbin/{tool}", found, 0o100755)
        try:
            res = subprocess.run(
                ["ldd", str(found)],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            continue
        for line in res.stdout.splitlines():
            m = re.search(r"=>\s+(/\S+)", line)
            if m:
                lib_path = Path(m.group(1))
                _add_path(m.group(1), lib_path, 0o100755)
                continue
            m2 = re.match(r"^\s*(/\S+)", line)
            if m2:
                loader_path = Path(m2.group(1))
                _add_path(m2.group(1), loader_path, 0o100755)

    return [(rel, mode, path) for rel, (mode, path) in sorted(entries.items())]


def build_initramfs_cpio_gz(
    *,
    kernel_version: str,
    profile: str,
    firmware_files: list[tuple[str, Path]],
    module_files: list[tuple[str, Path]],
    init_bytes: bytes,
    source: str = "host",
    init_kind: str = "rustic-dd-agent-elf",
    conf_path: str = "etc/rustic-dd.conf",
    extra_files: list[tuple[str, int, Path]] | None = None,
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

    files.append(("init", 0o100755, init_bytes))

    conf_lines = [
        f"profile={profile}",
        f"source={source}",
        f"kernel_version={kernel_version}",
        f"init_kind={init_kind}",
        f"firmware_count={len(firmware_files)}",
        f"module_count={len(module_files)}",
    ]
    _register_parents(conf_path)
    files.append((conf_path, 0o100644, ("\n".join(conf_lines) + "\n").encode("utf-8")))

    for rel, host_path in firmware_files:
        target = f"lib/firmware/{rel.lstrip('/')}"
        _register_parents(target)
        files.append((target, 0o100644, host_path.read_bytes()))

    for rel, host_path in module_files:
        target = f"lib/modules/{kernel_version}/{rel.lstrip('/')}"
        _register_parents(target)
        files.append((target, 0o100644, host_path.read_bytes()))

    if extra_files:
        for rel, mode, host_path in extra_files:
            target = rel.lstrip("/")
            if not target or not host_path.is_file():
                continue
            _register_parents(target)
            files.append((target, mode, host_path.read_bytes()))

    if module_files:
        order_lines = [rel.lstrip("/") for rel, _ in module_files]
        files.append(
            (
                "etc/rustic-dd-modules.order",
                0o100644,
                ("\n".join(order_lines) + "\n").encode("utf-8"),
            )
        )

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        archive.extend(encode_cpio_entry(ino, 0o040755, 2, directory))
        ino += 1
    for rel_path, mode, data in sorted(files, key=lambda item: item[0]):
        archive.extend(encode_cpio_entry(ino, mode, 1, rel_path, data))
        ino += 1
    archive.extend(encode_cpio_entry(0, 0, 1, "TRAILER!!!"))
    return gzip.compress(bytes(archive), compresslevel=6, mtime=0)


# =========================================================================
# Reproducible Micro-Linux 6.12 LTS (`--source lts-mini`) planning & builder
# =========================================================================
def _has_header(rel_header: str) -> bool:
    for root in (
        Path("/usr/include"),
        Path("/usr/include/x86_64-linux-gnu"),
        Path("/usr/local/include"),
    ):
        if (root / rel_header).is_file():
            return True
    return False


def check_lts_build_prereqs() -> list[str]:
    """Return a list of missing build tools / development headers for `--source lts-mini`."""
    missing: list[str] = []
    for tool in ("gcc", "make", "flex", "bison", "bc", "xz", "tar"):
        if shutil.which(tool) is None:
            missing.append(tool)
    if not _has_header("gelf.h"):
        missing.append("libelf-dev (gelf.h)")
    if not _has_header("openssl/ssl.h"):
        missing.append("libssl-dev (openssl/ssl.h)")
    return missing


def parse_kernel_org_sha256sums(sums_text: str, filename: str) -> str | None:
    """Extract the SHA-256 hex digest for `filename` from a kernel.org `sha256sums.asc`."""
    for raw in sums_text.splitlines():
        parts = raw.strip().split()
        if len(parts) == 2 and parts[1] == filename and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return parts[0].lower()
    return None


def resolve_lts_sha256(
    version: str,
    explicit_sha256: str | None = None,
    sums_text: str | None = None,
) -> str | None:
    if explicit_sha256:
        digest = explicit_sha256.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"invalid --lts-sha256 digest: {explicit_sha256!r}")
        return digest
    if version in PINNED_LINUX_LTS_SHA256:
        return PINNED_LINUX_LTS_SHA256[version]
    if sums_text is not None:
        return parse_kernel_org_sha256sums(sums_text, f"linux-{version}.tar.xz")
    return None


def plan_lts_mini_build(
    *,
    version: str = DEFAULT_LTS_VERSION,
    cache_dir: Path = DEFAULT_LTS_CACHE_DIR,
    kconfig_fragment: Path = DEFAULT_KCONFIG_FRAGMENT,
    jobs: int | None = None,
    install_mod_path: Path | None = None,
    explicit_sha256: str | None = None,
) -> dict[str, object]:
    """Compute a deterministic build plan for `--source lts-mini` (pure, side-effect free)."""
    if not re.fullmatch(r"6\.12(?:\.\d+)?", version):
        raise ValueError(f"unsupported Linux LTS version {version!r} (expected 6.12 or 6.12.x)")
    cache = Path(cache_dir).resolve()
    kconfig = Path(kconfig_fragment).resolve()
    tarball_name = f"linux-{version}.tar.xz"
    tarball_path = cache / tarball_name
    src_dir = cache / "src" / f"linux-{version}"
    build_dir = cache / "build" / f"linux-{version}"
    mod_stage = Path(install_mod_path).resolve() if install_mod_path else (build_dir / "mod_stage")
    ncpu = jobs if (jobs is not None and jobs > 0) else max(1, os.cpu_count() or 1)
    expected_sha256 = resolve_lts_sha256(version, explicit_sha256=explicit_sha256)

    commands = [
        ["make", "-C", str(src_dir), f"O={build_dir}", "ARCH=x86_64", "defconfig"],
        [
            str(src_dir / "scripts/kconfig/merge_config.sh"),
            "-m",
            "-O",
            str(build_dir),
            str(build_dir / ".config"),
            str(kconfig),
        ],
        ["make", "-C", str(src_dir), f"O={build_dir}", "ARCH=x86_64", "olddefconfig"],
        [
            "make",
            "-C",
            str(src_dir),
            f"O={build_dir}",
            "ARCH=x86_64",
            f"-j{ncpu}",
            "bzImage",
            "modules",
        ],
        [
            "make",
            "-C",
            str(src_dir),
            f"O={build_dir}",
            "ARCH=x86_64",
            f"INSTALL_MOD_PATH={mod_stage}",
            "modules_install",
        ],
    ]
    return {
        "version": version,
        "tarball_name": tarball_name,
        "tarball_url": f"{KERNEL_ORG_V6_BASE}/{tarball_name}",
        "sha256sums_url": f"{KERNEL_ORG_V6_BASE}/sha256sums.asc",
        "expected_sha256": expected_sha256,
        "cache_dir": str(cache),
        "tarball_path": str(tarball_path),
        "src_dir": str(src_dir),
        "build_dir": str(build_dir),
        "kconfig_fragment": str(kconfig),
        "bzimage_path": str(build_dir / "arch/x86/boot/bzImage"),
        "mod_stage_dir": str(mod_stage),
        "jobs": ncpu,
        "commands": commands,
    }


def _download_file(url: str, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".part")
    with urllib.request.urlopen(url, timeout=60) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)
    tmp.replace(dst)


def _safe_extract_tar_xz(tarball: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "r:xz") as tf:
        for member in tf.getmembers():
            target = (dest_resolved / member.name).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise ValueError(f"tarball path traversal rejected: {member.name!r}")
        tf.extractall(dest_resolved)


def build_lts_mini_kernel(
    *,
    version: str = DEFAULT_LTS_VERSION,
    cache_dir: Path = DEFAULT_LTS_CACHE_DIR,
    kconfig_fragment: Path = DEFAULT_KCONFIG_FRAGMENT,
    jobs: int | None = None,
    explicit_sha256: str | None = None,
    tarball_override: Path | None = None,
) -> tuple[Path, Path, str]:
    """Download/verify Linux 6.12 LTS, merge `rustic_dd.config`, and compile `bzImage` + modules."""
    missing = check_lts_build_prereqs()
    if missing:
        raise RuntimeError(
            "missing prerequisites for `--source lts-mini`: "
            + ", ".join(missing)
            + "\nInstall on Debian/Ubuntu with:\n"
            + "  sudo apt-get install -y build-essential flex bison bc libelf-dev libssl-dev xz-utils"
        )
    if not Path(kconfig_fragment).is_file():
        raise FileNotFoundError(f"kconfig fragment not found: {kconfig_fragment}")

    plan = plan_lts_mini_build(
        version=version,
        cache_dir=cache_dir,
        kconfig_fragment=kconfig_fragment,
        jobs=jobs,
        explicit_sha256=explicit_sha256,
    )
    tarball = Path(tarball_override).resolve() if tarball_override else Path(plan["tarball_path"])
    expected_sha = plan["expected_sha256"]

    if not tarball.is_file():
        _download_file(str(plan["tarball_url"]), tarball)

    if expected_sha is None:
        sums_url = str(plan["sha256sums_url"])
        with urllib.request.urlopen(sums_url, timeout=30) as resp:
            sums_text = resp.read().decode("utf-8", errors="replace")
        expected_sha = resolve_lts_sha256(version, sums_text=sums_text)
        if expected_sha is None:
            raise ValueError(
                f"could not find SHA-256 for {plan['tarball_name']} in {sums_url}; pass --lts-sha256"
            )

    actual_sha = sha256_file(tarball)
    if actual_sha != expected_sha:
        raise ValueError(
            f"SHA-256 mismatch for {tarball}: expected {expected_sha}, got {actual_sha}"
        )

    src_dir = Path(plan["src_dir"])
    build_dir = Path(plan["build_dir"])
    mod_stage = Path(plan["mod_stage_dir"])
    if not (src_dir / "Makefile").is_file():
        _safe_extract_tar_xz(tarball, src_dir.parent)
    build_dir.mkdir(parents=True, exist_ok=True)
    mod_stage.mkdir(parents=True, exist_ok=True)

    merge_script = src_dir / "scripts/kconfig/merge_config.sh"
    commands = plan["commands"]
    for idx, cmd in enumerate(commands):
        if idx == 1 and not merge_script.is_file():
            # Fallback if minimal tarball omits merge_config.sh: append fragment before olddefconfig.
            cfg = build_dir / ".config"
            cfg.write_text(
                cfg.read_text(encoding="utf-8")
                + "\n"
                + Path(kconfig_fragment).read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            continue
        subprocess.run(cmd, check=True)

    bzimage = Path(plan["bzimage_path"])
    if not bzimage.is_file():
        raise FileNotFoundError(f"LTS build completed without producing {bzimage}")

    rel_res = subprocess.run(
        ["make", "-s", "-C", str(src_dir), f"O={build_dir}", "ARCH=x86_64", "kernelrelease"],
        capture_output=True,
        text=True,
        check=True,
    )
    kver = rel_res.stdout.strip() or version
    modules_dir = mod_stage / "lib" / "modules" / kver
    return bzimage, modules_dir, kver


# =========================================================================
# End-to-end Driver-Domain bundle assembly
# =========================================================================
def build_driver_domain(
    *,
    out_dir: Path,
    source: str = "host",
    profile: str = "ux3402z",
    kernel_path: Path | None = None,
    initrd_path: Path | None = None,
    modules_dir: Path | None = None,
    firmware_dir: Path = Path("/lib/firmware"),
    max_versions_per_family: int = 2,
    all_versions: bool = False,
    embed_agent: bool = True,
    include_wifi_tools: bool = True,
    agent_dir: Path = AGENT_SRC_DIR,
    kconfig_fragment: Path = DEFAULT_KCONFIG_FRAGMENT,
    lts_version: str = DEFAULT_LTS_VERSION,
    lts_sha256: str | None = None,
    lts_cache_dir: Path = DEFAULT_LTS_CACHE_DIR,
    lts_tarball: Path | None = None,
    jobs: int | None = None,
) -> dict[str, object]:
    """Assemble `<out_dir>/{bzImage,initramfs.cpio.gz,driver-domain.rpkg,manifest.json}`."""
    if source not in ("host", "lts-mini"):
        raise ValueError(f"unsupported kernel source: {source!r} (expected 'host' or 'lts-mini')")
    if profile not in PROFILES:
        raise ValueError(f"unknown Driver-Domain profile: {profile!r}")

    if source == "lts-mini":
        src_kernel, lts_mod_dir, kver = build_lts_mini_kernel(
            version=lts_version,
            cache_dir=lts_cache_dir,
            kconfig_fragment=kconfig_fragment,
            jobs=jobs,
            explicit_sha256=lts_sha256,
            tarball_override=lts_tarball,
        )
        resolved_modules_dir = Path(modules_dir) if modules_dir is not None else lts_mod_dir
    else:
        src_kernel = Path(kernel_path) if kernel_path is not None else discover_host_kernel()
        kver = infer_kernel_version(src_kernel)
        resolved_modules_dir = (
            Path(modules_dir) if modules_dir is not None else Path("/lib/modules") / kver
        )

    try:
        bz_bytes = src_kernel.read_bytes()
    except PermissionError as exc:
        raise PermissionError(
            f"cannot read host kernel {src_kernel} (permission denied). "
            f"Run with read access or copy it first, e.g.:\n"
            f"  sudo cp {src_kernel} /tmp/rustic-vmlinuz && sudo chmod 0644 /tmp/rustic-vmlinuz\n"
            f"  python3 tools/build_driver_domain.py --kernel /tmp/rustic-vmlinuz --out-dir {out_dir}"
        ) from exc

    bz_info = validate_bzimage(bz_bytes)

    firmware_files: list[tuple[str, Path]] = []
    module_files: list[tuple[str, Path]] = []
    agent_bytes: bytes | None = None
    init_kind = "prebuilt-initrd"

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
        module_files = collect_kernel_modules(resolved_modules_dir, profile=profile)
        if embed_agent:
            agent_bytes = compile_rustic_dd_agent(agent_dir=agent_dir)
            init_bytes = agent_bytes
            init_kind = "rustic-dd-agent-elf"
        else:
            init_bytes = FALLBACK_INIT_SCRIPT.encode("utf-8")
            init_kind = "fallback-shell-script"

        extra_files = collect_wifi_userspace_tools() if include_wifi_tools else []
        initrd_bytes = build_initramfs_cpio_gz(
            kernel_version=kver,
            profile=profile,
            firmware_files=firmware_files,
            module_files=module_files,
            init_bytes=init_bytes,
            source=source,
            init_kind=init_kind,
            conf_path="etc/rustic-dd.conf",
            extra_files=extra_files,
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

    spdx_provenance = {
        "spdx_version": "SPDX-2.3",
        "data_license": "CC0-1.0",
        "builder_license": "Apache-2.0",
        "agent_license": "Apache-2.0",
        "guest_kernel_license": "GPL-2.0-only",
        "firmware_license": "Proprietary-Local-Redistributable-Only",
        "tracked_in_git": False,
    }

    manifest: dict[str, object] = {
        "schema": "rusticos-driver-domain-v2",
        "spdx": spdx_provenance,
        "license_note": (
            "Locally assembled by the user from host or upstream Linux LTS kernel/firmware. "
            "Do NOT commit GPL kernel binaries, compiled agent ELFs, or proprietary firmware blobs to Git."
        ),
        "source": source,
        "profile": profile,
        "profile_description": PROFILES[profile].description,
        "kernel_version": kver,
        "kernel_source": str(src_kernel),
        "initrd_source": initrd_source,
        "init_kind": init_kind,
        "agent_bytes": len(agent_bytes) if agent_bytes is not None else 0,
        "agent_sha256": sha256_bytes(agent_bytes) if agent_bytes is not None else None,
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
            "schema": "rusticos-driver-domain-v2",
            "spdx": spdx_provenance,
            "source": source,
            "profile": profile,
            "kernel_version": kver,
            "init_kind": init_kind,
            "agent_sha256": manifest["agent_sha256"],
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
        "--source",
        choices=("host", "lts-mini"),
        default="host",
        help="kernel source: fast local host kernel ('host') or reproducible 6.12 LTS mini build ('lts-mini')",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES.keys()),
        default="ux3402z",
        help="hardware driver & firmware profile (default: ux3402z)",
    )
    parser.add_argument(
        "--out-dir",
        default="artifacts/driver-domain",
        help="output directory for bzImage, initramfs.cpio.gz, driver-domain.rpkg, manifest.json",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="path to x86_64 Linux bzImage / vmlinuz for --source host (default: /boot/vmlinuz-*)",
    )
    parser.add_argument(
        "--initrd",
        default=None,
        help="optional prebuilt initramfs.cpio.gz to use instead of generating one",
    )
    parser.add_argument(
        "--modules-dir",
        default=None,
        help="Linux modules directory (default: /lib/modules/<kernel-version> or LTS staging dir)",
    )
    parser.add_argument(
        "--firmware-dir",
        default="/lib/firmware",
        help="host Linux firmware directory (default: /lib/firmware)",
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
        "--no-agent",
        action="store_true",
        help="embed fallback /init shell script instead of compiling static rustic-dd-agent ELF",
    )
    parser.add_argument(
        "--no-wifi-tools",
        action="store_true",
        help="skip bundling host iw/wpa_supplicant userspace binaries and shared libs into initramfs",
    )
    parser.add_argument(
        "--kconfig",
        default=str(DEFAULT_KCONFIG_FRAGMENT),
        help="kconfig fragment for --source lts-mini (default: tools/driver_domain/rustic_dd.config)",
    )
    parser.add_argument(
        "--lts-version",
        default=DEFAULT_LTS_VERSION,
        help=f"Linux 6.12 LTS version for --source lts-mini (default: {DEFAULT_LTS_VERSION})",
    )
    parser.add_argument(
        "--lts-sha256",
        default=None,
        help="explicit expected SHA-256 hex digest for upstream linux-6.12*.tar.xz",
    )
    parser.add_argument(
        "--lts-cache-dir",
        default=str(DEFAULT_LTS_CACHE_DIR),
        help="cache directory for upstream Linux LTS tarball/build (default: .cache/linux-lts)",
    )
    parser.add_argument(
        "--lts-tarball",
        default=None,
        help="optional local linux-6.12*.tar.xz tarball path (skips download)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="parallel make jobs for --source lts-mini (default: CPU count)",
    )
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="print the --source lts-mini build plan JSON and exit without compiling",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.plan_only:
        try:
            plan = plan_lts_mini_build(
                version=args.lts_version,
                cache_dir=Path(args.lts_cache_dir),
                kconfig_fragment=Path(args.kconfig),
                jobs=args.jobs,
                explicit_sha256=args.lts_sha256,
            )
            plan["missing_prereqs"] = check_lts_build_prereqs()
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(plan, indent=2))
        return 0

    try:
        manifest = build_driver_domain(
            out_dir=Path(args.out_dir),
            source=args.source,
            profile=args.profile,
            kernel_path=Path(args.kernel) if args.kernel else None,
            initrd_path=Path(args.initrd) if args.initrd else None,
            modules_dir=Path(args.modules_dir) if args.modules_dir else None,
            firmware_dir=Path(args.firmware_dir),
            max_versions_per_family=args.max_firmware_versions,
            all_versions=args.all_versions,
            embed_agent=not args.no_agent,
            include_wifi_tools=not args.no_wifi_tools,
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
        f"Driver-Domain bundle ready in {Path(args.out_dir).resolve()}:\n"
        f"  source:    {manifest['source']} | profile: {manifest['profile']} (kernel {manifest['kernel_version']})\n"
        f"  init:      {manifest['init_kind']} ({manifest['agent_bytes']:,} bytes)\n"
        f"  bzImage:   {manifest['bzimage_bytes']:,} bytes (sha256 {manifest['bzimage_sha256'][:16]}...)\n"
        f"  initramfs: {manifest['initramfs_bytes']:,} bytes "
        f"({len(manifest['module_files'])} modules, {len(manifest['firmware_files'])} firmware files)\n"
        f"  next step: python3 tools/boot.py iso --wifi-domain {args.out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
