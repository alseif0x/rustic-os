# SPDX-License-Identifier: Apache-2.0
"""Build and validate a real standalone UEFI GPT live USB/disk image (`rustic-os-live.img`).

Disk layout (512-byte sectors, 1 MiB aligned partitions):
- LBA 0:            Protective MBR (`0xEE` partition, `0x55AA` boot signature)
- LBA 1:            Primary GPT Header (IEEE CRC32)
- LBA 2..33:        Primary GPT Partition Entry Array (128 × 128B entries)
- LBA 2048..:       Partition 1 — 64 MiB FAT32 EFI System Partition (`BOOTX64.EFI`, `kernel.elf`, `limine.conf`, `/licenses`)
- LBA 133120..:     Partition 2 — 64 MiB populated `RusticFS` root volume (`/bin/*.elf`, `/work/welcome.txt`, `/etc/ssl/*`)
- Final 33 LBAs:    Backup GPT Partition Entry Array + Backup GPT Header
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tarfile
import tempfile
import zlib

import environment
import image_profiles
from . import desktop_runner, gui_launcher, image, net_runner, shell_runner, vfs_runner

ROOT = environment.ROOT
SECTOR_BYTES = 512
GPT_ENTRY_COUNT = 128
GPT_ENTRY_BYTES = 128
GPT_ARRAY_SECTORS = (GPT_ENTRY_COUNT * GPT_ENTRY_BYTES) // SECTOR_BYTES  # 32

# Partition geometry (1 MiB aligned = 2048 sectors)
ESP_START_LBA = 2048
ESP_SECTORS = 131072  # 64 MiB (matches image.py mformat -T 131072)
ESP_END_LBA = ESP_START_LBA + ESP_SECTORS - 1

ROOTFS_START_LBA = ESP_END_LBA + 1  # 133120 (65 MiB)
ROOTFS_SIZE_MIB = 64
ROOTFS_SECTORS = (ROOTFS_SIZE_MIB * 1024 * 1024) // SECTOR_BYTES  # 131072
ROOTFS_END_LBA = ROOTFS_START_LBA + ROOTFS_SECTORS - 1

# Tail: 32 sectors backup array + 1 sector backup header (+ alignment padding to 130 MiB)
TOTAL_SECTORS = ROOTFS_END_LBA + 1 + GPT_ARRAY_SECTORS + 1 + 2015  # 266240 sectors = 130 MiB

# Standard UEFI GPT partition type GUIDs (mixed-endian per UEFI spec §5.3.2)
EFI_SYSTEM_TYPE_GUID = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
# Linux/RusticFS filesystem data partition GUID (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`)
RUSTICFS_TYPE_GUID = bytes.fromhex("af3dc60f838472478e793d69d8477de4")
DISK_GUID = bytes.fromhex("5255535449434f53b007112233445566")
ESP_PART_GUID = bytes.fromhex("52555354455350310000000000000001")
ROOTFS_PART_GUID = bytes.fromhex("52555354524653320000000000000002")


def _build_protective_mbr(total_sectors):
    mbr = bytearray(SECTOR_BYTES)
    last_lba = min(total_sectors - 1, 0xFFFF_FFFF)
    # Partition entry 1 at offset 446: status=0x00, start CHS=0x000200, type=0xEE, end CHS=0xFFFFFF, lba=1, size=last_lba
    mbr[446:462] = struct.pack(
        "<B3sB3sII",
        0x00,
        b"\x00\x02\x00",
        0xEE,
        b"\xff\xff\xff",
        1,
        last_lba,
    )
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def _encode_gpt_entry(type_guid, unique_guid, first_lba, last_lba, name):
    name_utf16 = name.encode("utf-16le")[:72].ljust(72, b"\x00")
    return struct.pack(
        "<16s16sQQQ72s",
        type_guid,
        unique_guid,
        first_lba,
        last_lba,
        0,
        name_utf16,
    )


def _build_gpt_header(
    *,
    current_lba,
    backup_lba,
    first_usable_lba,
    last_usable_lba,
    disk_guid,
    entries_lba,
    entries_crc32,
):
    hdr = bytearray(SECTOR_BYTES)
    raw = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        0x0001_0000,  # revision 1.0
        92,  # header size
        0,  # CRC32 placeholder
        0,  # reserved
        current_lba,
        backup_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        entries_lba,
        GPT_ENTRY_COUNT,
        GPT_ENTRY_BYTES,
        entries_crc32 & 0xFFFF_FFFF,
    )
    crc = zlib.crc32(raw) & 0xFFFF_FFFF
    hdr[:92] = raw[:16] + struct.pack("<I", crc) + raw[20:]
    return bytes(hdr)


def assemble_gpt_disk(esp_image_path, rootfs_image_path, output_path):
    """Assemble a real UEFI GPT live disk image combining FAT32 ESP + RusticFS root."""
    esp_bytes = Path(esp_image_path).read_bytes()
    rootfs_bytes = Path(rootfs_image_path).read_bytes()
    if len(esp_bytes) != ESP_SECTORS * SECTOR_BYTES:
        raise ValueError(
            f"ESP image must be exactly {ESP_SECTORS * SECTOR_BYTES} bytes, got {len(esp_bytes)}"
        )
    if len(rootfs_bytes) != ROOTFS_SECTORS * SECTOR_BYTES:
        raise ValueError(
            f"Rootfs image must be exactly {ROOTFS_SECTORS * SECTOR_BYTES} bytes, got {len(rootfs_bytes)}"
        )

    entries = bytearray(GPT_ENTRY_COUNT * GPT_ENTRY_BYTES)
    entries[0:128] = _encode_gpt_entry(
        EFI_SYSTEM_TYPE_GUID, ESP_PART_GUID, ESP_START_LBA, ESP_END_LBA, "RusticOS EFI"
    )
    entries[128:256] = _encode_gpt_entry(
        RUSTICFS_TYPE_GUID, ROOTFS_PART_GUID, ROOTFS_START_LBA, ROOTFS_END_LBA, "RusticOS Root"
    )
    entries_crc = zlib.crc32(entries) & 0xFFFF_FFFF

    backup_header_lba = TOTAL_SECTORS - 1
    backup_entries_lba = backup_header_lba - GPT_ARRAY_SECTORS
    first_usable_lba = 2 + GPT_ARRAY_SECTORS  # 34
    last_usable_lba = backup_entries_lba - 1

    mbr = _build_protective_mbr(TOTAL_SECTORS)
    primary_hdr = _build_gpt_header(
        current_lba=1,
        backup_lba=backup_header_lba,
        first_usable_lba=first_usable_lba,
        last_usable_lba=last_usable_lba,
        disk_guid=DISK_GUID,
        entries_lba=2,
        entries_crc32=entries_crc,
    )
    backup_hdr = _build_gpt_header(
        current_lba=backup_header_lba,
        backup_lba=1,
        first_usable_lba=first_usable_lba,
        last_usable_lba=last_usable_lba,
        disk_guid=DISK_GUID,
        entries_lba=backup_entries_lba,
        entries_crc32=entries_crc,
    )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("wb") as f:
        f.truncate(TOTAL_SECTORS * SECTOR_BYTES)
        f.seek(0)
        f.write(mbr)
        f.seek(1 * SECTOR_BYTES)
        f.write(primary_hdr)
        f.seek(2 * SECTOR_BYTES)
        f.write(entries)
        f.seek(ESP_START_LBA * SECTOR_BYTES)
        f.write(esp_bytes)
        f.seek(ROOTFS_START_LBA * SECTOR_BYTES)
        f.write(rootfs_bytes)
        f.seek(backup_entries_lba * SECTOR_BYTES)
        f.write(entries)
        f.seek(backup_header_lba * SECTOR_BYTES)
        f.write(backup_hdr)

    return out


def verify_gpt_image(image_path):
    """Independently verify Protective MBR, Primary & Backup GPT CRC32s, and partition geometry."""
    path = Path(image_path)
    size = path.stat().st_size
    if size != TOTAL_SECTORS * SECTOR_BYTES:
        raise ValueError(f"unexpected live image size: {size}")

    with path.open("rb") as f:
        mbr = f.read(SECTOR_BYTES)
        if mbr[510:512] != b"\x55\xaa" or mbr[450] != 0xEE:
            raise ValueError("invalid protective MBR")

        f.seek(1 * SECTOR_BYTES)
        p_hdr = f.read(SECTOR_BYTES)
        f.seek((TOTAL_SECTORS - 1) * SECTOR_BYTES)
        b_hdr = f.read(SECTOR_BYTES)

        f.seek(2 * SECTOR_BYTES)
        p_entries = f.read(GPT_ARRAY_SECTORS * SECTOR_BYTES)
        f.seek((TOTAL_SECTORS - 1 - GPT_ARRAY_SECTORS) * SECTOR_BYTES)
        b_entries = f.read(GPT_ARRAY_SECTORS * SECTOR_BYTES)

    if p_entries != b_entries:
        raise ValueError("primary and backup GPT partition entry arrays differ")
    entries_crc = zlib.crc32(p_entries) & 0xFFFF_FFFF

    for label, hdr, expected_cur, expected_entries_lba in (
        ("primary", p_hdr, 1, 2),
        ("backup", b_hdr, TOTAL_SECTORS - 1, TOTAL_SECTORS - 1 - GPT_ARRAY_SECTORS),
    ):
        sig, rev, hdr_size, crc, _res, cur, _bak, _first, _last, _guid, ent_lba, ent_cnt, ent_sz, ent_crc = (
            struct.unpack("<8sIIIIQQQQ16sQIII", hdr[:92])
        )
        if sig != b"EFI PART" or rev != 0x0001_0000 or hdr_size != 92:
            raise ValueError(f"invalid {label} GPT header signature/version")
        calc = zlib.crc32(hdr[:16] + b"\x00\x00\x00\x00" + hdr[20:92]) & 0xFFFF_FFFF
        if calc != crc:
            raise ValueError(f"{label} GPT header CRC32 mismatch")
        if cur != expected_cur or ent_lba != expected_entries_lba:
            raise ValueError(f"{label} GPT header LBA pointers mismatch")
        if ent_cnt != GPT_ENTRY_COUNT or ent_sz != GPT_ENTRY_BYTES or ent_crc != entries_crc:
            raise ValueError(f"{label} GPT partition array CRC32 mismatch")

    p1_type, _, p1_first, p1_last, _, _ = struct.unpack("<16s16sQQQ72s", p_entries[0:128])
    p2_type, _, p2_first, p2_last, _, _ = struct.unpack("<16s16sQQQ72s", p_entries[128:256])
    if p1_type != EFI_SYSTEM_TYPE_GUID or (p1_first, p1_last) != (ESP_START_LBA, ESP_END_LBA):
        raise ValueError("invalid GPT Partition 1 (ESP)")
    if p2_type != RUSTICFS_TYPE_GUID or (p2_first, p2_last) != (ROOTFS_START_LBA, ROOTFS_END_LBA):
        raise ValueError("invalid GPT Partition 2 (RusticFS)")

    return {
        "total_bytes": size,
        "esp_lba_range": [ESP_START_LBA, ESP_END_LBA],
        "rootfs_lba_range": [ROOTFS_START_LBA, ROOTFS_END_LBA],
        "entries_crc32": f"0x{entries_crc:08x}",
        "gpt_verified": True,
    }


def verify_gpt_disk_dynamic(image_path):
    """Verify Protective MBR, Primary/Backup GPT CRC32s, and ESP + RusticFS partitions on any disk size."""
    path = Path(image_path)
    size = path.stat().st_size
    if size < TOTAL_SECTORS * SECTOR_BYTES or size % SECTOR_BYTES != 0:
        raise ValueError(f"invalid GPT disk size: {size}")
    total_sectors = size // SECTOR_BYTES

    with path.open("rb") as f:
        mbr = f.read(SECTOR_BYTES)
        if mbr[510:512] != b"\x55\xaa" or mbr[450] != 0xEE:
            raise ValueError("invalid protective MBR")

        f.seek(1 * SECTOR_BYTES)
        p_hdr = f.read(SECTOR_BYTES)
        f.seek((total_sectors - 1) * SECTOR_BYTES)
        b_hdr = f.read(SECTOR_BYTES)

        f.seek(2 * SECTOR_BYTES)
        p_entries = f.read(GPT_ARRAY_SECTORS * SECTOR_BYTES)
        f.seek((total_sectors - 1 - GPT_ARRAY_SECTORS) * SECTOR_BYTES)
        b_entries = f.read(GPT_ARRAY_SECTORS * SECTOR_BYTES)

    if p_entries != b_entries:
        raise ValueError("primary and backup GPT partition entry arrays differ")
    entries_crc = zlib.crc32(p_entries) & 0xFFFF_FFFF

    for label, hdr, expected_cur, expected_entries_lba in (
        ("primary", p_hdr, 1, 2),
        ("backup", b_hdr, total_sectors - 1, total_sectors - 1 - GPT_ARRAY_SECTORS),
    ):
        sig, rev, hdr_size, crc, _res, cur, _bak, _first, _last, _guid, ent_lba, ent_cnt, ent_sz, ent_crc = (
            struct.unpack("<8sIIIIQQQQ16sQIII", hdr[:92])
        )
        if sig != b"EFI PART" or rev != 0x0001_0000 or hdr_size != 92:
            raise ValueError(f"invalid {label} GPT header signature/version")
        calc = zlib.crc32(hdr[:16] + b"\x00\x00\x00\x00" + hdr[20:92]) & 0xFFFF_FFFF
        if calc != crc:
            raise ValueError(f"{label} GPT header CRC32 mismatch")
        if cur != expected_cur or ent_lba != expected_entries_lba:
            raise ValueError(f"{label} GPT header LBA pointers mismatch")
        if ent_cnt != GPT_ENTRY_COUNT or ent_sz != GPT_ENTRY_BYTES or ent_crc != entries_crc:
            raise ValueError(f"{label} GPT partition array CRC32 mismatch")

    esp_range = None
    rootfs_range = None
    for idx in range(GPT_ENTRY_COUNT):
        entry = p_entries[idx * GPT_ENTRY_BYTES : (idx + 1) * GPT_ENTRY_BYTES]
        ptype, _, first_lba, last_lba, _, _ = struct.unpack("<16s16sQQQ72s", entry)
        if ptype == EFI_SYSTEM_TYPE_GUID and esp_range is None:
            esp_range = [first_lba, last_lba]
        elif ptype == RUSTICFS_TYPE_GUID and rootfs_range is None:
            rootfs_range = [first_lba, last_lba]

    if esp_range is None or rootfs_range is None:
        raise ValueError("missing ESP or RusticFS GPT partition")
    if esp_range[0] > esp_range[1] or rootfs_range[0] > rootfs_range[1]:
        raise ValueError("invalid GPT partition bounds")

    return {
        "total_bytes": size,
        "total_sectors": total_sectors,
        "esp_lba_range": esp_range,
        "rootfs_lba_range": rootfs_range,
        "entries_crc32": f"0x{entries_crc:08x}",
        "gpt_verified": True,
    }


def verify_bootable_iso(iso_path):
    """Independently verify ISO-9660 Primary Volume Descriptor and El Torito UEFI Boot Record."""
    path = Path(iso_path)
    size = path.stat().st_size
    if size < 64 * 1024:
        raise ValueError(f"ISO image too small: {size} bytes")
    with path.open("rb") as f:
        f.seek(16 * 2048)
        pvd = f.read(2048)
        f.seek(17 * 2048)
        el_torito = f.read(2048)
    if len(pvd) < 64 or pvd[0:6] != b"\x01CD001":
        raise ValueError("missing ISO-9660 Primary Volume Descriptor (CD001)")
    if len(el_torito) < 64 or el_torito[0:6] != b"\x00CD001":
        raise ValueError("missing El Torito Boot Record Volume Descriptor")
    if b"EL TORITO SPECIFICATION" not in el_torito[:64]:
        raise ValueError("missing EL TORITO SPECIFICATION marker")
    vol_id = pvd[40:72].decode("ascii", errors="replace").strip(" \x00")
    return {
        "total_bytes": size,
        "volume_id": vol_id,
        "iso9660_verified": True,
        "el_torito_verified": True,
    }


LIVE_ROOTFS_SIZE_MIB = 16
MAX_LIVE_ROOTFS_SIZE_MIB = 120
DEFAULT_OTA_KEYS_DIR = ROOT / "artifacts/ota-keys"
DEFAULT_OS_VERSION = "5.3.0"
DEFAULT_OTA_PUBLIC_URL = "https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig"
DEFAULT_OTA_LAN_URL = "https://ota.rustic.local:8443/repo/index.sig"
MAX_OTA_CA_BUNDLE_BYTES = 120_000
_PEM_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\s*",
    re.DOTALL,
)
WIFI_DOMAIN_STAGE_FILES = (
    "bzImage",
    "initramfs.cpio.gz",
    "driver-domain.rpkg",
    "manifest.json",
)


def _compute_live_rootfs_size_mib(staging_dir):
    """Compute RusticFS volume size in MiB for `live/rootfs.rfs` (16..=120 MiB)."""
    total_bytes = sum(
        p.stat().st_size for p in Path(staging_dir).rglob("*") if p.is_file()
    )
    # Reserve ~25% + 8 MiB headroom for CoW B+Tree metadata, snapshots, and runtime writes.
    needed_bytes = int(total_bytes * 1.25) + 8 * 1024 * 1024
    size_mib = max(LIVE_ROOTFS_SIZE_MIB, (needed_bytes + (1024 * 1024 - 1)) // (1024 * 1024))
    if size_mib > MAX_LIVE_ROOTFS_SIZE_MIB:
        raise ValueError(
            f"staged live rootfs ({total_bytes} bytes -> {size_mib} MiB) exceeds "
            f"{MAX_LIVE_ROOTFS_SIZE_MIB} MiB kernel live_rootfs ceiling"
        )
    return size_mib


def _detect_host_lan_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            cand = s.getsockname()[0]
            if cand and cand != "0.0.0.0":
                return cand
    except OSError:
        pass
    return "127.0.0.1"


def _merge_ca_bundle_with_ota_ca(base_pem, ota_ca_pem, max_bytes=MAX_OTA_CA_BUNDLE_BYTES):
    """Append `ota_ca_pem` to `base_pem` strictly within `max_bytes` (never copying private keys)."""
    if image_profiles.PRIVATE_KEY_PEM_RE.search(ota_ca_pem.encode("utf-8")):
        raise ValueError("refusing to stage PEM private key inside ca-bundle.pem")
    ota_blocks = _PEM_CERT_BLOCK_RE.findall(ota_ca_pem)
    if not ota_blocks:
        return base_pem, False
    ota_clean = "".join(b.strip() + "\n" for b in ota_blocks)
    ota_bytes = len(ota_clean.encode("utf-8"))
    if ota_bytes > max_bytes:
        raise ValueError(f"ota-ca.pem ({ota_bytes} bytes) exceeds max_bytes ({max_bytes})")

    base_blocks = _PEM_CERT_BLOCK_RE.findall(base_pem)
    if any(b.strip() == ota_blocks[0].strip() for b in base_blocks):
        merged = "".join(b.strip() + "\n" for b in base_blocks)
        if len(merged.encode("utf-8")) <= max_bytes:
            return merged, True

    kept = []
    used = 0
    budget = max_bytes - ota_bytes
    for block in base_blocks:
        clean = block.strip() + "\n"
        blen = len(clean.encode("utf-8"))
        if used + blen <= budget:
            kept.append(clean)
            used += blen
    merged = "".join(kept) + ota_clean
    if len(merged.encode("utf-8")) > max_bytes:
        merged = ota_clean
    return merged, True


def _seed_ota_trust_and_config(
    staging,
    ca_bundle_pem,
    *,
    ota_keys_dir=None,
    lan_ip=None,
    max_ca_bundle_bytes=MAX_OTA_CA_BUNDLE_BYTES,
):
    """Seed `/etc/pkg/ota.conf`, optional `/etc/pkg/trusted.pub`, and optional OTA CA into `ca-bundle.pem`.

    Never copies `.key` or private key material into the staged rootfs tree.
    """
    staging_root = Path(staging)
    pkg_dir = staging_root / "etc/pkg"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    ssl_dir = staging_root / "etc/ssl"
    ssl_dir.mkdir(parents=True, exist_ok=True)

    resolved_lan_ip = str(lan_ip).strip() if lan_ip else _detect_host_lan_ip()
    ota_conf_text = (
        "channel=public\n"
        f"repo_url={DEFAULT_OTA_PUBLIC_URL}\n"
        f"lan_url={DEFAULT_OTA_LAN_URL}\n"
        f"lan_ip={resolved_lan_ip}\n"
        "auto_check=1\n"
        "auto_confirm=1\n"
    )
    ota_conf_path = pkg_dir / "ota.conf"
    ota_conf_path.write_text(ota_conf_text, encoding="utf-8")

    if ota_keys_dir is not None:
        keys_path = Path(ota_keys_dir).resolve()
    else:
        env_dir = os.environ.get("RUSTIC_OTA_KEYS_DIR", "").strip()
        keys_path = Path(env_dir).resolve() if env_dir else DEFAULT_OTA_KEYS_DIR

    trusted_pub_seeded = False
    trusted_pub_src = keys_path / "ota-trusted.pub"
    if trusted_pub_src.is_file():
        pub_bytes = trusted_pub_src.read_bytes()
        if len(pub_bytes) == 32:
            (pkg_dir / "trusted.pub").write_bytes(pub_bytes)
            trusted_pub_seeded = True

    if isinstance(ca_bundle_pem, Path):
        ca_text = ca_bundle_pem.read_text(encoding="utf-8") if ca_bundle_pem.is_file() else ""
    else:
        ca_text = str(ca_bundle_pem)

    ota_ca_appended = False
    ota_ca_src = keys_path / "ota-ca.pem"
    if ota_ca_src.is_file():
        ca_text, ota_ca_appended = _merge_ca_bundle_with_ota_ca(
            ca_text,
            ota_ca_src.read_text(encoding="utf-8"),
            max_bytes=max_ca_bundle_bytes,
        )
    elif len(ca_text.encode("utf-8")) > max_ca_bundle_bytes:
        blocks = _PEM_CERT_BLOCK_RE.findall(ca_text)
        kept = []
        used = 0
        for b in blocks:
            clean = b.strip() + "\n"
            blen = len(clean.encode("utf-8"))
            if used + blen <= max_ca_bundle_bytes:
                kept.append(clean)
                used += blen
        ca_text = "".join(kept)

    ca_bundle_out = ssl_dir / "ca-bundle.pem"
    ca_bundle_out.write_text(ca_text, encoding="utf-8")
    return {
        "ota_conf": str(ota_conf_path),
        "ca_bundle_path": str(ca_bundle_out),
        "ca_bundle_pem": ca_text,
        "ca_bundle_bytes": len(ca_text.encode("utf-8")),
        "trusted_pub_seeded": trusted_pub_seeded,
        "ota_ca_appended": ota_ca_appended,
        "lan_ip": resolved_lan_ip,
    }


def _stage_wifi_domain_bundle(wifi_domain_dir, staging_dir):
    """Copy a locally assembled Wi-Fi Driver-Domain bundle into `staging_dir/var/pkg/`."""
    src_dir = Path(wifi_domain_dir).resolve()
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Wi-Fi driver domain directory not found: {src_dir}")
    bz_src = src_dir / "bzImage"
    if not bz_src.is_file():
        raise FileNotFoundError(
            f"missing required bzImage in Wi-Fi driver domain directory: {bz_src}"
        )
    pkg_dir = Path(staging_dir) / "var/pkg"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    staged = {}
    for name in WIFI_DOMAIN_STAGE_FILES:
        src = src_dir / name
        if src.is_file():
            dst = pkg_dir / name
            shutil.copyfile(src, dst)
            staged[name] = {
                "bytes": dst.stat().st_size,
                "sha256": sha256_file(dst),
            }
    return staged

LIVE_AUTOSTART_CFG = (
    "mode=live\n"
    "apps=install-gui\n"
    "notify=RusticOS Live - Installer Ready\n"
)

HEADLESS_LIVE_AUTOSTART_CFG = (
    "mode=live\n"
    "apps=\n"
    "notify=RusticOS Live - Core Ready\n"
)

DEFAULT_EDITION_CONF = (
    f"format={image_profiles.EDITION_CONF_FORMAT}\n"
    "profile=intelligence\n"
    "edition=desktop\n"
    "name=RusticOS Desktop\n"
    "ai_local=1\n"
    "llm_bridge=1\n"
    "mcp=1\n"
    "assistant=1\n"
    "guest_agent=1\n"
    "allow_ai_reinstall_on_upgrade=1\n"
)

INSTALLED_LIMINE_CONF = (
    "timeout: 2\n"
    "serial: yes\n"
    "default_entry: 1\n\n"
    "/RusticOS Slot A\n"
    "    protocol: limine\n"
    "    path: boot():/boot/slot-a/kernel.elf\n"
    "    cmdline: mode=desktop\n\n"
    "/RusticOS Slot B\n"
    "    protocol: limine\n"
    "    path: boot():/boot/slot-b/kernel.elf\n"
    "    cmdline: mode=desktop\n"
)


def _installed_limine_conf(mode="desktop"):
    if mode == "desktop":
        return INSTALLED_LIMINE_CONF
    return (
        "timeout: 2\n"
        "serial: yes\n"
        "default_entry: 1\n\n"
        "/RusticOS Slot A\n"
        "    protocol: limine\n"
        "    path: boot():/boot/slot-a/kernel.elf\n"
        f"    cmdline: mode={mode}\n\n"
        "/RusticOS Slot B\n"
        "    protocol: limine\n"
        "    path: boot():/boot/slot-b/kernel.elf\n"
        f"    cmdline: mode={mode}\n"
    )


def _inventory_output_path(output_path):
    path = Path(output_path)
    return path.with_name(f"{path.stem}.inventory.json")


def _locate_standalone_bins(profile=None, root=ROOT, env=None):
    if profile is None:
        return {
            "bin/browser-tab.elf": shell_runner.locate_standalone_elf("browser-tab", root, env),
            "bin/desktop-term.elf": shell_runner.locate_standalone_elf("desktop-term", root, env),
            "bin/files.elf": shell_runner.locate_standalone_elf("files", root, env),
            "bin/approvals.elf": shell_runner.locate_standalone_elf("approvals", root, env),
            "bin/assistant.elf": shell_runner.locate_standalone_elf("assistant", root, env),
            "bin/sysmon.elf": shell_runner.locate_standalone_elf("sysmon", root, env),
            "bin/settings.elf": shell_runner.locate_standalone_elf("settings", root, env),
            "bin/hwdiag.elf": shell_runner.locate_standalone_elf("hwdiag", root, env),
            "bin/wasm-run.elf": shell_runner.locate_standalone_elf("wasm-run", root, env),
            "bin/edit.elf": shell_runner.locate_standalone_elf("edit", root, env),
            "bin/installer.elf": shell_runner.locate_standalone_elf("installer", root, env),
            "bin/install-gui.elf": shell_runner.locate_standalone_elf("install-gui", root, env),
            "bin/login-gui.elf": shell_runner.locate_standalone_elf("login-gui", root, env),
            "bin/store.elf": shell_runner.locate_standalone_elf("store", root, env),
            "bin/editor-gui.elf": shell_runner.locate_standalone_elf("editor-gui", root, env),
            "bin/viewer.elf": shell_runner.locate_standalone_elf("viewer", root, env),
            "bin/launcher.elf": shell_runner.locate_standalone_elf("launcher", root, env),
            "bin/rbus-inspector.elf": shell_runner.locate_standalone_elf("rbus-inspector", root, env),
            "bin/rcc.elf": shell_runner.locate_standalone_elf("rcc", root, env),
            "bin/std-smoke.elf": shell_runner.locate_standalone_elf("std-smoke", root, env),
            "bin/linux-run.elf": shell_runner.locate_standalone_elf("linux-compat", root, env),
            "bin/demo3d.elf": shell_runner.locate_standalone_elf("demo3d", root, env),
            "bin/sshd.elf": shell_runner.locate_standalone_elf("sshd", root, env),
            "bin/app-vm-srv.elf": shell_runner.locate_standalone_elf("app-vm-srv", root, env),
            "lib/ld-rustic.so": shell_runner.locate_standalone_elf("ld-rustic", root, env),
        }

    profile_obj = image_profiles.load_profile(profile, root=root)
    native_dir = image_profiles.native_output_dir(profile_obj, vfs_runner.target_directory(root, env))
    located = {}
    for app_name in profile_obj.standalone_apps:
        elf = native_dir / f"{app_name}.elf"
        if not elf.is_file():
            raise RuntimeError(
                f"missing profile {profile_obj.id!r} standalone {app_name} ELF at {elf}"
            )
        located[image_profiles.standalone_binary_relpath(app_name)] = elf
    return located


def _extract_limine_files(dest_dir):
    environment.fetch_bootloader()
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    archive = ROOT / ".cache/limine-12.8.0-binary.tar.gz"
    extracted = {}
    with tarfile.open(archive, "r:gz") as bundle:
        for member_name, out_name in (
            ("BOOTX64.EFI", "BOOTX64.EFI"),
            ("limine-uefi-cd.bin", "limine-uefi-cd.bin"),
            ("LICENSE", "LIMINE.txt"),
        ):
            member = bundle.getmember("limine-binary/" + member_name)
            if not member.isfile() or member.size > 16 * 1024 * 1024:
                raise RuntimeError(f"unexpected Limine archive member: {member_name}")
            with bundle.extractfile(member) as src:
                dst = dest / out_name
                dst.write_bytes(src.read())
                extracted[out_name] = dst
    return extracted


def build_bootable_iso(
    mode="desktop",
    output_path=None,
    wifi_domain_dir=None,
    secure_boot_keys_dir=None,
    shim_dir="/usr/lib/shim",
    profile=None,
    ota_keys_dir=None,
    lan_ip=None,
):
    """Build a real UEFI bootable ISO-9660 + El Torito Live & Installer CD/USB image (`rustic-os.iso`)."""
    xorriso = shutil.which("xorriso")
    if xorriso is None:
        raise RuntimeError("xorriso is required to build a UEFI bootable .iso (install `xorriso`)")

    profile_obj = image_profiles.load_profile(profile, root=ROOT) if profile is not None else None
    esp_image = Path(image.build(mode, image.DEFAULT_MEMORY_MIB, profile=profile_obj)).resolve()
    kernel_elf = esp_image.parent / "kernel.elf"
    mkfs_bin = vfs_runner.ensure_mkfs(ROOT)
    standalone_bins = _locate_standalone_bins(profile=profile_obj)

    if output_path is None:
        if profile_obj is not None:
            output_path = ROOT / f"artifacts/live/rustic-os-{profile_obj.id}.iso"
        else:
            output_path = ROOT / "artifacts/live/rustic-os.iso"
    output_path = Path(output_path).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    inventory = None
    with tempfile.TemporaryDirectory(prefix="rustic-uefi-iso-") as tmp:
        tmp_root = Path(tmp)
        limine_files = _extract_limine_files(tmp_root / "limine")
        kernel_bytes = kernel_elf.read_bytes()
        kernel_sha = hashlib.sha256(kernel_bytes).hexdigest()

        # 1. Populate Live `RusticFS` rootfs image (loaded into RAM by Limine ModuleRequest).
        staging = tmp_root / "live-rootfs"
        for rel, src in standalone_bins.items():
            dst = staging / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)

        welcome = staging / desktop_runner.WELCOME_REL_PATH
        welcome.parent.mkdir(parents=True, exist_ok=True)
        welcome.write_text(desktop_runner.WELCOME_TEXT, encoding="utf-8")

        # Seed TLS trust (including public Root CAs when available on host) and system metadata.
        ssl_dir = staging / "etc/ssl"
        ssl_dir.mkdir(parents=True, exist_ok=True)
        pki = net_runner.generate_test_pki(tmp_root / "pki")
        shutil.copyfile(pki["ca_der"], ssl_dir / "ca.der")
        (ssl_dir / "epoch.txt").write_text(f"{pki['epoch_secs']}\n", encoding="utf-8")
        ca_bundle = gui_launcher.build_public_web_ca_bundle(pki["ca_bundle_pem"])
        _seed_ota_trust_and_config(
            staging,
            ca_bundle,
            ota_keys_dir=ota_keys_dir,
            lan_ip=lan_ip,
        )

        sys_dir = staging / "etc/sys"
        sys_dir.mkdir(parents=True, exist_ok=True)
        (staging / "etc/rustic-version").write_text(f"{DEFAULT_OS_VERSION}\n", encoding="utf-8")
        (sys_dir / "live.txt").write_text("live=1\nsource=uefi-iso\n", encoding="utf-8")
        autostart_cfg = (
            HEADLESS_LIVE_AUTOSTART_CFG
            if (profile_obj is not None and not profile_obj.features["ui"])
            else LIVE_AUTOSTART_CFG
        )
        (sys_dir / "autostart.cfg").write_text(autostart_cfg, encoding="utf-8")
        (sys_dir / "boot-ab.txt").write_text(
            f"active=A\nhealthy=A\nkernel_sha256={kernel_sha}\n",
            encoding="utf-8",
        )
        (sys_dir / "edition.conf").write_text(
            image_profiles.render_edition_conf(profile_obj)
            if profile_obj is not None
            else DEFAULT_EDITION_CONF,
            encoding="utf-8",
        )

        # Embed installer boot payload under `/install/` so `/bin/installer.elf` can format
        # any blank SATA/NVMe/VirtIO disk inside the VM with zero host assistance.
        install_dir = staging / "install"
        install_lic_dir = install_dir / "licenses"
        install_lic_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(limine_files["BOOTX64.EFI"], install_dir / "BOOTX64.EFI")
        shutil.copyfile(kernel_elf, install_dir / "kernel.elf")
        install_limine = (
            _installed_limine_conf(mode) if profile_obj is not None else INSTALLED_LIMINE_CONF
        )
        (install_dir / "limine.conf").write_text(install_limine, encoding="utf-8")
        shutil.copyfile(ROOT / "LICENSE", install_lic_dir / "RUSTIC.txt")
        shutil.copyfile(limine_files["LIMINE.txt"], install_lic_dir / "LIMINE.txt")

        staged_wifi_domain = None
        if wifi_domain_dir is not None:
            staged_wifi_domain = _stage_wifi_domain_bundle(wifi_domain_dir, staging)

        # Always enforce staging secret hygiene; for declarative profiles also verify
        # forbidden-binary/ELF absence and generate the full SBOM & Component Inventory.
        if profile_obj is not None:
            native_dir = image_profiles.native_output_dir(
                profile_obj, vfs_runner.target_directory(ROOT)
            )
            inventory = image_profiles.audit_staged_tree_and_binaries(
                profile_obj,
                staging,
                native_dir=native_dir if native_dir.is_dir() else None,
                kernel_elf=kernel_elf,
                root=ROOT,
                strict=True,
            )
        else:
            image_profiles.scan_staging_for_secrets(staging, strict=True)

        rootfs_size_mib = _compute_live_rootfs_size_mib(staging)
        live_rootfs_img = tmp_root / "rootfs.rfs"
        subprocess.run(
            [str(mkfs_bin), "format", str(live_rootfs_img), "--size-mib", str(rootfs_size_mib)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [str(mkfs_bin), "populate", str(live_rootfs_img), "--src", str(staging)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [str(mkfs_bin), "fsck", str(live_rootfs_img)],
            check=True,
            capture_output=True,
        )

        # 2. Assemble ISO-9660 + El Torito UEFI tree.
        iso_root = tmp_root / "iso_root"
        for sub in ("EFI/BOOT", "boot/limine", "live", "licenses"):
            (iso_root / sub).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(limine_files["BOOTX64.EFI"], iso_root / "EFI/BOOT/BOOTX64.EFI")
        shutil.copyfile(limine_files["limine-uefi-cd.bin"], iso_root / "boot/limine/limine-uefi-cd.bin")
        shutil.copyfile(kernel_elf, iso_root / "boot/kernel.elf")
        shutil.copyfile(live_rootfs_img, iso_root / "live/rootfs.rfs")
        shutil.copyfile(ROOT / "LICENSE", iso_root / "licenses/RUSTIC.txt")
        shutil.copyfile(limine_files["LIMINE.txt"], iso_root / "licenses/LIMINE.txt")
        for license_file in sorted((ROOT / "licenses").glob("*.txt")):
            shutil.copyfile(license_file, iso_root / "licenses" / license_file.name)

        live_limine_conf = (
            "timeout: 1\n"
            "serial: yes\n"
            "default_entry: 1\n\n"
            "/RusticOS Live & Installer\n"
            "    protocol: limine\n"
            "    path: boot():/boot/kernel.elf\n"
            f"    cmdline: mode={mode}\n"
            "    module_path: boot():/live/rootfs.rfs\n"
        )
        (iso_root / "limine.conf").write_text(live_limine_conf, encoding="utf-8")
        (iso_root / "boot/limine/limine.conf").write_text(live_limine_conf, encoding="utf-8")

        efi_boot_rel = "boot/limine/limine-uefi-cd.bin"
        secure_boot_meta = None
        if secure_boot_keys_dir is not None:
            import secure_boot as sb_mod

            secure_boot_meta = sb_mod.seal_iso_with_shim_mok(
                iso_root,
                Path(secure_boot_keys_dir),
                shim_dir=Path(shim_dir),
                efi_boot_img_rel="boot/limine/efi-boot.img",
            )
            efi_boot_rel = secure_boot_meta["efi_boot_image"]

        if output_path.exists():
            output_path.unlink()
        subprocess.run(
            [
                xorriso,
                "-as",
                "mkisofs",
                "-R",
                "-r",
                "-J",
                "-V",
                "RUSTICOS_LIVE",
                "--efi-boot",
                efi_boot_rel,
                "-efi-boot-part",
                "--efi-boot-image",
                "--protective-msdos-label",
                str(iso_root),
                "-o",
                str(output_path),
            ],
            check=True,
            capture_output=True,
        )

    info = verify_bootable_iso(output_path)
    inventory_path = None
    if profile_obj is not None and inventory is not None:
        inventory_path = _inventory_output_path(output_path)
        inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    meta = {
        "mode": mode,
        "format": "iso",
        "path": str(output_path),
        "sha256": hashlib.sha256(output_path.read_bytes()).hexdigest(),
        "live_rootfs_mib": rootfs_size_mib,
        "apps": sorted(standalone_bins.keys()),
        **(
            {
                "profile": profile_obj.id,
                "profile_recipe_sha256": image_profiles.profile_recipe_sha256(profile_obj),
                "inventory_path": str(inventory_path),
            }
            if profile_obj is not None
            else {}
        ),
        **({"wifi_domain": staged_wifi_domain} if staged_wifi_domain is not None else {}),
        **({"secure_boot": secure_boot_meta} if secure_boot_meta is not None else {}),
        **info,
    }
    output_path.with_suffix(".json").write_text(json.dumps(meta, indent=2) + "\n")
    return output_path


def build_live_image(mode="desktop", output_path=None, profile=None, ota_keys_dir=None, lan_ip=None):
    """Build a complete standalone flashable UEFI GPT live USB/disk image (`rustic-os-live.img`)."""
    profile_obj = image_profiles.load_profile(profile, root=ROOT) if profile is not None else None
    esp_image = Path(image.build(mode, image.DEFAULT_MEMORY_MIB, profile=profile_obj)).resolve()
    kernel_elf = esp_image.parent / "kernel.elf"
    mkfs_bin = vfs_runner.ensure_mkfs(ROOT)

    standalone_bins = _locate_standalone_bins(profile=profile_obj)

    if output_path is None:
        if profile_obj is not None:
            output_path = ROOT / f"artifacts/live/rustic-os-{profile_obj.id}-live.img"
        else:
            output_path = ROOT / "artifacts/live/rustic-os-live.img"
    output_path = Path(output_path).resolve()

    inventory = None
    with tempfile.TemporaryDirectory(prefix="rustic-live-iso-") as tmp:
        tmp_root = Path(tmp)
        staging = tmp_root / "rootfs"
        for rel, src in standalone_bins.items():
            dst = staging / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        welcome = staging / desktop_runner.WELCOME_REL_PATH
        welcome.parent.mkdir(parents=True, exist_ok=True)
        welcome.write_text(desktop_runner.WELCOME_TEXT, encoding="utf-8")

        # Populate dual-slot A/B kernel boot metadata + ESP slots (`/boot/slot-a`, `/boot/slot-b`,
        # dual-entry `limine.conf`) on a working copy of the FAT32 ESP image.
        esp_work = tmp_root / "esp-ab.img"
        shutil.copyfile(esp_image, esp_work)
        kernel_copy = tmp_root / "kernel.elf"
        subprocess.run(
            ["mcopy", "-i", str(esp_work), "::/kernel.elf", str(kernel_copy)],
            check=True,
        )
        kernel_sha = hashlib.sha256(kernel_copy.read_bytes()).hexdigest()
        ab_limine = tmp_root / "limine-ab.conf"
        ab_limine.write_text(
            "timeout: 2\n"
            "serial: yes\n"
            "default_entry: 1\n\n"
            "/RusticOS Slot A\n"
            "    protocol: limine\n"
            "    path: boot():/boot/slot-a/kernel.elf\n"
            f"    cmdline: mode={mode}\n\n"
            "/RusticOS Slot B\n"
            "    protocol: limine\n"
            "    path: boot():/boot/slot-b/kernel.elf\n"
            f"    cmdline: mode={mode}\n",
            encoding="utf-8",
        )
        for sub in ("::/boot", "::/boot/slot-a", "::/boot/slot-b"):
            subprocess.run(["mmd", "-D", "s", "-i", str(esp_work), sub], check=True)
        subprocess.run(
            ["mcopy", "-o", "-i", str(esp_work), str(kernel_copy), "::/boot/slot-a/kernel.elf"],
            check=True,
        )
        subprocess.run(
            ["mcopy", "-o", "-i", str(esp_work), str(kernel_copy), "::/boot/slot-b/kernel.elf"],
            check=True,
        )
        subprocess.run(
            ["mcopy", "-o", "-i", str(esp_work), str(ab_limine), "::/limine.conf"],
            check=True,
        )

        # Seed host public Root CA bundle + initial A/B boot metadata into RusticFS root.
        ca_out = staging / "etc/ssl/ca-bundle.pem"
        ca_out.parent.mkdir(parents=True, exist_ok=True)
        pki = net_runner.generate_test_pki(tmp_root / "pki")
        shutil.copyfile(pki["ca_der"], staging / "etc/ssl/ca.der")
        (staging / "etc/ssl/epoch.txt").write_text(f"{pki['epoch_secs']}\n", encoding="utf-8")
        ca_bundle = gui_launcher.build_public_web_ca_bundle(pki["ca_bundle_pem"])
        _seed_ota_trust_and_config(
            staging,
            ca_bundle,
            ota_keys_dir=ota_keys_dir,
            lan_ip=lan_ip,
        )
        sys_dir = staging / "etc/sys"
        sys_dir.mkdir(parents=True, exist_ok=True)
        (staging / "etc/rustic-version").write_text(f"{DEFAULT_OS_VERSION}\n", encoding="utf-8")
        (sys_dir / "boot-ab.txt").write_text(
            f"active=A\nhealthy=A\nkernel_sha256={kernel_sha}\n",
            encoding="utf-8",
        )
        (sys_dir / "edition.conf").write_text(
            image_profiles.render_edition_conf(profile_obj)
            if profile_obj is not None
            else DEFAULT_EDITION_CONF,
            encoding="utf-8",
        )
        if profile_obj is not None:
            native_dir = image_profiles.native_output_dir(
                profile_obj, vfs_runner.target_directory(ROOT)
            )
            inventory = image_profiles.audit_staged_tree_and_binaries(
                profile_obj,
                staging,
                native_dir=native_dir if native_dir.is_dir() else None,
                kernel_elf=kernel_elf if kernel_elf.is_file() else kernel_copy,
                root=ROOT,
                strict=True,
            )
        else:
            image_profiles.scan_staging_for_secrets(staging, strict=True)

        rootfs_img = tmp_root / "rootfs.rfs"
        subprocess.run(
            [str(mkfs_bin), "format", str(rootfs_img), "--size-mib", str(ROOTFS_SIZE_MIB)],
            check=True,
        )
        subprocess.run(
            [str(mkfs_bin), "populate", str(rootfs_img), "--src", str(staging)],
            check=True,
        )
        subprocess.run([str(mkfs_bin), "fsck", str(rootfs_img)], check=True)

        assemble_gpt_disk(esp_work, rootfs_img, output_path)

    info = verify_gpt_image(output_path)
    inventory_path = None
    if profile_obj is not None and inventory is not None:
        inventory_path = _inventory_output_path(output_path)
        inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    meta = {
        "mode": mode,
        "path": str(output_path),
        "sha256": hashlib.sha256(output_path.read_bytes()).hexdigest(),
        "apps": sorted(standalone_bins.keys()),
        **(
            {
                "profile": profile_obj.id,
                "profile_recipe_sha256": image_profiles.profile_recipe_sha256(profile_obj),
                "inventory_path": str(inventory_path),
            }
            if profile_obj is not None
            else {}
        ),
        **info,
    }
    output_path.with_suffix(".json").write_text(json.dumps(meta, indent=2) + "\n")
    return output_path


def sha256_file(path):
    """Stream-hash a release artifact into a lowercase hex SHA-256 digest."""
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def format_sha256sums(entries):
    """Format `(filename, sha256_hex)` pairs in standard GNU `sha256sum` format."""
    return "".join(f"{digest}  {name}\n" for name, digest in entries)


def verify_release_checksums(checksums_path):
    """Independently verify every artifact listed in a `SHA256SUMS` file."""
    sums_path = Path(checksums_path).resolve()
    base_dir = sums_path.parent
    verified = {}
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or len(parts[0]) != 64:
            raise ValueError(f"malformed SHA256SUMS line: {raw_line!r}")
        expected, filename = parts[0].lower(), parts[1]
        if "/" in filename or "\\" in filename or filename in (".", ".."):
            raise ValueError(f"unsafe filename in SHA256SUMS: {filename!r}")
        target = base_dir / filename
        if not target.is_file():
            raise FileNotFoundError(f"missing release artifact: {target}")
        actual = sha256_file(target)
        if actual != expected:
            raise ValueError(
                f"SHA-256 mismatch for {filename}: expected {expected}, got {actual}"
            )
        verified[filename] = actual
    if not verified:
        raise ValueError("SHA256SUMS contains no entries")
    return verified


def build_release_kit(
    version="v1.0",
    mode="desktop",
    output_dir=None,
    profile=None,
    ota_keys_dir=None,
    lan_ip=None,
):
    """Build and verify the reproducible bare-metal Release Kit (`.iso`, `.img`, `SHA256SUMS`)."""
    clean_ver = "".join(
        ch for ch in str(version).strip() if ch.isalnum() or ch in (".", "-", "_")
    )
    if not clean_ver:
        raise ValueError("release version must not be empty")

    profile_obj = image_profiles.load_profile(profile, root=ROOT) if profile is not None else None
    out_dir = Path(output_dir).resolve() if output_dir else (ROOT / "artifacts/release")
    out_dir.mkdir(parents=True, exist_ok=True)

    suffix = f"-{profile_obj.id}" if profile_obj is not None else ""
    iso_path = out_dir / f"rustic-os-{clean_ver}{suffix}-x86_64.iso"
    img_path = out_dir / f"rustic-os-{clean_ver}{suffix}-x86_64.img"

    build_bootable_iso(
        mode=mode,
        output_path=iso_path,
        profile=profile_obj,
        ota_keys_dir=ota_keys_dir,
        lan_ip=lan_ip,
    )
    build_live_image(
        mode=mode,
        output_path=img_path,
        profile=profile_obj,
        ota_keys_dir=ota_keys_dir,
        lan_ip=lan_ip,
    )

    iso_info = verify_bootable_iso(iso_path)
    img_info = verify_gpt_image(img_path)

    iso_sha = sha256_file(iso_path)
    img_sha = sha256_file(img_path)
    checksums_path = out_dir / "SHA256SUMS"
    checksums_path.write_text(
        format_sha256sums([(iso_path.name, iso_sha), (img_path.name, img_sha)]),
        encoding="utf-8",
    )
    verify_release_checksums(checksums_path)

    git_rev = "unknown"
    try:
        git_rev = (
            subprocess.check_output(["git", "rev-parse", "--short=12", "HEAD"], cwd=ROOT)
            .decode("utf-8")
            .strip()
        )
    except (OSError, subprocess.CalledProcessError):
        pass

    manifest = {
        "version": clean_ver,
        "arch": "x86_64",
        "mode": mode,
        **(
            {
                "profile": profile_obj.id,
                "profile_recipe_sha256": image_profiles.profile_recipe_sha256(profile_obj),
            }
            if profile_obj is not None
            else {}
        ),
        "git_commit": git_rev,
        "artifacts": {
            iso_path.name: {
                "format": "uefi-el-torito-iso",
                "bytes": iso_path.stat().st_size,
                "sha256": iso_sha,
                **iso_info,
            },
            img_path.name: {
                "format": "uefi-gpt-raw-img",
                "bytes": img_path.stat().st_size,
                "sha256": img_sha,
                **img_info,
            },
        },
        "checksums_file": checksums_path.name,
        "apps": sorted(_locate_standalone_bins(profile=profile_obj).keys()),
    }
    manifest_path = out_dir / "release-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {
        "output_dir": str(out_dir),
        "iso": str(iso_path),
        "img": str(img_path),
        "checksums": str(checksums_path),
        "manifest": str(manifest_path),
        "sha256": {iso_path.name: iso_sha, img_path.name: img_sha},
    }


def build_cli_parser():
    ap = argparse.ArgumentParser(description="Build RusticOS UEFI Live ISO or GPT Disk Image")
    ap.add_argument("--format", choices=("iso", "img"), default="iso")
    ap.add_argument("--mode", default="desktop")
    ap.add_argument("--output", type=Path, default=None)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--wifi-domain", type=Path, default=None)
    ap.add_argument("--secure-boot-keys", type=Path, default=None)
    ap.add_argument("--shim-dir", default="/usr/lib/shim")
    ap.add_argument(
        "--ota-keys-dir",
        type=Path,
        default=DEFAULT_OTA_KEYS_DIR,
        help=f"OTA keys dir for trusted.pub + ota-ca.pem (default: {DEFAULT_OTA_KEYS_DIR})",
    )
    ap.add_argument("--lan-ip", default=None, help="Override lan_ip written to /etc/pkg/ota.conf")
    return ap


if __name__ == "__main__":
    cli_args = build_cli_parser().parse_args()
    if cli_args.format == "img":
        print(
            build_live_image(
                mode=cli_args.mode,
                output_path=cli_args.output,
                profile=cli_args.profile,
                ota_keys_dir=cli_args.ota_keys_dir,
                lan_ip=cli_args.lan_ip,
            )
        )
    else:
        print(
            build_bootable_iso(
                mode=cli_args.mode,
                output_path=cli_args.output,
                wifi_domain_dir=cli_args.wifi_domain,
                secure_boot_keys_dir=cli_args.secure_boot_keys,
                shim_dir=cli_args.shim_dir,
                profile=cli_args.profile,
                ota_keys_dir=cli_args.ota_keys_dir,
                lan_ip=cli_args.lan_ip,
            )
        )
