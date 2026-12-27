#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Custom UEFI Secure Boot key generation, EFI Signature List (`.esl`) encoding,
Limine BLAKE2b-512 config sealing & `enroll-config`, PE/COFF Authenticode signing
(`sbsign`/`sbverify`), TPM 2.0 boot chain manifests, and OVMF Secure Boot tamper verification.

Uses Python 3 standard library plus `openssl`, `sbsign`, `sbverify` (and `qemu-system-x86_64`
+ `mtools` + OVMF Secure Boot firmware for `verify-ovmf`).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid

# Standard UEFI Specification §32.4.1 EFI_CERT_X509_GUID.
EFI_CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
# Deterministic RusticOS SignatureOwner GUID (ASCII "rusticOS" + "secboo" prefix).
DEFAULT_OWNER_GUID = uuid.UUID("72757374-6963-4f53-b501-736563626f6f")

# Exact marker used by Limine 12.x `limine enroll-config` (`limine.c`).
LIMINE_CONFIG_B2SUM_SIGNATURE = b"++CONFIG_B2SUM_SIGNATURE++"
LIMINE_BLAKE2B_HEX_LEN = 128

ESL_HEADER_STRUCT = struct.Struct("<16sIII")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")
_LIMINE_PATH_LINE_RE = re.compile(r"^([ \t]*)(path|module_path|kernel_path)\s*:\s*(.+?)\s*$")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?=]*[ -/]*[@-~]")


def _strip_ansi(text: str) -> str:
    return _ANSI_CSI_RE.sub("", text)


def build_x509_esl(cert_der: bytes, owner_guid: uuid.UUID = DEFAULT_OWNER_GUID) -> bytes:
    """Encode a DER-encoded X.509 certificate into a UEFI `EFI_SIGNATURE_LIST` (`.esl`)."""
    if not cert_der:
        raise ValueError("DER certificate payload must not be empty")
    sig_size = 16 + len(cert_der)
    list_size = ESL_HEADER_STRUCT.size + sig_size
    header = ESL_HEADER_STRUCT.pack(
        EFI_CERT_X509_GUID.bytes_le,
        list_size,
        0,  # SignatureHeaderSize (0 for EFI_CERT_X509_GUID)
        sig_size,
    )
    return header + owner_guid.bytes_le + cert_der


def parse_x509_esl(blob: bytes) -> list[tuple[uuid.UUID, bytes]]:
    """Decode and strictly validate a UEFI `EFI_CERT_X509_GUID` signature list blob."""
    out: list[tuple[uuid.UUID, bytes]] = []
    offset = 0
    total = len(blob)
    if total == 0:
        raise ValueError("empty ESL blob")
    while offset < total:
        if offset + ESL_HEADER_STRUCT.size > total:
            raise ValueError("truncated EFI_SIGNATURE_LIST header")
        sig_type_raw, list_size, header_size, sig_size = ESL_HEADER_STRUCT.unpack_from(
            blob, offset
        )
        if list_size < ESL_HEADER_STRUCT.size or offset + list_size > total:
            raise ValueError(f"invalid SignatureListSize={list_size}")
        sig_type = uuid.UUID(bytes_le=sig_type_raw)
        if sig_type != EFI_CERT_X509_GUID:
            raise ValueError(f"unexpected SignatureType GUID {sig_type}")
        if header_size != 0:
            raise ValueError(f"unexpected non-zero SignatureHeaderSize={header_size}")
        data_start = offset + ESL_HEADER_STRUCT.size
        data_end = offset + list_size
        if sig_size <= 16 or (data_end - data_start) % sig_size != 0:
            raise ValueError(f"invalid SignatureSize={sig_size}")
        cursor = data_start
        while cursor < data_end:
            owner = uuid.UUID(bytes_le=blob[cursor : cursor + 16])
            cert_der = blob[cursor + 16 : cursor + sig_size]
            out.append((owner, cert_der))
            cursor += sig_size
        offset = data_end
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def blake2b512_bytes(data: bytes) -> str:
    """Compute a 128-character lowercase BLAKE2b-512 hex digest (Limine format)."""
    return hashlib.blake2b(data, digest_size=64).hexdigest()


def blake2b512_file(path: Path) -> str:
    """Stream-hash `path` with BLAKE2b-512 (128 lowercase hex chars, matching Limine)."""
    h = hashlib.blake2b(digest_size=64)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def seal_limine_config(conf_text: str, esp_root: Path) -> tuple[str, dict[str, str]]:
    """Pin every `path:` and `module_path:` in `limine.conf` with `#<blake2b-512>`.

    Fails closed if any asset URI is outside `boot():/`, attempts path traversal,
    is missing from `esp_root`, or if no kernel `path:` directive is present.
    """
    esp_resolved = Path(esp_root).resolve()
    sealed_lines: list[str] = []
    sealed_assets: dict[str, str] = {}
    kernel_path_count = 0

    for raw_line in conf_text.splitlines():
        m = _LIMINE_PATH_LINE_RE.match(raw_line)
        if not m:
            sealed_lines.append(raw_line)
            continue
        indent, key, value = m.group(1), m.group(2), m.group(3)
        uri = value.split("#", 1)[0].strip()
        if not uri.startswith("boot():/"):
            raise ValueError(
                f"unverifiable Limine asset URI `{uri}` (Secure Boot sealing requires `boot():/...`)"
            )
        rel_str = uri[len("boot():/") :].lstrip("/")
        if not rel_str:
            raise ValueError(f"empty Limine asset path in `{uri}`")
        asset_path = (esp_resolved / rel_str).resolve()
        if not asset_path.is_relative_to(esp_resolved):
            raise ValueError(f"Limine asset path escapes ESP root: `{uri}`")
        if not asset_path.is_file():
            raise FileNotFoundError(f"Limine asset missing on ESP: {asset_path} (from `{uri}`)")
        digest = blake2b512_file(asset_path)
        sealed_assets[uri] = digest
        if key in ("path", "kernel_path"):
            kernel_path_count += 1
        sealed_lines.append(f"{indent}{key}: {uri}#{digest}")

    if kernel_path_count == 0:
        raise ValueError("limine.conf contains zero `path:` kernel entries to seal")

    trailing = "\n" if conf_text.endswith("\n") else ""
    return "\n".join(sealed_lines) + trailing, sealed_assets


def read_enrolled_config_hash(efi_path: Path) -> str:
    """Read the 128-byte enrolled BLAKE2b-512 config digest slot from a Limine EFI binary."""
    data = Path(efi_path).read_bytes()
    count = data.count(LIMINE_CONFIG_B2SUM_SIGNATURE)
    if count != 1:
        raise ValueError(
            f"expected exactly 1 Limine enroll-config signature in {efi_path}, found {count}"
        )
    idx = data.index(LIMINE_CONFIG_B2SUM_SIGNATURE)
    slot_start = idx + len(LIMINE_CONFIG_B2SUM_SIGNATURE)
    slot_end = slot_start + LIMINE_BLAKE2B_HEX_LEN
    if slot_end > len(data):
        raise ValueError(f"Limine enroll-config slot truncated in {efi_path}")
    return data[slot_start:slot_end].decode("ascii")


def enroll_limine_config(
    in_efi: Path,
    out_efi: Path,
    config_blake2b: str,
    *,
    allow_reset: bool = False,
) -> dict:
    """Enroll a 128-hex-char BLAKE2b-512 `limine.conf` digest into Limine `BOOTX64.EFI`.

    Byte-compatible with official `limine enroll-config` (Limine 12.x `limine.c`).
    MUST be executed BEFORE Authenticode PE/COFF signing (`sbsign`).
    """
    normalized = config_blake2b.strip().lower()
    if not _HEX128_RE.match(normalized):
        raise ValueError("config BLAKE2b-512 digest must be exactly 128 hex characters")
    if not allow_reset and normalized == ("0" * LIMINE_BLAKE2B_HEX_LEN):
        raise ValueError("refusing to enroll all-zero config digest without allow_reset=True")

    in_path = Path(in_efi).resolve()
    out_path = Path(out_efi).resolve()
    raw = bytearray(in_path.read_bytes())
    count = raw.count(LIMINE_CONFIG_B2SUM_SIGNATURE)
    if count != 1:
        raise ValueError(
            f"expected exactly 1 Limine enroll-config signature in {in_path}, found {count}"
        )
    idx = raw.index(LIMINE_CONFIG_B2SUM_SIGNATURE)
    slot_start = idx + len(LIMINE_CONFIG_B2SUM_SIGNATURE)
    slot_end = slot_start + LIMINE_BLAKE2B_HEX_LEN
    if slot_end > len(raw):
        raise ValueError(f"Limine enroll-config slot truncated in {in_path}")

    raw[slot_start:slot_end] = normalized.encode("ascii")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(raw))

    verified_slot = read_enrolled_config_hash(out_path)
    if verified_slot != normalized:
        raise RuntimeError("enrolled Limine config hash readback mismatch")
    return {
        "input": str(in_path),
        "output": str(out_path),
        "enrolled_config_blake2b": normalized,
    }


def _require_tool(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"required host tool `{name}` not found in PATH")
    return found


def generate_secure_boot_keys(
    out_dir: Path,
    *,
    cn_prefix: str = "RusticOS",
    days: int = 3650,
    owner_guid: uuid.UUID = DEFAULT_OWNER_GUID,
) -> dict:
    """Generate fresh offline Custom UEFI Secure Boot `PK`, `KEK`, and `db` keys & `.esl` files."""
    openssl = _require_tool("openssl")
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)

    roles = (
        ("PK", f"{cn_prefix} Platform Key"),
        ("KEK", f"{cn_prefix} Key Exchange Key"),
        ("db", f"{cn_prefix} Signature Database Key"),
    )
    summary = {
        "schema": "rustic-secure-boot-keys-v1",
        "owner_guid": str(owner_guid),
        "keys": {},
    }
    (out_dir / "GUID.txt").write_text(f"{owner_guid}\n", encoding="utf-8")

    for role, cn in roles:
        key_path = out_dir / f"{role}.key"
        crt_path = out_dir / f"{role}.crt"
        der_path = out_dir / f"{role}.der"
        esl_path = out_dir / f"{role}.esl"

        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
        os.chmod(key_path, 0o600)

        subprocess.run(
            [
                openssl,
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_path),
                "-new",
                "-x509",
                "-sha256",
                "-days",
                str(days),
                "-subj",
                f"/CN={cn}/",
                "-out",
                str(crt_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        os.chmod(key_path, 0o600)

        subprocess.run(
            [
                openssl,
                "x509",
                "-in",
                str(crt_path),
                "-outform",
                "DER",
                "-out",
                str(der_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        cert_der = der_path.read_bytes()
        esl_bytes = build_x509_esl(cert_der, owner_guid=owner_guid)
        esl_path.write_bytes(esl_bytes)
        parsed = parse_x509_esl(esl_bytes)
        if len(parsed) != 1 or parsed[0][0] != owner_guid or parsed[0][1] != cert_der:
            raise RuntimeError(f"ESL self-check failed for {role}")

        summary["keys"][role] = {
            "key": str(key_path),
            "crt": str(crt_path),
            "der": str(der_path),
            "esl": str(esl_path),
            "cert_sha256": hashlib.sha256(cert_der).hexdigest(),
            "esl_sha256": hashlib.sha256(esl_bytes).hexdigest(),
        }

    (out_dir / "keys-manifest.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def sign_efi(key_path: Path, cert_path: Path, in_efi: Path, out_efi: Path) -> dict:
    """Sign a PE/COFF UEFI executable using `sbsign` and immediately verify with `sbverify`."""
    sbsign = _require_tool("sbsign")
    sbverify = _require_tool("sbverify")
    key_path = Path(key_path).resolve()
    cert_path = Path(cert_path).resolve()
    in_efi = Path(in_efi).resolve()
    out_efi = Path(out_efi).resolve()
    out_efi.parent.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        [
            sbsign,
            "--key",
            str(key_path),
            "--cert",
            str(cert_path),
            "--output",
            str(out_efi),
            str(in_efi),
        ],
        stdin=subprocess.DEVNULL,
        check=True,
        capture_output=True,
        text=True,
    )
    ver = subprocess.run(
        [sbverify, "--cert", str(cert_path), str(out_efi)],
        check=False,
        capture_output=True,
        text=True,
    )
    if ver.returncode != 0:
        raise RuntimeError(f"sbverify failed after signing {out_efi}: {ver.stderr.strip()}")
    return {
        "input": str(in_efi),
        "output": str(out_efi),
        "input_sha256": sha256_file(in_efi),
        "signed_sha256": sha256_file(out_efi),
        "verified": True,
    }


def verify_efi(cert_path: Path, efi_path: Path) -> bool:
    """Verify an Authenticode-signed PE/COFF UEFI binary against `cert_path` via `sbverify`."""
    sbverify = _require_tool("sbverify")
    proc = subprocess.run(
        [sbverify, "--cert", str(Path(cert_path).resolve()), str(Path(efi_path).resolve())],
        check=False,
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0


def build_boot_manifest(
    files: list[Path],
    out_path: Path,
    *,
    enrolled_config_blake2b: str | None = None,
) -> dict:
    """Record SHA-256 and BLAKE2b-512 measurements of the RusticOS UEFI boot chain."""
    entries = []
    for p in files:
        resolved = Path(p).resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"boot artifact not found: {resolved}")
        entries.append(
            {
                "name": resolved.name,
                "size": resolved.stat().st_size,
                "sha256": sha256_file(resolved),
                "blake2b512": blake2b512_file(resolved),
            }
        )
    manifest: dict = {
        "schema": "rustic-boot-manifest-v2",
        "artifacts": entries,
    }
    if enrolled_config_blake2b is not None:
        manifest["enrolled_config_blake2b"] = enrolled_config_blake2b
    out_path = Path(out_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def strip_efi_signatures(efi_path: Path, *, max_passes: int = 16) -> int:
    """Strip all existing PE/COFF Authenticode signatures from `efi_path` using `sbattach --remove`.

    Returns the number of signatures removed (0 if the binary was unsigned).
    """
    sbattach = _require_tool("sbattach")
    target = Path(efi_path).resolve()
    removed = 0
    for _ in range(max_passes):
        proc = subprocess.run(
            [sbattach, "--remove", str(target)],
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            removed += 1
            continue
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        if "no signature" in combined:
            return removed
        raise RuntimeError(
            f"sbattach --remove failed on {target} (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    raise RuntimeError(f"exceeded {max_passes} signature strip passes on {target}")


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    """Atomically replace `dest` via a sibling temporary file + fsync + `os.replace`."""
    dest = Path(dest).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def seal_and_sign_esp(
    key_path: Path,
    cert_path: Path,
    esp_root: Path,
    *,
    conf_rel_path: str = "limine.conf",
    efi_rel_paths: tuple[str, ...] = ("EFI/BOOT/BOOTX64.EFI",),
    out_manifest: Path | None = None,
) -> dict:
    """End-to-end atomic Secure Boot ESP sealing & re-sealing pipeline:

    1. Computes the sealed `limine.conf` (`#<blake2b-512>` on every `path:` and `module_path:`) in memory.
    2. Stages every target `BOOTX64.EFI` inside a temporary directory: strips any prior Authenticode
       signatures (`sbattach --remove`), enrolls the new `limine.conf` BLAKE2b-512 digest, signs with
       `sbsign`, and verifies both `sbverify` and enrolled digest readback.
    3. ONLY after 100% of binaries succeed verification, atomically replaces the ESP `BOOTX64.EFI`
       file(s) and `limine.conf` via sibling temp files + `os.replace`. If any step fails (e.g., bad
       key/cert), ZERO bytes on the ESP are modified.
    4. Optionally emits a `rustic-boot-manifest-v2` JSON manifest.
    """
    esp_resolved = Path(esp_root).resolve()
    conf_path = (esp_resolved / conf_rel_path).resolve()
    if not conf_path.is_relative_to(esp_resolved) or not conf_path.is_file():
        raise FileNotFoundError(f"limine config not found inside ESP: {conf_path}")

    original_conf = conf_path.read_text(encoding="utf-8")
    sealed_conf, sealed_assets = seal_limine_config(original_conf, esp_resolved)
    sealed_conf_bytes = sealed_conf.encode("utf-8")
    config_blake2b = blake2b512_bytes(sealed_conf_bytes)

    secondary_conf = esp_resolved / "boot/limine/limine.conf"
    has_secondary_conf = secondary_conf.is_file() and secondary_conf.resolve() != conf_path

    # Stage & verify EVERY EFI binary completely inside a temporary directory before touching the ESP.
    staged_efis: list[tuple[str, Path, bytes, int]] = []
    with tempfile.TemporaryDirectory(prefix="rustic-sb-enroll-") as tmp:
        tmp_dir = Path(tmp)
        for idx, rel_efi in enumerate(efi_rel_paths):
            efi_path = (esp_resolved / rel_efi).resolve()
            if not efi_path.is_relative_to(esp_resolved) or not efi_path.is_file():
                raise FileNotFoundError(f"EFI binary missing inside ESP: {efi_path}")
            work_efi = tmp_dir / f"work-{idx}.efi"
            enrolled_tmp = tmp_dir / f"enrolled-{idx}.efi"
            signed_tmp = tmp_dir / f"signed-{idx}.efi"
            shutil.copyfile(efi_path, work_efi)
            stripped_count = strip_efi_signatures(work_efi)
            enroll_limine_config(work_efi, enrolled_tmp, config_blake2b)
            sign_efi(key_path, cert_path, enrolled_tmp, signed_tmp)
            if read_enrolled_config_hash(signed_tmp) != config_blake2b:
                raise RuntimeError(f"enrolled config digest lost after sbsign on {efi_path}")
            if not verify_efi(cert_path, signed_tmp):
                raise RuntimeError(f"sbverify failed on staged signed {efi_path}")
            staged_efis.append((rel_efi, efi_path, signed_tmp.read_bytes(), stripped_count))

    # All EFI binaries are stripped, enrolled, signed, and verified. Now atomically commit to the ESP.
    signed_efis = []
    manifest_files: list[Path] = [conf_path]
    for uri in sorted(sealed_assets):
        rel = uri[len("boot():/") :].lstrip("/")
        manifest_files.append((esp_resolved / rel).resolve())

    _atomic_write_bytes(conf_path, sealed_conf_bytes)
    if has_secondary_conf:
        _atomic_write_bytes(secondary_conf, sealed_conf_bytes)

    for rel_efi, efi_path, signed_bytes, stripped_count in staged_efis:
        _atomic_write_bytes(efi_path, signed_bytes)
        if not verify_efi(cert_path, efi_path):
            raise RuntimeError(f"sbverify failed on installed signed {efi_path}")
        signed_efis.append(
            {
                "path": rel_efi,
                "signed_sha256": sha256_file(efi_path),
                "enrolled_config_blake2b": config_blake2b,
                "previous_signatures_stripped": stripped_count,
                "verified": True,
            }
        )
        manifest_files.append(efi_path)

    res: dict = {
        "schema": "rustic-secure-boot-esp-v1",
        "esp_root": str(esp_resolved),
        "config": conf_rel_path,
        "config_blake2b": config_blake2b,
        "sealed_assets": sealed_assets,
        "signed_efis": signed_efis,
    }
    if out_manifest is not None:
        res["manifest"] = build_boot_manifest(
            manifest_files,
            out_manifest,
            enrolled_config_blake2b=config_blake2b,
        )
    return res


DEFAULT_LIMINE_SBAT_CSV = (
    b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
    b"limine,1,Limine,limine,12.8.0,https://limine-bootloader.org\n"
)


def append_sbat_pe32plus(pe_bytes: bytes, sbat_csv: bytes = DEFAULT_LIMINE_SBAT_CSV) -> bytes:
    """Append a spec-compliant `.sbat` section to a PE32+ UEFI binary (required by shim 15.7+).

    Preserves every existing section's virtual/raw layout (including BSS `VirtualSize`),
    placing `.sbat` cleanly at page-aligned `SizeOfImage`. Idempotent if `.sbat` already exists.
    """
    if len(pe_bytes) < 0x100 or pe_bytes[:2] != b"MZ":
        raise ValueError("input is not a valid PE/COFF image (missing MZ header)")
    if not sbat_csv:
        raise ValueError("SBAT CSV payload must not be empty")

    buf = bytearray(pe_bytes)
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    if pe_off + 24 > len(buf) or buf[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("input is missing PE\\0\\0 signature")

    coff = pe_off + 4
    num_sections = struct.unpack_from("<H", buf, coff + 2)[0]
    opt_size = struct.unpack_from("<H", buf, coff + 16)[0]
    opt = coff + 20
    if opt + 68 > len(buf) or struct.unpack_from("<H", buf, opt)[0] != 0x20B:
        raise ValueError("only PE32+ (x86_64 UEFI) binaries are supported")

    sec_align = struct.unpack_from("<I", buf, opt + 32)[0]
    file_align = struct.unpack_from("<I", buf, opt + 36)[0]
    size_of_image = struct.unpack_from("<I", buf, opt + 56)[0]
    size_of_headers = struct.unpack_from("<I", buf, opt + 60)[0]
    if sec_align == 0 or file_align == 0 or (sec_align & (sec_align - 1)) != 0 or (file_align & (file_align - 1)) != 0:
        raise ValueError("invalid PE section or file alignment")

    sec_table = opt + opt_size
    for idx in range(num_sections):
        name = bytes(buf[sec_table + idx * 40 : sec_table + idx * 40 + 8]).rstrip(b"\x00")
        if name == b".sbat":
            return bytes(buf)

    new_sec_off = sec_table + num_sections * 40
    if new_sec_off + 40 > size_of_headers:
        raise ValueError("PE header lacks 40 bytes of slack to append .sbat section header")

    rem = len(buf) % file_align
    if rem:
        buf.extend(b"\x00" * (file_align - rem))
    raw_ptr = len(buf)
    virt_size = len(sbat_csv)
    raw_size = (virt_size + file_align - 1) & ~(file_align - 1)
    virt_addr = (size_of_image + sec_align - 1) & ~(sec_align - 1)
    new_image_size = (virt_addr + virt_size + sec_align - 1) & ~(sec_align - 1)
    buf.extend(sbat_csv.ljust(raw_size, b"\x00"))

    # IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        new_sec_off,
        b".sbat\x00\x00\x00",
        virt_size,
        virt_addr,
        raw_size,
        raw_ptr,
        0,
        0,
        0,
        0,
        0x4000_0040,
    )
    struct.pack_into("<H", buf, coff + 2, num_sections + 1)
    struct.pack_into("<I", buf, opt + 56, new_image_size)
    struct.pack_into("<I", buf, opt + 64, 0)
    return bytes(buf)


def build_efi_boot_fat_image(
    out_img: Path,
    files: dict[str, Path],
    *,
    size_mib: int = 4,
    volume_label: str = "RUSTICEFI",
) -> Path:
    """Create a bootable FAT16 El-Torito EFI boot partition image containing `files`."""
    mformat = _require_tool("mformat")
    mmd = _require_tool("mmd")
    mcopy = _require_tool("mcopy")
    if size_mib < 2 or size_mib > 32:
        raise ValueError(f"EFI boot FAT image size must be 2..32 MiB, got {size_mib}")

    out_path = Path(out_img).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()
    total_sectors = (size_mib * 1024 * 1024) // 512
    subprocess.run(
        [
            mformat,
            "-i",
            str(out_path),
            "-C",
            "-T",
            str(total_sectors),
            "-N",
            "0x52555354",
            "-v",
            volume_label[:11],
            "::",
        ],
        check=True,
        capture_output=True,
    )
    created_dirs: set[str] = set()
    for rel_dest, src_path in sorted(files.items()):
        clean = rel_dest.strip("/")
        parts = clean.split("/")
        for depth in range(1, len(parts)):
            d = "/".join(parts[:depth])
            if d not in created_dirs:
                subprocess.run(
                    [mmd, "-i", str(out_path), f"::/{d}"],
                    check=True,
                    capture_output=True,
                )
                created_dirs.add(d)
        subprocess.run(
            [mcopy, "-o", "-i", str(out_path), str(Path(src_path).resolve()), f"::/{clean}"],
            check=True,
            capture_output=True,
        )
    return out_path


def seal_iso_with_shim_mok(
    iso_root: Path,
    keys_dir: Path,
    *,
    shim_dir: Path = Path("/usr/lib/shim"),
    efi_boot_img_rel: str = "boot/limine/efi-boot.img",
) -> dict:
    """Seal an ISO-9660 staging tree for real-PC UEFI Secure Boot via Microsoft-signed `shim` + MOK.

    Chain of trust:
    1. UEFI Firmware (Microsoft UEFI CA 2011/2023) -> `/EFI/BOOT/BOOTX64.EFI` (`shimx64.efi.signed`)
    2. `shim` (+ `/EFI/BOOT/mmx64.efi` for 1-time enrollment of `/RUSTICOS-MOK.cer`)
       -> `/EFI/BOOT/grubx64.efi` (SBAT-patched, config-enrolled, MOK-signed Limine)
    3. Limine -> BLAKE2b-512 sealed `/limine.conf` -> `#<blake2b-512>` `/boot/kernel.elf` & `/live/rootfs.rfs`
    """
    iso_resolved = Path(iso_root).resolve()
    kdir = Path(keys_dir).resolve()
    key_path = kdir / "db.key"
    cert_path = kdir / "db.crt"
    der_path = kdir / "db.der"
    for req in (key_path, cert_path, der_path):
        if not req.is_file():
            raise FileNotFoundError(
                f"missing Secure Boot MOK file {req}; generate keys first with:\n"
                f"  python3 tools/secure_boot.py keygen --out-dir {kdir}"
            )

    sdir = Path(shim_dir).resolve()
    shim_src = sdir / "shimx64.efi.signed"
    if not shim_src.is_file():
        shim_src = sdir / "shimx64.efi.dualsigned"
    mm_src = sdir / "mmx64.efi"
    if not shim_src.is_file() or not mm_src.is_file():
        raise FileNotFoundError(
            f"Microsoft-signed shim (`shimx64.efi.signed`) and `mmx64.efi` not found in {sdir}; "
            "install `shim-signed` or pass `--shim-dir`"
        )

    raw_limine = iso_resolved / "EFI/BOOT/BOOTX64.EFI"
    if not raw_limine.is_file():
        raise FileNotFoundError(f"Limine BOOTX64.EFI missing from ISO staging tree: {raw_limine}")

    # Inject `.sbat` required by shim 15.7+, place as `grubx64.efi`, seal `limine.conf`, enroll & sign.
    grub_path = iso_resolved / "EFI/BOOT/grubx64.efi"
    grub_path.write_bytes(append_sbat_pe32plus(raw_limine.read_bytes()))
    seal_info = seal_and_sign_esp(
        key_path,
        cert_path,
        iso_resolved,
        conf_rel_path="limine.conf",
        efi_rel_paths=("EFI/BOOT/grubx64.efi",),
    )

    # Install Microsoft-signed shim as BOOTX64.EFI, MokManager, and public MOK certificate (.cer).
    shutil.copyfile(shim_src, raw_limine)
    shutil.copyfile(mm_src, iso_resolved / "EFI/BOOT/mmx64.efi")
    mok_cer = iso_resolved / "RUSTICOS-MOK.cer"
    shutil.copyfile(der_path, mok_cer)

    efi_boot_img = iso_resolved / efi_boot_img_rel
    build_efi_boot_fat_image(
        efi_boot_img,
        {
            "EFI/BOOT/BOOTX64.EFI": raw_limine,
            "EFI/BOOT/mmx64.efi": iso_resolved / "EFI/BOOT/mmx64.efi",
            "EFI/BOOT/grubx64.efi": grub_path,
            "RUSTICOS-MOK.cer": mok_cer,
        },
        size_mib=4,
    )

    return {
        "mode": "shim-mok",
        "shim_source": str(shim_src.resolve()),
        "shim_sha256": sha256_file(raw_limine),
        "mmx64_sha256": sha256_file(iso_resolved / "EFI/BOOT/mmx64.efi"),
        "grubx64_limine_sha256": sha256_file(grub_path),
        "mok_cert": "RUSTICOS-MOK.cer",
        "mok_cert_sha256": sha256_file(mok_cer),
        "efi_boot_image": efi_boot_img_rel,
        "config_blake2b": seal_info["config_blake2b"],
        "sealed_assets": seal_info["sealed_assets"],
    }


def _build_fat32_esp_image(esp_dir: Path, img_path: Path) -> None:
    mformat = _require_tool("mformat")
    mmd = _require_tool("mmd")
    mcopy = _require_tool("mcopy")
    subprocess.run(
        [mformat, "-i", str(img_path), "-C", "-F", "-T", "131072", "-N", "0x52555354", "-v", "RUSTICSB", "::"],
        check=True,
        capture_output=True,
    )
    subprocess.run([mmd, "-i", str(img_path), "::/EFI", "::/EFI/BOOT"], check=True, capture_output=True)
    subprocess.run(
        [mcopy, "-i", str(img_path), str(esp_dir / "EFI/BOOT/BOOTX64.EFI"), "::/EFI/BOOT/BOOTX64.EFI"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [mcopy, "-i", str(img_path), str(esp_dir / "limine.conf"), "::/limine.conf"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [mcopy, "-i", str(img_path), str(esp_dir / "kernel.elf"), "::/kernel.elf"],
        check=True,
        capture_output=True,
    )


def _boot_ovmf_secure_boot(
    esp_img: Path,
    ovmf_code: Path,
    ovmf_vars_template: Path,
    *,
    stop_markers: tuple[str, ...],
    timeout_s: float = 12.0,
) -> str:
    qemu = _require_tool("qemu-system-x86_64")
    with tempfile.TemporaryDirectory(prefix="rustic-ovmf-sb-") as tmp:
        ovmf_vars = Path(tmp) / "OVMF_VARS.fd"
        shutil.copyfile(ovmf_vars_template, ovmf_vars)
        cmd = [
            qemu,
            "-machine",
            "q35,smm=on",
            "-m",
            "256M",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-global",
            "driver=cfi.pflash01,property=secure,value=on",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive",
            f"if=pflash,format=raw,file={ovmf_vars}",
            "-drive",
            f"if=virtio,format=raw,readonly=on,file={esp_img}",
        ]
        if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
            cmd.extend(["-enable-kvm", "-cpu", "host"])
        else:
            cmd.extend(["-cpu", "qemu64"])

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        chunks: list[bytes] = []
        deadline = time.monotonic() + timeout_s
        try:
            assert proc.stdout is not None
            fd = proc.stdout.fileno()
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                remaining = max(0.05, min(0.25, deadline - time.monotonic()))
                ready, _, _ = select.select([fd], [], [], remaining)
                if ready:
                    data = os.read(fd, 4096)
                    if not data:
                        break
                    chunks.append(data)
                    text_now = _strip_ansi(b"".join(chunks).decode("utf-8", errors="replace"))
                    if any(marker in text_now for marker in stop_markers):
                        break
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for s in (proc.stdout, proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
        return _strip_ansi(b"".join(chunks).decode("utf-8", errors="replace"))


def _prepare_signing_key(key_path: Path, tmp_dir: Path, passphrase: str | None) -> Path:
    """Return an unencrypted `0o600` signing key path (decrypting encrypted snakeoil/PEM keys when given)."""
    raw = key_path.read_bytes()
    if b"ENCRYPTED" not in raw:
        return key_path
    if passphrase is None:
        raise ValueError(f"encrypted private key {key_path} requires key_passphrase")
    openssl = _require_tool("openssl")
    plain_key = tmp_dir / "signing-unencrypted.key"
    fd = os.open(plain_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    os.chmod(plain_key, 0o600)
    env = dict(os.environ, RUSTIC_SB_PASS=passphrase)
    subprocess.run(
        [openssl, "pkey", "-in", str(key_path), "-passin", "env:RUSTIC_SB_PASS", "-out", str(plain_key)],
        stdin=subprocess.DEVNULL,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    os.chmod(plain_key, 0o600)
    return plain_key


def verify_ovmf_secure_boot_chain(
    kernel_elf: Path,
    limine_efi: Path,
    key_path: Path,
    cert_path: Path,
    *,
    key_passphrase: str | None = "snakeoil",
    ovmf_code: Path = Path("/usr/share/OVMF/OVMF_CODE_4M.snakeoil.fd"),
    ovmf_vars: Path = Path("/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd"),
    timeout_s: float = 10.0,
) -> dict:
    """Live 4-case OVMF UEFI Secure Boot end-to-end verification:

    1. Unsigned `BOOTX64.EFI` -> rejected by OVMF Secure Boot.
    2. Sealed `limine.conf` + enrolled + signed `BOOTX64.EFI` + authentic `kernel.elf` -> boots (`RUSTIC START`).
    3. Tampered `kernel.elf` (`RUSTIC START` -> `TAMPER START`) -> rejected by Limine BLAKE2b check.
    4. Tampered `limine.conf` (hash removed) + tampered `kernel.elf` -> rejected by Limine enrolled config check.
    """
    base_conf = (
        "timeout: 0\n"
        "serial: yes\n"
        "/RusticOS\n"
        "    protocol: limine\n"
        "    path: boot():/kernel.elf\n"
        "    cmdline: mode=smoke\n"
    )
    kernel_bytes = Path(kernel_elf).read_bytes()
    if b"RUSTIC START" not in kernel_bytes:
        raise ValueError(f"kernel image {kernel_elf} does not contain expected `RUSTIC START` marker")
    tampered_kernel_bytes = kernel_bytes.replace(b"RUSTIC START", b"TAMPER START", 1)
    updated_kernel_bytes = kernel_bytes.replace(b"RUSTIC START", b"RUSTIC V2UPD", 1)
    assert tampered_kernel_bytes != kernel_bytes
    assert updated_kernel_bytes != kernel_bytes

    with tempfile.TemporaryDirectory(prefix="rustic-sb-e2e-") as tmp:
        root = Path(tmp)
        signing_key = _prepare_signing_key(Path(key_path).resolve(), root, key_passphrase)

        # Case 1: Unsigned BOOTX64.EFI MUST be rejected by OVMF Secure Boot.
        esp_unsigned = root / "esp-unsigned"
        (esp_unsigned / "EFI/BOOT").mkdir(parents=True)
        shutil.copyfile(limine_efi, esp_unsigned / "EFI/BOOT/BOOTX64.EFI")
        (esp_unsigned / "limine.conf").write_text(base_conf, encoding="utf-8")
        (esp_unsigned / "kernel.elf").write_bytes(kernel_bytes)
        img_unsigned = root / "unsigned.img"
        _build_fat32_esp_image(esp_unsigned, img_unsigned)
        out_unsigned = _boot_ovmf_secure_boot(
            img_unsigned,
            ovmf_code,
            ovmf_vars,
            stop_markers=("RUSTIC START", "TAMPER START", "Access Denied", "UEFI Interactive Shell"),
            timeout_s=timeout_s,
        )
        unsigned_rejected = "RUSTIC START" not in out_unsigned and "Access Denied" in out_unsigned

        # Case 2: Sealed limine.conf + enrolled + signed BOOTX64.EFI + authentic kernel MUST boot.
        esp_signed = root / "esp-signed"
        (esp_signed / "EFI/BOOT").mkdir(parents=True)
        shutil.copyfile(limine_efi, esp_signed / "EFI/BOOT/BOOTX64.EFI")
        (esp_signed / "limine.conf").write_text(base_conf, encoding="utf-8")
        (esp_signed / "kernel.elf").write_bytes(kernel_bytes)
        seal_info = seal_and_sign_esp(signing_key, cert_path, esp_signed)
        img_signed = root / "signed.img"
        _build_fat32_esp_image(esp_signed, img_signed)
        out_signed = _boot_ovmf_secure_boot(
            img_signed,
            ovmf_code,
            ovmf_vars,
            stop_markers=("RUSTIC START", "TAMPER START"),
            timeout_s=timeout_s,
        )
        signed_booted = "RUSTIC START" in out_signed

        # Case 3: Signed + enrolled BOOTX64.EFI + sealed limine.conf + TAMPERED kernel MUST NOT boot!
        esp_tamper_kernel = root / "esp-tamper-kernel"
        shutil.copytree(esp_signed, esp_tamper_kernel)
        (esp_tamper_kernel / "kernel.elf").write_bytes(tampered_kernel_bytes)
        img_tamper_kernel = root / "tamper-kernel.img"
        _build_fat32_esp_image(esp_tamper_kernel, img_tamper_kernel)
        out_tamper_kernel = _boot_ovmf_secure_boot(
            img_tamper_kernel,
            ovmf_code,
            ovmf_vars,
            stop_markers=("TAMPER START", "RUSTIC START", "PANIC:", "checksum", "mismatch", "Mismatch"),
            timeout_s=timeout_s,
        )
        tampered_kernel_rejected = (
            "TAMPER START" not in out_tamper_kernel
            and "RUSTIC START" not in out_tamper_kernel
            and "Access Denied" not in out_tamper_kernel
            and ("PANIC:" in out_tamper_kernel or "mismatch" in out_tamper_kernel.lower() or "checksum" in out_tamper_kernel.lower())
        )

        # Case 4: Signed + enrolled BOOTX64.EFI + TAMPERED limine.conf (hash stripped) MUST NOT boot!
        esp_tamper_conf = root / "esp-tamper-conf"
        shutil.copytree(esp_signed, esp_tamper_conf)
        (esp_tamper_conf / "limine.conf").write_text(base_conf, encoding="utf-8")
        (esp_tamper_conf / "kernel.elf").write_bytes(tampered_kernel_bytes)
        img_tamper_conf = root / "tamper-conf.img"
        _build_fat32_esp_image(esp_tamper_conf, img_tamper_conf)
        out_tamper_conf = _boot_ovmf_secure_boot(
            img_tamper_conf,
            ovmf_code,
            ovmf_vars,
            stop_markers=("TAMPER START", "RUSTIC START", "PANIC:", "checksum", "mismatch", "Mismatch"),
            timeout_s=timeout_s,
        )
        tampered_config_rejected = (
            "TAMPER START" not in out_tamper_conf
            and "RUSTIC START" not in out_tamper_conf
            and "Access Denied" not in out_tamper_conf
            and ("PANIC:" in out_tamper_conf or "mismatch" in out_tamper_conf.lower() or "checksum" in out_tamper_conf.lower())
        )

        # Case 5: Re-seal already-sealed ESP after a real kernel update (`RUSTIC V2UPD`) MUST succeed & boot!
        esp_resealed = root / "esp-resealed"
        shutil.copytree(esp_signed, esp_resealed)
        (esp_resealed / "kernel.elf").write_bytes(updated_kernel_bytes)
        reseal_info = seal_and_sign_esp(signing_key, cert_path, esp_resealed)
        img_resealed = root / "resealed.img"
        _build_fat32_esp_image(esp_resealed, img_resealed)
        out_resealed = _boot_ovmf_secure_boot(
            img_resealed,
            ovmf_code,
            ovmf_vars,
            stop_markers=("RUSTIC V2UPD", "RUSTIC START", "PANIC:", "Access Denied"),
            timeout_s=timeout_s,
        )
        resealed_kernel_boots = (
            "RUSTIC V2UPD" in out_resealed
            and reseal_info["config_blake2b"] != seal_info["config_blake2b"]
            and reseal_info["signed_efis"][0]["previous_signatures_stripped"] == 1
        )

        # Case 6: Failed re-seal (wrong/missing key) MUST leave ESP untouched and still bootable!
        before_conf_bytes = (esp_resealed / "limine.conf").read_bytes()
        before_efi_bytes = (esp_resealed / "EFI/BOOT/BOOTX64.EFI").read_bytes()
        (esp_resealed / "kernel.elf").write_bytes(kernel_bytes)
        failed_reseal_raised = False
        try:
            seal_and_sign_esp(root / "nonexistent.key", cert_path, esp_resealed)
        except Exception:
            failed_reseal_raised = True
        failed_reseal_preserved_esp = (
            failed_reseal_raised
            and (esp_resealed / "limine.conf").read_bytes() == before_conf_bytes
            and (esp_resealed / "EFI/BOOT/BOOTX64.EFI").read_bytes() == before_efi_bytes
            and verify_efi(cert_path, esp_resealed / "EFI/BOOT/BOOTX64.EFI")
        )

    all_ok = (
        unsigned_rejected
        and signed_booted
        and tampered_kernel_rejected
        and tampered_config_rejected
        and resealed_kernel_boots
        and failed_reseal_preserved_esp
    )
    return {
        "ok": all_ok,
        "config_blake2b": seal_info["config_blake2b"],
        "resealed_config_blake2b": reseal_info["config_blake2b"],
        "unsigned_efi_rejected": unsigned_rejected,
        "signed_authentic_kernel_boots": signed_booted,
        "tampered_kernel_rejected": tampered_kernel_rejected,
        "tampered_config_rejected": tampered_config_rejected,
        "resealed_kernel_boots": resealed_kernel_boots,
        "failed_reseal_preserved_esp": failed_reseal_preserved_esp,
        "serial_excerpts": {
            "unsigned": out_unsigned[:400],
            "signed": out_signed[:400],
            "tampered_kernel": out_tamper_kernel[:400],
            "tampered_config": out_tamper_conf[:400],
            "resealed": out_resealed[:400],
        },
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Custom UEFI Secure Boot keygen, ESL builder, Limine config sealing/enrollment, and PE/COFF EFI signer for RusticOS."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate offline PK, KEK, and db keys and UEFI .esl lists")
    p_kg.add_argument("--out-dir", type=Path, required=True)
    p_kg.add_argument("--cn-prefix", default="RusticOS")
    p_kg.add_argument("--days", type=int, default=3650)
    p_kg.add_argument("--owner-guid", default=str(DEFAULT_OWNER_GUID))

    p_seal = sub.add_parser(
        "seal-esp",
        help="Seal limine.conf with BLAKE2b-512 kernel/module hashes, enroll into BOOTX64.EFI, and sign with sbsign",
    )
    p_seal.add_argument("--key", type=Path, required=True)
    p_seal.add_argument("--cert", type=Path, required=True)
    p_seal.add_argument("--esp-dir", type=Path, required=True)
    p_seal.add_argument("--conf", default="limine.conf")
    p_seal.add_argument("--efi", action="append", dest="efis", default=None)
    p_seal.add_argument("--manifest", type=Path, default=None)

    p_enroll = sub.add_parser(
        "enroll-config",
        help="Enroll a sealed limine.conf BLAKE2b-512 digest directly into BOOTX64.EFI (before sbsign)",
    )
    p_enroll.add_argument("--in", dest="in_efi", type=Path, required=True)
    p_enroll.add_argument("--out", dest="out_efi", type=Path, required=True)
    p_enroll.add_argument("--conf", type=Path, required=True)

    p_sign = sub.add_parser("sign-efi", help="Sign a PE/COFF UEFI binary with db.key/db.crt")
    p_sign.add_argument("--key", type=Path, required=True)
    p_sign.add_argument("--cert", type=Path, required=True)
    p_sign.add_argument("--in", dest="in_efi", type=Path, required=True)
    p_sign.add_argument("--out", dest="out_efi", type=Path, required=True)

    p_ver = sub.add_parser("verify-efi", help="Verify a signed PE/COFF UEFI binary against db.crt")
    p_ver.add_argument("--cert", type=Path, required=True)
    p_ver.add_argument("--efi", type=Path, required=True)

    p_man = sub.add_parser("manifest", help="Emit SHA-256 + BLAKE2b-512 boot chain manifest for TPM 2.0 auditing")
    p_man.add_argument("--out", type=Path, required=True)
    p_man.add_argument("files", nargs="+", type=Path)

    p_ovmf = sub.add_parser(
        "verify-ovmf",
        help="Run live 4-case OVMF UEFI Secure Boot tamper verification (unsigned EFI, valid boot, tampered kernel, tampered limine.conf)",
    )
    p_ovmf.add_argument("--kernel", type=Path, required=True)
    p_ovmf.add_argument("--limine-efi", type=Path, required=True)
    p_ovmf.add_argument("--key", type=Path, default=Path("/usr/share/ovmf/PkKek-1-snakeoil.key"))
    p_ovmf.add_argument("--cert", type=Path, default=Path("/usr/share/ovmf/PkKek-1-snakeoil.pem"))
    p_ovmf.add_argument("--ovmf-code", type=Path, default=Path("/usr/share/OVMF/OVMF_CODE_4M.snakeoil.fd"))
    p_ovmf.add_argument("--ovmf-vars", type=Path, default=Path("/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd"))
    p_ovmf.add_argument("--timeout", type=float, default=10.0)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "keygen":
        res = generate_secure_boot_keys(
            args.out_dir,
            cn_prefix=args.cn_prefix,
            days=args.days,
            owner_guid=uuid.UUID(args.owner_guid),
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "seal-esp":
        efis = tuple(args.efis) if args.efis else ("EFI/BOOT/BOOTX64.EFI",)
        res = seal_and_sign_esp(
            args.key,
            args.cert,
            args.esp_dir,
            conf_rel_path=args.conf,
            efi_rel_paths=efis,
            out_manifest=args.manifest,
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "enroll-config":
        digest = blake2b512_file(args.conf)
        res = enroll_limine_config(args.in_efi, args.out_efi, digest)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "sign-efi":
        res = sign_efi(args.key, args.cert, args.in_efi, args.out_efi)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "verify-efi":
        ok = verify_efi(args.cert, args.efi)
        print(json.dumps({"efi": str(args.efi), "verified": ok}))
        return 0 if ok else 1
    if args.command == "manifest":
        res = build_boot_manifest(args.files, args.out)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "verify-ovmf":
        res = verify_ovmf_secure_boot_chain(
            args.kernel,
            args.limine_efi,
            args.key,
            args.cert,
            ovmf_code=args.ovmf_code,
            ovmf_vars=args.ovmf_vars,
            timeout_s=args.timeout,
        )
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
