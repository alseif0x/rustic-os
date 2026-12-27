#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Custom UEFI Secure Boot key generation, EFI Signature List (`.esl`) encoding,
PE/COFF EFI Authenticode signing (`sbsign`/`sbverify`), and boot chain SHA-256 manifest.

Uses Python 3 standard library plus `openssl` (and `sbsign`/`sbverify` for PE signing).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import uuid

# Standard UEFI Specification §32.4.1 EFI_CERT_X509_GUID.
EFI_CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
# Deterministic RusticOS SignatureOwner GUID (ASCII "rusticOS" + "secboo" prefix).
DEFAULT_OWNER_GUID = uuid.UUID("72757374-6963-4f53-b501-736563626f6f")

ESL_HEADER_STRUCT = struct.Struct("<16sIII")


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

        # Pre-create private key file with mode 0600 before openssl writes to it.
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
        # Round-trip sanity check.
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


def build_boot_manifest(files: list[Path], out_path: Path) -> dict:
    """Record SHA-256 measurements of the RusticOS UEFI boot chain for TPM 2.0 auditing."""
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
            }
        )
    manifest = {
        "schema": "rustic-boot-manifest-v1",
        "artifacts": entries,
    }
    out_path = Path(out_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Custom UEFI Secure Boot keygen, ESL builder, and PE/COFF EFI signer for RusticOS."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate offline PK, KEK, and db keys and UEFI .esl lists")
    p_kg.add_argument("--out-dir", type=Path, required=True)
    p_kg.add_argument("--cn-prefix", default="RusticOS")
    p_kg.add_argument("--days", type=int, default=3650)
    p_kg.add_argument("--owner-guid", default=str(DEFAULT_OWNER_GUID))

    p_sign = sub.add_parser("sign-efi", help="Sign a PE/COFF UEFI binary with db.key/db.crt")
    p_sign.add_argument("--key", type=Path, required=True)
    p_sign.add_argument("--cert", type=Path, required=True)
    p_sign.add_argument("--in", dest="in_efi", type=Path, required=True)
    p_sign.add_argument("--out", dest="out_efi", type=Path, required=True)

    p_ver = sub.add_parser("verify-efi", help="Verify a signed PE/COFF UEFI binary against db.crt")
    p_ver.add_argument("--cert", type=Path, required=True)
    p_ver.add_argument("--efi", type=Path, required=True)

    p_man = sub.add_parser("manifest", help="Emit SHA-256 boot chain manifest for TPM 2.0 auditing")
    p_man.add_argument("--out", type=Path, required=True)
    p_man.add_argument("files", nargs="+", type=Path)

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
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
