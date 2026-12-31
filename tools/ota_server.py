#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""RusticOS Host OTA Key Manager, Release Packager & LAN TLS 1.3 Server (M89).

Zero-third-party-dependency Python 3 tool with four subcommands:
  - `init-keys`: initializes (or reuses) persistent Ed25519 OTA signing keys
    (`ota-signing.key`, `ota-trusted.pub`) and self-signed Ed25519 TLS 1.3 CA
    + server cert (`ota-ca.pem`, `ota-ca.der`, `ota-server.pem`, `ota-server.key`).
  - `build`: builds a single Ed25519-signed `.rpkg` + signed `index.sig` +
    `ota-trusted.pub` using `rustic-mkfs` and `tools/rustic_pkg_sdk.py`.
  - `build-release`: builds a multi-package signed OTA release repository
    (`sys-update.rpkg`, optional `driver-domain.rpkg`, optional
    `driver-domain-kernel.rpkg`, `index.sig`, `catalog.json`, `ota-trusted.pub`)
    for either LAN dev servers or GitHub Releases (`--github-release`).
  - `serve`: serves `/repo/<file>` over strict TLS 1.3 HTTP/1.1 with exact
    Content-Length and prints copy-paste RusticOS target commands.
"""
import argparse
import hashlib
import ipaddress
import mimetypes
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Iterable, Sequence

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import rustic_pkg_sdk  # noqa: E402
from boot_support import iso_builder, vfs_runner  # noqa: E402

DEFAULT_OTA_HOSTNAME = "ota.rustic.local"
DEFAULT_OTA_PORT = 8443
DEFAULT_KEYS_DIR = ROOT / "artifacts/ota-keys"
DEFAULT_DRIVER_DOMAIN_DIR = ROOT / "artifacts/driver-domain"
GITHUB_RELEASE_URL_PREFIX = "/alseif0x/rustic-os/releases/latest/download"


def _validate_seed_hex(seed_hex: str) -> str:
    cleaned = seed_hex.strip().lower()
    if len(cleaned) != 64:
        raise ValueError("seed_hex must be exactly 64 hexadecimal characters")
    int(cleaned, 16)
    return cleaned


def _write_private_seed(path: Path, seed_hex: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, f"{seed_hex}\n".encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path


def _resolve_signing_seed(
    seed_hex: str | None,
    seed_file: Path | str | None,
    out_dir: Path,
) -> tuple[str, Path | None]:
    if seed_hex is not None and seed_file is not None:
        raise ValueError("specify either --seed-hex or --seed-file, not both")
    if seed_file is not None:
        raw = Path(seed_file).resolve().read_text(encoding="utf-8")
        return _validate_seed_hex(raw), None
    if seed_hex is not None:
        return _validate_seed_hex(seed_hex), None
    fresh = secrets.token_hex(32)
    seed_path = _write_private_seed(out_dir / ".ota-signing.key", fresh)
    return fresh, seed_path


def _validate_version(version: str) -> str:
    cleaned = version.strip()
    if not cleaned or any(ch in cleaned for ch in ("\n", "\r", "|", " ")):
        raise ValueError(f"invalid OTA version string: {version!r}")
    return cleaned


def _parse_kv_spec(raw: str, label: str) -> tuple[str, Path]:
    if "=" not in raw:
        raise ValueError(f"{label} expects <dest>=<host_path>, got {raw!r}")
    key, host = raw.split("=", 1)
    key = key.strip()
    host = host.strip()
    if not key or not host:
        raise ValueError(f"{label} requires non-empty key and host path: {raw!r}")
    host_path = Path(host).resolve()
    if not host_path.is_file():
        raise FileNotFoundError(f"{label} host file not found: {host_path}")
    return key, host_path


def _normalize_guest_bin(name: str) -> str:
    if ".." in name or name.endswith("/"):
        raise ValueError(f"invalid --bin name: {name!r}")
    if name.startswith("/bin/"):
        rel = name[len("/bin/") :]
        if not rel or "/" in rel:
            raise ValueError(f"invalid --bin guest path: {name!r}")
        return name
    if "/" in name:
        raise ValueError(f"--bin name must be a filename under /bin (got {name!r})")
    return f"/bin/{name}"


def _normalize_guest_path(guest_path: str) -> str:
    if not guest_path.startswith("/") or ".." in guest_path or guest_path.endswith("/"):
        raise ValueError(f"invalid guest path: {guest_path!r}")
    return guest_path


def build_ota_repo(
    out_dir: Path | str,
    version: str,
    *,
    name: str = "sys-update",
    seed_hex: str | None = None,
    seed_file: Path | str | None = None,
    kernel: Path | str | None = None,
    bins: Sequence[tuple[str, Path | str]] = (),
    extra_files: Sequence[tuple[str, Path | str]] = (),
    channel: str = "stable",
    url_prefix: str = "/repo",
) -> dict:
    """Build an Ed25519-signed OTA `.rpkg`, verify it, and sign `index.sig`."""
    rustic_pkg_sdk.validate_app_name(name)
    ver = _validate_version(version)

    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    seed, generated_seed_path = _resolve_signing_seed(seed_hex, seed_file, out_path)
    rpkg_path = out_path / f"{name}.rpkg"
    pubkey_path = out_path / "ota-trusted.pub"
    index_path = out_path / "index.sig"

    cenv = rustic_pkg_sdk._cargo_env()
    mkfs = vfs_runner.ensure_mkfs(ROOT, env=cenv)

    # 1. Export the 32-byte Ed25519 trusted public key.
    subprocess.run(
        [str(mkfs), "pubkey", "--seed-hex", seed, "--out", str(pubkey_path)],
        check=True,
        capture_output=True,
        text=True,
    )

    # 2. Assemble file specifications: always include /etc/rustic-version,
    #    optional /boot/kernel.elf, /bin/* executables, and extra guest files.
    sign_cmd = [
        str(mkfs),
        "pkg-sign",
        str(rpkg_path),
        "--seed-hex",
        seed,
        "--name",
        name,
        "--version",
        ver,
    ]
    seen_guest_paths: set[str] = set()

    if kernel is not None:
        kernel_path = Path(kernel).resolve()
        if not kernel_path.is_file():
            raise FileNotFoundError(f"kernel image not found: {kernel_path}")
        sign_cmd.extend(["--exec-file", f"/boot/kernel.elf={kernel_path}"])
        seen_guest_paths.add("/boot/kernel.elf")

    for bin_name, host_bin in bins:
        guest_bin = _normalize_guest_bin(bin_name)
        host_path = Path(host_bin).resolve()
        if not host_path.is_file():
            raise FileNotFoundError(f"binary not found: {host_path}")
        if guest_bin in seen_guest_paths:
            raise ValueError(f"duplicate guest path in OTA package: {guest_bin}")
        sign_cmd.extend(["--exec-file", f"{guest_bin}={host_path}"])
        seen_guest_paths.add(guest_bin)

    for guest_raw, host_raw in extra_files:
        guest_dest = _normalize_guest_path(guest_raw)
        host_path = Path(host_raw).resolve()
        if not host_path.is_file():
            raise FileNotFoundError(f"extra file not found: {host_path}")
        if guest_dest == "/etc/rustic-version":
            raise ValueError("/etc/rustic-version is managed automatically by --version")
        if guest_dest in seen_guest_paths:
            raise ValueError(f"duplicate guest path in OTA package: {guest_dest}")
        sign_cmd.extend(["--file", f"{guest_dest}={host_path}"])
        seen_guest_paths.add(guest_dest)

    with tempfile.NamedTemporaryFile(
        "w", prefix="rustic-version-", suffix=".txt", delete=False, encoding="utf-8"
    ) as vf:
        vf.write(f"{ver}\n")
        ver_file = Path(vf.name)

    try:
        sign_cmd.extend(["--file", f"/etc/rustic-version={ver_file}"])
        proc = subprocess.run(sign_cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"rustic-mkfs pkg-sign failed: {proc.stderr.strip() or proc.stdout.strip()}"
            )
    finally:
        ver_file.unlink(missing_ok=True)

    # 3. Verify the signed `.rpkg` archive with `rustic-mkfs pkg-verify`.
    verify_proc = subprocess.run(
        [str(mkfs), "pkg-verify", str(rpkg_path), "--pubkey", str(pubkey_path)],
        capture_output=True,
        text=True,
    )
    if verify_proc.returncode != 0:
        raise RuntimeError(
            f"rustic-mkfs pkg-verify failed: "
            f"{verify_proc.stderr.strip() or verify_proc.stdout.strip()}"
        )

    # 4. Generate signed `index.sig` (+ `catalog.json`) via `rustic_pkg_sdk.cmd_repo_index`.
    rustic_pkg_sdk.cmd_repo_index(
        out_path,
        seed_hex=seed,
        channel=channel,
        url_prefix=url_prefix,
        out_index=index_path,
        pubkey_out=pubkey_path,
    )
    info = rustic_pkg_sdk.inspect_rpkg(rpkg_path)
    return {
        "out_dir": out_path,
        "rpkg_path": rpkg_path,
        "index_path": index_path,
        "pubkey_path": pubkey_path,
        "seed_path": generated_seed_path,
        "catalog_path": out_path / "catalog.json",
        "name": name,
        "version": ver,
        "verify_output": verify_proc.stdout.strip(),
        "rpkg_info": info,
    }


def detect_lan_ip(bind_ip: str) -> str:
    """Return a routable LAN IPv4 address when binding to wildcard `0.0.0.0`."""
    if bind_ip not in ("0.0.0.0", "", "::"):
        return bind_ip
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            cand = s.getsockname()[0]
            if cand and cand != "0.0.0.0":
                return cand
    except OSError:
        pass
    return "127.0.0.1"


def _build_san_value(bind_ip: str, extra_ips: Iterable[str] = ()) -> str:
    ip_entries: list[str] = []
    for raw in (bind_ip, *extra_ips, "127.0.0.1", "10.0.2.2"):
        if not raw or raw in ("0.0.0.0", "::"):
            continue
        try:
            norm = str(ipaddress.ip_address(raw))
        except ValueError:
            continue
        if norm not in ip_entries:
            ip_entries.append(norm)
    parts = [f"IP:{ip}" for ip in ip_entries]
    parts.append(f"DNS:{DEFAULT_OTA_HOSTNAME}")
    return ",".join(parts)


def generate_self_signed_tls(
    tls_dir: Path | str,
    *,
    bind_ip: str = "127.0.0.1",
    ca_der_out: Path | str | None = None,
    ca_pem_out: Path | str | None = None,
    extra_ips: Iterable[str] = (),
    days: int = 3650,
) -> dict[str, Path]:
    """Generate a self-signed Ed25519 TLS 1.3 cert/key and export `ota-ca.der` + `ota-ca.pem`."""
    tdir = Path(tls_dir).resolve()
    tdir.mkdir(parents=True, exist_ok=True)
    cert_pem = tdir / "ota-server.pem"
    key_pem = tdir / "ota-server.key"
    ca_der = Path(ca_der_out).resolve() if ca_der_out else (tdir / "ota-ca.der")
    ca_pem = Path(ca_pem_out).resolve() if ca_pem_out else (tdir / "ota-ca.pem")
    ca_der.parent.mkdir(parents=True, exist_ok=True)
    ca_pem.parent.mkdir(parents=True, exist_ok=True)

    advertised_ip = detect_lan_ip(bind_ip)
    san_value = _build_san_value(advertised_ip, extra_ips=extra_ips)

    req_cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ed25519",
        "-nodes",
        "-keyout",
        str(key_pem),
        "-out",
        str(cert_pem),
        "-days",
        str(days),
        "-subj",
        f"/CN={DEFAULT_OTA_HOSTNAME}",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
        "-addext",
        f"subjectAltName={san_value}",
    ]
    proc = subprocess.run(req_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl req failed: {proc.stderr.strip() or proc.stdout.strip()}")
    os.chmod(key_pem, 0o600)

    if ca_pem != cert_pem:
        shutil.copyfile(cert_pem, ca_pem)

    der_proc = subprocess.run(
        ["openssl", "x509", "-in", str(cert_pem), "-outform", "DER", "-out", str(ca_der)],
        capture_output=True,
        text=True,
    )
    if der_proc.returncode != 0:
        raise RuntimeError(
            f"openssl x509 DER export failed: {der_proc.stderr.strip() or der_proc.stdout.strip()}"
        )

    return {
        "cert_pem": cert_pem,
        "key_pem": key_pem,
        "ca_der": ca_der,
        "ca_pem": ca_pem,
    }


def init_ota_keys(
    keys_dir: Path | str = DEFAULT_KEYS_DIR,
    *,
    bind_ip: str = "0.0.0.0",
    extra_ips: Iterable[str] = (),
    days: int = 3650,
    force: bool = False,
) -> dict:
    """Create (or reuse unless `force=True`) persistent Ed25519 signing + TLS 1.3 OTA keys."""
    kdir = Path(keys_dir).resolve()
    kdir.mkdir(parents=True, exist_ok=True)
    seed_path = kdir / "ota-signing.key"
    pubkey_path = kdir / "ota-trusted.pub"
    ca_pem = kdir / "ota-ca.pem"
    ca_der = kdir / "ota-ca.der"
    cert_pem = kdir / "ota-server.pem"
    key_pem = kdir / "ota-server.key"
    advertised_ip = detect_lan_ip(bind_ip)

    cenv = rustic_pkg_sdk._cargo_env()
    mkfs = vfs_runner.ensure_mkfs(ROOT, env=cenv)

    all_exist = (
        seed_path.is_file()
        and pubkey_path.is_file()
        and len(pubkey_path.read_bytes()) == 32
        and ca_pem.is_file()
        and ca_der.is_file()
        and cert_pem.is_file()
        and key_pem.is_file()
    )
    if all_exist and not force:
        _validate_seed_hex(seed_path.read_text(encoding="utf-8"))
        os.chmod(seed_path, 0o600)
        os.chmod(key_pem, 0o600)
        return {
            "keys_dir": kdir,
            "seed_path": seed_path,
            "pubkey_path": pubkey_path,
            "ca_pem": ca_pem,
            "ca_der": ca_der,
            "cert_pem": cert_pem,
            "key_pem": key_pem,
            "advertised_ip": advertised_ip,
            "reused": True,
            "pubkey_sha256": hashlib.sha256(pubkey_path.read_bytes()).hexdigest(),
        }

    if seed_path.is_file() and not force:
        seed = _validate_seed_hex(seed_path.read_text(encoding="utf-8"))
        os.chmod(seed_path, 0o600)
    else:
        seed = secrets.token_hex(32)
        _write_private_seed(seed_path, seed)

    if force or not pubkey_path.is_file() or len(pubkey_path.read_bytes()) != 32:
        subprocess.run(
            [str(mkfs), "pubkey", "--seed-hex", seed, "--out", str(pubkey_path)],
            check=True,
            capture_output=True,
            text=True,
        )

    tls_ready = ca_pem.is_file() and ca_der.is_file() and cert_pem.is_file() and key_pem.is_file()
    if force or not tls_ready:
        generate_self_signed_tls(
            kdir,
            bind_ip=bind_ip,
            ca_der_out=ca_der,
            ca_pem_out=ca_pem,
            extra_ips=extra_ips,
            days=days,
        )
    else:
        os.chmod(key_pem, 0o600)

    return {
        "keys_dir": kdir,
        "seed_path": seed_path,
        "pubkey_path": pubkey_path,
        "ca_pem": ca_pem,
        "ca_der": ca_der,
        "cert_pem": cert_pem,
        "key_pem": key_pem,
        "advertised_ip": advertised_ip,
        "reused": False,
        "pubkey_sha256": hashlib.sha256(pubkey_path.read_bytes()).hexdigest(),
    }


def _sign_and_verify_rpkg(
    mkfs: Path,
    rpkg_path: Path,
    pubkey_path: Path,
    *,
    seed: str,
    name: str,
    version: str,
    exec_files: Sequence[tuple[str, Path]] = (),
    data_files: Sequence[tuple[str, Path]] = (),
) -> tuple[dict, str]:
    rustic_pkg_sdk.validate_app_name(name)
    cmd = [
        str(mkfs),
        "pkg-sign",
        str(rpkg_path),
        "--seed-hex",
        seed,
        "--name",
        name,
        "--version",
        version,
    ]
    seen: set[str] = set()
    for guest_path, host_path in exec_files:
        norm = _normalize_guest_path(guest_path)
        if norm in seen:
            raise ValueError(f"duplicate guest path in {name}: {norm}")
        if not host_path.is_file():
            raise FileNotFoundError(f"missing exec payload for {name}: {host_path}")
        cmd.extend(["--exec-file", f"{norm}={host_path}"])
        seen.add(norm)
    for guest_path, host_path in data_files:
        norm = _normalize_guest_path(guest_path)
        if norm in seen:
            raise ValueError(f"duplicate guest path in {name}: {norm}")
        if not host_path.is_file():
            raise FileNotFoundError(f"missing data payload for {name}: {host_path}")
        cmd.extend(["--file", f"{norm}={host_path}"])
        seen.add(norm)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"rustic-mkfs pkg-sign failed for {name}: {proc.stderr.strip() or proc.stdout.strip()}"
        )
    vproc = subprocess.run(
        [str(mkfs), "pkg-verify", str(rpkg_path), "--pubkey", str(pubkey_path)],
        capture_output=True,
        text=True,
    )
    if vproc.returncode != 0:
        raise RuntimeError(
            f"rustic-mkfs pkg-verify failed for {name}: {vproc.stderr.strip() or vproc.stdout.strip()}"
        )
    return rustic_pkg_sdk.inspect_rpkg(rpkg_path), vproc.stdout.strip()


def _default_release_bins(root: Path = ROOT, env: dict[str, str] | None = None) -> list[tuple[str, Path]]:
    located = iso_builder._locate_standalone_bins(profile=None, root=root, env=env)
    result: list[tuple[str, Path]] = []
    for rel, host_path in sorted(located.items()):
        if rel == "bin/install-gui.elf":
            continue
        result.append((f"/{rel}", Path(host_path).resolve()))
    return result


def build_release_repo(
    out_dir: Path | str,
    version: str,
    *,
    keys_dir: Path | str | None = None,
    seed_hex: str | None = None,
    seed_file: Path | str | None = None,
    kernel: Path | str | None = None,
    bins: Sequence[tuple[str, Path | str]] | None = None,
    extra_files: Sequence[tuple[str, Path | str]] = (),
    edition_conf: Path | str | None = None,
    include_drivers: bool = False,
    include_driver_kernel: bool = False,
    driver_domain_dir: Path | str = DEFAULT_DRIVER_DOMAIN_DIR,
    channel: str = "stable",
    url_prefix: str | None = None,
    github_release: bool = False,
) -> dict:
    """Build a multi-package signed OTA release repository (`sys-update` + optional drivers)."""
    ver = _validate_version(version)
    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)

    cenv = rustic_pkg_sdk._cargo_env()
    mkfs = vfs_runner.ensure_mkfs(ROOT, env=cenv)

    resolved_seed_file = seed_file
    if seed_hex is None and resolved_seed_file is None and keys_dir is not None:
        key_bundle = init_ota_keys(keys_dir)
        resolved_seed_file = key_bundle["seed_path"]

    seed, generated_seed_path = _resolve_signing_seed(seed_hex, resolved_seed_file, out_path)
    pubkey_path = out_path / "ota-trusted.pub"
    index_path = out_path / "index.sig"
    subprocess.run(
        [str(mkfs), "pubkey", "--seed-hex", seed, "--out", str(pubkey_path)],
        check=True,
        capture_output=True,
        text=True,
    )

    if url_prefix is not None:
        resolved_prefix = url_prefix
    elif github_release:
        resolved_prefix = GITHUB_RELEASE_URL_PREFIX
    else:
        resolved_prefix = "/repo"

    kernel_path = (
        Path(kernel).resolve()
        if kernel is not None
        else (vfs_runner.target_directory(ROOT, cenv) / "x86_64-unknown-none/release/rustic-os")
    )
    if not kernel_path.is_file():
        raise FileNotFoundError(f"compiled kernel binary not found: {kernel_path}")

    exec_entries: list[tuple[str, Path]] = [("/boot/kernel.elf", kernel_path)]
    if bins is None:
        exec_entries.extend(_default_release_bins(root=ROOT, env=cenv))
    else:
        for guest_raw, host_raw in bins:
            guest_path = (
                _normalize_guest_path(guest_raw)
                if guest_raw.startswith("/")
                else _normalize_guest_bin(guest_raw)
            )
            exec_entries.append((guest_path, Path(host_raw).resolve()))

    data_entries: list[tuple[str, Path]] = []
    for guest_raw, host_raw in extra_files:
        guest_path = _normalize_guest_path(guest_raw)
        if guest_path in ("/etc/rustic-version", "/etc/sys/edition.conf"):
            raise ValueError(f"{guest_path} is managed automatically by build_release_repo")
        data_entries.append((guest_path, Path(host_raw).resolve()))

    # Remove stale optional driver packages if not requested in this build so index.sig stays exact.
    if not include_drivers:
        (out_path / "driver-domain.rpkg").unlink(missing_ok=True)
    if not include_driver_kernel:
        (out_path / "driver-domain-kernel.rpkg").unlink(missing_ok=True)

    packages: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="rustic-ota-rel-") as tmp:
        tmp_dir = Path(tmp)
        ver_file = tmp_dir / "rustic-version"
        ver_file.write_text(f"{ver}\n", encoding="utf-8")
        data_entries.append(("/etc/rustic-version", ver_file))

        if edition_conf is not None:
            ed_path = Path(edition_conf).resolve()
            if not ed_path.is_file():
                raise FileNotFoundError(f"edition.conf not found: {ed_path}")
            data_entries.append(("/etc/sys/edition.conf", ed_path))
        else:
            ed_file = tmp_dir / "edition.conf"
            ed_file.write_text(iso_builder.DEFAULT_EDITION_CONF, encoding="utf-8")
            data_entries.append(("/etc/sys/edition.conf", ed_file))

        sys_rpkg = out_path / "sys-update.rpkg"
        sys_info, sys_verify = _sign_and_verify_rpkg(
            mkfs,
            sys_rpkg,
            pubkey_path,
            seed=seed,
            name="sys-update",
            version=ver,
            exec_files=exec_entries,
            data_files=data_entries,
        )
        packages["sys-update"] = {
            "rpkg_path": sys_rpkg,
            "verify_output": sys_verify,
            "rpkg_info": sys_info,
        }

    dd_dir = Path(driver_domain_dir).resolve()
    if include_drivers:
        initrd = dd_dir / "initramfs.cpio.gz"
        if not initrd.is_file():
            raise FileNotFoundError(f"driver-domain initramfs not found: {initrd}")
        dd_files: list[tuple[str, Path]] = [("/var/pkg/initramfs.cpio.gz", initrd)]
        for optional_name in ("manifest.json", "driver-domain.rpkg"):
            cand = dd_dir / optional_name
            if cand.is_file():
                dd_files.append((f"/var/pkg/{optional_name}", cand))
        dd_rpkg = out_path / "driver-domain.rpkg"
        dd_info, dd_verify = _sign_and_verify_rpkg(
            mkfs,
            dd_rpkg,
            pubkey_path,
            seed=seed,
            name="driver-domain",
            version=ver,
            data_files=dd_files,
        )
        packages["driver-domain"] = {
            "rpkg_path": dd_rpkg,
            "verify_output": dd_verify,
            "rpkg_info": dd_info,
        }

    if include_driver_kernel:
        bzimage = dd_dir / "bzImage"
        if not bzimage.is_file():
            raise FileNotFoundError(f"driver-domain bzImage not found: {bzimage}")
        dk_rpkg = out_path / "driver-domain-kernel.rpkg"
        dk_info, dk_verify = _sign_and_verify_rpkg(
            mkfs,
            dk_rpkg,
            pubkey_path,
            seed=seed,
            name="driver-domain-kernel",
            version=ver,
            data_files=[("/var/pkg/bzImage", bzimage)],
        )
        packages["driver-domain-kernel"] = {
            "rpkg_path": dk_rpkg,
            "verify_output": dk_verify,
            "rpkg_info": dk_info,
        }

    rustic_pkg_sdk.cmd_repo_index(
        out_path,
        seed_hex=seed,
        channel=channel,
        url_prefix=resolved_prefix,
        out_index=index_path,
        pubkey_out=pubkey_path,
    )

    return {
        "out_dir": out_path,
        "index_path": index_path,
        "catalog_path": out_path / "catalog.json",
        "pubkey_path": pubkey_path,
        "seed_path": generated_seed_path,
        "version": ver,
        "channel": channel,
        "url_prefix": resolved_prefix,
        "packages": packages,
    }


def _read_http_request(tls_sock: ssl.SSLSocket) -> tuple[str, str, dict[str, str]] | None:
    raw = bytearray()
    header_end = -1
    while header_end == -1:
        chunk = tls_sock.recv(4096)
        if not chunk:
            return None
        raw.extend(chunk)
        header_end = raw.find(b"\r\n\r\n")
        if len(raw) > 65536:
            return None
    head_text = raw[:header_end].decode("utf-8", errors="replace")
    lines = head_text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    method, target = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return method, target, headers


def _content_type_for(path: Path) -> str:
    if path.name.endswith(".sig"):
        return "text/plain; charset=utf-8"
    if path.name.endswith(".json"):
        return "application/json"
    ctype, _ = mimetypes.guess_type(path.name)
    return ctype or "application/octet-stream"


class OtaHttpsServer:
    """Strict TLS 1.3 HTTP/1.1 server serving `/repo/<file>` with exact Content-Length."""

    def __init__(
        self,
        repo_dir: Path | str,
        cert_pem: Path | str,
        key_pem: Path | str,
        *,
        bind_host: str = "127.0.0.1",
        port: int = 0,
        url_prefix: str = "/repo",
        verbose: bool = False,
        pace_ms: float = 0.0,
    ) -> None:
        self.repo_dir = Path(repo_dir).resolve()
        self.bind_host = bind_host
        self.url_prefix = "/" + url_prefix.strip("/")
        self.verbose = verbose
        self.pace_ms = max(0.0, float(pace_ms))
        self.requests: list[tuple[str, str, int]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()

        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((bind_host, port))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.port: int = self._sock.getsockname()[1]
        self._thread: threading.Thread | None = None

    def start(self) -> "OtaHttpsServer":
        if self._thread is None:
            self._thread = threading.Thread(target=self._accept_loop, daemon=True)
            self._thread.start()
        return self

    def __enter__(self) -> "OtaHttpsServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _resolve_repo_file(self, raw_target: str) -> Path | None:
        clean_path = raw_target.split("?", 1)[0]
        prefix = self.url_prefix + "/"
        if not clean_path.startswith(prefix):
            return None
        rel = clean_path[len(prefix) :]
        if (
            not rel
            or "/" in rel
            or "\\" in rel
            or rel.startswith(".")
            or ".." in rel
            or rel.endswith(".key")
            or rel.endswith(".seed")
        ):
            return None
        candidate = (self.repo_dir / rel).resolve()
        try:
            candidate.relative_to(self.repo_dir)
        except ValueError:
            return None
        if not candidate.is_file():
            return None
        return candidate

    def _send_error(self, tls_sock: ssl.SSLSocket, status: str, message: str) -> None:
        body = (message + "\n").encode("utf-8")
        head = (
            f"HTTP/1.1 {status}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(head + body)

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(120.0)
            if self.pace_ms > 0.0:
                try:
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            t0 = time.monotonic()
            try:
                tls = self._ctx.wrap_socket(conn, server_side=True)
            except Exception as exc:
                if self.verbose:
                    print(f"[ota_server] TLS handshake failed: {exc}", flush=True)
                conn.close()
                return
            with tls:
                req = _read_http_request(tls)
                if req is None:
                    return
                method, target, _headers = req
                if method not in ("GET", "HEAD"):
                    self._send_error(tls, "405 Method Not Allowed", "method not allowed")
                    with self._lock:
                        self.requests.append((method, target, 405))
                    return
                fpath = self._resolve_repo_file(target)
                if fpath is None:
                    self._send_error(tls, "404 Not Found", "not found")
                    with self._lock:
                        self.requests.append((method, target, 404))
                    return
                data = fpath.read_bytes()
                if self.verbose:
                    print(
                        f"[ota_server] {method} {target} ({len(data)} B, TLS {time.monotonic() - t0:.2f}s)",
                        flush=True,
                    )
                head = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: {_content_type_for(fpath)}\r\n"
                    f"Content-Length: {len(data)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                tls.sendall(head)
                t_send = time.monotonic()
                if method == "GET":
                    if self.pace_ms > 0.0 or self.verbose:
                        chunk_sz = 1280 if self.pace_ms > 0.0 else 16_384
                        pace_sec = self.pace_ms / 1000.0
                        mv = memoryview(data)
                        sent = 0
                        last_log = t_send
                        while sent < len(data):
                            end = min(sent + chunk_sz, len(data))
                            tls.sendall(mv[sent:end])
                            sent = end
                            if pace_sec > 0.0 and sent < len(data):
                                time.sleep(pace_sec)
                            now = time.monotonic()
                            if self.verbose and now - last_log >= 2.0:
                                rate = sent / 1024.0 / max(now - t_send, 0.001)
                                print(
                                    f"[ota_server]   {target}: {sent / 1048576.0:.2f}/"
                                    f"{len(data) / 1048576.0:.2f} MiB ({rate:.1f} KiB/s)",
                                    flush=True,
                                )
                                last_log = now
                    else:
                        tls.sendall(data)
                if self.verbose:
                    dt = max(time.monotonic() - t_send, 0.001)
                    print(
                        f"[ota_server] DONE {target} {len(data)} B in {dt:.2f}s "
                        f"({len(data) / 1024.0 / dt:.1f} KiB/s)",
                        flush=True,
                    )
                with self._lock:
                    self.requests.append((method, target, 200))
        except Exception as exc:
            if self.verbose:
                print(f"[ota_server] connection error: {type(exc).__name__}: {exc}", flush=True)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            worker.start()

    def serve_forever(self) -> None:
        try:
            self._accept_loop()
        except KeyboardInterrupt:
            pass
        finally:
            self.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def format_rusticos_commands(
    *,
    serve_ip: str,
    port: int,
    ca_der: Path,
    pubkey_path: Path | None = None,
    url_prefix: str = "/repo",
) -> str:
    prefix = "/" + url_prefix.strip("/")
    url = f"https://{DEFAULT_OTA_HOSTNAME}:{port}{prefix}/index.sig"
    pub_note = (
        f"  Ed25519 pubkey : {pubkey_path}  -> /etc/pkg/trusted.pub\n"
        if pubkey_path is not None and pubkey_path.is_file()
        else ""
    )
    return (
        f"RusticOS OTA TLS 1.3 Server listening on https://{serve_ip}:{port}{prefix}/\n"
        f"  CA cert (DER)  : {ca_der}  -> /etc/ssl/ota-ca.der\n"
        f"{pub_note}"
        f"\n"
        f"Run on target RusticOS shell:\n"
        f"  net load-trust /etc/ssl/ota-ca.der rtc\n"
        f"  net allow {DEFAULT_OTA_HOSTNAME} https {port} {serve_ip}\n"
        f"  pkg check-update {url} ip={serve_ip}\n"
        f"  pkg sys-upgrade {url} ip={serve_ip}\n"
        f"  pkg slots\n"
        f"  reboot\n"
        f"  # After rebooting into the new A/B slot:\n"
        f"  pkg health-confirm\n"
        f"\n"
        f"Or launch the graphical App Store OTA tab:\n"
        f"  store repo={url} ip={serve_ip}\n"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser(
        "init-keys",
        help="Initialize (or reuse) persistent Ed25519 OTA signing keys and TLS 1.3 CA/server certs",
    )
    p_init.add_argument(
        "--keys-dir",
        type=Path,
        default=DEFAULT_KEYS_DIR,
        help=f"Output key directory (default: {DEFAULT_KEYS_DIR})",
    )
    p_init.add_argument(
        "--bind",
        default="0.0.0.0",
        help="Bind/advertised IPv4 included in TLS SANs (default: auto-detected LAN IP)",
    )
    p_init.add_argument(
        "--extra-ip",
        dest="extra_ips",
        action="append",
        default=[],
        help="Additional IPv4/IPv6 SAN entries to include in the TLS certificate",
    )
    p_init.add_argument("--days", type=int, default=3650, help="Certificate lifetime in days")
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing keys and regenerate fresh Ed25519 + TLS material",
    )

    p_build = sub.add_parser(
        "build",
        help="Build & verify an Ed25519-signed OTA .rpkg + index.sig + ota-trusted.pub",
    )
    p_build.add_argument("--out-dir", required=True, type=Path, help="Output repo directory")
    p_build.add_argument("--version", required=True, help="Target OS version (e.g. 4.1.1)")
    p_build.add_argument("--name", default="sys-update", help="Package name (default: sys-update)")
    p_build.add_argument(
        "--seed-hex",
        default=None,
        help="64-hex Ed25519 signing seed (omit to generate a fresh CSPRNG keypair)",
    )
    p_build.add_argument(
        "--seed-file",
        type=Path,
        default=None,
        help="Path to file containing 64-hex Ed25519 signing seed",
    )
    p_build.add_argument(
        "--kernel",
        type=Path,
        default=None,
        help="Optional kernel.elf placed at /boot/kernel.elf inside .rpkg",
    )
    p_build.add_argument(
        "--bin",
        dest="bins",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="Repeatable executable placed at /bin/<NAME> inside .rpkg",
    )
    p_build.add_argument(
        "--extra-file",
        dest="extra_files",
        action="append",
        default=[],
        metavar="GUEST_PATH=HOST_PATH",
        help="Repeatable extra file placed at <GUEST_PATH> inside .rpkg",
    )
    p_build.add_argument("--channel", default="stable", help="Repository channel (default: stable)")
    p_build.add_argument("--url-prefix", default="/repo", help="URL prefix (default: /repo)")

    p_release = sub.add_parser(
        "build-release",
        help="Build a full multi-package signed OTA repository (sys-update + optional driver-domain)",
    )
    p_release.add_argument("--out-dir", required=True, type=Path, help="Output repo directory")
    p_release.add_argument("--version", required=True, help="Target OS version (e.g. 4.1.1)")
    p_release.add_argument(
        "--keys-dir",
        type=Path,
        default=DEFAULT_KEYS_DIR,
        help=f"Persistent OTA keys directory (default: {DEFAULT_KEYS_DIR})",
    )
    p_release.add_argument("--seed-hex", default=None, help="Explicit 64-hex Ed25519 signing seed")
    p_release.add_argument("--seed-file", type=Path, default=None, help="Explicit seed file path")
    p_release.add_argument(
        "--kernel",
        type=Path,
        default=None,
        help="Kernel ELF override (default: target/x86_64-unknown-none/release/rustic-os)",
    )
    p_release.add_argument(
        "--bin",
        dest="bins",
        action="append",
        default=None,
        metavar="NAME=PATH",
        help="Optional explicit executable override(s) instead of auto-discovered target/native/*.elf",
    )
    p_release.add_argument(
        "--extra-file",
        dest="extra_files",
        action="append",
        default=[],
        metavar="GUEST_PATH=HOST_PATH",
        help="Repeatable extra file placed inside sys-update.rpkg",
    )
    p_release.add_argument(
        "--edition-conf",
        type=Path,
        default=None,
        help="Optional custom /etc/sys/edition.conf file",
    )
    p_release.add_argument(
        "--include-drivers",
        action="store_true",
        help="Also package driver-domain.rpkg (/var/pkg/initramfs.cpio.gz, manifest.json, driver-domain.rpkg)",
    )
    p_release.add_argument(
        "--include-driver-kernel",
        action="store_true",
        help="Also package driver-domain-kernel.rpkg (/var/pkg/bzImage)",
    )
    p_release.add_argument(
        "--driver-domain-dir",
        type=Path,
        default=DEFAULT_DRIVER_DOMAIN_DIR,
        help=f"Directory containing driver-domain artifacts (default: {DEFAULT_DRIVER_DOMAIN_DIR})",
    )
    p_release.add_argument("--channel", default="stable", help="Repository channel (default: stable)")
    p_release.add_argument(
        "--url-prefix",
        default=None,
        help="URL prefix inside index.sig (default: /repo, or GitHub Releases path with --github-release)",
    )
    p_release.add_argument(
        "--github-release",
        action="store_true",
        help=f"Use GitHub Releases download path ({GITHUB_RELEASE_URL_PREFIX}) as url-prefix",
    )

    p_serve = sub.add_parser(
        "serve",
        help="Generate self-signed TLS 1.3 cert/key + ota-ca.der and serve /repo/<file>",
    )
    p_serve.add_argument("--repo-dir", required=True, type=Path, help="Built OTA repo directory")
    p_serve.add_argument(
        "--bind",
        default="0.0.0.0",
        help="IPv4 address to bind (default: 0.0.0.0)",
    )
    p_serve.add_argument(
        "--port",
        type=int,
        default=DEFAULT_OTA_PORT,
        help=f"HTTPS port (default: {DEFAULT_OTA_PORT})",
    )
    p_serve.add_argument(
        "--tls-dir",
        type=Path,
        default=None,
        help="Directory for TLS cert/key (default: <repo-dir>/.ota-tls)",
    )
    p_serve.add_argument(
        "--keys-dir",
        type=Path,
        default=None,
        help="Optional persistent OTA keys dir to reuse ota-server.pem/key/ca",
    )
    p_serve.add_argument("--url-prefix", default="/repo", help="URL prefix (default: /repo)")

    args = ap.parse_args(argv)
    if args.cmd == "init-keys":
        res = init_ota_keys(
            args.keys_dir,
            bind_ip=args.bind,
            extra_ips=args.extra_ips,
            days=args.days,
            force=args.force,
        )
        status = "reused existing" if res["reused"] else "generated"
        print(f"OTA keys ({status}) in {res['keys_dir']}")
        print(f"  signing key : {res['seed_path']} (mode 0600, keep private!)")
        print(f"  trusted pub : {res['pubkey_path']} (sha256={res['pubkey_sha256'][:16]}...)")
        print(f"  TLS CA PEM  : {res['ca_pem']}")
        print(f"  TLS CA DER  : {res['ca_der']}")
        print(f"  TLS server  : {res['cert_pem']} (SAN IP={res['advertised_ip']})")
        return 0

    if args.cmd == "build":
        bin_specs = [_parse_kv_spec(item, "--bin") for item in args.bins]
        extra_specs = [_parse_kv_spec(item, "--extra-file") for item in args.extra_files]
        res = build_ota_repo(
            args.out_dir,
            args.version,
            name=args.name,
            seed_hex=args.seed_hex,
            seed_file=args.seed_file,
            kernel=args.kernel,
            bins=bin_specs,
            extra_files=extra_specs,
            channel=args.channel,
            url_prefix=args.url_prefix,
        )
        print(f"OTA repo built in {res['out_dir']}")
        print(f"  rpkg   : {res['rpkg_path']} ({res['rpkg_info']['size_bytes']} B)")
        print(f"  index  : {res['index_path']}")
        print(f"  pubkey : {res['pubkey_path']}")
        if res["seed_path"] is not None:
            print(f"  seed   : {res['seed_path']} (generated ephemeral CSPRNG key, mode 0600)")
        print(f"  verify : {res['verify_output']}")
        return 0

    if args.cmd == "build-release":
        bin_specs = (
            [_parse_kv_spec(item, "--bin") for item in args.bins]
            if args.bins is not None
            else None
        )
        extra_specs = [_parse_kv_spec(item, "--extra-file") for item in args.extra_files]
        res = build_release_repo(
            args.out_dir,
            args.version,
            keys_dir=args.keys_dir if (args.seed_hex is None and args.seed_file is None) else None,
            seed_hex=args.seed_hex,
            seed_file=args.seed_file,
            kernel=args.kernel,
            bins=bin_specs,
            extra_files=extra_specs,
            edition_conf=args.edition_conf,
            include_drivers=args.include_drivers,
            include_driver_kernel=args.include_driver_kernel,
            driver_domain_dir=args.driver_domain_dir,
            channel=args.channel,
            url_prefix=args.url_prefix,
            github_release=args.github_release,
        )
        print(f"OTA release repo built in {res['out_dir']} (prefix={res['url_prefix']})")
        for pkg_name, pkg_meta in res["packages"].items():
            print(
                f"  pkg    : {pkg_name} -> {pkg_meta['rpkg_path']} "
                f"({pkg_meta['rpkg_info']['size_bytes']} B)"
            )
        print(f"  index  : {res['index_path']}")
        print(f"  catalog: {res['catalog_path']}")
        print(f"  pubkey : {res['pubkey_path']}")
        return 0

    repo_dir = args.repo_dir.resolve()
    if not repo_dir.is_dir():
        raise FileNotFoundError(f"repo directory not found: {repo_dir}")
    if args.keys_dir is not None:
        key_bundle = init_ota_keys(args.keys_dir, bind_ip=args.bind)
        tls_files = {
            "cert_pem": key_bundle["cert_pem"],
            "key_pem": key_bundle["key_pem"],
            "ca_der": key_bundle["ca_der"],
            "ca_pem": key_bundle["ca_pem"],
        }
    else:
        tls_dir = args.tls_dir.resolve() if args.tls_dir else (repo_dir / ".ota-tls")
        ca_der_path = repo_dir / "ota-ca.der"
        tls_files = generate_self_signed_tls(
            tls_dir,
            bind_ip=args.bind,
            ca_der_out=ca_der_path,
        )
    serve_ip = detect_lan_ip(args.bind)
    srv = OtaHttpsServer(
        repo_dir,
        tls_files["cert_pem"],
        tls_files["key_pem"],
        bind_host=args.bind,
        port=args.port,
        url_prefix=args.url_prefix,
    )
    print(
        format_rusticos_commands(
            serve_ip=serve_ip,
            port=srv.port,
            ca_der=tls_files["ca_der"],
            pubkey_path=repo_dir / "ota-trusted.pub",
            url_prefix=args.url_prefix,
        ),
        flush=True,
    )
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
