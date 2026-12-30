#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""RusticOS 1-Command LAN OTA Push Tool over Wi-Fi + SSH.

Zero-third-party-dependency Python 3 CLI that:
  1. Ensures persistent Ed25519 OTA signing + TLS 1.3 keys via `ota_server.init_ota_keys`.
  2. Builds and verifies a multi-package signed OTA repository (`sys-update.rpkg`,
     optional `driver-domain.rpkg`, optional `driver-domain-kernel.rpkg`, `index.sig`)
     via `ota_server.build_release_repo`.
  3. Starts `ota_server.OtaHttpsServer` in a background thread on `--bind:--ota-port`.
  4. Executes SSH OTA commands on the target RusticOS machine via Python `pty` + `ssh`:
     `ota upgrade lan` -> optional `ota upgrade lan pkg=driver-domain` ->
     optional `ota upgrade lan pkg=driver-domain-kernel` ->
     optional `reboot` + TCP:22 wait + `ota status` + `ota confirm`.
"""
import argparse
from datetime import datetime, timezone
import errno
import os
from pathlib import Path
import pty
import select
import socket
import subprocess
import sys
import tempfile
import time
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ota_server  # noqa: E402

BASE_OS_VERSION = "4.1.0"


def default_version(root: Path = ROOT) -> str:
    """Return an auto-generated version string like `4.1.0+<shortsha>` (or UTC timestamp)."""
    try:
        sha = (
            subprocess.check_output(
                ["git", "rev-parse", "--short=7", "HEAD"],
                cwd=root,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            .strip()
            .lower()
        )
        if sha:
            return f"{BASE_OS_VERSION}+{sha}"
    except (OSError, subprocess.CalledProcessError):
        pass
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M")
    return f"{BASE_OS_VERSION}+{stamp}"


def detect_route_ip(target: str, bind_ip: str = "0.0.0.0", port: int = 22) -> str:
    """Detect the host IPv4 on the route toward `target` when binding to wildcard `0.0.0.0`."""
    if bind_ip not in ("0.0.0.0", "", "::"):
        return bind_ip
    if target:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, port))
                cand = s.getsockname()[0]
                if cand and cand != "0.0.0.0":
                    return cand
        except OSError:
            pass
    return ota_server.detect_lan_ip(bind_ip)


def build_push_plan(
    *,
    serve_ip: str,
    ota_port: int = ota_server.DEFAULT_OTA_PORT,
    include_drivers: bool = False,
    include_driver_kernel: bool = False,
    reboot: bool = False,
) -> dict[str, list[str]]:
    """Build the ordered pre-reboot and post-reboot SSH command lists."""
    if ota_port == ota_server.DEFAULT_OTA_PORT:
        base_target = f"lan ip={serve_ip}" if serve_ip else "lan"
    else:
        url = f"https://{ota_server.DEFAULT_OTA_HOSTNAME}:{ota_port}/repo/index.sig"
        base_target = f"{url} ip={serve_ip}" if serve_ip else url

    pre_reboot = [f"ota upgrade {base_target}"]
    if include_drivers:
        pre_reboot.append(f"ota upgrade {base_target} pkg=driver-domain")
    if include_driver_kernel:
        pre_reboot.append(f"ota upgrade {base_target} pkg=driver-domain-kernel")

    post_reboot: list[str] = []
    if reboot:
        pre_reboot.append("reboot")
        post_reboot.extend(["ota status", "ota confirm"])

    return {
        "pre_reboot": pre_reboot,
        "post_reboot": post_reboot,
    }


def run_ssh_command(
    target: str,
    port: int,
    user: str,
    password: str,
    remote_cmd: str,
    *,
    timeout: float = 180.0,
) -> tuple[int, str]:
    """Execute one SSH command using a PTY for password authentication (thread-safe)."""
    ssh_bin = "ssh"
    cmd = [
        ssh_bin,
        "-tt",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "PreferredAuthentications=password,keyboard-interactive",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "LogLevel=ERROR",
        "-p",
        str(port),
        f"{user}@{target}",
        remote_cmd,
    ]
    master_fd, slave_fd = pty.openpty()
    proc: subprocess.Popen[bytes] | None = None
    output = bytearray()
    sent_password = False
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave_fd)
        slave_fd = -1

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError(f"SSH command timed out after {timeout:.0f}s: {remote_cmd}")
            ready, _, _ = select.select([master_fd], [], [], min(0.25, remaining))
            if ready:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                output.extend(chunk)
                if not sent_password:
                    tail = output[-256:].decode("utf-8", errors="ignore").lower()
                    if "password:" in tail:
                        os.write(master_fd, f"{password}\n".encode("utf-8"))
                        sent_password = True
            elif proc.poll() is not None:
                # Drain any remaining buffered bytes after process exit.
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                break

        rc = proc.wait(timeout=5.0)
        return rc, output.decode("utf-8", errors="replace")
    finally:
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)


def wait_for_ssh_reboot(
    target: str,
    port: int = 22,
    *,
    timeout: float = 120.0,
    down_grace: float = 15.0,
) -> float:
    """Wait for target to reboot and accept TCP connections on `port` again."""
    start = time.monotonic()
    down_deadline = start + down_grace
    saw_down = False
    time.sleep(2.0)
    while time.monotonic() < down_deadline:
        try:
            with socket.create_connection((target, port), timeout=1.5):
                pass
            time.sleep(1.0)
        except OSError:
            saw_down = True
            break

    if not saw_down:
        time.sleep(3.0)

    deadline = start + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((target, port), timeout=3.0):
                # Allow sshd + rbus-broker a brief settle moment after port opens.
                time.sleep(2.0)
                return time.monotonic() - start
        except OSError:
            time.sleep(2.0)
    raise TimeoutError(f"target {target}:{port} did not come back within {timeout:.0f}s")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--target",
        required=True,
        help="Target RusticOS IPv4 or hostname (e.g. 192.168.1.36)",
    )
    ap.add_argument("--port", type=int, default=22, help="Target SSH port (default: 22)")
    ap.add_argument("--user", default="joe", help="Target SSH username (default: joe)")
    ap.add_argument("--password", default="joe", help="Target SSH password (default: joe)")
    ap.add_argument(
        "--version",
        default=None,
        help="Release version string (default: auto 4.1.0+<shortsha>)",
    )
    ap.add_argument(
        "--keys-dir",
        type=Path,
        default=ota_server.DEFAULT_KEYS_DIR,
        help=f"Persistent OTA keys dir (default: {ota_server.DEFAULT_KEYS_DIR})",
    )
    ap.add_argument(
        "--ota-port",
        type=int,
        default=ota_server.DEFAULT_OTA_PORT,
        help=f"Local HTTPS OTA server port (default: {ota_server.DEFAULT_OTA_PORT})",
    )
    ap.add_argument(
        "--bind",
        default="0.0.0.0",
        help="Local IPv4 to bind HTTPS OTA server (default: 0.0.0.0)",
    )
    ap.add_argument(
        "--lan-ip",
        default=None,
        help="Explicit host LAN IP advertised to target (default: route IP toward --target)",
    )
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory for built OTA repo (default: temporary directory)",
    )
    ap.add_argument(
        "--kernel",
        type=Path,
        default=None,
        help="Optional kernel ELF override (default: target/x86_64-unknown-none/release/rustic-os)",
    )
    ap.add_argument(
        "--bin",
        dest="bins",
        action="append",
        default=None,
        metavar="NAME=PATH",
        help="Optional explicit executable override(s) instead of auto-discovered target/native/*.elf",
    )
    ap.add_argument(
        "--include-drivers",
        action="store_true",
        help="Also build and push driver-domain.rpkg",
    )
    ap.add_argument(
        "--include-driver-kernel",
        action="store_true",
        help="Also build and push driver-domain-kernel.rpkg",
    )
    ap.add_argument(
        "--driver-domain-dir",
        type=Path,
        default=ota_server.DEFAULT_DRIVER_DOMAIN_DIR,
        help=f"Driver-domain artifacts dir (default: {ota_server.DEFAULT_DRIVER_DOMAIN_DIR})",
    )
    ap.add_argument(
        "--reboot",
        action="store_true",
        help="Reboot target after upgrade, wait for SSH reconnect, and run ota status & ota confirm",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Build + verify the signed OTA repo and print exact steps without connecting over SSH",
    )
    ap.add_argument(
        "--ssh-timeout",
        type=float,
        default=180.0,
        help="Per-command SSH timeout in seconds (default: 180)",
    )
    ap.add_argument(
        "--reboot-timeout",
        type=float,
        default=120.0,
        help="Reboot reconnect timeout in seconds (default: 120)",
    )
    return ap


def push_ota(
    args: argparse.Namespace,
    *,
    bins_override: Sequence[tuple[str, Path | str]] | None = None,
) -> dict:
    """Build & verify OTA repo, optionally serve and execute SSH push plan."""
    version = args.version or default_version(ROOT)
    serve_ip = args.lan_ip or detect_route_ip(args.target, bind_ip=args.bind, port=args.port)
    key_bundle = ota_server.init_ota_keys(
        args.keys_dir,
        bind_ip=serve_ip,
    )

    if bins_override is not None:
        bin_specs: Sequence[tuple[str, Path | str]] | None = bins_override
    elif args.bins is not None:
        bin_specs = [ota_server._parse_kv_spec(item, "--bin") for item in args.bins]
    else:
        bin_specs = None

    plan = build_push_plan(
        serve_ip=serve_ip,
        ota_port=args.ota_port,
        include_drivers=args.include_drivers,
        include_driver_kernel=args.include_driver_kernel,
        reboot=args.reboot,
    )

    tmp_ctx = (
        None
        if args.out_dir is not None
        else tempfile.TemporaryDirectory(prefix="rustic-push-ota-")
    )
    try:
        repo_dir = Path(args.out_dir).resolve() if args.out_dir is not None else Path(tmp_ctx.name)
        release = ota_server.build_release_repo(
            repo_dir,
            version,
            seed_file=key_bundle["seed_path"],
            kernel=args.kernel,
            bins=bin_specs,
            include_drivers=args.include_drivers,
            include_driver_kernel=args.include_driver_kernel,
            driver_domain_dir=args.driver_domain_dir,
            url_prefix="/repo",
        )

        print(f"[push_ota] built & verified OTA repo v{version} in {repo_dir}")
        for name, meta in release["packages"].items():
            info = meta["rpkg_info"]
            print(
                f"  - {name}: {info['size_bytes']} B "
                f"(sha256={info['archive_sha256'][:16]}...)"
            )
        print(
            f"[push_ota] HTTPS endpoint: https://{ota_server.DEFAULT_OTA_HOSTNAME}:{args.ota_port}"
            f"/repo/index.sig (advertised IP={serve_ip})"
        )
        print(f"[push_ota] target: {args.user}@{args.target}:{args.port}")

        if args.dry_run:
            print("[push_ota] DRY RUN — SSH steps that would execute:")
            for step in plan["pre_reboot"]:
                print(f"  ssh> {step}")
            if args.reboot:
                print(f"  wait> TCP {args.target}:{args.port} reboot reconnect")
            for step in plan["post_reboot"]:
                print(f"  ssh> {step}")
            return {
                "dry_run": True,
                "version": version,
                "serve_ip": serve_ip,
                "keys": key_bundle,
                "release": release,
                "plan": plan,
            }

        results: list[dict] = []
        with ota_server.OtaHttpsServer(
            repo_dir,
            key_bundle["cert_pem"],
            key_bundle["key_pem"],
            bind_host=args.bind,
            port=args.ota_port,
            url_prefix="/repo",
        ) as srv:
            print(f"[push_ota] TLS 1.3 OTA server listening on {args.bind}:{srv.port}", flush=True)
            for cmd in plan["pre_reboot"]:
                print(f"[push_ota] ssh> {cmd}", flush=True)
                rc, out = run_ssh_command(
                    args.target,
                    args.port,
                    args.user,
                    args.password,
                    cmd,
                    timeout=args.ssh_timeout,
                )
                print(out, end="" if out.endswith("\n") else "\n", flush=True)
                results.append({"cmd": cmd, "returncode": rc, "output": out})
                # `reboot` may drop the SSH session cleanly with rc 255.
                if cmd != "reboot" and rc != 0:
                    raise RuntimeError(f"remote command failed (rc={rc}): {cmd}")

        if args.reboot:
            print(
                f"[push_ota] waiting for {args.target}:{args.port} to reboot...",
                flush=True,
            )
            elapsed = wait_for_ssh_reboot(
                args.target,
                args.port,
                timeout=args.reboot_timeout,
            )
            print(f"[push_ota] target back online after {elapsed:.1f}s", flush=True)
            for cmd in plan["post_reboot"]:
                print(f"[push_ota] ssh> {cmd}", flush=True)
                rc, out = run_ssh_command(
                    args.target,
                    args.port,
                    args.user,
                    args.password,
                    cmd,
                    timeout=args.ssh_timeout,
                )
                print(out, end="" if out.endswith("\n") else "\n", flush=True)
                results.append({"cmd": cmd, "returncode": rc, "output": out})
                if rc != 0:
                    raise RuntimeError(f"post-reboot command failed (rc={rc}): {cmd}")

        return {
            "dry_run": False,
            "version": version,
            "serve_ip": serve_ip,
            "keys": key_bundle,
            "release": release,
            "plan": plan,
            "results": results,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    push_ota(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
