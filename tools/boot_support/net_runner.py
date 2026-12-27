# SPDX-License-Identifier: Apache-2.0
"""Live `-smp 2` UEFI QEMU `mode=net` verifier: DNS, TLS 1.3, egress, guest-agent, and pkg."""
import json
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

import environment
from . import net_evidence, rbus_runner, shell_runner, vfs_runner

ROOT = environment.ROOT
SMP_CPUS = 2
SHELL_PROMPT = shell_runner.SHELL_PROMPT
DISK_SIZE_MIB = vfs_runner.DISK_SIZE_MIB
DISK_SIZE_BYTES = vfs_runner.DISK_SIZE_BYTES

# Offset added to wall-clock time for `/etc/ssl/epoch.txt`: 30 days in the future sits
# strictly inside `-days 3650` valid certs and strictly past `-days 1` expired certs on
# both OpenSSL 3.0 (Ubuntu 24.04 CI) and OpenSSL 3.5+.
TEST_EPOCH_OFFSET_SECS = 30 * 86400


def generate_ephemeral_signing_seed() -> str:
    """Generate a fresh per-run 32-byte CSPRNG Ed25519 signing seed (never a known dev key)."""
    return secrets.token_hex(32)

HELLO_BODY = "hello from rustic tls13 fixture\n"
ECDSA_BODY = "ecdsa-p256 tls13 ok\n"
RSA_BODY = "rsa-2048 tls13 ok\n"
AGENT_INITIAL_TASK = b"initial task pending\n"
AGENT_PLANNED_CONTENT = "planned by guest agent over tls13\n"
PKG_DEMO_VERSION_CONTENT = b"v2.0\n"

GUEST_AGENT_REL_PATH = "bin/guest-agent.elf"
WASM_RUN_REL_PATH = "bin/wasm-run.elf"
AGENT_TASK_REL_PATH = "work/agent/task.txt"
AGENT_TASK_GUEST_PATH = "/work/agent/task.txt"
PKG_DEMO_GUEST_PATH = "/opt/demo/version.txt"
WASM_DEMO_GUEST_PATH = "/opt/wasm/wasm-demo.wasm"
WASM_RESULT_GUEST_PATH = "/work/wasm/result.txt"
WASM_SPIN_REL_PATH = "work/wasm/spin.wasm"
WASM_SPIN_GUEST_PATH = "/work/wasm/spin.wasm"
WASM_RESULT_CONTENT = b"wasm-rbus-ok\n"

_PKG_INSTALL_SNAP_RE = re.compile(r"installed demo 2\.0 snapshot=([^\s]+) files=1")


def virtio_net_and_rng_args():
    """Modern VirtIO 1.0 Ethernet (`0x9`) + Entropy (`0xa`) PCI devices on QEMU SLiRP user net."""
    return [
        "-netdev",
        "user,id=net0,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3",
        "-device",
        "virtio-net-pci,netdev=net0,addr=0x9,disable-legacy=on,disable-modern=off,vectors=2",
        "-device",
        "virtio-rng-pci,addr=0xa,disable-legacy=on,disable-modern=off,vectors=0",
    ]


def _run_openssl(cwd, args):
    proc = subprocess.run(
        ["openssl", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {proc.stderr.strip()}")


def generate_test_pki(pki_dir):
    """Generate real Ed25519 X.509 v3 Root CA + valid/expired/wrong-name/untrusted leaves."""
    d = Path(pki_dir)
    d.mkdir(parents=True, exist_ok=True)

    (d / "ca.ext").write_text(
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    )
    (d / "valid.ext").write_text(
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "subjectAltName=DNS:fixture.rustic.test,DNS:model.rustic.test\n"
    )
    (d / "expired.ext").write_text(
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "subjectAltName=DNS:expired.rustic.test\n"
    )
    (d / "wrongname.ext").write_text(
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "subjectAltName=DNS:other.rustic.test\n"
    )
    (d / "untrusted.ext").write_text(
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "subjectAltName=DNS:untrusted.rustic.test\n"
    )
    (d / "ecdsa.ext").write_text(
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "subjectAltName=DNS:ecdsa.rustic.test\n"
    )
    (d / "rsa.ext").write_text(
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "subjectAltName=DNS:rsa.rustic.test\n"
    )

    # 1. Trusted Root CA (Ed25519, valid 3650 days — universal OpenSSL 3.0+ `-days` flag)
    _run_openssl(d, ["genpkey", "-algorithm", "ED25519", "-out", "ca.key"])
    _run_openssl(
        d, ["req", "-new", "-key", "ca.key", "-subj", "/CN=RusticOS Test Root CA", "-out", "ca.csr"]
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "ca.csr",
            "-signkey",
            "ca.key",
            "-set_serial",
            "0x1000",
            "-days",
            "3650",
            "-extfile",
            "ca.ext",
            "-extensions",
            "v3_ca",
            "-out",
            "ca.pem",
        ],
    )
    _run_openssl(d, ["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"])

    # 2. Shared Ed25519 leaf key + valid (3650d), expired (1d), and wrong-name (3650d) leaves
    _run_openssl(d, ["genpkey", "-algorithm", "ED25519", "-out", "leaf.key"])
    _run_openssl(
        d,
        [
            "req",
            "-new",
            "-key",
            "leaf.key",
            "-subj",
            "/CN=fixture.rustic.test",
            "-out",
            "leaf.csr",
        ],
    )
    for out_name, ext_file, serial, days in (
        ("valid.pem", "valid.ext", "0x1001", "3650"),
        ("expired.pem", "expired.ext", "0x1002", "1"),
        ("wrongname.pem", "wrongname.ext", "0x1003", "3650"),
    ):
        _run_openssl(
            d,
            [
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-set_serial",
                serial,
                "-days",
                days,
                "-extfile",
                ext_file,
                "-extensions",
                "v3_leaf",
                "-out",
                out_name,
            ],
        )

    # 3. Untrusted Rogue CA + leaf cert signed by Rogue CA
    _run_openssl(d, ["genpkey", "-algorithm", "ED25519", "-out", "rogue_ca.key"])
    _run_openssl(
        d,
        [
            "req",
            "-new",
            "-key",
            "rogue_ca.key",
            "-subj",
            "/CN=Untrusted Rogue CA",
            "-out",
            "rogue_ca.csr",
        ],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "rogue_ca.csr",
            "-signkey",
            "rogue_ca.key",
            "-set_serial",
            "0x2000",
            "-days",
            "3650",
            "-extfile",
            "ca.ext",
            "-extensions",
            "v3_ca",
            "-out",
            "rogue_ca.pem",
        ],
    )
    _run_openssl(d, ["genpkey", "-algorithm", "ED25519", "-out", "rogue_leaf.key"])
    _run_openssl(
        d,
        [
            "req",
            "-new",
            "-key",
            "rogue_leaf.key",
            "-subj",
            "/CN=untrusted.rustic.test",
            "-out",
            "rogue_leaf.csr",
        ],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "rogue_leaf.csr",
            "-CA",
            "rogue_ca.pem",
            "-CAkey",
            "rogue_ca.key",
            "-set_serial",
            "0x2001",
            "-days",
            "3650",
            "-extfile",
            "untrusted.ext",
            "-extensions",
            "v3_leaf",
            "-out",
            "untrusted.pem",
        ],
    )

    # 4. Trusted ECDSA P-256 Root CA + leaf cert (M9.1)
    _run_openssl(
        d,
        ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", "ecdsa_ca.key"],
    )
    _run_openssl(
        d,
        ["req", "-new", "-key", "ecdsa_ca.key", "-subj", "/CN=RusticOS ECDSA P-256 Root CA", "-out", "ecdsa_ca.csr"],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "ecdsa_ca.csr",
            "-signkey",
            "ecdsa_ca.key",
            "-sha256",
            "-set_serial",
            "0x3000",
            "-days",
            "3650",
            "-extfile",
            "ca.ext",
            "-extensions",
            "v3_ca",
            "-out",
            "ecdsa_ca.pem",
        ],
    )
    _run_openssl(
        d,
        ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", "ecdsa_leaf.key"],
    )
    _run_openssl(
        d,
        ["req", "-new", "-key", "ecdsa_leaf.key", "-subj", "/CN=ecdsa.rustic.test", "-out", "ecdsa_leaf.csr"],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "ecdsa_leaf.csr",
            "-CA",
            "ecdsa_ca.pem",
            "-CAkey",
            "ecdsa_ca.key",
            "-sha256",
            "-set_serial",
            "0x3001",
            "-days",
            "3650",
            "-extfile",
            "ecdsa.ext",
            "-extensions",
            "v3_leaf",
            "-out",
            "ecdsa_leaf.pem",
        ],
    )

    # 5. Trusted RSA-2048 Root CA + leaf cert (M9.1)
    _run_openssl(
        d,
        ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "rsa_ca.key"],
    )
    _run_openssl(
        d,
        ["req", "-new", "-key", "rsa_ca.key", "-subj", "/CN=RusticOS RSA-2048 Root CA", "-out", "rsa_ca.csr"],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "rsa_ca.csr",
            "-signkey",
            "rsa_ca.key",
            "-sha256",
            "-set_serial",
            "0x4000",
            "-days",
            "3650",
            "-extfile",
            "ca.ext",
            "-extensions",
            "v3_ca",
            "-out",
            "rsa_ca.pem",
        ],
    )
    _run_openssl(
        d,
        ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "rsa_leaf.key"],
    )
    _run_openssl(
        d,
        ["req", "-new", "-key", "rsa_leaf.key", "-subj", "/CN=rsa.rustic.test", "-out", "rsa_leaf.csr"],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "rsa_leaf.csr",
            "-CA",
            "rsa_ca.pem",
            "-CAkey",
            "rsa_ca.key",
            "-sha256",
            "-set_serial",
            "0x4001",
            "-days",
            "3650",
            "-extfile",
            "rsa.ext",
            "-extensions",
            "v3_leaf",
            "-out",
            "rsa_leaf.pem",
        ],
    )

    # Combined multi-CA PEM bundle (Ed25519 + ECDSA P-256 + RSA-2048).
    (d / "ca-bundle.pem").write_text(
        (d / "ca.pem").read_text() + (d / "ecdsa_ca.pem").read_text() + (d / "rsa_ca.pem").read_text()
    )

    epoch_secs = int(time.time()) + TEST_EPOCH_OFFSET_SECS
    return {
        "ca_der": d / "ca.der",
        "ca_bundle_pem": d / "ca-bundle.pem",
        "valid_pem": d / "valid.pem",
        "expired_pem": d / "expired.pem",
        "wrongname_pem": d / "wrongname.pem",
        "untrusted_pem": d / "untrusted.pem",
        "ecdsa_pem": d / "ecdsa_leaf.pem",
        "ecdsa_key": d / "ecdsa_leaf.key",
        "rsa_pem": d / "rsa_leaf.pem",
        "rsa_key": d / "rsa_leaf.key",
        "leaf_key": d / "leaf.key",
        "rogue_leaf_key": d / "rogue_leaf.key",
        "epoch_secs": epoch_secs,
    }


def parse_dns_question(packet):
    """Parse one RFC 1035 DNS query packet and return `(tx_id, name, qtype, qclass, question)`."""
    if len(packet) < 12:
        raise ValueError("truncated DNS header")
    tx_id, _flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("DNS query has zero questions")
    pos = 12
    labels = []
    while True:
        if pos >= len(packet):
            raise ValueError("truncated DNS QNAME")
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if length & 0xC0 or pos + length > len(packet):
            raise ValueError("invalid DNS label")
        labels.append(packet[pos : pos + length].decode("ascii", errors="strict"))
        pos += length
    if pos + 4 > len(packet):
        raise ValueError("truncated DNS QTYPE/QCLASS")
    qtype, qclass = struct.unpack("!HH", packet[pos : pos + 4])
    question = packet[12 : pos + 4]
    return tx_id, ".".join(labels).lower(), qtype, qclass, question


def build_dns_response(query, a_records):
    """Build an RFC 1035 authoritative DNS response (`A` record or `NXDOMAIN`)."""
    tx_id, name, qtype, qclass, question = parse_dns_question(query)
    ip_str = a_records.get(name) if qtype == 1 and qclass == 1 else None
    if ip_str is not None:
        header = struct.pack("!HHHHHH", tx_id, 0x8580, 1, 1, 0, 0)
        answer = struct.pack("!HHHLH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip_str)
        return header + question + answer, name, ip_str
    header = struct.pack("!HHHHHH", tx_id, 0x8583, 1, 0, 0, 0)
    return header + question, name, None


class LocalDnsServer:
    """Authoritative local UDP DNS server bound to `127.0.0.1:<ephemeral_port>`."""

    def __init__(self, a_records):
        self.a_records = {k.lower(): v for k, v in a_records.items()}
        self.queries = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                reply, name, resolved = build_dns_response(data, self.a_records)
                self.queries.append((name, resolved))
                self._sock.sendto(reply, addr)
            except Exception:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class LocalNtpServer:
    """Authoritative local RFC 4330 UDP SNTPv4 server bound to `127.0.0.1:<ephemeral_port>`."""

    NTP_UNIX_EPOCH_DELTA = 2_208_988_800

    def __init__(self, unix_secs):
        self.unix_secs = int(unix_secs)
        self.queries = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(512)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) < 48:
                continue
            # RFC 4330 SNTPv4 Server reply (LI=0, VN=4, Mode=4 -> 0x24), stratum=1.
            reply = bytearray(48)
            reply[0] = 0x24
            reply[1] = 1
            reply[12:16] = b"LOCL"
            # Echo client's Transmit Timestamp (40..48) into Originate Timestamp (24..32).
            reply[24:32] = data[40:48]
            ntp_secs = self.unix_secs + self.NTP_UNIX_EPOCH_DELTA
            ntp_frac = 0x8000_0000  # 0.500000000s
            ts = struct.pack("!II", ntp_secs, ntp_frac)
            reply[16:24] = ts
            reply[32:40] = ts
            reply[40:48] = ts
            self.queries += 1
            try:
                self._sock.sendto(bytes(reply), addr)
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def _read_http_request(tls_sock):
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
    method, path = parts[0], parts[1]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    content_length = int(headers.get("content-length", "0"))
    body = bytearray(raw[header_end + 4 :])
    while len(body) < content_length:
        chunk = tls_sock.recv(4096)
        if not chunk:
            break
        body.extend(chunk)
    return method, path, headers, bytes(body[:content_length])


class LocalHttpsServer:
    """Local OpenSSL 3.x TLS 1.3 HTTPS server bound to `127.0.0.1:<ephemeral_port>`."""

    def __init__(self, cert_pem, key_pem, handler):
        self._handler = handler
        self.requests = []
        self.handshake_errors = 0
        self._stop = threading.Event()
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(5.0)
                try:
                    tls = self._ctx.wrap_socket(conn, server_side=True)
                except Exception:
                    self.handshake_errors += 1
                    conn.close()
                    continue
                with tls:
                    req = _read_http_request(tls)
                    if req is None:
                        continue
                    method, path, headers, body = req
                    self.requests.append((method, path, body.decode("utf-8", errors="replace")))
                    status_line, extra_headers, resp_body = self._handler(
                        method, path, headers, body
                    )
                    head_lines = [
                        f"HTTP/1.1 {status_line}",
                        f"Content-Length: {len(resp_body)}",
                        "Connection: close",
                        *extra_headers,
                    ]
                    wire = ("\r\n".join(head_lines) + "\r\n\r\n").encode("ascii") + resp_body
                    tls.sendall(wire)
            except Exception:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class LocalNtpServer:
    """Authoritative local RFC 4330 UDP SNTPv4 server bound to `127.0.0.1:<ephemeral_port>`."""

    NTP_UNIX_EPOCH_DELTA = 2_208_988_800

    def __init__(self, unix_secs):
        self.unix_secs = int(unix_secs)
        self.queries = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(512)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) < 48:
                continue
            # RFC 4330 SNTPv4 Server reply (LI=0, VN=4, Mode=4 -> 0x24), stratum=1.
            reply = bytearray(48)
            reply[0] = 0x24
            reply[1] = 1
            reply[12:16] = b"LOCL"
            # Echo client's Transmit Timestamp (40..48) into Originate Timestamp (24..32).
            reply[24:32] = data[40:48]
            ntp_secs = self.unix_secs + self.NTP_UNIX_EPOCH_DELTA
            ntp_frac = 0x8000_0000  # 0.500000000s
            ts = struct.pack("!II", ntp_secs, ntp_frac)
            reply[16:24] = ts
            reply[32:40] = ts
            reply[40:48] = ts
            self.queries += 1
            try:
                self._sock.sendto(bytes(reply), addr)
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def _build_repo_fixtures(mkfs_bin, work_dir, *, seed_hex=None):
    """Build Ed25519-signed `sys-update.rpkg`, signed `index.sig`, and tampered `tampered.sig`."""
    signing_seed = seed_hex or generate_ephemeral_signing_seed()
    work = Path(work_dir)
    rel_src = work / "release.txt"
    rel_src.write_bytes(b"RusticOS 0.2.0-slotB\n")
    sys_rpkg = work / "sys-update.rpkg"
    subprocess.run(
        [
            str(mkfs_bin),
            "pkg-sign",
            str(sys_rpkg),
            "--seed-hex",
            signing_seed,
            "--name",
            "sys-update",
            "--version",
            "0.2.0",
            "--file",
            f"/etc/sys/release.txt={rel_src}",
        ],
        check=True,
    )
    repo_index = work / "index.sig"
    subprocess.run(
        [
            str(mkfs_bin),
            "repo-sign",
            str(repo_index),
            "--seed-hex",
            signing_seed,
            "--channel",
            "stable",
            "--entry",
            f"sys-update|0.2.0|/repo/sys-update.rpkg|{sys_rpkg}",
        ],
        check=True,
    )
    index_bytes = repo_index.read_bytes()
    # Flip 1 hex digit inside the trailing signature line to prove tampered index rejection.
    tampered = bytearray(index_bytes)
    flip_idx = len(tampered) - 2
    tampered[flip_idx] = ord("0") if tampered[flip_idx] != ord("0") else ord("1")
    return {
        "rpkg": sys_rpkg.read_bytes(),
        "index": index_bytes,
        "tampered": bytes(tampered),
    }


def _make_valid_fixture_handler(repo_fixtures=None):
    def handler(method, path, headers, body):
        if repo_fixtures is not None and method == "GET":
            if path == "/repo/index.sig":
                return "200 OK", ["Content-Type: text/plain"], repo_fixtures["index"]
            if path == "/repo/tampered.sig":
                return "200 OK", ["Content-Type: text/plain"], repo_fixtures["tampered"]
            if path == "/repo/sys-update.rpkg":
                return "200 OK", ["Content-Type: application/octet-stream"], repo_fixtures["rpkg"]
        return _valid_fixture_handler(method, path, headers, body)

    return handler


def _valid_fixture_handler(method, path, _headers, body):
    if method == "GET" and path == "/hello":
        return "200 OK", ["Content-Type: text/plain"], HELLO_BODY.encode("utf-8")
    if method == "GET" and path == "/redirect-evil":
        return (
            "302 Found",
            ["Location: https://evil.rustic.test/steal"],
            b"",
        )
    if method == "POST" and path == "/v1/plan":
        try:
            req_json = json.loads(body.decode("utf-8"))
        except Exception:
            req_json = {}
        target = req_json.get("file", AGENT_TASK_GUEST_PATH)
        plan = json.dumps(
            {
                "action": "vfs.write",
                "path": target,
                "content": AGENT_PLANNED_CONTENT,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return "200 OK", ["Content-Type: application/json"], plan
    return "404 Not Found", ["Content-Type: text/plain"], b"not found\n"


def _rejected_cert_handler(_method, _path, _headers, _body):
    return "200 OK", ["Content-Type: text/plain"], b"should-never-be-accepted\n"


def _ecdsa_fixture_handler(method, path, _headers, _body):
    if method == "GET" and path == "/hello":
        return "200 OK", ["Content-Type: text/plain"], ECDSA_BODY.encode("utf-8")
    return "404 Not Found", ["Content-Type: text/plain"], b"not found\n"


def _rsa_fixture_handler(method, path, _headers, _body):
    if method == "GET" and path == "/hello":
        return "200 OK", ["Content-Type: text/plain"], RSA_BODY.encode("utf-8")
    return "404 Not Found", ["Content-Type: text/plain"], b"not found\n"


def tamper_rpkg_signature(rpkg_bytes):
    """Flip 1 bit in the Ed25519 signature field of a canonical `RUSTPKG1` archive."""
    if len(rpkg_bytes) < 12 + 2 + 2 + 32 + 4 + 32 + 64 or rpkg_bytes[:8] != b"RUSTPKG1":
        raise ValueError("invalid RUSTPKG1 archive")
    pos = 12
    name_len = struct.unpack_from("<H", rpkg_bytes, pos)[0]
    pos += 2 + name_len
    ver_len = struct.unpack_from("<H", rpkg_bytes, pos)[0]
    pos += 2 + ver_len
    # Skip signer_pubkey (32) + file_count (4) + payload_sha256 (32) to reach signature[0].
    sig_offset = pos + 32 + 4 + 32
    if sig_offset + 64 > len(rpkg_bytes):
        raise ValueError("truncated RUSTPKG1 signature")
    mutated = bytearray(rpkg_bytes)
    mutated[sig_offset] ^= 0x01
    return bytes(mutated)


def _uleb(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            return bytes(out)


def _wasm_section(sec_id, payload):
    return bytes([sec_id]) + _uleb(len(payload)) + payload


def _wasm_str(s):
    raw = s.encode("utf-8")
    return _uleb(len(raw)) + raw


def build_wasi_demo_wasm():
    """Build a real WebAssembly 1.0 + WASI module verifying stdout, traversal denial, and RBus file write."""
    types = (
        bytes([4])
        + bytes([0x60, 4, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7F])
        + bytes([0x60, 9, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7E, 0x7E, 0x7F, 0x7F, 1, 0x7F])
        + bytes([0x60, 1, 0x7F, 0])
        + bytes([0x60, 0, 0])
    )
    imports = bytes([3])
    for name, ty in (("fd_write", 0), ("path_open", 1), ("proc_exit", 2)):
        imports += _wasm_str("wasi_snapshot_preview1") + _wasm_str(name) + bytes([0x00, ty])
    funcs = bytes([1, 3])
    mems = bytes([1, 0x00, 1])
    exports = (
        bytes([2])
        + _wasm_str("_start")
        + bytes([0x00, 3])
        + _wasm_str("memory")
        + bytes([0x02, 0])
    )
    # Page 0 static buffers & iovecs:
    #   0..33:   "Hello from WASI inside RusticOS!\n" (33 B)
    #   40..56:  "escape_denied=2\n" (16 B)
    #   64..77:  "../etc/shadow" (13 B)
    #   80..90:  "result.txt" (10 B)
    #   96..109: "wasm-rbus-ok\n" (13 B)
    #   128..136: iov0 { 0, 33 }
    #   136..144: iov1 { 40, 16 }
    #   144..152: iov2 { 96, 13 }
    #   160: scratch nwritten / opened_fd
    mem_init = bytearray(160)
    mem_init[0:33] = b"Hello from WASI inside RusticOS!\n"
    mem_init[40:56] = b"escape_denied=2\n"
    mem_init[64:77] = b"../etc/shadow"
    mem_init[80:90] = b"result.txt"
    mem_init[96:109] = WASM_RESULT_CONTENT
    struct.pack_into("<II", mem_init, 128, 0, 33)
    struct.pack_into("<II", mem_init, 136, 40, 16)
    struct.pack_into("<II", mem_init, 144, 96, len(WASM_RESULT_CONTENT))
    data_sec = bytes([1, 0x00, 0x41, 0, 0x0B]) + _uleb(len(mem_init)) + bytes(mem_init)

    # Signed LEB128 helpers for positive offsets >= 64
    def i32c(n):
        out = bytearray([0x41])
        while True:
            b = n & 0x7F
            n >>= 7
            if (n == 0 and (b & 0x40) == 0) or (n == -1 and (b & 0x40) != 0):
                out.append(b)
                return bytes(out)
            out.append(b | 0x80)

    body = bytearray([0x01, 0x01, 0x7F])  # 1 i32 local (local 0)
    # 1. fd_write(1, 128, 1, 160); drop
    body += i32c(1) + i32c(128) + i32c(1) + i32c(160) + bytes([0x10, 0, 0x1A])
    # 2. path_open(3, 0, 64, 13, 0, 2, 2, 0, 164) == 2 -> print "escape_denied=2\n"
    body += (
        i32c(3) + i32c(0) + i32c(64) + i32c(13) + i32c(0)
        + bytes([0x42, 2, 0x42, 2])
        + i32c(0) + i32c(164) + bytes([0x10, 1])
        + i32c(2) + bytes([0x46, 0x04, 0x40])
        + i32c(1) + i32c(136) + i32c(1) + i32c(160) + bytes([0x10, 0, 0x1A, 0x0B])
    )
    # 3. path_open(3, 0, 80, 10, 9 (CREAT|TRUNC), 64 (WRITE), 64, 0, 168) -> fd_write(fd, 144, 1, 160)
    body += (
        i32c(3) + i32c(0) + i32c(80) + i32c(10) + i32c(9)
        + bytes([0x42, 0xC0, 0x00, 0x42, 0xC0, 0x00])
        + i32c(0) + i32c(168) + bytes([0x10, 1, 0x22, 0, 0x45, 0x04, 0x40])
        + i32c(168) + bytes([0x28, 2, 0])
        + i32c(144) + i32c(1) + i32c(160) + bytes([0x10, 0, 0x1A, 0x0B])
    )
    # 4. proc_exit(local 0)
    body += bytes([0x20, 0, 0x10, 2, 0x0B])
    code = bytes([1]) + _uleb(len(body)) + bytes(body)
    return (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(1, types)
        + _wasm_section(2, imports)
        + _wasm_section(3, funcs)
        + _wasm_section(5, mems)
        + _wasm_section(7, exports)
        + _wasm_section(10, code)
        + _wasm_section(11, data_sec)
    )


def build_spin_wasm():
    """Build a minimal infinite-loop WebAssembly 1.0 module to verify deterministic fuel trapping."""
    types = bytes([1, 0x60, 0, 0])
    funcs = bytes([1, 0])
    exports = bytes([1]) + _wasm_str("_start") + bytes([0x00, 0])
    body = bytes([0x00, 0x03, 0x40, 0x0C, 0, 0x0B, 0x0B])
    code = bytes([1]) + _uleb(len(body)) + body
    return (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(1, types)
        + _wasm_section(3, funcs)
        + _wasm_section(7, exports)
        + _wasm_section(10, code)
    )


def prepare_net_disk(
    disk_path,
    mkfs_bin,
    guest_agent_elf,
    ca_der_path,
    epoch_secs,
    staging_dir,
    work_dir,
    ca_bundle_pem_path=None,
    wasm_run_elf=None,
    seed_hex=None,
):
    """Build signed & tampered packages, seed trust + guest-agent + wasm-run + workspace, and format disk."""
    signing_seed = seed_hex or generate_ephemeral_signing_seed()
    staging = Path(staging_dir)
    work = Path(work_dir)
    for rel in (
        GUEST_AGENT_REL_PATH,
        WASM_RUN_REL_PATH,
        AGENT_TASK_REL_PATH,
        WASM_SPIN_REL_PATH,
        "etc/ssl/ca.der",
        "etc/ssl/epoch.txt",
        "etc/pkg/trusted.pub",
        "packages/demo.rpkg",
    ):
        (staging / rel).parent.mkdir(parents=True, exist_ok=True)

    shutil.copyfile(guest_agent_elf, staging / GUEST_AGENT_REL_PATH)
    if wasm_run_elf is not None:
        shutil.copyfile(wasm_run_elf, staging / WASM_RUN_REL_PATH)
    (staging / AGENT_TASK_REL_PATH).write_bytes(AGENT_INITIAL_TASK)
    (staging / WASM_SPIN_REL_PATH).write_bytes(build_spin_wasm())
    shutil.copyfile(ca_der_path, staging / "etc/ssl/ca.der")
    if ca_bundle_pem_path is not None:
        shutil.copyfile(ca_bundle_pem_path, staging / "etc/ssl/ca-bundle.pem")
    (staging / "etc/ssl/epoch.txt").write_text(f"{epoch_secs}\n")

    # Generate 32-byte raw Ed25519 trusted public key and signed demo.rpkg + wasm-demo.rpkg via rustic-mkfs.
    subprocess.run(
        [
            str(mkfs_bin),
            "pubkey",
            "--seed-hex",
            signing_seed,
            "--out",
            str(staging / "etc/pkg/trusted.pub"),
        ],
        check=True,
    )
    payload_src = work / "version.txt"
    payload_src.write_bytes(PKG_DEMO_VERSION_CONTENT)
    demo_rpkg = staging / "packages/demo.rpkg"
    subprocess.run(
        [
            str(mkfs_bin),
            "pkg-sign",
            str(demo_rpkg),
            "--seed-hex",
            signing_seed,
            "--name",
            "demo",
            "--version",
            "2.0",
            "--file",
            f"{PKG_DEMO_GUEST_PATH}={payload_src}",
        ],
        check=True,
    )
    (staging / "packages/tampered.rpkg").write_bytes(tamper_rpkg_signature(demo_rpkg.read_bytes()))

    wasm_src = work / "wasm-demo.wasm"
    wasm_src.write_bytes(build_wasi_demo_wasm())
    wasm_rpkg = staging / "packages/wasm-demo.rpkg"
    subprocess.run(
        [
            str(mkfs_bin),
            "pkg-sign",
            str(wasm_rpkg),
            "--seed-hex",
            signing_seed,
            "--name",
            "wasm-demo",
            "--version",
            "1.0.0",
            "--file",
            f"{WASM_DEMO_GUEST_PATH}={wasm_src}",
        ],
        check=True,
    )

    subprocess.run(
        [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(DISK_SIZE_MIB)],
        check=True,
    )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging)],
        check=True,
    )


def verify_net_host_oracle(disk_path, mkfs_bin):
    """Independently verify disk integrity, persisted agent update, and package rollback."""
    fsck = subprocess.run(
        [str(mkfs_bin), "fsck", str(disk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if fsck.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs fsck failed (rc={fsck.returncode}): {fsck.stderr.strip()}"
        )

    task = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), AGENT_TASK_GUEST_PATH],
        capture_output=True,
        check=False,
    )
    if task.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs cat {AGENT_TASK_GUEST_PATH} failed: "
            f"{task.stderr.decode(errors='replace').strip()}"
        )
    expected_task = AGENT_PLANNED_CONTENT.encode("utf-8")
    if task.stdout != expected_task:
        raise RuntimeError(
            f"host oracle {AGENT_TASK_GUEST_PATH} mismatch: got {task.stdout!r}, "
            f"expected {expected_task!r}"
        )

    rolled = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), PKG_DEMO_GUEST_PATH],
        capture_output=True,
        check=False,
    )
    if rolled.returncode == 0:
        raise RuntimeError(
            f"host oracle expected {PKG_DEMO_GUEST_PATH} to be removed after rollback, "
            f"got {rolled.stdout!r}"
        )

    slots_cat = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), "/etc/sys/slots.meta"],
        capture_output=True,
        text=True,
        check=False,
    )
    if (
        slots_cat.returncode != 0
        or "active_slot=B" not in slots_cat.stdout
        or "active_version=0.2.0" not in slots_cat.stdout
        or "health_confirmed=1" not in slots_cat.stdout
    ):
        raise RuntimeError(
            f"host oracle /etc/sys/slots.meta mismatch (rc={slots_cat.returncode}): {slots_cat.stdout!r}"
        )
    rel_cat = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), "/etc/sys/release.txt"],
        capture_output=True,
        check=False,
    )
    if rel_cat.returncode != 0 or rel_cat.stdout != b"RusticOS 0.2.0-slotB\n":
        raise RuntimeError(
            f"host oracle /etc/sys/release.txt mismatch (rc={rel_cat.returncode}): {rel_cat.stdout!r}"
        )

    wasm_cat = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), WASM_RESULT_GUEST_PATH],
        capture_output=True,
        check=False,
    )
    if wasm_cat.returncode != 0 or wasm_cat.stdout != WASM_RESULT_CONTENT:
        raise RuntimeError(
            f"host oracle {WASM_RESULT_GUEST_PATH} mismatch (rc={wasm_cat.returncode}): {wasm_cat.stdout!r}"
        )

    return {
        "fsck_ok": True,
        "agent_task_persisted": True,
        "pkg_rolled_back_clean": True,
        "wasm_output_persisted": True,
        "ab_slot_b_confirmed": True,
        "agent_task_bytes": len(task.stdout),
    }


def execute_net_mission(shell, ports, epoch_secs, deadline):
    """Drive the full live M4.2 `mode=net` shell verification sequence."""
    checks = {}

    ps_out = shell.run_command("ps", deadline)
    for svc in net_evidence.REQUIRED_SERVICES:
        if svc not in ps_out:
            raise RuntimeError(f"missing {svc!r} in `ps` output:\n{ps_out}")

    # 0. Verify live RFC 2131 DHCPv4 lease acquired on startup via QEMU SLiRP.
    info_out = shell.run_command("net info", deadline)
    if "dhcp=1" not in info_out or "ip=10.0.2.15" not in info_out:
        raise RuntimeError(f"net info did not report active DHCPv4 lease:\n{info_out}")
    checks["dhcp_acquired"] = True

    # 1. Load Ed25519 trust anchor + epoch from RusticFS.
    trust_out = shell.run_command("net load-trust", deadline)
    if f"trust loaded epoch={epoch_secs}" not in trust_out:
        raise RuntimeError(f"net load-trust failed:\n{trust_out}")
    checks["trust_loaded"] = True

    # 2. Prove strict default-deny egress before any allow rule.
    deny_out = shell.run_command(
        f"net get fixture.rustic.test {ports['valid']} /hello 10.0.2.2", deadline
    )
    if "egress_denied" not in deny_out:
        raise RuntimeError(f"default-deny egress did not reject:\n{deny_out}")
    checks["default_deny_egress"] = True

    # 3. Allow UDP DNS to host SLiRP gateway (10.0.2.2) and verify A-record + NXDOMAIN.
    allow_dns = shell.run_command(f"net allow 10.0.2.2 udp {ports['dns']}", deadline)
    if "egress allowed" not in allow_dns:
        raise RuntimeError(f"net allow udp failed:\n{allow_dns}")

    dns_ok = shell.run_command(f"net dns fixture.rustic.test {ports['dns']}", deadline)
    if "fixture.rustic.test -> 10.0.2.2" not in dns_ok:
        raise RuntimeError(f"UDP DNS resolution failed:\n{dns_ok}")
    checks["dns_resolved"] = True

    dns_nx = shell.run_command(f"net dns nxdomain.rustic.test {ports['dns']}", deadline)
    if "dns_nxdomain" not in dns_nx:
        raise RuntimeError(f"UDP DNS NXDOMAIN not reported:\n{dns_nx}")
    checks["dns_nxdomain"] = True

    # 3b. Verify default-deny on RFC 4330 SNTPv4 UDP, then allow and sync live UTC time.
    ntp_deny = shell.run_command(f"net ntp 10.0.2.2 {ports['ntp']}", deadline)
    if "egress_denied" not in ntp_deny:
        raise RuntimeError(f"default-deny SNTP did not reject:\n{ntp_deny}")
    allow_ntp = shell.run_command(f"net allow 10.0.2.2 udp {ports['ntp']}", deadline)
    if "egress allowed" not in allow_ntp:
        raise RuntimeError(f"net allow ntp udp failed:\n{allow_ntp}")
    ntp_ok = shell.run_command(f"net ntp 10.0.2.2 {ports['ntp']}", deadline)
    if f"ntp unix={epoch_secs}." not in ntp_ok or "stratum=1" not in ntp_ok:
        raise RuntimeError(f"SNTPv4 sync failed:\n{ntp_ok}")
    checks["ntp_synced"] = True

    # 4. Allow HTTPS fixture, perform real TLS 1.3 GET 200, and verify blocked 302 redirect.
    allow_https = shell.run_command(
        f"net allow fixture.rustic.test https {ports['valid']}", deadline
    )
    if "egress allowed" not in allow_https:
        raise RuntimeError(f"net allow fixture https failed:\n{allow_https}")

    get_ok = shell.run_command(
        f"net get fixture.rustic.test {ports['valid']} /hello", deadline
    )
    if "status=200" not in get_ok or HELLO_BODY.strip() not in get_ok:
        raise RuntimeError(f"TLS 1.3 HTTPS GET /hello failed:\n{get_ok}")
    checks["https_get_ok"] = True

    redir_out = shell.run_command(
        f"net get fixture.rustic.test {ports['valid']} /redirect-evil", deadline
    )
    if "redirect_blocked" not in redir_out:
        raise RuntimeError(f"cross-origin redirect was not blocked:\n{redir_out}")
    checks["redirect_blocked"] = True

    # 5. Real TLS 1.3 certificate rejections: expired, hostname mismatch, untrusted CA.
    for host, port_key, expected_err in (
        ("expired.rustic.test", "expired", "cert_expired"),
        ("wrongname.rustic.test", "wrongname", "hostname_mismatch"),
        ("untrusted.rustic.test", "untrusted", "untrusted_ca"),
    ):
        allow_bad = shell.run_command(f"net allow {host} https {ports[port_key]}", deadline)
        if "egress allowed" not in allow_bad:
            raise RuntimeError(f"net allow {host} failed:\n{allow_bad}")
        bad_out = shell.run_command(
            f"net get {host} {ports[port_key]} /hello 10.0.2.2", deadline
        )
        if expected_err not in bad_out:
            raise RuntimeError(f"TLS rejection {expected_err!r} missing for {host}:\n{bad_out}")
        checks[expected_err] = True

    # 5b. Load multi-CA PEM bundle (Ed25519 + ECDSA P-256 + RSA-2048) using hardware CMOS/RTC
    # wall clock (`rtc`) and execute live Ring-3 TLS 1.3 GETs for ECDSA P-256 and RSA-2048.
    rtc_trust = shell.run_command("net load-trust /etc/ssl/ca-bundle.pem rtc", deadline)
    if "trust loaded epoch=" not in rtc_trust or "rtc=1" not in rtc_trust:
        raise RuntimeError(f"net load-trust multi-CA PEM + RTC failed:\n{rtc_trust}")
    checks["multi_ca_rtc_loaded"] = True

    for host, port_key, expected_body, check_key in (
        ("ecdsa.rustic.test", "ecdsa", ECDSA_BODY, "https_ecdsa_p256_ok"),
        ("rsa.rustic.test", "rsa", RSA_BODY, "https_rsa2048_ok"),
    ):
        allow_m9 = shell.run_command(f"net allow {host} https {ports[port_key]}", deadline)
        if "egress allowed" not in allow_m9:
            raise RuntimeError(f"net allow {host} failed:\n{allow_m9}")
        m9_out = shell.run_command(
            f"net get {host} {ports[port_key]} /hello 10.0.2.2", deadline
        )
        if "status=200" not in m9_out or expected_body.strip() not in m9_out:
            raise RuntimeError(f"TLS 1.3 HTTPS GET {host} failed:\n{m9_out}")
        checks[check_key] = True

    # 6. Live Ring-3 optional guest-native agent over scoped RBus grants + TLS 1.3 model plan.
    allow_model = shell.run_command(
        f"net allow model.rustic.test https {ports['valid']}", deadline
    )
    if "egress allowed" not in allow_model:
        raise RuntimeError(f"net allow model.rustic.test failed:\n{allow_model}")

    agent_cmd = (
        f"agent /{GUEST_AGENT_REL_PATH} provider_host=model.rustic.test "
        f"port={ports['valid']} workspace=/work/agent file={AGENT_TASK_GUEST_PATH} "
        f"max_steps=4 ip=10.0.2.2"
    )
    agent_out = shell.run_command(agent_cmd, deadline)
    if "GUEST_AGENT ok action=vfs.write" not in agent_out or "exited (code=0)" not in agent_out:
        raise RuntimeError(f"guest-agent execution failed:\n{agent_out}")
    checks["guest_agent_ok"] = True

    task_cat = shell.run_command(f"cat {AGENT_TASK_GUEST_PATH}", deadline)
    if AGENT_PLANNED_CONTENT.strip() not in task_cat:
        raise RuntimeError(f"guest-agent workspace update missing:\n{task_cat}")
    checks["agent_file_updated"] = True

    # 7. Signed atomic package install, tampered signature rejection, list, and AI-free rollback.
    tamper_out = shell.run_command("pkg install /packages/tampered.rpkg", deadline)
    if "invalid_signature" not in tamper_out:
        raise RuntimeError(f"tampered package was not rejected with invalid_signature:\n{tamper_out}")
    checks["pkg_tampered_rejected"] = True

    install_out = shell.run_command("pkg install /packages/demo.rpkg", deadline)
    match = _PKG_INSTALL_SNAP_RE.search(install_out)
    if match is None:
        raise RuntimeError(f"valid signed package install failed:\n{install_out}")
    snap_name = match.group(1)
    checks["pkg_installed"] = True
    checks["pkg_snapshot"] = snap_name

    ver_cat = shell.run_command(f"cat {PKG_DEMO_GUEST_PATH}", deadline)
    if "v2.0" not in ver_cat:
        raise RuntimeError(f"installed package file missing v2.0:\n{ver_cat}")

    list_out = shell.run_command("pkg list", deadline)
    if "demo" not in list_out or snap_name not in list_out:
        raise RuntimeError(f"pkg list missing installed receipt:\n{list_out}")
    checks["pkg_listed"] = True

    rb_out = shell.run_command(f"pkg rollback {snap_name}", deadline)
    if f"rolled back package snapshot '{snap_name}'" not in rb_out:
        raise RuntimeError(f"pkg rollback failed:\n{rb_out}")
    checks["pkg_rolled_back"] = True

    post_rb_cat = shell.run_command(f"cat {PKG_DEMO_GUEST_PATH}", deadline)
    if "v2.0" in post_rb_cat:
        raise RuntimeError(f"package file still present after rollback:\n{post_rb_cat}")
    checks["pkg_file_removed"] = True

    # 8. M18: Ed25519-signed HTTPS package repository + atomic A/B CoW upgrade/rollback/health-confirm.
    tampered_repo = shell.run_command(
        f"pkg repo-list fixture.rustic.test {ports['valid']} /repo/tampered.sig 10.0.2.2",
        deadline,
    )
    if "invalid_signature" not in tampered_repo:
        raise RuntimeError(f"M18 tampered repo index not rejected:\n{tampered_repo}")
    checks["m18_repo_tamper_rejected"] = True

    repo_list = shell.run_command(
        f"pkg repo-list fixture.rustic.test {ports['valid']} /repo/index.sig 10.0.2.2",
        deadline,
    )
    if "repo channel=stable" not in repo_list or "sys-update 0.2.0" not in repo_list:
        raise RuntimeError(f"M18 signed repo-list failed:\n{repo_list}")
    checks["m18_repo_listed"] = True

    fetch_out = shell.run_command(
        f"pkg fetch fixture.rustic.test {ports['valid']} /repo/index.sig sys-update 10.0.2.2",
        deadline,
    )
    if "fetched sys-update 0.2.0 -> /packages/sys-update.rpkg" not in fetch_out:
        raise RuntimeError(f"M18 signed HTTPS pkg fetch failed:\n{fetch_out}")
    checks["m18_pkg_fetched"] = True

    slots_init = shell.run_command("pkg slots", deadline)
    if "active=A" not in slots_init or "health=confirmed" not in slots_init:
        raise RuntimeError(f"M18 initial slots state invalid:\n{slots_init}")

    upg1 = shell.run_command("pkg upgrade /packages/sys-update.rpkg", deadline)
    if "upgraded slot=B version=0.2.0 health=pending" not in upg1:
        raise RuntimeError(f"M18 A->B upgrade failed:\n{upg1}")
    rel1 = shell.run_command("cat /etc/sys/release.txt", deadline)
    if "RusticOS 0.2.0-slotB" not in rel1:
        raise RuntimeError(f"M18 upgraded release file missing:\n{rel1}")

    slot_rb = shell.run_command("pkg slot-rollback", deadline)
    if "slot rolled back active=A version=0.1.0" not in slot_rb:
        raise RuntimeError(f"M18 A/B slot rollback failed:\n{slot_rb}")
    rel_gone = shell.run_command("cat /etc/sys/release.txt", deadline)
    if "RusticOS 0.2.0-slotB" in rel_gone:
        raise RuntimeError(f"M18 release file survived slot rollback:\n{rel_gone}")
    checks["m18_ab_rollback_ok"] = True

    upg2 = shell.run_command("pkg upgrade /packages/sys-update.rpkg", deadline)
    if "upgraded slot=B version=0.2.0 health=pending" not in upg2:
        raise RuntimeError(f"M18 second A->B upgrade failed:\n{upg2}")
    hc = shell.run_command("pkg health-confirm", deadline)
    if "health confirmed slot=B version=0.2.0" not in hc:
        raise RuntimeError(f"M18 health-confirm failed:\n{hc}")
    slots_final = shell.run_command("pkg slots", deadline)
    if "active=B" not in slots_final or "health=confirmed" not in slots_final:
        raise RuntimeError(f"M18 final confirmed slots state invalid:\n{slots_final}")
    checks["m18_ab_confirmed_ok"] = True

    # 9. M21: Install Ed25519-signed .wasm package, run inside WASI-over-RBus sandbox,
    #    verify traversal denial + scoped file write + deterministic fuel trap.
    wasm_inst = shell.run_command("pkg install /packages/wasm-demo.rpkg", deadline)
    if "installed wasm-demo 1.0.0" not in wasm_inst:
        raise RuntimeError(f"M21 signed wasm-demo package install failed:\n{wasm_inst}")
    checks["m21_wasm_pkg_installed"] = True

    wasm_out = shell.run_command(
        f"wasm run {WASM_DEMO_GUEST_PATH} --scope /work/wasm --write", deadline
    )
    if (
        "Hello from WASI inside RusticOS!" not in wasm_out
        or "escape_denied=2" not in wasm_out
        or f"WASM_RUN ok module={WASM_DEMO_GUEST_PATH} exit=0" not in wasm_out
    ):
        raise RuntimeError(f"M21 WASI-over-RBus execution failed:\n{wasm_out}")
    checks["m21_wasm_wasi_ok"] = True

    wasm_file = shell.run_command(f"cat {WASM_RESULT_GUEST_PATH}", deadline)
    if "wasm-rbus-ok" not in wasm_file:
        raise RuntimeError(f"M21 WASI scoped file write missing:\n{wasm_file}")
    checks["m21_wasm_file_written"] = True

    spin_out = shell.run_command(
        f"wasm run {WASM_SPIN_GUEST_PATH} --scope /work/wasm --fuel 500", deadline
    )
    if f"WASM_RUN trap module={WASM_SPIN_GUEST_PATH} reason=out_of_fuel" not in spin_out:
        raise RuntimeError(f"M21 WASM fuel trap failed:\n{spin_out}")
    checks["m21_wasm_fuel_trapped"] = True

    clear_out = shell.run_command("net clear", deadline)
    if "egress cleared" not in clear_out:
        raise RuntimeError(f"net clear failed:\n{clear_out}")
    checks["egress_cleared"] = True

    shell.finish_and_exit(deadline)
    return checks


def run(
    image,
    timeout,
    *,
    classify,
    guest_memory,
    memory=None,
    mkfs_bin=None,
    guest_agent_elf=None,
):
    from .scenarios import records

    image = Path(image).resolve()
    directory = image.parent
    metadata_path = directory / "image.json"
    if not metadata_path.is_file():
        raise RuntimeError(f"no image metadata beside {image}")
    metadata = json.loads(metadata_path.read_text())
    if environment.digest(image) != metadata["image_sha256"]:
        raise RuntimeError("image changed since construction")

    mkfs_path = Path(mkfs_bin) if mkfs_bin is not None else vfs_runner.ensure_mkfs(ROOT)
    agent_path = (
        Path(guest_agent_elf)
        if guest_agent_elf is not None
        else shell_runner.locate_standalone_elf("guest-agent", ROOT)
    )
    wasm_run_path = shell_runner.locate_standalone_elf("wasm-run", ROOT)

    config = environment.CONFIG
    memory = memory or guest_memory(metadata)
    serial_path = directory / "serial.log"
    serial_path.write_text("")
    started = time.monotonic()
    deadline = started + timeout
    timed_out = False
    serial = ""
    net_checks = None
    mission_error = None
    oracle = None
    oracle_error = None
    allocated_bytes = 0
    returncode = -1
    server_summary = {}

    with tempfile.TemporaryDirectory(prefix="rustic-net-") as temporary:
        temp_root = Path(temporary)
        variables = temp_root / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", variables)

        pki = generate_test_pki(temp_root / "pki")
        dns_srv = LocalDnsServer(
            {
                "fixture.rustic.test": "10.0.2.2",
                "model.rustic.test": "10.0.2.2",
            }
        )
        pkg_work = temp_root / "pkg-work"
        pkg_work.mkdir(parents=True, exist_ok=True)
        signing_seed_hex = generate_ephemeral_signing_seed()
        repo_fixtures = _build_repo_fixtures(mkfs_path, pkg_work, seed_hex=signing_seed_hex)

        ntp_srv = LocalNtpServer(pki["epoch_secs"])
        valid_srv = LocalHttpsServer(
            pki["valid_pem"], pki["leaf_key"], _make_valid_fixture_handler(repo_fixtures)
        )
        expired_srv = LocalHttpsServer(
            pki["expired_pem"], pki["leaf_key"], _rejected_cert_handler
        )
        wrongname_srv = LocalHttpsServer(
            pki["wrongname_pem"], pki["leaf_key"], _rejected_cert_handler
        )
        untrusted_srv = LocalHttpsServer(
            pki["untrusted_pem"], pki["rogue_leaf_key"], _rejected_cert_handler
        )
        ecdsa_srv = LocalHttpsServer(
            pki["ecdsa_pem"], pki["ecdsa_key"], _ecdsa_fixture_handler
        )
        rsa_srv = LocalHttpsServer(
            pki["rsa_pem"], pki["rsa_key"], _rsa_fixture_handler
        )
        servers = (
            dns_srv,
            ntp_srv,
            valid_srv,
            expired_srv,
            wrongname_srv,
            untrusted_srv,
            ecdsa_srv,
            rsa_srv,
        )

        try:
            ports = {
                "dns": dns_srv.port,
                "ntp": ntp_srv.port,
                "valid": valid_srv.port,
                "expired": expired_srv.port,
                "wrongname": wrongname_srv.port,
                "untrusted": untrusted_srv.port,
                "ecdsa": ecdsa_srv.port,
                "rsa": rsa_srv.port,
            }

            disk = temp_root / "rusticfs-net.raw"
            staging = temp_root / "seed"
            prepare_net_disk(
                disk,
                mkfs_path,
                agent_path,
                pki["ca_der"],
                pki["epoch_secs"],
                staging,
                pkg_work,
                ca_bundle_pem_path=pki["ca_bundle_pem"],
                wasm_run_elf=wasm_run_path,
                seed_hex=signing_seed_hex,
            )

            command = (
                [
                    "qemu-system-x86_64",
                    "-machine",
                    config["machine"],
                    "-accel",
                    config["accelerator"],
                    "-cpu",
                    config["cpu"],
                    "-smp",
                    str(SMP_CPUS),
                    "-m",
                    f"{memory}M",
                    "-drive",
                    "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                    "-drive",
                    f"if=pflash,format=raw,file={variables}",
                    "-drive",
                    f"if=virtio,format=raw,readonly=on,file={image}",
                    "-device",
                    "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    "-display",
                    "none",
                    "-serial",
                    "stdio",
                    "-monitor",
                    "none",
                    "-no-reboot",
                ]
                + vfs_runner.virtio_storage_args(disk)
                + virtio_net_and_rng_args()
            )

            with (directory / "qemu.log").open("w") as log:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=log,
                )
                shell = rbus_runner.SerialShellDriver(process.stdin, process.stdout.fileno())
                try:
                    shell.wait_for(SHELL_PROMPT, deadline)
                    net_checks = execute_net_mission(shell, ports, pki["epoch_secs"], deadline)
                    returncode = process.wait(timeout=max(0.5, deadline - time.monotonic()))
                except TimeoutError as err:
                    timed_out = True
                    mission_error = str(err)
                    process.kill()
                    returncode = process.wait()
                except subprocess.TimeoutExpired:
                    timed_out = True
                    mission_error = "QEMU did not exit before timeout"
                    process.kill()
                    returncode = process.wait()
                except Exception as err:
                    mission_error = str(err)
                    process.kill()
                    returncode = process.wait()
                finally:
                    for stream in (process.stdin, process.stdout):
                        if stream is not None:
                            try:
                                stream.close()
                            except OSError:
                                pass
                    if process.poll() is None:
                        process.kill()
                        process.wait()

            server_summary = {
                "dns_queries": list(dns_srv.queries),
                "ntp_queries": ntp_srv.queries,
                "valid_https_requests": [(m, p) for m, p, _ in valid_srv.requests],
                "ecdsa_https_requests": [(m, p) for m, p, _ in ecdsa_srv.requests],
                "rsa_https_requests": [(m, p) for m, p, _ in rsa_srv.requests],
                "expired_requests_served": len(expired_srv.requests),
                "wrongname_requests_served": len(wrongname_srv.requests),
                "untrusted_requests_served": len(untrusted_srv.requests),
            }
        finally:
            for srv in servers:
                srv.close()

        allocated_bytes = disk.stat().st_blocks * 512
        serial = shell.transcript()
        outcome = classify(returncode, timed_out, serial, metadata["build_id"])
        bad_certs_never_served_http = (
            server_summary.get("expired_requests_served", 1) == 0
            and server_summary.get("wrongname_requests_served", 1) == 0
            and server_summary.get("untrusted_requests_served", 1) == 0
        )
        if (
            outcome == "success"
            and returncode == 33
            and mission_error is None
            and bad_certs_never_served_http
            and net_evidence.verify_net_evidence(net_checks)
            and net_evidence.verified(serial, records)
        ):
            try:
                oracle = verify_net_host_oracle(disk, mkfs_path)
            except Exception as err:
                oracle_error = str(err)
                outcome = "unexpected"
        elif outcome == "success":
            outcome = "unexpected"

    serial_path.write_text(serial)
    host_verified = bool(
        oracle is not None
        and mission_error is None
        and oracle_error is None
        and net_evidence.verify_net_evidence(net_checks)
        and net_evidence.verified(serial, records)
    )
    evidence = {
        "logical_bytes": DISK_SIZE_BYTES,
        "allocated_bytes": allocated_bytes,
        "host_fsck_ok": bool(oracle and oracle["fsck_ok"]),
        "agent_task_persisted": bool(oracle and oracle["agent_task_persisted"]),
        "pkg_rolled_back_clean": bool(oracle and oracle["pkg_rolled_back_clean"]),
        "net_checks": net_checks,
        "servers": server_summary,
        "host_verified": host_verified,
        "mission_error": mission_error,
        "oracle_error": oracle_error,
    }
    (directory / "net.json").write_text(json.dumps(evidence, indent=2) + "\n")
    result = {
        "outcome": outcome,
        "returncode": returncode,
        "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "timeout_seconds": timeout,
        "command": command,
        "build_id": metadata["build_id"],
        "image_sha256": metadata["image_sha256"],
        "memory_mib": memory,
        "net": evidence,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{metadata['mode']}: {outcome} ({result['elapsed_seconds']}s)", flush=True)
    return result
