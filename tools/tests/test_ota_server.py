# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for M89 `tools/ota_server.py`: Ed25519 OTA repo building,
`rustic-mkfs pkg-verify` verification, self-signed TLS 1.3 cert/DER export,
and localhost HTTPS serving of `index.sig` and `sys-update.rpkg`.
"""
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import ota_server  # noqa: E402
import rustic_pkg_sdk  # noqa: E402
from boot_support import vfs_runner  # noqa: E402


def _https_get(
    port: int,
    path: str,
    ca_der: bytes,
    *,
    server_hostname: str = ota_server.DEFAULT_OTA_HOSTNAME,
) -> tuple[str, dict[str, str], bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=ca_der)
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname=server_hostname) as tls:
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {server_hostname}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls.sendall(req)
            chunks = []
            while True:
                data = tls.recv(8192)
                if not data:
                    break
                chunks.append(data)
    wire = b"".join(chunks)
    head_raw, body = wire.split(b"\r\n\r\n", 1)
    lines = head_raw.decode("ascii").split("\r\n")
    status_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, headers, body


class OtaServerTests(unittest.TestCase):
    def test_build_ota_repo_verify_and_tls13_serve(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rustic-ota-m89-") as tmp:
            tmp_root = Path(tmp)
            repo_dir = tmp_root / "repo"

            # Synthetic ELF64 x86_64 kernel image + synthetic Ring-3 helper + extra config.
            fake_kernel = tmp_root / "kernel.elf"
            kernel_bytes = b"\x7fELF\x02\x01\x01\x00" + bytes(8) + b"\x02\x00\x3e\x00" + b"K" * 4096
            fake_kernel.write_bytes(kernel_bytes)

            fake_bin = tmp_root / "demo-tool.elf"
            fake_bin.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"B" * 256)

            extra_cfg = tmp_root / "release-notes.txt"
            extra_cfg.write_text("RusticOS 4.1.9 OTA\n", encoding="utf-8")

            res = ota_server.build_ota_repo(
                repo_dir,
                version="4.1.9",
                kernel=fake_kernel,
                bins=[("demo-tool.elf", fake_bin)],
                extra_files=[("/etc/release-notes.txt", extra_cfg)],
            )

            rpkg_path: Path = res["rpkg_path"]
            index_path: Path = res["index_path"]
            pubkey_path: Path = res["pubkey_path"]
            seed_path: Path | None = res["seed_path"]

            self.assertEqual(rpkg_path.name, "sys-update.rpkg")
            self.assertTrue(rpkg_path.is_file())
            self.assertTrue(index_path.is_file())
            self.assertTrue(pubkey_path.is_file())
            self.assertEqual(len(pubkey_path.read_bytes()), 32)
            self.assertIsNotNone(seed_path)
            assert seed_path is not None
            self.assertTrue(seed_path.is_file())
            self.assertEqual(os.stat(seed_path).st_mode & 0o777, 0o600)
            self.assertNotEqual(seed_path.read_text(encoding="utf-8").strip(), "89" * 32)

            # Second default build must generate a fresh distinct CSPRNG keypair.
            res2 = ota_server.build_ota_repo(tmp_root / "repo2", version="4.2.0")
            self.assertNotEqual(pubkey_path.read_bytes(), res2["pubkey_path"].read_bytes())

            # Explicit `--seed-file` deterministically reproduces the matching pubkey.
            res_from_file = ota_server.build_ota_repo(
                tmp_root / "repo3",
                version="4.2.1",
                seed_file=seed_path,
            )
            self.assertIsNone(res_from_file["seed_path"])
            self.assertEqual(pubkey_path.read_bytes(), res_from_file["pubkey_path"].read_bytes())

            # Explicitly run `rustic-mkfs pkg-verify` and assert exit code 0.
            mkfs = vfs_runner.ensure_mkfs(ROOT, env=rustic_pkg_sdk._cargo_env())
            verify = subprocess.run(
                [str(mkfs), "pkg-verify", str(rpkg_path), "--pubkey", str(pubkey_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("name=sys-update version=4.1.9", verify.stdout)

            # Inspect archive contents: kernel, /etc/rustic-version, /bin/demo-tool.elf, extra.
            info = rustic_pkg_sdk.inspect_rpkg(rpkg_path)
            self.assertEqual(info["name"], "sys-update")
            self.assertEqual(info["version"], "4.1.9")
            file_map = {f["path"]: f for f in info["files"]}
            self.assertIn("/boot/kernel.elf", file_map)
            self.assertEqual(file_map["/boot/kernel.elf"]["size_bytes"], len(kernel_bytes))
            self.assertIn("/etc/rustic-version", file_map)
            self.assertEqual(file_map["/etc/rustic-version"]["size_bytes"], len(b"4.1.9\n"))
            self.assertIn("/bin/demo-tool.elf", file_map)
            self.assertTrue(file_map["/bin/demo-tool.elf"]["executable"])
            self.assertIn("/etc/release-notes.txt", file_map)

            index_text = index_path.read_text(encoding="utf-8")
            self.assertIn("RUSTREPO1", index_text)
            self.assertIn("entry=sys-update|4.1.9|/repo/sys-update.rpkg|", index_text)

            # Generate self-signed TLS 1.3 cert + ota-ca.der and serve over localhost.
            tls_files = ota_server.generate_self_signed_tls(
                tmp_root / "tls",
                bind_ip="127.0.0.1",
                ca_der_out=repo_dir / "ota-ca.der",
            )
            ca_der = tls_files["ca_der"].read_bytes()
            self.assertGreater(len(ca_der), 100)

            with ota_server.OtaHttpsServer(
                repo_dir,
                tls_files["cert_pem"],
                tls_files["key_pem"],
                bind_host="127.0.0.1",
                port=0,
            ) as srv:
                self.assertGreater(srv.port, 0)

                # Fetch index.sig over TLS 1.3 with DNS SAN.
                st_idx, hdr_idx, body_idx = _https_get(
                    srv.port,
                    "/repo/index.sig",
                    ca_der,
                    server_hostname=ota_server.DEFAULT_OTA_HOSTNAME,
                )
                self.assertEqual(st_idx, "HTTP/1.1 200 OK")
                self.assertEqual(int(hdr_idx["content-length"]), len(body_idx))
                self.assertEqual(body_idx, index_path.read_bytes())

                # Fetch sys-update.rpkg over TLS 1.3 with IP SAN (`127.0.0.1`).
                st_pkg, hdr_pkg, body_pkg = _https_get(
                    srv.port,
                    "/repo/sys-update.rpkg",
                    ca_der,
                    server_hostname="127.0.0.1",
                )
                self.assertEqual(st_pkg, "HTTP/1.1 200 OK")
                self.assertEqual(int(hdr_pkg["content-length"]), len(body_pkg))
                self.assertEqual(body_pkg, rpkg_path.read_bytes())

                # Traversal, missing files, and private signing keys must return 404.
                st_miss, _, _ = _https_get(srv.port, "/repo/missing.rpkg", ca_der)
                self.assertEqual(st_miss, "HTTP/1.1 404 Not Found")
                st_trav, _, _ = _https_get(srv.port, "/repo/../tls/ota-server.key", ca_der)
                self.assertEqual(st_trav, "HTTP/1.1 404 Not Found")
                st_seed, _, _ = _https_get(srv.port, "/repo/.ota-signing.key", ca_der)
                self.assertEqual(st_seed, "HTTP/1.1 404 Not Found")

                # Verify copy-paste instructions mention key RusticOS OTA commands.
                help_text = ota_server.format_rusticos_commands(
                    serve_ip="10.0.2.2",
                    port=srv.port,
                    ca_der=tls_files["ca_der"],
                    pubkey_path=pubkey_path,
                )
                self.assertIn("net load-trust /etc/ssl/ota-ca.der rtc", help_text)
                self.assertIn("pkg check-update https://ota.rustic.local:", help_text)
                self.assertIn("pkg sys-upgrade https://ota.rustic.local:", help_text)


if __name__ == "__main__":
    unittest.main()
