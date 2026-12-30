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

    def test_init_ota_keys_persists_reuses_and_force_rotates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rustic-ota-keys-") as tmp:
            keys_dir = Path(tmp) / "ota-keys"
            first = ota_server.init_ota_keys(
                keys_dir,
                bind_ip="192.168.1.99",
                extra_ips=("10.10.0.5",),
            )
            self.assertFalse(first["reused"])
            self.assertTrue(first["seed_path"].is_file())
            self.assertTrue(first["pubkey_path"].is_file())
            self.assertTrue(first["ca_pem"].is_file())
            self.assertTrue(first["ca_der"].is_file())
            self.assertTrue(first["cert_pem"].is_file())
            self.assertTrue(first["key_pem"].is_file())
            first_pub = first["pubkey_path"].read_bytes()
            first_ca = first["ca_der"].read_bytes()
            self.assertEqual(len(first_pub), 32)
            self.assertEqual(os.stat(first["seed_path"]).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(first["key_pem"]).st_mode & 0o777, 0o600)
            ca_pem_text = first["ca_pem"].read_text(encoding="utf-8")
            self.assertIn("-----BEGIN CERTIFICATE-----", ca_pem_text)
            self.assertNotIn("PRIVATE KEY", ca_pem_text)

            # Second call without --force must reuse exact Ed25519 keypair and TLS cert.
            second = ota_server.init_ota_keys(keys_dir, bind_ip="192.168.1.99")
            self.assertTrue(second["reused"])
            self.assertEqual(first_pub, second["pubkey_path"].read_bytes())
            self.assertEqual(first_ca, second["ca_der"].read_bytes())

            # Calling with --force must generate a brand-new Ed25519 keypair.
            rotated = ota_server.init_ota_keys(keys_dir, bind_ip="192.168.1.99", force=True)
            self.assertFalse(rotated["reused"])
            self.assertNotEqual(first_pub, rotated["pubkey_path"].read_bytes())
            self.assertNotEqual(first_ca, rotated["ca_der"].read_bytes())

    def test_build_release_repo_multi_package_and_github_prefix(self) -> None:
        import json

        with tempfile.TemporaryDirectory(prefix="rustic-ota-release-") as tmp:
            tmp_root = Path(tmp)
            keys_dir = tmp_root / "ota-keys"
            dd_dir = tmp_root / "driver-domain"
            dd_dir.mkdir()

            fake_kernel = tmp_root / "rustic-os"
            fake_kernel.write_bytes(
                b"\x7fELF\x02\x01\x01\x00" + bytes(8) + b"\x02\x00\x3e\x00" + b"K" * 2048
            )
            fake_store = tmp_root / "store.elf"
            fake_store.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"S" * 512)
            fake_ld = tmp_root / "ld-rustic.so"
            fake_ld.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"L" * 256)

            (dd_dir / "initramfs.cpio.gz").write_bytes(b"\x1f\x8b" + b"I" * 1024)
            (dd_dir / "manifest.json").write_text('{"kernel":"7.0.0"}\n', encoding="utf-8")
            (dd_dir / "driver-domain.rpkg").write_bytes(b"DD-META\n")
            (dd_dir / "bzImage").write_bytes(b"MZ" + b"Z" * 1024)

            repo_dir = tmp_root / "gh-release"
            res = ota_server.build_release_repo(
                repo_dir,
                "4.2.0",
                keys_dir=keys_dir,
                kernel=fake_kernel,
                bins=[("/bin/store.elf", fake_store), ("/lib/ld-rustic.so", fake_ld)],
                include_drivers=True,
                include_driver_kernel=True,
                driver_domain_dir=dd_dir,
                github_release=True,
            )

            self.assertEqual(res["url_prefix"], ota_server.GITHUB_RELEASE_URL_PREFIX)
            self.assertEqual(
                set(res["packages"].keys()),
                {"sys-update", "driver-domain", "driver-domain-kernel"},
            )
            self.assertTrue((repo_dir / "sys-update.rpkg").is_file())
            self.assertTrue((repo_dir / "driver-domain.rpkg").is_file())
            self.assertTrue((repo_dir / "driver-domain-kernel.rpkg").is_file())
            self.assertTrue((repo_dir / "index.sig").is_file())
            self.assertTrue((repo_dir / "catalog.json").is_file())
            self.assertTrue((repo_dir / "ota-trusted.pub").is_file())
            self.assertFalse((repo_dir / "ota-signing.key").exists())

            index_text = (repo_dir / "index.sig").read_text(encoding="utf-8")
            self.assertIn("RUSTREPO1", index_text)
            self.assertIn(
                f"entry=sys-update|4.2.0|{ota_server.GITHUB_RELEASE_URL_PREFIX}/sys-update.rpkg|",
                index_text,
            )
            self.assertIn(
                f"entry=driver-domain|4.2.0|{ota_server.GITHUB_RELEASE_URL_PREFIX}/driver-domain.rpkg|",
                index_text,
            )
            self.assertIn(
                f"entry=driver-domain-kernel|4.2.0|{ota_server.GITHUB_RELEASE_URL_PREFIX}/driver-domain-kernel.rpkg|",
                index_text,
            )

            sys_files = {f["path"] for f in res["packages"]["sys-update"]["rpkg_info"]["files"]}
            self.assertIn("/boot/kernel.elf", sys_files)
            self.assertIn("/bin/store.elf", sys_files)
            self.assertIn("/lib/ld-rustic.so", sys_files)
            self.assertIn("/etc/sys/edition.conf", sys_files)
            self.assertIn("/etc/rustic-version", sys_files)

            dd_files = {f["path"] for f in res["packages"]["driver-domain"]["rpkg_info"]["files"]}
            self.assertEqual(
                dd_files,
                {"/var/pkg/initramfs.cpio.gz", "/var/pkg/manifest.json", "/var/pkg/driver-domain.rpkg"},
            )
            dk_files = {
                f["path"] for f in res["packages"]["driver-domain-kernel"]["rpkg_info"]["files"]
            }
            self.assertEqual(dk_files, {"/var/pkg/bzImage"})

            catalog = json.loads((repo_dir / "catalog.json").read_text(encoding="utf-8"))
            self.assertEqual(len(catalog["packages"]), 3)

    def test_push_ota_arg_parsing_and_dry_run_plan(self) -> None:
        import push_ota

        parser = push_ota.build_parser()
        parsed = parser.parse_args(
            [
                "--target",
                "192.168.1.36",
                "--port",
                "2222",
                "--user",
                "joe",
                "--password",
                "secret",
                "--ota-port",
                "8443",
                "--include-drivers",
                "--include-driver-kernel",
                "--reboot",
                "--dry-run",
            ]
        )
        self.assertEqual(parsed.target, "192.168.1.36")
        self.assertEqual(parsed.port, 2222)
        self.assertEqual(parsed.user, "joe")
        self.assertTrue(parsed.include_drivers)
        self.assertTrue(parsed.include_driver_kernel)
        self.assertTrue(parsed.reboot)
        self.assertTrue(parsed.dry_run)

        plan_custom_port = push_ota.build_push_plan(
            serve_ip="192.168.1.10",
            ota_port=9443,
            include_drivers=True,
            reboot=True,
        )
        self.assertEqual(
            plan_custom_port["pre_reboot"],
            [
                "ota upgrade https://ota.rustic.local:9443/repo/index.sig ip=192.168.1.10",
                "ota upgrade https://ota.rustic.local:9443/repo/index.sig ip=192.168.1.10 pkg=driver-domain",
                "reboot",
            ],
        )
        self.assertEqual(plan_custom_port["post_reboot"], ["ota status", "ota confirm"])

        with tempfile.TemporaryDirectory(prefix="rustic-push-dry-") as tmp:
            tmp_root = Path(tmp)
            fake_kernel = tmp_root / "rustic-os"
            fake_kernel.write_bytes(
                b"\x7fELF\x02\x01\x01\x00" + bytes(8) + b"\x02\x00\x3e\x00" + b"K" * 1024
            )
            fake_bin = tmp_root / "store.elf"
            fake_bin.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"B" * 256)
            dd_dir = tmp_root / "dd"
            dd_dir.mkdir()
            (dd_dir / "initramfs.cpio.gz").write_bytes(b"\x1f\x8b" + b"D" * 512)
            out_dir = tmp_root / "out-repo"

            args = parser.parse_args(
                [
                    "--target",
                    "192.168.1.36",
                    "--keys-dir",
                    str(tmp_root / "keys"),
                    "--out-dir",
                    str(out_dir),
                    "--kernel",
                    str(fake_kernel),
                    "--bin",
                    f"store.elf={fake_bin}",
                    "--driver-domain-dir",
                    str(dd_dir),
                    "--lan-ip",
                    "192.168.1.20",
                    "--include-drivers",
                    "--reboot",
                    "--dry-run",
                ]
            )
            res = push_ota.push_ota(args)
            self.assertTrue(res["dry_run"])
            self.assertTrue(res["version"].startswith("4.1.0+"))
            self.assertTrue((out_dir / "sys-update.rpkg").is_file())
            self.assertTrue((out_dir / "driver-domain.rpkg").is_file())
            self.assertTrue((out_dir / "index.sig").is_file())
            self.assertEqual(
                res["plan"]["pre_reboot"],
                [
                    "ota upgrade lan ip=192.168.1.20",
                    "ota upgrade lan ip=192.168.1.20 pkg=driver-domain",
                    "reboot",
                ],
            )
            self.assertEqual(res["plan"]["post_reboot"], ["ota status", "ota confirm"])


if __name__ == "__main__":
    unittest.main()
