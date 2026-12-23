# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for M4.2 `mode=nvme` and `mode=net` evidence checkers and runners."""
from pathlib import Path
import socket
import ssl
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support import net_evidence, net_runner, nvme_evidence, nvme_runner
from boot_support.scenarios import EXPECTED, reached, records


def _sample_nvme_serial():
    return "\n".join(
        [
            "RUSTIC NVME verified=1 phase=1 sectors=131072 multi_sector=8 persisted=1 msix_irqs=8 reclaimed=1 free_before=48000 free_after=48000",
            "RUSTIC NVME verified=1 phase=2 sectors=131072 multi_sector=8 persisted=1 msix_irqs=8 reclaimed=1 free_before=48000 free_after=48000",
        ]
    )


def _sample_net_serial():
    return "\n".join(
        [
            "RusticOS v2 shell",
            "rustic> ps",
            "1 supervisor",
            "2 virtio-blk-drv",
            "3 vfs-srv",
            "4 rbus-broker",
            "5 virtio-rng-drv",
            "6 virtio-net-drv",
            "7 net-srv",
            "8 shell",
            "rustic> net info",
            "net ip=10.0.2.15 gw=10.0.2.2 dns=10.0.2.3 mac=52:54:00:12:34:56 dhcp=1 rules=0 anchors=0",
            "rustic> net load-trust",
            "trust loaded epoch=1780272000 ca_bytes=410",
            "rustic> net get fixture.rustic.test 8443 /hello 10.0.2.2",
            "net get: fixture.rustic.test: egress_denied",
            "rustic> net dns fixture.rustic.test 5353",
            "fixture.rustic.test -> 10.0.2.2",
            "rustic> net dns nxdomain.rustic.test 5353",
            "net dns: nxdomain.rustic.test: dns_nxdomain",
            "rustic> net ntp 10.0.2.2 12300",
            "ntp unix=1780272000.500000000 stratum=1",
            "rustic> net get fixture.rustic.test 8443 /hello",
            "status=200",
            "hello from rustic tls13 fixture",
            "rustic> net get fixture.rustic.test 8443 /redirect-evil",
            "net get: fixture.rustic.test: redirect_blocked",
            "rustic> net get expired.rustic.test 8444 /hello 10.0.2.2",
            "net get: expired.rustic.test: cert_expired",
            "rustic> net get wrongname.rustic.test 8445 /hello 10.0.2.2",
            "net get: wrongname.rustic.test: hostname_mismatch",
            "rustic> net get untrusted.rustic.test 8446 /hello 10.0.2.2",
            "net get: untrusted.rustic.test: untrusted_ca",
            "rustic> net load-trust /etc/ssl/ca-bundle.pem rtc",
            "trust loaded epoch=1780000000 ca_bytes=2167 rtc=1",
            "rustic> net get ecdsa.rustic.test 8447 /hello 10.0.2.2",
            "status=200",
            "ecdsa-p256 tls13 ok",
            "rustic> net get rsa.rustic.test 8448 /hello 10.0.2.2",
            "status=200",
            "rsa-2048 tls13 ok",
            "rustic> agent /bin/guest-agent.elf provider_host=model.rustic.test port=8443 workspace=/work/agent file=/work/agent/task.txt max_steps=4 ip=10.0.2.2",
            "GUEST_AGENT ok action=vfs.write path=/work/agent/task.txt version=2 steps=3",
            "agent pid=12 exited (code=0)",
            "rustic> cat /work/agent/task.txt",
            "planned by guest agent over tls13",
            "rustic> pkg install /packages/tampered.rpkg",
            "pkg install: /packages/tampered.rpkg: invalid_signature",
            "rustic> pkg install /packages/demo.rpkg",
            "installed demo 2.0 snapshot=pkg-pre-demo-1 files=1",
            "rustic> cat /opt/demo/version.txt",
            "v2.0",
            "rustic> pkg rollback pkg-pre-demo-1",
            "rolled back package snapshot 'pkg-pre-demo-1'",
            "rustic> cat /opt/demo/version.txt",
            "cat: /opt/demo/version.txt: not found",
            "rustic> net clear",
            "egress cleared",
            "rustic> exit",
            "shutting down...",
            "RUSTIC SHELL stopped=1 reclaimed=1 free_before=47000 free_after=47000",
        ]
    )


def _sample_net_checks():
    return {
        "dhcp_acquired": True,
        "trust_loaded": True,
        "default_deny_egress": True,
        "dns_resolved": True,
        "dns_nxdomain": True,
        "ntp_synced": True,
        "https_get_ok": True,
        "redirect_blocked": True,
        "cert_expired": True,
        "hostname_mismatch": True,
        "untrusted_ca": True,
        "multi_ca_rtc_loaded": True,
        "https_ecdsa_p256_ok": True,
        "https_rsa2048_ok": True,
        "guest_agent_ok": True,
        "agent_file_updated": True,
        "pkg_tampered_rejected": True,
        "pkg_installed": True,
        "pkg_snapshot": "pkg-pre-demo-1",
        "pkg_listed": True,
        "pkg_rolled_back": True,
        "pkg_file_removed": True,
        "m18_repo_tamper_rejected": True,
        "m18_repo_listed": True,
        "m18_pkg_fetched": True,
        "m18_ab_rollback_ok": True,
        "m18_ab_confirmed_ok": True,
        "m21_wasm_pkg_installed": True,
        "m21_wasm_wasi_ok": True,
        "m21_wasm_file_written": True,
        "m21_wasm_fuel_trapped": True,
        "egress_cleared": True,
    }


class NetAndNvmeHarnessTests(unittest.TestCase):
    def test_scenarios_register_net_and_nvme_modes(self):
        self.assertEqual(EXPECTED["net"], "success")
        self.assertEqual(EXPECTED["nvme"], "success")
        self.assertTrue(reached("nvme", _sample_nvme_serial()))
        self.assertTrue(reached("net", _sample_net_serial()))

    def test_nvme_evidence_and_host_disk_oracle(self):
        good = _sample_nvme_serial()
        self.assertTrue(nvme_evidence.verified(good, records))
        for bad_before, bad_after in (
            ("phase=2", "phase=1"),
            ("multi_sector=8", "multi_sector=1"),
            ("free_after=48000", "free_after=47999"),
            ("reclaimed=1", "reclaimed=0"),
            ("persisted=1", "persisted=0"),
            ("msix_irqs=8", "msix_irqs=0"),
        ):
            self.assertFalse(
                nvme_evidence.verified(good.replace(bad_before, bad_after, 1), records),
                f"accepted mutation {bad_before}->{bad_after}",
            )
        self.assertFalse(nvme_evidence.verified(good + "\nRUSTIC PANIC oops", records))
        self.assertFalse(nvme_evidence.verified(good.splitlines()[0], records))

        with tempfile.TemporaryDirectory(prefix="rustic-nvme-test-") as tmp:
            disk = Path(tmp) / "nvme.raw"
            with disk.open("wb") as f:
                f.truncate(nvme_runner.NVME_SIZE)
            nvme_runner.inspect_nvme_disk(disk, False)
            with self.assertRaises(RuntimeError):
                nvme_runner.inspect_nvme_disk(disk, True)
            with disk.open("r+b") as f:
                f.seek(0)
                f.write(nvme_runner.NVME_SENTINEL)
                for sec in range(8, 16):
                    f.seek(sec * 512)
                    f.write(nvme_runner.pattern(sec))
            selected = nvme_runner.inspect_nvme_disk(disk, True)
            self.assertEqual(len(selected), 9 * 512)

    def test_net_evidence_rejects_missing_milestones_and_frame_leaks(self):
        good = _sample_net_serial()
        self.assertTrue(net_evidence.verified(good, records))
        self.assertTrue(net_evidence.verify_net_evidence(_sample_net_checks()))

        for marker in (
            "dhcp=1",
            "egress_denied",
            "dns_nxdomain",
            "ntp unix=1780272000.500000000 stratum=1",
            "hello from rustic tls13 fixture",
            "cert_expired",
            "hostname_mismatch",
            "untrusted_ca",
            "redirect_blocked",
            "rtc=1",
            "ecdsa-p256 tls13 ok",
            "rsa-2048 tls13 ok",
            "GUEST_AGENT ok action=vfs.write",
            "planned by guest agent over tls13",
            "invalid_signature",
            "rolled back package snapshot 'pkg-pre-demo-1'",
            "free_after=47000",
        ):
            self.assertFalse(
                net_evidence.verified(good.replace(marker, "MISSING"), records),
                f"accepted serial missing {marker}",
            )

        bad_checks = _sample_net_checks()
        bad_checks["untrusted_ca"] = False
        self.assertFalse(net_evidence.verify_net_evidence(bad_checks))

    def test_local_dns_server_and_rpkg_signature_tampering(self):
        def make_query(tx_id, host):
            qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.split(".")) + b"\x00"
            return struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

        srv = net_runner.LocalDnsServer({"fixture.rustic.test": "10.0.2.2"})
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2.0)
                sock.sendto(make_query(0x1234, "fixture.rustic.test"), ("127.0.0.1", srv.port))
                reply, _ = sock.recvfrom(512)
                tx_id, flags, qd, an, _, _ = struct.unpack("!HHHHHH", reply[:12])
                self.assertEqual((tx_id, flags & 0x0F, qd, an), (0x1234, 0, 1, 1))
                self.assertEqual(socket.inet_ntoa(reply[-4:]), "10.0.2.2")

                sock.sendto(make_query(0x5678, "nxdomain.rustic.test"), ("127.0.0.1", srv.port))
                nx_reply, _ = sock.recvfrom(512)
                tx_id, flags, qd, an, _, _ = struct.unpack("!HHHHHH", nx_reply[:12])
                self.assertEqual((tx_id, flags & 0x0F, qd, an), (0x5678, 3, 1, 0))
        finally:
            srv.close()

        # Verify tamper_rpkg_signature flips exactly 1 bit inside signature[0].
        name = b"demo"
        ver = b"2.0"
        header = (
            b"RUSTPKG1"
            + struct.pack("<I", 1)
            + struct.pack("<H", len(name))
            + name
            + struct.pack("<H", len(ver))
            + ver
            + bytes(32)
            + struct.pack("<I", 1)
            + bytes(32)
        )
        sig = bytes(range(64))
        body = b"payload"
        raw = header + sig + body
        tampered = net_runner.tamper_rpkg_signature(raw)
        self.assertEqual(tampered[: len(header)], header)
        self.assertEqual(tampered[len(header)], sig[0] ^ 0x01)
        self.assertEqual(tampered[len(header) + 1 :], sig[1:] + body)

    def test_openssl_pki_and_local_tls13_https_server(self):
        with tempfile.TemporaryDirectory(prefix="rustic-pki-test-") as tmp:
            pki = net_runner.generate_test_pki(tmp)
            self.assertTrue(pki["ca_der"].stat().st_size > 100)
            bundle_text = pki["ca_bundle_pem"].read_text()
            self.assertEqual(bundle_text.count("-----BEGIN CERTIFICATE-----"), 3)
            self.assertGreater(pki["epoch_secs"], 1_700_000_000)
            srv = net_runner.LocalHttpsServer(
                pki["valid_pem"], pki["leaf_key"], net_runner._valid_fixture_handler
            )
            try:
                client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                client_ctx.load_verify_locations(cadata=pki["ca_der"].read_bytes())
                with socket.create_connection(("127.0.0.1", srv.port), timeout=3.0) as raw:
                    with client_ctx.wrap_socket(raw, server_hostname="fixture.rustic.test") as tls:
                        tls.sendall(
                            b"GET /hello HTTP/1.1\r\nHost: fixture.rustic.test\r\nConnection: close\r\n\r\n"
                        )
                        resp = b""
                        while True:
                            chunk = tls.recv(4096)
                            if not chunk:
                                break
                            resp += chunk
                self.assertIn(b"HTTP/1.1 200 OK", resp)
                self.assertIn(net_runner.HELLO_BODY.encode("utf-8"), resp)
            finally:
                srv.close()


if __name__ == "__main__":
    unittest.main()
