# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for M5.2 `mode=desktop` evidence verification and fixture runner helpers."""
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support import desktop_evidence, desktop_runner, net_runner
from boot_support.image import IMAGE_MODES
from boot_support.scenarios import EXPECTED, MODES, reached, records


def _sample_desktop_serial():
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
            "8 compositor",
            "9 shell",
            "rustic> ui info",
            "ui fb=1024x768@32 gop=1 windows=0 blits=1",
            "rustic> ui open Notes 20 20 300 200",
            "opened window id=1",
            "rustic> ui open Control 80 60 300 200",
            "opened window id=2",
            "rustic> ui demo 1",
            "demo scene ok replaced=0 blits=2",
            "rustic> ui windows",
            "win=1 pid=9 active=0 bounds=20,20,300,200 title=Notes",
            "win=2 pid=9 active=1 bounds=80,60,300,200 title=Control",
            "rustic> ui activate 1",
            "activated window id=1",
            "rustic> ui tree 1",
            "node=0 role=window name=Demo text= value= focused=0 bounds=0,0,296,172",
            "node=3 role=button name=Apply text=Apply value= focused=1 bounds=12,68,96,28",
            "rustic> ui action 1 3 click",
            "action ok queued=1",
            "rustic> ui capture 1 20 20 300 200 20 20 300 200",
            "capture ok 300x200 hash=0x1122334455667788 non_bg=18400 colors=6",
            "rustic> ui capture 1 20 20 300 200 0 0 400 300",
            "error: capture_unauthorized",
            "rustic> ui close 2",
            "closed window id=2",
            "rustic> ui close 1",
            "closed window id=1",
            "rustic> net load-trust",
            "trust loaded epoch=1780272000 ca_bytes=410",
            "rustic> browse /bin/browser-tab.elf bg=1 mode=interactive probe_vfs_denied=1 url=https://fixture.rustic.test:8443/w1 ip=10.0.2.2",
            "started browser-tab pid=20",
            "rustic> ui tree 3",
            "node=0 role=document name=W1 Fixture text= value= focused=0 bounds=0,0,516,332",
            "node=4 role=heading name=RusticOS W1 text=RusticOS W1 value= focused=0 bounds=0,0,120,16",
            "node=6 role=link name=Next Page text=Next Page value= focused=0 bounds=0,32,72,16",
            "node=8 role=list_item name=Item One text=Item One value= focused=0 bounds=16,48,64,16",
            "node=10 role=image name=Rustic Logo text=Rustic Logo value= focused=0 bounds=0,80,16,16",
            "node=11 role=container name=card text=Styled Box value= focused=0 bounds=8,104,200,40",
            "rustic> ui capture 3 40 32 520 360 40 32 520 360",
            "capture ok 520x360 hash=0xaabbccddeeff0011 non_bg=92000 colors=8",
            "rustic> wait 20",
            "pid=20 exited (code=0)",
            "rustic> browse /bin/browser-tab.elf bg=1 mode=interactive url=https://fixture.rustic.test:8443/w2 ip=10.0.2.2",
            "started browser-tab pid=21",
            "rustic> ui tree 4",
            "node=5 role=paragraph name=es text=¡Hola, España! áéíóúüñ ÁÉÍÓÚÜÑ ¿Cómo estás? value= focused=0 bounds=0,16,400,16",
            "node=7 role=paragraph name=gr text=Ελληνικά: Αβγδ Ωμέγα value= focused=0 bounds=0,32,200,16",
            "node=9 role=paragraph name=cjk text=日本語 中文 漢字 世界 value= focused=0 bounds=0,48,200,16",
            "rustic> wait 21",
            "pid=21 exited (code=0)",
            "rustic> browse /bin/browser-tab.elf bg=1 mode=interactive user_click_id=inc url=https://fixture.rustic.test:8443/w3 ip=10.0.2.2",
            "started browser-tab pid=22",
            "rustic> ui tree 5",
            "node=6 role=paragraph name=count text=1 value= focused=0 bounds=0,16,8,16",
            "node=7 role=button name=Increment text=Increment value= focused=1 bounds=0,32,80,20",
            "rustic> ui action 5 7 click",
            "action ok queued=1",
            "rustic> ui tree 5",
            "node=6 role=paragraph name=count text=2 value= focused=0 bounds=0,16,8,16",
            "rustic> wait 22",
            "pid=22 exited (code=0)",
            "rustic> browse /bin/browser-tab.elf bg=1 mode=interactive url=https://fixture.rustic.test:8443/w4 ip=10.0.2.2",
            "started browser-tab pid=23",
            "rustic> ui tree 6",
            "node=4 role=heading name=Submitted text=Submitted value= focused=0 bounds=0,0,72,16",
            "node=5 role=paragraph name=echo text=user=alice note=hola España value= focused=0 bounds=0,16,240,16",
            "rustic> wait 23",
            "pid=23 exited (code=0)",
            "rustic> browse /bin/browser-tab.elf bg=1 mode=interactive url=https://fixture.rustic.test:8443/w4 ip=10.0.2.2",
            "started browser-tab pid=24",
            "rustic> ui tree 7",
            "node=4 role=heading name=Search text=Search value= focused=0 bounds=0,0,48,16",
            "node=5 role=paragraph name=result text=query=rustic value= focused=0 bounds=0,16,96,16",
            "rustic> wait 24",
            "pid=24 exited (code=0)",
            "rustic> browse /bin/browser-tab.elf mode=once expect_tls_err=cert_expired url=https://expired.rustic.test:8444/w1 ip=10.0.2.2",
            "BROWSER_TAB ok tls_rejected=cert_expired vfs_denied=0 url=https://expired.rustic.test:8444/w1",
            "browser-tab pid=25 exited (code=0)",
            "rustic> browse /bin/browser-tab.elf mode=once expect_tls_err=hostname_mismatch url=https://wrongname.rustic.test:8445/w1 ip=10.0.2.2",
            "BROWSER_TAB ok tls_rejected=hostname_mismatch vfs_denied=0 url=https://wrongname.rustic.test:8445/w1",
            "browser-tab pid=26 exited (code=0)",
            "rustic> browse /bin/browser-tab.elf mode=once expect_tls_err=untrusted_ca url=https://untrusted.rustic.test:8446/w1 ip=10.0.2.2",
            "BROWSER_TAB ok tls_rejected=untrusted_ca vfs_denied=0 url=https://untrusted.rustic.test:8446/w1",
            "browser-tab pid=27 exited (code=0)",
            "rustic> echo RUSTIC DESKTOP verified=1 gop=1 d1=1 w1=1 w2=1 w3=1 w4=1 w5=1 bad_certs_served=0",
            "RUSTIC DESKTOP verified=1 gop=1 d1=1 w1=1 w2=1 w3=1 w4=1 w5=1 bad_certs_served=0",
            "rustic> exit",
            "shutting down...",
            "RUSTIC SHELL stopped=1 reclaimed=1 free_before=46000 free_after=46000",
        ]
    )


def _sample_desktop_checks():
    return {
        "d1_gop_info": True,
        "d1_windows_and_demo": True,
        "d1_capture_authorized": True,
        "d1_capture_denied": True,
        "trust_loaded": True,
        "w1_rendered_and_isolated": True,
        "w1_capture_ok": True,
        "w2_unicode_clean": True,
        "w3_js_user_and_api_parity": True,
        "w4_post_form_ok": True,
        "w4_get_form_ok": True,
        "w5_cert_expired": True,
        "w5_hostname_mismatch": True,
        "w5_untrusted_ca": True,
        "tab_pids": [20, 21, 22, 23, 24],
    }


def _sample_server_summary():
    return {
        "valid_https_requests": [
            ("GET", "/w1"),
            ("GET", "/img/logo.ppm"),
            ("GET", "/w2"),
            ("GET", "/w3"),
            ("GET", "/w4"),
            ("POST", "/submit"),
            ("GET", "/w4"),
            ("GET", "/search?q=rustic"),
        ],
        "post_submissions": [{"user": "alice", "note": "hola España"}],
        "get_queries": ["rustic"],
        "expired_requests_served": 0,
        "wrongname_requests_served": 0,
        "untrusted_requests_served": 0,
    }


class DesktopHarnessTests(unittest.TestCase):
    def test_scenarios_register_desktop_mode_and_smp_count(self):
        self.assertIn("desktop", MODES)
        self.assertIn("desktop", IMAGE_MODES)
        self.assertEqual(EXPECTED["desktop"], "success")
        self.assertEqual(desktop_runner.SMP_CPUS, 2)
        self.assertTrue(reached("desktop", _sample_desktop_serial()))

    def test_desktop_evidence_rejects_missing_gop_w1_w5_bad_certs_and_frame_leaks(self):
        good = _sample_desktop_serial()
        self.assertTrue(desktop_evidence.verified(good, records))
        self.assertTrue(
            desktop_evidence.verify_desktop_evidence(
                _sample_desktop_checks(), _sample_server_summary()
            )
        )

        # Negative serial mutations: missing GOP, missing D1 denial, missing W1/W2/W3/W4/W5,
        # bad cert server hit, frame leak, panic, U+FFFD replacement char.
        for before, after in (
            ("gop=1 windows=0", "gop=0 windows=0"),
            ("1024x768@32", "320x240@32"),
            ("error: capture_unauthorized", "capture ok 400x300"),
            ("role=image ", "role=unknown "),
            ("colors=8", "colors=1"),
            ("áéíóúüñ", "aeiouun"),
            ("Ελληνικά:", "Greek:"),
            ("日本語", "JP"),
            ("name=count text=2", "name=count text=1"),
            ("user=alice note=hola España", "user=alice note=wrong"),
            ("query=rustic", "query=missing"),
            ("tls_rejected=cert_expired", "tls_rejected=none"),
            ("tls_rejected=hostname_mismatch", "tls_rejected=none"),
            ("tls_rejected=untrusted_ca", "tls_rejected=none"),
            ("bad_certs_served=0", "bad_certs_served=1"),
            ("free_after=46000", "free_after=45999"),
            ("reclaimed=1", "reclaimed=0"),
        ):
            self.assertFalse(
                desktop_evidence.verified(good.replace(before, after), records),
                f"accepted mutation {before!r} -> {after!r}",
            )

        self.assertFalse(desktop_evidence.verified(good + "\nRUSTIC PANIC boom", records))
        self.assertFalse(
            desktop_evidence.verified(good.replace("日本語", "日本語\ufffd", 1), records)
        )

        # Negative structured server/check mutations: bad cert server hit, duplicate tab PIDs,
        # missing logo fetch, missing POST form echo.
        for bad_key in (
            "expired_requests_served",
            "wrongname_requests_served",
            "untrusted_requests_served",
        ):
            srv = _sample_server_summary()
            srv[bad_key] = 1
            self.assertFalse(
                desktop_evidence.verify_desktop_evidence(_sample_desktop_checks(), srv),
                f"accepted non-zero {bad_key}",
            )

        dup_pids = _sample_desktop_checks()
        dup_pids["tab_pids"] = [20, 20, 22, 23, 24]
        self.assertFalse(
            desktop_evidence.verify_desktop_evidence(dup_pids, _sample_server_summary())
        )

        no_img = _sample_server_summary()
        no_img["valid_https_requests"] = [
            req for req in no_img["valid_https_requests"] if req[1] != "/img/logo.ppm"
        ]
        self.assertFalse(
            desktop_evidence.verify_desktop_evidence(_sample_desktop_checks(), no_img)
        )

    def test_parsers_handle_spaces_and_utf8_in_window_and_tree_lines(self):
        wins = desktop_runner.parse_windows(
            "win=3 pid=20 active=1 bounds=40,32,520,360 title=W1 Fixture Page\n"
        )
        self.assertEqual(len(wins), 1)
        self.assertEqual(wins[0]["id"], 3)
        self.assertEqual(wins[0]["pid"], 20)
        self.assertEqual(wins[0]["title"], "W1 Fixture Page")

        nodes = desktop_runner.parse_tree_nodes(
            "node=5 role=paragraph name=echo text=user=alice note=hola España "
            "value= focused=0 bounds=0,16,240,16\n"
        )
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["id"], 5)
        self.assertEqual(nodes[0]["name"], "echo")
        self.assertEqual(nodes[0]["text"], "user=alice note=hola España")

    def test_fixture_app_serves_ppm_html_post_and_get_over_tls13(self):
        app = desktop_runner.DesktopFixtureApp()
        with tempfile.TemporaryDirectory(prefix="rustic-desktop-tls-") as tmp:
            pki = net_runner.generate_test_pki(tmp)
            srv = net_runner.LocalHttpsServer(pki["valid_pem"], pki["leaf_key"], app.handle)
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.load_verify_locations(cadata=pki["ca_der"].read_bytes())

                def request(raw_http):
                    with socket.create_connection(("127.0.0.1", srv.port), timeout=3.0) as raw:
                        with ctx.wrap_socket(raw, server_hostname="fixture.rustic.test") as tls:
                            tls.sendall(raw_http)
                            buf = b""
                            while True:
                                chunk = tls.recv(4096)
                                if not chunk:
                                    break
                                buf += chunk
                            return buf

                ppm_resp = request(
                    b"GET /img/logo.ppm HTTP/1.1\r\nHost: fixture.rustic.test\r\nConnection: close\r\n\r\n"
                )
                self.assertIn(b"200 OK", ppm_resp)
                self.assertIn(b"P3\n16 16\n255\n", ppm_resp)

                post_body = b"user=alice&note=hola+Espa%C3%B1a"
                post_resp = request(
                    b"POST /submit HTTP/1.1\r\nHost: fixture.rustic.test\r\n"
                    b"Content-Type: application/x-www-form-urlencoded\r\n"
                    + f"Content-Length: {len(post_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + post_body
                )
                self.assertIn("user=alice note=hola España".encode("utf-8"), post_resp)
                self.assertEqual(
                    app.post_submissions, [{"user": "alice", "note": "hola España"}]
                )

                get_resp = request(
                    b"GET /search?q=rustic HTTP/1.1\r\nHost: fixture.rustic.test\r\nConnection: close\r\n\r\n"
                )
                self.assertIn(b"query=rustic", get_resp)
                self.assertEqual(app.get_queries, ["rustic"])
            finally:
                srv.close()


if __name__ == "__main__":
    unittest.main()
