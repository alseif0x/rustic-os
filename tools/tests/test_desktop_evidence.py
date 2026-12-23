# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for M5.3 `mode=desktop` evidence verification, QMP input, and GUI launcher."""
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support import desktop_evidence, desktop_runner, gui_launcher, net_runner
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
            "9 virtio-input-drv",
            "10 shell",
            "rustic> ui info",
            "ui fb=1280x800@32 gop=1 windows=0 blits=1",
            "rustic> ui open Notes 20 20 300 200",
            "opened window id=1",
            "rustic> ui open Control 80 60 300 200",
            "opened window id=2",
            "rustic> ui demo 1",
            "demo scene ok replaced=0 blits=2",
            "rustic> ui windows",
            "win=1 pid=10 active=0 bounds=20,20,300,200 title=Notes",
            "win=2 pid=10 active=1 bounds=80,60,300,200 title=Control",
            "rustic> ui activate 1",
            "activated window id=1",
            "rustic> ui tree 1",
            "node=0 role=window name=Demo text= value= focused=0 bounds=0,0,296,172",
            "node=3 role=button name=Apply text=Apply value= focused=1 bounds=12,68,96,28",
            "rustic> ui action 1 3 click",
            "action ok queued=1",
            "rustic> ui capture 1 20 20 300 200 20 20 300 200",
            "capture ok 300x200 hash=0x1122334455667788 non_bg=18400 colors=6",
            "rustic> ui surface-demo 1",
            "surface presented win=1 size=64x48 blits=3",
            "rustic> ui capture 1 20 20 300 200 22 46 64 48",
            "capture ok 64x48 hash=0x8877665544332211 non_bg=3072 colors=6",
            "rustic> ui capture 1 20 20 300 200 0 0 400 300",
            "error: capture_unauthorized",
            "rustic> ui close 2",
            "closed window id=2",
            "rustic> ui close 1",
            "closed window id=1",
            "rustic> ui cursor",
            "cursor x=640 y=400 down=0 visible=1 devices=2 events=4",
            "rustic> ui open DragMe 100 100 300 180",
            "opened window id=3",
            "rustic> ui windows",
            "win=3 pid=10 active=1 bounds=200,170,300,180 title=DragMe",
            "rustic> ui windows",
            "win=3 pid=10 active=1 bounds=200,170,360,220 title=DragMe",
            "rustic> term /bin/desktop-term.elf bg=1",
            "started desktop-term pid=19",
            "rustic> ui windows",
            "win=4 pid=19 active=1 bounds=40,36,640,420 title=RusticOS Terminal",
            "rustic> ui tree 4",
            "node=0 role=document name=RusticOS Terminal text= value= focused=0 bounds=0,0,636,392",
            "node=1 role=heading name=banner text=RusticOS Terminal value= focused=0 bounds=8,6,620,16",
            "node=3 role=paragraph name=line_1 text=Commands: help, echo, ls, cat, ui, windows, cursor, clear, exit value= focused=0 bounds=8,50,504,16",
            "node=100 role=paragraph name=prompt text=rustic-gui>  value= focused=1 bounds=8,66,96,16",
            "rustic> wait 19",
            "pid=19 exited (code=0)",
            "rustic> ui windows",
            "win=5 pid=18 active=1 bounds=120,64,620,440 title=RusticOS Files",
            "rustic> ui tree 5",
            "node=0 role=document name=RusticOS Files text= value= focused=0 bounds=0,0,616,412",
            "node=12 role=button name=snap_create text=+ Snap value= focused=0 bounds=134,4,68,24",
            "node=101 role=button name=work text=[DIR] work value= focused=0 bounds=10,86,261,20",
            "rustic> ui action 5 101 click",
            "action ok queued=1",
            "rustic> ui tree 5",
            "node=100 role=button name=welcome.txt text=welcome.txt (71 B) value= focused=0 bounds=10,64,261,20",
            "rustic> ui action 5 100 click",
            "action ok queued=1",
            "rustic> ui tree 5",
            "node=200 role=paragraph name=preview_0 text=Welcome to RusticOS Interactive Desktop! value= focused=0 bounds=287,64,317,16",
            "rustic> ui action 5 12 click",
            "action ok queued=1",
            "rustic> ui tree 5",
            "node=14 role=label name=status text=Created snapshot gui-snap-1 value= focused=0 bounds=12,320,592,16",
            "node=300 role=button name=rollback:gui-snap-1 text=Rollback: gui-snap-1 value= focused=0 bounds=12,342,292,24",
            "rustic> echo mutated-m6 > /work/welcome.txt",
            "rustic> ui action 5 300 click",
            "action ok queued=1",
            "rustic> ui tree 5",
            "node=14 role=label name=status text=Rolled back to gui-snap-1 value= focused=0 bounds=12,320,592,16",
            "node=200 role=paragraph name=preview_0 text=Welcome to RusticOS Interactive Desktop! value= focused=0 bounds=287,64,317,16",
            "rustic> cat /work/welcome.txt",
            "Welcome to RusticOS Interactive Desktop!",
            "rustic> ui clip hello-m10",
            "clip set bytes=9",
            "rustic> ui clip",
            "clip=hello-m10",
            "rustic> ui windows",
            "win=6 pid=19 active=1 bounds=180,96,580,360 title=Agent Guard",
            "rustic> net load-trust",
            "trust loaded epoch=1780272000 ca_bytes=410",
            "rustic> browse /bin/browser-tab.elf bg=1 mode=interactive probe_vfs_denied=1 url=https://fixture.rustic.test:8443/w1 ip=10.0.2.2",
            "started browser-tab pid=20",
            "rustic> ui tree 3",
            "node=0 role=document name=W1 Fixture text= value= focused=0 bounds=0,0,516,332",
            "node=9001 role=button name=back text=< value= focused=0 bounds=4,4,28,24",
            "node=9002 role=button name=reload text=R value= focused=0 bounds=36,4,28,24",
            "node=9003 role=text_input name=url text= value=https://fixture.rustic.test:8443/w1 focused=0 bounds=68,4,400,24",
            "node=9004 role=button name=go text=Go value= focused=0 bounds=472,4,40,24",
            "node=4 role=heading name=RusticOS W1 text=RusticOS W1 value= focused=0 bounds=0,32,120,16",
            "node=6 role=link name=Next Page text=Next Page value= focused=0 bounds=0,64,72,16",
            "node=8 role=list_item name=Item One text=Item One value= focused=0 bounds=16,80,64,16",
            "node=10 role=image name=Rustic Logo text=Rustic Logo value= focused=0 bounds=0,112,16,16",
            "node=11 role=container name=card text=Styled Box value= focused=0 bounds=8,136,200,40",
            "rustic> ui capture 3 40 32 520 360 40 32 520 360",
            "capture ok 520x360 hash=0xaabbccddeeff0011 non_bg=92000 colors=8",
            "rustic> ui action 3 9003 set_value https://fixture.rustic.test:8443/w2",
            "action ok queued=1",
            "rustic> ui action 3 9004 click",
            "action ok queued=1",
            "rustic> ui tree 3",
            "node=0 role=document name=W2 Unicode text= value= focused=0 bounds=0,0,516,332",
            "node=9003 role=text_input name=url text= value=https://fixture.rustic.test:8443/w2 focused=0 bounds=68,4,400,24",
            "rustic> ui action 3 9001 click",
            "action ok queued=1",
            "rustic> ui tree 3",
            "node=0 role=document name=W1 Fixture text= value= focused=0 bounds=0,0,516,332",
            "node=9003 role=text_input name=url text= value=https://fixture.rustic.test:8443/w1 focused=0 bounds=68,4,400,24",
            "node=4 role=heading name=RusticOS W1 text=RusticOS W1 value= focused=0 bounds=0,32,120,16",
            "rustic> ui tree 3",
            "node=0 role=document name=M10 Real Web text= value= focused=0 bounds=0,0,516,332",
            "node=4 role=heading name=M10 Gzip PNG text=M10 Gzip PNG value= focused=0 bounds=0,32,96,16",
            "node=6 role=image name=PNG Badge text=PNG Badge value= focused=0 bounds=0,64,8,8",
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
            "rustic> ui windows",
            "win=8 pid=28 active=1 bounds=64,52,600,430 title=RusticOS Copilot",
            "rustic> ui tree 8",
            "node=5 role=label name=status text=Waiting approval #1 (snap=ai-pre-1) value= focused=0 bounds=10,382,580,18",
            "rustic> ui tree 9",
            "node=51 role=label name=status text=Ticket #1 approved value= focused=0 bounds=10,382,580,18",
            "rustic> ui tree 8",
            "node=5 role=label name=status text=Applied vfs.write /work/welcome.txt (snap=ai-pre-1) value= focused=0 bounds=10,382,580,18",
            "rustic> cat /work/welcome.txt",
            "Updated by RusticOS Copilot (M14)",
            "rustic> ui tree 9",
            "node=50 role=label name=diff_summary text=diff ai-pre-1: modified /work/welcome.txt value= focused=0 bounds=12,254,576,18",
            "node=51 role=label name=status text=Rolled back to ai-pre-1 value= focused=0 bounds=10,382,580,18",
            "rustic> echo RUSTIC DESKTOP verified=1 gop=1 d1=1 i1=1 m6=1 w1=1 w2=1 w3=1 w4=1 w5=1 bad_certs_served=0",
            "RUSTIC DESKTOP verified=1 gop=1 d1=1 i1=1 m6=1 w1=1 w2=1 w3=1 w4=1 w5=1 bad_certs_served=0",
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
        "m13_surface_ok": True,
        "i1_input_devices": True,
        "i1_pointer_move": True,
        "i1_window_drag": True,
        "i1_window_close_click": True,
        "i1_term_keyboard_help": True,
        "i1_term_clean_exit": True,
        "m6_mouse_resize": True,
        "m6_taskbar_launch_files": True,
        "m6_files_browse_preview": True,
        "m6_files_snap_create": True,
        "m6_files_cow_rollback": True,
        "m6_files_clean_close": True,
        "m6_browser_toolbar_nav": True,
        "m10_clipboard_ok": True,
        "m10_guard_app_ok": True,
        "m10_gzip_png_web_ok": True,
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
        "m14_ai_copilot_ok": True,
        "m14_guard_diff_rollback_ok": True,
        "m15_keymap_audio_ok": True,
        "m15_vault_ok": True,
        "m15_apps_ok": True,
        "m16_hwdiag_ok": True,
        "m17_browser_v2_ok": True,
        "m19_index_vault_privacy_ok": True,
        "m19_vsock_llm_ok": True,
        "m19_workflow_ok": True,
        "m19_branch_guard_merge_ok": True,
        "m22_browser_v3_ok": True,
        "m22_keyring_session_ok": True,
        "m22_theme_notify_ok": True,
        "tab_pids": [20, 21, 22, 23, 24],
    }


def _sample_server_summary():
    return {
        "valid_https_requests": [
            ("GET", "/w1"),
            ("GET", "/img/logo.ppm"),
            ("GET", "/m10"),
            ("GET", "/img/badge.png"),
            ("GET", "/w2"),
            ("GET", "/w3"),
            ("GET", "/w4"),
            ("POST", "/submit"),
            ("GET", "/w4"),
            ("GET", "/search?q=rustic"),
            ("POST", "/v1/chat/completions"),
            ("GET", "/m17"),
            ("GET", "/api/m17"),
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

        # Negative serial mutations: missing GOP, missing D1 denial, missing I1 input/terminal,
        # missing W1/W2/W3/W4/W5, bad cert server hit, frame leak, panic, U+FFFD replacement char.
        for before, after in (
            ("gop=1 windows=0", "gop=0 windows=0"),
            ("1280x800@32", "320x240@32"),
            ("error: capture_unauthorized", "capture ok 400x300"),
            ("virtio-input-drv", "missing-input-drv"),
            ("devices=2 events=4", "devices=0 events=0"),
            ("started desktop-term pid=19", "desktop-term failed"),
            ("help, echo, ls, cat", "unknown command"),
            ("i1=1 ", "i1=0 "),
            ("i1=1 ", ""),
            ("m6=1 ", "m6=0 "),
            ("m6=1 ", ""),
            ("bounds=200,170,360,220 title=DragMe", "bounds=200,170,300,180 title=DragMe"),
            ("title=RusticOS Files", "title=Missing"),
            ("clip=hello-m10", "clip=wrong"),
            ("title=Agent Guard", "title=NoGuard"),
            ("M10 Gzip PNG", "M10 Missing"),
            ("surface presented win=", "surface error"),
            ("title=RusticOS Copilot", "title=NoAI"),
            ("modified /work/welcome.txt", "diff clean"),
            ("Rolled back to ai-pre-1", "Rollback missing"),
            ("rollback:gui-snap-1", "rollback:none"),
            ("Rolled back to gui-snap-1", "Rollback failed"),
            ("node=9001 role=button name=back", "node=9001 role=button name=other"),
            ("node=9003 role=text_input name=url", "node=9003 role=label name=other"),
            ("node=9004 role=button name=go", "node=9004 role=button name=other"),
            ("name=W2 Unicode", "name=Other Page"),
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

        for key in (
            "i1_input_devices",
            "i1_pointer_move",
            "i1_window_drag",
            "i1_window_close_click",
            "i1_term_keyboard_help",
            "i1_term_clean_exit",
            "m6_mouse_resize",
            "m6_taskbar_launch_files",
            "m6_files_browse_preview",
            "m6_files_snap_create",
            "m6_files_cow_rollback",
            "m6_files_clean_close",
            "m6_browser_toolbar_nav",
        ):
            missing = _sample_desktop_checks()
            missing[key] = False
            self.assertFalse(
                desktop_evidence.verify_desktop_evidence(missing, _sample_server_summary()),
                f"accepted false {key}",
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

        cur = desktop_runner.parse_cursor(
            "cursor x=640 y=400 down=1 visible=1 devices=2 events=17\n"
        )
        self.assertEqual(
            cur,
            {
                "x": 640,
                "y": 400,
                "down": True,
                "visible": True,
                "devices": 2,
                "events": 17,
            },
        )

    def test_qmp_client_tablet_coords_drag_click_and_keyboard_injection(self):
        self.assertEqual(desktop_runner.pixel_to_tablet_abs(0, 0, 1280, 800), (0, 0))
        self.assertEqual(desktop_runner.pixel_to_tablet_abs(1279, 799, 1280, 800), (32767, 32767))
        ax, ay = desktop_runner.pixel_to_tablet_abs(640, 400, 1280, 800)
        self.assertAlmostEqual(ax, 16396, delta=2)
        self.assertAlmostEqual(ay, 16404, delta=2)

        received = []

        with tempfile.TemporaryDirectory(prefix="rustic-qmp-test-") as tmp:
            sock_path = Path(tmp) / "qmp.sock"
            srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv_sock.bind(str(sock_path))
            srv_sock.listen(1)

            def serve():
                conn, _ = srv_sock.accept()
                try:
                    conn.sendall(b'{"QMP":{"version":{"qemu":{"major":9}},"capabilities":[]}}\r\n')
                    buf = b""
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            msg = json.loads(line.decode("utf-8"))
                            received.append(msg)
                            # Interleave an async QMP event before reply to test skipping.
                            conn.sendall(b'{"event":"VSERPORT_CHANGE","data":{}}\r\n')
                            conn.sendall(b'{"return":{}}\r\n')
                finally:
                    conn.close()
                    srv_sock.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            client = desktop_runner.QmpClient.connect(sock_path, time.monotonic() + 3.0)
            try:
                client.move_abs(640, 400, 1280, 800)
                client.click(100, 100, 1280, 800, step_delay=0)
                client.drag(160, 114, 260, 184, 1280, 800, step_delay=0)
                client.type_text("Hi", key_delay=0, after_delay=0)
                client.send_key("ret", key_delay=0, after_delay=0)
            finally:
                client.close()
            t.join(timeout=3.0)

        self.assertEqual(received[0]["execute"], "qmp_capabilities")
        input_cmds = [m for m in received if m.get("execute") == "input-send-event"]
        self.assertTrue(len(input_cmds) >= 10)
        # Verify uppercase 'H' wrapped with shift press/release and Enter uses 'ret'.
        key_seq = [
            (ev["data"]["key"]["data"], ev["data"]["down"])
            for cmd in input_cmds
            for ev in cmd["arguments"]["events"]
            if ev["type"] == "key"
        ]
        self.assertEqual(
            key_seq,
            [
                ("shift", True),
                ("h", True),
                ("h", False),
                ("shift", False),
                ("i", True),
                ("i", False),
                ("ret", True),
                ("ret", False),
            ],
        )

    def test_gui_launcher_display_detection_and_selection(self):
        sample_help = (
            "Available display backend types:\n"
            "none\n"
            "gtk\n"
            "sdl\n"
            "curses\n"
            "egl-headless\n"
        )
        backends = gui_launcher.detect_display_backends(sample_help)
        self.assertEqual(backends, {"none", "gtk", "sdl", "curses", "egl-headless"})

        self.assertEqual(gui_launcher.select_display("auto", backends, has_gui_env=True), "gtk")
        self.assertEqual(gui_launcher.select_display("auto", {"sdl"}, has_gui_env=True), "sdl")
        self.assertEqual(gui_launcher.select_display("auto", {"none"}, has_gui_env=True), "vnc")
        self.assertEqual(gui_launcher.select_display("auto", backends, has_gui_env=False), "vnc")
        self.assertEqual(gui_launcher.select_display("vnc", backends, has_gui_env=True), "vnc")
        with self.assertRaises(RuntimeError):
            gui_launcher.select_display("gtk", {"none"}, has_gui_env=True)

        self.assertEqual(
            gui_launcher.display_args_for("vnc", 5902),
            ["-display", "none", "-vnc", "127.0.0.1:2"],
        )
        self.assertEqual(gui_launcher.display_args_for("gtk", 5900), ["-display", "gtk"])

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

    def test_persistent_gui_disk_preserves_user_files_and_snapshots_on_refresh(self):
        import subprocess
        from boot_support import vfs_runner

        mkfs_bin = vfs_runner.ensure_mkfs(gui_launcher.ROOT)
        with tempfile.TemporaryDirectory(prefix="rustic-persist-gui-") as tmp:
            root = Path(tmp)
            disk = root / "persistent.raw"
            term = root / "term.elf"
            browser = root / "browser.elf"
            edit = root / "edit.elf"
            ca1 = root / "ca1.der"
            ca2 = root / "ca2.der"
            term.write_bytes(b"\x7fELFterm-v1")
            browser.write_bytes(b"\x7fELFbrowser-v1")
            edit.write_bytes(b"\x7fELFedit-v1")
            ca1.write_bytes(b"ca-v1")
            ca2.write_bytes(b"ca-v2")

            # First boot: create & format persistent disk with initial seed.
            gui_launcher.prepare_gui_disk(
                disk,
                mkfs_bin,
                term,
                browser,
                edit,
                ca1,
                1780000001,
                root / "stage1",
                valid_port=8443,
                update_existing=False,
            )
            # Simulate user edits in `/work/` and a CoW snapshot.
            user_stage = root / "user_edit"
            (user_stage / "work").mkdir(parents=True)
            (user_stage / "work/welcome.txt").write_text("my-custom-welcome\n", encoding="utf-8")
            (user_stage / "work/project.txt").write_text("persist-across-reboot\n", encoding="utf-8")
            subprocess.run([str(mkfs_bin), "populate", str(disk), "--src", str(user_stage)], check=True)
            subprocess.run([str(mkfs_bin), "snap-create", str(disk), "user-snap"], check=True)

            # Second boot: refresh system binaries & CA cert while preserving user data & snapshot!
            term.write_bytes(b"\x7fELFterm-v2")
            gui_launcher.prepare_gui_disk(
                disk,
                mkfs_bin,
                term,
                browser,
                edit,
                ca2,
                1780000002,
                root / "stage2",
                valid_port=9443,
                update_existing=True,
            )

            def cat_guest(path):
                out = subprocess.run(
                    [str(mkfs_bin), "cat", str(disk), path],
                    check=True,
                    capture_output=True,
                )
                return out.stdout

            self.assertEqual(cat_guest("/work/welcome.txt"), b"my-custom-welcome\n")
            self.assertEqual(cat_guest("/work/project.txt"), b"persist-across-reboot\n")
            self.assertEqual(cat_guest("/bin/desktop-term.elf"), b"\x7fELFterm-v2")
            self.assertEqual(cat_guest("/etc/ssl/ca.der"), b"ca-v2")
            self.assertEqual(
                cat_guest("/etc/browser/home.txt"),
                b"https://fixture.rustic.test:9443/home\n",
            )
            inspect = subprocess.run(
                [str(mkfs_bin), "inspect", str(disk)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("name=user-snap", inspect.stdout)


if __name__ == "__main__":
    unittest.main()
