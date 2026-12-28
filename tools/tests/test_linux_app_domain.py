# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host unit & live Unix-socket E2E tests for M101 Linux App-Domain:
- `tools/app_domain/rustic_app.config` kconfig verification
- Static C11 `rustic-app-agent` build, ELF PT_INTERP check, and C unit test suite
- Cross-language Python <-> C `APP-CTRL v1` CRC-32 & streaming parser parity
- Live Unix-socket E2E session against compiled static `rustic-app-agent`
  (`READY`, `HELLO`, `PING`, `LIST_APPS`, `LAUNCH`, `LIST_PROCS`, `CLIPBOARD_SYNC`,
  tracked `KILL`, untracked-PID rejection, and clean `SHUTDOWN`)
- Offline App-Domain builder (`tools/build_linux_app_domain.py`) `--plan-only` &
  reproducible mock rootfs assembly.
"""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_driver_domain as dd_builder  # noqa: E402
import build_linux_app_domain as app_builder  # noqa: E402

APP_MAGIC = b"RAPP"
APP_VERSION = 1
APP_OP_HELLO = 0x0001
APP_OP_READY = 0x0002
APP_OP_LIST_APPS_REQ = 0x0010
APP_OP_LIST_APPS_RESP = 0x0011
APP_OP_LAUNCH_REQ = 0x0012
APP_OP_LAUNCH_RESP = 0x0013
APP_OP_LIST_PROCS_REQ = 0x0014
APP_OP_LIST_PROCS_RESP = 0x0015
APP_OP_KILL_REQ = 0x0016
APP_OP_KILL_RESP = 0x0017
APP_OP_CLIPBOARD_SYNC = 0x0020
APP_OP_PING = 0x00FE
APP_OP_PONG = 0x00FF
APP_OP_SHUTDOWN_REQ = 0x0100


def encode_app_ctrl(opcode: int, seq: int, payload: bytes = b"") -> bytes:
    """Reference Python `APP-CTRL v1` encoder using stdlib `zlib.crc32`."""
    hdr = struct.pack("<4sHHII", APP_MAGIC, APP_VERSION, opcode, seq, len(payload))
    body = hdr + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack("<I", crc)


def decode_app_ctrl_stream(buf: bytearray) -> list[tuple[int, int, bytes]]:
    """Reference Python `APP-CTRL v1` streaming decoder."""
    frames: list[tuple[int, int, bytes]] = []
    while len(buf) >= 20:
        idx = buf.find(APP_MAGIC)
        if idx < 0:
            del buf[:-3]
            break
        if idx > 0:
            del buf[:idx]
        if len(buf) < 16:
            break
        _magic, ver, opcode, seq, plen = struct.unpack_from("<4sHHII", buf, 0)
        if ver != APP_VERSION or plen > 65536:
            del buf[:1]
            continue
        total = 20 + plen
        if len(buf) < total:
            break
        body = bytes(buf[: 16 + plen])
        (wire_crc,) = struct.unpack_from("<I", buf, 16 + plen)
        if (zlib.crc32(body) & 0xFFFFFFFF) != wire_crc:
            del buf[:1]
            continue
        frames.append((opcode, seq, bytes(buf[16 : 16 + plen])))
        del buf[:total]
    return frames


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def recv_next_frame(
    conn: socket.socket, rx_buf: bytearray, timeout: float = 5.0
) -> tuple[int, int, bytes]:
    deadline = time.monotonic() + timeout
    while True:
        frames = decode_app_ctrl_stream(rx_buf)
        if frames:
            return frames[0]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for APP-CTRL v1 frame")
        rlist, _, _ = select.select([conn], [], [], remaining)
        if not rlist:
            continue
        chunk = conn.recv(8192)
        if not chunk:
            raise EOFError("peer closed APP-CTRL socket before sending frame")
        rx_buf.extend(chunk)


def _make_synthetic_bzimage(payload_len: int = 4096) -> bytes:
    setup_sects = 4
    header = bytearray((setup_sects + 1) * 512)
    header[0x1F1] = setup_sects
    struct.pack_into("<H", header, 0x1FE, dd_builder.BOOT_SECTOR_SIG)
    struct.pack_into("<I", header, 0x202, dd_builder.BOOT_HDR_MAGIC)
    struct.pack_into("<H", header, 0x206, 0x020F)
    header[0x211] = 0x01
    return bytes(header) + (b"\x90" * payload_len)


def _parse_cpio_entries(gz_bytes: bytes) -> dict[str, tuple[int, bytes]]:
    raw = gzip.decompress(gz_bytes)
    pos = 0
    entries: dict[str, tuple[int, bytes]] = {}
    while pos + 110 <= len(raw):
        magic = raw[pos : pos + 6]
        if magic != b"070701":
            raise AssertionError(f"bad cpio magic at {pos}: {magic!r}")
        mode = int(raw[pos + 14 : pos + 22], 16)
        filesize = int(raw[pos + 54 : pos + 62], 16)
        namesize = int(raw[pos + 94 : pos + 102], 16)
        name_start = pos + 110
        name = raw[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        data = raw[data_start:data_end]
        pos = (data_end + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, data)
    return entries


class LinuxAppDomainTests(unittest.TestCase):
    def test_app_kconfig_enables_required_virtio_fs_vsock_and_disables_bloat(self):
        cfg_path = app_builder.DEFAULT_APP_KCONFIG
        self.assertTrue(cfg_path.is_file(), f"missing kconfig: {cfg_path}")
        symbols = dd_builder.parse_kconfig_fragment(cfg_path)

        required_enabled = (
            "CONFIG_VIRTIO_MMIO",
            "CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES",
            "CONFIG_VIRTIO_FS",
            "CONFIG_FUSE_FS",
            "CONFIG_VIRTIO_VSOCKETS",
            "CONFIG_VSOCKETS",
            "CONFIG_VIRTIO_NET",
            "CONFIG_VIRTIO_CONSOLE",
            "CONFIG_SND_VIRTIO",
            "CONFIG_TMPFS",
            "CONFIG_SHMEM",
            "CONFIG_MEMFD_CREATE",
            "CONFIG_UNIX",
            "CONFIG_INET",
            "CONFIG_IA32_EMULATION",
            "CONFIG_FUTEX",
            "CONFIG_EPOLL",
            "CONFIG_EVENTFD",
            "CONFIG_SIGNALFD",
            "CONFIG_USERFAULTFD",
            "CONFIG_EXT4_FS",
            "CONFIG_SQUASHFS",
            "CONFIG_OVERLAY_FS",
        )
        for sym in required_enabled:
            self.assertEqual(
                symbols.get(sym),
                "y",
                f"rustic_app.config must enable {sym}=y (got {symbols.get(sym)!r})",
            )

        required_disabled = (
            "CONFIG_WLAN",
            "CONFIG_DRM_I915",
            "CONFIG_DRM_AMDGPU",
            "CONFIG_IWLWIFI",
            "CONFIG_BT",
            "CONFIG_NVME_CORE",
            "CONFIG_DEBUG_INFO",
        )
        for sym in required_disabled:
            self.assertEqual(
                symbols.get(sym),
                "n",
                f"rustic_app.config must disable {sym} (`# {sym} is not set`)",
            )

    def test_c_agent_make_test_static_elf_and_cross_language_app_ctrl_parity(self):
        agent_dir = app_builder.AGENT_SRC_DIR
        before_files = sorted(p.name for p in agent_dir.iterdir())

        with tempfile.TemporaryDirectory(prefix="rustic-app-agent-test-") as tmp:
            build_dir = Path(tmp)
            res = subprocess.run(
                ["make", "-C", str(agent_dir), f"BUILD_DIR={build_dir}", "all", "test"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"make all test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
            self.assertIn("ALL 6 C APP-AGENT UNIT TESTS PASSED", res.stdout)

            agent_bin = build_dir / "rustic-app-agent"
            test_bin = build_dir / "test_app_agent"
            self.assertTrue(agent_bin.is_file())
            self.assertTrue(test_bin.is_file())

            # Validate static x86-64 ELF with zero PT_INTERP.
            elf_info = dd_builder.validate_static_x86_64_elf(agent_bin.read_bytes())
            self.assertIn(elf_info["e_type"], ("ET_EXEC", "ET_DYN"))
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)
            self.assertGreaterEqual(elf_info["pt_load_count"], 1)

            if shutil.which("file"):
                file_out = subprocess.run(
                    ["file", str(agent_bin)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("ELF 64-bit", file_out)
                self.assertIn("x86-64", file_out)
                self.assertIn("statically linked", file_out)

            # Cross-language APP-CTRL v1 CRC-32 & resync parity: Python zlib.crc32 -> C parser.
            self.assertEqual(zlib.crc32(b"123456789") & 0xFFFFFFFF, 0xCBF43926)
            f_ping = encode_app_ctrl(APP_OP_PING, 101, b"py-to-c-rapp")
            f_bad = bytearray(encode_app_ctrl(APP_OP_PING, 102, b"corrupt-frame"))
            f_bad[-1] ^= 0xAA
            f_launch = encode_app_ctrl(APP_OP_LAUNCH_REQ, 103, b"app_id=firefox\ndomain=linux\n")
            wire_stream = b"\x00noise" + f_ping + bytes(f_bad) + f_launch

            verify = subprocess.run(
                [str(test_bin), "--verify-app-ctrl-stdin"],
                input=wire_stream,
                capture_output=True,
                check=True,
            )
            out_text = verify.stdout.decode("utf-8")
            self.assertIn("FRAME op=0x00fe seq=101 len=12 payload=py-to-c-rapp", out_text)
            self.assertIn("FRAME op=0x0012 seq=103 len=28 payload=app_id=firefox\ndomain=linux\n", out_text)
            self.assertIn("STATS decoded=2 crc_err=1", out_text)

        # Ensure source directory remained spotless (no binaries left in Git tree).
        after_files = sorted(p.name for p in agent_dir.iterdir())
        self.assertEqual(before_files, after_files)

    def test_live_unix_socket_e2e_session(self):
        with tempfile.TemporaryDirectory(prefix="rustic-app-e2e-") as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            agent_bin = build_dir / "rustic-app-agent"
            subprocess.run(
                [
                    "make",
                    "-C",
                    str(app_builder.AGENT_SRC_DIR),
                    f"BUILD_DIR={build_dir}",
                    f"OUT={agent_bin}",
                    "all",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            # Build mock sysroot & home directory with Firefox .desktop + NoDisplay + test helper.
            sysroot = root / "sysroot"
            home_dir = root / "home"
            (sysroot / "proc/sys/kernel").mkdir(parents=True)
            (sysroot / "proc/sys/kernel/osrelease").write_text("6.12.24-app\n", encoding="utf-8")
            (sysroot / "usr/bin").mkdir(parents=True)
            (sysroot / "usr/share/applications").mkdir(parents=True)
            (home_dir / ".local/share/applications").mkdir(parents=True)

            ff_bin = sysroot / "usr/bin/firefox"
            ff_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            ff_bin.chmod(0o755)

            evidence_file = home_dir / "launch_evidence.txt"
            probe_bin = sysroot / "usr/bin/rustic-env-probe"
            probe_bin.write_text(
                "#!/bin/sh\n"
                f'printf "ARGS=%s\\nMOZ=%s\\nWL=%s\\nHOME=%s\\n" "$*" "$MOZ_ENABLE_WAYLAND" "$WAYLAND_DISPLAY" "$HOME" > "{evidence_file}"\n',
                encoding="utf-8",
            )
            probe_bin.chmod(0o755)

            (sysroot / "usr/share/applications/firefox.desktop").write_text(
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=Mozilla Firefox\n"
                "Exec=/usr/bin/firefox --new-window %u\n"
                "Icon=firefox\n"
                "Categories=Network;WebBrowser;\n",
                encoding="utf-8",
            )
            (sysroot / "usr/share/applications/internal-hidden.desktop").write_text(
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=Hidden Service\n"
                "Exec=/usr/bin/hidden\n"
                "NoDisplay=true\n",
                encoding="utf-8",
            )

            sock_path = root / "app_ctrl.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))
            server.listen(1)
            server.settimeout(5.0)

            proc = subprocess.Popen(
                [
                    str(agent_bin),
                    "--socket",
                    str(sock_path),
                    "--sysroot",
                    str(sysroot),
                    "--home",
                    str(home_dir),
                    "--distro",
                    "alpine",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            conn: socket.socket | None = None
            try:
                conn, _ = server.accept()
                conn.setblocking(False)
                rx = bytearray()

                # 1. Unsolicited READY frame on connect.
                op, _seq, payload = recv_next_frame(conn, rx)
                self.assertEqual(op, APP_OP_READY)
                ready = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ready.get("kernel"), "6.12.24-app")
                self.assertEqual(ready.get("distro"), "alpine")
                self.assertEqual(ready.get("firefox"), "1")
                self.assertEqual(ready.get("wine"), "0")
                self.assertEqual(ready.get("home_mounted"), "1")
                self.assertEqual(ready.get("app_count"), "1")

                # 2. PING -> PONG roundtrip.
                conn.sendall(encode_app_ctrl(APP_OP_PING, 10, b"keepalive"))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq, payload), (APP_OP_PONG, 10, b"keepalive"))

                # 3. LIST_APPS -> discovers Firefox with %u stripped, skips NoDisplay.
                conn.sendall(encode_app_ctrl(APP_OP_LIST_APPS_REQ, 11))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LIST_APPS_RESP, 11))
                apps_tsv = payload.decode("utf-8")
                self.assertIn(
                    "firefox\tMozilla Firefox\t/usr/bin/firefox --new-window\tfirefox\tNetwork;WebBrowser;\n",
                    apps_tsv,
                )
                self.assertNotIn("internal-hidden", apps_tsv)

                # 4. LAUNCH benign probe script with args + URL (verifies env & argv safety).
                probe_req = (
                    f"app_id=env-probe\nexec={probe_bin}\narg=--flag alpha\n"
                    "url=https://rusticos.dev/?x=1&y=2\ndomain=linux\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 12, probe_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 12))
                lresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(lresp.get("status"), "ok")
                self.assertGreater(int(lresp["pid"]), 1)

                deadline = time.monotonic() + 3.0
                while not evidence_file.is_file() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(evidence_file.is_file(), "probe script did not run")
                ev_text = evidence_file.read_text(encoding="utf-8")
                self.assertIn("ARGS=--flag alpha https://rusticos.dev/?x=1&y=2", ev_text)
                self.assertIn("MOZ=1", ev_text)
                self.assertIn("WL=wayland-rustic", ev_text)
                self.assertIn(f"HOME={home_dir}", ev_text)

                # 5. LAUNCH long-running benign sleep command & verify LIST_PROCS.
                sleep_req = b"app_id=bg-sleep\nexec=/bin/sleep\narg=30\ndomain=linux\n"
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 13, sleep_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 13))
                sresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(sresp.get("status"), "ok")
                sleep_pid = int(sresp["pid"])
                self.assertGreater(sleep_pid, 1)

                conn.sendall(encode_app_ctrl(APP_OP_LIST_PROCS_REQ, 14))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LIST_PROCS_RESP, 14))
                procs_tsv = payload.decode("utf-8")
                self.assertIn(f"{sleep_pid}\tbg-sleep\trunning\t0\n", procs_tsv)

                # 6. CLIPBOARD_SYNC host_to_guest push + guest_to_host readback.
                clip_body = "RusticOS ↔ App-Domain clipboard sync ✓"
                clip_push = (
                    f"dir=host_to_guest\nmime=text/plain;charset=utf-8\n\n{clip_body}"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_CLIPBOARD_SYNC, 15, clip_push))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_CLIPBOARD_SYNC, 15))
                self.assertEqual(payload.decode("utf-8"), clip_push.decode("utf-8"))

                clip_pull = b"dir=guest_to_host\nmime=text/plain;charset=utf-8\n\n"
                conn.sendall(encode_app_ctrl(APP_OP_CLIPBOARD_SYNC, 16, clip_pull))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_CLIPBOARD_SYNC, 16))
                self.assertTrue(payload.decode("utf-8").endswith(f"\n\n{clip_body}"))

                # 7. KILL rejection for untracked PIDs (PID 1, host test PID, arbitrary PID).
                for bad_pid in (1, os.getpid(), 999999):
                    conn.sendall(
                        encode_app_ctrl(
                            APP_OP_KILL_REQ,
                            20,
                            f"pid={bad_pid}\nsignal=15\n".encode("utf-8"),
                        )
                    )
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_KILL_RESP, 20))
                    kresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(kresp.get("status"), "err")

                # 8. KILL tracked child PID cleanly and verify exited state.
                conn.sendall(
                    encode_app_ctrl(
                        APP_OP_KILL_REQ,
                        21,
                        f"pid={sleep_pid}\nsignal=15\n".encode("utf-8"),
                    )
                )
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_KILL_RESP, 21))
                kresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(kresp.get("status"), "ok")
                self.assertEqual(int(kresp["pid"]), sleep_pid)

                exited = False
                for _ in range(30):
                    conn.sendall(encode_app_ctrl(APP_OP_LIST_PROCS_REQ, 22))
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_LIST_PROCS_RESP, 22))
                    if f"{sleep_pid}\tbg-sleep\texited\t" in payload.decode("utf-8"):
                        exited = True
                        break
                    time.sleep(0.02)
                self.assertTrue(exited, "killed child was not reaped to exited state")

                # 9. Clean SHUTDOWN_REQ -> agent exits 0 promptly (no host sync()).
                conn.sendall(encode_app_ctrl(APP_OP_SHUTDOWN_REQ, 23))
                rc = proc.wait(timeout=5.0)
                self.assertEqual(rc, 0)
            finally:
                if conn is not None:
                    conn.close()
                server.close()
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

    def test_builder_plan_only_and_reproducible_offline_assembly(self):
        # 1. --plan-only CLI for Alpine & Debian LTS.
        plan_res = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_linux_app_domain.py"),
                "--distro",
                "alpine",
                "--profiles",
                "base,firefox,dev,wine",
                "--source",
                "lts-mini",
                "--plan-only",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        plan = json.loads(plan_res.stdout)
        self.assertEqual(plan["schema"], "rusticos-app-domain-plan-v1")
        self.assertEqual(plan["distro"], "alpine")
        self.assertEqual(plan["profiles"], ["base", "firefox", "dev", "wine"])
        self.assertIn("firefox", plan["packages"])
        self.assertIn("wine", plan["packages"])
        self.assertIn("MOZ_ENABLE_WAYLAND=1", plan["firefox_wayland_wrapper"])
        self.assertEqual(plan["spdx"]["spdx_version"], "SPDX-2.3")
        self.assertFalse(plan["spdx"]["tracked_in_git"])
        self.assertEqual(plan["vsock_ports"]["app_ctrl"], 5100)
        self.assertIn("lts_kernel_plan", plan)

        deb_plan = app_builder.plan_app_domain_build(
            distro="debian", profiles=["base", "firefox"], source="host"
        )
        self.assertIn("firefox-esr", deb_plan["packages"])

        # 2. Offline reproducible assembly with synthetic bzImage + mock rootfs.
        with tempfile.TemporaryDirectory(prefix="rustic-app-bundle-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.24-app"
            kernel.write_bytes(_make_synthetic_bzimage())

            mock_rootfs = root / "mock-rootfs"
            (mock_rootfs / "usr/share/applications").mkdir(parents=True)
            (mock_rootfs / "usr/share/applications/firefox.desktop").write_text(
                "[Desktop Entry]\nType=Application\nName=Firefox\nExec=/usr/bin/rustic-firefox-launch %u\n",
                encoding="utf-8",
            )
            (mock_rootfs / "etc").mkdir(parents=True)
            (mock_rootfs / "etc/os-release").write_text('ID=alpine\nNAME="Alpine Linux"\n', encoding="utf-8")

            out1 = root / "out1"
            out2 = root / "out2"
            for out_dir in (out1, out2):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(TOOLS_DIR / "build_linux_app_domain.py"),
                        "--distro",
                        "alpine",
                        "--profiles",
                        "base,firefox",
                        "--source",
                        "host",
                        "--kernel",
                        str(kernel),
                        "--mock-rootfs",
                        str(mock_rootfs),
                        "--out",
                        str(out_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("App-Domain bundle ready", res.stdout)

            self.assertTrue((out1 / "bzImage").is_file())
            self.assertTrue((out1 / "initramfs-app.cpio.gz").is_file())
            self.assertTrue((out1 / "manifest.json").is_file())

            # Reproducibility: identical inputs -> byte-identical initramfs.
            self.assertEqual(
                (out1 / "initramfs-app.cpio.gz").read_bytes(),
                (out2 / "initramfs-app.cpio.gz").read_bytes(),
            )

            manifest = json.loads((out1 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "rusticos-app-domain-v1")
            self.assertEqual(manifest["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertFalse(manifest["spdx"]["tracked_in_git"])
            self.assertEqual(manifest["init_kind"], "rustic-app-agent-elf")
            self.assertEqual(manifest["rootfs_file_count"], 2)
            self.assertEqual(
                manifest["initramfs_sha256"],
                dd_builder.sha256_bytes((out1 / "initramfs-app.cpio.gz").read_bytes()),
            )

            entries = _parse_cpio_entries((out1 / "initramfs-app.cpio.gz").read_bytes())
            self.assertIn("init", entries)
            init_mode, init_data = entries["init"]
            self.assertEqual(init_mode, 0o100755)
            elf_info = dd_builder.validate_static_x86_64_elf(init_data)
            self.assertEqual(elf_info["pt_interp_count"], 0)

            self.assertIn("etc/rustic-app-domain.conf", entries)
            conf_text = entries["etc/rustic-app-domain.conf"][1].decode("utf-8")
            self.assertIn("distro=alpine\n", conf_text)
            self.assertIn("profiles=base,firefox\n", conf_text)
            self.assertIn("virtiofs_home_tag=rustic_home\n", conf_text)
            self.assertIn("vsock_app_ctrl_port=5100\n", conf_text)

            self.assertIn("usr/bin/rustic-firefox-launch", entries)
            ff_mode, ff_script = entries["usr/bin/rustic-firefox-launch"]
            self.assertEqual(ff_mode, 0o100755)
            self.assertIn("MOZ_ENABLE_WAYLAND=1", ff_script.decode("utf-8"))

            self.assertIn("usr/share/applications/firefox.desktop", entries)


if __name__ == "__main__":
    unittest.main()
