# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host unit & live mock-wine64/msiexec E2E tests for M104
Windows App-Domain (Wine64/WoW64 + DXVK/Proton):
- Static C11 `rustic-app-agent` build, zero PT_INTERP check, and C Wine unit tests
- Cross-language Python <-> C `APP-CTRL v1` wire parity for Wine opcodes `0x0030..0x0033`
- Live Unix-socket E2E session against compiled static `rustic-app-agent` with mock
  `wine64`, `msiexec`, and DXVK library inside `<sysroot>`:
  1. `APP_OP_READY` reports `wine=1`, `wine_runtime=wine-wow64`, `dxvk=1`
  2. `.exe` launch (`domain=windows`, `prefix=notepadpp`) creates isolated prefix and
     invokes mock `wine64` with exact `WINEPREFIX`, `WINEARCH`, `WAYLAND_DISPLAY`,
     `WINEDLLOVERRIDES`, `DXVK_STATE_CACHE_PATH`, `DXVK_LOG_LEVEL`, and `HOME`
  3. `.msi` launch (`domain=windows`, `prefix=installer-app`) invokes mock
     `msiexec /i <path.msi>` inside its own isolated prefix
  4. `APP_OP_WINE_PREFIX_LIST_REQ` reports both isolated prefixes with runtime/dxvk/exe_count
  5. `APP_OP_WINE_PREFIX_RESET_REQ` rejects `../home` & symlink escapes, safely resets
     `notepadpp` (even with an internal symlink to `<home>`), and preserves both
     `installer-app` and `<home>` untouched
- Offline Windows App-Domain builder (`tools/build_win_app_domain.py`) `--plan-only`
  for `wine-wow64` & `proton-ge` and reproducible `--mock-rootfs` assembly producing
  byte-identical `initramfs-win.cpio.gz` + SPDX-2.3 `manifest.json`.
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
import build_win_app_domain as win_builder  # noqa: E402

APP_MAGIC = b"RAPP"
APP_VERSION = 1
APP_OP_HELLO = 0x0001
APP_OP_READY = 0x0002
APP_OP_LIST_APPS_REQ = 0x0010
APP_OP_LIST_APPS_RESP = 0x0011
APP_OP_LAUNCH_REQ = 0x0012
APP_OP_LAUNCH_RESP = 0x0013
APP_OP_WINE_PREFIX_LIST_REQ = 0x0030
APP_OP_WINE_PREFIX_LIST_RESP = 0x0031
APP_OP_WINE_PREFIX_RESET_REQ = 0x0032
APP_OP_WINE_PREFIX_RESET_RESP = 0x0033
APP_OP_SHUTDOWN_REQ = 0x0100


def encode_app_ctrl(opcode: int, seq: int, payload: bytes = b"") -> bytes:
    """Reference Python `APP-CTRL v1` encoder using IEEE 802.3 `zlib.crc32`."""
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


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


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


def _wait_for_file(path: Path, timeout: float = 3.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file() and path.stat().st_size > 0:
            return path.read_text(encoding="utf-8")
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for capture file {path}")


class WinAppDomainTests(unittest.TestCase):
    def test_c_agent_wine_unit_tests_and_wire_parity(self):
        agent_dir = app_builder.AGENT_SRC_DIR
        before_files = sorted(p.name for p in agent_dir.iterdir())

        with tempfile.TemporaryDirectory(prefix="rustic-win-agent-test-") as tmp:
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
            self.assertIn("ALL 4 C WINE-MGR UNIT TESTS PASSED", res.stdout)

            agent_bin = build_dir / "rustic-app-agent"
            test_bin = build_dir / "test_app_agent"
            elf_info = dd_builder.validate_static_x86_64_elf(agent_bin.read_bytes())
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)

            # Verify cross-language wire parity for Wine opcodes 0x0030..0x0033.
            f_list = encode_app_ctrl(APP_OP_WINE_PREFIX_LIST_REQ, 301, b"")
            f_reset = encode_app_ctrl(APP_OP_WINE_PREFIX_RESET_REQ, 302, b"prefix=notepadpp\n")
            f_resp = encode_app_ctrl(
                APP_OP_WINE_PREFIX_RESET_RESP,
                303,
                b"status=ok\nprefix=notepadpp\nerror=\n",
            )
            verify = subprocess.run(
                [str(test_bin), "--verify-app-ctrl-stdin"],
                input=f_list + f_reset + f_resp,
                capture_output=True,
                check=True,
            )
            out_text = verify.stdout.decode("utf-8")
            self.assertIn("FRAME op=0x0030 seq=301 len=0 payload=", out_text)
            self.assertIn("FRAME op=0x0032 seq=302 len=17 payload=prefix=notepadpp\n", out_text)
            self.assertIn(
                "FRAME op=0x0033 seq=303 len=34 payload=status=ok\nprefix=notepadpp\nerror=\n",
                out_text,
            )
            self.assertIn("STATS decoded=3 crc_err=0", out_text)

        after_files = sorted(p.name for p in agent_dir.iterdir())
        self.assertEqual(before_files, after_files)

    def test_live_mock_wine64_and_msiexec_e2e(self):
        with tempfile.TemporaryDirectory(prefix="rustic-win-e2e-") as tmp:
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

            sysroot = root / "sysroot"
            home_dir = root / "home"
            wine_root = root / "wine_root"
            (sysroot / "proc/sys/kernel").mkdir(parents=True)
            (sysroot / "proc/sys/kernel/osrelease").write_text("6.12.24-win\n", encoding="utf-8")
            (sysroot / "usr/bin").mkdir(parents=True)
            (sysroot / "usr/lib/dxvk").mkdir(parents=True)
            (sysroot / "usr/share/applications").mkdir(parents=True)
            (home_dir / "Downloads").mkdir(parents=True)
            wine_root.mkdir(parents=True)

            # Precious user file in /home that must NEVER be touched by any Wine prefix reset.
            home_doc = home_dir / "user-doc.txt"
            home_doc.write_text("RusticOS user data survives prefix reset\n", encoding="utf-8")

            # Mock DXVK DLL under sysroot so agent detects dxvk=1.
            (sysroot / "usr/lib/dxvk/d3d11.dll").write_text("mock-dxvk-d3d11\n", encoding="utf-8")

            wine_capture = root / "wine64_capture.txt"
            msi_capture = root / "msiexec_capture.txt"

            mock_wine64 = sysroot / "usr/bin/wine64"
            mock_wine64.write_text(
                "#!/bin/sh\n"
                f'cat > "{wine_capture}" <<EOF\n'
                "BIN=wine64\n"
                "ARGV=$*\n"
                "WINEPREFIX=$WINEPREFIX\n"
                "WINEARCH=$WINEARCH\n"
                "WAYLAND_DISPLAY=$WAYLAND_DISPLAY\n"
                "WINEDLLOVERRIDES=$WINEDLLOVERRIDES\n"
                "DXVK_STATE_CACHE_PATH=$DXVK_STATE_CACHE_PATH\n"
                "DXVK_LOG_LEVEL=$DXVK_LOG_LEVEL\n"
                "HOME=$HOME\n"
                "EOF\n"
                "exit 0\n",
                encoding="utf-8",
            )
            mock_wine64.chmod(0o755)

            mock_msiexec = sysroot / "usr/bin/msiexec"
            mock_msiexec.write_text(
                "#!/bin/sh\n"
                f'cat > "{msi_capture}" <<EOF\n'
                "BIN=msiexec\n"
                "ARGV=$*\n"
                "WINEPREFIX=$WINEPREFIX\n"
                "WINEARCH=$WINEARCH\n"
                "WAYLAND_DISPLAY=$WAYLAND_DISPLAY\n"
                "WINEDLLOVERRIDES=$WINEDLLOVERRIDES\n"
                "DXVK_STATE_CACHE_PATH=$DXVK_STATE_CACHE_PATH\n"
                "DXVK_LOG_LEVEL=$DXVK_LOG_LEVEL\n"
                "HOME=$HOME\n"
                "EOF\n"
                "exit 0\n",
                encoding="utf-8",
            )
            mock_msiexec.chmod(0o755)

            exe_target = home_dir / "Downloads/notepad++.exe"
            exe_target.write_bytes(b"MZ-mock-exe")
            msi_target = home_dir / "Downloads/ToolSetup.MSI"
            msi_target.write_bytes(b"MSI-mock-installer")

            sock_path = root / "win_ctrl.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))
            server.listen(1)
            server.settimeout(5.0)

            env = dict(os.environ)
            env.pop("RUSTIC_WINE_BIN", None)
            env.pop("RUSTIC_WINE_MSIEXEC", None)
            env.pop("RUSTIC_WINE_DXVK", None)

            proc = subprocess.Popen(
                [
                    str(agent_bin),
                    "--socket",
                    str(sock_path),
                    "--sysroot",
                    str(sysroot),
                    "--home",
                    str(home_dir),
                    "--wine-root",
                    str(wine_root),
                    "--distro",
                    "debian",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            conn: socket.socket | None = None
            try:
                conn, _ = server.accept()
                conn.setblocking(False)
                rx = bytearray()

                # 1. APP_OP_READY reports wine=1, wine_runtime=wine-wow64, dxvk=1.
                op, _seq, payload = recv_next_frame(conn, rx)
                self.assertEqual(op, APP_OP_READY)
                ready = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ready.get("kernel"), "6.12.24-win")
                self.assertEqual(ready.get("distro"), "debian")
                self.assertEqual(ready.get("wine"), "1")
                self.assertEqual(ready.get("wine_runtime"), "wine-wow64")
                self.assertEqual(ready.get("dxvk"), "1")
                self.assertEqual(ready.get("wine_prefixes"), "0")
                self.assertEqual(ready.get("home_mounted"), "1")

                # 2. Launch `.exe` inside isolated `notepadpp` prefix.
                exe_req = (
                    f"app_id=notepadpp\n"
                    f"exec={exe_target}\n"
                    f"arg=--multiInst {home_doc}\n"
                    f"domain=windows\n"
                    f"prefix=notepadpp\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 10, exe_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 10))
                lresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(lresp.get("status"), "ok", lresp)
                self.assertGreater(int(lresp["pid"]), 1)

                npp_prefix = (wine_root / "notepadpp").resolve()
                self.assertTrue(npp_prefix.is_dir())
                self.assertEqual(npp_prefix.stat().st_mode & 0o777, 0o700)
                self.assertTrue((npp_prefix / "drive_c").is_dir())
                self.assertTrue((npp_prefix / "dxvk").is_dir())
                self.assertTrue((npp_prefix / ".rustic-prefix.meta").is_file())

                wine_cap = parse_kv(_wait_for_file(wine_capture))
                self.assertEqual(wine_cap.get("BIN"), "wine64")
                self.assertEqual(wine_cap.get("ARGV"), f"{exe_target} --multiInst {home_doc}")
                self.assertEqual(wine_cap.get("WINEPREFIX"), str(npp_prefix))
                self.assertEqual(wine_cap.get("WINEARCH"), "win64")
                self.assertEqual(wine_cap.get("WAYLAND_DISPLAY"), "wayland-rustic")
                self.assertEqual(wine_cap.get("WINEDLLOVERRIDES"), "mscoree,mshtml=")
                self.assertEqual(wine_cap.get("DXVK_STATE_CACHE_PATH"), str(npp_prefix / "dxvk"))
                self.assertEqual(wine_cap.get("DXVK_LOG_LEVEL"), "none")
                self.assertEqual(wine_cap.get("HOME"), str(home_dir))

                # Seed installed Windows .exe + .rustic-apps.tsv inside notepadpp to test exe_count & LIST_APPS.
                prog_dir = npp_prefix / "drive_c/Program Files/Notepad++"
                prog_dir.mkdir(parents=True)
                (prog_dir / "notepad++.exe").write_bytes(b"MZ")
                (npp_prefix / ".rustic-apps.tsv").write_text(
                    "npp-updater\tNotepad Updater\t/var/apps/wine/notepadpp/updater.exe\twine\tUtility;\n",
                    encoding="utf-8",
                )

                # 3. Launch `.msi` inside its OWN isolated `installer-app` prefix.
                msi_req = (
                    f"app_id=installer-app\n"
                    f"exec={msi_target}\n"
                    f"arg=/qn\n"
                    f"domain=windows\n"
                    f"prefix=installer-app\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 11, msi_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 11))
                mresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(mresp.get("status"), "ok", mresp)
                self.assertGreater(int(mresp["pid"]), 1)

                inst_prefix = (wine_root / "installer-app").resolve()
                self.assertTrue(inst_prefix.is_dir())
                self.assertNotEqual(inst_prefix, npp_prefix)

                msi_cap = parse_kv(_wait_for_file(msi_capture))
                self.assertEqual(msi_cap.get("BIN"), "msiexec")
                self.assertEqual(msi_cap.get("ARGV"), f"/i {msi_target} /qn")
                self.assertEqual(msi_cap.get("WINEPREFIX"), str(inst_prefix))
                self.assertEqual(msi_cap.get("WINEARCH"), "win64")
                self.assertEqual(msi_cap.get("WAYLAND_DISPLAY"), "wayland-rustic")
                self.assertEqual(msi_cap.get("DXVK_STATE_CACHE_PATH"), str(inst_prefix / "dxvk"))
                self.assertEqual(msi_cap.get("HOME"), str(home_dir))

                # 4. APP_OP_WINE_PREFIX_LIST_REQ reports both isolated prefixes with runtime/dxvk/exe_count.
                conn.sendall(encode_app_ctrl(APP_OP_WINE_PREFIX_LIST_REQ, 12))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_WINE_PREFIX_LIST_RESP, 12))
                prefix_tsv = payload.decode("utf-8")
                self.assertIn("installer-app\twine-wow64\t1\t0\tready\n", prefix_tsv)
                self.assertIn("notepadpp\twine-wow64\t1\t2\tready\n", prefix_tsv)

                # Also verify APP_OP_LIST_APPS_REQ discovers Windows apps inside Wine prefixes.
                conn.sendall(encode_app_ctrl(APP_OP_LIST_APPS_REQ, 13))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LIST_APPS_RESP, 13))
                apps_tsv = payload.decode("utf-8")
                self.assertIn("notepad++.exe", apps_tsv)
                self.assertIn("npp-updater", apps_tsv)

                # 5. APP_OP_WINE_PREFIX_RESET_REQ traversal & symlink safety checks.
                # Plant both an internal symlink (simulating Wine dosdevices -> /home) and a top-level symlink escape.
                os.symlink(str(home_dir), str(npp_prefix / "drive_c/dosdevices_home"))
                os.symlink(str(home_dir), str(wine_root / "escape-link"))

                for bad_prefix, expected_err in (
                    ("../home", "invalid_prefix"),
                    (".hidden", "invalid_prefix"),
                    ("a/b", "invalid_prefix"),
                    ("escape-link", "symlink_rejected"),
                ):
                    conn.sendall(
                        encode_app_ctrl(
                            APP_OP_WINE_PREFIX_RESET_REQ,
                            20,
                            f"prefix={bad_prefix}\n".encode("utf-8"),
                        )
                    )
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_WINE_PREFIX_RESET_RESP, 20))
                    rresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(rresp.get("status"), "err", rresp)
                    self.assertEqual(rresp.get("error"), expected_err, rresp)

                # Safely reset `notepadpp`: removes notepadpp without following symlink into /home or touching installer-app!
                conn.sendall(
                    encode_app_ctrl(
                        APP_OP_WINE_PREFIX_RESET_REQ,
                        21,
                        b"prefix=notepadpp\n",
                    )
                )
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_WINE_PREFIX_RESET_RESP, 21))
                ok_resp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ok_resp.get("status"), "ok", ok_resp)
                self.assertEqual(ok_resp.get("prefix"), "notepadpp")
                self.assertEqual(ok_resp.get("error"), "")

                self.assertFalse(npp_prefix.exists(), "notepadpp prefix was not removed")
                self.assertTrue(inst_prefix.is_dir(), "installer-app prefix must remain untouched")
                self.assertTrue(home_doc.is_file(), "/home user file must remain untouched")
                self.assertEqual(
                    home_doc.read_text(encoding="utf-8"),
                    "RusticOS user data survives prefix reset\n",
                )

                # Confirm WINE_PREFIX_LIST now reports only installer-app.
                conn.sendall(encode_app_ctrl(APP_OP_WINE_PREFIX_LIST_REQ, 22))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_WINE_PREFIX_LIST_RESP, 22))
                after_tsv = payload.decode("utf-8")
                self.assertIn("installer-app\twine-wow64\t1\t0\tready\n", after_tsv)
                self.assertNotIn("notepadpp", after_tsv)

                # Clean shutdown (no host sync()).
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

    def test_win_builder_plan_only_and_reproducible_mock_rootfs(self):
        # 1. --plan-only for wine-wow64 (debian + dxvk + lts-mini).
        plan_wow64 = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_win_app_domain.py"),
                "--runtime",
                "wine-wow64",
                "--graphics",
                "dxvk",
                "--distro",
                "debian",
                "--source",
                "lts-mini",
                "--plan-only",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        p1 = json.loads(plan_wow64.stdout)
        self.assertEqual(p1["schema"], "rusticos-win-app-domain-plan-v1")
        self.assertEqual(p1["domain"], "windows")
        self.assertEqual(p1["runtime"], "wine-wow64")
        self.assertEqual(p1["graphics"], "dxvk")
        self.assertTrue(p1["dxvk_enabled"])
        for pkg in ("wine64", "wine32", "winetricks", "dxvk", "vkd3d", "mesa-vulkan-drivers"):
            self.assertIn(pkg, p1["packages"])
        self.assertTrue(any("fonts" in pkg for pkg in p1["packages"]))
        self.assertEqual(p1["wow64_kconfig"]["CONFIG_IA32_EMULATION"], "y")
        self.assertEqual(p1["wine_wayland_driver"], "winewayland.drv")
        self.assertIn('"Graphics"="wayland"', p1["winewayland_reg"])
        self.assertEqual(p1["spdx"]["spdx_version"], "SPDX-2.3")
        self.assertFalse(p1["spdx"]["tracked_in_git"])
        self.assertIn("lts_kernel_plan", p1)

        # 2. --plan-only for proton-ge (alpine + vkd3d + host).
        plan_proton = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_win_app_domain.py"),
                "--runtime",
                "proton-ge",
                "--graphics",
                "vkd3d",
                "--distro",
                "alpine",
                "--source",
                "host",
                "--plan-only",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        p2 = json.loads(plan_proton.stdout)
        self.assertEqual(p2["runtime"], "proton-ge")
        self.assertEqual(p2["graphics"], "vkd3d")
        self.assertIn("proton-ge-custom", p2["packages"])
        self.assertIn("vkd3d", p2["packages"])
        self.assertEqual(p2["spdx"]["wine_runtime"], "proton-ge")
        self.assertFalse(p2["spdx"]["tracked_in_git"])

        # 3. Reproducible offline --mock-rootfs build producing initramfs-win.cpio.gz + SPDX-2.3 manifest.json.
        with tempfile.TemporaryDirectory(prefix="rustic-win-bundle-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.24-win"
            kernel.write_bytes(_make_synthetic_bzimage())

            mock_rootfs = root / "mock-win-rootfs"
            (mock_rootfs / "usr/bin").mkdir(parents=True)
            (mock_rootfs / "usr/lib/dxvk").mkdir(parents=True)
            (mock_rootfs / "etc").mkdir(parents=True)
            (mock_rootfs / "etc/os-release").write_text('ID=debian\nNAME="Debian"\n', encoding="utf-8")
            (mock_rootfs / "usr/bin/wine64").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (mock_rootfs / "usr/bin/wine64").chmod(0o755)
            (mock_rootfs / "usr/lib/dxvk/d3d11.dll").write_text("mock-dxvk\n", encoding="utf-8")

            out1 = root / "out1"
            out2 = root / "out2"
            for out_dir in (out1, out2):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(TOOLS_DIR / "build_win_app_domain.py"),
                        "--runtime",
                        "wine-wow64",
                        "--graphics",
                        "dxvk",
                        "--distro",
                        "debian",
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
                self.assertIn("Windows App-Domain bundle ready", res.stdout)

            self.assertTrue((out1 / "bzImage").is_file())
            self.assertTrue((out1 / "initramfs-win.cpio.gz").is_file())
            self.assertTrue((out1 / "manifest.json").is_file())

            # Byte-for-byte reproducibility across independent runs.
            initrd1 = (out1 / "initramfs-win.cpio.gz").read_bytes()
            initrd2 = (out2 / "initramfs-win.cpio.gz").read_bytes()
            self.assertEqual(initrd1, initrd2)

            manifest = json.loads((out1 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "rusticos-win-app-domain-v1")
            self.assertEqual(manifest["domain"], "windows")
            self.assertEqual(manifest["runtime"], "wine-wow64")
            self.assertEqual(manifest["graphics"], "dxvk")
            self.assertTrue(manifest["dxvk_enabled"])
            self.assertEqual(manifest["init_kind"], "rustic-app-agent-elf")
            self.assertEqual(manifest["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertFalse(manifest["spdx"]["tracked_in_git"])
            self.assertEqual(manifest["rootfs_file_count"], 3)
            self.assertEqual(manifest["initramfs_sha256"], dd_builder.sha256_bytes(initrd1))

            entries = _parse_cpio_entries(initrd1)
            self.assertIn("init", entries)
            init_mode, init_data = entries["init"]
            self.assertEqual(init_mode, 0o100755)
            self.assertEqual(dd_builder.validate_static_x86_64_elf(init_data)["pt_interp_count"], 0)

            self.assertIn("usr/bin/rustic-wayland-bridge", entries)
            wb_mode, wb_data = entries["usr/bin/rustic-wayland-bridge"]
            self.assertEqual(wb_mode, 0o100755)
            self.assertEqual(dd_builder.validate_static_x86_64_elf(wb_data)["pt_interp_count"], 0)

            self.assertIn("etc/rustic-win-domain.conf", entries)
            conf_text = entries["etc/rustic-win-domain.conf"][1].decode("utf-8")
            self.assertIn("domain=windows\n", conf_text)
            self.assertIn("runtime=wine-wow64\n", conf_text)
            self.assertIn("graphics=dxvk\n", conf_text)
            self.assertIn("dxvk=1\n", conf_text)
            self.assertIn("wine_prefix_root=/var/apps/wine\n", conf_text)

            self.assertIn("usr/bin/rustic-wine-launch", entries)
            wl_mode, wl_script = entries["usr/bin/rustic-wine-launch"]
            self.assertEqual(wl_mode, 0o100755)
            wl_text = wl_script.decode("utf-8")
            self.assertIn("WINEARCH", wl_text)
            self.assertIn("WAYLAND_DISPLAY", wl_text)
            self.assertIn("DXVK_STATE_CACHE_PATH", wl_text)
            self.assertIn("msiexec /i", wl_text)

            self.assertIn("etc/rustic-win-domain/winewayland.reg", entries)
            reg_text = entries["etc/rustic-win-domain/winewayland.reg"][1].decode("utf-8")
            self.assertIn('"Graphics"="wayland"', reg_text)

            self.assertIn("usr/bin/wine64", entries)
            self.assertIn("usr/lib/dxvk/d3d11.dll", entries)


if __name__ == "__main__":
    unittest.main()
