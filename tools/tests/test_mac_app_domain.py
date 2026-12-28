# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host unit & live mock-darling E2E tests for M106 macOS App-Domain
(Darling userspace `darlingserver` + `.app`/Mach-O/`.dmg`/`.pkg` manager):
- Static C11 `rustic-app-agent` build, zero PT_INTERP check, and all 14 C unit tests
- Cross-language Python <-> C `APP-CTRL v1` wire parity for macOS opcodes `0x0040..0x0043`
- Live Unix-socket E2E session against compiled static `rustic-app-agent` with mock
  `darling` + `Xwayland` inside `<sysroot>`:
  1. `APP_OP_READY` reports `mac=1`, `mac_runtime=darling`, `mac_gui=1`, `mac_prefixes=0`
  2. Launching `DemoTool.app` (`domain=macos`, `prefix=demotool`) parses `Info.plist`,
     validates x86-64 Mach-O, creates isolated `0700` `DPREFIX=<mac_root>/demotool`,
     and invokes mock `darling shell .../Contents/MacOS/DemoTool` with exact env vars
     (`DPREFIX`, `WAYLAND_DISPLAY`, `GDK_BACKEND`, `RUSTIC_MAC_DOMAIN`, `HOME`)
  3. Launching `ArmOnly.app` (and ARM64-only Universal Fat `.app`) fails cleanly with
     `status=err` + `error=macho_arm64_unsupported` (and creates no orphan prefix)
  4. Launching `.pkg` and `.dmg` in their own isolated prefixes invokes
     `darling shell installer -pkg <target> -target /` and
     `darling shell hdiutil attach <target>`
  5. `APP_OP_MAC_PREFIX_LIST_REQ` lists isolated prefixes with runtime/gui/app_count/status;
     `APP_OP_LIST_APPS_REQ` discovers `Applications/*.app` (`CFBundleName`) + `.rustic-mac-apps.tsv`;
     `APP_OP_MAC_PREFIX_RESET_REQ` rejects `../home` & symlink escapes, resets `demotool`
     safely without following internal symlinks, and preserves sibling prefixes & `/home`
- Offline macOS App-Domain builder (`tools/build_mac_app_domain.py`) `--plan-only`
  and reproducible `--mock-rootfs` assembly producing byte-identical
  `initramfs-mac.cpio.gz`, `bzImage`, and SPDX-2.3 `manifest.json`.
"""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import select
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
import build_mac_app_domain as mac_builder  # noqa: E402

APP_MAGIC = b"RAPP"
APP_VERSION = 1
APP_OP_HELLO = 0x0001
APP_OP_READY = 0x0002
APP_OP_LIST_APPS_REQ = 0x0010
APP_OP_LIST_APPS_RESP = 0x0011
APP_OP_LAUNCH_REQ = 0x0012
APP_OP_LAUNCH_RESP = 0x0013
APP_OP_MAC_PREFIX_LIST_REQ = 0x0040
APP_OP_MAC_PREFIX_LIST_RESP = 0x0041
APP_OP_MAC_PREFIX_RESET_REQ = 0x0042
APP_OP_MAC_PREFIX_RESET_RESP = 0x0043
APP_OP_SHUTDOWN_REQ = 0x0100

MACHO_MAGIC_64 = 0xFEEDFACF
MACHO_FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C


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


def _make_macho_thin_64(cputype: int) -> bytes:
    """Synthesize a minimal valid 32-byte 64-bit little-endian Mach-O header."""
    return struct.pack("<IIIIIIII", MACHO_MAGIC_64, cputype, 3, 2, 0, 0, 0, 0)


def _make_macho_fat(cputypes: list[int]) -> bytes:
    """Synthesize a big-endian Universal Fat Mach-O header with the given arch slices."""
    out = bytearray(struct.pack(">II", MACHO_FAT_MAGIC, len(cputypes)))
    offset = 4096
    for cpu in cputypes:
        out.extend(struct.pack(">IIIII", cpu, 3, offset, 32, 12))
        offset += 4096
    return bytes(out)


def _create_mock_app_bundle(
    parent_dir: Path,
    bundle_name: str,
    exec_name: str,
    display_name: str,
    binary_bytes: bytes,
) -> Path:
    bundle = parent_dir / bundle_name
    macos_dir = bundle / "Contents/MacOS"
    macos_dir.mkdir(parents=True)
    plist = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        f"  <key>CFBundleName</key>\n  <string>{display_name}</string>\n"
        f"  <key>CFBundleExecutable</key>\n  <string>{exec_name}</string>\n"
        f"  <key>CFBundleIdentifier</key>\n  <string>org.rusticos.{exec_name.lower()}</string>\n"
        "</dict>\n"
        "</plist>\n"
    )
    (bundle / "Contents/Info.plist").write_text(plist, encoding="utf-8")
    exe_path = macos_dir / exec_name
    exe_path.write_bytes(binary_bytes)
    exe_path.chmod(0o755)
    return bundle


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


class MacAppDomainTests(unittest.TestCase):
    def test_c_agent_mac_unit_tests_and_wire_parity(self):
        agent_dir = app_builder.AGENT_SRC_DIR
        before_files = sorted(p.name for p in agent_dir.iterdir())

        with tempfile.TemporaryDirectory(prefix="rustic-mac-agent-test-") as tmp:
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
            self.assertIn("ALL 4 C MAC-MGR UNIT TESTS PASSED (TOTAL 14)", res.stdout)

            agent_bin = build_dir / "rustic-app-agent"
            test_bin = build_dir / "test_app_agent"
            elf_info = dd_builder.validate_static_x86_64_elf(agent_bin.read_bytes())
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)

            # Verify cross-language wire parity for macOS opcodes 0x0040..0x0043.
            f_list_req = encode_app_ctrl(APP_OP_MAC_PREFIX_LIST_REQ, 401, b"")
            f_list_resp = encode_app_ctrl(
                APP_OP_MAC_PREFIX_LIST_RESP,
                402,
                b"homebrew\tdarling\t1\t2\tready\n",
            )
            f_reset_req = encode_app_ctrl(APP_OP_MAC_PREFIX_RESET_REQ, 403, b"prefix=demotool\n")
            f_reset_resp = encode_app_ctrl(
                APP_OP_MAC_PREFIX_RESET_RESP,
                404,
                b"status=ok\nprefix=demotool\nerror=\n",
            )
            verify = subprocess.run(
                [str(test_bin), "--verify-app-ctrl-stdin"],
                input=f_list_req + f_list_resp + f_reset_req + f_reset_resp,
                capture_output=True,
                check=True,
            )
            out_text = verify.stdout.decode("utf-8")
            self.assertIn("FRAME op=0x0040 seq=401 len=0 payload=", out_text)
            self.assertIn(
                "FRAME op=0x0041 seq=402 len=27 payload=homebrew\tdarling\t1\t2\tready\n",
                out_text,
            )
            self.assertIn("FRAME op=0x0042 seq=403 len=16 payload=prefix=demotool\n", out_text)
            self.assertIn(
                "FRAME op=0x0043 seq=404 len=33 payload=status=ok\nprefix=demotool\nerror=\n",
                out_text,
            )
            self.assertIn("STATS decoded=4 crc_err=0", out_text)

        after_files = sorted(p.name for p in agent_dir.iterdir())
        self.assertEqual(before_files, after_files)

    def test_live_mock_darling_e2e(self):
        with tempfile.TemporaryDirectory(prefix="rustic-mac-e2e-") as tmp:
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
            mac_root = root / "mac_root"
            (sysroot / "proc/sys/kernel").mkdir(parents=True)
            (sysroot / "proc/sys/kernel/osrelease").write_text("6.12.24-mac\n", encoding="utf-8")
            (sysroot / "usr/bin").mkdir(parents=True)
            (sysroot / "usr/share/applications").mkdir(parents=True)
            (home_dir / "Downloads").mkdir(parents=True)
            mac_root.mkdir(parents=True)

            # Precious user file in /home that MUST survive every reset / symlink attack.
            home_doc = home_dir / "user-doc.txt"
            home_doc.write_text("RusticOS user data survives macOS prefix reset\n", encoding="utf-8")

            # Mock Xwayland under sysroot so agent detects mac_gui=1.
            mock_xwayland = sysroot / "usr/bin/Xwayland"
            mock_xwayland.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mock_xwayland.chmod(0o755)

            capture_dir = root / "captures"
            capture_dir.mkdir(parents=True)

            # Mock `darling` binary recording exact argv and isolated env vars per prefix.
            mock_darling = sysroot / "usr/bin/darling"
            mock_darling.write_text(
                "#!/bin/sh\n"
                'PFX_NAME="$(basename "$DPREFIX")"\n'
                f'OUT="{capture_dir}/$PFX_NAME.txt"\n'
                'cat > "$OUT" <<EOF\n'
                "BIN=darling\n"
                "ARGV=$*\n"
                "DPREFIX=$DPREFIX\n"
                "WAYLAND_DISPLAY=$WAYLAND_DISPLAY\n"
                "GDK_BACKEND=$GDK_BACKEND\n"
                "RUSTIC_MAC_DOMAIN=$RUSTIC_MAC_DOMAIN\n"
                "HOME=$HOME\n"
                "EOF\n"
                "exit 0\n",
                encoding="utf-8",
            )
            mock_darling.chmod(0o755)

            # Build real mock .app bundles (x86_64 thin, universal fat, arm64-only thin & fat) + .pkg + .dmg.
            downloads = home_dir / "Downloads"
            demo_app = _create_mock_app_bundle(
                downloads,
                "DemoTool.app",
                "DemoTool",
                "Demo Tool",
                _make_macho_thin_64(CPU_TYPE_X86_64),
            )
            universal_app = _create_mock_app_bundle(
                downloads,
                "UniversalTool.app",
                "UniversalTool",
                "Universal Tool",
                _make_macho_fat([CPU_TYPE_ARM64, CPU_TYPE_X86_64]),
            )
            arm_only_app = _create_mock_app_bundle(
                downloads,
                "ArmOnly.app",
                "ArmOnly",
                "ARM Only",
                _make_macho_thin_64(CPU_TYPE_ARM64),
            )
            fat_arm_only_app = _create_mock_app_bundle(
                downloads,
                "FatArmOnly.app",
                "FatArmOnly",
                "Fat ARM Only",
                _make_macho_fat([CPU_TYPE_ARM64]),
            )
            pkg_target = downloads / "DemoInstaller.pkg"
            pkg_target.write_bytes(b"xar!-mock-pkg")
            dmg_target = downloads / "DemoArchive.dmg"
            dmg_target.write_bytes(b"koly-mock-dmg")

            sock_path = root / "mac_ctrl.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))
            server.listen(1)
            server.settimeout(5.0)

            env = dict(os.environ)
            env.pop("RUSTIC_DARLING_BIN", None)
            env.pop("RUSTIC_MAC_GUI", None)

            proc = subprocess.Popen(
                [
                    str(agent_bin),
                    "--socket",
                    str(sock_path),
                    "--sysroot",
                    str(sysroot),
                    "--home",
                    str(home_dir),
                    "--mac-root",
                    str(mac_root),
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

                # 1. APP_OP_READY reports mac=1, mac_runtime=darling, mac_gui=1, mac_prefixes=0.
                op, _seq, payload = recv_next_frame(conn, rx)
                self.assertEqual(op, APP_OP_READY)
                ready = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ready.get("kernel"), "6.12.24-mac")
                self.assertEqual(ready.get("distro"), "debian")
                self.assertEqual(ready.get("mac"), "1")
                self.assertEqual(ready.get("mac_runtime"), "darling")
                self.assertEqual(ready.get("mac_gui"), "1")
                self.assertEqual(ready.get("mac_prefixes"), "0")
                self.assertEqual(ready.get("home_mounted"), "1")

                # 2. Launch DemoTool.app (`domain=macos`, `prefix=demotool`): parses Info.plist,
                #    validates x86-64 Mach-O, creates isolated DPREFIX, and runs `darling shell .../DemoTool`.
                demo_req = (
                    f"app_id=demotool\n"
                    f"exec={demo_app}\n"
                    f"arg=--demo {home_doc}\n"
                    f"domain=macos\n"
                    f"prefix=demotool\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 10, demo_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 10))
                lresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(lresp.get("status"), "ok", lresp)
                self.assertGreater(int(lresp["pid"]), 1)

                demo_prefix = (mac_root / "demotool").resolve()
                self.assertTrue(demo_prefix.is_dir())
                self.assertEqual(demo_prefix.stat().st_mode & 0o777, 0o700)
                self.assertTrue((demo_prefix / "Applications").is_dir())
                self.assertTrue((demo_prefix / "Users/rustic").is_dir())
                meta_text = (demo_prefix / ".rustic-mac-prefix.meta").read_text(encoding="utf-8")
                self.assertIn("runtime=darling\n", meta_text)
                self.assertIn("gui=1\n", meta_text)

                demo_cap = parse_kv(_wait_for_file(capture_dir / "demotool.txt"))
                self.assertEqual(demo_cap.get("BIN"), "darling")
                self.assertEqual(
                    demo_cap.get("ARGV"),
                    f"shell {demo_app / 'Contents/MacOS/DemoTool'} --demo {home_doc}",
                )
                self.assertEqual(demo_cap.get("DPREFIX"), str(demo_prefix))
                self.assertEqual(demo_cap.get("WAYLAND_DISPLAY"), "wayland-rustic")
                self.assertEqual(demo_cap.get("GDK_BACKEND"), "wayland")
                self.assertEqual(demo_cap.get("RUSTIC_MAC_DOMAIN"), "1")
                self.assertEqual(demo_cap.get("HOME"), str(home_dir))

                # Also verify Universal Fat Mach-O containing x86_64 slice succeeds cleanly.
                uni_req = (
                    f"app_id=universal\n"
                    f"exec={universal_app}\n"
                    f"domain=macos\n"
                    f"prefix=universal\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 11, uni_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 11))
                uresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(uresp.get("status"), "ok", uresp)
                uni_cap = parse_kv(_wait_for_file(capture_dir / "universal.txt"))
                self.assertEqual(
                    uni_cap.get("ARGV"),
                    f"shell {universal_app / 'Contents/MacOS/UniversalTool'}",
                )

                # 3. Launching ArmOnly.app (thin ARM64) & FatArmOnly.app (Fat ARM64-only) fails cleanly
                #    with `status=err` and `error=macho_arm64_unsupported`.
                for seq_id, app_path, pfx in (
                    (12, arm_only_app, "armonly"),
                    (13, fat_arm_only_app, "fatarmonly"),
                ):
                    arm_req = (
                        f"app_id={pfx}\n"
                        f"exec={app_path}\n"
                        f"domain=macos\n"
                        f"prefix={pfx}\n"
                    ).encode("utf-8")
                    conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, seq_id, arm_req))
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, seq_id))
                    aresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(aresp.get("status"), "err", aresp)
                    self.assertEqual(aresp.get("error"), "macho_arm64_unsupported", aresp)
                    self.assertFalse(
                        (mac_root / pfx).exists(),
                        f"rejected ARM64 launch must not leave orphan prefix {pfx}",
                    )

                # 4. Launch `.pkg` and `.dmg` in their own isolated prefixes.
                pkg_req = (
                    f"app_id=pkg-install\n"
                    f"exec={pkg_target}\n"
                    f"domain=macos\n"
                    f"prefix=pkg-install\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 14, pkg_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 14))
                presp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(presp.get("status"), "ok", presp)

                pkg_prefix = (mac_root / "pkg-install").resolve()
                self.assertTrue(pkg_prefix.is_dir())
                pkg_cap = parse_kv(_wait_for_file(capture_dir / "pkg-install.txt"))
                self.assertEqual(pkg_cap.get("ARGV"), f"shell installer -pkg {pkg_target} -target /")
                self.assertEqual(pkg_cap.get("DPREFIX"), str(pkg_prefix))
                self.assertEqual(pkg_cap.get("RUSTIC_MAC_DOMAIN"), "1")

                dmg_req = (
                    f"app_id=dmg-mount\n"
                    f"exec={dmg_target}\n"
                    f"domain=macos\n"
                    f"prefix=dmg-mount\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 15, dmg_req))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 15))
                dresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(dresp.get("status"), "ok", dresp)

                dmg_prefix = (mac_root / "dmg-mount").resolve()
                self.assertTrue(dmg_prefix.is_dir())
                dmg_cap = parse_kv(_wait_for_file(capture_dir / "dmg-mount.txt"))
                self.assertEqual(dmg_cap.get("ARGV"), f"shell hdiutil attach {dmg_target}")
                self.assertEqual(dmg_cap.get("DPREFIX"), str(dmg_prefix))

                # Seed installed `.app` + `.rustic-mac-apps.tsv` inside `demotool` prefix.
                _create_mock_app_bundle(
                    demo_prefix / "Applications",
                    "InstalledApp.app",
                    "InstalledApp",
                    "Installed Demo",
                    _make_macho_thin_64(CPU_TYPE_X86_64),
                )
                (demo_prefix / ".rustic-mac-apps.tsv").write_text(
                    "brew-tool\tHomebrew Tool\t/usr/local/bin/brew\tdarling\tDevelopment;\n",
                    encoding="utf-8",
                )

                # 5. APP_OP_MAC_PREFIX_LIST_REQ lists isolated prefixes accurately.
                conn.sendall(encode_app_ctrl(APP_OP_MAC_PREFIX_LIST_REQ, 16))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_MAC_PREFIX_LIST_RESP, 16))
                prefix_tsv = payload.decode("utf-8")
                self.assertIn("demotool\tdarling\t1\t2\tready\n", prefix_tsv)
                self.assertIn("dmg-mount\tdarling\t1\t0\tready\n", prefix_tsv)
                self.assertIn("pkg-install\tdarling\t1\t0\tready\n", prefix_tsv)
                self.assertIn("universal\tdarling\t1\t0\tready\n", prefix_tsv)

                # Verify APP_OP_LIST_APPS_REQ discovers installed `.app` (CFBundleName) + TSV.
                conn.sendall(encode_app_ctrl(APP_OP_LIST_APPS_REQ, 17, b"domain=macos\n"))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LIST_APPS_RESP, 17))
                apps_tsv = payload.decode("utf-8")
                self.assertIn("Installed Demo", apps_tsv)
                self.assertIn("InstalledApp.app", apps_tsv)
                self.assertIn("brew-tool", apps_tsv)

                # Plant both internal symlink to /home and top-level symlink escape.
                os.symlink(str(home_dir), str(demo_prefix / "Users/rustic/host_home_link"))
                os.symlink(str(home_dir), str(mac_root / "escape-link"))

                for bad_prefix, expected_err in (
                    ("../home", "invalid_prefix"),
                    (".hidden", "invalid_prefix"),
                    ("a/b", "invalid_prefix"),
                    ("escape-link", "symlink_rejected"),
                ):
                    conn.sendall(
                        encode_app_ctrl(
                            APP_OP_MAC_PREFIX_RESET_REQ,
                            20,
                            f"prefix={bad_prefix}\n".encode("utf-8"),
                        )
                    )
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_MAC_PREFIX_RESET_RESP, 20))
                    rresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(rresp.get("status"), "err", rresp)
                    self.assertEqual(rresp.get("error"), expected_err, rresp)

                # Safely reset `demotool`: preserves sibling prefixes & `/home`!
                conn.sendall(encode_app_ctrl(APP_OP_MAC_PREFIX_RESET_REQ, 21, b"prefix=demotool\n"))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_MAC_PREFIX_RESET_RESP, 21))
                ok_resp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ok_resp.get("status"), "ok", ok_resp)
                self.assertEqual(ok_resp.get("prefix"), "demotool")
                self.assertEqual(ok_resp.get("error"), "")

                self.assertFalse(demo_prefix.exists(), "demotool prefix was not removed")
                self.assertTrue(pkg_prefix.is_dir(), "pkg-install prefix must remain untouched")
                self.assertTrue(dmg_prefix.is_dir(), "dmg-mount prefix must remain untouched")
                self.assertTrue(home_doc.is_file(), "/home user file must remain untouched")
                self.assertEqual(
                    home_doc.read_text(encoding="utf-8"),
                    "RusticOS user data survives macOS prefix reset\n",
                )

                # Confirm MAC_PREFIX_LIST no longer contains demotool.
                conn.sendall(encode_app_ctrl(APP_OP_MAC_PREFIX_LIST_REQ, 22))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_MAC_PREFIX_LIST_RESP, 22))
                after_tsv = payload.decode("utf-8")
                self.assertNotIn("demotool", after_tsv)
                self.assertIn("pkg-install\tdarling\t1\t0\tready\n", after_tsv)
                self.assertIn("dmg-mount\tdarling\t1\t0\tready\n", after_tsv)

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

    def test_mac_builder_plan_only_and_reproducible_mock_rootfs(self):
        # 1. --plan-only for darling + wayland-xwayland + debian + lts-mini.
        plan_deb = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_mac_app_domain.py"),
                "--runtime",
                "darling",
                "--graphics",
                "wayland-xwayland",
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
        p1 = json.loads(plan_deb.stdout)
        self.assertEqual(p1["schema"], "rusticos-mac-app-domain-plan-v1")
        self.assertEqual(p1["domain"], "macos")
        self.assertEqual(p1["runtime"], "darling")
        self.assertEqual(p1["graphics"], "wayland-xwayland")
        self.assertTrue(p1["gui_enabled"])
        for pkg in ("darling", "darlingserver", "xwayland", "libgl1-mesa-dri", "dmg2img", "xar"):
            self.assertIn(pkg, p1["packages"])
        self.assertEqual(p1["darling_kconfig"]["CONFIG_USERFAULTFD"], "y")
        self.assertEqual(p1["darling_kconfig"]["CONFIG_VIRTIO_VSOCKETS"], "y")
        self.assertIn("x86-64", p1["honesty_note"])
        self.assertIn("Apple Silicon", p1["honesty_note"])
        self.assertIn("Metal", p1["honesty_note"])
        self.assertIn("SwiftUI", p1["honesty_note"])
        self.assertEqual(p1["spdx"]["spdx_version"], "SPDX-2.3")
        self.assertFalse(p1["spdx"]["apple_proprietary_files_included"])
        self.assertFalse(p1["spdx"]["tracked_in_git"])
        self.assertIn("lts_kernel_plan", p1)

        # 2. --plan-only for darling + vulkan-molten + ubuntu + host.
        plan_ubu = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_mac_app_domain.py"),
                "--runtime",
                "darling",
                "--graphics",
                "vulkan-molten",
                "--distro",
                "ubuntu",
                "--source",
                "host",
                "--plan-only",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        p2 = json.loads(plan_ubu.stdout)
        self.assertEqual(p2["distro"], "ubuntu")
        self.assertEqual(p2["graphics"], "vulkan-molten")
        self.assertIn("mesa-vulkan-drivers", p2["packages"])
        self.assertIn("darlingserver", p2["packages"])
        self.assertFalse(p2["spdx"]["tracked_in_git"])

        # 3. Reproducible offline --mock-rootfs build producing byte-identical initramfs-mac.cpio.gz.
        with tempfile.TemporaryDirectory(prefix="rustic-mac-bundle-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.24-mac"
            kernel.write_bytes(_make_synthetic_bzimage())

            mock_rootfs = root / "mock-mac-rootfs"
            (mock_rootfs / "usr/bin").mkdir(parents=True)
            (mock_rootfs / "etc").mkdir(parents=True)
            (mock_rootfs / "etc/os-release").write_text('ID=debian\nNAME="Debian"\n', encoding="utf-8")
            (mock_rootfs / "usr/bin/darling").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (mock_rootfs / "usr/bin/darling").chmod(0o755)
            (mock_rootfs / "usr/bin/Xwayland").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (mock_rootfs / "usr/bin/Xwayland").chmod(0o755)

            out1 = root / "out1"
            out2 = root / "out2"
            for out_dir in (out1, out2):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(TOOLS_DIR / "build_mac_app_domain.py"),
                        "--runtime",
                        "darling",
                        "--graphics",
                        "wayland-xwayland",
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
                self.assertIn("macOS App-Domain bundle ready", res.stdout)

            self.assertTrue((out1 / "bzImage").is_file())
            self.assertTrue((out1 / "initramfs-mac.cpio.gz").is_file())
            self.assertTrue((out1 / "manifest.json").is_file())

            # Byte-for-byte reproducibility across independent runs.
            initrd1 = (out1 / "initramfs-mac.cpio.gz").read_bytes()
            initrd2 = (out2 / "initramfs-mac.cpio.gz").read_bytes()
            self.assertEqual(initrd1, initrd2)

            manifest = json.loads((out1 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "rusticos-mac-app-domain-v1")
            self.assertEqual(manifest["domain"], "macos")
            self.assertEqual(manifest["runtime"], "darling")
            self.assertEqual(manifest["graphics"], "wayland-xwayland")
            self.assertTrue(manifest["gui_enabled"])
            self.assertEqual(manifest["init_kind"], "rustic-app-agent-elf")
            self.assertEqual(manifest["initramfs_filename"], "initramfs-mac.cpio.gz")
            self.assertEqual(manifest["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertFalse(manifest["spdx"]["apple_proprietary_files_included"])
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

            self.assertIn("var/apps/mac", entries)
            self.assertEqual(entries["var/apps/mac"][0], 0o040700)

            self.assertIn("etc/rustic-mac-domain.conf", entries)
            conf_text = entries["etc/rustic-mac-domain.conf"][1].decode("utf-8")
            self.assertIn("domain=macos\n", conf_text)
            self.assertIn("runtime=darling\n", conf_text)
            self.assertIn("graphics=wayland-xwayland\n", conf_text)
            self.assertIn("gui=1\n", conf_text)
            self.assertIn("mac_prefix_root=/var/apps/mac\n", conf_text)

            self.assertIn("usr/bin/rustic-mac-launch", entries)
            ml_mode, ml_script = entries["usr/bin/rustic-mac-launch"]
            self.assertEqual(ml_mode, 0o100755)
            ml_text = ml_script.decode("utf-8")
            self.assertIn("DPREFIX", ml_text)
            self.assertIn("WAYLAND_DISPLAY", ml_text)
            self.assertIn("RUSTIC_MAC_DOMAIN", ml_text)
            self.assertIn("installer -pkg", ml_text)
            self.assertIn("hdiutil attach", ml_text)

            self.assertIn("usr/bin/darling", entries)
            self.assertIn("usr/bin/Xwayland", entries)


if __name__ == "__main__":
    unittest.main()
