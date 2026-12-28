# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host unit & live mock-touchHLE/darling E2E tests for M110
Experimental Honest iOS App-Domain:
- Static C11 `rustic-app-agent` build, zero PT_INTERP check, and all 22 C unit tests
- Cross-language Python <-> C `APP-CTRL v1` CRC-32 parity for iOS opcodes `0x0060..=0x0063`
  and capability bit `APP_CAP_IOS_COMPAT = 1 << 7` (`0x80`)
- Live Unix-socket E2E session against compiled static `rustic-app-agent` with mock
  `touchHLE` + mock `darling` scripts and real ZIP `.ipa` archives constructed in Python
  with genuine Mach-O Thin 32/64 & Universal Fat headers plus `LC_ENCRYPTION_INFO` (0x21)
  and `LC_ENCRYPTION_INFO_64` (0x2C) load commands:
  1. `APP_OP_READY` reports `ios=1`, `ios_runtime=touchhle+darling`, `ios_touchhle=1`,
     `ios_sim_darling=1`, `ios_prefixes=0` while preserving Linux/Wine/macOS/Android keys
  2. Unencrypted `armv7` `.ipa` (and unencrypted Fat `armv7+arm64`) launches via mock
     `touchHLE` with `SDL_VIDEODRIVER=wayland`, `WAYLAND_DISPLAY`, `RUSTIC_IOS_PREFIX`,
     and `TOUCHHLE_USR_DIR` inside an isolated `0700` prefix
  3. Unencrypted `x86_64` Simulator `.ipa` launches via mock `darling shell <ipa>` with
     `DPREFIX`, `RUSTIC_IOS_PREFIX`, and `WAYLAND_DISPLAY`
  4. FairPlay DRM `.ipa` (`LC_ENCRYPTION_INFO_64` `cryptid=1`, 32-bit `LC_ENCRYPTION_INFO`
     `cryptid=1`, and mixed Universal Fat with an encrypted slice) rejected cleanly with
     `ipa_fairplay_drm_encrypted` (leaving no orphan prefix)
  5. Modern `arm64`-only `.ipa` rejected cleanly with `ios_arm64_uikit_unsupported`
     (leaving no orphan prefix); ZIP traversal `.ipa` rejected with `ipa_zip_path_traversal`
  6. `APP_OP_LIST_APPS_REQ` (`domain=ios`), `APP_OP_IOS_PREFIX_LIST_REQ` (`0x0060` -> `0x0061`),
     and symlink-safe `APP_OP_IOS_PREFIX_RESET_REQ` (`0x0062` -> `0x0063`) rejecting
     traversal/symlinks and preserving sibling prefixes & `/home` untouched
- Offline iOS App-Domain builder (`tools/build_ios_app_domain.py`) `--dry-run`,
  `--manifest-only`, and reproducible `--mock-rootfs` assembly targeting `/var/pkg/ios-domain/`.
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
import zipfile
import zlib

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_driver_domain as dd_builder  # noqa: E402
import build_ios_app_domain as ios_builder  # noqa: E402
import build_linux_app_domain as app_builder  # noqa: E402

APP_MAGIC = b"RAPP"
APP_VERSION = 1
APP_CAP_IOS_COMPAT = 1 << 7

APP_OP_HELLO = 0x0001
APP_OP_READY = 0x0002
APP_OP_LIST_APPS_REQ = 0x0010
APP_OP_LIST_APPS_RESP = 0x0011
APP_OP_LAUNCH_REQ = 0x0012
APP_OP_LAUNCH_RESP = 0x0013
APP_OP_IOS_PREFIX_LIST_REQ = 0x0060
APP_OP_IOS_PREFIX_LIST_RESP = 0x0061
APP_OP_IOS_PREFIX_RESET_REQ = 0x0062
APP_OP_IOS_PREFIX_RESET_RESP = 0x0063
APP_OP_SHUTDOWN_REQ = 0x0100

MACHO_MAGIC_32 = 0xFEEDFACE
MACHO_MAGIC_64 = 0xFEEDFACF
MACHO_FAT_MAGIC = 0xCAFEBABE

CPU_TYPE_I386 = 0x00000007
CPU_TYPE_ARM = 0x0000000C
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C

LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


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


def _make_macho_thin(
    *,
    is_64: bool,
    cputype: int,
    cryptid: int | None = None,
) -> bytes:
    """Build a valid little-endian Mach-O thin 32/64 binary with optional `LC_ENCRYPTION_INFO(_64)`."""
    lc_bytes = b""
    ncmds = 0
    if cryptid is not None:
        ncmds = 1
        if is_64:
            # struct encryption_info_command_64 { cmd, cmdsize, cryptoff, cryptsize, cryptid, pad }
            lc_bytes = struct.pack(
                "<IIIIII", LC_ENCRYPTION_INFO_64, 24, 0x4000, 0x1000, cryptid, 0
            )
        else:
            # struct encryption_info_command { cmd, cmdsize, cryptoff, cryptsize, cryptid }
            lc_bytes = struct.pack(
                "<IIIII", LC_ENCRYPTION_INFO, 20, 0x4000, 0x1000, cryptid
            )
    if is_64:
        hdr = struct.pack(
            "<IIIIIIII",
            MACHO_MAGIC_64,
            cputype,
            3,
            2,  # MH_EXECUTE
            ncmds,
            len(lc_bytes),
            0,
            0,
        )
    else:
        hdr = struct.pack(
            "<IIIIIII",
            MACHO_MAGIC_32,
            cputype,
            9,  # CPU_SUBTYPE_ARM_V7
            2,  # MH_EXECUTE
            ncmds,
            len(lc_bytes),
            0,
        )
    return hdr + lc_bytes


def _make_macho_fat(slices: list[tuple[int, bytes]]) -> bytes:
    """Build a big-endian Universal Fat Mach-O containing full thin slices at valid offsets."""
    nfat = len(slices)
    hdr_end = 8 + nfat * 20
    offset = (hdr_end + 15) & ~15
    fat_entries = bytearray()
    payload = bytearray()
    for cpu, data in slices:
        fat_entries.extend(struct.pack(">IIIII", cpu, 3, offset, len(data), 4))
        pad = offset - (hdr_end + len(payload))
        if pad > 0:
            payload.extend(b"\x00" * pad)
        payload.extend(data)
        offset = (offset + len(data) + 15) & ~15
    return struct.pack(">II", MACHO_FAT_MAGIC, nfat) + bytes(fat_entries) + bytes(payload)


def _write_synthetic_ipa(
    path: Path,
    *,
    bundle_name: str,
    exec_name: str,
    display_name: str,
    macho_bytes: bytes,
    bundle_id: str | None = None,
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    """Create a real ZIP `.ipa` containing `Payload/<bundle_name>.app/Info.plist` and Mach-O."""
    bid = bundle_id or f"org.rusticos.{exec_name.lower()}"
    plist = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        f"  <key>CFBundleName</key>\n  <string>{display_name}</string>\n"
        f"  <key>CFBundleExecutable</key>\n  <string>{exec_name}</string>\n"
        f"  <key>CFBundleIdentifier</key>\n  <string>{bid}</string>\n"
        "</dict>\n"
        "</plist>\n"
    ).encode("utf-8")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(f"Payload/{bundle_name}.app/Info.plist", plist)
        zf.writestr(f"Payload/{bundle_name}.app/{exec_name}", macho_bytes)
        for ename, data in (extra_entries or {}).items():
            zf.writestr(ename, data)
    return path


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


class IosAppDomainTests(unittest.TestCase):
    def test_c_agent_ios_unit_tests_and_wire_parity(self):
        agent_dir = app_builder.AGENT_SRC_DIR
        before_files = sorted(p.name for p in agent_dir.iterdir())

        with tempfile.TemporaryDirectory(prefix="rustic-ios-agent-test-") as tmp:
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
            self.assertIn("ALL 4 C WINE-MGR UNIT TESTS PASSED (TOTAL 10)", res.stdout)
            self.assertIn("ALL 4 C MAC-MGR UNIT TESTS PASSED (TOTAL 14)", res.stdout)
            self.assertIn("ALL 4 C ANDROID-MGR UNIT TESTS PASSED (TOTAL 18)", res.stdout)
            self.assertIn("ALL 4 C IOS-MGR UNIT TESTS PASSED (TOTAL 22)", res.stdout)

            agent_bin = build_dir / "rustic-app-agent"
            test_bin = build_dir / "test_app_agent"
            elf_info = dd_builder.validate_static_x86_64_elf(agent_bin.read_bytes())
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)
            self.assertEqual(APP_CAP_IOS_COMPAT, 0x80)

            # Verify cross-language Python <-> C CRC-32 parity for opcodes 0x0060..=0x0063.
            f_list_req = encode_app_ctrl(APP_OP_IOS_PREFIX_LIST_REQ, 601, b"")
            f_list_resp = encode_app_ctrl(
                APP_OP_IOS_PREFIX_LIST_RESP,
                602,
                b"classic-game\ttouchhle\tarmv7\t1\tready\n",
            )
            f_reset_req = encode_app_ctrl(
                APP_OP_IOS_PREFIX_RESET_REQ,
                603,
                b"prefix=classic-game\n",
            )
            f_reset_resp = encode_app_ctrl(
                APP_OP_IOS_PREFIX_RESET_RESP,
                604,
                b"ok=1\nprefix=classic-game\n",
            )
            verify = subprocess.run(
                [str(test_bin), "--verify-app-ctrl-stdin"],
                input=f_list_req + f_list_resp + f_reset_req + f_reset_resp,
                capture_output=True,
                check=True,
            )
            out_text = verify.stdout.decode("utf-8")
            self.assertIn("FRAME op=0x0060 seq=601 len=0 payload=", out_text)
            self.assertIn(
                "FRAME op=0x0061 seq=602 len=36 payload=classic-game\ttouchhle\tarmv7\t1\tready\n",
                out_text,
            )
            self.assertIn(
                "FRAME op=0x0062 seq=603 len=20 payload=prefix=classic-game\n",
                out_text,
            )
            self.assertIn(
                "FRAME op=0x0063 seq=604 len=25 payload=ok=1\nprefix=classic-game\n",
                out_text,
            )
            self.assertIn("STATS decoded=4 crc_err=0", out_text)

        after_files = sorted(p.name for p in agent_dir.iterdir())
        self.assertEqual(before_files, after_files)

    def test_live_mock_ios_e2e_dual_backend_fairplay_and_reset(self):
        with tempfile.TemporaryDirectory(prefix="rustic-ios-e2e-") as tmp:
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
            ios_root = root / "ios_root"
            capture_dir = root / "captures"
            (sysroot / "proc/sys/kernel").mkdir(parents=True)
            (sysroot / "proc/sys/kernel/osrelease").write_text("6.12.24-ios\n", encoding="utf-8")
            (sysroot / "usr/bin").mkdir(parents=True)
            (sysroot / "usr/share/applications").mkdir(parents=True)
            (home_dir / "Downloads").mkdir(parents=True)
            ios_root.mkdir(parents=True)
            capture_dir.mkdir(parents=True)

            # Precious user file in /home that MUST survive every prefix reset / symlink attack.
            home_doc = home_dir / "user-doc.txt"
            home_doc.write_text("RusticOS user data survives iOS prefix reset\n", encoding="utf-8")

            # Mock `touchHLE` recording exact argv + Wayland/SDL2/isolated env vars.
            mock_touchhle = sysroot / "usr/bin/touchHLE"
            mock_touchhle.write_text(
                "#!/bin/sh\n"
                'PFX="$(basename "$RUSTIC_IOS_PREFIX")"\n'
                f'OUT="{capture_dir}/touchhle-$PFX.txt"\n'
                'cat > "$OUT" <<EOF\n'
                "BIN=touchHLE\n"
                "ARGV=$*\n"
                "WAYLAND_DISPLAY=$WAYLAND_DISPLAY\n"
                "SDL_VIDEODRIVER=$SDL_VIDEODRIVER\n"
                "RUSTIC_IOS_PREFIX=$RUSTIC_IOS_PREFIX\n"
                "TOUCHHLE_USR_DIR=$TOUCHHLE_USR_DIR\n"
                "DPREFIX=$DPREFIX\n"
                "HOME=$HOME\n"
                "EOF\n"
                "exit 0\n",
                encoding="utf-8",
            )
            mock_touchhle.chmod(0o755)

            # Mock `darling` recording exact argv + isolated DPREFIX env vars.
            mock_darling = sysroot / "usr/bin/darling"
            mock_darling.write_text(
                "#!/bin/sh\n"
                'PFX="$(basename "$RUSTIC_IOS_PREFIX")"\n'
                f'OUT="{capture_dir}/darling-$PFX.txt"\n'
                'cat > "$OUT" <<EOF\n'
                "BIN=darling\n"
                "ARGV=$*\n"
                "WAYLAND_DISPLAY=$WAYLAND_DISPLAY\n"
                "RUSTIC_IOS_PREFIX=$RUSTIC_IOS_PREFIX\n"
                "DPREFIX=$DPREFIX\n"
                "TOUCHHLE_USR_DIR=$TOUCHHLE_USR_DIR\n"
                "RUSTIC_IOS_SIMULATOR=$RUSTIC_IOS_SIMULATOR\n"
                "HOME=$HOME\n"
                "EOF\n"
                "exit 0\n",
                encoding="utf-8",
            )
            mock_darling.chmod(0o755)

            # Build REAL ZIP `.ipa` archives with genuine Mach-O + LC_ENCRYPTION_INFO(_64).
            dl = home_dir / "Downloads"
            armv7_plain = _make_macho_thin(is_64=False, cputype=CPU_TYPE_ARM, cryptid=0)
            armv7_drm = _make_macho_thin(is_64=False, cputype=CPU_TYPE_ARM, cryptid=1)
            x64_plain = _make_macho_thin(is_64=True, cputype=CPU_TYPE_X86_64, cryptid=0)
            arm64_plain = _make_macho_thin(is_64=True, cputype=CPU_TYPE_ARM64, cryptid=0)
            arm64_drm = _make_macho_thin(is_64=True, cputype=CPU_TYPE_ARM64, cryptid=1)

            ipa_classic = _write_synthetic_ipa(
                dl / "ClassicGame.ipa",
                bundle_name="ClassicGame",
                exec_name="ClassicGame",
                display_name="Classic Game",
                macho_bytes=armv7_plain,
            )
            ipa_universal = _write_synthetic_ipa(
                dl / "UniversalGame.ipa",
                bundle_name="UniversalGame",
                exec_name="UniBin",
                display_name="Universal Game",
                macho_bytes=_make_macho_fat(
                    [(CPU_TYPE_ARM, armv7_plain), (CPU_TYPE_ARM64, arm64_plain)]
                ),
            )
            ipa_sim = _write_synthetic_ipa(
                dl / "SimDemo.ipa",
                bundle_name="SimDemo",
                exec_name="SimDemo",
                display_name="Simulator Demo",
                macho_bytes=x64_plain,
            )
            ipa_drm64 = _write_synthetic_ipa(
                dl / "FairPlayStore64.ipa",
                bundle_name="FairPlayStore64",
                exec_name="StoreApp",
                display_name="Encrypted Store App",
                macho_bytes=arm64_drm,
            )
            ipa_drm32 = _write_synthetic_ipa(
                dl / "FairPlayLegacy32.ipa",
                bundle_name="FairPlayLegacy32",
                exec_name="LegacyDRM",
                display_name="Encrypted Legacy App",
                macho_bytes=armv7_drm,
            )
            ipa_drm_fat = _write_synthetic_ipa(
                dl / "FairPlayFatMixed.ipa",
                bundle_name="FairPlayFatMixed",
                exec_name="MixedBin",
                display_name="Mixed Encrypted App",
                macho_bytes=_make_macho_fat(
                    [(CPU_TYPE_ARM, armv7_plain), (CPU_TYPE_ARM64, arm64_drm)]
                ),
            )
            ipa_arm64 = _write_synthetic_ipa(
                dl / "ModernUIKit.ipa",
                bundle_name="ModernUIKit",
                exec_name="ModernUIKit",
                display_name="Modern UIKit App",
                macho_bytes=arm64_plain,
            )
            ipa_traversal = _write_synthetic_ipa(
                dl / "TraversalEvil.ipa",
                bundle_name="TraversalEvil",
                exec_name="EvilBin",
                display_name="Traversal Evil",
                macho_bytes=armv7_plain,
                extra_entries={"../escape.dylib": b"evil"},
            )

            sock_path = root / "ios_ctrl.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))
            server.listen(1)
            server.settimeout(5.0)

            env = dict(os.environ)
            env.pop("RUSTIC_IOS_PATH", None)
            env.pop("RUSTIC_IOS_ROOT", None)

            proc = subprocess.Popen(
                [
                    str(agent_bin),
                    "--socket",
                    str(sock_path),
                    "--sysroot",
                    str(sysroot),
                    "--home",
                    str(home_dir),
                    "--ios-root",
                    str(ios_root),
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

                # 1. APP_OP_READY reports iOS dual-backend capability & preserves existing keys.
                op, _seq, payload = recv_next_frame(conn, rx)
                self.assertEqual(op, APP_OP_READY)
                ready = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ready.get("kernel"), "6.12.24-ios")
                self.assertEqual(ready.get("distro"), "debian")
                self.assertEqual(ready.get("ios"), "1")
                self.assertEqual(ready.get("ios_runtime"), "touchhle+darling")
                self.assertEqual(ready.get("ios_touchhle"), "1")
                self.assertEqual(ready.get("ios_sim_darling"), "1")
                self.assertEqual(ready.get("ios_prefixes"), "0")
                # Existing Linux/Wine/macOS/Android keys preserved verbatim.
                for existing_key in (
                    "wayland",
                    "firefox",
                    "wine",
                    "wine_runtime",
                    "dxvk",
                    "wine_prefixes",
                    "mac",
                    "mac_runtime",
                    "mac_gui",
                    "mac_prefixes",
                    "android",
                    "android_runtime",
                    "android_abi",
                    "android_binder",
                    "android_profiles",
                    "home_mounted",
                    "app_count",
                ):
                    self.assertIn(existing_key, ready, f"missing existing READY key {existing_key}")

                # 2. Launch unencrypted armv7 `.ipa` -> mock touchHLE with Wayland + 0700 prefix.
                req_classic = (
                    f"app_id=classic-game\n"
                    f"exec={ipa_classic}\n"
                    f"domain=ios\n"
                    f"prefix=classic-game\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 10, req_classic))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 10))
                resp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(resp.get("status"), "ok", resp)
                self.assertGreater(int(resp["pid"]), 1)

                classic_pfx = (ios_root / "classic-game").resolve()
                self.assertTrue(classic_pfx.is_dir())
                self.assertEqual(classic_pfx.stat().st_mode & 0o777, 0o700)
                self.assertTrue((classic_pfx / "touchhle").is_dir())
                self.assertTrue((classic_pfx / "apps").is_dir())
                meta = (classic_pfx / ".rustic-ios-prefix.meta").read_text(encoding="utf-8")
                self.assertIn("runtime=touchhle\n", meta)
                self.assertIn("arch=armv7\n", meta)

                cap = parse_kv(_wait_for_file(capture_dir / "touchhle-classic-game.txt"))
                self.assertEqual(cap.get("BIN"), "touchHLE")
                self.assertEqual(cap.get("ARGV"), str(ipa_classic))
                self.assertEqual(cap.get("WAYLAND_DISPLAY"), "wayland-rustic")
                self.assertEqual(cap.get("SDL_VIDEODRIVER"), "wayland")
                self.assertEqual(cap.get("RUSTIC_IOS_PREFIX"), str(classic_pfx))
                self.assertEqual(cap.get("TOUCHHLE_USR_DIR"), str(classic_pfx / "touchhle"))
                self.assertEqual(cap.get("DPREFIX"), "")
                self.assertEqual(cap.get("HOME"), str(home_dir))

                # Auto-detect `.ipa` without explicit `domain=ios` or `prefix=` -> derives `universalgame`.
                req_uni = f"exec={ipa_universal}\n".encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 11, req_uni))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 11))
                uresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(uresp.get("status"), "ok", uresp)
                uni_cap = parse_kv(_wait_for_file(capture_dir / "touchhle-universalgame.txt"))
                self.assertEqual(uni_cap.get("BIN"), "touchHLE")
                self.assertEqual(uni_cap.get("ARGV"), str(ipa_universal))

                # 3. Launch unencrypted x86_64 Simulator `.ipa` -> mock darling shell with DPREFIX.
                req_sim = (
                    f"app_id=sim-demo\n"
                    f"exec={ipa_sim}\n"
                    f"domain=ios\n"
                    f"prefix=sim-demo\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 12, req_sim))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 12))
                sresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(sresp.get("status"), "ok", sresp)

                sim_pfx = (ios_root / "sim-demo").resolve()
                self.assertTrue(sim_pfx.is_dir())
                self.assertEqual(sim_pfx.stat().st_mode & 0o777, 0o700)
                sim_cap = parse_kv(_wait_for_file(capture_dir / "darling-sim-demo.txt"))
                self.assertEqual(sim_cap.get("BIN"), "darling")
                self.assertEqual(sim_cap.get("ARGV"), f"shell {ipa_sim}")
                self.assertEqual(sim_cap.get("WAYLAND_DISPLAY"), "wayland-rustic")
                self.assertEqual(sim_cap.get("RUSTIC_IOS_PREFIX"), str(sim_pfx))
                self.assertEqual(sim_cap.get("DPREFIX"), str(sim_pfx / "darling"))
                self.assertEqual(sim_cap.get("TOUCHHLE_USR_DIR"), "")

                # 4. FairPlay DRM `.ipa` variants rejected with `ipa_fairplay_drm_encrypted` (no orphan prefix).
                for seq_id, ipa_path, pfx in (
                    (13, ipa_drm64, "drm64"),
                    (14, ipa_drm32, "drm32"),
                    (15, ipa_drm_fat, "drmfat"),
                ):
                    req = (
                        f"app_id={pfx}\n"
                        f"exec={ipa_path}\n"
                        f"domain=ios\n"
                        f"prefix={pfx}\n"
                    ).encode("utf-8")
                    conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, seq_id, req))
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, seq_id))
                    dresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(dresp.get("status"), "err", dresp)
                    self.assertEqual(dresp.get("error"), "ipa_fairplay_drm_encrypted", dresp)
                    self.assertFalse(
                        (ios_root / pfx).exists(),
                        f"FairPlay rejected launch must not create orphan prefix {pfx}",
                    )

                # 5. Modern arm64-only `.ipa` rejected with `ios_arm64_uikit_unsupported` (no orphan prefix).
                req_arm64 = (
                    f"app_id=modern\n"
                    f"exec={ipa_arm64}\n"
                    f"domain=ios\n"
                    f"prefix=modern\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 16, req_arm64))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 16))
                aresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(aresp.get("status"), "err", aresp)
                self.assertEqual(aresp.get("error"), "ios_arm64_uikit_unsupported", aresp)
                self.assertFalse((ios_root / "modern").exists())

                # ZIP path-traversal `.ipa` rejected cleanly.
                req_trav = (
                    f"app_id=evilzip\n"
                    f"exec={ipa_traversal}\n"
                    f"domain=ios\n"
                    f"prefix=evilzip\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 17, req_trav))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 17))
                tresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(tresp.get("status"), "err", tresp)
                self.assertEqual(tresp.get("error"), "ipa_zip_path_traversal", tresp)
                self.assertFalse((ios_root / "evilzip").exists())

                # 6. Seed `<prefix>/apps/retro.desktop`, verify LIST_APPS & IOS_PREFIX_LIST_REQ.
                (classic_pfx / "apps/retro.desktop").write_text(
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=Classic Retro Game\n"
                    f"Exec={mock_touchhle} {ipa_classic} %u\n"
                    "Icon=ios\n"
                    "Categories=iOS;Game;\n",
                    encoding="utf-8",
                )

                conn.sendall(encode_app_ctrl(APP_OP_LIST_APPS_REQ, 18, b"domain=ios\n"))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LIST_APPS_RESP, 18))
                apps_tsv = payload.decode("utf-8")
                self.assertIn("retro\tClassic Retro Game\t", apps_tsv)

                conn.sendall(encode_app_ctrl(APP_OP_IOS_PREFIX_LIST_REQ, 19))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_IOS_PREFIX_LIST_RESP, 19))
                pfx_tsv = payload.decode("utf-8")
                self.assertIn("classic-game\ttouchhle\tarmv7\t1\tready\n", pfx_tsv)
                self.assertIn("sim-demo\tdarling\tx86_64\t0\tready\n", pfx_tsv)
                self.assertIn("universalgame\ttouchhle\tarmv7\t0\tready\n", pfx_tsv)

                # 7. Symlink-safe APP_OP_IOS_PREFIX_RESET_REQ: reject attacks & preserve siblings + /home.
                os.symlink(str(home_dir), str(classic_pfx / "touchhle/escape-home"))
                os.symlink(str(home_dir), str(ios_root / "escape-link"))

                for bad_pfx, expected_err in (
                    ("../home", "invalid_prefix"),
                    (".hidden", "invalid_prefix"),
                    ("a/b", "invalid_prefix"),
                    ("escape-link", "symlink_rejected"),
                    ("nonexistent", "prefix_not_found"),
                ):
                    conn.sendall(
                        encode_app_ctrl(
                            APP_OP_IOS_PREFIX_RESET_REQ,
                            20,
                            f"prefix={bad_pfx}\n".encode("utf-8"),
                        )
                    )
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_IOS_PREFIX_RESET_RESP, 20))
                    rresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(rresp.get("ok"), "0", rresp)
                    self.assertEqual(rresp.get("prefix"), bad_pfx)
                    self.assertEqual(rresp.get("error"), expected_err, rresp)

                conn.sendall(
                    encode_app_ctrl(APP_OP_IOS_PREFIX_RESET_REQ, 21, b"prefix=classic-game\n")
                )
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_IOS_PREFIX_RESET_RESP, 21))
                ok_text = payload.decode("utf-8")
                self.assertEqual(ok_text, "ok=1\nprefix=classic-game\n")

                self.assertFalse(classic_pfx.exists(), "classic-game prefix must be deleted")
                self.assertTrue(sim_pfx.is_dir(), "sibling sim-demo prefix must stay untouched")
                self.assertTrue(home_doc.is_file(), "/home user file must stay untouched")
                self.assertEqual(
                    home_doc.read_text(encoding="utf-8"),
                    "RusticOS user data survives iOS prefix reset\n",
                )

                conn.sendall(encode_app_ctrl(APP_OP_IOS_PREFIX_LIST_REQ, 22))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_IOS_PREFIX_LIST_RESP, 22))
                after_tsv = payload.decode("utf-8")
                self.assertNotIn("classic-game", after_tsv)
                self.assertIn("sim-demo\tdarling\tx86_64\t0\tready\n", after_tsv)

                # Clean shutdown (never unconditional sync()).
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

    def test_ios_builder_dry_run_manifest_only_and_reproducible_mock_rootfs(self):
        # 1. --dry-run across touchhle+darling, touchhle, and darling runtimes.
        res_dual = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_ios_app_domain.py"),
                "--runtime",
                "touchhle+darling",
                "--kernel-source",
                "lts-mini",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        p_dual = json.loads(res_dual.stdout)
        self.assertEqual(p_dual["schema"], "rusticos-ios-app-domain-plan-v1")
        self.assertEqual(p_dual["domain"], "ios")
        self.assertTrue(p_dual["experimental"])
        self.assertEqual(p_dual["runtime"], "touchhle+darling")
        self.assertTrue(p_dual["ios_touchhle"])
        self.assertTrue(p_dual["ios_sim_darling"])
        self.assertEqual(p_dual["guest_bundle_dir"], "/var/pkg/ios-domain")
        self.assertEqual(
            p_dual["target_paths"]["initramfs"], "/var/pkg/ios-domain/initramfs-ios.cpio.gz"
        )
        for pkg in ("touchhle", "libsdl2-2.0-0", "darling", "darlingserver"):
            self.assertIn(pkg, p_dual["packages"])
        self.assertIn("FairPlay DRM", p_dual["honesty_note"])
        self.assertIn("ipa_fairplay_drm_encrypted", p_dual["honesty_note"])
        self.assertIn("ios_arm64_uikit_unsupported", p_dual["honesty_note"])
        self.assertEqual(p_dual["spdx"]["spdx_version"], "SPDX-2.3")
        self.assertFalse(p_dual["spdx"]["apple_proprietary_files_included"])
        self.assertFalse(p_dual["spdx"]["fairplay_keys_included"])
        self.assertFalse(p_dual["spdx"]["gpl_blobs_in_git"])
        self.assertFalse(p_dual["spdx"]["tracked_in_git"])
        self.assertIn("lts_kernel_plan", p_dual)

        res_thle = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_ios_app_domain.py"),
                "--runtime",
                "touchhle",
                "--kernel-source",
                "host",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        p_thle = json.loads(res_thle.stdout)
        self.assertEqual(p_thle["runtime"], "touchhle")
        self.assertTrue(p_thle["ios_touchhle"])
        self.assertFalse(p_thle["ios_sim_darling"])
        self.assertIn("touchhle", p_thle["packages"])
        self.assertNotIn("darling", p_thle["packages"])

        # 2. --manifest-only writes SPDX-2.3 manifest.json without compiling kernel/initramfs.
        with tempfile.TemporaryDirectory(prefix="rustic-ios-manifest-") as tmp:
            m_dir = Path(tmp) / "manifest-out"
            res_m = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "build_ios_app_domain.py"),
                    "--output",
                    str(m_dir),
                    "--runtime",
                    "darling",
                    "--manifest-only",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("iOS App-Domain manifest ready", res_m.stdout)
            self.assertTrue((m_dir / "manifest.json").is_file())
            self.assertFalse((m_dir / "bzImage").exists())
            self.assertFalse((m_dir / "initramfs-ios.cpio.gz").exists())
            m_doc = json.loads((m_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(m_doc["manifest_only"])
            self.assertEqual(m_doc["runtime"], "darling")
            self.assertFalse(m_doc["ios_touchhle"])
            self.assertTrue(m_doc["ios_sim_darling"])
            self.assertEqual(m_doc["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertEqual(m_doc["guest_bundle_dir"], "/var/pkg/ios-domain")

        # 3. Reproducible offline --mock-rootfs build producing byte-identical initramfs-ios.cpio.gz.
        with tempfile.TemporaryDirectory(prefix="rustic-ios-bundle-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.24-ios"
            kernel.write_bytes(_make_synthetic_bzimage())

            mock_rootfs = root / "mock-ios-rootfs"
            (mock_rootfs / "usr/bin").mkdir(parents=True)
            (mock_rootfs / "etc").mkdir(parents=True)
            (mock_rootfs / "etc/os-release").write_text('ID=debian\nNAME="Debian"\n', encoding="utf-8")
            (mock_rootfs / "usr/bin/touchHLE").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (mock_rootfs / "usr/bin/touchHLE").chmod(0o755)
            (mock_rootfs / "usr/bin/darling").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (mock_rootfs / "usr/bin/darling").chmod(0o755)

            out1 = root / "out1"
            out2 = root / "out2"
            for out_dir in (out1, out2):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(TOOLS_DIR / "build_ios_app_domain.py"),
                        "--output",
                        str(out_dir),
                        "--runtime",
                        "touchhle+darling",
                        "--kernel-source",
                        "host",
                        "--kernel",
                        str(kernel),
                        "--mock-rootfs",
                        str(mock_rootfs),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("iOS App-Domain bundle ready", res.stdout)

            self.assertTrue((out1 / "bzImage").is_file())
            self.assertTrue((out1 / "initramfs-ios.cpio.gz").is_file())
            self.assertTrue((out1 / "manifest.json").is_file())

            initrd1 = (out1 / "initramfs-ios.cpio.gz").read_bytes()
            initrd2 = (out2 / "initramfs-ios.cpio.gz").read_bytes()
            self.assertEqual(initrd1, initrd2)

            manifest = json.loads((out1 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "rusticos-ios-app-domain-v1")
            self.assertEqual(manifest["domain"], "ios")
            self.assertTrue(manifest["experimental"])
            self.assertFalse(manifest["manifest_only"])
            self.assertEqual(manifest["runtime"], "touchhle+darling")
            self.assertTrue(manifest["ios_touchhle"])
            self.assertTrue(manifest["ios_sim_darling"])
            self.assertEqual(manifest["init_kind"], "rustic-app-agent-elf")
            self.assertEqual(manifest["initramfs_filename"], "initramfs-ios.cpio.gz")
            self.assertEqual(manifest["guest_bundle_dir"], "/var/pkg/ios-domain")
            self.assertEqual(manifest["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertFalse(manifest["spdx"]["apple_proprietary_files_included"])
            self.assertFalse(manifest["spdx"]["fairplay_keys_included"])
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

            self.assertIn("var/apps/ios", entries)
            self.assertEqual(entries["var/apps/ios"][0], 0o040700)

            self.assertIn("etc/rustic-ios-domain.conf", entries)
            conf_text = entries["etc/rustic-ios-domain.conf"][1].decode("utf-8")
            self.assertIn("domain=ios\n", conf_text)
            self.assertIn("experimental=1\n", conf_text)
            self.assertIn("runtime=touchhle+darling\n", conf_text)
            self.assertIn("ios_touchhle=1\n", conf_text)
            self.assertIn("ios_sim_darling=1\n", conf_text)
            self.assertIn("ios_prefix_root=/var/apps/ios\n", conf_text)
            self.assertIn("guest_bundle_dir=/var/pkg/ios-domain\n", conf_text)

            self.assertIn("usr/bin/rustic-ios-launch", entries)
            lw_mode, lw_bytes = entries["usr/bin/rustic-ios-launch"]
            self.assertEqual(lw_mode, 0o100755)
            lw_text = lw_bytes.decode("utf-8")
            self.assertIn("TOUCHHLE_USR_DIR", lw_text)
            self.assertIn("SDL_VIDEODRIVER", lw_text)
            self.assertIn("DPREFIX", lw_text)
            self.assertIn("WAYLAND_DISPLAY", lw_text)

            # Direct Python helper checks.
            self.assertEqual(ios_builder.runtime_flags("touchhle+darling"), (True, True))
            self.assertEqual(ios_builder.runtime_flags("touchhle"), (True, False))
            self.assertEqual(ios_builder.runtime_flags("darling"), (False, True))


if __name__ == "__main__":
    unittest.main()
