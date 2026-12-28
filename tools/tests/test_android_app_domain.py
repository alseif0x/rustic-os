# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host unit & live mock-waydroid E2E tests for M108 Android App-Domain
(Waydroid + LineageOS/AOSP FOSS container runtime, binderfs kconfig, pure C11 APK/XAPK/AAB
ZIP inspector, isolated 0700 profiles, and offline reproducible builder):
- `tools/app_domain/rustic_app.config` binderfs, squashfs, overlayfs, PSI, memfd checks
- Static C11 `rustic-app-agent` build, zero PT_INTERP check, and all 18 C unit tests
- Cross-language Python <-> C `APP-CTRL v1` wire parity for Android opcodes `0x0050..0x0053`
- Live Unix-socket E2E session against compiled static `rustic-app-agent` with mock
  `waydroid` + binderfs under `<sysroot>` and real synthetic ZIP `.apk`/`.xapk`/`.aab` files:
  1. `APP_OP_READY` reports `android=1`, `android_runtime=waydroid`, `android_abi=x86_64`,
     `android_binder=1`, `android_profiles=0`
  2. Launching `noarch` `.apk`, `x86_64` `.apk`, and `.xapk` creates `0700` isolated
     `/var/apps/android/<profile>` (`ANDROID_DATA`) and executes mock `waydroid app install`
     with `WAYLAND_DISPLAY`, `ANDROID_DATA`, `RUSTIC_ANDROID_PROFILE`, `RUSTIC_ANDROID_APK`
  3. Launching `arm64-only` `.apk` without translator fails cleanly with
     `apk_arm_abi_no_translator` (leaving no orphan profile), and SUCCEEDS when
     `RUSTIC_ANDROID_ARM_TRANSLATOR=1` (`android_abi=x86_64+arm64`)
  4. Launching `.aab` fails cleanly with `apk_aab_requires_bundletool` (no orphan profile),
     and ZIP path-traversal `.apk` fails cleanly with `apk_zip_path_traversal`
  5. `APP_OP_ANDROID_PROFILE_LIST_REQ` (`0x0050` -> `0x0051`) lists profiles in locked TSV;
     `APP_OP_LIST_APPS_REQ` (`domain=android`) discovers `<profile>/apps/*.desktop`;
     `APP_OP_ANDROID_PROFILE_RESET_REQ` (`0x0052` -> `0x0053`) rejects traversal/symlinks
     and resets profiles safely without following internal symlinks or touching sibling
     profiles / `/home`
- Offline Android App-Domain builder (`tools/build_android_app_domain.py`) `--dry-run`,
  `--manifest-only`, and reproducible `--mock-rootfs` assembly producing byte-identical
  `initramfs-android.cpio.gz`, `bzImage`, and SPDX-2.3 `manifest.json`.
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

import build_android_app_domain as android_builder  # noqa: E402
import build_driver_domain as dd_builder  # noqa: E402
import build_linux_app_domain as app_builder  # noqa: E402

APP_MAGIC = b"RAPP"
APP_VERSION = 1
APP_CAP_WAYDROID_ANDROID = 1 << 6

APP_OP_HELLO = 0x0001
APP_OP_READY = 0x0002
APP_OP_LIST_APPS_REQ = 0x0010
APP_OP_LIST_APPS_RESP = 0x0011
APP_OP_LAUNCH_REQ = 0x0012
APP_OP_LAUNCH_RESP = 0x0013
APP_OP_ANDROID_PROFILE_LIST_REQ = 0x0050
APP_OP_ANDROID_PROFILE_LIST_RESP = 0x0051
APP_OP_ANDROID_PROFILE_RESET_REQ = 0x0052
APP_OP_ANDROID_PROFILE_RESET_RESP = 0x0053
APP_OP_SHUTDOWN_REQ = 0x0100

AXML_HEADER = struct.pack("<II", 0x00080003, 8)
DEX_HEADER = b"dex\n035\x00" + b"\x00" * 16
ELF_STUB = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8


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


def _write_synthetic_apk(
    path: Path,
    *,
    abis: list[str] | None = None,
    compression: int = zipfile.ZIP_STORED,
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    """Create a real ZIP `.apk` with AXML `AndroidManifest.xml`, `classes.dex`, and optional `lib/<abi>/*.so`."""
    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        zf.writestr("AndroidManifest.xml", AXML_HEADER)
        zf.writestr("classes.dex", DEX_HEADER)
        for abi in abis or []:
            zf.writestr(f"lib/{abi}/libdemo.so", ELF_STUB)
        for name, data in (extra_entries or {}).items():
            zf.writestr(name, data)
    return path


def _write_synthetic_xapk(path: Path) -> Path:
    """Create a real ZIP `.xapk` split bundle containing `manifest.json` and `base.apk`."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(
            "manifest.json",
            json.dumps({"package_name": "org.rusticos.splitdemo", "version_code": 1}),
        )
        zf.writestr("base.apk", b"PK\x03\x04mock-split-apk")
    return path


def _write_synthetic_aab(path: Path) -> Path:
    """Create a real ZIP `.aab` (Android App Bundle) with `BundleConfig.pb`."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("BundleConfig.pb", b"\x08\x01mock-bundle")
        zf.writestr("base/manifest/AndroidManifest.xml", AXML_HEADER)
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


class AndroidAppDomainTests(unittest.TestCase):
    def test_app_kconfig_enables_waydroid_binderfs_and_container_primitives(self):
        cfg_path = app_builder.DEFAULT_APP_KCONFIG
        self.assertTrue(cfg_path.is_file(), f"missing kconfig: {cfg_path}")
        symbols = dd_builder.parse_kconfig_fragment(cfg_path)

        expected = {
            "CONFIG_ANDROID_BINDER_IPC": "y",
            "CONFIG_ANDROID_BINDERFS": "y",
            "CONFIG_ANDROID_BINDER_DEVICES": '"binder,hwbinder,vndbinder"',
            "CONFIG_SQUASHFS": "y",
            "CONFIG_SQUASHFS_ZSTD": "y",
            "CONFIG_OVERLAY_FS": "y",
            "CONFIG_PSI": "y",
            "CONFIG_MEMFD_CREATE": "y",
            "CONFIG_NAMESPACES": "y",
            "CONFIG_USER_NS": "y",
        }
        for sym, want in expected.items():
            self.assertEqual(
                symbols.get(sym),
                want,
                f"rustic_app.config must set {sym}={want} (got {symbols.get(sym)!r})",
            )

        checked = android_builder.verify_waydroid_kconfig(cfg_path)
        self.assertEqual(checked["CONFIG_ANDROID_BINDERFS"], "y")
        self.assertEqual(checked["CONFIG_PSI"], "y")

    def test_c_agent_android_unit_tests_and_wire_parity(self):
        agent_dir = app_builder.AGENT_SRC_DIR
        before_files = sorted(p.name for p in agent_dir.iterdir())

        with tempfile.TemporaryDirectory(prefix="rustic-android-agent-test-") as tmp:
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
            self.assertIn("ALL 4 C ANDROID-MGR UNIT TESTS PASSED (TOTAL 18)", res.stdout)

            agent_bin = build_dir / "rustic-app-agent"
            test_bin = build_dir / "test_app_agent"
            elf_info = dd_builder.validate_static_x86_64_elf(agent_bin.read_bytes())
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)
            self.assertEqual(APP_CAP_WAYDROID_ANDROID, 0x40)

            # Verify cross-language CRC-32 wire parity for Android opcodes 0x0050..0x0053.
            f_list_req = encode_app_ctrl(APP_OP_ANDROID_PROFILE_LIST_REQ, 501, b"")
            f_list_resp = encode_app_ctrl(
                APP_OP_ANDROID_PROFILE_LIST_RESP,
                502,
                b"default\twaydroid\tx86_64\t2\tready\n",
            )
            f_reset_req = encode_app_ctrl(APP_OP_ANDROID_PROFILE_RESET_REQ, 503, b"profile=fdroid\n")
            f_reset_resp = encode_app_ctrl(
                APP_OP_ANDROID_PROFILE_RESET_RESP,
                504,
                b"ok=1\nprofile=fdroid\n",
            )
            verify = subprocess.run(
                [str(test_bin), "--verify-app-ctrl-stdin"],
                input=f_list_req + f_list_resp + f_reset_req + f_reset_resp,
                capture_output=True,
                check=True,
            )
            out_text = verify.stdout.decode("utf-8")
            self.assertIn("FRAME op=0x0050 seq=501 len=0 payload=", out_text)
            self.assertIn(
                "FRAME op=0x0051 seq=502 len=32 payload=default\twaydroid\tx86_64\t2\tready\n",
                out_text,
            )
            self.assertIn("FRAME op=0x0052 seq=503 len=15 payload=profile=fdroid\n", out_text)
            self.assertIn(
                "FRAME op=0x0053 seq=504 len=20 payload=ok=1\nprofile=fdroid\n",
                out_text,
            )
            self.assertIn("STATS decoded=4 crc_err=0", out_text)

        after_files = sorted(p.name for p in agent_dir.iterdir())
        self.assertEqual(before_files, after_files)

    def _run_mock_waydroid_session(
        self,
        *,
        agent_bin: Path,
        root: Path,
        extra_env: dict[str, str] | None = None,
    ):
        """Helper to construct a clean mock-waydroid sysroot, start rustic-app-agent, and yield context."""
        sysroot = root / "sysroot"
        home_dir = root / "home"
        android_root = root / "android_root"
        capture_dir = root / "captures"
        (sysroot / "proc/sys/kernel").mkdir(parents=True)
        (sysroot / "proc/sys/kernel/osrelease").write_text("6.12.24-android\n", encoding="utf-8")
        (sysroot / "usr/bin").mkdir(parents=True)
        (sysroot / "usr/share/applications").mkdir(parents=True)
        (sysroot / "dev/binderfs").mkdir(parents=True)
        (sysroot / "dev/binderfs/binder-control").write_bytes(b"")
        (home_dir / "Downloads").mkdir(parents=True)
        android_root.mkdir(parents=True)
        capture_dir.mkdir(parents=True)

        mock_waydroid = sysroot / "usr/bin/waydroid"
        mock_waydroid.write_text(
            "#!/bin/sh\n"
            'PROF="${RUSTIC_ANDROID_PROFILE:-unknown}"\n'
            f'OUT="{capture_dir}/$PROF.txt"\n'
            'cat > "$OUT" <<EOF\n'
            "BIN=waydroid\n"
            "ARGV=$*\n"
            "ANDROID_DATA=$ANDROID_DATA\n"
            "WAYLAND_DISPLAY=$WAYLAND_DISPLAY\n"
            "RUSTIC_ANDROID_PROFILE=$RUSTIC_ANDROID_PROFILE\n"
            "RUSTIC_ANDROID_APK=$RUSTIC_ANDROID_APK\n"
            "HOME=$HOME\n"
            "EOF\n"
            "exit 0\n",
            encoding="utf-8",
        )
        mock_waydroid.chmod(0o755)

        sock_path = root / "android_ctrl.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)
        server.settimeout(5.0)

        env = dict(os.environ)
        for key in (
            "RUSTIC_ANDROID_PATH",
            "RUSTIC_ANDROID_ROOT",
            "RUSTIC_ANDROID_BINDER",
            "RUSTIC_ANDROID_ARM_TRANSLATOR",
        ):
            env.pop(key, None)
        if extra_env:
            env.update(extra_env)

        proc = subprocess.Popen(
            [
                str(agent_bin),
                "--socket",
                str(sock_path),
                "--sysroot",
                str(sysroot),
                "--home",
                str(home_dir),
                "--android-root",
                str(android_root),
                "--distro",
                "debian",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return sysroot, home_dir, android_root, capture_dir, server, proc

    def test_live_mock_waydroid_e2e_and_translator_toggle(self):
        with tempfile.TemporaryDirectory(prefix="rustic-android-e2e-") as tmp:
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

            # ---- Session 1: Standard x86_64 Waydroid (NO ARM translator) ----
            s1_root = root / "session1"
            s1_root.mkdir()
            sysroot, home_dir, android_root, capture_dir, server, proc = (
                self._run_mock_waydroid_session(agent_bin=agent_bin, root=s1_root)
            )

            # Precious user file in /home that MUST survive every reset / symlink attack.
            home_doc = home_dir / "user-doc.txt"
            home_doc.write_text("RusticOS user data survives Android profile reset\n", encoding="utf-8")

            downloads = home_dir / "Downloads"
            noarch_apk = _write_synthetic_apk(downloads / "F-Droid.apk", abis=[])
            x86_64_apk = _write_synthetic_apk(
                downloads / "NativeTool.apk",
                abis=["x86_64"],
                compression=zipfile.ZIP_DEFLATED,
            )
            arm_only_apk = _write_synthetic_apk(downloads / "ArmGame.apk", abis=["arm64-v8a"])
            trav_apk = _write_synthetic_apk(
                downloads / "EvilTrav.apk",
                abis=[],
                extra_entries={"../escape.so": ELF_STUB},
            )
            split_xapk = _write_synthetic_xapk(downloads / "SplitApp.xapk")
            app_aab = _write_synthetic_aab(downloads / "BundleRelease.aab")

            conn: socket.socket | None = None
            try:
                conn, _ = server.accept()
                conn.setblocking(False)
                rx = bytearray()

                # 1. APP_OP_READY reports Android fields accurately.
                op, _seq, payload = recv_next_frame(conn, rx)
                self.assertEqual(op, APP_OP_READY)
                ready = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ready.get("kernel"), "6.12.24-android")
                self.assertEqual(ready.get("distro"), "debian")
                self.assertEqual(ready.get("android"), "1")
                self.assertEqual(ready.get("android_runtime"), "waydroid")
                self.assertEqual(ready.get("android_abi"), "x86_64")
                self.assertEqual(ready.get("android_binder"), "1")
                self.assertEqual(ready.get("android_profiles"), "0")
                self.assertEqual(ready.get("home_mounted"), "1")

                # 2. Launch noarch .apk (domain=android, prefix=fdroid) -> 0700 profile + mock waydroid.
                req_noarch = (
                    f"app_id=fdroid\n"
                    f"exec={noarch_apk}\n"
                    f"domain=android\n"
                    f"prefix=fdroid\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 10, req_noarch))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 10))
                lresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(lresp.get("status"), "ok", lresp)
                self.assertGreater(int(lresp["pid"]), 1)

                fdroid_profile = (android_root / "fdroid").resolve()
                self.assertTrue(fdroid_profile.is_dir())
                self.assertEqual(fdroid_profile.stat().st_mode & 0o777, 0o700)
                self.assertTrue((fdroid_profile / "data").is_dir())
                self.assertTrue((fdroid_profile / "apps").is_dir())

                cap_fdroid = parse_kv(_wait_for_file(capture_dir / "fdroid.txt"))
                self.assertEqual(cap_fdroid.get("BIN"), "waydroid")
                self.assertEqual(cap_fdroid.get("ARGV"), f"app install {noarch_apk}")
                self.assertEqual(cap_fdroid.get("ANDROID_DATA"), str(fdroid_profile))
                self.assertEqual(cap_fdroid.get("WAYLAND_DISPLAY"), "wayland-rustic")
                self.assertEqual(cap_fdroid.get("RUSTIC_ANDROID_PROFILE"), "fdroid")
                self.assertEqual(cap_fdroid.get("RUSTIC_ANDROID_APK"), str(noarch_apk))
                self.assertEqual(cap_fdroid.get("HOME"), str(home_dir))

                # 3. Launch x86_64 .apk (auto-detected without explicit domain=android!) & .xapk.
                req_x64 = f"app_id=nativetool\nexec={x86_64_apk}\n".encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 11, req_x64))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 11))
                xresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(xresp.get("status"), "ok", xresp)
                x64_profile = (android_root / "nativetool").resolve()
                self.assertEqual(x64_profile.stat().st_mode & 0o777, 0o700)
                cap_x64 = parse_kv(_wait_for_file(capture_dir / "nativetool.txt"))
                self.assertEqual(cap_x64.get("ARGV"), f"app install {x86_64_apk}")
                self.assertEqual(cap_x64.get("ANDROID_DATA"), str(x64_profile))

                req_xapk = (
                    f"app_id=splitapp\nexec={split_xapk}\ndomain=android\nprefix=splitapp\n"
                ).encode("utf-8")
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 12, req_xapk))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 12))
                sresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(sresp.get("status"), "ok", sresp)
                split_profile = (android_root / "splitapp").resolve()
                cap_split = parse_kv(_wait_for_file(capture_dir / "splitapp.txt"))
                self.assertEqual(cap_split.get("ARGV"), f"app install {split_xapk}")
                self.assertEqual(cap_split.get("ANDROID_DATA"), str(split_profile))

                # 4. Launch installed package ID -> `waydroid app launch org.fdroid.fdroid`.
                req_pkg = (
                    b"app_id=org.fdroid.fdroid\n"
                    b"exec=org.fdroid.fdroid\n"
                    b"domain=android\n"
                    b"prefix=pkglaunch\n"
                )
                conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 13, req_pkg))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 13))
                presp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(presp.get("status"), "ok", presp)
                cap_pkg = parse_kv(_wait_for_file(capture_dir / "pkglaunch.txt"))
                self.assertEqual(cap_pkg.get("ARGV"), "app launch org.fdroid.fdroid")

                # 5. Reject arm64-only .apk, .aab, and ZIP traversal .apk (creating NO orphan profiles!).
                for seq_id, target, prof_name, expected_err in (
                    (14, arm_only_apk, "armgame", "apk_arm_abi_no_translator"),
                    (15, app_aab, "aabtest", "apk_aab_requires_bundletool"),
                    (16, trav_apk, "eviltrav", "apk_zip_path_traversal"),
                ):
                    bad_req = (
                        f"app_id={prof_name}\n"
                        f"exec={target}\n"
                        f"domain=android\n"
                        f"prefix={prof_name}\n"
                    ).encode("utf-8")
                    conn.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, seq_id, bad_req))
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, seq_id))
                    bresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(bresp.get("status"), "err", bresp)
                    self.assertEqual(bresp.get("error"), expected_err, bresp)
                    self.assertFalse(
                        (android_root / prof_name).exists(),
                        f"rejected launch must not create orphan profile {prof_name}",
                    )

                # Seed `.desktop` app under `<android_root>/fdroid/apps/` and verify discovery + listing.
                (fdroid_profile / "apps/org.fdroid.fdroid.desktop").write_text(
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=F-Droid Store\n"
                    "Exec=/usr/bin/waydroid app launch org.fdroid.fdroid %u\n"
                    "Icon=fdroid\n"
                    "Categories=Android;System;\n",
                    encoding="utf-8",
                )

                # 6. ANDROID_PROFILE_LIST_REQ returns locked TSV (`profile\truntime\tabi\tapp_count\tstatus\n`).
                conn.sendall(encode_app_ctrl(APP_OP_ANDROID_PROFILE_LIST_REQ, 17))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_ANDROID_PROFILE_LIST_RESP, 17))
                prof_tsv = payload.decode("utf-8")
                self.assertIn("fdroid\twaydroid\tx86_64\t1\tready\n", prof_tsv)
                self.assertIn("nativetool\twaydroid\tx86_64\t0\tready\n", prof_tsv)
                self.assertIn("splitapp\twaydroid\tx86_64\t0\tready\n", prof_tsv)

                # Verify LIST_APPS_REQ with domain=android returns F-Droid Store.
                conn.sendall(encode_app_ctrl(APP_OP_LIST_APPS_REQ, 18, b"domain=android\n"))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_LIST_APPS_RESP, 18))
                apps_tsv = payload.decode("utf-8")
                self.assertIn("F-Droid Store", apps_tsv)
                self.assertIn("org.fdroid.fdroid", apps_tsv)

                # 7. Symlink-safe ANDROID_PROFILE_RESET_REQ tests!
                os.symlink(str(home_dir), str(fdroid_profile / "data/host_home_link"))
                os.symlink(str(home_dir), str(android_root / "escape-link"))

                for bad_prof, expected_err in (
                    ("../home", "invalid_profile"),
                    (".hidden", "invalid_profile"),
                    ("a/b", "invalid_profile"),
                    ("escape-link", "symlink_rejected"),
                ):
                    conn.sendall(
                        encode_app_ctrl(
                            APP_OP_ANDROID_PROFILE_RESET_REQ,
                            20,
                            f"profile={bad_prof}\n".encode("utf-8"),
                        )
                    )
                    op, seq, payload = recv_next_frame(conn, rx)
                    self.assertEqual((op, seq), (APP_OP_ANDROID_PROFILE_RESET_RESP, 20))
                    rresp = parse_kv(payload.decode("utf-8"))
                    self.assertEqual(rresp.get("ok"), "0", rresp)
                    self.assertEqual(rresp.get("profile"), bad_prof)
                    self.assertEqual(rresp.get("error"), expected_err, rresp)

                # Safe reset of `fdroid` via `profile=fdroid\n` removes fdroid without touching /home or siblings!
                conn.sendall(
                    encode_app_ctrl(APP_OP_ANDROID_PROFILE_RESET_REQ, 21, b"profile=fdroid\n")
                )
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_ANDROID_PROFILE_RESET_RESP, 21))
                ok_resp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ok_resp.get("ok"), "1", ok_resp)
                self.assertEqual(ok_resp.get("profile"), "fdroid")
                self.assertNotIn("error", ok_resp)

                # Also verify tolerating `prefix=` key in ANDROID_PROFILE_RESET_REQ.
                conn.sendall(
                    encode_app_ctrl(APP_OP_ANDROID_PROFILE_RESET_REQ, 22, b"prefix=pkglaunch\n")
                )
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_ANDROID_PROFILE_RESET_RESP, 22))
                ok_resp2 = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ok_resp2.get("ok"), "1", ok_resp2)
                self.assertEqual(ok_resp2.get("profile"), "pkglaunch")

                self.assertFalse(fdroid_profile.exists(), "fdroid profile was not removed")
                self.assertTrue(x64_profile.is_dir(), "nativetool sibling profile must remain untouched")
                self.assertTrue(split_profile.is_dir(), "splitapp sibling profile must remain untouched")
                self.assertTrue(home_doc.is_file(), "/home user file must remain untouched")
                self.assertEqual(
                    home_doc.read_text(encoding="utf-8"),
                    "RusticOS user data survives Android profile reset\n",
                )

                # Confirm ANDROID_PROFILE_LIST no longer contains fdroid or pkglaunch.
                conn.sendall(encode_app_ctrl(APP_OP_ANDROID_PROFILE_LIST_REQ, 23))
                op, seq, payload = recv_next_frame(conn, rx)
                self.assertEqual((op, seq), (APP_OP_ANDROID_PROFILE_LIST_RESP, 23))
                after_tsv = payload.decode("utf-8")
                self.assertNotIn("fdroid", after_tsv)
                self.assertNotIn("pkglaunch", after_tsv)
                self.assertIn("nativetool\twaydroid\tx86_64\t0\tready\n", after_tsv)
                self.assertIn("splitapp\twaydroid\tx86_64\t0\tready\n", after_tsv)

                # Clean shutdown (no host sync()).
                conn.sendall(encode_app_ctrl(APP_OP_SHUTDOWN_REQ, 24))
                self.assertEqual(proc.wait(timeout=5.0), 0)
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

            # ---- Session 2: RUSTIC_ANDROID_ARM_TRANSLATOR=1 accepts arm64-only APK ----
            s2_root = root / "session2"
            s2_root.mkdir()
            _sr2, home2, android_root2, cap_dir2, server2, proc2 = (
                self._run_mock_waydroid_session(
                    agent_bin=agent_bin,
                    root=s2_root,
                    extra_env={"RUSTIC_ANDROID_ARM_TRANSLATOR": "1"},
                )
            )
            arm_apk2 = _write_synthetic_apk(home2 / "Downloads/ArmGame.apk", abis=["arm64-v8a"])
            conn2: socket.socket | None = None
            try:
                conn2, _ = server2.accept()
                conn2.setblocking(False)
                rx2 = bytearray()

                op, _seq, payload = recv_next_frame(conn2, rx2)
                self.assertEqual(op, APP_OP_READY)
                ready2 = parse_kv(payload.decode("utf-8"))
                self.assertEqual(ready2.get("android"), "1")
                self.assertEqual(ready2.get("android_abi"), "x86_64+arm64")

                req_arm = (
                    f"app_id=armgame\nexec={arm_apk2}\ndomain=android\nprefix=armgame\n"
                ).encode("utf-8")
                conn2.sendall(encode_app_ctrl(APP_OP_LAUNCH_REQ, 30, req_arm))
                op, seq, payload = recv_next_frame(conn2, rx2)
                self.assertEqual((op, seq), (APP_OP_LAUNCH_RESP, 30))
                aresp = parse_kv(payload.decode("utf-8"))
                self.assertEqual(aresp.get("status"), "ok", aresp)

                arm_prof = (android_root2 / "armgame").resolve()
                self.assertTrue(arm_prof.is_dir())
                self.assertEqual(arm_prof.stat().st_mode & 0o777, 0o700)
                cap_arm = parse_kv(_wait_for_file(cap_dir2 / "armgame.txt"))
                self.assertEqual(cap_arm.get("ARGV"), f"app install {arm_apk2}")
                self.assertEqual(cap_arm.get("ANDROID_DATA"), str(arm_prof))
                self.assertEqual(cap_arm.get("WAYLAND_DISPLAY"), "wayland-rustic")

                conn2.sendall(encode_app_ctrl(APP_OP_SHUTDOWN_REQ, 31))
                self.assertEqual(proc2.wait(timeout=5.0), 0)
            finally:
                if conn2 is not None:
                    conn2.close()
                server2.close()
                if proc2.poll() is None:
                    proc2.terminate()
                    proc2.wait(timeout=3.0)
                if proc2.stdout is not None:
                    proc2.stdout.close()
                if proc2.stderr is not None:
                    proc2.stderr.close()

    def test_android_builder_cli_manifest_only_and_reproducible_assembly(self):
        # 1. --dry-run with lineage-21 + none + lts-mini.
        dry1 = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_android_app_domain.py"),
                "--runtime",
                "waydroid",
                "--android-image",
                "lineage-21",
                "--arm-translator",
                "none",
                "--kernel-source",
                "lts-mini",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        p1 = json.loads(dry1.stdout)
        self.assertEqual(p1["schema"], "rusticos-android-app-domain-plan-v1")
        self.assertEqual(p1["domain"], "android")
        self.assertEqual(p1["runtime"], "waydroid")
        self.assertEqual(p1["android_image"], "lineage-21")
        self.assertEqual(p1["arm_translator"], "none")
        self.assertEqual(p1["android_abi"], "x86_64")
        self.assertEqual(p1["guest_bundle_dir"], "/var/pkg/android-domain")
        self.assertEqual(p1["target_paths"]["bzimage"], "/var/pkg/android-domain/bzImage")
        self.assertEqual(
            p1["target_paths"]["initramfs"], "/var/pkg/android-domain/initramfs-android.cpio.gz"
        )
        for pkg in ("waydroid", "lxc", "libgbinder", "squashfs-tools"):
            self.assertIn(pkg, p1["packages"])
        self.assertEqual(p1["waydroid_kconfig"]["CONFIG_ANDROID_BINDERFS"], "y")
        self.assertEqual(p1["waydroid_kconfig"]["CONFIG_PSI"], "y")
        self.assertEqual(p1["spdx"]["spdx_version"], "SPDX-2.3")
        self.assertFalse(p1["spdx"]["google_gms_included"])
        self.assertFalse(p1["spdx"]["proprietary_blobs_included"])
        self.assertFalse(p1["spdx"]["tracked_in_git"])
        for keyword in ("Waydroid", "LineageOS", "F-Droid", "Aurora Store", "MicroG", "Widevine L1"):
            self.assertIn(keyword, p1["honesty_note"])
        self.assertIn("lts_kernel_plan", p1)

        # 2. --dry-run with lineage-20 + libndk_translation -> x86_64+arm64.
        dry2 = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "build_android_app_domain.py"),
                "--runtime",
                "waydroid",
                "--android-image",
                "lineage-20",
                "--arm-translator",
                "libndk_translation",
                "--kernel-source",
                "host",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        p2 = json.loads(dry2.stdout)
        self.assertEqual(p2["android_image"], "lineage-20")
        self.assertEqual(p2["arm_translator"], "libndk_translation")
        self.assertEqual(p2["android_abi"], "x86_64+arm64")

        # 3. --manifest-only writes only SPDX-2.3 manifest.json without compiling.
        with tempfile.TemporaryDirectory(prefix="rustic-android-manifest-") as tmp:
            m_out = Path(tmp) / "manifest_only"
            m_res = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "build_android_app_domain.py"),
                    "--output",
                    str(m_out),
                    "--runtime",
                    "waydroid",
                    "--android-image",
                    "aosp-14",
                    "--arm-translator",
                    "libhoudini",
                    "--kernel-source",
                    "host",
                    "--manifest-only",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Android App-Domain manifest ready", m_res.stdout)
            self.assertTrue((m_out / "manifest.json").is_file())
            self.assertFalse((m_out / "bzImage").exists())
            self.assertFalse((m_out / "initramfs-android.cpio.gz").exists())
            mf = json.loads((m_out / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(mf["manifest_only"])
            self.assertEqual(mf["android_image"], "aosp-14")
            self.assertEqual(mf["arm_translator"], "libhoudini")
            self.assertEqual(mf["android_abi"], "x86_64+arm64")
            self.assertEqual(mf["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertFalse(mf["spdx"]["google_gms_included"])
            self.assertFalse(mf["spdx"]["tracked_in_git"])

        # 4. Reproducible offline --mock-rootfs assembly producing byte-identical initramfs-android.cpio.gz.
        with tempfile.TemporaryDirectory(prefix="rustic-android-bundle-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.24-android"
            kernel.write_bytes(_make_synthetic_bzimage())

            mock_rootfs = root / "mock-android-rootfs"
            (mock_rootfs / "usr/bin").mkdir(parents=True)
            (mock_rootfs / "etc").mkdir(parents=True)
            (mock_rootfs / "etc/os-release").write_text('ID=debian\nNAME="Debian"\n', encoding="utf-8")
            (mock_rootfs / "usr/bin/waydroid").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (mock_rootfs / "usr/bin/waydroid").chmod(0o755)

            out1 = root / "out1"
            out2 = root / "out2"
            for out_dir in (out1, out2):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(TOOLS_DIR / "build_android_app_domain.py"),
                        "--output",
                        str(out_dir),
                        "--runtime",
                        "waydroid",
                        "--android-image",
                        "lineage-21",
                        "--arm-translator",
                        "none",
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
                self.assertIn("Android App-Domain bundle ready", res.stdout)

            self.assertTrue((out1 / "bzImage").is_file())
            self.assertTrue((out1 / "initramfs-android.cpio.gz").is_file())
            self.assertTrue((out1 / "manifest.json").is_file())

            initrd1 = (out1 / "initramfs-android.cpio.gz").read_bytes()
            initrd2 = (out2 / "initramfs-android.cpio.gz").read_bytes()
            self.assertEqual(initrd1, initrd2)

            manifest = json.loads((out1 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "rusticos-android-app-domain-v1")
            self.assertEqual(manifest["domain"], "android")
            self.assertEqual(manifest["runtime"], "waydroid")
            self.assertEqual(manifest["android_image"], "lineage-21")
            self.assertEqual(manifest["arm_translator"], "none")
            self.assertEqual(manifest["android_abi"], "x86_64")
            self.assertEqual(manifest["init_kind"], "rustic-app-agent-elf")
            self.assertEqual(manifest["initramfs_filename"], "initramfs-android.cpio.gz")
            self.assertEqual(manifest["spdx"]["spdx_version"], "SPDX-2.3")
            self.assertFalse(manifest["spdx"]["google_gms_included"])
            self.assertFalse(manifest["spdx"]["proprietary_blobs_included"])
            self.assertFalse(manifest["spdx"]["tracked_in_git"])
            self.assertEqual(manifest["rootfs_file_count"], 2)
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

            self.assertIn("var/apps/android", entries)
            self.assertEqual(entries["var/apps/android"][0], 0o040700)

            self.assertIn("etc/rustic-android-domain.conf", entries)
            conf_text = entries["etc/rustic-android-domain.conf"][1].decode("utf-8")
            self.assertIn("domain=android\n", conf_text)
            self.assertIn("runtime=waydroid\n", conf_text)
            self.assertIn("android_image=lineage-21\n", conf_text)
            self.assertIn("arm_translator=none\n", conf_text)
            self.assertIn("android_abi=x86_64\n", conf_text)
            self.assertIn("android_profile_root=/var/apps/android\n", conf_text)
            self.assertIn("guest_bundle_dir=/var/pkg/android-domain\n", conf_text)

            self.assertIn("etc/init.d/rustic-binderfs-hook", entries)
            hk_mode, hk_script = entries["etc/init.d/rustic-binderfs-hook"]
            self.assertEqual(hk_mode, 0o100755)
            self.assertIn("/dev/binderfs", hk_script.decode("utf-8"))

            self.assertIn("usr/bin/rustic-android-launch", entries)
            al_mode, al_script = entries["usr/bin/rustic-android-launch"]
            self.assertEqual(al_mode, 0o100755)
            al_text = al_script.decode("utf-8")
            self.assertIn("ANDROID_DATA", al_text)
            self.assertIn("WAYLAND_DISPLAY", al_text)


if __name__ == "__main__":
    unittest.main()
