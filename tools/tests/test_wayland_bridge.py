# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host unit & live SCM_RIGHTS + memfd Wayland E2E tests for M102
Seamless Wayland Bridge (`tools/app_domain/wayland_bridge/`):
- Static C11 `rustic-wayland-bridge` build, zero PT_INTERP ELF check, and C unit tests
- Cross-language Python <-> C `WL-BRIDGE v1` CRC-32 & streaming resync parity
- Live `AF_UNIX` Wayland binary wire protocol E2E against compiled static
  `rustic-wayland-bridge`:
  1. `wl_display.get_registry` + `wl_display.sync` -> all 6 globals
  2. Bind `wl_compositor`, `wl_shm`, `xdg_wm_base`, `wl_seat`, `wl_output`,
     `wl_data_device_manager`; create `wl_surface` + `xdg_surface` + `xdg_toplevel`
     with `set_title("Mozilla Firefox")` & `set_app_id("firefox")`
  3. Real `os.memfd_create("firefox-shm")` `160x96` ARGB8888 gradient buffer passed
     over `SCM_RIGHTS` (`wl_shm.create_pool` -> `create_buffer` -> `attach` ->
     `damage_buffer` -> `frame` -> `commit`)
  4. Exact `WLB_OP_HELLO`, `WLB_OP_SURFACE_CREATE`, pixel-for-pixel `WLB_OP_SURFACE_TILE`
     verification + `wl_buffer.release`
  5. Host `WLB_OP_CONFIGURE`, `WLB_OP_POINTER`, `WLB_OP_KEY`, `WLB_OP_FRAME_DONE`,
     `WLB_OP_CLOSE_REQ` -> real Wayland wire events (`xdg_toplevel.configure`,
     `wl_pointer.motion`/`button`/`axis`/`frame`, `wl_keyboard.key`,
     `wl_callback.done`, `xdg_toplevel.close`)
  6. Bidirectional `wl_data_device` / `wl_data_source` / `wl_data_offer` clipboard
     via real `SCM_RIGHTS` pipes
- Builder integration: `build_linux_app_domain.py` embeds static
  `/usr/bin/rustic-wayland-bridge` inside `initramfs-app.cpio.gz` and
  `rustic-app-agent` reports `wayland=1` when the Wayland socket exists.
"""
from __future__ import annotations

import array
import gzip
import json
import mmap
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

# WL-BRIDGE v1 constants
WLB_MAGIC = b"RWLB"
WLB_VERSION = 1
WLB_OP_HELLO = 0x0001
WLB_OP_SURFACE_CREATE = 0x0010
WLB_OP_SURFACE_META = 0x0011
WLB_OP_SURFACE_DESTROY = 0x0012
WLB_OP_SURFACE_TILE = 0x0013
WLB_OP_CLIPBOARD_SET = 0x0014
WLB_OP_CONFIGURE = 0x0020
WLB_OP_CLOSE_REQ = 0x0021
WLB_OP_POINTER = 0x0022
WLB_OP_KEY = 0x0023
WLB_OP_CLIPBOARD_SYNC = 0x0024
WLB_OP_FRAME_DONE = 0x0025

WLB_TILE_RESET = 1
WLB_TILE_COMMIT = 2
WLB_CFG_ACTIVATED = 1
WLB_PTR_ENTER = 1
WLB_PTR_LEAVE = 2
WLB_PTR_MOTION = 3
WLB_PTR_BUTTON = 4
WLB_PTR_AXIS = 5

# APP-CTRL v1 constants for agent wayland=1 check
APP_MAGIC = b"RAPP"
APP_VERSION = 1
APP_OP_READY = 0x0002
APP_OP_SHUTDOWN_REQ = 0x0100


def encode_wlb(opcode: int, surface_id: int, payload: bytes = b"") -> bytes:
    """Reference Python `WL-BRIDGE v1` encoder using stdlib `zlib.crc32`."""
    hdr = struct.pack("<4sHHII", WLB_MAGIC, WLB_VERSION, opcode, surface_id, len(payload))
    body = hdr + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack("<I", crc)


def decode_wlb_stream(buf: bytearray) -> list[tuple[int, int, bytes]]:
    """Reference Python `WL-BRIDGE v1` streaming decoder."""
    frames: list[tuple[int, int, bytes]] = []
    while len(buf) >= 20:
        idx = buf.find(WLB_MAGIC)
        if idx < 0:
            del buf[:-3]
            break
        if idx > 0:
            del buf[:idx]
        if len(buf) < 16:
            break
        _magic, ver, opcode, surface_id, plen = struct.unpack_from("<4sHHII", buf, 0)
        if ver != WLB_VERSION or plen > 65536:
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
        frames.append((opcode, surface_id, bytes(buf[16 : 16 + plen])))
        del buf[:total]
    return frames


def recv_wlb_frame(
    conn: socket.socket, rx_buf: bytearray, timeout: float = 5.0
) -> tuple[int, int, bytes]:
    deadline = time.monotonic() + timeout
    while True:
        frames = decode_wlb_stream(rx_buf)
        if frames:
            return frames[0]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for WL-BRIDGE v1 frame")
        rlist, _, _ = select.select([conn], [], [], remaining)
        if not rlist:
            continue
        chunk = conn.recv(65536)
        if not chunk:
            raise EOFError("bridge peer closed socket")
        rx_buf.extend(chunk)


# Pure Python Wayland binary wire helpers
def wl_pack_string(text: str) -> bytes:
    raw = text.encode("utf-8") + b"\x00"
    pad = (4 - (len(raw) % 4)) % 4
    return struct.pack("<I", len(raw)) + raw + (b"\x00" * pad)


def wl_unpack_string(buf: bytes, offset: int) -> tuple[str, int]:
    (slen,) = struct.unpack_from("<I", buf, offset)
    offset += 4
    if slen == 0:
        return "", offset
    raw = buf[offset : offset + slen - 1]
    padded = (slen + 3) & ~3
    return raw.decode("utf-8"), offset + padded


def wl_unpack_array(buf: bytes, offset: int) -> tuple[bytes, int]:
    (alen,) = struct.unpack_from("<I", buf, offset)
    offset += 4
    raw = buf[offset : offset + alen]
    padded = (alen + 3) & ~3
    return raw, offset + padded


def wl_pack_msg(object_id: int, opcode: int, payload: bytes = b"") -> bytes:
    size = 8 + len(payload)
    assert size % 4 == 0
    return struct.pack("<II", object_id, (size << 16) | opcode) + payload


class WaylandWireClient:
    """Minimal pure-Python Wayland binary wire client with SCM_RIGHTS support."""

    def __init__(self, sock_path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(str(sock_path))
        self.sock.setblocking(False)
        self.rx_buf = bytearray()
        self.rx_fds: list[int] = []

    def close(self) -> None:
        for fd in self.rx_fds:
            os.close(fd)
        self.rx_fds.clear()
        self.sock.close()

    def send(self, msg: bytes, fds: list[int] | None = None) -> None:
        if fds:
            cmsg = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds).tobytes())]
            sent = self.sock.sendmsg([msg], cmsg)
            if sent < len(msg):
                self.sock.sendall(msg[sent:])
        else:
            self.sock.sendall(msg)

    def _pop_one(self) -> tuple[int, int, bytes] | None:
        if len(self.rx_buf) < 8:
            return None
        obj_id, size_op = struct.unpack_from("<II", self.rx_buf, 0)
        size = size_op >> 16
        opcode = size_op & 0xFFFF
        if len(self.rx_buf) < size:
            return None
        payload = bytes(self.rx_buf[8:size])
        del self.rx_buf[:size]
        return obj_id, opcode, payload

    def recv_event(self, timeout: float = 5.0) -> tuple[int, int, bytes]:
        deadline = time.monotonic() + timeout
        while True:
            ev = self._pop_one()
            if ev is not None:
                return ev
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for Wayland wire event")
            rlist, _, _ = select.select([self.sock], [], [], remaining)
            if not rlist:
                continue
            data, ancdata, _flags, _addr = self.sock.recvmsg(
                65536, socket.CMSG_SPACE(16 * array.array("i").itemsize)
            )
            if not data:
                raise EOFError("Wayland server closed socket")
            self.rx_buf.extend(data)
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    fds = array.array("i")
                    fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
                    self.rx_fds.extend(fds)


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


def _encode_app_ctrl(opcode: int, seq: int, payload: bytes = b"") -> bytes:
    hdr = struct.pack("<4sHHII", APP_MAGIC, APP_VERSION, opcode, seq, len(payload))
    body = hdr + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack("<I", crc)


def _decode_app_ctrl_first(buf: bytearray) -> tuple[int, int, bytes] | None:
    while len(buf) >= 20:
        idx = buf.find(APP_MAGIC)
        if idx < 0:
            del buf[:-3]
            return None
        if idx > 0:
            del buf[:idx]
        if len(buf) < 16:
            return None
        _magic, ver, opcode, seq, plen = struct.unpack_from("<4sHHII", buf, 0)
        if ver != APP_VERSION or plen > 65536:
            del buf[:1]
            continue
        total = 20 + plen
        if len(buf) < total:
            return None
        body = bytes(buf[: 16 + plen])
        (wire_crc,) = struct.unpack_from("<I", buf, 16 + plen)
        if (zlib.crc32(body) & 0xFFFFFFFF) != wire_crc:
            del buf[:1]
            continue
        payload = bytes(buf[16 : 16 + plen])
        del buf[:total]
        return opcode, seq, payload
    return None


class WaylandBridgeTests(unittest.TestCase):
    def test_make_static_elf_c_unit_tests_and_cross_language_crc_parity(self):
        bridge_dir = app_builder.WAYLAND_BRIDGE_SRC_DIR
        before_files = sorted(p.name for p in bridge_dir.iterdir())

        with tempfile.TemporaryDirectory(prefix="rustic-wl-bridge-unit-") as tmp:
            build_dir = Path(tmp)
            res = subprocess.run(
                ["make", "-C", str(bridge_dir), f"BUILD_DIR={build_dir}", "all", "test"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"make all test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
            self.assertIn("ALL 6 C WAYLAND-BRIDGE UNIT TESTS PASSED", res.stdout)

            bridge_bin = build_dir / "rustic-wayland-bridge"
            test_bin = build_dir / "test_wayland_bridge"
            self.assertTrue(bridge_bin.is_file())
            self.assertTrue(test_bin.is_file())

            # Validate static x86-64 ELF with zero PT_INTERP.
            elf_info = dd_builder.validate_static_x86_64_elf(bridge_bin.read_bytes())
            self.assertIn(elf_info["e_type"], ("ET_EXEC", "ET_DYN"))
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)
            self.assertGreaterEqual(elf_info["pt_load_count"], 1)

            if shutil.which("file"):
                file_out = subprocess.run(
                    ["file", str(bridge_bin)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("ELF 64-bit", file_out)
                self.assertIn("x86-64", file_out)
                self.assertIn("statically linked", file_out)

            # Cross-language WL-BRIDGE v1 CRC-32 & resync parity: Python zlib.crc32 -> C parser.
            self.assertEqual(zlib.crc32(b"123456789") & 0xFFFFFFFF, 0xCBF43926)
            f_hello = encode_wlb(WLB_OP_HELLO, 0, b"socket=wayland-rustic\nversion=1\n")
            f_bad = bytearray(encode_wlb(WLB_OP_CLOSE_REQ, 3, b""))
            f_bad[-1] ^= 0x5A
            f_cfg = encode_wlb(WLB_OP_CONFIGURE, 5, struct.pack("<III", 1024, 768, 1))
            f_key = encode_wlb(WLB_OP_KEY, 5, struct.pack("<IIII", 28, 1, 0, 10))
            wire_stream = b"\x00\xFFnoise" + f_hello + bytes(f_bad) + f_cfg + f_key

            verify = subprocess.run(
                [str(test_bin), "--verify-wl-bridge-stdin"],
                input=wire_stream,
                capture_output=True,
                check=True,
            )
            out_text = verify.stdout.decode("utf-8")
            self.assertIn("FRAME op=0x0001 sid=0 len=32", out_text)
            self.assertIn("FRAME op=0x0020 sid=5 len=12", out_text)
            self.assertIn("FRAME op=0x0023 sid=5 len=16", out_text)
            self.assertIn("STATS decoded=3 crc_err=1", out_text)

        # Zero compiled binaries left in source tree.
        after_files = sorted(p.name for p in bridge_dir.iterdir())
        self.assertEqual(before_files, after_files)

    def test_live_scm_rights_memfd_wayland_e2e_session(self):
        with tempfile.TemporaryDirectory(prefix="rustic-wl-e2e-") as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            bridge_bin = build_dir / "rustic-wayland-bridge"
            subprocess.run(
                [
                    "make",
                    "-C",
                    str(app_builder.WAYLAND_BRIDGE_SRC_DIR),
                    f"BUILD_DIR={build_dir}",
                    f"OUT={bridge_bin}",
                    "all",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            wl_sock = root / "wayland-rustic"
            bridge_sock = root / "wl_bridge.sock"

            bridge_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            bridge_srv.bind(str(bridge_sock))
            bridge_srv.listen(1)
            bridge_srv.settimeout(5.0)

            proc = subprocess.Popen(
                [
                    str(bridge_bin),
                    "--wayland-socket",
                    str(wl_sock),
                    "--bridge-socket",
                    str(bridge_sock),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            bridge_conn: socket.socket | None = None
            wl_client: WaylandWireClient | None = None
            try:
                bridge_conn, _ = bridge_srv.accept()
                bridge_conn.setblocking(False)
                bridge_rx = bytearray()

                # Bridge must immediately send WLB_OP_HELLO.
                op, sid, payload = recv_wlb_frame(bridge_conn, bridge_rx)
                self.assertEqual(op, WLB_OP_HELLO)
                self.assertEqual(sid, 0)
                self.assertEqual(payload.decode("utf-8"), "socket=wayland-rustic\nversion=1\n")

                # Wait briefly for Wayland socket path to appear and connect real Wayland client.
                deadline = time.monotonic() + 3.0
                while not wl_sock.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(wl_sock.exists(), "Wayland listener socket not created")

                wl_client = WaylandWireClient(wl_sock)

                # 1. wl_display.get_registry(2) + wl_display.sync(3)
                wl_client.send(wl_pack_msg(1, 1, struct.pack("<I", 2)))
                wl_client.send(wl_pack_msg(1, 0, struct.pack("<I", 3)))

                globals_map: dict[str, tuple[int, int]] = {}
                sync_done = False
                while not sync_done:
                    obj_id, evt_op, evt_payload = wl_client.recv_event()
                    if obj_id == 2 and evt_op == 0:  # wl_registry.global
                        (gname,) = struct.unpack_from("<I", evt_payload, 0)
                        iface, off = wl_unpack_string(evt_payload, 4)
                        (gver,) = struct.unpack_from("<I", evt_payload, off)
                        globals_map[iface] = (gname, gver)
                    elif obj_id == 3 and evt_op == 0:  # wl_callback.done
                        sync_done = True

                self.assertEqual(globals_map.get("wl_compositor"), (1, 4))
                self.assertEqual(globals_map.get("wl_shm"), (2, 1))
                self.assertEqual(globals_map.get("xdg_wm_base"), (3, 2))
                self.assertEqual(globals_map.get("wl_seat"), (4, 5))
                self.assertEqual(globals_map.get("wl_data_device_manager"), (5, 3))
                self.assertEqual(globals_map.get("wl_output"), (6, 2))

                # 2. Bind globals & seat pointer/keyboard/data_device, then sync(13).
                def bind_global(name: int, iface: str, version: int, new_id: int) -> None:
                    body = struct.pack("<I", name) + wl_pack_string(iface) + struct.pack("<II", version, new_id)
                    wl_client.send(wl_pack_msg(2, 0, body))

                bind_global(1, "wl_compositor", 4, 4)
                bind_global(2, "wl_shm", 1, 5)
                bind_global(3, "xdg_wm_base", 2, 6)
                bind_global(4, "wl_seat", 5, 7)
                bind_global(5, "wl_data_device_manager", 3, 8)
                bind_global(6, "wl_output", 2, 9)
                wl_client.send(wl_pack_msg(7, 0, struct.pack("<I", 10)))  # wl_seat.get_pointer
                wl_client.send(wl_pack_msg(7, 1, struct.pack("<I", 11)))  # wl_seat.get_keyboard
                wl_client.send(wl_pack_msg(8, 1, struct.pack("<II", 12, 7)))  # get_data_device
                wl_client.send(wl_pack_msg(1, 0, struct.pack("<I", 13)))  # wl_display.sync

                shm_formats: list[int] = []
                seat_caps: int | None = None
                seat_name: str | None = None
                output_mode: tuple[int, int, int, int] | None = None
                output_done = False

                while True:
                    obj_id, evt_op, evt_payload = wl_client.recv_event()
                    if obj_id == 5 and evt_op == 0:  # wl_shm.format
                        (fmt,) = struct.unpack_from("<I", evt_payload, 0)
                        shm_formats.append(fmt)
                    elif obj_id == 7 and evt_op == 0:  # wl_seat.capabilities
                        (seat_caps,) = struct.unpack_from("<I", evt_payload, 0)
                    elif obj_id == 7 and evt_op == 1:  # wl_seat.name
                        seat_name, _ = wl_unpack_string(evt_payload, 0)
                    elif obj_id == 9 and evt_op == 1:  # wl_output.mode
                        output_mode = struct.unpack_from("<Iiii", evt_payload, 0)
                    elif obj_id == 9 and evt_op == 2:  # wl_output.done
                        output_done = True
                    elif obj_id == 13 and evt_op == 0:
                        break

                self.assertIn(0, shm_formats)  # ARGB8888
                self.assertIn(1, shm_formats)  # XRGB8888
                self.assertEqual(seat_caps, 3)  # POINTER | KEYBOARD
                self.assertEqual(seat_name, "rustic-seat")
                self.assertEqual(output_mode, (3, 1280, 800, 60000))
                self.assertTrue(output_done)

                # 3. Create wl_surface(20) + xdg_surface(21) + xdg_toplevel(22)
                wl_client.send(wl_pack_msg(4, 0, struct.pack("<I", 20)))  # create_surface
                wl_client.send(wl_pack_msg(6, 2, struct.pack("<II", 21, 20)))  # get_xdg_surface
                wl_client.send(wl_pack_msg(21, 1, struct.pack("<I", 22)))  # get_toplevel
                wl_client.send(wl_pack_msg(22, 2, wl_pack_string("Mozilla Firefox")))  # set_title
                wl_client.send(wl_pack_msg(22, 3, wl_pack_string("firefox")))  # set_app_id

                # 4. Real memfd_create 160x96 ARGB8888 gradient + SCM_RIGHTS wl_shm.create_pool
                w, h = 160, 96
                stride = w * 4
                buf_size = stride * h
                expected_pixels = bytearray(buf_size)
                for y in range(h):
                    for x in range(w):
                        off = (y * w + x) * 4
                        expected_pixels[off + 0] = (x * 255 // (w - 1)) & 0xFF        # B
                        expected_pixels[off + 1] = (y * 255 // (h - 1)) & 0xFF        # G
                        expected_pixels[off + 2] = ((x + y) * 3) & 0xFF               # R
                        expected_pixels[off + 3] = 0xFF                               # A

                mfd = os.memfd_create("firefox-shm")
                try:
                    os.ftruncate(mfd, buf_size)
                    with mmap.mmap(mfd, buf_size, mmap.MAP_SHARED, mmap.PROT_WRITE | mmap.PROT_READ) as mm:
                        mm[:] = expected_pixels

                    # wl_shm.create_pool(new_id=23, size=buf_size) + SCM_RIGHTS mfd
                    wl_client.send(wl_pack_msg(5, 0, struct.pack("<Ii", 23, buf_size)), fds=[mfd])
                finally:
                    os.close(mfd)

                # wl_shm_pool.create_buffer(new_id=24, offset=0, w, h, stride, ARGB8888=0)
                wl_client.send(
                    wl_pack_msg(23, 0, struct.pack("<IiiiiI", 24, 0, w, h, stride, 0))
                )
                # wl_surface.attach(24, 0, 0), damage_buffer(0, 0, w, h), frame(25), commit()
                wl_client.send(wl_pack_msg(20, 1, struct.pack("<Iii", 24, 0, 0)))
                wl_client.send(wl_pack_msg(20, 9, struct.pack("<iiii", 0, 0, w, h)))
                wl_client.send(wl_pack_msg(20, 3, struct.pack("<I", 25)))
                wl_client.send(wl_pack_msg(20, 6))

                # 5. Assert host bridge receives SURFACE_CREATE + exact gradient SURFACE_TILE(s).
                op, bridge_sid, payload = recv_wlb_frame(bridge_conn, bridge_rx)
                self.assertEqual(op, WLB_OP_SURFACE_CREATE)
                self.assertGreater(bridge_sid, 0)
                cw, ch, tlen, alen = struct.unpack_from("<IIHH", payload, 0)
                self.assertEqual((cw, ch), (w, h))
                title = payload[12 : 12 + tlen].decode("utf-8")
                app_id = payload[12 + tlen : 12 + tlen + alen].decode("utf-8")
                self.assertEqual(title, "Mozilla Firefox")
                self.assertEqual(app_id, "firefox")

                reconstructed = bytearray(buf_size)
                tiles_seen = 0
                saw_reset = False
                saw_commit = False
                while not saw_commit:
                    op, sid, tpayload = recv_wlb_frame(bridge_conn, bridge_rx)
                    self.assertEqual(op, WLB_OP_SURFACE_TILE)
                    self.assertEqual(sid, bridge_sid)
                    self.assertLessEqual(len(tpayload), 65536)
                    dx, dy, tw, th, tflags = struct.unpack_from("<IIIII", tpayload, 0)
                    px = tpayload[20:]
                    self.assertEqual(len(px), tw * th * 4)
                    if tiles_seen == 0:
                        self.assertTrue(tflags & WLB_TILE_RESET)
                        saw_reset = True
                    if tflags & WLB_TILE_COMMIT:
                        saw_commit = True
                    for row in range(th):
                        dst_off = ((dy + row) * w + dx) * 4
                        src_off = row * tw * 4
                        reconstructed[dst_off : dst_off + tw * 4] = px[src_off : src_off + tw * 4]
                    tiles_seen += 1

                self.assertTrue(saw_reset)
                self.assertTrue(saw_commit)
                self.assertEqual(bytes(reconstructed), bytes(expected_pixels))

                # Client must receive wl_buffer.release for buffer id=24.
                got_release = False
                wl_client.send(wl_pack_msg(1, 0, struct.pack("<I", 26)))  # sync(26)
                while True:
                    obj_id, evt_op, _ = wl_client.recv_event()
                    if obj_id == 24 and evt_op == 0:
                        got_release = True
                    elif obj_id == 26 and evt_op == 0:
                        break
                self.assertTrue(got_release, "client did not receive wl_buffer.release")

                # 6. Host -> Guest events: CONFIGURE, POINTER, KEY, FRAME_DONE, CLOSE_REQ
                bridge_conn.sendall(
                    encode_wlb(WLB_OP_CONFIGURE, bridge_sid, struct.pack("<III", 1024, 768, WLB_CFG_ACTIVATED))
                )
                bridge_conn.sendall(
                    encode_wlb(WLB_OP_POINTER, bridge_sid, struct.pack("<IiiIIi", WLB_PTR_ENTER, 50, 60, 0, 0, 0))
                )
                bridge_conn.sendall(
                    encode_wlb(WLB_OP_POINTER, bridge_sid, struct.pack("<IiiIIi", WLB_PTR_MOTION, 120, 240, 0, 0, 0))
                )
                bridge_conn.sendall(
                    encode_wlb(WLB_OP_POINTER, bridge_sid, struct.pack("<IiiIIi", WLB_PTR_BUTTON, 120, 240, 272, 1, 0))
                )
                bridge_conn.sendall(
                    encode_wlb(WLB_OP_POINTER, bridge_sid, struct.pack("<IiiIIi", WLB_PTR_AXIS, 120, 240, 0, 0, 15))
                )
                bridge_conn.sendall(
                    encode_wlb(WLB_OP_KEY, bridge_sid, struct.pack("<IIII", 28, 1, 1, 10))
                )
                bridge_conn.sendall(
                    encode_wlb(WLB_OP_FRAME_DONE, bridge_sid, struct.pack("<I", 4242))
                )
                bridge_conn.sendall(encode_wlb(WLB_OP_CLOSE_REQ, bridge_sid, b""))

                got_toplevel_cfg: tuple[int, int, list[int]] | None = None
                got_xdg_surf_cfg = False
                got_ptr_enter = False
                got_ptr_motion: tuple[int, int] | None = None
                got_ptr_button: tuple[int, int] | None = None
                got_ptr_axis: tuple[int, int] | None = None
                got_ptr_frames = 0
                got_kb_enter = False
                got_kb_key: tuple[int, int] | None = None
                got_kb_mods: int | None = None
                got_frame_done: int | None = None
                got_close = False

                # Collect events until xdg_toplevel.close arrives.
                while not got_close:
                    obj_id, evt_op, evt_payload = wl_client.recv_event()
                    if obj_id == 22 and evt_op == 0:  # xdg_toplevel.configure
                        cw, ch = struct.unpack_from("<ii", evt_payload, 0)
                        sbytes, _ = wl_unpack_array(evt_payload, 8)
                        states = list(struct.unpack(f"<{len(sbytes) // 4}I", sbytes)) if sbytes else []
                        got_toplevel_cfg = (cw, ch, states)
                    elif obj_id == 21 and evt_op == 0:  # xdg_surface.configure
                        got_xdg_surf_cfg = True
                    elif obj_id == 10 and evt_op == 0:  # wl_pointer.enter
                        _ser, s_id, fx, fy = struct.unpack_from("<IIii", evt_payload, 0)
                        if s_id == 20 and fx == 50 * 256 and fy == 60 * 256:
                            got_ptr_enter = True
                    elif obj_id == 10 and evt_op == 2:  # wl_pointer.motion
                        _t, fx, fy = struct.unpack_from("<Iii", evt_payload, 0)
                        got_ptr_motion = (fx, fy)
                    elif obj_id == 10 and evt_op == 3:  # wl_pointer.button
                        _ser, _t, btn, st = struct.unpack_from("<IIII", evt_payload, 0)
                        got_ptr_button = (btn, st)
                    elif obj_id == 10 and evt_op == 4:  # wl_pointer.axis
                        _t, ax, val = struct.unpack_from("<IIi", evt_payload, 0)
                        got_ptr_axis = (ax, val)
                    elif obj_id == 10 and evt_op == 5:  # wl_pointer.frame
                        got_ptr_frames += 1
                    elif obj_id == 11 and evt_op == 1:  # wl_keyboard.enter
                        _ser, s_id = struct.unpack_from("<II", evt_payload, 0)
                        if s_id == 20:
                            got_kb_enter = True
                    elif obj_id == 11 and evt_op == 3:  # wl_keyboard.key
                        _ser, _t, kc, st = struct.unpack_from("<IIII", evt_payload, 0)
                        got_kb_key = (kc, st)
                    elif obj_id == 11 and evt_op == 4:  # wl_keyboard.modifiers
                        _ser, dep, _lat, _lck, _grp = struct.unpack_from("<IIIII", evt_payload, 0)
                        got_kb_mods = dep
                    elif obj_id == 25 and evt_op == 0:  # wl_callback.done
                        (got_frame_done,) = struct.unpack_from("<I", evt_payload, 0)
                    elif obj_id == 22 and evt_op == 1:  # xdg_toplevel.close
                        got_close = True

                self.assertEqual(got_toplevel_cfg, (1024, 768, [4]))
                self.assertTrue(got_xdg_surf_cfg)
                self.assertTrue(got_ptr_enter)
                self.assertEqual(got_ptr_motion, (120 * 256, 240 * 256))
                self.assertEqual(got_ptr_button, (272, 1))
                self.assertEqual(got_ptr_axis, (0, 15 * 256))
                self.assertGreaterEqual(got_ptr_frames, 4)
                self.assertTrue(got_kb_enter)
                self.assertEqual(got_kb_key, (28, 1))
                self.assertEqual(got_kb_mods, 1)
                self.assertEqual(got_frame_done, 4242)
                self.assertTrue(got_close)

                # 7. Guest -> Host clipboard via wl_data_source.send SCM_RIGHTS pipe!
                wl_client.send(wl_pack_msg(8, 0, struct.pack("<I", 30)))  # create_data_source(30)
                wl_client.send(wl_pack_msg(30, 0, wl_pack_string("text/plain;charset=utf-8")))  # offer
                wl_client.send(wl_pack_msg(12, 1, struct.pack("<II", 30, 1)))  # set_selection(30, 1)

                while True:
                    obj_id, evt_op, evt_payload = wl_client.recv_event()
                    if obj_id == 30 and evt_op == 1:  # wl_data_source.send(mime, fd)
                        mime, _ = wl_unpack_string(evt_payload, 0)
                        self.assertEqual(mime, "text/plain;charset=utf-8")
                        self.assertTrue(wl_client.rx_fds, "missing SCM_RIGHTS fd for wl_data_source.send")
                        clip_wfd = wl_client.rx_fds.pop(0)
                        try:
                            os.write(clip_wfd, b"Firefox clipboard -> RusticOS")
                        finally:
                            os.close(clip_wfd)
                        break

                op, sid, clip_payload = recv_wlb_frame(bridge_conn, bridge_rx)
                self.assertEqual(op, WLB_OP_CLIPBOARD_SET)
                self.assertEqual(clip_payload.decode("utf-8"), "Firefox clipboard -> RusticOS")

                # 8. Host -> Guest clipboard via WLB_OP_CLIPBOARD_SYNC -> wl_data_offer.receive!
                bridge_conn.sendall(encode_wlb(WLB_OP_CLIPBOARD_SYNC, 0, b"RusticOS -> Guest"))
                offer_id = 0
                while True:
                    obj_id, evt_op, evt_payload = wl_client.recv_event()
                    if obj_id == 12 and evt_op == 5:  # wl_data_device.selection(offer_id)
                        (offer_id,) = struct.unpack_from("<I", evt_payload, 0)
                        break
                self.assertGreaterEqual(offer_id, 0xFF000000)
                r_fd, w_fd = os.pipe()
                try:
                    wl_client.send(
                        wl_pack_msg(offer_id, 1, wl_pack_string("text/plain;charset=utf-8")),
                        fds=[w_fd],
                    )
                    os.close(w_fd)
                    w_fd = -1
                    received_clip = os.read(r_fd, 4096)
                    self.assertEqual(received_clip.decode("utf-8"), "RusticOS -> Guest")
                finally:
                    os.close(r_fd)
                    if w_fd >= 0:
                        os.close(w_fd)

                # 9. Destroy toplevel -> host receives WLB_OP_SURFACE_DESTROY
                wl_client.send(wl_pack_msg(22, 0))  # xdg_toplevel.destroy
                op, sid, payload = recv_wlb_frame(bridge_conn, bridge_rx)
                self.assertEqual(op, WLB_OP_SURFACE_DESTROY)
                self.assertEqual(sid, bridge_sid)
                self.assertEqual(payload, b"")

                # Close bridge socket -> daemon exits cleanly and unlinks Wayland socket!
                wl_client.close()
                wl_client = None
                bridge_conn.close()
                bridge_conn = None

                rc = proc.wait(timeout=5.0)
                self.assertEqual(rc, 0)
                self.assertFalse(wl_sock.exists(), "Wayland socket was not unlinked on exit")
            finally:
                if wl_client is not None:
                    wl_client.close()
                if bridge_conn is not None:
                    bridge_conn.close()
                bridge_srv.close()
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

    def test_builder_embeds_static_wayland_bridge_and_agent_reports_wayland_ready(self):
        with tempfile.TemporaryDirectory(prefix="rustic-wl-bundle-") as tmp:
            root = Path(tmp)
            kernel = root / "vmlinuz-6.12.24-app"
            kernel.write_bytes(_make_synthetic_bzimage())

            out_dir = root / "bundle"
            manifest = app_builder.build_linux_app_domain(
                out_dir=out_dir,
                distro="alpine",
                profiles=["base", "firefox"],
                source="host",
                kernel_path=kernel,
            )
            self.assertEqual(manifest["wayland_bridge"], "/usr/bin/rustic-wayland-bridge")
            self.assertGreater(manifest["wayland_bridge_bytes"], 0)
            self.assertIsNotNone(manifest["wayland_bridge_sha256"])

            entries = _parse_cpio_entries((out_dir / "initramfs-app.cpio.gz").read_bytes())
            self.assertIn("usr/bin/rustic-wayland-bridge", entries)
            wb_mode, wb_data = entries["usr/bin/rustic-wayland-bridge"]
            self.assertEqual(wb_mode, 0o100755)
            elf_info = dd_builder.validate_static_x86_64_elf(wb_data)
            self.assertEqual(elf_info["e_machine"], "EM_X86_64")
            self.assertEqual(elf_info["pt_interp_count"], 0)
            self.assertEqual(
                dd_builder.sha256_bytes(wb_data), manifest["wayland_bridge_sha256"]
            )

            # Verify rustic-app-agent reports wayland=1 when $XDG_RUNTIME_DIR/wayland-rustic exists.
            agent_build = root / "agent-build"
            agent_bin = agent_build / "rustic-app-agent"
            subprocess.run(
                [
                    "make",
                    "-C",
                    str(app_builder.AGENT_SRC_DIR),
                    f"BUILD_DIR={agent_build}",
                    f"OUT={agent_bin}",
                    "all",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            xdg_dir = root / "xdg"
            xdg_dir.mkdir()
            fake_wl_sock = xdg_dir / "wayland-rustic"
            fake_wl_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            fake_wl_srv.bind(str(fake_wl_sock))
            fake_wl_srv.listen(1)

            ctrl_sock = root / "app_ctrl.sock"
            ctrl_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ctrl_srv.bind(str(ctrl_sock))
            ctrl_srv.listen(1)
            ctrl_srv.settimeout(5.0)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(xdg_dir)
            env["WAYLAND_DISPLAY"] = "wayland-rustic"

            agent_proc = subprocess.Popen(
                [
                    str(agent_bin),
                    "--socket",
                    str(ctrl_sock),
                    "--sysroot",
                    str(root),
                    "--home",
                    str(root),
                    "--distro",
                    "alpine",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            conn: socket.socket | None = None
            try:
                conn, _ = ctrl_srv.accept()
                conn.setblocking(False)
                rx = bytearray()
                deadline = time.monotonic() + 5.0
                frame = None
                while frame is None and time.monotonic() < deadline:
                    rlist, _, _ = select.select([conn], [], [], 0.2)
                    if rlist:
                        rx.extend(conn.recv(8192))
                        frame = _decode_app_ctrl_first(rx)
                self.assertIsNotNone(frame)
                op, _seq, payload = frame
                self.assertEqual(op, APP_OP_READY)
                kv = dict(
                    line.split("=", 1)
                    for line in payload.decode("utf-8").splitlines()
                    if "=" in line
                )
                self.assertEqual(kv.get("wayland"), "1")
                conn.sendall(_encode_app_ctrl(APP_OP_SHUTDOWN_REQ, 1))
                self.assertEqual(agent_proc.wait(timeout=5.0), 0)
            finally:
                if conn is not None:
                    conn.close()
                ctrl_srv.close()
                fake_wl_srv.close()
                if agent_proc.poll() is None:
                    agent_proc.terminate()
                    agent_proc.wait(timeout=3.0)
                if agent_proc.stdout is not None:
                    agent_proc.stdout.close()
                if agent_proc.stderr is not None:
                    agent_proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
