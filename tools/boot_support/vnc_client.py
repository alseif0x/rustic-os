# SPDX-License-Identifier: Apache-2.0
"""Reusable stdlib-only RFB/VNC 3.8 client and PNG/PPM screenshot helpers for QEMU QA."""
from pathlib import Path
import socket
import struct
import time
import zlib

KEY_BACKSPACE = 0xFF08
KEY_TAB = 0xFF09
KEY_RETURN = 0xFF0D
KEY_ESCAPE = 0xFF1B
KEY_HOME = 0xFF50
KEY_LEFT = 0xFF51
KEY_UP = 0xFF52
KEY_RIGHT = 0xFF53
KEY_DOWN = 0xFF54
KEY_DELETE = 0xFFFF

RFB_ENCODING_RAW = 0
RFB_ENCODING_DESKTOP_SIZE = -223


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_png(width: int, height: int, rgb: bytes) -> bytes:
    """Encode tightly packed 8-bit RGB scanlines (`width * height * 3` bytes) into PNG."""
    if width <= 0 or height <= 0:
        raise ValueError(f"invalid PNG dimensions: {width}x{height}")
    expected = width * height * 3
    if len(rgb) != expected:
        raise ValueError(f"expected {expected} RGB bytes for {width}x{height}, got {len(rgb)}")
    stride = width * 3
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # Filter type 0 (None)
        row_start = y * stride
        raw.extend(rgb[row_start : row_start + stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw), level=6))
        + _png_chunk(b"IEND", b"")
    )


def write_png(path, width: int, height: int, rgb: bytes) -> Path:
    """Write tightly packed 8-bit RGB bytes to `path` as a valid PNG image."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(encode_png(width, height, rgb))
    return dest


def parse_ppm_p6(data: bytes) -> tuple[int, int, bytes]:
    """Parse binary Netpbm `P6` image bytes into `(width, height, rgb_bytes)`."""
    idx = 0
    length = len(data)
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while idx < length and data[idx] in b" \t\r\n":
            idx += 1
        if idx >= length:
            raise ValueError("truncated PPM header")
        if data[idx : idx + 1] == b"#":
            while idx < length and data[idx] != 0x0A:
                idx += 1
            continue
        start = idx
        while idx < length and data[idx] not in b" \t\r\n#":
            idx += 1
        tokens.append(data[start:idx])
    if tokens[0] != b"P6":
        raise ValueError(f"unsupported PPM magic: {tokens[0]!r} (expected b'P6')")
    width = int(tokens[1])
    height = int(tokens[2])
    maxval = int(tokens[3])
    if width <= 0 or height <= 0:
        raise ValueError(f"invalid PPM dimensions: {width}x{height}")
    if maxval != 255:
        raise ValueError(f"unsupported PPM maxval: {maxval} (expected 255)")
    if idx >= length or data[idx] not in b" \t\r\n":
        raise ValueError("missing whitespace delimiter after PPM maxval")
    idx += 1
    expected = width * height * 3
    rgb = data[idx : idx + expected]
    if len(rgb) != expected:
        raise ValueError(f"truncated PPM pixel data: expected {expected} bytes, got {len(rgb)}")
    return width, height, rgb


def ppm_to_png(ppm_path, png_path) -> tuple[int, int]:
    """Convert a binary `P6` PPM file (e.g. from QMP `screendump`) into PNG."""
    width, height, rgb = parse_ppm_p6(Path(ppm_path).read_bytes())
    write_png(png_path, width, height, rgb)
    return width, height


class VncClient:
    """Minimal RFB 3.8 client supporting Raw + DesktopSize updates, screenshots, and input."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5900, timeout: float = 15.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.width = 0
        self.height = 0
        self.name = ""
        self.fb = bytearray()
        self._handshake()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def _recv_exact(self, count: int) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            chunk = self.sock.recv(count - len(buf))
            if not chunk:
                raise EOFError(f"VNC socket closed after {len(buf)}/{count} bytes")
            buf.extend(chunk)
        return bytes(buf)

    def _handshake(self) -> None:
        server_ver = self._recv_exact(12)
        if not server_ver.startswith(b"RFB "):
            raise RuntimeError(f"invalid RFB server banner: {server_ver!r}")
        self.sock.sendall(b"RFB 003.008\n")

        sec_count = self._recv_exact(1)[0]
        if sec_count == 0:
            reason_len = struct.unpack(">I", self._recv_exact(4))[0]
            reason = self._recv_exact(reason_len).decode("utf-8", errors="replace")
            raise RuntimeError(f"VNC server rejected connection: {reason}")
        sec_types = self._recv_exact(sec_count)
        if 1 not in sec_types:
            raise RuntimeError(f"VNC server does not offer security type None (1): {list(sec_types)}")
        self.sock.sendall(b"\x01")

        sec_result = struct.unpack(">I", self._recv_exact(4))[0]
        if sec_result != 0:
            raise RuntimeError(f"VNC security handshake failed: status={sec_result}")

        # ClientInit: shared-flag = 1
        self.sock.sendall(b"\x01")
        header = self._recv_exact(24)
        self.width, self.height = struct.unpack(">HH", header[:4])
        name_len = struct.unpack(">I", header[20:24])[0]
        self.name = self._recv_exact(name_len).decode("utf-8", errors="replace")
        self.fb = bytearray(self.width * self.height * 4)

        # SetPixelFormat: 32bpp little-endian BGRX (R shift 16, G shift 8, B shift 0)
        pixel_format = struct.pack(
            ">BBBBHHHBBBxxx",
            32,   # bits-per-pixel
            24,   # depth
            0,    # big-endian-flag (little-endian)
            1,    # true-colour-flag
            255,  # red-max
            255,  # green-max
            255,  # blue-max
            16,   # red-shift
            8,    # green-shift
            0,    # blue-shift
        )
        self.sock.sendall(b"\x00\x00\x00\x00" + pixel_format)
        # SetEncodings: Raw (0) + DesktopSize (-223)
        self.sock.sendall(
            struct.pack(">BxHii", 2, 2, RFB_ENCODING_RAW, RFB_ENCODING_DESKTOP_SIZE)
        )

    def request_update(
        self,
        *,
        incremental: bool = False,
        x: int = 0,
        y: int = 0,
        w: int | None = None,
        h: int | None = None,
    ) -> None:
        req_w = self.width if w is None else w
        req_h = self.height if h is None else h
        self.sock.sendall(
            struct.pack(">BBHHHH", 3, 1 if incremental else 0, x, y, req_w, req_h)
        )

    def refresh(self, *, incremental: bool = False, timeout: float | None = None) -> tuple[int, int]:
        """Request and apply a framebuffer update, handling dynamic DesktopSize resizes."""
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            self.request_update(incremental=incremental)
            while True:
                msg_type = self._recv_exact(1)[0]
                if msg_type == 0:  # FramebufferUpdate
                    self._recv_exact(1)
                    num_rects = struct.unpack(">H", self._recv_exact(2))[0]
                    resized = False
                    for _ in range(num_rects):
                        rx, ry, rw, rh, enc = struct.unpack(">HHHHi", self._recv_exact(12))
                        if enc == RFB_ENCODING_DESKTOP_SIZE:
                            self.width = rw
                            self.height = rh
                            self.fb = bytearray(self.width * self.height * 4)
                            resized = True
                        elif enc == RFB_ENCODING_RAW:
                            raw = self._recv_exact(rw * rh * 4)
                            row_bytes = rw * 4
                            fb_stride = self.width * 4
                            for row in range(rh):
                                dst = (ry + row) * fb_stride + rx * 4
                                src = row * row_bytes
                                self.fb[dst : dst + row_bytes] = raw[src : src + row_bytes]
                        else:
                            raise RuntimeError(f"unsupported RFB encoding: {enc}")
                    if resized:
                        self.request_update(incremental=False)
                        continue
                    return self.width, self.height
                if msg_type == 1:  # SetColourMapEntries
                    self._recv_exact(1)
                    _, count = struct.unpack(">HH", self._recv_exact(4))
                    self._recv_exact(count * 6)
                elif msg_type == 2:  # Bell
                    continue
                elif msg_type == 3:  # ServerCutText
                    self._recv_exact(3)
                    text_len = struct.unpack(">I", self._recv_exact(4))[0]
                    self._recv_exact(text_len)
                else:
                    raise RuntimeError(f"unsupported RFB server message type: {msg_type}")
        finally:
            if timeout is not None:
                self.sock.settimeout(self.timeout)

    def to_rgb_bytes(self) -> bytes:
        """Convert the current BGRX framebuffer to tightly packed RGB bytes."""
        rgb = bytearray(self.width * self.height * 3)
        fb = self.fb
        dst = 0
        for src in range(0, len(fb), 4):
            rgb[dst] = fb[src + 2]
            rgb[dst + 1] = fb[src + 1]
            rgb[dst + 2] = fb[src]
            dst += 3
        return bytes(rgb)

    def pixel(self, x: int, y: int) -> tuple[int, int, int]:
        """Return the `(r, g, b)` tuple at `(x, y)` from the current framebuffer."""
        if not (0 <= x < self.width and 0 <= y < self.height):
            raise IndexError(f"pixel ({x}, {y}) outside {self.width}x{self.height}")
        idx = (y * self.width + x) * 4
        return (self.fb[idx + 2], self.fb[idx + 1], self.fb[idx])

    def screenshot(self, path, *, incremental: bool = False) -> Path:
        """Refresh the framebuffer and save a PNG screenshot to `path`."""
        self.refresh(incremental=incremental)
        return write_png(path, self.width, self.height, self.to_rgb_bytes())

    def pointer(self, x: int, y: int, mask: int = 0) -> None:
        """Send an RFB PointerEvent (type 5)."""
        cx = max(0, min(x, max(self.width - 1, 0)))
        cy = max(0, min(y, max(self.height - 1, 0)))
        self.sock.sendall(struct.pack(">BBHH", 5, mask & 0xFF, cx, cy))

    def click(self, x: int, y: int, *, button_mask: int = 1, delay: float = 0.08, settle: float = 0.25) -> None:
        """Move pointer to `(x, y)`, press and release `button_mask` (default left button)."""
        self.pointer(x, y, 0)
        time.sleep(delay)
        self.pointer(x, y, button_mask)
        time.sleep(delay)
        self.pointer(x, y, 0)
        if settle > 0:
            time.sleep(settle)

    def key(self, keysym: int, down: bool) -> None:
        """Send an RFB KeyEvent (type 4)."""
        self.sock.sendall(struct.pack(">BBHI", 4, 1 if down else 0, 0, keysym & 0xFFFFFFFF))

    def tap_key(self, keysym: int, *, delay: float = 0.03) -> None:
        """Press and release a single X11 keysym."""
        self.key(keysym, True)
        time.sleep(delay)
        self.key(keysym, False)
        time.sleep(delay)

    def backspace(self, count: int = 1, *, delay: float = 0.03) -> None:
        """Send `count` Backspace key taps."""
        for _ in range(count):
            self.tap_key(KEY_BACKSPACE, delay=delay)

    def type_ascii(self, text: str, *, delay: float = 0.03) -> None:
        """Type ASCII text over RFB KeyEvents (`\\n`, `\\t`, `\\b`, and printable ASCII)."""
        for ch in text:
            if ch == "\n":
                keysym = KEY_RETURN
            elif ch == "\t":
                keysym = KEY_TAB
            elif ch == "\b":
                keysym = KEY_BACKSPACE
            elif 0x20 <= ord(ch) <= 0x7E:
                keysym = ord(ch)
            else:
                raise ValueError(f"unsupported non-ASCII character in type_ascii: {ch!r}")
            self.tap_key(keysym, delay=delay)
