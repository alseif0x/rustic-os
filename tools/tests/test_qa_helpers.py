# SPDX-License-Identifier: Apache-2.0
"""Offline unit tests for reusable VNC/PNG and simulated TLS 1.3 LLM QA helpers."""
import json
from pathlib import Path
import socket
import ssl
import struct
import sys
import tempfile
import threading
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support.llm_sim import (
    StreamingLlmTlsServer,
    format_anthropic_sse,
    format_gemini_sse,
    format_openai_sse,
    generate_ephemeral_cert,
)
from boot_support.vnc_client import (
    KEY_BACKSPACE,
    KEY_RETURN,
    RFB_ENCODING_DESKTOP_SIZE,
    RFB_ENCODING_RAW,
    VncClient,
    encode_png,
    parse_ppm_p6,
    ppm_to_png,
    write_png,
)


def _decode_png_rgb(png_bytes: bytes) -> tuple[int, int, bytes]:
    """Minimal PNG validator/decoder for 8-bit RGB Filter-None test images."""
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    idx = 8
    width = height = 0
    idat = bytearray()
    saw_iend = False
    while idx < len(png_bytes):
        length = struct.unpack(">I", png_bytes[idx : idx + 4])[0]
        ctype = png_bytes[idx + 4 : idx + 8]
        data = png_bytes[idx + 8 : idx + 8 + length]
        crc = struct.unpack(">I", png_bytes[idx + 8 + length : idx + 12 + length])[0]
        assert crc == (zlib.crc32(ctype + data) & 0xFFFFFFFF)
        idx += 12 + length
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", data)
            assert (bit_depth, color_type, comp, filt, interlace) == (8, 2, 0, 0, 0)
        elif ctype == b"IDAT":
            idat.extend(data)
        elif ctype == b"IEND":
            saw_iend = True
    assert saw_iend
    raw = zlib.decompress(bytes(idat))
    stride = width * 3
    rgb = bytearray()
    for y in range(height):
        row_start = y * (stride + 1)
        assert raw[row_start] == 0
        rgb.extend(raw[row_start + 1 : row_start + 1 + stride])
    return width, height, bytes(rgb)


class _MockRfbServer:
    """In-process mock RFB 3.8 server testing handshake, resize, raw rect, pointer, and key events."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.received_client_msgs: list[tuple[int, bytes]] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def _serve(self) -> None:
        conn, _ = self.sock.accept()
        with conn:
            conn.sendall(b"RFB 003.008\n")
            ver = self._recv_exact(conn, 12)
            assert ver == b"RFB 003.008\n"
            # Offer security type 1 (None)
            conn.sendall(b"\x01\x01")
            assert self._recv_exact(conn, 1) == b"\x01"
            conn.sendall(struct.pack(">I", 0))
            # ClientInit
            assert self._recv_exact(conn, 1) == b"\x01"
            # ServerInit: initial 2x2 framebuffer named "RusticTest"
            name = b"RusticTest"
            conn.sendall(struct.pack(">HH", 2, 2) + bytes(16) + struct.pack(">I", len(name)) + name)

            sent_resize = False
            while True:
                try:
                    msg_type = self._recv_exact(conn, 1)[0]
                except EOFError:
                    break
                if msg_type == 0:  # SetPixelFormat
                    payload = self._recv_exact(conn, 19)
                    self.received_client_msgs.append((0, payload))
                elif msg_type == 2:  # SetEncodings
                    pad_count = self._recv_exact(conn, 3)
                    count = struct.unpack(">xH", pad_count)[0]
                    encs = self._recv_exact(conn, count * 4)
                    self.received_client_msgs.append((2, pad_count + encs))
                elif msg_type == 3:  # FramebufferUpdateRequest
                    payload = self._recv_exact(conn, 9)
                    self.received_client_msgs.append((3, payload))
                    if not sent_resize:
                        sent_resize = True
                        # Send Bell + DesktopSize resize to 3x2
                        conn.sendall(b"\x02")
                        conn.sendall(
                            struct.pack(">BBH", 0, 0, 1)
                            + struct.pack(">HHHHi", 0, 0, 3, 2, RFB_ENCODING_DESKTOP_SIZE)
                        )
                    else:
                        # Send 3x2 raw BGRX pixels:
                        # (0,0)=R(200,10,20) -> BGRX(20,10,200,0)
                        # (1,0)=G(30,210,40) -> BGRX(40,210,30,0)
                        # (2,0)=B(50,60,220) -> BGRX(220,60,50,0)
                        # second row = white (255,255,255)
                        pixels = bytes(
                            [
                                20, 10, 200, 0,
                                40, 210, 30, 0,
                                220, 60, 50, 0,
                                255, 255, 255, 0,
                                255, 255, 255, 0,
                                255, 255, 255, 0,
                            ]
                        )
                        conn.sendall(
                            struct.pack(">BBH", 0, 0, 1)
                            + struct.pack(">HHHHi", 0, 0, 3, 2, RFB_ENCODING_RAW)
                            + pixels
                        )
                elif msg_type == 4:  # KeyEvent
                    payload = self._recv_exact(conn, 7)
                    self.received_client_msgs.append((4, payload))
                elif msg_type == 5:  # PointerEvent
                    payload = self._recv_exact(conn, 5)
                    self.received_client_msgs.append((5, payload))
        self.sock.close()


class QaHelpersTests(unittest.TestCase):
    def test_png_encode_write_and_ppm_to_png_roundtrip(self):
        rgb = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 12, 34, 56])
        png = encode_png(2, 2, rgb)
        w, h, decoded = _decode_png_rgb(png)
        self.assertEqual((w, h, decoded), (2, 2, rgb))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_png = write_png(tmp_path / "direct.png", 2, 2, rgb)
            self.assertEqual(_decode_png_rgb(out_png.read_bytes()), (2, 2, rgb))

            ppm_path = tmp_path / "screen.ppm"
            ppm_path.write_bytes(b"P6\n# screendump comment\n2 2\n255\n" + rgb)
            pw, ph, parsed_rgb = parse_ppm_p6(ppm_path.read_bytes())
            self.assertEqual((pw, ph, parsed_rgb), (2, 2, rgb))

            conv_png = tmp_path / "converted.png"
            self.assertEqual(ppm_to_png(ppm_path, conv_png), (2, 2))
            self.assertEqual(_decode_png_rgb(conv_png.read_bytes()), (2, 2, rgb))

        with self.assertRaises(ValueError):
            encode_png(2, 2, b"\x00\x01")
        with self.assertRaises(ValueError):
            parse_ppm_p6(b"P3\n1 1\n255\n0 0 0\n")

    def test_vnc_client_protocol_framing_resize_screenshot_and_input(self):
        server = _MockRfbServer()
        with tempfile.TemporaryDirectory() as tmp:
            shot = Path(tmp) / "vnc.png"
            with VncClient("127.0.0.1", server.port, timeout=5.0) as client:
                self.assertEqual(client.name, "RusticTest")
                self.assertEqual((client.width, client.height), (2, 2))
                client.screenshot(shot)
                self.assertEqual((client.width, client.height), (3, 2))
                self.assertEqual(client.pixel(0, 0), (200, 10, 20))
                self.assertEqual(client.pixel(1, 0), (30, 210, 40))
                self.assertEqual(client.pixel(2, 0), (50, 60, 220))
                self.assertEqual(client.pixel(1, 1), (255, 255, 255))

                client.click(2, 1, delay=0.0, settle=0.0)
                client.type_ascii("A\n", delay=0.0)
                client.backspace(1, delay=0.0)

            server.thread.join(timeout=3.0)
            w, h, rgb = _decode_png_rgb(shot.read_bytes())
            self.assertEqual((w, h), (3, 2))
            self.assertEqual(tuple(rgb[:9]), (200, 10, 20, 30, 210, 40, 50, 60, 220))

            pointer_msgs = [p for t, p in server.received_client_msgs if t == 5]
            self.assertEqual(len(pointer_msgs), 3)
            self.assertEqual(struct.unpack(">BHH", pointer_msgs[1]), (1, 2, 1))
            self.assertEqual(struct.unpack(">BHH", pointer_msgs[2]), (0, 2, 1))

            key_msgs = [struct.unpack(">BHI", p) for t, p in server.received_client_msgs if t == 4]
            self.assertEqual(
                [(down, sym) for down, _pad, sym in key_msgs],
                [
                    (1, ord("A")),
                    (0, ord("A")),
                    (1, KEY_RETURN),
                    (0, KEY_RETURN),
                    (1, KEY_BACKSPACE),
                    (0, KEY_BACKSPACE),
                ],
            )

    def test_llm_sse_formatters_all_dialects(self):
        openai_text = b"".join(
            format_openai_sse(["Hello ", "world"], tool_calls=[{"name": "fs_read", "arguments": {"path": "/work/a"}}])
        ).decode("utf-8")
        self.assertIn('"content":"Hello "', openai_text)
        self.assertIn('"name":"fs_read"', openai_text)
        self.assertTrue(openai_text.endswith("data: [DONE]\n\n"))

        anthropic_text = b"".join(
            format_anthropic_sse(["Hi"], tool_calls=[{"name": "run_start", "arguments": {"kind": "wasm"}}])
        ).decode("utf-8")
        self.assertIn("event: message_start", anthropic_text)
        self.assertIn('"type":"text_delta","text":"Hi"', anthropic_text)
        self.assertIn('"type":"tool_use"', anthropic_text)
        self.assertIn("event: message_stop", anthropic_text)

        gemini_sse = b"".join(format_gemini_sse(["Gem", "ini"], ndjson=False)).decode("utf-8")
        self.assertIn('data: {"candidates":', gemini_sse)
        self.assertIn('"text":"Gem"', gemini_sse)

        gemini_ndjson = b"".join(format_gemini_sse(["One", "Two"], ndjson=True)).decode("utf-8")
        lines = [json.loads(line) for line in gemini_ndjson.strip().splitlines()]
        self.assertEqual(lines[0]["candidates"][0]["content"]["parts"][0]["text"], "One")
        self.assertEqual(lines[1]["candidates"][0]["content"]["parts"][0]["text"], "Two")

    def test_streaming_llm_tls13_server_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            certs = generate_ephemeral_cert(Path(tmp), hosts=("127.0.0.1", "model.rustic.test"))
            self.assertTrue(certs["ca_der"].is_file())
            self.assertGreater(certs["ca_der"].stat().st_size, 100)

        with StreamingLlmTlsServer(
            tokens=["Rustic", "OS"],
            tool_calls=[{"name": "fs_list", "arguments": {"path": "/work/tienda"}}],
            chunk_delay_s=0.0,
        ) as srv:
            self.assertIsNotNone(srv.ca_pem_path)
            ctx = ssl.create_default_context(cafile=str(srv.ca_pem_path))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3

            def _post(path: str, headers: str = "") -> str:
                body = b'{"model":"sim","stream":true}'
                req = (
                    f"POST {path} HTTP/1.1\r\n"
                    "Host: model.rustic.test\r\n"
                    "Content-Type: application/json\r\n"
                    f"{headers}"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii") + body
                with socket.create_connection(("127.0.0.1", srv.port), timeout=5.0) as raw:
                    with ctx.wrap_socket(raw, server_hostname="model.rustic.test") as tls:
                        self.assertEqual(tls.version(), "TLSv1.3")
                        tls.sendall(req)
                        chunks = []
                        while True:
                            data = tls.recv(4096)
                            if not data:
                                break
                            chunks.append(data)
                return b"".join(chunks).decode("utf-8")

            resp_openai = _post("/v1/chat/completions", "Authorization: Bearer sk-test\r\n")
            self.assertIn("200 OK", resp_openai)
            self.assertIn("text/event-stream", resp_openai)
            self.assertIn('"content":"Rustic"', resp_openai)
            self.assertIn("data: [DONE]", resp_openai)

            resp_anth = _post("/v1/messages", "x-api-key: sk-ant-test\r\n")
            self.assertIn("event: content_block_delta", resp_anth)
            self.assertIn('"text":"OS"', resp_anth)
            self.assertIn("event: message_stop", resp_anth)

            resp_gem = _post("/v1beta/models/sim:streamGenerateContent?alt=ndjson")
            self.assertIn("application/x-ndjson", resp_gem)
            self.assertIn('"functionCall":{"name":"fs_list"', resp_gem)

            self.assertEqual(len(srv.requests), 3)
            self.assertEqual(srv.requests[0]["headers"]["authorization"], "Bearer sk-test")
            self.assertEqual(srv.requests[1]["headers"]["x-api-key"], "sk-ant-test")


if __name__ == "__main__":
    unittest.main()
