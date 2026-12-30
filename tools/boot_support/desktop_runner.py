# SPDX-License-Identifier: Apache-2.0
"""Live `-smp 2` UEFI QEMU `mode=desktop` verifier: GOP compositor (D1), VirtIO input (I1), M6 desktop UX & browser (W1-W5)."""
import gzip
import json
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import zlib
from urllib.parse import parse_qs, urlsplit

import environment
from . import desktop_evidence, net_runner, rbus_runner, shell_runner, vfs_runner

ROOT = environment.ROOT
SMP_CPUS = 2
SHELL_PROMPT = shell_runner.SHELL_PROMPT
DISK_SIZE_MIB = vfs_runner.DISK_SIZE_MIB
DISK_SIZE_BYTES = vfs_runner.DISK_SIZE_BYTES

BROWSER_TAB_REL_PATH = "bin/browser-tab.elf"
BROWSER_TAB_GUEST_PATH = "/bin/browser-tab.elf"
DESKTOP_TERM_REL_PATH = "bin/desktop-term.elf"
DESKTOP_TERM_GUEST_PATH = "/bin/desktop-term.elf"
FILES_REL_PATH = "bin/files.elf"
FILES_GUEST_PATH = "/bin/files.elf"
APPROVALS_REL_PATH = "bin/approvals.elf"
APPROVALS_GUEST_PATH = "/bin/approvals.elf"
ASSISTANT_REL_PATH = "bin/assistant.elf"
ASSISTANT_GUEST_PATH = "/bin/assistant.elf"
SYSMON_REL_PATH = "bin/sysmon.elf"
SYSMON_GUEST_PATH = "/bin/sysmon.elf"
SETTINGS_REL_PATH = "bin/settings.elf"
SETTINGS_GUEST_PATH = "/bin/settings.elf"
HWDIAG_REL_PATH = "bin/hwdiag.elf"
HWDIAG_GUEST_PATH = "/bin/hwdiag.elf"
VIEWER_REL_PATH = "bin/viewer.elf"
VIEWER_GUEST_PATH = "/bin/viewer.elf"
LAUNCHER_REL_PATH = "bin/launcher.elf"
LAUNCHER_GUEST_PATH = "/bin/launcher.elf"
RBUS_INSPECTOR_REL_PATH = "bin/rbus-inspector.elf"
RBUS_INSPECTOR_GUEST_PATH = "/bin/rbus-inspector.elf"
ASSISTANT_ENDPOINT_REL_PATH = "etc/assistant/endpoint.txt"
WELCOME_REL_PATH = "work/welcome.txt"
WELCOME_TEXT = (
    "Welcome to RusticOS Interactive Desktop!\n"
    "RusticFS CoW snapshots ready.\n"
)
BROWSER_HOME_REL_PATH = "etc/browser/home.txt"

_OPEN_WIN_RE = re.compile(r"opened window id=(?P<id>[1-9][0-9]*)")
_UI_INFO_RE = re.compile(
    r"ui fb=(?P<w>\d+)x(?P<h>\d+)@(?P<bpp>\d+) gop=(?P<gop>[01]) windows=(?P<win>\d+) blits=(?P<blits>\d+)"
)
_UI_CURSOR_RE = re.compile(
    r"cursor x=(?P<x>\d+) y=(?P<y>\d+) down=(?P<down>[01]) "
    r"visible=(?P<visible>[01]) devices=(?P<devices>\d+) events=(?P<events>\d+)"
)
_UI_WIN_RE = re.compile(
    r"^win=(?P<id>\d+) pid=(?P<pid>\d+) active=(?P<active>[01]) "
    r"bounds=(?P<x>\d+),(?P<y>\d+),(?P<w>\d+),(?P<h>\d+) title=(?P<title>.*)$"
)
_UI_NODE_RE = re.compile(
    r"^node=(?P<id>\d+) role=(?P<role>\S+) name=(?P<name>.*?) text=(?P<text>.*?) "
    r"value=(?P<value>.*?) focused=(?P<focused>[01]) "
    r"bounds=(?P<x>\d+),(?P<y>\d+),(?P<w>\d+),(?P<h>\d+)$"
)
_CAPTURE_OK_RE = re.compile(
    r"capture ok (?P<w>\d+)x(?P<h>\d+) hash=0x(?P<hash>[0-9a-f]+) "
    r"non_bg=(?P<non_bg>\d+) colors=(?P<colors>\d+)"
)
_TAB_START_RE = re.compile(r"started browser-tab pid=(?P<pid>[1-9][0-9]*)")
_TERM_START_RE = re.compile(r"started desktop-term pid=(?P<pid>[1-9][0-9]*)")

_CHAR_TO_QCODE = {
    **{chr(c): (chr(c), False) for c in range(ord("a"), ord("z") + 1)},
    **{chr(c): (chr(c).lower(), True) for c in range(ord("A"), ord("Z") + 1)},
    **{str(d): (str(d), False) for d in range(10)},
    " ": ("spc", False),
    "\n": ("ret", False),
    "\t": ("tab", False),
    "-": ("minus", False),
    "_": ("minus", True),
    "=": ("equal", False),
    "+": ("equal", True),
    "/": ("slash", False),
    "?": ("slash", True),
    ".": ("dot", False),
    ">": ("dot", True),
    ",": ("comma", False),
    "<": ("comma", True),
    ";": ("semicolon", False),
    ":": ("semicolon", True),
    "'": ("apostrophe", False),
    '"': ("apostrophe", True),
    "[": ("bracket_left", False),
    "{": ("bracket_left", True),
    "]": ("bracket_right", False),
    "}": ("bracket_right", True),
    "\\": ("backslash", False),
    "|": ("backslash", True),
    "`": ("grave_accent", False),
    "~": ("grave_accent", True),
    "!": ("1", True),
    "@": ("2", True),
    "#": ("3", True),
    "$": ("4", True),
    "%": ("5", True),
    "^": ("6", True),
    "&": ("7", True),
    "*": ("8", True),
    "(": ("9", True),
    ")": ("0", True),
}


def virtio_input_args():
    """Modern VirtIO 1.0 PCI keyboard (`0xb`) + tablet (`0xc`) input devices."""
    return [
        "-device",
        "virtio-keyboard-pci,addr=0xb,disable-legacy=on,disable-modern=off,vectors=2",
        "-device",
        "virtio-tablet-pci,addr=0xc,disable-legacy=on,disable-modern=off,vectors=2",
    ]


def virtio_sound_args():
    """Modern VirtIO 1.0 PCI Sound device on deterministic headless `none` audiodev."""
    return [
        "-audiodev",
        "none,id=snd0",
        "-device",
        "virtio-sound-pci,audiodev=snd0,streams=2,disable-legacy=on,disable-modern=off",
    ]


def virtio_llm_socket_args(sock_path):
    """Modern VirtIO 1.0 PCI serial port (`max_ports=2`) bridged to host AF_UNIX LLM socket."""
    return [
        "-chardev",
        f"socket,id=llm0,path={sock_path},server=on,wait=off",
        "-device",
        "virtio-serial-pci,max_ports=2,disable-legacy=on,disable-modern=off,vectors=0",
        "-device",
        "virtconsole,chardev=llm0",
    ]


class LocalVsockLlmBridge:
    """Host AF_UNIX bridge answering guest zero-TCP `virtio-vsock` LLM JSON lines."""

    def __init__(self, sock_path, *, upstream_url=None):
        self.sock_path = str(sock_path)
        self.upstream_url = upstream_url
        self.requests = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        self._thread.join(timeout=1.5)

    def _reply_for(self, raw_line):
        self.requests.append(raw_line)
        if self.upstream_url:
            import urllib.request

            req = urllib.request.Request(
                self.upstream_url,
                data=raw_line.encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    body = resp.read().decode("utf-8", errors="replace").replace("\n", " ").strip()
                    if body:
                        return body
            except Exception as err:
                return json.dumps(
                    {"choices": [{"message": {"role": "assistant", "content": f"vsock-upstream-err: {err}"}}]},
                    separators=(",", ":"),
                )
        return json.dumps(
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "vsock-m19-ok: local host LLM bridge active",
                        }
                    }
                ]
            },
            separators=(",", ":"),
        )

    def _serve(self):
        sock = None
        while not self._stop.is_set():
            if sock is None:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.settimeout(0.2)
                    s.connect(self.sock_path)
                    s.setblocking(False)
                    sock = s
                    buf = bytearray()
                except OSError:
                    s.close()
                    time.sleep(0.05)
                    continue
            try:
                readable, _, _ = select.select([sock], [], [], 0.05)
                if not readable:
                    continue
                chunk = sock.recv(4096)
                if not chunk:
                    sock.close()
                    sock = None
                    continue
                buf.extend(chunk)
                while True:
                    nl = buf.find(b"\n")
                    if nl == -1:
                        break
                    line = bytes(buf[:nl]).decode("utf-8", errors="replace").strip()
                    del buf[: nl + 1]
                    if not line:
                        continue
                    reply = self._reply_for(line)
                    sock.sendall((reply + "\n").encode("utf-8"))
            except OSError:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def pixel_to_tablet_abs(px, py, fb_w, fb_h):
    """Convert screen pixel `(px, py)` on `fb_w x fb_h` to virtio-tablet-pci `0..=32767`."""
    abs_x = max(0, min(32767, int(round(px * 32767 / max(1, fb_w - 1)))))
    abs_y = max(0, min(32767, int(round(py * 32767 / max(1, fb_h - 1)))))
    return abs_x, abs_y


class QmpClient:
    """Minimal stdlib QEMU Machine Protocol (QMP) client for live hardware input injection."""

    def __init__(self, sock):
        self.sock = sock
        self._buf = bytearray()

    @classmethod
    def connect(cls, sock_path, deadline, *, pump=None):
        sock_path = str(sock_path)
        last_err = None
        while True:
            if pump is not None:
                pump()
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out connecting to QMP socket {sock_path}: {last_err}")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(1.0)
                sock.connect(sock_path)
                sock.setblocking(False)
                client = cls(sock)
                break
            except OSError as err:
                last_err = err
                sock.close()
                time.sleep(0.05)

        try:
            greeting = client._recv_json(deadline, pump=pump)
            if "QMP" not in greeting:
                raise RuntimeError(f"unexpected QMP greeting: {greeting!r}")
            client.execute("qmp_capabilities", deadline=deadline, pump=pump)
            return client
        except Exception:
            client.close()
            raise

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _pause(self, seconds, deadline=None, *, pump=None):
        if seconds <= 0:
            if pump is not None:
                pump()
            return
        until = time.monotonic() + seconds
        while True:
            if pump is not None:
                pump()
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                raise TimeoutError("timed out during QMP input pacing")
            rem = until - now
            if rem <= 0:
                return
            time.sleep(min(0.01, rem))

    def _send_json(self, payload, deadline=None, *, pump=None):
        raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        view = memoryview(raw)
        sent = 0
        while sent < len(raw):
            if pump is not None:
                pump()
            wait_for = 0.05
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out sending QMP request")
                wait_for = min(wait_for, remaining)
            _, writable, _ = select.select([], [self.sock], [], wait_for)
            if not writable:
                continue
            n = self.sock.send(view[sent:])
            if n == 0:
                raise RuntimeError("QMP socket closed while sending")
            sent += n

    def _recv_json(self, deadline=None, *, pump=None):
        while True:
            if pump is not None:
                pump()
            nl = self._buf.find(b"\n")
            if nl != -1:
                line = bytes(self._buf[:nl]).decode("utf-8", errors="replace").strip()
                del self._buf[: nl + 1]
                if not line:
                    continue
                try:
                    return json.loads(line)
                except json.JSONDecodeError as err:
                    raise RuntimeError(f"invalid QMP JSON line: {err}: {line!r}") from err
            wait_for = 0.05
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out waiting for QMP response")
                wait_for = min(wait_for, remaining)
            readable, _, _ = select.select([self.sock], [], [], wait_for)
            if readable:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise RuntimeError("QMP socket closed while awaiting response")
                self._buf.extend(chunk)

    def execute(self, command, arguments=None, *, deadline=None, pump=None):
        req = {"execute": command}
        if arguments is not None:
            req["arguments"] = arguments
        self._send_json(req, deadline=deadline, pump=pump)
        while True:
            msg = self._recv_json(deadline=deadline, pump=pump)
            if "return" in msg:
                return msg["return"]
            if "error" in msg:
                raise RuntimeError(f"QMP {command!r} failed: {msg['error']!r}")
            # Skip asynchronous QMP event notifications and keep waiting for the reply.

    def input_events(self, events, *, deadline=None, pump=None):
        return self.execute(
            "input-send-event", {"events": events}, deadline=deadline, pump=pump
        )

    def move_abs(self, px, py, fb_w, fb_h, *, deadline=None, pump=None):
        abs_x, abs_y = pixel_to_tablet_abs(px, py, fb_w, fb_h)
        return self.input_events(
            [
                {"type": "abs", "data": {"axis": "x", "value": abs_x}},
                {"type": "abs", "data": {"axis": "y", "value": abs_y}},
            ],
            deadline=deadline,
            pump=pump,
        )

    def button_left(self, down, *, deadline=None, pump=None):
        return self.input_events(
            [{"type": "btn", "data": {"down": bool(down), "button": "left"}}],
            deadline=deadline,
            pump=pump,
        )

    def click(self, px, py, fb_w, fb_h, *, deadline=None, pump=None, step_delay=0.05):
        self.move_abs(px, py, fb_w, fb_h, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)
        self.button_left(True, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)
        self.button_left(False, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)

    def drag(
        self,
        x0,
        y0,
        x1,
        y1,
        fb_w,
        fb_h,
        *,
        deadline=None,
        pump=None,
        step_delay=0.05,
    ):
        self.move_abs(x0, y0, fb_w, fb_h, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)
        self.button_left(True, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)
        self.move_abs((x0 + x1) // 2, (y0 + y1) // 2, fb_w, fb_h, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)
        self.move_abs(x1, y1, fb_w, fb_h, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)
        self.button_left(False, deadline=deadline, pump=pump)
        self._pause(step_delay, deadline=deadline, pump=pump)

    def send_key(
        self,
        qcode,
        *,
        shift=False,
        deadline=None,
        pump=None,
        key_delay=0.025,
        after_delay=0.05,
    ):
        def _key_event(code, down):
            return {
                "type": "key",
                "data": {"down": bool(down), "key": {"type": "qcode", "data": code}},
            }

        if shift:
            self.input_events([_key_event("shift", True)], deadline=deadline, pump=pump)
            self._pause(key_delay, deadline=deadline, pump=pump)
        self.input_events([_key_event(qcode, True)], deadline=deadline, pump=pump)
        self._pause(key_delay, deadline=deadline, pump=pump)
        self.input_events([_key_event(qcode, False)], deadline=deadline, pump=pump)
        if shift:
            self._pause(key_delay, deadline=deadline, pump=pump)
            self.input_events([_key_event("shift", False)], deadline=deadline, pump=pump)
        self._pause(after_delay, deadline=deadline, pump=pump)

    def type_text(
        self,
        text,
        *,
        deadline=None,
        pump=None,
        key_delay=0.025,
        after_delay=0.05,
    ):
        for ch in text:
            mapping = _CHAR_TO_QCODE.get(ch)
            if mapping is None:
                raise ValueError(f"unsupported QMP keyboard character: {ch!r}")
            qcode, shift = mapping
            self.send_key(
                qcode,
                shift=shift,
                deadline=deadline,
                pump=pump,
                key_delay=key_delay,
                after_delay=after_delay,
            )


def build_logo_ppm_p3():
    """Return a crisp 16x16 multi-color checkerboard image in ASCII PPM P3 format."""
    palette = (
        (220, 40, 40),
        (40, 190, 70),
        (40, 110, 220),
        (240, 200, 40),
    )
    lines = ["P3", "16 16", "255"]
    for y in range(16):
        row = []
        for x in range(16):
            idx = ((y // 4) * 2 + (x // 4)) % len(palette)
            r, g, b = palette[idx]
            row.append(f"{r} {g} {b}")
        lines.append(" ".join(row))
    return ("\n".join(lines) + "\n").encode("ascii")


W1_HTML = (
    "<!DOCTYPE html><html><head><title>W1 Fixture</title></head><body>"
    "<h1>RusticOS W1</h1>"
    "<p>Native browser box test</p>"
    "<a href=\"/w2\">Next Page</a>"
    "<ul><li>Item One</li><li>Item Two</li></ul>"
    "<img src=\"/img/logo.ppm\" width=\"16\" height=\"16\" alt=\"Rustic Logo\">"
    "<div id=\"card\" style=\"width:200px;height:40px;background-color:#2266aa;"
    "margin:8px;padding:4px;color:#ffffff\">Styled Box</div>"
    "</body></html>"
)

W2_HTML = (
    "<!DOCTYPE html><html><head><title>W2 Unicode</title></head><body>"
    "<h1>Unicode W2</h1>"
    "<p id=\"es\">¡Hola, España! áéíóúüñ ÁÉÍÓÚÜÑ ¿Cómo estás?</p>"
    "<p id=\"gr\">Ελληνικά: Αβγδ Ωμέγα</p>"
    "<p id=\"cjk\">日本語 中文 漢字 世界</p>"
    "</body></html>"
)

W3_HTML = (
    "<!DOCTYPE html><html><head><title>W3 Counter</title></head><body>"
    "<h1>Counter</h1>"
    "<span id=\"count\">0</span>"
    "<button id=\"inc\">Increment</button>"
    "<script>"
    "let n = 0; "
    "const btn = document.getElementById(\"inc\"); "
    "btn.addEventListener(\"click\", () => { "
    "n = n + 1; "
    "document.getElementById(\"count\").textContent = String(n); "
    "});"
    "</script>"
    "</body></html>"
)

W4_HTML = (
    "<!DOCTYPE html><html><head><title>W4 Forms</title></head><body>"
    "<h1>Forms W4</h1>"
    "<form method=\"POST\" action=\"/submit\">"
    "<label for=\"user\">Username</label><input id=\"user\" name=\"user\" value=\"\">"
    "<label for=\"note\">Note</label><input id=\"note\" name=\"note\" value=\"\">"
    "<button id=\"send\" type=\"submit\">Send</button>"
    "</form>"
    "<form method=\"GET\" action=\"/search\">"
    "<label for=\"q\">Query</label><input id=\"q\" name=\"q\" value=\"rustic\">"
    "<button id=\"find\" type=\"submit\">Find</button>"
    "</form>"
    "</body></html>"
)


def build_badge_png():
    """Build a valid 8x8 RGB PNG using only Python stdlib (`zlib` + `struct`)."""
    def chunk(ctype, data):
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    for _y in range(8):
        raw_rows.append(0)  # Filter None
        for x in range(8):
            raw_rows.extend((220, 40, 60) if x < 4 else (30, 180, 90))
    ihdr = struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw_rows)))
        + chunk(b"IEND", b"")
    )


M10_HTML = (
    "<!DOCTYPE html><html><head><title>M10 Real Web</title></head><body>"
    "<h1>M10 Gzip PNG</h1>"
    "<p id=\"m10note\">Compressed HTTP/1.1 with PNG image</p>"
    "<img src=\"/img/badge.png\" width=\"8\" height=\"8\" alt=\"PNG Badge\">"
    "</body></html>"
)

M17_HTML = (
    "<!DOCTYPE html><html><head><title>M17 Web v2</title><style>"
    ".row{display:flex;flex-direction:row;gap:10px;width:300px;}"
    ".card{width:120px;height:40px;background:#e2e8f0;}"
    "</style></head><body>"
    "<div class=\"row\">"
    "<div id=\"c1\" class=\"card\">"
    "<svg aria-label=\"Rustic Vector\" width=\"24\" height=\"24\" viewBox=\"0 0 12 12\">"
    "<rect x=\"0\" y=\"0\" width=\"12\" height=\"12\" fill=\"#0f172a\" />"
    "<circle cx=\"6\" cy=\"6\" r=\"4\" fill=\"#38bdf8\" />"
    "</svg></div>"
    "<div id=\"c2\" class=\"card\"><div id=\"slot\"></div></div>"
    "</div>"
    "<button id=\"api_btn\">Fetch</button>"
    "<script>"
    "document.querySelector(\"#api_btn\").addEventListener(\"click\", () => {"
    "fetch(\"/api/m17\").then(r => r.json()).then(d => {"
    "let vals = d.vals.filter(x => x > 1).map(x => x * 2);"
    "let el = document.createElement(\"p\");"
    "el.id = \"api_res\";"
    "el.textContent = d.engine + \":\" + vals.join(\"-\");"
    "document.querySelector(\"#slot\").appendChild(el);"
    "});"
    "});"
    "</script></body></html>"
)


class DesktopFixtureApp:
    """Thread-safe local TLS 1.3 fixture handler for W1-W4 and M10 browser verification."""

    def __init__(self):
        self._lock = threading.Lock()
        self._logo = build_logo_ppm_p3()
        self._badge_png = build_badge_png()
        self.post_submissions = []
        self.get_queries = []
        self.ai_prompts = []

    def handle(self, method, path, _headers, body):
        split = urlsplit(path)
        route = split.path
        if method == "POST" and route == "/v1/chat/completions":
            text = body.decode("utf-8", errors="replace")
            with self._lock:
                self.ai_prompts.append(text)
            payload = {
                "id": "chatcmpl-m14",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "Proposing scoped update to /work/welcome.txt.",
                            "tool_calls": [
                                {
                                    "id": "call_m14_1",
                                    "type": "function",
                                    "function": {
                                        "name": "vfs.write",
                                        "arguments": json.dumps(
                                            {
                                                "path": "/work/welcome.txt",
                                                "content": "Updated by RusticOS Copilot (M14)\n",
                                            }
                                        ),
                                    },
                                }
                            ],
                        },
                    }
                ],
            }
            return (
                "200 OK",
                ["Content-Type: application/json"],
                json.dumps(payload).encode("utf-8"),
            )
        if method == "GET" and route == "/img/logo.ppm":
            return "200 OK", ["Content-Type: image/x-portable-pixmap"], self._logo
        if method == "GET" and route == "/img/badge.png":
            return "200 OK", ["Content-Type: image/png"], self._badge_png
        if method == "GET" and route == "/m10":
            gz_body = gzip.compress(M10_HTML.encode("utf-8"))
            return (
                "200 OK",
                [
                    "Content-Type: text/html; charset=utf-8",
                    "Content-Encoding: gzip",
                    "Set-Cookie: rustic_session=m10ok; Path=/; Secure",
                ],
                gz_body,
            )
        if method == "GET" and route == "/m17":
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], M17_HTML.encode("utf-8")
        if method == "GET" and route == "/api/m17":
            return (
                "200 OK",
                ["Content-Type: application/json"],
                b'{"engine":"RusticWebV2","vals":[1,2,3]}',
            )
        if method == "GET" and route == "/m22":
            html = (
                "<!DOCTYPE html><html><head><title>Browser v3</title><style>"
                ":root { --accent: #38bdf8; --card-bg: #1e293b; }"
                ".grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }"
                ".card { background: var(--card-bg); color: var(--accent); border-radius: 8px; padding: 4px; }"
                "</style></head><body>"
                "<div class=\"grid\">"
                "<div id=\"g1\" class=\"card\">Col1</div>"
                "<div id=\"g2\" class=\"card\">Col2</div>"
                "<div id=\"g3\" class=\"card\">Row2</div>"
                "</div>"
                "<p id=\"ls_out\" class=\"init\">pending</p>"
                "<script>"
                "localStorage.setItem(\"m22\", \"polish\");"
                "const el = document.getElementById(\"ls_out\");"
                "el.classList.add(\"ready\");"
                "el.classList.toggle(\"init\");"
                "el.textContent = localStorage.getItem(\"m22\") + \":\" + el.classList.contains(\"ready\") + \":\" + el.className;"
                "</script>"
                "</body></html>"
            )
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], html.encode("utf-8")
        if method == "GET" and route == "/w1":
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], W1_HTML.encode("utf-8")
        if method == "GET" and route == "/w2":
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], W2_HTML.encode("utf-8")
        if method == "GET" and route == "/w3":
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], W3_HTML.encode("utf-8")
        if method == "GET" and route == "/w4":
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], W4_HTML.encode("utf-8")
        if method == "POST" and route == "/submit":
            parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            user = parsed.get("user", [""])[0]
            note = parsed.get("note", [""])[0]
            with self._lock:
                self.post_submissions.append({"user": user, "note": note})
            html = (
                "<!DOCTYPE html><html><head><title>Submitted</title></head><body>"
                "<h1>Submitted</h1>"
                f"<p id=\"echo\">user={user} note={note}</p>"
                "</body></html>"
            )
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], html.encode("utf-8")
        if method == "GET" and route == "/search":
            parsed = parse_qs(split.query, keep_blank_values=True)
            q = parsed.get("q", [""])[0]
            with self._lock:
                self.get_queries.append(q)
            html = (
                "<!DOCTYPE html><html><head><title>Search</title></head><body>"
                "<h1>Search</h1>"
                f"<p id=\"result\">query={q}</p>"
                "</body></html>"
            )
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], html.encode("utf-8")
        return "404 Not Found", ["Content-Type: text/plain"], b"not found\n"


def prepare_desktop_disk(
    disk_path,
    mkfs_bin,
    browser_tab_elf,
    ca_der_path,
    epoch_secs,
    staging_dir,
    desktop_term_elf=None,
    files_elf=None,
    approvals_elf=None,
    assistant_elf=None,
    sysmon_elf=None,
    settings_elf=None,
    hwdiag_elf=None,
    valid_port=None,
):
    """Format a 64 MiB RusticFS image containing desktop apps, seed files, and test TLS trust."""
    staging = Path(staging_dir)
    rel_paths = [
        BROWSER_TAB_REL_PATH,
        WELCOME_REL_PATH,
        "etc/ssl/ca.der",
        "etc/ssl/epoch.txt",
    ]
    if desktop_term_elf is not None:
        rel_paths.append(DESKTOP_TERM_REL_PATH)
    if files_elf is not None:
        rel_paths.append(FILES_REL_PATH)
    if approvals_elf is not None:
        rel_paths.append(APPROVALS_REL_PATH)
    if assistant_elf is not None:
        rel_paths.append(ASSISTANT_REL_PATH)
    if sysmon_elf is not None:
        rel_paths.append(SYSMON_REL_PATH)
    if settings_elf is not None:
        rel_paths.append(SETTINGS_REL_PATH)
    if hwdiag_elf is not None:
        rel_paths.append(HWDIAG_REL_PATH)
    if valid_port is not None:
        rel_paths.append(BROWSER_HOME_REL_PATH)
        rel_paths.append(ASSISTANT_ENDPOINT_REL_PATH)
    for rel in rel_paths:
        (staging / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(browser_tab_elf, staging / BROWSER_TAB_REL_PATH)
    if desktop_term_elf is not None:
        shutil.copyfile(desktop_term_elf, staging / DESKTOP_TERM_REL_PATH)
    if files_elf is not None:
        shutil.copyfile(files_elf, staging / FILES_REL_PATH)
    if approvals_elf is not None:
        shutil.copyfile(approvals_elf, staging / APPROVALS_REL_PATH)
    if assistant_elf is not None:
        shutil.copyfile(assistant_elf, staging / ASSISTANT_REL_PATH)
    if sysmon_elf is not None:
        shutil.copyfile(sysmon_elf, staging / SYSMON_REL_PATH)
    if settings_elf is not None:
        shutil.copyfile(settings_elf, staging / SETTINGS_REL_PATH)
    if hwdiag_elf is not None:
        shutil.copyfile(hwdiag_elf, staging / HWDIAG_REL_PATH)
    (staging / WELCOME_REL_PATH).write_text(WELCOME_TEXT, encoding="utf-8")
    if valid_port is not None:
        (staging / BROWSER_HOME_REL_PATH).write_text(
            f"https://fixture.rustic.test:{valid_port}/w1\n", encoding="utf-8"
        )
        (staging / ASSISTANT_ENDPOINT_REL_PATH).write_text(
            f"https://fixture.rustic.test:{valid_port}/v1/chat/completions\n",
            encoding="utf-8",
        )
    shutil.copyfile(ca_der_path, staging / "etc/ssl/ca.der")
    (staging / "etc/ssl/epoch.txt").write_text(f"{epoch_secs}\n", encoding="utf-8")

    subprocess.run(
        [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(DISK_SIZE_MIB)],
        check=True,
    )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging)],
        check=True,
    )


def verify_desktop_host_oracle(disk_path, mkfs_bin):
    """Verify clean RusticFS disk integrity via independent host `rustic-mkfs fsck`."""
    fsck = subprocess.run(
        [str(mkfs_bin), "fsck", str(disk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if fsck.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs fsck failed (rc={fsck.returncode}): {fsck.stderr.strip()}"
        )
    return {"fsck_ok": True}


def parse_cursor(output):
    """Parse `ui cursor` output line into a structured dict (or None)."""
    m = _UI_CURSOR_RE.search(output)
    if m is None:
        return None
    return {
        "x": int(m.group("x")),
        "y": int(m.group("y")),
        "down": m.group("down") == "1",
        "visible": m.group("visible") == "1",
        "devices": int(m.group("devices")),
        "events": int(m.group("events")),
    }


def parse_windows(output):
    """Parse `ui windows` output lines into structured dicts."""
    result = []
    for raw in output.splitlines():
        m = _UI_WIN_RE.match(raw.strip())
        if m:
            result.append(
                {
                    "id": int(m.group("id")),
                    "pid": int(m.group("pid")),
                    "active": m.group("active") == "1",
                    "x": int(m.group("x")),
                    "y": int(m.group("y")),
                    "w": int(m.group("w")),
                    "h": int(m.group("h")),
                    "title": m.group("title"),
                }
            )
    return result


def parse_tree_nodes(output):
    """Parse `ui tree <win>` output lines into structured dicts."""
    result = []
    for raw in output.splitlines():
        m = _UI_NODE_RE.match(raw.strip())
        if m:
            result.append(
                {
                    "id": int(m.group("id")),
                    "role": m.group("role"),
                    "name": m.group("name"),
                    "text": m.group("text"),
                    "value": m.group("value"),
                    "focused": m.group("focused") == "1",
                    "x": int(m.group("x")),
                    "y": int(m.group("y")),
                    "w": int(m.group("w")),
                    "h": int(m.group("h")),
                }
            )
    return result


def _wait_for_cursor(shell, predicate, desc, deadline):
    last_out = ""
    while time.monotonic() < deadline:
        last_out = shell.run_command("ui cursor", deadline)
        cursor = parse_cursor(last_out)
        if cursor is not None and predicate(cursor):
            return cursor
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for ui cursor ({desc}); last output:\n{last_out}")


def _dock_launcher_center(fb_w: int, fb_h: int, index: int) -> tuple[int, int]:
    """Return the `(cx, cy)` center of pinned Floating Dock tile `index` (`0..9`) at 100% scale."""
    n_pin = 9
    tile = 40
    gap = 6
    pad_x = 10
    dock_h = 56
    bottom_margin = 8
    content_w = pad_x * 2 + n_pin * tile + (n_pin - 1) * gap
    bar_x = (fb_w - content_w) // 2
    bar_y = fb_h - dock_h - bottom_margin
    tile_x = bar_x + pad_x + index * (tile + gap)
    tile_y = bar_y + (dock_h - tile) // 2 - 1
    return tile_x + tile // 2, tile_y + tile // 2


def _click_dock_launcher(
    qmp: "QmpClient",
    fb_w: int,
    fb_h: int,
    index: int,
    *,
    deadline: float,
    pump=None,
) -> None:
    """Reveal the Floating Dock if auto-hidden by Intelligent Dodge, then click pinned tile `index`."""
    cx, cy = _dock_launcher_center(fb_w, fb_h, index)
    qmp.move_abs(cx, fb_h - 2, fb_w, fb_h, deadline=deadline, pump=pump)
    time.sleep(0.08)
    qmp.click(cx, cy, fb_w, fb_h, deadline=deadline, pump=pump)


def _wait_for_windows(shell, predicate, desc, deadline):
    last_out = ""
    while time.monotonic() < deadline:
        last_out = shell.run_command("ui windows", deadline)
        wins = parse_windows(last_out)
        if predicate(wins):
            return wins, last_out
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for ui windows ({desc}); last output:\n{last_out}")


def _wait_for_tab_window(shell, tab_pid, deadline):
    last_out = ""
    while time.monotonic() < deadline:
        last_out = shell.run_command("ui windows", deadline)
        for win in parse_windows(last_out):
            if win["pid"] == tab_pid:
                return win
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for browser-tab pid={tab_pid} window:\n{last_out}")


def _wait_for_tree(shell, win_id, predicate, desc, deadline):
    last_out = ""
    last_nodes = []
    while time.monotonic() < deadline:
        last_out = shell.run_command(f"ui tree {win_id}", deadline)
        if "ui tree: not_found" in last_out:
            raise RuntimeError(
                f"window {win_id} closed unexpectedly while waiting for {desc}:\n{last_out}"
            )
        last_nodes = parse_tree_nodes(last_out)
        if predicate(last_nodes):
            return last_nodes, last_out
        time.sleep(0.05)
    raise RuntimeError(
        f"timed out waiting for ui tree {win_id} ({desc}); last output:\n{last_out}"
    )


def _confirm_trusted_prompt(shell, qmp, win_id, desc, deadline, pump):
    """Wait for the compositor Trusted System Prompt to arm (800 ms) and confirm via hardware Enter."""
    _wait_for_tree(
        shell,
        win_id,
        lambda nodes: any(
            n["name"] == "status"
            and "Awaiting Trusted System Prompt confirmation" in n["text"]
            for n in nodes
        ),
        f"{desc} (awaiting Trusted System Prompt)",
        deadline,
    )
    last_poll = ""
    while time.monotonic() < deadline:
        last_poll = shell.run_command("ui prompt poll", deadline)
        if "active=1" in last_poll and "armed=1" in last_poll:
            break
        if "active=0" in last_poll:
            raise RuntimeError(
                f"Trusted System Prompt closed before hardware confirmation ({desc}):\n{last_poll}"
            )
        qmp._pause(0.1, deadline=deadline, pump=pump)
    else:
        raise RuntimeError(
            f"timed out waiting for Trusted System Prompt to arm ({desc}):\n{last_poll}"
        )
    qmp.send_key("ret", deadline=deadline, pump=pump)


def _start_bg_tab(shell, extra_args, deadline):
    cmd = f"browse {BROWSER_TAB_GUEST_PATH} bg=1 {extra_args}"
    out = shell.run_command(cmd, deadline)
    m = _TAB_START_RE.search(out)
    if m is None:
        raise RuntimeError(f"failed to start background browser-tab ({cmd}):\n{out}")
    return int(m.group("pid"))


def _close_and_wait_tab(shell, win_id, tab_pid, deadline):
    act_out = shell.run_command(f"ui action {win_id} 0 close", deadline)
    if "action ok" not in act_out:
        raise RuntimeError(f"failed to queue close event on window {win_id}:\n{act_out}")
    wait_out = shell.run_command(f"wait {tab_pid}", deadline)
    if f"pid={tab_pid} exited (code=0)" not in wait_out:
        raise RuntimeError(f"browser-tab pid={tab_pid} did not exit cleanly:\n{wait_out}")


def execute_desktop_mission(shell, qmp, ports, epoch_secs, fixture_app, bad_servers, deadline):
    """Drive full live M5.3 `mode=desktop` D1 compositor + I1 VirtIO input + W1-W5 browser checks."""
    checks = {"tab_pids": []}

    ps_out = shell.run_command("ps", deadline)
    for svc in desktop_evidence.REQUIRED_SERVICES:
        if svc not in ps_out:
            raise RuntimeError(f"missing {svc!r} in `ps` output:\n{ps_out}")

    # --- D1: Live UEFI GOP compositor, multi-window semantic UI, action & bounded capture ---
    info_out = shell.run_command("ui info", deadline)
    info_m = _UI_INFO_RE.search(info_out)
    if (
        info_m is None
        or info_m.group("gop") != "1"
        or int(info_m.group("bpp")) != 32
        or int(info_m.group("w")) < 640
        or int(info_m.group("h")) < 480
    ):
        raise RuntimeError(f"D1 ui info did not report valid UEFI GOP framebuffer:\n{info_out}")
    checks["d1_gop_info"] = True

    open1 = shell.run_command("ui open Notes 20 20 300 200", deadline)
    m1 = _OPEN_WIN_RE.search(open1)
    if m1 is None:
        raise RuntimeError(f"D1 ui open Notes failed:\n{open1}")
    w1_id = int(m1.group("id"))

    open2 = shell.run_command("ui open Control 80 60 300 200", deadline)
    m2 = _OPEN_WIN_RE.search(open2)
    if m2 is None:
        raise RuntimeError(f"D1 ui open Control failed:\n{open2}")
    w2_id = int(m2.group("id"))

    demo_out = shell.run_command(f"ui demo {w1_id}", deadline)
    if "demo scene ok replaced=0" not in demo_out:
        raise RuntimeError(f"D1 ui demo failed:\n{demo_out}")

    wins_out = shell.run_command("ui windows", deadline)
    if "title=Notes" not in wins_out or "title=Control" not in wins_out:
        raise RuntimeError(f"D1 ui windows missing Notes/Control:\n{wins_out}")

    act_win_out = shell.run_command(f"ui activate {w1_id}", deadline)
    if f"activated window id={w1_id}" not in act_win_out:
        raise RuntimeError(f"D1 ui activate failed:\n{act_win_out}")

    tree1_out = shell.run_command(f"ui tree {w1_id}", deadline)
    tree1_nodes = parse_tree_nodes(tree1_out)
    apply_btn = next(
        (n for n in tree1_nodes if n["role"] == "button" and n["name"] == "Apply"), None
    )
    if apply_btn is None:
        raise RuntimeError(f"D1 ui tree missing demo Apply button:\n{tree1_out}")

    btn_act_out = shell.run_command(f"ui action {w1_id} {apply_btn['id']} click", deadline)
    if "action ok queued=" not in btn_act_out:
        raise RuntimeError(f"D1 ui action click failed:\n{btn_act_out}")
    checks["d1_windows_and_demo"] = True

    cap_ok_out = shell.run_command(
        f"ui capture {w1_id} 20 20 300 200 20 20 300 200", deadline
    )
    cap_m = _CAPTURE_OK_RE.search(cap_ok_out)
    if cap_m is None or int(cap_m.group("non_bg")) == 0:
        raise RuntimeError(f"D1 authorized capture failed:\n{cap_ok_out}")
    checks["d1_capture_authorized"] = True

    # M13.4 (Gate G4): Present a VMO-backed offscreen ARGB surface onto w1 without disturbing
    # its RBus semantic tree, confirming compositor pixels update while `Apply` stays intact.
    surf_out = shell.run_command(f"ui surface-demo {w1_id}", deadline)
    if f"surface presented win={w1_id} size=64x48 blits=" not in surf_out:
        raise RuntimeError(f"M13.4 ui surface-demo failed:\n{surf_out}")
    tree_after_surf = parse_tree_nodes(shell.run_command(f"ui tree {w1_id}", deadline))
    if not any(n["role"] == "button" and n["name"] == "Apply" for n in tree_after_surf):
        raise RuntimeError(f"M13.4 ui surface-demo disturbed semantic tree:\n{tree_after_surf}")
    cap_surf_out = shell.run_command(
        f"ui capture {w1_id} 20 20 300 200 22 46 64 48", deadline
    )
    cap_surf_m = _CAPTURE_OK_RE.search(cap_surf_out)
    if (
        cap_surf_m is None
        or cap_surf_m.group("hash") == cap_m.group("hash")
        or int(cap_surf_m.group("colors")) < 4
    ):
        raise RuntimeError(
            f"M13.4 surface capture did not reflect multi-color ARGB update:\n{cap_surf_out}"
        )
    checks["m13_surface_ok"] = True

    cap_deny_out = shell.run_command(
        f"ui capture {w1_id} 20 20 300 200 0 0 400 300", deadline
    )
    if (
        "error: capture_unauthorized" not in cap_deny_out
        and "error: capture_out_of_bounds" not in cap_deny_out
    ):
        raise RuntimeError(f"D1 out-of-window capture was not denied:\n{cap_deny_out}")
    checks["d1_capture_denied"] = True

    close2_out = shell.run_command(f"ui close {w2_id}", deadline)
    close1_out = shell.run_command(f"ui close {w1_id}", deadline)
    if f"closed window id={w2_id}" not in close2_out or f"closed window id={w1_id}" not in close1_out:
        raise RuntimeError(f"D1 ui close failed:\n{close2_out}\n{close1_out}")

    # --- I1: Live Ring-3 VirtIO 1.0 hardware mouse/keyboard input + graphical terminal ---
    fb_w = int(info_m.group("w"))
    fb_h = int(info_m.group("h"))
    pump = shell.drain_nonblocking

    _wait_for_cursor(
        shell,
        lambda c: c["devices"] == 2,
        "I1 ui cursor devices=2",
        deadline,
    )
    checks["i1_input_devices"] = True

    qmp.move_abs(640, 400, fb_w, fb_h, deadline=deadline, pump=pump)
    _wait_for_cursor(
        shell,
        lambda c: abs(c["x"] - 640) <= 2
        and abs(c["y"] - 400) <= 2
        and c["visible"]
        and c["events"] > 0,
        "I1 hardware tablet pointer move to (640, 400)",
        deadline,
    )
    checks["i1_pointer_move"] = True

    open_drag = shell.run_command("ui open DragMe 100 100 300 180", deadline)
    m_drag = _OPEN_WIN_RE.search(open_drag)
    if m_drag is None:
        raise RuntimeError(f"I1 ui open DragMe failed:\n{open_drag}")
    drag_win_id = int(m_drag.group("id"))
    _wait_for_windows(
        shell,
        lambda wins: any(w["id"] == drag_win_id and w["title"] == "DragMe" for w in wins),
        "I1 DragMe window open",
        deadline,
    )

    qmp.drag(160, 114, 260, 184, fb_w, fb_h, deadline=deadline, pump=pump)
    moved_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(
            w["id"] == drag_win_id
            and abs(w["x"] - 200) <= 4
            and abs(w["y"] - 170) <= 4
            for w in wins
        ),
        "I1 DragMe title-bar drag to (200, 170)",
        deadline,
    )
    drag_win = next(w for w in moved_wins if w["id"] == drag_win_id)
    checks["i1_window_drag"] = True

    # M6/M91: Drag DragMe bottom-right corner (within 6dp perimeter resize band) by (+60, +40).
    grip_x = drag_win["x"] + drag_win["w"] - 3
    grip_y = drag_win["y"] + drag_win["h"] - 3
    qmp.drag(grip_x, grip_y, grip_x + 60, grip_y + 40, fb_w, fb_h, deadline=deadline, pump=pump)
    resized_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(
            w["id"] == drag_win_id and w["w"] >= 340 and w["h"] >= 200 for w in wins
        ),
        "M6 DragMe hardware mouse resize grip drag",
        deadline,
    )
    drag_win = next(w for w in resized_wins if w["id"] == drag_win_id)
    checks["m6_mouse_resize"] = True

    close_x = drag_win["x"] + drag_win["w"] - 13
    close_y = drag_win["y"] + 14
    qmp.click(close_x, close_y, fb_w, fb_h, deadline=deadline, pump=pump)
    _wait_for_windows(
        shell,
        lambda wins: all(w["id"] != drag_win_id for w in wins),
        "I1 DragMe [X] close click",
        deadline,
    )
    checks["i1_window_close_click"] = True

    term_out = shell.run_command(f"term {DESKTOP_TERM_GUEST_PATH} bg=1", deadline)
    m_term = _TERM_START_RE.search(term_out)
    if m_term is None:
        raise RuntimeError(f"I1 failed to start desktop-term:\n{term_out}")
    term_pid = int(m_term.group("pid"))
    term_win = _wait_for_tab_window(shell, term_pid, deadline)
    _wait_for_tree(
        shell,
        term_win["id"],
        lambda nodes: any(n["name"] == "prompt" for n in nodes),
        "I1 desktop-term initial prompt render",
        deadline,
    )

    qmp.type_text("help", deadline=deadline, pump=pump)
    qmp.send_key("ret", deadline=deadline, pump=pump)
    _wait_for_tree(
        shell,
        term_win["id"],
        lambda nodes: any("help, echo, ls, cat" in n["text"] for n in nodes),
        "I1 desktop-term hardware keyboard help execution",
        deadline,
    )
    checks["i1_term_keyboard_help"] = True

    term_close_x = term_win["x"] + term_win["w"] - 13
    term_close_y = term_win["y"] + 14
    qmp.click(term_close_x, term_close_y, fb_w, fb_h, deadline=deadline, pump=pump)
    term_wait_out = shell.run_command(f"wait {term_pid}", deadline)
    if f"pid={term_pid} exited (code=0)" not in term_wait_out:
        raise RuntimeError(
            f"I1 desktop-term pid={term_pid} did not exit cleanly:\n{term_wait_out}"
        )
    checks["i1_term_clean_exit"] = True

    # --- M6/M91: Real Floating Dock [Files] (tile 3) click + graphical Files/CoW snapshot & rollback ---
    _click_dock_launcher(qmp, fb_w, fb_h, 3, deadline=deadline, pump=pump)
    files_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] == "RusticOS Files" for w in wins),
        "M6 taskbar [Files] launcher spawns RusticOS Files",
        deadline,
    )
    files_win = next(w for w in files_wins if w["title"] == "RusticOS Files")
    checks["m6_taskbar_launch_files"] = True

    files_nodes, _ = _wait_for_tree(
        shell,
        files_win["id"],
        lambda nodes: any(n["role"] == "button" and n["name"] == "work" for n in nodes)
        and any(n["id"] == 12 and n["role"] == "button" for n in nodes),
        "M6 RusticOS Files initial root listing",
        deadline,
    )
    work_btn = next(n for n in files_nodes if n["role"] == "button" and n["name"] == "work")
    work_click = shell.run_command(f"ui action {files_win['id']} {work_btn['id']} click", deadline)
    if "action ok" not in work_click:
        raise RuntimeError(f"M6 clicking work dir failed:\n{work_click}")

    work_nodes, _ = _wait_for_tree(
        shell,
        files_win["id"],
        lambda nodes: any(n["role"] == "button" and n["name"] == "welcome.txt" for n in nodes),
        "M6 RusticOS Files /work listing",
        deadline,
    )
    welcome_btn = next(
        n for n in work_nodes if n["role"] == "button" and n["name"] == "welcome.txt"
    )
    welcome_click = shell.run_command(
        f"ui action {files_win['id']} {welcome_btn['id']} click", deadline
    )
    if "action ok" not in welcome_click:
        raise RuntimeError(f"M6 clicking welcome.txt failed:\n{welcome_click}")

    _wait_for_tree(
        shell,
        files_win["id"],
        lambda nodes: any(
            n["name"].startswith("preview_") and "Welcome to RusticOS" in n["text"] for n in nodes
        ),
        "M6 RusticOS Files welcome.txt preview",
        deadline,
    )
    checks["m6_files_browse_preview"] = True

    snap_click = shell.run_command(f"ui action {files_win['id']} 12 click", deadline)
    if "action ok" not in snap_click:
        raise RuntimeError(f"M6 clicking + Snap failed:\n{snap_click}")

    snap_nodes, _ = _wait_for_tree(
        shell,
        files_win["id"],
        lambda nodes: any(
            n["role"] == "button" and n["name"] == "rollback:gui-snap-1" for n in nodes
        ),
        "M6 gui-snap-1 created in RusticOS Files",
        deadline,
    )
    rb_btn = next(
        n for n in snap_nodes if n["role"] == "button" and n["name"] == "rollback:gui-snap-1"
    )
    checks["m6_files_snap_create"] = True

    shell.run_command("echo mutated-m6 > /work/welcome.txt", deadline)
    rb_click = shell.run_command(f"ui action {files_win['id']} {rb_btn['id']} click", deadline)
    if "action ok" not in rb_click:
        raise RuntimeError(f"M6 clicking rollback:gui-snap-1 failed:\n{rb_click}")

    _wait_for_tree(
        shell,
        files_win["id"],
        lambda nodes: any(
            n["name"] == "status" and "Rolled back to gui-snap-1" in n["text"] for n in nodes
        )
        and any(
            n["name"].startswith("preview_") and "Welcome to RusticOS" in n["text"] for n in nodes
        ),
        "M6 RusticOS Files CoW rollback preview restore",
        deadline,
    )
    cat_restored = shell.run_command("cat /work/welcome.txt", deadline)
    if "Welcome to RusticOS" not in cat_restored or "mutated-m6" in cat_restored:
        raise RuntimeError(
            f"M6 CoW rollback did not restore /work/welcome.txt:\n{cat_restored}"
        )
    checks["m6_files_cow_rollback"] = True

    files_close_x = files_win["x"] + files_win["w"] - 13
    files_close_y = files_win["y"] + 14
    qmp.click(files_close_x, files_close_y, fb_w, fb_h, deadline=deadline, pump=pump)
    _wait_for_windows(
        shell,
        lambda wins: all(w["id"] != files_win["id"] for w in wins),
        "M6 RusticOS Files [X] close click",
        deadline,
    )
    checks["m6_files_clean_close"] = True

    # --- M10: Desktop clipboard round-trip & taskbar [Guard] -> /bin/approvals.elf ---
    clip_set = shell.run_command("ui clip hello-m10", deadline)
    if "clip set bytes=9" not in clip_set:
        raise RuntimeError(f"M10 ui clip set failed:\n{clip_set}")
    clip_get = shell.run_command("ui clip", deadline)
    if "clip=hello-m10" not in clip_get:
        raise RuntimeError(f"M10 ui clip get failed:\n{clip_get}")
    checks["m10_clipboard_ok"] = True

    _click_dock_launcher(qmp, fb_w, fb_h, 7, deadline=deadline, pump=pump)
    guard_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] in ("Agents", "Agent Guard") for w in wins),
        "M10 taskbar [Guard] click spawning /bin/approvals.elf",
        deadline,
    )
    guard_win = next(w for w in guard_wins if w["title"] in ("Agents", "Agent Guard"))
    _wait_for_tree(
        shell,
        guard_win["id"],
        lambda nodes: any(n["role"] == "button" and n["name"] == "refresh" for n in nodes),
        "M10 Agent Guard semantic controls",
        deadline,
    )
    qmp.click(
        guard_win["x"] + guard_win["w"] - 13,
        guard_win["y"] + 14,
        fb_w,
        fb_h,
        deadline=deadline,
        pump=pump,
    )
    _wait_for_windows(
        shell,
        lambda wins: all(w["id"] != guard_win["id"] for w in wins),
        "M10 Agent Guard [X] close click",
        deadline,
    )
    checks["m10_guard_app_ok"] = True

    # --- Net trust & egress allow rules for valid + bad-cert fixtures ---
    trust_out = shell.run_command("net load-trust", deadline)
    if f"trust loaded epoch={epoch_secs}" not in trust_out:
        raise RuntimeError(f"net load-trust failed:\n{trust_out}")
    checks["trust_loaded"] = True

    for host, port_key in (
        ("fixture.rustic.test", "valid"),
        ("expired.rustic.test", "expired"),
        ("wrongname.rustic.test", "wrongname"),
        ("untrusted.rustic.test", "untrusted"),
    ):
        allow_out = shell.run_command(f"net allow {host} https {ports[port_key]}", deadline)
        if "egress allowed" not in allow_out:
            raise RuntimeError(f"net allow {host} failed:\n{allow_out}")

    valid_base = f"https://fixture.rustic.test:{ports['valid']}"

    # --- W1: Isolated process-per-tab HTML/CSS/image + VFS isolation probe + visual capture ---
    w1_pid = _start_bg_tab(
        shell,
        f"mode=interactive probe_vfs_denied=1 url={valid_base}/w1 ip=10.0.2.2",
        deadline,
    )
    checks["tab_pids"].append(w1_pid)
    w1_win = _wait_for_tab_window(shell, w1_pid, deadline)
    w1_required_roles = {"heading", "link", "list_item", "image", "container"}
    w1_nodes, _ = _wait_for_tree(
        shell,
        w1_win["id"],
        lambda nodes: w1_required_roles.issubset({n["role"] for n in nodes})
        and all(n["w"] > 0 and n["h"] > 0 for n in nodes if n["role"] in w1_required_roles),
        "W1 semantic roles and geometry",
        deadline,
    )
    if not any("RusticOS W1" in n["text"] for n in w1_nodes) or not any(
        "Styled Box" in n["text"] for n in w1_nodes
    ):
        raise RuntimeError(f"W1 tree missing expected heading/card text: {w1_nodes!r}")
    checks["w1_rendered_and_isolated"] = True

    w1_cap_out = shell.run_command(
        f"ui capture {w1_win['id']} {w1_win['x']} {w1_win['y']} {w1_win['w']} {w1_win['h']} "
        f"{w1_win['x']} {w1_win['y']} {w1_win['w']} {w1_win['h']}",
        deadline,
    )
    w1_cap = _CAPTURE_OK_RE.search(w1_cap_out)
    if w1_cap is None or int(w1_cap.group("non_bg")) == 0 or int(w1_cap.group("colors")) < 3:
        raise RuntimeError(f"W1 authorized capture failed:\n{w1_cap_out}")
    checks["w1_capture_ok"] = True

    # --- M6: Browser navigation toolbar (URL bar + [Go] -> W2, [<] Back -> W1) ---
    for expected_id, expected_name in (
        (9001, "back"),
        (9002, "reload"),
        (9003, "url"),
        (9004, "go"),
    ):
        if not any(n["id"] == expected_id and n["name"] == expected_name for n in w1_nodes):
            raise RuntimeError(
                f"M6 W1 browser tab missing toolbar node {expected_id} ({expected_name}): "
                f"{w1_nodes!r}"
            )

    url_set_out = shell.run_command(
        f"ui action {w1_win['id']} 9003 set_value {valid_base}/w2", deadline
    )
    if "action ok" not in url_set_out:
        raise RuntimeError(f"M6 browser URL set_value failed:\n{url_set_out}")
    go_out = shell.run_command(f"ui action {w1_win['id']} 9004 click", deadline)
    if "action ok" not in go_out:
        raise RuntimeError(f"M6 browser [Go] click failed:\n{go_out}")
    _wait_for_tree(
        shell,
        w1_win["id"],
        lambda nodes: any(n["id"] == 0 and n["name"] == "W2 Unicode" for n in nodes)
        and any(n["id"] == 9003 and n["value"] == f"{valid_base}/w2" for n in nodes),
        "M6 browser [Go] navigation to W2 Unicode",
        deadline,
    )

    back_out = shell.run_command(f"ui action {w1_win['id']} 9001 click", deadline)
    if "action ok" not in back_out:
        raise RuntimeError(f"M6 browser [<] Back click failed:\n{back_out}")
    _wait_for_tree(
        shell,
        w1_win["id"],
        lambda nodes: any(n["id"] == 0 and n["name"] == "W1 Fixture" for n in nodes)
        and any("RusticOS W1" in n["text"] for n in nodes)
        and any(n["id"] == 9003 and n["value"] == f"{valid_base}/w1" for n in nodes),
        "M6 browser [<] Back return to W1 Fixture",
        deadline,
    )
    checks["m6_browser_toolbar_nav"] = True

    # --- M10: Navigate live tab to gzip-compressed HTML + PNG image + Set-Cookie (/m10) ---
    m10_set = shell.run_command(
        f"ui action {w1_win['id']} 9003 set_value {valid_base}/m10", deadline
    )
    if "action ok" not in m10_set:
        raise RuntimeError(f"M10 browser URL set_value failed:\n{m10_set}")
    m10_go = shell.run_command(f"ui action {w1_win['id']} 9004 click", deadline)
    if "action ok" not in m10_go:
        raise RuntimeError(f"M10 browser [Go] click failed:\n{m10_go}")
    _wait_for_tree(
        shell,
        w1_win["id"],
        lambda nodes: any("M10 Gzip PNG" in n["text"] for n in nodes)
        and any(n["role"] == "image" and n["w"] == 8 and n["h"] == 8 for n in nodes),
        "M10 gzip HTML + PNG image render",
        deadline,
    )
    checks["m10_gzip_png_web_ok"] = True

    _close_and_wait_tab(shell, w1_win["id"], w1_pid, deadline)

    # --- W2: Trilingual UTF-8 (Spanish, Greek, CJK) with zero U+FFFD replacement chars ---
    w2_pid = _start_bg_tab(
        shell,
        f"mode=interactive url={valid_base}/w2 ip=10.0.2.2",
        deadline,
    )
    checks["tab_pids"].append(w2_pid)
    w2_win = _wait_for_tab_window(shell, w2_pid, deadline)
    w2_expected = (
        *desktop_evidence.W2_SPANISH_MARKERS,
        *desktop_evidence.W2_GREEK_MARKERS,
        *desktop_evidence.W2_CJK_MARKERS,
    )
    _, w2_tree_out = _wait_for_tree(
        shell,
        w2_win["id"],
        lambda nodes: all(
            any(marker in n["text"] for n in nodes) for marker in w2_expected
        ),
        "W2 trilingual UTF-8 text",
        deadline,
    )
    if "\ufffd" in w2_tree_out:
        raise RuntimeError(f"W2 tree contained replacement character U+FFFD:\n{w2_tree_out}")
    checks["w2_unicode_clean"] = True
    _close_and_wait_tab(shell, w2_win["id"], w2_pid, deadline)

    # --- W3: Sandboxed JS click counter parity (direct local user click -> 1, API click -> 2) ---
    w3_pid = _start_bg_tab(
        shell,
        f"mode=interactive user_click_id=inc url={valid_base}/w3 ip=10.0.2.2",
        deadline,
    )
    checks["tab_pids"].append(w3_pid)
    w3_win = _wait_for_tab_window(shell, w3_pid, deadline)
    w3_nodes, _ = _wait_for_tree(
        shell,
        w3_win["id"],
        lambda nodes: any(n["name"] == "count" and n["text"] == "1" for n in nodes)
        and any(n["role"] == "button" and n["name"] == "Increment" for n in nodes),
        "W3 post-user-click count=1",
        deadline,
    )
    inc_btn = next(n for n in w3_nodes if n["role"] == "button" and n["name"] == "Increment")
    click_out = shell.run_command(f"ui action {w3_win['id']} {inc_btn['id']} click", deadline)
    if "action ok" not in click_out:
        raise RuntimeError(f"W3 API click failed:\n{click_out}")
    _wait_for_tree(
        shell,
        w3_win["id"],
        lambda nodes: any(n["name"] == "count" and n["text"] == "2" for n in nodes),
        "W3 post-API-click count=2",
        deadline,
    )
    checks["w3_js_user_and_api_parity"] = True
    _close_and_wait_tab(shell, w3_win["id"], w3_pid, deadline)

    # --- W4 (POST): Labeled fields + UTF-8 set_value + POST submission + response render ---
    w4_post_pid = _start_bg_tab(
        shell,
        f"mode=interactive url={valid_base}/w4 ip=10.0.2.2",
        deadline,
    )
    checks["tab_pids"].append(w4_post_pid)
    w4_post_win = _wait_for_tab_window(shell, w4_post_pid, deadline)
    w4_nodes, _ = _wait_for_tree(
        shell,
        w4_post_win["id"],
        lambda nodes: any(n["role"] == "text_input" and n["name"] == "Username" for n in nodes)
        and any(n["role"] == "text_input" and n["name"] == "Note" for n in nodes)
        and any(n["role"] == "button" and n["name"] == "Send" for n in nodes),
        "W4 POST form controls",
        deadline,
    )
    user_input = next(n for n in w4_nodes if n["role"] == "text_input" and n["name"] == "Username")
    note_input = next(n for n in w4_nodes if n["role"] == "text_input" and n["name"] == "Note")
    send_btn = next(n for n in w4_nodes if n["role"] == "button" and n["name"] == "Send")

    for cmd in (
        f"ui action {w4_post_win['id']} {user_input['id']} set_value alice",
        f"ui action {w4_post_win['id']} {note_input['id']} set_value \"hola España\"",
        f"ui action {w4_post_win['id']} {send_btn['id']} click",
    ):
        act = shell.run_command(cmd, deadline)
        if "action ok" not in act:
            raise RuntimeError(f"W4 POST action failed ({cmd}):\n{act}")

    _wait_for_tree(
        shell,
        w4_post_win["id"],
        lambda nodes: any("Submitted" in n["text"] for n in nodes)
        and any("user=alice note=hola España" in n["text"] for n in nodes),
        "W4 POST response display",
        deadline,
    )
    if not any(
        sub["user"] == "alice" and sub["note"] == "hola España"
        for sub in fixture_app.post_submissions
    ):
        raise RuntimeError(
            f"W4 host server missing expected POST submission: {fixture_app.post_submissions!r}"
        )
    checks["w4_post_form_ok"] = True
    _close_and_wait_tab(shell, w4_post_win["id"], w4_post_pid, deadline)

    # --- W4 (GET): Labeled GET search form submission + response render ---
    w4_get_pid = _start_bg_tab(
        shell,
        f"mode=interactive url={valid_base}/w4 ip=10.0.2.2",
        deadline,
    )
    checks["tab_pids"].append(w4_get_pid)
    w4_get_win = _wait_for_tab_window(shell, w4_get_pid, deadline)
    w4_get_nodes, _ = _wait_for_tree(
        shell,
        w4_get_win["id"],
        lambda nodes: any(n["role"] == "button" and n["name"] == "Find" for n in nodes),
        "W4 GET Find button",
        deadline,
    )
    find_btn = next(n for n in w4_get_nodes if n["role"] == "button" and n["name"] == "Find")
    find_out = shell.run_command(f"ui action {w4_get_win['id']} {find_btn['id']} click", deadline)
    if "action ok" not in find_out:
        raise RuntimeError(f"W4 GET click failed:\n{find_out}")
    _wait_for_tree(
        shell,
        w4_get_win["id"],
        lambda nodes: any("Search" in n["text"] for n in nodes)
        and any("query=rustic" in n["text"] for n in nodes),
        "W4 GET response display",
        deadline,
    )
    if "rustic" not in fixture_app.get_queries:
        raise RuntimeError(f"W4 host server missing GET query 'rustic': {fixture_app.get_queries!r}")
    checks["w4_get_form_ok"] = True
    _close_and_wait_tab(shell, w4_get_win["id"], w4_get_pid, deadline)

    # --- W5: Isolated foreground tabs reject expired, wrong-name, and untrusted-CA TLS ---
    for host, port_key, expected_err, check_key in (
        ("expired.rustic.test", "expired", "cert_expired", "w5_cert_expired"),
        ("wrongname.rustic.test", "wrongname", "hostname_mismatch", "w5_hostname_mismatch"),
        ("untrusted.rustic.test", "untrusted", "untrusted_ca", "w5_untrusted_ca"),
    ):
        w5_cmd = (
            f"browse {BROWSER_TAB_GUEST_PATH} mode=once expect_tls_err={expected_err} "
            f"url=https://{host}:{ports[port_key]}/w1 ip=10.0.2.2"
        )
        w5_out = shell.run_command(w5_cmd, deadline)
        if f"tls_rejected={expected_err}" not in w5_out or "exited (code=0)" not in w5_out:
            raise RuntimeError(f"W5 TLS rejection failed for {host}:\n{w5_out}")
        checks[check_key] = True

    bad_served = sum(len(srv.requests) for srv in bad_servers)
    if bad_served != 0:
        raise RuntimeError(f"W5 bad-cert servers unexpectedly served {bad_served} HTTP requests")

    # --- M14: End-to-End AI-Native Copilot ([AI], dock tile 6) + Agent Guard Approve / Visual Diff / Rollback ---
    pump = shell.drain_nonblocking
    _click_dock_launcher(qmp, fb_w, fb_h, 6, deadline=deadline, pump=pump)
    ai_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] == "RusticOS Copilot" for w in wins),
        "M14 taskbar [AI] click spawning /bin/assistant.elf",
        deadline,
    )
    ai_win = next(w for w in ai_wins if w["title"] == "RusticOS Copilot")
    ai_nodes, _ = _wait_for_tree(
        shell,
        ai_win["id"],
        lambda nodes: any(n["name"] == "ask" for n in nodes)
        and any(n["name"] == "apply_approved" for n in nodes),
        "M14 RusticOS Copilot semantic controls",
        deadline,
    )
    ask_btn = next(n for n in ai_nodes if n["name"] == "ask")
    apply_btn = next(n for n in ai_nodes if n["name"] == "apply_approved")
    ask_out = shell.run_command(f"ui action {ai_win['id']} {ask_btn['id']} click", deadline)
    if "action ok" not in ask_out:
        raise RuntimeError(f"M14 Copilot Ask AI click failed:\n{ask_out}")

    _wait_for_tree(
        shell,
        ai_win["id"],
        lambda nodes: any(
            n["name"] == "status" and "Waiting approval #1 (snap=ai-pre-1)" in n["text"]
            for n in nodes
        ),
        "M14 Copilot auto-snapshot + ConfirmationRequired gate",
        deadline,
    )
    before_approve = shell.run_command("cat /work/welcome.txt", deadline)
    if "Welcome to RusticOS Interactive Desktop!" not in before_approve:
        raise RuntimeError(f"M14 unapproved write mutated welcome.txt prematurely:\n{before_approve}")

    # Open Agents (/bin/approvals.elf) via Floating Dock (tile 7), approve ticket #1, apply in Copilot, then Diff & Rollback!
    _click_dock_launcher(qmp, fb_w, fb_h, 7, deadline=deadline, pump=pump)
    guard2_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] in ("Agents", "Agent Guard") for w in wins),
        "M14 Agents spawn for ticket #1",
        deadline,
    )
    guard2_win = next(w for w in guard2_wins if w["title"] in ("Agents", "Agent Guard"))
    guard2_init, _ = _wait_for_tree(
        shell,
        guard2_win["id"],
        lambda nodes: any(n["name"] in ("tab_permissions", "approve_1") for n in nodes),
        "M14 Agents initial semantic tree",
        deadline,
    )
    if not any(n["name"] == "approve_1" for n in guard2_init):
        perm_tab = next(n for n in guard2_init if n["name"] == "tab_permissions")
        shell.run_command(f"ui action {guard2_win['id']} {perm_tab['id']} click", deadline)
    guard2_nodes, _ = _wait_for_tree(
        shell,
        guard2_win["id"],
        lambda nodes: any(n["name"] == "approve_1" for n in nodes),
        "M14 Agents pending ticket #1",
        deadline,
    )
    approve1_btn = next(n for n in guard2_nodes if n["name"] == "approve_1")
    shell.run_command(f"ui action {guard2_win['id']} {approve1_btn['id']} click", deadline)
    _confirm_trusted_prompt(
        shell,
        qmp,
        guard2_win["id"],
        "M14 Agents ticket #1",
        deadline,
        pump,
    )
    _wait_for_tree(
        shell,
        guard2_win["id"],
        lambda nodes: any(
            n["name"] == "status" and "Ticket #1 approved" in n["text"] for n in nodes
        ),
        "M14 Agents ticket #1 approved",
        deadline,
    )

    shell.run_command(f"ui action {ai_win['id']} {apply_btn['id']} click", deadline)
    _wait_for_tree(
        shell,
        ai_win["id"],
        lambda nodes: any(
            n["name"] == "status"
            and "Applied vfs.write /work/welcome.txt (snap=ai-pre-1)" in n["text"]
            for n in nodes
        ),
        "M14 Copilot applied human-approved write",
        deadline,
    )
    after_approve = shell.run_command("cat /work/welcome.txt", deadline)
    if "Updated by RusticOS Copilot (M14)" not in after_approve:
        raise RuntimeError(f"M14 approved write did not persist to welcome.txt:\n{after_approve}")
    checks["m14_ai_copilot_ok"] = True

    # Open History tab (or refresh legacy layout), click [Diff] on ai-pre-1, verify modified path, then 1-click [Rollback].
    hist_tab = next((n for n in guard2_nodes if n["name"] == "tab_history"), None)
    if hist_tab is not None:
        shell.run_command(f"ui action {guard2_win['id']} {hist_tab['id']} click", deadline)
    refresh_btn = next(n for n in guard2_nodes if n["name"] == "refresh")
    shell.run_command(f"ui action {guard2_win['id']} {refresh_btn['id']} click", deadline)
    guard_snap_nodes, _ = _wait_for_tree(
        shell,
        guard2_win["id"],
        lambda nodes: any(n["name"] == "diff_ai-pre-1" for n in nodes)
        and any(n["name"] == "rollback_ai-pre-1" for n in nodes),
        "M14 Agent Guard ai-pre-1 snapshot controls",
        deadline,
    )
    diff_btn = next(n for n in guard_snap_nodes if n["name"] == "diff_ai-pre-1")
    rb_btn = next(n for n in guard_snap_nodes if n["name"] == "rollback_ai-pre-1")
    shell.run_command(f"ui action {guard2_win['id']} {diff_btn['id']} click", deadline)
    _wait_for_tree(
        shell,
        guard2_win["id"],
        lambda nodes: any(
            n["name"] == "diff_summary" and "modified /work/welcome.txt" in n["text"]
            for n in nodes
        ),
        "M14 Agent Guard visual snap.diff output",
        deadline,
    )
    shell.run_command(f"ui action {guard2_win['id']} {rb_btn['id']} click", deadline)
    _wait_for_tree(
        shell,
        guard2_win["id"],
        lambda nodes: any(
            n["name"] == "status" and "Rolled back to ai-pre-1" in n["text"] for n in nodes
        ),
        "M14 Agent Guard 1-click rollback to ai-pre-1",
        deadline,
    )
    restored = shell.run_command("cat /work/welcome.txt", deadline)
    if "Welcome to RusticOS Interactive Desktop!" not in restored:
        raise RuntimeError(f"M14 rollback did not restore welcome.txt:\n{restored}")
    checks["m14_guard_diff_rollback_ok"] = True

    # Close both Copilot and Agent Guard cleanly.
    shell.run_command(f"ui action {guard2_win['id']} 0 close", deadline)
    shell.run_command(f"ui action {ai_win['id']} 0 close", deadline)
    _wait_for_windows(
        shell,
        lambda wins: all(w["id"] not in (guard2_win["id"], ai_win["id"]) for w in wins),
        "M14 Copilot and Agent Guard clean close",
        deadline,
    )

    # M15: Spanish ISO-ES keymap switching + Ring-3 VirtIO 1.0 Sound (`audio.*`).
    km_es = shell.run_command("ui keymap es", deadline)
    if "keymap=es" not in km_es:
        raise RuntimeError(f"M15 `ui keymap es` failed:\n{km_es}")
    km_us = shell.run_command("ui keymap us", deadline)
    if "keymap=us" not in km_us:
        raise RuntimeError(f"M15 `ui keymap us` failed:\n{km_us}")
    audio_info = shell.run_command("audio info", deadline)
    if "streams=" not in audio_info or "rate=48000Hz" not in audio_info:
        raise RuntimeError(f"M15 `audio info` failed:\n{audio_info}")
    audio_vol = shell.run_command("audio volume 65", deadline)
    if "volume=65%" not in audio_vol:
        raise RuntimeError(f"M15 `audio volume 65` failed:\n{audio_vol}")
    audio_tone = shell.run_command("audio tone 440 25", deadline)
    if "tones=1" not in audio_tone:
        raise RuntimeError(f"M15 `audio tone 440 25` failed:\n{audio_tone}")
    checks["m15_keymap_audio_ok"] = True

    # M15: Runtime ChaCha20-Poly1305 encrypted RusticFS `/vault` unlock, write, lock, bad-pass denial, re-unlock.
    v_stat0 = shell.run_command("vault status", deadline)
    if "state=locked" not in v_stat0:
        raise RuntimeError(f"M15 expected initial locked vault:\n{v_stat0}")
    v_open1 = shell.run_command("vault unlock rustic-m15-key!", deadline)
    if "vault unlocked created=1" not in v_open1:
        raise RuntimeError(f"M15 initial vault unlock failed:\n{v_open1}")
    shell.run_command("echo M15-SECRET-42 > /vault/secret.txt", deadline)
    v_lock1 = shell.run_command("vault lock", deadline)
    if "vault locked persisted_bytes=" not in v_lock1:
        raise RuntimeError(f"M15 vault lock failed:\n{v_lock1}")
    v_bad = shell.run_command("vault unlock wrong-pass", deadline)
    if "denied" not in v_bad.lower():
        raise RuntimeError(f"M15 wrong passphrase was not rejected:\n{v_bad}")
    v_open2 = shell.run_command("vault unlock rustic-m15-key!", deadline)
    if "vault unlocked created=0" not in v_open2:
        raise RuntimeError(f"M15 vault re-unlock failed:\n{v_open2}")
    v_cat = shell.run_command("cat /vault/secret.txt", deadline)
    if "M15-SECRET-42" not in v_cat:
        raise RuntimeError(f"M15 decrypted secret did not persist across lock/unlock:\n{v_cat}")
    shell.run_command("vault lock", deadline)
    checks["m15_vault_ok"] = True

    # M15: Native Ring-3 daily-driver apps `/bin/sysmon.elf` and `/bin/settings.elf`.
    sm_start = shell.run_command("sysmon /bin/sysmon.elf bg=1", deadline)
    if "started sysmon pid=" not in sm_start:
        raise RuntimeError(f"M15 sysmon launch failed:\n{sm_start}")
    sm_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] == "System Monitor" for w in wins),
        "M15 System Monitor window",
        deadline,
    )
    sm_win = next(w for w in sm_wins if w["title"] == "System Monitor")
    sm_nodes, _ = _wait_for_tree(
        shell,
        sm_win["id"],
        lambda nodes: any("VirtIO-Snd" in n["text"] for n in nodes)
        and any(n["name"] == "Refresh" for n in nodes),
        "M15 System Monitor telemetry tree",
        deadline,
    )
    sm_refresh = next(n for n in sm_nodes if n["name"] == "Refresh")
    shell.run_command(f"ui action {sm_win['id']} {sm_refresh['id']} click", deadline)
    _wait_for_tree(
        shell,
        sm_win["id"],
        lambda nodes: any("Refresh #2" in n["text"] for n in nodes),
        "M15 System Monitor refresh #2",
        deadline,
    )
    shell.run_command(f"ui action {sm_win['id']} 0 close", deadline)

    st_start = shell.run_command("settings /bin/settings.elf bg=1", deadline)
    if "started settings pid=" not in st_start:
        raise RuntimeError(f"M15 settings launch failed:\n{st_start}")
    st_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] == "RusticOS Settings" for w in wins),
        "M15 RusticOS Settings window",
        deadline,
    )
    st_win = next(w for w in st_wins if w["title"] == "RusticOS Settings")
    st_nodes, _ = _wait_for_tree(
        shell,
        st_win["id"],
        lambda nodes: any(n["name"] == "KeymapES" for n in nodes)
        and any(n["name"] == "TestTone" for n in nodes),
        "M15 RusticOS Settings controls",
        deadline,
    )
    btn_es = next(n for n in st_nodes if n["name"] == "KeymapES")
    btn_us = next(n for n in st_nodes if n["name"] == "KeymapUS")
    btn_tone = next(n for n in st_nodes if n["name"] == "TestTone")
    shell.run_command(f"ui action {st_win['id']} {btn_es['id']} click", deadline)
    _wait_for_tree(
        shell,
        st_win["id"],
        lambda nodes: any("Keymap set to ES" in n["text"] for n in nodes),
        "M15 Settings switched keymap to ES",
        deadline,
    )
    shell.run_command(f"ui action {st_win['id']} {btn_tone['id']} click", deadline)
    _wait_for_tree(
        shell,
        st_win["id"],
        lambda nodes: any("Played 440Hz tone" in n["text"] for n in nodes),
        "M15 Settings played audio test tone",
        deadline,
    )
    shell.run_command(f"ui action {st_win['id']} {btn_us['id']} click", deadline)
    shell.run_command(f"ui action {st_win['id']} 0 close", deadline)
    _wait_for_windows(
        shell,
        lambda wins: all(w["id"] not in (sm_win["id"], st_win["id"]) for w in wins),
        "M15 System Monitor and Settings clean close",
        deadline,
    )
    checks["m15_apps_ok"] = True

    # M16: Native Ring-3 Hardware Diagnostics app `/bin/hwdiag.elf`.
    hd_start = shell.run_command("hwdiag /bin/hwdiag.elf bg=1", deadline)
    if "started hwdiag pid=" not in hd_start:
        raise RuntimeError(f"M16 hwdiag launch failed:\n{hd_start}")
    hd_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] == "Hardware Diagnostics" for w in wins),
        "M16 Hardware Diagnostics window",
        deadline,
    )
    hd_win = next(w for w in hd_wins if w["title"] == "Hardware Diagnostics")
    hd_nodes, _ = _wait_for_tree(
        shell,
        hd_win["id"],
        lambda nodes: any(n["name"] == "RunSelfTest" for n in nodes),
        "M16 Hardware Diagnostics controls",
        deadline,
    )
    btn_st = next(n for n in hd_nodes if n["name"] == "RunSelfTest")
    shell.run_command(f"ui action {hd_win['id']} {btn_st['id']} click", deadline)
    _wait_for_tree(
        shell,
        hd_win["id"],
        lambda nodes: (
            any(n["name"] == "CpuDiag" and "[OK] CPU:" in n["text"] for n in nodes)
            and any(n["name"] == "PowerDiag" and "[OK] Power:" in n["text"] for n in nodes)
            and any(n["name"] == "DriverVmDiag" and "[OK] DriverVM:" in n["text"] for n in nodes)
            and any(
                n["name"] == "TpmDiag"
                and ("[OK] TPM 2.0:" in n["text"] or "[INFO] TPM 2.0:" in n["text"])
                for n in nodes
            )
            and any("Self-Test PASS (9/9 subsystems)" in n["text"] for n in nodes)
        ),
        "M16/M41/M60/M72/M77 Hardware Diagnostics CPUID + Power + DriverVM + TPM + 9/9 self-test pass",
        deadline,
    )
    shell.run_command(f"ui action {hd_win['id']} 0 close", deadline)
    _wait_for_windows(
        shell,
        lambda wins: all(w["id"] != hd_win["id"] for w in wins),
        "M16 Hardware Diagnostics clean close",
        deadline,
    )
    checks["m16_hwdiag_ok"] = True

    # M17: Browser v2 (CSS Flexbox, inline SVG, JS JSON/Array/querySelector/createElement/fetch, multi-tab + bookmark).
    m17_start = shell.run_command(
        f"browse {BROWSER_TAB_GUEST_PATH} bg=1 mode=interactive "
        f"url=https://fixture.rustic.test:{ports['valid']}/m17 ip=10.0.2.2",
        deadline,
    )
    m17_match = _TAB_START_RE.search(m17_start)
    if not m17_match:
        raise RuntimeError(f"M17 browser-tab launch failed:\n{m17_start}")
    m17_pid = int(m17_match.group("pid"))
    m17_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["pid"] == m17_pid for w in wins),
        "M17 Browser v2 window",
        deadline,
    )
    m17_win = next(w for w in m17_wins if w["pid"] == m17_pid)
    m17_nodes, _ = _wait_for_tree(
        shell,
        m17_win["id"],
        lambda nodes: (
            any(n["role"] == "image" and n["name"] == "Rustic Vector" for n in nodes)
            and any(n["name"] == "c1" for n in nodes)
            and any(n["name"] == "c2" for n in nodes)
            and any(n["role"] == "button" and n["text"] == "Fetch" for n in nodes)
        ),
        "M17 Browser v2 flexbox + inline SVG + button",
        deadline,
    )
    c1 = next(n for n in m17_nodes if n["name"] == "c1")
    c2 = next(n for n in m17_nodes if n["name"] == "c2")
    if c1["y"] != c2["y"] or c2["x"] <= c1["x"]:
        raise RuntimeError(f"M17 flexbox row geometry mismatch: c1={c1} c2={c2}")
    fetch_btn = next(n for n in m17_nodes if n["role"] == "button" and n["text"] == "Fetch")
    shell.run_command(f"ui action {m17_win['id']} {fetch_btn['id']} click", deadline)
    _wait_for_tree(
        shell,
        m17_win["id"],
        lambda nodes: any(n["name"] == "api_res" and n["text"] == "RusticWebV2:4-6" for n in nodes),
        "M17 JS fetch + JSON + Array + createElement result",
        deadline,
    )
    shell.run_command(f"ui action {m17_win['id']} 9007 click", deadline)
    shell.run_command(f"ui action {m17_win['id']} 9005 click", deadline)
    _wait_for_tree(
        shell,
        m17_win["id"],
        lambda nodes: (
            any(n["id"] == 9007 and n["text"] == "*1" for n in nodes)
            and any(n["id"] == 9101 and n["name"] == "tab_2" for n in nodes)
        ),
        "M17 multi-tab pill and bookmark badge",
        deadline,
    )
    shell.run_command(f"ui action {m17_win['id']} 0 close", deadline)
    m17_wait = shell.run_command(f"wait {m17_pid}", deadline)
    if f"pid={m17_pid} exited (code=0)" not in m17_wait:
        raise RuntimeError(f"M17 browser-tab exit failed:\n{m17_wait}")
    checks["m17_browser_v2_ok"] = True

    # M19: Live Workspace Indexer (+ strict /vault exclusion), zero-TCP vsock LLM bridge,
    # declarative workflow triggers & bounded branch plans, and CoW sandbox branches with
    # conflict detection + 1-click Agent Guard visual Diff / Merge / Discard!
    idx_reb = shell.run_command("index rebuild /work", deadline)
    if "index rebuilt path=/work" not in idx_reb or "vault_excluded=1" not in idx_reb:
        raise RuntimeError(f"M19 index rebuild failed:\n{idx_reb}")
    idx_welcome = shell.run_command("index search Welcome /work", deadline)
    if "/work/welcome.txt" not in idx_welcome:
        raise RuntimeError(f"M19 index search missed welcome.txt:\n{idx_welcome}")
    # Unlock /vault, store a unique secret phrase, rebuild /, and verify zero leakage into search index.
    shell.run_command("vault unlock rustic-m15-key!", deadline)
    shell.run_command("echo m19vaultsecret777 > /vault/m19.txt", deadline)
    shell.run_command("index rebuild /", deadline)
    idx_vault = shell.run_command("index search m19vaultsecret777 /", deadline)
    if "hits=0" not in idx_vault:
        raise RuntimeError(f"M19 index leaked /vault secret:\n{idx_vault}")
    shell.run_command("vault lock", deadline)
    checks["m19_index_vault_privacy_ok"] = True

    # M19.2: Zero-TCP local host LLM bridge over isolated Ring-3 virtio-vsock-drv.
    llm_info = shell.run_command("llm info", deadline)
    if "attached=1 connected=1" not in llm_info:
        raise RuntimeError(f"M19 vsock LLM bridge not attached/connected:\n{llm_info}")
    llm_ask = shell.run_command("llm ask hello-m19-vsock", deadline)
    if "transport=vsock" not in llm_ask or "vsock-m19-ok" not in llm_ask:
        raise RuntimeError(f"M19 vsock LLM completion failed:\n{llm_ask}")
    checks["m19_vsock_llm_ok"] = True

    # M19.3: Declarative workflow triggers + bounded multi-step persistent CoW mission plan.
    shell.run_command("mkdir /work/inbox", deadline)
    wf_add = shell.run_command("workflow add-rule inbox-watch /work/inbox stage inbox-auto", deadline)
    if "workflow rule inbox-watch added" not in wf_add:
        raise RuntimeError(f"M19 workflow add-rule failed:\n{wf_add}")
    shell.run_command("rbus write /work/inbox/item.txt hello-inbox", deadline)
    wf_ev = shell.run_command("workflow events", deadline)
    if "[trigger] inbox-watch /work/inbox/item.txt" not in wf_ev:
        raise RuntimeError(f"M19 workflow trigger did not fire:\n{wf_ev}")
    wf_live = shell.run_command("cat /work/inbox/.wf-inbox-watch.txt", deadline)
    if "not found" not in wf_live.lower() and "error" not in wf_live.lower():
        raise RuntimeError(f"M19 workflow trigger mutated live /work/inbox prematurely:\n{wf_live}")
    shell.run_command("mission discard inbox-auto", deadline)
    wf_plan = shell.run_command(
        "workflow run-plan doc-plan plan-br Welcome /work/plan_out.txt planned-note",
        deadline,
    )
    if "plan doc-plan branch=plan-br steps=3 changes=1" not in wf_plan:
        raise RuntimeError(f"M19 workflow run-plan failed:\n{wf_plan}")
    shell.run_command("mission discard plan-br", deadline)
    checks["m19_workflow_ok"] = True

    # M19.4: Persistent RusticFS CoW missions, submit sealing, live Stat.generation conflict
    # refusal, and 1-click Agent Guard Diff + Merge + Discard!
    shell.run_command("mission open ai-draft /work", deadline)
    shell.run_command("mission write ai-draft /work/draft_m19.txt nebula-m19-merged", deadline)
    br_read = shell.run_command("mission read ai-draft /work/draft_m19.txt", deadline)
    if "source=staged" not in br_read or "nebula-m19-merged" not in br_read:
        raise RuntimeError(f"M19 persistent mission overlay read failed:\n{br_read}")
    live_before = shell.run_command("cat /work/draft_m19.txt", deadline)
    if "nebula-m19-merged" in live_before:
        raise RuntimeError(f"M19 staged mission leaked into live /work before merge:\n{live_before}")
    sub_out = shell.run_command("mission submit ai-draft", deadline)
    if "mission submitted" not in sub_out or "digest=" not in sub_out:
        raise RuntimeError(f"M19 mission submit sealing failed:\n{sub_out}")

    # Create a second mission whose file is concurrently modified by a human -> conflict refusal.
    shell.run_command("rbus write /work/conf.txt v1", deadline)
    shell.run_command("mission open ai-conflict /work", deadline)
    shell.run_command("mission write ai-conflict /work/conf.txt agent-stale", deadline)
    shell.run_command("rbus write /work/conf.txt human-v2", deadline)
    br_conf_diff = shell.run_command("mission diff ai-conflict", deadline)
    if "conflicts=1" not in br_conf_diff:
        raise RuntimeError(f"M19 mission diff missed live human conflict:\n{br_conf_diff}")
    sub_conf = shell.run_command("mission submit ai-conflict", deadline)
    conf_match = re.search(r"digest=([0-9a-f]{64})", sub_conf)
    if "mission submitted" not in sub_conf or not conf_match:
        raise RuntimeError(f"M19 mission submit ai-conflict sealing failed:\n{sub_conf}")
    conf_digest = conf_match.group(1)
    br_conf_merge = shell.run_command(f"mission merge ai-conflict {conf_digest}", deadline)
    if "conflict" not in br_conf_merge.lower():
        raise RuntimeError(f"M19 mission merge did not refuse conflicted mission:\n{br_conf_merge}")

    # Open Agents (/bin/approvals.elf) via Floating Dock (tile 7), inspect diff & 1-click Merge ai-draft, and Abandon ai-conflict.
    _click_dock_launcher(qmp, fb_w, fb_h, 7, deadline=deadline, pump=pump)
    m19_guard_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["title"] in ("Agents", "Agent Guard") for w in wins),
        "M19 Agents spawn for persistent CoW missions",
        deadline,
    )
    m19_guard_win = next(w for w in m19_guard_wins if w["title"] in ("Agents", "Agent Guard"))
    m19_guard_nodes, _ = _wait_for_tree(
        shell,
        m19_guard_win["id"],
        lambda nodes: (
            any(n["name"].startswith("mission_select_") and "ai-draft" in n["text"] for n in nodes)
            and any(
                n["name"].startswith("mission_select_") and "ai-conflict" in n["text"]
                for n in nodes
            )
        ),
        "M19 Agents persistent CoW mission rail entries",
        deadline,
    )
    draft_sel = next(
        n
        for n in m19_guard_nodes
        if n["name"].startswith("mission_select_") and "ai-draft" in n["text"]
    )
    shell.run_command(f"ui action {m19_guard_win['id']} {draft_sel['id']} click", deadline)
    m19_draft_nodes, _ = _wait_for_tree(
        shell,
        m19_guard_win["id"],
        lambda nodes: any(
            n["name"] in ("diff_summary", "diff_view_summary")
            and "/work/draft_m19.txt" in n["text"]
            for n in nodes
        )
        and any(n["name"] == "mission_merge_active" for n in nodes),
        "M19 Agents mission diff summary",
        deadline,
    )
    br_merge_btn = next(n for n in m19_draft_nodes if n["name"] == "mission_merge_active")
    shell.run_command(f"ui action {m19_guard_win['id']} {br_merge_btn['id']} click", deadline)
    _confirm_trusted_prompt(
        shell,
        qmp,
        m19_guard_win["id"],
        "M19 Agents Merge ai-draft",
        deadline,
        pump,
    )
    m19_after_merge, _ = _wait_for_tree(
        shell,
        m19_guard_win["id"],
        lambda nodes: any(
            n["name"] == "status" and "Merged mission ai-draft" in n["text"] for n in nodes
        ),
        "M19 Agents 1-click Merge ai-draft",
        deadline,
    )
    live_after = shell.run_command("cat /work/draft_m19.txt", deadline)
    if "nebula-m19-merged" not in live_after:
        raise RuntimeError(f"M19 merged file missing from live /work:\n{live_after}")
    idx_after = shell.run_command("index search nebula /work", deadline)
    if "/work/draft_m19.txt" not in idx_after:
        raise RuntimeError(f"M19 live index did not incrementally index merged file:\n{idx_after}")

    conf_sel = next(
        n
        for n in m19_after_merge
        if n["name"].startswith("mission_select_") and "ai-conflict" in n["text"]
    )
    shell.run_command(f"ui action {m19_guard_win['id']} {conf_sel['id']} click", deadline)
    m19_conf_nodes, _ = _wait_for_tree(
        shell,
        m19_guard_win["id"],
        lambda nodes: any(n["name"] == "mission_abandon_active" for n in nodes),
        "M19 Agents ai-conflict abandon button",
        deadline,
    )
    br_disc_btn = next(n for n in m19_conf_nodes if n["name"] == "mission_abandon_active")
    shell.run_command(f"ui action {m19_guard_win['id']} {br_disc_btn['id']} click", deadline)
    _wait_for_tree(
        shell,
        m19_guard_win["id"],
        lambda nodes: any(
            n["name"] == "status"
            and (
                "Abandoned mission ai-conflict" in n["text"]
                or "Discarded mission ai-conflict" in n["text"]
            )
            for n in nodes
        ),
        "M19 Agents 1-click Abandon ai-conflict",
        deadline,
    )
    shell.run_command(f"ui action {m19_guard_win['id']} 0 close", deadline)
    _wait_for_windows(
        shell,
        lambda wins: all(w["id"] != m19_guard_win["id"] for w in wins),
        "M19 Agent Guard clean close",
        deadline,
    )
    checks["m19_branch_guard_merge_ok"] = True

    # --- M22: Browser v3 (CSS Grid, custom vars, localStorage, classList), Session Lock + /vault Keyring, Theme & Toast Notifications ---
    m22_start = shell.run_command(
        f"browse {BROWSER_TAB_GUEST_PATH} bg=1 mode=interactive "
        f"url=https://fixture.rustic.test:{ports['valid']}/m22 ip=10.0.2.2",
        deadline,
    )
    m22_match = _TAB_START_RE.search(m22_start)
    if not m22_match:
        raise RuntimeError(f"M22 browser-tab launch failed:\n{m22_start}")
    m22_pid = int(m22_match.group("pid"))
    m22_wins, _ = _wait_for_windows(
        shell,
        lambda wins: any(w["pid"] == m22_pid for w in wins),
        "M22 Browser v3 window",
        deadline,
    )
    m22_win = next(w for w in m22_wins if w["pid"] == m22_pid)
    m22_nodes, _ = _wait_for_tree(
        shell,
        m22_win["id"],
        lambda nodes: (
            any(n["name"] == "g1" for n in nodes)
            and any(n["name"] == "g2" for n in nodes)
            and any(n["name"] == "g3" for n in nodes)
            and any(n["name"] == "ls_out" and "polish:true:ready" in n["text"] for n in nodes)
        ),
        "M22 Browser v3 CSS Grid + localStorage + classList",
        deadline,
    )
    g1 = next(n for n in m22_nodes if n["name"] == "g1")
    g2 = next(n for n in m22_nodes if n["name"] == "g2")
    g3 = next(n for n in m22_nodes if n["name"] == "g3")
    if g1["y"] != g2["y"] or g2["x"] <= g1["x"] or g3["y"] <= g1["y"]:
        raise RuntimeError(f"M22 CSS Grid geometry mismatch: g1={g1} g2={g2} g3={g3}")
    shell.run_command(f"ui action {m22_win['id']} 0 close", deadline)
    m22_wait = shell.run_command(f"wait {m22_pid}", deadline)
    if f"pid={m22_pid} exited (code=0)" not in m22_wait:
        raise RuntimeError(f"M22 browser-tab did not exit cleanly:\n{m22_wait}")
    checks["m22_browser_v3_ok"] = True

    # Session lock/unlock bound to /vault + per-app encrypted keyring.
    s_lock1 = shell.run_command("session lock", deadline)
    if "session locked=1 vault_unlocked=0" not in s_lock1:
        raise RuntimeError(f"M22 session lock failed:\n{s_lock1}")
    kr_denied1 = shell.run_command("keyring set browser api_token tok-42", deadline)
    if "session_locked" not in kr_denied1 and "denied" not in kr_denied1.lower():
        raise RuntimeError(f"M22 locked keyring was not refused:\n{kr_denied1}")
    s_bad = shell.run_command("session unlock wrong-pass", deadline)
    if "invalid_passphrase" not in s_bad and "denied" not in s_bad.lower():
        raise RuntimeError(f"M22 wrong session passphrase was not refused:\n{s_bad}")
    s_open = shell.run_command("session unlock rustic-m15-key!", deadline)
    if "session locked=0 vault_unlocked=1" not in s_open:
        raise RuntimeError(f"M22 session unlock failed:\n{s_open}")
    kr_set = shell.run_command("keyring set browser api_token tok-42", deadline)
    if "keyring set browser/api_token count=1" not in kr_set:
        raise RuntimeError(f"M22 keyring set failed:\n{kr_set}")
    kr_get = shell.run_command("keyring get browser api_token", deadline)
    if "browser/api_token=tok-42" not in kr_get:
        raise RuntimeError(f"M22 keyring get mismatch:\n{kr_get}")
    kr_list = shell.run_command("keyring list browser", deadline)
    if "browser/api_token" not in kr_list:
        raise RuntimeError(f"M22 keyring list missing key:\n{kr_list}")
    shell.run_command("session lock", deadline)
    kr_denied2 = shell.run_command("keyring get browser api_token", deadline)
    if "session_locked" not in kr_denied2 and "denied" not in kr_denied2.lower():
        raise RuntimeError(f"M22 re-locked keyring was not refused:\n{kr_denied2}")
    checks["m22_keyring_session_ok"] = True

    # Persistent dark/light theme + on-screen desktop toast notifications.
    th_light = shell.run_command("ui theme light", deadline)
    if "theme=light blits=" not in th_light:
        raise RuntimeError(f"M22 ui theme light failed:\n{th_light}")
    cfg_light = shell.run_command("cat /etc/settings.cfg", deadline)
    if "theme=light" not in cfg_light:
        raise RuntimeError(f"M22 /etc/settings.cfg missing light theme:\n{cfg_light}")
    notif_out = shell.run_command("ui notify RusticOS M22-Polish-Ready", deadline)
    if "notify id=" not in notif_out or "active=" not in notif_out:
        raise RuntimeError(f"M22 ui notify failed:\n{notif_out}")
    th_dark = shell.run_command("ui theme dark", deadline)
    if "theme=dark blits=" not in th_dark:
        raise RuntimeError(f"M22 ui theme dark failed:\n{th_dark}")
    cfg_dark = shell.run_command("cat /etc/settings.cfg", deadline)
    if "theme=dark" not in cfg_dark:
        raise RuntimeError(f"M22 /etc/settings.cfg missing dark theme:\n{cfg_dark}")
    shell.run_command("ui notify", deadline)
    checks["m22_theme_notify_ok"] = True

    shell.run_command("net clear", deadline)
    shell.run_command(
        f"echo RUSTIC DESKTOP verified=1 gop=1 d1=1 i1=1 m6=1 w1=1 w2=1 w3=1 w4=1 w5=1 "
        f"bad_certs_served={bad_served}",
        deadline,
    )
    shell.finish_and_exit(deadline)
    return checks


def run(
    image,
    timeout,
    *,
    classify,
    guest_memory,
    memory=None,
    mkfs_bin=None,
    browser_tab_elf=None,
    desktop_term_elf=None,
    files_elf=None,
):
    from .scenarios import records

    image = Path(image).resolve()
    directory = image.parent
    metadata_path = directory / "image.json"
    if not metadata_path.is_file():
        raise RuntimeError(f"no image metadata beside {image}")
    metadata = json.loads(metadata_path.read_text())
    if environment.digest(image) != metadata["image_sha256"]:
        raise RuntimeError("image changed since construction")

    mkfs_path = Path(mkfs_bin) if mkfs_bin is not None else vfs_runner.ensure_mkfs(ROOT)
    tab_path = (
        Path(browser_tab_elf)
        if browser_tab_elf is not None
        else shell_runner.locate_standalone_elf("browser-tab", ROOT)
    )
    term_path = (
        Path(desktop_term_elf)
        if desktop_term_elf is not None
        else shell_runner.locate_standalone_elf("desktop-term", ROOT)
    )
    files_path = (
        Path(files_elf)
        if files_elf is not None
        else shell_runner.locate_standalone_elf("files", ROOT)
    )
    approvals_path = shell_runner.locate_standalone_elf("approvals", ROOT)
    assistant_path = shell_runner.locate_standalone_elf("assistant", ROOT)
    sysmon_path = shell_runner.locate_standalone_elf("sysmon", ROOT)
    settings_path = shell_runner.locate_standalone_elf("settings", ROOT)
    hwdiag_path = shell_runner.locate_standalone_elf("hwdiag", ROOT)

    config = environment.CONFIG
    memory = memory or guest_memory(metadata)
    serial_path = directory / "serial.log"
    serial_path.write_text("")
    started = time.monotonic()
    deadline = started + timeout
    timed_out = False
    serial = ""
    desktop_checks = None
    mission_error = None
    oracle = None
    oracle_error = None
    allocated_bytes = 0
    returncode = -1
    server_summary = {}

    with tempfile.TemporaryDirectory(prefix="rustic-desktop-") as temporary:
        temp_root = Path(temporary)
        variables = temp_root / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", variables)

        pki = net_runner.generate_test_pki(temp_root / "pki")
        fixture_app = DesktopFixtureApp()
        valid_srv = net_runner.LocalHttpsServer(
            pki["valid_pem"], pki["leaf_key"], fixture_app.handle
        )
        expired_srv = net_runner.LocalHttpsServer(
            pki["expired_pem"], pki["leaf_key"], net_runner._rejected_cert_handler
        )
        wrongname_srv = net_runner.LocalHttpsServer(
            pki["wrongname_pem"], pki["leaf_key"], net_runner._rejected_cert_handler
        )
        untrusted_srv = net_runner.LocalHttpsServer(
            pki["untrusted_pem"], pki["rogue_leaf_key"], net_runner._rejected_cert_handler
        )
        bad_servers = (expired_srv, wrongname_srv, untrusted_srv)
        servers = (valid_srv, *bad_servers)

        try:
            ports = {
                "valid": valid_srv.port,
                "expired": expired_srv.port,
                "wrongname": wrongname_srv.port,
                "untrusted": untrusted_srv.port,
            }

            disk = temp_root / "rusticfs-desktop.raw"
            staging = temp_root / "seed"
            qmp_sock = temp_root / "qmp.sock"
            llm_sock = temp_root / "llm.sock"
            llm_bridge = LocalVsockLlmBridge(llm_sock)
            prepare_desktop_disk(
                disk,
                mkfs_path,
                tab_path,
                pki["ca_der"],
                pki["epoch_secs"],
                staging,
                desktop_term_elf=term_path,
                files_elf=files_path,
                approvals_elf=approvals_path,
                assistant_elf=assistant_path,
                sysmon_elf=sysmon_path,
                settings_elf=settings_path,
                hwdiag_elf=hwdiag_path,
                valid_port=valid_srv.port,
            )

            command = (
                [
                    "qemu-system-x86_64",
                    "-machine",
                    config["machine"],
                    "-accel",
                    config["accelerator"],
                    "-cpu",
                    config["cpu"],
                    "-smp",
                    str(SMP_CPUS),
                    "-m",
                    f"{memory}M",
                    "-drive",
                    "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                    "-drive",
                    f"if=pflash,format=raw,file={variables}",
                    "-drive",
                    f"if=virtio,format=raw,readonly=on,file={image}",
                    "-device",
                    "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    "-vga",
                    "std",
                    "-display",
                    "none",
                    "-serial",
                    "stdio",
                    "-monitor",
                    "none",
                    "-qmp",
                    f"unix:{qmp_sock},server=on,wait=off",
                    "-no-reboot",
                ]
                + vfs_runner.virtio_storage_args(disk)
                + net_runner.virtio_net_and_rng_args()
                + virtio_input_args()
                + virtio_sound_args()
                + virtio_llm_socket_args(llm_sock)
            )

            with (directory / "qemu.log").open("w") as log:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=log,
                )
                shell = rbus_runner.SerialShellDriver(process.stdin, process.stdout.fileno())
                qmp = None
                try:
                    shell.wait_for(SHELL_PROMPT, deadline)
                    qmp = QmpClient.connect(qmp_sock, deadline, pump=shell.drain_nonblocking)
                    desktop_checks = execute_desktop_mission(
                        shell,
                        qmp,
                        ports,
                        pki["epoch_secs"],
                        fixture_app,
                        bad_servers,
                        deadline,
                    )
                    returncode = process.wait(timeout=max(0.5, deadline - time.monotonic()))
                except TimeoutError as err:
                    timed_out = True
                    mission_error = str(err)
                    process.kill()
                    returncode = process.wait()
                except subprocess.TimeoutExpired:
                    timed_out = True
                    mission_error = "QEMU did not exit before timeout"
                    process.kill()
                    returncode = process.wait()
                except Exception as err:
                    mission_error = str(err)
                    process.kill()
                    returncode = process.wait()
                finally:
                    if qmp is not None:
                        qmp.close()
                    for stream in (process.stdin, process.stdout):
                        if stream is not None:
                            try:
                                stream.close()
                            except OSError:
                                pass
                    if process.poll() is None:
                        process.kill()
                        process.wait()

            server_summary = {
                "valid_https_requests": [(m, p) for m, p, _ in valid_srv.requests],
                "post_submissions": list(fixture_app.post_submissions),
                "get_queries": list(fixture_app.get_queries),
                "expired_requests_served": len(expired_srv.requests),
                "wrongname_requests_served": len(wrongname_srv.requests),
                "untrusted_requests_served": len(untrusted_srv.requests),
                "vsock_llm_requests": len(llm_bridge.requests),
            }
        finally:
            if "llm_bridge" in locals():
                llm_bridge.close()
            for srv in servers:
                srv.close()

        allocated_bytes = disk.stat().st_blocks * 512
        serial = shell.transcript()
        outcome = classify(returncode, timed_out, serial, metadata["build_id"])
        if (
            outcome == "success"
            and returncode == 33
            and mission_error is None
            and desktop_evidence.verify_desktop_evidence(desktop_checks, server_summary)
            and desktop_evidence.verified(serial, records)
        ):
            try:
                oracle = verify_desktop_host_oracle(disk, mkfs_path)
            except Exception as err:
                oracle_error = str(err)
                outcome = "unexpected"
        elif outcome == "success":
            outcome = "unexpected"

    serial_path.write_text(serial)
    host_verified = bool(
        oracle is not None
        and mission_error is None
        and oracle_error is None
        and desktop_evidence.verify_desktop_evidence(desktop_checks, server_summary)
        and desktop_evidence.verified(serial, records)
    )
    evidence = {
        "logical_bytes": DISK_SIZE_BYTES,
        "allocated_bytes": allocated_bytes,
        "host_fsck_ok": bool(oracle and oracle["fsck_ok"]),
        "desktop_checks": desktop_checks,
        "servers": server_summary,
        "host_verified": host_verified,
        "mission_error": mission_error,
        "oracle_error": oracle_error,
    }
    (directory / "desktop.json").write_text(json.dumps(evidence, indent=2) + "\n")
    result = {
        "outcome": outcome,
        "returncode": returncode,
        "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "timeout_seconds": timeout,
        "command": command,
        "build_id": metadata["build_id"],
        "image_sha256": metadata["image_sha256"],
        "memory_mib": memory,
        "desktop": evidence,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{metadata['mode']}: {outcome} ({result['elapsed_seconds']}s)", flush=True)
    return result
