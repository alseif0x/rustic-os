# SPDX-License-Identifier: Apache-2.0
"""Reusable local TLS 1.3 SSE/NDJSON simulated LLM server for offline QA and integration tests."""
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit


def _run_openssl(cwd: Path, args: list[str]) -> None:
    proc = subprocess.run(
        ["openssl", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {proc.stderr.strip()}")


def generate_ephemeral_cert(
    out_dir,
    *,
    hosts: tuple[str, ...] = ("model.rustic.test", "localhost", "127.0.0.1"),
    days: int = 3650,
) -> dict[str, Path]:
    """Generate an ephemeral Ed25519 Root CA and TLS leaf certificate with SANs via OpenSSL."""
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    san_entries = []
    common_name = "localhost"
    for host in hosts:
        try:
            ipaddress.ip_address(host)
            san_entries.append(f"IP:{host}")
        except ValueError:
            san_entries.append(f"DNS:{host}")
            if common_name == "localhost":
                common_name = host

    (d / "ca.ext").write_text(
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n",
        encoding="utf-8",
    )
    (d / "leaf.ext").write_text(
        "[v3_leaf]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        f"subjectAltName={','.join(san_entries)}\n",
        encoding="utf-8",
    )

    _run_openssl(d, ["genpkey", "-algorithm", "ED25519", "-out", "ca.key"])
    _run_openssl(
        d,
        ["req", "-new", "-key", "ca.key", "-subj", "/CN=RusticOS Simulated LLM Root CA", "-out", "ca.csr"],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "ca.csr",
            "-signkey",
            "ca.key",
            "-set_serial",
            "0x3000",
            "-days",
            str(days),
            "-extfile",
            "ca.ext",
            "-extensions",
            "v3_ca",
            "-out",
            "ca.pem",
        ],
    )
    _run_openssl(d, ["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"])

    _run_openssl(d, ["genpkey", "-algorithm", "ED25519", "-out", "leaf.key"])
    _run_openssl(
        d,
        ["req", "-new", "-key", "leaf.key", "-subj", f"/CN={common_name}", "-out", "leaf.csr"],
    )
    _run_openssl(
        d,
        [
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "0x3001",
            "-days",
            str(days),
            "-extfile",
            "leaf.ext",
            "-extensions",
            "v3_leaf",
            "-out",
            "leaf.pem",
        ],
    )
    return {
        "ca_pem": d / "ca.pem",
        "ca_der": d / "ca.der",
        "ca_key": d / "ca.key",
        "leaf_pem": d / "leaf.pem",
        "leaf_key": d / "leaf.key",
    }


def format_openai_sse(
    tokens: list[str],
    *,
    tool_calls: list[dict] | None = None,
    model: str = "sim-gpt",
    response_id: str = "chatcmpl-sim",
) -> list[bytes]:
    """Encode OpenAI Chat Completions SSE chunks (`data: {...}\\n\\n` + `data: [DONE]\\n\\n`)."""
    chunks: list[bytes] = []
    for token in tokens:
        frame = {
            "id": response_id,
            "object": "chat.completion.chunk",
            "model": model,
            "choices": [{"index": 0, "delta": {"content": token}, "finish_reason": None}],
        }
        chunks.append(f"data: {json.dumps(frame, separators=(',', ':'))}\n\n".encode("utf-8"))
    if tool_calls:
        for idx, tc in enumerate(tool_calls):
            name = tc["name"]
            args_str = tc["arguments"] if isinstance(tc["arguments"], str) else json.dumps(tc["arguments"])
            tc_id = tc.get("id", f"call_sim_{idx + 1}")
            frame = {
                "id": response_id,
                "object": "chat.completion.chunk",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": idx,
                                    "id": tc_id,
                                    "type": "function",
                                    "function": {"name": name, "arguments": args_str},
                                }
                            ]
                        },
                        "finish_reason": None,
                    }
                ],
            }
            chunks.append(f"data: {json.dumps(frame, separators=(',', ':'))}\n\n".encode("utf-8"))
    finish_reason = "tool_calls" if tool_calls else "stop"
    final_frame = {
        "id": response_id,
        "object": "chat.completion.chunk",
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
    }
    chunks.append(f"data: {json.dumps(final_frame, separators=(',', ':'))}\n\n".encode("utf-8"))
    chunks.append(b"data: [DONE]\n\n")
    return chunks


def format_anthropic_sse(
    tokens: list[str],
    *,
    tool_calls: list[dict] | None = None,
    model: str = "sim-claude",
    message_id: str = "msg_sim",
) -> list[bytes]:
    """Encode Anthropic Messages API SSE event chunks."""
    chunks: list[bytes] = []

    def _emit(event: str, payload: dict) -> None:
        chunks.append(
            f"event: {event}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n".encode("utf-8")
        )

    _emit(
        "message_start",
        {
            "type": "message_start",
            "message": {
                "id": message_id,
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [],
            },
        },
    )
    block_idx = 0
    if tokens:
        _emit(
            "content_block_start",
            {"type": "content_block_start", "index": block_idx, "content_block": {"type": "text", "text": ""}},
        )
        for token in tokens:
            _emit(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": block_idx,
                    "delta": {"type": "text_delta", "text": token},
                },
            )
        _emit("content_block_stop", {"type": "content_block_stop", "index": block_idx})
        block_idx += 1

    if tool_calls:
        for idx, tc in enumerate(tool_calls):
            tc_id = tc.get("id", f"toolu_sim_{idx + 1}")
            args_str = tc["arguments"] if isinstance(tc["arguments"], str) else json.dumps(tc["arguments"])
            _emit(
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": block_idx,
                    "content_block": {"type": "tool_use", "id": tc_id, "name": tc["name"], "input": {}},
                },
            )
            _emit(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": block_idx,
                    "delta": {"type": "input_json_delta", "partial_json": args_str},
                },
            )
            _emit("content_block_stop", {"type": "content_block_stop", "index": block_idx})
            block_idx += 1

    stop_reason = "tool_use" if tool_calls else "end_turn"
    _emit("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop_reason}})
    _emit("message_stop", {"type": "message_stop"})
    return chunks


def format_gemini_sse(
    tokens: list[str],
    *,
    tool_calls: list[dict] | None = None,
    ndjson: bool = False,
) -> list[bytes]:
    """Encode Google Gemini `streamGenerateContent` SSE or NDJSON chunks."""
    chunks: list[bytes] = []

    def _emit(payload: dict) -> None:
        encoded = json.dumps(payload, separators=(",", ":"))
        if ndjson:
            chunks.append(f"{encoded}\n".encode("utf-8"))
        else:
            chunks.append(f"data: {encoded}\n\n".encode("utf-8"))

    for token in tokens:
        _emit({"candidates": [{"content": {"role": "model", "parts": [{"text": token}]}}]})
    if tool_calls:
        parts = []
        for tc in tool_calls:
            args = tc["arguments"]
            if isinstance(args, str):
                args = json.loads(args)
            parts.append({"functionCall": {"name": tc["name"], "args": args}})
        _emit({"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP"}]})
    else:
        _emit({"candidates": [{"content": {"role": "model", "parts": []}, "finishReason": "STOP"}]})
    return chunks


def _detect_dialect(path: str) -> str:
    route = urlsplit(path).path
    if "/messages" in route:
        return "anthropic"
    if "generateContent" in route or "streamGenerateContent" in route or "/gemini" in route:
        return "gemini"
    return "openai"


def _read_http_request(conn: socket.socket) -> tuple[str, str, dict[str, str], bytes] | None:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > 1_048_576:
            raise ValueError("HTTP request header exceeded 1 MiB")
    head_end = buf.index(b"\r\n\r\n")
    head_lines = buf[:head_end].decode("latin1").split("\r\n")
    parts = head_lines[0].split(" ", 2)
    if len(parts) < 2:
        raise ValueError(f"malformed HTTP request line: {head_lines[0]!r}")
    method, path = parts[0], parts[1]
    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    body = bytearray(buf[head_end + 4 :])
    content_len = int(headers.get("content-length", "0"))
    while len(body) < content_len:
        chunk = conn.recv(min(4096, content_len - len(body)))
        if not chunk:
            break
        body.extend(chunk)
    return method, path, headers, bytes(body[:content_len])


class StreamingLlmTlsServer:
    """Local TLS 1.3 simulated LLM server speaking OpenAI, Anthropic, and Gemini SSE/NDJSON."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        cert_path=None,
        key_path=None,
        hosts: tuple[str, ...] = ("model.rustic.test", "localhost", "127.0.0.1"),
        tokens: list[str] | None = None,
        tool_calls: list[dict] | None = None,
        responder=None,
        chunk_delay_s: float = 0.01,
    ):
        self.host = host
        self.requested_port = port
        self.port = port
        self.hosts = hosts
        self.default_tokens = list(tokens) if tokens is not None else ["Hello ", "from ", "RusticOS ", "sim."]
        self.default_tool_calls = list(tool_calls) if tool_calls is not None else None
        self.responder = responder
        self.chunk_delay_s = chunk_delay_s

        self._temp_dir: tempfile.TemporaryDirectory | None = None
        self.cert_files: dict[str, Path] = {}
        if cert_path is not None and key_path is not None:
            self.cert_path = Path(cert_path)
            self.key_path = Path(key_path)
            self.ca_pem_path: Path | None = None
            self.ca_der_path: Path | None = None
        else:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="rustic-llm-sim-")
            self.cert_files = generate_ephemeral_cert(Path(self._temp_dir.name), hosts=self.hosts)
            self.cert_path = self.cert_files["leaf_pem"]
            self.key_path = self.cert_files["leaf_key"]
            self.ca_pem_path = self.cert_files["ca_pem"]
            self.ca_der_path = self.cert_files["ca_der"]

        self._lock = threading.Lock()
        self.requests: list[dict] = []
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._ssl_ctx: ssl.SSLContext | None = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    def start(self) -> int:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        self._ssl_ctx = ctx

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.requested_port))
        sock.listen(16)
        sock.settimeout(0.2)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve_loop, name="llm-sim-tls", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                raw_conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._handle_conn, args=(raw_conn,), daemon=True)
            worker.start()

    def _handle_conn(self, raw_conn: socket.socket) -> None:
        assert self._ssl_ctx is not None
        try:
            raw_conn.settimeout(10.0)
            with self._ssl_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                parsed = _read_http_request(tls_conn)
                if parsed is None:
                    return
                method, path, headers, body = parsed
                try:
                    body_json = json.loads(body.decode("utf-8")) if body else None
                except (UnicodeDecodeError, json.JSONDecodeError):
                    body_json = None
                req_record = {
                    "method": method,
                    "path": path,
                    "headers": headers,
                    "body": body.decode("utf-8", errors="replace"),
                    "json": body_json,
                }
                with self._lock:
                    self.requests.append(req_record)
                content_type, chunks = self._build_response(req_record)
                header_bytes = (
                    "HTTP/1.1 200 OK\r\n"
                    f"Content-Type: {content_type}\r\n"
                    "Cache-Control: no-cache\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                tls_conn.sendall(header_bytes)
                for chunk in chunks:
                    tls_conn.sendall(chunk)
                    if self.chunk_delay_s > 0:
                        time.sleep(self.chunk_delay_s)
        except OSError:
            pass
        finally:
            try:
                raw_conn.close()
            except OSError:
                pass

    def _build_response(self, req_record: dict) -> tuple[str, list[bytes]]:
        if self.responder is not None:
            return self.responder(req_record)
        path = req_record["path"]
        dialect = _detect_dialect(path)
        query = parse_qs(urlsplit(path).query)
        ndjson = query.get("alt", [""])[0] == "ndjson"
        if dialect == "anthropic":
            return (
                "text/event-stream; charset=utf-8",
                format_anthropic_sse(self.default_tokens, tool_calls=self.default_tool_calls),
            )
        if dialect == "gemini":
            ctype = "application/x-ndjson; charset=utf-8" if ndjson else "text/event-stream; charset=utf-8"
            return (
                ctype,
                format_gemini_sse(self.default_tokens, tool_calls=self.default_tool_calls, ndjson=ndjson),
            )
        return (
            "text/event-stream; charset=utf-8",
            format_openai_sse(self.default_tokens, tool_calls=self.default_tool_calls),
        )
