#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Minimal host MCP stdio bridge for RusticOS VMs (`tools/rustic_mcp.py`).

Bridges newline-delimited JSON-RPC 2.0 MCP frames between `stdin`/`stdout` and a
RusticOS VM's MCP endpoint exposed over a Unix domain socket (`--socket` /
`RUSTIC_MCP_SOCKET`, matching `python3 tools/boot.py gui --agents`) or TCP
(`--tcp HOST:PORT`).

Uses Python 3 standard library modules only.
"""
import argparse
import errno
import json
import os
import selectors
import signal
import socket
import sys
import time

DEFAULT_MCP_SOCKET = "/tmp/rusticos-mcp.sock"
ENV_MCP_SOCKET = "RUSTIC_MCP_SOCKET"
ENV_MCP_SCOPE = "RUSTIC_MCP_SCOPE"
DEFAULT_CONNECT_TIMEOUT = 5.0
MAX_FRAME_BYTES = 1024 * 1024


def parse_tcp_endpoint(raw):
    """Parse `HOST:PORT` or `[IPV6]:PORT` into `(host, port)`."""
    text = raw.strip()
    if not text:
        raise ValueError("TCP endpoint must not be empty")
    if text.startswith("["):
        end = text.find("]")
        if end == -1 or end + 1 >= len(text) or text[end + 1] != ":":
            raise ValueError(f"invalid IPv6 TCP endpoint: {raw!r}")
        host = text[1:end]
        port_text = text[end + 2 :]
    else:
        if ":" not in text:
            raise ValueError(f"expected HOST:PORT, got {raw!r}")
        host, port_text = text.rsplit(":", 1)
    host = host.strip()
    if not host:
        raise ValueError(f"missing host in TCP endpoint: {raw!r}")
    try:
        port = int(port_text)
    except ValueError as err:
        raise ValueError(f"invalid port in TCP endpoint: {raw!r}") from err
    if not 1 <= port <= 65535:
        raise ValueError(f"TCP port out of range (1..65535): {port}")
    return host, port


def build_parser():
    """Construct the CLI argument parser for `rustic_mcp.py`."""
    parser = argparse.ArgumentParser(
        description=(
            "Bridge newline-delimited JSON-RPC MCP traffic on stdin/stdout to a "
            "running RusticOS VM MCP socket (`tools/boot.py gui --agents`)."
        )
    )
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        "--socket",
        default=None,
        help=(
            f"Unix domain socket path exposed by QEMU "
            f"(default: ${ENV_MCP_SOCKET} or {DEFAULT_MCP_SOCKET})"
        ),
    )
    target.add_argument(
        "--tcp",
        default=None,
        help="TCP host:port endpoint instead of a Unix domain socket",
    )
    parser.add_argument(
        "--scope",
        default=None,
        help=(
            f"Optional folder scope to inject into MCP initialize / server/discover "
            f"`_meta[\"io.rusticos/requestedScope\"]` for automatic compositor Trusted System "
            f"Prompt pairing (default: ${ENV_MCP_SCOPE})"
        ),
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=DEFAULT_CONNECT_TIMEOUT,
        help=f"seconds to wait for the VM socket to accept connections (default: {DEFAULT_CONNECT_TIMEOUT})",
    )
    return parser


def resolve_target(args, environ=None):
    """Resolve CLI/environment args into `('unix', path)` or `('tcp', (host, port))`."""
    env = os.environ if environ is None else environ
    if args.tcp is not None:
        return ("tcp", parse_tcp_endpoint(args.tcp))
    sock_path = args.socket or env.get(ENV_MCP_SOCKET) or DEFAULT_MCP_SOCKET
    return ("unix", sock_path)


def resolve_scope(args, environ=None):
    """Resolve optional workspace pairing scope from CLI `--scope` or `$RUSTIC_MCP_SCOPE`."""
    env = os.environ if environ is None else environ
    raw = args.scope if getattr(args, "scope", None) is not None else env.get(ENV_MCP_SCOPE)
    if raw is None:
        return None
    scope = raw.strip()
    return scope or None


def maybe_inject_initialize_scope(frame, scope):
    """Inject `_meta["io.rusticos/requestedScope"]` into MCP `initialize` / `server/discover` frames."""
    if not scope:
        return frame
    try:
        obj = json.loads(frame.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return frame
    if not isinstance(obj, dict) or obj.get("method") not in ("initialize", "server/discover"):
        return frame
    params = obj.get("params")
    if params is None:
        params = {}
        obj["params"] = params
    if not isinstance(params, dict):
        return frame
    if params.get("requestedScope"):
        return frame
    meta = params.get("_meta")
    if meta is None:
        meta = {}
        params["_meta"] = meta
    if not isinstance(meta, dict) or meta.get("io.rusticos/requestedScope"):
        return frame
    meta["io.rusticos/requestedScope"] = scope
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")


def connect_endpoint(kind, target, timeout=DEFAULT_CONNECT_TIMEOUT):
    """Connect to the target Unix domain or TCP socket with bounded retry."""
    deadline = time.monotonic() + max(timeout, 0.05)
    last_err = None
    while True:
        sock = None
        try:
            if kind == "unix":
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(max(0.1, min(1.0, deadline - time.monotonic())))
                sock.connect(target)
                return sock
            if kind == "tcp":
                host, port = target
                remaining = max(0.1, deadline - time.monotonic())
                return socket.create_connection((host, port), timeout=remaining)
            raise ValueError(f"unsupported transport kind: {kind!r}")
        except OSError as err:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            last_err = err
            retryable = err.errno in (
                errno.ENOENT,
                errno.ECONNREFUSED,
                errno.EAGAIN,
                errno.EINTR,
            ) or isinstance(err, TimeoutError)
            if not retryable or time.monotonic() >= deadline:
                raise ConnectionError(
                    format_connect_error(kind, target, last_err)
                ) from last_err
            time.sleep(0.05)


def format_connect_error(kind, target, err):
    """Return an actionable diagnostic when the RusticOS VM MCP socket is unavailable."""
    if kind == "unix":
        return (
            f"rustic_mcp: unable to connect to RusticOS VM MCP socket {target!r} ({err}). "
            "Start the VM with `python3 tools/boot.py gui --agents` or pass `--socket PATH`."
        )
    host, port = target
    return (
        f"rustic_mcp: unable to connect to RusticOS VM MCP endpoint {host}:{port} ({err})."
    )


def _write_all_fd(fd, data):
    """Write every byte in `data` to blocking file descriptor `fd`."""
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
        except InterruptedError:
            continue
        if n <= 0:
            raise BrokenPipeError("short write on stdout")
        written += n


def _extract_framed_lines(buffer):
    """Split complete newline-delimited frames from `buffer`, stripping CR and blank lines."""
    frames = []
    while True:
        nl = buffer.find(b"\n")
        if nl == -1:
            break
        raw_line = bytes(buffer[:nl]).rstrip(b"\r")
        del buffer[: nl + 1]
        if raw_line.strip():
            frames.append(raw_line + b"\n")
    return frames


def bridge_streams(in_fd, out_fd, sock, *, stop_flag=None, scope=None):
    """Full-duplex newline-delimited JSON-RPC bridge between `(in_fd, out_fd)` and `sock`.

    Cleanly half-closes the socket write side when `in_fd` reaches EOF so any in-flight
    VM response drains to `out_fd` before returning `0`.
    """
    sel = selectors.DefaultSelector()
    sock.setblocking(False)
    sel.register(in_fd, selectors.EVENT_READ, "stdin")
    sel.register(sock, selectors.EVENT_READ, "sock")

    stdin_open = True
    sock_open = True
    stdin_buf = bytearray()
    sock_buf = bytearray()
    pending_to_sock = bytearray()

    def flush_to_sock():
        while pending_to_sock:
            try:
                sent = sock.send(pending_to_sock)
            except BlockingIOError:
                return False
            except InterruptedError:
                continue
            if sent <= 0:
                raise BrokenPipeError("VM socket closed while sending")
            del pending_to_sock[:sent]
        return True

    try:
        while sock_open and (stop_flag is None or not stop_flag()):
            # Update selector mask on `sock` depending on whether outbound data is queued.
            want_events = selectors.EVENT_READ
            if pending_to_sock:
                want_events |= selectors.EVENT_WRITE
            sel.modify(sock, want_events, "sock")

            try:
                events = sel.select(timeout=0.1)
            except InterruptedError:
                continue

            for key, mask in events:
                if key.data == "stdin":
                    try:
                        chunk = os.read(in_fd, 4096)
                    except InterruptedError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        stdin_open = False
                        sel.unregister(in_fd)
                        trailing = bytes(stdin_buf).rstrip(b"\r")
                        stdin_buf.clear()
                        if trailing.strip():
                            pending_to_sock.extend(
                                maybe_inject_initialize_scope(trailing + b"\n", scope)
                            )
                        if not pending_to_sock:
                            try:
                                sock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                        continue
                    stdin_buf.extend(chunk)
                    if len(stdin_buf) > MAX_FRAME_BYTES:
                        raise ValueError("stdin JSON-RPC frame exceeded 1 MiB limit")
                    for frame in _extract_framed_lines(stdin_buf):
                        pending_to_sock.extend(maybe_inject_initialize_scope(frame, scope))
                    if pending_to_sock and flush_to_sock() and not stdin_open:
                        try:
                            sock.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                elif key.data == "sock":
                    if mask & selectors.EVENT_WRITE:
                        try:
                            drained = flush_to_sock()
                        except (BrokenPipeError, ConnectionError, OSError):
                            sock_open = False
                            break
                        if drained and not stdin_open:
                            try:
                                sock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                    if mask & selectors.EVENT_READ:
                        try:
                            chunk = sock.recv(4096)
                        except BlockingIOError:
                            continue
                        except InterruptedError:
                            continue
                        except OSError:
                            chunk = b""
                        if not chunk:
                            sock_open = False
                            trailing = bytes(sock_buf).rstrip(b"\r")
                            sock_buf.clear()
                            if trailing.strip():
                                _write_all_fd(out_fd, trailing + b"\n")
                            break
                        sock_buf.extend(chunk)
                        if len(sock_buf) > MAX_FRAME_BYTES:
                            raise ValueError("VM JSON-RPC frame exceeded 1 MiB limit")
                        for frame in _extract_framed_lines(sock_buf):
                            _write_all_fd(out_fd, frame)
    finally:
        sel.close()
    return 0


def main(argv=None):
    """CLI entrypoint for `tools/rustic_mcp.py`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.connect_timeout <= 0:
        parser.error("--connect-timeout must be positive")
    try:
        kind, target = resolve_target(args)
    except ValueError as err:
        sys.stderr.write(f"rustic_mcp: {err}\n")
        return 2

    stopped = False

    def _on_signal(_signum, _frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    try:
        sock = connect_endpoint(kind, target, timeout=args.connect_timeout)
    except ConnectionError as err:
        sys.stderr.write(f"{err}\n")
        return 2

    scope = resolve_scope(args)
    try:
        return bridge_streams(
            sys.stdin.fileno(),
            sys.stdout.fileno(),
            sock,
            stop_flag=lambda: stopped,
            scope=scope,
        )
    except (BrokenPipeError, ConnectionResetError):
        return 0
    except Exception as err:
        sys.stderr.write(f"rustic_mcp: bridge error: {err}\n")
        return 1
    finally:
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
