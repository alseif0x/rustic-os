# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for `tools/rustic_mcp.py` and `tools/boot.py gui --agents`."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))

import boot  # noqa: E402
import rustic_mcp  # noqa: E402
from boot_support import gui_launcher  # noqa: E402


class RusticMcpBridgeTests(unittest.TestCase):
    def test_cli_and_env_target_resolution(self):
        parser = rustic_mcp.build_parser()
        args = parser.parse_args([])
        self.assertEqual(
            rustic_mcp.resolve_target(args, environ={}),
            ("unix", rustic_mcp.DEFAULT_MCP_SOCKET),
        )
        self.assertEqual(
            rustic_mcp.resolve_target(args, environ={"RUSTIC_MCP_SOCKET": "/tmp/env-mcp.sock"}),
            ("unix", "/tmp/env-mcp.sock"),
        )

        sock_args = parser.parse_args(["--socket", "/tmp/cli-mcp.sock"])
        self.assertEqual(
            rustic_mcp.resolve_target(sock_args, environ={"RUSTIC_MCP_SOCKET": "/tmp/env.sock"}),
            ("unix", "/tmp/cli-mcp.sock"),
        )

        tcp_args = parser.parse_args(["--tcp", "127.0.0.1:4099"])
        self.assertEqual(
            rustic_mcp.resolve_target(tcp_args, environ={}),
            ("tcp", ("127.0.0.1", 4099)),
        )

        ipv6_args = parser.parse_args(["--tcp", "[::1]:4100"])
        self.assertEqual(
            rustic_mcp.resolve_target(ipv6_args, environ={}),
            ("tcp", ("::1", 4100)),
        )

        with self.assertRaises(ValueError):
            rustic_mcp.parse_tcp_endpoint("no-port")
        with self.assertRaises(ValueError):
            rustic_mcp.parse_tcp_endpoint("127.0.0.1:99999")

    def test_stdio_to_unix_socket_jsonrpc_framing_and_fragmented_delivery(self):
        with tempfile.TemporaryDirectory(prefix="rustic-mcp-test-") as tmp:
            sock_path = Path(tmp) / "mcp.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(1)

            received = []

            def server_loop():
                conn, _ = srv.accept()
                try:
                    reader = conn.makefile("rb")
                    for raw_line in reader:
                        msg = json.loads(raw_line.decode("utf-8"))
                        received.append(msg)
                        reply = {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"echo": msg["method"], "n": len(received)},
                        }
                        encoded = (json.dumps(reply) + "\n").encode("utf-8")
                        # Deliver in two split chunks to verify line buffering.
                        mid = len(encoded) // 2
                        conn.sendall(encoded[:mid])
                        conn.sendall(encoded[mid:])
                finally:
                    conn.close()
                    srv.close()

            t = threading.Thread(target=server_loop, daemon=True)
            t.start()

            req1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            req2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            stdin_payload = f"{req1}\r\n\n{req2}\n".encode("utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "rustic_mcp.py"),
                    "--socket",
                    str(sock_path),
                    "--connect-timeout",
                    "2.0",
                ],
                input=stdin_payload,
                capture_output=True,
                timeout=10.0,
                check=False,
            )
            t.join(timeout=5.0)

            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            lines = [
                json.loads(line)
                for line in proc.stdout.decode("utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["id"], 1)
            self.assertEqual(lines[0]["result"], {"echo": "initialize", "n": 1})
            self.assertEqual(lines[1]["id"], 2)
            self.assertEqual(lines[1]["result"], {"echo": "tools/list", "n": 2})

    def test_stdio_to_tcp_bridge_round_trip(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        def server_loop():
            conn, _ = srv.accept()
            try:
                reader = conn.makefile("rb")
                for raw in reader:
                    msg = json.loads(raw.decode("utf-8"))
                    reply = {"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": True}}
                    conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
            finally:
                conn.close()
                srv.close()

        t = threading.Thread(target=server_loop, daemon=True)
        t.start()

        payload = (json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}) + "\n").encode("utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "rustic_mcp.py"),
                "--tcp",
                f"127.0.0.1:{port}",
                "--connect-timeout",
                "2.0",
            ],
            input=payload,
            capture_output=True,
            timeout=10.0,
            check=False,
        )
        t.join(timeout=5.0)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        out = json.loads(proc.stdout.decode("utf-8").strip())
        self.assertEqual(out, {"jsonrpc": "2.0", "id": 7, "result": {"ok": True}})

    def test_unavailable_socket_reports_clean_error_and_nonzero_exit(self):
        with tempfile.TemporaryDirectory(prefix="rustic-mcp-missing-") as tmp:
            missing = Path(tmp) / "does-not-exist.sock"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "rustic_mcp.py"),
                    "--socket",
                    str(missing),
                    "--connect-timeout",
                    "0.15",
                ],
                input=b"",
                capture_output=True,
                timeout=5.0,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            stderr = proc.stderr.decode("utf-8", "replace")
            self.assertIn("unable to connect", stderr)
            self.assertIn("boot.py gui --agents", stderr)

    def test_scope_flag_injects_requested_scope_into_initialize_only(self):
        parser = rustic_mcp.build_parser()
        self.assertIsNone(rustic_mcp.resolve_scope(parser.parse_args([]), environ={}))
        self.assertEqual(
            rustic_mcp.resolve_scope(
                parser.parse_args([]), environ={"RUSTIC_MCP_SCOPE": "/work/tienda"}
            ),
            "/work/tienda",
        )
        self.assertEqual(
            rustic_mcp.resolve_scope(
                parser.parse_args(["--scope", "/work/app"]),
                environ={"RUSTIC_MCP_SCOPE": "/work/tienda"},
            ),
            "/work/app",
        )

        init_frame = (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "clientInfo": {"name": "claude-code", "version": "2.1"},
                        "capabilities": {},
                    },
                }
            )
            + "\n"
        ).encode("utf-8")
        injected = rustic_mcp.maybe_inject_initialize_scope(init_frame, "/work/tienda")
        parsed = json.loads(injected.decode("utf-8"))
        self.assertEqual(
            parsed["params"]["_meta"]["io.rusticos/requestedScope"], "/work/tienda"
        )
        # MCP 2026-07-28 `server/discover` (used by Claude Code 2.1+) preserves existing `_meta`
        # keys while injecting `io.rusticos/requestedScope`.
        discover_frame = (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "server-discover-probe-1",
                    "method": "server/discover",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientInfo": {
                                "name": "claude-code",
                                "version": "2.1.358",
                            },
                        }
                    },
                }
            )
            + "\n"
        ).encode("utf-8")
        injected_disc = rustic_mcp.maybe_inject_initialize_scope(discover_frame, "/work/tienda")
        parsed_disc = json.loads(injected_disc.decode("utf-8"))
        self.assertEqual(
            parsed_disc["params"]["_meta"]["io.rusticos/requestedScope"], "/work/tienda"
        )
        self.assertEqual(
            parsed_disc["params"]["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
            "claude-code",
        )
        # Non-handshake frames are passed through untouched.
        ping_frame = b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
        self.assertEqual(
            rustic_mcp.maybe_inject_initialize_scope(ping_frame, "/work/tienda"),
            ping_frame,
        )


class BootGuiAgentsCliTests(unittest.TestCase):
    def test_boot_parser_supports_gui_agents_and_mcp_socket(self):
        parser = boot.build_parser()
        default_gui = parser.parse_args(["gui"])
        self.assertEqual(default_gui.action, "gui")
        self.assertFalse(default_gui.agents)
        self.assertIsNone(default_gui.mcp_socket)

        agents_gui = parser.parse_args(["gui", "--agents"])
        self.assertTrue(agents_gui.agents)
        self.assertIsNone(agents_gui.mcp_socket)

        custom_gui = parser.parse_args(
            ["gui", "--agents", "--mcp-socket", "/tmp/custom-agent-mcp.sock"]
        )
        self.assertTrue(custom_gui.agents)
        self.assertEqual(custom_gui.mcp_socket, "/tmp/custom-agent-mcp.sock")

    def test_resolve_agents_config_uses_512_mib_disk_and_mcp_virtio_args(self):
        plain = gui_launcher.resolve_agents_config(agents=False, mcp_socket=None)
        self.assertFalse(plain["enabled"])
        self.assertEqual(plain["disk_size_mib"], gui_launcher.DISK_SIZE_MIB)
        self.assertIsNone(plain["mcp_socket"])
        self.assertEqual(plain["mcp_qemu_args"], [])

        enabled = gui_launcher.resolve_agents_config(
            agents=True, mcp_socket="/tmp/test-rustic-agents.sock"
        )
        self.assertTrue(enabled["enabled"])
        self.assertEqual(enabled["disk_size_mib"], 512)
        self.assertEqual(enabled["mcp_socket"], Path("/tmp/test-rustic-agents.sock").resolve())
        joined = " ".join(enabled["mcp_qemu_args"])
        self.assertIn("socket,id=mcp0", joined)
        self.assertIn("virtio-serial-pci,max_ports=1,addr=0x8", joined)

    def test_prepare_gui_disk_forwards_512_mib_size_to_mkfs(self):
        with tempfile.TemporaryDirectory(prefix="rustic-gui-disk-") as tmp:
            root = Path(tmp)
            dummy_elf = root / "dummy.elf"
            dummy_elf.write_bytes(b"\x7fELF")
            ca_der = root / "ca.der"
            ca_der.write_bytes(b"\x30\x00")
            calls = []

            def fake_run(cmd, check=False, **_kwargs):
                calls.append(cmd)
                return mock.MagicMock(returncode=0)

            with mock.patch.object(gui_launcher.subprocess, "run", side_effect=fake_run):
                gui_launcher.prepare_gui_disk(
                    root / "agents.raw",
                    root / "rustic-mkfs",
                    dummy_elf,
                    dummy_elf,
                    dummy_elf,
                    ca_der,
                    1_700_000_000,
                    root / "stage",
                    disk_size_mib=gui_launcher.AGENTS_DISK_SIZE_MIB,
                )

            self.assertEqual(len(calls), 2)
            self.assertIn("format", calls[0])
            self.assertIn("--size-mib", calls[0])
            size_idx = calls[0].index("--size-mib")
            self.assertEqual(calls[0][size_idx + 1], "512")


if __name__ == "__main__":
    unittest.main()
