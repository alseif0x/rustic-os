# SPDX-License-Identifier: Apache-2.0
"""Host tests for M3.2 `mode=rbus` evidence, host oracle, and dual-operator socket runner."""
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import textwrap
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boot_support.image import IMAGE_MODES
from boot_support.rbus_evidence import (
    FORBIDDEN_MCP_TOOLS,
    REQUIRED_AUDIT_OUTCOMES,
    REQUIRED_MCP_TOOLS,
    REQUIRED_SERVICES,
    SUPPORTED_DISCOVER_VERSIONS,
    verified,
    verify_mcp_evidence,
)
from boot_support import rbus_runner
from boot_support.scenarios import EXPECTED, MODES, reached, records


def sample_rbus_serial():
    return "\n".join(
        [
            "RusticOS v2 shell",
            "Type 'help' for commands.",
            "rustic> ps",
            "PID  STATE    PREEMPT  PROGRAM",
            "1    blocked  0        supervisor",
            "2    blocked  0        virtio-blk-drv",
            "3    blocked  0        vfs-srv",
            "4    blocked  0        rbus-broker",
            "5    blocked  0        virtio-vsock-drv",
            "6    blocked  0        mcp-adapter",
            "7    running  0        shell",
            "rustic> rbus list",
            "vfs",
            "snap",
            "audit",
            "approval",
            "rustic> grant mcp /work/alpha read,write,snapshot ttl=60000 snap=agent-base",
            "grant 1 issued subject=pid:6 scope=/work/alpha actions=read,write,snapshot ttl=60000 snap=agent-base",
            'rustic> rbus write /work/alpha/doc.txt "human override"',
            "wrote /work/alpha/doc.txt new_version=3 audit_seq=8",
            "rustic> cat /work/alpha/doc.txt",
            "human override",
            "rustic> revoke mcp",
            "revoked subject mcp (pid=6, grants=1)",
            "rustic> grant mcp /work/alpha read,write ttl=60000 confirm=required",
            "grant 2 issued subject=pid:6 scope=/work/alpha actions=read,write ttl=60000",
            "rustic> approvals",
            "1    6     pending   vfs.write        /work/alpha/doc.txt",
            "rustic> approve 1",
            "approval 1 approved",
            "rustic> cat /work/alpha/doc.txt",
            "approved agent edit",
            "rustic> deny 2",
            "approval 2 denied",
            "rustic> revoke mcp",
            "revoked subject mcp (pid=6, grants=1)",
            "rustic> audit 32",
            "#1 tick=100 pid=7 grant=1 authority.grant_issue /work/alpha outcome=allowed subject_pid=6",
            "#2 tick=105 pid=6 grant=1 vfs.read /work/alpha/doc.txt outcome=allowed ok",
            "#3 tick=106 pid=6 grant=1 vfs.write /work/alpha/doc.txt outcome=allowed ok",
            "#4 tick=107 pid=6 grant=- vfs.read /work/beta/secret.txt outcome=denied denied",
            "#5 tick=110 pid=6 grant=1 vfs.write /work/alpha/doc.txt outcome=conflict expected_version_mismatch",
            "#6 tick=115 pid=6 grant=- vfs.read /work/alpha/doc.txt outcome=revoked revoked",
            "#7 tick=120 pid=6 grant=- vfs.write /work/alpha/doc.txt outcome=confirmation_required approval_id=1",
            "rustic> snap diff agent-base",
            "M file /work/alpha/doc.txt",
            "rustic> snap rollback agent-base",
            "rolled back to snapshot 'agent-base'",
            "rustic> cat /work/alpha/doc.txt",
            "initial alpha content",
            "rustic> exit",
            "shutting down...",
            "RUSTIC SHELL stopped=1 reclaimed=1 free_before=60000 free_after=60000",
            "RUSTIC SUCCESS component=boot build=abc",
        ]
    )


def sample_mcp_checks():
    return {
        "discover_ok": True,
        "supported_versions": list(SUPPORTED_DISCOVER_VERSIONS),
        "initialize_ok": True,
        "protocol_version": "2025-11-25",
        "server_name": "rusticos-mcp",
        "tools_listed": list(REQUIRED_MCP_TOOLS),
        "session_info_ok": True,
        "read_alpha_ok": True,
        "read_alpha_version": 1,
        "write_alpha_ok": True,
        "write_alpha_new_version": 2,
        "idempotent_retry_ok": True,
        "idempotent_retry_new_version": 2,
        "beta_denied": True,
        "traversal_denied": True,
        "stale_conflict": True,
        "post_revoke_revoked": True,
        "approval_required": True,
        "approval_listed": True,
        "approval_approved": True,
        "approved_write_ok": True,
        "approval_single_use": True,
        "approval_denied": True,
    }


def make_fake_mkfs(
    directory,
    *,
    fsck_fail=False,
    alpha_bytes=rbus_runner.ALPHA_INITIAL_BYTES,
    beta_bytes=rbus_runner.BETA_INITIAL_BYTES,
):
    script = Path(directory) / "fake-rustic-mkfs"
    script.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import sys
            cmd = sys.argv[1]
            if cmd == "fsck":
                if {fsck_fail!r}:
                    sys.stderr.write("fsck error\\n")
                    sys.exit(1)
                sys.exit(0)
            if cmd == "cat":
                path = sys.argv[3]
                if path == {rbus_runner.ALPHA_GUEST_PATH!r}:
                    sys.stdout.buffer.write({alpha_bytes!r})
                    sys.exit(0)
                if path == {rbus_runner.BETA_GUEST_PATH!r}:
                    sys.stdout.buffer.write({beta_bytes!r})
                    sys.exit(0)
                sys.exit(1)
            sys.exit(2)
            """
        )
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


class RbusEvidenceAndRunnerTests(unittest.TestCase):
    def test_rbus_registered_in_modes_expected_and_image_modes(self):
        self.assertIn("rbus", MODES)
        self.assertIn("rbus", IMAGE_MODES)
        self.assertEqual(EXPECTED["rbus"], "success")
        self.assertEqual(rbus_runner.SMP_CPUS, 2)

    def test_rbus_evidence_accepts_valid_transcript_and_rejects_tampering(self):
        good = sample_rbus_serial()
        self.assertTrue(verified(good, records))
        self.assertTrue(reached("rbus", good))

        mutations = [
            ("RusticOS v2 shell", "Other shell"),
            ("virtio-vsock-drv", "missing-vsock"),
            ("rbus-broker", "missing-broker"),
            ("mcp-adapter", "missing-mcp"),
            ("\nvfs\n", "\nmissing\n"),
            ("\nsnap\n", "\nmissing\n"),
            ("\naudit\n", "\nmissing\n"),
            ("\napproval\n", "\nmissing\n"),
            ("grant 1 issued", "grant failed"),
            ("new_version=3", "new_version=2"),
            ("\nhuman override\n", "\nagent edit 1\n"),
            ("revoked subject mcp", "kept subject mcp"),
            ("approval 1 approved", "approval failed"),
            ("\napproved agent edit\n", "\nhuman override\n"),
            ("approval 2 denied", "deny failed"),
            ("outcome=denied", "outcome=other"),
            ("outcome=conflict", "outcome=other"),
            ("outcome=revoked", "outcome=other"),
            ("outcome=confirmation_required", "outcome=other"),
            ("M file /work/alpha/doc.txt", "(no differences)"),
            ("rolled back to snapshot 'agent-base'", "rollback skipped"),
            ("\ninitial alpha content\n", "\nhuman override\n"),
            ("reclaimed=1", "reclaimed=0"),
            ("free_after=60000", "free_after=59999"),
        ]
        for before, after in mutations:
            tampered = good.replace(before, after, 1)
            self.assertFalse(verified(tampered, records), before)
            self.assertFalse(reached("rbus", tampered), before)

        no_allowed = good.replace("outcome=allowed", "outcome=other")
        self.assertFalse(verified(no_allowed, records), "outcome=allowed")
        self.assertFalse(reached("rbus", no_allowed), "outcome=allowed")

        for fatal in ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION vector=14"):
            self.assertFalse(verified(good + "\n" + fatal, records), fatal)

    def test_verify_mcp_evidence_checks_every_assertion(self):
        good = sample_mcp_checks()
        self.assertTrue(verify_mcp_evidence(good))
        self.assertFalse(verify_mcp_evidence(None))

        for key, bad_val in [
            ("discover_ok", False),
            ("supported_versions", ["2024-11-05"]),
            ("initialize_ok", False),
            ("protocol_version", "2024-01-01"),
            ("server_name", "other"),
            ("tools_listed", ["fs_read"]),
            ("tools_listed", list(REQUIRED_MCP_TOOLS) + ["snap.rollback"]),
            ("tools_listed", list(REQUIRED_MCP_TOOLS) + ["vfs.read"]),
            ("tools_listed", list(REQUIRED_MCP_TOOLS) + ["mission_open"]),
            ("session_info_ok", False),
            ("read_alpha_ok", False),
            ("read_alpha_version", 0),
            ("write_alpha_ok", False),
            ("write_alpha_new_version", 1),
            ("idempotent_retry_ok", False),
            ("idempotent_retry_new_version", 3),
            ("beta_denied", False),
            ("traversal_denied", False),
            ("stale_conflict", False),
            ("post_revoke_revoked", False),
            ("approval_required", False),
            ("approval_listed", False),
            ("approval_approved", False),
            ("approved_write_ok", False),
            ("approval_single_use", False),
            ("approval_denied", False),
        ]:
            bad = dict(good)
            bad[key] = bad_val
            self.assertFalse(verify_mcp_evidence(bad), key)

    def test_seed_staging_socket_args_and_host_oracle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sock_args = rbus_runner.virtio_mcp_socket_args(root / "mcp.sock")
            joined = " ".join(sock_args)
            for fragment in (
                "socket,id=mcp0",
                "server=on,wait=off",
                "virtio-serial-pci,max_ports=1,addr=0x8,disable-legacy=on,disable-modern=off,vectors=0",
                "virtconsole,chardev=mcp0",
            ):
                self.assertIn(fragment, joined)

            edit_elf = root / "edit.elf"
            probe_elf = root / "disk-probe.elf"
            edit_elf.write_bytes(b"\x7fELFedit")
            probe_elf.write_bytes(b"\x7fELFprobe")
            staging = root / "stage"
            rbus_runner.stage_rbus_seed_tree(staging, edit_elf, probe_elf)
            self.assertEqual(
                (staging / "work/alpha/doc.txt").read_bytes(),
                rbus_runner.ALPHA_INITIAL_BYTES,
            )
            self.assertEqual(
                (staging / "work/beta/secret.txt").read_bytes(),
                rbus_runner.BETA_INITIAL_BYTES,
            )
            self.assertEqual((staging / "bin/edit.elf").read_bytes(), b"\x7fELFedit")
            self.assertEqual((staging / "bin/disk-probe.elf").read_bytes(), b"\x7fELFprobe")

            disk = root / "disk.raw"
            disk.write_bytes(b"")
            ok_mkfs = make_fake_mkfs(root)
            oracle = rbus_runner.verify_rbus_host_oracle(disk, ok_mkfs)
            self.assertTrue(oracle["fsck_ok"])
            self.assertTrue(oracle["alpha_restored"])
            self.assertTrue(oracle["beta_untouched"])

            for label, kwargs in [
                ("fsck", {"fsck_fail": True}),
                ("alpha", {"alpha_bytes": b"human override"}),
                ("beta", {"beta_bytes": b"tampered"}),
            ]:
                bad_dir = root / label
                bad_dir.mkdir()
                bad_mkfs = make_fake_mkfs(bad_dir, **kwargs)
                with self.assertRaises(RuntimeError, msg=label):
                    rbus_runner.verify_rbus_host_oracle(disk, bad_mkfs)

    def test_dual_operator_mission_over_real_unix_socket_and_pipe_shell(self):
        with tempfile.TemporaryDirectory(prefix="rustic-rbus-test-") as tmp:
            sock_path = Path(tmp) / "mcp.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))
            server.listen(1)

            shell_in_r, shell_in_w = os.pipe()
            shell_out_r, shell_out_w = os.pipe()

            state_lock = threading.Lock()
            state = {
                "alpha": rbus_runner.ALPHA_INITIAL_BYTES.decode("utf-8"),
                "beta": rbus_runner.BETA_INITIAL_BYTES.decode("utf-8"),
                "version": 1,
                "granted": False,
                "revoked": False,
                "confirm_required": False,
                "next_approval_id": 1,
                "approvals": {},
                "snap_alpha": None,
                "idemp": {},
                "audit": [],
            }

            def record_audit(pid, grant, svc, act, res, outcome, detail):
                seq = len(state["audit"]) + 1
                state["audit"].append(
                    f"#{seq} tick={100 + seq} pid={pid} grant={grant} "
                    f"{svc}.{act} {res} outcome={outcome} {detail}"
                )
                return seq

            def mcp_server_thread():
                conn, _ = server.accept()
                try:
                    reader = conn.makefile("r", encoding="utf-8")
                    writer = conn.makefile("w", encoding="utf-8")
                    for raw in reader:
                        msg = json.loads(raw)
                        method = msg["method"]
                        if method == "notifications/initialized":
                            continue
                        req_id = msg["id"]
                        if method == "server/discover":
                            reply = {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "resultType": "complete",
                                    "supportedVersions": list(SUPPORTED_DISCOVER_VERSIONS),
                                    "capabilities": {"tools": {"listChanged": False}},
                                    "_meta": {
                                        "io.modelcontextprotocol/serverInfo": {
                                            "name": "rusticos-mcp",
                                            "version": "0.2.0",
                                        }
                                    },
                                    "instructions": (
                                        "RusticOS isolated mission agent server. All file edits occur "
                                        "inside RusticFS mission branches until human-approved."
                                    ),
                                    "ttlMs": 60000,
                                    "cacheScope": "private",
                                },
                            }
                        elif method == "initialize":
                            req_ver = msg.get("params", {}).get("protocolVersion")
                            neg_ver = req_ver if req_ver in ("2024-11-05", "2025-11-25") else "2025-11-25"
                            reply = {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "protocolVersion": neg_ver,
                                    "capabilities": {"tools": {"listChanged": False}},
                                    "serverInfo": {"name": "rusticos-mcp", "version": "0.2.0"},
                                },
                            }
                        elif method == "tools/list":
                            reply = {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "tools": [
                                        {"name": name, "description": name, "inputSchema": {}}
                                        for name in REQUIRED_MCP_TOOLS
                                    ]
                                },
                            }
                        elif method == "tools/call":
                            name = msg["params"]["name"]
                            args = msg["params"]["arguments"]
                            with state_lock:
                                path = args.get("path", "")
                                act_name = "read" if name == "fs_read" else "write"
                                if name == "session_info":
                                    inner = {
                                        "ok": True,
                                        "audit_seq": 0,
                                        "payload": {
                                            "subject_pid": 6,
                                            "active_grants": 1 if state["granted"] else 0,
                                        },
                                    }
                                    is_err = False
                                elif state["revoked"]:
                                    seq = record_audit(6, "-", "vfs", act_name, path, "revoked", "revoked")
                                    inner = {"ok": False, "error": "revoked", "code": 5, "audit_seq": seq, "payload": None}
                                    is_err = True
                                elif not state["granted"] or not path.startswith("/work/alpha/") or ".." in path:
                                    seq = record_audit(6, "-", "vfs", act_name, path, "denied", "denied")
                                    inner = {"ok": False, "error": "denied", "code": 2, "audit_seq": seq, "payload": None}
                                    is_err = True
                                elif name == "fs_read":
                                    seq = record_audit(6, "1", "vfs", "read", path, "allowed", "ok")
                                    inner = {
                                        "ok": True,
                                        "audit_seq": seq,
                                        "new_version": state["version"],
                                        "payload": {
                                            "path": path,
                                            "content": state["alpha"],
                                            "version": state["version"],
                                        },
                                    }
                                    is_err = False
                                elif name == "fs_write":
                                    key = args.get("idempotency_key")
                                    if state["confirm_required"]:
                                        approved_id = next(
                                            (
                                                aid
                                                for aid, rec in state["approvals"].items()
                                                if rec["state"] == "approved" and rec["path"] == path
                                            ),
                                            None,
                                        )
                                        if approved_id is None:
                                            aid = state["next_approval_id"]
                                            state["next_approval_id"] += 1
                                            state["approvals"][aid] = {
                                                "state": "pending",
                                                "path": path,
                                            }
                                            seq = record_audit(
                                                6,
                                                "-",
                                                "vfs",
                                                "write",
                                                path,
                                                "confirmation_required",
                                                f"approval_id={aid}",
                                            )
                                            inner = {
                                                "ok": False,
                                                "error": "confirmation_required",
                                                "code": 7,
                                                "audit_seq": seq,
                                                "payload": {
                                                    "approval_id": aid,
                                                    "state": "pending",
                                                },
                                            }
                                            is_err = True
                                        else:
                                            state["approvals"][approved_id]["state"] = "consumed"
                                            state["alpha"] = args["content"]
                                            state["version"] += 1
                                            seq = record_audit(6, "2", "vfs", "write", path, "allowed", "ok")
                                            inner = {
                                                "ok": True,
                                                "audit_seq": seq,
                                                "new_version": state["version"],
                                                "payload": {"path": path, "version": state["version"]},
                                            }
                                            is_err = False
                                    elif key in state["idemp"]:
                                        inner = state["idemp"][key]
                                        is_err = False
                                    elif args.get("expected_version") != state["version"]:
                                        seq = record_audit(6, "1", "vfs", "write", path, "conflict", "mismatch")
                                        inner = {
                                            "ok": False,
                                            "error": "conflict",
                                            "code": 6,
                                            "audit_seq": seq,
                                            "new_version": state["version"],
                                            "payload": {
                                                "current_version": state["version"],
                                                "expected_version": args.get("expected_version"),
                                            },
                                        }
                                        is_err = True
                                    else:
                                        state["alpha"] = args["content"]
                                        state["version"] += 1
                                        seq = record_audit(6, "1", "vfs", "write", path, "allowed", "ok")
                                        inner = {
                                            "ok": True,
                                            "audit_seq": seq,
                                            "new_version": state["version"],
                                            "payload": {"path": path, "version": state["version"]},
                                        }
                                        if key is not None:
                                            state["idemp"][key] = inner
                                        is_err = False
                                else:
                                    raise AssertionError(f"unexpected tool {name}")
                            reply = {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "content": [{"type": "text", "text": json.dumps(inner)}],
                                    "isError": is_err,
                                },
                            }
                        else:
                            raise AssertionError(f"unexpected method {method}")
                        writer.write(json.dumps(reply) + "\n")
                        writer.flush()
                finally:
                    conn.close()
                    server.close()

            def shell_server_thread():
                in_file = os.fdopen(shell_in_r, "r", encoding="utf-8")
                out_file = os.fdopen(shell_out_w, "w", encoding="utf-8")
                try:
                    out_file.write("RusticOS v2 shell\nType 'help' for commands.\nrustic> ")
                    out_file.flush()
                    for raw_line in in_file:
                        cmd = raw_line.strip()
                        out_file.write(cmd + "\r\n")
                        with state_lock:
                            if cmd == "ps":
                                out_file.write("\n".join(REQUIRED_SERVICES) + "\n")
                            elif cmd == "rbus list":
                                out_file.write("vfs\nsnap\naudit\napproval\n")
                            elif cmd.startswith("grant mcp ") and "confirm=required" in cmd:
                                state["granted"] = True
                                state["revoked"] = False
                                state["confirm_required"] = True
                                record_audit(7, "2", "authority", "grant_issue", "/work/alpha", "allowed", "ok")
                                out_file.write("grant 2 issued subject=pid:6 scope=/work/alpha actions=read,write ttl=60000\n")
                            elif cmd.startswith("grant mcp "):
                                state["granted"] = True
                                state["revoked"] = False
                                state["confirm_required"] = False
                                state["snap_alpha"] = state["alpha"]
                                record_audit(7, "1", "authority", "grant_issue", "/work/alpha", "allowed", "ok")
                                out_file.write("grant 1 issued subject=pid:6 scope=/work/alpha snap=agent-base\n")
                            elif cmd == "approvals":
                                for aid, rec in sorted(state["approvals"].items()):
                                    out_file.write(f"{aid} 6 {rec['state']} vfs.write {rec['path']}\n")
                            elif cmd.startswith("approve "):
                                aid = int(cmd.split()[1])
                                state["approvals"][aid]["state"] = "approved"
                                out_file.write(f"approval {aid} approved\n")
                            elif cmd.startswith("deny "):
                                aid = int(cmd.split()[1])
                                state["approvals"][aid]["state"] = "denied"
                                out_file.write(f"approval {aid} denied\n")
                            elif cmd.startswith("rbus write /work/alpha/doc.txt "):
                                state["alpha"] = rbus_runner.HUMAN_OVERRIDE_TEXT
                                state["version"] += 1
                                seq = record_audit(7, "-", "vfs", "write", "/work/alpha/doc.txt", "allowed", "ok")
                                out_file.write(f"wrote /work/alpha/doc.txt new_version={state['version']} audit_seq={seq}\n")
                            elif cmd == "cat /work/alpha/doc.txt":
                                text = state["alpha"]
                                out_file.write(text if text.endswith("\n") else text + "\n")
                            elif cmd == "revoke mcp":
                                state["revoked"] = True
                                record_audit(7, "-", "authority", "revoke_subject", "pid:6", "allowed", "revoked=1")
                                out_file.write("revoked subject mcp (pid=6, grants=1)\n")
                            elif cmd in ("audit 20", "audit 32"):
                                out_file.write("\n".join(state["audit"]) + "\n")
                            elif cmd == "snap diff agent-base":
                                out_file.write("M file /work/alpha/doc.txt\n")
                            elif cmd == "snap rollback agent-base":
                                state["alpha"] = state["snap_alpha"]
                                out_file.write("rolled back to snapshot 'agent-base'\n")
                            elif cmd == "exit":
                                out_file.write(
                                    "shutting down...\n"
                                    "RUSTIC SHELL stopped=1 reclaimed=1 free_before=60000 free_after=60000\n"
                                    "RUSTIC SUCCESS component=boot build=abc\n"
                                )
                                out_file.flush()
                                break
                            else:
                                raise AssertionError(f"unexpected shell cmd: {cmd!r}")
                        out_file.write("rustic> ")
                        out_file.flush()
                finally:
                    in_file.close()
                    out_file.close()

            t_mcp = threading.Thread(target=mcp_server_thread, daemon=True)
            t_shell = threading.Thread(target=shell_server_thread, daemon=True)
            t_mcp.start()
            t_shell.start()

            deadline = time.monotonic() + 10.0
            stdin_writer = os.fdopen(shell_in_w, "wb", buffering=0)
            shell = rbus_runner.SerialShellDriver(stdin_writer, shell_out_r, tx_delay=0.001)
            try:
                shell.wait_for(rbus_runner.SHELL_PROMPT, deadline)
                mcp = rbus_runner.McpSocketClient.connect(
                    sock_path, deadline, pump=shell.drain_nonblocking
                )
                checks = rbus_runner.execute_dual_operator_mission(shell, mcp, deadline)
            finally:
                try:
                    stdin_writer.close()
                except OSError:
                    pass
                os.close(shell_out_r)

            t_shell.join(timeout=5.0)
            t_mcp.join(timeout=5.0)

            self.assertTrue(verify_mcp_evidence(checks))
            transcript = shell.transcript()
            self.assertTrue(verified(transcript, records), transcript)
            self.assertTrue(reached("rbus", transcript), transcript)
            for outcome in REQUIRED_AUDIT_OUTCOMES:
                self.assertIn(outcome, transcript)


if __name__ == "__main__":
    unittest.main()
