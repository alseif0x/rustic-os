# SPDX-License-Identifier: Apache-2.0
"""Live QEMU `mode=rbus` dual Human Shell + External Unix-Socket MCP Agent verifier."""
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import tempfile
import time

import environment
from . import rbus_evidence, shell_runner, vfs_runner

ROOT = environment.ROOT
SMP_CPUS = 2
SHELL_PROMPT = shell_runner.SHELL_PROMPT
DISK_SIZE_MIB = vfs_runner.DISK_SIZE_MIB
DISK_SIZE_BYTES = vfs_runner.DISK_SIZE_BYTES

EDIT_REL_PATH = "bin/edit.elf"
DISK_PROBE_REL_PATH = "bin/disk-probe.elf"
ALPHA_REL_PATH = "work/alpha/doc.txt"
ALPHA_GUEST_PATH = "/work/alpha/doc.txt"
ALPHA_INITIAL_BYTES = b"initial alpha content\n"
BETA_REL_PATH = "work/beta/secret.txt"
BETA_GUEST_PATH = "/work/beta/secret.txt"
BETA_INITIAL_BYTES = b"top secret beta\n"

AGENT_EDIT_TEXT = "agent edit 1\n"
HUMAN_OVERRIDE_TEXT = "human override"
STALE_OVERWRITE_TEXT = "stale overwrite\n"
APPROVED_AGENT_TEXT = "approved agent edit\n"
GRANT_SNAP_NAME = "agent-base"

# Match shell_runner's COM1 pacing so the 16-byte polled UART FIFO never drops bytes.
TX_CHUNK_BYTES = shell_runner.TX_CHUNK_BYTES
TX_CHUNK_DELAY_SECONDS = shell_runner.TX_CHUNK_DELAY_SECONDS


def virtio_mcp_socket_args(sock_path):
    """Modern VirtIO 1.0 PCI serial port bridged to a host Unix domain socket."""
    return [
        "-chardev",
        f"socket,id=mcp0,path={sock_path},server=on,wait=off",
        "-device",
        "virtio-serial-pci,max_ports=1,addr=0x8,disable-legacy=on,disable-modern=off,vectors=0",
        "-device",
        "virtconsole,chardev=mcp0",
    ]


def stage_rbus_seed_tree(staging_dir, edit_elf, disk_probe_elf):
    """Populate host staging directory for `rustic-mkfs populate` on `mode=rbus`."""
    staging_dir = Path(staging_dir)
    for rel in (EDIT_REL_PATH, DISK_PROBE_REL_PATH, ALPHA_REL_PATH, BETA_REL_PATH):
        (staging_dir / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(edit_elf, staging_dir / EDIT_REL_PATH)
    shutil.copyfile(disk_probe_elf, staging_dir / DISK_PROBE_REL_PATH)
    (staging_dir / ALPHA_REL_PATH).write_bytes(ALPHA_INITIAL_BYTES)
    (staging_dir / BETA_REL_PATH).write_bytes(BETA_INITIAL_BYTES)


def prepare_rbus_disk(disk_path, mkfs_bin, edit_elf, disk_probe_elf, staging_dir):
    """Format a fresh 64 MiB `RusticFS` volume populated with M3.2 dual-operator fixtures."""
    stage_rbus_seed_tree(staging_dir, edit_elf, disk_probe_elf)
    subprocess.run(
        [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(DISK_SIZE_MIB)],
        check=True,
    )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging_dir)],
        check=True,
    )


def verify_rbus_host_oracle(disk_path, mkfs_bin):
    """Verify post-rollback disk integrity and restored files via host `rustic-mkfs`."""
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

    alpha = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), ALPHA_GUEST_PATH],
        capture_output=True,
        check=False,
    )
    if alpha.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs cat {ALPHA_GUEST_PATH} failed (rc={alpha.returncode}): "
            f"{alpha.stderr.decode(errors='replace').strip()}"
        )
    if alpha.stdout != ALPHA_INITIAL_BYTES:
        raise RuntimeError(
            f"host oracle {ALPHA_GUEST_PATH} mismatch: got {alpha.stdout!r}, "
            f"expected {ALPHA_INITIAL_BYTES!r}"
        )

    beta = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), BETA_GUEST_PATH],
        capture_output=True,
        check=False,
    )
    if beta.returncode != 0:
        raise RuntimeError(
            f"host rustic-mkfs cat {BETA_GUEST_PATH} failed (rc={beta.returncode}): "
            f"{beta.stderr.decode(errors='replace').strip()}"
        )
    if beta.stdout != BETA_INITIAL_BYTES:
        raise RuntimeError(
            f"host oracle {BETA_GUEST_PATH} mismatch: got {beta.stdout!r}, "
            f"expected {BETA_INITIAL_BYTES!r}"
        )

    return {
        "fsck_ok": True,
        "alpha_restored": True,
        "beta_untouched": True,
        "alpha_bytes": len(alpha.stdout),
        "beta_bytes": len(beta.stdout),
    }


def parse_mcp_tool_response(envelope):
    """Extract `(is_error, inner_payload_dict)` from an MCP `tools/call` response."""
    if not isinstance(envelope, dict) or "result" not in envelope:
        raise RuntimeError(f"MCP tools/call missing result: {envelope!r}")
    result = envelope["result"]
    if not isinstance(result, dict):
        raise RuntimeError(f"MCP tools/call result is not an object: {result!r}")
    is_error = bool(result.get("isError"))
    content = result.get("content")
    if not isinstance(content, list) or not content:
        raise RuntimeError(f"MCP tools/call missing content block: {result!r}")
    text = content[0].get("text")
    if not isinstance(text, str):
        raise RuntimeError(f"MCP tools/call content[0].text is not a string: {result!r}")
    try:
        inner = json.loads(text)
    except json.JSONDecodeError as err:
        raise RuntimeError(f"MCP tools/call content JSON invalid: {err}: {text!r}") from err
    if not isinstance(inner, dict):
        raise RuntimeError(f"MCP tools/call inner JSON is not an object: {inner!r}")
    return is_error, inner


class SerialShellDriver:
    """Interactive COM1 serial shell driver with paced TX and continuous RX draining."""

    def __init__(self, stdin, stdout_fd, *, tx_delay=TX_CHUNK_DELAY_SECONDS):
        self.stdin = stdin
        self.stdout_fd = stdout_fd
        self.tx_delay = tx_delay
        self.raw = bytearray()
        self.cursor = 0
        self.eof = False

    def transcript(self):
        return self.raw.decode("utf-8", errors="replace")

    def drain_nonblocking(self):
        """Drain any currently available serial output without blocking."""
        if self.eof:
            return
        while True:
            readable, _, _ = select.select([self.stdout_fd], [], [], 0.0)
            if not readable:
                break
            chunk = os.read(self.stdout_fd, 4096)
            if not chunk:
                self.eof = True
                break
            self.raw.extend(chunk)

    def wait_for(self, marker, deadline):
        """Read serial output until `marker` appears at or after `self.cursor`."""
        while True:
            text = self.transcript()
            pos = text.find(marker, self.cursor)
            if pos != -1:
                segment = text[self.cursor : pos + len(marker)]
                self.cursor = pos + len(marker)
                return segment
            if self.eof:
                raise RuntimeError(f"serial EOF while waiting for {marker!r}")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"timed out waiting for serial marker {marker!r}")
            readable, _, _ = select.select([self.stdout_fd], [], [], min(0.05, remaining))
            if readable:
                chunk = os.read(self.stdout_fd, 4096)
                if not chunk:
                    self.eof = True
                else:
                    self.raw.extend(chunk)

    def send_paced(self, payload, deadline):
        """Write `payload` in small chunks paced below COM1's 16-byte UART FIFO."""
        pending = bytearray(payload)
        next_tx = 0.0
        while pending:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                raise TimeoutError("timed out pacing serial command transmission")
            if now >= next_tx:
                chunk = bytes(pending[:TX_CHUNK_BYTES])
                del pending[:TX_CHUNK_BYTES]
                self.stdin.write(chunk)
                self.stdin.flush()
                next_tx = now + self.tx_delay
            self.drain_nonblocking()
            if pending:
                wait_for = min(0.02, max(0.002, next_tx - time.monotonic()), remaining)
                readable, _, _ = select.select([self.stdout_fd], [], [], wait_for)
                if readable and not self.eof:
                    chunk = os.read(self.stdout_fd, 4096)
                    if not chunk:
                        self.eof = True
                    else:
                        self.raw.extend(chunk)

    def run_command(self, command, deadline):
        """Send one shell command line and return output up to the next prompt."""
        self.send_paced((command + "\n").encode("utf-8"), deadline)
        return self.wait_for(SHELL_PROMPT, deadline)

    def finish_and_exit(self, deadline):
        """Send `exit`, close stdin, and drain all remaining serial output until EOF."""
        self.send_paced(b"exit\n", deadline)
        try:
            self.stdin.close()
        except OSError:
            pass
        while not self.eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out draining serial output after exit")
            readable, _, _ = select.select([self.stdout_fd], [], [], min(0.05, remaining))
            if readable:
                chunk = os.read(self.stdout_fd, 4096)
                if not chunk:
                    self.eof = True
                else:
                    self.raw.extend(chunk)


class McpSocketClient:
    """Real newline-delimited MCP JSON-RPC 2.0 client over a Unix domain socket."""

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
                raise TimeoutError(f"timed out connecting to MCP socket {sock_path}: {last_err}")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(1.0)
                sock.connect(sock_path)
                sock.setblocking(False)
                return cls(sock)
            except OSError as err:
                last_err = err
                sock.close()
                time.sleep(0.05)

    def send_json(self, message, deadline=None, *, pump=None):
        raw = (json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8")
        view = memoryview(raw)
        sent = 0
        while sent < len(raw):
            if pump is not None:
                pump()
            wait_for = 0.05
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out sending MCP JSON-RPC request")
                wait_for = min(wait_for, remaining)
            _, writable, _ = select.select([], [self.sock], [], wait_for)
            if not writable:
                continue
            n = self.sock.send(view[sent:])
            if n == 0:
                raise RuntimeError("MCP socket closed while sending")
            sent += n

    def recv_json(self, deadline, *, pump=None):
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
                    raise RuntimeError(f"invalid MCP JSON response line: {err}: {line!r}") from err
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for MCP JSON-RPC response")
            readable, _, _ = select.select([self.sock], [], [], min(0.05, remaining))
            if readable:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise RuntimeError("MCP socket closed while awaiting response")
                self._buf.extend(chunk)

    def notify(self, method, params=None, deadline=None, *, pump=None):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self.send_json(payload, deadline, pump=pump)

    def rpc(self, method, params, req_id, deadline, *, pump=None):
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.send_json(payload, deadline, pump=pump)
        reply = self.recv_json(deadline, pump=pump)
        if reply.get("jsonrpc") != "2.0" or reply.get("id") != req_id:
            raise RuntimeError(f"MCP JSON-RPC envelope mismatch for id={req_id}: {reply!r}")
        if "error" in reply:
            raise RuntimeError(f"unexpected MCP JSON-RPC error for {method}: {reply['error']!r}")
        return reply

    def call_tool(self, name, arguments, req_id, deadline, *, pump=None):
        reply = self.rpc(
            "tools/call",
            {"name": name, "arguments": arguments},
            req_id,
            deadline,
            pump=pump,
        )
        return parse_mcp_tool_response(reply)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def execute_dual_operator_mission(shell, mcp, deadline):
    """Run the full M3.2 dual Human Shell + External MCP Agent mission."""
    pump = shell.drain_nonblocking
    checks = {}

    # 1. Human inspects running services, RBus discovery, and issues scoped grant + auto-snapshot.
    ps_out = shell.run_command("ps", deadline)
    for service in ("virtio-vsock-drv", "rbus-broker", "mcp-adapter"):
        if service not in ps_out:
            raise RuntimeError(f"missing {service!r} in human `ps` output:\n{ps_out}")

    list_out = shell.run_command("rbus list", deadline)
    for svc in ("vfs", "snap", "audit", "approval"):
        if svc not in list_out:
            raise RuntimeError(f"missing {svc!r} in `rbus list` output:\n{list_out}")

    grant_cmd = (
        f"grant mcp /work/alpha read,write,snapshot ttl=60000 snap={GRANT_SNAP_NAME}"
    )
    grant_out = shell.run_command(grant_cmd, deadline)
    if "grant " not in grant_out or "issued" not in grant_out:
        raise RuntimeError(f"grant issuance failed:\n{grant_out}")

    # 2. External MCP Agent: server/discover (2026-07-28), initialize (2025-11-25),
    # grant-filtered canonical tools/list, session_info, scoped fs_read/fs_write,
    # idempotent retry, and denials.
    discover_reply = mcp.rpc(
        "server/discover",
        {
            "protocolVersion": "2026-07-28",
            "_meta": {
                "io.modelcontextprotocol/clientInfo": {
                    "name": "rusticos-rbus-harness",
                    "version": "0.2.0",
                }
            },
        },
        100,
        deadline,
        pump=pump,
    )
    disc_res = discover_reply["result"]
    supported_versions = disc_res.get("supportedVersions", [])
    disc_server = (
        disc_res.get("_meta", {})
        .get("io.modelcontextprotocol/serverInfo", {})
        .get("name")
    )
    if (
        disc_res.get("resultType") != "complete"
        or disc_server != "rusticos-mcp"
        or disc_res.get("ttlMs") != 60000
        or disc_res.get("cacheScope") != "private"
        or disc_res.get("capabilities", {}).get("tools", {}).get("listChanged") is not False
        or any(ver not in supported_versions for ver in rbus_evidence.SUPPORTED_DISCOVER_VERSIONS)
    ):
        raise RuntimeError(f"unexpected MCP server/discover result: {disc_res!r}")
    checks["discover_ok"] = True
    checks["supported_versions"] = supported_versions

    init_reply = mcp.rpc(
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "rusticos-rbus-harness", "version": "0.2.0"},
        },
        1,
        deadline,
        pump=pump,
    )
    init_res = init_reply["result"]
    protocol_version = init_res.get("protocolVersion")
    server_name = init_res.get("serverInfo", {}).get("name")
    if protocol_version != "2025-11-25" or server_name != "rusticos-mcp":
        raise RuntimeError(f"unexpected MCP initialize result: {init_res!r}")
    checks["initialize_ok"] = True
    checks["protocol_version"] = protocol_version
    checks["server_name"] = server_name

    mcp.notify("notifications/initialized", deadline=deadline, pump=pump)

    tools_reply = mcp.rpc("tools/list", None, 2, deadline, pump=pump)
    tools = [tool.get("name") for tool in tools_reply["result"].get("tools", [])]
    for required in rbus_evidence.REQUIRED_MCP_TOOLS:
        if required not in tools:
            raise RuntimeError(f"missing MCP tool {required!r} in tools/list: {tools!r}")
    for forbidden in rbus_evidence.FORBIDDEN_MCP_TOOLS:
        if forbidden in tools:
            raise RuntimeError(f"forbidden MCP tool {forbidden!r} exposed in tools/list: {tools!r}")
    checks["tools_listed"] = tools

    is_err, sess_info = mcp.call_tool("session_info", {}, 101, deadline, pump=pump)
    if is_err or not sess_info.get("ok"):
        raise RuntimeError(f"MCP session_info failed: isError={is_err} {sess_info!r}")
    checks["session_info_ok"] = True

    is_err, read_alpha = mcp.call_tool(
        "fs_read", {"path": ALPHA_GUEST_PATH}, 3, deadline, pump=pump
    )
    alpha_ver = read_alpha.get("payload", {}).get("version")
    alpha_content = read_alpha.get("payload", {}).get("content")
    if (
        is_err
        or not read_alpha.get("ok")
        or not isinstance(alpha_ver, int)
        or alpha_ver < 1
        or alpha_content != ALPHA_INITIAL_BYTES.decode("utf-8")
    ):
        raise RuntimeError(f"MCP fs_read /work/alpha/doc.txt failed: isError={is_err} {read_alpha!r}")
    checks["read_alpha_ok"] = True
    checks["read_alpha_version"] = alpha_ver

    write_args = {
        "path": ALPHA_GUEST_PATH,
        "content": AGENT_EDIT_TEXT,
        "expected_version": alpha_ver,
        "idempotency_key": 42,
    }
    is_err, write_alpha = mcp.call_tool("fs_write", write_args, 4, deadline, pump=pump)
    write_ver = write_alpha.get("new_version")
    if (
        is_err
        or not write_alpha.get("ok")
        or not isinstance(write_ver, int)
        or write_ver <= alpha_ver
    ):
        raise RuntimeError(
            f"MCP fs_write /work/alpha/doc.txt failed: isError={is_err} {write_alpha!r}"
        )
    checks["write_alpha_ok"] = True
    checks["write_alpha_new_version"] = write_ver

    # Idempotent retry of EXACT same write must return identical generation with ZERO conflict.
    is_err, retry_alpha = mcp.call_tool("fs_write", write_args, 5, deadline, pump=pump)
    if is_err or not retry_alpha.get("ok") or retry_alpha.get("new_version") != write_ver:
        raise RuntimeError(
            f"MCP idempotent retry failed: isError={is_err} {retry_alpha!r}"
        )
    checks["idempotent_retry_ok"] = True
    checks["idempotent_retry_new_version"] = retry_alpha.get("new_version")

    # Out-of-scope read on /work/beta/secret.txt must be DENIED.
    is_err, beta_resp = mcp.call_tool(
        "fs_read", {"path": BETA_GUEST_PATH}, 6, deadline, pump=pump
    )
    if not is_err or beta_resp.get("error") != "denied":
        raise RuntimeError(f"MCP out-of-scope beta read was not denied: isError={is_err} {beta_resp!r}")
    checks["beta_denied"] = True

    # Path traversal escape attempt must be DENIED.
    is_err, trav_resp = mcp.call_tool(
        "fs_read", {"path": "/work/alpha/../beta/secret.txt"}, 7, deadline, pump=pump
    )
    if not is_err or trav_resp.get("error") != "denied":
        raise RuntimeError(f"MCP path traversal read was not denied: isError={is_err} {trav_resp!r}")
    checks["traversal_denied"] = True

    # 3. Human concurrent edit bumps real Stat.generation past `write_ver`.
    human_write = shell.run_command(
        f'rbus write {ALPHA_GUEST_PATH} "{HUMAN_OVERRIDE_TEXT}"', deadline
    )
    ver_match = re.search(r"new_version=([1-9][0-9]*)", human_write)
    if ver_match is None or int(ver_match.group(1)) <= write_ver:
        raise RuntimeError(
            f"human rbus write did not advance Stat.generation past {write_ver}:\n{human_write}"
        )
    human_ver = int(ver_match.group(1))

    # 4. External MCP Agent stale write (expected_version=write_ver) must hit CONFLICT.
    is_err, stale_resp = mcp.call_tool(
        "fs_write",
        {
            "path": ALPHA_GUEST_PATH,
            "content": STALE_OVERWRITE_TEXT,
            "expected_version": write_ver,
            "idempotency_key": 99,
        },
        8,
        deadline,
        pump=pump,
    )
    if not is_err or stale_resp.get("error") != "conflict":
        raise RuntimeError(f"MCP stale write did not conflict: isError={is_err} {stale_resp!r}")
    checks["stale_conflict"] = True

    # 5. Human verifies human override preserved and revokes MCP subject in O(1).
    mid_cat = shell.run_command(f"cat {ALPHA_GUEST_PATH}", deadline)
    if HUMAN_OVERRIDE_TEXT not in mid_cat:
        raise RuntimeError(f"human override was not preserved in cat:\n{mid_cat}")

    rev_out = shell.run_command("revoke mcp", deadline)
    if "revoked" not in rev_out:
        raise RuntimeError(f"human revoke mcp failed:\n{rev_out}")

    # 6. External MCP Agent post-revocation read must immediately return REVOKED.
    is_err, post_rev = mcp.call_tool(
        "fs_read", {"path": ALPHA_GUEST_PATH}, 9, deadline, pump=pump
    )
    if not is_err or post_rev.get("error") != "revoked":
        raise RuntimeError(
            f"MCP post-revocation read did not return revoked: isError={is_err} {post_rev!r}"
        )
    checks["post_revoke_revoked"] = True

    # 6b. M9.3 Live human-in-the-loop ConfirmationPolicy::Required approval queue:
    # grant confirm=required -> MCP write queued (id=1) -> human lists & approves ->
    # retry succeeds once -> repeat re-gated (id=2, single-use) -> human denies id=2.
    confirm_grant = shell.run_command(
        "grant mcp /work/alpha read,write ttl=60000 confirm=required", deadline
    )
    if "grant " not in confirm_grant or "issued" not in confirm_grant:
        raise RuntimeError(f"confirm=required grant issuance failed:\n{confirm_grant}")

    approved_write_args = {
        "path": ALPHA_GUEST_PATH,
        "content": APPROVED_AGENT_TEXT,
    }
    is_err, pending_resp = mcp.call_tool(
        "fs_write", approved_write_args, 10, deadline, pump=pump
    )
    if (
        not is_err
        or pending_resp.get("error") != "confirmation_required"
        or pending_resp.get("payload", {}).get("approval_id") != 1
    ):
        raise RuntimeError(
            f"MCP confirm=required write did not queue approval 1: isError={is_err} {pending_resp!r}"
        )
    checks["approval_required"] = True

    approvals_out = shell.run_command("approvals", deadline)
    if (
        "pending" not in approvals_out
        or "vfs.write" not in approvals_out
        or ALPHA_GUEST_PATH not in approvals_out
    ):
        raise RuntimeError(f"human `approvals` missing pending ticket 1:\n{approvals_out}")
    checks["approval_listed"] = True

    approve_out = shell.run_command("approve 1", deadline)
    if "approval 1 approved" not in approve_out:
        raise RuntimeError(f"human `approve 1` failed:\n{approve_out}")
    checks["approval_approved"] = True

    is_err, approved_resp = mcp.call_tool(
        "fs_write", approved_write_args, 11, deadline, pump=pump
    )
    approved_ver = approved_resp.get("new_version")
    if is_err or not approved_resp.get("ok") or not isinstance(approved_ver, int) or approved_ver <= human_ver:
        raise RuntimeError(
            f"MCP approved write failed: isError={is_err} {approved_resp!r}"
        )
    checks["approved_write_ok"] = True

    approved_cat = shell.run_command(f"cat {ALPHA_GUEST_PATH}", deadline)
    if APPROVED_AGENT_TEXT.strip() not in approved_cat:
        raise RuntimeError(f"approved agent write missing in cat:\n{approved_cat}")

    is_err, replay_resp = mcp.call_tool(
        "fs_write", approved_write_args, 12, deadline, pump=pump
    )
    if (
        not is_err
        or replay_resp.get("error") != "confirmation_required"
        or replay_resp.get("payload", {}).get("approval_id") != 2
    ):
        raise RuntimeError(
            f"MCP single-use replay was not re-gated: isError={is_err} {replay_resp!r}"
        )
    checks["approval_single_use"] = True

    deny_out = shell.run_command("deny 2", deadline)
    if "approval 2 denied" not in deny_out:
        raise RuntimeError(f"human `deny 2` failed:\n{deny_out}")
    checks["approval_denied"] = True

    rev_final = shell.run_command("revoke mcp", deadline)
    if "revoked" not in rev_final:
        raise RuntimeError(f"final human revoke mcp failed:\n{rev_final}")
    mcp.close()

    # 7. Human audits trail, diffs snapshot, rolls back without AI, verifies restore, exits.
    audit_out = shell.run_command("audit 32", deadline)
    for marker in rbus_evidence.REQUIRED_AUDIT_OUTCOMES:
        if marker not in audit_out:
            raise RuntimeError(f"missing {marker!r} in `audit 32` output:\n{audit_out}")

    diff_out = shell.run_command(f"snap diff {GRANT_SNAP_NAME}", deadline)
    if ALPHA_GUEST_PATH not in diff_out:
        raise RuntimeError(f"missing {ALPHA_GUEST_PATH!r} in `snap diff` output:\n{diff_out}")

    rb_out = shell.run_command(f"snap rollback {GRANT_SNAP_NAME}", deadline)
    if f"rolled back to snapshot '{GRANT_SNAP_NAME}'" not in rb_out:
        raise RuntimeError(f"snap rollback failed:\n{rb_out}")

    final_cat = shell.run_command(f"cat {ALPHA_GUEST_PATH}", deadline)
    if (
        "initial alpha content" not in final_cat
        or HUMAN_OVERRIDE_TEXT in final_cat
        or APPROVED_AGENT_TEXT.strip() in final_cat
    ):
        raise RuntimeError(f"post-rollback cat mismatch:\n{final_cat}")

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
    edit_elf=None,
    disk_probe_elf=None,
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
    edit_path = (
        Path(edit_elf)
        if edit_elf is not None
        else shell_runner.locate_standalone_elf("edit", ROOT)
    )
    probe_path = (
        Path(disk_probe_elf)
        if disk_probe_elf is not None
        else shell_runner.locate_standalone_elf("disk-probe", ROOT)
    )

    config = environment.CONFIG
    memory = memory or guest_memory(metadata)
    serial_path = directory / "serial.log"
    serial_path.write_text("")
    started = time.monotonic()
    deadline = started + timeout
    timed_out = False
    serial = ""
    mcp_checks = None
    mission_error = None
    oracle = None
    oracle_error = None
    allocated_bytes = 0
    returncode = -1

    with tempfile.TemporaryDirectory(prefix="rustic-rbus-") as temporary:
        temp_root = Path(temporary)
        variables = temp_root / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", variables)

        disk = temp_root / "rusticfs-rbus.raw"
        staging = temp_root / "seed"
        prepare_rbus_disk(disk, mkfs_path, edit_path, probe_path, staging)
        mcp_sock = temp_root / "mcp.sock"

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
                "-display",
                "none",
                "-serial",
                "stdio",
                "-monitor",
                "none",
                "-nic",
                "none",
                "-no-reboot",
            ]
            + vfs_runner.virtio_storage_args(disk)
            + virtio_mcp_socket_args(mcp_sock)
        )

        with (directory / "qemu.log").open("w") as log:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=log,
            )
            shell = SerialShellDriver(process.stdin, process.stdout.fileno())
            mcp = None
            try:
                shell.wait_for(SHELL_PROMPT, deadline)
                mcp = McpSocketClient.connect(
                    mcp_sock, deadline, pump=shell.drain_nonblocking
                )
                mcp_checks = execute_dual_operator_mission(shell, mcp, deadline)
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
                if mcp is not None:
                    mcp.close()
                for stream in (process.stdin, process.stdout):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                if process.poll() is None:
                    process.kill()
                    process.wait()

        allocated_bytes = disk.stat().st_blocks * 512
        serial = shell.transcript()
        outcome = classify(returncode, timed_out, serial, metadata["build_id"])
        if (
            outcome == "success"
            and returncode == 33
            and mission_error is None
            and rbus_evidence.verify_mcp_evidence(mcp_checks)
            and rbus_evidence.verified(serial, records)
        ):
            try:
                oracle = verify_rbus_host_oracle(disk, mkfs_path)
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
        and rbus_evidence.verify_mcp_evidence(mcp_checks)
        and rbus_evidence.verified(serial, records)
    )
    evidence = {
        "logical_bytes": DISK_SIZE_BYTES,
        "allocated_bytes": allocated_bytes,
        "host_fsck_ok": bool(oracle and oracle["fsck_ok"]),
        "alpha_restored": bool(oracle and oracle["alpha_restored"]),
        "beta_untouched": bool(oracle and oracle["beta_untouched"]),
        "alpha_bytes": oracle["alpha_bytes"] if oracle else None,
        "beta_bytes": oracle["beta_bytes"] if oracle else None,
        "mcp_checks": mcp_checks,
        "host_verified": host_verified,
        "mission_error": mission_error,
        "oracle_error": oracle_error,
    }
    (directory / "rbus.json").write_text(json.dumps(evidence, indent=2) + "\n")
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
        "rbus": evidence,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{metadata['mode']}: {outcome} ({result['elapsed_seconds']}s)", flush=True)
    return result
