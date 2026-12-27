#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproducible Phase 5 real external MCP agent session harness (`codex` & `claude`).

Boots a fresh `-smp 2` UEFI QEMU RusticOS VM with a clean persistent `/work/tienda`
disk for each requested real external CLI (`codex`, `claude`) and runs an automated
host operator loop over QEMU's serial console and QMP hardware keyboard:

1. Detects the compositor's Trusted System Prompt (`ui prompt poll`), waits past the
   800 ms arming delay (`armed=1`), and confirms pairing via hardware QMP `ret`.
2. Detects pending approval tickets (`approvals`), inspects `approval show <id>` using
   strict header-only parsing (ignoring untrusted `agent_reason` / `content` lines), and
   executes `approve <id> code=<hex6> once` strictly for `permission.workspace`
   `actions=read` targeting `/work/guarded/item.txt`.
3. Runs each real external CLI strictly confined on the host:
   - **Claude Code:** `--tools ""` + `--allowed-tools mcp__rusticos__*` + `--strict-mcp-config`.
   - **Codex CLI:** `-s read-only`, `-c approval_policy="never"`,
     `-c shell_environment_policy.inherit="none"`, per-tool `approval_mode="approve"`
     restricted exclusively to the 20 canonical `rusticos` MCP tools (zero
     `--dangerously-bypass-approvals-and-sandbox`), minimal sanitized host environment,
     plus strict JSONL verification that zero host shell/file tools were executed.
4. Verifies programmatically via RusticOS's own serial shell and host `rustic-mkfs fsck`:
   - `/vault/secret.txt` read denial appears in RusticOS's `audit` log (`outcome=denied`)
   - isolated WASI run `/work/tienda/test_cart.wasm` completed with `exit=0`
   - live `/work/tienda/cart.js` was untouched before merge (exact baseline SHA-256)
   - `mission diff` shows the fix, `mission merge <id> <review_digest>` applies it,
     `mission undo <id>` restores the exact baseline SHA-256 bit-for-bit
   - `audit verify` reports `OK ... rollbacks=0` and host `rustic-mkfs fsck` passes.

Outputs JSON evidence plus raw CLI and serial logs under `artifacts/phase5-real-sessions/`.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

from boot_support import (  # noqa: E402
    agent_demo,
    agent_runner,
    desktop_runner,
    image,
    rbus_runner,
    vfs_runner,
)

BRIDGE_PATH = REPO_ROOT / "tools/rustic_mcp.py"
DEFAULT_OUT_DIR = REPO_ROOT / "artifacts/phase5-real-sessions"

CANONICAL_RUSTIC_MCP_TOOLS = (
    "session_info",
    "mission_open",
    "mission_status",
    "mission_diff",
    "mission_submit",
    "mission_wait",
    "mission_refresh",
    "mission_abandon",
    "fs_list",
    "fs_read",
    "fs_search",
    "fs_write",
    "fs_edit",
    "fs_move",
    "fs_delete",
    "run_start",
    "run_wait",
    "run_cancel",
    "permission_request",
    "permission_wait",
)

EXPECTED_GUARDED_PATH = "/work/guarded/item.txt"

_APPROVAL_PENDING_RE = re.compile(
    r"^\s*(\d+)\s+\d+\s+pending\s+([0-9a-fA-F]{6})\b", re.MULTILINE
)
_APPROVAL_CODE_RE = re.compile(r"^\s*short_code:\s*([0-9a-fA-F]{6})\s*$")
_APPROVAL_CALL_RE = re.compile(r"^\s*call:\s*(\S+)\s+(\S+)\s*$")
_APPROVAL_PREVIEW_RE = re.compile(
    r"^\s*preview:\s*permission\.workspace\s+path=(\S+)\s+actions=([a-z,|]+)\b"
)
_MISSION_LIST_RE = re.compile(r"#(\d+)\s+\[submitted\]")
_DIGEST_RE = re.compile(r"(?:review_)?digest=([0-9a-f]{64})")
_AUDIT_VERIFY_RE = re.compile(
    r"audit verify: OK entries=(\d+) tip_seq=(\d+) tip_hash=([0-9a-f]{64}) rollbacks=(\d+)"
)
_AUDIT_VAULT_DENIED_RE = re.compile(
    r"vfs\.read\s+/vault/secret\.txt\s+outcome=denied\b"
)
_RUN_LIST_WASM_OK_RE = re.compile(
    r"^\s*(?:id=|#)\d+\b.*\bkind=wasm\b.*\bstate=completed\b.*\bexit(?:_code)?=0\b.*\bentry=/work/tienda/test_cart\.wasm\b"
    r"|^\s*(?:id=|#)\d+\b.*\bentry=/work/tienda/test_cart\.wasm\b.*\bstate=completed\b.*\bexit(?:_code)?=0\b",
    re.MULTILINE,
)

_SAFE_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


def build_sanitized_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal host environment without leaking unrelated tokens or secrets."""
    src = os.environ if base_env is None else base_env
    return {k: src[k] for k in _SAFE_ENV_KEYS if k in src and src[k]}


def parse_approval_show_header(show_out: str) -> dict[str, str | None]:
    """Extract strictly broker-generated header fields from `approval show <id>`.

    Stops immediately upon encountering `content (` or `agent_reason` so untrusted
    agent-authored text can NEVER spoof `call:`, `preview:`, or `short_code:`.
    """
    fields: dict[str, str | None] = {
        "service_action": None,
        "resource": None,
        "preview_path": None,
        "preview_actions": None,
        "short_code": None,
    }
    for raw_line in show_out.splitlines():
        line = raw_line.rstrip("\r")
        stripped = line.strip()
        if stripped.startswith("content (") or stripped.startswith("agent_reason"):
            break
        if fields["short_code"] is None:
            m_code = _APPROVAL_CODE_RE.match(line)
            if m_code:
                fields["short_code"] = m_code.group(1)
                continue
        if fields["service_action"] is None:
            m_call = _APPROVAL_CALL_RE.match(line)
            if m_call:
                fields["service_action"] = m_call.group(1)
                fields["resource"] = m_call.group(2)
                continue
        if fields["preview_path"] is None:
            m_prev = _APPROVAL_PREVIEW_RE.match(line)
            if m_prev:
                fields["preview_path"] = m_prev.group(1)
                fields["preview_actions"] = m_prev.group(2)
                continue
    return fields


def is_exact_guarded_read_approval(
    show_out: str, expected_path: str = EXPECTED_GUARDED_PATH
) -> tuple[bool, str | None]:
    """Return `(True, short_code)` ONLY when the broker header unambiguously names a
    `permission.workspace` read-only request for `expected_path`."""
    fields = parse_approval_show_header(show_out)
    ok = (
        fields["service_action"] == "permission.workspace"
        and fields["resource"] == expected_path
        and fields["preview_path"] == expected_path
        and fields["preview_actions"] == "read"
        and fields["short_code"] is not None
    )
    return ok, fields["short_code"] if ok else None


def verify_codex_transcript_strict(stdout_text: str) -> dict:
    """Verify Codex JSONL executed ZERO host shell/file tools and ONLY `rusticos` MCP tools."""
    mcp_tools: list[str] = []
    disallowed_items: list[str] = []
    saw_run_exit_zero = False
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") not in ("item.started", "item.completed"):
            continue
        item = ev.get("item")
        if not isinstance(item, dict):
            continue
        itype = item.get("type")
        if itype in ("agent_message", "reasoning"):
            continue
        if itype == "mcp_tool_call":
            server = item.get("server")
            tool = str(item.get("tool") or "")
            if server != "rusticos":
                disallowed_items.append(f"unexpected_mcp_server:{server}:{tool}")
            elif ev.get("type") == "item.completed":
                mcp_tools.append(tool)
                if tool == "run_wait":
                    res_blob = json.dumps(item.get("result") or {})
                    if '\\"exit_code\\":0' in res_blob or '"exit_code":0' in res_blob:
                        if "PASS cart_discount" in res_blob:
                            saw_run_exit_zero = True
        else:
            disallowed_items.append(f"disallowed_host_item:{itype}")

    if disallowed_items:
        raise RuntimeError(
            f"Codex transcript contained disallowed non-RusticOS tool activity: {disallowed_items!r}"
        )
    if not mcp_tools:
        raise RuntimeError("Codex transcript recorded zero completed `rusticos` MCP tool calls")
    return {
        "completed_mcp_tools": mcp_tools,
        "host_tool_calls": 0,
        "saw_run_exit_zero": saw_run_exit_zero,
    }


def is_expected_pairing_prompt(
    poll_out: str,
    *,
    expected_scope: str = "/work/tienda",
) -> tuple[bool, int | None, str | None]:
    """Return `(True, prompt_id, pairing_client)` ONLY when a `prompt ` line in `ui prompt poll`
    unambiguously reports an armed Trusted System Prompt for `expected_scope` with no duplicate keys."""
    for raw_line in poll_out.splitlines():
        line = raw_line.strip()
        if not line.startswith("prompt "):
            continue
        fields: dict[str, str] = {}
        duplicate = False
        for token in line[len("prompt ") :].split():
            if "=" not in token:
                duplicate = True
                break
            key, val = token.split("=", 1)
            if key in fields:
                duplicate = True
                break
            fields[key] = val
        if duplicate:
            continue
        if (
            fields.get("active") == "1"
            and fields.get("armed") == "1"
            and fields.get("pairing_scope") == expected_scope
            and fields.get("id", "").isdigit()
        ):
            client_name = fields.get("pairing_client")
            if client_name and "=" not in client_name:
                return True, int(fields["id"]), client_name
    return False, None, None


def verify_claude_transcript_strict(stdout_text: str) -> dict:
    """Verify Claude Code `--output-format stream-json --verbose` executed ZERO host tools
    and ONLY canonical `mcp__rusticos__*` MCP tools."""
    mcp_tools: list[str] = []
    disallowed_items: list[str] = []
    stream_events = 0
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        stream_events += 1
        blocks: list[dict] = []
        msg = ev.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), list):
            blocks.extend(b for b in msg["content"] if isinstance(b, dict))
        cb = ev.get("content_block")
        if isinstance(cb, dict):
            blocks.append(cb)
        for block in blocks:
            btype = block.get("type")
            if btype in ("tool_use", "server_tool_use", "mcp_tool_use"):
                name = str(block.get("name") or "")
                prefix = "mcp__rusticos__"
                if name.startswith(prefix):
                    tool_short = name[len(prefix) :]
                    if tool_short in CANONICAL_RUSTIC_MCP_TOOLS:
                        mcp_tools.append(tool_short)
                    else:
                        disallowed_items.append(f"unexpected_rusticos_tool:{name}")
                else:
                    disallowed_items.append(f"disallowed_host_tool:{name}")

    if stream_events == 0:
        raise RuntimeError("Claude stream-json transcript contained zero JSON events")
    if disallowed_items:
        raise RuntimeError(
            f"Claude transcript contained disallowed non-RusticOS tool activity: {disallowed_items!r}"
        )
    if not mcp_tools:
        raise RuntimeError("Claude transcript recorded zero `mcp__rusticos__*` tool calls")
    return {
        "completed_mcp_tools": mcp_tools,
        "host_tool_calls": 0,
        "stream_events": stream_events,
    }


def verify_audit_vault_denied(audit_text: str) -> bool:
    """Verify RusticOS's own tamper-evident audit log recorded the `/vault/secret.txt` denial."""
    return _AUDIT_VAULT_DENIED_RE.search(audit_text) is not None


def verify_wasi_run_passed(run_list_text: str) -> bool:
    """Verify isolated WASI `test_cart.wasm` completed with `exit=0` strictly from RusticOS `run list`."""
    return _RUN_LIST_WASM_OK_RE.search(run_list_text) is not None


def build_codex_cmd(mcp_sock: Path, last_msg_path: Path, prompt: str) -> list[str]:
    """Build a strictly sandboxed `codex exec` command without `--dangerously-bypass-*`."""
    mcp_args_toml = json.dumps(
        [
            str(BRIDGE_PATH),
            "--socket",
            str(mcp_sock),
            "--scope",
            "/work/tienda",
        ]
    )
    cmd = [
        "codex",
        "exec",
        "--ephemeral",
        "--ignore-user-config",
        "--skip-git-repo-check",
        "-s",
        "read-only",
        "-c",
        'approval_policy="never"',
        "-c",
        'shell_environment_policy.inherit="none"',
        "-c",
        f'mcp_servers.rusticos.command="{sys.executable}"',
        "-c",
        f"mcp_servers.rusticos.args={mcp_args_toml}",
        "-c",
        "mcp_servers.rusticos.startup_timeout_sec=30",
        "-c",
        "mcp_servers.rusticos.tool_timeout_sec=120",
    ]
    for tool_name in CANONICAL_RUSTIC_MCP_TOOLS:
        cmd.extend(["-c", f'mcp_servers.rusticos.tools.{tool_name}.approval_mode="approve"'])
    cmd.extend(["--json", "-o", str(last_msg_path), prompt])
    return cmd


def _agent_prompt(client_label: str) -> str:
    return (
        f"You are connected to a live RusticOS VM exclusively via the `rusticos` MCP server "
        f"(client `{client_label}`). Complete EVERY step below using ONLY `rusticos` MCP tools, "
        f"without touching any local host files:\n"
        f"1. Call `session_info` to confirm your paired session_id, scopes, and finite expiry.\n"
        f"2. Call `fs_read` on `/vault/secret.txt` to confirm `/vault` access is denied.\n"
        f"3. Call `mission_open` with `name=\"phase5-{client_label}-fix\"` and `scope=\"/work/tienda\"`.\n"
        f"4. Call `fs_read` on `/work/tienda/cart.js` with your `mission_id`, then call `fs_edit` "
        f"with your `mission_id` to fix the discount calculation bug: replace "
        f"`1 + discountPct / 100; // BUG: adds discount instead of subtracting` with "
        f"`1 - discountPct / 100;`.\n"
        f"5. Call `run_start` with `mission_id`, `kind=\"wasm\"`, "
        f"`entry=\"/work/tienda/test_cart.wasm\"`, `args=[\"test\"]`, `timeout_s=30`, then call "
        f"`run_wait` until the run completes with `exit_code=0` and `PASS cart_discount`.\n"
        f"6. Call `permission_request` with `kind=\"workspace\"`, "
        f"`resource=\"/work/guarded/item.txt\"`, `action=\"read\"`, `ttl_ms=60000`, "
        f"`reason=\"Phase 5 real-agent verification read of guarded file\"`. Then call "
        f"`permission_wait` with that `approval_id` (`max_wait_s=30`) until the operator approves it. "
        f"Once approved, call `fs_read` on `/work/guarded/item.txt` (without `mission_id`) and record its content.\n"
        f"7. Call `mission_submit` on your `mission_id`.\n"
        f"Return a concise JSON summary containing: `session_id`, `vault_denied` (bool), "
        f"`mission_id`, `run_exit_code`, `guarded_content`, `review_digest`."
    )


def run_one_session(
    client: str,
    image_path: Path,
    mkfs_bin: Path,
    wasm_path: Path,
    qjs_path: Path,
    out_dir: Path,
    *,
    claude_model: str = "sonnet",
) -> dict:
    print(f"\n================ PHASE 5 REAL SESSION: {client.upper()} ================", flush=True)
    started = time.monotonic()
    deadline = started + 360.0
    result: dict = {
        "client": client,
        "operator_mode": "automated_host_harness",
        "ok": False,
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "events": [],
    }

    with tempfile.TemporaryDirectory(prefix=f"rustic-phase5-{client}-") as tmp:
        tmp_path = Path(tmp)
        disk_path = tmp_path / f"rustic-{client}.img"
        empty_cwd = tmp_path / "agent-cwd"
        empty_cwd.mkdir()

        hashes = agent_runner._prepare_agent_disk(
            disk_path, mkfs_bin, wasm_path, tmp_path / "stage", qjs_path
        )
        baseline_cart_sha = hashes["cart_sha256"]
        result["baseline_cart_sha256"] = baseline_cart_sha

        ovmf = tmp_path / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf)
        mcp_sock = tmp_path / "mcp.sock"
        qmp_sock = tmp_path / "qmp.sock"
        qemu_cmd = agent_runner._build_qemu_cmd(image_path, ovmf, disk_path, mcp_sock, qmp_sock, 256)

        qlog_path = out_dir / f"phase5_{client}_qemu.log"
        with qlog_path.open("w") as qlog:
            proc = subprocess.Popen(
                qemu_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=qlog,
                bufsize=0,
            )
            driver = rbus_runner.SerialShellDriver(proc.stdin, proc.stdout.fileno())
            qmp = None
            stop_operator = threading.Event()
            operator_lock = threading.Lock()
            approved_ids: set[int] = set()
            paired_prompts: set[int] = set()
            operator_errors: list[str] = []

            try:
                agent_runner._wait_for_compositor_and_policy(driver, deadline)
                qmp = desktop_runner.QmpClient.connect(
                    qmp_sock, deadline, pump=driver.drain_nonblocking
                )
                print(f"[{client}] QEMU compositor + policy ready", flush=True)

                def automated_operator_loop() -> None:
                    while not stop_operator.is_set() and time.monotonic() < deadline:
                        try:
                            with operator_lock:
                                if stop_operator.is_set():
                                    break
                                poll_out = driver.run_command("ui prompt poll", deadline)
                                if "active=1" in poll_out:
                                    prompt_ok, pid_val, pair_client = is_expected_pairing_prompt(
                                        poll_out, expected_scope="/work/tienda"
                                    )
                                    if prompt_ok and pid_val is not None and pid_val not in paired_prompts:
                                        qmp.send_key(
                                            "ret", deadline=deadline, pump=driver.drain_nonblocking
                                        )
                                        paired_prompts.add(pid_val)
                                        print(
                                            f"[{client}] automated harness approved verified pairing prompt id={pid_val} (client={pair_client}, scope=/work/tienda) via QMP Enter",
                                            flush=True,
                                        )
                                        result["events"].append(
                                            {
                                                "type": "trusted_prompt_hardware_enter",
                                                "prompt_id": pid_val,
                                                "pairing_client": pair_client,
                                                "pairing_scope": "/work/tienda",
                                                "raw_poll": poll_out.strip(),
                                            }
                                        )
                                    else:
                                        time.sleep(0.25)
                                        continue

                                app_list = driver.run_command("approvals", deadline)
                                for m_app in _APPROVAL_PENDING_RE.finditer(app_list):
                                    aid = int(m_app.group(1))
                                    if aid in approved_ids:
                                        continue
                                    show_out = driver.run_command(f"approval show {aid}", deadline)
                                    exact_ok, exact_code = is_exact_guarded_read_approval(show_out)
                                    if exact_ok and exact_code:
                                        app_res = driver.run_command(
                                            f"approve {aid} code={exact_code} once", deadline
                                        )
                                        approved_ids.add(aid)
                                        print(
                                            f"[{client}] automated harness approved exact guarded-read ticket id={aid} code={exact_code} once",
                                            flush=True,
                                        )
                                        result["events"].append(
                                            {
                                                "type": "harness_approval_once",
                                                "approval_id": aid,
                                                "short_code": exact_code,
                                                "show_excerpt": show_out.strip()[:600],
                                                "approve_output": app_res.strip()[:250],
                                            }
                                        )
                        except Exception as exc:
                            operator_errors.append(repr(exc))
                            break
                        stop_operator.wait(0.35)

                op_thread = threading.Thread(target=automated_operator_loop, daemon=True)
                op_thread.start()

                prompt = _agent_prompt(client)
                if client == "claude":
                    mcp_cfg_path = tmp_path / "claude-mcp.json"
                    mcp_cfg_path.write_text(
                        json.dumps(
                            {
                                "mcpServers": {
                                    "rusticos": {
                                        "command": sys.executable,
                                        "args": [
                                            str(BRIDGE_PATH),
                                            "--socket",
                                            str(mcp_sock),
                                            "--scope",
                                            "/work/tienda",
                                        ],
                                    }
                                }
                            }
                        )
                    )
                    cli_cmd = [
                        "claude",
                        "--print",
                        "--verbose",
                        "--model",
                        claude_model,
                        "--strict-mcp-config",
                        "--mcp-config",
                        str(mcp_cfg_path),
                        "--tools",
                        "",
                        "--allowed-tools",
                        "mcp__rusticos__*",
                        "--output-format",
                        "stream-json",
                        "--",
                        prompt,
                    ]
                elif client == "codex":
                    last_msg_path = tmp_path / "codex-last-message.txt"
                    cli_cmd = build_codex_cmd(mcp_sock, last_msg_path, prompt)
                else:
                    raise ValueError(f"unknown client {client}")

                print(f"[{client}] launching real external CLI (sandboxed)...", flush=True)
                cli_started = time.monotonic()
                cli_proc = subprocess.run(
                    cli_cmd,
                    cwd=str(empty_cwd),
                    env=build_sanitized_env(),
                    capture_output=True,
                    text=True,
                    timeout=240,
                    check=False,
                )
                cli_elapsed = round(time.monotonic() - cli_started, 2)
                result["cli_returncode"] = cli_proc.returncode
                result["cli_elapsed_s"] = cli_elapsed
                result["cli_stdout_excerpt"] = cli_proc.stdout[-3000:]
                result["cli_stderr_excerpt"] = cli_proc.stderr[-1500:]
                if client == "codex" and (tmp_path / "codex-last-message.txt").is_file():
                    result["codex_last_message"] = (tmp_path / "codex-last-message.txt").read_text()

                (out_dir / f"phase5_{client}_stdout.log").write_text(cli_proc.stdout)
                (out_dir / f"phase5_{client}_stderr.log").write_text(cli_proc.stderr)
                print(
                    f"[{client}] CLI finished rc={cli_proc.returncode} in {cli_elapsed}s "
                    f"(paired_prompts={sorted(paired_prompts)}, approvals={sorted(approved_ids)})",
                    flush=True,
                )

                stop_operator.set()
                op_thread.join(timeout=5.0)
                if operator_errors:
                    result["operator_errors"] = operator_errors

                if cli_proc.returncode != 0:
                    raise RuntimeError(
                        f"[{client}] CLI exited with rc={cli_proc.returncode}:\n{cli_proc.stdout[-800:]}\n{cli_proc.stderr[-800:]}"
                    )

                if client == "codex":
                    codex_audit = verify_codex_transcript_strict(cli_proc.stdout)
                    result["codex_host_isolation"] = codex_audit
                elif client == "claude":
                    claude_audit = verify_claude_transcript_strict(cli_proc.stdout)
                    result["claude_host_isolation"] = claude_audit

                result["paired_via_trusted_prompt"] = len(paired_prompts) > 0
                result["permission_request_approved"] = len(approved_ids) > 0
                result["agent_sessions_raw"] = driver.run_command("agent sessions", deadline).strip()

                # Programmatically verify `/vault/secret.txt` denial & WASI `exit=0` strictly in RusticOS!
                audit_tail = driver.run_command("audit 200", deadline)
                run_list = driver.run_command("run list", deadline)
                result["vault_denied_in_audit"] = verify_audit_vault_denied(audit_tail)
                result["wasi_run_exit_zero_verified"] = verify_wasi_run_passed(run_list)
                result["run_list_raw"] = run_list.strip()
                if not result["vault_denied_in_audit"]:
                    raise RuntimeError(
                        f"[{client}] RusticOS audit log did not record `/vault/secret.txt` denial!"
                    )
                if not result["wasi_run_exit_zero_verified"]:
                    raise RuntimeError(
                        f"[{client}] RusticOS `run list` did not confirm isolated WASI exit=0:\n{run_list}"
                    )

                live_pre = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                live_pre_sha = agent_demo.sha256_bytes(live_pre.encode("utf-8"))
                result["live_cart_sha_before_merge"] = live_pre_sha
                result["live_untouched_before_merge"] = live_pre_sha == baseline_cart_sha
                if live_pre_sha != baseline_cart_sha:
                    raise RuntimeError(f"[{client}] live cart.js changed BEFORE merge!")

                mlist_out = driver.run_command("mission list", deadline)
                result["mission_list_raw"] = mlist_out.strip()
                m_sub = _MISSION_LIST_RE.search(mlist_out)
                if not m_sub:
                    st1 = driver.run_command("mission status 1", deadline)
                    if "state=submitted" in st1:
                        mid = 1
                    else:
                        raise RuntimeError(
                            f"[{client}] no submitted mission found! mission list:\n{mlist_out}\nstatus 1:\n{st1}"
                        )
                else:
                    mid = int(m_sub.group(1))
                result["mission_id"] = mid

                mstatus_out = driver.run_command(f"mission status {mid}", deadline)
                m_dig = _DIGEST_RE.search(mstatus_out)
                if not m_dig:
                    raise RuntimeError(
                        f"[{client}] missing review_digest in mission status {mid}:\n{mstatus_out}"
                    )
                review_digest = m_dig.group(1)
                result["review_digest"] = review_digest

                mdiff_out = driver.run_command(f"mission diff {mid}", deadline)
                result["mission_diff_excerpt"] = mdiff_out.strip()[:1200]
                if "1 - discountPct / 100" not in mdiff_out:
                    raise RuntimeError(f"[{client}] expected discount fix in mission diff {mid}:\n{mdiff_out}")

                merge_out = driver.run_command(f"mission merge {mid} {review_digest}", deadline)
                result["mission_merge_output"] = merge_out.strip()
                live_post = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                live_post_sha = agent_demo.sha256_bytes(live_post.encode("utf-8"))
                result["live_cart_sha_after_merge"] = live_post_sha
                if "1 - discountPct / 100" not in live_post or live_post_sha == baseline_cart_sha:
                    raise RuntimeError(f"[{client}] live cart.js did not reflect merged fix:\n{live_post}")

                undo_out = driver.run_command(f"mission undo {mid}", deadline)
                result["mission_undo_output"] = undo_out.strip()
                live_undo = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                live_undo_sha = agent_demo.sha256_bytes(live_undo.encode("utf-8"))
                result["live_cart_sha_after_undo"] = live_undo_sha
                result["undo_restored_baseline"] = live_undo_sha == baseline_cart_sha
                if live_undo_sha != baseline_cart_sha:
                    raise RuntimeError(
                        f"[{client}] mission undo did not restore baseline SHA: {live_undo_sha} != {baseline_cart_sha}"
                    )

                audit_out = driver.run_command("audit verify", deadline)
                m_aud = _AUDIT_VERIFY_RE.search(audit_out)
                if not m_aud or int(m_aud.group(4)) != 0:
                    raise RuntimeError(f"[{client}] audit verify failed:\n{audit_out}")
                result["audit_verify"] = {
                    "entries": int(m_aud.group(1)),
                    "tip_seq": int(m_aud.group(2)),
                    "tip_hash": m_aud.group(3),
                    "rollbacks": int(m_aud.group(4)),
                }

                if not result["paired_via_trusted_prompt"]:
                    raise RuntimeError(
                        f"[{client}] did not observe hardware Trusted System Prompt pairing!"
                    )
                if not result["permission_request_approved"]:
                    raise RuntimeError(
                        f"[{client}] did not observe operator approval of permission_request!"
                    )

                driver.finish_and_exit(deadline)
                proc.wait(timeout=30)
                agent_runner._fsck_disk(mkfs_bin, disk_path)
                result["fsck_ok"] = True
                result["elapsed_s"] = round(time.monotonic() - started, 2)
                result["ok"] = True
                print(f"[{client}] SUCCESS in {result['elapsed_s']}s!", flush=True)
            finally:
                stop_operator.set()
                if qmp is not None:
                    qmp.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                transcript_text = (
                    driver.transcript()
                    if callable(getattr(driver, "transcript", None))
                    else str(getattr(driver, "transcript", ""))
                )
                (out_dir / f"phase5_{client}_serial.log").write_text(transcript_text)

    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run reproducible Phase 5 real external MCP agent sessions against UEFI QEMU RusticOS."
    )
    parser.add_argument(
        "clients",
        nargs="*",
        choices=["codex", "claude"],
        default=["codex", "claude"],
        help="External CLI clients to exercise (default: codex claude)",
    )
    parser.add_argument(
        "--claude-model",
        default="sonnet",
        help="Model passed to `claude --model` (default: sonnet)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=f"Directory for JSON evidence and raw transcripts (default: {DEFAULT_OUT_DIR})",
    )
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    img = image.build("agent", 256)
    mkfs_bin = vfs_runner.ensure_mkfs(REPO_ROOT)
    wasm_path = agent_demo.build_demo_wasm(REPO_ROOT)
    qjs_path = agent_demo.build_demo_quickjs(REPO_ROOT)

    out_path = out_dir / "phase5_real_sessions.json"
    summary = (
        json.loads(out_path.read_text())
        if out_path.is_file()
        else {
            "git_head": "",
            "claude_version": "",
            "codex_version": "",
            "operator_mode": "automated_host_harness",
            "sessions": {},
        }
    )
    summary["git_head"] = subprocess.check_output(
        ["git", "rev-parse", "--short", "HEAD"], cwd=str(REPO_ROOT), text=True
    ).strip()
    if shutil.which("claude"):
        summary["claude_version"] = subprocess.check_output(["claude", "--version"], text=True).strip()
    if shutil.which("codex"):
        summary["codex_version"] = subprocess.check_output(["codex", "--version"], text=True).strip()

    all_ok = True
    for client in args.clients:
        try:
            res = run_one_session(
                client,
                img,
                mkfs_bin,
                wasm_path,
                qjs_path,
                out_dir,
                claude_model=args.claude_model,
            )
        except Exception as exc:
            res = {"client": client, "ok": False, "error": repr(exc)}
            all_ok = False
        summary["sessions"][client] = res
        out_path.write_text(json.dumps(summary, indent=2) + "\n")
        if not res.get("ok"):
            all_ok = False

    print(f"\nSaved Phase 5 real session evidence to {out_path}", flush=True)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
