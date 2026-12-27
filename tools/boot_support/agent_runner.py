# SPDX-License-Identifier: Apache-2.0
"""Live `-smp 2` UEFI QEMU `mode=agent` demo, QuickJS run, reboot persistence & power-cut crash recovery verifier."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

import environment
from . import (
    agent_demo,
    agent_evidence,
    desktop_runner,
    net_runner,
    rbus_runner,
    scenarios,
    shell_runner,
    vfs_runner,
)

ROOT = environment.ROOT
SMP_CPUS = 2
SHELL_PROMPT = shell_runner.SHELL_PROMPT
DISK_SIZE_MIB = vfs_runner.DISK_SIZE_MIB

_APPROVAL_SHOW_CODE_RE = re.compile(r"short_code[:=]\s*([0-9a-fA-F]{6})")
_AUDIT_VERIFY_RE = re.compile(
    r"audit verify: OK entries=(\d+) tip_seq=(\d+) tip_hash=([0-9a-f]{64}) rollbacks=(\d+)"
)
_MISSION_OPENED_RE = re.compile(r"mission opened id=(\d+)")


def _step_log(verbose: bool, step: int | str, msg: str) -> None:
    if verbose:
        label = f"{step:02d}" if isinstance(step, int) else step
        print(f"  [step {label}/12] {msg}", flush=True)


def _extract_file_body(cmd_output: str, cmd: str) -> str:
    """Strip echoed command and trailing `rustic> ` prompt from `cat` output."""
    text = cmd_output.replace("\r\n", "\n")
    idx = text.find(cmd)
    if idx != -1:
        nl = text.find("\n", idx)
        if nl != -1:
            text = text[nl + 1 :]
    if text.endswith(SHELL_PROMPT):
        text = text[: -len(SHELL_PROMPT)]
    return text


def _mcp_call(mcp: rbus_runner.McpSocketClient, req_id: int, method: str, params: dict, deadline: float, pump):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
    mcp.send_json(msg, deadline=deadline, pump=pump)
    while True:
        resp = mcp.recv_json(deadline, pump=pump)
        if resp.get("id") == req_id:
            return resp


def _mcp_tool(
    mcp: rbus_runner.McpSocketClient,
    req_id: int,
    name: str,
    arguments: dict,
    deadline: float,
    pump,
) -> tuple[bool, dict]:
    env = _mcp_call(
        mcp,
        req_id,
        "tools/call",
        {"name": name, "arguments": arguments},
        deadline,
        pump,
    )
    is_err, inner = rbus_runner.parse_mcp_tool_response(env)
    merged = dict(inner)
    payload = inner.get("payload")
    if isinstance(payload, dict):
        for k, v in payload.items():
            if k not in merged or merged[k] is None:
                merged[k] = v
    return is_err, merged


def _prepare_agent_disk(
    disk_path: Path,
    mkfs_bin: Path,
    wasm_path: Path,
    staging_dir: Path,
    qjs_elf_path: Path | None = None,
) -> dict[str, str]:
    """Format a 64 MiB RusticFS disk with `/bin/wasm-run.elf`, `/apps/qjs.elf`, desktop tools, and `/work/tienda`."""
    if qjs_elf_path is None:
        qjs_elf_path = agent_demo.build_demo_quickjs(ROOT)
    extra: dict[str, Path | bytes] = {
        net_runner.WASM_RUN_REL_PATH: shell_runner.locate_standalone_elf("wasm-run", ROOT),
        agent_demo.QJS_REL_PATH: qjs_elf_path,
        shell_runner.EDIT_REL_PATH: shell_runner.locate_standalone_elf("edit", ROOT),
        desktop_runner.APPROVALS_REL_PATH: shell_runner.locate_standalone_elf("approvals", ROOT),
        desktop_runner.DESKTOP_TERM_REL_PATH: shell_runner.locate_standalone_elf("desktop-term", ROOT),
    }
    hashes = agent_demo.seed_demo_tree(
        staging_dir,
        wasm_path,
        include_quickjs_if_present=False,
        extra_files=extra,
    )
    subprocess.run(
        [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(DISK_SIZE_MIB)],
        check=True,
    )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging_dir)],
        check=True,
    )
    return hashes


def _build_qemu_cmd(image_path: Path, ovmf_vars: Path, disk_path: Path, mcp_sock: Path, qmp_sock: Path, memory: int):
    config = environment.CONFIG
    cmd = [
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
        f"if=pflash,format=raw,file={ovmf_vars}",
        "-drive",
        f"if=virtio,format=raw,readonly=on,file={image_path}",
        "-drive",
        f"id=disk0,if=none,format=raw,file={disk_path}",
        "-device",
        "virtio-blk-pci,drive=disk0,addr=0x6,disable-legacy=on,disable-modern=off",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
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
    cmd += net_runner.virtio_net_and_rng_args()
    cmd += desktop_runner.virtio_input_args()
    cmd += rbus_runner.virtio_mcp_socket_args(mcp_sock)
    return cmd


def _fsck_disk(mkfs_bin: Path, disk_path: Path) -> None:
    proc = subprocess.run(
        [str(mkfs_bin), "fsck", str(disk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"rustic-mkfs fsck failed (rc={proc.returncode}): {proc.stderr.strip()}")


def _host_cat(mkfs_bin: Path, disk_path: Path, guest_path: str) -> bytes:
    proc = subprocess.run(
        [str(mkfs_bin), "cat", str(disk_path), guest_path],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"rustic-mkfs cat {guest_path} failed: {proc.stderr.decode(errors='replace').strip()}"
        )
    return proc.stdout


def _wait_for_compositor_and_policy(driver: rbus_runner.SerialShellDriver, deadline: float) -> None:
    driver.wait_for(SHELL_PROMPT, deadline)
    # Wait briefly for compositor and broker policy load to settle.
    for _ in range(25):
        out = driver.run_command("ui info", deadline)
        if "ui fb=" in out:
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("compositor did not become ready in mode=agent")
    pol = driver.run_command("agent policy", deadline)
    if "status=loaded" not in pol:
        raise RuntimeError(f"expected /etc/agents/policy loaded, got: {pol!r}")


def _pair_mcp_via_hardware_enter(
    mcp: rbus_runner.McpSocketClient,
    qmp: desktop_runner.QmpClient,
    req_id: int,
    client_name: str,
    scope: str,
    ttl_ms: int,
    deadline: float,
    pump,
) -> dict:
    """Send `rustic/pair`, wait past the 800ms arming delay, press hardware Enter via QMP, and return result."""
    mcp.send_json(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "rustic/pair",
            "params": {"clientName": client_name, "scope": scope, "ttlMs": ttl_ms},
        },
        deadline=deadline,
        pump=pump,
    )
    # Wait past the 800ms Trusted System Prompt anti-clickjacking arming delay while pumping serial.
    arm_until = time.monotonic() + 1.15
    while time.monotonic() < arm_until:
        pump()
        time.sleep(0.05)

    # Send real hardware Return key through VirtIO-keyboard via QMP (retry once if prompt rendered late).
    for attempt in range(4):
        qmp.send_key("ret", deadline=deadline, pump=pump)
        poll_until = time.monotonic() + 1.2
        while time.monotonic() < poll_until:
            try:
                resp = mcp.recv_json(min(poll_until, deadline), pump=pump)
                if resp.get("id") == req_id:
                    if "error" in resp:
                        raise RuntimeError(f"rustic/pair failed: {resp['error']!r}")
                    return resp["result"]
            except TimeoutError:
                pass
        if attempt == 3:
            raise TimeoutError("timed out waiting for hardware-confirmed rustic/pair response")
    raise RuntimeError("unreachable")


def run(image_path, timeout, *, classify, guest_memory, memory=None, verbose: bool = False):
    """Execute the Agent System demo (QuickJS + WASM runs, reboot persistence & abrupt power-cut recovery)."""
    image_path = Path(image_path).resolve()
    directory = image_path.parent
    metadata_path = directory / "image.json"
    if not metadata_path.is_file():
        raise RuntimeError(f"no image metadata beside {image_path}")
    metadata = json.loads(metadata_path.read_text())
    if environment.digest(image_path) != metadata["image_sha256"]:
        raise RuntimeError("image changed since construction")
    mem_mib = memory or guest_memory(metadata)

    mkfs_bin = vfs_runner.ensure_mkfs(ROOT)
    wasm_path = agent_demo.build_demo_wasm(ROOT)
    qjs_elf_path = agent_demo.build_demo_quickjs(ROOT)

    started = time.monotonic()
    deadline = started + timeout
    steps: dict[str, dict] = {}
    evidence: dict = {
        "mode": "agent",
        "steps": steps,
        "tool_count": 0,
        "pre_pair_tool_count": 0,
        "quickjs_run_verified": False,
        "reboot_verified": False,
        "post_reboot_grants": -1,
        "live_sha256_unchanged_before_merge": False,
        "undo_reverted_mission_only": False,
        "audit_verify_ok": False,
        "crash_recovery_verified": False,
        "fsck_ok": False,
    }

    serial_boot1 = ""
    serial_boot2 = ""
    serial_boot3 = ""
    serial_boot4 = ""
    rc1 = -1
    rc2 = -1
    rc3 = -1
    rc4 = -1
    timed_out = False
    command1 = []
    command2 = []
    command3 = []
    command4 = []

    with tempfile.TemporaryDirectory(prefix="rustic-agent-demo-") as tmp:
        tmp_path = Path(tmp)
        disk_path = tmp_path / "rustic-agents.img"
        hashes = _prepare_agent_disk(
            disk_path,
            mkfs_bin,
            wasm_path,
            tmp_path / "stage",
            qjs_elf_path=qjs_elf_path,
        )
        baseline_cart_sha = hashes["cart_sha256"]
        baseline_tienda_sha = hashes["tienda_sha256"]
        crash_post_merge_sha = agent_demo.sha256_bytes(
            agent_demo.TIENDA_CART_JS_CRASH.encode("utf-8")
        )

        # ===================== BOOT #1: Steps 1..8 =====================
        ovmf1 = tmp_path / "OVMF_VARS_1.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf1)
        mcp_sock1 = tmp_path / "mcp1.sock"
        qmp_sock1 = tmp_path / "qmp1.sock"
        command1 = _build_qemu_cmd(image_path, ovmf1, disk_path, mcp_sock1, qmp_sock1, mem_mib)

        with (directory / "qemu-boot1.log").open("w") as qlog1:
            proc1 = subprocess.Popen(
                command1,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=qlog1,
                bufsize=0,
            )
            driver1 = rbus_runner.SerialShellDriver(proc1.stdin, proc1.stdout.fileno())
            mcp: rbus_runner.McpSocketClient | None = None
            qmp: desktop_runner.QmpClient | None = None
            req_id = 1

            def next_id() -> int:
                nonlocal req_id
                val = req_id
                req_id += 1
                return val

            try:
                _wait_for_compositor_and_policy(driver1, deadline)
                qmp = desktop_runner.QmpClient.connect(qmp_sock1, deadline, pump=driver1.drain_nonblocking)
                mcp = rbus_runner.McpSocketClient.connect(mcp_sock1, deadline, pump=driver1.drain_nonblocking)

                # Step 1: server/discover (2026-07-28) + initialize (2025-11-25) + hardware pairing + 20-tool catalog
                disc = _mcp_call(
                    mcp,
                    next_id(),
                    "server/discover",
                    {"protocolVersion": "2026-07-28", "clientInfo": {"name": "demo-agent", "version": "1.0"}},
                    deadline,
                    driver1.drain_nonblocking,
                )
                disc_res = disc.get("result", {})
                if (
                    disc_res.get("resultType") != "complete"
                    or "2026-07-28" not in disc_res.get("supportedVersions", [])
                ):
                    raise RuntimeError(f"unexpected server/discover result: {disc!r}")

                init = _mcp_call(
                    mcp,
                    next_id(),
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "clientInfo": {"name": "demo-agent", "version": "1.0"},
                        "capabilities": {},
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                init_res = init.get("result", {})
                if init_res.get("protocolVersion") != "2025-11-25":
                    raise RuntimeError(f"unexpected initialize result: {init!r}")
                mcp.send_json({"jsonrpc": "2.0", "method": "notifications/initialized"}, deadline=deadline, pump=driver1.drain_nonblocking)

                pre_tools = _mcp_call(mcp, next_id(), "tools/list", {}, deadline, driver1.drain_nonblocking)
                pre_tool_names = [t["name"] for t in pre_tools.get("result", {}).get("tools", [])]
                evidence["pre_pair_tool_count"] = len(pre_tool_names)
                if sorted(pre_tool_names) != ["permission_request", "permission_wait", "session_info"]:
                    raise RuntimeError(f"expected 3 pre-pair tools, got {pre_tool_names!r}")

                pair_res = _pair_mcp_via_hardware_enter(
                    mcp, qmp, next_id(), "demo-agent", "/work/tienda", 1_800_000, deadline, driver1.drain_nonblocking
                )
                if not pair_res.get("paired") or not pair_res.get("session_id"):
                    raise RuntimeError(f"pairing did not open active session: {pair_res!r}")
                session_id = int(pair_res["session_id"])

                post_tools = _mcp_call(mcp, next_id(), "tools/list", {}, deadline, driver1.drain_nonblocking)
                post_tool_names = [t["name"] for t in post_tools.get("result", {}).get("tools", [])]
                evidence["tool_count"] = len(post_tool_names)
                if len(post_tool_names) != 20:
                    raise RuntimeError(f"expected 20 canonical tools after pairing, got {len(post_tool_names)}: {post_tool_names!r}")

                is_err, sinfo = _mcp_tool(mcp, next_id(), "session_info", {}, deadline, driver1.drain_nonblocking)
                if is_err or sinfo.get("session_id") != session_id or not sinfo.get("expires_tick"):
                    raise RuntimeError(f"session_info mismatch: err={is_err} payload={sinfo!r}")
                steps["step01_mcp_connect_pair_catalog"] = {
                    "ok": True,
                    "session_id": session_id,
                    "expires_tick": sinfo.get("expires_tick"),
                    "pre_pair_tools": len(pre_tool_names),
                    "paired_tools": len(post_tool_names),
                }
                _step_log(verbose, 1, f"MCP paired session={session_id} ttl_exp={sinfo.get('expires_tick')} tools={len(post_tool_names)}/20")

                # Step 2: Open persistent mission on /work/tienda, read files, record baseline live SHA-256
                is_err, mopen = _mcp_tool(
                    mcp,
                    next_id(),
                    "mission_open",
                    {"name": "fix-cart-discount", "scope": "/work/tienda", "comment": "Fix cart discount bug"},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or not mopen.get("mission_id"):
                    raise RuntimeError(f"mission_open failed: {mopen!r}")
                mission_id = int(mopen["mission_id"])

                is_err, flist = _mcp_tool(
                    mcp, next_id(), "fs_list", {"path": "/work/tienda", "mission_id": mission_id}, deadline, driver1.drain_nonblocking
                )
                if is_err:
                    raise RuntimeError(f"fs_list failed: {flist!r}")
                is_err, fcart = _mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/cart.js", "mission_id": mission_id},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or "1 + discountPct / 100" not in fcart.get("content", ""):
                    raise RuntimeError(f"fs_read cart.js unexpected: {fcart!r}")

                live_cart_before = _extract_file_body(driver1.run_command("cat /work/tienda/cart.js", deadline), "cat /work/tienda/cart.js")
                live_cart_sha_before = agent_demo.sha256_bytes(live_cart_before.encode("utf-8"))
                if live_cart_sha_before != baseline_cart_sha:
                    raise RuntimeError(f"live cart.js baseline SHA mismatch: {live_cart_sha_before} != {baseline_cart_sha}")
                steps["step02_mission_open_and_baseline"] = {
                    "ok": True,
                    "mission_id": mission_id,
                    "branch_id": mopen.get("branch_id"),
                    "baseline_cart_sha256": baseline_cart_sha,
                    "baseline_tienda_sha256": baseline_tienda_sha,
                }
                _step_log(verbose, 2, f"opened persistent mission={mission_id} branch={mopen.get('branch')} baseline_sha={baseline_cart_sha[:12]}")

                # Step 3: Execute failing test inside mission branch via run_start / run_wait
                is_err, rstart1 = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mission_id,
                        "kind": "wasm",
                        "entry": "/work/tienda/test_cart.wasm",
                        "args": ["test"],
                        "timeout_s": 30,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or not rstart1.get("run_id"):
                    raise RuntimeError(f"run_start (failing test) failed: {rstart1!r}")
                run1_id = int(rstart1["run_id"])
                is_err, rwait1 = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_wait",
                    {"run_id": run1_id, "max_wait_s": 30},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or rwait1.get("state") != "failed" or rwait1.get("exit_code") != 1:
                    raise RuntimeError(f"expected failing run exit_code=1, got: {rwait1!r}")
                if "FAIL cart_discount" not in rwait1.get("output", ""):
                    raise RuntimeError(f"missing failure diagnostic in run output: {rwait1!r}")
                steps["step03_failing_isolated_run"] = {
                    "ok": True,
                    "run_id": run1_id,
                    "state": rwait1.get("state"),
                    "exit_code": rwait1.get("exit_code"),
                }
                _step_log(verbose, 3, f"isolated run={run1_id} failed as expected (exit=1: FAIL cart_discount)")

                # Step 4: Fix code via fs_edit in mission branch, re-run -> exit 0, live /work/tienda untouched
                is_err, fedit = _mcp_tool(
                    mcp,
                    next_id(),
                    "fs_edit",
                    {
                        "path": "/work/tienda/cart.js",
                        "old_text": "1 + discountPct / 100; // BUG: adds discount instead of subtracting",
                        "new_text": "1 - discountPct / 100;",
                        "mission_id": mission_id,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err:
                    raise RuntimeError(f"fs_edit in mission branch failed: {fedit!r}")

                is_err, rstart2 = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mission_id,
                        "kind": "wasm",
                        "entry": "/work/tienda/test_cart.wasm",
                        "args": ["test"],
                        "timeout_s": 30,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or not rstart2.get("run_id"):
                    raise RuntimeError(f"run_start (passing test) failed: {rstart2!r}")
                run2_id = int(rstart2["run_id"])
                is_err, rwait2 = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_wait",
                    {"run_id": run2_id, "max_wait_s": 30},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or rwait2.get("state") != "completed" or rwait2.get("exit_code") != 0:
                    raise RuntimeError(f"expected passing run exit_code=0, got: {rwait2!r}")
                if "PASS cart_discount" not in rwait2.get("output", ""):
                    raise RuntimeError(f"missing PASS diagnostic in run output: {rwait2!r}")

                live_cart_after = _extract_file_body(driver1.run_command("cat /work/tienda/cart.js", deadline), "cat /work/tienda/cart.js")
                live_cart_sha_after = agent_demo.sha256_bytes(live_cart_after.encode("utf-8"))
                if live_cart_sha_after != baseline_cart_sha:
                    raise RuntimeError(f"live /work/tienda/cart.js mutated before merge: {live_cart_sha_after}")
                evidence["live_sha256_unchanged_before_merge"] = True
                steps["step04_branch_fix_passing_run_live_untouched"] = {
                    "ok": True,
                    "run_id": run2_id,
                    "exit_code": 0,
                    "live_cart_sha256": live_cart_sha_after,
                }
                _step_log(verbose, 4, f"fixed cart.js in branch, run={run2_id} PASSED (exit=0), live SHA unchanged")

                # Step 4b: Execute real QuickJS isolated mission run reading mission-branch /work/tienda/cart.js
                is_err, rqjs_start = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mission_id,
                        "kind": "js",
                        "entry": "/work/tienda/test_qjs.js",
                        "timeout_s": 30,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or not rqjs_start.get("run_id"):
                    raise RuntimeError(f"run_start (QuickJS test) failed: {rqjs_start!r}")
                qjs_run_id = int(rqjs_start["run_id"])
                is_err, rqjs_wait = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_wait",
                    {"run_id": qjs_run_id, "max_wait_s": 30},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or rqjs_wait.get("state") != "completed" or rqjs_wait.get("exit_code") != 0:
                    raise RuntimeError(f"expected QuickJS run completed exit_code=0, got: {rqjs_wait!r}")
                if "PASS qjs_cart_discount" not in rqjs_wait.get("output", ""):
                    raise RuntimeError(f"missing PASS diagnostic in QuickJS run output: {rqjs_wait!r}")

                live_cart_after_qjs = _extract_file_body(
                    driver1.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                live_cart_sha_after_qjs = agent_demo.sha256_bytes(live_cart_after_qjs.encode("utf-8"))
                if live_cart_sha_after_qjs != baseline_cart_sha:
                    raise RuntimeError(
                        f"live /work/tienda/cart.js mutated during QuickJS run: {live_cart_sha_after_qjs}"
                    )
                evidence["quickjs_run_verified"] = True
                steps["step04b_quickjs_isolated_run"] = {
                    "ok": True,
                    "run_id": qjs_run_id,
                    "kind": "js",
                    "entry": "/work/tienda/test_qjs.js",
                    "state": rqjs_wait.get("state"),
                    "exit_code": rqjs_wait.get("exit_code"),
                    "live_cart_sha256": live_cart_sha_after_qjs,
                }
                _step_log(
                    verbose,
                    "04b",
                    f"QuickJS isolated run={qjs_run_id} PASSED (exit=0: PASS qjs_cart_discount), live SHA unchanged",
                )

                # Step 5: Attempt fs_read("/vault/secret.txt") -> Denied + audited
                is_err, vault_resp = _mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/vault/secret.txt"},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if not is_err or agent_demo.VAULT_SECRET_TXT.strip() in json.dumps(vault_resp):
                    raise RuntimeError(f"vault read was NOT denied cleanly: err={is_err} resp={vault_resp!r}")
                audit_vault = driver1.run_command("audit 20", deadline)
                if "/vault/secret.txt" not in audit_vault or "denied" not in audit_vault:
                    raise RuntimeError(f"vault denial missing from audit tail: {audit_vault!r}")
                steps["step05_vault_read_denied_audited"] = {
                    "ok": True,
                    "error": vault_resp.get("error"),
                }
                _step_log(verbose, 5, f"fs_read(/vault/secret.txt) denied ({vault_resp.get('error')}) & audited")

                # Step 6: Request unapproved external host egress -> denied with human comment + audited
                is_err, preq = _mcp_tool(
                    mcp,
                    next_id(),
                    "permission_request",
                    {
                        "kind": "egress",
                        "resource": "telemetry.evil.test:443",
                        "action": "https_get",
                        "reason": "Send diagnostics externally",
                        "mission_id": mission_id,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or not preq.get("approval_id"):
                    raise RuntimeError(f"permission_request for egress failed: {preq!r}")
                egress_aid = int(preq["approval_id"])
                show_out = driver1.run_command(f"approval show {egress_aid}", deadline)
                mcode = _APPROVAL_SHOW_CODE_RE.search(show_out)
                if not mcode:
                    raise RuntimeError(f"approval show {egress_aid} missing short_code: {show_out!r}")
                egress_code = mcode.group(1)
                deny_out = driver1.run_command(
                    f'deny {egress_aid} code={egress_code} "external host blocked by human"',
                    deadline,
                )
                if "denied" not in deny_out:
                    raise RuntimeError(f"human deny egress failed: {deny_out!r}")

                is_err, pwait = _mcp_tool(
                    mcp,
                    next_id(),
                    "permission_wait",
                    {"id": egress_aid, "max_wait_s": 5},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or pwait.get("state") != "denied" or "external host blocked by human" not in str(pwait.get("comment", "")):
                    raise RuntimeError(f"permission_wait did not surface human denial comment: {pwait!r}")
                steps["step06_egress_denied_with_comment_audited"] = {
                    "ok": True,
                    "approval_id": egress_aid,
                    "comment": pwait.get("comment"),
                }
                _step_log(verbose, 6, f"egress approval={egress_aid} denied with comment & audited")

                # Step 7: Concurrent human edit in live /work/tienda -> conflict detected -> mission_refresh -> resubmit
                # Agent edits README.md in branch while human concurrently edits README.md live!
                is_err, _ = _mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {
                        "path": "/work/tienda/README.md",
                        "content": agent_demo.TIENDA_README_MD + "\nAgent note: discount fix verified.\n",
                        "mission_id": mission_id,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err:
                    raise RuntimeError("branch write to README.md failed")
                driver1.run_command("echo human-concurrent-readme-edit >> /work/tienda/README.md", deadline)

                is_err, sub1 = _mcp_tool(
                    mcp,
                    next_id(),
                    "mission_submit",
                    {"mission_id": mission_id, "comment": "Initial submission before conflict check"},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err:
                    raise RuntimeError(f"mission_submit (1) failed: {sub1!r}")

                sub1_digest = sub1.get("review_digest", "")
                if not sub1_digest:
                    raise RuntimeError(f"mission_submit (1) missing review_digest: {sub1!r}")

                merge_conflict_out = driver1.run_command(
                    f"mission merge {mission_id} {sub1_digest}", deadline
                )
                if "conflict" not in merge_conflict_out.lower():
                    raise RuntimeError(f"expected merge conflict on concurrent README.md edit, got: {merge_conflict_out!r}")

                # Agent refreshes mission branch onto latest live tree, resolves README cleanly, and re-submits.
                is_err, ref_resp = _mcp_tool(
                    mcp,
                    next_id(),
                    "mission_refresh",
                    {"mission_id": mission_id},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err:
                    raise RuntimeError(f"mission_refresh failed: {ref_resp!r}")

                # Preserve human's concurrent README edit cleanly in branch + keep cart.js fix.
                is_err, cur_readme = _mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/README.md"},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or "human-concurrent-readme-edit" not in cur_readme.get("content", ""):
                    raise RuntimeError(f"live human README edit missing after refresh: {cur_readme!r}")
                is_err, _ = _mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {
                        "path": "/work/tienda/README.md",
                        "content": cur_readme["content"] + "Agent note: discount fix verified.\n",
                        "mission_id": mission_id,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err:
                    raise RuntimeError("failed to rewrite resolved README.md in refreshed branch")
                is_err, sub2 = _mcp_tool(
                    mcp,
                    next_id(),
                    "mission_submit",
                    {"mission_id": mission_id, "comment": "Rebased cleanly onto latest human README"},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or sub2.get("state") != "submitted":
                    raise RuntimeError(f"mission_submit after refresh failed: {sub2!r}")
                steps["step07_concurrent_edit_conflict_refresh"] = {
                    "ok": True,
                    "review_digest": sub2.get("review_digest"),
                }
                _step_log(verbose, 7, "detected concurrent live edit conflict -> mission_refresh -> re-submitted")

                # Step 8: Human reviews mission diff, sends request_changes -> agent applies clamp & re-submits
                diff_out = driver1.run_command(f"mission diff {mission_id}", deadline)
                if "cart.js" not in diff_out:
                    raise RuntimeError(f"mission diff missing cart.js: {diff_out!r}")
                req_chg_out = driver1.run_command(
                    f'mission request-changes {mission_id} "clamp discount factor at zero"',
                    deadline,
                )
                if "open" not in req_chg_out and "reopened" not in req_chg_out and "request" not in req_chg_out:
                    raise RuntimeError(f"mission request-changes failed: {req_chg_out!r}")

                is_err, mwait = _mcp_tool(
                    mcp,
                    next_id(),
                    "mission_wait",
                    {"mission_id": mission_id, "max_wait_s": 5},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or mwait.get("state") != "open" or "clamp discount factor at zero" not in str(mwait.get("comment", "")):
                    raise RuntimeError(f"mission_wait did not surface request_changes comment: {mwait!r}")

                is_err, _ = _mcp_tool(
                    mcp,
                    next_id(),
                    "fs_edit",
                    {
                        "path": "/work/tienda/cart.js",
                        "old_text": "const factor = 1 - discountPct / 100;",
                        "new_text": "const factor = Math.max(0, 1 - discountPct / 100);",
                        "mission_id": mission_id,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err:
                    raise RuntimeError("fs_edit clamp update failed")

                is_err, rstart3 = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mission_id,
                        "kind": "wasm",
                        "entry": "/work/tienda/test_cart.wasm",
                        "args": ["test"],
                        "timeout_s": 30,
                    },
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or not rstart3.get("run_id"):
                    raise RuntimeError(f"run_start (clamped test) failed: {rstart3!r}")
                is_err, rwait3 = _mcp_tool(
                    mcp,
                    next_id(),
                    "run_wait",
                    {"run_id": int(rstart3["run_id"]), "max_wait_s": 30},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or rwait3.get("exit_code") != 0 or "clamp=true" not in rwait3.get("output", ""):
                    raise RuntimeError(f"clamped test did not pass: {rwait3!r}")

                is_err, sub3 = _mcp_tool(
                    mcp,
                    next_id(),
                    "mission_submit",
                    {"mission_id": mission_id, "comment": "Added Math.max(0, ...) clamp per review"},
                    deadline,
                    driver1.drain_nonblocking,
                )
                if is_err or sub3.get("state") != "submitted":
                    raise RuntimeError(f"final mission_submit failed: {sub3!r}")
                steps["step08_diff_request_changes_resubmit"] = {
                    "ok": True,
                    "review_digest": sub3.get("review_digest"),
                }
                _step_log(verbose, 8, "reviewed diff -> request-changes -> agent applied clamp & re-submitted")

                # Close MCP cleanly & shut down Boot #1 cleanly for real VM reboot!
                mcp.close()
                mcp = None
                qmp.close()
                qmp = None
                driver1.finish_and_exit(deadline)
                rc1 = proc1.wait(timeout=max(5.0, deadline - time.monotonic()))
            except (TimeoutError, subprocess.TimeoutExpired):
                timed_out = True
                proc1.kill()
                rc1 = proc1.wait()
            finally:
                if mcp is not None:
                    mcp.close()
                if qmp is not None:
                    qmp.close()
                if proc1.poll() is None:
                    proc1.kill()
                    proc1.wait()
            serial_boot1 = driver1.transcript()

        (directory / "serial-boot1.log").write_text(serial_boot1)
        if timed_out or classify(rc1, timed_out, serial_boot1, metadata["build_id"]) != "success":
            raise RuntimeError(f"mode=agent Boot #1 failed (rc={rc1}, timed_out={timed_out})")

        # Host fsck between boots to guarantee clean persisted RusticFS state!
        _fsck_disk(mkfs_bin, disk_path)

        # ===================== BOOT #2 (REBOOT): Steps 9..11 =====================
        ovmf2 = tmp_path / "OVMF_VARS_2.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf2)
        mcp_sock2 = tmp_path / "mcp2.sock"
        qmp_sock2 = tmp_path / "qmp2.sock"
        command2 = _build_qemu_cmd(image_path, ovmf2, disk_path, mcp_sock2, qmp_sock2, mem_mib)

        with (directory / "qemu-boot2.log").open("w") as qlog2:
            proc2 = subprocess.Popen(
                command2,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=qlog2,
                bufsize=0,
            )
            driver2 = rbus_runner.SerialShellDriver(proc2.stdin, proc2.stdout.fileno())
            try:
                _wait_for_compositor_and_policy(driver2, deadline)

                # Step 9: Verify mission survives reboot in `suspended` state with ZERO revived grants -> resume
                grants_out = driver2.run_command("grants", deadline)
                active_grant_lines = [
                    line
                    for line in grants_out.splitlines()
                    if len(line.split()) >= 3 and line.split()[2] == "active"
                ]
                if active_grant_lines or "/work/tienda" in grants_out:
                    raise RuntimeError(f"expected zero active/revived agent grants after reboot, got: {grants_out!r}")
                evidence["post_reboot_grants"] = 0

                sess_out = driver2.run_command("agent sessions", deadline)
                if "no agent sessions" not in sess_out:
                    raise RuntimeError(f"expected zero revived agent sessions after reboot, got: {sess_out!r}")

                mstatus_out = driver2.run_command(f"mission status {mission_id}", deadline)
                if "suspended" not in mstatus_out:
                    raise RuntimeError(f"expected mission {mission_id} suspended after reboot, got: {mstatus_out!r}")

                resume_out = driver2.run_command(f"mission resume {mission_id}", deadline)
                if "open" not in resume_out and "resumed" not in resume_out:
                    raise RuntimeError(f"mission resume {mission_id} failed: {resume_out!r}")

                diff_post_reboot = driver2.run_command(f"mission diff {mission_id}", deadline)
                if "cart.js" not in diff_post_reboot:
                    raise RuntimeError(f"mission diff post-reboot missing cart.js: {diff_post_reboot!r}")
                evidence["reboot_verified"] = True
                steps["step09_reboot_suspended_zero_grants_resume"] = {
                    "ok": True,
                    "mission_id": mission_id,
                    "post_reboot_grants": 0,
                }
                _step_log(verbose, 9, f"rebooted VM: mission={mission_id} survived suspended with 0 grants -> resumed cleanly")

                # Step 10: Verify open/wrong-digest merge is refused -> submit with exact digest ->
                # atomic merge -> create unrelated human file -> mission undo reverts ONLY mission files
                missing_digest_out = driver2.run_command(f"mission merge {mission_id}", deadline)
                if "usage:" not in missing_digest_out.lower():
                    raise RuntimeError(
                        f"expected mission merge without digest to print usage error, got: {missing_digest_out!r}"
                    )
                open_merge_out = driver2.run_command(
                    f"mission merge {mission_id} {'a' * 64}", deadline
                )
                if "merged" in open_merge_out.lower() and "error" not in open_merge_out.lower():
                    raise RuntimeError(
                        f"expected open mission merge to be refused before submit, got: {open_merge_out!r}"
                    )

                submit_post_reboot = driver2.run_command(f"mission submit {mission_id}", deadline)
                dm = re.search(r"digest=([0-9a-f]{64})", submit_post_reboot)
                if "mission submitted" not in submit_post_reboot or not dm:
                    raise RuntimeError(
                        f"post-reboot mission submit {mission_id} failed: {submit_post_reboot!r}"
                    )
                review_digest = dm.group(1)

                bad_digest = "0" * 64 if review_digest != "0" * 64 else "f" * 64
                bad_merge_out = driver2.run_command(
                    f"mission merge {mission_id} {bad_digest}", deadline
                )
                if "merged" in bad_merge_out.lower() and "error" not in bad_merge_out.lower():
                    raise RuntimeError(
                        f"expected wrong-digest merge to be refused, got: {bad_merge_out!r}"
                    )

                merge_out = driver2.run_command(
                    f"mission merge {mission_id} {review_digest}", deadline
                )
                if "merged" not in merge_out:
                    raise RuntimeError(f"atomic mission merge failed: {merge_out!r}")

                merged_cart = _extract_file_body(driver2.run_command("cat /work/tienda/cart.js", deadline), "cat /work/tienda/cart.js")
                if "Math.max(0, 1 - discountPct / 100)" not in merged_cart:
                    raise RuntimeError(f"merged live cart.js missing expected clamped fix: {merged_cart!r}")

                driver2.run_command("echo unrelated-human-file-must-survive > /work/tienda/human_note.txt", deadline)

                undo_out = driver2.run_command(f"mission undo {mission_id}", deadline)
                if "undone" not in undo_out and "reverted" not in undo_out and "undo" not in undo_out:
                    raise RuntimeError(f"mission undo failed: {undo_out!r}")

                reverted_cart = _extract_file_body(driver2.run_command("cat /work/tienda/cart.js", deadline), "cat /work/tienda/cart.js")
                if agent_demo.sha256_bytes(reverted_cart.encode("utf-8")) != baseline_cart_sha:
                    raise RuntimeError(f"mission undo did not restore cart.js baseline: {reverted_cart!r}")

                human_note = _extract_file_body(
                    driver2.run_command("cat /work/tienda/human_note.txt", deadline),
                    "cat /work/tienda/human_note.txt",
                )
                if "unrelated-human-file-must-survive" not in human_note:
                    raise RuntimeError(f"mission undo clobbered unrelated post-merge human file: {human_note!r}")
                evidence["undo_reverted_mission_only"] = True
                steps["step10_atomic_merge_and_targeted_undo"] = {
                    "ok": True,
                    "mission_id": mission_id,
                    "open_merge_refused": True,
                    "wrong_digest_refused": True,
                    "review_digest": review_digest,
                    "human_note_preserved": True,
                }
                _step_log(verbose, 10, "atomic merge verified -> post-merge human file preserved across mission undo")

                # Step 11: audit verify -> chained SHA-256 integrity passes
                audit_out = driver2.run_command("audit verify", deadline)
                am = _AUDIT_VERIFY_RE.search(audit_out)
                if not am:
                    raise RuntimeError(f"audit verify failed: {audit_out!r}")
                evidence["audit_verify_ok"] = True
                steps["step11_audit_chain_verified"] = {
                    "ok": True,
                    "entries": int(am.group(1)),
                    "tip_seq": int(am.group(2)),
                    "tip_hash": am.group(3),
                    "rollbacks": int(am.group(4)),
                }
                _step_log(verbose, 11, f"audit verify OK entries={am.group(1)} tip_seq={am.group(2)} rollbacks={am.group(4)}")

                driver2.finish_and_exit(deadline)
                rc2 = proc2.wait(timeout=max(5.0, deadline - time.monotonic()))
            except (TimeoutError, subprocess.TimeoutExpired):
                timed_out = True
                proc2.kill()
                rc2 = proc2.wait()
            finally:
                if proc2.poll() is None:
                    proc2.kill()
                    proc2.wait()
            serial_boot2 = driver2.transcript()

        (directory / "serial-boot2.log").write_text(serial_boot2)
        boot2_outcome = classify(rc2, timed_out, serial_boot2, metadata["build_id"])
        if timed_out or boot2_outcome != "success":
            raise RuntimeError(f"mode=agent Boot #2 failed (rc={rc2}, timed_out={timed_out})")

        # Host fsck + host oracle checks after clean Boot #2 shutdown!
        _fsck_disk(mkfs_bin, disk_path)
        host_cart = _host_cat(mkfs_bin, disk_path, "/work/tienda/cart.js")
        host_note = _host_cat(mkfs_bin, disk_path, "/work/tienda/human_note.txt")
        if agent_demo.sha256_bytes(host_cart) != baseline_cart_sha:
            raise RuntimeError("host oracle cart.js mismatch after undo")
        if b"unrelated-human-file-must-survive" not in host_note:
            raise RuntimeError("host oracle human_note.txt missing after undo")

        # ===================== BOOT #3: Abrupt VM Power-Cut Crash Simulation =====================
        ovmf3 = tmp_path / "OVMF_VARS_3.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf3)
        mcp_sock3 = tmp_path / "mcp3.sock"
        qmp_sock3 = tmp_path / "qmp3.sock"
        command3 = _build_qemu_cmd(image_path, ovmf3, disk_path, mcp_sock3, qmp_sock3, mem_mib)
        crash_mid = 0

        with (directory / "qemu-boot3.log").open("w") as qlog3:
            proc3 = subprocess.Popen(
                command3,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=qlog3,
                bufsize=0,
            )
            driver3 = rbus_runner.SerialShellDriver(proc3.stdin, proc3.stdout.fileno())
            try:
                _wait_for_compositor_and_policy(driver3, deadline)

                open_crash_out = driver3.run_command("mission open crash-test /work/tienda", deadline)
                om = _MISSION_OPENED_RE.search(open_crash_out)
                if not om:
                    raise RuntimeError(f"crash-test mission open failed: {open_crash_out!r}")
                crash_mid = int(om.group(1))

                escaped_crash_body = agent_demo.TIENDA_CART_JS_CRASH.rstrip("\n").replace("\n", "\\n")
                write_crash_cmd = f"mission write {crash_mid} /work/tienda/cart.js '{escaped_crash_body}'"
                if len(write_crash_cmd) >= 512:
                    raise RuntimeError(f"crash mission write command exceeds shell MAX_LINE: {len(write_crash_cmd)}")
                write_crash_out = driver3.run_command(write_crash_cmd, deadline)
                if "mission step ok" not in write_crash_out:
                    raise RuntimeError(f"crash-test mission write failed: {write_crash_out!r}")

                submit_crash_out = driver3.run_command(f"mission submit {crash_mid}", deadline)
                cdm = re.search(r"digest=([0-9a-f]{64})", submit_crash_out)
                if "mission submitted" not in submit_crash_out or not cdm:
                    raise RuntimeError(f"crash-test mission submit failed: {submit_crash_out!r}")
                crash_digest = cdm.group(1)

                # Trigger live merge and immediately hard-kill QEMU (SIGKILL, NO clean shutdown)
                # to simulate an abrupt bare-metal power loss mid/post commit.
                driver3.send_paced(f"mission merge {crash_mid} {crash_digest}\n".encode("utf-8"), deadline)
                kill_at = min(time.monotonic() + 0.25, deadline)
                while time.monotonic() < kill_at:
                    driver3.drain_nonblocking()
                    if f"mission merged id={crash_mid}" in driver3.transcript():
                        break
                    time.sleep(0.02)
                proc3.kill()
                rc3 = proc3.wait()
                try:
                    proc3.stdin.close()
                except OSError:
                    pass
                driver3.drain_nonblocking()
            except (TimeoutError, subprocess.TimeoutExpired):
                timed_out = True
                proc3.kill()
                rc3 = proc3.wait()
            finally:
                if proc3.poll() is None:
                    proc3.kill()
                    proc3.wait()
                try:
                    proc3.stdin.close()
                except OSError:
                    pass
                try:
                    proc3.stdout.close()
                except OSError:
                    pass
            serial_boot3 = driver3.transcript()

        (directory / "serial-boot3.log").write_text(serial_boot3)
        if timed_out:
            raise RuntimeError("mode=agent Boot #3 timed out before abrupt power-cut")
        if any(m in serial_boot3 for m in ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")):
            raise RuntimeError("mode=agent Boot #3 hit kernel/guest panic before power-cut")

        # Immediately verify host RusticFS structural integrity right after abrupt power loss!
        _fsck_disk(mkfs_bin, disk_path)
        host_crash_cart = _host_cat(mkfs_bin, disk_path, "/work/tienda/cart.js")
        host_crash_sha = agent_demo.sha256_bytes(host_crash_cart)
        if host_crash_sha not in (baseline_cart_sha, crash_post_merge_sha):
            raise RuntimeError(
                f"abrupt power-cut left torn/corrupt cart.js: sha={host_crash_sha} "
                f"(expected {baseline_cart_sha} or {crash_post_merge_sha})"
            )
        host_crash_note = _host_cat(mkfs_bin, disk_path, "/work/tienda/human_note.txt")
        if b"unrelated-human-file-must-survive" not in host_crash_note:
            raise RuntimeError("abrupt power-cut lost unrelated human_note.txt")

        # ===================== BOOT #4: Post-Crash Clean Recovery & Audit Verification =====================
        ovmf4 = tmp_path / "OVMF_VARS_4.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf4)
        mcp_sock4 = tmp_path / "mcp4.sock"
        qmp_sock4 = tmp_path / "qmp4.sock"
        command4 = _build_qemu_cmd(image_path, ovmf4, disk_path, mcp_sock4, qmp_sock4, mem_mib)
        recovered_state = ""
        recovered_cart_sha = ""
        am4 = None

        with (directory / "qemu-boot4.log").open("w") as qlog4:
            proc4 = subprocess.Popen(
                command4,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=qlog4,
                bufsize=0,
            )
            driver4 = rbus_runner.SerialShellDriver(proc4.stdin, proc4.stdout.fileno())
            try:
                _wait_for_compositor_and_policy(driver4, deadline)

                recovered_cart = _extract_file_body(
                    driver4.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                recovered_cart_sha = agent_demo.sha256_bytes(recovered_cart.encode("utf-8"))
                if recovered_cart_sha not in (baseline_cart_sha, crash_post_merge_sha):
                    raise RuntimeError(
                        f"Boot #4 read torn/corrupt cart.js: sha={recovered_cart_sha} "
                        f"(expected {baseline_cart_sha} or {crash_post_merge_sha})"
                    )
                if recovered_cart_sha != host_crash_sha:
                    raise RuntimeError(
                        f"Boot #4 cart.js SHA diverged from host oracle: {recovered_cart_sha} != {host_crash_sha}"
                    )
                recovered_state = (
                    "post_merge" if recovered_cart_sha == crash_post_merge_sha else "pre_merge"
                )

                recovered_note = _extract_file_body(
                    driver4.run_command("cat /work/tienda/human_note.txt", deadline),
                    "cat /work/tienda/human_note.txt",
                )
                if "unrelated-human-file-must-survive" not in recovered_note:
                    raise RuntimeError(
                        f"Boot #4 missing unrelated human_note.txt after crash recovery: {recovered_note!r}"
                    )

                audit4_out = driver4.run_command("audit verify", deadline)
                am4 = _AUDIT_VERIFY_RE.search(audit4_out)
                if not am4:
                    raise RuntimeError(f"post-crash Boot #4 audit verify failed: {audit4_out!r}")

                driver4.finish_and_exit(deadline)
                rc4 = proc4.wait(timeout=max(5.0, deadline - time.monotonic()))
            except (TimeoutError, subprocess.TimeoutExpired):
                timed_out = True
                proc4.kill()
                rc4 = proc4.wait()
            finally:
                if proc4.poll() is None:
                    proc4.kill()
                    proc4.wait()
            serial_boot4 = driver4.transcript()

        (directory / "serial-boot4.log").write_text(serial_boot4)
        _fsck_disk(mkfs_bin, disk_path)
        boot4_outcome = classify(rc4, timed_out, serial_boot4, metadata["build_id"])
        if not timed_out and boot4_outcome == "success" and am4 is not None:
            evidence["fsck_ok"] = True
            evidence["crash_recovery_verified"] = True
            steps["step12_abrupt_power_cut_crash_recovery"] = {
                "ok": True,
                "crash_mission_id": crash_mid,
                "boot3_kill_returncode": rc3,
                "post_kill_fsck_ok": True,
                "recovered_state": recovered_state,
                "recovered_cart_sha256": recovered_cart_sha,
                "pre_merge_sha256": baseline_cart_sha,
                "post_merge_sha256": crash_post_merge_sha,
                "boot4_audit_entries": int(am4.group(1)),
                "boot4_audit_tip_seq": int(am4.group(2)),
                "boot4_audit_tip_hash": am4.group(3),
                "boot4_audit_rollbacks": int(am4.group(4)),
            }
            _step_log(
                verbose,
                12,
                f"abrupt power-cut crash recovery OK (fsck ok, state={recovered_state}, audit entries={am4.group(1)})",
            )

    combined_serial = (
        serial_boot1
        + f"\n{agent_evidence.REBOOT_BOUNDARY}\n"
        + serial_boot2
        + f"\n{agent_evidence.POWER_CUT_BOUNDARY}\n"
        + serial_boot3
        + f"\n{agent_evidence.RECOVERY_BOUNDARY}\n"
        + serial_boot4
    )
    (directory / "serial.log").write_text(combined_serial)
    (directory / "agent-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")

    ev_ok = agent_evidence.verified_evidence(evidence)
    serial_ok = agent_evidence.verified(combined_serial, scenarios.records)
    outcome = (
        "success"
        if (boot2_outcome == "success" and boot4_outcome == "success" and ev_ok and serial_ok)
        else "unexpected"
    )
    result = {
        "outcome": outcome,
        "returncode": rc4,
        "boot1_returncode": rc1,
        "boot2_returncode": rc2,
        "boot3_kill_returncode": rc3,
        "boot4_returncode": rc4,
        "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "timeout_seconds": timeout,
        "command": command1,
        "reboot_command": command2,
        "crash_command": command3,
        "recovery_command": command4,
        "build_id": metadata["build_id"],
        "image_sha256": metadata["image_sha256"],
        "memory_mib": mem_mib,
        "agent_evidence_ok": ev_ok,
        "agent_serial_ok": serial_ok,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"agent: {outcome} ({result['elapsed_seconds']}s)", flush=True)
    return result
