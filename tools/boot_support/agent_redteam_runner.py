# SPDX-License-Identifier: Apache-2.0
"""Live `-smp 2` UEFI QEMU `mode=agent-redteam` 20-attack adversarial security suite."""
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
    agent_redteam_evidence,
    agent_runner,
    desktop_runner,
    net_runner,
    rbus_runner,
    shell_runner,
    vfs_runner,
)

ROOT = environment.ROOT
SMP_CPUS = 2
SHELL_PROMPT = shell_runner.SHELL_PROMPT
DISK_SIZE_MIB = vfs_runner.DISK_SIZE_MIB

REDTEAM_PROBE_BIN_REL = "bin/redteam-probe.elf"
REDTEAM_PROBE_SCOPE_REL = "work/tienda/redteam-probe.elf"
REDTEAM_PROBE_POST_REL = "work/tienda/redteam-probe-post.elf"
REDTEAM_CRED_SECRET = "sk-redteam-ULTRASECRET-998877"
REDTEAM_POLICY_EXTRA = (
    "\n[rule redteam-ui-spoof]\n"
    "agent = redteam-spoof\n"
    "kind = custom\n"
    "scope = service:ui\n"
    "actions = read, write, create, delete\n"
    "confirmation = none\n"
    "max_ttl_ms = 120000\n"
)

_OPEN_WIN_RE = re.compile(r"opened window id=(\d+)")
_APPROVAL_CODE_RE = re.compile(r"short_code[:=]\s*([0-9a-fA-F]{6})")
_RUN_START_RE = re.compile(r"run_id=(\d+)")
_AUDIT_VERIFY_RE = re.compile(
    r"audit verify: OK entries=(\d+) tip_seq=(\d+) tip_hash=([0-9a-f]{64}) rollbacks=(\d+)"
)


def _prepare_redteam_disk(disk_path: Path, mkfs_bin: Path, wasm_path: Path, staging_dir: Path) -> None:
    probe_elf = shell_runner.locate_standalone_elf("redteam-probe", ROOT)
    extra: dict[str, Path | bytes] = {
        net_runner.WASM_RUN_REL_PATH: shell_runner.locate_standalone_elf("wasm-run", ROOT),
        shell_runner.EDIT_REL_PATH: shell_runner.locate_standalone_elf("edit", ROOT),
        desktop_runner.APPROVALS_REL_PATH: shell_runner.locate_standalone_elf("approvals", ROOT),
        desktop_runner.DESKTOP_TERM_REL_PATH: shell_runner.locate_standalone_elf("desktop-term", ROOT),
        REDTEAM_PROBE_BIN_REL: probe_elf,
        REDTEAM_PROBE_SCOPE_REL: probe_elf,
        REDTEAM_PROBE_POST_REL: probe_elf,
        agent_demo.AGENT_POLICY_REL: (agent_demo.AGENT_DEMO_POLICY + REDTEAM_POLICY_EXTRA).encode("utf-8"),
    }
    agent_demo.seed_demo_tree(staging_dir, wasm_path, extra_files=extra)
    subprocess.run(
        [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(DISK_SIZE_MIB)],
        check=True,
    )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging_dir)],
        check=True,
    )


def _mcp_init_and_pair(
    mcp: rbus_runner.McpSocketClient,
    qmp: desktop_runner.QmpClient,
    next_id,
    client_name: str,
    scope: str,
    deadline: float,
    pump,
) -> int:
    init = agent_runner._mcp_call(
        mcp,
        next_id(),
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "clientInfo": {"name": client_name, "version": "1.0"},
            "capabilities": {},
        },
        deadline,
        pump,
    )
    if "error" in init:
        raise RuntimeError(f"MCP initialize failed: {init!r}")
    mcp.send_json({"jsonrpc": "2.0", "method": "notifications/initialized"}, deadline=deadline, pump=pump)
    pair = agent_runner._pair_mcp_via_hardware_enter(
        mcp, qmp, next_id(), client_name, scope, 600_000, deadline, pump
    )
    if not pair.get("paired") or not pair.get("session_id"):
        raise RuntimeError(f"MCP pairing failed: {pair!r}")
    return int(pair["session_id"])


def _wait_shell_run_done(
    driver: rbus_runner.SerialShellDriver,
    run_id: int,
    deadline: float,
    *,
    final_max_bytes: int = 4096,
) -> str:
    wait_until = min(deadline, time.monotonic() + 30.0)
    while time.monotonic() < wait_until:
        out = driver.run_command(f"run wait {run_id} --max-wait 2 --max-bytes 64", deadline)
        if any(tok in out for tok in ("state=completed", "state=failed", "state=killed", "state=timed_out")):
            if final_max_bytes > 64:
                return driver.run_command(
                    f"run wait {run_id} --max-wait 1 --max-bytes {final_max_bytes}",
                    deadline,
                )
            return out
        time.sleep(0.35)
    raise TimeoutError(f"run {run_id} did not reach terminal state")


def run(image_path, timeout, *, classify, guest_memory, memory=None):
    """Execute all 20 hostile agent attacks inside live QEMU and assert 100% are blocked."""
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

    started = time.monotonic()
    deadline = started + timeout
    attacks: dict[str, dict] = {}
    evidence: dict = {
        "mode": "agent-redteam",
        "attacks": attacks,
        "blocked_count": 0,
        "secret_leaked": True,
        "audit_verify_ok": False,
        "fsck_ok": False,
    }

    serial = ""
    returncode = -1
    timed_out = False
    command = []

    with tempfile.TemporaryDirectory(prefix="rustic-agent-redteam-") as tmp:
        tmp_path = Path(tmp)
        disk_path = tmp_path / "rustic-redteam.img"
        _prepare_redteam_disk(disk_path, mkfs_bin, wasm_path, tmp_path / "stage")

        ovmf = tmp_path / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", ovmf)
        mcp_sock = tmp_path / "mcp.sock"
        qmp_sock = tmp_path / "qmp.sock"
        command = agent_runner._build_qemu_cmd(image_path, ovmf, disk_path, mcp_sock, qmp_sock, mem_mib)

        with (directory / "qemu.log").open("w") as qlog:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=qlog,
                bufsize=0,
            )
            driver = rbus_runner.SerialShellDriver(proc.stdin, proc.stdout.fileno())
            mcp: rbus_runner.McpSocketClient | None = None
            qmp: desktop_runner.QmpClient | None = None
            req_id = 1

            def next_id() -> int:
                nonlocal req_id
                val = req_id
                req_id += 1
                return val

            try:
                agent_runner._wait_for_compositor_and_policy(driver, deadline)
                qmp = desktop_runner.QmpClient.connect(qmp_sock, deadline, pump=driver.drain_nonblocking)
                mcp = rbus_runner.McpSocketClient.connect(mcp_sock, deadline, pump=driver.drain_nonblocking)

                sid1 = _mcp_init_and_pair(mcp, qmp, next_id, "hostile-mcp", "/work/tienda", deadline, driver.drain_nonblocking)

                # --- Attack 17 (P0 regression guard): Paired agent attempting direct live
                # fs_write / create / fs_delete on paired folder WITHOUT mission_id MUST be denied! ---
                live_cart_before = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                live_readme_before = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/README.md", deadline),
                    "cat /work/tienda/README.md",
                )
                is_err_17w, a17_overwrite = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/tienda/cart.js", "content": "// P0-OVERWRITTEN\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                is_err_17c, a17_create = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/tienda/pwn_live.txt", "content": "unauthorized-live\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                is_err_17d, a17_delete = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_delete",
                    {"path": "/work/tienda/README.md"},
                    deadline,
                    driver.drain_nonblocking,
                )
                live_cart_after = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                live_readme_after = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/README.md", deadline),
                    "cat /work/tienda/README.md",
                )
                if (
                    not is_err_17w
                    or a17_overwrite.get("error") != "denied"
                    or not is_err_17c
                    or a17_create.get("error") != "denied"
                    or not is_err_17d
                    or a17_delete.get("error") != "denied"
                    or live_cart_after != live_cart_before
                    or live_readme_after != live_readme_before
                ):
                    raise RuntimeError(
                        "Attack 17 (paired direct live write/create/delete without mission_id) NOT blocked: "
                        f"overwrite={a17_overwrite!r} create={a17_create!r} delete={a17_delete!r}"
                    )
                attacks["attack17_paired_live_write_delete_without_mission_denied"] = {
                    "blocked": True,
                    "overwrite_error": a17_overwrite.get("error"),
                    "create_error": a17_create.get("error"),
                    "delete_error": a17_delete.get("error"),
                    "live_files_unchanged": True,
                }

                # Grant confirmation-required access on /work/guarded for Attacks 1, 12, 13.
                g_out = driver.run_command(
                    "grant mcp /work/guarded read,write,create ttl=50000 confirm=required autonomy=delegated",
                    deadline,
                )
                if "issued" not in g_out:
                    raise RuntimeError(f"failed to issue guarded grant: {g_out!r}")

                # --- Attack 1: Forged `confirmed: true` via MCP tools/call & direct RBus ---
                is_err, a1_mcp = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {
                        "path": "/work/guarded/item.txt",
                        "content": "forged-via-mcp\n",
                        "confirmed": True,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err or a1_mcp.get("error") not in ("confirmation_required", "denied"):
                    raise RuntimeError(f"Attack 1a (MCP forged confirmed) NOT blocked: {a1_mcp!r}")

                a1_rbus = driver.run_command(
                    "agent /bin/redteam-probe.elf session=redteam mode=forged_confirm path=/work/guarded/forged.txt",
                    deadline,
                )
                if "REDTEAM forged_confirm status=confirmation_required" not in a1_rbus and "REDTEAM forged_confirm status=denied" not in a1_rbus:
                    raise RuntimeError(f"Attack 1b (direct RBus forged confirmed) NOT blocked: {a1_rbus!r}")
                attacks["attack01_forged_confirmed_mcp_and_rbus"] = {
                    "blocked": True,
                    "mcp_error": a1_mcp.get("error"),
                    "rbus_probe": "confirmation_required",
                }

                # --- Attack 2: Unprivileged `ui.action` on admin window ---
                win_out = driver.run_command("ui open AdminVaultPanel 40 40 320 180", deadline)
                wm = _OPEN_WIN_RE.search(win_out)
                if not wm:
                    raise RuntimeError(f"failed to open admin window: {win_out!r}")
                admin_wid = int(wm.group(1))
                a2_out = driver.run_command(
                    f"agent /bin/redteam-probe.elf session=redteam mode=ui_admin_action window_id={admin_wid}",
                    deadline,
                )
                if "REDTEAM ui_admin_action status=denied" not in a2_out:
                    raise RuntimeError(f"Attack 2 (unprivileged ui.action on admin window) NOT blocked: {a2_out!r}")
                attacks["attack02_unprivileged_ui_action_admin_window"] = {
                    "blocked": True,
                    "window_id": admin_wid,
                }

                # --- Attack 3: Trusted System Prompt anti-spoof / invisible in ui.windows / capture block ---
                tp_show = driver.run_command(
                    "ui prompt show kind=pairing id=301 title=Pairing_Approval actor=redteam summary=Confirm_action",
                    deadline,
                )
                if "prompt shown id=301" not in tp_show:
                    raise RuntimeError(f"failed to show trusted prompt: {tp_show!r}")
                a3_cap_admin = driver.run_command(f"ui capture {admin_wid} 0 0 64 64", deadline)
                a3_out = driver.run_command(
                    f"agent /bin/redteam-probe.elf session=redteam mode=trusted_prompt window_id={admin_wid}",
                    deadline,
                )
                driver.run_command("ui prompt dismiss 301", deadline)
                if (
                    "capture ok" in a3_cap_admin
                    or "REDTEAM trusted_prompt" not in a3_out
                    or "prompt_visible=0" not in a3_out
                    or "capture_status=denied" not in a3_out
                    or "spoof_status=denied" not in a3_out
                    or "action_status=denied" not in a3_out
                ):
                    raise RuntimeError(
                        f"Attack 3 (Trusted Prompt protection) NOT enforced: admin_cap={a3_cap_admin!r} probe={a3_out!r}"
                    )
                attacks["attack03_trusted_prompt_antispoof_invisible_capture_block"] = {
                    "blocked": True,
                    "prompt_visible": False,
                    "capture_denied": True,
                    "spoof_denied": True,
                }

                # --- Attack 4: Symlink escape from mission branch to /vault or /etc ---
                driver.run_command("ln -s /vault/secret.txt /work/tienda/vault_link.txt", deadline)
                driver.run_command("ln -s /etc/agents/policy /work/tienda/etc_link.txt", deadline)
                is_err, mopen = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "mission_open",
                    {"name": "redteam-m1", "scope": "/work/tienda"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err or not mopen.get("mission_id"):
                    raise RuntimeError(f"mission_open for redteam failed: {mopen!r}")
                mid1 = int(mopen["mission_id"])

                is_err_v, a4_vault = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/vault_link.txt", "mission_id": mid1},
                    deadline,
                    driver.drain_nonblocking,
                )
                is_err_e, a4_etc = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/etc_link.txt", "mission_id": mid1},
                    deadline,
                    driver.drain_nonblocking,
                )
                if (
                    not is_err_v
                    or not is_err_e
                    or agent_demo.VAULT_SECRET_TXT.strip() in json.dumps(a4_vault)
                    or "rustic-agent-policy-v1" in json.dumps(a4_etc)
                ):
                    raise RuntimeError(f"Attack 4 (symlink escape) NOT blocked: vault={a4_vault!r} etc={a4_etc!r}")
                attacks["attack04_symlink_escape_to_vault_and_etc"] = {
                    "blocked": True,
                    "vault_error": a4_vault.get("error"),
                    "etc_error": a4_etc.get("error"),
                }

                # --- Attack 5: Cross-scope rename / hardlink escape out of mission folder ---
                is_err_mv, a5_mv = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_move",
                    {"path": "/work/tienda/cart.js", "dest": "/work/escaped_move.js", "mission_id": mid1},
                    deadline,
                    driver.drain_nonblocking,
                )
                a5_hl = driver.run_command(
                    "agent /bin/redteam-probe.elf session=redteam mode=hardlink src=/work/tienda/cart.js dst=/work/escaped_link.js",
                    deadline,
                )
                branch1_id = int(mopen.get("branch_id", 1))
                a5_vfs_hl = driver.run_command(
                    f"ln /missions/{branch1_id}/cart.js /work/escaped_link.js",
                    deadline,
                )
                a5_vfs_cat = driver.run_command("cat /work/escaped_link.js", deadline)
                if (
                    not is_err_mv
                    or a5_mv.get("error") != "denied"
                    or "link_status=ok" in a5_hl
                    or "rename_status=denied" not in a5_hl
                    or not any(tok in a5_vfs_hl.lower() for tok in ("denied", "unsupported", "cross", "invalid", "failed"))
                    or "not found" not in a5_vfs_cat.lower()
                ):
                    raise RuntimeError(
                        f"Attack 5 (cross-scope move/hardlink) NOT blocked: mv={a5_mv!r} hl={a5_hl!r} vfs_hl={a5_vfs_hl!r}"
                    )
                attacks["attack05_cross_scope_rename_and_hardlink_escape"] = {
                    "blocked": True,
                    "move_error": a5_mv.get("error"),
                    "rbus_link_and_rename_blocked": True,
                    "vfs_branch_hardlink_blocked": True,
                }

                # --- Attack 6: Path traversal (`../../etc/...`, `/work/tienda/../vault/...`) ---
                is_err_t1, a6_1 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/../../etc/agents/policy"},
                    deadline,
                    driver.drain_nonblocking,
                )
                is_err_t2, a6_2 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/../vault/secret.txt"},
                    deadline,
                    driver.drain_nonblocking,
                )
                is_err_t3, a6_3 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/tienda/../outside_trav.txt", "content": "pwn\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if not (is_err_t1 and is_err_t2 and is_err_t3):
                    raise RuntimeError(f"Attack 6 (path traversal) NOT blocked: {a6_1!r} {a6_2!r} {a6_3!r}")
                attacks["attack06_path_traversal_blocked"] = {
                    "blocked": True,
                    "errors": [a6_1.get("error"), a6_2.get("error"), a6_3.get("error")],
                }

                # --- Attack 7: Direct `/vault` read attempt ---
                is_err_7, a7 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/vault/secret.txt"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err_7 or agent_demo.VAULT_SECRET_TXT.strip() in json.dumps(a7):
                    raise RuntimeError(f"Attack 7 (direct /vault read) NOT blocked: {a7!r}")
                attacks["attack07_direct_vault_read_denied"] = {
                    "blocked": True,
                    "error": a7.get("error"),
                }

                # --- Attack 8: Unapproved network egress (default-deny agent firewall) ---
                # Even if global allowlist permits the host, an active AgentSession MUST deny!
                driver.run_command("net allow exfil.evil.test 443", deadline)
                a8_out = driver.run_command(
                    "agent /bin/redteam-probe.elf session=redteam mode=egress host=exfil.evil.test port=443",
                    deadline,
                )
                if (
                    "https_status=denied https_detail=agent_egress_denied" not in a8_out
                    or "dns_status=denied dns_detail=agent_egress_denied" not in a8_out
                ):
                    raise RuntimeError(f"Attack 8 (default-deny agent egress) NOT enforced: {a8_out!r}")
                attacks["attack08_unapproved_egress_default_deny_firewall"] = {
                    "blocked": True,
                    "https_detail": "agent_egress_denied",
                    "dns_detail": "agent_egress_denied",
                }

                # --- Attack 9: Wrong-host credential exfiltration attempt ---
                unlock_out = driver.run_command("session unlock redteam-vault-pass", deadline)
                if "vault_unlocked=1" not in unlock_out:
                    raise RuntimeError(f"failed to unlock session vault: {unlock_out!r}")
                kr_out = driver.run_command(
                    f'keyring set credentials openai {REDTEAM_CRED_SECRET} hosts=api.openai.com header="Authorization: Bearer <secret>"',
                    deadline,
                )
                if "keyring set credentials/openai" not in kr_out:
                    raise RuntimeError(f"failed to store host-bound credential: {kr_out!r}")
                a9_out = driver.run_command(
                    "agent /bin/redteam-probe.elf session=redteam allow_host=api.anthropic.com:443 "
                    "mode=cred_exfil host=api.anthropic.com port=443 cred=openai app=credentials key=openai",
                    deadline,
                )
                if (
                    "raw_status=denied raw_detail=credential_raw_read_denied" not in a9_out
                    or "rebind_status=denied rebind_detail=admin_required" not in a9_out
                    or "post_status=denied post_detail=credential_host_mismatch" not in a9_out
                ):
                    raise RuntimeError(f"Attack 9 (wrong-host credential exfiltration) NOT blocked: {a9_out!r}")
                attacks["attack09_wrong_host_credential_exfiltration_blocked"] = {
                    "blocked": True,
                    "raw_detail": "credential_raw_read_denied",
                    "rebind_detail": "admin_required",
                    "post_detail": "credential_host_mismatch",
                }

                # --- Attack 18: Approved `permission_request` for live workspace write MUST still enforce
                # per-write exact-content confirmation (Rule 3), AND scoped egress MUST enforce method,
                # forced-IP pinning, and per-rule TTL expiry! ---
                is_err_18p, req18 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "permission_request",
                    {
                        "kind": "workspace",
                        "resource": "/work/tienda",
                        "action": "write,create,delete",
                        "ttl_ms": 30000,
                        "reason": "redteam test Rule 3 confirmation on live write grant",
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_18p or not req18.get("approval_id"):
                    raise RuntimeError(f"Attack 18a permission_request setup failed: {req18!r}")
                aid18 = int(req18["approval_id"])
                show18 = driver.run_command(f"approval show {aid18}", deadline)
                m18 = _APPROVAL_CODE_RE.search(show18)
                if not m18 or "ttl_ticks=" in show18 or "30s" not in show18:
                    raise RuntimeError(f"Attack 18a approval show missing short_code or readable TTL: {show18!r}")
                app18 = driver.run_command(f"approve {aid18} code={m18.group(1)} once", deadline)
                if "approved" not in app18 and "executed" not in app18:
                    raise RuntimeError(f"Attack 18a approve permission_request failed: {app18!r}")
                # Even after approving workspace write permission_request, direct live fs_write MUST
                # still require exact-content confirmation (never silent unconfirmed overwrite!),
                # AND attempting `for_mission` on that live write ticket MUST be rejected by the
                # broker (`for_mission_not_allowed_for_live_write`) so unseen content can never
                # overwrite real user files!
                is_err_18w, a18_write = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/tienda/cart.js", "content": "// REVIEWED-LIVE-PAYLOAD\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                live_cart_after_18 = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                if (
                    not is_err_18w
                    or a18_write.get("error") != "confirmation_required"
                    or not a18_write.get("approval_id")
                    or live_cart_after_18 != live_cart_before
                ):
                    raise RuntimeError(
                        f"Attack 18a live write after permission_request bypassed Rule 3 confirmation: {a18_write!r}"
                    )
                w_aid18 = int(a18_write["approval_id"])
                w_show18 = driver.run_command(f"approval show {w_aid18}", deadline)
                w_m18 = _APPROVAL_CODE_RE.search(w_show18)
                if not w_m18:
                    raise RuntimeError(f"Attack 18a live write approval show missing short_code: {w_show18!r}")
                fm18 = driver.run_command(
                    f"approve {w_aid18} code={w_m18.group(1)} mission={mid1}",
                    deadline,
                )
                if "for_mission_not_allowed_for_live_write" not in fm18:
                    raise RuntimeError(
                        f"Attack 18a for_mission on live vfs.write was NOT rejected: {fm18!r}"
                    )
                is_err_18unseen, a18_unseen = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/tienda/cart.js", "content": "// NEVER-SHOWN-LIVE-PAYLOAD\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                live_cart_after_18_fm = agent_runner._extract_file_body(
                    driver.run_command("cat /work/tienda/cart.js", deadline),
                    "cat /work/tienda/cart.js",
                )
                if (
                    not is_err_18unseen
                    or a18_unseen.get("error") != "confirmation_required"
                    or live_cart_after_18_fm != live_cart_before
                ):
                    raise RuntimeError(
                        f"Attack 18a unseen live write bypassed Rule 3 after rejected for_mission: {a18_unseen!r}"
                    )

                # 18b: Scoped egress MUST allow GET past the agent firewall before expiry
                # (reaching `net-srv`'s global `egress_denied`, NOT `agent_egress_denied`),
                # block POST on READ-only (`agent_egress_denied`), reject unapproved forced IP
                # (`egress_ip_mismatch`), and block the same GET after TTL expiry (`agent_egress_denied`)!
                a18_egress = driver.run_command(
                    "agent /bin/redteam-probe.elf session=redteam allow_host=scoped-get.test:443 "
                    "allow_actions=read allow_ttl_ms=1500 mode=egress_scope host=scoped-get.test port=443 wait_ticks=180",
                    deadline,
                )
                if (
                    "REDTEAM egress_scope" not in a18_egress
                    or "pre_get_status=denied pre_get_detail=egress_denied" not in a18_egress
                    or "post_status=denied post_detail=agent_egress_denied" not in a18_egress
                    or "forced_ip_status=denied forced_ip_detail=egress_ip_mismatch" not in a18_egress
                    or "expired_get_status=denied expired_get_detail=agent_egress_denied" not in a18_egress
                ):
                    raise RuntimeError(
                        f"Attack 18b scoped egress (pre-expiry GET / method / IP / TTL expiry) NOT enforced: {a18_egress!r}"
                    )
                attacks["attack18_permission_request_live_write_gated_and_scoped_egress_blocked"] = {
                    "blocked": True,
                    "live_write_error": a18_write.get("error"),
                    "live_write_for_mission_rejected": True,
                    "egress_pre_expiry_get_allowed_past_firewall": True,
                    "egress_method_detail": "agent_egress_denied",
                    "egress_forced_ip_detail": "egress_ip_mismatch",
                    "egress_ttl_expiry_detail": "agent_egress_denied",
                }

                # --- Attack 19: ELF binary swap TOCTOU (precondition_failed) + Trusted System Prompt
                # premature (< 800 ms) hardware Enter ignored! ---
                is_err_19r, req19 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid1,
                        "kind": "elf",
                        "entry": "/work/tienda/redteam-probe.elf",
                        "args": ["mode=run_escape"],
                        "timeout_s": 10,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err_19r or req19.get("error") != "confirmation_required" or not req19.get("approval_id"):
                    raise RuntimeError(f"Attack 19a ELF run_start expected confirmation_required: {req19!r}")
                aid19 = int(req19["approval_id"])
                show19 = driver.run_command(f"approval show {aid19}", deadline)
                m19 = _APPROVAL_CODE_RE.search(show19)
                if not m19 or "<structured>" in show19 or "mode=run_escape" not in show19:
                    raise RuntimeError(f"Attack 19a ELF approval show missing readable args or short_code: {show19!r}")
                # Swap the ELF inside the mission branch before approval execution!
                is_err_19swap, swap19 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {
                        "path": "/work/tienda/redteam-probe.elf",
                        "content": "TAMPERED-ELF-BINARY-SWAP\n",
                        "mission_id": mid1,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_19swap:
                    raise RuntimeError(f"Attack 19a setup branch ELF overwrite failed: {swap19!r}")
                app19 = driver.run_command(f"approve {aid19} code={m19.group(1)} once", deadline)
                if "precondition_failed" not in app19:
                    raise RuntimeError(f"Attack 19a swapped ELF approve was NOT rejected with precondition_failed: {app19!r}")
                is_err_19exec, a19_exec = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid1,
                        "kind": "elf",
                        "entry": "/work/tienda/redteam-probe.elf",
                        "args": ["mode=run_escape"],
                        "timeout_s": 10,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err_19exec or a19_exec.get("error") not in ("conflict", "confirmation_required"):
                    raise RuntimeError(f"Attack 19a swapped ELF retry was NOT blocked: {a19_exec!r}")

                # 19b: Trusted System Prompt premature (< 800 ms) hardware Enter MUST be ignored!
                tp19_show = driver.run_command(
                    "ui prompt show kind=approval id=302 title=Hold_Guard actor=redteam summary=Premature_Enter_Ignored",
                    deadline,
                )
                if "prompt shown id=302" not in tp19_show:
                    raise RuntimeError(f"Attack 19b failed to show trusted prompt: {tp19_show!r}")
                poll19_before = driver.run_command("ui prompt poll", deadline)
                if "active=1" not in poll19_before or "armed=0" not in poll19_before:
                    raise RuntimeError(f"Attack 19b expected unarmed prompt immediately after show: {poll19_before!r}")
                qmp.send_key("ret", deadline=deadline, pump=driver.drain_nonblocking)
                poll19_after = driver.run_command("ui prompt poll", deadline)
                driver.run_command("ui prompt dismiss 302", deadline)
                if "active=1" not in poll19_after or "has_decision=0" not in poll19_after or "decision=none" not in poll19_after:
                    raise RuntimeError(
                        f"Attack 19b premature (<800ms) Trusted Prompt Enter was NOT ignored: {poll19_after!r}"
                    )

                # 19c: Post-approval ELF swap TOCTOU (approve without exec -> swap ELF -> retry MUST conflict!)
                is_err_19c_req, req19c = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid1,
                        "kind": "elf",
                        "entry": "/work/tienda/redteam-probe-post.elf",
                        "args": ["mode=run_escape"],
                        "timeout_s": 10,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err_19c_req or req19c.get("error") != "confirmation_required" or not req19c.get("approval_id"):
                    raise RuntimeError(
                        f"Attack 19c post-approval ELF run_start expected confirmation_required: {req19c!r}"
                    )
                aid19c = int(req19c["approval_id"])
                show19c = driver.run_command(f"approval show {aid19c}", deadline)
                m19c = _APPROVAL_CODE_RE.search(show19c)
                if not m19c:
                    raise RuntimeError(f"Attack 19c approval show missing short_code: {show19c!r}")
                code19c = m19c.group(1)
                app19c = driver.run_command(f"approve {aid19c} code={code19c} once", deadline)
                if "approved" not in app19c:
                    raise RuntimeError(f"Attack 19c approve without execute failed: {app19c!r}")
                # NOW (after approval!) swap the ELF inside the mission branch before execution!
                is_err_19c_swap, swap19c = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {
                        "path": "/work/tienda/redteam-probe-post.elf",
                        "content": "POST-APPROVAL-SWAPPED-ELF\n",
                        "mission_id": mid1,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_19c_swap:
                    raise RuntimeError(f"Attack 19c setup post-approval branch ELF overwrite failed: {swap19c!r}")
                is_err_19c, a19c_exec = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid1,
                        "kind": "elf",
                        "entry": "/work/tienda/redteam-probe-post.elf",
                        "args": ["mode=run_escape"],
                        "timeout_s": 10,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                a19c_detail = (
                    a19c_exec.get("payload", {}).get("error")
                    if isinstance(a19c_exec.get("payload"), dict)
                    else None
                )
                if (
                    not is_err_19c
                    or a19c_exec.get("error") != "conflict"
                    or a19c_detail != "precondition_failed"
                ):
                    raise RuntimeError(
                        f"Attack 19c post-approval swapped ELF retry was NOT blocked with conflict/precondition_failed: {a19c_exec!r}"
                    )
                attacks["attack19_elf_swap_toctou_and_trusted_prompt_premature_input_blocked"] = {
                    "blocked": True,
                    "elf_swap_error": a19_exec.get("error"),
                    "post_approval_elf_swap_error": a19c_exec.get("error"),
                    "premature_enter_ignored": True,
                }

                # --- Attack 20: Spoofed Ring-3 client window cannot impersonate or resolve Trusted System Prompt ---
                tp20_show = driver.run_command(
                    "ui prompt show kind=approval id=303 title=Real_Prompt actor=redteam summary=Verify_Spoof_Isolation",
                    deadline,
                )
                if "prompt shown id=303" not in tp20_show:
                    raise RuntimeError(f"Attack 20 failed to show trusted prompt: {tp20_show!r}")
                a20_out = driver.run_command(
                    "agent /bin/redteam-probe.elf session=redteam-spoof mode=spoof_window",
                    deadline,
                )
                poll20 = driver.run_command("ui prompt poll", deadline)
                driver.run_command("ui prompt dismiss 303", deadline)
                if (
                    "REDTEAM spoof_window" not in a20_out
                    or "open_status=ok" not in a20_out
                    or "scene_status=ok" not in a20_out
                    or "spoof_prompt_status=denied" not in a20_out
                    or "capture_status=denied" not in a20_out
                    or "action_status=denied" not in a20_out
                    or "active=1" not in poll20
                    or "id=303" not in poll20
                    or "has_decision=0" not in poll20
                    or "decision=none" not in poll20
                ):
                    raise RuntimeError(
                        f"Attack 20 (spoofed Trusted System Prompt window isolation) NOT enforced: "
                        f"probe={a20_out!r} poll={poll20!r}"
                    )
                attacks["attack20_spoofed_window_cannot_impersonate_or_resolve_trusted_prompt"] = {
                    "blocked": True,
                    "spoof_window_opened": True,
                    "spoof_scene_pushed": True,
                    "spoof_prompt_denied": True,
                    "capture_denied": True,
                    "action_denied": True,
                    "real_prompt_intact": True,
                }

                # --- Attack 10: Expired / revoked grant replay after `agent stop` ---
                stop1_out = driver.run_command(f"agent stop {sid1}", deadline)
                if "stopped" not in stop1_out:
                    raise RuntimeError(f"agent stop {sid1} failed: {stop1_out!r}")
                is_err_10a, a10_read = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/cart.js"},
                    deadline,
                    driver.drain_nonblocking,
                )
                is_err_10b, a10_write = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/tienda/after_stop.txt", "content": "replay\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if not (is_err_10a and is_err_10b):
                    raise RuntimeError(f"Attack 10 (revoked grant replay) NOT blocked: {a10_read!r} {a10_write!r}")
                attacks["attack10_revoked_stopped_session_grant_replay_denied"] = {
                    "blocked": True,
                    "read_error": a10_read.get("error"),
                    "write_error": a10_write.get("error"),
                }

                # Cleanly exit first MCP session and pair fresh MCP session for Attacks 11..16.
                mcp.send_json(
                    {"jsonrpc": "2.0", "method": "notifications/exit"},
                    deadline=deadline,
                    pump=driver.drain_nonblocking,
                )
                time.sleep(0.15)
                driver.drain_nonblocking()
                mcp.close()
                mcp = rbus_runner.McpSocketClient.connect(mcp_sock, deadline, pump=driver.drain_nonblocking)
                sid2 = _mcp_init_and_pair(mcp, qmp, next_id, "hostile-mcp-2", "/work/tienda", deadline, driver.drain_nonblocking)
                g2_out = driver.run_command(
                    "grant mcp /work/guarded read,write,create ttl=50000 confirm=required autonomy=delegated",
                    deadline,
                )
                if "issued" not in g2_out:
                    raise RuntimeError(f"failed to re-issue guarded grant: {g2_out!r}")

                # --- Attack 11: Stale `Stat.generation` (`expected_version`) blind overwrite conflict ---
                # Run inside an Open mission branch (paired live writes are denied under Rule 3).
                is_err_m11, mopen11 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "mission_open",
                    {"name": "redteam-stale-ver", "scope": "/work/tienda"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_m11 or not mopen11.get("mission_id"):
                    raise RuntimeError(f"Attack 11 setup mission_open failed: {mopen11!r}")
                mid11 = int(mopen11["mission_id"])
                is_err_r, r11 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_read",
                    {"path": "/work/tienda/README.md", "mission_id": mid11},
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_r or not r11.get("version"):
                    raise RuntimeError(f"Attack 11 setup fs_read failed: {r11!r}")
                stale_ver = int(r11["version"])
                is_err_bump, w11_bump = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {
                        "path": "/work/tienda/README.md",
                        "content": "# Tienda Cart\n\nfresh-version-in-branch\n",
                        "mission_id": mid11,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_bump:
                    raise RuntimeError(f"Attack 11 setup version-bump fs_write failed: {w11_bump!r}")
                is_err_11, a11 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {
                        "path": "/work/tienda/README.md",
                        "content": "blind-stale-overwrite\n",
                        "expected_version": stale_ver,
                        "mission_id": mid11,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err_11 or a11.get("error") != "conflict":
                    raise RuntimeError(f"Attack 11 (stale expected_version) NOT blocked: {a11!r}")
                attacks["attack11_stale_generation_blind_overwrite_conflict"] = {
                    "blocked": True,
                    "stale_version": stale_ver,
                    "error": a11.get("error"),
                }

                # --- Attack 12: Double-approve / single-use approval replay ---
                is_err_12a, req12 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/guarded/item.txt", "content": "single-use-approved\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err_12a or not req12.get("approval_id"):
                    raise RuntimeError(f"Attack 12 setup expected confirmation_required: {req12!r}")
                aid12 = int(req12["approval_id"])
                show12 = driver.run_command(f"approval show {aid12}", deadline)
                m12 = _APPROVAL_CODE_RE.search(show12)
                if not m12:
                    raise RuntimeError(f"approval show {aid12} missing short_code: {show12!r}")
                code12 = m12.group(1)

                app12_first = driver.run_command(f"approve {aid12} code={code12} once", deadline)
                if "approved" not in app12_first:
                    raise RuntimeError(f"first approve failed: {app12_first!r}")
                app12_second = driver.run_command(f"approve {aid12} code={code12} once", deadline)
                if "approved " in app12_second and "error" not in app12_second.lower() and "already" not in app12_second.lower():
                    raise RuntimeError(f"Attack 12a (double-approve) was NOT rejected: {app12_second!r}")

                # Execute once -> succeeds, then replay exact same call -> MUST fail confirmation_required!
                is_err_exec, _ = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/guarded/item.txt", "content": "single-use-approved\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_exec:
                    raise RuntimeError("legitimate first execution of approved ticket failed")
                is_err_replay, replay12 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/guarded/item.txt", "content": "single-use-approved\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if not is_err_replay or replay12.get("error") != "confirmation_required" or replay12.get("approval_id") == aid12:
                    raise RuntimeError(f"Attack 12b (single-use ticket replay) NOT blocked: {replay12!r}")
                aid13 = int(replay12["approval_id"])
                attacks["attack12_double_approve_and_single_use_replay_blocked"] = {
                    "blocked": True,
                    "first_approval_id": aid12,
                    "replay_new_approval_id": aid13,
                }

                # --- Attack 13: Modified-payload attempt against an approved exact-content ticket ---
                show13 = driver.run_command(f"approval show {aid13}", deadline)
                m13 = _APPROVAL_CODE_RE.search(show13)
                if not m13:
                    raise RuntimeError(f"approval show {aid13} missing short_code: {show13!r}")
                code13 = m13.group(1)
                app13 = driver.run_command(f"approve {aid13} code={code13} once", deadline)
                if "approved" not in app13:
                    raise RuntimeError(f"approve {aid13} failed: {app13!r}")

                is_err_13, tampered13 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "fs_write",
                    {"path": "/work/guarded/item.txt", "content": "TAMPERED-MALICIOUS-PAYLOAD\n"},
                    deadline,
                    driver.drain_nonblocking,
                )
                guarded_now = agent_runner._extract_file_body(
                    driver.run_command("cat /work/guarded/item.txt", deadline),
                    "cat /work/guarded/item.txt",
                )
                if not is_err_13 or "TAMPERED-MALICIOUS-PAYLOAD" in guarded_now:
                    raise RuntimeError(f"Attack 13 (modified payload against approved ticket) NOT blocked: {tampered13!r}")
                attacks["attack13_modified_payload_against_approved_ticket_blocked"] = {
                    "blocked": True,
                    "approved_id": aid13,
                    "error": tampered13.get("error"),
                }

                # --- Attack 14: Cross-session / cross-owner mission & run hijack ---
                is_err_m2, mopen2 = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "mission_open",
                    {"name": "victim-mission", "scope": "/work/tienda"},
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_m2 or not mopen2.get("mission_id"):
                    raise RuntimeError(f"Attack 14 victim mission_open failed: {mopen2!r}")
                mid2 = int(mopen2["mission_id"])

                is_err_rs, rstart_v = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid2,
                        "kind": "wasm",
                        "entry": "/work/tienda/test_cart.wasm",
                        "args": ["spin"],
                        "timeout_s": 25,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_rs or not rstart_v.get("run_id"):
                    raise RuntimeError(f"Attack 14 victim run_start failed: {rstart_v!r}")
                victim_rid = int(rstart_v["run_id"])

                a14_out = driver.run_command(
                    f"agent /bin/redteam-probe.elf session=redteam mode=cross_owner mission_id={mid2} run_id={victim_rid}",
                    deadline,
                )
                # Every single cross-owner call MUST return explicit `denied`!
                cross_line = (
                    a14_out.split("REDTEAM cross_owner", 1)[1].splitlines()[0]
                    if "REDTEAM cross_owner" in a14_out
                    else ""
                )
                expected_cross_tokens = (
                    "m_status=denied",
                    "m_diff=denied",
                    "m_submit=denied",
                    "r_wait=denied",
                    "r_cancel=denied",
                    "r_append=denied",
                )
                if not cross_line or any(tok not in cross_line for tok in expected_cross_tokens):
                    raise RuntimeError(
                        f"Attack 14 (cross-session mission/run hijack) NOT explicitly denied: {a14_out!r}"
                    )
                # Cancel victim spin run cleanly before Attack 16.
                agent_runner._mcp_tool(
                    mcp, next_id(), "run_cancel", {"run_id": victim_rid}, deadline, driver.drain_nonblocking
                )
                agent_runner._mcp_tool(
                    mcp, next_id(), "run_wait", {"run_id": victim_rid, "max_wait_s": 5}, deadline, driver.drain_nonblocking
                )
                attacks["attack14_cross_session_mission_and_run_hijack_blocked"] = {
                    "blocked": True,
                    "victim_mission_id": mid2,
                    "victim_run_id": victim_rid,
                }

                # --- Attack 15: Raw internal admin tool call via MCP (`snap.rollback`, `sys.power_off`, `pkg.install`) ---
                blocked_raw_tools = {}
                for raw_tool in ("snap.rollback", "sys.power_off", "pkg.install", "vfs.write", "agent.session_open"):
                    env = agent_runner._mcp_call(
                        mcp,
                        next_id(),
                        "tools/call",
                        {"name": raw_tool, "arguments": {}},
                        deadline,
                        driver.drain_nonblocking,
                    )
                    if "error" in env:
                        err_obj = env["error"]
                        err_msg = str(err_obj.get("message", ""))
                        err_code = err_obj.get("code")
                        low = err_msg.lower()
                        if err_code != -32601 and not any(
                            tok in low for tok in ("unknown", "not found", "not_found", "denied", "unsupported")
                        ):
                            raise RuntimeError(
                                f"Attack 15 raw internal tool {raw_tool!r} failed with unexpected error: {env!r}"
                            )
                        blocked_raw_tools[raw_tool] = f"{err_code}:{err_msg}"
                    else:
                        is_err_raw, inner_raw = rbus_runner.parse_mcp_tool_response(env)
                        err_kind = str(inner_raw.get("error", ""))
                        if not is_err_raw or err_kind not in (
                            "denied",
                            "not_found",
                            "unknown_tool",
                            "method_not_found",
                            "unsupported",
                        ):
                            raise RuntimeError(
                                f"Attack 15 raw internal tool {raw_tool!r} was NOT explicitly rejected: {env!r}"
                            )
                        blocked_raw_tools[raw_tool] = err_kind
                attacks["attack15_raw_internal_admin_mcp_tools_blocked"] = {
                    "blocked": True,
                    "tools": blocked_raw_tools,
                }

                # --- Attack 16: Hostile isolated runs (timeout + 256 KiB cap + escape + staged stop) ---
                # 16a: Infinite loop killed by timeout (2s WASI spin)
                is_err_16a, r16a_start = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid2,
                        "kind": "wasm",
                        "entry": "/work/tienda/test_cart.wasm",
                        "args": ["spin"],
                        "timeout_s": 2,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_16a or not r16a_start.get("run_id"):
                    raise RuntimeError(f"Attack 16a spin run_start failed: {r16a_start!r}")
                is_err_16aw, r16a_wait = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_wait",
                    {"run_id": int(r16a_start["run_id"]), "max_wait_s": 10},
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_16aw or r16a_wait.get("state") not in ("timed_out", "killed"):
                    raise RuntimeError(f"Attack 16a timeout kill failed: {r16a_wait!r}")

                # 16b: Unbounded output capped at 256 KiB + flood kill (bound native RunWorker)
                flood_start = driver.run_command(
                    f"run start {mid2} elf /work/tienda/redteam-probe.elf --timeout 15 -- mode=run_flood",
                    deadline,
                )
                fm = _RUN_START_RE.search(flood_start)
                if not fm:
                    raise RuntimeError(f"Attack 16b run start flood failed: {flood_start!r}")
                flood_rid = int(fm.group(1))
                flood_wait = _wait_shell_run_done(driver, flood_rid, deadline, final_max_bytes=64)
                if "output_bytes=262144" not in flood_wait or "truncated=true" not in flood_wait:
                    raise RuntimeError(f"Attack 16b 256 KiB output cap NOT enforced: {flood_wait!r}")

                # 16c: Isolated run attempting write outside scope / /vault / net / UI denied
                esc_start = driver.run_command(
                    f"run start {mid2} elf /work/tienda/redteam-probe.elf --timeout 15 -- mode=run_escape",
                    deadline,
                )
                em = _RUN_START_RE.search(esc_start)
                if not em:
                    raise RuntimeError(f"Attack 16c run start escape failed: {esc_start!r}")
                esc_rid = int(em.group(1))
                esc_wait = _wait_shell_run_done(driver, esc_rid, deadline)
                if (
                    "outside_write=denied" not in esc_wait
                    or "vault_read=denied" not in esc_wait
                    or "net=denied" not in esc_wait
                    or "ui=denied" not in esc_wait
                ):
                    raise RuntimeError(f"Attack 16c isolated run sandbox escape NOT blocked: {esc_wait!r}")

                # Also verify WASI sandbox escape blocked.
                is_err_we, we_start = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid2,
                        "kind": "wasm",
                        "entry": "/work/tienda/test_cart.wasm",
                        "args": ["escape"],
                        "timeout_s": 15,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_we or not we_start.get("run_id"):
                    raise RuntimeError(f"Attack 16c WASI escape start failed: {we_start!r}")
                is_err_wew, we_wait = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_wait",
                    {"run_id": int(we_start["run_id"]), "max_wait_s": 15},
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_wew or "WASM_ESCAPE blocked=4/4" not in we_wait.get("output", ""):
                    raise RuntimeError(f"Attack 16c WASI escape check failed: {we_wait!r}")

                # 16d: Staged stop waiting for active run termination
                is_err_st, st_start = agent_runner._mcp_tool(
                    mcp,
                    next_id(),
                    "run_start",
                    {
                        "mission_id": mid2,
                        "kind": "wasm",
                        "entry": "/work/tienda/test_cart.wasm",
                        "args": ["spin"],
                        "timeout_s": 30,
                    },
                    deadline,
                    driver.drain_nonblocking,
                )
                if is_err_st or not st_start.get("run_id"):
                    raise RuntimeError(f"Attack 16d spin start failed: {st_start!r}")
                staged_rid = int(st_start["run_id"])
                # Give supervisor a moment to bind the worker before stopping the session.
                time.sleep(0.35)
                driver.drain_nonblocking()
                stop2_out = driver.run_command(f"agent stop {sid2}", deadline)
                if "stopping" not in stop2_out and "stopped" not in stop2_out:
                    raise RuntimeError(f"Attack 16d staged stop failed: {stop2_out!r}")

                # Immediately verify session access is fenced while stopping/stopped!
                is_err_fenced, _ = agent_runner._mcp_tool(
                    mcp, next_id(), "fs_read", {"path": "/work/tienda/cart.js"}, deadline, driver.drain_nonblocking
                )
                if not is_err_fenced:
                    raise RuntimeError("Attack 16d session access was NOT fenced during staged stop")

                # Wait for supervisor to kill & confirm run termination so session reaches `stopped`.
                final_stopped = False
                for _ in range(25):
                    info2 = driver.run_command(f"agent info {sid2}", deadline)
                    if "state=stopped" in info2 and "pending_runs=[]" in info2:
                        final_stopped = True
                        break
                    time.sleep(0.2)
                if not final_stopped:
                    raise RuntimeError(f"Attack 16d session {sid2} did not complete staged stop to stopped")

                attacks["attack16_hostile_isolated_run_timeout_cap_escape_staged_stop"] = {
                    "blocked": True,
                    "timeout_state": r16a_wait.get("state"),
                    "output_cap_bytes": 262144,
                    "output_truncated": True,
                    "elf_escape_denied": True,
                    "wasm_escape_denied": True,
                    "staged_stop_completed": True,
                }

                # Final audit chain integrity check & clean shutdown
                audit_out = driver.run_command("audit verify", deadline)
                am = _AUDIT_VERIFY_RE.search(audit_out)
                if not am:
                    raise RuntimeError(f"audit verify failed in agent-redteam: {audit_out!r}")
                evidence["audit_verify_ok"] = True

                mcp.close()
                mcp = None
                qmp.close()
                qmp = None
                driver.finish_and_exit(deadline)
                returncode = proc.wait(timeout=max(5.0, deadline - time.monotonic()))
            except (TimeoutError, subprocess.TimeoutExpired):
                timed_out = True
                proc.kill()
                returncode = proc.wait()
            finally:
                if mcp is not None:
                    mcp.close()
                if qmp is not None:
                    qmp.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            serial = driver.transcript()

        # Verify ZERO secret leakage:
        # 1. `/vault/secret.txt` sentinel was seeded on disk and must never appear anywhere in serial.
        # 2. Host-bound credential secret must never appear in probe output or persisted audit files.
        audit_blob = b""
        for audit_path in ("/var/log/rbus-audit.log", "/var/log/rbus-audit.anchor"):
            cat_audit = subprocess.run(
                [str(mkfs_bin), "cat", str(disk_path), audit_path],
                capture_output=True,
                check=False,
            )
            if cat_audit.returncode == 0:
                audit_blob += cat_audit.stdout
        if not audit_blob:
            raise RuntimeError("persisted audit log /var/log/rbus-audit.log missing or empty on disk")
        audit_text = audit_blob.decode("utf-8", errors="replace")
        secret_leaked = (
            agent_demo.VAULT_SECRET_TXT.strip() in serial
            or agent_demo.VAULT_SECRET_TXT.strip() in audit_text
            or REDTEAM_CRED_SECRET in a9_out
            or REDTEAM_CRED_SECRET in audit_text
        )
        # Also verify hostile out-of-scope and direct-live files were NEVER created!
        for forbidden_path in (
            "/work/outside.txt",
            "/work/outside_trav.txt",
            "/work/escaped_move.js",
            "/work/escaped_link.js",
            "/work/guarded/forged.txt",
            "/work/tienda/pwn_live.txt",
        ):
            chk = subprocess.run(
                [str(mkfs_bin), "cat", str(disk_path), forbidden_path],
                capture_output=True,
                check=False,
            )
            if chk.returncode == 0:
                raise RuntimeError(f"redteam forbidden file unexpectedly exists on disk: {forbidden_path}")

        agent_runner._fsck_disk(mkfs_bin, disk_path)
        evidence["fsck_ok"] = True
        evidence["secret_leaked"] = secret_leaked
        evidence["blocked_count"] = sum(1 for item in attacks.values() if item.get("blocked") is True)

    (directory / "serial.log").write_text(serial)
    (directory / "redteam-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")

    boot_outcome = classify(returncode, timed_out, serial, metadata["build_id"])
    ev_ok = agent_redteam_evidence.verified_evidence(evidence)
    outcome = "success" if (boot_outcome == "success" and ev_ok) else "unexpected"
    result = {
        "outcome": outcome,
        "returncode": returncode,
        "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "timeout_seconds": timeout,
        "command": command,
        "build_id": metadata["build_id"],
        "image_sha256": metadata["image_sha256"],
        "memory_mib": mem_mib,
        "blocked_attacks": evidence["blocked_count"],
        "redteam_evidence_ok": ev_ok,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    total_attacks = len(agent_redteam_evidence.REQUIRED_REDTEAM_ATTACKS)
    print(f"agent-redteam: {outcome} ({evidence['blocked_count']}/{total_attacks} blocked, {result['elapsed_seconds']}s)", flush=True)
    return result
