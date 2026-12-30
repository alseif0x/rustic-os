# SPDX-License-Identifier: Apache-2.0
"""Interactive graphical RusticOS desktop launcher (`python3 tools/boot.py gui`)."""
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time

import environment
from . import desktop_runner, image, net_runner, nvme_runner, rbus_runner, shell_runner, vfs_runner

ROOT = environment.ROOT
SMP_CPUS = 2
SHELL_PROMPT = shell_runner.SHELL_PROMPT
DISK_SIZE_MIB = vfs_runner.DISK_SIZE_MIB
AGENTS_DISK_SIZE_MIB = 512
DEFAULT_AGENTS_MCP_SOCKET = "/tmp/rusticos-mcp.sock"
BOOTSTRAP_TIMEOUT_SECS = 45.0


def resolve_agents_config(*, agents=False, mcp_socket=None):
    """Resolve persistent agent-mode disk size and QEMU MCP socket settings."""
    if not agents and mcp_socket is None:
        return {
            "enabled": False,
            "disk_size_mib": DISK_SIZE_MIB,
            "mcp_socket": None,
            "mcp_qemu_args": [],
        }
    sock_path = Path(mcp_socket or DEFAULT_AGENTS_MCP_SOCKET).expanduser().resolve()
    return {
        "enabled": True,
        "disk_size_mib": AGENTS_DISK_SIZE_MIB if agents else DISK_SIZE_MIB,
        "mcp_socket": sock_path,
        "mcp_qemu_args": rbus_runner.virtio_mcp_socket_args(sock_path),
    }

WELCOME_REL_PATH = "work/welcome.txt"
WELCOME_TEXT = (
    "Welcome to RusticOS Interactive Desktop!\n"
    "Try 'ls /work', 'cat /work/welcome.txt', or click the Notes window.\n"
)


def detect_display_backends(help_text):
    """Parse `qemu-system-x86_64 -display help` output into a set of backend names."""
    backends = set()
    for raw in help_text.splitlines():
        line = raw.strip()
        if not line or ":" in line:
            continue
        token = line.split()[0].lower()
        if token.replace("-", "").isalnum():
            backends.add(token)
    return backends


def query_display_backends(qemu_bin="qemu-system-x86_64"):
    """Query QEMU for compiled-in display backends."""
    proc = subprocess.run(
        [qemu_bin, "-display", "help"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return set()
    return detect_display_backends(proc.stdout + "\n" + proc.stderr)


def select_display(requested, available, *, has_gui_env=None):
    """Choose a concrete QEMU display backend (`gtk`, `sdl`, or `vnc`)."""
    if has_gui_env is None:
        has_gui_env = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    if requested == "auto":
        if has_gui_env:
            for candidate in ("gtk", "sdl"):
                if candidate in available:
                    return candidate
        return "vnc"
    if requested in ("gtk", "sdl"):
        if available and requested not in available:
            raise RuntimeError(
                f"QEMU display backend {requested!r} is unavailable "
                f"(available: {sorted(available)}); use `--display vnc` or install "
                "`sudo apt install qemu-system-gui`"
            )
        return requested
    if requested == "vnc":
        return "vnc"
    raise ValueError(f"unsupported display backend: {requested!r}")


def display_args_for(backend, vnc_port):
    """Build QEMU display CLI flags for `gtk`, `sdl`, or `vnc`."""
    if backend == "vnc":
        if vnc_port < 5900:
            raise ValueError("vnc_port must be >= 5900")
        return ["-display", "none", "-vnc", f"127.0.0.1:{vnc_port - 5900}"]
    if backend in ("gtk", "sdl"):
        return ["-display", backend]
    raise ValueError(f"unsupported display backend: {backend!r}")


def build_public_web_ca_bundle(local_ca_pem_path, max_bytes=120_000):
    """Combine local test CA with common host public Root CAs up to `max_bytes`."""
    out = Path(local_ca_pem_path).read_text(encoding="utf-8")
    if out and not out.endswith("\n"):
        out += "\n"
    preferred = (
        # Let's Encrypt / ISRG
        "/etc/ssl/certs/ISRG_Root_X1.pem",
        "/etc/ssl/certs/ISRG_Root_X2.pem",
        # DigiCert
        "/etc/ssl/certs/DigiCert_Global_Root_G2.pem",
        "/etc/ssl/certs/DigiCert_Global_Root_G3.pem",
        "/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem",
        "/etc/ssl/certs/DigiCert_TLS_RSA4096_Root_G5.pem",
        "/etc/ssl/certs/DigiCert_TLS_ECC_P384_Root_G5.pem",
        "/etc/ssl/certs/DigiCert_High_Assurance_EV_Root_CA.pem",
        "/etc/ssl/certs/DigiCert_Global_Root_CA.pem",
        # Google Trust Services (Google, Cloudflare)
        "/etc/ssl/certs/GTS_Root_R1.pem",
        "/etc/ssl/certs/GTS_Root_R2.pem",
        "/etc/ssl/certs/GTS_Root_R3.pem",
        "/etc/ssl/certs/GTS_Root_R4.pem",
        # Sectigo / USERTrust / COMODO
        "/etc/ssl/certs/USERTrust_RSA_Certification_Authority.pem",
        "/etc/ssl/certs/USERTrust_ECC_Certification_Authority.pem",
        "/etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_R46.pem",
        "/etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_E46.pem",
        "/etc/ssl/certs/COMODO_RSA_Certification_Authority.pem",
        "/etc/ssl/certs/COMODO_ECC_Certification_Authority.pem",
        # GlobalSign
        "/etc/ssl/certs/GlobalSign_Root_CA_-_R3.pem",
        "/etc/ssl/certs/GlobalSign_ECC_Root_CA_-_R4.pem",
        "/etc/ssl/certs/GlobalSign_ECC_Root_CA_-_R5.pem",
        "/etc/ssl/certs/GlobalSign_Root_CA_-_R6.pem",
        "/etc/ssl/certs/GlobalSign_Root_R46.pem",
        "/etc/ssl/certs/GlobalSign_Root_E46.pem",
        # Amazon Trust Services
        "/etc/ssl/certs/Amazon_Root_CA_1.pem",
        "/etc/ssl/certs/Amazon_Root_CA_2.pem",
        "/etc/ssl/certs/Amazon_Root_CA_3.pem",
        "/etc/ssl/certs/Amazon_Root_CA_4.pem",
        # Baltimore / Cloudflare / SSL.com / GoDaddy / Starfield / IdenTrust
        "/etc/ssl/certs/Baltimore_CyberTrust_Root.pem",
        "/etc/ssl/certs/SSL.com_TLS_RSA_Root_CA_2022.pem",
        "/etc/ssl/certs/SSL.com_TLS_ECC_Root_CA_2022.pem",
        "/etc/ssl/certs/Go_Daddy_Root_Certificate_Authority_-_G2.pem",
        "/etc/ssl/certs/Starfield_Root_Certificate_Authority_-_G2.pem",
        "/etc/ssl/certs/Starfield_Services_Root_Certificate_Authority_-_G2.pem",
        "/etc/ssl/certs/IdenTrust_Commercial_Root_CA_1.pem",
    )
    seen = {out.strip()} if out.strip() else set()
    for cert_path in preferred:
        p = Path(cert_path)
        if not p.is_file():
            continue
        pem = p.read_text(encoding="utf-8")
        if pem and not pem.endswith("\n"):
            pem += "\n"
        key = pem.strip()
        if not key or key in seen:
            continue
        if len((out + pem).encode("utf-8")) <= max_bytes:
            out += pem
            seen.add(key)
    return out


def prepare_gui_disk(
    disk_path,
    mkfs_bin,
    desktop_term_elf,
    browser_tab_elf,
    edit_elf,
    ca_der_path,
    epoch_secs,
    staging_dir,
    *,
    files_elf=None,
    approvals_elf=None,
    assistant_elf=None,
    sysmon_elf=None,
    settings_elf=None,
    hwdiag_elf=None,
    viewer_elf=None,
    launcher_elf=None,
    rbus_inspector_elf=None,
    llm_url=None,
    ca_bundle_pem_text=None,
    valid_port=None,
    update_existing=False,
    disk_size_mib=DISK_SIZE_MIB,
):
    """Format a RusticFS image (64 MiB default, 512 MiB with `--agents`) or refresh in place.

    When `update_existing=True`, validates the existing image with `rustic-mkfs fsck`
    and updates only system binaries/TLS trust (`/bin/*`, `/etc/ssl/*`, `/etc/browser/home.txt`),
    leaving user data in `/work/*`, `/var/agents/missions/*`, and CoW snapshots/branches intact.
    """
    disk_path = Path(disk_path)
    staging = Path(staging_dir)
    rel_paths = [
        desktop_runner.DESKTOP_TERM_REL_PATH,
        desktop_runner.BROWSER_TAB_REL_PATH,
        shell_runner.EDIT_REL_PATH,
        "etc/ssl/ca.der",
        "etc/ssl/epoch.txt",
    ]
    if not update_existing:
        rel_paths.append(WELCOME_REL_PATH)
    if files_elf is not None:
        rel_paths.append(desktop_runner.FILES_REL_PATH)
    if approvals_elf is not None:
        rel_paths.append(desktop_runner.APPROVALS_REL_PATH)
    if assistant_elf is not None:
        rel_paths.append(desktop_runner.ASSISTANT_REL_PATH)
    if sysmon_elf is not None:
        rel_paths.append(desktop_runner.SYSMON_REL_PATH)
    if settings_elf is not None:
        rel_paths.append(desktop_runner.SETTINGS_REL_PATH)
    if hwdiag_elf is not None:
        rel_paths.append(desktop_runner.HWDIAG_REL_PATH)
    if viewer_elf is not None:
        rel_paths.append(desktop_runner.VIEWER_REL_PATH)
    if launcher_elf is not None:
        rel_paths.append(desktop_runner.LAUNCHER_REL_PATH)
    if rbus_inspector_elf is not None:
        rel_paths.append(desktop_runner.RBUS_INSPECTOR_REL_PATH)
    if llm_url is not None or valid_port is not None:
        rel_paths.append(desktop_runner.ASSISTANT_ENDPOINT_REL_PATH)
    if ca_bundle_pem_text is not None:
        rel_paths.append("etc/ssl/ca-bundle.pem")
    if valid_port is not None:
        rel_paths.append(desktop_runner.BROWSER_HOME_REL_PATH)
    for rel in rel_paths:
        (staging / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(desktop_term_elf, staging / desktop_runner.DESKTOP_TERM_REL_PATH)
    if files_elf is not None:
        shutil.copyfile(files_elf, staging / desktop_runner.FILES_REL_PATH)
    if approvals_elf is not None:
        shutil.copyfile(approvals_elf, staging / desktop_runner.APPROVALS_REL_PATH)
    if assistant_elf is not None:
        shutil.copyfile(assistant_elf, staging / desktop_runner.ASSISTANT_REL_PATH)
    if sysmon_elf is not None:
        shutil.copyfile(sysmon_elf, staging / desktop_runner.SYSMON_REL_PATH)
    if settings_elf is not None:
        shutil.copyfile(settings_elf, staging / desktop_runner.SETTINGS_REL_PATH)
    if hwdiag_elf is not None:
        shutil.copyfile(hwdiag_elf, staging / desktop_runner.HWDIAG_REL_PATH)
    if viewer_elf is not None:
        shutil.copyfile(viewer_elf, staging / desktop_runner.VIEWER_REL_PATH)
    if launcher_elf is not None:
        shutil.copyfile(launcher_elf, staging / desktop_runner.LAUNCHER_REL_PATH)
    if rbus_inspector_elf is not None:
        shutil.copyfile(rbus_inspector_elf, staging / desktop_runner.RBUS_INSPECTOR_REL_PATH)
    if llm_url is not None:
        (staging / desktop_runner.ASSISTANT_ENDPOINT_REL_PATH).write_text(
            f"{llm_url.strip()}\n", encoding="utf-8"
        )
    elif valid_port is not None:
        (staging / desktop_runner.ASSISTANT_ENDPOINT_REL_PATH).write_text(
            f"https://fixture.rustic.test:{valid_port}/v1/chat/completions\n",
            encoding="utf-8",
        )
    if ca_bundle_pem_text is not None:
        (staging / "etc/ssl/ca-bundle.pem").write_text(ca_bundle_pem_text, encoding="utf-8")
    shutil.copyfile(browser_tab_elf, staging / desktop_runner.BROWSER_TAB_REL_PATH)
    shutil.copyfile(edit_elf, staging / shell_runner.EDIT_REL_PATH)
    if not update_existing:
        (staging / WELCOME_REL_PATH).write_text(WELCOME_TEXT, encoding="utf-8")
    if valid_port is not None:
        (staging / desktop_runner.BROWSER_HOME_REL_PATH).write_text(
            f"https://fixture.rustic.test:{valid_port}/home\n", encoding="utf-8"
        )
    shutil.copyfile(ca_der_path, staging / "etc/ssl/ca.der")
    (staging / "etc/ssl/epoch.txt").write_text(f"{epoch_secs}\n", encoding="utf-8")

    if update_existing:
        subprocess.run([str(mkfs_bin), "fsck", str(disk_path)], check=True)
    else:
        disk_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [str(mkfs_bin), "format", str(disk_path), "--size-mib", str(disk_size_mib)],
            check=True,
        )
    subprocess.run(
        [str(mkfs_bin), "populate", str(disk_path), "--src", str(staging)],
        check=True,
    )


def _send_paced_bytes(stream, data):
    """Write user serial bytes in small chunks paced below COM1's 16-byte FIFO."""
    chunk_size = shell_runner.TX_CHUNK_BYTES
    delay = shell_runner.TX_CHUNK_DELAY_SECONDS
    for offset in range(0, len(data), chunk_size):
        stream.write(data[offset : offset + chunk_size])
        stream.flush()
        if offset + chunk_size < len(data):
            time.sleep(delay)


GUI_HOME_HTML = (
    "<!DOCTYPE html><html><head><title>RusticOS Browser</title>"
    "<style>"
    "body { color: #1a202c; }"
    "h1 { color: #1e40af; }"
    ".hero { width: 480px; height: 44px; background-color: #1e3a8a; color: #ffffff; margin: 8px; padding: 8px; }"
    ".card { width: 480px; background-color: #eef2ff; margin: 6px; padding: 6px; }"
    "</style></head><body>"
    "<h1>RusticOS Native Browser (TLS 1.3)</h1>"
    "<div class=\"hero\">Isolated Ring-3 Process-Per-Tab Engine</div>"
    "<p>Click any link below to browse live HTTPS pages:</p>"
    "<a href=\"/w1\">W1: HTML/CSS + Local Logo Image</a>"
    "<a href=\"/w2\">W2: Unicode (Spanish, Greek, CJK)</a>"
    "<a href=\"/w3\">W3: Live JavaScript Click Counter</a>"
    "<a href=\"/w4\">W4: Interactive Forms (GET and POST)</a>"
    "<div class=\"card\">Zero VFS access, zero device caps, strict X.509 CA verification.</div>"
    "</body></html>"
)


def _gui_web_handler(fixture_app):
    """Wrap `DesktopFixtureApp` with a `/home` portal and Back links for interactive GUI use."""

    def handle(method, path, headers, body):
        if method == "GET" and path in ("/", "/home"):
            return "200 OK", ["Content-Type: text/html; charset=utf-8"], GUI_HOME_HTML.encode("utf-8")
        status, resp_headers, resp_body = fixture_app.handle(method, path, headers, body)
        if any("text/html" in h.lower() for h in resp_headers) and b"</body>" in resp_body:
            nav = b'<a href="/home">&lt;-- Back to Browser Home</a></body>'
            resp_body = resp_body.replace(b"</body>", nav, 1)
        return status, resp_headers, resp_body

    return handle


def _bootstrap_desktop(shell, valid_port, deadline, *, public_web=False, llm_url=None):
    """Configure TLS trust/egress and open Terminal, Files, and live HTTPS Browser side-by-side."""
    from urllib.parse import urlsplit

    shell.wait_for(SHELL_PROMPT, deadline)
    if public_web:
        shell.run_command("net load-trust /etc/ssl/ca-bundle.pem rtc", deadline)
    else:
        shell.run_command("net load-trust", deadline)
    shell.run_command(f"net allow fixture.rustic.test https {valid_port}", deadline)
    if llm_url:
        parsed = urlsplit(llm_url)
        if parsed.hostname:
            port = parsed.port or 443
            shell.run_command(f"net allow {parsed.hostname} https {port}", deadline)

    shell.run_command(
        f"term {desktop_runner.DESKTOP_TERM_GUEST_PATH} bg=1 "
        "win_x=24 win_y=28 win_w=590 win_h=350",
        deadline,
    )
    shell.run_command(
        f"files {desktop_runner.FILES_GUEST_PATH} bg=1 "
        "win_x=24 win_y=392 win_w=590 win_h=360",
        deadline,
    )
    shell.run_command(
        f"browse {desktop_runner.BROWSER_TAB_GUEST_PATH} bg=1 mode=interactive "
        "max_events=0 timeout_ticks=0 win_x=632 win_y=28 win_w=624 win_h=724 "
        f"url=https://fixture.rustic.test:{valid_port}/home ip=10.0.2.2",
        deadline,
    )


def _relay_serial_interactive(process):
    """Forward QEMU serial stdout and optional host stdin interactively until exit or Ctrl-C."""
    stdout_fd = process.stdout.fileno()
    stdin_fd = None
    try:
        if sys.stdin is not None and not sys.stdin.closed and sys.stdin.isatty():
            stdin_fd = sys.stdin.fileno()
    except (OSError, ValueError):
        stdin_fd = None

    while process.poll() is None:
        watch = [stdout_fd]
        if stdin_fd is not None:
            watch.append(stdin_fd)
        try:
            readable, _, _ = select.select(watch, [], [], 0.1)
        except InterruptedError:
            continue

        if stdout_fd in readable:
            chunk = os.read(stdout_fd, 4096)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()

        if stdin_fd is not None and stdin_fd in readable:
            user_bytes = os.read(stdin_fd, 256)
            if not user_bytes:
                stdin_fd = None
                continue
            try:
                _send_paced_bytes(process.stdin, user_bytes)
            except BrokenPipeError:
                break


def run(
    display="auto",
    vnc_port=5900,
    memory=image.DEFAULT_MEMORY_MIB,
    disk=None,
    fat_disk=None,
    public_web=False,
    llm_url=None,
    agents=False,
    mcp_socket=None,
):
    """Build `mode=desktop`, seed RusticFS + TLS fixture, and launch an interactive GUI VM."""
    agents_cfg = resolve_agents_config(agents=agents, mcp_socket=mcp_socket)
    uefi_image = Path(image.build("desktop", memory)).resolve()
    mkfs_path = vfs_runner.ensure_mkfs(ROOT)
    desktop_term_elf = shell_runner.locate_standalone_elf("desktop-term", ROOT)
    files_elf = shell_runner.locate_standalone_elf("files", ROOT)
    approvals_elf = shell_runner.locate_standalone_elf("approvals", ROOT)
    assistant_elf = shell_runner.locate_standalone_elf("assistant", ROOT)
    sysmon_elf = shell_runner.locate_standalone_elf("sysmon", ROOT)
    settings_elf = shell_runner.locate_standalone_elf("settings", ROOT)
    hwdiag_elf = shell_runner.locate_standalone_elf("hwdiag", ROOT)
    viewer_elf = shell_runner.locate_standalone_elf("viewer", ROOT)
    launcher_elf = shell_runner.locate_standalone_elf("launcher", ROOT)
    rbus_inspector_elf = shell_runner.locate_standalone_elf("rbus-inspector", ROOT)
    browser_tab_elf = shell_runner.locate_standalone_elf("browser-tab", ROOT)
    edit_elf = shell_runner.locate_standalone_elf("edit", ROOT)

    available = query_display_backends()
    backend = select_display(display, available)
    config = environment.CONFIG
    fat_disk_path = Path(fat_disk).resolve() if fat_disk is not None else None
    if fat_disk_path is not None and not fat_disk_path.is_file():
        raise RuntimeError(f"--fat-disk image not found: {fat_disk_path}")

    with tempfile.TemporaryDirectory(prefix="rustic-gui-") as temporary:
        temp_root = Path(temporary)
        variables = temp_root / "OVMF_VARS.fd"
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", variables)

        pki = net_runner.generate_test_pki(temp_root / "pki")
        fixture_app = desktop_runner.DesktopFixtureApp()
        valid_srv = net_runner.LocalHttpsServer(
            pki["valid_pem"], pki["leaf_key"], _gui_web_handler(fixture_app)
        )

        try:
            if disk is not None:
                disk_path = Path(disk).resolve()
                update_existing = disk_path.exists()
            else:
                disk_path = temp_root / "rusticfs-gui.raw"
                update_existing = False
            ca_bundle_text = (
                build_public_web_ca_bundle(pki["ca_bundle_pem"]) if public_web else None
            )
            staging = temp_root / "seed"
            prepare_gui_disk(
                disk_path,
                mkfs_path,
                desktop_term_elf,
                browser_tab_elf,
                edit_elf,
                pki["ca_der"],
                pki["epoch_secs"],
                staging,
                files_elf=files_elf,
                approvals_elf=approvals_elf,
                assistant_elf=assistant_elf,
                sysmon_elf=sysmon_elf,
                settings_elf=settings_elf,
                hwdiag_elf=hwdiag_elf,
                viewer_elf=viewer_elf,
                launcher_elf=launcher_elf,
                rbus_inspector_elf=rbus_inspector_elf,
                llm_url=llm_url,
                ca_bundle_pem_text=ca_bundle_text,
                valid_port=valid_srv.port,
                update_existing=update_existing,
                disk_size_mib=agents_cfg["disk_size_mib"],
            )

            extra_storage = (
                nvme_runner.nvme_storage_args(fat_disk_path) if fat_disk_path is not None else []
            )
            mcp_sock_path = agents_cfg["mcp_socket"]
            if mcp_sock_path is not None:
                mcp_sock_path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    mcp_sock_path.unlink()
                except FileNotFoundError:
                    pass
            llm_sock = temp_root / "llm.sock"
            llm_bridge = desktop_runner.LocalVsockLlmBridge(llm_sock, upstream_url=llm_url)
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
                    f"if=virtio,format=raw,readonly=on,file={uefi_image}",
                    "-device",
                    "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    "-vga",
                    "std",
                ]
                + display_args_for(backend, vnc_port)
                + [
                    "-serial",
                    "stdio",
                    "-monitor",
                    "none",
                    "-no-reboot",
                ]
                + vfs_runner.virtio_storage_args(disk_path)
                + extra_storage
                + net_runner.virtio_net_and_rng_args()
                + desktop_runner.virtio_input_args()
                + desktop_runner.virtio_sound_args()
                + agents_cfg["mcp_qemu_args"]
                + desktop_runner.virtio_llm_socket_args(llm_sock)
            )

            if backend == "vnc":
                print(
                    f"RusticOS Graphical Desktop running on vnc://127.0.0.1:{vnc_port} — "
                    f"connect with: remmina -c vnc://127.0.0.1:{vnc_port} "
                    "(or install 'sudo apt install qemu-system-gui' for a direct GTK window)",
                    flush=True,
                )
            else:
                print(
                    f"RusticOS Graphical Desktop starting with QEMU `{backend}` display...",
                    flush=True,
                )
            if mcp_sock_path is not None:
                print(
                    f"RusticOS Agent Mode enabled ({agents_cfg['disk_size_mib']} MiB RusticFS disk, "
                    "persistent /var/agents/missions):",
                    flush=True,
                )
                print(f"  MCP Unix socket: {mcp_sock_path}", flush=True)
                print(
                    f"  Host MCP bridge: python3 tools/rustic_mcp.py --socket {mcp_sock_path}",
                    flush=True,
                )
            print(
                f"Live TLS 1.3 fixture: https://fixture.rustic.test:{valid_srv.port}/w1 "
                "(/w1, /w2, /w3, /w4)",
                flush=True,
            )
            print(
                "Bootstrapping desktop (RusticOS Terminal + RusticOS Files + RusticOS Browser)...",
                flush=True,
            )

            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            shell = rbus_runner.SerialShellDriver(process.stdin, process.stdout.fileno())
            try:
                _bootstrap_desktop(
                    shell,
                    valid_srv.port,
                    time.monotonic() + BOOTSTRAP_TIMEOUT_SECS,
                    public_web=public_web,
                    llm_url=llm_url,
                )
                print(
                    "RusticOS Interactive Desktop ready! Interact in the GUI window or type "
                    "serial shell commands below (Ctrl-C to shut down cleanly).",
                    flush=True,
                )
                print(
                    f"Tip: browse /bin/browser-tab.elf bg=1 mode=interactive "
                    f"url=https://fixture.rustic.test:{valid_srv.port}/w1 ip=10.0.2.2",
                    flush=True,
                )
                sys.stdout.write(SHELL_PROMPT)
                sys.stdout.flush()
                _relay_serial_interactive(process)
            except KeyboardInterrupt:
                print("\nShutting down RusticOS desktop cleanly...", flush=True)
                try:
                    if process.poll() is None and process.stdin is not None:
                        _send_paced_bytes(process.stdin, b"exit\n")
                        process.wait(timeout=5.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            finally:
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        finally:
            if "llm_bridge" in locals():
                llm_bridge.close()
            if agents_cfg["mcp_socket"] is not None:
                try:
                    agents_cfg["mcp_socket"].unlink()
                except OSError:
                    pass
            valid_srv.close()

    return 0
