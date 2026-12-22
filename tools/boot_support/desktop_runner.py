# SPDX-License-Identifier: Apache-2.0
"""Live `-smp 2` UEFI QEMU `mode=desktop` verifier: GOP compositor (D1) & browser (W1-W5)."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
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

_OPEN_WIN_RE = re.compile(r"opened window id=(?P<id>[1-9][0-9]*)")
_UI_INFO_RE = re.compile(
    r"ui fb=(?P<w>\d+)x(?P<h>\d+)@(?P<bpp>\d+) gop=(?P<gop>[01]) windows=(?P<win>\d+) blits=(?P<blits>\d+)"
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


class DesktopFixtureApp:
    """Thread-safe local TLS 1.3 fixture handler for W1-W4 browser verification."""

    def __init__(self):
        self._lock = threading.Lock()
        self._logo = build_logo_ppm_p3()
        self.post_submissions = []
        self.get_queries = []

    def handle(self, method, path, _headers, body):
        split = urlsplit(path)
        route = split.path
        if method == "GET" and route == "/img/logo.ppm":
            return "200 OK", ["Content-Type: image/x-portable-pixmap"], self._logo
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


def prepare_desktop_disk(disk_path, mkfs_bin, browser_tab_elf, ca_der_path, epoch_secs, staging_dir):
    """Format a 64 MiB RusticFS image containing `/bin/browser-tab.elf` and test TLS trust."""
    staging = Path(staging_dir)
    for rel in (BROWSER_TAB_REL_PATH, "etc/ssl/ca.der", "etc/ssl/epoch.txt"):
        (staging / rel).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(browser_tab_elf, staging / BROWSER_TAB_REL_PATH)
    shutil.copyfile(ca_der_path, staging / "etc/ssl/ca.der")
    (staging / "etc/ssl/epoch.txt").write_text(f"{epoch_secs}\n")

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
        last_nodes = parse_tree_nodes(last_out)
        if predicate(last_nodes):
            return last_nodes, last_out
        time.sleep(0.05)
    raise RuntimeError(
        f"timed out waiting for ui tree {win_id} ({desc}); last output:\n{last_out}"
    )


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


def execute_desktop_mission(shell, ports, epoch_secs, fixture_app, bad_servers, deadline):
    """Drive full live M5.2 `mode=desktop` D1 compositor + W1-W5 browser verification."""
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

    shell.run_command("net clear", deadline)
    shell.run_command(
        f"echo RUSTIC DESKTOP verified=1 gop=1 d1=1 w1=1 w2=1 w3=1 w4=1 w5=1 "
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
            prepare_desktop_disk(
                disk, mkfs_path, tab_path, pki["ca_der"], pki["epoch_secs"], staging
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
                    "-no-reboot",
                ]
                + vfs_runner.virtio_storage_args(disk)
                + net_runner.virtio_net_and_rng_args()
            )

            with (directory / "qemu.log").open("w") as log:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=log,
                )
                shell = rbus_runner.SerialShellDriver(process.stdin, process.stdout.fileno())
                try:
                    shell.wait_for(SHELL_PROMPT, deadline)
                    desktop_checks = execute_desktop_mission(
                        shell, ports, pki["epoch_secs"], fixture_app, bad_servers, deadline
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
            }
        finally:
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
