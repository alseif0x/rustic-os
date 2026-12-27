# SPDX-License-Identifier: Apache-2.0
"""Strict verification of M6 `mode=desktop` compositor (D1), VirtIO input (I1), desktop UX (M6), and browser (W1-W5)."""
import re

FATAL_MARKERS = ("RUSTIC PANIC", "RUSTIC FATAL", "RUSTIC EXCEPTION")
REQUIRED_SERVICES = (
    "supervisor",
    "shell",
    "virtio-blk-drv",
    "vfs-srv",
    "rbus-broker",
    "virtio-rng-drv",
    "virtio-net-drv",
    "net-srv",
    "compositor",
    "virtio-input-drv",
)

W2_SPANISH_MARKERS = ("¡Hola, España!", "áéíóúüñ", "ÁÉÍÓÚÜÑ", "¿Cómo estás?")
W2_GREEK_MARKERS = ("Ελληνικά:", "Αβγδ", "Ωμέγα")
W2_CJK_MARKERS = ("日本語", "中文", "漢字", "世界")
W5_TLS_ERRORS = ("cert_expired", "hostname_mismatch", "untrusted_ca")

_UI_INFO_RE = re.compile(
    r"ui fb=(?P<w>\d+)x(?P<h>\d+)@(?P<bpp>\d+) gop=(?P<gop>[01]) windows=\d+ blits=\d+"
)
_CAPTURE_OK_RE = re.compile(
    r"capture ok \d+x\d+ hash=0x[0-9a-f]+ non_bg=(?P<non_bg>\d+) colors=(?P<colors>\d+)"
)
_TRUST_LOADED_RE = re.compile(r"trust loaded epoch=[1-9][0-9]{8,} ca_bytes=[1-9][0-9]*")
_I1_CURSOR_RE = re.compile(
    r"cursor x=\d+ y=\d+ down=[01] visible=1 devices=2 events=[1-9]\d*"
)
_TERM_STARTED_RE = re.compile(r"started desktop-term pid=(?P<pid>[1-9][0-9]*)")
_TAB_STARTED_RE = re.compile(r"started browser-tab pid=(?P<pid>[1-9][0-9]*)")
_M6_DRAGME_WIN_RE = re.compile(
    r"win=\d+ pid=\d+ active=[01] bounds=\d+,\d+,(?P<w>\d+),(?P<h>\d+) title=DragMe\b"
)
_M6_TOOLBAR_BACK_RE = re.compile(r"node=9001 role=button name=back\b")
_M6_TOOLBAR_URL_RE = re.compile(r"node=9003 role=text_input name=url\b")
_M6_TOOLBAR_GO_RE = re.compile(r"node=9004 role=button name=go\b")
_W1_ROLE_RES = tuple(
    re.compile(rf"node=\d+ role={role} .* bounds=\d+,\d+,(?P<w>[1-9]\d*),(?P<h>[1-9]\d*)")
    for role in ("heading", "link", "list_item", "image", "container")
)
_W3_COUNT_1_RE = re.compile(r"node=\d+ role=\S+ name=count text=1 value=")
_W3_COUNT_2_RE = re.compile(r"node=\d+ role=\S+ name=count text=2 value=")
_W5_TLS_RES = {
    err: re.compile(rf"BROWSER_TAB ok tls_rejected={re.escape(err)}\b")
    for err in W5_TLS_ERRORS
}


def verify_desktop_evidence(checks, servers):
    """Validate structured host fixture server counters and D1/W1-W5 mission checks."""
    if not isinstance(checks, dict) or not isinstance(servers, dict):
        return False
    required_true = (
        "d1_gop_info",
        "d1_windows_and_demo",
        "d1_capture_authorized",
        "d1_capture_denied",
        "m13_surface_ok",
        "i1_input_devices",
        "i1_pointer_move",
        "i1_window_drag",
        "i1_window_close_click",
        "i1_term_keyboard_help",
        "i1_term_clean_exit",
        "m6_mouse_resize",
        "m6_taskbar_launch_files",
        "m6_files_browse_preview",
        "m6_files_snap_create",
        "m6_files_cow_rollback",
        "m6_files_clean_close",
        "m6_browser_toolbar_nav",
        "m10_clipboard_ok",
        "m10_guard_app_ok",
        "m10_gzip_png_web_ok",
        "trust_loaded",
        "w1_rendered_and_isolated",
        "w1_capture_ok",
        "w2_unicode_clean",
        "w3_js_user_and_api_parity",
        "w4_post_form_ok",
        "w4_get_form_ok",
        "w5_cert_expired",
        "w5_hostname_mismatch",
        "w5_untrusted_ca",
        "m14_ai_copilot_ok",
        "m14_guard_diff_rollback_ok",
        "m15_keymap_audio_ok",
        "m15_vault_ok",
        "m15_apps_ok",
        "m16_hwdiag_ok",
        "m17_browser_v2_ok",
        "m19_index_vault_privacy_ok",
        "m19_vsock_llm_ok",
        "m19_workflow_ok",
        "m19_branch_guard_merge_ok",
        "m22_browser_v3_ok",
        "m22_keyring_session_ok",
        "m22_theme_notify_ok",
    )
    if any(checks.get(key) is not True for key in required_true):
        return False

    tab_pids = checks.get("tab_pids")
    if not isinstance(tab_pids, list) or len(tab_pids) < 5 or len(set(tab_pids)) != len(tab_pids):
        return False

    if (
        servers.get("expired_requests_served", 1) != 0
        or servers.get("wrongname_requests_served", 1) != 0
        or servers.get("untrusted_requests_served", 1) != 0
    ):
        return False

    valid_reqs = servers.get("valid_https_requests", [])
    paths = {(m, p) for m, p in valid_reqs}
    for expected in (
        ("GET", "/w1"),
        ("GET", "/img/logo.ppm"),
        ("GET", "/m10"),
        ("GET", "/img/badge.png"),
        ("GET", "/w2"),
        ("GET", "/w3"),
        ("GET", "/w4"),
        ("POST", "/submit"),
        ("GET", "/search?q=rustic"),
        ("POST", "/v1/chat/completions"),
        ("GET", "/m17"),
        ("GET", "/api/m17"),
    ):
        if expected not in paths:
            return False

    post_submissions = servers.get("post_submissions", [])
    if not any(
        entry.get("user") == "alice" and entry.get("note") == "hola España"
        for entry in post_submissions
        if isinstance(entry, dict)
    ):
        return False

    get_queries = servers.get("get_queries", [])
    return "rustic" in get_queries


def verified(serial, records):
    """Require complete `mode=desktop` D1 + W1-W5 serial transcript and zero-leak reclaim."""
    if any(marker in serial for marker in FATAL_MARKERS):
        return False
    if "RusticOS v2 shell" not in serial:
        return False
    if any(service not in serial for service in REQUIRED_SERVICES):
        return False

    # D1: live UEFI GOP framebuffer, multi-window semantic tree, action, bounded capture + denial.
    info_match = _UI_INFO_RE.search(serial)
    if info_match is None:
        return False
    if (
        int(info_match.group("w")) < 640
        or int(info_match.group("h")) < 480
        or int(info_match.group("bpp")) != 32
        or info_match.group("gop") != "1"
    ):
        return False

    trust_match = _TRUST_LOADED_RE.search(serial, info_match.end())
    if trust_match is None:
        return False
    d1_section = serial[info_match.end() : trust_match.start()]
    for marker in (
        "opened window id=",
        "demo scene ok replaced=0",
        "surface presented win=",
        "title=Notes",
        "title=Control",
        "activated window id=",
        "role=button name=Apply",
        "action ok queued=",
        "closed window id=",
    ):
        if marker not in d1_section:
            return False
    if (
        "error: capture_unauthorized" not in d1_section
        and "error: capture_out_of_bounds" not in d1_section
    ):
        return False
    d1_captures = [
        m for m in _CAPTURE_OK_RE.finditer(d1_section) if int(m.group("non_bg")) > 0
    ]
    if not d1_captures:
        return False

    # I1: live VirtIO input devices, hardware cursor move, DragMe drag/close, desktop-term help + clean exit.
    if _I1_CURSOR_RE.search(d1_section) is None:
        return False
    if _TERM_STARTED_RE.search(d1_section) is None:
        return False
    for marker in ("title=DragMe", "RusticOS Terminal", "help, echo, ls, cat"):
        if marker not in d1_section:
            return False

    # M6 (pre-trust): hardware mouse resize on DragMe, taskbar [Files] launch, preview & CoW rollback.
    if not any(
        int(m.group("w")) >= 340 and int(m.group("h")) >= 200
        for m in _M6_DRAGME_WIN_RE.finditer(d1_section)
    ):
        return False
    for marker in (
        "title=RusticOS Files",
        "rollback:gui-snap-1",
        "Rolled back to gui-snap-1",
        "Welcome to RusticOS",
        "clip=hello-m10",
    ):
        if marker not in d1_section:
            return False
    if "title=Agents" not in d1_section and "title=Agent Guard" not in d1_section:
        return False

    # Browser section after trust load: W1 (+ M6 toolbar) -> W2 -> W3 -> W4 -> W5.
    post_trust = serial[trust_match.end() :]
    if "\ufffd" in post_trust:
        return False

    if (
        _M6_TOOLBAR_BACK_RE.search(post_trust) is None
        or _M6_TOOLBAR_URL_RE.search(post_trust) is None
        or _M6_TOOLBAR_GO_RE.search(post_trust) is None
    ):
        return False
    w2_nav_pos = post_trust.find("name=W2 Unicode")
    if w2_nav_pos == -1 or post_trust.find("name=W1 Fixture", w2_nav_pos) == -1:
        return False

    tab_starts = list(_TAB_STARTED_RE.finditer(post_trust))
    if len(tab_starts) < 5:
        return False

    # W1: HTML/CSS/image + non-zero geometry + multi-color authorized capture.
    if any(rx.search(post_trust) is None for rx in _W1_ROLE_RES):
        return False
    if "RusticOS W1" not in post_trust or "Styled Box" not in post_trust:
        return False
    if "M10 Gzip PNG" not in post_trust:
        return False
    w1_captures = [
        m
        for m in _CAPTURE_OK_RE.finditer(post_trust)
        if int(m.group("non_bg")) > 0 and int(m.group("colors")) >= 3
    ]
    if not w1_captures:
        return False

    # W2: trilingual UTF-8 preserved cleanly with zero replacement characters.
    for marker in (*W2_SPANISH_MARKERS, *W2_GREEK_MARKERS, *W2_CJK_MARKERS):
        if marker not in post_trust:
            return False

    # W3: JS counter incremented by direct user click (1) and identical API click (2).
    c1 = _W3_COUNT_1_RE.search(post_trust)
    if c1 is None:
        return False
    c2 = _W3_COUNT_2_RE.search(post_trust, c1.end())
    if c2 is None:
        return False

    # W4: labeled POST form (with Spanish UTF-8) and GET form responses rendered.
    for marker in ("Submitted", "user=alice note=hola España", "Search", "query=rustic"):
        if marker not in post_trust:
            return False

    # W5: all three invalid TLS certificates rejected cleanly by isolated browser tabs.
    for err, rx in _W5_TLS_RES.items():
        if rx.search(post_trust) is None:
            return False

    # M14: live AI Copilot auto-snapshot + Agent Guard human approval + visual diff + rollback.
    for marker in (
        "title=RusticOS Copilot",
        "Waiting approval #1 (snap=ai-pre-1)",
        "Ticket #1 approved",
        "Applied vfs.write /work/welcome.txt (snap=ai-pre-1)",
        "Updated by RusticOS Copilot (M14)",
        "modified /work/welcome.txt",
        "Rolled back to ai-pre-1",
    ):
        if marker not in post_trust:
            return False

    if "shutting down..." not in serial:
        return False

    try:
        desktop_records = records(serial, "RUSTIC DESKTOP ")
        if len(desktop_records) != 1:
            return False
        d_vals = {key: int(value) for key, value in desktop_records[0].items()}
        if not (
            d_vals.get("verified") == 1
            and d_vals.get("gop") == 1
            and d_vals.get("d1") == 1
            and d_vals.get("i1") == 1
            and d_vals.get("m6") == 1
            and d_vals.get("w1") == 1
            and d_vals.get("w2") == 1
            and d_vals.get("w3") == 1
            and d_vals.get("w4") == 1
            and d_vals.get("w5") == 1
            and d_vals.get("bad_certs_served") == 0
        ):
            return False

        shell_records = records(serial, "RUSTIC SHELL ")
        if len(shell_records) != 1:
            return False
        s_vals = {key: int(value) for key, value in shell_records[0].items()}
        return (
            s_vals.get("stopped") == 1
            and s_vals.get("reclaimed") == 1
            and s_vals["free_before"] == s_vals["free_after"] > 0
        )
    except (KeyError, ValueError):
        return False
