/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Comprehensive C11 unit test suite for `rustic-app-agent`:
 *   - IEEE 802.3 CRC-32 vectors & incremental update
 *   - `APP-CTRL v1` encode/decode roundtrips for all opcodes
 *   - `APP-CTRL v1` framing/version/length/CRC rejections
 *   - Streaming ring-buffer resync, fragmentation, and 64 KiB max payload
 *   - XDG `.desktop` scanning, field code stripping, `NoDisplay` skip, binary detection
 *   - Safe `proc_mgr` `fork()+execvp()` spawn, reap, TSV formatting, and strict tracked-PID kill
 *
 * Also supports `--verify-app-ctrl-stdin` for cross-language wire parity tests from Python.
 */
#include "protocol.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_wine_tests_run = 0;
static int g_mac_tests_run = 0;

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        g_tests_run++;                                  \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

#define RUN_WINE_TEST(fn)                               \
    do {                                                \
        fn();                                           \
        g_wine_tests_run++;                             \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

#define RUN_MAC_TEST(fn)                                \
    do {                                                \
        fn();                                           \
        g_mac_tests_run++;                              \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

static void mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    assert(len < sizeof(tmp));
    memcpy(tmp, path, len + 1u);
    for (size_t i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_bytes_mode(const char *path, const uint8_t *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0);
    if (len > 0u) {
        ssize_t w = write(fd, data, len);
        assert(w == (ssize_t)len);
    }
    close(fd);
    assert(chmod(path, mode) == 0);
}

static void write_file_mode(const char *path, const char *content, mode_t mode) {
    write_bytes_mode(path, (const uint8_t *)content, strlen(content), mode);
}

static void test_crc32_vectors(void) {
    assert(app_crc32((const uint8_t *)"", 0u) == 0x00000000u);
    assert(app_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u);

    uint32_t inc = app_crc32_update(0u, (const uint8_t *)"1234", 4u);
    inc = app_crc32_update(inc, (const uint8_t *)"56789", 5u);
    assert(inc == 0xCBF43926u);
}

static void test_app_ctrl_roundtrip_all_opcodes(void) {
    const uint16_t opcodes[] = {
        APP_OP_HELLO, APP_OP_READY,
        APP_OP_LIST_APPS_REQ, APP_OP_LIST_APPS_RESP,
        APP_OP_LAUNCH_REQ, APP_OP_LAUNCH_RESP,
        APP_OP_LIST_PROCS_REQ, APP_OP_LIST_PROCS_RESP,
        APP_OP_KILL_REQ, APP_OP_KILL_RESP,
        APP_OP_CLIPBOARD_SYNC,
        APP_OP_WINE_PREFIX_LIST_REQ, APP_OP_WINE_PREFIX_LIST_RESP,
        APP_OP_WINE_PREFIX_RESET_REQ, APP_OP_WINE_PREFIX_RESET_RESP,
        APP_OP_MAC_PREFIX_LIST_REQ, APP_OP_MAC_PREFIX_LIST_RESP,
        APP_OP_MAC_PREFIX_RESET_REQ, APP_OP_MAC_PREFIX_RESET_RESP,
        APP_OP_PING, APP_OP_PONG,
        APP_OP_SHUTDOWN_REQ
    };
    const char *sample = "kernel=6.12\ndistro=alpine\nwayland=1\nfirefox=1\nwine=0\nhome_mounted=1\napp_count=2\n";

    static uint8_t wire[APP_CTRL_MAX_FRAME];
    static app_frame_t decoded;

    for (size_t i = 0u; i < sizeof(opcodes) / sizeof(opcodes[0]); i++) {
        size_t wlen = 0u;
        uint32_t seq = (uint32_t)(500u + i);
        uint32_t plen = (i % 2u == 0u) ? (uint32_t)strlen(sample) : 0u;
        int rc = app_ctrl_encode(opcodes[i], seq,
                                 plen ? (const uint8_t *)sample : NULL,
                                 plen, wire, sizeof(wire), &wlen);
        assert(rc == APP_OK);
        assert(wlen == (size_t)APP_CTRL_OVERHEAD + plen);
        assert(memcmp(wire, "RAPP", 4u) == 0);
        assert(wire[4] == 1u && wire[5] == 0u);

        rc = app_ctrl_decode(wire, wlen, &decoded);
        assert(rc == APP_OK);
        assert(decoded.opcode == opcodes[i]);
        assert(decoded.seq == seq);
        assert(decoded.payload_len == plen);
        if (plen > 0u) {
            assert(memcmp(decoded.payload, sample, plen) == 0);
        }
        assert(decoded.payload[plen] == '\0');
    }
}

static void test_app_ctrl_rejections(void) {
    static uint8_t wire[APP_CTRL_MAX_FRAME];
    static uint8_t bad[APP_CTRL_MAX_FRAME];
    static app_frame_t out;
    size_t wlen = 0u;
    const char *msg = "hello-app-ctrl";

    assert(app_ctrl_encode(APP_OP_PING, 7u, (const uint8_t *)msg,
                           (uint32_t)strlen(msg), wire, sizeof(wire), &wlen) == APP_OK);

    /* Too short */
    assert(app_ctrl_decode(wire, wlen - 1u, &out) == APP_ERR_TOO_SHORT);
    assert(app_ctrl_decode(wire, 12u, &out) == APP_ERR_TOO_SHORT);

    /* Bad magic */
    memcpy(bad, wire, wlen);
    bad[3] = 'X';
    assert(app_ctrl_decode(bad, wlen, &out) == APP_ERR_BAD_MAGIC);

    /* Bad version (low byte & high byte of u16 LE) */
    memcpy(bad, wire, wlen);
    bad[4] = 2u;
    assert(app_ctrl_decode(bad, wlen, &out) == APP_ERR_BAD_VERSION);

    memcpy(bad, wire, wlen);
    bad[5] = 1u;
    assert(app_ctrl_decode(bad, wlen, &out) == APP_ERR_BAD_VERSION);

    /* Payload too large (> 65536) */
    assert(app_ctrl_encode(APP_OP_CLIPBOARD_SYNC, 8u, wire, APP_CTRL_MAX_PAYLOAD + 1u,
                           bad, sizeof(bad), &wlen) == APP_ERR_PAYLOAD_TOO_LARGE);
    memcpy(bad, wire, wlen);
    bad[12] = 0x01u;
    bad[13] = 0x00u;
    bad[14] = 0x01u;
    bad[15] = 0x00u; /* 65537 */
    assert(app_ctrl_decode(bad, wlen, &out) == APP_ERR_PAYLOAD_TOO_LARGE);

    /* Bad CRC */
    memcpy(bad, wire, wlen);
    bad[wlen - 1u] ^= 0xFFu;
    assert(app_ctrl_decode(bad, wlen, &out) == APP_ERR_BAD_CRC);

    /* Buffer too small */
    assert(app_ctrl_encode(APP_OP_PING, 1u, (const uint8_t *)msg,
                           (uint32_t)strlen(msg), bad, wlen - 1u, &wlen) == APP_ERR_BUF_TOO_SMALL);
}

static void test_app_ctrl_stream_resync_and_max_payload(void) {
    static app_stream_t stream;
    static app_frame_t frame;
    static uint8_t f1[APP_CTRL_MAX_FRAME];
    static uint8_t f2[APP_CTRL_MAX_FRAME];
    static uint8_t big_payload[APP_CTRL_MAX_PAYLOAD];
    size_t l1 = 0u, l2 = 0u;

    app_stream_init(&stream);

    const char *p1 = "first-ping";
    assert(app_ctrl_encode(APP_OP_PING, 11u, (const uint8_t *)p1,
                           (uint32_t)strlen(p1), f1, sizeof(f1), &l1) == APP_OK);

    memset(big_payload, 'A', sizeof(big_payload));
    assert(app_ctrl_encode(APP_OP_CLIPBOARD_SYNC, 12u, big_payload,
                           APP_CTRL_MAX_PAYLOAD, f2, sizeof(f2), &l2) == APP_OK);

    /* Leading noise + false magic + corrupted frame + fragmented valid frame */
    const uint8_t noise[] = { 0xDE, 0xAD, 'R', 'A', 'P', 'P', 0x99, 0x00, 0x00, 0x00, 0xFF };
    app_stream_push(&stream, noise, sizeof(noise));
    assert(app_stream_pop(&stream, &frame) == 0);

    uint8_t corrupt[64];
    memcpy(corrupt, f1, l1);
    corrupt[l1 - 1u] ^= 0x55u;
    app_stream_push(&stream, corrupt, l1);
    assert(app_stream_pop(&stream, &frame) == 0);
    assert(stream.crc_errors == 1u);

    /* Byte-by-byte push of valid f1 */
    int popped = 0;
    for (size_t i = 0u; i < l1; i++) {
        app_stream_push(&stream, &f1[i], 1u);
        if (app_stream_pop(&stream, &frame) == 1) {
            popped++;
            assert(frame.opcode == APP_OP_PING);
            assert(frame.seq == 11u);
            assert(strcmp((const char *)frame.payload, p1) == 0);
        }
    }
    assert(popped == 1);

    /* Full 64 KiB frame pushed in two chunks */
    size_t half = l2 / 2u;
    app_stream_push(&stream, f2, half);
    assert(app_stream_pop(&stream, &frame) == 0);
    app_stream_push(&stream, f2 + half, l2 - half);
    assert(app_stream_pop(&stream, &frame) == 1);
    assert(frame.opcode == APP_OP_CLIPBOARD_SYNC);
    assert(frame.seq == 12u);
    assert(frame.payload_len == APP_CTRL_MAX_PAYLOAD);
    assert(frame.payload[0] == 'A' && frame.payload[APP_CTRL_MAX_PAYLOAD - 1u] == 'A');
    assert(stream.frames_decoded == 2u);
}

static void test_desktop_scan_and_field_codes(void) {
    char stripped[256];
    desktop_strip_exec_field_codes("/usr/bin/firefox --new-window %u %F %%literal", stripped, sizeof(stripped));
    assert(strcmp(stripped, "/usr/bin/firefox --new-window %literal") == 0);

    char tmp_tmpl[] = "/tmp/rustic-app-scan-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/usr/share/applications", root);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/usr/bin", root);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/home/.local/share/applications", root);
    mkdir_p(path);

    snprintf(path, sizeof(path), "%s/usr/bin/firefox-esr", root);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);

    snprintf(path, sizeof(path), "%s/usr/share/applications/firefox.desktop", root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=Firefox\tBrowser\n"
                    "Exec=/usr/bin/firefox-esr %u\n"
                    "Icon=firefox\n"
                    "Categories=Network;WebBrowser;\n"
                    "\n"
                    "[Desktop Action new-private-window]\n"
                    "Name=Ignored Action\n"
                    "Exec=/usr/bin/firefox-esr --private-window\n",
                    0644);

    snprintf(path, sizeof(path), "%s/usr/share/applications/hidden-helper.desktop", root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=Hidden Helper\n"
                    "Exec=/usr/bin/helper\n"
                    "NoDisplay=true\n",
                    0644);

    snprintf(path, sizeof(path), "%s/usr/share/applications/link-only.desktop", root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Link\n"
                    "Name=Docs\n"
                    "URL=https://example.org\n",
                    0644);

    snprintf(path, sizeof(path), "%s/home/.local/share/applications/my-notes.desktop", root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=My Notes\n"
                    "Exec=/usr/bin/notes %F\n"
                    "Icon=accessories-text-editor\n"
                    "Categories=Utility;\n",
                    0644);

    char home_dir[PATH_MAX];
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);

    static desktop_catalog_t cat;
    desktop_scan_all(&cat, root, home_dir, NULL);

    assert(cat.firefox_available == true);
    assert(cat.wine_available == false);
    assert(cat.count == 2u);
    assert(strcmp(cat.apps[0].id, "firefox") == 0);
    assert(strcmp(cat.apps[0].name, "Firefox Browser") == 0);
    assert(strcmp(cat.apps[0].exec, "/usr/bin/firefox-esr") == 0);
    assert(strcmp(cat.apps[1].id, "my-notes") == 0);
    assert(strcmp(cat.apps[1].exec, "/usr/bin/notes") == 0);

    char tsv[1024];
    size_t tlen = desktop_catalog_format_tsv(&cat, tsv, sizeof(tsv));
    assert(tlen > 0u);
    assert(strstr(tsv, "firefox\tFirefox Browser\t/usr/bin/firefox-esr\tfirefox\tNetwork;WebBrowser;\n") != NULL);
    assert(strstr(tsv, "my-notes\tMy Notes\t/usr/bin/notes\taccessories-text-editor\tUtility;\n") != NULL);
    assert(strstr(tsv, "hidden-helper") == NULL);

    /* Cleanup temp tree */
    char cmd[PATH_MAX + 32];
    snprintf(cmd, sizeof(cmd), "%s/usr/share/applications/firefox.desktop", root);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/usr/share/applications/hidden-helper.desktop", root);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/usr/share/applications/link-only.desktop", root);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/usr/bin/firefox-esr", root);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/home/.local/share/applications/my-notes.desktop", root);
    unlink(cmd);
    snprintf(cmd, sizeof(cmd), "%s/home/.local/share/applications", root);
    rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/home/.local/share", root);
    rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/home/.local", root);
    rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/home", root);
    rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/usr/share/applications", root);
    rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/usr/share", root);
    rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/usr/bin", root);
    rmdir(cmd);
    snprintf(cmd, sizeof(cmd), "%s/usr", root);
    rmdir(cmd);
    rmdir(root);
}

static void test_proc_mgr_spawn_reap_and_kill_safety(void) {
    proc_mgr_t pm;
    proc_mgr_init(&pm, "/tmp");

    char err[64];
    pid_t pid = 0;

    /* Reject shell metacharacters and traversal in app_id/url */
    app_launch_req_t bad_req;
    const char *bad_payload1 = "app_id=../evil\nexec=/bin/true\n";
    assert(proc_mgr_parse_launch_req(bad_payload1, strlen(bad_payload1), &bad_req) == 0);
    assert(proc_mgr_spawn(&pm, &bad_req, NULL, &pid, err, sizeof(err)) != 0);

    const char *bad_payload2 = "app_id=shell-inject\nexec=/bin/echo hello;id\n";
    assert(proc_mgr_parse_launch_req(bad_payload2, strlen(bad_payload2), &bad_req) == 0);
    assert(proc_mgr_spawn(&pm, &bad_req, NULL, &pid, err, sizeof(err)) != 0);

    const char *bad_payload3 = "app_id=bad-url\nexec=/bin/echo\nurl=javascript:alert(1)\n";
    assert(proc_mgr_parse_launch_req(bad_payload3, strlen(bad_payload3), &bad_req) == 0);
    assert(proc_mgr_spawn(&pm, &bad_req, NULL, &pid, err, sizeof(err)) != 0);

    /* Spawn real short-lived sleep child and verify tracking + kill */
    app_launch_req_t sleep_req;
    const char *sleep_payload = "app_id=sleep-test\nexec=/bin/sleep\narg=30\ndomain=linux\n";
    assert(proc_mgr_parse_launch_req(sleep_payload, strlen(sleep_payload), &sleep_req) == 0);
    assert(proc_mgr_spawn(&pm, &sleep_req, NULL, &pid, err, sizeof(err)) == 0);
    assert(pid > 1);

    char tsv[1024];
    size_t n = proc_mgr_format_tsv(&pm, tsv, sizeof(tsv));
    assert(n > 0u);
    assert(strstr(tsv, "\tsleep-test\trunning\t0\n") != NULL);

    /* Reject untracked PIDs (init=1, self, arbitrary) and disallowed signal */
    assert(proc_mgr_kill(&pm, 1, SIGTERM, err, sizeof(err)) != 0);
    assert(proc_mgr_kill(&pm, getpid(), SIGTERM, err, sizeof(err)) != 0);
    assert(proc_mgr_kill(&pm, 999999, SIGTERM, err, sizeof(err)) != 0);
    assert(strcmp(err, "untracked_pid") == 0);
    assert(proc_mgr_kill(&pm, pid, SIGUSR1, err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_signal") == 0);

    /* Kill tracked child cleanly */
    assert(proc_mgr_kill(&pm, pid, SIGTERM, err, sizeof(err)) == 0);

    /* Wait briefly for child exit and verify reap updates state to exited */
    for (int i = 0; i < 50; i++) {
        (void)proc_mgr_reap(&pm);
        (void)proc_mgr_format_tsv(&pm, tsv, sizeof(tsv));
        if (strstr(tsv, "\tsleep-test\texited\t") != NULL) {
            break;
        }
        usleep(10000);
    }
    assert(strstr(tsv, "\tsleep-test\texited\t") != NULL);
}

static void test_wine_codec_and_prefix_validation(void) {
    /* Verify all 4 new Wine opcodes are known and roundtrip on APP-CTRL v1 wire. */
    assert(app_opcode_is_known(APP_OP_WINE_PREFIX_LIST_REQ));
    assert(app_opcode_is_known(APP_OP_WINE_PREFIX_LIST_RESP));
    assert(app_opcode_is_known(APP_OP_WINE_PREFIX_RESET_REQ));
    assert(app_opcode_is_known(APP_OP_WINE_PREFIX_RESET_RESP));
    assert(!app_opcode_is_known(0x9999u));

    static uint8_t wire[APP_CTRL_MAX_FRAME];
    static app_frame_t frame;
    size_t wlen = 0u;

    const char *reset_req_payload = "prefix=notepadpp\n";
    assert(app_ctrl_encode(APP_OP_WINE_PREFIX_RESET_REQ, 701u,
                           (const uint8_t *)reset_req_payload,
                           (uint32_t)strlen(reset_req_payload),
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_WINE_PREFIX_RESET_REQ);

    char parsed_prefix[64];
    assert(app_ctrl_parse_wine_prefix_reset_req((const char *)frame.payload,
                                                frame.payload_len,
                                                parsed_prefix,
                                                sizeof(parsed_prefix)) == APP_OK);
    assert(strcmp(parsed_prefix, "notepadpp") == 0);

    char resp_buf[256];
    size_t rlen = app_ctrl_format_wine_prefix_reset_resp(true, "notepadpp", "ignored",
                                                         resp_buf, sizeof(resp_buf));
    assert(rlen > 0u);
    assert(strcmp(resp_buf, "status=ok\nprefix=notepadpp\nerror=\n") == 0);

    rlen = app_ctrl_format_wine_prefix_reset_resp(false, "../home", "invalid_prefix",
                                                  resp_buf, sizeof(resp_buf));
    assert(strcmp(resp_buf, "status=err\nprefix=../home\nerror=invalid_prefix\n") == 0);
    assert(app_ctrl_encode(APP_OP_WINE_PREFIX_RESET_RESP, 702u,
                           (const uint8_t *)resp_buf, (uint32_t)rlen,
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_WINE_PREFIX_RESET_RESP);

    /* Strict prefix name validation: accept valid, reject traversal / leading dot / bad chars. */
    assert(wine_prefix_name_valid("notepadpp"));
    assert(wine_prefix_name_valid("installer-app_1.2"));
    assert(wine_prefix_name_valid("A"));
    assert(!wine_prefix_name_valid(""));
    assert(!wine_prefix_name_valid("."));
    assert(!wine_prefix_name_valid(".."));
    assert(!wine_prefix_name_valid("../home"));
    assert(!wine_prefix_name_valid("foo/bar"));
    assert(!wine_prefix_name_valid("foo..bar"));
    assert(!wine_prefix_name_valid(".hidden"));
    assert(!wine_prefix_name_valid("has space"));
    assert(!wine_prefix_name_valid("semi;colon"));
    assert(!wine_prefix_name_valid("0123456789012345678901234567890123456789012345678")); /* 49 */
    assert(wine_prefix_name_valid("012345678901234567890123456789012345678901234567"));   /* 48 */

    /* Prefix derivation from app_id or executable stem. */
    char derived[64];
    wine_derive_prefix_name("", "/home/alice/Downloads/Notepad++ Setup.exe",
                            derived, sizeof(derived));
    assert(strcmp(derived, "notepad-setup") == 0);
    wine_derive_prefix_name("MyApp_2.0", "/home/alice/foo.exe", derived, sizeof(derived));
    assert(strcmp(derived, "myapp_2.0") == 0);
    wine_derive_prefix_name("..", "...", derived, sizeof(derived));
    assert(strcmp(derived, "default") == 0);
}

static void test_wine_runtime_dxvk_and_app_scan(void) {
    char tmp_tmpl[] = "/tmp/rustic-wine-rt-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    char sysroot[256];
    char wine_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(wine_root, sizeof(wine_root), "%s/wine", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    mkdir_p(sysroot);
    mkdir_p(wine_root);
    mkdir_p(home_dir);

    /* Empty sysroot -> wine unavailable, runtime=none, dxvk=0. */
    wine_runtime_info_t rt;
    wine_detect_runtime(sysroot, NULL, &rt);
    assert(!rt.available);
    assert(strcmp(rt.runtime, "none") == 0);
    assert(!rt.dxvk_available);

    /* Add mock wine64 + msiexec + dxvk dll -> wine-wow64 + dxvk=1. */
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk", sysroot);
    mkdir_p(path);

    snprintf(path, sizeof(path), "%s/usr/bin/wine64", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    snprintf(path, sizeof(path), "%s/usr/bin/msiexec", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk/d3d11.dll", sysroot);
    write_file_mode(path, "mock-dxvk", 0644);

    wine_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available);
    assert(strcmp(rt.runtime, "wine-wow64") == 0);
    assert(rt.dxvk_available);
    assert(strstr(rt.wine_bin, "wine64") != NULL);
    assert(strstr(rt.msiexec_bin, "msiexec") != NULL);

    /* Add proton binary -> proton-ge detected. */
    snprintf(path, sizeof(path), "%s/opt/proton-ge", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/opt/proton-ge/proton", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);

    wine_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available);
    assert(strcmp(rt.runtime, "proton-ge") == 0);
    assert(rt.dxvk_available);

    /* Cleanup. */
    snprintf(path, sizeof(path), "%s/opt/proton-ge/proton", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/opt/proton-ge", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/opt", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk/d3d11.dll", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr/lib", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr/bin/wine64", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin/msiexec", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(wine_root);
    rmdir(home_dir);
    rmdir(root);
}

static void test_wine_prefix_create_list_and_safe_reset(void) {
    char tmp_tmpl[] = "/tmp/rustic-wine-pfx-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    char sysroot[256];
    char wine_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(wine_root, sizeof(wine_root), "%s/wine", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk", sysroot);
    mkdir_p(path);
    mkdir_p(home_dir);

    snprintf(path, sizeof(path), "%s/usr/bin/wine64", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk/d3d11.dll", sysroot);
    write_file_mode(path, "mock-dxvk", 0644);

    /* Precious file in /home that MUST survive every reset / symlink attack. */
    char home_secret[PATH_MAX];
    snprintf(home_secret, sizeof(home_secret), "%s/important.txt", home_dir);
    write_file_mode(home_secret, "do-not-delete\n", 0644);

    wine_mgr_t wm;
    wine_mgr_init(&wm, sysroot, wine_root, home_dir);

    char pfx_path[768];
    char dxvk_path[800];
    char err[64];

    assert(wine_prefix_ensure(&wm, "notepadpp", pfx_path, sizeof(pfx_path),
                              dxvk_path, sizeof(dxvk_path), err, sizeof(err)) == 0);
    assert(wine_prefix_ensure(&wm, "installer-app", pfx_path, sizeof(pfx_path),
                              dxvk_path, sizeof(dxvk_path), err, sizeof(err)) == 0);

    /* Verify 0700 isolation on prefix dir. */
    struct stat st;
    snprintf(path, sizeof(path), "%s/notepadpp", wine_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    assert((st.st_mode & 0777) == 0700);

    /* Populate Program Files .exe + .rustic-apps.tsv + dangerous symlink to /home inside prefix. */
    snprintf(path, sizeof(path), "%s/notepadpp/drive_c/Program Files/Notepad++", wine_root);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/notepadpp/drive_c/Program Files/Notepad++/notepad++.exe", wine_root);
    write_file_mode(path, "MZ", 0755);

    snprintf(path, sizeof(path), "%s/notepadpp/.rustic-apps.tsv", wine_root);
    write_file_mode(path, "npp-helper\tNotepad Helper\t/var/apps/wine/notepadpp/helper.exe\twine\tUtility;\n", 0644);

    snprintf(path, sizeof(path), "%s/notepadpp/drive_c/home-link", wine_root);
    assert(symlink(home_dir, path) == 0);

    /* Top-level symlink escape attempt inside wine_root. */
    char evil_link[PATH_MAX];
    snprintf(evil_link, sizeof(evil_link), "%s/evil-link", wine_root);
    assert(symlink(home_dir, evil_link) == 0);

    /* List prefixes: skips evil-link symlink, counts both .exe and .rustic-apps.tsv (2). */
    wine_prefix_list_t list;
    assert(wine_prefix_list(&wm, &list) == 0);
    assert(list.count == 2u);
    assert(strcmp(list.entries[0].prefix, "installer-app") == 0);
    assert(list.entries[0].exe_count == 0u);
    assert(strcmp(list.entries[1].prefix, "notepadpp") == 0);
    assert(strcmp(list.entries[1].runtime, "wine-wow64") == 0);
    assert(list.entries[1].dxvk == true);
    assert(list.entries[1].exe_count == 2u);
    assert(strcmp(list.entries[1].status, "ready") == 0);

    char tsv[1024];
    size_t tlen = wine_prefix_list_format_tsv(&list, tsv, sizeof(tsv));
    assert(tlen > 0u);
    assert(strstr(tsv, "notepadpp\twine-wow64\t1\t2\tready\n") != NULL);
    assert(strstr(tsv, "installer-app\twine-wow64\t1\t0\tready\n") != NULL);

    /* Windows app catalog scan finds both Program Files .exe and .rustic-apps.tsv. */
    desktop_catalog_t cat;
    memset(&cat, 0, sizeof(cat));
    assert(wine_scan_desktop_apps(&wm, &cat) == 2u);

    /* Reject traversal & top-level symlink reset. */
    assert(wine_prefix_reset(&wm, "../home", err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_prefix") == 0);
    assert(wine_prefix_reset(&wm, "evil-link", err, sizeof(err)) != 0);
    assert(strcmp(err, "symlink_rejected") == 0);
    assert(wine_prefix_reset(&wm, "does-not-exist", err, sizeof(err)) != 0);
    assert(strcmp(err, "prefix_not_found") == 0);

    /* Safe reset of notepadpp removes notepadpp (including home-link symlink) without touching /home or installer-app! */
    assert(wine_prefix_reset(&wm, "notepadpp", err, sizeof(err)) == 0);
    snprintf(path, sizeof(path), "%s/notepadpp", wine_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);
    assert(stat(home_secret, &st) == 0 && S_ISREG(st.st_mode));

    assert(wine_prefix_list(&wm, &list) == 0);
    assert(list.count == 1u);
    assert(strcmp(list.entries[0].prefix, "installer-app") == 0);

    /* Cleanup temp tree. */
    assert(wine_prefix_reset(&wm, "installer-app", err, sizeof(err)) == 0);
    unlink(evil_link);
    rmdir(wine_root);
    unlink(home_secret);
    rmdir(home_dir);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk/d3d11.dll", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/lib/dxvk", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr/lib", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr/bin/wine64", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(root);
}

static void test_wine_exe_and_msi_launch_translation(void) {
    char tmp_tmpl[] = "/tmp/rustic-wine-launch-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    char sysroot[256];
    char wine_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(wine_root, sizeof(wine_root), "%s/wine", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    mkdir_p(home_dir);

    snprintf(path, sizeof(path), "%s/usr/bin/wine64", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    snprintf(path, sizeof(path), "%s/usr/bin/msiexec", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);

    wine_mgr_t wm;
    wine_mgr_init(&wm, sysroot, wine_root, home_dir);

    char storage[2048];
    char *argv[APP_MAX_LAUNCH_ARGV];
    size_t argc = 0u;
    wine_launch_plan_t plan;
    char err[64];

    /* 1. `.exe` translation -> `wine64 <target> <args...>` */
    app_launch_req_t exe_req;
    const char *exe_payload =
        "app_id=notepadpp\nexec=/home/user/notepad++.EXE\narg=--multiInst /home/user/readme.txt\n"
        "domain=windows\nprefix=notepadpp\n";
    assert(proc_mgr_parse_launch_req(exe_payload, strlen(exe_payload), &exe_req) == 0);
    assert(wine_prepare_launch(&wm, &exe_req, exe_req.exec, &plan,
                               storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                               &argc, err, sizeof(err)) == 0);
    assert(!plan.is_msi);
    assert(argc == 4u);
    assert(strstr(argv[0], "/usr/bin/wine64") != NULL);
    assert(strcmp(argv[1], "/home/user/notepad++.EXE") == 0);
    assert(strcmp(argv[2], "--multiInst") == 0);
    assert(strcmp(argv[3], "/home/user/readme.txt") == 0);
    assert(argv[4] == NULL);
    assert(strcmp(plan.prefix_name, "notepadpp") == 0);
    assert(strstr(plan.prefix_path, "/notepadpp") != NULL);
    assert(strstr(plan.dxvk_cache_path, "/notepadpp/dxvk") != NULL);

    /* 2. `.msi` translation -> `msiexec /i <target> <args...>` */
    app_launch_req_t msi_req;
    const char *msi_payload =
        "app_id=installer-app\nexec=/home/user/Setup.MSI\narg=/qn\ndomain=windows\nprefix=installer-app\n";
    assert(proc_mgr_parse_launch_req(msi_payload, strlen(msi_payload), &msi_req) == 0);
    assert(wine_prepare_launch(&wm, &msi_req, msi_req.exec, &plan,
                               storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                               &argc, err, sizeof(err)) == 0);
    assert(plan.is_msi);
    assert(argc == 4u);
    assert(strstr(argv[0], "/usr/bin/msiexec") != NULL);
    assert(strcmp(argv[1], "/i") == 0);
    assert(strcmp(argv[2], "/home/user/Setup.MSI") == 0);
    assert(strcmp(argv[3], "/qn") == 0);
    assert(argv[4] == NULL);
    assert(strcmp(plan.prefix_name, "installer-app") == 0);

    /* 3. Traversal prefix rejected cleanly. */
    app_launch_req_t bad_req;
    const char *bad_payload =
        "app_id=evil\nexec=/home/user/a.exe\ndomain=windows\nprefix=../home\n";
    assert(proc_mgr_parse_launch_req(bad_payload, strlen(bad_payload), &bad_req) == 0);
    assert(wine_prepare_launch(&wm, &bad_req, bad_req.exec, &plan,
                               storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                               &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_prefix") == 0);

    /* Cleanup. */
    assert(wine_prefix_reset(&wm, "notepadpp", err, sizeof(err)) == 0);
    assert(wine_prefix_reset(&wm, "installer-app", err, sizeof(err)) == 0);
    rmdir(wine_root);
    rmdir(home_dir);
    snprintf(path, sizeof(path), "%s/usr/bin/wine64", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin/msiexec", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(root);
}

static void test_mac_codec_and_plist_parsing(void) {
    /* 1. Verify all 4 macOS opcodes are known and roundtrip on APP-CTRL v1 wire. */
    assert(app_opcode_is_known(APP_OP_MAC_PREFIX_LIST_REQ));
    assert(app_opcode_is_known(APP_OP_MAC_PREFIX_LIST_RESP));
    assert(app_opcode_is_known(APP_OP_MAC_PREFIX_RESET_REQ));
    assert(app_opcode_is_known(APP_OP_MAC_PREFIX_RESET_RESP));

    static uint8_t wire[APP_CTRL_MAX_FRAME];
    static app_frame_t frame;
    size_t wlen = 0u;

    const char *reset_req = "prefix=homebrew\n";
    assert(app_ctrl_encode(APP_OP_MAC_PREFIX_RESET_REQ, 801u,
                           (const uint8_t *)reset_req, (uint32_t)strlen(reset_req),
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_MAC_PREFIX_RESET_REQ);

    char parsed_prefix[64];
    assert(app_ctrl_parse_mac_prefix_reset_req((const char *)frame.payload, frame.payload_len,
                                               parsed_prefix, sizeof(parsed_prefix)) == APP_OK);
    assert(strcmp(parsed_prefix, "homebrew") == 0);

    char resp_buf[256];
    size_t rlen = app_ctrl_format_mac_prefix_reset_resp(true, "homebrew", "ignored",
                                                        resp_buf, sizeof(resp_buf));
    assert(rlen > 0u);
    assert(strcmp(resp_buf, "status=ok\nprefix=homebrew\nerror=\n") == 0);

    rlen = app_ctrl_format_mac_prefix_reset_resp(false, "../home", "invalid_prefix",
                                                 resp_buf, sizeof(resp_buf));
    assert(strcmp(resp_buf, "status=err\nprefix=../home\nerror=invalid_prefix\n") == 0);
    assert(app_ctrl_encode(APP_OP_MAC_PREFIX_RESET_RESP, 802u,
                           (const uint8_t *)resp_buf, (uint32_t)rlen,
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_MAC_PREFIX_RESET_RESP);

    /* 2. Prefix name validation & derivation (.app/.dmg/.pkg stem stripping). */
    assert(mac_prefix_name_valid("homebrew"));
    assert(mac_prefix_name_valid("demo-tool_1.2"));
    assert(!mac_prefix_name_valid(""));
    assert(!mac_prefix_name_valid("."));
    assert(!mac_prefix_name_valid(".."));
    assert(!mac_prefix_name_valid("../home"));
    assert(!mac_prefix_name_valid("a/b"));
    assert(!mac_prefix_name_valid(".hidden"));
    assert(!mac_prefix_name_valid("0123456789012345678901234567890123456789012345678")); /* 49 */
    assert(mac_prefix_name_valid("012345678901234567890123456789012345678901234567"));   /* 48 */

    char derived[64];
    mac_derive_prefix_name("", "/home/alice/Applications/Demo Tool.app/", derived, sizeof(derived));
    assert(strcmp(derived, "demo-tool") == 0);
    mac_derive_prefix_name("", "/home/alice/Downloads/SuiteInstaller.PKG", derived, sizeof(derived));
    assert(strcmp(derived, "suiteinstaller") == 0);
    mac_derive_prefix_name("", "/home/alice/Downloads/Tool Image.dmg", derived, sizeof(derived));
    assert(strcmp(derived, "tool-image") == 0);
    mac_derive_prefix_name("..", "...", derived, sizeof(derived));
    assert(strcmp(derived, "default") == 0);

    /* 3. XML Info.plist parsing (CFBundleExecutable / CFBundleName + nested dict + entities). */
    const char *good_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n"
        "<dict>\n"
        "  <!-- top-level metadata -->\n"
        "  <key>CFBundleName</key>\n"
        "  <string>Demo &amp; Tool</string>\n"
        "  <key>Nested</key>\n"
        "  <dict>\n"
        "    <key>CFBundleExecutable</key>\n"
        "    <string>NestedWrong</string>\n"
        "  </dict>\n"
        "  <key>CFBundleExecutable</key>\n"
        "  <string>DemoTool</string>\n"
        "  <key>CFBundleIdentifier</key>\n"
        "  <string>org.rusticos.demotool</string>\n"
        "</dict>\n"
        "</plist>\n";
    mac_plist_info_t pinfo;
    assert(mac_plist_parse_buf(good_xml, strlen(good_xml), &pinfo) == 0);
    assert(strcmp(pinfo.bundle_executable, "DemoTool") == 0);
    assert(strcmp(pinfo.bundle_name, "Demo & Tool") == 0);
    assert(strcmp(pinfo.bundle_identifier, "org.rusticos.demotool") == 0);

    /* Reject NUL entity injection and binary plists. */
    const char *nul_xml = "<plist><dict><key>CFBundleExecutable</key><string>bad&#0;bin</string></dict></plist>";
    assert(mac_plist_parse_buf(nul_xml, strlen(nul_xml), &pinfo) != 0);
    const char *bplist = "bplist00fakebinary";
    assert(mac_plist_parse_buf(bplist, strlen(bplist), &pinfo) != 0);

    /* Executable name validation rejects traversal, slashes, shell metachars, and control chars. */
    assert(mac_bundle_exec_name_valid("DemoTool"));
    assert(mac_bundle_exec_name_valid("My App 2.0"));
    assert(!mac_bundle_exec_name_valid(""));
    assert(!mac_bundle_exec_name_valid("."));
    assert(!mac_bundle_exec_name_valid(".."));
    assert(!mac_bundle_exec_name_valid("../../bin/sh"));
    assert(!mac_bundle_exec_name_valid("sub/DemoTool"));
    assert(!mac_bundle_exec_name_valid("bad\\path"));
    assert(!mac_bundle_exec_name_valid("bad;id"));
    assert(!mac_bundle_exec_name_valid("ctrl\x01name"));

    /* Bundle resolution rejects traversal in Info.plist (including entity-encoded `/`). */
    char tmp_tmpl[] = "/tmp/rustic-mac-plist-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    char path[PATH_MAX];
    char bundle[512];
    snprintf(bundle, sizeof(bundle), "%s/Evil.app", root);
    snprintf(path, sizeof(path), "%s/Contents/MacOS", bundle);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/Contents/Info.plist", bundle);
    write_file_mode(path,
                    "<plist><dict><key>CFBundleExecutable</key><string>..&#47;..&#47;bin&#47;sh</string></dict></plist>",
                    0644);

    char resolved[PATH_MAX];
    char bname[128];
    char err[64];
    assert(mac_resolve_app_bundle(bundle, resolved, sizeof(resolved),
                                  bname, sizeof(bname), err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_bundle_executable") == 0);

    /* Cleanup temp bundle. */
    snprintf(path, sizeof(path), "%s/Contents/Info.plist", bundle);
    unlink(path);
    snprintf(path, sizeof(path), "%s/Contents/MacOS", bundle);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/Contents", bundle);
    rmdir(path);
    rmdir(bundle);
    rmdir(root);
}

static void test_mac_macho_header_inspection(void) {
    /* 1. 64-bit LE x86_64 Mach-O (0xFEEDFACF LE, CPU_TYPE_X86_64 = 0x01000007 LE). */
    const uint8_t macho_x64_le[8] = {
        0xCFu, 0xFAu, 0xEDu, 0xFEu,
        0x07u, 0x00u, 0x00u, 0x01u
    };
    assert(mac_inspect_macho_buf(macho_x64_le, sizeof(macho_x64_le)) == MAC_MACHO_X86_64);

    /* 2. 64-bit BE x86_64 Mach-O (0xFEEDFACF BE, CPU_TYPE_X86_64 BE). */
    const uint8_t macho_x64_be[8] = {
        0xFEu, 0xEDu, 0xFAu, 0xCFu,
        0x01u, 0x00u, 0x00u, 0x07u
    };
    assert(mac_inspect_macho_buf(macho_x64_be, sizeof(macho_x64_be)) == MAC_MACHO_X86_64);

    /* 3. 64-bit LE ARM64 Mach-O (CPU_TYPE_ARM64 = 0x0100000C LE) -> rejected as ARM64_ONLY. */
    const uint8_t macho_arm64_le[8] = {
        0xCFu, 0xFAu, 0xEDu, 0xFEu,
        0x0Cu, 0x00u, 0x00u, 0x01u
    };
    assert(mac_inspect_macho_buf(macho_arm64_le, sizeof(macho_arm64_le)) == MAC_MACHO_ARM64_ONLY);

    /* 4. 32-bit LE i386 Mach-O (0xFEEDFACE LE, CPU_TYPE_I386 = 7 LE). */
    const uint8_t macho_i386_le[8] = {
        0xCEu, 0xFAu, 0xEDu, 0xFEu,
        0x07u, 0x00u, 0x00u, 0x00u
    };
    assert(mac_inspect_macho_buf(macho_i386_le, sizeof(macho_i386_le)) == MAC_MACHO_I386);

    /* 5. Universal Fat BE (0xCAFEBABE, 2 slices: ARM64 + x86_64) -> OK (x86_64 present!). */
    uint8_t fat_universal[8 + 2 * 20];
    memset(fat_universal, 0, sizeof(fat_universal));
    fat_universal[0] = 0xCAu; fat_universal[1] = 0xFEu;
    fat_universal[2] = 0xBAu; fat_universal[3] = 0xBEu;
    fat_universal[7] = 2u; /* nfat_arch = 2 (BE) */
    /* Slice 0: ARM64 */
    fat_universal[8] = 0x01u; fat_universal[11] = 0x0Cu;
    /* Slice 1: x86_64 */
    fat_universal[28] = 0x01u; fat_universal[31] = 0x07u;
    assert(mac_inspect_macho_buf(fat_universal, sizeof(fat_universal)) == MAC_MACHO_X86_64);

    /* 6. Universal Fat BE (0xCAFEBABE, 1 slice: ARM64 ONLY) -> MAC_MACHO_ARM64_ONLY. */
    uint8_t fat_arm_only[8 + 20];
    memset(fat_arm_only, 0, sizeof(fat_arm_only));
    fat_arm_only[0] = 0xCAu; fat_arm_only[1] = 0xFEu;
    fat_arm_only[2] = 0xBAu; fat_arm_only[3] = 0xBEu;
    fat_arm_only[7] = 1u;
    fat_arm_only[8] = 0x01u; fat_arm_only[11] = 0x0Cu;
    assert(mac_inspect_macho_buf(fat_arm_only, sizeof(fat_arm_only)) == MAC_MACHO_ARM64_ONLY);

    /* 7. Universal Fat swapped LE (0xBEBAFECA, 2 slices: ARM64 + x86_64) -> OK. */
    uint8_t fat_le[8 + 2 * 20];
    memset(fat_le, 0, sizeof(fat_le));
    fat_le[0] = 0xBEu; fat_le[1] = 0xBAu;
    fat_le[2] = 0xFEu; fat_le[3] = 0xCAu;
    fat_le[4] = 2u;
    fat_le[8] = 0x0Cu; fat_le[11] = 0x01u;
    fat_le[28] = 0x07u; fat_le[31] = 0x01u;
    assert(mac_inspect_macho_buf(fat_le, sizeof(fat_le)) == MAC_MACHO_X86_64);

    /* 8. Non-Mach-O script (`#!/bin/sh`) -> MAC_MACHO_NOT_MACHO. */
    const char *script = "#!/bin/sh\necho hi\n";
    assert(mac_inspect_macho_buf((const uint8_t *)script, strlen(script)) == MAC_MACHO_NOT_MACHO);

    /* 9. Unsupported PowerPC64 Mach-O -> MAC_MACHO_UNSUPPORTED_ARCH. */
    const uint8_t macho_ppc64[8] = {
        0xFEu, 0xEDu, 0xFAu, 0xCFu,
        0x01u, 0x00u, 0x00u, 0x12u
    };
    assert(mac_inspect_macho_buf(macho_ppc64, sizeof(macho_ppc64)) == MAC_MACHO_UNSUPPORTED_ARCH);
}

static void test_mac_prefix_create_list_and_safe_reset(void) {
    char tmp_tmpl[] = "/tmp/rustic-mac-pfx-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    char sysroot[256];
    char mac_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(mac_root, sizeof(mac_root), "%s/mac", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    mkdir_p(sysroot);
    mkdir_p(mac_root);
    mkdir_p(home_dir);

    /* Empty sysroot -> mac unavailable, runtime=none, gui=0. */
    mac_runtime_info_t rt;
    mac_detect_runtime(sysroot, NULL, &rt);
    assert(!rt.available);
    assert(strcmp(rt.runtime, "none") == 0);
    assert(!rt.gui_available);

    /* Add darling binary without Xwayland -> runtime=darling, gui=0. */
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/usr/bin/darling", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    mac_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available);
    assert(strcmp(rt.runtime, "darling") == 0);
    assert(!rt.gui_available);

    /* Add Xwayland -> gui=1. */
    snprintf(path, sizeof(path), "%s/usr/bin/Xwayland", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    mac_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available);
    assert(rt.gui_available);

    /* Precious user file in /home that MUST survive every reset/symlink attack. */
    char home_secret[PATH_MAX];
    snprintf(home_secret, sizeof(home_secret), "%s/important.txt", home_dir);
    write_file_mode(home_secret, "do-not-delete-mac\n", 0644);

    mac_mgr_t mm;
    mac_mgr_init(&mm, sysroot, mac_root, home_dir);

    char pfx_path[768];
    char err[64];
    assert(mac_prefix_ensure(&mm, "homebrew", pfx_path, sizeof(pfx_path), err, sizeof(err)) == 0);
    assert(mac_prefix_ensure(&mm, "pkg-tools", pfx_path, sizeof(pfx_path), err, sizeof(err)) == 0);

    /* Verify 0700 isolation + Applications + Users/rustic + .rustic-mac-prefix.meta. */
    struct stat st;
    snprintf(path, sizeof(path), "%s/homebrew", mac_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    assert((st.st_mode & 0777) == 0700);
    snprintf(path, sizeof(path), "%s/homebrew/Applications", mac_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    snprintf(path, sizeof(path), "%s/homebrew/Users/rustic", mac_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    snprintf(path, sizeof(path), "%s/homebrew/.rustic-mac-prefix.meta", mac_root);
    assert(lstat(path, &st) == 0 && S_ISREG(st.st_mode));

    /* Populate Applications/DemoTool.app (with CFBundleName) + .rustic-mac-apps.tsv + symlink to /home. */
    snprintf(path, sizeof(path), "%s/homebrew/Applications/DemoTool.app/Contents/MacOS", mac_root);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/homebrew/Applications/DemoTool.app/Contents/Info.plist", mac_root);
    write_file_mode(path,
                    "<plist><dict><key>CFBundleName</key><string>Demo Tool App</string>"
                    "<key>CFBundleExecutable</key><string>DemoTool</string></dict></plist>",
                    0644);
    snprintf(path, sizeof(path), "%s/homebrew/.rustic-mac-apps.tsv", mac_root);
    write_file_mode(path, "brew-cli\tHomebrew CLI\t/usr/local/bin/brew\tdarling\tDevelopment;\n", 0644);

    snprintf(path, sizeof(path), "%s/homebrew/Users/rustic/host-home-link", mac_root);
    assert(symlink(home_dir, path) == 0);

    char evil_link[PATH_MAX];
    snprintf(evil_link, sizeof(evil_link), "%s/evil-link", mac_root);
    assert(symlink(home_dir, evil_link) == 0);

    /* List prefixes: skips evil-link, counts both DemoTool.app and .rustic-mac-apps.tsv (2). */
    mac_prefix_list_t list;
    assert(mac_prefix_list(&mm, &list) == 0);
    assert(list.count == 2u);
    assert(strcmp(list.entries[0].prefix, "homebrew") == 0);
    assert(strcmp(list.entries[0].runtime, "darling") == 0);
    assert(list.entries[0].gui == true);
    assert(list.entries[0].app_count == 2u);
    assert(strcmp(list.entries[0].status, "ready") == 0);
    assert(strcmp(list.entries[1].prefix, "pkg-tools") == 0);
    assert(list.entries[1].app_count == 0u);

    char tsv[1024];
    size_t tlen = mac_prefix_list_format_tsv(&list, tsv, sizeof(tsv));
    assert(tlen > 0u);
    assert(strstr(tsv, "homebrew\tdarling\t1\t2\tready\n") != NULL);
    assert(strstr(tsv, "pkg-tools\tdarling\t1\t0\tready\n") != NULL);

    /* Catalog scan reads CFBundleName ("Demo Tool App") + .rustic-mac-apps.tsv entry. */
    desktop_catalog_t cat;
    memset(&cat, 0, sizeof(cat));
    assert(mac_scan_desktop_apps(&mm, &cat) == 2u);
    char cat_tsv[1024];
    (void)desktop_catalog_format_tsv(&cat, cat_tsv, sizeof(cat_tsv));
    assert(strstr(cat_tsv, "Demo Tool App") != NULL);
    assert(strstr(cat_tsv, "brew-cli") != NULL);

    /* Reject traversal, symlink escape, and missing prefix. */
    assert(mac_prefix_reset(&mm, "../home", err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_prefix") == 0);
    assert(mac_prefix_reset(&mm, "evil-link", err, sizeof(err)) != 0);
    assert(strcmp(err, "symlink_rejected") == 0);
    assert(mac_prefix_reset(&mm, "does-not-exist", err, sizeof(err)) != 0);
    assert(strcmp(err, "prefix_not_found") == 0);

    /* Safe reset removes homebrew (and internal symlink) without touching /home or pkg-tools. */
    assert(mac_prefix_reset(&mm, "homebrew", err, sizeof(err)) == 0);
    snprintf(path, sizeof(path), "%s/homebrew", mac_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);
    assert(stat(home_secret, &st) == 0 && S_ISREG(st.st_mode));

    assert(mac_prefix_list(&mm, &list) == 0);
    assert(list.count == 1u);
    assert(strcmp(list.entries[0].prefix, "pkg-tools") == 0);

    /* Cleanup temp tree. */
    assert(mac_prefix_reset(&mm, "pkg-tools", err, sizeof(err)) == 0);
    unlink(evil_link);
    rmdir(mac_root);
    unlink(home_secret);
    rmdir(home_dir);
    snprintf(path, sizeof(path), "%s/usr/bin/darling", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin/Xwayland", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(root);
}

static void test_mac_app_dmg_pkg_launch_translation(void) {
    char tmp_tmpl[] = "/tmp/rustic-mac-launch-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    char sysroot[256];
    char mac_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(mac_root, sizeof(mac_root), "%s/mac", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    mkdir_p(home_dir);

    snprintf(path, sizeof(path), "%s/usr/bin/darling", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    snprintf(path, sizeof(path), "%s/usr/bin/Xwayland", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);

    /* Create DemoTool.app (x86_64 Mach-O) and ArmOnly.app (ARM64-only Mach-O). */
    char demo_app[512];
    char arm_app[512];
    snprintf(demo_app, sizeof(demo_app), "%s/DemoTool.app", home_dir);
    snprintf(path, sizeof(path), "%s/Contents/MacOS", demo_app);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/Contents/Info.plist", demo_app);
    write_file_mode(path,
                    "<plist><dict><key>CFBundleExecutable</key><string>DemoTool</string></dict></plist>",
                    0644);
    const uint8_t macho_x64[8] = { 0xCFu, 0xFAu, 0xEDu, 0xFEu, 0x07u, 0x00u, 0x00u, 0x01u };
    snprintf(path, sizeof(path), "%s/Contents/MacOS/DemoTool", demo_app);
    write_bytes_mode(path, macho_x64, sizeof(macho_x64), 0755);

    snprintf(arm_app, sizeof(arm_app), "%s/ArmOnly.app", home_dir);
    snprintf(path, sizeof(path), "%s/Contents/MacOS", arm_app);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/Contents/Info.plist", arm_app);
    write_file_mode(path,
                    "<plist><dict><key>CFBundleExecutable</key><string>ArmOnly</string></dict></plist>",
                    0644);
    const uint8_t macho_arm[8] = { 0xCFu, 0xFAu, 0xEDu, 0xFEu, 0x0Cu, 0x00u, 0x00u, 0x01u };
    snprintf(path, sizeof(path), "%s/Contents/MacOS/ArmOnly", arm_app);
    write_bytes_mode(path, macho_arm, sizeof(macho_arm), 0755);

    mac_mgr_t mm;
    mac_mgr_init(&mm, sysroot, mac_root, home_dir);

    char storage[2048];
    char *argv[APP_MAX_LAUNCH_ARGV];
    size_t argc = 0u;
    mac_launch_plan_t plan;
    char err[64];

    /* 1. `.app` with x86_64 Mach-O -> `darling shell .../Contents/MacOS/DemoTool <args...>` */
    app_launch_req_t app_req;
    char payload[1024];
    snprintf(payload, sizeof(payload),
             "app_id=demotool\nexec=%s\narg=--version\ndomain=macos\nprefix=demotool\n",
             demo_app);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &app_req) == 0);
    assert(mac_prepare_launch(&mm, &app_req, app_req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) == 0);
    assert(plan.kind == MAC_LAUNCH_APP);
    assert(plan.macho_kind == MAC_MACHO_X86_64);
    assert(argc == 4u);
    assert(strstr(argv[0], "/usr/bin/darling") != NULL);
    assert(strcmp(argv[1], "shell") == 0);
    assert(strstr(argv[2], "DemoTool.app/Contents/MacOS/DemoTool") != NULL);
    assert(strcmp(argv[3], "--version") == 0);
    assert(argv[4] == NULL);

    /* 2. `.app` with ARM64-only Mach-O -> cleanly rejected with `macho_arm64_unsupported`. */
    app_launch_req_t arm_req;
    snprintf(payload, sizeof(payload),
             "app_id=armonly\nexec=%s\ndomain=macos\nprefix=armonly\n",
             arm_app);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &arm_req) == 0);
    assert(mac_prepare_launch(&mm, &arm_req, arm_req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "macho_arm64_unsupported") == 0);
    struct stat st;
    snprintf(path, sizeof(path), "%s/armonly", mac_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);

    /* 3. `.pkg` -> `darling shell installer -pkg <target> -target /` */
    app_launch_req_t pkg_req;
    const char *pkg_payload =
        "app_id=pkg-tool\nexec=/home/user/ToolSetup.PKG\ndomain=macos\nprefix=pkg-tool\n";
    assert(proc_mgr_parse_launch_req(pkg_payload, strlen(pkg_payload), &pkg_req) == 0);
    assert(mac_prepare_launch(&mm, &pkg_req, pkg_req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) == 0);
    assert(plan.kind == MAC_LAUNCH_PKG);
    assert(argc == 7u);
    assert(strstr(argv[0], "/usr/bin/darling") != NULL);
    assert(strcmp(argv[1], "shell") == 0);
    assert(strcmp(argv[2], "installer") == 0);
    assert(strcmp(argv[3], "-pkg") == 0);
    assert(strcmp(argv[4], "/home/user/ToolSetup.PKG") == 0);
    assert(strcmp(argv[5], "-target") == 0);
    assert(strcmp(argv[6], "/") == 0);
    assert(argv[7] == NULL);

    /* 4. `.dmg` -> `darling shell hdiutil attach <target>` */
    app_launch_req_t dmg_req;
    const char *dmg_payload =
        "app_id=dmg-tool\nexec=/home/user/Archive.DMG\ndomain=macos\nprefix=dmg-tool\n";
    assert(proc_mgr_parse_launch_req(dmg_payload, strlen(dmg_payload), &dmg_req) == 0);
    assert(mac_prepare_launch(&mm, &dmg_req, dmg_req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) == 0);
    assert(plan.kind == MAC_LAUNCH_DMG);
    assert(argc == 5u);
    assert(strstr(argv[0], "/usr/bin/darling") != NULL);
    assert(strcmp(argv[1], "shell") == 0);
    assert(strcmp(argv[2], "hdiutil") == 0);
    assert(strcmp(argv[3], "attach") == 0);
    assert(strcmp(argv[4], "/home/user/Archive.DMG") == 0);
    assert(argv[5] == NULL);

    /* 5. Traversal prefix rejected cleanly. */
    app_launch_req_t bad_req;
    const char *bad_payload =
        "app_id=evil\nexec=/home/user/a.dmg\ndomain=macos\nprefix=../home\n";
    assert(proc_mgr_parse_launch_req(bad_payload, strlen(bad_payload), &bad_req) == 0);
    assert(mac_prepare_launch(&mm, &bad_req, bad_req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_prefix") == 0);

    /* Cleanup. */
    assert(mac_prefix_reset(&mm, "demotool", err, sizeof(err)) == 0);
    assert(mac_prefix_reset(&mm, "pkg-tool", err, sizeof(err)) == 0);
    assert(mac_prefix_reset(&mm, "dmg-tool", err, sizeof(err)) == 0);
    rmdir(mac_root);

    snprintf(path, sizeof(path), "%s/Contents/MacOS/DemoTool", demo_app);
    unlink(path);
    snprintf(path, sizeof(path), "%s/Contents/Info.plist", demo_app);
    unlink(path);
    snprintf(path, sizeof(path), "%s/Contents/MacOS", demo_app);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/Contents", demo_app);
    rmdir(path);
    rmdir(demo_app);

    snprintf(path, sizeof(path), "%s/Contents/MacOS/ArmOnly", arm_app);
    unlink(path);
    snprintf(path, sizeof(path), "%s/Contents/Info.plist", arm_app);
    unlink(path);
    snprintf(path, sizeof(path), "%s/Contents/MacOS", arm_app);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/Contents", arm_app);
    rmdir(path);
    rmdir(arm_app);

    rmdir(home_dir);
    snprintf(path, sizeof(path), "%s/usr/bin/darling", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin/Xwayland", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(root);
}

static int verify_app_ctrl_stdin(void) {
    static app_stream_t s;
    static app_frame_t f;
    app_stream_init(&s);

    uint8_t buf[4096];
    ssize_t nr = 0;
    while ((nr = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
        app_stream_push(&s, buf, (size_t)nr);
        while (app_stream_pop(&s, &f)) {
            printf("FRAME op=0x%04x seq=%u len=%u payload=%.*s\n",
                   (unsigned)f.opcode, f.seq, f.payload_len,
                   (int)f.payload_len, (const char *)f.payload);
        }
    }
    printf("STATS decoded=%llu crc_err=%llu hdr_err=%llu resync=%llu\n",
           (unsigned long long)s.frames_decoded,
           (unsigned long long)s.crc_errors,
           (unsigned long long)s.header_errors,
           (unsigned long long)s.bytes_resynced);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--verify-app-ctrl-stdin") == 0) {
        return verify_app_ctrl_stdin();
    }

    RUN_TEST(test_crc32_vectors);
    RUN_TEST(test_app_ctrl_roundtrip_all_opcodes);
    RUN_TEST(test_app_ctrl_rejections);
    RUN_TEST(test_app_ctrl_stream_resync_and_max_payload);
    RUN_TEST(test_desktop_scan_and_field_codes);
    RUN_TEST(test_proc_mgr_spawn_reap_and_kill_safety);

    printf("ALL %d C APP-AGENT UNIT TESTS PASSED\n", g_tests_run);

    RUN_WINE_TEST(test_wine_codec_and_prefix_validation);
    RUN_WINE_TEST(test_wine_runtime_dxvk_and_app_scan);
    RUN_WINE_TEST(test_wine_prefix_create_list_and_safe_reset);
    RUN_WINE_TEST(test_wine_exe_and_msi_launch_translation);

    printf("ALL %d C WINE-MGR UNIT TESTS PASSED (TOTAL %d)\n",
           g_wine_tests_run, g_tests_run + g_wine_tests_run);

    RUN_MAC_TEST(test_mac_codec_and_plist_parsing);
    RUN_MAC_TEST(test_mac_macho_header_inspection);
    RUN_MAC_TEST(test_mac_prefix_create_list_and_safe_reset);
    RUN_MAC_TEST(test_mac_app_dmg_pkg_launch_translation);

    printf("ALL %d C MAC-MGR UNIT TESTS PASSED (TOTAL %d)\n",
           g_mac_tests_run, g_tests_run + g_wine_tests_run + g_mac_tests_run);
    return 0;
}
