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
static int g_android_tests_run = 0;
static int g_ios_tests_run = 0;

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

#define RUN_ANDROID_TEST(fn)                            \
    do {                                                \
        fn();                                           \
        g_android_tests_run++;                          \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

#define RUN_IOS_TEST(fn)                                \
    do {                                                \
        fn();                                           \
        g_ios_tests_run++;                              \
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
        APP_OP_ANDROID_PROFILE_LIST_REQ, APP_OP_ANDROID_PROFILE_LIST_RESP,
        APP_OP_ANDROID_PROFILE_RESET_REQ, APP_OP_ANDROID_PROFILE_RESET_RESP,
        APP_OP_IOS_PREFIX_LIST_REQ, APP_OP_IOS_PREFIX_LIST_RESP,
        APP_OP_IOS_PREFIX_RESET_REQ, APP_OP_IOS_PREFIX_RESET_RESP,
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

/* =========================================================================
 * Android/Waydroid Manager (`android_mgr.c`) C11 Unit Tests
 * ========================================================================= */
typedef struct test_zip_item {
    const char *name;
    const uint8_t *data;
    size_t len;
} test_zip_item_t;

static void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static size_t build_test_zip(const test_zip_item_t *items,
                             size_t nitems,
                             uint8_t *out,
                             size_t cap) {
    size_t pos = 0u;
    uint32_t lfh_offsets[16];
    uint32_t crcs[16];
    assert(nitems <= 16u);

    for (size_t i = 0u; i < nitems; i++) {
        size_t nlen = strlen(items[i].name);
        uint32_t crc = app_crc32(items[i].data, items[i].len);
        lfh_offsets[i] = (uint32_t)pos;
        crcs[i] = crc;
        assert(pos + 30u + nlen + items[i].len <= cap);
        memset(out + pos, 0, 30u);
        put_u32_le(out + pos + 0u, 0x04034B50u);
        put_u16_le(out + pos + 4u, 20u);
        put_u16_le(out + pos + 8u, 0u); /* STORED */
        put_u32_le(out + pos + 14u, crc);
        put_u32_le(out + pos + 18u, (uint32_t)items[i].len);
        put_u32_le(out + pos + 22u, (uint32_t)items[i].len);
        put_u16_le(out + pos + 26u, (uint16_t)nlen);
        pos += 30u;
        memcpy(out + pos, items[i].name, nlen);
        pos += nlen;
        if (items[i].len > 0u) {
            memcpy(out + pos, items[i].data, items[i].len);
            pos += items[i].len;
        }
    }

    uint32_t cd_off = (uint32_t)pos;
    for (size_t i = 0u; i < nitems; i++) {
        size_t nlen = strlen(items[i].name);
        assert(pos + 46u + nlen <= cap);
        memset(out + pos, 0, 46u);
        put_u32_le(out + pos + 0u, 0x02014B50u);
        put_u16_le(out + pos + 4u, 20u);
        put_u16_le(out + pos + 6u, 20u);
        put_u16_le(out + pos + 10u, 0u); /* STORED */
        put_u32_le(out + pos + 16u, crcs[i]);
        put_u32_le(out + pos + 20u, (uint32_t)items[i].len);
        put_u32_le(out + pos + 24u, (uint32_t)items[i].len);
        put_u16_le(out + pos + 28u, (uint16_t)nlen);
        put_u32_le(out + pos + 42u, lfh_offsets[i]);
        pos += 46u;
        memcpy(out + pos, items[i].name, nlen);
        pos += nlen;
    }
    uint32_t cd_size = (uint32_t)pos - cd_off;

    assert(pos + 22u <= cap);
    memset(out + pos, 0, 22u);
    put_u32_le(out + pos + 0u, 0x06054B50u);
    put_u16_le(out + pos + 8u, (uint16_t)nitems);
    put_u16_le(out + pos + 10u, (uint16_t)nitems);
    put_u32_le(out + pos + 12u, cd_size);
    put_u32_le(out + pos + 16u, cd_off);
    pos += 22u;
    return pos;
}

static void test_android_codec_and_profile_validation(void) {
    assert(APP_CAP_WAYDROID_ANDROID == 0x40u);
    assert(app_opcode_is_known(APP_OP_ANDROID_PROFILE_LIST_REQ));
    assert(app_opcode_is_known(APP_OP_ANDROID_PROFILE_LIST_RESP));
    assert(app_opcode_is_known(APP_OP_ANDROID_PROFILE_RESET_REQ));
    assert(app_opcode_is_known(APP_OP_ANDROID_PROFILE_RESET_RESP));

    static uint8_t wire[APP_CTRL_MAX_FRAME];
    static app_frame_t frame;
    size_t wlen = 0u;

    /* 1. Reset req accepts `profile=<name>` and also tolerates `prefix=<name>`. */
    const char *req_profile = "profile=fdroid\n";
    assert(app_ctrl_encode(APP_OP_ANDROID_PROFILE_RESET_REQ, 901u,
                           (const uint8_t *)req_profile, (uint32_t)strlen(req_profile),
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_ANDROID_PROFILE_RESET_REQ);

    char parsed[64];
    assert(app_ctrl_parse_android_profile_reset_req((const char *)frame.payload,
                                                    frame.payload_len,
                                                    parsed, sizeof(parsed)) == APP_OK);
    assert(strcmp(parsed, "fdroid") == 0);

    const char *req_prefix = "prefix=aurora-store\n";
    assert(app_ctrl_parse_android_profile_reset_req(req_prefix, strlen(req_prefix),
                                                    parsed, sizeof(parsed)) == APP_OK);
    assert(strcmp(parsed, "aurora-store") == 0);

    /* 2. Reset resp locked wire format: `ok=<0|1>\nprofile=<name>\n[error=<reason>\n]`. */
    char resp_buf[256];
    size_t rlen = app_ctrl_format_android_profile_reset_resp(true, "fdroid", "ignored",
                                                             resp_buf, sizeof(resp_buf));
    assert(rlen > 0u);
    assert(strcmp(resp_buf, "ok=1\nprofile=fdroid\n") == 0);

    rlen = app_ctrl_format_android_profile_reset_resp(false, "../home", "invalid_profile",
                                                      resp_buf, sizeof(resp_buf));
    assert(strcmp(resp_buf, "ok=0\nprofile=../home\nerror=invalid_profile\n") == 0);
    assert(app_ctrl_encode(APP_OP_ANDROID_PROFILE_RESET_RESP, 902u,
                           (const uint8_t *)resp_buf, (uint32_t)rlen,
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_ANDROID_PROFILE_RESET_RESP);

    /* 3. Strict profile name validation & derivation. */
    assert(android_profile_name_valid("default"));
    assert(android_profile_name_valid("fdroid-main_1.0"));
    assert(!android_profile_name_valid(""));
    assert(!android_profile_name_valid("."));
    assert(!android_profile_name_valid(".."));
    assert(!android_profile_name_valid("../home"));
    assert(!android_profile_name_valid("a/b"));
    assert(!android_profile_name_valid(".hidden"));
    assert(!android_profile_name_valid("has space"));
    assert(!android_profile_name_valid("0123456789012345678901234567890123456789012345678")); /* 49 */
    assert(android_profile_name_valid("012345678901234567890123456789012345678901234567"));   /* 48 */

    char derived[64];
    android_derive_profile_name("", "/home/alice/Downloads/F-Droid Client.apk", derived, sizeof(derived));
    assert(strcmp(derived, "f-droid-client") == 0);
    android_derive_profile_name("waydroid", "/home/alice/Downloads/GameSplit.XAPK", derived, sizeof(derived));
    assert(strcmp(derived, "gamesplit") == 0);
    android_derive_profile_name("..", "...", derived, sizeof(derived));
    assert(strcmp(derived, "default") == 0);
}

static void test_android_apk_xapk_aab_zip_inspector(void) {
    static const uint8_t axml_hdr[8] = { 0x03u, 0x00u, 0x08u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u };
    static const uint8_t dex_hdr[8] = { 'd', 'e', 'x', '\n', '0', '3', '5', '\0' };
    static const uint8_t elf_so[4] = { 0x7Fu, 'E', 'L', 'F' };
    static const uint8_t json_manifest[] = "{\"package_name\":\"org.demo.split\"}";
    static const uint8_t fake_apk[] = "PK-nested-apk";

    uint8_t zip_buf[4096];
    android_apk_info_t info;
    char err[64];

    android_runtime_info_t rt_no_tr;
    memset(&rt_no_tr, 0, sizeof(rt_no_tr));
    rt_no_tr.available = true;
    rt_no_tr.translator_available = false;

    android_runtime_info_t rt_with_tr = rt_no_tr;
    rt_with_tr.translator_available = true;

    /* 1. noarch APK -> runs directly on x86-64 ART without translator. */
    const test_zip_item_t noarch_items[] = {
        { "AndroidManifest.xml", axml_hdr, sizeof(axml_hdr) },
        { "classes.dex", dex_hdr, sizeof(dex_hdr) },
    };
    size_t zlen = build_test_zip(noarch_items, 2u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_APK, &info, err, sizeof(err)) == 0);
    assert(info.valid_zip && info.pkg_kind == ANDROID_PKG_APK);
    assert(info.has_manifest && info.manifest_axml_ok && info.has_dex);
    assert(info.is_noarch);
    assert(strcmp(info.primary_abi, "noarch") == 0);
    assert(android_check_apk_abi(&info, &rt_no_tr, err, sizeof(err)) == 0);

    /* 2. x86_64 APK -> passes without translator. */
    const test_zip_item_t x64_items[] = {
        { "AndroidManifest.xml", axml_hdr, sizeof(axml_hdr) },
        { "classes.dex", dex_hdr, sizeof(dex_hdr) },
        { "lib/x86_64/libdemo.so", elf_so, sizeof(elf_so) },
    };
    zlen = build_test_zip(x64_items, 3u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_APK, &info, err, sizeof(err)) == 0);
    assert(info.has_x86_64 && !info.is_noarch);
    assert(strcmp(info.primary_abi, "x86_64") == 0);
    assert(android_check_apk_abi(&info, &rt_no_tr, err, sizeof(err)) == 0);

    /* 3. ARM64-only APK -> rejected without translator, accepted with translator! */
    const test_zip_item_t arm_items[] = {
        { "AndroidManifest.xml", axml_hdr, sizeof(axml_hdr) },
        { "classes.dex", dex_hdr, sizeof(dex_hdr) },
        { "lib/arm64-v8a/libarm.so", elf_so, sizeof(elf_so) },
    };
    zlen = build_test_zip(arm_items, 3u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_APK, &info, err, sizeof(err)) == 0);
    assert(info.has_arm64_v8a && !info.has_x86_64 && !info.has_x86 && !info.is_noarch);
    assert(android_check_apk_abi(&info, &rt_no_tr, err, sizeof(err)) != 0);
    assert(strcmp(err, "apk_arm_abi_no_translator") == 0);
    assert(android_check_apk_abi(&info, &rt_with_tr, err, sizeof(err)) == 0);

    /* 4. Valid .xapk split bundle (`manifest.json` + `*.apk`). */
    const test_zip_item_t xapk_items[] = {
        { "manifest.json", json_manifest, sizeof(json_manifest) - 1u },
        { "base.apk", fake_apk, sizeof(fake_apk) - 1u },
    };
    zlen = build_test_zip(xapk_items, 2u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_XAPK, &info, err, sizeof(err)) == 0);
    assert(info.valid_zip && info.pkg_kind == ANDROID_PKG_XAPK);
    assert(info.has_xapk_manifest && info.has_xapk_apk);

    /* 5. .aab rejected cleanly (hint and BundleConfig.pb). */
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_AAB, &info, err, sizeof(err)) != 0);
    assert(strcmp(err, "apk_aab_requires_bundletool") == 0);

    const test_zip_item_t aab_items[] = {
        { "BundleConfig.pb", elf_so, sizeof(elf_so) },
        { "base/manifest/AndroidManifest.xml", axml_hdr, sizeof(axml_hdr) },
    };
    zlen = build_test_zip(aab_items, 2u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_UNKNOWN, &info, err, sizeof(err)) != 0);
    assert(strcmp(err, "apk_aab_requires_bundletool") == 0);

    /* 6. ZIP path traversal rejected (`..` and leading `/`). */
    const test_zip_item_t trav_items[] = {
        { "AndroidManifest.xml", axml_hdr, sizeof(axml_hdr) },
        { "../evil.so", elf_so, sizeof(elf_so) },
    };
    zlen = build_test_zip(trav_items, 2u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_APK, &info, err, sizeof(err)) != 0);
    assert(info.path_traversal);
    assert(strcmp(err, "apk_zip_path_traversal") == 0);

    const test_zip_item_t abs_items[] = {
        { "/etc/passwd", elf_so, sizeof(elf_so) },
    };
    zlen = build_test_zip(abs_items, 1u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_APK, &info, err, sizeof(err)) != 0);
    assert(info.path_traversal);
    assert(strcmp(err, "apk_zip_path_traversal") == 0);

    /* 7. Bad AXML magic rejected cleanly when stored uncompressed. */
    static const uint8_t bad_axml[8] = { 'B', 'A', 'D', '!', 0, 0, 0, 0 };
    const test_zip_item_t bad_manifest_items[] = {
        { "AndroidManifest.xml", bad_axml, sizeof(bad_axml) },
    };
    zlen = build_test_zip(bad_manifest_items, 1u, zip_buf, sizeof(zip_buf));
    assert(android_inspect_apk_buf(zip_buf, zlen, ANDROID_PKG_APK, &info, err, sizeof(err)) != 0);
    assert(strcmp(err, "apk_invalid_manifest_magic") == 0);
}

static void test_android_runtime_profile_list_and_safe_reset(void) {
    char tmp_tmpl[] = "/tmp/rustic-android-pfx-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    unsetenv("RUSTIC_ANDROID_PATH");
    unsetenv("RUSTIC_ANDROID_ROOT");
    unsetenv("RUSTIC_ANDROID_BINDER");
    unsetenv("RUSTIC_ANDROID_ARM_TRANSLATOR");

    char sysroot[256];
    char android_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(android_root, sizeof(android_root), "%s/android", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    mkdir_p(sysroot);
    mkdir_p(android_root);
    mkdir_p(home_dir);

    /* 1. Empty sysroot -> android unavailable, runtime=none, abi=none, binder=0. */
    android_runtime_info_t rt;
    android_detect_runtime(sysroot, NULL, &rt);
    assert(!rt.available);
    assert(strcmp(rt.runtime, "none") == 0);
    assert(strcmp(rt.abi, "none") == 0);
    assert(!rt.binder_available);
    assert(!rt.translator_available);

    /* 2. Add waydroid + binderfs -> runtime=waydroid, abi=x86_64, binder=1. */
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/usr/bin/waydroid", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    snprintf(path, sizeof(path), "%s/dev/binderfs", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/dev/binderfs/binder-control", sysroot);
    write_file_mode(path, "", 0600);

    android_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available);
    assert(strcmp(rt.runtime, "waydroid") == 0);
    assert(strcmp(rt.abi, "x86_64") == 0);
    assert(rt.binder_available);
    assert(!rt.translator_available);

    /* 3. Add libndk_translation.so -> abi=x86_64+arm64. */
    snprintf(path, sizeof(path), "%s/usr/lib/waydroid", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/usr/lib/waydroid/libndk_translation.so", sysroot);
    write_file_mode(path, "mock-ndk", 0644);
    android_detect_runtime(sysroot, NULL, &rt);
    assert(rt.translator_available);
    assert(strcmp(rt.abi, "x86_64+arm64") == 0);

    /* Precious file in /home that MUST survive every reset / symlink attack. */
    char home_secret[PATH_MAX];
    snprintf(home_secret, sizeof(home_secret), "%s/important.txt", home_dir);
    write_file_mode(home_secret, "do-not-delete-android\n", 0644);

    android_mgr_t am;
    android_mgr_init(&am, sysroot, android_root, home_dir);

    char prof_path[768];
    char err[64];
    assert(android_profile_ensure(&am, "default", prof_path, sizeof(prof_path), err, sizeof(err)) == 0);
    assert(android_profile_ensure(&am, "games", prof_path, sizeof(prof_path), err, sizeof(err)) == 0);

    /* Verify 0700 isolation + data/apps/cache + meta. */
    struct stat st;
    snprintf(path, sizeof(path), "%s/default", android_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    assert((st.st_mode & 0777) == 0700);
    snprintf(path, sizeof(path), "%s/default/data", android_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    snprintf(path, sizeof(path), "%s/default/apps", android_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));

    /* Populate `<profile>/apps/fdroid.desktop` + hidden desktop + internal symlink to /home. */
    snprintf(path, sizeof(path), "%s/default/apps/fdroid.desktop", android_root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=F-Droid\n"
                    "Exec=/usr/bin/waydroid app launch org.fdroid.fdroid %u\n"
                    "Icon=fdroid\n"
                    "Categories=Android;System;\n",
                    0644);
    snprintf(path, sizeof(path), "%s/default/apps/hidden.desktop", android_root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=Hidden\n"
                    "Exec=/usr/bin/waydroid app launch org.hidden\n"
                    "NoDisplay=true\n",
                    0644);
    snprintf(path, sizeof(path), "%s/default/data/home-link", android_root);
    assert(symlink(home_dir, path) == 0);

    char evil_link[PATH_MAX];
    snprintf(evil_link, sizeof(evil_link), "%s/evil-link", android_root);
    assert(symlink(home_dir, evil_link) == 0);

    /* List profiles: skips evil-link, reports default (1 app) and games (0 apps). */
    android_profile_list_t list;
    assert(android_profile_list(&am, &list) == 0);
    assert(list.count == 2u);
    assert(strcmp(list.entries[0].profile, "default") == 0);
    assert(strcmp(list.entries[0].runtime, "waydroid") == 0);
    assert(strcmp(list.entries[0].abi, "x86_64+arm64") == 0);
    assert(list.entries[0].app_count == 1u);
    assert(strcmp(list.entries[0].status, "ready") == 0);
    assert(strcmp(list.entries[1].profile, "games") == 0);
    assert(list.entries[1].app_count == 0u);

    char tsv[1024];
    size_t tlen = android_profile_list_format_tsv(&list, tsv, sizeof(tsv));
    assert(tlen > 0u);
    assert(strstr(tsv, "default\twaydroid\tx86_64+arm64\t1\tready\n") != NULL);
    assert(strstr(tsv, "games\twaydroid\tx86_64+arm64\t0\tready\n") != NULL);

    /* Desktop app discovery tags `domain == "android"`. */
    desktop_catalog_t cat;
    memset(&cat, 0, sizeof(cat));
    assert(android_scan_desktop_apps(&am, &cat) == 1u);
    assert(strcmp(cat.apps[0].id, "fdroid") == 0);
    assert(strcmp(cat.apps[0].name, "F-Droid") == 0);
    assert(strcmp(cat.apps[0].domain, "android") == 0);

    /* Reject traversal, symlink escape, and missing profile. */
    assert(android_profile_reset(&am, "../home", err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_profile") == 0);
    assert(android_profile_reset(&am, "evil-link", err, sizeof(err)) != 0);
    assert(strcmp(err, "symlink_rejected") == 0);
    assert(android_profile_reset(&am, "missing-prof", err, sizeof(err)) != 0);
    assert(strcmp(err, "profile_not_found") == 0);

    /* Safe reset removes default (and internal symlink) without touching /home or games. */
    assert(android_profile_reset(&am, "default", err, sizeof(err)) == 0);
    snprintf(path, sizeof(path), "%s/default", android_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);
    assert(stat(home_secret, &st) == 0 && S_ISREG(st.st_mode));
    assert(android_profile_list(&am, &list) == 0);
    assert(list.count == 1u);
    assert(strcmp(list.entries[0].profile, "games") == 0);

    /* Cleanup temp tree. */
    assert(android_profile_reset(&am, "games", err, sizeof(err)) == 0);
    unlink(evil_link);
    rmdir(android_root);
    unlink(home_secret);
    rmdir(home_dir);
    snprintf(path, sizeof(path), "%s/usr/lib/waydroid/libndk_translation.so", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/lib/waydroid", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr/lib", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr/bin/waydroid", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/dev/binderfs/binder-control", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/dev/binderfs", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/dev", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(root);
}

static void test_android_apk_xapk_pkg_launch_translation(void) {
    char tmp_tmpl[] = "/tmp/rustic-android-launch-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    unsetenv("RUSTIC_ANDROID_PATH");
    unsetenv("RUSTIC_ANDROID_ROOT");
    unsetenv("RUSTIC_ANDROID_BINDER");
    unsetenv("RUSTIC_ANDROID_ARM_TRANSLATOR");

    char sysroot[256];
    char android_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(android_root, sizeof(android_root), "%s/android", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    mkdir_p(home_dir);

    snprintf(path, sizeof(path), "%s/usr/bin/waydroid", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);

    static const uint8_t axml_hdr[8] = { 0x03u, 0x00u, 0x08u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u };
    static const uint8_t dex_hdr[8] = { 'd', 'e', 'x', '\n', '0', '3', '5', '\0' };
    static const uint8_t elf_so[4] = { 0x7Fu, 'E', 'L', 'F' };
    static const uint8_t json_manifest[] = "{\"package_name\":\"org.demo.split\"}";
    static const uint8_t fake_apk[] = "PK-nested-apk";
    uint8_t zip_buf[4096];

    /* Write synthetic real ZIP .apk (noarch), arm64-only .apk, .xapk, and .aab. */
    char noarch_apk[512];
    char arm_apk[512];
    char split_xapk[512];
    char app_aab[512];
    snprintf(noarch_apk, sizeof(noarch_apk), "%s/fdroid.apk", home_dir);
    snprintf(arm_apk, sizeof(arm_apk), "%s/arm-only.apk", home_dir);
    snprintf(split_xapk, sizeof(split_xapk), "%s/split.xapk", home_dir);
    snprintf(app_aab, sizeof(app_aab), "%s/release.aab", home_dir);

    const test_zip_item_t noarch_items[] = {
        { "AndroidManifest.xml", axml_hdr, sizeof(axml_hdr) },
        { "classes.dex", dex_hdr, sizeof(dex_hdr) },
    };
    size_t zlen = build_test_zip(noarch_items, 2u, zip_buf, sizeof(zip_buf));
    write_bytes_mode(noarch_apk, zip_buf, zlen, 0644);

    const test_zip_item_t arm_items[] = {
        { "AndroidManifest.xml", axml_hdr, sizeof(axml_hdr) },
        { "classes.dex", dex_hdr, sizeof(dex_hdr) },
        { "lib/arm64-v8a/libarm.so", elf_so, sizeof(elf_so) },
    };
    zlen = build_test_zip(arm_items, 3u, zip_buf, sizeof(zip_buf));
    write_bytes_mode(arm_apk, zip_buf, zlen, 0644);

    const test_zip_item_t xapk_items[] = {
        { "manifest.json", json_manifest, sizeof(json_manifest) - 1u },
        { "base.apk", fake_apk, sizeof(fake_apk) - 1u },
    };
    zlen = build_test_zip(xapk_items, 2u, zip_buf, sizeof(zip_buf));
    write_bytes_mode(split_xapk, zip_buf, zlen, 0644);

    write_file_mode(app_aab, "PK-aab", 0644);

    android_mgr_t am;
    android_mgr_init(&am, sysroot, android_root, home_dir);

    char storage[2048];
    char *argv[APP_MAX_LAUNCH_ARGV];
    size_t argc = 0u;
    android_launch_plan_t plan;
    char err[64];
    char payload[1024];

    /* 1. noarch .apk -> `waydroid app install <apk>` */
    app_launch_req_t req;
    snprintf(payload, sizeof(payload),
             "app_id=fdroid\nexec=%s\ndomain=android\nprefix=fdroid\n", noarch_apk);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(android_prepare_launch(&am, &req, req.exec, &plan,
                                  storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                                  &argc, err, sizeof(err)) == 0);
    assert(plan.kind == ANDROID_LAUNCH_APK);
    assert(argc == 4u);
    assert(strstr(argv[0], "/usr/bin/waydroid") != NULL);
    assert(strcmp(argv[1], "app") == 0);
    assert(strcmp(argv[2], "install") == 0);
    assert(strcmp(argv[3], noarch_apk) == 0);
    assert(argv[4] == NULL);

    /* 2. .xapk -> `waydroid app install <xapk>` */
    snprintf(payload, sizeof(payload),
             "app_id=split\nexec=%s\ndomain=android\nprefix=split\n", split_xapk);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(android_prepare_launch(&am, &req, req.exec, &plan,
                                  storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                                  &argc, err, sizeof(err)) == 0);
    assert(plan.kind == ANDROID_LAUNCH_XAPK);
    assert(argc == 4u);
    assert(strcmp(argv[2], "install") == 0);
    assert(strcmp(argv[3], split_xapk) == 0);

    /* 3. Package ID -> `waydroid app launch org.fdroid.fdroid` */
    const char *pkg_payload = "app_id=org.fdroid.fdroid\nexec=org.fdroid.fdroid\ndomain=android\nprefix=fdroid\n";
    assert(proc_mgr_parse_launch_req(pkg_payload, strlen(pkg_payload), &req) == 0);
    assert(android_prepare_launch(&am, &req, req.exec, &plan,
                                  storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                                  &argc, err, sizeof(err)) == 0);
    assert(plan.kind == ANDROID_LAUNCH_PACKAGE);
    assert(argc == 4u);
    assert(strcmp(argv[1], "app") == 0);
    assert(strcmp(argv[2], "launch") == 0);
    assert(strcmp(argv[3], "org.fdroid.fdroid") == 0);

    /* 4. ARM64-only APK rejected without translator (and creates NO orphan profile!). */
    snprintf(payload, sizeof(payload),
             "app_id=armgame\nexec=%s\ndomain=android\nprefix=armgame\n", arm_apk);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(android_prepare_launch(&am, &req, req.exec, &plan,
                                  storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                                  &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "apk_arm_abi_no_translator") == 0);
    struct stat st;
    snprintf(path, sizeof(path), "%s/armgame", android_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);

    /* 5. Same ARM64-only APK accepted when RUSTIC_ANDROID_ARM_TRANSLATOR=1. */
    setenv("RUSTIC_ANDROID_ARM_TRANSLATOR", "1", 1);
    assert(android_prepare_launch(&am, &req, req.exec, &plan,
                                  storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                                  &argc, err, sizeof(err)) == 0);
    assert(strcmp(argv[2], "install") == 0);
    assert(strcmp(argv[3], arm_apk) == 0);
    unsetenv("RUSTIC_ANDROID_ARM_TRANSLATOR");

    /* 6. .aab rejected cleanly with `apk_aab_requires_bundletool`. */
    snprintf(payload, sizeof(payload),
             "app_id=aabtest\nexec=%s\ndomain=android\nprefix=aabtest\n", app_aab);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(android_prepare_launch(&am, &req, req.exec, &plan,
                                  storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                                  &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "apk_aab_requires_bundletool") == 0);
    snprintf(path, sizeof(path), "%s/aabtest", android_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);

    /* 7. Traversal prefix rejected. */
    snprintf(payload, sizeof(payload),
             "app_id=evil\nexec=%s\ndomain=android\nprefix=../home\n", noarch_apk);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(android_prepare_launch(&am, &req, req.exec, &plan,
                                  storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                                  &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_profile") == 0);

    /* Cleanup. */
    assert(android_profile_reset(&am, "fdroid", err, sizeof(err)) == 0);
    assert(android_profile_reset(&am, "split", err, sizeof(err)) == 0);
    assert(android_profile_reset(&am, "armgame", err, sizeof(err)) == 0);
    rmdir(android_root);
    unlink(noarch_apk);
    unlink(arm_apk);
    unlink(split_xapk);
    unlink(app_aab);
    rmdir(home_dir);
    snprintf(path, sizeof(path), "%s/usr/bin/waydroid", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(root);
}

/* =========================================================================
 * Experimental Honest iOS App-Domain (`ios_mgr.c`) C11 Unit Tests
 * ========================================================================= */
static void put_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24u) & 0xFFu);
    p[1] = (uint8_t)((v >> 16u) & 0xFFu);
    p[2] = (uint8_t)((v >> 8u) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static size_t build_test_macho_thin(uint8_t *out,
                                    size_t cap,
                                    bool is_64,
                                    uint32_t cputype,
                                    bool add_enc_cmd,
                                    uint32_t cryptid) {
    const size_t hdr_sz = is_64 ? 32u : 28u;
    const size_t enc_sz = add_enc_cmd ? (is_64 ? 24u : 20u) : 0u;
    const size_t total = hdr_sz + enc_sz;
    assert(total <= cap);
    memset(out, 0, total);
    put_u32_le(out + 0u, is_64 ? 0xFEEDFACFu : 0xFEEDFACEu);
    put_u32_le(out + 4u, cputype);
    put_u32_le(out + 8u, 3u);
    put_u32_le(out + 12u, 2u); /* MH_EXECUTE */
    put_u32_le(out + 16u, add_enc_cmd ? 1u : 0u);
    put_u32_le(out + 20u, (uint32_t)enc_sz);
    if (add_enc_cmd) {
        uint8_t *lc = out + hdr_sz;
        put_u32_le(lc + 0u, is_64 ? 0x2Cu : 0x21u);
        put_u32_le(lc + 4u, (uint32_t)enc_sz);
        put_u32_le(lc + 8u, 0x4000u);
        put_u32_le(lc + 12u, 0x1000u);
        put_u32_le(lc + 16u, cryptid);
    }
    return total;
}

static size_t build_test_macho_fat(uint8_t *out,
                                   size_t cap,
                                   const uint8_t *slice0,
                                   size_t len0,
                                   uint32_t cpu0,
                                   const uint8_t *slice1,
                                   size_t len1,
                                   uint32_t cpu1) {
    const size_t nfat = slice1 ? 2u : 1u;
    const size_t hdr_end = 8u + nfat * 20u;
    const size_t off0 = (hdr_end + 15u) & ~((size_t)15u);
    const size_t off1 = (off0 + len0 + 15u) & ~((size_t)15u);
    const size_t total = slice1 ? (off1 + len1) : (off0 + len0);
    assert(total <= cap);
    memset(out, 0, total);
    put_u32_be(out + 0u, 0xCAFEBABEu);
    put_u32_be(out + 4u, (uint32_t)nfat);

    put_u32_be(out + 8u, cpu0);
    put_u32_be(out + 12u, 3u);
    put_u32_be(out + 16u, (uint32_t)off0);
    put_u32_be(out + 20u, (uint32_t)len0);
    put_u32_be(out + 24u, 4u);
    memcpy(out + off0, slice0, len0);

    if (slice1) {
        put_u32_be(out + 28u, cpu1);
        put_u32_be(out + 32u, 3u);
        put_u32_be(out + 36u, (uint32_t)off1);
        put_u32_be(out + 40u, (uint32_t)len1);
        put_u32_be(out + 44u, 4u);
        memcpy(out + off1, slice1, len1);
    }
    return total;
}

static void test_ios_codec_and_prefix_validation(void) {
    assert(APP_CAP_IOS_COMPAT == 0x80u);
    assert(app_opcode_is_known(APP_OP_IOS_PREFIX_LIST_REQ));
    assert(app_opcode_is_known(APP_OP_IOS_PREFIX_LIST_RESP));
    assert(app_opcode_is_known(APP_OP_IOS_PREFIX_RESET_REQ));
    assert(app_opcode_is_known(APP_OP_IOS_PREFIX_RESET_RESP));

    static uint8_t wire[APP_CTRL_MAX_FRAME];
    static app_frame_t frame;
    size_t wlen = 0u;

    const char *req_payload = "prefix=classic-game\n";
    assert(app_ctrl_encode(APP_OP_IOS_PREFIX_RESET_REQ, 1001u,
                           (const uint8_t *)req_payload, (uint32_t)strlen(req_payload),
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_IOS_PREFIX_RESET_REQ);

    char parsed[64];
    assert(app_ctrl_parse_ios_prefix_reset_req((const char *)frame.payload,
                                               frame.payload_len,
                                               parsed, sizeof(parsed)) == APP_OK);
    assert(strcmp(parsed, "classic-game") == 0);

    char resp_buf[256];
    size_t rlen = app_ctrl_format_ios_prefix_reset_resp(true, "classic-game", "ignored",
                                                        resp_buf, sizeof(resp_buf));
    assert(rlen > 0u);
    assert(strcmp(resp_buf, "ok=1\nprefix=classic-game\n") == 0);

    rlen = app_ctrl_format_ios_prefix_reset_resp(false, "../home", "invalid_prefix",
                                                 resp_buf, sizeof(resp_buf));
    assert(strcmp(resp_buf, "ok=0\nprefix=../home\nerror=invalid_prefix\n") == 0);
    assert(app_ctrl_encode(APP_OP_IOS_PREFIX_RESET_RESP, 1002u,
                           (const uint8_t *)resp_buf, (uint32_t)rlen,
                           wire, sizeof(wire), &wlen) == APP_OK);
    assert(app_ctrl_decode(wire, wlen, &frame) == APP_OK);
    assert(frame.opcode == APP_OP_IOS_PREFIX_RESET_RESP);

    assert(ios_prefix_name_valid("classic-game"));
    assert(ios_prefix_name_valid("sim_demo-1.0"));
    assert(!ios_prefix_name_valid(""));
    assert(!ios_prefix_name_valid("."));
    assert(!ios_prefix_name_valid(".."));
    assert(!ios_prefix_name_valid("../home"));
    assert(!ios_prefix_name_valid("a/b"));
    assert(!ios_prefix_name_valid(".hidden"));
    assert(!ios_prefix_name_valid("has space"));
    assert(!ios_prefix_name_valid("0123456789012345678901234567890123456789012345678"));
    assert(ios_prefix_name_valid("012345678901234567890123456789012345678901234567"));

    char derived[64];
    ios_derive_prefix_name("", "/home/alice/Downloads/Classic Game.ipa", derived, sizeof(derived));
    assert(strcmp(derived, "classic-game") == 0);
    ios_derive_prefix_name("touchhle", "/home/alice/Downloads/SimDemo.IPA", derived, sizeof(derived));
    assert(strcmp(derived, "simdemo") == 0);
    ios_derive_prefix_name("..", "...", derived, sizeof(derived));
    assert(strcmp(derived, "ios-app") == 0);
}

static void test_ios_ipa_zip_macho_fairplay_and_arch_classifier(void) {
    static const char xml_plist[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>\n"
        "  <key>CFBundleExecutable</key><string>RetroBin</string>\n"
        "  <key>CFBundleName</key><string>Retro Game</string>\n"
        "  <key>CFBundleIdentifier</key><string>org.rusticos.retro</string>\n"
        "</dict></plist>\n";
    static const uint8_t bplist_hdr[] = "bplist00mock-binary-plist";

    uint8_t m_armv7_plain[128];
    uint8_t m_armv7_drm[128];
    uint8_t m_x64_plain[128];
    uint8_t m_i386_plain[128];
    uint8_t m_arm64_plain[128];
    uint8_t m_arm64_drm[128];
    uint8_t m_fat_plain[512];
    uint8_t m_fat_drm[512];

    size_t l_armv7_plain = build_test_macho_thin(m_armv7_plain, sizeof(m_armv7_plain), false, 12u, true, 0u);
    size_t l_armv7_drm   = build_test_macho_thin(m_armv7_drm, sizeof(m_armv7_drm), false, 12u, true, 1u);
    size_t l_x64_plain   = build_test_macho_thin(m_x64_plain, sizeof(m_x64_plain), true, 0x01000007u, true, 0u);
    size_t l_i386_plain  = build_test_macho_thin(m_i386_plain, sizeof(m_i386_plain), false, 7u, false, 0u);
    size_t l_arm64_plain = build_test_macho_thin(m_arm64_plain, sizeof(m_arm64_plain), true, 0x0100000Cu, true, 0u);
    size_t l_arm64_drm   = build_test_macho_thin(m_arm64_drm, sizeof(m_arm64_drm), true, 0x0100000Cu, true, 1u);

    size_t l_fat_plain = build_test_macho_fat(m_fat_plain, sizeof(m_fat_plain),
                                              m_armv7_plain, l_armv7_plain, 12u,
                                              m_arm64_plain, l_arm64_plain, 0x0100000Cu);
    size_t l_fat_drm   = build_test_macho_fat(m_fat_drm, sizeof(m_fat_drm),
                                              m_armv7_plain, l_armv7_plain, 12u,
                                              m_arm64_drm, l_arm64_drm, 0x0100000Cu);

    uint8_t zip_buf[8192];
    ios_ipa_info_t info;
    char err[64];

    /* 1. Unencrypted armv7 .ipa -> IOS_IPA_ARMV7_TOUCHHLE + XML Info.plist parsed. */
    const test_zip_item_t armv7_items[] = {
        { "Payload/RetroGame.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/RetroGame.app/RetroBin", m_armv7_plain, l_armv7_plain },
    };
    size_t zlen = build_test_zip(armv7_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_ARMV7_TOUCHHLE);
    assert(info.valid_zip && info.has_info_plist && !info.plist_is_binary && info.has_macho);
    assert(info.has_armv7 && !info.fairplay_encrypted);
    assert(strcmp(info.bundle_executable, "RetroBin") == 0);
    assert(strcmp(info.bundle_name, "Retro Game") == 0);
    assert(strcmp(info.bundle_identifier, "org.rusticos.retro") == 0);
    assert(strcmp(info.arch, "armv7") == 0);

    /* 2. FairPlay DRM 32-bit LC_ENCRYPTION_INFO (cryptid=1) -> ipa_fairplay_drm_encrypted. */
    const test_zip_item_t armv7_drm_items[] = {
        { "Payload/RetroGame.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/RetroGame.app/RetroBin", m_armv7_drm, l_armv7_drm },
    };
    zlen = build_test_zip(armv7_drm_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_FAIRPLAY_ENCRYPTED);
    assert(info.fairplay_encrypted && info.cryptid == 1u);
    assert(strcmp(err, "ipa_fairplay_drm_encrypted") == 0);

    /* 3. Unencrypted x86_64 Simulator .ipa -> IOS_IPA_X86_64_SIMULATOR. */
    const test_zip_item_t x64_items[] = {
        { "Payload/SimApp.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/SimApp.app/RetroBin", m_x64_plain, l_x64_plain },
    };
    zlen = build_test_zip(x64_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_X86_64_SIMULATOR);
    assert(info.has_x86_64 && strcmp(info.arch, "x86_64") == 0);

    /* 4. Unencrypted i386 Simulator .ipa + binary bplist00 detection -> stem fallback. */
    const test_zip_item_t i386_items[] = {
        { "Payload/OldSim.app/Info.plist", bplist_hdr, sizeof(bplist_hdr) - 1u },
        { "Payload/OldSim.app/OldSim", m_i386_plain, l_i386_plain },
    };
    zlen = build_test_zip(i386_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_X86_64_SIMULATOR);
    assert(info.plist_is_binary && info.has_i386 && strcmp(info.arch, "i386") == 0);

    /* 5. Modern arm64-only unencrypted .ipa -> ios_arm64_uikit_unsupported. */
    const test_zip_item_t arm64_items[] = {
        { "Payload/ModernApp.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/ModernApp.app/RetroBin", m_arm64_plain, l_arm64_plain },
    };
    zlen = build_test_zip(arm64_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_ARM64_UNSUPPORTED);
    assert(info.has_arm64 && !info.fairplay_encrypted);
    assert(strcmp(err, "ios_arm64_uikit_unsupported") == 0);

    /* 6. FairPlay DRM 64-bit LC_ENCRYPTION_INFO_64 (cryptid=1) -> ipa_fairplay_drm_encrypted. */
    const test_zip_item_t arm64_drm_items[] = {
        { "Payload/StoreApp.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/StoreApp.app/RetroBin", m_arm64_drm, l_arm64_drm },
    };
    zlen = build_test_zip(arm64_drm_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_FAIRPLAY_ENCRYPTED);
    assert(info.fairplay_encrypted && info.cryptid == 1u);
    assert(strcmp(err, "ipa_fairplay_drm_encrypted") == 0);

    /* 7. Universal Fat unencrypted (armv7 + arm64) -> IOS_IPA_ARMV7_TOUCHHLE;
     *    Universal Fat with ANY encrypted slice -> IOS_IPA_FAIRPLAY_ENCRYPTED! */
    const test_zip_item_t fat_plain_items[] = {
        { "Payload/UniGame.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/UniGame.app/RetroBin", m_fat_plain, l_fat_plain },
    };
    zlen = build_test_zip(fat_plain_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_ARMV7_TOUCHHLE);
    assert(info.has_armv7 && info.has_arm64 && !info.fairplay_encrypted);

    const test_zip_item_t fat_drm_items[] = {
        { "Payload/UniDrm.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/UniDrm.app/RetroBin", m_fat_drm, l_fat_drm },
    };
    zlen = build_test_zip(fat_drm_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_FAIRPLAY_ENCRYPTED);
    assert(strcmp(err, "ipa_fairplay_drm_encrypted") == 0);

    /* 8. ZIP traversal (`..` and leading `/`), non-Mach-O, and >64k entry limit. */
    const test_zip_item_t trav_items[] = {
        { "Payload/RetroGame.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "../evil.dylib", m_armv7_plain, l_armv7_plain },
    };
    zlen = build_test_zip(trav_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_INVALID);
    assert(info.path_traversal && strcmp(err, "ipa_zip_path_traversal") == 0);

    const test_zip_item_t abs_items[] = {
        { "/etc/passwd", m_armv7_plain, l_armv7_plain },
    };
    zlen = build_test_zip(abs_items, 1u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_INVALID);
    assert(info.path_traversal && strcmp(err, "ipa_zip_path_traversal") == 0);

    static const uint8_t bad_bin[] = "NOT_A_MACHO_EXECUTABLE_PADDING_BYTES_0123456789";
    const test_zip_item_t bad_macho_items[] = {
        { "Payload/Broken.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/Broken.app/RetroBin", bad_bin, sizeof(bad_bin) - 1u },
    };
    zlen = build_test_zip(bad_macho_items, 2u, zip_buf, sizeof(zip_buf));
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_INVALID);
    assert(strcmp(err, "ipa_invalid_macho") == 0);

    /* Tamper EOCD total_entries to 0xFFFF (>64k sentinel). */
    zlen = build_test_zip(armv7_items, 2u, zip_buf, sizeof(zip_buf));
    put_u16_le(zip_buf + zlen - 14u, 0xFFFFu);
    put_u16_le(zip_buf + zlen - 12u, 0xFFFFu);
    assert(ios_inspect_ipa_buf(zip_buf, zlen, &info, err, sizeof(err)) == IOS_IPA_INVALID);
    assert(strcmp(err, "ipa_zip_entry_limit") == 0);
}

static void test_ios_runtime_desktop_scan_and_safe_reset(void) {
    char tmp_tmpl[] = "/tmp/rustic-ios-pfx-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    unsetenv("RUSTIC_IOS_PATH");
    unsetenv("RUSTIC_IOS_ROOT");

    char sysroot[256];
    char ios_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(ios_root, sizeof(ios_root), "%s/ios", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    mkdir_p(sysroot);
    mkdir_p(ios_root);
    mkdir_p(home_dir);

    /* 1. Empty sysroot -> none. */
    ios_runtime_info_t rt;
    ios_detect_runtime(sysroot, NULL, &rt);
    assert(!rt.available && !rt.touchhle_available && !rt.sim_darling_available);
    assert(strcmp(rt.runtime, "none") == 0);

    /* 2. Add touchHLE -> touchhle. */
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    snprintf(path, sizeof(path), "%s/usr/bin/touchHLE", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    ios_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available && rt.touchhle_available && !rt.sim_darling_available);
    assert(strcmp(rt.runtime, "touchhle") == 0);

    /* 3. Add darling -> touchhle+darling. */
    snprintf(path, sizeof(path), "%s/usr/bin/darling", sysroot);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    ios_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available && rt.touchhle_available && rt.sim_darling_available);
    assert(strcmp(rt.runtime, "touchhle+darling") == 0);

    /* 4. Remove touchHLE -> darling only. */
    snprintf(path, sizeof(path), "%s/usr/bin/touchHLE", sysroot);
    unlink(path);
    ios_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available && !rt.touchhle_available && rt.sim_darling_available);
    assert(strcmp(rt.runtime, "darling") == 0);

    /* Restore touchHLE via lowercase `touchhle` in RUSTIC_IOS_PATH override. */
    char extra_bin[256];
    snprintf(extra_bin, sizeof(extra_bin), "%s/extra_bin", root);
    mkdir_p(extra_bin);
    snprintf(path, sizeof(path), "%s/touchhle", extra_bin);
    write_file_mode(path, "#!/bin/sh\nexit 0\n", 0755);
    setenv("RUSTIC_IOS_PATH", extra_bin, 1);
    ios_detect_runtime(sysroot, NULL, &rt);
    assert(rt.available && rt.touchhle_available && rt.sim_darling_available);
    assert(strcmp(rt.runtime, "touchhle+darling") == 0);
    unsetenv("RUSTIC_IOS_PATH");

    /* Precious file in /home that MUST survive every reset / symlink attack. */
    char home_secret[PATH_MAX];
    snprintf(home_secret, sizeof(home_secret), "%s/important.txt", home_dir);
    write_file_mode(home_secret, "do-not-delete-ios\n", 0644);

    ios_mgr_t im;
    ios_mgr_init(&im, sysroot, ios_root, home_dir);

    char pfx_path[768];
    char err[64];
    assert(ios_prefix_ensure(&im, "classic-game", "touchhle", "armv7",
                             pfx_path, sizeof(pfx_path), err, sizeof(err)) == 0);
    assert(ios_prefix_ensure(&im, "sim-demo", "darling", "x86_64",
                             pfx_path, sizeof(pfx_path), err, sizeof(err)) == 0);

    struct stat st;
    snprintf(path, sizeof(path), "%s/classic-game", ios_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    assert((st.st_mode & 0777) == 0700);
    snprintf(path, sizeof(path), "%s/classic-game/touchhle", ios_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));
    snprintf(path, sizeof(path), "%s/classic-game/apps", ios_root);
    assert(lstat(path, &st) == 0 && S_ISDIR(st.st_mode));

    /* Populate `<prefix>/apps/retro.desktop` + hidden entry + internal symlink to /home. */
    snprintf(path, sizeof(path), "%s/classic-game/apps/retro.desktop", ios_root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=Retro Game\n"
                    "Exec=/usr/bin/touchHLE /home/RetroGame.ipa %u\n"
                    "Icon=ios\n"
                    "Categories=iOS;Game;\n",
                    0644);
    snprintf(path, sizeof(path), "%s/classic-game/apps/hidden.desktop", ios_root);
    write_file_mode(path,
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=Hidden\n"
                    "Exec=/usr/bin/touchHLE /home/Hidden.ipa\n"
                    "NoDisplay=true\n",
                    0644);
    snprintf(path, sizeof(path), "%s/classic-game/touchhle/home-link", ios_root);
    assert(symlink(home_dir, path) == 0);

    char evil_link[PATH_MAX];
    snprintf(evil_link, sizeof(evil_link), "%s/evil-link", ios_root);
    assert(symlink(home_dir, evil_link) == 0);

    ios_prefix_list_t list;
    assert(ios_prefix_list(&im, &list) == 0);
    assert(list.count == 2u);
    assert(strcmp(list.entries[0].prefix, "classic-game") == 0);
    assert(strcmp(list.entries[0].runtime, "touchhle") == 0);
    assert(strcmp(list.entries[0].arch, "armv7") == 0);
    assert(list.entries[0].app_count == 1u);
    assert(strcmp(list.entries[0].status, "ready") == 0);
    assert(strcmp(list.entries[1].prefix, "sim-demo") == 0);
    assert(strcmp(list.entries[1].runtime, "darling") == 0);
    assert(strcmp(list.entries[1].arch, "x86_64") == 0);

    char tsv[1024];
    size_t tlen = ios_prefix_list_format_tsv(&list, tsv, sizeof(tsv));
    assert(tlen > 0u);
    assert(strstr(tsv, "classic-game\ttouchhle\tarmv7\t1\tready\n") != NULL);
    assert(strstr(tsv, "sim-demo\tdarling\tx86_64\t0\tready\n") != NULL);

    desktop_catalog_t cat;
    memset(&cat, 0, sizeof(cat));
    assert(ios_scan_desktop_apps(&im, &cat) == 1u);
    assert(strcmp(cat.apps[0].id, "retro") == 0);
    assert(strcmp(cat.apps[0].name, "Retro Game") == 0);
    assert(strcmp(cat.apps[0].domain, "ios") == 0);

    /* Reject traversal, symlink escape, and missing prefix. */
    assert(ios_prefix_reset(&im, "../home", err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_prefix") == 0);
    assert(ios_prefix_reset(&im, "evil-link", err, sizeof(err)) != 0);
    assert(strcmp(err, "symlink_rejected") == 0);
    assert(ios_prefix_reset(&im, "missing-pfx", err, sizeof(err)) != 0);
    assert(strcmp(err, "prefix_not_found") == 0);

    /* Safe reset removes classic-game without touching /home or sim-demo. */
    assert(ios_prefix_reset(&im, "classic-game", err, sizeof(err)) == 0);
    snprintf(path, sizeof(path), "%s/classic-game", ios_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);
    assert(stat(home_secret, &st) == 0 && S_ISREG(st.st_mode));
    assert(ios_prefix_list(&im, &list) == 0);
    assert(list.count == 1u);
    assert(strcmp(list.entries[0].prefix, "sim-demo") == 0);

    /* Cleanup. */
    assert(ios_prefix_reset(&im, "sim-demo", err, sizeof(err)) == 0);
    unlink(evil_link);
    rmdir(ios_root);
    unlink(home_secret);
    rmdir(home_dir);
    snprintf(path, sizeof(path), "%s/touchhle", extra_bin);
    unlink(path);
    rmdir(extra_bin);
    snprintf(path, sizeof(path), "%s/usr/bin/darling", sysroot);
    unlink(path);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/usr", sysroot);
    rmdir(path);
    rmdir(sysroot);
    rmdir(root);
}

static void test_ios_dual_backend_touchhle_darling_launch(void) {
    char tmp_tmpl[] = "/tmp/rustic-ios-launch-XXXXXX";
    char *root = mkdtemp(tmp_tmpl);
    assert(root != NULL);

    unsetenv("RUSTIC_IOS_PATH");
    unsetenv("RUSTIC_IOS_ROOT");

    char sysroot[256];
    char ios_root[256];
    char home_dir[256];
    char path[PATH_MAX];
    snprintf(sysroot, sizeof(sysroot), "%s/sysroot", root);
    snprintf(ios_root, sizeof(ios_root), "%s/ios", root);
    snprintf(home_dir, sizeof(home_dir), "%s/home", root);
    snprintf(path, sizeof(path), "%s/usr/bin", sysroot);
    mkdir_p(path);
    mkdir_p(home_dir);

    char touchhle_path[PATH_MAX];
    char darling_path[PATH_MAX];
    snprintf(touchhle_path, sizeof(touchhle_path), "%s/usr/bin/touchHLE", sysroot);
    snprintf(darling_path, sizeof(darling_path), "%s/usr/bin/darling", sysroot);
    write_file_mode(touchhle_path, "#!/bin/sh\nexit 0\n", 0755);
    write_file_mode(darling_path, "#!/bin/sh\nexit 0\n", 0755);

    static const char xml_plist[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>\n"
        "  <key>CFBundleExecutable</key><string>AppBin</string>\n"
        "  <key>CFBundleName</key><string>Demo iOS</string>\n"
        "</dict></plist>\n";

    uint8_t m_armv7[128], m_x64[128], m_arm64[128], m_drm[128];
    size_t l_armv7 = build_test_macho_thin(m_armv7, sizeof(m_armv7), false, 12u, true, 0u);
    size_t l_x64   = build_test_macho_thin(m_x64, sizeof(m_x64), true, 0x01000007u, true, 0u);
    size_t l_arm64 = build_test_macho_thin(m_arm64, sizeof(m_arm64), true, 0x0100000Cu, true, 0u);
    size_t l_drm   = build_test_macho_thin(m_drm, sizeof(m_drm), true, 0x0100000Cu, true, 1u);

    char ipa_armv7[512], ipa_x64[512], ipa_arm64[512], ipa_drm[512];
    snprintf(ipa_armv7, sizeof(ipa_armv7), "%s/ClassicGame.ipa", home_dir);
    snprintf(ipa_x64,   sizeof(ipa_x64),   "%s/SimDemo.ipa", home_dir);
    snprintf(ipa_arm64, sizeof(ipa_arm64), "%s/ModernUIKit.ipa", home_dir);
    snprintf(ipa_drm,   sizeof(ipa_drm),   "%s/FairPlayStore.ipa", home_dir);

    uint8_t zip_buf[8192];
    size_t zlen = 0u;
    const test_zip_item_t i1[] = {
        { "Payload/ClassicGame.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/ClassicGame.app/AppBin", m_armv7, l_armv7 },
    };
    zlen = build_test_zip(i1, 2u, zip_buf, sizeof(zip_buf));
    write_bytes_mode(ipa_armv7, zip_buf, zlen, 0644);

    const test_zip_item_t i2[] = {
        { "Payload/SimDemo.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/SimDemo.app/AppBin", m_x64, l_x64 },
    };
    zlen = build_test_zip(i2, 2u, zip_buf, sizeof(zip_buf));
    write_bytes_mode(ipa_x64, zip_buf, zlen, 0644);

    const test_zip_item_t i3[] = {
        { "Payload/ModernUIKit.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/ModernUIKit.app/AppBin", m_arm64, l_arm64 },
    };
    zlen = build_test_zip(i3, 2u, zip_buf, sizeof(zip_buf));
    write_bytes_mode(ipa_arm64, zip_buf, zlen, 0644);

    const test_zip_item_t i4[] = {
        { "Payload/FairPlayStore.app/Info.plist", (const uint8_t *)xml_plist, sizeof(xml_plist) - 1u },
        { "Payload/FairPlayStore.app/AppBin", m_drm, l_drm },
    };
    zlen = build_test_zip(i4, 2u, zip_buf, sizeof(zip_buf));
    write_bytes_mode(ipa_drm, zip_buf, zlen, 0644);

    ios_mgr_t im;
    ios_mgr_init(&im, sysroot, ios_root, home_dir);

    char storage[2048];
    char *argv[APP_MAX_LAUNCH_ARGV];
    size_t argc = 0u;
    ios_launch_plan_t plan;
    char err[64];
    char payload[1024];
    app_launch_req_t req;
    struct stat st;

    /* 1. armv7 .ipa -> touchHLE <ipa_path> */
    snprintf(payload, sizeof(payload),
             "app_id=classic-game\nexec=%s\ndomain=ios\nprefix=classic-game\n", ipa_armv7);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(ios_prepare_launch(&im, &req, req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) == 0);
    assert(plan.backend == IOS_BACKEND_TOUCHHLE);
    assert(argc == 2u);
    assert(strstr(argv[0], "/usr/bin/touchHLE") != NULL);
    assert(strcmp(argv[1], ipa_armv7) == 0);
    assert(argv[2] == NULL);
    assert(strstr(plan.touchhle_usr_dir, "/classic-game/touchhle") != NULL);

    /* 2. x86_64 Simulator .ipa -> darling shell <ipa_path> */
    snprintf(payload, sizeof(payload),
             "app_id=sim-demo\nexec=%s\ndomain=ios\nprefix=sim-demo\n", ipa_x64);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(ios_prepare_launch(&im, &req, req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) == 0);
    assert(plan.backend == IOS_BACKEND_DARLING);
    assert(argc == 3u);
    assert(strstr(argv[0], "/usr/bin/darling") != NULL);
    assert(strcmp(argv[1], "shell") == 0);
    assert(strcmp(argv[2], ipa_x64) == 0);
    assert(argv[3] == NULL);
    assert(strstr(plan.darling_dprefix, "/sim-demo/darling") != NULL);

    /* 3. FairPlay DRM .ipa rejected cleanly with no orphan prefix. */
    snprintf(payload, sizeof(payload),
             "app_id=drmapp\nexec=%s\ndomain=ios\nprefix=drmapp\n", ipa_drm);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(ios_prepare_launch(&im, &req, req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "ipa_fairplay_drm_encrypted") == 0);
    snprintf(path, sizeof(path), "%s/drmapp", ios_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);

    /* 4. arm64-only .ipa rejected cleanly with no orphan prefix. */
    snprintf(payload, sizeof(payload),
             "app_id=modern\nexec=%s\ndomain=ios\nprefix=modern\n", ipa_arm64);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(ios_prepare_launch(&im, &req, req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "ios_arm64_uikit_unsupported") == 0);
    snprintf(path, sizeof(path), "%s/modern", ios_root);
    assert(lstat(path, &st) != 0 && errno == ENOENT);

    /* 5. Missing backend errors: remove touchHLE -> ios_touchhle_unavailable;
     *    restore touchHLE & remove darling -> ios_darling_unavailable. */
    unlink(touchhle_path);
    snprintf(payload, sizeof(payload),
             "app_id=no-thle\nexec=%s\ndomain=ios\nprefix=no-thle\n", ipa_armv7);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(ios_prepare_launch(&im, &req, req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "ios_touchhle_unavailable") == 0);

    write_file_mode(touchhle_path, "#!/bin/sh\nexit 0\n", 0755);
    unlink(darling_path);
    snprintf(payload, sizeof(payload),
             "app_id=no-darling\nexec=%s\ndomain=ios\nprefix=no-darling\n", ipa_x64);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(ios_prepare_launch(&im, &req, req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "ios_darling_unavailable") == 0);

    /* 6. Traversal prefix rejected. */
    snprintf(payload, sizeof(payload),
             "app_id=evil\nexec=%s\ndomain=ios\nprefix=../home\n", ipa_armv7);
    assert(proc_mgr_parse_launch_req(payload, strlen(payload), &req) == 0);
    assert(ios_prepare_launch(&im, &req, req.exec, &plan,
                              storage, sizeof(storage), argv, APP_MAX_LAUNCH_ARGV,
                              &argc, err, sizeof(err)) != 0);
    assert(strcmp(err, "invalid_prefix") == 0);

    /* Cleanup. */
    assert(ios_prefix_reset(&im, "classic-game", err, sizeof(err)) == 0);
    assert(ios_prefix_reset(&im, "sim-demo", err, sizeof(err)) == 0);
    rmdir(ios_root);
    unlink(ipa_armv7);
    unlink(ipa_x64);
    unlink(ipa_arm64);
    unlink(ipa_drm);
    rmdir(home_dir);
    unlink(touchhle_path);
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

    RUN_ANDROID_TEST(test_android_codec_and_profile_validation);
    RUN_ANDROID_TEST(test_android_apk_xapk_aab_zip_inspector);
    RUN_ANDROID_TEST(test_android_runtime_profile_list_and_safe_reset);
    RUN_ANDROID_TEST(test_android_apk_xapk_pkg_launch_translation);

    printf("ALL %d C ANDROID-MGR UNIT TESTS PASSED (TOTAL %d)\n",
           g_android_tests_run,
           g_tests_run + g_wine_tests_run + g_mac_tests_run + g_android_tests_run);

    RUN_IOS_TEST(test_ios_codec_and_prefix_validation);
    RUN_IOS_TEST(test_ios_ipa_zip_macho_fairplay_and_arch_classifier);
    RUN_IOS_TEST(test_ios_runtime_desktop_scan_and_safe_reset);
    RUN_IOS_TEST(test_ios_dual_backend_touchhle_darling_launch);

    printf("ALL %d C IOS-MGR UNIT TESTS PASSED (TOTAL %d)\n",
           g_ios_tests_run,
           g_tests_run + g_wine_tests_run + g_mac_tests_run + g_android_tests_run + g_ios_tests_run);
    return 0;
}
