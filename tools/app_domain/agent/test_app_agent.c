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

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        g_tests_run++;                                  \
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

static void write_file_mode(const char *path, const char *content, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0);
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    assert(w == (ssize_t)len);
    close(fd);
    assert(chmod(path, mode) == 0);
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
    return 0;
}
