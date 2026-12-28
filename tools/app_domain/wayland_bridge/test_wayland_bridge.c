/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Comprehensive C11 unit test suite for `rustic-wayland-bridge`:
 *   - IEEE 802.3 CRC-32 vectors & incremental update
 *   - `WL-BRIDGE v1` encode/decode roundtrips for all 12 opcodes + typed payloads
 *   - `WL-BRIDGE v1` framing/version/length/CRC rejections
 *   - Streaming ring-buffer resync, fragmentation, and max 64 KiB payload
 *   - Pure Wayland wire framing (header, aligned strings/arrays, 24.8 fixed-point,
 *     and `SCM_RIGHTS` FD passing over `socketpair(AF_UNIX, SOCK_STREAM)`)
 *   - Multi-strip damage tile slicing (`1280x800` ARGB8888 & XRGB8888 -> bounded
 *     `<= 65536` tiles with `RESET` on first, `COMMIT` on last, alpha force,
 *     and clamped partial/INT32_MAX damage rects)
 *
 * Also supports `--verify-wl-bridge-stdin` for cross-language CRC-32 parity
 * verification from Python (`tools/tests/test_wayland_bridge.py`).
 */
#include "wl_bridge_proto.h"
#include "wl_wire.h"

#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_tests_run = 0;

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        g_tests_run++;                                  \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

static void test_crc32_vectors(void) {
    assert(wlb_crc32((const uint8_t *)"", 0u) == 0x00000000u);
    assert(wlb_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u);

    uint32_t inc = wlb_crc32_update(0u, (const uint8_t *)"1234", 4u);
    inc = wlb_crc32_update(inc, (const uint8_t *)"56789", 5u);
    assert(inc == 0xCBF43926u);
}

static void test_wlb_roundtrip_all_12_opcodes_and_typed_payloads(void) {
    const uint16_t opcodes[12] = {
        WLB_OP_HELLO,
        WLB_OP_SURFACE_CREATE,
        WLB_OP_SURFACE_META,
        WLB_OP_SURFACE_DESTROY,
        WLB_OP_SURFACE_TILE,
        WLB_OP_CLIPBOARD_SET,
        WLB_OP_CONFIGURE,
        WLB_OP_CLOSE_REQ,
        WLB_OP_POINTER,
        WLB_OP_KEY,
        WLB_OP_CLIPBOARD_SYNC,
        WLB_OP_FRAME_DONE
    };
    const char *sample = "socket=wayland-rustic\nversion=1\n";

    static uint8_t wire[WLB_MAX_FRAME];
    static wlb_frame_t decoded;

    for (size_t i = 0u; i < 12u; i++) {
        size_t wlen = 0u;
        uint32_t sid = (uint32_t)(10u + i);
        uint32_t plen = (i % 2u == 0u) ? (uint32_t)strlen(sample) : 0u;
        int rc = wlb_encode(opcodes[i], sid,
                            plen ? (const uint8_t *)sample : NULL,
                            plen, wire, sizeof(wire), &wlen);
        assert(rc == WLB_OK);
        assert(wlen == (size_t)WLB_OVERHEAD + plen);
        assert(memcmp(wire, "RWLB", 4u) == 0);
        assert(wire[4] == 1u && wire[5] == 0u);

        rc = wlb_decode(wire, wlen, &decoded);
        assert(rc == WLB_OK);
        assert(decoded.opcode == opcodes[i]);
        assert(decoded.surface_id == sid);
        assert(decoded.payload_len == plen);
        if (plen > 0u) {
            assert(memcmp(decoded.payload, sample, plen) == 0);
        }
        assert(decoded.payload[plen] == '\0');
    }

    /* Typed payload pack/unpack verification */
    uint8_t pbuf[512];
    uint32_t plen = 0u;

    assert(wlb_pack_surface_create(1280u, 800u, "Mozilla Firefox", "firefox",
                                   pbuf, sizeof(pbuf), &plen) == WLB_OK);
    wlb_surface_create_t sc;
    assert(wlb_unpack_surface_create(pbuf, plen, &sc) == WLB_OK);
    assert(sc.width == 1280u && sc.height == 800u);
    assert(strcmp(sc.title, "Mozilla Firefox") == 0);
    assert(strcmp(sc.app_id, "firefox") == 0);

    assert(wlb_pack_surface_meta("New Tab - Firefox", "firefox",
                                 pbuf, sizeof(pbuf), &plen) == WLB_OK);
    wlb_surface_meta_t sm;
    assert(wlb_unpack_surface_meta(pbuf, plen, &sm) == WLB_OK);
    assert(strcmp(sm.title, "New Tab - Firefox") == 0);
    assert(strcmp(sm.app_id, "firefox") == 0);

    assert(wlb_pack_configure(1024u, 768u, WLB_CFG_ACTIVATED | WLB_CFG_MAXIMIZED,
                              pbuf, sizeof(pbuf), &plen) == WLB_OK);
    assert(plen == 12u);
    wlb_configure_t cfg;
    assert(wlb_unpack_configure(pbuf, plen, &cfg) == WLB_OK);
    assert(cfg.width == 1024u && cfg.height == 768u && cfg.flags == 3u);

    wlb_pointer_event_t pe_in = { WLB_PTR_AXIS, -12, 340, 272u, 1u, -15 };
    assert(wlb_pack_pointer(&pe_in, pbuf, sizeof(pbuf), &plen) == WLB_OK);
    assert(plen == 24u);
    wlb_pointer_event_t pe_out;
    assert(wlb_unpack_pointer(pbuf, plen, &pe_out) == WLB_OK);
    assert(pe_out.kind == WLB_PTR_AXIS && pe_out.x == -12 && pe_out.y == 340 &&
           pe_out.button == 272u && pe_out.state == 1u && pe_out.axis_v == -15);

    wlb_key_event_t ke_in = { 28u, 1u, 5u, 10u };
    assert(wlb_pack_key(&ke_in, pbuf, sizeof(pbuf), &plen) == WLB_OK);
    assert(plen == 16u);
    wlb_key_event_t ke_out;
    assert(wlb_unpack_key(pbuf, plen, &ke_out) == WLB_OK);
    assert(ke_out.linux_keycode == 28u && ke_out.state == 1u &&
           ke_out.mods_depressed == 5u && ke_out.utf8_codepoint == 10u);

    assert(wlb_pack_frame_done(98765u, pbuf, sizeof(pbuf), &plen) == WLB_OK);
    assert(plen == 4u);
    uint32_t ts = 0u;
    assert(wlb_unpack_frame_done(pbuf, plen, &ts) == WLB_OK);
    assert(ts == 98765u);
}

static void test_wlb_rejections(void) {
    static uint8_t wire[WLB_MAX_FRAME];
    static uint8_t bad[WLB_MAX_FRAME];
    static wlb_frame_t out;
    size_t wlen = 0u;
    const char *msg = "hello-wlb";

    assert(wlb_encode(WLB_OP_HELLO, 1u, (const uint8_t *)msg,
                      (uint32_t)strlen(msg), wire, sizeof(wire), &wlen) == WLB_OK);

    assert(wlb_decode(wire, wlen - 1u, &out) == WLB_ERR_TOO_SHORT);
    assert(wlb_decode(wire, 12u, &out) == WLB_ERR_TOO_SHORT);

    memcpy(bad, wire, wlen);
    bad[3] = 'X';
    assert(wlb_decode(bad, wlen, &out) == WLB_ERR_BAD_MAGIC);

    memcpy(bad, wire, wlen);
    bad[4] = 2u;
    assert(wlb_decode(bad, wlen, &out) == WLB_ERR_BAD_VERSION);

    memcpy(bad, wire, wlen);
    bad[5] = 1u;
    assert(wlb_decode(bad, wlen, &out) == WLB_ERR_BAD_VERSION);

    assert(wlb_encode(WLB_OP_CLIPBOARD_SET, 0u, wire, WLB_MAX_PAYLOAD + 1u,
                      bad, sizeof(bad), &wlen) == WLB_ERR_PAYLOAD_TOO_LARGE);

    memcpy(bad, wire, wlen);
    bad[12] = 0x01u;
    bad[13] = 0x00u;
    bad[14] = 0x01u;
    bad[15] = 0x00u; /* 65537 */
    assert(wlb_decode(bad, wlen, &out) == WLB_ERR_PAYLOAD_TOO_LARGE);

    memcpy(bad, wire, wlen);
    bad[wlen - 1u] ^= 0xFFu;
    assert(wlb_decode(bad, wlen, &out) == WLB_ERR_BAD_CRC);

    assert(wlb_encode(WLB_OP_HELLO, 1u, (const uint8_t *)msg,
                      (uint32_t)strlen(msg), bad, wlen - 1u, &wlen) == WLB_ERR_BUF_TOO_SMALL);
}

static void test_wlb_stream_resync_and_max_payload(void) {
    static wlb_stream_t stream;
    static wlb_frame_t frame;
    static uint8_t f1[WLB_MAX_FRAME];
    static uint8_t f2[WLB_MAX_FRAME];
    static uint8_t big_payload[WLB_MAX_PAYLOAD];
    size_t l1 = 0u, l2 = 0u;

    wlb_stream_init(&stream);

    const char *p1 = "clip-text";
    assert(wlb_encode(WLB_OP_CLIPBOARD_SET, 0u, (const uint8_t *)p1,
                      (uint32_t)strlen(p1), f1, sizeof(f1), &l1) == WLB_OK);

    memset(big_payload, 'W', sizeof(big_payload));
    assert(wlb_encode(WLB_OP_CLIPBOARD_SYNC, 7u, big_payload,
                      WLB_MAX_PAYLOAD, f2, sizeof(f2), &l2) == WLB_OK);

    const uint8_t noise[] = {
        0xBE, 0xEF, 'R', 'W', 'L', 'B', 0x99, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xFF
    };
    wlb_stream_push(&stream, noise, sizeof(noise));
    assert(wlb_stream_pop(&stream, &frame) == 0);
    assert(stream.header_errors == 1u);

    uint8_t corrupt[64];
    memcpy(corrupt, f1, l1);
    corrupt[l1 - 1u] ^= 0x33u;
    wlb_stream_push(&stream, corrupt, l1);
    assert(wlb_stream_pop(&stream, &frame) == 0);
    assert(stream.crc_errors == 1u);

    int popped = 0;
    for (size_t i = 0u; i < l1; i++) {
        wlb_stream_push(&stream, &f1[i], 1u);
        if (wlb_stream_pop(&stream, &frame) == 1) {
            popped++;
            assert(frame.opcode == WLB_OP_CLIPBOARD_SET);
            assert(frame.surface_id == 0u);
            assert(strcmp((const char *)frame.payload, p1) == 0);
        }
    }
    assert(popped == 1);

    size_t half = l2 / 2u;
    wlb_stream_push(&stream, f2, half);
    assert(wlb_stream_pop(&stream, &frame) == 0);
    wlb_stream_push(&stream, f2 + half, l2 - half);
    assert(wlb_stream_pop(&stream, &frame) == 1);
    assert(frame.opcode == WLB_OP_CLIPBOARD_SYNC);
    assert(frame.surface_id == 7u);
    assert(frame.payload_len == WLB_MAX_PAYLOAD);
    assert(frame.payload[0] == 'W' && frame.payload[WLB_MAX_PAYLOAD - 1u] == 'W');
    assert(stream.frames_decoded == 2u);
}

static void test_wayland_wire_encoding_and_scm_rights(void) {
    uint8_t buf[512];
    wl_msg_builder_t b;
    size_t mlen = 0u;

    const uint32_t states[2] = { XDG_TOPLEVEL_STATE_MAXIMIZED, XDG_TOPLEVEL_STATE_ACTIVATED };

    wl_msg_init(&b, buf, sizeof(buf), 42u, 7u);
    wl_msg_put_u32(&b, 0x12345678u);
    wl_msg_put_i32(&b, -12345);
    wl_msg_put_fixed(&b, wl_fixed_from_int(-320));
    wl_msg_put_string(&b, "Mozilla Firefox");
    wl_msg_put_string(&b, "");
    wl_msg_put_string(&b, NULL);
    wl_msg_put_array(&b, states, sizeof(states));
    assert(wl_msg_finish(&b, &mlen) == 0);
    assert((mlen & 3u) == 0u);
    assert(mlen >= WL_MSG_HDR_LEN);

    /* Verify wire header bytes */
    uint32_t obj_id = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8u) |
                      ((uint32_t)buf[2] << 16u) | ((uint32_t)buf[3] << 24u);
    uint32_t size_op = (uint32_t)buf[4] | ((uint32_t)buf[5] << 8u) |
                       ((uint32_t)buf[6] << 16u) | ((uint32_t)buf[7] << 24u);
    assert(obj_id == 42u);
    assert((size_op & 0xFFFFu) == 7u);
    assert((size_op >> 16u) == mlen);

    wl_msg_reader_t r;
    wl_msg_reader_init(&r, buf + WL_MSG_HDR_LEN, mlen - WL_MSG_HDR_LEN);

    uint32_t u = 0u;
    int32_t s = 0, fx = 0;
    char s1[64], s2[64], s3[64];
    uint32_t l1 = 99u, l2 = 99u, l3 = 99u;
    const uint8_t *arr = NULL;
    uint32_t alen = 0u;

    assert(wl_msg_get_u32(&r, &u) == 0 && u == 0x12345678u);
    assert(wl_msg_get_i32(&r, &s) == 0 && s == -12345);
    assert(wl_msg_get_i32(&r, &fx) == 0 && wl_fixed_to_int(fx) == -320);
    assert(wl_msg_get_string(&r, s1, sizeof(s1), &l1) == 0);
    assert(strcmp(s1, "Mozilla Firefox") == 0 && l1 == 15u);
    assert(wl_msg_get_string(&r, s2, sizeof(s2), &l2) == 0);
    assert(strcmp(s2, "") == 0 && l2 == 0u);
    assert(wl_msg_get_string(&r, s3, sizeof(s3), &l3) == 0);
    assert(strcmp(s3, "") == 0 && l3 == 0u);
    assert(wl_msg_get_array(&r, &arr, &alen) == 0);
    assert(alen == sizeof(states) && memcmp(arr, states, sizeof(states)) == 0);
    assert(r.pos == r.len);

    /* SCM_RIGHTS FD passing over AF_UNIX socketpair */
    int sv[2] = { -1, -1 };
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);

    int pipe_fds[2] = { -1, -1 };
    assert(pipe2(pipe_fds, O_CLOEXEC) == 0);
    const char *marker = "scm-rights-ok";
    assert(write(pipe_fds[1], marker, strlen(marker)) == (ssize_t)strlen(marker));
    close(pipe_fds[1]);

    static wl_conn_t tx_conn;
    static wl_conn_t rx_conn;
    wl_conn_init(&tx_conn, sv[0]);
    wl_conn_init(&rx_conn, sv[1]);

    assert(wl_conn_queue_msg_fd(&tx_conn, buf, mlen, pipe_fds[0]) == 0);
    assert(wl_conn_recv(&rx_conn) == (ssize_t)mlen);

    wl_msg_hdr_t hdr;
    const uint8_t *payload = NULL;
    assert(wl_conn_pop_msg(&rx_conn, &hdr, &payload) == 1);
    assert(hdr.object_id == 42u && hdr.opcode == 7u && hdr.size == mlen);

    int recv_fd = -1;
    assert(wl_conn_pop_fd(&rx_conn, &recv_fd) == 0);
    assert(recv_fd >= 0);

    char read_back[32] = {0};
    assert(read(recv_fd, read_back, sizeof(read_back) - 1u) == (ssize_t)strlen(marker));
    assert(strcmp(read_back, marker) == 0);
    close(recv_fd);

    wl_conn_close(&tx_conn);
    wl_conn_close(&rx_conn);
}

typedef struct tile_capture {
    uint8_t *canvas;
    uint32_t canvas_w;
    uint32_t canvas_h;
    size_t tiles_seen;
    size_t reset_tiles;
    size_t commit_tiles;
    uint32_t first_flags;
    uint32_t last_flags;
    uint32_t max_payload_len;
} tile_capture_t;

static int capture_tile_cb(void *ctx,
                           uint32_t surface_id,
                           const uint8_t *tile_payload,
                           uint32_t tile_payload_len) {
    tile_capture_t *cap = (tile_capture_t *)ctx;
    assert(surface_id == 9u);
    assert(tile_payload_len <= WLB_MAX_PAYLOAD);
    if (tile_payload_len > cap->max_payload_len) {
        cap->max_payload_len = tile_payload_len;
    }

    wlb_tile_hdr_t hdr;
    const uint8_t *px = NULL;
    uint32_t px_len = 0u;
    assert(wlb_unpack_tile_hdr(tile_payload, tile_payload_len, &hdr, &px, &px_len) == WLB_OK);
    assert(hdr.dst_x + hdr.width <= cap->canvas_w);
    assert(hdr.dst_y + hdr.height <= cap->canvas_h);
    assert(px_len == hdr.width * hdr.height * 4u);

    if (cap->tiles_seen == 0u) {
        cap->first_flags = hdr.flags;
    }
    cap->last_flags = hdr.flags;
    if (hdr.flags & WLB_TILE_RESET) {
        cap->reset_tiles++;
    }
    if (hdr.flags & WLB_TILE_COMMIT) {
        cap->commit_tiles++;
    }

    for (uint32_t r = 0u; r < hdr.height; r++) {
        memcpy(cap->canvas + ((size_t)(hdr.dst_y + r) * cap->canvas_w + hdr.dst_x) * 4u,
               px + (size_t)r * hdr.width * 4u,
               (size_t)hdr.width * 4u);
    }
    cap->tiles_seen++;
    return WLB_OK;
}

static void test_multi_strip_tile_slicing_1280x800(void) {
    const uint32_t W = 1280u;
    const uint32_t H = 800u;
    const size_t total_bytes = (size_t)W * (size_t)H * 4u;

    uint8_t *src = (uint8_t *)malloc(total_bytes);
    uint8_t *dst = (uint8_t *)calloc(1u, total_bytes);
    assert(src != NULL && dst != NULL);

    for (uint32_t y = 0u; y < H; y++) {
        for (uint32_t x = 0u; x < W; x++) {
            uint8_t *p = src + ((size_t)y * W + x) * 4u;
            p[0] = (uint8_t)(x & 0xFFu);         /* B */
            p[1] = (uint8_t)(y & 0xFFu);         /* G */
            p[2] = (uint8_t)((x ^ y) & 0xFFu);   /* R */
            p[3] = 0x00u;                        /* X (should become 0xFF for XRGB8888) */
        }
    }

    tile_capture_t cap;
    memset(&cap, 0, sizeof(cap));
    cap.canvas = dst;
    cap.canvas_w = W;
    cap.canvas_h = H;

    size_t tile_count = 0u;
    /* Pass INT32_MAX extent and negative origin to test Wayland damage clamping! */
    assert(wlb_slice_surface_tiles(9u, src, W, H, W * 4u, true /* XRGB8888 */,
                                   -50, -25, INT32_MAX, INT32_MAX, true,
                                   capture_tile_cb, &cap, &tile_count) == WLB_OK);

    /* 1280*4 = 5120 bytes/row -> 12 rows/strip -> ceil(800/12) = 67 tiles. */
    assert(tile_count == 67u);
    assert(cap.tiles_seen == 67u);
    assert(cap.max_payload_len <= WLB_MAX_PAYLOAD);
    assert(cap.reset_tiles == 1u);
    assert(cap.commit_tiles == 1u);
    assert(cap.first_flags == WLB_TILE_RESET);
    assert(cap.last_flags == WLB_TILE_COMMIT);

    /* Verify every single pixel matches source RGB and alpha was forced to 0xFF. */
    for (size_t i = 0u; i < (size_t)W * H; i++) {
        assert(dst[i * 4u + 0u] == src[i * 4u + 0u]);
        assert(dst[i * 4u + 1u] == src[i * 4u + 1u]);
        assert(dst[i * 4u + 2u] == src[i * 4u + 2u]);
        assert(dst[i * 4u + 3u] == 0xFFu);
    }

    /* Small partial damage update (single tile, no RESET, has COMMIT, preserves ARGB alpha). */
    memset(&cap, 0, sizeof(cap));
    cap.canvas = dst;
    cap.canvas_w = W;
    cap.canvas_h = H;
    src[(100u * W + 200u) * 4u + 3u] = 0x7Fu;
    assert(wlb_slice_surface_tiles(9u, src, W, H, W * 4u, false /* ARGB8888 */,
                                   200, 100, 32, 16, false,
                                   capture_tile_cb, &cap, &tile_count) == WLB_OK);
    assert(tile_count == 1u);
    assert(cap.reset_tiles == 0u);
    assert(cap.commit_tiles == 1u);
    assert(cap.last_flags == WLB_TILE_COMMIT);
    assert(dst[(100u * W + 200u) * 4u + 3u] == 0x7Fu);

    free(src);
    free(dst);
}

static int verify_wl_bridge_stdin(void) {
    static wlb_stream_t s;
    static wlb_frame_t f;
    wlb_stream_init(&s);

    uint8_t buf[4096];
    ssize_t nr = 0;
    while ((nr = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
        wlb_stream_push(&s, buf, (size_t)nr);
        while (wlb_stream_pop(&s, &f)) {
            printf("FRAME op=0x%04x sid=%u len=%u\n",
                   (unsigned)f.opcode, f.surface_id, f.payload_len);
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
    if (argc == 2 && strcmp(argv[1], "--verify-wl-bridge-stdin") == 0) {
        return verify_wl_bridge_stdin();
    }

    RUN_TEST(test_crc32_vectors);
    RUN_TEST(test_wlb_roundtrip_all_12_opcodes_and_typed_payloads);
    RUN_TEST(test_wlb_rejections);
    RUN_TEST(test_wlb_stream_resync_and_max_payload);
    RUN_TEST(test_wayland_wire_encoding_and_scm_rights);
    RUN_TEST(test_multi_strip_tile_slicing_1280x800);

    printf("ALL %d C WAYLAND-BRIDGE UNIT TESTS PASSED\n", g_tests_run);
    return 0;
}
