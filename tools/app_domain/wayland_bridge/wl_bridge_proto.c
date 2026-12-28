/* SPDX-License-Identifier: Apache-2.0 */
/*
 * `WL-BRIDGE v1` binary framing codec (IEEE 802.3 CRC-32, 128 KiB streaming
 * ring-buffer resyncing decoder, typed payload pack/unpack, and bounded
 * `<= 65536`-byte surface damage tile slicer).
 */
#include "wl_bridge_proto.h"

#include <string.h>

/* =========================================================================
 * IEEE 802.3 CRC-32 (reflected polynomial 0xEDB88320, identical to zlib.crc32)
 * ========================================================================= */
static uint32_t g_crc32_table[256];
static bool g_crc32_ready = false;

static void crc32_init_table(void) {
    if (g_crc32_ready) {
        return;
    }
    for (uint32_t i = 0u; i < 256u; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) {
            if (c & 1u) {
                c = 0xEDB88320u ^ (c >> 1u);
            } else {
                c >>= 1u;
            }
        }
        g_crc32_table[i] = c;
    }
    g_crc32_ready = true;
}

uint32_t wlb_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len) {
    crc32_init_table();
    uint32_t crc = crc_state ^ 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; i++) {
        crc = g_crc32_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8u);
    }
    return crc ^ 0xFFFFFFFFu;
}

uint32_t wlb_crc32(const uint8_t *data, size_t len) {
    return wlb_crc32_update(0u, data, len);
}

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static int32_t read_i32_le(const uint8_t *p) {
    uint32_t u = read_u32_le(p);
    int32_t v = 0;
    memcpy(&v, &u, sizeof(v));
    return v;
}

static void write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void write_i32_le(uint8_t *p, int32_t v) {
    uint32_t u = 0u;
    memcpy(&u, &v, sizeof(u));
    write_u32_le(p, u);
}

/* =========================================================================
 * WL-BRIDGE v1 single-frame encoder & decoder
 * ========================================================================= */
int wlb_encode(uint16_t opcode,
               uint32_t surface_id,
               const uint8_t *payload,
               uint32_t payload_len,
               uint8_t *out_buf,
               size_t out_cap,
               size_t *out_len) {
    if (!out_buf || !out_len) {
        return WLB_ERR_INVALID_ARG;
    }
    if (payload_len > WLB_MAX_PAYLOAD) {
        return WLB_ERR_PAYLOAD_TOO_LARGE;
    }
    if (payload_len > 0u && !payload) {
        return WLB_ERR_INVALID_ARG;
    }
    const size_t total = (size_t)WLB_OVERHEAD + (size_t)payload_len;
    if (out_cap < total) {
        return WLB_ERR_BUF_TOO_SMALL;
    }

    out_buf[0] = WLB_MAGIC_0;
    out_buf[1] = WLB_MAGIC_1;
    out_buf[2] = WLB_MAGIC_2;
    out_buf[3] = WLB_MAGIC_3;
    write_u16_le(out_buf + 4, (uint16_t)WLB_VERSION);
    write_u16_le(out_buf + 6, opcode);
    write_u32_le(out_buf + 8, surface_id);
    write_u32_le(out_buf + 12, payload_len);
    if (payload_len > 0u) {
        memcpy(out_buf + WLB_HEADER_LEN, payload, payload_len);
    }

    const size_t body_len = (size_t)WLB_HEADER_LEN + (size_t)payload_len;
    const uint32_t crc = wlb_crc32(out_buf, body_len);
    write_u32_le(out_buf + body_len, crc);

    *out_len = total;
    return WLB_OK;
}

int wlb_decode(const uint8_t *buf, size_t len, wlb_frame_t *out_frame) {
    if (!buf || !out_frame) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < WLB_OVERHEAD) {
        return WLB_ERR_TOO_SHORT;
    }
    if (buf[0] != WLB_MAGIC_0 || buf[1] != WLB_MAGIC_1 ||
        buf[2] != WLB_MAGIC_2 || buf[3] != WLB_MAGIC_3) {
        return WLB_ERR_BAD_MAGIC;
    }
    const uint16_t version = read_u16_le(buf + 4);
    if (version != WLB_VERSION) {
        return WLB_ERR_BAD_VERSION;
    }

    const uint16_t opcode = read_u16_le(buf + 6);
    const uint32_t surface_id = read_u32_le(buf + 8);
    const uint32_t payload_len = read_u32_le(buf + 12);
    if (payload_len > WLB_MAX_PAYLOAD) {
        return WLB_ERR_PAYLOAD_TOO_LARGE;
    }

    const size_t total = (size_t)WLB_OVERHEAD + (size_t)payload_len;
    if (len < total) {
        return WLB_ERR_TOO_SHORT;
    }

    const size_t body_len = (size_t)WLB_HEADER_LEN + (size_t)payload_len;
    const uint32_t expected_crc = wlb_crc32(buf, body_len);
    const uint32_t wire_crc = read_u32_le(buf + body_len);
    if (expected_crc != wire_crc) {
        return WLB_ERR_BAD_CRC;
    }

    out_frame->opcode = opcode;
    out_frame->surface_id = surface_id;
    out_frame->payload_len = payload_len;
    if (payload_len > 0u) {
        memcpy(out_frame->payload, buf + WLB_HEADER_LEN, payload_len);
    }
    out_frame->payload[payload_len] = 0u;
    return WLB_OK;
}

/* =========================================================================
 * WL-BRIDGE v1 streaming ring-buffer decoder (128 KiB bounded cap)
 * ========================================================================= */
void wlb_stream_init(wlb_stream_t *s) {
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
}

static inline uint8_t ring_at(const wlb_stream_t *s, size_t offset) {
    return s->buf[(s->head + offset) & (WLB_STREAM_CAP - 1u)];
}

static void ring_copy_out(const wlb_stream_t *s, size_t offset, uint8_t *dst, size_t n) {
    if (n == 0u) {
        return;
    }
    const size_t start = (s->head + offset) & (WLB_STREAM_CAP - 1u);
    const size_t first = WLB_STREAM_CAP - start;
    if (n <= first) {
        memcpy(dst, s->buf + start, n);
    } else {
        memcpy(dst, s->buf + start, first);
        memcpy(dst + first, s->buf, n - first);
    }
}

static void ring_consume(wlb_stream_t *s, size_t n) {
    if (n >= s->len) {
        s->head = 0u;
        s->len = 0u;
    } else {
        s->head = (s->head + n) & (WLB_STREAM_CAP - 1u);
        s->len -= n;
    }
}

void wlb_stream_push(wlb_stream_t *s, const uint8_t *data, size_t len) {
    if (!s || !data || len == 0u) {
        return;
    }
    if (len >= WLB_STREAM_CAP) {
        s->bytes_dropped_overflow += s->len + (len - WLB_STREAM_CAP);
        memcpy(s->buf, data + (len - WLB_STREAM_CAP), WLB_STREAM_CAP);
        s->head = 0u;
        s->len = WLB_STREAM_CAP;
        return;
    }
    if (s->len + len > WLB_STREAM_CAP) {
        const size_t drop = (s->len + len) - WLB_STREAM_CAP;
        ring_consume(s, drop);
        s->bytes_dropped_overflow += drop;
    }

    const size_t tail = (s->head + s->len) & (WLB_STREAM_CAP - 1u);
    const size_t first = WLB_STREAM_CAP - tail;
    if (len <= first) {
        memcpy(s->buf + tail, data, len);
    } else {
        memcpy(s->buf + tail, data, first);
        memcpy(s->buf, data + first, len - first);
    }
    s->len += len;
}

int wlb_stream_pop(wlb_stream_t *s, wlb_frame_t *out_frame) {
    if (!s || !out_frame) {
        return 0;
    }

    while (s->len >= 4u) {
        if (ring_at(s, 0u) != WLB_MAGIC_0 ||
            ring_at(s, 1u) != WLB_MAGIC_1 ||
            ring_at(s, 2u) != WLB_MAGIC_2 ||
            ring_at(s, 3u) != WLB_MAGIC_3) {
            ring_consume(s, 1u);
            s->bytes_resynced++;
            continue;
        }

        if (s->len < WLB_HEADER_LEN) {
            return 0;
        }

        uint8_t hdr[WLB_HEADER_LEN];
        ring_copy_out(s, 0u, hdr, WLB_HEADER_LEN);

        const uint16_t version = read_u16_le(hdr + 4);
        const uint16_t opcode = read_u16_le(hdr + 6);
        const uint32_t surface_id = read_u32_le(hdr + 8);
        const uint32_t payload_len = read_u32_le(hdr + 12);

        if (version != WLB_VERSION || payload_len > WLB_MAX_PAYLOAD) {
            ring_consume(s, 1u);
            s->header_errors++;
            s->bytes_resynced++;
            continue;
        }

        const size_t total = (size_t)WLB_OVERHEAD + (size_t)payload_len;
        if (s->len < total) {
            return 0;
        }

        uint8_t wire_crc_bytes[4];
        ring_copy_out(s, WLB_HEADER_LEN, out_frame->payload, payload_len);
        ring_copy_out(s, (size_t)WLB_HEADER_LEN + payload_len, wire_crc_bytes, 4u);

        uint32_t calc_crc = wlb_crc32_update(0u, hdr, WLB_HEADER_LEN);
        if (payload_len > 0u) {
            calc_crc = wlb_crc32_update(calc_crc, out_frame->payload, payload_len);
        }
        const uint32_t wire_crc = read_u32_le(wire_crc_bytes);
        if (calc_crc != wire_crc) {
            ring_consume(s, 1u);
            s->crc_errors++;
            s->bytes_resynced++;
            continue;
        }

        out_frame->opcode = opcode;
        out_frame->surface_id = surface_id;
        out_frame->payload_len = payload_len;
        out_frame->payload[payload_len] = 0u;
        ring_consume(s, total);
        s->frames_decoded++;
        return 1;
    }

    while (s->len > 0u && ring_at(s, 0u) != WLB_MAGIC_0) {
        ring_consume(s, 1u);
        s->bytes_resynced++;
    }
    return 0;
}

/* =========================================================================
 * Typed payload pack / unpack helpers
 * ========================================================================= */
int wlb_pack_surface_create(uint32_t width,
                            uint32_t height,
                            const char *title,
                            const char *app_id,
                            uint8_t *out,
                            size_t cap,
                            uint32_t *out_len) {
    if (!out || !out_len) {
        return WLB_ERR_INVALID_ARG;
    }
    const size_t tlen = title ? strlen(title) : 0u;
    const size_t alen = app_id ? strlen(app_id) : 0u;
    if (tlen > 0xFFFFu || alen > 0xFFFFu) {
        return WLB_ERR_PAYLOAD_TOO_LARGE;
    }
    const size_t total = 12u + tlen + alen;
    if (total > WLB_MAX_PAYLOAD) {
        return WLB_ERR_PAYLOAD_TOO_LARGE;
    }
    if (cap < total) {
        return WLB_ERR_BUF_TOO_SMALL;
    }
    write_u32_le(out + 0, width);
    write_u32_le(out + 4, height);
    write_u16_le(out + 8, (uint16_t)tlen);
    write_u16_le(out + 10, (uint16_t)alen);
    if (tlen > 0u) {
        memcpy(out + 12, title, tlen);
    }
    if (alen > 0u) {
        memcpy(out + 12 + tlen, app_id, alen);
    }
    *out_len = (uint32_t)total;
    return WLB_OK;
}

int wlb_unpack_surface_create(const uint8_t *payload,
                              uint32_t len,
                              wlb_surface_create_t *out) {
    if (!payload || !out) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < 12u) {
        return WLB_ERR_TOO_SHORT;
    }
    memset(out, 0, sizeof(*out));
    out->width = read_u32_le(payload + 0);
    out->height = read_u32_le(payload + 4);
    const uint16_t tlen = read_u16_le(payload + 8);
    const uint16_t alen = read_u16_le(payload + 10);
    if (12u + (uint32_t)tlen + (uint32_t)alen > len) {
        return WLB_ERR_TOO_SHORT;
    }
    const size_t take_t = tlen < sizeof(out->title) - 1u ? tlen : sizeof(out->title) - 1u;
    const size_t take_a = alen < sizeof(out->app_id) - 1u ? alen : sizeof(out->app_id) - 1u;
    if (take_t > 0u) {
        memcpy(out->title, payload + 12, take_t);
    }
    out->title[take_t] = '\0';
    if (take_a > 0u) {
        memcpy(out->app_id, payload + 12 + tlen, take_a);
    }
    out->app_id[take_a] = '\0';
    return WLB_OK;
}

int wlb_pack_surface_meta(const char *title,
                          const char *app_id,
                          uint8_t *out,
                          size_t cap,
                          uint32_t *out_len) {
    if (!out || !out_len) {
        return WLB_ERR_INVALID_ARG;
    }
    const size_t tlen = title ? strlen(title) : 0u;
    const size_t alen = app_id ? strlen(app_id) : 0u;
    if (tlen > 0xFFFFu || alen > 0xFFFFu) {
        return WLB_ERR_PAYLOAD_TOO_LARGE;
    }
    const size_t total = 4u + tlen + alen;
    if (total > WLB_MAX_PAYLOAD) {
        return WLB_ERR_PAYLOAD_TOO_LARGE;
    }
    if (cap < total) {
        return WLB_ERR_BUF_TOO_SMALL;
    }
    write_u16_le(out + 0, (uint16_t)tlen);
    write_u16_le(out + 2, (uint16_t)alen);
    if (tlen > 0u) {
        memcpy(out + 4, title, tlen);
    }
    if (alen > 0u) {
        memcpy(out + 4 + tlen, app_id, alen);
    }
    *out_len = (uint32_t)total;
    return WLB_OK;
}

int wlb_unpack_surface_meta(const uint8_t *payload,
                            uint32_t len,
                            wlb_surface_meta_t *out) {
    if (!payload || !out) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < 4u) {
        return WLB_ERR_TOO_SHORT;
    }
    memset(out, 0, sizeof(*out));
    const uint16_t tlen = read_u16_le(payload + 0);
    const uint16_t alen = read_u16_le(payload + 2);
    if (4u + (uint32_t)tlen + (uint32_t)alen > len) {
        return WLB_ERR_TOO_SHORT;
    }
    const size_t take_t = tlen < sizeof(out->title) - 1u ? tlen : sizeof(out->title) - 1u;
    const size_t take_a = alen < sizeof(out->app_id) - 1u ? alen : sizeof(out->app_id) - 1u;
    if (take_t > 0u) {
        memcpy(out->title, payload + 4, take_t);
    }
    out->title[take_t] = '\0';
    if (take_a > 0u) {
        memcpy(out->app_id, payload + 4 + tlen, take_a);
    }
    out->app_id[take_a] = '\0';
    return WLB_OK;
}

int wlb_unpack_tile_hdr(const uint8_t *payload,
                        uint32_t len,
                        wlb_tile_hdr_t *out,
                        const uint8_t **out_pixels,
                        uint32_t *out_pixels_len) {
    if (!payload || !out) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < WLB_TILE_HEADER_LEN) {
        return WLB_ERR_TOO_SHORT;
    }
    out->dst_x = read_u32_le(payload + 0);
    out->dst_y = read_u32_le(payload + 4);
    out->width = read_u32_le(payload + 8);
    out->height = read_u32_le(payload + 12);
    out->flags = read_u32_le(payload + 16);

    const uint64_t expected_px = (uint64_t)out->width * (uint64_t)out->height * 4ull;
    if (expected_px > (uint64_t)WLB_TILE_MAX_PIXEL_BYTES ||
        (uint64_t)WLB_TILE_HEADER_LEN + expected_px != (uint64_t)len) {
        return WLB_ERR_INVALID_ARG;
    }
    if (out_pixels) {
        *out_pixels = payload + WLB_TILE_HEADER_LEN;
    }
    if (out_pixels_len) {
        *out_pixels_len = (uint32_t)expected_px;
    }
    return WLB_OK;
}

int wlb_pack_configure(uint32_t width,
                       uint32_t height,
                       uint32_t flags,
                       uint8_t *out,
                       size_t cap,
                       uint32_t *out_len) {
    if (!out || !out_len) {
        return WLB_ERR_INVALID_ARG;
    }
    if (cap < 12u) {
        return WLB_ERR_BUF_TOO_SMALL;
    }
    write_u32_le(out + 0, width);
    write_u32_le(out + 4, height);
    write_u32_le(out + 8, flags);
    *out_len = 12u;
    return WLB_OK;
}

int wlb_unpack_configure(const uint8_t *payload,
                         uint32_t len,
                         wlb_configure_t *out) {
    if (!payload || !out) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < 12u) {
        return WLB_ERR_TOO_SHORT;
    }
    out->width = read_u32_le(payload + 0);
    out->height = read_u32_le(payload + 4);
    out->flags = read_u32_le(payload + 8);
    return WLB_OK;
}

int wlb_pack_pointer(const wlb_pointer_event_t *ev,
                     uint8_t *out,
                     size_t cap,
                     uint32_t *out_len) {
    if (!ev || !out || !out_len) {
        return WLB_ERR_INVALID_ARG;
    }
    if (cap < 24u) {
        return WLB_ERR_BUF_TOO_SMALL;
    }
    write_u32_le(out + 0, ev->kind);
    write_i32_le(out + 4, ev->x);
    write_i32_le(out + 8, ev->y);
    write_u32_le(out + 12, ev->button);
    write_u32_le(out + 16, ev->state);
    write_i32_le(out + 20, ev->axis_v);
    *out_len = 24u;
    return WLB_OK;
}

int wlb_unpack_pointer(const uint8_t *payload,
                       uint32_t len,
                       wlb_pointer_event_t *out) {
    if (!payload || !out) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < 24u) {
        return WLB_ERR_TOO_SHORT;
    }
    out->kind = read_u32_le(payload + 0);
    out->x = read_i32_le(payload + 4);
    out->y = read_i32_le(payload + 8);
    out->button = read_u32_le(payload + 12);
    out->state = read_u32_le(payload + 16);
    out->axis_v = read_i32_le(payload + 20);
    return WLB_OK;
}

int wlb_pack_key(const wlb_key_event_t *ev,
                 uint8_t *out,
                 size_t cap,
                 uint32_t *out_len) {
    if (!ev || !out || !out_len) {
        return WLB_ERR_INVALID_ARG;
    }
    if (cap < 16u) {
        return WLB_ERR_BUF_TOO_SMALL;
    }
    write_u32_le(out + 0, ev->linux_keycode);
    write_u32_le(out + 4, ev->state);
    write_u32_le(out + 8, ev->mods_depressed);
    write_u32_le(out + 12, ev->utf8_codepoint);
    *out_len = 16u;
    return WLB_OK;
}

int wlb_unpack_key(const uint8_t *payload,
                   uint32_t len,
                   wlb_key_event_t *out) {
    if (!payload || !out) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < 16u) {
        return WLB_ERR_TOO_SHORT;
    }
    out->linux_keycode = read_u32_le(payload + 0);
    out->state = read_u32_le(payload + 4);
    out->mods_depressed = read_u32_le(payload + 8);
    out->utf8_codepoint = read_u32_le(payload + 12);
    return WLB_OK;
}

int wlb_pack_frame_done(uint32_t timestamp_ms,
                        uint8_t *out,
                        size_t cap,
                        uint32_t *out_len) {
    if (!out || !out_len) {
        return WLB_ERR_INVALID_ARG;
    }
    if (cap < 4u) {
        return WLB_ERR_BUF_TOO_SMALL;
    }
    write_u32_le(out + 0, timestamp_ms);
    *out_len = 4u;
    return WLB_OK;
}

int wlb_unpack_frame_done(const uint8_t *payload,
                          uint32_t len,
                          uint32_t *out_timestamp_ms) {
    if (!payload || !out_timestamp_ms) {
        return WLB_ERR_INVALID_ARG;
    }
    if (len < 4u) {
        return WLB_ERR_TOO_SHORT;
    }
    *out_timestamp_ms = read_u32_le(payload + 0);
    return WLB_OK;
}

/* =========================================================================
 * Bounded (<= 65536-byte) dirty-rect tile slicer
 * ========================================================================= */
int wlb_slice_surface_tiles(uint32_t surface_id,
                            const uint8_t *src_pixels,
                            uint32_t buf_w,
                            uint32_t buf_h,
                            uint32_t stride,
                            bool force_opaque_alpha,
                            int32_t dmg_x,
                            int32_t dmg_y,
                            int32_t dmg_w,
                            int32_t dmg_h,
                            bool reset_surface,
                            wlb_tile_emit_fn emit_fn,
                            void *emit_ctx,
                            size_t *out_tile_count) {
    if (out_tile_count) {
        *out_tile_count = 0u;
    }
    if (!src_pixels || !emit_fn || buf_w == 0u || buf_h == 0u) {
        return WLB_ERR_INVALID_ARG;
    }
    if ((uint64_t)stride < (uint64_t)buf_w * 4ull) {
        return WLB_ERR_INVALID_ARG;
    }
    if (dmg_w <= 0 || dmg_h <= 0) {
        return WLB_OK;
    }

    int64_t x0 = (int64_t)dmg_x;
    int64_t y0 = (int64_t)dmg_y;
    int64_t x1 = x0 + (int64_t)dmg_w;
    int64_t y1 = y0 + (int64_t)dmg_h;

    if (x0 < 0) {
        x0 = 0;
    }
    if (y0 < 0) {
        y0 = 0;
    }
    if (x1 > (int64_t)buf_w) {
        x1 = (int64_t)buf_w;
    }
    if (y1 > (int64_t)buf_h) {
        y1 = (int64_t)buf_h;
    }
    if (x0 >= x1 || y0 >= y1) {
        return WLB_OK;
    }

    const uint32_t rx = (uint32_t)x0;
    const uint32_t ry = (uint32_t)y0;
    const uint32_t rw = (uint32_t)(x1 - x0);
    const uint32_t rh = (uint32_t)(y1 - y0);

    const uint32_t max_chunk_w = WLB_TILE_MAX_PIXEL_BYTES / 4u;
    static uint8_t tile_buf[WLB_MAX_PAYLOAD];
    size_t count = 0u;

    for (uint32_t cx = 0u; cx < rw;) {
        const uint32_t tw = (rw - cx > max_chunk_w) ? max_chunk_w : (rw - cx);
        const uint32_t row_bytes = tw * 4u;
        uint32_t strip_h = WLB_TILE_MAX_PIXEL_BYTES / row_bytes;
        if (strip_h == 0u) {
            strip_h = 1u;
        }
        const bool last_col = (cx + tw >= rw);

        for (uint32_t cy = 0u; cy < rh;) {
            const uint32_t th = (rh - cy > strip_h) ? strip_h : (rh - cy);
            const bool is_first = (count == 0u);
            const bool is_last = (last_col && (cy + th >= rh));

            uint32_t flags = 0u;
            if (is_first && reset_surface) {
                flags |= WLB_TILE_RESET;
            }
            if (is_last) {
                flags |= WLB_TILE_COMMIT;
            }

            const uint32_t dst_x = rx + cx;
            const uint32_t dst_y = ry + cy;
            write_u32_le(tile_buf + 0, dst_x);
            write_u32_le(tile_buf + 4, dst_y);
            write_u32_le(tile_buf + 8, tw);
            write_u32_le(tile_buf + 12, th);
            write_u32_le(tile_buf + 16, flags);

            uint8_t *dst = tile_buf + WLB_TILE_HEADER_LEN;
            for (uint32_t row = 0u; row < th; row++) {
                const uint8_t *src_row =
                    src_pixels + (size_t)(dst_y + row) * (size_t)stride + (size_t)dst_x * 4u;
                memcpy(dst, src_row, row_bytes);
                if (force_opaque_alpha) {
                    for (uint32_t px = 0u; px < tw; px++) {
                        dst[px * 4u + 3u] = 0xFFu;
                    }
                }
                dst += row_bytes;
            }

            const uint32_t payload_len = WLB_TILE_HEADER_LEN + row_bytes * th;
            int rc = emit_fn(emit_ctx, surface_id, tile_buf, payload_len);
            if (rc != WLB_OK) {
                if (out_tile_count) {
                    *out_tile_count = count;
                }
                return rc;
            }

            count++;
            cy += th;
        }
        cx += tw;
    }

    if (out_tile_count) {
        *out_tile_count = count;
    }
    return WLB_OK;
}
