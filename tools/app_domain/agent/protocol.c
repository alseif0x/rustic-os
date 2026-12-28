/* SPDX-License-Identifier: Apache-2.0 */
/*
 * `APP-CTRL v1` binary framing codec (IEEE 802.3 CRC-32 + 128 KiB streaming
 * ring-buffer resyncing decoder).
 *
 * Wire layout (little-endian):
 *   [0..4]               magic = "RAPP" (0x52, 0x41, 0x50, 0x50)
 *   [4..6]               version = 1 (u16 LE)
 *   [6..8]               opcode (u16 LE)
 *   [8..12]              seq (u32 LE)
 *   [12..16]             payload_len (u32 LE, <= 65536)
 *   [16..16+payload_len] payload
 *   [16+payload_len..+4] crc32 (u32 LE, IEEE 802.3 over header + payload)
 */
#include "protocol.h"

#include <stdio.h>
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

uint32_t app_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len) {
    crc32_init_table();
    uint32_t crc = crc_state ^ 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; i++) {
        crc = g_crc32_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8u);
    }
    return crc ^ 0xFFFFFFFFu;
}

uint32_t app_crc32(const uint8_t *data, size_t len) {
    return app_crc32_update(0u, data, len);
}

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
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

/* =========================================================================
 * APP-CTRL v1 single-frame encoder & decoder
 * ========================================================================= */
int app_ctrl_encode(uint16_t opcode,
                    uint32_t seq,
                    const uint8_t *payload,
                    uint32_t payload_len,
                    uint8_t *out_buf,
                    size_t out_cap,
                    size_t *out_len) {
    if (!out_buf || !out_len) {
        return APP_ERR_INVALID_ARG;
    }
    if (payload_len > APP_CTRL_MAX_PAYLOAD) {
        return APP_ERR_PAYLOAD_TOO_LARGE;
    }
    if (payload_len > 0u && !payload) {
        return APP_ERR_INVALID_ARG;
    }
    const size_t total = (size_t)APP_CTRL_OVERHEAD + (size_t)payload_len;
    if (out_cap < total) {
        return APP_ERR_BUF_TOO_SMALL;
    }

    out_buf[0] = APP_CTRL_MAGIC_0;
    out_buf[1] = APP_CTRL_MAGIC_1;
    out_buf[2] = APP_CTRL_MAGIC_2;
    out_buf[3] = APP_CTRL_MAGIC_3;
    write_u16_le(out_buf + 4, (uint16_t)APP_CTRL_VERSION);
    write_u16_le(out_buf + 6, opcode);
    write_u32_le(out_buf + 8, seq);
    write_u32_le(out_buf + 12, payload_len);
    if (payload_len > 0u) {
        memcpy(out_buf + APP_CTRL_HEADER_LEN, payload, payload_len);
    }

    const size_t body_len = (size_t)APP_CTRL_HEADER_LEN + (size_t)payload_len;
    const uint32_t crc = app_crc32(out_buf, body_len);
    write_u32_le(out_buf + body_len, crc);

    *out_len = total;
    return APP_OK;
}

int app_ctrl_decode(const uint8_t *buf, size_t len, app_frame_t *out_frame) {
    if (!buf || !out_frame) {
        return APP_ERR_INVALID_ARG;
    }
    if (len < APP_CTRL_OVERHEAD) {
        return APP_ERR_TOO_SHORT;
    }
    if (buf[0] != APP_CTRL_MAGIC_0 || buf[1] != APP_CTRL_MAGIC_1 ||
        buf[2] != APP_CTRL_MAGIC_2 || buf[3] != APP_CTRL_MAGIC_3) {
        return APP_ERR_BAD_MAGIC;
    }
    const uint16_t version = read_u16_le(buf + 4);
    if (version != APP_CTRL_VERSION) {
        return APP_ERR_BAD_VERSION;
    }

    const uint16_t opcode = read_u16_le(buf + 6);
    const uint32_t seq = read_u32_le(buf + 8);
    const uint32_t payload_len = read_u32_le(buf + 12);
    if (payload_len > APP_CTRL_MAX_PAYLOAD) {
        return APP_ERR_PAYLOAD_TOO_LARGE;
    }

    const size_t total = (size_t)APP_CTRL_OVERHEAD + (size_t)payload_len;
    if (len < total) {
        return APP_ERR_TOO_SHORT;
    }

    const size_t body_len = (size_t)APP_CTRL_HEADER_LEN + (size_t)payload_len;
    const uint32_t expected_crc = app_crc32(buf, body_len);
    const uint32_t wire_crc = read_u32_le(buf + body_len);
    if (expected_crc != wire_crc) {
        return APP_ERR_BAD_CRC;
    }

    out_frame->opcode = opcode;
    out_frame->seq = seq;
    out_frame->payload_len = payload_len;
    if (payload_len > 0u) {
        memcpy(out_frame->payload, buf + APP_CTRL_HEADER_LEN, payload_len);
    }
    out_frame->payload[payload_len] = 0u;
    return APP_OK;
}

/* =========================================================================
 * APP-CTRL v1 streaming ring-buffer decoder (128 KiB bounded cap)
 * ========================================================================= */
void app_stream_init(app_stream_t *s) {
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
}

static inline uint8_t ring_at(const app_stream_t *s, size_t offset) {
    return s->buf[(s->head + offset) & (APP_STREAM_CAP - 1u)];
}

static void ring_copy_out(const app_stream_t *s, size_t offset, uint8_t *dst, size_t n) {
    if (n == 0u) {
        return;
    }
    const size_t start = (s->head + offset) & (APP_STREAM_CAP - 1u);
    const size_t first = APP_STREAM_CAP - start;
    if (n <= first) {
        memcpy(dst, s->buf + start, n);
    } else {
        memcpy(dst, s->buf + start, first);
        memcpy(dst + first, s->buf, n - first);
    }
}

static void ring_consume(app_stream_t *s, size_t n) {
    if (n >= s->len) {
        s->head = 0u;
        s->len = 0u;
    } else {
        s->head = (s->head + n) & (APP_STREAM_CAP - 1u);
        s->len -= n;
    }
}

void app_stream_push(app_stream_t *s, const uint8_t *data, size_t len) {
    if (!s || !data || len == 0u) {
        return;
    }
    if (len >= APP_STREAM_CAP) {
        s->bytes_dropped_overflow += s->len + (len - APP_STREAM_CAP);
        memcpy(s->buf, data + (len - APP_STREAM_CAP), APP_STREAM_CAP);
        s->head = 0u;
        s->len = APP_STREAM_CAP;
        return;
    }
    if (s->len + len > APP_STREAM_CAP) {
        const size_t drop = (s->len + len) - APP_STREAM_CAP;
        ring_consume(s, drop);
        s->bytes_dropped_overflow += drop;
    }

    const size_t tail = (s->head + s->len) & (APP_STREAM_CAP - 1u);
    const size_t first = APP_STREAM_CAP - tail;
    if (len <= first) {
        memcpy(s->buf + tail, data, len);
    } else {
        memcpy(s->buf + tail, data, first);
        memcpy(s->buf, data + first, len - first);
    }
    s->len += len;
}

int app_stream_pop(app_stream_t *s, app_frame_t *out_frame) {
    if (!s || !out_frame) {
        return 0;
    }

    while (s->len >= 4u) {
        if (ring_at(s, 0u) != APP_CTRL_MAGIC_0 ||
            ring_at(s, 1u) != APP_CTRL_MAGIC_1 ||
            ring_at(s, 2u) != APP_CTRL_MAGIC_2 ||
            ring_at(s, 3u) != APP_CTRL_MAGIC_3) {
            ring_consume(s, 1u);
            s->bytes_resynced++;
            continue;
        }

        if (s->len < APP_CTRL_HEADER_LEN) {
            return 0;
        }

        uint8_t hdr[APP_CTRL_HEADER_LEN];
        ring_copy_out(s, 0u, hdr, APP_CTRL_HEADER_LEN);

        const uint16_t version = read_u16_le(hdr + 4);
        const uint16_t opcode = read_u16_le(hdr + 6);
        const uint32_t seq = read_u32_le(hdr + 8);
        const uint32_t payload_len = read_u32_le(hdr + 12);

        if (version != APP_CTRL_VERSION || payload_len > APP_CTRL_MAX_PAYLOAD) {
            ring_consume(s, 1u);
            s->header_errors++;
            s->bytes_resynced++;
            continue;
        }

        const size_t total = (size_t)APP_CTRL_OVERHEAD + (size_t)payload_len;
        if (s->len < total) {
            return 0;
        }

        uint8_t wire_crc_bytes[4];
        ring_copy_out(s, APP_CTRL_HEADER_LEN, out_frame->payload, payload_len);
        ring_copy_out(s, (size_t)APP_CTRL_HEADER_LEN + payload_len, wire_crc_bytes, 4u);

        uint32_t calc_crc = app_crc32_update(0u, hdr, APP_CTRL_HEADER_LEN);
        if (payload_len > 0u) {
            calc_crc = app_crc32_update(calc_crc, out_frame->payload, payload_len);
        }
        const uint32_t wire_crc = read_u32_le(wire_crc_bytes);
        if (calc_crc != wire_crc) {
            ring_consume(s, 1u);
            s->crc_errors++;
            s->bytes_resynced++;
            continue;
        }

        out_frame->opcode = opcode;
        out_frame->seq = seq;
        out_frame->payload_len = payload_len;
        out_frame->payload[payload_len] = 0u;
        ring_consume(s, total);
        s->frames_decoded++;
        return 1;
    }

    /* Discard leading non-magic prefix bytes while preserving a possible partial "RAPP". */
    while (s->len > 0u && ring_at(s, 0u) != APP_CTRL_MAGIC_0) {
        ring_consume(s, 1u);
        s->bytes_resynced++;
    }
    return 0;
}

bool app_opcode_is_known(uint16_t opcode) {
    switch (opcode) {
        case APP_OP_HELLO:
        case APP_OP_READY:
        case APP_OP_LIST_APPS_REQ:
        case APP_OP_LIST_APPS_RESP:
        case APP_OP_LAUNCH_REQ:
        case APP_OP_LAUNCH_RESP:
        case APP_OP_LIST_PROCS_REQ:
        case APP_OP_LIST_PROCS_RESP:
        case APP_OP_KILL_REQ:
        case APP_OP_KILL_RESP:
        case APP_OP_CLIPBOARD_SYNC:
        case APP_OP_WINE_PREFIX_LIST_REQ:
        case APP_OP_WINE_PREFIX_LIST_RESP:
        case APP_OP_WINE_PREFIX_RESET_REQ:
        case APP_OP_WINE_PREFIX_RESET_RESP:
        case APP_OP_MAC_PREFIX_LIST_REQ:
        case APP_OP_MAC_PREFIX_LIST_RESP:
        case APP_OP_MAC_PREFIX_RESET_REQ:
        case APP_OP_MAC_PREFIX_RESET_RESP:
        case APP_OP_ANDROID_PROFILE_LIST_REQ:
        case APP_OP_ANDROID_PROFILE_LIST_RESP:
        case APP_OP_ANDROID_PROFILE_RESET_REQ:
        case APP_OP_ANDROID_PROFILE_RESET_RESP:
        case APP_OP_IOS_PREFIX_LIST_REQ:
        case APP_OP_IOS_PREFIX_LIST_RESP:
        case APP_OP_IOS_PREFIX_RESET_REQ:
        case APP_OP_IOS_PREFIX_RESET_RESP:
        case APP_OP_PING:
        case APP_OP_PONG:
        case APP_OP_SHUTDOWN_REQ:
            return true;
        default:
            return false;
    }
}

static void sanitize_kv_val(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t w = 0u;
    for (size_t i = 0u; src[i] != '\0' && w + 1u < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20u && c != 0x7Fu) {
            dst[w++] = (char)c;
        }
    }
    dst[w] = '\0';
}

int app_ctrl_parse_wine_prefix_reset_req(const char *payload,
                                         size_t len,
                                         char *out_prefix,
                                         size_t out_cap) {
    if (!out_prefix || out_cap == 0u) {
        return APP_ERR_INVALID_ARG;
    }
    out_prefix[0] = '\0';
    if (!payload || len == 0u) {
        return APP_ERR_INVALID_ARG;
    }

    bool found = false;
    size_t pos = 0u;
    while (pos < len) {
        size_t ls = pos;
        while (pos < len && payload[pos] != '\n') {
            pos++;
        }
        size_t ll = pos - ls;
        if (pos < len && payload[pos] == '\n') {
            pos++;
        }
        while (ll > 0u && payload[ls + ll - 1u] == '\r') {
            ll--;
        }
        if (ll == 0u) {
            continue;
        }
        const char *line = payload + ls;
        const char *eq = memchr(line, '=', ll);
        if (!eq) {
            continue;
        }
        size_t kl = (size_t)(eq - line);
        const char *val = eq + 1;
        size_t vl = ll - kl - 1u;
        if (kl == 6u && memcmp(line, "prefix", 6u) == 0) {
            size_t copy_n = vl < (out_cap - 1u) ? vl : (out_cap - 1u);
            if (copy_n > 0u) {
                memcpy(out_prefix, val, copy_n);
            }
            out_prefix[copy_n] = '\0';
            found = true;
            break;
        }
    }

    return found ? APP_OK : APP_ERR_INVALID_ARG;
}

size_t app_ctrl_format_wine_prefix_reset_resp(bool ok,
                                              const char *prefix,
                                              const char *error,
                                              char *out,
                                              size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    char safe_prefix[128];
    char safe_err[128];
    sanitize_kv_val(prefix, safe_prefix, sizeof(safe_prefix));
    sanitize_kv_val(ok ? "" : error, safe_err, sizeof(safe_err));

    int n = snprintf(out, cap, "status=%s\nprefix=%s\nerror=%s\n",
                     ok ? "ok" : "err",
                     safe_prefix,
                     safe_err);
    if (n <= 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

int app_ctrl_parse_mac_prefix_reset_req(const char *payload,
                                        size_t len,
                                        char *out_prefix,
                                        size_t out_cap) {
    return app_ctrl_parse_wine_prefix_reset_req(payload, len, out_prefix, out_cap);
}

size_t app_ctrl_format_mac_prefix_reset_resp(bool ok,
                                             const char *prefix,
                                             const char *error,
                                             char *out,
                                             size_t cap) {
    return app_ctrl_format_wine_prefix_reset_resp(ok, prefix, error, out, cap);
}

int app_ctrl_parse_android_profile_reset_req(const char *payload,
                                             size_t len,
                                             char *out_profile,
                                             size_t out_cap) {
    if (!out_profile || out_cap == 0u) {
        return APP_ERR_INVALID_ARG;
    }
    out_profile[0] = '\0';
    if (!payload || len == 0u) {
        return APP_ERR_INVALID_ARG;
    }

    bool found_profile = false;
    bool found_prefix = false;
    size_t pos = 0u;
    while (pos < len) {
        size_t ls = pos;
        while (pos < len && payload[pos] != '\n') {
            pos++;
        }
        size_t ll = pos - ls;
        if (pos < len && payload[pos] == '\n') {
            pos++;
        }
        while (ll > 0u && payload[ls + ll - 1u] == '\r') {
            ll--;
        }
        if (ll == 0u) {
            continue;
        }
        const char *line = payload + ls;
        const char *eq = memchr(line, '=', ll);
        if (!eq) {
            continue;
        }
        size_t kl = (size_t)(eq - line);
        const char *val = eq + 1;
        size_t vl = ll - kl - 1u;
        if (kl == 7u && memcmp(line, "profile", 7u) == 0) {
            size_t copy_n = vl < (out_cap - 1u) ? vl : (out_cap - 1u);
            if (copy_n > 0u) {
                memcpy(out_profile, val, copy_n);
            }
            out_profile[copy_n] = '\0';
            found_profile = true;
            break;
        }
        if (!found_prefix && kl == 6u && memcmp(line, "prefix", 6u) == 0) {
            size_t copy_n = vl < (out_cap - 1u) ? vl : (out_cap - 1u);
            if (copy_n > 0u) {
                memcpy(out_profile, val, copy_n);
            }
            out_profile[copy_n] = '\0';
            found_prefix = true;
        }
    }

    return (found_profile || found_prefix) ? APP_OK : APP_ERR_INVALID_ARG;
}

size_t app_ctrl_format_android_profile_reset_resp(bool ok,
                                                  const char *profile,
                                                  const char *error,
                                                  char *out,
                                                  size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    char safe_profile[128];
    char safe_err[128];
    sanitize_kv_val(profile, safe_profile, sizeof(safe_profile));
    sanitize_kv_val(ok ? "" : error, safe_err, sizeof(safe_err));

    int n = 0;
    if (!ok && safe_err[0] != '\0') {
        n = snprintf(out, cap, "ok=0\nprofile=%s\nerror=%s\n",
                     safe_profile, safe_err);
    } else {
        n = snprintf(out, cap, "ok=%d\nprofile=%s\n",
                     ok ? 1 : 0, safe_profile);
    }
    if (n <= 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

int app_ctrl_parse_ios_prefix_reset_req(const char *payload,
                                        size_t len,
                                        char *out_prefix,
                                        size_t out_cap) {
    return app_ctrl_parse_wine_prefix_reset_req(payload, len, out_prefix, out_cap);
}

size_t app_ctrl_format_ios_prefix_reset_resp(bool ok,
                                             const char *prefix,
                                             const char *error,
                                             char *out,
                                             size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    char safe_prefix[128];
    char safe_err[128];
    sanitize_kv_val(prefix, safe_prefix, sizeof(safe_prefix));
    sanitize_kv_val(ok ? "" : error, safe_err, sizeof(safe_err));

    int n = 0;
    if (!ok && safe_err[0] != '\0') {
        n = snprintf(out, cap, "ok=0\nprefix=%s\nerror=%s\n",
                     safe_prefix, safe_err);
    } else {
        n = snprintf(out, cap, "ok=%d\nprefix=%s\n",
                     ok ? 1 : 0, safe_prefix);
    }
    if (n <= 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}
