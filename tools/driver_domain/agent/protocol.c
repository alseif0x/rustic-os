/* SPDX-License-Identifier: Apache-2.0 */
/*
 * DD-CTRL v1 binary framing codec (IEEE 802.3 CRC-32 + streaming ring-buffer
 * resyncing decoder) and `"RDRV"` v1 (`0x88B5`) Ethernet II control codec.
 */
#include "protocol.h"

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
    for (uint32_t i = 0; i < 256u; i++) {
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

uint32_t dd_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len) {
    crc32_init_table();
    uint32_t crc = crc_state ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = g_crc32_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8u);
    }
    return crc ^ 0xFFFFFFFFu;
}

uint32_t dd_crc32(const uint8_t *data, size_t len) {
    return dd_crc32_update(0u, data, len);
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

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8u) | (uint16_t)p[1]);
}

static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8u) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

/* =========================================================================
 * DD-CTRL v1 single-frame encoder & decoder
 * ========================================================================= */
int dd_ctrl_encode(uint16_t opcode,
                   uint32_t seq,
                   const uint8_t *payload,
                   uint32_t payload_len,
                   uint8_t *out_buf,
                   size_t out_cap,
                   size_t *out_len) {
    if (!out_buf || !out_len) {
        return DD_ERR_INVALID_ARG;
    }
    if (payload_len > DD_CTRL_MAX_PAYLOAD) {
        return DD_ERR_PAYLOAD_TOO_LARGE;
    }
    if (payload_len > 0u && !payload) {
        return DD_ERR_INVALID_ARG;
    }
    const size_t total = (size_t)DD_CTRL_OVERHEAD + (size_t)payload_len;
    if (out_cap < total) {
        return DD_ERR_BUF_TOO_SMALL;
    }

    out_buf[0] = DD_CTRL_MAGIC_0;
    out_buf[1] = DD_CTRL_MAGIC_1;
    out_buf[2] = DD_CTRL_MAGIC_2;
    out_buf[3] = DD_CTRL_MAGIC_3;
    out_buf[4] = DD_CTRL_VERSION;
    out_buf[5] = DD_CTRL_FLAGS_NONE;
    write_u16_le(out_buf + 6, opcode);
    write_u32_le(out_buf + 8, seq);
    write_u32_le(out_buf + 12, payload_len);
    if (payload_len > 0u) {
        memcpy(out_buf + DD_CTRL_HEADER_LEN, payload, payload_len);
    }

    const size_t body_len = (size_t)DD_CTRL_HEADER_LEN + (size_t)payload_len;
    const uint32_t crc = dd_crc32(out_buf, body_len);
    write_u32_le(out_buf + body_len, crc);

    *out_len = total;
    return DD_OK;
}

int dd_ctrl_decode(const uint8_t *buf, size_t len, dd_frame_t *out_frame) {
    if (!buf || !out_frame) {
        return DD_ERR_INVALID_ARG;
    }
    if (len < DD_CTRL_OVERHEAD) {
        return DD_ERR_TOO_SHORT;
    }
    if (buf[0] != DD_CTRL_MAGIC_0 || buf[1] != DD_CTRL_MAGIC_1 ||
        buf[2] != DD_CTRL_MAGIC_2 || buf[3] != DD_CTRL_MAGIC_3) {
        return DD_ERR_BAD_MAGIC;
    }
    if (buf[4] != DD_CTRL_VERSION) {
        return DD_ERR_BAD_VERSION;
    }
    if (buf[5] != DD_CTRL_FLAGS_NONE) {
        return DD_ERR_BAD_FLAGS;
    }

    const uint16_t opcode = read_u16_le(buf + 6);
    const uint32_t seq = read_u32_le(buf + 8);
    const uint32_t payload_len = read_u32_le(buf + 12);
    if (payload_len > DD_CTRL_MAX_PAYLOAD) {
        return DD_ERR_PAYLOAD_TOO_LARGE;
    }

    const size_t total = (size_t)DD_CTRL_OVERHEAD + (size_t)payload_len;
    if (len < total) {
        return DD_ERR_TOO_SHORT;
    }

    const size_t body_len = (size_t)DD_CTRL_HEADER_LEN + (size_t)payload_len;
    const uint32_t expected_crc = dd_crc32(buf, body_len);
    const uint32_t wire_crc = read_u32_le(buf + body_len);
    if (expected_crc != wire_crc) {
        return DD_ERR_BAD_CRC;
    }

    out_frame->opcode = opcode;
    out_frame->seq = seq;
    out_frame->payload_len = payload_len;
    if (payload_len > 0u) {
        memcpy(out_frame->payload, buf + DD_CTRL_HEADER_LEN, payload_len);
    }
    out_frame->payload[payload_len] = 0u;
    return DD_OK;
}

/* =========================================================================
 * DD-CTRL v1 streaming ring-buffer decoder (32 KiB bounded cap)
 * ========================================================================= */
void dd_stream_init(dd_stream_t *s) {
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
}

static inline uint8_t ring_at(const dd_stream_t *s, size_t offset) {
    return s->buf[(s->head + offset) & (DD_STREAM_CAP - 1u)];
}

static void ring_copy_out(const dd_stream_t *s, size_t offset, uint8_t *dst, size_t n) {
    if (n == 0u) {
        return;
    }
    const size_t start = (s->head + offset) & (DD_STREAM_CAP - 1u);
    const size_t first = DD_STREAM_CAP - start;
    if (n <= first) {
        memcpy(dst, s->buf + start, n);
    } else {
        memcpy(dst, s->buf + start, first);
        memcpy(dst + first, s->buf, n - first);
    }
}

static void ring_consume(dd_stream_t *s, size_t n) {
    if (n >= s->len) {
        s->head = 0u;
        s->len = 0u;
    } else {
        s->head = (s->head + n) & (DD_STREAM_CAP - 1u);
        s->len -= n;
    }
}

void dd_stream_push(dd_stream_t *s, const uint8_t *data, size_t len) {
    if (!s || !data || len == 0u) {
        return;
    }
    if (len >= DD_STREAM_CAP) {
        s->bytes_dropped_overflow += s->len + (len - DD_STREAM_CAP);
        memcpy(s->buf, data + (len - DD_STREAM_CAP), DD_STREAM_CAP);
        s->head = 0u;
        s->len = DD_STREAM_CAP;
        return;
    }
    if (s->len + len > DD_STREAM_CAP) {
        const size_t drop = (s->len + len) - DD_STREAM_CAP;
        ring_consume(s, drop);
        s->bytes_dropped_overflow += drop;
    }

    const size_t tail = (s->head + s->len) & (DD_STREAM_CAP - 1u);
    const size_t first = DD_STREAM_CAP - tail;
    if (len <= first) {
        memcpy(s->buf + tail, data, len);
    } else {
        memcpy(s->buf + tail, data, first);
        memcpy(s->buf, data + first, len - first);
    }
    s->len += len;
}

int dd_stream_pop(dd_stream_t *s, dd_frame_t *out_frame) {
    if (!s || !out_frame) {
        return 0;
    }

    while (s->len >= 4u) {
        if (ring_at(s, 0u) != DD_CTRL_MAGIC_0 ||
            ring_at(s, 1u) != DD_CTRL_MAGIC_1 ||
            ring_at(s, 2u) != DD_CTRL_MAGIC_2 ||
            ring_at(s, 3u) != DD_CTRL_MAGIC_3) {
            ring_consume(s, 1u);
            s->bytes_resynced++;
            continue;
        }

        if (s->len < DD_CTRL_HEADER_LEN) {
            return 0;
        }

        uint8_t hdr[DD_CTRL_HEADER_LEN];
        ring_copy_out(s, 0u, hdr, DD_CTRL_HEADER_LEN);

        const uint8_t version = hdr[4];
        const uint8_t flags = hdr[5];
        const uint16_t opcode = read_u16_le(hdr + 6);
        const uint32_t seq = read_u32_le(hdr + 8);
        const uint32_t payload_len = read_u32_le(hdr + 12);

        if (version != DD_CTRL_VERSION || flags != DD_CTRL_FLAGS_NONE ||
            payload_len > DD_CTRL_MAX_PAYLOAD) {
            ring_consume(s, 1u);
            s->header_errors++;
            s->bytes_resynced++;
            continue;
        }

        const size_t total = (size_t)DD_CTRL_OVERHEAD + (size_t)payload_len;
        if (s->len < total) {
            return 0;
        }

        uint8_t wire_crc_bytes[4];
        ring_copy_out(s, DD_CTRL_HEADER_LEN, out_frame->payload, payload_len);
        ring_copy_out(s, (size_t)DD_CTRL_HEADER_LEN + payload_len, wire_crc_bytes, 4u);

        uint32_t calc_crc = dd_crc32_update(0u, hdr, DD_CTRL_HEADER_LEN);
        if (payload_len > 0u) {
            calc_crc = dd_crc32_update(calc_crc, out_frame->payload, payload_len);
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

    /* Discard leading non-magic prefix bytes while preserving a possible partial "RDDC". */
    while (s->len > 0u && ring_at(s, 0u) != DD_CTRL_MAGIC_0) {
        ring_consume(s, 1u);
        s->bytes_resynced++;
    }
    return 0;
}

/* =========================================================================
 * "RDRV" v1 (0x88B5) Ethernet II control-plane codec
 * ========================================================================= */
bool rdrv_is_control_frame(const uint8_t *frame, size_t len) {
    if (!frame || len < ETH_HDR_LEN + 4u) {
        return false;
    }
    return read_u16_be(frame + 12) == RDRV_ETHERTYPE &&
           frame[14] == 'R' && frame[15] == 'D' &&
           frame[16] == 'R' && frame[17] == 'V';
}

int rdrv_encode(const uint8_t src_mac[6],
                const uint8_t dst_mac[6],
                uint8_t kind,
                const uint8_t *payload,
                uint16_t payload_len,
                uint8_t *out_buf,
                size_t out_cap,
                size_t *out_len) {
    if (!src_mac || !dst_mac || !out_buf || !out_len) {
        return DD_ERR_INVALID_ARG;
    }
    if (kind < RDRV_KIND_WIFI_SCAN_REQ || kind > RDRV_KIND_BT_DISCONNECT_REQ) {
        return DD_ERR_INVALID_ARG;
    }
    if (payload_len > RDRV_MAX_PAYLOAD) {
        return DD_ERR_PAYLOAD_TOO_LARGE;
    }
    if (payload_len > 0u && !payload) {
        return DD_ERR_INVALID_ARG;
    }
    const size_t total = (size_t)RDRV_HDR_LEN + (size_t)payload_len;
    if (out_cap < total) {
        return DD_ERR_BUF_TOO_SMALL;
    }

    memcpy(out_buf, dst_mac, 6u);
    memcpy(out_buf + 6, src_mac, 6u);
    write_u16_be(out_buf + 12, RDRV_ETHERTYPE);
    out_buf[14] = 'R';
    out_buf[15] = 'D';
    out_buf[16] = 'R';
    out_buf[17] = 'V';
    out_buf[18] = RDRV_VERSION;
    out_buf[19] = kind;
    write_u16_be(out_buf + 20, payload_len);
    if (payload_len > 0u) {
        memcpy(out_buf + RDRV_HDR_LEN, payload, payload_len);
    }
    *out_len = total;
    return DD_OK;
}

int rdrv_decode(const uint8_t *frame, size_t len, rdrv_msg_t *out_msg) {
    if (!frame || !out_msg) {
        return DD_ERR_INVALID_ARG;
    }
    if (len < RDRV_HDR_LEN) {
        return DD_ERR_TOO_SHORT;
    }
    if (!rdrv_is_control_frame(frame, len)) {
        return DD_ERR_BAD_MAGIC;
    }
    if (frame[18] != RDRV_VERSION) {
        return DD_ERR_BAD_VERSION;
    }
    const uint8_t kind = frame[19];
    if (kind < RDRV_KIND_WIFI_SCAN_REQ || kind > RDRV_KIND_BT_DISCONNECT_REQ) {
        return DD_ERR_INVALID_ARG;
    }
    const uint16_t plen = read_u16_be(frame + 20);
    if (plen > RDRV_MAX_PAYLOAD) {
        return DD_ERR_PAYLOAD_TOO_LARGE;
    }
    if (len < (size_t)RDRV_HDR_LEN + (size_t)plen) {
        return DD_ERR_TOO_SHORT;
    }

    /* Enforce kind-specific invariants matching `apps/driver-vm-srv/src/dataplane.rs`. */
    const uint8_t *p = frame + RDRV_HDR_LEN;
    switch (kind) {
        case RDRV_KIND_WIFI_SCAN_REQ:
        case RDRV_KIND_WIFI_DISCONNECT_REQ:
        case RDRV_KIND_BT_SCAN_REQ:
            if (plen != 0u) {
                return DD_ERR_INVALID_ARG;
            }
            break;
        case RDRV_KIND_WIFI_CONNECT_REQ:
            if (plen < 1u) {
                return DD_ERR_TOO_SHORT;
            }
            break;
        case RDRV_KIND_WIFI_CONNECT_RESP:
        case RDRV_KIND_BT_PAIR_RESP:
            if (plen < 1u || (p[0] != 0u && p[0] != 1u)) {
                return DD_ERR_INVALID_ARG;
            }
            break;
        default:
            break;
    }

    memcpy(out_msg->dst_mac, frame, 6u);
    memcpy(out_msg->src_mac, frame + 6, 6u);
    out_msg->kind = kind;
    out_msg->payload_len = plen;
    if (plen > 0u) {
        memcpy(out_msg->payload, p, plen);
    }
    out_msg->payload[plen] = 0u;
    return DD_OK;
}
