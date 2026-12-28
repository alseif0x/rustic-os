/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Pure C11 Wayland Binary Wire Codec and `SCM_RIGHTS` FD-Passing Transport.
 *
 * Implements standard 32-bit aligned little-endian Wayland framing (`u32 object_id`,
 * `u32 (size << 16) | opcode`, strings, arrays, 24.8 fixed-point values) and
 * non-blocking `recvmsg`/`sendmsg` with `SCM_RIGHTS` file-descriptor passing.
 */
#include "wl_wire.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint32_t wl_read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static void wl_write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static size_t wl_align4(size_t n) {
    return (n + 3u) & ~(size_t)3u;
}

/* =========================================================================
 * Wayland message builder
 * ========================================================================= */
void wl_msg_init(wl_msg_builder_t *b,
                 uint8_t *buf,
                 size_t cap,
                 uint32_t object_id,
                 uint16_t opcode) {
    if (!b) {
        return;
    }
    b->buf = buf;
    b->cap = cap;
    b->len = WL_MSG_HDR_LEN;
    b->object_id = object_id;
    b->opcode = opcode;
    b->overflow = (!buf || cap < WL_MSG_HDR_LEN);
    if (!b->overflow) {
        wl_write_u32_le(buf + 0, object_id);
        wl_write_u32_le(buf + 4, (uint32_t)opcode);
    }
}

void wl_msg_put_u32(wl_msg_builder_t *b, uint32_t v) {
    if (!b || b->overflow) {
        return;
    }
    if (b->len + 4u > b->cap || b->len + 4u > WL_MSG_MAX_LEN) {
        b->overflow = true;
        return;
    }
    wl_write_u32_le(b->buf + b->len, v);
    b->len += 4u;
}

void wl_msg_put_i32(wl_msg_builder_t *b, int32_t v) {
    uint32_t u = 0u;
    memcpy(&u, &v, sizeof(u));
    wl_msg_put_u32(b, u);
}

void wl_msg_put_fixed(wl_msg_builder_t *b, int32_t fixed_val) {
    wl_msg_put_i32(b, fixed_val);
}

void wl_msg_put_string(wl_msg_builder_t *b, const char *str) {
    if (!b || b->overflow) {
        return;
    }
    if (!str) {
        wl_msg_put_u32(b, 0u);
        return;
    }
    const size_t slen = strlen(str) + 1u; /* Includes trailing NUL */
    const size_t padded = wl_align4(slen);
    if (slen > WL_MSG_MAX_LEN || b->len + 4u + padded > b->cap ||
        b->len + 4u + padded > WL_MSG_MAX_LEN) {
        b->overflow = true;
        return;
    }
    wl_write_u32_le(b->buf + b->len, (uint32_t)slen);
    b->len += 4u;
    memcpy(b->buf + b->len, str, slen);
    if (padded > slen) {
        memset(b->buf + b->len + slen, 0, padded - slen);
    }
    b->len += padded;
}

void wl_msg_put_array(wl_msg_builder_t *b, const void *data, uint32_t len) {
    if (!b || b->overflow) {
        return;
    }
    if (len > 0u && !data) {
        b->overflow = true;
        return;
    }
    const size_t padded = wl_align4((size_t)len);
    if (b->len + 4u + padded > b->cap || b->len + 4u + padded > WL_MSG_MAX_LEN) {
        b->overflow = true;
        return;
    }
    wl_write_u32_le(b->buf + b->len, len);
    b->len += 4u;
    if (len > 0u) {
        memcpy(b->buf + b->len, data, len);
    }
    if (padded > (size_t)len) {
        memset(b->buf + b->len + len, 0, padded - (size_t)len);
    }
    b->len += padded;
}

int wl_msg_finish(wl_msg_builder_t *b, size_t *out_len) {
    if (!b || b->overflow || b->len < WL_MSG_HDR_LEN ||
        b->len > WL_MSG_MAX_LEN || (b->len & 3u) != 0u) {
        return -1;
    }
    const uint32_t size_op = ((uint32_t)b->len << 16u) | (uint32_t)b->opcode;
    wl_write_u32_le(b->buf + 0, b->object_id);
    wl_write_u32_le(b->buf + 4, size_op);
    if (out_len) {
        *out_len = b->len;
    }
    return 0;
}

/* =========================================================================
 * Wayland message reader
 * ========================================================================= */
void wl_msg_reader_init(wl_msg_reader_t *r, const uint8_t *payload, size_t len) {
    if (!r) {
        return;
    }
    r->buf = payload;
    r->len = len;
    r->pos = 0u;
}

int wl_msg_get_u32(wl_msg_reader_t *r, uint32_t *out) {
    if (!r || !out || r->pos + 4u > r->len) {
        return -1;
    }
    *out = wl_read_u32_le(r->buf + r->pos);
    r->pos += 4u;
    return 0;
}

int wl_msg_get_i32(wl_msg_reader_t *r, int32_t *out) {
    uint32_t u = 0u;
    if (wl_msg_get_u32(r, &u) != 0) {
        return -1;
    }
    memcpy(out, &u, sizeof(*out));
    return 0;
}

int wl_msg_get_string(wl_msg_reader_t *r, char *out, size_t cap, uint32_t *out_len) {
    uint32_t slen = 0u;
    if (wl_msg_get_u32(r, &slen) != 0) {
        return -1;
    }
    if (slen == 0u) {
        if (out && cap > 0u) {
            out[0] = '\0';
        }
        if (out_len) {
            *out_len = 0u;
        }
        return 0;
    }
    const size_t padded = wl_align4((size_t)slen);
    if (padded > r->len - r->pos) {
        return -1;
    }
    const uint8_t *sptr = r->buf + r->pos;
    if (sptr[slen - 1u] != '\0') {
        return -1;
    }
    const uint32_t text_len = slen - 1u;
    if (out && cap > 0u) {
        const size_t copy_n = text_len < cap - 1u ? text_len : cap - 1u;
        if (copy_n > 0u) {
            memcpy(out, sptr, copy_n);
        }
        out[copy_n] = '\0';
    }
    if (out_len) {
        *out_len = text_len;
    }
    r->pos += padded;
    return 0;
}

int wl_msg_get_array(wl_msg_reader_t *r, const uint8_t **out_ptr, uint32_t *out_len) {
    uint32_t alen = 0u;
    if (wl_msg_get_u32(r, &alen) != 0) {
        return -1;
    }
    const size_t padded = wl_align4((size_t)alen);
    if (padded > r->len - r->pos) {
        return -1;
    }
    if (out_ptr) {
        *out_ptr = (alen > 0u) ? (r->buf + r->pos) : NULL;
    }
    if (out_len) {
        *out_len = alen;
    }
    r->pos += padded;
    return 0;
}

/* =========================================================================
 * Non-blocking AF_UNIX Wayland connection with SCM_RIGHTS FD queues
 * ========================================================================= */
void wl_conn_init(wl_conn_t *c, int fd) {
    if (!c) {
        return;
    }
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    for (size_t i = 0u; i < WL_CONN_MAX_FDS; i++) {
        c->rx_fds[i] = -1;
        c->tx_fds[i] = -1;
    }
}

void wl_conn_close(wl_conn_t *c) {
    if (!c) {
        return;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    while (c->rx_fd_count > 0u) {
        int rfd = c->rx_fds[c->rx_fd_head];
        c->rx_fds[c->rx_fd_head] = -1;
        c->rx_fd_head = (c->rx_fd_head + 1u) % WL_CONN_MAX_FDS;
        c->rx_fd_count--;
        if (rfd >= 0) {
            close(rfd);
        }
    }
    while (c->tx_fd_count > 0u) {
        int tfd = c->tx_fds[c->tx_fd_head];
        c->tx_fds[c->tx_fd_head] = -1;
        c->tx_fd_head = (c->tx_fd_head + 1u) % WL_CONN_MAX_FDS;
        c->tx_fd_count--;
        if (tfd >= 0) {
            close(tfd);
        }
    }
    c->rx_pos = 0u;
    c->rx_len = 0u;
    c->tx_head = 0u;
    c->tx_len = 0u;
}

static void wl_conn_push_rx_fd(wl_conn_t *c, int fd) {
    if (fd < 0) {
        return;
    }
    if (c->rx_fd_count >= WL_CONN_MAX_FDS) {
        close(fd);
        return;
    }
    const size_t tail = (c->rx_fd_head + c->rx_fd_count) % WL_CONN_MAX_FDS;
    c->rx_fds[tail] = fd;
    c->rx_fd_count++;
}

int wl_conn_pop_fd(wl_conn_t *c, int *out_fd) {
    if (!c || !out_fd || c->rx_fd_count == 0u) {
        return -1;
    }
    int fd = c->rx_fds[c->rx_fd_head];
    c->rx_fds[c->rx_fd_head] = -1;
    c->rx_fd_head = (c->rx_fd_head + 1u) % WL_CONN_MAX_FDS;
    c->rx_fd_count--;
    *out_fd = fd;
    return 0;
}

static void wl_conn_compact_rx(wl_conn_t *c) {
    if (c->rx_pos == 0u) {
        return;
    }
    if (c->rx_pos >= c->rx_len) {
        c->rx_pos = 0u;
        c->rx_len = 0u;
        return;
    }
    const size_t rem = c->rx_len - c->rx_pos;
    memmove(c->rx_buf, c->rx_buf + c->rx_pos, rem);
    c->rx_pos = 0u;
    c->rx_len = rem;
}

ssize_t wl_conn_recv(wl_conn_t *c) {
    if (!c || c->fd < 0) {
        return -1;
    }
    if (c->rx_pos > 0u && c->rx_len >= WL_CONN_RX_CAP - 4096u) {
        wl_conn_compact_rx(c);
    }
    const size_t space = WL_CONN_RX_CAP - c->rx_len;
    if (space == 0u) {
        return 0;
    }

    struct iovec iov;
    iov.iov_base = c->rx_buf + c->rx_len;
    iov.iov_len = space;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 16)];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t nr = recvmsg(c->fd, &msg, MSG_CMSG_CLOEXEC);
    if (nr < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return 0;
        }
        return -1;
    }
    if (nr == 0) {
        return -1;
    }

    c->rx_len += (size_t)nr;

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            if (cm->cmsg_len >= CMSG_LEN(0)) {
                const size_t payload_bytes = cm->cmsg_len - CMSG_LEN(0);
                const size_t fd_count = payload_bytes / sizeof(int);
                const unsigned char *raw = CMSG_DATA(cm);
                for (size_t i = 0u; i < fd_count; i++) {
                    int rfd = -1;
                    memcpy(&rfd, raw + i * sizeof(int), sizeof(int));
                    wl_conn_push_rx_fd(c, rfd);
                }
            }
        }
    }
    return nr;
}

int wl_conn_pop_msg(wl_conn_t *c, wl_msg_hdr_t *out_hdr, const uint8_t **out_payload) {
    if (!c || !out_hdr || !out_payload) {
        return -1;
    }
    const size_t avail = c->rx_len - c->rx_pos;
    if (avail < WL_MSG_HDR_LEN) {
        if (avail == 0u) {
            c->rx_pos = 0u;
            c->rx_len = 0u;
        }
        return 0;
    }

    const uint8_t *p = c->rx_buf + c->rx_pos;
    const uint32_t obj_id = wl_read_u32_le(p + 0);
    const uint32_t size_op = wl_read_u32_le(p + 4);
    const uint16_t size = (uint16_t)(size_op >> 16u);
    const uint16_t opcode = (uint16_t)(size_op & 0xFFFFu);

    if (size < WL_MSG_HDR_LEN || size > WL_MSG_MAX_LEN || (size & 3u) != 0u) {
        return -1;
    }
    if (avail < (size_t)size) {
        return 0;
    }

    out_hdr->object_id = obj_id;
    out_hdr->opcode = opcode;
    out_hdr->size = size;
    *out_payload = p + WL_MSG_HDR_LEN;
    c->rx_pos += (size_t)size;
    return 1;
}

static void wl_tx_push_bytes(wl_conn_t *c, const uint8_t *data, size_t len) {
    const size_t tail = (c->tx_head + c->tx_len) & (WL_CONN_TX_CAP - 1u);
    const size_t first = WL_CONN_TX_CAP - tail;
    if (len <= first) {
        memcpy(c->tx_buf + tail, data, len);
    } else {
        memcpy(c->tx_buf + tail, data, first);
        memcpy(c->tx_buf, data + first, len - first);
    }
    c->tx_len += len;
}

int wl_conn_flush(wl_conn_t *c) {
    if (!c || c->fd < 0) {
        return -1;
    }
    while (c->tx_len > 0u) {
        size_t chunk = WL_CONN_TX_CAP - c->tx_head;
        if (chunk > c->tx_len) {
            chunk = c->tx_len;
        }

        struct iovec iov;
        iov.iov_base = c->tx_buf + c->tx_head;
        iov.iov_len = chunk;

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        union {
            char buf[CMSG_SPACE(sizeof(int) * 8)];
            struct cmsghdr align;
        } ctrl;
        size_t send_fd_n = 0u;

        if (c->tx_fd_count > 0u) {
            memset(&ctrl, 0, sizeof(ctrl));
            send_fd_n = c->tx_fd_count < 8u ? c->tx_fd_count : 8u;
            msg.msg_control = ctrl.buf;
            msg.msg_controllen = CMSG_SPACE(sizeof(int) * send_fd_n);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int) * send_fd_n);
            unsigned char *dst = CMSG_DATA(cm);
            for (size_t i = 0u; i < send_fd_n; i++) {
                const size_t idx = (c->tx_fd_head + i) % WL_CONN_MAX_FDS;
                memcpy(dst + i * sizeof(int), &c->tx_fds[idx], sizeof(int));
            }
        }

        ssize_t nw = sendmsg(c->fd, &msg, MSG_NOSIGNAL);
        if (nw < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return 0;
            }
            return -1;
        }
        if (nw == 0) {
            return 0;
        }

        c->tx_head = (c->tx_head + (size_t)nw) & (WL_CONN_TX_CAP - 1u);
        c->tx_len -= (size_t)nw;

        for (size_t i = 0u; i < send_fd_n; i++) {
            int sent_fd = c->tx_fds[c->tx_fd_head];
            c->tx_fds[c->tx_fd_head] = -1;
            c->tx_fd_head = (c->tx_fd_head + 1u) % WL_CONN_MAX_FDS;
            c->tx_fd_count--;
            if (sent_fd >= 0) {
                close(sent_fd);
            }
        }
    }
    return 0;
}

int wl_conn_queue_msg(wl_conn_t *c, const uint8_t *msg, size_t len) {
    if (!c || !msg || len == 0u) {
        return -1;
    }
    if (len > WL_CONN_TX_CAP - c->tx_len) {
        if (wl_conn_flush(c) < 0) {
            return -1;
        }
        if (len > WL_CONN_TX_CAP - c->tx_len) {
            return -1;
        }
    }
    wl_tx_push_bytes(c, msg, len);
    return 0;
}

int wl_conn_queue_msg_fd(wl_conn_t *c, const uint8_t *msg, size_t len, int send_fd) {
    if (!c || !msg || len == 0u) {
        if (send_fd >= 0) {
            close(send_fd);
        }
        return -1;
    }
    /* Flush any prior non-FD bytes first so the FD aligns with this message. */
    if (c->tx_len > 0u) {
        (void)wl_conn_flush(c);
    }
    if (len > WL_CONN_TX_CAP - c->tx_len ||
        (send_fd >= 0 && c->tx_fd_count >= WL_CONN_MAX_FDS)) {
        if (send_fd >= 0) {
            close(send_fd);
        }
        return -1;
    }
    wl_tx_push_bytes(c, msg, len);
    if (send_fd >= 0) {
        const size_t tail = (c->tx_fd_head + c->tx_fd_count) % WL_CONN_MAX_FDS;
        c->tx_fds[tail] = send_fd;
        c->tx_fd_count++;
    }
    return wl_conn_flush(c);
}
