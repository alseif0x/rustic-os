/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Zero-Dependency Wayland Proxy Compositor (`compositor.c`).
 *
 * Accepts up to `WL_MAX_CLIENTS = 16` concurrent Wayland clients and manages
 * up to `WL_MAX_SURFACES = 32` surfaces via a single-threaded `poll()` loop:
 *   - Real Wayland binary wire framing + `SCM_RIGHTS` `wl_shm` `mmap`
 *   - `xdg_wm_base` / `xdg_surface` / `xdg_toplevel` lifecycle & metadata
 *   - Bounded `<= 65536`-byte dirty-rect tile upload over `WL-BRIDGE v1`
 *   - `wl_seat` / `wl_pointer` / `wl_keyboard` / `wl_output` events
 *   - `wl_data_device_manager` / `wl_data_source` / `wl_data_offer` clipboard
 *   - Host `WL-BRIDGE v1` transport over `AF_VSOCK` (guest) or `AF_UNIX` (E2E)
 */
#include "wl_bridge_proto.h"
#include "wl_wire.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define WL_CLIENT_MAX_OBJECTS 256u
#define WL_MAX_SHM_POOLS      64u
#define WL_MAX_BUFFERS        128u
#define WL_MAX_DATA_SOURCES   8u
#define WL_MAX_FRAME_CBS      8u
#define WL_SHM_MAX_POOL_SIZE  (64u * 1024u * 1024u)
#define WL_BRIDGE_TX_INIT_CAP (256u * 1024u)
#define WL_BRIDGE_TX_MAX_CAP  (8u * 1024u * 1024u)

enum wl_obj_kind {
    WL_OBJ_NONE = 0,
    WL_OBJ_DISPLAY,
    WL_OBJ_REGISTRY,
    WL_OBJ_COMPOSITOR,
    WL_OBJ_REGION,
    WL_OBJ_SHM,
    WL_OBJ_SHM_POOL,
    WL_OBJ_BUFFER,
    WL_OBJ_SURFACE,
    WL_OBJ_CALLBACK,
    WL_OBJ_XDG_WM_BASE,
    WL_OBJ_XDG_POSITIONER,
    WL_OBJ_XDG_SURFACE,
    WL_OBJ_XDG_TOPLEVEL,
    WL_OBJ_XDG_POPUP,
    WL_OBJ_SEAT,
    WL_OBJ_POINTER,
    WL_OBJ_KEYBOARD,
    WL_OBJ_TOUCH,
    WL_OBJ_OUTPUT,
    WL_OBJ_DATA_DEVICE_MGR,
    WL_OBJ_DATA_SOURCE,
    WL_OBJ_DATA_DEVICE,
    WL_OBJ_DATA_OFFER
};

typedef struct wl_obj {
    bool in_use;
    uint32_t id;
    enum wl_obj_kind kind;
    uint32_t version;
    int ref_idx;
} wl_obj_t;

typedef struct wl_data_source {
    bool in_use;
    uint32_t wl_id;
    bool has_text_mime;
    char preferred_mime[64];
} wl_data_source_t;

typedef struct wl_shm_pool {
    bool in_use;
    int client_idx;
    int fd;
    uint8_t *map;
    size_t size;
    uint32_t ref_count;
} wl_shm_pool_t;

typedef struct wl_shm_buffer {
    bool in_use;
    int client_idx;
    uint32_t wl_id;
    int pool_idx;
    uint32_t offset;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;
} wl_shm_buffer_t;

typedef struct wl_surface_state {
    bool in_use;
    int client_idx;
    uint32_t wl_surface_id;
    uint32_t xdg_surface_id;
    uint32_t xdg_toplevel_id;
    uint32_t bridge_surface_id;

    bool has_toplevel;
    bool bridge_created;
    bool meta_dirty;
    bool first_frame_sent;

    char title[256];
    char app_id[128];

    uint32_t configured_w;
    uint32_t configured_h;
    uint32_t last_sent_w;
    uint32_t last_sent_h;
    int32_t buffer_scale;

    bool pending_attach;
    uint32_t pending_buffer_id;
    uint32_t current_buffer_id;

    bool pending_has_damage;
    int64_t dmg_x0;
    int64_t dmg_y0;
    int64_t dmg_x1;
    int64_t dmg_y1;

    uint32_t pending_frame_cbs[WL_MAX_FRAME_CBS];
    size_t pending_frame_cb_count;
    uint32_t active_frame_cbs[WL_MAX_FRAME_CBS];
    size_t active_frame_cb_count;

    uint32_t last_acked_configure;
} wl_surface_state_t;

typedef struct wl_client {
    bool in_use;
    bool dead;
    wl_conn_t conn;
    wl_obj_t objs[WL_CLIENT_MAX_OBJECTS];
    uint32_t next_server_id;

    uint32_t pointer_id;
    uint32_t pointer_version;
    uint32_t ptr_focus_surface_id;

    uint32_t keyboard_id;
    uint32_t keyboard_version;
    uint32_t kb_focus_surface_id;
    uint32_t kb_mods_depressed;

    uint32_t data_device_id;
    wl_data_source_t data_sources[WL_MAX_DATA_SOURCES];

    int clip_read_fd;
    uint8_t clip_read_buf[WLB_MAX_PAYLOAD];
    size_t clip_read_len;
} wl_client_t;

typedef struct bridge_tx {
    uint8_t *buf;
    size_t head;
    size_t len;
    size_t cap;
} bridge_tx_t;

typedef struct compositor {
    int listen_fd;
    int bridge_fd;
    bool bridge_is_unix;
    const char *bridge_unix_path;

    wlb_stream_t bridge_rx;
    bridge_tx_t bridge_tx;

    uint32_t next_serial;
    uint32_t next_bridge_surface_id;

    wl_client_t clients[WL_MAX_CLIENTS];
    wl_surface_state_t surfaces[WL_MAX_SURFACES];
    wl_shm_pool_t pools[WL_MAX_SHM_POOLS];
    wl_shm_buffer_t buffers[WL_MAX_BUFFERS];

    uint8_t host_clip_buf[WLB_MAX_PAYLOAD];
    size_t host_clip_len;
    bool host_clip_valid;
} compositor_t;

static void copy_cstr(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint32_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    uint64_t ms = (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000L);
    return (uint32_t)(ms & 0xFFFFFFFFu);
}

static void set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

/* =========================================================================
 * Bridge TX buffer & framing helpers
 * ========================================================================= */
static int bridge_tx_init(bridge_tx_t *tx) {
    tx->buf = (uint8_t *)malloc(WL_BRIDGE_TX_INIT_CAP);
    if (!tx->buf) {
        return -1;
    }
    tx->head = 0u;
    tx->len = 0u;
    tx->cap = WL_BRIDGE_TX_INIT_CAP;
    return 0;
}

static void bridge_tx_free(bridge_tx_t *tx) {
    free(tx->buf);
    tx->buf = NULL;
    tx->head = 0u;
    tx->len = 0u;
    tx->cap = 0u;
}

static size_t bridge_tx_pending(const bridge_tx_t *tx) {
    return (tx->len > tx->head) ? (tx->len - tx->head) : 0u;
}

static int bridge_tx_flush(compositor_t *comp) {
    if (comp->bridge_fd < 0) {
        return 0;
    }
    bridge_tx_t *tx = &comp->bridge_tx;
    while (tx->head < tx->len) {
        size_t rem = tx->len - tx->head;
        ssize_t nw = send(comp->bridge_fd, tx->buf + tx->head, rem, MSG_NOSIGNAL);
        if (nw < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return 0;
            }
            return -1;
        }
        if (nw == 0) {
            return 0;
        }
        tx->head += (size_t)nw;
    }
    tx->head = 0u;
    tx->len = 0u;
    return 0;
}

static int bridge_tx_push(compositor_t *comp, const uint8_t *data, size_t n) {
    if (n == 0u) {
        return 0;
    }
    bridge_tx_t *tx = &comp->bridge_tx;
    if (tx->head > 0u && tx->len + n > tx->cap) {
        size_t rem = tx->len - tx->head;
        if (rem > 0u) {
            memmove(tx->buf, tx->buf + tx->head, rem);
        }
        tx->head = 0u;
        tx->len = rem;
    }
    if (tx->len + n > tx->cap) {
        size_t new_cap = tx->cap;
        while (new_cap < tx->len + n && new_cap < WL_BRIDGE_TX_MAX_CAP) {
            new_cap *= 2u;
        }
        if (new_cap > WL_BRIDGE_TX_MAX_CAP) {
            new_cap = WL_BRIDGE_TX_MAX_CAP;
        }
        if (tx->len + n > new_cap) {
            return -1;
        }
        uint8_t *grown = (uint8_t *)realloc(tx->buf, new_cap);
        if (!grown) {
            return -1;
        }
        tx->buf = grown;
        tx->cap = new_cap;
    }
    memcpy(tx->buf + tx->len, data, n);
    tx->len += n;
    return 0;
}

static int send_bridge_frame(compositor_t *comp,
                             uint16_t opcode,
                             uint32_t surface_id,
                             const uint8_t *payload,
                             uint32_t payload_len) {
    if (comp->bridge_fd < 0) {
        return 0;
    }
    static uint8_t wire[WLB_MAX_FRAME];
    size_t wire_len = 0u;
    if (wlb_encode(opcode, surface_id, payload, payload_len,
                   wire, sizeof(wire), &wire_len) != WLB_OK) {
        return -1;
    }
    if (bridge_tx_push(comp, wire, wire_len) != 0) {
        return -1;
    }
    (void)bridge_tx_flush(comp);
    return 0;
}

static void send_bridge_hello(compositor_t *comp) {
    const char *hello = "socket=wayland-rustic\nversion=1\n";
    (void)send_bridge_frame(comp, WLB_OP_HELLO, 0u,
                            (const uint8_t *)hello, (uint32_t)strlen(hello));
}

/* =========================================================================
 * Wayland event sending helpers
 * ========================================================================= */
static void wl_send_builder(wl_client_t *c, wl_msg_builder_t *b) {
    size_t mlen = 0u;
    if (wl_msg_finish(b, &mlen) == 0) {
        if (wl_conn_queue_msg(&c->conn, b->buf, mlen) != 0) {
            c->dead = true;
        }
    }
}

static void wl_emit_delete_id(wl_client_t *c, uint32_t id) {
    uint8_t buf[32];
    wl_msg_builder_t b;
    wl_msg_init(&b, buf, sizeof(buf), WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID);
    wl_msg_put_u32(&b, id);
    wl_send_builder(c, &b);
}

static void wl_emit_error(wl_client_t *c, uint32_t obj_id, uint32_t code, const char *msg) {
    uint8_t buf[256];
    wl_msg_builder_t b;
    wl_msg_init(&b, buf, sizeof(buf), WL_DISPLAY_ID, WL_DISPLAY_EVT_ERROR);
    wl_msg_put_u32(&b, obj_id);
    wl_msg_put_u32(&b, code);
    wl_msg_put_string(&b, msg);
    wl_send_builder(c, &b);
    (void)wl_conn_flush(&c->conn);
    c->dead = true;
}

static void wl_emit_callback_done(wl_client_t *c, uint32_t cb_id, uint32_t data) {
    uint8_t buf[32];
    wl_msg_builder_t b;
    wl_msg_init(&b, buf, sizeof(buf), cb_id, WL_CALLBACK_EVT_DONE);
    wl_msg_put_u32(&b, data);
    wl_send_builder(c, &b);
    wl_emit_delete_id(c, cb_id);
}

static void wl_emit_global(wl_client_t *c,
                           uint32_t registry_id,
                           uint32_t name,
                           const char *iface,
                           uint32_t version) {
    uint8_t buf[128];
    wl_msg_builder_t b;
    wl_msg_init(&b, buf, sizeof(buf), registry_id, WL_REGISTRY_EVT_GLOBAL);
    wl_msg_put_u32(&b, name);
    wl_msg_put_string(&b, iface);
    wl_msg_put_u32(&b, version);
    wl_send_builder(c, &b);
}

static void wl_emit_buffer_release(wl_client_t *c, uint32_t buf_id) {
    uint8_t buf[16];
    wl_msg_builder_t b;
    wl_msg_init(&b, buf, sizeof(buf), buf_id, WL_BUFFER_EVT_RELEASE);
    wl_send_builder(c, &b);
}

/* =========================================================================
 * Object, SHM pool, buffer, and surface tables
 * ========================================================================= */
static wl_obj_t *obj_find(wl_client_t *c, uint32_t id) {
    if (id == 0u) {
        return NULL;
    }
    for (size_t i = 0u; i < WL_CLIENT_MAX_OBJECTS; i++) {
        if (c->objs[i].in_use && c->objs[i].id == id) {
            return &c->objs[i];
        }
    }
    return NULL;
}

static int obj_add(wl_client_t *c,
                   uint32_t id,
                   enum wl_obj_kind kind,
                   uint32_t version,
                   int ref_idx) {
    if (id == 0u || obj_find(c, id) != NULL) {
        return -1;
    }
    for (size_t i = 0u; i < WL_CLIENT_MAX_OBJECTS; i++) {
        if (!c->objs[i].in_use) {
            c->objs[i].in_use = true;
            c->objs[i].id = id;
            c->objs[i].kind = kind;
            c->objs[i].version = version;
            c->objs[i].ref_idx = ref_idx;
            return 0;
        }
    }
    return -1;
}

static void obj_remove(wl_client_t *c, uint32_t id, bool emit_delete) {
    wl_obj_t *o = obj_find(c, id);
    if (o) {
        o->in_use = false;
        o->id = 0u;
        o->kind = WL_OBJ_NONE;
        o->ref_idx = -1;
    }
    if (emit_delete && id != 0u && id < 0xFF000000u) {
        wl_emit_delete_id(c, id);
    }
}

static void pool_unref(compositor_t *comp, int pool_idx) {
    if (pool_idx < 0 || (size_t)pool_idx >= WL_MAX_SHM_POOLS) {
        return;
    }
    wl_shm_pool_t *p = &comp->pools[pool_idx];
    if (!p->in_use) {
        return;
    }
    if (p->ref_count > 0u) {
        p->ref_count--;
    }
    if (p->ref_count == 0u) {
        if (p->map && p->map != MAP_FAILED && p->size > 0u) {
            (void)munmap(p->map, p->size);
        }
        if (p->fd >= 0) {
            close(p->fd);
        }
        memset(p, 0, sizeof(*p));
        p->fd = -1;
    }
}

static void buffer_free(compositor_t *comp, int buf_idx) {
    if (buf_idx < 0 || (size_t)buf_idx >= WL_MAX_BUFFERS) {
        return;
    }
    wl_shm_buffer_t *b = &comp->buffers[buf_idx];
    if (!b->in_use) {
        return;
    }
    /* Clear references from any surfaces belonging to the same client. */
    for (size_t i = 0u; i < WL_MAX_SURFACES; i++) {
        wl_surface_state_t *s = &comp->surfaces[i];
        if (s->in_use && s->client_idx == b->client_idx) {
            if (s->current_buffer_id == b->wl_id) {
                s->current_buffer_id = 0u;
            }
            if (s->pending_buffer_id == b->wl_id) {
                s->pending_buffer_id = 0u;
            }
        }
    }
    int pidx = b->pool_idx;
    memset(b, 0, sizeof(*b));
    b->pool_idx = -1;
    pool_unref(comp, pidx);
}

static wl_shm_buffer_t *find_buffer(compositor_t *comp, int client_idx, uint32_t wl_id) {
    if (wl_id == 0u) {
        return NULL;
    }
    for (size_t i = 0u; i < WL_MAX_BUFFERS; i++) {
        if (comp->buffers[i].in_use &&
            comp->buffers[i].client_idx == client_idx &&
            comp->buffers[i].wl_id == wl_id) {
            return &comp->buffers[i];
        }
    }
    return NULL;
}

static wl_surface_state_t *find_surface_by_bridge_id(compositor_t *comp, uint32_t bridge_id) {
    if (bridge_id == 0u) {
        return NULL;
    }
    for (size_t i = 0u; i < WL_MAX_SURFACES; i++) {
        if (comp->surfaces[i].in_use && comp->surfaces[i].bridge_surface_id == bridge_id) {
            return &comp->surfaces[i];
        }
    }
    return NULL;
}

static void surface_destroy_bridge(compositor_t *comp, wl_surface_state_t *s) {
    if (s && s->bridge_created) {
        (void)send_bridge_frame(comp, WLB_OP_SURFACE_DESTROY, s->bridge_surface_id, NULL, 0u);
        s->bridge_created = false;
    }
}

static void offer_host_clipboard_to_client(compositor_t *comp, wl_client_t *c) {
    if (!comp->host_clip_valid || !c->in_use || c->dead || c->data_device_id == 0u) {
        return;
    }
    const uint32_t offer_id = c->next_server_id++;
    if (obj_add(c, offer_id, WL_OBJ_DATA_OFFER, 1u, -1) != 0) {
        return;
    }

    uint8_t buf[128];
    wl_msg_builder_t b;

    /* wl_data_device.data_offer(new_id) */
    wl_msg_init(&b, buf, sizeof(buf), c->data_device_id, WL_DATA_DEVICE_EVT_DATA_OFFER);
    wl_msg_put_u32(&b, offer_id);
    wl_send_builder(c, &b);

    /* wl_data_offer.offer("text/plain;charset=utf-8") and ("text/plain") */
    wl_msg_init(&b, buf, sizeof(buf), offer_id, WL_DATA_OFFER_EVT_OFFER);
    wl_msg_put_string(&b, "text/plain;charset=utf-8");
    wl_send_builder(c, &b);

    wl_msg_init(&b, buf, sizeof(buf), offer_id, WL_DATA_OFFER_EVT_OFFER);
    wl_msg_put_string(&b, "text/plain");
    wl_send_builder(c, &b);

    /* wl_data_device.selection(offer_id) */
    wl_msg_init(&b, buf, sizeof(buf), c->data_device_id, WL_DATA_DEVICE_EVT_SELECTION);
    wl_msg_put_u32(&b, offer_id);
    wl_send_builder(c, &b);
}

static void client_disconnect(compositor_t *comp, int client_idx) {
    wl_client_t *c = &comp->clients[client_idx];
    if (!c->in_use) {
        return;
    }

    for (size_t i = 0u; i < WL_MAX_SURFACES; i++) {
        if (comp->surfaces[i].in_use && comp->surfaces[i].client_idx == client_idx) {
            surface_destroy_bridge(comp, &comp->surfaces[i]);
            memset(&comp->surfaces[i], 0, sizeof(comp->surfaces[i]));
        }
    }
    for (size_t i = 0u; i < WL_MAX_BUFFERS; i++) {
        if (comp->buffers[i].in_use && comp->buffers[i].client_idx == client_idx) {
            buffer_free(comp, (int)i);
        }
    }
    for (size_t i = 0u; i < WL_MAX_SHM_POOLS; i++) {
        if (comp->pools[i].in_use && comp->pools[i].client_idx == client_idx) {
            /* Force release of client's remaining pool reference. */
            comp->pools[i].ref_count = 1u;
            pool_unref(comp, (int)i);
        }
    }

    if (c->clip_read_fd >= 0) {
        close(c->clip_read_fd);
        c->clip_read_fd = -1;
    }
    wl_conn_close(&c->conn);
    memset(c, 0, sizeof(*c));
    c->conn.fd = -1;
    c->clip_read_fd = -1;
}

/* =========================================================================
 * Tile emitter callback for wl_surface.commit()
 * ========================================================================= */
static int emit_surface_tile_cb(void *ctx,
                                uint32_t surface_id,
                                const uint8_t *tile_payload,
                                uint32_t tile_payload_len) {
    compositor_t *comp = (compositor_t *)ctx;
    return send_bridge_frame(comp, WLB_OP_SURFACE_TILE, surface_id,
                             tile_payload, tile_payload_len);
}

static void surface_accumulate_damage(wl_surface_state_t *s,
                                      int64_t x,
                                      int64_t y,
                                      int64_t w,
                                      int64_t h) {
    if (w <= 0 || h <= 0) {
        return;
    }
    const int64_t x1 = x + w;
    const int64_t y1 = y + h;
    if (!s->pending_has_damage) {
        s->pending_has_damage = true;
        s->dmg_x0 = x;
        s->dmg_y0 = y;
        s->dmg_x1 = x1;
        s->dmg_y1 = y1;
    } else {
        if (x < s->dmg_x0) s->dmg_x0 = x;
        if (y < s->dmg_y0) s->dmg_y0 = y;
        if (x1 > s->dmg_x1) s->dmg_x1 = x1;
        if (y1 > s->dmg_y1) s->dmg_y1 = y1;
    }
}

static void surface_commit(compositor_t *comp, wl_client_t *c, int client_idx, wl_surface_state_t *s) {
    /* Move pending frame callbacks to active list waiting on WLB_OP_FRAME_DONE. */
    for (size_t i = 0u; i < s->pending_frame_cb_count; i++) {
        uint32_t cb_id = s->pending_frame_cbs[i];
        if (s->active_frame_cb_count < WL_MAX_FRAME_CBS) {
            s->active_frame_cbs[s->active_frame_cb_count++] = cb_id;
        } else {
            wl_emit_callback_done(c, cb_id, monotonic_ms());
            obj_remove(c, cb_id, false);
        }
    }
    s->pending_frame_cb_count = 0u;

    if (s->pending_attach) {
        s->current_buffer_id = s->pending_buffer_id;
        s->pending_attach = false;
    }

    wl_shm_buffer_t *buf = find_buffer(comp, client_idx, s->current_buffer_id);

    /* Ensure host surface exists once toplevel is bound or first buffer arrives. */
    if (!s->bridge_created && (s->has_toplevel || buf != NULL)) {
        const uint32_t w = buf ? buf->width : (s->configured_w ? s->configured_w : 800u);
        const uint32_t h = buf ? buf->height : (s->configured_h ? s->configured_h : 600u);
        uint8_t payload[512];
        uint32_t plen = 0u;
        if (wlb_pack_surface_create(w, h, s->title, s->app_id,
                                    payload, sizeof(payload), &plen) == WLB_OK) {
            (void)send_bridge_frame(comp, WLB_OP_SURFACE_CREATE,
                                    s->bridge_surface_id, payload, plen);
            s->bridge_created = true;
            s->meta_dirty = false;
        }
    } else if (s->bridge_created && s->meta_dirty) {
        uint8_t payload[512];
        uint32_t plen = 0u;
        if (wlb_pack_surface_meta(s->title, s->app_id,
                                  payload, sizeof(payload), &plen) == WLB_OK) {
            (void)send_bridge_frame(comp, WLB_OP_SURFACE_META,
                                    s->bridge_surface_id, payload, plen);
            s->meta_dirty = false;
        }
    }

    if (buf != NULL && buf->pool_idx >= 0 && (size_t)buf->pool_idx < WL_MAX_SHM_POOLS) {
        wl_shm_pool_t *pool = &comp->pools[buf->pool_idx];
        if (pool->in_use && pool->map && pool->map != MAP_FAILED &&
            (uint64_t)buf->offset + (uint64_t)buf->stride * (uint64_t)buf->height <=
                (uint64_t)pool->size) {
            const bool reset = (!s->first_frame_sent ||
                                buf->width != s->last_sent_w ||
                                buf->height != s->last_sent_h);

            int64_t x0 = 0;
            int64_t y0 = 0;
            int64_t x1 = (int64_t)buf->width;
            int64_t y1 = (int64_t)buf->height;
            if (!reset && s->pending_has_damage) {
                x0 = s->dmg_x0 < 0 ? 0 : s->dmg_x0;
                y0 = s->dmg_y0 < 0 ? 0 : s->dmg_y0;
                x1 = s->dmg_x1 > (int64_t)buf->width ? (int64_t)buf->width : s->dmg_x1;
                y1 = s->dmg_y1 > (int64_t)buf->height ? (int64_t)buf->height : s->dmg_y1;
            }

            if (x0 < x1 && y0 < y1) {
                size_t tile_count = 0u;
                (void)wlb_slice_surface_tiles(
                    s->bridge_surface_id,
                    pool->map + buf->offset,
                    buf->width,
                    buf->height,
                    buf->stride,
                    buf->format == WL_SHM_FORMAT_XRGB8888,
                    (int32_t)x0,
                    (int32_t)y0,
                    (int32_t)(x1 - x0),
                    (int32_t)(y1 - y0),
                    reset,
                    emit_surface_tile_cb,
                    comp,
                    &tile_count);
                s->last_sent_w = buf->width;
                s->last_sent_h = buf->height;
                s->first_frame_sent = true;
            }

            wl_emit_buffer_release(c, buf->wl_id);
        }
    }

    s->pending_has_damage = false;
}

/* =========================================================================
 * Wayland request dispatcher
 * ========================================================================= */
static void handle_registry_bind(compositor_t *comp,
                                 wl_client_t *c,
                                 wl_msg_reader_t *r) {
    uint32_t name = 0u;
    char iface[128];
    uint32_t ver = 0u;
    uint32_t new_id = 0u;
    if (wl_msg_get_u32(r, &name) != 0 ||
        wl_msg_get_string(r, iface, sizeof(iface), NULL) != 0 ||
        wl_msg_get_u32(r, &ver) != 0 ||
        wl_msg_get_u32(r, &new_id) != 0) {
        wl_emit_error(c, WL_DISPLAY_ID, 1u, "malformed wl_registry.bind");
        return;
    }

    uint8_t buf[256];
    wl_msg_builder_t b;
    (void)comp;

    switch (name) {
        case WL_GLOBAL_COMPOSITOR:
            if (obj_add(c, new_id, WL_OBJ_COMPOSITOR, ver, -1) != 0) {
                wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate object id");
            }
            break;

        case WL_GLOBAL_SHM:
            if (obj_add(c, new_id, WL_OBJ_SHM, ver, -1) != 0) {
                wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate object id");
                return;
            }
            wl_msg_init(&b, buf, sizeof(buf), new_id, WL_SHM_EVT_FORMAT);
            wl_msg_put_u32(&b, WL_SHM_FORMAT_ARGB8888);
            wl_send_builder(c, &b);

            wl_msg_init(&b, buf, sizeof(buf), new_id, WL_SHM_EVT_FORMAT);
            wl_msg_put_u32(&b, WL_SHM_FORMAT_XRGB8888);
            wl_send_builder(c, &b);
            break;

        case WL_GLOBAL_XDG_WM_BASE:
            if (obj_add(c, new_id, WL_OBJ_XDG_WM_BASE, ver, -1) != 0) {
                wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate object id");
            }
            break;

        case WL_GLOBAL_SEAT:
            if (obj_add(c, new_id, WL_OBJ_SEAT, ver, -1) != 0) {
                wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate object id");
                return;
            }
            wl_msg_init(&b, buf, sizeof(buf), new_id, WL_SEAT_EVT_CAPABILITIES);
            wl_msg_put_u32(&b, WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD);
            wl_send_builder(c, &b);
            if (ver >= 2u) {
                wl_msg_init(&b, buf, sizeof(buf), new_id, WL_SEAT_EVT_NAME);
                wl_msg_put_string(&b, "rustic-seat");
                wl_send_builder(c, &b);
            }
            break;

        case WL_GLOBAL_DATA_DEVICE_MANAGER:
            if (obj_add(c, new_id, WL_OBJ_DATA_DEVICE_MGR, ver, -1) != 0) {
                wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate object id");
            }
            break;

        case WL_GLOBAL_OUTPUT:
            if (obj_add(c, new_id, WL_OBJ_OUTPUT, ver, -1) != 0) {
                wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate object id");
                return;
            }
            wl_msg_init(&b, buf, sizeof(buf), new_id, WL_OUTPUT_EVT_GEOMETRY);
            wl_msg_put_i32(&b, 0);
            wl_msg_put_i32(&b, 0);
            wl_msg_put_i32(&b, 340);
            wl_msg_put_i32(&b, 212);
            wl_msg_put_i32(&b, 0);
            wl_msg_put_string(&b, "RusticOS");
            wl_msg_put_string(&b, "Aurora-Seamless");
            wl_msg_put_i32(&b, 0);
            wl_send_builder(c, &b);

            wl_msg_init(&b, buf, sizeof(buf), new_id, WL_OUTPUT_EVT_MODE);
            wl_msg_put_u32(&b, WL_OUTPUT_MODE_CURRENT | WL_OUTPUT_MODE_PREFERRED);
            wl_msg_put_i32(&b, 1280);
            wl_msg_put_i32(&b, 800);
            wl_msg_put_i32(&b, 60000);
            wl_send_builder(c, &b);

            if (ver >= 2u) {
                wl_msg_init(&b, buf, sizeof(buf), new_id, WL_OUTPUT_EVT_SCALE);
                wl_msg_put_i32(&b, 1);
                wl_send_builder(c, &b);

                wl_msg_init(&b, buf, sizeof(buf), new_id, WL_OUTPUT_EVT_DONE);
                wl_send_builder(c, &b);
            }
            break;

        default:
            wl_emit_error(c, WL_DISPLAY_ID, 0u, "unknown global name");
            break;
    }
}

static void handle_client_msg(compositor_t *comp,
                              int client_idx,
                              const wl_msg_hdr_t *hdr,
                              const uint8_t *payload) {
    wl_client_t *c = &comp->clients[client_idx];
    wl_obj_t *obj = obj_find(c, hdr->object_id);
    if (!obj) {
        wl_emit_error(c, WL_DISPLAY_ID, 0u, "unknown object id");
        return;
    }

    wl_msg_reader_t r;
    wl_msg_reader_init(&r, payload, (size_t)hdr->size - WL_MSG_HDR_LEN);

    switch (obj->kind) {
        case WL_OBJ_DISPLAY:
            if (hdr->opcode == WL_DISPLAY_REQ_SYNC) {
                uint32_t cb_id = 0u;
                if (wl_msg_get_u32(&r, &cb_id) == 0 && cb_id != 0u) {
                    wl_emit_callback_done(c, cb_id, comp->next_serial++);
                }
            } else if (hdr->opcode == WL_DISPLAY_REQ_GET_REGISTRY) {
                uint32_t reg_id = 0u;
                if (wl_msg_get_u32(&r, &reg_id) != 0 ||
                    obj_add(c, reg_id, WL_OBJ_REGISTRY, 1u, -1) != 0) {
                    wl_emit_error(c, WL_DISPLAY_ID, 0u, "invalid get_registry");
                    return;
                }
                wl_emit_global(c, reg_id, WL_GLOBAL_COMPOSITOR, "wl_compositor", WL_VER_COMPOSITOR);
                wl_emit_global(c, reg_id, WL_GLOBAL_SHM, "wl_shm", WL_VER_SHM);
                wl_emit_global(c, reg_id, WL_GLOBAL_XDG_WM_BASE, "xdg_wm_base", WL_VER_XDG_WM_BASE);
                wl_emit_global(c, reg_id, WL_GLOBAL_SEAT, "wl_seat", WL_VER_SEAT);
                wl_emit_global(c, reg_id, WL_GLOBAL_DATA_DEVICE_MANAGER,
                               "wl_data_device_manager", WL_VER_DATA_DEVICE_MANAGER);
                wl_emit_global(c, reg_id, WL_GLOBAL_OUTPUT, "wl_output", WL_VER_OUTPUT);
            }
            break;

        case WL_OBJ_REGISTRY:
            if (hdr->opcode == WL_REGISTRY_REQ_BIND) {
                handle_registry_bind(comp, c, &r);
            }
            break;

        case WL_OBJ_COMPOSITOR:
            if (hdr->opcode == WL_COMPOSITOR_REQ_CREATE_SURFACE) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) != 0) {
                    wl_emit_error(c, hdr->object_id, 1u, "bad create_surface");
                    return;
                }
                int sidx = -1;
                for (size_t i = 0u; i < WL_MAX_SURFACES; i++) {
                    if (!comp->surfaces[i].in_use) {
                        sidx = (int)i;
                        break;
                    }
                }
                if (sidx < 0 || obj_add(c, new_id, WL_OBJ_SURFACE, obj->version, sidx) != 0) {
                    wl_emit_error(c, WL_DISPLAY_ID, 2u, "surface limit reached");
                    return;
                }
                wl_surface_state_t *s = &comp->surfaces[sidx];
                memset(s, 0, sizeof(*s));
                s->in_use = true;
                s->client_idx = client_idx;
                s->wl_surface_id = new_id;
                s->bridge_surface_id = comp->next_bridge_surface_id++;
                if (comp->next_bridge_surface_id == 0u) {
                    comp->next_bridge_surface_id = 1u;
                }
                s->buffer_scale = 1;
                s->configured_w = 800u;
                s->configured_h = 600u;
            } else if (hdr->opcode == WL_COMPOSITOR_REQ_CREATE_REGION) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0) {
                    (void)obj_add(c, new_id, WL_OBJ_REGION, obj->version, -1);
                }
            }
            break;

        case WL_OBJ_REGION:
            if (hdr->opcode == WL_REGION_REQ_DESTROY) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_SHM:
            if (hdr->opcode == WL_SHM_REQ_CREATE_POOL) {
                uint32_t new_id = 0u;
                int32_t size = 0;
                int shm_fd = -1;
                if (wl_msg_get_u32(&r, &new_id) != 0 ||
                    wl_msg_get_i32(&r, &size) != 0 ||
                    wl_conn_pop_fd(&c->conn, &shm_fd) != 0) {
                    if (shm_fd >= 0) close(shm_fd);
                    wl_emit_error(c, hdr->object_id, 2u, "missing shm fd");
                    return;
                }
                struct stat st;
                if (size <= 0 || (size_t)size > WL_SHM_MAX_POOL_SIZE ||
                    fstat(shm_fd, &st) != 0 || st.st_size < (off_t)size) {
                    close(shm_fd);
                    wl_emit_error(c, hdr->object_id, 1u, "invalid shm pool size");
                    return;
                }
                int pidx = -1;
                for (size_t i = 0u; i < WL_MAX_SHM_POOLS; i++) {
                    if (!comp->pools[i].in_use) {
                        pidx = (int)i;
                        break;
                    }
                }
                if (pidx < 0) {
                    close(shm_fd);
                    wl_emit_error(c, WL_DISPLAY_ID, 2u, "shm pool table full");
                    return;
                }
                void *mapped = mmap(NULL, (size_t)size, PROT_READ, MAP_SHARED, shm_fd, 0);
                if (mapped == MAP_FAILED) {
                    close(shm_fd);
                    wl_emit_error(c, hdr->object_id, 2u, "shm mmap failed");
                    return;
                }
                if (obj_add(c, new_id, WL_OBJ_SHM_POOL, 1u, pidx) != 0) {
                    (void)munmap(mapped, (size_t)size);
                    close(shm_fd);
                    wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate pool id");
                    return;
                }
                wl_shm_pool_t *p = &comp->pools[pidx];
                p->in_use = true;
                p->client_idx = client_idx;
                p->fd = shm_fd;
                p->map = (uint8_t *)mapped;
                p->size = (size_t)size;
                p->ref_count = 1u;
            } else if (hdr->opcode == WL_SHM_REQ_RELEASE) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_SHM_POOL: {
            const int pidx = obj->ref_idx;
            if (pidx < 0 || (size_t)pidx >= WL_MAX_SHM_POOLS || !comp->pools[pidx].in_use) {
                wl_emit_error(c, hdr->object_id, 0u, "stale shm pool");
                return;
            }
            wl_shm_pool_t *pool = &comp->pools[pidx];
            if (hdr->opcode == WL_SHM_POOL_REQ_CREATE_BUFFER) {
                uint32_t new_id = 0u;
                int32_t offset = 0, width = 0, height = 0, stride = 0;
                uint32_t format = 0u;
                if (wl_msg_get_u32(&r, &new_id) != 0 ||
                    wl_msg_get_i32(&r, &offset) != 0 ||
                    wl_msg_get_i32(&r, &width) != 0 ||
                    wl_msg_get_i32(&r, &height) != 0 ||
                    wl_msg_get_i32(&r, &stride) != 0 ||
                    wl_msg_get_u32(&r, &format) != 0) {
                    wl_emit_error(c, hdr->object_id, 1u, "bad create_buffer args");
                    return;
                }
                if (offset < 0 || width <= 0 || height <= 0 || stride <= 0 ||
                    (format != WL_SHM_FORMAT_ARGB8888 && format != WL_SHM_FORMAT_XRGB8888) ||
                    (uint64_t)stride < (uint64_t)width * 4ull ||
                    (uint64_t)offset + (uint64_t)stride * (uint64_t)height > (uint64_t)pool->size) {
                    wl_emit_error(c, hdr->object_id, 1u, "shm buffer out of bounds");
                    return;
                }
                int bidx = -1;
                for (size_t i = 0u; i < WL_MAX_BUFFERS; i++) {
                    if (!comp->buffers[i].in_use) {
                        bidx = (int)i;
                        break;
                    }
                }
                if (bidx < 0 || obj_add(c, new_id, WL_OBJ_BUFFER, 1u, bidx) != 0) {
                    wl_emit_error(c, WL_DISPLAY_ID, 2u, "buffer table full");
                    return;
                }
                wl_shm_buffer_t *buf = &comp->buffers[bidx];
                buf->in_use = true;
                buf->client_idx = client_idx;
                buf->wl_id = new_id;
                buf->pool_idx = pidx;
                buf->offset = (uint32_t)offset;
                buf->width = (uint32_t)width;
                buf->height = (uint32_t)height;
                buf->stride = (uint32_t)stride;
                buf->format = format;
                pool->ref_count++;
            } else if (hdr->opcode == WL_SHM_POOL_REQ_DESTROY) {
                pool_unref(comp, pidx);
                obj_remove(c, hdr->object_id, true);
            } else if (hdr->opcode == WL_SHM_POOL_REQ_RESIZE) {
                int32_t new_size = 0;
                struct stat st;
                if (wl_msg_get_i32(&r, &new_size) != 0 ||
                    new_size <= 0 ||
                    (size_t)new_size < pool->size ||
                    (size_t)new_size > WL_SHM_MAX_POOL_SIZE ||
                    fstat(pool->fd, &st) != 0 ||
                    st.st_size < (off_t)new_size) {
                    wl_emit_error(c, hdr->object_id, 1u, "invalid shm pool resize");
                    return;
                }
                if ((size_t)new_size > pool->size) {
                    void *new_map = mmap(NULL, (size_t)new_size, PROT_READ, MAP_SHARED, pool->fd, 0);
                    if (new_map == MAP_FAILED) {
                        wl_emit_error(c, hdr->object_id, 2u, "shm resize mmap failed");
                        return;
                    }
                    (void)munmap(pool->map, pool->size);
                    pool->map = (uint8_t *)new_map;
                    pool->size = (size_t)new_size;
                }
            }
            break;
        }

        case WL_OBJ_BUFFER:
            if (hdr->opcode == WL_BUFFER_REQ_DESTROY) {
                buffer_free(comp, obj->ref_idx);
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_SURFACE: {
            const int sidx = obj->ref_idx;
            if (sidx < 0 || (size_t)sidx >= WL_MAX_SURFACES || !comp->surfaces[sidx].in_use) {
                wl_emit_error(c, hdr->object_id, 0u, "stale surface");
                return;
            }
            wl_surface_state_t *s = &comp->surfaces[sidx];
            switch (hdr->opcode) {
                case WL_SURFACE_REQ_DESTROY:
                    surface_destroy_bridge(comp, s);
                    if (c->ptr_focus_surface_id == s->wl_surface_id) {
                        c->ptr_focus_surface_id = 0u;
                    }
                    if (c->kb_focus_surface_id == s->wl_surface_id) {
                        c->kb_focus_surface_id = 0u;
                    }
                    memset(s, 0, sizeof(*s));
                    obj_remove(c, hdr->object_id, true);
                    break;

                case WL_SURFACE_REQ_ATTACH: {
                    uint32_t buf_id = 0u;
                    int32_t dx = 0, dy = 0;
                    if (wl_msg_get_u32(&r, &buf_id) == 0 &&
                        wl_msg_get_i32(&r, &dx) == 0 &&
                        wl_msg_get_i32(&r, &dy) == 0) {
                        s->pending_attach = true;
                        s->pending_buffer_id = buf_id;
                    }
                    break;
                }

                case WL_SURFACE_REQ_DAMAGE: {
                    int32_t x = 0, y = 0, w = 0, h = 0;
                    if (wl_msg_get_i32(&r, &x) == 0 &&
                        wl_msg_get_i32(&r, &y) == 0 &&
                        wl_msg_get_i32(&r, &w) == 0 &&
                        wl_msg_get_i32(&r, &h) == 0) {
                        const int64_t sc = s->buffer_scale > 0 ? s->buffer_scale : 1;
                        surface_accumulate_damage(s, (int64_t)x * sc, (int64_t)y * sc,
                                                  (int64_t)w * sc, (int64_t)h * sc);
                    }
                    break;
                }

                case WL_SURFACE_REQ_DAMAGE_BUFFER: {
                    int32_t x = 0, y = 0, w = 0, h = 0;
                    if (wl_msg_get_i32(&r, &x) == 0 &&
                        wl_msg_get_i32(&r, &y) == 0 &&
                        wl_msg_get_i32(&r, &w) == 0 &&
                        wl_msg_get_i32(&r, &h) == 0) {
                        surface_accumulate_damage(s, x, y, w, h);
                    }
                    break;
                }

                case WL_SURFACE_REQ_FRAME: {
                    uint32_t cb_id = 0u;
                    if (wl_msg_get_u32(&r, &cb_id) == 0 && cb_id != 0u) {
                        if (obj_add(c, cb_id, WL_OBJ_CALLBACK, 1u, sidx) == 0) {
                            if (s->pending_frame_cb_count < WL_MAX_FRAME_CBS) {
                                s->pending_frame_cbs[s->pending_frame_cb_count++] = cb_id;
                            } else {
                                wl_emit_callback_done(c, cb_id, monotonic_ms());
                                obj_remove(c, cb_id, false);
                            }
                        }
                    }
                    break;
                }

                case WL_SURFACE_REQ_SET_BUFFER_SCALE: {
                    int32_t sc = 1;
                    if (wl_msg_get_i32(&r, &sc) == 0 && sc > 0 && sc <= 16) {
                        s->buffer_scale = sc;
                    }
                    break;
                }

                case WL_SURFACE_REQ_COMMIT:
                    surface_commit(comp, c, client_idx, s);
                    break;

                default:
                    break;
            }
            break;
        }

        case WL_OBJ_XDG_WM_BASE:
            if (hdr->opcode == XDG_WM_BASE_REQ_DESTROY) {
                obj_remove(c, hdr->object_id, true);
            } else if (hdr->opcode == XDG_WM_BASE_REQ_CREATE_POSITIONER) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0) {
                    (void)obj_add(c, new_id, WL_OBJ_XDG_POSITIONER, obj->version, -1);
                }
            } else if (hdr->opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE) {
                uint32_t new_id = 0u, surf_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) != 0 ||
                    wl_msg_get_u32(&r, &surf_id) != 0) {
                    wl_emit_error(c, hdr->object_id, 1u, "bad get_xdg_surface");
                    return;
                }
                wl_obj_t *sobj = obj_find(c, surf_id);
                if (!sobj || sobj->kind != WL_OBJ_SURFACE || sobj->ref_idx < 0) {
                    wl_emit_error(c, hdr->object_id, 0u, "invalid wl_surface");
                    return;
                }
                if (obj_add(c, new_id, WL_OBJ_XDG_SURFACE, obj->version, sobj->ref_idx) != 0) {
                    wl_emit_error(c, WL_DISPLAY_ID, 0u, "duplicate xdg_surface id");
                    return;
                }
                comp->surfaces[sobj->ref_idx].xdg_surface_id = new_id;
            }
            break;

        case WL_OBJ_XDG_POSITIONER:
            if (hdr->opcode == XDG_POSITIONER_REQ_DESTROY) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_XDG_SURFACE: {
            const int sidx = obj->ref_idx;
            wl_surface_state_t *s =
                (sidx >= 0 && (size_t)sidx < WL_MAX_SURFACES && comp->surfaces[sidx].in_use)
                    ? &comp->surfaces[sidx]
                    : NULL;
            if (hdr->opcode == XDG_SURFACE_REQ_DESTROY) {
                if (s) s->xdg_surface_id = 0u;
                obj_remove(c, hdr->object_id, true);
            } else if (hdr->opcode == XDG_SURFACE_REQ_GET_TOPLEVEL) {
                uint32_t new_id = 0u;
                if (!s || wl_msg_get_u32(&r, &new_id) != 0 ||
                    obj_add(c, new_id, WL_OBJ_XDG_TOPLEVEL, obj->version, sidx) != 0) {
                    wl_emit_error(c, hdr->object_id, 0u, "bad get_toplevel");
                    return;
                }
                s->xdg_toplevel_id = new_id;
                s->has_toplevel = true;
            } else if (hdr->opcode == XDG_SURFACE_REQ_GET_POPUP) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0) {
                    (void)obj_add(c, new_id, WL_OBJ_XDG_POPUP, obj->version, sidx);
                }
            } else if (hdr->opcode == XDG_SURFACE_REQ_ACK_CONFIGURE) {
                uint32_t serial = 0u;
                if (s && wl_msg_get_u32(&r, &serial) == 0) {
                    s->last_acked_configure = serial;
                }
            }
            break;
        }

        case WL_OBJ_XDG_TOPLEVEL: {
            const int sidx = obj->ref_idx;
            wl_surface_state_t *s =
                (sidx >= 0 && (size_t)sidx < WL_MAX_SURFACES && comp->surfaces[sidx].in_use)
                    ? &comp->surfaces[sidx]
                    : NULL;
            if (hdr->opcode == XDG_TOPLEVEL_REQ_DESTROY) {
                if (s) {
                    surface_destroy_bridge(comp, s);
                    s->xdg_toplevel_id = 0u;
                    s->has_toplevel = false;
                }
                obj_remove(c, hdr->object_id, true);
            } else if (hdr->opcode == XDG_TOPLEVEL_REQ_SET_TITLE) {
                char title[256];
                if (s && wl_msg_get_string(&r, title, sizeof(title), NULL) == 0) {
                    copy_cstr(s->title, sizeof(s->title), title);
                    if (s->bridge_created) {
                        uint8_t payload[512];
                        uint32_t plen = 0u;
                        if (wlb_pack_surface_meta(s->title, s->app_id,
                                                  payload, sizeof(payload), &plen) == WLB_OK) {
                            (void)send_bridge_frame(comp, WLB_OP_SURFACE_META,
                                                    s->bridge_surface_id, payload, plen);
                        }
                    } else {
                        s->meta_dirty = true;
                    }
                }
            } else if (hdr->opcode == XDG_TOPLEVEL_REQ_SET_APP_ID) {
                char app_id[128];
                if (s && wl_msg_get_string(&r, app_id, sizeof(app_id), NULL) == 0) {
                    copy_cstr(s->app_id, sizeof(s->app_id), app_id);
                    if (s->bridge_created) {
                        uint8_t payload[512];
                        uint32_t plen = 0u;
                        if (wlb_pack_surface_meta(s->title, s->app_id,
                                                  payload, sizeof(payload), &plen) == WLB_OK) {
                            (void)send_bridge_frame(comp, WLB_OP_SURFACE_META,
                                                    s->bridge_surface_id, payload, plen);
                        }
                    } else {
                        s->meta_dirty = true;
                    }
                }
            }
            break;
        }

        case WL_OBJ_XDG_POPUP:
            if (hdr->opcode == XDG_POPUP_REQ_DESTROY) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_SEAT:
            if (hdr->opcode == WL_SEAT_REQ_GET_POINTER) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0 &&
                    obj_add(c, new_id, WL_OBJ_POINTER, obj->version, -1) == 0) {
                    c->pointer_id = new_id;
                    c->pointer_version = obj->version;
                }
            } else if (hdr->opcode == WL_SEAT_REQ_GET_KEYBOARD) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0 &&
                    obj_add(c, new_id, WL_OBJ_KEYBOARD, obj->version, -1) == 0) {
                    c->keyboard_id = new_id;
                    c->keyboard_version = obj->version;
                }
            } else if (hdr->opcode == WL_SEAT_REQ_GET_TOUCH) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0) {
                    (void)obj_add(c, new_id, WL_OBJ_TOUCH, obj->version, -1);
                }
            } else if (hdr->opcode == WL_SEAT_REQ_RELEASE) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_POINTER:
            if (hdr->opcode == WL_POINTER_REQ_RELEASE) {
                if (c->pointer_id == hdr->object_id) {
                    c->pointer_id = 0u;
                }
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_KEYBOARD:
            if (hdr->opcode == WL_KEYBOARD_REQ_RELEASE) {
                if (c->keyboard_id == hdr->object_id) {
                    c->keyboard_id = 0u;
                }
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_TOUCH:
            if (hdr->opcode == WL_TOUCH_REQ_RELEASE) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_OUTPUT:
            if (hdr->opcode == WL_OUTPUT_REQ_RELEASE) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_DATA_DEVICE_MGR:
            if (hdr->opcode == WL_DATA_MGR_REQ_CREATE_DATA_SOURCE) {
                uint32_t new_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0) {
                    int ds_idx = -1;
                    for (size_t i = 0u; i < WL_MAX_DATA_SOURCES; i++) {
                        if (!c->data_sources[i].in_use) {
                            ds_idx = (int)i;
                            break;
                        }
                    }
                    if (ds_idx >= 0 && obj_add(c, new_id, WL_OBJ_DATA_SOURCE, obj->version, ds_idx) == 0) {
                        memset(&c->data_sources[ds_idx], 0, sizeof(c->data_sources[ds_idx]));
                        c->data_sources[ds_idx].in_use = true;
                        c->data_sources[ds_idx].wl_id = new_id;
                    }
                }
            } else if (hdr->opcode == WL_DATA_MGR_REQ_GET_DATA_DEVICE) {
                uint32_t new_id = 0u, seat_id = 0u;
                if (wl_msg_get_u32(&r, &new_id) == 0 && wl_msg_get_u32(&r, &seat_id) == 0) {
                    if (obj_add(c, new_id, WL_OBJ_DATA_DEVICE, obj->version, -1) == 0) {
                        c->data_device_id = new_id;
                        offer_host_clipboard_to_client(comp, c);
                    }
                }
            }
            break;

        case WL_OBJ_DATA_SOURCE: {
            const int ds_idx = obj->ref_idx;
            if (hdr->opcode == WL_DATA_SOURCE_REQ_OFFER &&
                ds_idx >= 0 && (size_t)ds_idx < WL_MAX_DATA_SOURCES &&
                c->data_sources[ds_idx].in_use) {
                char mime[64];
                if (wl_msg_get_string(&r, mime, sizeof(mime), NULL) == 0) {
                    wl_data_source_t *ds = &c->data_sources[ds_idx];
                    if (strcmp(mime, "text/plain;charset=utf-8") == 0) {
                        ds->has_text_mime = true;
                        copy_cstr(ds->preferred_mime, sizeof(ds->preferred_mime), mime);
                    } else if (!ds->has_text_mime &&
                               (strcmp(mime, "text/plain") == 0 ||
                                strcmp(mime, "UTF8_STRING") == 0 ||
                                strcmp(mime, "STRING") == 0)) {
                        ds->has_text_mime = true;
                        copy_cstr(ds->preferred_mime, sizeof(ds->preferred_mime), mime);
                    }
                }
            } else if (hdr->opcode == WL_DATA_SOURCE_REQ_DESTROY) {
                if (ds_idx >= 0 && (size_t)ds_idx < WL_MAX_DATA_SOURCES) {
                    c->data_sources[ds_idx].in_use = false;
                }
                obj_remove(c, hdr->object_id, true);
            }
            break;
        }

        case WL_OBJ_DATA_DEVICE:
            if (hdr->opcode == WL_DATA_DEVICE_REQ_SET_SELECTION) {
                uint32_t src_id = 0u, serial = 0u;
                if (wl_msg_get_u32(&r, &src_id) == 0 && wl_msg_get_u32(&r, &serial) == 0) {
                    if (src_id != 0u) {
                        wl_obj_t *sobj = obj_find(c, src_id);
                        if (sobj && sobj->kind == WL_OBJ_DATA_SOURCE &&
                            sobj->ref_idx >= 0 && (size_t)sobj->ref_idx < WL_MAX_DATA_SOURCES) {
                            wl_data_source_t *ds = &c->data_sources[sobj->ref_idx];
                            if (ds->in_use && ds->has_text_mime) {
                                int pfd[2] = { -1, -1 };
                                if (pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0) {
                                    if (c->clip_read_fd >= 0) {
                                        close(c->clip_read_fd);
                                    }
                                    c->clip_read_fd = pfd[0];
                                    c->clip_read_len = 0u;

                                    uint8_t msg_buf[128];
                                    wl_msg_builder_t b;
                                    size_t mlen = 0u;
                                    wl_msg_init(&b, msg_buf, sizeof(msg_buf),
                                                src_id, WL_DATA_SOURCE_EVT_SEND);
                                    wl_msg_put_string(&b, ds->preferred_mime);
                                    if (wl_msg_finish(&b, &mlen) == 0) {
                                        (void)wl_conn_queue_msg_fd(&c->conn, msg_buf, mlen, pfd[1]);
                                    } else {
                                        close(pfd[1]);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (hdr->opcode == WL_DATA_DEVICE_REQ_RELEASE) {
                if (c->data_device_id == hdr->object_id) {
                    c->data_device_id = 0u;
                }
                obj_remove(c, hdr->object_id, true);
            }
            break;

        case WL_OBJ_DATA_OFFER:
            if (hdr->opcode == WL_DATA_OFFER_REQ_RECEIVE) {
                char mime[64];
                int out_fd = -1;
                (void)wl_msg_get_string(&r, mime, sizeof(mime), NULL);
                if (wl_conn_pop_fd(&c->conn, &out_fd) == 0 && out_fd >= 0) {
                    size_t sent = 0u;
                    while (sent < comp->host_clip_len) {
                        ssize_t w = write(out_fd, comp->host_clip_buf + sent,
                                          comp->host_clip_len - sent);
                        if (w < 0) {
                            if (errno == EINTR) continue;
                            break;
                        }
                        if (w == 0) break;
                        sent += (size_t)w;
                    }
                    close(out_fd);
                }
            } else if (hdr->opcode == WL_DATA_OFFER_REQ_DESTROY) {
                obj_remove(c, hdr->object_id, true);
            }
            break;

        default:
            break;
    }
}

/* =========================================================================
 * Incoming Host -> Guest `WL-BRIDGE v1` frame dispatcher
 * ========================================================================= */
static void handle_bridge_frame(compositor_t *comp, const wlb_frame_t *f) {
    uint8_t msg[256];
    wl_msg_builder_t b;

    switch (f->opcode) {
        case WLB_OP_CONFIGURE: {
            wlb_configure_t cfg;
            if (wlb_unpack_configure(f->payload, f->payload_len, &cfg) != WLB_OK) {
                return;
            }
            wl_surface_state_t *s = find_surface_by_bridge_id(comp, f->surface_id);
            if (!s) return;
            wl_client_t *c = &comp->clients[s->client_idx];
            if (!c->in_use || c->dead) return;

            s->configured_w = cfg.width;
            s->configured_h = cfg.height;

            uint32_t states[3];
            uint32_t scount = 0u;
            if (cfg.flags & WLB_CFG_MAXIMIZED) states[scount++] = XDG_TOPLEVEL_STATE_MAXIMIZED;
            if (cfg.flags & WLB_CFG_RESIZING)  states[scount++] = XDG_TOPLEVEL_STATE_RESIZING;
            if (cfg.flags & WLB_CFG_ACTIVATED) states[scount++] = XDG_TOPLEVEL_STATE_ACTIVATED;

            if (s->xdg_toplevel_id != 0u) {
                wl_msg_init(&b, msg, sizeof(msg), s->xdg_toplevel_id, XDG_TOPLEVEL_EVT_CONFIGURE);
                wl_msg_put_i32(&b, (int32_t)cfg.width);
                wl_msg_put_i32(&b, (int32_t)cfg.height);
                wl_msg_put_array(&b, states, scount * (uint32_t)sizeof(uint32_t));
                wl_send_builder(c, &b);
            }
            if (s->xdg_surface_id != 0u) {
                wl_msg_init(&b, msg, sizeof(msg), s->xdg_surface_id, XDG_SURFACE_EVT_CONFIGURE);
                wl_msg_put_u32(&b, comp->next_serial++);
                wl_send_builder(c, &b);
            }
            if ((cfg.flags & WLB_CFG_ACTIVATED) &&
                c->keyboard_id != 0u &&
                c->kb_focus_surface_id != s->wl_surface_id) {
                if (c->kb_focus_surface_id != 0u) {
                    wl_msg_init(&b, msg, sizeof(msg), c->keyboard_id, WL_KEYBOARD_EVT_LEAVE);
                    wl_msg_put_u32(&b, comp->next_serial++);
                    wl_msg_put_u32(&b, c->kb_focus_surface_id);
                    wl_send_builder(c, &b);
                }
                wl_msg_init(&b, msg, sizeof(msg), c->keyboard_id, WL_KEYBOARD_EVT_ENTER);
                wl_msg_put_u32(&b, comp->next_serial++);
                wl_msg_put_u32(&b, s->wl_surface_id);
                wl_msg_put_array(&b, NULL, 0u);
                wl_send_builder(c, &b);
                c->kb_focus_surface_id = s->wl_surface_id;
            }
            (void)wl_conn_flush(&c->conn);
            break;
        }

        case WLB_OP_CLOSE_REQ: {
            wl_surface_state_t *s = find_surface_by_bridge_id(comp, f->surface_id);
            if (!s || s->xdg_toplevel_id == 0u) return;
            wl_client_t *c = &comp->clients[s->client_idx];
            if (!c->in_use || c->dead) return;
            wl_msg_init(&b, msg, sizeof(msg), s->xdg_toplevel_id, XDG_TOPLEVEL_EVT_CLOSE);
            wl_send_builder(c, &b);
            (void)wl_conn_flush(&c->conn);
            break;
        }

        case WLB_OP_POINTER: {
            wlb_pointer_event_t ev;
            if (wlb_unpack_pointer(f->payload, f->payload_len, &ev) != WLB_OK) {
                return;
            }
            wl_surface_state_t *s = find_surface_by_bridge_id(comp, f->surface_id);
            if (!s) return;
            wl_client_t *c = &comp->clients[s->client_idx];
            if (!c->in_use || c->dead || c->pointer_id == 0u) return;

            const uint32_t now_ms = monotonic_ms();
            const int32_t fx = wl_fixed_from_int(ev.x);
            const int32_t fy = wl_fixed_from_int(ev.y);
            bool emitted = true;

            switch (ev.kind) {
                case WLB_PTR_ENTER:
                    wl_msg_init(&b, msg, sizeof(msg), c->pointer_id, WL_POINTER_EVT_ENTER);
                    wl_msg_put_u32(&b, comp->next_serial++);
                    wl_msg_put_u32(&b, s->wl_surface_id);
                    wl_msg_put_fixed(&b, fx);
                    wl_msg_put_fixed(&b, fy);
                    wl_send_builder(c, &b);
                    c->ptr_focus_surface_id = s->wl_surface_id;
                    break;

                case WLB_PTR_LEAVE:
                    wl_msg_init(&b, msg, sizeof(msg), c->pointer_id, WL_POINTER_EVT_LEAVE);
                    wl_msg_put_u32(&b, comp->next_serial++);
                    wl_msg_put_u32(&b, s->wl_surface_id);
                    wl_send_builder(c, &b);
                    if (c->ptr_focus_surface_id == s->wl_surface_id) {
                        c->ptr_focus_surface_id = 0u;
                    }
                    break;

                case WLB_PTR_MOTION:
                    wl_msg_init(&b, msg, sizeof(msg), c->pointer_id, WL_POINTER_EVT_MOTION);
                    wl_msg_put_u32(&b, now_ms);
                    wl_msg_put_fixed(&b, fx);
                    wl_msg_put_fixed(&b, fy);
                    wl_send_builder(c, &b);
                    break;

                case WLB_PTR_BUTTON:
                    wl_msg_init(&b, msg, sizeof(msg), c->pointer_id, WL_POINTER_EVT_BUTTON);
                    wl_msg_put_u32(&b, comp->next_serial++);
                    wl_msg_put_u32(&b, now_ms);
                    wl_msg_put_u32(&b, ev.button);
                    wl_msg_put_u32(&b, ev.state);
                    wl_send_builder(c, &b);
                    break;

                case WLB_PTR_AXIS:
                    wl_msg_init(&b, msg, sizeof(msg), c->pointer_id, WL_POINTER_EVT_AXIS);
                    wl_msg_put_u32(&b, now_ms);
                    wl_msg_put_u32(&b, 0u); /* vertical axis */
                    wl_msg_put_fixed(&b, wl_fixed_from_int(ev.axis_v));
                    wl_send_builder(c, &b);
                    break;

                default:
                    emitted = false;
                    break;
            }
            if (emitted && c->pointer_version >= 5u) {
                wl_msg_init(&b, msg, sizeof(msg), c->pointer_id, WL_POINTER_EVT_FRAME);
                wl_send_builder(c, &b);
            }
            (void)wl_conn_flush(&c->conn);
            break;
        }

        case WLB_OP_KEY: {
            wlb_key_event_t ev;
            if (wlb_unpack_key(f->payload, f->payload_len, &ev) != WLB_OK) {
                return;
            }
            wl_surface_state_t *s = find_surface_by_bridge_id(comp, f->surface_id);
            if (!s) return;
            wl_client_t *c = &comp->clients[s->client_idx];
            if (!c->in_use || c->dead || c->keyboard_id == 0u) return;

            if (c->kb_focus_surface_id != s->wl_surface_id) {
                if (c->kb_focus_surface_id != 0u) {
                    wl_msg_init(&b, msg, sizeof(msg), c->keyboard_id, WL_KEYBOARD_EVT_LEAVE);
                    wl_msg_put_u32(&b, comp->next_serial++);
                    wl_msg_put_u32(&b, c->kb_focus_surface_id);
                    wl_send_builder(c, &b);
                }
                wl_msg_init(&b, msg, sizeof(msg), c->keyboard_id, WL_KEYBOARD_EVT_ENTER);
                wl_msg_put_u32(&b, comp->next_serial++);
                wl_msg_put_u32(&b, s->wl_surface_id);
                wl_msg_put_array(&b, NULL, 0u);
                wl_send_builder(c, &b);
                c->kb_focus_surface_id = s->wl_surface_id;
            }

            wl_msg_init(&b, msg, sizeof(msg), c->keyboard_id, WL_KEYBOARD_EVT_KEY);
            wl_msg_put_u32(&b, comp->next_serial++);
            wl_msg_put_u32(&b, monotonic_ms());
            wl_msg_put_u32(&b, ev.linux_keycode);
            wl_msg_put_u32(&b, ev.state);
            wl_send_builder(c, &b);

            if (ev.mods_depressed != c->kb_mods_depressed) {
                c->kb_mods_depressed = ev.mods_depressed;
                wl_msg_init(&b, msg, sizeof(msg), c->keyboard_id, WL_KEYBOARD_EVT_MODIFIERS);
                wl_msg_put_u32(&b, comp->next_serial++);
                wl_msg_put_u32(&b, ev.mods_depressed);
                wl_msg_put_u32(&b, 0u);
                wl_msg_put_u32(&b, 0u);
                wl_msg_put_u32(&b, 0u);
                wl_send_builder(c, &b);
            }
            (void)wl_conn_flush(&c->conn);
            break;
        }

        case WLB_OP_CLIPBOARD_SYNC: {
            const size_t n = f->payload_len <= WLB_MAX_PAYLOAD ? f->payload_len : WLB_MAX_PAYLOAD;
            if (n > 0u) {
                memcpy(comp->host_clip_buf, f->payload, n);
            }
            comp->host_clip_len = n;
            comp->host_clip_valid = true;
            for (size_t i = 0u; i < WL_MAX_CLIENTS; i++) {
                if (comp->clients[i].in_use && !comp->clients[i].dead) {
                    offer_host_clipboard_to_client(comp, &comp->clients[i]);
                    (void)wl_conn_flush(&comp->clients[i].conn);
                }
            }
            break;
        }

        case WLB_OP_FRAME_DONE: {
            uint32_t ts = 0u;
            if (wlb_unpack_frame_done(f->payload, f->payload_len, &ts) != WLB_OK) {
                return;
            }
            wl_surface_state_t *s = find_surface_by_bridge_id(comp, f->surface_id);
            if (!s) return;
            wl_client_t *c = &comp->clients[s->client_idx];
            if (!c->in_use || c->dead) return;
            for (size_t i = 0u; i < s->active_frame_cb_count; i++) {
                uint32_t cb_id = s->active_frame_cbs[i];
                wl_emit_callback_done(c, cb_id, ts);
                obj_remove(c, cb_id, false);
            }
            s->active_frame_cb_count = 0u;
            (void)wl_conn_flush(&c->conn);
            break;
        }

        default:
            break;
    }
}

/* =========================================================================
 * Socket setup helpers
 * ========================================================================= */
static int open_wayland_listener(const char *sock_path) {
    if (!sock_path || sock_path[0] == '\0') {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    copy_cstr(addr.sun_path, sizeof(addr.sun_path), sock_path);

    /* Ensure parent directory exists. */
    char parent[PATH_MAX];
    copy_cstr(parent, sizeof(parent), sock_path);
    char *slash = strrchr(parent, '/');
    if (slash && slash != parent) {
        *slash = '\0';
        (void)mkdir(parent, 0755);
    }

    (void)unlink(sock_path);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    (void)chmod(sock_path, 0666);
    if (listen(fd, 16) != 0) {
        close(fd);
        (void)unlink(sock_path);
        return -1;
    }
    return fd;
}

static int connect_bridge_unix(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    copy_cstr(addr.sun_path, sizeof(addr.sun_path), path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    return fd;
}

static int connect_bridge_vsock(void) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = WLB_VMADDR_CID_HOST;
    addr.svm_port = WLB_VSOCK_PORT;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    return fd;
}

/* =========================================================================
 * Main Proxy Compositor Event Loop
 * ========================================================================= */
int wl_compositor_run(const wl_bridge_config_t *cfg, volatile int *stop_flag) {
    if (!cfg || !cfg->wayland_socket_path) {
        return -1;
    }

    compositor_t *comp = (compositor_t *)calloc(1u, sizeof(*comp));
    if (!comp) {
        return -1;
    }
    comp->listen_fd = -1;
    comp->bridge_fd = -1;
    comp->next_serial = 1u;
    comp->next_bridge_surface_id = 1u;
    comp->bridge_is_unix = (cfg->bridge_unix_path != NULL && cfg->bridge_unix_path[0] != '\0');
    comp->bridge_unix_path = cfg->bridge_unix_path;
    wlb_stream_init(&comp->bridge_rx);

    for (size_t i = 0u; i < WL_MAX_CLIENTS; i++) {
        comp->clients[i].conn.fd = -1;
        comp->clients[i].clip_read_fd = -1;
    }
    for (size_t i = 0u; i < WL_MAX_SHM_POOLS; i++) {
        comp->pools[i].fd = -1;
    }
    for (size_t i = 0u; i < WL_MAX_BUFFERS; i++) {
        comp->buffers[i].pool_idx = -1;
    }

    if (bridge_tx_init(&comp->bridge_tx) != 0) {
        free(comp);
        return -1;
    }

    comp->listen_fd = open_wayland_listener(cfg->wayland_socket_path);
    if (comp->listen_fd < 0) {
        bridge_tx_free(&comp->bridge_tx);
        free(comp);
        return -1;
    }

    if (comp->bridge_is_unix) {
        comp->bridge_fd = connect_bridge_unix(comp->bridge_unix_path);
        if (comp->bridge_fd < 0) {
            close(comp->listen_fd);
            (void)unlink(cfg->wayland_socket_path);
            bridge_tx_free(&comp->bridge_tx);
            free(comp);
            return -1;
        }
        send_bridge_hello(comp);
    } else {
        comp->bridge_fd = connect_bridge_vsock();
        if (comp->bridge_fd >= 0) {
            send_bridge_hello(comp);
        }
    }

    static wlb_frame_t bframe;

    while (!(*stop_flag)) {
        if (comp->bridge_fd < 0 && !comp->bridge_is_unix) {
            comp->bridge_fd = connect_bridge_vsock();
            if (comp->bridge_fd >= 0) {
                wlb_stream_init(&comp->bridge_rx);
                send_bridge_hello(comp);
            }
        }

        struct pollfd pfds[2u + WL_MAX_CLIENTS * 2u];
        int pfd_kind[2u + WL_MAX_CLIENTS * 2u]; /* 0=listen, 1=bridge, 2=client, 3=clip */
        int pfd_idx[2u + WL_MAX_CLIENTS * 2u];
        nfds_t nfds = 0u;

        pfds[nfds].fd = comp->listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_kind[nfds] = 0;
        pfd_idx[nfds] = 0;
        nfds++;

        if (comp->bridge_fd >= 0) {
            pfds[nfds].fd = comp->bridge_fd;
            pfds[nfds].events = POLLIN | (bridge_tx_pending(&comp->bridge_tx) > 0u ? POLLOUT : 0);
            pfds[nfds].revents = 0;
            pfd_kind[nfds] = 1;
            pfd_idx[nfds] = 0;
            nfds++;
        }

        for (size_t i = 0u; i < WL_MAX_CLIENTS; i++) {
            wl_client_t *c = &comp->clients[i];
            if (!c->in_use) continue;
            pfds[nfds].fd = c->conn.fd;
            pfds[nfds].events =
                POLLIN | ((c->conn.tx_len > 0u || c->conn.tx_fd_count > 0u) ? POLLOUT : 0);
            pfds[nfds].revents = 0;
            pfd_kind[nfds] = 2;
            pfd_idx[nfds] = (int)i;
            nfds++;

            if (c->clip_read_fd >= 0) {
                pfds[nfds].fd = c->clip_read_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                pfd_kind[nfds] = 3;
                pfd_idx[nfds] = (int)i;
                nfds++;
            }
        }

        int rc = poll(pfds, nfds, 100);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (rc == 0) {
            continue;
        }

        bool bridge_closed = false;
        for (nfds_t p = 0u; p < nfds; p++) {
            const short rev = pfds[p].revents;
            if (rev == 0) continue;

            if (pfd_kind[p] == 0) {
                /* Accept new Wayland clients. */
                for (;;) {
                    int cfd = accept4(comp->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) {
                        break;
                    }
                    int slot = -1;
                    for (size_t i = 0u; i < WL_MAX_CLIENTS; i++) {
                        if (!comp->clients[i].in_use) {
                            slot = (int)i;
                            break;
                        }
                    }
                    if (slot < 0) {
                        close(cfd);
                        continue;
                    }
                    wl_client_t *c = &comp->clients[slot];
                    memset(c, 0, sizeof(*c));
                    c->in_use = true;
                    c->clip_read_fd = -1;
                    c->next_server_id = 0xFF000000u;
                    wl_conn_init(&c->conn, cfd);
                    (void)obj_add(c, WL_DISPLAY_ID, WL_OBJ_DISPLAY, 1u, -1);
                }
            } else if (pfd_kind[p] == 1) {
                /* Host WL-BRIDGE socket. */
                if (rev & POLLOUT) {
                    if (bridge_tx_flush(comp) < 0) {
                        bridge_closed = true;
                    }
                }
                if (!bridge_closed && (rev & POLLIN)) {
                    uint8_t rbuf[8192];
                    ssize_t nr = read(comp->bridge_fd, rbuf, sizeof(rbuf));
                    if (nr > 0) {
                        wlb_stream_push(&comp->bridge_rx, rbuf, (size_t)nr);
                        while (wlb_stream_pop(&comp->bridge_rx, &bframe)) {
                            handle_bridge_frame(comp, &bframe);
                        }
                    } else if (nr == 0 ||
                               (nr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        bridge_closed = true;
                    }
                } else if (rev & (POLLHUP | POLLERR | POLLNVAL)) {
                    bridge_closed = true;
                }
            } else if (pfd_kind[p] == 2) {
                /* Wayland client socket. */
                const int cidx = pfd_idx[p];
                wl_client_t *c = &comp->clients[cidx];
                if (!c->in_use) continue;

                if (rev & POLLOUT) {
                    if (wl_conn_flush(&c->conn) < 0) {
                        c->dead = true;
                    }
                }
                if (!c->dead && (rev & POLLIN)) {
                    ssize_t nr = wl_conn_recv(&c->conn);
                    if (nr < 0) {
                        c->dead = true;
                    } else if (nr > 0) {
                        wl_msg_hdr_t hdr;
                        const uint8_t *payload = NULL;
                        int mrc = 0;
                        while (!c->dead && (mrc = wl_conn_pop_msg(&c->conn, &hdr, &payload)) == 1) {
                            handle_client_msg(comp, cidx, &hdr, payload);
                        }
                        if (mrc < 0) {
                            c->dead = true;
                        } else if (!c->dead) {
                            if (wl_conn_flush(&c->conn) < 0) {
                                c->dead = true;
                            }
                        }
                    }
                } else if (rev & (POLLHUP | POLLERR | POLLNVAL)) {
                    c->dead = true;
                }

                if (c->dead) {
                    client_disconnect(comp, cidx);
                }
            } else if (pfd_kind[p] == 3) {
                /* Clipboard pipe read from Wayland client's wl_data_source.send. */
                const int cidx = pfd_idx[p];
                wl_client_t *c = &comp->clients[cidx];
                if (!c->in_use || c->clip_read_fd < 0) continue;

                bool finished = false;
                for (;;) {
                    size_t avail = WLB_MAX_PAYLOAD - c->clip_read_len;
                    if (avail == 0u) {
                        finished = true;
                        break;
                    }
                    ssize_t nr = read(c->clip_read_fd,
                                      c->clip_read_buf + c->clip_read_len,
                                      avail);
                    if (nr > 0) {
                        c->clip_read_len += (size_t)nr;
                    } else if (nr == 0) {
                        finished = true;
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                            break;
                        }
                        finished = true;
                        break;
                    }
                }
                if (finished || (rev & (POLLHUP | POLLERR))) {
                    close(c->clip_read_fd);
                    c->clip_read_fd = -1;
                    if (c->clip_read_len > 0u) {
                        (void)send_bridge_frame(comp, WLB_OP_CLIPBOARD_SET, 0u,
                                                c->clip_read_buf, (uint32_t)c->clip_read_len);
                    }
                    c->clip_read_len = 0u;
                }
            }
        }

        if (bridge_closed) {
            if (comp->bridge_fd >= 0) {
                close(comp->bridge_fd);
                comp->bridge_fd = -1;
            }
            if (comp->bridge_is_unix) {
                break;
            }
        }
    }

    /* Clean teardown: flush bridge, disconnect all clients (unmaps SHM + closes FDs), unlink socket. */
    for (size_t i = 0u; i < WL_MAX_CLIENTS; i++) {
        if (comp->clients[i].in_use) {
            client_disconnect(comp, (int)i);
        }
    }
    if (comp->bridge_fd >= 0) {
        (void)bridge_tx_flush(comp);
        close(comp->bridge_fd);
        comp->bridge_fd = -1;
    }
    if (comp->listen_fd >= 0) {
        close(comp->listen_fd);
        comp->listen_fd = -1;
    }
    (void)unlink(cfg->wayland_socket_path);
    bridge_tx_free(&comp->bridge_tx);
    free(comp);
    return 0;
}
