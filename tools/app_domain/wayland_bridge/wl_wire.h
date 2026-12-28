/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Pure C11 Wayland Binary Wire Protocol Codec, `SCM_RIGHTS` FD-passing
 * Unix-socket transport, and Proxy Compositor API.
 *
 * Implements standard Wayland core (`wayland.xml`) & `xdg-shell` binary
 * framing with ZERO external libraries (no `libwayland-server`).
 */
#ifndef RUSTIC_WL_WIRE_H
#define RUSTIC_WL_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* =========================================================================
 * Wayland protocol constants & standard opcodes
 * ========================================================================= */
#define WL_DISPLAY_ID 1u
#define WL_MSG_HDR_LEN 8u
#define WL_MSG_MAX_LEN 4096u

/* Global names advertised via `wl_registry.global` */
enum wl_global_name {
    WL_GLOBAL_COMPOSITOR          = 1u,
    WL_GLOBAL_SHM                 = 2u,
    WL_GLOBAL_XDG_WM_BASE         = 3u,
    WL_GLOBAL_SEAT                = 4u,
    WL_GLOBAL_DATA_DEVICE_MANAGER = 5u,
    WL_GLOBAL_OUTPUT              = 6u
};

/* Global interface versions */
#define WL_VER_COMPOSITOR          4u
#define WL_VER_SHM                 1u
#define WL_VER_XDG_WM_BASE         2u
#define WL_VER_SEAT                5u
#define WL_VER_DATA_DEVICE_MANAGER 3u
#define WL_VER_OUTPUT              2u

/* wl_display (id = 1) */
#define WL_DISPLAY_REQ_SYNC         0u
#define WL_DISPLAY_REQ_GET_REGISTRY 1u
#define WL_DISPLAY_EVT_ERROR        0u
#define WL_DISPLAY_EVT_DELETE_ID    1u

/* wl_registry */
#define WL_REGISTRY_REQ_BIND          0u
#define WL_REGISTRY_EVT_GLOBAL        0u
#define WL_REGISTRY_EVT_GLOBAL_REMOVE 1u

/* wl_callback */
#define WL_CALLBACK_EVT_DONE 0u

/* wl_compositor */
#define WL_COMPOSITOR_REQ_CREATE_SURFACE 0u
#define WL_COMPOSITOR_REQ_CREATE_REGION  1u

/* wl_region */
#define WL_REGION_REQ_DESTROY  0u
#define WL_REGION_REQ_ADD      1u
#define WL_REGION_REQ_SUBTRACT 2u

/* wl_shm */
#define WL_SHM_REQ_CREATE_POOL 0u
#define WL_SHM_REQ_RELEASE     1u
#define WL_SHM_EVT_FORMAT      0u
#define WL_SHM_FORMAT_ARGB8888 0u
#define WL_SHM_FORMAT_XRGB8888 1u

/* wl_shm_pool */
#define WL_SHM_POOL_REQ_CREATE_BUFFER 0u
#define WL_SHM_POOL_REQ_DESTROY       1u
#define WL_SHM_POOL_REQ_RESIZE        2u

/* wl_buffer */
#define WL_BUFFER_REQ_DESTROY 0u
#define WL_BUFFER_EVT_RELEASE 0u

/* wl_surface */
#define WL_SURFACE_REQ_DESTROY              0u
#define WL_SURFACE_REQ_ATTACH               1u
#define WL_SURFACE_REQ_DAMAGE               2u
#define WL_SURFACE_REQ_FRAME                3u
#define WL_SURFACE_REQ_SET_OPAQUE_REGION    4u
#define WL_SURFACE_REQ_SET_INPUT_REGION     5u
#define WL_SURFACE_REQ_COMMIT               6u
#define WL_SURFACE_REQ_SET_BUFFER_TRANSFORM 7u
#define WL_SURFACE_REQ_SET_BUFFER_SCALE     8u
#define WL_SURFACE_REQ_DAMAGE_BUFFER        9u
#define WL_SURFACE_EVT_ENTER                0u
#define WL_SURFACE_EVT_LEAVE                1u

/* xdg_wm_base */
#define XDG_WM_BASE_REQ_DESTROY           0u
#define XDG_WM_BASE_REQ_CREATE_POSITIONER 1u
#define XDG_WM_BASE_REQ_GET_XDG_SURFACE   2u
#define XDG_WM_BASE_REQ_PONG              3u
#define XDG_WM_BASE_EVT_PING              0u

/* xdg_positioner */
#define XDG_POSITIONER_REQ_DESTROY 0u

/* xdg_surface */
#define XDG_SURFACE_REQ_DESTROY             0u
#define XDG_SURFACE_REQ_GET_TOPLEVEL        1u
#define XDG_SURFACE_REQ_GET_POPUP           2u
#define XDG_SURFACE_REQ_SET_WINDOW_GEOMETRY 3u
#define XDG_SURFACE_REQ_ACK_CONFIGURE       4u
#define XDG_SURFACE_EVT_CONFIGURE           0u

/* xdg_toplevel */
#define XDG_TOPLEVEL_REQ_DESTROY    0u
#define XDG_TOPLEVEL_REQ_SET_PARENT 1u
#define XDG_TOPLEVEL_REQ_SET_TITLE  2u
#define XDG_TOPLEVEL_REQ_SET_APP_ID 3u
#define XDG_TOPLEVEL_EVT_CONFIGURE  0u
#define XDG_TOPLEVEL_EVT_CLOSE      1u

#define XDG_TOPLEVEL_STATE_MAXIMIZED  1u
#define XDG_TOPLEVEL_STATE_FULLSCREEN 2u
#define XDG_TOPLEVEL_STATE_RESIZING   3u
#define XDG_TOPLEVEL_STATE_ACTIVATED  4u

/* xdg_popup */
#define XDG_POPUP_REQ_DESTROY 0u

/* wl_seat */
#define WL_SEAT_REQ_GET_POINTER  0u
#define WL_SEAT_REQ_GET_KEYBOARD 1u
#define WL_SEAT_REQ_GET_TOUCH    2u
#define WL_SEAT_REQ_RELEASE      3u
#define WL_SEAT_EVT_CAPABILITIES 0u
#define WL_SEAT_EVT_NAME         1u

#define WL_SEAT_CAP_POINTER  1u
#define WL_SEAT_CAP_KEYBOARD 2u

/* wl_pointer */
#define WL_POINTER_REQ_SET_CURSOR 0u
#define WL_POINTER_REQ_RELEASE    1u
#define WL_POINTER_EVT_ENTER      0u
#define WL_POINTER_EVT_LEAVE      1u
#define WL_POINTER_EVT_MOTION     2u
#define WL_POINTER_EVT_BUTTON     3u
#define WL_POINTER_EVT_AXIS       4u
#define WL_POINTER_EVT_FRAME      5u

/* wl_keyboard */
#define WL_KEYBOARD_REQ_RELEASE   0u
#define WL_KEYBOARD_EVT_KEYMAP    0u
#define WL_KEYBOARD_EVT_ENTER     1u
#define WL_KEYBOARD_EVT_LEAVE     2u
#define WL_KEYBOARD_EVT_KEY       3u
#define WL_KEYBOARD_EVT_MODIFIERS 4u

/* wl_touch */
#define WL_TOUCH_REQ_RELEASE 0u

/* wl_output */
#define WL_OUTPUT_REQ_RELEASE  0u
#define WL_OUTPUT_EVT_GEOMETRY 0u
#define WL_OUTPUT_EVT_MODE     1u
#define WL_OUTPUT_EVT_DONE     2u
#define WL_OUTPUT_EVT_SCALE    3u

#define WL_OUTPUT_MODE_CURRENT   1u
#define WL_OUTPUT_MODE_PREFERRED 2u

/* wl_data_device_manager / wl_data_source / wl_data_device / wl_data_offer */
#define WL_DATA_MGR_REQ_CREATE_DATA_SOURCE 0u
#define WL_DATA_MGR_REQ_GET_DATA_DEVICE    1u

#define WL_DATA_SOURCE_REQ_OFFER       0u
#define WL_DATA_SOURCE_REQ_DESTROY     1u
#define WL_DATA_SOURCE_REQ_SET_ACTIONS 2u
#define WL_DATA_SOURCE_EVT_TARGET      0u
#define WL_DATA_SOURCE_EVT_SEND        1u

#define WL_DATA_DEVICE_REQ_START_DRAG    0u
#define WL_DATA_DEVICE_REQ_SET_SELECTION 1u
#define WL_DATA_DEVICE_REQ_RELEASE       2u
#define WL_DATA_DEVICE_EVT_DATA_OFFER    0u
#define WL_DATA_DEVICE_EVT_SELECTION     5u

#define WL_DATA_OFFER_REQ_ACCEPT      0u
#define WL_DATA_OFFER_REQ_RECEIVE     1u
#define WL_DATA_OFFER_REQ_DESTROY     2u
#define WL_DATA_OFFER_REQ_FINISH      3u
#define WL_DATA_OFFER_REQ_SET_ACTIONS 4u
#define WL_DATA_OFFER_EVT_OFFER       0u

/* Fixed-point 24.8 conversion helpers */
static inline int32_t wl_fixed_from_int(int32_t v) {
    return (int32_t)((uint32_t)v << 8u);
}

static inline int32_t wl_fixed_to_int(int32_t fixed) {
    return fixed / 256;
}

/* =========================================================================
 * Wayland message builder & reader
 * ========================================================================= */
typedef struct wl_msg_builder {
    uint8_t *buf;
    size_t cap;
    size_t len;
    uint32_t object_id;
    uint16_t opcode;
    bool overflow;
} wl_msg_builder_t;

typedef struct wl_msg_hdr {
    uint32_t object_id;
    uint16_t opcode;
    uint16_t size;
} wl_msg_hdr_t;

typedef struct wl_msg_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} wl_msg_reader_t;

void wl_msg_init(wl_msg_builder_t *b,
                 uint8_t *buf,
                 size_t cap,
                 uint32_t object_id,
                 uint16_t opcode);
void wl_msg_put_u32(wl_msg_builder_t *b, uint32_t v);
void wl_msg_put_i32(wl_msg_builder_t *b, int32_t v);
void wl_msg_put_fixed(wl_msg_builder_t *b, int32_t fixed_val);
void wl_msg_put_string(wl_msg_builder_t *b, const char *str);
void wl_msg_put_array(wl_msg_builder_t *b, const void *data, uint32_t len);
int wl_msg_finish(wl_msg_builder_t *b, size_t *out_len);

void wl_msg_reader_init(wl_msg_reader_t *r, const uint8_t *payload, size_t len);
int wl_msg_get_u32(wl_msg_reader_t *r, uint32_t *out);
int wl_msg_get_i32(wl_msg_reader_t *r, int32_t *out);
int wl_msg_get_string(wl_msg_reader_t *r, char *out, size_t cap, uint32_t *out_len);
int wl_msg_get_array(wl_msg_reader_t *r, const uint8_t **out_ptr, uint32_t *out_len);

/* =========================================================================
 * Non-blocking AF_UNIX Wayland connection with SCM_RIGHTS FD queues
 * ========================================================================= */
#define WL_CONN_RX_CAP 65536u
#define WL_CONN_TX_CAP 65536u
#define WL_CONN_MAX_FDS 64u

typedef struct wl_conn {
    int fd;
    uint8_t rx_buf[WL_CONN_RX_CAP];
    size_t rx_pos;
    size_t rx_len;

    int rx_fds[WL_CONN_MAX_FDS];
    size_t rx_fd_head;
    size_t rx_fd_count;

    uint8_t tx_buf[WL_CONN_TX_CAP];
    size_t tx_head;
    size_t tx_len;

    int tx_fds[WL_CONN_MAX_FDS];
    size_t tx_fd_head;
    size_t tx_fd_count;
} wl_conn_t;

void wl_conn_init(wl_conn_t *c, int fd);
void wl_conn_close(wl_conn_t *c);

/* Reads bytes and any SCM_RIGHTS FDs. Returns >0 bytes read, 0 on EAGAIN, -1 on EOF/error. */
ssize_t wl_conn_recv(wl_conn_t *c);

/* Pops the next complete Wayland message. Returns 1 if popped, 0 if incomplete, -1 if malformed. */
int wl_conn_pop_msg(wl_conn_t *c, wl_msg_hdr_t *out_hdr, const uint8_t **out_payload);

/* Pops one received SCM_RIGHTS FD (caller owns it). Returns 0 on success, -1 if none queued. */
int wl_conn_pop_fd(wl_conn_t *c, int *out_fd);

/* Queues a Wayland message (and optional FD; ownership transferred to conn). */
int wl_conn_queue_msg(wl_conn_t *c, const uint8_t *msg, size_t len);
int wl_conn_queue_msg_fd(wl_conn_t *c, const uint8_t *msg, size_t len, int send_fd);

/* Flushes queued bytes/FDs. Returns 0 on ok/EAGAIN, -1 on fatal write error. */
int wl_conn_flush(wl_conn_t *c);

/* =========================================================================
 * Proxy Compositor Server (`compositor.c`)
 * ========================================================================= */
#define WL_MAX_CLIENTS  16u
#define WL_MAX_SURFACES 32u

typedef struct wl_bridge_config {
    const char *wayland_socket_path;
    const char *bridge_unix_path; /* NULL => guest AF_VSOCK CID 2 port 5102 */
} wl_bridge_config_t;

/* Runs the proxy compositor event loop until `*stop_flag` becomes non-zero or bridge EOF. */
int wl_compositor_run(const wl_bridge_config_t *cfg, volatile int *stop_flag);

#endif /* RUSTIC_WL_WIRE_H */
