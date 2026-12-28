/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Seamless Wayland Bridge (`WL-BRIDGE v1`) Wire Protocol Codec.
 *
 * Byte-for-byte compatible with `apps/app-vm-srv/src/wl_bridge.rs`.
 *
 * Wire layout (little-endian):
 *   [0..4]               magic = "RWLB" (0x52, 0x57, 0x4C, 0x42)
 *   [4..6]               version = 1 (u16 LE)
 *   [6..8]               opcode (u16 LE)
 *   [8..12]              surface_id (u32 LE)
 *   [12..16]             payload_len (u32 LE, <= 65536)
 *   [16..16+payload_len] payload
 *   [16+payload_len..+4] crc32 (u32 LE, IEEE 802.3 poly 0xEDB88320 over [0..16+payload_len])
 */
#ifndef RUSTIC_WL_BRIDGE_PROTO_H
#define RUSTIC_WL_BRIDGE_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* =========================================================================
 * WL-BRIDGE v1 wire constants (little-endian)
 * ========================================================================= */
#define WLB_MAGIC_0 0x52u /* 'R' */
#define WLB_MAGIC_1 0x57u /* 'W' */
#define WLB_MAGIC_2 0x4Cu /* 'L' */
#define WLB_MAGIC_3 0x42u /* 'B' */

#define WLB_VERSION     1u
#define WLB_HEADER_LEN  16u
#define WLB_CRC_LEN     4u
#define WLB_OVERHEAD    (WLB_HEADER_LEN + WLB_CRC_LEN)
#define WLB_MAX_PAYLOAD 65536u
#define WLB_MAX_FRAME   (WLB_OVERHEAD + WLB_MAX_PAYLOAD)

/* Power-of-two streaming ring buffer capacity (128 KiB, > WLB_MAX_FRAME). */
#define WLB_STREAM_CAP 131072u

/* VirtIO-vsock addressing */
#define WLB_VMADDR_CID_HOST 2u
#define WLB_VSOCK_PORT      5102u

/* Tile header & flags */
#define WLB_TILE_HEADER_LEN      20u
#define WLB_TILE_MAX_PIXEL_BYTES (WLB_MAX_PAYLOAD - WLB_TILE_HEADER_LEN)
#define WLB_TILE_RESET           1u
#define WLB_TILE_COMMIT          2u

/* Configure flags */
#define WLB_CFG_ACTIVATED 1u
#define WLB_CFG_MAXIMIZED 2u
#define WLB_CFG_RESIZING  4u

/* Pointer event kinds */
#define WLB_PTR_ENTER  1u
#define WLB_PTR_LEAVE  2u
#define WLB_PTR_MOTION 3u
#define WLB_PTR_BUTTON 4u
#define WLB_PTR_AXIS   5u

/* Opcodes (u16 LE) */
enum wlb_opcode {
    /* Guest -> Host */
    WLB_OP_HELLO           = 0x0001u,
    WLB_OP_SURFACE_CREATE  = 0x0010u,
    WLB_OP_SURFACE_META    = 0x0011u,
    WLB_OP_SURFACE_DESTROY = 0x0012u,
    WLB_OP_SURFACE_TILE    = 0x0013u,
    WLB_OP_CLIPBOARD_SET   = 0x0014u,

    /* Host -> Guest */
    WLB_OP_CONFIGURE       = 0x0020u,
    WLB_OP_CLOSE_REQ       = 0x0021u,
    WLB_OP_POINTER         = 0x0022u,
    WLB_OP_KEY             = 0x0023u,
    WLB_OP_CLIPBOARD_SYNC  = 0x0024u,
    WLB_OP_FRAME_DONE      = 0x0025u
};

/* Codec error codes */
enum wlb_error {
    WLB_OK                    = 0,
    WLB_ERR_TOO_SHORT         = -1,
    WLB_ERR_BAD_MAGIC         = -2,
    WLB_ERR_BAD_VERSION       = -3,
    WLB_ERR_PAYLOAD_TOO_LARGE = -4,
    WLB_ERR_BAD_CRC           = -5,
    WLB_ERR_BUF_TOO_SMALL     = -6,
    WLB_ERR_INVALID_ARG       = -7
};

typedef struct wlb_frame {
    uint16_t opcode;
    uint32_t surface_id;
    uint32_t payload_len;
    /* Extra trailing NUL byte so text payloads are always safe C strings. */
    uint8_t payload[WLB_MAX_PAYLOAD + 1u];
} wlb_frame_t;

typedef struct wlb_stream {
    uint8_t buf[WLB_STREAM_CAP];
    size_t head;
    size_t len;
    uint64_t frames_decoded;
    uint64_t crc_errors;
    uint64_t header_errors;
    uint64_t bytes_resynced;
    uint64_t bytes_dropped_overflow;
} wlb_stream_t;

/* Typed payload structures */
typedef struct wlb_surface_create {
    uint32_t width;
    uint32_t height;
    char title[256];
    char app_id[128];
} wlb_surface_create_t;

typedef struct wlb_surface_meta {
    char title[256];
    char app_id[128];
} wlb_surface_meta_t;

typedef struct wlb_tile_hdr {
    uint32_t dst_x;
    uint32_t dst_y;
    uint32_t width;
    uint32_t height;
    uint32_t flags;
} wlb_tile_hdr_t;

typedef struct wlb_configure {
    uint32_t width;
    uint32_t height;
    uint32_t flags;
} wlb_configure_t;

typedef struct wlb_pointer_event {
    uint32_t kind;
    int32_t x;
    int32_t y;
    uint32_t button;
    uint32_t state;
    int32_t axis_v;
} wlb_pointer_event_t;

typedef struct wlb_key_event {
    uint32_t linux_keycode;
    uint32_t state;
    uint32_t mods_depressed;
    uint32_t utf8_codepoint;
} wlb_key_event_t;

/* =========================================================================
 * IEEE 802.3 CRC-32 & WL-BRIDGE v1 framing API
 * ========================================================================= */
uint32_t wlb_crc32(const uint8_t *data, size_t len);
uint32_t wlb_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len);

int wlb_encode(uint16_t opcode,
               uint32_t surface_id,
               const uint8_t *payload,
               uint32_t payload_len,
               uint8_t *out_buf,
               size_t out_cap,
               size_t *out_len);

int wlb_decode(const uint8_t *buf, size_t len, wlb_frame_t *out_frame);

void wlb_stream_init(wlb_stream_t *s);
void wlb_stream_push(wlb_stream_t *s, const uint8_t *data, size_t len);
/* Returns 1 if a complete validated frame was popped into *out_frame, 0 otherwise. */
int wlb_stream_pop(wlb_stream_t *s, wlb_frame_t *out_frame);

/* =========================================================================
 * Typed payload helpers
 * ========================================================================= */
int wlb_pack_surface_create(uint32_t width,
                            uint32_t height,
                            const char *title,
                            const char *app_id,
                            uint8_t *out,
                            size_t cap,
                            uint32_t *out_len);

int wlb_unpack_surface_create(const uint8_t *payload,
                              uint32_t len,
                              wlb_surface_create_t *out);

int wlb_pack_surface_meta(const char *title,
                          const char *app_id,
                          uint8_t *out,
                          size_t cap,
                          uint32_t *out_len);

int wlb_unpack_surface_meta(const uint8_t *payload,
                            uint32_t len,
                            wlb_surface_meta_t *out);

int wlb_unpack_tile_hdr(const uint8_t *payload,
                        uint32_t len,
                        wlb_tile_hdr_t *out,
                        const uint8_t **out_pixels,
                        uint32_t *out_pixels_len);

int wlb_pack_configure(uint32_t width,
                       uint32_t height,
                       uint32_t flags,
                       uint8_t *out,
                       size_t cap,
                       uint32_t *out_len);

int wlb_unpack_configure(const uint8_t *payload,
                         uint32_t len,
                         wlb_configure_t *out);

int wlb_pack_pointer(const wlb_pointer_event_t *ev,
                     uint8_t *out,
                     size_t cap,
                     uint32_t *out_len);

int wlb_unpack_pointer(const uint8_t *payload,
                       uint32_t len,
                       wlb_pointer_event_t *out);

int wlb_pack_key(const wlb_key_event_t *ev,
                 uint8_t *out,
                 size_t cap,
                 uint32_t *out_len);

int wlb_unpack_key(const uint8_t *payload,
                   uint32_t len,
                   wlb_key_event_t *out);

int wlb_pack_frame_done(uint32_t timestamp_ms,
                        uint8_t *out,
                        size_t cap,
                        uint32_t *out_len);

int wlb_unpack_frame_done(const uint8_t *payload,
                          uint32_t len,
                          uint32_t *out_timestamp_ms);

/* =========================================================================
 * Bounded (<= 65536-byte) dirty-rect tile slicer
 * ========================================================================= */
typedef int (*wlb_tile_emit_fn)(void *ctx,
                                uint32_t surface_id,
                                const uint8_t *tile_payload,
                                uint32_t tile_payload_len);

/*
 * Clamps `(dmg_x, dmg_y, dmg_w, dmg_h)` to `[0, buf_w] x [0, buf_h]`,
 * slices damaged pixels into `WLB_OP_SURFACE_TILE` payloads each satisfying
 * `20 + tile_w * tile_h * 4 <= 65536`, forces alpha `0xFF` when
 * `force_opaque_alpha` is true (`XRGB8888`), sets `WLB_TILE_RESET` on the
 * first tile when `reset_surface` is true, and sets `WLB_TILE_COMMIT` on the
 * final tile.
 */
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
                            size_t *out_tile_count);

#endif /* RUSTIC_WL_BRIDGE_PROTO_H */
