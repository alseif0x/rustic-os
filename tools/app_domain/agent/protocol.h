/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Linux App-Domain Guest Agent (`rustic-app-agent`) Wire Protocol
 * (`APP-CTRL v1`) and Internal Subsystem APIs.
 *
 * Byte-for-byte compatible with `apps/driver-vm-srv/src/app_ctrl.rs`.
 */
#ifndef RUSTIC_APP_PROTOCOL_H
#define RUSTIC_APP_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* =========================================================================
 * APP-CTRL v1 wire constants (little-endian)
 * ========================================================================= */
#define APP_CTRL_MAGIC_0 0x52u /* 'R' */
#define APP_CTRL_MAGIC_1 0x41u /* 'A' */
#define APP_CTRL_MAGIC_2 0x50u /* 'P' */
#define APP_CTRL_MAGIC_3 0x50u /* 'P' */

#define APP_CTRL_VERSION     1u
#define APP_CTRL_HEADER_LEN  16u
#define APP_CTRL_CRC_LEN     4u
#define APP_CTRL_OVERHEAD    (APP_CTRL_HEADER_LEN + APP_CTRL_CRC_LEN)
#define APP_CTRL_MAX_PAYLOAD 65536u
#define APP_CTRL_MAX_FRAME   (APP_CTRL_OVERHEAD + APP_CTRL_MAX_PAYLOAD)

/* Power-of-two streaming ring buffer capacity (128 KiB, > APP_CTRL_MAX_FRAME). */
#define APP_STREAM_CAP 131072u

/* VirtIO-vsock ports & CIDs */
#define APP_VMADDR_CID_HOST   2u
#define VSOCK_PORT_APP_CTRL   5100u
#define VSOCK_PORT_CLIPBOARD  5101u
#define VSOCK_PORT_WAYLAND    5102u

/* Opcodes (u16 LE) */
enum app_opcode {
    APP_OP_HELLO           = 0x0001u,
    APP_OP_READY           = 0x0002u,
    APP_OP_LIST_APPS_REQ   = 0x0010u,
    APP_OP_LIST_APPS_RESP  = 0x0011u,
    APP_OP_LAUNCH_REQ      = 0x0012u,
    APP_OP_LAUNCH_RESP     = 0x0013u,
    APP_OP_LIST_PROCS_REQ  = 0x0014u,
    APP_OP_LIST_PROCS_RESP = 0x0015u,
    APP_OP_KILL_REQ        = 0x0016u,
    APP_OP_KILL_RESP       = 0x0017u,
    APP_OP_CLIPBOARD_SYNC  = 0x0020u,
    APP_OP_PING            = 0x00FEu,
    APP_OP_PONG            = 0x00FFu,
    APP_OP_SHUTDOWN_REQ    = 0x0100u
};

/* Codec error codes */
enum app_error {
    APP_OK                    = 0,
    APP_ERR_TOO_SHORT         = -1,
    APP_ERR_BAD_MAGIC         = -2,
    APP_ERR_BAD_VERSION       = -3,
    APP_ERR_PAYLOAD_TOO_LARGE = -4,
    APP_ERR_BAD_CRC           = -5,
    APP_ERR_BUF_TOO_SMALL     = -6,
    APP_ERR_INVALID_ARG       = -7
};

typedef struct app_frame {
    uint16_t opcode;
    uint32_t seq;
    uint32_t payload_len;
    /* Extra trailing NUL byte so text payloads are always safe C strings. */
    uint8_t payload[APP_CTRL_MAX_PAYLOAD + 1u];
} app_frame_t;

typedef struct app_stream {
    uint8_t buf[APP_STREAM_CAP];
    size_t head;
    size_t len;
    uint64_t frames_decoded;
    uint64_t crc_errors;
    uint64_t header_errors;
    uint64_t bytes_resynced;
    uint64_t bytes_dropped_overflow;
} app_stream_t;

uint32_t app_crc32(const uint8_t *data, size_t len);
uint32_t app_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len);

int app_ctrl_encode(uint16_t opcode,
                    uint32_t seq,
                    const uint8_t *payload,
                    uint32_t payload_len,
                    uint8_t *out_buf,
                    size_t out_cap,
                    size_t *out_len);

int app_ctrl_decode(const uint8_t *buf, size_t len, app_frame_t *out_frame);

void app_stream_init(app_stream_t *s);
void app_stream_push(app_stream_t *s, const uint8_t *data, size_t len);
/* Returns 1 if a complete validated frame was popped into *out_frame, 0 otherwise. */
int app_stream_pop(app_stream_t *s, app_frame_t *out_frame);

/* =========================================================================
 * XDG `.desktop` Scanner (`desktop_scan.c`)
 * ========================================================================= */
#define APP_MAX_DESKTOP_APPS 128u

typedef struct desktop_app {
    char id[64];
    char name[128];
    char exec[256];
    char icon[128];
    char categories[128];
} desktop_app_t;

typedef struct desktop_catalog {
    size_t count;
    desktop_app_t apps[APP_MAX_DESKTOP_APPS];
    bool firefox_available;
    bool wine_available;
} desktop_catalog_t;

void desktop_strip_exec_field_codes(const char *raw, char *out, size_t cap);

void desktop_scan_all(desktop_catalog_t *cat,
                      const char *sysroot,
                      const char *home_dir,
                      const char *path_override);

size_t desktop_catalog_format_tsv(const desktop_catalog_t *cat, char *out, size_t cap);

const desktop_app_t *desktop_catalog_find(const desktop_catalog_t *cat, const char *app_id);

/* =========================================================================
 * Bounded Child Process Manager (`proc_mgr.c`)
 * ========================================================================= */
#define APP_MAX_PROCS       64u
#define APP_MAX_LAUNCH_ARGV 32u

typedef struct proc_entry {
    pid_t pid;
    char app_id[64];
    bool alive;
    int exit_code;
    bool used;
} proc_entry_t;

typedef struct proc_mgr {
    proc_entry_t entries[APP_MAX_PROCS];
    size_t count;
    char home_dir[256];
    char wayland_display[64];
} proc_mgr_t;

typedef struct app_launch_req {
    char app_id[64];
    char exec[256];
    char args[512];
    char url[512];
    char domain[16];
    char prefix[256];
} app_launch_req_t;

void proc_mgr_init(proc_mgr_t *pm, const char *home_dir);

int proc_mgr_parse_launch_req(const char *payload, size_t len, app_launch_req_t *out);

int proc_mgr_spawn(proc_mgr_t *pm,
                   const app_launch_req_t *req,
                   const desktop_catalog_t *cat,
                   pid_t *out_pid,
                   char *err_buf,
                   size_t err_cap);

size_t proc_mgr_reap(proc_mgr_t *pm);

size_t proc_mgr_format_tsv(const proc_mgr_t *pm, char *out, size_t cap);

int proc_mgr_kill(proc_mgr_t *pm, pid_t pid, int sig, char *err_buf, size_t err_cap);

void proc_mgr_terminate_all(proc_mgr_t *pm);

#endif /* RUSTIC_APP_PROTOCOL_H */
