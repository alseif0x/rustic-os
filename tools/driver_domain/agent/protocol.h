/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Driver-Domain Agent (`rustic-dd-agent`) Wire Protocols & Module APIs.
 *
 * Implements two byte-exact wire protocols shared with `apps/driver-vm-srv`:
 *   1. `DD-CTRL v1` binary framed control channel over `/dev/hvc0` (`virtio-console`).
 *   2. `"RDRV"` v1 Ethernet II control multiplexer (EtherType `0x88B5`) over `virtio-net`.
 */
#ifndef RUSTIC_DD_PROTOCOL_H
#define RUSTIC_DD_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* =========================================================================
 * DD-CTRL v1 wire constants (must match `apps/driver-vm-srv/src/dd_ctrl.rs`)
 * ========================================================================= */
#define DD_CTRL_MAGIC_0 0x52u /* 'R' */
#define DD_CTRL_MAGIC_1 0x44u /* 'D' */
#define DD_CTRL_MAGIC_2 0x44u /* 'D' */
#define DD_CTRL_MAGIC_3 0x43u /* 'C' */

#define DD_CTRL_VERSION 1u
#define DD_CTRL_FLAGS_NONE 0u
#define DD_CTRL_HEADER_LEN 16u
#define DD_CTRL_CRC_LEN 4u
#define DD_CTRL_OVERHEAD (DD_CTRL_HEADER_LEN + DD_CTRL_CRC_LEN)
#define DD_CTRL_MAX_PAYLOAD 8192u
#define DD_CTRL_MAX_FRAME (DD_CTRL_OVERHEAD + DD_CTRL_MAX_PAYLOAD)

/* Power-of-two ring buffer capacity (32 KiB) for streaming /dev/hvc0 parser. */
#define DD_STREAM_CAP 32768u

/* Opcodes (u16 LE) */
enum dd_opcode {
    DD_OP_PING               = 0x0001u,
    DD_OP_PONG               = 0x0002u,
    DD_OP_EVENT_READY        = 0x0003u,
    DD_OP_HEALTH_REQ         = 0x0010u,
    DD_OP_HEALTH_RESP        = 0x0011u,
    DD_OP_PCI_LIST_REQ       = 0x0012u,
    DD_OP_PCI_LIST_RESP      = 0x0013u,
    DD_OP_DMESG_TAIL_REQ     = 0x0014u,
    DD_OP_DMESG_TAIL_RESP    = 0x0015u,
    DD_OP_NET_SCAN_REQ       = 0x0020u,
    DD_OP_NET_SCAN_RESP      = 0x0021u,
    DD_OP_NET_CONNECT_REQ    = 0x0022u,
    DD_OP_NET_CONNECT_RESP   = 0x0023u,
    DD_OP_NET_DISCONNECT_REQ = 0x0024u,
    DD_OP_NET_STATUS_REQ     = 0x0025u,
    DD_OP_NET_STATUS_RESP    = 0x0026u,
    DD_OP_BT_SCAN_REQ        = 0x0030u,
    DD_OP_BT_SCAN_RESP       = 0x0031u,
    DD_OP_BT_HCI_TX          = 0x0032u,
    DD_OP_BT_HCI_RX          = 0x0033u,
    DD_OP_BLOCK_LIST_REQ     = 0x0040u,
    DD_OP_BLOCK_LIST_RESP    = 0x0041u,
    DD_OP_BLOCK_READ_REQ     = 0x0042u,
    DD_OP_BLOCK_READ_RESP    = 0x0043u,
    DD_OP_BLOCK_WRITE_REQ    = 0x0044u,
    DD_OP_BLOCK_WRITE_RESP   = 0x0045u,
    DD_OP_BLOCK_FLUSH_REQ    = 0x0046u,
    DD_OP_BLOCK_FLUSH_RESP   = 0x0047u,
    DD_OP_BLOCK_DISCARD_REQ  = 0x0048u,
    DD_OP_BLOCK_DISCARD_RESP = 0x0049u,
    DD_OP_AUDIO_LIST_REQ     = 0x0050u,
    DD_OP_AUDIO_LIST_RESP    = 0x0051u,
    DD_OP_AUDIO_PCM_TX_REQ   = 0x0052u,
    DD_OP_AUDIO_PCM_TX_RESP  = 0x0053u,
    DD_OP_AUDIO_SET_VOL_REQ  = 0x0054u,
    DD_OP_AUDIO_SET_VOL_RESP = 0x0055u,
    DD_OP_AUDIO_CAPTURE_REQ  = 0x0056u,
    DD_OP_AUDIO_CAPTURE_RESP = 0x0057u,
    DD_OP_INPUT_LIST_REQ     = 0x0060u,
    DD_OP_INPUT_LIST_RESP    = 0x0061u,
    DD_OP_INPUT_EVENTS_PUSH  = 0x0062u,
    DD_OP_INPUT_POLL_REQ     = 0x0063u,
    DD_OP_SHUTDOWN_REQ       = 0x00FFu
};

/* Codec error codes */
enum dd_error {
    DD_OK                    = 0,
    DD_ERR_TOO_SHORT         = -1,
    DD_ERR_BAD_MAGIC         = -2,
    DD_ERR_BAD_VERSION       = -3,
    DD_ERR_BAD_FLAGS         = -4,
    DD_ERR_PAYLOAD_TOO_LARGE = -5,
    DD_ERR_BAD_CRC           = -6,
    DD_ERR_BUF_TOO_SMALL     = -7,
    DD_ERR_INVALID_ARG       = -8
};

typedef struct dd_frame {
    uint16_t opcode;
    uint32_t seq;
    uint32_t payload_len;
    /* Extra trailing NUL byte so text payloads are always safe C strings. */
    uint8_t payload[DD_CTRL_MAX_PAYLOAD + 1u];
} dd_frame_t;

typedef struct dd_stream {
    uint8_t buf[DD_STREAM_CAP];
    size_t head;
    size_t len;
    uint64_t frames_decoded;
    uint64_t crc_errors;
    uint64_t header_errors;
    uint64_t bytes_resynced;
    uint64_t bytes_dropped_overflow;
} dd_stream_t;

uint32_t dd_crc32(const uint8_t *data, size_t len);
uint32_t dd_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len);

int dd_ctrl_encode(uint16_t opcode,
                   uint32_t seq,
                   const uint8_t *payload,
                   uint32_t payload_len,
                   uint8_t *out_buf,
                   size_t out_cap,
                   size_t *out_len);

int dd_ctrl_decode(const uint8_t *buf, size_t len, dd_frame_t *out_frame);

void dd_stream_init(dd_stream_t *s);
void dd_stream_push(dd_stream_t *s, const uint8_t *data, size_t len);
/* Returns 1 if a complete validated frame was popped into *out_frame, 0 otherwise. */
int dd_stream_pop(dd_stream_t *s, dd_frame_t *out_frame);

/* =========================================================================
 * "RDRV" v1 Ethernet II Control Frame Codec (0x88B5)
 * Must match `apps/driver-vm-srv/src/dataplane.rs` byte-for-byte.
 * ========================================================================= */
#define ETH_HDR_LEN 14u
#define ETH_MAX_FRAME_LEN 2048u
#define RDRV_ETHERTYPE 0x88B5u
#define RDRV_VERSION 1u
#define RDRV_HDR_LEN (ETH_HDR_LEN + 8u)
#define RDRV_MAX_PAYLOAD (ETH_MAX_FRAME_LEN - RDRV_HDR_LEN)

enum rdrv_kind {
    RDRV_KIND_WIFI_SCAN_REQ       = 1u,
    RDRV_KIND_WIFI_SCAN_RESP      = 2u,
    RDRV_KIND_WIFI_CONNECT_REQ    = 3u,
    RDRV_KIND_WIFI_CONNECT_RESP   = 4u,
    RDRV_KIND_WIFI_DISCONNECT_REQ = 5u,
    RDRV_KIND_BT_SCAN_REQ         = 6u,
    RDRV_KIND_BT_SCAN_RESP        = 7u,
    RDRV_KIND_BT_PAIR_REQ         = 8u,
    RDRV_KIND_BT_PAIR_RESP        = 9u,
    RDRV_KIND_BT_DISCONNECT_REQ   = 10u
};

typedef struct rdrv_msg {
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint8_t kind;
    uint16_t payload_len;
    uint8_t payload[RDRV_MAX_PAYLOAD + 1u];
} rdrv_msg_t;

bool rdrv_is_control_frame(const uint8_t *frame, size_t len);

int rdrv_encode(const uint8_t src_mac[6],
                const uint8_t dst_mac[6],
                uint8_t kind,
                const uint8_t *payload,
                uint16_t payload_len,
                uint8_t *out_buf,
                size_t out_cap,
                size_t *out_len);

int rdrv_decode(const uint8_t *frame, size_t len, rdrv_msg_t *out_msg);

/* =========================================================================
 * System bring-up & sysfs/procfs introspection (`sys_bringup.c`)
 * ========================================================================= */
typedef struct sys_paths {
    const char *sys_root;
    const char *proc_root;
    const char *dev_root;
    const char *modules_root;
} sys_paths_t;

typedef struct sys_bringup_stats {
    int mounted_fs;
    int modules_loaded;
    int pci_count;
    int block_count;
    int audio_count;
    int input_count;
} sys_bringup_stats_t;

void sys_paths_default(sys_paths_t *paths);
int sys_mount_filesystems(void);
int sys_load_modules(const sys_paths_t *paths);

size_t sys_read_kernel_version(const sys_paths_t *paths, char *out, size_t cap);
uint64_t sys_read_uptime_ms(const sys_paths_t *paths);
uint64_t sys_read_mem_free_kb(const sys_paths_t *paths);
int sys_count_loaded_modules(const sys_paths_t *paths, int fallback_count);

size_t sys_list_pci(const sys_paths_t *paths, char *out, size_t cap, int *count_out);
size_t sys_list_block(const sys_paths_t *paths, char *out, size_t cap, int *count_out);
size_t sys_list_audio(const sys_paths_t *paths, char *out, size_t cap, int *count_out);
size_t sys_list_input(const sys_paths_t *paths, char *out, size_t cap, int *count_out);
size_t sys_read_dmesg_tail(const sys_paths_t *paths, char *out, size_t cap);

size_t sys_format_event_ready(const char *kernel_ver,
                              int pci_count,
                              bool has_net,
                              bool has_bt,
                              bool has_blk,
                              bool has_audio,
                              bool has_input,
                              char *out,
                              size_t cap);

size_t sys_format_health_resp(uint64_t uptime_ms,
                              const char *kernel_ver,
                              int modules_count,
                              const char *links_csv,
                              uint64_t mem_free_kb,
                              char *out,
                              size_t cap);

/* =========================================================================
 * Bluetooth HCI bridge (`bt_bridge.c`)
 * ========================================================================= */
#define BT_MAX_CACHED_DEVS 32u

typedef struct bt_device_entry {
    char addr[18];
    char name[64];
    int rssi;
} bt_device_entry_t;

typedef struct bt_bridge {
    bool has_bt;
    unsigned short dev_id;
    char hci_name[32];
    int hci_fd;
    size_t cached_count;
    bt_device_entry_t cached[BT_MAX_CACHED_DEVS];
} bt_bridge_t;

void bt_bridge_init(bt_bridge_t *bt, const sys_paths_t *paths, bool open_socket);
void bt_bridge_close(bt_bridge_t *bt);
size_t bt_bridge_scan(bt_bridge_t *bt, char *out, size_t cap);
int bt_bridge_hci_tx(bt_bridge_t *bt, const uint8_t *data, size_t len);
ssize_t bt_bridge_poll_hci_rx(bt_bridge_t *bt, uint8_t *out, size_t cap);

/* =========================================================================
 * Network L2 + Wi-Fi control bridge (`net_bridge.c`)
 * ========================================================================= */
typedef struct net_bridge {
    bool has_virtio;
    bool has_nic;
    bool nic_is_wireless;
    bool has_nic_mac;
    bool has_guest_mac;
    bool wpa_link_up;
    char virtio_if[32];
    char nic_if[32];
    char nic_mac[24];
    char virtio_mac[24];
    uint8_t nic_mac_bytes[6];
    uint8_t guest_mac_bytes[6];
    char links_csv[256];
    int virtio_ifindex;
    int nic_ifindex;
    int virtio_fd;
    int nic_fd;
    bool connected;
    char connected_ssid[64];
    pid_t wpa_pid;
    uint64_t l2_v2n_frames;
    uint64_t l2_n2v_frames;
    uint64_t l2_tx_errors;
    uint64_t l2_rx_errors;
    uint64_t rdrv_ctrl_frames;
} net_bridge_t;

bool net_bridge_parse_mac(const char *str, uint8_t out[6]);
void net_bridge_rewrite_tx(uint8_t *frame,
                           size_t len,
                           const uint8_t guest_mac[6],
                           const uint8_t nic_mac[6]);
bool net_bridge_rewrite_rx(uint8_t *frame,
                           size_t len,
                           const uint8_t nic_mac[6],
                           const uint8_t guest_mac[6]);
size_t net_bridge_format_wpa_conf(const char *ssid, const char *psk, char *out, size_t cap);
int net_bridge_parse_wpa_log_status(const char *log_text, char *err_out, size_t err_cap);
bool net_bridge_operstate_is_up(const char *sys_root, const char *ifname);

void net_bridge_discover(net_bridge_t *net, const sys_paths_t *paths);
void net_bridge_init(net_bridge_t *net, const sys_paths_t *paths, bool open_sockets);
void net_bridge_refresh_nic(net_bridge_t *net, const sys_paths_t *paths, bool open_socket);
void net_bridge_poll_wpa(net_bridge_t *net);
void net_bridge_close(net_bridge_t *net);

void net_bridge_handle_virtio_rx(net_bridge_t *net, bt_bridge_t *bt);
void net_bridge_handle_nic_rx(net_bridge_t *net);

size_t net_bridge_parse_iw_scan(const char *raw, char *out, size_t cap);
size_t net_bridge_scan(net_bridge_t *net, char *out, size_t cap);
void net_bridge_connect(net_bridge_t *net,
                        const char *ssid,
                        const char *psk,
                        uint8_t *status_out,
                        char *detail,
                        size_t detail_cap);
void net_bridge_disconnect(net_bridge_t *net);
size_t net_bridge_status(net_bridge_t *net,
                         const sys_paths_t *paths,
                         char *out,
                         size_t cap);

/* =========================================================================
 * Linux block storage bridge (`blk_bridge.c`, M98)
 * ========================================================================= */
#define DD_BLK_SECTOR_BYTES 512u
#define DD_BLK_MAX_SECTORS  8u
#define DD_BLK_REQ_HDR_LEN  12u
#define DD_BLK_MAX_DEVICES  16u

enum dd_blk_status {
    DD_BLK_STATUS_OK          = 0u,
    DD_BLK_STATUS_INVALID     = 1u,
    DD_BLK_STATUS_RANGE       = 2u,
    DD_BLK_STATUS_IO          = 3u,
    DD_BLK_STATUS_UNSUPPORTED = 4u
};

typedef struct blk_device {
    char name[64];
    char dev_path[256];
    char model[128];
    uint64_t sectors;
    uint32_t sector_size;
    int fd;
    bool read_only;
    bool is_blkdev;
} blk_device_t;

typedef struct blk_bridge {
    sys_paths_t paths;
    char backing_file[256];
    size_t count;
    blk_device_t devs[DD_BLK_MAX_DEVICES];
} blk_bridge_t;

void blk_bridge_init_with_file(blk_bridge_t *blk,
                               const sys_paths_t *paths,
                               const char *backing_file);
void blk_bridge_init(blk_bridge_t *blk, const sys_paths_t *paths);
void blk_bridge_rescan(blk_bridge_t *blk);
void blk_bridge_close(blk_bridge_t *blk);

size_t blk_bridge_list(blk_bridge_t *blk, char *out, size_t cap, int *count_out);
size_t blk_bridge_handle_read(blk_bridge_t *blk,
                              const uint8_t *req,
                              size_t req_len,
                              uint8_t *resp,
                              size_t resp_cap);
size_t blk_bridge_handle_write(blk_bridge_t *blk,
                               const uint8_t *req,
                               size_t req_len,
                               uint8_t *resp,
                               size_t resp_cap);
size_t blk_bridge_handle_flush(blk_bridge_t *blk,
                               const uint8_t *req,
                               size_t req_len,
                               uint8_t *resp,
                               size_t resp_cap);
size_t blk_bridge_handle_discard(blk_bridge_t *blk,
                                 const uint8_t *req,
                                 size_t req_len,
                                 uint8_t *resp,
                                 size_t resp_cap);

/* =========================================================================
 * Linux ALSA / file-sink audio bridge (`audio_bridge.c`, M99)
 * ========================================================================= */
#define DD_AUDIO_MAX_PCM_BYTES   7680u
#define DD_AUDIO_RING_BYTES      16384u
#define DD_AUDIO_PCM_TX_HDR_LEN  8u
#define DD_AUDIO_PCM_TX_RESP_LEN 8u
#define DD_AUDIO_SET_VOL_RESP_LEN 2u
#define DD_AUDIO_CAP_REQ_LEN     4u
#define DD_AUDIO_CAP_RESP_HDR    4u
#define DD_AUDIO_DEFAULT_VOL_PCT 80u

enum dd_audio_status {
    DD_AUDIO_STATUS_OK          = 0u,
    DD_AUDIO_STATUS_INVALID     = 1u,
    DD_AUDIO_STATUS_IO          = 2u,
    DD_AUDIO_STATUS_UNSUPPORTED = 3u
};

enum dd_audio_cap_cmd {
    DD_AUDIO_CAP_CMD_STOP  = 0u,
    DD_AUDIO_CAP_CMD_START = 1u,
    DD_AUDIO_CAP_CMD_READ  = 2u
};

#define DD_AUDIO_CAP_FLAG_HW_PRESENT (1u << 0u)
#define DD_AUDIO_CAP_FLAG_CAPTURING  (1u << 1u)
#define DD_AUDIO_CAP_FLAG_LOOPBACK   (1u << 2u)

typedef struct audio_bridge {
    sys_paths_t paths;
    char out_file[256];
    char playback_dev[256];
    char capture_dev[256];
    bool has_audio;
    bool hw_capture_present;
    bool is_alsa_playback;
    bool is_alsa_capture;
    bool alsa_play_prepared;
    bool alsa_cap_prepared;
    uint32_t alsa_rate;
    uint8_t alsa_channels;
    int playback_fd;
    int capture_fd;
    uint8_t volume_pct;
    bool capturing;
    bool loopback;
    uint8_t ring[DD_AUDIO_RING_BYTES];
    size_t ring_read_pos;
    size_t ring_len;
    uint64_t frames_written;
    uint64_t frames_captured;
} audio_bridge_t;

void audio_bridge_init_with_file(audio_bridge_t *aud,
                                 const sys_paths_t *paths,
                                 const char *out_file);
void audio_bridge_init(audio_bridge_t *aud, const sys_paths_t *paths);
void audio_bridge_close(audio_bridge_t *aud);

size_t audio_bridge_list(audio_bridge_t *aud, char *out, size_t cap, int *count_out);
size_t audio_bridge_handle_pcm_tx(audio_bridge_t *aud,
                                  const uint8_t *req,
                                  size_t req_len,
                                  uint8_t *resp,
                                  size_t resp_cap);
size_t audio_bridge_handle_set_vol(audio_bridge_t *aud,
                                   const uint8_t *req,
                                   size_t req_len,
                                   uint8_t *resp,
                                   size_t resp_cap);
size_t audio_bridge_handle_capture(audio_bridge_t *aud,
                                   const uint8_t *req,
                                   size_t req_len,
                                   uint8_t *resp,
                                   size_t resp_cap);

/* =========================================================================
 * Linux evdev input bridge (`input_bridge.c`, M99)
 * ========================================================================= */
#define DD_INPUT_MAX_DEVICES     8u
#define DD_INPUT_MAX_PUSH_EVENTS 64u
#define DD_INPUT_PUSH_HDR_LEN    4u
#define DD_INPUT_EVENT_WIRE_LEN  8u
#define DD_INPUT_RAW_EVDEV_LEN   24u
#define DD_INPUT_QUEUE_CAP       128u

typedef struct dd_input_ev {
    uint16_t type;
    uint16_t code;
    uint32_t value;
} dd_input_ev_t;

typedef struct input_bridge {
    sys_paths_t paths;
    char input_file[256];
    int fds[DD_INPUT_MAX_DEVICES];
    bool fd_is_reg[DD_INPUT_MAX_DEVICES];
    uint8_t partial[DD_INPUT_MAX_DEVICES][DD_INPUT_RAW_EVDEV_LEN];
    size_t partial_len[DD_INPUT_MAX_DEVICES];
    size_t fd_count;
    bool has_input;
    dd_input_ev_t queue[DD_INPUT_QUEUE_CAP];
    size_t q_head;
    size_t q_len;
} input_bridge_t;

void input_bridge_init_with_file(input_bridge_t *inp,
                                 const sys_paths_t *paths,
                                 const char *input_file);
void input_bridge_init(input_bridge_t *inp, const sys_paths_t *paths);
void input_bridge_close(input_bridge_t *inp);

size_t input_bridge_list(input_bridge_t *inp, char *out, size_t cap, int *count_out);
/* Returns number of readable evdev/FIFO fds appended to `fds_out` (skips regular files). */
size_t input_bridge_get_poll_fds(const input_bridge_t *inp, int *fds_out, size_t max_fds);
/* Reads available 24-byte `struct input_event` records from all open sources into queue. */
size_t input_bridge_drain_sources(input_bridge_t *inp);
/* Packs up to 64 queued events into `DD_OP_INPUT_EVENTS_PUSH` wire format (`4 + count * 8`). */
size_t input_bridge_pack_events(input_bridge_t *inp,
                                uint8_t *resp,
                                size_t resp_cap,
                                uint16_t *count_out);

#endif /* RUSTIC_DD_PROTOCOL_H */
