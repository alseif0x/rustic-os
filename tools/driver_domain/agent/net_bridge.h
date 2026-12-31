/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Network L2 + non-blocking Wi-Fi scan/connect/disconnect bridge (`net_bridge.c`).
 */
#ifndef RUSTIC_DD_NET_BRIDGE_H
#define RUSTIC_DD_NET_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Forward declarations from protocol.h */
struct sys_paths;
struct bt_bridge;

#define ETH_STANDARD_MAX_FRAME_LEN 1514u
#define NET_SCAN_RAW_CAP           32768u
#define NET_SCAN_ERR_CAP           128u
#define NET_SCAN_MAX_PENDING_SEQS  8u
#define NET_WPA_LOG_CAP            4096u
#define NET_CONNECT_RESULT_CAP     4u

#define NET_SCAN_ACTIVE_TIMEOUT_MS 7000u
#define NET_SCAN_DUMP_TIMEOUT_MS   3000u
#define NET_SCAN_RETRY_DELAY_MS    600u
#define NET_WIFI_STOP_TIMEOUT_MS   1500u
#define NET_WIFI_STOP_KILL_GRACE_MS 500u
#define NET_WIFI_WPA_TIMEOUT_MS    18000u
#define NET_WIFI_OPEN_TIMEOUT_MS   5000u

typedef enum net_scan_state {
    SCAN_IDLE = 0,
    SCAN_ACTIVE = 1,
    SCAN_DUMP = 2,
    SCAN_RETRY_WAIT = 3
} net_scan_state_t;

typedef enum net_wifi_state {
    WIFI_IDLE = 0,
    WIFI_STOPPING = 1,
    WIFI_CONNECTING_WPA = 2,
    WIFI_CONNECTING_OPEN = 3,
    WIFI_UP = 4
} net_wifi_state_t;

typedef struct net_connect_result {
    bool valid;
    bool has_dd_seq;
    uint32_t dd_seq;
    bool is_rdrv;
    uint8_t rdrv_src[6];
    uint8_t rdrv_dst[6];
    uint8_t status;
    char detail[256];
} net_connect_result_t;

typedef struct net_bridge {
    bool has_virtio;
    bool has_nic;
    bool nic_is_wireless;
    bool has_nic_mac;
    bool has_guest_mac;
    bool guest_mac_learned;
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
    uint64_t l2_rx_dropped_otherhost;
    uint64_t l2_rx_dropped_oversize;
    uint64_t l2_tx_eagain;
    uint64_t l2_rx_eagain;
    uint64_t rdrv_ctrl_frames;

    /* Optional overrides used by host unit tests (NULL in production). */
    const char *iw_path_override;
    const char *wpa_path_override;
    const char *wpa_conf_path_override;
    const char *sys_root_override;

    /* Non-blocking Wi-Fi scan state machine. */
    net_scan_state_t scan_state;
    pid_t scan_pid;
    int scan_stdout_fd;
    int scan_stderr_fd;
    uint64_t scan_deadline_ms;
    uint64_t scan_retry_at_ms;
    bool scan_retry_used;
    char scan_raw_buf[NET_SCAN_RAW_CAP];
    size_t scan_raw_len;
    char scan_err_buf[NET_SCAN_ERR_CAP];
    size_t scan_err_len;
    uint32_t scan_pending_seqs[NET_SCAN_MAX_PENDING_SEQS];
    size_t scan_pending_seq_count;
    bool scan_rdrv_pending;
    uint8_t scan_rdrv_src[6];
    uint8_t scan_rdrv_dst[6];
    bool scan_result_ready;
    char scan_result_buf[DD_CTRL_MAX_PAYLOAD + 1u];
    size_t scan_result_len;

    /* Non-blocking Wi-Fi connect/disconnect state machine. */
    net_wifi_state_t wifi_state;
    pid_t stopping_pid;
    uint64_t stop_deadline_ms;
    bool stop_sigkill_sent;
    pid_t iw_pid;
    int wpa_log_fd;
    bool wpa_use_log_file;
    size_t wpa_log_file_off;
    char wpa_log_buf[NET_WPA_LOG_CAP];
    size_t wpa_log_len;
    uint64_t connect_deadline_ms;
    char connecting_ssid[64];

    bool active_has_dd_seq;
    uint32_t active_dd_seq;
    bool active_is_rdrv;
    uint8_t active_rdrv_src[6];
    uint8_t active_rdrv_dst[6];

    bool pending_connect;
    char pending_ssid[64];
    char pending_psk[128];
    bool pending_has_dd_seq;
    uint32_t pending_dd_seq;
    bool pending_is_rdrv;
    uint8_t pending_rdrv_src[6];
    uint8_t pending_rdrv_dst[6];

    net_connect_result_t connect_results[NET_CONNECT_RESULT_CAP];
    size_t connect_result_count;

    bool status_changed;
} net_bridge_t;

uint64_t net_bridge_monotonic_ms(void);
unsigned short net_bridge_compute_if_flags(unsigned short current_flags, bool is_wireless);
bool net_bridge_should_accept_nic_rx(uint8_t pkttype, size_t len);
bool net_bridge_learn_guest_mac(net_bridge_t *net, const uint8_t src_mac[6]);
bool net_bridge_inspect_dhcp(const uint8_t *frame,
                             size_t len,
                             uint8_t *msg_type_out,
                             uint32_t *xid_out,
                             uint8_t yiaddr_out[4]);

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

void net_bridge_discover(net_bridge_t *net, const struct sys_paths *paths);
void net_bridge_init(net_bridge_t *net, const struct sys_paths *paths, bool open_sockets);
void net_bridge_refresh_nic(net_bridge_t *net, const struct sys_paths *paths, bool open_socket);
void net_bridge_poll_wpa(net_bridge_t *net);
void net_bridge_close(net_bridge_t *net);

void net_bridge_handle_virtio_rx(net_bridge_t *net, struct bt_bridge *bt);
void net_bridge_handle_nic_rx(net_bridge_t *net);

size_t net_bridge_parse_iw_scan(const char *raw, char *out, size_t cap);

/* Non-blocking Wi-Fi scan / connect / disconnect FSM APIs. */
void net_bridge_scan_start_dd(net_bridge_t *net, uint32_t seq, uint64_t now_ms);
void net_bridge_connect_start_dd(net_bridge_t *net,
                                 uint32_t seq,
                                 const char *ssid,
                                 const char *psk,
                                 uint64_t now_ms);
void net_bridge_disconnect_async(net_bridge_t *net, uint64_t now_ms);
void net_bridge_disconnect(net_bridge_t *net);

void net_bridge_on_scan_stdout(net_bridge_t *net);
void net_bridge_on_scan_stderr(net_bridge_t *net);
void net_bridge_on_wpa_pipe(net_bridge_t *net);
void net_bridge_tick(net_bridge_t *net,
                     const struct sys_paths *paths,
                     uint64_t now_ms);
bool net_bridge_needs_fast_tick(const net_bridge_t *net);
bool net_bridge_has_pending_outputs(const net_bridge_t *net);

bool net_bridge_take_scan_result(net_bridge_t *net,
                                 char *out,
                                 size_t cap,
                                 size_t *out_len,
                                 uint32_t *seqs_out,
                                 size_t max_seqs,
                                 size_t *seq_count_out);
bool net_bridge_take_connect_result(net_bridge_t *net, net_connect_result_t *out);
bool net_bridge_take_status_changed(net_bridge_t *net);

size_t net_bridge_status(net_bridge_t *net,
                         const struct sys_paths *paths,
                         char *out,
                         size_t cap);

#endif /* RUSTIC_DD_NET_BRIDGE_H */
