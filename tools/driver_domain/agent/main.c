/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Driver-Domain PID-1 `/init` Daemon (`rustic-dd-agent`).
 *
 * Lifecycle:
 *   1. Mount `/proc`, `/sys`, `/dev`, `/run`, `/tmp` (when running as PID 1).
 *   2. Load driver `.ko` modules via `SYS_finit_module` / `SYS_init_module`.
 *   3. Discover VirtIO-net, passthrough NIC, Bluetooth HCI, PCI, block, audio,
 *      and input devices; initialize raw L2 & HCI bridges.
 *   4. Log `RUSTIC-DD:READY` to `/dev/console`.
 *   5. Open `/dev/hvc0` (`virtio-console`) in raw non-blocking mode and emit
 *      `DD-CTRL v1` `EVENT_READY`.
 *   6. Run a single non-blocking `poll()` event loop over `hvc0`, `AF_PACKET`
 *      bridge sockets, Bluetooth HCI, evdev inputs, `wpa_supplicant`/`iw` pipes,
 *      monotonic 100ms FSM timers, and `SIGCHLD` reaping until `SHUTDOWN_REQ`.
 */
#include "protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define HVC_TX_CAP 65536u

typedef struct tx_ring {
    uint8_t buf[HVC_TX_CAP];
    size_t head;
    size_t len;
} tx_ring_t;

static volatile sig_atomic_t g_sigchld = 0;
static volatile sig_atomic_t g_shutdown = 0;

static void on_sigchld(int signo) {
    (void)signo;
    g_sigchld = 1;
}

static void on_shutdown_sig(int signo) {
    (void)signo;
    g_shutdown = 1;
}

static void console_log(const char *msg) {
    if (!msg) {
        return;
    }
    const size_t len = strlen(msg);
    /* Write to /dev/kmsg first so messages go through Linux printk -> earlycon (ttyS0)
     * reliably even without legacy COM1 IRQ 4 emulation; fall back to /dev/console. */
    int fd = open("/dev/kmsg", O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t w = write(fd, msg, len);
        (void)w;
        close(fd);
        return;
    }
    fd = open("/dev/console", O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t w = write(fd, msg, len);
        (void)w;
        close(fd);
    } else {
        ssize_t w = write(STDERR_FILENO, msg, len);
        (void)w;
    }
}

static void tx_ring_push(tx_ring_t *r, const uint8_t *data, size_t len) {
    if (!r || !data || len == 0u || len > HVC_TX_CAP - r->len) {
        return;
    }
    size_t tail = (r->head + r->len) & (HVC_TX_CAP - 1u);
    size_t first = HVC_TX_CAP - tail;
    if (len <= first) {
        memcpy(r->buf + tail, data, len);
    } else {
        memcpy(r->buf + tail, data, first);
        memcpy(r->buf, data + first, len - first);
    }
    r->len += len;
}

static int tx_ring_flush(tx_ring_t *r, int fd) {
    if (!r || fd < 0) {
        return 0;
    }
    while (r->len > 0u) {
        size_t chunk = HVC_TX_CAP - r->head;
        if (chunk > r->len) {
            chunk = r->len;
        }
        ssize_t w = write(fd, r->buf + r->head, chunk);
        if (w < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return 0;
            }
            return -1;
        }
        if (w == 0) {
            return 0;
        }
        r->head = (r->head + (size_t)w) & (HVC_TX_CAP - 1u);
        r->len -= (size_t)w;
    }
    return 0;
}

static void send_dd_frame(tx_ring_t *tx,
                          int hvc_fd,
                          uint16_t opcode,
                          uint32_t seq,
                          const uint8_t *payload,
                          uint32_t payload_len) {
    uint8_t wire[DD_CTRL_MAX_FRAME];
    size_t wire_len = 0u;
    if (payload_len > DD_CTRL_MAX_PAYLOAD) {
        payload_len = DD_CTRL_MAX_PAYLOAD;
    }
    if (dd_ctrl_encode(opcode, seq, payload, payload_len, wire, sizeof(wire), &wire_len) == DD_OK) {
        tx_ring_push(tx, wire, wire_len);
        (void)tx_ring_flush(tx, hvc_fd);
    }
}

static int open_hvc_device(const char *path) {
    int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (isatty(fd)) {
        struct termios tio;
        if (tcgetattr(fd, &tio) == 0) {
            cfmakeraw(&tio);
            (void)tcsetattr(fd, TCSANOW, &tio);
        }
    }
    return fd;
}

typedef struct agent_state {
    sys_paths_t paths;
    net_bridge_t net;
    bt_bridge_t bt;
    blk_bridge_t blk;
    audio_bridge_t aud;
    input_bridge_t inp;
    dd_stream_t rx_stream;
    tx_ring_t tx;
    int hvc_fd;
    int modules_loaded_initial;
    uint32_t next_event_seq;
    bool ready_sent;
} agent_state_t;

static void flush_net_async_outputs(agent_state_t *st) {
    if (!st || st->hvc_fd < 0) {
        return;
    }
    static char scan_out[DD_CTRL_MAX_PAYLOAD + 1u];
    size_t scan_len = 0u;
    uint32_t scan_seqs[NET_SCAN_MAX_PENDING_SEQS];
    size_t scan_seq_cnt = 0u;
    if (net_bridge_take_scan_result(&st->net, scan_out, sizeof(scan_out), &scan_len,
                                    scan_seqs, NET_SCAN_MAX_PENDING_SEQS, &scan_seq_cnt)) {
        for (size_t i = 0u; i < scan_seq_cnt; i++) {
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_NET_SCAN_RESP, scan_seqs[i],
                          (const uint8_t *)scan_out, (uint32_t)scan_len);
        }
    }

    net_connect_result_t conn_res;
    while (net_bridge_take_connect_result(&st->net, &conn_res)) {
        if (conn_res.has_dd_seq) {
            char payload[260];
            payload[0] = (char)conn_res.status;
            size_t dlen = strlen(conn_res.detail);
            if (dlen > sizeof(payload) - 1u) {
                dlen = sizeof(payload) - 1u;
            }
            memcpy(payload + 1, conn_res.detail, dlen);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_NET_CONNECT_RESP, conn_res.dd_seq,
                          (const uint8_t *)payload, (uint32_t)(1u + dlen));
        }
    }

    if (net_bridge_take_status_changed(&st->net)) {
        char status_buf[512];
        size_t n = net_bridge_status(&st->net, &st->paths, status_buf, sizeof(status_buf));
        /* Unsolicited status transition pushed with seq = 0. */
        send_dd_frame(&st->tx, st->hvc_fd, DD_OP_NET_STATUS_RESP, 0u,
                      (const uint8_t *)status_buf, (uint32_t)n);
    }

    static char bt_scan_out[DD_CTRL_MAX_PAYLOAD + 1u];
    size_t bt_len = 0u;
    uint32_t bt_seqs[BT_SCAN_MAX_PENDING_SEQS];
    size_t bt_seq_cnt = 0u;
    if (bt_bridge_take_scan_result(&st->bt, bt_scan_out, sizeof(bt_scan_out), &bt_len,
                                   bt_seqs, BT_SCAN_MAX_PENDING_SEQS, &bt_seq_cnt)) {
        char log_line[128];
        (void)snprintf(log_line, sizeof(log_line),
                       "RUSTIC-DD:BT-SCAN done count=%zu mgmt=%d\n",
                       st->bt.cached_count, st->bt.mgmt_fd >= 0 ? 1 : 0);
        console_log(log_line);
        for (size_t i = 0u; i < bt_seq_cnt; i++) {
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_BT_SCAN_RESP, bt_seqs[i],
                          (const uint8_t *)bt_scan_out, (uint32_t)bt_len);
        }
    }
}

static void emit_event_ready(agent_state_t *st) {
    char kver[128];
    char scratch[DD_CTRL_MAX_PAYLOAD];
    int pci_count = 0, blk_count = 0, audio_count = 0, input_count = 0;

    (void)sys_read_kernel_version(&st->paths, kver, sizeof(kver));
    (void)sys_list_pci(&st->paths, scratch, sizeof(scratch), &pci_count);
    (void)blk_bridge_list(&st->blk, scratch, sizeof(scratch), &blk_count);
    (void)audio_bridge_list(&st->aud, scratch, sizeof(scratch), &audio_count);
    (void)input_bridge_list(&st->inp, scratch, sizeof(scratch), &input_count);

    char payload[512];
    size_t plen = sys_format_event_ready(
        kver,
        pci_count,
        st->net.has_virtio || st->net.has_nic,
        st->bt.has_bt,
        blk_count > 0,
        audio_count > 0 || st->aud.has_audio,
        input_count > 0 || st->inp.has_input,
        payload,
        sizeof(payload));

    send_dd_frame(&st->tx, st->hvc_fd, DD_OP_EVENT_READY,
                  st->next_event_seq++, (const uint8_t *)payload, (uint32_t)plen);
    st->ready_sent = true;
}

static void log_bt_ready(const bt_bridge_t *bt) {
    if (!bt || !bt->has_bt) {
        return;
    }
    char bt_msg[128];
    (void)snprintf(bt_msg, sizeof(bt_msg),
                   "RUSTIC-DD:BT-READY dev=%s addr=%s\n",
                   bt->hci_name[0] ? bt->hci_name : "hci0",
                   bt->addr[0] ? bt->addr : "00:00:00:00:00:00");
    console_log(bt_msg);
}

static void emit_bt_addr_hci_event(agent_state_t *st) {
    if (!st || st->hvc_fd < 0) {
        return;
    }
    uint8_t evt[13];
    if (bt_bridge_format_bdaddr_event(&st->bt, evt)) {
        send_dd_frame(&st->tx, st->hvc_fd, DD_OP_BT_HCI_RX,
                      st->next_event_seq++, evt, (uint32_t)sizeof(evt));
    }
}

static void handle_dd_frame(agent_state_t *st, const dd_frame_t *f) {
    char out[DD_CTRL_MAX_PAYLOAD + 1u];
    int count = 0;
    uint64_t now_ms = net_bridge_monotonic_ms();

    switch (f->opcode) {
        case DD_OP_PING:
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_PONG, f->seq,
                          f->payload, f->payload_len);
            break;

        case DD_OP_HEALTH_REQ: {
            char kver[128];
            (void)sys_read_kernel_version(&st->paths, kver, sizeof(kver));
            uint64_t up_ms = sys_read_uptime_ms(&st->paths);
            uint64_t mem_kb = sys_read_mem_free_kb(&st->paths);
            int mods = sys_count_loaded_modules(&st->paths, st->modules_loaded_initial);
            size_t n = sys_format_health_resp(up_ms, kver, mods, st->net.links_csv,
                                              mem_kb, out, sizeof(out));
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_HEALTH_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_PCI_LIST_REQ: {
            size_t n = sys_list_pci(&st->paths, out, sizeof(out), &count);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_PCI_LIST_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_DMESG_TAIL_REQ: {
            size_t n = sys_read_dmesg_tail(&st->paths, out, sizeof(out));
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_DMESG_TAIL_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_NET_SCAN_REQ:
            net_bridge_refresh_nic(&st->net, &st->paths, getpid() == 1);
            net_bridge_scan_start_dd(&st->net, f->seq, now_ms);
            flush_net_async_outputs(st);
            break;

        case DD_OP_NET_CONNECT_REQ: {
            char ssid[64] = "";
            char psk[128] = "";
            const char *raw = (const char *)f->payload;
            const char *nl = strchr(raw, '\n');
            if (nl) {
                size_t slen = (size_t)(nl - raw);
                if (slen >= sizeof(ssid)) {
                    slen = sizeof(ssid) - 1u;
                }
                memcpy(ssid, raw, slen);
                ssid[slen] = '\0';
                size_t plen = strlen(nl + 1);
                if (plen >= sizeof(psk)) {
                    plen = sizeof(psk) - 1u;
                }
                memcpy(psk, nl + 1, plen);
                psk[plen] = '\0';
                while (plen > 0u && (psk[plen - 1u] == '\r' || psk[plen - 1u] == '\n')) {
                    psk[--plen] = '\0';
                }
            } else {
                size_t slen = strlen(raw);
                if (slen >= sizeof(ssid)) {
                    slen = sizeof(ssid) - 1u;
                }
                memcpy(ssid, raw, slen);
                ssid[slen] = '\0';
            }
            net_bridge_refresh_nic(&st->net, &st->paths, getpid() == 1);
            net_bridge_connect_start_dd(&st->net, f->seq, ssid, psk, now_ms);
            flush_net_async_outputs(st);
            break;
        }

        case DD_OP_NET_DISCONNECT_REQ:
            net_bridge_disconnect_async(&st->net, now_ms);
            flush_net_async_outputs(st);
            break;

        case DD_OP_NET_STATUS_REQ: {
            net_bridge_refresh_nic(&st->net, &st->paths, getpid() == 1);
            size_t n = net_bridge_status(&st->net, &st->paths, out, sizeof(out));
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_NET_STATUS_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_BT_SCAN_REQ: {
            if (!st->bt.has_bt || (getpid() == 1 && (st->bt.hci_fd < 0 || st->bt.mgmt_fd < 0))) {
                if (bt_bridge_refresh(&st->bt, &st->paths, getpid() == 1)) {
                    log_bt_ready(&st->bt);
                    emit_bt_addr_hci_event(st);
                }
            }
            bt_bridge_scan_start_dd(&st->bt, f->seq, now_ms);
            flush_net_async_outputs(st);
            break;
        }

        case DD_OP_BT_HCI_TX:
            (void)bt_bridge_hci_tx(&st->bt, f->payload, f->payload_len);
            break;

        case DD_OP_BLOCK_LIST_REQ: {
            size_t n = blk_bridge_list(&st->blk, out, sizeof(out), &count);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_BLOCK_LIST_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_BLOCK_READ_REQ: {
            size_t n = blk_bridge_handle_read(&st->blk, f->payload, f->payload_len,
                                              (uint8_t *)out, DD_CTRL_MAX_PAYLOAD);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_BLOCK_READ_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_BLOCK_WRITE_REQ: {
            size_t n = blk_bridge_handle_write(&st->blk, f->payload, f->payload_len,
                                               (uint8_t *)out, DD_CTRL_MAX_PAYLOAD);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_BLOCK_WRITE_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_BLOCK_FLUSH_REQ: {
            size_t n = blk_bridge_handle_flush(&st->blk, f->payload, f->payload_len,
                                               (uint8_t *)out, DD_CTRL_MAX_PAYLOAD);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_BLOCK_FLUSH_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_BLOCK_DISCARD_REQ: {
            size_t n = blk_bridge_handle_discard(&st->blk, f->payload, f->payload_len,
                                                 (uint8_t *)out, DD_CTRL_MAX_PAYLOAD);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_BLOCK_DISCARD_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_AUDIO_LIST_REQ: {
            if (audio_bridge_refresh(&st->aud)) {
                char aud_msg[384];
                if (audio_bridge_format_ready_log(&st->aud, aud_msg, sizeof(aud_msg)) > 0u) {
                    console_log(aud_msg);
                }
            }
            size_t n = audio_bridge_list(&st->aud, out, sizeof(out), &count);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_AUDIO_LIST_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_AUDIO_PCM_TX_REQ: {
            size_t n = audio_bridge_handle_pcm_tx(&st->aud, f->payload, f->payload_len,
                                                  (uint8_t *)out, DD_CTRL_MAX_PAYLOAD);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_AUDIO_PCM_TX_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_AUDIO_SET_VOL_REQ: {
            size_t n = audio_bridge_handle_set_vol(&st->aud, f->payload, f->payload_len,
                                                   (uint8_t *)out, DD_CTRL_MAX_PAYLOAD);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_AUDIO_SET_VOL_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_AUDIO_CAPTURE_REQ: {
            size_t n = audio_bridge_handle_capture(&st->aud, f->payload, f->payload_len,
                                                   (uint8_t *)out, DD_CTRL_MAX_PAYLOAD);
            char diag[512];
            if (audio_bridge_take_diag_log(&st->aud, diag, sizeof(diag)) > 0u) {
                console_log(diag);
            }
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_AUDIO_CAPTURE_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_INPUT_LIST_REQ: {
            size_t n = input_bridge_list(&st->inp, out, sizeof(out), &count);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_INPUT_LIST_RESP, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_INPUT_POLL_REQ: {
            (void)input_bridge_drain_sources(&st->inp);
            uint16_t ev_cnt = 0u;
            size_t n = input_bridge_pack_events(&st->inp, (uint8_t *)out,
                                                DD_CTRL_MAX_PAYLOAD, &ev_cnt);
            send_dd_frame(&st->tx, st->hvc_fd, DD_OP_INPUT_EVENTS_PUSH, f->seq,
                          (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case DD_OP_SHUTDOWN_REQ:
            g_shutdown = 1;
            break;

        default:
            break;
    }
}

int main(int argc, char **argv) {
    const bool is_pid1 = (getpid() == 1);
    const char *hvc_path = "/dev/hvc0";
    char sys_buf[PATH_MAX];
    char proc_buf[PATH_MAX];
    char dev_buf[PATH_MAX];
    char mod_buf[PATH_MAX];
    bool custom_root = false;

    if (!is_pid1) {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--hvc") == 0 && i + 1 < argc) {
                hvc_path = argv[++i];
            } else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
                const char *root = argv[++i];
                (void)snprintf(sys_buf, sizeof(sys_buf), "%s/sys", root);
                (void)snprintf(proc_buf, sizeof(proc_buf), "%s/proc", root);
                (void)snprintf(dev_buf, sizeof(dev_buf), "%s/dev", root);
                (void)snprintf(mod_buf, sizeof(mod_buf), "%s/lib/modules", root);
                custom_root = true;
            }
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigchld;
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    (void)sigaction(SIGCHLD, &sa, NULL);

    sa.sa_handler = on_shutdown_sig;
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);

    static agent_state_t st;
    memset(&st, 0, sizeof(st));
    st.hvc_fd = -1;
    st.next_event_seq = 1u;
    dd_stream_init(&st.rx_stream);

    if (custom_root) {
        st.paths.sys_root = sys_buf;
        st.paths.proc_root = proc_buf;
        st.paths.dev_root = dev_buf;
        st.paths.modules_root = mod_buf;
    } else {
        sys_paths_default(&st.paths);
    }

    if (is_pid1) {
        (void)sys_mount_filesystems();
        (void)sys_seed_crng_if_needed();
    }
    console_log("RUSTIC-DD:INIT\n");

    if (is_pid1) {
        st.modules_loaded_initial = sys_load_modules(&st.paths);
    }

    net_bridge_init(&st.net, &st.paths, is_pid1);
    bt_bridge_init(&st.bt, &st.paths, is_pid1);
    if (st.bt.has_bt) {
        log_bt_ready(&st.bt);
    }
    blk_bridge_init(&st.blk, &st.paths);
    audio_bridge_init(&st.aud, &st.paths);
    if (st.aud.playback_fd >= 0 || st.aud.capture_fd >= 0) {
        char aud_msg[384];
        if (audio_bridge_format_ready_log(&st.aud, aud_msg, sizeof(aud_msg)) > 0u) {
            console_log(aud_msg);
        }
    }
    input_bridge_init(&st.inp, &st.paths);

    {
        char pci_buf[512];
        int pci_n = 0;
        (void)sys_list_pci(&st.paths, pci_buf, sizeof(pci_buf), &pci_n);
        for (char *p = pci_buf; *p != '\0'; p++) {
            if (*p == '\n') {
                *p = ';';
            }
        }
        char ready_msg[768];
        (void)snprintf(ready_msg, sizeof(ready_msg),
                       "RUSTIC-DD:READY mods=%d pci=%d virtio=%s nic=%s(%s) wifi=%d [%s]\n",
                       st.modules_loaded_initial,
                       pci_n,
                       st.net.has_virtio ? st.net.virtio_if : "none",
                       st.net.has_nic ? st.net.nic_if : "none",
                       st.net.has_nic ? st.net.nic_mac : "none",
                       st.net.nic_is_wireless ? 1 : 0,
                       pci_buf[0] ? pci_buf : "no_pci");
        console_log(ready_msg);
    }

    st.hvc_fd = open_hvc_device(hvc_path);
    if (st.hvc_fd >= 0) {
        emit_event_ready(&st);
    }

    uint64_t last_tick_ms = net_bridge_monotonic_ms();
    uint64_t last_bt_refresh_ms = last_tick_ms;
    uint64_t last_aud_refresh_ms = last_tick_ms;
    static dd_frame_t frame;
    while (!g_shutdown) {
        uint64_t now_ms = net_bridge_monotonic_ms();

        if (g_sigchld) {
            g_sigchld = 0;
            /* Step managed FSM children first so exit statuses are preserved before reaping orphans. */
            net_bridge_tick(&st.net, &st.paths, now_ms);
            while (waitpid(-1, NULL, WNOHANG) > 0) {
            }
            flush_net_async_outputs(&st);
        }

        if (now_ms >= last_tick_ms + 100u || now_ms < last_tick_ms) {
            last_tick_ms = now_ms;
            if (is_pid1 && !st.net.has_nic) {
                net_bridge_refresh_nic(&st.net, &st.paths, true);
            }
            net_bridge_tick(&st.net, &st.paths, now_ms);
            bt_bridge_tick(&st.bt, now_ms);
            flush_net_async_outputs(&st);
        }

        if ((!st.bt.has_bt || (is_pid1 && (st.bt.hci_fd < 0 || st.bt.mgmt_fd < 0))) &&
            (now_ms >= last_bt_refresh_ms + 500u || now_ms < last_bt_refresh_ms)) {
            last_bt_refresh_ms = now_ms;
            if (bt_bridge_refresh(&st.bt, &st.paths, is_pid1)) {
                log_bt_ready(&st.bt);
                if (st.hvc_fd >= 0) {
                    emit_event_ready(&st);
                    emit_bt_addr_hci_event(&st);
                }
            }
        }

        if (is_pid1 && (st.aud.playback_fd < 0 || st.aud.capture_fd < 0) &&
            (now_ms >= last_aud_refresh_ms + 1000u || now_ms < last_aud_refresh_ms)) {
            last_aud_refresh_ms = now_ms;
            if (audio_bridge_refresh(&st.aud)) {
                char aud_msg[384];
                if (audio_bridge_format_ready_log(&st.aud, aud_msg, sizeof(aud_msg)) > 0u) {
                    console_log(aud_msg);
                }
                if (st.hvc_fd >= 0) {
                    emit_event_ready(&st);
                }
            }
        }

        if (st.hvc_fd < 0) {
            st.hvc_fd = open_hvc_device(hvc_path);
            if (st.hvc_fd >= 0 && !st.ready_sent) {
                emit_event_ready(&st);
            }
        }

        struct pollfd pfds[9u + DD_INPUT_MAX_DEVICES];
        nfds_t nfds = 0;
        int idx_hvc = -1, idx_virtio = -1, idx_nic = -1, idx_bt = -1, idx_bt_mgmt = -1;
        int idx_wpa_log = -1, idx_scan_out = -1, idx_scan_err = -1, idx_aud_cap = -1;
        nfds_t idx_inp_start = 0, idx_inp_count = 0;

        if (st.hvc_fd >= 0) {
            idx_hvc = (int)nfds;
            pfds[nfds].fd = st.hvc_fd;
            pfds[nfds].events = POLLIN | (st.tx.len > 0u ? POLLOUT : 0);
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.net.virtio_fd >= 0) {
            idx_virtio = (int)nfds;
            pfds[nfds].fd = st.net.virtio_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.net.nic_fd >= 0) {
            idx_nic = (int)nfds;
            pfds[nfds].fd = st.net.nic_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.bt.hci_fd >= 0) {
            idx_bt = (int)nfds;
            pfds[nfds].fd = st.bt.hci_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.bt.mgmt_fd >= 0) {
            idx_bt_mgmt = (int)nfds;
            pfds[nfds].fd = st.bt.mgmt_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.net.wpa_log_fd >= 0) {
            idx_wpa_log = (int)nfds;
            pfds[nfds].fd = st.net.wpa_log_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.net.scan_stdout_fd >= 0) {
            idx_scan_out = (int)nfds;
            pfds[nfds].fd = st.net.scan_stdout_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.net.scan_stderr_fd >= 0) {
            idx_scan_err = (int)nfds;
            pfds[nfds].fd = st.net.scan_stderr_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (st.aud.capturing && !st.aud.loopback && st.aud.is_alsa_capture &&
            st.aud.capture_fd >= 0) {
            idx_aud_cap = (int)nfds;
            pfds[nfds].fd = st.aud.capture_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        {
            int inp_fds[DD_INPUT_MAX_DEVICES];
            size_t n_inp = input_bridge_get_poll_fds(&st.inp, inp_fds, DD_INPUT_MAX_DEVICES);
            idx_inp_start = nfds;
            for (size_t i = 0u; i < n_inp; i++) {
                pfds[nfds].fd = inp_fds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            idx_inp_count = nfds - idx_inp_start;
        }

        int poll_ms = (idx_aud_cap >= 0)
            ? 20
            : ((net_bridge_needs_fast_tick(&st.net) || bt_bridge_needs_fast_tick(&st.bt))
                ? 50 : 100);
        int rc = poll(pfds, nfds, poll_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (rc > 0) {
            if (idx_hvc >= 0) {
                short ev = pfds[idx_hvc].revents;
                if (ev & POLLOUT) {
                    if (tx_ring_flush(&st.tx, st.hvc_fd) < 0) {
                        close(st.hvc_fd);
                        st.hvc_fd = -1;
                        continue;
                    }
                }
                if (ev & POLLIN) {
                    uint8_t rbuf[1024];
                    ssize_t nr = read(st.hvc_fd, rbuf, sizeof(rbuf));
                    if (nr > 0) {
                        dd_stream_push(&st.rx_stream, rbuf, (size_t)nr);
                        while (!g_shutdown && dd_stream_pop(&st.rx_stream, &frame)) {
                            handle_dd_frame(&st, &frame);
                        }
                    } else if (nr == 0 ||
                               (nr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        close(st.hvc_fd);
                        st.hvc_fd = -1;
                        if (!is_pid1) {
                            break;
                        }
                    }
                } else if (ev & (POLLHUP | POLLERR | POLLNVAL)) {
                    close(st.hvc_fd);
                    st.hvc_fd = -1;
                    if (!is_pid1) {
                        break;
                    }
                }
            }

            if (idx_virtio >= 0 && (pfds[idx_virtio].revents & POLLIN)) {
                net_bridge_handle_virtio_rx(&st.net, &st.bt);
            }
            if (idx_nic >= 0 && (pfds[idx_nic].revents & POLLIN)) {
                net_bridge_handle_nic_rx(&st.net);
            }
            if (idx_wpa_log >= 0 && (pfds[idx_wpa_log].revents & (POLLIN | POLLHUP | POLLERR))) {
                net_bridge_on_wpa_pipe(&st.net);
                net_bridge_tick(&st.net, &st.paths, net_bridge_monotonic_ms());
                flush_net_async_outputs(&st);
            }
            if (idx_scan_out >= 0 && (pfds[idx_scan_out].revents & (POLLIN | POLLHUP | POLLERR))) {
                net_bridge_on_scan_stdout(&st.net);
                net_bridge_tick(&st.net, &st.paths, net_bridge_monotonic_ms());
                flush_net_async_outputs(&st);
            }
            if (idx_scan_err >= 0 && (pfds[idx_scan_err].revents & (POLLIN | POLLHUP | POLLERR))) {
                net_bridge_on_scan_stderr(&st.net);
            }
            if (idx_bt >= 0 && (pfds[idx_bt].revents & POLLIN)) {
                uint8_t hci_buf[1024];
                ssize_t hn = bt_bridge_poll_hci_rx(&st.bt, hci_buf, sizeof(hci_buf));
                if (hn > 0 && st.hvc_fd >= 0) {
                    send_dd_frame(&st.tx, st.hvc_fd, DD_OP_BT_HCI_RX,
                                  st.next_event_seq++, hci_buf, (uint32_t)hn);
                }
            }
            if (idx_bt_mgmt >= 0 && (pfds[idx_bt_mgmt].revents & POLLIN)) {
                bt_bridge_poll_mgmt_rx(&st.bt, net_bridge_monotonic_ms());
                flush_net_async_outputs(&st);
            }
            if (idx_aud_cap >= 0 && (pfds[idx_aud_cap].revents & (POLLIN | POLLERR | POLLHUP))) {
                audio_bridge_poll_capture(&st.aud);
            }
            if (idx_inp_count > 0u) {
                bool any_inp = false;
                for (nfds_t i = 0u; i < idx_inp_count; i++) {
                    if (pfds[idx_inp_start + i].revents & POLLIN) {
                        any_inp = true;
                        break;
                    }
                }
                if (any_inp && input_bridge_drain_sources(&st.inp) > 0u && st.hvc_fd >= 0) {
                    uint8_t ev_buf[DD_INPUT_PUSH_HDR_LEN +
                                   DD_INPUT_MAX_PUSH_EVENTS * DD_INPUT_EVENT_WIRE_LEN];
                    uint16_t ev_cnt = 0u;
                    while (st.inp.q_len > 0u) {
                        size_t en = input_bridge_pack_events(&st.inp, ev_buf, sizeof(ev_buf), &ev_cnt);
                        if (ev_cnt == 0u) {
                            break;
                        }
                        send_dd_frame(&st.tx, st.hvc_fd, DD_OP_INPUT_EVENTS_PUSH,
                                      st.next_event_seq++, ev_buf, (uint32_t)en);
                    }
                }
            }
        }
        if (st.aud.capturing && !st.aud.loopback && st.aud.is_alsa_capture &&
            st.aud.capture_fd >= 0) {
            audio_bridge_poll_capture(&st.aud);
        }
    }

    if (st.hvc_fd >= 0) {
        (void)tx_ring_flush(&st.tx, st.hvc_fd);
        close(st.hvc_fd);
    }
    net_bridge_close(&st.net);
    bt_bridge_close(&st.bt);
    blk_bridge_close(&st.blk);
    audio_bridge_close(&st.aud);
    input_bridge_close(&st.inp);
    if (is_pid1) {
        sync();
    }
    console_log("RUSTIC-DD:SHUTDOWN\n");

    if (is_pid1) {
        (void)reboot(RB_POWER_OFF);
        for (;;) {
            pause();
        }
    }
    return 0;
}
