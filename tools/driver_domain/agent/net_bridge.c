/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Bidirectional raw L2 Ethernet bridge (`AF_PACKET` `SOCK_RAW` `ETH_P_ALL`),
 * `"RDRV"` (`0x88B5`) control interceptor, and Wi-Fi scan/connect/status handler.
 */
#include "protocol.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void net_copy_str(char *dst, size_t cap, const char *src) {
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

static bool net_join_path(char *dst, size_t cap, const char *a, const char *b, const char *c) {
    if (!dst || cap == 0u || !a || !b || !c) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t lc = strlen(c);
    if (la + 1u + lb + 1u + lc + 1u > cap) {
        dst[0] = '\0';
        return false;
    }
    size_t pos = 0u;
    memcpy(dst + pos, a, la);
    pos += la;
    dst[pos++] = '/';
    memcpy(dst + pos, b, lb);
    pos += lb;
    dst[pos++] = '/';
    memcpy(dst + pos, c, lc);
    pos += lc;
    dst[pos] = '\0';
    return true;
}

static bool net_read_file(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        out[0] = '\0';
        return false;
    }
    ssize_t n = read(fd, out, cap - 1u);
    close(fd);
    if (n < 0) {
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    size_t len = (size_t)n;
    while (len > 0u && isspace((unsigned char)out[len - 1u])) {
        out[--len] = '\0';
    }
    return true;
}

static void net_driver_name(const char *net_dir, const char *ifname, char *out, size_t cap) {
    char p[PATH_MAX];
    char target[PATH_MAX];
    int n = snprintf(p, sizeof(p), "%s/%s/device/driver", net_dir, ifname);
    if (n <= 0 || (size_t)n >= sizeof(p)) {
        out[0] = '\0';
        return;
    }
    ssize_t len = readlink(p, target, sizeof(target) - 1u);
    if (len <= 0) {
        out[0] = '\0';
        return;
    }
    target[len] = '\0';
    const char *slash = strrchr(target, '/');
    net_copy_str(out, cap, slash ? (slash + 1) : target);
}

static bool net_is_wireless_sysfs(const char *net_dir, const char *ifname) {
    char p[PATH_MAX];
    struct stat st;
    if (snprintf(p, sizeof(p), "%s/%s/wireless", net_dir, ifname) < (int)sizeof(p) &&
        stat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
        return true;
    }
    if (snprintf(p, sizeof(p), "%s/%s/phy80211", net_dir, ifname) < (int)sizeof(p) &&
        stat(p, &st) == 0) {
        return true;
    }
    return strncmp(ifname, "wlan", 4) == 0 || strncmp(ifname, "wlp", 3) == 0;
}

static int cmp_ifname(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

void net_bridge_discover(net_bridge_t *net, const sys_paths_t *paths) {
    if (!net) {
        return;
    }
    net->has_virtio = false;
    net->has_nic = false;
    net->nic_is_wireless = false;
    net->virtio_if[0] = '\0';
    net->nic_if[0] = '\0';
    net->nic_mac[0] = '\0';
    net->virtio_mac[0] = '\0';
    net->links_csv[0] = '\0';

    const char *sys_root = (paths && paths->sys_root) ? paths->sys_root : "/sys";
    char net_dir[PATH_MAX];
    int dn = snprintf(net_dir, sizeof(net_dir), "%s/class/net", sys_root);
    if (dn <= 0 || (size_t)dn >= sizeof(net_dir)) {
        return;
    }

    DIR *d = opendir(net_dir);
    if (!d) {
        return;
    }

    char names[32][32];
    size_t count = 0u;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL && count < 32u) {
        if (ent->d_name[0] == '.' || strcmp(ent->d_name, "lo") == 0) {
            continue;
        }
        net_copy_str(names[count], sizeof(names[count]), ent->d_name);
        count++;
    }
    closedir(d);

    char *ptrs[32];
    for (size_t i = 0u; i < count; i++) {
        ptrs[i] = names[i];
    }
    qsort(ptrs, count, sizeof(ptrs[0]), cmp_ifname);

    size_t csv_pos = 0u;
    for (size_t i = 0u; i < count; i++) {
        const char *ifname = ptrs[i];
        size_t ilen = strlen(ifname);
        if (csv_pos > 0u && csv_pos + 1u < sizeof(net->links_csv)) {
            net->links_csv[csv_pos++] = ',';
        }
        if (csv_pos + ilen < sizeof(net->links_csv)) {
            memcpy(net->links_csv + csv_pos, ifname, ilen);
            csv_pos += ilen;
            net->links_csv[csv_pos] = '\0';
        }

        char drv[64];
        char mac[24];
        char mac_path[PATH_MAX];
        net_driver_name(net_dir, ifname, drv, sizeof(drv));
        if (!net_join_path(mac_path, sizeof(mac_path), net_dir, ifname, "address") ||
            !net_read_file(mac_path, mac, sizeof(mac))) {
            net_copy_str(mac, sizeof(mac), "00:00:00:00:00:00");
        }

        if (strcmp(drv, "virtio_net") == 0) {
            if (!net->has_virtio) {
                net->has_virtio = true;
                net_copy_str(net->virtio_if, sizeof(net->virtio_if), ifname);
                net_copy_str(net->virtio_mac, sizeof(net->virtio_mac), mac);
            }
        } else {
            bool wireless = net_is_wireless_sysfs(net_dir, ifname);
            /* Prefer wireless passthrough NIC if multiple non-virtio NICs exist. */
            if (!net->has_nic || (wireless && !net->nic_is_wireless)) {
                net->has_nic = true;
                net->nic_is_wireless = wireless;
                net_copy_str(net->nic_if, sizeof(net->nic_if), ifname);
                net_copy_str(net->nic_mac, sizeof(net->nic_mac), mac);
            }
        }
    }
}

static int bring_interface_up_promisc(const char *ifname) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    net_copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= (short)(IFF_UP | IFF_PROMISC);
        (void)ioctl(fd, SIOCSIFFLAGS, &ifr);
    }
    int ifindex = (int)if_nametoindex(ifname);
    close(fd);
    return ifindex;
}

static int open_raw_packet_socket(const char *ifname, int *ifindex_out) {
    int ifindex = bring_interface_up_promisc(ifname);
    if (ifindex <= 0) {
        return -1;
    }
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
        close(fd);
        return -1;
    }
    if (ifindex_out) {
        *ifindex_out = ifindex;
    }
    return fd;
}

void net_bridge_init(net_bridge_t *net, const sys_paths_t *paths, bool open_sockets) {
    if (!net) {
        return;
    }
    memset(net, 0, sizeof(*net));
    net->virtio_fd = -1;
    net->nic_fd = -1;
    net->wpa_pid = -1;

    net_bridge_discover(net, paths);
    if (!open_sockets) {
        return;
    }
    if (net->has_virtio) {
        net->virtio_fd = open_raw_packet_socket(net->virtio_if, &net->virtio_ifindex);
    }
    if (net->has_nic) {
        net->nic_fd = open_raw_packet_socket(net->nic_if, &net->nic_ifindex);
    }
}

void net_bridge_refresh_nic(net_bridge_t *net, const sys_paths_t *paths, bool open_socket) {
    if (!net || net->has_nic) {
        return;
    }
    net_bridge_t probe;
    memset(&probe, 0, sizeof(probe));
    net_bridge_discover(&probe, paths);
    if (!probe.has_nic) {
        return;
    }
    net->has_nic = true;
    net->nic_is_wireless = probe.nic_is_wireless;
    net_copy_str(net->nic_if, sizeof(net->nic_if), probe.nic_if);
    net_copy_str(net->nic_mac, sizeof(net->nic_mac), probe.nic_mac);
    net_copy_str(net->links_csv, sizeof(net->links_csv), probe.links_csv);
    if (open_socket && net->nic_fd < 0) {
        net->nic_fd = open_raw_packet_socket(net->nic_if, &net->nic_ifindex);
    }
}

void net_bridge_close(net_bridge_t *net) {
    if (!net) {
        return;
    }
    net_bridge_disconnect(net);
    if (net->virtio_fd >= 0) {
        close(net->virtio_fd);
        net->virtio_fd = -1;
    }
    if (net->nic_fd >= 0) {
        close(net->nic_fd);
        net->nic_fd = -1;
    }
}

static void send_raw_l2(int fd, int ifindex, const uint8_t *frame, size_t len) {
    if (fd < 0 || ifindex <= 0 || !frame || len < ETH_HDR_LEN) {
        return;
    }
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6u;
    memcpy(sll.sll_addr, frame, 6u);
    (void)sendto(fd, frame, len, MSG_DONTWAIT, (struct sockaddr *)&sll, sizeof(sll));
}

static void dispatch_rdrv_control(net_bridge_t *net, bt_bridge_t *bt, const rdrv_msg_t *msg) {
    if (!net || !msg) {
        return;
    }
    uint8_t resp_payload[RDRV_MAX_PAYLOAD];
    uint16_t resp_len = 0u;
    uint8_t resp_kind = 0u;

    switch (msg->kind) {
        case RDRV_KIND_WIFI_SCAN_REQ: {
            size_t n = net_bridge_scan(net, (char *)resp_payload, sizeof(resp_payload));
            resp_len = (uint16_t)(n > RDRV_MAX_PAYLOAD ? RDRV_MAX_PAYLOAD : n);
            resp_kind = RDRV_KIND_WIFI_SCAN_RESP;
            break;
        }
        case RDRV_KIND_WIFI_CONNECT_REQ: {
            /* Payload is [passphrase_len: u8][ssid UTF-8]. Passphrases travel exclusively over
             * DD-CTRL (hvc0); never clobber an active WPA2/WPA3 session with an empty-PSK call. */
            uint8_t psk_len = (msg->payload_len > 0u) ? msg->payload[0] : 0u;
            const char *ssid = (msg->payload_len > 1u) ? (const char *)(msg->payload + 1u) : "";
            uint8_t status = 0u;
            char detail[128];
            if (psk_len > 0u) {
                status = (net->connected && strcmp(net->connected_ssid, ssid) == 0) ? 1u : 0u;
                net_copy_str(detail, sizeof(detail), "use_dd_ctrl_for_psk");
            } else {
                net_bridge_connect(net, ssid, "", &status, detail, sizeof(detail));
            }
            resp_payload[0] = status;
            size_t dlen = strlen(detail);
            if (dlen > RDRV_MAX_PAYLOAD - 1u) {
                dlen = RDRV_MAX_PAYLOAD - 1u;
            }
            memcpy(resp_payload + 1u, detail, dlen);
            resp_len = (uint16_t)(1u + dlen);
            resp_kind = RDRV_KIND_WIFI_CONNECT_RESP;
            break;
        }
        case RDRV_KIND_WIFI_DISCONNECT_REQ:
            net_bridge_disconnect(net);
            return;
        case RDRV_KIND_BT_SCAN_REQ: {
            size_t n = bt ? bt_bridge_scan(bt, (char *)resp_payload, sizeof(resp_payload)) : 0u;
            resp_len = (uint16_t)(n > RDRV_MAX_PAYLOAD ? RDRV_MAX_PAYLOAD : n);
            resp_kind = RDRV_KIND_BT_SCAN_RESP;
            break;
        }
        case RDRV_KIND_BT_PAIR_REQ: {
            resp_payload[0] = (bt && bt->has_bt) ? 1u : 0u;
            const char *detail = (bt && bt->has_bt) ? "hci_ready" : "no_bt_controller";
            size_t dlen = strlen(detail);
            memcpy(resp_payload + 1u, detail, dlen);
            resp_len = (uint16_t)(1u + dlen);
            resp_kind = RDRV_KIND_BT_PAIR_RESP;
            break;
        }
        case RDRV_KIND_BT_DISCONNECT_REQ:
            return;
        default:
            return;
    }

    uint8_t tx_frame[ETH_MAX_FRAME_LEN];
    size_t tx_len = 0u;
    if (rdrv_encode(msg->dst_mac, msg->src_mac, resp_kind, resp_payload, resp_len,
                    tx_frame, sizeof(tx_frame), &tx_len) == DD_OK) {
        send_raw_l2(net->virtio_fd, net->virtio_ifindex, tx_frame, tx_len);
    }
}

void net_bridge_handle_virtio_rx(net_bridge_t *net, bt_bridge_t *bt) {
    if (!net || net->virtio_fd < 0) {
        return;
    }
    uint8_t buf[ETH_MAX_FRAME_LEN];
    for (int i = 0; i < 32; i++) {
        struct sockaddr_ll from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(net->virtio_fd, buf, sizeof(buf), MSG_DONTWAIT,
                             (struct sockaddr *)&from, &from_len);
        if (n <= 0) {
            break;
        }
        if (from.sll_pkttype == PACKET_OUTGOING || (size_t)n < ETH_HDR_LEN) {
            continue;
        }
        if (rdrv_is_control_frame(buf, (size_t)n)) {
            rdrv_msg_t ctrl;
            if (rdrv_decode(buf, (size_t)n, &ctrl) == DD_OK) {
                net->rdrv_ctrl_frames++;
                dispatch_rdrv_control(net, bt, &ctrl);
            }
            continue;
        }
        if (net->nic_fd >= 0) {
            send_raw_l2(net->nic_fd, net->nic_ifindex, buf, (size_t)n);
            net->l2_v2n_frames++;
        }
    }
}

void net_bridge_handle_nic_rx(net_bridge_t *net) {
    if (!net || net->nic_fd < 0) {
        return;
    }
    uint8_t buf[ETH_MAX_FRAME_LEN];
    for (int i = 0; i < 32; i++) {
        struct sockaddr_ll from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(net->nic_fd, buf, sizeof(buf), MSG_DONTWAIT,
                             (struct sockaddr *)&from, &from_len);
        if (n <= 0) {
            break;
        }
        if (from.sll_pkttype == PACKET_OUTGOING || (size_t)n < ETH_HDR_LEN) {
            continue;
        }
        if (net->virtio_fd >= 0) {
            send_raw_l2(net->virtio_fd, net->virtio_ifindex, buf, (size_t)n);
            net->l2_n2v_frames++;
        }
    }
}

/* =========================================================================
 * External tool lookup & Wi-Fi scan/connect/disconnect/status
 * ========================================================================= */
static const char *find_tool(const char *const *candidates, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        if (access(candidates[i], X_OK) == 0) {
            return candidates[i];
        }
    }
    return NULL;
}

static int freq_mhz_to_channel(int freq) {
    if (freq == 2484) {
        return 14;
    }
    if (freq >= 2412 && freq <= 2472) {
        return (freq - 2407) / 5;
    }
    if (freq >= 5180 && freq <= 5885) {
        return (freq - 5000) / 5;
    }
    if (freq >= 5955 && freq <= 7115) {
        return (freq - 5950) / 5;
    }
    return 0;
}

static void flush_bss_entry(const char *ssid,
                            const char *bssid,
                            int channel,
                            int rssi,
                            const char *sec,
                            char *out,
                            size_t cap,
                            size_t *pos) {
    if (!bssid || bssid[0] == '\0' || !ssid || ssid[0] == '\0') {
        return;
    }
    char line[256];
    int n = snprintf(line, sizeof(line), "%s\t%s\t%d\t%d\t%s\n",
                     ssid, bssid, channel, rssi, (sec && sec[0] != '\0') ? sec : "OPEN");
    if (n <= 0 || *pos + (size_t)n >= cap) {
        return;
    }
    memcpy(out + *pos, line, (size_t)n);
    *pos += (size_t)n;
    out[*pos] = '\0';
}

size_t net_bridge_parse_iw_scan(const char *raw, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    if (!raw || raw[0] == '\0') {
        return 0u;
    }

    char bssid[32] = "";
    char ssid[64] = "";
    char sec[16] = "OPEN";
    int channel = 0;
    int rssi = -100;
    bool in_bss = false;
    size_t pos = 0u;

    const char *p = raw;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        char line[256];
        if (llen >= sizeof(line)) {
            llen = sizeof(line) - 1u;
        }
        memcpy(line, p, llen);
        line[llen] = '\0';
        if (llen > 0u && line[llen - 1u] == '\r') {
            line[--llen] = '\0';
        }

        if (strncmp(line, "BSS ", 4) == 0 && llen >= 21u) {
            if (in_bss) {
                flush_bss_entry(ssid, bssid, channel, rssi, sec, out, cap, &pos);
            }
            in_bss = true;
            memcpy(bssid, line + 4, 17u);
            bssid[17] = '\0';
            ssid[0] = '\0';
            net_copy_str(sec, sizeof(sec), "OPEN");
            channel = 0;
            rssi = -100;
        } else if (in_bss) {
            const char *t = line;
            while (*t == ' ' || *t == '\t') {
                t++;
            }
            if (strncmp(t, "SSID: ", 6) == 0) {
                net_copy_str(ssid, sizeof(ssid), t + 6);
            } else if (strncmp(t, "freq: ", 6) == 0) {
                int freq = atoi(t + 6);
                if (channel == 0) {
                    channel = freq_mhz_to_channel(freq);
                }
            } else if (strncmp(t, "DS Parameter set: channel ", 26) == 0) {
                channel = atoi(t + 26);
            } else if (strncmp(t, "signal: ", 8) == 0) {
                rssi = (int)strtol(t + 8, NULL, 10);
            } else if (strstr(t, "SAE") != NULL) {
                net_copy_str(sec, sizeof(sec), "WPA3");
            } else if (strncmp(t, "RSN:", 4) == 0 && strcmp(sec, "WPA3") != 0) {
                net_copy_str(sec, sizeof(sec), "WPA2");
            } else if (strncmp(t, "WPA:", 4) == 0 && strcmp(sec, "OPEN") == 0) {
                net_copy_str(sec, sizeof(sec), "WPA");
            }
        }

        if (!nl) {
            break;
        }
        p = nl + 1;
    }

    if (in_bss) {
        flush_bss_entry(ssid, bssid, channel, rssi, sec, out, cap, &pos);
    }
    return pos;
}

static void unblock_wifi_rfkill(void) {
    DIR *d = opendir("/sys/class/rfkill");
    if (!d) {
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "rfkill", 6) != 0) {
            continue;
        }
        char p[PATH_MAX];
        char rtype[32];
        if (snprintf(p, sizeof(p), "/sys/class/rfkill/%s/type", ent->d_name) >= (int)sizeof(p)) {
            continue;
        }
        if (!net_read_file(p, rtype, sizeof(rtype)) || strcmp(rtype, "wlan") != 0) {
            continue;
        }
        if (snprintf(p, sizeof(p), "/sys/class/rfkill/%s/soft", ent->d_name) < (int)sizeof(p)) {
            int fd = open(p, O_WRONLY | O_CLOEXEC);
            if (fd >= 0) {
                ssize_t w = write(fd, "0\n", 2);
                (void)w;
                close(fd);
            }
        }
    }
    closedir(d);
}

static size_t run_iw_scan_cmd(const char *iw,
                              const char *ifname,
                              bool dump_only,
                              char *raw,
                              size_t raw_cap) {
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return 0u;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return 0u;
    }
    if (pid == 0) {
        close(pipefd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        if (dump_only) {
            char *argv[] = { (char *)iw, "dev", (char *)ifname, "scan", "dump", NULL };
            execv(iw, argv);
        } else {
            char *argv[] = { (char *)iw, "dev", (char *)ifname, "scan", NULL };
            execv(iw, argv);
        }
        _exit(127);
    }

    close(pipefd[1]);
    size_t got = 0u;
    while (got + 1u < raw_cap) {
        ssize_t r = read(pipefd[0], raw + got, (raw_cap - 1u) - got);
        if (r <= 0) {
            break;
        }
        got += (size_t)r;
    }
    raw[got] = '\0';
    close(pipefd[0]);
    int status = 0;
    (void)waitpid(pid, &status, 0);
    return got;
}

size_t net_bridge_scan(net_bridge_t *net, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    if (!net || !net->has_nic || !net->nic_is_wireless) {
        return 0u;
    }

    static const char *const iw_paths[] = { "/sbin/iw", "/usr/sbin/iw", "/bin/iw", "/usr/bin/iw" };
    const char *iw = find_tool(iw_paths, sizeof(iw_paths) / sizeof(iw_paths[0]));
    if (!iw) {
        return 0u;
    }

    unblock_wifi_rfkill();
    (void)bring_interface_up_promisc(net->nic_if);

    char raw[32768];
    size_t got = run_iw_scan_cmd(iw, net->nic_if, false, raw, sizeof(raw));
    if (got == 0u) {
        /* Fallback to cached BSS dump when a hardware scan is already in progress (-EBUSY). */
        got = run_iw_scan_cmd(iw, net->nic_if, true, raw, sizeof(raw));
    }
    if (got == 0u) {
        return 0u;
    }
    return net_bridge_parse_iw_scan(raw, out, cap);
}

static bool valid_wifi_field(const char *s, size_t max_len) {
    if (!s) {
        return false;
    }
    size_t len = strlen(s);
    if (len > max_len) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu || c == '"' || c == '\\') {
            return false;
        }
    }
    return true;
}

void net_bridge_connect(net_bridge_t *net,
                        const char *ssid,
                        const char *psk,
                        uint8_t *status_out,
                        char *detail,
                        size_t detail_cap) {
    if (status_out) {
        *status_out = 0u;
    }
    if (!net || !ssid || ssid[0] == '\0' || !valid_wifi_field(ssid, 32u)) {
        net_copy_str(detail, detail_cap, "invalid_ssid");
        return;
    }
    if (psk && psk[0] != '\0' && !valid_wifi_field(psk, 63u)) {
        net_copy_str(detail, detail_cap, "invalid_psk");
        return;
    }
    if (!net->has_nic || !net->nic_is_wireless) {
        net_copy_str(detail, detail_cap, "no_wireless_nic");
        return;
    }

    net_bridge_disconnect(net);
    unblock_wifi_rfkill();
    (void)bring_interface_up_promisc(net->nic_if);

    if (psk && psk[0] != '\0') {
        static const char *const wpa_paths[] = {
            "/sbin/wpa_supplicant", "/usr/sbin/wpa_supplicant",
            "/bin/wpa_supplicant", "/usr/bin/wpa_supplicant"
        };
        const char *wpa = find_tool(wpa_paths, sizeof(wpa_paths) / sizeof(wpa_paths[0]));
        if (!wpa) {
            net_copy_str(detail, detail_cap, "wpa_supplicant_not_installed");
            return;
        }
        const char *cfg_path = "/run/rustic-wpa.conf";
        int fd = open(cfg_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            net_copy_str(detail, detail_cap, "wpa_conf_write_failed");
            return;
        }
        char cfg[384];
        int n = snprintf(cfg, sizeof(cfg),
                         "network={\n\tssid=\"%s\"\n\tpsk=\"%s\"\n\tkey_mgmt=WPA-PSK SAE\n\tieee80211w=1\n}\n",
                         ssid, psk);
        if (n <= 0 || (size_t)n >= sizeof(cfg) || write(fd, cfg, (size_t)n) != n) {
            close(fd);
            net_copy_str(detail, detail_cap, "wpa_conf_write_failed");
            return;
        }
        close(fd);

        pid_t pid = fork();
        if (pid < 0) {
            net_copy_str(detail, detail_cap, "fork_failed");
            return;
        }
        if (pid == 0) {
            char *argv[] = {
                (char *)wpa, "-D", "nl80211", "-i", net->nic_if, "-c", (char *)cfg_path, NULL
            };
            execv(wpa, argv);
            _exit(127);
        }
        net->wpa_pid = pid;
        net->connected = true;
        net_copy_str(net->connected_ssid, sizeof(net->connected_ssid), ssid);
        if (status_out) {
            *status_out = 1u;
        }
        net_copy_str(detail, detail_cap, "wpa_supplicant_started");
        return;
    }

    /* Open network: invoke `iw dev <if> connect <ssid>` if `iw` is installed. */
    static const char *const iw_paths[] = { "/sbin/iw", "/usr/sbin/iw", "/bin/iw", "/usr/bin/iw" };
    const char *iw = find_tool(iw_paths, sizeof(iw_paths) / sizeof(iw_paths[0]));
    if (!iw) {
        net_copy_str(detail, detail_cap, "iw_not_installed");
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        net_copy_str(detail, detail_cap, "fork_failed");
        return;
    }
    if (pid == 0) {
        char *argv[] = { (char *)iw, "dev", net->nic_if, "connect", (char *)ssid, NULL };
        execv(iw, argv);
        _exit(127);
    }
    int st = 0;
    (void)waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        net->connected = true;
        net_copy_str(net->connected_ssid, sizeof(net->connected_ssid), ssid);
        if (status_out) {
            *status_out = 1u;
        }
        net_copy_str(detail, detail_cap, "associated");
    } else {
        net_copy_str(detail, detail_cap, "iw_connect_failed");
    }
}

void net_bridge_disconnect(net_bridge_t *net) {
    if (!net) {
        return;
    }
    if (net->wpa_pid > 0) {
        (void)kill(net->wpa_pid, SIGTERM);
        (void)waitpid(net->wpa_pid, NULL, WNOHANG);
        net->wpa_pid = -1;
    }
    net->connected = false;
    net->connected_ssid[0] = '\0';
}

size_t net_bridge_status(net_bridge_t *net,
                         const sys_paths_t *paths,
                         char *out,
                         size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    bool connected = net ? net->connected : false;
    const char *ifname = (net && net->has_nic) ? net->nic_if :
                         ((net && net->has_virtio) ? net->virtio_if : "");
    const char *mac = (net && net->has_nic) ? net->nic_mac :
                      ((net && net->has_virtio) ? net->virtio_mac : "");
    const char *ssid = (net && net->connected) ? net->connected_ssid : "";

    /* If a wired passthrough NIC is operstate=up, report link connected. */
    if (!connected && net && net->has_nic && !net->nic_is_wireless && paths && paths->sys_root) {
        char p[PATH_MAX];
        char state[32];
        if (snprintf(p, sizeof(p), "%s/class/net/%s/operstate",
                     paths->sys_root, net->nic_if) < (int)sizeof(p) &&
            net_read_file(p, state, sizeof(state)) && strcmp(state, "up") == 0) {
            connected = true;
        }
    }

    int n = snprintf(out, cap, "connected=%d\nssid=%s\nifname=%s\nmac=%s",
                     connected ? 1 : 0, ssid, ifname, mac);
    if (n < 0) {
        out[0] = '\0';
        return 0u;
    }
    return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}
