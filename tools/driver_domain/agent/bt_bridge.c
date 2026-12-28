/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Bluetooth HCI bridge for `rustic-dd-agent` using pure Linux kernel UAPI
 * socket ABI (zero external `libbluetooth` dependency).
 */
#include "protocol.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Pure Linux kernel Bluetooth UAPI constants (include/net/bluetooth/hci.h). */
#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#ifndef BTPROTO_HCI
#define BTPROTO_HCI 1
#endif
#ifndef HCI_CHANNEL_RAW
#define HCI_CHANNEL_RAW 0
#endif
#ifndef HCIDEVUP
#define HCIDEVUP _IOW('H', 201, int)
#endif
#ifndef SOL_HCI
#define SOL_HCI 0
#endif
#ifndef HCI_FILTER
#define HCI_FILTER 2
#endif

struct rustic_sockaddr_hci {
    sa_family_t hci_family;
    unsigned short hci_dev;
    unsigned short hci_channel;
};

struct rustic_hci_filter {
    uint32_t type_mask;
    uint32_t event_mask[2];
    uint16_t opcode;
};

static void bt_copy_str(char *dst, size_t cap, const char *src) {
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

static void bt_cache_upsert(bt_bridge_t *bt, const char *addr, const char *name, int rssi) {
    if (!bt || !addr || addr[0] == '\0') {
        return;
    }
    for (size_t i = 0u; i < bt->cached_count; i++) {
        if (strcmp(bt->cached[i].addr, addr) == 0) {
            if (name && name[0] != '\0') {
                bt_copy_str(bt->cached[i].name, sizeof(bt->cached[i].name), name);
            }
            bt->cached[i].rssi = rssi;
            return;
        }
    }
    if (bt->cached_count < BT_MAX_CACHED_DEVS) {
        bt_device_entry_t *e = &bt->cached[bt->cached_count++];
        bt_copy_str(e->addr, sizeof(e->addr), addr);
        bt_copy_str(e->name, sizeof(e->name), (name && name[0] != '\0') ? name : "BLE-Device");
        e->rssi = rssi;
    }
}

/* Parse H4 HCI LE Advertising Report (0x04 0x3E <len> 0x02 <num_reports> ...) into cache. */
static void bt_parse_le_adv_report(bt_bridge_t *bt, const uint8_t *pkt, size_t len) {
    if (!bt || !pkt || len < 15u) {
        return;
    }
    if (pkt[0] != 0x04u || pkt[1] != 0x3Eu || pkt[3] != 0x02u) {
        return;
    }
    uint8_t num_reports = pkt[4];
    size_t off = 5u;
    for (uint8_t r = 0u; r < num_reports && off + 10u <= len; r++) {
        /* [0]=evt_type, [1]=addr_type, [2..8]=bdaddr (LE), [8]=data_len, [9..]=ad, last=rssi */
        const uint8_t *bd = pkt + off + 2u;
        uint8_t data_len = pkt[off + 8u];
        if (off + 9u + (size_t)data_len + 1u > len) {
            break;
        }
        char addr[18];
        (void)snprintf(addr, sizeof(addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                       bd[5], bd[4], bd[3], bd[2], bd[1], bd[0]);
        char name[64];
        name[0] = '\0';
        size_t ad_pos = 0u;
        const uint8_t *ad = pkt + off + 9u;
        while (ad_pos + 1u < data_len) {
            uint8_t field_len = ad[ad_pos];
            if (field_len == 0u || ad_pos + 1u + field_len > data_len) {
                break;
            }
            uint8_t ad_type = ad[ad_pos + 1u];
            if ((ad_type == 0x08u || ad_type == 0x09u) && field_len > 1u) {
                size_t nlen = (size_t)(field_len - 1u);
                if (nlen >= sizeof(name)) {
                    nlen = sizeof(name) - 1u;
                }
                memcpy(name, ad + ad_pos + 2u, nlen);
                name[nlen] = '\0';
            }
            ad_pos += (size_t)field_len + 1u;
        }
        int rssi = (int)(int8_t)pkt[off + 9u + data_len];
        bt_cache_upsert(bt, addr, name, rssi);
        off += 9u + (size_t)data_len + 1u;
    }
}

void bt_bridge_init(bt_bridge_t *bt, const sys_paths_t *paths, bool open_socket) {
    if (!bt) {
        return;
    }
    memset(bt, 0, sizeof(*bt));
    bt->hci_fd = -1;

    const char *sys_root = (paths && paths->sys_root) ? paths->sys_root : "/sys";
    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/class/bluetooth", sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return;
    }

    DIR *d = opendir(dir_path);
    if (!d) {
        return;
    }
    unsigned short best_id = 0xFFFFu;
    char best_name[32];
    best_name[0] = '\0';
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "hci", 3) != 0 || !isdigit((unsigned char)ent->d_name[3])) {
            continue;
        }
        char *endp = NULL;
        unsigned long id = strtoul(ent->d_name + 3, &endp, 10);
        if (endp && *endp == '\0' && id < 256ul && (unsigned short)id < best_id) {
            best_id = (unsigned short)id;
            bt_copy_str(best_name, sizeof(best_name), ent->d_name);
        }
    }
    closedir(d);

    if (best_id == 0xFFFFu) {
        return;
    }
    bt->has_bt = true;
    bt->dev_id = best_id;
    bt_copy_str(bt->hci_name, sizeof(bt->hci_name), best_name);

    if (!open_socket) {
        return;
    }

    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) {
        return;
    }

    /* Attempt to bring HCI adapter UP (non-fatal if already UP or EPERM). */
    (void)ioctl(fd, HCIDEVUP, (unsigned long)bt->dev_id);

    struct rustic_sockaddr_hci addr;
    memset(&addr, 0, sizeof(addr));
    addr.hci_family = AF_BLUETOOTH;
    addr.hci_dev = bt->dev_id;
    addr.hci_channel = HCI_CHANNEL_RAW;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }

    /* Enable reception of all HCI event/ACL packet types on the raw socket. */
    struct rustic_hci_filter flt;
    flt.type_mask = 0xFFFFFFFFu;
    flt.event_mask[0] = 0xFFFFFFFFu;
    flt.event_mask[1] = 0xFFFFFFFFu;
    flt.opcode = 0u;
    (void)setsockopt(fd, SOL_HCI, HCI_FILTER, &flt, sizeof(flt));

    bt->hci_fd = fd;
}

void bt_bridge_close(bt_bridge_t *bt) {
    if (!bt) {
        return;
    }
    if (bt->hci_fd >= 0) {
        close(bt->hci_fd);
        bt->hci_fd = -1;
    }
}

int bt_bridge_hci_tx(bt_bridge_t *bt, const uint8_t *data, size_t len) {
    if (!bt || bt->hci_fd < 0 || !data || len == 0u) {
        return -1;
    }
    ssize_t w = write(bt->hci_fd, data, len);
    return (w == (ssize_t)len) ? 0 : -1;
}

ssize_t bt_bridge_poll_hci_rx(bt_bridge_t *bt, uint8_t *out, size_t cap) {
    if (!bt || bt->hci_fd < 0 || !out || cap == 0u) {
        return -1;
    }
    ssize_t n = read(bt->hci_fd, out, cap);
    if (n > 0) {
        bt_parse_le_adv_report(bt, out, (size_t)n);
    }
    return n;
}

size_t bt_bridge_scan(bt_bridge_t *bt, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    if (!bt || !bt->has_bt) {
        return 0u;
    }

    /* If raw HCI socket is open, trigger a passive LE scan enable command (0x200C). */
    if (bt->hci_fd >= 0) {
        /* H4 HCI_Command: OGF=0x08 OCF=0x000B (LE Set Scan Parameters), passive 10ms */
        static const uint8_t le_scan_params[] = {
            0x01u, 0x0Bu, 0x20u, 0x07u, 0x00u, 0x10u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u
        };
        /* H4 HCI_Command: OGF=0x08 OCF=0x000C (LE Set Scan Enable: enable=1, filter_dup=1) */
        static const uint8_t le_scan_enable[] = {
            0x01u, 0x0Cu, 0x20u, 0x02u, 0x01u, 0x01u
        };
        (void)bt_bridge_hci_tx(bt, le_scan_params, sizeof(le_scan_params));
        (void)bt_bridge_hci_tx(bt, le_scan_enable, sizeof(le_scan_enable));
    }

    size_t pos = 0u;
    for (size_t i = 0u; i < bt->cached_count; i++) {
        char line[128];
        int n = snprintf(line, sizeof(line), "%s\t%s\t%d\n",
                         bt->cached[i].addr, bt->cached[i].name, bt->cached[i].rssi);
        if (n <= 0 || pos + (size_t)n >= cap) {
            break;
        }
        memcpy(out + pos, line, (size_t)n);
        pos += (size_t)n;
        out[pos] = '\0';
    }
    return pos;
}
