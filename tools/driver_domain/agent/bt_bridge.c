/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Bluetooth HCI & Kernel Management API bridge for `rustic-dd-agent` using pure
 * Linux kernel UAPI socket ABI (zero external `libbluetooth` dependency).
 *
 * Uses `AF_BLUETOOTH` `HCI_CHANNEL_CONTROL` (MGMT API) for BR/EDR + LE dual-mode
 * discovery (`MGMT_OP_START_DISCOVERY` / `MGMT_EV_DEVICE_FOUND`) so modern BT 5.x
 * controllers (e.g. Intel AX211 CNVi) use kernel-managed Extended Scan + EIR name
 * resolution cleanly, with raw HCI (`0x02` legacy & `0x0D` extended LE Adv) fallback.
 */
#include "protocol.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Pure Linux kernel Bluetooth UAPI constants (include/net/bluetooth/hci.h & mgmt.h). */
#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#ifndef BTPROTO_HCI
#define BTPROTO_HCI 1
#endif
#ifndef HCI_CHANNEL_RAW
#define HCI_CHANNEL_RAW 0
#endif
#ifndef HCI_CHANNEL_CONTROL
#define HCI_CHANNEL_CONTROL 3
#endif
#ifndef HCI_DEV_NONE
#define HCI_DEV_NONE 0xFFFFu
#endif
#ifndef HCIDEVUP
#define HCIDEVUP _IOW('H', 201, int)
#endif
#ifndef HCIGETDEVINFO
#define HCIGETDEVINFO _IOR('H', 211, int)
#endif
#ifndef SOL_HCI
#define SOL_HCI 0
#endif
#ifndef HCI_FILTER
#define HCI_FILTER 2
#endif

/* Linux Bluetooth Management API opcodes & events (stable since Linux 3.4). */
#define MGMT_OP_SET_POWERED       0x0005u
#define MGMT_OP_SET_LE            0x000Du
#define MGMT_OP_START_DISCOVERY   0x0023u
#define MGMT_OP_STOP_DISCOVERY    0x0024u

#define MGMT_EV_DEVICE_FOUND      0x0012u
#define MGMT_EV_DISCOVERING       0x0013u

/* Address/discovery type bitmask: BR/EDR (1) | LE Public (2) | LE Random (4). */
#define MGMT_DISCOVERY_TYPE_ALL   0x07u

/* Non-blocking discovery collection window (3.0s, well inside host 8.0s deadline). */
#define BT_SCAN_WINDOW_MS         3000u
/* Minimum discovery window before honouring an early MGMT_EV_DISCOVERING=0 stop. */
#define BT_SCAN_MIN_WINDOW_MS     1200u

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

struct rustic_hci_dev_info {
    uint16_t dev_id;
    char name[8];
    uint8_t bdaddr[6];
    uint32_t flags;
    uint8_t type;
    uint8_t features[8];
    uint32_t pkt_type;
    uint32_t link_policy;
    uint32_t link_mode;
    uint16_t acl_mtu;
    uint16_t acl_pkts;
    uint16_t sco_mtu;
    uint16_t sco_pkts;
    uint32_t stat[10];
};

static uint16_t bt_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static void bt_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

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

static void bt_sanitize_field(char *dst, size_t cap, const uint8_t *src, size_t len) {
    if (!dst || cap == 0u) {
        return;
    }
    size_t pos = 0u;
    for (size_t i = 0u; i < len && pos + 1u < cap; i++) {
        uint8_t c = src[i];
        if (c == '\t' || c == '|' || c == '\r' || c == '\n') {
            c = ' ';
        }
        if (c >= 0x20u && c <= 0x7Eu) {
            dst[pos++] = (char)c;
        }
    }
    while (pos > 0u && dst[pos - 1u] == ' ') {
        pos--;
    }
    dst[pos] = '\0';
}

static const char *bt_classify_ad_eir(const uint8_t *ad, size_t ad_len, uint8_t addr_type,
                                      char *name_out, size_t name_cap) {
    if (name_out && name_cap > 0u) {
        name_out[0] = '\0';
    }
    bool has_complete_name = false;
    const char *cls = (addr_type == 0u) ? "Classic" : "LE-Peripheral";
    size_t pos = 0u;
    while (pos + 1u < ad_len) {
        uint8_t flen = ad[pos];
        if (flen == 0u || pos + 1u + (size_t)flen > ad_len) {
            break;
        }
        uint8_t ad_type = ad[pos + 1u];
        const uint8_t *val = ad + pos + 2u;
        size_t vlen = (size_t)(flen - 1u);

        if ((ad_type == 0x09u || (ad_type == 0x08u && !has_complete_name)) && vlen > 0u) {
            if (name_out && name_cap > 0u) {
                bt_sanitize_field(name_out, name_cap, val, vlen);
                if (ad_type == 0x09u && name_out[0] != '\0') {
                    has_complete_name = true;
                }
            }
        } else if ((ad_type == 0x02u || ad_type == 0x03u) && vlen >= 2u) {
            /* 16-bit Service Class UUIDs */
            for (size_t off = 0u; off + 2u <= vlen; off += 2u) {
                uint16_t uuid = bt_read_u16_le(val + off);
                if (uuid == 0x1108u || uuid == 0x110Au || uuid == 0x110Bu ||
                    uuid == 0x111Eu || uuid == 0x111Fu || uuid == 0x184Eu ||
                    uuid == 0x184Fu || uuid == 0x1850u || uuid == 0x1853u) {
                    cls = "Audio";
                } else if ((uuid == 0x1812u || uuid == 0x1124u) && strcmp(cls, "Audio") != 0) {
                    cls = "HID";
                }
            }
        } else if (ad_type == 0x0Du && vlen >= 3u) {
            /* Class of Device (3 bytes): Major Device Class is bits 12..8 -> val[1] & 0x1F. */
            uint8_t major = val[1] & 0x1Fu;
            if (major == 0x04u) {
                cls = "Audio";
            } else if (major == 0x05u) {
                cls = "HID";
            } else if (major == 0x02u) {
                cls = "Phone";
            } else if (major == 0x01u) {
                cls = "Computer";
            }
        } else if (ad_type == 0x19u && vlen >= 2u) {
            /* GAP Appearance (16-bit LE): category = appearance >> 6 */
            uint16_t app = bt_read_u16_le(val);
            uint16_t cat = app >> 6u;
            if (cat == 15u) {
                cls = "HID";
            } else if (cat == 33u || cat == 34u || cat == 35u || cat == 36u || cat == 37u) {
                cls = "Audio";
            } else if (cat == 1u) {
                cls = "Phone";
            } else if (cat == 2u) {
                cls = "Computer";
            }
        }
        pos += (size_t)flen + 1u;
    }
    return cls;
}

static bool bt_is_generic_name(const char *name) {
    return !name || name[0] == '\0' || strcmp(name, "BLE-Device") == 0;
}

static void bt_cache_upsert(bt_bridge_t *bt,
                            const char *addr,
                            const char *name,
                            const char *dev_class,
                            int rssi) {
    if (!bt || !addr || addr[0] == '\0') {
        return;
    }
    const char *eff_cls = (dev_class && dev_class[0] != '\0') ? dev_class : "LE-Peripheral";
    for (size_t i = 0u; i < bt->cached_count; i++) {
        if (strcmp(bt->cached[i].addr, addr) == 0) {
            if (!bt_is_generic_name(name)) {
                bt_copy_str(bt->cached[i].name, sizeof(bt->cached[i].name), name);
            }
            if (strcmp(eff_cls, "LE-Peripheral") != 0 && strcmp(eff_cls, "Classic") != 0) {
                bt_copy_str(bt->cached[i].dev_class, sizeof(bt->cached[i].dev_class), eff_cls);
            } else if (bt->cached[i].dev_class[0] == '\0') {
                bt_copy_str(bt->cached[i].dev_class, sizeof(bt->cached[i].dev_class), eff_cls);
            }
            if (rssi != 0) {
                bt->cached[i].rssi = rssi;
            }
            return;
        }
    }

    size_t slot = bt->cached_count;
    if (slot < BT_MAX_CACHED_DEVS) {
        bt->cached_count++;
    } else {
        /* Prefer evicting an unnamed/weakest entry when a named device arrives. */
        if (bt_is_generic_name(name)) {
            return;
        }
        size_t victim = BT_MAX_CACHED_DEVS;
        int worst_rssi = 127;
        for (size_t i = 0u; i < bt->cached_count; i++) {
            if (bt_is_generic_name(bt->cached[i].name) && bt->cached[i].rssi <= worst_rssi) {
                worst_rssi = bt->cached[i].rssi;
                victim = i;
            }
        }
        if (victim == BT_MAX_CACHED_DEVS) {
            return;
        }
        slot = victim;
    }

    bt_device_entry_t *e = &bt->cached[slot];
    bt_copy_str(e->addr, sizeof(e->addr), addr);
    bt_copy_str(e->name, sizeof(e->name), !bt_is_generic_name(name) ? name : "BLE-Device");
    bt_copy_str(e->dev_class, sizeof(e->dev_class), eff_cls);
    e->rssi = rssi;
}

/* Parse H4 HCI LE Advertising Report (0x04 0x3E <len> 0x02 ...) &
 * LE Extended Advertising Report (0x04 0x3E <len> 0x0D ...) into cache. */
void bt_bridge_parse_hci_event(bt_bridge_t *bt, const uint8_t *pkt, size_t len) {
    if (!bt || !pkt || len < 5u || pkt[0] != 0x04u || pkt[1] != 0x3Eu) {
        return;
    }
    uint8_t subevt = pkt[3];
    uint8_t num_reports = pkt[4];
    size_t off = 5u;

    if (subevt == 0x02u) {
        for (uint8_t r = 0u; r < num_reports && off + 10u <= len; r++) {
            /* [0]=evt_type, [1]=addr_type, [2..8]=bdaddr (LE), [8]=data_len, [9..]=ad, last=rssi */
            uint8_t addr_type = (pkt[off + 1u] == 0u) ? 1u : 2u;
            const uint8_t *bd = pkt + off + 2u;
            uint8_t data_len = pkt[off + 8u];
            if (off + 9u + (size_t)data_len + 1u > len) {
                break;
            }
            char addr[18];
            (void)snprintf(addr, sizeof(addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                           bd[5], bd[4], bd[3], bd[2], bd[1], bd[0]);
            char name[64];
            const char *cls = bt_classify_ad_eir(pkt + off + 9u, (size_t)data_len, addr_type,
                                                 name, sizeof(name));
            int rssi = (int)(int8_t)pkt[off + 9u + data_len];
            bt_cache_upsert(bt, addr, name, cls, rssi);
            off += 9u + (size_t)data_len + 1u;
        }
    } else if (subevt == 0x0Du) {
        for (uint8_t r = 0u; r < num_reports && off + 24u <= len; r++) {
            /* Extended Adv Report (BT 5.0+):
             * [0..2]=event_type, [2]=addr_type, [3..9]=bdaddr (LE), [13]=rssi, [23]=data_len, [24..]=ad */
            uint8_t addr_type = (pkt[off + 2u] == 0u) ? 1u : 2u;
            const uint8_t *bd = pkt + off + 3u;
            int rssi = (int)(int8_t)pkt[off + 13u];
            uint8_t data_len = pkt[off + 23u];
            if (off + 24u + (size_t)data_len > len) {
                break;
            }
            char addr[18];
            (void)snprintf(addr, sizeof(addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                           bd[5], bd[4], bd[3], bd[2], bd[1], bd[0]);
            char name[64];
            const char *cls = bt_classify_ad_eir(pkt + off + 24u, (size_t)data_len, addr_type,
                                                 name, sizeof(name));
            bt_cache_upsert(bt, addr, name, cls, rssi);
            off += 24u + (size_t)data_len;
        }
    }
}

void bt_bridge_parse_mgmt_event(bt_bridge_t *bt, const uint8_t *pkt, size_t len, uint64_t now_ms) {
    if (!bt || !pkt || len < 6u) {
        return;
    }
    uint16_t ev = bt_read_u16_le(pkt);
    uint16_t idx = bt_read_u16_le(pkt + 2u);
    uint16_t plen = bt_read_u16_le(pkt + 4u);
    if (6u + (size_t)plen > len) {
        return;
    }
    if (bt->has_bt && idx != bt->dev_id && idx != HCI_DEV_NONE) {
        return;
    }
    const uint8_t *p = pkt + 6u;

    if (ev == MGMT_EV_DEVICE_FOUND && plen >= 14u) {
        /* bdaddr[6] (LE), addr_type(1), rssi(1), flags(4), eir_len(2), eir[...] */
        const uint8_t *bd = p;
        uint8_t addr_type = p[6];
        int rssi = (int)(int8_t)p[7];
        uint16_t eir_len = bt_read_u16_le(p + 12u);
        if (14u + (size_t)eir_len > (size_t)plen) {
            eir_len = (uint16_t)(plen - 14u);
        }
        char addr[18];
        (void)snprintf(addr, sizeof(addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                       bd[5], bd[4], bd[3], bd[2], bd[1], bd[0]);
        char name[64];
        const char *cls = bt_classify_ad_eir(p + 14u, (size_t)eir_len, addr_type,
                                             name, sizeof(name));
        bt_cache_upsert(bt, addr, name, cls, rssi);
    } else if (ev == MGMT_EV_DISCOVERING && plen >= 2u) {
        uint8_t discovering = p[1];
        if (discovering == 0u && bt->scan_active &&
            now_ms >= bt->scan_started_ms + BT_SCAN_MIN_WINDOW_MS) {
            bt->scan_active = false;
            bt->scan_result_ready = true;
        }
    }
}

static int bt_mgmt_send(bt_bridge_t *bt, uint16_t opcode, const uint8_t *params, uint16_t plen) {
    if (!bt || bt->mgmt_fd < 0 || plen > 64u) {
        return -1;
    }
    uint8_t buf[6u + 64u];
    bt_write_u16_le(buf, opcode);
    bt_write_u16_le(buf + 2u, bt->dev_id);
    bt_write_u16_le(buf + 4u, plen);
    if (plen > 0u && params) {
        memcpy(buf + 6u, params, plen);
    }
    ssize_t w = write(bt->mgmt_fd, buf, 6u + (size_t)plen);
    return (w == (ssize_t)(6u + (size_t)plen)) ? 0 : -1;
}

static void bt_mgmt_open_and_power(bt_bridge_t *bt) {
    if (!bt || !bt->has_bt || bt->mgmt_fd >= 0) {
        return;
    }
    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) {
        return;
    }
    struct rustic_sockaddr_hci addr;
    memset(&addr, 0, sizeof(addr));
    addr.hci_family = AF_BLUETOOTH;
    addr.hci_dev = HCI_DEV_NONE;
    addr.hci_channel = HCI_CHANNEL_CONTROL;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }
    bt->mgmt_fd = fd;
    uint8_t one = 1u;
    (void)bt_mgmt_send(bt, MGMT_OP_SET_LE, &one, 1u);
    if (bt_mgmt_send(bt, MGMT_OP_SET_POWERED, &one, 1u) == 0) {
        bt->mgmt_powered = true;
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool bt_parse_bdaddr_bytes(const char *raw, uint8_t out_msb[6], char norm_out[18]) {
    if (!raw) {
        return false;
    }
    while (*raw != '\0' && isspace((unsigned char)*raw)) {
        raw++;
    }
    uint8_t b[6];
    bool all_zero = true;
    for (size_t i = 0u; i < 6u; i++) {
        int hi = hex_nibble(raw[i * 3u]);
        int lo = hex_nibble(raw[i * 3u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        if (i < 5u && raw[i * 3u + 2u] != ':') {
            return false;
        }
        b[i] = (uint8_t)((hi << 4) | lo);
        if (b[i] != 0u) {
            all_zero = false;
        }
    }
    char tail = raw[17];
    if (tail != '\0' && !isspace((unsigned char)tail)) {
        return false;
    }
    if (all_zero) {
        return false;
    }
    if (out_msb) {
        memcpy(out_msb, b, 6u);
    }
    if (norm_out) {
        (void)snprintf(norm_out, 18u, "%02X:%02X:%02X:%02X:%02X:%02X",
                       b[0], b[1], b[2], b[3], b[4], b[5]);
    }
    return true;
}

static void bt_read_controller_addr(bt_bridge_t *bt, const sys_paths_t *paths, int hci_fd) {
    if (!bt) {
        return;
    }
    const char *sys_root = (paths && paths->sys_root) ? paths->sys_root : "/sys";
    if (bt->hci_name[0] != '\0') {
        char addr_path[PATH_MAX];
        int n = snprintf(addr_path, sizeof(addr_path), "%s/class/bluetooth/%s/address",
                         sys_root, bt->hci_name);
        if (n > 0 && (size_t)n < sizeof(addr_path)) {
            int afd = open(addr_path, O_RDONLY | O_CLOEXEC);
            if (afd >= 0) {
                char raw[64];
                ssize_t nr = read(afd, raw, sizeof(raw) - 1u);
                close(afd);
                if (nr > 0) {
                    raw[nr] = '\0';
                    char norm[18];
                    if (bt_parse_bdaddr_bytes(raw, NULL, norm)) {
                        bt_copy_str(bt->addr, sizeof(bt->addr), norm);
                        return;
                    }
                }
            }
        }
    }

    if (hci_fd >= 0) {
        struct rustic_hci_dev_info di;
        memset(&di, 0, sizeof(di));
        di.dev_id = bt->dev_id;
        if (ioctl(hci_fd, HCIGETDEVINFO, &di) == 0) {
            bool any_nz = false;
            for (size_t i = 0u; i < 6u; i++) {
                if (di.bdaddr[i] != 0u) {
                    any_nz = true;
                    break;
                }
            }
            if (any_nz) {
                (void)snprintf(bt->addr, sizeof(bt->addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                               di.bdaddr[5], di.bdaddr[4], di.bdaddr[3],
                               di.bdaddr[2], di.bdaddr[1], di.bdaddr[0]);
                return;
            }
        }
    }

    if (bt->addr[0] == '\0') {
        bt_copy_str(bt->addr, sizeof(bt->addr), "00:00:00:00:00:00");
    }
}

void unblock_bt_rfkill(const sys_paths_t *paths) {
    const char *sys_root = (paths && paths->sys_root) ? paths->sys_root : "/sys";
    char rfkill_dir[PATH_MAX];
    int n = snprintf(rfkill_dir, sizeof(rfkill_dir), "%s/class/rfkill", sys_root);
    if (n <= 0 || (size_t)n >= sizeof(rfkill_dir)) {
        return;
    }
    DIR *d = opendir(rfkill_dir);
    if (!d) {
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "rfkill", 6) != 0) {
            continue;
        }
        char soft_path[PATH_MAX];
        int sn = snprintf(soft_path, sizeof(soft_path), "%s/%s/soft", rfkill_dir, ent->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(soft_path)) {
            continue;
        }
        int fd = open(soft_path, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t w = write(fd, "0\n", 2u);
            (void)w;
            close(fd);
        }
    }
    closedir(d);
}

bool bt_bridge_format_bdaddr_event(const bt_bridge_t *bt, uint8_t out[13]) {
    if (!bt || !out || !bt->has_bt) {
        return false;
    }
    uint8_t msb[6];
    if (!bt_parse_bdaddr_bytes(bt->addr, msb, NULL)) {
        return false;
    }
    /* Standard H4 EVT_COMMAND_COMPLETE (0x0E) for HCI_Read_BD_ADDR (0x1009), LSB-first BD_ADDR. */
    out[0] = 0x04u;
    out[1] = 0x0Eu;
    out[2] = 0x0Au;
    out[3] = 0x01u;
    out[4] = 0x09u;
    out[5] = 0x10u;
    out[6] = 0x00u;
    out[7] = msb[5];
    out[8] = msb[4];
    out[9] = msb[3];
    out[10] = msb[2];
    out[11] = msb[1];
    out[12] = msb[0];
    return true;
}

bool bt_bridge_refresh(bt_bridge_t *bt, const sys_paths_t *paths, bool open_socket) {
    if (!bt) {
        return false;
    }
    if (bt->addr[0] == '\0') {
        bt_copy_str(bt->addr, sizeof(bt->addr), "00:00:00:00:00:00");
    }
    if (bt->has_bt && (!open_socket || (bt->hci_fd >= 0 && bt->mgmt_fd >= 0))) {
        return false;
    }

    const char *sys_root = (paths && paths->sys_root) ? paths->sys_root : "/sys";
    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/class/bluetooth", sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return false;
    }

    DIR *d = opendir(dir_path);
    if (!d) {
        return false;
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
        return false;
    }
    bool newly_found = !bt->has_bt;
    bt->has_bt = true;
    bt->dev_id = best_id;
    bt_copy_str(bt->hci_name, sizeof(bt->hci_name), best_name);
    bt_read_controller_addr(bt, paths, -1);

    if (!open_socket) {
        return newly_found;
    }

    unblock_bt_rfkill(paths);
    bt_mgmt_open_and_power(bt);

    if (bt->hci_fd < 0) {
        int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, BTPROTO_HCI);
        if (fd < 0) {
            return newly_found || bt->mgmt_fd >= 0;
        }

        /* Attempt to bring HCI adapter UP (non-fatal if already UP or EPERM). */
        (void)ioctl(fd, HCIDEVUP, (unsigned long)bt->dev_id);
        bt_read_controller_addr(bt, paths, fd);

        struct rustic_sockaddr_hci addr;
        memset(&addr, 0, sizeof(addr));
        addr.hci_family = AF_BLUETOOTH;
        addr.hci_dev = bt->dev_id;
        addr.hci_channel = HCI_CHANNEL_RAW;

        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(fd);
            return newly_found || bt->mgmt_fd >= 0;
        }

        /* Enable reception of all HCI event/ACL packet types on the raw socket. */
        struct rustic_hci_filter flt;
        flt.type_mask = 0xFFFFFFFFu;
        flt.event_mask[0] = 0xFFFFFFFFu;
        flt.event_mask[1] = 0xFFFFFFFFu;
        flt.opcode = 0u;
        (void)setsockopt(fd, SOL_HCI, HCI_FILTER, &flt, sizeof(flt));

        bt->hci_fd = fd;
        if (strcmp(bt->addr, "00:00:00:00:00:00") == 0) {
            static const uint8_t read_bd_addr[] = { 0x01u, 0x09u, 0x10u, 0x00u };
            (void)bt_bridge_hci_tx(bt, read_bd_addr, sizeof(read_bd_addr));
        }
        return true;
    }
    return newly_found;
}

void bt_bridge_init(bt_bridge_t *bt, const sys_paths_t *paths, bool open_socket) {
    if (!bt) {
        return;
    }
    memset(bt, 0, sizeof(*bt));
    bt->hci_fd = -1;
    bt->mgmt_fd = -1;
    bt_copy_str(bt->addr, sizeof(bt->addr), "00:00:00:00:00:00");
    (void)bt_bridge_refresh(bt, paths, open_socket);
}

void bt_bridge_close(bt_bridge_t *bt) {
    if (!bt) {
        return;
    }
    if (bt->hci_fd >= 0) {
        close(bt->hci_fd);
        bt->hci_fd = -1;
    }
    if (bt->mgmt_fd >= 0) {
        close(bt->mgmt_fd);
        bt->mgmt_fd = -1;
    }
    bt->scan_active = false;
    bt->scan_result_ready = false;
    bt->scan_pending_count = 0u;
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
        bt_bridge_parse_hci_event(bt, out, (size_t)n);
    }
    return n;
}

void bt_bridge_poll_mgmt_rx(bt_bridge_t *bt, uint64_t now_ms) {
    if (!bt || bt->mgmt_fd < 0) {
        return;
    }
    uint8_t buf[1024];
    for (int i = 0; i < 32; i++) {
        ssize_t n = read(bt->mgmt_fd, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        bt_bridge_parse_mgmt_event(bt, buf, (size_t)n, now_ms);
    }
}

static size_t bt_format_cached(const bt_bridge_t *bt, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    if (!bt || !bt->has_bt) {
        return 0u;
    }
    size_t pos = 0u;
    /* Emit named peripherals first so Bluetooth UI lists show readable devices at the top. */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0u; i < bt->cached_count; i++) {
            bool is_generic = bt_is_generic_name(bt->cached[i].name);
            if ((pass == 0 && is_generic) || (pass == 1 && !is_generic)) {
                continue;
            }
            const char *cls = bt->cached[i].dev_class[0] ? bt->cached[i].dev_class : "LE-Peripheral";
            char line[160];
            int n = snprintf(line, sizeof(line), "%s\t%s\t%d\t%s\n",
                             bt->cached[i].addr, bt->cached[i].name, bt->cached[i].rssi, cls);
            if (n <= 0 || pos + (size_t)n >= cap) {
                return pos;
            }
            memcpy(out + pos, line, (size_t)n);
            pos += (size_t)n;
            out[pos] = '\0';
        }
    }
    return pos;
}

static void bt_start_hw_discovery(bt_bridge_t *bt) {
    if (!bt || !bt->has_bt) {
        return;
    }
    if (bt->mgmt_fd >= 0) {
        uint8_t one = 1u;
        if (!bt->mgmt_powered) {
            (void)bt_mgmt_send(bt, MGMT_OP_SET_LE, &one, 1u);
            if (bt_mgmt_send(bt, MGMT_OP_SET_POWERED, &one, 1u) == 0) {
                bt->mgmt_powered = true;
            }
        }
        uint8_t dtype = MGMT_DISCOVERY_TYPE_ALL;
        (void)bt_mgmt_send(bt, MGMT_OP_START_DISCOVERY, &dtype, 1u);
        return;
    }
    if (bt->hci_fd >= 0) {
        /* Raw HCI fallback when MGMT channel is unavailable: disable prior scan, set active
         * 60ms/30ms scan parameters, then enable LE scanning. */
        static const uint8_t le_scan_disable[] = {
            0x01u, 0x0Cu, 0x20u, 0x02u, 0x00u, 0x00u
        };
        static const uint8_t le_scan_params[] = {
            0x01u, 0x0Bu, 0x20u, 0x07u, 0x01u, 0x60u, 0x00u, 0x30u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t le_scan_enable[] = {
            0x01u, 0x0Cu, 0x20u, 0x02u, 0x01u, 0x00u
        };
        (void)bt_bridge_hci_tx(bt, le_scan_disable, sizeof(le_scan_disable));
        (void)bt_bridge_hci_tx(bt, le_scan_params, sizeof(le_scan_params));
        (void)bt_bridge_hci_tx(bt, le_scan_enable, sizeof(le_scan_enable));
    }
}

static void bt_stop_hw_discovery(bt_bridge_t *bt) {
    if (!bt || !bt->has_bt) {
        return;
    }
    if (bt->mgmt_fd >= 0) {
        uint8_t dtype = MGMT_DISCOVERY_TYPE_ALL;
        (void)bt_mgmt_send(bt, MGMT_OP_STOP_DISCOVERY, &dtype, 1u);
        return;
    }
    if (bt->hci_fd >= 0) {
        static const uint8_t le_scan_disable[] = {
            0x01u, 0x0Cu, 0x20u, 0x02u, 0x00u, 0x00u
        };
        (void)bt_bridge_hci_tx(bt, le_scan_disable, sizeof(le_scan_disable));
    }
}

void bt_bridge_scan_start_dd(bt_bridge_t *bt, uint32_t dd_seq, uint64_t now_ms) {
    if (!bt) {
        return;
    }
    if (bt->scan_pending_count < BT_SCAN_MAX_PENDING_SEQS) {
        bt->scan_pending_seqs[bt->scan_pending_count++] = dd_seq;
    }
    if (!bt->has_bt || (bt->mgmt_fd < 0 && bt->hci_fd < 0)) {
        bt->scan_active = false;
        bt->scan_result_ready = true;
        return;
    }
    if (!bt->scan_active) {
        bt->scan_active = true;
        bt->scan_result_ready = false;
        bt->scan_started_ms = now_ms;
        bt_start_hw_discovery(bt);
    }
}

void bt_bridge_tick(bt_bridge_t *bt, uint64_t now_ms) {
    if (!bt || !bt->scan_active) {
        return;
    }
    if (now_ms >= bt->scan_started_ms + BT_SCAN_WINDOW_MS || now_ms < bt->scan_started_ms) {
        bt_stop_hw_discovery(bt);
        bt->scan_active = false;
        bt->scan_result_ready = true;
    }
}

bool bt_bridge_needs_fast_tick(const bt_bridge_t *bt) {
    return bt && bt->scan_active;
}

bool bt_bridge_take_scan_result(bt_bridge_t *bt,
                                char *out,
                                size_t cap,
                                size_t *len_out,
                                uint32_t *seqs_out,
                                size_t max_seqs,
                                size_t *seq_cnt_out) {
    if (len_out) {
        *len_out = 0u;
    }
    if (seq_cnt_out) {
        *seq_cnt_out = 0u;
    }
    if (!bt || !bt->scan_result_ready) {
        return false;
    }
    bt->scan_result_ready = false;
    size_t n = bt_format_cached(bt, out, cap);
    if (len_out) {
        *len_out = n;
    }
    size_t cnt = bt->scan_pending_count;
    if (cnt > max_seqs) {
        cnt = max_seqs;
    }
    if (seqs_out && cnt > 0u) {
        memcpy(seqs_out, bt->scan_pending_seqs, cnt * sizeof(uint32_t));
    }
    if (seq_cnt_out) {
        *seq_cnt_out = cnt;
    }
    bt->scan_pending_count = 0u;
    return true;
}

size_t bt_bridge_scan(bt_bridge_t *bt, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    if (!bt || !bt->has_bt) {
        return 0u;
    }
    if (bt->mgmt_fd >= 0 || bt->hci_fd >= 0) {
        bt_start_hw_discovery(bt);
    }
    return bt_format_cached(bt, out, cap);
}
