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
#include <time.h>
#include <unistd.h>

static const uint8_t DEFAULT_GUEST_MAC[6] = { 0x02u, 0x52u, 0x55u, 0x53u, 0x44u, 0x01u };
static void unblock_wifi_rfkill(void);

static void net_klog(const char *msg) {
    if (!msg || getpid() != 1) {
        return;
    }
    const size_t len = strlen(msg);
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

bool net_bridge_parse_mac(const char *str, uint8_t out[6]) {
    if (!str || !out) {
        return false;
    }
    uint8_t tmp[6];
    for (size_t i = 0u; i < 6u; i++) {
        int hi = hex_nibble(str[i * 3u]);
        int lo = hex_nibble(str[i * 3u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        if (i < 5u && str[i * 3u + 2u] != ':') {
            return false;
        }
        tmp[i] = (uint8_t)((hi << 4) | lo);
    }
    bool all_zero = true;
    for (size_t i = 0u; i < 6u; i++) {
        if (tmp[i] != 0u) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) {
        return false;
    }
    memcpy(out, tmp, 6u);
    return true;
}

static bool mac_is_unicast_nonzero(const uint8_t mac[6]) {
    if ((mac[0] & 1u) != 0u) {
        return false;
    }
    for (size_t i = 0u; i < 6u; i++) {
        if (mac[i] != 0u) {
            return true;
        }
    }
    return false;
}

static uint16_t ones_complement_finish(uint32_t sum) {
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

static uint32_t checksum_add_bytes(uint32_t sum, const uint8_t *data, size_t len) {
    size_t i = 0u;
    while (i + 1u < len) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1u];
        i += 2u;
    }
    if (i < len) {
        sum += (uint32_t)data[i] << 8;
    }
    return sum;
}

static void recompute_ipv4_udp_checksum(uint8_t *ip, size_t ip_total_avail, size_t ihl) {
    if (ip_total_avail < ihl + 8u) {
        return;
    }
    uint8_t *udp = ip + ihl;
    uint16_t udp_len = (uint16_t)(((uint16_t)udp[4] << 8) | (uint16_t)udp[5]);
    if (udp_len < 8u || ihl + (size_t)udp_len > ip_total_avail) {
        return;
    }
    udp[6] = 0u;
    udp[7] = 0u;
    uint32_t sum = 0u;
    sum = checksum_add_bytes(sum, ip + 12u, 8u);
    sum += 17u;
    sum += (uint32_t)udp_len;
    sum = checksum_add_bytes(sum, udp, (size_t)udp_len);
    uint16_t csum = ones_complement_finish(sum);
    if (csum == 0u) {
        csum = 0xFFFFu;
    }
    udp[6] = (uint8_t)(csum >> 8);
    udp[7] = (uint8_t)(csum & 0xFFu);
}

static void recompute_icmpv6_checksum(uint8_t *ip6, size_t avail) {
    if (avail < 40u + 8u) {
        return;
    }
    uint16_t plen = (uint16_t)(((uint16_t)ip6[4] << 8) | (uint16_t)ip6[5]);
    if (plen < 8u || 40u + (size_t)plen > avail) {
        return;
    }
    uint8_t *icmp = ip6 + 40u;
    icmp[2] = 0u;
    icmp[3] = 0u;
    uint32_t sum = 0u;
    sum = checksum_add_bytes(sum, ip6 + 8u, 32u);
    sum += (uint32_t)plen;
    sum += 58u;
    sum = checksum_add_bytes(sum, icmp, (size_t)plen);
    uint16_t csum = ones_complement_finish(sum);
    icmp[2] = (uint8_t)(csum >> 8);
    icmp[3] = (uint8_t)(csum & 0xFFu);
}

static bool rewrite_dhcp_options_client_id(uint8_t *bootp,
                                           size_t bootp_len,
                                           const uint8_t from_mac[6],
                                           const uint8_t to_mac[6]) {
    if (bootp_len < 240u) {
        return false;
    }
    if (bootp[236] != 0x63u || bootp[237] != 0x82u || bootp[238] != 0x53u || bootp[239] != 0x63u) {
        return false;
    }
    bool changed = false;
    size_t pos = 240u;
    while (pos < bootp_len) {
        uint8_t opt = bootp[pos++];
        if (opt == 0u) {
            continue;
        }
        if (opt == 255u) {
            break;
        }
        if (pos >= bootp_len) {
            break;
        }
        uint8_t olen = bootp[pos++];
        if (pos + (size_t)olen > bootp_len) {
            break;
        }
        if (opt == 61u && olen == 7u && bootp[pos] == 1u &&
            memcmp(bootp + pos + 1u, from_mac, 6u) == 0) {
            memcpy(bootp + pos + 1u, to_mac, 6u);
            changed = true;
        }
        pos += (size_t)olen;
    }
    return changed;
}

void net_bridge_rewrite_tx(uint8_t *frame,
                           size_t len,
                           const uint8_t guest_mac[6],
                           const uint8_t nic_mac[6]) {
    if (!frame || !guest_mac || !nic_mac || len < ETH_HDR_LEN) {
        return;
    }
    if (memcmp(guest_mac, nic_mac, 6u) == 0) {
        return;
    }
    if (memcmp(frame + 6u, guest_mac, 6u) == 0) {
        memcpy(frame + 6u, nic_mac, 6u);
    }

    uint16_t ethertype = (uint16_t)(((uint16_t)frame[12] << 8) | (uint16_t)frame[13]);
    if (ethertype == 0x0806u && len >= ETH_HDR_LEN + 28u) {
        uint8_t *arp = frame + ETH_HDR_LEN;
        if (arp[0] == 0u && arp[1] == 1u && arp[2] == 0x08u && arp[3] == 0u &&
            arp[4] == 6u && arp[5] == 4u && memcmp(arp + 8u, guest_mac, 6u) == 0) {
            memcpy(arp + 8u, nic_mac, 6u);
        }
    } else if (ethertype == 0x0800u && len >= ETH_HDR_LEN + 20u) {
        uint8_t *ip = frame + ETH_HDR_LEN;
        size_t ihl = (size_t)(ip[0] & 0x0Fu) * 4u;
        size_t ip_avail = len - ETH_HDR_LEN;
        if ((ip[0] >> 4) == 4u && ihl >= 20u && ip[9] == 17u && ip_avail >= ihl + 8u) {
            uint8_t *udp = ip + ihl;
            uint16_t sport = (uint16_t)(((uint16_t)udp[0] << 8) | (uint16_t)udp[1]);
            uint16_t dport = (uint16_t)(((uint16_t)udp[2] << 8) | (uint16_t)udp[3]);
            uint16_t udp_len = (uint16_t)(((uint16_t)udp[4] << 8) | (uint16_t)udp[5]);
            if (sport == 68u && dport == 67u && udp_len >= 8u + 44u &&
                ihl + (size_t)udp_len <= ip_avail) {
                uint8_t *bootp = udp + 8u;
                size_t bootp_len = (size_t)udp_len - 8u;
                bool changed = false;
                if (bootp[0] == 1u && bootp[1] == 1u && bootp[2] == 6u &&
                    memcmp(bootp + 28u, guest_mac, 6u) == 0) {
                    memcpy(bootp + 28u, nic_mac, 6u);
                    changed = true;
                }
                if (rewrite_dhcp_options_client_id(bootp, bootp_len, guest_mac, nic_mac)) {
                    changed = true;
                }
                if (changed) {
                    recompute_ipv4_udp_checksum(ip, ip_avail, ihl);
                }
            }
        }
    } else if (ethertype == 0x86DDu && len >= ETH_HDR_LEN + 40u + 8u) {
        uint8_t *ip6 = frame + ETH_HDR_LEN;
        size_t ip6_avail = len - ETH_HDR_LEN;
        if ((ip6[0] >> 4) == 6u && ip6[6] == 58u) {
            uint16_t plen = (uint16_t)(((uint16_t)ip6[4] << 8) | (uint16_t)ip6[5]);
            if (plen >= 8u && 40u + (size_t)plen <= ip6_avail) {
                uint8_t *icmp = ip6 + 40u;
                size_t opt_off = 0u;
                if (icmp[0] == 133u && plen >= 8u) {
                    opt_off = 8u;
                } else if ((icmp[0] == 135u || icmp[0] == 136u) && plen >= 24u) {
                    opt_off = 24u;
                }
                if (opt_off > 0u) {
                    bool changed = false;
                    size_t pos = opt_off;
                    while (pos + 2u <= (size_t)plen) {
                        uint8_t otype = icmp[pos];
                        uint8_t olen8 = icmp[pos + 1u];
                        if (olen8 == 0u || pos + (size_t)olen8 * 8u > (size_t)plen) {
                            break;
                        }
                        if ((otype == 1u || otype == 2u) && olen8 == 1u &&
                            memcmp(icmp + pos + 2u, guest_mac, 6u) == 0) {
                            memcpy(icmp + pos + 2u, nic_mac, 6u);
                            changed = true;
                        }
                        pos += (size_t)olen8 * 8u;
                    }
                    if (changed) {
                        recompute_icmpv6_checksum(ip6, ip6_avail);
                    }
                }
            }
        }
    }
}

bool net_bridge_rewrite_rx(uint8_t *frame,
                           size_t len,
                           const uint8_t nic_mac[6],
                           const uint8_t guest_mac[6]) {
    if (!frame || !nic_mac || !guest_mac || len < ETH_HDR_LEN) {
        return false;
    }
    uint16_t ethertype = (uint16_t)(((uint16_t)frame[12] << 8) | (uint16_t)frame[13]);
    if (ethertype == 0x888Eu || ethertype == 0x88C7u) {
        return false;
    }
    if (memcmp(nic_mac, guest_mac, 6u) == 0) {
        return true;
    }
    if (memcmp(frame, nic_mac, 6u) == 0) {
        memcpy(frame, guest_mac, 6u);
    }

    if (ethertype == 0x0806u && len >= ETH_HDR_LEN + 28u) {
        uint8_t *arp = frame + ETH_HDR_LEN;
        if (arp[0] == 0u && arp[1] == 1u && arp[2] == 0x08u && arp[3] == 0u &&
            arp[4] == 6u && arp[5] == 4u && memcmp(arp + 18u, nic_mac, 6u) == 0) {
            memcpy(arp + 18u, guest_mac, 6u);
        }
    } else if (ethertype == 0x0800u && len >= ETH_HDR_LEN + 20u) {
        uint8_t *ip = frame + ETH_HDR_LEN;
        size_t ihl = (size_t)(ip[0] & 0x0Fu) * 4u;
        size_t ip_avail = len - ETH_HDR_LEN;
        if ((ip[0] >> 4) == 4u && ihl >= 20u && ip[9] == 17u && ip_avail >= ihl + 8u) {
            uint8_t *udp = ip + ihl;
            uint16_t sport = (uint16_t)(((uint16_t)udp[0] << 8) | (uint16_t)udp[1]);
            uint16_t dport = (uint16_t)(((uint16_t)udp[2] << 8) | (uint16_t)udp[3]);
            uint16_t udp_len = (uint16_t)(((uint16_t)udp[4] << 8) | (uint16_t)udp[5]);
            if (sport == 67u && dport == 68u && udp_len >= 8u + 44u &&
                ihl + (size_t)udp_len <= ip_avail) {
                uint8_t *bootp = udp + 8u;
                size_t bootp_len = (size_t)udp_len - 8u;
                bool changed = false;
                if (bootp[0] == 2u && bootp[1] == 1u && bootp[2] == 6u &&
                    memcmp(bootp + 28u, nic_mac, 6u) == 0) {
                    memcpy(bootp + 28u, guest_mac, 6u);
                    changed = true;
                }
                if (rewrite_dhcp_options_client_id(bootp, bootp_len, nic_mac, guest_mac)) {
                    changed = true;
                }
                if (changed) {
                    recompute_ipv4_udp_checksum(ip, ip_avail, ihl);
                }
            }
        }
    }
    return true;
}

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
                if (net_bridge_parse_mac(mac, net->guest_mac_bytes)) {
                    net->has_guest_mac = true;
                }
            }
        } else {
            bool wireless = net_is_wireless_sysfs(net_dir, ifname);
            /* Prefer wireless passthrough NIC if multiple non-virtio NICs exist. */
            if (!net->has_nic || (wireless && !net->nic_is_wireless)) {
                net->has_nic = true;
                net->nic_is_wireless = wireless;
                net_copy_str(net->nic_if, sizeof(net->nic_if), ifname);
                net_copy_str(net->nic_mac, sizeof(net->nic_mac), mac);
                net->has_nic_mac = net_bridge_parse_mac(mac, net->nic_mac_bytes);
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

static void disable_interface_ipv6(const char *ifname) {
    if (!ifname || ifname[0] == '\0' || getpid() != 1) {
        return;
    }
    char p[PATH_MAX];
    int n = snprintf(p, sizeof(p), "/proc/sys/net/ipv6/conf/%.32s/disable_ipv6", ifname);
    if (n <= 0 || (size_t)n >= sizeof(p)) {
        return;
    }
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t w = write(fd, "1\n", 2);
        (void)w;
        close(fd);
    }
}

static int open_raw_packet_socket(const char *ifname, int *ifindex_out) {
    disable_interface_ipv6(ifname);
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

static void refresh_nic_mac_and_socket(net_bridge_t *net) {
    if (!net || !net->has_nic || net->nic_if[0] == '\0') {
        return;
    }
    char mac_path[PATH_MAX];
    char mac[24];
    if (net_join_path(mac_path, sizeof(mac_path), "/sys/class/net", net->nic_if, "address") &&
        net_read_file(mac_path, mac, sizeof(mac)) &&
        net_bridge_parse_mac(mac, net->nic_mac_bytes)) {
        net_copy_str(net->nic_mac, sizeof(net->nic_mac), mac);
        net->has_nic_mac = true;
    }
    if (net->nic_fd < 0 && getpid() == 1) {
        net->nic_fd = open_raw_packet_socket(net->nic_if, &net->nic_ifindex);
    } else if (net->nic_ifindex <= 0) {
        net->nic_ifindex = (int)if_nametoindex(net->nic_if);
    }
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
    if (!net->has_guest_mac) {
        memcpy(net->guest_mac_bytes, DEFAULT_GUEST_MAC, 6u);
        net->has_guest_mac = true;
    }
    if (!open_sockets) {
        return;
    }
    if (net->has_virtio) {
        net->virtio_fd = open_raw_packet_socket(net->virtio_if, &net->virtio_ifindex);
    }
    if (net->has_nic) {
        if (net->nic_is_wireless) {
            unblock_wifi_rfkill();
        }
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
    net->has_nic_mac = probe.has_nic_mac;
    memcpy(net->nic_mac_bytes, probe.nic_mac_bytes, 6u);
    net_copy_str(net->links_csv, sizeof(net->links_csv), probe.links_csv);
    if (open_socket && net->nic_fd < 0) {
        if (net->nic_is_wireless) {
            unblock_wifi_rfkill();
        }
        net->nic_fd = open_raw_packet_socket(net->nic_if, &net->nic_ifindex);
    }
    char lmsg[160];
    (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:NIC-READY if=%s mac=%s wifi=%d\n",
                   net->nic_if, net->nic_mac, net->nic_is_wireless ? 1 : 0);
    net_klog(lmsg);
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

static int send_raw_l2(int fd, int ifindex, const uint8_t *frame, size_t len) {
    if (fd < 0 || ifindex <= 0 || !frame || len < ETH_HDR_LEN) {
        return EBADF;
    }
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    memcpy(&sll.sll_protocol, frame + 12u, 2u);
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6u;
    memcpy(sll.sll_addr, frame, 6u);
    ssize_t sent = sendto(fd, frame, len, MSG_DONTWAIT, (struct sockaddr *)&sll, sizeof(sll));
    if (sent < 0) {
        return errno ? errno : EIO;
    }
    return 0;
}

static void log_l2_send_err(const char *dir, const char *ifname, int ifindex,
                            size_t len, int err, uint64_t total_errs) {
    if (total_errs <= 5u || (total_errs & 63u) == 0u) {
        char lmsg[192];
        (void)snprintf(lmsg, sizeof(lmsg),
                       "RUSTIC-DD:L2-ERR dir=%.8s if=%.16s idx=%d len=%zu errno=%d errs=%llu\n",
                       dir, ifname ? ifname : "?", ifindex, len, err,
                       (unsigned long long)total_errs);
        net_klog(lmsg);
    }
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
            if (!net->has_guest_mac && mac_is_unicast_nonzero(buf + 6u)) {
                memcpy(net->guest_mac_bytes, buf + 6u, 6u);
                net->has_guest_mac = true;
            }
            if (net->has_nic_mac && net->has_guest_mac) {
                net_bridge_rewrite_tx(buf, (size_t)n, net->guest_mac_bytes, net->nic_mac_bytes);
            }
            int serr = send_raw_l2(net->nic_fd, net->nic_ifindex, buf, (size_t)n);
            if (serr == 0) {
                net->l2_v2n_frames++;
            } else {
                net->l2_tx_errors++;
                log_l2_send_err("v2n", net->nic_if, net->nic_ifindex, (size_t)n, serr,
                                net->l2_tx_errors);
            }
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
        if (net->has_nic_mac && net->has_guest_mac) {
            if (!net_bridge_rewrite_rx(buf, (size_t)n, net->nic_mac_bytes, net->guest_mac_bytes)) {
                continue;
            }
        }
        if (net->virtio_fd >= 0) {
            int serr = send_raw_l2(net->virtio_fd, net->virtio_ifindex, buf, (size_t)n);
            if (serr == 0) {
                net->l2_n2v_frames++;
            } else {
                net->l2_rx_errors++;
                log_l2_send_err("n2v", net->virtio_if, net->virtio_ifindex, (size_t)n, serr,
                                net->l2_rx_errors);
            }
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
        if (snprintf(p, sizeof(p), "/sys/class/rfkill/%s/hard", ent->d_name) < (int)sizeof(p)) {
            char hval[16];
            if (net_read_file(p, hval, sizeof(hval)) && hval[0] == '1') {
                char lmsg[160];
                (void)snprintf(lmsg, sizeof(lmsg),
                               "RUSTIC-DD:RFKILL %.32s hard=1 (hardware wireless kill switch active)\n",
                               ent->d_name);
                net_klog(lmsg);
            }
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

bool net_bridge_operstate_is_up(const char *sys_root, const char *ifname) {
    if (!ifname || ifname[0] == '\0') {
        return false;
    }
    const char *root = (sys_root && sys_root[0] != '\0') ? sys_root : "/sys";
    char p[PATH_MAX];
    char val[32];
    if (snprintf(p, sizeof(p), "%.256s/class/net/%.32s/operstate", root, ifname) < (int)sizeof(p) &&
        net_read_file(p, val, sizeof(val)) && strcmp(val, "up") == 0) {
        return true;
    }
    return false;
}

static bool nic_carrier_up(const char *ifname) {
    if (net_bridge_operstate_is_up("/sys", ifname)) {
        return true;
    }
    if (!ifname || ifname[0] == '\0') {
        return false;
    }
    char p[PATH_MAX];
    char val[32];
    if (snprintf(p, sizeof(p), "/sys/class/net/%.32s/carrier", ifname) < (int)sizeof(p) &&
        net_read_file(p, val, sizeof(val)) && val[0] == '1') {
        return true;
    }
    return false;
}

size_t net_bridge_format_wpa_conf(const char *ssid, const char *psk, char *out, size_t cap) {
    if (!ssid || !psk || !out || cap == 0u || ssid[0] == '\0' || psk[0] == '\0') {
        if (out && cap > 0u) {
            out[0] = '\0';
        }
        return 0u;
    }
    /* Global `sae_pwe=2` enables both SAE Hash-to-Element (H2E, required by Wi-Fi 6/6E
     * WPA3 routers with Intel AX211) and hunting-and-pecking fallback. */
    int n = snprintf(
        out, cap,
        "sae_pwe=2\nnetwork={\n\tssid=\"%s\"\n\tscan_ssid=1\n\tpsk=\"%s\"\n\tkey_mgmt=WPA-PSK WPA-PSK-SHA256 SAE\n\tieee80211w=1\n}\n",
        ssid, psk);
    if (n <= 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

static const char *find_last_substr(const char *haystack, const char *needle) {
    const char *last = NULL;
    const char *p = haystack;
    while ((p = strstr(p, needle)) != NULL) {
        last = p;
        p++;
    }
    return last;
}

int net_bridge_parse_wpa_log_status(const char *log_text, char *err_out, size_t err_cap) {
    if (err_out && err_cap > 0u) {
        err_out[0] = '\0';
    }
    if (!log_text || log_text[0] == '\0') {
        return 0;
    }
    const char *last_conn = find_last_substr(log_text, "CTRL-EVENT-CONNECTED");
    static const struct {
        const char *needle;
        const char *tag;
    } fatal_markers[] = {
        { "WRONG_KEY", "wrong_passphrase" },
        { "pre-shared key may be incorrect", "wrong_passphrase" },
        { "CTRL-EVENT-AUTH-REJECT", "auth_rejected" },
        { "CTRL-EVENT-ASSOC-REJECT", "assoc_rejected" },
        { "Failed to initialize driver interface", "driver_init_failed" },
        { "Could not read interface", "interface_missing" },
    };
    const char *latest_err_pos = NULL;
    const char *latest_err_tag = NULL;
    for (size_t i = 0u; i < sizeof(fatal_markers) / sizeof(fatal_markers[0]); i++) {
        const char *pos = find_last_substr(log_text, fatal_markers[i].needle);
        if (pos && (!latest_err_pos || pos > latest_err_pos)) {
            latest_err_pos = pos;
            latest_err_tag = fatal_markers[i].tag;
        }
    }
    if (latest_err_pos && (!last_conn || latest_err_pos > last_conn)) {
        net_copy_str(err_out, err_cap, latest_err_tag);
        return -1;
    }
    const char *last_disc = find_last_substr(log_text, "CTRL-EVENT-DISCONNECTED");
    if (last_conn && (!last_disc || last_conn > last_disc)) {
        return 1;
    }
    return 0;
}

static bool read_full_log_tail(const char *path, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return false;
    }
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size > (off_t)(cap - 1u)) {
        (void)lseek(fd, st.st_size - (off_t)(cap - 1u), SEEK_SET);
    }
    ssize_t n = read(fd, out, cap - 1u);
    close(fd);
    if (n <= 0) {
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    return true;
}

static void read_last_log_line(const char *path, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return;
    }
    out[0] = '\0';
    char buf[1024];
    if (!read_full_log_tail(path, buf, sizeof(buf))) {
        return;
    }
    size_t n = strlen(buf);
    while (n > 0u && (buf[n - 1u] == '\n' || buf[n - 1u] == '\r' || buf[n - 1u] == ' ')) {
        buf[--n] = '\0';
    }
    const char *last = strrchr(buf, '\n');
    const char *src = last ? (last + 1) : buf;
    net_copy_str(out, cap, src);
}

static size_t run_iw_scan_cmd(const char *iw,
                              const char *ifname,
                              bool dump_only,
                              char *raw,
                              size_t raw_cap,
                              char *err_out,
                              size_t err_cap) {
    if (err_out && err_cap > 0u) {
        err_out[0] = '\0';
    }
    int pipefd[2];
    int errfd[2];
    if (pipe(pipefd) != 0) {
        return 0u;
    }
    if (pipe(errfd) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return 0u;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        close(errfd[0]);
        close(errfd[1]);
        return 0u;
    }
    if (pid == 0) {
        close(pipefd[0]);
        close(errfd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(errfd[1], STDERR_FILENO);
        close(pipefd[1]);
        close(errfd[1]);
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
    close(errfd[1]);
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

    if (err_out && err_cap > 1u) {
        ssize_t er = read(errfd[0], err_out, err_cap - 1u);
        if (er > 0) {
            err_out[er] = '\0';
            for (ssize_t i = 0; i < er; i++) {
                if (err_out[i] == '\n' || err_out[i] == '\r') {
                    err_out[i] = ' ';
                }
            }
        }
    }
    close(errfd[0]);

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
        net_klog("RUSTIC-DD:SCAN skipped (no_wireless_nic)\n");
        return 0u;
    }

    static const char *const iw_paths[] = { "/sbin/iw", "/usr/sbin/iw", "/bin/iw", "/usr/bin/iw" };
    const char *iw = find_tool(iw_paths, sizeof(iw_paths) / sizeof(iw_paths[0]));
    if (!iw) {
        net_klog("RUSTIC-DD:SCAN skipped (iw_not_found)\n");
        return 0u;
    }

    unblock_wifi_rfkill();
    (void)bring_interface_up_promisc(net->nic_if);

    char raw[32768];
    char err_msg[128];
    size_t got = run_iw_scan_cmd(iw, net->nic_if, false, raw, sizeof(raw), err_msg, sizeof(err_msg));
    if (got == 0u) {
        /* Fallback to cached BSS dump when a hardware scan is already in progress (-EBUSY). */
        got = run_iw_scan_cmd(iw, net->nic_if, true, raw, sizeof(raw), err_msg, sizeof(err_msg));
    }
    size_t parsed = (got > 0u) ? net_bridge_parse_iw_scan(raw, out, cap) : 0u;
    if (parsed == 0u) {
        /* Right after `wlan0` comes up, RF/regulatory init may still be settling; retry once. */
        struct timespec ts = { 0, 600 * 1000 * 1000 };
        (void)nanosleep(&ts, NULL);
        got = run_iw_scan_cmd(iw, net->nic_if, false, raw, sizeof(raw), err_msg, sizeof(err_msg));
        if (got == 0u) {
            got = run_iw_scan_cmd(iw, net->nic_if, true, raw, sizeof(raw), err_msg, sizeof(err_msg));
        }
        parsed = (got > 0u) ? net_bridge_parse_iw_scan(raw, out, cap) : 0u;
    }
    char lmsg[256];
    (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:SCAN if=%s raw=%zu parsed=%zu err=%s\n",
                   net->nic_if, got, parsed, err_msg[0] ? err_msg : "ok");
    net_klog(lmsg);
    return parsed;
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
    refresh_nic_mac_and_socket(net);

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
        char cfg[512];
        size_t n = net_bridge_format_wpa_conf(ssid, psk, cfg, sizeof(cfg));
        if (n == 0u || write(fd, cfg, n) != (ssize_t)n) {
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
            int lfd = open("/run/wpa.log", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (lfd >= 0) {
                (void)dup2(lfd, STDOUT_FILENO);
                (void)dup2(lfd, STDERR_FILENO);
                close(lfd);
            }
            char *argv[] = {
                (char *)wpa, "-D", "nl80211", "-i", net->nic_if, "-c", (char *)cfg_path, NULL
            };
            execv(wpa, argv);
            _exit(127);
        }
        net->wpa_pid = pid;
        net->wpa_link_up = false;

        /* Wait for genuine `operstate == "up"` (802.11 + 4-way PTK/GTK handshake complete,
         * NOT `operstate == "dormant"` with `carrier == 1`) before returning success so the
         * host's immediate DHCPDISCOVER is never dropped by an unauthorized mac80211 port. */
        bool link_up = false;
        bool exited = false;
        char wpa_err[64];
        wpa_err[0] = '\0';
        int wstatus = 0;
        for (int iter = 0; iter < 120; iter++) {
            struct timespec ts = { 0, 100 * 1000 * 1000 };
            (void)nanosleep(&ts, NULL);
            if (waitpid(pid, &wstatus, WNOHANG) == pid) {
                exited = true;
                net->wpa_pid = -1;
                break;
            }
            char log_buf[2048];
            int wpa_rc = 0;
            if (read_full_log_tail("/run/wpa.log", log_buf, sizeof(log_buf))) {
                wpa_rc = net_bridge_parse_wpa_log_status(log_buf, wpa_err, sizeof(wpa_err));
            }
            if (wpa_rc < 0) {
                break;
            }
            if (net_bridge_operstate_is_up("/sys", net->nic_if)) {
                link_up = true;
                net->wpa_link_up = true;
                break;
            }
        }
        if (exited || !link_up) {
            if (net->wpa_pid > 0) {
                (void)kill(net->wpa_pid, SIGTERM);
                (void)waitpid(net->wpa_pid, NULL, WNOHANG);
                net->wpa_pid = -1;
            }
            char wlast[96];
            read_last_log_line("/run/wpa.log", wlast, sizeof(wlast));
            net->connected = false;
            net->wpa_link_up = false;
            net->connected_ssid[0] = '\0';
            if (status_out) {
                *status_out = 0u;
            }
            const char *reason = wpa_err[0] ? wpa_err : (exited ? "wpa_exited" : "wpa_timeout");
            (void)snprintf(detail, detail_cap, "%.32s:%.80s", reason,
                           wlast[0] ? wlast : "no_operstate_up");
            char lmsg[256];
            (void)snprintf(lmsg, sizeof(lmsg),
                           "RUSTIC-DD:CONNECT FAIL if=%.16s ssid=%.32s reason=%.32s log=%.96s\n",
                           net->nic_if, ssid, reason, wlast[0] ? wlast : "none");
            net_klog(lmsg);
            return;
        }
        refresh_nic_mac_and_socket(net);
        net->connected = true;
        net_copy_str(net->connected_ssid, sizeof(net->connected_ssid), ssid);
        if (status_out) {
            *status_out = 1u;
        }
        net_copy_str(detail, detail_cap, "associated");
        char lmsg[256];
        (void)snprintf(
            lmsg, sizeof(lmsg),
            "RUSTIC-DD:CONNECT OK if=%.16s ssid=%.32s operstate=up nic=%.20s guest=%02x:%02x:%02x:%02x:%02x:%02x\n",
            net->nic_if, ssid, net->nic_mac[0] ? net->nic_mac : "none",
            net->guest_mac_bytes[0], net->guest_mac_bytes[1], net->guest_mac_bytes[2],
            net->guest_mac_bytes[3], net->guest_mac_bytes[4], net->guest_mac_bytes[5]);
        net_klog(lmsg);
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
        /* Wait up to 5 s for 802.11 open auth+assoc carrier before host runs DHCP. */
        bool link_up = false;
        for (int iter = 0; iter < 50; iter++) {
            if (nic_carrier_up(net->nic_if)) {
                link_up = true;
                break;
            }
            struct timespec ts = { 0, 100 * 1000 * 1000 };
            (void)nanosleep(&ts, NULL);
        }
        net->connected = true;
        net->wpa_link_up = link_up;
        net_copy_str(net->connected_ssid, sizeof(net->connected_ssid), ssid);
        if (status_out) {
            *status_out = 1u;
        }
        net_copy_str(detail, detail_cap, link_up ? "associated" : "open_associating");
        char lmsg[192];
        (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:CONNECT OK if=%s ssid=%s state=%s\n",
                       net->nic_if, ssid, link_up ? "associated" : "open_associating");
        net_klog(lmsg);
    } else {
        net_copy_str(detail, detail_cap, "iw_connect_failed");
    }
}

void net_bridge_poll_wpa(net_bridge_t *net) {
    if (!net || net->wpa_pid <= 0) {
        return;
    }
    int st = 0;
    if (waitpid(net->wpa_pid, &st, WNOHANG) == net->wpa_pid) {
        char werr[128];
        read_last_log_line("/run/wpa.log", werr, sizeof(werr));
        char lmsg[256];
        (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:WPA-EXIT if=%s err=%s\n",
                       net->nic_if, werr[0] ? werr : "exited");
        net_klog(lmsg);
        net->wpa_pid = -1;
        net->connected = false;
        net->wpa_link_up = false;
        return;
    }
    bool up_now = net->has_nic && net_bridge_operstate_is_up("/sys", net->nic_if);
    if (!net->wpa_link_up && up_now) {
        net->wpa_link_up = true;
        char lmsg[192];
        (void)snprintf(lmsg, sizeof(lmsg),
                       "RUSTIC-DD:LINK-UP if=%.16s ssid=%.32s v2n=%llu n2v=%llu\n",
                       net->nic_if, net->connected_ssid,
                       (unsigned long long)net->l2_v2n_frames,
                       (unsigned long long)net->l2_n2v_frames);
        net_klog(lmsg);
    } else if (net->wpa_link_up && !up_now) {
        net->wpa_link_up = false;
        char wlast[80];
        read_last_log_line("/run/wpa.log", wlast, sizeof(wlast));
        char lmsg[256];
        (void)snprintf(lmsg, sizeof(lmsg),
                       "RUSTIC-DD:LINK-DOWN if=%.16s ssid=%.32s v2n=%llu n2v=%llu txerr=%llu log=%.64s\n",
                       net->nic_if, net->connected_ssid,
                       (unsigned long long)net->l2_v2n_frames,
                       (unsigned long long)net->l2_n2v_frames,
                       (unsigned long long)net->l2_tx_errors,
                       wlast[0] ? wlast : "none");
        net_klog(lmsg);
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
    net->wpa_link_up = false;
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
