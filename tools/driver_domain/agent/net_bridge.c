/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Bidirectional raw L2 Ethernet bridge (`AF_PACKET` `SOCK_RAW` `ETH_P_ALL`),
 * `"RDRV"` (`0x88B5`) control interceptor, and non-blocking Wi-Fi
 * scan/connect/disconnect/status state machines.
 */
#include "protocol.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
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

uint64_t net_bridge_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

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

unsigned short net_bridge_compute_if_flags(unsigned short current_flags, bool is_wireless) {
    if (is_wireless) {
        /* NEVER set IFF_PROMISC on wireless interfaces (destabilizes iwlwifi/mac80211). */
        return (unsigned short)((current_flags | (unsigned short)IFF_UP) &
                                (unsigned short)(~(unsigned short)IFF_PROMISC));
    }
    return (unsigned short)(current_flags | (unsigned short)(IFF_UP | IFF_PROMISC));
}

bool net_bridge_should_accept_nic_rx(uint8_t pkttype, size_t len) {
    if (pkttype == PACKET_OUTGOING || pkttype == PACKET_OTHERHOST) {
        return false;
    }
    if (len < ETH_HDR_LEN || len > ETH_STANDARD_MAX_FRAME_LEN) {
        return false;
    }
    return true;
}

bool net_bridge_learn_guest_mac(net_bridge_t *net, const uint8_t src_mac[6]) {
    if (!net || !src_mac || !mac_is_unicast_nonzero(src_mac)) {
        return false;
    }
    if (!net->guest_mac_learned || memcmp(net->guest_mac_bytes, src_mac, 6u) != 0) {
        memcpy(net->guest_mac_bytes, src_mac, 6u);
        net->has_guest_mac = true;
        net->guest_mac_learned = true;
        char lmsg[128];
        (void)snprintf(lmsg, sizeof(lmsg),
                       "RUSTIC-DD:GUEST-MAC learned=%02x:%02x:%02x:%02x:%02x:%02x\n",
                       src_mac[0], src_mac[1], src_mac[2],
                       src_mac[3], src_mac[4], src_mac[5]);
        net_klog(lmsg);
        return true;
    }
    return false;
}

bool net_bridge_inspect_dhcp(const uint8_t *frame,
                             size_t len,
                             uint8_t *msg_type_out,
                             uint32_t *xid_out,
                             uint8_t yiaddr_out[4]) {
    if (!frame || len < ETH_HDR_LEN + 20u + 8u + 240u) {
        return false;
    }
    uint16_t ethertype = (uint16_t)(((uint16_t)frame[12] << 8) | (uint16_t)frame[13]);
    if (ethertype != 0x0800u) {
        return false;
    }
    const uint8_t *ip = frame + ETH_HDR_LEN;
    size_t ihl = (size_t)(ip[0] & 0x0Fu) * 4u;
    size_t ip_avail = len - ETH_HDR_LEN;
    if ((ip[0] >> 4) != 4u || ihl < 20u || ip[9] != 17u || ip_avail < ihl + 8u + 240u) {
        return false;
    }
    const uint8_t *udp = ip + ihl;
    uint16_t sport = (uint16_t)(((uint16_t)udp[0] << 8) | (uint16_t)udp[1]);
    uint16_t dport = (uint16_t)(((uint16_t)udp[2] << 8) | (uint16_t)udp[3]);
    uint16_t udp_len = (uint16_t)(((uint16_t)udp[4] << 8) | (uint16_t)udp[5]);
    bool is_dhcp_ports = (sport == 68u && dport == 67u) || (sport == 67u && dport == 68u);
    if (!is_dhcp_ports || udp_len < 8u + 240u || ihl + (size_t)udp_len > ip_avail) {
        return false;
    }
    const uint8_t *bootp = udp + 8u;
    size_t bootp_len = (size_t)udp_len - 8u;
    if (bootp[236] != 0x63u || bootp[237] != 0x82u || bootp[238] != 0x53u || bootp[239] != 0x63u) {
        return false;
    }
    uint8_t mtype = 0u;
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
        if (opt == 53u && olen >= 1u) {
            mtype = bootp[pos];
            break;
        }
        pos += (size_t)olen;
    }
    if (mtype == 0u) {
        return false;
    }
    if (msg_type_out) {
        *msg_type_out = mtype;
    }
    if (xid_out) {
        *xid_out = ((uint32_t)bootp[4] << 24) | ((uint32_t)bootp[5] << 16) |
                   ((uint32_t)bootp[6] << 8) | (uint32_t)bootp[7];
    }
    if (yiaddr_out) {
        memcpy(yiaddr_out, bootp + 16u, 4u);
    }
    return true;
}

static const char *dhcp_type_name(uint8_t mtype) {
    switch (mtype) {
        case 1u: return "DISCOVER";
        case 2u: return "OFFER";
        case 3u: return "REQUEST";
        case 4u: return "DECLINE";
        case 5u: return "ACK";
        case 6u: return "NAK";
        case 7u: return "RELEASE";
        default: return "OTHER";
    }
}

static void log_dhcp_bridge_frame(const char *dir, const uint8_t *frame, size_t len, int err) {
    uint8_t mtype = 0u;
    uint32_t xid = 0u;
    uint8_t yiaddr[4] = { 0u, 0u, 0u, 0u };
    if (!net_bridge_inspect_dhcp(frame, len, &mtype, &xid, yiaddr)) {
        return;
    }
    char lmsg[192];
    (void)snprintf(
        lmsg, sizeof(lmsg),
        "RUSTIC-DD:DHCP %.4s type=%s xid=0x%08x yiaddr=%u.%u.%u.%u len=%zu err=%d\n",
        dir, dhcp_type_name(mtype), (unsigned)xid,
        (unsigned)yiaddr[0], (unsigned)yiaddr[1], (unsigned)yiaddr[2], (unsigned)yiaddr[3],
        len, err);
    net_klog(lmsg);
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

typedef struct net_discover_info {
    bool has_virtio;
    bool has_nic;
    bool nic_is_wireless;
    bool has_nic_mac;
    bool has_guest_mac;
    char virtio_if[32];
    char nic_if[32];
    char nic_mac[24];
    char virtio_mac[24];
    uint8_t nic_mac_bytes[6];
    uint8_t guest_mac_bytes[6];
    char links_csv[256];
} net_discover_info_t;

static void net_discover_scan(net_discover_info_t *info, const sys_paths_t *paths) {
    memset(info, 0, sizeof(*info));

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
        if (csv_pos > 0u && csv_pos + 1u < sizeof(info->links_csv)) {
            info->links_csv[csv_pos++] = ',';
        }
        if (csv_pos + ilen < sizeof(info->links_csv)) {
            memcpy(info->links_csv + csv_pos, ifname, ilen);
            csv_pos += ilen;
            info->links_csv[csv_pos] = '\0';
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
            if (!info->has_virtio) {
                info->has_virtio = true;
                net_copy_str(info->virtio_if, sizeof(info->virtio_if), ifname);
                net_copy_str(info->virtio_mac, sizeof(info->virtio_mac), mac);
                if (net_bridge_parse_mac(mac, info->guest_mac_bytes)) {
                    info->has_guest_mac = true;
                }
            }
        } else {
            bool wireless = net_is_wireless_sysfs(net_dir, ifname);
            if (!info->has_nic || (wireless && !info->nic_is_wireless)) {
                info->has_nic = true;
                info->nic_is_wireless = wireless;
                net_copy_str(info->nic_if, sizeof(info->nic_if), ifname);
                net_copy_str(info->nic_mac, sizeof(info->nic_mac), mac);
                info->has_nic_mac = net_bridge_parse_mac(mac, info->nic_mac_bytes);
            }
        }
    }
}

void net_bridge_discover(net_bridge_t *net, const sys_paths_t *paths) {
    if (!net) {
        return;
    }
    net_discover_info_t info;
    net_discover_scan(&info, paths);
    net->has_virtio = info.has_virtio;
    net->has_nic = info.has_nic;
    net->nic_is_wireless = info.nic_is_wireless;
    net->has_nic_mac = info.has_nic_mac;
    net_copy_str(net->virtio_if, sizeof(net->virtio_if), info.virtio_if);
    net_copy_str(net->nic_if, sizeof(net->nic_if), info.nic_if);
    net_copy_str(net->nic_mac, sizeof(net->nic_mac), info.nic_mac);
    net_copy_str(net->virtio_mac, sizeof(net->virtio_mac), info.virtio_mac);
    net_copy_str(net->links_csv, sizeof(net->links_csv), info.links_csv);
    memcpy(net->nic_mac_bytes, info.nic_mac_bytes, 6u);
    if (info.has_guest_mac && !net->guest_mac_learned) {
        memcpy(net->guest_mac_bytes, info.guest_mac_bytes, 6u);
        net->has_guest_mac = true;
    }
}

static int set_ethtool_value(int fd, const char *ifname, uint32_t cmd, uint32_t data) {
    struct ethtool_value ev;
    memset(&ev, 0, sizeof(ev));
    ev.cmd = cmd;
    ev.data = data;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    net_copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
    ifr.ifr_data = (char *)&ev;
    return ioctl(fd, SIOCETHTOOL, &ifr);
}

static void disable_interface_offloads(int fd, const char *ifname) {
    if (!ifname || ifname[0] == '\0') {
        return;
    }
    /*
     * Critical for raw AF_PACKET L2 bridging into RusticOS's 1514-byte Ethernet NIC:
     * Linux NAPI GRO (enabled by default on iwlwifi/mac80211) coalesces back-to-back
     * TCP segments into >1514B super-frames that would otherwise be dropped as oversize.
     */
    int rc_gro = set_ethtool_value(fd, ifname, ETHTOOL_SGRO, 0u);
    int rc_gso = set_ethtool_value(fd, ifname, ETHTOOL_SGSO, 0u);
    int rc_tso = set_ethtool_value(fd, ifname, ETHTOOL_STSO, 0u);
    int rc_lro = -1;
#ifdef ETHTOOL_GFLAGS
#ifdef ETHTOOL_SFLAGS
#ifdef ETH_FLAG_LRO
    struct ethtool_value flags_ev;
    memset(&flags_ev, 0, sizeof(flags_ev));
    flags_ev.cmd = ETHTOOL_GFLAGS;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    net_copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
    ifr.ifr_data = (char *)&flags_ev;
    if (ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
        flags_ev.cmd = ETHTOOL_SFLAGS;
        flags_ev.data &= ~(uint32_t)ETH_FLAG_LRO;
        rc_lro = ioctl(fd, SIOCETHTOOL, &ifr);
    }
#endif
#endif
#endif
    char lmsg[160];
    (void)snprintf(lmsg, sizeof(lmsg),
                   "RUSTIC-DD:OFFLOAD if=%.32s gro=%d gso=%d tso=%d lro=%d\n",
                   ifname, rc_gro, rc_gso, rc_tso, rc_lro);
    net_klog(lmsg);
}

static int bring_interface_up(const char *ifname, bool is_wireless) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    net_copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags = (short)net_bridge_compute_if_flags(
            (unsigned short)ifr.ifr_flags, is_wireless);
        (void)ioctl(fd, SIOCSIFFLAGS, &ifr);
    }
    disable_interface_offloads(fd, ifname);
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

static int open_raw_packet_socket(const char *ifname, bool is_wireless, int *ifindex_out) {
    disable_interface_ipv6(ifname);
    int ifindex = bring_interface_up(ifname, is_wireless);
    if (ifindex <= 0) {
        return -1;
    }
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) {
        return -1;
    }
    int rcvbuf = 512 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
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
    const char *sys_root = (net->sys_root_override && net->sys_root_override[0] != '\0')
                               ? net->sys_root_override
                               : "/sys";
    char net_dir[PATH_MAX];
    char mac_path[PATH_MAX];
    char mac[24];
    if (snprintf(net_dir, sizeof(net_dir), "%s/class/net", sys_root) < (int)sizeof(net_dir) &&
        net_join_path(mac_path, sizeof(mac_path), net_dir, net->nic_if, "address") &&
        net_read_file(mac_path, mac, sizeof(mac)) &&
        net_bridge_parse_mac(mac, net->nic_mac_bytes)) {
        net_copy_str(net->nic_mac, sizeof(net->nic_mac), mac);
        net->has_nic_mac = true;
    }
    if (net->nic_fd < 0 && getpid() == 1) {
        net->nic_fd = open_raw_packet_socket(net->nic_if, net->nic_is_wireless, &net->nic_ifindex);
    } else if (net->nic_ifindex <= 0) {
        net->nic_ifindex = (int)if_nametoindex(net->nic_if);
    }
}

static void drain_nic_rx_stale(net_bridge_t *net) {
    if (!net || net->nic_fd < 0) {
        return;
    }
    uint8_t discard[ETH_MAX_FRAME_LEN];
    for (int i = 0; i < 256; i++) {
        ssize_t n = recvfrom(net->nic_fd, discard, sizeof(discard), MSG_DONTWAIT, NULL, NULL);
        if (n <= 0) {
            break;
        }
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
    net->scan_pid = -1;
    net->scan_stdout_fd = -1;
    net->scan_stderr_fd = -1;
    net->stopping_pid = -1;
    net->iw_pid = -1;
    net->wpa_log_fd = -1;
    net->scan_state = SCAN_IDLE;
    net->wifi_state = WIFI_IDLE;

    net_bridge_discover(net, paths);
    if (!net->has_guest_mac) {
        memcpy(net->guest_mac_bytes, DEFAULT_GUEST_MAC, 6u);
        net->has_guest_mac = true;
    }
    if (!open_sockets) {
        return;
    }
    if (net->has_virtio) {
        net->virtio_fd = open_raw_packet_socket(net->virtio_if, false, &net->virtio_ifindex);
    }
    if (net->has_nic) {
        if (net->nic_is_wireless) {
            unblock_wifi_rfkill();
        }
        net->nic_fd = open_raw_packet_socket(net->nic_if, net->nic_is_wireless, &net->nic_ifindex);
    }
}

void net_bridge_refresh_nic(net_bridge_t *net, const sys_paths_t *paths, bool open_socket) {
    if (!net || net->has_nic) {
        return;
    }
    net_discover_info_t probe;
    net_discover_scan(&probe, paths);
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
        net->nic_fd = open_raw_packet_socket(net->nic_if, net->nic_is_wireless, &net->nic_ifindex);
    }
    char lmsg[160];
    (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:NIC-READY if=%s mac=%s wifi=%d\n",
                   net->nic_if, net->nic_mac, net->nic_is_wireless ? 1 : 0);
    net_klog(lmsg);
}

static void close_fd_if_open(int *fd) {
    if (fd && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static void kill_pid_nowait(pid_t *pid, int sig) {
    if (pid && *pid > 0) {
        (void)kill(*pid, sig);
        (void)waitpid(*pid, NULL, WNOHANG);
        *pid = -1;
    }
}

void net_bridge_close(net_bridge_t *net) {
    if (!net) {
        return;
    }
    kill_pid_nowait(&net->scan_pid, SIGKILL);
    kill_pid_nowait(&net->stopping_pid, SIGKILL);
    kill_pid_nowait(&net->iw_pid, SIGKILL);
    kill_pid_nowait(&net->wpa_pid, SIGTERM);
    close_fd_if_open(&net->scan_stdout_fd);
    close_fd_if_open(&net->scan_stderr_fd);
    close_fd_if_open(&net->wpa_log_fd);
    close_fd_if_open(&net->virtio_fd);
    close_fd_if_open(&net->nic_fd);
    net->connected = false;
    net->wpa_link_up = false;
    net->connected_ssid[0] = '\0';
    net->scan_state = SCAN_IDLE;
    net->wifi_state = WIFI_IDLE;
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
    for (int attempt = 0; attempt < 2; attempt++) {
        ssize_t sent = sendto(fd, frame, len, MSG_DONTWAIT, (struct sockaddr *)&sll, sizeof(sll));
        if (sent >= 0) {
            return 0;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            return EAGAIN;
        }
        return errno ? errno : EIO;
    }
    return EAGAIN;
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

/* Forward declarations for RDRV async dispatch. */
static void net_bridge_scan_start_rdrv(net_bridge_t *net,
                                       const uint8_t src_mac[6],
                                       const uint8_t dst_mac[6],
                                       uint64_t now_ms);
static void net_bridge_connect_start_rdrv(net_bridge_t *net,
                                          const char *ssid,
                                          const char *psk,
                                          const uint8_t src_mac[6],
                                          const uint8_t dst_mac[6],
                                          uint64_t now_ms);

static void send_rdrv_reply(net_bridge_t *net,
                            const uint8_t src_mac[6],
                            const uint8_t dst_mac[6],
                            uint8_t kind,
                            const uint8_t *payload,
                            uint16_t payload_len) {
    if (!net || net->virtio_fd < 0) {
        return;
    }
    uint8_t tx_frame[ETH_MAX_FRAME_LEN];
    size_t tx_len = 0u;
    if (rdrv_encode(src_mac, dst_mac, kind, payload, payload_len,
                    tx_frame, sizeof(tx_frame), &tx_len) == DD_OK) {
        (void)send_raw_l2(net->virtio_fd, net->virtio_ifindex, tx_frame, tx_len);
    }
}

static void dispatch_rdrv_control(net_bridge_t *net, bt_bridge_t *bt, const rdrv_msg_t *msg) {
    if (!net || !msg) {
        return;
    }
    uint64_t now_ms = net_bridge_monotonic_ms();
    uint8_t resp_payload[RDRV_MAX_PAYLOAD];
    uint16_t resp_len = 0u;
    uint8_t resp_kind = 0u;

    switch (msg->kind) {
        case RDRV_KIND_WIFI_SCAN_REQ:
            net_bridge_scan_start_rdrv(net, msg->src_mac, msg->dst_mac, now_ms);
            return;

        case RDRV_KIND_WIFI_CONNECT_REQ: {
            uint8_t psk_len = (msg->payload_len > 0u) ? msg->payload[0] : 0u;
            const char *ssid = (msg->payload_len > 1u) ? (const char *)(msg->payload + 1u) : "";
            if (psk_len > 0u) {
                uint8_t status = (net->connected && strcmp(net->connected_ssid, ssid) == 0) ? 1u : 0u;
                const char *detail = "use_dd_ctrl_for_psk";
                size_t dlen = strlen(detail);
                resp_payload[0] = status;
                memcpy(resp_payload + 1u, detail, dlen);
                resp_len = (uint16_t)(1u + dlen);
                resp_kind = RDRV_KIND_WIFI_CONNECT_RESP;
                break;
            }
            net_bridge_connect_start_rdrv(net, ssid, "", msg->src_mac, msg->dst_mac, now_ms);
            return;
        }

        case RDRV_KIND_WIFI_DISCONNECT_REQ:
            net_bridge_disconnect_async(net, now_ms);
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

    send_rdrv_reply(net, msg->dst_mac, msg->src_mac, resp_kind, resp_payload, resp_len);
}

void net_bridge_handle_virtio_rx(net_bridge_t *net, bt_bridge_t *bt) {
    if (!net || net->virtio_fd < 0) {
        return;
    }
    uint8_t buf[ETH_MAX_FRAME_LEN];
    for (int i = 0; i < 128; i++) {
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
        if ((size_t)n > ETH_STANDARD_MAX_FRAME_LEN) {
            continue;
        }
        if (net->nic_fd >= 0) {
            (void)net_bridge_learn_guest_mac(net, buf + 6u);
            if (net->has_nic_mac && net->has_guest_mac) {
                net_bridge_rewrite_tx(buf, (size_t)n, net->guest_mac_bytes, net->nic_mac_bytes);
            }
            int serr = send_raw_l2(net->nic_fd, net->nic_ifindex, buf, (size_t)n);
            log_dhcp_bridge_frame("TX", buf, (size_t)n, serr);
            if (serr == 0) {
                net->l2_v2n_frames++;
            } else if (serr == EAGAIN) {
                net->l2_tx_eagain++;
                break;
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
    for (int i = 0; i < 128; i++) {
        struct sockaddr_ll from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(net->nic_fd, buf, sizeof(buf), MSG_DONTWAIT,
                             (struct sockaddr *)&from, &from_len);
        if (n <= 0) {
            break;
        }
        if (from.sll_pkttype == PACKET_OTHERHOST) {
            net->l2_rx_dropped_otherhost++;
            continue;
        }
        if ((size_t)n > ETH_STANDARD_MAX_FRAME_LEN) {
            net->l2_rx_dropped_oversize++;
            if (net->l2_rx_dropped_oversize == 1u ||
                (net->l2_rx_dropped_oversize % 64u) == 0u) {
                char lmsg[128];
                (void)snprintf(lmsg, sizeof(lmsg),
                               "RUSTIC-DD:OVERSIZE-DROP if=%.32s len=%zu count=%llu\n",
                               net->nic_if, (size_t)n,
                               (unsigned long long)net->l2_rx_dropped_oversize);
                net_klog(lmsg);
            }
            continue;
        }
        if (!net_bridge_should_accept_nic_rx(from.sll_pkttype, (size_t)n)) {
            continue;
        }
        if (net->has_nic_mac && net->has_guest_mac) {
            if (!net_bridge_rewrite_rx(buf, (size_t)n, net->nic_mac_bytes, net->guest_mac_bytes)) {
                continue;
            }
        }
        if (net->virtio_fd >= 0) {
            int serr = send_raw_l2(net->virtio_fd, net->virtio_ifindex, buf, (size_t)n);
            log_dhcp_bridge_frame("RX", buf, (size_t)n, serr);
            if (serr == 0) {
                net->l2_n2v_frames++;
            } else if (serr == EAGAIN) {
                net->l2_rx_eagain++;
                break;
            } else {
                net->l2_rx_errors++;
                log_l2_send_err("n2v", net->virtio_if, net->virtio_ifindex, (size_t)n, serr,
                                net->l2_rx_errors);
            }
        }
    }
}

/* =========================================================================
 * External tool lookup & iw scan output parser
 * ========================================================================= */
static const char *find_tool(const char *override_path,
                             const char *const *candidates,
                             size_t n) {
    if (override_path && override_path[0] != '\0') {
        return (access(override_path, X_OK) == 0) ? override_path : NULL;
    }
    for (size_t i = 0u; i < n; i++) {
        if (access(candidates[i], X_OK) == 0) {
            return candidates[i];
        }
    }
    return NULL;
}

static const char *find_iw_tool(const net_bridge_t *net) {
    static const char *const iw_paths[] = { "/sbin/iw", "/usr/sbin/iw", "/bin/iw", "/usr/bin/iw" };
    return find_tool(net ? net->iw_path_override : NULL,
                     iw_paths, sizeof(iw_paths) / sizeof(iw_paths[0]));
}

static const char *find_wpa_tool(const net_bridge_t *net) {
    static const char *const wpa_paths[] = {
        "/sbin/wpa_supplicant", "/usr/sbin/wpa_supplicant",
        "/bin/wpa_supplicant", "/usr/bin/wpa_supplicant"
    };
    return find_tool(net ? net->wpa_path_override : NULL,
                     wpa_paths, sizeof(wpa_paths) / sizeof(wpa_paths[0]));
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
    if (getpid() != 1) {
        return;
    }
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

static bool nic_carrier_up(const char *sys_root, const char *ifname) {
    if (net_bridge_operstate_is_up(sys_root, ifname)) {
        return true;
    }
    if (!ifname || ifname[0] == '\0') {
        return false;
    }
    const char *root = (sys_root && sys_root[0] != '\0') ? sys_root : "/sys";
    char p[PATH_MAX];
    char val[32];
    if (snprintf(p, sizeof(p), "%.256s/class/net/%.32s/carrier", root, ifname) < (int)sizeof(p) &&
        net_read_file(p, val, sizeof(val)) && val[0] == '1') {
        return true;
    }
    return false;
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
        if (c < 0x20u || c > 0x7Eu) {
            return false;
        }
    }
    return true;
}

static bool escape_wpa_quoted(const char *src, char *dst, size_t cap) {
    if (!src || !dst || cap == 0u) {
        return false;
    }
    size_t pos = 0u;
    for (size_t i = 0u; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c > 0x7Eu) {
            return false;
        }
        if (c == '"' || c == '\\') {
            if (pos + 2u >= cap) {
                return false;
            }
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else {
            if (pos + 1u >= cap) {
                return false;
            }
            dst[pos++] = (char)c;
        }
    }
    dst[pos] = '\0';
    return true;
}

size_t net_bridge_format_wpa_conf(const char *ssid, const char *psk, char *out, size_t cap) {
    if (!ssid || !psk || !out || cap == 0u || ssid[0] == '\0' || psk[0] == '\0') {
        if (out && cap > 0u) {
            out[0] = '\0';
        }
        return 0u;
    }
    if (!valid_wifi_field(ssid, 32u) || !valid_wifi_field(psk, 63u)) {
        out[0] = '\0';
        return 0u;
    }
    char esc_ssid[96];
    char esc_psk[160];
    if (!escape_wpa_quoted(ssid, esc_ssid, sizeof(esc_ssid)) ||
        !escape_wpa_quoted(psk, esc_psk, sizeof(esc_psk))) {
        out[0] = '\0';
        return 0u;
    }
    /* Global `sae_pwe=2` stays at offset 0 for WPA3-SAE H2E + HnP compatibility. */
    int n = snprintf(
        out, cap,
        "sae_pwe=2\n"
        "ctrl_interface=/run/wpa_supplicant\n"
        "network={\n"
        "\tssid=\"%s\"\n"
        "\tscan_ssid=1\n"
        "\tpsk=\"%s\"\n"
        "\tkey_mgmt=WPA-PSK WPA-PSK-SHA256 SAE\n"
        "\tieee80211w=1\n"
        "\tbgscan=\"\"\n"
        "}\n",
        esc_ssid, esc_psk);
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

static void extract_last_nonempty_line(const char *text, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return;
    }
    out[0] = '\0';
    if (!text || text[0] == '\0') {
        return;
    }
    size_t n = strlen(text);
    while (n > 0u && (text[n - 1u] == '\n' || text[n - 1u] == '\r' || text[n - 1u] == ' ')) {
        n--;
    }
    if (n == 0u) {
        return;
    }
    size_t start = n;
    while (start > 0u && text[start - 1u] != '\n') {
        start--;
    }
    size_t len = n - start;
    if (len >= cap) {
        len = cap - 1u;
    }
    memcpy(out, text + start, len);
    out[len] = '\0';
}

/* =========================================================================
 * Non-blocking Wi-Fi Scan State Machine
 *   SCAN_IDLE -> SCAN_ACTIVE -> SCAN_DUMP / SCAN_RETRY_WAIT -> SCAN_IDLE
 * ========================================================================= */
static bool spawn_iw_scan_async(net_bridge_t *net, bool dump_only, uint64_t now_ms) {
    const char *iw = find_iw_tool(net);
    if (!iw) {
        return false;
    }
    int out_pipe[2];
    int err_pipe[2];
    if (pipe2(out_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        return false;
    }
    if (pipe2(err_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        return false;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        return false;
    }
    if (pid == 0) {
        close(out_pipe[0]);
        close(err_pipe[0]);
        (void)dup2(out_pipe[1], STDOUT_FILENO);
        (void)dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[1]);
        close(err_pipe[1]);
        /* Clear O_NONBLOCK on child's stdout/stderr so iw never gets EAGAIN writes. */
        int fl = fcntl(STDOUT_FILENO, F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(STDOUT_FILENO, F_SETFL, fl & ~O_NONBLOCK);
        }
        fl = fcntl(STDERR_FILENO, F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(STDERR_FILENO, F_SETFL, fl & ~O_NONBLOCK);
        }
        if (dump_only) {
            char *argv[] = { (char *)iw, "dev", net->nic_if, "scan", "dump", NULL };
            execv(iw, argv);
        } else {
            char *argv[] = { (char *)iw, "dev", net->nic_if, "scan", NULL };
            execv(iw, argv);
        }
        _exit(127);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);
    close_fd_if_open(&net->scan_stdout_fd);
    close_fd_if_open(&net->scan_stderr_fd);
    net->scan_pid = pid;
    net->scan_stdout_fd = out_pipe[0];
    net->scan_stderr_fd = err_pipe[0];
    net->scan_raw_len = 0u;
    net->scan_raw_buf[0] = '\0';
    net->scan_err_len = 0u;
    net->scan_err_buf[0] = '\0';
    net->scan_state = dump_only ? SCAN_DUMP : SCAN_ACTIVE;
    net->scan_deadline_ms = now_ms + (dump_only ? NET_SCAN_DUMP_TIMEOUT_MS
                                                : NET_SCAN_ACTIVE_TIMEOUT_MS);
    return true;
}

static void finish_scan_fsm(net_bridge_t *net, size_t parsed_len) {
    net->scan_result_len = parsed_len;
    if (parsed_len < sizeof(net->scan_result_buf)) {
        net->scan_result_buf[parsed_len] = '\0';
    }
    char lmsg[256];
    (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:SCAN if=%.16s raw=%zu parsed=%zu err=%.80s\n",
                   net->has_nic ? net->nic_if : "none",
                   net->scan_raw_len, parsed_len,
                   net->scan_err_buf[0] ? net->scan_err_buf : "ok");
    net_klog(lmsg);

    net->scan_state = SCAN_IDLE;
    if (net->scan_rdrv_pending) {
        uint16_t rlen = (uint16_t)(parsed_len > RDRV_MAX_PAYLOAD ? RDRV_MAX_PAYLOAD : parsed_len);
        send_rdrv_reply(net, net->scan_rdrv_dst, net->scan_rdrv_src,
                        RDRV_KIND_WIFI_SCAN_RESP,
                        (const uint8_t *)net->scan_result_buf, rlen);
        net->scan_rdrv_pending = false;
    }
    if (net->scan_pending_seq_count > 0u) {
        net->scan_result_ready = true;
    }
}

static void scan_start_common(net_bridge_t *net, uint64_t now_ms) {
    if (net->scan_state != SCAN_IDLE) {
        return;
    }
    net->scan_result_ready = false;
    net->scan_result_len = 0u;
    net->scan_result_buf[0] = '\0';
    net->scan_retry_used = false;

    if (!net->has_nic || !net->nic_is_wireless) {
        net_klog("RUSTIC-DD:SCAN skipped (no_wireless_nic)\n");
        finish_scan_fsm(net, 0u);
        return;
    }
    if (!find_iw_tool(net)) {
        net_klog("RUSTIC-DD:SCAN skipped (iw_not_found)\n");
        finish_scan_fsm(net, 0u);
        return;
    }
    if (!net->connected) {
        unblock_wifi_rfkill();
        if (getpid() == 1) {
            (void)bring_interface_up(net->nic_if, net->nic_is_wireless);
        }
    }
    if (!spawn_iw_scan_async(net, false, now_ms)) {
        finish_scan_fsm(net, 0u);
    }
}

void net_bridge_scan_start_dd(net_bridge_t *net, uint32_t seq, uint64_t now_ms) {
    if (!net) {
        return;
    }
    if (net->scan_pending_seq_count < NET_SCAN_MAX_PENDING_SEQS) {
        net->scan_pending_seqs[net->scan_pending_seq_count++] = seq;
    }
    scan_start_common(net, now_ms);
}

static void net_bridge_scan_start_rdrv(net_bridge_t *net,
                                       const uint8_t src_mac[6],
                                       const uint8_t dst_mac[6],
                                       uint64_t now_ms) {
    if (!net) {
        return;
    }
    net->scan_rdrv_pending = true;
    memcpy(net->scan_rdrv_src, src_mac, 6u);
    memcpy(net->scan_rdrv_dst, dst_mac, 6u);
    scan_start_common(net, now_ms);
}

void net_bridge_on_scan_stdout(net_bridge_t *net) {
    if (!net || net->scan_stdout_fd < 0) {
        return;
    }
    for (;;) {
        size_t avail = (NET_SCAN_RAW_CAP - 1u) - net->scan_raw_len;
        if (avail == 0u) {
            uint8_t sink[512];
            ssize_t r = read(net->scan_stdout_fd, sink, sizeof(sink));
            if (r > 0) {
                continue;
            }
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                break;
            }
            close_fd_if_open(&net->scan_stdout_fd);
            break;
        }
        ssize_t r = read(net->scan_stdout_fd, net->scan_raw_buf + net->scan_raw_len, avail);
        if (r > 0) {
            net->scan_raw_len += (size_t)r;
            net->scan_raw_buf[net->scan_raw_len] = '\0';
        } else if (r == 0) {
            close_fd_if_open(&net->scan_stdout_fd);
            break;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            close_fd_if_open(&net->scan_stdout_fd);
            break;
        }
    }
}

void net_bridge_on_scan_stderr(net_bridge_t *net) {
    if (!net || net->scan_stderr_fd < 0) {
        return;
    }
    for (;;) {
        size_t avail = (NET_SCAN_ERR_CAP - 1u) - net->scan_err_len;
        if (avail == 0u) {
            uint8_t sink[128];
            ssize_t r = read(net->scan_stderr_fd, sink, sizeof(sink));
            if (r > 0) {
                continue;
            }
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                break;
            }
            close_fd_if_open(&net->scan_stderr_fd);
            break;
        }
        ssize_t r = read(net->scan_stderr_fd, net->scan_err_buf + net->scan_err_len, avail);
        if (r > 0) {
            for (ssize_t i = 0; i < r; i++) {
                char c = net->scan_err_buf[net->scan_err_len + (size_t)i];
                if (c == '\n' || c == '\r') {
                    net->scan_err_buf[net->scan_err_len + (size_t)i] = ' ';
                }
            }
            net->scan_err_len += (size_t)r;
            net->scan_err_buf[net->scan_err_len] = '\0';
        } else if (r == 0) {
            close_fd_if_open(&net->scan_stderr_fd);
            break;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            close_fd_if_open(&net->scan_stderr_fd);
            break;
        }
    }
}

static void step_scan_fsm(net_bridge_t *net, uint64_t now_ms) {
    if (net->scan_state == SCAN_IDLE) {
        return;
    }
    if (net->scan_state == SCAN_RETRY_WAIT) {
        if (now_ms >= net->scan_retry_at_ms) {
            if (!spawn_iw_scan_async(net, false, now_ms)) {
                finish_scan_fsm(net, 0u);
            }
        }
        return;
    }

    net_bridge_on_scan_stdout(net);
    net_bridge_on_scan_stderr(net);

    if (net->scan_pid > 0) {
        int st = 0;
        pid_t r = waitpid(net->scan_pid, &st, WNOHANG);
        if (r == net->scan_pid || (r < 0 && errno == ECHILD)) {
            net->scan_pid = -1;
            net_bridge_on_scan_stdout(net);
            net_bridge_on_scan_stderr(net);
        }
    }

    bool timed_out = (now_ms >= net->scan_deadline_ms);
    if (timed_out) {
        kill_pid_nowait(&net->scan_pid, SIGKILL);
        close_fd_if_open(&net->scan_stdout_fd);
        close_fd_if_open(&net->scan_stderr_fd);
    }

    if (net->scan_pid > 0 || net->scan_stdout_fd >= 0) {
        return;
    }
    close_fd_if_open(&net->scan_stderr_fd);

    if (net->scan_state == SCAN_ACTIVE && net->scan_raw_len == 0u) {
        if (spawn_iw_scan_async(net, true, now_ms)) {
            return;
        }
    }

    size_t parsed = (net->scan_raw_len > 0u)
                        ? net_bridge_parse_iw_scan(net->scan_raw_buf,
                                                   net->scan_result_buf,
                                                   sizeof(net->scan_result_buf))
                        : 0u;
    if (parsed == 0u && !net->scan_retry_used) {
        net->scan_retry_used = true;
        net->scan_state = SCAN_RETRY_WAIT;
        net->scan_retry_at_ms = now_ms + NET_SCAN_RETRY_DELAY_MS;
        return;
    }
    finish_scan_fsm(net, parsed);
}

bool net_bridge_take_scan_result(net_bridge_t *net,
                                 char *out,
                                 size_t cap,
                                 size_t *out_len,
                                 uint32_t *seqs_out,
                                 size_t max_seqs,
                                 size_t *seq_count_out) {
    if (!net || !net->scan_result_ready) {
        return false;
    }
    size_t n = net->scan_result_len;
    if (out && cap > 0u) {
        if (n >= cap) {
            n = cap - 1u;
        }
        memcpy(out, net->scan_result_buf, n);
        out[n] = '\0';
    }
    if (out_len) {
        *out_len = n;
    }
    size_t sc = net->scan_pending_seq_count;
    if (sc > max_seqs) {
        sc = max_seqs;
    }
    if (seqs_out && sc > 0u) {
        memcpy(seqs_out, net->scan_pending_seqs, sc * sizeof(uint32_t));
    }
    if (seq_count_out) {
        *seq_count_out = sc;
    }
    net->scan_pending_seq_count = 0u;
    net->scan_result_ready = false;
    return true;
}

/* =========================================================================
 * Non-blocking Wi-Fi Connect / Disconnect State Machine
 *   WIFI_IDLE -> WIFI_STOPPING -> WIFI_CONNECTING_WPA | WIFI_CONNECTING_OPEN -> WIFI_UP
 * ========================================================================= */
static void push_connect_result(net_bridge_t *net,
                                bool has_dd_seq,
                                uint32_t dd_seq,
                                bool is_rdrv,
                                const uint8_t rdrv_src[6],
                                const uint8_t rdrv_dst[6],
                                uint8_t status,
                                const char *detail) {
    if (!net) {
        return;
    }
    if (is_rdrv) {
        uint8_t resp[260];
        resp[0] = status;
        size_t dlen = detail ? strlen(detail) : 0u;
        if (dlen > sizeof(resp) - 1u) {
            dlen = sizeof(resp) - 1u;
        }
        if (dlen > 0u) {
            memcpy(resp + 1u, detail, dlen);
        }
        send_rdrv_reply(net, rdrv_dst, rdrv_src, RDRV_KIND_WIFI_CONNECT_RESP,
                        resp, (uint16_t)(1u + dlen));
    }
    if (!has_dd_seq) {
        return;
    }
    if (net->connect_result_count >= NET_CONNECT_RESULT_CAP) {
        memmove(&net->connect_results[0], &net->connect_results[1],
                (NET_CONNECT_RESULT_CAP - 1u) * sizeof(net->connect_results[0]));
        net->connect_result_count = NET_CONNECT_RESULT_CAP - 1u;
    }
    net_connect_result_t *res = &net->connect_results[net->connect_result_count++];
    memset(res, 0, sizeof(*res));
    res->valid = true;
    res->has_dd_seq = true;
    res->dd_seq = dd_seq;
    res->status = status;
    net_copy_str(res->detail, sizeof(res->detail), detail ? detail : "");
}

static void emit_active_connect_result(net_bridge_t *net, uint8_t status, const char *detail) {
    if (!net) {
        return;
    }
    if (net->active_has_dd_seq || net->active_is_rdrv) {
        push_connect_result(net,
                            net->active_has_dd_seq, net->active_dd_seq,
                            net->active_is_rdrv, net->active_rdrv_src, net->active_rdrv_dst,
                            status, detail);
        net->active_has_dd_seq = false;
        net->active_is_rdrv = false;
    }
}

static void cancel_inflight_requesters(net_bridge_t *net, const char *reason) {
    emit_active_connect_result(net, 0u, reason);
    if (net->pending_connect && (net->pending_has_dd_seq || net->pending_is_rdrv)) {
        push_connect_result(net,
                            net->pending_has_dd_seq, net->pending_dd_seq,
                            net->pending_is_rdrv, net->pending_rdrv_src, net->pending_rdrv_dst,
                            0u, reason);
        net->pending_has_dd_seq = false;
        net->pending_is_rdrv = false;
    }
}

static void begin_stop_current_session(net_bridge_t *net, uint64_t now_ms);

static void launch_pending_connect_now(net_bridge_t *net, uint64_t now_ms) {
    if (!net || !net->pending_connect) {
        if (net) {
            net->wifi_state = WIFI_IDLE;
        }
        return;
    }

    char ssid[64];
    char psk[128];
    net_copy_str(ssid, sizeof(ssid), net->pending_ssid);
    net_copy_str(psk, sizeof(psk), net->pending_psk);

    net->active_has_dd_seq = net->pending_has_dd_seq;
    net->active_dd_seq = net->pending_dd_seq;
    net->active_is_rdrv = net->pending_is_rdrv;
    memcpy(net->active_rdrv_src, net->pending_rdrv_src, 6u);
    memcpy(net->active_rdrv_dst, net->pending_rdrv_dst, 6u);

    net->pending_connect = false;
    net->pending_has_dd_seq = false;
    net->pending_is_rdrv = false;
    net->pending_ssid[0] = '\0';
    net->pending_psk[0] = '\0';

    if (ssid[0] == '\0' || !valid_wifi_field(ssid, 32u)) {
        emit_active_connect_result(net, 0u, "invalid_ssid");
        net->wifi_state = WIFI_IDLE;
        return;
    }
    if (psk[0] != '\0' && !valid_wifi_field(psk, 63u)) {
        emit_active_connect_result(net, 0u, "invalid_psk");
        net->wifi_state = WIFI_IDLE;
        return;
    }
    if (!net->has_nic || !net->nic_is_wireless) {
        emit_active_connect_result(net, 0u, "no_wireless_nic");
        net->wifi_state = WIFI_IDLE;
        return;
    }

    unblock_wifi_rfkill();
    if (getpid() == 1) {
        (void)bring_interface_up(net->nic_if, net->nic_is_wireless);
    }
    refresh_nic_mac_and_socket(net);
    net_copy_str(net->connecting_ssid, sizeof(net->connecting_ssid), ssid);

    if (psk[0] != '\0') {
        const char *wpa = find_wpa_tool(net);
        if (!wpa) {
            emit_active_connect_result(net, 0u, "wpa_supplicant_not_installed");
            net->wifi_state = WIFI_IDLE;
            return;
        }
        const char *cfg_path = (net->wpa_conf_path_override && net->wpa_conf_path_override[0] != '\0')
                                   ? net->wpa_conf_path_override
                                   : "/run/rustic-wpa.conf";
        bool use_log_file = (!net->wpa_conf_path_override && getpid() == 1);
        if (use_log_file) {
            (void)mkdir("/run/wpa_supplicant", 0700);
            char sock_path[128];
            if (snprintf(sock_path, sizeof(sock_path), "/run/wpa_supplicant/%.32s", net->nic_if) > 0) {
                (void)unlink(sock_path);
            }
            (void)unlink("/run/wpa.log");
        }
        int fd = open(cfg_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            emit_active_connect_result(net, 0u, "wpa_conf_write_failed");
            net->wifi_state = WIFI_IDLE;
            return;
        }
        char cfg[768];
        size_t n = net_bridge_format_wpa_conf(ssid, psk, cfg, sizeof(cfg));
        if (n == 0u || write(fd, cfg, n) != (ssize_t)n) {
            close(fd);
            emit_active_connect_result(net, 0u, "wpa_conf_write_failed");
            net->wifi_state = WIFI_IDLE;
            return;
        }
        close(fd);

        int pipefd[2];
        if (pipe2(pipefd, O_NONBLOCK | O_CLOEXEC) != 0) {
            emit_active_connect_result(net, 0u, "pipe_failed");
            net->wifi_state = WIFI_IDLE;
            return;
        }

        pid_t pid = fork();
        if (pid < 0) {
            close(pipefd[0]);
            close(pipefd[1]);
            emit_active_connect_result(net, 0u, "fork_failed");
            net->wifi_state = WIFI_IDLE;
            return;
        }
        if (pid == 0) {
            close(pipefd[0]);
            (void)dup2(pipefd[1], STDOUT_FILENO);
            (void)dup2(pipefd[1], STDERR_FILENO);
            close(pipefd[1]);
            int fl = fcntl(STDOUT_FILENO, F_GETFL, 0);
            if (fl >= 0) {
                (void)fcntl(STDOUT_FILENO, F_SETFL, fl & ~O_NONBLOCK);
            }
            if (use_log_file) {
                char *argv[] = {
                    (char *)wpa, "-D", "nl80211", "-i", net->nic_if, "-c", (char *)cfg_path,
                    "-f", "/run/wpa.log", NULL
                };
                execv(wpa, argv);
            } else {
                char *argv[] = {
                    (char *)wpa, "-D", "nl80211", "-i", net->nic_if, "-c", (char *)cfg_path, NULL
                };
                execv(wpa, argv);
            }
            _exit(127);
        }

        close(pipefd[1]);
        close_fd_if_open(&net->wpa_log_fd);
        net->wpa_pid = pid;
        net->wpa_log_fd = pipefd[0];
        net->wpa_use_log_file = use_log_file;
        net->wpa_log_file_off = 0u;
        net->wpa_log_len = 0u;
        net->wpa_log_buf[0] = '\0';
        net->wpa_link_up = false;
        net->connect_deadline_ms = now_ms + NET_WIFI_WPA_TIMEOUT_MS;
        net->wifi_state = WIFI_CONNECTING_WPA;
        return;
    }

    /* Open network: spawn `iw dev <if> connect <ssid>` asynchronously. */
    const char *iw = find_iw_tool(net);
    if (!iw) {
        emit_active_connect_result(net, 0u, "iw_not_installed");
        net->wifi_state = WIFI_IDLE;
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        emit_active_connect_result(net, 0u, "fork_failed");
        net->wifi_state = WIFI_IDLE;
        return;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char *argv[] = { (char *)iw, "dev", net->nic_if, "connect", ssid, NULL };
        execv(iw, argv);
        _exit(127);
    }
    net->iw_pid = pid;
    net->connect_deadline_ms = now_ms + NET_WIFI_OPEN_TIMEOUT_MS;
    net->wifi_state = WIFI_CONNECTING_OPEN;
}

static void begin_stop_current_session(net_bridge_t *net, uint64_t now_ms) {
    if (!net) {
        return;
    }
    bool was_connected = net->connected || net->wpa_link_up;
    net->connected = false;
    net->wpa_link_up = false;
    net->connected_ssid[0] = '\0';
    if (was_connected) {
        net->status_changed = true;
    }

    /* Already stopping an old process: let WIFI_STOPPING finish cleanly. */
    if (net->wifi_state == WIFI_STOPPING && net->stopping_pid > 0) {
        return;
    }

    close_fd_if_open(&net->wpa_log_fd);

    if (net->wpa_pid > 0) {
        net->stopping_pid = net->wpa_pid;
        net->wpa_pid = -1;
        (void)kill(net->stopping_pid, SIGTERM);
        net->stop_deadline_ms = now_ms + NET_WIFI_STOP_TIMEOUT_MS;
        net->stop_sigkill_sent = false;
        net->wifi_state = WIFI_STOPPING;
        return;
    }
    if (net->iw_pid > 0) {
        net->stopping_pid = net->iw_pid;
        net->iw_pid = -1;
        (void)kill(net->stopping_pid, SIGTERM);
        net->stop_deadline_ms = now_ms + NET_WIFI_STOP_TIMEOUT_MS;
        net->stop_sigkill_sent = false;
        net->wifi_state = WIFI_STOPPING;
        return;
    }
    if (was_connected && net->has_nic && net->nic_is_wireless) {
        const char *iw = find_iw_tool(net);
        if (iw) {
            pid_t pid = fork();
            if (pid == 0) {
                int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
                if (devnull >= 0) {
                    (void)dup2(devnull, STDOUT_FILENO);
                    (void)dup2(devnull, STDERR_FILENO);
                    close(devnull);
                }
                char *argv[] = { (char *)iw, "dev", net->nic_if, "disconnect", NULL };
                execv(iw, argv);
                _exit(127);
            }
            if (pid > 0) {
                net->stopping_pid = pid;
                net->stop_deadline_ms = now_ms + NET_WIFI_STOP_TIMEOUT_MS;
                net->stop_sigkill_sent = false;
                net->wifi_state = WIFI_STOPPING;
                return;
            }
        }
    }

    /* Nothing running to tear down; proceed immediately. */
    launch_pending_connect_now(net, now_ms);
}

void net_bridge_connect_start_dd(net_bridge_t *net,
                                 uint32_t seq,
                                 const char *ssid,
                                 const char *psk,
                                 uint64_t now_ms) {
    if (!net) {
        return;
    }
    cancel_inflight_requesters(net, "superseded");
    net->pending_connect = true;
    net_copy_str(net->pending_ssid, sizeof(net->pending_ssid), ssid ? ssid : "");
    net_copy_str(net->pending_psk, sizeof(net->pending_psk), psk ? psk : "");
    net->pending_has_dd_seq = true;
    net->pending_dd_seq = seq;
    net->pending_is_rdrv = false;
    begin_stop_current_session(net, now_ms);
}

static void net_bridge_connect_start_rdrv(net_bridge_t *net,
                                          const char *ssid,
                                          const char *psk,
                                          const uint8_t src_mac[6],
                                          const uint8_t dst_mac[6],
                                          uint64_t now_ms) {
    if (!net) {
        return;
    }
    cancel_inflight_requesters(net, "superseded");
    net->pending_connect = true;
    net_copy_str(net->pending_ssid, sizeof(net->pending_ssid), ssid ? ssid : "");
    net_copy_str(net->pending_psk, sizeof(net->pending_psk), psk ? psk : "");
    net->pending_has_dd_seq = false;
    net->pending_is_rdrv = true;
    memcpy(net->pending_rdrv_src, src_mac, 6u);
    memcpy(net->pending_rdrv_dst, dst_mac, 6u);
    begin_stop_current_session(net, now_ms);
}

void net_bridge_disconnect_async(net_bridge_t *net, uint64_t now_ms) {
    if (!net) {
        return;
    }
    cancel_inflight_requesters(net, "disconnected");
    net->pending_connect = false;
    net->pending_ssid[0] = '\0';
    net->pending_psk[0] = '\0';
    begin_stop_current_session(net, now_ms);
}

void net_bridge_disconnect(net_bridge_t *net) {
    net_bridge_disconnect_async(net, net_bridge_monotonic_ms());
}

static void append_wpa_log_bytes(net_bridge_t *net, const char *chunk, size_t add) {
    if (!net || !chunk || add == 0u) {
        return;
    }
    if (net->wpa_log_len + add >= NET_WPA_LOG_CAP) {
        /* Keep the newest half of the buffer so recent events are never lost. */
        size_t keep = (NET_WPA_LOG_CAP / 2u);
        if (keep > net->wpa_log_len) {
            keep = net->wpa_log_len;
        }
        if (keep + add >= NET_WPA_LOG_CAP) {
            keep = (NET_WPA_LOG_CAP - 1u) - add;
        }
        memmove(net->wpa_log_buf,
                net->wpa_log_buf + (net->wpa_log_len - keep),
                keep);
        net->wpa_log_len = keep;
    }
    memcpy(net->wpa_log_buf + net->wpa_log_len, chunk, add);
    net->wpa_log_len += add;
    net->wpa_log_buf[net->wpa_log_len] = '\0';
}

void net_bridge_on_wpa_pipe(net_bridge_t *net) {
    if (!net) {
        return;
    }
    char chunk[512];
    if (net->wpa_log_fd >= 0) {
        for (;;) {
            ssize_t r = read(net->wpa_log_fd, chunk, sizeof(chunk));
            if (r > 0) {
                append_wpa_log_bytes(net, chunk, (size_t)r);
            } else if (r == 0) {
                close_fd_if_open(&net->wpa_log_fd);
                break;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                close_fd_if_open(&net->wpa_log_fd);
                break;
            }
        }
    }
    if (net->wpa_use_log_file) {
        int lfd = open("/run/wpa.log", O_RDONLY | O_CLOEXEC);
        if (lfd >= 0) {
            if (lseek(lfd, (off_t)net->wpa_log_file_off, SEEK_SET) >= 0) {
                for (;;) {
                    ssize_t r = read(lfd, chunk, sizeof(chunk));
                    if (r > 0) {
                        net->wpa_log_file_off += (size_t)r;
                        append_wpa_log_bytes(net, chunk, (size_t)r);
                    } else {
                        break;
                    }
                }
            }
            close(lfd);
        }
    }
}

static const char *resolve_sys_root(const net_bridge_t *net, const sys_paths_t *paths) {
    if (net && net->sys_root_override && net->sys_root_override[0] != '\0') {
        return net->sys_root_override;
    }
    if (paths && paths->sys_root && paths->sys_root[0] != '\0') {
        return paths->sys_root;
    }
    return "/sys";
}

static void fail_wpa_connect(net_bridge_t *net, const char *reason, uint64_t now_ms) {
    char wlast[96];
    extract_last_nonempty_line(net->wpa_log_buf, wlast, sizeof(wlast));
    char detail[256];
    (void)snprintf(detail, sizeof(detail), "%.32s:%.80s",
                   reason ? reason : "wpa_failed",
                   wlast[0] ? wlast : "no_operstate_up");
    char lmsg[256];
    (void)snprintf(lmsg, sizeof(lmsg),
                   "RUSTIC-DD:CONNECT FAIL if=%.16s ssid=%.32s reason=%.32s log=%.96s\n",
                   net->nic_if, net->connecting_ssid,
                   reason ? reason : "wpa_failed",
                   wlast[0] ? wlast : "none");
    net_klog(lmsg);
    emit_active_connect_result(net, 0u, detail);
    net->connected = false;
    net->wpa_link_up = false;
    net->connected_ssid[0] = '\0';
    net->pending_connect = false;
    if (net->wpa_pid > 0) {
        begin_stop_current_session(net, now_ms);
    } else {
        close_fd_if_open(&net->wpa_log_fd);
        net->wifi_state = WIFI_IDLE;
    }
}

static void step_wifi_up_monitor(net_bridge_t *net, const char *sys_root) {
    net_bridge_on_wpa_pipe(net);

    if (net->wpa_pid > 0) {
        int st = 0;
        pid_t r = waitpid(net->wpa_pid, &st, WNOHANG);
        if (r == net->wpa_pid || (r < 0 && errno == ECHILD)) {
            net_bridge_on_wpa_pipe(net);
            close_fd_if_open(&net->wpa_log_fd);
            char werr[128];
            extract_last_nonempty_line(net->wpa_log_buf, werr, sizeof(werr));
            char lmsg[256];
            (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:WPA-EXIT if=%.16s err=%.128s\n",
                           net->nic_if, werr[0] ? werr : "exited");
            net_klog(lmsg);
            net->wpa_pid = -1;
            net->connected = false;
            net->wpa_link_up = false;
            net->connected_ssid[0] = '\0';
            net->wifi_state = WIFI_IDLE;
            net->status_changed = true;
            return;
        }
    }

    if (!net->has_nic || !net->nic_is_wireless) {
        return;
    }
    bool up_now = (net->wpa_pid > 0)
                      ? net_bridge_operstate_is_up(sys_root, net->nic_if)
                      : nic_carrier_up(sys_root, net->nic_if);
    if (!net->wpa_link_up && up_now) {
        net->wpa_link_up = true;
        char lmsg[192];
        (void)snprintf(lmsg, sizeof(lmsg),
                       "RUSTIC-DD:LINK-UP if=%.16s ssid=%.32s v2n=%llu n2v=%llu\n",
                       net->nic_if, net->connected_ssid,
                       (unsigned long long)net->l2_v2n_frames,
                       (unsigned long long)net->l2_n2v_frames);
        net_klog(lmsg);
        net->status_changed = true;
    } else if (net->wpa_link_up && !up_now) {
        net->wpa_link_up = false;
        char wlast[80];
        extract_last_nonempty_line(net->wpa_log_buf, wlast, sizeof(wlast));
        char lmsg[256];
        (void)snprintf(lmsg, sizeof(lmsg),
                       "RUSTIC-DD:LINK-DOWN if=%.16s ssid=%.32s v2n=%llu n2v=%llu txerr=%llu log=%.64s\n",
                       net->nic_if, net->connected_ssid,
                       (unsigned long long)net->l2_v2n_frames,
                       (unsigned long long)net->l2_n2v_frames,
                       (unsigned long long)net->l2_tx_errors,
                       wlast[0] ? wlast : "none");
        net_klog(lmsg);
        net->status_changed = true;
    }
}

static void step_wifi_fsm(net_bridge_t *net, const sys_paths_t *paths, uint64_t now_ms) {
    const char *sys_root = resolve_sys_root(net, paths);

    switch (net->wifi_state) {
        case WIFI_IDLE:
            if (net->pending_connect) {
                launch_pending_connect_now(net, now_ms);
            }
            break;

        case WIFI_STOPPING: {
            if (net->stopping_pid <= 0) {
                launch_pending_connect_now(net, now_ms);
                break;
            }
            int st = 0;
            pid_t r = waitpid(net->stopping_pid, &st, WNOHANG);
            if (r == net->stopping_pid || (r < 0 && errno == ECHILD)) {
                net->stopping_pid = -1;
                net->stop_sigkill_sent = false;
                launch_pending_connect_now(net, now_ms);
                break;
            }
            if (now_ms >= net->stop_deadline_ms) {
                if (!net->stop_sigkill_sent) {
                    (void)kill(net->stopping_pid, SIGKILL);
                    net->stop_sigkill_sent = true;
                    net->stop_deadline_ms = now_ms + NET_WIFI_STOP_KILL_GRACE_MS;
                } else {
                    (void)waitpid(net->stopping_pid, NULL, WNOHANG);
                    net->stopping_pid = -1;
                    net->stop_sigkill_sent = false;
                    launch_pending_connect_now(net, now_ms);
                }
            }
            break;
        }

        case WIFI_CONNECTING_WPA: {
            net_bridge_on_wpa_pipe(net);

            bool exited = false;
            if (net->wpa_pid > 0) {
                int st = 0;
                pid_t r = waitpid(net->wpa_pid, &st, WNOHANG);
                if (r == net->wpa_pid || (r < 0 && errno == ECHILD)) {
                    exited = true;
                    net->wpa_pid = -1;
                    net_bridge_on_wpa_pipe(net);
                }
            } else {
                exited = true;
            }

            char wpa_err[64];
            wpa_err[0] = '\0';
            int wpa_rc = net_bridge_parse_wpa_log_status(net->wpa_log_buf,
                                                         wpa_err, sizeof(wpa_err));
            if (wpa_rc < 0) {
                fail_wpa_connect(net, wpa_err[0] ? wpa_err : "wpa_error", now_ms);
                break;
            }
            if (exited) {
                fail_wpa_connect(net, wpa_err[0] ? wpa_err : "wpa_exited", now_ms);
                break;
            }
            if (net_bridge_operstate_is_up(sys_root, net->nic_if)) {
                refresh_nic_mac_and_socket(net);
                drain_nic_rx_stale(net);
                net->connected = true;
                net->wpa_link_up = true;
                net_copy_str(net->connected_ssid, sizeof(net->connected_ssid),
                             net->connecting_ssid);
                net->wifi_state = WIFI_UP;
                net->status_changed = true;
                emit_active_connect_result(net, 1u, "associated");
                char lmsg[256];
                (void)snprintf(
                    lmsg, sizeof(lmsg),
                    "RUSTIC-DD:CONNECT OK if=%.16s ssid=%.32s operstate=up nic=%.20s guest=%02x:%02x:%02x:%02x:%02x:%02x\n",
                    net->nic_if, net->connected_ssid,
                    net->nic_mac[0] ? net->nic_mac : "none",
                    net->guest_mac_bytes[0], net->guest_mac_bytes[1], net->guest_mac_bytes[2],
                    net->guest_mac_bytes[3], net->guest_mac_bytes[4], net->guest_mac_bytes[5]);
                net_klog(lmsg);
                break;
            }
            if (now_ms >= net->connect_deadline_ms) {
                fail_wpa_connect(net, "wpa_timeout", now_ms);
            }
            break;
        }

        case WIFI_CONNECTING_OPEN: {
            if (net->iw_pid > 0) {
                int st = 0;
                pid_t r = waitpid(net->iw_pid, &st, WNOHANG);
                if (r == net->iw_pid) {
                    net->iw_pid = -1;
                    if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0)) {
                        emit_active_connect_result(net, 0u, "iw_connect_failed");
                        net->wifi_state = WIFI_IDLE;
                        break;
                    }
                    net->connect_deadline_ms = now_ms + NET_WIFI_OPEN_TIMEOUT_MS;
                } else if (r < 0 && errno == ECHILD) {
                    net->iw_pid = -1;
                    net->connect_deadline_ms = now_ms + NET_WIFI_OPEN_TIMEOUT_MS;
                } else if (now_ms >= net->connect_deadline_ms) {
                    kill_pid_nowait(&net->iw_pid, SIGKILL);
                    emit_active_connect_result(net, 0u, "iw_connect_timeout");
                    net->wifi_state = WIFI_IDLE;
                    break;
                } else {
                    break;
                }
            }
            bool up = nic_carrier_up(sys_root, net->nic_if);
            if (up || now_ms >= net->connect_deadline_ms) {
                refresh_nic_mac_and_socket(net);
                if (up) {
                    drain_nic_rx_stale(net);
                }
                net->connected = true;
                net->wpa_link_up = up;
                net_copy_str(net->connected_ssid, sizeof(net->connected_ssid),
                             net->connecting_ssid);
                net->wifi_state = WIFI_UP;
                net->status_changed = true;
                emit_active_connect_result(net, 1u, up ? "associated" : "open_associating");
                char lmsg[192];
                (void)snprintf(lmsg, sizeof(lmsg), "RUSTIC-DD:CONNECT OK if=%s ssid=%s state=%s\n",
                               net->nic_if, net->connected_ssid,
                               up ? "associated" : "open_associating");
                net_klog(lmsg);
            }
            break;
        }

        case WIFI_UP:
            step_wifi_up_monitor(net, sys_root);
            break;
    }
}

void net_bridge_poll_wpa(net_bridge_t *net) {
    if (!net) {
        return;
    }
    if (net->wifi_state == WIFI_UP) {
        step_wifi_up_monitor(net, resolve_sys_root(net, NULL));
    } else if (net->wifi_state != WIFI_IDLE) {
        step_wifi_fsm(net, NULL, net_bridge_monotonic_ms());
    }
}

void net_bridge_tick(net_bridge_t *net, const sys_paths_t *paths, uint64_t now_ms) {
    if (!net) {
        return;
    }
    step_scan_fsm(net, now_ms);
    step_wifi_fsm(net, paths, now_ms);
}

bool net_bridge_needs_fast_tick(const net_bridge_t *net) {
    if (!net) {
        return false;
    }
    return net->scan_state != SCAN_IDLE ||
           (net->wifi_state != WIFI_IDLE && net->wifi_state != WIFI_UP);
}

bool net_bridge_has_pending_outputs(const net_bridge_t *net) {
    if (!net) {
        return false;
    }
    return net->scan_result_ready || net->connect_result_count > 0u || net->status_changed;
}

bool net_bridge_take_connect_result(net_bridge_t *net, net_connect_result_t *out) {
    if (!net || !out || net->connect_result_count == 0u) {
        return false;
    }
    *out = net->connect_results[0];
    if (net->connect_result_count > 1u) {
        memmove(&net->connect_results[0], &net->connect_results[1],
                (net->connect_result_count - 1u) * sizeof(net->connect_results[0]));
    }
    net->connect_result_count--;
    return true;
}

bool net_bridge_take_status_changed(net_bridge_t *net) {
    if (!net || !net->status_changed) {
        return false;
    }
    net->status_changed = false;
    return true;
}

size_t net_bridge_status(net_bridge_t *net,
                         const sys_paths_t *paths,
                         char *out,
                         size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    bool connected = false;
    if (net) {
        if (net->nic_is_wireless) {
            connected = net->connected && net->wpa_link_up;
        } else {
            connected = net->connected;
        }
    }
    const char *ifname = (net && net->has_nic) ? net->nic_if :
                         ((net && net->has_virtio) ? net->virtio_if : "");
    const char *mac = (net && net->has_nic) ? net->nic_mac :
                      ((net && net->has_virtio) ? net->virtio_mac : "");
    const char *ssid = (net && connected) ? net->connected_ssid : "";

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
