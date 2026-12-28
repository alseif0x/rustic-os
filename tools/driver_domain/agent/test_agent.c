/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Self-contained C11 unit test suite for `rustic-dd-agent` (`DD-CTRL v1`,
 * `"RDRV"` `0x88B5` Ethernet control codec, streaming ring-buffer resync,
 * mock sysfs/procfs enumeration, and `iw` scan output parser).
 *
 * Also supports `--verify-dd-ctrl-stdin` so Python tests can verify cross-language
 * wire parity with Python `zlib.crc32`.
 */
#include "protocol.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run = 0;

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        g_tests_run++;                                  \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

static void mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    assert(len < sizeof(tmp));
    memcpy(tmp, path, len + 1u);
    for (size_t i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_str(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    assert(w == (ssize_t)len);
    close(fd);
}

static void test_crc32_vectors(void) {
    assert(dd_crc32((const uint8_t *)"", 0u) == 0x00000000u);
    assert(dd_crc32((const uint8_t *)"123456789", 9u) == 0xCBF43926u);

    /* Incremental update must match one-shot CRC-32. */
    uint32_t inc = dd_crc32_update(0u, (const uint8_t *)"1234", 4u);
    inc = dd_crc32_update(inc, (const uint8_t *)"56789", 5u);
    assert(inc == 0xCBF43926u);
}

static void test_dd_ctrl_roundtrip_all_opcodes(void) {
    const uint16_t opcodes[] = {
        DD_OP_PING, DD_OP_PONG, DD_OP_EVENT_READY,
        DD_OP_HEALTH_REQ, DD_OP_HEALTH_RESP,
        DD_OP_PCI_LIST_REQ, DD_OP_PCI_LIST_RESP,
        DD_OP_DMESG_TAIL_REQ, DD_OP_DMESG_TAIL_RESP,
        DD_OP_NET_SCAN_REQ, DD_OP_NET_SCAN_RESP,
        DD_OP_NET_CONNECT_REQ, DD_OP_NET_CONNECT_RESP,
        DD_OP_NET_DISCONNECT_REQ,
        DD_OP_NET_STATUS_REQ, DD_OP_NET_STATUS_RESP,
        DD_OP_BT_SCAN_REQ, DD_OP_BT_SCAN_RESP,
        DD_OP_BT_HCI_TX, DD_OP_BT_HCI_RX,
        DD_OP_BLOCK_LIST_REQ, DD_OP_BLOCK_LIST_RESP,
        DD_OP_BLOCK_READ_REQ, DD_OP_BLOCK_READ_RESP,
        DD_OP_BLOCK_WRITE_REQ, DD_OP_BLOCK_WRITE_RESP,
        DD_OP_BLOCK_FLUSH_REQ, DD_OP_BLOCK_FLUSH_RESP,
        DD_OP_BLOCK_DISCARD_REQ, DD_OP_BLOCK_DISCARD_RESP,
        DD_OP_AUDIO_LIST_REQ, DD_OP_AUDIO_LIST_RESP,
        DD_OP_INPUT_LIST_REQ, DD_OP_INPUT_LIST_RESP,
        DD_OP_SHUTDOWN_REQ
    };
    const char *sample = "kernel=6.12.21-rustic\npci=3\nnet=1\nbt=1\nblk=1\naudio=1\ninput=1";

    uint8_t wire[DD_CTRL_MAX_FRAME];
    dd_frame_t decoded;

    for (size_t i = 0; i < sizeof(opcodes) / sizeof(opcodes[0]); i++) {
        size_t wlen = 0u;
        uint32_t seq = (uint32_t)(100u + i);
        uint32_t plen = (i % 2u == 0u) ? (uint32_t)strlen(sample) : 0u;
        int rc = dd_ctrl_encode(opcodes[i], seq,
                                plen ? (const uint8_t *)sample : NULL,
                                plen, wire, sizeof(wire), &wlen);
        assert(rc == DD_OK);
        assert(wlen == (size_t)DD_CTRL_OVERHEAD + plen);
        assert(memcmp(wire, "RDDC", 4u) == 0);
        assert(wire[4] == 1u);
        assert(wire[5] == 0u);

        rc = dd_ctrl_decode(wire, wlen, &decoded);
        assert(rc == DD_OK);
        assert(decoded.opcode == opcodes[i]);
        assert(decoded.seq == seq);
        assert(decoded.payload_len == plen);
        if (plen > 0u) {
            assert(memcmp(decoded.payload, sample, plen) == 0);
        }
        assert(decoded.payload[plen] == '\0');
    }
}

static void test_dd_ctrl_rejections(void) {
    uint8_t wire[DD_CTRL_MAX_FRAME];
    size_t wlen = 0u;
    const char *msg = "ping-body";
    assert(dd_ctrl_encode(DD_OP_PING, 42u, (const uint8_t *)msg, (uint32_t)strlen(msg),
                          wire, sizeof(wire), &wlen) == DD_OK);

    dd_frame_t out;
    /* Too short */
    assert(dd_ctrl_decode(wire, wlen - 1u, &out) == DD_ERR_TOO_SHORT);
    assert(dd_ctrl_decode(wire, 10u, &out) == DD_ERR_TOO_SHORT);

    /* Bad magic */
    uint8_t bad[DD_CTRL_MAX_FRAME];
    memcpy(bad, wire, wlen);
    bad[0] = 'X';
    assert(dd_ctrl_decode(bad, wlen, &out) == DD_ERR_BAD_MAGIC);

    /* Bad version */
    memcpy(bad, wire, wlen);
    bad[4] = 2u;
    assert(dd_ctrl_decode(bad, wlen, &out) == DD_ERR_BAD_VERSION);

    /* Non-zero flags */
    memcpy(bad, wire, wlen);
    bad[5] = 1u;
    assert(dd_ctrl_decode(bad, wlen, &out) == DD_ERR_BAD_FLAGS);

    /* Oversized payload on encode & decode */
    uint8_t dummy[1] = {0};
    assert(dd_ctrl_encode(DD_OP_PING, 1u, dummy, DD_CTRL_MAX_PAYLOAD + 1u,
                          wire, sizeof(wire), &wlen) == DD_ERR_PAYLOAD_TOO_LARGE);
    memcpy(bad, wire, wlen);
    uint32_t big = DD_CTRL_MAX_PAYLOAD + 1u;
    bad[12] = (uint8_t)(big & 0xFFu);
    bad[13] = (uint8_t)((big >> 8u) & 0xFFu);
    bad[14] = (uint8_t)((big >> 16u) & 0xFFu);
    bad[15] = (uint8_t)((big >> 24u) & 0xFFu);
    assert(dd_ctrl_decode(bad, wlen, &out) == DD_ERR_PAYLOAD_TOO_LARGE);

    /* Single-bit CRC corruption in header, payload, and CRC trailer */
    for (size_t off = 6u; off < wlen; off++) {
        memcpy(bad, wire, wlen);
        bad[off] ^= 0x01u;
        int rc = dd_ctrl_decode(bad, wlen, &out);
        assert(rc == DD_ERR_BAD_CRC || rc == DD_ERR_TOO_SHORT || rc == DD_ERR_PAYLOAD_TOO_LARGE);
    }
}

static void test_dd_ctrl_stream_fragmentation_and_resync(void) {
    uint8_t f1[DD_CTRL_MAX_FRAME], f2[DD_CTRL_MAX_FRAME], bad_crc[DD_CTRL_MAX_FRAME];
    size_t l1 = 0u, l2 = 0u, lb = 0u;

    assert(dd_ctrl_encode(DD_OP_PING, 7u, (const uint8_t *)"hello", 5u,
                          f1, sizeof(f1), &l1) == DD_OK);
    assert(dd_ctrl_encode(DD_OP_HEALTH_REQ, 8u, NULL, 0u,
                          f2, sizeof(f2), &l2) == DD_OK);
    assert(dd_ctrl_encode(DD_OP_PING, 99u, (const uint8_t *)"corrupt", 7u,
                          bad_crc, sizeof(bad_crc), &lb) == DD_OK);
    bad_crc[lb - 1u] ^= 0x80u; /* flip CRC bit */

    /* Build noisy stream: console log + bad-version magic + bad-flags magic + bad CRC + f1 + noise + f2 */
    uint8_t stream_bytes[2048];
    size_t pos = 0u;
    const char *noise1 = "[    0.15] virtio_console: hvc0 online\nRD";
    memcpy(stream_bytes + pos, noise1, strlen(noise1));
    pos += strlen(noise1);

    /* Fake header with bad version */
    const uint8_t bad_ver[16] = {'R','D','D','C', 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    memcpy(stream_bytes + pos, bad_ver, sizeof(bad_ver));
    pos += sizeof(bad_ver);

    /* Fake header with oversized length */
    const uint8_t bad_len[16] = {'R','D','D','C', 1, 0, 1, 0, 0, 0, 0, 0, 0x01, 0x20, 0, 0};
    memcpy(stream_bytes + pos, bad_len, sizeof(bad_len));
    pos += sizeof(bad_len);

    memcpy(stream_bytes + pos, bad_crc, lb);
    pos += lb;
    memcpy(stream_bytes + pos, f1, l1);
    pos += l1;

    const char *noise2 = "trailing console noise...";
    memcpy(stream_bytes + pos, noise2, strlen(noise2));
    pos += strlen(noise2);

    memcpy(stream_bytes + pos, f2, l2);
    pos += l2;

    /* Test chunk sizes 1 byte and 7 bytes */
    const size_t chunk_sizes[2] = { 1u, 7u };
    for (size_t c = 0u; c < 2u; c++) {
        dd_stream_t s;
        dd_stream_init(&s);
        dd_frame_t popped[4];
        size_t got = 0u;

        size_t idx = 0u;
        while (idx < pos) {
            size_t step = chunk_sizes[c];
            if (idx + step > pos) {
                step = pos - idx;
            }
            dd_stream_push(&s, stream_bytes + idx, step);
            idx += step;
            while (got < 4u && dd_stream_pop(&s, &popped[got])) {
                got++;
            }
        }
        assert(got == 2u);
        assert(popped[0].opcode == DD_OP_PING);
        assert(popped[0].seq == 7u);
        assert(popped[0].payload_len == 5u);
        assert(strcmp((const char *)popped[0].payload, "hello") == 0);
        assert(popped[1].opcode == DD_OP_HEALTH_REQ);
        assert(popped[1].seq == 8u);
        assert(popped[1].payload_len == 0u);
        assert(s.crc_errors >= 1u);
        assert(s.header_errors >= 2u);
        assert(s.frames_decoded == 2u);
    }
}

static void test_rdrv_ethernet_codec(void) {
    const uint8_t src[6] = { 0x02u, 0x52u, 0x55u, 0x53u, 0x00u, 0x01u };
    const uint8_t dst[6] = { 0x02u, 0x52u, 0x55u, 0x53u, 0x44u, 0x01u };
    uint8_t frame[ETH_MAX_FRAME_LEN];
    size_t flen = 0u;
    rdrv_msg_t msg;

    /* WifiScanReq (empty payload) */
    assert(rdrv_encode(src, dst, RDRV_KIND_WIFI_SCAN_REQ, NULL, 0u,
                       frame, sizeof(frame), &flen) == DD_OK);
    assert(flen == RDRV_HDR_LEN);
    assert(rdrv_is_control_frame(frame, flen));
    assert(rdrv_decode(frame, flen, &msg) == DD_OK);
    assert(msg.kind == RDRV_KIND_WIFI_SCAN_REQ && msg.payload_len == 0u);
    assert(memcmp(msg.src_mac, src, 6u) == 0 && memcmp(msg.dst_mac, dst, 6u) == 0);

    /* Ethernet-padded 60-byte frame must still decode identically */
    uint8_t padded[64];
    memset(padded, 0, sizeof(padded));
    memcpy(padded, frame, flen);
    assert(rdrv_decode(padded, 60u, &msg) == DD_OK);
    assert(msg.kind == RDRV_KIND_WIFI_SCAN_REQ);

    /* WifiConnectResp (ok=1 + "associated") */
    const uint8_t conn_resp[] = { 1u, 'a','s','s','o','c','i','a','t','e','d' };
    assert(rdrv_encode(src, dst, RDRV_KIND_WIFI_CONNECT_RESP, conn_resp, sizeof(conn_resp),
                       frame, sizeof(frame), &flen) == DD_OK);
    assert(rdrv_decode(frame, flen, &msg) == DD_OK);
    assert(msg.kind == RDRV_KIND_WIFI_CONNECT_RESP);
    assert(msg.payload[0] == 1u);
    assert(strcmp((const char *)(msg.payload + 1u), "associated") == 0);

    /* Invalid bool status byte (2) must be rejected */
    frame[RDRV_HDR_LEN] = 2u;
    assert(rdrv_decode(frame, flen, &msg) == DD_ERR_INVALID_ARG);

    /* Wrong EtherType must not match */
    frame[12] = 0x08u;
    frame[13] = 0x00u;
    assert(!rdrv_is_control_frame(frame, flen));
    assert(rdrv_decode(frame, flen, &msg) == DD_ERR_BAD_MAGIC);
}

static void test_sysfs_enumeration_mock_tree(void) {
    char tmpl[] = "/tmp/rustic-dd-mock-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char p[PATH_MAX];
    char drv_target[PATH_MAX];

    /* Mock /proc */
    (void)snprintf(p, sizeof(p), "%s/proc/sys/kernel", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/proc/sys/kernel/osrelease", root);
    write_file_str(p, "6.12.21-rustic-dd\n");
    (void)snprintf(p, sizeof(p), "%s/proc/uptime", root);
    write_file_str(p, "12.34 24.00\n");
    (void)snprintf(p, sizeof(p), "%s/proc/meminfo", root);
    write_file_str(p, "MemTotal:       65536 kB\nMemFree:        40120 kB\nMemAvailable:   44800 kB\n");
    (void)snprintf(p, sizeof(p), "%s/proc/modules", root);
    write_file_str(p, "iwlmvm 500000 0 - Live 0x0\niwlwifi 400000 1 iwlmvm, Live 0x0\n");

    /* Mock /dev/kmsg */
    (void)snprintf(p, sizeof(p), "%s/dev", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/dev/kmsg", root);
    write_file_str(p, "6,0,100,-;iwlwifi 0000:00:02.0: loaded firmware\n");

    /* Mock driver targets */
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/drivers/iwlwifi", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/drivers/sof-audio-pci-intel-tgl", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/bus/virtio/drivers/virtio_net", root);
    mkdir_p(p);

    /* Mock PCI devices */
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:02.0", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:02.0/vendor", root);
    write_file_str(p, "0x8086\n");
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:02.0/device", root);
    write_file_str(p, "0x51f0\n");
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:02.0/class", root);
    write_file_str(p, "0x028000\n");
    (void)snprintf(drv_target, sizeof(drv_target), "%s/sys/bus/pci/drivers/iwlwifi", root);
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:02.0/driver", root);
    assert(symlink(drv_target, p) == 0);

    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:1f.3", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:1f.3/vendor", root);
    write_file_str(p, "0x8086\n");
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:1f.3/device", root);
    write_file_str(p, "0x51c8\n");
    (void)snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:00:1f.3/class", root);
    write_file_str(p, "0x040100\n");

    /* Mock Block devices */
    (void)snprintf(p, sizeof(p), "%s/sys/block/nvme0n1/queue", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/block/nvme0n1/device", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/block/nvme0n1/size", root);
    write_file_str(p, "1000215216\n");
    (void)snprintf(p, sizeof(p), "%s/sys/block/nvme0n1/queue/logical_block_size", root);
    write_file_str(p, "512\n");
    (void)snprintf(p, sizeof(p), "%s/sys/block/nvme0n1/device/model", root);
    write_file_str(p, "Samsung SSD 980 PRO\n");

    /* Mock Sound card */
    (void)snprintf(p, sizeof(p), "%s/sys/class/sound/card0/device", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/sound/card0/id", root);
    write_file_str(p, "sofhdadsp\n");
    (void)snprintf(drv_target, sizeof(drv_target), "%s/sys/bus/pci/drivers/sof-audio-pci-intel-tgl", root);
    (void)snprintf(p, sizeof(p), "%s/sys/class/sound/card0/device/driver", root);
    assert(symlink(drv_target, p) == 0);
    /* Non-card entry (must be ignored) */
    (void)snprintf(p, sizeof(p), "%s/sys/class/sound/controlC0", root);
    mkdir_p(p);

    /* Mock Input event device */
    (void)snprintf(p, sizeof(p), "%s/sys/class/input/event0/device", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/input/event0/device/name", root);
    write_file_str(p, "ELAN1200 Touchpad\n");
    (void)snprintf(p, sizeof(p), "%s/sys/class/input/event0/device/phys", root);
    write_file_str(p, "i2c-ELAN1200:00\n");

    /* Mock Net interfaces (eth0=virtio_net, wlan0=iwlwifi) */
    (void)snprintf(p, sizeof(p), "%s/sys/class/net/eth0/device", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/net/eth0/address", root);
    write_file_str(p, "02:52:55:53:44:01\n");
    (void)snprintf(drv_target, sizeof(drv_target), "%s/sys/bus/virtio/drivers/virtio_net", root);
    (void)snprintf(p, sizeof(p), "%s/sys/class/net/eth0/device/driver", root);
    assert(symlink(drv_target, p) == 0);

    (void)snprintf(p, sizeof(p), "%s/sys/class/net/wlan0/device", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/net/wlan0/wireless", root);
    mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/net/wlan0/address", root);
    write_file_str(p, "aa:bb:cc:dd:ee:ff\n");
    (void)snprintf(drv_target, sizeof(drv_target), "%s/sys/bus/pci/drivers/iwlwifi", root);
    (void)snprintf(p, sizeof(p), "%s/sys/class/net/wlan0/device/driver", root);
    assert(symlink(drv_target, p) == 0);

    /* Mock Bluetooth HCI */
    (void)snprintf(p, sizeof(p), "%s/sys/class/bluetooth/hci0", root);
    mkdir_p(p);

    char sys_root[PATH_MAX], proc_root[PATH_MAX], dev_root[PATH_MAX], mod_root[PATH_MAX];
    (void)snprintf(sys_root, sizeof(sys_root), "%s/sys", root);
    (void)snprintf(proc_root, sizeof(proc_root), "%s/proc", root);
    (void)snprintf(dev_root, sizeof(dev_root), "%s/dev", root);
    (void)snprintf(mod_root, sizeof(mod_root), "%s/lib/modules", root);

    sys_paths_t paths = { sys_root, proc_root, dev_root, mod_root };

    char buf[4096];
    int count = 0;

    assert(sys_read_kernel_version(&paths, buf, sizeof(buf)) > 0u);
    assert(strcmp(buf, "6.12.21-rustic-dd") == 0);
    assert(sys_read_uptime_ms(&paths) == 12340u);
    assert(sys_read_mem_free_kb(&paths) == 44800u);
    assert(sys_count_loaded_modules(&paths, 0) == 2);

    assert(sys_list_pci(&paths, buf, sizeof(buf), &count) > 0u);
    assert(count == 2);
    assert(strstr(buf, "0000:00:02.0 8086:51f0 028000 iwlwifi\n") != NULL);
    assert(strstr(buf, "0000:00:1f.3 8086:51c8 040100 none\n") != NULL);

    assert(sys_list_block(&paths, buf, sizeof(buf), &count) > 0u);
    assert(count == 1);
    assert(strcmp(buf, "nvme0n1\t1000215216\t512\tSamsung SSD 980 PRO\n") == 0);

    assert(sys_list_audio(&paths, buf, sizeof(buf), &count) > 0u);
    assert(count == 1);
    assert(strcmp(buf, "card0\tsofhdadsp\tsof-audio-pci-intel-tgl\n") == 0);

    assert(sys_list_input(&paths, buf, sizeof(buf), &count) > 0u);
    assert(count == 1);
    assert(strcmp(buf, "event0\tELAN1200 Touchpad\ti2c-ELAN1200:00\n") == 0);

    assert(sys_read_dmesg_tail(&paths, buf, sizeof(buf)) > 0u);
    assert(strstr(buf, "loaded firmware") != NULL);

    net_bridge_t net;
    net_bridge_init(&net, &paths, false);
    assert(net.has_virtio && strcmp(net.virtio_if, "eth0") == 0);
    assert(net.has_nic && net.nic_is_wireless && strcmp(net.nic_if, "wlan0") == 0);
    assert(strcmp(net.links_csv, "eth0,wlan0") == 0);
    assert(net_bridge_status(&net, &paths, buf, sizeof(buf)) > 0u);
    assert(strcmp(buf, "connected=0\nssid=\nifname=wlan0\nmac=aa:bb:cc:dd:ee:ff") == 0);

    bt_bridge_t bt;
    bt_bridge_init(&bt, &paths, false);
    assert(bt.has_bt && bt.dev_id == 0u && strcmp(bt.hci_name, "hci0") == 0);

    (void)sys_format_event_ready("6.12.21-rustic-dd", 2, true, bt.has_bt, true, true, true,
                                 buf, sizeof(buf));
    assert(strcmp(buf, "kernel=6.12.21-rustic-dd\npci=2\nnet=1\nbt=1\nblk=1\naudio=1\ninput=1") == 0);

    (void)sys_format_health_resp(12340u, "6.12.21-rustic-dd", 2, net.links_csv, 44800u,
                                 buf, sizeof(buf));
    assert(strcmp(buf, "uptime_ms=12340\nkernel=6.12.21-rustic-dd\nmodules=2\nlinks=eth0,wlan0\nmem_free_kb=44800") == 0);

    /* Clean up temporary mock sysfs directory */
    char rm_cmd[PATH_MAX + 16];
    (void)snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", root);
    assert(system(rm_cmd) == 0);
}

static void test_iw_scan_parser(void) {
    const char *sample =
        "BSS aa:bb:cc:dd:ee:01(on wlan0)\n"
        "\tfreq: 5180\n"
        "\tsignal: -48.00 dBm\n"
        "\tSSID: RusticLab-5G\n"
        "\tRSN:\t * Version: 1\n"
        "\t\t * Authentication suites: SAE\n"
        "BSS 11:22:33:44:55:66(on wlan0)\n"
        "\tfreq: 2437\n"
        "\tDS Parameter set: channel 6\n"
        "\tsignal: -62.50 dBm\n"
        "\tSSID: CafeGuest\n";

    char out[1024];
    size_t n = net_bridge_parse_iw_scan(sample, out, sizeof(out));
    assert(n > 0u);
    assert(strcmp(out,
                  "RusticLab-5G\taa:bb:cc:dd:ee:01\t36\t-48\tWPA3\n"
                  "CafeGuest\t11:22:33:44:55:66\t6\t-62\tOPEN\n") == 0);
}

static void test_blk_bridge_rw_flush_discard_and_bounds(void) {
    char tmpl[] = "/tmp/rustic-dd-blk-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char img_path[PATH_MAX];
    (void)snprintf(img_path, sizeof(img_path), "%s/vmd-disk.img", dir);
    int fd = open(img_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    /* 16 sectors = 8 KiB deterministic backing image */
    uint8_t init_buf[16u * DD_BLK_SECTOR_BYTES];
    for (size_t i = 0u; i < sizeof(init_buf); i++) {
        init_buf[i] = (uint8_t)(i & 0xFFu);
    }
    assert(write(fd, init_buf, sizeof(init_buf)) == (ssize_t)sizeof(init_buf));
    close(fd);

    blk_bridge_t blk;
    blk_bridge_init_with_file(&blk, NULL, img_path);
    assert(blk.count == 1u);
    assert(blk.devs[0].sectors == 16u);
    assert(!blk.devs[0].read_only);

    char list_buf[512];
    int list_cnt = 0;
    size_t list_len = blk_bridge_list(&blk, list_buf, sizeof(list_buf), &list_cnt);
    assert(list_len > 0u && list_cnt == 1);
    assert(strcmp(list_buf, "vmd-disk.img\t16\t512\tRustic-DD-Backing\n") == 0);

    /* Write 2 sectors at LBA 4 */
    uint8_t wreq[DD_BLK_REQ_HDR_LEN + 2u * DD_BLK_SECTOR_BYTES];
    memset(wreq, 0, sizeof(wreq));
    wreq[0] = 0u; /* dev_idx */
    wreq[2] = 2u; /* count = 2 LE */
    wreq[4] = 4u; /* sector = 4 LE */
    for (size_t i = 0u; i < 2u * DD_BLK_SECTOR_BYTES; i++) {
        wreq[DD_BLK_REQ_HDR_LEN + i] = (uint8_t)(0xA5u ^ (i & 0xFFu));
    }
    uint8_t resp[DD_CTRL_MAX_PAYLOAD];
    size_t rlen = blk_bridge_handle_write(&blk, wreq, sizeof(wreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN);
    assert(resp[0] == DD_BLK_STATUS_OK);
    assert(resp[2] == 2u && resp[3] == 0u);
    assert(resp[4] == 4u);

    /* Flush */
    uint8_t freq[1] = { 0u };
    rlen = blk_bridge_handle_flush(&blk, freq, sizeof(freq), resp, sizeof(resp));
    assert(rlen == 1u && resp[0] == DD_BLK_STATUS_OK);

    /* Read back 2 sectors at LBA 4 and verify exact byte match */
    uint8_t rreq[DD_BLK_REQ_HDR_LEN];
    memset(rreq, 0, sizeof(rreq));
    rreq[0] = 0u;
    rreq[2] = 2u;
    rreq[4] = 4u;
    rlen = blk_bridge_handle_read(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN + 2u * DD_BLK_SECTOR_BYTES);
    assert(resp[0] == DD_BLK_STATUS_OK);
    assert(memcmp(resp + DD_BLK_REQ_HDR_LEN, wreq + DD_BLK_REQ_HDR_LEN,
                  2u * DD_BLK_SECTOR_BYTES) == 0);

    /* Discard 2 sectors at LBA 4 and verify they read back as zeros */
    rlen = blk_bridge_handle_discard(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == 1u && resp[0] == DD_BLK_STATUS_OK);
    rlen = blk_bridge_handle_read(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN + 2u * DD_BLK_SECTOR_BYTES);
    assert(resp[0] == DD_BLK_STATUS_OK);
    for (size_t i = 0u; i < 2u * DD_BLK_SECTOR_BYTES; i++) {
        assert(resp[DD_BLK_REQ_HDR_LEN + i] == 0u);
    }

    /* Bounds & validation rejections */
    /* count == 0 */
    rreq[2] = 0u;
    rlen = blk_bridge_handle_read(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN && resp[0] == DD_BLK_STATUS_RANGE);
    /* count == 9 (> 8) */
    rreq[2] = 9u;
    rlen = blk_bridge_handle_read(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN && resp[0] == DD_BLK_STATUS_RANGE);
    /* sector + count > 16 */
    rreq[2] = 2u;
    rreq[4] = 15u;
    rlen = blk_bridge_handle_read(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN && resp[0] == DD_BLK_STATUS_RANGE);
    /* bad dev_idx */
    rreq[0] = 3u;
    rreq[4] = 0u;
    rlen = blk_bridge_handle_read(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN && resp[0] == DD_BLK_STATUS_INVALID);
    /* short write payload */
    assert(blk_bridge_handle_write(&blk, wreq, DD_BLK_REQ_HDR_LEN + 10u, resp, sizeof(resp)) ==
           DD_BLK_REQ_HDR_LEN);
    assert(resp[0] == DD_BLK_STATUS_INVALID);

    blk_bridge_close(&blk);

    /* Read-only backing file rejects write & discard with UNSUPPORTED and lists `\t1` */
    assert(chmod(img_path, 0444) == 0);
    blk_bridge_init_with_file(&blk, NULL, img_path);
    assert(blk.count == 1u && blk.devs[0].read_only);
    list_len = blk_bridge_list(&blk, list_buf, sizeof(list_buf), &list_cnt);
    assert(list_len > 0u && strcmp(list_buf, "vmd-disk.img\t16\t512\tRustic-DD-Backing\t1\n") == 0);
    rlen = blk_bridge_handle_write(&blk, wreq, sizeof(wreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN && resp[0] == DD_BLK_STATUS_UNSUPPORTED);
    rreq[0] = 0u;
    rreq[2] = 1u;
    rreq[4] = 0u;
    rlen = blk_bridge_handle_discard(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == 1u && resp[0] == DD_BLK_STATUS_UNSUPPORTED);
    /* Read on RO disk still succeeds */
    rlen = blk_bridge_handle_read(&blk, rreq, sizeof(rreq), resp, sizeof(resp));
    assert(rlen == DD_BLK_REQ_HDR_LEN + DD_BLK_SECTOR_BYTES && resp[0] == DD_BLK_STATUS_OK);
    blk_bridge_close(&blk);

    (void)chmod(img_path, 0644);
    (void)unlink(img_path);
    (void)rmdir(dir);
}

static int verify_dd_ctrl_stdin(void) {
    dd_stream_t s;
    dd_stream_init(&s);
    uint8_t buf[1024];
    for (;;) {
        ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        dd_stream_push(&s, buf, (size_t)n);
    }
    dd_frame_t f;
    int decoded = 0;
    while (dd_stream_pop(&s, &f)) {
        printf("OK opcode=0x%04x seq=%u len=%u payload=%s\n",
               (unsigned)f.opcode, (unsigned)f.seq, (unsigned)f.payload_len,
               (const char *)f.payload);
        decoded++;
    }
    return decoded > 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--verify-dd-ctrl-stdin") == 0) {
        return verify_dd_ctrl_stdin();
    }

    RUN_TEST(test_crc32_vectors);
    RUN_TEST(test_dd_ctrl_roundtrip_all_opcodes);
    RUN_TEST(test_dd_ctrl_rejections);
    RUN_TEST(test_dd_ctrl_stream_fragmentation_and_resync);
    RUN_TEST(test_rdrv_ethernet_codec);
    RUN_TEST(test_sysfs_enumeration_mock_tree);
    RUN_TEST(test_iw_scan_parser);
    RUN_TEST(test_blk_bridge_rw_flush_discard_and_bounds);

    printf("ALL %d C AGENT UNIT TESTS PASSED\n", g_tests_run);
    return 0;
}
