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
#include <linux/if_packet.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_extra_tests_run = 0;

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        g_tests_run++;                                  \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

#define RUN_EXTRA_TEST(fn)                              \
    do {                                                \
        fn();                                           \
        g_extra_tests_run++;                            \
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
        DD_OP_AUDIO_PCM_TX_REQ, DD_OP_AUDIO_PCM_TX_RESP,
        DD_OP_AUDIO_SET_VOL_REQ, DD_OP_AUDIO_SET_VOL_RESP,
        DD_OP_AUDIO_CAPTURE_REQ, DD_OP_AUDIO_CAPTURE_RESP,
        DD_OP_INPUT_LIST_REQ, DD_OP_INPUT_LIST_RESP,
        DD_OP_INPUT_EVENTS_PUSH, DD_OP_INPUT_POLL_REQ,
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

static void test_l2_wifi_mac_nat_arp_dhcp_and_eapol(void) {
    uint8_t guest_mac[6];
    uint8_t nic_mac[6];
    assert(net_bridge_parse_mac("02:52:55:53:44:01", guest_mac));
    assert(net_bridge_parse_mac("aa:bb:cc:dd:ee:ff", nic_mac));
    assert(!net_bridge_parse_mac("00:00:00:00:00:00", guest_mac));
    assert(!net_bridge_parse_mac("invalid", guest_mac));

    /* 1. ARP Request TX: Ethernet src + ARP SHA rewritten from guest_mac -> nic_mac. */
    uint8_t arp[42];
    memset(arp, 0, sizeof(arp));
    memset(arp, 0xFF, 6u);
    memcpy(arp + 6u, guest_mac, 6u);
    arp[12] = 0x08u;
    arp[13] = 0x06u;
    arp[14] = 0x00u; arp[15] = 0x01u; /* HTYPE=Ethernet */
    arp[16] = 0x08u; arp[17] = 0x00u; /* PTYPE=IPv4 */
    arp[18] = 6u;    arp[19] = 4u;
    arp[20] = 0x00u; arp[21] = 0x01u; /* OP=request */
    memcpy(arp + 22u, guest_mac, 6u); /* SHA */
    net_bridge_rewrite_tx(arp, sizeof(arp), guest_mac, nic_mac);
    assert(memcmp(arp + 6u, nic_mac, 6u) == 0);
    assert(memcmp(arp + 22u, nic_mac, 6u) == 0);

    /* 2. ARP Reply RX: Ethernet dst + ARP THA rewritten from nic_mac -> guest_mac. */
    uint8_t router_mac[6] = { 0xdcu, 0x08u, 0xdau, 0xc9u, 0x83u, 0x30u };
    memcpy(arp, nic_mac, 6u);
    memcpy(arp + 6u, router_mac, 6u);
    arp[21] = 0x02u; /* OP=reply */
    memcpy(arp + 22u, router_mac, 6u);
    memcpy(arp + 32u, nic_mac, 6u); /* THA */
    assert(net_bridge_rewrite_rx(arp, sizeof(arp), nic_mac, guest_mac));
    assert(memcmp(arp, guest_mac, 6u) == 0);
    assert(memcmp(arp + 32u, guest_mac, 6u) == 0);

    /* 3. DHCP Discover TX + Offer RX: chaddr & Option 61 translated + valid UDP checksum. */
    uint8_t dhcp[14u + 20u + 8u + 256u];
    memset(dhcp, 0, sizeof(dhcp));
    memset(dhcp, 0xFF, 6u);
    memcpy(dhcp + 6u, guest_mac, 6u);
    dhcp[12] = 0x08u; dhcp[13] = 0x00u;
    uint8_t *ip = dhcp + 14u;
    ip[0] = 0x45u;
    uint16_t tot = (uint16_t)(20u + 8u + 256u);
    ip[2] = (uint8_t)(tot >> 8); ip[3] = (uint8_t)(tot & 0xFFu);
    ip[9] = 17u; /* UDP */
    memset(ip + 16u, 0xFF, 4u); /* 255.255.255.255 */
    uint8_t *udp = ip + 20u;
    udp[0] = 0u; udp[1] = 68u; /* sport 68 */
    udp[2] = 0u; udp[3] = 67u; /* dport 67 */
    uint16_t ulen = (uint16_t)(8u + 256u);
    udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFu);
    uint8_t *bootp = udp + 8u;
    bootp[0] = 1u; bootp[1] = 1u; bootp[2] = 6u;
    memcpy(bootp + 28u, guest_mac, 6u);
    bootp[236] = 0x63u; bootp[237] = 0x82u; bootp[238] = 0x53u; bootp[239] = 0x63u;
    bootp[240] = 61u; bootp[241] = 7u; bootp[242] = 1u;
    memcpy(bootp + 243u, guest_mac, 6u);
    bootp[250] = 255u;

    net_bridge_rewrite_tx(dhcp, sizeof(dhcp), guest_mac, nic_mac);
    assert(memcmp(dhcp + 6u, nic_mac, 6u) == 0);
    assert(memcmp(bootp + 28u, nic_mac, 6u) == 0);
    assert(memcmp(bootp + 243u, nic_mac, 6u) == 0);
    assert(!(udp[6] == 0u && udp[7] == 0u));

    /* Turn into DHCP Offer RX (67->68, op=2) to nic_mac -> restored to guest_mac. */
    memcpy(dhcp, nic_mac, 6u);
    memcpy(dhcp + 6u, router_mac, 6u);
    udp[1] = 67u; udp[3] = 68u;
    bootp[0] = 2u;
    assert(net_bridge_rewrite_rx(dhcp, sizeof(dhcp), nic_mac, guest_mac));
    assert(memcmp(dhcp, guest_mac, 6u) == 0);
    assert(memcmp(bootp + 28u, guest_mac, 6u) == 0);
    assert(memcmp(bootp + 243u, guest_mac, 6u) == 0);

    /* 4. EAPOL (0x888E) frames must be dropped on RX before reaching RusticOS. */
    uint8_t eapol[32];
    memset(eapol, 0, sizeof(eapol));
    memcpy(eapol, nic_mac, 6u);
    eapol[12] = 0x88u; eapol[13] = 0x8Eu;
    assert(!net_bridge_rewrite_rx(eapol, sizeof(eapol), nic_mac, guest_mac));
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

static void test_audio_bridge_pcm_volume_and_loopback_capture(void) {
    char tmpl[] = "/tmp/rustic-dd-aud-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char out_path[PATH_MAX];
    (void)snprintf(out_path, sizeof(out_path), "%s/audio-out.pcm", dir);

    audio_bridge_t aud;
    audio_bridge_init_with_file(&aud, NULL, out_path);
    assert(aud.has_audio);
    assert(aud.playback_fd >= 0);
    assert(aud.volume_pct == DD_AUDIO_DEFAULT_VOL_PCT);

    char list_buf[256];
    int list_cnt = 0;
    assert(audio_bridge_list(&aud, list_buf, sizeof(list_buf), &list_cnt) > 0u);
    assert(list_cnt == 1);
    assert(strcmp(list_buf, "card0\tRustic-DD-Audio-Out\tfile-sink\n") == 0);

    uint8_t resp[DD_CTRL_MAX_PAYLOAD];

    /* Set volume to 50% */
    uint8_t vreq[1] = { 50u };
    size_t rlen = audio_bridge_handle_set_vol(&aud, vreq, sizeof(vreq), resp, sizeof(resp));
    assert(rlen == 2u && resp[0] == DD_AUDIO_STATUS_OK && resp[1] == 50u);

    /* Non-loopback capture start fails with UNSUPPORTED when no HW capture exists */
    uint8_t creq[4] = { DD_AUDIO_CAP_CMD_START, 0u, 0u, 0u };
    rlen = audio_bridge_handle_capture(&aud, creq, sizeof(creq), resp, sizeof(resp));
    assert(rlen == 4u && resp[0] == DD_AUDIO_STATUS_UNSUPPORTED);

    /* Loopback capture start succeeds */
    creq[1] = 1u;
    rlen = audio_bridge_handle_capture(&aud, creq, sizeof(creq), resp, sizeof(resp));
    assert(rlen == 4u && resp[0] == DD_AUDIO_STATUS_OK);
    assert((resp[1] & (DD_AUDIO_CAP_FLAG_CAPTURING | DD_AUDIO_CAP_FLAG_LOOPBACK)) ==
           (DD_AUDIO_CAP_FLAG_CAPTURING | DD_AUDIO_CAP_FLAG_LOOPBACK));

    /* Send 4 stereo S16_LE frames (16 bytes) at 50% volume: +16000, -16000 -> +8000, -8000 */
    uint8_t tx_req[DD_AUDIO_PCM_TX_HDR_LEN + 16u];
    memset(tx_req, 0, sizeof(tx_req));
    tx_req[0] = 0u;   /* stream_id */
    tx_req[1] = 50u;  /* volume_pct */
    tx_req[2] = 2u;   /* channels */
    tx_req[4] = 0x80u; /* 48000 = 0x0000BB80 LE */
    tx_req[5] = 0xBBu;
    for (size_t f = 0u; f < 4u; f++) {
        int16_t l = 16000;
        int16_t r = -16000;
        size_t off = DD_AUDIO_PCM_TX_HDR_LEN + f * 4u;
        tx_req[off + 0u] = (uint8_t)((uint16_t)l & 0xFFu);
        tx_req[off + 1u] = (uint8_t)(((uint16_t)l >> 8u) & 0xFFu);
        tx_req[off + 2u] = (uint8_t)((uint16_t)r & 0xFFu);
        tx_req[off + 3u] = (uint8_t)(((uint16_t)r >> 8u) & 0xFFu);
    }
    rlen = audio_bridge_handle_pcm_tx(&aud, tx_req, sizeof(tx_req), resp, sizeof(resp));
    assert(rlen == 8u && resp[0] == DD_AUDIO_STATUS_OK);
    assert(resp[4] == 4u && resp[5] == 0u && resp[6] == 0u && resp[7] == 0u);

    /* Capture READ drains the exact volume-scaled loopback PCM */
    uint8_t rcap[4] = { DD_AUDIO_CAP_CMD_READ, 1u, 16u, 0u };
    rlen = audio_bridge_handle_capture(&aud, rcap, sizeof(rcap), resp, sizeof(resp));
    assert(rlen == 4u + 16u && resp[0] == DD_AUDIO_STATUS_OK);
    assert(resp[2] == 16u && resp[3] == 0u);
    for (size_t f = 0u; f < 4u; f++) {
        size_t off = 4u + f * 4u;
        int16_t l = (int16_t)((uint16_t)resp[off] | ((uint16_t)resp[off + 1u] << 8u));
        int16_t r = (int16_t)((uint16_t)resp[off + 2u] | ((uint16_t)resp[off + 3u] << 8u));
        assert(l == 8000);
        assert(r == -8000);
    }

    /* Capture STOP clears capturing flag */
    uint8_t scap[4] = { DD_AUDIO_CAP_CMD_STOP, 0u, 0u, 0u };
    rlen = audio_bridge_handle_capture(&aud, scap, sizeof(scap), resp, sizeof(resp));
    assert(rlen == 4u && resp[0] == DD_AUDIO_STATUS_OK && (resp[1] & DD_AUDIO_CAP_FLAG_CAPTURING) == 0u);

    /* Invalid volume (>100) in PCM TX is rejected cleanly */
    tx_req[1] = 105u;
    rlen = audio_bridge_handle_pcm_tx(&aud, tx_req, sizeof(tx_req), resp, sizeof(resp));
    assert(rlen == 8u && resp[0] == DD_AUDIO_STATUS_INVALID);

    audio_bridge_close(&aud);

    /* Verify exact scaled PCM landed on disk sink */
    int fd = open(out_path, O_RDONLY);
    assert(fd >= 0);
    uint8_t disk_pcm[32];
    ssize_t got = read(fd, disk_pcm, sizeof(disk_pcm));
    close(fd);
    assert(got == 16);
    int16_t l0 = (int16_t)((uint16_t)disk_pcm[0] | ((uint16_t)disk_pcm[1] << 8u));
    int16_t r0 = (int16_t)((uint16_t)disk_pcm[2] | ((uint16_t)disk_pcm[3] << 8u));
    assert(l0 == 8000 && r0 == -8000);

    (void)unlink(out_path);
    (void)rmdir(dir);
}

static void write_evdev_record(uint8_t out[24], uint16_t type, uint16_t code, int32_t value) {
    memset(out, 0, 24u);
    out[16] = (uint8_t)(type & 0xFFu);
    out[17] = (uint8_t)((type >> 8u) & 0xFFu);
    out[18] = (uint8_t)(code & 0xFFu);
    out[19] = (uint8_t)((code >> 8u) & 0xFFu);
    uint32_t uv = (uint32_t)value;
    out[20] = (uint8_t)(uv & 0xFFu);
    out[21] = (uint8_t)((uv >> 8u) & 0xFFu);
    out[22] = (uint8_t)((uv >> 16u) & 0xFFu);
    out[23] = (uint8_t)((uv >> 24u) & 0xFFu);
}

static void test_input_bridge_evdev_packing_and_queue(void) {
    char tmpl[] = "/tmp/rustic-dd-inp-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char ev_path[PATH_MAX];
    (void)snprintf(ev_path, sizeof(ev_path), "%s/evdev.bin", dir);
    int fd = open(ev_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);

    uint8_t recs[3u * 24u];
    write_evdev_record(recs + 0u, 1u /* EV_KEY */, 30u /* KEY_A */, 1);
    write_evdev_record(recs + 24u, 2u /* EV_REL */, 0u /* REL_X */, -12);
    write_evdev_record(recs + 48u, 0u /* EV_SYN */, 0u, 0);
    assert(write(fd, recs, sizeof(recs)) == (ssize_t)sizeof(recs));
    close(fd);

    input_bridge_t inp;
    input_bridge_init_with_file(&inp, NULL, ev_path);
    assert(inp.has_input && inp.fd_count == 1u);

    /* Regular file is skipped from poll() fds so agent never busy-spins at EOF */
    int pfds[DD_INPUT_MAX_DEVICES];
    assert(input_bridge_get_poll_fds(&inp, pfds, DD_INPUT_MAX_DEVICES) == 0u);

    char list_buf[256];
    int list_cnt = 0;
    assert(input_bridge_list(&inp, list_buf, sizeof(list_buf), &list_cnt) > 0u);
    assert(list_cnt == 1);
    assert(strcmp(list_buf, "event0\tRustic-DD-Input-File\tevdev-file\n") == 0);

    assert(input_bridge_drain_sources(&inp) == 3u);
    uint8_t wire[516];
    uint16_t ev_cnt = 0u;
    size_t wlen = input_bridge_pack_events(&inp, wire, sizeof(wire), &ev_cnt);
    assert(ev_cnt == 3u);
    assert(wlen == DD_INPUT_PUSH_HDR_LEN + 3u * DD_INPUT_EVENT_WIRE_LEN);
    assert(wire[0] == 3u && wire[1] == 0u && wire[2] == 0u && wire[3] == 0u);
    /* Event 0: EV_KEY(1), KEY_A(30), 1 */
    assert(wire[4] == 1u && wire[6] == 30u && wire[8] == 1u);
    /* Event 1: EV_REL(2), REL_X(0), -12 (0xFFFFFFF4 LE) */
    assert(wire[12] == 2u && wire[14] == 0u);
    assert(wire[16] == 0xF4u && wire[17] == 0xFFu && wire[18] == 0xFFu && wire[19] == 0xFFu);
    /* Event 2: EV_SYN(0), 0, 0 */
    assert(wire[20] == 0u && wire[22] == 0u && wire[24] == 0u);

    /* Second pack returns 0 events cleanly */
    wlen = input_bridge_pack_events(&inp, wire, sizeof(wire), &ev_cnt);
    assert(ev_cnt == 0u && wlen == DD_INPUT_PUSH_HDR_LEN);

    input_bridge_close(&inp);
    (void)unlink(ev_path);
    (void)rmdir(dir);
}

static void test_wpa3_conf_operstate_and_log_parser(void) {
    /* 1. WPA config must include global `sae_pwe=2` for WPA3-SAE H2E + HnP compatibility. */
    char cfg[512];
    size_t n = net_bridge_format_wpa_conf("HEMMET_AJ", "supersecret123", cfg, sizeof(cfg));
    assert(n > 0u);
    assert(strstr(cfg, "sae_pwe=2\n") == cfg);
    assert(strstr(cfg, "ssid=\"HEMMET_AJ\"") != NULL);
    assert(strstr(cfg, "key_mgmt=WPA-PSK WPA-PSK-SHA256 SAE") != NULL);
    assert(strstr(cfg, "ieee80211w=1") != NULL);
    /* Empty SSID/PSK or tiny output buffer rejected cleanly. */
    assert(net_bridge_format_wpa_conf("", "supersecret123", cfg, sizeof(cfg)) == 0u);
    assert(net_bridge_format_wpa_conf("HEMMET_AJ", "", cfg, sizeof(cfg)) == 0u);
    assert(net_bridge_format_wpa_conf("HEMMET_AJ", "supersecret123", cfg, 16u) == 0u);

    /* 2. wpa_supplicant log parser: handshaking vs connected vs wrong key vs reconnect. */
    char err[64];
    assert(net_bridge_parse_wpa_log_status("wlan0: Trying to associate with SSID 'HEMMET_AJ'\n",
                                           err, sizeof(err)) == 0);
    assert(net_bridge_parse_wpa_log_status(
        "wlan0: Associated with dc:08:da:c9:83:30\n"
        "wlan0: CTRL-EVENT-CONNECTED - Connection to dc:08:da:c9:83:30 completed\n",
        err, sizeof(err)) == 1);
    assert(net_bridge_parse_wpa_log_status(
        "wlan0: WPA: 4-Way Handshake failed - pre-shared key may be incorrect\n"
        "wlan0: CTRL-EVENT-SSID-TEMP-DISABLED reason=WRONG_KEY\n",
        err, sizeof(err)) == -1);
    assert(strcmp(err, "wrong_passphrase") == 0);
    assert(net_bridge_parse_wpa_log_status(
        "wlan0: CTRL-EVENT-AUTH-REJECT bssid=dc:08:da:c9:83:30 status_code=1\n",
        err, sizeof(err)) == -1);
    assert(strcmp(err, "auth_rejected") == 0);
    /* Disconnect after earlier connect returns 0 (no longer connected). */
    assert(net_bridge_parse_wpa_log_status(
        "wlan0: CTRL-EVENT-CONNECTED\nwlan0: CTRL-EVENT-DISCONNECTED reason=3\n",
        err, sizeof(err)) == 0);

    /* 3. Strict operstate check: "dormant" (carrier=1 pre-4-way) MUST return false; only "up" is true. */
    char tmpl[] = "/tmp/rustic-dd-oper-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    char if_dir[PATH_MAX];
    char oper_path[PATH_MAX];
    (void)snprintf(if_dir, sizeof(if_dir), "%s/class/net/wlan0", root);
    mkdir_p(if_dir);
    (void)snprintf(oper_path, sizeof(oper_path), "%s/class/net/wlan0/operstate", root);
    write_file_str(oper_path, "dormant\n");
    assert(!net_bridge_operstate_is_up(root, "wlan0"));
    write_file_str(oper_path, "down\n");
    assert(!net_bridge_operstate_is_up(root, "wlan0"));
    write_file_str(oper_path, "up\n");
    assert(net_bridge_operstate_is_up(root, "wlan0"));
    assert(!net_bridge_operstate_is_up(root, "wlan1"));

    (void)unlink(oper_path);
    (void)rmdir(if_dir);
    char d1[PATH_MAX], d2[PATH_MAX];
    (void)snprintf(d1, sizeof(d1), "%s/class/net", root);
    (void)snprintf(d2, sizeof(d2), "%s/class", root);
    (void)rmdir(d1);
    (void)rmdir(d2);
    (void)rmdir(root);
}

static void test_if_flags_no_wireless_promisc_and_rx_filter(void) {
    /* 1. Wireless MUST clear IFF_PROMISC and set IFF_UP; wired sets IFF_UP | IFF_PROMISC. */
    unsigned short w_flags = net_bridge_compute_if_flags((unsigned short)IFF_PROMISC, true);
    assert((w_flags & IFF_UP) != 0u);
    assert((w_flags & IFF_PROMISC) == 0u);

    unsigned short e_flags = net_bridge_compute_if_flags(0u, false);
    assert((e_flags & IFF_UP) != 0u);
    assert((e_flags & IFF_PROMISC) != 0u);

    /* 2. NIC RX filter drops PACKET_OTHERHOST, PACKET_OUTGOING, < 14 B, and > 1514 B (VLAN/GRO). */
    assert(!net_bridge_should_accept_nic_rx(PACKET_OTHERHOST, 64u));
    assert(!net_bridge_should_accept_nic_rx(PACKET_OUTGOING, 64u));
    assert(!net_bridge_should_accept_nic_rx(PACKET_HOST, 13u));
    assert(!net_bridge_should_accept_nic_rx(PACKET_HOST, 1515u));
    assert(!net_bridge_should_accept_nic_rx(PACKET_HOST, 1518u));
    assert(!net_bridge_should_accept_nic_rx(PACKET_BROADCAST, 1600u));
    assert(net_bridge_should_accept_nic_rx(PACKET_HOST, 14u));
    assert(net_bridge_should_accept_nic_rx(PACKET_HOST, 1514u));
    assert(net_bridge_should_accept_nic_rx(PACKET_BROADCAST, 342u));
    assert(net_bridge_should_accept_nic_rx(PACKET_MULTICAST, 128u));

    /* 3. Dynamic guest MAC learning overrides pre-seeded virtio_if MAC. */
    net_bridge_t net;
    net_bridge_init(&net, NULL, false);
    assert(net.has_guest_mac && !net.guest_mac_learned);
    uint8_t bad_mcast[6] = { 0x01u, 0x00u, 0x5Eu, 0x00u, 0x00u, 0x01u };
    uint8_t bad_zero[6]  = { 0u, 0u, 0u, 0u, 0u, 0u };
    assert(!net_bridge_learn_guest_mac(&net, bad_mcast));
    assert(!net_bridge_learn_guest_mac(&net, bad_zero));
    uint8_t real_guest[6] = { 0x52u, 0x54u, 0x00u, 0x12u, 0x34u, 0x56u };
    assert(net_bridge_learn_guest_mac(&net, real_guest));
    assert(net.guest_mac_learned && memcmp(net.guest_mac_bytes, real_guest, 6u) == 0);
    assert(!net_bridge_learn_guest_mac(&net, real_guest)); /* idempotent */

    /* 4. DHCP frame inspector recognizes DISCOVER/OFFER/ACK/NAK + xid + yiaddr. */
    uint8_t dhcp[14u + 20u + 8u + 256u];
    memset(dhcp, 0, sizeof(dhcp));
    dhcp[12] = 0x08u; dhcp[13] = 0x00u;
    uint8_t *ip = dhcp + 14u;
    ip[0] = 0x45u;
    ip[9] = 17u;
    uint8_t *udp = ip + 20u;
    udp[0] = 0u; udp[1] = 67u;
    udp[2] = 0u; udp[3] = 68u;
    uint16_t ulen = (uint16_t)(8u + 256u);
    udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFu);
    uint8_t *bootp = udp + 8u;
    bootp[0] = 2u;
    bootp[4] = 0xDEu; bootp[5] = 0xADu; bootp[6] = 0xBEu; bootp[7] = 0xEFu;
    bootp[16] = 192u; bootp[17] = 168u; bootp[18] = 1u; bootp[19] = 42u;
    bootp[236] = 0x63u; bootp[237] = 0x82u; bootp[238] = 0x53u; bootp[239] = 0x63u;
    bootp[240] = 53u; bootp[241] = 1u; bootp[242] = 2u; /* OFFER */
    bootp[243] = 255u;

    uint8_t mtype = 0u;
    uint32_t xid = 0u;
    uint8_t yiaddr[4] = { 0u, 0u, 0u, 0u };
    assert(net_bridge_inspect_dhcp(dhcp, sizeof(dhcp), &mtype, &xid, yiaddr));
    assert(mtype == 2u && xid == 0xDEADBEEFu);
    assert(yiaddr[0] == 192u && yiaddr[1] == 168u && yiaddr[2] == 1u && yiaddr[3] == 42u);
}

static void test_wpa_conf_escaping_ctrl_interface_and_bgscan(void) {
    char cfg[768];
    size_t n = net_bridge_format_wpa_conf("Cafe \"5G\"\\Net", "p@ss\"word\\123!", cfg, sizeof(cfg));
    assert(n > 0u);
    assert(strstr(cfg, "sae_pwe=2\n") == cfg);
    assert(strstr(cfg, "ctrl_interface=/run/wpa_supplicant\n") != NULL);
    assert(strstr(cfg, "ssid=\"Cafe \\\"5G\\\"\\\\Net\"") != NULL);
    assert(strstr(cfg, "psk=\"p@ss\\\"word\\\\123!\"") != NULL);
    assert(strstr(cfg, "bgscan=\"\"") != NULL);
    /* Control chars (< 0x20 or >= 0x7F) are still rejected. */
    assert(net_bridge_format_wpa_conf("Bad\nSSID", "validpass1", cfg, sizeof(cfg)) == 0u);
    assert(net_bridge_format_wpa_conf("GoodSSID", "bad\tpass", cfg, sizeof(cfg)) == 0u);
    assert(net_bridge_format_wpa_conf("GoodSSID", "bad\x7fpass", cfg, sizeof(cfg)) == 0u);
}

static void test_async_scan_fsm_coalesce_dump_and_retry(void) {
    char tmpl[] = "/tmp/rustic-dd-scan-fsm-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    /* Fake `iw` script: `scan` prints nothing, `scan dump` prints 2 BSSes. */
    char iw_script[PATH_MAX];
    (void)snprintf(iw_script, sizeof(iw_script), "%s/fake_iw.sh", dir);
    write_file_str(iw_script,
        "#!/bin/sh\n"
        "if [ \"$4\" = \"dump\" ]; then\n"
        "  printf 'BSS aa:bb:cc:dd:ee:01(on wlan0)\\n\\tfreq: 5180\\n\\tsignal: -48.00 dBm\\n\\tSSID: Home5G\\n\\tRSN:\\t* SAE\\n'\n"
        "fi\n");
    assert(chmod(iw_script, 0755) == 0);

    net_bridge_t net;
    net_bridge_init(&net, NULL, false);
    net.has_nic = true;
    net.nic_is_wireless = true;
    memcpy(net.nic_if, "wlan0", 6u);
    net.iw_path_override = iw_script;

    uint64_t t0 = net_bridge_monotonic_ms();
    net_bridge_scan_start_dd(&net, 10u, t0);
    assert(net.scan_state == SCAN_ACTIVE);
    /* Second concurrent request coalesces without restarting. */
    net_bridge_scan_start_dd(&net, 11u, t0 + 1u);
    assert(net.scan_pending_seq_count == 2u);

    char out[1024];
    size_t out_len = 0u;
    uint32_t seqs[8];
    size_t seq_cnt = 0u;
    bool got = false;
    for (int i = 0; i < 100; i++) {
        net_bridge_tick(&net, NULL, net_bridge_monotonic_ms());
        if (net_bridge_take_scan_result(&net, out, sizeof(out), &out_len, seqs, 8u, &seq_cnt)) {
            got = true;
            break;
        }
        usleep(10000);
    }
    assert(got);
    assert(net.scan_state == SCAN_IDLE);
    assert(seq_cnt == 2u && seqs[0] == 10u && seqs[1] == 11u);
    assert(strstr(out, "Home5G\taa:bb:cc:dd:ee:01\t36\t-48\tWPA3\n") != NULL);

    /* Test 2: empty scan enters SCAN_RETRY_WAIT then retries after 600ms. */
    char iw_empty[256];
    char flag_file[256];
    (void)snprintf(iw_empty, sizeof(iw_empty), "%.200s/fake_iw_retry.sh", dir);
    (void)snprintf(flag_file, sizeof(flag_file), "%.200s/tried", dir);
    char script_buf[1024];
    (void)snprintf(script_buf, sizeof(script_buf),
        "#!/bin/sh\n"
        "if [ -f '%s' ]; then\n"
        "  printf 'BSS 11:22:33:44:55:66(on wlan0)\\n\\tfreq: 2437\\n\\tsignal: -55 dBm\\n\\tSSID: RetryNet\\n'\n"
        "else\n"
        "  if [ \"$4\" = \"dump\" ]; then touch '%s'; fi\n"
        "fi\n", flag_file, flag_file);
    write_file_str(iw_empty, script_buf);
    assert(chmod(iw_empty, 0755) == 0);
    net.iw_path_override = iw_empty;

    uint64_t sim_now = net_bridge_monotonic_ms();
    net_bridge_scan_start_dd(&net, 20u, sim_now);
    bool saw_retry_wait = false;
    for (int i = 0; i < 100; i++) {
        net_bridge_tick(&net, NULL, sim_now);
        if (net.scan_state == SCAN_RETRY_WAIT) {
            saw_retry_wait = true;
            break;
        }
        usleep(10000);
    }
    assert(saw_retry_wait);
    /* Advance simulated monotonic clock past 600ms retry timer. */
    sim_now += NET_SCAN_RETRY_DELAY_MS + 10u;
    got = false;
    for (int i = 0; i < 100; i++) {
        net_bridge_tick(&net, NULL, sim_now);
        if (net_bridge_take_scan_result(&net, out, sizeof(out), &out_len, seqs, 8u, &seq_cnt)) {
            got = true;
            break;
        }
        usleep(10000);
    }
    assert(got && seq_cnt == 1u && seqs[0] == 20u);
    assert(strstr(out, "RetryNet\t11:22:33:44:55:66\t6\t-55\tOPEN\n") != NULL);

    net_bridge_close(&net);
    (void)unlink(iw_script);
    (void)unlink(iw_empty);
    (void)unlink(flag_file);
    (void)rmdir(dir);
}

static void test_async_connect_fsm_dual_wpa_reap_and_pipe_parsing(void) {
    char tmpl[] = "/tmp/rustic-dd-conn-fsm-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char sys_root[256];
    char if_dir[320];
    char oper_path[384];
    char wpa_conf[256];
    (void)snprintf(sys_root, sizeof(sys_root), "%.200s/sys", dir);
    (void)snprintf(if_dir, sizeof(if_dir), "%s/class/net/wlan0", sys_root);
    mkdir_p(if_dir);
    (void)snprintf(oper_path, sizeof(oper_path), "%s/operstate", if_dir);
    (void)snprintf(wpa_conf, sizeof(wpa_conf), "%.200s/wpa.conf", dir);
    write_file_str(oper_path, "dormant\n");

    /* 1. Fake wpa_supplicant emitting WRONG_KEY on pipe -> instant failure + clean reap. */
    char wpa_bad[256];
    (void)snprintf(wpa_bad, sizeof(wpa_bad), "%.200s/wpa_bad.sh", dir);
    write_file_str(wpa_bad,
        "#!/bin/sh\n"
        "echo 'wlan0: CTRL-EVENT-SSID-TEMP-DISABLED reason=WRONG_KEY'\n"
        "sleep 5\n");
    assert(chmod(wpa_bad, 0755) == 0);

    net_bridge_t net;
    net_bridge_init(&net, NULL, false);
    net.has_nic = true;
    net.nic_is_wireless = true;
    memcpy(net.nic_if, "wlan0", 6u);
    net.sys_root_override = sys_root;
    net.wpa_path_override = wpa_bad;
    net.wpa_conf_path_override = wpa_conf;

    uint64_t t = net_bridge_monotonic_ms();
    net_bridge_connect_start_dd(&net, 31u, "HomeNet", "wrongpass", t);
    assert(net.wifi_state == WIFI_CONNECTING_WPA);
    assert(net.wpa_log_fd >= 0);

    net_connect_result_t res;
    bool got_res = false;
    for (int i = 0; i < 100; i++) {
        net_bridge_tick(&net, NULL, net_bridge_monotonic_ms());
        if (!got_res && net_bridge_take_connect_result(&net, &res)) {
            got_res = true;
        }
        if (got_res && net.wifi_state == WIFI_IDLE) {
            break;
        }
        usleep(10000);
    }
    assert(got_res && res.dd_seq == 31u && res.status == 0u);
    assert(strstr(res.detail, "wrong_passphrase") != NULL);
    assert(net.wifi_state == WIFI_IDLE && net.wpa_pid < 0 && net.stopping_pid < 0);

    /* 2. Dual-WPA race test: first wpa_supplicant traps SIGTERM; reconnect MUST wait in
     *    WIFI_STOPPING until old PID is killed (SIGKILL at 1.5s) BEFORE launching new PID. */
    char wpa_stubborn[256];
    char pid_log[256];
    (void)snprintf(wpa_stubborn, sizeof(wpa_stubborn), "%.200s/wpa_stubborn.sh", dir);
    (void)snprintf(pid_log, sizeof(pid_log), "%.200s/started.pid", dir);
    char sbuf[512];
    (void)snprintf(sbuf, sizeof(sbuf),
        "#!/bin/sh\n"
        "trap '' TERM\n"
        "echo $$ >> '%s'\n"
        "echo 'wlan0: CTRL-EVENT-CONNECTED'\n"
        "sleep 10\n", pid_log);
    write_file_str(wpa_stubborn, sbuf);
    assert(chmod(wpa_stubborn, 0755) == 0);
    net.wpa_path_override = wpa_stubborn;

    /* Connect #1 succeeds when operstate transitions to "up". */
    uint64_t sim = net_bridge_monotonic_ms();
    net_bridge_connect_start_dd(&net, 41u, "NetOne", "passone123", sim);
    assert(net.wifi_state == WIFI_CONNECTING_WPA);
    pid_t first_pid = net.wpa_pid;
    assert(first_pid > 0);
    write_file_str(oper_path, "up\n");
    net_bridge_tick(&net, NULL, sim + 100u);
    assert(net.wifi_state == WIFI_UP && net.connected && net.wpa_link_up);
    assert(net_bridge_take_connect_result(&net, &res) && res.dd_seq == 41u && res.status == 1u);
    assert(net_bridge_take_status_changed(&net));

    /* Connect #2 MUST enter WIFI_STOPPING and NOT launch second wpa_supplicant yet! */
    write_file_str(oper_path, "dormant\n");
    net_bridge_connect_start_dd(&net, 42u, "NetTwo", "passtwo123", sim + 200u);
    assert(net.wifi_state == WIFI_STOPPING);
    assert(net.stopping_pid == first_pid);
    assert(net.wpa_pid < 0); /* Second wpa NOT spawned while first still alive! */

    /* Before 1.5s deadline: still stopping (first_pid ignored SIGTERM). */
    net_bridge_tick(&net, NULL, sim + 1000u);
    assert(net.wifi_state == WIFI_STOPPING && net.wpa_pid < 0);

    /* At 1.5s deadline: sends SIGKILL; on next tick old process is reaped and #2 launches! */
    net_bridge_tick(&net, NULL, sim + 200u + NET_WIFI_STOP_TIMEOUT_MS + 10u);
    assert(net.stop_sigkill_sent || net.wifi_state == WIFI_CONNECTING_WPA);
    for (int i = 0; i < 100 && net.wifi_state == WIFI_STOPPING; i++) {
        net_bridge_tick(&net, NULL, sim + 200u + NET_WIFI_STOP_TIMEOUT_MS + 50u);
        usleep(10000);
    }
    assert(net.wifi_state == WIFI_CONNECTING_WPA && net.wpa_pid > 0 && net.wpa_pid != first_pid);
    write_file_str(oper_path, "up\n");
    net_bridge_tick(&net, NULL, sim + 2000u);
    assert(net.wifi_state == WIFI_UP && strcmp(net.connected_ssid, "NetTwo") == 0);
    assert(net_bridge_take_connect_result(&net, &res) && res.dd_seq == 42u && res.status == 1u);
    (void)net_bridge_take_status_changed(&net);

    /* 3. Unsolicited LINK-DOWN -> LINK-UP -> WPA-EXIT transitions emit status_changed. */
    write_file_str(oper_path, "dormant\n");
    net_bridge_tick(&net, NULL, sim + 2100u);
    assert(!net.wpa_link_up && net_bridge_take_status_changed(&net));
    char st_buf[256];
    sys_paths_t mock_paths = { sys_root, NULL, NULL, NULL };
    assert(net_bridge_status(&net, &mock_paths, st_buf, sizeof(st_buf)) > 0u);
    assert(strstr(st_buf, "connected=0\n") == st_buf);

    write_file_str(oper_path, "up\n");
    net_bridge_tick(&net, NULL, sim + 2200u);
    assert(net.wpa_link_up && net_bridge_take_status_changed(&net));
    assert(net_bridge_status(&net, &mock_paths, st_buf, sizeof(st_buf)) > 0u);
    assert(strstr(st_buf, "connected=1\nssid=NetTwo\n") == st_buf);

    (void)kill(net.wpa_pid, SIGKILL);
    for (int i = 0; i < 100 && net.wifi_state == WIFI_UP; i++) {
        net_bridge_tick(&net, NULL, sim + 2300u);
        usleep(10000);
    }
    assert(net.wifi_state == WIFI_IDLE && !net.connected && net_bridge_take_status_changed(&net));

    net_bridge_close(&net);
    char rm_cmd[PATH_MAX + 16];
    (void)snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", dir);
    assert(system(rm_cmd) == 0);
}

static void test_bt_bridge_async_refresh_rfkill_and_bdaddr(void) {
    char tmpl[] = "/tmp/rustic-dd-bt-async-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char sys_root[256];
    char rfkill_dir[320];
    char rfkill_soft[384];
    (void)snprintf(sys_root, sizeof(sys_root), "%.200s/sys", root);
    (void)snprintf(rfkill_dir, sizeof(rfkill_dir), "%s/class/rfkill/rfkill0", sys_root);
    mkdir_p(rfkill_dir);
    (void)snprintf(rfkill_soft, sizeof(rfkill_soft), "%s/soft", rfkill_dir);
    write_file_str(rfkill_soft, "1\n");

    sys_paths_t paths = { sys_root, NULL, NULL, NULL };

    /* 1. Initial init with no hci0 yet stays honestly unready. */
    bt_bridge_t bt;
    bt_bridge_init(&bt, &paths, false);
    assert(!bt.has_bt);
    assert(bt.hci_fd < 0);
    assert(strcmp(bt.addr, "00:00:00:00:00:00") == 0);
    assert(!bt_bridge_refresh(&bt, &paths, false));

    /* 2. unblock_bt_rfkill writes "0\n" to soft rfkill switches. */
    unblock_bt_rfkill(&paths);
    int fd = open(rfkill_soft, O_RDONLY);
    assert(fd >= 0);
    char rbuf[16];
    ssize_t nr = read(fd, rbuf, sizeof(rbuf) - 1u);
    close(fd);
    assert(nr >= 1);
    rbuf[nr] = '\0';
    assert(rbuf[0] == '0');

    /* 3. Simulate async USB btusb + firmware load creating /sys/class/bluetooth/hci0/address. */
    char hci_dir[320];
    char addr_file[384];
    (void)snprintf(hci_dir, sizeof(hci_dir), "%s/class/bluetooth/hci0", sys_root);
    mkdir_p(hci_dir);
    (void)snprintf(addr_file, sizeof(addr_file), "%s/address", hci_dir);
    write_file_str(addr_file, "aa:bb:cc:dd:ee:ff\n");

    assert(bt_bridge_refresh(&bt, &paths, false));
    assert(bt.has_bt);
    assert(bt.dev_id == 0u);
    assert(strcmp(bt.hci_name, "hci0") == 0);
    assert(strcmp(bt.addr, "AA:BB:CC:DD:EE:FF") == 0);

    /* Subsequent refresh is idempotent (no duplicate transition). */
    assert(!bt_bridge_refresh(&bt, &paths, false));

    /* 4. Format H4 HCI_Read_BD_ADDR Command Complete event (LSB-first BD_ADDR). */
    uint8_t evt[13];
    assert(bt_bridge_format_bdaddr_event(&bt, evt));
    assert(evt[0] == 0x04u && evt[1] == 0x0Eu && evt[2] == 0x0Au);
    assert(evt[4] == 0x09u && evt[5] == 0x10u && evt[6] == 0x00u);
    assert(evt[7] == 0xFFu && evt[8] == 0xEEu && evt[9] == 0xDDu &&
           evt[10] == 0xCCu && evt[11] == 0xBBu && evt[12] == 0xAAu);

    bt_bridge_close(&bt);
    char rm_cmd[PATH_MAX + 16];
    (void)snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", root);
    assert(system(rm_cmd) == 0);
}

static void test_bt_mgmt_and_ext_adv_discovery_and_audio_refresh(void) {
    /* 1. MGMT_EV_DEVICE_FOUND (Audio headset) + Extended LE Adv Report (HID mouse) + async scan */
    bt_bridge_t bt;
    memset(&bt, 0, sizeof(bt));
    bt.has_bt = true;
    bt.dev_id = 0u;
    bt.hci_fd = -1;
    bt.mgmt_fd = -1;

    /* Unnamed LE device first (should sort after named devices). */
    uint8_t mgmt_unnamed[6 + 14] = {
        0x12u, 0x00u, /* MGMT_EV_DEVICE_FOUND */
        0x00u, 0x00u, /* index 0 */
        14u,   0x00u, /* param_len = 14 */
        0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, /* bdaddr LE -> 66:55:44:33:22:11 */
        0x01u,        /* LE Public */
        (uint8_t)-72, /* rssi */
        0, 0, 0, 0,   /* flags */
        0, 0          /* eir_len = 0 */
    };
    bt_bridge_parse_mgmt_event(&bt, mgmt_unnamed, sizeof(mgmt_unnamed), 100u);

    /* Named Audio headset via MGMT_EV_DEVICE_FOUND (EIR: Complete Name "Sony XM5" + 16-bit UUID 0x110B) */
    const uint8_t eir[] = {
        9u, 0x09u, 'S','o','n','y',' ','X','M','5',
        3u, 0x03u, 0x0Bu, 0x11u /* Audio Sink 0x110B */
    };
    uint8_t mgmt_audio[6 + 14 + sizeof(eir)];
    memset(mgmt_audio, 0, sizeof(mgmt_audio));
    mgmt_audio[0] = 0x12u; mgmt_audio[1] = 0x00u;
    mgmt_audio[2] = 0x00u; mgmt_audio[3] = 0x00u;
    uint16_t plen = (uint16_t)(14u + sizeof(eir));
    mgmt_audio[4] = (uint8_t)(plen & 0xFFu);
    mgmt_audio[5] = (uint8_t)(plen >> 8u);
    mgmt_audio[6] = 0xAAu; mgmt_audio[7] = 0xBBu; mgmt_audio[8] = 0xCCu;
    mgmt_audio[9] = 0xDDu; mgmt_audio[10] = 0xEEu; mgmt_audio[11] = 0xFFu;
    mgmt_audio[12] = 0x00u; /* BR/EDR */
    mgmt_audio[13] = (uint8_t)-48;
    mgmt_audio[18] = (uint8_t)sizeof(eir);
    memcpy(mgmt_audio + 20u, eir, sizeof(eir));
    bt_bridge_parse_mgmt_event(&bt, mgmt_audio, sizeof(mgmt_audio), 110u);

    /* LE Extended Advertising Report (subevent 0x0D) for a BLE HID mouse */
    const uint8_t ext_ad[] = {
        9u, 0x09u, 'M','X',' ','M','a','s','t','e',
        3u, 0x03u, 0x12u, 0x18u /* HID over GATT 0x1812 */
    };
    uint8_t ext_pkt[5 + 24 + sizeof(ext_ad)];
    memset(ext_pkt, 0, sizeof(ext_pkt));
    ext_pkt[0] = 0x04u;
    ext_pkt[1] = 0x3Eu;
    ext_pkt[2] = (uint8_t)(2u + 24u + sizeof(ext_ad));
    ext_pkt[3] = 0x0Du; /* LE Extended Advertising Report */
    ext_pkt[4] = 0x01u; /* num_reports = 1 */
    ext_pkt[5 + 2] = 0x01u; /* random addr */
    ext_pkt[5 + 3] = 0x01u; ext_pkt[5 + 4] = 0x02u; ext_pkt[5 + 5] = 0x03u;
    ext_pkt[5 + 6] = 0x04u; ext_pkt[5 + 7] = 0x05u; ext_pkt[5 + 8] = 0x06u;
    ext_pkt[5 + 13] = (uint8_t)-55;
    ext_pkt[5 + 23] = (uint8_t)sizeof(ext_ad);
    memcpy(ext_pkt + 5 + 24, ext_ad, sizeof(ext_ad));
    bt_bridge_parse_hci_event(&bt, ext_pkt, sizeof(ext_pkt));

    /* Trigger DD scan (instant completion in test mode with fds < 0) and verify 4-column output */
    bt_bridge_scan_start_dd(&bt, 77u, 200u);
    char out[1024];
    size_t out_len = 0u;
    uint32_t seqs[4];
    size_t seq_cnt = 0u;
    assert(bt_bridge_take_scan_result(&bt, out, sizeof(out), &out_len, seqs, 4u, &seq_cnt));
    assert(seq_cnt == 1u && seqs[0] == 77u);
    assert(out_len > 0u);
    assert(strstr(out, "FF:EE:DD:CC:BB:AA\tSony XM5\t-48\tAudio\n") != NULL);
    assert(strstr(out, "06:05:04:03:02:01\tMX Maste\t-55\tHID\n") != NULL);
    assert(strstr(out, "66:55:44:33:22:11\tBLE-Device\t-72\tLE-Peripheral\n") != NULL);
    /* Named devices must appear before generic BLE-Device */
    assert(strstr(out, "Sony XM5") < strstr(out, "BLE-Device"));

    /* 2. Audio late refresh + HDMI preference + DD_AUDIO_CAP_CMD_INFO */
    char tmpl[] = "/tmp/rustic-dd-aud-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    char p[PATH_MAX];
    (void)snprintf(p, sizeof(p), "%s/dev/snd", root); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/proc/asound", root); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/sys/class/sound", root); mkdir_p(p);
    (void)snprintf(p, sizeof(p), "%s/proc/asound/pcm", root);
    write_file_str(
        p,
        "00-00: HDA HDMI 0 : HDMI : playback 1\n"
        "00-01: SOF Speakers : Speakers : playback 1\n"
        "00-00: HDA Analog : Analog : capture 1\n"
        "00-06: SOF DMIC : DMIC : capture 1\n");

    char sys_d[PATH_MAX], proc_d[PATH_MAX], dev_d[PATH_MAX];
    (void)snprintf(sys_d, sizeof(sys_d), "%s/sys", root);
    (void)snprintf(proc_d, sizeof(proc_d), "%s/proc", root);
    (void)snprintf(dev_d, sizeof(dev_d), "%s/dev", root);
    sys_paths_t paths = { sys_d, proc_d, dev_d, NULL };

    audio_bridge_t aud;
    audio_bridge_init_with_file(&aud, &paths, NULL);
    assert(aud.playback_fd < 0 && !aud.hw_capture_present);

    /* Simulate async SOF driver creating PCM nodes after PID-1 startup */
    (void)snprintf(p, sizeof(p), "%s/dev/snd/pcmC0D0p", root); write_file_str(p, "");
    (void)snprintf(p, sizeof(p), "%s/dev/snd/pcmC0D1p", root); write_file_str(p, "");
    (void)snprintf(p, sizeof(p), "%s/dev/snd/pcmC0D0c", root); write_file_str(p, "");
    (void)snprintf(p, sizeof(p), "%s/dev/snd/pcmC0D6c", root); write_file_str(p, "");

    uint8_t info_req[4] = { (uint8_t)DD_AUDIO_CAP_CMD_INFO, 0u, 0u, 0u };
    uint8_t resp[32];
    size_t rlen = audio_bridge_handle_capture(&aud, info_req, sizeof(info_req), resp, sizeof(resp));
    assert(rlen == DD_AUDIO_CAP_RESP_HDR);
    assert(resp[0] == DD_AUDIO_STATUS_OK);
    assert((resp[1] & DD_AUDIO_CAP_FLAG_HW_PRESENT) != 0u);
    assert(strstr(aud.playback_dev, "pcmC0D1p") != NULL); /* skipped HDMI pcmC0D0p! */
    assert(strstr(aud.capture_dev, "pcmC0D6c") != NULL);  /* preferred SOF DMIC over HDA Analog! */

    char ready_log[512];
    assert(audio_bridge_format_ready_log(&aud, ready_log, sizeof(ready_log)) > 0u);
    assert(strstr(ready_log, "RUSTIC-DD:AUDIO-READY") != NULL);
    assert(strstr(ready_log, "SOF DMIC") != NULL);

    /* Non-loopback START emits a structured diag_line drained once via audio_bridge_take_diag_log */
    uint8_t start_req[4] = { (uint8_t)DD_AUDIO_CAP_CMD_START, 0u, 0u, 0u };
    rlen = audio_bridge_handle_capture(&aud, start_req, sizeof(start_req), resp, sizeof(resp));
    assert(rlen == DD_AUDIO_CAP_RESP_HDR && resp[0] == DD_AUDIO_STATUS_OK);
    char diag[512];
    assert(audio_bridge_take_diag_log(&aud, diag, sizeof(diag)) > 0u);
    assert(strstr(diag, "RUSTIC-DD:AUDIO-CAP-START") != NULL);
    assert(audio_bridge_take_diag_log(&aud, diag, sizeof(diag)) == 0u);

    audio_bridge_close(&aud);
    char rm_cmd[PATH_MAX + 16];
    (void)snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", root);
    assert(system(rm_cmd) == 0);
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
    RUN_TEST(test_l2_wifi_mac_nat_arp_dhcp_and_eapol);
    RUN_TEST(test_wpa3_conf_operstate_and_log_parser);
    RUN_TEST(test_iw_scan_parser);
    RUN_TEST(test_blk_bridge_rw_flush_discard_and_bounds);
    RUN_TEST(test_audio_bridge_pcm_volume_and_loopback_capture);
    RUN_TEST(test_input_bridge_evdev_packing_and_queue);

    RUN_EXTRA_TEST(test_if_flags_no_wireless_promisc_and_rx_filter);
    RUN_EXTRA_TEST(test_wpa_conf_escaping_ctrl_interface_and_bgscan);
    RUN_EXTRA_TEST(test_async_scan_fsm_coalesce_dump_and_retry);
    RUN_EXTRA_TEST(test_async_connect_fsm_dual_wpa_reap_and_pipe_parsing);
    RUN_EXTRA_TEST(test_bt_bridge_async_refresh_rfkill_and_bdaddr);
    RUN_EXTRA_TEST(test_bt_mgmt_and_ext_adv_discovery_and_audio_refresh);

    printf("ALL %d C AGENT UNIT TESTS PASSED (+%d Phase-1 async/hardening tests)\n",
           g_tests_run, g_extra_tests_run);
    return 0;
}
