/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Linux App-Domain PID-1 `/init` Daemon (`rustic-app-agent`).
 *
 * PID-1 Guest Lifecycle:
 *   1. Mount `/proc`, `/sys`, `/dev`, `/tmp`, `/run` and `virtiofs` tag
 *      `"rustic_home"` at `/home`.
 *   2. Connect `AF_VSOCK` to Host CID 2, port `5100` (`VSOCK_PORT_APP_CTRL`).
 *   3. Scan `.desktop` catalogs and emit `APP-CTRL v1` `APP_OP_READY`.
 *   4. Run `poll()` loop serving `APP_OP_HELLO`, `LIST_APPS`, `LAUNCH`,
 *      `LIST_PROCS`, `KILL`, `CLIPBOARD_SYNC`, `PING`, and `SHUTDOWN_REQ`.
 *
 * Non-PID-1 Host Test Mode:
 *   Accepts `--socket <unix_path>`, `--sysroot <dir>`, `--home <dir>`,
 *   `--distro <name>` for deterministic offline E2E verification without root
 *   or `sync()`.
 */
#include "protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <unistd.h>

#define APP_TX_CAP 262144u

typedef struct tx_ring {
    uint8_t buf[APP_TX_CAP];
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

static void copy_cstr(char *dst, size_t cap, const char *src) {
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

static void tx_ring_push(tx_ring_t *r, const uint8_t *data, size_t len) {
    if (!r || !data || len == 0u || len > APP_TX_CAP - r->len) {
        return;
    }
    size_t tail = (r->head + r->len) & (APP_TX_CAP - 1u);
    size_t first = APP_TX_CAP - tail;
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
        size_t chunk = APP_TX_CAP - r->head;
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
        r->head = (r->head + (size_t)w) & (APP_TX_CAP - 1u);
        r->len -= (size_t)w;
    }
    return 0;
}

static void send_app_frame(tx_ring_t *tx,
                           int fd,
                           uint16_t opcode,
                           uint32_t seq,
                           const uint8_t *payload,
                           uint32_t payload_len) {
    static uint8_t wire[APP_CTRL_MAX_FRAME];
    size_t wire_len = 0u;
    if (payload_len > APP_CTRL_MAX_PAYLOAD) {
        payload_len = APP_CTRL_MAX_PAYLOAD;
    }
    if (app_ctrl_encode(opcode, seq, payload, payload_len, wire, sizeof(wire), &wire_len) == APP_OK) {
        tx_ring_push(tx, wire, wire_len);
        (void)tx_ring_flush(tx, fd);
    }
}

static bool mount_pid1_filesystems(void) {
    (void)mkdir("/proc", 0755);
    (void)mkdir("/sys", 0755);
    (void)mkdir("/dev", 0755);
    (void)mkdir("/tmp", 01777);
    (void)mkdir("/run", 0755);
    (void)mkdir("/home", 0755);
    (void)mkdir("/var", 0755);
    (void)mkdir("/var/apps", 0755);
    (void)mkdir("/var/apps/wine", 0700);
    (void)mkdir("/var/apps/mac", 0700);
    (void)mkdir("/var/apps/android", 0700);
    (void)mkdir("/var/apps/ios", 0700);

    (void)mount("proc", "/proc", "proc", 0, NULL);
    (void)mount("sysfs", "/sys", "sysfs", 0, NULL);
    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    (void)mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
    (void)mount("tmpfs", "/run", "tmpfs", 0, NULL);
    (void)mkdir("/dev/binderfs", 0755);
    (void)mount("binder", "/dev/binderfs", "binder", 0, NULL);

    return mount("rustic_home", "/home", "virtiofs", 0, NULL) == 0;
}

static void read_kernel_version(const char *sysroot, char *out, size_t cap) {
    const bool is_root = (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0);
    char path[PATH_MAX];
    int n = is_root
                ? snprintf(path, sizeof(path), "/proc/sys/kernel/osrelease")
                : snprintf(path, sizeof(path), "%s/proc/sys/kernel/osrelease", sysroot);
    if (n > 0 && (size_t)n < sizeof(path)) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t nr = read(fd, out, cap - 1u);
            close(fd);
            if (nr > 0) {
                out[nr] = '\0';
                while (nr > 0 && (out[nr - 1] == '\n' || out[nr - 1] == '\r')) {
                    out[--nr] = '\0';
                }
                if (out[0] != '\0') {
                    return;
                }
            }
        }
    }
    struct utsname u;
    if (uname(&u) == 0) {
        copy_cstr(out, cap, u.release);
    } else {
        copy_cstr(out, cap, "unknown");
    }
}

static void detect_distro(const char *sysroot, const char *override, char *out, size_t cap) {
    if (override && override[0] != '\0') {
        copy_cstr(out, cap, override);
        return;
    }
    const bool is_root = (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0);
    char path[PATH_MAX];
    int n = is_root
                ? snprintf(path, sizeof(path), "/etc/os-release")
                : snprintf(path, sizeof(path), "%s/etc/os-release", sysroot);
    if (n > 0 && (size_t)n < sizeof(path)) {
        FILE *fp = fopen(path, "re");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (strncmp(line, "ID=", 3u) == 0) {
                    char *v = line + 3;
                    size_t len = strlen(v);
                    while (len > 0u && (v[len - 1u] == '\n' || v[len - 1u] == '\r' || v[len - 1u] == '"')) {
                        v[--len] = '\0';
                    }
                    if (*v == '"') {
                        v++;
                    }
                    if (*v != '\0') {
                        copy_cstr(out, cap, v);
                        fclose(fp);
                        return;
                    }
                }
            }
            fclose(fp);
        }
    }
    copy_cstr(out, cap, "alpine");
}

static int connect_unix_socket(const char *sock_path) {
    if (!sock_path || sock_path[0] == '\0') {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    copy_cstr(addr.sun_path, sizeof(addr.sun_path), sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    return fd;
}

static int connect_vsock_host(uint32_t port) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = APP_VMADDR_CID_HOST;
    addr.svm_port = port;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    return fd;
}

static bool wayland_socket_exists(const char *sysroot) {
    const char *disp = getenv("WAYLAND_DISPLAY");
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (!disp || disp[0] == '\0') {
        disp = "wayland-rustic";
    }
    if (!xdg || xdg[0] == '\0') {
        xdg = "/run";
    }

    char path[PATH_MAX];
    struct stat st;
    if (disp[0] == '/') {
        if (stat(disp, &st) == 0 && S_ISSOCK(st.st_mode)) {
            return true;
        }
    } else {
        int n = snprintf(path, sizeof(path), "%s/%s", xdg, disp);
        if (n > 0 && (size_t)n < sizeof(path) &&
            stat(path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            return true;
        }
    }

    if (sysroot && sysroot[0] != '\0' && strcmp(sysroot, "/") != 0) {
        int n = snprintf(path, sizeof(path), "%s/run/wayland-rustic", sysroot);
        if (n > 0 && (size_t)n < sizeof(path) &&
            stat(path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            return true;
        }
    }
    return false;
}

static pid_t spawn_wayland_bridge_pid1(void) {
    const char *bridge_bin = "/usr/bin/rustic-wayland-bridge";
    if (access(bridge_bin, X_OK) != 0) {
        return 0;
    }
    pid_t pid = fork();
    if (pid < 0) {
        return 0;
    }
    if (pid == 0) {
        (void)setenv("XDG_RUNTIME_DIR", "/run", 1);
        (void)setenv("WAYLAND_DISPLAY", "wayland-rustic", 1);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execl(bridge_bin, "rustic-wayland-bridge", (char *)NULL);
        _exit(127);
    }
    /* Wait briefly for `/run/wayland-rustic` listener socket to come up. */
    for (int i = 0; i < 50; i++) {
        if (wayland_socket_exists("/")) {
            break;
        }
        struct pollfd dummy;
        (void)poll(&dummy, 0, 10);
    }
    return pid;
}

typedef struct app_agent_state {
    char sysroot[PATH_MAX];
    char home_dir[PATH_MAX];
    char distro[64];
    char kernel_ver[128];
    bool is_pid1;
    bool home_mounted;
    bool wayland_ready;
    pid_t wayland_bridge_pid;
    desktop_catalog_t catalog;
    wine_mgr_t wine;
    mac_mgr_t mac;
    android_mgr_t android;
    ios_mgr_t ios;
    proc_mgr_t procs;
    app_stream_t rx_stream;
    tx_ring_t tx;
    int ctrl_fd;
    uint32_t next_event_seq;
    char clipboard_mime[128];
    uint8_t clipboard_buf[APP_CTRL_MAX_PAYLOAD];
    size_t clipboard_len;
} app_agent_state_t;

static void send_ready_frame(app_agent_state_t *st, uint32_t seq) {
    desktop_scan_all(&st->catalog, st->sysroot, st->home_dir, NULL);
    wine_mgr_refresh(&st->wine);
    (void)wine_scan_desktop_apps(&st->wine, &st->catalog);
    mac_mgr_refresh(&st->mac);
    (void)mac_scan_desktop_apps(&st->mac, &st->catalog);
    android_mgr_refresh(&st->android);
    (void)android_scan_desktop_apps(&st->android, &st->catalog);
    ios_mgr_refresh(&st->ios);
    (void)ios_scan_desktop_apps(&st->ios, &st->catalog);

    wine_prefix_list_t wlist;
    (void)wine_prefix_list(&st->wine, &wlist);
    mac_prefix_list_t mlist;
    (void)mac_prefix_list(&st->mac, &mlist);
    android_profile_list_t alist;
    (void)android_profile_list(&st->android, &alist);
    ios_prefix_list_t ilist;
    (void)ios_prefix_list(&st->ios, &ilist);

    st->wayland_ready = wayland_socket_exists(st->sysroot);
    const bool wine_avail = st->catalog.wine_available || st->wine.info.available;
    char payload[2048];
    int n = snprintf(payload, sizeof(payload),
                     "kernel=%s\n"
                     "distro=%s\n"
                     "wayland=%d\n"
                     "firefox=%d\n"
                     "wine=%d\n"
                     "wine_runtime=%s\n"
                     "dxvk=%d\n"
                     "wine_prefixes=%zu\n"
                     "mac=%d\n"
                     "mac_runtime=%s\n"
                     "mac_gui=%d\n"
                     "mac_prefixes=%zu\n"
                     "android=%d\n"
                     "android_runtime=%s\n"
                     "android_abi=%s\n"
                     "android_binder=%d\n"
                     "android_profiles=%zu\n"
                     "ios=%d\n"
                     "ios_runtime=%s\n"
                     "ios_touchhle=%d\n"
                     "ios_sim_darling=%d\n"
                     "ios_prefixes=%zu\n"
                     "home_mounted=%d\n"
                     "app_count=%zu\n",
                     st->kernel_ver,
                     st->distro,
                     st->wayland_ready ? 1 : 0,
                     st->catalog.firefox_available ? 1 : 0,
                     wine_avail ? 1 : 0,
                     st->wine.info.runtime,
                     st->wine.info.dxvk_available ? 1 : 0,
                     wlist.count,
                     st->mac.info.available ? 1 : 0,
                     st->mac.info.runtime,
                     st->mac.info.gui_available ? 1 : 0,
                     mlist.count,
                     st->android.info.available ? 1 : 0,
                     st->android.info.runtime,
                     st->android.info.abi,
                     st->android.info.binder_available ? 1 : 0,
                     alist.count,
                     st->ios.info.available ? 1 : 0,
                     st->ios.info.runtime,
                     st->ios.info.touchhle_available ? 1 : 0,
                     st->ios.info.sim_darling_available ? 1 : 0,
                     ilist.count,
                     st->home_mounted ? 1 : 0,
                     st->catalog.count);
    if (n > 0 && (size_t)n < sizeof(payload)) {
        send_app_frame(&st->tx, st->ctrl_fd, APP_OP_READY, seq,
                       (const uint8_t *)payload, (uint32_t)n);
    }
}

static void handle_clipboard_sync(app_agent_state_t *st, const app_frame_t *f) {
    char dir[32] = "host_to_guest";
    char mime[128] = "text/plain;charset=utf-8";
    const char *raw = (const char *)f->payload;
    const size_t len = f->payload_len;

    const char *sep = NULL;
    for (size_t i = 0u; i + 1u < len; i++) {
        if (raw[i] == '\n' && raw[i + 1u] == '\n') {
            sep = raw + i;
            break;
        }
    }

    const size_t hdr_len = sep ? (size_t)(sep - raw) : len;
    const uint8_t *body = sep ? (const uint8_t *)(sep + 2) : NULL;
    const size_t body_len = sep ? (len - hdr_len - 2u) : 0u;

    size_t pos = 0u;
    while (pos < hdr_len) {
        size_t ls = pos;
        while (pos < hdr_len && raw[pos] != '\n') {
            pos++;
        }
        size_t ll = pos - ls;
        if (pos < hdr_len && raw[pos] == '\n') {
            pos++;
        }
        const char *line = raw + ls;
        const char *eq = memchr(line, '=', ll);
        if (!eq) {
            continue;
        }
        size_t kl = (size_t)(eq - line);
        size_t vl = ll - kl - 1u;
        char vb[128];
        if (vl >= sizeof(vb)) {
            vl = sizeof(vb) - 1u;
        }
        memcpy(vb, eq + 1, vl);
        vb[vl] = '\0';

        if (kl == 3u && memcmp(line, "dir", 3u) == 0) {
            if (strcmp(vb, "host_to_guest") == 0 || strcmp(vb, "guest_to_host") == 0) {
                copy_cstr(dir, sizeof(dir), vb);
            }
        } else if (kl == 4u && memcmp(line, "mime", 4u) == 0 && vb[0] != '\0') {
            copy_cstr(mime, sizeof(mime), vb);
        }
    }

    if (body != NULL && (body_len > 0u || strcmp(dir, "host_to_guest") == 0)) {
        copy_cstr(st->clipboard_mime, sizeof(st->clipboard_mime), mime);
        size_t cap_body = sizeof(st->clipboard_buf);
        size_t take = body_len < cap_body ? body_len : cap_body;
        if (take > 0u) {
            memcpy(st->clipboard_buf, body, take);
        }
        st->clipboard_len = take;
    }

    static uint8_t resp[APP_CTRL_MAX_PAYLOAD];
    const char *out_mime = st->clipboard_mime[0] != '\0'
                               ? st->clipboard_mime
                               : "text/plain;charset=utf-8";
    int hlen = snprintf((char *)resp, sizeof(resp), "dir=%s\nmime=%s\n\n", dir, out_mime);
    if (hlen <= 0 || (size_t)hlen >= sizeof(resp)) {
        return;
    }
    size_t max_body = sizeof(resp) - (size_t)hlen;
    size_t out_body = st->clipboard_len < max_body ? st->clipboard_len : max_body;
    if (out_body > 0u) {
        memcpy(resp + hlen, st->clipboard_buf, out_body);
    }
    send_app_frame(&st->tx, st->ctrl_fd, APP_OP_CLIPBOARD_SYNC, f->seq,
                   resp, (uint32_t)((size_t)hlen + out_body));
}

static void parse_kill_req(const char *payload, size_t len, pid_t *out_pid, int *out_sig) {
    *out_pid = 0;
    *out_sig = SIGTERM;
    size_t pos = 0u;
    while (pos < len) {
        size_t ls = pos;
        while (pos < len && payload[pos] != '\n') {
            pos++;
        }
        size_t ll = pos - ls;
        if (pos < len && payload[pos] == '\n') {
            pos++;
        }
        const char *line = payload + ls;
        const char *eq = memchr(line, '=', ll);
        if (!eq) {
            continue;
        }
        size_t kl = (size_t)(eq - line);
        size_t vl = ll - kl - 1u;
        char vb[64];
        if (vl >= sizeof(vb)) {
            vl = sizeof(vb) - 1u;
        }
        memcpy(vb, eq + 1, vl);
        vb[vl] = '\0';

        if (kl == 3u && memcmp(line, "pid", 3u) == 0) {
            long v = strtol(vb, NULL, 10);
            if (v > 0 && v <= INT_MAX) {
                *out_pid = (pid_t)v;
            }
        } else if (kl == 6u && memcmp(line, "signal", 6u) == 0) {
            long v = strtol(vb, NULL, 10);
            *out_sig = (int)v;
        }
    }
}

static void handle_app_frame(app_agent_state_t *st, const app_frame_t *f) {
    static char out[APP_CTRL_MAX_PAYLOAD + 1u];

    switch (f->opcode) {
        case APP_OP_HELLO:
            send_ready_frame(st, f->seq);
            break;

        case APP_OP_PING:
            send_app_frame(&st->tx, st->ctrl_fd, APP_OP_PONG, f->seq,
                           f->payload, f->payload_len);
            break;

        case APP_OP_LIST_APPS_REQ: {
            bool want_linux = true;
            bool want_windows = true;
            bool want_macos = true;
            bool want_android = true;
            bool want_ios = true;
            if (f->payload_len > 0u) {
                const char *p = (const char *)f->payload;
                if (strstr(p, "domain=ios") != NULL) {
                    want_linux = false;
                    want_windows = false;
                    want_macos = false;
                    want_android = false;
                    want_ios = true;
                } else if (strstr(p, "domain=android") != NULL) {
                    want_linux = false;
                    want_windows = false;
                    want_macos = false;
                    want_android = true;
                    want_ios = false;
                } else if (strstr(p, "domain=macos") != NULL) {
                    want_linux = false;
                    want_windows = false;
                    want_macos = true;
                    want_android = false;
                    want_ios = false;
                } else if (strstr(p, "domain=windows") != NULL) {
                    want_linux = false;
                    want_windows = true;
                    want_macos = false;
                    want_android = false;
                    want_ios = false;
                } else if (strstr(p, "domain=linux") != NULL) {
                    want_linux = true;
                    want_windows = false;
                    want_macos = false;
                    want_android = false;
                    want_ios = false;
                }
            }
            desktop_scan_all(&st->catalog, st->sysroot, st->home_dir, NULL);
            wine_mgr_refresh(&st->wine);
            mac_mgr_refresh(&st->mac);
            android_mgr_refresh(&st->android);
            ios_mgr_refresh(&st->ios);
            if (!want_linux) {
                st->catalog.count = 0u;
            }
            if (want_windows) {
                (void)wine_scan_desktop_apps(&st->wine, &st->catalog);
            }
            if (want_macos) {
                (void)mac_scan_desktop_apps(&st->mac, &st->catalog);
            }
            if (want_android) {
                (void)android_scan_desktop_apps(&st->android, &st->catalog);
            }
            if (want_ios) {
                (void)ios_scan_desktop_apps(&st->ios, &st->catalog);
            }
            size_t n = desktop_catalog_format_tsv(&st->catalog, out, APP_CTRL_MAX_PAYLOAD);
            send_app_frame(&st->tx, st->ctrl_fd, APP_OP_LIST_APPS_RESP, f->seq,
                           (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case APP_OP_LAUNCH_REQ: {
            app_launch_req_t lreq;
            pid_t spawned_pid = 0;
            char err_msg[64] = "";
            int rc = -1;
            if (proc_mgr_parse_launch_req((const char *)f->payload, f->payload_len, &lreq) == 0) {
                rc = proc_mgr_spawn(&st->procs, &lreq, &st->catalog,
                                    &spawned_pid, err_msg, sizeof(err_msg));
            } else {
                copy_cstr(err_msg, sizeof(err_msg), "malformed_launch_req");
            }
            const char *resp_id = lreq.app_id[0] != '\0' ? lreq.app_id : "app";
            int n = snprintf(out, APP_CTRL_MAX_PAYLOAD,
                             "status=%s\npid=%ld\napp_id=%s\nerror=%s\n",
                             (rc == 0) ? "ok" : "err",
                             (rc == 0) ? (long)spawned_pid : 0L,
                             resp_id,
                             (rc == 0) ? "" : err_msg);
            if (n > 0) {
                send_app_frame(&st->tx, st->ctrl_fd, APP_OP_LAUNCH_RESP, f->seq,
                               (const uint8_t *)out, (uint32_t)n);
            }
            break;
        }

        case APP_OP_LIST_PROCS_REQ: {
            (void)proc_mgr_reap(&st->procs);
            size_t n = proc_mgr_format_tsv(&st->procs, out, APP_CTRL_MAX_PAYLOAD);
            send_app_frame(&st->tx, st->ctrl_fd, APP_OP_LIST_PROCS_RESP, f->seq,
                           (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case APP_OP_KILL_REQ: {
            pid_t target_pid = 0;
            int sig = SIGTERM;
            char err_msg[64] = "";
            parse_kill_req((const char *)f->payload, f->payload_len, &target_pid, &sig);
            int rc = proc_mgr_kill(&st->procs, target_pid, sig, err_msg, sizeof(err_msg));
            int n = (rc == 0)
                        ? snprintf(out, APP_CTRL_MAX_PAYLOAD,
                                   "status=ok\npid=%ld\n", (long)target_pid)
                        : snprintf(out, APP_CTRL_MAX_PAYLOAD,
                                   "status=err\npid=%ld\nerror=%s\n",
                                   (long)target_pid, err_msg);
            if (n > 0) {
                send_app_frame(&st->tx, st->ctrl_fd, APP_OP_KILL_RESP, f->seq,
                               (const uint8_t *)out, (uint32_t)n);
            }
            break;
        }

        case APP_OP_CLIPBOARD_SYNC:
            handle_clipboard_sync(st, f);
            break;

        case APP_OP_WINE_PREFIX_LIST_REQ: {
            wine_mgr_refresh(&st->wine);
            wine_prefix_list_t wlist;
            (void)wine_prefix_list(&st->wine, &wlist);
            size_t n = wine_prefix_list_format_tsv(&wlist, out, APP_CTRL_MAX_PAYLOAD);
            send_app_frame(&st->tx, st->ctrl_fd, APP_OP_WINE_PREFIX_LIST_RESP, f->seq,
                           (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case APP_OP_WINE_PREFIX_RESET_REQ: {
            char prefix_name[128] = "";
            char err_msg[64] = "";
            int rc = -1;
            if (app_ctrl_parse_wine_prefix_reset_req((const char *)f->payload, f->payload_len,
                                                     prefix_name, sizeof(prefix_name)) == APP_OK) {
                rc = wine_prefix_reset(&st->wine, prefix_name, err_msg, sizeof(err_msg));
            } else {
                copy_cstr(err_msg, sizeof(err_msg), "malformed_reset_req");
            }
            size_t n = app_ctrl_format_wine_prefix_reset_resp(
                rc == 0, prefix_name, (rc == 0) ? "" : err_msg, out, APP_CTRL_MAX_PAYLOAD);
            if (n > 0u) {
                send_app_frame(&st->tx, st->ctrl_fd, APP_OP_WINE_PREFIX_RESET_RESP, f->seq,
                               (const uint8_t *)out, (uint32_t)n);
            }
            break;
        }

        case APP_OP_MAC_PREFIX_LIST_REQ: {
            mac_mgr_refresh(&st->mac);
            mac_prefix_list_t mlist;
            (void)mac_prefix_list(&st->mac, &mlist);
            size_t n = mac_prefix_list_format_tsv(&mlist, out, APP_CTRL_MAX_PAYLOAD);
            send_app_frame(&st->tx, st->ctrl_fd, APP_OP_MAC_PREFIX_LIST_RESP, f->seq,
                           (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case APP_OP_MAC_PREFIX_RESET_REQ: {
            char prefix_name[128] = "";
            char err_msg[64] = "";
            int rc = -1;
            if (app_ctrl_parse_mac_prefix_reset_req((const char *)f->payload, f->payload_len,
                                                    prefix_name, sizeof(prefix_name)) == APP_OK) {
                rc = mac_prefix_reset(&st->mac, prefix_name, err_msg, sizeof(err_msg));
            } else {
                copy_cstr(err_msg, sizeof(err_msg), "malformed_reset_req");
            }
            size_t n = app_ctrl_format_mac_prefix_reset_resp(
                rc == 0, prefix_name, (rc == 0) ? "" : err_msg, out, APP_CTRL_MAX_PAYLOAD);
            if (n > 0u) {
                send_app_frame(&st->tx, st->ctrl_fd, APP_OP_MAC_PREFIX_RESET_RESP, f->seq,
                               (const uint8_t *)out, (uint32_t)n);
            }
            break;
        }

        case APP_OP_ANDROID_PROFILE_LIST_REQ: {
            android_mgr_refresh(&st->android);
            android_profile_list_t alist;
            (void)android_profile_list(&st->android, &alist);
            size_t n = android_profile_list_format_tsv(&alist, out, APP_CTRL_MAX_PAYLOAD);
            send_app_frame(&st->tx, st->ctrl_fd, APP_OP_ANDROID_PROFILE_LIST_RESP, f->seq,
                           (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case APP_OP_ANDROID_PROFILE_RESET_REQ: {
            char profile_name[128] = "";
            char err_msg[64] = "";
            int rc = -1;
            if (app_ctrl_parse_android_profile_reset_req((const char *)f->payload, f->payload_len,
                                                         profile_name, sizeof(profile_name)) == APP_OK) {
                rc = android_profile_reset(&st->android, profile_name, err_msg, sizeof(err_msg));
            } else {
                copy_cstr(err_msg, sizeof(err_msg), "malformed_reset_req");
            }
            size_t n = app_ctrl_format_android_profile_reset_resp(
                rc == 0, profile_name, (rc == 0) ? "" : err_msg, out, APP_CTRL_MAX_PAYLOAD);
            if (n > 0u) {
                send_app_frame(&st->tx, st->ctrl_fd, APP_OP_ANDROID_PROFILE_RESET_RESP, f->seq,
                               (const uint8_t *)out, (uint32_t)n);
            }
            break;
        }

        case APP_OP_IOS_PREFIX_LIST_REQ: {
            ios_mgr_refresh(&st->ios);
            ios_prefix_list_t ilist;
            (void)ios_prefix_list(&st->ios, &ilist);
            size_t n = ios_prefix_list_format_tsv(&ilist, out, APP_CTRL_MAX_PAYLOAD);
            send_app_frame(&st->tx, st->ctrl_fd, APP_OP_IOS_PREFIX_LIST_RESP, f->seq,
                           (const uint8_t *)out, (uint32_t)n);
            break;
        }

        case APP_OP_IOS_PREFIX_RESET_REQ: {
            char prefix_name[128] = "";
            char err_msg[64] = "";
            int rc = -1;
            if (app_ctrl_parse_ios_prefix_reset_req((const char *)f->payload, f->payload_len,
                                                    prefix_name, sizeof(prefix_name)) == APP_OK) {
                rc = ios_prefix_reset(&st->ios, prefix_name, err_msg, sizeof(err_msg));
            } else {
                copy_cstr(err_msg, sizeof(err_msg), "malformed_reset_req");
            }
            size_t n = app_ctrl_format_ios_prefix_reset_resp(
                rc == 0, prefix_name, (rc == 0) ? "" : err_msg, out, APP_CTRL_MAX_PAYLOAD);
            if (n > 0u) {
                send_app_frame(&st->tx, st->ctrl_fd, APP_OP_IOS_PREFIX_RESET_RESP, f->seq,
                               (const uint8_t *)out, (uint32_t)n);
            }
            break;
        }

        case APP_OP_SHUTDOWN_REQ:
            g_shutdown = 1;
            break;

        default:
            break;
    }
}

int main(int argc, char **argv) {
    const bool is_pid1 = (getpid() == 1);
    const char *unix_sock = NULL;
    const char *sysroot_arg = "/";
    const char *home_arg = "/home";
    const char *distro_arg = NULL;
    const char *wine_root_arg = NULL;
    const char *mac_root_arg = NULL;
    const char *android_root_arg = NULL;
    const char *ios_root_arg = NULL;

    if (!is_pid1) {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
                unix_sock = argv[++i];
            } else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
                sysroot_arg = argv[++i];
            } else if (strcmp(argv[i], "--home") == 0 && i + 1 < argc) {
                home_arg = argv[++i];
            } else if (strcmp(argv[i], "--distro") == 0 && i + 1 < argc) {
                distro_arg = argv[++i];
            } else if (strcmp(argv[i], "--wine-root") == 0 && i + 1 < argc) {
                wine_root_arg = argv[++i];
            } else if (strcmp(argv[i], "--mac-root") == 0 && i + 1 < argc) {
                mac_root_arg = argv[++i];
            } else if (strcmp(argv[i], "--android-root") == 0 && i + 1 < argc) {
                android_root_arg = argv[++i];
            } else if (strcmp(argv[i], "--ios-root") == 0 && i + 1 < argc) {
                ios_root_arg = argv[++i];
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

    static app_agent_state_t st;
    memset(&st, 0, sizeof(st));
    st.is_pid1 = is_pid1;
    st.ctrl_fd = -1;
    st.next_event_seq = 1u;
    copy_cstr(st.sysroot, sizeof(st.sysroot), sysroot_arg);
    copy_cstr(st.home_dir, sizeof(st.home_dir), home_arg);
    copy_cstr(st.clipboard_mime, sizeof(st.clipboard_mime), "text/plain;charset=utf-8");
    app_stream_init(&st.rx_stream);
    wine_mgr_init(&st.wine, st.sysroot, wine_root_arg, st.home_dir);
    mac_mgr_init(&st.mac, st.sysroot, mac_root_arg, st.home_dir);
    android_mgr_init(&st.android, st.sysroot, android_root_arg, st.home_dir);
    ios_mgr_init(&st.ios, st.sysroot, ios_root_arg, st.home_dir);
    proc_mgr_init(&st.procs, st.home_dir);
    proc_mgr_set_wine(&st.procs, &st.wine);
    proc_mgr_set_mac(&st.procs, &st.mac);
    proc_mgr_set_android(&st.procs, &st.android);
    proc_mgr_set_ios(&st.procs, &st.ios);

    if (is_pid1) {
        st.home_mounted = mount_pid1_filesystems();
        (void)setenv("XDG_RUNTIME_DIR", "/run", 0);
        (void)setenv("WAYLAND_DISPLAY", "wayland-rustic", 0);
        st.wayland_bridge_pid = spawn_wayland_bridge_pid1();
    } else {
        struct stat hst;
        st.home_mounted = (stat(st.home_dir, &hst) == 0 && S_ISDIR(hst.st_mode));
    }

    read_kernel_version(st.sysroot, st.kernel_ver, sizeof(st.kernel_ver));
    detect_distro(st.sysroot, distro_arg, st.distro, sizeof(st.distro));
    st.wayland_ready = wayland_socket_exists(st.sysroot);

    if (unix_sock) {
        st.ctrl_fd = connect_unix_socket(unix_sock);
        if (st.ctrl_fd < 0) {
            return 1;
        }
    } else {
        st.ctrl_fd = connect_vsock_host(VSOCK_PORT_APP_CTRL);
    }

    if (st.ctrl_fd >= 0) {
        send_ready_frame(&st, st.next_event_seq++);
    }

    static app_frame_t frame;
    while (!g_shutdown) {
        if (g_sigchld) {
            g_sigchld = 0;
            (void)proc_mgr_reap(&st.procs);
        }

        if (st.ctrl_fd < 0) {
            if (!is_pid1) {
                break;
            }
            st.ctrl_fd = connect_vsock_host(VSOCK_PORT_APP_CTRL);
            if (st.ctrl_fd >= 0) {
                send_ready_frame(&st, st.next_event_seq++);
            } else {
                struct pollfd dummy;
                (void)poll(&dummy, 0, 100);
                continue;
            }
        }

        struct pollfd pfd;
        pfd.fd = st.ctrl_fd;
        pfd.events = POLLIN | (st.tx.len > 0u ? POLLOUT : 0);
        pfd.revents = 0;

        int rc = poll(&pfd, 1, 100);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (rc == 0) {
            continue;
        }

        if (pfd.revents & POLLOUT) {
            if (tx_ring_flush(&st.tx, st.ctrl_fd) < 0) {
                close(st.ctrl_fd);
                st.ctrl_fd = -1;
                if (!is_pid1) {
                    break;
                }
                continue;
            }
        }

        if (pfd.revents & POLLIN) {
            uint8_t rbuf[4096];
            ssize_t nr = read(st.ctrl_fd, rbuf, sizeof(rbuf));
            if (nr > 0) {
                app_stream_push(&st.rx_stream, rbuf, (size_t)nr);
                while (!g_shutdown && app_stream_pop(&st.rx_stream, &frame)) {
                    handle_app_frame(&st, &frame);
                }
            } else if (nr == 0 || (nr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close(st.ctrl_fd);
                st.ctrl_fd = -1;
                if (!is_pid1) {
                    break;
                }
            }
        } else if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            close(st.ctrl_fd);
            st.ctrl_fd = -1;
            if (!is_pid1) {
                break;
            }
        }
    }

    if (st.ctrl_fd >= 0) {
        (void)tx_ring_flush(&st.tx, st.ctrl_fd);
        close(st.ctrl_fd);
    }
    proc_mgr_terminate_all(&st.procs);
    if (st.wayland_bridge_pid > 1) {
        (void)kill(st.wayland_bridge_pid, SIGTERM);
    }

    if (is_pid1) {
        sync();
        (void)reboot(RB_POWER_OFF);
        for (;;) {
            pause();
        }
    }
    return 0;
}
