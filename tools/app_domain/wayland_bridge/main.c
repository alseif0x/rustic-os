/* SPDX-License-Identifier: Apache-2.0 */
/*
 * RusticOS Seamless Wayland Bridge Daemon (`rustic-wayland-bridge`).
 *
 * Guest default mode:
 *   - Listens on `$XDG_RUNTIME_DIR/wayland-rustic` (fallback `/run/wayland-rustic`).
 *   - Connects to RusticOS host `app-vm-srv` over `AF_VSOCK` CID 2 port 5102.
 *
 * Host E2E test mode:
 *   - `--wayland-socket <unix_path> --bridge-socket <unix_path>`
 *   - Uses Unix domain sockets for both Wayland clients and `WL-BRIDGE v1`.
 */
#include "wl_bridge_proto.h"
#include "wl_wire.h"

#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static volatile int g_stop = 0;

static void on_stop_signal(int signo) {
    (void)signo;
    g_stop = 1;
}

static void build_default_wayland_path(char *out, size_t cap) {
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    const char *disp = getenv("WAYLAND_DISPLAY");
    if (!xdg || xdg[0] == '\0') {
        xdg = "/run";
    }
    if (!disp || disp[0] == '\0' || strchr(disp, '/') != NULL) {
        disp = "wayland-rustic";
    }
    (void)mkdir(xdg, 0755);
    int n = snprintf(out, cap, "%s/%s", xdg, disp);
    if (n <= 0 || (size_t)n >= cap) {
        snprintf(out, cap, "/run/wayland-rustic");
    }
}

int main(int argc, char **argv) {
    const char *wayland_sock = NULL;
    const char *bridge_sock = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--wayland-socket") == 0 && i + 1 < argc) {
            wayland_sock = argv[++i];
        } else if (strcmp(argv[i], "--bridge-socket") == 0 && i + 1 < argc) {
            bridge_sock = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            fprintf(stderr,
                    "Usage: %s [--wayland-socket <path>] [--bridge-socket <path>]\n",
                    argv[0]);
            return 0;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);

    char default_path[PATH_MAX];
    if (!wayland_sock || wayland_sock[0] == '\0') {
        build_default_wayland_path(default_path, sizeof(default_path));
        wayland_sock = default_path;
    }

    wl_bridge_config_t cfg;
    cfg.wayland_socket_path = wayland_sock;
    cfg.bridge_unix_path = bridge_sock;

    return (wl_compositor_run(&cfg, &g_stop) == 0) ? 0 : 1;
}
