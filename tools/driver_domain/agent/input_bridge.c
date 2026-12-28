/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Linux evdev + deterministic test-source input bridge (`input_bridge.c`, M99).
 *
 * Scans `<dev_root>/input/event*` (skipping virtual `virtio-input` feedback devices)
 * or opens an explicit `RUSTIC_DD_INPUT_FILE` regular file / FIFO, decoding standard
 * 64-bit Linux 24-byte `struct input_event` records into a bounded 128-event FIFO
 * and packing up to 64 events into `DD-CTRL v1` `DD_OP_INPUT_EVENTS_PUSH` (`0x0062`).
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
#include <sys/stat.h>
#include <unistd.h>

static uint16_t inp_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint32_t inp_read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) |
           ((uint32_t)p[3] << 24u);
}

static void inp_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static void inp_write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void inp_copy_str(char *dst, size_t cap, const char *src) {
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

static void inp_queue_push(input_bridge_t *inp, dd_input_ev_t ev) {
    if (inp->q_len >= DD_INPUT_QUEUE_CAP) {
        inp->q_head = (inp->q_head + 1u) % DD_INPUT_QUEUE_CAP;
        inp->q_len--;
    }
    size_t tail = (inp->q_head + inp->q_len) % DD_INPUT_QUEUE_CAP;
    inp->queue[tail] = ev;
    inp->q_len++;
}

static bool inp_queue_pop(input_bridge_t *inp, dd_input_ev_t *out) {
    if (inp->q_len == 0u) {
        return false;
    }
    *out = inp->queue[inp->q_head];
    inp->q_head = (inp->q_head + 1u) % DD_INPUT_QUEUE_CAP;
    inp->q_len--;
    return true;
}

static bool is_event_node_name(const char *name) {
    if (!name || strncmp(name, "event", 5) != 0 || !isdigit((unsigned char)name[5])) {
        return false;
    }
    for (size_t i = 5u; name[i] != '\0'; i++) {
        if (!isdigit((unsigned char)name[i])) {
            return false;
        }
    }
    return true;
}

static int cmp_ev_names(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static bool event_is_virtio_input(const sys_paths_t *paths, const char *ev_name) {
    if (!paths || !paths->sys_root || !ev_name) {
        return false;
    }
    char p[PATH_MAX];
    char buf[128];
    int n = snprintf(p, sizeof(p), "%s/class/input/%s/device/phys", paths->sys_root, ev_name);
    if (n > 0 && (size_t)n < sizeof(p)) {
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t r = read(fd, buf, sizeof(buf) - 1u);
            close(fd);
            if (r > 0) {
                buf[r] = '\0';
                if (strncmp(buf, "virtio", 6) == 0) {
                    return true;
                }
            }
        }
    }
    n = snprintf(p, sizeof(p), "%s/class/input/%s/device/name", paths->sys_root, ev_name);
    if (n > 0 && (size_t)n < sizeof(p)) {
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t r = read(fd, buf, sizeof(buf) - 1u);
            close(fd);
            if (r > 0) {
                buf[r] = '\0';
                if (strstr(buf, "RusticOS Driver-Domain Input") != NULL) {
                    return true;
                }
            }
        }
    }
    return false;
}

static void add_open_fd(input_bridge_t *inp, int fd) {
    if (fd < 0 || inp->fd_count >= DD_INPUT_MAX_DEVICES) {
        if (fd >= 0) {
            close(fd);
        }
        return;
    }
    struct stat st;
    bool is_reg = false;
    if (fstat(fd, &st) == 0) {
        is_reg = S_ISREG(st.st_mode);
    }
    size_t idx = inp->fd_count++;
    inp->fds[idx] = fd;
    inp->fd_is_reg[idx] = is_reg;
    inp->partial_len[idx] = 0u;
    inp->has_input = true;
}

static void scan_evdev_devices(input_bridge_t *inp) {
    const char *dev_root = inp->paths.dev_root ? inp->paths.dev_root : "/dev";
    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/input", dev_root);
    if (n > 0 && (size_t)n < sizeof(dir_path)) {
        DIR *d = opendir(dir_path);
        if (d) {
            char names[32][64];
            size_t found = 0u;
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL && found < 32u) {
                if (is_event_node_name(ent->d_name) &&
                    !event_is_virtio_input(&inp->paths, ent->d_name)) {
                    inp_copy_str(names[found++], sizeof(names[0]), ent->d_name);
                }
            }
            closedir(d);

            char *ptrs[32];
            for (size_t i = 0u; i < found; i++) {
                ptrs[i] = names[i];
            }
            qsort(ptrs, found, sizeof(ptrs[0]), cmp_ev_names);

            for (size_t i = 0u; i < found && inp->fd_count < DD_INPUT_MAX_DEVICES; i++) {
                char node_path[PATH_MAX];
                n = snprintf(node_path, sizeof(node_path), "%s/%s", dir_path, ptrs[i]);
                if (n <= 0 || (size_t)n >= sizeof(node_path)) {
                    continue;
                }
                int fd = open(node_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                if (fd >= 0) {
                    add_open_fd(inp, fd);
                }
            }
        }
    }

    char list_buf[1024];
    int cnt = 0;
    (void)input_bridge_list(inp, list_buf, sizeof(list_buf), &cnt);
    if (cnt > 0) {
        inp->has_input = true;
    }
}

void input_bridge_init_with_file(input_bridge_t *inp,
                                 const sys_paths_t *paths,
                                 const char *input_file) {
    if (!inp) {
        return;
    }
    memset(inp, 0, sizeof(*inp));
    for (size_t i = 0u; i < DD_INPUT_MAX_DEVICES; i++) {
        inp->fds[i] = -1;
    }
    if (paths) {
        inp->paths = *paths;
    } else {
        sys_paths_default(&inp->paths);
    }

    if (input_file && input_file[0] != '\0') {
        inp_copy_str(inp->input_file, sizeof(inp->input_file), input_file);
        int fd = open(input_file, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            add_open_fd(inp, fd);
        }
    } else {
        scan_evdev_devices(inp);
    }
}

void input_bridge_init(input_bridge_t *inp, const sys_paths_t *paths) {
    const char *env_file = getenv("RUSTIC_DD_INPUT_FILE");
    input_bridge_init_with_file(inp, paths, env_file);
}

void input_bridge_close(input_bridge_t *inp) {
    if (!inp) {
        return;
    }
    for (size_t i = 0u; i < inp->fd_count && i < DD_INPUT_MAX_DEVICES; i++) {
        if (inp->fds[i] >= 0) {
            close(inp->fds[i]);
            inp->fds[i] = -1;
        }
        inp->partial_len[i] = 0u;
    }
    inp->fd_count = 0u;
    inp->q_head = 0u;
    inp->q_len = 0u;
}

size_t input_bridge_list(input_bridge_t *inp, char *out, size_t cap, int *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!inp || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';

    if (inp->input_file[0] != '\0' && inp->fd_count > 0u) {
        int n = snprintf(out, cap, "event0\tRustic-DD-Input-File\tevdev-file\n");
        if (n <= 0) {
            out[0] = '\0';
            return 0u;
        }
        if (count_out) {
            *count_out = 1;
        }
        return (size_t)n >= cap ? (cap - 1u) : (size_t)n;
    }

    char raw[DD_CTRL_MAX_PAYLOAD + 1u];
    int raw_cnt = 0;
    size_t raw_len = sys_list_input(&inp->paths, raw, sizeof(raw), &raw_cnt);
    if (raw_len == 0u) {
        return 0u;
    }

    /* Filter out virtual `virtio` feedback input devices so only real passthrough input exports. */
    size_t pos = 0u;
    int kept = 0;
    const char *cur = raw;
    while (*cur != '\0') {
        const char *nl = strchr(cur, '\n');
        size_t llen = nl ? (size_t)(nl - cur + 1) : strlen(cur);
        char line[384];
        size_t copy_n = llen < sizeof(line) - 1u ? llen : (sizeof(line) - 1u);
        memcpy(line, cur, copy_n);
        line[copy_n] = '\0';
        if (strstr(line, "\tvirtio") == NULL &&
            strstr(line, "RusticOS Driver-Domain Input") == NULL) {
            if (pos + copy_n < cap) {
                memcpy(out + pos, line, copy_n);
                pos += copy_n;
                out[pos] = '\0';
                kept++;
            }
        }
        if (!nl) {
            break;
        }
        cur = nl + 1;
    }
    if (count_out) {
        *count_out = kept;
    }
    return pos;
}

size_t input_bridge_get_poll_fds(const input_bridge_t *inp, int *fds_out, size_t max_fds) {
    if (!inp || !fds_out || max_fds == 0u) {
        return 0u;
    }
    size_t out = 0u;
    for (size_t i = 0u; i < inp->fd_count && out < max_fds; i++) {
        if (inp->fds[i] >= 0 && !inp->fd_is_reg[i]) {
            fds_out[out++] = inp->fds[i];
        }
    }
    return out;
}

static size_t ingest_evdev_bytes(input_bridge_t *inp, size_t slot, const uint8_t *buf, size_t len) {
    size_t events_added = 0u;
    size_t pos = 0u;
    while (pos < len) {
        size_t need = DD_INPUT_RAW_EVDEV_LEN - inp->partial_len[slot];
        size_t take = (len - pos) < need ? (len - pos) : need;
        memcpy(inp->partial[slot] + inp->partial_len[slot], buf + pos, take);
        inp->partial_len[slot] += take;
        pos += take;
        if (inp->partial_len[slot] == DD_INPUT_RAW_EVDEV_LEN) {
            /* Standard 64-bit Linux `struct input_event`: 16B timeval + u16 type + u16 code + s32 value. */
            const uint8_t *rec = inp->partial[slot];
            dd_input_ev_t ev;
            ev.type = inp_read_u16_le(rec + 16u);
            ev.code = inp_read_u16_le(rec + 18u);
            ev.value = inp_read_u32_le(rec + 20u);
            inp_queue_push(inp, ev);
            inp->partial_len[slot] = 0u;
            events_added++;
        }
    }
    return events_added;
}

size_t input_bridge_drain_sources(input_bridge_t *inp) {
    if (!inp) {
        return 0u;
    }
    size_t total_added = 0u;
    uint8_t rbuf[DD_INPUT_RAW_EVDEV_LEN * 16u];
    for (size_t i = 0u; i < inp->fd_count; i++) {
        int fd = inp->fds[i];
        if (fd < 0) {
            continue;
        }
        for (int iter = 0; iter < 16; iter++) {
            ssize_t r = read(fd, rbuf, sizeof(rbuf));
            if (r > 0) {
                total_added += ingest_evdev_bytes(inp, i, rbuf, (size_t)r);
                continue;
            }
            if (r == 0) {
                /* Regular file reached EOF (may have more appended later); FIFO closed by writer. */
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            /* Device disappeared (e.g. ENODEV); close cleanly so poll() stops watching it. */
            close(fd);
            inp->fds[i] = -1;
            break;
        }
    }
    return total_added;
}

size_t input_bridge_pack_events(input_bridge_t *inp,
                                uint8_t *resp,
                                size_t resp_cap,
                                uint16_t *count_out) {
    if (count_out) {
        *count_out = 0u;
    }
    if (!inp || !resp || resp_cap < DD_INPUT_PUSH_HDR_LEN) {
        return 0u;
    }
    size_t max_slots = (resp_cap - DD_INPUT_PUSH_HDR_LEN) / DD_INPUT_EVENT_WIRE_LEN;
    if (max_slots > DD_INPUT_MAX_PUSH_EVENTS) {
        max_slots = DD_INPUT_MAX_PUSH_EVENTS;
    }
    uint16_t count = 0u;
    dd_input_ev_t ev;
    while ((size_t)count < max_slots && inp_queue_pop(inp, &ev)) {
        uint8_t *slot = resp + DD_INPUT_PUSH_HDR_LEN + (size_t)count * DD_INPUT_EVENT_WIRE_LEN;
        inp_write_u16_le(slot + 0u, ev.type);
        inp_write_u16_le(slot + 2u, ev.code);
        inp_write_u32_le(slot + 4u, ev.value);
        count++;
    }
    inp_write_u16_le(resp + 0u, count);
    inp_write_u16_le(resp + 2u, 0u);
    if (count_out) {
        *count_out = count;
    }
    return DD_INPUT_PUSH_HDR_LEN + (size_t)count * DD_INPUT_EVENT_WIRE_LEN;
}
