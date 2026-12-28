/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Linux block storage bridge (`blk_bridge.c`, M98).
 *
 * Bridges host `DD-CTRL v1` binary block operations (`BLOCK_LIST`, `BLOCK_READ`,
 * `BLOCK_WRITE`, `BLOCK_FLUSH`, `BLOCK_DISCARD`) onto either:
 *   1. An explicit backing image (`RUSTIC_DD_BLK_FILE`) for deterministic host/PTY E2E tests, or
 *   2. Real non-virtual Linux block disks (`nvme*`, `sd*`) discovered under `<sys_root>/block/`
 *      and opened via `<dev_root>/<name>` (`O_RDWR` with `O_RDONLY` fallback).
 */
#include "protocol.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE 0x01
#endif
#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE 0x02
#endif

static uint16_t blk_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint64_t blk_read_u64_le(const uint8_t *p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8u) |
           ((uint64_t)p[2] << 16u) |
           ((uint64_t)p[3] << 24u) |
           ((uint64_t)p[4] << 32u) |
           ((uint64_t)p[5] << 40u) |
           ((uint64_t)p[6] << 48u) |
           ((uint64_t)p[7] << 56u);
}

static void blk_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static void blk_write_u64_le(uint8_t *p, uint64_t v) {
    for (unsigned i = 0u; i < 8u; i++) {
        p[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void copy_str(char *dst, size_t cap, const char *src) {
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

static void trim_ws(char *s) {
    if (!s) {
        return;
    }
    size_t len = strlen(s);
    while (len > 0u && isspace((unsigned char)s[len - 1u])) {
        s[--len] = '\0';
    }
    size_t lead = 0u;
    while (s[lead] != '\0' && isspace((unsigned char)s[lead])) {
        lead++;
    }
    if (lead > 0u) {
        memmove(s, s + lead, len - lead + 1u);
    }
}

static bool read_sysfs_small(const char *path, char *out, size_t cap) {
    if (!path || !out || cap == 0u) {
        return false;
    }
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
    trim_ws(out);
    return true;
}

static bool is_physical_disk_name(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    if (strncmp(name, "nvme", 4) == 0 && isdigit((unsigned char)name[4])) {
        return true;
    }
    if (strncmp(name, "sd", 2) == 0 && isalpha((unsigned char)name[2])) {
        return true;
    }
    return false;
}

static int cmp_disk_names(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static void open_backing_fd(blk_device_t *dev) {
    if (!dev || dev->fd >= 0 || dev->dev_path[0] == '\0') {
        return;
    }
    int fd = -1;
    if (!dev->read_only) {
        fd = open(dev->dev_path, O_RDWR | O_CLOEXEC);
        if (fd < 0 && (errno == EACCES || errno == EROFS || errno == EPERM)) {
            fd = open(dev->dev_path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                dev->read_only = true;
            }
        }
    } else {
        fd = open(dev->dev_path, O_RDONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        return;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return;
    }
    dev->fd = fd;
    dev->is_blkdev = S_ISBLK(st.st_mode);
    if (S_ISREG(st.st_mode) && (st.st_mode & 0222) == 0) {
        dev->read_only = true;
    }

    if (dev->sectors == 0u) {
        if (dev->is_blkdev) {
            uint64_t bytes = 0u;
            if (ioctl(fd, BLKGETSIZE64, &bytes) == 0) {
                dev->sectors = bytes / DD_BLK_SECTOR_BYTES;
            }
        } else if (S_ISREG(st.st_mode) && st.st_size > 0) {
            dev->sectors = (uint64_t)st.st_size / DD_BLK_SECTOR_BYTES;
        }
    }
}

static void init_from_backing_file(blk_bridge_t *blk, const char *backing_file) {
    blk_device_t *dev = &blk->devs[0];
    memset(dev, 0, sizeof(*dev));
    dev->fd = -1;
    dev->sector_size = DD_BLK_SECTOR_BYTES;
    dev->read_only = false;

    copy_str(dev->dev_path, sizeof(dev->dev_path), backing_file);
    const char *slash = strrchr(backing_file, '/');
    const char *base = (slash && slash[1] != '\0') ? (slash + 1) : backing_file;
    copy_str(dev->name, sizeof(dev->name), base[0] != '\0' ? base : "disk0");
    /* Strip tabs/newlines from device name so BLOCK_LIST_RESP framing stays clean. */
    for (size_t i = 0u; dev->name[i] != '\0'; i++) {
        if (dev->name[i] == '\t' || dev->name[i] == '\n' || dev->name[i] == '\r') {
            dev->name[i] = '_';
        }
    }
    copy_str(dev->model, sizeof(dev->model), "Rustic-DD-Backing");

    open_backing_fd(dev);
    if (dev->fd >= 0 && dev->sectors > 0u) {
        blk->count = 1u;
    } else if (dev->fd >= 0) {
        close(dev->fd);
        dev->fd = -1;
    }
}

static void scan_sysfs_block_devices(blk_bridge_t *blk) {
    if (!blk || !blk->paths.sys_root) {
        return;
    }
    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/block", blk->paths.sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return;
    }

    DIR *d = opendir(dir_path);
    if (!d) {
        return;
    }
    char names[64][64];
    size_t found = 0u;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL && found < 64u) {
        if (ent->d_name[0] == '.' || !is_physical_disk_name(ent->d_name)) {
            continue;
        }
        copy_str(names[found], sizeof(names[found]), ent->d_name);
        found++;
    }
    closedir(d);

    char *ptrs[64];
    for (size_t i = 0u; i < found; i++) {
        ptrs[i] = names[i];
    }
    qsort(ptrs, found, sizeof(ptrs[0]), cmp_disk_names);

    const char *dev_root = blk->paths.dev_root ? blk->paths.dev_root : "/dev";

    for (size_t i = 0u; i < found && blk->count < DD_BLK_MAX_DEVICES; i++) {
        const char *name = ptrs[i];
        char p[PATH_MAX];
        char size_str[32], lbs_str[32], model_str[128], ro_str[16];

        uint64_t sectors = 0u;
        n = snprintf(p, sizeof(p), "%s/%s/size", dir_path, name);
        if (n > 0 && (size_t)n < sizeof(p) && read_sysfs_small(p, size_str, sizeof(size_str))) {
            sectors = (uint64_t)strtoull(size_str, NULL, 10);
        }

        uint32_t sector_size = DD_BLK_SECTOR_BYTES;
        n = snprintf(p, sizeof(p), "%s/%s/queue/logical_block_size", dir_path, name);
        if (n > 0 && (size_t)n < sizeof(p) && read_sysfs_small(p, lbs_str, sizeof(lbs_str))) {
            unsigned long lbs = strtoul(lbs_str, NULL, 10);
            if (lbs >= 512ul && lbs <= 65536ul) {
                sector_size = (uint32_t)lbs;
            }
        }

        n = snprintf(p, sizeof(p), "%s/%s/device/model", dir_path, name);
        if (n <= 0 || (size_t)n >= sizeof(p) ||
            !read_sysfs_small(p, model_str, sizeof(model_str)) || model_str[0] == '\0') {
            copy_str(model_str, sizeof(model_str), "unknown");
        }

        bool read_only = false;
        n = snprintf(p, sizeof(p), "%s/%s/ro", dir_path, name);
        if (n > 0 && (size_t)n < sizeof(p) && read_sysfs_small(p, ro_str, sizeof(ro_str))) {
            read_only = (strcmp(ro_str, "1") == 0);
        }

        blk_device_t *dev = &blk->devs[blk->count];
        memset(dev, 0, sizeof(*dev));
        dev->fd = -1;
        copy_str(dev->name, sizeof(dev->name), name);
        (void)snprintf(dev->dev_path, sizeof(dev->dev_path), "%s/%s", dev_root, name);
        copy_str(dev->model, sizeof(dev->model), model_str);
        dev->sectors = sectors;
        dev->sector_size = sector_size;
        dev->read_only = read_only;

        open_backing_fd(dev);
        if (dev->sectors > 0u) {
            blk->count++;
        } else if (dev->fd >= 0) {
            close(dev->fd);
            dev->fd = -1;
        }
    }
}

void blk_bridge_close(blk_bridge_t *blk) {
    if (!blk) {
        return;
    }
    for (size_t i = 0u; i < blk->count && i < DD_BLK_MAX_DEVICES; i++) {
        if (blk->devs[i].fd >= 0) {
            close(blk->devs[i].fd);
            blk->devs[i].fd = -1;
        }
    }
    blk->count = 0u;
}

void blk_bridge_init_with_file(blk_bridge_t *blk,
                               const sys_paths_t *paths,
                               const char *backing_file) {
    if (!blk) {
        return;
    }
    memset(blk, 0, sizeof(*blk));
    for (size_t i = 0u; i < DD_BLK_MAX_DEVICES; i++) {
        blk->devs[i].fd = -1;
    }
    if (paths) {
        blk->paths = *paths;
    } else {
        sys_paths_default(&blk->paths);
    }

    if (backing_file && backing_file[0] != '\0') {
        copy_str(blk->backing_file, sizeof(blk->backing_file), backing_file);
        init_from_backing_file(blk, blk->backing_file);
    } else {
        scan_sysfs_block_devices(blk);
    }
}

void blk_bridge_init(blk_bridge_t *blk, const sys_paths_t *paths) {
    const char *env_file = getenv("RUSTIC_DD_BLK_FILE");
    blk_bridge_init_with_file(blk, paths, env_file);
}

void blk_bridge_rescan(blk_bridge_t *blk) {
    if (!blk) {
        return;
    }
    sys_paths_t saved_paths = blk->paths;
    char saved_file[256];
    copy_str(saved_file, sizeof(saved_file), blk->backing_file);
    blk_bridge_close(blk);
    blk_bridge_init_with_file(blk, &saved_paths, saved_file[0] != '\0' ? saved_file : NULL);
}

static void maybe_rescan_empty(blk_bridge_t *blk) {
    if (blk && blk->count == 0u && blk->backing_file[0] == '\0') {
        scan_sysfs_block_devices(blk);
    }
}

size_t blk_bridge_list(blk_bridge_t *blk, char *out, size_t cap, int *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!blk || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    maybe_rescan_empty(blk);

    size_t pos = 0u;
    int count = 0;
    for (size_t i = 0u; i < blk->count; i++) {
        const blk_device_t *dev = &blk->devs[i];
        char line[320];
        int n;
        if (dev->read_only) {
            n = snprintf(line, sizeof(line), "%s\t%llu\t%u\t%s\t1\n",
                         dev->name,
                         (unsigned long long)dev->sectors,
                         (unsigned)dev->sector_size,
                         dev->model);
        } else {
            n = snprintf(line, sizeof(line), "%s\t%llu\t%u\t%s\n",
                         dev->name,
                         (unsigned long long)dev->sectors,
                         (unsigned)dev->sector_size,
                         dev->model);
        }
        if (n <= 0 || (size_t)n >= sizeof(line)) {
            continue;
        }
        size_t len = (size_t)n;
        if (pos + len >= cap) {
            break;
        }
        memcpy(out + pos, line, len);
        pos += len;
        out[pos] = '\0';
        count++;
    }
    if (count_out) {
        *count_out = count;
    }
    return pos;
}

static bool pread_full(int fd, uint8_t *dst, size_t len, off_t off) {
    size_t got = 0u;
    while (got < len) {
        ssize_t r = pread(fd, dst + got, len - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (r == 0) {
            return false;
        }
        got += (size_t)r;
    }
    return true;
}

static bool pwrite_full(int fd, const uint8_t *src, size_t len, off_t off) {
    size_t put = 0u;
    while (put < len) {
        ssize_t w = pwrite(fd, src + put, len - put, off + (off_t)put);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (w == 0) {
            return false;
        }
        put += (size_t)w;
    }
    return true;
}

static size_t write_rw_resp_hdr(uint8_t *resp,
                                size_t resp_cap,
                                uint8_t status,
                                uint16_t count,
                                uint64_t sector) {
    if (!resp || resp_cap < DD_BLK_REQ_HDR_LEN) {
        return 0u;
    }
    resp[0] = status;
    resp[1] = 0u;
    blk_write_u16_le(resp + 2, count);
    blk_write_u64_le(resp + 4, sector);
    return DD_BLK_REQ_HDR_LEN;
}

size_t blk_bridge_handle_read(blk_bridge_t *blk,
                              const uint8_t *req,
                              size_t req_len,
                              uint8_t *resp,
                              size_t resp_cap) {
    if (!blk || !req || req_len != DD_BLK_REQ_HDR_LEN || resp_cap < DD_BLK_REQ_HDR_LEN) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_INVALID, 0u, 0u);
    }
    const uint8_t dev_idx = req[0];
    const uint16_t count = blk_read_u16_le(req + 2);
    const uint64_t sector = blk_read_u64_le(req + 4);

    maybe_rescan_empty(blk);
    if ((size_t)dev_idx >= blk->count) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_INVALID, 0u, sector);
    }
    blk_device_t *dev = &blk->devs[dev_idx];
    if (count == 0u || count > DD_BLK_MAX_SECTORS) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_RANGE, 0u, sector);
    }
    if (sector > dev->sectors || (uint64_t)count > dev->sectors - sector) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_RANGE, 0u, sector);
    }
    if (sector > ((uint64_t)INT64_MAX / DD_BLK_SECTOR_BYTES) - (uint64_t)count) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_RANGE, 0u, sector);
    }
    const size_t data_bytes = (size_t)count * DD_BLK_SECTOR_BYTES;
    if (resp_cap < DD_BLK_REQ_HDR_LEN + data_bytes) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_INVALID, 0u, sector);
    }

    if (dev->fd < 0) {
        open_backing_fd(dev);
    }
    if (dev->fd < 0) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_IO, 0u, sector);
    }

    const off_t byte_off = (off_t)(sector * (uint64_t)DD_BLK_SECTOR_BYTES);
    if (!pread_full(dev->fd, resp + DD_BLK_REQ_HDR_LEN, data_bytes, byte_off)) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_IO, 0u, sector);
    }
    (void)write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_OK, count, sector);
    return DD_BLK_REQ_HDR_LEN + data_bytes;
}

size_t blk_bridge_handle_write(blk_bridge_t *blk,
                               const uint8_t *req,
                               size_t req_len,
                               uint8_t *resp,
                               size_t resp_cap) {
    if (!blk || !req || req_len < DD_BLK_REQ_HDR_LEN || resp_cap < DD_BLK_REQ_HDR_LEN) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_INVALID, 0u, 0u);
    }
    const uint8_t dev_idx = req[0];
    const uint16_t count = blk_read_u16_le(req + 2);
    const uint64_t sector = blk_read_u64_le(req + 4);

    if (count == 0u || count > DD_BLK_MAX_SECTORS) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_RANGE, 0u, sector);
    }
    const size_t data_bytes = (size_t)count * DD_BLK_SECTOR_BYTES;
    if (req_len != DD_BLK_REQ_HDR_LEN + data_bytes) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_INVALID, 0u, sector);
    }

    maybe_rescan_empty(blk);
    if ((size_t)dev_idx >= blk->count) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_INVALID, 0u, sector);
    }
    blk_device_t *dev = &blk->devs[dev_idx];
    if (dev->read_only) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_UNSUPPORTED, 0u, sector);
    }
    if (sector > dev->sectors || (uint64_t)count > dev->sectors - sector) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_RANGE, 0u, sector);
    }
    if (sector > ((uint64_t)INT64_MAX / DD_BLK_SECTOR_BYTES) - (uint64_t)count) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_RANGE, 0u, sector);
    }

    if (dev->fd < 0) {
        open_backing_fd(dev);
    }
    if (dev->fd < 0) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_IO, 0u, sector);
    }
    if (dev->read_only) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_UNSUPPORTED, 0u, sector);
    }

    const off_t byte_off = (off_t)(sector * (uint64_t)DD_BLK_SECTOR_BYTES);
    if (!pwrite_full(dev->fd, req + DD_BLK_REQ_HDR_LEN, data_bytes, byte_off)) {
        return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_IO, 0u, sector);
    }
    return write_rw_resp_hdr(resp, resp_cap, DD_BLK_STATUS_OK, count, sector);
}

size_t blk_bridge_handle_flush(blk_bridge_t *blk,
                               const uint8_t *req,
                               size_t req_len,
                               uint8_t *resp,
                               size_t resp_cap) {
    if (!resp || resp_cap < 1u) {
        return 0u;
    }
    if (!blk || !req || req_len != 1u) {
        resp[0] = DD_BLK_STATUS_INVALID;
        return 1u;
    }
    const uint8_t dev_idx = req[0];
    maybe_rescan_empty(blk);
    if ((size_t)dev_idx >= blk->count) {
        resp[0] = DD_BLK_STATUS_INVALID;
        return 1u;
    }
    blk_device_t *dev = &blk->devs[dev_idx];
    if (dev->fd < 0) {
        open_backing_fd(dev);
    }
    if (dev->fd < 0) {
        resp[0] = DD_BLK_STATUS_IO;
        return 1u;
    }
    resp[0] = (fsync(dev->fd) == 0) ? DD_BLK_STATUS_OK : DD_BLK_STATUS_IO;
    return 1u;
}

size_t blk_bridge_handle_discard(blk_bridge_t *blk,
                                 const uint8_t *req,
                                 size_t req_len,
                                 uint8_t *resp,
                                 size_t resp_cap) {
    if (!resp || resp_cap < 1u) {
        return 0u;
    }
    if (!blk || !req || req_len != DD_BLK_REQ_HDR_LEN) {
        resp[0] = DD_BLK_STATUS_INVALID;
        return 1u;
    }
    const uint8_t dev_idx = req[0];
    const uint16_t count = blk_read_u16_le(req + 2);
    const uint64_t sector = blk_read_u64_le(req + 4);

    maybe_rescan_empty(blk);
    if ((size_t)dev_idx >= blk->count) {
        resp[0] = DD_BLK_STATUS_INVALID;
        return 1u;
    }
    blk_device_t *dev = &blk->devs[dev_idx];
    if (dev->read_only) {
        resp[0] = DD_BLK_STATUS_UNSUPPORTED;
        return 1u;
    }
    if (count == 0u || sector > dev->sectors || (uint64_t)count > dev->sectors - sector) {
        resp[0] = DD_BLK_STATUS_RANGE;
        return 1u;
    }
    if (sector > ((uint64_t)INT64_MAX / DD_BLK_SECTOR_BYTES) - (uint64_t)count) {
        resp[0] = DD_BLK_STATUS_RANGE;
        return 1u;
    }

    if (dev->fd < 0) {
        open_backing_fd(dev);
    }
    if (dev->fd < 0) {
        resp[0] = DD_BLK_STATUS_IO;
        return 1u;
    }
    if (dev->read_only) {
        resp[0] = DD_BLK_STATUS_UNSUPPORTED;
        return 1u;
    }

    const uint64_t byte_off = sector * (uint64_t)DD_BLK_SECTOR_BYTES;
    const uint64_t byte_len = (uint64_t)count * (uint64_t)DD_BLK_SECTOR_BYTES;

    if (dev->is_blkdev) {
        uint64_t range[2] = { byte_off, byte_len };
        if (ioctl(dev->fd, BLKDISCARD, range) != 0) {
            if (errno == EOPNOTSUPP || errno == ENOTTY || errno == EINVAL) {
                resp[0] = DD_BLK_STATUS_UNSUPPORTED;
            } else {
                resp[0] = DD_BLK_STATUS_IO;
            }
            return 1u;
        }
        resp[0] = DD_BLK_STATUS_OK;
        return 1u;
    }

    /* Regular file backing: punch hole keeping file size, falling back to zero-fill. */
    if (fallocate(dev->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                  (off_t)byte_off, (off_t)byte_len) == 0) {
        resp[0] = DD_BLK_STATUS_OK;
        return 1u;
    }
    if (errno == EOPNOTSUPP || errno == ENOSYS || errno == EINVAL) {
        static const uint8_t zeros[4096] = {0};
        uint64_t done = 0u;
        while (done < byte_len) {
            size_t chunk = (byte_len - done > sizeof(zeros))
                               ? sizeof(zeros)
                               : (size_t)(byte_len - done);
            if (!pwrite_full(dev->fd, zeros, chunk, (off_t)(byte_off + done))) {
                resp[0] = DD_BLK_STATUS_IO;
                return 1u;
            }
            done += (uint64_t)chunk;
        }
        resp[0] = DD_BLK_STATUS_OK;
        return 1u;
    }
    resp[0] = DD_BLK_STATUS_IO;
    return 1u;
}
