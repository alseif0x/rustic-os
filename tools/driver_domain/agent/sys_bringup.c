/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Linux PID-1 filesystem bring-up, kernel module loader (`SYS_finit_module` /
 * `SYS_init_module`), and configurable-root sysfs/procfs hardware enumeration.
 */
#include "protocol.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/random.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#ifndef MODULE_INIT_COMPRESSED_FILE
#define MODULE_INIT_COMPRESSED_FILE 4
#endif

void sys_paths_default(sys_paths_t *paths) {
    if (!paths) {
        return;
    }
    paths->sys_root = "/sys";
    paths->proc_root = "/proc";
    paths->dev_root = "/dev";
    paths->modules_root = "/lib/modules";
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

static void trim_whitespace(char *s) {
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

static bool read_small_file(const char *path, char *out, size_t cap) {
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
    trim_whitespace(out);
    return true;
}

static void read_symlink_basename(const char *link_path, char *out, size_t cap, const char *fallback) {
    char target[PATH_MAX];
    ssize_t n = readlink(link_path, target, sizeof(target) - 1u);
    if (n <= 0) {
        copy_cstr(out, cap, fallback);
        return;
    }
    target[n] = '\0';
    const char *slash = strrchr(target, '/');
    copy_cstr(out, cap, slash ? (slash + 1) : target);
}

static bool join_path(char *dst, size_t cap, const char *a, const char *b, const char *c) {
    if (!dst || cap == 0u || !a) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = b ? strlen(b) : 0u;
    size_t lc = c ? strlen(c) : 0u;
    size_t need = la + (b ? 1u + lb : 0u) + (c ? 1u + lc : 0u) + 1u;
    if (need > cap) {
        dst[0] = '\0';
        return false;
    }
    size_t pos = 0u;
    memcpy(dst + pos, a, la);
    pos += la;
    if (b) {
        dst[pos++] = '/';
        memcpy(dst + pos, b, lb);
        pos += lb;
    }
    if (c) {
        dst[pos++] = '/';
        memcpy(dst + pos, c, lc);
        pos += lc;
    }
    dst[pos] = '\0';
    return true;
}

static void strip_hex_prefix(const char *in, char *out, size_t cap) {
    if (in[0] == '0' && (in[1] == 'x' || in[1] == 'X')) {
        copy_cstr(out, cap, in + 2);
    } else {
        copy_cstr(out, cap, in);
    }
}

/* =========================================================================
 * Mount virtual filesystems (PID 1 bring-up)
 * ========================================================================= */
int sys_mount_filesystems(void) {
    struct mount_spec {
        const char *source;
        const char *target;
        const char *fstype;
        unsigned long flags;
    };
    const struct mount_spec specs[] = {
        { "proc",     "/proc", "proc",     MS_NODEV | MS_NOSUID | MS_NOEXEC },
        { "sysfs",    "/sys",  "sysfs",    MS_NODEV | MS_NOSUID | MS_NOEXEC },
        { "devtmpfs", "/dev",  "devtmpfs", MS_NOSUID },
        { "tmpfs",    "/run",  "tmpfs",    MS_NODEV | MS_NOSUID },
        { "tmpfs",    "/tmp",  "tmpfs",    MS_NODEV | MS_NOSUID },
    };

    int ok_count = 0;
    for (size_t i = 0; i < sizeof(specs) / sizeof(specs[0]); i++) {
        (void)mkdir(specs[i].target, 0755);
        if (mount(specs[i].source, specs[i].target, specs[i].fstype, specs[i].flags, NULL) == 0 ||
            errno == EBUSY) {
            ok_count++;
        }
    }
    return ok_count;
}

static int read_entropy_avail(void) {
    int fd = open("/proc/sys/kernel/random/entropy_avail", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return -1;
    }
    buf[n] = '\0';
    return atoi(buf);
}

static uint64_t crng_splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/*
 * Belt-and-suspenders CRNG readiness check for minimal PID-1 driver domains:
 * The VMM already seeds Linux at boot via `SETUP_RNG_SEED` + `RDRAND`, and if
 * `entropy_avail < 256` we credit 512 bits via `RNDADDENTROPY` so `wpa_supplicant`'s
 * `getrandom()` call can never block indefinitely waiting for interrupt jitter.
 */
int sys_seed_crng_if_needed(void) {
    int before = read_entropy_avail();
    int seeded = 0;
    if (before >= 0 && before < 256) {
        struct {
            int entropy_count;
            int buf_size;
            uint8_t buf[64];
        } pool;
        pool.entropy_count = 512;
        pool.buf_size = 64;

        struct timespec rt = { 0, 0 };
        struct timespec mono = { 0, 0 };
        (void)clock_gettime(CLOCK_REALTIME, &rt);
        (void)clock_gettime(CLOCK_MONOTONIC, &mono);
        uint64_t s = ((uint64_t)rt.tv_sec << 32) ^ (uint64_t)rt.tv_nsec ^
                     ((uint64_t)mono.tv_sec << 20) ^ (uint64_t)mono.tv_nsec ^
                     (uint64_t)(uintptr_t)&pool ^ ((uint64_t)getpid() << 48);
        const uint8_t *at_rand = (const uint8_t *)(uintptr_t)getauxval(AT_RANDOM);
        if (at_rand) {
            for (size_t i = 0u; i < 16u; i++) {
                s ^= ((uint64_t)at_rand[i]) << ((i & 7u) * 8u);
                (void)crng_splitmix64(&s);
            }
        }
        for (size_t i = 0u; i < 8u; i++) {
            uint64_t v = crng_splitmix64(&s);
            memcpy(pool.buf + i * 8u, &v, 8u);
        }

        int ufd = open("/dev/urandom", O_WRONLY | O_CLOEXEC);
        if (ufd >= 0) {
            if (ioctl(ufd, RNDADDENTROPY, &pool) == 0) {
                seeded = 1;
            }
            close(ufd);
        }
    }
    int after = read_entropy_avail();
    if (getpid() == 1) {
        char msg[128];
        int n = snprintf(msg, sizeof(msg),
                         "RUSTIC-DD:CRNG avail=%d before=%d seeded=%d\n",
                         after, before, seeded);
        if (n > 0) {
            size_t len = (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg) - 1u;
            int kfd = open("/dev/kmsg", O_WRONLY | O_NOCTTY | O_CLOEXEC);
            if (kfd >= 0) {
                ssize_t w = write(kfd, msg, len);
                (void)w;
                close(kfd);
            }
        }
    }
    return after;
}

/* =========================================================================
 * Kernel module loader (SYS_finit_module with SYS_init_module fallback)
 * ========================================================================= */
static bool ends_with(const char *str, const char *suffix) {
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    return slen >= suflen && strcmp(str + slen - suflen, suffix) == 0;
}

static void sys_klog_mod_err(const char *path, int err) {
    if (!path || getpid() != 1) {
        return;
    }
    const char *base = strrchr(path, '/');
    const char *name = base ? (base + 1) : path;
    char msg[192];
    int n = snprintf(msg, sizeof(msg), "RUSTIC-DD:MOD-ERR %s errno=%d\n", name, err);
    if (n <= 0) {
        return;
    }
    size_t len = (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg) - 1u;
    int cfd = open("/dev/kmsg", O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (cfd < 0) {
        cfd = open("/dev/console", O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    }
    if (cfd >= 0) {
        ssize_t w = write(cfd, msg, len);
        (void)w;
        close(cfd);
    }
}

static int load_one_module_file(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    const bool compressed = ends_with(path, ".ko.zst") ||
                            ends_with(path, ".ko.gz") ||
                            ends_with(path, ".ko.xz");
    int flags = compressed ? MODULE_INIT_COMPRESSED_FILE : 0;

    long rc = -1;
    int last_err = 0;
#ifdef SYS_finit_module
    rc = syscall(SYS_finit_module, fd, "", flags);
    if (rc == 0) {
        close(fd);
        return 1;
    }
    last_err = errno;
    if (last_err == EEXIST) {
        close(fd);
        return 0;
    }
#endif

    /* Fallback to SYS_init_module for uncompressed `.ko` on kernels lacking finit_module. */
#ifdef SYS_init_module
    if (!compressed && (rc < 0 && (last_err == ENOSYS || last_err == EINVAL))) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size <= (32 * 1024 * 1024)) {
            size_t sz = (size_t)st.st_size;
            uint8_t *buf = (uint8_t *)malloc(sz);
            if (buf) {
                size_t got = 0u;
                while (got < sz) {
                    ssize_t r = read(fd, buf + got, sz - got);
                    if (r <= 0) {
                        break;
                    }
                    got += (size_t)r;
                }
                if (got == sz) {
                    long irc = syscall(SYS_init_module, buf, (unsigned long)sz, "");
                    if (irc == 0) {
                        free(buf);
                        close(fd);
                        return 1;
                    }
                    last_err = errno;
                }
                free(buf);
            }
        }
    }
#endif
    if (last_err != 0 && last_err != EEXIST) {
        sys_klog_mod_err(path, last_err);
    }
    close(fd);
    return 0;
}

static int try_load_module_variants(const char *kernel_mod_dir, const char *rel_no_ext) {
    static const char *const exts[] = { ".ko", ".ko.zst", ".ko.gz", ".ko.xz" };
    char full[PATH_MAX];
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        int n = snprintf(full, sizeof(full), "%s/%s%s", kernel_mod_dir, rel_no_ext, exts[i]);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            continue;
        }
        if (access(full, R_OK) == 0) {
            return load_one_module_file(full);
        }
    }
    return 0;
}

typedef struct pci_class_mask {
    bool probed;
    bool has_storage;
    bool has_sdhci;
    bool has_wifi;
    bool has_eth;
    bool has_audio;
    bool has_input;
    bool has_usb;
    bool has_bt;
} pci_class_mask_t;

static void detect_pci_classes(const sys_paths_t *paths, pci_class_mask_t *m) {
    memset(m, 0, sizeof(*m));
    if (!paths || !paths->sys_root) {
        return;
    }
    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/bus/pci/devices", paths->sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return;
    }
    DIR *d = opendir(dir_path);
    if (!d) {
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char p[PATH_MAX];
        char raw_cls[32];
        if (!join_path(p, sizeof(p), dir_path, ent->d_name, "class") ||
            !read_small_file(p, raw_cls, sizeof(raw_cls))) {
            continue;
        }
        unsigned long cls = strtoul(raw_cls, NULL, 16);
        unsigned long base = (cls >> 16) & 0xFFul;
        unsigned long sub = (cls >> 8) & 0xFFul;
        if (base == 0x06ul) {
            /* Ignore host/PCI bridges when deciding if any passthrough endpoints exist. */
            continue;
        }
        m->probed = true;
        if (base == 0x01ul) {
            m->has_storage = true;
        } else if (base == 0x08ul && sub == 0x05ul) {
            m->has_sdhci = true;
        } else if (base == 0x02ul && sub == 0x80ul) {
            m->has_wifi = true;
        } else if (base == 0x02ul) {
            m->has_eth = true;
        } else if (base == 0x04ul) {
            m->has_audio = true;
        } else if (base == 0x0Cul && sub == 0x03ul) {
            m->has_usb = true;
            m->has_input = true;
            m->has_bt = true;
        } else if (base == 0x0Cul) {
            m->has_input = true;
        } else if (base == 0x0Dul || base == 0xE0ul) {
            m->has_bt = true;
        }
    }
    closedir(d);
}

static bool should_load_module_for_pci(const char *rel, const pci_class_mask_t *m) {
    if (!m || !m->probed) {
        /* No passthrough PCI endpoints detected: only load VirtIO + Wi-Fi/crypto core to boot fast. */
        if (strstr(rel, "/sound/") || strstr(rel, "sound/") == rel ||
            strstr(rel, "cirrus/") || strstr(rel, "soundwire/") ||
            strstr(rel, "/nvme/") || strstr(rel, "vmd") ||
            strstr(rel, "/mmc/") || strstr(rel, "sdhci") ||
            strstr(rel, "/bluetooth/") || strstr(rel, "bluetooth/") ||
            strstr(rel, "/usb/") || strstr(rel, "xhci") || strstr(rel, "usbhid") ||
            strstr(rel, "/hid/") || strstr(rel, "intel-lpss") || strstr(rel, "i2c-designware")) {
            return false;
        }
        return true;
    }
    if (strstr(rel, "/sound/") || strstr(rel, "sound/") == rel ||
        strstr(rel, "cirrus/") || strstr(rel, "soundwire/") || strstr(rel, "crc8")) {
        return m->has_audio;
    }
    if (strstr(rel, "/virtio/") || strstr(rel, "virtio_")) {
        return true;
    }
    if (strstr(rel, "/nvme/") || strstr(rel, "vmd") || strstr(rel, "hkdf")) {
        return m->has_storage;
    }
    if (strstr(rel, "/mmc/") || strstr(rel, "sdhci")) {
        return m->has_sdhci || m->has_storage;
    }
    if (strstr(rel, "/bluetooth/") || strstr(rel, "bluetooth/")) {
        return m->has_bt;
    }
    if (strstr(rel, "/usb/") || strstr(rel, "xhci") || strstr(rel, "usbhid")) {
        return m->has_usb || m->has_input || m->has_bt;
    }
    if (strstr(rel, "/hid/hid.ko") != NULL) {
        /* Linux 7.0 `snd-soc-sdca` (Intel SOF/SoundWire audio) depends on core `hid.ko`. */
        return m->has_input || m->has_audio;
    }
    if (strstr(rel, "intel-lpss") || strstr(rel, "i2c-designware")) {
        return m->has_input || m->has_audio;
    }
    if (strstr(rel, "/hid/") || strstr(rel, "i2c-ccgx")) {
        return m->has_input;
    }
    if (strstr(rel, "rfkill") || strstr(rel, "/crypto/")) {
        return m->has_wifi || m->has_bt;
    }
    if (strstr(rel, "/wireless/") || strstr(rel, "/mac80211/")) {
        return m->has_wifi;
    }
    if (strstr(rel, "/ethernet/")) {
        return m->has_eth;
    }
    return true;
}

int sys_load_modules(const sys_paths_t *paths) {
    if (!paths || !paths->modules_root) {
        return 0;
    }
    char kver[128];
    if (sys_read_kernel_version(paths, kver, sizeof(kver)) == 0u) {
        return 0;
    }
    char kernel_mod_dir[PATH_MAX];
    int n = snprintf(kernel_mod_dir, sizeof(kernel_mod_dir), "%s/%s/kernel", paths->modules_root, kver);
    if (n <= 0 || (size_t)n >= sizeof(kernel_mod_dir)) {
        return 0;
    }
    struct stat st;
    if (stat(kernel_mod_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return 0;
    }

    char kver_mod_dir[PATH_MAX];
    int vn = snprintf(kver_mod_dir, sizeof(kver_mod_dir), "%s/%s", paths->modules_root, kver);
    if (vn <= 0 || (size_t)vn >= sizeof(kver_mod_dir)) {
        return 0;
    }

    pci_class_mask_t pci_mask;
    detect_pci_classes(paths, &pci_mask);
    int loaded = 0;

    /* First load topological dependency order emitted by `build_driver_domain.py` from
     * `modules.dep` (`/etc/rustic-dd-modules.order`) filtered to present PCI device classes. */
    if (strcmp(paths->modules_root, "/lib/modules") == 0) {
        FILE *fp = fopen("/etc/rustic-dd-modules.order", "r");
        if (fp) {
            char line[PATH_MAX];
            while (fgets(line, sizeof(line), fp)) {
                trim_whitespace(line);
                if (line[0] == '\0' || line[0] == '#' || strstr(line, "..") != NULL) {
                    continue;
                }
                if (!should_load_module_for_pci(line, &pci_mask)) {
                    continue;
                }
                char full[PATH_MAX];
                int mn = snprintf(full, sizeof(full), "%s/%s", kver_mod_dir, line);
                if (mn > 0 && (size_t)mn < sizeof(full) && access(full, R_OK) == 0) {
                    int r = load_one_module_file(full);
                    if (r > 0) {
                        loaded += r;
                    }
                }
            }
            fclose(fp);
        }
    }

    /* Ordered dependency fallback sequence covering VirtIO, Wi-Fi, Ethernet, BT, Storage, Audio, Input. */
    static const char *const ordered_mods[] = {
        "drivers/virtio/virtio",
        "drivers/virtio/virtio_ring",
        "drivers/virtio/virtio_mmio",
        "drivers/net/virtio_net",
        "drivers/char/virtio_console",
        "drivers/block/virtio_blk",
        "drivers/virtio/virtio_input",
        "sound/virtio/virtio_snd",
        "crypto/ccm",
        "crypto/cmac",
        "crypto/michael_mic",
        "arch/x86/crypto/aesni-intel",
        "arch/x86/crypto/ghash-clmulni-intel",
        "lib/crypto/libarc4",
        "net/rfkill/rfkill",
        "net/wireless/cfg80211",
        "net/mac80211/mac80211",
        "drivers/net/wireless/intel/iwlwifi/iwlwifi",
        "drivers/net/wireless/intel/iwlwifi/mvm/iwlmvm",
        "drivers/net/wireless/intel/iwlwifi/mld/iwlmld",
        "drivers/net/wireless/intel/iwlwifi/dvm/iwldvm",
        "drivers/net/wireless/realtek/rtw88/rtw88_core",
        "drivers/net/wireless/realtek/rtw88/rtw88_pci",
        "drivers/net/wireless/realtek/rtw89/rtw89_core",
        "drivers/net/wireless/realtek/rtw89/rtw89_pci",
        "drivers/net/wireless/mediatek/mt76/mt76",
        "drivers/net/wireless/mediatek/mt76/mt7921/mt7921e",
        "drivers/net/wireless/ath/ath11k/ath11k",
        "drivers/net/wireless/ath/ath11k/ath11k_pci",
        "drivers/net/ethernet/intel/e1000e/e1000e",
        "drivers/net/ethernet/realtek/r8169",
        "drivers/usb/host/xhci-hcd",
        "drivers/usb/host/xhci-pci",
        "drivers/usb/storage/usb-storage",
        "drivers/usb/storage/uas",
        "drivers/hid/usbhid/usbhid",
        "net/bluetooth/bluetooth",
        "drivers/bluetooth/btintel",
        "drivers/bluetooth/btintel_pcie",
        "drivers/bluetooth/btrtl",
        "drivers/bluetooth/btbcm",
        "drivers/bluetooth/btusb",
        "drivers/pci/controller/vmd",
        "drivers/nvme/host/nvme-core",
        "drivers/nvme/host/nvme",
        "drivers/mmc/core/mmc_core",
        "drivers/mmc/host/sdhci",
        "drivers/mmc/host/sdhci-pci",
        "drivers/mmc/core/mmc_block",
        "drivers/mfd/intel-lpss",
        "drivers/mfd/intel-lpss-pci",
        "drivers/i2c/busses/i2c-designware-core",
        "drivers/i2c/busses/i2c-designware-pci",
        "sound/core/snd",
        "sound/pci/hda/snd-hda-intel",
        "sound/hda/controllers/snd-hda-intel",
        "sound/pci/hda/snd-hda-scodec-cs35l41",
        "sound/pci/hda/snd-hda-scodec-cs35l41-i2c",
        "sound/hda/codecs/side-codecs/snd-hda-scodec-cs35l41",
        "sound/hda/codecs/side-codecs/snd-hda-scodec-cs35l41-i2c",
        "sound/soc/sof/snd-sof",
        "sound/soc/sof/snd-sof-pci",
        "sound/soc/sof/intel/snd-sof-pci-intel-tgl",
        "drivers/hid/hid-multitouch",
        "drivers/hid/i2c-hid/i2c-hid",
        "drivers/hid/i2c-hid/i2c-hid-acpi",
    };

    for (size_t i = 0; i < sizeof(ordered_mods) / sizeof(ordered_mods[0]); i++) {
        if (!should_load_module_for_pci(ordered_mods[i], &pci_mask)) {
            continue;
        }
        int r = try_load_module_variants(kernel_mod_dir, ordered_mods[i]);
        if (r > 0) {
            loaded += r;
        }
    }
    return loaded;
}

/* =========================================================================
 * /proc metrics: kernel version, uptime, free RAM, loaded module count
 * ========================================================================= */
size_t sys_read_kernel_version(const sys_paths_t *paths, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';

    if (paths && paths->proc_root) {
        char p[PATH_MAX];
        int n = snprintf(p, sizeof(p), "%s/sys/kernel/osrelease", paths->proc_root);
        if (n > 0 && (size_t)n < sizeof(p) && read_small_file(p, out, cap) && out[0] != '\0') {
            return strlen(out);
        }
        char ver_line[256];
        n = snprintf(p, sizeof(p), "%s/version", paths->proc_root);
        if (n > 0 && (size_t)n < sizeof(p) && read_small_file(p, ver_line, sizeof(ver_line))) {
            /* "Linux version 6.12.21-rustic (...)" */
            const char *marker = strstr(ver_line, "Linux version ");
            if (marker) {
                const char *start = marker + 14;
                const char *end = start;
                while (*end != '\0' && !isspace((unsigned char)*end)) {
                    end++;
                }
                size_t len = (size_t)(end - start);
                if (len > 0u) {
                    if (len >= cap) {
                        len = cap - 1u;
                    }
                    memcpy(out, start, len);
                    out[len] = '\0';
                    return len;
                }
            }
        }
    }

    struct utsname uts;
    if (uname(&uts) == 0 && uts.release[0] != '\0') {
        copy_cstr(out, cap, uts.release);
        return strlen(out);
    }
    copy_cstr(out, cap, "unknown");
    return strlen(out);
}

uint64_t sys_read_uptime_ms(const sys_paths_t *paths) {
    if (!paths || !paths->proc_root) {
        return 0u;
    }
    char p[PATH_MAX];
    char buf[128];
    int n = snprintf(p, sizeof(p), "%s/uptime", paths->proc_root);
    if (n <= 0 || (size_t)n >= sizeof(p) || !read_small_file(p, buf, sizeof(buf))) {
        return 0u;
    }
    char *dot = NULL;
    unsigned long long secs = strtoull(buf, &dot, 10);
    unsigned long long frac_ms = 0u;
    if (dot && *dot == '.') {
        dot++;
        unsigned long long scale = 100u;
        for (int i = 0; i < 3 && isdigit((unsigned char)dot[i]); i++) {
            frac_ms += (unsigned long long)(dot[i] - '0') * scale;
            scale /= 10u;
        }
    }
    return (uint64_t)(secs * 1000ull + frac_ms);
}

uint64_t sys_read_mem_free_kb(const sys_paths_t *paths) {
    if (!paths || !paths->proc_root) {
        return 0u;
    }
    char p[PATH_MAX];
    int n = snprintf(p, sizeof(p), "%s/meminfo", paths->proc_root);
    if (n <= 0 || (size_t)n >= sizeof(p)) {
        return 0u;
    }
    FILE *fp = fopen(p, "r");
    if (!fp) {
        return 0u;
    }
    uint64_t mem_free = 0u;
    uint64_t mem_avail = 0u;
    bool got_avail = false;
    char line[256];
    while (fgets(line, (int)sizeof(line), fp)) {
        unsigned long long val = 0u;
        if (sscanf(line, "MemAvailable: %llu kB", &val) == 1) {
            mem_avail = (uint64_t)val;
            got_avail = true;
        } else if (sscanf(line, "MemFree: %llu kB", &val) == 1) {
            mem_free = (uint64_t)val;
        }
    }
    fclose(fp);
    return got_avail ? mem_avail : mem_free;
}

int sys_count_loaded_modules(const sys_paths_t *paths, int fallback_count) {
    if (!paths || !paths->proc_root) {
        return fallback_count;
    }
    char p[PATH_MAX];
    int n = snprintf(p, sizeof(p), "%s/modules", paths->proc_root);
    if (n <= 0 || (size_t)n >= sizeof(p)) {
        return fallback_count;
    }
    FILE *fp = fopen(p, "r");
    if (!fp) {
        return fallback_count;
    }
    int count = 0;
    char line[256];
    while (fgets(line, (int)sizeof(line), fp)) {
        if (line[0] != '\0' && line[0] != '\n') {
            count++;
        }
    }
    fclose(fp);
    return count;
}

/* =========================================================================
 * Deterministic sorted directory entry collector
 * ========================================================================= */
#define MAX_SCAN_ENTRIES 128

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static size_t collect_sorted_entries(const char *dir_path, char names[MAX_SCAN_ENTRIES][128]) {
    DIR *d = opendir(dir_path);
    if (!d) {
        return 0u;
    }
    size_t count = 0u;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL && count < MAX_SCAN_ENTRIES) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        copy_cstr(names[count], 128u, ent->d_name);
        count++;
    }
    closedir(d);

    char *ptrs[MAX_SCAN_ENTRIES];
    for (size_t i = 0u; i < count; i++) {
        ptrs[i] = names[i];
    }
    qsort(ptrs, count, sizeof(ptrs[0]), cmp_str_ptr);

    char sorted[MAX_SCAN_ENTRIES][128];
    for (size_t i = 0u; i < count; i++) {
        copy_cstr(sorted[i], 128u, ptrs[i]);
    }
    memcpy(names, sorted, count * sizeof(names[0]));
    return count;
}

static size_t append_line(char *out, size_t cap, size_t pos, const char *line) {
    if (!out || cap == 0u || pos >= cap - 1u) {
        return pos;
    }
    size_t len = strlen(line);
    size_t avail = (cap - 1u) - pos;
    if (len > avail) {
        /* Avoid truncating mid-line when buffer is near full. */
        return pos;
    }
    memcpy(out + pos, line, len);
    pos += len;
    out[pos] = '\0';
    return pos;
}

/* =========================================================================
 * PCI, Block, Audio, Input, and dmesg introspection
 * ========================================================================= */
size_t sys_list_pci(const sys_paths_t *paths, char *out, size_t cap, int *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!paths || !paths->sys_root || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';

    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/bus/pci/devices", paths->sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return 0u;
    }

    char names[MAX_SCAN_ENTRIES][128];
    size_t n_entries = collect_sorted_entries(dir_path, names);
    size_t pos = 0u;
    int count = 0;

    for (size_t i = 0u; i < n_entries; i++) {
        char p[PATH_MAX];
        char raw_vid[32], raw_did[32], raw_cls[32];
        char vid[16], did[16], cls[16], drv[64];

        if (!join_path(p, sizeof(p), dir_path, names[i], "vendor") ||
            !read_small_file(p, raw_vid, sizeof(raw_vid))) {
            continue;
        }
        if (!join_path(p, sizeof(p), dir_path, names[i], "device") ||
            !read_small_file(p, raw_did, sizeof(raw_did))) {
            continue;
        }
        if (!join_path(p, sizeof(p), dir_path, names[i], "class") ||
            !read_small_file(p, raw_cls, sizeof(raw_cls))) {
            copy_cstr(raw_cls, sizeof(raw_cls), "0x000000");
        }
        if (join_path(p, sizeof(p), dir_path, names[i], "driver")) {
            read_symlink_basename(p, drv, sizeof(drv), "none");
        } else {
            copy_cstr(drv, sizeof(drv), "none");
        }

        strip_hex_prefix(raw_vid, vid, sizeof(vid));
        strip_hex_prefix(raw_did, did, sizeof(did));
        strip_hex_prefix(raw_cls, cls, sizeof(cls));

        char line[256];
        (void)snprintf(line, sizeof(line), "%s %s:%s %s %s\n", names[i], vid, did, cls, drv);
        pos = append_line(out, cap, pos, line);
        count++;
    }
    if (count_out) {
        *count_out = count;
    }
    return pos;
}

size_t sys_list_block(const sys_paths_t *paths, char *out, size_t cap, int *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!paths || !paths->sys_root || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';

    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/block", paths->sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return 0u;
    }

    char names[MAX_SCAN_ENTRIES][128];
    size_t n_entries = collect_sorted_entries(dir_path, names);
    size_t pos = 0u;
    int count = 0;

    for (size_t i = 0u; i < n_entries; i++) {
        if (strncmp(names[i], "loop", 4) == 0 || strncmp(names[i], "ram", 3) == 0) {
            continue;
        }
        char p[PATH_MAX];
        char sectors[32], sector_size[32], model[128];

        if (!join_path(p, sizeof(p), dir_path, names[i], "size") ||
            !read_small_file(p, sectors, sizeof(sectors))) {
            copy_cstr(sectors, sizeof(sectors), "0");
        }
        if (!join_path(p, sizeof(p), dir_path, names[i], "queue/logical_block_size") ||
            !read_small_file(p, sector_size, sizeof(sector_size))) {
            copy_cstr(sector_size, sizeof(sector_size), "512");
        }
        if (!join_path(p, sizeof(p), dir_path, names[i], "device/model") ||
            !read_small_file(p, model, sizeof(model)) || model[0] == '\0') {
            copy_cstr(model, sizeof(model), "unknown");
        }

        char line[320];
        (void)snprintf(line, sizeof(line), "%s\t%s\t%s\t%s\n",
                       names[i], sectors, sector_size, model);
        pos = append_line(out, cap, pos, line);
        count++;
    }
    if (count_out) {
        *count_out = count;
    }
    return pos;
}

static bool is_indexed_prefix(const char *name, const char *prefix) {
    size_t plen = strlen(prefix);
    if (strncmp(name, prefix, plen) != 0 || !isdigit((unsigned char)name[plen])) {
        return false;
    }
    for (size_t i = plen; name[i] != '\0'; i++) {
        if (!isdigit((unsigned char)name[i])) {
            return false;
        }
    }
    return true;
}

size_t sys_list_audio(const sys_paths_t *paths, char *out, size_t cap, int *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!paths || !paths->sys_root || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';

    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/class/sound", paths->sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return 0u;
    }

    char names[MAX_SCAN_ENTRIES][128];
    size_t n_entries = collect_sorted_entries(dir_path, names);
    size_t pos = 0u;
    int count = 0;

    for (size_t i = 0u; i < n_entries; i++) {
        if (!is_indexed_prefix(names[i], "card")) {
            continue;
        }
        char p[PATH_MAX];
        char card_name[128], drv[64];

        if (!join_path(p, sizeof(p), dir_path, names[i], "id") ||
            !read_small_file(p, card_name, sizeof(card_name)) || card_name[0] == '\0') {
            if (!join_path(p, sizeof(p), dir_path, names[i], "device/name") ||
                !read_small_file(p, card_name, sizeof(card_name)) || card_name[0] == '\0') {
                copy_cstr(card_name, sizeof(card_name), names[i]);
            }
        }
        if (join_path(p, sizeof(p), dir_path, names[i], "device/driver")) {
            read_symlink_basename(p, drv, sizeof(drv), "unknown");
        } else {
            copy_cstr(drv, sizeof(drv), "unknown");
        }

        char line[320];
        (void)snprintf(line, sizeof(line), "%s\t%s\t%s\n", names[i], card_name, drv);
        pos = append_line(out, cap, pos, line);
        count++;
    }
    if (count_out) {
        *count_out = count;
    }
    return pos;
}

size_t sys_list_input(const sys_paths_t *paths, char *out, size_t cap, int *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!paths || !paths->sys_root || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';

    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/class/input", paths->sys_root);
    if (n <= 0 || (size_t)n >= sizeof(dir_path)) {
        return 0u;
    }

    char names[MAX_SCAN_ENTRIES][128];
    size_t n_entries = collect_sorted_entries(dir_path, names);
    size_t pos = 0u;
    int count = 0;

    for (size_t i = 0u; i < n_entries; i++) {
        if (!is_indexed_prefix(names[i], "event")) {
            continue;
        }
        char p[PATH_MAX];
        char dev_name[128], phys[128];

        if (!join_path(p, sizeof(p), dir_path, names[i], "device/name") ||
            !read_small_file(p, dev_name, sizeof(dev_name)) || dev_name[0] == '\0') {
            copy_cstr(dev_name, sizeof(dev_name), "unknown");
        }
        if (!join_path(p, sizeof(p), dir_path, names[i], "device/phys") ||
            !read_small_file(p, phys, sizeof(phys)) || phys[0] == '\0') {
            copy_cstr(phys, sizeof(phys), "none");
        }

        char line[384];
        (void)snprintf(line, sizeof(line), "%s\t%s\t%s\n", names[i], dev_name, phys);
        pos = append_line(out, cap, pos, line);
        count++;
    }
    if (count_out) {
        *count_out = count;
    }
    return pos;
}

size_t sys_read_dmesg_tail(const sys_paths_t *paths, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    size_t max_bytes = cap - 1u;
    if (max_bytes > DD_CTRL_MAX_PAYLOAD) {
        max_bytes = DD_CTRL_MAX_PAYLOAD;
    }

    /* When running against live kernel `/sys`, try klogctl(SYSLOG_ACTION_READ_ALL) first. */
    if (!paths || !paths->sys_root || strcmp(paths->sys_root, "/sys") == 0) {
        int ring_sz = klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, NULL, 0);
        if (ring_sz > 0) {
            if (ring_sz > 65536) {
                ring_sz = 65536;
            }
            char *tmp = (char *)malloc((size_t)ring_sz + 1u);
            if (tmp) {
                int got = klogctl(3 /* SYSLOG_ACTION_READ_ALL */, tmp, ring_sz);
                if (got > 0) {
                    size_t n = (size_t)got;
                    size_t start = n > max_bytes ? (n - max_bytes) : 0u;
                    size_t copy_n = n - start;
                    memcpy(out, tmp + start, copy_n);
                    out[copy_n] = '\0';
                    free(tmp);
                    return copy_n;
                }
                free(tmp);
            }
        }
    }

    /* Fallback: non-blocking read of `<dev_root>/kmsg` (works cleanly in mock tests too). */
    const char *dev_root = (paths && paths->dev_root) ? paths->dev_root : "/dev";
    char kmsg_path[PATH_MAX];
    int pn = snprintf(kmsg_path, sizeof(kmsg_path), "%s/kmsg", dev_root);
    if (pn <= 0 || (size_t)pn >= sizeof(kmsg_path)) {
        return 0u;
    }
    int fd = open(kmsg_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return 0u;
    }
    size_t total = 0u;
    char rec[512];
    for (int iter = 0; iter < 64 && total < max_bytes; iter++) {
        ssize_t r = read(fd, rec, sizeof(rec));
        if (r <= 0) {
            break;
        }
        size_t take = (size_t)r;
        if (total + take > max_bytes) {
            take = max_bytes - total;
        }
        memcpy(out + total, rec, take);
        total += take;
    }
    close(fd);
    out[total] = '\0';
    return total;
}

/* =========================================================================
 * Structured payload formatters (`EVENT_READY` and `HEALTH_RESP`)
 * ========================================================================= */
size_t sys_format_event_ready(const char *kernel_ver,
                              int pci_count,
                              bool has_net,
                              bool has_bt,
                              bool has_blk,
                              bool has_audio,
                              bool has_input,
                              char *out,
                              size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    int n = snprintf(out, cap,
                     "kernel=%s\npci=%d\nnet=%d\nbt=%d\nblk=%d\naudio=%d\ninput=%d",
                     kernel_ver ? kernel_ver : "unknown",
                     pci_count,
                     has_net ? 1 : 0,
                     has_bt ? 1 : 0,
                     has_blk ? 1 : 0,
                     has_audio ? 1 : 0,
                     has_input ? 1 : 0);
    if (n < 0) {
        out[0] = '\0';
        return 0u;
    }
    return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

size_t sys_format_health_resp(uint64_t uptime_ms,
                              const char *kernel_ver,
                              int modules_count,
                              const char *links_csv,
                              uint64_t mem_free_kb,
                              char *out,
                              size_t cap) {
    if (!out || cap == 0u) {
        return 0u;
    }
    int n = snprintf(out, cap,
                     "uptime_ms=%llu\nkernel=%s\nmodules=%d\nlinks=%s\nmem_free_kb=%llu",
                     (unsigned long long)uptime_ms,
                     kernel_ver ? kernel_ver : "unknown",
                     modules_count,
                     links_csv ? links_csv : "",
                     (unsigned long long)mem_free_kb);
    if (n < 0) {
        out[0] = '\0';
        return 0u;
    }
    return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}
