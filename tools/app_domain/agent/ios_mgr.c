/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Experimental Honest iOS App-Domain Manager for `rustic-app-agent`:
 *   - Pure C11 zero-dependency `.ipa` ZIP EOCD + Central Directory inspector
 *     with path traversal (`..`, leading `/`, `\`, NUL/ctrl) and >64k entry
 *     rejection.
 *   - `Payload/<Bundle>.app/Info.plist` XML parser (`CFBundleExecutable`,
 *     `CFBundleName`, `CFBundleIdentifier`) + clean binary `bplist00` detector.
 *   - Mach-O Thin 32/64 (`0xFEEDFACE`/`0xCEFAEDFE`/`0xFEEDFACF`/`0xCFFAEDFE`)
 *     and Universal Fat (`0xCAFEBABE`/`0xBEBAFECA`/`0xCAFEBABF`/`0xBFBAFECA`)
 *     header + `ncmds` load-command walker detecting real Apple FairPlay DRM
 *     via `LC_ENCRYPTION_INFO` (`0x21`) and `LC_ENCRYPTION_INFO_64` (`0x2C`)
 *     `cryptid != 0` across ALL candidate slices (`ipa_fairplay_drm_encrypted`).
 *   - Honest architecture routing for unencrypted `.ipa` binaries:
 *       * `CPU_TYPE_ARM` (12, armv7) -> `touchHLE` (`ios_touchhle_unavailable`)
 *       * `CPU_TYPE_X86_64` / `CPU_TYPE_I386` -> `darling` Simulator
 *         (`ios_darling_unavailable`)
 *       * `CPU_TYPE_ARM64` only -> cleanly rejected with
 *         `ios_arm64_uikit_unsupported`
 *   - Isolated `0700` per-app prefixes under `/var/apps/ios/<prefix>` with
 *     symlink-safe `openat(O_DIRECTORY|O_NOFOLLOW)` + `unlinkat()` reset
 *     preserving sibling prefixes and `/home`.
 *   - No-shell `fork()+execvp()` launch planning for `touchHLE` and `darling`.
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

#define IOS_MAX_REMOVE_DEPTH    32
#define IOS_ZIP_EOCD_SIG        0x06054B50u
#define IOS_ZIP_CD_SIG          0x02014B50u
#define IOS_ZIP_LFH_SIG         0x04034B50u
#define IOS_ZIP64_LOC_SIG       0x07064B50u
#define IOS_ZIP_MAX_ENTRIES     65534u
#define IOS_ZIP_MAX_CD_BYTES    (16u * 1024u * 1024u)
#define IOS_ZIP_MAX_COMMENT     65535u
#define IOS_MAX_PLIST_BYTES     262144u
#define IOS_MAX_FAT_ARCHES      32u
#define IOS_MAX_MACHO_NCMDS     4096u

#define IOS_MACHO_MAGIC_32      0xFEEDFACEu
#define IOS_MACHO_MAGIC_64      0xFEEDFACFu
#define IOS_MACHO_FAT_MAGIC_32  0xCAFEBABEu
#define IOS_MACHO_FAT_MAGIC_64  0xCAFEBABFu

#define IOS_CPU_TYPE_I386       0x00000007u
#define IOS_CPU_TYPE_ARM        0x0000000Cu
#define IOS_CPU_TYPE_X86_64     0x01000007u
#define IOS_CPU_TYPE_ARM64      0x0100000Cu
#define IOS_CPU_TYPE_ARM64_32   0x0200000Cu

#define IOS_LC_ENCRYPTION_INFO    0x21u
#define IOS_LC_ENCRYPTION_INFO_64 0x2Cu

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

static bool join_path2(char *dst, size_t cap, const char *a, const char *b) {
    if (!dst || cap == 0u || !a || !b) {
        return false;
    }
    size_t alen = strlen(a);
    while (alen > 1u && a[alen - 1u] == '/') {
        alen--;
    }
    while (*b == '/') {
        b++;
    }
    size_t blen = strlen(b);
    bool need_slash = (alen > 0u && a[alen - 1u] != '/');
    size_t total = alen + (need_slash ? 1u : 0u) + blen;
    if (total + 1u > cap) {
        return false;
    }
    if (alen > 0u) {
        memcpy(dst, a, alen);
    }
    size_t pos = alen;
    if (need_slash) {
        dst[pos++] = '/';
    }
    if (blen > 0u) {
        memcpy(dst + pos, b, blen);
        pos += blen;
    }
    dst[pos] = '\0';
    return true;
}

static bool ends_with_ci(const char *str, const char *suffix) {
    if (!str || !suffix) {
        return false;
    }
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    if (slen < suflen) {
        return false;
    }
    const char *tail = str + (slen - suflen);
    for (size_t i = 0u; i < suflen; i++) {
        if (tolower((unsigned char)tail[i]) != tolower((unsigned char)suffix[i])) {
            return false;
        }
    }
    return true;
}

static bool equals_ci(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static void strip_trailing_slashes(char *path) {
    if (!path) {
        return;
    }
    size_t len = strlen(path);
    while (len > 1u && path[len - 1u] == '/') {
        path[--len] = '\0';
    }
}

static bool is_root_sysroot(const char *sysroot) {
    return (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0);
}

static bool is_executable_file(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    return access(path, X_OK) == 0;
}

static bool resolve_sysroot_rel(const char *sysroot,
                                const char *rel_path,
                                char *out,
                                size_t cap) {
    if (is_root_sysroot(sysroot)) {
        return join_path2(out, cap, "/", rel_path);
    }
    return join_path2(out, cap, sysroot, rel_path);
}

static const char *path_basename(const char *p) {
    const char *base = p;
    for (; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            base = p + 1;
        }
    }
    return base;
}

static bool resolve_in_dir(const char *dir, const char *name, char *out, size_t cap) {
    if (!dir || dir[0] == '\0' || !name || name[0] == '\0') {
        return false;
    }
    char full[PATH_MAX];
    if (!join_path2(full, sizeof(full), dir, name)) {
        return false;
    }
    if (!is_executable_file(full)) {
        return false;
    }
    copy_cstr(out, cap, full);
    return true;
}

static bool resolve_in_path_list(const char *path_list,
                                 const char *name,
                                 char *out,
                                 size_t cap) {
    if (!path_list || path_list[0] == '\0' || !name || name[0] == '\0') {
        return false;
    }
    if (strchr(path_list, ':') == NULL && is_executable_file(path_list)) {
        if (strcmp(path_basename(path_list), name) == 0) {
            copy_cstr(out, cap, path_list);
            return true;
        }
    }
    const char *p = path_list;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (len > 0u && len < PATH_MAX) {
            char dir[PATH_MAX];
            memcpy(dir, p, len);
            dir[len] = '\0';
            if (resolve_in_dir(dir, name, out, cap)) {
                return true;
            }
        }
        if (!colon) {
            break;
        }
        p = colon + 1;
    }
    return false;
}

static void sanitize_tsv_cell(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t w = 0u;
    for (size_t i = 0u; src[i] != '\0' && w + 1u < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\t' || c == '\r' || c == '\n') {
            dst[w++] = ' ';
        } else if (c >= 0x20u && c != 0x7Fu) {
            dst[w++] = (char)c;
        }
    }
    while (w > 0u && dst[w - 1u] == ' ') {
        w--;
    }
    size_t lead = 0u;
    while (lead < w && dst[lead] == ' ') {
        lead++;
    }
    if (lead > 0u) {
        memmove(dst, dst + lead, w - lead);
        w -= lead;
    }
    dst[w] = '\0';
}

static void trim_inplace(char *s) {
    size_t len = strlen(s);
    while (len > 0u && (s[len - 1u] == '\r' || s[len - 1u] == '\n' ||
                        s[len - 1u] == ' ' || s[len - 1u] == '\t')) {
        s[--len] = '\0';
    }
    size_t lead = 0u;
    while (s[lead] == ' ' || s[lead] == '\t') {
        lead++;
    }
    if (lead > 0u) {
        memmove(s, s + lead, len - lead + 1u);
    }
}

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) |
           ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)read_u32_le(p) | ((uint64_t)read_u32_le(p + 4u) << 32u);
}

static uint64_t read_u64_be(const uint8_t *p) {
    return ((uint64_t)read_u32_be(p) << 32u) | (uint64_t)read_u32_be(p + 4u);
}

static uint32_t read_u32_end(bool is_be, const uint8_t *p) {
    return is_be ? read_u32_be(p) : read_u32_le(p);
}

static uint64_t read_u64_end(bool is_be, const uint8_t *p) {
    return is_be ? read_u64_be(p) : read_u64_le(p);
}

/* =========================================================================
 * Strict Prefix Name Validation & Derivation
 * ========================================================================= */
bool ios_prefix_name_valid(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') {
        return false;
    }
    size_t len = strlen(name);
    if (len == 0u || len > IOS_PREFIX_NAME_MAX) {
        return false;
    }
    if (strstr(name, "..") != NULL) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!isalnum(c) && c != '.' && c != '_' && c != '-') {
            return false;
        }
    }
    return true;
}

bool ios_is_ipa_path(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    char clean[PATH_MAX];
    copy_cstr(clean, sizeof(clean), path);
    strip_trailing_slashes(clean);
    return ends_with_ci(clean, ".ipa");
}

static void sanitize_prefix_stem(const char *raw, char *out, size_t cap) {
    if (!out || cap < 2u) {
        return;
    }
    out[0] = '\0';
    if (!raw || raw[0] == '\0') {
        return;
    }

    char tmp[IOS_PREFIX_NAME_MAX + 2u];
    size_t w = 0u;
    bool prev_dash = false;
    bool prev_dot = false;
    for (size_t i = 0u; raw[i] != '\0' && w < IOS_PREFIX_NAME_MAX; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (isalnum(c)) {
            tmp[w++] = (char)tolower(c);
            prev_dash = false;
            prev_dot = false;
        } else if (c == '_' || c == '-') {
            if (w > 0u && !prev_dash) {
                tmp[w++] = (char)c;
                prev_dash = true;
                prev_dot = false;
            }
        } else if (c == '.') {
            if (w > 0u && !prev_dot) {
                tmp[w++] = '.';
                prev_dot = true;
                prev_dash = false;
            }
        } else {
            if (w > 0u && !prev_dash) {
                tmp[w++] = '-';
                prev_dash = true;
                prev_dot = false;
            }
        }
    }
    while (w > 0u && (tmp[w - 1u] == '-' || tmp[w - 1u] == '_' || tmp[w - 1u] == '.')) {
        w--;
    }
    tmp[w] = '\0';

    for (size_t i = 0u; i + 1u < w; i++) {
        if (tmp[i] == '.' && tmp[i + 1u] == '.') {
            tmp[i + 1u] = '-';
        }
    }

    size_t lead = 0u;
    while (lead < w && (tmp[lead] == '.' || tmp[lead] == '-' || tmp[lead] == '_')) {
        lead++;
    }
    copy_cstr(out, cap, tmp + lead);
}

static void strip_ipa_ext(char *stem) {
    size_t slen = strlen(stem);
    if (slen > 4u && ends_with_ci(stem, ".ipa")) {
        stem[slen - 4u] = '\0';
    }
}

void ios_derive_prefix_name(const char *app_id,
                            const char *target_path,
                            char *out,
                            size_t cap) {
    if (!out || cap < 2u) {
        return;
    }
    out[0] = '\0';

    if (app_id && app_id[0] != '\0' &&
        !equals_ci(app_id, "app") &&
        !equals_ci(app_id, "ios") &&
        !equals_ci(app_id, "ios-app") &&
        !equals_ci(app_id, "touchhle") &&
        !equals_ci(app_id, "darling") &&
        !equals_ci(app_id, "ipa")) {
        char stem[256];
        copy_cstr(stem, sizeof(stem), app_id);
        strip_ipa_ext(stem);
        sanitize_prefix_stem(stem, out, cap);
        if (ios_prefix_name_valid(out)) {
            return;
        }
    }

    if (target_path && target_path[0] != '\0') {
        char clean[PATH_MAX];
        copy_cstr(clean, sizeof(clean), target_path);
        strip_trailing_slashes(clean);
        const char *base = path_basename(clean);
        char stem[256];
        copy_cstr(stem, sizeof(stem), base);
        strip_ipa_ext(stem);
        sanitize_prefix_stem(stem, out, cap);
        if (ios_prefix_name_valid(out)) {
            return;
        }
    }

    copy_cstr(out, cap, "ios-app");
}

/* =========================================================================
 * Bounded Binary Reader Abstraction (Buffer or File Descriptor via pread)
 * ========================================================================= */
typedef struct ios_reader {
    const uint8_t *buf;
    int fd;
    uint64_t size;
} ios_reader_t;

static int ios_reader_read(const ios_reader_t *r, uint64_t offset, uint8_t *dst, size_t n) {
    if (!r || !dst) {
        return -1;
    }
    if (offset > r->size || (uint64_t)n > r->size - offset) {
        return -1;
    }
    if (n == 0u) {
        return 0;
    }
    if (r->buf != NULL) {
        memcpy(dst, r->buf + (size_t)offset, n);
        return 0;
    }
    size_t got = 0u;
    while (got < n) {
        ssize_t nr = pread(r->fd, dst + got, n - got, (off_t)(offset + got));
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (nr == 0) {
            return -1;
        }
        got += (size_t)nr;
    }
    return 0;
}

/* =========================================================================
 * Mach-O Thin 32/64 & Universal Fat + FairPlay DRM Load-Command Inspector
 * ========================================================================= */
static void update_detected_arch(ios_ipa_info_t *out) {
    if (out->has_armv7) {
        copy_cstr(out->arch, sizeof(out->arch), "armv7");
    } else if (out->has_x86_64) {
        copy_cstr(out->arch, sizeof(out->arch), "x86_64");
    } else if (out->has_i386) {
        copy_cstr(out->arch, sizeof(out->arch), "i386");
    } else if (out->has_arm64) {
        copy_cstr(out->arch, sizeof(out->arch), "arm64");
    } else {
        copy_cstr(out->arch, sizeof(out->arch), "unknown");
    }
}

static int inspect_thin_macho_slice(const ios_reader_t *r,
                                    uint64_t base_off,
                                    uint64_t slice_len,
                                    ios_ipa_info_t *out) {
    if (slice_len < 28u) {
        return -1;
    }
    uint8_t hdr[32];
    size_t to_read = (slice_len >= 32u) ? 32u : 28u;
    if (ios_reader_read(r, base_off, hdr, to_read) != 0) {
        return -1;
    }

    uint32_t m_le = read_u32_le(hdr);
    uint32_t m_be = read_u32_be(hdr);
    bool is_64 = false;
    bool is_be = false;

    if (m_le == IOS_MACHO_MAGIC_32) {
        is_64 = false;
        is_be = false;
    } else if (m_be == IOS_MACHO_MAGIC_32) {
        is_64 = false;
        is_be = true;
    } else if (m_le == IOS_MACHO_MAGIC_64) {
        is_64 = true;
        is_be = false;
    } else if (m_be == IOS_MACHO_MAGIC_64) {
        is_64 = true;
        is_be = true;
    } else {
        return -1;
    }

    const uint64_t hdr_size = is_64 ? 32u : 28u;
    if (slice_len < hdr_size) {
        return -1;
    }

    const uint32_t cputype = read_u32_end(is_be, hdr + 4u);
    const uint32_t ncmds = read_u32_end(is_be, hdr + 16u);
    const uint32_t sizeofcmds = read_u32_end(is_be, hdr + 20u);

    if (ncmds > IOS_MAX_MACHO_NCMDS) {
        return -1;
    }
    if ((uint64_t)sizeofcmds > slice_len - hdr_size) {
        return -1;
    }

    if (cputype == IOS_CPU_TYPE_ARM) {
        out->has_armv7 = true;
    } else if (cputype == IOS_CPU_TYPE_X86_64) {
        out->has_x86_64 = true;
    } else if (cputype == IOS_CPU_TYPE_I386) {
        out->has_i386 = true;
    } else if (cputype == IOS_CPU_TYPE_ARM64 || cputype == IOS_CPU_TYPE_ARM64_32) {
        out->has_arm64 = true;
    }

    /* Walk `ncmds` load commands checking `LC_ENCRYPTION_INFO` (0x21) and
     * `LC_ENCRYPTION_INFO_64` (0x2C) for FairPlay DRM (`cryptid != 0` at +16). */
    uint64_t lc_pos = 0u;
    const uint64_t cmds_base = base_off + hdr_size;
    for (uint32_t i = 0u; i < ncmds; i++) {
        if (lc_pos + 8u > (uint64_t)sizeofcmds) {
            return -1;
        }
        uint8_t lc_hdr[8];
        if (ios_reader_read(r, cmds_base + lc_pos, lc_hdr, sizeof(lc_hdr)) != 0) {
            return -1;
        }
        const uint32_t cmd = read_u32_end(is_be, lc_hdr);
        const uint32_t cmdsize = read_u32_end(is_be, lc_hdr + 4u);
        if (cmdsize < 8u || (uint64_t)cmdsize > (uint64_t)sizeofcmds - lc_pos) {
            return -1;
        }

        if (cmd == IOS_LC_ENCRYPTION_INFO || cmd == IOS_LC_ENCRYPTION_INFO_64) {
            const uint32_t min_sz = (cmd == IOS_LC_ENCRYPTION_INFO_64) ? 24u : 20u;
            if (cmdsize < min_sz) {
                return -1;
            }
            uint8_t crypt_buf[4];
            if (ios_reader_read(r, cmds_base + lc_pos + 16u, crypt_buf, sizeof(crypt_buf)) != 0) {
                return -1;
            }
            const uint32_t cryptid = read_u32_end(is_be, crypt_buf);
            if (cryptid != 0u) {
                out->fairplay_encrypted = true;
                out->cryptid = cryptid;
            }
        }
        lc_pos += (uint64_t)cmdsize;
    }

    return 0;
}

static ios_ipa_class_t classify_macho_result(ios_ipa_info_t *out,
                                             char *err_buf,
                                             size_t err_cap) {
    out->has_macho = true;
    update_detected_arch(out);

    if (out->fairplay_encrypted) {
        out->ipa_class = IOS_IPA_FAIRPLAY_ENCRYPTED;
        copy_cstr(err_buf, err_cap, "ipa_fairplay_drm_encrypted");
        return IOS_IPA_FAIRPLAY_ENCRYPTED;
    }
    if (out->has_armv7) {
        out->ipa_class = IOS_IPA_ARMV7_TOUCHHLE;
        copy_cstr(out->arch, sizeof(out->arch), "armv7");
        return IOS_IPA_ARMV7_TOUCHHLE;
    }
    if (out->has_x86_64 || out->has_i386) {
        out->ipa_class = IOS_IPA_X86_64_SIMULATOR;
        copy_cstr(out->arch, sizeof(out->arch), out->has_x86_64 ? "x86_64" : "i386");
        return IOS_IPA_X86_64_SIMULATOR;
    }
    if (out->has_arm64) {
        out->ipa_class = IOS_IPA_ARM64_UNSUPPORTED;
        copy_cstr(out->arch, sizeof(out->arch), "arm64");
        copy_cstr(err_buf, err_cap, "ios_arm64_uikit_unsupported");
        return IOS_IPA_ARM64_UNSUPPORTED;
    }

    out->ipa_class = IOS_IPA_INVALID;
    copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
    return IOS_IPA_INVALID;
}

static ios_ipa_class_t inspect_macho_reader(const ios_reader_t *r,
                                            uint64_t base_off,
                                            uint64_t total_len,
                                            ios_ipa_info_t *out,
                                            char *err_buf,
                                            size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!r || !out || total_len < 8u || base_off > r->size || total_len > r->size - base_off) {
        if (out) {
            out->ipa_class = IOS_IPA_INVALID;
        }
        copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
        return IOS_IPA_INVALID;
    }

    uint8_t magic8[8];
    if (ios_reader_read(r, base_off, magic8, sizeof(magic8)) != 0) {
        out->ipa_class = IOS_IPA_INVALID;
        copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
        return IOS_IPA_INVALID;
    }

    const uint32_t m_le = read_u32_le(magic8);
    const uint32_t m_be = read_u32_be(magic8);

    /* 1. Thin 32-bit or 64-bit Mach-O */
    if (m_le == IOS_MACHO_MAGIC_32 || m_be == IOS_MACHO_MAGIC_32 ||
        m_le == IOS_MACHO_MAGIC_64 || m_be == IOS_MACHO_MAGIC_64) {
        if (inspect_thin_macho_slice(r, base_off, total_len, out) != 0) {
            out->ipa_class = IOS_IPA_INVALID;
            copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
            return IOS_IPA_INVALID;
        }
        return classify_macho_result(out, err_buf, err_cap);
    }

    /* 2. Universal Fat Mach-O (32-bit `0xCAFEBABE` or 64-bit `0xCAFEBABF`, BE or LE) */
    if (m_be == IOS_MACHO_FAT_MAGIC_32 || m_le == IOS_MACHO_FAT_MAGIC_32 ||
        m_be == IOS_MACHO_FAT_MAGIC_64 || m_le == IOS_MACHO_FAT_MAGIC_64) {
        const bool is_be = (m_be == IOS_MACHO_FAT_MAGIC_32 || m_be == IOS_MACHO_FAT_MAGIC_64);
        const bool is_fat64 = (m_be == IOS_MACHO_FAT_MAGIC_64 || m_le == IOS_MACHO_FAT_MAGIC_64);
        const uint32_t nfat = read_u32_end(is_be, magic8 + 4u);

        /* Distinguish Java `.class` files (`0xCAFEBABE` + major >= 45). */
        if (m_be == IOS_MACHO_FAT_MAGIC_32 && nfat >= 45u) {
            out->ipa_class = IOS_IPA_INVALID;
            copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
            return IOS_IPA_INVALID;
        }
        if (nfat == 0u || nfat > IOS_MAX_FAT_ARCHES) {
            out->ipa_class = IOS_IPA_INVALID;
            copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
            return IOS_IPA_INVALID;
        }

        const uint64_t entry_sz = is_fat64 ? 32u : 20u;
        const uint64_t fat_hdr_end = 8u + (uint64_t)nfat * entry_sz;
        if (fat_hdr_end > total_len) {
            out->ipa_class = IOS_IPA_INVALID;
            copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
            return IOS_IPA_INVALID;
        }

        /* Inspect EVERY fat slice so FairPlay DRM on ANY slice is caught! */
        for (uint32_t i = 0u; i < nfat; i++) {
            uint8_t fentry[32];
            if (ios_reader_read(r, base_off + 8u + (uint64_t)i * entry_sz,
                                fentry, (size_t)entry_sz) != 0) {
                out->ipa_class = IOS_IPA_INVALID;
                copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
                return IOS_IPA_INVALID;
            }
            const uint64_t slice_off = is_fat64
                                           ? read_u64_end(is_be, fentry + 8u)
                                           : (uint64_t)read_u32_end(is_be, fentry + 8u);
            const uint64_t slice_sz = is_fat64
                                          ? read_u64_end(is_be, fentry + 16u)
                                          : (uint64_t)read_u32_end(is_be, fentry + 12u);

            if (slice_off < fat_hdr_end || slice_off > total_len ||
                slice_sz < 28u || slice_sz > total_len - slice_off) {
                out->ipa_class = IOS_IPA_INVALID;
                copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
                return IOS_IPA_INVALID;
            }

            if (inspect_thin_macho_slice(r, base_off + slice_off, slice_sz, out) != 0) {
                out->ipa_class = IOS_IPA_INVALID;
                copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
                return IOS_IPA_INVALID;
            }
        }
        return classify_macho_result(out, err_buf, err_cap);
    }

    out->ipa_class = IOS_IPA_INVALID;
    copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
    return IOS_IPA_INVALID;
}

ios_ipa_class_t ios_inspect_macho_buf(const uint8_t *buf,
                                      size_t len,
                                      ios_ipa_info_t *out,
                                      char *err_buf,
                                      size_t err_cap) {
    if (out) {
        memset(out, 0, sizeof(*out));
        copy_cstr(out->arch, sizeof(out->arch), "unknown");
    }
    if (!buf || !out) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return IOS_IPA_INVALID;
    }
    ios_reader_t r;
    r.buf = buf;
    r.fd = -1;
    r.size = (uint64_t)len;
    return inspect_macho_reader(&r, 0u, (uint64_t)len, out, err_buf, err_cap);
}

/* =========================================================================
 * Pure C11 Zero-Dependency `.ipa` ZIP + `Info.plist` Inspector
 * ========================================================================= */
static bool ios_bundle_exec_name_valid(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    size_t len = strlen(name);
    if (len == 0u || len > 127u) {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 || strstr(name, "..") != NULL) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
        if (c == '/' || c == '\\') {
            return false;
        }
    }
    return true;
}

static bool zip_entry_name_safe(const char *name, size_t len) {
    if (!name || len == 0u) {
        return false;
    }
    if (name[0] == '/' || name[0] == '\\') {
        return false;
    }
    if (memchr(name, '\0', len) != NULL) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20u || c == 0x7Fu || c == '\\') {
            return false;
        }
        if (c == '.' && i + 1u < len && name[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

static int zip_resolve_entry_data(const ios_reader_t *r,
                                  uint64_t local_off,
                                  uint64_t max_end,
                                  uint32_t data_len,
                                  uint64_t *out_data_off) {
    if (local_off + 30u > max_end) {
        return -1;
    }
    uint8_t lfh[30];
    if (ios_reader_read(r, local_off, lfh, sizeof(lfh)) != 0) {
        return -1;
    }
    if (read_u32_le(lfh) != IOS_ZIP_LFH_SIG) {
        return -1;
    }
    uint64_t lfh_name_len = read_u16_le(lfh + 26u);
    uint64_t lfh_extra_len = read_u16_le(lfh + 28u);
    uint64_t data_off = local_off + 30u + lfh_name_len + lfh_extra_len;
    if (data_off > max_end || (uint64_t)data_len > max_end - data_off) {
        return -1;
    }
    *out_data_off = data_off;
    return 0;
}

static bool decode_xml_entities(const char *src, size_t src_len, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0u) {
        return false;
    }
    dst[0] = '\0';
    size_t w = 0u;
    for (size_t i = 0u; i < src_len; ) {
        if (src[i] == '\0') {
            dst[0] = '\0';
            return false;
        }
        if (src[i] == '&') {
            const char *semi = memchr(src + i, ';', src_len - i);
            if (semi) {
                size_t elen = (size_t)(semi - (src + i)) + 1u;
                char decoded = '\0';
                bool matched = false;
                if (elen == 5u && memcmp(src + i, "&amp;", 5u) == 0) {
                    decoded = '&';
                    matched = true;
                } else if (elen == 4u && memcmp(src + i, "&lt;", 4u) == 0) {
                    decoded = '<';
                    matched = true;
                } else if (elen == 4u && memcmp(src + i, "&gt;", 4u) == 0) {
                    decoded = '>';
                    matched = true;
                } else if (elen == 6u && memcmp(src + i, "&quot;", 6u) == 0) {
                    decoded = '"';
                    matched = true;
                } else if (elen == 6u && memcmp(src + i, "&apos;", 6u) == 0) {
                    decoded = '\'';
                    matched = true;
                }
                if (matched) {
                    if (w + 1u < dst_cap) {
                        dst[w++] = decoded;
                    }
                    i += elen;
                    continue;
                }
            }
        }
        if (w + 1u < dst_cap) {
            dst[w++] = src[i];
        }
        i++;
    }
    dst[w] = '\0';
    return true;
}

static size_t skip_xml_ws_and_comments(const char *xml, size_t len, size_t pos) {
    while (pos < len) {
        while (pos < len && (xml[pos] == ' ' || xml[pos] == '\t' ||
                             xml[pos] == '\r' || xml[pos] == '\n')) {
            pos++;
        }
        if (pos + 4u <= len && memcmp(xml + pos, "<!--", 4u) == 0) {
            size_t end = pos + 4u;
            bool closed = false;
            while (end + 3u <= len) {
                if (memcmp(xml + end, "-->", 3u) == 0) {
                    pos = end + 3u;
                    closed = true;
                    break;
                }
                end++;
            }
            if (!closed) {
                return len;
            }
            continue;
        }
        break;
    }
    return pos;
}

static bool match_open_tag(const char *xml,
                           size_t len,
                           size_t pos,
                           const char *tag,
                           size_t *after_tag,
                           bool *self_closing) {
    size_t tlen = strlen(tag);
    if (pos + 1u + tlen >= len || xml[pos] != '<') {
        return false;
    }
    if (memcmp(xml + pos + 1u, tag, tlen) != 0) {
        return false;
    }
    char next = xml[pos + 1u + tlen];
    if (next != '>' && next != '/' && next != ' ' && next != '\t' && next != '\r' && next != '\n') {
        return false;
    }
    size_t close = pos + 1u + tlen;
    while (close < len && xml[close] != '>') {
        close++;
    }
    if (close >= len) {
        return false;
    }
    if (self_closing) {
        *self_closing = (close > pos + 1u && xml[close - 1u] == '/');
    }
    if (after_tag) {
        *after_tag = close + 1u;
    }
    return true;
}

static bool find_close_tag(const char *xml,
                           size_t len,
                           size_t from,
                           const char *close_tag,
                           size_t *tag_start,
                           size_t *after_tag) {
    size_t clen = strlen(close_tag);
    for (size_t i = from; i + clen <= len; i++) {
        if (memcmp(xml + i, close_tag, clen) == 0) {
            if (tag_start) {
                *tag_start = i;
            }
            if (after_tag) {
                *after_tag = i + clen;
            }
            return true;
        }
    }
    return false;
}

static int parse_ios_xml_plist(const char *xml, size_t len, ios_ipa_info_t *out) {
    if (!xml || len == 0u || !out) {
        return -1;
    }
    if (memchr(xml, '\0', len) != NULL) {
        return -1;
    }

    int dict_depth = 0;
    bool seen_dict = false;
    bool has_bundle_name = false;
    size_t pos = 0u;

    while (pos < len) {
        pos = skip_xml_ws_and_comments(xml, len, pos);
        if (pos >= len) {
            break;
        }
        if (xml[pos] != '<') {
            pos++;
            continue;
        }
        if (pos + 2u <= len && xml[pos + 1u] == '?') {
            size_t end = pos + 2u;
            while (end + 2u <= len && !(xml[end] == '?' && xml[end + 1u] == '>')) {
                end++;
            }
            pos = (end + 2u <= len) ? (end + 2u) : len;
            continue;
        }
        if (pos + 2u <= len && xml[pos + 1u] == '!') {
            size_t end = pos + 2u;
            while (end < len && xml[end] != '>') {
                end++;
            }
            pos = (end < len) ? (end + 1u) : len;
            continue;
        }

        size_t after = 0u;
        bool self_close = false;
        if (match_open_tag(xml, len, pos, "dict", &after, &self_close)) {
            seen_dict = true;
            if (!self_close) {
                dict_depth++;
            }
            pos = after;
            continue;
        }
        if (pos + 7u <= len && memcmp(xml + pos, "</dict>", 7u) == 0) {
            if (dict_depth > 0) {
                dict_depth--;
            }
            pos += 7u;
            continue;
        }

        if (dict_depth == 1 && match_open_tag(xml, len, pos, "key", &after, &self_close)) {
            if (self_close) {
                pos = after;
                continue;
            }
            size_t k_end = 0u;
            size_t k_after = 0u;
            if (!find_close_tag(xml, len, after, "</key>", &k_end, &k_after)) {
                return -1;
            }
            char key_buf[128];
            if (!decode_xml_entities(xml + after, k_end - after, key_buf, sizeof(key_buf))) {
                return -1;
            }
            char key_clean[128];
            sanitize_tsv_cell(key_buf, key_clean, sizeof(key_clean));
            pos = skip_xml_ws_and_comments(xml, len, k_after);

            bool want_exec = (strcmp(key_clean, "CFBundleExecutable") == 0);
            bool want_name = (strcmp(key_clean, "CFBundleName") == 0);
            bool want_disp = (strcmp(key_clean, "CFBundleDisplayName") == 0);
            bool want_id = (strcmp(key_clean, "CFBundleIdentifier") == 0);

            if ((want_exec || want_name || want_disp || want_id) &&
                match_open_tag(xml, len, pos, "string", &after, &self_close)) {
                if (self_close) {
                    pos = after;
                    continue;
                }
                size_t v_end = 0u;
                size_t v_after = 0u;
                if (!find_close_tag(xml, len, after, "</string>", &v_end, &v_after)) {
                    return -1;
                }
                char val_buf[256];
                if (!decode_xml_entities(xml + after, v_end - after, val_buf, sizeof(val_buf))) {
                    return -1;
                }
                if (want_exec && out->bundle_executable[0] == '\0') {
                    copy_cstr(out->bundle_executable, sizeof(out->bundle_executable), val_buf);
                } else if (want_name) {
                    sanitize_tsv_cell(val_buf, out->bundle_name, sizeof(out->bundle_name));
                    has_bundle_name = (out->bundle_name[0] != '\0');
                } else if (want_disp && !has_bundle_name) {
                    sanitize_tsv_cell(val_buf, out->bundle_name, sizeof(out->bundle_name));
                } else if (want_id && out->bundle_identifier[0] == '\0') {
                    sanitize_tsv_cell(val_buf, out->bundle_identifier, sizeof(out->bundle_identifier));
                }
                pos = v_after;
            }
            continue;
        }

        size_t gt = pos + 1u;
        while (gt < len && xml[gt] != '>') {
            gt++;
        }
        pos = (gt < len) ? (gt + 1u) : len;
    }

    return seen_dict ? 0 : -1;
}

typedef struct ipa_zip_rec {
    bool found;
    uint16_t comp_method;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t local_off;
    char name[256];
} ipa_zip_rec_t;

static bool extract_payload_app_dir(const char *ename,
                                    char *out_bundle_dir,
                                    size_t dir_cap,
                                    char *out_stem,
                                    size_t stem_cap) {
    if (strncmp(ename, "Payload/", 8u) != 0) {
        return false;
    }
    const char *seg = ename + 8u;
    const char *slash = strchr(seg, '/');
    size_t seg_len = slash ? (size_t)(slash - seg) : strlen(seg);
    if (seg_len <= 4u || seg_len >= 140u) {
        return false;
    }
    char app_seg[144];
    memcpy(app_seg, seg, seg_len);
    app_seg[seg_len] = '\0';
    if (!ends_with_ci(app_seg, ".app")) {
        return false;
    }
    if (out_bundle_dir && dir_cap > 0u) {
        if (!join_path2(out_bundle_dir, dir_cap, "Payload", app_seg)) {
            return false;
        }
    }
    if (out_stem && stem_cap > 0u) {
        app_seg[seg_len - 4u] = '\0';
        copy_cstr(out_stem, stem_cap, app_seg);
    }
    return true;
}

static bool probe_macho_magic_at(const ios_reader_t *r, uint64_t data_off, uint32_t data_len) {
    if (data_len < 28u) {
        return false;
    }
    uint8_t m8[8];
    if (ios_reader_read(r, data_off, m8, sizeof(m8)) != 0) {
        return false;
    }
    uint32_t m_le = read_u32_le(m8);
    uint32_t m_be = read_u32_be(m8);
    if (m_le == IOS_MACHO_MAGIC_32 || m_be == IOS_MACHO_MAGIC_32 ||
        m_le == IOS_MACHO_MAGIC_64 || m_be == IOS_MACHO_MAGIC_64 ||
        m_le == IOS_MACHO_FAT_MAGIC_32 || m_be == IOS_MACHO_FAT_MAGIC_64 ||
        m_le == IOS_MACHO_FAT_MAGIC_64) {
        return true;
    }
    if (m_be == IOS_MACHO_FAT_MAGIC_32) {
        uint32_t nfat = read_u32_be(m8 + 4u);
        return (nfat >= 1u && nfat < 45u);
    }
    return false;
}

static ios_ipa_class_t inspect_ipa_reader(const ios_reader_t *r,
                                          ios_ipa_info_t *out,
                                          char *err_buf,
                                          size_t err_cap) {
    if (out) {
        memset(out, 0, sizeof(*out));
        copy_cstr(out->arch, sizeof(out->arch), "unknown");
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!r || !out) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return IOS_IPA_INVALID;
    }
    if (r->size < 22u) {
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }

    size_t max_tail = 22u + IOS_ZIP_MAX_COMMENT;
    size_t tail_len = (r->size > (uint64_t)max_tail) ? max_tail : (size_t)r->size;
    uint64_t tail_off = r->size - (uint64_t)tail_len;

    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) {
        copy_cstr(err_buf, err_cap, "ipa_oom");
        return IOS_IPA_INVALID;
    }
    if (ios_reader_read(r, tail_off, tail, tail_len) != 0) {
        free(tail);
        copy_cstr(err_buf, err_cap, "ipa_read_failed");
        return IOS_IPA_INVALID;
    }

    bool found_eocd = false;
    size_t eocd_idx = 0u;
    for (size_t i = tail_len - 22u; ; i--) {
        if (read_u32_le(tail + i) == IOS_ZIP_EOCD_SIG) {
            uint16_t comment_len = read_u16_le(tail + i + 20u);
            if (i + 22u + (size_t)comment_len == tail_len) {
                found_eocd = true;
                eocd_idx = i;
                break;
            }
        }
        if (i == 0u) {
            break;
        }
    }
    if (!found_eocd) {
        free(tail);
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }

    const uint8_t *eocd = tail + eocd_idx;
    const uint64_t eocd_off = tail_off + (uint64_t)eocd_idx;
    const uint16_t disk_num = read_u16_le(eocd + 4u);
    const uint16_t cd_disk = read_u16_le(eocd + 6u);
    const uint16_t entries_disk = read_u16_le(eocd + 8u);
    const uint16_t total_entries = read_u16_le(eocd + 10u);
    const uint32_t cd_size = read_u32_le(eocd + 12u);
    const uint32_t cd_offset = read_u32_le(eocd + 16u);

    /* Reject ZIP64 (>64k entries) or 0xFFFF sentinel explicitly. */
    bool has_zip64_loc = (eocd_idx >= 20u &&
                          read_u32_le(tail + eocd_idx - 20u) == IOS_ZIP64_LOC_SIG);
    free(tail);

    if (disk_num != 0u || cd_disk != 0u || entries_disk != total_entries) {
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }
    if (total_entries == 0u) {
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }
    if (total_entries > IOS_ZIP_MAX_ENTRIES || has_zip64_loc) {
        copy_cstr(err_buf, err_cap, "ipa_zip_entry_limit");
        return IOS_IPA_INVALID;
    }
    if (cd_size == 0u || cd_size > IOS_ZIP_MAX_CD_BYTES) {
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }
    if ((uint64_t)cd_offset > eocd_off || (uint64_t)cd_size > eocd_off - (uint64_t)cd_offset) {
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }

    uint8_t *cd = (uint8_t *)malloc(cd_size);
    if (!cd) {
        copy_cstr(err_buf, err_cap, "ipa_oom");
        return IOS_IPA_INVALID;
    }
    if (ios_reader_read(r, (uint64_t)cd_offset, cd, cd_size) != 0) {
        free(cd);
        copy_cstr(err_buf, err_cap, "ipa_read_failed");
        return IOS_IPA_INVALID;
    }

    /* Pass 1: Validate EVERY Central Directory entry (traversal, offsets, bounds)
     * and locate `Payload/<Bundle>.app/Info.plist`. */
    ipa_zip_rec_t plist_rec;
    memset(&plist_rec, 0, sizeof(plist_rec));
    char bundle_dir[160] = "";
    char bundle_stem[128] = "";

    size_t cd_pos = 0u;
    for (uint32_t idx = 0u; idx < total_entries; idx++) {
        if (cd_pos > cd_size || cd_size - cd_pos < 46u) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
            return IOS_IPA_INVALID;
        }
        const uint8_t *hdr = cd + cd_pos;
        if (read_u32_le(hdr) != IOS_ZIP_CD_SIG) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
            return IOS_IPA_INVALID;
        }
        const uint16_t comp_method = read_u16_le(hdr + 10u);
        const uint32_t comp_size = read_u32_le(hdr + 20u);
        const uint32_t uncomp_size = read_u32_le(hdr + 24u);
        const uint16_t name_len = read_u16_le(hdr + 28u);
        const uint16_t extra_len = read_u16_le(hdr + 30u);
        const uint16_t comment_len = read_u16_le(hdr + 32u);
        const uint32_t local_off = read_u32_le(hdr + 42u);

        const size_t tail_fields = (size_t)name_len + (size_t)extra_len + (size_t)comment_len;
        if (tail_fields > cd_size - (cd_pos + 46u)) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
            return IOS_IPA_INVALID;
        }

        const char *ename = (const char *)(hdr + 46u);
        if (!zip_entry_name_safe(ename, name_len)) {
            out->path_traversal = true;
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_zip_path_traversal");
            return IOS_IPA_INVALID;
        }
        if ((uint64_t)local_off + 30u > (uint64_t)cd_offset ||
            (uint64_t)comp_size > (uint64_t)cd_offset - (uint64_t)local_off) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
            return IOS_IPA_INVALID;
        }
        if (name_len >= 1024u) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
            return IOS_IPA_INVALID;
        }

        char name_buf[1024];
        memcpy(name_buf, ename, name_len);
        name_buf[name_len] = '\0';

        char cand_dir[160];
        char cand_stem[128];
        if (extract_payload_app_dir(name_buf, cand_dir, sizeof(cand_dir),
                                    cand_stem, sizeof(cand_stem))) {
            size_t dlen = strlen(cand_dir);
            if (bundle_dir[0] == '\0') {
                copy_cstr(bundle_dir, sizeof(bundle_dir), cand_dir);
                copy_cstr(bundle_stem, sizeof(bundle_stem), cand_stem);
            }
            if (!plist_rec.found &&
                strncmp(name_buf, cand_dir, dlen) == 0 &&
                strcmp(name_buf + dlen, "/Info.plist") == 0) {
                copy_cstr(bundle_dir, sizeof(bundle_dir), cand_dir);
                copy_cstr(bundle_stem, sizeof(bundle_stem), cand_stem);
                plist_rec.found = true;
                plist_rec.comp_method = comp_method;
                plist_rec.comp_size = comp_size;
                plist_rec.uncomp_size = uncomp_size;
                plist_rec.local_off = local_off;
                copy_cstr(plist_rec.name, sizeof(plist_rec.name), name_buf);
            }
        }

        cd_pos += 46u + tail_fields;
    }

    out->valid_zip = true;
    out->entry_count = total_entries;

    if (bundle_dir[0] == '\0' || !plist_rec.found) {
        free(cd);
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }
    out->has_info_plist = true;
    copy_cstr(out->bundle_dir, sizeof(out->bundle_dir), bundle_dir);

    /* Parse stored uncompressed `Info.plist` (XML or detect binary `bplist00`). */
    if (plist_rec.comp_method == 0u && plist_rec.uncomp_size > 0u) {
        if (plist_rec.uncomp_size > IOS_MAX_PLIST_BYTES) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
            return IOS_IPA_INVALID;
        }
        uint64_t plist_data_off = 0u;
        if (zip_resolve_entry_data(r, (uint64_t)plist_rec.local_off, (uint64_t)cd_offset,
                                   plist_rec.uncomp_size, &plist_data_off) != 0) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
            return IOS_IPA_INVALID;
        }
        char *pbuf = (char *)malloc((size_t)plist_rec.uncomp_size + 1u);
        if (!pbuf) {
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_oom");
            return IOS_IPA_INVALID;
        }
        if (ios_reader_read(r, plist_data_off, (uint8_t *)pbuf,
                            (size_t)plist_rec.uncomp_size) != 0) {
            free(pbuf);
            free(cd);
            copy_cstr(err_buf, err_cap, "ipa_read_failed");
            return IOS_IPA_INVALID;
        }
        pbuf[plist_rec.uncomp_size] = '\0';

        if (plist_rec.uncomp_size >= 6u && memcmp(pbuf, "bplist", 6u) == 0) {
            out->plist_is_binary = true;
        } else {
            if (parse_ios_xml_plist(pbuf, (size_t)plist_rec.uncomp_size, out) != 0) {
                free(pbuf);
                free(cd);
                copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
                return IOS_IPA_INVALID;
            }
            if (out->bundle_executable[0] != '\0' &&
                !ios_bundle_exec_name_valid(out->bundle_executable)) {
                free(pbuf);
                free(cd);
                copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
                return IOS_IPA_INVALID;
            }
        }
        free(pbuf);
    }

    if (out->bundle_executable[0] == '\0' && bundle_stem[0] != '\0') {
        copy_cstr(out->bundle_executable, sizeof(out->bundle_executable), bundle_stem);
    }
    if (out->bundle_name[0] == '\0' && bundle_stem[0] != '\0') {
        copy_cstr(out->bundle_name, sizeof(out->bundle_name), bundle_stem);
    }

    /* Pass 2: Locate the main Mach-O executable inside `Payload/<Bundle>.app/`. */
    char want_exec_path[320] = "";
    char want_stem_path[320] = "";
    (void)join_path2(want_exec_path, sizeof(want_exec_path), bundle_dir, out->bundle_executable);
    (void)join_path2(want_stem_path, sizeof(want_stem_path), bundle_dir, bundle_stem);

    ipa_zip_rec_t exact_exec;
    ipa_zip_rec_t stem_exec;
    ipa_zip_rec_t fallback_macho;
    memset(&exact_exec, 0, sizeof(exact_exec));
    memset(&stem_exec, 0, sizeof(stem_exec));
    memset(&fallback_macho, 0, sizeof(fallback_macho));

    const size_t bdir_len = strlen(bundle_dir);
    cd_pos = 0u;
    for (uint32_t idx = 0u; idx < total_entries; idx++) {
        const uint8_t *hdr = cd + cd_pos;
        const uint16_t comp_method = read_u16_le(hdr + 10u);
        const uint32_t comp_size = read_u32_le(hdr + 20u);
        const uint32_t uncomp_size = read_u32_le(hdr + 24u);
        const uint16_t name_len = read_u16_le(hdr + 28u);
        const uint16_t extra_len = read_u16_le(hdr + 30u);
        const uint16_t comment_len = read_u16_le(hdr + 32u);
        const uint32_t local_off = read_u32_le(hdr + 42u);
        const char *ename = (const char *)(hdr + 46u);

        char name_buf[1024];
        memcpy(name_buf, ename, name_len);
        name_buf[name_len] = '\0';

        if (!exact_exec.found && want_exec_path[0] != '\0' &&
            strcmp(name_buf, want_exec_path) == 0) {
            exact_exec.found = true;
            exact_exec.comp_method = comp_method;
            exact_exec.comp_size = comp_size;
            exact_exec.uncomp_size = uncomp_size;
            exact_exec.local_off = local_off;
            copy_cstr(exact_exec.name, sizeof(exact_exec.name), name_buf);
        }
        if (!stem_exec.found && want_stem_path[0] != '\0' &&
            strcmp(name_buf, want_stem_path) == 0) {
            stem_exec.found = true;
            stem_exec.comp_method = comp_method;
            stem_exec.comp_size = comp_size;
            stem_exec.uncomp_size = uncomp_size;
            stem_exec.local_off = local_off;
            copy_cstr(stem_exec.name, sizeof(stem_exec.name), name_buf);
        }
        if (!fallback_macho.found &&
            comp_method == 0u && uncomp_size >= 28u &&
            strncmp(name_buf, bundle_dir, bdir_len) == 0 &&
            name_buf[bdir_len] == '/') {
            const char *leaf = name_buf + bdir_len + 1u;
            if (leaf[0] != '\0' && strchr(leaf, '/') == NULL &&
                strcmp(leaf, "Info.plist") != 0) {
                uint64_t data_off = 0u;
                if (zip_resolve_entry_data(r, (uint64_t)local_off, (uint64_t)cd_offset,
                                           uncomp_size, &data_off) == 0 &&
                    probe_macho_magic_at(r, data_off, uncomp_size)) {
                    fallback_macho.found = true;
                    fallback_macho.comp_method = comp_method;
                    fallback_macho.comp_size = comp_size;
                    fallback_macho.uncomp_size = uncomp_size;
                    fallback_macho.local_off = local_off;
                    copy_cstr(fallback_macho.name, sizeof(fallback_macho.name), name_buf);
                }
            }
        }

        cd_pos += 46u + (size_t)name_len + (size_t)extra_len + (size_t)comment_len;
    }

    free(cd);

    const ipa_zip_rec_t *chosen = NULL;
    if (exact_exec.found && exact_exec.comp_method == 0u) {
        chosen = &exact_exec;
    } else if (stem_exec.found && stem_exec.comp_method == 0u) {
        chosen = &stem_exec;
    } else if (fallback_macho.found) {
        chosen = &fallback_macho;
    } else if (exact_exec.found || stem_exec.found) {
        /* Executable entry exists but is compressed (non-stored) and no stored Mach-O fallback. */
        copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
        return IOS_IPA_INVALID;
    } else {
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }

    copy_cstr(out->macho_entry, sizeof(out->macho_entry), chosen->name);
    uint64_t macho_data_off = 0u;
    if (zip_resolve_entry_data(r, (uint64_t)chosen->local_off, (uint64_t)cd_offset,
                               chosen->uncomp_size, &macho_data_off) != 0) {
        copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
        return IOS_IPA_INVALID;
    }

    return inspect_macho_reader(r, macho_data_off, (uint64_t)chosen->uncomp_size,
                                out, err_buf, err_cap);
}

ios_ipa_class_t ios_inspect_ipa_buf(const uint8_t *buf,
                                    size_t len,
                                    ios_ipa_info_t *out,
                                    char *err_buf,
                                    size_t err_cap) {
    if (!buf || !out) {
        if (out) {
            memset(out, 0, sizeof(*out));
        }
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return IOS_IPA_INVALID;
    }
    ios_reader_t r;
    r.buf = buf;
    r.fd = -1;
    r.size = (uint64_t)len;
    return inspect_ipa_reader(&r, out, err_buf, err_cap);
}

ios_ipa_class_t ios_inspect_ipa_file(const char *path,
                                     ios_ipa_info_t *out,
                                     char *err_buf,
                                     size_t err_cap) {
    if (out) {
        memset(out, 0, sizeof(*out));
        copy_cstr(out->arch, sizeof(out->arch), "unknown");
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!path || path[0] == '\0' || !out) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return IOS_IPA_INVALID;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        copy_cstr(err_buf, err_cap, (errno == ENOENT) ? "ipa_not_found" : "ipa_read_failed");
        return IOS_IPA_INVALID;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        copy_cstr(err_buf, err_cap, "ipa_invalid_bundle");
        return IOS_IPA_INVALID;
    }

    ios_reader_t r;
    r.buf = NULL;
    r.fd = fd;
    r.size = (uint64_t)st.st_size;
    ios_ipa_class_t cls = inspect_ipa_reader(&r, out, err_buf, err_cap);
    close(fd);
    return cls;
}

int ios_select_launch_backend(const ios_ipa_info_t *info,
                              const ios_runtime_info_t *rt,
                              ios_launch_backend_t *out_backend,
                              char *err_buf,
                              size_t err_cap) {
    if (out_backend) {
        *out_backend = IOS_BACKEND_NONE;
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!info) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }

    switch (info->ipa_class) {
        case IOS_IPA_FAIRPLAY_ENCRYPTED:
            copy_cstr(err_buf, err_cap, "ipa_fairplay_drm_encrypted");
            return -1;

        case IOS_IPA_ARM64_UNSUPPORTED:
            copy_cstr(err_buf, err_cap, "ios_arm64_uikit_unsupported");
            return -1;

        case IOS_IPA_ARMV7_TOUCHHLE:
            if (!rt || !rt->touchhle_available) {
                copy_cstr(err_buf, err_cap, "ios_touchhle_unavailable");
                return -1;
            }
            if (out_backend) {
                *out_backend = IOS_BACKEND_TOUCHHLE;
            }
            return 0;

        case IOS_IPA_X86_64_SIMULATOR:
            if (!rt || !rt->sim_darling_available) {
                copy_cstr(err_buf, err_cap, "ios_darling_unavailable");
                return -1;
            }
            if (out_backend) {
                *out_backend = IOS_BACKEND_DARLING;
            }
            return 0;

        case IOS_IPA_INVALID:
        default:
            copy_cstr(err_buf, err_cap, "ipa_invalid_macho");
            return -1;
    }
}

/* =========================================================================
 * Dual-Backend Runtime Detection (`touchHLE` + `Darling` Simulator)
 * ========================================================================= */
static bool detect_tool_in_ios_env(const char *sysroot,
                                   const char *path_override,
                                   const char *env_ios_path,
                                   const char *const *names,
                                   size_t n_names,
                                   const char *const *sysroot_rels,
                                   size_t n_rels,
                                   char *out_bin,
                                   size_t out_cap) {
    if (env_ios_path && env_ios_path[0] != '\0') {
        for (size_t i = 0u; i < n_names; i++) {
            if (resolve_in_path_list(env_ios_path, names[i], out_bin, out_cap)) {
                return true;
            }
        }
    }
    if (path_override && path_override[0] != '\0') {
        for (size_t i = 0u; i < n_names; i++) {
            if (resolve_in_path_list(path_override, names[i], out_bin, out_cap)) {
                return true;
            }
        }
    }
    for (size_t i = 0u; i < n_rels; i++) {
        char cand[PATH_MAX];
        if (resolve_sysroot_rel(sysroot, sysroot_rels[i], cand, sizeof(cand)) &&
            is_executable_file(cand)) {
            copy_cstr(out_bin, out_cap, cand);
            return true;
        }
    }
    if (is_root_sysroot(sysroot)) {
        const char *env_path = getenv("PATH");
        if (env_path && env_path[0] != '\0') {
            for (size_t i = 0u; i < n_names; i++) {
                if (resolve_in_path_list(env_path, names[i], out_bin, out_cap)) {
                    return true;
                }
            }
        }
    }
    return false;
}

void ios_detect_runtime(const char *sysroot,
                        const char *path_override,
                        ios_runtime_info_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    copy_cstr(out->runtime, sizeof(out->runtime), "none");

    const char *env_ios_path = getenv("RUSTIC_IOS_PATH");

    const char *touchhle_names[] = { "touchHLE", "touchhle" };
    const char *touchhle_rels[] = {
        "usr/bin/touchHLE",
        "usr/bin/touchhle",
        "usr/local/bin/touchHLE",
        "usr/local/bin/touchhle",
        "bin/touchHLE",
        "bin/touchhle",
        "opt/touchhle/bin/touchHLE",
        "opt/touchhle/bin/touchhle",
    };
    out->touchhle_available = detect_tool_in_ios_env(
        sysroot,
        path_override,
        env_ios_path,
        touchhle_names,
        sizeof(touchhle_names) / sizeof(touchhle_names[0]),
        touchhle_rels,
        sizeof(touchhle_rels) / sizeof(touchhle_rels[0]),
        out->touchhle_bin,
        sizeof(out->touchhle_bin));

    const char *darling_names[] = { "darling" };
    const char *darling_rels[] = {
        "usr/bin/darling",
        "usr/local/bin/darling",
        "bin/darling",
        "opt/darling/bin/darling",
    };
    out->sim_darling_available = detect_tool_in_ios_env(
        sysroot,
        path_override,
        env_ios_path,
        darling_names,
        sizeof(darling_names) / sizeof(darling_names[0]),
        darling_rels,
        sizeof(darling_rels) / sizeof(darling_rels[0]),
        out->darling_bin,
        sizeof(out->darling_bin));

    if (out->touchhle_available && out->sim_darling_available) {
        out->available = true;
        copy_cstr(out->runtime, sizeof(out->runtime), "touchhle+darling");
    } else if (out->touchhle_available) {
        out->available = true;
        copy_cstr(out->runtime, sizeof(out->runtime), "touchhle");
    } else if (out->sim_darling_available) {
        out->available = true;
        copy_cstr(out->runtime, sizeof(out->runtime), "darling");
    } else {
        out->available = false;
        copy_cstr(out->runtime, sizeof(out->runtime), "none");
    }
}

void ios_mgr_init(ios_mgr_t *im,
                  const char *sysroot,
                  const char *ios_root,
                  const char *home_dir) {
    if (!im) {
        return;
    }
    memset(im, 0, sizeof(*im));
    copy_cstr(im->sysroot, sizeof(im->sysroot),
              (sysroot && sysroot[0] != '\0') ? sysroot : "/");
    copy_cstr(im->home_dir, sizeof(im->home_dir),
              (home_dir && home_dir[0] != '\0') ? home_dir : "/home");

    const char *env_root = getenv("RUSTIC_IOS_ROOT");
    if (ios_root && ios_root[0] != '\0') {
        copy_cstr(im->ios_root, sizeof(im->ios_root), ios_root);
    } else if (env_root && env_root[0] != '\0') {
        copy_cstr(im->ios_root, sizeof(im->ios_root), env_root);
    } else if (is_root_sysroot(im->sysroot)) {
        copy_cstr(im->ios_root, sizeof(im->ios_root), IOS_DEFAULT_ROOT);
    } else {
        char derived[PATH_MAX];
        if (join_path2(derived, sizeof(derived), im->sysroot, "var/apps/ios")) {
            copy_cstr(im->ios_root, sizeof(im->ios_root), derived);
        } else {
            copy_cstr(im->ios_root, sizeof(im->ios_root), IOS_DEFAULT_ROOT);
        }
    }
    ios_mgr_refresh(im);
}

void ios_mgr_refresh(ios_mgr_t *im) {
    if (!im) {
        return;
    }
    ios_detect_runtime(im->sysroot, NULL, &im->info);
}

/* =========================================================================
 * Isolated `0700` Prefix Creation & Metadata
 * ========================================================================= */
static int mkdir_p_mode(const char *path, mode_t leaf_mode) {
    if (!path || path[0] == '\0') {
        return -1;
    }
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) {
        return -1;
    }
    memcpy(tmp, path, len + 1u);
    while (len > 1u && tmp[len - 1u] == '/') {
        tmp[--len] = '\0';
    }
    for (size_t i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, leaf_mode) != 0 && errno != EEXIST) {
        return -1;
    }
    struct stat st;
    if (lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }
    return 0;
}

static bool verify_direct_child(const char *canon_root,
                                const char *child_path,
                                const char *expected_name,
                                char *out_canon_child,
                                size_t out_cap) {
    char canon_child[PATH_MAX];
    if (!realpath(child_path, canon_child)) {
        return false;
    }
    size_t rlen = strlen(canon_root);
    if (rlen == 0u) {
        return false;
    }
    const char *leaf = NULL;
    if (rlen == 1u && canon_root[0] == '/') {
        if (canon_child[0] != '/') {
            return false;
        }
        leaf = canon_child + 1;
    } else {
        if (strncmp(canon_child, canon_root, rlen) != 0 || canon_child[rlen] != '/') {
            return false;
        }
        leaf = canon_child + rlen + 1;
    }
    if (strcmp(leaf, expected_name) != 0 || strchr(leaf, '/') != NULL) {
        return false;
    }
    if (out_canon_child && out_cap > 0u) {
        copy_cstr(out_canon_child, out_cap, canon_child);
    }
    return true;
}

static int ensure_private_subdir(const char *parent_dir, const char *sub) {
    char path[PATH_MAX];
    if (!join_path2(path, sizeof(path), parent_dir, sub)) {
        return -1;
    }
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            return -1;
        }
        return 0;
    }
    if (errno != ENOENT) {
        return -1;
    }
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        return -1;
    }
    return 0;
}

int ios_prefix_ensure(ios_mgr_t *im,
                      const char *prefix_name,
                      const char *runtime_tag,
                      const char *arch_tag,
                      char *out_prefix_path,
                      size_t prefix_cap,
                      char *err_buf,
                      size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!im || !ios_prefix_name_valid(prefix_name)) {
        copy_cstr(err_buf, err_cap, "invalid_prefix");
        return -1;
    }

    if (mkdir_p_mode(im->ios_root, 0700) != 0) {
        copy_cstr(err_buf, err_cap, "ios_root_create_failed");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(im->ios_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "ios_root_realpath_failed");
        return -1;
    }

    char prefix_dir[PATH_MAX];
    if (!join_path2(prefix_dir, sizeof(prefix_dir), canon_root, prefix_name)) {
        copy_cstr(err_buf, err_cap, "prefix_path_too_long");
        return -1;
    }

    struct stat st;
    if (lstat(prefix_dir, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            copy_cstr(err_buf, err_cap, "symlink_prefix_rejected");
            return -1;
        }
        if (!S_ISDIR(st.st_mode)) {
            copy_cstr(err_buf, err_cap, "prefix_not_dir");
            return -1;
        }
    } else if (errno == ENOENT) {
        if (mkdir(prefix_dir, 0700) != 0 && errno != EEXIST) {
            copy_cstr(err_buf, err_cap, "prefix_mkdir_failed");
            return -1;
        }
        if (lstat(prefix_dir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            copy_cstr(err_buf, err_cap, "symlink_prefix_rejected");
            return -1;
        }
    } else {
        copy_cstr(err_buf, err_cap, "prefix_stat_failed");
        return -1;
    }

    (void)chmod(prefix_dir, 0700);

    char canon_prefix[PATH_MAX];
    if (!verify_direct_child(canon_root, prefix_dir, prefix_name,
                             canon_prefix, sizeof(canon_prefix))) {
        copy_cstr(err_buf, err_cap, "prefix_escape_rejected");
        return -1;
    }

    if (ensure_private_subdir(canon_prefix, "touchhle") != 0 ||
        ensure_private_subdir(canon_prefix, "darling") != 0 ||
        ensure_private_subdir(canon_prefix, "apps") != 0) {
        copy_cstr(err_buf, err_cap, "prefix_subdir_failed");
        return -1;
    }

    const char *rt = (runtime_tag && runtime_tag[0] != '\0')
                         ? runtime_tag
                         : (im->info.touchhle_available
                                ? "touchhle"
                                : (im->info.sim_darling_available ? "darling" : "none"));
    const char *arch = (arch_tag && arch_tag[0] != '\0')
                           ? arch_tag
                           : (strcmp(rt, "darling") == 0
                                  ? "x86_64"
                                  : (strcmp(rt, "touchhle") == 0 ? "armv7" : "unknown"));

    char meta_path[PATH_MAX];
    if (join_path2(meta_path, sizeof(meta_path), canon_prefix, ".rustic-ios-prefix.meta")) {
        int fd = open(meta_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            char meta[160];
            int len = snprintf(meta, sizeof(meta), "runtime=%s\narch=%s\n", rt, arch);
            if (len > 0 && (size_t)len < sizeof(meta)) {
                ssize_t ignored = write(fd, meta, (size_t)len);
                (void)ignored;
            }
            close(fd);
        }
    }

    if (out_prefix_path && prefix_cap > 0u) {
        copy_cstr(out_prefix_path, prefix_cap, canon_prefix);
    }
    return 0;
}

/* =========================================================================
 * Prefix Enumeration & `<ios_root>/<prefix>/apps/<app>.desktop` Discovery
 * ========================================================================= */
static void read_ios_prefix_meta(const char *prefix_dir,
                                 const ios_runtime_info_t *fallback,
                                 char *out_runtime,
                                 size_t rt_cap,
                                 char *out_arch,
                                 size_t arch_cap) {
    const char *def_rt = "none";
    const char *def_arch = "unknown";
    if (fallback && fallback->touchhle_available) {
        def_rt = "touchhle";
        def_arch = "armv7";
    } else if (fallback && fallback->sim_darling_available) {
        def_rt = "darling";
        def_arch = "x86_64";
    }
    copy_cstr(out_runtime, rt_cap, def_rt);
    copy_cstr(out_arch, arch_cap, def_arch);

    char meta_path[PATH_MAX];
    if (!join_path2(meta_path, sizeof(meta_path), prefix_dir, ".rustic-ios-prefix.meta")) {
        return;
    }
    int fd = open(meta_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_inplace(line);
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        if (strcmp(line, "runtime") == 0 && eq[1] != '\0') {
            copy_cstr(out_runtime, rt_cap, eq + 1);
        } else if (strcmp(line, "arch") == 0 && eq[1] != '\0') {
            copy_cstr(out_arch, arch_cap, eq + 1);
        }
    }
    fclose(fp);
}

static bool catalog_has_exec(const desktop_catalog_t *cat, const char *exec_path) {
    if (!cat || !exec_path) {
        return false;
    }
    for (size_t i = 0u; i < cat->count; i++) {
        if (strcmp(cat->apps[i].exec, exec_path) == 0) {
            return true;
        }
    }
    return false;
}

static void catalog_add_ios_app(desktop_catalog_t *cat,
                                const char *id,
                                const char *name,
                                const char *exec_path,
                                const char *icon,
                                const char *categories) {
    if (!cat || cat->count >= APP_MAX_DESKTOP_APPS ||
        !id || id[0] == '\0' || !exec_path || exec_path[0] == '\0') {
        return;
    }
    for (size_t i = 0u; i < cat->count; i++) {
        if (strcmp(cat->apps[i].id, id) == 0 || strcmp(cat->apps[i].exec, exec_path) == 0) {
            return;
        }
    }
    desktop_app_t *a = &cat->apps[cat->count++];
    memset(a, 0, sizeof(*a));
    copy_cstr(a->id, sizeof(a->id), id);
    sanitize_tsv_cell((name && name[0] != '\0') ? name : id, a->name, sizeof(a->name));
    copy_cstr(a->exec, sizeof(a->exec), exec_path);
    sanitize_tsv_cell((icon && icon[0] != '\0') ? icon : "ios", a->icon, sizeof(a->icon));
    sanitize_tsv_cell((categories && categories[0] != '\0') ? categories : "iOS;Experimental;",
                      a->categories, sizeof(a->categories));
    copy_cstr(a->domain, sizeof(a->domain), "ios");
}

static bool parse_ios_desktop_file(const char *path,
                                   const char *filename,
                                   desktop_app_t *out) {
    memset(out, 0, sizeof(*out));
    size_t fn_len = strlen(filename);
    if (fn_len <= 8u || strcmp(filename + fn_len - 8u, ".desktop") != 0) {
        return false;
    }
    char stem[128];
    size_t stem_len = fn_len - 8u;
    if (stem_len >= sizeof(stem)) {
        stem_len = sizeof(stem) - 1u;
    }
    memcpy(stem, filename, stem_len);
    stem[stem_len] = '\0';
    sanitize_prefix_stem(stem, out->id, sizeof(out->id));
    if (out->id[0] == '\0') {
        return false;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return false;
    }

    bool in_entry = false;
    bool seen_entry = false;
    bool is_app = false;
    bool no_display = false;
    bool hidden = false;
    char line[1024];

    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_inplace(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (line[0] == '[') {
            if (strcmp(line, "[Desktop Entry]") == 0) {
                in_entry = true;
                seen_entry = true;
            } else if (seen_entry) {
                break;
            } else {
                in_entry = false;
            }
            continue;
        }
        if (!in_entry) {
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_inplace(key);
        trim_inplace(val);

        if (strcmp(key, "Type") == 0) {
            is_app = (strcmp(val, "Application") == 0);
        } else if (strcmp(key, "NoDisplay") == 0) {
            no_display = equals_ci(val, "true");
        } else if (strcmp(key, "Hidden") == 0) {
            hidden = equals_ci(val, "true");
        } else if (strcmp(key, "Name") == 0 && out->name[0] == '\0') {
            sanitize_tsv_cell(val, out->name, sizeof(out->name));
        } else if (strcmp(key, "Exec") == 0 && out->exec[0] == '\0') {
            desktop_strip_exec_field_codes(val, out->exec, sizeof(out->exec));
        } else if (strcmp(key, "Icon") == 0 && out->icon[0] == '\0') {
            sanitize_tsv_cell(val, out->icon, sizeof(out->icon));
        } else if (strcmp(key, "Categories") == 0 && out->categories[0] == '\0') {
            sanitize_tsv_cell(val, out->categories, sizeof(out->categories));
        }
    }
    fclose(fp);

    if (!seen_entry || !is_app || no_display || hidden) {
        return false;
    }
    if (out->name[0] == '\0' || out->exec[0] == '\0') {
        return false;
    }
    copy_cstr(out->domain, sizeof(out->domain), "ios");
    return true;
}

static uint32_t scan_prefix_apps_and_tsv(const char *prefix_dir,
                                         desktop_catalog_t *cat) {
    uint32_t app_count = 0u;

    /* 1. Scan `<prefix>/apps/<app>.desktop` (skipping symlinks & hidden entries). */
    char apps_dir[PATH_MAX];
    if (join_path2(apps_dir, sizeof(apps_dir), prefix_dir, "apps")) {
        struct stat ast;
        if (lstat(apps_dir, &ast) == 0 && !S_ISLNK(ast.st_mode) && S_ISDIR(ast.st_mode)) {
            DIR *ad = opendir(apps_dir);
            if (ad) {
                struct dirent *de = NULL;
                while ((de = readdir(ad)) != NULL) {
                    if (de->d_name[0] == '.' || !ends_with_ci(de->d_name, ".desktop")) {
                        continue;
                    }
                    char fpath[PATH_MAX];
                    if (!join_path2(fpath, sizeof(fpath), apps_dir, de->d_name)) {
                        continue;
                    }
                    struct stat fst;
                    if (lstat(fpath, &fst) != 0 || S_ISLNK(fst.st_mode) || !S_ISREG(fst.st_mode)) {
                        continue;
                    }
                    desktop_app_t parsed;
                    if (!parse_ios_desktop_file(fpath, de->d_name, &parsed)) {
                        continue;
                    }
                    app_count++;
                    if (cat) {
                        catalog_add_ios_app(cat,
                                            parsed.id,
                                            parsed.name,
                                            parsed.exec,
                                            parsed.icon,
                                            parsed.categories);
                    }
                }
                closedir(ad);
            }
        }
    }

    /* 2. Scan optional `<prefix>/.rustic-ios-apps.tsv` (`id\tname\texec[\ticon[\tcategories]]`). */
    char tsv_path[PATH_MAX];
    if (join_path2(tsv_path, sizeof(tsv_path), prefix_dir, ".rustic-ios-apps.tsv")) {
        int fd = open(tsv_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            FILE *fp = fdopen(fd, "r");
            if (fp) {
                char line[1024];
                while (fgets(line, sizeof(line), fp) != NULL) {
                    trim_inplace(line);
                    if (line[0] == '\0' || line[0] == '#') {
                        continue;
                    }
                    char *cols[5] = { NULL, NULL, NULL, NULL, NULL };
                    size_t ncols = 0u;
                    char *p = line;
                    while (ncols < 5u) {
                        cols[ncols++] = p;
                        char *tab = strchr(p, '\t');
                        if (!tab) {
                            break;
                        }
                        *tab = '\0';
                        p = tab + 1;
                    }
                    if (ncols < 3u || cols[0][0] == '\0' || cols[2][0] == '\0') {
                        continue;
                    }
                    if (!cat || !catalog_has_exec(cat, cols[2])) {
                        app_count++;
                    }
                    if (cat) {
                        char app_id[64];
                        sanitize_prefix_stem(cols[0], app_id, sizeof(app_id));
                        catalog_add_ios_app(
                            cat,
                            app_id,
                            cols[1],
                            cols[2],
                            (ncols >= 4u && cols[3][0] != '\0') ? cols[3] : "ios",
                            (ncols >= 5u && cols[4][0] != '\0') ? cols[4] : "iOS;Experimental;");
                    }
                }
                fclose(fp);
            } else {
                close(fd);
            }
        }
    }

    return app_count;
}

static int compare_ios_prefixes(const void *a, const void *b) {
    const ios_prefix_entry_t *pa = (const ios_prefix_entry_t *)a;
    const ios_prefix_entry_t *pb = (const ios_prefix_entry_t *)b;
    return strcmp(pa->prefix, pb->prefix);
}

static bool subdir_is_real_dir(const char *parent, const char *sub) {
    char p[PATH_MAX];
    struct stat st;
    return join_path2(p, sizeof(p), parent, sub) &&
           lstat(p, &st) == 0 && !S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode);
}

int ios_prefix_list(const ios_mgr_t *im, ios_prefix_list_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (!im || im->ios_root[0] == '\0') {
        return 0;
    }

    DIR *dir = opendir(im->ios_root);
    if (!dir) {
        return 0;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && out->count < IOS_MAX_PREFIXES) {
        if (!ios_prefix_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        if (!join_path2(pdir, sizeof(pdir), im->ios_root, de->d_name)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }

        ios_prefix_entry_t *e = &out->entries[out->count++];
        memset(e, 0, sizeof(*e));
        copy_cstr(e->prefix, sizeof(e->prefix), de->d_name);
        read_ios_prefix_meta(pdir, &im->info,
                             e->runtime, sizeof(e->runtime),
                             e->arch, sizeof(e->arch));
        e->app_count = scan_prefix_apps_and_tsv(pdir, NULL);

        if (subdir_is_real_dir(pdir, "touchhle") ||
            subdir_is_real_dir(pdir, "darling") ||
            subdir_is_real_dir(pdir, "apps")) {
            copy_cstr(e->status, sizeof(e->status), "ready");
        } else {
            copy_cstr(e->status, sizeof(e->status), "empty");
        }
    }
    closedir(dir);

    if (out->count > 1u) {
        qsort(out->entries, out->count, sizeof(out->entries[0]), compare_ios_prefixes);
    }
    return 0;
}

size_t ios_prefix_list_format_tsv(const ios_prefix_list_t *list,
                                  char *out,
                                  size_t cap) {
    if (!list || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    size_t pos = 0u;
    for (size_t i = 0u; i < list->count; i++) {
        const ios_prefix_entry_t *e = &list->entries[i];
        int n = snprintf(out + pos, cap - pos, "%s\t%s\t%s\t%u\t%s\n",
                         e->prefix,
                         e->runtime,
                         e->arch,
                         (unsigned)e->app_count,
                         e->status);
        if (n <= 0 || (size_t)n >= cap - pos) {
            out[pos] = '\0';
            break;
        }
        pos += (size_t)n;
    }
    return pos;
}

size_t ios_scan_desktop_apps(const ios_mgr_t *im, desktop_catalog_t *cat) {
    if (!im || !cat || im->ios_root[0] == '\0') {
        return 0u;
    }
    size_t before = cat->count;
    DIR *dir = opendir(im->ios_root);
    if (!dir) {
        return 0u;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && cat->count < APP_MAX_DESKTOP_APPS) {
        if (!ios_prefix_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        if (!join_path2(pdir, sizeof(pdir), im->ios_root, de->d_name)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }
        (void)scan_prefix_apps_and_tsv(pdir, cat);
    }
    closedir(dir);
    return cat->count - before;
}

/* =========================================================================
 * Symlink-Safe Recursive Prefix Reset (`openat(O_DIRECTORY|O_NOFOLLOW)`)
 * ========================================================================= */
static int unlink_dir_contents_nofollow(int dir_fd, int depth) {
    if (depth > IOS_MAX_REMOVE_DEPTH) {
        return -1;
    }
    int dup_fd = dup(dir_fd);
    if (dup_fd < 0) {
        return -1;
    }
    DIR *dir = fdopendir(dup_fd);
    if (!dir) {
        close(dup_fd);
        return -1;
    }

    int rc = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) {
                continue;
            }
            rc = -1;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int sub_fd = openat(dir_fd, de->d_name,
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub_fd < 0) {
                rc = -1;
                break;
            }
            int sub_rc = unlink_dir_contents_nofollow(sub_fd, depth + 1);
            close(sub_fd);
            if (sub_rc != 0) {
                rc = -1;
                break;
            }
            if (unlinkat(dir_fd, de->d_name, AT_REMOVEDIR) != 0) {
                rc = -1;
                break;
            }
        } else {
            /* Regular files, symlinks, FIFOs: unlink directly without following target. */
            if (unlinkat(dir_fd, de->d_name, 0) != 0 && errno != ENOENT) {
                rc = -1;
                break;
            }
        }
    }
    closedir(dir);
    return rc;
}

int ios_prefix_reset(const ios_mgr_t *im,
                     const char *prefix_name,
                     char *err_buf,
                     size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!im || !ios_prefix_name_valid(prefix_name)) {
        copy_cstr(err_buf, err_cap, "invalid_prefix");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(im->ios_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "ios_root_missing");
        return -1;
    }

    int root_fd = open(canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        copy_cstr(err_buf, err_cap, "ios_root_open_failed");
        return -1;
    }

    struct stat st;
    if (fstatat(root_fd, prefix_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int saved = errno;
        close(root_fd);
        copy_cstr(err_buf, err_cap,
                  (saved == ENOENT) ? "prefix_not_found" : "prefix_stat_failed");
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "symlink_rejected");
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "prefix_not_dir");
        return -1;
    }

    char candidate[PATH_MAX];
    if (!join_path2(candidate, sizeof(candidate), canon_root, prefix_name)) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "prefix_path_too_long");
        return -1;
    }
    char canon_prefix[PATH_MAX];
    if (!verify_direct_child(canon_root, candidate, prefix_name,
                             canon_prefix, sizeof(canon_prefix))) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "prefix_escape_rejected");
        return -1;
    }

    /* Extra safety guard: refuse if canonical prefix ever equals or contains home_dir. */
    char canon_home[PATH_MAX];
    if (im->home_dir[0] != '\0' && realpath(im->home_dir, canon_home) != NULL) {
        size_t plen = strlen(canon_prefix);
        if (strcmp(canon_home, canon_prefix) == 0 ||
            (strncmp(canon_home, canon_prefix, plen) == 0 && canon_home[plen] == '/')) {
            close(root_fd);
            copy_cstr(err_buf, err_cap, "home_dir_protected");
            return -1;
        }
    }

    int target_fd = openat(root_fd, prefix_name,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (target_fd < 0) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "prefix_open_failed");
        return -1;
    }

    int rc = unlink_dir_contents_nofollow(target_fd, 0);
    close(target_fd);
    if (rc != 0) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "prefix_remove_failed");
        return -1;
    }
    if (unlinkat(root_fd, prefix_name, AT_REMOVEDIR) != 0) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "prefix_rmdir_failed");
        return -1;
    }
    close(root_fd);
    return 0;
}

/* =========================================================================
 * Dual-Backend No-Shell Command Translation (`touchHLE` & `darling`)
 * ========================================================================= */
static int push_storage_token(const char *tok,
                              char *storage,
                              size_t storage_cap,
                              size_t *storage_pos,
                              char **argv,
                              size_t max_argv,
                              size_t *argc) {
    if (!tok || *argc >= max_argv) {
        return -1;
    }
    size_t len = strlen(tok);
    if (*storage_pos + len + 1u > storage_cap) {
        return -1;
    }
    char *dst = storage + *storage_pos;
    memcpy(dst, tok, len + 1u);
    *storage_pos += len + 1u;
    argv[(*argc)++] = dst;
    return 0;
}

static int split_tokens_no_shell(const char *input,
                                 char *storage,
                                 size_t storage_cap,
                                 size_t *storage_pos,
                                 char **argv,
                                 size_t max_argv,
                                 size_t *argc) {
    if (!input || input[0] == '\0') {
        return 0;
    }
    const char *p = input;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (*argc >= max_argv) {
            return -1;
        }
        size_t start = *storage_pos;
        char quote = '\0';
        while (*p != '\0') {
            if (quote != '\0') {
                if (*p == quote) {
                    quote = '\0';
                    p++;
                    continue;
                }
            } else {
                if (*p == ' ' || *p == '\t') {
                    break;
                }
                if (*p == '\'' || *p == '"') {
                    quote = *p++;
                    continue;
                }
            }
            if (*storage_pos + 2u >= storage_cap) {
                return -1;
            }
            storage[(*storage_pos)++] = *p++;
        }
        if (quote != '\0') {
            return -1;
        }
        storage[(*storage_pos)++] = '\0';
        argv[(*argc)++] = storage + start;
    }
    return 0;
}

int ios_prepare_launch(ios_mgr_t *im,
                       const app_launch_req_t *req,
                       const char *exec_cmd,
                       ios_launch_plan_t *out_plan,
                       char *storage,
                       size_t storage_cap,
                       char **argv,
                       size_t max_argv,
                       size_t *out_argc,
                       char *err_buf,
                       size_t err_cap) {
    if (out_argc) {
        *out_argc = 0u;
    }
    if (out_plan) {
        memset(out_plan, 0, sizeof(*out_plan));
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!im || !req || !exec_cmd || exec_cmd[0] == '\0' || !out_plan ||
        !storage || storage_cap == 0u || !argv || max_argv < 8u || !out_argc) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }

    ios_mgr_refresh(im);

    /* 1. Validate explicit prefix or derive deterministic sanitized prefix name. */
    if (req->prefix[0] != '\0') {
        if (!ios_prefix_name_valid(req->prefix)) {
            copy_cstr(err_buf, err_cap, "invalid_prefix");
            return -1;
        }
        copy_cstr(out_plan->prefix_name, sizeof(out_plan->prefix_name), req->prefix);
    } else {
        ios_derive_prefix_name(req->app_id, exec_cmd,
                               out_plan->prefix_name, sizeof(out_plan->prefix_name));
    }

    /* 2. Tokenize exec_cmd without shell; preserve unquoted paths ending in `.ipa`. */
    char tmp_store[1024];
    size_t tmp_pos = 0u;
    char *exec_toks[APP_MAX_LAUNCH_ARGV];
    size_t exec_ntoks = 0u;

    char trimmed_cmd[PATH_MAX];
    copy_cstr(trimmed_cmd, sizeof(trimmed_cmd), exec_cmd);
    strip_trailing_slashes(trimmed_cmd);

    const bool has_quotes = (strchr(exec_cmd, '"') != NULL || strchr(exec_cmd, '\'') != NULL);
    if (!has_quotes && ios_is_ipa_path(trimmed_cmd)) {
        if (push_storage_token(trimmed_cmd, tmp_store, sizeof(tmp_store), &tmp_pos,
                               exec_toks, APP_MAX_LAUNCH_ARGV, &exec_ntoks) != 0) {
            copy_cstr(err_buf, err_cap, "invalid_exec");
            return -1;
        }
    } else {
        if (split_tokens_no_shell(exec_cmd, tmp_store, sizeof(tmp_store), &tmp_pos,
                                  exec_toks, APP_MAX_LAUNCH_ARGV, &exec_ntoks) != 0 ||
            exec_ntoks == 0u) {
            copy_cstr(err_buf, err_cap, "invalid_exec");
            return -1;
        }
    }

    char target_clean[PATH_MAX];
    copy_cstr(target_clean, sizeof(target_clean), exec_toks[0]);
    strip_trailing_slashes(target_clean);

    const char *base = path_basename(target_clean);
    bool direct_tool = false;
    const char *runtime_tag = "none";
    const char *arch_tag = "unknown";

    /* 3. Inspect `.ipa` & select backend BEFORE mutating any prefix directory! */
    if (strcmp(base, "touchHLE") == 0 || strcmp(base, "touchhle") == 0) {
        direct_tool = true;
        if (exec_ntoks > 1u && ios_is_ipa_path(exec_toks[1])) {
            ios_ipa_class_t cls = ios_inspect_ipa_file(exec_toks[1], &out_plan->ipa_info,
                                                       err_buf, err_cap);
            if (cls == IOS_IPA_INVALID) {
                return -1;
            }
            if (ios_select_launch_backend(&out_plan->ipa_info, &im->info,
                                          &out_plan->backend, err_buf, err_cap) != 0) {
                return -1;
            }
            copy_cstr(out_plan->target_path, sizeof(out_plan->target_path), exec_toks[1]);
        } else {
            if (!im->info.touchhle_available) {
                copy_cstr(err_buf, err_cap, "ios_touchhle_unavailable");
                return -1;
            }
            out_plan->backend = IOS_BACKEND_TOUCHHLE;
            copy_cstr(out_plan->target_path, sizeof(out_plan->target_path),
                      exec_ntoks > 1u ? exec_toks[1] : "");
        }
        runtime_tag = "touchhle";
        arch_tag = "armv7";
    } else if (strcmp(base, "darling") == 0) {
        direct_tool = true;
        if (!im->info.sim_darling_available) {
            copy_cstr(err_buf, err_cap, "ios_darling_unavailable");
            return -1;
        }
        out_plan->backend = IOS_BACKEND_DARLING;
        runtime_tag = "darling";
        arch_tag = "x86_64";
        copy_cstr(out_plan->target_path, sizeof(out_plan->target_path),
                  exec_ntoks > 1u ? exec_toks[exec_ntoks - 1u] : "");
    } else {
        ios_ipa_class_t cls = ios_inspect_ipa_file(target_clean, &out_plan->ipa_info,
                                                   err_buf, err_cap);
        if (cls == IOS_IPA_INVALID) {
            return -1;
        }
        if (ios_select_launch_backend(&out_plan->ipa_info, &im->info,
                                      &out_plan->backend, err_buf, err_cap) != 0) {
            return -1;
        }
        copy_cstr(out_plan->target_path, sizeof(out_plan->target_path), target_clean);
        if (out_plan->backend == IOS_BACKEND_TOUCHHLE) {
            runtime_tag = "touchhle";
            arch_tag = "armv7";
        } else {
            runtime_tag = "darling";
            arch_tag = (out_plan->ipa_info.arch[0] != '\0') ? out_plan->ipa_info.arch : "x86_64";
        }
    }

    /* 4. Target validated -> ensure isolated `0700` prefix directory exists. */
    if (ios_prefix_ensure(im,
                          out_plan->prefix_name,
                          runtime_tag,
                          arch_tag,
                          out_plan->prefix_path,
                          sizeof(out_plan->prefix_path),
                          err_buf,
                          err_cap) != 0) {
        return -1;
    }

    if (!join_path2(out_plan->touchhle_usr_dir, sizeof(out_plan->touchhle_usr_dir),
                    out_plan->prefix_path, "touchhle") ||
        !join_path2(out_plan->darling_dprefix, sizeof(out_plan->darling_dprefix),
                    out_plan->prefix_path, "darling")) {
        copy_cstr(err_buf, err_cap, "prefix_path_too_long");
        return -1;
    }

    /* 5. Build direct `argv[]` for `fork()` + `execvp()` (zero shell invocation). */
    size_t storage_pos = 0u;
    size_t argc = 0u;
    const size_t max_cmd_args = max_argv - 2u; /* room for optional url + NULL */

    if (out_plan->backend == IOS_BACKEND_TOUCHHLE) {
        const char *bin = im->info.touchhle_bin[0] != '\0' ? im->info.touchhle_bin : "touchHLE";
        copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), bin);

        if (push_storage_token(bin, storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0) {
            copy_cstr(err_buf, err_cap, "too_many_args");
            return -1;
        }
        if (direct_tool) {
            for (size_t i = 1u; i < exec_ntoks; i++) {
                if (push_storage_token(exec_toks[i], storage, storage_cap, &storage_pos,
                                       argv, max_cmd_args, &argc) != 0) {
                    copy_cstr(err_buf, err_cap, "too_many_args");
                    return -1;
                }
            }
        } else {
            if (push_storage_token(target_clean, storage, storage_cap, &storage_pos,
                                   argv, max_cmd_args, &argc) != 0) {
                copy_cstr(err_buf, err_cap, "too_many_args");
                return -1;
            }
            for (size_t i = 1u; i < exec_ntoks; i++) {
                if (push_storage_token(exec_toks[i], storage, storage_cap, &storage_pos,
                                       argv, max_cmd_args, &argc) != 0) {
                    copy_cstr(err_buf, err_cap, "too_many_args");
                    return -1;
                }
            }
        }
    } else if (out_plan->backend == IOS_BACKEND_DARLING) {
        const char *bin = im->info.darling_bin[0] != '\0' ? im->info.darling_bin : "darling";
        copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), bin);

        if (push_storage_token(bin, storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0) {
            copy_cstr(err_buf, err_cap, "too_many_args");
            return -1;
        }
        if (direct_tool) {
            if (exec_ntoks <= 1u || strcmp(exec_toks[1], "shell") != 0) {
                if (push_storage_token("shell", storage, storage_cap, &storage_pos,
                                       argv, max_cmd_args, &argc) != 0) {
                    copy_cstr(err_buf, err_cap, "too_many_args");
                    return -1;
                }
            }
            for (size_t i = 1u; i < exec_ntoks; i++) {
                if (push_storage_token(exec_toks[i], storage, storage_cap, &storage_pos,
                                       argv, max_cmd_args, &argc) != 0) {
                    copy_cstr(err_buf, err_cap, "too_many_args");
                    return -1;
                }
            }
        } else {
            if (push_storage_token("shell", storage, storage_cap, &storage_pos,
                                   argv, max_cmd_args, &argc) != 0 ||
                push_storage_token(target_clean, storage, storage_cap, &storage_pos,
                                   argv, max_cmd_args, &argc) != 0) {
                copy_cstr(err_buf, err_cap, "too_many_args");
                return -1;
            }
            for (size_t i = 1u; i < exec_ntoks; i++) {
                if (push_storage_token(exec_toks[i], storage, storage_cap, &storage_pos,
                                       argv, max_cmd_args, &argc) != 0) {
                    copy_cstr(err_buf, err_cap, "too_many_args");
                    return -1;
                }
            }
        }
    } else {
        copy_cstr(err_buf, err_cap, "ios_runtime_unavailable");
        return -1;
    }

    if (req->args[0] != '\0' && strcmp(req->args, exec_cmd) != 0) {
        if (split_tokens_no_shell(req->args, storage, storage_cap, &storage_pos,
                                  argv, max_cmd_args, &argc) != 0) {
            copy_cstr(err_buf, err_cap, "too_many_args");
            return -1;
        }
    }
    if (req->url[0] != '\0' && strcmp(req->url, exec_cmd) != 0) {
        if (push_storage_token(req->url, storage, storage_cap, &storage_pos,
                               argv, max_argv - 1u, &argc) != 0) {
            copy_cstr(err_buf, err_cap, "too_many_args");
            return -1;
        }
    }

    argv[argc] = NULL;
    *out_argc = argc;
    return 0;
}
