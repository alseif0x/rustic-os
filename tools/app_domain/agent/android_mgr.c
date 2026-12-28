/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Isolated Waydroid/Android profile manager, pure C11 zero-dependency ZIP
 * Central Directory inspector for `.apk`/`.xapk`/`.aab` packages, runtime &
 * binderfs/ARM-translator detector, and no-shell launch planner for
 * `rustic-app-agent`.
 *
 * Security invariants:
 *   - Profile names strictly match `[a-zA-Z0-9._-]{1,48}`, with NO leading `.`,
 *     NO `..`, and NO `/` (matching `apps/driver-vm-srv/src/app_ctrl_mobile.rs`).
 *   - Every profile lives strictly as a direct `0700` child of `<android_root>`,
 *     verified via `realpath()` + `lstat()`/`fstatat(..., AT_SYMLINK_NOFOLLOW)`.
 *   - Recursive profile reset uses `openat(..., O_DIRECTORY | O_NOFOLLOW)` +
 *     `unlinkat()` and NEVER follows symlinks (protecting `/home` and `/`).
 *   - ZIP EOCD & Central Directory parsing enforces strict bounds/entry-count
 *     ceilings and rejects path traversal (`..`, leading `/`, `\`, NUL, ctrl).
 *   - `.aab` bundles fail cleanly with `"apk_aab_requires_bundletool"`.
 *   - ARM-only native APKs fail cleanly with `"apk_arm_abi_no_translator"`
 *     unless `libndk_translation` / `libhoudini` or `RUSTIC_ANDROID_ARM_TRANSLATOR=1`
 *     is present.
 *   - Launches translate strictly into direct `argv[]` arrays for
 *     `fork()+execvp()` with zero shell invocation.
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

#define ANDROID_MAX_REMOVE_DEPTH  32
#define ANDROID_ZIP_EOCD_SIG      0x06054B50u
#define ANDROID_ZIP_CD_SIG        0x02014B50u
#define ANDROID_ZIP_LFH_SIG       0x04034B50u
#define ANDROID_AXML_MAGIC        0x00080003u
#define ANDROID_ZIP_MAX_ENTRIES   8192u
#define ANDROID_ZIP_MAX_CD_BYTES  (4u * 1024u * 1024u)
#define ANDROID_ZIP_MAX_COMMENT   65535u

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

static bool file_exists_regular(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static bool path_exists_any(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    struct stat st;
    return stat(path, &st) == 0;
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
    /* Also allow pointing directly at an executable binary path. */
    if (strchr(path_list, ':') == NULL && is_executable_file(path_list)) {
        copy_cstr(out, cap, path_list);
        return true;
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

/* =========================================================================
 * Strict Profile Name Validation & Derivation
 * ========================================================================= */
bool android_profile_name_valid(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') {
        return false;
    }
    size_t len = strlen(name);
    if (len == 0u || len > ANDROID_PROFILE_NAME_MAX) {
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

bool android_is_package_path(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    char clean[PATH_MAX];
    copy_cstr(clean, sizeof(clean), path);
    strip_trailing_slashes(clean);
    return ends_with_ci(clean, ".apk") ||
           ends_with_ci(clean, ".xapk") ||
           ends_with_ci(clean, ".aab");
}

static void sanitize_profile_stem(const char *raw, char *out, size_t cap) {
    if (!out || cap < 2u) {
        return;
    }
    out[0] = '\0';
    if (!raw || raw[0] == '\0') {
        return;
    }

    char tmp[ANDROID_PROFILE_NAME_MAX + 2u];
    size_t w = 0u;
    bool prev_dash = false;
    bool prev_dot = false;
    for (size_t i = 0u; raw[i] != '\0' && w < ANDROID_PROFILE_NAME_MAX; i++) {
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

static void strip_android_pkg_ext(char *stem) {
    size_t slen = strlen(stem);
    if (slen > 5u && ends_with_ci(stem, ".xapk")) {
        stem[slen - 5u] = '\0';
    } else if (slen > 4u && (ends_with_ci(stem, ".apk") || ends_with_ci(stem, ".aab"))) {
        stem[slen - 4u] = '\0';
    }
}

void android_derive_profile_name(const char *app_id,
                                 const char *target_path,
                                 char *out,
                                 size_t cap) {
    if (!out || cap < 2u) {
        return;
    }
    out[0] = '\0';

    if (app_id && app_id[0] != '\0' &&
        !equals_ci(app_id, "app") &&
        !equals_ci(app_id, "android") &&
        !equals_ci(app_id, "android-app") &&
        !equals_ci(app_id, "waydroid") &&
        !equals_ci(app_id, "apk") &&
        !equals_ci(app_id, "xapk") &&
        !equals_ci(app_id, "aab")) {
        char stem[256];
        copy_cstr(stem, sizeof(stem), app_id);
        strip_android_pkg_ext(stem);
        sanitize_profile_stem(stem, out, cap);
        if (android_profile_name_valid(out)) {
            return;
        }
    }

    if (target_path && target_path[0] != '\0') {
        char clean[PATH_MAX];
        copy_cstr(clean, sizeof(clean), target_path);
        strip_trailing_slashes(clean);
        const char *base = clean;
        for (const char *p = clean; *p != '\0'; p++) {
            if (*p == '/' || *p == '\\') {
                base = p + 1;
            }
        }
        char stem[256];
        copy_cstr(stem, sizeof(stem), base);
        strip_android_pkg_ext(stem);
        sanitize_profile_stem(stem, out, cap);
        if (android_profile_name_valid(out)) {
            return;
        }
    }

    copy_cstr(out, cap, "default");
}

/* =========================================================================
 * Pure C11 Zero-Dependency ZIP Central Directory Inspector (.apk/.xapk/.aab)
 * ========================================================================= */
typedef struct zip_reader {
    const uint8_t *buf;
    int fd;
    uint64_t size;
} zip_reader_t;

static int zip_reader_read(const zip_reader_t *r, uint64_t offset, uint8_t *dst, size_t n) {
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

static int zip_read_lfh_magic4(const zip_reader_t *r,
                               uint64_t local_off,
                               uint64_t eocd_off,
                               uint32_t comp_method,
                               uint32_t uncomp_size,
                               uint8_t out_magic[4],
                               bool *out_has_magic) {
    *out_has_magic = false;
    if (local_off + 30u > eocd_off) {
        return -1;
    }
    uint8_t lfh[30];
    if (zip_reader_read(r, local_off, lfh, sizeof(lfh)) != 0) {
        return -1;
    }
    if (read_u32_le(lfh) != ANDROID_ZIP_LFH_SIG) {
        return -1;
    }
    uint64_t lfh_name_len = read_u16_le(lfh + 26u);
    uint64_t lfh_extra_len = read_u16_le(lfh + 28u);
    uint64_t data_off = local_off + 30u + lfh_name_len + lfh_extra_len;
    if (data_off > eocd_off) {
        return -1;
    }
    if (comp_method == 0u) {
        if (uncomp_size < 4u || 4u > eocd_off - data_off) {
            return -1;
        }
        if (zip_reader_read(r, data_off, out_magic, 4u) != 0) {
            return -1;
        }
        *out_has_magic = true;
    }
    return 0;
}

static int inspect_apk_reader(const zip_reader_t *r,
                              android_pkg_kind_t kind_hint,
                              android_apk_info_t *out,
                              char *err_buf,
                              size_t err_cap) {
    if (out) {
        memset(out, 0, sizeof(*out));
        copy_cstr(out->primary_abi, sizeof(out->primary_abi), "unknown");
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!r || !out) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }
    if (kind_hint == ANDROID_PKG_AAB) {
        out->pkg_kind = ANDROID_PKG_AAB;
        copy_cstr(err_buf, err_cap, "apk_aab_requires_bundletool");
        return -1;
    }
    if (r->size < 22u) {
        copy_cstr(err_buf, err_cap, "apk_not_zip");
        return -1;
    }

    size_t max_tail = 22u + ANDROID_ZIP_MAX_COMMENT;
    size_t tail_len = (r->size > (uint64_t)max_tail) ? max_tail : (size_t)r->size;
    uint64_t tail_off = r->size - (uint64_t)tail_len;

    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) {
        copy_cstr(err_buf, err_cap, "apk_oom");
        return -1;
    }
    if (zip_reader_read(r, tail_off, tail, tail_len) != 0) {
        free(tail);
        copy_cstr(err_buf, err_cap, "apk_read_failed");
        return -1;
    }

    bool found_eocd = false;
    size_t eocd_idx = 0u;
    for (size_t i = tail_len - 22u; ; i--) {
        if (read_u32_le(tail + i) == ANDROID_ZIP_EOCD_SIG) {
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
        copy_cstr(err_buf, err_cap, "apk_invalid_eocd");
        return -1;
    }

    const uint8_t *eocd = tail + eocd_idx;
    const uint64_t eocd_off = tail_off + (uint64_t)eocd_idx;
    const uint16_t disk_num = read_u16_le(eocd + 4u);
    const uint16_t cd_disk = read_u16_le(eocd + 6u);
    const uint16_t entries_disk = read_u16_le(eocd + 8u);
    const uint16_t total_entries = read_u16_le(eocd + 10u);
    const uint32_t cd_size = read_u32_le(eocd + 12u);
    const uint32_t cd_offset = read_u32_le(eocd + 16u);
    free(tail);

    if (disk_num != 0u || cd_disk != 0u || entries_disk != total_entries) {
        copy_cstr(err_buf, err_cap, "apk_unsupported_multidisk");
        return -1;
    }
    if (total_entries == 0u || total_entries > ANDROID_ZIP_MAX_ENTRIES) {
        copy_cstr(err_buf, err_cap, "apk_zip_entry_limit");
        return -1;
    }
    if (cd_size == 0u || cd_size > ANDROID_ZIP_MAX_CD_BYTES) {
        copy_cstr(err_buf, err_cap, "apk_zip_cd_too_large");
        return -1;
    }
    if ((uint64_t)cd_offset > eocd_off || (uint64_t)cd_size > eocd_off - (uint64_t)cd_offset) {
        copy_cstr(err_buf, err_cap, "apk_zip_cd_out_of_bounds");
        return -1;
    }

    uint8_t *cd = (uint8_t *)malloc(cd_size);
    if (!cd) {
        copy_cstr(err_buf, err_cap, "apk_oom");
        return -1;
    }
    if (zip_reader_read(r, (uint64_t)cd_offset, cd, cd_size) != 0) {
        free(cd);
        copy_cstr(err_buf, err_cap, "apk_read_failed");
        return -1;
    }

    bool has_any_native_so = false;
    bool seen_bundle_config = false;
    size_t cd_pos = 0u;

    for (uint32_t idx = 0u; idx < total_entries; idx++) {
        if (cd_pos > cd_size || cd_size - cd_pos < 46u) {
            free(cd);
            copy_cstr(err_buf, err_cap, "apk_zip_cd_truncated");
            return -1;
        }
        const uint8_t *hdr = cd + cd_pos;
        if (read_u32_le(hdr) != ANDROID_ZIP_CD_SIG) {
            free(cd);
            copy_cstr(err_buf, err_cap, "apk_zip_bad_cd_sig");
            return -1;
        }
        const uint16_t comp_method = read_u16_le(hdr + 10u);
        const uint32_t uncomp_size = read_u32_le(hdr + 24u);
        const uint16_t name_len = read_u16_le(hdr + 28u);
        const uint16_t extra_len = read_u16_le(hdr + 30u);
        const uint16_t comment_len = read_u16_le(hdr + 32u);
        const uint32_t local_off = read_u32_le(hdr + 42u);

        size_t tail_fields = (size_t)name_len + (size_t)extra_len + (size_t)comment_len;
        if (tail_fields > cd_size - (cd_pos + 46u)) {
            free(cd);
            copy_cstr(err_buf, err_cap, "apk_zip_cd_truncated");
            return -1;
        }

        const char *ename = (const char *)(hdr + 46u);
        if (!zip_entry_name_safe(ename, name_len)) {
            out->path_traversal = true;
            free(cd);
            copy_cstr(err_buf, err_cap, "apk_zip_path_traversal");
            return -1;
        }
        if (name_len >= 1024u) {
            free(cd);
            copy_cstr(err_buf, err_cap, "apk_zip_name_too_long");
            return -1;
        }

        char name_buf[1024];
        memcpy(name_buf, ename, name_len);
        name_buf[name_len] = '\0';

        if (strcmp(name_buf, "BundleConfig.pb") == 0) {
            seen_bundle_config = true;
        } else if (strcmp(name_buf, "AndroidManifest.xml") == 0) {
            out->has_manifest = true;
            uint8_t m4[4] = { 0u, 0u, 0u, 0u };
            bool has_magic = false;
            if (zip_read_lfh_magic4(r, (uint64_t)local_off, eocd_off,
                                    comp_method, uncomp_size, m4, &has_magic) != 0) {
                free(cd);
                copy_cstr(err_buf, err_cap, "apk_invalid_manifest_magic");
                return -1;
            }
            if (has_magic) {
                if (read_u32_le(m4) != ANDROID_AXML_MAGIC) {
                    free(cd);
                    copy_cstr(err_buf, err_cap, "apk_invalid_manifest_magic");
                    return -1;
                }
            }
            out->manifest_axml_ok = true;
        } else if (strcmp(name_buf, "classes.dex") == 0 ||
                   (strncmp(name_buf, "classes", 7u) == 0 &&
                    ends_with_ci(name_buf, ".dex") &&
                    strchr(name_buf, '/') == NULL)) {
            out->has_dex = true;
            uint8_t m4[4] = { 0u, 0u, 0u, 0u };
            bool has_magic = false;
            if (zip_read_lfh_magic4(r, (uint64_t)local_off, eocd_off,
                                    comp_method, uncomp_size, m4, &has_magic) != 0) {
                free(cd);
                copy_cstr(err_buf, err_cap, "apk_invalid_dex_magic");
                return -1;
            }
            if (has_magic && memcmp(m4, "dex\n", 4u) != 0) {
                free(cd);
                copy_cstr(err_buf, err_cap, "apk_invalid_dex_magic");
                return -1;
            }
        } else if (strcmp(name_buf, "manifest.json") == 0) {
            out->has_xapk_manifest = true;
        } else if (ends_with_ci(name_buf, ".apk")) {
            out->has_xapk_apk = true;
        } else if (strncmp(name_buf, "lib/", 4u) == 0 && ends_with_ci(name_buf, ".so")) {
            const char *abi_start = name_buf + 4u;
            const char *slash = strchr(abi_start, '/');
            if (slash && slash > abi_start && slash[1] != '\0') {
                size_t alen = (size_t)(slash - abi_start);
                has_any_native_so = true;
                if (alen == 6u && memcmp(abi_start, "x86_64", 6u) == 0) {
                    out->has_x86_64 = true;
                } else if (alen == 3u && memcmp(abi_start, "x86", 3u) == 0) {
                    out->has_x86 = true;
                } else if (alen == 9u && memcmp(abi_start, "arm64-v8a", 9u) == 0) {
                    out->has_arm64_v8a = true;
                } else if ((alen == 11u && memcmp(abi_start, "armeabi-v7a", 11u) == 0) ||
                           (alen == 7u && memcmp(abi_start, "armeabi", 7u) == 0)) {
                    out->has_armeabi_v7a = true;
                }
            }
        }

        cd_pos += 46u + tail_fields;
    }

    free(cd);

    out->valid_zip = true;
    out->entry_count = total_entries;
    out->is_noarch = !has_any_native_so;
    if (out->is_noarch) {
        copy_cstr(out->primary_abi, sizeof(out->primary_abi), "noarch");
    } else if (out->has_x86_64) {
        copy_cstr(out->primary_abi, sizeof(out->primary_abi), "x86_64");
    } else if (out->has_x86) {
        copy_cstr(out->primary_abi, sizeof(out->primary_abi), "x86");
    } else if (out->has_arm64_v8a) {
        copy_cstr(out->primary_abi, sizeof(out->primary_abi), "arm64-v8a");
    } else if (out->has_armeabi_v7a) {
        copy_cstr(out->primary_abi, sizeof(out->primary_abi), "armeabi-v7a");
    } else {
        copy_cstr(out->primary_abi, sizeof(out->primary_abi), "unknown");
    }

    if (seen_bundle_config && !out->has_manifest) {
        out->pkg_kind = ANDROID_PKG_AAB;
        copy_cstr(err_buf, err_cap, "apk_aab_requires_bundletool");
        return -1;
    }

    if (kind_hint == ANDROID_PKG_XAPK) {
        out->pkg_kind = ANDROID_PKG_XAPK;
        if (!out->has_xapk_manifest || !out->has_xapk_apk) {
            copy_cstr(err_buf, err_cap, "xapk_missing_manifest_or_apk");
            return -1;
        }
        return 0;
    }

    if (kind_hint == ANDROID_PKG_APK) {
        out->pkg_kind = ANDROID_PKG_APK;
        if (!out->has_manifest) {
            copy_cstr(err_buf, err_cap, "apk_missing_manifest");
            return -1;
        }
        return 0;
    }

    if (out->has_manifest) {
        out->pkg_kind = ANDROID_PKG_APK;
        return 0;
    }
    if (out->has_xapk_manifest && out->has_xapk_apk) {
        out->pkg_kind = ANDROID_PKG_XAPK;
        return 0;
    }
    copy_cstr(err_buf, err_cap, "apk_missing_manifest");
    return -1;
}

int android_inspect_apk_buf(const uint8_t *buf,
                            size_t len,
                            android_pkg_kind_t kind_hint,
                            android_apk_info_t *out,
                            char *err_buf,
                            size_t err_cap) {
    if (!buf && kind_hint != ANDROID_PKG_AAB) {
        if (out) {
            memset(out, 0, sizeof(*out));
        }
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }
    zip_reader_t r;
    r.buf = buf;
    r.fd = -1;
    r.size = (uint64_t)len;
    return inspect_apk_reader(&r, kind_hint, out, err_buf, err_cap);
}

int android_inspect_apk_file(const char *path,
                             android_apk_info_t *out,
                             char *err_buf,
                             size_t err_cap) {
    if (out) {
        memset(out, 0, sizeof(*out));
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!path || path[0] == '\0' || !out) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }

    android_pkg_kind_t hint = ANDROID_PKG_UNKNOWN;
    if (ends_with_ci(path, ".aab")) {
        out->pkg_kind = ANDROID_PKG_AAB;
        copy_cstr(err_buf, err_cap, "apk_aab_requires_bundletool");
        return -1;
    }
    if (ends_with_ci(path, ".xapk")) {
        hint = ANDROID_PKG_XAPK;
    } else if (ends_with_ci(path, ".apk")) {
        hint = ANDROID_PKG_APK;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        copy_cstr(err_buf, err_cap, (errno == ENOENT) ? "apk_not_found" : "apk_read_failed");
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        copy_cstr(err_buf, err_cap, "apk_not_regular");
        return -1;
    }

    zip_reader_t r;
    r.buf = NULL;
    r.fd = fd;
    r.size = (uint64_t)st.st_size;
    int rc = inspect_apk_reader(&r, hint, out, err_buf, err_cap);
    close(fd);
    return rc;
}

int android_check_apk_abi(const android_apk_info_t *info,
                          const android_runtime_info_t *rt,
                          char *err_buf,
                          size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!info) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }
    if (info->pkg_kind == ANDROID_PKG_AAB) {
        copy_cstr(err_buf, err_cap, "apk_aab_requires_bundletool");
        return -1;
    }
    const bool has_arm = info->has_arm64_v8a || info->has_armeabi_v7a;
    const bool has_x86_any = info->has_x86_64 || info->has_x86;
    if (has_arm && !has_x86_any) {
        if (!rt || !rt->translator_available) {
            copy_cstr(err_buf, err_cap, "apk_arm_abi_no_translator");
            return -1;
        }
    }
    return 0;
}

/* =========================================================================
 * Waydroid Runtime, BinderFS & Optional ARM Translator Detection
 * ========================================================================= */
static void read_android_domain_conf(const char *sysroot,
                                     char *out_runtime,
                                     size_t rt_cap,
                                     char *out_translator,
                                     size_t tr_cap) {
    if (out_runtime && rt_cap > 0u) {
        out_runtime[0] = '\0';
    }
    if (out_translator && tr_cap > 0u) {
        out_translator[0] = '\0';
    }
    char conf_path[PATH_MAX];
    if (!resolve_sysroot_rel(sysroot, "etc/rustic-android-domain.conf",
                             conf_path, sizeof(conf_path))) {
        return;
    }
    FILE *fp = fopen(conf_path, "re");
    if (!fp) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_inplace(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        if (strcmp(k, "runtime") == 0 && out_runtime && rt_cap > 0u) {
            if (strcmp(v, "waydroid") == 0) {
                copy_cstr(out_runtime, rt_cap, v);
            }
        } else if (strcmp(k, "arm_translator") == 0 && out_translator && tr_cap > 0u) {
            if (strcmp(v, "libndk_translation") == 0 ||
                strcmp(v, "libhoudini") == 0 ||
                strcmp(v, "none") == 0) {
                copy_cstr(out_translator, tr_cap, v);
            }
        }
    }
    fclose(fp);
}

void android_detect_runtime(const char *sysroot,
                            const char *path_override,
                            android_runtime_info_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    copy_cstr(out->runtime, sizeof(out->runtime), "none");
    copy_cstr(out->abi, sizeof(out->abi), "none");
    copy_cstr(out->translator_name, sizeof(out->translator_name), "none");

    const bool is_root = is_root_sysroot(sysroot);

    /* 1. Detect `waydroid` binary via RUSTIC_ANDROID_PATH, path_override, sysroot, or PATH. */
    const char *env_android_path = getenv("RUSTIC_ANDROID_PATH");
    if (env_android_path && env_android_path[0] != '\0') {
        if (resolve_in_path_list(env_android_path, "waydroid",
                                 out->waydroid_bin, sizeof(out->waydroid_bin))) {
            out->available = true;
            copy_cstr(out->runtime, sizeof(out->runtime), "waydroid");
        }
    }

    if (!out->available && path_override && path_override[0] != '\0') {
        if (resolve_in_path_list(path_override, "waydroid",
                                 out->waydroid_bin, sizeof(out->waydroid_bin))) {
            out->available = true;
            copy_cstr(out->runtime, sizeof(out->runtime), "waydroid");
        }
    }

    if (!out->available) {
        const char *waydroid_rels[] = {
            "usr/bin/waydroid",
            "usr/local/bin/waydroid",
            "bin/waydroid",
            "opt/waydroid/bin/waydroid",
        };
        for (size_t i = 0u; i < sizeof(waydroid_rels) / sizeof(waydroid_rels[0]); i++) {
            char cand[PATH_MAX];
            if (resolve_sysroot_rel(sysroot, waydroid_rels[i], cand, sizeof(cand)) &&
                is_executable_file(cand)) {
                copy_cstr(out->waydroid_bin, sizeof(out->waydroid_bin), cand);
                out->available = true;
                copy_cstr(out->runtime, sizeof(out->runtime), "waydroid");
                break;
            }
        }
    }

    if (!out->available && is_root) {
        const char *env_path = getenv("PATH");
        if (env_path && env_path[0] != '\0' &&
            resolve_in_path_list(env_path, "waydroid",
                                 out->waydroid_bin, sizeof(out->waydroid_bin))) {
            out->available = true;
            copy_cstr(out->runtime, sizeof(out->runtime), "waydroid");
        }
    }

    /* 2. Detect binderfs (`/dev/binderfs`, `/dev/binder`, or RUSTIC_ANDROID_BINDER override). */
    const char *env_binder = getenv("RUSTIC_ANDROID_BINDER");
    if (env_binder && env_binder[0] != '\0') {
        if (strcmp(env_binder, "1") == 0 || equals_ci(env_binder, "true")) {
            out->binder_available = true;
        } else if (strcmp(env_binder, "0") == 0 || equals_ci(env_binder, "false")) {
            out->binder_available = false;
        } else {
            out->binder_available = path_exists_any(env_binder);
        }
    } else {
        const char *binder_rels[] = {
            "dev/binderfs/binder-control",
            "dev/binderfs",
            "dev/binder",
            "dev/hwbinder",
        };
        for (size_t i = 0u; i < sizeof(binder_rels) / sizeof(binder_rels[0]); i++) {
            char cand[PATH_MAX];
            if (resolve_sysroot_rel(sysroot, binder_rels[i], cand, sizeof(cand)) &&
                path_exists_any(cand)) {
                out->binder_available = true;
                break;
            }
        }
    }

    /* 3. Detect optional ARM binary translator (`libndk_translation` / `libhoudini` / env). */
    char conf_runtime[32];
    char conf_translator[32];
    read_android_domain_conf(sysroot, conf_runtime, sizeof(conf_runtime),
                             conf_translator, sizeof(conf_translator));
    if (out->available && conf_runtime[0] != '\0') {
        copy_cstr(out->runtime, sizeof(out->runtime), conf_runtime);
    }

    const char *env_tr = getenv("RUSTIC_ANDROID_ARM_TRANSLATOR");
    if (env_tr && env_tr[0] != '\0') {
        if (strcmp(env_tr, "1") == 0 || equals_ci(env_tr, "true")) {
            out->translator_available = true;
            copy_cstr(out->translator_name, sizeof(out->translator_name), "libndk_translation");
        } else if (strcmp(env_tr, "libndk_translation") == 0 ||
                   strcmp(env_tr, "libhoudini") == 0) {
            out->translator_available = true;
            copy_cstr(out->translator_name, sizeof(out->translator_name), env_tr);
        } else {
            out->translator_available = false;
            copy_cstr(out->translator_name, sizeof(out->translator_name), "none");
        }
    } else {
        const struct {
            const char *rel;
            const char *name;
        } tr_probes[] = {
            { "usr/lib/waydroid/libndk_translation.so", "libndk_translation" },
            { "usr/lib64/libndk_translation.so", "libndk_translation" },
            { "var/lib/waydroid/overlay/system/lib64/libndk_translation.so", "libndk_translation" },
            { "var/lib/waydroid/overlay/system/lib/libndk_translation.so", "libndk_translation" },
            { "usr/lib/waydroid/libhoudini.so", "libhoudini" },
            { "usr/lib64/libhoudini.so", "libhoudini" },
            { "var/lib/waydroid/overlay/system/lib64/libhoudini.so", "libhoudini" },
            { "var/lib/waydroid/overlay/system/lib/libhoudini.so", "libhoudini" },
        };
        for (size_t i = 0u; i < sizeof(tr_probes) / sizeof(tr_probes[0]); i++) {
            char cand[PATH_MAX];
            if (resolve_sysroot_rel(sysroot, tr_probes[i].rel, cand, sizeof(cand)) &&
                file_exists_regular(cand)) {
                out->translator_available = true;
                copy_cstr(out->translator_name, sizeof(out->translator_name), tr_probes[i].name);
                break;
            }
        }
        if (!out->translator_available &&
            (strcmp(conf_translator, "libndk_translation") == 0 ||
             strcmp(conf_translator, "libhoudini") == 0)) {
            out->translator_available = true;
            copy_cstr(out->translator_name, sizeof(out->translator_name), conf_translator);
        }
    }

    /* 4. Derive effective android_abi string. */
    if (!out->available) {
        copy_cstr(out->abi, sizeof(out->abi), "none");
    } else if (out->translator_available) {
        copy_cstr(out->abi, sizeof(out->abi), "x86_64+arm64");
    } else {
        copy_cstr(out->abi, sizeof(out->abi), "x86_64");
    }
}

void android_mgr_init(android_mgr_t *am,
                      const char *sysroot,
                      const char *android_root,
                      const char *home_dir) {
    if (!am) {
        return;
    }
    memset(am, 0, sizeof(*am));
    copy_cstr(am->sysroot, sizeof(am->sysroot),
              (sysroot && sysroot[0] != '\0') ? sysroot : "/");
    copy_cstr(am->home_dir, sizeof(am->home_dir),
              (home_dir && home_dir[0] != '\0') ? home_dir : "/home");

    const char *env_root = getenv("RUSTIC_ANDROID_ROOT");
    if (android_root && android_root[0] != '\0') {
        copy_cstr(am->android_root, sizeof(am->android_root), android_root);
    } else if (env_root && env_root[0] != '\0') {
        copy_cstr(am->android_root, sizeof(am->android_root), env_root);
    } else if (is_root_sysroot(am->sysroot)) {
        copy_cstr(am->android_root, sizeof(am->android_root), ANDROID_DEFAULT_ROOT);
    } else {
        char derived[PATH_MAX];
        if (join_path2(derived, sizeof(derived), am->sysroot, "var/apps/android")) {
            copy_cstr(am->android_root, sizeof(am->android_root), derived);
        } else {
            copy_cstr(am->android_root, sizeof(am->android_root), ANDROID_DEFAULT_ROOT);
        }
    }
    android_mgr_refresh(am);
}

void android_mgr_refresh(android_mgr_t *am) {
    if (!am) {
        return;
    }
    android_detect_runtime(am->sysroot, NULL, &am->info);
}

/* =========================================================================
 * Isolated 0700 Profile Creation & Metadata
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

int android_profile_ensure(android_mgr_t *am,
                           const char *profile_name,
                           char *out_profile_path,
                           size_t profile_cap,
                           char *err_buf,
                           size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!am || !android_profile_name_valid(profile_name)) {
        copy_cstr(err_buf, err_cap, "invalid_profile");
        return -1;
    }

    if (mkdir_p_mode(am->android_root, 0700) != 0) {
        copy_cstr(err_buf, err_cap, "android_root_create_failed");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(am->android_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "android_root_realpath_failed");
        return -1;
    }

    char profile_dir[PATH_MAX];
    if (!join_path2(profile_dir, sizeof(profile_dir), canon_root, profile_name)) {
        copy_cstr(err_buf, err_cap, "profile_path_too_long");
        return -1;
    }

    struct stat st;
    if (lstat(profile_dir, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            copy_cstr(err_buf, err_cap, "symlink_profile_rejected");
            return -1;
        }
        if (!S_ISDIR(st.st_mode)) {
            copy_cstr(err_buf, err_cap, "profile_not_dir");
            return -1;
        }
    } else if (errno == ENOENT) {
        if (mkdir(profile_dir, 0700) != 0 && errno != EEXIST) {
            copy_cstr(err_buf, err_cap, "profile_mkdir_failed");
            return -1;
        }
        if (lstat(profile_dir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            copy_cstr(err_buf, err_cap, "symlink_profile_rejected");
            return -1;
        }
    } else {
        copy_cstr(err_buf, err_cap, "profile_stat_failed");
        return -1;
    }

    (void)chmod(profile_dir, 0700);

    char canon_profile[PATH_MAX];
    if (!verify_direct_child(canon_root, profile_dir, profile_name,
                             canon_profile, sizeof(canon_profile))) {
        copy_cstr(err_buf, err_cap, "profile_escape_rejected");
        return -1;
    }

    if (ensure_private_subdir(canon_profile, "data") != 0 ||
        ensure_private_subdir(canon_profile, "apps") != 0 ||
        ensure_private_subdir(canon_profile, "cache") != 0) {
        copy_cstr(err_buf, err_cap, "profile_subdir_failed");
        return -1;
    }

    /* Write `.rustic-android-profile.meta` without following symlinks. */
    char meta_path[PATH_MAX];
    if (join_path2(meta_path, sizeof(meta_path), canon_profile, ".rustic-android-profile.meta")) {
        int fd = open(meta_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const char *rt = am->info.available ? am->info.runtime : "waydroid";
            const char *abi = (am->info.abi[0] != '\0' && strcmp(am->info.abi, "none") != 0)
                                  ? am->info.abi
                                  : (am->info.translator_available ? "x86_64+arm64" : "x86_64");
            char meta[160];
            int len = snprintf(meta, sizeof(meta), "runtime=%s\nabi=%s\n", rt, abi);
            if (len > 0 && (size_t)len < sizeof(meta)) {
                ssize_t ignored = write(fd, meta, (size_t)len);
                (void)ignored;
            }
            close(fd);
        }
    }

    if (out_profile_path && profile_cap > 0u) {
        copy_cstr(out_profile_path, profile_cap, canon_profile);
    }
    return 0;
}

/* =========================================================================
 * Profile Enumeration & `<profile>/apps/<app>.desktop` Discovery
 * ========================================================================= */
static void read_android_profile_meta(const char *profile_dir,
                                      const android_runtime_info_t *fallback,
                                      char *out_runtime,
                                      size_t rt_cap,
                                      char *out_abi,
                                      size_t abi_cap) {
    const char *def_rt = (fallback && fallback->available) ? fallback->runtime : "waydroid";
    const char *def_abi = (fallback && fallback->abi[0] != '\0' && strcmp(fallback->abi, "none") != 0)
                              ? fallback->abi
                              : "x86_64";
    copy_cstr(out_runtime, rt_cap, def_rt);
    copy_cstr(out_abi, abi_cap, def_abi);

    char meta_path[PATH_MAX];
    if (!join_path2(meta_path, sizeof(meta_path), profile_dir, ".rustic-android-profile.meta")) {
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
        } else if (strcmp(line, "abi") == 0 && eq[1] != '\0') {
            copy_cstr(out_abi, abi_cap, eq + 1);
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

static void catalog_add_android_app(desktop_catalog_t *cat,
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
    sanitize_tsv_cell((icon && icon[0] != '\0') ? icon : "waydroid", a->icon, sizeof(a->icon));
    sanitize_tsv_cell((categories && categories[0] != '\0') ? categories : "Android;Waydroid;",
                      a->categories, sizeof(a->categories));
    copy_cstr(a->domain, sizeof(a->domain), "android");
}

static bool parse_android_desktop_file(const char *path,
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
    sanitize_profile_stem(stem, out->id, sizeof(out->id));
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
    copy_cstr(out->domain, sizeof(out->domain), "android");
    return true;
}

static uint32_t scan_profile_apps_and_tsv(const char *profile_dir,
                                          desktop_catalog_t *cat) {
    uint32_t app_count = 0u;

    /* 1. Scan `<profile>/apps/<app>.desktop` (skipping symlinks & hidden entries). */
    char apps_dir[PATH_MAX];
    if (join_path2(apps_dir, sizeof(apps_dir), profile_dir, "apps")) {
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
                    if (!parse_android_desktop_file(fpath, de->d_name, &parsed)) {
                        continue;
                    }
                    app_count++;
                    if (cat) {
                        catalog_add_android_app(cat,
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

    /* 2. Scan optional `<profile>/.rustic-android-apps.tsv` (`id\tname\texec[\ticon[\tcategories]]`). */
    char tsv_path[PATH_MAX];
    if (join_path2(tsv_path, sizeof(tsv_path), profile_dir, ".rustic-android-apps.tsv")) {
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
                        sanitize_profile_stem(cols[0], app_id, sizeof(app_id));
                        catalog_add_android_app(
                            cat,
                            app_id,
                            cols[1],
                            cols[2],
                            (ncols >= 4u && cols[3][0] != '\0') ? cols[3] : "waydroid",
                            (ncols >= 5u && cols[4][0] != '\0') ? cols[4] : "Android;Waydroid;");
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

static int compare_android_profiles(const void *a, const void *b) {
    const android_profile_entry_t *pa = (const android_profile_entry_t *)a;
    const android_profile_entry_t *pb = (const android_profile_entry_t *)b;
    return strcmp(pa->profile, pb->profile);
}

int android_profile_list(const android_mgr_t *am, android_profile_list_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (!am || am->android_root[0] == '\0') {
        return 0;
    }

    DIR *dir = opendir(am->android_root);
    if (!dir) {
        return 0;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && out->count < ANDROID_MAX_PROFILES) {
        if (!android_profile_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        if (!join_path2(pdir, sizeof(pdir), am->android_root, de->d_name)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }

        android_profile_entry_t *e = &out->entries[out->count++];
        memset(e, 0, sizeof(*e));
        copy_cstr(e->profile, sizeof(e->profile), de->d_name);
        read_android_profile_meta(pdir, &am->info, e->runtime, sizeof(e->runtime),
                                  e->abi, sizeof(e->abi));
        e->app_count = scan_profile_apps_and_tsv(pdir, NULL);

        char data_dir[PATH_MAX];
        struct stat dst;
        if (join_path2(data_dir, sizeof(data_dir), pdir, "data") &&
            lstat(data_dir, &dst) == 0 && !S_ISLNK(dst.st_mode) && S_ISDIR(dst.st_mode)) {
            copy_cstr(e->status, sizeof(e->status), "ready");
        } else {
            copy_cstr(e->status, sizeof(e->status), "empty");
        }
    }
    closedir(dir);

    if (out->count > 1u) {
        qsort(out->entries, out->count, sizeof(out->entries[0]), compare_android_profiles);
    }
    return 0;
}

size_t android_profile_list_format_tsv(const android_profile_list_t *list,
                                       char *out,
                                       size_t cap) {
    if (!list || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    size_t pos = 0u;
    for (size_t i = 0u; i < list->count; i++) {
        const android_profile_entry_t *e = &list->entries[i];
        int n = snprintf(out + pos, cap - pos, "%s\t%s\t%s\t%u\t%s\n",
                         e->profile,
                         e->runtime,
                         e->abi,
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

size_t android_scan_desktop_apps(const android_mgr_t *am, desktop_catalog_t *cat) {
    if (!am || !cat || am->android_root[0] == '\0') {
        return 0u;
    }
    size_t before = cat->count;
    DIR *dir = opendir(am->android_root);
    if (!dir) {
        return 0u;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && cat->count < APP_MAX_DESKTOP_APPS) {
        if (!android_profile_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        if (!join_path2(pdir, sizeof(pdir), am->android_root, de->d_name)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }
        (void)scan_profile_apps_and_tsv(pdir, cat);
    }
    closedir(dir);
    return cat->count - before;
}

/* =========================================================================
 * Safe No-Symlink Recursive Profile Reset
 * ========================================================================= */
static int unlink_dir_contents_nofollow(int dir_fd, int depth) {
    if (depth > ANDROID_MAX_REMOVE_DEPTH) {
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

int android_profile_reset(const android_mgr_t *am,
                          const char *profile_name,
                          char *err_buf,
                          size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!am || !android_profile_name_valid(profile_name)) {
        copy_cstr(err_buf, err_cap, "invalid_profile");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(am->android_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "android_root_missing");
        return -1;
    }

    int root_fd = open(canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        copy_cstr(err_buf, err_cap, "android_root_open_failed");
        return -1;
    }

    struct stat st;
    if (fstatat(root_fd, profile_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int saved = errno;
        close(root_fd);
        copy_cstr(err_buf, err_cap,
                  (saved == ENOENT) ? "profile_not_found" : "profile_stat_failed");
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "symlink_rejected");
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "profile_not_dir");
        return -1;
    }

    char candidate[PATH_MAX];
    if (!join_path2(candidate, sizeof(candidate), canon_root, profile_name)) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "profile_path_too_long");
        return -1;
    }
    char canon_profile[PATH_MAX];
    if (!verify_direct_child(canon_root, candidate, profile_name,
                             canon_profile, sizeof(canon_profile))) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "profile_escape_rejected");
        return -1;
    }

    /* Extra safety guard: refuse if canonical profile ever equals or contains home_dir. */
    char canon_home[PATH_MAX];
    if (am->home_dir[0] != '\0' && realpath(am->home_dir, canon_home) != NULL) {
        size_t plen = strlen(canon_profile);
        if (strcmp(canon_home, canon_profile) == 0 ||
            (strncmp(canon_home, canon_profile, plen) == 0 && canon_home[plen] == '/')) {
            close(root_fd);
            copy_cstr(err_buf, err_cap, "home_dir_protected");
            return -1;
        }
    }

    int target_fd = openat(root_fd, profile_name,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (target_fd < 0) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "profile_open_failed");
        return -1;
    }

    int rc = unlink_dir_contents_nofollow(target_fd, 0);
    close(target_fd);
    if (rc != 0) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "profile_remove_failed");
        return -1;
    }
    if (unlinkat(root_fd, profile_name, AT_REMOVEDIR) != 0) {
        close(root_fd);
        copy_cstr(err_buf, err_cap, "profile_rmdir_failed");
        return -1;
    }
    close(root_fd);
    return 0;
}

/* =========================================================================
 * Waydroid No-Shell Command Translation (`fork()` + `execvp()`)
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

static const char *path_basename(const char *p) {
    const char *base = p;
    for (; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            base = p + 1;
        }
    }
    return base;
}

static bool is_valid_android_pkg_id(const char *pkg) {
    if (!pkg || pkg[0] == '\0' || pkg[0] == '.') {
        return false;
    }
    size_t len = strlen(pkg);
    if (len == 0u || len > 128u || strstr(pkg, "..") != NULL) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)pkg[i];
        if (!isalnum(c) && c != '.' && c != '_' && c != '-') {
            return false;
        }
    }
    return true;
}

int android_prepare_launch(android_mgr_t *am,
                           const app_launch_req_t *req,
                           const char *exec_cmd,
                           android_launch_plan_t *out_plan,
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
    if (!am || !req || !exec_cmd || exec_cmd[0] == '\0' || !out_plan ||
        !storage || storage_cap == 0u || !argv || max_argv < 8u || !out_argc) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }

    android_mgr_refresh(am);

    /* 1. Validate explicit profile or derive deterministic sanitized profile name. */
    if (req->prefix[0] != '\0') {
        if (!android_profile_name_valid(req->prefix)) {
            copy_cstr(err_buf, err_cap, "invalid_profile");
            return -1;
        }
        copy_cstr(out_plan->profile_name, sizeof(out_plan->profile_name), req->prefix);
    } else {
        android_derive_profile_name(req->app_id, exec_cmd,
                                    out_plan->profile_name, sizeof(out_plan->profile_name));
    }

    /* 2. Tokenize exec_cmd without shell; preserve unquoted paths ending in .apk/.xapk/.aab. */
    char tmp_store[1024];
    size_t tmp_pos = 0u;
    char *exec_toks[APP_MAX_LAUNCH_ARGV];
    size_t exec_ntoks = 0u;

    char trimmed_cmd[PATH_MAX];
    copy_cstr(trimmed_cmd, sizeof(trimmed_cmd), exec_cmd);
    strip_trailing_slashes(trimmed_cmd);

    const bool has_quotes = (strchr(exec_cmd, '"') != NULL || strchr(exec_cmd, '\'') != NULL);
    if (!has_quotes && android_is_package_path(trimmed_cmd)) {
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
    const char *waydroid_bin =
        am->info.waydroid_bin[0] != '\0' ? am->info.waydroid_bin : "waydroid";
    copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), waydroid_bin);

    /* 3. Inspect target (.apk/.xapk/.aab) BEFORE mutating any profile directory. */
    if (ends_with_ci(target_clean, ".aab")) {
        copy_cstr(err_buf, err_cap, "apk_aab_requires_bundletool");
        return -1;
    } else if (ends_with_ci(target_clean, ".apk") || ends_with_ci(target_clean, ".xapk")) {
        out_plan->kind = ends_with_ci(target_clean, ".xapk")
                             ? ANDROID_LAUNCH_XAPK
                             : ANDROID_LAUNCH_APK;
        if (android_inspect_apk_file(target_clean, &out_plan->apk_info,
                                     err_buf, err_cap) != 0) {
            return -1;
        }
        if (android_check_apk_abi(&out_plan->apk_info, &am->info,
                                  err_buf, err_cap) != 0) {
            return -1;
        }
        copy_cstr(out_plan->target_path, sizeof(out_plan->target_path), target_clean);
    } else if (strcmp(base, "waydroid") == 0) {
        out_plan->kind = ANDROID_LAUNCH_DIRECT;
        copy_cstr(out_plan->target_path, sizeof(out_plan->target_path),
                  exec_ntoks > 1u ? exec_toks[exec_ntoks - 1u] : "");
    } else {
        if (!is_valid_android_pkg_id(target_clean)) {
            copy_cstr(err_buf, err_cap, "invalid_android_package");
            return -1;
        }
        out_plan->kind = ANDROID_LAUNCH_PACKAGE;
        copy_cstr(out_plan->target_path, sizeof(out_plan->target_path), target_clean);
    }

    /* 4. Target validated -> ensure isolated 0700 ANDROID_DATA profile directory exists. */
    if (android_profile_ensure(am,
                               out_plan->profile_name,
                               out_plan->profile_path,
                               sizeof(out_plan->profile_path),
                               err_buf,
                               err_cap) != 0) {
        return -1;
    }

    /* 5. Build direct argv[] for fork()+execvp() (zero shell invocation). */
    size_t storage_pos = 0u;
    size_t argc = 0u;
    const size_t max_cmd_args = max_argv - 2u; /* leave room for optional url + NULL */

    if (out_plan->kind == ANDROID_LAUNCH_APK || out_plan->kind == ANDROID_LAUNCH_XAPK) {
        if (push_storage_token(waydroid_bin, storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("app", storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("install", storage, storage_cap, &storage_pos,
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
    } else if (out_plan->kind == ANDROID_LAUNCH_DIRECT) {
        if (push_storage_token(waydroid_bin, storage, storage_cap, &storage_pos,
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
    } else {
        if (push_storage_token(waydroid_bin, storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("app", storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("launch", storage, storage_cap, &storage_pos,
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
