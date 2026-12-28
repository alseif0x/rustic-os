/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Isolated Darling/macOS prefix, `.app` bundle `Info.plist`, Mach-O header
 * validation, and `.app`/`.dmg`/`.pkg` launch manager for `rustic-app-agent`.
 *
 * Security invariants:
 *   - Prefix names strictly match `[a-zA-Z0-9._-]{1,48}`, with NO leading `.`,
 *     NO `..`, and NO `/` (matching `apps/driver-vm-srv/src/app_ctrl.rs`).
 *   - Every prefix lives strictly as a direct `0700` child of `<mac_root>`,
 *     verified via `realpath()` + `lstat()`/`fstatat(..., AT_SYMLINK_NOFOLLOW)`.
 *   - Recursive prefix reset uses `openat(..., O_DIRECTORY | O_NOFOLLOW)` +
 *     `unlinkat()` and NEVER follows symlinks (protecting `/home` and `/`).
 *   - `.app` `Contents/Info.plist` XML `CFBundleExecutable` values are strictly
 *     validated (no `/`, `\`, `..`, NUL, or control chars) and verified to stay
 *     inside `<bundle>/Contents/MacOS/`.
 *   - Thin and Universal Fat Mach-O binaries are inspected before launch;
 *     Apple Silicon (`CPU_TYPE_ARM64`) only binaries fail cleanly with
 *     `"macho_arm64_unsupported"`.
 *   - `.app`, `.dmg`, `.pkg`, and raw Mach-O launches translate strictly into
 *     direct `argv[]` arrays for `fork()+execvp()` with zero shell invocation.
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

#define MAC_MAX_REMOVE_DEPTH  32
#define MAC_MAX_PLIST_BYTES   65536u
#define MAC_MAX_FAT_ARCHES    32u

#define MACHO_MAGIC_32        0xFEEDFACEu
#define MACHO_MAGIC_64        0xFEEDFACFu
#define MACHO_FAT_MAGIC_32    0xCAFEBABEu
#define MACHO_FAT_MAGIC_64    0xCAFEBABFu

#define MACHO_CPU_TYPE_I386     0x00000007u
#define MACHO_CPU_TYPE_ARM      0x0000000Cu
#define MACHO_CPU_TYPE_X86_64   0x01000007u
#define MACHO_CPU_TYPE_ARM64    0x0100000Cu
#define MACHO_CPU_TYPE_ARM64_32 0x0200000Cu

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

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) |
           ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

/* =========================================================================
 * Strict Prefix Name Validation & Derivation
 * ========================================================================= */
bool mac_prefix_name_valid(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') {
        return false;
    }
    size_t len = strlen(name);
    if (len == 0u || len > MAC_PREFIX_NAME_MAX) {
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

static void sanitize_prefix_stem(const char *raw, char *out, size_t cap) {
    if (!out || cap < 2u) {
        return;
    }
    out[0] = '\0';
    if (!raw || raw[0] == '\0') {
        return;
    }

    char tmp[MAC_PREFIX_NAME_MAX + 2u];
    size_t w = 0u;
    bool prev_dash = false;
    bool prev_dot = false;
    for (size_t i = 0u; raw[i] != '\0' && w < MAC_PREFIX_NAME_MAX; i++) {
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

void mac_derive_prefix_name(const char *app_id,
                            const char *target_path,
                            char *out,
                            size_t cap) {
    if (!out || cap < 2u) {
        return;
    }
    out[0] = '\0';

    if (app_id && app_id[0] != '\0' &&
        strcmp(app_id, "app") != 0 &&
        strcmp(app_id, "darling") != 0 &&
        strcmp(app_id, "macos") != 0 &&
        strcmp(app_id, "mac") != 0 &&
        strcmp(app_id, "installer") != 0 &&
        strcmp(app_id, "hdiutil") != 0) {
        char stem[256];
        copy_cstr(stem, sizeof(stem), app_id);
        size_t slen = strlen(stem);
        if (slen > 4u && (ends_with_ci(stem, ".app") ||
                          ends_with_ci(stem, ".dmg") ||
                          ends_with_ci(stem, ".pkg"))) {
            stem[slen - 4u] = '\0';
        }
        sanitize_prefix_stem(stem, out, cap);
        if (mac_prefix_name_valid(out)) {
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
        size_t slen = strlen(stem);
        if (slen > 4u && (ends_with_ci(stem, ".app") ||
                          ends_with_ci(stem, ".dmg") ||
                          ends_with_ci(stem, ".pkg"))) {
            stem[slen - 4u] = '\0';
        }
        sanitize_prefix_stem(stem, out, cap);
        if (mac_prefix_name_valid(out)) {
            return;
        }
    }

    copy_cstr(out, cap, "default");
}

/* =========================================================================
 * `.app` Bundle `Info.plist` XML Parser & Validation
 * ========================================================================= */
bool mac_bundle_exec_name_valid(const char *name) {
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
        if (c == '/' || c == '\\' ||
            c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>') {
            return false;
        }
    }
    return true;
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
                } else if (elen >= 4u && elen <= 10u && src[i + 1u] == '#') {
                    char numbuf[16];
                    size_t nlen = elen - 3u;
                    bool is_hex = false;
                    size_t start = i + 2u;
                    if (nlen > 1u && (src[start] == 'x' || src[start] == 'X')) {
                        is_hex = true;
                        start++;
                        nlen--;
                    }
                    if (nlen > 0u && nlen < sizeof(numbuf)) {
                        memcpy(numbuf, src + start, nlen);
                        numbuf[nlen] = '\0';
                        char *endp = NULL;
                        unsigned long cp = strtoul(numbuf, &endp, is_hex ? 16 : 10);
                        if (endp && *endp == '\0') {
                            if (cp == 0ul) {
                                /* Reject NUL character entity injection. */
                                dst[0] = '\0';
                                return false;
                            }
                            if (cp <= 0x7Ful) {
                                decoded = (char)cp;
                                matched = true;
                            }
                        }
                    }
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

int mac_plist_parse_buf(const char *xml, size_t len, mac_plist_info_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (!xml || len == 0u) {
        return -1;
    }
    if (memchr(xml, '\0', len) != NULL) {
        return -1;
    }
    if (len >= 6u && memcmp(xml, "bplist", 6u) == 0) {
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

        /* Skip processing instructions `<?...?>` and `<!DOCTYPE ...>`. */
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
            /* Trim surrounding whitespace on key name. */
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

        /* Skip any other tag cleanly. */
        size_t gt = pos + 1u;
        while (gt < len && xml[gt] != '>') {
            gt++;
        }
        pos = (gt < len) ? (gt + 1u) : len;
    }

    return seen_dict ? 0 : -1;
}

int mac_plist_parse_file(const char *plist_path, mac_plist_info_t *out) {
    if (!plist_path || plist_path[0] == '\0' || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    int fd = open(plist_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    char *buf = (char *)malloc(MAC_MAX_PLIST_BYTES + 1u);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t total = 0u;
    while (total < MAC_MAX_PLIST_BYTES) {
        ssize_t nr = read(fd, buf + total, MAC_MAX_PLIST_BYTES - total);
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1;
        }
        if (nr == 0) {
            break;
        }
        total += (size_t)nr;
    }
    close(fd);
    buf[total] = '\0';

    int rc = mac_plist_parse_buf(buf, total, out);
    free(buf);
    return rc;
}

int mac_resolve_app_bundle(const char *bundle_dir,
                           char *out_exec_path,
                           size_t exec_cap,
                           char *out_name,
                           size_t name_cap,
                           char *err_buf,
                           size_t err_cap) {
    if (out_exec_path && exec_cap > 0u) {
        out_exec_path[0] = '\0';
    }
    if (out_name && name_cap > 0u) {
        out_name[0] = '\0';
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!bundle_dir || bundle_dir[0] == '\0') {
        copy_cstr(err_buf, err_cap, "invalid_app_bundle");
        return -1;
    }

    char clean_dir[PATH_MAX];
    copy_cstr(clean_dir, sizeof(clean_dir), bundle_dir);
    strip_trailing_slashes(clean_dir);

    struct stat st;
    if (stat(clean_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        copy_cstr(err_buf, err_cap, "app_bundle_not_found");
        return -1;
    }

    char plist_path[PATH_MAX];
    if (!join_path2(plist_path, sizeof(plist_path), clean_dir, "Contents/Info.plist")) {
        copy_cstr(err_buf, err_cap, "bundle_path_too_long");
        return -1;
    }

    mac_plist_info_t plist;
    if (mac_plist_parse_file(plist_path, &plist) != 0) {
        copy_cstr(err_buf, err_cap, "invalid_info_plist");
        return -1;
    }
    if (plist.bundle_executable[0] == '\0') {
        copy_cstr(err_buf, err_cap, "missing_bundle_executable");
        return -1;
    }
    if (!mac_bundle_exec_name_valid(plist.bundle_executable)) {
        copy_cstr(err_buf, err_cap, "invalid_bundle_executable");
        return -1;
    }

    char macos_dir[PATH_MAX];
    char candidate[PATH_MAX];
    if (!join_path2(macos_dir, sizeof(macos_dir), clean_dir, "Contents/MacOS") ||
        !join_path2(candidate, sizeof(candidate), macos_dir, plist.bundle_executable)) {
        copy_cstr(err_buf, err_cap, "bundle_path_too_long");
        return -1;
    }

    struct stat est;
    if (lstat(candidate, &est) != 0) {
        copy_cstr(err_buf, err_cap, "bundle_exec_missing");
        return -1;
    }
    if (S_ISLNK(est.st_mode)) {
        copy_cstr(err_buf, err_cap, "bundle_exec_symlink_rejected");
        return -1;
    }
    if (!S_ISREG(est.st_mode)) {
        copy_cstr(err_buf, err_cap, "bundle_exec_not_regular");
        return -1;
    }

    char canon_macos[PATH_MAX];
    char canon_exec[PATH_MAX];
    if (!realpath(macos_dir, canon_macos) || !realpath(candidate, canon_exec)) {
        copy_cstr(err_buf, err_cap, "bundle_exec_realpath_failed");
        return -1;
    }
    size_t mlen = strlen(canon_macos);
    if (strncmp(canon_exec, canon_macos, mlen) != 0 ||
        canon_exec[mlen] != '/' ||
        strchr(canon_exec + mlen + 1u, '/') != NULL) {
        copy_cstr(err_buf, err_cap, "bundle_exec_escape_rejected");
        return -1;
    }

    if (out_exec_path && exec_cap > 0u) {
        copy_cstr(out_exec_path, exec_cap, candidate);
    }
    if (out_name && name_cap > 0u && plist.bundle_name[0] != '\0') {
        copy_cstr(out_name, name_cap, plist.bundle_name);
    }
    return 0;
}

/* =========================================================================
 * Mach-O Binary Header Inspection (Thin 32/64-bit & Universal Fat)
 * ========================================================================= */
mac_macho_kind_t mac_inspect_macho_buf(const uint8_t *buf, size_t len) {
    if (!buf || len < 8u) {
        return MAC_MACHO_NOT_MACHO;
    }
    uint32_t m_le = read_u32_le(buf);
    uint32_t m_be = read_u32_be(buf);

    /* 1. 64-bit thin Mach-O (LE or BE) */
    if (m_le == MACHO_MAGIC_64 || m_be == MACHO_MAGIC_64) {
        uint32_t cpu = (m_le == MACHO_MAGIC_64) ? read_u32_le(buf + 4) : read_u32_be(buf + 4);
        if (cpu == MACHO_CPU_TYPE_X86_64) {
            return MAC_MACHO_X86_64;
        }
        if (cpu == MACHO_CPU_TYPE_ARM64 || cpu == MACHO_CPU_TYPE_ARM64_32 || cpu == MACHO_CPU_TYPE_ARM) {
            return MAC_MACHO_ARM64_ONLY;
        }
        return MAC_MACHO_UNSUPPORTED_ARCH;
    }

    /* 2. 32-bit thin Mach-O (LE or BE) */
    if (m_le == MACHO_MAGIC_32 || m_be == MACHO_MAGIC_32) {
        uint32_t cpu = (m_le == MACHO_MAGIC_32) ? read_u32_le(buf + 4) : read_u32_be(buf + 4);
        if (cpu == MACHO_CPU_TYPE_I386) {
            return MAC_MACHO_I386;
        }
        if (cpu == MACHO_CPU_TYPE_ARM || cpu == MACHO_CPU_TYPE_ARM64 || cpu == MACHO_CPU_TYPE_ARM64_32) {
            return MAC_MACHO_ARM64_ONLY;
        }
        return MAC_MACHO_UNSUPPORTED_ARCH;
    }

    /* 3. Universal Fat Mach-O (32-bit `0xCAFEBABE` or 64-bit `0xCAFEBABF`, BE or LE) */
    if (m_be == MACHO_FAT_MAGIC_32 || m_le == MACHO_FAT_MAGIC_32 ||
        m_be == MACHO_FAT_MAGIC_64 || m_le == MACHO_FAT_MAGIC_64) {
        const bool is_be = (m_be == MACHO_FAT_MAGIC_32 || m_be == MACHO_FAT_MAGIC_64);
        const size_t entry_sz = (m_be == MACHO_FAT_MAGIC_64 || m_le == MACHO_FAT_MAGIC_64) ? 32u : 20u;
        const uint32_t nfat = is_be ? read_u32_be(buf + 4) : read_u32_le(buf + 4);

        /* Distinguish Java `.class` files (`0xCAFEBABE` + major >= 45) from Mach-O Fat headers. */
        if (m_be == MACHO_FAT_MAGIC_32 && nfat >= 45u) {
            return MAC_MACHO_NOT_MACHO;
        }
        if (nfat == 0u || nfat > MAC_MAX_FAT_ARCHES) {
            return MAC_MACHO_UNSUPPORTED_ARCH;
        }

        bool has_x86_64 = false;
        bool has_i386 = false;
        bool has_arm64 = false;
        size_t inspected = 0u;

        for (uint32_t i = 0u; i < nfat; i++) {
            size_t off = 8u + (size_t)i * entry_sz;
            if (off + 4u > len) {
                break;
            }
            uint32_t cpu = is_be ? read_u32_be(buf + off) : read_u32_le(buf + off);
            inspected++;
            if (cpu == MACHO_CPU_TYPE_X86_64) {
                has_x86_64 = true;
            } else if (cpu == MACHO_CPU_TYPE_I386) {
                has_i386 = true;
            } else if (cpu == MACHO_CPU_TYPE_ARM64 ||
                       cpu == MACHO_CPU_TYPE_ARM64_32 ||
                       cpu == MACHO_CPU_TYPE_ARM) {
                has_arm64 = true;
            }
        }

        if (inspected == 0u) {
            return MAC_MACHO_UNSUPPORTED_ARCH;
        }
        if (has_x86_64) {
            return MAC_MACHO_X86_64;
        }
        if (has_i386) {
            return MAC_MACHO_I386;
        }
        if (has_arm64) {
            return MAC_MACHO_ARM64_ONLY;
        }
        return MAC_MACHO_UNSUPPORTED_ARCH;
    }

    return MAC_MACHO_NOT_MACHO;
}

mac_macho_kind_t mac_inspect_macho_file(const char *path) {
    if (!path || path[0] == '\0') {
        return MAC_MACHO_ERR_IO;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return MAC_MACHO_ERR_IO;
    }
    uint8_t hdr[2048];
    size_t total = 0u;
    while (total < sizeof(hdr)) {
        ssize_t nr = read(fd, hdr + total, sizeof(hdr) - total);
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return MAC_MACHO_ERR_IO;
        }
        if (nr == 0) {
            break;
        }
        total += (size_t)nr;
    }
    close(fd);
    return mac_inspect_macho_buf(hdr, total);
}

/* =========================================================================
 * Runtime & GUI Capability Detection
 * ========================================================================= */
static void read_mac_domain_conf(const char *sysroot,
                                 char *out_runtime,
                                 size_t runtime_cap,
                                 int *out_gui_flag) {
    if (out_runtime && runtime_cap > 0u) {
        out_runtime[0] = '\0';
    }
    if (out_gui_flag) {
        *out_gui_flag = -1;
    }
    char conf_path[PATH_MAX];
    if (!resolve_sysroot_rel(sysroot, "etc/rustic-mac-domain.conf", conf_path, sizeof(conf_path))) {
        return;
    }
    FILE *fp = fopen(conf_path, "re");
    if (!fp) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
            line[--len] = '\0';
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        if (strcmp(k, "runtime") == 0 && out_runtime && runtime_cap > 0u) {
            if (strcmp(v, "darling") == 0) {
                copy_cstr(out_runtime, runtime_cap, v);
            }
        } else if (strcmp(k, "gui") == 0 && out_gui_flag) {
            if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0) {
                *out_gui_flag = 1;
            } else if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0) {
                *out_gui_flag = 0;
            }
        } else if (strcmp(k, "graphics") == 0 && out_gui_flag && *out_gui_flag < 0) {
            if (strcmp(v, "wayland-xwayland") == 0 ||
                strcmp(v, "vulkan-molten") == 0 ||
                strcmp(v, "swrast") == 0) {
                *out_gui_flag = 1;
            }
        }
    }
    fclose(fp);
}

void mac_detect_runtime(const char *sysroot,
                        const char *path_override,
                        mac_runtime_info_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    copy_cstr(out->runtime, sizeof(out->runtime), "none");

    const bool is_root = is_root_sysroot(sysroot);
    const char *search_path = path_override;
    if (!search_path && is_root) {
        search_path = getenv("PATH");
    }

    /* 1. Detect darling binary via RUSTIC_DARLING_BIN, sysroot, or PATH. */
    const char *env_darling = getenv("RUSTIC_DARLING_BIN");
    if (env_darling && env_darling[0] != '\0' && is_executable_file(env_darling)) {
        copy_cstr(out->darling_bin, sizeof(out->darling_bin), env_darling);
        out->available = true;
        copy_cstr(out->runtime, sizeof(out->runtime), "darling");
    }

    if (!out->available) {
        const char *darling_rels[] = {
            "usr/bin/darling",
            "usr/local/bin/darling",
            "bin/darling",
            "opt/darling/bin/darling",
        };
        for (size_t i = 0u; i < sizeof(darling_rels) / sizeof(darling_rels[0]); i++) {
            char cand[PATH_MAX];
            if (resolve_sysroot_rel(sysroot, darling_rels[i], cand, sizeof(cand)) &&
                is_executable_file(cand)) {
                copy_cstr(out->darling_bin, sizeof(out->darling_bin), cand);
                out->available = true;
                copy_cstr(out->runtime, sizeof(out->runtime), "darling");
                break;
            }
        }
    }

    if (!out->available && search_path && search_path[0] != '\0') {
        if (resolve_in_path_list(search_path, "darling", out->darling_bin, sizeof(out->darling_bin))) {
            out->available = true;
            copy_cstr(out->runtime, sizeof(out->runtime), "darling");
        }
    }

    /* 2. Detect macOS GUI capability (XWayland / AppKit / Wayland bridge / config). */
    char conf_runtime[32];
    int conf_gui = -1;
    read_mac_domain_conf(sysroot, conf_runtime, sizeof(conf_runtime), &conf_gui);
    if (out->available && conf_runtime[0] != '\0') {
        copy_cstr(out->runtime, sizeof(out->runtime), conf_runtime);
    }

    const char *env_gui = getenv("RUSTIC_MAC_GUI");
    if (out->available && env_gui && env_gui[0] != '\0') {
        out->gui_available = (strcmp(env_gui, "1") == 0 || strcmp(env_gui, "true") == 0);
    } else if (out->available) {
        if (conf_gui == 0) {
            out->gui_available = false;
        } else {
            const char *gui_probes[] = {
                "usr/bin/Xwayland",
                "usr/bin/rustic-wayland-bridge",
                "usr/libexec/darling/usr/bin/Xwayland",
                "usr/libexec/darling/System/Library/Frameworks/AppKit.framework/AppKit",
                "usr/lib/darling/System/Library/Frameworks/AppKit.framework/AppKit",
                "usr/share/darling/gui-ready",
            };
            for (size_t i = 0u; i < sizeof(gui_probes) / sizeof(gui_probes[0]); i++) {
                char cand[PATH_MAX];
                if (resolve_sysroot_rel(sysroot, gui_probes[i], cand, sizeof(cand)) &&
                    file_exists_regular(cand)) {
                    out->gui_available = true;
                    break;
                }
            }
            if (!out->gui_available && conf_gui == 1) {
                out->gui_available = true;
            }
        }
    }
}

void mac_mgr_init(mac_mgr_t *mm,
                  const char *sysroot,
                  const char *mac_root,
                  const char *home_dir) {
    if (!mm) {
        return;
    }
    memset(mm, 0, sizeof(*mm));
    copy_cstr(mm->sysroot, sizeof(mm->sysroot),
              (sysroot && sysroot[0] != '\0') ? sysroot : "/");
    copy_cstr(mm->home_dir, sizeof(mm->home_dir),
              (home_dir && home_dir[0] != '\0') ? home_dir : "/home");

    if (mac_root && mac_root[0] != '\0') {
        copy_cstr(mm->mac_root, sizeof(mm->mac_root), mac_root);
    } else if (is_root_sysroot(mm->sysroot)) {
        copy_cstr(mm->mac_root, sizeof(mm->mac_root), MAC_DEFAULT_ROOT);
    } else {
        char derived[PATH_MAX];
        if (join_path2(derived, sizeof(derived), mm->sysroot, "var/apps/mac")) {
            copy_cstr(mm->mac_root, sizeof(mm->mac_root), derived);
        } else {
            copy_cstr(mm->mac_root, sizeof(mm->mac_root), MAC_DEFAULT_ROOT);
        }
    }
    mac_mgr_refresh(mm);
}

void mac_mgr_refresh(mac_mgr_t *mm) {
    if (!mm) {
        return;
    }
    mac_detect_runtime(mm->sysroot, NULL, &mm->info);
}

/* =========================================================================
 * Isolated Prefix Creation & Metadata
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

int mac_prefix_ensure(mac_mgr_t *mm,
                      const char *prefix_name,
                      char *out_prefix_path,
                      size_t prefix_cap,
                      char *err_buf,
                      size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!mm || !mac_prefix_name_valid(prefix_name)) {
        copy_cstr(err_buf, err_cap, "invalid_prefix");
        return -1;
    }

    if (mkdir_p_mode(mm->mac_root, 0700) != 0) {
        copy_cstr(err_buf, err_cap, "mac_root_create_failed");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(mm->mac_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "mac_root_realpath_failed");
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

    char users_dir[PATH_MAX];
    if (ensure_private_subdir(canon_prefix, "Applications") != 0 ||
        ensure_private_subdir(canon_prefix, "Users") != 0 ||
        !join_path2(users_dir, sizeof(users_dir), canon_prefix, "Users") ||
        ensure_private_subdir(users_dir, "rustic") != 0) {
        copy_cstr(err_buf, err_cap, "prefix_subdir_failed");
        return -1;
    }

    /* Write `.rustic-mac-prefix.meta` without following symlinks. */
    char meta_path[PATH_MAX];
    if (join_path2(meta_path, sizeof(meta_path), canon_prefix, ".rustic-mac-prefix.meta")) {
        int fd = open(meta_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const char *rt = mm->info.available ? mm->info.runtime : "darling";
            char meta[128];
            int len = snprintf(meta, sizeof(meta), "runtime=%s\ngui=%d\n",
                               rt, mm->info.gui_available ? 1 : 0);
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
 * Prefix Enumeration & macOS `.app` / `.rustic-mac-apps.tsv` Scanning
 * ========================================================================= */
static void read_mac_prefix_meta(const char *prefix_dir,
                                 const mac_runtime_info_t *fallback,
                                 char *out_runtime,
                                 size_t rt_cap,
                                 bool *out_gui) {
    const char *def_rt = (fallback && fallback->available) ? fallback->runtime : "darling";
    copy_cstr(out_runtime, rt_cap, def_rt);
    *out_gui = fallback ? fallback->gui_available : false;

    char meta_path[PATH_MAX];
    if (!join_path2(meta_path, sizeof(meta_path), prefix_dir, ".rustic-mac-prefix.meta")) {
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
        size_t len = strlen(line);
        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
            line[--len] = '\0';
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        if (strcmp(line, "runtime") == 0 && eq[1] != '\0') {
            copy_cstr(out_runtime, rt_cap, eq + 1);
        } else if (strcmp(line, "gui") == 0) {
            *out_gui = (strcmp(eq + 1, "1") == 0 || strcmp(eq + 1, "true") == 0);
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

static void catalog_add_mac_app(desktop_catalog_t *cat,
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
    sanitize_tsv_cell((icon && icon[0] != '\0') ? icon : "darling", a->icon, sizeof(a->icon));
    sanitize_tsv_cell((categories && categories[0] != '\0') ? categories : "macOS;Darling;",
                      a->categories, sizeof(a->categories));
}

static uint32_t scan_prefix_apps_and_tsv(const char *prefix_name,
                                         const char *prefix_dir,
                                         desktop_catalog_t *cat) {
    uint32_t app_count = 0u;

    /* 1. Scan `<prefix>/Applications/<Bundle>.app` bundles (reading CFBundleName when present). */
    char apps_dir[PATH_MAX];
    if (join_path2(apps_dir, sizeof(apps_dir), prefix_dir, "Applications")) {
        struct stat ast;
        if (lstat(apps_dir, &ast) == 0 && S_ISDIR(ast.st_mode)) {
            DIR *ad = opendir(apps_dir);
            if (ad) {
                struct dirent *de = NULL;
                while ((de = readdir(ad)) != NULL) {
                    if (de->d_name[0] == '.' || !ends_with_ci(de->d_name, ".app")) {
                        continue;
                    }
                    char bundle_path[PATH_MAX];
                    if (!join_path2(bundle_path, sizeof(bundle_path), apps_dir, de->d_name)) {
                        continue;
                    }
                    struct stat bst;
                    if (lstat(bundle_path, &bst) != 0 || S_ISLNK(bst.st_mode) || !S_ISDIR(bst.st_mode)) {
                        continue;
                    }
                    app_count++;
                    if (cat) {
                        char stem[128];
                        copy_cstr(stem, sizeof(stem), de->d_name);
                        size_t sl = strlen(stem);
                        if (sl > 4u) {
                            stem[sl - 4u] = '\0';
                        }
                        char display_name[128];
                        copy_cstr(display_name, sizeof(display_name), stem);

                        char plist_path[PATH_MAX];
                        if (join_path2(plist_path, sizeof(plist_path),
                                       bundle_path, "Contents/Info.plist")) {
                            mac_plist_info_t pinfo;
                            if (mac_plist_parse_file(plist_path, &pinfo) == 0 &&
                                pinfo.bundle_name[0] != '\0') {
                                copy_cstr(display_name, sizeof(display_name), pinfo.bundle_name);
                            }
                        }

                        char app_id[64];
                        char raw_id[256];
                        snprintf(raw_id, sizeof(raw_id), "mac-%.48s-%.127s",
                                 prefix_name, stem);
                        sanitize_prefix_stem(raw_id, app_id, sizeof(app_id));
                        catalog_add_mac_app(cat, app_id, display_name, bundle_path,
                                            "darling", "macOS;Darling;");
                    }
                }
                closedir(ad);
            }
        }
    }

    /* 2. Scan `<prefix>/.rustic-mac-apps.tsv` (`id\tname\texec[\ticon[\tcategories]]`). */
    char tsv_path[PATH_MAX];
    if (join_path2(tsv_path, sizeof(tsv_path), prefix_dir, ".rustic-mac-apps.tsv")) {
        int fd = open(tsv_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            FILE *fp = fdopen(fd, "r");
            if (fp) {
                char line[1024];
                while (fgets(line, sizeof(line), fp) != NULL) {
                    size_t len = strlen(line);
                    while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
                        line[--len] = '\0';
                    }
                    if (len == 0u || line[0] == '#') {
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
                        catalog_add_mac_app(
                            cat,
                            app_id,
                            cols[1],
                            cols[2],
                            (ncols >= 4u && cols[3][0] != '\0') ? cols[3] : "darling",
                            (ncols >= 5u && cols[4][0] != '\0') ? cols[4] : "macOS;Darling;");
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

static int compare_mac_prefixes(const void *a, const void *b) {
    const mac_prefix_entry_t *pa = (const mac_prefix_entry_t *)a;
    const mac_prefix_entry_t *pb = (const mac_prefix_entry_t *)b;
    return strcmp(pa->prefix, pb->prefix);
}

int mac_prefix_list(const mac_mgr_t *mm, mac_prefix_list_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (!mm || mm->mac_root[0] == '\0') {
        return 0;
    }

    DIR *dir = opendir(mm->mac_root);
    if (!dir) {
        return 0;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && out->count < MAC_MAX_PREFIXES) {
        if (!mac_prefix_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        if (!join_path2(pdir, sizeof(pdir), mm->mac_root, de->d_name)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }

        mac_prefix_entry_t *e = &out->entries[out->count++];
        memset(e, 0, sizeof(*e));
        copy_cstr(e->prefix, sizeof(e->prefix), de->d_name);
        read_mac_prefix_meta(pdir, &mm->info, e->runtime, sizeof(e->runtime), &e->gui);
        e->app_count = scan_prefix_apps_and_tsv(de->d_name, pdir, NULL);

        char apps_dir[PATH_MAX];
        struct stat ast;
        if (join_path2(apps_dir, sizeof(apps_dir), pdir, "Applications") &&
            lstat(apps_dir, &ast) == 0 && S_ISDIR(ast.st_mode)) {
            copy_cstr(e->status, sizeof(e->status), "ready");
        } else {
            copy_cstr(e->status, sizeof(e->status), "empty");
        }
    }
    closedir(dir);

    if (out->count > 1u) {
        qsort(out->entries, out->count, sizeof(out->entries[0]), compare_mac_prefixes);
    }
    return 0;
}

size_t mac_prefix_list_format_tsv(const mac_prefix_list_t *list, char *out, size_t cap) {
    if (!list || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    size_t pos = 0u;
    for (size_t i = 0u; i < list->count; i++) {
        const mac_prefix_entry_t *e = &list->entries[i];
        int n = snprintf(out + pos, cap - pos, "%s\t%s\t%d\t%u\t%s\n",
                         e->prefix,
                         e->runtime,
                         e->gui ? 1 : 0,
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

size_t mac_scan_desktop_apps(const mac_mgr_t *mm, desktop_catalog_t *cat) {
    if (!mm || !cat || mm->mac_root[0] == '\0') {
        return 0u;
    }
    size_t before = cat->count;
    DIR *dir = opendir(mm->mac_root);
    if (!dir) {
        return 0u;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && cat->count < APP_MAX_DESKTOP_APPS) {
        if (!mac_prefix_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        if (!join_path2(pdir, sizeof(pdir), mm->mac_root, de->d_name)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }
        (void)scan_prefix_apps_and_tsv(de->d_name, pdir, cat);
    }
    closedir(dir);
    return cat->count - before;
}

/* =========================================================================
 * Safe No-Symlink Recursive Prefix Reset
 * ========================================================================= */
static int unlink_dir_contents_nofollow(int dir_fd, int depth) {
    if (depth > MAC_MAX_REMOVE_DEPTH) {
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

int mac_prefix_reset(const mac_mgr_t *mm,
                     const char *prefix_name,
                     char *err_buf,
                     size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!mm || !mac_prefix_name_valid(prefix_name)) {
        copy_cstr(err_buf, err_cap, "invalid_prefix");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(mm->mac_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "mac_root_missing");
        return -1;
    }

    int root_fd = open(canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        copy_cstr(err_buf, err_cap, "mac_root_open_failed");
        return -1;
    }

    struct stat st;
    if (fstatat(root_fd, prefix_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int saved = errno;
        close(root_fd);
        copy_cstr(err_buf, err_cap, (saved == ENOENT) ? "prefix_not_found" : "prefix_stat_failed");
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
    if (mm->home_dir[0] != '\0' && realpath(mm->home_dir, canon_home) != NULL) {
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
 * macOS `.app` / `.dmg` / `.pkg` / Mach-O Command Translation (NO shell!)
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

static int validate_macho_kind(mac_macho_kind_t kind, char *err_buf, size_t err_cap) {
    switch (kind) {
        case MAC_MACHO_X86_64:
        case MAC_MACHO_I386:
        case MAC_MACHO_NOT_MACHO:
            return 0;
        case MAC_MACHO_ARM64_ONLY:
            copy_cstr(err_buf, err_cap, "macho_arm64_unsupported");
            return -1;
        case MAC_MACHO_UNSUPPORTED_ARCH:
            copy_cstr(err_buf, err_cap, "macho_arch_unsupported");
            return -1;
        case MAC_MACHO_ERR_IO:
        default:
            copy_cstr(err_buf, err_cap, "macho_read_failed");
            return -1;
    }
}

int mac_prepare_launch(mac_mgr_t *mm,
                       const app_launch_req_t *req,
                       const char *exec_cmd,
                       mac_launch_plan_t *out_plan,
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
    if (!mm || !req || !exec_cmd || exec_cmd[0] == '\0' || !out_plan ||
        !storage || storage_cap == 0u || !argv || max_argv < 8u || !out_argc) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }

    mac_mgr_refresh(mm);

    /* 1. Validate explicit prefix or derive deterministic sanitized prefix name. */
    if (req->prefix[0] != '\0') {
        if (!mac_prefix_name_valid(req->prefix)) {
            copy_cstr(err_buf, err_cap, "invalid_prefix");
            return -1;
        }
        copy_cstr(out_plan->prefix_name, sizeof(out_plan->prefix_name), req->prefix);
    } else {
        mac_derive_prefix_name(req->app_id, exec_cmd,
                               out_plan->prefix_name, sizeof(out_plan->prefix_name));
    }

    /* 2. Tokenize exec_cmd without shell; preserve unquoted paths ending in .app/.dmg/.pkg. */
    char tmp_store[1024];
    size_t tmp_pos = 0u;
    char *exec_toks[APP_MAX_LAUNCH_ARGV];
    size_t exec_ntoks = 0u;

    char trimmed_cmd[PATH_MAX];
    copy_cstr(trimmed_cmd, sizeof(trimmed_cmd), exec_cmd);
    strip_trailing_slashes(trimmed_cmd);

    const bool has_quotes = (strchr(exec_cmd, '"') != NULL || strchr(exec_cmd, '\'') != NULL);
    if (!has_quotes && (ends_with_ci(trimmed_cmd, ".app") ||
                        ends_with_ci(trimmed_cmd, ".dmg") ||
                        ends_with_ci(trimmed_cmd, ".pkg"))) {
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
    const char *darling_bin = mm->info.darling_bin[0] != '\0' ? mm->info.darling_bin : "darling";
    copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), darling_bin);

    /* 3. Inspect target (.app Info.plist + Mach-O header) BEFORE mutating prefix directory. */
    char resolved_exec[PATH_MAX];
    resolved_exec[0] = '\0';
    bool direct_darling_passthrough = false;

    if (ends_with_ci(target_clean, ".pkg")) {
        out_plan->kind = MAC_LAUNCH_PKG;
        out_plan->macho_kind = MAC_MACHO_NOT_MACHO;
        copy_cstr(out_plan->resolved_target, sizeof(out_plan->resolved_target), target_clean);
    } else if (ends_with_ci(target_clean, ".dmg")) {
        out_plan->kind = MAC_LAUNCH_DMG;
        out_plan->macho_kind = MAC_MACHO_NOT_MACHO;
        copy_cstr(out_plan->resolved_target, sizeof(out_plan->resolved_target), target_clean);
    } else if (ends_with_ci(target_clean, ".app")) {
        out_plan->kind = MAC_LAUNCH_APP;
        if (mac_resolve_app_bundle(target_clean, resolved_exec, sizeof(resolved_exec),
                                   NULL, 0u, err_buf, err_cap) != 0) {
            return -1;
        }
        out_plan->macho_kind = mac_inspect_macho_file(resolved_exec);
        if (validate_macho_kind(out_plan->macho_kind, err_buf, err_cap) != 0) {
            return -1;
        }
        copy_cstr(out_plan->resolved_target, sizeof(out_plan->resolved_target), resolved_exec);
    } else if (strcmp(base, "darling") == 0) {
        direct_darling_passthrough = true;
        out_plan->kind = MAC_LAUNCH_BIN;
        out_plan->macho_kind = MAC_MACHO_NOT_MACHO;
        copy_cstr(out_plan->resolved_target, sizeof(out_plan->resolved_target), darling_bin);
    } else {
        out_plan->kind = MAC_LAUNCH_BIN;
        out_plan->macho_kind = MAC_MACHO_NOT_MACHO;
        struct stat st;
        if (stat(target_clean, &st) == 0 && S_ISREG(st.st_mode)) {
            out_plan->macho_kind = mac_inspect_macho_file(target_clean);
            if (validate_macho_kind(out_plan->macho_kind, err_buf, err_cap) != 0) {
                return -1;
            }
        }
        copy_cstr(out_plan->resolved_target, sizeof(out_plan->resolved_target), target_clean);
    }

    /* 4. Target validated -> ensure isolated 0700 DPREFIX directory exists. */
    if (mac_prefix_ensure(mm,
                          out_plan->prefix_name,
                          out_plan->prefix_path,
                          sizeof(out_plan->prefix_path),
                          err_buf,
                          err_cap) != 0) {
        return -1;
    }

    /* 5. Build direct argv[] for fork()+execvp() (zero shell invocation). */
    size_t storage_pos = 0u;
    size_t argc = 0u;
    const size_t max_cmd_args = max_argv - 2u; /* leave room for optional url + NULL */

    if (out_plan->kind == MAC_LAUNCH_PKG) {
        if (push_storage_token(darling_bin, storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("shell", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("installer", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("-pkg", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token(target_clean, storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("-target", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("/", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0) {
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
    } else if (out_plan->kind == MAC_LAUNCH_DMG) {
        if (push_storage_token(darling_bin, storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("shell", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("hdiutil", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("attach", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token(target_clean, storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0) {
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
    } else if (direct_darling_passthrough) {
        if (push_storage_token(darling_bin, storage, storage_cap, &storage_pos,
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
        const char *bin_arg = (out_plan->kind == MAC_LAUNCH_APP) ? resolved_exec : target_clean;
        if (push_storage_token(darling_bin, storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("shell", storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0 ||
            push_storage_token(bin_arg, storage, storage_cap, &storage_pos, argv, max_cmd_args, &argc) != 0) {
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

    if (req->args[0] != '\0') {
        if (split_tokens_no_shell(req->args, storage, storage_cap, &storage_pos,
                                  argv, max_cmd_args, &argc) != 0) {
            copy_cstr(err_buf, err_cap, "too_many_args");
            return -1;
        }
    }
    if (req->url[0] != '\0') {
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
