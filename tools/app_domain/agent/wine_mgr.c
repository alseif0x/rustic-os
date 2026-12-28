/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Isolated Wine64/WoW64 + DXVK/Proton prefix manager for `rustic-app-agent`.
 *
 * Security invariants:
 *   - Prefix names strictly match `[a-zA-Z0-9._-]{1,48}`, with NO leading `.`,
 *     NO `..`, and NO `/` (matching `apps/driver-vm-srv/src/app_ctrl.rs`).
 *   - Every prefix lives strictly as a direct `0700` child of `<wine_root>`,
 *     verified via `realpath()` + `lstat()`/`fstatat(..., AT_SYMLINK_NOFOLLOW)`.
 *   - Recursive prefix reset uses `openat(..., O_DIRECTORY | O_NOFOLLOW)` +
 *     `unlinkat()` and NEVER follows symlinks (protecting `/home` and `/`).
 *   - `.exe` and `.msi` launches translate strictly into direct `argv[]` arrays
 *     for `fork()+execvp()` with zero shell invocation.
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

#define WINE_MAX_REMOVE_DEPTH 32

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

static bool resolve_in_dir(const char *dir, const char *name, char *out, size_t cap) {
    if (!dir || dir[0] == '\0' || !name || name[0] == '\0') {
        return false;
    }
    char full[PATH_MAX];
    int n = snprintf(full, sizeof(full), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(full)) {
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

static bool resolve_sysroot_rel(const char *sysroot,
                                const char *rel_path,
                                char *out,
                                size_t cap) {
    char full[PATH_MAX];
    int n = is_root_sysroot(sysroot)
                ? snprintf(full, sizeof(full), "/%s", rel_path)
                : snprintf(full, sizeof(full), "%s/%s", sysroot, rel_path);
    if (n <= 0 || (size_t)n >= sizeof(full)) {
        return false;
    }
    copy_cstr(out, cap, full);
    return true;
}

static void read_win_domain_conf(const char *sysroot,
                                 char *out_runtime,
                                 size_t runtime_cap,
                                 int *out_dxvk_flag) {
    if (out_runtime && runtime_cap > 0u) {
        out_runtime[0] = '\0';
    }
    if (out_dxvk_flag) {
        *out_dxvk_flag = -1;
    }
    char conf_path[PATH_MAX];
    if (!resolve_sysroot_rel(sysroot, "etc/rustic-win-domain.conf", conf_path, sizeof(conf_path))) {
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
            if (strcmp(v, "wine-wow64") == 0 || strcmp(v, "proton-ge") == 0) {
                copy_cstr(out_runtime, runtime_cap, v);
            }
        } else if (strcmp(k, "graphics") == 0 && out_dxvk_flag) {
            if (strcmp(v, "dxvk") == 0 || strcmp(v, "vkd3d") == 0) {
                *out_dxvk_flag = 1;
            } else if (strcmp(v, "swrast") == 0) {
                *out_dxvk_flag = 0;
            }
        } else if (strcmp(k, "dxvk") == 0 && out_dxvk_flag) {
            if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0) {
                *out_dxvk_flag = 1;
            } else if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0) {
                *out_dxvk_flag = 0;
            }
        }
    }
    fclose(fp);
}

/* =========================================================================
 * Strict Prefix Name Validation & Derivation
 * ========================================================================= */
bool wine_prefix_name_valid(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') {
        return false;
    }
    size_t len = strlen(name);
    if (len == 0u || len > WINE_PREFIX_NAME_MAX) {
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

    char tmp[WINE_PREFIX_NAME_MAX + 2u];
    size_t w = 0u;
    bool prev_dash = false;
    bool prev_dot = false;
    for (size_t i = 0u; raw[i] != '\0' && w < WINE_PREFIX_NAME_MAX; i++) {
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

    /* Collapse any remaining `..` defensively. */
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

void wine_derive_prefix_name(const char *app_id,
                             const char *exec_path,
                             char *out,
                             size_t cap) {
    if (!out || cap < 2u) {
        return;
    }
    out[0] = '\0';

    if (app_id && app_id[0] != '\0' &&
        strcmp(app_id, "app") != 0 &&
        strcmp(app_id, "wine") != 0 &&
        strcmp(app_id, "wine64") != 0 &&
        strcmp(app_id, "msiexec") != 0) {
        sanitize_prefix_stem(app_id, out, cap);
        if (wine_prefix_name_valid(out)) {
            return;
        }
    }

    if (exec_path && exec_path[0] != '\0') {
        const char *base = exec_path;
        for (const char *p = exec_path; *p != '\0'; p++) {
            if (*p == '/' || *p == '\\') {
                base = p + 1;
            }
        }
        char stem[256];
        copy_cstr(stem, sizeof(stem), base);
        size_t slen = strlen(stem);
        if (slen > 4u && (ends_with_ci(stem, ".exe") || ends_with_ci(stem, ".msi"))) {
            stem[slen - 4u] = '\0';
        }
        sanitize_prefix_stem(stem, out, cap);
        if (wine_prefix_name_valid(out)) {
            return;
        }
    }

    copy_cstr(out, cap, "default");
}

/* =========================================================================
 * Runtime & DXVK Detection
 * ========================================================================= */
void wine_detect_runtime(const char *sysroot,
                         const char *path_override,
                         wine_runtime_info_t *out) {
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

    /* 1. Detect wine64 / wine / proton executable. */
    const char *env_wine = getenv("RUSTIC_WINE_BIN");
    if (env_wine && env_wine[0] != '\0' && is_executable_file(env_wine)) {
        copy_cstr(out->wine_bin, sizeof(out->wine_bin), env_wine);
        out->available = true;
        copy_cstr(out->runtime, sizeof(out->runtime),
                  strstr(env_wine, "proton") != NULL ? "proton-ge" : "wine-wow64");
    }

    /* Check Proton-GE paths under sysroot first. */
    if (!out->available) {
        const char *proton_rels[] = {
            "opt/proton-ge/proton",
            "usr/share/proton-ge/proton",
            "usr/bin/proton",
            "usr/local/bin/proton",
        };
        for (size_t i = 0u; i < sizeof(proton_rels) / sizeof(proton_rels[0]); i++) {
            char cand[PATH_MAX];
            if (resolve_sysroot_rel(sysroot, proton_rels[i], cand, sizeof(cand)) &&
                is_executable_file(cand)) {
                copy_cstr(out->wine_bin, sizeof(out->wine_bin), cand);
                out->available = true;
                copy_cstr(out->runtime, sizeof(out->runtime), "proton-ge");
                break;
            }
        }
    }

    /* Check Wine64 / Wine under sysroot bin directories. */
    if (!out->available) {
        const char *sub_bins[3] = { "usr/bin", "bin", "usr/local/bin" };
        const char *wine_names[2] = { "wine64", "wine" };
        for (size_t n_idx = 0u; n_idx < 2u && !out->available; n_idx++) {
            for (size_t i = 0u; i < 3u; i++) {
                char dir[PATH_MAX];
                if (resolve_sysroot_rel(sysroot, sub_bins[i], dir, sizeof(dir)) &&
                    resolve_in_dir(dir, wine_names[n_idx], out->wine_bin, sizeof(out->wine_bin))) {
                    out->available = true;
                    copy_cstr(out->runtime, sizeof(out->runtime), "wine-wow64");
                    break;
                }
            }
        }
    }

    /* Fall back to PATH (only when sysroot is "/" or explicit path_override supplied). */
    if (!out->available && search_path && search_path[0] != '\0') {
        if (resolve_in_path_list(search_path, "proton", out->wine_bin, sizeof(out->wine_bin))) {
            out->available = true;
            copy_cstr(out->runtime, sizeof(out->runtime), "proton-ge");
        } else if (resolve_in_path_list(search_path, "wine64", out->wine_bin, sizeof(out->wine_bin)) ||
                   resolve_in_path_list(search_path, "wine", out->wine_bin, sizeof(out->wine_bin))) {
            out->available = true;
            copy_cstr(out->runtime, sizeof(out->runtime), "wine-wow64");
        }
    }

    /* 2. Detect msiexec executable. */
    const char *env_msi = getenv("RUSTIC_WINE_MSIEXEC");
    if (env_msi && env_msi[0] != '\0' && is_executable_file(env_msi)) {
        copy_cstr(out->msiexec_bin, sizeof(out->msiexec_bin), env_msi);
    } else {
        const char *sub_bins[3] = { "usr/bin", "bin", "usr/local/bin" };
        for (size_t i = 0u; i < 3u; i++) {
            char dir[PATH_MAX];
            if (resolve_sysroot_rel(sysroot, sub_bins[i], dir, sizeof(dir)) &&
                resolve_in_dir(dir, "msiexec", out->msiexec_bin, sizeof(out->msiexec_bin))) {
                break;
            }
        }
        if (out->msiexec_bin[0] == '\0' && search_path && search_path[0] != '\0') {
            (void)resolve_in_path_list(search_path, "msiexec",
                                       out->msiexec_bin, sizeof(out->msiexec_bin));
        }
    }

    /* 3. Optional config override + DXVK library detection under sysroot. */
    char conf_runtime[32];
    int conf_dxvk = -1;
    read_win_domain_conf(sysroot, conf_runtime, sizeof(conf_runtime), &conf_dxvk);
    if (out->available && conf_runtime[0] != '\0') {
        copy_cstr(out->runtime, sizeof(out->runtime), conf_runtime);
    }

    const char *env_dxvk = getenv("RUSTIC_WINE_DXVK");
    if (out->available && env_dxvk && env_dxvk[0] != '\0') {
        out->dxvk_available = (strcmp(env_dxvk, "1") == 0 || strcmp(env_dxvk, "true") == 0);
    } else if (out->available) {
        const char *dxvk_probes[] = {
            "usr/lib/dxvk/d3d11.dll",
            "usr/lib/dxvk/dxgi.dll",
            "usr/lib/x86_64-linux-gnu/dxvk/d3d11.dll",
            "usr/lib/x86_64-linux-gnu/wine/x86_64-windows/d3d11.dll",
            "usr/share/dxvk/x64/d3d11.dll",
            "usr/share/dxvk/dxvk.conf",
            "usr/bin/setup_dxvk",
            "usr/bin/dxvk-setup",
            "opt/dxvk/x64/d3d11.dll",
            "opt/proton-ge/files/lib64/wine/dxvk/d3d11.dll",
        };
        for (size_t i = 0u; i < sizeof(dxvk_probes) / sizeof(dxvk_probes[0]); i++) {
            char cand[PATH_MAX];
            if (resolve_sysroot_rel(sysroot, dxvk_probes[i], cand, sizeof(cand)) &&
                file_exists_regular(cand)) {
                out->dxvk_available = true;
                break;
            }
        }
        if (!out->dxvk_available && conf_dxvk == 1) {
            out->dxvk_available = true;
        }
    }
}

void wine_mgr_init(wine_mgr_t *wm,
                   const char *sysroot,
                   const char *wine_root,
                   const char *home_dir) {
    if (!wm) {
        return;
    }
    memset(wm, 0, sizeof(*wm));
    copy_cstr(wm->sysroot, sizeof(wm->sysroot),
              (sysroot && sysroot[0] != '\0') ? sysroot : "/");
    copy_cstr(wm->home_dir, sizeof(wm->home_dir),
              (home_dir && home_dir[0] != '\0') ? home_dir : "/home");

    if (wine_root && wine_root[0] != '\0') {
        copy_cstr(wm->wine_root, sizeof(wm->wine_root), wine_root);
    } else if (is_root_sysroot(wm->sysroot)) {
        copy_cstr(wm->wine_root, sizeof(wm->wine_root), WINE_DEFAULT_ROOT);
    } else {
        char derived[PATH_MAX];
        int n = snprintf(derived, sizeof(derived), "%s/var/apps/wine", wm->sysroot);
        if (n > 0 && (size_t)n < sizeof(derived)) {
            copy_cstr(wm->wine_root, sizeof(wm->wine_root), derived);
        } else {
            copy_cstr(wm->wine_root, sizeof(wm->wine_root), WINE_DEFAULT_ROOT);
        }
    }
    wine_mgr_refresh(wm);
}

void wine_mgr_refresh(wine_mgr_t *wm) {
    if (!wm) {
        return;
    }
    wine_detect_runtime(wm->sysroot, NULL, &wm->info);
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
    int n = snprintf(path, sizeof(path), "%s/%s", parent_dir, sub);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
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

int wine_prefix_ensure(wine_mgr_t *wm,
                       const char *prefix_name,
                       char *out_prefix_path,
                       size_t prefix_cap,
                       char *out_dxvk_path,
                       size_t dxvk_cap,
                       char *err_buf,
                       size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!wm || !wine_prefix_name_valid(prefix_name)) {
        copy_cstr(err_buf, err_cap, "invalid_prefix");
        return -1;
    }

    if (mkdir_p_mode(wm->wine_root, 0700) != 0) {
        copy_cstr(err_buf, err_cap, "wine_root_create_failed");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(wm->wine_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "wine_root_realpath_failed");
        return -1;
    }

    char prefix_dir[PATH_MAX];
    int pn = snprintf(prefix_dir, sizeof(prefix_dir), "%s/%s", canon_root, prefix_name);
    if (pn <= 0 || (size_t)pn >= sizeof(prefix_dir)) {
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

    if (ensure_private_subdir(canon_prefix, "drive_c") != 0 ||
        ensure_private_subdir(canon_prefix, "dxvk") != 0) {
        copy_cstr(err_buf, err_cap, "prefix_subdir_failed");
        return -1;
    }

    /* Write `.rustic-prefix.meta` without following symlinks. */
    char meta_path[PATH_MAX];
    int mn = snprintf(meta_path, sizeof(meta_path), "%s/.rustic-prefix.meta", canon_prefix);
    if (mn > 0 && (size_t)mn < sizeof(meta_path)) {
        int fd = open(meta_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const char *rt = wm->info.available ? wm->info.runtime : "wine-wow64";
            char meta[128];
            int len = snprintf(meta, sizeof(meta), "runtime=%s\ndxvk=%d\n",
                               rt, wm->info.dxvk_available ? 1 : 0);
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
    if (out_dxvk_path && dxvk_cap > 0u) {
        char dxvk_dir[PATH_MAX];
        int dn = snprintf(dxvk_dir, sizeof(dxvk_dir), "%s/dxvk", canon_prefix);
        if (dn <= 0 || (size_t)dn >= sizeof(dxvk_dir)) {
            copy_cstr(err_buf, err_cap, "dxvk_path_too_long");
            return -1;
        }
        copy_cstr(out_dxvk_path, dxvk_cap, dxvk_dir);
    }
    return 0;
}

/* =========================================================================
 * Prefix Enumeration & Windows `.exe` / `.rustic-apps.tsv` Scanning
 * ========================================================================= */
static void read_prefix_meta(const char *prefix_dir,
                             const wine_runtime_info_t *fallback,
                             char *out_runtime,
                             size_t rt_cap,
                             bool *out_dxvk) {
    const char *def_rt = (fallback && fallback->available) ? fallback->runtime : "wine-wow64";
    copy_cstr(out_runtime, rt_cap, def_rt);
    *out_dxvk = fallback ? fallback->dxvk_available : false;

    char meta_path[PATH_MAX];
    int n = snprintf(meta_path, sizeof(meta_path), "%s/.rustic-prefix.meta", prefix_dir);
    if (n <= 0 || (size_t)n >= sizeof(meta_path)) {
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
        } else if (strcmp(line, "dxvk") == 0) {
            *out_dxvk = (strcmp(eq + 1, "1") == 0 || strcmp(eq + 1, "true") == 0);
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

static void catalog_add_windows_app(desktop_catalog_t *cat,
                                    const char *id,
                                    const char *name,
                                    const char *exec_path,
                                    const char *icon,
                                    const char *categories) {
    if (!cat || cat->count >= APP_MAX_DESKTOP_APPS || !id || id[0] == '\0' || !exec_path || exec_path[0] == '\0') {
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
    copy_cstr(a->name, sizeof(a->name), (name && name[0] != '\0') ? name : id);
    copy_cstr(a->exec, sizeof(a->exec), exec_path);
    copy_cstr(a->icon, sizeof(a->icon), (icon && icon[0] != '\0') ? icon : "wine");
    copy_cstr(a->categories, sizeof(a->categories),
              (categories && categories[0] != '\0') ? categories : "Windows;Wine;");
}

static uint32_t scan_prefix_exes_and_tsv(const char *prefix_name,
                                         const char *prefix_dir,
                                         desktop_catalog_t *cat) {
    uint32_t exe_count = 0u;

    /* 1. Scan `<prefix>/drive_c/Program Files...` subdirectories for `.exe` files. */
    char drive_c[PATH_MAX];
    int dn = snprintf(drive_c, sizeof(drive_c), "%s/drive_c", prefix_dir);
    if (dn > 0 && (size_t)dn < sizeof(drive_c)) {
        struct stat dst;
        if (lstat(drive_c, &dst) == 0 && S_ISDIR(dst.st_mode)) {
            DIR *dc = opendir(drive_c);
            if (dc) {
                struct dirent *pf = NULL;
                while ((pf = readdir(dc)) != NULL) {
                    if (strncmp(pf->d_name, "Program Files", 13u) != 0) {
                        continue;
                    }
                    char pf_dir[PATH_MAX];
                    int pfn = snprintf(pf_dir, sizeof(pf_dir), "%s/%s", drive_c, pf->d_name);
                    if (pfn <= 0 || (size_t)pfn >= sizeof(pf_dir)) {
                        continue;
                    }
                    struct stat pfst;
                    if (lstat(pf_dir, &pfst) != 0 || !S_ISDIR(pfst.st_mode)) {
                        continue;
                    }
                    DIR *pfd = opendir(pf_dir);
                    if (!pfd) {
                        continue;
                    }
                    struct dirent *sub = NULL;
                    while ((sub = readdir(pfd)) != NULL) {
                        if (sub->d_name[0] == '.') {
                            continue;
                        }
                        char sub_path[PATH_MAX];
                        int sn = snprintf(sub_path, sizeof(sub_path), "%s/%s", pf_dir, sub->d_name);
                        if (sn <= 0 || (size_t)sn >= sizeof(sub_path)) {
                            continue;
                        }
                        struct stat sst;
                        if (lstat(sub_path, &sst) != 0 || S_ISLNK(sst.st_mode)) {
                            continue;
                        }
                        if (S_ISREG(sst.st_mode) && ends_with_ci(sub->d_name, ".exe")) {
                            exe_count++;
                            if (cat) {
                                char stem[128];
                                copy_cstr(stem, sizeof(stem), sub->d_name);
                                size_t sl = strlen(stem);
                                if (sl > 4u) {
                                    stem[sl - 4u] = '\0';
                                }
                                char app_id[64];
                                char raw_id[256];
                                snprintf(raw_id, sizeof(raw_id), "win-%.48s-%.127s",
                                         prefix_name, stem);
                                sanitize_prefix_stem(raw_id, app_id, sizeof(app_id));
                                catalog_add_windows_app(cat, app_id, stem, sub_path,
                                                        "wine", "Windows;Wine;");
                            }
                            continue;
                        }
                        if (!S_ISDIR(sst.st_mode)) {
                            continue;
                        }
                        DIR *appd = opendir(sub_path);
                        if (!appd) {
                            continue;
                        }
                        struct dirent *fe = NULL;
                        while ((fe = readdir(appd)) != NULL) {
                            if (fe->d_name[0] == '.' || !ends_with_ci(fe->d_name, ".exe")) {
                                continue;
                            }
                            char exe_path[PATH_MAX];
                            int en = snprintf(exe_path, sizeof(exe_path), "%s/%s",
                                              sub_path, fe->d_name);
                            if (en <= 0 || (size_t)en >= sizeof(exe_path)) {
                                continue;
                            }
                            struct stat est;
                            if (lstat(exe_path, &est) != 0 || !S_ISREG(est.st_mode)) {
                                continue;
                            }
                            exe_count++;
                            if (cat) {
                                char stem[128];
                                copy_cstr(stem, sizeof(stem), fe->d_name);
                                size_t sl = strlen(stem);
                                if (sl > 4u) {
                                    stem[sl - 4u] = '\0';
                                }
                                char app_id[64];
                                char raw_id[256];
                                snprintf(raw_id, sizeof(raw_id), "win-%.48s-%.127s",
                                         prefix_name, stem);
                                sanitize_prefix_stem(raw_id, app_id, sizeof(app_id));
                                catalog_add_windows_app(cat, app_id, stem, exe_path,
                                                        "wine", "Windows;Wine;");
                            }
                        }
                        closedir(appd);
                    }
                    closedir(pfd);
                }
                closedir(dc);
            }
        }
    }

    /* 2. Scan `<prefix>/.rustic-apps.tsv` if present (`id\tname\texec[\ticon[\tcategories]]`). */
    char tsv_path[PATH_MAX];
    int tn = snprintf(tsv_path, sizeof(tsv_path), "%s/.rustic-apps.tsv", prefix_dir);
    if (tn > 0 && (size_t)tn < sizeof(tsv_path)) {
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
                        exe_count++;
                    }
                    if (cat) {
                        char app_id[64];
                        sanitize_prefix_stem(cols[0], app_id, sizeof(app_id));
                        catalog_add_windows_app(
                            cat,
                            app_id,
                            cols[1],
                            cols[2],
                            (ncols >= 4u && cols[3][0] != '\0') ? cols[3] : "wine",
                            (ncols >= 5u && cols[4][0] != '\0') ? cols[4] : "Windows;Wine;");
                    }
                }
                fclose(fp);
            } else {
                close(fd);
            }
        }
    }

    return exe_count;
}

static int compare_wine_prefixes(const void *a, const void *b) {
    const wine_prefix_entry_t *pa = (const wine_prefix_entry_t *)a;
    const wine_prefix_entry_t *pb = (const wine_prefix_entry_t *)b;
    return strcmp(pa->prefix, pb->prefix);
}

int wine_prefix_list(const wine_mgr_t *wm, wine_prefix_list_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (!wm || wm->wine_root[0] == '\0') {
        return 0;
    }

    DIR *dir = opendir(wm->wine_root);
    if (!dir) {
        return 0;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && out->count < WINE_MAX_PREFIXES) {
        if (!wine_prefix_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        int n = snprintf(pdir, sizeof(pdir), "%s/%s", wm->wine_root, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(pdir)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }

        wine_prefix_entry_t *e = &out->entries[out->count++];
        memset(e, 0, sizeof(*e));
        copy_cstr(e->prefix, sizeof(e->prefix), de->d_name);
        read_prefix_meta(pdir, &wm->info, e->runtime, sizeof(e->runtime), &e->dxvk);
        e->exe_count = scan_prefix_exes_and_tsv(de->d_name, pdir, NULL);

        char drive_c[PATH_MAX];
        int dn = snprintf(drive_c, sizeof(drive_c), "%s/drive_c", pdir);
        struct stat dst;
        if (dn > 0 && (size_t)dn < sizeof(drive_c) &&
            lstat(drive_c, &dst) == 0 && S_ISDIR(dst.st_mode)) {
            copy_cstr(e->status, sizeof(e->status), "ready");
        } else {
            copy_cstr(e->status, sizeof(e->status), "empty");
        }
    }
    closedir(dir);

    if (out->count > 1u) {
        qsort(out->entries, out->count, sizeof(out->entries[0]), compare_wine_prefixes);
    }
    return 0;
}

size_t wine_prefix_list_format_tsv(const wine_prefix_list_t *list, char *out, size_t cap) {
    if (!list || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    size_t pos = 0u;
    for (size_t i = 0u; i < list->count; i++) {
        const wine_prefix_entry_t *e = &list->entries[i];
        int n = snprintf(out + pos, cap - pos, "%s\t%s\t%d\t%u\t%s\n",
                         e->prefix,
                         e->runtime,
                         e->dxvk ? 1 : 0,
                         (unsigned)e->exe_count,
                         e->status);
        if (n <= 0 || (size_t)n >= cap - pos) {
            out[pos] = '\0';
            break;
        }
        pos += (size_t)n;
    }
    return pos;
}

size_t wine_scan_desktop_apps(const wine_mgr_t *wm, desktop_catalog_t *cat) {
    if (!wm || !cat || wm->wine_root[0] == '\0') {
        return 0u;
    }
    size_t before = cat->count;
    DIR *dir = opendir(wm->wine_root);
    if (!dir) {
        return 0u;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && cat->count < APP_MAX_DESKTOP_APPS) {
        if (!wine_prefix_name_valid(de->d_name)) {
            continue;
        }
        char pdir[PATH_MAX];
        int n = snprintf(pdir, sizeof(pdir), "%s/%s", wm->wine_root, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(pdir)) {
            continue;
        }
        struct stat st;
        if (lstat(pdir, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
            continue;
        }
        (void)scan_prefix_exes_and_tsv(de->d_name, pdir, cat);
    }
    closedir(dir);
    return cat->count - before;
}

/* =========================================================================
 * Safe No-Symlink Recursive Prefix Reset
 * ========================================================================= */
static int unlink_dir_contents_nofollow(int dir_fd, int depth) {
    if (depth > WINE_MAX_REMOVE_DEPTH) {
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

int wine_prefix_reset(const wine_mgr_t *wm,
                      const char *prefix_name,
                      char *err_buf,
                      size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!wm || !wine_prefix_name_valid(prefix_name)) {
        copy_cstr(err_buf, err_cap, "invalid_prefix");
        return -1;
    }

    char canon_root[PATH_MAX];
    if (!realpath(wm->wine_root, canon_root)) {
        copy_cstr(err_buf, err_cap, "wine_root_missing");
        return -1;
    }

    int root_fd = open(canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        copy_cstr(err_buf, err_cap, "wine_root_open_failed");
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
    int cn = snprintf(candidate, sizeof(candidate), "%s/%s", canon_root, prefix_name);
    if (cn <= 0 || (size_t)cn >= sizeof(candidate)) {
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
    if (wm->home_dir[0] != '\0' && realpath(wm->home_dir, canon_home) != NULL) {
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
 * Windows `.exe` / `.msi` Command Translation (NO shell!)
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

int wine_prepare_launch(wine_mgr_t *wm,
                        const app_launch_req_t *req,
                        const char *exec_cmd,
                        wine_launch_plan_t *out_plan,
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
    if (!wm || !req || !exec_cmd || exec_cmd[0] == '\0' || !out_plan ||
        !storage || storage_cap == 0u || !argv || max_argv < 4u || !out_argc) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }

    wine_mgr_refresh(wm);

    /* Validate explicit prefix or derive deterministic sanitized prefix name. */
    if (req->prefix[0] != '\0') {
        if (!wine_prefix_name_valid(req->prefix)) {
            copy_cstr(err_buf, err_cap, "invalid_prefix");
            return -1;
        }
        copy_cstr(out_plan->prefix_name, sizeof(out_plan->prefix_name), req->prefix);
    } else {
        wine_derive_prefix_name(req->app_id, exec_cmd,
                                out_plan->prefix_name, sizeof(out_plan->prefix_name));
    }

    if (wine_prefix_ensure(wm,
                           out_plan->prefix_name,
                           out_plan->prefix_path,
                           sizeof(out_plan->prefix_path),
                           out_plan->dxvk_cache_path,
                           sizeof(out_plan->dxvk_cache_path),
                           err_buf,
                           err_cap) != 0) {
        return -1;
    }

    /* Tokenize exec_cmd into temporary slots so we can inspect target extension safely. */
    char tmp_store[512];
    size_t tmp_pos = 0u;
    char *exec_toks[APP_MAX_LAUNCH_ARGV];
    size_t exec_ntoks = 0u;

    const bool has_quotes = (strchr(exec_cmd, '"') != NULL || strchr(exec_cmd, '\'') != NULL);
    if (!has_quotes && (ends_with_ci(exec_cmd, ".exe") || ends_with_ci(exec_cmd, ".msi"))) {
        if (push_storage_token(exec_cmd, tmp_store, sizeof(tmp_store), &tmp_pos,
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

    const char *target = exec_toks[0];
    const char *base = path_basename(target);
    const char *wine_bin = wm->info.wine_bin[0] != '\0' ? wm->info.wine_bin : "wine64";
    const char *msi_bin = wm->info.msiexec_bin[0] != '\0' ? wm->info.msiexec_bin : "msiexec";

    size_t storage_pos = 0u;
    size_t argc = 0u;
    const size_t max_cmd_args = max_argv - 2u; /* leave room for optional url + NULL */

    if (ends_with_ci(target, ".msi")) {
        out_plan->is_msi = true;
        copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), msi_bin);
        if (push_storage_token(msi_bin, storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0 ||
            push_storage_token("/i", storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0) {
            copy_cstr(err_buf, err_cap, "too_many_args");
            return -1;
        }
        for (size_t i = 0u; i < exec_ntoks; i++) {
            if (push_storage_token(exec_toks[i], storage, storage_cap, &storage_pos,
                                   argv, max_cmd_args, &argc) != 0) {
                copy_cstr(err_buf, err_cap, "too_many_args");
                return -1;
            }
        }
    } else if (strcmp(base, "msiexec") == 0) {
        out_plan->is_msi = true;
        copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), msi_bin);
        if (push_storage_token(msi_bin, storage, storage_cap, &storage_pos,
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
    } else if (strcmp(base, "wine") == 0 || strcmp(base, "wine64") == 0 ||
               strcmp(base, "proton") == 0) {
        out_plan->is_msi = false;
        copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), wine_bin);
        if (push_storage_token(wine_bin, storage, storage_cap, &storage_pos,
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
        out_plan->is_msi = false;
        copy_cstr(out_plan->bin_path, sizeof(out_plan->bin_path), wine_bin);
        if (push_storage_token(wine_bin, storage, storage_cap, &storage_pos,
                               argv, max_cmd_args, &argc) != 0) {
            copy_cstr(err_buf, err_cap, "too_many_args");
            return -1;
        }
        for (size_t i = 0u; i < exec_ntoks; i++) {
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
