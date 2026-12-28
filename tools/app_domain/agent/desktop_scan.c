/* SPDX-License-Identifier: Apache-2.0 */
/*
 * XDG `.desktop` application scanner & runtime capability detector
 * (`firefox`/`firefox-esr`, `wine`/`wine64`) for `rustic-app-agent`.
 */
#include "protocol.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void sanitize_tsv_field(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t out = 0u;
    for (size_t i = 0u; src[i] != '\0' && out + 1u < cap; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '\t' || ch == '\r' || ch == '\n') {
            dst[out++] = ' ';
        } else if (ch >= 0x20u && ch != 0x7Fu) {
            dst[out++] = (char)ch;
        }
    }
    while (out > 0u && dst[out - 1u] == ' ') {
        out--;
    }
    size_t lead = 0u;
    while (lead < out && dst[lead] == ' ') {
        lead++;
    }
    if (lead > 0u) {
        memmove(dst, dst + lead, out - lead);
        out -= lead;
    }
    dst[out] = '\0';
}

static bool sanitize_app_id(const char *stem, char *dst, size_t cap) {
    if (!stem || !dst || cap < 2u) {
        return false;
    }
    size_t out = 0u;
    for (size_t i = 0u; stem[i] != '\0' && out + 1u < cap; i++) {
        unsigned char ch = (unsigned char)stem[i];
        if (isalnum(ch) || ch == '.' || ch == '_' || ch == '-') {
            dst[out++] = (char)ch;
        } else if (ch == ' ') {
            dst[out++] = '-';
        }
    }
    dst[out] = '\0';
    if (out == 0u || strstr(dst, "..") != NULL) {
        dst[0] = '\0';
        return false;
    }
    return true;
}

static bool is_field_code_char(char c) {
    switch (c) {
        case 'f': case 'F': case 'u': case 'U':
        case 'd': case 'D': case 'n': case 'N':
        case 'i': case 'c': case 'k': case 'v':
        case 'm':
            return true;
        default:
            return false;
    }
}

void desktop_strip_exec_field_codes(const char *raw, char *out, size_t cap) {
    if (!out || cap == 0u) {
        return;
    }
    if (!raw) {
        out[0] = '\0';
        return;
    }

    char tmp[512];
    size_t t = 0u;
    for (size_t i = 0u; raw[i] != '\0' && t + 1u < sizeof(tmp); i++) {
        if (raw[i] == '%' && raw[i + 1u] != '\0') {
            char next = raw[i + 1u];
            if (next == '%') {
                tmp[t++] = '%';
                i++;
                continue;
            }
            if (is_field_code_char(next)) {
                i++;
                continue;
            }
        }
        unsigned char ch = (unsigned char)raw[i];
        if (ch == '\t' || ch == '\r' || ch == '\n') {
            tmp[t++] = ' ';
        } else if (ch >= 0x20u && ch != 0x7Fu) {
            tmp[t++] = (char)ch;
        }
    }
    tmp[t] = '\0';

    /* Collapse consecutive whitespace and trim edges. */
    size_t w = 0u;
    bool prev_space = true;
    for (size_t i = 0u; tmp[i] != '\0' && w + 1u < cap; i++) {
        if (tmp[i] == ' ') {
            if (!prev_space) {
                out[w++] = ' ';
                prev_space = true;
            }
        } else {
            out[w++] = tmp[i];
            prev_space = false;
        }
    }
    while (w > 0u && out[w - 1u] == ' ') {
        w--;
    }
    out[w] = '\0';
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

static bool parse_desktop_file(const char *path, const char *filename, desktop_app_t *out) {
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
    if (!sanitize_app_id(stem, out->id, sizeof(out->id))) {
        return false;
    }

    FILE *fp = fopen(path, "re");
    if (!fp) {
        return false;
    }

    bool in_desktop_entry = false;
    bool seen_desktop_entry = false;
    bool is_application = false;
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
                in_desktop_entry = true;
                seen_desktop_entry = true;
            } else if (seen_desktop_entry) {
                break;
            } else {
                in_desktop_entry = false;
            }
            continue;
        }
        if (!in_desktop_entry) {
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
            is_application = (strcmp(val, "Application") == 0);
        } else if (strcmp(key, "NoDisplay") == 0) {
            no_display = equals_ci(val, "true");
        } else if (strcmp(key, "Hidden") == 0) {
            hidden = equals_ci(val, "true");
        } else if (strcmp(key, "Name") == 0 && out->name[0] == '\0') {
            sanitize_tsv_field(val, out->name, sizeof(out->name));
        } else if (strcmp(key, "Exec") == 0 && out->exec[0] == '\0') {
            desktop_strip_exec_field_codes(val, out->exec, sizeof(out->exec));
        } else if (strcmp(key, "Icon") == 0 && out->icon[0] == '\0') {
            sanitize_tsv_field(val, out->icon, sizeof(out->icon));
        } else if (strcmp(key, "Categories") == 0 && out->categories[0] == '\0') {
            sanitize_tsv_field(val, out->categories, sizeof(out->categories));
        }
    }
    fclose(fp);

    if (!seen_desktop_entry || !is_application || no_display || hidden) {
        return false;
    }
    if (out->name[0] == '\0' || out->exec[0] == '\0') {
        return false;
    }
    return true;
}

static void catalog_upsert(desktop_catalog_t *cat, const desktop_app_t *entry) {
    for (size_t i = 0u; i < cat->count; i++) {
        if (strcmp(cat->apps[i].id, entry->id) == 0) {
            cat->apps[i] = *entry;
            return;
        }
    }
    if (cat->count < APP_MAX_DESKTOP_APPS) {
        cat->apps[cat->count++] = *entry;
    }
}

static void scan_desktop_dir(desktop_catalog_t *cat, const char *dir_path) {
    if (!dir_path || dir_path[0] == '\0') {
        return;
    }
    DIR *dir = opendir(dir_path);
    if (!dir) {
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        char full[PATH_MAX];
        int n = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            continue;
        }
        struct stat st;
        if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        desktop_app_t parsed;
        if (parse_desktop_file(full, de->d_name, &parsed)) {
            catalog_upsert(cat, &parsed);
        }
    }
    closedir(dir);
}

static bool has_binary_in_dir(const char *dir, const char *name) {
    if (!dir || dir[0] == '\0' || !name || name[0] == '\0') {
        return false;
    }
    char full[PATH_MAX];
    int n = snprintf(full, sizeof(full), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(full)) {
        return false;
    }
    struct stat st;
    if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    return access(full, X_OK) == 0;
}

static bool detect_tool(const char *sysroot,
                        const char *path_override,
                        const char *name1,
                        const char *name2) {
    const bool is_root = (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0);
    const char *sub_bins[3] = { "usr/bin", "bin", "usr/local/bin" };
    for (size_t i = 0u; i < 3u; i++) {
        char dir[PATH_MAX];
        int n = is_root
                    ? snprintf(dir, sizeof(dir), "/%s", sub_bins[i])
                    : snprintf(dir, sizeof(dir), "%s/%s", sysroot, sub_bins[i]);
        if (n > 0 && (size_t)n < sizeof(dir)) {
            if (has_binary_in_dir(dir, name1) || (name2 && has_binary_in_dir(dir, name2))) {
                return true;
            }
        }
    }

    const char *search_path = path_override;
    if (!search_path && is_root) {
        search_path = getenv("PATH");
    }
    if (!search_path || search_path[0] == '\0') {
        return false;
    }

    const char *p = search_path;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (len > 0u && len < PATH_MAX) {
            char dir[PATH_MAX];
            memcpy(dir, p, len);
            dir[len] = '\0';
            if (has_binary_in_dir(dir, name1) || (name2 && has_binary_in_dir(dir, name2))) {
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

static int compare_desktop_apps(const void *a, const void *b) {
    const desktop_app_t *da = (const desktop_app_t *)a;
    const desktop_app_t *db = (const desktop_app_t *)b;
    return strcmp(da->id, db->id);
}

void desktop_scan_all(desktop_catalog_t *cat,
                      const char *sysroot,
                      const char *home_dir,
                      const char *path_override) {
    if (!cat) {
        return;
    }
    memset(cat, 0, sizeof(*cat));

    const bool is_root = (!sysroot || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0);
    char sys_apps_dir[PATH_MAX];
    int n = is_root
                ? snprintf(sys_apps_dir, sizeof(sys_apps_dir), "/usr/share/applications")
                : snprintf(sys_apps_dir, sizeof(sys_apps_dir), "%s/usr/share/applications", sysroot);
    if (n > 0 && (size_t)n < sizeof(sys_apps_dir)) {
        scan_desktop_dir(cat, sys_apps_dir);
    }

    if (home_dir && home_dir[0] != '\0') {
        char home_apps_dir[PATH_MAX];
        int hn = snprintf(home_apps_dir, sizeof(home_apps_dir),
                          "%s/.local/share/applications", home_dir);
        if (hn > 0 && (size_t)hn < sizeof(home_apps_dir)) {
            scan_desktop_dir(cat, home_apps_dir);
        }
    }

    if (cat->count > 1u) {
        qsort(cat->apps, cat->count, sizeof(cat->apps[0]), compare_desktop_apps);
    }

    cat->firefox_available = detect_tool(sysroot, path_override, "firefox", "firefox-esr");
    cat->wine_available = detect_tool(sysroot, path_override, "wine", "wine64");
}

size_t desktop_catalog_format_tsv(const desktop_catalog_t *cat, char *out, size_t cap) {
    if (!cat || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    size_t pos = 0u;
    for (size_t i = 0u; i < cat->count; i++) {
        const desktop_app_t *a = &cat->apps[i];
        int n = snprintf(out + pos, cap - pos, "%s\t%s\t%s\t%s\t%s\n",
                         a->id, a->name, a->exec, a->icon, a->categories);
        if (n <= 0 || (size_t)n >= cap - pos) {
            out[pos] = '\0';
            break;
        }
        pos += (size_t)n;
    }
    return pos;
}

const desktop_app_t *desktop_catalog_find(const desktop_catalog_t *cat, const char *app_id) {
    if (!cat || !app_id || app_id[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0u; i < cat->count; i++) {
        if (strcmp(cat->apps[i].id, app_id) == 0) {
            return &cat->apps[i];
        }
    }
    return NULL;
}
