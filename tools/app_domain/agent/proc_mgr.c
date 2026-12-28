/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Bounded child process launcher, non-blocking reaper, and strict tracked-PID
 * kill controller for `rustic-app-agent`.
 *
 * Security invariants:
 *   - NEVER invokes `/bin/sh -c`; spawns exclusively via `fork()` + `execvp()`.
 *   - Validates `app_id`, `url`, `prefix`, and rejects shell metacharacters.
 *   - `proc_mgr_kill()` ONLY signals tracked child PIDs created by this agent.
 */
#include "protocol.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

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

static bool is_valid_app_id(const char *s) {
    if (!s || s[0] == '\0') {
        return false;
    }
    size_t len = strlen(s);
    if (len > 63u || strstr(s, "..") != NULL) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '.' && c != '_' && c != '-') {
            return false;
        }
    }
    return true;
}

static bool has_shell_metachar_or_ctrl(const char *s) {
    if (!s) {
        return false;
    }
    for (size_t i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) {
            return true;
        }
        if (c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>' || c == '(' || c == ')') {
            return true;
        }
    }
    return false;
}

static bool has_shell_metachar_win_path(const char *s) {
    if (!s) {
        return false;
    }
    for (size_t i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) {
            return true;
        }
        if (c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
            c == '<' || c == '>') {
            return true;
        }
    }
    return false;
}

static bool is_valid_url(const char *url) {
    if (!url || url[0] == '\0') {
        return true;
    }
    for (size_t i = 0u; url[i] != '\0'; i++) {
        unsigned char c = (unsigned char)url[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    if (strncmp(url, "http://", 7u) == 0 ||
        strncmp(url, "https://", 8u) == 0 ||
        strncmp(url, "about:", 6u) == 0) {
        return true;
    }
    if (strncmp(url, "/home/", 6u) == 0 && strstr(url, "..") == NULL) {
        return true;
    }
    return false;
}

static bool is_valid_prefix(const char *prefix) {
    if (!prefix || prefix[0] == '\0') {
        return true;
    }
    if (prefix[0] != '/' || strstr(prefix, "..") != NULL) {
        return false;
    }
    for (size_t i = 0u; prefix[i] != '\0'; i++) {
        unsigned char c = (unsigned char)prefix[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    return true;
}

/* Split a whitespace-delimited command/argument string into `argv` without any shell. */
static int split_argv_tokens(const char *input,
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

void proc_mgr_init(proc_mgr_t *pm, const char *home_dir) {
    if (!pm) {
        return;
    }
    memset(pm, 0, sizeof(*pm));
    copy_cstr(pm->home_dir, sizeof(pm->home_dir),
              (home_dir && home_dir[0] != '\0') ? home_dir : "/home");
    copy_cstr(pm->wayland_display, sizeof(pm->wayland_display), "wayland-rustic");
}

void proc_mgr_set_wine(proc_mgr_t *pm, wine_mgr_t *wm) {
    if (!pm) {
        return;
    }
    pm->wine = wm;
}

void proc_mgr_set_mac(proc_mgr_t *pm, mac_mgr_t *mm) {
    if (!pm) {
        return;
    }
    pm->mac = mm;
}

void proc_mgr_set_android(proc_mgr_t *pm, android_mgr_t *am) {
    if (!pm) {
        return;
    }
    pm->android = am;
}

void proc_mgr_set_ios(proc_mgr_t *pm, ios_mgr_t *im) {
    if (!pm) {
        return;
    }
    pm->ios = im;
}

int proc_mgr_parse_launch_req(const char *payload, size_t len, app_launch_req_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    copy_cstr(out->domain, sizeof(out->domain), "linux");

    if (!payload || len == 0u) {
        return -1;
    }

    size_t pos = 0u;
    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && payload[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - line_start;
        if (pos < len && payload[pos] == '\n') {
            pos++;
        }
        while (line_len > 0u && payload[line_start + line_len - 1u] == '\r') {
            line_len--;
        }
        if (line_len == 0u) {
            continue;
        }

        const char *line = payload + line_start;
        const char *eq = memchr(line, '=', line_len);
        if (!eq) {
            continue;
        }
        size_t klen = (size_t)(eq - line);
        const char *val = eq + 1;
        size_t vlen = line_len - klen - 1u;

        char vbuf[512];
        if (vlen >= sizeof(vbuf)) {
            vlen = sizeof(vbuf) - 1u;
        }
        memcpy(vbuf, val, vlen);
        vbuf[vlen] = '\0';

        if (klen == 6u && memcmp(line, "app_id", 6u) == 0) {
            copy_cstr(out->app_id, sizeof(out->app_id), vbuf);
        } else if (klen == 4u && memcmp(line, "exec", 4u) == 0) {
            copy_cstr(out->exec, sizeof(out->exec), vbuf);
        } else if ((klen == 3u && memcmp(line, "arg", 3u) == 0) ||
                   (klen == 4u && memcmp(line, "args", 4u) == 0)) {
            if (vbuf[0] != '\0') {
                size_t cur = strlen(out->args);
                if (cur > 0u && cur + 1u < sizeof(out->args)) {
                    out->args[cur++] = ' ';
                    out->args[cur] = '\0';
                }
                copy_cstr(out->args + cur, sizeof(out->args) - cur, vbuf);
            }
        } else if (klen == 3u && memcmp(line, "url", 3u) == 0) {
            copy_cstr(out->url, sizeof(out->url), vbuf);
        } else if (klen == 6u && memcmp(line, "domain", 6u) == 0) {
            copy_cstr(out->domain, sizeof(out->domain), vbuf);
        } else if (klen == 6u && memcmp(line, "prefix", 6u) == 0) {
            copy_cstr(out->prefix, sizeof(out->prefix), vbuf);
        } else if (klen == 7u && memcmp(line, "profile", 7u) == 0 && out->prefix[0] == '\0') {
            copy_cstr(out->prefix, sizeof(out->prefix), vbuf);
        }
    }

    return (out->app_id[0] != '\0' || out->exec[0] != '\0') ? 0 : -1;
}

static proc_entry_t *alloc_proc_slot(proc_mgr_t *pm) {
    for (size_t i = 0u; i < APP_MAX_PROCS; i++) {
        if (!pm->entries[i].used) {
            return &pm->entries[i];
        }
    }
    /* Recycle an already-exited slot when the 64-entry table is full. */
    for (size_t i = 0u; i < APP_MAX_PROCS; i++) {
        if (pm->entries[i].used && !pm->entries[i].alive) {
            return &pm->entries[i];
        }
    }
    return NULL;
}

int proc_mgr_spawn(proc_mgr_t *pm,
                   const app_launch_req_t *req,
                   const desktop_catalog_t *cat,
                   pid_t *out_pid,
                   char *err_buf,
                   size_t err_cap) {
    if (out_pid) {
        *out_pid = 0;
    }
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!pm || !req) {
        copy_cstr(err_buf, err_cap, "invalid_arg");
        return -1;
    }

    (void)proc_mgr_reap(pm);

    const bool is_windows = (strcmp(req->domain, "windows") == 0);
    const bool is_macos = (strcmp(req->domain, "macos") == 0);
    bool is_android = (strcmp(req->domain, "android") == 0);
    bool is_ios = (strcmp(req->domain, "ios") == 0);
    if (!is_windows && !is_macos && !is_android && !is_ios &&
        strcmp(req->domain, "linux") != 0) {
        copy_cstr(err_buf, err_cap, "invalid_domain");
        return -1;
    }

    const char *app_id = req->app_id[0] != '\0' ? req->app_id : "app";
    if (!is_valid_app_id(app_id)) {
        copy_cstr(err_buf, err_cap, "invalid_app_id");
        return -1;
    }

    if (!is_valid_url(req->url)) {
        copy_cstr(err_buf, err_cap, "invalid_url");
        return -1;
    }

    const char *exec_cmd = req->exec;
    if (exec_cmd[0] == '\0' && cat) {
        const desktop_app_t *found = desktop_catalog_find(cat, app_id);
        if (found) {
            exec_cmd = found->exec;
            if (!is_windows && !is_macos && !is_ios && strcmp(found->domain, "android") == 0) {
                is_android = true;
            } else if (!is_windows && !is_macos && !is_android && strcmp(found->domain, "ios") == 0) {
                is_ios = true;
            }
        }
    }
    if (!is_windows && !is_macos && !is_android && !is_ios) {
        if ((exec_cmd[0] != '\0' && android_is_package_path(exec_cmd)) ||
            (exec_cmd[0] == '\0' && req->args[0] != '\0' && android_is_package_path(req->args)) ||
            (exec_cmd[0] == '\0' && req->url[0] != '\0' && android_is_package_path(req->url))) {
            is_android = true;
        } else if ((exec_cmd[0] != '\0' && ios_is_ipa_path(exec_cmd)) ||
                   (exec_cmd[0] == '\0' && req->args[0] != '\0' && ios_is_ipa_path(req->args)) ||
                   (exec_cmd[0] == '\0' && req->url[0] != '\0' && ios_is_ipa_path(req->url))) {
            is_ios = true;
        }
    }
    if (is_android && exec_cmd[0] == '\0') {
        if (req->args[0] != '\0') {
            exec_cmd = req->args;
        } else if (req->url[0] != '\0' && android_is_package_path(req->url)) {
            exec_cmd = req->url;
        } else if (req->app_id[0] != '\0') {
            exec_cmd = req->app_id;
        }
    }
    if (is_ios && exec_cmd[0] == '\0') {
        if (req->args[0] != '\0') {
            exec_cmd = req->args;
        } else if (req->url[0] != '\0' && ios_is_ipa_path(req->url)) {
            exec_cmd = req->url;
        }
    }

    if (!is_windows && !is_macos && !is_android && !is_ios && !is_valid_prefix(req->prefix)) {
        copy_cstr(err_buf, err_cap, "invalid_prefix");
        return -1;
    }
    if (!exec_cmd || exec_cmd[0] == '\0') {
        copy_cstr(err_buf, err_cap, "missing_exec");
        return -1;
    }
    if (((is_windows || is_macos || is_android || is_ios) ? has_shell_metachar_win_path(exec_cmd)
                                                          : has_shell_metachar_or_ctrl(exec_cmd)) ||
        (((is_android || is_ios) && exec_cmd == req->args) ? has_shell_metachar_win_path(req->args)
                                                           : has_shell_metachar_or_ctrl(req->args))) {
        copy_cstr(err_buf, err_cap, "forbidden_shell_chars");
        return -1;
    }

    char storage[2048];
    size_t storage_pos = 0u;
    char *argv[APP_MAX_LAUNCH_ARGV];
    size_t argc = 0u;
    wine_launch_plan_t win_plan;
    memset(&win_plan, 0, sizeof(win_plan));
    mac_launch_plan_t mac_plan;
    memset(&mac_plan, 0, sizeof(mac_plan));
    android_launch_plan_t android_plan;
    memset(&android_plan, 0, sizeof(android_plan));
    ios_launch_plan_t ios_plan;
    memset(&ios_plan, 0, sizeof(ios_plan));

    if (is_windows) {
        if (!pm->wine) {
            copy_cstr(err_buf, err_cap, "wine_mgr_not_configured");
            return -1;
        }
        if (wine_prepare_launch(pm->wine,
                                req,
                                exec_cmd,
                                &win_plan,
                                storage,
                                sizeof(storage),
                                argv,
                                APP_MAX_LAUNCH_ARGV,
                                &argc,
                                err_buf,
                                err_cap) != 0 || argc == 0u) {
            if (err_buf && err_cap > 0u && err_buf[0] == '\0') {
                copy_cstr(err_buf, err_cap, "wine_launch_prepare_failed");
            }
            return -1;
        }
    } else if (is_macos) {
        if (!pm->mac) {
            copy_cstr(err_buf, err_cap, "mac_mgr_not_configured");
            return -1;
        }
        if (mac_prepare_launch(pm->mac,
                               req,
                               exec_cmd,
                               &mac_plan,
                               storage,
                               sizeof(storage),
                               argv,
                               APP_MAX_LAUNCH_ARGV,
                               &argc,
                               err_buf,
                               err_cap) != 0 || argc == 0u) {
            if (err_buf && err_cap > 0u && err_buf[0] == '\0') {
                copy_cstr(err_buf, err_cap, "mac_launch_prepare_failed");
            }
            return -1;
        }
    } else if (is_android) {
        if (!pm->android) {
            copy_cstr(err_buf, err_cap, "android_mgr_not_configured");
            return -1;
        }
        if (android_prepare_launch(pm->android,
                                   req,
                                   exec_cmd,
                                   &android_plan,
                                   storage,
                                   sizeof(storage),
                                   argv,
                                   APP_MAX_LAUNCH_ARGV,
                                   &argc,
                                   err_buf,
                                   err_cap) != 0 || argc == 0u) {
            if (err_buf && err_cap > 0u && err_buf[0] == '\0') {
                copy_cstr(err_buf, err_cap, "android_launch_prepare_failed");
            }
            return -1;
        }
    } else if (is_ios) {
        if (!pm->ios) {
            copy_cstr(err_buf, err_cap, "ios_mgr_not_configured");
            return -1;
        }
        if (ios_prepare_launch(pm->ios,
                               req,
                               exec_cmd,
                               &ios_plan,
                               storage,
                               sizeof(storage),
                               argv,
                               APP_MAX_LAUNCH_ARGV,
                               &argc,
                               err_buf,
                               err_cap) != 0 || argc == 0u) {
            if (err_buf && err_cap > 0u && err_buf[0] == '\0') {
                copy_cstr(err_buf, err_cap, "ios_launch_prepare_failed");
            }
            return -1;
        }
    } else {
        /* Reserve room for optional final `url` element and trailing NULL. */
        const size_t max_cmd_args = APP_MAX_LAUNCH_ARGV - 2u;

        if (split_argv_tokens(exec_cmd, storage, sizeof(storage), &storage_pos,
                              argv, max_cmd_args, &argc) != 0 || argc == 0u) {
            copy_cstr(err_buf, err_cap, "invalid_exec");
            return -1;
        }
        if (req->args[0] != '\0') {
            if (split_argv_tokens(req->args, storage, sizeof(storage), &storage_pos,
                                  argv, max_cmd_args, &argc) != 0) {
                copy_cstr(err_buf, err_cap, "too_many_args");
                return -1;
            }
        }
        if (req->url[0] != '\0') {
            argv[argc++] = (char *)req->url;
        }
        argv[argc] = NULL;
    }

    proc_entry_t *slot = alloc_proc_slot(pm);
    if (!slot) {
        copy_cstr(err_buf, err_cap, "proc_table_full");
        return -1;
    }

    int err_pipe[2] = { -1, -1 };
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        copy_cstr(err_buf, err_cap, "pipe_failed");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(err_pipe[0]);
        close(err_pipe[1]);
        copy_cstr(err_buf, err_cap, "fork_failed");
        return -1;
    }

    if (pid == 0) {
        close(err_pipe[0]);

        (void)setenv("WAYLAND_DISPLAY", pm->wayland_display, 1);
        (void)setenv("HOME", pm->home_dir, 1);
        (void)setenv("XDG_RUNTIME_DIR", "/run", 0);
        if (is_windows) {
            (void)setenv("WINEPREFIX", win_plan.prefix_path, 1);
            (void)setenv("WINEARCH", "win64", 1);
            (void)setenv("WINEDLLOVERRIDES", "mscoree,mshtml=", 1);
            (void)setenv("DXVK_STATE_CACHE_PATH", win_plan.dxvk_cache_path, 1);
            (void)setenv("DXVK_LOG_LEVEL", "none", 1);
        } else if (is_macos) {
            (void)setenv("DPREFIX", mac_plan.prefix_path, 1);
            (void)setenv("GDK_BACKEND", "wayland", 1);
            (void)setenv("RUSTIC_MAC_DOMAIN", "1", 1);
        } else if (is_android) {
            (void)setenv("ANDROID_DATA", android_plan.profile_path, 1);
            (void)setenv("RUSTIC_ANDROID_PROFILE", android_plan.profile_name, 1);
            if (android_plan.kind == ANDROID_LAUNCH_APK ||
                android_plan.kind == ANDROID_LAUNCH_XAPK) {
                (void)setenv("RUSTIC_ANDROID_APK", android_plan.target_path, 1);
            } else {
                (void)unsetenv("RUSTIC_ANDROID_APK");
            }
        } else if (is_ios) {
            (void)setenv("RUSTIC_IOS_PREFIX", ios_plan.prefix_path, 1);
            if (ios_plan.backend == IOS_BACKEND_TOUCHHLE) {
                (void)setenv("SDL_VIDEODRIVER", "wayland", 1);
                (void)setenv("TOUCHHLE_USR_DIR", ios_plan.touchhle_usr_dir, 1);
                (void)unsetenv("DPREFIX");
            } else if (ios_plan.backend == IOS_BACKEND_DARLING) {
                (void)setenv("DPREFIX", ios_plan.darling_dprefix, 1);
                (void)setenv("RUSTIC_IOS_SIMULATOR", "1", 1);
                (void)unsetenv("TOUCHHLE_USR_DIR");
            }
        } else {
            (void)setenv("MOZ_ENABLE_WAYLAND", "1", 1);
            (void)setenv("GDK_BACKEND", "wayland", 1);
            (void)setenv("QT_QPA_PLATFORM", "wayland", 1);
            if (req->prefix[0] != '\0') {
                (void)setenv("WINEPREFIX", req->prefix, 1);
            }
        }

        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }

        execvp(argv[0], argv);
        int saved_err = errno;
        ssize_t ignored = write(err_pipe[1], &saved_err, sizeof(saved_err));
        (void)ignored;
        close(err_pipe[1]);
        _exit(127);
    }

    close(err_pipe[1]);
    int child_errno = 0;
    ssize_t nr = read(err_pipe[0], &child_errno, sizeof(child_errno));
    close(err_pipe[0]);

    if (nr > 0) {
        int status = 0;
        (void)waitpid(pid, &status, 0);
        if (child_errno == ENOENT) {
            copy_cstr(err_buf, err_cap, "exec_not_found");
        } else if (child_errno == EACCES) {
            copy_cstr(err_buf, err_cap, "exec_permission_denied");
        } else {
            copy_cstr(err_buf, err_cap, "exec_failed");
        }
        return -1;
    }

    const bool was_used = slot->used;
    memset(slot, 0, sizeof(*slot));
    slot->pid = pid;
    copy_cstr(slot->app_id, sizeof(slot->app_id), app_id);
    slot->alive = true;
    slot->exit_code = 0;
    slot->used = true;
    if (!was_used) {
        pm->count++;
    }

    if (out_pid) {
        *out_pid = pid;
    }
    return 0;
}

size_t proc_mgr_reap(proc_mgr_t *pm) {
    if (!pm) {
        return 0u;
    }
    size_t reaped = 0u;
    int status = 0;
    pid_t pid = 0;
    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        reaped++;
        for (size_t i = 0u; i < APP_MAX_PROCS; i++) {
            if (pm->entries[i].used && pm->entries[i].pid == pid) {
                pm->entries[i].alive = false;
                if (WIFEXITED(status)) {
                    pm->entries[i].exit_code = WEXITSTATUS(status);
                } else if (WIFSIGNALED(status)) {
                    pm->entries[i].exit_code = 128 + WTERMSIG(status);
                } else {
                    pm->entries[i].exit_code = 1;
                }
                break;
            }
        }
    }
    return reaped;
}

size_t proc_mgr_format_tsv(const proc_mgr_t *pm, char *out, size_t cap) {
    if (!pm || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';
    size_t pos = 0u;
    for (size_t i = 0u; i < APP_MAX_PROCS; i++) {
        const proc_entry_t *e = &pm->entries[i];
        if (!e->used) {
            continue;
        }
        const char *state = e->alive ? "running" : "exited";
        int n = snprintf(out + pos, cap - pos, "%ld\t%s\t%s\t%d\n",
                         (long)e->pid, e->app_id, state, e->exit_code);
        if (n <= 0 || (size_t)n >= cap - pos) {
            out[pos] = '\0';
            break;
        }
        pos += (size_t)n;
    }
    return pos;
}

int proc_mgr_kill(proc_mgr_t *pm, pid_t pid, int sig, char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (!pm || pid <= 1) {
        copy_cstr(err_buf, err_cap, "invalid_pid");
        return -1;
    }
    if (sig != SIGTERM && sig != SIGKILL) {
        copy_cstr(err_buf, err_cap, "invalid_signal");
        return -1;
    }

    (void)proc_mgr_reap(pm);

    for (size_t i = 0u; i < APP_MAX_PROCS; i++) {
        proc_entry_t *e = &pm->entries[i];
        if (e->used && e->pid == pid) {
            if (!e->alive) {
                copy_cstr(err_buf, err_cap, "already_exited");
                return -1;
            }
            if (kill(pid, sig) != 0) {
                copy_cstr(err_buf, err_cap, "kill_failed");
                return -1;
            }
            return 0;
        }
    }

    copy_cstr(err_buf, err_cap, "untracked_pid");
    return -1;
}

void proc_mgr_terminate_all(proc_mgr_t *pm) {
    if (!pm) {
        return;
    }
    (void)proc_mgr_reap(pm);
    for (size_t i = 0u; i < APP_MAX_PROCS; i++) {
        if (pm->entries[i].used && pm->entries[i].alive && pm->entries[i].pid > 1) {
            (void)kill(pm->entries[i].pid, SIGTERM);
        }
    }
    (void)proc_mgr_reap(pm);
}
