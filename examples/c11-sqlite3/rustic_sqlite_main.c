/* SPDX-License-Identifier: Apache-2.0 */
/* RusticOS Ring-3 SQLite 3.49.1 native VFS (`SQLITE_OS_OTHER=1`) & CLI entrypoint.
 * Routes all database I/O strictly through `rustic-libc` v3 (`RBus`-scoped RusticFS). */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "sqlite3.h"

typedef struct RusticSqliteFile {
    sqlite3_file base;
    int fd;
    int delete_on_close;
    char path[256];
} RusticSqliteFile;

static int rustic_io_close(sqlite3_file *id) {
    RusticSqliteFile *f = (RusticSqliteFile *)id;
    int rc = SQLITE_OK;
    if (f->fd >= 0) {
        if (close(f->fd) != 0) {
            rc = SQLITE_IOERR_CLOSE;
        }
        f->fd = -1;
    }
    if (f->delete_on_close && f->path[0] != '\0') {
        unlink(f->path);
    }
    return rc;
}

static int rustic_io_read(sqlite3_file *id, void *buf, int amt, sqlite3_int64 offset) {
    RusticSqliteFile *f = (RusticSqliteFile *)id;
    if (amt < 0 || offset < 0) {
        return SQLITE_IOERR_READ;
    }
    ssize_t got = pread(f->fd, buf, (size_t)amt, (off_t)offset);
    if (got < 0) {
        return SQLITE_IOERR_READ;
    }
    if (got == amt) {
        return SQLITE_OK;
    }
    memset((unsigned char *)buf + got, 0, (size_t)(amt - got));
    return SQLITE_IOERR_SHORT_READ;
}

static int rustic_io_write(sqlite3_file *id, const void *buf, int amt, sqlite3_int64 offset) {
    RusticSqliteFile *f = (RusticSqliteFile *)id;
    if (amt < 0 || offset < 0) {
        return SQLITE_IOERR_WRITE;
    }
    ssize_t wrote = pwrite(f->fd, buf, (size_t)amt, (off_t)offset);
    if (wrote != amt) {
        return SQLITE_IOERR_WRITE;
    }
    return SQLITE_OK;
}

static int rustic_io_truncate(sqlite3_file *id, sqlite3_int64 size) {
    RusticSqliteFile *f = (RusticSqliteFile *)id;
    if (ftruncate(f->fd, (off_t)size) != 0) {
        return SQLITE_IOERR_TRUNCATE;
    }
    return SQLITE_OK;
}

static int rustic_io_sync(sqlite3_file *id, int flags) {
    (void)flags;
    RusticSqliteFile *f = (RusticSqliteFile *)id;
    if (fsync(f->fd) != 0) {
        return SQLITE_IOERR_FSYNC;
    }
    return SQLITE_OK;
}

static int rustic_io_file_size(sqlite3_file *id, sqlite3_int64 *pSize) {
    RusticSqliteFile *f = (RusticSqliteFile *)id;
    struct stat st;
    if (fstat(f->fd, &st) != 0) {
        return SQLITE_IOERR_FSTAT;
    }
    *pSize = (sqlite3_int64)st.st_size;
    return SQLITE_OK;
}

static int rustic_io_lock(sqlite3_file *id, int lock_type) {
    (void)id;
    (void)lock_type;
    return SQLITE_OK;
}

static int rustic_io_unlock(sqlite3_file *id, int lock_type) {
    (void)id;
    (void)lock_type;
    return SQLITE_OK;
}

static int rustic_io_check_reserved_lock(sqlite3_file *id, int *pResOut) {
    (void)id;
    *pResOut = 0;
    return SQLITE_OK;
}

static int rustic_io_file_control(sqlite3_file *id, int op, void *pArg) {
    (void)id;
    if (op == SQLITE_FCNTL_SIZE_HINT) {
        return SQLITE_OK;
    }
    if (op == SQLITE_FCNTL_SYNC || op == SQLITE_FCNTL_COMMIT_PHASETWO) {
        return SQLITE_OK;
    }
    (void)pArg;
    return SQLITE_NOTFOUND;
}

static int rustic_io_sector_size(sqlite3_file *id) {
    (void)id;
    return 4096;
}

static int rustic_io_device_characteristics(sqlite3_file *id) {
    (void)id;
    return SQLITE_IOCAP_ATOMIC | SQLITE_IOCAP_SAFE_APPEND | SQLITE_IOCAP_SEQUENTIAL;
}

static const sqlite3_io_methods RUSTIC_IO_METHODS = {
    1,
    rustic_io_close,
    rustic_io_read,
    rustic_io_write,
    rustic_io_truncate,
    rustic_io_sync,
    rustic_io_file_size,
    rustic_io_lock,
    rustic_io_unlock,
    rustic_io_check_reserved_lock,
    rustic_io_file_control,
    rustic_io_sector_size,
    rustic_io_device_characteristics,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
};

static int rustic_vfs_open(
    sqlite3_vfs *vfs,
    const char *zName,
    sqlite3_file *id,
    int flags,
    int *pOutFlags
) {
    (void)vfs;
    RusticSqliteFile *f = (RusticSqliteFile *)id;
    memset(f, 0, sizeof(*f));
    f->base.pMethods = NULL;
    f->fd = -1;

    static unsigned int tmp_seq = 1u;
    char tmp_path[256];
    const char *target = zName;
    if (target == NULL || target[0] == '\0') {
        snprintf(tmp_path, sizeof(tmp_path), "/work/.sqlite_tmp_%u", tmp_seq++);
        target = tmp_path;
        f->delete_on_close = 1;
    }

    int oflags = 0;
    if (flags & SQLITE_OPEN_READWRITE) {
        oflags |= O_RDWR;
    } else {
        oflags |= O_RDONLY;
    }
    if (flags & SQLITE_OPEN_CREATE) {
        oflags |= O_CREAT;
    }
    if (flags & SQLITE_OPEN_DELETEONCLOSE) {
        f->delete_on_close = 1;
    }

    int fd = open(target, oflags, 0644);
    if (fd < 0) {
        return SQLITE_CANTOPEN;
    }

    f->fd = fd;
    strncpy(f->path, target, sizeof(f->path) - 1u);
    f->path[sizeof(f->path) - 1u] = '\0';
    f->base.pMethods = &RUSTIC_IO_METHODS;
    if (pOutFlags != NULL) {
        *pOutFlags = flags;
    }
    return SQLITE_OK;
}

static int rustic_vfs_delete(sqlite3_vfs *vfs, const char *zName, int syncDir) {
    (void)vfs;
    (void)syncDir;
    if (unlink(zName) == 0) {
        return SQLITE_OK;
    }
    if (errno == ENOENT) {
        return SQLITE_IOERR_DELETE_NOENT;
    }
    return SQLITE_IOERR_DELETE;
}

static int rustic_vfs_access(sqlite3_vfs *vfs, const char *zName, int flags, int *pResOut) {
    (void)vfs;
    (void)flags;
    struct stat st;
    *pResOut = (stat(zName, &st) == 0) ? 1 : 0;
    return SQLITE_OK;
}

static int rustic_vfs_full_pathname(sqlite3_vfs *vfs, const char *zName, int nOut, char *zOut) {
    (void)vfs;
    if (zName == NULL || nOut <= 1) {
        return SQLITE_CANTOPEN;
    }
    if (zName[0] == '/') {
        snprintf(zOut, (size_t)nOut, "%s", zName);
    } else {
        char cwd[192];
        if (getcwd(cwd, sizeof(cwd)) == NULL) {
            strcpy(cwd, "/work");
        }
        snprintf(zOut, (size_t)nOut, "%s/%s", cwd, zName);
    }
    return SQLITE_OK;
}

static int rustic_vfs_randomness(sqlite3_vfs *vfs, int nByte, char *zOut) {
    (void)vfs;
    if (nByte <= 0 || zOut == NULL) {
        return 0;
    }
    ssize_t got = getrandom(zOut, (size_t)nByte, 0u);
    if (got == (ssize_t)nByte) {
        return nByte;
    }
    for (int i = 0; i < nByte; ++i) {
        zOut[i] = (char)(rand() & 0xff);
    }
    return nByte;
}

static int rustic_vfs_sleep(sqlite3_vfs *vfs, int microseconds) {
    (void)vfs;
    if (microseconds > 0) {
        usleep((uint32_t)microseconds);
    }
    return microseconds;
}

static int rustic_vfs_current_time_int64(sqlite3_vfs *vfs, sqlite3_int64 *piNow) {
    (void)vfs;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    /* Julian day epoch offset (2440587.5 days * 86400000 ms/day). */
    const sqlite3_int64 unix_epoch_ms = 210866760000000LL;
    *piNow = unix_epoch_ms + (sqlite3_int64)tv.tv_sec * 1000LL + (sqlite3_int64)(tv.tv_usec / 1000);
    return SQLITE_OK;
}

static int rustic_vfs_current_time(sqlite3_vfs *vfs, double *prNow) {
    sqlite3_int64 now_ms = 0;
    rustic_vfs_current_time_int64(vfs, &now_ms);
    *prNow = (double)now_ms / 86400000.0;
    return SQLITE_OK;
}

static int rustic_vfs_get_last_error(sqlite3_vfs *vfs, int nBuf, char *zBuf) {
    (void)vfs;
    if (zBuf != NULL && nBuf > 0) {
        zBuf[0] = '\0';
    }
    return errno;
}

static sqlite3_vfs RUSTIC_SQLITE_VFS = {
    2,
    (int)sizeof(RusticSqliteFile),
    255,
    NULL,
    "rusticfs",
    NULL,
    rustic_vfs_open,
    rustic_vfs_delete,
    rustic_vfs_access,
    rustic_vfs_full_pathname,
    NULL,
    NULL,
    NULL,
    NULL,
    rustic_vfs_randomness,
    rustic_vfs_sleep,
    rustic_vfs_current_time,
    rustic_vfs_get_last_error,
    rustic_vfs_current_time_int64,
    NULL,
    NULL,
    NULL,
};

int sqlite3_os_init(void) {
    return sqlite3_vfs_register(&RUSTIC_SQLITE_VFS, 1);
}

int sqlite3_os_end(void) {
    return SQLITE_OK;
}

typedef struct PrintCtx {
    int show_header;
    int header_printed;
} PrintCtx;

static int print_row_cb(void *arg, int ncols, char **vals, char **cols) {
    PrintCtx *ctx = (PrintCtx *)arg;
    if (ctx->show_header && !ctx->header_printed) {
        for (int i = 0; i < ncols; ++i) {
            if (i > 0) {
                fputc('|', stdout);
            }
            fputs(cols[i] ? cols[i] : "", stdout);
        }
        fputc('\n', stdout);
        ctx->header_printed = 1;
    }
    for (int i = 0; i < ncols; ++i) {
        if (i > 0) {
            fputc('|', stdout);
        }
        fputs(vals[i] ? vals[i] : "NULL", stdout);
    }
    fputc('\n', stdout);
    return 0;
}

static char *read_entire_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long len = ftell(fp);
    if (len < 0 || len > 512 * 1024) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)len + 1u);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    size_t got = fread(buf, 1u, (size_t)len, fp);
    buf[got] = '\0';
    fclose(fp);
    return buf;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("SQLite %s (RusticOS Ring-3 rusticfs VFS)\n", sqlite3_libversion());
        return 0;
    }

    int show_header = 0;
    const char *db_path = NULL;
    const char *sql_file = NULL;
    int arg_i = 1;
    while (arg_i < argc) {
        if (strcmp(argv[arg_i], "-header") == 0 || strcmp(argv[arg_i], "--header") == 0) {
            show_header = 1;
            arg_i++;
        } else if ((strcmp(argv[arg_i], "-f") == 0 || strcmp(argv[arg_i], "--file") == 0) &&
                   arg_i + 1 < argc) {
            sql_file = argv[arg_i + 1];
            arg_i += 2;
        } else if (db_path == NULL) {
            db_path = argv[arg_i];
            arg_i++;
        } else {
            break;
        }
    }

    if (db_path == NULL) {
        fprintf(stderr, "usage: sqlite3 [--version] [-header] <db_path> [-f <sql_file> | <SQL>...]\n");
        return 2;
    }

    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(
        db_path,
        &db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
        "rusticfs"
    );
    if (rc != SQLITE_OK) {
        fprintf(stderr, "sqlite3: open failed (%d): %s\n", rc, db ? sqlite3_errmsg(db) : "oom");
        if (db) {
            sqlite3_close(db);
        }
        return 1;
    }

    if (sql_file != NULL) {
        char *script = read_entire_file(sql_file);
        if (script == NULL) {
            fprintf(stderr, "sqlite3: cannot read SQL file '%s'\n", sql_file);
            sqlite3_close(db);
            return 1;
        }
        PrintCtx ctx = {show_header, 0};
        char *errmsg = NULL;
        rc = sqlite3_exec(db, script, print_row_cb, &ctx, &errmsg);
        free(script);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "sqlite3: error (%d): %s\n", rc, errmsg ? errmsg : "unknown");
            sqlite3_free(errmsg);
            sqlite3_close(db);
            return 1;
        }
    }

    for (int i = arg_i; i < argc; ++i) {
        PrintCtx ctx = {show_header, 0};
        char *errmsg = NULL;
        rc = sqlite3_exec(db, argv[i], print_row_cb, &ctx, &errmsg);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "sqlite3: error (%d): %s\n", rc, errmsg ? errmsg : "unknown");
            sqlite3_free(errmsg);
            sqlite3_close(db);
            return 1;
        }
    }

    rc = sqlite3_close_v2(db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "sqlite3: close error (%d)\n", rc);
        return 1;
    }
    return 0;
}
