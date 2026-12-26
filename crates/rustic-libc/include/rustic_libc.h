/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding C11/POSIX header for RusticOS Ring-3 (`x86_64-unknown-rustic`).
 * Matches the `#[no_mangle] extern "C"` ABI exported by `crates/rustic-libc`. */

#ifndef RUSTIC_LIBC_H
#define RUSTIC_LIBC_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int64_t ssize_t;
typedef int64_t off_t;
typedef int32_t clockid_t;

/* Standard POSIX errno constants */
#define EPERM 1
#define ENOENT 2
#define EBADF 9
#define EAGAIN 11
#define ENOMEM 12
#define EACCES 13
#define EFAULT 14
#define EBUSY 16
#define EEXIST 17
#define EINVAL 22
#define EMFILE 24
#define ENOSPC 28
#define ENOSYS 38
#define ETIMEDOUT 110

/* Memory protection & mapping flags (strict W^X: PROT_WRITE | PROT_EXEC denied) */
#define PROT_NONE 0x0
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4

#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define MAP_FAILED ((void *)-1)

/* Clocks */
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1

struct timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

/* Futex-backed pthread primitives (ABI-compatible with `crates/rustic-libc/src/pthread.rs`) */
typedef uint64_t pthread_t;

typedef struct {
    uint32_t state;
} pthread_mutex_t;

typedef struct {
    uint32_t seq;
} pthread_cond_t;

#define PTHREAD_MUTEX_INITIALIZER { 0u }
#define PTHREAD_COND_INITIALIZER { 0u }

/* Error state */
int32_t rustic_errno(void);

/* Heap allocation */
void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);

/* Virtual memory (W^X enforced) */
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset);
int munmap(void *addr, size_t len);
int mprotect(void *addr, size_t len, int prot);

/* Time */
int clock_gettime(clockid_t clk_id, struct timespec *tp);

/* Synchronization */
int pthread_mutex_init(pthread_mutex_t *mutex, const void *attr);
int pthread_mutex_lock(pthread_mutex_t *mutex);
int pthread_mutex_trylock(pthread_mutex_t *mutex);
int pthread_mutex_unlock(pthread_mutex_t *mutex);
int pthread_mutex_destroy(pthread_mutex_t *mutex);

int pthread_cond_init(pthread_cond_t *cond, const void *attr);
int pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex);
int pthread_cond_signal(pthread_cond_t *cond);
int pthread_cond_broadcast(pthread_cond_t *cond);
int pthread_cond_destroy(pthread_cond_t *cond);

int pthread_create(pthread_t *thread, const void *attr, void *(*start_routine)(void *), void *arg);
int pthread_join(pthread_t thread, void **retval);

/* String and memory routines */
size_t strlen(const char *s);
size_t strnlen(const char *s, size_t maxlen);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
void *rustic_c_memcpy(void *dst, const void *src, size_t n);
int rustic_c_memcmp(const void *a, const void *b, size_t n);

/* Console & process exit capabilities for freestanding C11 Ring-3 binaries */
ssize_t rustic_console_write(const void *ptr, size_t len);
void rustic_exit(int code) __attribute__((noreturn));

/* Scoped POSIX fcntl / unistd / stdio / dirent over Ring-3 RBus VFS */
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_APPEND 02000

#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

#define DT_UNKNOWN 0
#define DT_DIR 4
#define DT_REG 8

typedef struct rustic_file_opaque FILE;
typedef struct rustic_dir_opaque DIR;

struct dirent {
    uint64_t d_ino;
    uint8_t d_type;
    char d_name[128];
};

int open(const char *path, int flags);
ssize_t read(int fd, void *buf, size_t count);
ssize_t write(int fd, const void *buf, size_t count);
off_t lseek(int fd, off_t offset, int whence);
int close(int fd);

FILE *fopen(const char *path, const char *mode);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
int fseek(FILE *stream, long offset, int whence);
long ftell(FILE *stream);
int feof(FILE *stream);
int fflush(FILE *stream);
int fclose(FILE *stream);

DIR *opendir(const char *path);
const struct dirent *readdir(DIR *dir);
int closedir(DIR *dir);

/* Isolated Ring-3 PCM audio mixer & tone capabilities (`service:audio`) */
int32_t rustic_audio_tone(uint32_t freq_hz, uint32_t duration_ms);
int32_t rustic_audio_pcm_write(const uint8_t *pcm_s16le_48k_stereo, size_t byte_len);
int32_t rustic_audio_pcm_write_ch(
    uint32_t channel,
    const uint8_t *pcm_s16le_48k_stereo,
    size_t byte_len,
    int32_t flush
);

/* Isolated Ring-3 graphical UI & scoped VFS capabilities over RBus */
#define RUSTIC_UI_EVENT_NONE 0
#define RUSTIC_UI_EVENT_CLICK 1
#define RUSTIC_UI_EVENT_CLOSE 2
#define RUSTIC_UI_EVENT_KEY 3

struct rustic_ui_button {
    uint32_t id;
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
    const char *name;
    const char *text;
};

int64_t rustic_ui_open(const char *title, uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t scale);
int32_t rustic_ui_set_buttons(
    uint64_t win_id,
    const char *title,
    uint32_t client_w,
    uint32_t client_h,
    const struct rustic_ui_button *buttons,
    size_t count
);
int32_t rustic_ui_present_rgba(uint64_t win_id, const uint8_t *rgba, uint32_t w, uint32_t h, uint32_t scale);
int32_t rustic_ui_poll_event(uint64_t win_id, char *out_arg, size_t arg_cap);
int32_t rustic_ui_poll_event_ex(uint64_t win_id, uint32_t *out_node_id, char *out_arg, size_t arg_cap);
int32_t rustic_ui_close(uint64_t win_id);
void rustic_sleep_ticks(uint64_t ticks);
ssize_t rustic_vfs_write(const char *path, const void *data, size_t len);

/* Freestanding C11 formatted output (`vsnprintf`, `snprintf`, `printf`) using compiler `<stdarg.h>` */
static inline void rustic__fmt_emit(char *buf, size_t cap, size_t *pos, char ch) {
    if (buf != NULL && cap > 0u && *pos + 1u < cap) {
        buf[*pos] = ch;
    }
    *pos += 1u;
}

static inline void rustic__fmt_uint(
    char *buf,
    size_t cap,
    size_t *pos,
    uint64_t val,
    uint32_t base,
    int upper,
    int width,
    char pad
) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[24];
    int len = 0;
    if (val == 0u) {
        tmp[len++] = '0';
    } else {
        while (val > 0u && len < (int)sizeof(tmp)) {
            tmp[len++] = digits[val % (uint64_t)base];
            val /= (uint64_t)base;
        }
    }
    while (len < width) {
        rustic__fmt_emit(buf, cap, pos, pad);
        width -= 1;
    }
    while (len > 0) {
        rustic__fmt_emit(buf, cap, pos, tmp[--len]);
    }
}

static inline int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    size_t pos = 0u;
    if (fmt == NULL) {
        if (buf != NULL && cap > 0u) {
            buf[0] = '\0';
        }
        return 0;
    }
    for (size_t i = 0u; fmt[i] != '\0'; ++i) {
        if (fmt[i] != '%') {
            rustic__fmt_emit(buf, cap, &pos, fmt[i]);
            continue;
        }
        i += 1u;
        if (fmt[i] == '\0') {
            break;
        }
        char pad = ' ';
        if (fmt[i] == '0') {
            pad = '0';
            i += 1u;
        }
        int width = 0;
        while (fmt[i] >= '0' && fmt[i] <= '9') {
            width = width * 10 + (int)(fmt[i] - '0');
            i += 1u;
        }
        int is_long = 0;
        if (fmt[i] == 'l') {
            is_long = 1;
            i += 1u;
            if (fmt[i] == 'l') {
                i += 1u;
            }
        }
        char spec = fmt[i];
        if (spec == '%') {
            rustic__fmt_emit(buf, cap, &pos, '%');
        } else if (spec == 'c') {
            char c = (char)va_arg(ap, int);
            rustic__fmt_emit(buf, cap, &pos, c);
        } else if (spec == 's') {
            const char *s = va_arg(ap, const char *);
            if (s == NULL) {
                s = "(null)";
            }
            size_t slen = strlen(s);
            while ((int)slen < width) {
                rustic__fmt_emit(buf, cap, &pos, ' ');
                width -= 1;
            }
            for (size_t k = 0u; k < slen; ++k) {
                rustic__fmt_emit(buf, cap, &pos, s[k]);
            }
        } else if (spec == 'd' || spec == 'i') {
            int64_t v = is_long ? va_arg(ap, long) : (int64_t)va_arg(ap, int);
            uint64_t mag;
            if (v < 0) {
                rustic__fmt_emit(buf, cap, &pos, '-');
                if (width > 0) {
                    width -= 1;
                }
                mag = (uint64_t)(-(v + 1)) + 1u;
            } else {
                mag = (uint64_t)v;
            }
            rustic__fmt_uint(buf, cap, &pos, mag, 10u, 0, width, pad);
        } else if (spec == 'u') {
            uint64_t v = is_long ? (uint64_t)va_arg(ap, unsigned long) : (uint64_t)va_arg(ap, unsigned int);
            rustic__fmt_uint(buf, cap, &pos, v, 10u, 0, width, pad);
        } else if (spec == 'x' || spec == 'X') {
            uint64_t v = is_long ? (uint64_t)va_arg(ap, unsigned long) : (uint64_t)va_arg(ap, unsigned int);
            rustic__fmt_uint(buf, cap, &pos, v, 16u, spec == 'X', width, pad);
        } else {
            rustic__fmt_emit(buf, cap, &pos, '%');
            rustic__fmt_emit(buf, cap, &pos, spec);
        }
    }
    if (buf != NULL && cap > 0u) {
        size_t term = pos < cap ? pos : (cap - 1u);
        buf[term] = '\0';
    }
    return (int)pos;
}

static inline int snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

static inline int printf(const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t len = (size_t)n < sizeof(tmp) ? (size_t)n : (sizeof(tmp) - 1u);
        rustic_console_write(tmp, len);
    }
    return n;
}

static inline int putchar(int c) {
    char ch = (char)c;
    return rustic_console_write(&ch, 1u) == 1 ? (int)(unsigned char)ch : -1;
}

static inline int puts(const char *s) {
    if (s == NULL) {
        s = "(null)";
    }
    size_t len = strlen(s);
    if (len > 0u && rustic_console_write(s, len) < 0) {
        return -1;
    }
    return putchar('\n') < 0 ? -1 : 0;
}

static inline int atoi(const char *s) {
    if (s == NULL) {
        return 0;
    }
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
        s += 1;
    }
    int sign = 1;
    if (*s == '-') {
        sign = -1;
        s += 1;
    } else if (*s == '+') {
        s += 1;
    }
    int acc = 0;
    while (*s >= '0' && *s <= '9') {
        acc = acc * 10 + (int)(*s - '0');
        s += 1;
    }
    return sign * acc;
}

#ifdef __cplusplus
}
#endif

#endif /* RUSTIC_LIBC_H */
