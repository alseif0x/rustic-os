/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding C11/POSIX header for RusticOS Ring-3 (`x86_64-unknown-rustic`).
 * Matches the `#[no_mangle] extern "C"` ABI exported by `crates/rustic-libc`. */

#ifndef RUSTIC_LIBC_H
#define RUSTIC_LIBC_H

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

/* String and memory routines */
size_t strlen(const char *s);
size_t strnlen(const char *s, size_t maxlen);
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
void *rustic_c_memcpy(void *dst, const void *src, size_t n);
int rustic_c_memcmp(const void *a, const void *b, size_t n);

/* Console & process exit capabilities for freestanding C11 Ring-3 binaries */
ssize_t rustic_console_write(const void *ptr, size_t len);
void rustic_exit(int code) __attribute__((noreturn));

/* Isolated Ring-3 graphical UI & scoped VFS capabilities over RBus */
#define RUSTIC_UI_EVENT_NONE 0
#define RUSTIC_UI_EVENT_CLICK 1
#define RUSTIC_UI_EVENT_CLOSE 2
#define RUSTIC_UI_EVENT_KEY 3

int64_t rustic_ui_open(const char *title, uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t scale);
int32_t rustic_ui_present_rgba(uint64_t win_id, const uint8_t *rgba, uint32_t w, uint32_t h, uint32_t scale);
int32_t rustic_ui_poll_event(uint64_t win_id, char *out_arg, size_t arg_cap);
int32_t rustic_ui_close(uint64_t win_id);
void rustic_sleep_ticks(uint64_t ticks);
ssize_t rustic_vfs_write(const char *path, const void *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* RUSTIC_LIBC_H */
