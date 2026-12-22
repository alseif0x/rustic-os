/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding C11 Stage-2 ABI smoke module compiled against `rustic_libc.h`
 * for `x86_64-unknown-none-elf` PIE verification. */

#include "rustic_libc.h"

static pthread_mutex_t g_stage2_lock = PTHREAD_MUTEX_INITIALIZER;

int rustic_stage2_c_smoke(const char *msg, uint64_t *out_sec) {
    if (!msg || !out_sec) {
        return -EINVAL;
    }

    size_t len = strlen(msg);
    char *copy = (char *)calloc(1, len + 1);
    if (!copy) {
        return -ENOMEM;
    }
    memcpy(copy, msg, len + 1);

    void *page = mmap((void *)0, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        free(copy);
        return -rustic_errno();
    }
    memset(page, 0x5A, 4096);
    if (mprotect(page, 4096, PROT_READ) != 0) {
        munmap(page, 4096);
        free(copy);
        return -rustic_errno();
    }

    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    int rc = clock_gettime(CLOCK_MONOTONIC, &ts);

    pthread_mutex_lock(&g_stage2_lock);
    *out_sec = (uint64_t)ts.tv_sec + (uint64_t)len;
    pthread_mutex_unlock(&g_stage2_lock);

    munmap(page, 4096);
    free(copy);
    return rc;
}
