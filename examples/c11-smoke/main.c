/* SPDX-License-Identifier: Apache-2.0 */
/* Stage-2 freestanding C11 Ring-3 smoke binary linked against `crates/rustic-libc`. */
#include "rustic_libc.h"

static void write_str(const char *s) {
    rustic_console_write(s, strlen(s));
}

static void write_u64(uint64_t val) {
    char buf[24];
    size_t i = 0;
    if (val == 0) {
        buf[i++] = '0';
    } else {
        char rev[24];
        size_t n = 0;
        while (val > 0 && n < sizeof(rev)) {
            rev[n++] = (char)('0' + (val % 10));
            val /= 10;
        }
        while (n > 0) {
            buf[i++] = rev[--n];
        }
    }
    rustic_console_write(buf, i);
}

static void *smoke_pthread_worker(void *arg) {
    uintptr_t x = (uintptr_t)arg;
    return (void *)(x * 3u + 1u);
}

int main(void) {
    /* 1. C11 malloc / calloc / realloc / free + string/memory routines */
    uint8_t *buf = (uint8_t *)calloc(1, 128);
    if (!buf) {
        write_str("C11_SMOKE fail=calloc\n");
        return 1;
    }
    for (size_t i = 0; i < 128; ++i) {
        if (buf[i] != 0) {
            write_str("C11_SMOKE fail=calloc_zero\n");
            return 2;
        }
    }
    const char *msg = "RusticOS-C11-Stage2";
    size_t msg_len = strlen(msg);
    rustic_c_memcpy(buf, msg, msg_len + 1);
    uint8_t *grown = (uint8_t *)realloc(buf, 512);
    if (!grown || rustic_c_memcmp(grown, msg, msg_len + 1) != 0) {
        write_str("C11_SMOKE fail=realloc\n");
        return 3;
    }
    free(grown);

    /* 2. Strict W^X mmap / mprotect / munmap enforcement */
    void *wx = mmap(NULL, 4096, PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (wx != MAP_FAILED || rustic_errno() != EACCES) {
        write_str("C11_SMOKE fail=wx_mmap_not_blocked\n");
        return 4;
    }
    uint8_t *page = (uint8_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        write_str("C11_SMOKE fail=rw_mmap\n");
        return 5;
    }
    page[0] = 0x5A;
    page[4095] = 0xA5;
    if (mprotect(page, 4096, PROT_WRITE | PROT_EXEC) != -1 || rustic_errno() != EACCES) {
        write_str("C11_SMOKE fail=wx_mprotect_not_blocked\n");
        return 6;
    }
    if (mprotect(page, 4096, PROT_READ) != 0 || page[0] != 0x5A || page[4095] != 0xA5) {
        write_str("C11_SMOKE fail=ro_mprotect\n");
        return 7;
    }
    if (mprotect(page, 4096, PROT_READ | PROT_WRITE) != 0) {
        write_str("C11_SMOKE fail=rw_mprotect\n");
        return 8;
    }
    page[0] = 0x77;
    page[4095] = 0x88;
    if (page[0] != 0x77 || page[4095] != 0x88) {
        write_str("C11_SMOKE fail=rw_mprotect_write\n");
        return 9;
    }
    if (munmap(page, 4096) != 0) {
        write_str("C11_SMOKE fail=munmap\n");
        return 10;
    }

    /* 3. Futex-backed pthread_mutex_t + real Ring-3 pthread_create / pthread_join */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    if (pthread_mutex_init(&mu, NULL) != 0) {
        write_str("C11_SMOKE fail=mutex_init\n");
        return 11;
    }
    if (pthread_mutex_lock(&mu) != 0) {
        write_str("C11_SMOKE fail=mutex_lock\n");
        return 12;
    }
    if (pthread_mutex_trylock(&mu) != EBUSY) {
        write_str("C11_SMOKE fail=mutex_trylock\n");
        return 13;
    }
    if (pthread_mutex_unlock(&mu) != 0 || pthread_mutex_destroy(&mu) != 0) {
        write_str("C11_SMOKE fail=mutex_unlock\n");
        return 14;
    }

    pthread_t worker = 0;
    void *worker_ret = NULL;
    if (pthread_create(&worker, NULL, smoke_pthread_worker, (void *)(uintptr_t)14u) != 0 ||
        worker == 0) {
        write_str("C11_SMOKE fail=pthread_create\n");
        return 15;
    }
    if (pthread_join(worker, &worker_ret) != 0 || (uintptr_t)worker_ret != 43u) {
        write_str("C11_SMOKE fail=pthread_join\n");
        return 16;
    }
    if (pthread_join(worker, NULL) != EINVAL) {
        write_str("C11_SMOKE fail=pthread_double_join\n");
        return 17;
    }

    /* 4. Monotonic TSC clock_gettime */
    struct timespec t0 = {0, 0};
    struct timespec t1 = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0 || clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        write_str("C11_SMOKE fail=clock_gettime\n");
        return 18;
    }
    uint64_t ns0 = (uint64_t)t0.tv_sec * 1000000000ULL + (uint64_t)t0.tv_nsec;
    uint64_t ns1 = (uint64_t)t1.tv_sec * 1000000000ULL + (uint64_t)t1.tv_nsec;
    if (ns1 < ns0) {
        write_str("C11_SMOKE fail=clock_backwards\n");
        return 19;
    }

    write_str("C11_SMOKE ok=1 alloc=1 wx_enforced=1 mutex=1 strnlen=");
    write_u64((uint64_t)strnlen(msg, 64));
    write_str(" mprotect_rw=1 pthread=");
    write_u64((uint64_t)(uintptr_t)worker_ret);
    write_str(" clock_ns=");
    write_u64(ns1);
    write_str("\n");
    return 0;
}
