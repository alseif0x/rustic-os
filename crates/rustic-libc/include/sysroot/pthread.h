/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_PTHREAD_H
#define _RUSTIC_PTHREAD_H

#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t state;
} pthread_mutex_t;

typedef struct {
    uint32_t seq;
} pthread_cond_t;

typedef uint64_t pthread_t;
typedef struct {
    int dummy;
} pthread_mutexattr_t;
typedef struct {
    int dummy;
} pthread_condattr_t;
typedef struct {
    int dummy;
} pthread_attr_t;

#define PTHREAD_MUTEX_INITIALIZER {0u}
#define PTHREAD_COND_INITIALIZER {0u}

int pthread_mutex_init(pthread_mutex_t *mutex, const void *attr);
int pthread_mutex_destroy(pthread_mutex_t *mutex);
int pthread_mutex_lock(pthread_mutex_t *mutex);
int pthread_mutex_trylock(pthread_mutex_t *mutex);
int pthread_mutex_unlock(pthread_mutex_t *mutex);
int pthread_cond_init(pthread_cond_t *cond, const void *attr);
int pthread_cond_destroy(pthread_cond_t *cond);
int pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex);
int pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex,
                           const struct timespec *abstime);
int pthread_cond_signal(pthread_cond_t *cond);
int pthread_cond_broadcast(pthread_cond_t *cond);
int pthread_create(pthread_t *thread, const void *attr, void *(*start_routine)(void *), void *arg);
int pthread_join(pthread_t thread, void **retval);

#ifdef __cplusplus
}
#endif

#endif
