/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_MALLOC_H
#define _RUSTIC_MALLOC_H

#include <stddef.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline size_t malloc_usable_size(void *ptr) {
    (void)ptr;
    return 0u;
}

#ifdef __cplusplus
}
#endif

#endif
