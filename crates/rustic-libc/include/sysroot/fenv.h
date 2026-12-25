/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_FENV_H
#define _RUSTIC_FENV_H

#ifdef __cplusplus
extern "C" {
#endif

#define FE_TONEAREST 0x0000
#define FE_DOWNWARD 0x0400
#define FE_UPWARD 0x0800
#define FE_TOWARDZERO 0x0c00

typedef unsigned int fexcept_t;
typedef struct {
    unsigned int mxcsr;
} fenv_t;

static inline int fegetround(void) {
    return FE_TONEAREST;
}

static inline int fesetround(int round) {
    return (round == FE_TONEAREST) ? 0 : -1;
}

#ifdef __cplusplus
}
#endif

#endif
