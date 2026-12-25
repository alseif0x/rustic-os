/* SPDX-License-Identifier: Apache-2.0 */
/* x86_64 SysV SSE2 hard-float ABI bridge between freestanding C11 callers (`xmm0`/`xmm1`)
 * and `librustic_libc.a` (`x86_64-unknown-none` soft-float target, integer register ABI).
 * Uses strict C11 `uint64_t`/`uint32_t` IEEE-754 bit patterns (`movq xmm<->gpr`). */

#include <stddef.h>
#include <stdint.h>

extern void *memcpy(void *dst, const void *src, size_t n);

static inline uint64_t f64_to_bits(double x) {
    uint64_t b = 0u;
    memcpy(&b, &x, sizeof(b));
    return b;
}

static inline double bits_to_f64(uint64_t b) {
    double x = 0.0;
    memcpy(&x, &b, sizeof(x));
    return x;
}

static inline uint32_t f32_to_bits(float x) {
    uint32_t b = 0u;
    memcpy(&b, &x, sizeof(b));
    return b;
}

static inline float bits_to_f32(uint32_t b) {
    float x = 0.0f;
    memcpy(&x, &b, sizeof(x));
    return x;
}

#define DECL_D1(name) \
    extern uint64_t __rustic_fp_##name(uint64_t x); \
    double name(double x) { return bits_to_f64(__rustic_fp_##name(f64_to_bits(x))); }

#define DECL_D2(name) \
    extern uint64_t __rustic_fp_##name(uint64_t x, uint64_t y); \
    double name(double x, double y) { return bits_to_f64(__rustic_fp_##name(f64_to_bits(x), f64_to_bits(y))); }

#define DECL_F1(name) \
    extern uint32_t __rustic_fp_##name(uint32_t x); \
    float name(float x) { return bits_to_f32(__rustic_fp_##name(f32_to_bits(x))); }

#define DECL_F2(name) \
    extern uint32_t __rustic_fp_##name(uint32_t x, uint32_t y); \
    float name(float x, float y) { return bits_to_f32(__rustic_fp_##name(f32_to_bits(x), f32_to_bits(y))); }

DECL_D1(fabs)
DECL_F1(fabsf)
DECL_D2(copysign)
DECL_F2(copysignf)
DECL_D1(floor)
DECL_F1(floorf)
DECL_D1(ceil)
DECL_F1(ceilf)
DECL_D1(trunc)
DECL_F1(truncf)
DECL_D1(round)
DECL_F1(roundf)
DECL_D1(rint)
DECL_D1(sqrt)
DECL_F1(sqrtf)
DECL_D2(fmod)
DECL_F2(fmodf)
DECL_D1(exp)
DECL_D1(exp2)
DECL_D1(log)
DECL_D1(log2)
DECL_D1(log10)
DECL_D1(log1p)
DECL_D1(expm1)
DECL_D2(pow)
DECL_D1(cbrt)
DECL_D1(sin)
DECL_D1(cos)
DECL_D1(tan)
DECL_D1(asin)
DECL_D1(acos)
DECL_D1(atan)
DECL_D2(atan2)
DECL_D1(sinh)
DECL_D1(cosh)
DECL_D1(tanh)
DECL_D1(asinh)
DECL_D1(acosh)
DECL_D1(atanh)
DECL_D2(hypot)
DECL_D2(fmax)
DECL_D2(fmin)

double nearbyint(double x) {
    return rint(x);
}

long lrint(double x) {
    return (long)rint(x);
}

long long llrint(double x) {
    return (long long)rint(x);
}

extern uint64_t __rustic_fp_ldexp(uint64_t x, int e);
double ldexp(double x, int e) {
    return bits_to_f64(__rustic_fp_ldexp(f64_to_bits(x), e));
}

double scalbn(double x, int e) {
    return ldexp(x, e);
}

extern uint64_t __rustic_fp_frexp(uint64_t x, int *exp);
double frexp(double x, int *exp) {
    return bits_to_f64(__rustic_fp_frexp(f64_to_bits(x), exp));
}

extern uint64_t __rustic_fp_modf(uint64_t x, uint64_t *iptr);
double modf(double x, double *iptr) {
    uint64_t ib = 0u;
    uint64_t fb = __rustic_fp_modf(f64_to_bits(x), iptr != NULL ? &ib : NULL);
    if (iptr != NULL) {
        *iptr = bits_to_f64(ib);
    }
    return bits_to_f64(fb);
}

int (isnan)(double x) {
    return __builtin_isnan(x);
}

int (isinf)(double x) {
    return __builtin_isinf_sign(x);
}

int (isfinite)(double x) {
    return __builtin_isfinite(x);
}

int (signbit)(double x) {
    return __builtin_signbit(x);
}

int __isnan(double x) {
    return __builtin_isnan(x);
}

int __isinf(double x) {
    return __builtin_isinf(x);
}

extern uint64_t __rustic_fp_strtod(const char *nptr, char **endptr);
double strtod(const char *nptr, char **endptr) {
    return bits_to_f64(__rustic_fp_strtod(nptr, endptr));
}

extern uint32_t __rustic_fp_strtof(const char *nptr, char **endptr);
float strtof(const char *nptr, char **endptr) {
    return bits_to_f32(__rustic_fp_strtof(nptr, endptr));
}

double atof(const char *nptr) {
    return strtod(nptr, NULL);
}

double difftime(int64_t t1, int64_t t0) {
    return (double)(t1 - t0);
}
