/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_MATH_H
#define _RUSTIC_MATH_H

#ifdef __cplusplus
extern "C" {
#endif

#define HUGE_VAL (__builtin_huge_val())
#define HUGE_VALF (__builtin_huge_valf())
#define INFINITY (__builtin_inff())
#define NAN (__builtin_nanf(""))

#define M_E 2.71828182845904523536
#define M_LN2 0.69314718055994530942
#define M_LN10 2.30258509299404568402
#define M_PI 3.14159265358979323846
#define M_PI_2 1.57079632679489661923
#define M_PI_4 0.78539816339744830962
#define M_SQRT2 1.41421356237309504880

#define FP_NAN 0
#define FP_INFINITE 1
#define FP_ZERO 2
#define FP_SUBNORMAL 3
#define FP_NORMAL 4

double fabs(double x);
float fabsf(float x);
double copysign(double x, double y);
float copysignf(float x, float y);
double floor(double x);
float floorf(float x);
double ceil(double x);
float ceilf(float x);
double trunc(double x);
float truncf(float x);
double round(double x);
float roundf(float x);
double rint(double x);
double nearbyint(double x);
long lrint(double x);
long long llrint(double x);
double sqrt(double x);
float sqrtf(float x);
double fmod(double x, double y);
float fmodf(float x, float y);
double ldexp(double x, int exp);
double scalbn(double x, int exp);
double frexp(double x, int *exp);
double modf(double x, double *iptr);
double exp(double x);
double exp2(double x);
double log(double x);
double log2(double x);
double log10(double x);
double log1p(double x);
double expm1(double x);
double pow(double x, double y);
double cbrt(double x);
double sin(double x);
double cos(double x);
double tan(double x);
double asin(double x);
double acos(double x);
double atan(double x);
double atan2(double y, double x);
double sinh(double x);
double cosh(double x);
double tanh(double x);
double asinh(double x);
double acosh(double x);
double atanh(double x);
double hypot(double x, double y);
double fmax(double x, double y);
double fmin(double x, double y);

int isnan(double x);
int isinf(double x);
int isfinite(double x);
int signbit(double x);

#define isnan(x) (__builtin_isnan((double)(x)))
#define isinf(x) (__builtin_isinf((double)(x)))
#define isfinite(x) (__builtin_isfinite((double)(x)))
#define signbit(x) (__builtin_signbit((double)(x)))

#ifdef __cplusplus
}
#endif

#endif
