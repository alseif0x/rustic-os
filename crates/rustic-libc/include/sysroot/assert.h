/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_ASSERT_H
#define _RUSTIC_ASSERT_H

#ifdef __cplusplus
extern "C" {
#endif

void abort(void);

#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
#define assert(expr) ((expr) ? (void)0 : abort())
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__cplusplus)
#ifndef static_assert
#define static_assert _Static_assert
#endif
#endif

#ifdef __cplusplus
}
#endif

#endif
