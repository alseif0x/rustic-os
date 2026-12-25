/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_SETJMP_H
#define _RUSTIC_SETJMP_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int64_t jmp_buf[8];
typedef jmp_buf sigjmp_buf;

int setjmp(jmp_buf env) __attribute__((returns_twice));
void longjmp(jmp_buf env, int val) __attribute__((noreturn));
int _setjmp(jmp_buf env) __attribute__((returns_twice));
void _longjmp(jmp_buf env, int val) __attribute__((noreturn));

#define sigsetjmp(env, savesigs) ((void)(savesigs), _setjmp(env))
#define siglongjmp(env, val) _longjmp((env), (val))

#ifdef __cplusplus
}
#endif

#endif
