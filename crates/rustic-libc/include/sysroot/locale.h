/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_LOCALE_H
#define _RUSTIC_LOCALE_H

#ifdef __cplusplus
extern "C" {
#endif

#define LC_ALL 0
#define LC_COLLATE 1
#define LC_CTYPE 2
#define LC_MONETARY 3
#define LC_NUMERIC 4
#define LC_TIME 5

struct lconv {
    const char *decimal_point;
    const char *thousands_sep;
};

struct lconv *localeconv(void);
const char *setlocale(int category, const char *locale);

#ifdef __cplusplus
}
#endif

#endif
