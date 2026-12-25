/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding C11 variadic entry points (`vsnprintf`, `snprintf`, `sprintf`,
 * `vfprintf`, `fprintf`, `vprintf`, `printf`, `vsscanf`, `sscanf`, `open`, `fcntl`)
 * compiled directly with standard C11 `<stdarg.h>` and linked alongside `librustic_libc.a`. */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

typedef struct rustic_file_opaque FILE;
extern FILE *stdout;

extern size_t strlen(const char *s);
extern size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
extern int __rustic_fp_format_double(uint64_t val_bits, int spec, int prec, uint32_t flags, char *out, size_t cap);
extern void *memcpy(void *dst, const void *src, size_t n);
extern int rustic_open_impl(const char *path, int flags);
extern long long strtoll(const char *nptr, char **endptr, int base);
extern unsigned long long strtoull(const char *nptr, char **endptr, int base);
extern double strtod(const char *nptr, char **endptr);
extern int isspace(int c);

static void emit_ch(char *buf, size_t cap, size_t *pos, char ch) {
    if (buf != NULL && cap > 0u && *pos + 1u < cap) {
        buf[*pos] = ch;
    }
    *pos += 1u;
}

static void emit_rep(char *buf, size_t cap, size_t *pos, char ch, int count) {
    for (int i = 0; i < count; ++i) {
        emit_ch(buf, cap, pos, ch);
    }
}

static void emit_str_n(char *buf, size_t cap, size_t *pos, const char *s, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        emit_ch(buf, cap, pos, s[i]);
    }
}

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    size_t pos = 0u;
    if (fmt == NULL) {
        if (buf != NULL && cap > 0u) {
            buf[0] = '\0';
        }
        return 0;
    }

    for (size_t i = 0u; fmt[i] != '\0'; ++i) {
        if (fmt[i] != '%') {
            emit_ch(buf, cap, &pos, fmt[i]);
            continue;
        }
        i += 1u;
        if (fmt[i] == '\0') {
            break;
        }
        if (fmt[i] == '%') {
            emit_ch(buf, cap, &pos, '%');
            continue;
        }

        int left_align = 0;
        int force_plus = 0;
        int space_sign = 0;
        int alt_form = 0;
        int zero_pad = 0;

        for (;;) {
            if (fmt[i] == '-') { left_align = 1; i += 1u; }
            else if (fmt[i] == '+') { force_plus = 1; i += 1u; }
            else if (fmt[i] == ' ') { space_sign = 1; i += 1u; }
            else if (fmt[i] == '#') { alt_form = 1; i += 1u; }
            else if (fmt[i] == '0') { zero_pad = 1; i += 1u; }
            else break;
        }

        int width = 0;
        if (fmt[i] == '*') {
            width = va_arg(ap, int);
            if (width < 0) {
                left_align = 1;
                width = -width;
            }
            i += 1u;
        } else {
            while (fmt[i] >= '0' && fmt[i] <= '9') {
                width = width * 10 + (int)(fmt[i] - '0');
                i += 1u;
            }
        }

        int prec = -1;
        if (fmt[i] == '.') {
            i += 1u;
            prec = 0;
            if (fmt[i] == '*') {
                prec = va_arg(ap, int);
                if (prec < 0) prec = -1;
                i += 1u;
            } else {
                while (fmt[i] >= '0' && fmt[i] <= '9') {
                    prec = prec * 10 + (int)(fmt[i] - '0');
                    i += 1u;
                }
            }
        }

        /* Length modifier: 0=int, 1=long/size/ptrdiff, 2=long long, -1=short, -2=char */
        int len_mod = 0;
        if (fmt[i] == 'l') {
            len_mod = 1;
            i += 1u;
            if (fmt[i] == 'l') { len_mod = 2; i += 1u; }
        } else if (fmt[i] == 'h') {
            len_mod = -1;
            i += 1u;
            if (fmt[i] == 'h') { len_mod = -2; i += 1u; }
        } else if (fmt[i] == 'z' || fmt[i] == 't' || fmt[i] == 'j') {
            len_mod = 1;
            i += 1u;
        }

        char spec = fmt[i];
        if (spec == '\0') {
            break;
        }

        if (spec == 'c') {
            char ch = (char)va_arg(ap, int);
            int pad = width > 1 ? width - 1 : 0;
            if (!left_align) emit_rep(buf, cap, &pos, ' ', pad);
            emit_ch(buf, cap, &pos, ch);
            if (left_align) emit_rep(buf, cap, &pos, ' ', pad);
        } else if (spec == 's') {
            const char *s = va_arg(ap, const char *);
            if (s == NULL) s = "(null)";
            size_t slen = strlen(s);
            if (prec >= 0 && (size_t)prec < slen) slen = (size_t)prec;
            int pad = width > (int)slen ? width - (int)slen : 0;
            if (!left_align) emit_rep(buf, cap, &pos, ' ', pad);
            emit_str_n(buf, cap, &pos, s, slen);
            if (left_align) emit_rep(buf, cap, &pos, ' ', pad);
        } else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'o' ||
                   spec == 'x' || spec == 'X' || spec == 'p') {
            int is_signed = (spec == 'd' || spec == 'i');
            uint32_t base = 10u;
            int upper = (spec == 'X');
            if (spec == 'o') base = 8u;
            else if (spec == 'x' || spec == 'X' || spec == 'p') base = 16u;

            uint64_t mag = 0u;
            char sign_ch = '\0';
            if (spec == 'p') {
                mag = (uint64_t)(uintptr_t)va_arg(ap, void *);
                alt_form = 1;
            } else if (is_signed) {
                int64_t v = (len_mod >= 2) ? (int64_t)va_arg(ap, long long)
                          : (len_mod == 1) ? (int64_t)va_arg(ap, long)
                          : (int64_t)va_arg(ap, int);
                if (len_mod == -1) v = (int16_t)v;
                else if (len_mod == -2) v = (int8_t)v;
                if (v < 0) {
                    sign_ch = '-';
                    mag = (uint64_t)(-(v + 1)) + 1u;
                } else {
                    if (force_plus) sign_ch = '+';
                    else if (space_sign) sign_ch = ' ';
                    mag = (uint64_t)v;
                }
            } else {
                mag = (len_mod >= 2) ? (uint64_t)va_arg(ap, unsigned long long)
                    : (len_mod == 1) ? (uint64_t)va_arg(ap, unsigned long)
                    : (uint64_t)va_arg(ap, unsigned int);
                if (len_mod == -1) mag = (uint16_t)mag;
                else if (len_mod == -2) mag = (uint8_t)mag;
            }

            const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
            char tmp[32];
            int dlen = 0;
            if (mag == 0u) {
                if (prec != 0) tmp[dlen++] = '0';
            } else {
                while (mag > 0u && dlen < 32) {
                    tmp[dlen++] = digits[mag % (uint64_t)base];
                    mag /= (uint64_t)base;
                }
            }

            const char *prefix = "";
            int plen = 0;
            if (spec == 'p' || (alt_form && base == 16u && dlen > 0 && !(dlen == 1 && tmp[0] == '0'))) {
                prefix = upper ? "0X" : "0x";
                plen = 2;
            } else if (alt_form && base == 8u && (dlen == 0 || tmp[dlen - 1] != '0')) {
                prefix = "0";
                plen = 1;
            }

            int prec_zeros = (prec > dlen) ? (prec - dlen) : 0;
            int total = (sign_ch != '\0' ? 1 : 0) + plen + prec_zeros + dlen;
            int pad = width > total ? width - total : 0;
            int use_zero = zero_pad && !left_align && prec < 0;

            if (!left_align && !use_zero) emit_rep(buf, cap, &pos, ' ', pad);
            if (sign_ch != '\0') emit_ch(buf, cap, &pos, sign_ch);
            emit_str_n(buf, cap, &pos, prefix, (size_t)plen);
            if (use_zero) emit_rep(buf, cap, &pos, '0', pad);
            emit_rep(buf, cap, &pos, '0', prec_zeros);
            for (int k = dlen - 1; k >= 0; --k) emit_ch(buf, cap, &pos, tmp[k]);
            if (left_align) emit_rep(buf, cap, &pos, ' ', pad);
        } else if (spec == 'f' || spec == 'F' || spec == 'e' || spec == 'E' ||
                   spec == 'g' || spec == 'G' || spec == 'a' || spec == 'A') {
            double v = va_arg(ap, double);
            uint64_t vbits = 0u;
            memcpy(&vbits, &v, sizeof(vbits));
            uint32_t fflags = (alt_form ? 1u : 0u) | (force_plus ? 2u : 0u) | (space_sign ? 4u : 0u);
            char fbuf[128];
            int flen = __rustic_fp_format_double(vbits, (int)(unsigned char)spec, prec, fflags, fbuf, sizeof(fbuf));
            if (flen < 0) flen = 0;
            if ((size_t)flen >= sizeof(fbuf)) flen = (int)sizeof(fbuf) - 1;
            int pad = width > flen ? width - flen : 0;
            if (!left_align) {
                if (zero_pad && flen > 0 && (fbuf[0] == '-' || fbuf[0] == '+' || fbuf[0] == ' ')) {
                    emit_ch(buf, cap, &pos, fbuf[0]);
                    emit_rep(buf, cap, &pos, '0', pad);
                    emit_str_n(buf, cap, &pos, fbuf + 1, (size_t)(flen - 1));
                } else {
                    emit_rep(buf, cap, &pos, zero_pad ? '0' : ' ', pad);
                    emit_str_n(buf, cap, &pos, fbuf, (size_t)flen);
                }
            } else {
                emit_str_n(buf, cap, &pos, fbuf, (size_t)flen);
                emit_rep(buf, cap, &pos, ' ', pad);
            }
        } else if (spec == 'n') {
            int *np = va_arg(ap, int *);
            if (np != NULL) *np = (int)pos;
        } else {
            emit_ch(buf, cap, &pos, '%');
            emit_ch(buf, cap, &pos, spec);
        }
    }

    if (buf != NULL && cap > 0u) {
        size_t term = pos < cap ? pos : (cap - 1u);
        buf[term] = '\0';
    }
    return (int)pos;
}

int snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

int vsprintf(char *buf, const char *fmt, va_list ap) {
    return vsnprintf(buf, (size_t)0x10000000u, fmt, ap);
}

int sprintf(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, (size_t)0x10000000u, fmt, ap);
    va_end(ap);
    return n;
}

int vfprintf(FILE *stream, const char *fmt, va_list ap) {
    char tmp[2048];
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    if (n <= 0) return n;
    size_t out_len = (size_t)n < sizeof(tmp) ? (size_t)n : (sizeof(tmp) - 1u);
    fwrite(tmp, 1u, out_len, stream);
    return n;
}

int fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(stream, fmt, ap);
    va_end(ap);
    return n;
}

int vprintf(const char *fmt, va_list ap) {
    return vfprintf(stdout, fmt, ap);
}

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return n;
}

int vsscanf(const char *str, const char *fmt, va_list ap) {
    if (str == NULL || fmt == NULL) return -1;
    const char *s = str;
    int matched = 0;

    for (const char *f = fmt; *f != '\0'; ++f) {
        if (isspace((unsigned char)*f)) {
            while (isspace((unsigned char)*s)) s++;
            continue;
        }
        if (*f != '%') {
            if (*s != *f) break;
            s++;
            continue;
        }
        f++;
        if (*f == '%') {
            if (*s != '%') break;
            s++;
            continue;
        }
        int suppress = 0;
        if (*f == '*') { suppress = 1; f++; }
        int width = 0;
        while (*f >= '0' && *f <= '9') {
            width = width * 10 + (*f - '0');
            f++;
        }
        int len_mod = 0;
        if (*f == 'l') {
            len_mod = 1; f++;
            if (*f == 'l') { len_mod = 2; f++; }
        } else if (*f == 'h') {
            len_mod = -1; f++;
            if (*f == 'h') { len_mod = -2; f++; }
        }
        char spec = *f;
        if (spec == '\0') break;

        if (spec == 'n') {
            if (!suppress) {
                int *np = va_arg(ap, int *);
                if (np) *np = (int)(s - str);
            }
            continue;
        }
        if (spec != 'c') {
            while (isspace((unsigned char)*s)) s++;
            if (*s == '\0') return matched == 0 ? -1 : matched;
        }
        if (spec == 'c') {
            int cnt = width > 0 ? width : 1;
            char *dst = suppress ? NULL : va_arg(ap, char *);
            for (int k = 0; k < cnt; ++k) {
                if (*s == '\0') return matched == 0 ? -1 : matched;
                if (dst) dst[k] = *s;
                s++;
            }
            if (!suppress) matched++;
        } else if (spec == 's') {
            char *dst = suppress ? NULL : va_arg(ap, char *);
            int cnt = 0;
            while (*s != '\0' && !isspace((unsigned char)*s) && (width == 0 || cnt < width)) {
                if (dst) dst[cnt] = *s;
                s++;
                cnt++;
            }
            if (cnt == 0) break;
            if (dst) dst[cnt] = '\0';
            if (!suppress) matched++;
        } else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') {
            char tok[64];
            int lim = (width > 0 && width < 63) ? width : 63;
            int k = 0;
            while (k < lim && s[k] != '\0' && !isspace((unsigned char)s[k])) {
                tok[k] = s[k];
                k++;
            }
            tok[k] = '\0';
            int base = (spec == 'd' || spec == 'u') ? 10 : (spec == 'x' || spec == 'X') ? 16 : (spec == 'o') ? 8 : 0;
            char *end = NULL;
            if (spec == 'd' || spec == 'i') {
                long long v = strtoll(tok, &end, base);
                if (end == tok) break;
                s += (end - tok);
                if (!suppress) {
                    if (len_mod >= 2) *va_arg(ap, long long *) = v;
                    else if (len_mod == 1) *va_arg(ap, long *) = (long)v;
                    else if (len_mod == -1) *va_arg(ap, short *) = (short)v;
                    else if (len_mod == -2) *va_arg(ap, signed char *) = (signed char)v;
                    else *va_arg(ap, int *) = (int)v;
                    matched++;
                }
            } else {
                unsigned long long v = strtoull(tok, &end, base);
                if (end == tok) break;
                s += (end - tok);
                if (!suppress) {
                    if (len_mod >= 2) *va_arg(ap, unsigned long long *) = v;
                    else if (len_mod == 1) *va_arg(ap, unsigned long *) = (unsigned long)v;
                    else if (len_mod == -1) *va_arg(ap, unsigned short *) = (unsigned short)v;
                    else if (len_mod == -2) *va_arg(ap, unsigned char *) = (unsigned char)v;
                    else *va_arg(ap, unsigned int *) = (unsigned int)v;
                    matched++;
                }
            }
        } else if (spec == 'f' || spec == 'e' || spec == 'g' || spec == 'E' || spec == 'G') {
            char tok[64];
            int lim = (width > 0 && width < 63) ? width : 63;
            int k = 0;
            while (k < lim && s[k] != '\0' && !isspace((unsigned char)s[k])) {
                tok[k] = s[k];
                k++;
            }
            tok[k] = '\0';
            char *end = NULL;
            double v = strtod(tok, &end);
            if (end == tok) break;
            s += (end - tok);
            if (!suppress) {
                if (len_mod >= 1) *va_arg(ap, double *) = v;
                else *va_arg(ap, float *) = (float)v;
                matched++;
            }
        } else {
            break;
        }
    }
    return matched;
}

int sscanf(const char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsscanf(str, fmt, ap);
    va_end(ap);
    return n;
}

int fcntl(int fd, int cmd, ...) {
    (void)fd;
    (void)cmd;
    return 0;
}
