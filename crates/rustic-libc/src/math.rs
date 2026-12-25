// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]` IEEE-754 `<math.h>` implementation for
//! RusticOS Ring-3 C11 programs (Lua 5.4, SQLite 3, QuickJS).
#![forbid(unsafe_code)]

use core::f64::consts::{FRAC_1_SQRT_2, FRAC_PI_2, FRAC_PI_4, FRAC_PI_6, LN_2, LN_10, LOG2_E, PI};

use crate::c_int;

pub fn fabs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & 0x7fff_ffff_ffff_ffff)
}

pub fn fabsf(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7fff_ffff)
}

pub fn copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & 0x7fff_ffff_ffff_ffff) | (y.to_bits() & 0x8000_0000_0000_0000))
}

pub fn copysignf(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & 0x7fff_ffff) | (y.to_bits() & 0x8000_0000))
}

pub fn trunc(x: f64) -> f64 {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    if exp >= 52 {
        return x;
    }
    if exp < 0 {
        return f64::from_bits(bits & (1u64 << 63));
    }
    let mask = !((1u64 << (52 - exp)) - 1);
    f64::from_bits(bits & mask)
}

pub fn truncf(x: f32) -> f32 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i32 - 127;
    if exp >= 23 {
        return x;
    }
    if exp < 0 {
        return f32::from_bits(bits & 0x8000_0000);
    }
    let mask = !((1u32 << (23 - exp)) - 1);
    f32::from_bits(bits & mask)
}

pub fn floor(x: f64) -> f64 {
    let t = trunc(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x < 0.0 { t - 1.0 } else { t }
}

pub fn floorf(x: f32) -> f32 {
    let t = truncf(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x < 0.0 { t - 1.0 } else { t }
}

pub fn ceil(x: f64) -> f64 {
    let t = trunc(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x > 0.0 { t + 1.0 } else { t }
}

pub fn ceilf(x: f32) -> f32 {
    let t = truncf(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x > 0.0 { t + 1.0 } else { t }
}

pub fn round(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc(x);
    let frac = fabs(x - t);
    if frac >= 0.5 {
        if x < 0.0 { t - 1.0 } else { t + 1.0 }
    } else {
        t
    }
}

pub fn roundf(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = truncf(x);
    let frac = fabsf(x - t);
    if frac >= 0.5 {
        if x < 0.0 { t - 1.0 } else { t + 1.0 }
    } else {
        t
    }
}

pub fn rint(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc(x);
    let frac = fabs(x - t);
    if frac < 0.5 || (frac == 0.5 && fabs(t) % 2.0 == 0.0) {
        t
    } else if x.is_sign_negative() {
        t - 1.0
    } else {
        t + 1.0
    }
}

pub fn ldexp(mut x: f64, mut exp: c_int) -> f64 {
    if x == 0.0 || x.is_nan() || x.is_infinite() || exp == 0 {
        return x;
    }
    while exp > 1023 {
        x *= f64::from_bits(2046u64 << 52);
        exp -= 1023;
        if x.is_infinite() {
            return x;
        }
    }
    while exp < -1022 {
        x *= f64::from_bits(1u64 << 52);
        exp += 1022;
        if x == 0.0 {
            return x;
        }
    }
    x * f64::from_bits(((exp + 1023) as u64) << 52)
}

pub fn frexp_split(x: f64) -> (f64, c_int) {
    if x == 0.0 || x.is_nan() || x.is_infinite() {
        return (x, 0);
    }
    let mut val = x;
    let mut adjust = 0i32;
    if ((val.to_bits() >> 52) & 0x7ff) == 0 {
        val *= f64::from_bits((1023u64 + 54) << 52);
        adjust = -54;
    }
    let bits = val.to_bits();
    let exp = (((bits >> 52) & 0x7ff) as i32) - 1022 + adjust;
    let mant = f64::from_bits((bits & 0x800f_ffff_ffff_ffff) | (1022u64 << 52));
    (mant, exp)
}

pub fn sqrt(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 {
        return x;
    }
    if x < 0.0 {
        return f64::NAN;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let mut val = x;
    let mut exp_adjust = 0i32;
    if ((val.to_bits() >> 52) & 0x7ff) == 0 {
        val *= f64::from_bits((1023u64 + 54) << 52);
        exp_adjust = -54;
    }
    let bits = val.to_bits();
    let mut exp = (((bits >> 52) & 0x7ff) as i32) - 1023 + exp_adjust;
    let mant_bits = if (exp & 1) != 0 {
        exp -= 1;
        (bits & ((1u64 << 52) - 1)) | (1024u64 << 52)
    } else {
        (bits & ((1u64 << 52) - 1)) | (1023u64 << 52)
    };
    let m = f64::from_bits(mant_bits);
    let mut y = 0.5 * (m + 1.0);
    for _ in 0..8 {
        y = 0.5 * (y + m / y);
    }
    ldexp(y, exp / 2)
}

pub fn sqrtf(x: f32) -> f32 {
    if x.is_nan() || x < 0.0 {
        return f32::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    sqrt(f64::from(x)) as f32
}

pub fn fmod(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return f64::NAN;
    }
    if y.is_infinite() || x == 0.0 {
        return x;
    }
    let ay = fabs(y);
    let mut ax = fabs(x);
    if ax < ay {
        return x;
    }
    // Exact binary long-division remainder for IEEE-754 doubles.
    let (mx, mut ex) = frexp_split(ax);
    let (my, ey) = frexp_split(ay);
    let _ = (mx, my);
    while ax >= ay && ex >= ey {
        let mut s = ldexp(ay, ex - ey);
        if s > ax {
            s = ldexp(ay, ex - ey - 1);
        }
        if s < ay {
            s = ay;
        }
        ax -= s;
        if ax == 0.0 {
            break;
        }
        (_, ex) = frexp_split(ax);
    }
    copysign(ax, x)
}

pub fn fmodf(x: f32, y: f32) -> f32 {
    fmod(f64::from(x), f64::from(y)) as f32
}

pub fn exp(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x > 709.782_712_893_384 {
        return f64::INFINITY;
    }
    if x < -745.133_219_101_941_2 {
        return 0.0;
    }
    let k = round(x * LOG2_E) as i32;
    let r = x - f64::from(k) * LN_2;
    // Degree-11 Taylor polynomial on |r| <= ln(2)/2 ~= 0.3466 (error < 1e-16).
    let mut term = 1.0;
    let mut sum = 1.0;
    for i in 1..=13 {
        term *= r / f64::from(i);
        sum += term;
    }
    ldexp(sum, k)
}

pub fn log(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let (mut m, mut e) = frexp_split(x);
    // Keep m in [sqrt(0.5), sqrt(2)] so |u| = |(m-1)/(m+1)| <= 0.1716.
    if m < FRAC_1_SQRT_2 {
        m *= 2.0;
        e -= 1;
    }
    let u = (m - 1.0) / (m + 1.0);
    let u2 = u * u;
    let mut pow_u = u;
    let mut sum = 0.0;
    for k in 0..12 {
        sum += pow_u / f64::from(2 * k + 1);
        pow_u *= u2;
    }
    2.0 * sum + f64::from(e) * LN_2
}

pub fn log2(x: f64) -> f64 {
    log(x) * LOG2_E
}

pub fn log10(x: f64) -> f64 {
    log(x) / LN_10
}

pub fn pow(x: f64, y: f64) -> f64 {
    if y == 0.0 || x == 1.0 {
        return 1.0;
    }
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if x == -1.0 && y.is_infinite() {
        return 1.0;
    }
    if x == 0.0 {
        if y < 0.0 {
            return f64::INFINITY;
        }
        return 0.0;
    }
    if y == trunc(y) && fabs(y) <= 1_000_000.0 {
        let mut n = y as i64;
        let neg = n < 0;
        if neg {
            n = -n;
        }
        let mut base = x;
        let mut acc = 1.0;
        while n > 0 {
            if (n & 1) != 0 {
                acc *= base;
            }
            base *= base;
            n >>= 1;
        }
        return if neg { 1.0 / acc } else { acc };
    }
    if x < 0.0 {
        if y == trunc(y) {
            let odd = fmod(fabs(y), 2.0) == 1.0;
            let mag = exp(y * log(fabs(x)));
            return if odd { -mag } else { mag };
        }
        return f64::NAN;
    }
    exp(y * log(x))
}

fn sin_cos_reduced(r: f64) -> (f64, f64) {
    // High-accuracy Taylor on |r| <= pi/4.
    let r2 = r * r;
    let mut s_term = r;
    let mut s_sum = r;
    for k in 1..=8 {
        s_term *= -r2 / f64::from((2 * k) * (2 * k + 1));
        s_sum += s_term;
    }
    let mut c_term = 1.0;
    let mut c_sum = 1.0;
    for k in 1..=8 {
        c_term *= -r2 / f64::from((2 * k - 1) * (2 * k));
        c_sum += c_term;
    }
    (s_sum, c_sum)
}

fn sin_cos_full(x: f64) -> (f64, f64) {
    if x.is_nan() || x.is_infinite() {
        return (f64::NAN, f64::NAN);
    }
    let q = round(x / FRAC_PI_2);
    let r = x - q * FRAC_PI_2;
    let (s, c) = sin_cos_reduced(r);
    let qi = (fmod(q, 4.0) as i32).rem_euclid(4);
    match qi {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

pub fn sin(x: f64) -> f64 {
    sin_cos_full(x).0
}

pub fn cos(x: f64) -> f64 {
    sin_cos_full(x).1
}

pub fn tan(x: f64) -> f64 {
    let (s, c) = sin_cos_full(x);
    s / c
}

pub fn atan(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x.is_infinite() {
        return copysign(FRAC_PI_2, x);
    }
    let neg = x < 0.0;
    let mut a = fabs(x);
    let mut inv = false;
    if a > 1.0 {
        a = 1.0 / a;
        inv = true;
    }
    // Reduce further to [0, tan(pi/12)] using atan(a) = pi/6 + atan((a*sqrt(3)-1)/(a+sqrt(3)))
    const SQRT3: f64 = 1.732_050_807_568_877_2;
    let shifted = a > 0.267_949_192_431_122_7;
    if shifted {
        a = (a * SQRT3 - 1.0) / (a + SQRT3);
    }
    let a2 = a * a;
    let mut term = a;
    let mut sum = a;
    for k in 1..=14 {
        term *= -a2;
        sum += term / f64::from(2 * k + 1);
    }
    if shifted {
        sum += FRAC_PI_6;
    }
    if inv {
        sum = FRAC_PI_2 - sum;
    }
    if neg { -sum } else { sum }
}

pub fn atan2(y: f64, x: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if x > 0.0 {
        atan(y / x)
    } else if x < 0.0 {
        if y >= 0.0 {
            atan(y / x) + PI
        } else {
            atan(y / x) - PI
        }
    } else if y > 0.0 {
        FRAC_PI_2
    } else if y < 0.0 {
        -FRAC_PI_2
    } else if x.is_sign_negative() {
        copysign(PI, y)
    } else {
        copysign(0.0, y)
    }
}

pub fn asin(x: f64) -> f64 {
    if x.is_nan() || fabs(x) > 1.0 {
        return f64::NAN;
    }
    if x == 1.0 {
        return FRAC_PI_2;
    }
    if x == -1.0 {
        return -FRAC_PI_2;
    }
    atan(x / sqrt(1.0 - x * x))
}

pub fn acos(x: f64) -> f64 {
    if x.is_nan() || fabs(x) > 1.0 {
        return f64::NAN;
    }
    FRAC_PI_2 - asin(x)
}

pub fn sinh(x: f64) -> f64 {
    0.5 * (exp(x) - exp(-x))
}

pub fn cosh(x: f64) -> f64 {
    0.5 * (exp(x) + exp(-x))
}

pub fn tanh(x: f64) -> f64 {
    if x > 20.0 {
        1.0
    } else if x < -20.0 {
        -1.0
    } else {
        let e2 = exp(2.0 * x);
        (e2 - 1.0) / (e2 + 1.0)
    }
}

pub fn hypot(x: f64, y: f64) -> f64 {
    let ax = fabs(x);
    let ay = fabs(y);
    let (hi, lo) = if ax >= ay { (ax, ay) } else { (ay, ax) };
    if hi == 0.0 {
        return 0.0;
    }
    let r = lo / hi;
    hi * sqrt(1.0 + r * r)
}

pub fn log1p(x: f64) -> f64 {
    if fabs(x) < 1e-4 {
        x - 0.5 * x * x + (x * x * x) / 3.0
    } else {
        log(1.0 + x)
    }
}

pub fn expm1(x: f64) -> f64 {
    if fabs(x) < 1e-4 {
        x + 0.5 * x * x + (x * x * x) / 6.0
    } else {
        exp(x) - 1.0
    }
}

pub fn cbrt(x: f64) -> f64 {
    if x == 0.0 || x.is_nan() || x.is_infinite() {
        return x;
    }
    let neg = x < 0.0;
    let a = fabs(x);
    let mut y = exp(log(a) / 3.0);
    for _ in 0..3 {
        y = (2.0 * y + a / (y * y)) / 3.0;
    }
    if neg { -y } else { y }
}

pub const fn angle_quarter_pi() -> f64 {
    FRAC_PI_4
}

pub fn modf_split(x: f64) -> (f64, f64) {
    if x.is_nan() {
        return (f64::NAN, f64::NAN);
    }
    if x.is_infinite() {
        return (copysign(0.0, x), x);
    }
    let i = trunc(x);
    let frac = if x == i { copysign(0.0, x) } else { x - i };
    (frac, i)
}

pub fn exp2(x: f64) -> f64 {
    exp(x * LN_2)
}

pub fn asinh(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let a = fabs(x);
    let r = if a > 1.0e8 {
        log(a) + LN_2
    } else if a < 1.0e-4 {
        a - (a * a * a) / 6.0
    } else {
        log(a + sqrt(a * a + 1.0))
    };
    copysign(r, x)
}

pub fn acosh(x: f64) -> f64 {
    if x.is_nan() || x < 1.0 {
        return f64::NAN;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    if x > 1.0e8 {
        log(x) + LN_2
    } else {
        log(x + sqrt((x - 1.0) * (x + 1.0)))
    }
}

pub fn atanh(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    let a = fabs(x);
    if a > 1.0 {
        return f64::NAN;
    }
    if a == 1.0 {
        return copysign(f64::INFINITY, x);
    }
    if a == 0.0 {
        return x;
    }
    let r = 0.5 * log1p((2.0 * a) / (1.0 - a));
    copysign(r, x)
}

pub fn fmax(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        y
    } else if y.is_nan() {
        x
    } else if x == 0.0 && y == 0.0 {
        if x.is_sign_positive() { x } else { y }
    } else if x >= y {
        x
    } else {
        y
    }
}

pub fn fmin(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        y
    } else if y.is_nan() {
        x
    } else if x == 0.0 && y == 0.0 {
        if x.is_sign_negative() { x } else { y }
    } else if x <= y {
        x
    } else {
        y
    }
}
