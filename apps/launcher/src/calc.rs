// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` inline calculator for RusticOS Launcher.
//!
//! Uses checked fixed-point `i128` decimal arithmetic (`SCALE = 10^9`) so expressions like
//! `= 1280 * 2`, `= (100 + 25) / 5`, `= 2^10`, `= 0xff + 1`, `0.1 + 0.2`, or direct arithmetic
//! (`1280*2`) evaluate deterministically with exact decimal formatting and zero float NaN/Inf or
//! panic paths.

#![forbid(unsafe_code)]

use alloc::{format, string::String};

/// Fixed-point decimal scale (`10^9`, 9 fractional digits).
const SCALE: i128 = 1_000_000_000;
const MAX_DEPTH: usize = 32;
const MAX_ABS_EXP: i128 = 64;

/// Evaluated calculator result ready to render as a top Spotlight card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalcResult {
    pub expression: String,
    pub formatted: String,
}

/// Evaluates either an `=`-prefixed expression (e.g. `= 1280 * 2`, `= 0xff`) or a direct
/// arithmetic expression containing an operator or hex/binary literal (e.g. `1280*2`, `2^10`).
pub fn eval_query(raw: &str) -> Option<CalcResult> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }

    let (expr_str, explicit) = if let Some(rest) = trimmed.strip_prefix('=') {
        (rest.trim(), true)
    } else {
        (trimmed, false)
    };
    if expr_str.is_empty() {
        return None;
    }

    let mut parser = Parser::new(expr_str);
    let val = parser.parse_expr(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return None;
    }
    if !explicit && !parser.has_direct_trigger {
        return None;
    }

    Some(CalcResult {
        expression: String::from(expr_str),
        formatted: format_scaled(val),
    })
}

/// Evaluates a standalone arithmetic expression string (without requiring an `=` prefix).
pub fn eval_expr(expr: &str) -> Option<String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    let mut parser = Parser::new(trimmed);
    let val = parser.parse_expr(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return None;
    }
    Some(format_scaled(val))
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    has_direct_trigger: bool,
}

impl<'a> Parser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            has_direct_trigger: false,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_expr(&mut self, depth: usize) -> Option<i128> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut acc = self.parse_term(depth + 1)?;
        loop {
            self.skip_ws();
            let op = match self.peek() {
                Some(b'+') => b'+',
                Some(b'-') => b'-',
                _ => break,
            };
            self.pos += 1;
            self.has_direct_trigger = true;
            let rhs = self.parse_term(depth + 1)?;
            acc = if op == b'+' {
                acc.checked_add(rhs)?
            } else {
                acc.checked_sub(rhs)?
            };
        }
        Some(acc)
    }

    fn parse_term(&mut self, depth: usize) -> Option<i128> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut acc = self.parse_unary(depth + 1)?;
        loop {
            self.skip_ws();
            let op = match self.peek() {
                Some(b'*') => b'*',
                Some(b'/') => b'/',
                Some(b'%') => b'%',
                _ => break,
            };
            self.pos += 1;
            self.has_direct_trigger = true;
            let rhs = self.parse_unary(depth + 1)?;
            acc = match op {
                b'*' => mul_scaled(acc, rhs)?,
                b'/' => div_scaled(acc, rhs)?,
                _ => mod_scaled(acc, rhs)?,
            };
        }
        Some(acc)
    }

    fn parse_unary(&mut self, depth: usize) -> Option<i128> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary(depth + 1)
            }
            Some(b'-') => {
                self.pos += 1;
                let v = self.parse_unary(depth + 1)?;
                v.checked_neg()
            }
            _ => self.parse_power(depth + 1),
        }
    }

    fn parse_power(&mut self, depth: usize) -> Option<i128> {
        if depth > MAX_DEPTH {
            return None;
        }
        let base = self.parse_primary(depth + 1)?;
        self.skip_ws();
        if self.peek() == Some(b'^') {
            self.pos += 1;
            self.has_direct_trigger = true;
            let exp = self.parse_unary(depth + 1)?;
            pow_scaled(base, exp)
        } else {
            Some(base)
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Option<i128> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        if self.peek() == Some(b'(') {
            self.pos += 1;
            let val = self.parse_expr(depth + 1)?;
            self.skip_ws();
            if self.peek() != Some(b')') {
                return None;
            }
            self.pos += 1;
            return Some(val);
        }
        self.parse_number()
    }

    fn parse_number(&mut self) -> Option<i128> {
        self.skip_ws();
        let rem = self.bytes.get(self.pos..)?;
        if rem.len() >= 2 && rem[0] == b'0' && matches!(rem[1], b'x' | b'X') {
            self.pos += 2;
            let mut val: i128 = 0;
            let mut digits = 0usize;
            while let Some(b) = self.peek() {
                if b == b'_' {
                    self.pos += 1;
                    continue;
                }
                let d = match b {
                    b'0'..=b'9' => i128::from(b - b'0'),
                    b'a'..=b'f' => i128::from(b - b'a' + 10),
                    b'A'..=b'F' => i128::from(b - b'A' + 10),
                    _ => break,
                };
                val = val.checked_mul(16)?.checked_add(d)?;
                digits += 1;
                self.pos += 1;
            }
            if digits == 0 {
                return None;
            }
            self.has_direct_trigger = true;
            return val.checked_mul(SCALE);
        }

        if rem.len() >= 2 && rem[0] == b'0' && matches!(rem[1], b'b' | b'B') {
            self.pos += 2;
            let mut val: i128 = 0;
            let mut digits = 0usize;
            while let Some(b) = self.peek() {
                if b == b'_' {
                    self.pos += 1;
                    continue;
                }
                let d = match b {
                    b'0' => 0i128,
                    b'1' => 1i128,
                    _ => break,
                };
                val = val.checked_mul(2)?.checked_add(d)?;
                digits += 1;
                self.pos += 1;
            }
            if digits == 0 {
                return None;
            }
            self.has_direct_trigger = true;
            return val.checked_mul(SCALE);
        }

        let mut int_part: i128 = 0;
        let mut int_digits = 0usize;
        while let Some(b) = self.peek() {
            if b == b'_' && int_digits > 0 {
                self.pos += 1;
                continue;
            }
            if b.is_ascii_digit() {
                int_part = int_part
                    .checked_mul(10)?
                    .checked_add(i128::from(b - b'0'))?;
                int_digits += 1;
                self.pos += 1;
            } else {
                break;
            }
        }

        let mut frac_part: i128 = 0;
        let mut frac_digits = 0usize;
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let mut place = SCALE / 10;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    if place > 0 {
                        frac_part += i128::from(b - b'0') * place;
                        place /= 10;
                    }
                    frac_digits += 1;
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        if int_digits == 0 && frac_digits == 0 {
            return None;
        }
        int_part.checked_mul(SCALE)?.checked_add(frac_part)
    }
}

fn mul_scaled(a: i128, b: i128) -> Option<i128> {
    let a_int = a / SCALE;
    let a_frac = a % SCALE;
    let b_int = b / SCALE;
    let b_frac = b % SCALE;

    let p1 = a_int.checked_mul(b_int)?.checked_mul(SCALE)?;
    let p2 = a_int.checked_mul(b_frac)?;
    let p3 = a_frac.checked_mul(b_int)?;
    let frac_prod = a_frac * b_frac; // |a_frac|, |b_frac| < 10^9 -> |prod| < 10^18
    let half = SCALE / 2;
    let p4 = if frac_prod >= 0 {
        (frac_prod + half) / SCALE
    } else {
        (frac_prod - half) / SCALE
    };
    p1.checked_add(p2)?.checked_add(p3)?.checked_add(p4)
}

fn div_scaled(a: i128, b: i128) -> Option<i128> {
    if b == 0 {
        return None;
    }
    let neg = (a < 0) ^ (b < 0);
    let ua = a.unsigned_abs();
    let ub = b.unsigned_abs();
    let q_int = ua / ub;
    let mut rem = ua % ub;

    let mut frac_acc: u128 = 0;
    for _ in 0..3 {
        rem = rem.checked_mul(1_000)?;
        let chunk = rem / ub;
        rem %= ub;
        frac_acc = frac_acc.checked_mul(1_000)?.checked_add(chunk)?;
    }
    // Round half away from zero.
    let round_up = rem >= ub.div_ceil(2);
    if round_up {
        frac_acc += 1;
    }

    let scaled_u = q_int.checked_mul(SCALE as u128)?.checked_add(frac_acc)?;
    let scaled_i = i128::try_from(scaled_u).ok()?;
    if neg {
        scaled_i.checked_neg()
    } else {
        Some(scaled_i)
    }
}

fn mod_scaled(a: i128, b: i128) -> Option<i128> {
    if b == 0 {
        return None;
    }
    a.checked_rem(b)
}

fn pow_scaled(base: i128, exp: i128) -> Option<i128> {
    if exp % SCALE != 0 {
        return None;
    }
    let n = exp / SCALE;
    if !(-MAX_ABS_EXP..=MAX_ABS_EXP).contains(&n) {
        return None;
    }
    if n == 0 {
        return Some(SCALE);
    }
    let neg_exp = n < 0;
    let mut e = n.unsigned_abs();
    let mut factor = base;
    let mut acc = SCALE;
    while e > 0 {
        if e & 1 == 1 {
            acc = mul_scaled(acc, factor)?;
        }
        e >>= 1;
        if e > 0 {
            factor = mul_scaled(factor, factor)?;
        }
    }
    if neg_exp {
        div_scaled(SCALE, acc)
    } else {
        Some(acc)
    }
}

fn format_scaled(val: i128) -> String {
    if val == 0 {
        return String::from("0");
    }
    let neg = val < 0;
    let abs = val.unsigned_abs();
    let int_part = abs / (SCALE as u128);
    let frac_part = abs % (SCALE as u128);

    if frac_part == 0 {
        if neg {
            format!("-{int_part}")
        } else {
            format!("{int_part}")
        }
    } else {
        let frac_full = format!("{frac_part:09}");
        let trimmed = frac_full.trim_end_matches('0');
        if neg {
            format!("-{int_part}.{trimmed}")
        } else {
            format!("{int_part}.{trimmed}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_prefixed_and_direct_expressions_without_panics() {
        assert_eq!(eval_query("= 1280 * 2").unwrap().formatted, "2560");
        assert_eq!(eval_query("1280*2").unwrap().formatted, "2560");
        assert_eq!(eval_query("= (100 + 25) / 5").unwrap().formatted, "25");
        assert_eq!(eval_query("(100 + 25) / 5").unwrap().formatted, "25");
        assert_eq!(eval_query("= 2^10").unwrap().formatted, "1024");
        assert_eq!(eval_query("2^10").unwrap().formatted, "1024");
        assert_eq!(eval_query("= 0xff + 1").unwrap().formatted, "256");
        assert_eq!(eval_query("0xff + 1").unwrap().formatted, "256");
        assert_eq!(eval_query("= 0b1010 + 2").unwrap().formatted, "12");
        assert_eq!(eval_query("= 10 % 3").unwrap().formatted, "1");
        assert_eq!(eval_query("= 0.1 + 0.2").unwrap().formatted, "0.3");
        assert_eq!(eval_query("= 10 / 4").unwrap().formatted, "2.5");
        assert_eq!(eval_query("= 2^-2").unwrap().formatted, "0.25");
        assert_eq!(eval_query("= -2^2").unwrap().formatted, "-4");
        assert_eq!(eval_query("= (-2)^2").unwrap().formatted, "4");
        assert_eq!(eval_query("= 1 / 3").unwrap().formatted, "0.333333333");
        assert_eq!(eval_query("= 2 / 3").unwrap().formatted, "0.666666667");
    }

    #[test]
    fn rejects_invalid_or_unsafe_inputs_and_non_math_queries() {
        assert!(eval_query("= 1 / 0").is_none());
        assert!(eval_query("= 10 % 0").is_none());
        assert!(eval_query("= 0^-1").is_none());
        assert!(eval_query("= 2^1000").is_none());
        assert!(eval_query("= (((1+2)").is_none());
        assert!(eval_query("3d").is_none());
        assert!(eval_query("c11").is_none());
        assert!(eval_query("42").is_none());
        assert!(eval_query("F-Droid").is_none());
        assert!(eval_query("https://example.com").is_none());
        assert!(eval_query("brightness 70").is_none());
        assert_eq!(eval_query("= 42").unwrap().formatted, "42");
        assert_eq!(eval_query("= 0xff").unwrap().formatted, "255");
    }
}
