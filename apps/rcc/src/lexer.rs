// SPDX-License-Identifier: Apache-2.0
//! C lexer & lightweight `#define`/`#include` fallback preprocessor for RusticOS `rcc` v2 (`M82`).

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    IntLit(i64),
    CharLit(i64),
    StrLit(Vec<u8>),
    // Keywords
    KwInt,
    KwLong,
    KwVoid,
    KwChar,
    KwConst,
    KwStruct,
    KwSizeof,
    KwReturn,
    KwIf,
    KwElse,
    KwWhile,
    KwFor,
    KwBreak,
    KwContinue,
    // Operators & punctuation
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    Arrow,
    Question,
    Colon,
    Plus,
    Minus,
    PlusPlus,
    MinusMinus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Bang,
    Eq,
    PlusEq,
    MinusEq,
    StarEq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Shl,
    Shr,
    AndAnd,
    OrOr,
    Eof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
}

pub fn tokenize(src: &str) -> Result<Vec<Token>, String> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut defines: BTreeMap<String, i64> = BTreeMap::new();
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start_line = line;
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(format!("line {start_line}: unterminated block comment"));
            }
            continue;
        }
        // Preprocessor line (#include / #define NAME INT)
        if b == b'#' {
            let dir_line = line;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            let dir = core::str::from_utf8(&bytes[start..i])
                .map_err(|_| format!("line {dir_line}: invalid utf-8 in preprocessor directive"))?
                .trim();
            if let Some(rest) = dir.strip_prefix("define ") {
                let mut parts = rest.split_whitespace();
                if let (Some(name), Some(val_str)) = (parts.next(), parts.next())
                    && let Some(v) = parse_int_str(val_str)
                {
                    defines.insert(String::from(name), v);
                }
            }
            continue;
        }
        // String literal
        if b == b'"' {
            let start_line = line;
            i += 1;
            let mut out = Vec::new();
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if c == b'\n' {
                    return Err(format!("line {start_line}: unterminated string literal"));
                }
                if c == b'\\' {
                    i += 1;
                    let esc = *bytes
                        .get(i)
                        .ok_or_else(|| format!("line {start_line}: trailing backslash"))?;
                    out.push(decode_escape(esc));
                    i += 1;
                } else {
                    out.push(c);
                    i += 1;
                }
            }
            if !closed {
                return Err(format!("line {start_line}: unterminated string literal"));
            }
            tokens.push(Token {
                kind: TokenKind::StrLit(out),
                line: start_line,
            });
            continue;
        }
        // Char literal
        if b == b'\'' {
            let start_line = line;
            i += 1;
            let ch = if bytes.get(i) == Some(&b'\\') {
                i += 1;
                let esc = *bytes
                    .get(i)
                    .ok_or_else(|| format!("line {start_line}: invalid char literal"))?;
                i += 1;
                decode_escape(esc)
            } else {
                let c = *bytes
                    .get(i)
                    .ok_or_else(|| format!("line {start_line}: invalid char literal"))?;
                i += 1;
                c
            };
            if bytes.get(i) != Some(&b'\'') {
                return Err(format!("line {start_line}: unterminated char literal"));
            }
            i += 1;
            tokens.push(Token {
                kind: TokenKind::CharLit(i64::from(ch)),
                line: start_line,
            });
            continue;
        }
        // Integer literal (decimal or 0x hex)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            while i < bytes.len() && matches!(bytes[i], b'u' | b'U' | b'l' | b'L') {
                i += 1;
            }
            let raw = core::str::from_utf8(&bytes[start..i]).unwrap_or("");
            let val = parse_int_str(raw)
                .ok_or_else(|| format!("line {line}: invalid integer literal '{raw}'"))?;
            tokens.push(Token {
                kind: TokenKind::IntLit(val),
                line,
            });
            continue;
        }
        // Identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = core::str::from_utf8(&bytes[start..i]).unwrap_or("");
            let kind = match ident {
                "int" => TokenKind::KwInt,
                "long" | "int64_t" | "uint64_t" | "size_t" => TokenKind::KwLong,
                "void" => TokenKind::KwVoid,
                "char" => TokenKind::KwChar,
                "const" => TokenKind::KwConst,
                "struct" => TokenKind::KwStruct,
                "sizeof" => TokenKind::KwSizeof,
                "return" => TokenKind::KwReturn,
                "if" => TokenKind::KwIf,
                "else" => TokenKind::KwElse,
                "while" => TokenKind::KwWhile,
                "for" => TokenKind::KwFor,
                "break" => TokenKind::KwBreak,
                "continue" => TokenKind::KwContinue,
                other => {
                    if let Some(&val) = defines.get(other) {
                        TokenKind::IntLit(val)
                    } else {
                        TokenKind::Ident(String::from(other))
                    }
                }
            };
            tokens.push(Token { kind, line });
            continue;
        }
        // Two-character operators
        let next = bytes.get(i + 1).copied();
        let two = match (b, next) {
            (b'=', Some(b'=')) => Some(TokenKind::EqEq),
            (b'!', Some(b'=')) => Some(TokenKind::BangEq),
            (b'<', Some(b'=')) => Some(TokenKind::LtEq),
            (b'>', Some(b'=')) => Some(TokenKind::GtEq),
            (b'<', Some(b'<')) => Some(TokenKind::Shl),
            (b'>', Some(b'>')) => Some(TokenKind::Shr),
            (b'&', Some(b'&')) => Some(TokenKind::AndAnd),
            (b'|', Some(b'|')) => Some(TokenKind::OrOr),
            (b'+', Some(b'=')) => Some(TokenKind::PlusEq),
            (b'-', Some(b'=')) => Some(TokenKind::MinusEq),
            (b'*', Some(b'=')) => Some(TokenKind::StarEq),
            (b'-', Some(b'>')) => Some(TokenKind::Arrow),
            (b'+', Some(b'+')) => Some(TokenKind::PlusPlus),
            (b'-', Some(b'-')) => Some(TokenKind::MinusMinus),
            _ => None,
        };
        if let Some(kind) = two {
            i += 2;
            tokens.push(Token { kind, line });
            continue;
        }
        // Single-character operators
        let one = match b {
            b'(' => TokenKind::LParen,
            b')' => TokenKind::RParen,
            b'{' => TokenKind::LBrace,
            b'}' => TokenKind::RBrace,
            b'[' => TokenKind::LBracket,
            b']' => TokenKind::RBracket,
            b',' => TokenKind::Comma,
            b';' => TokenKind::Semi,
            b'.' => TokenKind::Dot,
            b'?' => TokenKind::Question,
            b':' => TokenKind::Colon,
            b'+' => TokenKind::Plus,
            b'-' => TokenKind::Minus,
            b'*' => TokenKind::Star,
            b'/' => TokenKind::Slash,
            b'%' => TokenKind::Percent,
            b'&' => TokenKind::Amp,
            b'|' => TokenKind::Pipe,
            b'^' => TokenKind::Caret,
            b'~' => TokenKind::Tilde,
            b'!' => TokenKind::Bang,
            b'=' => TokenKind::Eq,
            b'<' => TokenKind::Lt,
            b'>' => TokenKind::Gt,
            _ => {
                return Err(format!("line {line}: unexpected character '{}'", b as char));
            }
        };
        i += 1;
        tokens.push(Token { kind: one, line });
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        line,
    });
    Ok(tokens)
}

fn decode_escape(b: u8) -> u8 {
    match b {
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'0' => 0,
        b'\\' => b'\\',
        b'"' => b'"',
        b'\'' => b'\'',
        other => other,
    }
}

fn parse_int_str(raw: &str) -> Option<i64> {
    let trimmed = raw.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else {
        trimmed.parse::<i64>().ok()
    }
}
