// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` + `alloc` RFC 8259 JSON parser and serializer with strict depth bounds.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::error::RBusError;

/// Maximum permitted nesting depth for JSON arrays and objects.
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum number of elements in a single JSON array or object.
pub const MAX_JSON_ITEMS: usize = 4096;
/// Maximum decoded UTF-8 byte length of a single JSON string (128 KiB).
pub const MAX_JSON_STRING_BYTES: usize = 131_072;

/// Integer-focused JSON value tree for edge MCP JSON-RPC 2.0 translation and audit formatting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Returns the string slice if this value is [`JsonValue::Str`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the signed 64-bit integer if this value is [`JsonValue::Int`].
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns a non-negative `u64` if this value is a non-negative [`JsonValue::Int`].
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    /// Returns the boolean if this value is [`JsonValue::Bool`].
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the element slice if this value is [`JsonValue::Array`].
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the key/value entry slice if this value is [`JsonValue::Object`].
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Looks up a field on a [`JsonValue::Object`], returning the last entry matching `key`.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let entries = self.as_object()?;
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Serializes this value into compact RFC 8259 JSON.
    pub fn to_json_string(&self) -> String {
        serialize_json(self)
    }
}

/// Parses a single RFC 8259 JSON value with strict nesting depth (`<= 32`) and bounds checks.
pub fn parse_json(input: &str) -> Result<JsonValue, RBusError> {
    let mut parser = JsonParser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(RBusError::ParseError);
    }
    Ok(value)
}

/// Serializes a [`JsonValue`] into compact RFC 8259 JSON.
pub fn serialize_json(value: &JsonValue) -> String {
    let mut out = String::new();
    write_json_value(&mut out, value);
    out
}

/// Appends a JSON-escaped, double-quoted string literal to `out`.
pub fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_value(out: &mut String, value: &JsonValue) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::Str(s) => write_json_str(out, s),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_value(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (idx, (key, val)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(out, key);
                out.push(':');
                write_json_value(out, val);
            }
            out.push('}');
        }
    }
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), RBusError> {
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or(RBusError::ParseError)?;
        if end > self.bytes.len() || &self.bytes[self.pos..end] != lit {
            return Err(RBusError::ParseError);
        }
        self.pos = end;
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, RBusError> {
        self.skip_ws();
        let b = self.peek().ok_or(RBusError::ParseError)?;
        match b {
            b'n' => {
                self.consume_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.consume_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.consume_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_int().map(JsonValue::Int),
            _ => Err(RBusError::ParseError),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, RBusError> {
        let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
        if next_depth > MAX_JSON_DEPTH {
            return Err(RBusError::TooLarge);
        }
        // Consume '['.
        self.pos += 1;
        self.skip_ws();

        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }

        loop {
            if items.len() >= MAX_JSON_ITEMS {
                return Err(RBusError::TooLarge);
            }
            let item = self.parse_value(next_depth)?;
            items.push(item);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => self.skip_ws(),
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(RBusError::ParseError),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, RBusError> {
        let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
        if next_depth > MAX_JSON_DEPTH {
            return Err(RBusError::TooLarge);
        }
        // Consume '{'.
        self.pos += 1;
        self.skip_ws();

        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }

        loop {
            if entries.len() >= MAX_JSON_ITEMS {
                return Err(RBusError::TooLarge);
            }
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(RBusError::ParseError);
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(RBusError::ParseError);
            }
            let value = self.parse_value(next_depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => self.skip_ws(),
                Some(b'}') => return Ok(JsonValue::Object(entries)),
                _ => return Err(RBusError::ParseError),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, RBusError> {
        if self.next_byte() != Some(b'"') {
            return Err(RBusError::ParseError);
        }
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    let chunk = &self.src[chunk_start..self.pos];
                    Self::push_bounded_str(&mut out, chunk)?;
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let chunk = &self.src[chunk_start..self.pos];
                    Self::push_bounded_str(&mut out, chunk)?;
                    self.pos += 1;
                    let esc = self.next_byte().ok_or(RBusError::ParseError)?;
                    match esc {
                        b'"' => Self::push_bounded_char(&mut out, '"')?,
                        b'\\' => Self::push_bounded_char(&mut out, '\\')?,
                        b'/' => Self::push_bounded_char(&mut out, '/')?,
                        b'b' => Self::push_bounded_char(&mut out, '\u{0008}')?,
                        b'f' => Self::push_bounded_char(&mut out, '\u{000C}')?,
                        b'n' => Self::push_bounded_char(&mut out, '\n')?,
                        b'r' => Self::push_bounded_char(&mut out, '\r')?,
                        b't' => Self::push_bounded_char(&mut out, '\t')?,
                        b'u' => {
                            let ch = self.parse_unicode_escape()?;
                            Self::push_bounded_char(&mut out, ch)?;
                        }
                        _ => return Err(RBusError::ParseError),
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => return Err(RBusError::ParseError),
                _ => {
                    self.pos += 1;
                }
            }
        }

        Err(RBusError::ParseError)
    }

    fn push_bounded_str(out: &mut String, chunk: &str) -> Result<(), RBusError> {
        if out.len().saturating_add(chunk.len()) > MAX_JSON_STRING_BYTES {
            return Err(RBusError::TooLarge);
        }
        out.push_str(chunk);
        Ok(())
    }

    fn push_bounded_char(out: &mut String, ch: char) -> Result<(), RBusError> {
        if out.len().saturating_add(ch.len_utf8()) > MAX_JSON_STRING_BYTES {
            return Err(RBusError::TooLarge);
        }
        out.push(ch);
        Ok(())
    }

    fn parse_unicode_escape(&mut self) -> Result<char, RBusError> {
        let code_unit = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code_unit) {
            // High surrogate must be followed immediately by a \uXXXX low surrogate.
            if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u') {
                return Err(RBusError::ParseError);
            }
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(RBusError::ParseError);
            }
            let combined =
                0x10000 + ((u32::from(code_unit - 0xD800)) << 10) + u32::from(low - 0xDC00);
            char::from_u32(combined).ok_or(RBusError::ParseError)
        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
            // Unpaired low surrogate.
            Err(RBusError::ParseError)
        } else {
            char::from_u32(u32::from(code_unit)).ok_or(RBusError::ParseError)
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, RBusError> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte().ok_or(RBusError::ParseError)?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(RBusError::ParseError),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_int(&mut self) -> Result<i64, RBusError> {
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        let first = self.peek().ok_or(RBusError::ParseError)?;
        if !first.is_ascii_digit() {
            return Err(RBusError::ParseError);
        }

        let start = self.pos;
        if first == b'0' {
            self.pos += 1;
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                // RFC 8259 forbids leading zeros like 01 or -01.
                return Err(RBusError::ParseError);
            }
        } else {
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }

        // Reject fractional or exponent suffixes cleanly because JsonValue holds exact i64.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(RBusError::ParseError);
        }

        let digits = &self.bytes[start..self.pos];
        let mut acc: u64 = 0;
        for &d in digits {
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(d - b'0')))
                .ok_or(RBusError::ParseError)?;
        }

        if negative {
            const ABS_I64_MIN: u64 = (i64::MAX as u64) + 1;
            if acc == ABS_I64_MIN {
                Ok(i64::MIN)
            } else if acc < ABS_I64_MIN {
                Ok(-(acc as i64))
            } else {
                Err(RBusError::ParseError)
            }
        } else {
            i64::try_from(acc).map_err(|_| RBusError::ParseError)
        }
    }
}
