// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RFC 8259 JSON parser and serializer for [`crate::js::JsValue`].

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::js::{JsError, JsValue};

const MAX_JSON_DEPTH: usize = 32;

/// Parses RFC 8259 JSON text into a [`JsValue`].
pub(crate) fn parse_json(src: &str) -> Result<JsValue, JsError> {
    let mut parser = JsonParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsError::Runtime(String::from("JSON trailing characters")));
    }
    Ok(val)
}

/// Serializes a [`JsValue`] into compact RFC 8259 JSON text.
pub(crate) fn stringify_json(val: &JsValue) -> String {
    let mut out = String::new();
    write_json(val, &mut out, 0);
    out
}

fn write_json(val: &JsValue, out: &mut String, depth: usize) {
    if depth > MAX_JSON_DEPTH {
        out.push_str("null");
        return;
    }
    match val {
        JsValue::Null
        | JsValue::Undefined
        | JsValue::Function(_)
        | JsValue::NativeResolver { .. } => out.push_str("null"),
        JsValue::Bool(true) => out.push_str("true"),
        JsValue::Bool(false) => out.push_str("false"),
        JsValue::Number(n) => out.push_str(&n.to_string()),
        JsValue::Str(s) => write_json_str(s, out),
        JsValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out, depth + 1);
            }
            out.push(']');
        }
        JsValue::Object(map) => {
            out.push('{');
            let mut first = true;
            for (k, v) in map {
                if matches!(
                    v,
                    JsValue::Undefined | JsValue::Function(_) | JsValue::NativeResolver { .. }
                ) {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                write_json_str(k, out);
                out.push(':');
                write_json(v, out, depth + 1);
            }
            out.push('}');
        }
        JsValue::Document
        | JsValue::Element(_)
        | JsValue::ClassList(_)
        | JsValue::Dataset(_)
        | JsValue::Json
        | JsValue::LocalStorage
        | JsValue::PromiseCtor
        | JsValue::ObjectCtor
        | JsValue::ArrayCtor
        | JsValue::MapCtor
        | JsValue::SetCtor
        | JsValue::Map(_)
        | JsValue::Set(_)
        | JsValue::Promise { .. }
        | JsValue::Response { .. } => out.push_str("{}"),
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsValue, JsError> {
        self.skip_ws();
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(JsError::Runtime(String::from(
                "JSON nesting limit exceeded",
            )));
        }
        let res = match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsValue::Str),
            Some(b't') => self.expect_lit(b"true", JsValue::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsValue::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(JsError::Runtime(String::from("JSON syntax error"))),
        };
        self.depth -= 1;
        res
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsValue) -> Result<JsValue, JsError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsError::Runtime(String::from("JSON invalid literal")))
        }
    }

    fn parse_object(&mut self) -> Result<JsValue, JsError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsError::Runtime(String::from("JSON expected object key")));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsError::Runtime(String::from("JSON expected ':'")));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsValue::Object(map));
                }
                _ => return Err(JsError::Runtime(String::from("JSON expected ',' or '}'"))),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsValue, JsError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsValue::Array(items));
                }
                _ => return Err(JsError::Runtime(String::from("JSON expected ',' or ']'"))),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(JsError::Runtime(String::from("JSON unterminated escape")));
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(JsError::Runtime(String::from("JSON short \\u escape")));
                        }
                        let hex = &self.src[self.pos..self.pos + 4];
                        self.pos += 4;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|_| JsError::Runtime(String::from("JSON invalid \\u hex")))?;
                        let ch = char::from_u32(cp)
                            .ok_or_else(|| JsError::Runtime(String::from("JSON invalid scalar")))?;
                        out.push(ch);
                    }
                    _ => return Err(JsError::Runtime(String::from("JSON invalid escape"))),
                }
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| JsError::Runtime(String::from("JSON UTF-8 error")))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsError::Runtime(String::from("JSON unterminated string")))
    }

    fn parse_number(&mut self) -> Result<JsValue, JsError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == int_start {
            return Err(JsError::Runtime(String::from("JSON invalid number")));
        }
        let int_end = self.pos;
        // Skip optional fraction and exponent cleanly into integer JS Number.
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let val = self.src[start..int_end]
            .parse::<i64>()
            .map_err(|_| JsError::Runtime(String::from("JSON integer overflow")))?;
        Ok(JsValue::Number(val))
    }
}
