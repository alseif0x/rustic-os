// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` strict JSON table parser and renderer supporting both JSON
//! array-of-objects (`[{"k":"v"}]`) and 2D-matrix (`[["h1","h2"],["v1","v2"]]`) shapes.

use alloc::string::String;
use alloc::vec::Vec;

use super::super::{ClipboardError, MAX_CLIPBOARD_ITEM_BYTES, MAX_TABLE_COLS, MAX_TABLE_ROWS};
use super::{TableData, TableJsonFormat};

const MAX_JSON_DEPTH: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

/// Parses a JSON array-of-objects or 2D JSON matrix into a verified rectangular [`TableData`].
pub fn parse_json_table(input: &str) -> Result<TableData, ClipboardError> {
    if input.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ClipboardError::EmptyInput);
    }
    let mut parser = JsonParser::new(trimmed.as_bytes());
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ClipboardError::MalformedInput);
    }

    let JsonValue::Array(items) = root else {
        return Err(ClipboardError::AmbiguousTable);
    };
    if items.is_empty() {
        return Err(ClipboardError::AmbiguousTable);
    }

    match &items[0] {
        JsonValue::Object(_) => parse_array_of_objects(items),
        JsonValue::Array(_) => parse_matrix_2d(items),
        _ => Err(ClipboardError::AmbiguousTable),
    }
}

/// Renders [`TableData`] into deterministic compact JSON (array-of-objects or 2D matrix).
pub fn render_json_table(
    table: &TableData,
    format: TableJsonFormat,
) -> Result<String, ClipboardError> {
    let mut out = String::new();
    match format {
        TableJsonFormat::ArrayOfObjects => {
            if table.headers.is_empty() || !headers_unique(&table.headers) {
                return Err(ClipboardError::AmbiguousTable);
            }
            out.push('[');
            for (r_idx, row) in table.rows.iter().enumerate() {
                if r_idx > 0 {
                    out.push(',');
                }
                out.push('{');
                for (c_idx, (h, cell)) in table.headers.iter().zip(row.iter()).enumerate() {
                    if c_idx > 0 {
                        out.push(',');
                    }
                    push_json_string(&mut out, h);
                    out.push(':');
                    push_json_string(&mut out, cell);
                }
                out.push('}');
            }
            out.push(']');
        }
        TableJsonFormat::Matrix2D => {
            out.push('[');
            push_json_row(&mut out, &table.headers);
            for row in &table.rows {
                out.push(',');
                push_json_row(&mut out, row);
            }
            out.push(']');
        }
    }
    if out.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    Ok(out)
}

pub(super) fn headers_unique(headers: &[String]) -> bool {
    for (i, h) in headers.iter().enumerate() {
        if headers[i + 1..].iter().any(|other| other == h) {
            return false;
        }
    }
    true
}

fn parse_array_of_objects(items: Vec<JsonValue>) -> Result<TableData, ClipboardError> {
    // 1 header row + items.len() data rows must not exceed MAX_TABLE_ROWS.
    if items.len().saturating_add(1) > MAX_TABLE_ROWS {
        return Err(ClipboardError::OversizedInput);
    }
    let mut headers: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::with_capacity(items.len());

    for (idx, item) in items.into_iter().enumerate() {
        let JsonValue::Object(pairs) = item else {
            return Err(ClipboardError::AmbiguousTable);
        };
        if pairs.is_empty() {
            return Err(ClipboardError::AmbiguousTable);
        }
        if pairs.len() > MAX_TABLE_COLS {
            return Err(ClipboardError::OversizedInput);
        }

        // Reject duplicate keys within the same JSON object.
        for (i, (k, _)) in pairs.iter().enumerate() {
            if pairs[i + 1..].iter().any(|(ok, _)| ok == k) {
                return Err(ClipboardError::MalformedInput);
            }
        }

        if idx == 0 {
            let mut row = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                headers.push(k);
                row.push(json_scalar_to_cell(v)?);
            }
            rows.push(row);
        } else {
            if pairs.len() != headers.len() {
                return Err(ClipboardError::AmbiguousTable);
            }
            let mut row = Vec::with_capacity(headers.len());
            for h in &headers {
                let Some((_, val)) = pairs.iter().find(|(k, _)| k == h) else {
                    return Err(ClipboardError::AmbiguousTable);
                };
                row.push(json_scalar_to_cell(val.clone())?);
            }
            rows.push(row);
        }
    }

    TableData::new(headers, rows)
}

fn parse_matrix_2d(items: Vec<JsonValue>) -> Result<TableData, ClipboardError> {
    if items.len() > MAX_TABLE_ROWS {
        return Err(ClipboardError::OversizedInput);
    }
    let mut iter = items.into_iter();
    let Some(JsonValue::Array(first)) = iter.next() else {
        return Err(ClipboardError::AmbiguousTable);
    };
    if first.is_empty() {
        return Err(ClipboardError::AmbiguousTable);
    }
    if first.len() > MAX_TABLE_COLS {
        return Err(ClipboardError::OversizedInput);
    }
    let mut headers = Vec::with_capacity(first.len());
    for cell in first {
        headers.push(json_scalar_to_cell(cell)?);
    }

    let mut rows = Vec::new();
    for item in iter {
        let JsonValue::Array(raw_row) = item else {
            return Err(ClipboardError::AmbiguousTable);
        };
        if raw_row.len() > MAX_TABLE_COLS {
            return Err(ClipboardError::OversizedInput);
        }
        if raw_row.len() != headers.len() {
            return Err(ClipboardError::AmbiguousTable);
        }
        let mut row = Vec::with_capacity(raw_row.len());
        for cell in raw_row {
            row.push(json_scalar_to_cell(cell)?);
        }
        rows.push(row);
    }

    TableData::new(headers, rows)
}

fn json_scalar_to_cell(val: JsonValue) -> Result<String, ClipboardError> {
    match val {
        JsonValue::Null => Ok(String::new()),
        JsonValue::Bool(true) => Ok(String::from("true")),
        JsonValue::Bool(false) => Ok(String::from("false")),
        JsonValue::Number(s) | JsonValue::Str(s) => Ok(s),
        JsonValue::Array(_) | JsonValue::Object(_) => Err(ClipboardError::AmbiguousTable),
    }
}

fn push_json_row(out: &mut String, cells: &[String]) {
    out.push('[');
    for (idx, cell) in cells.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(out, cell);
    }
    out.push(']');
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0xF) as usize] as char);
                out.push(hex[(code & 0xF) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ClipboardError> {
        if depth > MAX_JSON_DEPTH {
            return Err(ClipboardError::MalformedInput);
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b't') => self.consume_lit(b"true").map(|()| JsonValue::Bool(true)),
            Some(b'f') => self.consume_lit(b"false").map(|()| JsonValue::Bool(false)),
            Some(b'n') => self.consume_lit(b"null").map(|()| JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(JsonValue::Number),
            _ => Err(ClipboardError::MalformedInput),
        }
    }

    fn consume_lit(&mut self, lit: &[u8]) -> Result<(), ClipboardError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(ClipboardError::MalformedInput)
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ClipboardError> {
        self.bump(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err(ClipboardError::MalformedInput),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ClipboardError> {
        self.bump(); // '{'
        self.skip_ws();
        let mut pairs = Vec::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ClipboardError::MalformedInput);
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(ClipboardError::MalformedInput);
            }
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(ClipboardError::MalformedInput),
            }
        }
        Ok(JsonValue::Object(pairs))
    }

    fn parse_string(&mut self) -> Result<String, ClipboardError> {
        if self.bump() != Some(b'"') {
            return Err(ClipboardError::MalformedInput);
        }
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(ClipboardError::MalformedInput);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.bump().ok_or(ClipboardError::MalformedInput)?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(ClipboardError::MalformedInput);
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(ClipboardError::MalformedInput);
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp).ok_or(ClipboardError::MalformedInput)?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(ClipboardError::MalformedInput);
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or(ClipboardError::MalformedInput)?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(ClipboardError::MalformedInput),
                }
            } else {
                let rest = core::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| ClipboardError::MalformedInput)?;
                let ch = rest.chars().next().ok_or(ClipboardError::MalformedInput)?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(ClipboardError::MalformedInput)
    }

    fn parse_hex4(&mut self) -> Result<u16, ClipboardError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or(ClipboardError::MalformedInput)?;
        let mut val: u16 = 0;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(ClipboardError::MalformedInput),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<String, ClipboardError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(ClipboardError::MalformedInput),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ClipboardError::MalformedInput);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ClipboardError::MalformedInput);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| ClipboardError::MalformedInput)?;
        Ok(String::from(s))
    }
}
