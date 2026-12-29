// SPDX-License-Identifier: Apache-2.0
//! Deterministic local `#![no_std]` table and format conversions among Plain Text,
//! Markdown pipe tables, HTML `<table>`, JSON (array-of-objects & 2D matrix), and RFC 4180 CSV.

#[path = "table_json.rs"]
mod json_codec;

use alloc::string::String;
use alloc::vec::Vec;

use super::{
    ClipboardError, ClipboardRepresentation, MAX_CLIPBOARD_ITEM_BYTES, MAX_TABLE_COLS,
    MAX_TABLE_ROWS,
};

pub use json_codec::{parse_json_table, render_json_table};

/// Output shape for [`render_json_table`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableJsonFormat {
    ArrayOfObjects,
    Matrix2D,
}

/// Verified rectangular table intermediate representation.
///
/// Guarantees:
/// - `1 <= headers.len() <= MAX_TABLE_COLS`
/// - `1 + rows.len() <= MAX_TABLE_ROWS`
/// - Every row in `rows` has `row.len() == headers.len()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableData {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl TableData {
    /// Validates shape and bounds before constructing [`TableData`].
    pub fn new(headers: Vec<String>, rows: Vec<Vec<String>>) -> Result<Self, ClipboardError> {
        let cols = headers.len();
        if cols == 0 {
            return Err(ClipboardError::MalformedInput);
        }
        if cols > MAX_TABLE_COLS {
            return Err(ClipboardError::OversizedInput);
        }
        if rows.len().saturating_add(1) > MAX_TABLE_ROWS {
            return Err(ClipboardError::OversizedInput);
        }
        for row in &rows {
            if row.len() > MAX_TABLE_COLS {
                return Err(ClipboardError::OversizedInput);
            }
            if row.len() != cols {
                return Err(ClipboardError::AmbiguousTable);
            }
        }
        Ok(Self { headers, rows })
    }

    /// Returns column count (`>= 1`).
    pub fn col_count(&self) -> usize {
        self.headers.len()
    }

    /// Returns total row count including the header row (`>= 1`).
    pub fn total_row_count(&self) -> usize {
        self.rows.len() + 1
    }
}

/// Converts a bounded payload deterministically from `from` representation to `to` representation.
///
/// Fails visibly with:
/// - [`ClipboardError::OversizedInput`] when input or output exceeds [`MAX_CLIPBOARD_ITEM_BYTES`]
///   or table dimensions exceed [`MAX_TABLE_ROWS`] x [`MAX_TABLE_COLS`].
/// - [`ClipboardError::AmbiguousTable`] when rows are ragged, HTML cells use `colspan`/`rowspan`,
///   JSON objects have inconsistent keys or nested structures, or plain text has no consistent grid.
/// - [`ClipboardError::MalformedInput`] on broken HTML tags, unclosed quotes, invalid JSON, or
///   missing Markdown separator rows.
/// - [`ClipboardError::UnsupportedConversion`] for [`ClipboardRepresentation::ImageRef`] without
///   a registered OCR handler.
pub fn convert_representation(
    input: &str,
    from: ClipboardRepresentation,
    to: ClipboardRepresentation,
) -> Result<String, ClipboardError> {
    if input.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    if input.is_empty() {
        return Err(ClipboardError::EmptyInput);
    }
    if from == ClipboardRepresentation::ImageRef || to == ClipboardRepresentation::ImageRef {
        if from == to {
            return Ok(String::from(input));
        }
        return Err(ClipboardError::UnsupportedConversion);
    }
    if from == to && from == ClipboardRepresentation::PlainText {
        return Ok(String::from(input));
    }

    let table = match from {
        ClipboardRepresentation::PlainText => parse_plaintext_table(input)?,
        ClipboardRepresentation::Markdown => parse_markdown_table(input)?,
        ClipboardRepresentation::HtmlTable => parse_html_table(input)?,
        ClipboardRepresentation::Json => parse_json_table(input)?,
        ClipboardRepresentation::TabularCsv => parse_csv_table(input)?,
        ClipboardRepresentation::ImageRef => return Err(ClipboardError::UnsupportedConversion),
    };

    match to {
        ClipboardRepresentation::PlainText => render_plaintext_table(&table),
        ClipboardRepresentation::Markdown => render_markdown_table(&table),
        ClipboardRepresentation::HtmlTable => render_html_table(&table),
        ClipboardRepresentation::Json => {
            let fmt = if !table.rows.is_empty() && json_codec::headers_unique(&table.headers) {
                TableJsonFormat::ArrayOfObjects
            } else {
                TableJsonFormat::Matrix2D
            };
            render_json_table(&table, fmt)
        }
        ClipboardRepresentation::TabularCsv => render_csv_table(&table),
        ClipboardRepresentation::ImageRef => Err(ClipboardError::UnsupportedConversion),
    }
}

/// Parses a Markdown pipe table (`| h1 | h2 |\n| --- | --- |\n| a \| b |  |`).
pub fn parse_markdown_table(input: &str) -> Result<TableData, ClipboardError> {
    if input.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    let raw_lines: Vec<&str> = input
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    let Some(first_non_empty) = raw_lines.iter().position(|l| !l.trim().is_empty()) else {
        return Err(ClipboardError::EmptyInput);
    };
    let last_non_empty = raw_lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .unwrap_or(first_non_empty);
    let lines = &raw_lines[first_non_empty..=last_non_empty];
    if lines.len() < 2 {
        return Err(ClipboardError::MalformedInput);
    }
    // Reject internal blank lines (ambiguous split tables or mixed prose).
    if lines.iter().any(|l| l.trim().is_empty()) {
        return Err(ClipboardError::AmbiguousTable);
    }
    // Exclude separator line from total row count check: header + (lines.len() - 2) data rows.
    if lines.len() - 1 > MAX_TABLE_ROWS {
        return Err(ClipboardError::OversizedInput);
    }

    let headers = split_markdown_row(lines[0])?;
    if headers.len() > MAX_TABLE_COLS {
        return Err(ClipboardError::OversizedInput);
    }
    let sep = split_markdown_row(lines[1])?;
    if sep.len() != headers.len() || !sep.iter().all(|cell| is_markdown_separator_cell(cell)) {
        return Err(ClipboardError::AmbiguousTable);
    }

    let mut rows = Vec::with_capacity(lines.len().saturating_sub(2));
    for line in &lines[2..] {
        let cells = split_markdown_row(line)?;
        if cells.len() > MAX_TABLE_COLS {
            return Err(ClipboardError::OversizedInput);
        }
        if cells.len() != headers.len() {
            return Err(ClipboardError::AmbiguousTable);
        }
        rows.push(cells);
    }

    TableData::new(headers, rows)
}

/// Renders [`TableData`] as a canonical Markdown pipe table escaping `\` and `|`.
pub fn render_markdown_table(table: &TableData) -> Result<String, ClipboardError> {
    let mut out = String::new();
    push_markdown_row(&mut out, &table.headers);
    out.push('\n');
    out.push('|');
    for _ in 0..table.headers.len() {
        out.push_str(" --- |");
    }
    for row in &table.rows {
        out.push('\n');
        push_markdown_row(&mut out, row);
    }
    if out.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    Ok(out)
}

/// Parses an HTML `<table>` containing `<tr>`, `<th>`, and `<td>` cells.
///
/// Decodes HTML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;`, numeric),
/// preserves empty cells and UTF-8 Unicode, and fails visibly on `colspan`/`rowspan > 1`,
/// nested `<table>`, ragged rows, or malformed tags.
pub fn parse_html_table(input: &str) -> Result<TableData, ClipboardError> {
    if input.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ClipboardError::EmptyInput);
    }

    let bytes = trimmed.as_bytes();
    let mut pos = 0usize;
    let mut in_table = false;
    let mut finished_table = false;
    let mut in_row = false;
    let mut cell_tag: Option<HtmlCellTag> = None;
    let mut cell_raw = String::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut all_rows: Vec<Vec<String>> = Vec::new();

    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            // HTML comment <!-- ... -->
            if bytes[pos..].starts_with(b"<!--") {
                let Some(end_rel) = find_bytes(&bytes[pos + 4..], b"-->") else {
                    return Err(ClipboardError::MalformedInput);
                };
                pos += 4 + end_rel + 3;
                continue;
            }
            let Some(close_rel) = bytes[pos + 1..].iter().position(|&b| b == b'>') else {
                return Err(ClipboardError::MalformedInput);
            };
            let raw_tag = core::str::from_utf8(&bytes[pos + 1..pos + 1 + close_rel])
                .map_err(|_| ClipboardError::MalformedInput)?;
            pos += close_rel + 2;

            let parsed = parse_html_tag(raw_tag)?;
            match parsed.name.as_str() {
                "table" => {
                    if !parsed.closing {
                        if in_table || finished_table {
                            return Err(ClipboardError::AmbiguousTable);
                        }
                        in_table = true;
                    } else {
                        if !in_table || in_row || cell_tag.is_some() {
                            return Err(ClipboardError::MalformedInput);
                        }
                        in_table = false;
                        finished_table = true;
                    }
                }
                "thead" | "tbody" | "tfoot" => {
                    if !in_table || in_row || cell_tag.is_some() {
                        return Err(ClipboardError::MalformedInput);
                    }
                }
                "tr" => {
                    if !in_table || cell_tag.is_some() {
                        return Err(ClipboardError::MalformedInput);
                    }
                    if !parsed.closing {
                        if in_row {
                            return Err(ClipboardError::MalformedInput);
                        }
                        in_row = true;
                        current_row.clear();
                    } else {
                        if !in_row || current_row.is_empty() {
                            return Err(ClipboardError::MalformedInput);
                        }
                        if all_rows.len() >= MAX_TABLE_ROWS {
                            return Err(ClipboardError::OversizedInput);
                        }
                        all_rows.push(core::mem::take(&mut current_row));
                        in_row = false;
                    }
                }
                "th" | "td" => {
                    if !in_table || !in_row {
                        return Err(ClipboardError::MalformedInput);
                    }
                    let this_tag = if parsed.name == "th" {
                        HtmlCellTag::Th
                    } else {
                        HtmlCellTag::Td
                    };
                    if !parsed.closing {
                        if cell_tag.is_some() {
                            return Err(ClipboardError::MalformedInput);
                        }
                        if has_merged_span_attr(parsed.attrs)? {
                            return Err(ClipboardError::AmbiguousTable);
                        }
                        if parsed.self_closing {
                            if current_row.len() >= MAX_TABLE_COLS {
                                return Err(ClipboardError::OversizedInput);
                            }
                            current_row.push(String::new());
                        } else {
                            cell_tag = Some(this_tag);
                            cell_raw.clear();
                        }
                    } else {
                        if cell_tag != Some(this_tag) {
                            return Err(ClipboardError::MalformedInput);
                        }
                        if current_row.len() >= MAX_TABLE_COLS {
                            return Err(ClipboardError::OversizedInput);
                        }
                        let decoded = decode_html_entities(cell_raw.trim());
                        current_row.push(decoded);
                        cell_raw.clear();
                        cell_tag = None;
                    }
                }
                "br" if cell_tag.is_some() => {
                    cell_raw.push(' ');
                }
                "b" | "strong" | "i" | "em" | "span" | "code" | "small" | "u"
                    if cell_tag.is_some() => {}
                _ => {
                    if cell_tag.is_some() {
                        return Err(ClipboardError::AmbiguousTable);
                    }
                    if !in_table && !finished_table {
                        return Err(ClipboardError::MalformedInput);
                    }
                }
            }
        } else {
            let next_lt = bytes[pos..]
                .iter()
                .position(|&b| b == b'<')
                .map_or(bytes.len(), |rel| pos + rel);
            let text = core::str::from_utf8(&bytes[pos..next_lt])
                .map_err(|_| ClipboardError::MalformedInput)?;
            pos = next_lt;
            if cell_tag.is_some() {
                cell_raw.push_str(text);
            } else if !text.trim().is_empty() {
                return Err(ClipboardError::MalformedInput);
            }
        }
    }

    if !finished_table || in_table || in_row || cell_tag.is_some() || all_rows.is_empty() {
        return Err(ClipboardError::MalformedInput);
    }
    let mut iter = all_rows.into_iter();
    let headers = iter.next().ok_or(ClipboardError::MalformedInput)?;
    let rows: Vec<Vec<String>> = iter.collect();
    TableData::new(headers, rows)
}

/// Renders [`TableData`] into clean, escaped HTML `<table><thead>...</thead><tbody>...</tbody></table>`.
pub fn render_html_table(table: &TableData) -> Result<String, ClipboardError> {
    let mut out = String::from("<table><thead><tr>");
    for h in &table.headers {
        out.push_str("<th>");
        push_html_escaped(&mut out, h);
        out.push_str("</th>");
    }
    out.push_str("</tr></thead><tbody>");
    for row in &table.rows {
        out.push_str("<tr>");
        for cell in row {
            out.push_str("<td>");
            push_html_escaped(&mut out, cell);
            out.push_str("</td>");
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table>");
    if out.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    Ok(out)
}

/// Parses RFC 4180 CSV into [`TableData`], preserving quoted commas, doubled quotes, and empty cells.
pub fn parse_csv_table(input: &str) -> Result<TableData, ClipboardError> {
    if input.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    if input.trim().is_empty() {
        return Err(ClipboardError::EmptyInput);
    }

    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();

    while i < chars.len() {
        // Skip trailing newline after last completed row.
        if row.is_empty()
            && ((chars[i] == '\n' && i + 1 == chars.len())
                || (chars[i] == '\r' && i + 2 == chars.len() && chars[i + 1] == '\n'))
        {
            break;
        }
        let field = if chars[i] == '"' {
            i += 1;
            let mut buf = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '"' {
                    if i + 1 < chars.len() && chars[i + 1] == '"' {
                        buf.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            if !closed {
                return Err(ClipboardError::MalformedInput);
            }
            if i < chars.len() && !matches!(chars[i], ',' | '\n' | '\r') {
                return Err(ClipboardError::MalformedInput);
            }
            buf
        } else {
            let mut buf = String::new();
            while i < chars.len() && !matches!(chars[i], ',' | '\n' | '\r') {
                if chars[i] == '"' {
                    return Err(ClipboardError::MalformedInput);
                }
                buf.push(chars[i]);
                i += 1;
            }
            buf
        };

        if row.len() >= MAX_TABLE_COLS {
            return Err(ClipboardError::OversizedInput);
        }
        row.push(field);

        if i >= chars.len() {
            if rows.len() >= MAX_TABLE_ROWS {
                return Err(ClipboardError::OversizedInput);
            }
            rows.push(core::mem::take(&mut row));
            break;
        }
        match chars[i] {
            ',' => {
                i += 1;
                if i == chars.len() {
                    if row.len() >= MAX_TABLE_COLS {
                        return Err(ClipboardError::OversizedInput);
                    }
                    row.push(String::new());
                    if rows.len() >= MAX_TABLE_ROWS {
                        return Err(ClipboardError::OversizedInput);
                    }
                    rows.push(core::mem::take(&mut row));
                }
            }
            '\r' => {
                i += 1;
                if i < chars.len() && chars[i] == '\n' {
                    i += 1;
                }
                if rows.len() >= MAX_TABLE_ROWS {
                    return Err(ClipboardError::OversizedInput);
                }
                rows.push(core::mem::take(&mut row));
            }
            '\n' => {
                i += 1;
                if rows.len() >= MAX_TABLE_ROWS {
                    return Err(ClipboardError::OversizedInput);
                }
                rows.push(core::mem::take(&mut row));
            }
            _ => return Err(ClipboardError::MalformedInput),
        }
    }

    if rows.is_empty() {
        return Err(ClipboardError::EmptyInput);
    }
    let mut iter = rows.into_iter();
    let headers = iter.next().ok_or(ClipboardError::EmptyInput)?;
    let data_rows: Vec<Vec<String>> = iter.collect();
    TableData::new(headers, data_rows)
}

/// Renders [`TableData`] as RFC 4180 CSV, quoting cells with commas, quotes, newlines, or edge spaces.
pub fn render_csv_table(table: &TableData) -> Result<String, ClipboardError> {
    let mut out = String::new();
    push_csv_row(&mut out, &table.headers);
    for row in &table.rows {
        out.push('\n');
        push_csv_row(&mut out, row);
    }
    if out.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    Ok(out)
}

/// Parses unambiguous plain-text tables (TSV or Markdown pipe table); rejects prose or ragged rows.
pub fn parse_plaintext_table(input: &str) -> Result<TableData, ClipboardError> {
    if input.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    let raw_lines: Vec<&str> = input
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    let Some(first) = raw_lines.iter().position(|l| !l.trim().is_empty()) else {
        return Err(ClipboardError::EmptyInput);
    };
    let last = raw_lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .unwrap_or(first);
    let lines = &raw_lines[first..=last];

    // If it looks like a Markdown pipe table, parse via the strict Markdown parser.
    if lines.len() >= 2 && lines[0].contains('|') && lines[1].contains('-') {
        return parse_markdown_table(input);
    }

    // Otherwise require strict tab-separated grid (every line has consistent column count >= 2).
    if lines.iter().any(|l| l.trim().is_empty()) {
        return Err(ClipboardError::AmbiguousTable);
    }
    if lines.len() > MAX_TABLE_ROWS {
        return Err(ClipboardError::OversizedInput);
    }
    let first_cols: Vec<String> = lines[0].split('\t').map(String::from).collect();
    if first_cols.len() < 2 {
        return Err(ClipboardError::AmbiguousTable);
    }
    if first_cols.len() > MAX_TABLE_COLS {
        return Err(ClipboardError::OversizedInput);
    }
    let mut rows = Vec::with_capacity(lines.len().saturating_sub(1));
    for line in &lines[1..] {
        let cols: Vec<String> = line.split('\t').map(String::from).collect();
        if cols.len() > MAX_TABLE_COLS {
            return Err(ClipboardError::OversizedInput);
        }
        if cols.len() != first_cols.len() {
            return Err(ClipboardError::AmbiguousTable);
        }
        rows.push(cols);
    }
    TableData::new(first_cols, rows)
}

/// Renders [`TableData`] as deterministic tab-separated plain text (TSV).
pub fn render_plaintext_table(table: &TableData) -> Result<String, ClipboardError> {
    let mut out = String::new();
    push_tsv_row(&mut out, &table.headers);
    for row in &table.rows {
        out.push('\n');
        push_tsv_row(&mut out, row);
    }
    if out.len() > MAX_CLIPBOARD_ITEM_BYTES {
        return Err(ClipboardError::OversizedInput);
    }
    Ok(out)
}

fn push_tsv_row(out: &mut String, cells: &[String]) {
    for (idx, cell) in cells.iter().enumerate() {
        if idx > 0 {
            out.push('\t');
        }
        for ch in cell.chars() {
            if matches!(ch, '\t' | '\r' | '\n') {
                out.push(' ');
            } else {
                out.push(ch);
            }
        }
    }
}

fn push_csv_row(out: &mut String, cells: &[String]) {
    for (idx, cell) in cells.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let needs_quote = cell.contains([',', '"', '\n', '\r'])
            || cell.starts_with([' ', '\t'])
            || cell.ends_with([' ', '\t']);
        if needs_quote {
            out.push('"');
            for ch in cell.chars() {
                if ch == '"' {
                    out.push_str("\"\"");
                } else {
                    out.push(ch);
                }
            }
            out.push('"');
        } else {
            out.push_str(cell);
        }
    }
}

fn push_markdown_row(out: &mut String, cells: &[String]) {
    out.push('|');
    for cell in cells {
        out.push(' ');
        for ch in cell.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '|' => out.push_str("\\|"),
                '\r' => {}
                '\n' => out.push(' '),
                c => out.push(c),
            }
        }
        out.push_str(" |");
    }
}

fn split_markdown_row(line: &str) -> Result<Vec<String>, ClipboardError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(ClipboardError::MalformedInput);
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut pipe_positions: Vec<usize> = Vec::new();
    let mut idx = 0usize;
    while idx < chars.len() {
        if chars[idx] == '\\' && idx + 1 < chars.len() {
            idx += 2;
            continue;
        }
        if chars[idx] == '|' {
            pipe_positions.push(idx);
        }
        idx += 1;
    }
    if pipe_positions.is_empty() {
        return Err(ClipboardError::MalformedInput);
    }
    let starts_pipe = pipe_positions[0] == 0;
    let ends_pipe = *pipe_positions.last().unwrap_or(&usize::MAX) + 1 == chars.len();
    if starts_pipe != ends_pipe {
        return Err(ClipboardError::AmbiguousTable);
    }

    let slice = if starts_pipe && ends_pipe {
        if chars.len() < 2 {
            return Err(ClipboardError::MalformedInput);
        }
        &chars[1..chars.len() - 1]
    } else {
        &chars[..]
    };

    let mut cells: Vec<String> = Vec::new();
    let mut raw = String::new();
    let mut i = 0usize;
    while i < slice.len() {
        if slice[i] == '\\' && i + 1 < slice.len() {
            raw.push('\\');
            raw.push(slice[i + 1]);
            i += 2;
            continue;
        }
        if slice[i] == '|' {
            cells.push(unescape_markdown_cell(&raw));
            raw.clear();
            i += 1;
            continue;
        }
        raw.push(slice[i]);
        i += 1;
    }
    cells.push(unescape_markdown_cell(&raw));
    Ok(cells)
}

fn unescape_markdown_cell(raw: &str) -> String {
    let trimmed = raw.trim_matches(|c| c == ' ' || c == '\t');
    let mut out = String::with_capacity(trimmed.len());
    let mut iter = trimmed.chars().peekable();
    while let Some(ch) = iter.next() {
        if ch == '\\' {
            match iter.peek() {
                Some(&'|') => {
                    iter.next();
                    out.push('|');
                }
                Some(&'\\') => {
                    iter.next();
                    out.push('\\');
                }
                _ => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_markdown_separator_cell(cell: &str) -> bool {
    let s = cell.trim();
    if s.is_empty() {
        return false;
    }
    let s = s.strip_prefix(':').unwrap_or(s);
    let s = s.strip_suffix(':').unwrap_or(s);
    !s.is_empty() && s.bytes().all(|b| b == b'-')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HtmlCellTag {
    Th,
    Td,
}

struct ParsedHtmlTag<'a> {
    name: String,
    attrs: &'a str,
    closing: bool,
    self_closing: bool,
}

fn parse_html_tag(raw: &str) -> Result<ParsedHtmlTag<'_>, ClipboardError> {
    let t = raw.trim();
    if t.is_empty() {
        return Err(ClipboardError::MalformedInput);
    }
    let (closing, rest) = if let Some(after) = t.strip_prefix('/') {
        (true, after.trim())
    } else {
        (false, t)
    };
    let (self_closing, rest) = if !closing && let Some(before) = rest.strip_suffix('/') {
        (true, before.trim())
    } else {
        (false, rest)
    };
    let name_end = rest
        .bytes()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let name_raw = &rest[..name_end];
    if name_raw.is_empty() || !name_raw.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ClipboardError::MalformedInput);
    }
    let attrs = rest[name_end..].trim();
    Ok(ParsedHtmlTag {
        name: name_raw.to_ascii_lowercase(),
        attrs,
        closing,
        self_closing,
    })
}

fn has_merged_span_attr(attrs: &str) -> Result<bool, ClipboardError> {
    if attrs.is_empty() {
        return Ok(false);
    }
    let lower = attrs.to_ascii_lowercase();
    for key in ["colspan", "rowspan"] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let idx = search_from + rel;
            let left_ok = idx == 0 || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
            let after_key = &lower[idx + key.len()..];
            let trimmed = after_key.trim_start();
            if left_ok && let Some(after_eq) = trimmed.strip_prefix('=') {
                let val_start = after_eq.trim_start();
                let val = if let Some(q) = val_start.strip_prefix('"') {
                    q.split('"').next().unwrap_or("")
                } else if let Some(q) = val_start.strip_prefix('\'') {
                    q.split('\'').next().unwrap_or("")
                } else {
                    val_start.split_whitespace().next().unwrap_or("")
                };
                let parsed: u32 = val
                    .trim()
                    .parse()
                    .map_err(|_| ClipboardError::AmbiguousTable)?;
                if parsed != 1 {
                    return Ok(true);
                }
            }
            search_from = idx + key.len();
        }
    }
    Ok(false)
}

fn decode_html_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = bytes[i + 1..].iter().position(|&b| b == b';')
            && semi_rel > 0
            && semi_rel <= 12
        {
            let entity = &s[i + 1..i + 1 + semi_rel];
            if let Some(decoded) = decode_single_entity(entity) {
                out.push(decoded);
                i += semi_rel + 2;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_single_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{00A0}'),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

fn push_html_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
