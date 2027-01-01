// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` syntax highlighter for RusticOS Editor v2.
//!
//! Supports Rust (`.rs`), C11 (`.c`/`.h`), JSON (`.json`), HTML (`.html`/`.htm`),
//! and Markdown (`.md`) with contiguous, UTF-8-safe token spans and high-contrast
//! dark/light IDE palettes.

use alloc::vec::Vec;
use rustic_sdk::ui_kit::ThemePack;

/// Supported programming and markup languages detected from file extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    Rust,
    C,
    Json,
    Html,
    Markdown,
    Plain,
}

impl Language {
    pub fn from_path(path: &str) -> Self {
        let ext = path
            .rsplit('/')
            .next()
            .and_then(|name| name.rsplit_once('.'))
            .map(|(_, e)| e)
            .unwrap_or("");
        if ext.eq_ignore_ascii_case("rs") {
            Self::Rust
        } else if ext.eq_ignore_ascii_case("c") || ext.eq_ignore_ascii_case("h") {
            Self::C
        } else if ext.eq_ignore_ascii_case("json") {
            Self::Json
        } else if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
            Self::Html
        } else if ext.eq_ignore_ascii_case("md") {
            Self::Markdown
        } else {
            Self::Plain
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::C => "C11",
            Self::Json => "JSON",
            Self::Html => "HTML",
            Self::Markdown => "Markdown",
            Self::Plain => "Plain Text",
        }
    }
}

/// Syntax token category mapped to an IDE palette color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Plain,
    Keyword,
    TypeName,
    StringLit,
    Comment,
    Number,
    TagOrAttr,
    MacroOrDirective,
    Heading,
}

/// Non-empty UTF-8 byte slice range `[start..end)` on a single source line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenSpan {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

/// Maps a [`TokenKind`] to an ARGB32 color tuned for Aurora Forge Dark (`Obsidian Mist`)
/// and Light (`Alabaster Mist`) editor readability.
pub const fn token_color(kind: TokenKind, light_theme: bool) -> u64 {
    if light_theme {
        match kind {
            TokenKind::Plain => 0xFF12_1722,
            TokenKind::Keyword => 0xFF7E_22CE,
            TokenKind::TypeName => 0xFF03_69A1,
            TokenKind::StringLit => 0xFF15_803D,
            TokenKind::Comment => 0xFF64_748B,
            TokenKind::Number => 0xFFB4_5309,
            TokenKind::TagOrAttr => 0xFFBE_185D,
            TokenKind::MacroOrDirective => 0xFFC2_410C,
            TokenKind::Heading => 0xFF1D_4ED8,
        }
    } else {
        match kind {
            TokenKind::Plain => 0xFFF3_F5F8,
            TokenKind::Keyword => 0xFFC0_84FC,
            TokenKind::TypeName => 0xFF38_BDF8,
            TokenKind::StringLit => 0xFF4A_DE80,
            TokenKind::Comment => 0xFF7C_8BA3,
            TokenKind::Number => 0xFFFB_BF24,
            TokenKind::TagOrAttr => 0xFFF4_72B6,
            TokenKind::MacroOrDirective => 0xFFF2_8452,
            TokenKind::Heading => 0xFF60_A5FA,
        }
    }
}

/// Maps a [`TokenKind`] to an ARGB32 syntax color derived from the active v6 [`ThemePack`]'s
/// curated [`TerminalPalette`](rustic_sdk::ui_kit::TerminalPalette) so Obsidian, Alabaster,
/// Tokyo Night, Catppuccin Mocha, and Nord render cohesive Omarchy/Ghostty code themes.
pub const fn token_color_for_pack(kind: TokenKind, pack: ThemePack) -> u32 {
    let tp = pack.terminal_palette();
    match kind {
        TokenKind::Plain => tp.fg,
        TokenKind::Keyword => tp.ansi[5],
        TokenKind::TypeName => tp.ansi[6],
        TokenKind::StringLit => tp.ansi[2],
        TokenKind::Comment => {
            if pack.is_dark() {
                tp.ansi[8]
            } else {
                tp.ansi[7]
            }
        }
        TokenKind::Number => tp.ansi[3],
        TokenKind::TagOrAttr => tp.ansi[1],
        TokenKind::MacroOrDirective => tp.ansi[9],
        TokenKind::Heading => tp.ansi[4],
    }
}

/// Tokenizes one line of source code into contiguous UTF-8 byte spans.
pub fn tokenize_line(lang: Language, line: &str) -> Vec<TokenSpan> {
    if line.is_empty() {
        return Vec::new();
    }
    match lang {
        Language::Rust => tokenize_rust_or_c(line, true),
        Language::C => tokenize_rust_or_c(line, false),
        Language::Json => tokenize_json(line),
        Language::Html => tokenize_html(line),
        Language::Markdown => tokenize_markdown(line),
        Language::Plain => alloc::vec![TokenSpan {
            start: 0,
            end: line.len(),
            kind: TokenKind::Plain,
        }],
    }
}

fn push_span(out: &mut Vec<TokenSpan>, start: usize, end: usize, kind: TokenKind) {
    if start >= end {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.kind == kind
        && last.end == start
    {
        last.end = end;
        return;
    }
    out.push(TokenSpan { start, end, kind });
}

fn next_char_end(s: &str, pos: usize) -> usize {
    s[pos..]
        .chars()
        .next()
        .map_or(s.len(), |c| pos + c.len_utf8())
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_rust_keyword(w: &str) -> bool {
    matches!(
        w,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
    )
}

fn is_rust_type(w: &str) -> bool {
    matches!(
        w,
        "bool"
            | "char"
            | "str"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "Self"
            | "String"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
    )
}

fn is_c_keyword(w: &str) -> bool {
    matches!(
        w,
        "auto"
            | "break"
            | "case"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "else"
            | "enum"
            | "extern"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "register"
            | "restrict"
            | "return"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "volatile"
            | "while"
            | "NULL"
            | "true"
            | "false"
    )
}

fn is_c_type(w: &str) -> bool {
    matches!(
        w,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "signed"
            | "unsigned"
            | "bool"
            | "size_t"
            | "ssize_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "FILE"
    )
}

fn scan_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_number(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    if i + 1 < bytes.len() && bytes[i] == b'0' && matches!(bytes[i + 1], b'x' | b'X' | b'b' | b'B')
    {
        i += 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
        return i;
    }
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_' || bytes[i] == b'.') {
        i += 1;
    }
    // Optional Rust/C integer suffix (e.g. u64, i32, usize, ul).
    while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
        i += 1;
    }
    i
}

fn tokenize_rust_or_c(line: &str, is_rust: bool) -> Vec<TokenSpan> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    // Leading preprocessor directive (`#include`, `#define`) or Rust attribute (`#[...]`, `#![...]`).
    let first_non_ws = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    if first_non_ws < bytes.len() && bytes[first_non_ws] == b'#' {
        if first_non_ws > 0 {
            push_span(&mut out, 0, first_non_ws, TokenKind::Plain);
        }
        if !is_rust {
            // Highlight directive keyword and keep included path/string colored.
            let mut j = first_non_ws + 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b' ') {
                if bytes[j] == b' ' && j > first_non_ws + 1 {
                    break;
                }
                j += 1;
            }
            push_span(&mut out, first_non_ws, j, TokenKind::MacroOrDirective);
            i = j;
        } else if bytes
            .get(first_non_ws + 1)
            .is_some_and(|&b| b == b'[' || b == b'!')
        {
            push_span(
                &mut out,
                first_non_ws,
                bytes.len(),
                TokenKind::MacroOrDirective,
            );
            return out;
        }
    }

    while i < bytes.len() {
        let b = bytes[i];
        // Line comment `//...`
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            push_span(&mut out, i, bytes.len(), TokenKind::Comment);
            break;
        }
        // Block comment `/* ... */` on the same line
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut j = i + 2;
            while j + 1 < bytes.len() && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
                j += 1;
            }
            let end = if j + 1 < bytes.len() {
                j + 2
            } else {
                bytes.len()
            };
            push_span(&mut out, i, end, TokenKind::Comment);
            i = end;
            continue;
        }
        // Double-quoted string literal
        if b == b'"' {
            let end = scan_quoted(bytes, i, b'"');
            push_span(&mut out, i, end, TokenKind::StringLit);
            i = end;
            continue;
        }
        // Single-quoted char literal (skip Rust lifetimes like `'a` or `'static`)
        if b == b'\'' {
            let looks_like_char =
                bytes.get(i + 1) == Some(&b'\\') || bytes.get(i + 2) == Some(&b'\'');
            if looks_like_char {
                let end = scan_quoted(bytes, i, b'\'');
                push_span(&mut out, i, end, TokenKind::StringLit);
                i = end;
                continue;
            }
        }
        // Numeric literal
        if b.is_ascii_digit() {
            let end = scan_number(bytes, i);
            push_span(&mut out, i, end, TokenKind::Number);
            i = end;
            continue;
        }
        // Identifier / keyword / type / Rust macro!
        if is_ident_start(b) {
            let mut j = i + 1;
            while j < bytes.len() && is_ident_cont(bytes[j]) {
                j += 1;
            }
            let word = &line[i..j];
            if is_rust && bytes.get(j) == Some(&b'!') {
                push_span(&mut out, i, j + 1, TokenKind::MacroOrDirective);
                i = j + 1;
                continue;
            }
            let kind = if is_rust {
                if is_rust_keyword(word) {
                    TokenKind::Keyword
                } else if is_rust_type(word) {
                    TokenKind::TypeName
                } else {
                    TokenKind::Plain
                }
            } else if is_c_keyword(word) {
                TokenKind::Keyword
            } else if is_c_type(word) {
                TokenKind::TypeName
            } else {
                TokenKind::Plain
            };
            push_span(&mut out, i, j, kind);
            i = j;
            continue;
        }

        let next = next_char_end(line, i);
        push_span(&mut out, i, next, TokenKind::Plain);
        i = next;
    }
    out
}

fn tokenize_json(line: &str) -> Vec<TokenSpan> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let end = scan_quoted(bytes, i, b'"');
            let mut k = end;
            while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                k += 1;
            }
            let kind = if bytes.get(k) == Some(&b':') {
                TokenKind::TypeName
            } else {
                TokenKind::StringLit
            };
            push_span(&mut out, i, end, kind);
            i = end;
            continue;
        }
        if b.is_ascii_digit() || (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            let end = scan_number(bytes, if b == b'-' { i + 1 } else { i });
            push_span(&mut out, i, end, TokenKind::Number);
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let word = &line[i..j];
            let kind = if matches!(word, "true" | "false" | "null") {
                TokenKind::Keyword
            } else {
                TokenKind::Plain
            };
            push_span(&mut out, i, j, kind);
            i = j;
            continue;
        }
        let next = next_char_end(line, i);
        push_span(&mut out, i, next, TokenKind::Plain);
        i = next;
    }
    out
}

fn tokenize_html(line: &str) -> Vec<TokenSpan> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            // HTML comment `<!-- ... -->`
            if line[i..].starts_with("<!--") {
                let end = line[i..].find("-->").map_or(bytes.len(), |off| i + off + 3);
                push_span(&mut out, i, end, TokenKind::Comment);
                i = end;
                continue;
            }
            // Tag `<tag attr="val">`
            let tag_end = line[i..].find('>').map_or(bytes.len(), |off| i + off + 1);
            let mut j = i;
            // Highlight `<` + optional `/` + tag name
            j += 1;
            if j < tag_end && (bytes[j] == b'/' || bytes[j] == b'!') {
                j += 1;
            }
            while j < tag_end
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b'_')
            {
                j += 1;
            }
            push_span(&mut out, i, j, TokenKind::TagOrAttr);
            while j < tag_end {
                if bytes[j] == b'"' || bytes[j] == b'\'' {
                    let q = bytes[j];
                    let end = scan_quoted(bytes, j, q).min(tag_end);
                    push_span(&mut out, j, end, TokenKind::StringLit);
                    j = end;
                } else if bytes[j] == b'>' || (bytes[j] == b'/' && j + 1 == tag_end - 1) {
                    push_span(&mut out, j, j + 1, TokenKind::TagOrAttr);
                    j += 1;
                } else if bytes[j].is_ascii_alphabetic() {
                    let s = j;
                    while j < tag_end && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
                        j += 1;
                    }
                    push_span(&mut out, s, j, TokenKind::TypeName);
                } else {
                    let next = next_char_end(line, j).min(tag_end);
                    push_span(&mut out, j, next, TokenKind::Plain);
                    j = next;
                }
            }
            i = tag_end;
            continue;
        }
        let next = next_char_end(line, i);
        push_span(&mut out, i, next, TokenKind::Plain);
        i = next;
    }
    out
}

fn tokenize_markdown(line: &str) -> Vec<TokenSpan> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return alloc::vec![TokenSpan {
            start: 0,
            end: line.len(),
            kind: TokenKind::Heading,
        }];
    }
    if trimmed.starts_with('>') {
        return alloc::vec![TokenSpan {
            start: 0,
            end: line.len(),
            kind: TokenKind::Comment,
        }];
    }
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    if trimmed.starts_with("- ") || trimmed.starts_with("* ") {
        let lead = line.len() - trimmed.len();
        push_span(&mut out, 0, lead, TokenKind::Plain);
        push_span(&mut out, lead, lead + 2, TokenKind::Keyword);
        i = lead + 2;
    }
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let end = line[i + 1..]
                .find('`')
                .map_or(bytes.len(), |off| i + 1 + off + 1);
            push_span(&mut out, i, end, TokenKind::StringLit);
            i = end;
            continue;
        }
        let next = next_char_end(line, i);
        push_span(&mut out, i, next, TokenKind::Plain);
        i = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_languages_from_extensions() {
        assert_eq!(Language::from_path("/work/main.rs"), Language::Rust);
        assert_eq!(Language::from_path("/work/chip8.c"), Language::C);
        assert_eq!(Language::from_path("/work/rustic.h"), Language::C);
        assert_eq!(Language::from_path("/work/config.json"), Language::Json);
        assert_eq!(Language::from_path("/work/index.html"), Language::Html);
        assert_eq!(Language::from_path("/work/README.md"), Language::Markdown);
        assert_eq!(Language::from_path("/work/notes.txt"), Language::Plain);
    }

    #[test]
    fn highlights_rust_keywords_types_macros_strings_numbers_and_comments() {
        let line = r#"pub fn run(n: u64) -> Result<(), String> { println!("hi {}", 42); // ok }"#;
        let spans = tokenize_line(Language::Rust, line);
        assert_eq!(spans.first().unwrap().start, 0);
        assert_eq!(spans.last().unwrap().end, line.len());
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "pub" && s.kind == TokenKind::Keyword)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "fn" && s.kind == TokenKind::Keyword)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "u64" && s.kind == TokenKind::TypeName)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "Result" && s.kind == TokenKind::TypeName)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "println!"
                    && s.kind == TokenKind::MacroOrDirective)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "\"hi {}\"" && s.kind == TokenKind::StringLit)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "42" && s.kind == TokenKind::Number)
        );
        assert!(
            spans
                .iter()
                .any(|s| &line[s.start..s.end] == "// ok }" && s.kind == TokenKind::Comment)
        );
    }

    #[test]
    fn highlights_json_c_html_and_markdown_cleanly_including_utf8() {
        let json = r#"  "host": "españa.test", "port": 443, "tls": true"#;
        let jspans = tokenize_line(Language::Json, json);
        assert!(
            jspans
                .iter()
                .any(|s| &json[s.start..s.end] == "\"host\"" && s.kind == TokenKind::TypeName)
        );
        assert!(
            jspans
                .iter()
                .any(|s| &json[s.start..s.end] == "\"españa.test\""
                    && s.kind == TokenKind::StringLit)
        );
        assert!(
            jspans
                .iter()
                .any(|s| &json[s.start..s.end] == "443" && s.kind == TokenKind::Number)
        );
        assert!(
            jspans
                .iter()
                .any(|s| &json[s.start..s.end] == "true" && s.kind == TokenKind::Keyword)
        );

        let c_line = "#include \"rustic_libc.h\" // C11";
        let cspans = tokenize_line(Language::C, c_line);
        assert!(cspans.iter().any(|s| s.kind == TokenKind::MacroOrDirective));
        assert!(cspans.iter().any(|s| s.kind == TokenKind::StringLit));
        assert!(cspans.iter().any(|s| s.kind == TokenKind::Comment));

        let html = "<div class=\"hero\">Hola</div>";
        let hspans = tokenize_line(Language::Html, html);
        assert!(
            hspans
                .iter()
                .any(|s| &html[s.start..s.end] == "<div" && s.kind == TokenKind::TagOrAttr)
        );
        assert!(
            hspans
                .iter()
                .any(|s| &html[s.start..s.end] == "\"hero\"" && s.kind == TokenKind::StringLit)
        );

        let md = "- Run `cargo test` now";
        let mspans = tokenize_line(Language::Markdown, md);
        assert!(
            mspans
                .iter()
                .any(|s| &md[s.start..s.end] == "`cargo test`" && s.kind == TokenKind::StringLit)
        );
    }
}
