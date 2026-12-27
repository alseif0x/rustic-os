// SPDX-License-Identifier: Apache-2.0
//! Human-readable approval preview formatters for binary payloads (SHA-256 + bounded hex),
//! complete structured `Value::List` / `Value::Map` arguments (eliminating `<structured>` and
//! silent `... (+N more)` blind spots), and network requests including caller-supplied HTTP headers.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use rustic_agent::{hex_encode_digest, sanitize_approval_text};
use rustic_rbus::{CallRequest, Value};

/// Maximum nesting depth when rendering structured `Value` previews.
const MAX_VALUE_PREVIEW_DEPTH: usize = 4;
/// Maximum byte length for sanitized single-line header summary inside concise ticket previews.
const MAX_PREVIEW_HEADERS_LEN: usize = 1_024;

/// Formats a non-UTF-8 binary payload with byte length, exact SHA-256 hex digest,
/// and a bounded lowercase hexadecimal byte preview so human reviewers never approve blind writes.
pub(crate) fn format_binary_preview(bytes: &[u8], max_hex_bytes: usize) -> String {
    let sha_hex = hex_encode_digest(&rustic_crypto::sha256(bytes));
    let preview_len = bytes.len().min(max_hex_bytes);
    let mut hex_str = String::with_capacity(preview_len * 2 + 3);
    for &b in &bytes[..preview_len] {
        let _ = write!(hex_str, "{b:02x}");
    }
    if bytes.len() > preview_len {
        hex_str.push_str("...");
    }
    format!("[binary {}B sha256={sha_hex} hex={hex_str}]", bytes.len())
}

fn format_quoted_string_full(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() => {
                let code = other as u32;
                if code <= 0xFF {
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    let _ = write!(out, "\\u{{{code:x}}}");
                }
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Formats any `RBus` [`Value`] completely for human approval previews and `approval.show`,
/// rendering every `Value::List` item, `Value::Map` entry, and `Value::Bytes` payload without
/// dropping trailing arguments into `... (+N more)`.
pub(crate) fn format_value_full(val: &Value, depth: usize) -> String {
    if depth >= MAX_VALUE_PREVIEW_DEPTH {
        return String::from("[...]");
    }
    match val {
        Value::Null => String::from("null"),
        Value::Bool(b) => format!("{b}"),
        Value::U64(n) => format!("{n}"),
        Value::Str(s) => format_quoted_string_full(s),
        Value::Bytes(b) => match core::str::from_utf8(b) {
            Ok(text) => format_quoted_string_full(text),
            Err(_) => format_binary_preview(b, 64),
        },
        Value::List(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let piece = format_value_full(item, depth + 1);
                out.push_str(&piece);
            }
            out.push(']');
            out
        }
        Value::Map(entries) => {
            let mut out = String::from("{");
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let clean_key = sanitize_approval_text(k, k.len());
                let piece = format_value_full(v, depth + 1);
                let _ = write!(out, "{clean_key}={piece}");
            }
            out.push('}');
            out
        }
    }
}

/// Renders the full `args` list of a `run.start` request without dropping any trailing arguments.
pub(crate) fn format_run_args_preview(val: Option<&Value>) -> String {
    match val {
        Some(list @ Value::List(_)) => format_value_full(list, 0),
        _ => String::from("[]"),
    }
}

fn sanitize_multiline_headers(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&sanitize_approval_text(trimmed, trimmed.len()));
    }
    out
}

fn format_headers_inline(raw: &str, max_len: usize) -> String {
    let mut joined = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push_str("; ");
        }
        joined.push_str(&sanitize_approval_text(trimmed, trimmed.len()));
    }
    let clean = sanitize_approval_text(&joined, max_len);
    let mut out = String::with_capacity(clean.len() + 5);
    out.push('"');
    for ch in clean.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    if joined.len() > max_len {
        out.push_str("...");
    }
    out.push('"');
    out
}

fn format_net_header_line(action: &str, req: &CallRequest) -> String {
    let host = req.arg("host").and_then(Value::as_str).unwrap_or("-");
    let port = req.arg("port").and_then(Value::as_u64).unwrap_or(443);
    let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
    let forced_ip = req
        .arg("ip")
        .or_else(|| req.arg("ip6"))
        .or_else(|| req.arg("server_ip"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let credential = req
        .arg("credential")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut out = format!("net.{action} dest={host}:{port}{path}");
    if let Some(ip) = forced_ip {
        let clean_ip = sanitize_approval_text(ip, 128);
        let _ = write!(out, " ip={clean_ip}");
    }
    if let Some(cred) = credential {
        let clean_cred = sanitize_approval_text(cred, 128);
        let _ = write!(out, " credential={clean_cred}");
    }
    out
}

/// Formats a concise `net.*` approval preview including destination, optional forced IP,
/// optional credential name (never the secret value), caller-supplied HTTP headers, and body size.
pub(crate) fn format_net_approval_preview(action: &str, req: &CallRequest) -> String {
    let mut out = format_net_header_line(action, req);
    if let Some(headers) = req
        .arg("headers")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let inline = format_headers_inline(headers, MAX_PREVIEW_HEADERS_LEN);
        let _ = write!(out, " headers={inline}");
    }
    let body_len = match req.arg("body").or_else(|| req.arg("message")) {
        Some(Value::Str(s)) => s.len(),
        Some(Value::Bytes(b)) => b.len(),
        _ => 0,
    };
    if body_len > 0 {
        let _ = write!(out, " body={body_len}B");
    }
    out
}

/// Formats the full inspectable `approval.show` payload for a `net.*` approval ticket so
/// destination, forced IP, credential name, ALL caller-supplied HTTP headers, and full body
/// are always visible together.
pub(crate) fn format_net_approval_full_content(action: &str, req: &CallRequest) -> String {
    let mut out = format_net_header_line(action, req);
    if let Some(headers) = req
        .arg("headers")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let clean = sanitize_multiline_headers(headers);
        if !clean.is_empty() {
            let _ = write!(out, "\nheaders:\n{clean}");
        }
    }
    match req.arg("body").or_else(|| req.arg("message")) {
        Some(Value::Str(s)) if !s.is_empty() => {
            let _ = write!(out, "\nbody:\n{s}");
        }
        Some(Value::Bytes(b)) if !b.is_empty() => match core::str::from_utf8(b) {
            Ok(text) => {
                let _ = write!(out, "\nbody:\n{text}");
            }
            Err(_) => {
                let _ = write!(out, "\nbody:\n{}", format_binary_preview(b, 256));
            }
        },
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn format_run_args_preview_preserves_spaces_and_escapes_control_chars() {
        let args = Value::List(vec![
            Value::Str(String::from("a  b")),
            Value::Str(String::from(" lead ")),
            Value::Str(String::from("   ")),
            Value::Str(String::from("line1\nline2\r\t\x1b[31m\x00\"\\")),
        ]);
        let rendered = format_run_args_preview(Some(&args));
        assert_eq!(
            rendered,
            "[\"a  b\", \" lead \", \"   \", \"line1\\nline2\\r\\t\\x1b[31m\\x00\\\"\\\\\"]"
        );
    }
}
