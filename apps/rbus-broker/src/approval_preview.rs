// SPDX-License-Identifier: Apache-2.0
//! Human-readable approval preview formatters for binary payloads (SHA-256 + bounded hex)
//! and structured `Value::List` / `Value::Map` arguments (eliminating `<structured>` blind spots).

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use rustic_agent::{hex_encode_digest, sanitize_approval_text};
use rustic_rbus::Value;

/// Maximum nesting depth when rendering structured `Value` previews.
const MAX_VALUE_PREVIEW_DEPTH: usize = 4;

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

fn format_quoted_string(raw: &str, max_len: usize) -> String {
    let clean = sanitize_approval_text(raw, max_len);
    let mut out = String::with_capacity(clean.len() + 4);
    out.push('"');
    for ch in clean.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    if raw.len() > max_len {
        out.push_str("...");
    }
    out.push('"');
    out
}

/// Formats any `RBus` [`Value`] cleanly for human approval previews and `approval.show`,
/// rendering `Value::List`, `Value::Map`, and `Value::Bytes` transparently instead of `<structured>`.
pub(crate) fn format_value_preview(val: &Value, depth: usize, max_len: usize) -> String {
    if depth >= MAX_VALUE_PREVIEW_DEPTH {
        return String::from("[...]");
    }
    match val {
        Value::Null => String::from("null"),
        Value::Bool(b) => format!("{b}"),
        Value::U64(n) => format!("{n}"),
        Value::Str(s) => format_quoted_string(s, max_len.min(256)),
        Value::Bytes(b) => match core::str::from_utf8(b) {
            Ok(text) => format_quoted_string(text, max_len.min(256)),
            Err(_) => format_binary_preview(b, 32),
        },
        Value::List(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                if out.len() >= max_len {
                    let remaining = items.len().saturating_sub(idx);
                    let _ = write!(out, "... (+{remaining} more)");
                    break;
                }
                let piece =
                    format_value_preview(item, depth + 1, max_len.saturating_sub(out.len()));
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
                if out.len() >= max_len {
                    let remaining = entries.len().saturating_sub(idx);
                    let _ = write!(out, "... (+{remaining} more)");
                    break;
                }
                let clean_key = sanitize_approval_text(k, 64);
                let piece = format_value_preview(v, depth + 1, max_len.saturating_sub(out.len()));
                let _ = write!(out, "{clean_key}={piece}");
            }
            out.push('}');
            out
        }
    }
}

/// Renders the `args` list of a `run.start` request (e.g. `["--flag", "arg2"]`).
pub(crate) fn format_run_args_preview(val: Option<&Value>) -> String {
    match val {
        Some(list @ Value::List(_)) => format_value_preview(list, 0, 512),
        _ => String::from("[]"),
    }
}
