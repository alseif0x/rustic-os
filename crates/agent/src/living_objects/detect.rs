// SPDX-License-Identifier: Apache-2.0
//! Bounded content-type sniffing (`MAX_SNIFF_BYTES = 4096`) and misleading extension detection.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::parse_json;

use super::MAX_SNIFF_BYTES;

/// Authenticated content/MIME types recognized by the bounded detector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentType {
    Pdf,
    Png,
    Jpeg,
    ElfBinary,
    InvoiceFixture,
    Json,
    Html,
    Csv,
    Markdown,
    PlainText,
    OctetStream,
}

impl ContentType {
    /// Canonical MIME media type string.
    pub const fn as_mime(self) -> &'static str {
        match self {
            Self::Pdf => "application/pdf",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::ElfBinary => "application/x-elf",
            Self::InvoiceFixture => "application/vnd.rusticos.invoice+text",
            Self::Json => "application/json",
            Self::Html => "text/html",
            Self::Csv => "text/csv",
            Self::Markdown => "text/markdown",
            Self::PlainText => "text/plain",
            Self::OctetStream => "application/octet-stream",
        }
    }

    /// Parses a canonical MIME type or short alias.
    pub fn parse_mime(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "application/pdf" | "pdf" => Some(Self::Pdf),
            "image/png" | "png" => Some(Self::Png),
            "image/jpeg" | "jpeg" | "jpg" => Some(Self::Jpeg),
            "application/x-elf" | "elf" => Some(Self::ElfBinary),
            "application/vnd.rusticos.invoice+text" | "invoice" => Some(Self::InvoiceFixture),
            "application/json" | "json" => Some(Self::Json),
            "text/html" | "html" => Some(Self::Html),
            "text/csv" | "csv" => Some(Self::Csv),
            "text/markdown" | "markdown" | "md" => Some(Self::Markdown),
            "text/plain" | "text" | "txt" => Some(Self::PlainText),
            "application/octet-stream" | "binary" => Some(Self::OctetStream),
            _ => None,
        }
    }

    /// Returns `true` for binary magic formats.
    pub const fn is_binary(self) -> bool {
        matches!(
            self,
            Self::Pdf | Self::Png | Self::Jpeg | Self::ElfBinary | Self::OctetStream
        )
    }
}

/// Output of bounded [`detect_content_type`] sniffing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentDetection {
    pub detected: ContentType,
    pub claimed_extension_type: Option<ContentType>,
    pub extension_mismatch: bool,
    pub malformed: bool,
    pub bytes_inspected: usize,
    pub truncated: bool,
    pub reason: String,
}

/// Inspects at most `min(max_sniff_bytes, MAX_SNIFF_BYTES)` leading bytes of `sample_bytes`
/// to identify the real content type by magic bytes / structural signature and flag any
/// misleading filename extension (`extension_mismatch`).
pub fn detect_content_type(
    filename: &str,
    sample_bytes: &[u8],
    max_sniff_bytes: usize,
) -> ContentDetection {
    let limit = max_sniff_bytes.min(MAX_SNIFF_BYTES);
    let truncated = sample_bytes.len() > limit;
    let sniff = &sample_bytes[..sample_bytes.len().min(limit)];
    let bytes_inspected = sniff.len();
    let claimed = extension_claimed_type(filename);

    let (detected, malformed) = sniff_bytes(sniff, claimed, truncated);
    let extension_mismatch = match claimed {
        None => false,
        Some(expected) => !types_compatible(expected, detected),
    };

    let reason = if extension_mismatch {
        let exp = claimed.map_or("unknown", ContentType::as_mime);
        format!(
            "misleading extension: filename claims {exp} but content sniffed as {}",
            detected.as_mime()
        )
    } else if malformed {
        format!(
            "malformed structure detected for {} within {bytes_inspected} inspected bytes",
            detected.as_mime()
        )
    } else {
        format!(
            "detected {} from {bytes_inspected} sniffed bytes",
            detected.as_mime()
        )
    };

    ContentDetection {
        detected,
        claimed_extension_type: claimed,
        extension_mismatch,
        malformed,
        bytes_inspected,
        truncated,
        reason,
    }
}

fn sniff_bytes(sniff: &[u8], claimed: Option<ContentType>, truncated: bool) -> (ContentType, bool) {
    if sniff.is_empty() {
        let malformed = matches!(
            claimed,
            Some(
                ContentType::Pdf
                    | ContentType::Png
                    | ContentType::Jpeg
                    | ContentType::Json
                    | ContentType::InvoiceFixture
                    | ContentType::Html
                    | ContentType::Csv
            )
        );
        return (ContentType::OctetStream, malformed);
    }

    if sniff.starts_with(b"%PDF-") {
        let malformed = sniff.len() < 8 || !sniff[5].is_ascii_digit();
        return (ContentType::Pdf, malformed);
    }
    if sniff.starts_with(b"\x89PNG\r\n\x1a\n") {
        return (ContentType::Png, false);
    }
    if sniff.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return (ContentType::Jpeg, false);
    }
    if sniff.starts_with(b"\x7fELF") {
        return (ContentType::ElfBinary, false);
    }

    if sniff.contains(&0u8) {
        return (ContentType::OctetStream, false);
    }

    let Ok(text) = core::str::from_utf8(sniff) else {
        return (ContentType::OctetStream, false);
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        let malformed = matches!(
            claimed,
            Some(ContentType::Json | ContentType::InvoiceFixture | ContentType::Html)
        );
        return (ContentType::PlainText, malformed);
    }

    if looks_like_invoice_fixture(trimmed) {
        let malformed = !truncated && !has_minimum_invoice_fields(trimmed);
        return (ContentType::InvoiceFixture, malformed);
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if truncated {
            let plausible = looks_like_json_prefix(trimmed);
            return (ContentType::Json, !plausible);
        }
        if parse_json(trimmed).is_ok() {
            return (ContentType::Json, false);
        }
        // Broken JSON payload starting with '{' or '[' — preserve JSON detection and mark malformed.
        if claimed == Some(ContentType::Json)
            || trimmed.contains(':')
            || trimmed.starts_with("{\"")
            || trimmed.starts_with("[{")
        {
            return (ContentType::Json, true);
        }
    }

    if looks_like_html(trimmed) {
        return (ContentType::Html, false);
    }

    if looks_like_csv(trimmed) {
        return (ContentType::Csv, false);
    }

    if looks_like_markdown(trimmed) {
        return (ContentType::Markdown, false);
    }

    let malformed = matches!(
        claimed,
        Some(ContentType::Json | ContentType::InvoiceFixture)
    );
    (ContentType::PlainText, malformed)
}

fn extension_claimed_type(filename: &str) -> Option<ContentType> {
    let base = filename.rsplit('/').next().unwrap_or(filename);
    let (_, ext) = base.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "pdf" => Some(ContentType::Pdf),
        "png" => Some(ContentType::Png),
        "jpg" | "jpeg" => Some(ContentType::Jpeg),
        "elf" | "so" | "bin" => Some(ContentType::ElfBinary),
        "invoice" | "inv" => Some(ContentType::InvoiceFixture),
        "json" => Some(ContentType::Json),
        "html" | "htm" => Some(ContentType::Html),
        "csv" => Some(ContentType::Csv),
        "md" | "markdown" => Some(ContentType::Markdown),
        "txt" | "text" | "log" => Some(ContentType::PlainText),
        _ => None,
    }
}

fn types_compatible(claimed: ContentType, detected: ContentType) -> bool {
    if claimed == detected {
        return true;
    }
    matches!(
        (claimed, detected),
        (ContentType::Markdown, ContentType::PlainText)
            | (ContentType::ElfBinary, ContentType::OctetStream)
    )
}

fn looks_like_invoice_fixture(text: &str) -> bool {
    let first_line = text.lines().next().unwrap_or("").trim();
    if first_line.eq_ignore_ascii_case("RUSTIC-INVOICE-V1")
        || first_line.eq_ignore_ascii_case("[INVOICE]")
        || first_line
            .to_ascii_uppercase()
            .starts_with("INVOICE-FIXTURE:")
    {
        return true;
    }
    let mut has_invoice_id = false;
    let mut has_total = false;
    for line in text.lines().take(24) {
        let lower = line.trim().to_ascii_lowercase();
        if lower.starts_with("invoice_number:") || lower.starts_with("invoice_id:") {
            has_invoice_id = true;
        }
        if lower.starts_with("total_minor:")
            || lower.starts_with("subtotal_minor:")
            || lower.starts_with("item:")
        {
            has_total = true;
        }
    }
    has_invoice_id && has_total
}

fn has_minimum_invoice_fields(text: &str) -> bool {
    let mut has_number = false;
    let mut has_vendor = false;
    let mut has_amount = false;
    for line in text.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower.starts_with("invoice_number:") || lower.starts_with("invoice_id:") {
            has_number = true;
        } else if lower.starts_with("vendor:") {
            has_vendor = true;
        } else if lower.starts_with("total_minor:") || lower.starts_with("item:") {
            has_amount = true;
        }
    }
    has_number && has_vendor && has_amount
}

fn looks_like_json_prefix(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    let rest = trimmed[1..].trim_start();
    match bytes[0] {
        b'{' => rest.starts_with('"') || rest.starts_with('}'),
        b'[' => {
            rest.starts_with('{')
                || rest.starts_with('[')
                || rest.starts_with('"')
                || rest.starts_with(']')
                || rest.starts_with("true")
                || rest.starts_with("false")
                || rest.starts_with("null")
                || rest
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
        }
        _ => false,
    }
}

fn looks_like_html(trimmed: &str) -> bool {
    let lower: String = trimmed
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
        || lower.starts_with("<div")
        || lower.starts_with("<section")
}

fn looks_like_csv(trimmed: &str) -> bool {
    let non_empty: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(8)
        .collect();
    if non_empty.len() < 2 {
        return false;
    }
    let first_commas = non_empty[0].bytes().filter(|&b| b == b',').count();
    if first_commas == 0 {
        return false;
    }
    non_empty
        .iter()
        .skip(1)
        .all(|line| line.bytes().filter(|&b| b == b',').count() == first_commas)
}

fn looks_like_markdown(trimmed: &str) -> bool {
    let mut heading = false;
    let mut fence = false;
    let mut list_items = 0usize;
    for line in trimmed.lines().take(24) {
        let l = line.trim_start();
        if l.starts_with("# ") || l.starts_with("## ") || l.starts_with("### ") {
            heading = true;
        } else if l.starts_with("```") {
            fence = true;
        } else if l.starts_with("- ") || l.starts_with("* ") {
            list_items += 1;
        }
    }
    heading || fence || list_items >= 2
}
