// SPDX-License-Identifier: Apache-2.0
//! Deterministic offline Invoice Fixture Engine (`#263`): exact integer-minor-unit totals,
//! source field citations, explicit uncertainty markers, duplicate detection, and strict
//! scoped-object access enforcement (never reads unreferenced private documents).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::normalize_workspace_path;

use super::{ContentType, LivingObjectError, ObjectMetaTag};
use crate::continuum_privacy::is_hard_excluded_path;

/// Exact source citation linking an extracted invoice field back to a scoped object line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldCitation {
    pub object_id: String,
    pub path: String,
    pub line_no: usize,
    pub field_name: String,
}

/// Explicit honesty marker noting missing, ambiguous, or inconsistent invoice fixture data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncertaintyMarker {
    pub field: String,
    pub reason: String,
    pub citation: Option<FieldCitation>,
}

/// Single deterministic line item extracted from an invoice fixture in exact minor units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceLineItem {
    pub line_no: usize,
    pub description: String,
    pub quantity: u64,
    pub unit_price_minor: i64,
    pub amount_minor: i64,
    pub citation: FieldCitation,
}

/// Extracted invoice fixture using exact integer minor units (e.g., cents — zero floats).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceDocument {
    pub object_id: String,
    pub source_path: String,
    pub revision_id: String,
    pub invoice_number: String,
    pub vendor: String,
    pub issue_date: String,
    pub currency: String,
    pub subtotal_minor: i64,
    pub tax_minor: i64,
    pub total_minor: i64,
    pub computed_line_sum_minor: i64,
    pub line_items: Vec<InvoiceLineItem>,
    pub citations: Vec<FieldCitation>,
    pub uncertainties: Vec<UncertaintyMarker>,
}

/// Line-level difference produced by [`compare_invoices`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceLineDiff {
    pub description: String,
    pub left_amount_minor: i64,
    pub right_amount_minor: i64,
    pub delta_minor: i64,
    pub left_citation: Option<FieldCitation>,
    pub right_citation: Option<FieldCitation>,
}

/// Deterministic offline comparison between two scoped [`InvoiceDocument`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceComparison {
    pub left_object_id: String,
    pub right_object_id: String,
    pub left_invoice_number: String,
    pub right_invoice_number: String,
    pub currency_match: bool,
    pub left_total_minor: i64,
    pub right_total_minor: i64,
    pub delta_total_minor: i64,
    pub same_vendor: bool,
    pub likely_duplicate: bool,
    pub line_differences: Vec<InvoiceLineDiff>,
    pub citations: Vec<FieldCitation>,
    pub uncertainties: Vec<UncertaintyMarker>,
    pub offline_local_only: bool,
    pub summary: String,
}

/// Candidate duplicate pair identified by [`detect_duplicate_invoices`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateInvoiceMatch {
    pub left_object_id: String,
    pub right_object_id: String,
    pub invoice_number: String,
    pub vendor: String,
    pub total_minor: i64,
    pub confidence: &'static str,
    pub citations: Vec<FieldCitation>,
}

/// Explicitly scoped object payload handed to local deterministic actions.
///
/// Handlers operate strictly on the passed `&[ScopedObject]` slice and never scan folders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedObject {
    pub meta: ObjectMetaTag,
    pub bytes: Vec<u8>,
}

/// In-memory folder fixture store with per-object access counters so tests can prove
/// that unreferenced private documents in the same directory have `read_count == 0`.
#[derive(Clone, Debug, Default)]
pub struct TrackedFolderStore {
    entries: BTreeMap<String, TrackedEntry>,
}

#[derive(Clone, Debug)]
struct TrackedEntry {
    meta: ObjectMetaTag,
    bytes: Vec<u8>,
    read_count: u64,
}

impl TrackedFolderStore {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts an object into the tracked folder store with `read_count = 0`.
    pub fn insert(&mut self, meta: ObjectMetaTag, bytes: Vec<u8>) {
        self.entries.insert(
            meta.object_id.clone(),
            TrackedEntry {
                meta,
                bytes,
                read_count: 0,
            },
        );
    }

    /// Returns metadata-only tags for the requested IDs without reading content bytes.
    pub fn meta_tags(&self, object_ids: &[&str]) -> Result<Vec<ObjectMetaTag>, LivingObjectError> {
        let mut out = Vec::with_capacity(object_ids.len());
        for &id in object_ids {
            let entry = self
                .entries
                .get(id)
                .ok_or(LivingObjectError::ObjectNotInScope)?;
            out.push(entry.meta.clone());
        }
        Ok(out)
    }

    /// Reads ONLY the explicitly requested `object_ids`, incrementing their `read_count`
    /// while leaving every other file in the folder completely untouched (`read_count == 0`).
    pub fn open_scoped_objects(
        &mut self,
        object_ids: &[&str],
    ) -> Result<Vec<ScopedObject>, LivingObjectError> {
        let mut out = Vec::with_capacity(object_ids.len());
        for &id in object_ids {
            let entry = self
                .entries
                .get_mut(id)
                .ok_or(LivingObjectError::ObjectNotInScope)?;
            entry.read_count = entry.read_count.saturating_add(1);
            out.push(ScopedObject {
                meta: entry.meta.clone(),
                bytes: entry.bytes.clone(),
            });
        }
        Ok(out)
    }

    /// Returns the number of times content bytes of `object_id` were accessed.
    pub fn read_count(&self, object_id: &str) -> u64 {
        self.entries.get(object_id).map_or(0, |e| e.read_count)
    }

    /// Returns a snapshot of the stored bytes without incrementing `read_count` (for test verification).
    pub fn peek_bytes_untracked(&self, object_id: &str) -> Option<&[u8]> {
        self.entries.get(object_id).map(|e| e.bytes.as_slice())
    }
}

/// Deterministically parses one scoped invoice fixture object into an [`InvoiceDocument`]
/// with exact integer minor units, line citations, and explicit uncertainty markers.
///
/// Format:
/// ```text
/// RUSTIC-INVOICE-V1
/// invoice_number: INV-2026-001
/// vendor: Acme Hardware Ltd
/// issue_date: 2026-04-01
/// currency: EUR
/// item: Mechanical Keyboard | qty=2 | unit_minor=12500
/// tax_minor: 5250
/// total_minor: 30250
/// ```
pub fn extract_invoice(obj: &ScopedObject) -> Result<InvoiceDocument, LivingObjectError> {
    if obj.meta.content_type != ContentType::InvoiceFixture {
        return Err(LivingObjectError::UnsupportedContentType);
    }
    if obj.meta.extension_mismatch {
        return Err(LivingObjectError::ExtensionMismatchRejected);
    }
    if obj.meta.malformed {
        return Err(LivingObjectError::MalformedInput);
    }
    let norm_path = normalize_workspace_path(&obj.meta.path)
        .map_err(|_| LivingObjectError::ProtectedPathExcluded)?;
    if is_hard_excluded_path(&norm_path).is_some() {
        return Err(LivingObjectError::ProtectedPathExcluded);
    }
    let text = core::str::from_utf8(&obj.bytes).map_err(|_| LivingObjectError::MalformedInput)?;

    let mut invoice_number = None;
    let mut vendor = None;
    let mut issue_date = None;
    let mut currency = None;
    let mut declared_subtotal: Option<(i64, usize)> = None;
    let mut declared_tax: Option<(i64, usize)> = None;
    let mut declared_total: Option<(i64, usize)> = None;
    let mut line_items = Vec::new();
    let mut citations = Vec::new();
    let mut uncertainties = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.eq_ignore_ascii_case("RUSTIC-INVOICE-V1")
            || line.eq_ignore_ascii_case("[INVOICE]")
        {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            uncertainties.push(UncertaintyMarker {
                field: String::from("unparsed_line"),
                reason: format!("line {line_no} lacked key:value structure and was skipped"),
                citation: Some(cite(&obj.meta.object_id, &norm_path, line_no, "raw_line")),
            });
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        match key.as_str() {
            "invoice_number" | "invoice_id" => {
                if !val.is_empty() {
                    invoice_number = Some(String::from(val));
                    citations.push(cite(
                        &obj.meta.object_id,
                        &norm_path,
                        line_no,
                        "invoice_number",
                    ));
                }
            }
            "vendor" => {
                if !val.is_empty() {
                    vendor = Some(String::from(val));
                    citations.push(cite(&obj.meta.object_id, &norm_path, line_no, "vendor"));
                }
            }
            "issue_date" | "date" => {
                if !val.is_empty() {
                    issue_date = Some(String::from(val));
                    citations.push(cite(&obj.meta.object_id, &norm_path, line_no, "issue_date"));
                }
            }
            "currency" => {
                let code = val.to_ascii_uppercase();
                if code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase()) {
                    currency = Some(code);
                    citations.push(cite(&obj.meta.object_id, &norm_path, line_no, "currency"));
                } else {
                    uncertainties.push(UncertaintyMarker {
                        field: String::from("currency"),
                        reason: String::from("currency code was not a 3-letter ISO-4217 code"),
                        citation: Some(cite(&obj.meta.object_id, &norm_path, line_no, "currency")),
                    });
                }
            }
            "subtotal_minor" => {
                let amt = val
                    .parse::<i64>()
                    .map_err(|_| LivingObjectError::InvalidInvoiceFixture)?;
                declared_subtotal = Some((amt, line_no));
                citations.push(cite(
                    &obj.meta.object_id,
                    &norm_path,
                    line_no,
                    "subtotal_minor",
                ));
            }
            "tax_minor" => {
                let amt = val
                    .parse::<i64>()
                    .map_err(|_| LivingObjectError::InvalidInvoiceFixture)?;
                declared_tax = Some((amt, line_no));
                citations.push(cite(&obj.meta.object_id, &norm_path, line_no, "tax_minor"));
            }
            "total_minor" => {
                let amt = val
                    .parse::<i64>()
                    .map_err(|_| LivingObjectError::InvalidInvoiceFixture)?;
                declared_total = Some((amt, line_no));
                citations.push(cite(
                    &obj.meta.object_id,
                    &norm_path,
                    line_no,
                    "total_minor",
                ));
            }
            "item" => {
                let item = parse_line_item(&obj.meta.object_id, &norm_path, line_no, val)?;
                citations.push(item.citation.clone());
                line_items.push(item);
            }
            _ => {}
        }
    }

    let invoice_number = invoice_number.ok_or(LivingObjectError::InvalidInvoiceFixture)?;
    let vendor = vendor.ok_or(LivingObjectError::InvalidInvoiceFixture)?;

    let computed_line_sum_minor = line_items
        .iter()
        .try_fold(0i64, |acc, item| acc.checked_add(item.amount_minor))
        .ok_or(LivingObjectError::InvalidInvoiceFixture)?;

    let subtotal_minor = match declared_subtotal {
        Some((sub, line_no)) => {
            if !line_items.is_empty() && sub != computed_line_sum_minor {
                uncertainties.push(UncertaintyMarker {
                    field: String::from("subtotal_minor"),
                    reason: format!(
                        "declared subtotal_minor ({sub}) differs from computed line sum ({computed_line_sum_minor})"
                    ),
                    citation: Some(cite(
                        &obj.meta.object_id,
                        &norm_path,
                        line_no,
                        "subtotal_minor",
                    )),
                });
            }
            sub
        }
        None => computed_line_sum_minor,
    };

    let tax_minor = match declared_tax {
        Some((tax, _)) => tax,
        None => {
            uncertainties.push(UncertaintyMarker {
                field: String::from("tax_minor"),
                reason: String::from("tax_minor omitted in fixture; defaulted to 0 minor units"),
                citation: None,
            });
            0
        }
    };

    let expected_total = subtotal_minor
        .checked_add(tax_minor)
        .ok_or(LivingObjectError::InvalidInvoiceFixture)?;

    let total_minor = match declared_total {
        Some((tot, line_no)) => {
            if (!line_items.is_empty() || declared_subtotal.is_some()) && tot != expected_total {
                uncertainties.push(UncertaintyMarker {
                    field: String::from("total_minor"),
                    reason: format!(
                        "declared total_minor ({tot}) differs from subtotal+tax ({expected_total})"
                    ),
                    citation: Some(cite(
                        &obj.meta.object_id,
                        &norm_path,
                        line_no,
                        "total_minor",
                    )),
                });
            }
            tot
        }
        None => {
            if line_items.is_empty() && declared_subtotal.is_none() {
                return Err(LivingObjectError::InvalidInvoiceFixture);
            }
            uncertainties.push(UncertaintyMarker {
                field: String::from("total_minor"),
                reason: String::from("total_minor omitted in fixture; computed from subtotal+tax"),
                citation: None,
            });
            expected_total
        }
    };

    let issue_date = match issue_date {
        Some(d) => d,
        None => {
            uncertainties.push(UncertaintyMarker {
                field: String::from("issue_date"),
                reason: String::from("issue_date missing in invoice fixture"),
                citation: None,
            });
            String::from("unknown")
        }
    };

    let currency = match currency {
        Some(c) => c,
        None => {
            uncertainties.push(UncertaintyMarker {
                field: String::from("currency"),
                reason: String::from("currency omitted; assumed UNKNOWN"),
                citation: None,
            });
            String::from("UNKNOWN")
        }
    };

    Ok(InvoiceDocument {
        object_id: obj.meta.object_id.clone(),
        source_path: norm_path,
        revision_id: obj.meta.revision_id.clone(),
        invoice_number,
        vendor,
        issue_date,
        currency,
        subtotal_minor,
        tax_minor,
        total_minor,
        computed_line_sum_minor,
        line_items,
        citations,
        uncertainties,
    })
}

/// Compares two extracted [`InvoiceDocument`]s strictly offline with exact minor-unit math,
/// field citations, and propagated uncertainty markers.
pub fn compare_invoices(left: &InvoiceDocument, right: &InvoiceDocument) -> InvoiceComparison {
    let currency_match = left.currency == right.currency
        && left.currency != "UNKNOWN"
        && right.currency != "UNKNOWN";
    let same_vendor = left.vendor.eq_ignore_ascii_case(&right.vendor);
    let delta_total_minor = right.total_minor.saturating_sub(left.total_minor);

    let mut uncertainties = Vec::new();
    uncertainties.extend(left.uncertainties.iter().cloned());
    uncertainties.extend(right.uncertainties.iter().cloned());
    if !currency_match {
        uncertainties.push(UncertaintyMarker {
            field: String::from("currency"),
            reason: format!(
                "currency mismatch or unknown ({} vs {}); numeric delta requires FX verification",
                left.currency, right.currency
            ),
            citation: None,
        });
    }

    let mut by_desc: BTreeMap<String, (i64, i64, Option<FieldCitation>, Option<FieldCitation>)> =
        BTreeMap::new();
    for item in &left.line_items {
        let entry = by_desc
            .entry(item.description.clone())
            .or_insert((0, 0, None, None));
        entry.0 = entry.0.saturating_add(item.amount_minor);
        if entry.2.is_none() {
            entry.2 = Some(item.citation.clone());
        }
    }
    for item in &right.line_items {
        let entry = by_desc
            .entry(item.description.clone())
            .or_insert((0, 0, None, None));
        entry.1 = entry.1.saturating_add(item.amount_minor);
        if entry.3.is_none() {
            entry.3 = Some(item.citation.clone());
        }
    }

    let mut line_differences = Vec::new();
    for (desc, (l_amt, r_amt, l_cit, r_cit)) in by_desc {
        if l_amt != r_amt {
            line_differences.push(InvoiceLineDiff {
                description: desc,
                left_amount_minor: l_amt,
                right_amount_minor: r_amt,
                delta_minor: r_amt.saturating_sub(l_amt),
                left_citation: l_cit,
                right_citation: r_cit,
            });
        }
    }

    let likely_duplicate = same_vendor
        && currency_match
        && left.total_minor == right.total_minor
        && (left
            .invoice_number
            .eq_ignore_ascii_case(&right.invoice_number)
            || (left.issue_date != "unknown" && left.issue_date == right.issue_date));

    let mut citations = Vec::with_capacity(left.citations.len() + right.citations.len());
    citations.extend(left.citations.iter().cloned());
    citations.extend(right.citations.iter().cloned());

    let summary = format!(
        "Compared {} ({} {}) vs {} ({} {}): delta={} minor units, line_diffs={}, likely_duplicate={}, uncertainties={}",
        left.invoice_number,
        left.total_minor,
        left.currency,
        right.invoice_number,
        right.total_minor,
        right.currency,
        delta_total_minor,
        line_differences.len(),
        likely_duplicate,
        uncertainties.len(),
    );

    InvoiceComparison {
        left_object_id: left.object_id.clone(),
        right_object_id: right.object_id.clone(),
        left_invoice_number: left.invoice_number.clone(),
        right_invoice_number: right.invoice_number.clone(),
        currency_match,
        left_total_minor: left.total_minor,
        right_total_minor: right.total_minor,
        delta_total_minor,
        same_vendor,
        likely_duplicate,
        line_differences,
        citations,
        uncertainties,
        offline_local_only: true,
        summary,
    }
}

/// Deterministically scans extracted [`InvoiceDocument`]s for exact or high-confidence duplicates.
pub fn detect_duplicate_invoices(docs: &[InvoiceDocument]) -> Vec<DuplicateInvoiceMatch> {
    let mut matches = Vec::new();
    for i in 0..docs.len() {
        for j in (i + 1)..docs.len() {
            let a = &docs[i];
            let b = &docs[j];
            if !a.vendor.eq_ignore_ascii_case(&b.vendor) || a.total_minor != b.total_minor {
                continue;
            }
            if a.currency != b.currency {
                continue;
            }
            let exact_num = a.invoice_number.eq_ignore_ascii_case(&b.invoice_number);
            let same_date = a.issue_date != "unknown" && a.issue_date == b.issue_date;
            if exact_num || same_date {
                let mut citations = Vec::new();
                if let Some(c) = a.citations.first() {
                    citations.push(c.clone());
                }
                if let Some(c) = b.citations.first() {
                    citations.push(c.clone());
                }
                matches.push(DuplicateInvoiceMatch {
                    left_object_id: a.object_id.clone(),
                    right_object_id: b.object_id.clone(),
                    invoice_number: a.invoice_number.clone(),
                    vendor: a.vendor.clone(),
                    total_minor: a.total_minor,
                    confidence: if exact_num {
                        "exact_duplicate"
                    } else {
                        "same_vendor_amount_date"
                    },
                    citations,
                });
            }
        }
    }
    matches
}

fn parse_line_item(
    object_id: &str,
    path: &str,
    line_no: usize,
    raw: &str,
) -> Result<InvoiceLineItem, LivingObjectError> {
    let mut parts = raw.split('|').map(str::trim);
    let description = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(LivingObjectError::InvalidInvoiceFixture)?;

    let mut quantity = 1u64;
    let mut unit_price_minor: Option<i64> = None;
    let mut amount_minor: Option<i64> = None;

    for part in parts {
        let Some((k, v)) = part.split_once('=') else {
            return Err(LivingObjectError::InvalidInvoiceFixture);
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "qty" | "quantity" => {
                quantity = v
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| LivingObjectError::InvalidInvoiceFixture)?;
            }
            "unit_minor" | "unit_price_minor" => {
                unit_price_minor = Some(
                    v.trim()
                        .parse::<i64>()
                        .map_err(|_| LivingObjectError::InvalidInvoiceFixture)?,
                );
            }
            "amount_minor" => {
                amount_minor = Some(
                    v.trim()
                        .parse::<i64>()
                        .map_err(|_| LivingObjectError::InvalidInvoiceFixture)?,
                );
            }
            _ => {}
        }
    }

    let (unit_minor, total_minor) = match (unit_price_minor, amount_minor) {
        (Some(u), Some(a)) => (u, a),
        (Some(u), None) => {
            let qty_i64 =
                i64::try_from(quantity).map_err(|_| LivingObjectError::InvalidInvoiceFixture)?;
            let computed = u
                .checked_mul(qty_i64)
                .ok_or(LivingObjectError::InvalidInvoiceFixture)?;
            (u, computed)
        }
        (None, Some(a)) => (a, a),
        (None, None) => return Err(LivingObjectError::InvalidInvoiceFixture),
    };

    Ok(InvoiceLineItem {
        line_no,
        description: String::from(description),
        quantity,
        unit_price_minor: unit_minor,
        amount_minor: total_minor,
        citation: cite(object_id, path, line_no, "item"),
    })
}

fn cite(object_id: &str, path: &str, line_no: usize, field_name: &str) -> FieldCitation {
    FieldCitation {
        object_id: String::from(object_id),
        path: String::from(path),
        line_no,
        field_name: String::from(field_name),
    }
}
