// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RFC 7541 HPACK header compression encoder and decoder.

use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::NetError;
use crate::hpack_huffman::{huffman_decode, huffman_encode};

/// RFC 7541 Section 4.1 per-entry overhead bytes.
const DYNAMIC_ENTRY_OVERHEAD: usize = 32;
/// Default HPACK dynamic table capacity (RFC 9113 `SETTINGS_HEADER_TABLE_SIZE`).
pub const DEFAULT_HPACK_TABLE_SIZE: usize = 4096;
/// Upper bound on a single decoded HPACK string literal (32 KiB).
const MAX_STRING_BYTES: usize = 32_768;
/// Upper bound on total decoded headers in one HPACK header block.
const MAX_DECODED_HEADERS: usize = 256;

/// RFC 7541 Appendix A 61-entry Static Table (1-indexed: index `1..=61`).
const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

#[derive(Clone, Debug)]
struct DynamicTable {
    entries: VecDeque<(String, String)>,
    size_bytes: usize,
    max_size_bytes: usize,
}

impl DynamicTable {
    const fn new(max_size_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size_bytes: 0,
            max_size_bytes,
        }
    }

    fn set_max_size(&mut self, new_max: usize) {
        self.max_size_bytes = new_max;
        self.evict_to_fit();
    }

    fn entry_size(name: &str, value: &str) -> usize {
        name.len()
            .saturating_add(value.len())
            .saturating_add(DYNAMIC_ENTRY_OVERHEAD)
    }

    fn insert(&mut self, name: String, value: String) {
        let esize = Self::entry_size(&name, &value);
        if esize > self.max_size_bytes {
            // RFC 7541 Section 4.4: entry larger than table clears dynamic table.
            self.entries.clear();
            self.size_bytes = 0;
            return;
        }
        while self.size_bytes.saturating_add(esize) > self.max_size_bytes {
            if let Some((old_n, old_v)) = self.entries.pop_back() {
                self.size_bytes = self
                    .size_bytes
                    .saturating_sub(Self::entry_size(&old_n, &old_v));
            } else {
                break;
            }
        }
        self.entries.push_front((name, value));
        self.size_bytes = self.size_bytes.saturating_add(esize);
    }

    fn evict_to_fit(&mut self) {
        while self.size_bytes > self.max_size_bytes {
            if let Some((old_n, old_v)) = self.entries.pop_back() {
                self.size_bytes = self
                    .size_bytes
                    .saturating_sub(Self::entry_size(&old_n, &old_v));
            } else {
                self.size_bytes = 0;
                break;
            }
        }
    }

    fn get(&self, index_1based: usize) -> Option<(&str, &str)> {
        if index_1based == 0 {
            return None;
        }
        if index_1based <= STATIC_TABLE.len() {
            return Some(STATIC_TABLE[index_1based - 1]);
        }
        let dyn_idx = index_1based - STATIC_TABLE.len() - 1;
        self.entries
            .get(dyn_idx)
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    fn find(&self, name: &str, value: &str) -> (Option<usize>, Option<usize>) {
        let mut name_only = None;
        for (i, &(sn, sv)) in STATIC_TABLE.iter().enumerate() {
            if sn == name {
                if sv == value {
                    return (Some(i + 1), Some(i + 1));
                }
                if name_only.is_none() {
                    name_only = Some(i + 1);
                }
            }
        }
        for (i, (dn, dv)) in self.entries.iter().enumerate() {
            let idx = STATIC_TABLE.len() + 1 + i;
            if dn == name {
                if dv == value {
                    return (Some(idx), Some(idx));
                }
                if name_only.is_none() {
                    name_only = Some(idx);
                }
            }
        }
        (None, name_only)
    }
}

/// Encodes an RFC 7541 Section 5.1 prefixed integer with `prefix_bits` (`1..=8`).
pub(crate) fn encode_int(out: &mut Vec<u8>, prefix_mask: u8, prefix_bits: u8, mut value: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decodes an RFC 7541 Section 5.1 prefixed integer starting at `*pos`.
pub(crate) fn decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, NetError> {
    let first = *data.get(*pos).ok_or(NetError::HttpFormat)?;
    *pos += 1;
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = usize::from(first) & max_prefix;
    if val < max_prefix {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos).ok_or(NetError::HttpFormat)?;
        *pos += 1;
        if shift >= 28 {
            return Err(NetError::HttpFormat);
        }
        let add = usize::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or(NetError::HttpFormat)?;
        val = val.checked_add(add).ok_or(NetError::HttpFormat)?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn encode_string(out: &mut Vec<u8>, raw: &[u8], use_huffman: bool) {
    if use_huffman {
        let enc = huffman_encode(raw);
        if enc.len() < raw.len() {
            encode_int(out, 0x80, 7, enc.len());
            out.extend_from_slice(&enc);
            return;
        }
    }
    encode_int(out, 0x00, 7, raw.len());
    out.extend_from_slice(raw);
}

fn decode_string(data: &[u8], pos: &mut usize) -> Result<String, NetError> {
    let first = *data.get(*pos).ok_or(NetError::HttpFormat)?;
    let is_huffman = (first & 0x80) != 0;
    let len = decode_int(data, pos, 7)?;
    if len > MAX_STRING_BYTES {
        return Err(NetError::HttpFormat);
    }
    let end = pos.checked_add(len).ok_or(NetError::HttpFormat)?;
    let slice = data.get(*pos..end).ok_or(NetError::HttpFormat)?;
    *pos = end;
    let bytes = if is_huffman {
        huffman_decode(slice, MAX_STRING_BYTES)?
    } else {
        slice.to_vec()
    };
    String::from_utf8(bytes).map_err(|_| NetError::HttpFormat)
}

/// Stateful RFC 7541 HPACK header block encoder.
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    table: DynamicTable,
    max_protocol_size: usize,
    use_huffman: bool,
}

impl HpackEncoder {
    pub const fn new() -> Self {
        Self {
            table: DynamicTable::new(DEFAULT_HPACK_TABLE_SIZE),
            max_protocol_size: DEFAULT_HPACK_TABLE_SIZE,
            use_huffman: true,
        }
    }

    pub fn set_huffman(&mut self, enabled: bool) {
        self.use_huffman = enabled;
    }

    pub fn set_max_table_size(&mut self, max_size: usize) {
        let clamped = max_size.min(DEFAULT_HPACK_TABLE_SIZE);
        self.max_protocol_size = clamped;
        self.table.set_max_size(clamped);
    }

    /// Encodes a slice of `(name, value)` pairs into an HPACK header block.
    pub fn encode(&mut self, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 16);
        for &(name, value) in headers {
            let sensitive = name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("cookie")
                || name.eq_ignore_ascii_case("proxy-authorization");
            let (exact, name_idx) = self.table.find(name, value);
            if let Some(idx) = exact {
                // Indexed Header Field Representation (1xxxxxxx)
                encode_int(&mut out, 0x80, 7, idx);
            } else if sensitive || self.max_protocol_size == 0 {
                // Literal Header Field Never Indexed (0001xxxx)
                if let Some(nidx) = name_idx {
                    encode_int(&mut out, 0x10, 4, nidx);
                } else {
                    out.push(0x10);
                    encode_string(&mut out, name.as_bytes(), self.use_huffman);
                }
                encode_string(&mut out, value.as_bytes(), self.use_huffman);
            } else {
                // Literal Header Field with Incremental Indexing (01xxxxxx)
                if let Some(nidx) = name_idx {
                    encode_int(&mut out, 0x40, 6, nidx);
                } else {
                    out.push(0x40);
                    encode_string(&mut out, name.as_bytes(), self.use_huffman);
                }
                encode_string(&mut out, value.as_bytes(), self.use_huffman);
                self.table.insert(name.to_string(), value.to_string());
            }
        }
        out
    }
}

impl Default for HpackEncoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Stateful RFC 7541 HPACK header block decoder.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    table: DynamicTable,
    max_allowed_size: usize,
}

impl HpackDecoder {
    pub const fn new() -> Self {
        Self {
            table: DynamicTable::new(DEFAULT_HPACK_TABLE_SIZE),
            max_allowed_size: DEFAULT_HPACK_TABLE_SIZE,
        }
    }

    /// Updates the protocol-negotiated upper bound (`SETTINGS_HEADER_TABLE_SIZE`).
    pub fn set_max_allowed_size(&mut self, max_size: usize) {
        let clamped = max_size.min(65_536);
        self.max_allowed_size = clamped;
        if self.table.max_size_bytes > clamped {
            self.table.set_max_size(clamped);
        }
    }

    /// Decodes a complete HPACK header block into lowercase `(name, value)` pairs.
    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, NetError> {
        let mut headers = Vec::new();
        let mut pos = 0usize;
        let mut seen_header = false;

        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // Section 6.1: Indexed Header Field (1xxxxxxx)
                seen_header = true;
                let idx = decode_int(block, &mut pos, 7)?;
                let (n, v) = self.table.get(idx).ok_or(NetError::HttpFormat)?;
                if headers.len() >= MAX_DECODED_HEADERS {
                    return Err(NetError::HttpFormat);
                }
                headers.push((n.to_string(), v.to_string()));
            } else if (b & 0xc0) == 0x40 {
                // Section 6.2.1: Literal Header Field with Incremental Indexing (01xxxxxx)
                seen_header = true;
                let idx = decode_int(block, &mut pos, 6)?;
                let name = if idx == 0 {
                    decode_string(block, &mut pos)?
                } else {
                    self.table
                        .get(idx)
                        .ok_or(NetError::HttpFormat)?
                        .0
                        .to_string()
                };
                let value = decode_string(block, &mut pos)?;
                if headers.len() >= MAX_DECODED_HEADERS {
                    return Err(NetError::HttpFormat);
                }
                self.table.insert(name.clone(), value.clone());
                headers.push((name, value));
            } else if (b & 0xe0) == 0x20 {
                // Section 6.3: Dynamic Table Size Update (001xxxxx) — MUST precede headers.
                if seen_header {
                    return Err(NetError::HttpFormat);
                }
                let new_size = decode_int(block, &mut pos, 5)?;
                if new_size > self.max_allowed_size {
                    return Err(NetError::HttpFormat);
                }
                self.table.set_max_size(new_size);
            } else {
                // Section 6.2.2 (0000xxxx) Without Indexing or 6.2.3 (0001xxxx) Never Indexed
                seen_header = true;
                let idx = decode_int(block, &mut pos, 4)?;
                let name = if idx == 0 {
                    decode_string(block, &mut pos)?
                } else {
                    self.table
                        .get(idx)
                        .ok_or(NetError::HttpFormat)?
                        .0
                        .to_string()
                };
                let value = decode_string(block, &mut pos)?;
                if headers.len() >= MAX_DECODED_HEADERS {
                    return Err(NetError::HttpFormat);
                }
                headers.push((name, value));
            }
        }
        Ok(headers)
    }
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new()
    }
}
