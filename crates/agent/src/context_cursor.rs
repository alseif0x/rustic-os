// SPDX-License-Identifier: Apache-2.0
//! Opaque per-boot HMAC-authenticated cursor codec (`ctxv1.<hex_payload>.<mac16>`),
//! [`ResyncReason`], FNV-1a-64 stable object identity, and `/vault` privacy filter.
//!
//! Security invariants (`ADR-0002`):
//! - Private cursor fields (`principal_pid`, `scope_hash`, `kinds_mask`, `seq`) are
//!   XOR-masked with a per-boot HMAC keystream so callers cannot read global sequence
//!   numbers or infer cross-scope event counts.
//! - Constant-time 64-bit HMAC verification catches same-boot tampering while checking
//!   `boot_gen` first cleanly surfaces [`ResyncReason::RebootResync`] across reboots.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use rustic_crypto::{hmac_sha256, sha256};
use rustic_rbus::normalize_workspace_path;

/// Current opaque cursor and delta payload schema version.
pub const CONTEXT_DELTA_SCHEMA_VERSION: u16 = 1;
/// Maximum UTF-8 characters retained in any event or snapshot metadata summary.
pub const MAX_CONTEXT_SUMMARY_CHARS: usize = 160;

/// Bitmask covering all workspace file mutation event kinds.
pub const FILE_CONTEXT_KINDS_MASK: u32 = ContextEventKind::FileCreate.bit()
    | ContextEventKind::FileEdit.bit()
    | ContextEventKind::FileMove.bit()
    | ContextEventKind::FileDelete.bit();

/// Bitmask covering all built-in [`ContextEventKind`] variants.
pub const ALL_CONTEXT_KINDS_MASK: u32 = FILE_CONTEXT_KINDS_MASK
    | ContextEventKind::MissionStatus.bit()
    | ContextEventKind::TestReceipt.bit();

/// Normalized event kinds emitted into the in-memory scoped context delta stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContextEventKind {
    FileCreate,
    FileEdit,
    FileMove,
    FileDelete,
    MissionStatus,
    TestReceipt,
}

impl ContextEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileCreate => "file_create",
            Self::FileEdit => "file_edit",
            Self::FileMove => "file_move",
            Self::FileDelete => "file_delete",
            Self::MissionStatus => "mission_status",
            Self::TestReceipt => "test_receipt",
        }
    }

    pub const fn bit(self) -> u32 {
        match self {
            Self::FileCreate => 1 << 0,
            Self::FileEdit => 1 << 1,
            Self::FileMove => 1 << 2,
            Self::FileDelete => 1 << 3,
            Self::MissionStatus => 1 << 4,
            Self::TestReceipt => 1 << 5,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file_create" => Some(Self::FileCreate),
            "file_edit" => Some(Self::FileEdit),
            "file_move" => Some(Self::FileMove),
            "file_delete" => Some(Self::FileDelete),
            "mission_status" => Some(Self::MissionStatus),
            "test_receipt" => Some(Self::TestReceipt),
            _ => None,
        }
    }

    /// Parses a comma-separated kinds filter (`""` or `"all"` selects every kind).
    pub fn parse_filter_mask(raw: &str) -> Option<u32> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
            return Some(ALL_CONTEXT_KINDS_MASK);
        }
        let mut mask = 0u32;
        for token in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            mask |= Self::parse(token)?.bit();
        }
        (mask != 0).then_some(mask)
    }
}

const CURSOR_PREFIX: &str = "ctxv1";
const CURSOR_PAYLOAD_BYTES: usize = 38;
const CURSOR_MAC_BYTES: usize = 8;
const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Explicit machine-readable reason why a client must re-baseline via `context.snapshot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResyncReason {
    CursorMalformed,
    CursorTampered,
    PrincipalMismatch,
    RebootResync,
    ScopeChanged,
    FilterChanged,
    SchemaMismatch,
    HistoryEvicted,
}

impl ResyncReason {
    /// Stable wire identifier for this resynchronization reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CursorMalformed => "cursor_malformed",
            Self::CursorTampered => "cursor_tampered",
            Self::PrincipalMismatch => "principal_mismatch",
            Self::RebootResync => "reboot_resync",
            Self::ScopeChanged => "scope_changed",
            Self::FilterChanged => "filter_changed",
            Self::SchemaMismatch => "schema_mismatch",
            Self::HistoryEvicted => "history_evicted",
        }
    }

    /// Safe static recovery hint containing zero global counts or hidden paths.
    pub const fn recovery_hint(self) -> &'static str {
        match self {
            Self::CursorMalformed => "Cursor invalid; call context.snapshot to resync.",
            Self::CursorTampered => "Cursor MAC check failed; call context.snapshot.",
            Self::PrincipalMismatch => {
                "Cursor belongs to another principal; call context.snapshot."
            }
            Self::RebootResync => "System rebooted since cursor was issued; call context.snapshot.",
            Self::ScopeChanged => "Requested scope differs from cursor; call context.snapshot.",
            Self::FilterChanged => "Requested filter differs from cursor; call context.snapshot.",
            Self::SchemaMismatch => "Cursor schema version differs; call context.snapshot.",
            Self::HistoryEvicted => "Delta history rolled over; call context.snapshot.",
        }
    }
}

/// Verified opaque cursor fields decoded by [`verify_cursor_raw`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedCursor {
    pub schema_version: u16,
    pub boot_gen: u64,
    pub principal_pid: u64,
    pub scope_hash: u64,
    pub kinds_mask: u32,
    pub seq: u64,
}

/// Computes deterministic FNV-1a-64 hash over `bytes`.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(FNV1A_64_OFFSET, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(FNV1A_64_PRIME)
    })
}

/// Computes a stable `obj_<16-hex>` FNV-1a-64 reference for `canonical_identity`.
pub fn compute_object_ref(canonical_identity: &str) -> String {
    format!("obj_{:016x}", fnv1a_64(canonical_identity.as_bytes()))
}

/// Returns `true` when `path` targets the encrypted `/vault` volume or ciphertext container.
pub fn is_vault_context_path(path: &str) -> bool {
    let norm = normalize_workspace_path(path).unwrap_or_else(|_| String::from(path));
    norm == "/vault" || norm.starts_with("/vault/") || norm == "/var/vault.rfsenc"
}

/// Strips control characters, trims whitespace, and caps metadata summaries to 160 chars.
pub fn sanitize_context_summary(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CONTEXT_SUMMARY_CHARS)
        .collect()
}

pub(crate) fn mint_cursor_raw(
    boot_gen: u64,
    boot_salt: u64,
    principal_pid: u64,
    scope: &str,
    kinds_mask: u32,
    seq: u64,
) -> String {
    let norm_scope = normalize_workspace_path(scope).unwrap_or_else(|_| String::from(scope));
    let mut payload = [0u8; CURSOR_PAYLOAD_BYTES];
    payload[0..2].copy_from_slice(&CONTEXT_DELTA_SCHEMA_VERSION.to_be_bytes());
    payload[2..10].copy_from_slice(&boot_gen.to_be_bytes());

    let mut private = [0u8; 28];
    private[0..8].copy_from_slice(&principal_pid.to_be_bytes());
    private[8..16].copy_from_slice(&fnv1a_64(norm_scope.as_bytes()).to_be_bytes());
    private[16..20].copy_from_slice(&kinds_mask.to_be_bytes());
    private[20..28].copy_from_slice(&seq.to_be_bytes());
    let key = derive_boot_key(boot_gen, boot_salt);
    xor_private(&key, &mut payload[10..38], &private);

    let mac = compute_mac(&key, &payload);
    let mut out = String::with_capacity(99);
    out.push_str(CURSOR_PREFIX);
    out.push('.');
    push_hex(&mut out, &payload);
    out.push('.');
    push_hex(&mut out, &mac);
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_cursor_raw(
    boot_gen: u64,
    boot_salt: u64,
    head_seq: u64,
    raw: &str,
    principal_pid: u64,
    expected_scope: &str,
    expected_kinds_mask: u32,
) -> Result<ParsedCursor, ResyncReason> {
    let mut parts = raw.trim().split('.');
    let (Some(pfx), Some(p_hex), Some(m_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ResyncReason::CursorMalformed);
    };
    if pfx != CURSOR_PREFIX {
        let is_other_ver = pfx
            .strip_prefix("ctxv")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
        return Err(if is_other_ver {
            ResyncReason::SchemaMismatch
        } else {
            ResyncReason::CursorMalformed
        });
    }

    let (mut payload, mut mac) = ([0u8; CURSOR_PAYLOAD_BYTES], [0u8; CURSOR_MAC_BYTES]);
    if !decode_hex_exact(p_hex, &mut payload) || !decode_hex_exact(m_hex, &mut mac) {
        return Err(ResyncReason::CursorMalformed);
    }

    let schema_version = u16::from_be_bytes([payload[0], payload[1]]);
    let cursor_boot = be_u64(&payload[2..10]);
    if cursor_boot == 0 {
        return Err(ResyncReason::CursorTampered);
    }
    if cursor_boot != boot_gen {
        return Err(ResyncReason::RebootResync);
    }
    let key = derive_boot_key(boot_gen, boot_salt);
    if !ct_eq_8(&mac, &compute_mac(&key, &payload)) {
        return Err(ResyncReason::CursorTampered);
    }
    if schema_version != CONTEXT_DELTA_SCHEMA_VERSION {
        return Err(ResyncReason::SchemaMismatch);
    }

    let mut private = [0u8; 28];
    xor_private(&key, &mut private, &payload[10..38]);
    let cursor_pid = be_u64(&private[0..8]);
    let scope_hash = be_u64(&private[8..16]);
    let kinds_mask = be_u32(&private[16..20]);
    let seq = be_u64(&private[20..28]);

    if cursor_pid != principal_pid {
        return Err(ResyncReason::PrincipalMismatch);
    }
    let norm =
        normalize_workspace_path(expected_scope).unwrap_or_else(|_| String::from(expected_scope));
    if scope_hash != fnv1a_64(norm.as_bytes()) {
        return Err(ResyncReason::ScopeChanged);
    }
    if kinds_mask != expected_kinds_mask {
        return Err(ResyncReason::FilterChanged);
    }
    if seq > head_seq {
        return Err(ResyncReason::CursorTampered);
    }

    Ok(ParsedCursor {
        schema_version,
        boot_gen: cursor_boot,
        principal_pid: cursor_pid,
        scope_hash,
        kinds_mask,
        seq,
    })
}

fn derive_boot_key(boot_gen: u64, boot_salt: u64) -> [u8; 32] {
    let mut m = [0u8; 28];
    m[0..12].copy_from_slice(b"rustic-ctxv1");
    m[12..20].copy_from_slice(&boot_gen.to_be_bytes());
    m[20..28].copy_from_slice(&boot_salt.to_be_bytes());
    sha256(&m)
}

fn xor_private(key: &[u8; 32], dst: &mut [u8], src: &[u8]) {
    let pad = hmac_sha256(key, b"ctxv1-cursor-mask");
    for (d, (s, p)) in dst.iter_mut().zip(src.iter().zip(pad.iter())) {
        *d = *s ^ *p;
    }
}

fn compute_mac(key: &[u8; 32], payload: &[u8; CURSOR_PAYLOAD_BYTES]) -> [u8; CURSOR_MAC_BYTES] {
    let mut msg = [0u8; 9 + CURSOR_PAYLOAD_BYTES];
    msg[0..9].copy_from_slice(b"ctxv1-mac");
    msg[9..].copy_from_slice(payload);
    let digest = hmac_sha256(key, &msg);
    let mut tag = [0u8; CURSOR_MAC_BYTES];
    tag.copy_from_slice(&digest[..CURSOR_MAC_BYTES]);
    tag
}

fn be_u64(s: &[u8]) -> u64 {
    u64::from_be_bytes(s.try_into().unwrap_or([0; 8]))
}

fn be_u32(s: &[u8]) -> u32 {
    u32::from_be_bytes(s.try_into().unwrap_or([0; 4]))
}

fn push_hex(dst: &mut String, bytes: &[u8]) {
    for &b in bytes {
        let _ = write!(dst, "{b:02x}");
    }
}

fn decode_hex_exact(hex: &str, out: &mut [u8]) -> bool {
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || chunks.len() != out.len() {
        return false;
    }
    for (slot, &[hi_b, lo_b]) in out.iter_mut().zip(chunks.iter()) {
        let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) else {
            return false;
        };
        *slot = (hi << 4) | lo;
    }
    true
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn ct_eq_8(a: &[u8; 8], b: &[u8; 8]) -> bool {
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}
