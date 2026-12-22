// SPDX-License-Identifier: Apache-2.0
//! Strict ASN.1 DER X.509 v3 certificate parser and Ed25519 trust-chain verifier.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::curve25519::ed25519_verify;
use crate::error::CryptoError;

/// DER-encoded OID value for `id-Ed25519` (`1.3.101.112`).
pub const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// DER-encoded OID value for `id-at-commonName` (`2.5.4.3`).
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// DER-encoded OID value for `id-ce-subjectAltName` (`2.5.29.17`).
pub const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// DER-encoded OID value for `id-ce-basicConstraints` (`2.5.29.19`).
pub const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_TELETEX_STRING: u8 = 0x14;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CONTEXT_0_CONSTRUCTED: u8 = 0xa0;
const TAG_CONTEXT_1_PRIMITIVE: u8 = 0x81;
const TAG_CONTEXT_2_PRIMITIVE: u8 = 0x82;
const TAG_CONTEXT_3_CONSTRUCTED: u8 = 0xa3;

const MAX_CHAIN_DEPTH: usize = 8;

/// Parsed X.509 certificate fields needed for Ed25519 chain and hostname checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X509Cert {
    /// X.509 version number (`0` = v1, `1` = v2, `2` = v3).
    pub version: u8,
    /// Exact DER TLV bytes of `tbsCertificate` covered by `signature`.
    pub tbs_raw: Vec<u8>,
    /// Raw DER value bytes of the certificate's `signatureAlgorithm` OID.
    pub sig_alg_oid: Vec<u8>,
    /// Signature bytes extracted from `signatureValue` BIT STRING.
    pub signature: Vec<u8>,
    /// Exact DER TLV bytes of `issuer` Name.
    pub issuer_raw: Vec<u8>,
    /// Exact DER TLV bytes of `subject` Name.
    pub subject_raw: Vec<u8>,
    /// Validity `notBefore` as Unix epoch seconds (UTC).
    pub not_before: i64,
    /// Validity `notAfter` as Unix epoch seconds (UTC).
    pub not_after: i64,
    /// Subject Ed25519 32-byte public key when SPKI algorithm is `1.3.101.112`.
    pub spki_ed25519_pubkey: Option<[u8; 32]>,
    /// Whether `BasicConstraints` sets `cA = TRUE`.
    pub is_ca: bool,
    /// Optional `BasicConstraints.pathLenConstraint`.
    pub path_len_constraint: Option<u32>,
    /// `dNSName` (`[2]`) entries extracted from `SubjectAltName`.
    pub san_dns_names: Vec<String>,
    /// Common Name (`2.5.4.3`) extracted from `subject`, used only when SAN is absent.
    pub subject_cn: Option<String>,
}

impl X509Cert {
    /// Strictly parses a single DER-encoded X.509 certificate, rejecting
    /// indefinite lengths, non-minimal DER lengths, and trailing bytes.
    pub fn parse_der(der: &[u8]) -> Result<Self, CryptoError> {
        let mut outer = DerReader::new(der);
        let cert_seq = outer.read_expected(TAG_SEQUENCE)?;
        outer.expect_empty()?;

        let mut cert = DerReader::new(cert_seq);
        let tbs_tlv = cert.read_tlv(TAG_SEQUENCE)?;
        let tbs_raw = tbs_tlv.full.to_vec();
        let outer_sig_oid = parse_algorithm_id(&mut cert)?;
        let signature = cert.read_bit_string_aligned()?.to_vec();
        cert.expect_empty()?;

        let mut tbs = DerReader::new(tbs_tlv.value);

        // Optional [0] EXPLICIT Version DEFAULT v1 (0).
        let version = if tbs.peek_tag() == Some(TAG_CONTEXT_0_CONSTRUCTED) {
            let ver_wrap = tbs.read_expected(TAG_CONTEXT_0_CONSTRUCTED)?;
            let mut ver_reader = DerReader::new(ver_wrap);
            let ver_bytes = ver_reader.read_expected(TAG_INTEGER)?;
            ver_reader.expect_empty()?;
            if ver_bytes.len() != 1 || ver_bytes[0] > 2 {
                return Err(CryptoError::InvalidDer);
            }
            ver_bytes[0]
        } else {
            0
        };

        // serialNumber INTEGER (must be non-empty).
        let serial = tbs.read_expected(TAG_INTEGER)?;
        if serial.is_empty() {
            return Err(CryptoError::InvalidDer);
        }

        // tbs.signature AlgorithmIdentifier must match outer signatureAlgorithm.
        let inner_sig_oid = parse_algorithm_id(&mut tbs)?;
        if inner_sig_oid != outer_sig_oid {
            return Err(CryptoError::InvalidDer);
        }

        // issuer Name
        let issuer_tlv = tbs.read_tlv(TAG_SEQUENCE)?;
        let issuer_raw = issuer_tlv.full.to_vec();

        // validity SEQUENCE { notBefore, notAfter }
        let validity_seq = tbs.read_expected(TAG_SEQUENCE)?;
        let (not_before, not_after) = parse_validity(validity_seq)?;

        // subject Name
        let subject_tlv = tbs.read_tlv(TAG_SEQUENCE)?;
        let subject_raw = subject_tlv.full.to_vec();
        let subject_cn = extract_common_name(subject_tlv.value)?;

        // subjectPublicKeyInfo SEQUENCE
        let spki_seq = tbs.read_expected(TAG_SEQUENCE)?;
        let spki_ed25519_pubkey = parse_spki(spki_seq)?;

        // Optional issuerUniqueID [1] IMPLICIT BIT STRING (v2/v3 only)
        if tbs.peek_tag() == Some(TAG_CONTEXT_1_PRIMITIVE) {
            if version < 1 {
                return Err(CryptoError::InvalidDer);
            }
            let _ = tbs.read_expected(TAG_CONTEXT_1_PRIMITIVE)?;
        }

        // Optional subjectUniqueID [2] IMPLICIT BIT STRING (v2/v3 only)
        if tbs.peek_tag() == Some(TAG_CONTEXT_2_PRIMITIVE) {
            if version < 1 {
                return Err(CryptoError::InvalidDer);
            }
            let _ = tbs.read_expected(TAG_CONTEXT_2_PRIMITIVE)?;
        }

        // Optional extensions [3] EXPLICIT Extensions (v3 only)
        let mut is_ca = false;
        let mut path_len_constraint = None;
        let mut san_dns_names = Vec::new();

        if tbs.peek_tag() == Some(TAG_CONTEXT_3_CONSTRUCTED) {
            if version < 2 {
                return Err(CryptoError::InvalidDer);
            }
            let ext_wrap = tbs.read_expected(TAG_CONTEXT_3_CONSTRUCTED)?;
            let mut wrap_reader = DerReader::new(ext_wrap);
            let ext_seq = wrap_reader.read_expected(TAG_SEQUENCE)?;
            wrap_reader.expect_empty()?;
            parse_extensions(
                ext_seq,
                &mut is_ca,
                &mut path_len_constraint,
                &mut san_dns_names,
            )?;
        }

        tbs.expect_empty()?;

        Ok(Self {
            version,
            tbs_raw,
            sig_alg_oid: outer_sig_oid,
            signature,
            issuer_raw,
            subject_raw,
            not_before,
            not_after,
            spki_ed25519_pubkey,
            is_ca,
            path_len_constraint,
            san_dns_names,
            subject_cn,
        })
    }

    /// Checks whether this certificate matches `hostname` using SAN `dNSName`
    /// entries when present, or `subject_cn` as RFC 6125 fallback.
    pub fn matches_hostname(&self, hostname: &str) -> bool {
        if !self.san_dns_names.is_empty() {
            return self
                .san_dns_names
                .iter()
                .any(|pattern| dns_name_matches(pattern, hostname));
        }
        if let Some(cn) = &self.subject_cn {
            return dns_name_matches(cn, hostname);
        }
        false
    }
}

/// Verifies an X.509 v3 Ed25519 certificate chain from `leaf_der` through optional
/// `intermediates_der` up to an explicitly installed trust anchor CA in
/// `trust_anchors_der`, enforcing validity windows at `now_unix_secs` and DNS
/// hostname matching for `hostname`.
pub fn verify_chain(
    leaf_der: &[u8],
    intermediates_der: &[&[u8]],
    trust_anchors_der: &[&[u8]],
    hostname: &str,
    now_unix_secs: i64,
) -> Result<X509Cert, CryptoError> {
    let leaf = X509Cert::parse_der(leaf_der)?;

    if trust_anchors_der.is_empty() {
        return Err(CryptoError::UntrustedCa);
    }

    let mut anchors = Vec::with_capacity(trust_anchors_der.len());
    for anchor_der in trust_anchors_der {
        anchors.push(X509Cert::parse_der(anchor_der)?);
    }

    let mut intermediates = Vec::with_capacity(intermediates_der.len());
    for inter_der in intermediates_der {
        intermediates.push(X509Cert::parse_der(inter_der)?);
    }

    // Build and cryptographically verify path: [leaf, inter_0, ..., anchor].
    let mut chain: Vec<&X509Cert> = Vec::with_capacity(MAX_CHAIN_DEPTH + 1);
    chain.push(&leaf);
    let mut used_inter = vec![false; intermediates.len()];
    let mut anchored = false;
    let mut saw_sig_failure = false;
    let mut saw_non_ca_anchor = false;

    for _ in 0..=MAX_CHAIN_DEPTH {
        let current = *chain.last().ok_or(CryptoError::BadCertChain)?;

        // Prefer terminating at a trusted CA anchor.
        for anchor in &anchors {
            if anchor.subject_raw != current.issuer_raw {
                continue;
            }
            if !anchor.is_ca {
                saw_non_ca_anchor = true;
                continue;
            }
            match verify_ed25519_cert_sig(current, anchor) {
                Ok(()) => {
                    chain.push(anchor);
                    anchored = true;
                    break;
                }
                Err(CryptoError::InvalidSignature) => {
                    saw_sig_failure = true;
                }
                Err(err) => return Err(err),
            }
        }
        if anchored {
            break;
        }

        // Otherwise step through a valid non-self-signed CA intermediate.
        let mut next_inter: Option<usize> = None;
        for (idx, inter) in intermediates.iter().enumerate() {
            if used_inter[idx] {
                continue;
            }
            if !inter.is_ca || inter.subject_raw != current.issuer_raw {
                continue;
            }
            if inter.subject_raw == inter.issuer_raw {
                continue;
            }
            if verify_ed25519_cert_sig(current, inter).is_ok() {
                next_inter = Some(idx);
                break;
            }
        }

        if let Some(idx) = next_inter {
            used_inter[idx] = true;
            chain.push(&intermediates[idx]);
        } else {
            break;
        }
    }

    if !anchored {
        if saw_sig_failure {
            return Err(CryptoError::InvalidSignature);
        }
        if saw_non_ca_anchor {
            return Err(CryptoError::BadCertChain);
        }
        return Err(CryptoError::UntrustedCa);
    }

    // Enforce BasicConstraints.pathLenConstraint for every CA in the chain.
    for (idx, cert) in chain.iter().enumerate().skip(1) {
        let sub_ca_count = idx - 1;
        if let Some(max_path_len) = cert.path_len_constraint
            && sub_ca_count > max_path_len as usize
        {
            return Err(CryptoError::BadCertChain);
        }
    }

    // Enforce notBefore <= now_unix_secs <= notAfter on every certificate in chain.
    for cert in &chain {
        if now_unix_secs < cert.not_before {
            return Err(CryptoError::CertNotYetValid);
        }
        if now_unix_secs > cert.not_after {
            return Err(CryptoError::CertExpired);
        }
    }

    // Enforce DNS hostname matching on the leaf certificate.
    if !leaf.matches_hostname(hostname) {
        return Err(CryptoError::HostnameMismatch);
    }

    Ok(leaf)
}

/// Checks whether a certificate DNS name `pattern` matches `hostname`.
///
/// Supports case-insensitive exact matches and single-label left-most wildcards
/// of the form `*.example.com` (requiring at least two labels after `*.`).
pub fn dns_name_matches(pattern: &str, hostname: &str) -> bool {
    let pattern = pattern.trim_end_matches('.');
    let hostname = hostname.trim_end_matches('.');
    if pattern.is_empty() || hostname.is_empty() {
        return false;
    }
    if !pattern.is_ascii() || !hostname.is_ascii() {
        return false;
    }

    if let Some(rest) = pattern.strip_prefix("*.") {
        // Reject additional wildcards and top-level wildcards such as `*.com`.
        if rest.contains('*') || !rest.contains('.') {
            return false;
        }
        let Some(dot_idx) = hostname.find('.') else {
            return false;
        };
        if dot_idx == 0 {
            return false;
        }
        let host_rest = &hostname[dot_idx + 1..];
        return host_rest.eq_ignore_ascii_case(rest);
    }

    if pattern.contains('*') {
        return false;
    }
    pattern.eq_ignore_ascii_case(hostname)
}

fn verify_ed25519_cert_sig(child: &X509Cert, issuer: &X509Cert) -> Result<(), CryptoError> {
    if child.sig_alg_oid != OID_ED25519 {
        return Err(CryptoError::Unsupported);
    }
    let pubkey = issuer.spki_ed25519_pubkey.ok_or(CryptoError::Unsupported)?;
    if child.signature.len() != 64 {
        return Err(CryptoError::InvalidSignature);
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&child.signature);
    ed25519_verify(&pubkey, &child.tbs_raw, &sig)
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
}

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn expect_empty(&self) -> Result<(), CryptoError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(CryptoError::InvalidDer)
        }
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_any_tlv(&mut self) -> Result<DerTlv<'a>, CryptoError> {
        let start = self.pos;
        let tag = *self.data.get(self.pos).ok_or(CryptoError::InvalidDer)?;
        // Reject high-tag-number multi-octet tags.
        if (tag & 0x1f) == 0x1f {
            return Err(CryptoError::InvalidDer);
        }
        self.pos += 1;

        let len_byte = *self.data.get(self.pos).ok_or(CryptoError::InvalidDer)?;
        self.pos += 1;

        let len = if (len_byte & 0x80) == 0 {
            usize::from(len_byte)
        } else {
            let num_octets = usize::from(len_byte & 0x7f);
            // Reject indefinite length (0x80) and > 4-byte lengths.
            if num_octets == 0 || num_octets > 4 {
                return Err(CryptoError::InvalidDer);
            }
            let len_end = self
                .pos
                .checked_add(num_octets)
                .ok_or(CryptoError::InvalidDer)?;
            let len_bytes = self
                .data
                .get(self.pos..len_end)
                .ok_or(CryptoError::InvalidDer)?;
            // DER requires minimal length encoding (no leading zero byte).
            if len_bytes[0] == 0 {
                return Err(CryptoError::InvalidDer);
            }
            let mut decoded = 0usize;
            for &b in len_bytes {
                decoded = (decoded << 8) | usize::from(b);
            }
            // DER forbids long-form encoding for lengths < 128.
            if decoded < 128 {
                return Err(CryptoError::InvalidDer);
            }
            self.pos += num_octets;
            decoded
        };

        let end = self.pos.checked_add(len).ok_or(CryptoError::InvalidDer)?;
        if end > self.data.len() {
            return Err(CryptoError::InvalidDer);
        }

        let value = &self.data[self.pos..end];
        let full = &self.data[start..end];
        self.pos = end;
        Ok(DerTlv { tag, full, value })
    }

    fn read_tlv(&mut self, expected_tag: u8) -> Result<DerTlv<'a>, CryptoError> {
        let tlv = self.read_any_tlv()?;
        if tlv.tag != expected_tag {
            return Err(CryptoError::InvalidDer);
        }
        Ok(tlv)
    }

    fn read_expected(&mut self, expected_tag: u8) -> Result<&'a [u8], CryptoError> {
        Ok(self.read_tlv(expected_tag)?.value)
    }

    fn read_bit_string_aligned(&mut self) -> Result<&'a [u8], CryptoError> {
        let raw = self.read_expected(TAG_BIT_STRING)?;
        if raw.is_empty() || raw[0] != 0 {
            return Err(CryptoError::InvalidDer);
        }
        Ok(&raw[1..])
    }
}

fn parse_algorithm_id(reader: &mut DerReader<'_>) -> Result<Vec<u8>, CryptoError> {
    let seq = reader.read_expected(TAG_SEQUENCE)?;
    let mut alg = DerReader::new(seq);
    let oid = alg.read_expected(TAG_OID)?;
    if oid.is_empty() {
        return Err(CryptoError::InvalidDer);
    }
    if oid == OID_ED25519 {
        // RFC 8410 Section 3: id-Ed25519 parameters MUST be absent.
        alg.expect_empty()?;
    } else if !alg.is_empty() {
        let _ = alg.read_any_tlv()?;
        alg.expect_empty()?;
    }
    Ok(oid.to_vec())
}

fn parse_spki(spki_seq: &[u8]) -> Result<Option<[u8; 32]>, CryptoError> {
    let mut spki = DerReader::new(spki_seq);
    let oid = parse_algorithm_id(&mut spki)?;
    let key_bits = spki.read_bit_string_aligned()?;
    spki.expect_empty()?;

    if oid == OID_ED25519 {
        if key_bits.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(key_bits);
        Ok(Some(pk))
    } else {
        Ok(None)
    }
}

fn parse_validity(validity_seq: &[u8]) -> Result<(i64, i64), CryptoError> {
    let mut reader = DerReader::new(validity_seq);
    let not_before = parse_time(&mut reader)?;
    let not_after = parse_time(&mut reader)?;
    reader.expect_empty()?;
    Ok((not_before, not_after))
}

fn parse_time(reader: &mut DerReader<'_>) -> Result<i64, CryptoError> {
    let tlv = reader.read_any_tlv()?;
    match tlv.tag {
        TAG_UTC_TIME => parse_utc_time(tlv.value),
        TAG_GENERALIZED_TIME => parse_generalized_time(tlv.value),
        _ => Err(CryptoError::InvalidDer),
    }
}

fn parse_utc_time(bytes: &[u8]) -> Result<i64, CryptoError> {
    // RFC 5280 Section 4.1.2.5.1: YYMMDDHHMMSSZ (13 bytes).
    if bytes.len() != 13 || bytes[12] != b'Z' {
        return Err(CryptoError::InvalidDer);
    }
    let yy = parse_digits_2(&bytes[0..2])?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month = parse_digits_2(&bytes[2..4])?;
    let day = parse_digits_2(&bytes[4..6])?;
    let hour = parse_digits_2(&bytes[6..8])?;
    let minute = parse_digits_2(&bytes[8..10])?;
    let second = parse_digits_2(&bytes[10..12])?;
    datetime_to_unix(year, month, day, hour, minute, second)
}

fn parse_generalized_time(bytes: &[u8]) -> Result<i64, CryptoError> {
    // RFC 5280 Section 4.1.2.5.2: YYYYMMDDHHMMSSZ (15 bytes).
    if bytes.len() != 15 || bytes[14] != b'Z' {
        return Err(CryptoError::InvalidDer);
    }
    let century = parse_digits_2(&bytes[0..2])?;
    let yy = parse_digits_2(&bytes[2..4])?;
    let year = century * 100 + yy;
    let month = parse_digits_2(&bytes[4..6])?;
    let day = parse_digits_2(&bytes[6..8])?;
    let hour = parse_digits_2(&bytes[8..10])?;
    let minute = parse_digits_2(&bytes[10..12])?;
    let second = parse_digits_2(&bytes[12..14])?;
    datetime_to_unix(year, month, day, hour, minute, second)
}

fn parse_digits_2(slice: &[u8]) -> Result<u32, CryptoError> {
    let d0 = slice[0];
    let d1 = slice[1];
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() {
        return Err(CryptoError::InvalidDer);
    }
    Ok(u32::from(d0 - b'0') * 10 + u32::from(d1 - b'0'))
}

fn datetime_to_unix(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<i64, CryptoError> {
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(CryptoError::InvalidDer);
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(CryptoError::InvalidDer);
    }
    let days = days_from_civil(i64::from(year), month, day);
    Ok(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-date to Unix epoch day count (`1970-01-01 => 0`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let doy = (153 * if m > 2 { m - 3 } else { m + 9 } + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn extract_common_name(name_seq: &[u8]) -> Result<Option<String>, CryptoError> {
    let mut rdns = DerReader::new(name_seq);
    let mut cn = None;

    while !rdns.is_empty() {
        let set_val = rdns.read_expected(TAG_SET)?;
        let mut atvs = DerReader::new(set_val);
        while !atvs.is_empty() {
            let atv_val = atvs.read_expected(TAG_SEQUENCE)?;
            let mut atv = DerReader::new(atv_val);
            let oid = atv.read_expected(TAG_OID)?;
            let val = atv.read_any_tlv()?;
            atv.expect_empty()?;

            if oid == OID_COMMON_NAME {
                match val.tag {
                    TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING
                    | TAG_TELETEX_STRING => {
                        let s =
                            core::str::from_utf8(val.value).map_err(|_| CryptoError::InvalidDer)?;
                        cn = Some(s.to_string());
                    }
                    _ => return Err(CryptoError::InvalidDer),
                }
            }
        }
    }

    Ok(cn)
}

fn parse_extensions(
    ext_seq: &[u8],
    is_ca: &mut bool,
    path_len_constraint: &mut Option<u32>,
    san_dns_names: &mut Vec<String>,
) -> Result<(), CryptoError> {
    let mut reader = DerReader::new(ext_seq);
    let mut seen_bc = false;
    let mut seen_san = false;

    while !reader.is_empty() {
        let ext_val = reader.read_expected(TAG_SEQUENCE)?;
        let mut ext = DerReader::new(ext_val);
        let oid = ext.read_expected(TAG_OID)?;

        if ext.peek_tag() == Some(TAG_BOOLEAN) {
            let crit = ext.read_expected(TAG_BOOLEAN)?;
            if crit.len() != 1 || (crit[0] != 0x00 && crit[0] != 0xff) {
                return Err(CryptoError::InvalidDer);
            }
        }

        let extn_value = ext.read_expected(TAG_OCTET_STRING)?;
        ext.expect_empty()?;

        if oid == OID_BASIC_CONSTRAINTS {
            if seen_bc {
                return Err(CryptoError::InvalidDer);
            }
            seen_bc = true;
            parse_basic_constraints(extn_value, is_ca, path_len_constraint)?;
        } else if oid == OID_SUBJECT_ALT_NAME {
            if seen_san {
                return Err(CryptoError::InvalidDer);
            }
            seen_san = true;
            parse_subject_alt_name(extn_value, san_dns_names)?;
        }
    }

    Ok(())
}

fn parse_basic_constraints(
    extn_value: &[u8],
    is_ca: &mut bool,
    path_len_constraint: &mut Option<u32>,
) -> Result<(), CryptoError> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.read_expected(TAG_SEQUENCE)?;
    outer.expect_empty()?;

    let mut bc = DerReader::new(seq);
    if bc.peek_tag() == Some(TAG_BOOLEAN) {
        let ca_bytes = bc.read_expected(TAG_BOOLEAN)?;
        if ca_bytes.len() != 1 || (ca_bytes[0] != 0x00 && ca_bytes[0] != 0xff) {
            return Err(CryptoError::InvalidDer);
        }
        *is_ca = ca_bytes[0] == 0xff;
    }
    if bc.peek_tag() == Some(TAG_INTEGER) {
        let int_bytes = bc.read_expected(TAG_INTEGER)?;
        *path_len_constraint = Some(parse_non_negative_u32(int_bytes)?);
    }
    bc.expect_empty()?;
    Ok(())
}

fn parse_non_negative_u32(bytes: &[u8]) -> Result<u32, CryptoError> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err(CryptoError::InvalidDer);
    }
    let slice = if bytes.len() > 1 && bytes[0] == 0x00 {
        if (bytes[1] & 0x80) == 0 {
            return Err(CryptoError::InvalidDer);
        }
        &bytes[1..]
    } else {
        bytes
    };
    if slice.len() > 4 {
        return Err(CryptoError::InvalidDer);
    }
    let mut val = 0u32;
    for &b in slice {
        val = (val << 8) | u32::from(b);
    }
    Ok(val)
}

fn parse_subject_alt_name(
    extn_value: &[u8],
    san_dns_names: &mut Vec<String>,
) -> Result<(), CryptoError> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.read_expected(TAG_SEQUENCE)?;
    outer.expect_empty()?;

    let mut names = DerReader::new(seq);
    while !names.is_empty() {
        let gn = names.read_any_tlv()?;
        if gn.tag == TAG_CONTEXT_2_PRIMITIVE {
            let dns = core::str::from_utf8(gn.value).map_err(|_| CryptoError::InvalidDer)?;
            if !dns.is_ascii() {
                return Err(CryptoError::InvalidDer);
            }
            san_dns_names.push(dns.to_string());
        }
    }
    Ok(())
}
