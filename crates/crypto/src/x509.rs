// SPDX-License-Identifier: Apache-2.0
//! Strict ASN.1 DER X.509 v3 certificate parser, PEM/DER CA bundle loader, and
//! Ed25519 / ECDSA P-256 / ECDSA P-384 / RSA (SHA-256/384/512) trust-chain verifier.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha384};

use crate::curve25519::ed25519_verify;
use crate::error::CryptoError;
use crate::hmac::sha256;
use crate::p256::{ecdsa_p256_verify_der, ecdsa_p256_verify_digest_der, parse_p256_public_key};
use crate::p384::{ecdsa_p384_verify_der, ecdsa_p384_verify_digest_der, parse_p384_public_key};
use crate::rsa::RsaPublicKey;

/// DER-encoded OID value for `id-Ed25519` (`1.3.101.112`).
pub const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// DER-encoded OID value for `id-ecPublicKey` (`1.2.840.10045.2.1`).
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// DER-encoded OID value for `secp256r1` / `prime256v1` (`1.2.840.10045.3.1.7`).
pub const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// DER-encoded OID value for `secp384r1` (`1.3.132.0.34`).
pub const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// DER-encoded OID value for `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`).
pub const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// DER-encoded OID value for `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`).
pub const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// DER-encoded OID value for `rsaEncryption` (`1.2.840.113549.1.1.1`).
pub const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// DER-encoded OID value for `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`).
pub const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

/// DER-encoded OID value for `sha384WithRSAEncryption` (`1.2.840.113549.1.1.12`).
pub const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];

/// DER-encoded OID value for `sha512WithRSAEncryption` (`1.2.840.113549.1.1.13`).
pub const OID_SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];

/// DER-encoded OID value for `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`).
pub const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

/// DER-encoded OID value for `id-sha256` (`2.16.840.1.101.3.4.2.1`).
pub const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// DER-encoded OID value for `id-sha384` (`2.16.840.1.101.3.4.2.2`).
pub const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];

/// DER-encoded OID value for `id-sha512` (`2.16.840.1.101.3.4.2.3`).
pub const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// DER-encoded OID value for `id-mgf1` (`1.2.840.113549.1.1.8`).
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];

const MAX_CA_BUNDLE_CERTS: usize = 64;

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
const TAG_CONTEXT_7_PRIMITIVE: u8 = 0x87;

const MAX_CHAIN_DEPTH: usize = 8;
const MAX_CHAIN_SEARCH_STEPS: usize = 64;

/// Supported X.509 subject public key algorithms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectPublicKey {
    /// RFC 8410 Ed25519 32-byte public key.
    Ed25519([u8; 32]),
    /// Uncompressed 65-byte SEC1 NIST P-256 (`secp256r1`) public key.
    EcdsaP256([u8; 65]),
    /// Uncompressed 97-byte SEC1 NIST P-384 (`secp384r1`) public key.
    EcdsaP384([u8; 97]),
    /// Validated RSA public key (1024..=4096 bits).
    Rsa(RsaPublicKey),
}

/// Parsed X.509 certificate fields needed for chain and hostname verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X509Cert {
    /// X.509 version number (`0` = v1, `1` = v2, `2` = v3).
    pub version: u8,
    /// Exact DER TLV bytes of `tbsCertificate` covered by `signature`.
    pub tbs_raw: Vec<u8>,
    /// Raw DER value bytes of the certificate's `signatureAlgorithm` OID.
    pub sig_alg_oid: Vec<u8>,
    /// Optional raw DER TLV bytes of `signatureAlgorithm` parameters (e.g. `RSASSA-PSS-params`).
    pub sig_alg_params: Option<Vec<u8>>,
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
    /// Parsed subject public key (Ed25519, ECDSA P-256, ECDSA P-384, or RSA).
    pub spki_key: Option<SubjectPublicKey>,
    /// Whether `BasicConstraints` sets `cA = TRUE`.
    pub is_ca: bool,
    /// Optional `BasicConstraints.pathLenConstraint`.
    pub path_len_constraint: Option<u32>,
    /// `dNSName` (`[2]`) entries extracted from `SubjectAltName`.
    pub san_dns_names: Vec<String>,
    /// `iPAddress` (`[7]`) raw 4-byte IPv4 or 16-byte IPv6 entries extracted from `SubjectAltName`.
    pub san_ip_addrs: Vec<Vec<u8>>,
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
        let (outer_sig_oid, outer_sig_params) = parse_algorithm_id(&mut cert)?;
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
        let (inner_sig_oid, inner_sig_params) = parse_algorithm_id(&mut tbs)?;
        if inner_sig_oid != outer_sig_oid || inner_sig_params != outer_sig_params {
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
        let spki_key = parse_spki(spki_seq)?;
        let spki_ed25519_pubkey = match &spki_key {
            Some(SubjectPublicKey::Ed25519(pk)) => Some(*pk),
            _ => None,
        };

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
        let mut san_ip_addrs = Vec::new();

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
                &mut san_ip_addrs,
            )?;
        }

        tbs.expect_empty()?;

        Ok(Self {
            version,
            tbs_raw,
            sig_alg_oid: outer_sig_oid,
            sig_alg_params: outer_sig_params,
            signature,
            issuer_raw,
            subject_raw,
            not_before,
            not_after,
            spki_ed25519_pubkey,
            spki_key,
            is_ca,
            path_len_constraint,
            san_dns_names,
            san_ip_addrs,
            subject_cn,
        })
    }

    /// Checks whether this certificate matches `hostname` using SAN `iPAddress` (`[7]`)
    /// for IPv4/IPv6 literals, SAN `dNSName` (`[2]`) entries when present, or `subject_cn`
    /// as RFC 6125 fallback when no SAN entries exist.
    pub fn matches_hostname(&self, hostname: &str) -> bool {
        let bare = hostname
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(hostname);
        if let Some(ip_octets) = parse_ip_literal_octets(bare) {
            return self
                .san_ip_addrs
                .iter()
                .any(|entry| entry.as_slice() == ip_octets.as_slice());
        }
        if !self.san_dns_names.is_empty() || !self.san_ip_addrs.is_empty() {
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

/// Verifies an X.509 v3 certificate chain from `leaf_der` through optional
/// `intermediates_der` up to an explicitly installed trust anchor CA in
/// `trust_anchors_der`, supporting direct anchors and cross-signed multi-intermediate
/// paths, while enforcing `BasicConstraints`, validity windows at `now_unix_secs`,
/// and DNS/IP hostname matching for `hostname`.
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

    let mut chain: Vec<&X509Cert> = Vec::with_capacity(MAX_CHAIN_DEPTH + 2);
    chain.push(&leaf);
    let mut used_inter = vec![false; intermediates.len()];
    let mut search = ChainSearchState::default();

    let found = search_verified_chain(
        &mut chain,
        &intermediates,
        &mut used_inter,
        &anchors,
        now_unix_secs,
        &mut search,
    )?;

    if !found {
        if let Some(err) = search.first_chain_err {
            return Err(err);
        }
        if search.saw_sig_failure {
            return Err(CryptoError::InvalidSignature);
        }
        if search.saw_unsupported {
            return Err(CryptoError::Unsupported);
        }
        if search.saw_non_ca_anchor {
            return Err(CryptoError::BadCertChain);
        }
        return Err(CryptoError::UntrustedCa);
    }

    // Enforce DNS/IP hostname matching on the leaf certificate.
    if !leaf.matches_hostname(hostname) {
        return Err(CryptoError::HostnameMismatch);
    }

    Ok(leaf)
}

#[derive(Default)]
struct ChainSearchState {
    steps: usize,
    first_chain_err: Option<CryptoError>,
    saw_sig_failure: bool,
    saw_unsupported: bool,
    saw_non_ca_anchor: bool,
}

fn validate_chain_constraints(chain: &[&X509Cert], now_unix_secs: i64) -> Result<(), CryptoError> {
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
    for cert in chain {
        if now_unix_secs < cert.not_before {
            return Err(CryptoError::CertNotYetValid);
        }
        if now_unix_secs > cert.not_after {
            return Err(CryptoError::CertExpired);
        }
    }
    Ok(())
}

fn search_verified_chain<'a>(
    chain: &mut Vec<&'a X509Cert>,
    intermediates: &'a [X509Cert],
    used_inter: &mut [bool],
    anchors: &'a [X509Cert],
    now_unix_secs: i64,
    state: &mut ChainSearchState,
) -> Result<bool, CryptoError> {
    if state.steps >= MAX_CHAIN_SEARCH_STEPS {
        return Ok(false);
    }
    state.steps += 1;

    let current = *chain.last().ok_or(CryptoError::BadCertChain)?;

    // Prefer terminating directly at a trusted CA anchor before walking intermediates.
    for anchor in anchors {
        if anchor.subject_raw != current.issuer_raw {
            continue;
        }
        if !anchor.is_ca {
            state.saw_non_ca_anchor = true;
            continue;
        }
        match verify_cert_sig(current, anchor) {
            Ok(()) => {
                chain.push(anchor);
                match validate_chain_constraints(chain, now_unix_secs) {
                    Ok(()) => return Ok(true),
                    Err(err) => {
                        if state.first_chain_err.is_none() {
                            state.first_chain_err = Some(err);
                        }
                        chain.pop();
                    }
                }
            }
            Err(CryptoError::InvalidSignature) => state.saw_sig_failure = true,
            Err(CryptoError::Unsupported) => state.saw_unsupported = true,
            Err(err) => return Err(err),
        }
    }

    if chain.len() > MAX_CHAIN_DEPTH {
        return Ok(false);
    }

    // Otherwise try each unused non-self-signed CA intermediate whose subject matches issuer.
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
        match verify_cert_sig(current, inter) {
            Ok(()) => {
                used_inter[idx] = true;
                chain.push(inter);
                let found = search_verified_chain(
                    chain,
                    intermediates,
                    used_inter,
                    anchors,
                    now_unix_secs,
                    state,
                )?;
                if found {
                    return Ok(true);
                }
                chain.pop();
                used_inter[idx] = false;
            }
            Err(CryptoError::InvalidSignature) => state.saw_sig_failure = true,
            Err(CryptoError::Unsupported) => state.saw_unsupported = true,
            Err(err) => return Err(err),
        }
    }

    Ok(false)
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

fn verify_cert_sig(child: &X509Cert, issuer: &X509Cert) -> Result<(), CryptoError> {
    let issuer_key = issuer.spki_key.as_ref().ok_or(CryptoError::Unsupported)?;
    if child.sig_alg_oid == OID_ED25519 {
        let SubjectPublicKey::Ed25519(pubkey) = issuer_key else {
            return Err(CryptoError::InvalidSignature);
        };
        if child.signature.len() != 64 {
            return Err(CryptoError::InvalidSignature);
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&child.signature);
        ed25519_verify(pubkey, &child.tbs_raw, &sig)
    } else if child.sig_alg_oid == OID_ECDSA_WITH_SHA256 {
        match issuer_key {
            SubjectPublicKey::EcdsaP256(pubkey) => {
                ecdsa_p256_verify_der(pubkey, &child.tbs_raw, &child.signature)
            }
            SubjectPublicKey::EcdsaP384(pubkey) => {
                let digest = sha256(&child.tbs_raw);
                ecdsa_p384_verify_digest_der(pubkey, &digest, &child.signature)
            }
            _ => Err(CryptoError::InvalidSignature),
        }
    } else if child.sig_alg_oid == OID_ECDSA_WITH_SHA384 {
        match issuer_key {
            SubjectPublicKey::EcdsaP384(pubkey) => {
                ecdsa_p384_verify_der(pubkey, &child.tbs_raw, &child.signature)
            }
            SubjectPublicKey::EcdsaP256(pubkey) => {
                // FIPS 186-4 Section 6.4: P-256 uses leftmost 32 bytes of SHA-384 digest.
                let digest: [u8; 48] = Sha384::digest(&child.tbs_raw).into();
                ecdsa_p256_verify_digest_der(pubkey, &digest, &child.signature)
            }
            _ => Err(CryptoError::InvalidSignature),
        }
    } else if child.sig_alg_oid == OID_SHA256_WITH_RSA {
        let SubjectPublicKey::Rsa(rsa_key) = issuer_key else {
            return Err(CryptoError::InvalidSignature);
        };
        rsa_key.verify_pkcs1_sha256(&child.tbs_raw, &child.signature)
    } else if child.sig_alg_oid == OID_SHA384_WITH_RSA {
        let SubjectPublicKey::Rsa(rsa_key) = issuer_key else {
            return Err(CryptoError::InvalidSignature);
        };
        rsa_key.verify_pkcs1_sha384(&child.tbs_raw, &child.signature)
    } else if child.sig_alg_oid == OID_SHA512_WITH_RSA {
        let SubjectPublicKey::Rsa(rsa_key) = issuer_key else {
            return Err(CryptoError::InvalidSignature);
        };
        rsa_key.verify_pkcs1_sha512(&child.tbs_raw, &child.signature)
    } else if child.sig_alg_oid == OID_RSASSA_PSS {
        let SubjectPublicKey::Rsa(rsa_key) = issuer_key else {
            return Err(CryptoError::InvalidSignature);
        };
        let (pss_hash, salt_len) = parse_rsa_pss_params(child.sig_alg_params.as_deref())?;
        match pss_hash {
            RsaPssHash::Sha256 => {
                rsa_key.verify_pss_sha256(&child.tbs_raw, &child.signature, salt_len)
            }
            RsaPssHash::Sha384 => {
                rsa_key.verify_pss_sha384(&child.tbs_raw, &child.signature, salt_len)
            }
            RsaPssHash::Sha512 => {
                rsa_key.verify_pss_sha512(&child.tbs_raw, &child.signature, salt_len)
            }
        }
    } else {
        Err(CryptoError::Unsupported)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RsaPssHash {
    Sha256,
    Sha384,
    Sha512,
}

fn rsa_pss_hash_from_oid(oid: &[u8]) -> Option<RsaPssHash> {
    if oid == OID_SHA256 {
        Some(RsaPssHash::Sha256)
    } else if oid == OID_SHA384 {
        Some(RsaPssHash::Sha384)
    } else if oid == OID_SHA512 {
        Some(RsaPssHash::Sha512)
    } else {
        None
    }
}

/// Validates RFC 4055 `RSASSA-PSS-params` requiring matching SHA-256/384/512 hash
/// and MGF1 hash algorithms, and returns `(hash_alg, saltLength)`.
fn parse_rsa_pss_params(params: Option<&[u8]>) -> Result<(RsaPssHash, usize), CryptoError> {
    let raw = params.ok_or(CryptoError::Unsupported)?;
    let mut outer = DerReader::new(raw);
    let seq = outer.read_expected(TAG_SEQUENCE)?;
    outer.expect_empty()?;

    let mut r = DerReader::new(seq);
    let mut hash_alg: Option<RsaPssHash> = None;
    let mut mgf_hash_alg: Option<RsaPssHash> = None;
    let mut salt_len: usize = 20;

    // [0] hashAlgorithm AlgorithmIdentifier
    if r.peek_tag() == Some(TAG_CONTEXT_0_CONSTRUCTED) {
        let wrap = r.read_expected(TAG_CONTEXT_0_CONSTRUCTED)?;
        let mut wr = DerReader::new(wrap);
        let (oid, _) = parse_algorithm_id(&mut wr)?;
        wr.expect_empty()?;
        hash_alg = Some(rsa_pss_hash_from_oid(&oid).ok_or(CryptoError::Unsupported)?);
    }
    // [1] maskGenAlgorithm AlgorithmIdentifier (must be MGF1 with matching SHA-256/384/512)
    if r.peek_tag() == Some(0xa1) {
        let wrap = r.read_expected(0xa1)?;
        let mut wr = DerReader::new(wrap);
        let (oid, mgf_param) = parse_algorithm_id(&mut wr)?;
        wr.expect_empty()?;
        if oid != OID_MGF1 {
            return Err(CryptoError::Unsupported);
        }
        let param_raw = mgf_param.ok_or(CryptoError::Unsupported)?;
        let mut pr = DerReader::new(&param_raw);
        let (mgf_hash_oid, _) = parse_algorithm_id(&mut pr)?;
        pr.expect_empty()?;
        mgf_hash_alg = Some(rsa_pss_hash_from_oid(&mgf_hash_oid).ok_or(CryptoError::Unsupported)?);
    }
    // [2] saltLength INTEGER DEFAULT 20
    if r.peek_tag() == Some(0xa2) {
        let wrap = r.read_expected(0xa2)?;
        let mut wr = DerReader::new(wrap);
        let int_bytes = wr.read_expected(TAG_INTEGER)?;
        wr.expect_empty()?;
        salt_len = parse_non_negative_u32(int_bytes)? as usize;
    }
    // [3] trailerField INTEGER DEFAULT 1
    if r.peek_tag() == Some(TAG_CONTEXT_3_CONSTRUCTED) {
        let wrap = r.read_expected(TAG_CONTEXT_3_CONSTRUCTED)?;
        let mut wr = DerReader::new(wrap);
        let int_bytes = wr.read_expected(TAG_INTEGER)?;
        wr.expect_empty()?;
        if parse_non_negative_u32(int_bytes)? != 1 {
            return Err(CryptoError::Unsupported);
        }
    }
    r.expect_empty()?;
    let (Some(h), Some(mh)) = (hash_alg, mgf_hash_alg) else {
        return Err(CryptoError::Unsupported);
    };
    if h != mh {
        return Err(CryptoError::Unsupported);
    }
    Ok((h, salt_len))
}

/// Parses a single or multi-certificate CA trust bundle in either PEM
/// (`-----BEGIN CERTIFICATE-----`) or concatenated ASN.1 DER format.
///
/// Every decoded certificate is strictly validated via [`X509Cert::parse_der`].
pub fn parse_ca_bundle(raw: &[u8]) -> Result<Vec<Vec<u8>>, CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidDer);
    }
    const PEM_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const PEM_END: &[u8] = b"-----END CERTIFICATE-----";

    if let Ok(text) = core::str::from_utf8(raw)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let mut certs = Vec::new();
        let mut cursor = raw;
        while let Some(start_pos) = find_subslice(cursor, PEM_BEGIN) {
            let after_begin = &cursor[start_pos + PEM_BEGIN.len()..];
            let end_pos = find_subslice(after_begin, PEM_END).ok_or(CryptoError::InvalidDer)?;
            let b64 = &after_begin[..end_pos];
            let der = decode_pem_base64(b64)?;
            let _ = X509Cert::parse_der(&der)?;
            certs.push(der);
            if certs.len() > MAX_CA_BUNDLE_CERTS {
                return Err(CryptoError::BufferTooSmall);
            }
            cursor = &after_begin[end_pos + PEM_END.len()..];
        }
        if certs.is_empty() {
            return Err(CryptoError::InvalidDer);
        }
        return Ok(certs);
    }

    // Concatenated DER certificates (1 or more back-to-back X.509 SEQUENCE TLVs).
    let mut reader = DerReader::new(raw);
    let mut certs = Vec::new();
    while !reader.is_empty() {
        let tlv = reader.read_tlv(TAG_SEQUENCE)?;
        let _ = X509Cert::parse_der(tlv.full)?;
        certs.push(tlv.full.to_vec());
        if certs.len() > MAX_CA_BUNDLE_CERTS {
            return Err(CryptoError::BufferTooSmall);
        }
    }
    if certs.is_empty() {
        return Err(CryptoError::InvalidDer);
    }
    Ok(certs)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_pem_base64(input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;

    for &b in input {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if pad > 0 && b != b'=' {
            return Err(CryptoError::InvalidDer);
        }
        if b == b'=' {
            if qlen < 2 || pad >= 2 {
                return Err(CryptoError::InvalidDer);
            }
            quad[qlen] = 0;
            qlen += 1;
            pad += 1;
        } else {
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(CryptoError::InvalidDer),
            };
            quad[qlen] = val;
            qlen += 1;
        }
        if qlen == 4 {
            let n = (u32::from(quad[0]) << 18)
                | (u32::from(quad[1]) << 12)
                | (u32::from(quad[2]) << 6)
                | u32::from(quad[3]);
            out.push(((n >> 16) & 0xff) as u8);
            if pad < 2 {
                out.push(((n >> 8) & 0xff) as u8);
            }
            if pad == 0 {
                out.push((n & 0xff) as u8);
            }
            qlen = 0;
            if pad > 0 {
                break;
            }
        }
    }
    if qlen != 0 || out.is_empty() {
        return Err(CryptoError::InvalidDer);
    }
    Ok(out)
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

fn parse_algorithm_id(
    reader: &mut DerReader<'_>,
) -> Result<(Vec<u8>, Option<Vec<u8>>), CryptoError> {
    let seq = reader.read_expected(TAG_SEQUENCE)?;
    let mut alg = DerReader::new(seq);
    let oid = alg.read_expected(TAG_OID)?;
    if oid.is_empty() {
        return Err(CryptoError::InvalidDer);
    }
    let params = if oid == OID_ED25519 {
        // RFC 8410 Section 3: id-Ed25519 parameters MUST be absent.
        alg.expect_empty()?;
        None
    } else if !alg.is_empty() {
        let param_tlv = alg.read_any_tlv()?;
        alg.expect_empty()?;
        Some(param_tlv.full.to_vec())
    } else {
        None
    };
    Ok((oid.to_vec(), params))
}

fn parse_spki(spki_seq: &[u8]) -> Result<Option<SubjectPublicKey>, CryptoError> {
    let mut spki = DerReader::new(spki_seq);
    let (oid, params) = parse_algorithm_id(&mut spki)?;
    let key_bits = spki.read_bit_string_aligned()?;
    spki.expect_empty()?;

    if oid == OID_ED25519 {
        if key_bits.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(key_bits);
        Ok(Some(SubjectPublicKey::Ed25519(pk)))
    } else if oid == OID_EC_PUBLIC_KEY {
        let Some(param_raw) = params else {
            return Ok(None);
        };
        let mut pr = DerReader::new(&param_raw);
        let curve_oid = pr.read_expected(TAG_OID)?;
        pr.expect_empty()?;
        if curve_oid == OID_PRIME256V1 {
            let _ = parse_p256_public_key(key_bits)?;
            let mut pk = [0u8; 65];
            pk.copy_from_slice(key_bits);
            Ok(Some(SubjectPublicKey::EcdsaP256(pk)))
        } else if curve_oid == OID_SECP384R1 {
            let _ = parse_p384_public_key(key_bits)?;
            let mut pk = [0u8; 97];
            pk.copy_from_slice(key_bits);
            Ok(Some(SubjectPublicKey::EcdsaP384(pk)))
        } else {
            Ok(None)
        }
    } else if oid == OID_RSA_ENCRYPTION {
        let rsa_key = RsaPublicKey::parse_pkcs1_der(key_bits)?;
        Ok(Some(SubjectPublicKey::Rsa(rsa_key)))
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
    san_ip_addrs: &mut Vec<Vec<u8>>,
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
            parse_subject_alt_name(extn_value, san_dns_names, san_ip_addrs)?;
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
    san_ip_addrs: &mut Vec<Vec<u8>>,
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
        } else if gn.tag == TAG_CONTEXT_7_PRIMITIVE {
            if gn.value.len() != 4 && gn.value.len() != 16 {
                return Err(CryptoError::InvalidDer);
            }
            san_ip_addrs.push(gn.value.to_vec());
        }
    }
    Ok(())
}

/// Parses an ASCII IPv4 (`a.b.c.d`) or IPv6 (`fe80::1`, `fec0::2`) literal into raw network-order octets.
pub(crate) fn parse_ip_literal_octets(s: &str) -> Option<Vec<u8>> {
    if let Some(v4) = parse_ipv4_octets(s) {
        return Some(v4.to_vec());
    }
    parse_ipv6_octets(s).map(|v6| v6.to_vec())
}

fn parse_ipv4_octets(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_ipv6_octets(s: &str) -> Option<[u8; 16]> {
    if !s.contains(':') || s.len() < 2 || s.len() > 39 {
        return None;
    }
    let mut groups = [0u16; 8];
    if let Some((left_s, right_s)) = s.split_once("::") {
        if right_s.contains("::") {
            return None;
        }
        let mut l_cnt = 0usize;
        if !left_s.is_empty() {
            for part in left_s.split(':') {
                if l_cnt >= 8 || part.is_empty() || part.len() > 4 {
                    return None;
                }
                groups[l_cnt] = u16::from_str_radix(part, 16).ok()?;
                l_cnt += 1;
            }
        }
        let mut right_vals = [0u16; 8];
        let mut r_cnt = 0usize;
        if !right_s.is_empty() {
            for part in right_s.split(':') {
                if r_cnt >= 8 || part.is_empty() || part.len() > 4 {
                    return None;
                }
                right_vals[r_cnt] = u16::from_str_radix(part, 16).ok()?;
                r_cnt += 1;
            }
        }
        if l_cnt + r_cnt >= 8 {
            return None;
        }
        let start = 8 - r_cnt;
        groups[start..(r_cnt + start)].copy_from_slice(&right_vals[..r_cnt]);
    } else {
        let mut count = 0usize;
        for part in s.split(':') {
            if count >= 8 || part.is_empty() || part.len() > 4 {
                return None;
            }
            groups[count] = u16::from_str_radix(part, 16).ok()?;
            count += 1;
        }
        if count != 8 {
            return None;
        }
    }
    let mut out = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        let b = g.to_be_bytes();
        out[i * 2] = b[0];
        out[i * 2 + 1] = b[1];
    }
    Some(out)
}

#[cfg(test)]
mod ip_san_tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_literals_and_matches_san_ip_addrs() {
        assert_eq!(parse_ip_literal_octets("10.0.2.2"), Some(vec![10, 0, 2, 2]));
        assert_eq!(
            parse_ip_literal_octets("fec0::2"),
            Some(vec![0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
        );
        assert_eq!(parse_ip_literal_octets("fixture.rustic.test"), None);

        let cert = X509Cert {
            version: 2,
            tbs_raw: Vec::new(),
            sig_alg_oid: Vec::new(),
            sig_alg_params: None,
            signature: Vec::new(),
            issuer_raw: Vec::new(),
            subject_raw: Vec::new(),
            not_before: 0,
            not_after: 100,
            spki_ed25519_pubkey: None,
            spki_key: None,
            is_ca: false,
            path_len_constraint: None,
            san_dns_names: vec![String::from("fixture.rustic.test")],
            san_ip_addrs: vec![
                vec![10, 0, 2, 2],
                vec![0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            ],
            subject_cn: None,
        };
        assert!(cert.matches_hostname("fec0::2"));
        assert!(cert.matches_hostname("[fec0::2]"));
        assert!(cert.matches_hostname("10.0.2.2"));
        assert!(cert.matches_hostname("fixture.rustic.test"));
        assert!(!cert.matches_hostname("fec0::3"));
        assert!(!cert.matches_hostname("10.0.2.9"));
    }
}
