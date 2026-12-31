// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O RFC 8446 TLS 1.3 client supporting `TLS_AES_128_GCM_SHA256` (`0x1301`)
//! and `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), `X25519` (`0x001d`) and
//! `secp256r1` P-256 (`0x0017`) ECDHE key exchange, and Ed25519 / ECDSA P-256 /
//! ECDSA P-384 / RSA-PSS (SHA-256/384/512) certificate authentication.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::aes_gcm::Aes128Gcm;
use crate::chacha20::ChaCha20Poly1305;
use crate::ct::{ct_eq, ct_is_zero};
use crate::curve25519::{ed25519_verify, x25519_base, x25519_diffie_hellman};
use crate::error::CryptoError;
use crate::hmac::{
    SHA256_LEN, derive_secret, hkdf_expand_label, hkdf_extract, hmac_sha256, sha256,
};
use crate::p256::{
    ecdsa_p256_verify_der, p256_derive_scalar_bytes, p256_diffie_hellman, p256_public_from_secret,
};
use crate::p384::ecdsa_p384_verify_der;
use crate::x509::{SubjectPublicKey, X509Cert, verify_chain};

const CT_CHANGE_CIPHER_SPEC: u8 = 20;
const CT_ALERT: u8 = 21;
const CT_HANDSHAKE: u8 = 22;
const CT_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;

/// RFC 8446 `TLS_AES_128_GCM_SHA256` cipher suite identifier.
pub const CIPHER_TLS_AES_128_GCM_SHA256: u16 = 0x1301;
/// RFC 8446 `TLS_CHACHA20_POLY1305_SHA256` cipher suite identifier.
pub const CIPHER_TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// RFC 8446 `secp256r1` (NIST P-256) ECDHE NamedGroup identifier.
pub const GROUP_SECP256R1: u16 = 0x0017;
/// RFC 8446 `x25519` ECDHE NamedGroup identifier.
pub const GROUP_X25519: u16 = 0x001d;
const SHA384_LEN: usize = 48;
const SHA512_LEN: usize = 64;

const SIG_ED25519: u16 = 0x0807;
const SIG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
const SIG_ECDSA_SECP384R1_SHA384: u16 = 0x0503;
const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
const SIG_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
const SIG_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
const SIG_RSA_PKCS1_SHA256: u16 = 0x0401;
const SIG_RSA_PKCS1_SHA384: u16 = 0x0501;
const SIG_RSA_PKCS1_SHA512: u16 = 0x0601;

/// Signature schemes advertised in `ClientHello` `signature_algorithms` (`0x000d`).
/// Per RFC 8446 Section 4.2.3, `rsa_pkcs1_*` entries apply to X.509 certificate
/// signatures while `CertificateVerify` strictly enforces TLS 1.3 schemes.
const OFFERED_SIGNATURE_ALGORITHMS: &[u16] = &[
    SIG_ED25519,
    SIG_ECDSA_SECP256R1_SHA256,
    SIG_ECDSA_SECP384R1_SHA384,
    SIG_RSA_PSS_RSAE_SHA256,
    SIG_RSA_PSS_RSAE_SHA384,
    SIG_RSA_PSS_RSAE_SHA512,
    SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PKCS1_SHA384,
    SIG_RSA_PKCS1_SHA512,
];
const TLS_VERSION_1_2: u16 = 0x0303;
const TLS_VERSION_1_3: u16 = 0x0304;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;

const ALERT_CLOSE_NOTIFY: u8 = 0;

const MAX_PLAINTEXT_RECORD: usize = 16_384;
const MAX_CIPHERTEXT_RECORD: usize = MAX_PLAINTEXT_RECORD + 256;
const MAX_HANDSHAKE_MSG: usize = 65_536;

/// RFC 8446 Section 4.1.3 SHA-256("HelloRetryRequest") magic random sentinel.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

const SERVER_CERT_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakeState {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitServerFinished,
    Established,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherSuite {
    Aes128GcmSha256,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    const fn from_wire(id: u16) -> Option<Self> {
        match id {
            CIPHER_TLS_AES_128_GCM_SHA256 => Some(Self::Aes128GcmSha256),
            CIPHER_TLS_CHACHA20_POLY1305_SHA256 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    const fn wire_id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => CIPHER_TLS_AES_128_GCM_SHA256,
            Self::ChaCha20Poly1305Sha256 => CIPHER_TLS_CHACHA20_POLY1305_SHA256,
        }
    }
}

#[derive(Clone)]
enum TrafficKeyMaterial {
    Aes128Gcm([u8; 16]),
    ChaCha20Poly1305([u8; 32]),
}

#[derive(Clone)]
struct TrafficKeys {
    key: TrafficKeyMaterial,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_secret(cipher: CipherSuite, secret: &[u8; SHA256_LEN]) -> Result<Self, CryptoError> {
        let key = match cipher {
            CipherSuite::Aes128GcmSha256 => {
                let key_vec = hkdf_expand_label(secret, b"key", b"", 16)?;
                let mut key = [0u8; 16];
                key.copy_from_slice(&key_vec);
                TrafficKeyMaterial::Aes128Gcm(key)
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let key_vec = hkdf_expand_label(secret, b"key", b"", 32)?;
                let mut key = [0u8; 32];
                key.copy_from_slice(&key_vec);
                TrafficKeyMaterial::ChaCha20Poly1305(key)
            }
        };
        let iv_vec = hkdf_expand_label(secret, b"iv", b"", 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Ok(Self { key, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], CryptoError> {
        if self.seq == u64::MAX {
            return Err(CryptoError::TlsProtocol);
        }
        let seq_be = self.seq.to_be_bytes();
        self.seq += 1;

        let mut nonce = self.iv;
        for (dst, &s) in nonce[4..12].iter_mut().zip(&seq_be) {
            *dst ^= s;
        }
        Ok(nonce)
    }

    fn encrypt_record(&mut self, inner_type: u8, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if payload.len() > MAX_PLAINTEXT_RECORD {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut inner = Vec::with_capacity(payload.len() + 1);
        inner.extend_from_slice(payload);
        inner.push(inner_type);

        let encrypted_len = inner.len() + 16;
        let len_be = (encrypted_len as u16).to_be_bytes();
        let aad = [CT_APPLICATION_DATA, 0x03, 0x03, len_be[0], len_be[1]];

        let nonce = self.next_nonce()?;
        let (ct, tag) = match &self.key {
            TrafficKeyMaterial::Aes128Gcm(k) => Aes128Gcm::encrypt(k, &nonce, &aad, &inner),
            TrafficKeyMaterial::ChaCha20Poly1305(k) => {
                ChaCha20Poly1305::encrypt(k, &nonce, &aad, &inner)
            }
        };

        let mut record = Vec::with_capacity(5 + encrypted_len);
        record.extend_from_slice(&aad);
        record.extend_from_slice(&ct);
        record.extend_from_slice(&tag);
        Ok(record)
    }

    fn decrypt_record(
        &mut self,
        header: &[u8; 5],
        fragment: &[u8],
    ) -> Result<(u8, Vec<u8>), CryptoError> {
        if fragment.len() < 17 {
            return Err(CryptoError::TlsProtocol);
        }
        let ct_len = fragment.len() - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&fragment[ct_len..]);

        let nonce = self.next_nonce()?;
        let mut plain = match &self.key {
            TrafficKeyMaterial::Aes128Gcm(k) => {
                Aes128Gcm::decrypt(k, &nonce, header, &fragment[..ct_len], &tag)?
            }
            TrafficKeyMaterial::ChaCha20Poly1305(k) => {
                ChaCha20Poly1305::decrypt(k, &nonce, header, &fragment[..ct_len], &tag)?
            }
        };

        // RFC 8446 Section 5.4: strip trailing zero padding; last non-zero byte is ContentType.
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let inner_type = plain.pop().ok_or(CryptoError::TlsProtocol)?;
        Ok((inner_type, plain))
    }
}

struct HandshakeSecrets {
    handshake_secret: [u8; SHA256_LEN],
    c_hs_secret: [u8; SHA256_LEN],
    s_hs_secret: [u8; SHA256_LEN],
    c_hs_keys: TrafficKeys,
}

/// Pure sans-I/O RFC 8446 TLS 1.3 client state machine.
pub struct Tls13Client {
    server_name: String,
    trust_anchors_der: Vec<Vec<u8>>,
    now_unix_secs: i64,
    x25519_secret: [u8; 32],
    p256_secret: [u8; 32],
    state: HandshakeState,
    cipher_suite: Option<CipherSuite>,
    key_exchange_group: Option<u16>,
    offered_alpn: Vec<Vec<u8>>,
    negotiated_alpn: Option<Vec<u8>>,
    transcript: Sha256,
    hs_secrets: Option<HandshakeSecrets>,
    c_ap_secret: Option<[u8; SHA256_LEN]>,
    s_ap_secret: Option<[u8; SHA256_LEN]>,
    rx_traffic: Option<TrafficKeys>,
    tx_traffic: Option<TrafficKeys>,
    server_certs: Vec<Vec<u8>>,
    peer_cert: Option<X509Cert>,
    rx_buf: Vec<u8>,
    hs_buf: Vec<u8>,
    outgoing: Vec<u8>,
    app_rx_buf: Vec<u8>,
    closed: bool,
    failed: bool,
}

impl Tls13Client {
    /// Creates a new TLS 1.3 client and immediately queues the initial
    /// `ClientHello` record for transmission via [`Self::take_outgoing`].
    pub fn new(
        server_name: &str,
        trust_anchors_der: Vec<Vec<u8>>,
        now_unix_secs: i64,
        client_random: [u8; 32],
        x25519_secret: [u8; 32],
    ) -> Result<Self, CryptoError> {
        Self::new_with_alpn(
            server_name,
            trust_anchors_der,
            now_unix_secs,
            client_random,
            x25519_secret,
            &[],
        )
    }

    /// Creates a new TLS 1.3 client offering RFC 7301 ALPN protocol identifiers
    /// (for example `&[b"h2", b"http/1.1"]`) inside `ClientHello`.
    pub fn new_with_alpn(
        server_name: &str,
        trust_anchors_der: Vec<Vec<u8>>,
        now_unix_secs: i64,
        client_random: [u8; 32],
        x25519_secret: [u8; 32],
        alpn_protocols: &[&[u8]],
    ) -> Result<Self, CryptoError> {
        if server_name.is_empty()
            || server_name.len() > 255
            || !server_name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(CryptoError::TlsProtocol);
        }
        let mut offered_alpn = Vec::with_capacity(alpn_protocols.len());
        let mut alpn_list_bytes = 0usize;
        for proto in alpn_protocols {
            if proto.is_empty() || proto.len() > 255 {
                return Err(CryptoError::TlsProtocol);
            }
            alpn_list_bytes = alpn_list_bytes
                .checked_add(1 + proto.len())
                .ok_or(CryptoError::TlsProtocol)?;
            offered_alpn.push(proto.to_vec());
        }
        if alpn_list_bytes > usize::from(u16::MAX) {
            return Err(CryptoError::TlsProtocol);
        }

        let client_pub = x25519_base(&x25519_secret);
        if ct_is_zero(&client_pub) {
            return Err(CryptoError::InvalidKey);
        }
        // Derive an independent domain-separated P-256 ephemeral scalar so `ClientHello`
        // offers both X25519 and secp256r1 key shares in 1-RTT without HelloRetryRequest.
        let p256_raw = hkdf_expand_label(&x25519_secret, b"p256 ecdhe", &client_random, 32)?;
        let mut p256_seed = [0u8; 32];
        p256_seed.copy_from_slice(&p256_raw);
        let p256_secret = p256_derive_scalar_bytes(&p256_seed);
        let p256_pub = p256_public_from_secret(&p256_secret)?;

        let ch_hs = build_client_hello(
            server_name,
            &client_random,
            &client_pub,
            &p256_pub,
            alpn_protocols,
        );
        let mut transcript = Sha256::new();
        transcript.update(&ch_hs);

        let mut outgoing = Vec::with_capacity(5 + ch_hs.len());
        outgoing.push(CT_HANDSHAKE);
        outgoing.extend_from_slice(&[0x03, 0x01]);
        outgoing.extend_from_slice(&(ch_hs.len() as u16).to_be_bytes());
        outgoing.extend_from_slice(&ch_hs);

        Ok(Self {
            server_name: server_name.to_string(),
            trust_anchors_der,
            now_unix_secs,
            x25519_secret,
            p256_secret,
            state: HandshakeState::WaitServerHello,
            cipher_suite: None,
            key_exchange_group: None,
            offered_alpn,
            negotiated_alpn: None,
            transcript,
            hs_secrets: None,
            c_ap_secret: None,
            s_ap_secret: None,
            rx_traffic: None,
            tx_traffic: None,
            server_certs: Vec::new(),
            peer_cert: None,
            rx_buf: Vec::new(),
            hs_buf: Vec::new(),
            outgoing,
            app_rx_buf: Vec::new(),
            closed: false,
            failed: false,
        })
    }

    /// Drains and returns pending TLS record bytes to send over the transport.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outgoing)
    }

    /// Returns `true` once the RFC 8446 handshake has completed and application
    /// traffic keys are installed.
    pub fn is_established(&self) -> bool {
        self.state == HandshakeState::Established
    }

    /// Returns `true` after `close_notify` has been sent or received.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns the verified peer leaf certificate once certificate verification succeeds.
    pub fn peer_cert(&self) -> Option<&X509Cert> {
        self.peer_cert.as_ref()
    }

    /// Returns the negotiated RFC 8446 cipher suite wire identifier (`0x1301` or `0x1303`)
    /// once `ServerHello` has been processed.
    pub fn cipher_suite(&self) -> Option<u16> {
        self.cipher_suite.map(CipherSuite::wire_id)
    }

    /// Returns the negotiated RFC 8446 ECDHE NamedGroup (`0x001d` X25519 or `0x0017` secp256r1)
    /// once `ServerHello` has been processed.
    pub fn key_exchange_group(&self) -> Option<u16> {
        self.key_exchange_group
    }

    /// Returns the server-selected RFC 7301 ALPN protocol identifier (for example `b"h2"`
    /// or `b"http/1.1"`) once `EncryptedExtensions` has been processed.
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    /// Feeds raw incoming transport bytes into the TLS 1.3 record parser and
    /// handshake / application state machine.
    pub fn feed_bytes(&mut self, incoming: &[u8]) -> Result<(), CryptoError> {
        if self.failed {
            return Err(CryptoError::TlsProtocol);
        }
        self.rx_buf.extend_from_slice(incoming);

        let result = self.process_records();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Encrypts `plaintext` into one or more TLS 1.3 application data records
    /// queued for transmission via [`Self::take_outgoing`].
    pub fn write_app_data(&mut self, plaintext: &[u8]) -> Result<(), CryptoError> {
        if !self.is_established() || self.closed || self.failed {
            return Err(CryptoError::TlsProtocol);
        }
        if plaintext.is_empty() {
            return Ok(());
        }
        let tx = self.tx_traffic.as_mut().ok_or(CryptoError::TlsProtocol)?;
        for chunk in plaintext.chunks(MAX_PLAINTEXT_RECORD) {
            let rec = tx.encrypt_record(CT_APPLICATION_DATA, chunk)?;
            self.outgoing.extend_from_slice(&rec);
        }
        Ok(())
    }

    /// Drains and returns decrypted application data received from the peer.
    pub fn take_app_data(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_rx_buf)
    }

    /// Queues a `close_notify` alert record and marks the session closed.
    pub fn send_close_notify(&mut self) {
        if self.closed || self.failed {
            return;
        }
        if let Some(tx) = self.tx_traffic.as_mut() {
            if let Ok(rec) = tx.encrypt_record(CT_ALERT, &[1, ALERT_CLOSE_NOTIFY]) {
                self.outgoing.extend_from_slice(&rec);
            }
        } else {
            self.outgoing.extend_from_slice(&[
                CT_ALERT,
                0x03,
                0x03,
                0x00,
                0x02,
                1,
                ALERT_CLOSE_NOTIFY,
            ]);
        }
        self.closed = true;
    }

    fn process_records(&mut self) -> Result<(), CryptoError> {
        while self.rx_buf.len() >= 5 {
            let header: [u8; 5] = [
                self.rx_buf[0],
                self.rx_buf[1],
                self.rx_buf[2],
                self.rx_buf[3],
                self.rx_buf[4],
            ];
            let content_type = header[0];
            if header[1] != 0x03 || (header[2] != 0x03 && header[2] != 0x01) {
                return Err(CryptoError::TlsProtocol);
            }
            let frag_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let max_len = if content_type == CT_APPLICATION_DATA {
                MAX_CIPHERTEXT_RECORD
            } else {
                MAX_PLAINTEXT_RECORD
            };
            if frag_len > max_len {
                return Err(CryptoError::TlsProtocol);
            }
            if self.rx_buf.len() < 5 + frag_len {
                break;
            }

            let fragment: Vec<u8> = self.rx_buf.drain(..5 + frag_len).skip(5).collect();

            match content_type {
                CT_CHANGE_CIPHER_SPEC => {
                    // RFC 8446 Section 5: ignore legacy middlebox CCS [0x01] during handshake.
                    if self.state == HandshakeState::Established || fragment != [0x01] {
                        return Err(CryptoError::TlsProtocol);
                    }
                }
                CT_ALERT => {
                    self.handle_alert(&fragment)?;
                }
                CT_HANDSHAKE => {
                    if self.state != HandshakeState::WaitServerHello {
                        return Err(CryptoError::TlsProtocol);
                    }
                    self.hs_buf.extend_from_slice(&fragment);
                    self.process_handshake_messages()?;
                }
                CT_APPLICATION_DATA => {
                    if header[2] != 0x03 {
                        return Err(CryptoError::TlsProtocol);
                    }
                    let rx = self.rx_traffic.as_mut().ok_or(CryptoError::TlsProtocol)?;
                    let (inner_type, inner_payload) = rx.decrypt_record(&header, &fragment)?;
                    match inner_type {
                        CT_HANDSHAKE => {
                            if self.state == HandshakeState::WaitServerHello {
                                return Err(CryptoError::TlsProtocol);
                            }
                            self.hs_buf.extend_from_slice(&inner_payload);
                            self.process_handshake_messages()?;
                        }
                        CT_ALERT => {
                            self.handle_alert(&inner_payload)?;
                        }
                        CT_APPLICATION_DATA => {
                            if self.state != HandshakeState::Established {
                                return Err(CryptoError::TlsProtocol);
                            }
                            self.app_rx_buf.extend_from_slice(&inner_payload);
                        }
                        _ => return Err(CryptoError::TlsProtocol),
                    }
                }
                _ => return Err(CryptoError::TlsProtocol),
            }
        }
        Ok(())
    }

    fn handle_alert(&mut self, payload: &[u8]) -> Result<(), CryptoError> {
        if payload.len() != 2 {
            return Err(CryptoError::TlsProtocol);
        }
        let desc = payload[1];
        if desc == ALERT_CLOSE_NOTIFY {
            self.closed = true;
            Ok(())
        } else {
            Err(CryptoError::TlsAlert(desc))
        }
    }

    fn process_handshake_messages(&mut self) -> Result<(), CryptoError> {
        while self.hs_buf.len() >= 4 {
            let msg_type = self.hs_buf[0];
            let msg_len = (usize::from(self.hs_buf[1]) << 16)
                | (usize::from(self.hs_buf[2]) << 8)
                | usize::from(self.hs_buf[3]);
            if msg_len > MAX_HANDSHAKE_MSG {
                return Err(CryptoError::TlsProtocol);
            }
            if self.hs_buf.len() < 4 + msg_len {
                break;
            }
            let raw_msg: Vec<u8> = self.hs_buf.drain(..4 + msg_len).collect();
            let body = &raw_msg[4..];

            match self.state {
                HandshakeState::WaitServerHello => {
                    if msg_type != HS_SERVER_HELLO || !self.hs_buf.is_empty() {
                        return Err(CryptoError::TlsProtocol);
                    }
                    self.handle_server_hello(&raw_msg, body)?;
                }
                HandshakeState::WaitEncryptedExtensions => {
                    if msg_type != HS_ENCRYPTED_EXTENSIONS {
                        return Err(CryptoError::TlsProtocol);
                    }
                    self.handle_encrypted_extensions(&raw_msg, body)?;
                }
                HandshakeState::WaitCertificate => {
                    if msg_type != HS_CERTIFICATE {
                        return Err(CryptoError::TlsProtocol);
                    }
                    self.handle_certificate(&raw_msg, body)?;
                }
                HandshakeState::WaitCertificateVerify => {
                    if msg_type != HS_CERTIFICATE_VERIFY {
                        return Err(CryptoError::TlsProtocol);
                    }
                    self.handle_certificate_verify(&raw_msg, body)?;
                }
                HandshakeState::WaitServerFinished => {
                    if msg_type != HS_FINISHED || !self.hs_buf.is_empty() {
                        return Err(CryptoError::TlsProtocol);
                    }
                    self.handle_server_finished(&raw_msg, body)?;
                }
                HandshakeState::Established => {
                    self.handle_post_handshake(msg_type, body)?;
                }
            }
        }
        Ok(())
    }

    fn handle_server_hello(&mut self, raw_msg: &[u8], body: &[u8]) -> Result<(), CryptoError> {
        let mut r = SliceReader::new(body);
        let legacy_ver = r.read_u16()?;
        if legacy_ver != TLS_VERSION_1_2 {
            return Err(CryptoError::TlsProtocol);
        }
        let server_random = r.read_bytes(32)?;
        if server_random == HELLO_RETRY_REQUEST_RANDOM {
            return Err(CryptoError::Unsupported);
        }

        let sid_len = usize::from(r.read_u8()?);
        let sid = r.read_bytes(sid_len)?;
        if !sid.is_empty() {
            return Err(CryptoError::TlsProtocol);
        }

        let cipher_suite = r.read_u16()?;
        let cipher = CipherSuite::from_wire(cipher_suite).ok_or(CryptoError::Unsupported)?;
        let compression = r.read_u8()?;
        if compression != 0 {
            return Err(CryptoError::TlsProtocol);
        }

        let exts_len = usize::from(r.read_u16()?);
        let exts_bytes = r.read_bytes(exts_len)?;
        r.expect_empty()?;

        let mut ext_r = SliceReader::new(exts_bytes);
        let mut saw_version = false;
        let mut server_share: Option<(u16, Vec<u8>)> = None;

        while !ext_r.is_empty() {
            let ext_type = ext_r.read_u16()?;
            let ext_len = usize::from(ext_r.read_u16()?);
            let ext_val = ext_r.read_bytes(ext_len)?;

            match ext_type {
                EXT_SUPPORTED_VERSIONS => {
                    if saw_version || ext_val != TLS_VERSION_1_3.to_be_bytes() {
                        return Err(CryptoError::Unsupported);
                    }
                    saw_version = true;
                }
                EXT_KEY_SHARE => {
                    if server_share.is_some() {
                        return Err(CryptoError::TlsProtocol);
                    }
                    let mut ks = SliceReader::new(ext_val);
                    let group = ks.read_u16()?;
                    let key_len = usize::from(ks.read_u16()?);
                    let key_bytes = ks.read_bytes(key_len)?;
                    ks.expect_empty()?;
                    let valid = (group == GROUP_X25519 && key_len == 32)
                        || (group == GROUP_SECP256R1 && key_len == 65);
                    if !valid {
                        return Err(CryptoError::Unsupported);
                    }
                    server_share = Some((group, key_bytes.to_vec()));
                }
                _ => {}
            }
        }

        if !saw_version {
            return Err(CryptoError::Unsupported);
        }
        let (kex_group, server_pub) = server_share.ok_or(CryptoError::TlsProtocol)?;

        // Update transcript with ServerHello and run RFC 8446 Section 7.1 key schedule.
        self.transcript.update(raw_msg);
        let ch_sh_hash: [u8; SHA256_LEN] = self.transcript.clone().finalize().into();

        let shared_secret = match kex_group {
            GROUP_X25519 => {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&server_pub);
                x25519_diffie_hellman(&self.x25519_secret, &pk)?
            }
            GROUP_SECP256R1 => p256_diffie_hellman(&self.p256_secret, &server_pub)?,
            _ => return Err(CryptoError::Unsupported),
        };
        let zero_32 = [0u8; SHA256_LEN];
        let empty_hash = sha256(b"");

        let early_secret = hkdf_extract(&zero_32, &zero_32);
        let derived_early = derive_secret(&early_secret, b"derived", &empty_hash)?;
        let handshake_secret = hkdf_extract(&derived_early, &shared_secret);

        let c_hs_secret = derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash)?;
        let s_hs_secret = derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash)?;

        self.cipher_suite = Some(cipher);
        self.key_exchange_group = Some(kex_group);
        self.rx_traffic = Some(TrafficKeys::from_secret(cipher, &s_hs_secret)?);
        let c_hs_keys = TrafficKeys::from_secret(cipher, &c_hs_secret)?;
        self.hs_secrets = Some(HandshakeSecrets {
            handshake_secret,
            c_hs_secret,
            s_hs_secret,
            c_hs_keys,
        });
        self.state = HandshakeState::WaitEncryptedExtensions;
        Ok(())
    }

    fn handle_encrypted_extensions(
        &mut self,
        raw_msg: &[u8],
        body: &[u8],
    ) -> Result<(), CryptoError> {
        let mut r = SliceReader::new(body);
        let exts_len = usize::from(r.read_u16()?);
        let exts_bytes = r.read_bytes(exts_len)?;
        r.expect_empty()?;

        let mut ext_r = SliceReader::new(exts_bytes);
        let mut saw_alpn = false;
        while !ext_r.is_empty() {
            let ext_type = ext_r.read_u16()?;
            let ext_len = usize::from(ext_r.read_u16()?);
            let ext_data = ext_r.read_bytes(ext_len)?;
            if ext_type == EXT_ALPN {
                if saw_alpn || self.offered_alpn.is_empty() {
                    return Err(CryptoError::TlsProtocol);
                }
                saw_alpn = true;
                let mut ar = SliceReader::new(ext_data);
                let list_len = usize::from(ar.read_u16()?);
                let list_bytes = ar.read_bytes(list_len)?;
                ar.expect_empty()?;
                let mut lr = SliceReader::new(list_bytes);
                let proto_len = usize::from(lr.read_u8()?);
                if proto_len == 0 {
                    return Err(CryptoError::TlsProtocol);
                }
                let proto = lr.read_bytes(proto_len)?;
                // RFC 7301 Section 3.1: server MUST select exactly one protocol we offered.
                lr.expect_empty()?;
                if !self.offered_alpn.iter().any(|p| p.as_slice() == proto) {
                    return Err(CryptoError::TlsProtocol);
                }
                self.negotiated_alpn = Some(proto.to_vec());
            }
        }

        self.transcript.update(raw_msg);
        self.state = HandshakeState::WaitCertificate;
        Ok(())
    }

    fn handle_certificate(&mut self, raw_msg: &[u8], body: &[u8]) -> Result<(), CryptoError> {
        let mut r = SliceReader::new(body);
        let ctx_len = usize::from(r.read_u8()?);
        if ctx_len != 0 {
            return Err(CryptoError::TlsProtocol);
        }
        let list_len = r.read_u24()?;
        let list_bytes = r.read_bytes(list_len)?;
        r.expect_empty()?;

        let mut list = SliceReader::new(list_bytes);
        self.server_certs.clear();
        while !list.is_empty() {
            let cert_len = list.read_u24()?;
            if cert_len == 0 {
                return Err(CryptoError::BadCertChain);
            }
            let cert_der = list.read_bytes(cert_len)?;
            let ext_len = usize::from(list.read_u16()?);
            let _ = list.read_bytes(ext_len)?;
            self.server_certs.push(cert_der.to_vec());
        }

        if self.server_certs.is_empty() {
            return Err(CryptoError::BadCertChain);
        }

        self.transcript.update(raw_msg);
        self.state = HandshakeState::WaitCertificateVerify;
        Ok(())
    }

    fn handle_certificate_verify(
        &mut self,
        raw_msg: &[u8],
        body: &[u8],
    ) -> Result<(), CryptoError> {
        let mut r = SliceReader::new(body);
        let scheme = r.read_u16()?;
        if !matches!(
            scheme,
            SIG_ED25519
                | SIG_ECDSA_SECP256R1_SHA256
                | SIG_ECDSA_SECP384R1_SHA384
                | SIG_RSA_PSS_RSAE_SHA256
                | SIG_RSA_PSS_RSAE_SHA384
                | SIG_RSA_PSS_RSAE_SHA512
        ) {
            return Err(CryptoError::Unsupported);
        }
        let sig_len = usize::from(r.read_u16()?);
        let sig_bytes = r.read_bytes(sig_len)?;
        r.expect_empty()?;

        let transcript_hash: [u8; SHA256_LEN] = self.transcript.clone().finalize().into();

        // Verify X.509 certificate chain, validity timestamps, and hostname first.
        let leaf_der = self.server_certs[0].as_slice();
        let intermediates: Vec<&[u8]> = self.server_certs[1..].iter().map(Vec::as_slice).collect();
        let anchors: Vec<&[u8]> = self.trust_anchors_der.iter().map(Vec::as_slice).collect();
        let leaf = verify_chain(
            leaf_der,
            &intermediates,
            &anchors,
            &self.server_name,
            self.now_unix_secs,
        )?;

        let leaf_key = leaf.spki_key.as_ref().ok_or(CryptoError::Unsupported)?;

        // RFC 8446 Section 4.4.3 signed content:
        // 64 * 0x20 || "TLS 1.3, server CertificateVerify\0" || Transcript-Hash.
        let mut verify_content = [0u8; 64 + 34 + SHA256_LEN];
        verify_content[..64].fill(0x20);
        verify_content[64..98].copy_from_slice(SERVER_CERT_VERIFY_CONTEXT);
        verify_content[98..130].copy_from_slice(&transcript_hash);

        match (scheme, leaf_key) {
            (SIG_ED25519, SubjectPublicKey::Ed25519(pubkey)) => {
                if sig_bytes.len() != 64 {
                    return Err(CryptoError::InvalidSignature);
                }
                let mut sig = [0u8; 64];
                sig.copy_from_slice(sig_bytes);
                ed25519_verify(pubkey, &verify_content, &sig)?;
            }
            (SIG_ECDSA_SECP256R1_SHA256, SubjectPublicKey::EcdsaP256(pubkey)) => {
                ecdsa_p256_verify_der(pubkey, &verify_content, sig_bytes)?;
            }
            (SIG_ECDSA_SECP384R1_SHA384, SubjectPublicKey::EcdsaP384(pubkey)) => {
                ecdsa_p384_verify_der(pubkey, &verify_content, sig_bytes)?;
            }
            (SIG_RSA_PSS_RSAE_SHA256, SubjectPublicKey::Rsa(rsa_key)) => {
                rsa_key.verify_pss_sha256(&verify_content, sig_bytes, SHA256_LEN)?;
            }
            (SIG_RSA_PSS_RSAE_SHA384, SubjectPublicKey::Rsa(rsa_key)) => {
                rsa_key.verify_pss_sha384(&verify_content, sig_bytes, SHA384_LEN)?;
            }
            (SIG_RSA_PSS_RSAE_SHA512, SubjectPublicKey::Rsa(rsa_key)) => {
                rsa_key.verify_pss_sha512(&verify_content, sig_bytes, SHA512_LEN)?;
            }
            _ => return Err(CryptoError::InvalidSignature),
        }

        self.peer_cert = Some(leaf);
        self.transcript.update(raw_msg);
        self.state = HandshakeState::WaitServerFinished;
        Ok(())
    }

    fn handle_server_finished(&mut self, raw_msg: &[u8], body: &[u8]) -> Result<(), CryptoError> {
        if body.len() != SHA256_LEN {
            return Err(CryptoError::TlsProtocol);
        }

        let mut hs = self.hs_secrets.take().ok_or(CryptoError::TlsProtocol)?;
        let transcript_before_sf: [u8; SHA256_LEN] = self.transcript.clone().finalize().into();

        let s_finished_key = hkdf_expand_label(&hs.s_hs_secret, b"finished", b"", SHA256_LEN)?;
        let expected_sf = hmac_sha256(&s_finished_key, &transcript_before_sf);
        if !ct_eq(&expected_sf, body) {
            return Err(CryptoError::AuthFailed);
        }

        self.transcript.update(raw_msg);
        let transcript_after_sf: [u8; SHA256_LEN] = self.transcript.clone().finalize().into();

        // Derive Master Secret and Application Traffic Secrets.
        let empty_hash = sha256(b"");
        let zero_32 = [0u8; SHA256_LEN];
        let derived_hs = derive_secret(&hs.handshake_secret, b"derived", &empty_hash)?;
        let master_secret = hkdf_extract(&derived_hs, &zero_32);

        let c_ap_secret = derive_secret(&master_secret, b"c ap traffic", &transcript_after_sf)?;
        let s_ap_secret = derive_secret(&master_secret, b"s ap traffic", &transcript_after_sf)?;

        // Emit client Finished encrypted with client handshake keys.
        let c_finished_key = hkdf_expand_label(&hs.c_hs_secret, b"finished", b"", SHA256_LEN)?;
        let c_verify_data = hmac_sha256(&c_finished_key, &transcript_after_sf);
        let mut c_fin_msg = [0u8; 4 + SHA256_LEN];
        c_fin_msg[0] = HS_FINISHED;
        c_fin_msg[3] = SHA256_LEN as u8;
        c_fin_msg[4..].copy_from_slice(&c_verify_data);

        let c_fin_rec = hs.c_hs_keys.encrypt_record(CT_HANDSHAKE, &c_fin_msg)?;
        self.outgoing.extend_from_slice(&c_fin_rec);

        // Install application traffic keys.
        let cipher = self.cipher_suite.ok_or(CryptoError::TlsProtocol)?;
        self.rx_traffic = Some(TrafficKeys::from_secret(cipher, &s_ap_secret)?);
        self.tx_traffic = Some(TrafficKeys::from_secret(cipher, &c_ap_secret)?);
        self.c_ap_secret = Some(c_ap_secret);
        self.s_ap_secret = Some(s_ap_secret);
        self.state = HandshakeState::Established;
        Ok(())
    }

    fn handle_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), CryptoError> {
        match msg_type {
            HS_NEW_SESSION_TICKET => {
                // Validate basic ticket framing and ignore (no 0-RTT/PSK resumption).
                let mut r = SliceReader::new(body);
                let _lifetime = r.read_bytes(4)?;
                let _age_add = r.read_bytes(4)?;
                let nonce_len = usize::from(r.read_u8()?);
                let _ = r.read_bytes(nonce_len)?;
                let ticket_len = usize::from(r.read_u16()?);
                if ticket_len == 0 {
                    return Err(CryptoError::TlsProtocol);
                }
                let _ = r.read_bytes(ticket_len)?;
                let ext_len = usize::from(r.read_u16()?);
                let _ = r.read_bytes(ext_len)?;
                r.expect_empty()?;
                Ok(())
            }
            HS_KEY_UPDATE => {
                if body.len() != 1 || body[0] > 1 {
                    return Err(CryptoError::TlsProtocol);
                }
                let req = body[0];
                let cipher = self.cipher_suite.ok_or(CryptoError::TlsProtocol)?;
                let old_s = self.s_ap_secret.ok_or(CryptoError::TlsProtocol)?;
                let next_s_vec = hkdf_expand_label(&old_s, b"traffic upd", b"", SHA256_LEN)?;
                let mut next_s = [0u8; SHA256_LEN];
                next_s.copy_from_slice(&next_s_vec);
                self.rx_traffic = Some(TrafficKeys::from_secret(cipher, &next_s)?);
                self.s_ap_secret = Some(next_s);

                if req == 1 && !self.closed {
                    let ku_msg = [HS_KEY_UPDATE, 0, 0, 1, 0];
                    let tx = self.tx_traffic.as_mut().ok_or(CryptoError::TlsProtocol)?;
                    let rec = tx.encrypt_record(CT_HANDSHAKE, &ku_msg)?;
                    self.outgoing.extend_from_slice(&rec);

                    let old_c = self.c_ap_secret.ok_or(CryptoError::TlsProtocol)?;
                    let next_c_vec = hkdf_expand_label(&old_c, b"traffic upd", b"", SHA256_LEN)?;
                    let mut next_c = [0u8; SHA256_LEN];
                    next_c.copy_from_slice(&next_c_vec);
                    self.tx_traffic = Some(TrafficKeys::from_secret(cipher, &next_c)?);
                    self.c_ap_secret = Some(next_c);
                }
                Ok(())
            }
            _ => Err(CryptoError::TlsProtocol),
        }
    }
}

fn build_client_hello(
    server_name: &str,
    client_random: &[u8; 32],
    x25519_pub: &[u8; 32],
    p256_pub: &[u8; 65],
    alpn_protocols: &[&[u8]],
) -> Vec<u8> {
    let name_bytes = server_name.as_bytes();
    let mut exts = Vec::with_capacity(192 + name_bytes.len());

    // Extension: server_name (SNI, 0x0000). Per RFC 6066 Section 3, literal IPv4 and IPv6
    // addresses are NOT permitted in SNI; omit SNI for IP literals while still enforcing
    // X.509 `iPAddress` SAN verification on the server certificate.
    let bare_sni = server_name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server_name);
    if crate::x509::parse_ip_literal_octets(bare_sni).is_none() {
        let sni_list_len = (3 + name_bytes.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_bytes);
    }

    // Extension: supported_versions (0x002b) -> [TLS 1.3 (0x0304)].
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());

    // Extension: supported_groups (0x000a) -> [x25519 (0x001d), secp256r1 (0x0017)].
    exts.extend_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&GROUP_SECP256R1.to_be_bytes());

    // Extension: signature_algorithms (0x000d) built dynamically from OFFERED_SIGNATURE_ALGORITHMS.
    let sig_algs_list_len = (OFFERED_SIGNATURE_ALGORITHMS.len() * 2) as u16;
    let sig_algs_ext_len = 2 + sig_algs_list_len;
    exts.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
    exts.extend_from_slice(&sig_algs_ext_len.to_be_bytes());
    exts.extend_from_slice(&sig_algs_list_len.to_be_bytes());
    for &scheme in OFFERED_SIGNATURE_ALGORITHMS {
        exts.extend_from_slice(&scheme.to_be_bytes());
    }

    // Extension: application_layer_protocol_negotiation (ALPN, 0x0010, RFC 7301).
    if !alpn_protocols.is_empty() {
        let mut proto_list = Vec::new();
        for proto in alpn_protocols {
            proto_list.push(proto.len() as u8);
            proto_list.extend_from_slice(proto);
        }
        let ext_len = (2 + proto_list.len()) as u16;
        exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&(proto_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&proto_list);
    }

    // Extension: key_share (0x0033) -> [(x25519, 32B), (secp256r1, 65B)].
    // Sending both shares allows 1-RTT completion with both X25519 and P-256-only servers.
    let shares_len: u16 = (2 + 2 + 32) + (2 + 2 + 65);
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    exts.extend_from_slice(&(shares_len + 2).to_be_bytes());
    exts.extend_from_slice(&shares_len.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(x25519_pub);
    exts.extend_from_slice(&GROUP_SECP256R1.to_be_bytes());
    exts.extend_from_slice(&65u16.to_be_bytes());
    exts.extend_from_slice(p256_pub);

    let body_len = 2 + 32 + 1 + 6 + 2 + 2 + exts.len();
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(HS_CLIENT_HELLO);
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);

    // legacy_version = 0x0303 (TLS 1.2)
    msg.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
    // random
    msg.extend_from_slice(client_random);
    // legacy_session_id = empty
    msg.push(0x00);
    // cipher_suites = [TLS_AES_128_GCM_SHA256 (0x1301), TLS_CHACHA20_POLY1305_SHA256 (0x1303)]
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&CIPHER_TLS_AES_128_GCM_SHA256.to_be_bytes());
    msg.extend_from_slice(&CIPHER_TLS_CHACHA20_POLY1305_SHA256.to_be_bytes());
    // legacy_compression_methods = [null]
    msg.push(1);
    msg.push(0);
    // extensions
    msg.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    msg.extend_from_slice(&exts);

    msg
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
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
            Err(CryptoError::TlsProtocol)
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CryptoError> {
        let end = self.pos.checked_add(len).ok_or(CryptoError::TlsProtocol)?;
        if end > self.data.len() {
            return Err(CryptoError::TlsProtocol);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CryptoError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, CryptoError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u24(&mut self) -> Result<usize, CryptoError> {
        let b = self.read_bytes(3)?;
        Ok((usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
    }
}
