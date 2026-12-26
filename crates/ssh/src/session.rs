// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O OpenSSH-compatible SSHv2 server session state machine
//! (RFC 4251, RFC 4252, RFC 4253, RFC 4254, RFC 8709, RFC 8731).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str;

use rustic_crypto::{ed25519_public_from_seed, ed25519_sign, ed25519_verify, sha256};

use crate::channel::{
    ChannelTable, SSH_MSG_CHANNEL_CLOSE, SSH_MSG_CHANNEL_DATA, SSH_MSG_CHANNEL_EOF,
    SSH_MSG_CHANNEL_EXTENDED_DATA, SSH_MSG_CHANNEL_OPEN, SSH_MSG_CHANNEL_REQUEST,
    SSH_MSG_CHANNEL_WINDOW_ADJUST, SSH_MSG_GLOBAL_REQUEST,
};
use crate::crypto_ssh::{
    ChaCha20Poly1305Ssh, ExchangeHashInputs, compute_curve25519_kex, compute_exchange_hash,
    derive_chachapoly_keys, encode_plaintext_packet, try_decode_plaintext_packet,
};
use crate::error::SshError;
use crate::wire::{
    SSH_ED25519_ALG, SshReader, SshWriter, decode_ed25519_pubkey_blob,
    decode_ed25519_signature_blob, ed25519_fingerprint, encode_ed25519_pubkey_blob,
    encode_ed25519_signature_blob,
};

pub use crate::channel::{PtyInfo, SshEvent};

/// Server identification string advertised during the SSHv2 banner exchange.
pub const SERVER_BANNER: &str = "SSH-2.0-RusticOS_4.1";

/// Maximum number of failed authentication attempts before disconnecting.
pub const MAX_AUTH_ATTEMPTS: u32 = 6;

const MAX_BANNER_LINE_LEN: usize = 255;
const MAX_PRE_BANNER_LINES: usize = 16;
const MAX_USERAUTH_PACKETS: u32 = 32;

// SSH transport & userauth message numbers.
const SSH_MSG_DISCONNECT: u8 = 1;
const SSH_MSG_IGNORE: u8 = 2;
const SSH_MSG_UNIMPLEMENTED: u8 = 3;
const SSH_MSG_DEBUG: u8 = 4;
const SSH_MSG_SERVICE_REQUEST: u8 = 5;
const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_NEWKEYS: u8 = 21;
const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
const SSH_MSG_USERAUTH_PK_OK: u8 = 60;

// Disconnect reason codes (RFC 4253 Section 11.1).
const SSH_DISCONNECT_PROTOCOL_ERROR: u32 = 2;
const SSH_DISCONNECT_KEY_EXCHANGE_FAILED: u32 = 3;
const SSH_DISCONNECT_MAC_ERROR: u32 = 5;
const SSH_DISCONNECT_SERVICE_NOT_AVAILABLE: u32 = 7;
const SSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED: u32 = 8;
const SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE: u32 = 14;

const SUPPORTED_KEX_ALGS: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];
const SUPPORTED_HOST_KEY_ALGS: &[&str] = &[SSH_ED25519_ALG];
const SUPPORTED_CIPHER_ALGS: &[&str] = &["chacha20-poly1305@openssh.com"];
const SUPPORTED_MAC_ALGS: &[&str] = &["hmac-sha2-256"];
const SUPPORTED_COMP_ALGS: &[&str] = &["none"];

/// Application-supplied authentication policy invoked by [`SshServerSession`].
pub trait SshAuthBackend {
    /// Returns `true` if `ed25519_pubkey` is authorized to authenticate as `user`.
    fn is_public_key_authorized(&mut self, user: &str, ed25519_pubkey: &[u8; 32]) -> bool;

    /// Returns `true` if `password` is valid for `user`.
    fn verify_password(&mut self, user: &str, password: &str) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionPhase {
    WaitBanner,
    WaitKexInit,
    WaitKexEcdhInit,
    WaitNewKeys,
    Active,
    Closed,
}

/// Sans-I/O SSHv2 server protocol state machine.
///
/// Supports `curve25519-sha256` key exchange, `ssh-ed25519` host and user
/// public-key authentication, `password` authentication, and OpenSSH
/// `chacha20-poly1305@openssh.com` transport encryption.
#[derive(Debug)]
pub struct SshServerSession {
    host_ed25519_seed: [u8; 32],
    host_pubkey: [u8; 32],
    host_key_blob: Vec<u8>,
    ephemeral_x25519_seed: [u8; 32],
    kex_cookie: [u8; 16],

    phase: SessionPhase,
    pre_banner_lines: usize,
    client_banner: Vec<u8>,
    client_kexinit: Vec<u8>,
    server_kexinit: Vec<u8>,
    ignore_next_kex_packet: bool,
    session_id: Option<[u8; 32]>,
    rekey_count: u32,

    rx_seq: u32,
    tx_seq: u32,
    rx_cipher: Option<ChaCha20Poly1305Ssh>,
    pending_rx_cipher: Option<ChaCha20Poly1305Ssh>,
    tx_cipher: Option<ChaCha20Poly1305Ssh>,

    userauth_started: bool,
    userauth_packets: u32,
    failed_auth_attempts: u32,
    authenticated_user: Option<String>,

    channels: ChannelTable,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
}

impl SshServerSession {
    /// Creates a new SSHv2 server session from caller-supplied cryptographic
    /// entropy and immediately queues the server identification banner
    /// (`SSH-2.0-RusticOS_4.1\r\n`) for transmission via [`Self::take_tx`].
    pub fn new(
        host_ed25519_seed: [u8; 32],
        ephemeral_x25519_seed: [u8; 32],
        kex_cookie: [u8; 16],
    ) -> Self {
        let host_pubkey = ed25519_public_from_seed(&host_ed25519_seed);
        let host_key_blob = encode_ed25519_pubkey_blob(&host_pubkey);

        let mut tx_buf = Vec::with_capacity(SERVER_BANNER.len() + 2);
        tx_buf.extend_from_slice(SERVER_BANNER.as_bytes());
        tx_buf.extend_from_slice(b"\r\n");

        Self {
            host_ed25519_seed,
            host_pubkey,
            host_key_blob,
            ephemeral_x25519_seed,
            kex_cookie,
            phase: SessionPhase::WaitBanner,
            pre_banner_lines: 0,
            client_banner: Vec::new(),
            client_kexinit: Vec::new(),
            server_kexinit: Vec::new(),
            ignore_next_kex_packet: false,
            session_id: None,
            rekey_count: 0,
            rx_seq: 0,
            tx_seq: 0,
            rx_cipher: None,
            pending_rx_cipher: None,
            tx_cipher: None,
            userauth_started: false,
            userauth_packets: 0,
            failed_auth_attempts: 0,
            authenticated_user: None,
            channels: ChannelTable::new(),
            rx_buf: Vec::new(),
            tx_buf,
        }
    }

    /// Returns the server's 32-byte Ed25519 host public key.
    pub const fn host_pubkey(&self) -> &[u8; 32] {
        &self.host_pubkey
    }

    /// Returns the OpenSSH `SHA256:<base64>` host key fingerprint.
    pub fn host_fingerprint(&self) -> String {
        ed25519_fingerprint(&self.host_pubkey)
    }

    /// Returns `true` once the session has disconnected or closed.
    pub const fn is_closed(&self) -> bool {
        matches!(self.phase, SessionPhase::Closed)
    }

    /// Returns the authenticated username once user authentication succeeds.
    pub fn authenticated_user(&self) -> Option<&str> {
        self.authenticated_user.as_deref()
    }

    /// Returns the count of failed authentication attempts on this session.
    pub const fn failed_auth_attempts(&self) -> u32 {
        self.failed_auth_attempts
    }

    /// Drains all queued outbound wire bytes ready to send over TCP.
    pub fn take_tx(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.tx_buf)
    }

    /// Feeds incoming TCP bytes from the peer into the state machine and
    /// returns any resulting high-level [`SshEvent`]s.
    pub fn feed(
        &mut self,
        bytes: &[u8],
        auth: &mut impl SshAuthBackend,
    ) -> Result<Vec<SshEvent>, SshError> {
        let mut events = Vec::new();
        if self.is_closed() {
            return Ok(events);
        }
        if !bytes.is_empty() {
            self.rx_buf.extend_from_slice(bytes);
        }

        loop {
            if self.is_closed() {
                break;
            }
            if self.phase == SessionPhase::WaitBanner {
                if !self.process_banner_step()? {
                    break;
                }
                continue;
            }

            let decoded = match self.try_pop_rx_packet() {
                Ok(Some(pkt)) => pkt,
                Ok(None) => break,
                Err(err) => {
                    let reason = match err {
                        SshError::AuthTagMismatch => SSH_DISCONNECT_MAC_ERROR,
                        _ => SSH_DISCONNECT_PROTOCOL_ERROR,
                    };
                    self.disconnect(reason, "packet framing or MAC error");
                    return Err(err);
                }
            };

            let seqno = self.rx_seq;
            self.rx_seq = self.rx_seq.wrapping_add(1);

            if let Err(err) = self.handle_packet(seqno, &decoded, auth, &mut events) {
                if !self.is_closed() {
                    let reason = match err {
                        SshError::KeyExchangeFailed => SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
                        SshError::TooManyAuthFailures => {
                            SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE
                        }
                        _ => SSH_DISCONNECT_PROTOCOL_ERROR,
                    };
                    self.disconnect(reason, "protocol error");
                }
                return Err(err);
            }
        }

        Ok(events)
    }

    /// Queues channel payload data for transmission, chunking by the peer's
    /// negotiated maximum packet size and flow-control window.
    pub fn send_channel_data(&mut self, channel_id: u32, data: &[u8]) {
        if self.is_closed() {
            return;
        }
        let mut out = Vec::new();
        self.channels.queue_data(channel_id, data, &mut out);
        let _ = self.queue_packets(&out);
    }

    /// Sends an `"exit-status"` channel request (`want_reply = false`) to the peer.
    pub fn send_exit_status(&mut self, channel_id: u32, code: u32) {
        if self.is_closed() {
            return;
        }
        let mut out = Vec::new();
        self.channels.queue_exit_status(channel_id, code, &mut out);
        let _ = self.queue_packets(&out);
    }

    /// Sends `SSH_MSG_CHANNEL_EOF` if not already sent or closed.
    pub fn send_channel_eof(&mut self, channel_id: u32) {
        if self.is_closed() {
            return;
        }
        let mut out = Vec::new();
        self.channels.queue_eof(channel_id, &mut out);
        let _ = self.queue_packets(&out);
    }

    /// Sends `SSH_MSG_CHANNEL_CLOSE` if not already sent and cleans up once
    /// both directions are closed.
    pub fn send_channel_close(&mut self, channel_id: u32) {
        if self.is_closed() {
            return;
        }
        let mut out = Vec::new();
        self.channels.queue_close(channel_id, &mut out);
        let _ = self.queue_packets(&out);
    }

    /// Sends `SSH_MSG_DISCONNECT` (when transport framing is active) and marks
    /// the session closed.
    pub fn disconnect(&mut self, reason: u32, description: &str) {
        if self.is_closed() {
            return;
        }
        let past_banner = self.phase != SessionPhase::WaitBanner;
        self.phase = SessionPhase::Closed;
        if past_banner {
            let mut w = SshWriter::with_capacity(16 + description.len());
            w.write_u8(SSH_MSG_DISCONNECT);
            w.write_u32(reason);
            w.write_str(description);
            w.write_str("");
            let _ = self.queue_packet(w.as_slice());
        }
    }

    fn process_banner_step(&mut self) -> Result<bool, SshError> {
        let Some(nl_pos) = self.rx_buf.iter().position(|&b| b == b'\n') else {
            if self.rx_buf.len() > MAX_BANNER_LINE_LEN {
                self.phase = SessionPhase::Closed;
                return Err(SshError::InvalidEncoding);
            }
            return Ok(false);
        };

        if nl_pos + 1 > MAX_BANNER_LINE_LEN {
            self.phase = SessionPhase::Closed;
            return Err(SshError::InvalidEncoding);
        }

        let line_bytes: Vec<u8> = self.rx_buf.drain(..=nl_pos).collect();
        let without_nl = &line_bytes[..line_bytes.len() - 1];
        let trimmed = without_nl.strip_suffix(b"\r").unwrap_or(without_nl);
        let line = str::from_utf8(trimmed).map_err(|_| {
            self.phase = SessionPhase::Closed;
            SshError::InvalidUtf8
        })?;

        if let Some(rest) = line.strip_prefix("SSH-") {
            if !(rest.starts_with("2.0-") || rest.starts_with("1.99-")) {
                self.phase = SessionPhase::WaitKexInit;
                self.disconnect(
                    SSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED,
                    "SSH-2.0 required",
                );
                return Err(SshError::UnsupportedAlgorithm);
            }
            self.client_banner = trimmed.to_vec();
            self.send_server_kexinit()?;
            self.phase = SessionPhase::WaitKexInit;
            return Ok(true);
        }

        self.pre_banner_lines += 1;
        if self.pre_banner_lines > MAX_PRE_BANNER_LINES {
            self.phase = SessionPhase::Closed;
            return Err(SshError::ProtocolError);
        }
        Ok(true)
    }

    fn try_pop_rx_packet(&mut self) -> Result<Option<Vec<u8>>, SshError> {
        let res = match &self.rx_cipher {
            Some(cipher) => cipher.try_open_packet(self.rx_seq, &self.rx_buf)?,
            None => try_decode_plaintext_packet(&self.rx_buf)?,
        };
        match res {
            Some((payload, consumed)) => {
                self.rx_buf.drain(..consumed);
                Ok(Some(payload))
            }
            None => Ok(None),
        }
    }

    fn queue_packets(&mut self, packets: &[Vec<u8>]) -> Result<(), SshError> {
        for pkt in packets {
            self.queue_packet(pkt)?;
        }
        Ok(())
    }

    fn queue_packet(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let pad_source = self.padding_bytes();
        let encoded = match &self.tx_cipher {
            Some(cipher) => cipher.seal_packet(self.tx_seq, payload, &pad_source)?,
            None => encode_plaintext_packet(payload, &pad_source)?,
        };
        self.tx_seq = self.tx_seq.wrapping_add(1);
        self.tx_buf.extend_from_slice(&encoded);
        Ok(())
    }

    fn padding_bytes(&self) -> [u8; 32] {
        let mut input = [0u8; 20];
        input[..16].copy_from_slice(&self.kex_cookie);
        input[16..20].copy_from_slice(&self.tx_seq.to_be_bytes());
        sha256(&input)
    }

    fn send_server_kexinit(&mut self) -> Result<(), SshError> {
        let mut w = SshWriter::with_capacity(256);
        w.write_u8(SSH_MSG_KEXINIT);
        w.write_raw(&self.kex_cookie);
        w.write_name_list(SUPPORTED_KEX_ALGS);
        w.write_name_list(SUPPORTED_HOST_KEY_ALGS);
        w.write_name_list(SUPPORTED_CIPHER_ALGS);
        w.write_name_list(SUPPORTED_CIPHER_ALGS);
        w.write_name_list(SUPPORTED_MAC_ALGS);
        w.write_name_list(SUPPORTED_MAC_ALGS);
        w.write_name_list(SUPPORTED_COMP_ALGS);
        w.write_name_list(SUPPORTED_COMP_ALGS);
        w.write_name_list(&[]);
        w.write_name_list(&[]);
        w.write_bool(false);
        w.write_u32(0);

        let payload = w.into_bytes();
        self.server_kexinit = payload.clone();
        self.queue_packet(&payload)
    }

    fn handle_packet(
        &mut self,
        seqno: u32,
        payload: &[u8],
        auth: &mut impl SshAuthBackend,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let msg_type = *payload.first().ok_or(SshError::InvalidEncoding)?;

        match msg_type {
            SSH_MSG_DISCONNECT => {
                self.phase = SessionPhase::Closed;
                events.push(SshEvent::Disconnected);
                return Ok(());
            }
            SSH_MSG_IGNORE | SSH_MSG_UNIMPLEMENTED | SSH_MSG_DEBUG => {
                return Ok(());
            }
            _ => {}
        }

        match self.phase {
            SessionPhase::WaitBanner | SessionPhase::Closed => Err(SshError::ProtocolError),
            SessionPhase::WaitKexInit => {
                if msg_type != SSH_MSG_KEXINIT {
                    return Err(SshError::ProtocolError);
                }
                self.handle_kexinit(payload)
            }
            SessionPhase::WaitKexEcdhInit => {
                if self.ignore_next_kex_packet {
                    self.ignore_next_kex_packet = false;
                    return Ok(());
                }
                if msg_type != SSH_MSG_KEX_ECDH_INIT {
                    return Err(SshError::ProtocolError);
                }
                self.handle_kex_ecdh_init(&payload[1..])
            }
            SessionPhase::WaitNewKeys => {
                if msg_type != SSH_MSG_NEWKEYS {
                    return Err(SshError::ProtocolError);
                }
                if payload.len() != 1 {
                    return Err(SshError::InvalidEncoding);
                }
                self.rx_cipher = self.pending_rx_cipher.take();
                self.phase = SessionPhase::Active;
                Ok(())
            }
            SessionPhase::Active => {
                self.handle_active_packet(seqno, msg_type, payload, auth, events)
            }
        }
    }

    fn handle_kexinit(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let mut r = SshReader::new(payload);
        let msg = r.read_u8()?;
        if msg != SSH_MSG_KEXINIT {
            return Err(SshError::ProtocolError);
        }
        let _cookie = r.read_bytes(16)?;
        let kex_algs = r.read_name_list()?;
        let host_key_algs = r.read_name_list()?;
        let enc_c2s = r.read_name_list()?;
        let enc_s2c = r.read_name_list()?;
        let _mac_c2s = r.read_name_list()?;
        let _mac_s2c = r.read_name_list()?;
        let comp_c2s = r.read_name_list()?;
        let comp_s2c = r.read_name_list()?;
        let _lang_c2s = r.read_name_list()?;
        let _lang_s2c = r.read_name_list()?;
        let first_kex_packet_follows = r.read_bool()?;
        let _reserved = r.read_u32()?;
        r.expect_eof()?;

        let chosen_kex =
            select_algorithm(&kex_algs, SUPPORTED_KEX_ALGS).ok_or(SshError::KeyExchangeFailed)?;
        let chosen_host_key = select_algorithm(&host_key_algs, SUPPORTED_HOST_KEY_ALGS)
            .ok_or(SshError::KeyExchangeFailed)?;
        let _ =
            select_algorithm(&enc_c2s, SUPPORTED_CIPHER_ALGS).ok_or(SshError::KeyExchangeFailed)?;
        let _ =
            select_algorithm(&enc_s2c, SUPPORTED_CIPHER_ALGS).ok_or(SshError::KeyExchangeFailed)?;
        let _ =
            select_algorithm(&comp_c2s, SUPPORTED_COMP_ALGS).ok_or(SshError::KeyExchangeFailed)?;
        let _ =
            select_algorithm(&comp_s2c, SUPPORTED_COMP_ALGS).ok_or(SshError::KeyExchangeFailed)?;

        self.client_kexinit = payload.to_vec();
        self.ignore_next_kex_packet = first_kex_packet_follows
            && (kex_algs.first().copied() != Some(chosen_kex)
                || host_key_algs.first().copied() != Some(chosen_host_key));
        self.phase = SessionPhase::WaitKexEcdhInit;
        Ok(())
    }

    fn handle_kex_ecdh_init(&mut self, body: &[u8]) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let q_c_slice = r.read_string()?;
        r.expect_eof()?;
        if q_c_slice.len() != 32 {
            return Err(SshError::KeyExchangeFailed);
        }
        let mut q_c = [0u8; 32];
        q_c.copy_from_slice(q_c_slice);

        let (q_s, shared_k) = compute_curve25519_kex(&self.ephemeral_x25519_seed, &q_c)?;
        let exchange_hash = compute_exchange_hash(&ExchangeHashInputs {
            client_banner: &self.client_banner,
            server_banner: SERVER_BANNER.as_bytes(),
            client_kexinit: &self.client_kexinit,
            server_kexinit: &self.server_kexinit,
            host_key_blob: &self.host_key_blob,
            client_eph_pub: &q_c,
            server_eph_pub: &q_s,
            shared_secret: &shared_k,
        });

        let session_id = *self.session_id.get_or_insert(exchange_hash);
        let sig_raw = ed25519_sign(&self.host_ed25519_seed, &exchange_hash);
        let sig_blob = encode_ed25519_signature_blob(&sig_raw);

        let (c2s_key, s2c_key) = derive_chachapoly_keys(&shared_k, &exchange_hash, &session_id);

        let mut reply =
            SshWriter::with_capacity(1 + 4 + self.host_key_blob.len() + 36 + 4 + sig_blob.len());
        reply.write_u8(SSH_MSG_KEX_ECDH_REPLY);
        reply.write_string(&self.host_key_blob);
        reply.write_string(&q_s);
        reply.write_string(&sig_blob);
        self.queue_packet(reply.as_slice())?;

        self.queue_packet(&[SSH_MSG_NEWKEYS])?;
        self.tx_cipher = Some(ChaCha20Poly1305Ssh::new(&s2c_key));
        self.pending_rx_cipher = Some(ChaCha20Poly1305Ssh::new(&c2s_key));

        self.rotate_kex_material(&exchange_hash);
        self.phase = SessionPhase::WaitNewKeys;
        Ok(())
    }

    fn rotate_kex_material(&mut self, exchange_hash: &[u8; 32]) {
        self.rekey_count = self.rekey_count.wrapping_add(1);
        let mut buf = [0u8; 68];
        buf[..32].copy_from_slice(&self.ephemeral_x25519_seed);
        buf[32..64].copy_from_slice(exchange_hash);
        buf[64..68].copy_from_slice(&self.rekey_count.to_be_bytes());
        self.ephemeral_x25519_seed = sha256(&buf);
        let cookie_hash = sha256(&self.ephemeral_x25519_seed);
        self.kex_cookie.copy_from_slice(&cookie_hash[..16]);
    }

    fn handle_active_packet(
        &mut self,
        seqno: u32,
        msg_type: u8,
        payload: &[u8],
        auth: &mut impl SshAuthBackend,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let body = &payload[1..];
        match msg_type {
            SSH_MSG_KEXINIT => {
                self.send_server_kexinit()?;
                self.handle_kexinit(payload)
            }
            SSH_MSG_SERVICE_REQUEST => self.handle_service_request(body),
            SSH_MSG_USERAUTH_REQUEST => self.handle_userauth_request(body, auth, events),
            SSH_MSG_GLOBAL_REQUEST
            | SSH_MSG_CHANNEL_OPEN
            | SSH_MSG_CHANNEL_WINDOW_ADJUST
            | SSH_MSG_CHANNEL_DATA
            | SSH_MSG_CHANNEL_EXTENDED_DATA
            | SSH_MSG_CHANNEL_EOF
            | SSH_MSG_CHANNEL_CLOSE
            | SSH_MSG_CHANNEL_REQUEST => {
                let user = self
                    .authenticated_user
                    .clone()
                    .ok_or(SshError::ProtocolError)?;
                let mut out = Vec::new();
                match msg_type {
                    SSH_MSG_GLOBAL_REQUEST => ChannelTable::handle_global_request(body, &mut out)?,
                    SSH_MSG_CHANNEL_OPEN => self.channels.handle_open(body, &mut out)?,
                    SSH_MSG_CHANNEL_WINDOW_ADJUST => {
                        self.channels.handle_window_adjust(body, &mut out)?
                    }
                    SSH_MSG_CHANNEL_DATA => self.channels.handle_data(body, &mut out, events)?,
                    SSH_MSG_CHANNEL_EXTENDED_DATA => {
                        self.channels.handle_extended_data(body, &mut out)?
                    }
                    SSH_MSG_CHANNEL_EOF => self.channels.handle_eof(body, events)?,
                    SSH_MSG_CHANNEL_CLOSE => self.channels.handle_close(body, &mut out, events)?,
                    SSH_MSG_CHANNEL_REQUEST => self
                        .channels
                        .handle_request(body, &user, &mut out, events)?,
                    _ => unreachable!(),
                }
                self.queue_packets(&out)
            }
            _ => {
                let mut w = SshWriter::with_capacity(5);
                w.write_u8(SSH_MSG_UNIMPLEMENTED);
                w.write_u32(seqno);
                self.queue_packet(w.as_slice())
            }
        }
    }

    fn handle_service_request(&mut self, body: &[u8]) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let service = r.read_str()?;
        r.expect_eof()?;

        if service == "ssh-userauth" {
            self.userauth_started = true;
            let mut w = SshWriter::with_capacity(1 + 4 + service.len());
            w.write_u8(SSH_MSG_SERVICE_ACCEPT);
            w.write_str(service);
            self.queue_packet(w.as_slice())
        } else {
            self.disconnect(
                SSH_DISCONNECT_SERVICE_NOT_AVAILABLE,
                "unsupported SSH service",
            );
            Err(SshError::UnsupportedAlgorithm)
        }
    }

    fn handle_userauth_request(
        &mut self,
        body: &[u8],
        auth: &mut impl SshAuthBackend,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        if !self.userauth_started {
            return Err(SshError::ProtocolError);
        }
        if self.authenticated_user.is_some() {
            return Ok(());
        }

        self.userauth_packets = self.userauth_packets.saturating_add(1);
        if self.userauth_packets > MAX_USERAUTH_PACKETS {
            self.disconnect(
                SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE,
                "too many authentication requests",
            );
            return Err(SshError::TooManyAuthFailures);
        }

        let mut r = SshReader::new(body);
        let user = r.read_str()?;
        let service = r.read_str()?;
        let method = r.read_str()?;

        if service != "ssh-connection" {
            return self.record_auth_failure();
        }

        match method {
            "none" => {
                r.expect_eof()?;
                self.send_userauth_failure()
            }
            "publickey" => self.handle_userauth_publickey(user, service, &mut r, auth, events),
            "password" => self.handle_userauth_password(user, &mut r, auth, events),
            _ => self.record_auth_failure(),
        }
    }

    fn handle_userauth_publickey(
        &mut self,
        user: &str,
        service: &str,
        r: &mut SshReader<'_>,
        auth: &mut impl SshAuthBackend,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let has_signature = r.read_bool()?;
        let alg_name = r.read_str()?;
        let pubkey_blob = r.read_string()?;

        if alg_name != SSH_ED25519_ALG {
            if has_signature {
                let _ = r.read_string()?;
            }
            r.expect_eof()?;
            return self.record_auth_failure();
        }

        let Ok(pubkey) = decode_ed25519_pubkey_blob(pubkey_blob) else {
            return self.record_auth_failure();
        };

        if !has_signature {
            r.expect_eof()?;
            if auth.is_public_key_authorized(user, &pubkey) {
                let mut w =
                    SshWriter::with_capacity(1 + 4 + alg_name.len() + 4 + pubkey_blob.len());
                w.write_u8(SSH_MSG_USERAUTH_PK_OK);
                w.write_str(alg_name);
                w.write_string(pubkey_blob);
                return self.queue_packet(w.as_slice());
            }
            return self.record_auth_failure();
        }

        let sig_blob = r.read_string()?;
        r.expect_eof()?;

        if !auth.is_public_key_authorized(user, &pubkey) {
            return self.record_auth_failure();
        }

        let Ok(signature) = decode_ed25519_signature_blob(sig_blob) else {
            return self.record_auth_failure();
        };
        let session_id = self.session_id.ok_or(SshError::ProtocolError)?;

        let mut signed = SshWriter::with_capacity(
            4 + session_id.len()
                + 1
                + 4
                + user.len()
                + 4
                + service.len()
                + 4
                + "publickey".len()
                + 1
                + 4
                + alg_name.len()
                + 4
                + pubkey_blob.len(),
        );
        signed.write_string(&session_id);
        signed.write_u8(SSH_MSG_USERAUTH_REQUEST);
        signed.write_str(user);
        signed.write_str(service);
        signed.write_str("publickey");
        signed.write_bool(true);
        signed.write_str(alg_name);
        signed.write_string(pubkey_blob);

        if ed25519_verify(&pubkey, signed.as_slice(), &signature).is_ok() {
            self.complete_authentication(user, events)
        } else {
            self.record_auth_failure()
        }
    }

    fn handle_userauth_password(
        &mut self,
        user: &str,
        r: &mut SshReader<'_>,
        auth: &mut impl SshAuthBackend,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let change_password = r.read_bool()?;
        let password = r.read_str()?;
        if change_password {
            let _ = r.read_str()?;
            r.expect_eof()?;
            return self.record_auth_failure();
        }
        r.expect_eof()?;

        if auth.verify_password(user, password) {
            self.complete_authentication(user, events)
        } else {
            self.record_auth_failure()
        }
    }

    fn complete_authentication(
        &mut self,
        user: &str,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let owned = user.to_string();
        self.authenticated_user = Some(owned.clone());
        self.queue_packet(&[SSH_MSG_USERAUTH_SUCCESS])?;
        events.push(SshEvent::Authenticated { user: owned });
        Ok(())
    }

    fn record_auth_failure(&mut self) -> Result<(), SshError> {
        self.failed_auth_attempts = self.failed_auth_attempts.saturating_add(1);
        if self.failed_auth_attempts >= MAX_AUTH_ATTEMPTS {
            self.disconnect(
                SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE,
                "too many authentication failures",
            );
            return Err(SshError::TooManyAuthFailures);
        }
        self.send_userauth_failure()
    }

    fn send_userauth_failure(&mut self) -> Result<(), SshError> {
        let mut w = SshWriter::with_capacity(32);
        w.write_u8(SSH_MSG_USERAUTH_FAILURE);
        w.write_name_list(&["publickey", "password"]);
        w.write_bool(false);
        self.queue_packet(w.as_slice())
    }
}

fn select_algorithm<'a>(client_list: &[&'a str], server_list: &[&str]) -> Option<&'a str> {
    client_list
        .iter()
        .copied()
        .find(|alg| server_list.contains(alg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::SshWriter;
    use rustic_crypto::x25519_base;

    struct MockAuth {
        allowed_key: [u8; 32],
    }

    impl SshAuthBackend for MockAuth {
        fn is_public_key_authorized(&mut self, user: &str, ed25519_pubkey: &[u8; 32]) -> bool {
            user == "joe" && ed25519_pubkey == &self.allowed_key
        }

        fn verify_password(&mut self, user: &str, password: &str) -> bool {
            user == "joe" && password == "rustic-secret"
        }
    }

    struct MiniClient {
        banner: &'static [u8],
        kexinit_payload: Vec<u8>,
        eph_priv: [u8; 32],
        tx_seq: u32,
        rx_seq: u32,
        tx_cipher: Option<ChaCha20Poly1305Ssh>,
        rx_cipher: Option<ChaCha20Poly1305Ssh>,
        rx_buf: Vec<u8>,
        session_id: [u8; 32],
    }

    impl MiniClient {
        fn new() -> Self {
            let mut kex = SshWriter::new();
            kex.write_u8(SSH_MSG_KEXINIT);
            kex.write_raw(&[0x99u8; 16]);
            kex.write_name_list(&[
                "curve25519-sha256",
                "ext-info-c",
                "kex-strict-c-v00@openssh.com",
            ]);
            kex.write_name_list(&["ssh-ed25519"]);
            kex.write_name_list(&["chacha20-poly1305@openssh.com"]);
            kex.write_name_list(&["chacha20-poly1305@openssh.com"]);
            kex.write_name_list(&["hmac-sha2-256"]);
            kex.write_name_list(&["hmac-sha2-256"]);
            kex.write_name_list(&["none"]);
            kex.write_name_list(&["none"]);
            kex.write_name_list(&[]);
            kex.write_name_list(&[]);
            kex.write_bool(false);
            kex.write_u32(0);

            Self {
                banner: b"SSH-2.0-MiniTestClient_1.0",
                kexinit_payload: kex.into_bytes(),
                eph_priv: [0x77u8; 32],
                tx_seq: 0,
                rx_seq: 0,
                tx_cipher: None,
                rx_cipher: None,
                rx_buf: Vec::new(),
                session_id: [0u8; 32],
            }
        }

        fn send_pkt(&mut self, payload: &[u8]) -> Vec<u8> {
            let wire = match &self.tx_cipher {
                Some(c) => c.seal_packet(self.tx_seq, payload, &[0x11u8; 16]).unwrap(),
                None => encode_plaintext_packet(payload, &[0x11u8; 16]).unwrap(),
            };
            self.tx_seq += 1;
            wire
        }

        fn recv_pkt(&mut self) -> Vec<u8> {
            let res = match &self.rx_cipher {
                Some(c) => c.try_open_packet(self.rx_seq, &self.rx_buf).unwrap(),
                None => try_decode_plaintext_packet(&self.rx_buf).unwrap(),
            }
            .expect("expected complete server packet");
            self.rx_buf.drain(..res.1);
            self.rx_seq += 1;
            res.0
        }

        fn handshake(&mut self, server: &mut SshServerSession, auth: &mut MockAuth) {
            let server_banner = server.take_tx();
            assert_eq!(server_banner, b"SSH-2.0-RusticOS_4.1\r\n");

            let mut to_server = Vec::new();
            to_server.extend_from_slice(self.banner);
            to_server.extend_from_slice(b"\r\n");
            to_server.extend_from_slice(&self.send_pkt(&self.kexinit_payload.clone()));
            let q_c = x25519_base(&self.eph_priv);
            let mut ecdh_init = SshWriter::new();
            ecdh_init.write_u8(SSH_MSG_KEX_ECDH_INIT);
            ecdh_init.write_string(&q_c);
            to_server.extend_from_slice(&self.send_pkt(ecdh_init.as_slice()));

            let ev = server.feed(&to_server, auth).unwrap();
            assert!(ev.is_empty());

            self.rx_buf.extend_from_slice(&server.take_tx());
            let server_kexinit = self.recv_pkt();
            assert_eq!(server_kexinit[0], SSH_MSG_KEXINIT);

            let ecdh_reply = self.recv_pkt();
            assert_eq!(ecdh_reply[0], SSH_MSG_KEX_ECDH_REPLY);
            let mut r = SshReader::new(&ecdh_reply[1..]);
            let k_s = r.read_string().unwrap();
            let q_s_slice = r.read_string().unwrap();
            let sig_blob = r.read_string().unwrap();
            let mut q_s = [0u8; 32];
            q_s.copy_from_slice(q_s_slice);

            let shared_k = rustic_crypto::x25519_diffie_hellman(&self.eph_priv, &q_s).unwrap();
            let h = compute_exchange_hash(&ExchangeHashInputs {
                client_banner: self.banner,
                server_banner: SERVER_BANNER.as_bytes(),
                client_kexinit: &self.kexinit_payload,
                server_kexinit: &server_kexinit,
                host_key_blob: k_s,
                client_eph_pub: &q_c,
                server_eph_pub: &q_s,
                shared_secret: &shared_k,
            });
            self.session_id = h;

            let host_pub = decode_ed25519_pubkey_blob(k_s).unwrap();
            let sig = decode_ed25519_signature_blob(sig_blob).unwrap();
            ed25519_verify(&host_pub, &h, &sig).unwrap();

            let newkeys = self.recv_pkt();
            assert_eq!(newkeys, [SSH_MSG_NEWKEYS]);

            let (c2s, s2c) = derive_chachapoly_keys(&shared_k, &h, &h);
            self.rx_cipher = Some(ChaCha20Poly1305Ssh::new(&s2c));

            let mut client_newkeys_and_svc = self.send_pkt(&[SSH_MSG_NEWKEYS]);
            self.tx_cipher = Some(ChaCha20Poly1305Ssh::new(&c2s));

            let mut svc_req = SshWriter::new();
            svc_req.write_u8(SSH_MSG_SERVICE_REQUEST);
            svc_req.write_str("ssh-userauth");
            client_newkeys_and_svc.extend_from_slice(&self.send_pkt(svc_req.as_slice()));

            server.feed(&client_newkeys_and_svc, auth).unwrap();
            self.rx_buf.extend_from_slice(&server.take_tx());
            let svc_acc = self.recv_pkt();
            assert_eq!(svc_acc[0], SSH_MSG_SERVICE_ACCEPT);
        }
    }

    #[test]
    fn password_auth_success_and_max_failure_disconnect() {
        let mut auth = MockAuth {
            allowed_key: [0u8; 32],
        };

        let mut server = SshServerSession::new([0x11u8; 32], [0x22u8; 32], [0x33u8; 16]);
        let mut client = MiniClient::new();
        client.handshake(&mut server, &mut auth);

        let mut bad_pw = SshWriter::new();
        bad_pw.write_u8(SSH_MSG_USERAUTH_REQUEST);
        bad_pw.write_str("joe");
        bad_pw.write_str("ssh-connection");
        bad_pw.write_str("password");
        bad_pw.write_bool(false);
        bad_pw.write_str("wrong");
        let wire = client.send_pkt(bad_pw.as_slice());
        assert!(server.feed(&wire, &mut auth).unwrap().is_empty());
        assert_eq!(server.failed_auth_attempts(), 1);
        client.rx_buf.extend_from_slice(&server.take_tx());
        assert_eq!(client.recv_pkt()[0], SSH_MSG_USERAUTH_FAILURE);

        let mut good_pw = SshWriter::new();
        good_pw.write_u8(SSH_MSG_USERAUTH_REQUEST);
        good_pw.write_str("joe");
        good_pw.write_str("ssh-connection");
        good_pw.write_str("password");
        good_pw.write_bool(false);
        good_pw.write_str("rustic-secret");
        let wire = client.send_pkt(good_pw.as_slice());
        let events = server.feed(&wire, &mut auth).unwrap();
        assert_eq!(
            events,
            alloc::vec![SshEvent::Authenticated {
                user: "joe".to_string()
            }]
        );
        assert_eq!(server.authenticated_user(), Some("joe"));
        client.rx_buf.extend_from_slice(&server.take_tx());
        assert_eq!(client.recv_pkt(), [SSH_MSG_USERAUTH_SUCCESS]);

        let mut server2 = SshServerSession::new([0x11u8; 32], [0x44u8; 32], [0x55u8; 16]);
        let mut client2 = MiniClient::new();
        client2.handshake(&mut server2, &mut auth);

        for attempt in 1..=MAX_AUTH_ATTEMPTS {
            let wire = client2.send_pkt(bad_pw.as_slice());
            let res = server2.feed(&wire, &mut auth);
            client2.rx_buf.extend_from_slice(&server2.take_tx());
            let reply = client2.recv_pkt();
            if attempt < MAX_AUTH_ATTEMPTS {
                assert!(res.is_ok());
                assert_eq!(reply[0], SSH_MSG_USERAUTH_FAILURE);
            } else {
                assert_eq!(res, Err(SshError::TooManyAuthFailures));
                assert_eq!(reply[0], SSH_MSG_DISCONNECT);
                assert!(server2.is_closed());
            }
        }
    }

    #[test]
    fn rejects_unauthenticated_channel_open_and_tampered_poly1305_tag() {
        let mut auth = MockAuth {
            allowed_key: [0u8; 32],
        };
        let mut server = SshServerSession::new([0x11u8; 32], [0x22u8; 32], [0x33u8; 16]);
        let mut client = MiniClient::new();
        client.handshake(&mut server, &mut auth);

        let mut open = SshWriter::new();
        open.write_u8(SSH_MSG_CHANNEL_OPEN);
        open.write_str("session");
        open.write_u32(0);
        open.write_u32(65536);
        open.write_u32(32768);
        let wire = client.send_pkt(open.as_slice());
        assert_eq!(server.feed(&wire, &mut auth), Err(SshError::ProtocolError));
        assert!(server.is_closed());

        let mut server2 = SshServerSession::new([0x11u8; 32], [0x66u8; 32], [0x77u8; 16]);
        let mut client2 = MiniClient::new();
        client2.handshake(&mut server2, &mut auth);
        let mut pkt = client2.send_pkt(&[SSH_MSG_IGNORE, 0, 0, 0, 0]);
        let last = pkt.len() - 1;
        pkt[last] ^= 0x01;
        assert_eq!(
            server2.feed(&pkt, &mut auth),
            Err(SshError::AuthTagMismatch)
        );
        assert!(server2.is_closed());
    }
}
