// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` sans-I/O RFC 9113 HTTP/2 client state machine with
//! HPACK compression, binary framing, flow-control `WINDOW_UPDATE`, `PING`/`SETTINGS`
//! handling, `GOAWAY`/`RST_STREAM`, and concurrent multi-stream multiplexing.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::NetError;
use crate::hpack::{DEFAULT_HPACK_TABLE_SIZE, HpackDecoder, HpackEncoder};
use crate::http::{HttpRequest, HttpResponse, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES};
use crate::inflate::{inflate_gzip, inflate_raw, inflate_zlib};

/// RFC 9113 Section 3.4 24-byte HTTP/2 client connection preface.
pub const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HTTP/2 frame type identifiers (RFC 9113 Section 6).
pub const FRAME_DATA: u8 = 0x00;
pub const FRAME_HEADERS: u8 = 0x01;
pub const FRAME_PRIORITY: u8 = 0x02;
pub const FRAME_RST_STREAM: u8 = 0x03;
pub const FRAME_SETTINGS: u8 = 0x04;
pub const FRAME_PUSH_PROMISE: u8 = 0x05;
pub const FRAME_PING: u8 = 0x06;
pub const FRAME_GOAWAY: u8 = 0x07;
pub const FRAME_WINDOW_UPDATE: u8 = 0x08;
pub const FRAME_CONTINUATION: u8 = 0x09;

/// HTTP/2 frame flags.
pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_END_HEADERS: u8 = 0x04;
pub const FLAG_PADDED: u8 = 0x08;
pub const FLAG_PRIORITY: u8 = 0x20;

/// HTTP/2 SETTINGS identifiers (RFC 9113 Section 6.5.2).
pub const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x01;
pub const SETTINGS_ENABLE_PUSH: u16 = 0x02;
pub const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x03;
pub const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
pub const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;

/// Default RFC 9113 initial flow-control window size (65,535 bytes).
const DEFAULT_INITIAL_WINDOW: i64 = 65_535;
/// Default RFC 9113 maximum frame payload size (16,384 bytes).
const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
/// Maximum HTTP/2 frame payload size we accept from peers (64 KiB).
const MAX_ACCEPTED_FRAME_SIZE: usize = 65_536;
/// Connection-level receive window target (1 MiB) so large bodies stream without stalling.
const LOCAL_CONN_WINDOW_INCREMENT: u32 = 1024 * 1024 - 65_535;
/// Stream-level initial receive window we advertise in SETTINGS (256 KiB).
const LOCAL_STREAM_INITIAL_WINDOW: u32 = 262_144;
/// Refill threshold for sending stream/connection `WINDOW_UPDATE`.
const WINDOW_REFILL_THRESHOLD: u32 = 32_768;

/// Decoded HTTP/2 binary frame (9-byte header + payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H2Frame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

/// Encodes an HTTP/2 frame onto `out`.
pub fn encode_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

#[derive(Clone, Debug)]
struct StreamState {
    headers_block: Vec<u8>,
    headers_complete: bool,
    status: Option<u16>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    end_stream_rx: bool,
    rx_unacked: u32,
    reset_error: Option<u32>,
}

impl StreamState {
    const fn new() -> Self {
        Self {
            headers_block: Vec::new(),
            headers_complete: false,
            status: None,
            headers: Vec::new(),
            body: Vec::new(),
            end_stream_rx: false,
            rx_unacked: 0,
            reset_error: None,
        }
    }
}

/// Incremental response chunk drained from an active HTTP/2 stream (M62 SSE streaming).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H2StreamChunk {
    /// Decoded HTTP status code once response `HEADERS` have completed.
    pub status: Option<u16>,
    /// Newly arrived raw `DATA` payload bytes (drained from the stream buffer).
    pub data: Vec<u8>,
    /// `true` once `END_STREAM` has been received for this stream.
    pub done: bool,
}

/// Pure sans-I/O RFC 9113 HTTP/2 client session supporting concurrent multiplexed
/// streams and persistent connection reuse over TLS 1.3 ALPN `h2`.
#[derive(Clone, Debug)]
pub struct H2Client {
    encoder: HpackEncoder,
    decoder: HpackDecoder,
    next_stream_id: u32,
    peer_max_frame_size: usize,
    peer_max_concurrent: u32,
    peer_conn_window: i64,
    local_conn_unacked: u32,
    rx_buf: Vec<u8>,
    outgoing: Vec<u8>,
    streams: BTreeMap<u32, StreamState>,
    completed: BTreeMap<u32, Result<HttpResponse, NetError>>,
    continuation_stream: Option<u32>,
    goaway_received: bool,
    failed: bool,
    requests_sent: u64,
}

impl H2Client {
    /// Creates a new HTTP/2 client and immediately queues the RFC 9113 client
    /// connection preface, initial `SETTINGS`, and connection `WINDOW_UPDATE`.
    pub fn new() -> Self {
        let mut outgoing = Vec::with_capacity(96);
        outgoing.extend_from_slice(H2_CLIENT_PREFACE);

        // Initial client SETTINGS: ENABLE_PUSH=0, MAX_CONCURRENT_STREAMS=32,
        // INITIAL_WINDOW_SIZE=262144, MAX_FRAME_SIZE=16384.
        let mut settings = Vec::with_capacity(24);
        for &(id, val) in &[
            (SETTINGS_ENABLE_PUSH, 0u32),
            (SETTINGS_MAX_CONCURRENT_STREAMS, 32u32),
            (SETTINGS_INITIAL_WINDOW_SIZE, LOCAL_STREAM_INITIAL_WINDOW),
            (SETTINGS_MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE as u32),
        ] {
            settings.extend_from_slice(&id.to_be_bytes());
            settings.extend_from_slice(&val.to_be_bytes());
        }
        encode_frame(&mut outgoing, FRAME_SETTINGS, 0, 0, &settings);

        // Increase connection receive window to 1 MiB immediately.
        encode_frame(
            &mut outgoing,
            FRAME_WINDOW_UPDATE,
            0,
            0,
            &LOCAL_CONN_WINDOW_INCREMENT.to_be_bytes(),
        );

        Self {
            encoder: HpackEncoder::new(),
            decoder: HpackDecoder::new(),
            next_stream_id: 1,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_max_concurrent: 100,
            peer_conn_window: DEFAULT_INITIAL_WINDOW,
            local_conn_unacked: 0,
            rx_buf: Vec::new(),
            outgoing,
            streams: BTreeMap::new(),
            completed: BTreeMap::new(),
            continuation_stream: None,
            goaway_received: false,
            failed: false,
            requests_sent: 0,
        }
    }

    /// Returns `true` if this HTTP/2 connection can accept new multiplexed streams.
    pub fn is_usable(&self) -> bool {
        !self.goaway_received
            && !self.failed
            && self.next_stream_id < 0x7fff_fff0
            && (self.streams.len() as u32) < self.peer_max_concurrent
    }

    /// Returns total HTTP/2 requests opened on this connection.
    pub const fn requests_sent(&self) -> u64 {
        self.requests_sent
    }

    /// Returns `true` if a `GOAWAY` frame has been received from the peer.
    pub const fn goaway_received(&self) -> bool {
        self.goaway_received
    }

    /// Drains and returns queued outbound HTTP/2 wire bytes.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outgoing)
    }

    /// Opens a new odd-numbered HTTP/2 stream for `req`, queuing `HEADERS` (and
    /// chunked `DATA` frames when `req.body` is non-empty) and returning `stream_id`.
    pub fn open_request(&mut self, req: &HttpRequest) -> Result<u32, NetError> {
        if !self.is_usable() {
            return Err(NetError::TcpClosed);
        }
        let stream_id = self.next_stream_id;
        self.next_stream_id = self
            .next_stream_id
            .checked_add(2)
            .ok_or(NetError::TcpClosed)?;

        let path = if req.path.is_empty() {
            "/"
        } else {
            req.path.as_str()
        };
        let mut hlist: Vec<(String, String)> = Vec::with_capacity(6 + req.headers.len());
        hlist.push((":method".to_string(), req.method.as_str().to_string()));
        hlist.push((":scheme".to_string(), "https".to_string()));
        hlist.push((":authority".to_string(), req.host.clone()));
        hlist.push((":path".to_string(), path.to_string()));

        let mut has_ua = false;
        let mut has_accept_enc = false;
        for (k, v) in &req.headers {
            let lower = k.to_ascii_lowercase();
            // RFC 9113 Section 8.2.2: strip connection-specific HTTP/1.1 headers.
            if matches!(
                lower.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
                    | "host"
            ) {
                continue;
            }
            if lower == "user-agent" {
                has_ua = true;
            } else if lower == "accept-encoding" {
                has_accept_enc = true;
            }
            hlist.push((lower, v.clone()));
        }
        if !has_ua {
            hlist.push(("user-agent".to_string(), "RusticOS-Net/2.0".to_string()));
        }
        if !has_accept_enc {
            hlist.push(("accept-encoding".to_string(), "gzip, deflate".to_string()));
        }

        let refs: Vec<(&str, &str)> = hlist
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let hblock = self.encoder.encode(&refs);

        let has_body = !req.body.is_empty();
        let max_frame = self.peer_max_frame_size.max(DEFAULT_MAX_FRAME_SIZE);
        let mut offset = 0usize;
        let mut first = true;
        while offset < hblock.len() || first {
            let end = (offset + max_frame).min(hblock.len());
            let is_last = end >= hblock.len();
            let mut flags = 0u8;
            if is_last {
                flags |= FLAG_END_HEADERS;
            }
            if first && !has_body {
                flags |= FLAG_END_STREAM;
            }
            let ftype = if first {
                FRAME_HEADERS
            } else {
                FRAME_CONTINUATION
            };
            encode_frame(
                &mut self.outgoing,
                ftype,
                flags,
                stream_id,
                &hblock[offset..end],
            );
            offset = end;
            first = false;
        }

        if has_body {
            let mut b_off = 0usize;
            while b_off < req.body.len() {
                let chunk_len = (req.body.len() - b_off).min(max_frame);
                let is_last = b_off + chunk_len >= req.body.len();
                let flags = if is_last { FLAG_END_STREAM } else { 0 };
                encode_frame(
                    &mut self.outgoing,
                    FRAME_DATA,
                    flags,
                    stream_id,
                    &req.body[b_off..b_off + chunk_len],
                );
                self.peer_conn_window -= chunk_len as i64;
                b_off += chunk_len;
            }
        }

        self.streams.insert(stream_id, StreamState::new());
        self.requests_sent = self.requests_sent.saturating_add(1);
        Ok(stream_id)
    }

    /// Feeds decrypted TLS bytes into the HTTP/2 frame state machine.
    pub fn feed_bytes(&mut self, data: &[u8]) -> Result<(), NetError> {
        if self.failed {
            return Err(NetError::HttpFormat);
        }
        self.rx_buf.extend_from_slice(data);
        let res = self.process_frames();
        if res.is_err() {
            self.failed = true;
        }
        res
    }

    /// Returns `true` when `stream_id` has completed response headers for a non-redirect
    /// response whose declared `content-length` or buffered payload already exceeds
    /// `max_body_bytes` so single-shot callers can fail fast before buffering huge bodies.
    pub fn stream_exceeds_body_cap(&self, stream_id: u32, max_body_bytes: usize) -> bool {
        let Some(st) = self.streams.get(&stream_id) else {
            return false;
        };
        if !st.headers_complete || matches!(st.status, Some(301 | 302 | 303 | 307 | 308)) {
            return false;
        }
        if compressed_content_encoding(&st.headers).is_some() {
            return st.body.len() > max_body_bytes.saturating_add(4096);
        }
        if st
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .is_some_and(|cl| cl > max_body_bytes)
        {
            return true;
        }
        st.body.len() > max_body_bytes
    }

    /// Takes the completed response (or stream error) for `stream_id`, if ready.
    pub fn take_completed(&mut self, stream_id: u32) -> Option<Result<HttpResponse, NetError>> {
        self.completed.remove(&stream_id)
    }

    /// Drains any incrementally received response status and `DATA` chunk for `stream_id`
    /// without waiting for `END_STREAM` (enabling real-time SSE over HTTP/2).
    ///
    /// When the response carries a compressed `content-encoding` (`gzip`, `x-gzip`, or
    /// `deflate`), compressed bytes remain buffered until `END_STREAM` triggers
    /// [`Self::finalize_stream`] so decompression succeeds on the full payload.
    pub fn poll_stream_chunk(&mut self, stream_id: u32) -> Result<H2StreamChunk, NetError> {
        if let Some(done_res) = self.completed.remove(&stream_id) {
            let resp = done_res?;
            return Ok(H2StreamChunk {
                status: Some(resp.status),
                data: resp.body,
                done: true,
            });
        }
        let Some(st) = self.streams.get_mut(&stream_id) else {
            return Err(NetError::TcpClosed);
        };
        let data = if compressed_content_encoding(&st.headers).is_some() {
            Vec::new()
        } else {
            core::mem::take(&mut st.body)
        };
        Ok(H2StreamChunk {
            status: st.status,
            data,
            done: st.end_stream_rx,
        })
    }

    /// Sends a graceful RFC 9113 `GOAWAY` (`NO_ERROR`) frame.
    pub fn send_goaway(&mut self) {
        let mut payload = [0u8; 8];
        // last_stream_id = 0 (client initiated no server-pushed streams), error = 0 (NO_ERROR).
        payload[0..4].copy_from_slice(&0u32.to_be_bytes());
        payload[4..8].copy_from_slice(&0u32.to_be_bytes());
        encode_frame(&mut self.outgoing, FRAME_GOAWAY, 0, 0, &payload);
        self.goaway_received = true;
    }

    fn process_frames(&mut self) -> Result<(), NetError> {
        while self.rx_buf.len() >= 9 {
            let len = (usize::from(self.rx_buf[0]) << 16)
                | (usize::from(self.rx_buf[1]) << 8)
                | usize::from(self.rx_buf[2]);
            if len > MAX_ACCEPTED_FRAME_SIZE {
                return Err(NetError::HttpFormat);
            }
            if self.rx_buf.len() < 9 + len {
                break;
            }
            let frame_type = self.rx_buf[3];
            let flags = self.rx_buf[4];
            let stream_id = u32::from_be_bytes([
                self.rx_buf[5],
                self.rx_buf[6],
                self.rx_buf[7],
                self.rx_buf[8],
            ]) & 0x7fff_ffff;
            let payload: Vec<u8> = self.rx_buf.drain(..9 + len).skip(9).collect();

            // RFC 9113 Section 6.10: while awaiting CONTINUATION, no other frame may interleave.
            if let Some(expected_sid) = self.continuation_stream
                && (frame_type != FRAME_CONTINUATION || stream_id != expected_sid)
            {
                return Err(NetError::HttpFormat);
            }

            match frame_type {
                FRAME_SETTINGS => self.handle_settings(flags, stream_id, &payload)?,
                FRAME_PING => self.handle_ping(flags, stream_id, &payload)?,
                FRAME_WINDOW_UPDATE => self.handle_window_update(stream_id, &payload)?,
                FRAME_GOAWAY => self.handle_goaway(stream_id, &payload)?,
                FRAME_HEADERS => self.handle_headers(flags, stream_id, &payload)?,
                FRAME_CONTINUATION => self.handle_continuation(flags, stream_id, &payload)?,
                FRAME_DATA => self.handle_data(flags, stream_id, &payload)?,
                FRAME_RST_STREAM => self.handle_rst_stream(stream_id, &payload)?,
                FRAME_PRIORITY => {
                    if stream_id == 0 || payload.len() != 5 {
                        return Err(NetError::HttpFormat);
                    }
                }
                FRAME_PUSH_PROMISE => {
                    // We advertised SETTINGS_ENABLE_PUSH = 0; server MUST NOT send PUSH_PROMISE.
                    return Err(NetError::HttpFormat);
                }
                _ => {
                    // RFC 9113 Section 4.1: unknown extension frame types MUST be ignored.
                }
            }
        }
        Ok(())
    }

    fn handle_settings(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<(), NetError> {
        if stream_id != 0 {
            return Err(NetError::HttpFormat);
        }
        if (flags & FLAG_ACK) != 0 {
            if !payload.is_empty() {
                return Err(NetError::HttpFormat);
            }
            return Ok(());
        }
        if !payload.len().is_multiple_of(6) {
            return Err(NetError::HttpFormat);
        }
        for chunk in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                SETTINGS_HEADER_TABLE_SIZE => {
                    self.encoder.set_max_table_size(val as usize);
                }
                SETTINGS_MAX_CONCURRENT_STREAMS => {
                    self.peer_max_concurrent = val.max(1);
                }
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    if val > 0x7fff_ffff {
                        return Err(NetError::HttpFormat);
                    }
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    if !(DEFAULT_MAX_FRAME_SIZE as u32..=16_777_215).contains(&val) {
                        return Err(NetError::HttpFormat);
                    }
                    self.peer_max_frame_size = (val as usize).min(MAX_ACCEPTED_FRAME_SIZE);
                }
                _ => {}
            }
        }
        // Acknowledge peer SETTINGS per RFC 9113 Section 6.5.
        encode_frame(&mut self.outgoing, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        Ok(())
    }

    fn handle_ping(&mut self, flags: u8, stream_id: u32, payload: &[u8]) -> Result<(), NetError> {
        if stream_id != 0 || payload.len() != 8 {
            return Err(NetError::HttpFormat);
        }
        if (flags & FLAG_ACK) == 0 {
            encode_frame(&mut self.outgoing, FRAME_PING, FLAG_ACK, 0, payload);
        }
        Ok(())
    }

    fn handle_window_update(&mut self, stream_id: u32, payload: &[u8]) -> Result<(), NetError> {
        if payload.len() != 4 {
            return Err(NetError::HttpFormat);
        }
        let inc =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
        if inc == 0 {
            return Err(NetError::HttpFormat);
        }
        if stream_id == 0 {
            self.peer_conn_window = self.peer_conn_window.saturating_add(i64::from(inc));
            if self.peer_conn_window > 0x7fff_ffff {
                return Err(NetError::HttpFormat);
            }
        }
        Ok(())
    }

    fn handle_goaway(&mut self, stream_id: u32, payload: &[u8]) -> Result<(), NetError> {
        if stream_id != 0 || payload.len() < 8 {
            return Err(NetError::HttpFormat);
        }
        let last_sid =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
        self.goaway_received = true;
        // Any stream above `last_sid` will never be processed by the peer.
        let aborted: Vec<u32> = self
            .streams
            .keys()
            .copied()
            .filter(|&sid| sid > last_sid)
            .collect();
        for sid in aborted {
            self.streams.remove(&sid);
            self.completed.insert(sid, Err(NetError::TcpClosed));
        }
        Ok(())
    }

    fn handle_rst_stream(&mut self, stream_id: u32, payload: &[u8]) -> Result<(), NetError> {
        if stream_id == 0 || payload.len() != 4 {
            return Err(NetError::HttpFormat);
        }
        let err_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if let Some(mut st) = self.streams.remove(&stream_id) {
            st.reset_error = Some(err_code);
            self.completed.insert(stream_id, Err(NetError::HttpFormat));
        }
        Ok(())
    }

    fn handle_headers(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<(), NetError> {
        if stream_id == 0 {
            return Err(NetError::HttpFormat);
        }
        let mut slice = strip_padding(flags, payload)?;
        if (flags & FLAG_PRIORITY) != 0 {
            if slice.len() < 5 {
                return Err(NetError::HttpFormat);
            }
            slice = &slice[5..];
        }
        let end_stream = (flags & FLAG_END_STREAM) != 0;
        let end_headers = (flags & FLAG_END_HEADERS) != 0;

        let Some(st) = self.streams.get_mut(&stream_id) else {
            // Decode into HPACK state anyway to keep the dynamic table synchronized!
            if end_headers {
                let _ = self.decoder.decode(slice)?;
            }
            return Ok(());
        };
        if st.headers_block.len().saturating_add(slice.len()) > MAX_HTTP_HEADER_BYTES {
            return Err(NetError::HttpFormat);
        }
        st.headers_block.extend_from_slice(slice);
        if end_stream {
            st.end_stream_rx = true;
        }
        if end_headers {
            self.continuation_stream = None;
            self.finish_header_block(stream_id)?;
        } else {
            self.continuation_stream = Some(stream_id);
        }
        Ok(())
    }

    fn handle_continuation(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<(), NetError> {
        if self.continuation_stream != Some(stream_id) {
            return Err(NetError::HttpFormat);
        }
        let end_headers = (flags & FLAG_END_HEADERS) != 0;
        let st = self
            .streams
            .get_mut(&stream_id)
            .ok_or(NetError::HttpFormat)?;
        if st.headers_block.len().saturating_add(payload.len()) > MAX_HTTP_HEADER_BYTES {
            return Err(NetError::HttpFormat);
        }
        st.headers_block.extend_from_slice(payload);
        if end_headers {
            self.continuation_stream = None;
            self.finish_header_block(stream_id)?;
        }
        Ok(())
    }

    fn finish_header_block(&mut self, stream_id: u32) -> Result<(), NetError> {
        let block = {
            let st = self
                .streams
                .get_mut(&stream_id)
                .ok_or(NetError::HttpFormat)?;
            core::mem::take(&mut st.headers_block)
        };
        let decoded = self.decoder.decode(&block)?;
        let st = self
            .streams
            .get_mut(&stream_id)
            .ok_or(NetError::HttpFormat)?;
        let is_trailers = st.headers_complete;
        let mut status: Option<u16> = None;
        for (name, value) in decoded {
            if let Some(pseudo) = name.strip_prefix(':') {
                if is_trailers {
                    return Err(NetError::HttpFormat);
                }
                if pseudo == "status" {
                    status = value.parse::<u16>().ok();
                }
            } else {
                st.headers.push((name, value));
            }
        }
        if !is_trailers {
            let code = status.ok_or(NetError::HttpFormat)?;
            // Ignore 1xx informational responses (e.g., 100 Continue / 103 Early Hints).
            if (100..200).contains(&code) {
                st.headers.clear();
                return Ok(());
            }
            st.status = Some(code);
            st.headers_complete = true;
        }
        if st.end_stream_rx {
            self.finalize_stream(stream_id)?;
        }
        Ok(())
    }

    fn handle_data(&mut self, flags: u8, stream_id: u32, payload: &[u8]) -> Result<(), NetError> {
        if stream_id == 0 {
            return Err(NetError::HttpFormat);
        }
        let raw_len = payload.len() as u32;
        let data = strip_padding(flags, payload)?;
        let end_stream = (flags & FLAG_END_STREAM) != 0;

        // Flow-control window credit accounting (connection-level counts full frame payload).
        self.local_conn_unacked = self.local_conn_unacked.saturating_add(raw_len);
        if self.local_conn_unacked >= WINDOW_REFILL_THRESHOLD {
            let inc = core::mem::take(&mut self.local_conn_unacked);
            encode_frame(
                &mut self.outgoing,
                FRAME_WINDOW_UPDATE,
                0,
                0,
                &inc.to_be_bytes(),
            );
        }

        let Some(st) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if !st.headers_complete {
            return Err(NetError::HttpFormat);
        }
        if st.body.len().saturating_add(data.len()) > MAX_HTTP_BODY_BYTES {
            return Err(NetError::HttpFormat);
        }
        st.body.extend_from_slice(data);
        st.rx_unacked = st.rx_unacked.saturating_add(raw_len);
        if end_stream {
            st.end_stream_rx = true;
            self.finalize_stream(stream_id)?;
        } else if st.rx_unacked >= WINDOW_REFILL_THRESHOLD {
            let inc = core::mem::take(&mut st.rx_unacked);
            encode_frame(
                &mut self.outgoing,
                FRAME_WINDOW_UPDATE,
                0,
                stream_id,
                &inc.to_be_bytes(),
            );
        }
        Ok(())
    }

    fn finalize_stream(&mut self, stream_id: u32) -> Result<(), NetError> {
        let st = self
            .streams
            .remove(&stream_id)
            .ok_or(NetError::HttpFormat)?;
        let status = st.status.ok_or(NetError::HttpFormat)?;
        let mut body = st.body;

        // Decompress Content-Encoding (gzip / deflate) identically to HTTP/1.1 parser.
        if !body.is_empty()
            && let Some(enc) = compressed_content_encoding(&st.headers)
        {
            body = match enc {
                CompressedEncoding::Gzip => {
                    inflate_gzip(&body, MAX_HTTP_BODY_BYTES).map_err(|_| NetError::HttpFormat)?
                }
                CompressedEncoding::Deflate => inflate_zlib(&body, MAX_HTTP_BODY_BYTES)
                    .or_else(|_| inflate_raw(&body, MAX_HTTP_BODY_BYTES))
                    .map_err(|_| NetError::HttpFormat)?,
            };
        }

        self.completed.insert(
            stream_id,
            Ok(HttpResponse {
                status,
                headers: st.headers,
                body,
            }),
        );
        Ok(())
    }
}

impl Default for H2Client {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompressedEncoding {
    Gzip,
    Deflate,
}

fn compressed_content_encoding(headers: &[(String, String)]) -> Option<CompressedEncoding> {
    let enc = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim())?;
    if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip") {
        Some(CompressedEncoding::Gzip)
    } else if enc.eq_ignore_ascii_case("deflate") {
        Some(CompressedEncoding::Deflate)
    } else {
        None
    }
}

fn strip_padding(flags: u8, payload: &[u8]) -> Result<&[u8], NetError> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    let pad_len = usize::from(*payload.first().ok_or(NetError::HttpFormat)?);
    if 1 + pad_len > payload.len() {
        return Err(NetError::HttpFormat);
    }
    Ok(&payload[1..payload.len() - pad_len])
}

/// Ensures our decoder table limit stays within RFC 9113 defaults.
pub const H2_DEFAULT_HEADER_TABLE_SIZE: usize = DEFAULT_HPACK_TABLE_SIZE;
