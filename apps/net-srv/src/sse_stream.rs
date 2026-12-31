// SPDX-License-Identifier: Apache-2.0
//! Non-blocking incremental TLS 1.3 HTTP/2 (`DATA` frames) and chunked HTTP/1.1
//! streaming response sessions for `apps/net-srv` (SSE & NDJSON LLM streaming).
//!
//! `https_stream_start` performs at most a brief bounded slice (`<= 20` ticks = 200 ms)
//! so slow or distant model endpoints never freeze `rbus-broker` or the desktop.
//! Connection setup (`ConnectingTcp` -> `TlsHandshake` -> `AwaitingHeaders*`) and
//! body streaming (`Streaming`) advance incrementally across `https_stream_poll` calls
//! with a 120-second idle pause tolerance (`STREAM_IDLE_TIMEOUT_TICKS = 12_000` at 100 Hz).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::Tls13Client;
use rustic_net::{
    ChunkedBodyDecoder, H2Client, HttpMethod, HttpRequest, Protocol, TcpConnId, TcpState,
    encode_http_request, resolve_redirect_with_ip,
};

use crate::drivers::{ClockSource, NicTransport, RngTransport};
use crate::pool::{PoolKey, PooledConn, PooledProto, teardown_conn};
use crate::service::{
    MAX_REDIRECTS, NetService, TCP_CONNECT_TIMEOUT_TICKS, TLS_HANDSHAKE_TIMEOUT_TICKS,
    map_crypto_error,
};
use crate::wire::{
    STATUS_EGRESS_DENIED, STATUS_HTTP_ERROR, STATUS_INVALID, STATUS_IO, STATUS_REDIRECT_BLOCKED,
    STATUS_TIMEOUT, STATUS_TLS_ERROR,
};

const MAX_ACTIVE_STREAMS: usize = 4;
/// Maximum ticks spent inside `https_stream_start` before returning with pending headers (200 ms).
pub(crate) const STREAM_START_SLICE_TICKS: u64 = 20;
/// Blocking RX poll step inside an active HTTPS stream slice (10 ms @ 100 Hz).
const STREAM_WAIT_STEP_TICKS: u64 = 1;
/// Maximum ticks spent inside one `https_stream_poll` call (200 ms).
pub(crate) const STREAM_POLL_SLICE_TICKS: u64 = 20;
/// Idle pause tolerance while awaiting response headers or streaming body bytes (120 s at 100 Hz).
pub(crate) const STREAM_IDLE_TIMEOUT_TICKS: u64 = 12_000;
const MAX_SLICE_ITERS: usize = 128;
const MAX_H1_HEADER_BYTES: usize = 16_384;
const ALPN_H2_H1: &[&[u8]] = &[b"h2", b"http/1.1"];

/// Framing state for an active incremental HTTPS stream once response headers have arrived.
enum StreamFraming {
    Http2 {
        h2_stream_id: u32,
    },
    Http1Chunked {
        decoder: ChunkedBodyDecoder,
        keep_alive: bool,
    },
    Http1Fixed {
        remaining: usize,
        keep_alive: bool,
    },
    Http1CloseDelimited,
}

/// Incremental lifecycle phase of one open HTTPS streaming session.
enum StreamPhase {
    Closed,
    ConnectingTcp {
        key: PoolKey,
        host: String,
        conn: TcpConnId,
        now_unix_secs: i64,
        client_random: [u8; 32],
        x25519_secret: [u8; 32],
        http_req: HttpRequest,
        connect_deadline: u64,
        #[cfg(test)]
        plaintext_bypass: bool,
    },
    TlsHandshake {
        key: PoolKey,
        conn: TcpConnId,
        tls: Tls13Client,
        http_req: HttpRequest,
        tx_pending: Vec<u8>,
        hs_deadline: u64,
    },
    AwaitingHeadersH2 {
        slot: PooledConn,
        h2_stream_id: u32,
        tx_pending: Vec<u8>,
        deadline_tick: u64,
    },
    AwaitingHeadersH1 {
        slot: PooledConn,
        rx_buf: Vec<u8>,
        tx_pending: Vec<u8>,
        deadline_tick: u64,
        #[cfg(test)]
        plaintext_bypass: bool,
    },
    Streaming {
        slot: PooledConn,
        status: u16,
        framing: StreamFraming,
        tx_pending: Vec<u8>,
        pending_body: Vec<u8>,
        done: bool,
        deadline_tick: u64,
        #[cfg(test)]
        plaintext_bypass: bool,
    },
}

/// Request state retained while awaiting final non-redirect response headers so
/// `301`/`302`/`303`/`307`/`308` responses can follow up to [`MAX_REDIRECTS`]
/// egress-checked hops cleanly.
struct StreamRedirectState {
    method: HttpMethod,
    host: String,
    target_ip: [u8; 4],
    port: u16,
    path: String,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
    now_unix_secs: i64,
    hops: usize,
    #[cfg(test)]
    plaintext_bypass: bool,
}

impl StreamRedirectState {
    fn clear_payload(&mut self) {
        self.extra_headers.clear();
        self.body.clear();
    }
}

/// One active open TLS 1.3 HTTP/2 or HTTP/1.1 streaming session.
pub(crate) struct ActiveHttpsStream {
    id: u64,
    phase: StreamPhase,
    redirect: StreamRedirectState,
}

impl ActiveHttpsStream {
    fn headers_status(&self) -> (u16, bool, bool) {
        match &self.phase {
            StreamPhase::Streaming { status, slot, .. } => (*status, true, slot.is_h2()),
            _ => (0, false, false),
        }
    }

    fn is_headers_ready(&self) -> bool {
        matches!(self.phase, StreamPhase::Streaming { .. })
    }
}

/// Bounded table of active incremental HTTPS streams owned by [`NetService`].
#[derive(Default)]
pub(crate) struct StreamTable {
    entries: Vec<ActiveHttpsStream>,
    next_id: u64,
}

impl StreamTable {
    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1).max(1);
        id
    }
}

/// Result returned by [`NetService::https_stream_start`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HttpsStreamStarted {
    pub(crate) status: u16,
    pub(crate) stream_id: u64,
    pub(crate) is_h2: bool,
    pub(crate) headers_ready: bool,
}

/// Result returned by [`NetService::https_stream_poll`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HttpsStreamChunk {
    pub(crate) status: u16,
    pub(crate) headers_ready: bool,
    pub(crate) is_h2: bool,
    pub(crate) data: Vec<u8>,
    pub(crate) done: bool,
}

struct H1ResponseHead {
    status: u16,
    body_off: usize,
    chunked: bool,
    content_len: Option<usize>,
    keep_alive: bool,
    location: Option<String>,
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn parse_h1_response_head(buf: &[u8]) -> Result<Option<H1ResponseHead>, u64> {
    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > MAX_H1_HEADER_BYTES {
            return Err(STATUS_HTTP_ERROR);
        }
        return Ok(None);
    };
    let head = core::str::from_utf8(&buf[..hdr_end]).map_err(|_| STATUS_HTTP_ERROR)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(STATUS_HTTP_ERROR)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(STATUS_HTTP_ERROR)?;
    if !version.starts_with("HTTP/1.") {
        return Err(STATUS_HTTP_ERROR);
    }
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(STATUS_HTTP_ERROR)?;

    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    let mut keep_alive = version == "HTTP/1.1";
    let mut location: Option<String> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().ok();
            } else if key.eq_ignore_ascii_case("connection") {
                let lower = val.to_ascii_lowercase();
                if lower.contains("close") {
                    keep_alive = false;
                } else if lower.contains("keep-alive") {
                    keep_alive = true;
                }
            } else if key.eq_ignore_ascii_case("location") && location.is_none() {
                location = Some(String::from(val));
            }
        }
    }
    Ok(Some(H1ResponseHead {
        status: status_code,
        body_off: hdr_end + 4,
        chunked,
        content_len,
        keep_alive,
        location,
    }))
}

enum StepOutcome {
    Progressed,
    Waiting,
    StopSlice,
}

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    /// Cleanly tears down all open incremental streams (called on `NetService::shutdown`).
    pub(crate) fn teardown_all_streams(&mut self) {
        let entries = core::mem::take(&mut self.streams.entries);
        for entry in entries {
            self.teardown_stream_phase(entry.phase);
        }
    }

    fn teardown_stream_phase(&mut self, phase: StreamPhase) {
        let now = self.clock.now_ticks();
        match phase {
            StreamPhase::Closed => {}
            StreamPhase::ConnectingTcp { conn, .. } => {
                let _ = self.stack.tcp_close(conn, now);
                let _ = self.flush_tx();
                self.stack.tcp_remove(conn);
            }
            StreamPhase::TlsHandshake { conn, mut tls, .. } => {
                tls.send_close_notify();
                let out = tls.take_outgoing();
                if !out.is_empty() {
                    let _ = self.stack.tcp_send_partial(conn, &out, now);
                }
                let _ = self.stack.tcp_close(conn, now);
                let _ = self.flush_tx();
                self.stack.tcp_remove(conn);
            }
            StreamPhase::AwaitingHeadersH2 { slot, .. }
            | StreamPhase::AwaitingHeadersH1 { slot, .. }
            | StreamPhase::Streaming { slot, .. } => {
                teardown_conn(slot, now, &mut self.stack);
                let _ = self.flush_tx();
            }
        }
    }

    fn build_stream_http_request(&mut self, redirect: &StreamRedirectState) -> HttpRequest {
        let mut hdr_refs: Vec<(&str, &str)> = redirect
            .extra_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if !hdr_refs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
        {
            let default_accept = match redirect.method {
                HttpMethod::Post => "text/event-stream",
                HttpMethod::Get => "*/*",
            };
            hdr_refs.push(("Accept", default_accept));
        }
        self.build_http_request(
            redirect.method,
            &redirect.host,
            &redirect.path,
            &redirect.body,
            &hdr_refs,
            redirect.now_unix_secs,
            false,
        )
    }

    fn open_stream_tcp_phase(
        &mut self,
        redirect: &StreamRedirectState,
    ) -> Result<StreamPhase, u64> {
        let http_req = self.build_stream_http_request(redirect);

        let mut entropy = [0u8; 70];
        self.rng.fill(&mut entropy)?;
        let isn = u32::from_le_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]);
        let port_salt = u16::from_le_bytes([entropy[4], entropy[5]]);
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&entropy[6..38]);
        let mut x25519_secret = [0u8; 32];
        x25519_secret.copy_from_slice(&entropy[38..70]);

        let local_port = self.next_ephemeral_port(port_salt);
        let start_tick = self.clock.now_ticks();
        let conn = self.stack.tcp_connect(
            redirect.target_ip,
            redirect.port,
            local_port,
            isn,
            start_tick,
        );
        self.stats.pool_misses = self.stats.pool_misses.saturating_add(1);
        if let Err(err) = self.flush_tx() {
            let t = self.clock.now_ticks();
            let _ = self.stack.tcp_close(conn, t);
            self.stack.tcp_remove(conn);
            return Err(err);
        }

        Ok(StreamPhase::ConnectingTcp {
            key: PoolKey::v4(&redirect.host, redirect.target_ip, redirect.port),
            host: redirect.host.clone(),
            conn,
            now_unix_secs: redirect.now_unix_secs,
            client_random,
            x25519_secret,
            http_req,
            connect_deadline: start_tick.saturating_add(TCP_CONNECT_TIMEOUT_TICKS),
            #[cfg(test)]
            plaintext_bypass: redirect.plaintext_bypass,
        })
    }

    fn follow_stream_redirect(
        &mut self,
        entry: &mut ActiveHttpsStream,
        status: u16,
        location: Option<String>,
    ) -> Result<(), u64> {
        if entry.redirect.hops >= MAX_REDIRECTS {
            return Err(STATUS_REDIRECT_BLOCKED);
        }
        let Some(loc) = location else {
            return Err(STATUS_REDIRECT_BLOCKED);
        };
        let parsed = resolve_redirect_with_ip(
            &self.policy,
            &entry.redirect.host,
            Some(entry.redirect.target_ip),
            entry.redirect.port,
            &entry.redirect.path,
            &loc,
        )
        .map_err(|_| STATUS_REDIRECT_BLOCKED)?;
        if parsed.protocol != Protocol::Https {
            return Err(STATUS_REDIRECT_BLOCKED);
        }

        let same_host = parsed.host.eq_ignore_ascii_case(&entry.redirect.host);
        let next_explicit_ip = parsed.ip.or(if same_host {
            Some(entry.redirect.target_ip)
        } else {
            None
        });
        let target_ip = self.resolve_target_ip_for_https(&parsed.host, next_explicit_ip)?;
        self.policy
            .check(
                Some(&parsed.host),
                Some(target_ip),
                Protocol::Https,
                parsed.port,
            )
            .map_err(|_| STATUS_REDIRECT_BLOCKED)?;

        if matches!(status, 301..=303) {
            entry.redirect.method = HttpMethod::Get;
            entry.redirect.body.clear();
        }
        if !same_host || parsed.port != entry.redirect.port {
            // Never forward credentials or custom headers across origins; preserve safe Accept.
            entry
                .redirect
                .extra_headers
                .retain(|(k, _)| k.eq_ignore_ascii_case("accept"));
        }
        entry.redirect.host = parsed.host;
        entry.redirect.target_ip = target_ip;
        entry.redirect.port = parsed.port;
        entry.redirect.path = parsed.path;
        entry.redirect.hops = entry.redirect.hops.saturating_add(1);

        let old_phase = core::mem::replace(&mut entry.phase, StreamPhase::Closed);
        self.teardown_stream_phase(old_phase);
        entry.phase = self.open_stream_tcp_phase(&entry.redirect)?;
        Ok(())
    }

    fn drain_tx_pending(&mut self, conn: TcpConnId, tx_pending: &mut Vec<u8>) -> Result<bool, u64> {
        if tx_pending.is_empty() {
            return Ok(false);
        }
        let now = self.clock.now_ticks();
        let sent = self
            .stack
            .tcp_send_partial(conn, tx_pending, now)
            .map_err(|_| STATUS_IO)?;
        if sent > 0 {
            tx_pending.drain(..sent);
            self.flush_tx()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn is_tcp_or_tls_eof(&self, conn: TcpConnId, tls_closed: bool) -> bool {
        tls_closed
            || self.stack.tcp_is_reset(conn)
            || matches!(
                self.stack.tcp_state(conn),
                TcpState::CloseWait | TcpState::Closed
            )
    }

    /// Initiates a non-blocking incremental TLS 1.3 ALPN `h2`/`http/1.1` streaming HTTPS
    /// request, executing at most [`STREAM_START_SLICE_TICKS`] (200 ms) of initial progress
    /// before storing the active stream in `self.streams` and returning immediately.
    ///
    /// When the remote endpoint has not yet completed TCP/TLS/headers within the initial
    /// slice, returns `status = 0, headers_ready = false` so the caller can advance the
    /// stream via `https_stream_poll` without blocking `rbus-broker` or the desktop.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn https_stream_start(
        &mut self,
        method: HttpMethod,
        host: &str,
        explicit_ip: Option<[u8; 4]>,
        port: u16,
        path: &str,
        extra_headers: &[(String, String)],
        body: &[u8],
        now_unix_secs: i64,
    ) -> Result<HttpsStreamStarted, u64> {
        if !self.has_potential_https_rule(host, port) {
            return Err(STATUS_EGRESS_DENIED);
        }
        let target_ip = self.resolve_target_ip_for_https(host, explicit_ip)?;
        self.policy
            .check(Some(host), Some(target_ip), Protocol::Https, port)
            .map_err(|_| STATUS_EGRESS_DENIED)?;

        // Evict the oldest stream if at capacity so stale clients can never deadlock streaming.
        if self.streams.entries.len() >= MAX_ACTIVE_STREAMS {
            let evicted = self.streams.entries.remove(0);
            self.teardown_stream_phase(evicted.phase);
        }

        let redirect = StreamRedirectState {
            method,
            host: String::from(host),
            target_ip,
            port,
            path: String::from(path),
            extra_headers: extra_headers.to_vec(),
            body: body.to_vec(),
            now_unix_secs,
            hops: 0,
            #[cfg(test)]
            plaintext_bypass: false,
        };
        let phase = self.open_stream_tcp_phase(&redirect)?;
        let id = self.streams.alloc_id();
        let mut entry = ActiveHttpsStream {
            id,
            phase,
            redirect,
        };

        // Run a brief bounded initial slice (<= 20 ticks = 200 ms) so fast local servers
        // often deliver headers on the first RPC while slow servers return non-blocking.
        if let Err(err) = self.advance_stream_slice(&mut entry, STREAM_START_SLICE_TICKS, 0, true) {
            self.teardown_stream_phase(entry.phase);
            return Err(err);
        }

        let (status, headers_ready, is_h2) = entry.headers_status();
        self.streams.entries.push(entry);
        Ok(HttpsStreamStarted {
            status,
            stream_id: id,
            is_h2,
            headers_ready,
        })
    }

    /// Advances an active incremental HTTPS stream for at most [`STREAM_POLL_SLICE_TICKS`]
    /// (200 ms), progressing TCP/TLS handshake, response header parsing, or body streaming.
    ///
    /// Returns `(status, headers_ready, is_h2, data, done)` and automatically recycles or
    /// closes the underlying TLS connection once `done == true` and all bytes are drained.
    pub(crate) fn https_stream_poll(
        &mut self,
        stream_id: u64,
        max_bytes: usize,
    ) -> Result<HttpsStreamChunk, u64> {
        let Some(pos) = self.streams.entries.iter().position(|s| s.id == stream_id) else {
            return Err(STATUS_INVALID);
        };
        let mut entry = self.streams.entries.remove(pos);

        if let Err(err) =
            self.advance_stream_slice(&mut entry, STREAM_POLL_SLICE_TICKS, max_bytes, false)
        {
            self.teardown_stream_phase(entry.phase);
            return Err(err);
        }

        let (status, headers_ready, is_h2) = entry.headers_status();
        let (data, fully_done) = match &mut entry.phase {
            StreamPhase::Streaming {
                pending_body, done, ..
            } => {
                let take = pending_body.len().min(max_bytes);
                let drained: Vec<u8> = pending_body.drain(..take).collect();
                let all_done = *done && pending_body.is_empty();
                (drained, all_done)
            }
            _ => (Vec::new(), false),
        };

        if fully_done {
            if let StreamPhase::Streaming { slot, framing, .. } = entry.phase {
                self.finish_streaming_slot(slot, framing);
            }
        } else {
            self.streams.entries.push(entry);
        }

        Ok(HttpsStreamChunk {
            status,
            headers_ready,
            is_h2,
            data,
            done: fully_done,
        })
    }

    fn finish_streaming_slot(&mut self, mut slot: PooledConn, framing: StreamFraming) {
        let now = self.clock.now_ticks();
        let reusable = match &framing {
            StreamFraming::Http2 { .. } => {
                if let PooledProto::Http2(ref h2) = slot.proto {
                    h2.is_usable()
                        && !slot.tls.is_closed()
                        && self.stack.tcp_state(slot.conn) == TcpState::Established
                } else {
                    false
                }
            }
            StreamFraming::Http1Chunked { keep_alive, .. }
            | StreamFraming::Http1Fixed { keep_alive, .. } => {
                *keep_alive
                    && !slot.tls.is_closed()
                    && self.stack.tcp_state(slot.conn) == TcpState::Established
            }
            StreamFraming::Http1CloseDelimited => false,
        };
        if reusable {
            slot.reuses = slot.reuses.saturating_add(1);
            self.pool.put(slot, now, &mut self.stack);
            let _ = self.flush_tx();
        } else {
            teardown_conn(slot, now, &mut self.stack);
            let _ = self.flush_tx();
        }
    }

    fn advance_stream_slice(
        &mut self,
        entry: &mut ActiveHttpsStream,
        slice_ticks: u64,
        max_bytes: usize,
        stop_on_headers: bool,
    ) -> Result<(), u64> {
        let slice_start = self.clock.now_ticks();
        let slice_deadline = slice_start.saturating_add(slice_ticks);

        for _ in 0..MAX_SLICE_ITERS {
            // Drain any immediately queued NIC RX frames before stepping state.
            self.pump(0)?;

            let outcome = self.step_stream_once(entry, max_bytes, stop_on_headers)?;
            match outcome {
                StepOutcome::StopSlice => {
                    self.flush_tx()?;
                    return Ok(());
                }
                StepOutcome::Progressed => {
                    // Emit queued TCP ACKs, window updates, and HTTP/2 WINDOW_UPDATE frames
                    // immediately so back-to-back RX bursts never wait for `slice_deadline`.
                    self.flush_tx()?;
                    if stop_on_headers && entry.is_headers_ready() {
                        return Ok(());
                    }
                    if self.clock.now_ticks() >= slice_deadline {
                        return Ok(());
                    }
                    continue;
                }
                StepOutcome::Waiting => {}
            }

            let before_wait = self.clock.now_ticks();
            if before_wait >= slice_deadline {
                self.flush_tx()?;
                return Ok(());
            }
            let remaining = slice_deadline.saturating_sub(before_wait);
            let wait = remaining.min(STREAM_WAIT_STEP_TICKS);
            // Transmit any queued TCP ACKs, window updates, and HTTP/2 WINDOW_UPDATE
            // frames before sleeping in `pump(wait)`.
            self.flush_tx()?;
            self.pump(wait)?;

            let after_wait = self.clock.now_ticks();
            if after_wait == before_wait {
                // Deterministic/manual test clock that does not advance during `recv_frame`:
                // check one final step in case `pump(wait)` delivered an immediate packet,
                // then exit the slice cleanly without spinning.
                match self.step_stream_once(entry, max_bytes, stop_on_headers)? {
                    StepOutcome::Progressed => {
                        self.flush_tx()?;
                        if stop_on_headers && entry.is_headers_ready() {
                            return Ok(());
                        }
                    }
                    StepOutcome::Waiting | StepOutcome::StopSlice => {
                        self.flush_tx()?;
                        return Ok(());
                    }
                }
            }
        }
        self.flush_tx()?;
        Ok(())
    }

    fn step_stream_once(
        &mut self,
        entry: &mut ActiveHttpsStream,
        max_bytes: usize,
        stop_on_headers: bool,
    ) -> Result<StepOutcome, u64> {
        // Temporarily move out `entry.phase` only when performing a phase transition.
        match &mut entry.phase {
            StreamPhase::Closed => Err(STATUS_INVALID),
            StreamPhase::ConnectingTcp {
                conn,
                connect_deadline,
                ..
            } => {
                let conn_id = *conn;
                let deadline = *connect_deadline;
                match self.stack.tcp_state(conn_id) {
                    TcpState::Established => {
                        let StreamPhase::ConnectingTcp {
                            key,
                            host,
                            conn,
                            now_unix_secs,
                            client_random,
                            x25519_secret,
                            http_req,
                            #[cfg(test)]
                            plaintext_bypass,
                            ..
                        } = core::mem::replace(&mut entry.phase, StreamPhase::Closed)
                        else {
                            unreachable!();
                        };

                        let mut tls = Tls13Client::new_with_alpn(
                            &host,
                            self.trust_anchors_der.clone(),
                            now_unix_secs,
                            client_random,
                            x25519_secret,
                            ALPN_H2_H1,
                        )
                        .map_err(map_crypto_error)?;

                        #[cfg(test)]
                        if plaintext_bypass {
                            let _ = tls.take_outgoing();
                            let mut h1_req = http_req;
                            if !h1_req
                                .headers
                                .iter()
                                .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
                            {
                                h1_req
                                    .headers
                                    .push((String::from("Connection"), String::from("close")));
                            }
                            let mut tx_pending = encode_http_request(&h1_req);
                            self.drain_tx_pending(conn, &mut tx_pending)?;
                            let now = self.clock.now_ticks();
                            let idle_deadline = now.saturating_add(STREAM_IDLE_TIMEOUT_TICKS);
                            let slot = PooledConn {
                                key,
                                conn,
                                tls,
                                proto: PooledProto::Http11,
                                rx_leftover: Vec::new(),
                                last_used_tick: now,
                                reuses: 0,
                            };
                            entry.phase = StreamPhase::AwaitingHeadersH1 {
                                slot,
                                rx_buf: Vec::new(),
                                tx_pending,
                                deadline_tick: idle_deadline,
                                plaintext_bypass: true,
                            };
                            return Ok(StepOutcome::Progressed);
                        }

                        let mut tx_pending = tls.take_outgoing();
                        self.drain_tx_pending(conn, &mut tx_pending)?;
                        let hs_deadline = self
                            .clock
                            .now_ticks()
                            .saturating_add(TLS_HANDSHAKE_TIMEOUT_TICKS);
                        entry.phase = StreamPhase::TlsHandshake {
                            key,
                            conn,
                            tls,
                            http_req,
                            tx_pending,
                            hs_deadline,
                        };
                        Ok(StepOutcome::Progressed)
                    }
                    TcpState::Closed => Err(STATUS_IO),
                    _ => {
                        if self.stack.tcp_is_reset(conn_id) {
                            return Err(STATUS_IO);
                        }
                        if self.clock.now_ticks() >= deadline {
                            return Err(STATUS_TIMEOUT);
                        }
                        Ok(StepOutcome::Waiting)
                    }
                }
            }
            StreamPhase::TlsHandshake {
                conn,
                tls,
                tx_pending,
                hs_deadline,
                ..
            } => {
                let conn_id = *conn;
                let deadline = *hs_deadline;
                let mut progressed = self.drain_tx_pending(conn_id, tx_pending)?;
                let incoming = self.stack.tcp_recv(conn_id);
                if !incoming.is_empty() {
                    progressed = true;
                    tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                }
                let out = tls.take_outgoing();
                if !out.is_empty() {
                    tx_pending.extend_from_slice(&out);
                    progressed |= self.drain_tx_pending(conn_id, tx_pending)?;
                }

                if tls.is_established() {
                    let StreamPhase::TlsHandshake {
                        key,
                        conn,
                        mut tls,
                        http_req,
                        mut tx_pending,
                        ..
                    } = core::mem::replace(&mut entry.phase, StreamPhase::Closed)
                    else {
                        unreachable!();
                    };

                    let is_h2 = tls.negotiated_alpn() == Some(b"h2");
                    let now = self.clock.now_ticks();
                    let idle_deadline = now.saturating_add(STREAM_IDLE_TIMEOUT_TICKS);

                    if is_h2 {
                        let mut h2 = Box::new(H2Client::new());
                        let sid = h2.open_request(&http_req).map_err(|_| STATUS_HTTP_ERROR)?;
                        let out_h2 = h2.take_outgoing();
                        tls.write_app_data(&out_h2).map_err(map_crypto_error)?;
                        tx_pending.extend_from_slice(&tls.take_outgoing());
                        let initial_app = tls.take_app_data();
                        if !initial_app.is_empty() {
                            h2.feed_bytes(&initial_app).map_err(|_| STATUS_HTTP_ERROR)?;
                        }
                        self.drain_tx_pending(conn, &mut tx_pending)?;
                        self.stats.h2_requests = self.stats.h2_requests.saturating_add(1);
                        let slot = PooledConn {
                            key,
                            conn,
                            tls,
                            proto: PooledProto::Http2(h2),
                            rx_leftover: Vec::new(),
                            last_used_tick: now,
                            reuses: 0,
                        };
                        entry.phase = StreamPhase::AwaitingHeadersH2 {
                            slot,
                            h2_stream_id: sid,
                            tx_pending,
                            deadline_tick: idle_deadline,
                        };
                    } else {
                        let mut h1_req = http_req;
                        if !h1_req
                            .headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
                        {
                            h1_req
                                .headers
                                .push((String::from("Connection"), String::from("close")));
                        }
                        if !h1_req
                            .headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                        {
                            h1_req
                                .headers
                                .push((String::from("Accept-Encoding"), String::from("identity")));
                        }
                        let raw_req = encode_http_request(&h1_req);
                        tls.write_app_data(&raw_req).map_err(map_crypto_error)?;
                        tx_pending.extend_from_slice(&tls.take_outgoing());
                        let rx_buf = tls.take_app_data();
                        self.drain_tx_pending(conn, &mut tx_pending)?;
                        self.stats.h1_requests = self.stats.h1_requests.saturating_add(1);
                        let slot = PooledConn {
                            key,
                            conn,
                            tls,
                            proto: PooledProto::Http11,
                            rx_leftover: Vec::new(),
                            last_used_tick: now,
                            reuses: 0,
                        };
                        entry.phase = StreamPhase::AwaitingHeadersH1 {
                            slot,
                            rx_buf,
                            tx_pending,
                            deadline_tick: idle_deadline,
                            #[cfg(test)]
                            plaintext_bypass: false,
                        };
                    }
                    return Ok(StepOutcome::Progressed);
                }

                if self.stack.tcp_is_reset(conn_id)
                    || matches!(
                        self.stack.tcp_state(conn_id),
                        TcpState::CloseWait | TcpState::Closed
                    )
                {
                    return Err(STATUS_TLS_ERROR);
                }
                if self.clock.now_ticks() >= deadline {
                    return Err(STATUS_TIMEOUT);
                }
                Ok(if progressed {
                    StepOutcome::Progressed
                } else {
                    StepOutcome::Waiting
                })
            }
            StreamPhase::AwaitingHeadersH2 {
                slot,
                h2_stream_id,
                tx_pending,
                deadline_tick,
            } => {
                let conn_id = slot.conn;
                let sid = *h2_stream_id;
                let mut progressed = self.drain_tx_pending(conn_id, tx_pending)?;

                if let PooledProto::Http2(ref mut h2) = slot.proto {
                    let ctrl = h2.take_outgoing();
                    if !ctrl.is_empty() {
                        let _ = slot.tls.write_app_data(&ctrl);
                    }
                }
                let tls_out = slot.tls.take_outgoing();
                if !tls_out.is_empty() {
                    tx_pending.extend_from_slice(&tls_out);
                    progressed |= self.drain_tx_pending(conn_id, tx_pending)?;
                }

                let incoming = self.stack.tcp_recv(conn_id);
                if !incoming.is_empty() {
                    progressed = true;
                    *deadline_tick = self
                        .clock
                        .now_ticks()
                        .saturating_add(STREAM_IDLE_TIMEOUT_TICKS);
                    slot.tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                    let app = slot.tls.take_app_data();
                    if !app.is_empty()
                        && let PooledProto::Http2(ref mut h2) = slot.proto
                    {
                        h2.feed_bytes(&app).map_err(|_| STATUS_HTTP_ERROR)?;
                    }
                }

                let completed = if let PooledProto::Http2(ref mut h2) = slot.proto {
                    let done = h2.take_completed(sid);
                    let ctrl = h2.take_outgoing();
                    if !ctrl.is_empty() {
                        let _ = slot.tls.write_app_data(&ctrl);
                    }
                    done
                } else {
                    return Err(STATUS_HTTP_ERROR);
                };
                if let Some(done_res) = completed {
                    let tls_out2 = slot.tls.take_outgoing();
                    if !tls_out2.is_empty() {
                        tx_pending.extend_from_slice(&tls_out2);
                        let _ = self.drain_tx_pending(conn_id, tx_pending);
                    }
                    let resp = done_res.map_err(|_| STATUS_HTTP_ERROR)?;
                    if is_redirect_status(resp.status) {
                        let location = resp.header("location").map(String::from);
                        self.follow_stream_redirect(entry, resp.status, location)?;
                        return Ok(StepOutcome::Progressed);
                    }
                    let StreamPhase::AwaitingHeadersH2 {
                        slot,
                        h2_stream_id,
                        tx_pending,
                        ..
                    } = core::mem::replace(&mut entry.phase, StreamPhase::Closed)
                    else {
                        unreachable!();
                    };
                    entry.redirect.clear_payload();
                    let deadline = self
                        .clock
                        .now_ticks()
                        .saturating_add(STREAM_IDLE_TIMEOUT_TICKS);
                    entry.phase = StreamPhase::Streaming {
                        slot,
                        status: resp.status,
                        framing: StreamFraming::Http2 { h2_stream_id },
                        tx_pending,
                        pending_body: resp.body,
                        done: true,
                        deadline_tick: deadline,
                        #[cfg(test)]
                        plaintext_bypass: false,
                    };
                    return Ok(if stop_on_headers {
                        StepOutcome::StopSlice
                    } else {
                        StepOutcome::Progressed
                    });
                }

                let polled = if let PooledProto::Http2(ref mut h2) = slot.proto {
                    let ch = h2.poll_stream_chunk(sid).map_err(|_| STATUS_HTTP_ERROR)?;
                    let ctrl = h2.take_outgoing();
                    if !ctrl.is_empty() {
                        let _ = slot.tls.write_app_data(&ctrl);
                    }
                    ch
                } else {
                    return Err(STATUS_HTTP_ERROR);
                };
                let tls_out2 = slot.tls.take_outgoing();
                if !tls_out2.is_empty() {
                    tx_pending.extend_from_slice(&tls_out2);
                    let _ = self.drain_tx_pending(conn_id, tx_pending);
                }

                if let Some(status) = polled.status {
                    // For redirect responses whose `END_STREAM` arrives in a subsequent DATA
                    // frame, wait for `take_completed` above so the full `Location` header is available.
                    if is_redirect_status(status) {
                        if self.is_tcp_or_tls_eof(conn_id, slot.tls.is_closed()) {
                            return Err(STATUS_REDIRECT_BLOCKED);
                        }
                        if self.clock.now_ticks() >= *deadline_tick {
                            return Err(STATUS_TIMEOUT);
                        }
                        return Ok(if progressed {
                            StepOutcome::Progressed
                        } else {
                            StepOutcome::Waiting
                        });
                    }
                    let StreamPhase::AwaitingHeadersH2 {
                        slot,
                        h2_stream_id,
                        tx_pending,
                        ..
                    } = core::mem::replace(&mut entry.phase, StreamPhase::Closed)
                    else {
                        unreachable!();
                    };
                    entry.redirect.clear_payload();
                    let deadline = self
                        .clock
                        .now_ticks()
                        .saturating_add(STREAM_IDLE_TIMEOUT_TICKS);
                    entry.phase = StreamPhase::Streaming {
                        slot,
                        status,
                        framing: StreamFraming::Http2 { h2_stream_id },
                        tx_pending,
                        pending_body: polled.data,
                        done: polled.done,
                        deadline_tick: deadline,
                        #[cfg(test)]
                        plaintext_bypass: false,
                    };
                    return Ok(if stop_on_headers {
                        StepOutcome::StopSlice
                    } else {
                        StepOutcome::Progressed
                    });
                }

                if self.is_tcp_or_tls_eof(conn_id, slot.tls.is_closed()) {
                    return Err(STATUS_HTTP_ERROR);
                }
                if self.clock.now_ticks() >= *deadline_tick {
                    return Err(STATUS_TIMEOUT);
                }
                Ok(if progressed {
                    StepOutcome::Progressed
                } else {
                    StepOutcome::Waiting
                })
            }
            StreamPhase::AwaitingHeadersH1 {
                slot,
                rx_buf,
                tx_pending,
                deadline_tick,
                #[cfg(test)]
                plaintext_bypass,
            } => {
                let conn_id = slot.conn;
                let mut progressed = self.drain_tx_pending(conn_id, tx_pending)?;
                let incoming = self.stack.tcp_recv(conn_id);
                if !incoming.is_empty() {
                    progressed = true;
                    *deadline_tick = self
                        .clock
                        .now_ticks()
                        .saturating_add(STREAM_IDLE_TIMEOUT_TICKS);
                    #[cfg(test)]
                    let bypass = *plaintext_bypass;
                    #[cfg(not(test))]
                    let bypass = false;

                    if bypass {
                        rx_buf.extend_from_slice(&incoming);
                    } else {
                        slot.tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                        rx_buf.extend_from_slice(&slot.tls.take_app_data());
                    }
                }
                let out = slot.tls.take_outgoing();
                if !out.is_empty() {
                    tx_pending.extend_from_slice(&out);
                    progressed |= self.drain_tx_pending(conn_id, tx_pending)?;
                }

                if let Some(H1ResponseHead {
                    status,
                    body_off,
                    chunked,
                    content_len,
                    keep_alive,
                    location,
                }) = parse_h1_response_head(rx_buf)?
                {
                    if is_redirect_status(status) {
                        self.follow_stream_redirect(entry, status, location)?;
                        return Ok(StepOutcome::Progressed);
                    }
                    let peer_eof = self.is_tcp_or_tls_eof(conn_id, slot.tls.is_closed());
                    let initial_raw = &rx_buf[body_off..];
                    let (framing, pending_body, done) = if chunked {
                        let mut dec = ChunkedBodyDecoder::new();
                        let body = dec.feed(initial_raw).map_err(|_| STATUS_HTTP_ERROR)?;
                        let d = dec.is_done() || peer_eof;
                        (
                            StreamFraming::Http1Chunked {
                                decoder: dec,
                                keep_alive,
                            },
                            body,
                            d,
                        )
                    } else if let Some(total) = content_len {
                        let take = total.min(initial_raw.len());
                        let body = initial_raw[..take].to_vec();
                        let remaining = total.saturating_sub(take);
                        let d = remaining == 0 || peer_eof;
                        (
                            StreamFraming::Http1Fixed {
                                remaining,
                                keep_alive,
                            },
                            body,
                            d,
                        )
                    } else {
                        (
                            StreamFraming::Http1CloseDelimited,
                            initial_raw.to_vec(),
                            peer_eof,
                        )
                    };

                    let StreamPhase::AwaitingHeadersH1 {
                        slot,
                        tx_pending,
                        #[cfg(test)]
                        plaintext_bypass,
                        ..
                    } = core::mem::replace(&mut entry.phase, StreamPhase::Closed)
                    else {
                        unreachable!();
                    };
                    entry.redirect.clear_payload();
                    let deadline = self
                        .clock
                        .now_ticks()
                        .saturating_add(STREAM_IDLE_TIMEOUT_TICKS);
                    entry.phase = StreamPhase::Streaming {
                        slot,
                        status,
                        framing,
                        tx_pending,
                        pending_body,
                        done,
                        deadline_tick: deadline,
                        #[cfg(test)]
                        plaintext_bypass,
                    };
                    return Ok(if stop_on_headers {
                        StepOutcome::StopSlice
                    } else {
                        StepOutcome::Progressed
                    });
                }

                if self.is_tcp_or_tls_eof(conn_id, slot.tls.is_closed()) {
                    return Err(STATUS_HTTP_ERROR);
                }
                if self.clock.now_ticks() >= *deadline_tick {
                    return Err(STATUS_TIMEOUT);
                }
                Ok(if progressed {
                    StepOutcome::Progressed
                } else {
                    StepOutcome::Waiting
                })
            }
            StreamPhase::Streaming {
                slot,
                framing,
                tx_pending,
                pending_body,
                done,
                deadline_tick,
                #[cfg(test)]
                plaintext_bypass,
                ..
            } => {
                if stop_on_headers {
                    return Ok(StepOutcome::StopSlice);
                }
                let conn_id = slot.conn;
                let _ = self.drain_tx_pending(conn_id, tx_pending)?;
                if *done || pending_body.len() >= max_bytes {
                    return Ok(StepOutcome::StopSlice);
                }

                let incoming = self.stack.tcp_recv(conn_id);
                let got_bytes = !incoming.is_empty();
                if got_bytes {
                    *deadline_tick = self
                        .clock
                        .now_ticks()
                        .saturating_add(STREAM_IDLE_TIMEOUT_TICKS);
                    #[cfg(test)]
                    let bypass = *plaintext_bypass;
                    #[cfg(not(test))]
                    let bypass = false;

                    let app = if bypass {
                        incoming
                    } else {
                        slot.tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                        slot.tls.take_app_data()
                    };

                    if !app.is_empty() {
                        match framing {
                            StreamFraming::Http2 { h2_stream_id } => {
                                if let PooledProto::Http2(ref mut h2) = slot.proto {
                                    h2.feed_bytes(&app).map_err(|_| STATUS_HTTP_ERROR)?;
                                    let ch = h2
                                        .poll_stream_chunk(*h2_stream_id)
                                        .map_err(|_| STATUS_HTTP_ERROR)?;
                                    pending_body.extend_from_slice(&ch.data);
                                    if ch.done {
                                        *done = true;
                                    }
                                    let ctrl = h2.take_outgoing();
                                    if !ctrl.is_empty() {
                                        let _ = slot.tls.write_app_data(&ctrl);
                                    }
                                }
                            }
                            StreamFraming::Http1Chunked { decoder, .. } => {
                                let decoded = decoder.feed(&app).map_err(|_| STATUS_HTTP_ERROR)?;
                                pending_body.extend_from_slice(&decoded);
                                if decoder.is_done() {
                                    *done = true;
                                }
                            }
                            StreamFraming::Http1Fixed { remaining, .. } => {
                                let take = (*remaining).min(app.len());
                                pending_body.extend_from_slice(&app[..take]);
                                *remaining = remaining.saturating_sub(take);
                                if *remaining == 0 {
                                    *done = true;
                                }
                            }
                            StreamFraming::Http1CloseDelimited => {
                                pending_body.extend_from_slice(&app);
                            }
                        }
                    }
                }

                let out = slot.tls.take_outgoing();
                if !out.is_empty() {
                    tx_pending.extend_from_slice(&out);
                    let _ = self.drain_tx_pending(conn_id, tx_pending);
                }

                if self.is_tcp_or_tls_eof(conn_id, slot.tls.is_closed()) {
                    *done = true;
                }
                if *done
                    || pending_body.len() >= max_bytes
                    || (entry.redirect.method == HttpMethod::Post
                        && !pending_body.is_empty()
                        && !got_bytes)
                {
                    return Ok(StepOutcome::StopSlice);
                }
                if self.clock.now_ticks() >= *deadline_tick {
                    return Err(STATUS_TIMEOUT);
                }
                Ok(if got_bytes {
                    StepOutcome::Progressed
                } else {
                    StepOutcome::Waiting
                })
            }
        }
    }
}

#[cfg(test)]
#[path = "sse_stream_tests.rs"]
mod tests;
