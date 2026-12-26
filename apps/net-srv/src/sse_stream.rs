// SPDX-License-Identifier: Apache-2.0
//! Incremental TLS 1.3 HTTP/2 (`DATA` frames) and chunked HTTP/1.1 streaming
//! response sessions for `apps/net-srv` (M62 SSE & NDJSON LLM streaming).

use alloc::string::String;
use alloc::vec::Vec;

use rustic_net::{ChunkedBodyDecoder, HttpMethod, Protocol, TcpState, encode_http_request};

use crate::drivers::{ClockSource, NicTransport, RngTransport};
use crate::pool::{PoolKey, PoolTarget, PooledConn, PooledProto, teardown_conn};
use crate::service::{HTTP_RESPONSE_TIMEOUT_TICKS, NetService, POLL_STEP_TICKS, map_crypto_error};
use crate::wire::{
    STATUS_EGRESS_DENIED, STATUS_HTTP_ERROR, STATUS_INVALID, STATUS_IO, STATUS_TIMEOUT,
};

const MAX_ACTIVE_STREAMS: usize = 4;
const STREAM_POLL_SLICE_TICKS: u64 = 25;
const MAX_H1_HEADER_BYTES: usize = 16_384;

/// Framing state for an active incremental HTTPS stream.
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

/// One active open TLS 1.3 HTTP/2 or HTTP/1.1 streaming response.
pub(crate) struct ActiveHttpsStream {
    id: u64,
    slot: PooledConn,
    framing: StreamFraming,
    pending_body: Vec<u8>,
    done: bool,
    deadline_tick: u64,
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
}

/// Result returned by [`NetService::https_stream_poll`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HttpsStreamChunk {
    pub(crate) data: Vec<u8>,
    pub(crate) done: bool,
}

struct H1ResponseHead {
    status: u16,
    body_off: usize,
    chunked: bool,
    content_len: Option<usize>,
    keep_alive: bool,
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
            }
        }
    }
    Ok(Some(H1ResponseHead {
        status: status_code,
        body_off: hdr_end + 4,
        chunked,
        content_len,
        keep_alive,
    }))
}

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    /// Opens an incremental TLS 1.3 ALPN `h2`/`http/1.1` streaming HTTPS request, waits
    /// strictly for the response status/headers, and stores the open stream in `self.streams`.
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
        let target_ip = self.select_target_ip(host, explicit_ip);
        self.policy
            .check(Some(host), Some(target_ip), Protocol::Https, port)
            .map_err(|_| STATUS_EGRESS_DENIED)?;

        // Evict the oldest stream if at capacity so stale clients can never deadlock streaming.
        if self.streams.entries.len() >= MAX_ACTIVE_STREAMS {
            let evicted = self.streams.entries.remove(0);
            let now = self.clock.now_ticks();
            teardown_conn(evicted.slot, now, &mut self.stack);
            let _ = self.flush_tx();
        }

        let mut hdr_refs: Vec<(&str, &str)> = extra_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if !hdr_refs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
        {
            hdr_refs.push(("Accept", "text/event-stream"));
        }
        let http_req =
            self.build_http_request(method, host, path, body, &hdr_refs, now_unix_secs, false);

        let key = PoolKey::v4(host, target_ip, port);
        // Dial a dedicated TLS 1.3 ALPN `h2`/`http/1.1` connection for the streaming session.
        self.stats.pool_misses = self.stats.pool_misses.saturating_add(1);
        let mut slot =
            self.dial_tls_slot(key, host, PoolTarget::V4(target_ip), port, now_unix_secs)?;
        let is_h2 = slot.is_h2();
        let start_tick = self.clock.now_ticks();
        let deadline = start_tick.saturating_add(HTTP_RESPONSE_TIMEOUT_TICKS);

        let init_res = if is_h2 {
            self.start_h2_stream(&mut slot, &http_req, deadline)
        } else {
            self.start_h1_stream(&mut slot, &http_req, deadline)
        };

        let (status, framing, pending_body, done) = match init_res {
            Ok(v) => v,
            Err(err) => {
                let t = self.clock.now_ticks();
                teardown_conn(slot, t, &mut self.stack);
                let _ = self.flush_tx();
                return Err(err);
            }
        };

        if is_h2 {
            self.stats.h2_requests = self.stats.h2_requests.saturating_add(1);
        } else {
            self.stats.h1_requests = self.stats.h1_requests.saturating_add(1);
        }

        let id = self.streams.alloc_id();
        self.streams.entries.push(ActiveHttpsStream {
            id,
            slot,
            framing,
            pending_body,
            done,
            deadline_tick: deadline,
        });
        Ok(HttpsStreamStarted {
            status,
            stream_id: id,
            is_h2,
        })
    }

    fn start_h2_stream(
        &mut self,
        slot: &mut PooledConn,
        req: &rustic_net::HttpRequest,
        deadline: u64,
    ) -> Result<(u16, StreamFraming, Vec<u8>, bool), u64> {
        let PooledProto::Http2(ref mut h2) = slot.proto else {
            return Err(STATUS_HTTP_ERROR);
        };
        let sid = h2.open_request(req).map_err(|_| STATUS_HTTP_ERROR)?;
        let out_h2 = h2.take_outgoing();
        slot.tls.write_app_data(&out_h2).map_err(map_crypto_error)?;
        let flight = slot.tls.take_outgoing();
        if !flight.is_empty() {
            self.stack
                .tcp_send(slot.conn, &flight, self.clock.now_ticks())
                .map_err(|_| STATUS_IO)?;
            self.flush_tx()?;
        }

        let initial_app = slot.tls.take_app_data();
        if !initial_app.is_empty() {
            h2.feed_bytes(&initial_app).map_err(|_| STATUS_HTTP_ERROR)?;
        }

        loop {
            let ctrl = h2.take_outgoing();
            if !ctrl.is_empty() {
                let _ = slot.tls.write_app_data(&ctrl);
            }
            let tls_out = slot.tls.take_outgoing();
            if !tls_out.is_empty() {
                let _ = self
                    .stack
                    .tcp_send(slot.conn, &tls_out, self.clock.now_ticks());
                let _ = self.flush_tx();
            }

            let chunk = h2.poll_stream_chunk(sid).map_err(|_| STATUS_HTTP_ERROR)?;
            if let Some(status) = chunk.status {
                return Ok((
                    status,
                    StreamFraming::Http2 { h2_stream_id: sid },
                    chunk.data,
                    chunk.done,
                ));
            }

            let peer_eof = slot.tls.is_closed()
                || self.stack.tcp_is_reset(slot.conn)
                || matches!(
                    self.stack.tcp_state(slot.conn),
                    TcpState::CloseWait | TcpState::Closed
                );
            if peer_eof {
                return Err(STATUS_HTTP_ERROR);
            }
            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }

            self.pump(POLL_STEP_TICKS)?;
            let incoming = self.stack.tcp_recv(slot.conn);
            if !incoming.is_empty() {
                slot.tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                let app = slot.tls.take_app_data();
                if !app.is_empty() {
                    h2.feed_bytes(&app).map_err(|_| STATUS_HTTP_ERROR)?;
                }
            }
        }
    }

    fn start_h1_stream(
        &mut self,
        slot: &mut PooledConn,
        req: &rustic_net::HttpRequest,
        deadline: u64,
    ) -> Result<(u16, StreamFraming, Vec<u8>, bool), u64> {
        let mut h1_req = req.clone();
        if !h1_req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
        {
            h1_req
                .headers
                .push((String::from("Connection"), String::from("close")));
        }
        let raw_req = encode_http_request(&h1_req);
        slot.tls
            .write_app_data(&raw_req)
            .map_err(map_crypto_error)?;
        let flight = slot.tls.take_outgoing();
        self.stack
            .tcp_send(slot.conn, &flight, self.clock.now_ticks())
            .map_err(|_| STATUS_IO)?;
        self.flush_tx()?;

        let mut rx_buf = slot.tls.take_app_data();
        loop {
            if let Some(H1ResponseHead {
                status,
                body_off,
                chunked,
                content_len,
                keep_alive,
            }) = parse_h1_response_head(&rx_buf)?
            {
                let initial_raw = &rx_buf[body_off..];
                if chunked {
                    let mut dec = ChunkedBodyDecoder::new();
                    let body = dec.feed(initial_raw).map_err(|_| STATUS_HTTP_ERROR)?;
                    let done = dec.is_done();
                    return Ok((
                        status,
                        StreamFraming::Http1Chunked {
                            decoder: dec,
                            keep_alive,
                        },
                        body,
                        done,
                    ));
                }
                if let Some(total) = content_len {
                    let take = total.min(initial_raw.len());
                    let body = initial_raw[..take].to_vec();
                    let remaining = total.saturating_sub(take);
                    let done = remaining == 0;
                    return Ok((
                        status,
                        StreamFraming::Http1Fixed {
                            remaining,
                            keep_alive,
                        },
                        body,
                        done,
                    ));
                }
                let peer_eof = slot.tls.is_closed()
                    || matches!(
                        self.stack.tcp_state(slot.conn),
                        TcpState::CloseWait | TcpState::Closed
                    );
                return Ok((
                    status,
                    StreamFraming::Http1CloseDelimited,
                    initial_raw.to_vec(),
                    peer_eof,
                ));
            }

            let peer_eof = slot.tls.is_closed()
                || self.stack.tcp_is_reset(slot.conn)
                || matches!(
                    self.stack.tcp_state(slot.conn),
                    TcpState::CloseWait | TcpState::Closed
                );
            if peer_eof {
                return Err(STATUS_HTTP_ERROR);
            }
            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }

            self.pump(POLL_STEP_TICKS)?;
            let incoming = self.stack.tcp_recv(slot.conn);
            if !incoming.is_empty() {
                slot.tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                rx_buf.extend_from_slice(&slot.tls.take_app_data());
            }
            let out = slot.tls.take_outgoing();
            if !out.is_empty() {
                let _ = self.stack.tcp_send(slot.conn, &out, self.clock.now_ticks());
                let _ = self.flush_tx();
            }
        }
    }

    /// Polls an active incremental HTTPS stream for newly arrived body bytes without
    /// blocking until end-of-stream. Returns `(bytes, done)` and automatically recycles
    /// or closes the underlying TLS connection once `done == true` and all bytes are drained.
    pub(crate) fn https_stream_poll(
        &mut self,
        stream_id: u64,
        max_bytes: usize,
    ) -> Result<HttpsStreamChunk, u64> {
        let Some(pos) = self.streams.entries.iter().position(|s| s.id == stream_id) else {
            return Err(STATUS_INVALID);
        };
        let mut entry = self.streams.entries.remove(pos);

        if entry.pending_body.len() < max_bytes && !entry.done {
            let slice_deadline = self
                .clock
                .now_ticks()
                .saturating_add(STREAM_POLL_SLICE_TICKS)
                .min(entry.deadline_tick);
            loop {
                let wait = if entry.pending_body.is_empty() {
                    POLL_STEP_TICKS
                } else {
                    0
                };
                self.pump(wait)?;
                let incoming = self.stack.tcp_recv(entry.slot.conn);
                let got_bytes = !incoming.is_empty();
                if got_bytes {
                    entry.deadline_tick = self
                        .clock
                        .now_ticks()
                        .saturating_add(HTTP_RESPONSE_TIMEOUT_TICKS);
                    if let Err(err) = entry
                        .slot
                        .tls
                        .feed_bytes(&incoming)
                        .map_err(map_crypto_error)
                    {
                        let now = self.clock.now_ticks();
                        teardown_conn(entry.slot, now, &mut self.stack);
                        let _ = self.flush_tx();
                        return Err(err);
                    }
                    let app = entry.slot.tls.take_app_data();
                    if !app.is_empty() {
                        match &mut entry.framing {
                            StreamFraming::Http2 { h2_stream_id } => {
                                if let PooledProto::Http2(ref mut h2) = entry.slot.proto {
                                    if h2.feed_bytes(&app).is_err() {
                                        let now = self.clock.now_ticks();
                                        teardown_conn(entry.slot, now, &mut self.stack);
                                        let _ = self.flush_tx();
                                        return Err(STATUS_HTTP_ERROR);
                                    }
                                    if let Ok(ch) = h2.poll_stream_chunk(*h2_stream_id) {
                                        entry.pending_body.extend_from_slice(&ch.data);
                                        if ch.done {
                                            entry.done = true;
                                        }
                                    }
                                    let ctrl = h2.take_outgoing();
                                    if !ctrl.is_empty() {
                                        let _ = entry.slot.tls.write_app_data(&ctrl);
                                    }
                                }
                            }
                            StreamFraming::Http1Chunked { decoder, .. } => {
                                match decoder.feed(&app) {
                                    Ok(decoded) => {
                                        entry.pending_body.extend_from_slice(&decoded);
                                        if decoder.is_done() {
                                            entry.done = true;
                                        }
                                    }
                                    Err(_) => {
                                        let now = self.clock.now_ticks();
                                        teardown_conn(entry.slot, now, &mut self.stack);
                                        let _ = self.flush_tx();
                                        return Err(STATUS_HTTP_ERROR);
                                    }
                                }
                            }
                            StreamFraming::Http1Fixed { remaining, .. } => {
                                let take = (*remaining).min(app.len());
                                entry.pending_body.extend_from_slice(&app[..take]);
                                *remaining = remaining.saturating_sub(take);
                                if *remaining == 0 {
                                    entry.done = true;
                                }
                            }
                            StreamFraming::Http1CloseDelimited => {
                                entry.pending_body.extend_from_slice(&app);
                            }
                        }
                    }
                }

                let out = entry.slot.tls.take_outgoing();
                if !out.is_empty() {
                    let _ = self
                        .stack
                        .tcp_send(entry.slot.conn, &out, self.clock.now_ticks());
                    let _ = self.flush_tx();
                }

                let peer_eof = entry.slot.tls.is_closed()
                    || self.stack.tcp_is_reset(entry.slot.conn)
                    || matches!(
                        self.stack.tcp_state(entry.slot.conn),
                        TcpState::CloseWait | TcpState::Closed
                    );
                if peer_eof {
                    entry.done = true;
                }
                if entry.done
                    || entry.pending_body.len() >= max_bytes
                    || (!entry.pending_body.is_empty() && !got_bytes)
                {
                    break;
                }
                let now = self.clock.now_ticks();
                if now >= entry.deadline_tick {
                    teardown_conn(entry.slot, now, &mut self.stack);
                    let _ = self.flush_tx();
                    return Err(STATUS_TIMEOUT);
                }
                if now >= slice_deadline {
                    break;
                }
            }
        }

        let take = entry.pending_body.len().min(max_bytes);
        let data: Vec<u8> = entry.pending_body.drain(..take).collect();
        let fully_done = entry.done && entry.pending_body.is_empty();

        if fully_done {
            let now = self.clock.now_ticks();
            let reusable = match &entry.framing {
                StreamFraming::Http2 { .. } => {
                    if let PooledProto::Http2(ref h2) = entry.slot.proto {
                        h2.is_usable()
                            && !entry.slot.tls.is_closed()
                            && self.stack.tcp_state(entry.slot.conn) == TcpState::Established
                    } else {
                        false
                    }
                }
                StreamFraming::Http1Chunked { keep_alive, .. }
                | StreamFraming::Http1Fixed { keep_alive, .. } => {
                    *keep_alive
                        && !entry.slot.tls.is_closed()
                        && self.stack.tcp_state(entry.slot.conn) == TcpState::Established
                }
                StreamFraming::Http1CloseDelimited => false,
            };
            if reusable {
                entry.slot.reuses = entry.slot.reuses.saturating_add(1);
                self.pool.put(entry.slot, now, &mut self.stack);
                let _ = self.flush_tx();
            } else {
                teardown_conn(entry.slot, now, &mut self.stack);
                let _ = self.flush_tx();
            }
        } else {
            self.streams.entries.push(entry);
        }

        Ok(HttpsStreamChunk {
            data,
            done: fully_done,
        })
    }
}
