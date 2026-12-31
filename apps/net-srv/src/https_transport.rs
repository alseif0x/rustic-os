// SPDX-License-Identifier: Apache-2.0
//! Persistent TLS 1.3 ALPN (`h2` + `http/1.1`) HTTPS transport, HTTP/2 stream
//! exchange, HTTP/1.1 keep-alive framing, connection pooling, and RFC 8484
//! DNS-over-HTTPS (DoH) resolution for `apps/net-srv`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::Tls13Client;
use rustic_net::{
    H2Client, HttpMethod, HttpRequest, HttpResponse, NetError, Protocol, TcpState, build_a_query,
    build_aaaa_query, encode_http_request, parse_a_response_with_ttl, parse_aaaa_response,
    parse_http_response_streaming_framed, resolve_redirect_with_ip,
};

use crate::drivers::{ClockSource, NicTransport, RngTransport};
use crate::pool::{HttpsOutcome, PoolKey, PoolTarget, PooledConn, PooledProto, teardown_conn};
use crate::service::{
    HTTP_RESPONSE_TIMEOUT_TICKS, MAX_REDIRECTS, NetService, POLL_STEP_TICKS,
    TCP_CONNECT_TIMEOUT_TICKS, TLS_HANDSHAKE_TIMEOUT_TICKS, map_crypto_error,
};
use crate::wire::{
    STATUS_BOUNDS, STATUS_DNS_NXDOMAIN, STATUS_DNS_SERVFAIL, STATUS_EGRESS_DENIED,
    STATUS_HTTP_ERROR, STATUS_INVALID, STATUS_IO, STATUS_REDIRECT_BLOCKED, STATUS_TIMEOUT,
    STATUS_TLS_ERROR,
};

const ALPN_H2_H1: &[&[u8]] = &[b"h2", b"http/1.1"];

fn h1_exceeds_body_cap(buf: &[u8], max_body_bytes: usize) -> bool {
    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = core::str::from_utf8(&buf[..hdr_end]).unwrap_or("");
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return false;
    }
    let mut compressed = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-encoding")
                && (val.eq_ignore_ascii_case("gzip")
                    || val.eq_ignore_ascii_case("x-gzip")
                    || val.eq_ignore_ascii_case("deflate"))
            {
                compressed = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().ok();
            }
        }
    }
    let body_so_far = buf.len().saturating_sub(hdr_end + 4);
    if compressed {
        return body_so_far > max_body_bytes.saturating_add(4096);
    }
    if content_len.is_some_and(|cl| cl > max_body_bytes) {
        return true;
    }
    body_so_far > max_body_bytes
}

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    /// Executes an HTTPS request with up to `MAX_REDIRECTS` egress-checked hops,
    /// using TLS 1.3 ALPN `h2`/`http/1.1` negotiation and the persistent connection pool.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn https_exchange(
        &mut self,
        initial_method: HttpMethod,
        initial_host: &str,
        initial_ip: Option<[u8; 4]>,
        initial_port: u16,
        initial_path: &str,
        initial_headers: &[(String, String)],
        initial_body: &[u8],
        now_unix_secs: i64,
        max_body_bytes: Option<usize>,
    ) -> Result<HttpsOutcome, u64> {
        let mut method = initial_method;
        let mut host = String::from(initial_host);
        let mut explicit_ip = initial_ip;
        let mut port = initial_port;
        let mut path = String::from(initial_path);
        let mut body = initial_body.to_vec();
        let mut active_headers: Vec<(String, String)> = initial_headers.to_vec();

        for hop in 0..=MAX_REDIRECTS {
            let egress_err = if hop > 0 {
                STATUS_REDIRECT_BLOCKED
            } else {
                STATUS_EGRESS_DENIED
            };
            if !self.has_potential_https_rule(&host, port) {
                return Err(egress_err);
            }
            let target_ip = self.resolve_target_ip_for_https(&host, explicit_ip)?;
            self.policy
                .check(Some(&host), Some(target_ip), Protocol::Https, port)
                .map_err(|_| egress_err)?;

            let hdr_refs: Vec<(&str, &str)> = active_headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let outcome = self.https_once_target(
                method,
                &host,
                PoolTarget::V4(target_ip),
                port,
                &path,
                &body,
                &hdr_refs,
                now_unix_secs,
                true,
                max_body_bytes,
            )?;
            for set_cookie in outcome.response.headers_all("set-cookie") {
                self.cookies
                    .store_set_cookie(&host, &path, set_cookie, now_unix_secs);
            }

            if !outcome.response.is_redirect() {
                return Ok(outcome);
            }
            if hop >= MAX_REDIRECTS {
                return Err(STATUS_REDIRECT_BLOCKED);
            }
            let Some(location) = outcome.response.header("location") else {
                return Err(STATUS_REDIRECT_BLOCKED);
            };
            let parsed = resolve_redirect_with_ip(
                &self.policy,
                &host,
                Some(target_ip),
                port,
                &path,
                location,
            )
            .map_err(|_| STATUS_REDIRECT_BLOCKED)?;
            if parsed.protocol != Protocol::Https {
                return Err(STATUS_REDIRECT_BLOCKED);
            }

            if matches!(outcome.response.status, 301..=303) {
                method = HttpMethod::Get;
                body.clear();
            }
            let same_host = parsed.host.eq_ignore_ascii_case(&host);
            if !same_host || parsed.port != port {
                // Never forward broker-injected credentials or extra headers across origins.
                active_headers.clear();
            }
            host = parsed.host;
            explicit_ip = parsed.ip.or(if same_host { Some(target_ip) } else { None });
            port = parsed.port;
            path = parsed.path;
        }

        Err(STATUS_REDIRECT_BLOCKED)
    }

    /// Executes a single IPv6 HTTPS request using TLS 1.3 ALPN `h2`/`http/1.1` and pooling.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn https_v6_once(
        &mut self,
        method: HttpMethod,
        host: &str,
        target_ip6: [u8; 16],
        port: u16,
        path: &str,
        body: &[u8],
        now_unix_secs: i64,
        max_body_bytes: Option<usize>,
    ) -> Result<HttpsOutcome, u64> {
        self.policy
            .check_v6(Some(host), Some(target_ip6), Protocol::Https, port)
            .map_err(|_| STATUS_EGRESS_DENIED)?;

        self.https_once_target(
            method,
            host,
            PoolTarget::V6(target_ip6),
            port,
            path,
            body,
            &[],
            now_unix_secs,
            true,
            max_body_bytes,
        )
    }

    /// Resolves an IPv4 `A` record via RFC 8484 DNS-over-HTTPS (`POST application/dns-message`)
    /// using the configured DoH resolver (governed by `EgressPolicy` + TLS 1.3 + HTTP/2 pool).
    pub(crate) fn resolve_doh_a(&mut self, hostname: &str) -> Result<([u8; 4], u32), u64> {
        let doh = self.doh.clone().ok_or(STATUS_INVALID)?;
        let target_ip = self.select_target_ip(&doh.host, doh.ip);
        self.policy
            .check(Some(&doh.host), Some(target_ip), Protocol::Https, doh.port)
            .map_err(|_| STATUS_EGRESS_DENIED)?;

        let mut entropy = [0u8; 2];
        self.rng.fill(&mut entropy)?;
        let tx_id = u16::from_le_bytes(entropy);
        let query = build_a_query(tx_id, hostname).map_err(|_| STATUS_INVALID)?;
        let now_unix = self.effective_unix_secs();

        let extra_headers = [
            ("Content-Type", "application/dns-message"),
            ("Accept", "application/dns-message"),
        ];
        let outcome = self.https_once_target(
            HttpMethod::Post,
            &doh.host,
            PoolTarget::V4(target_ip),
            doh.port,
            &doh.path,
            &query,
            &extra_headers,
            now_unix,
            false,
            None,
        )?;
        if outcome.response.status != 200 {
            return Err(STATUS_DNS_SERVFAIL);
        }
        self.stats.doh_queries = self.stats.doh_queries.saturating_add(1);
        match parse_a_response_with_ttl(tx_id, &outcome.response.body) {
            Ok((ip, ttl)) => Ok((ip, ttl)),
            Err(NetError::DnsNxDomain) => Err(STATUS_DNS_NXDOMAIN),
            Err(NetError::DnsServFail) => Err(STATUS_DNS_SERVFAIL),
            Err(_) => Err(STATUS_INVALID),
        }
    }

    /// Resolves an IPv6 `AAAA` record via RFC 8484 DNS-over-HTTPS (`POST application/dns-message`).
    pub(crate) fn resolve_doh_aaaa(&mut self, hostname: &str) -> Result<[u8; 16], u64> {
        let doh = self.doh.clone().ok_or(STATUS_INVALID)?;
        let target_ip = self.select_target_ip(&doh.host, doh.ip);
        self.policy
            .check(Some(&doh.host), Some(target_ip), Protocol::Https, doh.port)
            .map_err(|_| STATUS_EGRESS_DENIED)?;

        let mut entropy = [0u8; 2];
        self.rng.fill(&mut entropy)?;
        let tx_id = u16::from_le_bytes(entropy);
        let query = build_aaaa_query(tx_id, hostname).map_err(|_| STATUS_INVALID)?;
        let now_unix = self.effective_unix_secs();

        let extra_headers = [
            ("Content-Type", "application/dns-message"),
            ("Accept", "application/dns-message"),
        ];
        let outcome = self.https_once_target(
            HttpMethod::Post,
            &doh.host,
            PoolTarget::V4(target_ip),
            doh.port,
            &doh.path,
            &query,
            &extra_headers,
            now_unix,
            false,
            None,
        )?;
        if outcome.response.status != 200 {
            return Err(STATUS_DNS_SERVFAIL);
        }
        self.stats.doh_queries = self.stats.doh_queries.saturating_add(1);
        match parse_aaaa_response(tx_id, &outcome.response.body) {
            Ok(ip6) => Ok(ip6),
            Err(NetError::DnsNxDomain) => Err(STATUS_DNS_NXDOMAIN),
            Err(NetError::DnsServFail) => Err(STATUS_DNS_SERVFAIL),
            Err(_) => Err(STATUS_INVALID),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn https_once_target(
        &mut self,
        method: HttpMethod,
        host: &str,
        target: PoolTarget,
        port: u16,
        path: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
        now_unix_secs: i64,
        include_cookies: bool,
        max_body_bytes: Option<usize>,
    ) -> Result<HttpsOutcome, u64> {
        let key = match target {
            PoolTarget::V4(ip) => PoolKey::v4(host, ip, port),
            PoolTarget::V6(ip6) => PoolKey::v6(host, ip6, port),
        };
        let http_req = self.build_http_request(
            method,
            host,
            path,
            body,
            extra_headers,
            now_unix_secs,
            include_cookies,
        );

        // 1. Try reusing a live pooled TLS 1.3 connection first.
        let now_tick = self.clock.now_ticks();
        if let Some(mut slot) = self.pool.take(&key, now_tick, &mut self.stack) {
            // Drain any pending frames (e.g. server close_notify / FIN / GOAWAY) before reuse.
            let _ = self.pump(0);
            let pending = self.stack.tcp_recv(slot.conn);
            let mut still_ok = !self.stack.tcp_is_reset(slot.conn)
                && self.stack.tcp_state(slot.conn) == TcpState::Established;
            if still_ok && !pending.is_empty() {
                if slot.tls.feed_bytes(&pending).is_err() || slot.tls.is_closed() {
                    still_ok = false;
                } else {
                    let app = slot.tls.take_app_data();
                    if !app.is_empty() {
                        match &mut slot.proto {
                            PooledProto::Http2(h2) => {
                                if h2.feed_bytes(&app).is_err() || !h2.is_usable() {
                                    still_ok = false;
                                }
                            }
                            PooledProto::Http11 => slot.rx_leftover.extend_from_slice(&app),
                        }
                    }
                }
            }
            if still_ok {
                match self.exchange_on_slot(slot, &http_req, true, max_body_bytes) {
                    Ok(outcome) => {
                        self.stats.pool_hits = self.stats.pool_hits.saturating_add(1);
                        if outcome.is_h2 {
                            self.stats.h2_requests = self.stats.h2_requests.saturating_add(1);
                        } else {
                            self.stats.h1_requests = self.stats.h1_requests.saturating_add(1);
                        }
                        return Ok(outcome);
                    }
                    Err(STATUS_BOUNDS) => return Err(STATUS_BOUNDS),
                    Err(_) => {
                        // Peer closed idle keep-alive socket concurrently; fall through to fresh dial.
                    }
                }
            } else {
                let t = self.clock.now_ticks();
                teardown_conn(slot, t, &mut self.stack);
                let _ = self.flush_tx();
            }
        }

        // 2. Pool miss: dial fresh TCP + TLS 1.3 offering ALPN [h2, http/1.1].
        self.stats.pool_misses = self.stats.pool_misses.saturating_add(1);
        let slot = self.dial_tls_slot(key, host, target, port, now_unix_secs)?;
        let outcome = self.exchange_on_slot(slot, &http_req, false, max_body_bytes)?;
        if outcome.is_h2 {
            self.stats.h2_requests = self.stats.h2_requests.saturating_add(1);
        } else {
            self.stats.h1_requests = self.stats.h1_requests.saturating_add(1);
        }
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_http_request(
        &mut self,
        method: HttpMethod,
        host: &str,
        path: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
        now_unix_secs: i64,
        include_cookies: bool,
    ) -> HttpRequest {
        let mut req = match method {
            HttpMethod::Get => HttpRequest::get(host, path),
            HttpMethod::Post => {
                if extra_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                {
                    HttpRequest {
                        method: HttpMethod::Post,
                        host: String::from(host),
                        path: String::from(path),
                        headers: Vec::new(),
                        body: body.to_vec(),
                    }
                } else {
                    let trimmed = body.iter().copied().find(|b| !b.is_ascii_whitespace());
                    let content_type = if matches!(trimmed, Some(b'{' | b'[')) {
                        "application/json"
                    } else {
                        "application/x-www-form-urlencoded"
                    };
                    HttpRequest::post(host, path, content_type, body.to_vec())
                }
            }
        };
        for &(k, v) in extra_headers {
            req.headers.push((String::from(k), String::from(v)));
        }
        if include_cookies
            && let Some(cookie_hdr) =
                self.cookies
                    .cookie_header_for(host, path, true, now_unix_secs)
        {
            req.headers.push((String::from("Cookie"), cookie_hdr));
        }
        req
    }

    pub(crate) fn dial_tls_slot(
        &mut self,
        key: PoolKey,
        host: &str,
        target: PoolTarget,
        port: u16,
        now_unix_secs: i64,
    ) -> Result<PooledConn, u64> {
        let mut entropy = [0u8; 70];
        self.rng.fill(&mut entropy)?;
        let isn = u32::from_le_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]);
        let port_salt = u16::from_le_bytes([entropy[4], entropy[5]]);
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&entropy[6..38]);
        let mut x25519_secret = [0u8; 32];
        x25519_secret.copy_from_slice(&entropy[38..70]);

        let local_port = self.next_ephemeral_port(port_salt);
        let now = self.clock.now_ticks();
        let conn = match target {
            PoolTarget::V4(ip) => self.stack.tcp_connect(ip, port, local_port, isn, now),
            PoolTarget::V6(ip6) => self.stack.tcp_connect_v6(ip6, port, local_port, isn, now),
        };

        let hs_res = (|| -> Result<Tls13Client, u64> {
            // 1. Wait for TCP 3-way handshake.
            let connect_deadline = now.saturating_add(TCP_CONNECT_TIMEOUT_TICKS);
            loop {
                self.pump(POLL_STEP_TICKS)?;
                match self.stack.tcp_state(conn) {
                    TcpState::Established => break,
                    TcpState::Closed => return Err(STATUS_IO),
                    _ => {}
                }
                if self.stack.tcp_is_reset(conn) {
                    return Err(STATUS_IO);
                }
                if self.clock.now_ticks() >= connect_deadline {
                    return Err(STATUS_TIMEOUT);
                }
            }

            // 2. TLS 1.3 handshake offering RFC 7301 ALPN [h2, http/1.1].
            let mut tls = Tls13Client::new_with_alpn(
                host,
                self.trust_anchors_der.clone(),
                now_unix_secs,
                client_random,
                x25519_secret,
                ALPN_H2_H1,
            )
            .map_err(map_crypto_error)?;

            let client_hello = tls.take_outgoing();
            let t = self.clock.now_ticks();
            self.stack
                .tcp_send(conn, &client_hello, t)
                .map_err(|_| STATUS_IO)?;
            self.flush_tx()?;

            let hs_deadline = t.saturating_add(TLS_HANDSHAKE_TIMEOUT_TICKS);
            while !tls.is_established() {
                self.pump(POLL_STEP_TICKS)?;
                let incoming = self.stack.tcp_recv(conn);
                if !incoming.is_empty() {
                    tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                }
                let out = tls.take_outgoing();
                if !out.is_empty() {
                    let t_send = self.clock.now_ticks();
                    let _ = self.stack.tcp_send(conn, &out, t_send);
                }
                if tls.is_established() {
                    break;
                }
                if self.stack.tcp_is_reset(conn)
                    || matches!(
                        self.stack.tcp_state(conn),
                        TcpState::CloseWait | TcpState::Closed
                    )
                {
                    return Err(STATUS_TLS_ERROR);
                }
                if self.clock.now_ticks() >= hs_deadline {
                    return Err(STATUS_TIMEOUT);
                }
            }
            Ok(tls)
        })();

        let tls = match hs_res {
            Ok(t) => t,
            Err(err) => {
                let t_close = self.clock.now_ticks();
                let _ = self.stack.tcp_close(conn, t_close);
                let _ = self.flush_tx();
                self.stack.tcp_remove(conn);
                return Err(err);
            }
        };

        let proto = if tls.negotiated_alpn() == Some(b"h2") {
            PooledProto::Http2(Box::new(H2Client::new()))
        } else {
            PooledProto::Http11
        };

        Ok(PooledConn {
            key,
            conn,
            tls,
            proto,
            rx_leftover: Vec::new(),
            last_used_tick: self.clock.now_ticks(),
            reuses: 0,
        })
    }

    fn exchange_on_slot(
        &mut self,
        mut slot: PooledConn,
        req: &HttpRequest,
        reused: bool,
        max_body_bytes: Option<usize>,
    ) -> Result<HttpsOutcome, u64> {
        let is_h2 = slot.is_h2();
        let exch = if is_h2 {
            self.exchange_h2(&mut slot, req, max_body_bytes)
        } else {
            self.exchange_h1(&mut slot, req, max_body_bytes)
        };

        match exch {
            Ok((response, keep_alive)) => {
                let now_t = self.clock.now_ticks();
                if keep_alive {
                    slot.reuses = slot.reuses.saturating_add(1);
                    self.pool.put(slot, now_t, &mut self.stack);
                    let _ = self.flush_tx();
                } else {
                    teardown_conn(slot, now_t, &mut self.stack);
                    let _ = self.flush_tx();
                }
                Ok(HttpsOutcome {
                    response,
                    is_h2,
                    reused,
                })
            }
            Err(err) => {
                let now_t = self.clock.now_ticks();
                teardown_conn(slot, now_t, &mut self.stack);
                let _ = self.flush_tx();
                Err(err)
            }
        }
    }

    fn exchange_h2(
        &mut self,
        slot: &mut PooledConn,
        req: &HttpRequest,
        max_body_bytes: Option<usize>,
    ) -> Result<(HttpResponse, bool), u64> {
        let PooledProto::Http2(ref mut h2) = slot.proto else {
            return Err(STATUS_HTTP_ERROR);
        };
        let stream_id = h2.open_request(req).map_err(|_| STATUS_HTTP_ERROR)?;
        let out_h2 = h2.take_outgoing();
        slot.tls.write_app_data(&out_h2).map_err(map_crypto_error)?;
        let flight = slot.tls.take_outgoing();
        let t_req = self.clock.now_ticks();
        if !flight.is_empty() {
            self.stack
                .tcp_send(slot.conn, &flight, t_req)
                .map_err(|_| STATUS_IO)?;
            self.flush_tx()?;
        }

        let initial_app = slot.tls.take_app_data();
        if !initial_app.is_empty() {
            h2.feed_bytes(&initial_app).map_err(|_| STATUS_HTTP_ERROR)?;
        }

        let deadline = t_req.saturating_add(HTTP_RESPONSE_TIMEOUT_TICKS);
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

            if let Some(done) = h2.take_completed(stream_id) {
                let resp = done.map_err(|_| STATUS_HTTP_ERROR)?;
                let reusable = h2.is_usable()
                    && !slot.tls.is_closed()
                    && self.stack.tcp_state(slot.conn) == TcpState::Established;
                return Ok((resp, reusable));
            }
            if let Some(cap) = max_body_bytes
                && h2.stream_exceeds_body_cap(stream_id, cap)
            {
                return Err(STATUS_BOUNDS);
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

    fn exchange_h1(
        &mut self,
        slot: &mut PooledConn,
        req: &HttpRequest,
        max_body_bytes: Option<usize>,
    ) -> Result<(HttpResponse, bool), u64> {
        let mut ka_req = req.clone();
        if !ka_req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
        {
            ka_req
                .headers
                .push((String::from("Connection"), String::from("keep-alive")));
        }
        let raw_req = encode_http_request(&ka_req);
        slot.tls
            .write_app_data(&raw_req)
            .map_err(map_crypto_error)?;
        let flight = slot.tls.take_outgoing();
        let t_req = self.clock.now_ticks();
        self.stack
            .tcp_send(slot.conn, &flight, t_req)
            .map_err(|_| STATUS_IO)?;
        self.flush_tx()?;

        let mut http_buf = core::mem::take(&mut slot.rx_leftover);
        http_buf.extend_from_slice(&slot.tls.take_app_data());
        let deadline = t_req.saturating_add(HTTP_RESPONSE_TIMEOUT_TICKS);

        loop {
            let peer_eof = slot.tls.is_closed()
                || self.stack.tcp_is_reset(slot.conn)
                || matches!(
                    self.stack.tcp_state(slot.conn),
                    TcpState::CloseWait | TcpState::Closed
                );
            match parse_http_response_streaming_framed(&http_buf, peer_eof) {
                Ok(Some((resp, consumed, keep_alive_hdr))) => {
                    http_buf.drain(..consumed);
                    slot.rx_leftover = http_buf;
                    let reusable = keep_alive_hdr
                        && !peer_eof
                        && self.stack.tcp_state(slot.conn) == TcpState::Established;
                    return Ok((resp, reusable));
                }
                Ok(None) if peer_eof => return Err(STATUS_HTTP_ERROR),
                Ok(None) => {
                    if let Some(cap) = max_body_bytes
                        && h1_exceeds_body_cap(&http_buf, cap)
                    {
                        return Err(STATUS_BOUNDS);
                    }
                }
                Err(_) => return Err(STATUS_HTTP_ERROR),
            }

            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }

            self.pump(POLL_STEP_TICKS)?;
            let incoming = self.stack.tcp_recv(slot.conn);
            if !incoming.is_empty() {
                slot.tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                http_buf.extend_from_slice(&slot.tls.take_app_data());
            }
            let out = slot.tls.take_outgoing();
            if !out.is_empty() {
                let _ = self.stack.tcp_send(slot.conn, &out, self.clock.now_ticks());
            }
        }
    }
}
