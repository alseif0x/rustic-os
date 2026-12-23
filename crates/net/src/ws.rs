// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` RFC 6455 WebSocket client
//! handshake (`Sec-WebSocket-Key` / SHA-1 `Sec-WebSocket-Accept`) and
//! masked frame encoder/decoder with zero third-party dependencies.

use alloc::{format, string::String, vec::Vec};

/// RFC 6455 §1.3 fixed GUID appended to `Sec-WebSocket-Key` before SHA-1.
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Maximum single frame payload accepted by [`decode_frame`] (256 KiB).
pub const MAX_WS_PAYLOAD: usize = 256 * 1024;

/// RFC 6455 WebSocket frame opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WsOpcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl WsOpcode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }
}

/// Decoded WebSocket frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// Errors produced during RFC 6455 handshake validation or frame decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsError {
    Incomplete,
    InvalidHandshake,
    AcceptMismatch,
    InvalidOpcode,
    PayloadTooLarge,
    ReservedBitsSet,
}

/// Encodes arbitrary bytes using standard RFC 4648 Base64 with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Pure `#![no_std]` SHA-1 (FIPS 180-4) used exclusively for RFC 6455
/// `Sec-WebSocket-Accept` handshake validation (never for security signatures).
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value from a Base64 client key.
pub fn compute_accept_key(client_key_b64: &str) -> String {
    let mut buf = Vec::with_capacity(client_key_b64.len() + WS_GUID.len());
    buf.extend_from_slice(client_key_b64.trim().as_bytes());
    buf.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1_digest(&buf))
}

/// Builds an HTTP/1.1 `Upgrade: websocket` client handshake request and returns `(request_bytes, key_b64)`.
pub fn build_upgrade_request(host: &str, path: &str, nonce16: [u8; 16]) -> (Vec<u8>, String) {
    let key_b64 = base64_encode(&nonce16);
    let clean_path = if path.starts_with('/') { path } else { "/" };
    let req = format!(
        "GET {clean_path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key_b64}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    (req.into_bytes(), key_b64)
}

/// Validates a server HTTP `101 Switching Protocols` response against `client_key_b64`.
pub fn verify_upgrade_response(response: &[u8], client_key_b64: &str) -> Result<(), WsError> {
    let text = core::str::from_utf8(response).map_err(|_| WsError::InvalidHandshake)?;
    let mut lines = text.split("\r\n");
    let status = lines.next().ok_or(WsError::InvalidHandshake)?;
    if !status.starts_with("HTTP/1.1 101") {
        return Err(WsError::InvalidHandshake);
    }
    let expected = compute_accept_key(client_key_b64);
    let mut got_accept = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
        {
            got_accept = Some(v.trim());
        }
    }
    match got_accept {
        Some(actual) if actual == expected => Ok(()),
        Some(_) => Err(WsError::AcceptMismatch),
        None => Err(WsError::InvalidHandshake),
    }
}

/// Encodes one RFC 6455 masked client-to-server WebSocket frame.
pub fn encode_client_frame(opcode: WsOpcode, mask_key: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode as u8));
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask_key);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask_key[i & 3]);
    }
    out
}

/// Decodes one RFC 6455 WebSocket frame (masked or unmasked), returning `(frame, bytes_consumed)`.
pub fn decode_frame(buf: &[u8]) -> Result<(WsFrame, usize), WsError> {
    if buf.len() < 2 {
        return Err(WsError::Incomplete);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if (b0 & 0x70) != 0 {
        return Err(WsError::ReservedBitsSet);
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = WsOpcode::from_u8(b0 & 0x0f).ok_or(WsError::InvalidOpcode)?;
    let masked = (b1 & 0x80) != 0;
    let mut off = 2usize;
    let payload_len = match b1 & 0x7f {
        n @ 0..=125 => usize::from(n),
        126 => {
            if buf.len() < off + 2 {
                return Err(WsError::Incomplete);
            }
            let n = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
            off += 2;
            n
        }
        _ => {
            if buf.len() < off + 8 {
                return Err(WsError::Incomplete);
            }
            let raw = u64::from_be_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]);
            off += 8;
            usize::try_from(raw).map_err(|_| WsError::PayloadTooLarge)?
        }
    };
    if payload_len > MAX_WS_PAYLOAD {
        return Err(WsError::PayloadTooLarge);
    }
    let mask_key = if masked {
        if buf.len() < off + 4 {
            return Err(WsError::Incomplete);
        }
        let k = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        off += 4;
        Some(k)
    } else {
        None
    };
    let end = off
        .checked_add(payload_len)
        .ok_or(WsError::PayloadTooLarge)?;
    if buf.len() < end {
        return Err(WsError::Incomplete);
    }
    let mut payload = buf[off..end].to_vec();
    if let Some(k) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= k[i & 3];
        }
    }
    Ok((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        end,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_section_1_3_handshake_vector_and_frame_round_trip() {
        // Official RFC 6455 Section 1.3 vector:
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let (req, key) = build_upgrade_request("ws.rustic.test", "/chat", [0x42; 16]);
        let req_str = core::str::from_utf8(&req).unwrap();
        assert!(req_str.contains("Upgrade: websocket\r\n"));
        let accept = compute_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        assert_eq!(verify_upgrade_response(resp.as_bytes(), &key), Ok(()));
        assert_eq!(
            verify_upgrade_response(
                b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: bad==\r\n\r\n",
                &key
            ),
            Err(WsError::AcceptMismatch)
        );

        let encoded = encode_client_frame(WsOpcode::Text, [0x37, 0xfa, 0x21, 0x3d], b"RusticOS WS");
        let (decoded, used) = decode_frame(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert!(decoded.fin);
        assert_eq!(decoded.opcode, WsOpcode::Text);
        assert_eq!(decoded.payload, b"RusticOS WS");
    }
}
