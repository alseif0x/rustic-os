// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` `APP-CTRL v1` binary framing codec,
//! IEEE 802.3 CRC-32 verification, resyncing `virtio-vsock` stream parser, and typed
//! App-Domain control-plane message codecs (`M101`).
//!
//! Wire format (little-endian, matching `tools/app_domain/agent/protocol.[hc]`):
//! - `magic[4] = "RAPP"` (`0x52, 0x41, 0x50, 0x50`)
//! - `version: u16 = 1`
//! - `opcode: u16`
//! - `seq: u32`
//! - `payload_len: u32` (`<= 65536`)
//! - `payload[payload_len]`
//! - `crc32: u32` (IEEE 802.3 CRC-32, polynomial `0xEDB88320`, over header + payload)

use alloc::{format, string::String, vec::Vec};

pub use crate::dd_ctrl::crc32;

pub const APP_CTRL_MAGIC: [u8; 4] = *b"RAPP";
pub const APP_CTRL_VERSION: u16 = 1;
pub const APP_CTRL_HDR_LEN: usize = 16;
pub const APP_CTRL_CRC_LEN: usize = 4;
pub const APP_CTRL_MIN_FRAME_LEN: usize = APP_CTRL_HDR_LEN + APP_CTRL_CRC_LEN;
pub const MAX_APP_CTRL_PAYLOAD: usize = 65_536;
pub const MAX_APP_CTRL_STREAM_BUF: usize = 131_072;

pub const APP_OP_HELLO: u16 = 0x0001;
pub const APP_OP_READY: u16 = 0x0002;
pub const APP_OP_LIST_APPS_REQ: u16 = 0x0010;
pub const APP_OP_LIST_APPS_RESP: u16 = 0x0011;
pub const APP_OP_LAUNCH_REQ: u16 = 0x0012;
pub const APP_OP_LAUNCH_RESP: u16 = 0x0013;
pub const APP_OP_LIST_PROCS_REQ: u16 = 0x0014;
pub const APP_OP_LIST_PROCS_RESP: u16 = 0x0015;
pub const APP_OP_KILL_REQ: u16 = 0x0016;
pub const APP_OP_KILL_RESP: u16 = 0x0017;
pub const APP_OP_CLIPBOARD_SYNC: u16 = 0x0020;
pub const APP_OP_PING: u16 = 0x00FE;
pub const APP_OP_PONG: u16 = 0x00FF;
pub const APP_OP_SHUTDOWN_REQ: u16 = 0x0100;

/// Validation failures returned by `APP-CTRL v1` frame encoders and decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppCtrlError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u16),
    PayloadTooLarge(u32),
    TruncatedPayload,
    CrcMismatch { expected: u32, actual: u32 },
    UnknownOpcode(u16),
    InvalidPayload,
}

/// Raw validated `APP-CTRL v1` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppCtrlRawFrame {
    pub opcode: u16,
    pub seq: u32,
    pub payload: Vec<u8>,
}

/// Guest App-Domain readiness metadata parsed from `APP_OP_READY` (`key=value\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadyInfo {
    pub kernel: String,
    pub distro: String,
    pub wayland: bool,
    pub firefox: bool,
    pub wine: bool,
    pub home_mounted: bool,
    pub app_count: u32,
}

impl ReadyInfo {
    pub fn to_payload(&self) -> String {
        let b = u8::from;
        format!(
            "kernel={}\ndistro={}\nwayland={}\nfirefox={}\nwine={}\nhome_mounted={}\napp_count={}\n",
            self.kernel,
            self.distro,
            b(self.wayland),
            b(self.firefox),
            b(self.wine),
            b(self.home_mounted),
            self.app_count
        )
    }
}

/// Discovered guest `.desktop` application entry (`id\tname\texec\ticon\tcategories\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopAppEntry {
    pub id: String,
    pub name: String,
    pub exec: String,
    pub icon: String,
    pub categories: String,
}

/// Host-to-guest launch request (`APP_OP_LAUNCH_REQ`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchRequest {
    pub app_id: String,
    pub exec: String,
    pub arg: String,
    pub url: String,
    pub domain: String,
    pub prefix: String,
}

impl Default for LaunchRequest {
    fn default() -> Self {
        Self {
            app_id: String::new(),
            exec: String::new(),
            arg: String::new(),
            url: String::new(),
            domain: String::from("linux"),
            prefix: String::new(),
        }
    }
}

impl LaunchRequest {
    pub fn to_payload(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("app_id={}\n", self.app_id));
        if !self.exec.is_empty() {
            out.push_str(&format!("exec={}\n", self.exec));
        }
        if !self.arg.is_empty() {
            out.push_str(&format!("arg={}\n", self.arg));
        }
        if !self.url.is_empty() {
            out.push_str(&format!("url={}\n", self.url));
        }
        let domain = if self.domain.is_empty() {
            "linux"
        } else {
            self.domain.as_str()
        };
        out.push_str(&format!("domain={domain}\n"));
        if !self.prefix.is_empty() {
            out.push_str(&format!("prefix={}\n", self.prefix));
        }
        out
    }
}

/// Guest-to-host launch outcome (`APP_OP_LAUNCH_RESP`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchResult {
    pub ok: bool,
    pub pid: u32,
    pub app_id: String,
    pub error: String,
}

impl LaunchResult {
    pub fn to_payload(&self) -> String {
        let status = if self.ok { "ok" } else { "err" };
        format!(
            "status={status}\npid={}\napp_id={}\nerror={}\n",
            self.pid, self.app_id, self.error
        )
    }
}

/// Live or exited guest application process entry (`pid\tapp_id\tstate\texit_code\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestProcEntry {
    pub pid: u32,
    pub app_id: String,
    pub state: String,
    pub exit_code: i32,
}

/// Host-to-guest signal request (`APP_OP_KILL_REQ`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KillRequest {
    pub pid: u32,
    pub signal: u32,
}

impl KillRequest {
    pub fn to_payload(self) -> String {
        format!("pid={}\nsignal={}\n", self.pid, self.signal)
    }
}

/// Guest-to-host kill acknowledgement (`APP_OP_KILL_RESP`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KillResult {
    pub ok: bool,
    pub pid: u32,
}

impl KillResult {
    pub fn to_payload(self) -> String {
        let status = if self.ok { "ok" } else { "err" };
        format!("status={status}\npid={}\n", self.pid)
    }
}

/// Bidirectional clipboard synchronization payload (`APP_OP_CLIPBOARD_SYNC`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardSync {
    pub direction: String,
    pub mime: String,
    pub body: String,
}

impl ClipboardSync {
    pub fn host_to_guest(body: impl Into<String>) -> Self {
        Self {
            direction: String::from("host_to_guest"),
            mime: String::from("text/plain;charset=utf-8"),
            body: body.into(),
        }
    }

    pub fn guest_to_host(body: impl Into<String>) -> Self {
        Self {
            direction: String::from("guest_to_host"),
            mime: String::from("text/plain;charset=utf-8"),
            body: body.into(),
        }
    }

    pub fn to_payload(&self) -> String {
        format!(
            "dir={}\nmime={}\n\n{}",
            self.direction, self.mime, self.body
        )
    }
}

/// Typed `APP-CTRL v1` control-plane messages exchanged over vsock port `5100`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCtrlMsg {
    Hello(String),
    Ready(ReadyInfo),
    ListAppsReq,
    ListAppsResp(Vec<DesktopAppEntry>),
    LaunchReq(LaunchRequest),
    LaunchResp(LaunchResult),
    ListProcsReq,
    ListProcsResp(Vec<GuestProcEntry>),
    KillReq(KillRequest),
    KillResp(KillResult),
    ClipboardSync(ClipboardSync),
    Ping,
    Pong,
    ShutdownReq,
}

/// Decoded typed `APP-CTRL v1` frame pairing sequence number and message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppCtrlFrame {
    pub seq: u32,
    pub msg: AppCtrlMsg,
}

fn parse_kv(payload: &str, mut f: impl FnMut(&str, &str)) {
    for line in payload.lines() {
        if let Some((k, v)) = line.trim_end_matches('\r').split_once('=') {
            f(k.trim(), v.trim());
        }
    }
}

/// Parses an `APP_OP_READY` `key=value\n` payload into [`ReadyInfo`].
pub fn parse_ready_info(payload: &str) -> ReadyInfo {
    let mut info = ReadyInfo::default();
    let on = |v: &str| v == "1" || v == "true";
    parse_kv(payload, |k, v| match k {
        "kernel" => info.kernel = String::from(v),
        "distro" => info.distro = String::from(v),
        "wayland" => info.wayland = on(v),
        "firefox" => info.firefox = on(v),
        "wine" => info.wine = on(v),
        "home_mounted" => info.home_mounted = on(v),
        "app_count" => info.app_count = v.parse().unwrap_or(0),
        _ => {}
    });
    info
}

/// Parses UTF-8 TSV `APP_OP_LIST_APPS_RESP` lines (`id\tname\texec\ticon\tcategories\n`).
pub fn parse_desktop_apps(payload: &str) -> Vec<DesktopAppEntry> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(id), Some(name), Some(exec)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        if id.trim().is_empty() {
            continue;
        }
        let icon = cols.next().unwrap_or("");
        let categories = cols.next().unwrap_or("");
        out.push(DesktopAppEntry {
            id: String::from(id.trim()),
            name: String::from(name.trim()),
            exec: String::from(exec.trim()),
            icon: String::from(icon.trim()),
            categories: String::from(categories.trim()),
        });
    }
    out
}

pub fn format_desktop_apps(entries: &[DesktopAppEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.id, e.name, e.exec, e.icon, e.categories
        ));
    }
    out
}

/// Parses an `APP_OP_LAUNCH_REQ` `key=value\n` payload into [`LaunchRequest`].
pub fn parse_launch_req(payload: &str) -> LaunchRequest {
    let mut req = LaunchRequest::default();
    parse_kv(payload, |k, v| match k {
        "app_id" => req.app_id = String::from(v),
        "exec" => req.exec = String::from(v),
        "arg" => req.arg = String::from(v),
        "url" => req.url = String::from(v),
        "domain" => req.domain = String::from(v),
        "prefix" => req.prefix = String::from(v),
        _ => {}
    });
    req
}

/// Parses an `APP_OP_LAUNCH_RESP` `key=value\n` payload into [`LaunchResult`].
pub fn parse_launch_result(payload: &str) -> LaunchResult {
    let mut res = LaunchResult::default();
    parse_kv(payload, |k, v| match k {
        "status" => res.ok = v == "ok",
        "pid" => res.pid = v.parse().unwrap_or(0),
        "app_id" => res.app_id = String::from(v),
        "error" => res.error = String::from(v),
        _ => {}
    });
    res
}

/// Parses UTF-8 TSV `APP_OP_LIST_PROCS_RESP` lines (`pid\tapp_id\tstate\texit_code\n`).
pub fn parse_proc_list(payload: &str) -> Vec<GuestProcEntry> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(pid_s), Some(app_id), Some(state)) = (cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let Ok(pid) = pid_s.trim().parse::<u32>() else {
            continue;
        };
        let exit_code = cols
            .next()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0);
        out.push(GuestProcEntry {
            pid,
            app_id: String::from(app_id.trim()),
            state: String::from(state.trim()),
            exit_code,
        });
    }
    out
}

pub fn format_proc_list(entries: &[GuestProcEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            e.pid, e.app_id, e.state, e.exit_code
        ));
    }
    out
}

pub fn parse_kill_req(payload: &str) -> Result<KillRequest, AppCtrlError> {
    let (mut pid, mut signal) = (0u32, 15u32);
    parse_kv(payload, |k, v| match k {
        "pid" => pid = v.parse().unwrap_or(0),
        "signal" => signal = v.parse().unwrap_or(15),
        _ => {}
    });
    if pid == 0 {
        return Err(AppCtrlError::InvalidPayload);
    }
    Ok(KillRequest { pid, signal })
}

pub fn parse_kill_result(payload: &str) -> KillResult {
    let mut res = KillResult::default();
    parse_kv(payload, |k, v| match k {
        "status" => res.ok = v == "ok",
        "pid" => res.pid = v.parse().unwrap_or(0),
        _ => {}
    });
    res
}

/// Parses an `APP_OP_CLIPBOARD_SYNC` payload (`dir=...\nmime=...\n\n<body>`).
pub fn parse_clipboard_sync(payload: &str) -> Result<ClipboardSync, AppCtrlError> {
    let (hdr, body) = payload
        .split_once("\n\n")
        .ok_or(AppCtrlError::InvalidPayload)?;
    let (mut direction, mut mime) = (String::new(), String::from("text/plain;charset=utf-8"));
    parse_kv(hdr, |k, v| match k {
        "dir" => direction = String::from(v),
        "mime" => mime = String::from(v),
        _ => {}
    });
    if !matches!(direction.as_str(), "host_to_guest" | "guest_to_host") {
        return Err(AppCtrlError::InvalidPayload);
    }
    Ok(ClipboardSync {
        direction,
        mime,
        body: String::from(body),
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &[u8] {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s.as_bytes()[..end]
}

/// Encodes a raw `(opcode, seq, payload)` tuple into a CRC-32-protected `APP-CTRL v1` frame.
pub fn encode_raw_frame(opcode: u16, seq: u32, payload: &[u8]) -> Result<Vec<u8>, AppCtrlError> {
    if payload.len() > MAX_APP_CTRL_PAYLOAD {
        return Err(AppCtrlError::PayloadTooLarge(payload.len() as u32));
    }
    let mut out = Vec::with_capacity(APP_CTRL_MIN_FRAME_LEN + payload.len());
    out.extend_from_slice(&APP_CTRL_MAGIC);
    out.extend_from_slice(&APP_CTRL_VERSION.to_le_bytes());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&out).to_le_bytes());
    Ok(out)
}

/// Validates and decodes one raw `APP-CTRL v1` frame starting at `bytes[0]`.
pub fn decode_raw_frame(bytes: &[u8]) -> Result<AppCtrlRawFrame, AppCtrlError> {
    if bytes.len() < APP_CTRL_MIN_FRAME_LEN {
        return Err(AppCtrlError::TooShort);
    }
    if bytes[0..4] != APP_CTRL_MAGIC {
        return Err(AppCtrlError::BadMagic);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != APP_CTRL_VERSION {
        return Err(AppCtrlError::UnsupportedVersion(version));
    }
    let opcode = u16::from_le_bytes([bytes[6], bytes[7]]);
    let seq = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let plen_u32 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let plen = plen_u32 as usize;
    if plen > MAX_APP_CTRL_PAYLOAD {
        return Err(AppCtrlError::PayloadTooLarge(plen_u32));
    }
    let crc_off = APP_CTRL_HDR_LEN + plen;
    if bytes.len() < crc_off + APP_CTRL_CRC_LEN {
        return Err(AppCtrlError::TruncatedPayload);
    }
    let actual = crc32(&bytes[..crc_off]);
    let expected = u32::from_le_bytes([
        bytes[crc_off],
        bytes[crc_off + 1],
        bytes[crc_off + 2],
        bytes[crc_off + 3],
    ]);
    if actual != expected {
        return Err(AppCtrlError::CrcMismatch { expected, actual });
    }
    Ok(AppCtrlRawFrame {
        opcode,
        seq,
        payload: bytes[APP_CTRL_HDR_LEN..crc_off].to_vec(),
    })
}

/// Encodes a typed `(seq, msg)` into a CRC-32-protected `APP-CTRL v1` binary frame.
pub fn encode_frame(seq: u32, msg: &AppCtrlMsg) -> Vec<u8> {
    use AppCtrlMsg as M;
    let (opcode, text_owned): (u16, String) = match msg {
        M::Hello(s) => (APP_OP_HELLO, s.clone()),
        M::Ready(info) => (APP_OP_READY, info.to_payload()),
        M::ListAppsReq => (APP_OP_LIST_APPS_REQ, String::new()),
        M::ListAppsResp(list) => (APP_OP_LIST_APPS_RESP, format_desktop_apps(list)),
        M::LaunchReq(req) => (APP_OP_LAUNCH_REQ, req.to_payload()),
        M::LaunchResp(res) => (APP_OP_LAUNCH_RESP, res.to_payload()),
        M::ListProcsReq => (APP_OP_LIST_PROCS_REQ, String::new()),
        M::ListProcsResp(list) => (APP_OP_LIST_PROCS_RESP, format_proc_list(list)),
        M::KillReq(req) => (APP_OP_KILL_REQ, req.to_payload()),
        M::KillResp(res) => (APP_OP_KILL_RESP, res.to_payload()),
        M::ClipboardSync(clip) => (APP_OP_CLIPBOARD_SYNC, clip.to_payload()),
        M::Ping => (APP_OP_PING, String::new()),
        M::Pong => (APP_OP_PONG, String::new()),
        M::ShutdownReq => (APP_OP_SHUTDOWN_REQ, String::new()),
    };
    let payload = truncate_utf8(&text_owned, MAX_APP_CTRL_PAYLOAD);
    encode_raw_frame(opcode, seq, payload).expect("truncated payload fits MAX_APP_CTRL_PAYLOAD")
}

/// Decodes a raw `APP-CTRL v1` frame into a typed [`AppCtrlFrame`].
pub fn decode_frame(bytes: &[u8]) -> Result<AppCtrlFrame, AppCtrlError> {
    let raw = decode_raw_frame(bytes)?;
    let msg = decode_msg(raw.opcode, &raw.payload)?;
    Ok(AppCtrlFrame { seq: raw.seq, msg })
}

fn decode_msg(opcode: u16, p: &[u8]) -> Result<AppCtrlMsg, AppCtrlError> {
    use AppCtrlMsg as M;
    let text = || core::str::from_utf8(p).map_err(|_| AppCtrlError::InvalidPayload);
    let empty = |m| {
        p.is_empty()
            .then_some(m)
            .ok_or(AppCtrlError::InvalidPayload)
    };
    match opcode {
        APP_OP_HELLO => Ok(M::Hello(String::from(text()?))),
        APP_OP_READY => Ok(M::Ready(parse_ready_info(text()?))),
        APP_OP_LIST_APPS_REQ => empty(M::ListAppsReq),
        APP_OP_LIST_APPS_RESP => Ok(M::ListAppsResp(parse_desktop_apps(text()?))),
        APP_OP_LAUNCH_REQ => Ok(M::LaunchReq(parse_launch_req(text()?))),
        APP_OP_LAUNCH_RESP => Ok(M::LaunchResp(parse_launch_result(text()?))),
        APP_OP_LIST_PROCS_REQ => empty(M::ListProcsReq),
        APP_OP_LIST_PROCS_RESP => Ok(M::ListProcsResp(parse_proc_list(text()?))),
        APP_OP_KILL_REQ => Ok(M::KillReq(parse_kill_req(text()?)?)),
        APP_OP_KILL_RESP => Ok(M::KillResp(parse_kill_result(text()?))),
        APP_OP_CLIPBOARD_SYNC => Ok(M::ClipboardSync(parse_clipboard_sync(text()?)?)),
        APP_OP_PING => empty(M::Ping),
        APP_OP_PONG => empty(M::Pong),
        APP_OP_SHUTDOWN_REQ => empty(M::ShutdownReq),
        other => Err(AppCtrlError::UnknownOpcode(other)),
    }
}

/// Bounded resyncing streaming parser for `APP-CTRL v1` frames over `virtio-vsock`.
#[derive(Clone, Debug, Default)]
pub struct AppCtrlStream {
    buf: Vec<u8>,
}

impl AppCtrlStream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Appends raw vsock stream bytes, dropping oldest bytes if [`MAX_APP_CTRL_STREAM_BUF`] is exceeded.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() >= MAX_APP_CTRL_STREAM_BUF {
            self.buf = bytes[bytes.len() - MAX_APP_CTRL_STREAM_BUF..].to_vec();
            return;
        }
        let excess = self
            .buf
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(MAX_APP_CTRL_STREAM_BUF);
        self.buf.drain(..excess);
        self.buf.extend_from_slice(bytes);
    }

    /// Extracts the next CRC-verified raw frame, resyncing past garbage or corrupt headers.
    pub fn pop_raw_frame(&mut self) -> Option<AppCtrlRawFrame> {
        loop {
            let Some(pos) = self.buf.windows(4).position(|w| w == APP_CTRL_MAGIC) else {
                let keep = (1..4)
                    .rev()
                    .find(|&n| self.buf.ends_with(&APP_CTRL_MAGIC[..n]))
                    .unwrap_or(0);
                self.buf.drain(..self.buf.len().saturating_sub(keep));
                return None;
            };
            self.buf.drain(..pos);
            if self.buf.len() < APP_CTRL_HDR_LEN {
                return None;
            }
            let version = u16::from_le_bytes([self.buf[4], self.buf[5]]);
            let plen = u32::from_le_bytes([self.buf[12], self.buf[13], self.buf[14], self.buf[15]])
                as usize;
            if version != APP_CTRL_VERSION || plen > MAX_APP_CTRL_PAYLOAD {
                self.buf.drain(..1);
                continue;
            }
            let total = APP_CTRL_HDR_LEN + plen + APP_CTRL_CRC_LEN;
            if self.buf.len() < total {
                return None;
            }
            if let Ok(frame) = decode_raw_frame(&self.buf[..total]) {
                self.buf.drain(..total);
                return Some(frame);
            }
            self.buf.drain(..1);
        }
    }

    /// Extracts the next valid typed [`AppCtrlFrame`], resyncing past noise or malformed payloads.
    pub fn pop_frame(&mut self) -> Option<AppCtrlFrame> {
        while let Some(raw) = self.pop_raw_frame() {
            if let Ok(msg) = decode_msg(raw.opcode, &raw.payload) {
                return Some(AppCtrlFrame { seq: raw.seq, msg });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn raw_wire_vector_and_crc32_match_python_and_c_protocol() {
        // Matches Python: struct.pack("<4sHHII", b"RAPP", 1, 0x00FE, 1, 0) + zlib.crc32(...)
        let expected_ping: [u8; 20] = [
            0x52, 0x41, 0x50, 0x50, 0x01, 0x00, 0xFE, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xF0, 0x0A, 0x49, 0xA7,
        ];
        assert_eq!(encode_frame(1, &AppCtrlMsg::Ping), expected_ping);

        let hello = encode_raw_frame(APP_OP_HELLO, 7, b"hello").unwrap();
        let crc = u32::from_le_bytes(hello[hello.len() - 4..].try_into().unwrap());
        assert_eq!(crc, 0x79B5_F9C6);
    }

    #[test]
    fn typed_app_ctrl_messages_roundtrip_and_reject_corrupt_frames() {
        let ready = ReadyInfo {
            kernel: String::from("6.12.10-rustic-app"),
            distro: String::from("alpine-3.21"),
            wayland: true,
            firefox: true,
            wine: false,
            home_mounted: true,
            app_count: 2,
        };
        let apps = vec![
            DesktopAppEntry {
                id: String::from("firefox-esr"),
                name: String::from("Firefox ESR"),
                exec: String::from("/usr/bin/firefox-esr"),
                icon: String::from("firefox-esr"),
                categories: String::from("Network;WebBrowser;"),
            },
            DesktopAppEntry {
                id: String::from("code"),
                name: String::from("VS Code"),
                exec: String::from("/usr/bin/code"),
                icon: String::from("code"),
                categories: String::from("Development;IDE;"),
            },
        ];
        let launch_req = LaunchRequest {
            app_id: String::from("firefox-esr"),
            exec: String::from("/usr/bin/firefox-esr"),
            arg: String::from("--new-window"),
            url: String::from("https://rust-lang.org"),
            domain: String::from("linux"),
            prefix: String::new(),
        };
        let launch_resp = LaunchResult {
            ok: true,
            pid: 4242,
            app_id: String::from("firefox-esr"),
            error: String::new(),
        };
        let procs = vec![GuestProcEntry {
            pid: 4242,
            app_id: String::from("firefox-esr"),
            state: String::from("running"),
            exit_code: 0,
        }];
        let clip = ClipboardSync::host_to_guest("Copied line 1\nCopied line 2");

        let cases = [
            AppCtrlMsg::Hello(String::from("host-v1")),
            AppCtrlMsg::Ready(ready),
            AppCtrlMsg::ListAppsReq,
            AppCtrlMsg::ListAppsResp(apps),
            AppCtrlMsg::LaunchReq(launch_req),
            AppCtrlMsg::LaunchResp(launch_resp),
            AppCtrlMsg::ListProcsReq,
            AppCtrlMsg::ListProcsResp(procs),
            AppCtrlMsg::KillReq(KillRequest {
                pid: 4242,
                signal: 15,
            }),
            AppCtrlMsg::KillResp(KillResult {
                ok: true,
                pid: 4242,
            }),
            AppCtrlMsg::ClipboardSync(clip),
            AppCtrlMsg::Ping,
            AppCtrlMsg::Pong,
            AppCtrlMsg::ShutdownReq,
        ];

        for (i, msg) in cases.into_iter().enumerate() {
            let seq = (i as u32) + 10;
            let wire = encode_frame(seq, &msg);
            assert_eq!(decode_frame(&wire), Ok(AppCtrlFrame { seq, msg }));
        }

        // Reject oversized payloads, bad magic, wrong version, and bit-flipped CRC.
        assert_eq!(
            encode_raw_frame(APP_OP_HELLO, 1, &vec![0u8; MAX_APP_CTRL_PAYLOAD + 1]),
            Err(AppCtrlError::PayloadTooLarge(
                (MAX_APP_CTRL_PAYLOAD + 1) as u32
            ))
        );
        let mut bad = encode_frame(1, &AppCtrlMsg::Ping);
        bad[0] = b'X';
        assert_eq!(decode_frame(&bad), Err(AppCtrlError::BadMagic));
        let mut bad_ver = encode_frame(1, &AppCtrlMsg::Ping);
        bad_ver[4] = 2;
        assert_eq!(
            decode_frame(&bad_ver),
            Err(AppCtrlError::UnsupportedVersion(2))
        );
        let mut bad_crc = encode_frame(1, &AppCtrlMsg::Ping);
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xFF;
        assert!(matches!(
            decode_frame(&bad_crc),
            Err(AppCtrlError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn app_ctrl_stream_resyncs_past_noise_corrupt_headers_and_chunked_reads() {
        let f1 = encode_frame(1, &AppCtrlMsg::Ping);
        let f2 = encode_frame(2, &AppCtrlMsg::Pong);
        let mut corrupt = encode_frame(99, &AppCtrlMsg::Ping);
        corrupt[17] ^= 0x55; // break CRC

        let mut blob = Vec::new();
        blob.extend_from_slice(b"kernel log noise RAP");
        blob.extend_from_slice(&corrupt);
        blob.extend_from_slice(&f1);
        blob.extend_from_slice(b"trailing junk");
        blob.extend_from_slice(&f2);

        let mut stream = AppCtrlStream::new();
        let mut out = Vec::new();
        // Feed 3 bytes at a time to exercise split-magic & split-header reassembly.
        for chunk in blob.chunks(3) {
            stream.push_bytes(chunk);
            while let Some(fr) = stream.pop_frame() {
                out.push(fr);
            }
        }
        assert_eq!(
            out,
            vec![
                AppCtrlFrame {
                    seq: 1,
                    msg: AppCtrlMsg::Ping
                },
                AppCtrlFrame {
                    seq: 2,
                    msg: AppCtrlMsg::Pong
                },
            ]
        );
        assert_eq!(stream.buffered_len(), 0);
    }
}
