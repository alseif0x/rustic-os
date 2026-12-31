// SPDX-License-Identifier: Apache-2.0
//! Zero-TCP local host LLM bridge client over `virtio-vsock-drv` (`llm` service on `RBus`).
//!
//! Sends newline-delimited OpenAI-compatible JSON completion requests directly over
//! an isolated Ring-3 `virtio-vsock` / `virtio-serial` stream channel to a host
//! Ollama / `llama.cpp` / local fixture daemon without touching TCP/IP or network egress.

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::RBusError;

/// Maximum UTF-8 JSON request or response line exchanged over the local `vsock` LLM bridge.
pub const MAX_LLM_LINE_BYTES: usize = 8192;

/// Status info reported by `llm.info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlmBridgeInfo {
    pub transport: u64,
    pub guest_cid: u64,
    pub max_chunk: u64,
    pub connected: bool,
}

impl LlmBridgeInfo {
    pub const fn transport_name(self) -> &'static str {
        match self.transport {
            1 => "vsock",
            2 => "serial",
            _ => "unknown",
        }
    }
}

/// Structured error returned by [`LlmBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlmCallError {
    pub rbus_error: RBusError,
    pub detail: &'static str,
}

impl LlmCallError {
    pub const fn new(rbus_error: RBusError, detail: &'static str) -> Self {
        Self { rbus_error, detail }
    }
}

/// Abstract local LLM bridge backend implemented by [`VsockLlmClient`] in Ring 3
/// and deterministic mocks in host unit tests.
pub trait LlmBackend {
    fn info(&mut self) -> Result<LlmBridgeInfo, LlmCallError>;
    fn complete(&mut self, request_json: &str) -> Result<String, LlmCallError>;
}

/// Frames a single JSON request into a clean single-line UTF-8 wire payload terminated by `\n`.
pub fn frame_llm_request(request_json: &str) -> Result<Vec<u8>, LlmCallError> {
    let trimmed = request_json.trim();
    if trimmed.is_empty() {
        return Err(LlmCallError::new(RBusError::Invalid, "empty_llm_request"));
    }
    if trimmed.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
        return Err(LlmCallError::new(
            RBusError::Invalid,
            "multiline_llm_request",
        ));
    }
    if trimmed.len() + 1 > MAX_LLM_LINE_BYTES {
        return Err(LlmCallError::new(
            RBusError::TooLarge,
            "llm_request_too_large",
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() + 1);
    out.extend_from_slice(trimmed.as_bytes());
    out.push(b'\n');
    Ok(out)
}

/// Extracts the first complete `\n`-terminated UTF-8 response line from `buf`.
pub fn extract_llm_response_line(buf: &[u8]) -> Result<Option<(String, usize)>, LlmCallError> {
    if buf.len() > MAX_LLM_LINE_BYTES {
        return Err(LlmCallError::new(
            RBusError::TooLarge,
            "llm_response_too_large",
        ));
    }
    let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
        return Ok(None);
    };
    let slice = if nl > 0 && buf[nl - 1] == b'\r' {
        &buf[..nl - 1]
    } else {
        &buf[..nl]
    };
    let text = core::str::from_utf8(slice)
        .map_err(|_| LlmCallError::new(RBusError::ParseError, "llm_response_invalid_utf8"))?;
    Ok(Some((String::from(text), nl + 1)))
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use rustic_sdk::{
        Error as SdkError,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime,
        vmo::{PAGE_SIZE, RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    const LLM_VMO_PAGES: u64 = 4;
    const LLM_VMO_BYTES: usize = (LLM_VMO_PAGES as usize) * (PAGE_SIZE as usize);
    const RX_WINDOW_OFF: usize = 0;
    const RX_WINDOW_LEN: usize = 8192;
    const TX_WINDOW_OFF: usize = 8192;
    const TX_WINDOW_LEN: usize = LLM_VMO_BYTES - TX_WINDOW_OFF;

    const OP_ATTACH_VMO: u64 = 1;
    const OP_INFO: u64 = 2;
    const OP_SEND: u64 = 3;
    const OP_RECV: u64 = 4;
    const OP_EXIT: u64 = 5;

    const STATUS_OK: u64 = 0;
    const STATUS_NOT_CONNECTED: u64 = 5;
    const STATUS_TIMEOUT: u64 = 6;

    const RPC_TIMEOUT_TICKS: u64 = 200;
    const COMPLETE_TIMEOUT_TICKS: u64 = 1500;
    const RECV_SLICE_TICKS: u64 = 15;

    /// Ring-3 IPC + shared-VMO client talking directly to the dedicated LLM `virtio-vsock-drv`.
    pub struct VsockLlmClient {
        endpoint: Option<Endpoint>,
        driver_pid: u64,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        max_chunk: usize,
        next_corr: u64,
        rx_leftover: Vec<u8>,
    }

    impl VsockLlmClient {
        pub fn connect(endpoint_token: u64, driver_pid: u64) -> Result<Self, LlmCallError> {
            if endpoint_token == 0 {
                return Err(LlmCallError::new(RBusError::Invalid, "missing_endpoint"));
            }
            let endpoint = Endpoint::from_bootstrap(endpoint_token);
            let Ok(vmo) = Vmo::create(LLM_VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(LlmCallError::new(RBusError::Io, "vmo_create_failed"));
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(LlmCallError::new(RBusError::Io, "vmo_map_failed"));
            };
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(LlmCallError::new(RBusError::Io, "vmo_share_failed"));
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                driver_pid,
                vmo: Some(vmo),
                mapping: Some(mapping),
                max_chunk: 4096,
                next_corr: 1,
                rx_leftover: Vec::new(),
            };

            let attach = client.rpc([
                OP_ATTACH_VMO,
                peer_handle,
                LLM_VMO_BYTES as u64,
                0,
                0,
                0,
                0,
                0,
            ])?;
            if attach[0] != STATUS_OK {
                return Err(LlmCallError::new(RBusError::Io, "llm_attach_vmo_failed"));
            }

            let info = client.info()?;
            if info.max_chunk > 0 {
                client.max_chunk = (info.max_chunk as usize).min(TX_WINDOW_LEN);
            }
            Ok(client)
        }

        fn rpc(&mut self, words: [u64; 8]) -> Result<[u64; 8], LlmCallError> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let encoded = rt_abi::encode(words);
            let msg = Message::new(corr, &encoded)
                .map_err(|_| LlmCallError::new(RBusError::Io, "ipc_encode_failed"))?;
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or_else(|| LlmCallError::new(RBusError::Io, "llm_channel_closed"))?;
            let deadline = runtime::clock().saturating_add(RPC_TIMEOUT_TICKS);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(LlmCallError::new(RBusError::Io, "llm_send_timeout"));
                        }
                        let _ = runtime::wait_set(&[endpoint.token()], 5);
                    }
                    Err(_) => {
                        return Err(LlmCallError::new(RBusError::Io, "llm_send_failed"));
                    }
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if self.driver_pid != 0 && reply.sender() != self.driver_pid {
                            return Err(LlmCallError::new(
                                RBusError::Denied,
                                "llm_sender_mismatch",
                            ));
                        }
                        if reply.correlation() < corr {
                            continue;
                        }
                        if reply.correlation() != corr {
                            return Err(LlmCallError::new(RBusError::Io, "llm_corr_mismatch"));
                        }
                        return rt_abi::decode(reply.payload())
                            .map_err(|_| LlmCallError::new(RBusError::Io, "llm_decode_failed"));
                    }
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(LlmCallError::new(RBusError::Io, "llm_rpc_timeout"));
                        }
                        let _ = runtime::wait_set(&[endpoint.token()], 5);
                    }
                    Err(_) => {
                        return Err(LlmCallError::new(RBusError::Io, "llm_recv_failed"));
                    }
                }
            }
        }

        fn send_all(&mut self, data: &[u8]) -> Result<(), LlmCallError> {
            let mut offset = 0usize;
            while offset < data.len() {
                let chunk = (data.len() - offset).min(self.max_chunk).min(TX_WINDOW_LEN);
                {
                    let buf = self
                        .mapping
                        .as_mut()
                        .and_then(VmoMapping::as_mut_slice)
                        .ok_or_else(|| LlmCallError::new(RBusError::Io, "llm_vmo_unmapped"))?;
                    let dst = buf
                        .get_mut(TX_WINDOW_OFF..TX_WINDOW_OFF + chunk)
                        .ok_or_else(|| LlmCallError::new(RBusError::Io, "llm_vmo_oob"))?;
                    dst.copy_from_slice(&data[offset..offset + chunk]);
                }
                let reply =
                    self.rpc([OP_SEND, TX_WINDOW_OFF as u64, chunk as u64, 0, 0, 0, 0, 0])?;
                match reply[0] {
                    STATUS_OK => {
                        let sent = usize::try_from(reply[1]).unwrap_or(0);
                        if sent == 0 || sent > chunk {
                            return Err(LlmCallError::new(RBusError::Io, "llm_short_send"));
                        }
                        offset += sent;
                    }
                    STATUS_NOT_CONNECTED => {
                        return Err(LlmCallError::new(RBusError::Io, "llm_not_connected"));
                    }
                    _ => return Err(LlmCallError::new(RBusError::Io, "llm_send_error")),
                }
            }
            Ok(())
        }

        fn recv_chunk(&mut self, timeout_ticks: u64) -> Result<Vec<u8>, LlmCallError> {
            let reply = self.rpc([
                OP_RECV,
                RX_WINDOW_OFF as u64,
                RX_WINDOW_LEN as u64,
                timeout_ticks,
                0,
                0,
                0,
                0,
            ])?;
            match reply[0] {
                STATUS_OK => {
                    let count = usize::try_from(reply[1]).unwrap_or(0);
                    if count == 0 {
                        return Ok(Vec::new());
                    }
                    if count > RX_WINDOW_LEN {
                        return Err(LlmCallError::new(RBusError::Io, "llm_rx_oob"));
                    }
                    let slice = self
                        .mapping
                        .as_ref()
                        .map(VmoMapping::as_slice)
                        .ok_or_else(|| LlmCallError::new(RBusError::Io, "llm_vmo_unmapped"))?;
                    let bytes = slice
                        .get(RX_WINDOW_OFF..RX_WINDOW_OFF + count)
                        .ok_or_else(|| LlmCallError::new(RBusError::Io, "llm_rx_slice_oob"))?;
                    Ok(bytes.to_vec())
                }
                STATUS_TIMEOUT => Ok(Vec::new()),
                STATUS_NOT_CONNECTED => Err(LlmCallError::new(RBusError::Io, "llm_not_connected")),
                _ => Err(LlmCallError::new(RBusError::Io, "llm_recv_error")),
            }
        }
    }

    impl LlmBackend for VsockLlmClient {
        fn info(&mut self) -> Result<LlmBridgeInfo, LlmCallError> {
            let reply = self.rpc([OP_INFO, 0, 0, 0, 0, 0, 0, 0])?;
            if reply[0] != STATUS_OK {
                return Err(LlmCallError::new(RBusError::Io, "llm_info_failed"));
            }
            Ok(LlmBridgeInfo {
                transport: reply[1],
                guest_cid: reply[2],
                max_chunk: reply[3],
                connected: reply[4] != 0,
            })
        }

        fn complete(&mut self, request_json: &str) -> Result<String, LlmCallError> {
            let framed = frame_llm_request(request_json)?;
            self.send_all(&framed)?;

            let deadline = runtime::clock().saturating_add(COMPLETE_TIMEOUT_TICKS);
            loop {
                if let Some((line, consumed)) = extract_llm_response_line(&self.rx_leftover)? {
                    self.rx_leftover.drain(..consumed);
                    if !line.trim().is_empty() {
                        return Ok(line);
                    }
                }
                if runtime::clock() >= deadline {
                    return Err(LlmCallError::new(RBusError::Io, "llm_complete_timeout"));
                }
                let chunk = self.recv_chunk(RECV_SLICE_TICKS)?;
                if !chunk.is_empty() {
                    if self.rx_leftover.len() + chunk.len() > MAX_LLM_LINE_BYTES {
                        self.rx_leftover.clear();
                        return Err(LlmCallError::new(
                            RBusError::TooLarge,
                            "llm_response_too_large",
                        ));
                    }
                    self.rx_leftover.extend_from_slice(&chunk);
                }
            }
        }
    }

    impl Drop for VsockLlmClient {
        fn drop(&mut self) {
            let _ = self.rpc([OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::VsockLlmClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_and_extracts_single_line_json_cleanly() {
        let framed = frame_llm_request(r#"{"model":"local","prompt":"hi"}"#).unwrap();
        assert!(framed.ends_with(b"\n"));
        assert!(frame_llm_request("").is_err());
        assert!(frame_llm_request("{\"a\":1}\n{\"b\":2}").is_err());

        let partial = b"{\"reply\":\"ok\"";
        assert_eq!(extract_llm_response_line(partial).unwrap(), None);

        let full = b"{\"reply\":\"ok\"}\r\nextra";
        let (line, consumed) = extract_llm_response_line(full).unwrap().unwrap();
        assert_eq!(line, "{\"reply\":\"ok\"}");
        assert_eq!(&full[consumed..], b"extra");
    }
}
