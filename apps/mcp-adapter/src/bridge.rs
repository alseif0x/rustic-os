// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` MCP JSON-RPC 2.0 edge bridge types and bounded line framer.
//!
//! Translates external newline-delimited MCP JSON-RPC 2.0 frames through the canonical
//! 20-tool catalog (`rustic-agent-tools`) into typed `RBus` calls without holding any
//! local authority, device capability, or direct VFS handle (`ADR-0006`).

use alloc::{string::String, vec::Vec};
use rustic_agent_tools::ToolExecutor;
use rustic_rbus::{
    CallRequest, CallResponse, JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR, McpId, RBusError,
    ServiceDesc, encode_jsonrpc_error,
};

use crate::session::McpSession;

/// Server name advertised in MCP `initialize` and `server/discover` responses.
pub const SERVER_NAME: &str = "rusticos-mcp";
/// Server version advertised in MCP `initialize` and `server/discover` responses.
pub const SERVER_VERSION: &str = "0.2.0";
/// Maximum byte length accepted for a single incoming JSON-RPC line.
pub const MAX_LINE_BYTES: usize = 32_768;

/// Abstract `RBus` bridge consumed by [`McpSession`] and [`handle_mcp_line`].
///
/// Implemented by `RBusClient` on Ring-3 guests and by deterministic mocks in
/// host unit tests.
pub trait RBusBridge {
    fn list(&mut self) -> Result<Vec<String>, RBusError>;
    fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError>;
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
}

/// Adapts any [`RBusBridge`] to [`rustic_agent_tools::ToolExecutor`].
pub(crate) struct BridgeToolExecutor<'a, B: RBusBridge>(pub(crate) &'a mut B);

impl<B: RBusBridge> ToolExecutor for BridgeToolExecutor<'_, B> {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.0.call(req)
    }
}

/// Framing error produced when an incoming byte stream carries malformed UTF-8
/// or exceeds [`MAX_LINE_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineFrameError {
    InvalidUtf8,
    LineTooLong,
}

impl LineFrameError {
    /// Encodes this framing error as a JSON-RPC 2.0 error response line.
    pub fn to_jsonrpc_error(self) -> String {
        match self {
            Self::InvalidUtf8 => {
                encode_jsonrpc_error(&McpId::Null, JSONRPC_PARSE_ERROR, "invalid UTF-8 input")
            }
            Self::LineTooLong => encode_jsonrpc_error(
                &McpId::Null,
                JSONRPC_INVALID_REQUEST,
                "request line exceeds maximum length",
            ),
        }
    }
}

/// Bounded incremental newline-delimited UTF-8 line framer.
#[derive(Clone, Debug)]
pub struct LineFramer {
    buf: Vec<u8>,
    discarding: bool,
    max_line_bytes: usize,
}

impl Default for LineFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl LineFramer {
    /// Creates a framer enforcing [`MAX_LINE_BYTES`].
    pub const fn new() -> Self {
        Self::with_limit(MAX_LINE_BYTES)
    }

    /// Creates a framer with an explicit per-line byte bound.
    pub const fn with_limit(max_line_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            discarding: false,
            max_line_bytes,
        }
    }

    /// Resets any partial line buffer cleanly when the external transport disconnects.
    pub fn reset(&mut self) {
        self.buf.clear();
        self.discarding = false;
    }

    /// Feeds raw transport bytes and returns all completed lines or framing errors.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Result<String, LineFrameError>> {
        let mut completed = Vec::new();
        for &b in bytes {
            if self.discarding {
                if b == b'\n' {
                    self.discarding = false;
                }
                continue;
            }
            if b == b'\n' {
                let mut raw = core::mem::take(&mut self.buf);
                if raw.last() == Some(&b'\r') {
                    raw.pop();
                }
                match String::from_utf8(raw) {
                    Ok(line) => completed.push(Ok(line)),
                    Err(_) => completed.push(Err(LineFrameError::InvalidUtf8)),
                }
            } else if self.buf.len() >= self.max_line_bytes {
                self.buf.clear();
                self.discarding = true;
                completed.push(Err(LineFrameError::LineTooLong));
            } else {
                self.buf.push(b);
            }
        }
        completed
    }
}

/// Stateless one-shot helper for processing a single MCP JSON-RPC line.
///
/// Multi-turn sessions with non-blocking waits, cancellation, pairing, and single-session
/// enforcement should use [`McpSession`] directly.
pub fn handle_mcp_line(line: &str, rbus: &mut impl RBusBridge) -> Option<String> {
    let mut session = McpSession::new();
    session.handle_line(line, rbus, 0).into_iter().next()
}
