// SPDX-License-Identifier: Apache-2.0
//! Unprivileged Ring-3 MCP JSON-RPC 2.0 edge adapter (`ADR-0006`).
//!
//! Holds only `ipc` and `diagnostic` capabilities: ZERO `device` capability and
//! ZERO direct VFS handle. Reads external MCP JSON-RPC lines from
//! `virtio-vsock-drv`, exposes ONLY the grant-filtered 20-tool canonical catalog from
//! `rustic-agent-tools`, enforces a single external agent session with clean disconnect
//! reset, performs non-blocking compositor pairing and 45s-capped wait polling while
//! servicing `ping` and `notifications/cancelled`, and forwards every action through
//! `rbus-broker`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bridge;
pub mod rai_ops;
pub mod session;

#[cfg(test)]
mod rai_tests;
#[cfg(test)]
mod tests;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{string::String, vec::Vec};
    use rustic_rbus::{CallRequest, CallResponse, RBusError, ServiceDesc};
    use rustic_sdk::{
        Error as SdkError,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        rbus::RBusClient,
        runtime,
        vmo::{PAGE_SIZE, RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    use crate::bridge::{LineFramer, RBusBridge};
    use crate::session::McpSession;

    /// Shared VMO budget attached to `virtio-vsock-drv`: 4 pages (16 KiB).
    const VSOCK_VMO_PAGES: u64 = 4;
    const VSOCK_VMO_BYTES: usize = (VSOCK_VMO_PAGES as usize) * (PAGE_SIZE as usize);
    const RX_WINDOW_OFF: usize = 0;
    const RX_WINDOW_LEN: usize = 8192;
    const TX_WINDOW_OFF: usize = 8192;
    const TX_WINDOW_LEN: usize = VSOCK_VMO_BYTES - TX_WINDOW_OFF;

    /// `virtio-vsock-drv` 64-byte IPC wire opcodes and status codes.
    const OP_ATTACH_VMO: u64 = 1;
    const OP_INFO: u64 = 2;
    const OP_SEND: u64 = 3;
    const OP_RECV: u64 = 4;
    const OP_EXIT: u64 = 5;

    const STATUS_OK: u64 = 0;
    const STATUS_NOT_CONNECTED: u64 = 5;
    const STATUS_TIMEOUT: u64 = 6;

    const RECV_POLL_TICKS: u64 = 5;
    const RPC_TIMEOUT_TICKS: u64 = 200;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum VsockError {
        Closed,
        NotConnected,
        Io,
    }

    struct VsockClient {
        endpoint: Option<Endpoint>,
        vsock_pid: u64,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        max_chunk: usize,
        next_corr: u64,
    }

    impl VsockClient {
        fn connect(vsock_ep: u64, vsock_pid: u64) -> Result<Self, VsockError> {
            if vsock_ep == 0 {
                return Err(VsockError::Closed);
            }
            let endpoint = Endpoint::from_bootstrap(vsock_ep);
            let Ok(vmo) = Vmo::create(VSOCK_VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(VsockError::Io);
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(VsockError::Io);
            };
            if mapping.len() < VSOCK_VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(VsockError::Io);
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(VsockError::Io);
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                vsock_pid,
                vmo: Some(vmo),
                mapping: Some(mapping),
                max_chunk: 4096,
                next_corr: 1,
            };

            let attach_reply = client.rpc([
                OP_ATTACH_VMO,
                peer_handle,
                VSOCK_VMO_BYTES as u64,
                0,
                0,
                0,
                0,
                0,
            ])?;
            if attach_reply[0] != STATUS_OK {
                return Err(VsockError::Io);
            }

            let info_reply = client.rpc([OP_INFO, 0, 0, 0, 0, 0, 0, 0])?;
            if info_reply[0] != STATUS_OK {
                return Err(VsockError::Io);
            }
            let advertised = usize::try_from(info_reply[3]).unwrap_or(4096);
            if advertised > 0 {
                client.max_chunk = advertised.min(TX_WINDOW_LEN);
            }
            Ok(client)
        }

        fn endpoint_token(&self) -> u64 {
            self.endpoint.as_ref().map_or(0, Endpoint::token)
        }

        fn recv(&mut self, timeout_ticks: u64) -> Result<Vec<u8>, VsockError> {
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
                    let count = usize::try_from(reply[1]).map_err(|_| VsockError::Io)?;
                    if count == 0 {
                        return Ok(Vec::new());
                    }
                    if count > RX_WINDOW_LEN {
                        return Err(VsockError::Io);
                    }
                    let slice = self
                        .mapping
                        .as_ref()
                        .map(VmoMapping::as_slice)
                        .ok_or(VsockError::Io)?;
                    let bytes = slice
                        .get(RX_WINDOW_OFF..RX_WINDOW_OFF + count)
                        .ok_or(VsockError::Io)?;
                    Ok(bytes.to_vec())
                }
                STATUS_TIMEOUT => Ok(Vec::new()),
                STATUS_NOT_CONNECTED => Err(VsockError::NotConnected),
                _ => Err(VsockError::Io),
            }
        }

        fn send_all(&mut self, data: &[u8]) -> Result<(), VsockError> {
            let mut offset = 0usize;
            while offset < data.len() {
                let chunk = (data.len() - offset).min(self.max_chunk).min(TX_WINDOW_LEN);
                {
                    let buf = self
                        .mapping
                        .as_mut()
                        .and_then(VmoMapping::as_mut_slice)
                        .ok_or(VsockError::Io)?;
                    let dst = buf
                        .get_mut(TX_WINDOW_OFF..TX_WINDOW_OFF + chunk)
                        .ok_or(VsockError::Io)?;
                    dst.copy_from_slice(&data[offset..offset + chunk]);
                }
                let reply =
                    self.rpc([OP_SEND, TX_WINDOW_OFF as u64, chunk as u64, 0, 0, 0, 0, 0])?;
                match reply[0] {
                    STATUS_OK => {
                        let sent = usize::try_from(reply[1]).map_err(|_| VsockError::Io)?;
                        if sent == 0 || sent > chunk {
                            return Err(VsockError::Io);
                        }
                        offset += sent;
                    }
                    STATUS_NOT_CONNECTED => return Err(VsockError::NotConnected),
                    _ => return Err(VsockError::Io),
                }
            }
            Ok(())
        }

        fn send_lines(&mut self, lines: Vec<String>) -> Result<(), VsockError> {
            for mut line in lines {
                line.push('\n');
                self.send_all(line.as_bytes())?;
            }
            Ok(())
        }

        fn shutdown(mut self) {
            let _ = self.rpc([OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
        }

        fn rpc(&mut self, words: [u64; 8]) -> Result<[u64; 8], VsockError> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let encoded = rt_abi::encode(words);
            let msg = Message::new(corr, &encoded).map_err(|_| VsockError::Io)?;
            let endpoint = self.endpoint.as_ref().ok_or(VsockError::Closed)?;
            let deadline = runtime::clock().saturating_add(RPC_TIMEOUT_TICKS);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(VsockError::Io);
                        }
                        match runtime::wait_set(&[endpoint.token()], 5) {
                            Ok(()) => {}
                            Err(rt_abi::Error::Closed | rt_abi::Error::Invalid) => {
                                return Err(VsockError::Closed);
                            }
                            Err(_) => return Err(VsockError::Io),
                        }
                    }
                    Err(SdkError::Ipc(ipc_abi::Error::Closed)) => return Err(VsockError::Closed),
                    Err(_) => return Err(VsockError::Io),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if reply.correlation() != corr {
                            return Err(VsockError::Io);
                        }
                        if self.vsock_pid != 0 && reply.sender() != self.vsock_pid {
                            return Err(VsockError::Io);
                        }
                        return rt_abi::decode(reply.payload()).map_err(|_| VsockError::Io);
                    }
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(VsockError::Io);
                        }
                        match runtime::wait_set(&[endpoint.token()], 5) {
                            Ok(()) => {}
                            Err(rt_abi::Error::Closed | rt_abi::Error::Invalid) => {
                                return Err(VsockError::Closed);
                            }
                            Err(_) => return Err(VsockError::Io),
                        }
                    }
                    Err(SdkError::Ipc(ipc_abi::Error::Closed)) => return Err(VsockError::Closed),
                    Err(_) => return Err(VsockError::Io),
                }
            }
        }
    }

    impl Drop for VsockClient {
        fn drop(&mut self) {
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

    struct GuestRBusBridge {
        client: RBusClient,
    }

    impl RBusBridge for GuestRBusBridge {
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            self.client.list()
        }

        fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
            self.client.describe(service)
        }

        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.client.call(req)
        }
    }

    /// Ring-3 entry point for `mcp-adapter`.
    ///
    /// Bootstrap arguments:
    /// - `vsock_ep`: IPC endpoint connected to `virtio-vsock-drv`
    /// - `vsock_pid`: expected `virtio-vsock-drv` PID (`0` disables sender check)
    /// - `rbus_ep`: unprivileged IPC endpoint registered with `rbus-broker`
    pub fn run(vsock_ep: u64, vsock_pid: u64, rbus_ep: u64) -> u64 {
        if vsock_ep == 0 || rbus_ep == 0 {
            if vsock_ep != 0 {
                let _ = Endpoint::from_bootstrap(vsock_ep).close();
            }
            if rbus_ep != 0 {
                let _ = Endpoint::from_bootstrap(rbus_ep).close();
            }
            return 1;
        }

        let Ok(rbus_client) = RBusClient::connect(rbus_ep) else {
            let _ = Endpoint::from_bootstrap(vsock_ep).close();
            return 2;
        };
        let mut rbus = GuestRBusBridge {
            client: rbus_client,
        };

        let Ok(mut vsock) = VsockClient::connect(vsock_ep, vsock_pid) else {
            drop(rbus);
            return 3;
        };

        let mut framer = LineFramer::new();
        let mut session = McpSession::new();

        'serve: loop {
            if rbus.client.is_closed() {
                break;
            }

            match vsock.recv(RECV_POLL_TICKS) {
                Ok(chunk) => {
                    if !chunk.is_empty() {
                        for frame in framer.feed(&chunk) {
                            if rbus.client.is_closed() {
                                break 'serve;
                            }
                            let now = runtime::clock();
                            let replies = match frame {
                                Ok(line) => session.handle_line(&line, &mut rbus, now),
                                Err(err) => alloc::vec![err.to_jsonrpc_error()],
                            };
                            if rbus.client.is_closed() {
                                break 'serve;
                            }
                            match vsock.send_lines(replies) {
                                Ok(()) => {}
                                Err(VsockError::Closed) => break 'serve,
                                Err(VsockError::NotConnected) => {
                                    session.on_disconnect(&mut rbus);
                                    framer.reset();
                                    break;
                                }
                                Err(VsockError::Io) => {}
                            }
                        }
                    }

                    if session.has_pending_work() {
                        let pending_replies = session.poll_pending(&mut rbus, runtime::clock());
                        if !pending_replies.is_empty() {
                            match vsock.send_lines(pending_replies) {
                                Ok(()) => {}
                                Err(VsockError::Closed) => break 'serve,
                                Err(VsockError::NotConnected) => {
                                    session.on_disconnect(&mut rbus);
                                    framer.reset();
                                }
                                Err(VsockError::Io) => {}
                            }
                        }
                    }
                }
                Err(VsockError::NotConnected) => {
                    if session.has_active_session() || session.has_pending_work() {
                        session.on_disconnect(&mut rbus);
                    }
                    framer.reset();
                    let tokens = [vsock.endpoint_token(), rbus.client.endpoint_token()];
                    if matches!(
                        runtime::wait_set(&tokens, RECV_POLL_TICKS),
                        Err(rt_abi::Error::Closed | rt_abi::Error::Invalid)
                    ) {
                        break;
                    }
                }
                Err(VsockError::Closed) => break,
                Err(VsockError::Io) => {
                    let _ = runtime::clock();
                }
            }
        }

        session.on_disconnect(&mut rbus);
        vsock.shutdown();
        drop(rbus);
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;
