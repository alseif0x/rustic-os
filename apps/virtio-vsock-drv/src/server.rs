// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO stream service dispatcher and Ring-3 event loop.
//!
//! Pure request dispatch lives in [`dispatch_stream_request`] for host unit
//! testing; the Ring-3 [`run`] loop binds the hardware [`crate::driver::VirtioStreamDriver`]
//! to one client IPC channel and cleans up all VMO and PCI capabilities on
//! `OP_EXIT` or peer channel close.

use crate::protocol::{
    Reply, Request, STATUS_INVALID, STATUS_NO_VMO, StreamInfo, validate_vmo_range,
};

/// Minimal stream transport interface used by [`dispatch_stream_request`].
pub trait StreamBackend {
    fn info(&mut self) -> StreamInfo;
    fn send(&mut self, data: &[u8]) -> Result<usize, u64>;
    fn recv(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64>;
}

/// Dispatches `OP_INFO`, `OP_SEND`, and `OP_RECV` against `backend` and an
/// optional attached shared VMO slice. Session lifecycle ops (`OP_ATTACH_VMO`
/// and `OP_EXIT`) are handled by the Ring-3 server loop.
pub fn dispatch_stream_request(
    backend: &mut impl StreamBackend,
    request: Request,
    vmo: Option<&mut [u8]>,
) -> Reply {
    match request {
        Request::Info => {
            let info = backend.info();
            Reply::info(
                info.transport,
                info.guest_cid,
                info.max_chunk,
                info.connected,
            )
        }
        Request::Send { vmo_offset, len } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let (start, count) = match validate_vmo_range(vmo_offset, len, buf.len()) {
                Ok(range) => range,
                Err(status) => return Reply::error(status),
            };
            match backend.send(&buf[start..start + count]) {
                Ok(sent) => Reply::sent(sent as u64),
                Err(status) => Reply::error(status),
            }
        }
        Request::Recv {
            vmo_offset,
            max_len,
            timeout_ticks,
        } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let (start, count) = match validate_vmo_range(vmo_offset, max_len, buf.len()) {
                Ok(range) => range,
                Err(status) => return Reply::error(status),
            };
            match backend.recv(&mut buf[start..start + count], timeout_ticks) {
                Ok(read) => Reply::received(read as u64),
                Err(status) => Reply::error(status),
            }
        }
        Request::AttachVmo { .. } | Request::Exit => Reply::error(STATUS_INVALID),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::driver::VirtioStreamDriver;
    use crate::protocol::STATUS_BOUNDS;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };

    /// Bounded idle poll cadence (in kernel timer ticks) so `virtio-vsock`
    /// handshakes and credit requests stay live while waiting for IPC traffic.
    const IDLE_WAIT_TICKS: u64 = 10;

    struct AttachedVmo {
        vmo: Vmo,
        mapping: VmoMapping,
        active_bytes: usize,
    }

    impl AttachedVmo {
        fn detach(self) {
            let _ = self.mapping.unmap();
            let _ = self.vmo.close();
        }

        fn slice_mut(&mut self) -> Option<&mut [u8]> {
            let len = self.active_bytes;
            self.mapping
                .as_mut_slice()
                .and_then(|buf| buf.get_mut(..len))
        }
    }

    struct DriverSession<'a> {
        driver: &'a mut VirtioStreamDriver,
        wait_token: u64,
    }

    impl StreamBackend for DriverSession<'_> {
        fn info(&mut self) -> StreamInfo {
            self.driver.info()
        }

        fn send(&mut self, data: &[u8]) -> Result<usize, u64> {
            self.driver.send(data, Some(self.wait_token))
        }

        fn recv(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64> {
            self.driver.recv(out, timeout_ticks, Some(self.wait_token))
        }
    }

    fn send_reply(
        endpoint: &Endpoint,
        correlation: u64,
        reply: Reply,
    ) -> Result<(), rustic_sdk::Error> {
        let message = Message::new(correlation, &reply.encode())?;
        loop {
            match endpoint.send(&message) {
                Ok(()) => return Ok(()),
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    sdk_runtime::wait_set(&[endpoint.token()], 1)
                        .map_err(|_| rustic_sdk::Error::Protocol)?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> Reply {
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            return Reply::error(STATUS_INVALID);
        };
        let Ok(active_bytes) = usize::try_from(vmo_bytes) else {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return Reply::error(STATUS_BOUNDS);
        };
        if active_bytes == 0 || active_bytes > mapping.len() {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return Reply::error(STATUS_BOUNDS);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes,
        });
        Reply::attached(active_bytes as u64)
    }

    /// Ring-3 entry point for `virtio-vsock-drv`.
    ///
    /// Bootstrap arguments:
    /// - `client_channel`: IPC endpoint handle connected to the stream client
    /// - `client_pid`: expected peer PID (`0` disables sender pinning)
    /// - `listen_port`: `virtio-vsock` listening port (`0` accepts any non-zero port)
    pub fn run(client_channel: u64, client_pid: u64, listen_port: u64) -> u64 {
        if client_channel == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(client_channel);
        let Ok(listen_port) = u32::try_from(listen_port) else {
            let _ = endpoint.close();
            return 2;
        };

        let Ok(mut driver) = VirtioStreamDriver::open(listen_port) else {
            let _ = endpoint.close();
            return 3;
        };

        let mut vmo_state: Option<AttachedVmo> = None;
        let wait_token = endpoint.token();

        loop {
            driver.poll_rx();

            let msg = match endpoint.receive() {
                Ok(message) => message,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::wait_set(&[wait_token], IDLE_WAIT_TICKS).is_ok() {
                        continue;
                    }
                    break;
                }
                Err(_) => break,
            };

            let correlation = msg.correlation();
            if client_pid != 0 && msg.sender() != client_pid {
                if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                    break;
                }
                continue;
            }

            let request = match Request::decode(msg.payload()) {
                Ok(req) => req,
                Err(_) => {
                    if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                        break;
                    }
                    continue;
                }
            };

            match request {
                Request::AttachVmo { handle, bytes } => {
                    let reply = attach_vmo(&mut vmo_state, handle, bytes);
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Exit => {
                    let _ = driver.shutdown();
                    if let Some(attached) = vmo_state.take() {
                        attached.detach();
                    }
                    let _ = send_reply(&endpoint, correlation, Reply::ok());
                    let _ = endpoint.close();
                    return 0;
                }
                other => {
                    let mut session = DriverSession {
                        driver: &mut driver,
                        wait_token,
                    };
                    let vmo_slice = vmo_state.as_mut().and_then(AttachedVmo::slice_mut);
                    let reply = dispatch_stream_request(&mut session, other, vmo_slice);
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
            }
        }

        let _ = driver.shutdown();
        if let Some(attached) = vmo_state.take() {
            attached.detach();
        }
        let _ = endpoint.close();
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        MAX_SERIAL_CHUNK, STATUS_BOUNDS, STATUS_NOT_CONNECTED, STATUS_OK, TRANSPORT_SERIAL,
        TransportKind,
    };
    use alloc::{collections::VecDeque, vec, vec::Vec};

    struct MockStream {
        info: StreamInfo,
        tx_log: Vec<u8>,
        rx_queue: VecDeque<u8>,
        last_timeout: Option<u64>,
    }

    impl MockStream {
        fn serial() -> Self {
            Self {
                info: StreamInfo {
                    transport: TransportKind::Serial,
                    guest_cid: 0,
                    max_chunk: MAX_SERIAL_CHUNK as u64,
                    connected: true,
                },
                tx_log: Vec::new(),
                rx_queue: VecDeque::new(),
                last_timeout: None,
            }
        }
    }

    impl StreamBackend for MockStream {
        fn info(&mut self) -> StreamInfo {
            self.info
        }

        fn send(&mut self, data: &[u8]) -> Result<usize, u64> {
            if !self.info.connected {
                return Err(STATUS_NOT_CONNECTED);
            }
            self.tx_log.extend_from_slice(data);
            Ok(data.len())
        }

        fn recv(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64> {
            self.last_timeout = Some(timeout_ticks);
            let n = out.len().min(self.rx_queue.len());
            for byte in &mut out[..n] {
                *byte = self.rx_queue.pop_front().unwrap_or(0);
            }
            Ok(n)
        }
    }

    #[test]
    fn dispatch_handles_info_send_recv_and_errors() {
        let mut backend = MockStream::serial();
        let mut vmo = vec![0u8; 4096];

        let info = dispatch_stream_request(&mut backend, Request::Info, None);
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(info.w1, TRANSPORT_SERIAL);
        assert_eq!(info.w2, 0);
        assert_eq!(info.w3, MAX_SERIAL_CHUNK as u64);
        assert_eq!(info.w4, 1);

        // Missing VMO rejected cleanly.
        assert_eq!(
            dispatch_stream_request(
                &mut backend,
                Request::Send {
                    vmo_offset: 0,
                    len: 4
                },
                None
            ),
            Reply::error(STATUS_NO_VMO)
        );
        assert_eq!(
            dispatch_stream_request(
                &mut backend,
                Request::Recv {
                    vmo_offset: 0,
                    max_len: 4,
                    timeout_ticks: 5
                },
                None
            ),
            Reply::error(STATUS_NO_VMO)
        );

        // Out-of-bounds VMO ranges rejected cleanly.
        assert_eq!(
            dispatch_stream_request(
                &mut backend,
                Request::Send {
                    vmo_offset: 4090,
                    len: 16
                },
                Some(&mut vmo)
            ),
            Reply::error(STATUS_BOUNDS)
        );

        // Valid send copies exact VMO slice.
        vmo[128..139].copy_from_slice(b"hello-rust!");
        let sent = dispatch_stream_request(
            &mut backend,
            Request::Send {
                vmo_offset: 128,
                len: 11,
            },
            Some(&mut vmo),
        );
        assert_eq!(sent, Reply::sent(11));
        assert_eq!(&backend.tx_log, b"hello-rust!");

        // Recv with empty queue returns STATUS_OK + 0 bytes and forwards timeout.
        let empty = dispatch_stream_request(
            &mut backend,
            Request::Recv {
                vmo_offset: 256,
                max_len: 64,
                timeout_ticks: 25,
            },
            Some(&mut vmo),
        );
        assert_eq!(empty, Reply::received(0));
        assert_eq!(backend.last_timeout, Some(25));

        // Recv drains buffered bytes into requested VMO offset.
        backend.rx_queue.extend(b"{\"ok\":true}\n".iter().copied());
        let got = dispatch_stream_request(
            &mut backend,
            Request::Recv {
                vmo_offset: 256,
                max_len: 64,
                timeout_ticks: 10,
            },
            Some(&mut vmo),
        );
        assert_eq!(got, Reply::received(12));
        assert_eq!(&vmo[256..268], b"{\"ok\":true}\n");

        // Disconnected backend propagates STATUS_NOT_CONNECTED.
        backend.info.connected = false;
        assert_eq!(
            dispatch_stream_request(
                &mut backend,
                Request::Send {
                    vmo_offset: 0,
                    len: 4
                },
                Some(&mut vmo)
            ),
            Reply::error(STATUS_NOT_CONNECTED)
        );
    }
}
