// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO Ethernet frame service dispatcher and Ring-3 event loop.
//!
//! Pure request dispatch lives in [`dispatch_net_request`] for host unit testing;
//! the Ring-3 [`run`] loop binds [`crate::driver::VirtioNetDriver`] to one client
//! IPC channel and cleans up all VMO and PCIe capabilities on `OP_EXIT` or peer close.

use crate::protocol::{
    NetInfo, Reply, Request, STATUS_INVALID, STATUS_NO_VMO, validate_recv_range,
    validate_send_range,
};

/// Minimal Ethernet NIC backend interface used by [`dispatch_net_request`].
pub trait NetBackend {
    fn info(&mut self) -> NetInfo;
    fn send_frame(&mut self, frame: &[u8]) -> Result<usize, u64>;
    fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64>;
}

/// Dispatches `OP_INFO`, `OP_SEND_FRAME`, and `OP_RECV_FRAME` against `backend` and
/// an optional attached shared VMO slice. Session lifecycle ops (`OP_ATTACH_VMO`
/// and `OP_EXIT`) are handled by the Ring-3 server loop.
pub fn dispatch_net_request(
    backend: &mut impl NetBackend,
    request: Request,
    vmo: Option<&mut [u8]>,
) -> Reply {
    match request {
        Request::Info => {
            let info = backend.info();
            Reply::info(info.mac, info.mtu)
        }
        Request::SendFrame { vmo_offset, len } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let (start, count) = match validate_send_range(vmo_offset, len, buf.len()) {
                Ok(range) => range,
                Err(status) => return Reply::error(status),
            };
            match backend.send_frame(&buf[start..start + count]) {
                Ok(sent) => Reply::sent(sent as u64),
                Err(status) => Reply::error(status),
            }
        }
        Request::RecvFrame {
            vmo_offset,
            max_len,
            timeout_ticks,
        } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let (start, count) = match validate_recv_range(vmo_offset, max_len, buf.len()) {
                Ok(range) => range,
                Err(status) => return Reply::error(status),
            };
            match backend.recv_frame(&mut buf[start..start + count], timeout_ticks) {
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
    use crate::driver::VirtioNetDriver;
    use crate::protocol::STATUS_BOUNDS;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };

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
        driver: &'a mut VirtioNetDriver,
        wait_token: u64,
    }

    impl NetBackend for DriverSession<'_> {
        fn info(&mut self) -> NetInfo {
            self.driver.info()
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<usize, u64> {
            self.driver.send_frame(frame, Some(self.wait_token))
        }

        fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64> {
            self.driver
                .recv_frame(out, timeout_ticks, Some(self.wait_token))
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
        let active_bytes = if vmo_bytes == 0 {
            mapping.len()
        } else {
            let Ok(requested) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(STATUS_BOUNDS);
            };
            if requested > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(STATUS_BOUNDS);
            }
            requested
        };
        if active_bytes == 0 {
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

    /// Ring-3 entry point for `virtio-net-drv`.
    ///
    /// Bootstrap arguments:
    /// - `client_channel`: IPC endpoint handle connected to the network stack client
    /// - `client_pid`: expected peer PID (`0` disables sender pinning)
    pub fn run(client_channel: u64, client_pid: u64, _: u64) -> u64 {
        if client_channel == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(client_channel);

        let Ok(mut driver) = VirtioNetDriver::open() else {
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
                    let reply = dispatch_net_request(&mut session, other, vmo_slice);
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
    use crate::protocol::{ETH_MTU, STATUS_BOUNDS, STATUS_IO, STATUS_OK, unpack_mac};
    use alloc::{collections::VecDeque, vec, vec::Vec};

    struct MockNic {
        info: NetInfo,
        tx_frames: Vec<Vec<u8>>,
        rx_frames: VecDeque<Vec<u8>>,
        last_timeout: Option<u64>,
        fail_send: Option<u64>,
    }

    impl MockNic {
        fn new() -> Self {
            Self {
                info: NetInfo {
                    mac: [0x52, 0x54, 0x00, 0xde, 0xad, 0x01],
                    mtu: ETH_MTU,
                },
                tx_frames: Vec::new(),
                rx_frames: VecDeque::new(),
                last_timeout: None,
                fail_send: None,
            }
        }
    }

    impl NetBackend for MockNic {
        fn info(&mut self) -> NetInfo {
            self.info
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<usize, u64> {
            if let Some(err) = self.fail_send {
                return Err(err);
            }
            self.tx_frames.push(frame.to_vec());
            Ok(frame.len())
        }

        fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64> {
            self.last_timeout = Some(timeout_ticks);
            let Some(front) = self.rx_frames.front() else {
                return Ok(0);
            };
            if front.len() > out.len() {
                return Err(STATUS_BOUNDS);
            }
            let frame = self.rx_frames.pop_front().unwrap();
            out[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }
    }

    #[test]
    fn dispatch_handles_info_send_recv_timeout_and_bounds() {
        let mut nic = MockNic::new();
        let mut vmo = vec![0u8; 4096];

        let info = dispatch_net_request(&mut nic, Request::Info, None);
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(unpack_mac(info.w1), [0x52, 0x54, 0x00, 0xde, 0xad, 0x01]);
        assert_eq!(info.w2, 1500);

        // Missing VMO rejected.
        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::SendFrame {
                    vmo_offset: 0,
                    len: 60
                },
                None,
            ),
            Reply::error(STATUS_NO_VMO)
        );
        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::RecvFrame {
                    vmo_offset: 0,
                    max_len: 1514,
                    timeout_ticks: 10
                },
                None,
            ),
            Reply::error(STATUS_NO_VMO)
        );

        // Too-short (< 14B) and oversized (> 1514B) Ethernet frames rejected.
        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::SendFrame {
                    vmo_offset: 0,
                    len: 13
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_BOUNDS)
        );
        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::SendFrame {
                    vmo_offset: 0,
                    len: 1515
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_BOUNDS)
        );

        // Valid Ethernet frame transmit copies exact VMO slice.
        let sample_frame = vec![0xaa; 60];
        vmo[128..188].copy_from_slice(&sample_frame);
        let sent = dispatch_net_request(
            &mut nic,
            Request::SendFrame {
                vmo_offset: 128,
                len: 60,
            },
            Some(&mut vmo),
        );
        assert_eq!(sent, Reply::sent(60));
        assert_eq!(nic.tx_frames.len(), 1);
        assert_eq!(nic.tx_frames[0], sample_frame);

        // Empty RX queue returns STATUS_OK + 0 on timeout.
        let empty = dispatch_net_request(
            &mut nic,
            Request::RecvFrame {
                vmo_offset: 2048,
                max_len: 1514,
                timeout_ticks: 25,
            },
            Some(&mut vmo),
        );
        assert_eq!(empty, Reply::received(0));
        assert_eq!(nic.last_timeout, Some(25));

        // Incoming Ethernet frame is copied to requested VMO offset; undersized buffer preserves frame.
        let rx_frame = vec![0x55; 64];
        nic.rx_frames.push_back(rx_frame.clone());
        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::RecvFrame {
                    vmo_offset: 2048,
                    max_len: 32,
                    timeout_ticks: 5,
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_BOUNDS)
        );
        let got = dispatch_net_request(
            &mut nic,
            Request::RecvFrame {
                vmo_offset: 2048,
                max_len: 1514,
                timeout_ticks: 5,
            },
            Some(&mut vmo),
        );
        assert_eq!(got, Reply::received(64));
        assert_eq!(&vmo[2048..2048 + 64], rx_frame.as_slice());

        // Hardware TX error propagates cleanly.
        nic.fail_send = Some(STATUS_IO);
        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::SendFrame {
                    vmo_offset: 128,
                    len: 60
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_IO)
        );
    }
}
