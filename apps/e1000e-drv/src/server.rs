// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO Ethernet frame dispatcher and Ring-3 event loop for `e1000e-drv`.

use crate::protocol::{
    NetInfo, Reply, Request, STATUS_INVALID, STATUS_NO_VMO, validate_recv_range,
    validate_send_range,
};

pub trait NetBackend {
    fn info(&mut self) -> NetInfo;
    fn send_frame(&mut self, frame: &[u8]) -> Result<usize, u64>;
    fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64>;
}

pub fn dispatch_net_request(
    backend: &mut impl NetBackend,
    request: Request,
    vmo: Option<&mut [u8]>,
) -> Reply {
    match request {
        Request::Info => {
            let info = backend.info();
            Reply::info_with_family(info.mac, info.mtu, info.family_code)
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
    use crate::driver::E1000eDriver;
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
        driver: &'a mut E1000eDriver,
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

    pub fn run(client_channel: u64, client_pid: u64, _: u64) -> u64 {
        if client_channel == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(client_channel);

        let Ok(mut driver) = E1000eDriver::open() else {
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
    use crate::protocol::{ETH_MTU, STATUS_OK, unpack_mac};
    use alloc::{collections::VecDeque, vec, vec::Vec};

    struct MockE1000e {
        tx: Vec<Vec<u8>>,
        rx: VecDeque<Vec<u8>>,
    }

    impl NetBackend for MockE1000e {
        fn info(&mut self) -> NetInfo {
            NetInfo {
                mac: [0x52, 0x54, 0x00, 0x11, 0x22, 0x33],
                mtu: ETH_MTU,
                family_code: crate::protocol::INTEL_FAMILY_I225,
            }
        }
        fn send_frame(&mut self, frame: &[u8]) -> Result<usize, u64> {
            self.tx.push(frame.to_vec());
            Ok(frame.len())
        }
        fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
            let Some(frame) = self.rx.pop_front() else {
                return Ok(0);
            };
            out[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }
    }

    #[test]
    fn dispatches_e1000e_info_send_and_recv() {
        let mut nic = MockE1000e {
            tx: Vec::new(),
            rx: VecDeque::new(),
        };
        let mut vmo = vec![0xab; 4096];
        let info = dispatch_net_request(&mut nic, Request::Info, None);
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(unpack_mac(info.w1), [0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);

        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::SendFrame {
                    vmo_offset: 0,
                    len: 64
                },
                Some(&mut vmo)
            ),
            Reply::sent(64)
        );
        assert_eq!(nic.tx.len(), 1);

        nic.rx.push_back(vec![0xcd; 60]);
        assert_eq!(
            dispatch_net_request(
                &mut nic,
                Request::RecvFrame {
                    vmo_offset: 512,
                    max_len: 1514,
                    timeout_ticks: 10
                },
                Some(&mut vmo)
            ),
            Reply::received(60)
        );
        assert_eq!(&vmo[512..572], &[0xcd; 60]);
    }
}
