// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO entropy service dispatcher and Ring-3 event loop.
//!
//! Pure request dispatch lives in [`dispatch_rng_request`] for host unit testing;
//! the Ring-3 [`run`] loop binds [`crate::driver::VirtioRngDriver`] to one client
//! IPC channel and cleans up all VMO and PCIe capabilities on `OP_EXIT` or peer close.

use crate::protocol::{
    Reply, Request, RngInfo, STATUS_INVALID, STATUS_NO_VMO, validate_fill_range,
};

/// Minimal hardware entropy backend interface used by [`dispatch_rng_request`].
pub trait RngBackend {
    fn info(&mut self) -> RngInfo;
    fn fill(&mut self, out: &mut [u8]) -> Result<usize, u64>;
}

/// Dispatches `OP_INFO` and `OP_FILL` against `backend` and an optional attached VMO.
/// Session lifecycle ops (`OP_ATTACH_VMO` and `OP_EXIT`) are handled by the Ring-3 loop.
pub fn dispatch_rng_request(
    backend: &mut impl RngBackend,
    request: Request,
    vmo: Option<&mut [u8]>,
) -> Reply {
    match request {
        Request::Info => {
            let info = backend.info();
            Reply::info(info.max_bytes_per_call, info.total_bytes_served)
        }
        Request::Fill { vmo_offset, len } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let (start, count) = match validate_fill_range(vmo_offset, len, buf.len()) {
                Ok(range) => range,
                Err(status) => return Reply::error(status),
            };
            match backend.fill(&mut buf[start..start + count]) {
                Ok(filled) => Reply::filled(filled as u64),
                Err(status) => Reply::error(status),
            }
        }
        Request::AttachVmo { .. } | Request::Exit => Reply::error(STATUS_INVALID),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::driver::VirtioRngDriver;
    use crate::protocol::STATUS_BOUNDS;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };

    const IDLE_WAIT_TICKS: u64 = 50;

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
        driver: &'a mut VirtioRngDriver,
        wait_token: u64,
    }

    impl RngBackend for DriverSession<'_> {
        fn info(&mut self) -> RngInfo {
            self.driver.info()
        }

        fn fill(&mut self, out: &mut [u8]) -> Result<usize, u64> {
            self.driver.fill(out, Some(self.wait_token))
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

    /// Ring-3 entry point for `virtio-rng-drv`.
    ///
    /// Bootstrap arguments:
    /// - `client_channel`: IPC endpoint handle connected to the entropy consumer
    /// - `client_pid`: expected peer PID (`0` disables sender pinning)
    pub fn run(client_channel: u64, client_pid: u64, _: u64) -> u64 {
        if client_channel == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(client_channel);

        let Ok(mut driver) = VirtioRngDriver::open() else {
            let _ = endpoint.close();
            return 3;
        };

        let mut vmo_state: Option<AttachedVmo> = None;
        let wait_token = endpoint.token();

        loop {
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
                    let reply = dispatch_rng_request(&mut session, other, vmo_slice);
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
    use crate::protocol::{MAX_ENTROPY_BYTES, STATUS_BOUNDS, STATUS_IO, STATUS_OK};
    use alloc::vec;

    struct MockRng {
        served: u64,
        next_byte: u8,
        fail_with: Option<u64>,
    }

    impl MockRng {
        fn new() -> Self {
            Self {
                served: 0,
                next_byte: 0x37,
                fail_with: None,
            }
        }
    }

    impl RngBackend for MockRng {
        fn info(&mut self) -> RngInfo {
            RngInfo {
                max_bytes_per_call: MAX_ENTROPY_BYTES as u64,
                total_bytes_served: self.served,
            }
        }

        fn fill(&mut self, out: &mut [u8]) -> Result<usize, u64> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            for byte in out.iter_mut() {
                *byte = self.next_byte;
                self.next_byte = self.next_byte.wrapping_mul(5).wrapping_add(1);
            }
            self.served += out.len() as u64;
            Ok(out.len())
        }
    }

    #[test]
    fn dispatch_handles_info_fill_bounds_and_errors() {
        let mut backend = MockRng::new();
        let mut vmo = vec![0u8; 4096];

        let info0 = dispatch_rng_request(&mut backend, Request::Info, None);
        assert_eq!(info0.status, STATUS_OK);
        assert_eq!(info0.w1, MAX_ENTROPY_BYTES as u64);
        assert_eq!(info0.w2, 0);

        // Missing VMO rejected.
        assert_eq!(
            dispatch_rng_request(
                &mut backend,
                Request::Fill {
                    vmo_offset: 0,
                    len: 32
                },
                None,
            ),
            Reply::error(STATUS_NO_VMO)
        );

        // Zero-length, oversized, and out-of-range fills rejected.
        assert_eq!(
            dispatch_rng_request(
                &mut backend,
                Request::Fill {
                    vmo_offset: 0,
                    len: 0
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_BOUNDS)
        );
        assert_eq!(
            dispatch_rng_request(
                &mut backend,
                Request::Fill {
                    vmo_offset: 4080,
                    len: 32
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_BOUNDS)
        );

        // Valid entropy fill populates exact slice and increments total_bytes_served.
        let r = dispatch_rng_request(
            &mut backend,
            Request::Fill {
                vmo_offset: 128,
                len: 32,
            },
            Some(&mut vmo),
        );
        assert_eq!(r, Reply::filled(32));
        assert!(vmo[..128].iter().all(|&b| b == 0));
        assert!(vmo[128..160].iter().any(|&b| b != 0));
        assert!(vmo[160..].iter().all(|&b| b == 0));

        let info1 = dispatch_rng_request(&mut backend, Request::Info, Some(&mut vmo));
        assert_eq!(info1.status, STATUS_OK);
        assert_eq!(info1.w1, 4096);
        assert_eq!(info1.w2, 32);

        // Hardware I/O failure propagates cleanly.
        backend.fail_with = Some(STATUS_IO);
        assert_eq!(
            dispatch_rng_request(
                &mut backend,
                Request::Fill {
                    vmo_offset: 0,
                    len: 16
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_IO)
        );

        // Lifecycle opcodes rejected by pure dispatcher.
        assert_eq!(
            dispatch_rng_request(&mut backend, Request::Exit, Some(&mut vmo)),
            Reply::error(STATUS_INVALID)
        );
    }
}
