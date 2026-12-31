// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO block service dispatcher and Ring-3 event loop for `nvme-drv`.
//!
//! Pure request dispatch lives in [`dispatch_nvme_request`] for host unit
//! testing; the Ring-3 [`run`] loop binds [`crate::driver::NvmeDriver`] to one
//! client IPC channel and cleans up all VMO and PCIe capabilities on `OP_EXIT`
//! or peer close.

use crate::protocol::{
    Reply, Request, STATUS_INVALID, STATUS_NO_VMO, validate_discard_bounds, validate_io_bounds,
};

/// Minimal block storage backend interface used by [`dispatch_nvme_request`].
pub trait NvmeBackend {
    fn sectors(&self) -> u64;
    fn read(&mut self, sector: u64, count: u64, dst: &mut [u8]) -> Result<(), u64>;
    fn write(&mut self, sector: u64, count: u64, src: &[u8]) -> Result<(), u64>;
    fn flush(&mut self) -> Result<(), u64>;
    fn discard(&mut self, _sector: u64, _count: u64) -> Result<u64, u64> {
        Ok(0)
    }
}

/// Dispatches `OP_GEOMETRY`, `OP_READ`, `OP_WRITE`, and `OP_FLUSH` against
/// `backend` and an optional attached shared VMO slice. Lifecycle ops
/// (`OP_ATTACH_VMO` and `OP_EXIT`) are handled by the Ring-3 server loop.
pub fn dispatch_nvme_request(
    backend: &mut impl NvmeBackend,
    request: Request,
    vmo: Option<&mut [u8]>,
) -> Reply {
    match request {
        Request::Geometry => Reply::geometry(backend.sectors(), false),
        Request::Read {
            sector,
            count,
            vmo_offset,
        } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let (offset, len) =
                match validate_io_bounds(backend.sectors(), sector, count, vmo_offset, buf.len()) {
                    Ok(bounds) => bounds,
                    Err(status) => return Reply::error(status),
                };
            match backend.read(sector, count, &mut buf[offset..offset + len]) {
                Ok(()) => Reply::ok(),
                Err(status) => Reply::error(status),
            }
        }
        Request::Write {
            sector,
            count,
            vmo_offset,
        } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let (offset, len) =
                match validate_io_bounds(backend.sectors(), sector, count, vmo_offset, buf.len()) {
                    Ok(bounds) => bounds,
                    Err(status) => return Reply::error(status),
                };
            match backend.write(sector, count, &buf[offset..offset + len]) {
                Ok(()) => Reply::ok(),
                Err(status) => Reply::error(status),
            }
        }
        Request::Flush => match backend.flush() {
            Ok(()) => Reply::ok(),
            Err(status) => Reply::error(status),
        },
        Request::Discard { sector, count } => {
            if let Err(status) = validate_discard_bounds(backend.sectors(), sector, count) {
                return Reply::error(status);
            }
            match backend.discard(sector, count) {
                Ok(trimmed) => Reply::ok_value(trimmed),
                Err(status) => Reply::error(status),
            }
        }
        Request::AttachVmo { .. } | Request::Exit => Reply::error(STATUS_INVALID),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::driver::NvmeDriver;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };

    const IDLE_WAIT_TICKS: u64 = 50;
    const SEND_REPLY_TIMEOUT_TICKS: u64 = 200;

    fn send_reply(
        endpoint: &Endpoint,
        correlation: u64,
        reply: Reply,
    ) -> Result<(), rustic_sdk::Error> {
        let message = Message::new(correlation, &reply.encode())?;
        let deadline = sdk_runtime::clock().saturating_add(SEND_REPLY_TIMEOUT_TICKS);
        loop {
            match endpoint.send(&message) {
                Ok(()) => return Ok(()),
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    let now = sdk_runtime::clock();
                    if now >= deadline {
                        return Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock));
                    }
                    sdk_runtime::wait_set(&[endpoint.token()], 2)
                        .map_err(|_| rustic_sdk::Error::Ipc(ipc_abi::Error::Closed))?;
                    if sdk_runtime::clock() == now {
                        core::hint::spin_loop();
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn is_fatal_send_err(res: Result<(), rustic_sdk::Error>) -> bool {
        matches!(res, Err(err) if !matches!(err, rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)))
    }

    /// Ring-3 entry point for `nvme-drv`.
    ///
    /// Bootstrap arguments (matching `virtio-blk-drv`):
    /// - `ipc_handle`: client IPC endpoint handle
    /// - `vmo_handle`: optional pre-shared VMO handle (`0` means attach later via `OP_ATTACH_VMO`)
    pub fn run(ipc_handle: u64, vmo_handle: u64, _: u64) -> u64 {
        if ipc_handle == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(ipc_handle);
        let mut vmo_state: Option<(Vmo, VmoMapping)> = if vmo_handle != 0 {
            let vmo = Vmo::from_handle(vmo_handle);
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return 2;
            };
            Some((vmo, mapping))
        } else {
            None
        };

        let Ok(mut nvme) = NvmeDriver::open() else {
            if let Some((vmo, mapping)) = vmo_state.take() {
                let _ = mapping.unmap();
                let _ = vmo.close();
            }
            let _ = endpoint.close();
            return 3;
        };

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
            let request = match Request::decode(msg.payload()) {
                Ok(req) => req,
                Err(_) => {
                    if is_fatal_send_err(send_reply(
                        &endpoint,
                        correlation,
                        Reply::error(STATUS_INVALID),
                    )) {
                        break;
                    }
                    continue;
                }
            };

            match request {
                Request::Geometry => {
                    if is_fatal_send_err(send_reply(
                        &endpoint,
                        correlation,
                        Reply::geometry(nvme.sectors(), false),
                    )) {
                        break;
                    }
                }
                Request::Read {
                    sector,
                    count,
                    vmo_offset,
                } => {
                    let reply = match vmo_state.as_mut() {
                        None => Reply::error(STATUS_NO_VMO),
                        Some((_, mapping)) => {
                            match nvme.read(sector, count, vmo_offset, mapping, Some(wait_token)) {
                                Ok(()) => Reply::ok(),
                                Err(status) => Reply::error(status),
                            }
                        }
                    };
                    if is_fatal_send_err(send_reply(&endpoint, correlation, reply)) {
                        break;
                    }
                }
                Request::Write {
                    sector,
                    count,
                    vmo_offset,
                } => {
                    let reply = match vmo_state.as_ref() {
                        None => Reply::error(STATUS_NO_VMO),
                        Some((_, mapping)) => {
                            match nvme.write(sector, count, vmo_offset, mapping, Some(wait_token)) {
                                Ok(()) => Reply::ok(),
                                Err(status) => Reply::error(status),
                            }
                        }
                    };
                    if is_fatal_send_err(send_reply(&endpoint, correlation, reply)) {
                        break;
                    }
                }
                Request::Flush => {
                    let reply = match nvme.flush(Some(wait_token)) {
                        Ok(()) => Reply::ok(),
                        Err(status) => Reply::error(status),
                    };
                    if is_fatal_send_err(send_reply(&endpoint, correlation, reply)) {
                        break;
                    }
                }
                Request::Discard { sector, count } => {
                    let reply = match nvme.discard(sector, count, Some(wait_token)) {
                        Ok(trimmed) => Reply::ok_value(trimmed),
                        Err(status) => Reply::error(status),
                    };
                    if is_fatal_send_err(send_reply(&endpoint, correlation, reply)) {
                        break;
                    }
                }
                Request::AttachVmo { handle } => {
                    if let Some((old_vmo, old_map)) = vmo_state.take() {
                        let _ = old_map.unmap();
                        let _ = old_vmo.close();
                    }
                    let new_vmo = Vmo::from_handle(handle);
                    let reply = match new_vmo.map(true) {
                        Ok(mapping) => {
                            vmo_state = Some((new_vmo, mapping));
                            Reply::ok()
                        }
                        Err(_) => {
                            let _ = new_vmo.close();
                            Reply::error(STATUS_INVALID)
                        }
                    };
                    if is_fatal_send_err(send_reply(&endpoint, correlation, reply)) {
                        break;
                    }
                }
                Request::Exit => {
                    let _ = nvme.shutdown();
                    if let Some((vmo, mapping)) = vmo_state.take() {
                        let _ = mapping.unmap();
                        let _ = vmo.close();
                    }
                    let _ = send_reply(&endpoint, correlation, Reply::ok());
                    let _ = endpoint.close();
                    return 0;
                }
            }
        }

        let _ = nvme.shutdown();
        if let Some((vmo, mapping)) = vmo_state.take() {
            let _ = mapping.unmap();
            let _ = vmo.close();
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
    use crate::protocol::{MAX_SECTORS_PER_IO, SECTOR_BYTES, STATUS_IO, STATUS_OK, STATUS_RANGE};
    use alloc::{vec, vec::Vec};

    struct MockNvme {
        storage: Vec<u8>,
        flushes: usize,
        discarded_sectors: u64,
        fail_io: bool,
    }

    impl MockNvme {
        fn new(sectors: usize) -> Self {
            Self {
                storage: vec![0u8; sectors * SECTOR_BYTES],
                flushes: 0,
                discarded_sectors: 0,
                fail_io: false,
            }
        }
    }

    impl NvmeBackend for MockNvme {
        fn sectors(&self) -> u64 {
            (self.storage.len() / SECTOR_BYTES) as u64
        }

        fn read(&mut self, sector: u64, count: u64, dst: &mut [u8]) -> Result<(), u64> {
            if self.fail_io {
                return Err(STATUS_IO);
            }
            let start = (sector as usize) * SECTOR_BYTES;
            let len = (count as usize) * SECTOR_BYTES;
            dst.copy_from_slice(&self.storage[start..start + len]);
            Ok(())
        }

        fn write(&mut self, sector: u64, count: u64, src: &[u8]) -> Result<(), u64> {
            if self.fail_io {
                return Err(STATUS_IO);
            }
            let start = (sector as usize) * SECTOR_BYTES;
            let len = (count as usize) * SECTOR_BYTES;
            self.storage[start..start + len].copy_from_slice(src);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), u64> {
            if self.fail_io {
                return Err(STATUS_IO);
            }
            self.flushes += 1;
            Ok(())
        }

        fn discard(&mut self, sector: u64, count: u64) -> Result<u64, u64> {
            if self.fail_io {
                return Err(STATUS_IO);
            }
            let start = (sector as usize) * SECTOR_BYTES;
            let len = (count as usize) * SECTOR_BYTES;
            self.storage[start..start + len].fill(0);
            self.discarded_sectors += count;
            Ok(count)
        }
    }

    #[test]
    fn dispatches_geometry_multi_sector_rw_flush_and_rejects_bad_bounds() {
        let mut dev = MockNvme::new(64);
        let mut vmo = vec![0u8; 8192];

        let geom = dispatch_nvme_request(&mut dev, Request::Geometry, None);
        assert_eq!(geom.status, STATUS_OK);
        assert_eq!(geom.w1, 64);
        assert_eq!(geom.w2, 0);
        assert_eq!(geom.w3, MAX_SECTORS_PER_IO);
        assert_eq!(geom.w4, SECTOR_BYTES as u64);

        // Missing VMO rejected.
        assert_eq!(
            dispatch_nvme_request(
                &mut dev,
                Request::Read {
                    sector: 0,
                    count: 1,
                    vmo_offset: 0
                },
                None
            ),
            Reply::error(STATUS_NO_VMO)
        );

        // Multi-sector write (8 sectors = 4 KiB) + flush + readback.
        for (i, b) in vmo[..4096].iter_mut().enumerate() {
            *b = ((i * 19 + 3) % 251) as u8;
        }
        assert_eq!(
            dispatch_nvme_request(
                &mut dev,
                Request::Write {
                    sector: 8,
                    count: 8,
                    vmo_offset: 0
                },
                Some(&mut vmo)
            ),
            Reply::ok()
        );
        assert_eq!(
            dispatch_nvme_request(&mut dev, Request::Flush, Some(&mut vmo)),
            Reply::ok()
        );
        assert_eq!(dev.flushes, 1);

        assert_eq!(
            dispatch_nvme_request(
                &mut dev,
                Request::Read {
                    sector: 8,
                    count: 8,
                    vmo_offset: 4096
                },
                Some(&mut vmo)
            ),
            Reply::ok()
        );
        assert_eq!(&vmo[..4096], &vmo[4096..8192]);

        // Out-of-bounds sector and VMO offset rejected.
        assert_eq!(
            dispatch_nvme_request(
                &mut dev,
                Request::Read {
                    sector: 60,
                    count: 8,
                    vmo_offset: 0
                },
                Some(&mut vmo)
            ),
            Reply::error(STATUS_RANGE)
        );
        assert_eq!(
            dispatch_nvme_request(
                &mut dev,
                Request::Write {
                    sector: 0,
                    count: 8,
                    vmo_offset: 4097
                },
                Some(&mut vmo)
            ),
            Reply::error(STATUS_RANGE)
        );

        // Discard (TRIM) succeeds within bounds and rejects out-of-bounds ranges.
        assert_eq!(
            dispatch_nvme_request(
                &mut dev,
                Request::Discard {
                    sector: 8,
                    count: 8
                },
                None
            ),
            Reply::ok_value(8)
        );
        assert_eq!(dev.discarded_sectors, 8);
        assert_eq!(
            dispatch_nvme_request(
                &mut dev,
                Request::Discard {
                    sector: 60,
                    count: 8
                },
                None
            ),
            Reply::error(STATUS_RANGE)
        );

        // Hardware I/O failure propagates cleanly.
        dev.fail_io = true;
        assert_eq!(
            dispatch_nvme_request(&mut dev, Request::Flush, Some(&mut vmo)),
            Reply::error(STATUS_IO)
        );
    }
}
