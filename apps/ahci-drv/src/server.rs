// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO block service dispatcher and Ring-3 event loop for `ahci-drv`.

use crate::protocol::{Reply, Request, STATUS_INVALID, STATUS_NO_VMO, validate_io_bounds};

/// Minimal block storage backend interface used by [`dispatch_ahci_request`].
pub trait AhciBackend {
    fn sectors(&self) -> u64;
    fn read(&mut self, sector: u64, count: u64, dst: &mut [u8]) -> Result<(), u64>;
    fn write(&mut self, sector: u64, count: u64, src: &[u8]) -> Result<(), u64>;
    fn flush(&mut self) -> Result<(), u64>;
}

pub fn dispatch_ahci_request(
    backend: &mut impl AhciBackend,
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
        Request::Discard { sector, count } => match sector.checked_add(count) {
            Some(end) if count > 0 && end <= backend.sectors() => {
                Reply::error(crate::protocol::STATUS_UNSUPPORTED)
            }
            _ => Reply::error(crate::protocol::STATUS_RANGE),
        },
        Request::AttachVmo { .. } | Request::Exit => Reply::error(STATUS_INVALID),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::driver::AhciDriver;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };

    const IDLE_WAIT_TICKS: u64 = 50;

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

        let Ok(mut ahci) = AhciDriver::open() else {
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
                    if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                        break;
                    }
                    continue;
                }
            };

            match request {
                Request::Geometry => {
                    if send_reply(
                        &endpoint,
                        correlation,
                        Reply::geometry(ahci.sectors(), false),
                    )
                    .is_err()
                    {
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
                        Some((_, mapping)) => match ahci.read(sector, count, vmo_offset, mapping) {
                            Ok(()) => Reply::ok(),
                            Err(status) => Reply::error(status),
                        },
                    };
                    if send_reply(&endpoint, correlation, reply).is_err() {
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
                            match ahci.write(sector, count, vmo_offset, mapping) {
                                Ok(()) => Reply::ok(),
                                Err(status) => Reply::error(status),
                            }
                        }
                    };
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Flush => {
                    let reply = match ahci.flush() {
                        Ok(()) => Reply::ok(),
                        Err(status) => Reply::error(status),
                    };
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Discard { sector, count } => {
                    let reply = match sector.checked_add(count) {
                        Some(end) if count > 0 && end <= ahci.sectors() => {
                            Reply::error(crate::protocol::STATUS_UNSUPPORTED)
                        }
                        _ => Reply::error(crate::protocol::STATUS_RANGE),
                    };
                    if send_reply(&endpoint, correlation, reply).is_err() {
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
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Exit => {
                    let _ = ahci.shutdown();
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

        let _ = ahci.shutdown();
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
    use crate::protocol::{SECTOR_BYTES, STATUS_OK, STATUS_RANGE};
    use alloc::{vec, vec::Vec};

    struct MockAhci {
        data: Vec<u8>,
        flushes: usize,
    }

    impl AhciBackend for MockAhci {
        fn sectors(&self) -> u64 {
            (self.data.len() / SECTOR_BYTES) as u64
        }
        fn read(&mut self, sector: u64, count: u64, dst: &mut [u8]) -> Result<(), u64> {
            let s = (sector as usize) * SECTOR_BYTES;
            let n = (count as usize) * SECTOR_BYTES;
            dst.copy_from_slice(&self.data[s..s + n]);
            Ok(())
        }
        fn write(&mut self, sector: u64, count: u64, src: &[u8]) -> Result<(), u64> {
            let s = (sector as usize) * SECTOR_BYTES;
            let n = (count as usize) * SECTOR_BYTES;
            self.data[s..s + n].copy_from_slice(src);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), u64> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn dispatches_ahci_block_requests() {
        let mut dev = MockAhci {
            data: vec![0u8; 64 * SECTOR_BYTES],
            flushes: 0,
        };
        let mut vmo = vec![0x5au8; 8192];
        assert_eq!(
            dispatch_ahci_request(&mut dev, Request::Geometry, None).w1,
            64
        );
        assert_eq!(
            dispatch_ahci_request(
                &mut dev,
                Request::Write {
                    sector: 4,
                    count: 8,
                    vmo_offset: 0
                },
                Some(&mut vmo)
            ),
            Reply::ok()
        );
        assert_eq!(
            dispatch_ahci_request(&mut dev, Request::Flush, Some(&mut vmo)).status,
            STATUS_OK
        );
        assert_eq!(dev.flushes, 1);
        vmo[4096..8192].fill(0);
        assert_eq!(
            dispatch_ahci_request(
                &mut dev,
                Request::Read {
                    sector: 4,
                    count: 8,
                    vmo_offset: 4096
                },
                Some(&mut vmo)
            ),
            Reply::ok()
        );
        assert_eq!(&vmo[..4096], &vmo[4096..8192]);
        assert_eq!(
            dispatch_ahci_request(
                &mut dev,
                Request::Read {
                    sector: 64,
                    count: 1,
                    vmo_offset: 0
                },
                Some(&mut vmo)
            ),
            Reply::error(STATUS_RANGE)
        );
    }
}
