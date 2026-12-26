// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use rustic_ramdisk_drv::{
    Reply, Request, SECTOR_BYTES, STATUS_INVALID, STATUS_IO, STATUS_NO_VMO, validate_io_bounds,
};
use rustic_sdk::{
    abi::ipc as ipc_abi,
    block::{Device, Error as BlockError, Status as BlockStatus},
    ipc::{Endpoint, Message},
    process,
    vmo::{Vmo, VmoMapping},
};

rustic_sdk::entry!(run);

fn send_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: Reply,
) -> Result<(), rustic_sdk::Error> {
    let message = Message::new(correlation, &reply.encode())?;
    endpoint.send(&message)
}

fn finish_sector(dev: &Device, id: u64) -> Result<[u8; SECTOR_BYTES], u64> {
    loop {
        match dev.result() {
            Ok(done) if done.id == id => {
                if done.status == BlockStatus::Success {
                    return Ok(done.data);
                }
                return Err(STATUS_IO);
            }
            Ok(_) => return Err(STATUS_IO),
            Err(BlockError::WouldBlock) => {
                dev.wait(id).map_err(|_| STATUS_IO)?;
            }
            Err(_) => return Err(STATUS_IO),
        }
    }
}

fn read_sectors(
    dev: &Device,
    total_sectors: u64,
    sector: u64,
    count: u64,
    vmo_offset: u64,
    mapping: &mut VmoMapping,
) -> Result<(), u64> {
    let slice = mapping.as_mut_slice().ok_or(STATUS_IO)?;
    let (offset, _) = validate_io_bounds(total_sectors, sector, count, vmo_offset, slice.len())?;
    for idx in 0..count {
        let id = dev.read(sector + idx).map_err(|_| STATUS_IO)?;
        let data = finish_sector(dev, id)?;
        let pos = offset + (idx as usize) * SECTOR_BYTES;
        slice[pos..pos + SECTOR_BYTES].copy_from_slice(&data);
    }
    Ok(())
}

fn write_sectors(
    dev: &Device,
    total_sectors: u64,
    sector: u64,
    count: u64,
    vmo_offset: u64,
    mapping: &VmoMapping,
) -> Result<(), u64> {
    let slice = mapping.as_slice();
    let (offset, _) = validate_io_bounds(total_sectors, sector, count, vmo_offset, slice.len())?;
    let mut buf = [0u8; SECTOR_BYTES];
    for idx in 0..count {
        let pos = offset + (idx as usize) * SECTOR_BYTES;
        buf.copy_from_slice(&slice[pos..pos + SECTOR_BYTES]);
        let id = dev.write(sector + idx, &buf).map_err(|_| STATUS_IO)?;
        let _ = finish_sector(dev, id)?;
    }
    Ok(())
}

fn flush_disk(dev: &Device) -> Result<(), u64> {
    let id = dev.flush().map_err(|_| STATUS_IO)?;
    let _ = finish_sector(dev, id)?;
    Ok(())
}

fn run(ipc_handle: u64, block_token: u64, _: u64) -> u64 {
    if ipc_handle == 0 || block_token == 0 {
        if ipc_handle != 0 {
            let _ = Endpoint::from_bootstrap(ipc_handle).close();
        }
        if block_token != 0 {
            let _ = Device::from_bootstrap(block_token).close();
        }
        return 1;
    }

    let endpoint = Endpoint::from_bootstrap(ipc_handle);
    let dev = Device::from_bootstrap(block_token);
    let Ok(geom) = dev.geometry() else {
        let _ = dev.close();
        let _ = endpoint.close();
        return 2;
    };
    if geom.sectors == 0 {
        let _ = dev.close();
        let _ = endpoint.close();
        return 3;
    }

    let mut vmo_state: Option<(Vmo, VmoMapping)> = None;

    loop {
        let msg = match endpoint.receive() {
            Ok(message) => message,
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                if endpoint.wait().is_err() {
                    break;
                }
                continue;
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
                    Reply::geometry(geom.sectors, geom.read_only),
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
                    Some((_, mapping)) => {
                        match read_sectors(&dev, geom.sectors, sector, count, vmo_offset, mapping) {
                            Ok(()) => Reply::ok(),
                            Err(status) => Reply::error(status),
                        }
                    }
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
                        match write_sectors(&dev, geom.sectors, sector, count, vmo_offset, mapping)
                        {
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
                let reply = match flush_disk(&dev) {
                    Ok(()) => Reply::ok(),
                    Err(status) => Reply::error(status),
                };
                if send_reply(&endpoint, correlation, reply).is_err() {
                    break;
                }
            }
            Request::Discard { sector, count } => {
                let reply = match sector.checked_add(count) {
                    Some(end) if count > 0 && end <= geom.sectors => Reply::ok(),
                    _ => Reply::error(rustic_ramdisk_drv::STATUS_RANGE),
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
                if let Some((vmo, mapping)) = vmo_state.take() {
                    let _ = mapping.unmap();
                    let _ = vmo.close();
                }
                let _ = dev.close();
                let _ = send_reply(&endpoint, correlation, Reply::ok());
                let _ = endpoint.close();
                return 0;
            }
        }
    }

    if let Some((vmo, mapping)) = vmo_state.take() {
        let _ = mapping.unmap();
        let _ = vmo.close();
    }
    let _ = dev.close();
    let _ = endpoint.close();
    process::exit(0)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
