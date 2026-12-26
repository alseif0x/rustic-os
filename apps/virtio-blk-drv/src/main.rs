// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

mod driver;

use rustic_sdk::{
    abi::ipc as ipc_abi,
    ipc::{Endpoint, Message},
    process,
    vmo::{Vmo, VmoMapping},
};
use rustic_virtio_blk_drv::protocol::{Reply, Request, STATUS_INVALID, STATUS_NO_VMO};

rustic_sdk::entry!(run);

fn send_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: Reply,
) -> Result<(), rustic_sdk::Error> {
    let message = Message::new(correlation, &reply.encode())?;
    endpoint.send(&message)
}

fn run(ipc_handle: u64, vmo_handle: u64, _: u64) -> u64 {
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

    let Ok(mut blk) = driver::VirtioBlkDriver::open() else {
        if let Some((vmo, mapping)) = vmo_state.take() {
            let _ = mapping.unmap();
            let _ = vmo.close();
        }
        let _ = endpoint.close();
        return 3;
    };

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
                    Reply::geometry(blk.sectors(), false),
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
                    Some((_, mapping)) => match blk.read(sector, count, vmo_offset, mapping) {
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
                    Some((_, mapping)) => match blk.write(sector, count, vmo_offset, mapping) {
                        Ok(()) => Reply::ok(),
                        Err(status) => Reply::error(status),
                    },
                };
                if send_reply(&endpoint, correlation, reply).is_err() {
                    break;
                }
            }
            Request::Flush => {
                let reply = match blk.flush() {
                    Ok(()) => Reply::ok(),
                    Err(status) => Reply::error(status),
                };
                if send_reply(&endpoint, correlation, reply).is_err() {
                    break;
                }
            }
            Request::Discard { sector, count } => {
                let reply = match blk.discard(sector, count) {
                    Ok(trimmed) => Reply::ok_value(trimmed),
                    Err(status) => Reply::error(status),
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
            Request::CrashTest => driver::trigger_crash_ud2(),
            Request::Exit => {
                let _ = blk.shutdown();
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

    let _ = blk.shutdown();
    if let Some((vmo, mapping)) = vmo_state.take() {
        let _ = mapping.unmap();
        let _ = vmo.close();
    }
    let _ = endpoint.close();
    4
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    process::exit(127)
}
