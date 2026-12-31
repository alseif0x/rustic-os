// SPDX-License-Identifier: Apache-2.0
//! Ring-3 IPC event loop for `net-srv` driving non-blocking DHCP/SLAAC,
//! passive TCP listeners, and synchronous request dispatch without stalling.

#![cfg(all(target_arch = "x86_64", target_os = "none"))]

use rustic_sdk::{
    abi::ipc as ipc_abi,
    ipc::{Endpoint, Message},
    runtime as sdk_runtime,
    vmo::{Vmo, VmoMapping},
};

use crate::drivers::{
    CpuHwRng, GuestClock, GuestRngClient, NicTransport, VirtioNetClient, VirtioRngClient,
};
use crate::service::{NetService, POLL_STEP_TICKS};
use crate::wire::{Reply, Request, STATUS_BOUNDS, STATUS_INVALID};

const IDLE_WAIT_TICKS: u64 = 20;
const SEND_REPLY_TIMEOUT_TICKS: u64 = 200;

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

/// Ring-3 entry point for `net-srv`.
///
/// Bootstrap arguments:
/// - `net_drv_ep`: IPC endpoint connected to `virtio-net-drv` / NIC driver / `driver-vm-srv`
/// - `rng_drv_ep`: optional IPC endpoint connected to `virtio-rng-drv` (`0` uses CPU `RDSEED`/`RDRAND`)
/// - `client_ep`: IPC endpoint connected to `rbus-broker`
pub fn run(net_drv_ep: u64, rng_drv_ep: u64, client_ep: u64) -> u64 {
    if net_drv_ep == 0 || client_ep == 0 {
        if net_drv_ep != 0 {
            let _ = Endpoint::from_bootstrap(net_drv_ep).close();
        }
        if rng_drv_ep != 0 {
            let _ = Endpoint::from_bootstrap(rng_drv_ep).close();
        }
        if client_ep != 0 {
            let _ = Endpoint::from_bootstrap(client_ep).close();
        }
        return 1;
    }

    let client = Endpoint::from_bootstrap(client_ep);
    let Ok(net_client) = VirtioNetClient::connect(net_drv_ep) else {
        if rng_drv_ep != 0 {
            let _ = Endpoint::from_bootstrap(rng_drv_ep).close();
        }
        let _ = client.close();
        return 2;
    };
    let rng_client = if rng_drv_ep == 0 {
        GuestRngClient::CpuHw(CpuHwRng)
    } else {
        match VirtioRngClient::connect(rng_drv_ep) {
            Ok(virtio_rng) => GuestRngClient::Virtio(virtio_rng),
            Err(_) => {
                let mut nc = net_client;
                nc.shutdown();
                let _ = client.close();
                return 3;
            }
        }
    };

    let mut service = NetService::new(net_client, rng_client, GuestClock);
    // Defer initial RFC 2131 DHCPv4 / IPv6 SLAAC discovery until after `rbus-broker`
    // attaches its VMO, and run it 100% non-blockingly so IPC stays responsive.
    let mut initial_discovery_pending = true;
    let mut vmo_state: Option<AttachedVmo> = None;

    loop {
        service.poll_idle();

        let msg = match client.receive() {
            Ok(message) => message,
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                if initial_discovery_pending && vmo_state.is_some() {
                    initial_discovery_pending = false;
                    service.start_startup_dhcp();
                    continue;
                }
                let wait_ticks = if service.has_dhcp_activity() {
                    POLL_STEP_TICKS
                } else if service.has_passive_tcp_activity() {
                    crate::tcp_server::TCP_LISTEN_WAIT_TICKS
                } else {
                    IDLE_WAIT_TICKS
                };
                if sdk_runtime::wait_set(&[client.token()], wait_ticks).is_ok() {
                    if service.has_dhcp_activity() {
                        service.tick_dhcp();
                    }
                    if service.has_passive_tcp_activity() {
                        service.pump_tcp_background();
                    }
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
                    &client,
                    correlation,
                    Reply::error(STATUS_INVALID),
                )) {
                    break;
                }
                continue;
            }
        };

        match request {
            Request::AttachVmo { handle, bytes } => {
                let reply = attach_vmo(&mut vmo_state, handle, bytes);
                if is_fatal_send_err(send_reply(&client, correlation, reply)) {
                    break;
                }
            }
            Request::Exit => {
                if let Some(attached) = vmo_state.take() {
                    attached.detach();
                }
                service.shutdown();
                let _ = send_reply(&client, correlation, Reply::ok());
                let _ = client.close();
                return 0;
            }
            other => {
                let vmo_slice = vmo_state.as_mut().and_then(AttachedVmo::slice_mut);
                let reply = service.dispatch(other, vmo_slice);
                if is_fatal_send_err(send_reply(&client, correlation, reply)) {
                    break;
                }
            }
        }
    }

    if let Some(attached) = vmo_state.take() {
        attached.detach();
    }
    service.shutdown();
    let _ = client.close();
    0
}
