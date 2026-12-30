// SPDX-License-Identifier: Apache-2.0
//! Ring-3 `DRV_RPC_OP_*` live control-plane RPC server (`M97`).
//!
//! Connects `rbus-broker`'s `DriverVmClient` directly to the live Driver-Domain VM
//! for real-time Wi-Fi scan/connect/disconnect, Bluetooth scan/pair/disconnect,
//! live status telemetry, and graceful FLR VM restart. Passphrases are never logged
//! or retained beyond encoding into the transient guest `DD-CTRL` frame.

use alloc::string::String;

use crate::{
    dataplane::DriverControlMsg,
    dd_ctrl::DdCtrlMsg,
    guest_mem::GuestMem,
    protocol::{normalize_ap_lines_for_rbus, normalize_bt_lines_for_rbus},
    runtime::DriverDomainRuntime,
};

/// Locked `DRV_RPC_OP_*` wire opcodes (matching `apps/rbus-broker/src/driver_vm_client.rs`).
pub const DRV_RPC_OP_ATTACH_VMO: u64 = 1;
pub const DRV_RPC_OP_WIFI_SCAN: u64 = 2;
pub const DRV_RPC_OP_WIFI_CONNECT: u64 = 3;
pub const DRV_RPC_OP_WIFI_DISCONNECT: u64 = 4;
pub const DRV_RPC_OP_BT_SCAN: u64 = 5;
pub const DRV_RPC_OP_BT_PAIR: u64 = 6;
pub const DRV_RPC_OP_BT_DISCONNECT: u64 = 7;
pub const DRV_RPC_OP_RESTART_DOMAIN: u64 = 8;
pub const DRV_RPC_OP_STATUS: u64 = 9;
pub const DRV_RPC_OP_EXIT: u64 = 10;

/// Locked `DRV_RPC_STATUS_*` wire status codes returned in `reply[0]`.
pub const DRV_RPC_STATUS_OK: u64 = 0;
pub const DRV_RPC_STATUS_INVALID: u64 = 1;
pub const DRV_RPC_STATUS_NO_VMO: u64 = 2;
pub const DRV_RPC_STATUS_BOUNDS: u64 = 3;
pub const DRV_RPC_STATUS_BUSY: u64 = 4;
pub const DRV_RPC_STATUS_IO: u64 = 5;
pub const DRV_RPC_STATUS_UNSUPPORTED: u64 = 6;

/// Flag bits packed into `reply[1]` for [`DRV_RPC_OP_STATUS`].
pub const DRV_RPC_FLAG_VM_RUNNING: u64 = 1 << 0;
pub const DRV_RPC_FLAG_DD_AGENT_READY: u64 = 1 << 1;
pub const DRV_RPC_FLAG_PASSTHROUGH_BOUND: u64 = 1 << 2;
pub const DRV_RPC_FLAG_FLR_SUPPORTED: u64 = 1 << 3;

const HOST_BRIDGE_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x00, 0x01];
const MAX_SSID_LEN: usize = 32;
const MAX_PASSPHRASE_LEN: usize = 63;
const MAX_BT_ADDR_LEN: usize = 64;

/// Host-side VM capability flags surfaced in [`DRV_RPC_OP_STATUS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RpcRuntimeFlags {
    pub passthrough_bound: bool,
    pub flr_supported: bool,
}

/// Outcome of dispatching one decoded `[u64; 8]` `DRV_RPC_OP_*` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcDispatchOutcome {
    /// Reply immediately with the encoded 8-word payload.
    Reply([u64; 8]),
    /// Detach the active RPC VMO and reply immediately (keeping the VM alive).
    DetachAndReply([u64; 8]),
    /// Caller must perform graceful VM teardown + PCIe FLR + VFS reload and reply
    /// `[0, restart_count, flr_done_u64, 0, 0, 0, 0, 0]`.
    RestartDomain,
}

const fn status_reply(status: u64) -> [u64; 8] {
    [status, 0, 0, 0, 0, 0, 0, 0]
}

fn validate_out_range(out_off: u64, out_cap: u64, vmo_len: usize) -> Result<(usize, usize), u64> {
    let start = usize::try_from(out_off).map_err(|_| DRV_RPC_STATUS_BOUNDS)?;
    let cap = usize::try_from(out_cap).map_err(|_| DRV_RPC_STATUS_BOUNDS)?;
    let end = start.checked_add(cap).ok_or(DRV_RPC_STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(DRV_RPC_STATUS_BOUNDS);
    }
    Ok((start, cap))
}

fn read_utf8_field(
    vmo: &[u8],
    off: u64,
    len: u64,
    min_len: usize,
    max_len: usize,
) -> Result<&str, u64> {
    let start = usize::try_from(off).map_err(|_| DRV_RPC_STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| DRV_RPC_STATUS_BOUNDS)?;
    let end = start.checked_add(count).ok_or(DRV_RPC_STATUS_BOUNDS)?;
    if end > vmo.len() {
        return Err(DRV_RPC_STATUS_BOUNDS);
    }
    if count < min_len || count > max_len {
        return Err(DRV_RPC_STATUS_INVALID);
    }
    let text = core::str::from_utf8(&vmo[start..end]).map_err(|_| DRV_RPC_STATUS_INVALID)?;
    if text.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(DRV_RPC_STATUS_INVALID);
    }
    Ok(text)
}

/// Writes UTF-8 newline-delimited rows into `vmo[out_off..out_off+out_cap]`, truncating
/// cleanly at the last complete row (or UTF-8 char boundary if a single row exceeds `out_cap`).
pub fn write_rows_to_vmo(
    rows: &str,
    vmo: &mut [u8],
    out_off: u64,
    out_cap: u64,
) -> Result<usize, u64> {
    let (start, cap) = validate_out_range(out_off, out_cap, vmo.len())?;
    let bytes = rows.as_bytes();
    let written = if bytes.len() <= cap {
        bytes.len()
    } else {
        let mut cut = cap;
        while cut > 0 && !rows.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(nl) = rows[..cut].rfind('\n') {
            nl
        } else {
            cut
        }
    };
    vmo[start..start + written].copy_from_slice(&bytes[..written]);
    Ok(written)
}

/// Enqueues `DD-CTRL` `NetScanReq` (and legacy `0x88B5` `WifiScanReq` only before `DD-CTRL`
/// ready so the Linux agent never runs duplicate concurrent `iw scan` invocations).
pub fn trigger_wifi_scan(rt: &mut DriverDomainRuntime, mem: &mut dyn GuestMem) {
    rt.send_dd_ctrl(&DdCtrlMsg::NetScanReq);
    if !rt.dd_agent_ready {
        rt.bridge.enqueue_ctrl(
            rt.bus.net.mac,
            HOST_BRIDGE_MAC,
            &DriverControlMsg::WifiScanReq,
        );
    }
    rt.pump_dataplane(mem);
}

/// Enqueues both `DD-CTRL` `BtScanReq` and `0x88B5` `BtScanReq` and flushes to guest RAM.
pub fn trigger_bt_scan(rt: &mut DriverDomainRuntime, mem: &mut dyn GuestMem) {
    rt.send_dd_ctrl(&DdCtrlMsg::BtScanReq);
    rt.bridge.enqueue_ctrl(
        rt.bus.net.mac,
        HOST_BRIDGE_MAC,
        &DriverControlMsg::BtScanReq,
    );
    rt.pump_dataplane(mem);
}

/// Formats and writes normalized `|`-delimited Wi-Fi AP scan rows into `vmo`.
pub fn encode_wifi_scan_reply(
    rt: &DriverDomainRuntime,
    vmo: &mut [u8],
    out_off: u64,
    out_cap: u64,
) -> [u64; 8] {
    let normalized = normalize_ap_lines_for_rbus(&rt.report.networks_encoded);
    match write_rows_to_vmo(&normalized, vmo, out_off, out_cap) {
        Ok(written) => [DRV_RPC_STATUS_OK, written as u64, 0, 0, 0, 0, 0, 0],
        Err(status) => status_reply(status),
    }
}

/// Formats and writes normalized `|`-delimited Bluetooth device rows into `vmo`.
pub fn encode_bt_scan_reply(
    rt: &DriverDomainRuntime,
    vmo: &mut [u8],
    out_off: u64,
    out_cap: u64,
) -> [u64; 8] {
    let normalized = normalize_bt_lines_for_rbus(&rt.report.bt_devices_encoded);
    match write_rows_to_vmo(&normalized, vmo, out_off, out_cap) {
        Ok(written) => [DRV_RPC_STATUS_OK, written as u64, 0, 0, 0, 0, 0, 0],
        Err(status) => status_reply(status),
    }
}

/// Builds the `[0, flags_bits, restart_count, l2_tx, l2_rx, vmresume_count, 0, 0]` reply
/// for [`DRV_RPC_OP_STATUS`].
pub fn build_status_reply(rt: &DriverDomainRuntime, flags: RpcRuntimeFlags) -> [u64; 8] {
    let mut bits = 0u64;
    if rt.report.vm_running {
        bits |= DRV_RPC_FLAG_VM_RUNNING;
    }
    if rt.dd_agent_ready {
        bits |= DRV_RPC_FLAG_DD_AGENT_READY;
    }
    if flags.passthrough_bound {
        bits |= DRV_RPC_FLAG_PASSTHROUGH_BOUND;
    }
    if flags.flr_supported {
        bits |= DRV_RPC_FLAG_FLR_SUPPORTED;
    }
    let bstats = rt.bridge.stats();
    [
        DRV_RPC_STATUS_OK,
        bits,
        rt.report.restart_count,
        bstats.l2_tx_frames,
        bstats.l2_rx_frames,
        u64::from(rt.vcpu.vmresume_count),
        0,
        0,
    ]
}

fn build_extended_status_reply(
    rt: &mut DriverDomainRuntime,
    flags: RpcRuntimeFlags,
    words: [u64; 8],
    vmo: Option<&mut [u8]>,
) -> [u64; 8] {
    rt.sync_report_snapshot();
    let mut reply = build_status_reply(rt, flags);
    if words[2] == 0 && words[4] == 0 {
        return reply;
    }
    reply[6] = rt.report.guest_exits;
    reply[7] = rt.report.virtio_mmio_exits;
    if let Some(buf) = vmo {
        if let Ok((start, cap)) = validate_out_range(words[1], words[2], buf.len())
            && cap > 0
        {
            let log = rt.report.guest_log.as_str();
            let max_cap = cap.min(0xFFFF);
            let tail = if log.len() <= max_cap {
                log
            } else {
                let mut cut = log.len() - max_cap;
                while cut < log.len() && !log.is_char_boundary(cut) {
                    cut += 1;
                }
                &log[cut..]
            };
            let bytes = tail.as_bytes();
            buf[start..start + bytes.len()].copy_from_slice(bytes);
            reply[1] |= (bytes.len() as u64) << 32;
        }
        if words[4] > 0
            && !rt.report.dd_kernel_ver.is_empty()
            && let Ok((kstart, kcap)) = validate_out_range(words[3], words[4], buf.len())
            && kcap > 0
        {
            let kver = rt.report.dd_kernel_ver.as_str();
            let mut end = kver.len().min(kcap).min(255);
            while end > 0 && !kver.is_char_boundary(end) {
                end -= 1;
            }
            buf[kstart..kstart + end].copy_from_slice(&kver.as_bytes()[..end]);
            reply[1] |= (end as u64) << 48;
        }
    }
    reply
}

/// Pure host-testable dispatcher for `DRV_RPC_OP_*` control-plane RPC requests.
///
/// `DRV_RPC_OP_ATTACH_VMO` is handled by the Ring-3 VMO session wrapper;
/// `DRV_RPC_OP_RESTART_DOMAIN` returns [`RpcDispatchOutcome::RestartDomain`] so the
/// persistent VMM supervisor loop can tear down the VM, run FLR, and reload from VFS.
pub fn dispatch_rpc_request(
    words: [u64; 8],
    rt: &mut DriverDomainRuntime,
    mem: &mut dyn GuestMem,
    vmo: Option<&mut [u8]>,
    flags: RpcRuntimeFlags,
) -> RpcDispatchOutcome {
    match words[0] {
        DRV_RPC_OP_WIFI_SCAN => {
            let Some(buf) = vmo else {
                return RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_NO_VMO));
            };
            if let Err(status) = validate_out_range(words[1], words[2], buf.len()) {
                return RpcDispatchOutcome::Reply(status_reply(status));
            }
            if words[3] == 0 {
                trigger_wifi_scan(rt, mem);
            }
            RpcDispatchOutcome::Reply(encode_wifi_scan_reply(rt, buf, words[1], words[2]))
        }
        DRV_RPC_OP_WIFI_CONNECT => {
            let Some(buf) = vmo else {
                return RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_NO_VMO));
            };
            let ssid = match read_utf8_field(buf, words[1], words[2], 1, MAX_SSID_LEN) {
                Ok(s) => String::from(s),
                Err(status) => return RpcDispatchOutcome::Reply(status_reply(status)),
            };
            let psk = if words[4] == 0 {
                if usize::try_from(words[3])
                    .ok()
                    .is_none_or(|off| off > buf.len())
                {
                    return RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_BOUNDS));
                }
                String::new()
            } else {
                match read_utf8_field(buf, words[3], words[4], 1, MAX_PASSPHRASE_LEN) {
                    Ok(p) => String::from(p),
                    Err(status) => return RpcDispatchOutcome::Reply(status_reply(status)),
                }
            };
            let passphrase_len = psk.len() as u8;
            // Forward credentials transiently into the guest VM; never store or log `psk`.
            // When `dd_agent_ready` is true, send ONLY over `DD-CTRL` (hvc0) so the legacy
            // L2 `RDRV` frame (which omits passphrases) never clobbers `wpa_supplicant`.
            rt.send_dd_ctrl(&DdCtrlMsg::NetConnectReq {
                ssid: ssid.clone(),
                psk,
            });
            if !rt.dd_agent_ready {
                rt.bridge.enqueue_ctrl(
                    rt.bus.net.mac,
                    HOST_BRIDGE_MAC,
                    &DriverControlMsg::WifiConnectReq {
                        ssid,
                        passphrase_len,
                    },
                );
            }
            rt.pump_dataplane(mem);
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        }
        DRV_RPC_OP_WIFI_DISCONNECT => {
            rt.send_dd_ctrl(&DdCtrlMsg::NetDisconnectReq);
            if !rt.dd_agent_ready {
                rt.bridge.enqueue_ctrl(
                    rt.bus.net.mac,
                    HOST_BRIDGE_MAC,
                    &DriverControlMsg::WifiDisconnectReq,
                );
            }
            rt.pump_dataplane(mem);
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        }
        DRV_RPC_OP_BT_SCAN => {
            let Some(buf) = vmo else {
                return RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_NO_VMO));
            };
            if let Err(status) = validate_out_range(words[1], words[2], buf.len()) {
                return RpcDispatchOutcome::Reply(status_reply(status));
            }
            trigger_bt_scan(rt, mem);
            RpcDispatchOutcome::Reply(encode_bt_scan_reply(rt, buf, words[1], words[2]))
        }
        DRV_RPC_OP_BT_PAIR => {
            let Some(buf) = vmo else {
                return RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_NO_VMO));
            };
            let addr = match read_utf8_field(buf, words[1], words[2], 1, MAX_BT_ADDR_LEN) {
                Ok(a) => String::from(a),
                Err(status) => return RpcDispatchOutcome::Reply(status_reply(status)),
            };
            rt.bridge.enqueue_ctrl(
                rt.bus.net.mac,
                HOST_BRIDGE_MAC,
                &DriverControlMsg::BtPairReq { addr },
            );
            rt.pump_dataplane(mem);
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        }
        DRV_RPC_OP_BT_DISCONNECT => {
            let addr = if words[2] == 0 {
                String::new()
            } else {
                let Some(buf) = vmo else {
                    return RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_NO_VMO));
                };
                match read_utf8_field(buf, words[1], words[2], 1, MAX_BT_ADDR_LEN) {
                    Ok(a) => String::from(a),
                    Err(status) => return RpcDispatchOutcome::Reply(status_reply(status)),
                }
            };
            rt.bridge.enqueue_ctrl(
                rt.bus.net.mac,
                HOST_BRIDGE_MAC,
                &DriverControlMsg::BtDisconnectReq { addr },
            );
            rt.pump_dataplane(mem);
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        }
        DRV_RPC_OP_RESTART_DOMAIN => RpcDispatchOutcome::RestartDomain,
        DRV_RPC_OP_STATUS => {
            RpcDispatchOutcome::Reply(build_extended_status_reply(rt, flags, words, vmo))
        }
        DRV_RPC_OP_EXIT => RpcDispatchOutcome::DetachAndReply(status_reply(DRV_RPC_STATUS_OK)),
        _ => RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_INVALID)),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::{
        runtime::RunSliceResult,
        vmm::{VcpuRunner, guest_hw::HardwareIrqForwarder},
    };
    use alloc::vec::Vec;
    use rustic_sdk::{
        Error,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime as sdk_runtime, time,
        vmo::{Vmo, VmoMapping},
    };

    const SCAN_PUMP_MAX_STEPS: u32 = 4_096;
    const SCAN_PUMP_MAX_EXT_INTR: u32 = 256;
    /// Real-time ceiling (~8.0 s at 100 Hz) for a live Linux `iw dev <if> scan` across 2.4/5/6 GHz.
    const SCAN_WAIT_DEADLINE_TICKS: u64 = 800;
    /// Real-time ceiling (~14.5 s at 100 Hz) for `wpa_supplicant` WPA2/WPA3 association response.
    const CONNECT_WAIT_DEADLINE_TICKS: u64 = 1450;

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

    fn send_reply(endpoint: &Endpoint, corr: u64, words: [u64; 8]) -> Result<(), Error> {
        let encoded = rt_abi::encode(words);
        let msg = Message::new(corr, &encoded)?;
        for _ in 0..8 {
            match endpoint.send(&msg) {
                Ok(()) => return Ok(()),
                Err(Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    sdk_runtime::wait_set(&[endpoint.token()], 1).map_err(|_| Error::Protocol)?;
                }
                Err(err) => return Err(err),
            }
        }
        Err(Error::Ipc(ipc_abi::Error::WouldBlock))
    }

    fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> [u64; 8] {
        if handle == 0 {
            return status_reply(DRV_RPC_STATUS_INVALID);
        }
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            return status_reply(DRV_RPC_STATUS_INVALID);
        };
        let active_bytes = if vmo_bytes == 0 {
            mapping.len()
        } else {
            let Ok(requested) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return status_reply(DRV_RPC_STATUS_BOUNDS);
            };
            if requested > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return status_reply(DRV_RPC_STATUS_BOUNDS);
            }
            requested
        };
        if active_bytes == 0 {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return status_reply(DRV_RPC_STATUS_BOUNDS);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes,
        });
        [DRV_RPC_STATUS_OK, active_bytes as u64, 0, 0, 0, 0, 0, 0]
    }

    /// Result of polling `rpc_ep` during one iteration of the persistent VMM loop.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct RpcPollResult {
        pub injected_guest_work: bool,
        pub restart_corr: Option<u64>,
        pub vm_stopped: bool,
    }

    /// Ring-3 non-blocking `DRV_RPC_OP_*` IPC+VMO server bound to `rpc_ep`.
    pub struct GuestRpcIpcServer {
        endpoint: Option<Endpoint>,
        vmo: Option<AttachedVmo>,
    }

    impl GuestRpcIpcServer {
        pub fn new(endpoint: Option<Endpoint>) -> Self {
            Self {
                endpoint,
                vmo: None,
            }
        }

        pub fn token(&self) -> Option<u64> {
            self.endpoint.as_ref().map(Endpoint::token)
        }

        pub fn is_open(&self) -> bool {
            self.endpoint.is_some()
        }

        /// Sends the completion reply for a previously deferred [`DRV_RPC_OP_RESTART_DOMAIN`].
        pub fn send_restart_reply(
            &mut self,
            corr: u64,
            ok: bool,
            restart_count: u64,
            flr_done: bool,
        ) {
            let status = if ok {
                DRV_RPC_STATUS_OK
            } else {
                DRV_RPC_STATUS_IO
            };
            let words = [status, restart_count, u64::from(flr_done), 0, 0, 0, 0, 0];
            if let Some(ep) = self.endpoint.as_ref()
                && send_reply(ep, corr, words).is_err()
            {
                self.close();
            }
        }

        /// Drains pending `DRV_RPC_OP_*` messages from `rpc_ep` without blocking the VMM loop.
        pub(crate) fn poll_requests(
            &mut self,
            rt: &mut DriverDomainRuntime,
            mem: &mut dyn GuestMem,
            runner: &mut impl VcpuRunner,
            forwarder: &mut HardwareIrqForwarder<'_>,
            flags: RpcRuntimeFlags,
        ) -> RpcPollResult {
            let mut result = RpcPollResult::default();
            loop {
                let msg = {
                    let Some(ep) = self.endpoint.as_ref() else {
                        break;
                    };
                    match ep.receive() {
                        Ok(m) => m,
                        Err(Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                        Err(_) => {
                            self.close();
                            break;
                        }
                    }
                };
                let corr = msg.correlation();
                let Ok(words) = rt_abi::decode(msg.payload()) else {
                    if let Some(ep) = self.endpoint.as_ref()
                        && send_reply(ep, corr, status_reply(DRV_RPC_STATUS_INVALID)).is_err()
                    {
                        self.close();
                    }
                    continue;
                };

                match words[0] {
                    DRV_RPC_OP_ATTACH_VMO => {
                        let reply = attach_vmo(&mut self.vmo, words[1], words[2]);
                        if let Some(ep) = self.endpoint.as_ref()
                            && send_reply(ep, corr, reply).is_err()
                        {
                            self.close();
                        }
                    }
                    DRV_RPC_OP_WIFI_SCAN | DRV_RPC_OP_BT_SCAN => {
                        let is_wifi = words[0] == DRV_RPC_OP_WIFI_SCAN;
                        let cached_only = words[3] != 0;
                        let reply = match self.vmo.as_mut().and_then(AttachedVmo::slice_mut) {
                            None => status_reply(DRV_RPC_STATUS_NO_VMO),
                            Some(buf) => match validate_out_range(words[1], words[2], buf.len()) {
                                Err(st) => status_reply(st),
                                Ok(_) if cached_only => {
                                    if is_wifi {
                                        encode_wifi_scan_reply(rt, buf, words[1], words[2])
                                    } else {
                                        encode_bt_scan_reply(rt, buf, words[1], words[2])
                                    }
                                }
                                Ok(_) => {
                                    let before_seq = if is_wifi {
                                        rt.wifi_scan_seq
                                    } else {
                                        rt.bt_scan_seq
                                    };
                                    if is_wifi {
                                        trigger_wifi_scan(rt, mem);
                                    } else {
                                        trigger_bt_scan(rt, mem);
                                    }
                                    result.injected_guest_work = true;
                                    // Pump the live Linux guest with real hardware IRQ & timer wakeups
                                    // until the scan response arrives (or the bounded ~4.5s ceiling expires).
                                    let deadline =
                                        sdk_runtime::clock().saturating_add(if rt.dd_agent_ready {
                                            SCAN_WAIT_DEADLINE_TICKS
                                        } else {
                                            5
                                        });
                                    let mut last_ns = time::monotonic_ns();
                                    let mut wait_tokens = Vec::with_capacity(4);
                                    loop {
                                        let slice = rt.run_slice_budget(
                                            runner,
                                            mem,
                                            forwarder,
                                            SCAN_PUMP_MAX_STEPS,
                                            SCAN_PUMP_MAX_EXT_INTR,
                                        );
                                        if matches!(slice, RunSliceResult::Stopped) {
                                            result.vm_stopped = true;
                                            break;
                                        }
                                        let cur_seq = if is_wifi {
                                            rt.wifi_scan_seq
                                        } else {
                                            rt.bt_scan_seq
                                        };
                                        if cur_seq != before_seq || sdk_runtime::clock() >= deadline
                                        {
                                            break;
                                        }
                                        if matches!(slice, RunSliceResult::Halted { .. }) {
                                            wait_tokens.clear();
                                            if let Some(ep) = self.endpoint.as_ref() {
                                                wait_tokens.push(ep.token());
                                            }
                                            forwarder.append_wait_tokens(&mut wait_tokens);
                                            let _ = sdk_runtime::wait_set(&wait_tokens, 2);
                                        }
                                        let now_ns = time::monotonic_ns();
                                        let delta_ns = now_ns.saturating_sub(last_ns);
                                        last_ns = now_ns;
                                        rt.tick_timers(delta_ns, now_ns);
                                        if forwarder.poll_hardware_wakeup()
                                            || rt.inject_pending_lapic_irq()
                                        {
                                            rt.halted = false;
                                        }
                                    }
                                    if is_wifi {
                                        encode_wifi_scan_reply(rt, buf, words[1], words[2])
                                    } else {
                                        encode_bt_scan_reply(rt, buf, words[1], words[2])
                                    }
                                }
                            },
                        };
                        if let Some(ep) = self.endpoint.as_ref()
                            && send_reply(ep, corr, reply).is_err()
                        {
                            self.close();
                        }
                        if result.vm_stopped {
                            break;
                        }
                    }
                    DRV_RPC_OP_WIFI_CONNECT => {
                        let before_seq = rt.wifi_connect_seq;
                        let vmo_slice = self.vmo.as_mut().and_then(AttachedVmo::slice_mut);
                        let mut reply = match dispatch_rpc_request(words, rt, mem, vmo_slice, flags)
                        {
                            RpcDispatchOutcome::Reply(r) => r,
                            _ => status_reply(DRV_RPC_STATUS_INVALID),
                        };
                        if reply[0] == DRV_RPC_STATUS_OK {
                            result.injected_guest_work = true;
                            if rt.dd_agent_ready {
                                let deadline = sdk_runtime::clock()
                                    .saturating_add(CONNECT_WAIT_DEADLINE_TICKS);
                                let mut last_ns = time::monotonic_ns();
                                let mut wait_tokens = Vec::with_capacity(4);
                                loop {
                                    let slice = rt.run_slice_budget(
                                        runner,
                                        mem,
                                        forwarder,
                                        SCAN_PUMP_MAX_STEPS,
                                        SCAN_PUMP_MAX_EXT_INTR,
                                    );
                                    if matches!(slice, RunSliceResult::Stopped) {
                                        result.vm_stopped = true;
                                        break;
                                    }
                                    if rt.wifi_connect_seq != before_seq
                                        || sdk_runtime::clock() >= deadline
                                    {
                                        break;
                                    }
                                    if matches!(slice, RunSliceResult::Halted { .. }) {
                                        wait_tokens.clear();
                                        if let Some(ep) = self.endpoint.as_ref() {
                                            wait_tokens.push(ep.token());
                                        }
                                        forwarder.append_wait_tokens(&mut wait_tokens);
                                        let _ = sdk_runtime::wait_set(&wait_tokens, 2);
                                    }
                                    let now_ns = time::monotonic_ns();
                                    let delta_ns = now_ns.saturating_sub(last_ns);
                                    last_ns = now_ns;
                                    rt.tick_timers(delta_ns, now_ns);
                                    if forwarder.poll_hardware_wakeup()
                                        || rt.inject_pending_lapic_irq()
                                    {
                                        rt.halted = false;
                                    }
                                }
                                if rt.wifi_connect_seq == before_seq || !rt.wifi_connect_ok {
                                    reply = status_reply(DRV_RPC_STATUS_IO);
                                }
                            }
                        }
                        if let Some(ep) = self.endpoint.as_ref()
                            && send_reply(ep, corr, reply).is_err()
                        {
                            self.close();
                        }
                        if result.vm_stopped {
                            break;
                        }
                    }
                    _ => {
                        let vmo_slice = self.vmo.as_mut().and_then(AttachedVmo::slice_mut);
                        match dispatch_rpc_request(words, rt, mem, vmo_slice, flags) {
                            RpcDispatchOutcome::Reply(reply) => {
                                if matches!(
                                    words[0],
                                    DRV_RPC_OP_WIFI_CONNECT
                                        | DRV_RPC_OP_WIFI_DISCONNECT
                                        | DRV_RPC_OP_BT_PAIR
                                        | DRV_RPC_OP_BT_DISCONNECT
                                ) && reply[0] == DRV_RPC_STATUS_OK
                                {
                                    result.injected_guest_work = true;
                                }
                                if let Some(ep) = self.endpoint.as_ref()
                                    && send_reply(ep, corr, reply).is_err()
                                {
                                    self.close();
                                }
                            }
                            RpcDispatchOutcome::DetachAndReply(reply) => {
                                if let Some(attached) = self.vmo.take() {
                                    attached.detach();
                                }
                                if let Some(ep) = self.endpoint.as_ref()
                                    && send_reply(ep, corr, reply).is_err()
                                {
                                    self.close();
                                }
                            }
                            RpcDispatchOutcome::RestartDomain => {
                                result.restart_corr = Some(corr);
                                break;
                            }
                        }
                    }
                }
            }
            result
        }

        pub fn close(&mut self) {
            if let Some(attached) = self.vmo.take() {
                attached.detach();
            }
            if let Some(ep) = self.endpoint.take() {
                let _ = ep.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{GuestRpcIpcServer, RpcPollResult};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dataplane::decode_ctrl_frame,
        dd_ctrl::{DdCtrlFrame, DdCtrlStream},
        devices::PlatformDevices,
        guest_mem::SliceGuestMem,
        protocol::DriverDomainReport,
        virtio_mmio::{
            VIRTIO_MMIO_CONSOLE_BASE, VIRTIO_MMIO_NET_BASE, VIRTIO_NET_HDR_LEN, VirtioMmioBus,
        },
    };
    use alloc::{vec, vec::Vec};
    use rustic_sdk::vm::VmVcpuState;

    fn setup_dual_virtio_rt(ram: &mut [u8]) -> DriverDomainRuntime {
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
        let devices = PlatformDevices::new();
        let mut mem = SliceGuestMem::new(ram);

        // Configure net RX queue 0 @ 0x4000 and console RX queue 0 @ 0x8000 (size=4 each).
        for (mmio_base, desc_base) in [
            (VIRTIO_MMIO_NET_BASE, 0x4000u32),
            (VIRTIO_MMIO_CONSOLE_BASE, 0x8000u32),
        ] {
            for (off, val) in [
                (0x30, 0u32),
                (0x38, 4),
                (0x80, desc_base),
                (0x90, desc_base + 0x1000),
                (0xA0, desc_base + 0x2000),
                (0x44, 1),
            ] {
                assert!(bus.mmio_write(mmio_base + off, 4, val, &mut mem));
            }
            assert!(bus.mmio_write(mmio_base + 0x70, 4, 0x04, &mut mem));
        }

        // Pre-post 4 RX descriptors for net (at 0x1_0000) and 4 for console (at 0x1_4000).
        for i in 0..4u64 {
            assert!(mem.write_u64(0x4000 + i * 16, 0x1_0000 + i * 512));
            assert!(mem.write_u32(0x4000 + i * 16 + 8, 512));
            assert!(mem.write_u16(0x4000 + i * 16 + 12, 2));
            assert!(mem.write_u16(0x5004 + i * 2, i as u16));

            assert!(mem.write_u64(0x8000 + i * 16, 0x1_4000 + i * 512));
            assert!(mem.write_u32(0x8000 + i * 16 + 8, 512));
            assert!(mem.write_u16(0x8000 + i * 16 + 12, 2));
            assert!(mem.write_u16(0x9004 + i * 2, i as u16));
        }
        assert!(mem.write_u16(0x5002, 4));
        assert!(mem.write_u16(0x9002, 4));

        DriverDomainRuntime::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            bus,
            devices,
            DriverDomainReport::default(),
        )
    }

    fn read_net_rx_ctrl(mem: &dyn GuestMem, slot: u64) -> DriverControlMsg {
        let len = mem.read_u32(0x6008 + slot * 8).unwrap() as usize;
        let mut buf = vec![0u8; len];
        assert!(mem.read_bytes(0x1_0000 + slot * 512, &mut buf));
        decode_ctrl_frame(&buf[VIRTIO_NET_HDR_LEN..]).expect("valid RDRV ctrl frame")
    }

    fn read_console_rx_dd_frames(mem: &dyn GuestMem) -> Vec<DdCtrlFrame> {
        let used = mem.read_u16(0xA002).unwrap_or(0);
        let mut stream = DdCtrlStream::new();
        for i in 0..u64::from(used) {
            let len = mem.read_u32(0xA008 + i * 8).unwrap() as usize;
            let mut chunk = vec![0u8; len];
            assert!(mem.read_bytes(0x1_4000 + i * 512, &mut chunk));
            stream.push_bytes(&chunk);
        }
        let mut out = Vec::new();
        while let Some(f) = stream.pop_frame() {
            out.push(f);
        }
        out
    }

    #[test]
    fn wifi_scan_connect_disconnect_enqueues_dd_ctrl_and_rdrv_without_leaking_psk() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_dual_virtio_rt(&mut ram);
        rt.report.networks_encoded = String::from(
            "Home5G\taa:bb:cc:dd:ee:01\t36\t-44\tWPA3-SAE\nGuest\t00:11:22:33:44:55\t6\t-60\tOpen",
        );
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut vmo = vec![0u8; 4096];
        let flags = RpcRuntimeFlags {
            passthrough_bound: true,
            flr_supported: true,
        };

        // 1. WIFI_SCAN writes normalized `|` rows and enqueues DD-CTRL + RDRV scan requests.
        let scan_res = dispatch_rpc_request(
            [DRV_RPC_OP_WIFI_SCAN, 0, 1024, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
        );
        let RpcDispatchOutcome::Reply(scan_words) = scan_res else {
            panic!("expected immediate scan reply");
        };
        assert_eq!(scan_words[0], DRV_RPC_STATUS_OK);
        let written = scan_words[1] as usize;
        assert_eq!(
            core::str::from_utf8(&vmo[..written]).unwrap(),
            "Home5G|aa:bb:cc:dd:ee:01|36|-44|WPA3-SAE\nGuest|00:11:22:33:44:55|6|-60|Open"
        );
        assert_eq!(read_net_rx_ctrl(&mem, 0), DriverControlMsg::WifiScanReq);

        // 2. WIFI_CONNECT forwards SSID+PSK over DD-CTRL and SSID+len over RDRV, never storing PSK.
        let ssid = b"Home5G";
        let secret = b"SuperSecretPassphrase99!";
        vmo[0..ssid.len()].copy_from_slice(ssid);
        vmo[64..64 + secret.len()].copy_from_slice(secret);
        let conn_res = dispatch_rpc_request(
            [
                DRV_RPC_OP_WIFI_CONNECT,
                0,
                ssid.len() as u64,
                64,
                secret.len() as u64,
                0,
                0,
                0,
            ],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
        );
        assert_eq!(
            conn_res,
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        );
        assert_eq!(
            read_net_rx_ctrl(&mem, 1),
            DriverControlMsg::WifiConnectReq {
                ssid: String::from("Home5G"),
                passphrase_len: secret.len() as u8,
            }
        );
        // Ensure passphrase never leaks into report fields.
        assert!(!rt.report.guest_log.contains("SuperSecretPassphrase99!"));
        assert!(
            !rt.report
                .networks_encoded
                .contains("SuperSecretPassphrase99!")
        );

        // 3. WIFI_DISCONNECT works even without an attached VMO.
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_WIFI_DISCONNECT, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                None,
                flags,
            ),
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        );
        assert_eq!(
            read_net_rx_ctrl(&mem, 2),
            DriverControlMsg::WifiDisconnectReq
        );

        let dd_frames = read_console_rx_dd_frames(&mem);
        assert_eq!(dd_frames.len(), 3);
        assert_eq!(dd_frames[0].msg, DdCtrlMsg::NetScanReq);
        assert_eq!(
            dd_frames[1].msg,
            DdCtrlMsg::NetConnectReq {
                ssid: String::from("Home5G"),
                psk: String::from("SuperSecretPassphrase99!"),
            }
        );
        assert_eq!(dd_frames[2].msg, DdCtrlMsg::NetDisconnectReq);
    }

    #[test]
    fn dd_agent_ready_wifi_scan_and_connect_avoid_duplicate_rdrv_clobber() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_dual_virtio_rt(&mut ram);
        rt.dd_agent_ready = true;
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut vmo = vec![0u8; 4096];
        let flags = RpcRuntimeFlags::default();

        let _ = dispatch_rpc_request(
            [DRV_RPC_OP_WIFI_SCAN, 0, 1024, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
        );
        let ssid = b"Office5G";
        let secret = b"MyStrongWpa3Pass!";
        vmo[0..ssid.len()].copy_from_slice(ssid);
        vmo[64..64 + secret.len()].copy_from_slice(secret);
        let _ = dispatch_rpc_request(
            [
                DRV_RPC_OP_WIFI_CONNECT,
                0,
                ssid.len() as u64,
                64,
                secret.len() as u64,
                0,
                0,
                0,
            ],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
        );
        // Zero RDRV control frames queued on virtio-net RX when DD-CTRL agent is active.
        assert_eq!(rt.bridge.stats().ctrl_tx_msgs, 0);
        let dd_frames = read_console_rx_dd_frames(&mem);
        assert_eq!(dd_frames.len(), 2);
        assert_eq!(dd_frames[0].msg, DdCtrlMsg::NetScanReq);
        assert_eq!(
            dd_frames[1].msg,
            DdCtrlMsg::NetConnectReq {
                ssid: String::from("Office5G"),
                psk: String::from("MyStrongWpa3Pass!"),
            }
        );
    }

    #[test]
    fn bt_ops_status_restart_exit_and_error_validation() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_dual_virtio_rt(&mut ram);
        rt.report.vm_running = true;
        rt.dd_agent_ready = true;
        rt.report.restart_count = 3;
        rt.vcpu.vmresume_count = 42;
        rt.report.bt_devices_encoded = String::from("AA:BB:CC:DD:EE:FF\tAirPods\t-49");
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut vmo = vec![0u8; 4096];
        let flags = RpcRuntimeFlags {
            passthrough_bound: true,
            flr_supported: true,
        };

        // BT_SCAN writes 4-column normalized `|` BT rows.
        let bt_scan = dispatch_rpc_request(
            [DRV_RPC_OP_BT_SCAN, 128, 256, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
        );
        let RpcDispatchOutcome::Reply(bt_words) = bt_scan else {
            panic!("expected reply");
        };
        assert_eq!(bt_words[0], DRV_RPC_STATUS_OK);
        assert_eq!(
            core::str::from_utf8(&vmo[128..128 + bt_words[1] as usize]).unwrap(),
            "AA:BB:CC:DD:EE:FF|AirPods|-49|Peripheral"
        );
        assert_eq!(read_net_rx_ctrl(&mem, 0), DriverControlMsg::BtScanReq);

        // BT_PAIR reads BD_ADDR from VMO.
        let addr = b"AA:BB:CC:DD:EE:FF";
        vmo[0..addr.len()].copy_from_slice(addr);
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_BT_PAIR, 0, addr.len() as u64, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                flags,
            ),
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        );
        assert_eq!(
            read_net_rx_ctrl(&mem, 1),
            DriverControlMsg::BtPairReq {
                addr: String::from("AA:BB:CC:DD:EE:FF")
            }
        );

        // BT_DISCONNECT accepts empty addr_len=0 without VMO.
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_BT_DISCONNECT, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                None,
                flags,
            ),
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_OK))
        );
        assert_eq!(
            read_net_rx_ctrl(&mem, 2),
            DriverControlMsg::BtDisconnectReq {
                addr: String::new()
            }
        );

        // STATUS returns packed flags + counters.
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_STATUS, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                None,
                flags,
            ),
            RpcDispatchOutcome::Reply([
                DRV_RPC_STATUS_OK,
                DRV_RPC_FLAG_VM_RUNNING
                    | DRV_RPC_FLAG_DD_AGENT_READY
                    | DRV_RPC_FLAG_PASSTHROUGH_BOUND
                    | DRV_RPC_FLAG_FLR_SUPPORTED,
                3,
                0,
                0,
                42,
                0,
                0,
            ])
        );

        // STATUS with out_cap > 0 also returns live guest_exits, virtio_mmio_exits, guest_log tail, and dd_kernel_ver.
        rt.report.guest_exits = 12_345;
        rt.report.dd_kernel_ver = String::from("7.0.0-48-generic");
        rt.devices
            .serial_out
            .extend_from_slice(b"LINUX-LIVE:READY\n");
        let mut status_vmo = [0u8; 256];
        match dispatch_rpc_request(
            [DRV_RPC_OP_STATUS, 0, 128, 128, 64, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut status_vmo),
            flags,
        ) {
            RpcDispatchOutcome::Reply(words) => {
                assert_eq!(words[0], DRV_RPC_STATUS_OK);
                let log_len = ((words[1] >> 32) & 0xFFFF) as usize;
                let kver_len = ((words[1] >> 48) & 0xFF) as usize;
                assert_eq!(&status_vmo[..log_len], b"LINUX-LIVE:READY\n");
                assert_eq!(&status_vmo[128..128 + kver_len], b"7.0.0-48-generic");
                assert_eq!(words[6], 12_345);
                assert_eq!(words[7], rt.report.virtio_mmio_exits);
            }
            other => panic!("unexpected extended status outcome: {other:?}"),
        }

        // RESTART_DOMAIN returns RestartDomain outcome for persistent supervisor loop.
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_RESTART_DOMAIN, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                None,
                flags,
            ),
            RpcDispatchOutcome::RestartDomain
        );

        // EXIT detaches VMO and replies OK.
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                flags,
            ),
            RpcDispatchOutcome::DetachAndReply(status_reply(DRV_RPC_STATUS_OK))
        );

        // Validation errors: NO_VMO, BOUNDS, INVALID opcode, and control-char SSID injection.
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_WIFI_SCAN, 0, 64, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                None,
                flags,
            ),
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_NO_VMO))
        );
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_WIFI_SCAN, 4090, 64, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                flags,
            ),
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_BOUNDS))
        );
        vmo[0..8].copy_from_slice(b"bad\nssid");
        assert_eq!(
            dispatch_rpc_request(
                [DRV_RPC_OP_WIFI_CONNECT, 0, 8, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                flags,
            ),
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_INVALID))
        );
        assert_eq!(
            dispatch_rpc_request(
                [99, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                flags,
            ),
            RpcDispatchOutcome::Reply(status_reply(DRV_RPC_STATUS_INVALID))
        );
    }
}
