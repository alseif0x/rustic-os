// SPDX-License-Identifier: Apache-2.0
//! Ring-3 `BLK_OP_*` IPC+VMO block server bridging `supervisor` (`disk_probe`,
//! `probe_blk_geometry`) and `installer` (`IpcTargetDisk`) onto the isolated Linux
//! Storage Driver-Domain VM over `DD-CTRL v1` (`M98`).
//!
//! Wire parity matches `apps/virtio-blk-drv/src/protocol.rs`, `apps/installer/src/target_blk.rs`,
//! and `apps/vfs-srv/src/blk_client.rs` byte-for-byte. Pure protocol & pumping logic lives in
//! [`BlkIpcCore`] for host unit testing; Ring-3 `Endpoint` + `Vmo` session glue lives under
//! `#[cfg(all(target_arch = "x86_64", target_os = "none"))]`.

use crate::{
    dd_ctrl::{
        DD_BLK_STATUS_INVALID, DD_BLK_STATUS_IO, DD_BLK_STATUS_OK, DD_BLK_STATUS_RANGE,
        DD_BLK_STATUS_UNSUPPORTED, DdCtrlMsg,
    },
    guest_mem::GuestMem,
    runtime::{DriverDomainRuntime, PciIrqForwarder, RunSliceResult},
    vmm::VcpuRunner,
};

/// Locked `BLK_OP_*` wire opcodes matching `apps/virtio-blk-drv/src/protocol.rs`.
pub const BLK_OP_GEOMETRY: u64 = 1;
pub const BLK_OP_READ: u64 = 2;
pub const BLK_OP_WRITE: u64 = 3;
pub const BLK_OP_FLUSH: u64 = 4;
pub const BLK_OP_EXIT: u64 = 6;
pub const BLK_OP_ATTACH_VMO: u64 = 7;
pub const BLK_OP_DISCARD: u64 = 8;

/// Locked `BLK_STATUS_*` wire status codes returned in `reply[0]`.
pub const BLK_STATUS_OK: u64 = 0;
pub const BLK_STATUS_INVALID: u64 = 1;
pub const BLK_STATUS_RANGE: u64 = 2;
pub const BLK_STATUS_IO: u64 = 3;
pub const BLK_STATUS_UNSUPPORTED: u64 = 4;
pub const BLK_STATUS_NO_VMO: u64 = 5;
pub const BLK_STATUS_TIMEOUT: u64 = 6;

/// Fixed 512-byte sector geometry and multi-sector request budget (up to 4 KiB).
pub const BLK_SECTOR_BYTES: u64 = 512;
pub const BLK_MAX_SECTORS_PER_IO: u64 = 8;

const DEFAULT_IO_PUMP_ROUNDS: u32 = 200;
const DEFAULT_GEOM_PUMP_ROUNDS: u32 = 4;
const DEFAULT_SLICE_STEPS: u32 = 512;
const DEFAULT_SLICE_EXT_INTR: u32 = 128;

/// Maps a guest `DD-CTRL` block status byte onto the Ring-3 `BLK_STATUS_*` wire code.
pub const fn map_dd_blk_status(status: u8) -> u64 {
    match status {
        DD_BLK_STATUS_OK => BLK_STATUS_OK,
        DD_BLK_STATUS_INVALID => BLK_STATUS_INVALID,
        DD_BLK_STATUS_RANGE => BLK_STATUS_RANGE,
        DD_BLK_STATUS_IO => BLK_STATUS_IO,
        DD_BLK_STATUS_UNSUPPORTED => BLK_STATUS_UNSUPPORTED,
        _ => BLK_STATUS_IO,
    }
}

/// Outcome of dispatching one decoded `[u64; 8]` `BLK_OP_*` request against [`BlkIpcCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkDispatchOutcome {
    /// Reply immediately with the encoded 8-word payload.
    Reply {
        words: [u64; 8],
        injected_guest_work: bool,
        vm_stopped: bool,
    },
    /// Detach the active VMO and reply immediately (keeping `driver-vm-srv` alive).
    DetachAndReply([u64; 8]),
}

const fn status_reply(status: u64) -> [u64; 8] {
    [status, 0, 0, 0, 0, 0, 0, 0]
}

const fn geometry_reply(total_sectors: u64, read_only: bool) -> [u64; 8] {
    [
        BLK_STATUS_OK,
        total_sectors,
        read_only as u64,
        BLK_MAX_SECTORS_PER_IO,
        BLK_SECTOR_BYTES,
        0,
        0,
        0,
    ]
}

fn validate_rw_bounds(
    total_sectors: u64,
    sector: u64,
    count: u64,
    vmo_offset: u64,
    vmo_len: usize,
) -> Result<(usize, usize), u64> {
    if count == 0 || count > BLK_MAX_SECTORS_PER_IO {
        return Err(BLK_STATUS_RANGE);
    }
    let end_sector = sector.checked_add(count).ok_or(BLK_STATUS_RANGE)?;
    if end_sector > total_sectors {
        return Err(BLK_STATUS_RANGE);
    }
    let byte_len = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(BLK_SECTOR_BYTES as usize))
        .ok_or(BLK_STATUS_RANGE)?;
    let offset = usize::try_from(vmo_offset).map_err(|_| BLK_STATUS_RANGE)?;
    let vmo_end = offset.checked_add(byte_len).ok_or(BLK_STATUS_RANGE)?;
    if vmo_end > vmo_len {
        return Err(BLK_STATUS_RANGE);
    }
    Ok((offset, byte_len))
}

enum PumpResp {
    Got(DdCtrlMsg),
    Timeout,
    VmStopped,
}

/// Pure host-testable core for the `BLK_OP_*` IPC+VMO server bridged over `DD-CTRL v1`.
#[derive(Clone, Copy, Debug)]
pub struct BlkIpcCore {
    primary_dev_idx: u8,
    io_pump_rounds: u32,
    geom_pump_rounds: u32,
    slice_steps: u32,
    slice_ext_intr: u32,
}

impl Default for BlkIpcCore {
    fn default() -> Self {
        Self::new()
    }
}

impl BlkIpcCore {
    pub const fn new() -> Self {
        Self {
            primary_dev_idx: 0,
            io_pump_rounds: DEFAULT_IO_PUMP_ROUNDS,
            geom_pump_rounds: DEFAULT_GEOM_PUMP_ROUNDS,
            slice_steps: DEFAULT_SLICE_STEPS,
            slice_ext_intr: DEFAULT_SLICE_EXT_INTR,
        }
    }

    pub const fn with_budgets(
        io_pump_rounds: u32,
        geom_pump_rounds: u32,
        slice_steps: u32,
        slice_ext_intr: u32,
    ) -> Self {
        Self {
            primary_dev_idx: 0,
            io_pump_rounds,
            geom_pump_rounds,
            slice_steps,
            slice_ext_intr,
        }
    }

    pub const fn primary_dev_idx(&self) -> u8 {
        self.primary_dev_idx
    }

    pub fn set_primary_dev_idx(&mut self, idx: u8) {
        self.primary_dev_idx = idx;
    }

    fn pump_for_resp<F: PciIrqForwarder>(
        &self,
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        runner: &mut impl VcpuRunner,
        forwarder: &mut F,
        expected_seq: u32,
        on_halted_wait: &mut impl FnMut(&mut DriverDomainRuntime, &mut F, Option<u64>) -> bool,
    ) -> PumpResp {
        rt.pump_dataplane(mem);
        if let Some(resp) = rt.pop_block_resp(expected_seq) {
            return PumpResp::Got(resp);
        }
        rt.halted = false;

        for _ in 0..self.io_pump_rounds {
            match rt.run_slice_budget(
                runner,
                mem,
                forwarder,
                self.slice_steps,
                self.slice_ext_intr,
            ) {
                RunSliceResult::Stopped => return PumpResp::VmStopped,
                RunSliceResult::Halted { next_deadline_ns } => {
                    rt.pump_dataplane(mem);
                    if let Some(resp) = rt.pop_block_resp(expected_seq) {
                        return PumpResp::Got(resp);
                    }
                    if !on_halted_wait(rt, forwarder, next_deadline_ns) {
                        break;
                    }
                }
                RunSliceResult::BudgetExhausted => {
                    rt.pump_dataplane(mem);
                    if let Some(resp) = rt.pop_block_resp(expected_seq) {
                        return PumpResp::Got(resp);
                    }
                }
            }
        }
        PumpResp::Timeout
    }

    /// Dispatches one `[u64; 8]` `BLK_OP_*` request (`BLK_OP_GEOMETRY`, `BLK_OP_READ`,
    /// `BLK_OP_WRITE`, `BLK_OP_FLUSH`, `BLK_OP_DISCARD`, `BLK_OP_EXIT`).
    /// `BLK_OP_ATTACH_VMO` is handled by the Ring-3 VMO session wrapper.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_blk_request<F: PciIrqForwarder>(
        &mut self,
        words: [u64; 8],
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        runner: &mut impl VcpuRunner,
        forwarder: &mut F,
        vmo: Option<&mut [u8]>,
        on_halted_wait: &mut impl FnMut(&mut DriverDomainRuntime, &mut F, Option<u64>) -> bool,
    ) -> BlkDispatchOutcome {
        let dev_idx = self.primary_dev_idx;
        let reply = |w: [u64; 8], injected: bool, stopped: bool| BlkDispatchOutcome::Reply {
            words: w,
            injected_guest_work: injected,
            vm_stopped: stopped,
        };

        match words[0] {
            BLK_OP_GEOMETRY => {
                let mut injected = false;
                let mut vm_stopped = false;
                if rt.dd_block_devices.is_empty() && rt.dd_agent_ready {
                    let prev_gen = rt.dd_block_list_gen;
                    let _ = rt.send_dd_ctrl(&DdCtrlMsg::BlockListReq);
                    rt.pump_dataplane(mem);
                    rt.halted = false;
                    injected = true;
                    for _ in 0..self.geom_pump_rounds {
                        if rt.dd_block_list_gen != prev_gen {
                            break;
                        }
                        match rt.run_slice_budget(
                            runner,
                            mem,
                            forwarder,
                            self.slice_steps,
                            self.slice_ext_intr,
                        ) {
                            RunSliceResult::Stopped => {
                                vm_stopped = true;
                                break;
                            }
                            RunSliceResult::Halted { next_deadline_ns } => {
                                rt.pump_dataplane(mem);
                                if rt.dd_block_list_gen != prev_gen
                                    || !on_halted_wait(rt, forwarder, next_deadline_ns)
                                {
                                    break;
                                }
                            }
                            RunSliceResult::BudgetExhausted => {
                                rt.pump_dataplane(mem);
                            }
                        }
                    }
                }
                let (sectors, ro) = rt
                    .dd_block_devices
                    .get(usize::from(dev_idx))
                    .map_or((0, false), |d| (d.sectors, d.read_only));
                reply(geometry_reply(sectors, ro), injected, vm_stopped)
            }
            BLK_OP_READ => {
                let Some(buf) = vmo else {
                    return reply(status_reply(BLK_STATUS_NO_VMO), false, false);
                };
                let Some(dev) = rt.dd_block_devices.get(usize::from(dev_idx)) else {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                };
                if dev.sectors == 0 {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                }
                let (sector, count, vmo_offset) = (words[1], words[2], words[3]);
                let (off, byte_len) =
                    match validate_rw_bounds(dev.sectors, sector, count, vmo_offset, buf.len()) {
                        Ok(r) => r,
                        Err(st) => return reply(status_reply(st), false, false),
                    };
                let seq = rt.send_dd_ctrl(&DdCtrlMsg::BlockReadReq {
                    dev_idx,
                    count: count as u16,
                    sector,
                });
                match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                    PumpResp::Got(DdCtrlMsg::BlockReadResp {
                        status,
                        count: got_cnt,
                        sector: got_sec,
                        data,
                    }) => {
                        if status != DD_BLK_STATUS_OK {
                            return reply(status_reply(map_dd_blk_status(status)), true, false);
                        }
                        if u64::from(got_cnt) != count
                            || got_sec != sector
                            || data.len() != byte_len
                        {
                            return reply(status_reply(BLK_STATUS_IO), true, false);
                        }
                        buf[off..off + byte_len].copy_from_slice(&data);
                        reply([BLK_STATUS_OK, count, 0, 0, 0, 0, 0, 0], true, false)
                    }
                    PumpResp::Got(_) => reply(status_reply(BLK_STATUS_IO), true, false),
                    PumpResp::Timeout => reply(status_reply(BLK_STATUS_TIMEOUT), true, false),
                    PumpResp::VmStopped => reply(status_reply(BLK_STATUS_IO), true, true),
                }
            }
            BLK_OP_WRITE => {
                let Some(buf) = vmo else {
                    return reply(status_reply(BLK_STATUS_NO_VMO), false, false);
                };
                let Some(dev) = rt.dd_block_devices.get(usize::from(dev_idx)) else {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                };
                if dev.sectors == 0 {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                }
                if dev.read_only {
                    return reply(status_reply(BLK_STATUS_UNSUPPORTED), false, false);
                }
                let (sector, count, vmo_offset) = (words[1], words[2], words[3]);
                let (off, byte_len) =
                    match validate_rw_bounds(dev.sectors, sector, count, vmo_offset, buf.len()) {
                        Ok(r) => r,
                        Err(st) => return reply(status_reply(st), false, false),
                    };
                let data = buf[off..off + byte_len].to_vec();
                let seq = rt.send_dd_ctrl(&DdCtrlMsg::BlockWriteReq {
                    dev_idx,
                    count: count as u16,
                    sector,
                    data,
                });
                match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                    PumpResp::Got(DdCtrlMsg::BlockWriteResp {
                        status,
                        count: got_cnt,
                        sector: got_sec,
                    }) => {
                        if status != DD_BLK_STATUS_OK {
                            return reply(status_reply(map_dd_blk_status(status)), true, false);
                        }
                        if u64::from(got_cnt) != count || got_sec != sector {
                            return reply(status_reply(BLK_STATUS_IO), true, false);
                        }
                        reply([BLK_STATUS_OK, count, 0, 0, 0, 0, 0, 0], true, false)
                    }
                    PumpResp::Got(_) => reply(status_reply(BLK_STATUS_IO), true, false),
                    PumpResp::Timeout => reply(status_reply(BLK_STATUS_TIMEOUT), true, false),
                    PumpResp::VmStopped => reply(status_reply(BLK_STATUS_IO), true, true),
                }
            }
            BLK_OP_FLUSH => {
                let Some(dev) = rt.dd_block_devices.get(usize::from(dev_idx)) else {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                };
                if dev.sectors == 0 {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                }
                let seq = rt.send_dd_ctrl(&DdCtrlMsg::BlockFlushReq { dev_idx });
                match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                    PumpResp::Got(DdCtrlMsg::BlockFlushResp { status }) => {
                        reply(status_reply(map_dd_blk_status(status)), true, false)
                    }
                    PumpResp::Got(_) => reply(status_reply(BLK_STATUS_IO), true, false),
                    PumpResp::Timeout => reply(status_reply(BLK_STATUS_TIMEOUT), true, false),
                    PumpResp::VmStopped => reply(status_reply(BLK_STATUS_IO), true, true),
                }
            }
            BLK_OP_DISCARD => {
                let Some(dev) = rt.dd_block_devices.get(usize::from(dev_idx)) else {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                };
                if dev.sectors == 0 {
                    return reply(status_reply(BLK_STATUS_IO), false, false);
                }
                if dev.read_only {
                    return reply(status_reply(BLK_STATUS_UNSUPPORTED), false, false);
                }
                let (start_sector, total_count) = (words[1], words[2]);
                let Some(end_sector) = start_sector.checked_add(total_count) else {
                    return reply(status_reply(BLK_STATUS_RANGE), false, false);
                };
                if total_count == 0 || end_sector > dev.sectors {
                    return reply(status_reply(BLK_STATUS_RANGE), false, false);
                }
                let mut done = 0u64;
                while done < total_count {
                    let chunk = (total_count - done).min(u64::from(u16::MAX));
                    let seq = rt.send_dd_ctrl(&DdCtrlMsg::BlockDiscardReq {
                        dev_idx,
                        count: chunk as u16,
                        sector: start_sector + done,
                    });
                    match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                        PumpResp::Got(DdCtrlMsg::BlockDiscardResp { status }) => {
                            if status != DD_BLK_STATUS_OK {
                                return reply(status_reply(map_dd_blk_status(status)), true, false);
                            }
                            done += chunk;
                        }
                        PumpResp::Got(_) => return reply(status_reply(BLK_STATUS_IO), true, false),
                        PumpResp::Timeout => {
                            return reply(status_reply(BLK_STATUS_TIMEOUT), true, false);
                        }
                        PumpResp::VmStopped => {
                            return reply(status_reply(BLK_STATUS_IO), true, true);
                        }
                    }
                }
                reply([BLK_STATUS_OK, total_count, 0, 0, 0, 0, 0, 0], true, false)
            }
            BLK_OP_EXIT => BlkDispatchOutcome::DetachAndReply(status_reply(BLK_STATUS_OK)),
            _ => reply(status_reply(BLK_STATUS_INVALID), false, false),
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::ipc_reply::{OutboundReplyQueue, ReplyDelivery, try_send_endpoint};
    use crate::vmm::guest_hw::HardwareIrqForwarder;
    use alloc::vec::Vec;
    use rustic_sdk::{
        Error,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::Endpoint,
        runtime as sdk_runtime, time,
        vmo::{Vmo, VmoMapping},
    };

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

    fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> [u64; 8] {
        if handle == 0 {
            return status_reply(BLK_STATUS_INVALID);
        }
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            return status_reply(BLK_STATUS_INVALID);
        };
        let active_bytes = if vmo_bytes == 0 {
            mapping.len()
        } else {
            let Ok(requested) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return status_reply(BLK_STATUS_RANGE);
            };
            if requested > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return status_reply(BLK_STATUS_RANGE);
            }
            requested
        };
        if active_bytes == 0 {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return status_reply(BLK_STATUS_RANGE);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes,
        });
        [BLK_STATUS_OK, active_bytes as u64, 0, 0, 0, 0, 0, 0]
    }

    /// Result of polling `blk_ep` during one iteration of the persistent VMM loop.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct BlkPollResult {
        pub injected_guest_work: bool,
        pub vm_stopped: bool,
    }

    /// Ring-3 non-blocking `BLK_OP_*` IPC+VMO server bound to `blk_ep`.
    pub struct GuestBlkIpcServer {
        endpoint: Option<Endpoint>,
        vmo: Option<AttachedVmo>,
        core: BlkIpcCore,
        outbound: OutboundReplyQueue,
    }

    impl GuestBlkIpcServer {
        pub fn new(endpoint: Option<Endpoint>) -> Self {
            Self {
                endpoint,
                vmo: None,
                core: BlkIpcCore::new(),
                outbound: OutboundReplyQueue::new(),
            }
        }

        pub fn token(&self) -> Option<u64> {
            self.endpoint.as_ref().map(Endpoint::token)
        }

        pub fn is_open(&self) -> bool {
            self.endpoint.is_some()
        }

        pub fn pending_remaining_ticks(&self) -> Option<u64> {
            self.outbound.pending_remaining_ticks()
        }

        fn flush_outbound(&mut self, now_tick: u64) {
            let closed = if let Some(ep) = self.endpoint.as_ref() {
                self.outbound
                    .flush(now_tick, |c, w| try_send_endpoint(ep, c, w))
                    == ReplyDelivery::PeerClosed
            } else {
                false
            };
            if closed {
                self.close();
            }
        }

        fn deliver_reply(&mut self, corr: u64, words: [u64; 8], now_tick: u64) {
            let closed = if let Some(ep) = self.endpoint.as_ref() {
                self.outbound
                    .send_or_queue(corr, words, now_tick, |c, w| try_send_endpoint(ep, c, w))
                    == ReplyDelivery::PeerClosed
            } else {
                false
            };
            if closed {
                self.close();
            }
        }

        /// Drains pending `BLK_OP_*` messages from `blk_ep` and executes bounded `DD-CTRL`
        /// storage round-trips against the live guest agent.
        pub(crate) fn poll_requests(
            &mut self,
            rt: &mut DriverDomainRuntime,
            mem: &mut dyn GuestMem,
            runner: &mut impl VcpuRunner,
            forwarder: &mut HardwareIrqForwarder<'_>,
        ) -> BlkPollResult {
            self.flush_outbound(sdk_runtime::clock());
            let mut result = BlkPollResult::default();
            let mut wait_tokens = Vec::with_capacity(4);
            let mut last_ns = time::monotonic_ns();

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
                    self.deliver_reply(
                        corr,
                        status_reply(BLK_STATUS_INVALID),
                        sdk_runtime::clock(),
                    );
                    continue;
                };

                if words[0] == BLK_OP_ATTACH_VMO {
                    let reply = attach_vmo(&mut self.vmo, words[1], words[2]);
                    self.deliver_reply(corr, reply, sdk_runtime::clock());
                    continue;
                }

                let vmo_slice = self.vmo.as_mut().and_then(AttachedVmo::slice_mut);
                let mut wait_hw = |rt_ref: &mut DriverDomainRuntime,
                                   fwd_ref: &mut HardwareIrqForwarder<'_>,
                                   _next_ns: Option<u64>| {
                    wait_tokens.clear();
                    fwd_ref.append_wait_tokens(&mut wait_tokens);
                    let _ = sdk_runtime::wait_set(&wait_tokens, 1);
                    let now_ns = time::monotonic_ns();
                    let delta_ns = now_ns.saturating_sub(last_ns);
                    last_ns = now_ns;
                    rt_ref.tick_timers(delta_ns, now_ns);
                    if fwd_ref.poll_hardware_wakeup() || rt_ref.inject_pending_lapic_irq() {
                        rt_ref.halted = false;
                    }
                    true
                };

                match self.core.dispatch_blk_request(
                    words,
                    rt,
                    mem,
                    runner,
                    forwarder,
                    vmo_slice,
                    &mut wait_hw,
                ) {
                    BlkDispatchOutcome::Reply {
                        words: reply,
                        injected_guest_work,
                        vm_stopped,
                    } => {
                        if injected_guest_work {
                            result.injected_guest_work = true;
                        }
                        if vm_stopped {
                            result.vm_stopped = true;
                        }
                        self.deliver_reply(corr, reply, sdk_runtime::clock());
                        if result.vm_stopped {
                            break;
                        }
                    }
                    BlkDispatchOutcome::DetachAndReply(reply) => {
                        if let Some(attached) = self.vmo.take() {
                            attached.detach();
                        }
                        self.deliver_reply(corr, reply, sdk_runtime::clock());
                    }
                }
            }
            result
        }

        pub fn close(&mut self) {
            self.outbound.clear();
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
pub use guest::{BlkPollResult, GuestBlkIpcServer};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dd_ctrl::{DdBlockDevice, DdCtrlStream, encode_frame},
        devices::PlatformDevices,
        guest_mem::SliceGuestMem,
        protocol::DriverDomainReport,
        runtime::NoopIrqForwarder,
        virtio_mmio::VirtioMmioBus,
    };
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::vm::{EXIT_HLT, VmVcpuState};

    struct HaltingVcpu;
    impl VcpuRunner for HaltingVcpu {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            state.exit_reason = EXIT_HLT;
            state.exit_instr_len = 0;
            Some(EXIT_HLT)
        }
    }

    #[test]
    fn blk_ipc_full_rw_flush_discard_geometry_timeout_ro_and_exit_lifecycle() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = DriverDomainRuntime::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            VirtioMmioBus::new(),
            PlatformDevices::new(),
            DriverDomainReport::default(),
        );
        rt.dd_agent_ready = true;
        let mut core = BlkIpcCore::with_budgets(8, 4, 8, 8);
        let mut fwd = NoopIrqForwarder;
        let mut vmo = vec![0u8; 8192];

        // 1. Before any disk is discovered, an unresponsive agent yields sectors == 0 on GEOMETRY.
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let mut vcpu = HaltingVcpu;
            let mut idle =
                |_: &mut DriverDomainRuntime, _: &mut NoopIrqForwarder, _: Option<u64>| false;
            let out = core.dispatch_blk_request(
                [BLK_OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                None,
                &mut idle,
            );
            assert_eq!(
                out,
                BlkDispatchOutcome::Reply {
                    words: [BLK_STATUS_OK, 0, 0, 8, 512, 0, 0, 0],
                    injected_guest_work: true,
                    vm_stopped: false,
                }
            );
            let _ = rt.bus.console.take_rx_pending_for_test();
        }

        // 2. Dynamic BlockListReq -> BlockListResp discovery on GEOMETRY!
        let mut disk = vec![0u8; 32 * 512];
        let mut flushes = 0u64;
        let mut discards = 0u64;
        let run_with_agent = |core: &mut BlkIpcCore,
                              words: [u64; 8],
                              rt_ref: &mut DriverDomainRuntime,
                              ram_ref: &mut [u8],
                              vmo_opt: Option<&mut [u8]>,
                              disk_ref: &mut Vec<u8>,
                              flushes_ref: &mut u64,
                              discards_ref: &mut u64| {
            let mut mem = SliceGuestMem::new(ram_ref);
            let mut vcpu = HaltingVcpu;
            let mut fwd_l = NoopIrqForwarder;
            let mut host_to_guest = DdCtrlStream::new();
            let mut replied = false;
            let mut on_wait =
                |r: &mut DriverDomainRuntime, _: &mut NoopIrqForwarder, _: Option<u64>| {
                    if replied {
                        return false;
                    }
                    let bytes = r.bus.console.take_rx_pending_for_test();
                    host_to_guest.push_bytes(&bytes);
                    while let Some(frame) = host_to_guest.pop_frame() {
                        let resp = match frame.msg {
                            DdCtrlMsg::BlockListReq => {
                                let sectors = (disk_ref.len() / 512) as u64;
                                DdCtrlMsg::BlockListResp(alloc::format!(
                                    "nvme0n1\t{sectors}\t512\tIntel-VMD-NVMe\n"
                                ))
                            }
                            DdCtrlMsg::BlockReadReq { count, sector, .. } => {
                                let s = (sector as usize) * 512;
                                let n = usize::from(count) * 512;
                                DdCtrlMsg::BlockReadResp {
                                    status: DD_BLK_STATUS_OK,
                                    count,
                                    sector,
                                    data: disk_ref[s..s + n].to_vec(),
                                }
                            }
                            DdCtrlMsg::BlockWriteReq {
                                count,
                                sector,
                                data,
                                ..
                            } => {
                                let s = (sector as usize) * 512;
                                disk_ref[s..s + data.len()].copy_from_slice(&data);
                                DdCtrlMsg::BlockWriteResp {
                                    status: DD_BLK_STATUS_OK,
                                    count,
                                    sector,
                                }
                            }
                            DdCtrlMsg::BlockFlushReq { .. } => {
                                *flushes_ref += 1;
                                DdCtrlMsg::BlockFlushResp {
                                    status: DD_BLK_STATUS_OK,
                                }
                            }
                            DdCtrlMsg::BlockDiscardReq { count, sector, .. } => {
                                let s = (sector as usize) * 512;
                                let n = usize::from(count) * 512;
                                disk_ref[s..s + n].fill(0);
                                *discards_ref += u64::from(count);
                                DdCtrlMsg::BlockDiscardResp {
                                    status: DD_BLK_STATUS_OK,
                                }
                            }
                            _ => continue,
                        };
                        r.dd_ctrl.push_bytes(&encode_frame(frame.seq, &resp));
                        replied = true;
                    }
                    r.halted = false;
                    replied
                };
            core.dispatch_blk_request(
                words,
                rt_ref,
                &mut mem,
                &mut vcpu,
                &mut fwd_l,
                vmo_opt,
                &mut on_wait,
            )
        };

        assert_eq!(
            run_with_agent(
                &mut core,
                [BLK_OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut ram,
                None,
                &mut disk,
                &mut flushes,
                &mut discards,
            ),
            BlkDispatchOutcome::Reply {
                words: [BLK_STATUS_OK, 32, 0, 8, 512, 0, 0, 0],
                injected_guest_work: true,
                vm_stopped: false,
            }
        );
        assert_eq!(rt.report.storage_sectors, 32);
        assert_eq!(rt.report.storage_model, "Intel-VMD-NVMe");

        // 3. WRITE 2 sectors (1024B) at LBA 4 from VMO offset 512!
        for (i, b) in vmo[512..1536].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        assert_eq!(
            run_with_agent(
                &mut core,
                [BLK_OP_WRITE, 4, 2, 512, 0, 0, 0, 0],
                &mut rt,
                &mut ram,
                Some(&mut vmo),
                &mut disk,
                &mut flushes,
                &mut discards,
            ),
            BlkDispatchOutcome::Reply {
                words: [BLK_STATUS_OK, 2, 0, 0, 0, 0, 0, 0],
                injected_guest_work: true,
                vm_stopped: false,
            }
        );

        // 4. FLUSH!
        assert_eq!(
            run_with_agent(
                &mut core,
                [BLK_OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut ram,
                Some(&mut vmo),
                &mut disk,
                &mut flushes,
                &mut discards,
            ),
            BlkDispatchOutcome::Reply {
                words: [BLK_STATUS_OK, 0, 0, 0, 0, 0, 0, 0],
                injected_guest_work: true,
                vm_stopped: false,
            }
        );
        assert_eq!(flushes, 1);

        // 5. READ back 2 sectors at LBA 4 into VMO offset 4096 and compare byte-for-byte!
        assert_eq!(
            run_with_agent(
                &mut core,
                [BLK_OP_READ, 4, 2, 4096, 0, 0, 0, 0],
                &mut rt,
                &mut ram,
                Some(&mut vmo),
                &mut disk,
                &mut flushes,
                &mut discards,
            ),
            BlkDispatchOutcome::Reply {
                words: [BLK_STATUS_OK, 2, 0, 0, 0, 0, 0, 0],
                injected_guest_work: true,
                vm_stopped: false,
            }
        );
        assert_eq!(&vmo[4096..5120], &vmo[512..1536]);

        // 6. DISCARD 2 sectors at LBA 4 -> READ back verifies zeroed!
        assert_eq!(
            run_with_agent(
                &mut core,
                [BLK_OP_DISCARD, 4, 2, 0, 0, 0, 0, 0],
                &mut rt,
                &mut ram,
                Some(&mut vmo),
                &mut disk,
                &mut flushes,
                &mut discards,
            ),
            BlkDispatchOutcome::Reply {
                words: [BLK_STATUS_OK, 2, 0, 0, 0, 0, 0, 0],
                injected_guest_work: true,
                vm_stopped: false,
            }
        );
        assert_eq!(discards, 2);
        assert_eq!(
            run_with_agent(
                &mut core,
                [BLK_OP_READ, 4, 2, 4096, 0, 0, 0, 0],
                &mut rt,
                &mut ram,
                Some(&mut vmo),
                &mut disk,
                &mut flushes,
                &mut discards,
            ),
            BlkDispatchOutcome::Reply {
                words: [BLK_STATUS_OK, 2, 0, 0, 0, 0, 0, 0],
                injected_guest_work: true,
                vm_stopped: false,
            }
        );
        assert!(vmo[4096..5120].iter().all(|&b| b == 0));

        // 7. Validation: NO_VMO, RANGE (count=0, count=9, OOB sector, OOB VMO), TIMEOUT, EXIT!
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let mut vcpu = HaltingVcpu;
            let mut idle =
                |_: &mut DriverDomainRuntime, _: &mut NoopIrqForwarder, _: Option<u64>| false;

            assert_eq!(
                core.dispatch_blk_request(
                    [BLK_OP_READ, 0, 1, 0, 0, 0, 0, 0],
                    &mut rt,
                    &mut mem,
                    &mut vcpu,
                    &mut fwd,
                    None,
                    &mut idle,
                ),
                BlkDispatchOutcome::Reply {
                    words: status_reply(BLK_STATUS_NO_VMO),
                    injected_guest_work: false,
                    vm_stopped: false,
                }
            );
            for bad in [
                [BLK_OP_READ, 0, 0, 0, 0, 0, 0, 0],
                [BLK_OP_READ, 0, 9, 0, 0, 0, 0, 0],
                [BLK_OP_READ, 31, 2, 0, 0, 0, 0, 0],
                [BLK_OP_READ, 0, 2, 7680, 0, 0, 0, 0],
            ] {
                assert_eq!(
                    core.dispatch_blk_request(
                        bad,
                        &mut rt,
                        &mut mem,
                        &mut vcpu,
                        &mut fwd,
                        Some(&mut vmo),
                        &mut idle,
                    ),
                    BlkDispatchOutcome::Reply {
                        words: status_reply(BLK_STATUS_RANGE),
                        injected_guest_work: false,
                        vm_stopped: false,
                    }
                );
            }
            assert_eq!(
                core.dispatch_blk_request(
                    [BLK_OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
                    &mut rt,
                    &mut mem,
                    &mut vcpu,
                    &mut fwd,
                    Some(&mut vmo),
                    &mut idle,
                ),
                BlkDispatchOutcome::Reply {
                    words: status_reply(BLK_STATUS_TIMEOUT),
                    injected_guest_work: true,
                    vm_stopped: false,
                }
            );
            assert_eq!(
                core.dispatch_blk_request(
                    [BLK_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
                    &mut rt,
                    &mut mem,
                    &mut vcpu,
                    &mut fwd,
                    Some(&mut vmo),
                    &mut idle,
                ),
                BlkDispatchOutcome::DetachAndReply(status_reply(BLK_STATUS_OK))
            );
        }

        // 8. Read-only device reports w2 == 1 on GEOMETRY and rejects WRITE/DISCARD as UNSUPPORTED.
        rt.dd_block_devices = vec![DdBlockDevice {
            name: String::from("sda"),
            sectors: 64,
            sector_size: 512,
            model: String::from("RO-RAID"),
            read_only: true,
        }];
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let mut vcpu = HaltingVcpu;
            let mut idle =
                |_: &mut DriverDomainRuntime, _: &mut NoopIrqForwarder, _: Option<u64>| false;
            assert_eq!(
                core.dispatch_blk_request(
                    [BLK_OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
                    &mut rt,
                    &mut mem,
                    &mut vcpu,
                    &mut fwd,
                    None,
                    &mut idle,
                ),
                BlkDispatchOutcome::Reply {
                    words: [BLK_STATUS_OK, 64, 1, 8, 512, 0, 0, 0],
                    injected_guest_work: false,
                    vm_stopped: false,
                }
            );
            assert_eq!(
                core.dispatch_blk_request(
                    [BLK_OP_WRITE, 0, 1, 0, 0, 0, 0, 0],
                    &mut rt,
                    &mut mem,
                    &mut vcpu,
                    &mut fwd,
                    Some(&mut vmo),
                    &mut idle,
                ),
                BlkDispatchOutcome::Reply {
                    words: status_reply(BLK_STATUS_UNSUPPORTED),
                    injected_guest_work: false,
                    vm_stopped: false,
                }
            );
            assert_eq!(
                core.dispatch_blk_request(
                    [BLK_OP_DISCARD, 0, 1, 0, 0, 0, 0, 0],
                    &mut rt,
                    &mut mem,
                    &mut vcpu,
                    &mut fwd,
                    Some(&mut vmo),
                    &mut idle,
                ),
                BlkDispatchOutcome::Reply {
                    words: status_reply(BLK_STATUS_UNSUPPORTED),
                    injected_guest_work: false,
                    vm_stopped: false,
                }
            );
        }
    }
}
