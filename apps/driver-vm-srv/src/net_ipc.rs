// SPDX-License-Identifier: Apache-2.0
//! Ring-3 `NET_OP_*` L2 Ethernet IPC+VMO server bridging `net-srv` (`VirtioNetClient`)
//! directly into the Driver-Domain VM's VirtIO-MMIO dataplane (`M97`).
//!
//! Pure protocol/dispatch logic lives in [`NetIpcCore`] for host unit testing;
//! guest Ring-3 `Endpoint` + `Vmo` session glue lives under
//! `#[cfg(all(target_arch = "x86_64", target_os = "none"))]`.

use crate::{guest_mem::GuestMem, runtime::DriverDomainRuntime, virtio_mmio::VIRTIO_NET_GSI};

/// `NET_OP_*` wire opcodes matching `apps/net-srv/src/drivers.rs::VirtioNetClient`.
pub const NET_OP_ATTACH_VMO: u64 = 1;
pub const NET_OP_INFO: u64 = 2;
pub const NET_OP_SEND_FRAME: u64 = 3;
pub const NET_OP_RECV_FRAME: u64 = 4;
pub const NET_OP_EXIT: u64 = 5;
pub const NET_OP_RECV_BATCH: u64 = 6;

/// Maximum Ethernet frames returned in a single [`NET_OP_RECV_BATCH`] reply.
pub const MAX_RECV_BATCH_FRAMES: usize = 64;

/// Wire status codes returned in `reply[0]`.
pub const NET_STATUS_OK: u64 = 0;
pub const NET_STATUS_INVALID: u64 = 1;
pub const NET_STATUS_NO_VMO: u64 = 2;
pub const NET_STATUS_BOUNDS: u64 = 3;
pub const NET_STATUS_IO: u64 = 4;

/// `NET_OP_INFO` `reply[3]` chip codes distinguishing Driver-Domain backends.
pub const CHIP_CODE_WIFI_DOMAIN: u64 = 10;
pub const CHIP_CODE_EXOTIC_ETH_DOMAIN: u64 = 11;
pub const CHIP_CODE_VIRTUAL_DOMAIN: u64 = 12;

/// Standard Ethernet II MTU and raw frame bounds (excluding 4-byte FCS).
pub const ETH_MTU: u64 = 1500;
pub const MIN_ETH_FRAME_BYTES: usize = 14;
pub const MAX_ETH_FRAME_BYTES: usize = 1514;

/// Packs a 6-byte MAC address into a little-endian `u64` (`mac[0]` in bits `0..8`).
pub const fn pack_mac(m: [u8; 6]) -> u64 {
    u64::from_le_bytes([m[0], m[1], m[2], m[3], m[4], m[5], 0, 0])
}

/// Unpacks a 6-byte MAC address from the little-endian `u64` wire representation.
pub const fn unpack_mac(packed: u64) -> [u8; 6] {
    let b = packed.to_le_bytes();
    [b[0], b[1], b[2], b[3], b[4], b[5]]
}

/// Maps `DriverDomainReport::net_kind` into the canonical `NET_OP_INFO` `chip_code`.
pub fn chip_code_for_net_kind(net_kind: &str) -> u64 {
    match net_kind {
        "wifi" => CHIP_CODE_WIFI_DOMAIN,
        "exotic-eth" => CHIP_CODE_EXOTIC_ETH_DOMAIN,
        _ => CHIP_CODE_VIRTUAL_DOMAIN,
    }
}

/// Deferred non-blocking `NET_OP_RECV_FRAME` / `NET_OP_RECV_BATCH` state serviced on
/// subsequent VMM event ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingNetRecv {
    pub corr: u64,
    pub vmo_offset: usize,
    pub max_len: usize,
    pub deadline_tick: u64,
    /// `0` for single-frame [`NET_OP_RECV_FRAME`]; `1..=MAX_RECV_BATCH_FRAMES` for [`NET_OP_RECV_BATCH`].
    pub batch_max_frames: usize,
}

/// Outcome of dispatching one decoded `[u64; 8]` `NET_OP_*` request against [`NetIpcCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetDispatchOutcome {
    /// Reply immediately with the encoded 8-word payload.
    Reply([u64; 8]),
    /// Request recorded as [`PendingNetRecv`]; caller must NOT reply yet.
    Pending,
    /// Detach the active VMO, cancel any pending recv, and reply immediately.
    DetachAndReply([u64; 8]),
}

const fn status_reply(status: u64) -> [u64; 8] {
    [status, 0, 0, 0, 0, 0, 0, 0]
}

fn validate_send_range(vmo_offset: u64, len: u64, vmo_len: usize) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| NET_STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| NET_STATUS_BOUNDS)?;
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&count) {
        return Err(NET_STATUS_BOUNDS);
    }
    let end = start.checked_add(count).ok_or(NET_STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(NET_STATUS_BOUNDS);
    }
    Ok((start, count))
}

fn validate_recv_range(
    vmo_offset: u64,
    max_len: u64,
    vmo_len: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| NET_STATUS_BOUNDS)?;
    let count = usize::try_from(max_len).map_err(|_| NET_STATUS_BOUNDS)?;
    if count == 0 {
        return Err(NET_STATUS_BOUNDS);
    }
    let end = start.checked_add(count).ok_or(NET_STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(NET_STATUS_BOUNDS);
    }
    Ok((start, count))
}

fn pack_rx_batch(
    rt: &mut DriverDomainRuntime,
    dst: &mut [u8],
    max_frames: usize,
) -> (usize, usize) {
    let mut offset = 0usize;
    let mut count = 0usize;
    let limit = max_frames.clamp(1, MAX_RECV_BATCH_FRAMES);
    while count < limit {
        let Some(frame_len) = rt.bridge.peek_host_l2_len() else {
            break;
        };
        if frame_len > MAX_ETH_FRAME_BYTES {
            // Pop and drop oversized (> 1514 B) frames so they never HOL-wedge batched RX.
            let _ = rt.bridge.pop_host_l2();
            continue;
        }
        let needed = 2usize.saturating_add(frame_len);
        if offset.saturating_add(needed) > dst.len() {
            break;
        }
        let Some(frame) = rt.bridge.pop_host_l2() else {
            break;
        };
        let flen = frame.len();
        dst[offset..offset + 2].copy_from_slice(&(flen as u16).to_le_bytes());
        dst[offset + 2..offset + 2 + flen].copy_from_slice(&frame);
        offset += 2 + flen;
        count += 1;
    }
    (offset, count)
}

/// Pure host-testable core for the non-blocking `NET_OP_*` L2 Ethernet IPC+VMO bridge.
#[derive(Clone, Debug)]
pub struct NetIpcCore {
    chip_code: u64,
    pending_recv: Option<PendingNetRecv>,
}

impl Default for NetIpcCore {
    fn default() -> Self {
        Self::new(CHIP_CODE_VIRTUAL_DOMAIN)
    }
}

impl NetIpcCore {
    pub const fn new(chip_code: u64) -> Self {
        Self {
            chip_code,
            pending_recv: None,
        }
    }

    pub const fn chip_code(&self) -> u64 {
        self.chip_code
    }

    pub fn set_chip_code(&mut self, chip_code: u64) {
        self.chip_code = chip_code;
    }

    pub const fn pending_recv(&self) -> Option<PendingNetRecv> {
        self.pending_recv
    }

    pub fn cancel_pending(&mut self) -> Option<PendingNetRecv> {
        self.pending_recv.take()
    }

    /// Returns remaining ticks until the active [`PendingNetRecv`] deadline, if any.
    pub fn pending_remaining_ticks(&self, now_tick: u64) -> Option<u64> {
        self.pending_recv
            .map(|p| p.deadline_tick.saturating_sub(now_tick))
    }

    /// Dispatches one `[u64; 8]` `NET_OP_*` request (`NET_OP_INFO`, `NET_OP_SEND_FRAME`,
    /// `NET_OP_RECV_FRAME`, `NET_OP_EXIT`). `NET_OP_ATTACH_VMO` is handled by the Ring-3
    /// VMO session wrapper.
    pub fn dispatch_net_request(
        &mut self,
        corr: u64,
        words: [u64; 8],
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        vmo: Option<&mut [u8]>,
        now_tick: u64,
    ) -> NetDispatchOutcome {
        match words[0] {
            NET_OP_INFO => NetDispatchOutcome::Reply([
                NET_STATUS_OK,
                pack_mac(rt.bus.net.mac),
                ETH_MTU,
                self.chip_code,
                0,
                0,
                0,
                0,
            ]),
            NET_OP_SEND_FRAME => {
                let Some(buf) = vmo else {
                    return NetDispatchOutcome::Reply(status_reply(NET_STATUS_NO_VMO));
                };
                let (start, count) = match validate_send_range(words[1], words[2], buf.len()) {
                    Ok(range) => range,
                    Err(status) => return NetDispatchOutcome::Reply(status_reply(status)),
                };
                rt.bridge
                    .enqueue_host_l2(buf[start..start + count].to_vec());
                let delivered = rt.bridge.flush_to_bus(&mut rt.bus, mem);
                if delivered > 0 && rt.bus.net_irq_pending() {
                    let _ = rt.devices.raise_gsi(VIRTIO_NET_GSI);
                }
                NetDispatchOutcome::Reply([NET_STATUS_OK, count as u64, 0, 0, 0, 0, 0, 0])
            }
            NET_OP_RECV_FRAME => {
                let Some(buf) = vmo else {
                    return NetDispatchOutcome::Reply(status_reply(NET_STATUS_NO_VMO));
                };
                let (start, count) = match validate_recv_range(words[1], words[2], buf.len()) {
                    Ok(range) => range,
                    Err(status) => return NetDispatchOutcome::Reply(status_reply(status)),
                };
                let timeout_ticks = words[3];
                while let Some(frame_len) = rt.bridge.peek_host_l2_len() {
                    if frame_len > MAX_ETH_FRAME_BYTES {
                        // Pop and drop oversized (> 1514 B) frames so they never HOL-wedge RX.
                        let _ = rt.bridge.pop_host_l2();
                        continue;
                    }
                    if frame_len > count {
                        return NetDispatchOutcome::Reply(status_reply(NET_STATUS_BOUNDS));
                    }
                    if let Some(frame) = rt.bridge.pop_host_l2() {
                        buf[start..start + frame.len()].copy_from_slice(&frame);
                        return NetDispatchOutcome::Reply([
                            NET_STATUS_OK,
                            frame.len() as u64,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ]);
                    }
                }
                if timeout_ticks == 0 {
                    return NetDispatchOutcome::Reply([NET_STATUS_OK, 0, 0, 0, 0, 0, 0, 0]);
                }
                if self.pending_recv.is_some() {
                    return NetDispatchOutcome::Reply(status_reply(NET_STATUS_INVALID));
                }
                self.pending_recv = Some(PendingNetRecv {
                    corr,
                    vmo_offset: start,
                    max_len: count,
                    deadline_tick: now_tick.saturating_add(timeout_ticks),
                    batch_max_frames: 0,
                });
                NetDispatchOutcome::Pending
            }
            NET_OP_RECV_BATCH => {
                let Some(buf) = vmo else {
                    return NetDispatchOutcome::Reply(status_reply(NET_STATUS_NO_VMO));
                };
                let (start, cap) = match validate_recv_range(words[1], words[2], buf.len()) {
                    Ok(range) => range,
                    Err(status) => return NetDispatchOutcome::Reply(status_reply(status)),
                };
                if cap < 2 + MAX_ETH_FRAME_BYTES {
                    return NetDispatchOutcome::Reply(status_reply(NET_STATUS_BOUNDS));
                }
                let timeout_ticks = words[3];
                let max_frames = usize::try_from(words[4])
                    .unwrap_or(MAX_RECV_BATCH_FRAMES)
                    .clamp(1, MAX_RECV_BATCH_FRAMES);
                let (bytes_written, frame_count) =
                    pack_rx_batch(rt, &mut buf[start..start + cap], max_frames);
                if frame_count > 0 || timeout_ticks == 0 {
                    return NetDispatchOutcome::Reply([
                        NET_STATUS_OK,
                        bytes_written as u64,
                        frame_count as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ]);
                }
                if self.pending_recv.is_some() {
                    return NetDispatchOutcome::Reply(status_reply(NET_STATUS_INVALID));
                }
                self.pending_recv = Some(PendingNetRecv {
                    corr,
                    vmo_offset: start,
                    max_len: cap,
                    deadline_tick: now_tick.saturating_add(timeout_ticks),
                    batch_max_frames: max_frames,
                });
                NetDispatchOutcome::Pending
            }
            NET_OP_EXIT => {
                self.pending_recv = None;
                NetDispatchOutcome::DetachAndReply(status_reply(NET_STATUS_OK))
            }
            _ => NetDispatchOutcome::Reply(status_reply(NET_STATUS_INVALID)),
        }
    }

    /// Completes an active [`PendingNetRecv`] as soon as a guest L2 frame arrives in
    /// `rt.bridge` or when `now_tick >= deadline_tick` (returning `[0, 0, ..]`).
    pub fn poll_pending_recv(
        &mut self,
        rt: &mut DriverDomainRuntime,
        vmo: Option<&mut [u8]>,
        now_tick: u64,
    ) -> Option<(u64, [u64; 8])> {
        let pending = self.pending_recv?;
        let Some(buf) = vmo else {
            self.pending_recv = None;
            return Some((pending.corr, status_reply(NET_STATUS_NO_VMO)));
        };
        if pending.batch_max_frames > 0 {
            let Some(dst) = buf.get_mut(pending.vmo_offset..pending.vmo_offset + pending.max_len)
            else {
                self.pending_recv = None;
                return Some((pending.corr, status_reply(NET_STATUS_BOUNDS)));
            };
            let (bytes_written, frame_count) = pack_rx_batch(rt, dst, pending.batch_max_frames);
            if frame_count > 0 {
                self.pending_recv = None;
                return Some((
                    pending.corr,
                    [
                        NET_STATUS_OK,
                        bytes_written as u64,
                        frame_count as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                ));
            }
            if now_tick >= pending.deadline_tick {
                self.pending_recv = None;
                return Some((pending.corr, [NET_STATUS_OK, 0, 0, 0, 0, 0, 0, 0]));
            }
            return None;
        }
        while let Some(frame_len) = rt.bridge.peek_host_l2_len() {
            if frame_len > MAX_ETH_FRAME_BYTES {
                // Pop and drop oversized (> 1514 B) frames without wedging deferred RX.
                let _ = rt.bridge.pop_host_l2();
                continue;
            }
            self.pending_recv = None;
            let fits = frame_len <= pending.max_len
                && pending
                    .vmo_offset
                    .checked_add(frame_len)
                    .is_some_and(|end| end <= buf.len());
            if !fits {
                return Some((pending.corr, status_reply(NET_STATUS_BOUNDS)));
            }
            if let Some(frame) = rt.bridge.pop_host_l2() {
                buf[pending.vmo_offset..pending.vmo_offset + frame.len()].copy_from_slice(&frame);
                return Some((
                    pending.corr,
                    [NET_STATUS_OK, frame.len() as u64, 0, 0, 0, 0, 0, 0],
                ));
            }
        }
        if now_tick >= pending.deadline_tick {
            self.pending_recv = None;
            return Some((pending.corr, [NET_STATUS_OK, 0, 0, 0, 0, 0, 0, 0]));
        }
        None
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::ipc_reply::{OutboundReplyQueue, ReplyDelivery, try_send_endpoint};
    use rustic_sdk::{
        Error,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::Endpoint,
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
            return status_reply(NET_STATUS_INVALID);
        }
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            return status_reply(NET_STATUS_INVALID);
        };
        let active_bytes = if vmo_bytes == 0 {
            mapping.len()
        } else {
            let Ok(requested) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return status_reply(NET_STATUS_BOUNDS);
            };
            if requested > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return status_reply(NET_STATUS_BOUNDS);
            }
            requested
        };
        if active_bytes == 0 {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return status_reply(NET_STATUS_BOUNDS);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes,
        });
        [NET_STATUS_OK, active_bytes as u64, 0, 0, 0, 0, 0, 0]
    }

    /// Ring-3 non-blocking `NET_OP_*` IPC+VMO server bound to `net_ep`.
    pub struct GuestNetIpcServer {
        endpoint: Option<Endpoint>,
        vmo: Option<AttachedVmo>,
        core: NetIpcCore,
        outbound: OutboundReplyQueue,
    }

    impl GuestNetIpcServer {
        pub fn new(endpoint: Option<Endpoint>, chip_code: u64) -> Self {
            Self {
                endpoint,
                vmo: None,
                core: NetIpcCore::new(chip_code),
                outbound: OutboundReplyQueue::new(),
            }
        }

        pub fn token(&self) -> Option<u64> {
            self.endpoint.as_ref().map(Endpoint::token)
        }

        pub fn is_open(&self) -> bool {
            self.endpoint.is_some()
        }

        pub fn cancel_pending_for_restart(&mut self) {
            let _ = self.core.cancel_pending();
        }

        pub fn pending_remaining_ticks(&self, now_tick: u64) -> Option<u64> {
            match (
                self.core.pending_remaining_ticks(now_tick),
                self.outbound.pending_remaining_ticks(),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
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

        /// Completes a deferred `NET_OP_RECV_FRAME` if a guest L2 frame arrived or deadline elapsed.
        pub fn poll_pending(&mut self, rt: &mut DriverDomainRuntime, now_tick: u64) {
            self.flush_outbound(now_tick);
            if self.endpoint.is_none() {
                return;
            }
            let vmo_slice = self.vmo.as_mut().and_then(AttachedVmo::slice_mut);
            if let Some((corr, reply)) = self.core.poll_pending_recv(rt, vmo_slice, now_tick) {
                self.deliver_reply(corr, reply, now_tick);
            }
        }

        /// Drains all immediately available `NET_OP_*` requests without blocking the VMM loop.
        ///
        /// Returns `true` if at least one host-to-guest L2 frame was delivered into `rt`.
        pub fn poll_requests(
            &mut self,
            rt: &mut DriverDomainRuntime,
            mem: &mut dyn GuestMem,
            now_tick: u64,
        ) -> bool {
            self.poll_pending(rt, now_tick);
            let mut injected = false;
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
                    self.deliver_reply(corr, status_reply(NET_STATUS_INVALID), now_tick);
                    continue;
                };

                if words[0] == NET_OP_ATTACH_VMO {
                    let _ = self.core.cancel_pending();
                    let reply = attach_vmo(&mut self.vmo, words[1], words[2]);
                    self.deliver_reply(corr, reply, now_tick);
                    continue;
                }

                let vmo_slice = self.vmo.as_mut().and_then(AttachedVmo::slice_mut);
                match self
                    .core
                    .dispatch_net_request(corr, words, rt, mem, vmo_slice, now_tick)
                {
                    NetDispatchOutcome::Reply(reply) => {
                        if words[0] == NET_OP_SEND_FRAME && reply[0] == NET_STATUS_OK {
                            injected = true;
                        }
                        self.deliver_reply(corr, reply, now_tick);
                    }
                    NetDispatchOutcome::Pending => {}
                    NetDispatchOutcome::DetachAndReply(reply) => {
                        if let Some(attached) = self.vmo.take() {
                            attached.detach();
                        }
                        self.deliver_reply(corr, reply, now_tick);
                    }
                }
            }
            injected
        }

        pub fn close(&mut self) {
            self.outbound.clear();
            let _ = self.core.cancel_pending();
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
pub use guest::GuestNetIpcServer;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        devices::PlatformDevices,
        guest_mem::SliceGuestMem,
        protocol::DriverDomainReport,
        virtio_mmio::{
            DEFAULT_VIRTIO_MAC, VIRTIO_MMIO_NET_BASE, VIRTIO_NET_GSI, VIRTIO_NET_HDR_LEN,
            VirtioMmioBus,
        },
    };
    use alloc::vec;
    use rustic_sdk::vm::VmVcpuState;

    fn setup_virtio_net_rt(ram: &mut [u8]) -> DriverDomainRuntime {
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
        let mut devices = PlatformDevices::new();
        // Route IOAPIC GSI 5 -> vector 0x35 (unmasked).
        devices
            .ioapic
            .mmio_write(0x00, 0x10 + u32::from(VIRTIO_NET_GSI) * 2);
        devices.ioapic.mmio_write(0x10, 0x35);

        let mut mem = SliceGuestMem::new(ram);
        for (q, base) in [(0u32, 0x4000u32), (1u32, 0x8000u32)] {
            for (off, val) in [
                (0x30, q),
                (0x38, 4),
                (0x80, base),
                (0x90, base + 0x1000),
                (0xA0, base + 0x2000),
                (0x44, 1),
            ] {
                assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + off, 4, val, &mut mem));
            }
        }
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x70, 4, 0x04, &mut mem));

        // Arm RX descriptor 0 (writable, 2048B at 0x1_0000).
        assert!(mem.write_u64(0x4000, 0x1_0000));
        assert!(mem.write_u32(0x4008, 2048));
        assert!(mem.write_u16(0x400C, 2)); // VIRTQ_DESC_F_WRITE
        assert!(mem.write_u16(0x5002, 1));

        DriverDomainRuntime::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            bus,
            devices,
            DriverDomainReport::default(),
        )
    }

    fn guest_send_l2_frame(rt: &mut DriverDomainRuntime, mem: &mut dyn GuestMem, eth: &[u8]) {
        let tx_buf = 0x1_4000u64;
        assert!(mem.fill_zero(tx_buf, VIRTIO_NET_HDR_LEN));
        assert!(mem.write_bytes(tx_buf + VIRTIO_NET_HDR_LEN as u64, eth));
        assert!(mem.write_u64(0x8000, tx_buf));
        assert!(mem.write_u32(0x8008, (VIRTIO_NET_HDR_LEN + eth.len()) as u32));
        assert!(mem.write_u16(0x800C, 0));
        let cur_avail = mem.read_u16(0x9002).unwrap_or(0);
        assert!(mem.write_u16(0x9004 + u64::from(cur_avail % 4) * 2, 0));
        assert!(mem.write_u16(0x9002, cur_avail.wrapping_add(1)));
        assert!(rt.bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x50, 4, 1, mem));
        rt.pump_dataplane(mem);
    }

    #[test]
    fn net_info_mac_pack_and_chip_codes_match_protocol() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_virtio_net_rt(&mut ram);
        let mut mem = SliceGuestMem::new(&mut ram);

        assert_eq!(chip_code_for_net_kind("wifi"), CHIP_CODE_WIFI_DOMAIN);
        assert_eq!(
            chip_code_for_net_kind("exotic-eth"),
            CHIP_CODE_EXOTIC_ETH_DOMAIN
        );
        assert_eq!(chip_code_for_net_kind("virtual"), CHIP_CODE_VIRTUAL_DOMAIN);
        assert_eq!(chip_code_for_net_kind("none"), CHIP_CODE_VIRTUAL_DOMAIN);

        let mut core = NetIpcCore::new(CHIP_CODE_WIFI_DOMAIN);
        let out = core.dispatch_net_request(
            1,
            [NET_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            None,
            0,
        );
        assert_eq!(
            out,
            NetDispatchOutcome::Reply([
                NET_STATUS_OK,
                pack_mac(DEFAULT_VIRTIO_MAC),
                ETH_MTU,
                CHIP_CODE_WIFI_DOMAIN,
                0,
                0,
                0,
                0,
            ])
        );
        assert_eq!(unpack_mac(pack_mac(DEFAULT_VIRTIO_MAC)), DEFAULT_VIRTIO_MAC);
    }

    #[test]
    fn send_frame_validates_vmo_bounds_delivers_to_virtio_and_raises_gsi5() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_virtio_net_rt(&mut ram);
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut core = NetIpcCore::new(CHIP_CODE_EXOTIC_ETH_DOMAIN);
        let mut vmo = vec![0u8; 8192];

        // Missing VMO -> NET_STATUS_NO_VMO.
        assert_eq!(
            core.dispatch_net_request(
                1,
                [NET_OP_SEND_FRAME, 0, 60, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                None,
                10,
            ),
            NetDispatchOutcome::Reply(status_reply(NET_STATUS_NO_VMO))
        );

        // Short (<14), oversized (>1514), and VMO overflow -> NET_STATUS_BOUNDS.
        for (off, len) in [(0, 13), (0, 1515), (8180, 60)] {
            assert_eq!(
                core.dispatch_net_request(
                    2,
                    [NET_OP_SEND_FRAME, off, len, 0, 0, 0, 0, 0],
                    &mut rt,
                    &mut mem,
                    Some(&mut vmo),
                    10,
                ),
                NetDispatchOutcome::Reply(status_reply(NET_STATUS_BOUNDS))
            );
        }

        // Valid Ethernet frame reaches guest RX ring + raises IOAPIC GSI 5 (vector 0x35)!
        let mut frame = vec![0xABu8; 64];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        vmo[128..192].copy_from_slice(&frame);

        let reply = core.dispatch_net_request(
            3,
            [NET_OP_SEND_FRAME, 128, 64, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            10,
        );
        assert_eq!(
            reply,
            NetDispatchOutcome::Reply([NET_STATUS_OK, 64, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(rt.bus.stats().rx_frames, 1);
        assert_eq!(rt.bridge.stats().l2_rx_frames, 1);
        assert!(rt.devices.lapic.has_deliverable_vector());
        assert_eq!(rt.devices.lapic.pop_deliverable_vector(), Some(0x35));

        let mut guest_rx = vec![0u8; 64];
        assert!(mem.read_bytes(0x1_0000 + VIRTIO_NET_HDR_LEN as u64, &mut guest_rx));
        assert_eq!(guest_rx, frame);
    }

    #[test]
    fn recv_frame_supports_immediate_deferred_wakeup_timeout_bounds_and_exit() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_virtio_net_rt(&mut ram);
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut core = NetIpcCore::new(CHIP_CODE_WIFI_DOMAIN);
        let mut vmo = vec![0u8; 8192];

        // Non-blocking empty recv (timeout = 0) returns [OK, 0] immediately.
        assert_eq!(
            core.dispatch_net_request(
                10,
                [NET_OP_RECV_FRAME, 4096, 1514, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                100,
            ),
            NetDispatchOutcome::Reply([NET_STATUS_OK, 0, 0, 0, 0, 0, 0, 0])
        );

        // Blocking recv with timeout > 0 registers PendingNetRecv without blocking!
        assert_eq!(
            core.dispatch_net_request(
                11,
                [NET_OP_RECV_FRAME, 4096, 1514, 5, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                100,
            ),
            NetDispatchOutcome::Pending
        );
        assert_eq!(core.pending_remaining_ticks(102), Some(3));
        assert_eq!(core.poll_pending_recv(&mut rt, Some(&mut vmo), 102), None);

        // Guest sends an ARP L2 frame -> poll_pending_recv completes immediately on tick 103!
        let mut arp = vec![0x55u8; 42];
        arp[0..6].fill(0xFF);
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        guest_send_l2_frame(&mut rt, &mut mem, &arp);

        let completed = core.poll_pending_recv(&mut rt, Some(&mut vmo), 103);
        assert_eq!(completed, Some((11, [NET_STATUS_OK, 42, 0, 0, 0, 0, 0, 0])));
        assert_eq!(&vmo[4096..4096 + 42], arp.as_slice());
        assert_eq!(core.pending_recv(), None);

        // Deferred recv times out cleanly with [OK, 0] at deadline_tick.
        assert_eq!(
            core.dispatch_net_request(
                12,
                [NET_OP_RECV_FRAME, 4096, 1514, 4, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                200,
            ),
            NetDispatchOutcome::Pending
        );
        assert_eq!(core.poll_pending_recv(&mut rt, Some(&mut vmo), 203), None);
        assert_eq!(
            core.poll_pending_recv(&mut rt, Some(&mut vmo), 204),
            Some((12, [NET_STATUS_OK, 0, 0, 0, 0, 0, 0, 0]))
        );

        // Undersized max_len returns BOUNDS and preserves the frame for a properly sized recv.
        guest_send_l2_frame(&mut rt, &mut mem, &arp);
        assert_eq!(
            core.dispatch_net_request(
                13,
                [NET_OP_RECV_FRAME, 4096, 20, 5, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                300,
            ),
            NetDispatchOutcome::Reply(status_reply(NET_STATUS_BOUNDS))
        );
        assert_eq!(
            core.dispatch_net_request(
                14,
                [NET_OP_RECV_FRAME, 4096, 1514, 5, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                300,
            ),
            NetDispatchOutcome::Reply([NET_STATUS_OK, 42, 0, 0, 0, 0, 0, 0])
        );

        // NET_OP_EXIT cancels any pending recv and asks caller to detach VMO.
        assert_eq!(
            core.dispatch_net_request(
                15,
                [NET_OP_RECV_FRAME, 4096, 1514, 10, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                400,
            ),
            NetDispatchOutcome::Pending
        );
        assert_eq!(
            core.dispatch_net_request(
                16,
                [NET_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                401,
            ),
            NetDispatchOutcome::DetachAndReply(status_reply(NET_STATUS_OK))
        );
        assert_eq!(core.pending_recv(), None);
    }

    #[test]
    fn oversized_frame_in_queue_is_popped_and_dropped_without_hol_wedge() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_virtio_net_rt(&mut ram);
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut core = NetIpcCore::new(CHIP_CODE_WIFI_DOMAIN);
        let mut vmo = vec![0u8; 8192];

        // Inject an oversized 1518-byte frame ahead of a normal 42-byte ARP frame.
        rt.bridge
            .push_raw_guest_to_host_l2_for_test(vec![0xEE; 1518]);
        let mut arp = vec![0x42u8; 42];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        guest_send_l2_frame(&mut rt, &mut mem, &arp);

        // Standard 1514-byte recv skips the 1518-byte frame and returns the 42-byte ARP cleanly.
        assert_eq!(
            core.dispatch_net_request(
                50,
                [
                    NET_OP_RECV_FRAME,
                    0,
                    MAX_ETH_FRAME_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0
                ],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                10,
            ),
            NetDispatchOutcome::Reply([NET_STATUS_OK, 42, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(&vmo[..42], arp.as_slice());

        // Same pop+drop guarantee for deferred PendingNetRecv!
        assert_eq!(
            core.dispatch_net_request(
                51,
                [
                    NET_OP_RECV_FRAME,
                    0,
                    MAX_ETH_FRAME_BYTES as u64,
                    5,
                    0,
                    0,
                    0,
                    0
                ],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                20,
            ),
            NetDispatchOutcome::Pending
        );
        rt.bridge
            .push_raw_guest_to_host_l2_for_test(vec![0xDD; 1600]);
        assert_eq!(core.poll_pending_recv(&mut rt, Some(&mut vmo), 21), None);
        guest_send_l2_frame(&mut rt, &mut mem, &arp);
        assert_eq!(
            core.poll_pending_recv(&mut rt, Some(&mut vmo), 22),
            Some((51, [NET_STATUS_OK, 42, 0, 0, 0, 0, 0, 0]))
        );
    }

    #[test]
    fn recv_batch_packs_multiple_frames_skips_oversize_and_supports_deferred_wakeup() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_virtio_net_rt(&mut ram);
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut core = NetIpcCore::new(CHIP_CODE_WIFI_DOMAIN);
        let mut vmo = vec![0u8; 16_384];

        let mut f1 = vec![0x11u8; 64];
        f1[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let mut f2 = vec![0x22u8; 120];
        f2[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        rt.bridge
            .push_raw_guest_to_host_l2_for_test(vec![0xFF; 1600]);
        guest_send_l2_frame(&mut rt, &mut mem, &f1);
        guest_send_l2_frame(&mut rt, &mut mem, &f2);

        let expected_bytes = (2 + f1.len() + 2 + f2.len()) as u64;
        assert_eq!(
            core.dispatch_net_request(
                60,
                [NET_OP_RECV_BATCH, 4096, 8192, 0, 16, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                10,
            ),
            NetDispatchOutcome::Reply([NET_STATUS_OK, expected_bytes, 2, 0, 0, 0, 0, 0])
        );
        let len1 = u16::from_le_bytes([vmo[4096], vmo[4097]]) as usize;
        assert_eq!(len1, 64);
        assert_eq!(&vmo[4098..4098 + 64], f1.as_slice());
        let off2 = 4098 + 64;
        let len2 = u16::from_le_bytes([vmo[off2], vmo[off2 + 1]]) as usize;
        assert_eq!(len2, 120);
        assert_eq!(&vmo[off2 + 2..off2 + 2 + 120], f2.as_slice());

        // Deferred batch recv waits when empty and drains both arriving frames in one reply.
        assert_eq!(
            core.dispatch_net_request(
                61,
                [NET_OP_RECV_BATCH, 4096, 8192, 5, 16, 0, 0, 0],
                &mut rt,
                &mut mem,
                Some(&mut vmo),
                20,
            ),
            NetDispatchOutcome::Pending
        );
        assert_eq!(core.poll_pending_recv(&mut rt, Some(&mut vmo), 21), None);
        guest_send_l2_frame(&mut rt, &mut mem, &f1);
        guest_send_l2_frame(&mut rt, &mut mem, &f2);
        assert_eq!(
            core.poll_pending_recv(&mut rt, Some(&mut vmo), 22),
            Some((61, [NET_STATUS_OK, expected_bytes, 2, 0, 0, 0, 0, 0]))
        );
    }
}
