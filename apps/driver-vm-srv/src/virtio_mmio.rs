// SPDX-License-Identifier: Apache-2.0
//! OASIS VirtIO 1.2 MMIO (`virtio-net` + `virtio-console`) split-virtqueue transport
//! backed by scatter-gather [`crate::guest_mem::GuestMem`] (`M79`/`M95`).

use alloc::{collections::VecDeque, format, string::String, vec, vec::Vec};
use rustic_sdk::vm::VmVcpuState;

use crate::guest_mem::{GuestMem, SliceGuestMem};
pub use crate::mmio_decode::MmioError;
pub use crate::virtio_blk::{VIRTIO_BLK_GSI, VIRTIO_DEV_BLK, VIRTIO_MMIO_BLK_BASE, VirtioMmioBlk};
pub use crate::virtio_fs::{
    DEFAULT_FS_TAG, VIRTIO_DEV_FS, VIRTIO_FS_GSI, VIRTIO_MMIO_FS_BASE, VirtioFsBackend,
    VirtioMmioFs,
};
pub use crate::virtio_input::{
    VIRTIO_DEV_INPUT, VIRTIO_INPUT_GSI, VIRTIO_MMIO_INPUT_BASE, VirtioMmioInput,
};
pub use crate::virtio_snd::{VIRTIO_DEV_SND, VIRTIO_MMIO_SND_BASE, VIRTIO_SND_GSI, VirtioMmioSnd};
pub use crate::virtio_vsock::{
    VIRTIO_DEV_VSOCK, VIRTIO_MMIO_VSOCK_BASE, VIRTIO_VSOCK_GSI, VSOCK_GUEST_CID, VSOCK_HOST_CID,
    VSOCK_PORT_APP_CTRL, VSOCK_PORT_CLIPBOARD, VSOCK_PORT_WAYLAND, VirtioMmioVsock,
};

pub const VIRTIO_MMIO_NET_BASE: u64 = 0xD000_0000;
pub const VIRTIO_MMIO_CONSOLE_BASE: u64 = 0xD000_1000;
pub const VIRTIO_MMIO_SLOT_SIZE: u64 = 0x1000;
/// I/O APIC GSI wired to `virtio-net` (`0xD000_0000`), matching `DEFAULT_CMDLINE`.
pub const VIRTIO_NET_GSI: u8 = 5;
/// I/O APIC GSI wired to `virtio-console` (`0xD000_1000`), matching `DEFAULT_CMDLINE`.
pub const VIRTIO_CONSOLE_GSI: u8 = 6;
pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;
pub const VIRTIO_MMIO_VERSION: u32 = 2;
pub const VIRTIO_DEV_NET: u32 = 1;
pub const VIRTIO_DEV_CONSOLE: u32 = 3;
pub const VIRTIO_VENDOR_RUSTIC: u32 = 0x5255_5354;
pub const VIRTIO_NET_HDR_LEN: usize = 12;
pub const DEFAULT_VIRTIO_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x44, 0x01];

const HOST_BRIDGE_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x00, 0x01];
pub(crate) const VIRTQ_MAX_SIZE: u16 = 256;
pub(crate) const VIRTQ_DESC_F_NEXT: u16 = 1;
pub(crate) const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTIO_STATUS_DRIVER_OK: u32 = 0x04;
const VIRTIO_NET_F_LO: u32 = (1 << 5) | (1 << 16); // F_MAC | F_STATUS
const MAX_PACKET_BYTES: usize = 2048;
const MAX_CONSOLE_BUF: usize = 32 * 1024;
const MAX_CONSOLE_RX_CHUNK: usize = 512;

/// Summary counters and link metadata exposed by [`VirtioMmioBus::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioMmioStats {
    pub mmio_reads: u64,
    pub mmio_writes: u64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub driver_ok: bool,
    pub mac: [u8; 6],
}

/// OASIS VirtIO 1.2 split virtqueue state operating over scatter-gather [`GuestMem`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtQueueState {
    pub num: u16,
    pub ready: bool,
    pub desc_gpa: u64,
    pub driver_gpa: u64,
    pub device_gpa: u64,
    pub last_avail_idx: u16,
    pub used_idx: u16,
}

impl VirtQueueState {
    pub(crate) fn pop_avail(&mut self, mem: &dyn GuestMem) -> Option<u16> {
        if !self.ready || self.num == 0 || self.num > VIRTQ_MAX_SIZE {
            return None;
        }
        let avail = mem.read_u16(self.driver_gpa.checked_add(2)?)?;
        let off = (avail != self.last_avail_idx)
            .then(|| 4 + u64::from(self.last_avail_idx % self.num) * 2)?;
        let head = mem.read_u16(self.driver_gpa.checked_add(off)?)?;
        (head < self.num).then(|| {
            self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
            head
        })
    }

    pub(crate) fn read_desc(&self, mem: &dyn GuestMem, idx: u16) -> Option<(u64, u32, u16, u16)> {
        if idx >= self.num {
            return None;
        }
        let mut d = [0u8; 16];
        let gpa = self.desc_gpa.checked_add(u64::from(idx) * 16)?;
        if !mem.read_bytes(gpa, &mut d) {
            return None;
        }
        Some((
            u64::from_le_bytes(d[0..8].try_into().ok()?),
            u32::from_le_bytes(d[8..12].try_into().ok()?),
            u16::from_le_bytes(d[12..14].try_into().ok()?),
            u16::from_le_bytes(d[14..16].try_into().ok()?),
        ))
    }

    pub(crate) fn push_used(&mut self, mem: &mut dyn GuestMem, head: u16, len: u32) -> Option<()> {
        let off = 4 + u64::from(self.used_idx % self.num) * 8;
        let (e, idx) = (
            self.device_gpa.checked_add(off)?,
            self.device_gpa.checked_add(2)?,
        );
        let ([h0, h1, h2, h3], [l0, l1, l2, l3]) =
            (u32::from(head).to_le_bytes(), len.to_le_bytes());
        mem.write_bytes(e, &[h0, h1, h2, h3, l0, l1, l2, l3])
            .then_some(())?;
        self.used_idx = self.used_idx.wrapping_add(1);
        mem.write_u16(idx, self.used_idx).then_some(())
    }

    pub(crate) fn chain_bufs(
        &self,
        mem: &dyn GuestMem,
        head: u16,
        want_write: bool,
    ) -> Vec<(u64, usize)> {
        let (mut bufs, mut idx) = (Vec::new(), head);
        for _ in 0..self.num {
            let Some((addr, len, flags, next)) = self.read_desc(mem, idx) else {
                break;
            };
            if ((flags & VIRTQ_DESC_F_WRITE) != 0) == want_write && len > 0 {
                bufs.push((addr, len as usize));
            }
            if (flags & VIRTQ_DESC_F_NEXT) == 0 {
                break;
            }
            idx = next;
        }
        bufs
    }

    pub(crate) fn write_mmio_reg(&mut self, offset: u64, val: u32) {
        match offset {
            0x038 => self.num = (val as u16).min(VIRTQ_MAX_SIZE),
            0x044 => self.ready = (val & 1) != 0,
            0x080 | 0x084 | 0x090 | 0x094 | 0x0A0 | 0x0A4 => {
                let f = match (offset - 0x080) >> 4 {
                    0 => &mut self.desc_gpa,
                    1 => &mut self.driver_gpa,
                    _ => &mut self.device_gpa,
                };
                let sh = ((offset & 4) * 8) as u32;
                *f = (*f & !(0xFFFF_FFFFu64 << sh)) | (u64::from(val) << sh);
            }
            _ => {}
        }
    }

    pub(crate) fn read_segs(
        mem: &dyn GuestMem,
        segs: &[(u64, usize)],
        max_bytes: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for &(addr, len) in segs {
            let take = len.min(max_bytes.saturating_sub(out.len()));
            if take == 0 {
                break;
            }
            let prev = out.len();
            out.resize(prev + take, 0);
            if !mem.read_bytes(addr, &mut out[prev..prev + take]) {
                out.truncate(prev);
                break;
            }
        }
        out
    }

    pub(crate) fn write_segs(mem: &mut dyn GuestMem, segs: &[(u64, usize)], data: &[u8]) -> u32 {
        let mut off = 0usize;
        for &(addr, len) in segs {
            let take = len.min(data.len().saturating_sub(off));
            if take == 0 || !mem.write_bytes(addr, &data[off..off + take]) {
                break;
            }
            off += take;
        }
        u32::try_from(off).unwrap_or(0)
    }

    fn consume_tx(&mut self, mem: &mut dyn GuestMem, max_bytes: usize) -> Option<Vec<u8>> {
        let head = self.pop_avail(mem)?;
        let mut out = Vec::new();
        for (addr, len) in self.chain_bufs(mem, head, false) {
            let n = len.min(max_bytes.saturating_sub(out.len()));
            if n == 0 {
                continue;
            }
            let prev = out.len();
            out.resize(prev + n, 0);
            if !mem.read_bytes(addr, &mut out[prev..prev + n]) {
                out.truncate(prev);
            }
        }
        let _ = self.push_used(mem, head, 0);
        Some(out)
    }

    fn deliver_rx(&mut self, mem: &mut dyn GuestMem, data: &[u8]) -> Option<u32> {
        let head = self.pop_avail(mem)?;
        let mut w = 0usize;
        for (addr, len) in self.chain_bufs(mem, head, true) {
            let n = len.min(data.len().saturating_sub(w));
            if n > 0 && mem.write_bytes(addr, &data[w..w + n]) {
                w += n;
            }
        }
        let w32 = u32::try_from(w).unwrap_or(0);
        self.push_used(mem, head, w32).map(|()| w32)
    }
}

#[derive(Clone, Debug, Default)]
struct VirtioMmioTransport {
    queues: [VirtQueueState; 2],
    status: u32,
    interrupt_status: u32,
    feat_sel: [u32; 2],
    drv_feat: [u32; 2],
    queue_sel: u32,
}

impl VirtioMmioTransport {
    fn read(&self, dev_id: u32, feat_lo: u32, cfg: &[u8], off: u64, size: u8) -> u32 {
        match off {
            0x000 => VIRTIO_MMIO_MAGIC,
            0x004 => VIRTIO_MMIO_VERSION,
            0x008 => dev_id,
            0x00C => VIRTIO_VENDOR_RUSTIC,
            0x010 => [feat_lo, 1]
                .get(self.feat_sel[0] as usize)
                .copied()
                .unwrap_or(0),
            0x034 => u32::from(self.queue_sel < 2) * u32::from(VIRTQ_MAX_SIZE),
            0x044 => self
                .queues
                .get(self.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            0x060 => self.interrupt_status,
            0x070 => self.status,
            0x100..=0x1FF => {
                let s = (off - 0x100) as usize;
                let n = usize::from(size.clamp(1, 4));
                let g = |i| {
                    if i < n {
                        cfg.get(s + i).copied().unwrap_or(0)
                    } else {
                        0
                    }
                };
                u32::from_le_bytes([g(0), g(1), g(2), g(3)])
            }
            _ => 0,
        }
    }

    fn write(&mut self, off: u64, val: u32) -> Option<u32> {
        match off {
            0x014 => self.feat_sel[0] = val,
            0x020 if (self.feat_sel[1] as usize) < 2 => {
                self.drv_feat[self.feat_sel[1] as usize] = val
            }
            0x024 => self.feat_sel[1] = val,
            0x030 => self.queue_sel = val,
            0x050 => return Some(val),
            0x064 => self.interrupt_status &= !val,
            0x070 if val == 0 => *self = Self::default(),
            0x070 => self.status = val,
            0x038 | 0x044 | 0x080 | 0x084 | 0x090 | 0x094 | 0x0A0 | 0x0A4 => {
                let q = self.queues.get_mut(self.queue_sel as usize)?;
                match off {
                    0x038 => q.num = (val as u16).min(VIRTQ_MAX_SIZE),
                    0x044 => q.ready = (val & 1) != 0,
                    _ => {
                        let f: &mut u64 = [&mut q.desc_gpa, &mut q.driver_gpa, &mut q.device_gpa]
                            .into_iter()
                            .nth(((off - 0x080) >> 4) as usize)?;
                        let sh = ((off & 4) * 8) as u32;
                        *f = (*f & !(0xFFFF_FFFFu64 << sh)) | (u64::from(val) << sh);
                    }
                }
            }
            _ => {}
        }
        None
    }
}

/// OASIS VirtIO 1.2 MMIO Network Device (`DeviceID = 1`, Queue 0 = RX, Queue 1 = TX).
#[derive(Clone, Debug)]
pub struct VirtioMmioNet {
    transport: VirtioMmioTransport,
    pub mac: [u8; 6],
    pub auto_loopback_reply: bool,
    tx_frames: Vec<Vec<u8>>,
    rx_pending: VecDeque<Vec<u8>>,
    tx_count: u64,
    rx_count: u64,
}

impl Default for VirtioMmioNet {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioMmioNet {
    pub fn new() -> Self {
        Self {
            transport: VirtioMmioTransport::default(),
            mac: DEFAULT_VIRTIO_MAC,
            auto_loopback_reply: true,
            tx_frames: Vec::new(),
            rx_pending: VecDeque::new(),
            tx_count: 0,
            rx_count: 0,
        }
    }

    pub const fn interrupt_pending(&self) -> bool {
        self.transport.interrupt_status != 0
    }

    pub fn take_tx_frames(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.tx_frames)
    }

    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        if !frame.is_empty() && frame.len() <= MAX_PACKET_BYTES {
            self.rx_pending.push_back(frame);
        }
    }

    pub fn flush_rx_to_guest(&mut self, mem: &mut dyn GuestMem) -> u64 {
        let mut n = 0u64;
        while let Some(frame) = self.rx_pending.front() {
            let mut pkt = vec![0u8; VIRTIO_NET_HDR_LEN + frame.len()];
            pkt[VIRTIO_NET_HDR_LEN..].copy_from_slice(frame);
            if self.transport.queues[0].deliver_rx(mem, &pkt).is_none() {
                break;
            }
            self.rx_pending.pop_front();
            self.rx_count = self.rx_count.saturating_add(1);
            self.transport.interrupt_status |= 1;
            n += 1;
        }
        n
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        let mut cfg = [0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0xDC, 0x05];
        cfg[0..6].copy_from_slice(&self.mac);
        self.transport
            .read(VIRTIO_DEV_NET, VIRTIO_NET_F_LO, &cfg, offset, size)
    }

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, mem: &mut dyn GuestMem) {
        let Some(q) = self.transport.write(offset, val) else {
            return;
        };
        if q == 1 {
            while let Some(raw) = self.transport.queues[1].consume_tx(mem, MAX_PACKET_BYTES) {
                if raw.len() > VIRTIO_NET_HDR_LEN {
                    let frame = raw[VIRTIO_NET_HDR_LEN..].to_vec();
                    if self.auto_loopback_reply && self.rx_pending.is_empty() {
                        self.rx_pending
                            .push_back(build_loopback_reply(&frame, self.mac));
                    }
                    self.tx_frames.push(frame);
                    self.tx_count = self.tx_count.saturating_add(1);
                }
                self.transport.interrupt_status |= 1;
            }
        }
        if q <= 1 {
            let _ = self.flush_rx_to_guest(mem);
        }
    }
}

/// OASIS VirtIO 1.2 MMIO Console Device (`DeviceID = 3`, Queue 0 = RX, Queue 1 = TX).
#[derive(Clone, Debug, Default)]
pub struct VirtioMmioConsole {
    transport: VirtioMmioTransport,
    tx_bytes: Vec<u8>,
    rx_pending: VecDeque<u8>,
}

impl VirtioMmioConsole {
    pub const fn interrupt_pending(&self) -> bool {
        self.transport.interrupt_status != 0
    }

    pub fn take_tx_bytes(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.tx_bytes)
    }

    pub fn push_rx_bytes(&mut self, bytes: &[u8]) {
        let cap = MAX_CONSOLE_BUF.saturating_sub(self.rx_pending.len());
        self.rx_pending.extend(bytes.iter().copied().take(cap));
    }

    #[cfg(test)]
    pub(crate) fn take_rx_pending_for_test(&mut self) -> Vec<u8> {
        self.rx_pending.drain(..).collect()
    }

    /// Delivers pending host-to-guest console bytes into Queue 0 descriptors (up to 512
    /// bytes per descriptor chain), sets `interrupt_status |= 1`, and returns total bytes written.
    pub fn flush_rx_to_guest(&mut self, mem: &mut dyn GuestMem) -> usize {
        let mut delivered = 0usize;
        while !self.rx_pending.is_empty() {
            let chunk: Vec<u8> = self
                .rx_pending
                .iter()
                .copied()
                .take(MAX_CONSOLE_RX_CHUNK)
                .collect();
            let Some(written) = self.transport.queues[0].deliver_rx(mem, &chunk) else {
                break;
            };
            let n = (written as usize).min(chunk.len());
            if n == 0 {
                break;
            }
            self.rx_pending.drain(..n);
            self.transport.interrupt_status |= 1;
            delivered = delivered.saturating_add(n);
        }
        delivered
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        let cfg = [80, 0, 25, 0, 1, 0, 0, 0];
        self.transport
            .read(VIRTIO_DEV_CONSOLE, 0, &cfg, offset, size)
    }

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, mem: &mut dyn GuestMem) {
        let Some(q) = self.transport.write(offset, val) else {
            return;
        };
        if q == 0 {
            let _ = self.flush_rx_to_guest(mem);
        } else if q == 1 {
            while let Some(d) = self.transport.queues[1].consume_tx(mem, MAX_CONSOLE_BUF) {
                let cap = MAX_CONSOLE_BUF.saturating_sub(self.tx_bytes.len());
                self.tx_bytes.extend_from_slice(&d[..d.len().min(cap)]);
                self.transport.interrupt_status |= 1;
            }
        }
    }
}

/// Combined VirtIO-MMIO bus hosting `virtio-net` (`0xD000_0000`), `virtio-console` (`0xD000_1000`),
/// `virtio-blk` (`0xD000_2000`), `virtio-snd` (`0xD000_3000`), `virtio-input` (`0xD000_4000`),
/// plus optional App-Domain `virtio-fs` (`0xD000_5000`) and `virtio-vsock` (`0xD000_6000`).
#[derive(Clone, Debug, Default)]
pub struct VirtioMmioBus {
    pub net: VirtioMmioNet,
    pub console: VirtioMmioConsole,
    pub blk: VirtioMmioBlk,
    pub snd: VirtioMmioSnd,
    pub input: VirtioMmioInput,
    pub fs: Option<VirtioMmioFs>,
    pub vsock: Option<VirtioMmioVsock>,
    net_irq_edge: bool,
    console_irq_edge: bool,
    mmio_reads: u64,
    mmio_writes: u64,
}

impl VirtioMmioBus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enable_fs(&mut self, fs: VirtioMmioFs) {
        self.fs = Some(fs);
    }

    pub fn enable_vsock(&mut self, vsock: VirtioMmioVsock) {
        self.vsock = Some(vsock);
    }

    pub fn with_app_domain_devices(mut self, fs: VirtioMmioFs, vsock: VirtioMmioVsock) -> Self {
        self.fs = Some(fs);
        self.vsock = Some(vsock);
        self
    }

    pub fn contains_gpa(&self, gpa: u64) -> bool {
        let Some(rel) = gpa.checked_sub(VIRTIO_MMIO_NET_BASE) else {
            return false;
        };
        match rel / VIRTIO_MMIO_SLOT_SIZE {
            0..=4 => true,
            5 => self.fs.is_some(),
            6 => self.vsock.is_some(),
            _ => false,
        }
    }

    pub const fn net_irq_pending(&self) -> bool {
        self.net.interrupt_pending()
    }

    pub const fn console_irq_pending(&self) -> bool {
        self.console.interrupt_pending()
    }

    /// Consumes a recorded `false -> true` transition of `net_irq_pending()` during `mmio_write`.
    pub fn take_net_irq_edge(&mut self) -> bool {
        core::mem::take(&mut self.net_irq_edge)
    }

    /// Consumes a recorded `false -> true` transition of `console_irq_pending()` during `mmio_write`.
    pub fn take_console_irq_edge(&mut self) -> bool {
        core::mem::take(&mut self.console_irq_edge)
    }

    pub const fn blk_irq_pending(&self) -> bool {
        self.blk.interrupt_pending()
    }

    pub const fn snd_irq_pending(&self) -> bool {
        self.snd.interrupt_pending()
    }

    pub const fn input_irq_pending(&self) -> bool {
        self.input.interrupt_pending()
    }

    pub fn fs_irq_pending(&self) -> bool {
        self.fs
            .as_ref()
            .is_some_and(VirtioMmioFs::interrupt_pending)
    }

    pub fn vsock_irq_pending(&self) -> bool {
        self.vsock
            .as_ref()
            .is_some_and(VirtioMmioVsock::interrupt_pending)
    }

    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        self.net.push_rx_frame(frame);
    }

    pub fn flush_rx_to_guest(&mut self, mem: &mut dyn GuestMem) -> u64 {
        self.net.flush_rx_to_guest(mem)
    }

    pub fn take_tx_frames(&mut self) -> Vec<Vec<u8>> {
        self.net.take_tx_frames()
    }

    pub fn push_console_rx(&mut self, bytes: &[u8]) {
        self.console.push_rx_bytes(bytes);
    }

    pub fn flush_console_rx_to_guest(&mut self, mem: &mut dyn GuestMem) -> usize {
        self.console.flush_rx_to_guest(mem)
    }

    pub fn take_console_tx(&mut self) -> Vec<u8> {
        self.console.take_tx_bytes()
    }

    pub fn set_auto_loopback_reply(&mut self, en: bool) {
        self.net.auto_loopback_reply = en;
    }

    pub fn mmio_read(&mut self, gpa: u64, size: u8) -> Option<u32> {
        let rel = gpa.checked_sub(VIRTIO_MMIO_NET_BASE)?;
        let off = rel % VIRTIO_MMIO_SLOT_SIZE;
        let val = match rel / VIRTIO_MMIO_SLOT_SIZE {
            0 => self.net.mmio_read(off, size),
            1 => self.console.mmio_read(off, size),
            2 => self.blk.mmio_read(off, size),
            3 => self.snd.mmio_read(off, size),
            4 => self.input.mmio_read(off, size),
            5 => self.fs.as_ref()?.mmio_read(off, size),
            6 => self.vsock.as_ref()?.mmio_read(off, size),
            _ => return None,
        };
        self.mmio_reads = self.mmio_reads.saturating_add(1);
        Some(val)
    }

    pub fn mmio_write(&mut self, gpa: u64, size: u8, val: u32, mem: &mut dyn GuestMem) -> bool {
        let Some(rel) = gpa.checked_sub(VIRTIO_MMIO_NET_BASE) else {
            return false;
        };
        let net_before = self.net_irq_pending();
        let console_before = self.console_irq_pending();
        let off = rel % VIRTIO_MMIO_SLOT_SIZE;
        match rel / VIRTIO_MMIO_SLOT_SIZE {
            0 => self.net.mmio_write(off, size, val, mem),
            1 => self.console.mmio_write(off, size, val, mem),
            2 => self.blk.mmio_write(off, size, val, mem),
            3 => self.snd.mmio_write(off, size, val, mem),
            4 => self.input.mmio_write(off, size, val, mem),
            5 => {
                let Some(fs) = self.fs.as_mut() else {
                    return false;
                };
                fs.mmio_write(off, size, val, mem);
            }
            6 => {
                let Some(vsock) = self.vsock.as_mut() else {
                    return false;
                };
                vsock.mmio_write(off, size, val, mem);
            }
            _ => return false,
        }
        if !net_before && self.net_irq_pending() {
            self.net_irq_edge = true;
        }
        if !console_before && self.console_irq_pending() {
            self.console_irq_edge = true;
        }
        self.mmio_writes = self.mmio_writes.saturating_add(1);
        true
    }

    pub fn stats(&self) -> VirtioMmioStats {
        VirtioMmioStats {
            mmio_reads: self.mmio_reads,
            mmio_writes: self.mmio_writes,
            tx_frames: self.net.tx_count,
            rx_frames: self.net.rx_count,
            driver_ok: (self.net.transport.status & VIRTIO_STATUS_DRIVER_OK) != 0,
            mac: self.net.mac,
        }
    }

    pub fn format_mac(m: [u8; 6]) -> String {
        let [a, b, c, d, e, f] = m;
        format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
    }
}

/// Backwards-compatible slice wrapper delegating VirtIO-MMIO EPT exits to [`crate::mmio_decode`].
pub fn handle_ept_mmio_exit(
    ram: &mut [u8],
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
) -> Result<bool, MmioError> {
    let mut mem = SliceGuestMem::new(ram);
    crate::mmio_decode::handle_virtio_mmio_exit(&mut mem, vcpu, bus)
}

fn build_loopback_reply(tx: &[u8], mac: [u8; 6]) -> Vec<u8> {
    let mut r = vec![0u8; 60];
    r[0..6].copy_from_slice(tx.get(6..12).unwrap_or(&mac));
    r[6..12].copy_from_slice(&HOST_BRIDGE_MAC);
    r[12..14].copy_from_slice(tx.get(12..14).unwrap_or(&[0x88, 0xB5]));
    r[14..30].copy_from_slice(b"RUSTIC-VMM-RX-OK");
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        devices::PlatformDevices,
        guest_mem::ChunkedGuestMem,
        linux_boot::{
            DEFAULT_CMDLINE, MIN_GUEST_RAM_BYTES, build_bzimage_virtio_microguest,
            load_linux_bzimage,
        },
    };

    fn read_ram<const N: usize>(ram: &[u8], gpa: u64) -> Option<[u8; N]> {
        let o = usize::try_from(gpa).ok()?;
        ram.get(o..o.checked_add(N)?)?.try_into().ok()
    }
    fn write_ram<const N: usize>(ram: &mut [u8], gpa: u64, b: [u8; N]) -> bool {
        let Some(d) = usize::try_from(gpa)
            .ok()
            .and_then(|o| ram.get_mut(o..o.checked_add(N)?))
        else {
            return false;
        };
        d.copy_from_slice(&b);
        true
    }
    fn r16(ram: &[u8], gpa: u64) -> u16 {
        u16::from_le_bytes(read_ram(ram, gpa).unwrap())
    }
    fn r32(ram: &[u8], gpa: u64) -> u32 {
        u32::from_le_bytes(read_ram(ram, gpa).unwrap())
    }
    fn mmio(ram: &mut [u8], v: &mut VmVcpuState, b: &mut VirtioMmioBus, gpa: u64) -> bool {
        v.guest_phys_addr = gpa;
        handle_ept_mmio_exit(ram, v, b).unwrap()
    }
    fn setup_q(b: &mut VirtioMmioBus, mem: &mut dyn GuestMem, base: u64, q: u32, d: u64) {
        let regs = [
            (0x30, q),
            (0x38, 4),
            (0x80, d as u32),
            (0x84, (d >> 32) as u32),
            (0x90, (d + 0x1000) as u32),
            (0x94, ((d + 0x1000) >> 32) as u32),
            (0xA0, (d + 0x2000) as u32),
            (0xA4, ((d + 0x2000) >> 32) as u32),
            (0x44, 1),
        ];
        for (o, v) in regs {
            assert!(b.mmio_write(base + o, 4, v, mem));
        }
    }
    fn set_desc(mem: &mut dyn GuestMem, gpa: u64, addr: u64, len: u32, fnx: u32) {
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&addr.to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        d[12..16].copy_from_slice(&fnx.to_le_bytes());
        assert!(mem.write_bytes(gpa, &d));
    }

    #[test]
    fn microguest_bzimage_executes_full_virtio_mmio_tx_rx_and_uart_banner() {
        let mut ram = vec![0u8; MIN_GUEST_RAM_BYTES];
        let bz = build_bzimage_virtio_microguest();
        let (mut v, _) = load_linux_bzimage(&mut ram, &bz, None, DEFAULT_CMDLINE).unwrap();
        let (mut bus, mut dev, mut zf, mut cf) =
            (VirtioMmioBus::new(), PlatformDevices::new(), false, false);

        for _ in 0..512 {
            let p = v.rip;
            let [b0, b1, b2] = read_ram(&ram, p).unwrap();
            match b0 {
                0xF4 => break,
                0xBF | 0xBA => {
                    *(if b0 == 0xBF { &mut v.rdi } else { &mut v.rdx }) =
                        u64::from(r32(&ram, p + 1));
                    v.rip = p + 5;
                }
                0xB0 => (v.rax, v.rip) = ((v.rax & !0xFF) | u64::from(b1), p + 2),
                0xEE => {
                    (v.io_port, v.io_size, v.io_is_in, v.io_data) =
                        (v.rdx as u16, 1, 0, v.rax as u32 & 0xFF);
                    v.exit_instr_len = 1;
                    dev.handle_io(&mut v);
                }
                0x3D => {
                    let i = r32(&ram, p + 1);
                    (zf, cf, v.rip) = ((v.rax as u32) == i, (v.rax as u32) < i, p + 5);
                }
                0x8B | 0xC7 if b1 == 0x47 || b1 == 0x87 => {
                    let d = if b1 == 0x47 {
                        b2 as i8 as i32 as u32
                    } else {
                        r32(&ram, p + 2)
                    };
                    let gpa = u64::from((v.rdi as u32).wrapping_add(d));
                    assert!(mmio(&mut ram, &mut v, &mut bus, gpa));
                }
                0x8B if b1 == 0x86 || b1 == 0x05 => {
                    let base = if b1 == 0x86 { v.rsi as u32 } else { 0 };
                    let a = u64::from(base.wrapping_add(r32(&ram, p + 2)));
                    (v.rax, v.rip) = (u64::from(r32(&ram, a)), p + 6);
                }
                0xC7 if b1 == 0x05 => {
                    let (a, i) = (u64::from(r32(&ram, p + 2)), r32(&ram, p + 6));
                    assert!(write_ram(&mut ram, a, i.to_le_bytes()));
                    v.rip = p + 10;
                }
                0x66 if b1 == 0xC7 && b2 == 0x05 => {
                    let (a, i) = (u64::from(r32(&ram, p + 3)), r16(&ram, p + 7));
                    assert!(write_ram(&mut ram, a, i.to_le_bytes()));
                    v.rip = p + 9;
                }
                0x0F if (b1 == 0xB6 && b2 == 0x86) || (b1 == 0xB7 && b2 == 0x05) => {
                    let i = r32(&ram, p + 3);
                    v.rax = if b1 == 0xB6 {
                        u64::from(ram[(v.rsi as u32).wrapping_add(i) as usize])
                    } else {
                        u64::from(r16(&ram, u64::from(i)))
                    };
                    v.rip = p + 7;
                }
                0x0F if b1 == 0x85 || b1 == 0x82 => {
                    let take = (b1 == 0x85 && !zf) || (b1 == 0x82 && cf);
                    let rel = r32(&ram, p + 2) as i32 as i64 as u64;
                    v.rip = p.wrapping_add(6).wrapping_add(if take { rel } else { 0 });
                }
                o => panic!("unexpected opcode 0x{o:02x} at rip=0x{p:x}"),
            }
        }

        assert_eq!(dev.serial_text(), "BZIMAGE+VIRTIO-MMIO:OK");
        let (s, f) = (bus.stats(), bus.take_tx_frames());
        assert!(s.driver_ok && s.tx_frames == 1 && s.rx_frames == 1 && s.mmio_reads >= 3);
        assert!(s.mmio_writes >= 20 && bus.net.mmio_read(0x60, 4) == 0);
        assert_eq!((f.len(), f[0].len()), (1, 60));
        assert_eq!(&f[0][14..30], b"RUSTIC-VMM-TX-OK");
    }

    #[test]
    fn ept_mmio_decoder_and_console_plus_chained_net_rx_work() {
        let (mut ram, mut bus) = (vec![0u8; 0x2_0000], VirtioMmioBus::new());
        let (nb, cb) = (VIRTIO_MMIO_NET_BASE, VIRTIO_MMIO_CONSOLE_BASE);
        let mut v = VmVcpuState::new_protected_mode(0x1000, 0x8000);
        assert!(!mmio(&mut ram, &mut v, &mut bus, 0xFEE0_0000));
        ram[0x1000..0x100A].copy_from_slice(&[0xA1, 0, 0, 0, 0xD0, 0xA3, 0x70, 0, 0, 0xD0]);
        ram[0x100A..0x1010].copy_from_slice(&[0x8A, 0x8F, 0, 1, 0, 0]);
        assert!(mmio(&mut ram, &mut v, &mut bus, nb));
        assert_eq!((v.rax, v.rip), (u64::from(VIRTIO_MMIO_MAGIC), 0x1005));
        v.rax = 3;
        assert!(mmio(&mut ram, &mut v, &mut bus, nb + 0x70));
        assert!(mmio(&mut ram, &mut v, &mut bus, nb + 0x100));
        assert_eq!((bus.net.mmio_read(0x70, 4), v.rcx & 0xFF), (3, 2));
        assert_eq!(v.rip, 0x1010);

        // Long-mode unpaged (CR0.PG=0) instruction decode for compatibility test.
        let mut v64 = VmVcpuState::new_long_mode(0x2000, 0x8000, 0);
        v64.cr0 &= !(1 << 31);
        ram[0x2000..0x2009]
            .copy_from_slice(&[0x45, 0x8B, 0x4C, 0x24, 0x08, 0x44, 0x89, 0x4F, 0x70]);
        ram[0x2009..0x200C].copy_from_slice(&[0x88, 0x47, 0x70]);
        assert!(mmio(&mut ram, &mut v64, &mut bus, cb + 0x08));
        assert!(mmio(&mut ram, &mut v64, &mut bus, cb + 0x70));
        assert_eq!((v64.r9, bus.console.mmio_read(0x70, 4)), (3, 3));
        v64.rax = 0;
        assert!(mmio(&mut ram, &mut v64, &mut bus, cb + 0x70));
        assert_eq!((bus.console.mmio_read(0x70, 4), v64.rip), (0, 0x200C));

        let mut mem = SliceGuestMem::new(&mut ram);
        setup_q(&mut bus, &mut mem, cb, 1, 0x4000);
        assert!(mem.write_bytes(0x7000, b"hvc0:hello"));
        set_desc(&mut mem, 0x4000, 0x7000, 10, 0);
        assert!(mem.write_u16(0x5002, 1));
        assert!(bus.mmio_write(cb + 0x50, 4, 1, &mut mem));
        assert_eq!(bus.console.take_tx_bytes(), b"hvc0:hello");

        bus.set_auto_loopback_reply(false);
        setup_q(&mut bus, &mut mem, nb, 0, 0x8000);
        set_desc(&mut mem, 0x8000, 0xB000, 12, 0x0001_0003);
        set_desc(&mut mem, 0x8010, 0xB100, 64, 0x0000_0002);
        assert!(mem.write_u16(0x9002, 1));
        bus.push_rx_frame(b"ETH-FRAME-PAYLOAD".to_vec());
        assert_eq!(bus.flush_rx_to_guest(&mut mem), 1);
        assert_eq!(
            (mem.read_u16(0xA002), mem.read_u32(0xA008)),
            (Some(1), Some(29))
        );
        let mut rx = [0u8; 17];
        assert!(mem.read_bytes(0xB100, &mut rx));
        assert_eq!(&rx, b"ETH-FRAME-PAYLOAD");
        let mac = VirtioMmioBus::format_mac(DEFAULT_VIRTIO_MAC);
        assert_eq!(mac, "02:52:55:53:44:01");
    }

    #[test]
    fn virtio_queues_operate_above_4mib_across_scatter_gather_chunks() {
        let mut c0 = vec![0u8; 4 * 1024 * 1024];
        let mut c1 = vec![0u8; 4 * 1024 * 1024];
        let mut chunks: [&mut [u8]; 2] = [&mut c0, &mut c1];
        let mut mem = ChunkedGuestMem::new(&mut chunks);
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);

        // Place TX virtqueue rings in chunk 1 (above 4 MiB) and payload straddling 4 MiB boundary!
        let desc_gpa = 0x0041_0000u64;
        setup_q(&mut bus, &mut mem, VIRTIO_MMIO_CONSOLE_BASE, 1, desc_gpa);
        let buf_gpa = 0x0040_0000u64 - 6; // straddles chunk 0 and chunk 1
        assert!(mem.write_bytes(buf_gpa, b"SCATTER-GATHER-OK"));
        set_desc(&mut mem, desc_gpa, buf_gpa, 17, 0);
        assert!(mem.write_u16(desc_gpa + 0x1002, 1));
        assert!(bus.mmio_write(VIRTIO_MMIO_CONSOLE_BASE + 0x50, 4, 1, &mut mem));
        assert_eq!(bus.console.take_tx_bytes(), b"SCATTER-GATHER-OK");
    }

    #[test]
    fn console_flush_rx_to_guest_handles_512b_chunks_partial_descs_and_notify() {
        let mut ram = vec![0u8; 0x3_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut bus = VirtioMmioBus::new();
        let cb = VIRTIO_MMIO_CONSOLE_BASE;
        setup_q(&mut bus, &mut mem, cb, 0, 0x4000);
        setup_q(&mut bus, &mut mem, cb, 1, 0x8000);

        // Post two RX descriptors: 512 bytes + 128 bytes, then flush 600 host->guest bytes.
        set_desc(&mut mem, 0x4000, 0x1_0000, 512, 2);
        set_desc(&mut mem, 0x4010, 0x1_0400, 128, 2);
        assert!(mem.write_u16(0x5004, 0));
        assert!(mem.write_u16(0x5006, 1));
        assert!(mem.write_u16(0x5002, 2));

        let payload: Vec<u8> = (0..600u32).map(|i| (i & 0xFF) as u8).collect();
        bus.push_console_rx(&payload);
        assert_eq!(bus.flush_console_rx_to_guest(&mut mem), 600);
        assert!(bus.console_irq_pending());
        assert_eq!(mem.read_u16(0x6002), Some(2));
        assert_eq!(mem.read_u32(0x6008), Some(512));
        assert_eq!(mem.read_u32(0x6010), Some(88));
        let mut rx0 = [0u8; 512];
        let mut rx1 = [0u8; 88];
        assert!(mem.read_bytes(0x1_0000, &mut rx0));
        assert!(mem.read_bytes(0x1_0400, &mut rx1));
        assert_eq!(&rx0[..], &payload[..512]);
        assert_eq!(&rx1[..], &payload[512..600]);

        // Acknowledge IRQ, then test a small 20-byte RX descriptor preserving remaining 30 bytes.
        assert!(bus.mmio_write(cb + 0x64, 4, 1, &mut mem));
        assert!(!bus.console_irq_pending());
        set_desc(&mut mem, 0x4020, 0x1_0800, 20, 2);
        assert!(mem.write_u16(0x5008, 2));
        assert!(mem.write_u16(0x5002, 3));
        let msg = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN";
        assert_eq!(msg.len(), 50);
        bus.push_console_rx(msg);
        assert_eq!(bus.flush_console_rx_to_guest(&mut mem), 20);
        let mut part1 = [0u8; 20];
        assert!(mem.read_bytes(0x1_0800, &mut part1));
        assert_eq!(&part1[..], &msg[..20]);

        // Guest posts another descriptor and notifies Queue 0 -> remaining 30 bytes delivered.
        set_desc(&mut mem, 0x4030, 0x1_0900, 64, 2);
        assert!(mem.write_u16(0x500A, 3));
        assert!(mem.write_u16(0x5002, 4));
        assert!(bus.mmio_write(cb + 0x50, 4, 0, &mut mem));
        assert_eq!(mem.read_u16(0x6002), Some(4));
        assert_eq!(mem.read_u32(0x6020), Some(30));
        let mut part2 = [0u8; 30];
        assert!(mem.read_bytes(0x1_0900, &mut part2));
        assert_eq!(&part2[..], &msg[20..50]);

        // Verify VirtioMmioBus::take_console_tx wrapper.
        assert!(mem.write_bytes(0x1_1000, b"tx-ok"));
        set_desc(&mut mem, 0x8000, 0x1_1000, 5, 0);
        assert!(mem.write_u16(0x9002, 1));
        assert!(bus.mmio_write(cb + 0x64, 4, 1, &mut mem));
        assert!(!bus.console_irq_pending());
        let _ = bus.take_console_irq_edge();
        assert!(bus.mmio_write(cb + 0x50, 4, 1, &mut mem));
        assert!(bus.console_irq_pending());
        assert!(bus.take_console_irq_edge());
        assert!(!bus.take_console_irq_edge());
        assert_eq!(bus.take_console_tx(), b"tx-ok");
    }
}
