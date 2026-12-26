// SPDX-License-Identifier: Apache-2.0
//! OASIS VirtIO 1.2 MMIO (`virtio-net` + `virtio-console`) split-virtqueue transport
//! and x86 32/64-bit EPT-violation MMIO instruction decoder (`M79`).

use alloc::{collections::VecDeque, format, string::String, vec, vec::Vec};
use rustic_sdk::vm::VmVcpuState;

pub const VIRTIO_MMIO_NET_BASE: u64 = 0xD000_0000;
pub const VIRTIO_MMIO_CONSOLE_BASE: u64 = 0xD000_1000;
pub const VIRTIO_MMIO_SLOT_SIZE: u64 = 0x1000;
pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;
pub const VIRTIO_MMIO_VERSION: u32 = 2;
pub const VIRTIO_DEV_NET: u32 = 1;
pub const VIRTIO_DEV_CONSOLE: u32 = 3;
pub const VIRTIO_VENDOR_RUSTIC: u32 = 0x5255_5354;
pub const VIRTIO_NET_HDR_LEN: usize = 12;
pub const DEFAULT_VIRTIO_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x44, 0x01];

const HOST_BRIDGE_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x00, 0x01];
const VIRTQ_MAX_SIZE: u16 = 256;
const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTIO_STATUS_DRIVER_OK: u32 = 0x04;
const VIRTIO_NET_F_LO: u32 = (1 << 5) | (1 << 16); // F_MAC | F_STATUS
const MAX_PACKET_BYTES: usize = 2048;
const MAX_CONSOLE_LOG: usize = 4096;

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

/// Errors encountered while decoding an x86 EPT-violation MMIO access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioError {
    InstructionFetchOutOfBounds,
    UnsupportedOpcode(u8),
    TruncatedInstruction,
    UnsupportedAddressing,
}

/// OASIS VirtIO 1.2 split virtqueue state with bounds-checked guest RAM helpers.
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
    fn pop_avail(&mut self, ram: &[u8]) -> Option<u16> {
        if !self.ready || self.num == 0 || self.num > VIRTQ_MAX_SIZE {
            return None;
        }
        let avail = u16::from_le_bytes(read_ram(ram, self.driver_gpa.checked_add(2)?)?);
        let off = (avail != self.last_avail_idx)
            .then(|| 4 + u64::from(self.last_avail_idx % self.num) * 2)?;
        let head = u16::from_le_bytes(read_ram(ram, self.driver_gpa.checked_add(off)?)?);
        (head < self.num).then(|| {
            self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
            head
        })
    }

    fn read_desc(&self, ram: &[u8], idx: u16) -> Option<(u64, u32, u16, u16)> {
        let d: [u8; 16] = (idx < self.num)
            .then(|| read_ram(ram, self.desc_gpa.checked_add(u64::from(idx) * 16)?))??;
        Some((
            u64::from_le_bytes(d[0..8].try_into().ok()?),
            u32::from_le_bytes(d[8..12].try_into().ok()?),
            u16::from_le_bytes(d[12..14].try_into().ok()?),
            u16::from_le_bytes(d[14..16].try_into().ok()?),
        ))
    }

    fn push_used(&mut self, ram: &mut [u8], head: u16, len: u32) -> Option<()> {
        let off = 4 + u64::from(self.used_idx % self.num) * 8;
        let (e, idx) = (
            self.device_gpa.checked_add(off)?,
            self.device_gpa.checked_add(2)?,
        );
        let ([h0, h1, h2, h3], [l0, l1, l2, l3]) =
            (u32::from(head).to_le_bytes(), len.to_le_bytes());
        write_ram(ram, e, [h0, h1, h2, h3, l0, l1, l2, l3]).then_some(())?;
        self.used_idx = self.used_idx.wrapping_add(1);
        write_ram(ram, idx, self.used_idx.to_le_bytes()).then_some(())
    }

    fn chain_bufs(&self, ram: &[u8], head: u16, want_write: bool) -> Vec<(usize, usize)> {
        let (mut bufs, mut idx) = (Vec::new(), head);
        for _ in 0..self.num {
            let Some((addr, len, flags, next)) = self.read_desc(ram, idx) else {
                break;
            };
            if ((flags & VIRTQ_DESC_F_WRITE) != 0) == want_write
                && len > 0
                && let Ok(a) = usize::try_from(addr)
            {
                bufs.push((a, len as usize));
            }
            if (flags & VIRTQ_DESC_F_NEXT) == 0 {
                break;
            }
            idx = next;
        }
        bufs
    }

    fn consume_tx(&mut self, ram: &mut [u8], max_bytes: usize) -> Option<Vec<u8>> {
        let head = self.pop_avail(ram)?;
        let mut out = Vec::new();
        for (a, len) in self.chain_bufs(ram, head, false) {
            let n = len.min(max_bytes.saturating_sub(out.len()));
            if let Some(s) = a.checked_add(n).and_then(|e| ram.get(a..e)) {
                out.extend_from_slice(s);
            }
        }
        let _ = self.push_used(ram, head, 0);
        Some(out)
    }

    fn deliver_rx(&mut self, ram: &mut [u8], data: &[u8]) -> Option<u32> {
        let head = self.pop_avail(ram)?;
        let mut w = 0usize;
        for (a, len) in self.chain_bufs(ram, head, true) {
            let n = len.min(data.len().saturating_sub(w));
            if let Some(d) = a.checked_add(n).and_then(|e| ram.get_mut(a..e)) {
                d.copy_from_slice(&data[w..w + n]);
                w += n;
            }
        }
        let w32 = u32::try_from(w).unwrap_or(0);
        self.push_used(ram, head, w32).map(|()| w32)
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

    pub fn take_tx_frames(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.tx_frames)
    }
    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        if !frame.is_empty() && frame.len() <= MAX_PACKET_BYTES {
            self.rx_pending.push_back(frame);
        }
    }

    pub fn flush_rx_to_guest(&mut self, ram: &mut [u8]) -> u64 {
        let mut n = 0u64;
        while let Some(frame) = self.rx_pending.front() {
            let mut pkt = vec![0u8; VIRTIO_NET_HDR_LEN + frame.len()];
            pkt[VIRTIO_NET_HDR_LEN..].copy_from_slice(frame);
            if self.transport.queues[0].deliver_rx(ram, &pkt).is_none() {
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

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, ram: &mut [u8]) {
        let Some(q) = self.transport.write(offset, val) else {
            return;
        };
        if q == 1 {
            while let Some(raw) = self.transport.queues[1].consume_tx(ram, MAX_PACKET_BYTES) {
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
            let _ = self.flush_rx_to_guest(ram);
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
    pub fn take_tx_bytes(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.tx_bytes)
    }
    pub fn push_rx_bytes(&mut self, bytes: &[u8]) {
        let cap = MAX_CONSOLE_LOG.saturating_sub(self.rx_pending.len());
        self.rx_pending.extend(bytes.iter().copied().take(cap));
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        let cfg = [80, 0, 25, 0, 1, 0, 0, 0];
        self.transport
            .read(VIRTIO_DEV_CONSOLE, 0, &cfg, offset, size)
    }

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, ram: &mut [u8]) {
        let Some(q) = self.transport.write(offset, val) else {
            return;
        };
        if q == 0 {
            while !self.rx_pending.is_empty() {
                let chunk: Vec<u8> = self.rx_pending.iter().copied().take(64).collect();
                if self.transport.queues[0].deliver_rx(ram, &chunk).is_none() {
                    break;
                }
                self.rx_pending.drain(..chunk.len());
                self.transport.interrupt_status |= 1;
            }
        } else if q == 1 {
            while let Some(d) = self.transport.queues[1].consume_tx(ram, MAX_CONSOLE_LOG) {
                let cap = MAX_CONSOLE_LOG.saturating_sub(self.tx_bytes.len());
                self.tx_bytes.extend_from_slice(&d[..d.len().min(cap)]);
                self.transport.interrupt_status |= 1;
            }
        }
    }
}

/// Combined VirtIO-MMIO bus hosting `virtio-net` (`0xD000_0000`) and `virtio-console` (`0xD000_1000`).
#[derive(Clone, Debug, Default)]
pub struct VirtioMmioBus {
    pub net: VirtioMmioNet,
    pub console: VirtioMmioConsole,
    mmio_reads: u64,
    mmio_writes: u64,
}

impl VirtioMmioBus {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        self.net.push_rx_frame(frame);
    }
    pub fn flush_rx_to_guest(&mut self, ram: &mut [u8]) -> u64 {
        self.net.flush_rx_to_guest(ram)
    }
    pub fn take_tx_frames(&mut self) -> Vec<Vec<u8>> {
        self.net.take_tx_frames()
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
            _ => return None,
        };
        self.mmio_reads = self.mmio_reads.saturating_add(1);
        Some(val)
    }

    pub fn mmio_write(&mut self, gpa: u64, size: u8, val: u32, ram: &mut [u8]) -> bool {
        let Some(rel) = gpa.checked_sub(VIRTIO_MMIO_NET_BASE) else {
            return false;
        };
        let off = rel % VIRTIO_MMIO_SLOT_SIZE;
        match rel / VIRTIO_MMIO_SLOT_SIZE {
            0 => self.net.mmio_write(off, size, val, ram),
            1 => self.console.mmio_write(off, size, val, ram),
            _ => return false,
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

/// Decodes and emulates an x86 32/64-bit `EXIT_EPT_VIOLATION` targeting the VirtIO-MMIO
/// range (`0xD000_0000..0xD000_2000`), updating the guest register file and advancing `RIP`.
pub fn handle_ept_mmio_exit(
    ram: &mut [u8],
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
) -> Result<bool, MmioError> {
    let gpa = vcpu.guest_phys_addr;
    if !(VIRTIO_MMIO_NET_BASE..VIRTIO_MMIO_CONSOLE_BASE + VIRTIO_MMIO_SLOT_SIZE).contains(&gpa) {
        return Ok(false);
    }
    let ip = usize::try_from(vcpu.cs_base.wrapping_add(vcpu.rip))
        .map_err(|_| MmioError::InstructionFetchOutOfBounds)?;
    let avail = ram.len().saturating_sub(ip).min(15);
    if avail == 0 {
        return Err(MmioError::InstructionFetchOutOfBounds);
    }
    let mut b = [0u8; 15];
    b[..avail].copy_from_slice(&ram[ip..ip + avail]);
    let s = &b[..avail];

    let is_64 = (vcpu.efer & (1 << 10)) != 0 && (vcpu.cs_ar & (1 << 13)) != 0;
    let (mut pos, mut op16, mut addr_ov, mut rex) = (0usize, false, false, None);
    while let Some(&byte) = s.get(pos) {
        match byte {
            0x66 => op16 = true,
            0x67 => addr_ov = true,
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0xF0 | 0xF2 | 0xF3 => {}
            0x40..=0x4F if is_64 => {
                rex = Some(byte);
                pos += 1;
                break;
            }
            _ => break,
        }
        pos += 1;
    }
    let op = *s.get(pos).ok_or(MmioError::TruncatedInstruction)?;
    pos += 1;
    let rex_r = rex.is_some_and(|r| (r & 4) != 0);
    let (sz, mode) = (if op16 { 2u8 } else { 4u8 }, (is_64, addr_ov));

    let len = match op {
        0x88..=0x8B => {
            let (reg, next) = parse_modrm(s, pos, rex_r, mode)?;
            let w = if (op & 1) == 0 { 1 } else { sz };
            rw_reg_mmio(
                bus,
                ram,
                vcpu,
                (gpa, reg, w),
                (rex.is_some(), (op & 2) != 0),
            );
            next
        }
        0xC6 | 0xC7 => {
            let (sub, ea) = parse_modrm(s, pos, false, mode)?;
            if (sub & 7) != 0 {
                return Err(MmioError::UnsupportedOpcode(op));
            }
            let n = if op == 0xC6 { 1 } else { usize::from(sz) };
            let mut raw = [0u8; 4];
            raw[..n].copy_from_slice(s.get(ea..ea + n).ok_or(MmioError::TruncatedInstruction)?);
            let _ = bus.mmio_write(gpa, n as u8, u32::from_le_bytes(raw), ram);
            ea + n
        }
        0xA1 | 0xA3 => {
            let moffs = [4, 2, 8, 4][usize::from(is_64) * 2 + usize::from(addr_ov)];
            if pos + moffs > avail {
                return Err(MmioError::TruncatedInstruction);
            }
            rw_reg_mmio(bus, ram, vcpu, (gpa, 0, sz), (false, op == 0xA1));
            pos + moffs
        }
        _ => return Err(MmioError::UnsupportedOpcode(op)),
    };
    vcpu.rip = vcpu.rip.wrapping_add(len as u64);
    Ok(true)
}

fn rw_reg_mmio(
    bus: &mut VirtioMmioBus,
    ram: &mut [u8],
    vcpu: &mut VmVcpuState,
    (gpa, reg, sz): (u64, u8, u8),
    (rex, is_read): (bool, bool),
) {
    let hi8 = sz == 1 && !rex && (4..=7).contains(&reg);
    let (r, sh) = if hi8 { (reg - 4, 8u32) } else { (reg, 0) };
    let mask = [0, 0xFF, 0xFFFF, 0, u32::MAX][usize::from(sz)];
    if is_read {
        let v = bus.mmio_read(gpa, sz).unwrap_or(0) & mask;
        let d = gpr_mut(vcpu, r);
        *d = if sz == 4 {
            u64::from(v)
        } else {
            (*d & !(u64::from(mask) << sh)) | (u64::from(v) << sh)
        };
    } else {
        let val = ((*gpr_mut(vcpu, r) >> sh) as u32) & mask;
        let _ = bus.mmio_write(gpa, sz, val, ram);
    }
}

fn parse_modrm(
    b: &[u8],
    pos: usize,
    rex_r: bool,
    mode: (bool, bool),
) -> Result<(u8, usize), MmioError> {
    if !mode.0 && mode.1 {
        return Err(MmioError::UnsupportedAddressing);
    }
    let m = *b.get(pos).ok_or(MmioError::TruncatedInstruction)?;
    let (md, reg, rm) = (m >> 6, ((m >> 3) & 7) | (u8::from(rex_r) * 8), m & 7);
    if md == 3 {
        return Err(MmioError::UnsupportedAddressing);
    }
    let mut cur = pos + 1;
    if rm == 4 {
        let sib = *b.get(cur).ok_or(MmioError::TruncatedInstruction)?;
        cur += 1 + usize::from(md == 0 && (sib & 7) == 5) * 4;
    } else if md == 0 && rm == 5 {
        cur += 4;
    }
    cur += [0, 1, 4][usize::from(md)];
    (cur <= b.len())
        .then_some((reg, cur))
        .ok_or(MmioError::TruncatedInstruction)
}

fn gpr_mut(v: &mut VmVcpuState, reg: u8) -> &mut u64 {
    [
        &mut v.rax, &mut v.rcx, &mut v.rdx, &mut v.rbx, &mut v.rsp, &mut v.rbp, &mut v.rsi,
        &mut v.rdi, &mut v.r8, &mut v.r9, &mut v.r10, &mut v.r11, &mut v.r12, &mut v.r13,
        &mut v.r14, &mut v.r15,
    ][usize::from(reg & 0xF)]
}

fn build_loopback_reply(tx: &[u8], mac: [u8; 6]) -> Vec<u8> {
    let mut r = vec![0u8; 60];
    r[0..6].copy_from_slice(tx.get(6..12).unwrap_or(&mac));
    r[6..12].copy_from_slice(&HOST_BRIDGE_MAC);
    r[12..14].copy_from_slice(tx.get(12..14).unwrap_or(&[0x88, 0xB5]));
    r[14..30].copy_from_slice(b"RUSTIC-VMM-RX-OK");
    r
}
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        devices::PlatformDevices,
        linux_boot::{
            DEFAULT_CMDLINE, MIN_GUEST_RAM_BYTES, build_bzimage_virtio_microguest,
            load_linux_bzimage,
        },
    };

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
    fn setup_q(b: &mut VirtioMmioBus, ram: &mut [u8], base: u64, q: u32, d: u32) {
        let regs = [(0x30, q), (0x38, 4), (0x80, d), (0x90, d + 0x1000)];
        for (o, v) in regs {
            assert!(b.mmio_write(base + o, 4, v, ram));
        }
        assert!(b.mmio_write(base + 0xA0, 4, d + 0x2000, ram));
        assert!(b.mmio_write(base + 0x44, 4, 1, ram));
    }
    fn set_desc(ram: &mut [u8], gpa: u64, addr: u32, len: u32, fnx: u32) {
        let mut d = [0u8; 16];
        d[0..4].copy_from_slice(&addr.to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        d[12..16].copy_from_slice(&fnx.to_le_bytes());
        assert!(write_ram(ram, gpa, d));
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

        let mut v64 = VmVcpuState::new_long_mode(0x2000, 0x8000, 0);
        ram[0x2000..0x2009]
            .copy_from_slice(&[0x45, 0x8B, 0x4C, 0x24, 0x08, 0x44, 0x89, 0x4F, 0x70]);
        ram[0x2009..0x200C].copy_from_slice(&[0x88, 0x47, 0x70]);
        assert!(mmio(&mut ram, &mut v64, &mut bus, cb + 0x08));
        assert!(mmio(&mut ram, &mut v64, &mut bus, cb + 0x70));
        assert_eq!((v64.r9, bus.console.mmio_read(0x70, 4)), (3, 3));
        v64.rax = 0;
        assert!(mmio(&mut ram, &mut v64, &mut bus, cb + 0x70));
        assert_eq!((bus.console.mmio_read(0x70, 4), v64.rip), (0, 0x200C));

        setup_q(&mut bus, &mut ram, cb, 1, 0x4000);
        ram[0x7000..0x700A].copy_from_slice(b"hvc0:hello");
        set_desc(&mut ram, 0x4000, 0x7000, 10, 0);
        assert!(write_ram(&mut ram, 0x5002, 1u16.to_le_bytes()));
        assert!(bus.mmio_write(cb + 0x50, 4, 1, &mut ram));
        assert_eq!(bus.console.take_tx_bytes(), b"hvc0:hello");

        bus.set_auto_loopback_reply(false);
        setup_q(&mut bus, &mut ram, nb, 0, 0x8000);
        set_desc(&mut ram, 0x8000, 0xB000, 12, 0x0001_0003);
        set_desc(&mut ram, 0x8010, 0xB100, 64, 0x0000_0002);
        assert!(write_ram(&mut ram, 0x9002, 1u16.to_le_bytes()));
        bus.push_rx_frame(b"ETH-FRAME-PAYLOAD".to_vec());
        assert_eq!(bus.flush_rx_to_guest(&mut ram), 1);
        assert_eq!((r16(&ram, 0xA002), r32(&ram, 0xA008)), (1, 29));
        assert_eq!(&ram[0xB100..0xB111], b"ETH-FRAME-PAYLOAD");
        let mac = VirtioMmioBus::format_mac(DEFAULT_VIRTIO_MAC);
        assert_eq!(mac, "02:52:55:53:44:01");
    }
}
