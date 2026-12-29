// SPDX-License-Identifier: Apache-2.0
//! OASIS VirtIO 1.2 MMIO Sound Device (`DeviceID = 25`, 4 split virtqueues:
//! `controlq=0`, `eventq=1`, `txq=2`, `rxq=3`) at `0xD000_3000` (IOAPIC GSI 8) (`M99`).

use alloc::{collections::VecDeque, vec, vec::Vec};

use crate::{
    guest_mem::GuestMem,
    virtio_mmio::{
        VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_RUSTIC, VIRTQ_DESC_F_NEXT,
        VIRTQ_DESC_F_WRITE, VIRTQ_MAX_SIZE, VirtQueueState,
    },
};

/// VirtIO-MMIO v2 base GPA for `virtio-snd` (slot 3, after `virtio-blk`).
pub const VIRTIO_MMIO_SND_BASE: u64 = 0xD000_3000;
/// VirtIO device ID for sound devices (`OASIS VirtIO 1.2 §5.14`).
pub const VIRTIO_DEV_SND: u32 = 25;
/// I/O APIC GSI wired to `virtio-snd` (`0xD000_3000`), matching `DEFAULT_CMDLINE`.
/// Uses free legacy IOAPIC GSI 14 (`< 16`) to avoid colliding with CMOS RTC IRQ 8.
pub const VIRTIO_SND_GSI: u8 = 14;

/// VirtIO Sound virtqueue indices (`OASIS VirtIO 1.2 §5.14.2`).
pub const VIRTIO_SND_VQ_CONTROL: u32 = 0;
pub const VIRTIO_SND_VQ_EVENT: u32 = 1;
pub const VIRTIO_SND_VQ_TX: u32 = 2;
pub const VIRTIO_SND_VQ_RX: u32 = 3;

/// VirtIO Sound PCM control opcodes & status codes (`OASIS VirtIO 1.2 §5.14.6`).
pub const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
pub const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
pub const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
pub const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
pub const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
pub const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;

pub const VIRTIO_SND_S_OK: u32 = 0x8000;
pub const VIRTIO_SND_S_BAD_MSG: u32 = 0x8001;
pub const VIRTIO_SND_S_NOT_SUPP: u32 = 0x8002;
pub const VIRTIO_SND_S_IO_ERR: u32 = 0x8003;

pub const VIRTIO_SND_D_OUTPUT: u8 = 0;
pub const VIRTIO_SND_D_INPUT: u8 = 1;
pub const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
pub const VIRTIO_SND_PCM_RATE_44100: u8 = 6;
pub const VIRTIO_SND_PCM_RATE_48000: u8 = 7;

const NUM_QUEUES: usize = 4;
const NUM_STREAMS: u32 = 2;
const PCM_INFO_ENTRY_BYTES: usize = 32;
const PCM_RING_CAP: usize = 16 * 1024;
const VIRTIO_STATUS_DRIVER_OK: u32 = 0x04;
const MAX_XFER_BYTES: usize = 16 * 1024;

/// Lifecycle state of one VirtIO Sound PCM stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PcmStreamState {
    #[default]
    Idle,
    ParamsSet,
    Prepared,
    Running,
}

/// Summary counters exposed by [`VirtioMmioSnd::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioSndStats {
    pub driver_ok: bool,
    pub ctrl_cmds: u64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub output_state: PcmStreamState,
    pub input_state: PcmStreamState,
}

/// OASIS VirtIO 1.2 MMIO Sound Device (`DeviceID = 25`, 4 split virtqueues).
#[derive(Clone, Debug)]
pub struct VirtioMmioSnd {
    queues: [VirtQueueState; NUM_QUEUES],
    status: u32,
    interrupt_status: u32,
    feat_sel: [u32; 2],
    drv_feat: [u32; 2],
    queue_sel: u32,
    stream_states: [PcmStreamState; 2],
    stream_channels: [u8; 2],
    tx_pcm: VecDeque<u8>,
    rx_pcm: VecDeque<u8>,
    ctrl_cmds: u64,
    tx_frames: u64,
    rx_frames: u64,
}

impl Default for VirtioMmioSnd {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioMmioSnd {
    pub fn new() -> Self {
        Self {
            queues: [VirtQueueState::default(); NUM_QUEUES],
            status: 0,
            interrupt_status: 0,
            feat_sel: [0; 2],
            drv_feat: [0; 2],
            queue_sel: 0,
            stream_states: [PcmStreamState::Idle; 2],
            stream_channels: [2, 2],
            tx_pcm: VecDeque::new(),
            rx_pcm: VecDeque::new(),
            ctrl_cmds: 0,
            tx_frames: 0,
            rx_frames: 0,
        }
    }

    pub const fn interrupt_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    pub fn stats(&self) -> VirtioSndStats {
        VirtioSndStats {
            driver_ok: (self.status & VIRTIO_STATUS_DRIVER_OK) != 0,
            ctrl_cmds: self.ctrl_cmds,
            tx_frames: self.tx_frames,
            rx_frames: self.rx_frames,
            output_state: self.stream_states[0],
            input_state: self.stream_states[1],
        }
    }

    /// Drains guest-transmitted S16_LE PCM bytes collected via `txq` (Queue 2).
    pub fn take_tx_pcm(&mut self) -> Vec<u8> {
        self.tx_pcm.drain(..).collect()
    }

    /// Enqueues host capture S16_LE PCM bytes to be delivered to guest `rxq` (Queue 3).
    pub fn push_rx_pcm(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.rx_pcm.len() >= PCM_RING_CAP {
                self.rx_pcm.pop_front();
            }
            self.rx_pcm.push_back(b);
        }
    }

    fn reset_transport(&mut self) {
        self.queues = [VirtQueueState::default(); NUM_QUEUES];
        self.status = 0;
        self.interrupt_status = 0;
        self.feat_sel = [0; 2];
        self.drv_feat = [0; 2];
        self.queue_sel = 0;
        self.stream_states = [PcmStreamState::Idle; 2];
        self.stream_channels = [2, 2];
    }

    fn config_bytes(&self) -> [u8; 12] {
        let mut cfg = [0u8; 12];
        cfg[0..4].copy_from_slice(&0u32.to_le_bytes()); // jacks
        cfg[4..8].copy_from_slice(&NUM_STREAMS.to_le_bytes()); // streams (0=out, 1=in)
        cfg[8..12].copy_from_slice(&0u32.to_le_bytes()); // chmaps
        cfg
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        match offset {
            0x000 => VIRTIO_MMIO_MAGIC,
            0x004 => VIRTIO_MMIO_VERSION,
            0x008 => VIRTIO_DEV_SND,
            0x00C => VIRTIO_VENDOR_RUSTIC,
            0x010 => u32::from(self.feat_sel[0] == 1), // VIRTIO_F_VERSION_1 (bit 32)
            0x034 => u32::from((self.queue_sel as usize) < NUM_QUEUES) * u32::from(VIRTQ_MAX_SIZE),
            0x044 => self
                .queues
                .get(self.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            0x060 => self.interrupt_status,
            0x070 => self.status,
            0x0FC => 0,
            0x100..=0x1FF => {
                let cfg = self.config_bytes();
                let s = (offset - 0x100) as usize;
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

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, mem: &mut dyn GuestMem) {
        match offset {
            0x014 => self.feat_sel[0] = val,
            0x020 if (self.feat_sel[1] as usize) < 2 => {
                self.drv_feat[self.feat_sel[1] as usize] = val;
            }
            0x024 => self.feat_sel[1] = val,
            0x030 => self.queue_sel = val,
            0x050 => match val {
                VIRTIO_SND_VQ_CONTROL => self.process_controlq(mem),
                VIRTIO_SND_VQ_TX => self.process_txq(mem),
                VIRTIO_SND_VQ_RX => self.process_rxq(mem),
                _ => {}
            },
            0x064 => self.interrupt_status &= !val,
            0x070 if val == 0 => self.reset_transport(),
            0x070 => self.status = val,
            0x038 | 0x044 | 0x080 | 0x084 | 0x090 | 0x094 | 0x0A0 | 0x0A4 => {
                let Some(q) = self.queues.get_mut(self.queue_sel as usize) else {
                    return;
                };
                match offset {
                    0x038 => q.num = (val as u16).min(VIRTQ_MAX_SIZE),
                    0x044 => q.ready = (val & 1) != 0,
                    _ => {
                        let f: &mut u64 = match (offset - 0x080) >> 4 {
                            0 => &mut q.desc_gpa,
                            1 => &mut q.driver_gpa,
                            _ => &mut q.device_gpa,
                        };
                        let sh = ((offset & 4) * 8) as u32;
                        *f = (*f & !(0xFFFF_FFFFu64 << sh)) | (u64::from(val) << sh);
                    }
                }
            }
            _ => {}
        }
    }

    fn process_controlq(&mut self, mem: &mut dyn GuestMem) {
        while let Some(head) = self.queues[VIRTIO_SND_VQ_CONTROL as usize].pop_avail(mem) {
            let (ro, wo) = collect_chain(&self.queues[VIRTIO_SND_VQ_CONTROL as usize], mem, head);
            let req = read_chain_bytes(mem, &ro, 256);
            let resp = self.handle_ctrl_cmd(&req);
            let written = write_chain_bytes(mem, &wo, &resp);
            let _ = self.queues[VIRTIO_SND_VQ_CONTROL as usize].push_used(mem, head, written);
            self.interrupt_status |= 1;
        }
    }

    fn handle_ctrl_cmd(&mut self, req: &[u8]) -> Vec<u8> {
        self.ctrl_cmds = self.ctrl_cmds.saturating_add(1);
        if req.len() < 4 {
            return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
        }
        let code = u32::from_le_bytes([req[0], req[1], req[2], req[3]]);
        match code {
            VIRTIO_SND_R_PCM_INFO => {
                if req.len() < 16 {
                    return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
                }
                let start_id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                let count = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                let size = u32::from_le_bytes([req[12], req[13], req[14], req[15]]) as usize;
                let Some(end_id) = start_id.checked_add(count) else {
                    return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
                };
                if end_id > NUM_STREAMS || size != PCM_INFO_ENTRY_BYTES {
                    return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
                }
                let mut out = Vec::with_capacity(4 + (count as usize) * PCM_INFO_ENTRY_BYTES);
                out.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                for id in start_id..end_id {
                    let mut entry = [0u8; PCM_INFO_ENTRY_BYTES];
                    let formats = 1u64 << VIRTIO_SND_PCM_FMT_S16;
                    let rates =
                        (1u64 << VIRTIO_SND_PCM_RATE_44100) | (1u64 << VIRTIO_SND_PCM_RATE_48000);
                    entry[8..16].copy_from_slice(&formats.to_le_bytes());
                    entry[16..24].copy_from_slice(&rates.to_le_bytes());
                    entry[24] = if id == 0 {
                        VIRTIO_SND_D_OUTPUT
                    } else {
                        VIRTIO_SND_D_INPUT
                    };
                    entry[25] = 1; // channels_min
                    entry[26] = 2; // channels_max
                    out.extend_from_slice(&entry);
                }
                out
            }
            VIRTIO_SND_R_PCM_SET_PARAMS => {
                if req.len() < 24 {
                    return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
                }
                let stream_id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                let channels = req[20];
                let format = req[21];
                let rate = req[22];
                if stream_id >= NUM_STREAMS
                    || !(1..=2).contains(&channels)
                    || format != VIRTIO_SND_PCM_FMT_S16
                    || (rate != VIRTIO_SND_PCM_RATE_44100 && rate != VIRTIO_SND_PCM_RATE_48000)
                {
                    return VIRTIO_SND_S_NOT_SUPP.to_le_bytes().to_vec();
                }
                let idx = stream_id as usize;
                self.stream_channels[idx] = channels;
                self.stream_states[idx] = PcmStreamState::ParamsSet;
                VIRTIO_SND_S_OK.to_le_bytes().to_vec()
            }
            VIRTIO_SND_R_PCM_PREPARE
            | VIRTIO_SND_R_PCM_RELEASE
            | VIRTIO_SND_R_PCM_START
            | VIRTIO_SND_R_PCM_STOP => {
                if req.len() < 8 {
                    return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
                }
                let stream_id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                if stream_id >= NUM_STREAMS {
                    return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
                }
                let idx = stream_id as usize;
                self.stream_states[idx] = match code {
                    VIRTIO_SND_R_PCM_PREPARE | VIRTIO_SND_R_PCM_STOP => PcmStreamState::Prepared,
                    VIRTIO_SND_R_PCM_START => PcmStreamState::Running,
                    _ => PcmStreamState::Idle,
                };
                VIRTIO_SND_S_OK.to_le_bytes().to_vec()
            }
            _ => VIRTIO_SND_S_NOT_SUPP.to_le_bytes().to_vec(),
        }
    }

    fn process_txq(&mut self, mem: &mut dyn GuestMem) {
        while let Some(head) = self.queues[VIRTIO_SND_VQ_TX as usize].pop_avail(mem) {
            let (ro, wo) = collect_chain(&self.queues[VIRTIO_SND_VQ_TX as usize], mem, head);
            let raw = read_chain_bytes(mem, &ro, 4 + MAX_XFER_BYTES);
            let status = if raw.len() >= 4 {
                let stream_id = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if stream_id == 0 {
                    let pcm = &raw[4..];
                    for &b in pcm {
                        if self.tx_pcm.len() >= PCM_RING_CAP {
                            self.tx_pcm.pop_front();
                        }
                        self.tx_pcm.push_back(b);
                    }
                    let frame_bytes = usize::from(self.stream_channels[0].clamp(1, 2)) * 2;
                    self.tx_frames = self
                        .tx_frames
                        .saturating_add((pcm.len() / frame_bytes) as u64);
                    VIRTIO_SND_S_OK
                } else {
                    VIRTIO_SND_S_BAD_MSG
                }
            } else {
                VIRTIO_SND_S_BAD_MSG
            };
            let mut st_buf = [0u8; 8];
            st_buf[0..4].copy_from_slice(&status.to_le_bytes());
            let written = write_chain_bytes(mem, &wo, &st_buf);
            let _ = self.queues[VIRTIO_SND_VQ_TX as usize].push_used(mem, head, written);
            self.interrupt_status |= 1;
        }
    }

    fn process_rxq(&mut self, mem: &mut dyn GuestMem) {
        while let Some(head) = self.queues[VIRTIO_SND_VQ_RX as usize].pop_avail(mem) {
            let (ro, wo) = collect_chain(&self.queues[VIRTIO_SND_VQ_RX as usize], mem, head);
            let hdr = read_chain_bytes(mem, &ro, 4);
            let total_wo: usize = wo.iter().map(|(_, l)| *l).sum();
            let written = if hdr.len() >= 4 && total_wo >= 8 {
                let stream_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let pcm_len = (total_wo - 8).min(MAX_XFER_BYTES);
                let mut out = vec![0u8; pcm_len + 8];
                let status = if stream_id == 1 {
                    for slot in &mut out[..pcm_len] {
                        *slot = self.rx_pcm.pop_front().unwrap_or(0);
                    }
                    let frame_bytes = usize::from(self.stream_channels[1].clamp(1, 2)) * 2;
                    self.rx_frames = self
                        .rx_frames
                        .saturating_add((pcm_len / frame_bytes) as u64);
                    VIRTIO_SND_S_OK
                } else {
                    VIRTIO_SND_S_BAD_MSG
                };
                out[pcm_len..pcm_len + 4].copy_from_slice(&status.to_le_bytes());
                write_chain_bytes(mem, &wo, &out)
            } else {
                let mut st_buf = [0u8; 8];
                st_buf[0..4].copy_from_slice(&VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                write_chain_bytes(mem, &wo, &st_buf)
            };
            let _ = self.queues[VIRTIO_SND_VQ_RX as usize].push_used(mem, head, written);
            self.interrupt_status |= 1;
        }
    }
}

type DescSegs = Vec<(u64, usize)>;

fn collect_chain(q: &VirtQueueState, mem: &dyn GuestMem, head: u16) -> (DescSegs, DescSegs) {
    let mut ro = Vec::new();
    let mut wo = Vec::new();
    let mut idx = head;
    for _ in 0..q.num {
        let Some((addr, len, flags, next)) = q.read_desc(mem, idx) else {
            break;
        };
        if len > 0 {
            if (flags & VIRTQ_DESC_F_WRITE) != 0 {
                wo.push((addr, len as usize));
            } else {
                ro.push((addr, len as usize));
            }
        }
        if (flags & VIRTQ_DESC_F_NEXT) == 0 {
            break;
        }
        idx = next;
    }
    (ro, wo)
}

fn read_chain_bytes(mem: &dyn GuestMem, segs: &[(u64, usize)], max_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for &(addr, len) in segs {
        let take = len.min(max_len.saturating_sub(out.len()));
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

fn write_chain_bytes(mem: &mut dyn GuestMem, segs: &[(u64, usize)], data: &[u8]) -> u32 {
    let mut off = 0usize;
    for &(addr, len) in segs {
        if off == data.len() {
            break;
        }
        let take = len.min(data.len() - off);
        if take > 0 && mem.write_bytes(addr, &data[off..off + take]) {
            off += take;
        }
    }
    u32::try_from(off).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::SliceGuestMem;

    fn setup_q(snd: &mut VirtioMmioSnd, mem: &mut dyn GuestMem, q: u32, base: u64) {
        for (off, val) in [
            (0x30, q),
            (0x38, 8),
            (0x80, base as u32),
            (0x84, 0),
            (0x90, (base + 0x1000) as u32),
            (0x94, 0),
            (0xA0, (base + 0x2000) as u32),
            (0xA4, 0),
            (0x44, 1),
        ] {
            snd.mmio_write(off, 4, val, mem);
        }
    }

    fn set_desc(
        mem: &mut dyn GuestMem,
        base: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let g = base + u64::from(idx) * 16;
        assert!(mem.write_u64(g, addr));
        assert!(mem.write_u32(g + 8, len));
        assert!(mem.write_u16(g + 12, flags));
        assert!(mem.write_u16(g + 14, next));
    }

    #[test]
    fn virtio_snd_mmio_controlq_txq_and_rxq_roundtrip() {
        let mut ram = vec![0u8; 0x3_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut snd = VirtioMmioSnd::new();

        assert_eq!(snd.mmio_read(0x000, 4), VIRTIO_MMIO_MAGIC);
        assert_eq!(snd.mmio_read(0x004, 4), VIRTIO_MMIO_VERSION);
        assert_eq!(snd.mmio_read(0x008, 4), VIRTIO_DEV_SND);
        assert_eq!(snd.mmio_read(0x00C, 4), VIRTIO_VENDOR_RUSTIC);
        assert_eq!(snd.mmio_read(0x104, 4), 2); // 2 PCM streams

        setup_q(&mut snd, &mut mem, VIRTIO_SND_VQ_CONTROL, 0x1000);
        setup_q(&mut snd, &mut mem, VIRTIO_SND_VQ_TX, 0x5000);
        setup_q(&mut snd, &mut mem, VIRTIO_SND_VQ_RX, 0x9000);
        snd.mmio_write(0x70, 4, 0x0F, &mut mem);
        assert!(snd.stats().driver_ok);

        // 1. PCM_INFO for streams 0..2
        let mut req = [0u8; 16];
        req[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_INFO.to_le_bytes());
        req[8..12].copy_from_slice(&2u32.to_le_bytes());
        req[12..16].copy_from_slice(&(PCM_INFO_ENTRY_BYTES as u32).to_le_bytes());
        assert!(mem.write_bytes(0xD000, &req));
        set_desc(&mut mem, 0x1000, 0, 0xD000, 16, VIRTQ_DESC_F_NEXT, 1);
        set_desc(&mut mem, 0x1000, 1, 0xD100, 4 + 64, VIRTQ_DESC_F_WRITE, 0);
        assert!(mem.write_u16(0x2004, 0));
        assert!(mem.write_u16(0x2002, 1));
        snd.mmio_write(0x50, 4, VIRTIO_SND_VQ_CONTROL, &mut mem);
        assert!(snd.interrupt_pending());
        snd.mmio_write(0x64, 4, 1, &mut mem);
        assert_eq!(mem.read_u32(0xD100), Some(VIRTIO_SND_S_OK));
        assert_eq!(mem.read_u8(0xD104 + 24), Some(VIRTIO_SND_D_OUTPUT));
        assert_eq!(mem.read_u8(0xD104 + 32 + 24), Some(VIRTIO_SND_D_INPUT));

        // 2. SET_PARAMS + PREPARE + START on stream 0
        let mut sp = [0u8; 24];
        sp[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_SET_PARAMS.to_le_bytes());
        sp[20] = 2;
        sp[21] = VIRTIO_SND_PCM_FMT_S16;
        sp[22] = VIRTIO_SND_PCM_RATE_48000;
        assert!(mem.write_bytes(0xD000, &sp));
        set_desc(&mut mem, 0x1000, 0, 0xD000, 24, VIRTQ_DESC_F_NEXT, 1);
        set_desc(&mut mem, 0x1000, 1, 0xD200, 4, VIRTQ_DESC_F_WRITE, 0);
        assert!(mem.write_u16(0x2006, 0));
        assert!(mem.write_u16(0x2002, 2));
        snd.mmio_write(0x50, 4, VIRTIO_SND_VQ_CONTROL, &mut mem);
        assert_eq!(mem.read_u32(0xD200), Some(VIRTIO_SND_S_OK));
        assert_eq!(snd.stats().output_state, PcmStreamState::ParamsSet);

        let mut start = [0u8; 8];
        start[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_START.to_le_bytes());
        assert!(mem.write_bytes(0xD000, &start));
        set_desc(&mut mem, 0x1000, 0, 0xD000, 8, VIRTQ_DESC_F_NEXT, 1);
        set_desc(&mut mem, 0x1000, 1, 0xD200, 4, VIRTQ_DESC_F_WRITE, 0);
        assert!(mem.write_u16(0x2008, 0));
        assert!(mem.write_u16(0x2002, 3));
        snd.mmio_write(0x50, 4, VIRTIO_SND_VQ_CONTROL, &mut mem);
        assert_eq!(snd.stats().output_state, PcmStreamState::Running);

        // 3. TX PCM playback via Queue 2 (stream 0 + 8 bytes = 2 stereo frames)
        assert!(mem.write_u32(0xE000, 0));
        assert!(mem.write_bytes(0xE004, &[1, 2, 3, 4, 5, 6, 7, 8]));
        set_desc(&mut mem, 0x5000, 0, 0xE000, 12, VIRTQ_DESC_F_NEXT, 1);
        set_desc(&mut mem, 0x5000, 1, 0xE100, 8, VIRTQ_DESC_F_WRITE, 0);
        assert!(mem.write_u16(0x6004, 0));
        assert!(mem.write_u16(0x6002, 1));
        snd.mmio_write(0x50, 4, VIRTIO_SND_VQ_TX, &mut mem);
        assert_eq!(mem.read_u32(0xE100), Some(VIRTIO_SND_S_OK));
        assert_eq!(snd.stats().tx_frames, 2);
        assert_eq!(snd.take_tx_pcm(), [1, 2, 3, 4, 5, 6, 7, 8]);

        // 4. RX PCM capture via Queue 3 (stream 1 reads pushed bytes)
        snd.push_rx_pcm(&[9, 8, 7, 6]);
        assert!(mem.write_u32(0xF000, 1));
        set_desc(&mut mem, 0x9000, 0, 0xF000, 4, VIRTQ_DESC_F_NEXT, 1);
        set_desc(
            &mut mem,
            0x9000,
            1,
            0xF100,
            4,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        set_desc(&mut mem, 0x9000, 2, 0xF200, 8, VIRTQ_DESC_F_WRITE, 0);
        assert!(mem.write_u16(0xA004, 0));
        assert!(mem.write_u16(0xA002, 1));
        snd.mmio_write(0x50, 4, VIRTIO_SND_VQ_RX, &mut mem);
        let mut rx_got = [0u8; 4];
        assert!(mem.read_bytes(0xF100, &mut rx_got));
        assert_eq!(rx_got, [9, 8, 7, 6]);
        assert_eq!(mem.read_u32(0xF200), Some(VIRTIO_SND_S_OK));
        assert_eq!(snd.stats().rx_frames, 1);
    }
}
