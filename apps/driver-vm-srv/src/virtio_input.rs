// SPDX-License-Identifier: Apache-2.0
//! OASIS VirtIO 1.2 MMIO Input Device (`DeviceID = 18`, 2 split virtqueues:
//! `eventq=0`, `statusq=1`) at `0xD000_4000` (IOAPIC GSI 9) (`M99`).

use alloc::{collections::VecDeque, vec::Vec};

use crate::{
    dd_ctrl::DdInputEvent,
    guest_mem::GuestMem,
    virtio_mmio::{
        VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_RUSTIC, VIRTQ_DESC_F_NEXT,
        VIRTQ_DESC_F_WRITE, VIRTQ_MAX_SIZE, VirtQueueState,
    },
};

/// VirtIO-MMIO v2 base GPA for `virtio-input` (slot 4, after `virtio-snd`).
pub const VIRTIO_MMIO_INPUT_BASE: u64 = 0xD000_4000;
/// VirtIO device ID for input devices (`OASIS VirtIO 1.2 §5.8`).
pub const VIRTIO_DEV_INPUT: u32 = 18;
/// I/O APIC GSI wired to `virtio-input` (`0xD000_4000`), matching `DEFAULT_CMDLINE`.
/// Uses free legacy IOAPIC GSI 15 (`< 16`) to avoid colliding with ACPI SCI IRQ 9.
pub const VIRTIO_INPUT_GSI: u8 = 15;

pub const VIRTIO_INPUT_VQ_EVENT: u32 = 0;
pub const VIRTIO_INPUT_VQ_STATUS: u32 = 1;

/// VirtIO 1.2 §5.8.4 `virtio_input_config_select` values.
pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_SERIAL: u8 = 0x02;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_PROP_BITS: u8 = 0x10;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

const NUM_QUEUES: usize = 2;
const EVENT_QUEUE_CAP: usize = 128;
const EVENT_WIRE_BYTES: usize = 8;
const VIRTIO_STATUS_DRIVER_OK: u32 = 0x04;
const INPUT_DEV_NAME: &[u8] = b"RusticOS Driver-Domain Input";
const INPUT_DEV_SERIAL: &[u8] = b"rustic-dd-input-0";

/// Summary counters exposed by [`VirtioMmioInput::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioInputStats {
    pub driver_ok: bool,
    pub events_delivered: u64,
    pub status_events_received: u64,
    pub pending_events: usize,
}

/// OASIS VirtIO 1.2 MMIO Input Device (`DeviceID = 18`, `eventq=0`, `statusq=1`).
#[derive(Clone, Debug)]
pub struct VirtioMmioInput {
    queues: [VirtQueueState; NUM_QUEUES],
    status: u32,
    interrupt_status: u32,
    feat_sel: [u32; 2],
    drv_feat: [u32; 2],
    queue_sel: u32,
    cfg_select: u8,
    cfg_subsel: u8,
    event_pending: VecDeque<DdInputEvent>,
    status_events: VecDeque<DdInputEvent>,
    events_delivered: u64,
    status_events_received: u64,
}

impl Default for VirtioMmioInput {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioMmioInput {
    pub fn new() -> Self {
        Self {
            queues: [VirtQueueState::default(); NUM_QUEUES],
            status: 0,
            interrupt_status: 0,
            feat_sel: [0; 2],
            drv_feat: [0; 2],
            queue_sel: 0,
            cfg_select: VIRTIO_INPUT_CFG_UNSET,
            cfg_subsel: 0,
            event_pending: VecDeque::new(),
            status_events: VecDeque::new(),
            events_delivered: 0,
            status_events_received: 0,
        }
    }

    pub const fn interrupt_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    pub fn stats(&self) -> VirtioInputStats {
        VirtioInputStats {
            driver_ok: (self.status & VIRTIO_STATUS_DRIVER_OK) != 0,
            events_delivered: self.events_delivered,
            status_events_received: self.status_events_received,
            pending_events: self.event_pending.len(),
        }
    }

    /// Enqueues a host-to-guest input event for `eventq` (Queue 0), dropping oldest on overflow.
    pub fn push_event(&mut self, ev: DdInputEvent) {
        if self.event_pending.len() >= EVENT_QUEUE_CAP {
            self.event_pending.pop_front();
        }
        self.event_pending.push_back(ev);
    }

    /// Drains guest-to-host events submitted on `statusq` (Queue 1).
    pub fn take_status_events(&mut self) -> Vec<DdInputEvent> {
        self.status_events.drain(..).collect()
    }

    /// Flushes queued host-to-guest events into guest `eventq` (Queue 0) writable descriptors.
    pub fn flush_events_to_guest(&mut self, mem: &mut dyn GuestMem) -> usize {
        let mut delivered = 0usize;
        while let Some(&ev) = self.event_pending.front() {
            let Some(head) = self.queues[0].pop_avail(mem) else {
                break;
            };
            let mut raw = [0u8; EVENT_WIRE_BYTES];
            raw[0..2].copy_from_slice(&ev.ev_type.to_le_bytes());
            raw[2..4].copy_from_slice(&ev.code.to_le_bytes());
            raw[4..8].copy_from_slice(&ev.value.to_le_bytes());

            let written = write_first_writable(&self.queues[0], mem, head, &raw);
            let _ = self.queues[0].push_used(mem, head, written);
            self.event_pending.pop_front();
            self.events_delivered = self.events_delivered.saturating_add(1);
            self.interrupt_status |= 1;
            delivered += 1;
        }
        delivered
    }

    fn process_statusq(&mut self, mem: &mut dyn GuestMem) {
        while let Some(head) = self.queues[1].pop_avail(mem) {
            let mut raw = [0u8; EVENT_WIRE_BYTES];
            let got = read_first_readable(&self.queues[1], mem, head, &mut raw);
            if got == EVENT_WIRE_BYTES {
                let ev = DdInputEvent {
                    ev_type: u16::from_le_bytes([raw[0], raw[1]]),
                    code: u16::from_le_bytes([raw[2], raw[3]]),
                    value: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
                };
                if self.status_events.len() >= EVENT_QUEUE_CAP {
                    self.status_events.pop_front();
                }
                self.status_events.push_back(ev);
                self.status_events_received = self.status_events_received.saturating_add(1);
            }
            let _ = self.queues[1].push_used(mem, head, 0);
            self.interrupt_status |= 1;
        }
    }

    fn reset_transport(&mut self) {
        self.queues = [VirtQueueState::default(); NUM_QUEUES];
        self.status = 0;
        self.interrupt_status = 0;
        self.feat_sel = [0; 2];
        self.drv_feat = [0; 2];
        self.queue_sel = 0;
        self.cfg_select = VIRTIO_INPUT_CFG_UNSET;
        self.cfg_subsel = 0;
    }

    fn build_config(&self) -> [u8; 136] {
        let mut cfg = [0u8; 136];
        cfg[0] = self.cfg_select;
        cfg[1] = self.cfg_subsel;
        let data = &mut cfg[8..136];
        let size: u8 = match self.cfg_select {
            VIRTIO_INPUT_CFG_ID_NAME => {
                data[..INPUT_DEV_NAME.len()].copy_from_slice(INPUT_DEV_NAME);
                INPUT_DEV_NAME.len() as u8
            }
            VIRTIO_INPUT_CFG_ID_SERIAL => {
                data[..INPUT_DEV_SERIAL.len()].copy_from_slice(INPUT_DEV_SERIAL);
                INPUT_DEV_SERIAL.len() as u8
            }
            VIRTIO_INPUT_CFG_ID_DEVIDS => {
                data[0..2].copy_from_slice(&0x0006u16.to_le_bytes()); // BUS_VIRTUAL
                data[2..4].copy_from_slice(&0x1AF4u16.to_le_bytes()); // vendor
                data[4..6].copy_from_slice(&0x0001u16.to_le_bytes()); // product
                data[6..8].copy_from_slice(&0x0001u16.to_le_bytes()); // version
                8
            }
            VIRTIO_INPUT_CFG_EV_BITS => match self.cfg_subsel {
                0 => {
                    data[0] = 0x0F; // EV_SYN | EV_KEY | EV_REL | EV_ABS
                    1
                }
                1 => {
                    // EV_KEY: standard keys (1..=127) + mouse buttons (0x110..=0x112)
                    data[0..16].fill(0xFF);
                    data[34] = 0x07; // BTN_LEFT(0x110), BTN_RIGHT(0x111), BTN_MIDDLE(0x112)
                    35
                }
                2 => {
                    data[0] = 0x03; // REL_X(0), REL_Y(1)
                    data[1] = 0x01; // REL_WHEEL(8)
                    2
                }
                3 => {
                    data[0] = 0x03; // ABS_X(0), ABS_Y(1)
                    1
                }
                _ => 0,
            },
            VIRTIO_INPUT_CFG_ABS_INFO if self.cfg_subsel <= 1 => {
                // min=0, max=32767, fuzz=0, flat=0, res=0 (5 x u32 LE = 20B)
                data[4..8].copy_from_slice(&32_767u32.to_le_bytes());
                20
            }
            _ => 0,
        };
        cfg[2] = size;
        cfg
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        match offset {
            0x000 => VIRTIO_MMIO_MAGIC,
            0x004 => VIRTIO_MMIO_VERSION,
            0x008 => VIRTIO_DEV_INPUT,
            0x00C => VIRTIO_VENDOR_RUSTIC,
            0x010 => u32::from(self.feat_sel[0] == 1),
            0x034 => u32::from((self.queue_sel as usize) < NUM_QUEUES) * u32::from(VIRTQ_MAX_SIZE),
            0x044 => self
                .queues
                .get(self.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            0x060 => self.interrupt_status,
            0x070 => self.status,
            0x0FC => 0,
            0x100..=0x187 => {
                let cfg = self.build_config();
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

    pub fn mmio_write(&mut self, offset: u64, size: u8, val: u32, mem: &mut dyn GuestMem) {
        match offset {
            0x014 => self.feat_sel[0] = val,
            0x020 if (self.feat_sel[1] as usize) < 2 => {
                self.drv_feat[self.feat_sel[1] as usize] = val;
            }
            0x024 => self.feat_sel[1] = val,
            0x030 => self.queue_sel = val,
            0x050 => {
                if val == VIRTIO_INPUT_VQ_EVENT {
                    let _ = self.flush_events_to_guest(mem);
                } else if val == VIRTIO_INPUT_VQ_STATUS {
                    self.process_statusq(mem);
                }
            }
            0x064 => self.interrupt_status &= !val,
            0x070 if val == 0 => self.reset_transport(),
            0x070 => self.status = val,
            0x100 => {
                self.cfg_select = (val & 0xFF) as u8;
                if size >= 2 {
                    self.cfg_subsel = ((val >> 8) & 0xFF) as u8;
                }
            }
            0x101 => {
                self.cfg_subsel = (val & 0xFF) as u8;
            }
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
}

fn write_first_writable(q: &VirtQueueState, mem: &mut dyn GuestMem, head: u16, data: &[u8]) -> u32 {
    let mut off = 0usize;
    let mut idx = head;
    for _ in 0..q.num {
        let Some((addr, len, flags, next)) = q.read_desc(mem, idx) else {
            break;
        };
        if (flags & VIRTQ_DESC_F_WRITE) != 0 && len > 0 {
            let take = (len as usize).min(data.len().saturating_sub(off));
            if take > 0 && mem.write_bytes(addr, &data[off..off + take]) {
                off += take;
            }
        }
        if (flags & VIRTQ_DESC_F_NEXT) == 0 || off == data.len() {
            break;
        }
        idx = next;
    }
    u32::try_from(off).unwrap_or(0)
}

fn read_first_readable(q: &VirtQueueState, mem: &dyn GuestMem, head: u16, dst: &mut [u8]) -> usize {
    let mut off = 0usize;
    let mut idx = head;
    for _ in 0..q.num {
        let Some((addr, len, flags, next)) = q.read_desc(mem, idx) else {
            break;
        };
        if (flags & VIRTQ_DESC_F_WRITE) == 0 && len > 0 {
            let take = (len as usize).min(dst.len().saturating_sub(off));
            if take > 0 && mem.read_bytes(addr, &mut dst[off..off + take]) {
                off += take;
            }
        }
        if (flags & VIRTQ_DESC_F_NEXT) == 0 || off == dst.len() {
            break;
        }
        idx = next;
    }
    off
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::SliceGuestMem;
    use alloc::vec;

    fn setup_q(inp: &mut VirtioMmioInput, mem: &mut dyn GuestMem, q: u32, base: u64) {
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
            inp.mmio_write(off, 4, val, mem);
        }
    }

    #[test]
    fn virtio_input_mmio_config_eventq_and_statusq_roundtrip() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut inp = VirtioMmioInput::new();

        assert_eq!(inp.mmio_read(0x000, 4), VIRTIO_MMIO_MAGIC);
        assert_eq!(inp.mmio_read(0x004, 4), VIRTIO_MMIO_VERSION);
        assert_eq!(inp.mmio_read(0x008, 4), VIRTIO_DEV_INPUT);
        assert_eq!(inp.mmio_read(0x00C, 4), VIRTIO_VENDOR_RUSTIC);

        // Dynamic config query: ID_NAME
        inp.mmio_write(0x100, 1, u32::from(VIRTIO_INPUT_CFG_ID_NAME), &mut mem);
        inp.mmio_write(0x101, 1, 0, &mut mem);
        assert_eq!(inp.mmio_read(0x102, 1), INPUT_DEV_NAME.len() as u32);
        assert_eq!(inp.mmio_read(0x108, 4), u32::from_le_bytes(*b"Rust"));

        // Dynamic config query: EV_BITS(EV_KEY=1) and ABS_INFO(ABS_X=0)
        inp.mmio_write(
            0x100,
            2,
            u32::from(VIRTIO_INPUT_CFG_EV_BITS) | (1 << 8),
            &mut mem,
        );
        assert_eq!(inp.mmio_read(0x102, 1), 35);
        inp.mmio_write(0x100, 1, u32::from(VIRTIO_INPUT_CFG_ABS_INFO), &mut mem);
        inp.mmio_write(0x101, 1, 0, &mut mem);
        assert_eq!(inp.mmio_read(0x102, 1), 20);
        assert_eq!(inp.mmio_read(0x10C, 4), 32_767);

        // Setup eventq (Q0) and statusq (Q1)
        setup_q(&mut inp, &mut mem, VIRTIO_INPUT_VQ_EVENT, 0x1000);
        setup_q(&mut inp, &mut mem, VIRTIO_INPUT_VQ_STATUS, 0x5000);
        inp.mmio_write(0x70, 4, 0x0F, &mut mem);
        assert!(inp.stats().driver_ok);

        // Guest posts 1 writable 8B descriptor on eventq
        assert!(mem.write_u64(0x1000, 0x9000));
        assert!(mem.write_u32(0x1008, 8));
        assert!(mem.write_u16(0x100C, VIRTQ_DESC_F_WRITE));
        assert!(mem.write_u16(0x2004, 0));
        assert!(mem.write_u16(0x2002, 1));

        inp.push_event(DdInputEvent::new(1, 30, 1));
        assert_eq!(inp.flush_events_to_guest(&mut mem), 1);
        assert!(inp.interrupt_pending());
        assert_eq!(mem.read_u16(0x9000), Some(1));
        assert_eq!(mem.read_u16(0x9002), Some(30));
        assert_eq!(mem.read_u32(0x9004), Some(1));
        assert_eq!(inp.stats().events_delivered, 1);

        // Guest submits 1 event on statusq (Q1)
        inp.mmio_write(0x64, 4, 1, &mut mem);
        assert!(mem.write_u16(0xA000, 2));
        assert!(mem.write_u16(0xA002, 0));
        assert!(mem.write_u32(0xA004, (-5i32) as u32));
        assert!(mem.write_u64(0x5000, 0xA000));
        assert!(mem.write_u32(0x5008, 8));
        assert!(mem.write_u16(0x500C, 0));
        assert!(mem.write_u16(0x6004, 0));
        assert!(mem.write_u16(0x6002, 1));
        inp.mmio_write(0x50, 4, VIRTIO_INPUT_VQ_STATUS, &mut mem);
        assert!(inp.interrupt_pending());
        assert_eq!(
            inp.take_status_events(),
            [DdInputEvent::new(2, 0, (-5i32) as u32)]
        );
    }
}
