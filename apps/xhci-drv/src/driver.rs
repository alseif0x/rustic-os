// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 PCIe USB xHCI 1.2 host controller and USB HID Boot Keyboard /
//! Mouse driver (`#![forbid(unsafe_code)]`).

use alloc::{collections::VecDeque, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::ipc as ipc_abi,
    hw::{self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    ipc::{Endpoint, Message},
    runtime as sdk_runtime,
};

use crate::{
    hid::{HidInterfaceConfig, HidKind, KeyboardState, MouseState, parse_hid_boot_config},
    msc::{
        CBW_LEN, CSW_LEN, CSW_STATUS_PASSED, MscInterfaceConfig, decode_csw,
        decode_read_capacity_10, encode_cbw, fnv1a_64, parse_msc_bot_config, scsi_inquiry,
        scsi_read_10, scsi_read_capacity_10, scsi_request_sense,
    },
    protocol::{
        CAP_CAPLENGTH, CAP_DBOFF, CAP_HCCPARAMS1, CAP_HCSPARAMS1, CAP_HCSPARAMS2, CAP_RTSOFF,
        CC_SHORT_PACKET, CC_SUCCESS, CMD_RING_OFFSET, CTRL_DATA_OFFSET, DCBAA_OFFSET,
        DEV_EP0_RING_REL, DEV_INT_RING_REL, DEV_OUT_CTX_REL, DEV_REPORT_BUF_REL, DMA_PAGES,
        EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT, EP_TYPE_CONTROL, EP_TYPE_INTERRUPT_IN, ERDP_EHB,
        ERST_OFFSET, EVENT_RING_OFFSET, INPUT_CTX_OFFSET, IR_ERDP, IR_ERSTBA, IR_ERSTSZ, IR_IMAN,
        IR0_OFFSET, MAX_EVENT_QUEUE, MAX_HID_DEVICES, MAX_PCI_SCAN_INDEX, MAX_POLL_EVENTS,
        MAX_SCRATCHPAD_PAGES, OP_CONFIG, OP_CRCR, OP_DCBAAP, OP_DNCTRL, OP_PORT_STRIDE,
        OP_PORTSC_BASE, OP_USBCMD, OP_USBSTS, PAGE_BYTES, PORTSC_CCS, PORTSC_CSC, PORTSC_PED,
        PORTSC_PP, PORTSC_PR, PORTSC_PRC, RING_TRBS, Reply, Request, SCRATCH_ARRAY_OFFSET,
        SCRATCH_PAGES_OFFSET, STATUS_INVALID, TRB_BYTES, TRB_TYPE_CMD_COMPLETION,
        TRB_TYPE_TRANSFER_EVENT, Trb, USB_CLASS_SUBCLASS, USBCMD_HCRST, USBCMD_INTE, USBCMD_RS,
        USBSTS_CNR, USBSTS_HCH, VirtioInputEvent, dci_in, dci_out, default_ep0_mps, dev_slot_base,
        encode_xhci_interval,
    },
    usb_net::{decode_usb_mac_string, pack_usb_net_word, parse_usb_net_config},
};

const RESET_POLL_BUDGET: usize = 500_000;
const EVENT_SPIN_BUDGET: usize = 200_000;
const EVENT_WAIT_TICKS: u64 = 150;
const IDLE_WAIT_TICKS: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware(u8),
    Protocol(u8),
}

impl DriverError {
    pub const fn exit_code(self) -> u64 {
        match self {
            Self::NotFound => 3,
            Self::Hardware(step) => 10 + step as u64,
            Self::Protocol(step) => 40 + step as u64,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ProducerRing {
    offset: usize,
    enqueue: usize,
    cycle: bool,
}

impl ProducerRing {
    const fn new(offset: usize) -> Self {
        Self {
            offset,
            enqueue: 0,
            cycle: true,
        }
    }

    fn push(&mut self, dma: &DmaBuffer, trb: Trb) -> Result<u64, DriverError> {
        let usable = RING_TRBS - 1;
        let trb_off = self.offset + self.enqueue * TRB_BYTES;
        write_trb(dma, trb_off, trb)?;
        self.enqueue += 1;
        if self.enqueue == usable {
            let link = Trb::link(dma.phys() + self.offset as u64, true, self.cycle);
            write_trb(dma, self.offset + usable * TRB_BYTES, link)?;
            self.enqueue = 0;
            self.cycle = !self.cycle;
        }
        Ok(dma.phys() + trb_off as u64)
    }
}

enum HidDeviceState {
    Keyboard(KeyboardState),
    Mouse(MouseState),
}

struct HidEndpoint {
    slot_id: u8,
    dci: u8,
    kind: HidKind,
    report_len: u32,
    report_offset: usize,
    int_ring: ProducerRing,
    state: HidDeviceState,
}

pub struct XhciDriver {
    dev: PciDevice,
    bar0: Option<MmioBar>,
    dma: DmaBuffer,
    op_base: usize,
    db_base: usize,
    ir0_base: usize,
    ctx_size: usize,
    cmd_ring: ProducerRing,
    ev_deq: usize,
    ev_cycle: bool,
    next_slot_idx: usize,
    devices: Vec<HidEndpoint>,
    queue: VecDeque<VirtioInputEvent>,
    msc_count: u64,
    msc_sectors: u64,
    msc_lba0_hash: u64,
    usb_net_count: u16,
    usb_net_mac: [u8; 6],
}

impl XhciDriver {
    /// Claims and initializes the first PCIe xHCI USB controller (`0C:03`) with
    /// at least one attached USB HID Boot Keyboard or Mouse.
    pub fn open() -> Result<Self, DriverError> {
        let mut last_err = DriverError::NotFound;
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(
                rustic_sdk::abi::hw::PCI_MATCH_CLASS,
                USB_CLASS_SUBCLASS,
                index,
            ) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            match Self::init_controller(dev) {
                Ok(driver) => return Ok(driver),
                Err(err) => {
                    last_err = err;
                    continue;
                }
            }
        }
        Err(last_err)
    }

    fn init_controller(dev: PciDevice) -> Result<Self, DriverError> {
        if dev
            .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
            .is_err()
        {
            let _ = dev.release();
            return Err(DriverError::Hardware(1));
        }

        let bar0 = match dev.map_bar(0) {
            Ok(bar) if bar.len() >= 0x1000 => bar,
            _ => {
                let _ = dev.release();
                return Err(DriverError::Hardware(2));
            }
        };

        let init = (|| -> Result<(DmaBuffer, usize, usize, usize, usize), DriverError> {
            let cap0 = bar0
                .read32(CAP_CAPLENGTH)
                .map_err(|_| DriverError::Hardware(3))?;
            let caplen = (cap0 & 0xff) as usize;
            let hciversion = ((cap0 >> 16) & 0xffff) as u16;
            if caplen < 0x20 || !(0x0096..=0x0200).contains(&hciversion) {
                return Err(DriverError::Protocol(1));
            }

            let hcsparams1 = bar0
                .read32(CAP_HCSPARAMS1)
                .map_err(|_| DriverError::Hardware(3))?;
            let hcsparams2 = bar0
                .read32(CAP_HCSPARAMS2)
                .map_err(|_| DriverError::Hardware(3))?;
            let hccparams1 = bar0
                .read32(CAP_HCCPARAMS1)
                .map_err(|_| DriverError::Hardware(3))?;
            let dboff = (bar0
                .read32(CAP_DBOFF)
                .map_err(|_| DriverError::Hardware(3))?
                & !0x03) as usize;
            let rtsoff = (bar0
                .read32(CAP_RTSOFF)
                .map_err(|_| DriverError::Hardware(3))?
                & !0x1f) as usize;

            let max_slots = (hcsparams1 & 0xff) as u8;
            let max_ports = ((hcsparams1 >> 24) & 0xff) as u8;
            let ctx_size = if (hccparams1 & (1 << 2)) != 0 { 64 } else { 32 };
            let ir0_base = rtsoff + IR0_OFFSET;
            if caplen + OP_PORTSC_BASE + usize::from(max_ports) * OP_PORT_STRIDE > bar0.len()
                || dboff + 64 > bar0.len()
                || ir0_base + 0x20 > bar0.len()
            {
                return Err(DriverError::Protocol(2));
            }

            // Halt and reset controller.
            let cmd = bar0
                .read32(caplen + OP_USBCMD)
                .map_err(|_| DriverError::Hardware(4))?;
            bar0.write32(caplen + OP_USBCMD, cmd & !USBCMD_RS)
                .map_err(|_| DriverError::Hardware(4))?;
            for _ in 0..RESET_POLL_BUDGET {
                if (bar0
                    .read32(caplen + OP_USBSTS)
                    .map_err(|_| DriverError::Hardware(4))?
                    & USBSTS_HCH)
                    != 0
                {
                    break;
                }
                core::hint::spin_loop();
            }

            bar0.write32(caplen + OP_USBCMD, USBCMD_HCRST)
                .map_err(|_| DriverError::Hardware(5))?;
            for _ in 0..RESET_POLL_BUDGET {
                let c = bar0
                    .read32(caplen + OP_USBCMD)
                    .map_err(|_| DriverError::Hardware(5))?;
                let s = bar0
                    .read32(caplen + OP_USBSTS)
                    .map_err(|_| DriverError::Hardware(5))?;
                if (c & USBCMD_HCRST) == 0 && (s & USBSTS_CNR) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            if (bar0
                .read32(caplen + OP_USBSTS)
                .map_err(|_| DriverError::Hardware(5))?
                & USBSTS_CNR)
                != 0
            {
                return Err(DriverError::Hardware(6));
            }

            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware(7))?;
            let dma_phys = dma.phys();

            // Wire optional scratchpad buffers (`MaxScratchpadBufs`).
            let scratch_lo = ((hcsparams2 >> 27) & 0x1f) as usize;
            let scratch_hi = ((hcsparams2 >> 21) & 0x1f) as usize;
            let scratch_count = (scratch_hi << 5) | scratch_lo;
            if scratch_count > 0 {
                if scratch_count > MAX_SCRATCHPAD_PAGES {
                    return Err(DriverError::Hardware(8));
                }
                for i in 0..scratch_count {
                    let page_phys = dma_phys + (SCRATCH_PAGES_OFFSET + i * PAGE_BYTES) as u64;
                    dma.write64(SCRATCH_ARRAY_OFFSET + i * 8, page_phys)
                        .map_err(|_| DriverError::Hardware(8))?;
                }
                dma.write64(DCBAA_OFFSET, dma_phys + SCRATCH_ARRAY_OFFSET as u64)
                    .map_err(|_| DriverError::Hardware(8))?;
            }

            // Program MaxSlotsEn, DNCTRL, DCBAAP, CRCR.
            let enabled_slots = max_slots.clamp(1, 16);
            bar0.write32(caplen + OP_CONFIG, u32::from(enabled_slots))
                .map_err(|_| DriverError::Hardware(9))?;
            bar0.write32(caplen + OP_DNCTRL, 0)
                .map_err(|_| DriverError::Hardware(9))?;
            write_mmio_u64(&bar0, caplen + OP_DCBAAP, dma_phys + DCBAA_OFFSET as u64)?;
            write_mmio_u64(
                &bar0,
                caplen + OP_CRCR,
                (dma_phys + CMD_RING_OFFSET as u64) | 1,
            )?;

            // Program Interrupter 0 Event Ring Segment Table (1 segment of 64 TRBs).
            let ev_ring_phys = dma_phys + EVENT_RING_OFFSET as u64;
            dma.write64(ERST_OFFSET, ev_ring_phys)
                .map_err(|_| DriverError::Hardware(10))?;
            dma.write32(ERST_OFFSET + 8, RING_TRBS as u32)
                .map_err(|_| DriverError::Hardware(10))?;
            dma.write32(ERST_OFFSET + 12, 0)
                .map_err(|_| DriverError::Hardware(10))?;
            fence(Ordering::SeqCst);

            bar0.write32(ir0_base + IR_ERSTSZ, 1)
                .map_err(|_| DriverError::Hardware(10))?;
            write_mmio_u64(&bar0, ir0_base + IR_ERDP, ev_ring_phys)?;
            write_mmio_u64(&bar0, ir0_base + IR_ERSTBA, dma_phys + ERST_OFFSET as u64)?;
            bar0.write32(ir0_base + IR_IMAN, 0x03)
                .map_err(|_| DriverError::Hardware(10))?;

            // Start xHCI controller (`R/S = 1`, `INTE = 1`).
            fence(Ordering::SeqCst);
            bar0.write32(caplen + OP_USBCMD, USBCMD_RS | USBCMD_INTE)
                .map_err(|_| DriverError::Hardware(11))?;
            for _ in 0..RESET_POLL_BUDGET {
                if (bar0
                    .read32(caplen + OP_USBSTS)
                    .map_err(|_| DriverError::Hardware(11))?
                    & USBSTS_HCH)
                    == 0
                {
                    break;
                }
                core::hint::spin_loop();
            }

            Ok((dma, caplen, dboff, ir0_base, ctx_size))
        })();

        let (dma, op_base, db_base, ir0_base, ctx_size) = match init {
            Ok(parts) => parts,
            Err(err) => {
                let _ = dev.release();
                return Err(err);
            }
        };

        let max_ports = ((bar0.read32(CAP_HCSPARAMS1).unwrap_or(0) >> 24) & 0xff) as u8;
        let mut driver = Self {
            dev,
            bar0: Some(bar0),
            dma,
            op_base,
            db_base,
            ir0_base,
            ctx_size,
            cmd_ring: ProducerRing::new(CMD_RING_OFFSET),
            ev_deq: 0,
            ev_cycle: true,
            next_slot_idx: 0,
            devices: Vec::with_capacity(MAX_HID_DEVICES),
            queue: VecDeque::with_capacity(MAX_EVENT_QUEUE),
            msc_count: 0,
            msc_sectors: 0,
            msc_lba0_hash: 0,
            usb_net_count: 0,
            usb_net_mac: [0; 6],
        };

        let mut first_port_err = DriverError::NotFound;
        for port_id in 1..=max_ports {
            if driver.next_slot_idx >= MAX_HID_DEVICES {
                break;
            }
            if let Err(err) = driver.probe_port(port_id)
                && first_port_err == DriverError::NotFound
                && err != DriverError::NotFound
            {
                first_port_err = err;
            }
        }

        if driver.devices.is_empty() && driver.msc_count == 0 && driver.usb_net_count == 0 {
            driver.shutdown();
            return Err(first_port_err);
        }
        Ok(driver)
    }

    fn probe_port(&mut self, port_id: u8) -> Result<(), DriverError> {
        let portsc_off = self.op_base + OP_PORTSC_BASE + usize::from(port_id - 1) * OP_PORT_STRIDE;
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(12))?;
        let portsc = bar0
            .read32(portsc_off)
            .map_err(|_| DriverError::Hardware(12))?;
        if (portsc & PORTSC_CCS) == 0 {
            return Err(DriverError::NotFound);
        }

        // Issue USB Port Reset when the port is connected but not yet enabled.
        if (portsc & PORTSC_PED) == 0 {
            bar0.write32(portsc_off, (portsc & PORTSC_PP) | PORTSC_PR)
                .map_err(|_| DriverError::Hardware(13))?;
            let mut reset_done = false;
            for _ in 0..RESET_POLL_BUDGET {
                let cur = bar0
                    .read32(portsc_off)
                    .map_err(|_| DriverError::Hardware(13))?;
                if (cur & PORTSC_PRC) != 0 || (cur & PORTSC_PED) != 0 {
                    // Clear change status bits while preserving Port Power (`PP`).
                    let _ = bar0.write32(portsc_off, (cur & PORTSC_PP) | PORTSC_PRC | PORTSC_CSC);
                    reset_done = (cur & PORTSC_PED) != 0;
                    break;
                }
                core::hint::spin_loop();
            }
            if !reset_done {
                return Err(DriverError::Hardware(14));
            }
        }

        let portsc = bar0
            .read32(portsc_off)
            .map_err(|_| DriverError::Hardware(15))?;
        let speed = ((portsc >> 10) & 0x0f) as u8;
        if speed == 0 {
            return Err(DriverError::Hardware(15));
        }

        // 1. ENABLE_SLOT command -> obtain xHCI slot_id.
        let cmd_ev = self
            .run_command(Trb::enable_slot(self.cmd_ring.cycle))
            .map_err(|_| DriverError::Hardware(16))?;
        let slot_id = cmd_ev.slot_id();
        if slot_id == 0 {
            return Err(DriverError::Hardware(16));
        }

        let dev_idx = self.next_slot_idx;
        let slot_base = dev_slot_base(dev_idx).ok_or(DriverError::Hardware(17))?;
        let out_ctx_off = slot_base + DEV_OUT_CTX_REL;
        let ep0_ring_off = slot_base + DEV_EP0_RING_REL;
        let int_ring_off = slot_base + DEV_INT_RING_REL;
        let report_off = slot_base + DEV_REPORT_BUF_REL;

        // Zero device slot memory (Output Context + EP0/INT rings).
        for off in (0..PAGE_BYTES).step_by(8) {
            self.dma
                .write64(slot_base + off, 0)
                .map_err(|_| DriverError::Hardware(17))?;
        }

        // Point DCBAA[slot_id] to Output Device Context.
        let dma_phys = self.dma.phys();
        self.dma
            .write64(
                DCBAA_OFFSET + usize::from(slot_id) * 8,
                dma_phys + out_ctx_off as u64,
            )
            .map_err(|_| DriverError::Hardware(17))?;

        // 2. Build Input Context and issue ADDRESS_DEVICE.
        self.zero_input_context()?;
        // Input Control Context (index 0): Add Flags (DW1) = Slot (bit 0) | EP0 (bit 1).
        self.dma
            .write32(INPUT_CTX_OFFSET + 4, (1 << 0) | (1 << 1))
            .map_err(|_| DriverError::Hardware(18))?;
        // Slot Context (index 1): Context Entries = 1, Speed = speed, Root Hub Port = port_id.
        let slot_ctx_off = INPUT_CTX_OFFSET + self.ctx_size;
        self.dma
            .write32(slot_ctx_off, (1 << 27) | (u32::from(speed) << 20))
            .map_err(|_| DriverError::Hardware(18))?;
        self.dma
            .write32(slot_ctx_off + 4, u32::from(port_id) << 16)
            .map_err(|_| DriverError::Hardware(18))?;
        // EP0 Context (index 2): Control Bi-dir (4), CErr = 3, MPS, TR Dequeue Pointer | DCS=1.
        let ep0_ctx_off = INPUT_CTX_OFFSET + 2 * self.ctx_size;
        let mps0 = u32::from(default_ep0_mps(speed));
        self.dma
            .write32(
                ep0_ctx_off + 4,
                (mps0 << 16) | (EP_TYPE_CONTROL << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(18))?;
        self.dma
            .write64(ep0_ctx_off + 8, (dma_phys + ep0_ring_off as u64) | 1)
            .map_err(|_| DriverError::Hardware(18))?;
        self.dma
            .write32(ep0_ctx_off + 16, 8)
            .map_err(|_| DriverError::Hardware(18))?;

        let _ = self
            .run_command(Trb::address_device(
                dma_phys + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(19))?;

        let mut ep0_ring = ProducerRing::new(ep0_ring_off);

        // 3a. Read 18-byte Device Descriptor to learn `bNumConfigurations`.
        for off in (0..24).step_by(8) {
            self.dma
                .write64(CTRL_DATA_OFFSET + off, 0)
                .map_err(|_| DriverError::Hardware(20))?;
        }
        let get_dev = [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0x00];
        let num_configs = if self
            .control_transfer(slot_id, &mut ep0_ring, get_dev, Some(18))
            .is_ok()
        {
            self.dma.read8(CTRL_DATA_OFFSET + 17).unwrap_or(1).max(1)
        } else {
            1
        };

        // 3b. GET_DESCRIPTOR(CONFIGURATION, index=0, len=128) to detect HID, MSC, or USB-Ethernet.
        for off in (0..128).step_by(8) {
            self.dma
                .write64(CTRL_DATA_OFFSET + off, 0)
                .map_err(|_| DriverError::Hardware(20))?;
        }
        let get_cfg = [0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 128, 0x00];
        self.control_transfer(slot_id, &mut ep0_ring, get_cfg, Some(128))
            .map_err(|_| DriverError::Hardware(20))?;

        let mut cfg_bytes = [0u8; 128];
        for (i, b) in cfg_bytes.iter_mut().enumerate() {
            *b = self
                .dma
                .read8(CTRL_DATA_OFFSET + i)
                .map_err(|_| DriverError::Hardware(21))?;
        }
        let hid_cfg: HidInterfaceConfig = match parse_hid_boot_config(&cfg_bytes) {
            Some(cfg) => cfg,
            None => {
                if let Some(msc_cfg) = parse_msc_bot_config(&cfg_bytes) {
                    self.next_slot_idx += 1;
                    return self.probe_msc_bot(slot_id, out_ctx_off, &mut ep0_ring, msc_cfg);
                }
                let mut net_cfg = parse_usb_net_config(&cfg_bytes);
                if num_configs > 1 && (net_cfg.is_none() || net_cfg.is_some_and(|c| !c.is_ecm)) {
                    for off in (0..128).step_by(8) {
                        let _ = self.dma.write64(CTRL_DATA_OFFSET + off, 0);
                    }
                    let get_cfg1 = [0x80, 0x06, 0x01, 0x02, 0x00, 0x00, 128, 0x00];
                    if self
                        .control_transfer(slot_id, &mut ep0_ring, get_cfg1, Some(128))
                        .is_ok()
                    {
                        let mut cfg1 = [0u8; 128];
                        for (i, b) in cfg1.iter_mut().enumerate() {
                            *b = self.dma.read8(CTRL_DATA_OFFSET + i).unwrap_or(0);
                        }
                        if let Some(ecm) = parse_usb_net_config(&cfg1) {
                            net_cfg = Some(ecm);
                        }
                    }
                }
                if let Some(usb_net) = net_cfg {
                    self.next_slot_idx += 1;
                    let mut mac = [0u8; 6];
                    if usb_net.mac_string_index != 0 {
                        for off in (0..64).step_by(8) {
                            let _ = self.dma.write64(CTRL_DATA_OFFSET + off, 0);
                        }
                        let get_str = [
                            0x80,
                            0x06,
                            usb_net.mac_string_index,
                            0x03,
                            0x09,
                            0x04,
                            64,
                            0x00,
                        ];
                        if self
                            .control_transfer(slot_id, &mut ep0_ring, get_str, Some(64))
                            .is_ok()
                        {
                            let mut str_buf = [0u8; 64];
                            for (i, b) in str_buf.iter_mut().enumerate() {
                                *b = self.dma.read8(CTRL_DATA_OFFSET + i).unwrap_or(0);
                            }
                            if let Some(parsed_mac) = decode_usb_mac_string(&str_buf) {
                                mac = parsed_mac;
                            }
                        }
                    }
                    self.usb_net_count = self.usb_net_count.saturating_add(1);
                    self.usb_net_mac = mac;
                    return Ok(());
                }
                return Err(DriverError::Protocol(3));
            }
        };
        self.next_slot_idx += 1;

        // 4. SET_CONFIGURATION, SET_PROTOCOL(0 = Boot), SET_IDLE(0).
        let set_cfg = [
            0x00,
            0x09,
            hid_cfg.config_value,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        self.control_transfer(slot_id, &mut ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(22))?;

        let set_proto = [
            0x21,
            0x0b,
            0x00,
            0x00,
            hid_cfg.interface_num,
            0x00,
            0x00,
            0x00,
        ];
        let _ = self.control_transfer(slot_id, &mut ep0_ring, set_proto, None);

        let set_idle = [
            0x21,
            0x0a,
            0x00,
            0x00,
            hid_cfg.interface_num,
            0x00,
            0x00,
            0x00,
        ];
        let _ = self.control_transfer(slot_id, &mut ep0_ring, set_idle, None);

        // 5. CONFIGURE_ENDPOINT for Interrupt IN (`DCI = ep_num * 2 + 1`).
        let dci = dci_in(hid_cfg.ep_num);
        self.zero_input_context()?;
        self.dma
            .write32(INPUT_CTX_OFFSET + 4, (1 << 0) | (1u32 << dci))
            .map_err(|_| DriverError::Hardware(23))?;
        // Copy Output Slot Context into Input Slot Context and raise Context Entries to `dci`.
        let out_dw0 = self
            .dma
            .read32(out_ctx_off)
            .map_err(|_| DriverError::Hardware(23))?;
        let out_dw1 = self
            .dma
            .read32(out_ctx_off + 4)
            .map_err(|_| DriverError::Hardware(23))?;
        let updated_dw0 = (out_dw0 & !(0x1f << 27)) | (u32::from(dci) << 27);
        self.dma
            .write32(slot_ctx_off, updated_dw0)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(slot_ctx_off + 4, out_dw1)
            .map_err(|_| DriverError::Hardware(23))?;

        let ep_ctx_off = INPUT_CTX_OFFSET + (usize::from(dci) + 1) * self.ctx_size;
        let interval = u32::from(encode_xhci_interval(speed, hid_cfg.interval));
        let mps = u32::from(hid_cfg.max_packet_size.clamp(8, 64));
        self.dma
            .write32(ep_ctx_off, interval << 16)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(
                ep_ctx_off + 4,
                (mps << 16) | (EP_TYPE_INTERRUPT_IN << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write64(ep_ctx_off + 8, (dma_phys + int_ring_off as u64) | 1)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(ep_ctx_off + 16, (mps << 16) | 8)
            .map_err(|_| DriverError::Hardware(23))?;

        let _ = self
            .run_command(Trb::configure_endpoint(
                dma_phys + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(24))?;

        let report_len = match hid_cfg.kind {
            HidKind::Keyboard => 8,
            HidKind::Mouse => 4,
        };
        let state = match hid_cfg.kind {
            HidKind::Keyboard => HidDeviceState::Keyboard(KeyboardState::default()),
            HidKind::Mouse => HidDeviceState::Mouse(MouseState::default()),
        };

        let mut ep = HidEndpoint {
            slot_id,
            dci,
            kind: hid_cfg.kind,
            report_len,
            report_offset: report_off,
            int_ring: ProducerRing::new(int_ring_off),
            state,
        };
        self.arm_interrupt_in(&mut ep)?;
        self.devices.push(ep);
        Ok(())
    }

    fn probe_msc_bot(
        &mut self,
        slot_id: u8,
        out_ctx_off: usize,
        ep0_ring: &mut ProducerRing,
        msc: MscInterfaceConfig,
    ) -> Result<(), DriverError> {
        const MSC_DMA_PAGES: u64 = 3;
        const BULK_OUT_RING_OFF: usize = 0x0000;
        const BULK_IN_RING_OFF: usize = 0x0400;
        const CBW_OFF: usize = PAGE_BYTES;
        const CSW_OFF: usize = PAGE_BYTES + 0x0100;
        const DATA_OFF: usize = 2 * PAGE_BYTES;

        // 1. SET_CONFIGURATION on EP0.
        let set_cfg = [0x00, 0x09, msc.config_value, 0, 0, 0, 0, 0];
        self.control_transfer(slot_id, ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(22))?;

        // 2. Allocate temporary 3-page DMA buffer for Bulk OUT/IN rings + CBW/CSW/Data.
        let msc_dma = DmaBuffer::alloc(MSC_DMA_PAGES).map_err(|_| DriverError::Hardware(23))?;
        let msc_phys = msc_dma.phys();
        for off in (0..PAGE_BYTES).step_by(8) {
            msc_dma
                .write64(off, 0)
                .map_err(|_| DriverError::Hardware(23))?;
        }

        // 3. CONFIGURE_ENDPOINT for both Bulk OUT and Bulk IN endpoints.
        let dci_o = dci_out(msc.bulk_out_ep);
        let dci_i = dci_in(msc.bulk_in_ep);
        let max_dci = dci_o.max(dci_i);
        self.zero_input_context()?;
        self.dma
            .write32(
                INPUT_CTX_OFFSET + 4,
                (1 << 0) | (1u32 << dci_o) | (1u32 << dci_i),
            )
            .map_err(|_| DriverError::Hardware(23))?;

        let slot_ctx_off = INPUT_CTX_OFFSET + self.ctx_size;
        let out_dw0 = self
            .dma
            .read32(out_ctx_off)
            .map_err(|_| DriverError::Hardware(23))?;
        let out_dw1 = self
            .dma
            .read32(out_ctx_off + 4)
            .map_err(|_| DriverError::Hardware(23))?;
        let updated_dw0 = (out_dw0 & !(0x1f << 27)) | (u32::from(max_dci) << 27);
        self.dma
            .write32(slot_ctx_off, updated_dw0)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(slot_ctx_off + 4, out_dw1)
            .map_err(|_| DriverError::Hardware(23))?;

        let out_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_o) + 1) * self.ctx_size;
        let out_mps = u32::from(msc.bulk_out_mps.clamp(8, 512));
        self.dma
            .write32(
                out_ep_off + 4,
                (out_mps << 16) | (EP_TYPE_BULK_OUT << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write64(out_ep_off + 8, (msc_phys + BULK_OUT_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(out_ep_off + 16, 512)
            .map_err(|_| DriverError::Hardware(23))?;

        let in_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_i) + 1) * self.ctx_size;
        let in_mps = u32::from(msc.bulk_in_mps.clamp(8, 512));
        self.dma
            .write32(
                in_ep_off + 4,
                (in_mps << 16) | (EP_TYPE_BULK_IN << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write64(in_ep_off + 8, (msc_phys + BULK_IN_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(in_ep_off + 16, 512)
            .map_err(|_| DriverError::Hardware(23))?;

        let _ = self
            .run_command(Trb::configure_endpoint(
                self.dma.phys() + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(24))?;

        let mut out_ring = ProducerRing::new(BULK_OUT_RING_OFF);
        let mut in_ring = ProducerRing::new(BULK_IN_RING_OFF);
        let mut tag = 0x5255_0001u32;

        // 4. SCSI INQUIRY (36 bytes) to verify Bulk-Only Transport handshake.
        let mut inq = [0u8; 36];
        let inq_status = self.bot_scsi_in(
            &msc_dma,
            slot_id,
            dci_o,
            dci_i,
            &mut out_ring,
            &mut in_ring,
            CBW_OFF,
            CSW_OFF,
            DATA_OFF,
            tag,
            &scsi_inquiry(36),
            &mut inq,
        )?;
        tag = tag.wrapping_add(1);
        if inq_status != CSW_STATUS_PASSED {
            return Err(DriverError::Protocol(4));
        }

        // 5. SCSI READ CAPACITY(10) (retry once after REQUEST SENSE if Unit Attention).
        let mut cap_buf = [0u8; 8];
        let mut cap_status = self.bot_scsi_in(
            &msc_dma,
            slot_id,
            dci_o,
            dci_i,
            &mut out_ring,
            &mut in_ring,
            CBW_OFF,
            CSW_OFF,
            DATA_OFF,
            tag,
            &scsi_read_capacity_10(),
            &mut cap_buf,
        )?;
        tag = tag.wrapping_add(1);
        if cap_status != CSW_STATUS_PASSED {
            let mut sense = [0u8; 18];
            let _ = self.bot_scsi_in(
                &msc_dma,
                slot_id,
                dci_o,
                dci_i,
                &mut out_ring,
                &mut in_ring,
                CBW_OFF,
                CSW_OFF,
                DATA_OFF,
                tag,
                &scsi_request_sense(18),
                &mut sense,
            );
            tag = tag.wrapping_add(1);
            cap_status = self.bot_scsi_in(
                &msc_dma,
                slot_id,
                dci_o,
                dci_i,
                &mut out_ring,
                &mut in_ring,
                CBW_OFF,
                CSW_OFF,
                DATA_OFF,
                tag,
                &scsi_read_capacity_10(),
                &mut cap_buf,
            )?;
            tag = tag.wrapping_add(1);
        }
        if cap_status != CSW_STATUS_PASSED {
            return Err(DriverError::Protocol(5));
        }
        let (sectors, block_len) =
            decode_read_capacity_10(&cap_buf).ok_or(DriverError::Protocol(5))?;
        if sectors == 0 || block_len != 512 {
            return Err(DriverError::Protocol(5));
        }

        // 6. SCSI READ(10) LBA 0 (512 bytes) and digest with FNV-1a-64.
        let mut sector0 = [0u8; 512];
        let rd_status = self.bot_scsi_in(
            &msc_dma,
            slot_id,
            dci_o,
            dci_i,
            &mut out_ring,
            &mut in_ring,
            CBW_OFF,
            CSW_OFF,
            DATA_OFF,
            tag,
            &scsi_read_10(0, 1),
            &mut sector0,
        )?;
        if rd_status != CSW_STATUS_PASSED {
            return Err(DriverError::Protocol(6));
        }

        self.msc_count += 1;
        self.msc_sectors = sectors;
        self.msc_lba0_hash = fnv1a_64(&sector0);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn bot_scsi_in(
        &mut self,
        msc_dma: &DmaBuffer,
        slot_id: u8,
        dci_o: u8,
        dci_i: u8,
        out_ring: &mut ProducerRing,
        in_ring: &mut ProducerRing,
        cbw_off: usize,
        csw_off: usize,
        data_off: usize,
        tag: u32,
        cdb: &[u8],
        out_data: &mut [u8],
    ) -> Result<u8, DriverError> {
        let cbw =
            encode_cbw(tag, out_data.len() as u32, true, 0, cdb).ok_or(DriverError::Protocol(4))?;
        for (i, &b) in cbw.iter().enumerate() {
            msc_dma
                .write8(cbw_off + i, b)
                .map_err(|_| DriverError::Hardware(29))?;
        }
        for i in 0..CSW_LEN {
            msc_dma
                .write8(csw_off + i, 0)
                .map_err(|_| DriverError::Hardware(29))?;
        }
        let msc_phys = msc_dma.phys();

        // Phase 1: CBW out on Bulk OUT endpoint.
        let cbw_trb = Trb::normal_out(msc_phys + cbw_off as u64, CBW_LEN as u32, out_ring.cycle);
        let cbw_phys = out_ring.push(msc_dma, cbw_trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(29))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
            .map_err(|_| DriverError::Hardware(29))?;
        let ev1 = self.wait_for_event(|ev| {
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == dci_o
                && ev.param == cbw_phys
        })?;
        if ev1.completion_code() != CC_SUCCESS {
            return Err(DriverError::Hardware(29));
        }

        // Phase 2: Data IN on Bulk IN endpoint (when non-empty).
        if !out_data.is_empty() {
            let data_trb = Trb::normal_in(
                msc_phys + data_off as u64,
                out_data.len() as u32,
                in_ring.cycle,
            );
            let data_phys = in_ring.push(msc_dma, data_trb)?;
            fence(Ordering::SeqCst);
            let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(29))?;
            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_i))
                .map_err(|_| DriverError::Hardware(29))?;
            let ev2 = self.wait_for_event(|ev| {
                ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                    && ev.slot_id() == slot_id
                    && ev.endpoint_id() == dci_i
                    && ev.param == data_phys
            })?;
            let cc = ev2.completion_code();
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
                return Err(DriverError::Hardware(30));
            }
            for (i, dst) in out_data.iter_mut().enumerate() {
                *dst = msc_dma
                    .read8(data_off + i)
                    .map_err(|_| DriverError::Hardware(30))?;
            }
        }

        // Phase 3: CSW IN (13 bytes) on Bulk IN endpoint.
        let csw_trb = Trb::normal_in(msc_phys + csw_off as u64, CSW_LEN as u32, in_ring.cycle);
        let csw_phys = in_ring.push(msc_dma, csw_trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(30))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_i))
            .map_err(|_| DriverError::Hardware(30))?;
        let ev3 = self.wait_for_event(|ev| {
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == dci_i
                && ev.param == csw_phys
        })?;
        let cc3 = ev3.completion_code();
        if cc3 != CC_SUCCESS && cc3 != CC_SHORT_PACKET {
            return Err(DriverError::Hardware(30));
        }

        let mut raw_csw = [0u8; CSW_LEN];
        for (i, dst) in raw_csw.iter_mut().enumerate() {
            *dst = msc_dma
                .read8(csw_off + i)
                .map_err(|_| DriverError::Hardware(30))?;
        }
        let csw = decode_csw(&raw_csw).ok_or(DriverError::Protocol(7))?;
        if csw.tag != tag {
            return Err(DriverError::Protocol(7));
        }
        Ok(csw.status)
    }

    fn zero_input_context(&self) -> Result<(), DriverError> {
        let bytes = 33 * self.ctx_size;
        for off in (0..bytes).step_by(8) {
            self.dma
                .write64(INPUT_CTX_OFFSET + off, 0)
                .map_err(|_| DriverError::Hardware(25))?;
        }
        Ok(())
    }

    fn arm_interrupt_in(&self, ep: &mut HidEndpoint) -> Result<(), DriverError> {
        let buf_phys = self.dma.phys() + ep.report_offset as u64;
        let trb = Trb::normal_in(buf_phys, ep.report_len, ep.int_ring.cycle);
        ep.int_ring.push(&self.dma, trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(26))?;
        bar0.write32(
            self.db_base + usize::from(ep.slot_id) * 4,
            u32::from(ep.dci),
        )
        .map_err(|_| DriverError::Hardware(26))?;
        Ok(())
    }

    fn run_command(&mut self, trb: Trb) -> Result<Trb, DriverError> {
        let cmd_phys = self.cmd_ring.push(&self.dma, trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(27))?;
        bar0.write32(self.db_base, 0)
            .map_err(|_| DriverError::Hardware(27))?;

        self.wait_for_event(|ev| ev.trb_type() == TRB_TYPE_CMD_COMPLETION && ev.param == cmd_phys)
    }

    fn control_transfer(
        &mut self,
        slot_id: u8,
        ep0_ring: &mut ProducerRing,
        setup: [u8; 8],
        in_len: Option<u32>,
    ) -> Result<(), DriverError> {
        let trt = if in_len.is_some() { 3 } else { 0 };
        let _ = ep0_ring.push(&self.dma, Trb::setup_stage(setup, trt, ep0_ring.cycle))?;
        if let Some(len) = in_len {
            let data_phys = self.dma.phys() + CTRL_DATA_OFFSET as u64;
            let _ = ep0_ring.push(
                &self.dma,
                Trb::data_stage(data_phys, len, true, ep0_ring.cycle),
            )?;
        }
        // Status stage direction is OUT (false) after IN Data stage, or IN (true) for No-Data.
        let status_dir_in = in_len.is_none();
        let status_phys =
            ep0_ring.push(&self.dma, Trb::status_stage(status_dir_in, ep0_ring.cycle))?;
        fence(Ordering::SeqCst);

        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(28))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, 1)
            .map_err(|_| DriverError::Hardware(28))?;

        let _ = self.wait_for_event(|ev| {
            let cc = ev.completion_code();
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == 1
                && (ev.param == status_phys || (cc != CC_SUCCESS && cc != CC_SHORT_PACKET))
        })?;
        Ok(())
    }

    fn wait_for_event(&mut self, predicate: impl Fn(Trb) -> bool) -> Result<Trb, DriverError> {
        for _ in 0..EVENT_SPIN_BUDGET {
            if let Some(ev) = self.pop_event()? {
                if predicate(ev) {
                    let cc = ev.completion_code();
                    if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                        return Ok(ev);
                    }
                    return Err(DriverError::Hardware(29));
                }
            } else {
                core::hint::spin_loop();
            }
        }
        let deadline = sdk_runtime::clock().saturating_add(EVENT_WAIT_TICKS);
        while sdk_runtime::clock() < deadline {
            if let Some(ev) = self.pop_event()? {
                if predicate(ev) {
                    let cc = ev.completion_code();
                    if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                        return Ok(ev);
                    }
                    return Err(DriverError::Hardware(29));
                }
            } else {
                core::hint::spin_loop();
            }
        }
        Err(DriverError::Hardware(30))
    }

    fn pop_event(&mut self) -> Result<Option<Trb>, DriverError> {
        let off = EVENT_RING_OFFSET + self.ev_deq * TRB_BYTES;
        let trb = read_trb(&self.dma, off)?;
        if trb.cycle() != self.ev_cycle {
            return Ok(None);
        }
        fence(Ordering::SeqCst);
        self.ev_deq += 1;
        if self.ev_deq == RING_TRBS {
            self.ev_deq = 0;
            self.ev_cycle = !self.ev_cycle;
        }
        let new_erdp = self.dma.phys() + (EVENT_RING_OFFSET + self.ev_deq * TRB_BYTES) as u64;
        if let Some(bar0) = self.bar0.as_ref() {
            let _ = write_mmio_u64(bar0, self.ir0_base + IR_ERDP, new_erdp | ERDP_EHB);
        }
        Ok(Some(trb))
    }

    pub fn poll_all(&mut self) {
        let mut decoded = Vec::new();
        for _ in 0..64 {
            let Ok(Some(ev)) = self.pop_event() else {
                break;
            };
            if ev.trb_type() != TRB_TYPE_TRANSFER_EVENT {
                continue;
            }
            let cc = ev.completion_code();
            let slot_id = ev.slot_id();
            let dci = ev.endpoint_id();
            let Some(dev_pos) = self
                .devices
                .iter()
                .position(|d| d.slot_id == slot_id && d.dci == dci)
            else {
                continue;
            };

            if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                let report_offset = self.devices[dev_pos].report_offset;
                let report_len = self.devices[dev_pos].report_len as usize;
                let mut report = [0u8; 8];
                let mut ok = true;
                for (i, byte) in report.iter_mut().take(report_len.min(8)).enumerate() {
                    match self.dma.read8(report_offset + i) {
                        Ok(b) => *byte = b,
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    decoded.clear();
                    match &mut self.devices[dev_pos].state {
                        HidDeviceState::Keyboard(kbd) => {
                            kbd.process_report(&report[..report_len], &mut decoded);
                        }
                        HidDeviceState::Mouse(mouse) => {
                            mouse.process_report(&report[..report_len], &mut decoded);
                        }
                    }
                    for item in decoded.drain(..) {
                        if self.queue.len() >= MAX_EVENT_QUEUE {
                            let _ = self.queue.pop_front();
                        }
                        self.queue.push_back(item);
                    }
                }
            }

            // Re-arm the Interrupt IN Normal TRB immediately.
            let buf_phys = self.dma.phys() + self.devices[dev_pos].report_offset as u64;
            let report_len = self.devices[dev_pos].report_len;
            let cycle = self.devices[dev_pos].int_ring.cycle;
            let trb = Trb::normal_in(buf_phys, report_len, cycle);
            if self.devices[dev_pos].int_ring.push(&self.dma, trb).is_ok() {
                fence(Ordering::SeqCst);
                if let Some(bar0) = self.bar0.as_ref() {
                    let _ = bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci));
                }
            }
        }
    }

    pub fn device_count(&self) -> u64 {
        self.devices.len() as u64
    }

    pub fn keyboard_count(&self) -> u64 {
        self.devices
            .iter()
            .filter(|d| d.kind == HidKind::Keyboard)
            .count() as u64
    }

    pub fn pointer_count(&self) -> u64 {
        self.devices
            .iter()
            .filter(|d| d.kind == HidKind::Mouse)
            .count() as u64
    }

    pub fn drain_events(&mut self) -> ([VirtioInputEvent; MAX_POLL_EVENTS], usize) {
        self.poll_all();
        let mut out = [VirtioInputEvent::default(); MAX_POLL_EVENTS];
        let mut count = 0usize;
        while count < MAX_POLL_EVENTS {
            let Some(ev) = self.queue.pop_front() else {
                break;
            };
            out[count] = ev;
            count += 1;
        }
        (out, count)
    }

    pub fn shutdown(mut self) {
        if let Some(bar0) = self.bar0.take() {
            let _ = bar0.write32(self.op_base + OP_USBCMD, 0);
            fence(Ordering::SeqCst);
        }
        let _ = self.dev.release();
    }
}

fn write_trb(dma: &DmaBuffer, offset: usize, trb: Trb) -> Result<(), DriverError> {
    dma.write64(offset, trb.param)
        .map_err(|_| DriverError::Hardware(31))?;
    dma.write32(offset + 8, trb.status)
        .map_err(|_| DriverError::Hardware(31))?;
    fence(Ordering::SeqCst);
    dma.write32(offset + 12, trb.control)
        .map_err(|_| DriverError::Hardware(31))?;
    Ok(())
}

fn read_trb(dma: &DmaBuffer, offset: usize) -> Result<Trb, DriverError> {
    let control = dma
        .read32(offset + 12)
        .map_err(|_| DriverError::Hardware(32))?;
    fence(Ordering::SeqCst);
    let param = dma.read64(offset).map_err(|_| DriverError::Hardware(32))?;
    let status = dma
        .read32(offset + 8)
        .map_err(|_| DriverError::Hardware(32))?;
    Ok(Trb::new(param, status, control))
}

fn write_mmio_u64(bar: &MmioBar, offset: usize, value: u64) -> Result<(), DriverError> {
    bar.write32(offset, value as u32)
        .map_err(|_| DriverError::Hardware(33))?;
    bar.write32(offset + 4, (value >> 32) as u32)
        .map_err(|_| DriverError::Hardware(33))?;
    Ok(())
}

fn send_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: Reply,
) -> Result<(), rustic_sdk::Error> {
    let message = Message::new(correlation, &reply.encode())?;
    loop {
        match endpoint.send(&message) {
            Ok(()) => return Ok(()),
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                sdk_runtime::wait_set(&[endpoint.token()], 1)
                    .map_err(|_| rustic_sdk::Error::Protocol)?;
            }
            Err(err) => return Err(err),
        }
    }
}

pub fn run(client_channel: u64, client_pid: u64, _reserved: u64) -> u64 {
    if client_channel == 0 {
        return 1;
    }
    let endpoint = Endpoint::from_bootstrap(client_channel);

    let mut driver = match XhciDriver::open() {
        Ok(d) => d,
        Err(err) => {
            let _ = endpoint.close();
            return err.exit_code();
        }
    };

    let wait_token = endpoint.token();
    loop {
        driver.poll_all();

        let msg = match endpoint.receive() {
            Ok(message) => message,
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                if sdk_runtime::wait_set(&[wait_token], IDLE_WAIT_TICKS).is_ok() {
                    continue;
                }
                break;
            }
            Err(_) => break,
        };

        let correlation = msg.correlation();
        if client_pid != 0 && msg.sender() != client_pid {
            if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                break;
            }
            continue;
        }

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
            Request::Info => {
                driver.poll_all();
                let reply = Reply::info_full(
                    driver.device_count(),
                    driver.keyboard_count(),
                    driver.pointer_count(),
                    driver.msc_count,
                    driver.msc_sectors,
                    driver.msc_lba0_hash,
                    pack_usb_net_word(driver.usb_net_count, driver.usb_net_mac),
                );
                if send_reply(&endpoint, correlation, reply).is_err() {
                    break;
                }
            }
            Request::Poll => {
                let (events, count) = driver.drain_events();
                if send_reply(&endpoint, correlation, Reply::events(&events[..count])).is_err() {
                    break;
                }
            }
            Request::Exit => {
                driver.shutdown();
                let _ = send_reply(&endpoint, correlation, Reply::ok());
                let _ = endpoint.close();
                return 0;
            }
        }
    }

    driver.shutdown();
    let _ = endpoint.close();
    0
}
