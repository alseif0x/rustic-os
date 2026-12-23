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
    vmo::{Vmo, VmoMapping},
};

use crate::{
    block_proto::{
        BLK_STATUS_INVALID, BLK_STATUS_IO, BLK_STATUS_NO_VMO, BlockReply, BlockRequest,
        validate_io_range,
    },
    hid::{HidInterfaceConfig, HidKind, KeyboardState, MouseState, parse_hid_boot_config},
    msc::{
        CBW_LEN, CSW_LEN, CSW_STATUS_PASSED, MscInterfaceConfig, decode_csw,
        decode_read_capacity_10, encode_cbw, fnv1a_64, parse_msc_bot_config, scsi_inquiry,
        scsi_read_10, scsi_read_capacity_10, scsi_request_sense, scsi_write_10,
    },
    net_proto::{
        ETH_MTU, MAX_ETH_FRAME_BYTES, MIN_ETH_FRAME_BYTES, NET_STATUS_BOUNDS, NET_STATUS_INVALID,
        NET_STATUS_IO, NET_STATUS_NO_VMO, NetReply, NetRequest, validate_net_vmo_range,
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
        USBLEGCTLSTS_OFFSET, USBLEGSUP_BIOS_OWNED, USBLEGSUP_OS_OWNED, USBSTS_CNR, USBSTS_HCH,
        VirtioInputEvent, XECP_ID_LEGACY_SUPPORT, XECP_MAX_CHAIN, clear_usblegctlsts_smis, dci_in,
        dci_out, default_ep0_mps, dev_slot_base, encode_xhci_interval, xecp_initial_offset,
        xecp_step,
    },
    usb_net::{UsbNetConfig, decode_usb_mac_string, pack_usb_net_word, parse_usb_net_config},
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

const MSC_DMA_PAGES: u64 = 3;
const MSC_BULK_OUT_RING_OFF: usize = 0x0000;
const MSC_BULK_IN_RING_OFF: usize = 0x0400;
const MSC_CBW_OFF: usize = PAGE_BYTES;
const MSC_CSW_OFF: usize = PAGE_BYTES + 0x0100;
const MSC_DATA_OFF: usize = 2 * PAGE_BYTES;

const USB_NET_DMA_PAGES: u64 = 6;
const USB_NET_OUT_RING_OFF: usize = 0x0000;
const USB_NET_IN_RING_OFF: usize = 0x0400;
const USB_NET_TX_BUF_OFF: usize = PAGE_BYTES;
const USB_NET_RX_BASE_OFF: usize = 2 * PAGE_BYTES;
const USB_NET_RX_SLOTS: usize = 8;
const USB_NET_RX_SLOT_BYTES: usize = 2048;
const MAX_NET_RX_QUEUE: usize = 64;

struct MscDevice {
    dma: DmaBuffer,
    slot_id: u8,
    port_id: u8,
    dci_o: u8,
    dci_i: u8,
    out_ring: ProducerRing,
    in_ring: ProducerRing,
    next_tag: u32,
    sectors: u64,
}

struct UsbNetDevice {
    dma: DmaBuffer,
    slot_id: u8,
    dci_o: u8,
    dci_i: u8,
    bulk_out_mps: u16,
    mac: [u8; 6],
    out_ring: ProducerRing,
    in_ring: ProducerRing,
    rx_trb_phys: [u64; USB_NET_RX_SLOTS],
    rx_queue: VecDeque<Vec<u8>>,
}

pub struct XhciDriver {
    dev: PciDevice,
    bar0: Option<MmioBar>,
    dma: DmaBuffer,
    op_base: usize,
    db_base: usize,
    ir0_base: usize,
    ctx_size: usize,
    max_ports: u8,
    probed_ports: u32,
    cmd_ring: ProducerRing,
    ev_deq: usize,
    ev_cycle: bool,
    next_slot_idx: usize,
    devices: Vec<HidEndpoint>,
    queue: VecDeque<VirtioInputEvent>,
    msc_dev: Option<MscDevice>,
    msc_count: u64,
    msc_sectors: u64,
    msc_lba0_hash: u64,
    usb_net_dev: Option<UsbNetDevice>,
    usb_net_count: u16,
    usb_net_mac: [u8; 6],
}

impl XhciDriver {
    /// Claims and initializes the first PCIe xHCI USB controller (`0C:03`).
    /// When `allow_empty` is `false`, requires at least one attached USB HID, MSC, or USB-Net
    /// device; when `allow_empty` is `true`, keeps the controller open for runtime USB hotplug.
    pub fn open(allow_empty: bool) -> Result<Self, DriverError> {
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
            match Self::init_controller(dev, allow_empty) {
                Ok(driver) => return Ok(driver),
                Err(err) => {
                    last_err = err;
                    continue;
                }
            }
        }
        Err(last_err)
    }

    fn init_controller(dev: PciDevice, allow_empty: bool) -> Result<Self, DriverError> {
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

            // Bare-metal UEFI BIOS-to-OS ownership handoff (`USBLEGSUP` / `USBLEGCTLSTS`)
            // before halting or resetting the xHCI host controller.
            perform_bios_handoff(&bar0, hccparams1)?;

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
            max_ports,
            probed_ports: 0,
            cmd_ring: ProducerRing::new(CMD_RING_OFFSET),
            ev_deq: 0,
            ev_cycle: true,
            next_slot_idx: 0,
            devices: Vec::with_capacity(MAX_HID_DEVICES),
            queue: VecDeque::with_capacity(MAX_EVENT_QUEUE),
            msc_dev: None,
            msc_count: 0,
            msc_sectors: 0,
            msc_lba0_hash: 0,
            usb_net_dev: None,
            usb_net_count: 0,
            usb_net_mac: [0; 6],
        };

        let mut first_port_err = DriverError::NotFound;
        for port_id in 1..=max_ports {
            if driver.next_slot_idx >= MAX_HID_DEVICES {
                break;
            }
            match driver.probe_port(port_id) {
                Ok(()) => {
                    if port_id <= 32 {
                        driver.probed_ports |= 1u32 << (port_id - 1);
                    }
                }
                Err(err) => {
                    if first_port_err == DriverError::NotFound && err != DriverError::NotFound {
                        first_port_err = err;
                    }
                }
            }
        }

        if !allow_empty
            && driver.devices.is_empty()
            && driver.msc_count == 0
            && driver.usb_net_count == 0
        {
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
        } else if (portsc & PORTSC_CSC) != 0 {
            let _ = bar0.write32(portsc_off, (portsc & PORTSC_PP) | PORTSC_CSC);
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
                    return self.probe_msc_bot(
                        slot_id,
                        port_id,
                        out_ctx_off,
                        &mut ep0_ring,
                        msc_cfg,
                    );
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
                    if usb_net.is_ecm && self.usb_net_dev.is_none() {
                        let _ =
                            self.init_usb_net(slot_id, out_ctx_off, &mut ep0_ring, usb_net, mac);
                    }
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
        port_id: u8,
        out_ctx_off: usize,
        ep0_ring: &mut ProducerRing,
        msc: MscInterfaceConfig,
    ) -> Result<(), DriverError> {
        // 1. SET_CONFIGURATION on EP0.
        let set_cfg = [0x00, 0x09, msc.config_value, 0, 0, 0, 0, 0];
        self.control_transfer(slot_id, ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(22))?;

        // 2. Allocate persistent 3-page DMA buffer for Bulk OUT/IN rings + CBW/CSW/4 KiB Data.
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
            .write64(
                out_ep_off + 8,
                (msc_phys + MSC_BULK_OUT_RING_OFF as u64) | 1,
            )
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
            .write64(in_ep_off + 8, (msc_phys + MSC_BULK_IN_RING_OFF as u64) | 1)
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

        let mut out_ring = ProducerRing::new(MSC_BULK_OUT_RING_OFF);
        let mut in_ring = ProducerRing::new(MSC_BULK_IN_RING_OFF);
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
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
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
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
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
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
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
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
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
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &scsi_read_10(0, 1),
            &mut sector0,
        )?;
        tag = tag.wrapping_add(1);
        if rd_status != CSW_STATUS_PASSED {
            return Err(DriverError::Protocol(6));
        }

        self.msc_count += 1;
        self.msc_sectors = sectors;
        self.msc_lba0_hash = fnv1a_64(&sector0);
        if self.msc_dev.is_none() {
            self.msc_dev = Some(MscDevice {
                dma: msc_dma,
                slot_id,
                port_id,
                dci_o,
                dci_i,
                out_ring,
                in_ring,
                next_tag: tag,
                sectors,
            });
        }
        Ok(())
    }

    fn init_usb_net(
        &mut self,
        slot_id: u8,
        out_ctx_off: usize,
        ep0_ring: &mut ProducerRing,
        usb_net: UsbNetConfig,
        mac: [u8; 6],
    ) -> Result<(), DriverError> {
        // 1. Activate CDC-ECM configuration and Bulk-capable Data alternate setting.
        let set_cfg = [
            0x00,
            0x09,
            usb_net.config_value,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        self.control_transfer(slot_id, ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(34))?;

        if usb_net.data_alt != 0 {
            let set_iface = [
                0x01,
                0x0b,
                usb_net.data_alt,
                0x00,
                usb_net.data_iface,
                0x00,
                0x00,
                0x00,
            ];
            self.control_transfer(slot_id, ep0_ring, set_iface, None)
                .map_err(|_| DriverError::Hardware(35))?;
        }

        // Best-effort CDC-ECM SET_ETHERNET_PACKET_FILTER (Directed + Broadcast + Multicast + Promiscuous).
        let set_filter = [0x21, 0x43, 0x0f, 0x00, usb_net.comm_iface, 0x00, 0x00, 0x00];
        let _ = self.control_transfer(slot_id, ep0_ring, set_filter, None);

        // 2. Allocate dedicated 6-page (24 KiB) DMA pool for CDC-ECM Bulk rings + TX + 8x2KiB RX slots.
        let net_dma = DmaBuffer::alloc(USB_NET_DMA_PAGES).map_err(|_| DriverError::Hardware(36))?;
        for off in (0..(USB_NET_DMA_PAGES as usize) * PAGE_BYTES).step_by(8) {
            let _ = net_dma.write64(off, 0);
        }
        let net_phys = net_dma.phys();

        let dci_o = dci_out(usb_net.bulk_out_ep);
        let dci_i = dci_in(usb_net.bulk_in_ep);
        let max_dci = dci_o.max(dci_i);

        for off in (0..PAGE_BYTES).step_by(8) {
            let _ = self.dma.write64(INPUT_CTX_OFFSET + off, 0);
        }
        let add_flags = 1u32 | (1u32 << dci_o) | (1u32 << dci_i);
        self.dma
            .write32(INPUT_CTX_OFFSET + 4, add_flags)
            .map_err(|_| DriverError::Hardware(36))?;

        let slot_ctx_off = INPUT_CTX_OFFSET + self.ctx_size;
        let out_dw0 = self
            .dma
            .read32(out_ctx_off)
            .map_err(|_| DriverError::Hardware(36))?;
        let out_dw1 = self
            .dma
            .read32(out_ctx_off + 4)
            .map_err(|_| DriverError::Hardware(36))?;
        let updated_dw0 = (out_dw0 & !(0x1f << 27)) | (u32::from(max_dci) << 27);
        self.dma
            .write32(slot_ctx_off, updated_dw0)
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write32(slot_ctx_off + 4, out_dw1)
            .map_err(|_| DriverError::Hardware(36))?;

        let out_mps = usb_net.bulk_out_mps.clamp(8, 512);
        let out_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_o) + 1) * self.ctx_size;
        self.dma
            .write32(
                out_ep_off + 4,
                (u32::from(out_mps) << 16) | (EP_TYPE_BULK_OUT << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write64(out_ep_off + 8, (net_phys + USB_NET_OUT_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write32(out_ep_off + 16, 1514)
            .map_err(|_| DriverError::Hardware(36))?;

        let in_mps = usb_net.bulk_in_mps.clamp(8, 512);
        let in_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_i) + 1) * self.ctx_size;
        self.dma
            .write32(
                in_ep_off + 4,
                (u32::from(in_mps) << 16) | (EP_TYPE_BULK_IN << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write64(in_ep_off + 8, (net_phys + USB_NET_IN_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write32(in_ep_off + 16, 1514)
            .map_err(|_| DriverError::Hardware(36))?;

        let _ = self
            .run_command(Trb::configure_endpoint(
                self.dma.phys() + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(37))?;

        let out_ring = ProducerRing::new(USB_NET_OUT_RING_OFF);
        let mut in_ring = ProducerRing::new(USB_NET_IN_RING_OFF);
        let mut rx_trb_phys = [0u64; USB_NET_RX_SLOTS];

        // 3. Pre-post 8 pipelined 2048-byte Bulk IN TRBs for incoming CDC-ECM Ethernet frames.
        for (slot, phys_slot) in rx_trb_phys.iter_mut().enumerate() {
            let buf_phys = net_phys + (USB_NET_RX_BASE_OFF + slot * USB_NET_RX_SLOT_BYTES) as u64;
            let trb = Trb::normal_in(buf_phys, USB_NET_RX_SLOT_BYTES as u32, in_ring.cycle);
            *phys_slot = in_ring.push(&net_dma, trb)?;
        }
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(37))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_i))
            .map_err(|_| DriverError::Hardware(37))?;

        self.usb_net_dev = Some(UsbNetDevice {
            dma: net_dma,
            slot_id,
            dci_o,
            dci_i,
            bulk_out_mps: out_mps,
            mac,
            out_ring,
            in_ring,
            rx_trb_phys,
            rx_queue: VecDeque::with_capacity(MAX_NET_RX_QUEUE),
        });
        Ok(())
    }

    pub fn usb_net_mac_active(&self) -> Option<[u8; 6]> {
        self.usb_net_dev.as_ref().map(|d| d.mac)
    }

    pub fn usb_net_send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
        if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame.len()) {
            return Err(NET_STATUS_BOUNDS);
        }
        let (slot_id, dci_o, needs_zlp, tx_phys_addr, trb_phys) = {
            let net = self.usb_net_dev.as_mut().ok_or(NET_STATUS_IO)?;
            for (i, &b) in frame.iter().enumerate() {
                net.dma
                    .write8(USB_NET_TX_BUF_OFF + i, b)
                    .map_err(|_| NET_STATUS_IO)?;
            }
            let tx_phys_addr = net.dma.phys() + USB_NET_TX_BUF_OFF as u64;
            let tx_trb = Trb::normal_out(tx_phys_addr, frame.len() as u32, net.out_ring.cycle);
            let trb_phys = net
                .out_ring
                .push(&net.dma, tx_trb)
                .map_err(|_| NET_STATUS_IO)?;
            let needs_zlp =
                net.bulk_out_mps > 0 && frame.len().is_multiple_of(usize::from(net.bulk_out_mps));
            (net.slot_id, net.dci_o, needs_zlp, tx_phys_addr, trb_phys)
        };
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(NET_STATUS_IO)?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
            .map_err(|_| NET_STATUS_IO)?;
        let _ = self
            .wait_for_event(|ev| {
                ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                    && ev.slot_id() == slot_id
                    && ev.endpoint_id() == dci_o
                    && ev.param == trb_phys
            })
            .map_err(|_| NET_STATUS_IO)?;

        // CDC-ECM framing: append a Zero-Length Packet when length is an exact multiple of MPS.
        if needs_zlp {
            let zlp_phys = {
                let net = self.usb_net_dev.as_mut().ok_or(NET_STATUS_IO)?;
                let zlp = Trb::normal_out(tx_phys_addr, 0, net.out_ring.cycle);
                net.out_ring
                    .push(&net.dma, zlp)
                    .map_err(|_| NET_STATUS_IO)?
            };
            fence(Ordering::SeqCst);
            let bar0 = self.bar0.as_ref().ok_or(NET_STATUS_IO)?;
            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
                .map_err(|_| NET_STATUS_IO)?;
            let _ = self
                .wait_for_event(|ev| {
                    ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                        && ev.slot_id() == slot_id
                        && ev.endpoint_id() == dci_o
                        && ev.param == zlp_phys
                })
                .map_err(|_| NET_STATUS_IO)?;
        }
        Ok(())
    }

    pub fn usb_net_recv_frame(&mut self, timeout_ticks: u64) -> Option<Vec<u8>> {
        self.poll_all();
        if let Some(frame) = self
            .usb_net_dev
            .as_mut()
            .and_then(|d| d.rx_queue.pop_front())
        {
            return Some(frame);
        }
        if timeout_ticks == 0 {
            return None;
        }
        let deadline = sdk_runtime::clock().saturating_add(timeout_ticks);
        while sdk_runtime::clock() < deadline {
            self.poll_all();
            if let Some(frame) = self
                .usb_net_dev
                .as_mut()
                .and_then(|d| d.rx_queue.pop_front())
            {
                return Some(frame);
            }
            core::hint::spin_loop();
        }
        None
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

    #[allow(clippy::too_many_arguments)]
    fn bot_scsi_out(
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
        in_data: &[u8],
    ) -> Result<u8, DriverError> {
        let cbw =
            encode_cbw(tag, in_data.len() as u32, false, 0, cdb).ok_or(DriverError::Protocol(4))?;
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
        for (i, &b) in in_data.iter().enumerate() {
            msc_dma
                .write8(data_off + i, b)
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

        // Phase 2: Data OUT on Bulk OUT endpoint (when non-empty).
        if !in_data.is_empty() {
            let data_trb = Trb::normal_out(
                msc_phys + data_off as u64,
                in_data.len() as u32,
                out_ring.cycle,
            );
            let data_phys = out_ring.push(msc_dma, data_trb)?;
            fence(Ordering::SeqCst);
            let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(29))?;
            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
                .map_err(|_| DriverError::Hardware(29))?;
            let ev2 = self.wait_for_event(|ev| {
                ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                    && ev.slot_id() == slot_id
                    && ev.endpoint_id() == dci_o
                    && ev.param == data_phys
            })?;
            let cc = ev2.completion_code();
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
                return Err(DriverError::Hardware(30));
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

    /// Scans xHCI root hub ports for hotplugged or detached USB Mass Storage / HID devices.
    pub fn poll_hotplug(&mut self) {
        let limit = self.max_ports.min(32);
        for port_id in 1..=limit {
            let bit = 1u32 << (port_id - 1);
            let portsc_off =
                self.op_base + OP_PORTSC_BASE + usize::from(port_id - 1) * OP_PORT_STRIDE;
            let Some(portsc) = self
                .bar0
                .as_ref()
                .and_then(|bar| bar.read32(portsc_off).ok())
            else {
                break;
            };
            let connected = (portsc & PORTSC_CCS) != 0;
            let was_probed = (self.probed_ports & bit) != 0;
            if connected && !was_probed && self.next_slot_idx < MAX_HID_DEVICES {
                if self.probe_port(port_id).is_ok() {
                    self.probed_ports |= bit;
                }
            } else if !connected && was_probed {
                if let Some(bar0) = self.bar0.as_ref() {
                    let _ = bar0.write32(portsc_off, (portsc & PORTSC_PP) | PORTSC_CSC);
                }
                self.probed_ports &= !bit;
                if self.msc_dev.as_ref().is_some_and(|m| m.port_id == port_id) {
                    self.msc_dev = None;
                    self.msc_count = self.msc_count.saturating_sub(1);
                    self.msc_sectors = 0;
                    self.msc_lba0_hash = 0;
                }
            }
        }
    }

    pub fn msc_sectors_live(&self) -> u64 {
        self.msc_dev.as_ref().map_or(0, |m| m.sectors)
    }

    pub fn msc_read_sectors(&mut self, sector: u64, count: u64, out: &mut [u8]) -> Result<(), u64> {
        let mut msc = self.msc_dev.take().ok_or(BLK_STATUS_IO)?;
        let lba = sector as u32;
        let blocks = count as u16;
        let cdb = scsi_read_10(lba, blocks);
        let tag = msc.next_tag;
        msc.next_tag = msc.next_tag.wrapping_add(1);
        let mut res = self.bot_scsi_in(
            &msc.dma,
            msc.slot_id,
            msc.dci_o,
            msc.dci_i,
            &mut msc.out_ring,
            &mut msc.in_ring,
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &cdb,
            out,
        );
        if matches!(res, Ok(st) if st != CSW_STATUS_PASSED) {
            let mut sense = [0u8; 18];
            let sense_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            let _ = self.bot_scsi_in(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                sense_tag,
                &scsi_request_sense(18),
                &mut sense,
            );
            let retry_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            res = self.bot_scsi_in(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                retry_tag,
                &cdb,
                out,
            );
        }
        self.msc_dev = Some(msc);
        match res {
            Ok(CSW_STATUS_PASSED) => Ok(()),
            _ => Err(BLK_STATUS_IO),
        }
    }

    pub fn msc_write_sectors(&mut self, sector: u64, count: u64, data: &[u8]) -> Result<(), u64> {
        let mut msc = self.msc_dev.take().ok_or(BLK_STATUS_IO)?;
        let lba = sector as u32;
        let blocks = count as u16;
        let cdb = scsi_write_10(lba, blocks);
        let tag = msc.next_tag;
        msc.next_tag = msc.next_tag.wrapping_add(1);
        let mut res = self.bot_scsi_out(
            &msc.dma,
            msc.slot_id,
            msc.dci_o,
            msc.dci_i,
            &mut msc.out_ring,
            &mut msc.in_ring,
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &cdb,
            data,
        );
        if matches!(res, Ok(st) if st != CSW_STATUS_PASSED) {
            let mut sense = [0u8; 18];
            let sense_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            let _ = self.bot_scsi_in(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                sense_tag,
                &scsi_request_sense(18),
                &mut sense,
            );
            let retry_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            res = self.bot_scsi_out(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                retry_tag,
                &cdb,
                data,
            );
        }
        self.msc_dev = Some(msc);
        match res {
            Ok(CSW_STATUS_PASSED) => Ok(()),
            _ => Err(BLK_STATUS_IO),
        }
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
                self.handle_hid_event(ev);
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
                self.handle_hid_event(ev);
            } else {
                core::hint::spin_loop();
            }
        }
        Err(DriverError::Hardware(30))
    }

    fn handle_hid_event(&mut self, ev: Trb) {
        if ev.trb_type() != TRB_TYPE_TRANSFER_EVENT {
            return;
        }
        let cc = ev.completion_code();
        let slot_id = ev.slot_id();
        let dci = ev.endpoint_id();

        if let Some(net) = self.usb_net_dev.as_mut()
            && net.slot_id == slot_id
            && net.dci_i == dci
        {
            if let Some(slot_idx) = net.rx_trb_phys.iter().position(|&p| p == ev.param) {
                if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                    let residual = (ev.status & 0x00FF_FFFF) as usize;
                    let actual = USB_NET_RX_SLOT_BYTES.saturating_sub(residual);
                    if (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&actual) {
                        let base = USB_NET_RX_BASE_OFF + slot_idx * USB_NET_RX_SLOT_BYTES;
                        let mut frame = Vec::with_capacity(actual);
                        let mut ok = true;
                        for i in 0..actual {
                            match net.dma.read8(base + i) {
                                Ok(b) => frame.push(b),
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            if net.rx_queue.len() >= MAX_NET_RX_QUEUE {
                                let _ = net.rx_queue.pop_front();
                            }
                            net.rx_queue.push_back(frame);
                        }
                    }
                }
                let buf_phys = net.dma.phys()
                    + (USB_NET_RX_BASE_OFF + slot_idx * USB_NET_RX_SLOT_BYTES) as u64;
                let trb = Trb::normal_in(buf_phys, USB_NET_RX_SLOT_BYTES as u32, net.in_ring.cycle);
                if let Ok(phys) = net.in_ring.push(&net.dma, trb) {
                    net.rx_trb_phys[slot_idx] = phys;
                    fence(Ordering::SeqCst);
                    if let Some(bar0) = self.bar0.as_ref() {
                        let _ =
                            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci));
                    }
                }
            }
            return;
        }

        let Some(dev_pos) = self
            .devices
            .iter()
            .position(|d| d.slot_id == slot_id && d.dci == dci)
        else {
            return;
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
                let mut decoded = Vec::new();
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
        for _ in 0..64 {
            let Ok(Some(ev)) = self.pop_event() else {
                break;
            };
            self.handle_hid_event(ev);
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

fn perform_bios_handoff(bar0: &MmioBar, hccparams1: u32) -> Result<(), DriverError> {
    let mut next_off = xecp_initial_offset(hccparams1, bar0.len());
    for _ in 0..XECP_MAX_CHAIN {
        let Some(off) = next_off else {
            break;
        };
        let leg_sup = bar0.read32(off).map_err(|_| DriverError::Hardware(3))?;
        let (cap_id, next) = xecp_step(leg_sup, off, bar0.len());
        if cap_id == XECP_ID_LEGACY_SUPPORT {
            if (leg_sup & USBLEGSUP_BIOS_OWNED) != 0 {
                bar0.write32(off, leg_sup | USBLEGSUP_OS_OWNED)
                    .map_err(|_| DriverError::Hardware(3))?;
                let deadline = sdk_runtime::clock().saturating_add(100);
                let mut handed_off = false;
                for _ in 0..RESET_POLL_BUDGET {
                    let cur = bar0.read32(off).map_err(|_| DriverError::Hardware(3))?;
                    if (cur & USBLEGSUP_BIOS_OWNED) == 0 {
                        handed_off = true;
                        break;
                    }
                    if sdk_runtime::clock() >= deadline {
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !handed_off {
                    // Firmware quirk fallback: force BIOS bit clear while keeping OS ownership.
                    let cur = bar0.read32(off).map_err(|_| DriverError::Hardware(3))?;
                    bar0.write32(off, (cur & !USBLEGSUP_BIOS_OWNED) | USBLEGSUP_OS_OWNED)
                        .map_err(|_| DriverError::Hardware(3))?;
                }
            } else if (leg_sup & USBLEGSUP_OS_OWNED) == 0 {
                bar0.write32(off, leg_sup | USBLEGSUP_OS_OWNED)
                    .map_err(|_| DriverError::Hardware(3))?;
            }
            if off + USBLEGCTLSTS_OFFSET + 4 <= bar0.len() {
                let ctl = bar0
                    .read32(off + USBLEGCTLSTS_OFFSET)
                    .map_err(|_| DriverError::Hardware(3))?;
                bar0.write32(off + USBLEGCTLSTS_OFFSET, clear_usblegctlsts_smis(ctl))
                    .map_err(|_| DriverError::Hardware(3))?;
            }
            break;
        }
        next_off = next;
    }
    Ok(())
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

struct AttachedBlockVmo {
    vmo: Vmo,
    mapping: VmoMapping,
}

impl AttachedBlockVmo {
    fn detach(self) {
        let _ = self.mapping.unmap();
        let _ = self.vmo.close();
    }
}

fn send_block_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: BlockReply,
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

fn send_net_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: NetReply,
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

pub fn run(client_channel: u64, client_pid: u64, aux_channels: u64) -> u64 {
    let block_channel = aux_channels & 0xFFFF_FFFF;
    let net_channel = aux_channels >> 32;
    if client_channel == 0 {
        if block_channel != 0 {
            let _ = Endpoint::from_bootstrap(block_channel).close();
        }
        if net_channel != 0 {
            let _ = Endpoint::from_bootstrap(net_channel).close();
        }
        return 1;
    }
    let mut input_ep = Some(Endpoint::from_bootstrap(client_channel));
    let mut block_ep = (block_channel != 0).then(|| Endpoint::from_bootstrap(block_channel));
    let mut net_ep = (net_channel != 0).then(|| Endpoint::from_bootstrap(net_channel));

    let allow_empty = block_ep.is_some() || net_ep.is_some();
    let mut driver = match XhciDriver::open(allow_empty) {
        Ok(d) => d,
        Err(err) => {
            if let Some(ep) = input_ep.take() {
                let _ = ep.close();
            }
            if let Some(ep) = block_ep.take() {
                let _ = ep.close();
            }
            if let Some(ep) = net_ep.take() {
                let _ = ep.close();
            }
            return err.exit_code();
        }
    };

    let mut block_vmo: Option<AttachedBlockVmo> = None;
    let mut net_vmo: Option<AttachedBlockVmo> = None;

    loop {
        driver.poll_all();

        let mut progressed = false;

        if let Some(ep) = input_ep.as_ref() {
            match ep.receive() {
                Ok(msg) => {
                    progressed = true;
                    let correlation = msg.correlation();
                    let close_input = if client_pid != 0 && msg.sender() != client_pid {
                        send_reply(ep, correlation, Reply::error(STATUS_INVALID)).is_err()
                    } else {
                        match Request::decode(msg.payload()) {
                            Err(_) => {
                                send_reply(ep, correlation, Reply::error(STATUS_INVALID)).is_err()
                            }
                            Ok(Request::Info) => {
                                driver.poll_all();
                                driver.poll_hotplug();
                                let reply = Reply::info_full(
                                    driver.device_count(),
                                    driver.keyboard_count(),
                                    driver.pointer_count(),
                                    driver.msc_count,
                                    driver.msc_sectors,
                                    driver.msc_lba0_hash,
                                    pack_usb_net_word(driver.usb_net_count, driver.usb_net_mac),
                                );
                                send_reply(ep, correlation, reply).is_err()
                            }
                            Ok(Request::Poll) => {
                                let (events, count) = driver.drain_events();
                                send_reply(ep, correlation, Reply::events(&events[..count]))
                                    .is_err()
                            }
                            Ok(Request::Exit) => {
                                let _ = send_reply(ep, correlation, Reply::ok());
                                true
                            }
                        }
                    };
                    if close_input {
                        if let Some(done) = input_ep.take() {
                            let _ = done.close();
                        }
                        if block_vmo.is_none() && net_vmo.is_none() {
                            break;
                        }
                    }
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {}
                Err(_) => {
                    if let Some(dead) = input_ep.take() {
                        let _ = dead.close();
                    }
                    if block_vmo.is_none() && net_vmo.is_none() {
                        break;
                    }
                }
            }
        }

        if let Some(ep) = block_ep.as_ref() {
            match ep.receive() {
                Ok(msg) => {
                    progressed = true;
                    let correlation = msg.correlation();
                    let req = match BlockRequest::decode(msg.payload()) {
                        Ok(r) => r,
                        Err(_) => {
                            if send_block_reply(
                                ep,
                                correlation,
                                BlockReply::error(BLK_STATUS_INVALID),
                            )
                            .is_err()
                            {
                                if let Some(dead) = block_ep.take() {
                                    let _ = dead.close();
                                }
                                if let Some(v) = block_vmo.take() {
                                    v.detach();
                                }
                            }
                            continue;
                        }
                    };
                    let mut close_block = false;
                    let reply = match req {
                        BlockRequest::AttachVmo { handle } => {
                            if let Some(prev) = block_vmo.take() {
                                prev.detach();
                            }
                            let vmo = Vmo::from_handle(handle);
                            match vmo.map(true) {
                                Ok(mapping) => {
                                    block_vmo = Some(AttachedBlockVmo { vmo, mapping });
                                    BlockReply::ok()
                                }
                                Err(_) => {
                                    let _ = vmo.close();
                                    BlockReply::error(BLK_STATUS_INVALID)
                                }
                            }
                        }
                        BlockRequest::Geometry => {
                            driver.poll_hotplug();
                            let sectors = driver.msc_sectors_live();
                            if sectors > 0 {
                                BlockReply::geometry(sectors, false)
                            } else {
                                BlockReply::error(BLK_STATUS_IO)
                            }
                        }
                        BlockRequest::Read {
                            sector,
                            count,
                            vmo_offset,
                        } => {
                            let sectors = driver.msc_sectors_live();
                            if sectors == 0 {
                                BlockReply::error(BLK_STATUS_IO)
                            } else if let Some(ref mut attached) = block_vmo {
                                if let Some(slice) = attached.mapping.as_mut_slice() {
                                    match validate_io_range(
                                        sector,
                                        count,
                                        vmo_offset,
                                        sectors,
                                        slice.len(),
                                    ) {
                                        Ok((start, len)) => match driver.msc_read_sectors(
                                            sector,
                                            count,
                                            &mut slice[start..start + len],
                                        ) {
                                            Ok(()) => BlockReply::ok(),
                                            Err(st) => BlockReply::error(st),
                                        },
                                        Err(st) => BlockReply::error(st),
                                    }
                                } else {
                                    BlockReply::error(BLK_STATUS_NO_VMO)
                                }
                            } else {
                                BlockReply::error(BLK_STATUS_NO_VMO)
                            }
                        }
                        BlockRequest::Write {
                            sector,
                            count,
                            vmo_offset,
                        } => {
                            let sectors = driver.msc_sectors_live();
                            if sectors == 0 {
                                BlockReply::error(BLK_STATUS_IO)
                            } else if let Some(ref attached) = block_vmo {
                                let slice = attached.mapping.as_slice();
                                match validate_io_range(
                                    sector,
                                    count,
                                    vmo_offset,
                                    sectors,
                                    slice.len(),
                                ) {
                                    Ok((start, len)) => match driver.msc_write_sectors(
                                        sector,
                                        count,
                                        &slice[start..start + len],
                                    ) {
                                        Ok(()) => BlockReply::ok(),
                                        Err(st) => BlockReply::error(st),
                                    },
                                    Err(st) => BlockReply::error(st),
                                }
                            } else {
                                BlockReply::error(BLK_STATUS_NO_VMO)
                            }
                        }
                        BlockRequest::Flush => {
                            if driver.msc_sectors_live() > 0 {
                                BlockReply::ok()
                            } else {
                                BlockReply::error(BLK_STATUS_IO)
                            }
                        }
                        BlockRequest::Exit => {
                            close_block = true;
                            BlockReply::ok()
                        }
                    };
                    if send_block_reply(ep, correlation, reply).is_err() || close_block {
                        if let Some(done) = block_ep.take() {
                            let _ = done.close();
                        }
                        if let Some(v) = block_vmo.take() {
                            v.detach();
                        }
                    }
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {}
                Err(_) => {
                    if let Some(dead) = block_ep.take() {
                        let _ = dead.close();
                    }
                    if let Some(v) = block_vmo.take() {
                        v.detach();
                    }
                }
            }
        }

        if let Some(ep) = net_ep.as_ref() {
            match ep.receive() {
                Ok(msg) => {
                    progressed = true;
                    let correlation = msg.correlation();
                    let req = match NetRequest::decode(msg.payload()) {
                        Ok(r) => r,
                        Err(st) => {
                            if send_net_reply(ep, correlation, NetReply::error(st)).is_err() {
                                if let Some(dead) = net_ep.take() {
                                    let _ = dead.close();
                                }
                                if let Some(v) = net_vmo.take() {
                                    v.detach();
                                }
                            }
                            continue;
                        }
                    };
                    let mut close_net = false;
                    let reply = match req {
                        NetRequest::AttachVmo { handle, bytes } => {
                            if let Some(prev) = net_vmo.take() {
                                prev.detach();
                            }
                            let vmo = Vmo::from_handle(handle);
                            match vmo.map(true) {
                                Ok(mapping) => {
                                    let mapped = mapping.len() as u64;
                                    if bytes != 0 && bytes > mapped {
                                        let _ = mapping.unmap();
                                        let _ = vmo.close();
                                        NetReply::error(NET_STATUS_BOUNDS)
                                    } else {
                                        let active = if bytes == 0 { mapped } else { bytes };
                                        net_vmo = Some(AttachedBlockVmo { vmo, mapping });
                                        NetReply::with_w1(active)
                                    }
                                }
                                Err(_) => {
                                    let _ = vmo.close();
                                    NetReply::error(NET_STATUS_INVALID)
                                }
                            }
                        }
                        NetRequest::Info => match driver.usb_net_mac_active() {
                            Some(mac) => NetReply::info(mac, ETH_MTU),
                            None => NetReply::error(NET_STATUS_IO),
                        },
                        NetRequest::SendFrame { vmo_offset, len } => {
                            if let Some(ref attached) = net_vmo {
                                let slice = attached.mapping.as_slice();
                                match validate_net_vmo_range(vmo_offset, len, slice.len()) {
                                    Ok((start, count)) => {
                                        match driver
                                            .usb_net_send_frame(&slice[start..start + count])
                                        {
                                            Ok(()) => NetReply::with_w1(count as u64),
                                            Err(st) => NetReply::error(st),
                                        }
                                    }
                                    Err(st) => NetReply::error(st),
                                }
                            } else {
                                NetReply::error(NET_STATUS_NO_VMO)
                            }
                        }
                        NetRequest::RecvFrame {
                            vmo_offset,
                            max_len,
                            timeout_ticks,
                        } => {
                            if let Some(ref mut attached) = net_vmo {
                                if let Some(slice) = attached.mapping.as_mut_slice() {
                                    match validate_net_vmo_range(vmo_offset, max_len, slice.len()) {
                                        Ok((start, cap)) => {
                                            match driver.usb_net_recv_frame(timeout_ticks) {
                                                Some(frame) => {
                                                    if frame.len() > cap {
                                                        NetReply::error(NET_STATUS_BOUNDS)
                                                    } else {
                                                        slice[start..start + frame.len()]
                                                            .copy_from_slice(&frame);
                                                        NetReply::with_w1(frame.len() as u64)
                                                    }
                                                }
                                                None => NetReply::with_w1(0),
                                            }
                                        }
                                        Err(st) => NetReply::error(st),
                                    }
                                } else {
                                    NetReply::error(NET_STATUS_NO_VMO)
                                }
                            } else {
                                NetReply::error(NET_STATUS_NO_VMO)
                            }
                        }
                        NetRequest::Exit => {
                            close_net = true;
                            NetReply::ok()
                        }
                    };
                    if send_net_reply(ep, correlation, reply).is_err() || close_net {
                        if let Some(done) = net_ep.take() {
                            let _ = done.close();
                        }
                        if let Some(v) = net_vmo.take() {
                            v.detach();
                        }
                    }
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {}
                Err(_) => {
                    if let Some(dead) = net_ep.take() {
                        let _ = dead.close();
                    }
                    if let Some(v) = net_vmo.take() {
                        v.detach();
                    }
                }
            }
        }

        if input_ep.is_none()
            && (block_ep.is_none() || block_vmo.is_none())
            && (net_ep.is_none() || net_vmo.is_none())
        {
            break;
        }

        if !progressed {
            let mut wait_tokens = [0u64; 3];
            let mut n = 0usize;
            if let Some(ep) = input_ep.as_ref() {
                wait_tokens[n] = ep.token();
                n += 1;
            }
            if let Some(ep) = block_ep.as_ref() {
                wait_tokens[n] = ep.token();
                n += 1;
            }
            if let Some(ep) = net_ep.as_ref() {
                wait_tokens[n] = ep.token();
                n += 1;
            }
            if n == 0 {
                break;
            }
            if sdk_runtime::wait_set(&wait_tokens[..n], IDLE_WAIT_TICKS).is_err() {
                if n == 1 {
                    break;
                }
                // When waiting on multiple endpoints, re-poll receive() so only the closed
                // endpoint is retired without terminating surviving channels.
                continue;
            }
        }
    }

    if let Some(v) = net_vmo.take() {
        v.detach();
    }
    if let Some(ep) = net_ep.take() {
        let _ = ep.close();
    }
    if let Some(v) = block_vmo.take() {
        v.detach();
    }
    if let Some(ep) = block_ep.take() {
        let _ = ep.close();
    }
    if let Some(ep) = input_ep.take() {
        let _ = ep.close();
    }
    driver.shutdown();
    0
}
