// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 PCIe USB xHCI 1.2 host controller and USB HID Boot Keyboard /
//! Mouse driver (`#![forbid(unsafe_code)]`).

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    hw::{self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    runtime as sdk_runtime,
};

use crate::{
    hid::{
        HidInterfaceConfig, HidKind, HidReportInterfaceConfig, KeyboardState, MouseState,
        parse_hid_boot_config, parse_hid_report_config,
    },
    msc::parse_msc_bot_config,
    msc_io::MscDevice,
    port_policy::{ControllerRank, PortFailures},
    protocol::{
        CAP_CAPLENGTH, CAP_DBOFF, CAP_HCCPARAMS1, CAP_HCSPARAMS1, CAP_HCSPARAMS2, CAP_RTSOFF,
        CC_SHORT_PACKET, CC_SUCCESS, CMD_RING_OFFSET, CTRL_DATA_OFFSET, DCBAA_OFFSET,
        DEV_EP0_RING_REL, DEV_INT_RING_REL, DEV_OUT_CTX_REL, DEV_REPORT_BUF_REL, DMA_PAGES,
        EP_TYPE_CONTROL, EP_TYPE_INTERRUPT_IN, ERDP_EHB, ERST_OFFSET, EVENT_RING_OFFSET,
        INPUT_CTX_OFFSET, IR_ERDP, IR_ERSTBA, IR_ERSTSZ, IR_IMAN, IR0_OFFSET, MAX_EVENT_QUEUE,
        MAX_HID_DEVICES, MAX_PCI_SCAN_INDEX, MAX_POLL_EVENTS, OP_CONFIG, OP_CRCR, OP_DCBAAP,
        OP_DNCTRL, OP_PORT_STRIDE, OP_PORTSC_BASE, OP_USBCMD, OP_USBSTS, PAGE_BYTES, PORTSC_CCS,
        PORTSC_CSC, PORTSC_PED, PORTSC_PP, PORTSC_PR, PORTSC_PRC, RING_TRBS, TRB_BYTES,
        TRB_TYPE_CMD_COMPLETION, TRB_TYPE_TRANSFER_EVENT, Trb, USB_CLASS_SUBCLASS, USBCMD_HCRST,
        USBCMD_INTE, USBCMD_RS, USBLEGCTLSTS_OFFSET, USBLEGSUP_BIOS_OWNED, USBLEGSUP_OS_OWNED,
        USBSTS_CNR, USBSTS_HCH, VirtioInputEvent, XECP_ID_LEGACY_SUPPORT, XECP_MAX_CHAIN,
        clear_usblegctlsts_smis, dci_in, default_ep0_mps, dev_slot_base, encode_xhci_interval,
        xecp_initial_offset, xecp_step,
    },
    scratchpad::{MAX_SCRATCHPAD_PAGES, scratchpad_chunks, scratchpad_count},
    slot_pool::{SlotPool, TRB_TYPE_PORT_STATUS_CHANGE, is_halted_transfer_error},
    uac::parse_uac1_config,
    uac_io::UacAudioDevice,
    usb_net::{decode_usb_mac_string, parse_usb_net_config_with_ids},
    usb_net_io::UsbNetDevice,
};
use rustic_ui::hid_report::{HidReportKind, HidReportLayout, HidReportTranslator};

const RESET_POLL_BUDGET: usize = 500_000;
const EVENT_SPIN_BUDGET: usize = 200_000;
const EVENT_WAIT_TICKS: u64 = 150;
/// Intel controllers must not be touched for 1 ms after `HCRST`; two 100 Hz ticks
/// guarantee at least one full 10 ms period.
const POST_RESET_TICKS: u64 = 2;
/// Upper bound for root ports to report a connection after the controller starts.
const PORT_CONNECT_TICKS: u64 = 30;
/// USB 2.0 §7.1.7.3 connect debounce (100 ms) once any port reports a device.
const PORT_DEBOUNCE_TICKS: u64 = 10;
/// Port probing across all controllers starts no new port after this long. One mute device
/// can take about 4.5 s more, which still fits the supervisor's 10 s probe timeout; ports
/// left over are picked up by [`XhciDriver::poll_hotplug`].
const OPEN_BUDGET_TICKS: u64 = 300;
/// The device answered but exposes no interface this driver supports.
const UNSUPPORTED_DEVICE: DriverError = DriverError::Protocol(3);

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
pub(crate) struct ProducerRing {
    offset: usize,
    enqueue: usize,
    pub(crate) cycle: bool,
}

impl ProducerRing {
    pub(crate) const fn new(offset: usize) -> Self {
        Self {
            offset,
            enqueue: 0,
            cycle: true,
        }
    }

    pub(crate) fn current_phys(&self, dma: &DmaBuffer) -> u64 {
        dma.phys() + (self.offset + self.enqueue * TRB_BYTES) as u64
    }

    pub(crate) fn push(&mut self, dma: &DmaBuffer, trb: Trb) -> Result<u64, DriverError> {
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

/// `(dma, scratchpad, op_base, db_base, ir0_base, ctx_size)` of a running controller.
type ControllerParts = (DmaBuffer, Vec<DmaBuffer>, usize, usize, usize, usize);

enum HidDeviceState {
    Keyboard(KeyboardState),
    Mouse(MouseState),
    Report(Box<HidReportTranslator>),
}

struct HidEndpoint {
    port_id: u8,
    slot_id: u8,
    dci: u8,
    kind: HidKind,
    report_len: u32,
    report_offset: usize,
    int_ring: ProducerRing,
    state: HidDeviceState,
    needs_reset: bool,
    reset_failures: u8,
}

pub struct XhciDriver {
    dev: PciDevice,
    pub(crate) bar0: Option<MmioBar>,
    pub(crate) dma: DmaBuffer,
    /// Controller-owned scratchpad array and pages; freed only after `dma` users stop.
    _scratchpad: Vec<DmaBuffer>,
    op_base: usize,
    pub(crate) db_base: usize,
    ir0_base: usize,
    pub(crate) ctx_size: usize,
    max_ports: u8,
    probed_ports: u32,
    port_failures: PortFailures,
    /// Slot enabled by the probe in progress, to be disabled if that probe fails.
    pending_slot: Option<u8>,
    pub(crate) cmd_ring: ProducerRing,
    ev_deq: usize,
    ev_cycle: bool,
    in_command: bool,
    slot_pool: SlotPool,
    devices: Vec<HidEndpoint>,
    queue: VecDeque<VirtioInputEvent>,
    pub(crate) msc_dev: Option<MscDevice>,
    pub(crate) msc_count: u64,
    pub(crate) msc_sectors: u64,
    pub(crate) msc_lba0_hash: u64,
    pub(crate) usb_net_dev: Option<UsbNetDevice>,
    pub(crate) usb_net_count: u16,
    pub(crate) usb_net_mac: [u8; 6],
    pub(crate) uac_dev: Option<UacAudioDevice>,
}

impl XhciDriver {
    /// Claims and initializes the first PCIe xHCI USB controller (`0C:03`).
    /// When `allow_empty` is `false`, requires at least one attached USB HID, MSC, or USB-Net
    /// device; when `allow_empty` is `true`, keeps the controller open for runtime USB hotplug.
    ///
    /// Laptops expose several controllers (Thunderbolt first, then the PCH that owns the
    /// USB-A ports), so one with attached devices always wins over an empty one, and the best
    /// empty one is kept for hotplug.
    pub fn open(allow_empty: bool) -> Result<Self, DriverError> {
        let deadline = sdk_runtime::clock().saturating_add(OPEN_BUDGET_TICKS);
        let mut last_err = DriverError::NotFound;
        let mut fallback: Option<(ControllerRank, Self)> = None;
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
            let mut driver = match Self::init_controller(dev) {
                Ok(driver) => driver,
                Err(err) => {
                    last_err = err;
                    continue;
                }
            };
            let probe_err = driver.probe_all_ports(deadline);
            if driver.has_devices() {
                if let Some((_, empty)) = fallback {
                    empty.shutdown();
                }
                return Ok(driver);
            }
            last_err = probe_err;
            let rank = driver.rank();
            if allow_empty && fallback.as_ref().is_none_or(|(best, _)| rank > *best) {
                if let Some((_, worse)) = fallback.replace((rank, driver)) {
                    worse.shutdown();
                }
            } else {
                driver.shutdown();
            }
        }
        fallback.map(|(_, driver)| driver).ok_or(last_err)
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

        let init = (|| -> Result<ControllerParts, DriverError> {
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
            spin_ticks(POST_RESET_TICKS);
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

            let scratchpad = alloc_scratchpad(&dma, scratchpad_count(hcsparams2))?;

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

            Ok((dma, scratchpad, caplen, dboff, ir0_base, ctx_size))
        })();

        let (dma, scratchpad, op_base, db_base, ir0_base, ctx_size) = match init {
            Ok(parts) => parts,
            Err(err) => {
                let _ = dev.release();
                return Err(err);
            }
        };

        let max_ports = ((bar0.read32(CAP_HCSPARAMS1).unwrap_or(0) >> 24) & 0xff) as u8;
        let driver = Self {
            dev,
            bar0: Some(bar0),
            dma,
            _scratchpad: scratchpad,
            op_base,
            db_base,
            ir0_base,
            ctx_size,
            max_ports,
            probed_ports: 0,
            port_failures: PortFailures::default(),
            pending_slot: None,
            cmd_ring: ProducerRing::new(CMD_RING_OFFSET),
            ev_deq: 0,
            ev_cycle: true,
            in_command: false,
            slot_pool: SlotPool::new(),
            devices: Vec::with_capacity(MAX_HID_DEVICES),
            queue: VecDeque::with_capacity(MAX_EVENT_QUEUE),
            msc_dev: None,
            msc_count: 0,
            msc_sectors: 0,
            msc_lba0_hash: 0,
            usb_net_dev: None,
            usb_net_count: 0,
            usb_net_mac: [0; 6],
            uac_dev: None,
        };

        driver.wait_for_port_connections();
        Ok(driver)
    }

    /// Probes every root port until `deadline`, returning the first meaningful error.
    fn probe_all_ports(&mut self, deadline: u64) -> DriverError {
        let mut first_err = DriverError::NotFound;
        for port_id in 1..=self.max_ports {
            if !self.slot_pool.has_free() || sdk_runtime::clock() >= deadline {
                break;
            }
            match self.probe_port(port_id) {
                Ok(()) => {
                    if port_id <= 32 {
                        self.probed_ports |= 1u32 << (port_id - 1);
                    }
                }
                Err(err) if first_err == DriverError::NotFound => first_err = err,
                Err(_) => {}
            }
        }
        first_err
    }

    fn has_devices(&self) -> bool {
        !self.devices.is_empty()
            || self.msc_count > 0
            || self.usb_net_count > 0
            || self.uac_dev.is_some()
    }

    fn rank(&self) -> ControllerRank {
        let connected = (0..usize::from(self.max_ports))
            .filter(|port| self.port_connected(*port))
            .count();
        ControllerRank {
            connected_ports: connected as u8,
            total_ports: self.max_ports,
        }
    }

    fn port_connected(&self, port_index: usize) -> bool {
        self.bar0.as_ref().is_some_and(|bar0| {
            bar0.read32(self.op_base + OP_PORTSC_BASE + port_index * OP_PORT_STRIDE)
                .is_ok_and(|portsc| portsc & PORTSC_CCS != 0)
        })
    }

    /// Root ports lose their connect state on `HCRST` and take real time to report it.
    fn wait_for_port_connections(&self) {
        let deadline = sdk_runtime::clock().saturating_add(PORT_CONNECT_TICKS);
        while sdk_runtime::clock() < deadline {
            if (0..usize::from(self.max_ports)).any(|port| self.port_connected(port)) {
                spin_ticks(PORT_DEBOUNCE_TICKS);
                return;
            }
            spin_ticks(1);
        }
    }

    /// Probes one port. On failure its device slot is returned to the controller, so
    /// unsupported devices (webcams, Bluetooth) cannot use up the few enabled slots.
    fn probe_port(&mut self, port_id: u8) -> Result<(), DriverError> {
        let Some(slot_idx) = self.slot_pool.alloc_index() else {
            return Err(DriverError::Hardware(17));
        };
        self.pending_slot = None;
        let result = self.probe_port_device(port_id, slot_idx);
        let slot = self.pending_slot.take();
        let Err(err) = result else {
            if let Some(slot_id) = slot {
                self.slot_pool.occupy(slot_idx, port_id, slot_id);
            }
            self.port_failures.clear(port_id);
            return Ok(());
        };
        if err != DriverError::NotFound {
            self.port_failures
                .record(port_id, err == UNSUPPORTED_DEVICE);
        }
        if let Some(slot_id) = slot {
            if self
                .run_command(Trb::disable_slot(slot_id, self.cmd_ring.cycle))
                .is_ok()
            {
                // Only now is the controller done with the slot's memory.
                let _ = self.dma.write64(DCBAA_OFFSET + usize::from(slot_id) * 8, 0);
            } else {
                self.slot_pool.mark_leaked(slot_idx, slot_id);
            }
        }
        result
    }

    fn probe_port_device(&mut self, port_id: u8, dev_idx: usize) -> Result<(), DriverError> {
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
        self.pending_slot = Some(slot_id);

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

        // 3a. Read 18-byte Device Descriptor to learn `idVendor`, `idProduct`, and `bNumConfigurations`.
        for off in (0..24).step_by(8) {
            self.dma
                .write64(CTRL_DATA_OFFSET + off, 0)
                .map_err(|_| DriverError::Hardware(20))?;
        }
        let get_dev = [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0x00];
        let (id_vendor, id_product, num_configs) = if self
            .control_transfer(slot_id, &mut ep0_ring, get_dev, Some(18))
            .is_ok()
        {
            let vid = u16::from_le_bytes([
                self.dma.read8(CTRL_DATA_OFFSET + 8).unwrap_or(0),
                self.dma.read8(CTRL_DATA_OFFSET + 9).unwrap_or(0),
            ]);
            let pid = u16::from_le_bytes([
                self.dma.read8(CTRL_DATA_OFFSET + 10).unwrap_or(0),
                self.dma.read8(CTRL_DATA_OFFSET + 11).unwrap_or(0),
            ]);
            let cfgs = self.dma.read8(CTRL_DATA_OFFSET + 17).unwrap_or(1).max(1);
            (vid, pid, cfgs)
        } else {
            (0, 0, 1)
        };

        // 3b. GET_DESCRIPTOR(CONFIGURATION, index=0) to detect HID, MSC, or USB-Ethernet.
        for off in (0..128).step_by(8) {
            self.dma
                .write64(CTRL_DATA_OFFSET + off, 0)
                .map_err(|_| DriverError::Hardware(20))?;
        }
        let cfg_bytes = self.read_config_descriptor(slot_id, &mut ep0_ring, 0)?;
        let hid_cfg: HidInterfaceConfig = match parse_hid_boot_config(&cfg_bytes) {
            Some(cfg) => cfg,
            None => {
                if let Some(msc_cfg) = parse_msc_bot_config(&cfg_bytes) {
                    return self.probe_msc_bot(
                        slot_id,
                        port_id,
                        out_ctx_off,
                        &mut ep0_ring,
                        msc_cfg,
                    );
                }
                if let Some(uac_cfg) = parse_uac1_config(&cfg_bytes) {
                    return self.init_uac1(slot_id, port_id, speed, out_ctx_off, ep0_ring, uac_cfg);
                }
                let mut net_cfg = parse_usb_net_config_with_ids(&cfg_bytes, id_vendor, id_product);
                if num_configs > 1
                    && (net_cfg.is_none() || net_cfg.is_some_and(|c| !c.protocol.is_standard_cdc()))
                {
                    for cfg_idx in 1..num_configs.min(4) {
                        if let Ok(alt_cfg) =
                            self.read_config_descriptor(slot_id, &mut ep0_ring, cfg_idx)
                            && let Some(cand) =
                                parse_usb_net_config_with_ids(&alt_cfg, id_vendor, id_product)
                            && (cand.protocol.is_standard_cdc() || net_cfg.is_none())
                        {
                            net_cfg = Some(cand);
                            if cand.protocol.is_standard_cdc() {
                                break;
                            }
                        }
                    }
                }
                if let Some(usb_net) = net_cfg {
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
                    if self.usb_net_dev.is_none() {
                        let _ = self.init_usb_net(
                            slot_id,
                            port_id,
                            out_ctx_off,
                            &mut ep0_ring,
                            usb_net,
                            mac,
                        );
                    }
                    return Ok(());
                }
                if let Some(hid_rep) = parse_hid_report_config(&cfg_bytes) {
                    return self.probe_hid_report_device(
                        port_id,
                        slot_id,
                        speed,
                        out_ctx_off,
                        int_ring_off,
                        report_off,
                        &mut ep0_ring,
                        hid_rep,
                    );
                }
                return Err(UNSUPPORTED_DEVICE);
            }
        };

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
            port_id,
            slot_id,
            dci,
            kind: hid_cfg.kind,
            report_len,
            report_offset: report_off,
            int_ring: ProducerRing::new(int_ring_off),
            state,
            needs_reset: false,
            reset_failures: 0,
        };
        self.arm_interrupt_in(&mut ep)?;
        self.devices.push(ep);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn probe_hid_report_device(
        &mut self,
        port_id: u8,
        slot_id: u8,
        speed: u8,
        out_ctx_off: usize,
        int_ring_off: usize,
        report_off: usize,
        ep0_ring: &mut ProducerRing,
        cfg: HidReportInterfaceConfig,
    ) -> Result<(), DriverError> {
        let set_cfg = [0x00, 0x09, cfg.config_value, 0, 0, 0, 0, 0];
        self.control_transfer(slot_id, ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(22))?;
        let set_idle = [0x21, 0x0a, 0, 0, cfg.interface_num, 0, 0, 0];
        let _ = self.control_transfer(slot_id, ep0_ring, set_idle, None);

        // Fetch binary HID Report Descriptor (`0x22`) up to 512 bytes.
        let desc_len = usize::from(cfg.report_desc_len).clamp(1, 512);
        for off in (0..512).step_by(8) {
            let _ = self.dma.write64(CTRL_DATA_OFFSET + off, 0);
        }
        let len_le = (desc_len as u16).to_le_bytes();
        let get_rep = [
            0x81,
            0x06,
            0x00,
            0x22,
            cfg.interface_num,
            0x00,
            len_le[0],
            len_le[1],
        ];
        self.control_transfer(slot_id, ep0_ring, get_rep, Some(desc_len as u32))
            .map_err(|_| DriverError::Protocol(11))?;
        let mut raw_desc = Vec::with_capacity(desc_len);
        for i in 0..desc_len {
            raw_desc.push(self.dma.read8(CTRL_DATA_OFFSET + i).unwrap_or(0));
        }
        let layout = HidReportLayout::parse(&raw_desc).ok_or(DriverError::Protocol(12))?;
        let kind = match layout.kind {
            HidReportKind::Keyboard | HidReportKind::Consumer => HidKind::Keyboard,
            HidReportKind::Mouse | HidReportKind::Touchpad | HidReportKind::Generic => {
                HidKind::Mouse
            }
        };
        let report_len = (layout.max_report_bytes as u32).clamp(1, 64);

        let dci = dci_in(cfg.ep_num);
        self.zero_input_context()?;
        self.dma
            .write32(INPUT_CTX_OFFSET + 4, (1 << 0) | (1u32 << dci))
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
        self.dma
            .write32(
                slot_ctx_off,
                (out_dw0 & !(0x1f << 27)) | (u32::from(dci) << 27),
            )
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(slot_ctx_off + 4, out_dw1)
            .map_err(|_| DriverError::Hardware(23))?;

        let ep_ctx_off = INPUT_CTX_OFFSET + (usize::from(dci) + 1) * self.ctx_size;
        let interval = u32::from(encode_xhci_interval(speed, cfg.interval));
        let mps = u32::from(cfg.max_packet_size.clamp(8, 64));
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
            .write64(ep_ctx_off + 8, (self.dma.phys() + int_ring_off as u64) | 1)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(ep_ctx_off + 16, (mps << 16) | report_len)
            .map_err(|_| DriverError::Hardware(23))?;

        let _ = self
            .run_command(Trb::configure_endpoint(
                self.dma.phys() + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(24))?;

        let mut ep = HidEndpoint {
            port_id,
            slot_id,
            dci,
            kind,
            report_len,
            report_offset: report_off,
            int_ring: ProducerRing::new(int_ring_off),
            state: HidDeviceState::Report(Box::new(HidReportTranslator::new(layout))),
            needs_reset: false,
            reset_failures: 0,
        };
        self.arm_interrupt_in(&mut ep)?;
        self.devices.push(ep);
        Ok(())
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
            if !connected {
                self.port_failures.clear(port_id);
            }
            if connected
                && !was_probed
                && self.slot_pool.has_free()
                && self.port_failures.may_probe(port_id)
            {
                if self.probe_port(port_id).is_ok() {
                    self.probed_ports |= bit;
                }
            } else if !connected && was_probed {
                if let Some(bar0) = self.bar0.as_ref() {
                    let _ = bar0.write32(portsc_off, (portsc & PORTSC_PP) | PORTSC_CSC);
                }
                self.probed_ports &= !bit;
                let mut detached_events = Vec::new();
                for dev in &mut self.devices {
                    if dev.port_id != port_id {
                        continue;
                    }
                    match &mut dev.state {
                        HidDeviceState::Keyboard(kbd) => kbd.release_all(&mut detached_events),
                        HidDeviceState::Mouse(mouse) => mouse.release_all(&mut detached_events),
                        HidDeviceState::Report(translator) => {
                            let mut raw = Vec::new();
                            translator.release_all(&mut raw);
                            for ev in raw {
                                detached_events
                                    .push(VirtioInputEvent::new(ev.ev_type, ev.code, ev.value));
                            }
                        }
                    }
                }
                for item in detached_events {
                    if self.queue.len() >= MAX_EVENT_QUEUE {
                        let _ = self.queue.pop_front();
                    }
                    self.queue.push_back(item);
                }
                self.devices.retain(|d| d.port_id != port_id);
                if self.msc_dev.as_ref().is_some_and(|m| m.port_id == port_id) {
                    self.msc_dev = None;
                    self.msc_count = self.msc_count.saturating_sub(1);
                    self.msc_sectors = 0;
                    self.msc_lba0_hash = 0;
                }
                if self
                    .usb_net_dev
                    .as_ref()
                    .is_some_and(|n| n.port_id == port_id)
                {
                    self.usb_net_dev = None;
                    self.usb_net_count = self.usb_net_count.saturating_sub(1);
                    self.usb_net_mac = [0u8; 6];
                }
                if self.uac_dev.as_ref().is_some_and(|a| a.port_id == port_id) {
                    self.uac_dev = None;
                }
                for (dma_idx, slot_id) in
                    self.slot_pool.slots_for_port(port_id).into_iter().flatten()
                {
                    if self
                        .run_command(Trb::disable_slot(slot_id, self.cmd_ring.cycle))
                        .is_ok()
                    {
                        let _ = self.dma.write64(DCBAA_OFFSET + usize::from(slot_id) * 8, 0);
                        self.slot_pool.release_index(dma_idx);
                    } else {
                        self.slot_pool.mark_leaked(dma_idx, slot_id);
                    }
                }
            }
        }
    }

    pub(crate) fn zero_input_context(&self) -> Result<(), DriverError> {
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

    pub(crate) fn run_command(&mut self, trb: Trb) -> Result<Trb, DriverError> {
        let cmd_phys = self.cmd_ring.push(&self.dma, trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(27))?;
        bar0.write32(self.db_base, 0)
            .map_err(|_| DriverError::Hardware(27))?;

        let prev_in_cmd = self.in_command;
        self.in_command = true;
        let res = self
            .wait_for_event(|ev| ev.trb_type() == TRB_TYPE_CMD_COMPLETION && ev.param == cmd_phys);
        self.in_command = prev_in_cmd;
        res
    }

    pub(crate) fn control_transfer(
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

    pub(crate) fn wait_for_event(
        &mut self,
        predicate: impl Fn(Trb) -> bool,
    ) -> Result<Trb, DriverError> {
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

        if self.handle_usb_net_rx_event(slot_id, dci, cc, ev.param, ev.status) {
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
            self.devices[dev_pos].reset_failures = 0;
            let report_offset = self.devices[dev_pos].report_offset;
            let report_len = (self.devices[dev_pos].report_len as usize).min(64);
            let mut report = [0u8; 64];
            let mut ok = true;
            for (i, byte) in report.iter_mut().take(report_len).enumerate() {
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
                    HidDeviceState::Report(translator) => {
                        let mut raw_ev = Vec::new();
                        translator.process_report(&report[..report_len], &mut raw_ev);
                        for ev in raw_ev {
                            decoded.push(VirtioInputEvent::new(ev.ev_type, ev.code, ev.value));
                        }
                    }
                }
                for item in decoded.drain(..) {
                    if self.queue.len() >= MAX_EVENT_QUEUE {
                        let _ = self.queue.pop_front();
                    }
                    self.queue.push_back(item);
                }
            }
            // Re-arm the Interrupt IN Normal TRB immediately on healthy completion.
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
        } else if is_halted_transfer_error(cc) {
            // Defer RESET_ENDPOINT + SET_TR_DEQUEUE to top-level `poll_all()` so we never
            // re-enter `run_command` from inside `wait_for_event`.
            self.devices[dev_pos].needs_reset = true;
        }
    }

    fn recover_halted_hid_endpoints(&mut self) {
        if self.in_command {
            return;
        }
        let mut idx = 0usize;
        while idx < self.devices.len() {
            if !self.devices[idx].needs_reset || self.devices[idx].reset_failures >= 5 {
                idx += 1;
                continue;
            }
            self.devices[idx].needs_reset = false;
            let port_id = self.devices[idx].port_id;
            if port_id > 0 && !self.port_connected(usize::from(port_id - 1)) {
                idx += 1;
                continue;
            }
            let slot_id = self.devices[idx].slot_id;
            let dci = self.devices[idx].dci;
            let deq_phys = self.devices[idx].int_ring.current_phys(&self.dma);
            let dcs = self.devices[idx].int_ring.cycle;
            let recovered = self
                .run_command(Trb::reset_endpoint(slot_id, dci, self.cmd_ring.cycle))
                .is_ok()
                && self
                    .run_command(Trb::set_tr_dequeue(
                        deq_phys,
                        slot_id,
                        dci,
                        dcs,
                        self.cmd_ring.cycle,
                    ))
                    .is_ok();
            if recovered {
                self.devices[idx].reset_failures = 0;
                let buf_phys = self.dma.phys() + self.devices[idx].report_offset as u64;
                let report_len = self.devices[idx].report_len;
                let cycle = self.devices[idx].int_ring.cycle;
                let trb = Trb::normal_in(buf_phys, report_len, cycle);
                if self.devices[idx].int_ring.push(&self.dma, trb).is_ok() {
                    fence(Ordering::SeqCst);
                    if let Some(bar0) = self.bar0.as_ref() {
                        let _ =
                            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci));
                    }
                }
            } else {
                self.devices[idx].reset_failures =
                    self.devices[idx].reset_failures.saturating_add(1);
            }
            idx += 1;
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
        let mut port_changed = false;
        for _ in 0..64 {
            let Ok(Some(ev)) = self.pop_event() else {
                break;
            };
            if ev.trb_type() == TRB_TYPE_PORT_STATUS_CHANGE {
                port_changed = true;
            } else {
                self.handle_hid_event(ev);
            }
        }
        if port_changed {
            self.poll_hotplug();
        }
        self.recover_halted_hid_endpoints();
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

fn spin_ticks(ticks: u64) {
    let deadline = sdk_runtime::clock().saturating_add(ticks);
    while sdk_runtime::clock() < deadline {
        core::hint::spin_loop();
    }
}

/// Allocates the scratchpad pages and pointer array, publishing it in `DCBAA[0]`.
fn alloc_scratchpad(dma: &DmaBuffer, count: usize) -> Result<Vec<DmaBuffer>, DriverError> {
    let err = |_| DriverError::Hardware(8);
    let mut buffers = Vec::new();
    if count == 0 {
        return Ok(buffers);
    }
    if count > MAX_SCRATCHPAD_PAGES {
        return Err(DriverError::Hardware(8));
    }
    let array = DmaBuffer::alloc(1).map_err(err)?;
    let mut slot = 0usize;
    for pages in scratchpad_chunks(count) {
        let chunk = DmaBuffer::alloc(pages as u64).map_err(err)?;
        for page in 0..pages {
            array
                .write64(slot * 8, chunk.phys() + (page * PAGE_BYTES) as u64)
                .map_err(err)?;
            slot += 1;
        }
        buffers.push(chunk);
    }
    dma.write64(DCBAA_OFFSET, array.phys()).map_err(err)?;
    buffers.push(array);
    Ok(buffers)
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
