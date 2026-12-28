// SPDX-License-Identifier: Apache-2.0
//! Pure xHCI 1.2 register offsets, TRB encoders/decoders, DMA layout math,
//! and the 64-byte Input IPC wire codec matching `virtio-input-drv`.

use rustic_sdk::abi::runtime;

/// PCI Serial Bus / USB Controller class/subclass (`0C:03`).
pub const USB_PCI_CLASS: u8 = 0x0c;
pub const USB_PCI_SUBCLASS: u8 = 0x03;
pub const USB_CLASS_SUBCLASS: u16 = ((USB_PCI_CLASS as u16) << 8) | (USB_PCI_SUBCLASS as u16);
pub const MAX_PCI_SCAN_INDEX: u64 = 8;
pub const MAX_HID_DEVICES: usize = 4;
pub const MAX_EVENT_QUEUE: usize = 128;
pub const MAX_POLL_EVENTS: usize = 6;

/// xHCI Capability register offsets (BAR0).
pub const CAP_CAPLENGTH: usize = 0x00;
pub const CAP_HCIVERSION: usize = 0x02;
pub const CAP_HCSPARAMS1: usize = 0x04;
pub const CAP_HCSPARAMS2: usize = 0x08;
pub const CAP_HCCPARAMS1: usize = 0x10;
pub const CAP_DBOFF: usize = 0x14;
pub const CAP_RTSOFF: usize = 0x18;

/// xHCI Extended Capabilities (`HCCPARAMS1.xECP`, xHCI 1.2 §7.1) BIOS-to-OS handoff.
pub const XECP_ID_LEGACY_SUPPORT: u8 = 1;
pub const XECP_MAX_CHAIN: usize = 64;
/// `USBLEGSUP` HC BIOS Owned Semaphore (bit 16) and OS Owned Semaphore (bit 24).
pub const USBLEGSUP_BIOS_OWNED: u32 = 1 << 16;
pub const USBLEGSUP_OS_OWNED: u32 = 1 << 24;
/// `USBLEGCTLSTS` register offset relative to `USBLEGSUP` (`+4`).
pub const USBLEGCTLSTS_OFFSET: usize = 4;
/// Legacy SMI enable bits (`0, 4, 13, 14, 15`) cleared during OS handoff.
pub const USBLEGCTLSTS_SMI_ENABLES: u32 = (1 << 0) | (1 << 4) | (1 << 13) | (1 << 14) | (1 << 15);
/// Legacy SMI RW1C event status bits (`29, 30, 31`) cleared during OS handoff.
pub const USBLEGCTLSTS_SMI_STATUS_W1C: u32 = (1 << 29) | (1 << 30) | (1 << 31);

/// Decodes the initial byte offset of the xHCI Extended Capabilities list from `HCCPARAMS1`.
pub const fn xecp_initial_offset(hccparams1: u32, bar_len: usize) -> Option<usize> {
    let xecp_dwords = ((hccparams1 >> 16) & 0xffff) as usize;
    if xecp_dwords == 0 {
        return None;
    }
    let off = xecp_dwords * 4;
    if off + 8 <= bar_len { Some(off) } else { None }
}

/// Decodes `(cap_id, next_offset)` for one xHCI Extended Capability header dword.
pub const fn xecp_step(dword: u32, current_offset: usize, bar_len: usize) -> (u8, Option<usize>) {
    let cap_id = (dword & 0xff) as u8;
    let next_dwords = ((dword >> 8) & 0xff) as usize;
    if next_dwords == 0 {
        return (cap_id, None);
    }
    let Some(next) = current_offset.checked_add(next_dwords * 4) else {
        return (cap_id, None);
    };
    if next + 8 <= bar_len {
        (cap_id, Some(next))
    } else {
        (cap_id, None)
    }
}

/// Computes the `USBLEGCTLSTS` value that disables all BIOS legacy SMIs and clears sticky SMI status bits.
pub const fn clear_usblegctlsts_smis(current: u32) -> u32 {
    (current & !USBLEGCTLSTS_SMI_ENABLES) | USBLEGCTLSTS_SMI_STATUS_W1C
}

/// xHCI Operational register offsets (relative to `CAPLENGTH`).
pub const OP_USBCMD: usize = 0x00;
pub const OP_USBSTS: usize = 0x04;
pub const OP_DNCTRL: usize = 0x14;
pub const OP_CRCR: usize = 0x18;
pub const OP_DCBAAP: usize = 0x30;
pub const OP_CONFIG: usize = 0x38;
pub const OP_PORTSC_BASE: usize = 0x400;
pub const OP_PORT_STRIDE: usize = 0x10;

/// `USBCMD` bits.
pub const USBCMD_RS: u32 = 1 << 0;
pub const USBCMD_HCRST: u32 = 1 << 1;
pub const USBCMD_INTE: u32 = 1 << 2;

/// `USBSTS` bits.
pub const USBSTS_HCH: u32 = 1 << 0;
pub const USBSTS_CNR: u32 = 1 << 11;

/// `PORTSC` bits.
pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_CSC: u32 = 1 << 17;
pub const PORTSC_PRC: u32 = 1 << 21;

/// Interrupter 0 register offsets (relative to `RTSOFF + 0x20`).
pub const IR0_OFFSET: usize = 0x20;
pub const IR_IMAN: usize = 0x00;
pub const IR_IMOD: usize = 0x04;
pub const IR_ERSTSZ: usize = 0x08;
pub const IR_ERSTBA: usize = 0x10;
pub const IR_ERDP: usize = 0x18;
pub const ERDP_EHB: u64 = 1 << 3;

/// xHCI TRB Types (bits 15:10 of DW3).
pub const TRB_TYPE_NORMAL: u8 = 1;
pub const TRB_TYPE_SETUP: u8 = 2;
pub const TRB_TYPE_DATA: u8 = 3;
pub const TRB_TYPE_STATUS: u8 = 4;
pub const TRB_TYPE_ISOCH: u8 = 5;
pub const TRB_TYPE_LINK: u8 = 6;
pub const TRB_TYPE_ENABLE_SLOT: u8 = 9;
pub const TRB_TYPE_DISABLE_SLOT: u8 = 10;
pub const TRB_TYPE_ADDRESS_DEVICE: u8 = 11;
pub const TRB_TYPE_CONFIGURE_ENDPOINT: u8 = 12;
pub const TRB_TYPE_RESET_ENDPOINT: u8 = 14;
pub const TRB_TYPE_SET_TR_DEQUEUE: u8 = 16;
pub const TRB_TYPE_TRANSFER_EVENT: u8 = 32;
pub const TRB_TYPE_CMD_COMPLETION: u8 = 33;

/// xHCI TRB Completion Codes (bits 31:24 of Event TRB DW2).
pub const CC_SUCCESS: u8 = 1;
pub const CC_SHORT_PACKET: u8 = 13;
pub const CC_RING_UNDERRUN: u8 = 14;
pub const CC_RING_OVERRUN: u8 = 15;

/// xHCI Endpoint Types (bits 5:3 of Endpoint Context DW1).
pub const EP_TYPE_ISOCH_OUT: u32 = 1;
pub const EP_TYPE_BULK_OUT: u32 = 2;
pub const EP_TYPE_CONTROL: u32 = 4;
pub const EP_TYPE_BULK_IN: u32 = 6;
pub const EP_TYPE_INTERRUPT_IN: u32 = 7;

/// Contiguous 12-page (48 KiB) DMA layout for xHCI controller + up to 4 HID devices:
/// - Page 0 (`0x0000`): DCBAA (`0x0000`, 2048B) + ERST (`0x0800`, 16B)
/// - Page 1 (`0x1000`): Command Ring (64 TRBs × 16B = 1024B)
/// - Page 2 (`0x2000`): Event Ring Segment 0 (64 TRBs × 16B = 1024B)
/// - Page 3 (`0x3000`): Shared Input Context (`0x3000`, 2112B) + Control Data Buffer (`0x3A00`, 512B)
/// - Pages 4..12 (`0x4000..0xC000`): 4 device slots × 2 pages each:
///     - Page +0: Output Device Context (`+0x000`, 2048B), EP0 Ring (`+0x800`, 1024B), INT Ring (`+0xC00`, 1024B)
///     - Page +1: HID Report Buffers (`+0x000`, 16 × 64B = 1024B)
///
/// Scratchpad pages live in separate buffers (see `scratchpad`): real Intel PCH
/// controllers request around 32 of them, QEMU requests none.
pub const PAGE_BYTES: usize = 4096;
pub const DMA_PAGES: u64 = 12;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;
pub const RING_TRBS: usize = 64;
pub const TRB_BYTES: usize = 16;

pub const DCBAA_OFFSET: usize = 0x0000;
pub const ERST_OFFSET: usize = 0x0800;
pub const CMD_RING_OFFSET: usize = PAGE_BYTES;
pub const EVENT_RING_OFFSET: usize = 2 * PAGE_BYTES;
pub const INPUT_CTX_OFFSET: usize = 3 * PAGE_BYTES;
pub const CTRL_DATA_OFFSET: usize = 3 * PAGE_BYTES + 0x0a00;
pub const DEV_SLOTS_OFFSET: usize = 4 * PAGE_BYTES;
pub const DEV_SLOT_STRIDE: usize = 2 * PAGE_BYTES;

/// Relative offsets within one 2-page device DMA slot (`DEV_SLOTS_OFFSET + slot * DEV_SLOT_STRIDE`).
pub const DEV_OUT_CTX_REL: usize = 0x0000;
pub const DEV_EP0_RING_REL: usize = 0x0800;
pub const DEV_INT_RING_REL: usize = 0x0c00;
pub const DEV_REPORT_BUF_REL: usize = PAGE_BYTES;

/// Input IPC wire opcodes (matching `virtio-input-drv`).
pub const INPUT_OP_INFO: u64 = 2;
pub const INPUT_OP_POLL: u64 = 3;
pub const INPUT_OP_EXIT: u64 = 4;

pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
}

/// 16-byte xHCI Transfer / Command / Event Ring Block (`TRB`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trb {
    pub param: u64,
    pub status: u32,
    pub control: u32,
}

impl Trb {
    pub const fn new(param: u64, status: u32, control: u32) -> Self {
        Self {
            param,
            status,
            control,
        }
    }

    pub const fn trb_type(self) -> u8 {
        ((self.control >> 10) & 0x3f) as u8
    }

    pub const fn cycle(self) -> bool {
        (self.control & 1) != 0
    }

    pub const fn completion_code(self) -> u8 {
        ((self.status >> 24) & 0xff) as u8
    }

    pub const fn slot_id(self) -> u8 {
        ((self.control >> 24) & 0xff) as u8
    }

    pub const fn endpoint_id(self) -> u8 {
        ((self.control >> 16) & 0x1f) as u8
    }

    pub const fn link(ring_phys: u64, toggle_cycle: bool, cycle: bool) -> Self {
        let mut ctrl = ((TRB_TYPE_LINK as u32) << 10) | (cycle as u32);
        if toggle_cycle {
            ctrl |= 1 << 1;
        }
        Self::new(ring_phys, 0, ctrl)
    }

    pub const fn enable_slot(cycle: bool) -> Self {
        Self::new(0, 0, ((TRB_TYPE_ENABLE_SLOT as u32) << 10) | (cycle as u32))
    }

    pub const fn disable_slot(slot_id: u8, cycle: bool) -> Self {
        let ctrl =
            ((slot_id as u32) << 24) | ((TRB_TYPE_DISABLE_SLOT as u32) << 10) | (cycle as u32);
        Self::new(0, 0, ctrl)
    }

    pub const fn address_device(input_ctx_phys: u64, slot_id: u8, cycle: bool) -> Self {
        let ctrl =
            ((slot_id as u32) << 24) | ((TRB_TYPE_ADDRESS_DEVICE as u32) << 10) | (cycle as u32);
        Self::new(input_ctx_phys, 0, ctrl)
    }

    pub const fn configure_endpoint(input_ctx_phys: u64, slot_id: u8, cycle: bool) -> Self {
        let ctrl = ((slot_id as u32) << 24)
            | ((TRB_TYPE_CONFIGURE_ENDPOINT as u32) << 10)
            | (cycle as u32);
        Self::new(input_ctx_phys, 0, ctrl)
    }

    pub const fn reset_endpoint(slot_id: u8, dci: u8, cycle: bool) -> Self {
        let ctrl = ((slot_id as u32) << 24)
            | ((dci as u32) << 16)
            | ((TRB_TYPE_RESET_ENDPOINT as u32) << 10)
            | (cycle as u32);
        Self::new(0, 0, ctrl)
    }

    pub const fn set_tr_dequeue(
        deq_phys: u64,
        slot_id: u8,
        dci: u8,
        dcs: bool,
        cycle: bool,
    ) -> Self {
        let ctrl = ((slot_id as u32) << 24)
            | ((dci as u32) << 16)
            | ((TRB_TYPE_SET_TR_DEQUEUE as u32) << 10)
            | (cycle as u32);
        Self::new((deq_phys & !0x0f) | (dcs as u64), 0, ctrl)
    }

    /// Setup Stage TRB with Immediate Data (`IDT = 1`) and Transfer Type (`trt`: 0=NoData, 2=OUT, 3=IN).
    pub const fn setup_stage(setup_packet: [u8; 8], trt: u32, cycle: bool) -> Self {
        let param = u64::from_le_bytes(setup_packet);
        let ctrl = (trt << 16)
            | ((TRB_TYPE_SETUP as u32) << 10)
            | (1 << 6) // IDT
            | (cycle as u32);
        Self::new(param, 8, ctrl)
    }

    /// Data Stage TRB (`dir_in = true` for device-to-host IN transfer).
    pub const fn data_stage(buf_phys: u64, len: u32, dir_in: bool, cycle: bool) -> Self {
        let ctrl = ((dir_in as u32) << 16)
            | ((TRB_TYPE_DATA as u32) << 10)
            | (1 << 2) // ISP (Interrupt on Short Packet)
            | (cycle as u32);
        Self::new(buf_phys, len & 0x1_ffff, ctrl)
    }

    /// Status Stage TRB (`dir_in = true` for NoData/OUT transfers, `false` for IN Data transfers).
    pub const fn status_stage(dir_in: bool, cycle: bool) -> Self {
        let ctrl = ((dir_in as u32) << 16)
            | ((TRB_TYPE_STATUS as u32) << 10)
            | (1 << 5) // IOC
            | (cycle as u32);
        Self::new(0, 0, ctrl)
    }

    /// Normal Transfer TRB for Interrupt/Bulk IN (`IOC = 1`, `ISP = 1`).
    pub const fn normal_in(buf_phys: u64, len: u32, cycle: bool) -> Self {
        let ctrl = ((TRB_TYPE_NORMAL as u32) << 10)
            | (1 << 5) // IOC
            | (1 << 2) // ISP
            | (cycle as u32);
        Self::new(buf_phys, len & 0x1_ffff, ctrl)
    }

    /// Normal Transfer TRB for Bulk OUT (`IOC = 1`).
    pub const fn normal_out(buf_phys: u64, len: u32, cycle: bool) -> Self {
        let ctrl = ((TRB_TYPE_NORMAL as u32) << 10)
            | (1 << 5) // IOC
            | (cycle as u32);
        Self::new(buf_phys, len & 0x1_ffff, ctrl)
    }

    /// Isochronous Transfer TRB for USB Audio OUT (`SIA = 1` Start Isoch ASAP, `IOC = 1`).
    pub const fn iso_out(buf_phys: u64, len: u32, cycle: bool) -> Self {
        let ctrl = (1 << 31) // SIA
            | ((TRB_TYPE_ISOCH as u32) << 10)
            | (1 << 5) // IOC
            | (cycle as u32);
        Self::new(buf_phys, len & 0x1_ffff, ctrl)
    }
}

/// Computes the xHCI Endpoint Context `Interval` exponent from USB speed and descriptor `bInterval`.
pub const fn encode_xhci_interval(speed: u8, b_interval: u8) -> u8 {
    match speed {
        // Low-Speed (2) or Full-Speed (1): bInterval is in 1ms frames -> convert to 125us microframes (bInterval * 8),
        // then encode floor(log2(microframes)) in `3..=10`.
        1 | 2 => {
            let ms = if b_interval == 0 { 10 } else { b_interval };
            let uframes = (ms as u16) * 8;
            let mut exp = 3u8;
            while exp < 10 && (1u16 << (exp + 1)) <= uframes {
                exp += 1;
            }
            exp
        }
        // High-Speed (3) / SuperSpeed (4+): bInterval is `1..=16` representing `2^(bInterval - 1)` microframes.
        _ => {
            if b_interval == 0 {
                3
            } else if b_interval > 16 {
                15
            } else {
                b_interval - 1
            }
        }
    }
}

/// Default EP0 maximum packet size by xHCI Port Speed ID (`1=FS, 2=LS, 3=HS, 4+=SS`).
pub const fn default_ep0_mps(speed: u8) -> u16 {
    match speed {
        1 | 2 => 8,
        3 => 64,
        _ => 512,
    }
}

/// Computes xHCI Device Context Index (`DCI`) for an IN endpoint (`ep_num` in `1..=15`).
pub const fn dci_in(ep_num: u8) -> u8 {
    ep_num.saturating_mul(2).saturating_add(1)
}

/// Computes xHCI Device Context Index (`DCI`) for an OUT endpoint (`ep_num` in `1..=15`).
pub const fn dci_out(ep_num: u8) -> u8 {
    ep_num.saturating_mul(2)
}

/// Returns the DMA byte base of device slot `index` (`0..MAX_HID_DEVICES`).
pub const fn dev_slot_base(index: usize) -> Option<usize> {
    if index >= MAX_HID_DEVICES {
        return None;
    }
    Some(DEV_SLOTS_OFFSET + index * DEV_SLOT_STRIDE)
}

/// 8-byte little-endian evdev input event matching `virtio-input-drv` ABI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioInputEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

impl VirtioInputEvent {
    pub const fn new(ev_type: u16, code: u16, value: u32) -> Self {
        Self {
            ev_type,
            code,
            value,
        }
    }

    pub const fn pack_u64(self) -> u64 {
        (self.ev_type as u64) | ((self.code as u64) << 16) | ((self.value as u64) << 32)
    }

    pub const fn unpack_u64(raw: u64) -> Self {
        Self {
            ev_type: (raw & 0xffff) as u16,
            code: ((raw >> 16) & 0xffff) as u16,
            value: (raw >> 32) as u32,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Info,
    Poll,
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let op = match self {
            Self::Info => INPUT_OP_INFO,
            Self::Poll => INPUT_OP_POLL,
            Self::Exit => INPUT_OP_EXIT,
        };
        runtime::encode([op, 0, 0, 0, 0, 0, 0, 0])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let request = match words[0] {
            INPUT_OP_INFO => Self::Info,
            INPUT_OP_POLL => Self::Poll,
            INPUT_OP_EXIT => Self::Exit,
            _ => return Err(ProtocolError::Invalid),
        };
        if words[1..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(request)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub words: [u64; 8],
}

impl Reply {
    pub const fn ok() -> Self {
        Self {
            words: [STATUS_OK, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            words: [status, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn info(device_count: u64, keyboard_count: u64, pointer_count: u64) -> Self {
        Self::info_with_msc(device_count, keyboard_count, pointer_count, 0, 0, 0)
    }

    pub const fn info_with_msc(
        device_count: u64,
        keyboard_count: u64,
        pointer_count: u64,
        msc_count: u64,
        msc_sectors: u64,
        msc_lba0_hash: u64,
    ) -> Self {
        Self::info_full(
            device_count,
            keyboard_count,
            pointer_count,
            msc_count,
            msc_sectors,
            msc_lba0_hash,
            0,
        )
    }

    pub const fn info_full(
        device_count: u64,
        keyboard_count: u64,
        pointer_count: u64,
        msc_count: u64,
        msc_sectors: u64,
        msc_lba0_hash: u64,
        usb_net_word: u64,
    ) -> Self {
        Self {
            words: [
                STATUS_OK,
                device_count,
                keyboard_count,
                pointer_count,
                msc_count,
                msc_sectors,
                msc_lba0_hash,
                usb_net_word,
            ],
        }
    }

    pub fn events(events: &[VirtioInputEvent]) -> Self {
        let count = events.len().min(MAX_POLL_EVENTS);
        let mut words = [0u64; 8];
        words[0] = STATUS_OK;
        words[1] = count as u64;
        for (slot, ev) in words[2..2 + count].iter_mut().zip(events.iter()) {
            *slot = ev.pack_u64();
        }
        Self { words }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        Ok(Self { words })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trb_builders_intervals_and_dma_invariants() {
        const {
            assert!(DCBAA_OFFSET.is_multiple_of(64));
            assert!(ERST_OFFSET.is_multiple_of(64));
            assert!(CMD_RING_OFFSET.is_multiple_of(64));
            assert!(EVENT_RING_OFFSET.is_multiple_of(64));
            assert!(INPUT_CTX_OFFSET.is_multiple_of(64));
            assert!(DEV_SLOTS_OFFSET + MAX_HID_DEVICES * DEV_SLOT_STRIDE == DMA_BYTES);
        }

        let en = Trb::enable_slot(true);
        assert_eq!(en.trb_type(), TRB_TYPE_ENABLE_SLOT);
        assert!(en.cycle());

        let addr = Trb::address_device(0x0020_3000, 3, true);
        assert_eq!(addr.trb_type(), TRB_TYPE_ADDRESS_DEVICE);
        let disable = Trb::disable_slot(7, true);
        assert_eq!(disable.trb_type(), TRB_TYPE_DISABLE_SLOT);
        assert_eq!(disable.slot_id(), 7);
        assert_eq!(addr.slot_id(), 3);
        assert_eq!(addr.param, 0x0020_3000);

        let setup = Trb::setup_stage([0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 0x40, 0x00], 3, true);
        assert_eq!(setup.trb_type(), TRB_TYPE_SETUP);
        assert_eq!(setup.status, 8);
        assert_eq!((setup.control >> 16) & 3, 3);

        assert_eq!(encode_xhci_interval(1, 10), 6); // 10ms = 80 uframes -> 2^6 = 64
        assert_eq!(encode_xhci_interval(3, 4), 3);
        assert_eq!(dci_in(1), 3);
        assert_eq!(default_ep0_mps(1), 8);
        assert_eq!(default_ep0_mps(3), 64);

        for req in [Request::Info, Request::Poll, Request::Exit] {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }
        let rep = Reply::info(2, 1, 1);
        assert_eq!(Reply::decode(&rep.encode()), Ok(rep));

        // xHCI Extended Capability (`xECP`) chain walking & BIOS handoff bit logic.
        assert_eq!(xecp_initial_offset(0x0000_0005, 0x4000), None);
        // xECP = 0x0100 dwords -> byte offset 0x0400.
        assert_eq!(xecp_initial_offset(0x0100_0005, 0x4000), Some(0x0400));
        // Out-of-bounds xECP rejected safely.
        assert_eq!(xecp_initial_offset(0x2000_0005, 0x4000), None);
        // Walk from Supported Protocol (ID=2, next=+0x10 dwords = +0x40) -> Legacy Support (ID=1, next=0).
        let (id0, next0) = xecp_step((0x10u32 << 8) | 2, 0x0400, 0x4000);
        assert_eq!((id0, next0), (2, Some(0x0440)));
        let (id1, next1) = xecp_step(
            u32::from(XECP_ID_LEGACY_SUPPORT) | USBLEGSUP_BIOS_OWNED,
            0x0440,
            0x4000,
        );
        assert_eq!((id1, next1), (XECP_ID_LEGACY_SUPPORT, None));
        let cleared = clear_usblegctlsts_smis(USBLEGCTLSTS_SMI_ENABLES | 0x0000_0200);
        assert_eq!(cleared & USBLEGCTLSTS_SMI_ENABLES, 0);
        assert_eq!(
            cleared & USBLEGCTLSTS_SMI_STATUS_W1C,
            USBLEGCTLSTS_SMI_STATUS_W1C
        );
    }
}
