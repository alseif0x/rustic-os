// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 PCIe Intel `e1000e` (`8086:10D3` / `8086:100E`) hardware driver.
//!
//! Uses exclusively `rustic_sdk::hw::{PciDevice, MmioBar, DmaBuffer}` under
//! `#![forbid(unsafe_code)]`.

use alloc::{collections::VecDeque, vec, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::runtime as rt_abi,
    hw::{self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    runtime as sdk_runtime,
};

use crate::protocol::{
    CTRL_ASDE, CTRL_EXT_DRV_LOAD, CTRL_ILOS, CTRL_LRST, CTRL_RST, CTRL_SLU, DMA_PAGES, ETH_MTU,
    IGC_RXDCTL_ENABLE, IGC_SRRCTL_LEGACY_2K, IGC_TXDCTL_ENABLE, INTEL_VENDOR_ID, IntelNicFamily,
    IntelRingRegs, MAX_ETH_FRAME_BYTES, MAX_PCI_SCAN_INDEX, MAX_RX_FRAMES, MIN_BAR0_BYTES,
    MIN_ETH_FRAME_BYTES, NetInfo, PCI_CLASS_ETHERNET, RAH_AV, RCTL_CONFIG, REG_CTRL, REG_CTRL_EXT,
    REG_ICR, REG_IMC, REG_MTA_BASE, REG_MTA_DWORDS, REG_RAH0, REG_RAL0, REG_RCTL, REG_TCTL,
    REG_TIPG, RING_BYTES, RING_SIZE, RX_RING_OFFSET, RXD_STAT_DD, RXD_STAT_EOP, STATUS_BOUNDS,
    STATUS_IO, STATUS_TIMEOUT, TCTL_CONFIG, TIPG_COPPER, TX_BUF_OFFSET, TX_RING_OFFSET,
    TXD_CMD_SEND, TXD_STAT_DD, decode_ral_rah_mac, rx_desc_offset, rx_slot_offset, tx_desc_offset,
};

const RESET_POLL_BUDGET: usize = 500_000;
const TX_SPIN_BUDGET: usize = 200_000;
const TX_WAIT_TICKS: u64 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

pub struct E1000eDriver {
    dev: PciDevice,
    bar0: Option<MmioBar>,
    dma: DmaBuffer,
    family: IntelNicFamily,
    rings: IntelRingRegs,
    mac: [u8; 6],
    rx_cur: usize,
    tx_tail: usize,
    rx_queue: VecDeque<Vec<u8>>,
}

impl E1000eDriver {
    /// Claims and initializes the first supported Intel PCIe Ethernet NIC
    /// (`82574L`/`82540EM`, `I217`/`I218`/`I219`, or `I225`/`I226` 2.5GbE).
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(
                rustic_sdk::abi::hw::PCI_MATCH_CLASS,
                PCI_CLASS_ETHERNET,
                index,
            ) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            let Ok(info) = dev.info() else {
                let _ = dev.release();
                continue;
            };
            if info.vendor_id != INTEL_VENDOR_ID {
                let _ = dev.release();
                continue;
            }
            let Some(family) = IntelNicFamily::from_device_id(info.device_id) else {
                let _ = dev.release();
                continue;
            };
            match Self::init_device(dev, family) {
                Ok(driver) => return Ok(driver),
                Err(_) => continue,
            }
        }
        Err(DriverError::NotFound)
    }

    fn init_device(dev: PciDevice, family: IntelNicFamily) -> Result<Self, DriverError> {
        let rings = family.ring_regs();
        if dev
            .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
            .is_err()
        {
            let _ = dev.release();
            return Err(DriverError::Hardware);
        }

        let bar0 = match dev.map_bar(0) {
            Ok(bar) if bar.len() >= MIN_BAR0_BYTES => bar,
            _ => {
                let _ = dev.release();
                return Err(DriverError::Hardware);
            }
        };

        let setup = (|| -> Result<(DmaBuffer, [u8; 6]), DriverError> {
            // Snapshot pre-reset MAC in case silicon clears RAL0/RAH0 during MAC reset.
            let pre_ral = bar0.read32(REG_RAL0).map_err(|_| DriverError::Hardware)?;
            let pre_rah = bar0.read32(REG_RAH0).map_err(|_| DriverError::Hardware)?;

            // Mask interrupts and reset MAC.
            bar0.write32(REG_IMC, 0xffff_ffff)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(REG_RCTL, 0)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(REG_TCTL, 0)
                .map_err(|_| DriverError::Hardware)?;

            let ctrl = bar0.read32(REG_CTRL).map_err(|_| DriverError::Hardware)?;
            bar0.write32(REG_CTRL, ctrl | CTRL_RST)
                .map_err(|_| DriverError::Hardware)?;
            for _ in 0..RESET_POLL_BUDGET {
                let cur = bar0.read32(REG_CTRL).map_err(|_| DriverError::Hardware)?;
                if (cur & CTRL_RST) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            // Re-mask interrupts, clear pending ICR, and bring link up (SLU | ASDE).
            bar0.write32(REG_IMC, 0xffff_ffff)
                .map_err(|_| DriverError::Hardware)?;
            let _ = bar0.read32(REG_ICR);
            let ctrl_after = bar0.read32(REG_CTRL).map_err(|_| DriverError::Hardware)?;
            bar0.write32(
                REG_CTRL,
                (ctrl_after | CTRL_SLU | CTRL_ASDE) & !(CTRL_LRST | CTRL_ILOS),
            )
            .map_err(|_| DriverError::Hardware)?;

            // Resolve MAC address from RAL0/RAH0 and ensure AV bit is active.
            let mut ral = bar0.read32(REG_RAL0).map_err(|_| DriverError::Hardware)?;
            let mut rah = bar0.read32(REG_RAH0).map_err(|_| DriverError::Hardware)?;
            if ral == 0 && (rah & 0xffff) == 0 {
                ral = pre_ral;
                rah = pre_rah;
            }
            let mac = decode_ral_rah_mac(ral, rah);
            if mac == [0; 6] {
                return Err(DriverError::Hardware);
            }
            bar0.write32(REG_RAL0, ral)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(REG_RAH0, (rah & 0xffff) | RAH_AV)
                .map_err(|_| DriverError::Hardware)?;

            // Clear Multicast Table Array.
            for idx in 0..REG_MTA_DWORDS {
                bar0.write32(REG_MTA_BASE + idx * 4, 0)
                    .map_err(|_| DriverError::Hardware)?;
            }

            // Allocate 16-page zeroed DMA buffer for RX/TX rings & packet buffers.
            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            let dma_phys = dma.phys();

            // Initialize 16 legacy RX descriptors pointing to 2048B RX slots.
            for idx in 0..RING_SIZE {
                let desc_off = rx_desc_offset(idx).ok_or(DriverError::Protocol)?;
                let buf_off = rx_slot_offset(idx).ok_or(DriverError::Protocol)?;
                dma.write64(desc_off, dma_phys + buf_off as u64)
                    .map_err(|_| DriverError::Hardware)?;
                dma.write64(desc_off + 8, 0)
                    .map_err(|_| DriverError::Hardware)?;
            }

            // Mark all 16 legacy TX descriptors DD=1 (available).
            for idx in 0..RING_SIZE {
                let desc_off = tx_desc_offset(idx).ok_or(DriverError::Protocol)?;
                dma.write64(desc_off, 0)
                    .map_err(|_| DriverError::Hardware)?;
                dma.write64(desc_off + 8, 0)
                    .map_err(|_| DriverError::Hardware)?;
                dma.write8(desc_off + 12, TXD_STAT_DD)
                    .map_err(|_| DriverError::Hardware)?;
            }

            fence(Ordering::SeqCst);

            // Notify Intel ME / AMT firmware that the OS driver owns the NIC (`I219` / `I225`).
            if matches!(family, IntelNicFamily::I219 | IntelNicFamily::I225) {
                let ext = bar0
                    .read32(REG_CTRL_EXT)
                    .map_err(|_| DriverError::Hardware)?;
                bar0.write32(REG_CTRL_EXT, ext | CTRL_EXT_DRV_LOAD)
                    .map_err(|_| DriverError::Hardware)?;
            }

            // Program RX ring registers (RDT = RING_SIZE - 1 so all 16 descriptors are armed).
            let rx_phys = dma_phys + RX_RING_OFFSET as u64;
            bar0.write32(rings.rdbal, rx_phys as u32)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(rings.rdbah, (rx_phys >> 32) as u32)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(rings.rdlen, RING_BYTES)
                .map_err(|_| DriverError::Hardware)?;
            if let Some(srrctl) = rings.srrctl {
                bar0.write32(srrctl, IGC_SRRCTL_LEGACY_2K)
                    .map_err(|_| DriverError::Hardware)?;
            }
            bar0.write32(rings.rdh, 0)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(rings.rdt, (RING_SIZE - 1) as u32)
                .map_err(|_| DriverError::Hardware)?;
            if let Some(rxdctl) = rings.rxdctl {
                let cur = bar0.read32(rxdctl).map_err(|_| DriverError::Hardware)?;
                bar0.write32(rxdctl, cur | IGC_RXDCTL_ENABLE)
                    .map_err(|_| DriverError::Hardware)?;
            }

            // Program TX ring registers.
            let tx_phys = dma_phys + TX_RING_OFFSET as u64;
            bar0.write32(rings.tdbal, tx_phys as u32)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(rings.tdbah, (tx_phys >> 32) as u32)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(rings.tdlen, RING_BYTES)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(rings.tdh, 0)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(rings.tdt, 0)
                .map_err(|_| DriverError::Hardware)?;
            if let Some(txdctl) = rings.txdctl {
                let cur = bar0.read32(txdctl).map_err(|_| DriverError::Hardware)?;
                bar0.write32(txdctl, cur | IGC_TXDCTL_ENABLE)
                    .map_err(|_| DriverError::Hardware)?;
            }
            bar0.write32(REG_TIPG, TIPG_COPPER)
                .map_err(|_| DriverError::Hardware)?;

            // Enable RX and TX engines.
            fence(Ordering::SeqCst);
            bar0.write32(REG_RCTL, RCTL_CONFIG)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write32(REG_TCTL, TCTL_CONFIG)
                .map_err(|_| DriverError::Hardware)?;

            Ok((dma, mac))
        })();

        match setup {
            Ok((dma, mac)) => Ok(Self {
                dev,
                bar0: Some(bar0),
                dma,
                family,
                rings,
                mac,
                rx_cur: 0,
                tx_tail: 0,
                rx_queue: VecDeque::with_capacity(MAX_RX_FRAMES),
            }),
            Err(err) => {
                let _ = bar0.write32(REG_RCTL, 0);
                let _ = bar0.write32(REG_TCTL, 0);
                let _ = bar0.write32(REG_IMC, 0xffff_ffff);
                let _ = dev.release();
                Err(err)
            }
        }
    }

    pub const fn info(&self) -> NetInfo {
        NetInfo {
            mac: self.mac,
            mtu: ETH_MTU,
            family_code: self.family.wire_code(),
        }
    }

    pub fn poll_rx(&mut self) {
        let Some(bar0) = self.bar0.as_ref() else {
            return;
        };
        for _ in 0..RING_SIZE {
            let Some(desc_off) = rx_desc_offset(self.rx_cur) else {
                break;
            };
            let Ok(status) = self.dma.read8(desc_off + 12) else {
                break;
            };
            if (status & RXD_STAT_DD) == 0 {
                break;
            }
            fence(Ordering::SeqCst);
            let errors = self.dma.read8(desc_off + 13).unwrap_or(0xff);
            let length = usize::from(self.dma.read16(desc_off + 8).unwrap_or(0));

            if (status & RXD_STAT_EOP) != 0
                && errors == 0
                && (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&length)
                && let Some(slot_off) = rx_slot_offset(self.rx_cur)
            {
                let mut frame = vec![0u8; length];
                if dma_copy_from(&self.dma, slot_off, &mut frame).is_ok() {
                    if self.rx_queue.len() >= MAX_RX_FRAMES {
                        let _ = self.rx_queue.pop_front();
                    }
                    self.rx_queue.push_back(frame);
                }
            }

            // Re-arm descriptor and advance RDT to this completed slot.
            let _ = self.dma.write64(desc_off + 8, 0);
            fence(Ordering::SeqCst);
            let _ = bar0.write32(self.rings.rdt, self.rx_cur as u32);
            self.rx_cur = (self.rx_cur + 1) % RING_SIZE;
        }
    }

    pub fn send_frame(&mut self, frame: &[u8], wait_token: Option<u64>) -> Result<usize, u64> {
        if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame.len()) {
            return Err(STATUS_BOUNDS);
        }
        let bar0 = self.bar0.as_ref().ok_or(STATUS_IO)?;
        dma_copy_to(&self.dma, TX_BUF_OFFSET, frame)?;

        let slot = self.tx_tail;
        let desc_off = tx_desc_offset(slot).ok_or(STATUS_IO)?;
        let buf_phys = self.dma.phys() + TX_BUF_OFFSET as u64;

        self.dma
            .write64(desc_off, buf_phys)
            .map_err(|_| STATUS_IO)?;
        self.dma
            .write16(desc_off + 8, frame.len() as u16)
            .map_err(|_| STATUS_IO)?;
        self.dma.write8(desc_off + 10, 0).map_err(|_| STATUS_IO)?;
        self.dma
            .write8(desc_off + 11, TXD_CMD_SEND)
            .map_err(|_| STATUS_IO)?;
        self.dma.write8(desc_off + 12, 0).map_err(|_| STATUS_IO)?;
        self.dma.write8(desc_off + 13, 0).map_err(|_| STATUS_IO)?;
        self.dma.write16(desc_off + 14, 0).map_err(|_| STATUS_IO)?;

        self.tx_tail = (slot + 1) % RING_SIZE;
        fence(Ordering::SeqCst);
        bar0.write32(self.rings.tdt, self.tx_tail as u32)
            .map_err(|_| STATUS_IO)?;

        let mut done = false;
        for _ in 0..TX_SPIN_BUDGET {
            if (self.dma.read8(desc_off + 12).map_err(|_| STATUS_IO)? & TXD_STAT_DD) != 0 {
                done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !done {
            let deadline = sdk_runtime::clock().saturating_add(TX_WAIT_TICKS);
            while sdk_runtime::clock() < deadline {
                if (self.dma.read8(desc_off + 12).map_err(|_| STATUS_IO)? & TXD_STAT_DD) != 0 {
                    done = true;
                    break;
                }
                if let Some(tok) = wait_token {
                    match sdk_runtime::wait_set(&[tok], 2) {
                        Ok(()) => {}
                        Err(rt_abi::Error::Closed) => break,
                        Err(_) => core::hint::spin_loop(),
                    }
                } else {
                    core::hint::spin_loop();
                }
            }
        }
        if !done {
            return Err(STATUS_TIMEOUT);
        }
        fence(Ordering::SeqCst);
        self.poll_rx();
        Ok(frame.len())
    }

    pub fn recv_frame(
        &mut self,
        out: &mut [u8],
        timeout_ticks: u64,
        wait_token: Option<u64>,
    ) -> Result<usize, u64> {
        self.poll_rx();
        if let Some(len) = self.pop_rx_into(out)? {
            return Ok(len);
        }
        if timeout_ticks == 0 {
            return Ok(0);
        }
        let deadline = sdk_runtime::clock().saturating_add(timeout_ticks);
        loop {
            self.poll_rx();
            if let Some(len) = self.pop_rx_into(out)? {
                return Ok(len);
            }
            let now = sdk_runtime::clock();
            if now >= deadline {
                return Ok(0);
            }
            let remain = (deadline - now).min(5);
            if let Some(tok) = wait_token {
                match sdk_runtime::wait_set(&[tok], remain) {
                    Ok(()) => {
                        if sdk_runtime::clock() == now {
                            // Peer IPC queued; poll hardware briefly without starving.
                            for _ in 0..256 {
                                core::hint::spin_loop();
                            }
                        }
                    }
                    Err(rt_abi::Error::Closed) => return Ok(0),
                    Err(_) => core::hint::spin_loop(),
                }
            } else {
                core::hint::spin_loop();
            }
        }
    }

    fn pop_rx_into(&mut self, out: &mut [u8]) -> Result<Option<usize>, u64> {
        let Some(front) = self.rx_queue.front() else {
            return Ok(None);
        };
        if front.len() > out.len() {
            return Err(STATUS_BOUNDS);
        }
        let frame = self.rx_queue.pop_front().unwrap();
        out[..frame.len()].copy_from_slice(&frame);
        Ok(Some(frame.len()))
    }

    pub fn shutdown(mut self) -> Result<(), DriverError> {
        if let Some(bar0) = self.bar0.take() {
            let _ = bar0.write32(REG_IMC, 0xffff_ffff);
            let _ = bar0.write32(REG_RCTL, 0);
            let _ = bar0.write32(REG_TCTL, 0);
            fence(Ordering::SeqCst);
        }
        self.dev.release().map_err(|_| DriverError::Hardware)
    }
}

fn dma_copy_from(dma: &DmaBuffer, mut offset: usize, mut dst: &mut [u8]) -> Result<(), u64> {
    while !dst.is_empty() && !offset.is_multiple_of(8) {
        dst[0] = dma.read8(offset).map_err(|_| STATUS_IO)?;
        offset += 1;
        dst = &mut dst[1..];
    }
    while dst.len() >= 8 {
        let word = dma.read64(offset).map_err(|_| STATUS_IO)?;
        dst[..8].copy_from_slice(&word.to_le_bytes());
        offset += 8;
        dst = &mut dst[8..];
    }
    for byte in dst {
        *byte = dma.read8(offset).map_err(|_| STATUS_IO)?;
        offset += 1;
    }
    Ok(())
}

fn dma_copy_to(dma: &DmaBuffer, mut offset: usize, mut src: &[u8]) -> Result<(), u64> {
    while !src.is_empty() && !offset.is_multiple_of(8) {
        dma.write8(offset, src[0]).map_err(|_| STATUS_IO)?;
        offset += 1;
        src = &src[1..];
    }
    while src.len() >= 8 {
        let word = u64::from_le_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]);
        dma.write64(offset, word).map_err(|_| STATUS_IO)?;
        offset += 8;
        src = &src[8..];
    }
    for &byte in src {
        dma.write8(offset, byte).map_err(|_| STATUS_IO)?;
        offset += 1;
    }
    Ok(())
}
