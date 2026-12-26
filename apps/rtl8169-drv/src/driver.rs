// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 Realtek `RTL8168`/`RTL8169`/`RTL8136` GbE and `RTL8139` Ethernet driver.
//!
//! Uses exclusively `rustic_sdk::hw::{PciDevice, MmioBar, DmaBuffer}` under `#![forbid(unsafe_code)]`.

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    hw::{self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    runtime as sdk_runtime,
};

use crate::protocol::{
    CR_BUFE, CR_RE, CR_RST, CR_TE, ChipFamily, DMA_BYTES, DMA_PAGES, ETH_MTU, MAX_ETH_FRAME_BYTES,
    MAX_PCI_SCAN_INDEX, MIN_ETH_FRAME_BYTES, MIN_MMIO_BYTES, MIN_WIRE_TX_BYTES, NetInfo,
    PCI_CLASS_ETHERNET, R8125_RCR_CONFIG, R8125_TPPOLL_NPQ, R8169_DESC_BYTES, R8169_DESC_OWN,
    R8169_RCR_CONFIG, R8169_RING_SIZE, R8169_RX_BUF_OFFSET, R8169_RX_RING_OFFSET,
    R8169_RX_SLOT_BYTES, R8169_TCR_CONFIG, R8169_TPPOLL_NPQ, R8169_TX_BUF_OFFSET,
    R8169_TX_RING_OFFSET, RCR_8139_CONFIG, REALTEK_VENDOR_ID, REG_8125_IMR0, REG_8125_ISR0,
    REG_8125_TPPOLL, REG_8139_CAPR, REG_8139_RBSTART, REG_8139_TSAD0, REG_8139_TSD0, REG_8169_CPCR,
    REG_8169_MTPS, REG_8169_RDSAR_HI, REG_8169_RDSAR_LO, REG_8169_RMS, REG_8169_TNPDS_HI,
    REG_8169_TNPDS_LO, REG_8169_TPPOLL, REG_CFG9346, REG_CONFIG1, REG_CR, REG_IDR0, REG_IDR4,
    REG_IMR, REG_ISR, REG_MAR0, REG_MAR4, REG_RCR, REG_TCR, RTL8139_RX_BUF_OFFSET,
    RTL8139_TX_BUF_BASE, RTL8139_TX_SLOTS, STATUS_INVALID, STATUS_IO, STATUS_TIMEOUT,
    TCR_8139_CONFIG, TSD_OWN, TSD_TOK, TX_SLOT_STRIDE, advance_rtl8139_rx, decode_idr_mac,
    encode_r8169_rx_desc, encode_r8169_tx_desc,
};

const RESET_POLL_BUDGET: usize = 500_000;
const TX_SPIN_BUDGET: usize = 300_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
}

pub struct Rtl8169Driver {
    dev: PciDevice,
    bar: Option<MmioBar>,
    dma: DmaBuffer,
    family: ChipFamily,
    mac: [u8; 6],
    tx_slot: usize,
    rx_cursor: usize,
}

impl Rtl8169Driver {
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(
                rustic_sdk::abi::hw::PCI_MATCH_CLASS,
                PCI_CLASS_ETHERNET,
                index,
            ) {
                Ok(d) => d,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            let Ok(info) = dev.info() else {
                let _ = dev.release();
                continue;
            };
            if info.vendor_id != REALTEK_VENDOR_ID {
                let _ = dev.release();
                continue;
            }
            let Some(family) = ChipFamily::from_device_id(info.device_id) else {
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

    fn init_device(dev: PciDevice, family: ChipFamily) -> Result<Self, DriverError> {
        let pci_info = match dev.info() {
            Ok(i) => i,
            Err(_) => {
                let _ = dev.release();
                return Err(DriverError::Hardware);
            }
        };
        let Some(mmio_bar_idx) = pci_info
            .bars
            .iter()
            .enumerate()
            .find(|(_, b)| b.is_mmio() && b.size >= MIN_MMIO_BYTES as u64)
            .map(|(i, _)| i as u8)
        else {
            let _ = dev.release();
            return Err(DriverError::Hardware);
        };

        if dev
            .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
            .is_err()
        {
            let _ = dev.release();
            return Err(DriverError::Hardware);
        }

        let bar = match dev.map_bar(mmio_bar_idx) {
            Ok(b) => b,
            Err(_) => {
                let _ = dev.release();
                return Err(DriverError::Hardware);
            }
        };

        let dma = match DmaBuffer::alloc(DMA_PAGES) {
            Ok(d) => d,
            Err(_) => {
                let _ = dev.release();
                return Err(DriverError::Hardware);
            }
        };

        let init = (|| -> Result<[u8; 6], DriverError> {
            // Wake power management & perform hardware reset.
            let _ = bar.write8(REG_CONFIG1, 0x00);
            bar.write8(REG_CR, CR_RST)
                .map_err(|_| DriverError::Hardware)?;
            let mut reset_ok = false;
            for _ in 0..RESET_POLL_BUDGET {
                if (bar.read8(REG_CR).map_err(|_| DriverError::Hardware)? & CR_RST) == 0 {
                    reset_ok = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !reset_ok {
                return Err(DriverError::Hardware);
            }

            let idr0 = bar.read32(REG_IDR0).map_err(|_| DriverError::Hardware)?;
            let idr4 = bar.read32(REG_IDR4).map_err(|_| DriverError::Hardware)?;
            let mac = decode_idr_mac(idr0, idr4);

            // Disable IRQs and clear pending status.
            if family == ChipFamily::Rtl8125 {
                bar.write32(REG_8125_IMR0, 0x0000_0000)
                    .map_err(|_| DriverError::Hardware)?;
                bar.write32(REG_8125_ISR0, 0xffff_ffff)
                    .map_err(|_| DriverError::Hardware)?;
            } else {
                bar.write16(REG_IMR, 0x0000)
                    .map_err(|_| DriverError::Hardware)?;
                bar.write16(REG_ISR, 0xffff)
                    .map_err(|_| DriverError::Hardware)?;
            }

            let dma_phys = dma.phys();
            match family {
                ChipFamily::Rtl8139 => {
                    if dma_phys + (DMA_BYTES as u64) > u64::from(u32::MAX) {
                        return Err(DriverError::Hardware);
                    }
                    bar.write32(
                        REG_8139_RBSTART,
                        (dma_phys + RTL8139_RX_BUF_OFFSET as u64) as u32,
                    )
                    .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_MAR0, 0xffff_ffff)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_MAR4, 0xffff_ffff)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_RCR, RCR_8139_CONFIG)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_TCR, TCR_8139_CONFIG)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write16(REG_8139_CAPR, 0xfff0)
                        .map_err(|_| DriverError::Hardware)?;
                    fence(Ordering::SeqCst);
                    bar.write8(REG_CR, CR_RE | CR_TE)
                        .map_err(|_| DriverError::Hardware)?;
                }
                ChipFamily::Rtl8169 | ChipFamily::Rtl8125 => {
                    // Populate 16 RX descriptors (OWN=1, EOR on last) and 16 idle TX descriptors.
                    for i in 0..R8169_RING_SIZE {
                        let eor = i + 1 == R8169_RING_SIZE;
                        let buf_phys =
                            dma_phys + (R8169_RX_BUF_OFFSET + i * R8169_RX_SLOT_BYTES) as u64;
                        let desc = encode_r8169_rx_desc(buf_phys, R8169_RX_SLOT_BYTES as u16, eor);
                        write_r8169_desc(&dma, R8169_RX_RING_OFFSET + i * R8169_DESC_BYTES, desc)?;
                        let tx_eor = if eor {
                            crate::protocol::R8169_DESC_EOR
                        } else {
                            0
                        };
                        write_r8169_desc(
                            &dma,
                            R8169_TX_RING_OFFSET + i * R8169_DESC_BYTES,
                            [tx_eor, 0, 0, 0],
                        )?;
                    }
                    fence(Ordering::SeqCst);

                    // Unlock config registers (`0xC0`), program rings and limits, then re-lock (`0x00`).
                    bar.write8(REG_CFG9346, 0xc0)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write16(REG_8169_CPCR, 0x0000)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write16(REG_8169_RMS, R8169_RX_SLOT_BYTES as u16)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write8(REG_8169_MTPS, 0x3f)
                        .map_err(|_| DriverError::Hardware)?;
                    let rx_ring_phys = dma_phys + R8169_RX_RING_OFFSET as u64;
                    let tx_ring_phys = dma_phys + R8169_TX_RING_OFFSET as u64;
                    bar.write32(REG_8169_RDSAR_LO, rx_ring_phys as u32)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_8169_RDSAR_HI, (rx_ring_phys >> 32) as u32)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_8169_TNPDS_LO, tx_ring_phys as u32)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_8169_TNPDS_HI, (tx_ring_phys >> 32) as u32)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_MAR0, 0xffff_ffff)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_MAR4, 0xffff_ffff)
                        .map_err(|_| DriverError::Hardware)?;
                    let rcr = if family == ChipFamily::Rtl8125 {
                        R8125_RCR_CONFIG
                    } else {
                        R8169_RCR_CONFIG
                    };
                    bar.write32(REG_RCR, rcr)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write32(REG_TCR, R8169_TCR_CONFIG)
                        .map_err(|_| DriverError::Hardware)?;
                    bar.write8(REG_CFG9346, 0x00)
                        .map_err(|_| DriverError::Hardware)?;
                    fence(Ordering::SeqCst);
                    bar.write8(REG_CR, CR_RE | CR_TE)
                        .map_err(|_| DriverError::Hardware)?;
                }
            }

            Ok(mac)
        })();

        match init {
            Ok(mac) => Ok(Self {
                dev,
                bar: Some(bar),
                dma,
                family,
                mac,
                tx_slot: 0,
                rx_cursor: 0,
            }),
            Err(err) => {
                let _ = dev.release();
                Err(err)
            }
        }
    }

    pub const fn info(&self) -> NetInfo {
        NetInfo {
            mac: self.mac,
            mtu: ETH_MTU,
            chip_code: self.family.wire_code(),
        }
    }

    pub fn send_frame(&mut self, frame: &[u8]) -> Result<usize, u64> {
        if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame.len()) {
            return Err(STATUS_INVALID);
        }
        let wire_len = frame.len().max(MIN_WIRE_TX_BYTES);
        let bar = self.bar.as_ref().ok_or(STATUS_IO)?;

        match self.family {
            ChipFamily::Rtl8139 => {
                let slot = self.tx_slot;
                let buf_off = RTL8139_TX_BUF_BASE + slot * TX_SLOT_STRIDE;
                dma_copy_to(&self.dma, buf_off, frame)?;
                if wire_len > frame.len() {
                    let pad = [0u8; MIN_WIRE_TX_BYTES];
                    dma_copy_to(
                        &self.dma,
                        buf_off + frame.len(),
                        &pad[..wire_len - frame.len()],
                    )?;
                }
                fence(Ordering::SeqCst);

                let buf_phys = (self.dma.phys() + buf_off as u64) as u32;
                bar.write32(REG_8139_TSAD0 + slot * 4, buf_phys)
                    .map_err(|_| STATUS_IO)?;
                bar.write32(REG_8139_TSD0 + slot * 4, wire_len as u32)
                    .map_err(|_| STATUS_IO)?;

                let mut sent = false;
                for _ in 0..TX_SPIN_BUDGET {
                    let tsd = bar
                        .read32(REG_8139_TSD0 + slot * 4)
                        .map_err(|_| STATUS_IO)?;
                    if (tsd & (TSD_TOK | TSD_OWN)) != 0 {
                        sent = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                self.tx_slot = (slot + 1) % RTL8139_TX_SLOTS;
                if !sent {
                    return Err(STATUS_TIMEOUT);
                }
                Ok(frame.len())
            }
            ChipFamily::Rtl8169 | ChipFamily::Rtl8125 => {
                let slot = self.tx_slot;
                dma_copy_to(&self.dma, R8169_TX_BUF_OFFSET, frame)?;
                if wire_len > frame.len() {
                    let pad = [0u8; MIN_WIRE_TX_BYTES];
                    dma_copy_to(
                        &self.dma,
                        R8169_TX_BUF_OFFSET + frame.len(),
                        &pad[..wire_len - frame.len()],
                    )?;
                }
                let eor = slot + 1 == R8169_RING_SIZE;
                let desc = encode_r8169_tx_desc(
                    self.dma.phys() + R8169_TX_BUF_OFFSET as u64,
                    wire_len as u16,
                    eor,
                );
                let desc_off = R8169_TX_RING_OFFSET + slot * R8169_DESC_BYTES;
                write_r8169_desc(&self.dma, desc_off, desc).map_err(|_| STATUS_IO)?;
                fence(Ordering::SeqCst);
                if self.family == ChipFamily::Rtl8125 {
                    bar.write16(REG_8125_TPPOLL, R8125_TPPOLL_NPQ)
                        .map_err(|_| STATUS_IO)?;
                } else {
                    bar.write8(REG_8169_TPPOLL, R8169_TPPOLL_NPQ)
                        .map_err(|_| STATUS_IO)?;
                }

                let mut sent = false;
                for _ in 0..TX_SPIN_BUDGET {
                    let opts1 = self.dma.read32(desc_off).map_err(|_| STATUS_IO)?;
                    if (opts1 & R8169_DESC_OWN) == 0 {
                        sent = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                self.tx_slot = (slot + 1) % R8169_RING_SIZE;
                if !sent {
                    return Err(STATUS_TIMEOUT);
                }
                Ok(frame.len())
            }
        }
    }

    pub fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64> {
        let deadline = sdk_runtime::clock().saturating_add(timeout_ticks);
        loop {
            if let Some(len) = self.try_recv_one(out)? {
                return Ok(len);
            }
            if sdk_runtime::clock() >= deadline {
                return Err(STATUS_TIMEOUT);
            }
            core::hint::spin_loop();
        }
    }

    fn try_recv_one(&mut self, out: &mut [u8]) -> Result<Option<usize>, u64> {
        let bar = self.bar.as_ref().ok_or(STATUS_IO)?;
        match self.family {
            ChipFamily::Rtl8139 => {
                let cr = bar.read8(REG_CR).map_err(|_| STATUS_IO)?;
                if (cr & CR_BUFE) != 0 {
                    return Ok(None);
                }
                fence(Ordering::Acquire);
                let off = RTL8139_RX_BUF_OFFSET + self.rx_cursor;
                let hdr = self.dma.read32(off).map_err(|_| STATUS_IO)?;
                let status = (hdr & 0xffff) as u16;
                let raw_len = ((hdr >> 16) & 0xffff) as usize;
                let (next_cursor, capr) = advance_rtl8139_rx(self.rx_cursor, raw_len);

                let frame_len = raw_len.saturating_sub(4);
                let ok_frame = (status & 0x01) != 0
                    && raw_len >= MIN_ETH_FRAME_BYTES + 4
                    && frame_len <= MAX_ETH_FRAME_BYTES
                    && frame_len <= out.len();

                if ok_frame {
                    dma_copy_from(&self.dma, off + 4, &mut out[..frame_len])?;
                }
                self.rx_cursor = next_cursor;
                bar.write16(REG_8139_CAPR, capr).map_err(|_| STATUS_IO)?;
                let _ = bar.write16(REG_ISR, 0x0001);

                if ok_frame {
                    Ok(Some(frame_len))
                } else {
                    Ok(None)
                }
            }
            ChipFamily::Rtl8169 | ChipFamily::Rtl8125 => {
                let slot = self.rx_cursor;
                let desc_off = R8169_RX_RING_OFFSET + slot * R8169_DESC_BYTES;
                fence(Ordering::Acquire);
                let opts1 = self.dma.read32(desc_off).map_err(|_| STATUS_IO)?;
                if (opts1 & R8169_DESC_OWN) != 0 {
                    return Ok(None);
                }
                let raw_len = (opts1 & 0x3fff) as usize;
                let frame_len = raw_len.saturating_sub(4);
                let buf_off = R8169_RX_BUF_OFFSET + slot * R8169_RX_SLOT_BYTES;
                let ok_frame = raw_len >= MIN_ETH_FRAME_BYTES + 4
                    && frame_len <= MAX_ETH_FRAME_BYTES
                    && frame_len <= out.len();
                if ok_frame {
                    dma_copy_from(&self.dma, buf_off, &mut out[..frame_len])?;
                }
                let eor = slot + 1 == R8169_RING_SIZE;
                let rearm = encode_r8169_rx_desc(
                    self.dma.phys() + buf_off as u64,
                    R8169_RX_SLOT_BYTES as u16,
                    eor,
                );
                write_r8169_desc(&self.dma, desc_off, rearm).map_err(|_| STATUS_IO)?;
                self.rx_cursor = (slot + 1) % R8169_RING_SIZE;
                if ok_frame {
                    Ok(Some(frame_len))
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub fn shutdown(mut self) {
        if let Some(bar) = self.bar.take() {
            let _ = bar.write8(REG_CR, 0x00);
            if self.family == ChipFamily::Rtl8125 {
                let _ = bar.write32(REG_8125_IMR0, 0x0000_0000);
            } else {
                let _ = bar.write16(REG_IMR, 0x0000);
            }
            fence(Ordering::SeqCst);
        }
        let _ = self.dev.release();
    }
}

fn write_r8169_desc(dma: &DmaBuffer, offset: usize, words: [u32; 4]) -> Result<(), DriverError> {
    dma.write32(offset + 4, words[1])
        .map_err(|_| DriverError::Hardware)?;
    dma.write32(offset + 8, words[2])
        .map_err(|_| DriverError::Hardware)?;
    dma.write32(offset + 12, words[3])
        .map_err(|_| DriverError::Hardware)?;
    fence(Ordering::Release);
    dma.write32(offset, words[0])
        .map_err(|_| DriverError::Hardware)?;
    Ok(())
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
