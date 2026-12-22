// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 bare-metal PCIe AHCI 1.3.1 SATA controller driver.
//!
//! Uses exclusively `rustic_sdk::hw::{PciDevice, MmioBar, DmaBuffer}` under
//! `#![forbid(unsafe_code)]`, claiming any PCIe AHCI controller via
//! `PCI_MATCH_CLASS` (`01:06`) and BAR5 (`ABAR`).

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::hw as hw_abi,
    hw::{self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    runtime as sdk_runtime,
    vmo::VmoMapping,
};

use crate::protocol::{
    AHCI_ABAR_INDEX, AHCI_CLASS_SUBCLASS, ATA_CMD_FLUSH_CACHE_EXT, ATA_CMD_IDENTIFY,
    ATA_CMD_READ_DMA_EXT, ATA_CMD_WRITE_DMA_EXT, ATA_DEV_LBA, CLB_OFFSET, CTBA_OFFSET,
    DATA_BUF_OFFSET, DMA_PAGES, FB_OFFSET, GHC_AE, GHC_IE, HBA_GHC, HBA_PI, IDENTIFY_BUF_OFFSET,
    MAX_PCI_SCAN_INDEX, MAX_PORTS, MIN_ABAR_BYTES, PRDT_OFFSET, PX_CI, PX_CLB, PX_CLBU, PX_CMD,
    PX_CMD_CR, PX_CMD_FR, PX_CMD_FRE, PX_CMD_POD, PX_CMD_ST, PX_CMD_SUD, PX_FB, PX_FBU, PX_IE,
    PX_IS, PX_IS_TFES, PX_SERR, PX_SIG, PX_SSTS, PX_TFD, PX_TFD_BSY, PX_TFD_DRQ, PX_TFD_ERR,
    SATA_SIG_ATA, SECTOR_BYTES, STATUS_IO, STATUS_TIMEOUT, build_command_header, build_fis_h2d,
    build_prdt_entry, decode_identify_sectors, port_link_active, port_offset, validate_io_bounds,
};

const PORT_POLL_BUDGET: usize = 1_000_000;
const CMD_SPIN_BUDGET: usize = 200_000;
const CMD_WAIT_TICKS: u64 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

pub struct AhciDriver {
    dev: PciDevice,
    abar: Option<MmioBar>,
    dma: DmaBuffer,
    port_base: usize,
    sectors: u64,
}

impl AhciDriver {
    /// Claims and initializes the first PCIe AHCI controller (`01:06`) with an active SATA disk.
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(hw_abi::PCI_MATCH_CLASS, AHCI_CLASS_SUBCLASS, index) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            match Self::init_controller(dev) {
                Ok(driver) => return Ok(driver),
                Err(_) => continue,
            }
        }
        Err(DriverError::NotFound)
    }

    fn init_controller(dev: PciDevice) -> Result<Self, DriverError> {
        if dev
            .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
            .is_err()
        {
            let _ = dev.release();
            return Err(DriverError::Hardware);
        }

        let abar = match dev.map_bar(AHCI_ABAR_INDEX) {
            Ok(bar) if bar.len() >= MIN_ABAR_BYTES => bar,
            _ => {
                let _ = dev.release();
                return Err(DriverError::Hardware);
            }
        };

        let setup = (|| -> Result<(DmaBuffer, usize, u64), DriverError> {
            // Enable AHCI mode (`GHC.AE = 1`) and mask legacy interrupts (`GHC.IE = 0`).
            let ghc = abar.read32(HBA_GHC).map_err(|_| DriverError::Hardware)?;
            abar.write32(HBA_GHC, (ghc | GHC_AE) & !GHC_IE)
                .map_err(|_| DriverError::Hardware)?;

            let pi = abar.read32(HBA_PI).map_err(|_| DriverError::Hardware)?;
            let mut active_port_base = None;
            for port in 0..MAX_PORTS {
                if (pi & (1u32 << port)) == 0 {
                    continue;
                }
                let Ok(base) = port_offset(port, abar.len()) else {
                    continue;
                };
                let ssts = abar
                    .read32(base + PX_SSTS)
                    .map_err(|_| DriverError::Hardware)?;
                if !port_link_active(ssts) {
                    continue;
                }
                let sig = abar
                    .read32(base + PX_SIG)
                    .map_err(|_| DriverError::Hardware)?;
                if sig == SATA_SIG_ATA {
                    active_port_base = Some(base);
                    break;
                }
            }
            let port_base = active_port_base.ok_or(DriverError::NotFound)?;

            stop_port(&abar, port_base)?;

            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            let dma_phys = dma.phys();
            let clb_phys = dma_phys + CLB_OFFSET as u64;
            let fb_phys = dma_phys + FB_OFFSET as u64;

            abar.write32(port_base + PX_CLB, clb_phys as u32)
                .map_err(|_| DriverError::Hardware)?;
            abar.write32(port_base + PX_CLBU, (clb_phys >> 32) as u32)
                .map_err(|_| DriverError::Hardware)?;
            abar.write32(port_base + PX_FB, fb_phys as u32)
                .map_err(|_| DriverError::Hardware)?;
            abar.write32(port_base + PX_FBU, (fb_phys >> 32) as u32)
                .map_err(|_| DriverError::Hardware)?;

            // Clear pending port errors/interrupts and disable port IRQ delivery.
            abar.write32(port_base + PX_SERR, 0xffff_ffff)
                .map_err(|_| DriverError::Hardware)?;
            abar.write32(port_base + PX_IS, 0xffff_ffff)
                .map_err(|_| DriverError::Hardware)?;
            abar.write32(port_base + PX_IE, 0)
                .map_err(|_| DriverError::Hardware)?;

            start_port(&abar, port_base)?;

            // Issue `IDENTIFY DEVICE` (0xEC) into `IDENTIFY_BUF_OFFSET`.
            issue_ata_cmd(
                &abar,
                port_base,
                &dma,
                ATA_CMD_IDENTIFY,
                0,
                0,
                0,
                false,
                Some((dma_phys + IDENTIFY_BUF_OFFSET as u64, SECTOR_BYTES)),
            )
            .map_err(|_| DriverError::Hardware)?;

            let mut id_buf = [0u8; SECTOR_BYTES];
            dma_copy_from(&dma, IDENTIFY_BUF_OFFSET, &mut id_buf)
                .map_err(|_| DriverError::Hardware)?;
            let sectors = decode_identify_sectors(&id_buf).map_err(|_| DriverError::Protocol)?;
            Ok((dma, port_base, sectors))
        })();

        match setup {
            Ok((dma, port_base, sectors)) => Ok(Self {
                dev,
                abar: Some(abar),
                dma,
                port_base,
                sectors,
            }),
            Err(err) => {
                let _ = dev.release();
                Err(err)
            }
        }
    }

    pub const fn sectors(&self) -> u64 {
        self.sectors
    }

    pub fn read(
        &mut self,
        sector: u64,
        count: u64,
        vmo_offset: u64,
        mapping: &mut VmoMapping,
    ) -> Result<(), u64> {
        let slice = mapping.as_mut_slice().ok_or(STATUS_IO)?;
        let (offset, byte_len) =
            validate_io_bounds(self.sectors, sector, count, vmo_offset, slice.len())?;
        let abar = self.abar.as_ref().ok_or(STATUS_IO)?;
        let data_phys = self.dma.phys() + DATA_BUF_OFFSET as u64;
        issue_ata_cmd(
            abar,
            self.port_base,
            &self.dma,
            ATA_CMD_READ_DMA_EXT,
            sector,
            count as u16,
            ATA_DEV_LBA,
            false,
            Some((data_phys, byte_len)),
        )?;
        dma_copy_from(
            &self.dma,
            DATA_BUF_OFFSET,
            &mut slice[offset..offset + byte_len],
        )
    }

    pub fn write(
        &mut self,
        sector: u64,
        count: u64,
        vmo_offset: u64,
        mapping: &VmoMapping,
    ) -> Result<(), u64> {
        let slice = mapping.as_slice();
        let (offset, byte_len) =
            validate_io_bounds(self.sectors, sector, count, vmo_offset, slice.len())?;
        dma_copy_to(
            &self.dma,
            DATA_BUF_OFFSET,
            &slice[offset..offset + byte_len],
        )?;
        let abar = self.abar.as_ref().ok_or(STATUS_IO)?;
        let data_phys = self.dma.phys() + DATA_BUF_OFFSET as u64;
        issue_ata_cmd(
            abar,
            self.port_base,
            &self.dma,
            ATA_CMD_WRITE_DMA_EXT,
            sector,
            count as u16,
            ATA_DEV_LBA,
            true,
            Some((data_phys, byte_len)),
        )
    }

    pub fn flush(&mut self) -> Result<(), u64> {
        let abar = self.abar.as_ref().ok_or(STATUS_IO)?;
        issue_ata_cmd(
            abar,
            self.port_base,
            &self.dma,
            ATA_CMD_FLUSH_CACHE_EXT,
            0,
            0,
            ATA_DEV_LBA,
            false,
            None,
        )
    }

    pub fn shutdown(mut self) -> Result<(), DriverError> {
        if let Some(abar) = self.abar.take() {
            let _ = stop_port(&abar, self.port_base);
            fence(Ordering::SeqCst);
        }
        self.dev.release().map_err(|_| DriverError::Hardware)
    }
}

fn stop_port(abar: &MmioBar, port_base: usize) -> Result<(), DriverError> {
    let mut cmd = abar
        .read32(port_base + PX_CMD)
        .map_err(|_| DriverError::Hardware)?;
    cmd &= !(PX_CMD_ST | PX_CMD_FRE);
    abar.write32(port_base + PX_CMD, cmd)
        .map_err(|_| DriverError::Hardware)?;
    for _ in 0..PORT_POLL_BUDGET {
        let cur = abar
            .read32(port_base + PX_CMD)
            .map_err(|_| DriverError::Hardware)?;
        if (cur & (PX_CMD_CR | PX_CMD_FR)) == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(DriverError::Hardware)
}

fn start_port(abar: &MmioBar, port_base: usize) -> Result<(), DriverError> {
    let mut cmd = abar
        .read32(port_base + PX_CMD)
        .map_err(|_| DriverError::Hardware)?;
    cmd |= PX_CMD_SUD | PX_CMD_POD | PX_CMD_FRE;
    abar.write32(port_base + PX_CMD, cmd)
        .map_err(|_| DriverError::Hardware)?;

    for _ in 0..PORT_POLL_BUDGET {
        let tfd = abar
            .read32(port_base + PX_TFD)
            .map_err(|_| DriverError::Hardware)?;
        if (tfd & (PX_TFD_BSY | PX_TFD_DRQ)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }

    cmd |= PX_CMD_ST;
    abar.write32(port_base + PX_CMD, cmd)
        .map_err(|_| DriverError::Hardware)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn issue_ata_cmd(
    abar: &MmioBar,
    port_base: usize,
    dma: &DmaBuffer,
    command: u8,
    lba: u64,
    count: u16,
    device: u8,
    write: bool,
    prdt: Option<(u64, usize)>,
) -> Result<(), u64> {
    // Wait until the device is not busy before programming slot 0.
    for _ in 0..PORT_POLL_BUDGET {
        let tfd = abar.read32(port_base + PX_TFD).map_err(|_| STATUS_IO)?;
        if (tfd & (PX_TFD_BSY | PX_TFD_DRQ)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }

    // Zero command table header (128B) + 1 PRDT entry (16B).
    for off in (0..144).step_by(8) {
        dma.write64(CTBA_OFFSET + off, 0).map_err(|_| STATUS_IO)?;
    }

    let fis = build_fis_h2d(command, lba, count, device);
    for (idx, &byte) in fis.iter().enumerate() {
        dma.write8(CTBA_OFFSET + idx, byte).map_err(|_| STATUS_IO)?;
    }

    let prdtl = if let Some((data_phys, byte_len)) = prdt {
        let entry = build_prdt_entry(data_phys, byte_len).map_err(|_| STATUS_IO)?;
        for (idx, &dw) in entry.iter().enumerate() {
            dma.write32(PRDT_OFFSET + idx * 4, dw)
                .map_err(|_| STATUS_IO)?;
        }
        1u16
    } else {
        0u16
    };

    let ctba_phys = dma.phys() + CTBA_OFFSET as u64;
    let hdr = build_command_header(5, write, prdtl, ctba_phys);
    for (idx, &dw) in hdr.iter().enumerate() {
        dma.write32(CLB_OFFSET + idx * 4, dw)
            .map_err(|_| STATUS_IO)?;
    }

    fence(Ordering::SeqCst);
    abar.write32(port_base + PX_IS, 0xffff_ffff)
        .map_err(|_| STATUS_IO)?;
    abar.write32(port_base + PX_CI, 1).map_err(|_| STATUS_IO)?;

    let mut done = false;
    for _ in 0..CMD_SPIN_BUDGET {
        let ci = abar.read32(port_base + PX_CI).map_err(|_| STATUS_IO)?;
        if (ci & 1) == 0 {
            done = true;
            break;
        }
        let is = abar.read32(port_base + PX_IS).map_err(|_| STATUS_IO)?;
        if (is & PX_IS_TFES) != 0 {
            return Err(STATUS_IO);
        }
        core::hint::spin_loop();
    }
    if !done {
        let deadline = sdk_runtime::clock().saturating_add(CMD_WAIT_TICKS);
        while sdk_runtime::clock() < deadline {
            let ci = abar.read32(port_base + PX_CI).map_err(|_| STATUS_IO)?;
            if (ci & 1) == 0 {
                done = true;
                break;
            }
            let is = abar.read32(port_base + PX_IS).map_err(|_| STATUS_IO)?;
            if (is & PX_IS_TFES) != 0 {
                return Err(STATUS_IO);
            }
            core::hint::spin_loop();
        }
    }
    if !done {
        return Err(STATUS_TIMEOUT);
    }

    fence(Ordering::SeqCst);
    let is = abar.read32(port_base + PX_IS).map_err(|_| STATUS_IO)?;
    let tfd = abar.read32(port_base + PX_TFD).map_err(|_| STATUS_IO)?;
    abar.write32(port_base + PX_IS, 0xffff_ffff)
        .map_err(|_| STATUS_IO)?;
    if (is & PX_IS_TFES) != 0 || (tfd & PX_TFD_ERR) != 0 {
        return Err(STATUS_IO);
    }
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
