// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 `virtio-blk` driver.
//!
//! Uses only `rustic_sdk::hw` capabilities (`PciDevice`, `MmioBar`, `DmaBuffer`)
//! for all hardware access. The sole `unsafe` block is [`trigger_crash_ud2`],
//! which intentionally executes `ud2` on `CRASH_TEST` to prove kernel containment.

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, IrqHandle, MAX_BARS, MmioBar,
        PciDevice, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
        VirtioCapInfo,
    },
    runtime as sdk_runtime,
    vmo::VmoMapping,
};
use rustic_virtio_blk_drv::protocol::{
    AVAIL_OFFSET, BLK_CFG_CAPACITY_HI, BLK_CFG_CAPACITY_LO, BLK_CFG_MIN_LEN, COMMON_CFG_MIN_LEN,
    COMMON_CONFIG_GENERATION, COMMON_DEVICE_FEATURE, COMMON_DEVICE_FEATURE_SELECT,
    COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT, COMMON_MSIX_CONFIG,
    COMMON_QUEUE_DESC_HI, COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO,
    COMMON_QUEUE_DRIVER_HI, COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE, COMMON_QUEUE_MSIX_VECTOR,
    COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE, DATA_BUFFER_OFFSET,
    DESC_OFFSET, DMA_PAGES, Descriptor, FeatureError, MAX_PCI_SCAN_INDEX, QUEUE_SIZE,
    REQ_HEADER_OFFSET, REQ_STATUS_OFFSET, STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK,
    STATUS_FAILED, STATUS_FEATURES_OK, STATUS_IO, STATUS_RESET, STATUS_TIMEOUT, STATUS_UNSUPPORTED,
    USED_OFFSET, VIRTIO_BLK_F_DISCARD, VIRTIO_BLK_F_RO, VIRTIO_BLK_MODERN_DEVICE_ID,
    VIRTIO_BLK_S_SENTINEL, VIRTIO_BLK_T_DISCARD, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTIO_VENDOR_ID, VRING_AVAIL_F_NO_INTERRUPT, avail_ring_offset,
    build_discard_chain, build_flush_chain, build_rw_chain, check_completion, desc_offset,
    encode_discard_segment, negotiate_features, notify_doorbell_offset, used_ring_offset,
    validate_discard_bounds, validate_io_bounds,
};

const RESET_POLL_BUDGET: usize = 1_000_000;
const IO_POLL_BUDGET: usize = 50_000_000;
const CONFIG_GEN_RETRIES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

pub struct VirtioBlkDriver {
    dev: PciDevice,
    bars: [Option<MmioBar>; MAX_BARS],
    irq: Option<IrqHandle>,
    common_bar_idx: usize,
    common_offset: usize,
    notify_bar_idx: usize,
    notify_doorbell: usize,
    dma: DmaBuffer,
    sectors: u64,
    supports_discard: bool,
    avail_idx: u16,
    used_idx: u16,
}

impl VirtioBlkDriver {
    /// Scans modern VirtIO 1.0 `virtio-blk` devices (`0x1af4:0x1042`, indices `0..8`),
    /// skipping read-only disks (such as the UEFI boot volume) to claim and initialize
    /// the writable modern data disk.
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(VIRTIO_VENDOR_ID, VIRTIO_BLK_MODERN_DEVICE_ID, index) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            match Self::probe_and_init(dev) {
                Ok(Some(driver)) => return Ok(driver),
                Ok(None) => continue,
                Err(_) => continue,
            }
        }
        Err(DriverError::NotFound)
    }

    fn probe_and_init(dev: PciDevice) -> Result<Option<Self>, DriverError> {
        let info = match dev.info() {
            Ok(info) => info,
            Err(_) => {
                let _ = dev.release();
                return Err(DriverError::Hardware);
            }
        };
        let (Some(common_cap), Some(notify_cap), Some(device_cap)) = (
            info.find_virtio_cap(VIRTIO_PCI_CAP_COMMON_CFG),
            info.find_virtio_cap(VIRTIO_PCI_CAP_NOTIFY_CFG),
            info.find_virtio_cap(VIRTIO_PCI_CAP_DEVICE_CFG),
        ) else {
            let _ = dev.release();
            return Ok(None);
        };

        if !valid_cap(&info, common_cap, COMMON_CFG_MIN_LEN)
            || !valid_cap(&info, device_cap, BLK_CFG_MIN_LEN)
            || !valid_cap(&info, notify_cap, 2)
        {
            let _ = dev.release();
            return Ok(None);
        }

        if dev
            .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
            .is_err()
        {
            let _ = dev.release();
            return Err(DriverError::Hardware);
        }

        let irq = dev.bind_irq(0).ok();

        const NONE_BAR: Option<MmioBar> = None;
        let mut bars = [NONE_BAR; MAX_BARS];
        for bar_idx in [common_cap.bar, notify_cap.bar, device_cap.bar] {
            let slot = usize::from(bar_idx);
            if bars[slot].is_none() {
                match dev.map_bar(bar_idx) {
                    Ok(bar) => bars[slot] = Some(bar),
                    Err(_) => {
                        let _ = dev.release();
                        return Err(DriverError::Hardware);
                    }
                }
            }
        }

        let common_bar_idx = usize::from(common_cap.bar);
        let notify_bar_idx = usize::from(notify_cap.bar);
        let device_bar_idx = usize::from(device_cap.bar);
        let common_offset = common_cap.offset as usize;
        let device_offset = device_cap.offset as usize;

        let init = (|| -> Result<Option<(DmaBuffer, usize, u64, bool)>, DriverError> {
            let common_bar = bars[common_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let device_bar = bars[device_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let notify_bar = bars[notify_bar_idx].as_ref().ok_or(DriverError::Protocol)?;

            // Pre-check VIRTIO_BLK_F_RO before touching status so a read-only boot disk
            // is released cleanly without disruption.
            common_bar
                .write32(common_offset + COMMON_DEVICE_FEATURE_SELECT, 0)
                .map_err(|_| DriverError::Hardware)?;
            let pre_feat_lo = common_bar
                .read32(common_offset + COMMON_DEVICE_FEATURE)
                .map_err(|_| DriverError::Hardware)?;
            if u64::from(pre_feat_lo) & VIRTIO_BLK_F_RO != 0 {
                return Ok(None);
            }

            // 1. Reset device and poll until device_status reads 0.
            reset_device(common_bar, common_offset)?;

            // 2. Acknowledge and claim as driver.
            common_bar
                .write8(common_offset + COMMON_DEVICE_STATUS, STATUS_ACKNOWLEDGE)
                .map_err(|_| DriverError::Hardware)?;
            common_bar
                .write8(
                    common_offset + COMMON_DEVICE_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER,
                )
                .map_err(|_| DriverError::Hardware)?;

            // 3. Read and negotiate VirtIO 1.0 features (page 0 + page 1).
            common_bar
                .write32(common_offset + COMMON_DEVICE_FEATURE_SELECT, 0)
                .map_err(|_| DriverError::Hardware)?;
            let feat_lo = common_bar
                .read32(common_offset + COMMON_DEVICE_FEATURE)
                .map_err(|_| DriverError::Hardware)?;
            common_bar
                .write32(common_offset + COMMON_DEVICE_FEATURE_SELECT, 1)
                .map_err(|_| DriverError::Hardware)?;
            let feat_hi = common_bar
                .read32(common_offset + COMMON_DEVICE_FEATURE)
                .map_err(|_| DriverError::Hardware)?;

            let (drv_lo, drv_hi) = match negotiate_features(feat_lo, feat_hi) {
                Ok(pair) => pair,
                Err(FeatureError::ReadOnly) => {
                    let _ = reset_device(common_bar, common_offset);
                    return Ok(None);
                }
                Err(_) => return Err(DriverError::Protocol),
            };

            let supports_discard = (u64::from(drv_lo) & VIRTIO_BLK_F_DISCARD) != 0;

            common_bar
                .write32(common_offset + COMMON_DRIVER_FEATURE_SELECT, 0)
                .map_err(|_| DriverError::Hardware)?;
            common_bar
                .write32(common_offset + COMMON_DRIVER_FEATURE, drv_lo)
                .map_err(|_| DriverError::Hardware)?;
            common_bar
                .write32(common_offset + COMMON_DRIVER_FEATURE_SELECT, 1)
                .map_err(|_| DriverError::Hardware)?;
            common_bar
                .write32(common_offset + COMMON_DRIVER_FEATURE, drv_hi)
                .map_err(|_| DriverError::Hardware)?;

            // 4. Set FEATURES_OK and verify the device accepted the feature set.
            let features_ok = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
            common_bar
                .write8(common_offset + COMMON_DEVICE_STATUS, features_ok)
                .map_err(|_| DriverError::Hardware)?;
            let observed_status = common_bar
                .read8(common_offset + COMMON_DEVICE_STATUS)
                .map_err(|_| DriverError::Hardware)?;
            if observed_status & STATUS_FEATURES_OK == 0 {
                return Err(DriverError::Protocol);
            }

            // Read 64-bit sector capacity consistently using config_generation.
            let sectors = read_capacity(common_bar, common_offset, device_bar, device_offset)?;
            if sectors == 0 {
                return Err(DriverError::Protocol);
            }

            // 5. Allocate 4-page (16 KiB) contiguous DMA buffer.
            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            let avail_flags = if irq.is_some() {
                0
            } else {
                VRING_AVAIL_F_NO_INTERRUPT
            };
            dma.write16(AVAIL_OFFSET, avail_flags)
                .map_err(|_| DriverError::Protocol)?;

            if irq.is_some() {
                let _ = common_bar.write16(common_offset + COMMON_MSIX_CONFIG, 0);
            }

            // 6. Configure split virtqueue 0 (size 16) with 64-bit physical addresses.
            common_bar
                .write16(common_offset + COMMON_QUEUE_SELECT, 0)
                .map_err(|_| DriverError::Hardware)?;
            if irq.is_some() {
                let _ = common_bar.write16(common_offset + COMMON_QUEUE_MSIX_VECTOR, 0);
            }
            let max_queue = common_bar
                .read16(common_offset + COMMON_QUEUE_SIZE)
                .map_err(|_| DriverError::Hardware)?;
            if max_queue < QUEUE_SIZE {
                return Err(DriverError::Protocol);
            }
            common_bar
                .write16(common_offset + COMMON_QUEUE_SIZE, QUEUE_SIZE)
                .map_err(|_| DriverError::Hardware)?;

            let dma_phys = dma.phys();
            write_mmio_u64(
                common_bar,
                common_offset + COMMON_QUEUE_DESC_LO,
                common_offset + COMMON_QUEUE_DESC_HI,
                dma_phys
                    .checked_add(DESC_OFFSET as u64)
                    .ok_or(DriverError::Protocol)?,
            )?;
            write_mmio_u64(
                common_bar,
                common_offset + COMMON_QUEUE_DRIVER_LO,
                common_offset + COMMON_QUEUE_DRIVER_HI,
                dma_phys
                    .checked_add(AVAIL_OFFSET as u64)
                    .ok_or(DriverError::Protocol)?,
            )?;
            write_mmio_u64(
                common_bar,
                common_offset + COMMON_QUEUE_DEVICE_LO,
                common_offset + COMMON_QUEUE_DEVICE_HI,
                dma_phys
                    .checked_add(USED_OFFSET as u64)
                    .ok_or(DriverError::Protocol)?,
            )?;

            let queue_notify_off = common_bar
                .read16(common_offset + COMMON_QUEUE_NOTIFY_OFF)
                .map_err(|_| DriverError::Hardware)?;
            let notify_doorbell = notify_doorbell_offset(
                notify_cap.offset,
                notify_cap.length,
                notify_cap.notify_off_multiplier,
                queue_notify_off,
                notify_bar.len(),
            )
            .map_err(|_| DriverError::Protocol)?;

            common_bar
                .write16(common_offset + COMMON_QUEUE_ENABLE, 1)
                .map_err(|_| DriverError::Hardware)?;

            // 7. Transition to DRIVER_OK (15).
            let driver_ok = features_ok | STATUS_DRIVER_OK;
            common_bar
                .write8(common_offset + COMMON_DEVICE_STATUS, driver_ok)
                .map_err(|_| DriverError::Hardware)?;
            let final_status = common_bar
                .read8(common_offset + COMMON_DEVICE_STATUS)
                .map_err(|_| DriverError::Hardware)?;
            if final_status & STATUS_DRIVER_OK == 0 || final_status & STATUS_FAILED != 0 {
                return Err(DriverError::Protocol);
            }

            Ok(Some((dma, notify_doorbell, sectors, supports_discard)))
        })();

        match init {
            Ok(Some((dma, notify_doorbell, sectors, supports_discard))) => Ok(Some(Self {
                dev,
                bars,
                irq,
                common_bar_idx,
                common_offset,
                notify_bar_idx,
                notify_doorbell,
                dma,
                sectors,
                supports_discard,
                avail_idx: 0,
                used_idx: 0,
            })),
            Ok(None) => {
                let _ = dev.release();
                Ok(None)
            }
            Err(err) => {
                if let Some(common_bar) = bars[common_bar_idx].as_ref() {
                    let _ = reset_device(common_bar, common_offset);
                }
                let _ = dev.release();
                Err(err)
            }
        }
    }

    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    pub fn read(
        &mut self,
        sector: u64,
        count: u64,
        vmo_offset: u64,
        vmo: &mut VmoMapping,
    ) -> Result<(), u64> {
        let (offset, byte_len) =
            validate_io_bounds(self.sectors, sector, count, vmo_offset, vmo.len())?;
        let chain =
            build_rw_chain(self.dma.phys(), byte_len as u32, false).map_err(|_| STATUS_IO)?;
        self.submit_request(VIRTIO_BLK_T_IN, sector, &chain)?;
        let dst = vmo.as_mut_slice().ok_or(STATUS_IO)?;
        dst[offset..offset + byte_len].copy_from_slice(
            &self.dma.as_slice()[DATA_BUFFER_OFFSET..DATA_BUFFER_OFFSET + byte_len],
        );
        Ok(())
    }

    pub fn write(
        &mut self,
        sector: u64,
        count: u64,
        vmo_offset: u64,
        vmo: &VmoMapping,
    ) -> Result<(), u64> {
        let (offset, byte_len) =
            validate_io_bounds(self.sectors, sector, count, vmo_offset, vmo.len())?;
        self.dma.as_mut_slice()[DATA_BUFFER_OFFSET..DATA_BUFFER_OFFSET + byte_len]
            .copy_from_slice(&vmo.as_slice()[offset..offset + byte_len]);
        let chain =
            build_rw_chain(self.dma.phys(), byte_len as u32, true).map_err(|_| STATUS_IO)?;
        self.submit_request(VIRTIO_BLK_T_OUT, sector, &chain)
    }

    pub fn flush(&mut self) -> Result<(), u64> {
        let chain = build_flush_chain(self.dma.phys()).map_err(|_| STATUS_IO)?;
        self.submit_request(VIRTIO_BLK_T_FLUSH, 0, &chain)
    }

    /// Issues VirtIO `VIRTIO_BLK_T_DISCARD` (`11`) when `VIRTIO_BLK_F_DISCARD` was negotiated,
    /// or cleanly returns `Ok(0)` when the controller/hypervisor does not advertise discard.
    pub fn discard(&mut self, sector: u64, count: u64) -> Result<u64, u64> {
        validate_discard_bounds(self.sectors, sector, count)?;
        if !self.supports_discard {
            return Ok(0);
        }
        let chain = build_discard_chain(self.dma.phys()).map_err(|_| STATUS_IO)?;
        let mut cur = sector;
        let mut remaining = count;
        let mut trimmed = 0u64;
        while remaining > 0 {
            let chunk = remaining.min(u64::from(u32::MAX)) as u32;
            let seg = encode_discard_segment(cur, chunk);
            self.dma.as_mut_slice()[DATA_BUFFER_OFFSET..DATA_BUFFER_OFFSET + 16]
                .copy_from_slice(&seg);
            match self.submit_request(VIRTIO_BLK_T_DISCARD, 0, &chain) {
                Ok(()) => {
                    trimmed = trimmed.saturating_add(u64::from(chunk));
                    cur = cur.saturating_add(u64::from(chunk));
                    remaining -= u64::from(chunk);
                }
                Err(STATUS_UNSUPPORTED) => {
                    self.supports_discard = false;
                    return Ok(trimmed);
                }
                Err(status) => return Err(status),
            }
        }
        Ok(trimmed)
    }

    pub fn shutdown(mut self) -> Result<(), DriverError> {
        if let Some(common_bar) = self.bars[self.common_bar_idx].as_ref() {
            let _ = reset_device(common_bar, self.common_offset);
        }
        fence(Ordering::SeqCst);
        self.bars = [None, None, None, None, None, None];
        self.dev.release().map_err(|_| DriverError::Hardware)
    }

    fn write_descriptor(&self, index: u16, desc: Descriptor) -> Result<(), u64> {
        let off = desc_offset(index).ok_or(STATUS_IO)?;
        self.dma.write64(off, desc.addr).map_err(|_| STATUS_IO)?;
        self.dma.write32(off + 8, desc.len).map_err(|_| STATUS_IO)?;
        self.dma
            .write16(off + 12, desc.flags)
            .map_err(|_| STATUS_IO)?;
        self.dma
            .write16(off + 14, desc.next)
            .map_err(|_| STATUS_IO)?;
        Ok(())
    }

    fn submit_request(
        &mut self,
        req_type: u32,
        sector: u64,
        descriptors: &[Descriptor],
    ) -> Result<(), u64> {
        self.dma
            .write32(REQ_HEADER_OFFSET, req_type)
            .map_err(|_| STATUS_IO)?;
        self.dma
            .write32(REQ_HEADER_OFFSET + 4, 0)
            .map_err(|_| STATUS_IO)?;
        self.dma
            .write64(REQ_HEADER_OFFSET + 8, sector)
            .map_err(|_| STATUS_IO)?;
        self.dma
            .write8(REQ_STATUS_OFFSET, VIRTIO_BLK_S_SENTINEL)
            .map_err(|_| STATUS_IO)?;

        for (i, &desc) in descriptors.iter().enumerate() {
            self.write_descriptor(i as u16, desc)?;
        }

        let ring_off = avail_ring_offset(self.avail_idx);
        self.dma.write16(ring_off, 0).map_err(|_| STATUS_IO)?;

        let next_idx = self.avail_idx.wrapping_add(1);
        fence(Ordering::SeqCst);
        self.dma
            .write16(AVAIL_OFFSET + 2, next_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);

        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(self.notify_doorbell, 0)
            .map_err(|_| STATUS_IO)?;

        let mut observed = self.used_idx;
        if let Some(irq) = self.irq {
            for _ in 0..128 {
                observed = self.dma.read16(USED_OFFSET + 2).map_err(|_| STATUS_IO)?;
                if observed != self.used_idx {
                    break;
                }
                core::hint::spin_loop();
            }
            if observed == self.used_idx {
                let deadline = sdk_runtime::clock().saturating_add(500);
                while observed == self.used_idx && sdk_runtime::clock() < deadline {
                    let _ = sdk_runtime::wait_set(&[irq.handle()], 2);
                    let _ = irq.ack();
                    observed = self.dma.read16(USED_OFFSET + 2).map_err(|_| STATUS_IO)?;
                }
            }
            let _ = irq.ack();
        } else {
            for _ in 0..IO_POLL_BUDGET {
                observed = self.dma.read16(USED_OFFSET + 2).map_err(|_| STATUS_IO)?;
                if observed != self.used_idx {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        if observed == self.used_idx {
            return Err(STATUS_TIMEOUT);
        }
        fence(Ordering::SeqCst);

        let used_off = used_ring_offset(self.used_idx);
        let used_id = self.dma.read32(used_off).map_err(|_| STATUS_IO)?;
        let status = self.dma.read8(REQ_STATUS_OFFSET).map_err(|_| STATUS_IO)?;

        self.avail_idx = next_idx;
        self.used_idx = observed;
        check_completion(next_idx, observed, used_id, status)
    }
}

fn valid_cap(info: &hw::PciDeviceInfo, cap: VirtioCapInfo, min_len: u32) -> bool {
    let slot = usize::from(cap.bar);
    if slot >= MAX_BARS || cap.length < min_len {
        return false;
    }
    let bar = info.bars[slot];
    if !bar.is_mmio() || bar.size == 0 {
        return false;
    }
    u64::from(cap.offset)
        .checked_add(u64::from(cap.length))
        .is_some_and(|end| end <= bar.size)
}

fn reset_device(common_bar: &MmioBar, common_offset: usize) -> Result<(), DriverError> {
    common_bar
        .write8(common_offset + COMMON_DEVICE_STATUS, STATUS_RESET)
        .map_err(|_| DriverError::Hardware)?;
    for _ in 0..RESET_POLL_BUDGET {
        let status = common_bar
            .read8(common_offset + COMMON_DEVICE_STATUS)
            .map_err(|_| DriverError::Hardware)?;
        if status == STATUS_RESET {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(DriverError::Hardware)
}

fn write_mmio_u64(
    bar: &MmioBar,
    lo_offset: usize,
    hi_offset: usize,
    value: u64,
) -> Result<(), DriverError> {
    bar.write32(lo_offset, value as u32)
        .map_err(|_| DriverError::Hardware)?;
    bar.write32(hi_offset, (value >> 32) as u32)
        .map_err(|_| DriverError::Hardware)?;
    Ok(())
}

fn read_capacity(
    common_bar: &MmioBar,
    common_offset: usize,
    device_bar: &MmioBar,
    device_offset: usize,
) -> Result<u64, DriverError> {
    for _ in 0..CONFIG_GEN_RETRIES {
        let gen1 = common_bar
            .read8(common_offset + COMMON_CONFIG_GENERATION)
            .map_err(|_| DriverError::Hardware)?;
        let lo = device_bar
            .read32(device_offset + BLK_CFG_CAPACITY_LO)
            .map_err(|_| DriverError::Hardware)?;
        let hi = device_bar
            .read32(device_offset + BLK_CFG_CAPACITY_HI)
            .map_err(|_| DriverError::Hardware)?;
        let gen2 = common_bar
            .read8(common_offset + COMMON_CONFIG_GENERATION)
            .map_err(|_| DriverError::Hardware)?;
        if gen1 == gen2 {
            return Ok(u64::from(lo) | (u64::from(hi) << 32));
        }
    }
    Err(DriverError::Protocol)
}

/// Deliberately triggers a Ring-3 `#UD` exception (vector 6) without releasing
/// device capabilities, proving kernel fault containment and automatic cleanup.
pub fn trigger_crash_ud2() -> ! {
    // SAFETY: Intentionally executes x86_64 `ud2` in Ring 3 upon an explicit
    // `CRASH_TEST` IPC request so the kernel captures `#UD` (vector 6) and
    // verifies automatic hardware-capability teardown without panicking.
    unsafe {
        core::arch::asm!("ud2", options(noreturn));
    }
}
