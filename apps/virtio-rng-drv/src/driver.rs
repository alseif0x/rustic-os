// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 entropy driver (`virtio-rng`, `0x1af4:0x1044`).
//!
//! Uses only `rustic_sdk::hw` capabilities (`PciDevice`, `MmioBar`, `DmaBuffer`)
//! under `#![forbid(unsafe_code)]`. All entropy bytes come strictly from the
//! hardware VirtIO RNG device via DMA — never from clock ticks or PRNG fallback.

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::runtime as rt_abi,
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MAX_BARS, MmioBar, PciDevice,
        VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG, VirtioCapInfo,
    },
    runtime as sdk_runtime,
};

use crate::protocol::{
    COMMON_CFG_MIN_LEN, COMMON_DEVICE_FEATURE, COMMON_DEVICE_FEATURE_SELECT, COMMON_DEVICE_STATUS,
    COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT, COMMON_NUM_QUEUES, COMMON_QUEUE_DESC_HI,
    COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO, COMMON_QUEUE_DRIVER_HI,
    COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE, COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT,
    COMMON_QUEUE_SIZE, DMA_PAGES, Descriptor, ENTROPY_BUF_OFFSET, MAX_ENTROPY_BYTES,
    MAX_PCI_SCAN_INDEX, QUEUE_REQUEST, QueueLayout, REQUEST_QUEUE_LAYOUT, RngInfo,
    STATUS_ACKNOWLEDGE, STATUS_BOUNDS, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FAILED,
    STATUS_FEATURES_OK, STATUS_IO, STATUS_RESET, STATUS_TIMEOUT, VIRTIO_RNG_MODERN_DEVICE_ID,
    VIRTIO_VENDOR_ID, VRING_AVAIL_F_NO_INTERRUPT, build_entropy_descriptor, negotiate_features,
    notify_doorbell_offset,
};

const RESET_POLL_BUDGET: usize = 1_000_000;
const FAST_SPIN_BUDGET: usize = 200_000;
const SLOW_SPIN_BUDGET: usize = 20_000_000;
const IO_WAIT_TICKS: u64 = 200;
const MAX_FILL_SUBMISSIONS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

#[derive(Clone, Copy, Debug)]
struct QueueRuntime {
    layout: QueueLayout,
    queue_index: u16,
    doorbell: usize,
    avail_idx: u16,
    used_idx: u16,
}

pub struct VirtioRngDriver {
    dev: PciDevice,
    bars: [Option<MmioBar>; MAX_BARS],
    common_bar_idx: usize,
    common_offset: usize,
    notify_bar_idx: usize,
    dma: DmaBuffer,
    requestq: QueueRuntime,
    total_bytes_served: u64,
}

impl VirtioRngDriver {
    /// Probes and initializes the first modern VirtIO 1.0 `virtio-rng` device (`0x1af4:0x1044`).
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(VIRTIO_VENDOR_ID, VIRTIO_RNG_MODERN_DEVICE_ID, index) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            match Self::probe_and_init(dev) {
                Ok(Some(driver)) => return Ok(driver),
                Ok(None) | Err(_) => continue,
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

        let (Some(common_cap), Some(notify_cap)) = (
            info.find_virtio_cap(VIRTIO_PCI_CAP_COMMON_CFG),
            info.find_virtio_cap(VIRTIO_PCI_CAP_NOTIFY_CFG),
        ) else {
            let _ = dev.release();
            return Ok(None);
        };

        if !valid_cap(&info, common_cap, COMMON_CFG_MIN_LEN) || !valid_cap(&info, notify_cap, 2) {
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

        const NONE_BAR: Option<MmioBar> = None;
        let mut bars = [NONE_BAR; MAX_BARS];
        for bar_idx in [common_cap.bar, notify_cap.bar] {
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
        let common_offset = common_cap.offset as usize;

        let init = (|| -> Result<(DmaBuffer, QueueRuntime), DriverError> {
            let common_bar = bars[common_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let notify_bar = bars[notify_bar_idx].as_ref().ok_or(DriverError::Protocol)?;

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

            // 3. Read and negotiate VirtIO 1.0 features (VIRTIO_F_VERSION_1).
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

            let (drv_lo, drv_hi) =
                negotiate_features(feat_lo, feat_hi).map_err(|_| DriverError::Protocol)?;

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

            // 5. Verify Queue 0 exists and allocate 4-page contiguous DMA buffer.
            let num_queues = common_bar
                .read16(common_offset + COMMON_NUM_QUEUES)
                .map_err(|_| DriverError::Hardware)?;
            if num_queues < 1 {
                return Err(DriverError::Protocol);
            }

            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            let requestq = configure_queue(
                common_bar,
                common_offset,
                notify_bar,
                notify_cap,
                &dma,
                QUEUE_REQUEST,
                REQUEST_QUEUE_LAYOUT,
            )?;

            // 6. Transition to DRIVER_OK (15).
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

            Ok((dma, requestq))
        })();

        match init {
            Ok((dma, requestq)) => Ok(Some(Self {
                dev,
                bars,
                common_bar_idx,
                common_offset,
                notify_bar_idx,
                dma,
                requestq,
                total_bytes_served: 0,
            })),
            Err(err) => {
                if let Some(common_bar) = bars[common_bar_idx].as_ref() {
                    let _ = reset_device(common_bar, common_offset);
                }
                let _ = dev.release();
                Err(err)
            }
        }
    }

    pub const fn info(&self) -> RngInfo {
        RngInfo {
            max_bytes_per_call: MAX_ENTROPY_BYTES as u64,
            total_bytes_served: self.total_bytes_served,
        }
    }

    /// Fills `out` (`1..=4096` bytes) strictly from VirtIO RNG DMA completions.
    pub fn fill(&mut self, out: &mut [u8], wait_handle: Option<u64>) -> Result<usize, u64> {
        if out.is_empty() || out.len() > MAX_ENTROPY_BYTES {
            return Err(STATUS_BOUNDS);
        }

        let mut filled = 0usize;
        for _ in 0..MAX_FILL_SUBMISSIONS {
            if filled == out.len() {
                break;
            }
            let remaining = out.len() - filled;
            let got = self.fetch_once(&mut out[filled..filled + remaining], wait_handle)?;
            if got == 0 {
                return Err(STATUS_IO);
            }
            filled += got;
            self.total_bytes_served = self.total_bytes_served.saturating_add(got as u64);
        }

        if filled != out.len() {
            return Err(STATUS_IO);
        }
        Ok(filled)
    }

    fn fetch_once(&mut self, dst: &mut [u8], wait_handle: Option<u64>) -> Result<usize, u64> {
        let desc = build_entropy_descriptor(self.dma.phys(), dst.len()).map_err(|_| STATUS_IO)?;
        write_descriptor(&self.dma, self.requestq.layout, 0, desc).map_err(|_| STATUS_IO)?;
        self.dma
            .write16(
                self.requestq
                    .layout
                    .avail_ring_offset(self.requestq.avail_idx),
                0,
            )
            .map_err(|_| STATUS_IO)?;

        let next_idx = self.requestq.avail_idx.wrapping_add(1);
        fence(Ordering::SeqCst);
        self.dma
            .write16(self.requestq.layout.avail_idx_offset(), next_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);

        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(self.requestq.doorbell, self.requestq.queue_index)
            .map_err(|_| STATUS_IO)?;

        let mut observed = self.requestq.used_idx;
        for _ in 0..FAST_SPIN_BUDGET {
            observed = self
                .dma
                .read16(self.requestq.layout.used_idx_offset())
                .map_err(|_| STATUS_IO)?;
            if observed != self.requestq.used_idx {
                break;
            }
            core::hint::spin_loop();
        }

        if observed == self.requestq.used_idx {
            if wait_handle.is_some() {
                let deadline = sdk_runtime::clock().saturating_add(IO_WAIT_TICKS);
                while observed == self.requestq.used_idx {
                    let now = sdk_runtime::clock();
                    if now >= deadline || !yield_one_tick(wait_handle, now) {
                        break;
                    }
                    observed = self
                        .dma
                        .read16(self.requestq.layout.used_idx_offset())
                        .map_err(|_| STATUS_IO)?;
                }
            } else {
                for _ in 0..SLOW_SPIN_BUDGET {
                    observed = self
                        .dma
                        .read16(self.requestq.layout.used_idx_offset())
                        .map_err(|_| STATUS_IO)?;
                    if observed != self.requestq.used_idx {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
        }

        if observed == self.requestq.used_idx {
            return Err(STATUS_TIMEOUT);
        }
        fence(Ordering::SeqCst);

        let used_id = self
            .dma
            .read32(
                self.requestq
                    .layout
                    .used_ring_offset(self.requestq.used_idx),
            )
            .map_err(|_| STATUS_IO)?;
        let used_len = self
            .dma
            .read32(self.requestq.layout.used_len_offset(self.requestq.used_idx))
            .map_err(|_| STATUS_IO)?;

        self.requestq.avail_idx = next_idx;
        self.requestq.used_idx = observed;
        if observed != next_idx || used_id != 0 {
            return Err(STATUS_IO);
        }

        let count = (used_len as usize).min(dst.len());
        if count == 0 {
            return Err(STATUS_IO);
        }
        dma_copy_from(&self.dma, ENTROPY_BUF_OFFSET, &mut dst[..count])?;
        dma_zero(&self.dma, ENTROPY_BUF_OFFSET, count)?;
        Ok(count)
    }

    /// Resets the VirtIO RNG device, unmaps BARs, and releases the PCIe device claim.
    pub fn shutdown(mut self) -> Result<(), DriverError> {
        if let Some(common_bar) = self.bars[self.common_bar_idx].as_ref() {
            let _ = reset_device(common_bar, self.common_offset);
        }
        fence(Ordering::SeqCst);
        self.bars = [None, None, None, None, None, None];
        self.dev.release().map_err(|_| DriverError::Hardware)
    }
}

fn yield_one_tick(wait_handle: Option<u64>, before_tick: u64) -> bool {
    if let Some(token) = wait_handle {
        match sdk_runtime::wait_set(&[token], 1) {
            Ok(()) => {
                if sdk_runtime::clock() == before_tick {
                    core::hint::spin_loop();
                }
                true
            }
            Err(rt_abi::Error::Closed) => false,
            Err(_) => {
                core::hint::spin_loop();
                true
            }
        }
    } else {
        core::hint::spin_loop();
        true
    }
}

fn configure_queue(
    common_bar: &MmioBar,
    common_offset: usize,
    notify_bar: &MmioBar,
    notify_cap: VirtioCapInfo,
    dma: &DmaBuffer,
    queue_index: u16,
    layout: QueueLayout,
) -> Result<QueueRuntime, DriverError> {
    dma.write16(layout.avail_flags_offset(), VRING_AVAIL_F_NO_INTERRUPT)
        .map_err(|_| DriverError::Protocol)?;

    common_bar
        .write16(common_offset + COMMON_QUEUE_SELECT, queue_index)
        .map_err(|_| DriverError::Hardware)?;
    let max_queue = common_bar
        .read16(common_offset + COMMON_QUEUE_SIZE)
        .map_err(|_| DriverError::Hardware)?;
    if max_queue < layout.size {
        return Err(DriverError::Protocol);
    }
    common_bar
        .write16(common_offset + COMMON_QUEUE_SIZE, layout.size)
        .map_err(|_| DriverError::Hardware)?;

    let dma_phys = dma.phys();
    write_mmio_u64(
        common_bar,
        common_offset + COMMON_QUEUE_DESC_LO,
        common_offset + COMMON_QUEUE_DESC_HI,
        dma_phys
            .checked_add(layout.desc_offset as u64)
            .ok_or(DriverError::Protocol)?,
    )?;
    write_mmio_u64(
        common_bar,
        common_offset + COMMON_QUEUE_DRIVER_LO,
        common_offset + COMMON_QUEUE_DRIVER_HI,
        dma_phys
            .checked_add(layout.avail_offset as u64)
            .ok_or(DriverError::Protocol)?,
    )?;
    write_mmio_u64(
        common_bar,
        common_offset + COMMON_QUEUE_DEVICE_LO,
        common_offset + COMMON_QUEUE_DEVICE_HI,
        dma_phys
            .checked_add(layout.used_offset as u64)
            .ok_or(DriverError::Protocol)?,
    )?;

    let queue_notify_off = common_bar
        .read16(common_offset + COMMON_QUEUE_NOTIFY_OFF)
        .map_err(|_| DriverError::Hardware)?;
    let doorbell = notify_doorbell_offset(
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

    Ok(QueueRuntime {
        layout,
        queue_index,
        doorbell,
        avail_idx: 0,
        used_idx: 0,
    })
}

fn write_descriptor(
    dma: &DmaBuffer,
    layout: QueueLayout,
    index: u16,
    desc: Descriptor,
) -> Result<(), DriverError> {
    let off = layout.desc_offset(index).ok_or(DriverError::Protocol)?;
    dma.write64(off, desc.addr)
        .map_err(|_| DriverError::Protocol)?;
    dma.write32(off + 8, desc.len)
        .map_err(|_| DriverError::Protocol)?;
    dma.write16(off + 12, desc.flags)
        .map_err(|_| DriverError::Protocol)?;
    dma.write16(off + 14, desc.next)
        .map_err(|_| DriverError::Protocol)?;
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

fn dma_zero(dma: &DmaBuffer, mut offset: usize, mut len: usize) -> Result<(), u64> {
    while len > 0 && !offset.is_multiple_of(8) {
        dma.write8(offset, 0).map_err(|_| STATUS_IO)?;
        offset += 1;
        len -= 1;
    }
    while len >= 8 {
        dma.write64(offset, 0).map_err(|_| STATUS_IO)?;
        offset += 8;
        len -= 8;
    }
    while len > 0 {
        dma.write8(offset, 0).map_err(|_| STATUS_IO)?;
        offset += 1;
        len -= 1;
    }
    Ok(())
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
