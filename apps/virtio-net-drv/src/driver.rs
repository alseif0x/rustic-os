// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 Ethernet driver (`virtio-net`, `0x1af4:0x1041`).
//!
//! Uses only `rustic_sdk::hw` capabilities (`PciDevice`, `MmioBar`, `DmaBuffer`)
//! under `#![forbid(unsafe_code)]`. All ring and payload DMA transfers go through
//! bounds-checked volatile `DmaBuffer` helpers so live RX rings never alias Rust slices.

use alloc::{collections::VecDeque, vec, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::runtime as rt_abi,
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, IrqHandle, MAX_BARS, MmioBar,
        PciDevice, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
        VirtioCapInfo,
    },
    runtime as sdk_runtime,
};

use crate::protocol::{
    COMMON_CFG_MIN_LEN, COMMON_CONFIG_GENERATION, COMMON_DEVICE_FEATURE,
    COMMON_DEVICE_FEATURE_SELECT, COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE,
    COMMON_DRIVER_FEATURE_SELECT, COMMON_MSIX_CONFIG, COMMON_NUM_QUEUES, COMMON_QUEUE_DESC_HI,
    COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO, COMMON_QUEUE_DRIVER_HI,
    COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE, COMMON_QUEUE_MSIX_VECTOR, COMMON_QUEUE_NOTIFY_OFF,
    COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE, DMA_PAGES, Descriptor, ETH_MTU, MAX_ETH_FRAME_BYTES,
    MAX_PCI_SCAN_INDEX, MAX_RX_FRAMES, MIN_ETH_FRAME_BYTES, NET_CFG_MAC_OFFSET, NET_CFG_MIN_LEN,
    NetInfo, QUEUE_RX, QUEUE_SIZE, QUEUE_TX, QueueLayout, RX_QUEUE_LAYOUT, RX_SLOT_BYTES,
    STATUS_ACKNOWLEDGE, STATUS_BOUNDS, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FAILED,
    STATUS_FEATURES_OK, STATUS_IO, STATUS_RESET, STATUS_TIMEOUT, TX_BUF_OFFSET, TX_QUEUE_LAYOUT,
    VIRTIO_NET_HDR_LEN, VIRTIO_NET_MODERN_DEVICE_ID, VIRTIO_VENDOR_ID, VRING_AVAIL_F_NO_INTERRUPT,
    build_rx_descriptor, build_tx_descriptor, negotiate_features, notify_doorbell_offset,
    rx_slot_offset,
};

const RESET_POLL_BUDGET: usize = 1_000_000;
const CONFIG_GEN_RETRIES: usize = 16;
const TX_FAST_SPIN_BUDGET: usize = 200_000;
const TX_SLOW_SPIN_BUDGET: usize = 20_000_000;
const TX_WAIT_TICKS: u64 = 200;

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

struct InitResult {
    dma: DmaBuffer,
    rx: QueueRuntime,
    tx: QueueRuntime,
    mac: [u8; 6],
}

pub struct VirtioNetDriver {
    dev: PciDevice,
    irq: Option<IrqHandle>,
    bars: [Option<MmioBar>; MAX_BARS],
    common_bar_idx: usize,
    common_offset: usize,
    notify_bar_idx: usize,
    dma: DmaBuffer,
    rx: QueueRuntime,
    tx: QueueRuntime,
    mac: [u8; 6],
    rx_frames: VecDeque<Vec<u8>>,
    rx_scratch: Vec<u8>,
}

impl VirtioNetDriver {
    /// Probes and initializes the first modern VirtIO 1.0 `virtio-net` device (`0x1af4:0x1041`).
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(VIRTIO_VENDOR_ID, VIRTIO_NET_MODERN_DEVICE_ID, index) {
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

        let (Some(common_cap), Some(notify_cap), Some(device_cap)) = (
            info.find_virtio_cap(VIRTIO_PCI_CAP_COMMON_CFG),
            info.find_virtio_cap(VIRTIO_PCI_CAP_NOTIFY_CFG),
            info.find_virtio_cap(VIRTIO_PCI_CAP_DEVICE_CFG),
        ) else {
            let _ = dev.release();
            return Ok(None);
        };

        if !valid_cap(&info, common_cap, COMMON_CFG_MIN_LEN)
            || !valid_cap(&info, notify_cap, 2)
            || !valid_cap(&info, device_cap, NET_CFG_MIN_LEN)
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

        let irq = dev.bind_irq(0).ok();
        let msix_vector = irq.map(|_| 0u16);

        let common_bar_idx = usize::from(common_cap.bar);
        let notify_bar_idx = usize::from(notify_cap.bar);
        let device_bar_idx = usize::from(device_cap.bar);
        let common_offset = common_cap.offset as usize;
        let device_offset = device_cap.offset as usize;

        let init = (|| -> Result<InitResult, DriverError> {
            let common_bar = bars[common_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let notify_bar = bars[notify_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let device_bar = bars[device_bar_idx].as_ref().ok_or(DriverError::Protocol)?;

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

            // 3. Negotiate VirtIO 1.0 features (VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC).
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

            // 5. Verify Queue 0 (RX) + Queue 1 (TX) exist and read 6-byte MAC from DEVICE_CFG.
            let num_queues = common_bar
                .read16(common_offset + COMMON_NUM_QUEUES)
                .map_err(|_| DriverError::Hardware)?;
            if num_queues < 2 {
                return Err(DriverError::Protocol);
            }
            let mac = read_mac(common_bar, common_offset, device_bar, device_offset)?;

            // 6. Allocate 16-page (64 KiB) contiguous DMA buffer and configure RX/TX queues.
            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            if let Some(vec) = msix_vector {
                let _ = common_bar.write16(common_offset + COMMON_MSIX_CONFIG, vec);
            }
            let mut rx = configure_queue(
                common_bar,
                common_offset,
                notify_bar,
                notify_cap,
                &dma,
                QUEUE_RX,
                RX_QUEUE_LAYOUT,
                msix_vector,
            )?;
            let tx = configure_queue(
                common_bar,
                common_offset,
                notify_bar,
                notify_cap,
                &dma,
                QUEUE_TX,
                TX_QUEUE_LAYOUT,
                msix_vector,
            )?;

            // 7. Pre-post 16 x 2048B RX descriptors before DRIVER_OK.
            for slot in 0..QUEUE_SIZE {
                let desc =
                    build_rx_descriptor(dma.phys(), slot).map_err(|_| DriverError::Protocol)?;
                write_descriptor(&dma, rx.layout, slot, desc)?;
                dma.write16(rx.layout.avail_ring_offset(slot), slot)
                    .map_err(|_| DriverError::Protocol)?;
            }
            fence(Ordering::SeqCst);
            dma.write16(rx.layout.avail_idx_offset(), QUEUE_SIZE)
                .map_err(|_| DriverError::Protocol)?;
            rx.avail_idx = QUEUE_SIZE;

            // 8. Transition to DRIVER_OK (15).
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

            // 9. Notify RX doorbell strictly after DRIVER_OK.
            fence(Ordering::SeqCst);
            notify_bar
                .write16(rx.doorbell, QUEUE_RX)
                .map_err(|_| DriverError::Hardware)?;

            Ok(InitResult { dma, rx, tx, mac })
        })();

        match init {
            Ok(res) => Ok(Some(Self {
                dev,
                irq,
                bars,
                common_bar_idx,
                common_offset,
                notify_bar_idx,
                dma: res.dma,
                rx: res.rx,
                tx: res.tx,
                mac: res.mac,
                rx_frames: VecDeque::with_capacity(MAX_RX_FRAMES),
                rx_scratch: vec![0u8; RX_SLOT_BYTES],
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

    pub fn info(&mut self) -> NetInfo {
        self.poll_rx();
        NetInfo {
            mac: self.mac,
            mtu: ETH_MTU,
        }
    }

    /// Drains all completed RX descriptors, strips the 12-byte `virtio_net_hdr`,
    /// buffers valid Ethernet II frames, and immediately re-posts consumed RX slots.
    pub fn poll_rx(&mut self) {
        while let Ok(observed) = self.dma.read16(self.rx.layout.used_idx_offset()) {
            if self.rx.used_idx == observed {
                break;
            }
            fence(Ordering::SeqCst);

            let Ok(used_id) = self
                .dma
                .read32(self.rx.layout.used_ring_offset(self.rx.used_idx))
            else {
                break;
            };
            let Ok(used_len_u32) = self
                .dma
                .read32(self.rx.layout.used_len_offset(self.rx.used_idx))
            else {
                break;
            };
            self.rx.used_idx = self.rx.used_idx.wrapping_add(1);

            let Ok(slot) = u16::try_from(used_id) else {
                continue;
            };
            let Some(slot_off) = rx_slot_offset(slot) else {
                continue;
            };

            let used_len = (used_len_u32 as usize).min(RX_SLOT_BYTES);
            let copied = dma_copy_from(&self.dma, slot_off, &mut self.rx_scratch[..used_len]);
            let _ = self.repost_rx_slot(slot);
            if copied.is_err() || used_len < VIRTIO_NET_HDR_LEN + MIN_ETH_FRAME_BYTES {
                continue;
            }

            let frame_len = (used_len - VIRTIO_NET_HDR_LEN).min(MAX_ETH_FRAME_BYTES);
            if self.rx_frames.len() >= MAX_RX_FRAMES {
                self.rx_frames.pop_front();
            }
            self.rx_frames.push_back(
                self.rx_scratch[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + frame_len].to_vec(),
            );
        }
    }

    /// Transmits one Ethernet II frame (`14..=1514` bytes) prefixed with a 12-byte
    /// zeroed `virtio_net_hdr` on Queue 1 (`TX`).
    pub fn send_frame(&mut self, frame: &[u8], wait_handle: Option<u64>) -> Result<usize, u64> {
        self.poll_rx();
        if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame.len()) {
            return Err(STATUS_BOUNDS);
        }

        let zero_hdr = [0u8; VIRTIO_NET_HDR_LEN];
        dma_copy_to(&self.dma, TX_BUF_OFFSET, &zero_hdr)?;
        dma_copy_to(&self.dma, TX_BUF_OFFSET + VIRTIO_NET_HDR_LEN, frame)?;

        let desc = build_tx_descriptor(self.dma.phys(), frame.len()).map_err(|_| STATUS_IO)?;
        write_descriptor(&self.dma, self.tx.layout, 0, desc).map_err(|_| STATUS_IO)?;
        self.dma
            .write16(self.tx.layout.avail_ring_offset(self.tx.avail_idx), 0)
            .map_err(|_| STATUS_IO)?;

        let next_idx = self.tx.avail_idx.wrapping_add(1);
        fence(Ordering::SeqCst);
        self.dma
            .write16(self.tx.layout.avail_idx_offset(), next_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);

        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(self.tx.doorbell, self.tx.queue_index)
            .map_err(|_| STATUS_IO)?;

        let mut observed = self.tx.used_idx;
        for _ in 0..TX_FAST_SPIN_BUDGET {
            observed = self
                .dma
                .read16(self.tx.layout.used_idx_offset())
                .map_err(|_| STATUS_IO)?;
            if observed != self.tx.used_idx {
                break;
            }
            core::hint::spin_loop();
        }

        if observed == self.tx.used_idx {
            if wait_handle.is_some() || self.irq.is_some() {
                let deadline = sdk_runtime::clock().saturating_add(TX_WAIT_TICKS);
                while observed == self.tx.used_idx {
                    if let Some(irq) = self.irq {
                        let _ = irq.ack();
                        observed = self
                            .dma
                            .read16(self.tx.layout.used_idx_offset())
                            .map_err(|_| STATUS_IO)?;
                        if observed != self.tx.used_idx {
                            break;
                        }
                    }
                    let now = sdk_runtime::clock();
                    if now >= deadline || !yield_one_tick(wait_handle, self.irq, now) {
                        break;
                    }
                    observed = self
                        .dma
                        .read16(self.tx.layout.used_idx_offset())
                        .map_err(|_| STATUS_IO)?;
                }
            } else {
                for _ in 0..TX_SLOW_SPIN_BUDGET {
                    observed = self
                        .dma
                        .read16(self.tx.layout.used_idx_offset())
                        .map_err(|_| STATUS_IO)?;
                    if observed != self.tx.used_idx {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
        }

        if observed == self.tx.used_idx {
            return Err(STATUS_TIMEOUT);
        }
        fence(Ordering::SeqCst);

        let used_id = self
            .dma
            .read32(self.tx.layout.used_ring_offset(self.tx.used_idx))
            .map_err(|_| STATUS_IO)?;
        self.tx.avail_idx = next_idx;
        self.tx.used_idx = observed;
        if observed != next_idx || used_id != 0 {
            return Err(STATUS_IO);
        }
        Ok(frame.len())
    }

    /// Receives one Ethernet II frame into `out`, waiting up to `timeout_ticks`.
    /// Returns `Ok(0)` when no frame arrives before timeout.
    pub fn recv_frame(
        &mut self,
        out: &mut [u8],
        timeout_ticks: u64,
        wait_handle: Option<u64>,
    ) -> Result<usize, u64> {
        self.poll_rx();
        if out.is_empty() {
            return Err(STATUS_BOUNDS);
        }

        if self.rx_frames.is_empty() && timeout_ticks > 0 {
            let deadline = sdk_runtime::clock().saturating_add(timeout_ticks);
            loop {
                if let Some(irq) = self.irq {
                    let _ = irq.ack();
                }
                self.poll_rx();
                if !self.rx_frames.is_empty() {
                    break;
                }
                let now = sdk_runtime::clock();
                if now >= deadline {
                    return Ok(0);
                }
                if !yield_one_tick(wait_handle, self.irq, now) {
                    return Ok(0);
                }
            }
        }

        let Some(front) = self.rx_frames.front() else {
            return Ok(0);
        };
        if front.len() > out.len() {
            return Err(STATUS_BOUNDS);
        }
        let Some(frame) = self.rx_frames.pop_front() else {
            return Ok(0);
        };
        out[..frame.len()].copy_from_slice(&frame);
        Ok(frame.len())
    }

    /// Resets the VirtIO Net device, unmaps BARs, and releases the PCIe device claim.
    pub fn shutdown(mut self) -> Result<(), DriverError> {
        if let Some(common_bar) = self.bars[self.common_bar_idx].as_ref() {
            let _ = reset_device(common_bar, self.common_offset);
        }
        fence(Ordering::SeqCst);
        self.bars = [None, None, None, None, None, None];
        self.dev.release().map_err(|_| DriverError::Hardware)
    }

    fn repost_rx_slot(&mut self, slot: u16) -> Result<(), u64> {
        let desc = build_rx_descriptor(self.dma.phys(), slot).map_err(|_| STATUS_IO)?;
        write_descriptor(&self.dma, self.rx.layout, slot, desc).map_err(|_| STATUS_IO)?;
        self.dma
            .write16(self.rx.layout.avail_ring_offset(self.rx.avail_idx), slot)
            .map_err(|_| STATUS_IO)?;
        let next_idx = self.rx.avail_idx.wrapping_add(1);
        fence(Ordering::SeqCst);
        self.dma
            .write16(self.rx.layout.avail_idx_offset(), next_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);
        self.rx.avail_idx = next_idx;
        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(self.rx.doorbell, self.rx.queue_index)
            .map_err(|_| STATUS_IO)?;
        Ok(())
    }
}

fn yield_one_tick(wait_handle: Option<u64>, irq: Option<IrqHandle>, before_tick: u64) -> bool {
    let mut handles = [0u64; 2];
    let mut count = 0usize;
    if let Some(token) = wait_handle {
        handles[count] = token;
        count += 1;
    }
    if let Some(irq_handle) = irq {
        handles[count] = irq_handle.handle();
        count += 1;
    }
    if count > 0 {
        match sdk_runtime::wait_set(&handles[..count], 1) {
            Ok(()) => {
                if let Some(irq_handle) = irq {
                    let _ = irq_handle.ack();
                }
                if sdk_runtime::clock() == before_tick && irq.is_none() {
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

#[allow(clippy::too_many_arguments)]
fn configure_queue(
    common_bar: &MmioBar,
    common_offset: usize,
    notify_bar: &MmioBar,
    notify_cap: VirtioCapInfo,
    dma: &DmaBuffer,
    queue_index: u16,
    layout: QueueLayout,
    msix_vector: Option<u16>,
) -> Result<QueueRuntime, DriverError> {
    let avail_flags = if msix_vector.is_some() {
        0
    } else {
        VRING_AVAIL_F_NO_INTERRUPT
    };
    dma.write16(layout.avail_flags_offset(), avail_flags)
        .map_err(|_| DriverError::Protocol)?;

    common_bar
        .write16(common_offset + COMMON_QUEUE_SELECT, queue_index)
        .map_err(|_| DriverError::Hardware)?;
    if let Some(vec) = msix_vector {
        let _ = common_bar.write16(common_offset + COMMON_QUEUE_MSIX_VECTOR, vec);
    }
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

fn read_mac(
    common_bar: &MmioBar,
    common_offset: usize,
    device_bar: &MmioBar,
    device_offset: usize,
) -> Result<[u8; 6], DriverError> {
    for _ in 0..CONFIG_GEN_RETRIES {
        let gen1 = common_bar
            .read8(common_offset + COMMON_CONFIG_GENERATION)
            .map_err(|_| DriverError::Hardware)?;
        let mut mac = [0u8; 6];
        for (i, byte) in mac.iter_mut().enumerate() {
            *byte = device_bar
                .read8(device_offset + NET_CFG_MAC_OFFSET + i)
                .map_err(|_| DriverError::Hardware)?;
        }
        let gen2 = common_bar
            .read8(common_offset + COMMON_CONFIG_GENERATION)
            .map_err(|_| DriverError::Hardware)?;
        if gen1 == gen2 {
            return Ok(mac);
        }
    }
    Err(DriverError::Protocol)
}
