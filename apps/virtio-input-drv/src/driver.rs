// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0+ input driver (`virtio-input`, `0x1af4:0x1052`)
//! and 64-byte IPC service event loop.
//!
//! Claims up to `MAX_DEVICES` (4) VirtIO input PCIe devices via `rustic_sdk::hw`
//! under `#![forbid(unsafe_code)]`, pre-populates `eventq` RX descriptors in a
//! single 4096-byte DMA page per device, drains hardware completions into a
//! bounded event ring buffer, and immediately re-posts consumed RX descriptors.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::ipc as ipc_abi,
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, IrqHandle, MAX_BARS, MmioBar,
        PciDevice, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
        VirtioCapInfo,
    },
    ipc::{Endpoint, Message},
    runtime as sdk_runtime,
};

use crate::protocol::{
    COMMON_CFG_MIN_LEN, COMMON_DEVICE_FEATURE, COMMON_DEVICE_FEATURE_SELECT, COMMON_DEVICE_STATUS,
    COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT, COMMON_MSIX_CONFIG, COMMON_NUM_QUEUES,
    COMMON_QUEUE_DESC_HI, COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO,
    COMMON_QUEUE_DRIVER_HI, COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE, COMMON_QUEUE_MSIX_VECTOR,
    COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE, DMA_PAGES, Descriptor, EV_ABS,
    EV_KEY, EV_REL, EVENT_SIZE, INPUT_CFG_DATA, INPUT_CFG_MIN_LEN, INPUT_CFG_SELECT,
    INPUT_CFG_SIZE, INPUT_CFG_SUBSEL, MAX_DEVICES, MAX_EVENT_QUEUE, MAX_PCI_SCAN_INDEX,
    MAX_POLL_EVENTS, QUEUE_EVENT, QueueLayout, Reply, Request, STATUS_ACKNOWLEDGE, STATUS_DRIVER,
    STATUS_DRIVER_OK, STATUS_FAILED, STATUS_FEATURES_OK, STATUS_INVALID, STATUS_RESET,
    VIRTIO_INPUT_CFG_EV_BITS, VIRTIO_INPUT_CFG_UNSET, VIRTIO_INPUT_DEVICE_ID, VIRTIO_VENDOR_ID,
    VRING_AVAIL_F_NO_INTERRUPT, VirtioInputEvent, build_event_descriptor, event_slot_offset,
    negotiate_features, notify_doorbell_offset, select_queue_size,
};

const RESET_POLL_BUDGET: usize = 1_000_000;
const IDLE_WAIT_TICKS: u64 = 10;
const MAX_DRAIN_PER_DEVICE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

#[derive(Clone, Copy, Debug)]
struct QueueRuntime {
    layout: QueueLayout,
    doorbell: usize,
    avail_idx: u16,
    used_idx: u16,
}

#[derive(Clone, Copy, Debug, Default)]
struct DeviceKind {
    is_keyboard: bool,
    is_pointer: bool,
}

struct InputDevice {
    dev: PciDevice,
    bars: [Option<MmioBar>; MAX_BARS],
    irq: Option<IrqHandle>,
    common_bar_idx: usize,
    common_offset: usize,
    notify_bar_idx: usize,
    dma: DmaBuffer,
    eventq: QueueRuntime,
    kind: DeviceKind,
}

impl InputDevice {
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

        let device_cap = info
            .find_virtio_cap(VIRTIO_PCI_CAP_DEVICE_CFG)
            .filter(|&cap| valid_cap(&info, cap, INPUT_CFG_MIN_LEN));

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
        let device_cfg_loc = if let Some(dcap) = device_cap {
            let slot = usize::from(dcap.bar);
            if bars[slot].is_none()
                && let Ok(bar) = dev.map_bar(dcap.bar)
            {
                bars[slot] = Some(bar);
            }
            if bars[slot].is_some() {
                Some((slot, dcap.offset as usize))
            } else {
                None
            }
        } else {
            None
        };

        let common_bar_idx = usize::from(common_cap.bar);
        let notify_bar_idx = usize::from(notify_cap.bar);
        let common_offset = common_cap.offset as usize;

        let init = (|| -> Result<(DmaBuffer, QueueRuntime, DeviceKind), DriverError> {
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

            // 3. Negotiate VirtIO 1.0 modern feature bit (VIRTIO_F_VERSION_1).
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

            // 4. Set FEATURES_OK and verify device accepted features.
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

            // 5. Verify Queue 0 (`eventq`) exists and optionally classify device via DEVICE_CFG.
            let num_queues = common_bar
                .read16(common_offset + COMMON_NUM_QUEUES)
                .map_err(|_| DriverError::Hardware)?;
            if num_queues < 1 {
                return Err(DriverError::Protocol);
            }

            let kind = if let Some((dev_bar_idx, dev_offset)) = device_cfg_loc
                && let Some(device_bar) = bars[dev_bar_idx].as_ref()
            {
                classify_device(device_bar, dev_offset)
            } else {
                DeviceKind::default()
            };

            // 6. Allocate 1 DMA page (4096 B) and configure `eventq` (Queue 0).
            if irq.is_some() {
                let _ = common_bar.write16(common_offset + COMMON_MSIX_CONFIG, 0);
            }
            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            let mut eventq = configure_eventq(
                common_bar,
                common_offset,
                notify_bar,
                notify_cap,
                &dma,
                irq.is_some(),
            )?;

            // 7. Pre-populate all RX descriptors (`VRING_DESC_F_WRITE`) into `avail`.
            let qsize = eventq.layout.size;
            for slot in 0..qsize {
                let desc = build_event_descriptor(dma.phys(), slot, qsize)
                    .map_err(|_| DriverError::Protocol)?;
                write_descriptor(&dma, eventq.layout, slot, desc)?;
                dma.write16(eventq.layout.avail_ring_offset(slot), slot)
                    .map_err(|_| DriverError::Protocol)?;
            }
            fence(Ordering::SeqCst);
            dma.write16(eventq.layout.avail_idx_offset(), qsize)
                .map_err(|_| DriverError::Protocol)?;
            eventq.avail_idx = qsize;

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

            // 9. Notify `eventq` doorbell strictly after DRIVER_OK.
            fence(Ordering::SeqCst);
            notify_bar
                .write16(eventq.doorbell, QUEUE_EVENT)
                .map_err(|_| DriverError::Hardware)?;

            Ok((dma, eventq, kind))
        })();

        match init {
            Ok((dma, eventq, kind)) => Ok(Some(Self {
                dev,
                bars,
                irq,
                common_bar_idx,
                common_offset,
                notify_bar_idx,
                dma,
                eventq,
                kind,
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

    /// Drains completed `eventq` descriptors into `out_queue` and immediately re-posts them.
    fn poll(&mut self, out_queue: &mut VecDeque<VirtioInputEvent>) {
        let layout = self.eventq.layout;
        let mut reposted = 0usize;

        for _ in 0..MAX_DRAIN_PER_DEVICE {
            let Ok(observed) = self.dma.read16(layout.used_idx_offset()) else {
                break;
            };
            if self.eventq.used_idx == observed {
                break;
            }
            fence(Ordering::SeqCst);

            let Ok(used_id) = self
                .dma
                .read32(layout.used_ring_offset(self.eventq.used_idx))
            else {
                break;
            };
            let Ok(used_len) = self
                .dma
                .read32(layout.used_len_offset(self.eventq.used_idx))
            else {
                break;
            };
            self.eventq.used_idx = self.eventq.used_idx.wrapping_add(1);

            let Ok(slot) = u16::try_from(used_id) else {
                continue;
            };
            let Some(slot_off) = event_slot_offset(slot, layout.size) else {
                continue;
            };

            if used_len >= EVENT_SIZE as u32
                && let Ok(raw) = self.dma.read64(slot_off)
            {
                if out_queue.len() >= MAX_EVENT_QUEUE {
                    let _ = out_queue.pop_front();
                }
                out_queue.push_back(VirtioInputEvent::unpack_u64(raw));
            }

            if let Ok(desc) = build_event_descriptor(self.dma.phys(), slot, layout.size)
                && write_descriptor(&self.dma, layout, slot, desc).is_ok()
                && self
                    .dma
                    .write16(layout.avail_ring_offset(self.eventq.avail_idx), slot)
                    .is_ok()
            {
                self.eventq.avail_idx = self.eventq.avail_idx.wrapping_add(1);
                reposted += 1;
            }
        }

        if reposted > 0 {
            fence(Ordering::SeqCst);
            let _ = self
                .dma
                .write16(layout.avail_idx_offset(), self.eventq.avail_idx);
            fence(Ordering::SeqCst);
            if let Some(notify_bar) = self.bars[self.notify_bar_idx].as_ref() {
                let _ = notify_bar.write16(self.eventq.doorbell, QUEUE_EVENT);
            }
        }
    }

    fn shutdown(mut self) {
        if let Some(common_bar) = self.bars[self.common_bar_idx].as_ref() {
            let _ = reset_device(common_bar, self.common_offset);
        }
        fence(Ordering::SeqCst);
        self.bars = [None, None, None, None, None, None];
        let _ = self.dev.release();
    }
}

/// Owns up to `MAX_DEVICES` claimed VirtIO 1.0 input devices and a shared event ring buffer.
pub struct VirtioInputDriver {
    devices: Vec<InputDevice>,
    queue: VecDeque<VirtioInputEvent>,
}

impl VirtioInputDriver {
    /// Probes and claims up to `MAX_DEVICES` modern VirtIO 1.0 input devices (`0x1af4:0x1052`).
    pub fn open() -> Result<Self, DriverError> {
        let mut devices = Vec::with_capacity(MAX_DEVICES);
        for index in 0..MAX_PCI_SCAN_INDEX {
            if devices.len() >= MAX_DEVICES {
                break;
            }
            let dev = match PciDevice::find(VIRTIO_VENDOR_ID, VIRTIO_INPUT_DEVICE_ID, index) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            if let Ok(Some(input_dev)) = InputDevice::probe_and_init(dev) {
                devices.push(input_dev);
            }
        }
        if devices.is_empty() {
            return Err(DriverError::NotFound);
        }
        Ok(Self {
            devices,
            queue: VecDeque::with_capacity(MAX_EVENT_QUEUE),
        })
    }

    pub fn device_count(&self) -> u64 {
        self.devices.len() as u64
    }

    pub fn keyboard_count(&self) -> u64 {
        self.devices.iter().filter(|d| d.kind.is_keyboard).count() as u64
    }

    pub fn pointer_count(&self) -> u64 {
        self.devices.iter().filter(|d| d.kind.is_pointer).count() as u64
    }

    pub fn poll_all(&mut self) {
        for dev in &mut self.devices {
            if let Some(irq) = dev.irq {
                let _ = irq.ack();
            }
            dev.poll(&mut self.queue);
        }
    }

    pub fn collect_wait_handles(&self, ipc_token: u64, out: &mut [u64]) -> usize {
        if out.is_empty() {
            return 0;
        }
        out[0] = ipc_token;
        let mut count = 1usize;
        for dev in &self.devices {
            if count >= out.len() {
                break;
            }
            if let Some(irq) = dev.irq {
                out[count] = irq.handle();
                count += 1;
            }
        }
        count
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
        for dev in self.devices.drain(..) {
            dev.shutdown();
        }
    }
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

/// Ring-3 entry point for `virtio-input-drv`.
///
/// Bootstrap arguments:
/// - `client_channel`: IPC endpoint handle connected to supervisor / `compositor`
/// - `client_pid`: expected peer PID (`0` allows supervisor `OP_INFO` probe then `MOVE_ENDPOINT`)
pub fn run(client_channel: u64, client_pid: u64, _reserved: u64) -> u64 {
    if client_channel == 0 {
        return 1;
    }
    let endpoint = Endpoint::from_bootstrap(client_channel);

    let Ok(mut driver) = VirtioInputDriver::open() else {
        let _ = endpoint.close();
        return 1;
    };

    let wait_token = endpoint.token();
    let mut wait_handles = [0u64; 1 + MAX_DEVICES];
    let wait_count = driver.collect_wait_handles(wait_token, &mut wait_handles);

    loop {
        driver.poll_all();

        let msg = match endpoint.receive() {
            Ok(message) => message,
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                if sdk_runtime::wait_set(&wait_handles[..wait_count], IDLE_WAIT_TICKS).is_ok() {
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
                let reply = Reply::info(
                    driver.device_count(),
                    driver.keyboard_count(),
                    driver.pointer_count(),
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

fn classify_device(device_bar: &MmioBar, device_offset: usize) -> DeviceKind {
    let query_size = |ev_type: u8| -> u8 {
        if device_bar
            .write8(device_offset + INPUT_CFG_SELECT, VIRTIO_INPUT_CFG_EV_BITS)
            .is_err()
            || device_bar
                .write8(device_offset + INPUT_CFG_SUBSEL, ev_type)
                .is_err()
        {
            return 0;
        }
        fence(Ordering::SeqCst);
        device_bar
            .read8(device_offset + INPUT_CFG_SIZE)
            .unwrap_or(0)
    };

    let has_abs = query_size(EV_ABS) > 0;
    let has_rel = query_size(EV_REL) > 0;
    let key_size = query_size(EV_KEY);
    let mut has_keyboard_keys = false;
    if key_size > 0 {
        let check_bytes = usize::from(key_size).min(8);
        for i in 0..check_bytes {
            if device_bar
                .read8(device_offset + INPUT_CFG_DATA + i)
                .unwrap_or(0)
                != 0
            {
                has_keyboard_keys = true;
                break;
            }
        }
    }

    let _ = device_bar.write8(device_offset + INPUT_CFG_SELECT, VIRTIO_INPUT_CFG_UNSET);
    let _ = device_bar.write8(device_offset + INPUT_CFG_SUBSEL, 0);

    let is_pointer = has_abs || has_rel;
    let is_keyboard = has_keyboard_keys || (key_size > 0 && !is_pointer);
    DeviceKind {
        is_keyboard,
        is_pointer,
    }
}

fn configure_eventq(
    common_bar: &MmioBar,
    common_offset: usize,
    notify_bar: &MmioBar,
    notify_cap: VirtioCapInfo,
    dma: &DmaBuffer,
    use_msix: bool,
) -> Result<QueueRuntime, DriverError> {
    common_bar
        .write16(common_offset + COMMON_QUEUE_SELECT, QUEUE_EVENT)
        .map_err(|_| DriverError::Hardware)?;
    let max_queue = common_bar
        .read16(common_offset + COMMON_QUEUE_SIZE)
        .map_err(|_| DriverError::Hardware)?;
    let qsize = select_queue_size(max_queue).ok_or(DriverError::Protocol)?;
    let layout = QueueLayout::for_size(qsize).ok_or(DriverError::Protocol)?;

    let avail_flags = if use_msix {
        0
    } else {
        VRING_AVAIL_F_NO_INTERRUPT
    };
    dma.write16(layout.avail_flags_offset(), avail_flags)
        .map_err(|_| DriverError::Protocol)?;

    if use_msix {
        let _ = common_bar.write16(common_offset + COMMON_QUEUE_MSIX_VECTOR, 0);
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
