// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 stream driver (`virtio-vsock` 0x1af4:0x1053
//! with automatic fallback to `virtio-serial` 0x1af4:0x1043).
//!
//! Uses only `rustic_sdk::hw` capabilities (`PciDevice`, `MmioBar`, `DmaBuffer`)
//! with `#![forbid(unsafe_code)]` inherited from the crate root. All ring and
//! payload DMA accesses go through bounds-checked volatile `DmaBuffer` helpers
//! so live RX rings never alias regular Rust slices.

use alloc::{collections::VecDeque, vec, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::runtime as rt_abi,
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MAX_BARS, MmioBar, PciDevice,
        VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
        VirtioCapInfo,
    },
    runtime as sdk_runtime,
};

use crate::protocol::{
    COMMON_CFG_MIN_LEN, COMMON_CONFIG_GENERATION, COMMON_DEVICE_FEATURE,
    COMMON_DEVICE_FEATURE_SELECT, COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE,
    COMMON_DRIVER_FEATURE_SELECT, COMMON_NUM_QUEUES, COMMON_QUEUE_DESC_HI, COMMON_QUEUE_DESC_LO,
    COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO, COMMON_QUEUE_DRIVER_HI, COMMON_QUEUE_DRIVER_LO,
    COMMON_QUEUE_ENABLE, COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
    DMA_PAGES, Descriptor, EVENT_QUEUE_LAYOUT, MAX_PCI_SCAN_INDEX, MAX_RX_BUFFER_BYTES,
    MAX_SERIAL_CHUNK, MAX_VSOCK_PAYLOAD, MIN_GUEST_CID, QUEUE_EVENT, QUEUE_RX, QUEUE_SIZE,
    QUEUE_TX, QueueLayout, RX_QUEUE_LAYOUT, RX_SLOT_BYTES, STATUS_ACKNOWLEDGE, STATUS_BOUNDS,
    STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FAILED, STATUS_FEATURES_OK, STATUS_IO,
    STATUS_NOT_CONNECTED, STATUS_RESET, STATUS_TIMEOUT, StreamInfo, TX_BUF_BYTES, TX_BUF_OFFSET,
    TX_QUEUE_LAYOUT, TransportKind, VIRTIO_CONSOLE_MODERN_DEVICE_ID, VIRTIO_VENDOR_ID,
    VIRTIO_VSOCK_EVENT_TRANSPORT_RESET, VIRTIO_VSOCK_MODERN_DEVICE_ID, VRING_AVAIL_F_NO_INTERRUPT,
    VSOCK_BUF_ALLOC, VSOCK_CFG_GUEST_CID_HI, VSOCK_CFG_GUEST_CID_LO, VSOCK_CFG_MIN_LEN,
    VSOCK_HDR_LEN, VsockHeader, VsockState, VsockTxError, build_event_descriptor,
    build_rx_descriptor, build_tx_descriptor, event_slot_offset, negotiate_features,
    notify_doorbell_offset, rx_slot_offset,
};

const RESET_POLL_BUDGET: usize = 1_000_000;
const CONFIG_GEN_RETRIES: usize = 16;
const TX_FAST_SPIN_BUDGET: usize = 200_000;
const TX_SLOW_SPIN_BUDGET: usize = 20_000_000;
const TX_WAIT_TICKS: u64 = 200;
const CREDIT_WAIT_TICKS: u64 = 200;
const RX_INITIAL_CAPACITY: usize = 4096;
/// Dedicated port/channel selector for the M19 zero-TCP local host LLM bridge.
const LLM_VSOCK_PORT: u32 = 11434;
/// VirtIO 1.0 §5.3.3 `VIRTIO_CONSOLE_F_MULTIPORT` device feature bit (set when `max_ports > 1`).
const VIRTIO_CONSOLE_F_MULTIPORT: u32 = 1 << 1;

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

enum TransportState {
    Vsock(VsockState),
    Serial,
}

struct InitResult {
    dma: DmaBuffer,
    rx: QueueRuntime,
    tx: QueueRuntime,
    event: Option<QueueRuntime>,
    transport: TransportState,
}

pub struct VirtioStreamDriver {
    dev: PciDevice,
    bars: [Option<MmioBar>; MAX_BARS],
    common_bar_idx: usize,
    common_offset: usize,
    notify_bar_idx: usize,
    dma: DmaBuffer,
    rx: QueueRuntime,
    tx: QueueRuntime,
    event: Option<QueueRuntime>,
    transport: TransportState,
    rx_buf: VecDeque<u8>,
    rx_scratch: Vec<u8>,
}

impl VirtioStreamDriver {
    /// Probes modern VirtIO 1.0 `virtio-vsock` (`0x1af4:0x1053`) first, then
    /// falls back cleanly to modern VirtIO 1.0 `virtio-serial` (`0x1af4:0x1043`).
    pub fn open(listen_port: u32) -> Result<Self, DriverError> {
        for (device_id, kind) in [
            (VIRTIO_VSOCK_MODERN_DEVICE_ID, TransportKind::Vsock),
            (VIRTIO_CONSOLE_MODERN_DEVICE_ID, TransportKind::Serial),
        ] {
            for index in 0..MAX_PCI_SCAN_INDEX {
                let dev = match PciDevice::find(VIRTIO_VENDOR_ID, device_id, index) {
                    Ok(device) => device,
                    Err(hw::Error::NotFound | hw::Error::Denied) => break,
                    Err(_) => continue,
                };
                match Self::probe_and_init(dev, kind, listen_port) {
                    Ok(Some(driver)) => return Ok(driver),
                    Ok(None) | Err(_) => continue,
                }
            }
        }
        Err(DriverError::NotFound)
    }

    fn probe_and_init(
        dev: PciDevice,
        kind: TransportKind,
        listen_port: u32,
    ) -> Result<Option<Self>, DriverError> {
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

        let device_cap = if kind == TransportKind::Vsock {
            let Some(cap) = info.find_virtio_cap(VIRTIO_PCI_CAP_DEVICE_CFG) else {
                let _ = dev.release();
                return Ok(None);
            };
            if !valid_cap(&info, cap, VSOCK_CFG_MIN_LEN) {
                let _ = dev.release();
                return Ok(None);
            }
            Some(cap)
        } else {
            None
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
        let mut required_bars = [common_cap.bar, notify_cap.bar, common_cap.bar];
        if let Some(cap) = device_cap {
            required_bars[2] = cap.bar;
        }
        for bar_idx in required_bars {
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

        let init = (|| -> Result<InitResult, DriverError> {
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

            // 3. Negotiate VirtIO 1.0 features (page 0 + page 1).
            common_bar
                .write32(common_offset + COMMON_DEVICE_FEATURE_SELECT, 0)
                .map_err(|_| DriverError::Hardware)?;
            let feat_lo = common_bar
                .read32(common_offset + COMMON_DEVICE_FEATURE)
                .map_err(|_| DriverError::Hardware)?;
            if kind == TransportKind::Serial {
                let is_multiport = feat_lo & VIRTIO_CONSOLE_F_MULTIPORT != 0;
                let want_llm_bridge = listen_port == LLM_VSOCK_PORT;
                if is_multiport != want_llm_bridge {
                    return Err(DriverError::NotFound);
                }
            }
            common_bar
                .write32(common_offset + COMMON_DEVICE_FEATURE_SELECT, 1)
                .map_err(|_| DriverError::Hardware)?;
            let feat_hi = common_bar
                .read32(common_offset + COMMON_DEVICE_FEATURE)
                .map_err(|_| DriverError::Hardware)?;

            let (drv_lo, drv_hi) =
                negotiate_features(kind, feat_lo, feat_hi).map_err(|_| DriverError::Protocol)?;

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

            // 5. Verify queue count and read device-specific config (vsock guest_cid).
            let num_queues = common_bar
                .read16(common_offset + COMMON_NUM_QUEUES)
                .map_err(|_| DriverError::Hardware)?;
            let min_queues = match kind {
                TransportKind::Vsock => 3,
                TransportKind::Serial => 2,
            };
            if num_queues < min_queues {
                return Err(DriverError::Protocol);
            }

            let transport = match kind {
                TransportKind::Vsock => {
                    let dev_cap = device_cap.ok_or(DriverError::Protocol)?;
                    let dev_bar = bars[usize::from(dev_cap.bar)]
                        .as_ref()
                        .ok_or(DriverError::Protocol)?;
                    let guest_cid = read_guest_cid(
                        common_bar,
                        common_offset,
                        dev_bar,
                        dev_cap.offset as usize,
                    )?;
                    if guest_cid < MIN_GUEST_CID {
                        return Err(DriverError::Protocol);
                    }
                    TransportState::Vsock(VsockState::new(guest_cid, listen_port, VSOCK_BUF_ALLOC))
                }
                TransportKind::Serial => TransportState::Serial,
            };

            // 6. Allocate 16-page (64 KiB) contiguous DMA buffer.
            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;

            // 7. Configure Queue 0 (RX), Queue 1 (TX), and Queue 2 (EVENT for vsock).
            let mut rx = configure_queue(
                common_bar,
                common_offset,
                notify_bar,
                notify_cap,
                &dma,
                QUEUE_RX,
                RX_QUEUE_LAYOUT,
            )?;
            let tx = configure_queue(
                common_bar,
                common_offset,
                notify_bar,
                notify_cap,
                &dma,
                QUEUE_TX,
                TX_QUEUE_LAYOUT,
            )?;
            let mut event = if kind == TransportKind::Vsock {
                Some(configure_queue(
                    common_bar,
                    common_offset,
                    notify_bar,
                    notify_cap,
                    &dma,
                    QUEUE_EVENT,
                    EVENT_QUEUE_LAYOUT,
                )?)
            } else {
                None
            };

            // 8. Pre-populate RX descriptors (and EVENT descriptors for vsock) before DRIVER_OK.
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

            if let Some(ref mut evt) = event {
                for slot in 0..QUEUE_SIZE {
                    let desc = build_event_descriptor(dma.phys(), slot)
                        .map_err(|_| DriverError::Protocol)?;
                    write_descriptor(&dma, evt.layout, slot, desc)?;
                    dma.write16(evt.layout.avail_ring_offset(slot), slot)
                        .map_err(|_| DriverError::Protocol)?;
                }
                fence(Ordering::SeqCst);
                dma.write16(evt.layout.avail_idx_offset(), QUEUE_SIZE)
                    .map_err(|_| DriverError::Protocol)?;
                evt.avail_idx = QUEUE_SIZE;
            }

            // 9. Transition to DRIVER_OK (15).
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

            // 10. Notify RX (and EVENT) doorbells strictly after DRIVER_OK.
            fence(Ordering::SeqCst);
            notify_bar
                .write16(rx.doorbell, QUEUE_RX)
                .map_err(|_| DriverError::Hardware)?;
            if let Some(ref evt) = event {
                notify_bar
                    .write16(evt.doorbell, QUEUE_EVENT)
                    .map_err(|_| DriverError::Hardware)?;
            }

            Ok(InitResult {
                dma,
                rx,
                tx,
                event,
                transport,
            })
        })();

        match init {
            Ok(res) => Ok(Some(Self {
                dev,
                bars,
                common_bar_idx,
                common_offset,
                notify_bar_idx,
                dma: res.dma,
                rx: res.rx,
                tx: res.tx,
                event: res.event,
                transport: res.transport,
                rx_buf: VecDeque::with_capacity(RX_INITIAL_CAPACITY),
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

    /// Drains pending RX/event completions and returns current transport metadata.
    pub fn info(&mut self) -> StreamInfo {
        self.poll_rx();
        match &self.transport {
            TransportState::Vsock(state) => StreamInfo {
                transport: TransportKind::Vsock,
                guest_cid: state.guest_cid(),
                max_chunk: MAX_VSOCK_PAYLOAD as u64,
                connected: state.is_connected(),
            },
            TransportState::Serial => StreamInfo {
                transport: TransportKind::Serial,
                guest_cid: 0,
                max_chunk: MAX_SERIAL_CHUNK as u64,
                connected: true,
            },
        }
    }

    /// Drains all completed RX (and vsock EVENT) descriptors, immediately
    /// re-posting consumed slots so host transmission never stalls.
    pub fn poll_rx(&mut self) {
        self.poll_events();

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
            let used_len = (used_len_u32 as usize).min(RX_SLOT_BYTES);

            // Preserve lossless backpressure on virtio-serial when rx_buf is full:
            // leave this used-ring entry unconsumed until OP_RECV drains rx_buf.
            if matches!(self.transport, TransportState::Serial)
                && self.rx_buf.len().saturating_add(used_len) > MAX_RX_BUFFER_BYTES
            {
                break;
            }

            self.rx.used_idx = self.rx.used_idx.wrapping_add(1);

            let Ok(slot) = u16::try_from(used_id) else {
                continue;
            };
            let Some(slot_off) = rx_slot_offset(slot) else {
                continue;
            };

            let copied = dma_copy_from(&self.dma, slot_off, &mut self.rx_scratch[..used_len]);
            let _ = self.repost_rx_slot(slot);
            if copied.is_err() {
                continue;
            }

            let reply = match &mut self.transport {
                TransportState::Serial => {
                    self.rx_buf
                        .extend(self.rx_scratch[..used_len].iter().copied());
                    None
                }
                TransportState::Vsock(state) => {
                    if used_len >= VSOCK_HDR_LEN
                        && let Ok(hdr) = VsockHeader::decode(&self.rx_scratch[..VSOCK_HDR_LEN])
                        && (hdr.len as usize) <= used_len - VSOCK_HDR_LEN
                    {
                        let payload_len = hdr.len as usize;
                        let action = state.on_rx(hdr, payload_len);
                        if action.reset_rx_buf {
                            self.rx_buf.clear();
                        }
                        if action.deliver_payload {
                            let space = MAX_RX_BUFFER_BYTES.saturating_sub(self.rx_buf.len());
                            let take = payload_len.min(space);
                            self.rx_buf.extend(
                                self.rx_scratch[VSOCK_HDR_LEN..VSOCK_HDR_LEN + take]
                                    .iter()
                                    .copied(),
                            );
                        }
                        action.reply
                    } else {
                        None
                    }
                }
            };

            if let Some(reply_hdr) = reply {
                let _ = self.tx_raw_packet(&reply_hdr.encode(), &[], None);
            }
        }
    }

    /// Transmits `data` across the active VirtIO stream transport in bounded chunks.
    pub fn send(&mut self, data: &[u8], wait_handle: Option<u64>) -> Result<usize, u64> {
        self.poll_rx();
        match self.transport {
            TransportState::Serial => {
                let mut sent = 0usize;
                for chunk in data.chunks(MAX_SERIAL_CHUNK) {
                    if let Err(err) = self.tx_raw_packet(chunk, &[], wait_handle) {
                        return if sent > 0 { Ok(sent) } else { Err(err) };
                    }
                    sent += chunk.len();
                }
                Ok(sent)
            }
            TransportState::Vsock(_) => self.send_vsock(data, wait_handle),
        }
    }

    /// Reads up to `out.len()` bytes from the stream, waiting up to `timeout_ticks`
    /// for data to arrive. Returns `Ok(0)` when no bytes arrive before timeout.
    pub fn recv(
        &mut self,
        out: &mut [u8],
        timeout_ticks: u64,
        wait_handle: Option<u64>,
    ) -> Result<usize, u64> {
        self.poll_rx();
        if out.is_empty() {
            return Ok(0);
        }

        if self.rx_buf.is_empty() && timeout_ticks > 0 {
            let deadline = sdk_runtime::clock().saturating_add(timeout_ticks);
            loop {
                self.poll_rx();
                if !self.rx_buf.is_empty() {
                    break;
                }
                let now = sdk_runtime::clock();
                if now >= deadline {
                    return Ok(0);
                }
                if !yield_one_tick(wait_handle, now) {
                    return Ok(0);
                }
            }
        }

        if self.rx_buf.is_empty() {
            return Ok(0);
        }

        let n = out.len().min(self.rx_buf.len());
        let (front, back) = self.rx_buf.as_slices();
        let from_front = n.min(front.len());
        out[..from_front].copy_from_slice(&front[..from_front]);
        if from_front < n {
            let from_back = n - from_front;
            out[from_front..n].copy_from_slice(&back[..from_back]);
        }
        self.rx_buf.drain(..n);

        let credit_update = match &mut self.transport {
            TransportState::Vsock(state) => state.record_rx_consumed(n),
            TransportState::Serial => None,
        };
        if let Some(credit_hdr) = credit_update {
            let _ = self.tx_raw_packet(&credit_hdr.encode(), &[], wait_handle);
        }
        if matches!(self.transport, TransportState::Serial) {
            self.poll_rx();
        }
        Ok(n)
    }

    /// Sends a best-effort vsock reset (if connected), resets the VirtIO device,
    /// unmaps BARs, and releases the PCI device capability.
    pub fn shutdown(mut self) -> Result<(), DriverError> {
        let reset_hdr = match &mut self.transport {
            TransportState::Vsock(state) => state.build_reset(),
            TransportState::Serial => None,
        };
        if let Some(hdr) = reset_hdr {
            let _ = self.tx_raw_packet(&hdr.encode(), &[], None);
        }
        if let Some(common_bar) = self.bars[self.common_bar_idx].as_ref() {
            let _ = reset_device(common_bar, self.common_offset);
        }
        fence(Ordering::SeqCst);
        self.bars = [None, None, None, None, None, None];
        self.dev.release().map_err(|_| DriverError::Hardware)
    }

    fn send_vsock(&mut self, data: &[u8], wait_handle: Option<u64>) -> Result<usize, u64> {
        let connected = match &self.transport {
            TransportState::Vsock(state) => state.is_connected(),
            TransportState::Serial => false,
        };
        if !connected {
            return Err(STATUS_NOT_CONNECTED);
        }
        if data.is_empty() {
            return Ok(0);
        }

        let mut sent = 0usize;
        while sent < data.len() {
            let credit = match &self.transport {
                TransportState::Vsock(state) => {
                    if !state.is_connected() {
                        return if sent > 0 {
                            Ok(sent)
                        } else {
                            Err(STATUS_NOT_CONNECTED)
                        };
                    }
                    state.peer_credit() as usize
                }
                TransportState::Serial => return Err(STATUS_IO),
            };

            if credit == 0 {
                let credit_req = match &self.transport {
                    TransportState::Vsock(state) => state.build_credit_request(),
                    TransportState::Serial => None,
                };
                if let Some(hdr) = credit_req {
                    let _ = self.tx_raw_packet(&hdr.encode(), &[], wait_handle);
                }
                let deadline = sdk_runtime::clock().saturating_add(CREDIT_WAIT_TICKS);
                loop {
                    self.poll_rx();
                    let (still_connected, new_credit) = match &self.transport {
                        TransportState::Vsock(state) => {
                            (state.is_connected(), state.peer_credit() as usize)
                        }
                        TransportState::Serial => (false, 0),
                    };
                    if !still_connected {
                        return if sent > 0 {
                            Ok(sent)
                        } else {
                            Err(STATUS_NOT_CONNECTED)
                        };
                    }
                    if new_credit > 0 {
                        break;
                    }
                    let now = sdk_runtime::clock();
                    if now >= deadline || !yield_one_tick(wait_handle, now) {
                        return if sent > 0 {
                            Ok(sent)
                        } else {
                            Err(STATUS_TIMEOUT)
                        };
                    }
                }
                continue;
            }

            let chunk_len = (data.len() - sent).min(MAX_VSOCK_PAYLOAD).min(credit);
            let hdr_res = match &mut self.transport {
                TransportState::Vsock(state) => state.prepare_tx(chunk_len),
                TransportState::Serial => Err(VsockTxError::NotConnected),
            };
            let hdr = match hdr_res {
                Ok(hdr) => hdr,
                Err(VsockTxError::NotConnected | VsockTxError::PeerShutdown) => {
                    return if sent > 0 {
                        Ok(sent)
                    } else {
                        Err(STATUS_NOT_CONNECTED)
                    };
                }
                Err(VsockTxError::NoCredit) => continue,
                Err(VsockTxError::InvalidLength) => return Err(STATUS_BOUNDS),
            };

            if let Err(err) =
                self.tx_raw_packet(&hdr.encode(), &data[sent..sent + chunk_len], wait_handle)
            {
                return if sent > 0 { Ok(sent) } else { Err(err) };
            }
            sent += chunk_len;
        }
        Ok(sent)
    }

    fn poll_events(&mut self) {
        let Some(mut evt) = self.event else {
            return;
        };
        let mut reposted = false;
        while let Ok(observed) = self.dma.read16(evt.layout.used_idx_offset()) {
            if evt.used_idx == observed {
                break;
            }
            fence(Ordering::SeqCst);

            let Ok(used_id) = self.dma.read32(evt.layout.used_ring_offset(evt.used_idx)) else {
                break;
            };
            evt.used_idx = evt.used_idx.wrapping_add(1);

            let Ok(slot) = u16::try_from(used_id) else {
                continue;
            };
            let Some(off) = event_slot_offset(slot) else {
                continue;
            };
            if let Ok(event_id) = self.dma.read32(off)
                && event_id == VIRTIO_VSOCK_EVENT_TRANSPORT_RESET
            {
                if let TransportState::Vsock(ref mut state) = self.transport {
                    state.on_transport_reset();
                }
                self.rx_buf.clear();
            }

            if let Ok(desc) = build_event_descriptor(self.dma.phys(), slot)
                && write_descriptor(&self.dma, evt.layout, slot, desc).is_ok()
                && self
                    .dma
                    .write16(evt.layout.avail_ring_offset(evt.avail_idx), slot)
                    .is_ok()
            {
                evt.avail_idx = evt.avail_idx.wrapping_add(1);
                reposted = true;
            }
        }
        if reposted {
            fence(Ordering::SeqCst);
            let _ = self
                .dma
                .write16(evt.layout.avail_idx_offset(), evt.avail_idx);
            fence(Ordering::SeqCst);
            if let Some(notify_bar) = self.bars[self.notify_bar_idx].as_ref() {
                let _ = notify_bar.write16(evt.doorbell, evt.queue_index);
            }
        }
        self.event = Some(evt);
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

    fn tx_raw_packet(
        &mut self,
        prefix: &[u8],
        body: &[u8],
        wait_handle: Option<u64>,
    ) -> Result<(), u64> {
        let total_len = prefix.len().checked_add(body.len()).ok_or(STATUS_BOUNDS)?;
        if total_len == 0 || total_len > TX_BUF_BYTES {
            return Err(STATUS_BOUNDS);
        }

        dma_copy_to(&self.dma, TX_BUF_OFFSET, prefix)?;
        if !body.is_empty() {
            dma_copy_to(&self.dma, TX_BUF_OFFSET + prefix.len(), body)?;
        }

        let desc = build_tx_descriptor(self.dma.phys(), total_len).map_err(|_| STATUS_IO)?;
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
            if wait_handle.is_some() {
                let deadline = sdk_runtime::clock().saturating_add(TX_WAIT_TICKS);
                while observed == self.tx.used_idx {
                    let now = sdk_runtime::clock();
                    if now >= deadline || !yield_one_tick(wait_handle, now) {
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
        Ok(())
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

fn read_guest_cid(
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
            .read32(device_offset + VSOCK_CFG_GUEST_CID_LO)
            .map_err(|_| DriverError::Hardware)?;
        let hi = device_bar
            .read32(device_offset + VSOCK_CFG_GUEST_CID_HI)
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
