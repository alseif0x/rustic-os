// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 `virtio-snd` (`1AF4:1059`) PCM audio driver.
//!
//! Uses exclusively `rustic_sdk::hw::{PciDevice, MmioBar, DmaBuffer}` under
//! `#![forbid(unsafe_code)]`.

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MAX_BARS, MmioBar, PciDevice,
        VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
        VirtioCapInfo,
    },
    runtime as sdk_runtime,
    vmo::{Vmo, VmoMapping},
};

use crate::protocol::{
    AudioInfo, COMMON_CFG_MIN_LEN, COMMON_DEVICE_FEATURE, COMMON_DEVICE_FEATURE_SELECT,
    COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT, COMMON_NUM_QUEUES,
    COMMON_QUEUE_DESC_HI, COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO,
    COMMON_QUEUE_DRIVER_HI, COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE, COMMON_QUEUE_NOTIFY_OFF,
    COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE, CTRL_REQ_MAX, CTRL_REQ_OFFSET, CTRL_RESP_MAX,
    CTRL_RESP_OFFSET, CaptureInfo, CaptureRing, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE,
    DEFAULT_VOLUME_PCT, DEVICE_CFG_MIN_LEN, DEVICE_CFG_STREAMS, MAX_PCI_SCAN_INDEX,
    MAX_PCM_VMO_BYTES, MAX_QUERY_STREAMS, PCM_INFO_ENTRY_BYTES, PERIOD_FRAMES, QUEUE_CONTROL,
    QUEUE_DMA_PAGES, QUEUE_RX, QUEUE_TX, QueueLayout, RX_DATA_MAX, RX_DATA_OFFSET, RX_HDR_BYTES,
    RX_HDR_OFFSET, RX_STATUS_BYTES, RX_STATUS_OFFSET, STATUS_ACKNOWLEDGE, STATUS_DRIVER,
    STATUS_DRIVER_OK, STATUS_FAILED, STATUS_FEATURES_OK, STATUS_INVALID, STATUS_IO, STATUS_RESET,
    STATUS_TIMEOUT, TX_DATA_MAX, TX_DATA_OFFSET, TX_HDR_BYTES, TX_HDR_OFFSET, TX_STATUS_BYTES,
    TX_STATUS_OFFSET, VIRTIO_SND_DEVICE_ID, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000,
    VIRTIO_SND_R_PCM_PREPARE, VIRTIO_SND_R_PCM_RELEASE, VIRTIO_SND_R_PCM_START,
    VIRTIO_SND_R_PCM_STOP, VIRTIO_SND_S_OK, VIRTIO_VENDOR_ID, VRING_AVAIL_F_NO_INTERRUPT,
    VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, decode_pcm_info_list, decode_status_code,
    encode_pcm_cmd, encode_pcm_info, encode_pcm_set_params, negotiate_features,
    notify_doorbell_offset, scale_pcm_s16_volume, select_input_stream, select_output_stream,
    select_queue_size, synthesize_pcm_period,
};

const RESET_POLL_BUDGET: usize = 500_000;
const CMD_SPIN_BUDGET: usize = 250_000;
const CMD_WAIT_TICKS: u64 = 250;
const TX_WAIT_TICKS: u64 = 400;
const RX_WAIT_TICKS: u64 = 150;
const MAX_RX_PERIODS_PER_READ: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

struct VirtQueueState {
    dma: DmaBuffer,
    layout: QueueLayout,
    doorbell: usize,
    avail_idx: u16,
    used_idx: u16,
}

pub struct VirtioSndDriver {
    dev: PciDevice,
    bars: [Option<MmioBar>; MAX_BARS],
    common_bar_idx: usize,
    common_offset: usize,
    notify_bar_idx: usize,
    ctrl: VirtQueueState,
    tx: VirtQueueState,
    rx: Option<VirtQueueState>,
    streams: u32,
    output_stream_id: u32,
    channels: u8,
    rate_code: u8,
    sample_rate: u32,
    input_stream_id: Option<u32>,
    hw_capture_present: bool,
    in_channels: u8,
    in_rate_code: u8,
    in_sample_rate: u32,
    volume_pct: u8,
    tones_played: u64,
    frames_sent: u64,
    capturing: bool,
    capture_loopback: bool,
    frames_captured: u64,
    capture_ring: CaptureRing,
    pcm_vmo: Option<(Vmo, VmoMapping)>,
}

impl VirtioSndDriver {
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(VIRTIO_VENDOR_ID, VIRTIO_SND_DEVICE_ID, index) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            match Self::init_device(dev) {
                Ok(driver) => return Ok(driver),
                Err(_) => continue,
            }
        }
        Err(DriverError::NotFound)
    }

    fn init_device(dev: PciDevice) -> Result<Self, DriverError> {
        let info = match dev.info() {
            Ok(i) => i,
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
            return Err(DriverError::Protocol);
        };
        if !valid_cap(&info, common_cap, COMMON_CFG_MIN_LEN)
            || !valid_cap(&info, notify_cap, 2)
            || !valid_cap(&info, device_cap, DEVICE_CFG_MIN_LEN)
        {
            let _ = dev.release();
            return Err(DriverError::Protocol);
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

        let common_bar_idx = usize::from(common_cap.bar);
        let notify_bar_idx = usize::from(notify_cap.bar);
        let device_bar_idx = usize::from(device_cap.bar);
        let common_offset = common_cap.offset as usize;
        let device_offset = device_cap.offset as usize;

        type SetupTuple = (VirtQueueState, VirtQueueState, Option<VirtQueueState>, u32);
        let setup = (|| -> Result<SetupTuple, DriverError> {
            let common_bar = bars[common_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let notify_bar = bars[notify_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let device_bar = bars[device_bar_idx].as_ref().ok_or(DriverError::Protocol)?;

            reset_device(common_bar, common_offset)?;

            common_bar
                .write8(common_offset + COMMON_DEVICE_STATUS, STATUS_ACKNOWLEDGE)
                .map_err(|_| DriverError::Hardware)?;
            common_bar
                .write8(
                    common_offset + COMMON_DEVICE_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER,
                )
                .map_err(|_| DriverError::Hardware)?;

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

            let features_ok = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
            common_bar
                .write8(common_offset + COMMON_DEVICE_STATUS, features_ok)
                .map_err(|_| DriverError::Hardware)?;
            if common_bar
                .read8(common_offset + COMMON_DEVICE_STATUS)
                .map_err(|_| DriverError::Hardware)?
                & STATUS_FEATURES_OK
                == 0
            {
                return Err(DriverError::Protocol);
            }

            let num_queues = common_bar
                .read16(common_offset + COMMON_NUM_QUEUES)
                .map_err(|_| DriverError::Hardware)?;
            if num_queues < 3 {
                return Err(DriverError::Protocol);
            }

            let streams = device_bar
                .read32(device_offset + DEVICE_CFG_STREAMS)
                .map_err(|_| DriverError::Hardware)?;
            if streams == 0 {
                return Err(DriverError::Protocol);
            }

            let ctrl = setup_queue(
                common_bar,
                common_offset,
                notify_bar,
                notify_cap,
                QUEUE_CONTROL,
            )?;
            let tx = setup_queue(common_bar, common_offset, notify_bar, notify_cap, QUEUE_TX)?;
            let rx = if num_queues >= 4 {
                setup_queue(common_bar, common_offset, notify_bar, notify_cap, QUEUE_RX).ok()
            } else {
                None
            };

            let driver_ok = features_ok | STATUS_DRIVER_OK;
            common_bar
                .write8(common_offset + COMMON_DEVICE_STATUS, driver_ok)
                .map_err(|_| DriverError::Hardware)?;

            Ok((ctrl, tx, rx, streams))
        })();

        let (ctrl, tx, rx, streams) = match setup {
            Ok(v) => v,
            Err(err) => {
                if let Some(common_bar) = bars[common_bar_idx].as_ref() {
                    let _ = common_bar.write8(common_offset + COMMON_DEVICE_STATUS, STATUS_FAILED);
                }
                let _ = dev.release();
                return Err(err);
            }
        };

        let mut driver = Self {
            dev,
            bars,
            common_bar_idx,
            common_offset,
            notify_bar_idx,
            ctrl,
            tx,
            rx,
            streams,
            output_stream_id: 0,
            channels: DEFAULT_CHANNELS,
            rate_code: VIRTIO_SND_PCM_RATE_48000,
            sample_rate: DEFAULT_SAMPLE_RATE,
            input_stream_id: None,
            hw_capture_present: false,
            in_channels: DEFAULT_CHANNELS,
            in_rate_code: VIRTIO_SND_PCM_RATE_48000,
            in_sample_rate: DEFAULT_SAMPLE_RATE,
            volume_pct: DEFAULT_VOLUME_PCT,
            tones_played: 0,
            frames_sent: 0,
            capturing: false,
            capture_loopback: false,
            frames_captured: 0,
            capture_ring: CaptureRing::new(),
            pcm_vmo: None,
        };

        if let Err(err) = driver.probe_streams() {
            driver.shutdown();
            return Err(err);
        }

        Ok(driver)
    }

    pub const fn info(&self) -> AudioInfo {
        AudioInfo {
            streams: self.streams,
            output_stream_id: self.output_stream_id,
            volume_pct: self.volume_pct,
            sample_rate: self.sample_rate,
            channels: self.channels,
            tones_played: self.tones_played,
            frames_sent: self.frames_sent,
        }
    }

    pub fn set_volume(&mut self, level: u8) -> u8 {
        self.volume_pct = level.min(100);
        self.volume_pct
    }

    pub fn play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), u64> {
        let ch = usize::from(self.channels);
        let frame_bytes = ch * 2;
        let period_bytes = PERIOD_FRAMES * frame_bytes;
        if period_bytes == 0 || period_bytes > TX_DATA_MAX {
            return Err(STATUS_IO);
        }
        let buffer_bytes = (period_bytes * 4) as u32;

        // 1. Configure, prepare, and start the output PCM stream.
        let set_params = encode_pcm_set_params(
            self.output_stream_id,
            buffer_bytes,
            period_bytes as u32,
            self.channels,
            VIRTIO_SND_PCM_FMT_S16,
            self.rate_code,
        );
        self.send_ctrl_ok(&set_params)?;
        self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_PREPARE,
            self.output_stream_id,
        ))?;
        if let Err(err) = self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_START,
            self.output_stream_id,
        )) {
            let _ = self.send_ctrl_ok(&encode_pcm_cmd(
                VIRTIO_SND_R_PCM_RELEASE,
                self.output_stream_id,
            ));
            return Err(err);
        }

        // 2. Synthesize and stream PCM periods over `txq`.
        let total_frames = ((u64::from(self.sample_rate) * u64::from(duration_ms)) / 1000)
            .max(PERIOD_FRAMES as u64);
        let periods = total_frames.div_ceil(PERIOD_FRAMES as u64);
        let mut pcm_buf = [0u8; TX_DATA_MAX];
        let mut sent_frames = 0u64;
        let mut tx_result = Ok(());

        for p in 0..periods {
            let start_frame = p * PERIOD_FRAMES as u64;
            let written = synthesize_pcm_period(
                freq_hz,
                self.sample_rate,
                self.channels,
                self.volume_pct,
                start_frame,
                PERIOD_FRAMES,
                &mut pcm_buf[..period_bytes],
            );
            if written != period_bytes {
                tx_result = Err(STATUS_IO);
                break;
            }
            if let Err(err) = self.submit_tx_period(&pcm_buf[..period_bytes]) {
                tx_result = Err(err);
                break;
            }
            if self.capturing && self.capture_loopback {
                self.capture_ring.push_bytes(&pcm_buf[..period_bytes]);
            }
            sent_frames += PERIOD_FRAMES as u64;
        }

        // 3. Always stop and release the stream cleanly before returning.
        let _ = self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_STOP,
            self.output_stream_id,
        ));
        let _ = self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_RELEASE,
            self.output_stream_id,
        ));

        tx_result?;
        self.tones_played += 1;
        self.frames_sent += sent_frames;
        Ok((sent_frames, self.tones_played))
    }

    pub fn attach_vmo(&mut self, handle: u64, bytes: u64) -> Result<(), u64> {
        if handle == 0 || bytes == 0 || bytes > MAX_PCM_VMO_BYTES as u64 {
            return Err(STATUS_INVALID);
        }
        let vmo = Vmo::from_handle(handle);
        let mapping = match vmo.map(true).or_else(|_| vmo.map(false)) {
            Ok(m) => m,
            Err(_) => return Err(STATUS_IO),
        };
        if mapping.len() < bytes as usize {
            let _ = mapping.unmap();
            return Err(STATUS_INVALID);
        }
        if let Some((old_vmo, old_map)) = self.pcm_vmo.take() {
            let _ = old_map.unmap();
            let _ = old_vmo.close();
        }
        self.pcm_vmo = Some((vmo, mapping));
        Ok(())
    }

    pub fn play_pcm(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64> {
        let ch = usize::from(self.channels);
        let frame_bytes = ch * 2;
        let period_bytes = PERIOD_FRAMES * frame_bytes;
        if period_bytes == 0 || period_bytes > TX_DATA_MAX || frame_bytes != 4 {
            return Err(STATUS_IO);
        }
        let Ok(off) = usize::try_from(offset) else {
            return Err(STATUS_INVALID);
        };
        let Ok(len) = usize::try_from(byte_len) else {
            return Err(STATUS_INVALID);
        };
        if len == 0 || !len.is_multiple_of(4) || len > MAX_PCM_VMO_BYTES {
            return Err(STATUS_INVALID);
        }
        let end = off.checked_add(len).ok_or(STATUS_INVALID)?;
        let Some((_, ref map)) = self.pcm_vmo else {
            return Err(STATUS_INVALID);
        };
        if end > map.len() {
            return Err(STATUS_INVALID);
        }

        let buffer_bytes = (period_bytes * 4) as u32;
        let set_params = encode_pcm_set_params(
            self.output_stream_id,
            buffer_bytes,
            period_bytes as u32,
            self.channels,
            VIRTIO_SND_PCM_FMT_S16,
            self.rate_code,
        );
        self.send_ctrl_ok(&set_params)?;
        self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_PREPARE,
            self.output_stream_id,
        ))?;
        if let Err(err) = self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_START,
            self.output_stream_id,
        )) {
            let _ = self.send_ctrl_ok(&encode_pcm_cmd(
                VIRTIO_SND_R_PCM_RELEASE,
                self.output_stream_id,
            ));
            return Err(err);
        }

        let mut pcm_buf = [0u8; TX_DATA_MAX];
        let mut cursor = 0usize;
        let mut sent_frames = 0u64;
        let mut tx_result = Ok(());

        while cursor < len {
            let chunk = (len - cursor).min(period_bytes);
            {
                let Some((_, ref map)) = self.pcm_vmo else {
                    tx_result = Err(STATUS_INVALID);
                    break;
                };
                let src = &map.as_slice()[off + cursor..off + cursor + chunk];
                scale_pcm_s16_volume(src, self.volume_pct, &mut pcm_buf[..period_bytes]);
            }
            if let Err(err) = self.submit_tx_period(&pcm_buf[..period_bytes]) {
                tx_result = Err(err);
                break;
            }
            if self.capturing && self.capture_loopback {
                self.capture_ring.push_bytes(&pcm_buf[..chunk]);
            }
            cursor += chunk;
            sent_frames += (chunk / 4) as u64;
        }

        let _ = self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_STOP,
            self.output_stream_id,
        ));
        let _ = self.send_ctrl_ok(&encode_pcm_cmd(
            VIRTIO_SND_R_PCM_RELEASE,
            self.output_stream_id,
        ));

        tx_result?;
        self.tones_played += 1;
        self.frames_sent += sent_frames;
        Ok((sent_frames, self.tones_played))
    }

    pub fn capture_info(&self) -> CaptureInfo {
        let (sample_rate, channels) = if self.capture_loopback || !self.hw_capture_present {
            (self.sample_rate, self.channels)
        } else {
            (self.in_sample_rate, self.in_channels)
        };
        CaptureInfo {
            input_stream_id: self.input_stream_id.unwrap_or(0),
            hw_capture_present: self.hw_capture_present,
            capturing: self.capturing,
            loopback: self.capture_loopback,
            sample_rate,
            channels,
            frames_captured: self.frames_captured,
            available_bytes: self.capture_ring.available_bytes() as u32,
        }
    }

    pub fn capture_start(&mut self, loopback: bool) -> Result<CaptureInfo, u64> {
        if self.capturing && !self.capture_loopback {
            let _ = self.capture_stop();
        }
        if loopback {
            self.capture_ring.clear();
            self.capturing = true;
            self.capture_loopback = true;
            return Ok(self.capture_info());
        }

        let Some(stream_id) = self.input_stream_id else {
            return Err(STATUS_IO);
        };
        if self.rx.is_none() || !self.hw_capture_present {
            return Err(STATUS_IO);
        }
        let frame_bytes = usize::from(self.in_channels) * 2;
        let period_bytes = PERIOD_FRAMES * frame_bytes;
        if period_bytes == 0 || period_bytes > RX_DATA_MAX {
            return Err(STATUS_IO);
        }
        let buffer_bytes = (period_bytes * 4) as u32;
        let set_params = encode_pcm_set_params(
            stream_id,
            buffer_bytes,
            period_bytes as u32,
            self.in_channels,
            VIRTIO_SND_PCM_FMT_S16,
            self.in_rate_code,
        );
        self.send_ctrl_ok(&set_params)?;
        self.send_ctrl_ok(&encode_pcm_cmd(VIRTIO_SND_R_PCM_PREPARE, stream_id))?;
        if let Err(err) = self.send_ctrl_ok(&encode_pcm_cmd(VIRTIO_SND_R_PCM_START, stream_id)) {
            let _ = self.send_ctrl_ok(&encode_pcm_cmd(VIRTIO_SND_R_PCM_RELEASE, stream_id));
            return Err(err);
        }
        self.capture_ring.clear();
        self.capturing = true;
        self.capture_loopback = false;
        Ok(self.capture_info())
    }

    pub fn capture_read(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64> {
        if !self.capturing {
            return Err(STATUS_INVALID);
        }
        let Ok(off) = usize::try_from(offset) else {
            return Err(STATUS_INVALID);
        };
        let Ok(len) = usize::try_from(byte_len) else {
            return Err(STATUS_INVALID);
        };
        if len == 0 || !len.is_multiple_of(4) || len > MAX_PCM_VMO_BYTES {
            return Err(STATUS_INVALID);
        }
        let end = off.checked_add(len).ok_or(STATUS_INVALID)?;
        {
            let Some((_, ref map)) = self.pcm_vmo else {
                return Err(STATUS_INVALID);
            };
            if !map.writable() || end > map.len() {
                return Err(STATUS_INVALID);
            }
        }

        if !self.capture_loopback
            && let Some(stream_id) = self.input_stream_id
            && self.rx.is_some()
        {
            let frame_bytes = (usize::from(self.in_channels) * 2).max(2);
            let period_bytes = (PERIOD_FRAMES * frame_bytes).min(RX_DATA_MAX);
            if period_bytes > 0 {
                let mut rx_buf = [0u8; RX_DATA_MAX];
                let max_periods = len.div_ceil(period_bytes).min(MAX_RX_PERIODS_PER_READ);
                for _ in 0..max_periods {
                    if self.capture_ring.available_bytes() >= len {
                        break;
                    }
                    match self.submit_rx_period(stream_id, &mut rx_buf[..period_bytes]) {
                        Ok(()) => self.capture_ring.push_bytes(&rx_buf[..period_bytes]),
                        Err(STATUS_TIMEOUT) => break,
                        Err(err) => return Err(err),
                    }
                }
            }
        }

        let to_read = self.capture_ring.available_bytes().min(len) & !3;
        if to_read == 0 {
            return Ok((0, self.frames_captured));
        }
        let Some((_, ref mut map)) = self.pcm_vmo else {
            return Err(STATUS_INVALID);
        };
        let Some(dst) = map.as_mut_slice() else {
            return Err(STATUS_IO);
        };
        let written = self.capture_ring.read_bytes(&mut dst[off..off + to_read]);
        fence(Ordering::Release);
        let frame_bytes = if self.capture_loopback || !self.hw_capture_present {
            (usize::from(self.channels) * 2).max(4)
        } else {
            (usize::from(self.in_channels) * 2).max(2)
        };
        self.frames_captured = self
            .frames_captured
            .saturating_add((written / frame_bytes) as u64);
        Ok((written as u64, self.frames_captured))
    }

    pub fn capture_stop(&mut self) -> Result<CaptureInfo, u64> {
        if self.capturing
            && !self.capture_loopback
            && let Some(stream_id) = self.input_stream_id
        {
            let _ = self.send_ctrl_ok(&encode_pcm_cmd(VIRTIO_SND_R_PCM_STOP, stream_id));
            let _ = self.send_ctrl_ok(&encode_pcm_cmd(VIRTIO_SND_R_PCM_RELEASE, stream_id));
        }
        self.capturing = false;
        self.capture_loopback = false;
        Ok(self.capture_info())
    }

    pub fn shutdown(mut self) {
        if self.capturing && !self.capture_loopback {
            let _ = self.capture_stop();
        }
        if let Some((vmo, map)) = self.pcm_vmo.take() {
            let _ = map.unmap();
            let _ = vmo.close();
        }
        if let Some(common_bar) = self.bars[self.common_bar_idx].as_ref() {
            let _ = reset_device(common_bar, self.common_offset);
        }
        fence(Ordering::SeqCst);
        self.bars = [None, None, None, None, None, None];
        let _ = self.dev.release();
    }

    fn probe_streams(&mut self) -> Result<(), DriverError> {
        let count = self.streams.min(MAX_QUERY_STREAMS);
        let req = encode_pcm_info(0, count);
        let resp_len = 4 + (count as usize) * PCM_INFO_ENTRY_BYTES;
        let mut resp = [0u8; 4 + (MAX_QUERY_STREAMS as usize) * PCM_INFO_ENTRY_BYTES];
        self.send_ctrl(&req, &mut resp[..resp_len])
            .map_err(|_| DriverError::Hardware)?;
        let list =
            decode_pcm_info_list(&resp[..resp_len], 0, count).map_err(|_| DriverError::Protocol)?;
        let (stream_id, channels, rate_code, sample_rate) =
            select_output_stream(&list).ok_or(DriverError::Protocol)?;
        self.output_stream_id = stream_id;
        self.channels = channels;
        self.rate_code = rate_code;
        self.sample_rate = sample_rate;
        if let Some((in_id, in_ch, in_rate_code, in_rate)) = select_input_stream(&list) {
            self.input_stream_id = Some(in_id);
            self.hw_capture_present = self.rx.is_some();
            self.in_channels = in_ch;
            self.in_rate_code = in_rate_code;
            self.in_sample_rate = in_rate;
        } else {
            self.input_stream_id = None;
            self.hw_capture_present = false;
            self.in_channels = self.channels;
            self.in_rate_code = self.rate_code;
            self.in_sample_rate = self.sample_rate;
        }
        Ok(())
    }

    fn send_ctrl_ok(&mut self, req: &[u8]) -> Result<(), u64> {
        let mut resp = [0u8; 4];
        self.send_ctrl(req, &mut resp)?;
        let status = decode_status_code(&resp).map_err(|_| STATUS_IO)?;
        if status != VIRTIO_SND_S_OK {
            return Err(STATUS_IO);
        }
        Ok(())
    }

    fn send_ctrl(&mut self, req: &[u8], resp: &mut [u8]) -> Result<(), u64> {
        if req.is_empty()
            || req.len() > CTRL_REQ_MAX
            || resp.is_empty()
            || resp.len() > CTRL_RESP_MAX
        {
            return Err(STATUS_IO);
        }
        dma_copy_to(&self.ctrl.dma, CTRL_REQ_OFFSET, req)?;
        let zero = [0u8; 64];
        let mut cleared = 0usize;
        while cleared < resp.len() {
            let chunk = (resp.len() - cleared).min(zero.len());
            dma_copy_to(&self.ctrl.dma, CTRL_RESP_OFFSET + cleared, &zero[..chunk])?;
            cleared += chunk;
        }

        let dma_phys = self.ctrl.dma.phys();
        write_desc(
            &self.ctrl.dma,
            self.ctrl.layout,
            0,
            dma_phys + CTRL_REQ_OFFSET as u64,
            req.len() as u32,
            VRING_DESC_F_NEXT,
            1,
        )?;
        write_desc(
            &self.ctrl.dma,
            self.ctrl.layout,
            1,
            dma_phys + CTRL_RESP_OFFSET as u64,
            resp.len() as u32,
            VRING_DESC_F_WRITE,
            0,
        )?;

        let ring_off = self.ctrl.layout.avail_ring_offset(self.ctrl.avail_idx);
        self.ctrl.dma.write16(ring_off, 0).map_err(|_| STATUS_IO)?;
        fence(Ordering::Release);
        self.ctrl.avail_idx = self.ctrl.avail_idx.wrapping_add(1);
        self.ctrl
            .dma
            .write16(self.ctrl.layout.avail_idx_offset(), self.ctrl.avail_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);

        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(self.ctrl.doorbell, QUEUE_CONTROL)
            .map_err(|_| STATUS_IO)?;

        wait_used(&mut self.ctrl, CMD_WAIT_TICKS)?;
        dma_copy_from(&self.ctrl.dma, CTRL_RESP_OFFSET, resp)?;
        Ok(())
    }

    fn submit_tx_period(&mut self, pcm_bytes: &[u8]) -> Result<(), u64> {
        let hdr = self.output_stream_id.to_le_bytes();
        dma_copy_to(&self.tx.dma, TX_HDR_OFFSET, &hdr)?;
        dma_copy_to(&self.tx.dma, TX_DATA_OFFSET, pcm_bytes)?;
        dma_copy_to(&self.tx.dma, TX_STATUS_OFFSET, &[0u8; TX_STATUS_BYTES])?;

        let dma_phys = self.tx.dma.phys();
        write_desc(
            &self.tx.dma,
            self.tx.layout,
            0,
            dma_phys + TX_HDR_OFFSET as u64,
            TX_HDR_BYTES as u32,
            VRING_DESC_F_NEXT,
            1,
        )?;
        write_desc(
            &self.tx.dma,
            self.tx.layout,
            1,
            dma_phys + TX_DATA_OFFSET as u64,
            pcm_bytes.len() as u32,
            VRING_DESC_F_NEXT,
            2,
        )?;
        write_desc(
            &self.tx.dma,
            self.tx.layout,
            2,
            dma_phys + TX_STATUS_OFFSET as u64,
            TX_STATUS_BYTES as u32,
            VRING_DESC_F_WRITE,
            0,
        )?;

        let ring_off = self.tx.layout.avail_ring_offset(self.tx.avail_idx);
        self.tx.dma.write16(ring_off, 0).map_err(|_| STATUS_IO)?;
        fence(Ordering::Release);
        self.tx.avail_idx = self.tx.avail_idx.wrapping_add(1);
        self.tx
            .dma
            .write16(self.tx.layout.avail_idx_offset(), self.tx.avail_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);

        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(self.tx.doorbell, QUEUE_TX)
            .map_err(|_| STATUS_IO)?;

        wait_used(&mut self.tx, TX_WAIT_TICKS)?;

        let mut status_buf = [0u8; TX_STATUS_BYTES];
        dma_copy_from(&self.tx.dma, TX_STATUS_OFFSET, &mut status_buf)?;
        let status = decode_status_code(&status_buf).map_err(|_| STATUS_IO)?;
        if status != VIRTIO_SND_S_OK {
            return Err(STATUS_IO);
        }
        Ok(())
    }

    fn submit_rx_period(&mut self, stream_id: u32, pcm_out: &mut [u8]) -> Result<(), u64> {
        let rx = self.rx.as_mut().ok_or(STATUS_IO)?;
        let hdr = stream_id.to_le_bytes();
        dma_copy_to(&rx.dma, RX_HDR_OFFSET, &hdr)?;
        dma_copy_to(&rx.dma, RX_STATUS_OFFSET, &[0u8; RX_STATUS_BYTES])?;

        let dma_phys = rx.dma.phys();
        write_desc(
            &rx.dma,
            rx.layout,
            0,
            dma_phys + RX_HDR_OFFSET as u64,
            RX_HDR_BYTES as u32,
            VRING_DESC_F_NEXT,
            1,
        )?;
        write_desc(
            &rx.dma,
            rx.layout,
            1,
            dma_phys + RX_DATA_OFFSET as u64,
            pcm_out.len() as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            2,
        )?;
        write_desc(
            &rx.dma,
            rx.layout,
            2,
            dma_phys + RX_STATUS_OFFSET as u64,
            RX_STATUS_BYTES as u32,
            VRING_DESC_F_WRITE,
            0,
        )?;

        let ring_off = rx.layout.avail_ring_offset(rx.avail_idx);
        rx.dma.write16(ring_off, 0).map_err(|_| STATUS_IO)?;
        fence(Ordering::Release);
        rx.avail_idx = rx.avail_idx.wrapping_add(1);
        rx.dma
            .write16(rx.layout.avail_idx_offset(), rx.avail_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);

        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(rx.doorbell, QUEUE_RX)
            .map_err(|_| STATUS_IO)?;

        wait_used(rx, RX_WAIT_TICKS)?;

        let mut status_buf = [0u8; RX_STATUS_BYTES];
        dma_copy_from(&rx.dma, RX_STATUS_OFFSET, &mut status_buf)?;
        let status = decode_status_code(&status_buf).map_err(|_| STATUS_IO)?;
        if status != VIRTIO_SND_S_OK {
            return Err(STATUS_IO);
        }
        dma_copy_from(&rx.dma, RX_DATA_OFFSET, pcm_out)?;
        Ok(())
    }
}

fn setup_queue(
    common_bar: &MmioBar,
    common_offset: usize,
    notify_bar: &MmioBar,
    notify_cap: VirtioCapInfo,
    queue_idx: u16,
) -> Result<VirtQueueState, DriverError> {
    let dma = DmaBuffer::alloc(QUEUE_DMA_PAGES).map_err(|_| DriverError::Hardware)?;
    common_bar
        .write16(common_offset + COMMON_QUEUE_SELECT, queue_idx)
        .map_err(|_| DriverError::Hardware)?;
    let max_q = common_bar
        .read16(common_offset + COMMON_QUEUE_SIZE)
        .map_err(|_| DriverError::Hardware)?;
    let qsize = select_queue_size(max_q).ok_or(DriverError::Protocol)?;
    let layout = QueueLayout::for_size(qsize).ok_or(DriverError::Protocol)?;

    dma.write16(layout.avail_flags_offset(), VRING_AVAIL_F_NO_INTERRUPT)
        .map_err(|_| DriverError::Hardware)?;
    common_bar
        .write16(common_offset + COMMON_QUEUE_SIZE, layout.size)
        .map_err(|_| DriverError::Hardware)?;

    let dma_phys = dma.phys();
    write_mmio_u64(
        common_bar,
        common_offset + COMMON_QUEUE_DESC_LO,
        common_offset + COMMON_QUEUE_DESC_HI,
        dma_phys + layout.desc_offset as u64,
    )?;
    write_mmio_u64(
        common_bar,
        common_offset + COMMON_QUEUE_DRIVER_LO,
        common_offset + COMMON_QUEUE_DRIVER_HI,
        dma_phys + layout.avail_offset as u64,
    )?;
    write_mmio_u64(
        common_bar,
        common_offset + COMMON_QUEUE_DEVICE_LO,
        common_offset + COMMON_QUEUE_DEVICE_HI,
        dma_phys + layout.used_offset as u64,
    )?;

    let notify_off = common_bar
        .read16(common_offset + COMMON_QUEUE_NOTIFY_OFF)
        .map_err(|_| DriverError::Hardware)?;
    let doorbell = notify_doorbell_offset(
        notify_cap.offset,
        notify_cap.length,
        notify_cap.notify_off_multiplier,
        notify_off,
        notify_bar.len(),
    )
    .map_err(|_| DriverError::Protocol)?;

    common_bar
        .write16(common_offset + COMMON_QUEUE_ENABLE, 1)
        .map_err(|_| DriverError::Hardware)?;

    Ok(VirtQueueState {
        dma,
        layout,
        doorbell,
        avail_idx: 0,
        used_idx: 0,
    })
}

fn wait_used(queue: &mut VirtQueueState, max_ticks: u64) -> Result<(), u64> {
    let deadline = sdk_runtime::clock().saturating_add(max_ticks);
    let mut spins = 0usize;
    loop {
        fence(Ordering::Acquire);
        let used = queue
            .dma
            .read16(queue.layout.used_idx_offset())
            .map_err(|_| STATUS_IO)?;
        if used != queue.used_idx {
            queue.used_idx = used;
            return Ok(());
        }
        spins += 1;
        if spins >= CMD_SPIN_BUDGET {
            if sdk_runtime::clock() >= deadline {
                return Err(STATUS_TIMEOUT);
            }
            spins = 0;
        }
    }
}

fn write_desc(
    dma: &DmaBuffer,
    layout: QueueLayout,
    index: u16,
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
) -> Result<(), u64> {
    let off = layout.desc_offset(index).ok_or(STATUS_IO)?;
    dma.write64(off, addr).map_err(|_| STATUS_IO)?;
    dma.write32(off + 8, len).map_err(|_| STATUS_IO)?;
    dma.write16(off + 12, flags).map_err(|_| STATUS_IO)?;
    dma.write16(off + 14, next).map_err(|_| STATUS_IO)?;
    Ok(())
}

fn reset_device(common_bar: &MmioBar, common_offset: usize) -> Result<(), DriverError> {
    common_bar
        .write8(common_offset + COMMON_DEVICE_STATUS, STATUS_RESET)
        .map_err(|_| DriverError::Hardware)?;
    for _ in 0..RESET_POLL_BUDGET {
        if common_bar
            .read8(common_offset + COMMON_DEVICE_STATUS)
            .map_err(|_| DriverError::Hardware)?
            == 0
        {
            return Ok(());
        }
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

fn valid_cap(info: &hw::PciDeviceInfo, cap: VirtioCapInfo, min_len: u32) -> bool {
    let idx = usize::from(cap.bar);
    if idx >= MAX_BARS || cap.length < min_len {
        return false;
    }
    let bar = info.bars[idx];
    if !bar.is_mmio() {
        return false;
    }
    u64::from(cap.offset)
        .checked_add(u64::from(cap.length))
        .is_some_and(|end| end <= bar.size)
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
