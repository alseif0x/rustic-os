// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 `virtio-gpu` (`1AF4:1050`) 2D scanout driver.
//!
//! Uses exclusively `rustic_sdk::hw::{PciDevice, MmioBar, DmaBuffer}` under
//! `#![forbid(unsafe_code)]`.

use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MAX_BARS, MmioBar, PciDevice,
        VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG, VirtioCapInfo,
    },
    runtime as sdk_runtime,
};

use crate::protocol::{
    CMD_REQ_MAX, CMD_REQ_OFFSET, CMD_RESP_MAX, CMD_RESP_OFFSET, COMMON_CFG_MIN_LEN,
    COMMON_DEVICE_FEATURE, COMMON_DEVICE_FEATURE_SELECT, COMMON_DEVICE_STATUS,
    COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT, COMMON_NUM_QUEUES, COMMON_QUEUE_DESC_HI,
    COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO, COMMON_QUEUE_DRIVER_HI,
    COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE, COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT,
    COMMON_QUEUE_SIZE, CTRL_DMA_PAGES, CTRL_HDR_BYTES, DISPLAY_INFO_RESP_BYTES, DisplayInfo,
    MAX_BACKING_CHUNKS, MAX_PCI_SCAN_INDEX, PAGE_BYTES, PRIMARY_RESOURCE_ID, PRIMARY_SCANOUT_ID,
    QUEUE_CONTROL, QueueLayout, Rect, STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK,
    STATUS_FAILED, STATUS_FEATURES_OK, STATUS_IO, STATUS_RESET, STATUS_TIMEOUT,
    VIRTIO_GPU_DEVICE_ID, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VIRTIO_GPU_RESP_OK_NODATA,
    VIRTIO_VENDOR_ID, VRING_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
    decode_display_info, decode_resp_type, encode_get_display_info, encode_resource_attach_backing,
    encode_resource_create_2d, encode_resource_flush, encode_resource_unref, encode_set_scanout,
    encode_transfer_to_host_2d, negotiate_features, notify_doorbell_offset, select_queue_size,
};

const RESET_POLL_BUDGET: usize = 500_000;
const CMD_SPIN_BUDGET: usize = 300_000;
const CMD_WAIT_TICKS: u64 = 250;
const CHUNK_MAX_PAGES: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

struct BackingChunk {
    dma: DmaBuffer,
    byte_offset: usize,
    byte_len: usize,
}

pub struct VirtioGpuDriver {
    dev: PciDevice,
    bars: [Option<MmioBar>; MAX_BARS],
    common_bar_idx: usize,
    common_offset: usize,
    notify_bar_idx: usize,
    ctrl_dma: DmaBuffer,
    layout: QueueLayout,
    doorbell: usize,
    avail_idx: u16,
    used_idx: u16,
    backing: Vec<BackingChunk>,
    info: DisplayInfo,
    flushes: u64,
}

impl VirtioGpuDriver {
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(VIRTIO_VENDOR_ID, VIRTIO_GPU_DEVICE_ID, index) {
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
        let (Some(common_cap), Some(notify_cap)) = (
            info.find_virtio_cap(VIRTIO_PCI_CAP_COMMON_CFG),
            info.find_virtio_cap(VIRTIO_PCI_CAP_NOTIFY_CFG),
        ) else {
            let _ = dev.release();
            return Err(DriverError::Protocol);
        };
        if !valid_cap(&info, common_cap, COMMON_CFG_MIN_LEN) || !valid_cap(&info, notify_cap, 2) {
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

        let setup = (|| -> Result<(DmaBuffer, QueueLayout, usize), DriverError> {
            let common_bar = bars[common_bar_idx].as_ref().ok_or(DriverError::Protocol)?;
            let notify_bar = bars[notify_bar_idx].as_ref().ok_or(DriverError::Protocol)?;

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

            if common_bar
                .read16(common_offset + COMMON_NUM_QUEUES)
                .map_err(|_| DriverError::Hardware)?
                < 1
            {
                return Err(DriverError::Protocol);
            }

            let ctrl_dma = DmaBuffer::alloc(CTRL_DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            common_bar
                .write16(common_offset + COMMON_QUEUE_SELECT, QUEUE_CONTROL)
                .map_err(|_| DriverError::Hardware)?;
            let max_q = common_bar
                .read16(common_offset + COMMON_QUEUE_SIZE)
                .map_err(|_| DriverError::Hardware)?;
            let qsize = select_queue_size(max_q).ok_or(DriverError::Protocol)?;
            let layout = QueueLayout::for_size(qsize).ok_or(DriverError::Protocol)?;

            ctrl_dma
                .write16(layout.avail_flags_offset(), VRING_AVAIL_F_NO_INTERRUPT)
                .map_err(|_| DriverError::Hardware)?;
            common_bar
                .write16(common_offset + COMMON_QUEUE_SIZE, layout.size)
                .map_err(|_| DriverError::Hardware)?;

            let dma_phys = ctrl_dma.phys();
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

            Ok((ctrl_dma, layout, doorbell))
        })();

        let (ctrl_dma, layout, doorbell) = match setup {
            Ok(parts) => parts,
            Err(err) => {
                if let Some(common_bar) = bars[common_bar_idx].as_ref() {
                    let _ = reset_device(common_bar, common_offset);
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
            ctrl_dma,
            layout,
            doorbell,
            avail_idx: 0,
            used_idx: 0,
            backing: Vec::new(),
            info: DisplayInfo {
                width: 0,
                height: 0,
                stride: 0,
                format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                scanout_count: 0,
            },
            flushes: 0,
        };

        if let Err(err) = driver.configure_2d_scanout() {
            driver.shutdown();
            return Err(err);
        }

        Ok(driver)
    }

    fn configure_2d_scanout(&mut self) -> Result<(), DriverError> {
        // 1. GET_DISPLAY_INFO
        let mut resp = [0u8; DISPLAY_INFO_RESP_BYTES];
        self.send_ctrl(&encode_get_display_info(), &mut resp)
            .map_err(|_| DriverError::Hardware)?;
        let (width, height, scanout_count) =
            decode_display_info(&resp).map_err(|_| DriverError::Protocol)?;
        let stride = width.checked_mul(4).ok_or(DriverError::Protocol)?;
        let total_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or(DriverError::Protocol)?;

        // 2. Allocate contiguous DMA backing chunks covering `total_bytes`.
        let mut remaining_pages = (total_bytes as u64).div_ceil(PAGE_BYTES as u64);
        let mut cur_offset = 0usize;
        let mut entries = Vec::new();
        while remaining_pages > 0 {
            if self.backing.len() >= MAX_BACKING_CHUNKS {
                return Err(DriverError::Hardware);
            }
            let pages = remaining_pages.min(CHUNK_MAX_PAGES);
            let dma = DmaBuffer::alloc(pages).map_err(|_| DriverError::Hardware)?;
            let chunk_bytes = ((pages as usize) * PAGE_BYTES).min(total_bytes - cur_offset);
            entries.push((dma.phys(), chunk_bytes as u32));
            self.backing.push(BackingChunk {
                dma,
                byte_offset: cur_offset,
                byte_len: chunk_bytes,
            });
            cur_offset += chunk_bytes;
            remaining_pages -= pages;
        }

        // 3. RESOURCE_CREATE_2D
        let mut ack = [0u8; CTRL_HDR_BYTES];
        self.send_ctrl(
            &encode_resource_create_2d(
                PRIMARY_RESOURCE_ID,
                VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                width,
                height,
            ),
            &mut ack,
        )
        .map_err(|_| DriverError::Hardware)?;
        if decode_resp_type(&ack).map_err(|_| DriverError::Protocol)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(DriverError::Protocol);
        }

        // 4. RESOURCE_ATTACH_BACKING
        self.send_ctrl(
            &encode_resource_attach_backing(PRIMARY_RESOURCE_ID, &entries),
            &mut ack,
        )
        .map_err(|_| DriverError::Hardware)?;
        if decode_resp_type(&ack).map_err(|_| DriverError::Protocol)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(DriverError::Protocol);
        }

        // 5. SET_SCANOUT
        let full = Rect {
            x: 0,
            y: 0,
            width,
            height,
        };
        self.send_ctrl(
            &encode_set_scanout(PRIMARY_SCANOUT_ID, PRIMARY_RESOURCE_ID, full),
            &mut ack,
        )
        .map_err(|_| DriverError::Hardware)?;
        if decode_resp_type(&ack).map_err(|_| DriverError::Protocol)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(DriverError::Protocol);
        }

        self.info = DisplayInfo {
            width,
            height,
            stride,
            format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            scanout_count,
        };
        Ok(())
    }

    pub const fn info(&self) -> DisplayInfo {
        self.info
    }

    pub fn present(&mut self, rect: Rect, pixels: &[u8]) -> Result<u64, u64> {
        let fb_stride = self.info.stride as usize;
        let row_bytes = (rect.width as usize) * 4;
        for row in 0..(rect.height as usize) {
            let src_start = row * row_bytes;
            let dst_off = ((rect.y as usize) + row) * fb_stride + (rect.x as usize) * 4;
            self.write_backing(dst_off, &pixels[src_start..src_start + row_bytes])?;
        }

        let offset = (u64::from(rect.y) * u64::from(self.info.width) + u64::from(rect.x)) * 4;
        let mut ack = [0u8; CTRL_HDR_BYTES];
        self.send_ctrl(
            &encode_transfer_to_host_2d(PRIMARY_RESOURCE_ID, rect, offset),
            &mut ack,
        )?;
        if decode_resp_type(&ack).map_err(|_| STATUS_IO)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(STATUS_IO);
        }
        self.send_ctrl(&encode_resource_flush(PRIMARY_RESOURCE_ID, rect), &mut ack)?;
        if decode_resp_type(&ack).map_err(|_| STATUS_IO)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(STATUS_IO);
        }
        self.flushes = self.flushes.saturating_add(1);
        Ok(self.flushes)
    }

    fn write_backing(&self, mut dst_off: usize, mut src: &[u8]) -> Result<(), u64> {
        while !src.is_empty() {
            let Some(chunk) = self
                .backing
                .iter()
                .find(|c| dst_off >= c.byte_offset && dst_off < c.byte_offset + c.byte_len)
            else {
                return Err(STATUS_IO);
            };
            let rel = dst_off - chunk.byte_offset;
            let take = src.len().min(chunk.byte_len - rel);
            dma_copy_to(&chunk.dma, rel, &src[..take])?;
            dst_off += take;
            src = &src[take..];
        }
        Ok(())
    }

    fn send_ctrl(&mut self, req: &[u8], resp: &mut [u8]) -> Result<(), u64> {
        if req.len() > CMD_REQ_MAX || resp.len() > CMD_RESP_MAX {
            return Err(STATUS_IO);
        }
        dma_copy_to(&self.ctrl_dma, CMD_REQ_OFFSET, req)?;
        // Clear response header before dispatch.
        for off in (0..CTRL_HDR_BYTES).step_by(8) {
            self.ctrl_dma
                .write64(CMD_RESP_OFFSET + off, 0)
                .map_err(|_| STATUS_IO)?;
        }

        let dma_phys = self.ctrl_dma.phys();
        let d0 = self.layout.desc_offset(0).ok_or(STATUS_IO)?;
        let d1 = self.layout.desc_offset(1).ok_or(STATUS_IO)?;

        // Desc 0: device-readable request chained to Desc 1.
        self.ctrl_dma
            .write64(d0, dma_phys + CMD_REQ_OFFSET as u64)
            .map_err(|_| STATUS_IO)?;
        self.ctrl_dma
            .write32(d0 + 8, req.len() as u32)
            .map_err(|_| STATUS_IO)?;
        self.ctrl_dma
            .write16(d0 + 12, VRING_DESC_F_NEXT)
            .map_err(|_| STATUS_IO)?;
        self.ctrl_dma.write16(d0 + 14, 1).map_err(|_| STATUS_IO)?;

        // Desc 1: device-writable response.
        self.ctrl_dma
            .write64(d1, dma_phys + CMD_RESP_OFFSET as u64)
            .map_err(|_| STATUS_IO)?;
        self.ctrl_dma
            .write32(d1 + 8, resp.len() as u32)
            .map_err(|_| STATUS_IO)?;
        self.ctrl_dma
            .write16(d1 + 12, VRING_DESC_F_WRITE)
            .map_err(|_| STATUS_IO)?;
        self.ctrl_dma.write16(d1 + 14, 0).map_err(|_| STATUS_IO)?;

        self.ctrl_dma
            .write16(self.layout.avail_ring_offset(self.avail_idx), 0)
            .map_err(|_| STATUS_IO)?;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        fence(Ordering::SeqCst);
        self.ctrl_dma
            .write16(self.layout.avail_idx_offset(), self.avail_idx)
            .map_err(|_| STATUS_IO)?;
        fence(Ordering::SeqCst);

        let notify_bar = self.bars[self.notify_bar_idx].as_ref().ok_or(STATUS_IO)?;
        notify_bar
            .write16(self.doorbell, QUEUE_CONTROL)
            .map_err(|_| STATUS_IO)?;

        let expected = self.used_idx.wrapping_add(1);
        let mut done = false;
        for _ in 0..CMD_SPIN_BUDGET {
            let observed = self
                .ctrl_dma
                .read16(self.layout.used_idx_offset())
                .map_err(|_| STATUS_IO)?;
            if observed == expected {
                done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !done {
            let deadline = sdk_runtime::clock().saturating_add(CMD_WAIT_TICKS);
            while sdk_runtime::clock() < deadline {
                let observed = self
                    .ctrl_dma
                    .read16(self.layout.used_idx_offset())
                    .map_err(|_| STATUS_IO)?;
                if observed == expected {
                    done = true;
                    break;
                }
                core::hint::spin_loop();
            }
        }
        if !done {
            return Err(STATUS_TIMEOUT);
        }
        fence(Ordering::SeqCst);
        self.used_idx = expected;
        dma_copy_from(&self.ctrl_dma, CMD_RESP_OFFSET, resp)
    }

    pub fn shutdown(mut self) {
        if self.info.width > 0 {
            let mut ack = [0u8; CTRL_HDR_BYTES];
            let empty = Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            };
            let _ = self.send_ctrl(&encode_set_scanout(PRIMARY_SCANOUT_ID, 0, empty), &mut ack);
            let _ = self.send_ctrl(&encode_resource_unref(PRIMARY_RESOURCE_ID), &mut ack);
        }
        if let Some(common_bar) = self.bars[self.common_bar_idx].as_ref() {
            let _ = reset_device(common_bar, self.common_offset);
        }
        fence(Ordering::SeqCst);
        self.backing.clear();
        self.bars = [None, None, None, None, None, None];
        let _ = self.dev.release();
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
        if common_bar
            .read8(common_offset + COMMON_DEVICE_STATUS)
            .map_err(|_| DriverError::Hardware)?
            == STATUS_RESET
        {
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
