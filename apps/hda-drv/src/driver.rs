// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 Intel HDA hardware driver (BAR0 MMIO + CORB/RIRB + OSD0 BDL DMA).

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::{hw as hw_abi, ipc as ipc_abi},
    hw::{self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    ipc::{Endpoint, Message},
    runtime,
    vmo::{Vmo, VmoMapping},
};

use crate::protocol::{
    BDL_OFFSET, CORB_OFFSET, CORBCTL_RUN, CORBRP_RST, CaptureInfo, CaptureRing, DEFAULT_CHANNELS,
    DEFAULT_SAMPLE_RATE, DEFAULT_VOLUME_PCT, GCTL_CRST, HDA_DMA_PAGES, HDA_FMT_48K_S16_STEREO,
    HdaCaps, ICS_ICB, ICS_IRV, MAX_PCI_SCAN_INDEX, MAX_PCM_VMO_BYTES, MAX_TONE_DURATION_MS,
    MAX_TONE_FREQ_HZ, MIN_TONE_DURATION_MS, MIN_TONE_FREQ_HZ, PARAM_VENDOR_ID, PCI_CLASS_HDA,
    PCM_BUF_BYTES, PCM_BUF0_OFFSET, PCM_BUF1_OFFSET, PCM_TOTAL_BYTES, REG_CORBCTL, REG_CORBLBASE,
    REG_CORBRP, REG_CORBSIZE, REG_CORBUBASE, REG_CORBWP, REG_GCAP, REG_GCTL, REG_ICS, REG_ICW,
    REG_INTCTL, REG_IRR, REG_RINTCNT, REG_RIRBCTL, REG_RIRBLBASE, REG_RIRBSIZE, REG_RIRBUBASE,
    REG_RIRBWP, REG_STATESTS, RIRB_OFFSET, RIRBCTL_DMAEN, RIRBWP_RST, Reply, Request, SD_BDPL,
    SD_BDPU, SD_CBL, SD_CTL, SD_FMT, SD_LVI, SD_STS, SDCTL_IOCE, SDCTL_RUN, SDCTL_SRST,
    SDSTS_CLEAR_ALL, STATUS_INVALID, STATUS_IO, VERB_GET_PARAMETER, VERB_SET_POWER_STATE,
    encode_bdl_entry, encode_verb, scale_pcm_s16_volume, synthesize_tone_s16_stereo,
};

const POLL_BUDGET: usize = 200_000;
const IDLE_WAIT_TICKS: u64 = 10;

pub struct HdaDriver {
    dev: PciDevice,
    bar: MmioBar,
    dma: DmaBuffer,
    caps: HdaCaps,
    osd_off: usize,
    codec_count: u32,
    primary_codec: u8,
    codec_vendor_id: u32,
    corb_wp: u16,
    rirb_rp: u16,
    volume_pct: u8,
    tones_played: u64,
    capturing: bool,
    capture_loopback: bool,
    frames_captured: u64,
    capture_ring: CaptureRing,
    pcm_vmo: Option<(Vmo, VmoMapping)>,
}

impl HdaDriver {
    pub fn open() -> Result<Self, u64> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(hw_abi::PCI_MATCH_CLASS, PCI_CLASS_HDA, index) {
                Ok(d) => d,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            if let Ok(driver) = Self::init_device(dev) {
                return Ok(driver);
            }
        }
        Err(STATUS_IO)
    }

    fn init_device(dev: PciDevice) -> Result<Self, u64> {
        if dev
            .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
            .is_err()
        {
            let _ = dev.release();
            return Err(STATUS_IO);
        }
        let Ok(bar) = dev.map_bar(0) else {
            let _ = dev.release();
            return Err(STATUS_IO);
        };
        let Ok(gcap) = bar.read16(REG_GCAP) else {
            let _ = dev.release();
            return Err(STATUS_IO);
        };
        let caps = HdaCaps::decode(gcap);
        if caps.oss == 0 {
            let _ = dev.release();
            return Err(STATUS_IO);
        }

        // 1. Assert then deassert HDA Controller Reset (GCTL.CRST).
        let _ = bar.write32(REG_GCTL, 0);
        for _ in 0..POLL_BUDGET {
            if bar.read32(REG_GCTL).unwrap_or(1) & GCTL_CRST == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let _ = bar.write32(REG_GCTL, GCTL_CRST);
        let mut reset_ok = false;
        for _ in 0..POLL_BUDGET {
            if bar.read32(REG_GCTL).unwrap_or(0) & GCTL_CRST != 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            let _ = dev.release();
            return Err(STATUS_IO);
        }

        // Wait briefly for codecs to assert STATESTS presence bits.
        let wait_until = runtime::clock().saturating_add(2);
        while runtime::clock() < wait_until {
            if bar.read16(REG_STATESTS).unwrap_or(0) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let statests = bar.read16(REG_STATESTS).unwrap_or(0);
        let mut codec_count = 0u32;
        let mut primary_codec = 0u8;
        let mut found_primary = false;
        for cad in 0..15u8 {
            if statests & (1u16 << cad) != 0 {
                if !found_primary {
                    primary_codec = cad;
                    found_primary = true;
                }
                codec_count += 1;
            }
        }
        // Disable legacy interrupts cleanly; driver operates synchronously in Ring 3.
        let _ = bar.write32(REG_INTCTL, 0);

        let Ok(dma) = DmaBuffer::alloc(HDA_DMA_PAGES) else {
            let _ = dev.release();
            return Err(STATUS_IO);
        };

        let mut driver = Self {
            dev,
            bar,
            dma,
            caps,
            osd_off: caps.first_output_stream_offset(),
            codec_count,
            primary_codec,
            codec_vendor_id: 0,
            corb_wp: 0,
            rirb_rp: 0,
            volume_pct: DEFAULT_VOLUME_PCT,
            tones_played: 0,
            capturing: false,
            capture_loopback: false,
            frames_captured: 0,
            capture_ring: CaptureRing::new(),
            pcm_vmo: None,
        };

        driver.setup_corb_rirb();
        if driver.codec_count > 0 {
            let verb = encode_verb(driver.primary_codec, 0, VERB_GET_PARAMETER, PARAM_VENDOR_ID);
            driver.codec_vendor_id = driver.send_verb(verb).unwrap_or(0);
            // Power up AFG node 1 to D0 best-effort.
            let pwr = encode_verb(driver.primary_codec, 1, VERB_SET_POWER_STATE, 0);
            let _ = driver.send_verb(pwr);
        }
        driver.setup_output_stream();

        Ok(driver)
    }

    fn setup_corb_rirb(&mut self) {
        let phys = self.dma.phys();
        // Stop CORB & RIRB DMA before reprogramming base addresses.
        let _ = self.bar.write8(REG_CORBCTL, 0);
        let _ = self.bar.write8(REG_RIRBCTL, 0);
        for _ in 0..10_000 {
            if (self.bar.read8(REG_CORBCTL).unwrap_or(0) & CORBCTL_RUN) == 0
                && (self.bar.read8(REG_RIRBCTL).unwrap_or(0) & RIRBCTL_DMAEN) == 0
            {
                break;
            }
            core::hint::spin_loop();
        }

        let corb_phys = phys + CORB_OFFSET as u64;
        let rirb_phys = phys + RIRB_OFFSET as u64;
        let _ = self.bar.write32(REG_CORBLBASE, corb_phys as u32);
        let _ = self.bar.write32(REG_CORBUBASE, (corb_phys >> 32) as u32);
        let _ = self.bar.write32(REG_RIRBLBASE, rirb_phys as u32);
        let _ = self.bar.write32(REG_RIRBUBASE, (rirb_phys >> 32) as u32);

        // Select 256-entry CORB & RIRB size (encoding 0x02) if supported.
        let corb_sz = self.bar.read8(REG_CORBSIZE).unwrap_or(0);
        if corb_sz & 0x40 != 0 {
            let _ = self.bar.write8(REG_CORBSIZE, (corb_sz & !0x03) | 0x02);
        }
        let rirb_sz = self.bar.read8(REG_RIRBSIZE).unwrap_or(0);
        if rirb_sz & 0x40 != 0 {
            let _ = self.bar.write8(REG_RIRBSIZE, (rirb_sz & !0x03) | 0x02);
        }

        // Reset CORB read pointer & RIRB write pointer.
        let _ = self.bar.write16(REG_CORBRP, CORBRP_RST);
        for _ in 0..10_000 {
            if self.bar.read16(REG_CORBRP).unwrap_or(0) & CORBRP_RST != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let _ = self.bar.write16(REG_CORBRP, 0);
        let _ = self.bar.write16(REG_CORBWP, 0);
        let _ = self.bar.write16(REG_RIRBWP, RIRBWP_RST);
        let _ = self.bar.write16(REG_RINTCNT, 1);

        fence(Ordering::SeqCst);
        let _ = self.bar.write8(REG_CORBCTL, CORBCTL_RUN);
        let _ = self.bar.write8(REG_RIRBCTL, RIRBCTL_DMAEN);
        self.corb_wp = 0;
        self.rirb_rp = 0;
    }

    fn send_verb(&mut self, verb: u32) -> Option<u32> {
        // Primary path: CORB/RIRB DMA ring (exercises real Intel VT-d IOMMU DMA!).
        let next_wp = (self.corb_wp + 1) & 0xFF;
        if self
            .dma
            .write32(CORB_OFFSET + (next_wp as usize) * 4, verb)
            .is_ok()
        {
            fence(Ordering::SeqCst);
            let prev_rirb_wp = self.bar.read16(REG_RIRBWP).unwrap_or(0) & 0xFF;
            let _ = self.bar.write16(REG_CORBWP, next_wp);
            self.corb_wp = next_wp;
            for _ in 0..POLL_BUDGET {
                let cur_wp = self.bar.read16(REG_RIRBWP).unwrap_or(0) & 0xFF;
                if cur_wp != prev_rirb_wp {
                    self.rirb_rp = cur_wp;
                    fence(Ordering::SeqCst);
                    if let Ok(resp) = self.dma.read32(RIRB_OFFSET + (cur_wp as usize) * 8) {
                        return Some(resp);
                    }
                }
                core::hint::spin_loop();
            }
        }

        // Fallback path: Immediate Command Interface (`ICW`/`IRR`/`ICS`).
        let _ = self.bar.write16(REG_ICS, ICS_IRV);
        let _ = self.bar.write32(REG_ICW, verb);
        let _ = self.bar.write16(REG_ICS, ICS_ICB);
        for _ in 0..POLL_BUDGET {
            let ics = self.bar.read16(REG_ICS).unwrap_or(0);
            if ics & ICS_ICB == 0 && ics & ICS_IRV != 0 {
                let resp = self.bar.read32(REG_IRR).ok();
                let _ = self.bar.write16(REG_ICS, ICS_IRV);
                return resp;
            }
            core::hint::spin_loop();
        }
        None
    }

    fn setup_output_stream(&mut self) {
        let base = self.osd_off;
        // Stop and reset Output Stream Descriptor 0.
        let _ = self.bar.write32(base + SD_CTL, 0);
        let _ = self.bar.write32(base + SD_CTL, SDCTL_SRST);
        for _ in 0..50_000 {
            if self.bar.read32(base + SD_CTL).unwrap_or(0) & SDCTL_SRST != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let _ = self.bar.write32(base + SD_CTL, 0);
        for _ in 0..50_000 {
            if self.bar.read32(base + SD_CTL).unwrap_or(1) & SDCTL_SRST == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let _ = self.bar.write8(base + SD_STS, SDSTS_CLEAR_ALL);

        // Populate 2-entry BDL pointing to PCM_BUF0 and PCM_BUF1.
        let phys = self.dma.phys();
        let e0 = encode_bdl_entry(phys + PCM_BUF0_OFFSET as u64, PCM_BUF_BYTES as u32, false);
        let e1 = encode_bdl_entry(phys + PCM_BUF1_OFFSET as u64, PCM_BUF_BYTES as u32, true);
        for (idx, b) in e0.iter().enumerate() {
            let _ = self.dma.write8(BDL_OFFSET + idx, *b);
        }
        for (idx, b) in e1.iter().enumerate() {
            let _ = self.dma.write8(BDL_OFFSET + 16 + idx, *b);
        }
        fence(Ordering::SeqCst);

        let bdl_phys = phys + BDL_OFFSET as u64;
        // Assign stream tag 1 (bits 23..20 of SD_CTL).
        let _ = self.bar.write32(base + SD_CTL, 1u32 << 20);
        let _ = self.bar.write32(base + SD_CBL, PCM_TOTAL_BYTES as u32);
        let _ = self.bar.write16(base + SD_LVI, 1);
        let _ = self.bar.write16(base + SD_FMT, HDA_FMT_48K_S16_STEREO);
        let _ = self.bar.write32(base + SD_BDPL, bdl_phys as u32);
        let _ = self.bar.write32(base + SD_BDPU, (bdl_phys >> 32) as u32);
    }

    fn play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<u64, u64> {
        if !(MIN_TONE_FREQ_HZ..=MAX_TONE_FREQ_HZ).contains(&freq_hz)
            || !(MIN_TONE_DURATION_MS..=MAX_TONE_DURATION_MS).contains(&duration_ms)
        {
            return Err(STATUS_INVALID);
        }
        let frames = PCM_TOTAL_BYTES / 4;
        let samples =
            synthesize_tone_s16_stereo(freq_hz, DEFAULT_SAMPLE_RATE, frames, self.volume_pct);
        for (idx, b) in samples.iter().enumerate() {
            if self.dma.write8(PCM_BUF0_OFFSET + idx, *b).is_err() {
                return Err(STATUS_IO);
            }
        }
        fence(Ordering::SeqCst);

        let base = self.osd_off;
        let _ = self.bar.write8(base + SD_STS, SDSTS_CLEAR_ALL);
        let _ = self
            .bar
            .write32(base + SD_CTL, (1u32 << 20) | SDCTL_IOCE | SDCTL_RUN);

        // Wait bounded ticks for DMA transfer progress, then stop cleanly.
        let deadline = runtime::clock().saturating_add(4);
        while runtime::clock() < deadline {
            if self.bar.read8(base + SD_STS).unwrap_or(0) & 0x04 != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let _ = self.bar.write32(base + SD_CTL, 1u32 << 20);
        let _ = self.bar.write8(base + SD_STS, SDSTS_CLEAR_ALL);

        if self.capturing && self.capture_loopback {
            self.capture_ring.push_bytes(&samples);
        }
        self.tones_played = self.tones_played.saturating_add(1);
        Ok(frames as u64)
    }

    fn attach_vmo(&mut self, handle: u64, bytes: u64) -> Result<(), u64> {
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

    fn play_pcm(&mut self, offset: u64, byte_len: u64) -> Result<u64, u64> {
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

        let mut chunk_buf = [0u8; PCM_TOTAL_BYTES];
        let mut cursor = 0usize;
        let mut total_frames = 0u64;
        let base = self.osd_off;

        while cursor < len {
            let chunk = (len - cursor).min(PCM_TOTAL_BYTES);
            {
                let Some((_, ref map)) = self.pcm_vmo else {
                    return Err(STATUS_INVALID);
                };
                let src = &map.as_slice()[off + cursor..off + cursor + chunk];
                scale_pcm_s16_volume(src, self.volume_pct, &mut chunk_buf);
            }
            for (idx, b) in chunk_buf.iter().enumerate() {
                if self.dma.write8(PCM_BUF0_OFFSET + idx, *b).is_err() {
                    return Err(STATUS_IO);
                }
            }
            fence(Ordering::SeqCst);

            let _ = self.bar.write8(base + SD_STS, SDSTS_CLEAR_ALL);
            let _ = self
                .bar
                .write32(base + SD_CTL, (1u32 << 20) | SDCTL_IOCE | SDCTL_RUN);
            let deadline = runtime::clock().saturating_add(4);
            while runtime::clock() < deadline {
                if self.bar.read8(base + SD_STS).unwrap_or(0) & 0x04 != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            let _ = self.bar.write32(base + SD_CTL, 1u32 << 20);
            let _ = self.bar.write8(base + SD_STS, SDSTS_CLEAR_ALL);

            if self.capturing && self.capture_loopback {
                self.capture_ring.push_bytes(&chunk_buf[..chunk]);
            }
            cursor += chunk;
            total_frames += (chunk / 4) as u64;
        }

        self.tones_played = self.tones_played.saturating_add(1);
        Ok(total_frames)
    }

    fn capture_info(&self) -> CaptureInfo {
        CaptureInfo {
            input_stream_id: 0,
            hw_capture_present: self.caps.iss > 0,
            capturing: self.capturing,
            loopback: self.capture_loopback,
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            frames_captured: self.frames_captured,
            available_bytes: self.capture_ring.available_bytes() as u32,
        }
    }

    fn capture_start(&mut self, loopback: bool) -> Result<CaptureInfo, u64> {
        if !loopback && self.caps.iss == 0 {
            return Err(STATUS_IO);
        }
        self.capture_ring.clear();
        self.capturing = true;
        self.capture_loopback = loopback;
        Ok(self.capture_info())
    }

    fn capture_read(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64> {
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
        let Some((_, ref mut map)) = self.pcm_vmo else {
            return Err(STATUS_INVALID);
        };
        if !map.writable() || end > map.len() {
            return Err(STATUS_INVALID);
        }
        let to_read = self.capture_ring.available_bytes().min(len) & !3;
        if to_read == 0 {
            return Ok((0, self.frames_captured));
        }
        let Some(dst) = map.as_mut_slice() else {
            return Err(STATUS_IO);
        };
        let written = self.capture_ring.read_bytes(&mut dst[off..off + to_read]);
        fence(Ordering::Release);
        self.frames_captured = self.frames_captured.saturating_add((written / 4) as u64);
        Ok((written as u64, self.frames_captured))
    }

    fn capture_stop(&mut self) -> Result<CaptureInfo, u64> {
        self.capturing = false;
        self.capture_loopback = false;
        Ok(self.capture_info())
    }

    fn shutdown(mut self) {
        if let Some((vmo, map)) = self.pcm_vmo.take() {
            let _ = map.unmap();
            let _ = vmo.close();
        }
        let _ = self.bar.write32(self.osd_off + SD_CTL, 0);
        let _ = self.bar.write8(REG_CORBCTL, 0);
        let _ = self.bar.write8(REG_RIRBCTL, 0);
        let _ = self.bar.write32(REG_GCTL, 0);
        let _ = self.dev.release();
    }
}

fn send_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: Reply,
) -> Result<(), rustic_sdk::Error> {
    let msg = Message::new(correlation, &reply.encode())?;
    loop {
        match endpoint.send(&msg) {
            Ok(()) => return Ok(()),
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                runtime::wait_set(&[endpoint.token()], 1)
                    .map_err(|_| rustic_sdk::Error::Protocol)?;
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn run(client_channel: u64, client_pid: u64) -> u64 {
    if client_channel == 0 {
        return 1;
    }
    let endpoint = Endpoint::from_bootstrap(client_channel);
    let Ok(mut driver) = HdaDriver::open() else {
        let _ = endpoint.close();
        return 2;
    };

    let wait_token = endpoint.token();
    loop {
        let msg = match endpoint.receive() {
            Ok(m) => m,
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                if runtime::wait_set(&[wait_token], IDLE_WAIT_TICKS).is_ok() {
                    continue;
                }
                break;
            }
            Err(_) => break,
        };
        let corr = msg.correlation();
        if client_pid != 0 && msg.sender() != client_pid {
            if send_reply(&endpoint, corr, Reply::error(STATUS_INVALID)).is_err() {
                break;
            }
            continue;
        }
        let req = match Request::decode(msg.payload()) {
            Ok(r) => r,
            Err(st) => {
                if send_reply(&endpoint, corr, Reply::error(st)).is_err() {
                    break;
                }
                continue;
            }
        };
        match req {
            Request::Info => {
                let reply = Reply::info(
                    u32::from(driver.caps.oss),
                    driver.codec_count,
                    driver.volume_pct,
                    DEFAULT_SAMPLE_RATE,
                    DEFAULT_CHANNELS,
                    driver.tones_played,
                    driver.codec_vendor_id,
                );
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::SetVolume { level_pct } => {
                let reply = if level_pct <= 100 {
                    driver.volume_pct = level_pct as u8;
                    Reply::volume(driver.volume_pct)
                } else {
                    Reply::error(STATUS_INVALID)
                };
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::PlayTone {
                freq_hz,
                duration_ms,
            } => {
                let reply = match driver.play_tone(freq_hz, duration_ms) {
                    Ok(frames) => Reply::tone_played(frames, driver.tones_played),
                    Err(st) => Reply::error(st),
                };
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::AttachVmo { handle, bytes } => {
                let reply = match driver.attach_vmo(handle, bytes) {
                    Ok(()) => Reply::ok(),
                    Err(st) => Reply::error(st),
                };
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::PlayPcm { offset, byte_len } => {
                let reply = match driver.play_pcm(offset, byte_len) {
                    Ok(frames) => Reply::tone_played(frames, driver.tones_played),
                    Err(st) => Reply::error(st),
                };
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::CaptureInfo => {
                let reply = Reply::capture_info(driver.capture_info());
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::CaptureStart { loopback } => {
                let reply = match driver.capture_start(loopback) {
                    Ok(info) => Reply::capture_info(info),
                    Err(st) => Reply::error(st),
                };
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::CaptureRead { offset, byte_len } => {
                let reply = match driver.capture_read(offset, byte_len) {
                    Ok((bytes_written, frames_captured)) => {
                        Reply::capture_read(bytes_written, frames_captured)
                    }
                    Err(st) => Reply::error(st),
                };
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::CaptureStop => {
                let reply = match driver.capture_stop() {
                    Ok(info) => Reply::capture_info(info),
                    Err(st) => Reply::error(st),
                };
                if send_reply(&endpoint, corr, reply).is_err() {
                    break;
                }
            }
            Request::Exit => {
                driver.shutdown();
                let _ = send_reply(&endpoint, corr, Reply::ok());
                let _ = endpoint.close();
                return 0;
            }
        }
    }

    driver.shutdown();
    let _ = endpoint.close();
    0
}
