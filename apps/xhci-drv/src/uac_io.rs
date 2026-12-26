// SPDX-License-Identifier: Apache-2.0
//! Runtime xHCI USB Audio Class 1.0 (`UAC 1.0`) Isochronous OUT streaming engine
//! for `apps/xhci-drv` (`#![forbid(unsafe_code)]`).

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::hw::DmaBuffer;

use crate::{
    driver::{DriverError, ProducerRing, XhciDriver},
    protocol::{
        CC_RING_OVERRUN, CC_RING_UNDERRUN, CC_SHORT_PACKET, CC_SUCCESS, EP_TYPE_ISOCH_OUT,
        INPUT_CTX_OFFSET, PAGE_BYTES, TRB_TYPE_TRANSFER_EVENT, Trb, dci_out, encode_xhci_interval,
    },
    uac::{
        DEFAULT_VOLUME_PCT, SND_STATUS_IO, Uac1Config, UacAudioInfo, scale_pcm_s16_volume,
        synthesize_pcm_period, uac1_bytes_per_ms, uac1_set_sample_rate_setup,
        uac1_set_volume_setup, uac1_volume_pct_to_db_q8,
    },
};

const UAC_DMA_PAGES: u64 = 2;
const UAC_ISO_RING_OFF: usize = 0x0000;
const UAC_TX_BUF_OFF: usize = PAGE_BYTES;
const UAC_MAX_PKT_BYTES: usize = 512;

pub(crate) struct UacAudioDevice {
    pub(crate) dma: DmaBuffer,
    pub(crate) slot_id: u8,
    pub(crate) port_id: u8,
    pub(crate) dci_o: u8,
    pub(crate) config: Uac1Config,
    pub(crate) iso_ring: ProducerRing,
    pub(crate) ep0_ring: ProducerRing,
    pub(crate) volume_pct: u8,
    pub(crate) tones_played: u64,
    pub(crate) frames_sent: u64,
}

impl XhciDriver {
    pub(crate) fn init_uac1(
        &mut self,
        slot_id: u8,
        port_id: u8,
        speed: u8,
        out_ctx_off: usize,
        mut ep0_ring: ProducerRing,
        cfg: Uac1Config,
    ) -> Result<(), DriverError> {
        // 1. Activate USB Audio configuration and Isochronous OUT AudioStreaming alternate setting.
        let set_cfg = [0x00, 0x09, cfg.config_value, 0, 0, 0, 0, 0];
        self.control_transfer(slot_id, &mut ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(38))?;

        let set_iface = [0x01, 0x0B, cfg.stream_alt, 0, cfg.stream_iface, 0, 0, 0];
        self.control_transfer(slot_id, &mut ep0_ring, set_iface, None)
            .map_err(|_| DriverError::Hardware(39))?;

        // Only issue SET_CUR sample rate when the interface advertises multiple rates;
        // single-rate UAC 1.0 devices (e.g. QEMU usb-audio) stall EP0 on SET_CUR.
        if cfg.has_multi_rate {
            let (rate_setup, rate_payload) =
                uac1_set_sample_rate_setup(cfg.iso_out_ep, cfg.sample_rate);
            if self
                .control_transfer_out(slot_id, &mut ep0_ring, rate_setup, &rate_payload)
                .is_err()
            {
                self.recover_ep0_stall(slot_id, &ep0_ring);
            }
        }

        // 2. Allocate dedicated 2-page DMA pool (Isoch OUT ring + 4 KiB PCM staging buffer).
        let audio_dma = DmaBuffer::alloc(UAC_DMA_PAGES).map_err(|_| DriverError::Hardware(40))?;
        for off in (0..(UAC_DMA_PAGES as usize) * PAGE_BYTES).step_by(8) {
            let _ = audio_dma.write64(off, 0);
        }
        let audio_phys = audio_dma.phys();

        let dci_o = dci_out(cfg.iso_out_ep);
        self.zero_input_context()?;
        self.dma
            .write32(INPUT_CTX_OFFSET + 4, (1 << 0) | (1u32 << dci_o))
            .map_err(|_| DriverError::Hardware(40))?;

        let slot_ctx_off = INPUT_CTX_OFFSET + self.ctx_size;
        let out_dw0 = self
            .dma
            .read32(out_ctx_off)
            .map_err(|_| DriverError::Hardware(40))?;
        let out_dw1 = self
            .dma
            .read32(out_ctx_off + 4)
            .map_err(|_| DriverError::Hardware(40))?;
        let updated_dw0 = (out_dw0 & !(0x1f << 27)) | (u32::from(dci_o) << 27);
        self.dma
            .write32(slot_ctx_off, updated_dw0)
            .map_err(|_| DriverError::Hardware(40))?;
        self.dma
            .write32(slot_ctx_off + 4, out_dw1)
            .map_err(|_| DriverError::Hardware(40))?;

        let mps = u32::from(cfg.iso_out_mps.clamp(64, 1024));
        let interval = u32::from(encode_xhci_interval(speed, cfg.iso_interval));
        let ep_off = INPUT_CTX_OFFSET + (usize::from(dci_o) + 1) * self.ctx_size;
        self.dma
            .write32(ep_off, interval << 16)
            .map_err(|_| DriverError::Hardware(40))?;
        // Isoch OUT (`EP_TYPE_ISOCH_OUT = 1`), CErr = 0 (required for Isochronous endpoints).
        self.dma
            .write32(ep_off + 4, (mps << 16) | (EP_TYPE_ISOCH_OUT << 3))
            .map_err(|_| DriverError::Hardware(40))?;
        self.dma
            .write64(ep_off + 8, (audio_phys + UAC_ISO_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(40))?;
        self.dma
            .write32(ep_off + 16, (mps << 16) | mps)
            .map_err(|_| DriverError::Hardware(40))?;

        let _ = self
            .run_command(Trb::configure_endpoint(
                self.dma.phys() + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(41))?;

        if self.uac_dev.is_none() {
            self.uac_dev = Some(UacAudioDevice {
                dma: audio_dma,
                slot_id,
                port_id,
                dci_o,
                config: cfg,
                iso_ring: ProducerRing::new(UAC_ISO_RING_OFF),
                ep0_ring,
                volume_pct: DEFAULT_VOLUME_PCT,
                tones_played: 0,
                frames_sent: 0,
            });
        }
        Ok(())
    }

    pub fn uac_info(&self) -> Option<UacAudioInfo> {
        let dev = self.uac_dev.as_ref()?;
        Some(UacAudioInfo {
            streams: 1,
            output_stream_id: u32::from(dev.config.iso_out_ep),
            volume_pct: dev.volume_pct,
            sample_rate: dev.config.sample_rate,
            channels: dev.config.channels,
            tones_played: dev.tones_played,
            frames_sent: dev.frames_sent,
        })
    }

    fn recover_ep0_stall(&mut self, slot_id: u8, ep0_ring: &ProducerRing) {
        let _ = self.run_command(Trb::reset_endpoint(slot_id, 1, self.cmd_ring.cycle));
        let deq_phys = ep0_ring.current_phys(&self.dma);
        let _ = self.run_command(Trb::set_tr_dequeue(
            deq_phys,
            slot_id,
            1,
            ep0_ring.cycle,
            self.cmd_ring.cycle,
        ));
    }

    pub fn uac_set_volume(&mut self, level: u8) -> Result<u8, u64> {
        let clamped = level.min(100);
        let mut dev = self.uac_dev.take().ok_or(SND_STATUS_IO)?;
        dev.volume_pct = clamped;
        if let Some(unit_id) = dev.config.feature_unit_id {
            let db_le = uac1_volume_pct_to_db_q8(clamped).to_le_bytes();
            for ch in 1..=dev.config.channels.clamp(1, 2) {
                let setup = uac1_set_volume_setup(dev.config.control_iface, unit_id, ch);
                if self
                    .control_transfer_out(dev.slot_id, &mut dev.ep0_ring, setup, &db_le)
                    .is_err()
                {
                    self.recover_ep0_stall(dev.slot_id, &dev.ep0_ring);
                    break;
                }
            }
        }
        self.uac_dev = Some(dev);
        Ok(clamped)
    }

    fn uac_submit_iso_packet(&mut self, dev: &mut UacAudioDevice, pkt: &[u8]) -> Result<(), u64> {
        let len = pkt
            .len()
            .min(UAC_MAX_PKT_BYTES)
            .min(usize::from(dev.config.iso_out_mps));
        if len == 0 {
            return Ok(());
        }
        for (i, &b) in pkt[..len].iter().enumerate() {
            dev.dma
                .write8(UAC_TX_BUF_OFF + i, b)
                .map_err(|_| SND_STATUS_IO)?;
        }
        let buf_phys = dev.dma.phys() + UAC_TX_BUF_OFF as u64;
        let trb = Trb::iso_out(buf_phys, len as u32, dev.iso_ring.cycle);
        let trb_phys = dev
            .iso_ring
            .push(&dev.dma, trb)
            .map_err(|_| SND_STATUS_IO)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(SND_STATUS_IO)?;
        bar0.write32(
            self.db_base + usize::from(dev.slot_id) * 4,
            u32::from(dev.dci_o),
        )
        .map_err(|_| SND_STATUS_IO)?;
        let slot_id = dev.slot_id;
        let dci_o = dev.dci_o;
        let ev = self
            .wait_for_event(|e| {
                let cc = e.completion_code();
                e.trb_type() == TRB_TYPE_TRANSFER_EVENT
                    && e.slot_id() == slot_id
                    && e.endpoint_id() == dci_o
                    && e.param == trb_phys
                    && cc != CC_RING_UNDERRUN
                    && cc != CC_RING_OVERRUN
            })
            .map_err(|_| SND_STATUS_IO)?;
        let cc = ev.completion_code();
        if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
            return Err(SND_STATUS_IO);
        }
        Ok(())
    }

    pub fn uac_play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), u64> {
        let mut dev = self.uac_dev.take().ok_or(SND_STATUS_IO)?;
        let rate = dev.config.sample_rate.max(8_000);
        let ch = dev.config.channels.clamp(1, 2);
        let vol = dev.volume_pct;
        let pkt_bytes = uac1_bytes_per_ms(rate, ch)
            .min(usize::from(dev.config.iso_out_mps))
            .min(UAC_MAX_PKT_BYTES);
        let frame_bytes = usize::from(ch) * 2;
        let frames_per_pkt = (pkt_bytes / frame_bytes).max(1);
        let total_frames =
            ((u64::from(rate) * u64::from(duration_ms)) / 1000).max(frames_per_pkt as u64);

        let mut sent = 0u64;
        let mut buf = [0u8; UAC_MAX_PKT_BYTES];
        let mut res = Ok(());
        while sent < total_frames {
            let chunk = ((total_frames - sent) as usize).min(frames_per_pkt);
            let nbytes = synthesize_pcm_period(
                freq_hz,
                rate,
                ch,
                vol,
                sent,
                chunk,
                &mut buf[..chunk * frame_bytes],
            );
            if let Err(err) = self.uac_submit_iso_packet(&mut dev, &buf[..nbytes]) {
                res = Err(err);
                break;
            }
            sent += chunk as u64;
        }
        if res.is_ok() {
            dev.frames_sent = dev.frames_sent.saturating_add(sent);
            dev.tones_played = dev.tones_played.saturating_add(1);
        }
        let tones_played = dev.tones_played;
        self.uac_dev = Some(dev);
        res.map(|()| (sent, tones_played))
    }

    pub fn uac_play_pcm(&mut self, pcm: &[u8]) -> Result<(u64, u64), u64> {
        let mut dev = self.uac_dev.take().ok_or(SND_STATUS_IO)?;
        let ch = dev.config.channels.clamp(1, 2);
        let vol = dev.volume_pct;
        let pkt_bytes = uac1_bytes_per_ms(dev.config.sample_rate, ch)
            .min(usize::from(dev.config.iso_out_mps))
            .min(UAC_MAX_PKT_BYTES)
            & !3;
        let step = pkt_bytes.max(4);
        let mut scaled = [0u8; UAC_MAX_PKT_BYTES];
        let mut off = 0usize;
        let mut res = Ok(());
        while off < pcm.len() {
            let take = (pcm.len() - off).min(step);
            scale_pcm_s16_volume(&pcm[off..off + take], vol, &mut scaled[..take]);
            if let Err(err) = self.uac_submit_iso_packet(&mut dev, &scaled[..take]) {
                res = Err(err);
                break;
            }
            off += take;
        }
        let frames = (off / (usize::from(ch) * 2)) as u64;
        if res.is_ok() {
            dev.frames_sent = dev.frames_sent.saturating_add(frames);
            dev.tones_played = dev.tones_played.saturating_add(1);
        }
        let tones_played = dev.tones_played;
        self.uac_dev = Some(dev);
        res.map(|()| (frames, tones_played))
    }
}
