// SPDX-License-Identifier: Apache-2.0
//! Runtime USB Mass Storage Bulk-Only Transport (MSC BOT) SCSI initialization
//! and 512-byte sector read/write I/O for `apps/xhci-drv` (`#![forbid(unsafe_code)]`).

use core::sync::atomic::{Ordering, fence};
use rustic_sdk::hw::DmaBuffer;

use crate::{
    block_proto::BLK_STATUS_IO,
    driver::{DriverError, ProducerRing, XhciDriver},
    msc::{
        CBW_LEN, CSW_LEN, CSW_STATUS_PASSED, MscInterfaceConfig, decode_csw,
        decode_read_capacity_10, encode_cbw, fnv1a_64, scsi_inquiry, scsi_read_10,
        scsi_read_capacity_10, scsi_request_sense, scsi_write_10,
    },
    protocol::{
        CC_SHORT_PACKET, CC_SUCCESS, EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT, INPUT_CTX_OFFSET,
        PAGE_BYTES, TRB_TYPE_TRANSFER_EVENT, Trb, dci_in, dci_out,
    },
};

const MSC_DMA_PAGES: u64 = 3;
const MSC_BULK_OUT_RING_OFF: usize = 0x0000;
const MSC_BULK_IN_RING_OFF: usize = 0x0400;
const MSC_CBW_OFF: usize = PAGE_BYTES;
const MSC_CSW_OFF: usize = PAGE_BYTES + 0x0100;
const MSC_DATA_OFF: usize = 2 * PAGE_BYTES;

pub(crate) struct MscDevice {
    pub(crate) dma: DmaBuffer,
    pub(crate) slot_id: u8,
    pub(crate) port_id: u8,
    pub(crate) dci_o: u8,
    pub(crate) dci_i: u8,
    pub(crate) out_ring: ProducerRing,
    pub(crate) in_ring: ProducerRing,
    pub(crate) next_tag: u32,
    pub(crate) sectors: u64,
}

impl XhciDriver {
    pub(crate) fn probe_msc_bot(
        &mut self,
        slot_id: u8,
        port_id: u8,
        out_ctx_off: usize,
        ep0_ring: &mut ProducerRing,
        msc: MscInterfaceConfig,
    ) -> Result<(), DriverError> {
        // 1. SET_CONFIGURATION on EP0.
        let set_cfg = [0x00, 0x09, msc.config_value, 0, 0, 0, 0, 0];
        self.control_transfer(slot_id, ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(22))?;

        // 2. Allocate persistent 3-page DMA buffer for Bulk OUT/IN rings + CBW/CSW/4 KiB Data.
        let msc_dma = DmaBuffer::alloc(MSC_DMA_PAGES).map_err(|_| DriverError::Hardware(23))?;
        let msc_phys = msc_dma.phys();
        for off in (0..PAGE_BYTES).step_by(8) {
            msc_dma
                .write64(off, 0)
                .map_err(|_| DriverError::Hardware(23))?;
        }

        // 3. CONFIGURE_ENDPOINT for both Bulk OUT and Bulk IN endpoints.
        let dci_o = dci_out(msc.bulk_out_ep);
        let dci_i = dci_in(msc.bulk_in_ep);
        let max_dci = dci_o.max(dci_i);
        self.zero_input_context()?;
        self.dma
            .write32(
                INPUT_CTX_OFFSET + 4,
                (1 << 0) | (1u32 << dci_o) | (1u32 << dci_i),
            )
            .map_err(|_| DriverError::Hardware(23))?;

        let slot_ctx_off = INPUT_CTX_OFFSET + self.ctx_size;
        let out_dw0 = self
            .dma
            .read32(out_ctx_off)
            .map_err(|_| DriverError::Hardware(23))?;
        let out_dw1 = self
            .dma
            .read32(out_ctx_off + 4)
            .map_err(|_| DriverError::Hardware(23))?;
        let updated_dw0 = (out_dw0 & !(0x1f << 27)) | (u32::from(max_dci) << 27);
        self.dma
            .write32(slot_ctx_off, updated_dw0)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(slot_ctx_off + 4, out_dw1)
            .map_err(|_| DriverError::Hardware(23))?;

        let out_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_o) + 1) * self.ctx_size;
        let out_mps = u32::from(msc.bulk_out_mps.clamp(8, 1024));
        self.dma
            .write32(
                out_ep_off + 4,
                (out_mps << 16) | (EP_TYPE_BULK_OUT << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write64(
                out_ep_off + 8,
                (msc_phys + MSC_BULK_OUT_RING_OFF as u64) | 1,
            )
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(out_ep_off + 16, 512)
            .map_err(|_| DriverError::Hardware(23))?;

        let in_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_i) + 1) * self.ctx_size;
        let in_mps = u32::from(msc.bulk_in_mps.clamp(8, 1024));
        self.dma
            .write32(
                in_ep_off + 4,
                (in_mps << 16) | (EP_TYPE_BULK_IN << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write64(in_ep_off + 8, (msc_phys + MSC_BULK_IN_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(23))?;
        self.dma
            .write32(in_ep_off + 16, 512)
            .map_err(|_| DriverError::Hardware(23))?;

        let _ = self
            .run_command(Trb::configure_endpoint(
                self.dma.phys() + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(24))?;

        let mut out_ring = ProducerRing::new(MSC_BULK_OUT_RING_OFF);
        let mut in_ring = ProducerRing::new(MSC_BULK_IN_RING_OFF);
        let mut tag = 0x5255_0001u32;

        // 4. SCSI INQUIRY (36 bytes) to verify Bulk-Only Transport handshake.
        let mut inq = [0u8; 36];
        let inq_status = self.bot_scsi_in(
            &msc_dma,
            slot_id,
            dci_o,
            dci_i,
            &mut out_ring,
            &mut in_ring,
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &scsi_inquiry(36),
            &mut inq,
        )?;
        tag = tag.wrapping_add(1);
        if inq_status != CSW_STATUS_PASSED {
            return Err(DriverError::Protocol(4));
        }

        // 5. SCSI READ CAPACITY(10) (retry once after REQUEST SENSE if Unit Attention).
        let mut cap_buf = [0u8; 8];
        let mut cap_status = self.bot_scsi_in(
            &msc_dma,
            slot_id,
            dci_o,
            dci_i,
            &mut out_ring,
            &mut in_ring,
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &scsi_read_capacity_10(),
            &mut cap_buf,
        )?;
        tag = tag.wrapping_add(1);
        if cap_status != CSW_STATUS_PASSED {
            let mut sense = [0u8; 18];
            let _ = self.bot_scsi_in(
                &msc_dma,
                slot_id,
                dci_o,
                dci_i,
                &mut out_ring,
                &mut in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                tag,
                &scsi_request_sense(18),
                &mut sense,
            );
            tag = tag.wrapping_add(1);
            cap_status = self.bot_scsi_in(
                &msc_dma,
                slot_id,
                dci_o,
                dci_i,
                &mut out_ring,
                &mut in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                tag,
                &scsi_read_capacity_10(),
                &mut cap_buf,
            )?;
            tag = tag.wrapping_add(1);
        }
        if cap_status != CSW_STATUS_PASSED {
            return Err(DriverError::Protocol(5));
        }
        let (sectors, block_len) =
            decode_read_capacity_10(&cap_buf).ok_or(DriverError::Protocol(5))?;
        if sectors == 0 || block_len != 512 {
            return Err(DriverError::Protocol(5));
        }

        // 6. SCSI READ(10) LBA 0 (512 bytes) and digest with FNV-1a-64.
        let mut sector0 = [0u8; 512];
        let rd_status = self.bot_scsi_in(
            &msc_dma,
            slot_id,
            dci_o,
            dci_i,
            &mut out_ring,
            &mut in_ring,
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &scsi_read_10(0, 1),
            &mut sector0,
        )?;
        tag = tag.wrapping_add(1);
        if rd_status != CSW_STATUS_PASSED {
            return Err(DriverError::Protocol(6));
        }

        self.msc_count += 1;
        self.msc_sectors = sectors;
        self.msc_lba0_hash = fnv1a_64(&sector0);
        if self.msc_dev.is_none() {
            self.msc_dev = Some(MscDevice {
                dma: msc_dma,
                slot_id,
                port_id,
                dci_o,
                dci_i,
                out_ring,
                in_ring,
                next_tag: tag,
                sectors,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn bot_scsi_in(
        &mut self,
        msc_dma: &DmaBuffer,
        slot_id: u8,
        dci_o: u8,
        dci_i: u8,
        out_ring: &mut ProducerRing,
        in_ring: &mut ProducerRing,
        cbw_off: usize,
        csw_off: usize,
        data_off: usize,
        tag: u32,
        cdb: &[u8],
        out_data: &mut [u8],
    ) -> Result<u8, DriverError> {
        let cbw =
            encode_cbw(tag, out_data.len() as u32, true, 0, cdb).ok_or(DriverError::Protocol(4))?;
        for (i, &b) in cbw.iter().enumerate() {
            msc_dma
                .write8(cbw_off + i, b)
                .map_err(|_| DriverError::Hardware(29))?;
        }
        for i in 0..CSW_LEN {
            msc_dma
                .write8(csw_off + i, 0)
                .map_err(|_| DriverError::Hardware(29))?;
        }
        let msc_phys = msc_dma.phys();

        // Phase 1: CBW out on Bulk OUT endpoint.
        let cbw_trb = Trb::normal_out(msc_phys + cbw_off as u64, CBW_LEN as u32, out_ring.cycle);
        let cbw_phys = out_ring.push(msc_dma, cbw_trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(29))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
            .map_err(|_| DriverError::Hardware(29))?;
        let ev1 = self.wait_for_event(|ev| {
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == dci_o
                && ev.param == cbw_phys
        })?;
        if ev1.completion_code() != CC_SUCCESS {
            return Err(DriverError::Hardware(29));
        }

        // Phase 2: Data IN on Bulk IN endpoint (when non-empty).
        if !out_data.is_empty() {
            let data_trb = Trb::normal_in(
                msc_phys + data_off as u64,
                out_data.len() as u32,
                in_ring.cycle,
            );
            let data_phys = in_ring.push(msc_dma, data_trb)?;
            fence(Ordering::SeqCst);
            let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(29))?;
            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_i))
                .map_err(|_| DriverError::Hardware(29))?;
            let ev2 = self.wait_for_event(|ev| {
                ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                    && ev.slot_id() == slot_id
                    && ev.endpoint_id() == dci_i
                    && ev.param == data_phys
            })?;
            let cc = ev2.completion_code();
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
                return Err(DriverError::Hardware(30));
            }
            for (i, dst) in out_data.iter_mut().enumerate() {
                *dst = msc_dma
                    .read8(data_off + i)
                    .map_err(|_| DriverError::Hardware(30))?;
            }
        }

        // Phase 3: CSW IN (13 bytes) on Bulk IN endpoint.
        let csw_trb = Trb::normal_in(msc_phys + csw_off as u64, CSW_LEN as u32, in_ring.cycle);
        let csw_phys = in_ring.push(msc_dma, csw_trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(30))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_i))
            .map_err(|_| DriverError::Hardware(30))?;
        let ev3 = self.wait_for_event(|ev| {
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == dci_i
                && ev.param == csw_phys
        })?;
        let cc3 = ev3.completion_code();
        if cc3 != CC_SUCCESS && cc3 != CC_SHORT_PACKET {
            return Err(DriverError::Hardware(30));
        }

        let mut raw_csw = [0u8; CSW_LEN];
        for (i, dst) in raw_csw.iter_mut().enumerate() {
            *dst = msc_dma
                .read8(csw_off + i)
                .map_err(|_| DriverError::Hardware(30))?;
        }
        let csw = decode_csw(&raw_csw).ok_or(DriverError::Protocol(7))?;
        if csw.tag != tag {
            return Err(DriverError::Protocol(7));
        }
        Ok(csw.status)
    }

    #[allow(clippy::too_many_arguments)]
    fn bot_scsi_out(
        &mut self,
        msc_dma: &DmaBuffer,
        slot_id: u8,
        dci_o: u8,
        dci_i: u8,
        out_ring: &mut ProducerRing,
        in_ring: &mut ProducerRing,
        cbw_off: usize,
        csw_off: usize,
        data_off: usize,
        tag: u32,
        cdb: &[u8],
        in_data: &[u8],
    ) -> Result<u8, DriverError> {
        let cbw =
            encode_cbw(tag, in_data.len() as u32, false, 0, cdb).ok_or(DriverError::Protocol(4))?;
        for (i, &b) in cbw.iter().enumerate() {
            msc_dma
                .write8(cbw_off + i, b)
                .map_err(|_| DriverError::Hardware(29))?;
        }
        for i in 0..CSW_LEN {
            msc_dma
                .write8(csw_off + i, 0)
                .map_err(|_| DriverError::Hardware(29))?;
        }
        for (i, &b) in in_data.iter().enumerate() {
            msc_dma
                .write8(data_off + i, b)
                .map_err(|_| DriverError::Hardware(29))?;
        }
        let msc_phys = msc_dma.phys();

        // Phase 1: CBW out on Bulk OUT endpoint.
        let cbw_trb = Trb::normal_out(msc_phys + cbw_off as u64, CBW_LEN as u32, out_ring.cycle);
        let cbw_phys = out_ring.push(msc_dma, cbw_trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(29))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
            .map_err(|_| DriverError::Hardware(29))?;
        let ev1 = self.wait_for_event(|ev| {
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == dci_o
                && ev.param == cbw_phys
        })?;
        if ev1.completion_code() != CC_SUCCESS {
            return Err(DriverError::Hardware(29));
        }

        // Phase 2: Data OUT on Bulk OUT endpoint (when non-empty).
        if !in_data.is_empty() {
            let data_trb = Trb::normal_out(
                msc_phys + data_off as u64,
                in_data.len() as u32,
                out_ring.cycle,
            );
            let data_phys = out_ring.push(msc_dma, data_trb)?;
            fence(Ordering::SeqCst);
            let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(29))?;
            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
                .map_err(|_| DriverError::Hardware(29))?;
            let ev2 = self.wait_for_event(|ev| {
                ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                    && ev.slot_id() == slot_id
                    && ev.endpoint_id() == dci_o
                    && ev.param == data_phys
            })?;
            let cc = ev2.completion_code();
            if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
                return Err(DriverError::Hardware(30));
            }
        }

        // Phase 3: CSW IN (13 bytes) on Bulk IN endpoint.
        let csw_trb = Trb::normal_in(msc_phys + csw_off as u64, CSW_LEN as u32, in_ring.cycle);
        let csw_phys = in_ring.push(msc_dma, csw_trb)?;
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(30))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_i))
            .map_err(|_| DriverError::Hardware(30))?;
        let ev3 = self.wait_for_event(|ev| {
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == dci_i
                && ev.param == csw_phys
        })?;
        let cc3 = ev3.completion_code();
        if cc3 != CC_SUCCESS && cc3 != CC_SHORT_PACKET {
            return Err(DriverError::Hardware(30));
        }

        let mut raw_csw = [0u8; CSW_LEN];
        for (i, dst) in raw_csw.iter_mut().enumerate() {
            *dst = msc_dma
                .read8(csw_off + i)
                .map_err(|_| DriverError::Hardware(30))?;
        }
        let csw = decode_csw(&raw_csw).ok_or(DriverError::Protocol(7))?;
        if csw.tag != tag {
            return Err(DriverError::Protocol(7));
        }
        Ok(csw.status)
    }

    pub fn msc_sectors_live(&self) -> u64 {
        self.msc_dev.as_ref().map_or(0, |m| m.sectors)
    }

    pub fn msc_read_sectors(&mut self, sector: u64, count: u64, out: &mut [u8]) -> Result<(), u64> {
        let mut msc = self.msc_dev.take().ok_or(BLK_STATUS_IO)?;
        let lba = sector as u32;
        let blocks = count as u16;
        let cdb = scsi_read_10(lba, blocks);
        let tag = msc.next_tag;
        msc.next_tag = msc.next_tag.wrapping_add(1);
        let mut res = self.bot_scsi_in(
            &msc.dma,
            msc.slot_id,
            msc.dci_o,
            msc.dci_i,
            &mut msc.out_ring,
            &mut msc.in_ring,
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &cdb,
            out,
        );
        if matches!(res, Ok(st) if st != CSW_STATUS_PASSED) {
            let mut sense = [0u8; 18];
            let sense_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            let _ = self.bot_scsi_in(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                sense_tag,
                &scsi_request_sense(18),
                &mut sense,
            );
            let retry_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            res = self.bot_scsi_in(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                retry_tag,
                &cdb,
                out,
            );
        }
        self.msc_dev = Some(msc);
        match res {
            Ok(CSW_STATUS_PASSED) => Ok(()),
            _ => Err(BLK_STATUS_IO),
        }
    }

    pub fn msc_write_sectors(&mut self, sector: u64, count: u64, data: &[u8]) -> Result<(), u64> {
        let mut msc = self.msc_dev.take().ok_or(BLK_STATUS_IO)?;
        let lba = sector as u32;
        let blocks = count as u16;
        let cdb = scsi_write_10(lba, blocks);
        let tag = msc.next_tag;
        msc.next_tag = msc.next_tag.wrapping_add(1);
        let mut res = self.bot_scsi_out(
            &msc.dma,
            msc.slot_id,
            msc.dci_o,
            msc.dci_i,
            &mut msc.out_ring,
            &mut msc.in_ring,
            MSC_CBW_OFF,
            MSC_CSW_OFF,
            MSC_DATA_OFF,
            tag,
            &cdb,
            data,
        );
        if matches!(res, Ok(st) if st != CSW_STATUS_PASSED) {
            let mut sense = [0u8; 18];
            let sense_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            let _ = self.bot_scsi_in(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                sense_tag,
                &scsi_request_sense(18),
                &mut sense,
            );
            let retry_tag = msc.next_tag;
            msc.next_tag = msc.next_tag.wrapping_add(1);
            res = self.bot_scsi_out(
                &msc.dma,
                msc.slot_id,
                msc.dci_o,
                msc.dci_i,
                &mut msc.out_ring,
                &mut msc.in_ring,
                MSC_CBW_OFF,
                MSC_CSW_OFF,
                MSC_DATA_OFF,
                retry_tag,
                &cdb,
                data,
            );
        }
        self.msc_dev = Some(msc);
        match res {
            Ok(CSW_STATUS_PASSED) => Ok(()),
            _ => Err(BLK_STATUS_IO),
        }
    }
}
