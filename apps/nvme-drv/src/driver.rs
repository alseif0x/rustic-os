// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 bare-metal PCIe NVMe 1.4 controller driver.
//!
//! Uses exclusively `rustic_sdk::hw::{PciDevice, MmioBar, DmaBuffer}` under
//! `#![forbid(unsafe_code)]`, claiming any PCIe NVMe controller via
//! `PCI_MATCH_CLASS` (`01:08`) without hardcoding vendor IDs.

use alloc::vec;
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{
    abi::{hw as hw_abi, runtime as rt_abi},
    hw::{
        self, DISABLE_INTX, DmaBuffer, ENABLE_BUS_MASTER, ENABLE_MEM, IrqHandle, MmioBar, PciDevice,
    },
    runtime as sdk_runtime,
    vmo::VmoMapping,
};

use crate::protocol::{
    ADMIN_CQ_OFFSET, ADMIN_QID, ADMIN_SQ_OFFSET, BLOCK_4K_BYTES, CC_EN, CC_ENABLE_NVM, CC_SHN_MASK,
    CC_SHN_NORMAL, CQE_BYTES, CSTS_CFS, CSTS_RDY, CSTS_SHST_COMPLETE, CSTS_SHST_MASK, Capabilities,
    Cqe, DATA_BUF_OFFSET, DMA_PAGES, IDENTIFY_BUF_OFFSET, IO_CQ_OFFSET, IO_QID, IO_SQ_OFFSET,
    MAX_PCI_SCAN_INDEX, MIN_BAR0_BYTES, NVME_CLASS_SUBCLASS, ONCS_DATASET_MANAGEMENT, PAGE_BYTES,
    QUEUE_ENTRIES, QUEUE_SIZE_ZERO_BASED, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS,
    SECTOR_BYTES, SQE_BYTES, STATUS_IO, STATUS_TIMEOUT, Sqe, decode_active_ns_list,
    decode_identify_controller_nn, decode_identify_controller_oncs, decode_identify_namespace,
    doorbell_offset, encode_aqa, encode_dsm_range, interrupt_mask_write, namespace_512_sectors,
    translate_4k_discard_range, translate_4k_range, validate_discard_bounds, validate_io_bounds,
};

const CTRL_POLL_BUDGET: usize = 2_000_000;
const FAST_SPIN_BUDGET: usize = 200_000;
/// Short spin window (~10–20 us) before blocking on MSI/MSI-X so fast NVMe
/// completions finish inline without paying a wait_set/IRQ wakeup roundtrip.
const IRQ_FAST_SPIN_BUDGET: usize = 4_096;
const SLOW_SPIN_BUDGET: usize = 20_000_000;
const IO_WAIT_TICKS: u64 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
    Protocol,
}

#[derive(Clone, Copy, Debug)]
struct QueuePair {
    sq_offset: usize,
    cq_offset: usize,
    sq_doorbell: usize,
    cq_doorbell: usize,
    sq_tail: u16,
    cq_head: u16,
    cq_phase: bool,
    next_cid: u16,
}

impl QueuePair {
    const fn new(
        sq_offset: usize,
        cq_offset: usize,
        sq_doorbell: usize,
        cq_doorbell: usize,
    ) -> Self {
        Self {
            sq_offset,
            cq_offset,
            sq_doorbell,
            cq_doorbell,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: true,
            next_cid: 1,
        }
    }

    fn alloc_cid(&mut self) -> u16 {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        cid
    }

    fn submit_and_wait(
        &mut self,
        bar0: &MmioBar,
        dma: &DmaBuffer,
        sqe: Sqe,
        expected_cid: u16,
        wait_token: Option<u64>,
        irq: Option<IrqHandle>,
    ) -> Result<Cqe, u64> {
        let sqe_off = self.sq_offset + usize::from(self.sq_tail) * SQE_BYTES;
        for (idx, &dword) in sqe.dwords.iter().enumerate() {
            dma.write32(sqe_off + idx * 4, dword)
                .map_err(|_| STATUS_IO)?;
        }

        self.sq_tail = (self.sq_tail + 1) % QUEUE_ENTRIES;
        fence(Ordering::SeqCst);
        bar0.write32(self.sq_doorbell, u32::from(self.sq_tail))
            .map_err(|_| STATUS_IO)?;

        let cqe_off = self.cq_offset + usize::from(self.cq_head) * CQE_BYTES;
        let expected_phase = u32::from(self.cq_phase);

        let mut dw3 = dma.read32(cqe_off + 12).map_err(|_| STATUS_IO)?;
        let spin_budget = if irq.is_some() {
            IRQ_FAST_SPIN_BUDGET
        } else {
            FAST_SPIN_BUDGET
        };
        if ((dw3 >> 16) & 1) != expected_phase {
            for _ in 0..spin_budget {
                dw3 = dma.read32(cqe_off + 12).map_err(|_| STATUS_IO)?;
                if ((dw3 >> 16) & 1) == expected_phase {
                    break;
                }
                core::hint::spin_loop();
            }
        }

        if ((dw3 >> 16) & 1) != expected_phase {
            let block_token = irq.map(|h| h.handle()).or(wait_token);
            if let Some(token) = block_token {
                let deadline = sdk_runtime::clock().saturating_add(IO_WAIT_TICKS);
                while ((dw3 >> 16) & 1) != expected_phase {
                    let now = sdk_runtime::clock();
                    if now >= deadline {
                        break;
                    }
                    match sdk_runtime::wait_set(&[token], 1) {
                        Ok(()) => {
                            if let Some(h) = irq {
                                let _ = h.ack();
                            } else if sdk_runtime::clock() == now {
                                core::hint::spin_loop();
                            }
                        }
                        Err(rt_abi::Error::Closed) => break,
                        Err(_) => core::hint::spin_loop(),
                    }
                    dw3 = dma.read32(cqe_off + 12).map_err(|_| STATUS_IO)?;
                }
            } else {
                for _ in 0..SLOW_SPIN_BUDGET {
                    dw3 = dma.read32(cqe_off + 12).map_err(|_| STATUS_IO)?;
                    if ((dw3 >> 16) & 1) == expected_phase {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
        }
        if let Some(h) = irq {
            let _ = h.ack();
        }

        if ((dw3 >> 16) & 1) != expected_phase {
            return Err(STATUS_TIMEOUT);
        }
        fence(Ordering::SeqCst);

        let dw0 = dma.read32(cqe_off).map_err(|_| STATUS_IO)?;
        let dw1 = dma.read32(cqe_off + 4).map_err(|_| STATUS_IO)?;
        let dw2 = dma.read32(cqe_off + 8).map_err(|_| STATUS_IO)?;
        let cqe = Cqe::from_dwords([dw0, dw1, dw2, dw3]);

        self.cq_head = (self.cq_head + 1) % QUEUE_ENTRIES;
        if self.cq_head == 0 {
            self.cq_phase = !self.cq_phase;
        }
        bar0.write32(self.cq_doorbell, u32::from(self.cq_head))
            .map_err(|_| STATUS_IO)?;

        if cqe.cid != expected_cid || !cqe.is_success() {
            return Err(STATUS_IO);
        }
        Ok(cqe)
    }
}

pub struct NvmeDriver {
    dev: PciDevice,
    bar0: Option<MmioBar>,
    irq: Option<IrqHandle>,
    dma: DmaBuffer,
    _admin_q: QueuePair,
    io_q: QueuePair,
    nsid: u32,
    lba_bytes: u32,
    sectors: u64,
    supports_dsm: bool,
}

struct ControllerSetup {
    dma: DmaBuffer,
    admin_q: QueuePair,
    io_q: QueuePair,
    nsid: u32,
    lba_bytes: u32,
    sectors: u64,
    supports_dsm: bool,
}

impl NvmeDriver {
    /// Claims and initializes the first PCIe NVMe controller (class `01:08`).
    pub fn open() -> Result<Self, DriverError> {
        for index in 0..MAX_PCI_SCAN_INDEX {
            let dev = match PciDevice::find(hw_abi::PCI_MATCH_CLASS, NVME_CLASS_SUBCLASS, index) {
                Ok(device) => device,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            match Self::init_controller(dev) {
                Ok(driver) => return Ok(driver),
                Err(_) => continue,
            }
        }
        Err(DriverError::NotFound)
    }

    fn init_controller(dev: PciDevice) -> Result<Self, DriverError> {
        if dev
            .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
            .is_err()
        {
            let _ = dev.release();
            return Err(DriverError::Hardware);
        }

        let irq = dev.bind_irq(0).ok();
        let bar0 = match dev.map_bar(0) {
            Ok(bar) if bar.len() >= MIN_BAR0_BYTES => bar,
            _ => {
                let _ = dev.release();
                return Err(DriverError::Hardware);
            }
        };

        let setup = (|| -> Result<ControllerSetup, DriverError> {
            let cap_raw = bar0.read64(REG_CAP).map_err(|_| DriverError::Hardware)?;
            let cap = Capabilities::decode(cap_raw);
            if !cap.supports_4k_pages()
                || !cap.supports_nvm_command_set()
                || cap.max_queue_entries() < u32::from(QUEUE_ENTRIES)
            {
                return Err(DriverError::Protocol);
            }

            let admin_sq_db = doorbell_offset(ADMIN_QID, false, cap.dstrd, bar0.len())
                .map_err(|_| DriverError::Protocol)?;
            let admin_cq_db = doorbell_offset(ADMIN_QID, true, cap.dstrd, bar0.len())
                .map_err(|_| DriverError::Protocol)?;
            let io_sq_db = doorbell_offset(IO_QID, false, cap.dstrd, bar0.len())
                .map_err(|_| DriverError::Protocol)?;
            let io_cq_db = doorbell_offset(IO_QID, true, cap.dstrd, bar0.len())
                .map_err(|_| DriverError::Protocol)?;

            // 1. Disable controller (`CC.EN = 0`) and wait until `CSTS.RDY == 0`
            //    honoring `CAP.TO` (500ms units) for real bare-metal NVMe SSDs.
            let ready_ticks = cap.ready_timeout_ticks();
            let cc = bar0.read32(REG_CC).map_err(|_| DriverError::Hardware)?;
            if cc & CC_EN != 0 {
                bar0.write32(REG_CC, cc & !CC_EN)
                    .map_err(|_| DriverError::Hardware)?;
            }
            poll_csts_ready(&bar0, false, ready_ticks)?;

            // Program NVMe interrupt mask register to match our actual completion mode:
            // unmask interrupts when an MSI/MSI-X IRQ handle is bound (`REG_INTMC`),
            // and mask them (`REG_INTMS`) only in polling-only fallback (`irq.is_none()`).
            let (int_reg, int_val) = interrupt_mask_write(irq.is_some());
            bar0.write32(int_reg, int_val)
                .map_err(|_| DriverError::Hardware)?;

            // 2. Allocate contiguous 6-page (24 KiB) zeroed DMA buffer and program Admin queues.
            let dma = DmaBuffer::alloc(DMA_PAGES).map_err(|_| DriverError::Hardware)?;
            let dma_phys = dma.phys();

            let aqa =
                encode_aqa(QUEUE_ENTRIES, QUEUE_ENTRIES).map_err(|_| DriverError::Protocol)?;
            bar0.write32(REG_AQA, aqa)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write64(REG_ASQ, dma_phys + ADMIN_SQ_OFFSET as u64)
                .map_err(|_| DriverError::Hardware)?;
            bar0.write64(REG_ACQ, dma_phys + ADMIN_CQ_OFFSET as u64)
                .map_err(|_| DriverError::Hardware)?;
            fence(Ordering::SeqCst);

            // 3. Enable controller (`EN=1, MPS=0, IOSQES=6, IOCQES=4`) and wait `CSTS.RDY == 1`.
            bar0.write32(REG_CC, CC_ENABLE_NVM)
                .map_err(|_| DriverError::Hardware)?;
            poll_csts_ready(&bar0, true, ready_ticks)?;

            let mut admin_q =
                QueuePair::new(ADMIN_SQ_OFFSET, ADMIN_CQ_OFFSET, admin_sq_db, admin_cq_db);
            let io_q = QueuePair::new(IO_SQ_OFFSET, IO_CQ_OFFSET, io_sq_db, io_cq_db);

            // 4. Identify Controller (CNS = 1) to learn `NN` (Number of Namespaces).
            let identify_phys = dma_phys + IDENTIFY_BUF_OFFSET as u64;
            let cid = admin_q.alloc_cid();
            admin_q
                .submit_and_wait(
                    &bar0,
                    &dma,
                    Sqe::identify_controller(cid, identify_phys),
                    cid,
                    None,
                    irq,
                )
                .map_err(|_| DriverError::Hardware)?;
            let mut id_buf = vec![0u8; PAGE_BYTES];
            dma_copy_from(&dma, IDENTIFY_BUF_OFFSET, &mut id_buf)
                .map_err(|_| DriverError::Hardware)?;
            let max_nn = decode_identify_controller_nn(&id_buf).unwrap_or(1);
            let supports_dsm = (decode_identify_controller_oncs(&id_buf).unwrap_or(0)
                & ONCS_DATASET_MANAGEMENT)
                != 0;

            // 5. Discover active namespaces (`CNS = 2` with `1..=NN` fallback) and select the
            // first active namespace formatted as 512B or 4Kn (4096B).
            let mut candidates = alloc::vec::Vec::new();
            let cid = admin_q.alloc_cid();
            if admin_q
                .submit_and_wait(
                    &bar0,
                    &dma,
                    Sqe::identify_active_ns_list(cid, identify_phys),
                    cid,
                    None,
                    irq,
                )
                .is_ok()
                && dma_copy_from(&dma, IDENTIFY_BUF_OFFSET, &mut id_buf).is_ok()
            {
                candidates = decode_active_ns_list(&id_buf);
            }
            if candidates.is_empty() {
                for nsid in 1..=max_nn.min(16) {
                    candidates.push(nsid);
                }
            }

            let mut chosen: Option<(u32, u32, u64)> = None;
            for nsid in candidates {
                let cid = admin_q.alloc_cid();
                if admin_q
                    .submit_and_wait(
                        &bar0,
                        &dma,
                        Sqe::identify_namespace(cid, nsid, identify_phys),
                        cid,
                        None,
                        irq,
                    )
                    .is_err()
                {
                    continue;
                }
                if dma_copy_from(&dma, IDENTIFY_BUF_OFFSET, &mut id_buf).is_err() {
                    continue;
                }
                if let Ok(geom) = decode_identify_namespace(&id_buf)
                    && let Ok(sectors_512) = namespace_512_sectors(geom)
                {
                    chosen = Some((nsid, geom.lba_bytes, sectors_512));
                    break;
                }
            }
            let (nsid, lba_bytes, sectors_512) = chosen.ok_or(DriverError::Protocol)?;

            // 6. Create I/O Completion Queue (qid = 1) and I/O Submission Queue (qid = 1).
            let cid = admin_q.alloc_cid();
            admin_q
                .submit_and_wait(
                    &bar0,
                    &dma,
                    Sqe::create_io_cq_with_irq(
                        cid,
                        IO_QID,
                        QUEUE_SIZE_ZERO_BASED,
                        dma_phys + IO_CQ_OFFSET as u64,
                        irq.is_some(),
                    ),
                    cid,
                    None,
                    irq,
                )
                .map_err(|_| DriverError::Hardware)?;

            let cid = admin_q.alloc_cid();
            admin_q
                .submit_and_wait(
                    &bar0,
                    &dma,
                    Sqe::create_io_sq(
                        cid,
                        IO_QID,
                        IO_QID,
                        QUEUE_SIZE_ZERO_BASED,
                        dma_phys + IO_SQ_OFFSET as u64,
                    ),
                    cid,
                    None,
                    irq,
                )
                .map_err(|_| DriverError::Hardware)?;

            Ok(ControllerSetup {
                dma,
                admin_q,
                io_q,
                nsid,
                lba_bytes,
                sectors: sectors_512,
                supports_dsm,
            })
        })();

        match setup {
            Ok(s) => Ok(Self {
                dev,
                bar0: Some(bar0),
                irq,
                dma: s.dma,
                _admin_q: s.admin_q,
                io_q: s.io_q,
                nsid: s.nsid,
                lba_bytes: s.lba_bytes,
                sectors: s.sectors,
                supports_dsm: s.supports_dsm,
            }),
            Err(err) => {
                let _ = disable_controller(&bar0);
                let _ = dev.release();
                Err(err)
            }
        }
    }

    pub const fn sectors(&self) -> u64 {
        self.sectors
    }

    pub fn read(
        &mut self,
        sector: u64,
        count: u64,
        vmo_offset: u64,
        mapping: &mut VmoMapping,
        wait_token: Option<u64>,
    ) -> Result<(), u64> {
        let slice = mapping.as_mut_slice().ok_or(STATUS_IO)?;
        let (offset, byte_len) =
            validate_io_bounds(self.sectors, sector, count, vmo_offset, slice.len())?;
        let bar0 = self.bar0.as_ref().ok_or(STATUS_IO)?;
        let data_phys = self.dma.phys() + DATA_BUF_OFFSET as u64;
        if self.lba_bytes as usize == SECTOR_BYTES {
            let cid = self.io_q.alloc_cid();
            let sqe = Sqe::nvm_read(cid, self.nsid, sector, count as u16, data_phys)
                .map_err(|_| STATUS_IO)?;
            self.io_q
                .submit_and_wait(bar0, &self.dma, sqe, cid, wait_token, self.irq)?;
            return dma_copy_from(
                &self.dma,
                DATA_BUF_OFFSET,
                &mut slice[offset..offset + byte_len],
            );
        }

        // Native 4Kn (4096-byte logical blocks): read 1 or 2 native 4 KiB blocks and slice out
        // the exact requested 512-byte sector span.
        let (first_lba, lba_count, byte_off, _) =
            translate_4k_range(sector, count).map_err(|_| STATUS_IO)?;
        let mut copied = 0usize;
        for blk_idx in 0..u64::from(lba_count) {
            let cid = self.io_q.alloc_cid();
            let sqe = Sqe::nvm_read(cid, self.nsid, first_lba + blk_idx, 1, data_phys)
                .map_err(|_| STATUS_IO)?;
            self.io_q
                .submit_and_wait(bar0, &self.dma, sqe, cid, wait_token, self.irq)?;
            let src_start = if blk_idx == 0 { byte_off } else { 0 };
            let take = (BLOCK_4K_BYTES - src_start).min(byte_len - copied);
            dma_copy_from(
                &self.dma,
                DATA_BUF_OFFSET + src_start,
                &mut slice[offset + copied..offset + copied + take],
            )?;
            copied += take;
        }
        Ok(())
    }

    pub fn write(
        &mut self,
        sector: u64,
        count: u64,
        vmo_offset: u64,
        mapping: &VmoMapping,
        wait_token: Option<u64>,
    ) -> Result<(), u64> {
        let slice = mapping.as_slice();
        let (offset, byte_len) =
            validate_io_bounds(self.sectors, sector, count, vmo_offset, slice.len())?;
        let bar0 = self.bar0.as_ref().ok_or(STATUS_IO)?;
        let data_phys = self.dma.phys() + DATA_BUF_OFFSET as u64;
        if self.lba_bytes as usize == SECTOR_BYTES {
            dma_copy_to(
                &self.dma,
                DATA_BUF_OFFSET,
                &slice[offset..offset + byte_len],
            )?;
            let cid = self.io_q.alloc_cid();
            let sqe = Sqe::nvm_write(cid, self.nsid, sector, count as u16, data_phys)
                .map_err(|_| STATUS_IO)?;
            self.io_q
                .submit_and_wait(bar0, &self.dma, sqe, cid, wait_token, self.irq)?;
            return Ok(());
        }

        // Native 4Kn (4096-byte logical blocks): full aligned 4 KiB writes bypass RMW;
        // sub-4K / unaligned 512B writes perform safe per-block Read-Modify-Write.
        let (first_lba, lba_count, byte_off, _) =
            translate_4k_range(sector, count).map_err(|_| STATUS_IO)?;
        let mut written = 0usize;
        for blk_idx in 0..u64::from(lba_count) {
            let lba = first_lba + blk_idx;
            let dst_start = if blk_idx == 0 { byte_off } else { 0 };
            let take = (BLOCK_4K_BYTES - dst_start).min(byte_len - written);
            if dst_start != 0 || take != BLOCK_4K_BYTES {
                let rcid = self.io_q.alloc_cid();
                let rsqe =
                    Sqe::nvm_read(rcid, self.nsid, lba, 1, data_phys).map_err(|_| STATUS_IO)?;
                self.io_q
                    .submit_and_wait(bar0, &self.dma, rsqe, rcid, wait_token, self.irq)?;
            }
            dma_copy_to(
                &self.dma,
                DATA_BUF_OFFSET + dst_start,
                &slice[offset + written..offset + written + take],
            )?;
            let wcid = self.io_q.alloc_cid();
            let wsqe = Sqe::nvm_write(wcid, self.nsid, lba, 1, data_phys).map_err(|_| STATUS_IO)?;
            self.io_q
                .submit_and_wait(bar0, &self.dma, wsqe, wcid, wait_token, self.irq)?;
            written += take;
        }
        Ok(())
    }

    pub fn flush(&mut self, wait_token: Option<u64>) -> Result<(), u64> {
        let bar0 = self.bar0.as_ref().ok_or(STATUS_IO)?;
        let cid = self.io_q.alloc_cid();
        let sqe = Sqe::nvm_flush(cid, self.nsid);
        self.io_q
            .submit_and_wait(bar0, &self.dma, sqe, cid, wait_token, self.irq)?;
        Ok(())
    }

    /// Issues an NVMe `Dataset Management` (`0x09`, `AD` Deallocate) command for
    /// `[sector, sector + count)`, returning the number of 512-byte sectors trimmed.
    ///
    /// Cleanly returns `Ok(0)` if the controller does not advertise or accept DSM.
    pub fn discard(
        &mut self,
        sector: u64,
        count: u64,
        wait_token: Option<u64>,
    ) -> Result<u64, u64> {
        validate_discard_bounds(self.sectors, sector, count)?;
        if !self.supports_dsm {
            return Ok(0);
        }
        let bar0 = self.bar0.as_ref().ok_or(STATUS_IO)?;
        let data_phys = self.dma.phys() + DATA_BUF_OFFSET as u64;

        let (mut cur_lba, mut remaining, scale_512) = if self.lba_bytes as usize == SECTOR_BYTES {
            (sector, count, 1u64)
        } else {
            let Some((first_4k, count_4k)) =
                translate_4k_discard_range(sector, count).map_err(|_| STATUS_IO)?
            else {
                return Ok(0);
            };
            (first_4k, count_4k, 8u64)
        };

        let mut trimmed_lbas = 0u64;
        while remaining > 0 {
            let chunk = remaining.min(u64::from(u32::MAX)) as u32;
            let range = encode_dsm_range(cur_lba, chunk);
            dma_copy_to(&self.dma, DATA_BUF_OFFSET, &range)?;
            let cid = self.io_q.alloc_cid();
            let sqe =
                Sqe::nvm_dsm_deallocate(cid, self.nsid, 1, data_phys).map_err(|_| STATUS_IO)?;
            match self
                .io_q
                .submit_and_wait(bar0, &self.dma, sqe, cid, wait_token, self.irq)
            {
                Ok(_) => {
                    trimmed_lbas = trimmed_lbas.saturating_add(u64::from(chunk));
                    cur_lba = cur_lba.saturating_add(u64::from(chunk));
                    remaining -= u64::from(chunk);
                }
                Err(STATUS_IO) => {
                    // Cleanly tolerate controllers that reject Dataset Management at runtime.
                    self.supports_dsm = false;
                    return Ok(trimmed_lbas.saturating_mul(scale_512));
                }
                Err(status) => return Err(status),
            }
        }
        Ok(trimmed_lbas.saturating_mul(scale_512))
    }

    /// Performs NVMe 1.4 normal shutdown (`CC.SHN = 1`, polls `CSTS.SHST == 2`),
    /// disables `CC.EN = 0`, drops BAR0, and releases the exclusive PCIe claim.
    pub fn shutdown(mut self) -> Result<(), DriverError> {
        if let Some(bar0) = self.bar0.take() {
            let _ = normal_shutdown(&bar0);
            let _ = disable_controller(&bar0);
            fence(Ordering::SeqCst);
        }
        self.dev.release().map_err(|_| DriverError::Hardware)
    }
}

fn poll_csts_ready(
    bar0: &MmioBar,
    expect_ready: bool,
    timeout_ticks: u64,
) -> Result<(), DriverError> {
    let deadline = sdk_runtime::clock().saturating_add(timeout_ticks.max(200));
    let mut spins = 0usize;
    loop {
        let csts = bar0.read32(REG_CSTS).map_err(|_| DriverError::Hardware)?;
        if csts & CSTS_CFS != 0 {
            return Err(DriverError::Hardware);
        }
        let is_ready = (csts & CSTS_RDY) != 0;
        if is_ready == expect_ready {
            return Ok(());
        }
        spins += 1;
        if spins >= CTRL_POLL_BUDGET && sdk_runtime::clock() >= deadline {
            return Err(DriverError::Hardware);
        }
        core::hint::spin_loop();
    }
}

fn normal_shutdown(bar0: &MmioBar) -> Result<(), DriverError> {
    let cc = bar0.read32(REG_CC).map_err(|_| DriverError::Hardware)?;
    bar0.write32(REG_CC, (cc & !CC_SHN_MASK) | CC_SHN_NORMAL)
        .map_err(|_| DriverError::Hardware)?;
    for _ in 0..CTRL_POLL_BUDGET {
        let csts = bar0.read32(REG_CSTS).map_err(|_| DriverError::Hardware)?;
        if (csts & CSTS_SHST_MASK) == CSTS_SHST_COMPLETE {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(DriverError::Hardware)
}

fn disable_controller(bar0: &MmioBar) -> Result<(), DriverError> {
    let cc = bar0.read32(REG_CC).map_err(|_| DriverError::Hardware)?;
    bar0.write32(REG_CC, cc & !CC_EN)
        .map_err(|_| DriverError::Hardware)?;
    poll_csts_ready(bar0, false, 200)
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
