// SPDX-License-Identifier: Apache-2.0
//! Pure bare-metal PCIe NVMe 1.4 register layout, doorbell math, SQE/CQE
//! codecs, Identify Namespace parser, and 64-byte block IPC wire protocol.

use rustic_sdk::abi::runtime;

/// PCIe Mass Storage / Non-Volatile Memory Controller class/subclass (`01:08`).
pub const NVME_PCI_CLASS: u8 = 0x01;
pub const NVME_PCI_SUBCLASS: u8 = 0x08;
pub const NVME_CLASS_SUBCLASS: u16 = ((NVME_PCI_CLASS as u16) << 8) | (NVME_PCI_SUBCLASS as u16);
/// Maximum PCIe class-match index scanned when searching for an NVMe controller.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;

/// NVMe 1.4 Controller Register offsets within PCIe BAR0 (`MLBAR`/`MUBAR`).
pub const REG_CAP: usize = 0x00;
pub const REG_VS: usize = 0x08;
pub const REG_INTMS: usize = 0x0c;
pub const REG_INTMC: usize = 0x10;
pub const REG_CC: usize = 0x14;
pub const REG_CSTS: usize = 0x1c;
pub const REG_AQA: usize = 0x24;
pub const REG_ASQ: usize = 0x28;
pub const REG_ACQ: usize = 0x30;
pub const DOORBELL_BASE: usize = 0x1000;

/// Selects the NVMe interrupt mask register write (`(offset, value)`) matching
/// the active completion mode: clear masks via [`REG_INTMC`] when an MSI/MSI-X
/// IRQ handle is bound, or mask all vectors via [`REG_INTMS`] in polling-only mode.
pub const fn interrupt_mask_write(irq_bound: bool) -> (usize, u32) {
    if irq_bound {
        (REG_INTMC, 0xffff_ffff)
    } else {
        (REG_INTMS, 0xffff_ffff)
    }
}

/// Minimum BAR0 length required to cover Controller Registers + Admin/IO1 doorbells.
pub const MIN_BAR0_BYTES: usize = 0x1010;

/// Controller Configuration (`CC`) bitfields.
pub const CC_EN: u32 = 1 << 0;
pub const CC_CSS_NVM: u32 = 0 << 4;
pub const CC_MPS_4K: u32 = 0 << 7;
pub const CC_AMS_RR: u32 = 0 << 11;
pub const CC_SHN_NONE: u32 = 0 << 14;
pub const CC_SHN_NORMAL: u32 = 1 << 14;
pub const CC_SHN_MASK: u32 = 3 << 14;
pub const CC_IOSQES_64B: u32 = 6 << 16;
pub const CC_IOCQES_16B: u32 = 4 << 20;
/// Standard NVM enable value (`EN=1, CSS=0, MPS=0 (4 KiB), AMS=0, IOSQES=6 (64B), IOCQES=4 (16B)`).
pub const CC_ENABLE_NVM: u32 =
    CC_EN | CC_CSS_NVM | CC_MPS_4K | CC_AMS_RR | CC_IOSQES_64B | CC_IOCQES_16B;

/// Controller Status (`CSTS`) bitfields.
pub const CSTS_RDY: u32 = 1 << 0;
pub const CSTS_CFS: u32 = 1 << 1;
pub const CSTS_SHST_MASK: u32 = 3 << 2;
pub const CSTS_SHST_COMPLETE: u32 = 2 << 2;

/// NVMe 1.4 Admin Command opcodes.
pub const ADMIN_OP_CREATE_IO_SQ: u8 = 0x01;
pub const ADMIN_OP_CREATE_IO_CQ: u8 = 0x05;
pub const ADMIN_OP_IDENTIFY: u8 = 0x06;

/// NVMe 1.4 Identify CNS values.
pub const IDENTIFY_CNS_NAMESPACE: u32 = 0x00;
pub const IDENTIFY_CNS_CONTROLLER: u32 = 0x01;
pub const IDENTIFY_CNS_ACTIVE_NS_LIST: u32 = 0x02;
/// Maximum namespace IDs probed during multi-namespace discovery.
pub const MAX_NSID_SCAN: usize = 64;
/// Native 4Kn logical block size (`LBADS = 12`).
pub const BLOCK_4K_BYTES: usize = 4096;

/// NVMe 1.4 NVM I/O Command opcodes.
pub const NVM_OP_FLUSH: u8 = 0x00;
pub const NVM_OP_WRITE: u8 = 0x01;
pub const NVM_OP_READ: u8 = 0x02;
pub const NVM_OP_DATASET_MANAGEMENT: u8 = 0x09;

/// NVMe Dataset Management CDW11 Attribute: Deallocate (`AD`, bit 2).
pub const NVM_DSM_ATTR_DEALLOCATE: u32 = 1 << 2;
/// Identify Controller `ONCS` (offset 520..522) bit 2: Dataset Management supported.
pub const ONCS_DATASET_MANAGEMENT: u16 = 1 << 2;

/// Default NVMe namespace and I/O queue identifiers.
pub const DEFAULT_NSID: u32 = 1;
pub const ADMIN_QID: u16 = 0;
pub const IO_QID: u16 = 1;

/// Fixed 512-byte sector geometry and multi-sector transfer cap (up to 4 KiB = 1 PRP1 page).
pub const SECTOR_BYTES: usize = 512;
pub const MAX_SECTORS_PER_IO: u64 = 8;

/// Contiguous 6-page (24 KiB) DMA layout:
/// - Page 0 (`0x0000`): Admin SQ (64 entries * 64B = 4 KiB)
/// - Page 1 (`0x1000`): Admin CQ (64 entries * 16B = 1 KiB)
/// - Page 2 (`0x2000`): I/O SQ   (64 entries * 64B = 4 KiB)
/// - Page 3 (`0x3000`): I/O CQ   (64 entries * 16B = 1 KiB)
/// - Page 4 (`0x4000`): 4 KiB Identify Controller / Namespace buffer
/// - Page 5 (`0x5000`): 4 KiB multi-sector PRP1 I/O data buffer (up to 8 * 512B)
pub const PAGE_BYTES: usize = 4096;
pub const DMA_PAGES: u64 = 6;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;
pub const QUEUE_ENTRIES: u16 = 64;
pub const QUEUE_SIZE_ZERO_BASED: u16 = QUEUE_ENTRIES - 1;
pub const SQE_BYTES: usize = 64;
pub const CQE_BYTES: usize = 16;

pub const ADMIN_SQ_OFFSET: usize = 0;
pub const ADMIN_CQ_OFFSET: usize = PAGE_BYTES;
pub const IO_SQ_OFFSET: usize = 2 * PAGE_BYTES;
pub const IO_CQ_OFFSET: usize = 3 * PAGE_BYTES;
pub const IDENTIFY_BUF_OFFSET: usize = 4 * PAGE_BYTES;
pub const DATA_BUF_OFFSET: usize = 5 * PAGE_BYTES;
pub const DATA_BUF_BYTES: usize = PAGE_BYTES;

/// Block IPC wire opcodes (64-byte `[u64; 8]` little-endian messages, matching `virtio-blk-drv`).
pub const OP_GEOMETRY: u64 = 1;
pub const OP_READ: u64 = 2;
pub const OP_WRITE: u64 = 3;
pub const OP_FLUSH: u64 = 4;
pub const OP_EXIT: u64 = 6;
pub const OP_ATTACH_VMO: u64 = 7;
pub const OP_DISCARD: u64 = 8;

/// Block IPC reply status codes (word 0 of reply payload, matching `virtio-blk-drv`).
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_RANGE: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_UNSUPPORTED: u64 = 4;
pub const STATUS_NO_VMO: u64 = 5;
pub const STATUS_TIMEOUT: u64 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
    Overflow,
    Bounds,
    Unsupported,
}

/// Decoded NVMe 1.4 Controller Capabilities (`REG_CAP`, 64-bit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub mqes: u16,
    pub cqr: bool,
    pub timeout_500ms: u8,
    pub dstrd: u8,
    pub css: u8,
    pub mpsmin: u8,
    pub mpsmax: u8,
}

impl Capabilities {
    pub const fn decode(raw: u64) -> Self {
        Self {
            mqes: (raw & 0xffff) as u16,
            cqr: ((raw >> 16) & 1) != 0,
            timeout_500ms: ((raw >> 24) & 0xff) as u8,
            dstrd: ((raw >> 32) & 0x0f) as u8,
            css: ((raw >> 37) & 0xff) as u8,
            mpsmin: ((raw >> 48) & 0x0f) as u8,
            mpsmax: ((raw >> 52) & 0x0f) as u8,
        }
    }

    /// Maximum queue entries supported per I/O queue (`MQES` is 0-based).
    pub const fn max_queue_entries(self) -> u32 {
        (self.mqes as u32) + 1
    }

    /// Returns `true` if the controller supports 4 KiB (`2^12`) host memory pages.
    pub const fn supports_4k_pages(self) -> bool {
        self.mpsmin == 0
    }

    /// Returns `true` if the controller supports the standard NVM Command Set (`CSS` bit 0 or NVMe 2.0 bit 6).
    pub const fn supports_nvm_command_set(self) -> bool {
        (self.css & 0x41) != 0
    }

    /// Controller ready timeout converted from `CAP.TO` (500ms units) to 100 Hz kernel ticks,
    /// clamped to `2s..=15s` so slow bare-metal consumer NVMe SSDs never time out prematurely.
    pub const fn ready_timeout_ticks(self) -> u64 {
        let raw = (self.timeout_500ms as u64).saturating_mul(50);
        if raw < 200 {
            200
        } else if raw > 1_500 {
            1_500
        } else {
            raw
        }
    }
}

/// Encodes `REG_AQA` from 1-based `(sq_entries, cq_entries)` queue sizes (`2..=4096`).
pub const fn encode_aqa(sq_entries: u16, cq_entries: u16) -> Result<u32, ProtocolError> {
    if sq_entries < 2 || sq_entries > 4096 || cq_entries < 2 || cq_entries > 4096 {
        return Err(ProtocolError::Bounds);
    }
    Ok((((cq_entries - 1) as u32) << 16) | ((sq_entries - 1) as u32))
}

/// Computes the BAR0 byte offset of the SQ Tail (`is_cq = false`) or CQ Head
/// (`is_cq = true`) doorbell for queue `qid`: `0x1000 + (2 * qid + is_cq) * (4 << dstrd)`.
pub fn doorbell_offset(
    qid: u16,
    is_cq: bool,
    dstrd: u8,
    bar_len: usize,
) -> Result<usize, ProtocolError> {
    if dstrd > 15 {
        return Err(ProtocolError::Bounds);
    }
    let stride = 4usize
        .checked_shl(u32::from(dstrd))
        .ok_or(ProtocolError::Overflow)?;
    let slot = usize::from(qid)
        .checked_mul(2)
        .and_then(|v| v.checked_add(usize::from(is_cq)))
        .ok_or(ProtocolError::Overflow)?;
    let rel = slot.checked_mul(stride).ok_or(ProtocolError::Overflow)?;
    let offset = DOORBELL_BASE
        .checked_add(rel)
        .ok_or(ProtocolError::Overflow)?;
    let end = offset.checked_add(4).ok_or(ProtocolError::Overflow)?;
    if end > bar_len || !offset.is_multiple_of(4) {
        return Err(ProtocolError::Bounds);
    }
    Ok(offset)
}

/// 64-byte NVMe 1.4 Submission Queue Entry (16 little-endian 32-bit dwords).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sqe {
    pub dwords: [u32; 16],
}

impl Sqe {
    const fn base(opcode: u8, cid: u16, nsid: u32, prp1: u64, prp2: u64) -> Self {
        let mut dwords = [0u32; 16];
        dwords[0] = ((cid as u32) << 16) | (opcode as u32);
        dwords[1] = nsid;
        dwords[6] = prp1 as u32;
        dwords[7] = (prp1 >> 32) as u32;
        dwords[8] = prp2 as u32;
        dwords[9] = (prp2 >> 32) as u32;
        Self { dwords }
    }

    /// Builds Admin `Identify Controller` (`opcode = 0x06`, `CNS = 1`).
    pub const fn identify_controller(cid: u16, prp1: u64) -> Self {
        let mut sqe = Self::base(ADMIN_OP_IDENTIFY, cid, 0, prp1, 0);
        sqe.dwords[10] = IDENTIFY_CNS_CONTROLLER;
        sqe
    }

    /// Builds Admin `Identify Namespace` (`opcode = 0x06`, `CNS = 0`).
    pub const fn identify_namespace(cid: u16, nsid: u32, prp1: u64) -> Self {
        let mut sqe = Self::base(ADMIN_OP_IDENTIFY, cid, nsid, prp1, 0);
        sqe.dwords[10] = IDENTIFY_CNS_NAMESPACE;
        sqe
    }

    /// Builds Admin `Identify Active Namespace ID List` (`opcode = 0x06`, `CNS = 2`, starting after `nsid = 0`).
    pub const fn identify_active_ns_list(cid: u16, prp1: u64) -> Self {
        let mut sqe = Self::base(ADMIN_OP_IDENTIFY, cid, 0, prp1, 0);
        sqe.dwords[10] = IDENTIFY_CNS_ACTIVE_NS_LIST;
        sqe
    }

    /// Builds Admin `Create I/O Completion Queue` (`opcode = 0x05`, `PC = 1`, `IEN = 0`).
    pub const fn create_io_cq(cid: u16, qid: u16, qsize_zero_based: u16, prp1: u64) -> Self {
        Self::create_io_cq_with_irq(cid, qid, qsize_zero_based, prp1, false)
    }

    /// Builds Admin `Create I/O Completion Queue` (`opcode = 0x05`, `PC = 1`),
    /// optionally enabling MSI-X vector 0 (`IEN = 1`, `IV = 0`).
    pub const fn create_io_cq_with_irq(
        cid: u16,
        qid: u16,
        qsize_zero_based: u16,
        prp1: u64,
        enable_irq: bool,
    ) -> Self {
        let mut sqe = Self::base(ADMIN_OP_CREATE_IO_CQ, cid, 0, prp1, 0);
        sqe.dwords[10] = ((qsize_zero_based as u32) << 16) | (qid as u32);
        // Bit 0 = Physically Contiguous (PC=1); Bit 1 = Interrupts Enabled (IEN), IV = 0.
        sqe.dwords[11] = if enable_irq { 0x3 } else { 0x1 };
        sqe
    }

    /// Builds Admin `Create I/O Submission Queue` (`opcode = 0x01`, `PC = 1`).
    pub const fn create_io_sq(
        cid: u16,
        sqid: u16,
        cqid: u16,
        qsize_zero_based: u16,
        prp1: u64,
    ) -> Self {
        let mut sqe = Self::base(ADMIN_OP_CREATE_IO_SQ, cid, 0, prp1, 0);
        sqe.dwords[10] = ((qsize_zero_based as u32) << 16) | (sqid as u32);
        // Bits 31:16 = CQID, Bit 0 = Physically Contiguous (PC=1).
        sqe.dwords[11] = ((cqid as u32) << 16) | 1;
        sqe
    }

    /// Builds NVM `Read` (`opcode = 0x02`) for `sectors` (`1..=MAX_SECTORS_PER_IO`) starting at `lba`.
    pub const fn nvm_read(
        cid: u16,
        nsid: u32,
        lba: u64,
        sectors: u16,
        prp1: u64,
    ) -> Result<Self, ProtocolError> {
        if sectors == 0 || (sectors as u64) > MAX_SECTORS_PER_IO {
            return Err(ProtocolError::Bounds);
        }
        let mut sqe = Self::base(NVM_OP_READ, cid, nsid, prp1, 0);
        sqe.dwords[10] = lba as u32;
        sqe.dwords[11] = (lba >> 32) as u32;
        sqe.dwords[12] = (sectors - 1) as u32;
        Ok(sqe)
    }

    /// Builds NVM `Write` (`opcode = 0x01`) for `sectors` (`1..=MAX_SECTORS_PER_IO`) starting at `lba`.
    pub const fn nvm_write(
        cid: u16,
        nsid: u32,
        lba: u64,
        sectors: u16,
        prp1: u64,
    ) -> Result<Self, ProtocolError> {
        if sectors == 0 || (sectors as u64) > MAX_SECTORS_PER_IO {
            return Err(ProtocolError::Bounds);
        }
        let mut sqe = Self::base(NVM_OP_WRITE, cid, nsid, prp1, 0);
        sqe.dwords[10] = lba as u32;
        sqe.dwords[11] = (lba >> 32) as u32;
        sqe.dwords[12] = (sectors - 1) as u32;
        Ok(sqe)
    }

    /// Builds NVM `Flush` (`opcode = 0x00`) for namespace `nsid`.
    pub const fn nvm_flush(cid: u16, nsid: u32) -> Self {
        Self::base(NVM_OP_FLUSH, cid, nsid, 0, 0)
    }

    /// Builds NVM `Dataset Management` (`opcode = 0x09`, `AD = 1` Deallocate) referencing
    /// `num_ranges` (`1..=256`) 16-byte range descriptors at `prp1`.
    pub const fn nvm_dsm_deallocate(
        cid: u16,
        nsid: u32,
        num_ranges: u16,
        prp1: u64,
    ) -> Result<Self, ProtocolError> {
        if num_ranges == 0 || num_ranges > 256 {
            return Err(ProtocolError::Bounds);
        }
        let mut sqe = Self::base(NVM_OP_DATASET_MANAGEMENT, cid, nsid, prp1, 0);
        sqe.dwords[10] = (num_ranges - 1) as u32;
        sqe.dwords[11] = NVM_DSM_ATTR_DEALLOCATE;
        Ok(sqe)
    }

    /// Serializes this SQE into its 64-byte little-endian wire layout.
    pub fn to_bytes(self) -> [u8; SQE_BYTES] {
        let mut out = [0u8; SQE_BYTES];
        for (idx, word) in self.dwords.iter().enumerate() {
            let start = idx * 4;
            out[start..start + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// Decoded 16-byte NVMe 1.4 Completion Queue Entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cqe {
    pub dw0: u32,
    pub sq_head: u16,
    pub sq_id: u16,
    pub cid: u16,
    pub phase: bool,
    pub status_code: u8,
    pub status_type: u8,
    pub status_field: u16,
}

impl Cqe {
    pub const fn from_dwords(dwords: [u32; 4]) -> Self {
        let dw2 = dwords[2];
        let dw3 = dwords[3];
        let status_field = ((dw3 >> 17) & 0x7fff) as u16;
        Self {
            dw0: dwords[0],
            sq_head: (dw2 & 0xffff) as u16,
            sq_id: (dw2 >> 16) as u16,
            cid: (dw3 & 0xffff) as u16,
            phase: ((dw3 >> 16) & 1) != 0,
            status_code: ((dw3 >> 17) & 0xff) as u8,
            status_type: ((dw3 >> 25) & 0x07) as u8,
            status_field,
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != CQE_BYTES {
            return Err(ProtocolError::Size);
        }
        let dw0 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let dw1 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let dw2 = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let dw3 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Ok(Self::from_dwords([dw0, dw1, dw2, dw3]))
    }

    /// Returns `true` when both Status Code Type (`SCT`) and Status Code (`SC`) are zero.
    pub const fn is_success(self) -> bool {
        self.status_code == 0 && self.status_type == 0
    }
}

/// Decoded NVMe Identify Namespace (`CNS = 0`) geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceGeometry {
    pub nsze: u64,
    pub ncap: u64,
    pub lba_bytes: u32,
}

/// Decodes `NSZE`, `NCAP`, and active `LBAF[FLBAS & 0x0F].LBADS` from a 4 KiB
/// Identify Namespace data structure.
pub fn decode_identify_namespace(buf: &[u8]) -> Result<NamespaceGeometry, ProtocolError> {
    if buf.len() < PAGE_BYTES {
        return Err(ProtocolError::Size);
    }
    let nsze = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let ncap = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    if nsze == 0 {
        return Err(ProtocolError::Invalid);
    }
    let flbas_index = usize::from(buf[26] & 0x0f);
    let lbaf_off = 128 + flbas_index * 4;
    let lbaf = u32::from_le_bytes([
        buf[lbaf_off],
        buf[lbaf_off + 1],
        buf[lbaf_off + 2],
        buf[lbaf_off + 3],
    ]);
    let lbads = (lbaf >> 16) & 0xff;
    // NVMe 1.4 requires LBADS >= 9 (512 bytes); cap at 16 (64 KiB) to avoid overflow.
    if !(9..=16).contains(&lbads) {
        return Err(ProtocolError::Unsupported);
    }
    let lba_bytes = 1u32 << lbads;
    Ok(NamespaceGeometry {
        nsze,
        ncap,
        lba_bytes,
    })
}

/// Decodes `NN` (Number of Namespaces, offset 516..520) from a 4 KiB Identify Controller buffer.
pub fn decode_identify_controller_nn(buf: &[u8]) -> Result<u32, ProtocolError> {
    if buf.len() < PAGE_BYTES {
        return Err(ProtocolError::Size);
    }
    let nn = u32::from_le_bytes([buf[516], buf[517], buf[518], buf[519]]);
    Ok(nn.clamp(1, MAX_NSID_SCAN as u32))
}

/// Decodes a zero-terminated Active Namespace ID List (`CNS = 2`) into up to [`MAX_NSID_SCAN`] NSIDs.
pub fn decode_active_ns_list(buf: &[u8]) -> alloc::vec::Vec<u32> {
    let mut out = alloc::vec::Vec::new();
    for chunk in buf.as_chunks::<4>().0.iter().take(MAX_NSID_SCAN) {
        let nsid = u32::from_le_bytes(*chunk);
        if nsid == 0 {
            break;
        }
        out.push(nsid);
    }
    out
}

/// Converts a validated `512B` or `4096B` (`4Kn`) namespace geometry into its logical
/// 512-byte sector count exposed on the RusticOS Block IPC ABI.
pub fn namespace_512_sectors(geom: NamespaceGeometry) -> Result<u64, ProtocolError> {
    match geom.lba_bytes as usize {
        SECTOR_BYTES => Ok(geom.nsze),
        BLOCK_4K_BYTES => geom.nsze.checked_mul(8).ok_or(ProtocolError::Overflow),
        _ => Err(ProtocolError::Unsupported),
    }
}

/// Maps a 512B-sector Block IPC transfer (`count_512` in `1..=8`) onto a native `4Kn`
/// (`4096B`) NVMe namespace, returning `(first_4k_lba, block_count_4k, byte_offset_in_first_4k, byte_len)`.
/// Because `count_512 <= 8`, a transfer spans at most 2 consecutive 4 KiB native blocks.
pub fn translate_4k_range(
    sector_512: u64,
    count_512: u64,
) -> Result<(u64, u16, usize, usize), ProtocolError> {
    if count_512 == 0 || count_512 > MAX_SECTORS_PER_IO {
        return Err(ProtocolError::Bounds);
    }
    let end_sector = sector_512
        .checked_add(count_512 - 1)
        .ok_or(ProtocolError::Overflow)?;
    let first_lba = sector_512 / 8;
    let last_lba = end_sector / 8;
    let lba_count = (last_lba - first_lba + 1) as u16;
    let byte_off = ((sector_512 % 8) as usize) * SECTOR_BYTES;
    let byte_len = (count_512 as usize) * SECTOR_BYTES;
    Ok((first_lba, lba_count, byte_off, byte_len))
}

/// Encodes one 16-byte NVMe 1.4 Dataset Management Range Definition entry (`Context=0`, `NLB`, `SLBA`).
pub const fn encode_dsm_range(slba: u64, nlb: u32) -> [u8; 16] {
    let nlb_b = nlb.to_le_bytes();
    let slba_b = slba.to_le_bytes();
    [
        0, 0, 0, 0, nlb_b[0], nlb_b[1], nlb_b[2], nlb_b[3], slba_b[0], slba_b[1], slba_b[2],
        slba_b[3], slba_b[4], slba_b[5], slba_b[6], slba_b[7],
    ]
}

/// Decodes `ONCS` (Optional NVM Command Support, offset 520..522) from a 4 KiB Identify Controller buffer.
pub fn decode_identify_controller_oncs(buf: &[u8]) -> Result<u16, ProtocolError> {
    if buf.len() < PAGE_BYTES {
        return Err(ProtocolError::Size);
    }
    Ok(u16::from_le_bytes([buf[520], buf[521]]))
}

/// Maps a 512B-sector discard range onto strictly contained whole 4 KiB (`4Kn`) logical blocks.
///
/// Partial leading or trailing 4 KiB blocks are excluded so live adjacent sectors are never deallocated.
pub fn translate_4k_discard_range(
    sector_512: u64,
    count_512: u64,
) -> Result<Option<(u64, u64)>, ProtocolError> {
    let end_512 = sector_512
        .checked_add(count_512)
        .ok_or(ProtocolError::Overflow)?;
    let first_4k = sector_512.div_ceil(8);
    let end_4k = end_512 / 8;
    if end_4k <= first_4k {
        Ok(None)
    } else {
        Ok(Some((first_4k, end_4k - first_4k)))
    }
}

/// Decoded 64-byte block IPC client request to `nvme-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Geometry,
    Read {
        sector: u64,
        count: u64,
        vmo_offset: u64,
    },
    Write {
        sector: u64,
        count: u64,
        vmo_offset: u64,
    },
    Flush,
    Exit,
    AttachVmo {
        handle: u64,
    },
    Discard {
        sector: u64,
        count: u64,
    },
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::Geometry => [OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
            Self::Read {
                sector,
                count,
                vmo_offset,
            } => [OP_READ, sector, count, vmo_offset, 0, 0, 0, 0],
            Self::Write {
                sector,
                count,
                vmo_offset,
            } => [OP_WRITE, sector, count, vmo_offset, 0, 0, 0, 0],
            Self::Flush => [OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
            Self::Exit => [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
            Self::AttachVmo { handle } => [OP_ATTACH_VMO, handle, 0, 0, 0, 0, 0, 0],
            Self::Discard { sector, count } => [OP_DISCARD, sector, count, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let (request, trailing_start) = match words[0] {
            OP_GEOMETRY => (Self::Geometry, 1),
            OP_READ => (
                Self::Read {
                    sector: words[1],
                    count: words[2],
                    vmo_offset: words[3],
                },
                4,
            ),
            OP_WRITE => (
                Self::Write {
                    sector: words[1],
                    count: words[2],
                    vmo_offset: words[3],
                },
                4,
            ),
            OP_FLUSH => (Self::Flush, 1),
            OP_EXIT => (Self::Exit, 1),
            OP_ATTACH_VMO if words[1] != 0 => (Self::AttachVmo { handle: words[1] }, 2),
            OP_DISCARD => (
                Self::Discard {
                    sector: words[1],
                    count: words[2],
                },
                3,
            ),
            _ => return Err(ProtocolError::Invalid),
        };
        if words[trailing_start..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(request)
    }
}

/// Decoded 64-byte block IPC reply from `nvme-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
    pub w4: u64,
}

impl Reply {
    pub const fn ok() -> Self {
        Self::ok_value(0)
    }

    pub const fn ok_value(w1: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1,
            w2: 0,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            status,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn geometry(sectors: u64, read_only: bool) -> Self {
        Self {
            status: STATUS_OK,
            w1: sectors,
            w2: read_only as u64,
            w3: MAX_SECTORS_PER_IO,
            w4: SECTOR_BYTES as u64,
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode([self.status, self.w1, self.w2, self.w3, self.w4, 0, 0, 0])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        if words[5..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(Self {
            status: words[0],
            w1: words[1],
            w2: words[2],
            w3: words[3],
            w4: words[4],
        })
    }
}

/// Validates multi-sector request bounds (`1..=MAX_SECTORS_PER_IO`) against both
/// namespace capacity and the mapped shared VMO length. Returns `(vmo_offset, byte_len)`.
pub fn validate_io_bounds(
    total_sectors: u64,
    sector: u64,
    count: u64,
    vmo_offset: u64,
    vmo_bytes: usize,
) -> Result<(usize, usize), u64> {
    if count == 0 || count > MAX_SECTORS_PER_IO {
        return Err(STATUS_RANGE);
    }
    let end_sector = sector.checked_add(count).ok_or(STATUS_RANGE)?;
    if end_sector > total_sectors {
        return Err(STATUS_RANGE);
    }
    let byte_len = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(SECTOR_BYTES))
        .ok_or(STATUS_RANGE)?;
    if byte_len > DATA_BUF_BYTES {
        return Err(STATUS_RANGE);
    }
    let offset = usize::try_from(vmo_offset).map_err(|_| STATUS_RANGE)?;
    let vmo_end = offset.checked_add(byte_len).ok_or(STATUS_RANGE)?;
    if vmo_end > vmo_bytes {
        return Err(STATUS_RANGE);
    }
    Ok((offset, byte_len))
}

/// Validates sector discard bounds (`count > 0`, `sector + count <= total_sectors`).
pub const fn validate_discard_bounds(
    total_sectors: u64,
    sector: u64,
    count: u64,
) -> Result<(), u64> {
    if count == 0 {
        return Err(STATUS_RANGE);
    }
    match sector.checked_add(count) {
        Some(end) if end <= total_sectors => Ok(()),
        _ => Err(STATUS_RANGE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn capabilities_aqa_and_doorbell_math() {
        // MQES=63 (64 entries), CQR=1, TO=20, DSTRD=0 (4B stride), CSS=1 (NVM), MPSMIN=0 (4K).
        let cap_raw = 63u64 | (1u64 << 16) | (20u64 << 24) | (1u64 << 37);
        let cap = Capabilities::decode(cap_raw);
        assert_eq!(cap.max_queue_entries(), 64);
        assert!(cap.cqr);
        assert_eq!(cap.timeout_500ms, 20);
        assert_eq!(cap.dstrd, 0);
        assert!(cap.supports_4k_pages());
        assert!(cap.supports_nvm_command_set());

        assert_eq!(encode_aqa(64, 64), Ok(0x003f_003f));
        assert_eq!(encode_aqa(1, 64), Err(ProtocolError::Bounds));
        assert_eq!(encode_aqa(64, 4097), Err(ProtocolError::Bounds));

        // DSTRD=0 -> stride 4: Admin SQ=0x1000, Admin CQ=0x1004, IO1 SQ=0x1008, IO1 CQ=0x100C.
        assert_eq!(doorbell_offset(0, false, 0, 0x4000), Ok(0x1000));
        assert_eq!(doorbell_offset(0, true, 0, 0x4000), Ok(0x1004));
        assert_eq!(doorbell_offset(1, false, 0, 0x4000), Ok(0x1008));
        assert_eq!(doorbell_offset(1, true, 0, 0x4000), Ok(0x100c));

        // DSTRD=2 -> stride 16: IO1 SQ=0x1020, IO1 CQ=0x1030.
        assert_eq!(doorbell_offset(1, false, 2, 0x4000), Ok(0x1020));
        assert_eq!(doorbell_offset(1, true, 2, 0x4000), Ok(0x1030));

        // Out-of-bounds BAR or excessive DSTRD rejected.
        assert_eq!(
            doorbell_offset(1, true, 0, 0x100c),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            doorbell_offset(0, false, 16, 0x4000),
            Err(ProtocolError::Bounds)
        );

        // DMA layout stays disjoint and exactly 6 pages (24 KiB).
        assert_eq!(interrupt_mask_write(true), (REG_INTMC, 0xffff_ffff));
        assert_eq!(interrupt_mask_write(false), (REG_INTMS, 0xffff_ffff));
        const {
            assert!(ADMIN_SQ_OFFSET + (QUEUE_ENTRIES as usize) * SQE_BYTES == ADMIN_CQ_OFFSET);
            assert!(ADMIN_CQ_OFFSET + (QUEUE_ENTRIES as usize) * CQE_BYTES <= IO_SQ_OFFSET);
            assert!(IO_SQ_OFFSET + (QUEUE_ENTRIES as usize) * SQE_BYTES == IO_CQ_OFFSET);
            assert!(IO_CQ_OFFSET + (QUEUE_ENTRIES as usize) * CQE_BYTES <= IDENTIFY_BUF_OFFSET);
            assert!(IDENTIFY_BUF_OFFSET + PAGE_BYTES == DATA_BUF_OFFSET);
            assert!(DATA_BUF_OFFSET + DATA_BUF_BYTES == DMA_BYTES);
            assert!(CC_ENABLE_NVM == 0x0046_0001);
        }
    }

    #[test]
    fn sqe_builders_and_cqe_decoder() {
        let id_ctrl = Sqe::identify_controller(1, 0x0020_4000);
        assert_eq!(id_ctrl.dwords[0], (1 << 16) | u32::from(ADMIN_OP_IDENTIFY));
        assert_eq!(id_ctrl.dwords[1], 0);
        assert_eq!(id_ctrl.dwords[6], 0x0020_4000);
        assert_eq!(id_ctrl.dwords[7], 0);
        assert_eq!(id_ctrl.dwords[10], IDENTIFY_CNS_CONTROLLER);
        assert_eq!(id_ctrl.to_bytes().len(), SQE_BYTES);

        let id_ns = Sqe::identify_namespace(2, DEFAULT_NSID, 0x0020_4000);
        assert_eq!(id_ns.dwords[1], 1);
        assert_eq!(id_ns.dwords[10], IDENTIFY_CNS_NAMESPACE);

        let cq = Sqe::create_io_cq(3, IO_QID, QUEUE_SIZE_ZERO_BASED, 0x0020_3000);
        assert_eq!(cq.dwords[0], (3 << 16) | u32::from(ADMIN_OP_CREATE_IO_CQ));
        assert_eq!(cq.dwords[10], (63 << 16) | 1);
        assert_eq!(cq.dwords[11], 1);

        let sq = Sqe::create_io_sq(4, IO_QID, IO_QID, QUEUE_SIZE_ZERO_BASED, 0x0020_2000);
        assert_eq!(sq.dwords[0], (4 << 16) | u32::from(ADMIN_OP_CREATE_IO_SQ));
        assert_eq!(sq.dwords[10], (63 << 16) | 1);
        assert_eq!(sq.dwords[11], (1 << 16) | 1);

        let rd = Sqe::nvm_read(5, 1, 0x0001_0000_0008, 8, 0x0020_5000).unwrap();
        assert_eq!(rd.dwords[0], (5 << 16) | u32::from(NVM_OP_READ));
        assert_eq!(rd.dwords[1], 1);
        assert_eq!(rd.dwords[10], 8);
        assert_eq!(rd.dwords[11], 0x0001);
        assert_eq!(rd.dwords[12], 7); // NLB is 0-based!

        let wr = Sqe::nvm_write(6, 1, 16, 1, 0x0020_5000).unwrap();
        assert_eq!(wr.dwords[0], (6 << 16) | u32::from(NVM_OP_WRITE));
        assert_eq!(wr.dwords[12], 0);
        assert_eq!(
            Sqe::nvm_write(6, 1, 0, 0, 0x0020_5000),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            Sqe::nvm_read(6, 1, 0, 9, 0x0020_5000),
            Err(ProtocolError::Bounds)
        );

        let fl = Sqe::nvm_flush(7, 1);
        assert_eq!(fl.dwords[0], (7 << 16) | u32::from(NVM_OP_FLUSH));
        assert_eq!(fl.dwords[1], 1);

        // CQE success with phase=1, cid=5, sqid=1, sqhd=3.
        let mut raw = [0u8; 16];
        raw[8..12].copy_from_slice(&((1u32 << 16) | 3u32).to_le_bytes());
        raw[12..16].copy_from_slice(&((1u32 << 16) | 5u32).to_le_bytes());
        let cqe = Cqe::decode(&raw).unwrap();
        assert_eq!(cqe.cid, 5);
        assert_eq!(cqe.sq_id, 1);
        assert_eq!(cqe.sq_head, 3);
        assert!(cqe.phase);
        assert!(cqe.is_success());

        // CQE error status (SCT=0, SC=0x02 Invalid Field in Command).
        let err_cqe = Cqe::from_dwords([0, 0, 0, (0x02u32 << 17) | (1u32 << 16) | 9]);
        assert_eq!(err_cqe.cid, 9);
        assert!(err_cqe.phase);
        assert_eq!(err_cqe.status_code, 0x02);
        assert_eq!(err_cqe.status_type, 0);
        assert!(!err_cqe.is_success());
    }

    #[test]
    fn identify_namespace_and_ipc_wire_codec() {
        let mut ns = vec![0u8; PAGE_BYTES];
        ns[0..8].copy_from_slice(&131_072u64.to_le_bytes());
        ns[8..16].copy_from_slice(&131_072u64.to_le_bytes());
        ns[26] = 1; // FLBAS index 1
        // LBAF[1] at offset 128 + 4 = 132: LBADS = 9 (512 bytes) in bits 23:16.
        ns[132..136].copy_from_slice(&(9u32 << 16).to_le_bytes());

        let geom = decode_identify_namespace(&ns).unwrap();
        assert_eq!(geom.nsze, 131_072);
        assert_eq!(geom.ncap, 131_072);
        assert_eq!(geom.lba_bytes, 512);

        // 4 KiB LBAF (LBADS = 12) decodes cleanly as well.
        ns[26] = 0;
        ns[128..132].copy_from_slice(&(12u32 << 16).to_le_bytes());
        assert_eq!(decode_identify_namespace(&ns).unwrap().lba_bytes, 4096);

        // Invalid LBADS < 9 or zero NSZE rejected.
        ns[128..132].copy_from_slice(&(8u32 << 16).to_le_bytes());
        assert_eq!(
            decode_identify_namespace(&ns),
            Err(ProtocolError::Unsupported)
        );
        ns[0..8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_identify_namespace(&ns), Err(ProtocolError::Invalid));

        // Block IPC wire round-trip and validation.
        let reqs = [
            Request::Geometry,
            Request::Read {
                sector: 8,
                count: 8,
                vmo_offset: 0,
            },
            Request::Write {
                sector: 0,
                count: 1,
                vmo_offset: 4096,
            },
            Request::Flush,
            Request::Exit,
            Request::AttachVmo { handle: 77 },
            Request::Discard {
                sector: 64,
                count: 16,
            },
        ];
        for req in reqs {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }
        assert_eq!(Request::decode(&[0u8; 63]), Err(ProtocolError::Size));
        let zero_attach = runtime::encode([OP_ATTACH_VMO, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Request::decode(&zero_attach), Err(ProtocolError::Invalid));

        let g = Reply::geometry(131_072, false);
        assert_eq!(Reply::decode(&g.encode()), Ok(g));
        assert_eq!(
            validate_io_bounds(131_072, 8, 8, 4096, 16_384),
            Ok((4096, 4096))
        );
        assert_eq!(
            validate_io_bounds(131_072, 8, 0, 0, 16_384),
            Err(STATUS_RANGE)
        );
        assert_eq!(
            validate_io_bounds(131_072, 8, 9, 0, 16_384),
            Err(STATUS_RANGE)
        );
        assert_eq!(
            validate_io_bounds(131_072, 131_070, 3, 0, 16_384),
            Err(STATUS_RANGE)
        );

        // Multi-namespace (`NN`, `CNS = 2`) & 4Kn sector translation.
        let mut ctrl = vec![0u8; PAGE_BYTES];
        ctrl[516..520].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(decode_identify_controller_nn(&ctrl), Ok(4));
        ctrl[516..520].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(decode_identify_controller_nn(&ctrl), Ok(1));

        let mut ns_list = vec![0u8; PAGE_BYTES];
        ns_list[0..4].copy_from_slice(&2u32.to_le_bytes());
        ns_list[4..8].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(decode_active_ns_list(&ns_list), vec![2, 5]);

        let geom_4k = NamespaceGeometry {
            nsze: 16_384,
            ncap: 16_384,
            lba_bytes: 4096,
        };
        assert_eq!(namespace_512_sectors(geom_4k), Ok(131_072));
        let geom_bad = NamespaceGeometry {
            nsze: 16_384,
            ncap: 16_384,
            lba_bytes: 2048,
        };
        assert_eq!(
            namespace_512_sectors(geom_bad),
            Err(ProtocolError::Unsupported)
        );

        // Aligned 4 KiB block (8 x 512B sectors at sector 16 -> single 4K LBA 2, off 0).
        assert_eq!(translate_4k_range(16, 8), Ok((2, 1, 0, 4096)));
        // Unaligned single-sector write inside 4K LBA 1 (sector 10 -> off 1024, len 512).
        assert_eq!(translate_4k_range(10, 1), Ok((1, 1, 1024, 512)));
        // Cross-boundary 4 KiB transfer spanning 4K LBA 0 and LBA 1 (sector 6..14).
        assert_eq!(translate_4k_range(6, 8), Ok((0, 2, 3072, 4096)));

        // NVMe Dataset Management (Deallocate / TRIM) SQE, range descriptor, ONCS, and 4Kn alignment.
        let dsm = Sqe::nvm_dsm_deallocate(8, 1, 1, 0x0020_5000).unwrap();
        assert_eq!(
            dsm.dwords[0],
            (8 << 16) | u32::from(NVM_OP_DATASET_MANAGEMENT)
        );
        assert_eq!(dsm.dwords[1], 1);
        assert_eq!(dsm.dwords[6], 0x0020_5000);
        assert_eq!(dsm.dwords[10], 0); // NR is 0-based
        assert_eq!(dsm.dwords[11], NVM_DSM_ATTR_DEALLOCATE);
        assert_eq!(
            Sqe::nvm_dsm_deallocate(8, 1, 0, 0x0020_5000),
            Err(ProtocolError::Bounds)
        );

        let range = encode_dsm_range(0x100, 32);
        assert_eq!(&range[0..4], &0u32.to_le_bytes());
        assert_eq!(&range[4..8], &32u32.to_le_bytes());
        assert_eq!(&range[8..16], &0x100u64.to_le_bytes());

        ctrl[520..522].copy_from_slice(&ONCS_DATASET_MANAGEMENT.to_le_bytes());
        assert_eq!(
            decode_identify_controller_oncs(&ctrl),
            Ok(ONCS_DATASET_MANAGEMENT)
        );
        assert_eq!(translate_4k_discard_range(16, 16), Ok(Some((2, 2))));
        assert_eq!(translate_4k_discard_range(1, 6), Ok(None));
        assert_eq!(translate_4k_discard_range(7, 17), Ok(Some((1, 2))));
        assert_eq!(validate_discard_bounds(128, 16, 112), Ok(()));
        assert_eq!(validate_discard_bounds(128, 16, 0), Err(STATUS_RANGE));
        assert_eq!(validate_discard_bounds(128, 120, 16), Err(STATUS_RANGE));
    }
}
