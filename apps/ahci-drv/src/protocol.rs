// SPDX-License-Identifier: Apache-2.0
//! Pure AHCI 1.3.1 register offsets, Command Header / H2D Register FIS / PRDT
//! builders, ATA `IDENTIFY DEVICE` decoder, and 64-byte block IPC wire protocol
//! matching `virtio-blk-drv` and `nvme-drv`.

use rustic_sdk::abi::runtime;

/// PCI Mass Storage / Serial ATA Controller class/subclass (`01:06`).
pub const AHCI_PCI_CLASS: u8 = 0x01;
pub const AHCI_PCI_SUBCLASS: u8 = 0x06;
pub const AHCI_CLASS_SUBCLASS: u16 = ((AHCI_PCI_CLASS as u16) << 8) | (AHCI_PCI_SUBCLASS as u16);
/// Standard AHCI Base Memory Register PCI BAR index (`ABAR` = BAR5).
pub const AHCI_ABAR_INDEX: u8 = 5;
/// Maximum PCIe class-match index scanned when searching for an AHCI controller.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;
/// Minimum ABAR length covering Generic Host Control (`0x00..0x2C`) + Port 0 (`0x100..0x180`).
pub const MIN_ABAR_BYTES: usize = 0x180;

/// HBA Generic Host Control register offsets within BAR5 (`ABAR`).
pub const HBA_CAP: usize = 0x00;
pub const HBA_GHC: usize = 0x04;
pub const HBA_IS: usize = 0x08;
pub const HBA_PI: usize = 0x0c;
pub const HBA_VS: usize = 0x10;

/// `HBA_GHC` bits.
pub const GHC_HR: u32 = 1 << 0;
pub const GHC_IE: u32 = 1 << 1;
pub const GHC_AE: u32 = 1 << 31;

/// `HBA_CAP` bits.
pub const CAP_S64A: u32 = 1 << 31;

/// Per-port register block base and stride (`0x100 + port * 0x80`).
pub const PORT_BASE: usize = 0x100;
pub const PORT_STRIDE: usize = 0x80;
pub const MAX_PORTS: usize = 32;

/// Per-port register offsets relative to `port_base(port)`.
pub const PX_CLB: usize = 0x00;
pub const PX_CLBU: usize = 0x04;
pub const PX_FB: usize = 0x08;
pub const PX_FBU: usize = 0x0c;
pub const PX_IS: usize = 0x10;
pub const PX_IE: usize = 0x14;
pub const PX_CMD: usize = 0x18;
pub const PX_TFD: usize = 0x20;
pub const PX_SIG: usize = 0x24;
pub const PX_SSTS: usize = 0x28;
pub const PX_SERR: usize = 0x30;
pub const PX_CI: usize = 0x38;

/// `PxCMD` bits.
pub const PX_CMD_ST: u32 = 1 << 0;
pub const PX_CMD_SUD: u32 = 1 << 1;
pub const PX_CMD_POD: u32 = 1 << 2;
pub const PX_CMD_FRE: u32 = 1 << 4;
pub const PX_CMD_FR: u32 = 1 << 14;
pub const PX_CMD_CR: u32 = 1 << 15;

/// `PxTFD` status bits.
pub const PX_TFD_ERR: u32 = 1 << 0;
pub const PX_TFD_DRQ: u32 = 1 << 3;
pub const PX_TFD_BSY: u32 = 1 << 7;

/// `PxIS` fatal Task File Error Status bit.
pub const PX_IS_TFES: u32 = 1 << 30;

/// SATA device detection (`DET == 3`, Phy established) and active power (`IPM == 1`).
pub const SSTS_DET_PRESENT: u32 = 3;
pub const SSTS_IPM_ACTIVE: u32 = 1;
/// Standard SATA disk signature (`PxSIG`).
pub const SATA_SIG_ATA: u32 = 0x0000_0101;

/// Serial ATA Frame Information Structure (FIS) type: Register Host-to-Device.
pub const FIS_TYPE_REG_H2D: u8 = 0x27;
/// `FIS_REG_H2D` byte 1 command flag (`C = 1`).
pub const FIS_H2D_COMMAND: u8 = 0x80;
/// ATA LBA addressing device select byte (`LBA = 1`, bit 6).
pub const ATA_DEV_LBA: u8 = 1 << 6;

/// ATA-8 / ACS-4 commands.
pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xea;
pub const ATA_CMD_IDENTIFY: u8 = 0xec;

/// Fixed 512-byte sector geometry and multi-sector transfer cap (up to 4 KiB = 8 sectors).
pub const SECTOR_BYTES: usize = 512;
pub const MAX_SECTORS_PER_IO: u64 = 8;

/// Contiguous 4-page (16 KiB) DMA layout for one active AHCI SATA port:
/// - Page 0 (`0x0000..0x0400`): Command List (32 slots × 32B = 1024B, 1024B aligned)
/// - Page 0 (`0x0400..0x0500`): Received FIS (256B, 256B aligned)
/// - Page 1 (`0x1000..0x1100`): Command Table for slot 0 (128B header + PRDT at `+0x80`)
/// - Page 2 (`0x2000..0x3000`): 4 KiB `IDENTIFY DEVICE` staging buffer (512B used)
/// - Page 3 (`0x3000..0x4000`): 4 KiB multi-sector DMA I/O buffer (up to 8 × 512B)
pub const PAGE_BYTES: usize = 4096;
pub const DMA_PAGES: u64 = 4;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;

pub const CLB_OFFSET: usize = 0x0000;
pub const FB_OFFSET: usize = 0x0400;
pub const CTBA_OFFSET: usize = PAGE_BYTES;
pub const PRDT_OFFSET: usize = CTBA_OFFSET + 0x80;
pub const IDENTIFY_BUF_OFFSET: usize = 2 * PAGE_BYTES;
pub const DATA_BUF_OFFSET: usize = 3 * PAGE_BYTES;
pub const DATA_BUF_BYTES: usize = PAGE_BYTES;

/// Block IPC wire opcodes (64-byte `[u64; 8]` little-endian messages, matching `virtio-blk-drv`/`nvme-drv`).
pub const OP_GEOMETRY: u64 = 1;
pub const OP_READ: u64 = 2;
pub const OP_WRITE: u64 = 3;
pub const OP_FLUSH: u64 = 4;
pub const OP_EXIT: u64 = 6;
pub const OP_ATTACH_VMO: u64 = 7;
pub const OP_DISCARD: u64 = 8;

/// Block IPC reply status codes (word 0 of reply payload, matching `virtio-blk-drv`/`nvme-drv`).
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
    Bounds,
    Overflow,
}

/// Computes the ABAR MMIO offset of port `port` (`0..32`), checking `bar_len`.
pub fn port_offset(port: usize, bar_len: usize) -> Result<usize, ProtocolError> {
    if port >= MAX_PORTS {
        return Err(ProtocolError::Bounds);
    }
    let base = PORT_BASE + port * PORT_STRIDE;
    if base + PORT_STRIDE > bar_len {
        return Err(ProtocolError::Bounds);
    }
    Ok(base)
}

/// Returns `true` when `PxSSTS` reports an active SATA link (`DET == 3` and `IPM == 1`).
pub const fn port_link_active(ssts: u32) -> bool {
    (ssts & 0x0f) == SSTS_DET_PRESENT && ((ssts >> 8) & 0x0f) == SSTS_IPM_ACTIVE
}

/// Builds the 8 little-endian dwords (32 bytes) of an AHCI Command List Header.
pub const fn build_command_header(
    fis_dwords: u8,
    write: bool,
    prdtl: u16,
    ctba_phys: u64,
) -> [u32; 8] {
    let flags =
        ((prdtl as u32) << 16) | (if write { 1 << 6 } else { 0 }) | ((fis_dwords & 0x1f) as u32);
    [
        flags,
        0, // PRDBC cleared before submission
        ctba_phys as u32,
        (ctba_phys >> 32) as u32,
        0,
        0,
        0,
        0,
    ]
}

/// Builds a 20-byte (5-dword) Host-to-Device Register FIS (`0x27`).
pub const fn build_fis_h2d(command: u8, lba: u64, count: u16, device: u8) -> [u8; 20] {
    [
        FIS_TYPE_REG_H2D,
        FIS_H2D_COMMAND,
        command,
        0, // features_lo
        (lba & 0xff) as u8,
        ((lba >> 8) & 0xff) as u8,
        ((lba >> 16) & 0xff) as u8,
        device,
        ((lba >> 24) & 0xff) as u8,
        ((lba >> 32) & 0xff) as u8,
        ((lba >> 40) & 0xff) as u8,
        0, // features_hi
        (count & 0xff) as u8,
        ((count >> 8) & 0xff) as u8,
        0, // icc
        0, // control
        0,
        0,
        0,
        0,
    ]
}

/// Builds one 16-byte (4-dword) AHCI PRDT entry for a contiguous DMA transfer of `byte_len`.
/// `byte_len` must be non-zero, even, and at most 4 MiB (`0x40_0000`).
pub const fn build_prdt_entry(data_phys: u64, byte_len: usize) -> Result<[u32; 4], ProtocolError> {
    if byte_len == 0 || byte_len > 0x40_0000 || (byte_len & 1) != 0 {
        return Err(ProtocolError::Bounds);
    }
    let dbc = (byte_len - 1) as u32;
    Ok([
        data_phys as u32,
        (data_phys >> 32) as u32,
        0,
        dbc | (1 << 31), // interrupt-on-completion
    ])
}

/// Decodes total 512-byte LBA sectors from a 512-byte ATA `IDENTIFY DEVICE` response.
/// Prefers 48-bit LBA count (words 100..=103) when supported, falling back to 28-bit LBA (words 60..=61).
pub fn decode_identify_sectors(buf: &[u8]) -> Result<u64, ProtocolError> {
    if buf.len() < SECTOR_BYTES {
        return Err(ProtocolError::Size);
    }
    let cmd_set_83 = u16::from_le_bytes([buf[166], buf[167]]);
    let lba48_supported = (cmd_set_83 & (1 << 10)) != 0;
    let lba48 = u64::from_le_bytes([
        buf[200], buf[201], buf[202], buf[203], buf[204], buf[205], buf[206], buf[207],
    ]);
    let lba28 = u64::from(u32::from_le_bytes([buf[120], buf[121], buf[122], buf[123]]));
    let sectors = if (lba48_supported || lba28 == 0) && lba48 > 0 {
        lba48
    } else {
        lba28
    };
    if sectors == 0 {
        return Err(ProtocolError::Invalid);
    }
    Ok(sectors)
}

/// Decoded 64-byte block IPC client request to `ahci-drv` (exact ABI match to `virtio-blk-drv`/`nvme-drv`).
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

/// Decoded 64-byte block IPC reply from `ahci-drv`.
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
        Self {
            status: STATUS_OK,
            w1: 0,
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

/// Validates multi-sector request bounds (`1..=MAX_SECTORS_PER_IO`) against device
/// capacity and the mapped shared VMO length. Returns `(vmo_offset, byte_len)`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn ahci_structures_identify_and_ipc_codec() {
        assert_eq!(port_offset(0, 0x1000), Ok(0x100));
        assert_eq!(port_offset(5, 0x1000), Ok(0x380));
        assert_eq!(port_offset(32, 0x2000), Err(ProtocolError::Bounds));
        assert_eq!(port_offset(2, 0x200), Err(ProtocolError::Bounds));

        assert!(port_link_active(0x113));
        assert!(!port_link_active(0x000));
        assert!(!port_link_active(0x013));

        let hdr = build_command_header(5, true, 1, 0x0020_1000);
        assert_eq!(hdr[0], (1 << 16) | (1 << 6) | 5);
        assert_eq!(hdr[2], 0x0020_1000);
        assert_eq!(hdr[3], 0);

        let fis = build_fis_h2d(ATA_CMD_READ_DMA_EXT, 0x0001_0002_0008, 8, ATA_DEV_LBA);
        assert_eq!(fis[0], FIS_TYPE_REG_H2D);
        assert_eq!(fis[1], FIS_H2D_COMMAND);
        assert_eq!(fis[2], ATA_CMD_READ_DMA_EXT);
        assert_eq!(fis[4], 0x08);
        assert_eq!(fis[6], 0x02);
        assert_eq!(fis[7], ATA_DEV_LBA);
        assert_eq!(fis[9], 0x01);
        assert_eq!(fis[12], 8);

        let prdt = build_prdt_entry(0x0020_3000, 4096).unwrap();
        assert_eq!(prdt[0], 0x0020_3000);
        assert_eq!(prdt[3], 4095 | (1 << 31));
        assert_eq!(build_prdt_entry(0x1000, 0), Err(ProtocolError::Bounds));
        assert_eq!(build_prdt_entry(0x1000, 513), Err(ProtocolError::Bounds));

        // 48-bit LBA IDENTIFY decode
        let mut id = vec![0u8; SECTOR_BYTES];
        id[166..168].copy_from_slice(&(1u16 << 10).to_le_bytes());
        id[200..208].copy_from_slice(&131_072u64.to_le_bytes());
        assert_eq!(decode_identify_sectors(&id), Ok(131_072));

        // 28-bit LBA fallback
        let mut id28 = vec![0u8; SECTOR_BYTES];
        id28[120..124].copy_from_slice(&65_536u32.to_le_bytes());
        assert_eq!(decode_identify_sectors(&id28), Ok(65_536));

        assert_eq!(
            decode_identify_sectors(&[0u8; 512]),
            Err(ProtocolError::Invalid)
        );
        assert_eq!(
            decode_identify_sectors(&[0u8; 511]),
            Err(ProtocolError::Size)
        );

        // DMA alignment invariants
        const {
            assert!(CLB_OFFSET.is_multiple_of(1024));
            assert!(FB_OFFSET.is_multiple_of(256));
            assert!(CTBA_OFFSET.is_multiple_of(128));
            assert!(PRDT_OFFSET == CTBA_OFFSET + 0x80);
            assert!(DATA_BUF_OFFSET + DATA_BUF_BYTES == DMA_BYTES);
        }

        // IPC wire codec
        for req in [
            Request::Geometry,
            Request::Read {
                sector: 8,
                count: 8,
                vmo_offset: 0,
            },
            Request::Write {
                sector: 0,
                count: 1,
                vmo_offset: 512,
            },
            Request::Flush,
            Request::Exit,
            Request::AttachVmo { handle: 42 },
        ] {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }
        assert_eq!(validate_io_bounds(1024, 8, 8, 0, 4096), Ok((0, 4096)));
        assert_eq!(
            validate_io_bounds(1024, 1020, 8, 0, 4096),
            Err(STATUS_RANGE)
        );
    }
}
