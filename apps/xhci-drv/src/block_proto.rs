// SPDX-License-Identifier: Apache-2.0
//! Pure 64-byte Block IPC wire codecs for USB Mass Storage (`MSC` / `BOT`)
//! speaking the exact same Ring-3 block driver ABI as `virtio-blk-drv`,
//! `nvme-drv`, `ahci-drv`, and `apps/vfs-srv/src/blk_client.rs`.

use rustic_sdk::abi::runtime;

/// Fixed 512-byte SCSI block size and 4 KiB (8-sector) maximum per-request budget.
pub const SECTOR_BYTES: u64 = 512;
pub const MAX_SECTORS_PER_IO: u64 = 8;

/// Block IPC wire opcodes (matching `virtio-blk-drv` / `vfs-srv`).
pub const BLK_OP_GEOMETRY: u64 = 1;
pub const BLK_OP_READ: u64 = 2;
pub const BLK_OP_WRITE: u64 = 3;
pub const BLK_OP_FLUSH: u64 = 4;
pub const BLK_OP_EXIT: u64 = 6;
pub const BLK_OP_ATTACH_VMO: u64 = 7;

/// Block IPC reply status codes (word 0 of reply payload).
pub const BLK_STATUS_OK: u64 = 0;
pub const BLK_STATUS_INVALID: u64 = 1;
pub const BLK_STATUS_RANGE: u64 = 2;
pub const BLK_STATUS_IO: u64 = 3;
pub const BLK_STATUS_NO_VMO: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockProtoError {
    Size,
    Invalid,
}

/// Decoded 64-byte Block IPC client request sent by `supervisor` or `vfs-srv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockRequest {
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
}

impl BlockRequest {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::Geometry => [BLK_OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
            Self::Read {
                sector,
                count,
                vmo_offset,
            } => [BLK_OP_READ, sector, count, vmo_offset, 0, 0, 0, 0],
            Self::Write {
                sector,
                count,
                vmo_offset,
            } => [BLK_OP_WRITE, sector, count, vmo_offset, 0, 0, 0, 0],
            Self::Flush => [BLK_OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
            Self::Exit => [BLK_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
            Self::AttachVmo { handle } => [BLK_OP_ATTACH_VMO, handle, 0, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BlockProtoError> {
        let words = runtime::decode(bytes).map_err(|_| BlockProtoError::Size)?;
        let (req, trailing_start) = match words[0] {
            BLK_OP_GEOMETRY => (Self::Geometry, 1),
            BLK_OP_READ => (
                Self::Read {
                    sector: words[1],
                    count: words[2],
                    vmo_offset: words[3],
                },
                4,
            ),
            BLK_OP_WRITE => (
                Self::Write {
                    sector: words[1],
                    count: words[2],
                    vmo_offset: words[3],
                },
                4,
            ),
            BLK_OP_FLUSH => (Self::Flush, 1),
            BLK_OP_EXIT => (Self::Exit, 1),
            BLK_OP_ATTACH_VMO if words[1] != 0 => (Self::AttachVmo { handle: words[1] }, 2),
            _ => return Err(BlockProtoError::Invalid),
        };
        if words[trailing_start..].iter().any(|&w| w != 0) {
            return Err(BlockProtoError::Invalid);
        }
        Ok(req)
    }
}

/// Decoded 64-byte Block IPC reply matching `apps/vfs-srv/src/blk_client.rs::BlkReply`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockReply {
    pub words: [u64; 8],
}

impl BlockReply {
    pub const fn ok() -> Self {
        Self {
            words: [BLK_STATUS_OK, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            words: [status, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    /// Encodes `[STATUS_OK, total_sectors, read_only, MAX_SECTORS_PER_IO, SECTOR_BYTES, 0, 0, 0]`.
    pub const fn geometry(total_sectors: u64, read_only: bool) -> Self {
        Self {
            words: [
                BLK_STATUS_OK,
                total_sectors,
                read_only as u64,
                MAX_SECTORS_PER_IO,
                SECTOR_BYTES,
                0,
                0,
                0,
            ],
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BlockProtoError> {
        let words = runtime::decode(bytes).map_err(|_| BlockProtoError::Size)?;
        Ok(Self { words })
    }
}

/// Validates a sector transfer range `(sector, count, vmo_offset)` against `total_sectors`
/// and `vmo_len`, returning `(vmo_start, byte_len)` on success.
pub fn validate_io_range(
    sector: u64,
    count: u64,
    vmo_offset: u64,
    total_sectors: u64,
    vmo_len: usize,
) -> Result<(usize, usize), u64> {
    if count == 0 || count > MAX_SECTORS_PER_IO {
        return Err(BLK_STATUS_RANGE);
    }
    let end_sector = sector.checked_add(count).ok_or(BLK_STATUS_RANGE)?;
    if end_sector > total_sectors {
        return Err(BLK_STATUS_RANGE);
    }
    if u32::try_from(sector).is_err() {
        return Err(BLK_STATUS_RANGE);
    }
    let byte_len = count
        .checked_mul(SECTOR_BYTES)
        .and_then(|b| usize::try_from(b).ok())
        .ok_or(BLK_STATUS_RANGE)?;
    let start = usize::try_from(vmo_offset).map_err(|_| BLK_STATUS_RANGE)?;
    let end = start.checked_add(byte_len).ok_or(BLK_STATUS_RANGE)?;
    if end > vmo_len {
        return Err(BLK_STATUS_RANGE);
    }
    Ok((start, byte_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_ipc_codec_and_range_validation() {
        for req in [
            BlockRequest::Geometry,
            BlockRequest::Read {
                sector: 0,
                count: 8,
                vmo_offset: 0,
            },
            BlockRequest::Write {
                sector: 64,
                count: 1,
                vmo_offset: 512,
            },
            BlockRequest::Flush,
            BlockRequest::Exit,
            BlockRequest::AttachVmo { handle: 99 },
        ] {
            assert_eq!(BlockRequest::decode(&req.encode()), Ok(req));
        }

        // Reject zero VMO handle and non-zero trailing words.
        let zero_attach = runtime::encode([BLK_OP_ATTACH_VMO, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            BlockRequest::decode(&zero_attach),
            Err(BlockProtoError::Invalid)
        );
        let mut padded = BlockRequest::Geometry.encode();
        padded[8] = 1;
        assert_eq!(BlockRequest::decode(&padded), Err(BlockProtoError::Invalid));

        let geom = BlockReply::geometry(32_768, false);
        assert_eq!(BlockReply::decode(&geom.encode()), Ok(geom));
        assert_eq!(geom.words, [0, 32_768, 0, 8, 512, 0, 0, 0]);

        // Valid 8-sector (4 KiB) transfer at offset 0.
        assert_eq!(validate_io_range(0, 8, 0, 2048, 4096), Ok((0, 4096)));
        // Reject count == 0, count > 8, past-end sector, and past-end VMO.
        assert_eq!(
            validate_io_range(0, 0, 0, 2048, 4096),
            Err(BLK_STATUS_RANGE)
        );
        assert_eq!(
            validate_io_range(0, 9, 0, 2048, 8192),
            Err(BLK_STATUS_RANGE)
        );
        assert_eq!(
            validate_io_range(2044, 8, 0, 2048, 4096),
            Err(BLK_STATUS_RANGE)
        );
        assert_eq!(
            validate_io_range(0, 8, 512, 2048, 4096),
            Err(BLK_STATUS_RANGE)
        );
    }
}
