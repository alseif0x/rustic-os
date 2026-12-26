// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 block driver serving a Limine-loaded Live RAM disk over
//! the standard 64-byte IPC + 4 KiB VMO block wire protocol.
//!
//! Uses only a supervisor-granted `rustic_sdk::block::Device` token (zero
//! `CAP_DEVICE` authority) under `#![forbid(unsafe_code)]`.
#![no_std]
#![forbid(unsafe_code)]

use rustic_sdk::abi::runtime;

pub const SECTOR_BYTES: usize = 512;
pub const MAX_SECTORS_PER_IO: u64 = 8;

pub const OP_GEOMETRY: u64 = 1;
pub const OP_READ: u64 = 2;
pub const OP_WRITE: u64 = 3;
pub const OP_FLUSH: u64 = 4;
pub const OP_EXIT: u64 = 6;
pub const OP_ATTACH_VMO: u64 = 7;
pub const OP_DISCARD: u64 = 8;

pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_RANGE: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_UNSUPPORTED: u64 = 4;
pub const STATUS_NO_VMO: u64 = 5;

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
    pub fn decode(bytes: &[u8]) -> Result<Self, u64> {
        let words = runtime::decode(bytes).map_err(|_| STATUS_INVALID)?;
        let (req, end) = match words[0] {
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
            _ => return Err(STATUS_INVALID),
        };
        if words[end..].iter().any(|&w| w != 0) {
            return Err(STATUS_INVALID);
        }
        Ok(req)
    }
}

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
            w2: if read_only { 1 } else { 0 },
            w3: MAX_SECTORS_PER_IO,
            w4: SECTOR_BYTES as u64,
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode([self.status, self.w1, self.w2, self.w3, self.w4, 0, 0, 0])
    }
}

pub fn validate_io_bounds(
    total_sectors: u64,
    sector: u64,
    count: u64,
    vmo_offset: u64,
    vmo_len: usize,
) -> Result<(usize, usize), u64> {
    if count == 0 || count > MAX_SECTORS_PER_IO {
        return Err(STATUS_RANGE);
    }
    let end_sector = sector.checked_add(count).ok_or(STATUS_RANGE)?;
    if end_sector > total_sectors {
        return Err(STATUS_RANGE);
    }
    let offset = usize::try_from(vmo_offset).map_err(|_| STATUS_RANGE)?;
    let byte_len = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(SECTOR_BYTES))
        .ok_or(STATUS_RANGE)?;
    let end_byte = offset.checked_add(byte_len).ok_or(STATUS_RANGE)?;
    if end_byte > vmo_len {
        return Err(STATUS_RANGE);
    }
    Ok((offset, byte_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_wire_and_io_bounds() {
        let req = runtime::encode([OP_READ, 16, 8, 0, 0, 0, 0, 0]);
        assert_eq!(
            Request::decode(&req),
            Ok(Request::Read {
                sector: 16,
                count: 8,
                vmo_offset: 0,
            })
        );
        assert_eq!(
            Request::decode(&runtime::encode([OP_ATTACH_VMO, 0, 0, 0, 0, 0, 0, 0])),
            Err(STATUS_INVALID)
        );
        assert_eq!(validate_io_bounds(32_768, 0, 8, 0, 4096), Ok((0, 4096)));
        assert_eq!(
            validate_io_bounds(32_768, 32_764, 8, 0, 4096),
            Err(STATUS_RANGE)
        );
        assert_eq!(validate_io_bounds(32_768, 0, 9, 0, 8192), Err(STATUS_RANGE));
        let geom = Reply::geometry(32_768, false).encode();
        let words = runtime::decode(&geom).unwrap();
        assert_eq!(words[0], STATUS_OK);
        assert_eq!(words[1], 32_768);
        assert_eq!(words[3], MAX_SECTORS_PER_IO);
        assert_eq!(words[4], SECTOR_BYTES as u64);
    }
}
