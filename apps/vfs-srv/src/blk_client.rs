// SPDX-License-Identifier: Apache-2.0
//! `rustic_rusticfs::BlockDevice` client speaking 64-byte IPC + 4 KiB shared VMO
//! to the Ring-3 `virtio-blk-drv` service.

use rustic_rusticfs::{
    BLOCK_SIZE, Error,
    gpt::{GPT_ARRAY_SECTORS, find_rusticos_root_partition},
};
use rustic_sdk::abi::runtime;

/// Wire opcodes matching `apps/virtio-blk-drv/src/protocol.rs`.
pub const OP_GEOMETRY: u64 = 1;
pub const OP_READ: u64 = 2;
pub const OP_WRITE: u64 = 3;
pub const OP_FLUSH: u64 = 4;
pub const OP_EXIT: u64 = 6;
pub const OP_ATTACH_VMO: u64 = 7;
pub const OP_DISCARD: u64 = 8;

/// Wire reply status codes matching `apps/virtio-blk-drv/src/protocol.rs`.
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_RANGE: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_UNSUPPORTED: u64 = 4;
pub const STATUS_NO_VMO: u64 = 5;
pub const STATUS_TIMEOUT: u64 = 6;

/// Fixed 512-byte sector geometry and 8-sector (4 KiB) filesystem block mapping.
pub const SECTOR_BYTES: u64 = 512;
pub const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE as u64) / SECTOR_BYTES;

/// Outbound IPC request to `virtio-blk-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkRequest {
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

impl BlkRequest {
    /// Encodes this request into a 64-byte little-endian IPC payload.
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

    /// Decodes a 64-byte little-endian request payload, rejecting non-zero padding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let words = runtime::decode(bytes).map_err(|_| Error::Io)?;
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
            _ => return Err(Error::InvalidArg),
        };
        if words[trailing_start..].iter().any(|&w| w != 0) {
            return Err(Error::InvalidArg);
        }
        Ok(request)
    }
}

/// Inbound 64-byte IPC reply from `virtio-blk-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlkReply {
    pub status: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
    pub w4: u64,
}

impl BlkReply {
    /// Encodes this reply into a 64-byte little-endian IPC payload.
    pub fn encode(self) -> [u8; 64] {
        runtime::encode([self.status, self.w1, self.w2, self.w3, self.w4, 0, 0, 0])
    }

    /// Decodes a 64-byte little-endian reply payload, rejecting non-zero trailing words.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let words = runtime::decode(bytes).map_err(|_| Error::Io)?;
        if words[5..].iter().any(|&w| w != 0) {
            return Err(Error::Io);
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

/// Maps a `virtio-blk-drv` wire status word onto a `rustic_rusticfs::Error`.
pub const fn map_status(status: u64) -> Result<(), Error> {
    match status {
        STATUS_OK => Ok(()),
        STATUS_UNSUPPORTED => Err(Error::Unsupported),
        _ => Err(Error::Io),
    }
}

/// Validates a `OP_GEOMETRY` reply and returns the addressable 4 KiB block count (`sectors / 8`).
pub const fn parse_geometry(reply: BlkReply) -> Result<u64, Error> {
    if reply.status != STATUS_OK {
        return Err(Error::Io);
    }
    if reply.w2 != 0 {
        return Err(Error::ReadOnly);
    }
    if reply.w3 < SECTORS_PER_BLOCK || reply.w4 != SECTOR_BYTES {
        return Err(Error::Io);
    }
    let blocks = reply.w1 / SECTORS_PER_BLOCK;
    if blocks == 0 {
        return Err(Error::Io);
    }
    Ok(blocks)
}

/// Converts a 4 KiB filesystem block index into `(start_sector, sector_count)` with bounds check.
pub const fn block_to_sector_range(block: u64, block_count: u64) -> Result<(u64, u64), Error> {
    if block >= block_count {
        return Err(Error::Io);
    }
    match block.checked_mul(SECTORS_PER_BLOCK) {
        Some(sector) => Ok((sector, SECTORS_PER_BLOCK)),
        None => Err(Error::Io),
    }
}

/// Converts a contiguous 4 KiB block run into `(start_sector, sector_count)` with bounds check.
pub const fn block_range_to_sector_range(
    start_block: u64,
    block_count: u64,
    total_blocks: u64,
) -> Result<(u64, u64), Error> {
    if block_count == 0 {
        return Err(Error::InvalidArg);
    }
    let Some(end_block) = start_block.checked_add(block_count) else {
        return Err(Error::Io);
    };
    if end_block > total_blocks {
        return Err(Error::Io);
    }
    let Some(sector) = start_block.checked_mul(SECTORS_PER_BLOCK) else {
        return Err(Error::Io);
    };
    let Some(sectors) = block_count.checked_mul(SECTORS_PER_BLOCK) else {
        return Err(Error::Io);
    };
    Ok((sector, sectors))
}

/// Resolves `(lba_offset, block_count)` for a raw or UEFI GPT disk.
///
/// When LBAs `0..34` contain a valid Protective MBR + Primary GPT header with a
/// `RUSTICFS_TYPE_GUID` partition within `total_sectors`, returns that partition's
/// `(first_lba, partition_sectors / 8)`. Otherwise falls back transparently to
/// raw whole-disk layout `(0, total_sectors / 8)`.
pub fn resolve_gpt_partition_blocks(
    total_sectors: u64,
    mbr: &[u8; 512],
    primary_hdr: &[u8; 512],
    entries: &[u8],
) -> (u64, u64) {
    if let Some(part) = find_rusticos_root_partition(mbr, primary_hdr, entries)
        && part.last_lba < total_sectors
    {
        let blocks = part.sector_count() / SECTORS_PER_BLOCK;
        if blocks > 0 {
            return (part.first_lba, blocks);
        }
    }
    (0, total_sectors / SECTORS_PER_BLOCK)
}

/// Number of initial 512-byte sectors needed to inspect MBR + Primary GPT header + 128 entries.
pub const GPT_PROBE_SECTORS: u64 = 2 + GPT_ARRAY_SECTORS;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use core::cell::Cell;
    use rustic_rusticfs::BlockDevice;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    /// Synchronous 4 KiB [`BlockDevice`] backed by a Ring-3 block driver over IPC + a 1-page shared VMO.
    pub struct IpcBlockClient {
        endpoint: Option<Endpoint>,
        blk_pid: u64,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        lba_offset: u64,
        block_count: u64,
        next_corr: Cell<u64>,
        shutdown_peer_on_drop: bool,
    }

    impl IpcBlockClient {
        /// Connects to a Ring-3 block driver, shares a 1-page (4 KiB) RW VMO via `OP_ATTACH_VMO`,
        /// queries disk geometry via `OP_GEOMETRY`, and resolves any UEFI GPT `RusticFS` partition.
        pub fn new(blk_channel: u64, blk_pid: u64) -> Result<Self, Error> {
            if blk_channel == 0 {
                return Err(Error::InvalidArg);
            }
            let endpoint = Endpoint::from_bootstrap(blk_channel);
            let Ok(vmo) = Vmo::create(1) else {
                let _ = endpoint.close();
                return Err(Error::Io);
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(Error::Io);
            };
            if mapping.len() < BLOCK_SIZE {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(Error::Io);
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(Error::Io);
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                blk_pid,
                vmo: Some(vmo),
                mapping: Some(mapping),
                lba_offset: 0,
                block_count: 0,
                next_corr: Cell::new(1),
                shutdown_peer_on_drop: false,
            };

            let attach_reply = client.rpc(BlkRequest::AttachVmo {
                handle: peer_handle,
            })?;
            map_status(attach_reply.status)?;
            client.shutdown_peer_on_drop = true;

            let geom_reply = client.rpc(BlkRequest::Geometry)?;
            let raw_blocks = parse_geometry(geom_reply)?;
            let total_sectors = geom_reply.w1;
            client.block_count = raw_blocks;

            if total_sectors >= GPT_PROBE_SECTORS {
                let mut probe =
                    alloc::vec![0u8; (GPT_PROBE_SECTORS as usize) * (SECTOR_BYTES as usize)];
                let mut ok = true;
                let mut sec = 0u64;
                while sec < GPT_PROBE_SECTORS {
                    let count = (GPT_PROBE_SECTORS - sec).min(SECTORS_PER_BLOCK);
                    let Ok(reply) = client.rpc(BlkRequest::Read {
                        sector: sec,
                        count,
                        vmo_offset: 0,
                    }) else {
                        ok = false;
                        break;
                    };
                    if map_status(reply.status).is_err() {
                        ok = false;
                        break;
                    }
                    let Some(mapping) = client.mapping.as_ref() else {
                        ok = false;
                        break;
                    };
                    let bytes = (count as usize) * (SECTOR_BYTES as usize);
                    let dst_off = (sec as usize) * (SECTOR_BYTES as usize);
                    probe[dst_off..dst_off + bytes].copy_from_slice(&mapping.as_slice()[..bytes]);
                    sec += count;
                }
                if ok {
                    let mbr: &[u8; 512] = probe[0..512].try_into().unwrap();
                    let hdr: &[u8; 512] = probe[512..1024].try_into().unwrap();
                    let entries = &probe[1024..];
                    let (offset, blocks) =
                        resolve_gpt_partition_blocks(total_sectors, mbr, hdr, entries);
                    client.lba_offset = offset;
                    client.block_count = blocks;
                }
            }
            Ok(client)
        }

        fn rpc(&self, request: BlkRequest) -> Result<BlkReply, Error> {
            let endpoint = self.endpoint.as_ref().ok_or(Error::Io)?;
            let corr = self.next_corr.get();
            self.next_corr.set(corr.wrapping_add(1).max(1));
            let message = Message::new(corr, &request.encode()).map_err(|_| Error::Io)?;

            loop {
                match endpoint.send(&message) {
                    Ok(()) => break,
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        sdk_runtime::wait_set(&[endpoint.token()], 1).map_err(|_| Error::Io)?;
                    }
                    Err(_) => return Err(Error::Io),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply_msg) => {
                        if self.blk_pid != 0 && reply_msg.sender() != self.blk_pid {
                            return Err(Error::Io);
                        }
                        if reply_msg.correlation() != corr {
                            return Err(Error::Io);
                        }
                        return BlkReply::decode(reply_msg.payload());
                    }
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        sdk_runtime::wait_set(&[endpoint.token()], 100).map_err(|_| Error::Io)?;
                    }
                    Err(_) => return Err(Error::Io),
                }
            }
        }
    }

    impl BlockDevice for IpcBlockClient {
        fn block_count(&self) -> u64 {
            self.block_count
        }

        fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
            let (rel_sector, count) = block_to_sector_range(block, self.block_count)?;
            let sector = self.lba_offset.checked_add(rel_sector).ok_or(Error::Io)?;
            let reply = self.rpc(BlkRequest::Read {
                sector,
                count,
                vmo_offset: 0,
            })?;
            map_status(reply.status)?;
            let mapping = self.mapping.as_ref().ok_or(Error::Io)?;
            out.copy_from_slice(&mapping.as_slice()[..BLOCK_SIZE]);
            Ok(())
        }

        fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
            let (rel_sector, count) = block_to_sector_range(block, self.block_count)?;
            let sector = self.lba_offset.checked_add(rel_sector).ok_or(Error::Io)?;
            let mapping = self.mapping.as_mut().ok_or(Error::Io)?;
            let dst = mapping.as_mut_slice().ok_or(Error::Io)?;
            dst[..BLOCK_SIZE].copy_from_slice(data);
            let reply = self.rpc(BlkRequest::Write {
                sector,
                count,
                vmo_offset: 0,
            })?;
            map_status(reply.status)
        }

        fn flush(&mut self) -> Result<(), Error> {
            let reply = self.rpc(BlkRequest::Flush)?;
            map_status(reply.status)
        }

        fn discard(&mut self, start_block: u64, block_count: u64) -> Result<(), Error> {
            if block_count == 0 {
                return Ok(());
            }
            let (rel_sector, count) =
                block_range_to_sector_range(start_block, block_count, self.block_count)?;
            let sector = self.lba_offset.checked_add(rel_sector).ok_or(Error::Io)?;
            let reply = self.rpc(BlkRequest::Discard { sector, count })?;
            match reply.status {
                STATUS_OK | STATUS_UNSUPPORTED => Ok(()),
                other => map_status(other),
            }
        }
    }

    impl Drop for IpcBlockClient {
        fn drop(&mut self) {
            if self.shutdown_peer_on_drop {
                let _ = self.rpc(BlkRequest::Exit);
                self.shutdown_peer_on_drop = false;
            }
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::IpcBlockClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_reply_wire_round_trip() {
        let requests = [
            BlkRequest::Geometry,
            BlkRequest::Read {
                sector: 16,
                count: 8,
                vmo_offset: 0,
            },
            BlkRequest::Write {
                sector: 24,
                count: 8,
                vmo_offset: 0,
            },
            BlkRequest::Flush,
            BlkRequest::Exit,
            BlkRequest::AttachVmo { handle: 42 },
            BlkRequest::Discard {
                sector: 64,
                count: 32,
            },
        ];
        for req in requests {
            assert_eq!(BlkRequest::decode(&req.encode()), Ok(req));
        }

        let reply = BlkReply {
            status: STATUS_OK,
            w1: 131_072,
            w2: 0,
            w3: 8,
            w4: 512,
        };
        assert_eq!(BlkReply::decode(&reply.encode()), Ok(reply));
    }

    #[test]
    fn wire_rejects_malformed_requests_and_replies() {
        assert_eq!(BlkRequest::decode(&[0u8; 63]), Err(Error::Io));
        assert_eq!(BlkRequest::decode(&[0u8; 64]), Err(Error::InvalidArg));

        let mut padded_req = BlkRequest::Flush.encode();
        padded_req[8] = 1;
        assert_eq!(BlkRequest::decode(&padded_req), Err(Error::InvalidArg));

        let zero_attach = runtime::encode([OP_ATTACH_VMO, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(BlkRequest::decode(&zero_attach), Err(Error::InvalidArg));

        let mut padded_reply = BlkReply {
            status: STATUS_OK,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
        }
        .encode();
        padded_reply[40] = 7;
        assert_eq!(BlkReply::decode(&padded_reply), Err(Error::Io));
    }

    #[test]
    fn geometry_and_block_range_validation() {
        let geom = BlkReply {
            status: STATUS_OK,
            w1: 131_072,
            w2: 0,
            w3: 8,
            w4: 512,
        };
        assert_eq!(parse_geometry(geom), Ok(16_384));
        assert_eq!(
            parse_geometry(BlkReply { w2: 1, ..geom }),
            Err(Error::ReadOnly)
        );
        assert_eq!(parse_geometry(BlkReply { w3: 4, ..geom }), Err(Error::Io));
        assert_eq!(
            parse_geometry(BlkReply { w4: 1024, ..geom }),
            Err(Error::Io)
        );
        assert_eq!(parse_geometry(BlkReply { w1: 7, ..geom }), Err(Error::Io));

        assert_eq!(block_to_sector_range(0, 16_384), Ok((0, 8)));
        assert_eq!(block_to_sector_range(16_383, 16_384), Ok((131_064, 8)));
        assert_eq!(block_to_sector_range(16_384, 16_384), Err(Error::Io));
        assert_eq!(block_to_sector_range(u64::MAX, u64::MAX), Err(Error::Io));
        assert_eq!(block_range_to_sector_range(10, 4, 16_384), Ok((80, 32)));
        assert_eq!(
            block_range_to_sector_range(10, 0, 16_384),
            Err(Error::InvalidArg)
        );
        assert_eq!(
            block_range_to_sector_range(16_380, 5, 16_384),
            Err(Error::Io)
        );

        assert_eq!(map_status(STATUS_OK), Ok(()));
        assert_eq!(map_status(STATUS_UNSUPPORTED), Err(Error::Unsupported));
        assert_eq!(map_status(STATUS_IO), Err(Error::Io));
        assert_eq!(map_status(STATUS_NO_VMO), Err(Error::Io));
    }

    #[test]
    fn gpt_partition_resolution_handles_gpt_and_raw_disks() {
        use rustic_rusticfs::gpt::{
            DEFAULT_DISK_GUID, DEFAULT_ESP_PART_GUID, DEFAULT_ROOT_PART_GUID, EFI_SYSTEM_TYPE_GUID,
            GptPartitionSpec, RUSTICFS_TYPE_GUID, build_gpt_metadata,
        };

        let total_sectors = 266_240u64;
        let parts = [
            GptPartitionSpec {
                type_guid: EFI_SYSTEM_TYPE_GUID,
                unique_guid: DEFAULT_ESP_PART_GUID,
                first_lba: 2048,
                last_lba: 133_119,
                name: "RusticOS EFI",
            },
            GptPartitionSpec {
                type_guid: RUSTICFS_TYPE_GUID,
                unique_guid: DEFAULT_ROOT_PART_GUID,
                first_lba: 133_120,
                last_lba: 264_191,
                name: "RusticOS Root",
            },
        ];
        let meta = build_gpt_metadata(total_sectors, DEFAULT_DISK_GUID, &parts).unwrap();
        assert_eq!(
            resolve_gpt_partition_blocks(
                total_sectors,
                &meta.protective_mbr,
                &meta.primary_header,
                &meta.entries,
            ),
            (133_120, 16_384)
        );

        // Dual-boot Linux + RusticOS disk resolves RusticOS Root rather than the earlier Linux partition.
        let dual_sectors = 786_432u64;
        let dual_parts = [
            GptPartitionSpec {
                type_guid: EFI_SYSTEM_TYPE_GUID,
                unique_guid: *b"LNX_ESP_PART_001",
                first_lba: 2048,
                last_lba: 133_119,
                name: "EFI",
            },
            GptPartitionSpec {
                type_guid: RUSTICFS_TYPE_GUID,
                unique_guid: *b"LINUX_ROOT_EXT42",
                first_lba: 133_120,
                last_lba: 395_263,
                name: "Linux Root",
            },
            GptPartitionSpec {
                type_guid: RUSTICFS_TYPE_GUID,
                unique_guid: DEFAULT_ROOT_PART_GUID,
                first_lba: 395_264,
                last_lba: 657_407,
                name: "RusticOS Root",
            },
        ];
        let dual_meta =
            build_gpt_metadata(dual_sectors, *b"DUAL_BOOT_DISK01", &dual_parts).unwrap();
        assert_eq!(
            resolve_gpt_partition_blocks(
                dual_sectors,
                &dual_meta.protective_mbr,
                &dual_meta.primary_header,
                &dual_meta.entries,
            ),
            (395_264, 32_768)
        );

        // Raw non-GPT disk falls back cleanly to whole-disk layout at LBA 0.
        assert_eq!(
            resolve_gpt_partition_blocks(
                131_072,
                &[0u8; 512],
                &[0u8; 512],
                &alloc::vec![0u8; 128 * 128],
            ),
            (0, 16_384)
        );
    }
}
